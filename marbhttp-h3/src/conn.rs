//! RFC 9114 HTTP/3 connection and stream state machine integrating [`QuicLifecycle`],
//! QPACK, `marbhttp-header-secure`, RFC 9218 priorities, body-length enforcement, and [`transport`].
//!
//! ```
//! use marbhttp_h3::{H3Config, H3Connection, H3Event};
//! let mut client = H3Connection::new_client_with_seed_established(H3Config::new(), 0x1111_2222);
//! let mut server = H3Connection::with_seed_established(H3Config::new(), 0x3333_4444);
//! let mut wire = Vec::new();
//! client.encode_headers(0, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")], &mut wire, None).unwrap();
//! let (H3Event::RequestHeaders { stream_id, fin, .. }, _) = server.feed_request_frame(0, &wire, true).unwrap() else { unreachable!() };
//! assert_eq!((stream_id, fin), (0, true));
//! ```

pub use crate::conn_state::H3PriorityScheduler;
pub use crate::transport;
use crate::{
    conn_state::{
        BlockedKind, BlockedPushMeta, BlockedQueue, BlockedStreamMeta, CursorBuf, ExtConnState, PushStreamState, RequestStreamState, StreamRegistry, WtFcMetric, WtFlowControlState, PUSH_AWAIT_FINAL, PUSH_HDRS_RECV,
        PUSH_TRAILERS_PEND, PUSH_TRAILERS_RECV, ST_AWAIT_FINAL, ST_CONNECT, ST_EXT_CONNECT, ST_TRAILERS_PEND, ST_TRAILERS_RECV, ST_WT_CLOSED, WT_ST_ACTIVE, WT_ST_DRAINING, WT_ST_EXT_CONNECT_PENDING,
        WT_ST_PENDING_CLIENT, WT_ST_PENDING_SERVER,
    },
    error::{H3Error, H3ErrorCode},
    frame::{
        decode_h3_datagram, decode_webtransport_bidi_header, encode_h3_frame, encode_h3_origin, encode_h3_settings, parse_h3_frame, parse_h3_request_frame, Capsule, CapsuleReader, H3Frame, H3FrameType, H3OriginIter,
        H3Priority, H3Setting, H3SettingId, H3SettingsIter, UniStreamType,
    },
    qlog::{H3ConnectionStats, H3QlogEvent, H3QlogObserver, H3QlogOwner, HotStats, QlogHook},
    qpack::{encode_decoder_instruction_into, IndexingMode, QpackDecodeStatus, QpackDecoder, QpackDecoderInstruction, QpackEncoder, QpackScratch, DEFAULT_QPACK_TABLE_CAPACITY},
    qpack_enc::{OutboundMeta, OutboundStep, OutboundValidator, TPL_VAR_PATH, TPL_VAR_REG},
    quic::{EncryptionLevel, QuicLifecycle, ZeroRttPolicy},
    validate::{map_bin_err, validate_h3_request, validate_h3_request_with_priority, validate_h3_trailers, H3RequestHead, H3ResponseHead, RequestMethod},
    varint::{decode_varint, encode_varint_vec, MAX_CLIENT_BIDI_STREAM_ID, MAX_VARINT},
};
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use marbhttp_header_secure::{
    binary_http::{as_dyn_sink, expected_response_body_len, is_valid_strict_header_value, is_valid_strict_pchar, IntSet, OutboundHeaderValidator, OutboundMode},
    is_forbidden_trailer_name, ByteSink, SecureConfig, SecureError, SliceSink,
};
/// Endpoint role of an [`H3Connection`] (RFC 9114 §3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum H3Role {
    #[doc = "Server endpoint receiving client requests and sending responses (default)."]
    #[default]
    Server,
    #[doc = "Client endpoint sending requests and receiving 1xx/final responses."]
    Client,
}

macro_rules! define_builder_struct {
    ($sdoc:literal, $ndoc:literal, $(#[$meta:meta])* pub struct $name:ident { $($field:ident: $ty:ty = $default:expr, $($setter:ident $(($val:expr))?,)? $doc:literal;)* }) => {
        #[doc = $sdoc] #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)] $(#[$meta])* pub struct $name { $(#[doc = $doc] pub $field: $ty,)* }
        impl $name { #[doc = $ndoc] pub const fn new() -> Self { Self { $($field: $default,)* } } $($(#[doc = $doc] pub const fn $setter(mut self, $field: $ty) -> Self { self.$field = define_builder_struct!(@val $field $(, $val)?); self })?)* }
        impl Default for $name { fn default() -> Self { Self::new() } }
    };
    (@val $field:ident) => { $field }; (@val $field:ident, $val:expr) => { $val };
}

#[inline(always)]
const fn clamp_varint_u64(v: u64) -> u64 {
    if v > MAX_VARINT {
        MAX_VARINT
    } else {
        v
    }
}
#[inline(always)]
const fn clamp_varint_usize(v: usize) -> usize {
    if (v as u64) > MAX_VARINT {
        MAX_VARINT as usize
    } else {
        v
    }
}

/// RFC 9114 §5.2 processing disposition of a client request stream relative to the peer's last `GOAWAY` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GoAwayStreamDisposition {
    /// No `GOAWAY` frame has been received from the peer (or peer `GOAWAY` does not apply to client request streams).
    Active,
    /// A `GOAWAY` frame was received with `peer_goaway_id > stream_id`; the peer may have already processed this stream.
    MayHaveBeenProcessed,
    /// A `GOAWAY` frame was received with `peer_goaway_id <= stream_id`; per RFC 9114 §5.2 the peer guarantees this stream was not processed and is safe to retry.
    GuaranteedUnprocessed,
}

define_builder_struct! {
    "Security-hardened configuration for an [`H3Connection`].", "Creates a fail-closed HTTP/3 configuration with RFC 9114/9204 defaults and DoS guards (`header_security` defaults to `require_authority_or_host = true` per RFC 9114 §4.3.1, matching `marbhttp-h2`'s `H2Config::strict()` whereas `H2Config::new()` leaves it `false`).",
    #[derive(Hash)] pub struct H3Config {
        role: H3Role = H3Role::Server, with_role, "Endpoint role (`H3Role::Server` by default, or `H3Role::Client`)."; max_field_section_size: usize = 65_536, with_max_field_section_size(clamp_varint_usize(max_field_section_size)), "Maximum decoded HTTP/3 field section size (`SETTINGS_MAX_FIELD_SECTION_SIZE`, default `65_536`, clamped to `MAX_VARINT`).";
        qpack_max_table_capacity: usize = DEFAULT_QPACK_TABLE_CAPACITY, with_qpack_max_table_capacity(clamp_varint_usize(qpack_max_table_capacity)), "Maximum QPACK dynamic table capacity (`SETTINGS_QPACK_MAX_TABLE_CAPACITY`, default `4096`, clamped to `MAX_VARINT`)."; qpack_blocked_streams: u64 = 0, with_qpack_blocked_streams(clamp_varint_u64(qpack_blocked_streams)), "Maximum QPACK blocked streams (`SETTINGS_QPACK_BLOCKED_STREAMS`, default `0` for zero-blocking, clamped to `MAX_VARINT`).";
        enable_connect_protocol: bool = false, with_enable_connect_protocol, "Whether to advertise RFC 9220 `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`0x08`, default `false`)."; enable_h3_datagram: bool = false, with_enable_h3_datagram, "Whether to advertise RFC 9297 `SETTINGS_H3_DATAGRAM` (`0x33`, default `false`).";
        enable_webtransport: bool = false, "Whether to advertise `SETTINGS_ENABLE_WEBTRANSPORT` (`0x2b603742`, default `false`)."; webtransport_max_sessions: u64 = 0, with_webtransport_max_sessions(clamp_varint_u64(webtransport_max_sessions)), "Maximum concurrent WebTransport sessions (`SETTINGS_WEBTRANSPORT_MAX_SESSIONS` `0xc671706a`, default `0`, or `64` when enabled via [`Self::with_enable_webtransport`], clamped to `MAX_VARINT`).";
        wt_enabled: bool = false, "Whether to advertise draft-15 `SETTINGS_WT_ENABLED` (`0x2c7cf000`, default `false`)."; wt_max_sessions: u64 = 0, with_wt_max_sessions(clamp_varint_u64(wt_max_sessions)), "Maximum concurrent draft-15 WebTransport sessions (`SETTINGS_WT_MAX_SESSIONS` `0x14e9cd29`, default `0`, or `64` when enabled via [`Self::with_wt_enabled`], clamped to `MAX_VARINT`).";
        wt_initial_max_data: u64 = 0, with_wt_initial_max_data(clamp_varint_u64(wt_initial_max_data)), "Draft-15 `SETTINGS_WT_INITIAL_MAX_DATA` (`0x2b61`, default `0`, clamped to `MAX_VARINT`)."; wt_initial_max_streams_uni: u64 = 0, with_wt_initial_max_streams_uni(clamp_varint_u64(wt_initial_max_streams_uni)), "Draft-15 `SETTINGS_WT_INITIAL_MAX_STREAMS_UNI` (`0x2b64`, default `0`, clamped to `MAX_VARINT`).";
        wt_initial_max_streams_bidi: u64 = 0, with_wt_initial_max_streams_bidi(clamp_varint_u64(wt_initial_max_streams_bidi)), "Draft-15 `SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI` (`0x2b65`, default `0`, clamped to `MAX_VARINT`).";
        wt_max_buffered_streams: usize = 16, with_wt_max_buffered_streams, "Maximum concurrent early/reordered WebTransport uni/bidi streams buffered awaiting their parent `CONNECT` session (default `16`).";
        wt_max_buffered_streams_per_session: u16 = 4, with_wt_max_buffered_streams_per_session, "Maximum concurrent early/reordered WebTransport uni/bidi streams buffered per target session ID (default `4`, bounded by `wt_max_buffered_streams`).";
        max_frame_payload_size: usize = 1_048_576, with_max_frame_payload_size(clamp_varint_usize(max_frame_payload_size)), "Maximum accepted single HTTP/3 frame payload length (default `1_048_576`, clamped to `MAX_VARINT`)."; max_concurrent_streams: u32 = 100, with_max_concurrent_streams, "Maximum concurrent active bidirectional request streams (default `100`).";
        max_uni_streams: usize = 16, with_max_uni_streams, "Maximum concurrent tracked non-critical/pending unidirectional streams (default `16`)."; zero_rtt_policy: ZeroRttPolicy = ZeroRttPolicy::RejectNonIdempotent, with_zero_rtt_policy, "Replay-safety policy for `0-RTT` early-data HTTP/3 requests (default `RejectNonIdempotent`).";
        header_security: SecureConfig = SecureConfig::new().with_require_authority_or_host(true), with_header_security, "`marbhttp-header-secure` validation policy (defaults to RFC 9114 §4.3.1 `require_authority_or_host = true`)."; max_body: u64 = 16 * 1024 * 1024, with_max_body, "Maximum allowed request/response body size in bytes across `DATA` frames (default `16 MiB`).";
        max_control_frames: u32 = 1_000, with_max_control_frames, "Maximum consecutive control, unknown/GREASE, empty non-FIN `DATA`, or `1xx` frames before closing with `ControlFrameLimitExceeded` (default `1_000`)."; max_informational_responses: u32 = 8, with_max_informational_responses, "Maximum consecutive `1xx` informational responses permitted per stream before rejecting with `ControlFrameLimitExceeded` (default `8`).";
        max_total_buffered_bytes: usize = 4 * 1024 * 1024, with_max_total_buffered_bytes, "Maximum aggregate bytes buffered across all inbound and outbound bidirectional streams in `H3TransportDriver` (default `4 MiB`).";
        grease: bool = false, with_grease, "Whether to emit an RFC 9114 §7.2.8 GREASE setting and GREASE frame on the local Control stream (default `false`).";
    }
}

impl H3Config {
    #[doc = "Creates a strict RFC 9114/9204 HTTP/3 configuration disabling `0-RTT` early data (`ZeroRttPolicy::Disabled`)."]
    pub const fn strict() -> Self {
        Self::new().with_zero_rtt_policy(ZeroRttPolicy::Disabled)
    }
    #[doc = "Whether to advertise `SETTINGS_ENABLE_WEBTRANSPORT` (`0x2b603742`, default `false`); defaults `webtransport_max_sessions` to `64` if still `0`."]
    pub const fn with_enable_webtransport(mut self, enable_webtransport: bool) -> Self {
        self.enable_webtransport = enable_webtransport;
        if enable_webtransport && self.webtransport_max_sessions == 0 {
            self.webtransport_max_sessions = 64;
        }
        self
    }
    #[doc = "Whether to advertise draft-15 `SETTINGS_WT_ENABLED` (`0x2c7cf000`, default `false`); defaults `wt_max_sessions` to `64` and `wt_initial_max_{data,streams_uni,streams_bidi}` to bounded defaults if still `0`."]
    pub const fn with_wt_enabled(mut self, wt_enabled: bool) -> Self {
        self.wt_enabled = wt_enabled;
        if wt_enabled {
            if self.wt_max_sessions == 0 {
                self.wt_max_sessions = 64;
            }
            if self.wt_initial_max_data == 0 {
                self.wt_initial_max_data = self.max_body;
            }
            if self.wt_initial_max_streams_uni == 0 {
                self.wt_initial_max_streams_uni = self.max_uni_streams as u64;
            }
            if self.wt_initial_max_streams_bidi == 0 {
                self.wt_initial_max_streams_bidi = self.max_concurrent_streams as u64;
            }
        }
        self
    }
}

define_builder_struct! {
    "Peer-advertised HTTP/3 `SETTINGS` values.", "Creates default peer HTTP/3 `SETTINGS` values (`0` / `None` / `false`).",
    #[derive(Hash)] pub struct PeerSettings {
        qpack_max_table_capacity: u64 = 0, with_qpack_max_table_capacity, "Peer `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (`0x01`)."; max_field_section_size: Option<u64> = None, with_max_field_section_size, "Peer `SETTINGS_MAX_FIELD_SECTION_SIZE` (`0x06`), if advertised.";
        qpack_blocked_streams: u64 = 0, with_qpack_blocked_streams, "Peer `SETTINGS_QPACK_BLOCKED_STREAMS` (`0x07`)."; enable_connect_protocol: bool = false, with_enable_connect_protocol, "Peer `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`0x08`, RFC 9220).";
        h3_datagram: bool = false, with_h3_datagram, "Peer `SETTINGS_H3_DATAGRAM` (`0x33`, RFC 9297)."; enable_webtransport: bool = false, with_enable_webtransport, "Peer `SETTINGS_ENABLE_WEBTRANSPORT` (`0x2b603742`)."; webtransport_max_sessions: u64 = 0, with_webtransport_max_sessions, "Peer `SETTINGS_WEBTRANSPORT_MAX_SESSIONS` (`0xc671706a`).";
        wt_enabled: bool = false, with_wt_enabled, "Peer draft-15 `SETTINGS_WT_ENABLED` (`0x2c7cf000`)."; wt_max_sessions: u64 = 0, with_wt_max_sessions, "Peer draft-15 `SETTINGS_WT_MAX_SESSIONS` (`0x14e9cd29`).";
        wt_initial_max_data: u64 = 0, with_wt_initial_max_data, "Peer draft-15 `SETTINGS_WT_INITIAL_MAX_DATA` (`0x2b61`)."; wt_initial_max_streams_uni: u64 = 0, with_wt_initial_max_streams_uni, "Peer draft-15 `SETTINGS_WT_INITIAL_MAX_STREAMS_UNI` (`0x2b64`).";
        wt_initial_max_streams_bidi: u64 = 0, with_wt_initial_max_streams_bidi, "Peer draft-15 `SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI` (`0x2b65`).";
    }
}

/// Events emitted by [`H3Connection`] frame processing methods.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum H3Event<'a> {
    #[doc = "Initial `SETTINGS` frame on the peer Control stream was validated."]
    Settings(PeerSettings),
    #[doc = "`GOAWAY` frame received on the peer Control stream."]
    GoAway {
        #[doc = "Highest stream ID (or push ID) processed by the peer."]
        id: u64,
    },
    #[doc = "`CANCEL_PUSH` frame received on the peer Control stream."]
    CancelPush {
        #[doc = "Cancelled push ID."]
        push_id: u64,
    },
    #[doc = "`MAX_PUSH_ID` frame received on the peer Control stream."]
    MaxPushId {
        #[doc = "Maximum permitted push ID."]
        push_id: u64,
    },
    #[doc = "RFC 9412 `ORIGIN` (`0x0c`) frame received on the server Control stream (iterate with [`crate::H3OriginIter`])."]
    Origin {
        #[doc = "Raw 16-bit length-prefixed origin entries."]
        payload: &'a [u8],
    },
    #[doc = "Validated `PUSH_PROMISE` frame received on a client request stream (spans index into [`H3Connection::header_scratch`])."]
    PushPromise {
        #[doc = "Request stream ID carrying the promise."]
        stream_id: u64,
        #[doc = "Promised push ID."]
        push_id: u64,
        #[doc = "Validated promised request head."]
        head: H3RequestHead,
    },
    #[doc = "Validated `HEADERS` frame received on a server-initiated push unidirectional stream (spans index into [`H3Connection::header_scratch`])."]
    PushHeaders {
        #[doc = "Push unidirectional stream ID."]
        stream_id: u64,
        #[doc = "Associated push ID."]
        push_id: u64,
        #[doc = "Validated response head."]
        head: H3ResponseHead,
        #[doc = "Whether stream carried `FIN`."]
        fin: bool,
    },
    #[doc = "Validated `DATA` frame payload received on a server-initiated push unidirectional stream."]
    PushData {
        #[doc = "Push unidirectional stream ID."]
        stream_id: u64,
        #[doc = "Associated push ID."]
        push_id: u64,
        #[doc = "Payload slice borrowed from wire buffer."]
        data: &'a [u8],
        #[doc = "Whether stream carried `FIN`."]
        fin: bool,
    },
    #[doc = "Validated trailing `HEADERS` block received on a server-initiated push unidirectional stream."]
    PushTrailers {
        #[doc = "Push unidirectional stream ID."]
        stream_id: u64,
        #[doc = "Associated push ID."]
        push_id: u64,
    },
    #[doc = "WebTransport unidirectional stream (`0x54`) payload associated with an active session."]
    WebTransportUniData {
        #[doc = "Unidirectional QUIC stream ID."]
        stream_id: u64,
        #[doc = "Associated WebTransport session ID."]
        session_id: u64,
        #[doc = "Stream payload bytes."]
        data: &'a [u8],
        #[doc = "Whether stream carried `FIN`."]
        fin: bool,
    },
    #[doc = "WebTransport bidirectional stream (`0x41`) payload associated with an active session."]
    WebTransportBidiData {
        #[doc = "Bidirectional QUIC stream ID."]
        stream_id: u64,
        #[doc = "Associated WebTransport session ID."]
        session_id: u64,
        #[doc = "Stream payload bytes."]
        data: &'a [u8],
        #[doc = "Whether stream carried `FIN`."]
        fin: bool,
    },
    #[doc = "RFC 9218 `PRIORITY_UPDATE` frame received on the peer Control stream."]
    PriorityUpdate {
        #[doc = "`true` for push stream (`0x0f0701`), `false` for request stream (`0x0f0700`)."]
        is_push: bool,
        #[doc = "Prioritized stream or push ID."]
        element_id: u64,
        #[doc = "Structured Fields Priority value."]
        priority_field_value: &'a [u8],
    },
    #[doc = "RFC 9297 HTTP/3 Datagram associated with a client-initiated bidirectional stream."]
    Datagram {
        #[doc = "Associated bidirectional stream ID (`quarter_stream_id * 4`)."]
        stream_id: u64,
        #[doc = "Datagram payload bytes."]
        payload: &'a [u8],
    },
    #[doc = "Validated HTTP/3 request head decoded from a `HEADERS` frame (spans index into [`H3Connection::header_scratch`])."]
    RequestHeaders {
        #[doc = "QUIC bidirectional stream ID."]
        stream_id: u64,
        #[doc = "Validated HTTP/3 request head."]
        head: H3RequestHead,
        #[doc = "Whether stream carried `FIN`."]
        fin: bool,
        #[doc = "Encryption level (`ZeroRtt` or `OneRtt`)."]
        level: EncryptionLevel,
    },
    #[doc = "Validated HTTP/3 `1xx` informational response head (client role; spans index into [`H3Connection::header_scratch`])."]
    InformationalResponse {
        #[doc = "QUIC bidirectional stream ID."]
        stream_id: u64,
        #[doc = "Validated HTTP/3 1xx response head."]
        head: H3ResponseHead,
    },
    #[doc = "Validated final HTTP/3 response head (client role; spans index into [`H3Connection::header_scratch`])."]
    Response {
        #[doc = "QUIC bidirectional stream ID."]
        stream_id: u64,
        #[doc = "Validated HTTP/3 response head."]
        head: H3ResponseHead,
        #[doc = "Whether stream carried `FIN`."]
        fin: bool,
    },
    #[doc = "A `HEADERS` or `PUSH_PROMISE` frame was buffered waiting for QPACK encoder stream inserts to advance `insert_count`."]
    HeadersBlocked {
        #[doc = "QUIC stream ID (request or push)."]
        stream_id: u64,
    },
    #[doc = "Validated trailing `HEADERS` block on a bidirectional stream."]
    Trailers {
        #[doc = "QUIC bidirectional stream ID."]
        stream_id: u64,
    },
    #[doc = "Validated `DATA` frame payload on a bidirectional stream."]
    Data {
        #[doc = "QUIC bidirectional stream ID."]
        stream_id: u64,
        #[doc = "Payload slice borrowed from wire buffer."]
        data: &'a [u8],
        #[doc = "Whether stream carried `FIN`."]
        fin: bool,
    },
    #[doc = "Peer reset a bidirectional stream with an HTTP/3 error code."]
    StreamReset {
        #[doc = "QUIC bidirectional stream ID."]
        stream_id: u64,
        #[doc = "HTTP/3 error code reported by peer."]
        error_code: H3ErrorCode,
    },
    #[doc = "Peer sent `STOP_SENDING` on a bidirectional stream (stopping only our outbound half while keeping the readable half open)."]
    StreamStopSending {
        #[doc = "QUIC bidirectional stream ID."]
        stream_id: u64,
        #[doc = "HTTP/3 error code reported by peer."]
        error_code: H3ErrorCode,
    },
    #[doc = "RFC 9297 §3.2 HTTP Capsule (`DATAGRAM` or extension capsule) received on an active Extended CONNECT stream."]
    Capsule {
        #[doc = "Extended CONNECT bidirectional stream ID."]
        stream_id: u64,
        #[doc = "Decoded RFC 9297 HTTP Capsule borrowing its payload slice."]
        capsule: Capsule<'a>,
    },
    #[doc = "WebTransport `CLOSE_WEBTRANSPORT_SESSION` (`0x2843`) control capsule received on an active WebTransport session."]
    WebTransportSessionClose {
        #[doc = "WebTransport session stream ID."]
        session_id: u64,
        #[doc = "Application error code carried by the close capsule."]
        error_code: u32,
        #[doc = "UTF-8 error message borrowed from the capsule payload."]
        message: &'a [u8],
    },
    #[doc = "WebTransport `DRAIN_WEBTRANSPORT_SESSION` (`0x78ae`) control capsule received on an active WebTransport session."]
    WebTransportSessionDrain {
        #[doc = "WebTransport session stream ID."]
        session_id: u64,
    },
    #[doc = "WebTransport draft-15 `WT_MAX_DATA` (`0x190b4d3d`) capsule received on an active WebTransport session."]
    WebTransportMaxData {
        #[doc = "WebTransport session stream ID."]
        session_id: u64,
        #[doc = "Maximum cumulative session data bytes advertised by peer."]
        max_data: u64,
    },
    #[doc = "WebTransport draft-15 `WT_MAX_STREAMS` bidi (`0x190b4d3f`) capsule received on an active WebTransport session."]
    WebTransportMaxStreamsBidi {
        #[doc = "WebTransport session stream ID."]
        session_id: u64,
        #[doc = "Maximum cumulative bidirectional streams advertised by peer."]
        max_streams: u64,
    },
    #[doc = "WebTransport draft-15 `WT_MAX_STREAMS` uni (`0x190b4d40`) capsule received on an active WebTransport session."]
    WebTransportMaxStreamsUni {
        #[doc = "WebTransport session stream ID."]
        session_id: u64,
        #[doc = "Maximum cumulative unidirectional streams advertised by peer."]
        max_streams: u64,
    },
    #[doc = "WebTransport draft-15 `WT_DATA_BLOCKED` (`0x190b4d41`) capsule received on an active WebTransport session."]
    WebTransportDataBlocked {
        #[doc = "WebTransport session stream ID."]
        session_id: u64,
        #[doc = "Session data limit reported by peer."]
        limit: u64,
    },
    #[doc = "WebTransport draft-15 `WT_STREAMS_BLOCKED` bidi (`0x190b4d43`) capsule received on an active WebTransport session."]
    WebTransportStreamsBlockedBidi {
        #[doc = "WebTransport session stream ID."]
        session_id: u64,
        #[doc = "Bidirectional stream limit reported by peer."]
        limit: u64,
    },
    #[doc = "WebTransport draft-15 `WT_STREAMS_BLOCKED` uni (`0x190b4d44`) capsule received on an active WebTransport session."]
    WebTransportStreamsBlockedUni {
        #[doc = "WebTransport session stream ID."]
        session_id: u64,
        #[doc = "Unidirectional stream limit reported by peer."]
        limit: u64,
    },
    #[doc = "Registered opt-in HTTP/3 extension frame received on a Control, Request, or Push stream."]
    ExtensionFrame {
        #[doc = "Raw extension frame type identifier."]
        frame_type: u64,
        #[doc = "Stream ID on which the frame arrived."]
        stream_id: u64,
        #[doc = "Zero-copy frame payload slice."]
        payload: &'a [u8],
    },
    #[doc = "Registered custom HTTP/3 unidirectional stream opened by the peer."]
    ExtensionUniStreamOpen {
        #[doc = "Unidirectional QUIC stream ID."]
        stream_id: u64,
        #[doc = "Registered custom unidirectional stream type identifier."]
        stream_type: u64,
    },
    #[doc = "Payload chunk or `FIN` received on a registered custom HTTP/3 unidirectional stream."]
    ExtensionUniStreamData {
        #[doc = "Unidirectional QUIC stream ID."]
        stream_id: u64,
        #[doc = "Registered custom unidirectional stream type identifier."]
        stream_type: u64,
        #[doc = "Zero-copy stream payload slice."]
        data: &'a [u8],
        #[doc = "Whether the stream carried `FIN`."]
        fin: bool,
    },
    #[doc = "Unknown / GREASE extension frame ignored per RFC 9114 §7.2.8."]
    Ignored {
        #[doc = "Raw frame type identifier."]
        frame_type: u64,
        #[doc = "Stream ID on which the frame arrived."]
        stream_id: u64,
    },
}

impl H3Event<'_> {
    #[doc = "Returns the associated QUIC stream ID for stream-scoped events, or `None` for connection-level events."]
    #[inline]
    pub const fn stream_id(&self) -> Option<u64> {
        match *self {
            Self::PushPromise { stream_id, .. }
            | Self::PushHeaders { stream_id, .. }
            | Self::PushData { stream_id, .. }
            | Self::PushTrailers { stream_id, .. }
            | Self::WebTransportUniData { stream_id, .. }
            | Self::WebTransportBidiData { stream_id, .. }
            | Self::Datagram { stream_id, .. }
            | Self::RequestHeaders { stream_id, .. }
            | Self::InformationalResponse { stream_id, .. }
            | Self::Response { stream_id, .. }
            | Self::HeadersBlocked { stream_id }
            | Self::Trailers { stream_id }
            | Self::Data { stream_id, .. }
            | Self::StreamReset { stream_id, .. }
            | Self::StreamStopSending { stream_id, .. }
            | Self::Capsule { stream_id, .. }
            | Self::ExtensionFrame { stream_id, .. }
            | Self::ExtensionUniStreamOpen { stream_id, .. }
            | Self::ExtensionUniStreamData { stream_id, .. }
            | Self::Ignored { stream_id, .. } => Some(stream_id),
            Self::WebTransportSessionClose { session_id, .. }
            | Self::WebTransportSessionDrain { session_id }
            | Self::WebTransportMaxData { session_id, .. }
            | Self::WebTransportMaxStreamsBidi { session_id, .. }
            | Self::WebTransportMaxStreamsUni { session_id, .. }
            | Self::WebTransportDataBlocked { session_id, .. }
            | Self::WebTransportStreamsBlockedBidi { session_id, .. }
            | Self::WebTransportStreamsBlockedUni { session_id, .. } => Some(session_id),
            Self::Settings(_) | Self::GoAway { .. } | Self::CancelPush { .. } | Self::MaxPushId { .. } | Self::Origin { .. } | Self::PriorityUpdate { .. } => None,
        }
    }
    #[doc = "Returns `true` if this event carried stream `FIN` (`END_STREAM`)."]
    #[inline]
    pub const fn is_fin(&self) -> bool {
        match *self {
            Self::PushHeaders { fin, .. }
            | Self::PushData { fin, .. }
            | Self::WebTransportUniData { fin, .. }
            | Self::WebTransportBidiData { fin, .. }
            | Self::ExtensionUniStreamData { fin, .. }
            | Self::RequestHeaders { fin, .. }
            | Self::Response { fin, .. }
            | Self::Data { fin, .. } => fin,
            _ => false,
        }
    }
    #[doc = "Alias for [`Self::is_fin`] matching `marbhttp-h2`'s `end_stream` terminology."]
    #[inline]
    pub const fn is_end_stream(&self) -> bool {
        self.is_fin()
    }
}

macro_rules! define_encode_hdr_methods {
    ($($doc:literal => $(@fused $fused:tt)? $(@push $push:tt)? $fn_name:ident / $chk_name:ident($arg:ident: $ty:ty, $is_trl:expr, $iter:expr, $enc_m:ident);)*) => {
        $(#[doc = $doc] #[inline(always)] pub fn $fn_name<S: ByteSink + ?Sized>(&mut self, stream_id: u64, $arg: $ty, out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> { self.$chk_name(stream_id, $arg, 0, false, &mut as_dyn_sink(out), encoder_stream_out.map(|v| v as &mut dyn ByteSink)).map(|(w, _, _, _)| w) }
        pub(crate) fn $chk_name(&mut self, stream_id: u64, $arg: $ty, body_len: usize, fin: bool, out: &mut dyn ByteSink, encoder_stream_out: Option<&mut dyn ByteSink>) -> OutboundHdrResult {
            self.ensure_open()?; define_encode_hdr_methods!(@guard self, stream_id $(, $push)?);
            let track_prio = !$is_trl && self.config.role == H3Role::Server && (stream_id & 0x03) == 0;
            define_encode_hdr_methods!(@body self, stream_id, $arg, $is_trl, $iter, $enc_m, body_len, fin, track_prio, out, encoder_stream_out $(, $fused)?)
        })*
    };
    (@guard $self:ident, $sid:ident) => { bail_if!($sid > MAX_VARINT || ($sid & 0x03) != 0x00, H3Error::IdError); };
    (@guard $self:ident, $sid:ident, push) => { bail_if!($self.config.role != H3Role::Server, H3Error::FrameUnexpected); bail_if!($sid > MAX_VARINT || ($sid & 0x03) != 0x03, H3Error::IdError); };
    (@body $self:ident, $sid:ident, $arg:ident, $is_trl:expr, $iter:expr, $enc_m:ident, $bl:ident, $fin:ident, $tp:ident, $out:ident, $enc_out:ident) => {
        $self.encode_headers_modes_fused($sid, $arg, ($is_trl, $bl, $fin, $tp), $out, $enc_out)
    };
    (@body $self:ident, $sid:ident, $arg:ident, $is_trl:expr, $iter:expr, $enc_m:ident, $bl:ident, $fin:ident, $tp:ident, $out:ident, $enc_out:ident, fused) => {
        $self.encode_headers_fused($sid, $arg, 0, ($is_trl, $bl, $fin, $tp), $out, $enc_out)
    };
}

const WT_BIDI_IN_FIN: u64 = 1u64 << 62;
const WT_BIDI_OUT_FIN: u64 = 1u64 << 63;
const NO_ID: u64 = u64::MAX;
const FAST_CFG_SERVER: u8 = 1;
const FAST_HAS_GOAWAY: u8 = 2;
const FAST_HAS_EXT: u8 = 4;
const FAST_HAS_STREAK: u8 = 8;
const FAST_HAS_EXT_CONNECT: u8 = 16;
const FAST_REMOTE_SETTINGS_RECV: u8 = 32;
const FAST_HAS_QLOG: u8 = 64;
const FAST_H3_DATAGRAM: u8 = 128;
#[inline(always)]
pub(crate) const fn id_opt(v: u64) -> Option<u64> {
    if v == NO_ID {
        None
    } else {
        Some(v)
    }
}
#[inline(always)]
const fn outbound_mode(is_trailers: bool, is_client_req: bool) -> OutboundMode {
    if is_trailers {
        OutboundMode::Trailers
    } else if is_client_req {
        OutboundMode::Request
    } else {
        OutboundMode::Response
    }
}
#[inline]
pub(crate) fn push_decoder_inst_bounded(inst: QpackDecoderInstruction, out: &mut CursorBuf, max_buf: usize) -> bool {
    let mut tmp = [0u8; 16];
    let Ok(n) = encode_decoder_instruction_into(inst, &mut SliceSink::new(&mut tmp)) else {
        return false;
    };
    if out.len().saturating_add(n) > max_buf {
        return false;
    }
    out.compact_for(n, max_buf);
    out.extend_from_slice(&tmp[..n]);
    true
}

type OutboundHdrOk = (usize, Option<u64>, bool, Option<H3Priority>);
type OutboundHdrResult = Result<OutboundHdrOk, H3Error>;

#[derive(Clone, Copy, Debug, Default)]
struct OutboundChecked<'a> {
    method: Option<RequestMethod>,
    expected_body: Option<u64>,
    is_info: bool,
    is_2xx: bool,
    is_get_or_head: bool,
    protocol: Option<&'a [u8]>,
    has_capsule_hdr: bool,
    merged_prio: Option<H3Priority>,
}

#[doc = "RFC 9114 HTTP/3 connection engine (server or client) integrating [`QuicLifecycle`], QPACK, `marbhttp-header-secure`, RFC 9218 priorities, and `content-length` / `max_body` enforcement."]
#[derive(Clone, Debug)]
pub struct H3Connection {
    fast_flags: u8,
    lifecycle: QuicLifecycle,
    control_frame_streak: u32,
    max_received_stream_id_plus1: u64,
    stats: HotStats,
    streams: StreamRegistry,
    scratch: QpackScratch,
    qpack: QpackDecoder,
    config: H3Config,
    local_goaway_id: u64,
    ext: Option<Box<ExtConnState>>,
    encoder: Option<Box<QpackEncoder>>,
    control_stream_id: u64,
    qpack_encoder_stream_id: u64,
    qpack_decoder_stream_id: u64,
    peer_settings: PeerSettings,
    peer_goaway_id: u64,
}
const _: () = assert!(core::mem::size_of::<H3Connection>() <= 960);
impl Default for H3Connection {
    #[inline]
    fn default() -> Self {
        Self::new(H3Config::new())
    }
}

impl H3Connection {
    #[inline(never)]
    fn with_lifecycle(mut config: H3Config, lifecycle: QuicLifecycle, seed: u64) -> Self {
        (
            config.max_field_section_size,
            config.qpack_max_table_capacity,
            config.qpack_blocked_streams,
            config.webtransport_max_sessions,
            config.wt_max_sessions,
            config.wt_initial_max_data,
            config.wt_initial_max_streams_uni,
            config.wt_initial_max_streams_bidi,
            config.max_frame_payload_size,
        ) = (
            clamp_varint_usize(config.max_field_section_size),
            clamp_varint_usize(config.qpack_max_table_capacity),
            clamp_varint_u64(config.qpack_blocked_streams),
            clamp_varint_u64(config.webtransport_max_sessions),
            clamp_varint_u64(config.wt_max_sessions),
            clamp_varint_u64(config.wt_initial_max_data),
            clamp_varint_u64(config.wt_initial_max_streams_uni),
            clamp_varint_u64(config.wt_initial_max_streams_bidi),
            clamp_varint_usize(config.max_frame_payload_size),
        );
        let allow_ext_connect = config.enable_connect_protocol;
        config.header_security = config.header_security.with_allow_extended_connect(allow_ext_connect);
        let fast_flags = if config.role == H3Role::Server && config.qpack_blocked_streams == 0 && config.max_concurrent_streams > 0 && config.max_field_section_size >= crate::qpack::FAST_STATIC_MIN_BUDGET {
            FAST_CFG_SERVER
        } else {
            0
        } | if config.enable_h3_datagram { FAST_H3_DATAGRAM } else { 0 };
        let qpack = QpackDecoder::with_seed(config.qpack_max_table_capacity, config.qpack_blocked_streams, seed);
        let max_bb = qpack.max_blocked_bytes().min(config.max_total_buffered_bytes);
        let qpack = qpack.with_max_blocked_bytes(max_bb);
        Self {
            fast_flags,
            qpack,
            encoder: None,
            scratch: QpackScratch::new(),
            lifecycle,
            config,
            control_stream_id: NO_ID,
            qpack_encoder_stream_id: NO_ID,
            qpack_decoder_stream_id: NO_ID,
            peer_settings: PeerSettings::default(),
            peer_goaway_id: NO_ID,
            local_goaway_id: NO_ID,
            max_received_stream_id_plus1: 0,
            control_frame_streak: 0,
            streams: StreamRegistry::with_seed(seed),
            ext: None,
            stats: HotStats::default(),
        }
    }
    #[doc = "Creates a new [`H3Connection`] starting at [`EncryptionLevel::Initial`]."]
    pub fn new(config: H3Config) -> Self {
        Self::with_lifecycle(config, QuicLifecycle::new(config.zero_rtt_policy), crate::default_hash_seed())
    }
    #[doc = "Creates a new [`H3Connection`] whose QUIC handshake is already confirmed at `1-RTT`."]
    #[inline]
    pub fn new_established(config: H3Config) -> Self {
        Self::with_lifecycle(config, QuicLifecycle::established(config.zero_rtt_policy), crate::default_hash_seed())
    }
    #[doc = "Creates a new [`H3Connection`] with an explicit QPACK hash `seed` starting at [`EncryptionLevel::Initial`]."]
    pub fn with_seed(config: H3Config, seed: u64) -> Self {
        Self::with_lifecycle(config, QuicLifecycle::new(config.zero_rtt_policy), seed)
    }
    #[doc = "Creates a new `1-RTT` established [`H3Connection`] with an explicit QPACK hash `seed`."]
    #[inline]
    pub fn with_seed_established(config: H3Config, seed: u64) -> Self {
        Self::with_lifecycle(config, QuicLifecycle::established(config.zero_rtt_policy), seed)
    }
    #[doc = "Creates a new client-role [`H3Connection`] starting at [`EncryptionLevel::Initial`]."]
    pub fn new_client(config: H3Config) -> Self {
        Self::new(config.with_role(H3Role::Client))
    }
    #[doc = "Creates a new client-role [`H3Connection`] already confirmed at `1-RTT`."]
    #[inline]
    pub fn new_client_established(config: H3Config) -> Self {
        Self::new_established(config.with_role(H3Role::Client))
    }
    #[doc = "Creates a new client-role [`H3Connection`] with an explicit QPACK hash `seed` starting at [`EncryptionLevel::Initial`]."]
    pub fn new_client_with_seed(config: H3Config, seed: u64) -> Self {
        Self::with_seed(config.with_role(H3Role::Client), seed)
    }
    #[doc = "Creates a new client-role `1-RTT` established [`H3Connection`] with an explicit QPACK hash `seed`."]
    #[inline]
    pub fn new_client_with_seed_established(config: H3Config, seed: u64) -> Self {
        Self::with_seed_established(config.with_role(H3Role::Client), seed)
    }
    #[doc = "Creates a new [`H3Connection`] with an explicit [`H3Role`] (matching `marbhttp-h2`'s `H2Connection::with_role`)."]
    pub fn with_role(config: H3Config, role: H3Role) -> Self {
        Self::new(config.with_role(role))
    }
    #[doc = "Creates a new `1-RTT` established [`H3Connection`] with an explicit [`H3Role`]."]
    #[inline]
    pub fn with_role_established(config: H3Config, role: H3Role) -> Self {
        Self::new_established(config.with_role(role))
    }

    #[doc = "Returns the active [`H3Config`]."]
    #[inline]
    pub const fn config(&self) -> &H3Config {
        &self.config
    }
    #[doc = "Returns the endpoint [`H3Role`] (`Server` or `Client`)."]
    #[inline]
    pub const fn role(&self) -> H3Role {
        self.config.role
    }
    #[doc = "Returns a shared reference to the [`QuicLifecycle`] state machine."]
    #[inline]
    pub const fn lifecycle(&self) -> &QuicLifecycle {
        &self.lifecycle
    }
    #[doc = "Returns a shared reference to the [`QpackDecoder`]."]
    #[inline]
    pub const fn qpack(&self) -> &QpackDecoder {
        &self.qpack
    }
    #[doc = "Returns a shared reference to the [`QpackEncoder`]."]
    #[inline]
    pub fn encoder(&self) -> &QpackEncoder {
        self.encoder.as_deref().unwrap_or(&crate::qpack_enc::EMPTY_STATIC_ENCODER)
    }
    #[cold]
    #[inline(never)]
    fn alloc_encoder_box(config: &H3Config, peer_settings: PeerSettings, seed: u64, metadata_cap: usize) -> Box<QpackEncoder> {
        let mut enc = Box::new(QpackEncoder::with_seed(0, true, seed));
        enc.set_max_blocked_streams(peer_settings.qpack_blocked_streams);
        let peer_cap = usize::try_from(peer_settings.qpack_max_table_capacity).unwrap_or(usize::MAX);
        enc.set_max_table_capacity(peer_cap.min(config.qpack_max_table_capacity), None);
        enc.set_peer_max_table_capacity(peer_cap);
        enc.set_max_tracked_sections(metadata_cap);
        enc
    }
    #[inline(always)]
    pub(crate) fn transport_bidi(&self) -> Option<&crate::conn_state::TransportBidiState> {
        self.streams.transport()
    }
    #[inline(always)]
    pub(crate) fn transport_bidi_mut(&mut self) -> &mut crate::conn_state::TransportBidiState {
        self.streams.transport_mut()
    }
    #[inline(always)]
    pub(crate) fn transport_bidi_opt_mut(&mut self) -> Option<&mut crate::conn_state::TransportBidiState> {
        self.streams.transport_opt_mut()
    }
    #[inline(always)]
    pub(crate) fn take_transport_bidi(&mut self) -> Option<Box<crate::conn_state::TransportBidiState>> {
        self.streams.take_transport()
    }
    #[inline(always)]
    pub(crate) fn restore_transport_bidi(&mut self, tb: Box<crate::conn_state::TransportBidiState>) {
        self.streams.restore_transport(tb);
    }
    #[doc = "Returns peer-advertised [`PeerSettings`]."]
    #[inline]
    pub const fn peer_settings(&self) -> PeerSettings {
        self.peer_settings
    }
    #[doc = "Alias for [`Self::peer_settings`] matching `marbhttp-h2`'s `remote_*` naming."]
    #[inline]
    pub const fn remote_settings(&self) -> PeerSettings {
        self.peer_settings
    }
    #[doc = "Returns `true` if the local endpoint advertises RFC 9220 `SETTINGS_ENABLE_CONNECT_PROTOCOL`."]
    #[inline]
    pub const fn local_enable_connect_protocol(&self) -> bool {
        self.config.enable_connect_protocol
    }
    #[doc = "Returns `true` if the peer advertised RFC 9220 `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`."]
    #[inline]
    pub const fn peer_enable_connect_protocol(&self) -> bool {
        self.peer_settings.enable_connect_protocol
    }
    #[doc = "Alias for [`Self::peer_enable_connect_protocol`] matching `marbhttp-h2`'s `remote_*` naming."]
    #[inline]
    pub const fn remote_enable_connect_protocol(&self) -> bool {
        self.peer_enable_connect_protocol()
    }
    #[doc = "Returns `true` if the local endpoint advertises RFC 9297 `SETTINGS_H3_DATAGRAM`."]
    #[inline]
    pub const fn local_h3_datagram(&self) -> bool {
        self.config.enable_h3_datagram
    }
    #[doc = "Returns `true` if the peer advertised RFC 9297 `SETTINGS_H3_DATAGRAM = 1`."]
    #[inline]
    pub const fn peer_h3_datagram(&self) -> bool {
        self.peer_settings.h3_datagram
    }
    #[doc = "Alias for [`Self::peer_h3_datagram`] matching `marbhttp-h2`'s `remote_*` naming."]
    #[inline]
    pub const fn remote_h3_datagram(&self) -> bool {
        self.peer_h3_datagram()
    }
    #[doc = "Returns `true` if RFC 9297 HTTP/3 Datagrams are negotiated by both endpoints."]
    #[inline]
    pub const fn h3_datagram_enabled(&self) -> bool {
        self.config.enable_h3_datagram && self.peer_settings.h3_datagram
    }
    #[doc = "Returns `true` if the local endpoint advertises WebTransport (legacy or draft-15)."]
    #[inline]
    pub const fn local_enable_webtransport(&self) -> bool {
        self.config.enable_webtransport || self.config.webtransport_max_sessions > 0 || self.config.wt_enabled || self.config.wt_max_sessions > 0
    }
    #[doc = "Returns `true` if the peer advertised WebTransport (legacy or draft-15)."]
    #[inline]
    pub const fn peer_enable_webtransport(&self) -> bool {
        self.peer_settings.enable_webtransport || self.peer_settings.webtransport_max_sessions > 0 || self.peer_settings.wt_enabled || self.peer_settings.wt_max_sessions > 0
    }
    #[doc = "Alias for [`Self::peer_enable_webtransport`] matching `marbhttp-h2`'s `remote_*` naming."]
    #[inline]
    pub const fn remote_enable_webtransport(&self) -> bool {
        self.peer_enable_webtransport()
    }
    #[doc = "Returns the local `SETTINGS_WEBTRANSPORT_MAX_SESSIONS` value."]
    #[inline]
    pub const fn local_webtransport_max_sessions(&self) -> u64 {
        self.config.webtransport_max_sessions
    }
    #[doc = "Returns the peer `SETTINGS_WEBTRANSPORT_MAX_SESSIONS` value."]
    #[inline]
    pub const fn peer_webtransport_max_sessions(&self) -> u64 {
        self.peer_settings.webtransport_max_sessions
    }
    #[doc = "Alias for [`Self::peer_webtransport_max_sessions`] matching `marbhttp-h2`'s `remote_*` naming."]
    #[inline]
    pub const fn remote_webtransport_max_sessions(&self) -> u64 {
        self.peer_webtransport_max_sessions()
    }
    #[doc = "Returns `true` if WebTransport over HTTP/3 is negotiated by both endpoints."]
    #[inline]
    pub const fn webtransport_enabled(&self) -> bool {
        self.local_enable_webtransport() && self.peer_enable_webtransport()
    }
    #[doc = "Returns the local draft-15 `SETTINGS_WT_MAX_SESSIONS` value."]
    #[inline]
    pub const fn local_wt_max_sessions(&self) -> u64 {
        self.config.wt_max_sessions
    }
    #[doc = "Returns the peer draft-15 `SETTINGS_WT_MAX_SESSIONS` value."]
    #[inline]
    pub const fn peer_wt_max_sessions(&self) -> u64 {
        self.peer_settings.wt_max_sessions
    }
    #[doc = "Alias for [`Self::peer_wt_max_sessions`] matching `marbhttp-h2`'s `remote_*` naming."]
    #[inline]
    pub const fn remote_wt_max_sessions(&self) -> u64 {
        self.peer_wt_max_sessions()
    }
    #[doc = "Returns the local draft-15 `SETTINGS_WT_INITIAL_MAX_DATA` value."]
    #[inline]
    pub const fn local_wt_initial_max_data(&self) -> u64 {
        self.config.wt_initial_max_data
    }
    #[doc = "Returns the peer draft-15 `SETTINGS_WT_INITIAL_MAX_DATA` value."]
    #[inline]
    pub const fn peer_wt_initial_max_data(&self) -> u64 {
        self.peer_settings.wt_initial_max_data
    }
    #[doc = "Alias for [`Self::peer_wt_initial_max_data`] matching `marbhttp-h2`'s `remote_*` naming."]
    #[inline]
    pub const fn remote_wt_initial_max_data(&self) -> u64 {
        self.peer_wt_initial_max_data()
    }
    #[doc = "Returns the local draft-15 `SETTINGS_WT_INITIAL_MAX_STREAMS_UNI` value."]
    #[inline]
    pub const fn local_wt_initial_max_streams_uni(&self) -> u64 {
        self.config.wt_initial_max_streams_uni
    }
    #[doc = "Returns the peer draft-15 `SETTINGS_WT_INITIAL_MAX_STREAMS_UNI` value."]
    #[inline]
    pub const fn peer_wt_initial_max_streams_uni(&self) -> u64 {
        self.peer_settings.wt_initial_max_streams_uni
    }
    #[doc = "Alias for [`Self::peer_wt_initial_max_streams_uni`] matching `marbhttp-h2`'s `remote_*` naming."]
    #[inline]
    pub const fn remote_wt_initial_max_streams_uni(&self) -> u64 {
        self.peer_wt_initial_max_streams_uni()
    }
    #[doc = "Returns the local draft-15 `SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI` value."]
    #[inline]
    pub const fn local_wt_initial_max_streams_bidi(&self) -> u64 {
        self.config.wt_initial_max_streams_bidi
    }
    #[doc = "Returns the peer draft-15 `SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI` value."]
    #[inline]
    pub const fn peer_wt_initial_max_streams_bidi(&self) -> u64 {
        self.peer_settings.wt_initial_max_streams_bidi
    }
    #[doc = "Alias for [`Self::peer_wt_initial_max_streams_bidi`] matching `marbhttp-h2`'s `remote_*` naming."]
    #[inline]
    pub const fn remote_wt_initial_max_streams_bidi(&self) -> u64 {
        self.peer_wt_initial_max_streams_bidi()
    }
    #[doc = "Returns `true` if the peer's initial `SETTINGS` frame has been received."]
    #[inline]
    pub const fn remote_settings_received(&self) -> bool {
        (self.fast_flags & FAST_REMOTE_SETTINGS_RECV) != 0
    }
    #[doc = "Alias for [`Self::remote_settings_received`] matching `marbhttp-h2`'s `H2Connection::peer_settings_received`."]
    #[inline]
    pub const fn peer_settings_received(&self) -> bool {
        self.remote_settings_received()
    }
    #[doc = "Returns the registered peer Control stream ID, if opened."]
    #[inline]
    pub const fn control_stream_id(&self) -> Option<u64> {
        id_opt(self.control_stream_id)
    }
    #[doc = "Returns the registered peer QPACK encoder stream ID, if opened."]
    #[inline]
    pub const fn qpack_encoder_stream_id(&self) -> Option<u64> {
        id_opt(self.qpack_encoder_stream_id)
    }
    #[doc = "Returns the registered peer QPACK decoder stream ID, if opened."]
    #[inline]
    pub const fn qpack_decoder_stream_id(&self) -> Option<u64> {
        id_opt(self.qpack_decoder_stream_id)
    }
    #[doc = "Returns the last `GOAWAY` ID received from the peer, if any."]
    #[inline]
    pub const fn peer_goaway_id(&self) -> Option<u64> {
        id_opt(self.peer_goaway_id)
    }
    #[doc = "Alias for [`Self::peer_goaway_id`] matching `marbhttp-h2` naming."]
    #[inline]
    pub const fn remote_goaway_id(&self) -> Option<u64> {
        id_opt(self.peer_goaway_id)
    }
    #[doc = "Returns the last `GOAWAY` ID sent by this endpoint, if any."]
    #[inline]
    pub const fn local_goaway_id(&self) -> Option<u64> {
        id_opt(self.local_goaway_id)
    }
    #[doc = "Returns `true` if a `GOAWAY` frame has been received from the peer (graceful shutdown / draining in progress)."]
    #[inline]
    pub const fn is_peer_draining(&self) -> bool {
        self.peer_goaway_id != NO_ID
    }
    #[doc = "Classifies a client-initiated request stream's RFC 9114 §5.2 processing disposition relative to the peer's last `GOAWAY` frame in O(1).\n\nReturns [`GoAwayStreamDisposition::Active`] when no `GOAWAY` has been received, when this endpoint is a server (where peer `GOAWAY` carries a push ID rather than a request stream ID), or when `stream_id` is not a valid client-initiated bidirectional stream ID."]
    #[inline]
    pub const fn stream_goaway_disposition(&self, stream_id: u64) -> GoAwayStreamDisposition {
        if !matches!(self.config.role, H3Role::Client) || self.peer_goaway_id == NO_ID || (stream_id & 0x03) != 0 || stream_id > MAX_VARINT {
            return GoAwayStreamDisposition::Active;
        }
        if stream_id >= self.peer_goaway_id {
            GoAwayStreamDisposition::GuaranteedUnprocessed
        } else {
            GoAwayStreamDisposition::MayHaveBeenProcessed
        }
    }
    #[doc = "Returns `true` if RFC 9114 §5.2 guarantees that the peer has not processed `stream_id` (i.e. [`Self::stream_goaway_disposition`] is [`GoAwayStreamDisposition::GuaranteedUnprocessed`])."]
    #[inline]
    pub const fn is_stream_unprocessed_by_peer(&self, stream_id: u64) -> bool {
        matches!(self.stream_goaway_disposition(stream_id), GoAwayStreamDisposition::GuaranteedUnprocessed)
    }
    #[doc = "Returns `true` if the underlying QUIC connection is closed."]
    #[inline]
    pub const fn is_closed(&self) -> bool {
        self.lifecycle.is_closed()
    }
    #[doc = "Returns the highest client-initiated bidirectional stream ID accepted so far, if any."]
    #[inline]
    pub const fn max_received_stream_id(&self) -> Option<u64> {
        self.max_received_stream_id_plus1.checked_sub(1)
    }
    #[doc = "Computes the RFC 9114 §5.2 Phase-2 `GOAWAY` stream ID (`0` if no requests received, else `max_received_stream_id + 4`)."]
    #[inline]
    pub const fn next_goaway_stream_id(&self) -> u64 {
        match self.max_received_stream_id_plus1 {
            0 => 0,
            n if n > MAX_CLIENT_BIDI_STREAM_ID => MAX_CLIENT_BIDI_STREAM_ID,
            n => n + 3,
        }
    }
    #[doc = "Returns the reusable [`QpackScratch`] containing the most recently decoded header block."]
    #[inline]
    pub const fn header_scratch(&self) -> &QpackScratch {
        &self.scratch
    }
    #[doc = "Returns remembered 0-RTT [`PeerSettings`], if restored via [`Self::restore_zero_rtt_settings`]."]
    #[inline]
    pub fn zero_rtt_peer_settings(&self) -> Option<PeerSettings> {
        self.ext.as_deref().and_then(|e| e.zero_rtt_peer_settings)
    }
    #[doc = "Returns the number of currently active bidirectional request streams."]
    #[inline]
    pub fn active_stream_count(&self) -> usize {
        self.streams.active_count()
    }
    #[doc = "Returns `true` after a final graceful `GOAWAY` has been sent and all active bidirectional, push, and WebTransport streams/sessions have drained (matching `marbhttp-h2`'s `H2Connection::is_drained`)."]
    #[inline]
    pub fn is_drained(&self) -> bool {
        self.local_goaway_id != NO_ID
            && self.local_goaway_id < if self.config.role == H3Role::Server { MAX_CLIENT_BIDI_STREAM_ID } else { MAX_VARINT }
            && self.streams.is_idle()
            && self.qpack.blocked_stream_count() == 0
            && self.ext.as_deref().is_none_or(|e| {
                e.push_streams.is_empty() && e.wt_session_states.is_empty() && e.wt_uni_streams.is_empty() && e.wt_out_uni_streams.is_empty() && e.wt_bidi_streams.is_empty() && e.ext_uni_streams.is_empty()
            })
    }
    #[doc = "Returns the highest server push ID received via `PUSH_PROMISE` or push stream binding so far, if any."]
    #[inline]
    pub fn max_received_push_id(&self) -> Option<u64> {
        self.ext.as_deref().and_then(|e| e.max_received_push_id_plus1.checked_sub(1))
    }
    #[doc = "Computes the RFC 9114 §5.2 Phase-2 client `GOAWAY` push ID (`0` if no pushes received, else `max_received_push_id + 1`, clamped to `MAX_VARINT`)."]
    #[inline]
    pub fn next_goaway_push_id(&self) -> u64 {
        self.ext.as_deref().map_or(0, |e| e.max_received_push_id_plus1.min(MAX_VARINT))
    }
    #[doc = "Returns `true` if `session_id` is currently an active WebTransport session marked as draining."]
    #[inline]
    pub fn is_webtransport_session_draining(&self, session_id: u64) -> bool {
        self.ext.as_deref().is_some_and(|e| e.wt_has_state(session_id, WT_ST_DRAINING))
    }
    #[doc = "Returns the O(1) draft-15 [`WtFlowControlState`] for an active WebTransport `session_id`, if tracked."]
    #[inline]
    pub fn webtransport_flow_control(&self, session_id: u64) -> Option<WtFlowControlState> {
        self.ext.as_deref().and_then(|e| e.wt_flow_control.get(session_id).copied())
    }
    #[doc = "Returns `true` if `stream_id` is currently tracked as an active bidirectional stream."]
    #[inline]
    pub fn has_active_stream(&self, stream_id: u64) -> bool {
        self.streams.has_active(stream_id)
    }
    #[doc = "Returns `true` if `stream_id` currently has a QPACK-blocked header block."]
    #[inline]
    pub fn is_stream_blocked(&self, stream_id: u64) -> bool {
        self.qpack.is_stream_blocked(stream_id)
    }
    #[inline(always)]
    pub(crate) fn has_non_default_priorities(&self) -> bool {
        self.streams.has_slow_priorities()
    }
    #[doc = "Returns the effective RFC 9218 [`H3Priority`] for `stream_id` (defaulting to [`H3Priority::DEFAULT`])."]
    #[inline(always)]
    pub fn stream_priority(&self, stream_id: u64) -> H3Priority {
        self.streams.stream_priority(stream_id)
    }
    #[doc = "Returns the effective RFC 9218 [`H3Priority`] for server push `push_id` (defaulting to [`H3Priority::DEFAULT`])."]
    #[inline]
    pub fn push_priority(&self, push_id: u64) -> H3Priority {
        self.ext.as_deref().map_or(H3Priority::DEFAULT, |e| e.push_priorities.get_or(push_id, H3Priority::DEFAULT))
    }
    #[doc = "Returns the peer-advertised `MAX_PUSH_ID`, if received."]
    #[inline]
    pub fn peer_max_push_id(&self) -> Option<u64> {
        self.ext.as_deref().and_then(|e| e.peer_max_push_id)
    }
    #[doc = "Alias for [`Self::peer_max_push_id`] matching `marbhttp-h2`'s `remote_*` naming."]
    #[inline]
    pub fn remote_max_push_id(&self) -> Option<u64> {
        self.peer_max_push_id()
    }
    #[doc = "Returns the locally sent `MAX_PUSH_ID`, if any."]
    #[inline]
    pub fn local_max_push_id(&self) -> Option<u64> {
        self.ext.as_deref().and_then(|e| e.local_max_push_id)
    }
    #[doc = "Returns `true` if `session_id` is currently an active WebTransport session."]
    #[inline]
    pub fn is_webtransport_session(&self, session_id: u64) -> bool {
        self.ext.as_deref().is_some_and(|e| e.wt_has_state(session_id, WT_ST_ACTIVE))
    }
    #[doc = "Returns the number of currently active WebTransport sessions."]
    #[inline]
    pub fn active_webtransport_session_count(&self) -> usize {
        self.ext.as_deref().map_or(0, ExtConnState::wt_active_count)
    }
    #[doc = "Returns the aggregate partial capsule bytes currently buffered across all Extended CONNECT and WebTransport streams."]
    #[inline]
    pub fn capsule_buffered_bytes(&self) -> usize {
        self.ext.as_deref().map_or(0, |e| e.capsule_buffered_bytes)
    }
    #[doc = "Returns the bound WebTransport session ID for unidirectional `stream_id`, if any."]
    #[inline]
    pub fn webtransport_uni_session(&self, stream_id: u64) -> Option<u64> {
        self.ext.as_deref().and_then(|e| e.wt_uni_streams.get(stream_id).copied().filter(|&s| e.wt_has_state(s, WT_ST_ACTIVE)))
    }
    #[doc = "Returns the bound WebTransport session ID for bidirectional `stream_id`, if any."]
    #[inline]
    pub fn webtransport_bidi_session(&self, stream_id: u64) -> Option<u64> {
        self.ext.as_deref().and_then(|e| e.wt_bidi_streams.get(stream_id).map(|&v| v & MAX_VARINT).filter(|&s| e.wt_has_state(s, WT_ST_ACTIVE)))
    }
    #[doc = "Returns the bound push ID for unidirectional push `stream_id`, if any."]
    #[inline]
    pub fn push_stream_id(&self, stream_id: u64) -> Option<u64> {
        self.ext.as_deref().and_then(|e| e.push_streams.get(stream_id).map(|s| s.push_id))
    }
    #[doc = "Returns the total number of out-of-order push IDs currently retained across promised, cancelled, and opened push-ID sets."]
    #[inline]
    pub fn tracked_push_id_count(&self) -> usize {
        self.ext.as_deref().map_or(0, |e| e.promised_pushes.len() + e.cancelled_pushes.len() + e.opened_push_ids.len())
    }
    #[doc = "Returns the configured custom outbound HTTP/3 `SETTINGS` parameters."]
    #[inline]
    pub fn custom_settings(&self) -> &[H3Setting] {
        self.ext.as_deref().map_or(&[], |e| &e.custom_settings)
    }
    #[doc = "Returns unknown/raw `SETTINGS` parameters received from the peer (bounded to 64 entries)."]
    #[inline]
    pub fn peer_unknown_settings(&self) -> &[H3Setting] {
        self.ext.as_deref().map_or(&[], |e| &e.unknown_peer_settings)
    }
    #[doc = "Alias for [`Self::peer_unknown_settings`] matching `marbhttp-h2`'s `remote_*` naming."]
    #[inline]
    pub fn remote_unknown_settings(&self) -> &[H3Setting] {
        self.peer_unknown_settings()
    }
    #[inline(always)]
    pub(crate) const fn has_ext(&self) -> bool {
        (self.fast_flags & FAST_HAS_EXT) != 0
    }
    #[doc = "Returns `true` if `stream_id` is currently an active Extended CONNECT stream (including WebTransport sessions)."]
    #[inline]
    pub fn is_extended_connect_stream(&self, stream_id: u64) -> bool {
        (self.fast_flags & FAST_HAS_EXT_CONNECT) != 0 && (self.is_webtransport_session(stream_id) || self.streams.get(stream_id).is_some_and(RequestStreamState::is_ext_connect))
    }
    #[inline(always)]
    pub(crate) fn ext_connect_capsule_flags(&self, stream_id: u64) -> (bool, bool) {
        if (self.fast_flags & FAST_HAS_EXT_CONNECT) == 0 {
            return (false, false);
        }
        self.ext_connect_capsule_flags_cold(stream_id)
    }
    #[cold]
    #[inline(never)]
    fn ext_connect_capsule_flags_cold(&self, stream_id: u64) -> (bool, bool) {
        let is_wt = self.is_webtransport_session(stream_id);
        (is_wt || self.streams.get(stream_id).is_some_and(RequestStreamState::is_ext_connect), is_wt)
    }
    #[inline]
    pub(crate) fn is_connect_stream(&self, stream_id: u64) -> bool {
        self.is_webtransport_session(stream_id) || self.streams.get(stream_id).is_some_and(RequestStreamState::is_connect_tunnel) || self.streams.request_method(stream_id) == RequestMethod::Connect
    }
    pub(crate) fn validate_outbound_capsule(&self, stream_id: u64, capsule: &Capsule<'_>, require_ext_connect: bool) -> Result<(), H3Error> {
        let allowed = if require_ext_connect { self.is_extended_connect_stream(stream_id) } else { self.is_connect_stream(stream_id) };
        bail_if!(!allowed, H3Error::FrameUnexpected);
        bail_if!(
            self.is_webtransport_session(stream_id) && matches!(*capsule, Capsule::Unknown { capsule_type: crate::frame::CAPSULE_TYPE_WT_MAX_STREAM_DATA_H2 | crate::frame::CAPSULE_TYPE_WT_STREAM_DATA_BLOCKED_H2, .. }),
            H3Error::CapsuleError
        );
        Ok(())
    }
    pub(crate) fn validate_outbound_datagram(&self, stream_id: u64, payload_len: usize, max_quic_dgram: Option<usize>) -> Result<usize, H3Error> {
        bail_if!(!self.h3_datagram_enabled(), H3Error::SettingsError);
        bail_if!(stream_id > MAX_VARINT || (stream_id & 0x03) != 0x00, H3Error::IdError);
        bail_if!(!self.is_active_datagram_stream(stream_id), H3Error::RequestRejected);
        let qid_len = crate::varint::varint_len(stream_id >> 2).ok_or(H3Error::IdError)?;
        if let Some(max_dg) = max_quic_dgram {
            bail_if!(qid_len.saturating_add(payload_len) > max_dg, H3Error::FrameTooLarge);
        }
        Ok(qid_len)
    }
    pub(crate) fn commit_outbound_capsule(&mut self, stream_id: u64, capsule: &Capsule<'_>) -> bool {
        match *capsule {
            Capsule::DrainWebTransportSession => {
                self.drain_webtransport_session(stream_id);
                false
            }
            Capsule::CloseWebTransportSession { .. } => {
                self.close_webtransport_session(stream_id);
                true
            }
            Capsule::WtMaxData { max_data } => {
                self.update_wt_local_max(stream_id, WtFcMetric::Data, max_data);
                false
            }
            Capsule::WtMaxStreamsBidi { max_streams } => {
                self.update_wt_local_max(stream_id, WtFcMetric::Bidi, max_streams);
                false
            }
            Capsule::WtMaxStreamsUni { max_streams } => {
                self.update_wt_local_max(stream_id, WtFcMetric::Uni, max_streams);
                false
            }
            _ => false,
        }
    }
    #[inline]
    pub(crate) fn has_wt_bidi_stream(&self, stream_id: u64) -> bool {
        self.ext.as_deref().is_some_and(|e| e.wt_bidi_streams.contains_key(stream_id))
    }
    #[inline]
    pub(crate) fn webtransport_bidi_outbound_session(&self, stream_id: u64) -> Option<u64> {
        self.ext.as_deref().and_then(|e| e.wt_bidi_streams.get(stream_id).filter(|&&v| (v & WT_BIDI_OUT_FIN) == 0).map(|&v| v & MAX_VARINT).filter(|&s| e.wt_has_state(s, WT_ST_ACTIVE)))
    }
    #[inline]
    pub(crate) fn can_register_wt_bidi_stream(&self, stream_id: u64) -> Result<(), H3Error> {
        if let Some(e) = self.ext.as_deref() {
            bail_if!(e.wt_bidi_streams.contains_key(stream_id), H3Error::IdError);
            bail_if!(e.wt_bidi_streams.len() >= self.metadata_cap(), H3Error::MaxConcurrentStreamsExceeded);
        }
        Ok(())
    }
    #[inline]
    pub(crate) fn register_wt_bidi_stream(&mut self, stream_id: u64, session_id: u64) {
        let ext = self.ext_mut();
        ext.wt_bidi_streams.insert(stream_id, session_id);
        ext.add_wt_child(session_id, stream_id);
    }
    #[inline]
    pub(crate) fn register_wt_out_uni_stream(&mut self, stream_id: u64, session_id: u64) {
        let ext = self.ext_mut();
        ext.wt_out_uni_streams.insert(stream_id, session_id);
        ext.add_wt_child(session_id, stream_id);
    }
    #[inline]
    pub(crate) fn unregister_wt_out_uni_stream(&mut self, stream_id: u64) {
        if let Some(ext) = self.ext.as_deref_mut()
            && let Some(sess) = ext.wt_out_uni_streams.remove(stream_id)
        {
            ext.remove_wt_child(sess, stream_id);
        }
    }
    #[inline]
    pub(crate) fn for_each_wt_session_child(&mut self, session_id: u64, f: impl FnMut(u64)) {
        if let Some(ext) = self.ext.as_deref_mut() {
            ext.for_each_wt_child(session_id, f);
        }
    }
    #[inline(always)]
    pub(crate) fn has_aborted_wt_children(&self) -> bool {
        (self.fast_flags & FAST_HAS_EXT) != 0 && self.ext.as_deref().is_some_and(|e| !e.wt_aborted_children.is_empty())
    }
    #[inline]
    pub(crate) fn take_aborted_wt_children(&mut self, dst: &mut Vec<(u64, bool, bool)>) {
        if let Some(ext) = self.ext.as_deref_mut()
            && !ext.wt_aborted_children.is_empty()
        {
            dst.append(&mut ext.wt_aborted_children);
        }
    }
    #[inline]
    pub(crate) fn take_cancelled_push_stream(&mut self) -> Option<u64> {
        self.ext.as_deref_mut().and_then(|e| e.cancelled_push_stream.take())
    }
    #[inline]
    pub(crate) fn is_push_cancelled(&self, push_id: u64) -> bool {
        self.ext.as_deref().is_some_and(|e| e.cancelled_pushes.contains(push_id))
    }
    #[inline]
    pub(crate) fn push_method(&self, push_id: u64) -> RequestMethod {
        self.ext.as_deref().map_or(RequestMethod::Other, |e| e.push_methods.get_or(push_id, RequestMethod::Other))
    }
    #[inline]
    pub(crate) fn clear_push_method(&mut self, push_id: u64) {
        if let Some(ext) = self.ext.as_deref_mut() {
            ext.push_methods.remove(push_id);
        }
    }
    #[inline]
    pub(crate) fn clear_request_method(&mut self, stream_id: u64) {
        self.streams.clear_request_method(stream_id);
    }
    #[inline]
    pub(crate) fn register_push_stream_method(&mut self, stream_id: u64, push_id: u64) {
        let m = self.push_method(push_id);
        if m != RequestMethod::Other {
            self.register_request_method(stream_id, m);
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn mark_wt_bidi_fin(&mut self, stream_id: u64, is_out: bool) {
        if let Some(ext) = self.ext.as_deref_mut()
            && let Some(v) = ext.wt_bidi_streams.get_mut(stream_id)
        {
            *v |= if is_out { WT_BIDI_OUT_FIN } else { WT_BIDI_IN_FIN };
            if (*v & (WT_BIDI_IN_FIN | WT_BIDI_OUT_FIN)) == (WT_BIDI_IN_FIN | WT_BIDI_OUT_FIN) {
                let sess = *v & MAX_VARINT;
                ext.wt_bidi_streams.remove(stream_id);
                ext.remove_wt_child(sess, stream_id);
            }
        }
    }
    #[cfg(feature = "quinn")]
    #[cold]
    #[inline(never)]
    pub(crate) fn release_wt_bidi_stream(&mut self, stream_id: u64) {
        if let Some(ext) = self.ext.as_deref_mut()
            && let Some(v) = ext.wt_bidi_streams.remove(stream_id)
        {
            ext.remove_wt_child(v & MAX_VARINT, stream_id);
        }
    }
    #[doc = "Adds a custom outbound HTTP/3 `SETTINGS` parameter (bounded to 16 entries, rejecting reserved/known/duplicate IDs)."]
    pub fn add_custom_setting(&mut self, id: u64, value: u64) -> Result<(), H3Error> {
        bail_if!(id > MAX_VARINT || value > MAX_VARINT, H3Error::VarIntOverflow);
        let sid = H3SettingId::from_u64(id)?;
        bail_if!(!matches!(sid, H3SettingId::Unknown(_)), H3Error::SettingsError);
        let cs = &mut self.ext_mut().custom_settings;
        bail_if!(cs.len() >= 16 || cs.iter().any(|s| s.id == sid), H3Error::SettingsError);
        cs.push(H3Setting { id: sid, value });
        Ok(())
    }
    #[inline]
    fn validate_extension_frame_type(frame_type: u64) -> Result<(), H3Error> {
        bail_if!(frame_type > MAX_VARINT, H3Error::VarIntOverflow);
        bail_if!(frame_type == crate::frame::BIDI_STREAM_WEBTRANSPORT, H3Error::FrameUnexpected);
        let ft = H3FrameType::from_u64(frame_type)?;
        bail_if!(!matches!(ft, H3FrameType::Unknown(_)), H3Error::FrameUnexpected);
        Ok(())
    }
    #[doc = "Registers an HTTP/3 extension frame type to be delivered as [`H3Event::ExtensionFrame`] instead of [`H3Event::Ignored`].\n\nRejects values exceeding `MAX_VARINT`, RFC 9114 reserved HTTP/2 frame types (`0x02`, `0x06`, `0x08`, `0x09`), the WebTransport bidirectional stream signal (`0x41`), and built-in HTTP/3 frame types. Bounded to 64 registered types."]
    pub fn register_extension_frame_type(&mut self, frame_type: u64) -> Result<(), H3Error> {
        Self::validate_extension_frame_type(frame_type)?;
        let set = &mut self.ext_mut().extension_frame_types;
        if !set.contains(frame_type) {
            bail_if!(set.len() >= 64, H3Error::ControlFrameLimitExceeded);
            set.insert(frame_type);
        }
        Ok(())
    }
    #[doc = "Unregisters a previously registered HTTP/3 extension frame type so future frames revert to [`H3Event::Ignored`]."]
    #[inline]
    pub fn unregister_extension_frame_type(&mut self, frame_type: u64) {
        if let Some(ext) = self.ext.as_deref_mut() {
            ext.extension_frame_types.remove(frame_type);
        }
    }
    #[doc = "Returns `true` if `frame_type` is currently registered for [`H3Event::ExtensionFrame`] delivery."]
    #[inline]
    pub fn is_extension_frame_type_registered(&self, frame_type: u64) -> bool {
        (self.fast_flags & FAST_HAS_EXT) != 0 && self.ext.as_deref().is_some_and(|e| e.extension_frame_types.contains(frame_type))
    }
    #[inline]
    fn unknown_frame_event<'a>(&mut self, frame_type: u64, stream_id: u64, payload: &'a [u8]) -> H3Event<'a> {
        if self.is_extension_frame_type_registered(frame_type) {
            self.ext_mut().cold_stats.extension_frames_recv += 1;
            H3Event::ExtensionFrame { frame_type, stream_id, payload }
        } else {
            H3Event::Ignored { frame_type, stream_id }
        }
    }
    #[inline]
    pub(crate) fn validate_extension_uni_stream_type(stream_type: u64) -> Result<(), H3Error> {
        bail_if!(stream_type > MAX_VARINT, H3Error::VarIntOverflow);
        bail_if!(stream_type <= 0x03 || stream_type == crate::frame::UNI_STREAM_WEBTRANSPORT || UniStreamType::is_grease(stream_type), H3Error::StreamCreationError);
        Ok(())
    }
    #[doc = "Registers a custom HTTP/3 unidirectional stream type for [`H3Event::ExtensionUniStreamOpen`] and [`H3Event::ExtensionUniStreamData`] delivery.\n\nRejects values exceeding `MAX_VARINT`, standard HTTP/3 unidirectional stream types (`0x00..=0x03`), WebTransport (`0x54`), and RFC 9114 §6.2.3 GREASE values (`0x1f * N + 0x21`). Bounded to 64 registered types."]
    pub fn register_extension_uni_stream_type(&mut self, stream_type: u64) -> Result<(), H3Error> {
        Self::validate_extension_uni_stream_type(stream_type)?;
        let set = &mut self.ext_mut().extension_uni_stream_types;
        if !set.contains(stream_type) {
            bail_if!(set.len() >= 64, H3Error::ControlFrameLimitExceeded);
            set.insert(stream_type);
        }
        Ok(())
    }
    #[doc = "Unregisters a previously registered custom HTTP/3 unidirectional stream type, returning `true` if it was present."]
    #[inline]
    pub fn unregister_extension_uni_stream_type(&mut self, stream_type: u64) -> bool {
        self.ext.as_deref_mut().is_some_and(|ext| ext.extension_uni_stream_types.remove(stream_type))
    }
    #[doc = "Returns `true` if `stream_type` is currently registered as a custom HTTP/3 unidirectional stream type."]
    #[inline]
    pub fn is_extension_uni_stream_type_registered(&self, stream_type: u64) -> bool {
        (self.fast_flags & FAST_HAS_EXT) != 0 && self.ext.as_deref().is_some_and(|e| e.extension_uni_stream_types.contains(stream_type))
    }
    #[doc = "Returns the registered custom unidirectional stream type bound to inbound `stream_id`, if any."]
    #[inline]
    pub fn extension_uni_stream_type(&self, stream_id: u64) -> Option<u64> {
        self.ext.as_deref().and_then(|e| e.ext_uni_streams.get(stream_id).copied())
    }
    #[doc = "Encodes a validated custom HTTP/3 unidirectional stream type VarInt header into `out`, rejecting standard (`0x00..=0x03`), WebTransport (`0x54`), GREASE, and overflow values."]
    #[inline]
    pub fn encode_extension_uni_stream_header<S: ByteSink + ?Sized>(&self, stream_type: u64, out: &mut S) -> Result<usize, H3Error> {
        self.ensure_app_data()?;
        Self::validate_extension_uni_stream_type(stream_type)?;
        encode_varint_vec(stream_type, out)
    }
    #[doc = "Delivers payload bytes and/or `FIN` for a peer-initiated registered custom unidirectional stream, releasing stream tracking on `FIN`."]
    pub fn feed_extension_uni_stream<'a>(&mut self, stream_id: u64, data: &'a [u8], fin: bool) -> Result<H3Event<'a>, H3Error> {
        self.ensure_app_data()?;
        let Some(stream_type) = self.extension_uni_stream_type(stream_id) else {
            return Err(H3Error::IdError);
        };
        if fin && let Some(ext) = self.ext.as_deref_mut() {
            ext.ext_uni_streams.remove(stream_id);
        }
        Ok(H3Event::ExtensionUniStreamData { stream_id, stream_type, data, fin })
    }
    #[inline(always)]
    pub(crate) fn ext_uni_stream_count(&self) -> usize {
        self.ext.as_deref().map_or(0, |e| e.ext_uni_streams.len())
    }
    #[inline(always)]
    pub(crate) fn check_peer_uni_stream_id(&self, stream_id: u64) -> Result<(), H3Error> {
        self.check_peer_stream_id(stream_id, true)
    }
    #[cold]
    #[inline(never)]
    fn add_stat_hi_cold(&mut self, slot: u8, hi_delta: u32) {
        let hi = &mut self.ext_mut().cold_stats.hot_hi[(slot as usize) & 7];
        *hi = hi.wrapping_add(hi_delta);
    }
    #[inline(always)]
    fn add_stat_u64(&mut self, slot: u8, delta: u64) {
        let s = (slot as usize) & 7;
        let (lo, carry) = self.stats.0[s].overflowing_add(delta as u32);
        self.stats.0[s] = lo;
        let hi_delta = (delta >> 32) + u64::from(carry);
        if hi_delta != 0 {
            self.add_stat_hi_cold(slot, hi_delta as u32);
        }
    }
    #[inline(always)]
    fn inc_stat_1(&mut self, slot: u8) {
        let s = (slot as usize) & 7;
        let (lo, carry) = self.stats.0[s].overflowing_add(1);
        self.stats.0[s] = lo;
        if carry {
            self.add_stat_hi_cold(slot, 1);
        }
    }
    #[cold]
    #[inline(never)]
    fn add_stat_hi_pair_cold(&mut self, c_frames: bool, c_streams: bool, stream_slot: u8, byte_slot: u8, byte_hi: u32) {
        let hi = &mut self.ext_mut().cold_stats.hot_hi;
        if c_frames {
            hi[1] = hi[1].wrapping_add(1);
        }
        if c_streams {
            hi[(stream_slot as usize) & 7] = hi[(stream_slot as usize) & 7].wrapping_add(1);
        }
        if byte_hi != 0 {
            hi[(byte_slot as usize) & 7] = hi[(byte_slot as usize) & 7].wrapping_add(byte_hi);
        }
    }
    #[inline(always)]
    fn record_fast_rx_stats<const STREAM_SLOT: usize, const BYTE_SLOT: usize>(&mut self, bytes: usize) {
        let f = self.stats.0[1].wrapping_add(1);
        self.stats.0[1] = f;
        let s = self.stats.0[STREAM_SLOT].wrapping_add(1);
        self.stats.0[STREAM_SLOT] = s;
        let (b, c3) = self.stats.0[BYTE_SLOT].overflowing_add(bytes as u32);
        self.stats.0[BYTE_SLOT] = b;
        if (f == 0) | (s == 0) | c3 | (bytes > u32::MAX as usize) {
            let byte_hi = ((bytes as u64) >> 32) + u64::from(c3);
            self.add_stat_hi_pair_cold(f == 0, s == 0, STREAM_SLOT as u8, BYTE_SLOT as u8, byte_hi as u32);
        }
    }
    #[inline(always)]
    fn add_stat_bytes(&mut self, slot: u8, len: usize) {
        self.add_stat_u64(slot, len as u64);
    }
    #[doc = "Returns a compact O(1) [`H3ConnectionStats`] snapshot of frames, bytes, QPACK streams, active/opened/closed streams, extensions, and errors."]
    #[inline]
    pub fn stats(&self) -> H3ConnectionStats {
        let hot = self.stats.0;
        let cold = self.ext.as_deref().map_or_else(Default::default, |e| e.cold_stats);
        let combine = |i: usize| (u64::from(cold.hot_hi[i]) << 32) | u64::from(hot[i]);
        H3ConnectionStats {
            frames_sent: combine(0),
            frames_recv: combine(1),
            headers_bytes_sent: combine(2),
            headers_bytes_recv: combine(3),
            data_bytes_sent: combine(4),
            data_bytes_recv: combine(5),
            qpack_encoder_bytes_sent: cold.qpack_encoder_bytes_sent,
            qpack_encoder_bytes_recv: cold.qpack_encoder_bytes_recv,
            qpack_decoder_bytes_sent: cold.qpack_decoder_bytes_sent,
            qpack_decoder_bytes_recv: cold.qpack_decoder_bytes_recv,
            active_streams: self.streams.active_count(),
            streams_opened: combine(6),
            streams_closed: combine(7),
            extension_frames_sent: cold.extension_frames_sent,
            extension_frames_recv: cold.extension_frames_recv,
            extension_uni_streams_opened: cold.extension_uni_streams_opened,
            errors: cold.errors,
        }
    }
    #[doc = "Attaches or clears an opt-in structured [`H3QlogObserver`] for IETF `http3-16` qlog event emission (zero hot-path overhead when `None`)."]
    pub fn set_qlog_observer(&mut self, observer: Option<Arc<dyn H3QlogObserver>>) {
        match observer {
            Some(obs) => {
                self.ext_mut().qlog = Some(QlogHook(obs));
                self.fast_flags |= FAST_HAS_QLOG;
            }
            None => {
                self.fast_flags &= !FAST_HAS_QLOG;
                if let Some(ext) = self.ext.as_deref_mut() {
                    ext.qlog = None;
                }
            }
        }
    }
    #[doc = "Returns `true` if an [`H3QlogObserver`] is currently attached."]
    #[inline(always)]
    pub const fn has_qlog_observer(&self) -> bool {
        (self.fast_flags & FAST_HAS_QLOG) != 0
    }
    #[inline(always)]
    pub(crate) fn emit_qlog(&self, event: H3QlogEvent) {
        if (self.fast_flags & FAST_HAS_QLOG) != 0 {
            self.emit_qlog_cold(event);
        }
    }
    #[cold]
    #[inline(never)]
    fn emit_qlog_cold(&self, event: H3QlogEvent) {
        if let Some(hook) = self.ext.as_deref().and_then(|e| e.qlog.as_ref()) {
            hook.0.on_event(event);
        }
    }
    #[cold]
    #[inline(never)]
    fn emit_qlog_frame_cold(&self, created: bool, stream_id: u64, frame_type: u64, length: u64) {
        let ev = if created { H3QlogEvent::FrameCreated { stream_id, frame_type, length } } else { H3QlogEvent::FrameParsed { stream_id, frame_type, length } };
        self.emit_qlog_cold(ev);
    }
    #[inline(always)]
    fn emit_qlog_frame(&self, created: bool, stream_id: u64, frame_type: u64, length: u64) {
        if (self.fast_flags & FAST_HAS_QLOG) != 0 {
            self.emit_qlog_frame_cold(created, stream_id, frame_type, length);
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn record_error(&mut self, err: H3Error, stream_id: Option<u64>) {
        if err != H3Error::Incomplete {
            self.ext_mut().cold_stats.errors += 1;
            self.emit_qlog(H3QlogEvent::Error { code: err.h3_error_code(), stream_id });
        }
    }
    #[inline(always)]
    pub(crate) fn note_data_sent_fast(&mut self, payload_len: usize) {
        self.inc_stat_1(0);
        self.add_stat_bytes(4, payload_len);
    }
    #[inline(always)]
    pub(crate) fn note_data_sent(&mut self, stream_id: u64, payload_len: usize) {
        self.note_data_sent_fast(payload_len);
        self.emit_qlog_frame(true, stream_id, 0x00, payload_len as u64);
    }
    #[inline(always)]
    pub(crate) fn note_control_frame_sent(&mut self, stream_id: u64, frame_type: u64, payload_len: u64) {
        self.inc_stat_1(0);
        self.emit_qlog_frame(true, stream_id, frame_type, payload_len);
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn note_extension_frame_sent(&mut self, stream_id: u64, frame_type: u64, payload_len: usize) {
        self.inc_stat_1(0);
        self.ext_mut().cold_stats.extension_frames_sent += 1;
        self.emit_qlog_frame(true, stream_id, frame_type, payload_len as u64);
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn note_local_uni_stream_opened(&mut self, stream_id: u64, stream_type: u64, is_extension: bool) {
        if is_extension {
            self.ext_mut().cold_stats.extension_uni_streams_opened += 1;
        }
        self.emit_qlog(H3QlogEvent::StreamTypeSet { owner: H3QlogOwner::Local, stream_id, stream_type });
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn note_local_settings_sent(&mut self, control_stream_id: u64, settings_payload_len: u64) {
        self.inc_stat_1(0);
        self.emit_qlog(H3QlogEvent::ParametersSet {
            owner: H3QlogOwner::Local,
            max_field_section_size: Some(self.config.max_field_section_size as u64),
            qpack_max_table_capacity: self.config.qpack_max_table_capacity as u64,
            qpack_blocked_streams: self.config.qpack_blocked_streams,
            enable_connect_protocol: self.config.enable_connect_protocol,
            h3_datagram: self.config.enable_h3_datagram,
        });
        self.emit_qlog(H3QlogEvent::FrameCreated { stream_id: control_stream_id, frame_type: 0x04, length: settings_payload_len });
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn note_qpack_stream_sent(&mut self, is_encoder: bool, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let ext = self.ext_mut();
        if is_encoder {
            ext.cold_stats.qpack_encoder_bytes_sent += bytes as u64;
        } else {
            ext.cold_stats.qpack_decoder_bytes_sent += bytes as u64;
        }
        if self.has_qlog_observer() {
            let (ic, krc) = if is_encoder {
                let enc = self.encoder();
                (enc.dynamic_table().insert_count(), enc.known_received_count())
            } else {
                (self.qpack.dynamic_table().insert_count(), self.qpack.acknowledged_insert_count())
            };
            self.emit_qlog_cold(H3QlogEvent::QpackStreamStateUpdated { owner: H3QlogOwner::Local, is_encoder, bytes, insert_count: ic, known_received_count: krc });
        }
    }
    #[doc = "Encodes a validated HTTP/3 extension frame into `out`, rejecting RFC 9114 reserved HTTP/2 frame types, built-in HTTP/3 frame types, and payloads exceeding `max_frame_payload_size`."]
    #[inline(always)]
    pub fn encode_extension_frame<S: ByteSink + ?Sized>(&self, frame_type: u64, payload: &[u8], out: &mut S) -> Result<usize, H3Error> {
        self.encode_extension_frame_dyn(frame_type, payload, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn encode_extension_frame_dyn(&self, frame_type: u64, payload: &[u8], out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        self.ensure_app_data()?;
        Self::validate_extension_frame_type(frame_type)?;
        bail_if!(payload.len() > self.config.max_frame_payload_size, H3Error::FrameTooLarge);
        encode_h3_frame(&H3Frame::Unknown { frame_type, payload }, out)
    }
    #[doc = "Looks up any known or unknown peer `SETTINGS` parameter value by raw wire identifier."]
    #[inline]
    pub fn peer_setting(&self, id: u64) -> Option<u64> {
        if !self.remote_settings_received() {
            return None;
        }
        match H3SettingId::from_u64(id).ok()? {
            H3SettingId::QpackMaxTableCapacity => Some(self.peer_settings.qpack_max_table_capacity),
            H3SettingId::MaxFieldSectionSize => self.peer_settings.max_field_section_size,
            H3SettingId::QpackBlockedStreams => Some(self.peer_settings.qpack_blocked_streams),
            H3SettingId::EnableConnectProtocol => Some(u64::from(self.peer_settings.enable_connect_protocol)),
            H3SettingId::H3Datagram => Some(u64::from(self.peer_settings.h3_datagram)),
            H3SettingId::EnableWebTransport => Some(u64::from(self.peer_settings.enable_webtransport)),
            H3SettingId::WebTransportMaxSessions => Some(self.peer_settings.webtransport_max_sessions),
            H3SettingId::WtEnabled => Some(u64::from(self.peer_settings.wt_enabled)),
            H3SettingId::WtMaxSessions => Some(self.peer_settings.wt_max_sessions),
            H3SettingId::WtInitialMaxData => Some(self.peer_settings.wt_initial_max_data),
            H3SettingId::WtInitialMaxStreamsUni => Some(self.peer_settings.wt_initial_max_streams_uni),
            H3SettingId::WtInitialMaxStreamsBidi => Some(self.peer_settings.wt_initial_max_streams_bidi),
            H3SettingId::Unknown(raw) => self.peer_unknown_settings().iter().find(|s| s.id.as_u64() == raw).map(|s| s.value),
        }
    }
    #[doc = "Alias for [`Self::peer_setting`] matching `marbhttp-h2`'s `remote_*` naming."]
    #[inline]
    pub fn remote_setting(&self, id: u64) -> Option<u64> {
        self.peer_setting(id)
    }
    #[doc = "Notifies the connection that a peer unidirectional stream was closed or reset, returning [`H3Error::ClosedCriticalStream`] for critical streams."]
    #[inline]
    pub fn close_uni_stream(&self, stream_id: u64) -> Result<(), H3Error> {
        bail_if!(stream_id > MAX_VARINT, H3Error::IdError);
        bail_if!(stream_id == self.control_stream_id || stream_id == self.qpack_encoder_stream_id || stream_id == self.qpack_decoder_stream_id, H3Error::ClosedCriticalStream);
        Ok(())
    }
    #[inline]
    fn ensure_open(&self) -> Result<(), H3Error> {
        if self.lifecycle.is_closed() {
            Err(H3Error::ConnectionClosed)
        } else {
            Ok(())
        }
    }
    #[cold]
    #[inline(never)]
    fn ensure_app_data_slow(&self) -> Result<EncryptionLevel, H3Error> {
        self.ensure_open()?;
        self.lifecycle.app_data_level().ok_or(H3Error::InvalidEncryptionState)
    }
    #[inline(always)]
    pub(crate) fn ensure_app_data(&self) -> Result<EncryptionLevel, H3Error> {
        if self.lifecycle.is_one_rtt_open() {
            return Ok(EncryptionLevel::OneRtt);
        }
        self.ensure_app_data_slow()
    }
    #[inline]
    pub(crate) fn metadata_cap(&self) -> usize {
        (self.config.max_concurrent_streams as usize).saturating_mul(2).max(64)
    }
    #[inline]
    pub(crate) fn max_decoder_buf(&self) -> usize {
        self.config.qpack_max_table_capacity.max(4096).saturating_mul(2).saturating_add(16).min(self.config.max_total_buffered_bytes)
    }
    #[inline]
    pub(crate) fn has_decoder_stream_bytes(&self) -> bool {
        (self.fast_flags & FAST_HAS_EXT) != 0 && self.ext.as_deref().is_some_and(|e| !e.decoder_stream_out.is_empty())
    }
    #[inline]
    pub(crate) fn decoder_stream_out_slice(&self) -> &[u8] {
        self.ext.as_deref().map_or(&[], |e| e.decoder_stream_out.as_slice())
    }
    #[inline]
    fn push_decoder_inst(&mut self, inst: QpackDecoderInstruction) -> bool {
        let cap = self.max_decoder_buf();
        push_decoder_inst_bounded(inst, &mut self.ext_mut().decoder_stream_out, cap)
    }
    #[doc = "Returns a mutable reference to the [`QuicLifecycle`] state machine."]
    #[inline]
    pub fn lifecycle_mut(&mut self) -> &mut QuicLifecycle {
        &mut self.lifecycle
    }
    #[doc = "Returns a mutable reference to the [`QpackEncoder`]."]
    #[inline]
    pub fn encoder_mut(&mut self) -> &mut QpackEncoder {
        let (cfg, peer, seed, cap) = (&self.config, self.peer_settings, self.streams.hash_seed(), self.metadata_cap());
        self.encoder.get_or_insert_with(|| Self::alloc_encoder_box(cfg, peer, seed, cap))
    }
    #[doc = "Registers the originating [`RequestMethod`] for client-role response framing (e.g. `HEAD` or `CONNECT`)."]
    #[inline]
    pub fn register_request_method(&mut self, stream_id: u64, method: RequestMethod) {
        if stream_id > MAX_VARINT {
            return;
        }
        let cap = self.metadata_cap();
        self.streams.register_request_method(stream_id, method, cap);
    }
    #[doc = "Emits an RFC 9204 §4.4.3 `InsertCountIncrement` instruction into the outgoing QPACK decoder stream buffer if unacknowledged inserts exist."]
    #[inline]
    pub fn emit_qpack_insert_count_increment(&mut self) -> u64 {
        let (ic, ack) = (self.qpack.dynamic_table().insert_count(), self.qpack.acknowledged_insert_count());
        if ic <= ack {
            return 0;
        }
        let mut tmp = [0u8; 16];
        let mut sink = SliceSink::new(&mut tmp);
        let max_buf = self.max_decoder_buf();
        let cur_len = self.ext.as_deref().map_or(0, |e| e.decoder_stream_out.len());
        if let Ok(n) = encode_decoder_instruction_into(QpackDecoderInstruction::InsertCountIncrement(ic - ack), &mut sink)
            && cur_len.saturating_add(n) <= max_buf
        {
            let seed = self.streams.hash_seed();
            self.fast_flags |= FAST_HAS_EXT;
            let ext = self.ext.get_or_insert_with(|| ExtConnState::alloc_boxed(seed));
            ext.decoder_stream_out.compact_for(n, max_buf);
            self.qpack.emit_insert_count_increment(ext.decoder_stream_out.vec_mut())
        } else {
            0
        }
    }
    #[doc = "Returns queued outgoing QPACK decoder stream instruction bytes (e.g. `SectionAck`)."]
    #[inline]
    pub fn take_decoder_stream_bytes(&mut self) -> Vec<u8> {
        self.ext.as_deref_mut().map_or_else(Vec::new, |e| e.decoder_stream_out.take_vec())
    }
    #[inline]
    pub(crate) fn consume_decoder_stream_bytes(&mut self, n: usize) {
        if let Some(ext) = self.ext.as_deref_mut() {
            ext.decoder_stream_out.consume(n);
        }
    }
    #[doc = "Feeds QPACK encoder stream bytes (`0x02`) into the internal [`QpackDecoder`]."]
    #[inline]
    pub fn feed_qpack_encoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> {
        self.ensure_app_data()?;
        match self.qpack.feed_encoder_stream(buf) {
            Ok(n) => {
                if n > 0 {
                    self.ext_mut().cold_stats.qpack_encoder_bytes_recv += n as u64;
                    if self.has_qlog_observer() {
                        let (ic, krc) = (self.qpack.dynamic_table().insert_count(), self.qpack.acknowledged_insert_count());
                        self.emit_qlog_cold(H3QlogEvent::QpackStreamStateUpdated { owner: H3QlogOwner::Remote, is_encoder: true, bytes: n, insert_count: ic, known_received_count: krc });
                    }
                }
                Ok(n)
            }
            Err(e) => {
                self.record_error(e, id_opt(self.qpack_encoder_stream_id));
                Err(e)
            }
        }
    }
    #[doc = "Feeds QPACK decoder stream bytes (`0x03`), enforcing RFC 9204 §4.4 semantic checks and updating [`QpackEncoder`] KRC and references."]
    #[inline]
    pub fn feed_qpack_decoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> {
        self.ensure_app_data()?;
        if buf.is_empty() {
            return Ok(0);
        }
        match self.encoder_mut().feed_decoder_stream(buf) {
            Ok(n) => {
                if n > 0 {
                    self.ext_mut().cold_stats.qpack_decoder_bytes_recv += n as u64;
                    if self.has_qlog_observer() {
                        let enc = self.encoder();
                        let (ic, krc) = (enc.dynamic_table().insert_count(), enc.known_received_count());
                        self.emit_qlog_cold(H3QlogEvent::QpackStreamStateUpdated { owner: H3QlogOwner::Remote, is_encoder: false, bytes: n, insert_count: ic, known_received_count: krc });
                    }
                }
                Ok(n)
            }
            Err(e) => {
                self.record_error(e, id_opt(self.qpack_decoder_stream_id));
                Err(e)
            }
        }
    }
    #[doc = "Signals stream `FIN` on a bidirectional stream without an accompanying frame payload."]
    #[inline]
    pub fn finish_request_stream(&mut self, stream_id: u64) -> Result<(), H3Error> {
        self.ensure_open()?;
        bail_if!(stream_id > MAX_VARINT || (stream_id & 0x03) != 0x00, H3Error::IdError);
        if self.qpack.is_stream_blocked(stream_id) || self.streams.has_blocked(stream_id) {
            return self.streams.finish_stream(stream_id, self.config.role, true);
        }
        let was_active = self.streams.has_active(stream_id);
        let capsule_reader = if self.ext.is_some() { self.take_capsule_reader(stream_id) } else { None };
        let res = self.streams.finish_stream(stream_id, self.config.role, false);
        if was_active {
            self.inc_stat_1(7);
        }
        if self.ext.is_some() {
            self.cleanup_ext_stream_cold(stream_id);
        }
        res?;
        if let Some(reader) = capsule_reader {
            reader.finish().map_err(|_| H3Error::CapsuleError)?;
        }
        Ok(())
    }
    #[doc = "Processes a peer stream reset (`RESET_STREAM`), releasing state and returning [`H3Event::StreamReset`]."]
    #[inline]
    pub fn on_stream_reset(&mut self, stream_id: u64, error_code: H3ErrorCode) -> H3Event<'static> {
        self.reset_request_stream(stream_id);
        H3Event::StreamReset { stream_id, error_code }
    }
    #[doc = "Processes a peer `STOP_SENDING` on a bidirectional stream without tearing down the readable half (or closing the WebTransport session if `stream_id` is a session stream), returning [`H3Event::StreamStopSending`]."]
    #[inline]
    pub fn on_stream_stop_sending(&mut self, stream_id: u64, error_code: H3ErrorCode) -> H3Event<'static> {
        if self.is_webtransport_session(stream_id) {
            self.close_webtransport_session(stream_id);
        }
        self.mark_wt_bidi_fin(stream_id, true);
        H3Event::StreamStopSending { stream_id, error_code }
    }
    #[doc = "Releases state for a reset or aborted bidirectional stream, emitting QPACK `StreamCancellation` if blocked."]
    #[inline]
    pub fn reset_request_stream(&mut self, stream_id: u64) {
        if self.streams.has_active(stream_id) {
            self.inc_stat_1(7);
        }
        if self.streams.abort_stream(stream_id, self.config.role, &mut self.qpack) {
            self.push_decoder_inst(QpackDecoderInstruction::StreamCancellation(stream_id));
        }
        if self.ext.is_some() {
            self.cleanup_ext_stream_cold(stream_id);
            self.clear_active_datagram_stream(stream_id);
        }
    }
    #[doc = "Sets or overrides the RFC 9218 [`H3Priority`] for `stream_id` in O(1), bounded by `metadata_cap()`."]
    #[inline]
    pub fn set_stream_priority(&mut self, stream_id: u64, priority: H3Priority) {
        if stream_id > MAX_VARINT {
            return;
        }
        let cap = self.metadata_cap();
        self.streams.record_priority(stream_id, priority, true, cap, self.qpack.is_stream_blocked(stream_id));
    }
    #[doc = "Releases stored RFC 9218 [`H3Priority`] metadata for `stream_id`."]
    #[inline(always)]
    pub fn clear_stream_priority(&mut self, stream_id: u64) {
        self.streams.clear_priority(stream_id);
    }
    #[doc = "Sets or overrides the RFC 9218 [`H3Priority`] for push `push_id` in bounded connection state."]
    #[inline]
    pub fn set_push_priority(&mut self, push_id: u64, priority: H3Priority) {
        if push_id > MAX_VARINT {
            return;
        }
        let cap = self.metadata_cap();
        self.ext_mut().push_priorities.record(push_id, priority, true, false, cap);
    }
    #[doc = "Releases stored RFC 9218 [`H3Priority`] metadata for push `push_id`."]
    #[inline]
    pub fn clear_push_priority(&mut self, push_id: u64) {
        if let Some(ext) = self.ext.as_deref_mut() {
            ext.push_priorities.remove(push_id);
        }
    }
    #[doc = "Drains the next QPACK-unblocked stream header block (if any), validating it and returning its [`H3Event`]."]
    #[inline]
    pub fn poll_unblocked(&mut self) -> Option<Result<H3Event<'static>, H3Error>> {
        self.poll_unblocked_with_stream().map(|(_, res)| res)
    }
    #[cfg(feature = "quinn")]
    #[inline]
    pub(crate) fn check_data_frame_limit(&self) -> Result<usize, H3Error> {
        self.ensure_open()?;
        Ok(self.config.max_frame_payload_size)
    }
    #[doc = "Encodes `payload` into one or more bounded `DATA` frames (auto-chunked to `max_frame_payload_size`) into any [`ByteSink`]."]
    #[inline]
    pub fn encode_data<S: ByteSink + ?Sized>(&self, payload: &[u8], out: &mut S) -> Result<usize, H3Error> {
        self.ensure_open()?;
        let max = self.config.max_frame_payload_size;
        if payload.len() <= max {
            return encode_h3_frame(&H3Frame::Data { payload }, out);
        }
        Self::encode_data_chunked_dyn(payload, max, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn encode_data_chunked_dyn(payload: &[u8], max: usize, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        bail_if!(max == 0, H3Error::FrameTooLarge);
        crate::write_atomic(out, |out| {
            for chunk in payload.chunks(max) {
                encode_h3_frame(&H3Frame::Data { payload: chunk }, out)?;
            }
            Ok(())
        })
    }
    #[doc = "Alias for [`Self::encode_data`] matching `marbhttp-h2`'s `send_data` naming."]
    #[inline]
    pub fn send_data<S: ByteSink + ?Sized>(&self, payload: &[u8], out: &mut S) -> Result<usize, H3Error> {
        self.encode_data(payload, out)
    }
    #[doc = "Alias for [`Self::encode_priority_update`] matching `marbhttp-h2`'s `send_priority_update` naming."]
    #[inline]
    pub fn send_priority_update<S: ByteSink + ?Sized>(&self, is_push: bool, element_id: u64, priority_field_value: &[u8], out: &mut S) -> Result<usize, H3Error> {
        self.encode_priority_update(is_push, element_id, priority_field_value, out)
    }
    #[doc = "Encodes an RFC 9218 `PRIORITY_UPDATE` frame for a request or push stream into any [`ByteSink`] (client role only)."]
    #[inline(always)]
    pub fn encode_priority_update<S: ByteSink + ?Sized>(&self, is_push: bool, element_id: u64, priority_field_value: &[u8], out: &mut S) -> Result<usize, H3Error> {
        self.encode_priority_update_dyn(is_push, element_id, priority_field_value, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn encode_priority_update_dyn(&self, is_push: bool, element_id: u64, priority_field_value: &[u8], out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        self.ensure_app_data()?;
        bail_if!(self.config.role == H3Role::Server, H3Error::FrameUnexpected);
        bail_if!(!is_push && (element_id & 0x03) != 0, H3Error::IdError);
        encode_h3_frame(&if is_push { H3Frame::PriorityUpdatePush { element_id, priority_field_value } } else { H3Frame::PriorityUpdateRequest { element_id, priority_field_value } }, out)
    }
    #[doc = "Encodes an RFC 9412 `ORIGIN` (`0x0c`) frame advertising `origins` into any [`ByteSink`] (server role only)."]
    #[inline(always)]
    pub fn encode_origin<S: ByteSink + ?Sized>(&self, origins: &[&[u8]], out: &mut S) -> Result<usize, H3Error> {
        self.encode_origin_dyn(origins, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn encode_origin_dyn(&self, origins: &[&[u8]], out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        self.ensure_app_data()?;
        bail_if!(self.config.role != H3Role::Server, H3Error::FrameUnexpected);
        encode_h3_origin(origins, out)
    }
    #[doc = "Alias for [`Self::encode_origin`] matching `marbhttp-h2`'s `H2Connection::send_origin`."]
    #[inline]
    pub fn send_origin<S: ByteSink + ?Sized>(&self, origins: &[&[u8]], out: &mut S) -> Result<usize, H3Error> {
        self.encode_origin(origins, out)
    }
    fn apply_peer_settings(&mut self, settings: PeerSettings) {
        self.peer_settings = settings;
        if self.encoder.is_some() || settings.qpack_blocked_streams != 0 || settings.qpack_max_table_capacity != 0 {
            let max_cap = self.config.qpack_max_table_capacity;
            let enc = self.encoder_mut();
            enc.set_max_blocked_streams(settings.qpack_blocked_streams);
            let peer_cap = usize::try_from(settings.qpack_max_table_capacity).unwrap_or(usize::MAX);
            enc.set_max_table_capacity(peer_cap.min(max_cap), None);
            enc.set_peer_max_table_capacity(peer_cap);
        }
    }
    #[doc = "Restores remembered 0-RTT [`PeerSettings`] prior to receiving the peer's 1-RTT `SETTINGS` frame per RFC 9114 §7.2.4.2."]
    pub fn restore_zero_rtt_settings(&mut self, remembered: PeerSettings) -> Result<(), H3Error> {
        self.ensure_open()?;
        bail_if!(self.remote_settings_received(), H3Error::SettingsError);
        self.ext_mut().zero_rtt_peer_settings = Some(remembered);
        self.apply_peer_settings(remembered);
        Ok(())
    }
    #[doc = "Returns `true` if `stream_id` is an active client-initiated bidirectional stream eligible to carry RFC 9297 HTTP/3 Datagrams."]
    #[inline]
    pub fn is_active_datagram_stream(&self, stream_id: u64) -> bool {
        (stream_id & 0x03) == 0
            && stream_id <= MAX_VARINT
            && (self.streams.has_active(stream_id) || self.is_webtransport_session(stream_id) || self.ext.as_deref().is_some_and(|e| e.active_datagram_streams.contains(stream_id)))
    }
    #[cold]
    #[inline(never)]
    fn note_active_datagram_stream_cold(&mut self, stream_id: u64) {
        if (stream_id & 0x03) == 0 && stream_id <= MAX_VARINT {
            let cap = self.metadata_cap().max(1);
            let set = &mut self.ext_mut().active_datagram_streams;
            if set.len() < cap {
                set.insert(stream_id);
            }
        }
    }
    #[inline]
    pub(crate) fn clear_active_datagram_stream(&mut self, stream_id: u64) {
        if let Some(ext) = self.ext.as_deref_mut() {
            ext.active_datagram_streams.remove(stream_id);
        }
    }
    #[inline]
    pub(crate) fn is_non_wt_request_stream(&self, stream_id: u64) -> bool {
        self.streams.has_active(stream_id) && !self.ext.as_deref().is_some_and(|e| e.wt_has_state(stream_id, WT_ST_ACTIVE | WT_ST_PENDING_CLIENT | WT_ST_PENDING_SERVER))
    }
    #[doc = "Configures the [`crate::webtransport::H3OriginPolicy`] enforced on incoming WebTransport Extended CONNECT requests (defaults to [`crate::webtransport::H3OriginPolicy::SameOrigin`])."]
    #[inline]
    pub fn set_wt_origin_policy(&mut self, policy: crate::webtransport::H3OriginPolicy) {
        self.ext_mut().wt_origin_policy = policy;
    }
    #[doc = "Returns the active [`crate::webtransport::H3OriginPolicy`] enforced on incoming WebTransport Extended CONNECT requests."]
    #[inline]
    pub fn wt_origin_policy(&self) -> &crate::webtransport::H3OriginPolicy {
        static DEFAULT_POLICY: crate::webtransport::H3OriginPolicy = crate::webtransport::H3OriginPolicy::SameOrigin;
        self.ext.as_deref().map_or(&DEFAULT_POLICY, |e| &e.wt_origin_policy)
    }
    #[doc = "Decodes an incoming RFC 9297 HTTP/3 Datagram, returning [`H3Event::Datagram`]."]
    pub fn feed_datagram<'a>(&self, buf: &'a [u8]) -> Result<H3Event<'a>, H3Error> {
        self.ensure_app_data()?;
        bail_if!(!self.h3_datagram_enabled(), H3Error::SettingsError);
        let (stream_id, payload) = decode_h3_datagram(buf)?;
        bail_if!(!self.is_active_datagram_stream(stream_id), H3Error::RequestRejected);
        Ok(H3Event::Datagram { stream_id, payload })
    }
    #[doc = "Records and encodes a graceful `GOAWAY` frame for the local Control stream, enforcing monotonic non-increasing IDs."]
    #[inline(always)]
    pub fn encode_goaway<S: ByteSink + ?Sized>(&mut self, id: u64, out: &mut S) -> Result<usize, H3Error> {
        self.encode_goaway_dyn(id, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn encode_goaway_dyn(&mut self, id: u64, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        self.ensure_app_data()?;
        bail_if!((self.config.role == H3Role::Server && (id & 0x03) != 0) || (self.local_goaway_id != NO_ID && id > self.local_goaway_id), H3Error::IdError);
        let written = encode_h3_frame(&H3Frame::GoAway { id }, out)?;
        self.local_goaway_id = id;
        self.fast_flags |= FAST_HAS_GOAWAY;
        Ok(written)
    }
    #[doc = "Encodes RFC 9114 §5.2 Phase-1 graceful `GOAWAY` (`MAX_CLIENT_BIDI_STREAM_ID` on server, `MAX_VARINT` on client)."]
    pub fn encode_graceful_goaway_initial<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, H3Error> {
        self.encode_goaway(if self.config.role == H3Role::Server { MAX_CLIENT_BIDI_STREAM_ID } else { MAX_VARINT }, out)
    }
    #[doc = "Encodes RFC 9114 §5.2 Phase-2 graceful `GOAWAY` (`next_goaway_stream_id()` on server, `next_goaway_push_id()` on client)."]
    pub fn encode_graceful_goaway_final<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, H3Error> {
        self.encode_goaway(if self.config.role == H3Role::Server { self.next_goaway_stream_id() } else { self.next_goaway_push_id() }, out)
    }
    #[doc = "Alias for [`Self::encode_goaway`] matching `marbhttp-h2`'s `send_goaway` naming."]
    #[inline]
    pub fn send_goaway<S: ByteSink + ?Sized>(&mut self, id: u64, out: &mut S) -> Result<usize, H3Error> {
        self.encode_goaway(id, out)
    }
    #[doc = "Alias for [`Self::encode_graceful_goaway_initial`] matching `marbhttp-h2`'s `begin_graceful_shutdown`."]
    #[inline]
    pub fn begin_graceful_shutdown<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, H3Error> {
        self.encode_graceful_goaway_initial(out)
    }
    #[doc = "Alias for [`Self::encode_graceful_goaway_final`] matching `marbhttp-h2`'s `finish_graceful_shutdown`."]
    #[inline]
    pub fn finish_graceful_shutdown<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, H3Error> {
        self.encode_graceful_goaway_final(out)
    }
    #[doc = "Alias for [`Self::encode_local_control_stream`] matching `marbhttp-h2`'s `send_local_settings`."]
    #[inline]
    pub fn send_local_settings<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, H3Error> {
        self.encode_local_control_stream(out)
    }
    #[doc = "Returns `true` if the most recently decoded request arrived in 0-RTT early data (`level == EncryptionLevel::ZeroRtt`) or carries an RFC 8470 `Early-Data: 1` header."]
    #[inline]
    pub fn is_early_data_request(&self, level: EncryptionLevel) -> bool {
        level == EncryptionLevel::ZeroRtt || crate::quic::has_early_data_header(self.scratch.iter())
    }
    #[doc = "Builds an RFC 8470 [`crate::EarlyDataRequest`] from the most recently decoded request (`head` at `level`), inspecting `Early-Data: 1` and credential headers (`authorization`, `proxy-authorization`, `cookie`)."]
    #[inline]
    pub fn early_data_request<'a>(&'a self, level: EncryptionLevel, head: &H3RequestHead) -> crate::EarlyDataRequest<'a> {
        let method = head.method(&self.scratch);
        let target = head.path(&self.scratch).unwrap_or(b"");
        let has_early_data_header = crate::quic::has_early_data_header(self.scratch.iter());
        let has_credentials = self.scratch.iter().any(|(name, _)| name.eq_ignore_ascii_case(b"authorization") || name.eq_ignore_ascii_case(b"proxy-authorization") || name.eq_ignore_ascii_case(b"cookie"));
        crate::EarlyDataRequest::new(method, target).with_received_in_early_data(level == EncryptionLevel::ZeroRtt).with_has_early_data_header(has_early_data_header).with_has_credentials(has_credentials)
    }
    #[doc = "Evaluates the most recently decoded request (`head` at `level`) against an RFC 8470 [`crate::EarlyDataPolicy`], returning an [`crate::EarlyDataDecision`]."]
    #[inline]
    pub fn evaluate_early_data(&self, level: EncryptionLevel, head: &H3RequestHead, policy: &crate::EarlyDataPolicy) -> crate::EarlyDataDecision {
        policy.evaluate(&self.early_data_request(level, head))
    }
    #[doc = "Returns `true` if the most recently decoded request (`head` at `level`) should be rejected with HTTP `425 Too Early` (RFC 8470 §5.2) under the connection's [`ZeroRttPolicy`]."]
    #[inline]
    pub fn should_reject_too_early(&self, level: EncryptionLevel, head: &H3RequestHead) -> bool {
        let method = head.method.as_slice(self.scratch.buffer());
        let has_ed = crate::quic::has_early_data_header(self.scratch.iter());
        self.lifecycle.should_reject_too_early(level, method, has_ed)
    }
    #[doc = "Encodes an RFC 8470 §5.2 `425 Too Early` HTTP/3 `HEADERS` frame (`:status: 425`, `content-length: 0`) on `stream_id` into `out`."]
    #[inline]
    pub fn encode_too_early_response<S: ByteSink + ?Sized>(&mut self, stream_id: u64, out: &mut S) -> Result<usize, H3Error> {
        self.encode_headers(stream_id, &crate::TOO_EARLY_H2_H3_HEADERS, out, None)
    }
    #[doc = "Alias for [`Self::encode_headers`] (parallel to `marbhttp-h2`'s `H2Connection::send_request` and `H2Connection::send_response`)."]
    #[inline]
    pub fn send_headers<S: ByteSink + ?Sized>(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
        self.encode_headers(stream_id, headers, out, encoder_stream_out)
    }
    #[doc = "Encodes a `HEADERS` frame for `stream_id` into any [`ByteSink`] `out` and optional QPACK encoder stream [`ByteSink`] `encoder_stream_out`, rolling back both sinks and leaving encoder/connection state unchanged on [`H3Error::BufferTooSmall`]."]
    #[inline(always)]
    pub fn send_headers_into_sinks<S: ByteSink + ?Sized, E: ByteSink + ?Sized>(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], out: &mut S, encoder_stream_out: Option<&mut E>) -> Result<usize, H3Error> {
        let mut enc_wrap = encoder_stream_out.map(as_dyn_sink);
        self.encode_headers_checked(stream_id, headers, 0, false, &mut as_dyn_sink(out), enc_wrap.as_mut().map(|s| s as &mut dyn ByteSink)).map(|(w, _, _, _)| w)
    }
    #[doc = "Alias for [`Self::encode_trailers`] matching `marbhttp-h2`'s `send_trailers`."]
    #[inline]
    pub fn send_trailers<S: ByteSink + ?Sized>(&mut self, stream_id: u64, trailers: &[(&[u8], &[u8])], out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
        self.encode_trailers(stream_id, trailers, out, encoder_stream_out)
    }
    #[doc = "Encodes a trailing `HEADERS` frame for `stream_id` into any [`ByteSink`] `out` and optional QPACK encoder stream [`ByteSink`] `encoder_stream_out`, rolling back both sinks and leaving encoder/connection state unchanged on [`H3Error::BufferTooSmall`]."]
    #[inline(always)]
    pub fn send_trailers_into_sinks<S: ByteSink + ?Sized, E: ByteSink + ?Sized>(&mut self, stream_id: u64, trailers: &[(&[u8], &[u8])], out: &mut S, encoder_stream_out: Option<&mut E>) -> Result<usize, H3Error> {
        let mut enc_wrap = encoder_stream_out.map(as_dyn_sink);
        self.encode_trailers_checked(stream_id, trailers, 0, false, &mut as_dyn_sink(out), enc_wrap.as_mut().map(|s| s as &mut dyn ByteSink)).map(|(w, _, _, _)| w)
    }
    #[doc = "Encodes a trailing `HEADERS` frame from a typed [`marbhttp_header_secure::HeaderMap`] into `out`, normalizing mixed-case header names to lowercase and preserving sensitive entries as QPACK Never-Indexed (`N = 1`) literals while enforcing RFC 9114 trailer prohibitions (matching `marbhttp-h2`'s `send_trailers_map`)."]
    #[inline(always)]
    pub fn send_trailers_map<S: ByteSink + ?Sized>(&mut self, stream_id: u64, trailers: &marbhttp_header_secure::HeaderMap, out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
        self.send_trailers_map_into_sinks(stream_id, trailers, out, encoder_stream_out)
    }
    #[doc = "Encodes a trailing `HEADERS` frame from a typed [`marbhttp_header_secure::HeaderMap`] into any [`ByteSink`] pair `out` and `encoder_stream_out`, normalizing names, preserving sensitive entries as QPACK Never-Indexed (`N = 1`), and rolling back both sinks on [`H3Error::BufferTooSmall`]."]
    #[inline(always)]
    pub fn send_trailers_map_into_sinks<S: ByteSink + ?Sized, E: ByteSink + ?Sized>(
        &mut self, stream_id: u64, trailers: &marbhttp_header_secure::HeaderMap, out: &mut S, encoder_stream_out: Option<&mut E>,
    ) -> Result<usize, H3Error> {
        let mut enc_wrap = encoder_stream_out.map(as_dyn_sink);
        self.encode_header_map_checked(stream_id, &[], trailers, (true, false, false, 0, false), &mut as_dyn_sink(out), enc_wrap.as_mut().map(|s| s as &mut dyn ByteSink)).map(|(w, _, _, _)| w)
    }
    define_encode_hdr_methods! { "Encodes a trailing `HEADERS` frame for `stream_id` into `out`." => @fused fused encode_trailers / encode_trailers_checked(trailers: &[(&[u8], &[u8])], true, trailers.iter().copied(), encode_framed_headers); "Encodes a trailing `HEADERS` frame for `stream_id` with per-header [`IndexingMode`] controls." => encode_trailers_with_modes / encode_trailers_with_modes_checked(trailers: &[(&[u8], &[u8], IndexingMode)], true, trailers.iter().map(|&(k, v, _)| (k, v)), encode_framed_headers_with_modes); "Encodes a `HEADERS` frame for `stream_id` into `out` (enforcing peer `GOAWAY`, `SETTINGS_MAX_FIELD_SECTION_SIZE`, RFC 9114 validation, and RFC 9220 `:protocol` gating)." => @fused fused encode_headers / encode_headers_checked(headers: &[(&[u8], &[u8])], false, headers.iter().copied(), encode_framed_headers); "Encodes a `HEADERS` frame for `stream_id` with per-header [`IndexingMode`] controls." => encode_headers_with_modes / encode_headers_with_modes_checked(headers: &[(&[u8], &[u8], IndexingMode)], false, headers.iter().map(|&(k, v, _)| (k, v)), encode_framed_headers_with_modes); "Encodes a push response `HEADERS` frame for server unidirectional push `stream_id` (`stream_id % 4 == 3`, server role only)." => @fused fused @push push encode_push_headers / encode_push_headers_checked(headers: &[(&[u8], &[u8])], false, headers.iter().copied(), encode_framed_headers); "Encodes a push response `HEADERS` frame for server unidirectional push `stream_id` with per-header [`IndexingMode`] controls (server role only)." => @push push encode_push_headers_with_modes / encode_push_headers_with_modes_checked(headers: &[(&[u8], &[u8], IndexingMode)], false, headers.iter().map(|&(k, v, _)| (k, v)), encode_framed_headers_with_modes); "Encodes a trailing `HEADERS` frame for server unidirectional push `stream_id` (`stream_id % 4 == 3`, server role only)." => @fused fused @push push encode_push_trailers / encode_push_trailers_checked(trailers: &[(&[u8], &[u8])], true, trailers.iter().copied(), encode_framed_headers); "Encodes a trailing `HEADERS` frame for server unidirectional push `stream_id` with per-header [`IndexingMode`] controls (server role only)." => @push push encode_push_trailers_with_modes / encode_push_trailers_with_modes_checked(trailers: &[(&[u8], &[u8], IndexingMode)], true, trailers.iter().map(|&(k, v, _)| (k, v)), encode_framed_headers_with_modes); }

    #[inline]
    fn remove_stream(&mut self, id: u64) -> Option<RequestStreamState> {
        let r = self.streams.remove(id, self.config.role, self.qpack.is_stream_blocked(id));
        if self.ext.is_some() {
            self.cleanup_ext_stream_cold(id);
        }
        r
    }
    #[inline(always)]
    pub(crate) const fn hash_seed(&self) -> u64 {
        self.qpack.dynamic_table().hash_seed()
    }
    #[cold]
    #[inline(never)]
    fn ext_mut(&mut self) -> &mut ExtConnState {
        self.fast_flags |= FAST_HAS_EXT;
        let seed = self.hash_seed();
        self.ext.get_or_insert_with(|| ExtConnState::alloc_boxed(seed))
    }
    #[cold]
    #[inline(never)]
    fn cleanup_ext_stream_cold(&mut self, id: u64) {
        let max_ab = self.metadata_cap().saturating_mul(2);
        let cap = self.metadata_cap().max(1);
        if let Some(ext) = self.ext.as_deref_mut() {
            let was_wt = ext.wt_has_state(id, WT_ST_ACTIVE | WT_ST_PENDING_SERVER | WT_ST_PENDING_CLIENT);
            ext.close_wt_session(id, WT_BIDI_IN_FIN, WT_BIDI_OUT_FIN, max_ab);
            if was_wt && (id & 0x03) == 0 && id <= MAX_VARINT {
                ext.wt_closed_sessions.insert_monotonic(id >> 2, cap);
            }
            ext.wt_clear_flag(id, WT_ST_EXT_CONNECT_PENDING);
            ext.remove_capsule_reader(id);
            if let Some(v) = ext.wt_bidi_streams.remove(id) {
                ext.remove_wt_child(v & MAX_VARINT, id);
            }
            if self.config.role == H3Role::Client {
                ext.active_datagram_streams.remove(id);
            }
        }
    }
    #[inline]
    fn is_wt_protocol(proto: &[u8]) -> bool {
        proto == crate::webtransport::PROTOCOL_WEBTRANSPORT || proto == b"webtransport-h3"
    }
    #[inline]
    fn is_capsule_protocol(proto: &[u8], has_capsule_hdr: bool) -> bool {
        has_capsule_hdr || Self::is_wt_protocol(proto) || proto == b"connect-udp" || proto == b"connect-ip"
    }
    #[inline]
    const fn effective_wt_max_sessions(&self) -> u64 {
        if self.config.webtransport_max_sessions >= self.config.wt_max_sessions {
            self.config.webtransport_max_sessions
        } else {
            self.config.wt_max_sessions
        }
    }
    #[inline]
    fn default_wt_fc(&self) -> WtFlowControlState {
        let local_enforced = self.config.wt_enabled || self.config.wt_max_sessions > 0;
        let peer_enforced = self.peer_settings.wt_enabled || self.peer_settings.wt_max_sessions > 0;
        WtFlowControlState::from_limits_enforced(
            (local_enforced, self.config.wt_initial_max_data, self.config.wt_initial_max_streams_bidi, self.config.wt_initial_max_streams_uni),
            (peer_enforced, self.peer_settings.wt_initial_max_data, self.peer_settings.wt_initial_max_streams_bidi, self.peer_settings.wt_initial_max_streams_uni),
        )
    }
    #[inline]
    fn init_wt_flow_control(&mut self, session_id: u64) {
        let fc = self.default_wt_fc();
        self.ext_mut().wt_flow_control.insert(session_id, fc);
    }
    #[inline(always)]
    fn with_wt_fc(&self, session_id: u64, f: impl FnOnce(&WtFlowControlState) -> Result<(), H3Error>) -> Result<(), H3Error> {
        if let Some(fc) = self.ext.as_deref().and_then(|e| e.wt_flow_control.get(session_id)) {
            f(fc)?;
        }
        Ok(())
    }
    #[inline(always)]
    fn with_wt_fc_mut(&mut self, session_id: u64, f: impl FnOnce(&mut WtFlowControlState) -> Result<(), H3Error>) -> Result<(), H3Error> {
        if let Some(fc) = self.ext.as_deref_mut().and_then(|e| e.wt_flow_control.get_mut(session_id)) {
            f(fc)?;
        }
        Ok(())
    }
    #[inline]
    fn update_wt_max(&mut self, session_id: u64, is_local: bool, metric: WtFcMetric, val: u64) {
        let def = self.default_wt_fc();
        self.ext_mut().wt_flow_control.get_or_insert_with(session_id, || def).update_limit(is_local, metric, val);
    }
    #[inline]
    pub(crate) fn record_wt_local_data(&mut self, session_id: u64, len: usize) -> Result<(), H3Error> {
        if let Err(e) = self.with_wt_fc_mut(session_id, |fc| fc.check_and_add(true, WtFcMetric::Data, len as u64)) {
            self.close_webtransport_session(session_id);
            self.reset_request_stream(session_id);
            return Err(e);
        }
        if len >= 64 && self.control_frame_streak > 0 {
            self.control_frame_streak = self.control_frame_streak.saturating_sub((len >> 6).min(u32::MAX as usize) as u32);
            if self.control_frame_streak == 0 {
                self.fast_flags &= !FAST_HAS_STREAK;
            }
        }
        Ok(())
    }
    #[cfg(feature = "quinn")]
    #[inline]
    pub(crate) fn maybe_replenish_wt_local_data(&mut self, session_id: u64) -> Option<u64> {
        let window = self.config.wt_initial_max_data;
        if window == 0 {
            return None;
        }
        let fc = self.ext.as_deref_mut()?.wt_flow_control.get_mut(session_id)?;
        if !fc.is_local_data_enforced() {
            return None;
        }
        let remaining = fc.local_max_data.saturating_sub(fc.local_data_recv);
        if remaining <= window / 2 {
            let next = fc.local_data_recv.saturating_add(window).min(MAX_VARINT);
            if next > fc.local_max_data {
                fc.local_max_data = next;
                return Some(next);
            }
        }
        None
    }
    #[inline]
    pub(crate) fn check_wt_peer_fc(&self, session_id: u64, metric: WtFcMetric, add: u64) -> Result<(), H3Error> {
        self.with_wt_fc(session_id, |fc| fc.check(false, metric, add))
    }
    #[inline]
    pub(crate) fn record_wt_peer_fc(&mut self, session_id: u64, metric: WtFcMetric, add: u64) {
        let _ = self.with_wt_fc_mut(session_id, |fc| fc.check_and_add(false, metric, add));
    }
    #[inline]
    pub(crate) fn update_wt_local_max(&mut self, session_id: u64, metric: WtFcMetric, val: u64) {
        if self.is_webtransport_session(session_id) {
            self.update_wt_max(session_id, true, metric, val);
        }
    }
    #[cold]
    #[inline(never)]
    fn check_client_ext_connect(&self, stream_id: u64, proto: Option<&[u8]>, has_capsule_hdr: bool) -> Result<(bool, bool), H3Error> {
        let Some(proto) = proto else { return Ok((false, false)) };
        if Self::is_wt_protocol(proto) && self.local_enable_webtransport() {
            let cap = usize::try_from(self.effective_wt_max_sessions()).unwrap_or(usize::MAX).min(self.metadata_cap());
            let (used, already) = self.ext.as_deref().map_or((0, false), |e| (e.wt_active_count().saturating_add(e.wt_pending_client_count()), e.wt_has_state(stream_id, WT_ST_ACTIVE | WT_ST_PENDING_CLIENT)));
            bail_if!(cap == 0 || (!already && used >= cap), H3Error::MaxConcurrentStreamsExceeded);
            return Ok((true, true));
        }
        if Self::is_capsule_protocol(proto, has_capsule_hdr) {
            let cap = self.metadata_cap();
            bail_if!(self.ext.as_deref().is_some_and(|e| !e.wt_has_state(stream_id, WT_ST_EXT_CONNECT_PENDING) && e.ext_connect_pending_count() >= cap), H3Error::MaxConcurrentStreamsExceeded);
            return Ok((true, false));
        }
        Ok((false, false))
    }
    #[cold]
    #[inline(never)]
    fn on_server_response_connect_cold(&mut self, stream_id: u64, is_2xx: bool, fin: bool) {
        if is_2xx && !fin {
            if self.ext.as_deref_mut().is_some_and(|ext| {
                ext.wt_clear_flag(stream_id, WT_ST_PENDING_SERVER) && {
                    ext.wt_set_flag(stream_id, WT_ST_ACTIVE);
                    true
                }
            }) {
                self.init_wt_flow_control(stream_id);
            }
        } else {
            let cap = self.metadata_cap().max(1);
            if let Some(ext) = self.ext.as_deref_mut() {
                if ext.wt_clear_flag(stream_id, WT_ST_PENDING_SERVER) {
                    ext.wt_closed_sessions.insert_monotonic(stream_id >> 2, cap);
                }
                ext.remove_capsule_reader(stream_id);
            }
            if !is_2xx && let Some(st) = self.streams.get_mut(stream_id) {
                st.flags &= !(ST_CONNECT | ST_EXT_CONNECT);
            }
        }
    }
    #[inline]
    fn check_wt_session_slot(&mut self, session_id: u64) -> Result<&mut ExtConnState, H3Error> {
        bail_if!((session_id & 0x03) != 0 || session_id > MAX_VARINT, H3Error::IdError);
        let max_s = self.effective_wt_max_sessions();
        let ext = self.ext_mut();
        let used = ext.wt_active_count().saturating_add(ext.wt_pending_server_count()) as u64;
        bail_if!(!ext.wt_has_state(session_id, WT_ST_ACTIVE | WT_ST_PENDING_SERVER) && used >= max_s, H3Error::MaxConcurrentStreamsExceeded);
        Ok(ext)
    }
    #[inline]
    fn mark_wt_session_closed(&mut self, stream_id: u64) {
        if (stream_id & 0x03) == 0 && stream_id <= MAX_VARINT {
            let cap = self.metadata_cap();
            self.ext_mut().wt_closed_sessions.insert_monotonic(stream_id >> 2, cap);
        }
    }
    #[cold]
    #[inline(never)]
    fn on_server_wt_connect_cold(&mut self, stream_id: u64, fin: bool) -> Result<(), H3Error> {
        if fin {
            self.mark_wt_session_closed(stream_id);
            return Ok(());
        }
        let ext = match self.check_wt_session_slot(stream_id) {
            Ok(ext) => ext,
            Err(err) => {
                self.mark_wt_session_closed(stream_id);
                return Err(err);
            }
        };
        if !ext.wt_has_state(stream_id, WT_ST_ACTIVE) {
            ext.wt_set_flag(stream_id, WT_ST_PENDING_SERVER);
        }
        Ok(())
    }
    #[doc = "Explicitly registers `session_id` as an active WebTransport session, enforcing `webtransport_max_sessions` / `wt_max_sessions`."]
    pub fn register_webtransport_session(&mut self, session_id: u64) -> Result<(), H3Error> {
        self.ensure_open()?;
        let fc = self.default_wt_fc();
        let ext = self.check_wt_session_slot(session_id)?;
        ext.wt_clear_flag(session_id, WT_ST_PENDING_SERVER);
        ext.wt_closed_sessions.remove(session_id >> 2);
        ext.wt_set_flag(session_id, WT_ST_ACTIVE);
        ext.wt_flow_control.insert(session_id, fc);
        self.fast_flags |= FAST_HAS_EXT_CONNECT;
        Ok(())
    }
    #[doc = "Removes `session_id` from active WebTransport sessions and aborts its tracked child streams."]
    pub fn close_webtransport_session(&mut self, session_id: u64) {
        let max_ab = self.metadata_cap().saturating_mul(2);
        let cap = self.metadata_cap().max(1);
        if let Some(ext) = self.ext.as_deref_mut() {
            ext.close_wt_session(session_id, WT_BIDI_IN_FIN, WT_BIDI_OUT_FIN, max_ab);
            if (session_id & 0x03) == 0 && session_id <= MAX_VARINT {
                ext.wt_closed_sessions.insert_monotonic(session_id >> 2, cap);
            }
        }
    }
    #[inline]
    pub(crate) fn is_webtransport_session_closed(&self, session_id: u64) -> bool {
        (session_id & 0x03) == 0 && session_id <= MAX_VARINT && self.ext.as_deref().is_some_and(|e| e.wt_closed_sessions.contains(session_id >> 2))
    }
    #[doc = "Marks an active WebTransport `session_id` as draining (e.g. upon sending or receiving `DRAIN_WEBTRANSPORT_SESSION`)."]
    pub fn drain_webtransport_session(&mut self, session_id: u64) {
        if self.is_webtransport_session(session_id) {
            self.ext_mut().wt_set_flag(session_id, WT_ST_DRAINING);
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn take_capsule_reader(&mut self, stream_id: u64) -> Option<CapsuleReader> {
        self.ext.as_deref_mut().and_then(|e| e.take_capsule_reader(stream_id))
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn feed_capsules_inner(
        &mut self, stream_id: u64, (is_wt, fin): (bool, bool), reader: Option<CapsuleReader>, max_budget: usize, data: &[u8], on_event: &mut dyn FnMut(H3Event<'_>, &H3Connection),
    ) -> Result<(), H3Error> {
        let rem_budget = max_budget.min(self.config.max_total_buffered_bytes).saturating_sub(self.capsule_buffered_bytes());
        let max_cap = self.config.max_frame_payload_size.min(rem_budget);
        let mut reader = match reader {
            Some(mut r) => {
                r.set_max_capsule_len(max_cap);
                r
            }
            None => CapsuleReader::new(max_cap),
        };
        let (mut closed_wt, mut post_close, mut capsule_flood) = (false, false, false);
        if !data.is_empty() {
            let max_ctrl = self.config.max_control_frames;
            let mut dispatch = |cap: Capsule<'_>| {
                if closed_wt || capsule_flood {
                    if closed_wt {
                        post_close = true;
                    }
                    return;
                }
                if let Capsule::Datagram { payload } = cap
                    && !payload.is_empty()
                {
                    if self.control_frame_streak > 0 && payload.len() >= 64 {
                        self.control_frame_streak = self.control_frame_streak.saturating_sub((payload.len() >> 6).min(u32::MAX as usize) as u32);
                        if self.control_frame_streak == 0 {
                            self.fast_flags &= !FAST_HAS_STREAK;
                        }
                    }
                    on_event(H3Event::Capsule { stream_id, capsule: Capsule::Datagram { payload } }, self);
                    return;
                }
                self.control_frame_streak = self.control_frame_streak.saturating_add(1);
                self.fast_flags |= FAST_HAS_STREAK;
                if self.control_frame_streak > max_ctrl {
                    capsule_flood = true;
                    return;
                }
                match cap {
                    Capsule::DrainWebTransportSession if is_wt => {
                        self.drain_webtransport_session(stream_id);
                        on_event(H3Event::WebTransportSessionDrain { session_id: stream_id }, self);
                    }
                    Capsule::CloseWebTransportSession { error_code, message } if is_wt => {
                        closed_wt = true;
                        self.close_webtransport_session(stream_id);
                        on_event(H3Event::WebTransportSessionClose { session_id: stream_id, error_code, message }, self);
                    }
                    Capsule::WtMaxData { max_data } if is_wt => {
                        self.update_wt_max(stream_id, false, WtFcMetric::Data, max_data);
                        on_event(H3Event::WebTransportMaxData { session_id: stream_id, max_data }, self);
                    }
                    Capsule::WtMaxStreamsBidi { max_streams } if is_wt => {
                        self.update_wt_max(stream_id, false, WtFcMetric::Bidi, max_streams);
                        on_event(H3Event::WebTransportMaxStreamsBidi { session_id: stream_id, max_streams }, self);
                    }
                    Capsule::WtMaxStreamsUni { max_streams } if is_wt => {
                        self.update_wt_max(stream_id, false, WtFcMetric::Uni, max_streams);
                        on_event(H3Event::WebTransportMaxStreamsUni { session_id: stream_id, max_streams }, self);
                    }
                    Capsule::WtDataBlocked { limit } if is_wt => on_event(H3Event::WebTransportDataBlocked { session_id: stream_id, limit }, self),
                    Capsule::WtStreamsBlockedBidi { limit } if is_wt => on_event(H3Event::WebTransportStreamsBlockedBidi { session_id: stream_id, limit }, self),
                    Capsule::WtStreamsBlockedUni { limit } if is_wt => on_event(H3Event::WebTransportStreamsBlockedUni { session_id: stream_id, limit }, self),
                    capsule => on_event(H3Event::Capsule { stream_id, capsule }, self),
                }
            };
            (if is_wt { reader.feed_webtransport(data, &mut dispatch) } else { reader.feed(data, &mut dispatch) }).map_err(|e| if e == H3Error::FrameTooLarge { H3Error::FrameTooLarge } else { H3Error::CapsuleError })?;
        }
        bail_if!(capsule_flood, H3Error::ControlFrameLimitExceeded);
        if closed_wt && !fin {
            if let Some(e) = self.streams.get_mut(stream_id) {
                e.flags |= ST_WT_CLOSED;
            }
            let cap = self.metadata_cap().max(1);
            self.ext_mut().wt_closed_sessions.insert_monotonic(stream_id >> 2, cap);
        }
        if post_close || (closed_wt && !reader.is_empty()) {
            return Err(H3Error::CapsuleError);
        }
        if fin {
            reader.finish().map_err(|_| H3Error::CapsuleError)?;
        } else if !closed_wt && self.is_extended_connect_stream(stream_id) && !reader.is_empty() {
            bail_if!(reader.buffered_len() > rem_budget, H3Error::FrameTooLarge);
            self.ext_mut().insert_capsule_reader(stream_id, reader);
        }
        Ok(())
    }
    #[doc = "Feeds incremental `DATA` bytes from an active Extended CONNECT stream into its bounded RFC 9297 [`CapsuleReader`], emitting [`H3Event::Capsule`] (and WebTransport control events for active WebTransport sessions)."]
    pub fn feed_capsule_data<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, stream_id: u64, data: &[u8], fin: bool, mut on_event: F) -> Result<(), H3Error> {
        self.ensure_app_data()?;
        bail_if!((stream_id & 0x03) != 0 || stream_id > MAX_VARINT, H3Error::FrameUnexpected);
        if self.streams.get(stream_id).is_some_and(|e| (e.flags & ST_WT_CLOSED) != 0) || self.ext.as_deref().is_some_and(|e| e.wt_closed_sessions.contains(stream_id >> 2)) {
            if !data.is_empty() {
                return Err(H3Error::CapsuleError);
            }
            if fin {
                if let Some(e) = self.ext.as_deref_mut() {
                    e.wt_closed_sessions.remove(stream_id >> 2);
                }
                self.remove_stream(stream_id);
            }
            return Ok(());
        }
        let (is_ext, is_wt) = self.ext_connect_capsule_flags(stream_id);
        bail_if!(!is_ext, H3Error::FrameUnexpected);
        let (reader, max_budget) = (self.take_capsule_reader(stream_id), self.config.max_total_buffered_bytes);
        self.feed_capsules_inner(stream_id, (is_wt, fin), reader, max_budget, data, &mut on_event)
    }
    #[doc = "Releases any tracked push or WebTransport state associated with a closed unidirectional `stream_id`."]
    pub fn release_uni_stream_state(&mut self, stream_id: u64) {
        if self.qpack.cancel_stream(stream_id) {
            self.push_decoder_inst(QpackDecoderInstruction::StreamCancellation(stream_id));
        }
        if let Some(ext) = self.ext.as_deref_mut() {
            ext.blocked_push_meta.remove(stream_id);
            if let Some(st) = ext.push_streams.remove(stream_id) {
                ext.push_id_to_stream.remove(st.push_id);
                ext.push_methods.remove(st.push_id);
            }
            if let Some(s) = ext.wt_uni_streams.remove(stream_id) {
                ext.remove_wt_child(s, stream_id);
            }
            if let Some(s) = ext.wt_out_uni_streams.remove(stream_id) {
                ext.remove_wt_child(s, stream_id);
            }
            ext.ext_uni_streams.remove(stream_id);
        }
    }
    #[inline]
    fn register_wt_inbound_stream(&mut self, stream_id: u64, session_id: u64, metric: WtFcMetric) -> Result<(), H3Error> {
        let ext = self.ext_mut();
        if let Some(fc) = ext.wt_flow_control.get_mut(session_id) {
            fc.check_and_add(true, metric, 1)?;
        }
        if metric == WtFcMetric::Uni {
            ext.wt_uni_streams.insert(stream_id, session_id);
        } else {
            ext.wt_bidi_streams.insert(stream_id, session_id);
        }
        ext.add_wt_child(session_id, stream_id);
        Ok(())
    }
    #[inline]
    fn check_peer_stream_id(&self, stream_id: u64, is_uni: bool) -> Result<(), H3Error> {
        let expected = (u64::from(is_uni) << 1) | u64::from(self.config.role == H3Role::Client);
        bail_if!(stream_id > MAX_VARINT || (stream_id & 0x03) != expected, H3Error::IdError);
        Ok(())
    }
    #[inline]
    fn check_cancel_push_id(&self, push_id: u64) -> Result<(), H3Error> {
        let max_id = if self.config.role == H3Role::Server { self.peer_max_push_id() } else { self.local_max_push_id() };
        bail_if!(max_id.is_none_or(|m| push_id > m), H3Error::IdError);
        Ok(())
    }
    #[inline]
    pub(crate) fn bind_webtransport_uni_session(&mut self, stream_id: u64, session_id: u64) -> Result<(), H3Error> {
        self.ensure_app_data()?;
        self.check_peer_stream_id(stream_id, true)?;
        bail_if!(self.ext.as_deref().is_some_and(|e| e.wt_uni_streams.contains_key(stream_id)), H3Error::IdError);
        bail_if!((session_id & 0x03) != 0 || !self.is_webtransport_session(session_id), H3Error::IdError);
        bail_if!(self.ext.as_deref().is_some_and(|e| e.wt_uni_streams.len() >= self.config.max_uni_streams), H3Error::MaxConcurrentStreamsExceeded);
        self.register_wt_inbound_stream(stream_id, session_id, WtFcMetric::Uni)
    }
    #[doc = "Binds a peer-initiated WebTransport unidirectional stream (`0x54`) by decoding its `session_id` VarInt and validating it against active sessions."]
    pub fn bind_webtransport_uni_stream(&mut self, stream_id: u64, buf: &[u8]) -> Result<(u64, usize), H3Error> {
        self.ensure_app_data()?;
        self.check_peer_stream_id(stream_id, true)?;
        bail_if!(self.ext.as_deref().is_some_and(|e| e.wt_uni_streams.contains_key(stream_id)), H3Error::IdError);
        let (session_id, n) = decode_varint(buf)?;
        self.bind_webtransport_uni_session(stream_id, session_id)?;
        Ok((session_id, n))
    }
    #[inline]
    pub(crate) fn bind_webtransport_bidi_session(&mut self, stream_id: u64, session_id: u64) -> Result<(), H3Error> {
        self.ensure_app_data()?;
        self.check_peer_stream_id(stream_id, false)?;
        bail_if!(
            self.streams.has_active(stream_id)
                || self.streams.has_blocked(stream_id)
                || self.ext.as_deref().is_some_and(|e| e.wt_bidi_streams.contains_key(stream_id) || e.wt_has_state(stream_id, WT_ST_ACTIVE | WT_ST_PENDING_SERVER | WT_ST_PENDING_CLIENT | WT_ST_EXT_CONNECT_PENDING)),
            H3Error::IdError
        );
        bail_if!((session_id & 0x03) != 0 || !self.is_webtransport_session(session_id), H3Error::IdError);
        bail_if!(self.ext.as_deref().is_some_and(|e| e.wt_bidi_streams.len() >= self.metadata_cap()), H3Error::MaxConcurrentStreamsExceeded);
        self.register_wt_inbound_stream(stream_id, session_id, WtFcMetric::Bidi)
    }
    #[doc = "Decodes and binds a WebTransport bidirectional stream signal header (`0x41` + `session_id`), validating against active sessions."]
    pub fn feed_webtransport_bidi_header(&mut self, stream_id: u64, buf: &[u8]) -> Result<(u64, usize), H3Error> {
        self.ensure_app_data()?;
        self.check_peer_stream_id(stream_id, false)?;
        let (session_id, n) = decode_webtransport_bidi_header(buf)?;
        self.bind_webtransport_bidi_session(stream_id, session_id)?;
        Ok((session_id, n))
    }
    #[doc = "Encodes a client `MAX_PUSH_ID` frame into `out`, enforcing monotonic non-decreasing push IDs."]
    #[inline(always)]
    pub fn encode_max_push_id<S: ByteSink + ?Sized>(&mut self, push_id: u64, out: &mut S) -> Result<usize, H3Error> {
        self.encode_max_push_id_dyn(push_id, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn encode_max_push_id_dyn(&mut self, push_id: u64, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        self.ensure_app_data()?;
        bail_if!(self.config.role != H3Role::Client, H3Error::FrameUnexpected);
        bail_if!(self.local_max_push_id().is_some_and(|prev| push_id < prev), H3Error::IdError);
        let written = encode_h3_frame(&H3Frame::MaxPushId { push_id }, out)?;
        self.ext_mut().local_max_push_id = Some(push_id);
        Ok(written)
    }
    #[inline]
    fn record_cancel_push(&mut self, push_id: u64) -> Result<(), H3Error> {
        self.check_cancel_push_id(push_id)?;
        let cap = self.metadata_cap().max(1);
        let ext = self.ext_mut();
        ext.cancelled_pushes.insert_monotonic(push_id, cap);
        ext.push_priorities.remove(push_id);
        ext.push_methods.remove(push_id);
        ext.cancelled_push_stream = None;
        if let Some(sid) = ext.push_id_to_stream.remove(push_id) {
            ext.cancelled_push_stream = Some(sid);
            ext.push_streams.remove(sid);
            ext.blocked_push_meta.remove(sid);
            if self.qpack.cancel_stream(sid) {
                self.push_decoder_inst(QpackDecoderInstruction::StreamCancellation(sid));
            }
        }
        Ok(())
    }
    #[doc = "Encodes a `CANCEL_PUSH` frame into `out`, enforcing `MAX_PUSH_ID` bounds."]
    #[inline(always)]
    pub fn encode_cancel_push<S: ByteSink + ?Sized>(&mut self, push_id: u64, out: &mut S) -> Result<usize, H3Error> {
        self.encode_cancel_push_dyn(push_id, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn encode_cancel_push_dyn(&mut self, push_id: u64, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        self.ensure_app_data()?;
        self.check_cancel_push_id(push_id)?;
        let written = encode_h3_frame(&H3Frame::CancelPush { push_id }, out)?;
        self.record_cancel_push(push_id)?;
        Ok(written)
    }
    #[doc = "Encodes a server `PUSH_PROMISE` frame on `stream_id` into `out`, validating headers and `MAX_PUSH_ID` / duplicate guards."]
    #[inline(always)]
    pub fn encode_push_promise<S: ByteSink + ?Sized>(&mut self, stream_id: u64, push_id: u64, headers: &[(&[u8], &[u8])], out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
        self.encode_push_promise_dyn(stream_id, push_id, headers, &mut as_dyn_sink(out), encoder_stream_out.map(|v| v as &mut dyn ByteSink))
    }
    #[inline(never)]
    fn encode_push_promise_dyn(&mut self, stream_id: u64, push_id: u64, headers: &[(&[u8], &[u8])], out: &mut dyn ByteSink, mut encoder_stream_out: Option<&mut dyn ByteSink>) -> Result<usize, H3Error> {
        self.ensure_app_data()?;
        bail_if!(self.config.role != H3Role::Server, H3Error::FrameUnexpected);
        bail_if!(
            stream_id > MAX_VARINT
                || (stream_id & 0x03) != 0
                || self.peer_max_push_id().is_none_or(|m| push_id > m)
                || self.ext.as_deref().is_some_and(|e| e.promised_pushes.contains(push_id) || e.cancelled_pushes.contains(push_id)),
            H3Error::IdError
        );
        bail_if!(self.peer_goaway_id != NO_ID && push_id >= self.peer_goaway_id, H3Error::RequestRejected);
        bail_if!(self.has_wt_bidi_stream(stream_id), H3Error::FrameUnexpected);
        let mut val = Self::make_outbound_val(&self.config.header_security, self.peer_settings.max_field_section_size, RequestMethod::Other, H3Priority::DEFAULT, headers.len(), (false, true, false), (0, false, false));
        let check_pp = |c: &OutboundChecked<'_>| {
            bail_if!(!c.is_get_or_head, H3Error::InvalidPseudoHeader);
            bail_if!(c.expected_body.is_some(), H3Error::HeaderSecurity(SecureError::UnexpectedBody));
            Ok(())
        };
        let (written, method) = {
            let (cfg, peer, seed, cap, max_payload) = (&self.config, self.peer_settings, self.streams.hash_seed(), self.metadata_cap(), self.config.max_frame_payload_size);
            let enc = self.encoder.get_or_insert_with(|| Self::alloc_encoder_box(cfg, peer, seed, cap));
            if let Some((w, checked)) = enc.encode_framed_dyn_fused((stream_id, 0, Some((push_id, max_payload))), headers, out, encoder_stream_out.as_deref_mut(), &mut val, check_pp)? {
                (w, checked.method)
            } else {
                let checked = self.check_outbound_headers_slow(stream_id, (false, true, false, false, false), headers.iter().copied())?;
                check_pp(&checked)?;
                (self.encoder_mut().encode_framed_push_promise(stream_id, (push_id, max_payload), headers, out, encoder_stream_out)?, checked.method)
            }
        };
        let cap = self.metadata_cap().max(1);
        let ext = self.ext_mut();
        ext.promised_pushes.insert_monotonic(push_id, cap);
        if method == Some(RequestMethod::Head) {
            ext.push_methods.record(push_id, RequestMethod::Head, true, false, cap);
        }
        Ok(written)
    }
    #[doc = "Encodes a server Push unidirectional stream header (`0x01` + `push_id` VarInt) into `out`, enforcing `MAX_PUSH_ID` and duplicate guards."]
    #[inline(always)]
    pub fn encode_push_stream_header<S: ByteSink + ?Sized>(&mut self, push_id: u64, out: &mut S) -> Result<usize, H3Error> {
        self.encode_push_stream_header_dyn(push_id, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn encode_push_stream_header_dyn(&mut self, push_id: u64, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        self.ensure_app_data()?;
        bail_if!(self.config.role != H3Role::Server, H3Error::StreamCreationError);
        bail_if!(self.peer_max_push_id().is_none_or(|m| push_id > m) || self.ext.as_deref().is_some_and(|e| e.opened_push_ids.contains(push_id) || e.cancelled_pushes.contains(push_id)), H3Error::IdError);
        bail_if!(self.peer_goaway_id != NO_ID && push_id >= self.peer_goaway_id, H3Error::RequestRejected);
        let written = crate::write_atomic(out, |out| {
            UniStreamType::Push.encode(out)?;
            encode_varint_vec(push_id, out)?;
            Ok::<(), H3Error>(())
        })?;
        let cap = self.metadata_cap().max(1);
        self.ext_mut().opened_push_ids.insert_monotonic(push_id, cap);
        Ok(written)
    }
    #[inline]
    fn ensure_client_push_stream(&self, stream_id: u64) -> Result<(), H3Error> {
        self.ensure_app_data()?;
        bail_if!(self.config.role != H3Role::Client, H3Error::StreamCreationError);
        bail_if!(stream_id > MAX_VARINT || (stream_id & 0x03) != 0x03, H3Error::IdError);
        Ok(())
    }
    #[doc = "Binds an incoming server-initiated Push unidirectional stream (`0x01`) by decoding its `push_id` VarInt and enforcing `MAX_PUSH_ID` and duplicate guards."]
    pub fn bind_push_stream(&mut self, stream_id: u64, buf: &[u8]) -> Result<(u64, usize), H3Error> {
        self.ensure_client_push_stream(stream_id)?;
        let (push_id, n) = decode_varint(buf)?;
        bail_if!(self.local_max_push_id().is_none_or(|m| push_id > m) || self.ext.as_deref().is_some_and(|e| e.opened_push_ids.contains(push_id) || e.push_streams.contains_key(stream_id)), H3Error::IdError);
        bail_if!(self.local_goaway_id != NO_ID && push_id >= self.local_goaway_id, H3Error::RequestRejected);
        bail_if!(self.ext.as_deref().is_some_and(|e| e.push_streams.len() >= self.config.max_uni_streams), H3Error::MaxConcurrentStreamsExceeded);
        let st = PushStreamState::new(push_id, self.config.max_body, PUSH_AWAIT_FINAL);
        let cap = self.metadata_cap().max(1);
        let ext = self.ext_mut();
        ext.opened_push_ids.insert_monotonic(push_id, cap);
        ext.max_received_push_id_plus1 = ext.max_received_push_id_plus1.max(push_id.saturating_add(1));
        ext.push_id_to_stream.insert(push_id, stream_id);
        ext.push_streams.insert(stream_id, st);
        Ok((push_id, n))
    }
    #[inline]
    fn remove_push_stream(&mut self, sid: u64, push_id: u64) {
        let ext = self.ext_mut();
        ext.push_streams.remove(sid);
        ext.push_id_to_stream.remove(push_id);
        ext.push_priorities.remove(push_id);
        ext.push_methods.remove(push_id);
        ext.blocked_push_meta.remove(sid);
    }
    #[cold]
    #[inline(never)]
    fn abort_push_stream(&mut self, sid: u64, push_id: u64, force_cancel: bool) {
        let cancelled = self.qpack.cancel_stream(sid);
        self.remove_push_stream(sid, push_id);
        if cancelled || force_cancel || self.qpack.dynamic_table().capacity() > 0 || self.qpack.dynamic_table().insert_count() > 0 {
            self.push_decoder_inst(QpackDecoderInstruction::StreamCancellation(sid));
        }
    }
    #[cold]
    #[inline(never)]
    fn finalize_push_headers<'a>(&mut self, stream_id: u64, push_id: u64, ric: u64, is_last: bool, is_trailers: bool) -> Result<H3Event<'a>, H3Error> {
        let Some(&st) = self.ext.as_deref().and_then(|e| e.push_streams.get(stream_id)) else { return Err(H3Error::IdError) };
        let mut next_st = st;
        let mut resp_prio = None;
        let ev = if !is_trailers && (!st.headers_received() || st.awaiting_final_response()) {
            let (head, prio) = crate::validate::validate_h3_response_with_priority(self.header_scratch(), &self.config.header_security)?;
            resp_prio = prio;
            if (100..200).contains(&head.status) {
                bail_if!(is_last, H3Error::FrameUnexpected);
                self.note_control_frame()?;
                let next = st.req.informational_count.saturating_add(1);
                bail_if!(next > self.config.max_informational_responses, H3Error::ControlFrameLimitExceeded);
                next_st.req.flags |= PUSH_HDRS_RECV;
                next_st.req.informational_count = next;
            } else {
                next_st.set_body(expected_response_body_len(head.status, head.content_length, self.push_method(push_id)), self.config.max_body)?;
                if is_last {
                    next_st.finish_body()?;
                }
                next_st.req.flags = (next_st.req.flags | PUSH_HDRS_RECV) & !PUSH_AWAIT_FINAL;
            }
            H3Event::PushHeaders { stream_id, push_id, head, fin: is_last }
        } else {
            bail_if!(st.trailers_received() || st.awaiting_final_response(), H3Error::FrameUnexpected);
            validate_h3_trailers(self.header_scratch(), &self.config.header_security)?;
            st.finish_body()?;
            next_st.req.flags = (next_st.req.flags | PUSH_TRAILERS_RECV) & !PUSH_TRAILERS_PEND;
            H3Event::PushTrailers { stream_id, push_id }
        };
        self.emit_section_ack_cold(stream_id, ric)?;
        if is_last {
            self.remove_push_stream(stream_id, push_id);
        } else {
            if let Some(p) = self.ext_mut().push_streams.get_mut(stream_id) {
                p.req = next_st.req;
            }
            if let Some(prio) = resp_prio {
                self.set_push_priority(push_id, prio);
            }
        }
        Ok(ev)
    }
    pub(crate) fn feed_push_data_chunk<'a>(&mut self, stream_id: u64, payload: &'a [u8], is_last: bool) -> Result<H3Event<'a>, H3Error> {
        self.ensure_client_push_stream(stream_id)?;
        let Some(&st) = self.ext.as_deref().and_then(|e| e.push_streams.get(stream_id)) else { return Err(H3Error::IdError) };
        if let Err(e) = (|| -> Result<(), H3Error> {
            bail_if!(!st.headers_received() || st.awaiting_final_response() || st.trailers_received() || st.trailers_pending(), H3Error::FrameUnexpected);
            if payload.is_empty() && !is_last {
                self.note_control_frame()?;
            }
            let mut next_st = st;
            next_st.push_body(payload.len())?;
            if is_last {
                next_st.finish_body()?;
                self.remove_push_stream(stream_id, st.push_id);
            } else if let Some(p) = self.ext_mut().push_streams.get_mut(stream_id) {
                p.req.body_remaining = next_st.req.body_remaining;
            }
            Ok(())
        })() {
            self.abort_push_stream(stream_id, st.push_id, false);
            return Err(e);
        }
        Ok(H3Event::PushData { stream_id, push_id: st.push_id, data: payload, fin: is_last })
    }
    #[doc = "Processes a single HTTP/3 frame from a bound incoming Push unidirectional stream, emitting `PushHeaders`, `PushData`, `PushTrailers`, `HeadersBlocked`, or `Ignored`."]
    pub fn feed_push_frame<'a>(&mut self, stream_id: u64, buf: &'a [u8], fin: bool) -> Result<(H3Event<'a>, usize), H3Error> {
        self.ensure_client_push_stream(stream_id)?;
        let Some(&st) = self.ext.as_deref().and_then(|e| e.push_streams.get(stream_id)) else { return Err(H3Error::IdError) };
        let (frame, consumed) = parse_h3_frame(buf, self.config.max_frame_payload_size)?;
        let is_last = fin && consumed == buf.len();
        let ev = match frame {
            H3Frame::Headers { encoded_field_section } => {
                let stream_blocked = self.qpack.is_stream_blocked(stream_id);
                if (stream_blocked && self.ext.as_deref().and_then(|e| e.blocked_push_meta.get(stream_id)).is_some_and(|q| q.closed_or_has_trailers(|m| m.fin))) || st.trailers_received() || st.trailers_pending() {
                    self.abort_push_stream(stream_id, st.push_id, false);
                    return Err(H3Error::FrameUnexpected);
                }
                let is_trailers = st.headers_received() && !st.awaiting_final_response();
                let ric = match self.decode_section_or_block(stream_id, encoded_field_section, stream_blocked) {
                    Ok(QpackDecodeStatus::Decoded(ric)) => ric,
                    Ok(QpackDecodeStatus::Blocked { .. }) => {
                        let ext = self.ext_mut();
                        if is_trailers && let Some(p) = ext.push_streams.get_mut(stream_id) {
                            p.req.flags |= PUSH_TRAILERS_PEND;
                        }
                        ext.blocked_push_meta.get_or_insert_with(stream_id, BlockedQueue::default).push(BlockedPushMeta { push_id: st.push_id, fin: is_last, is_trailers }, is_trailers);
                        return Ok((H3Event::HeadersBlocked { stream_id }, consumed));
                    }
                    Err(e) => {
                        self.abort_push_stream(stream_id, st.push_id, false);
                        return Err(e);
                    }
                };
                self.finalize_push_headers(stream_id, st.push_id, ric, is_last, is_trailers).inspect_err(|_| self.abort_push_stream(stream_id, st.push_id, false))?
            }
            H3Frame::Data { payload } => self.feed_push_data_chunk(stream_id, payload, is_last)?,
            H3Frame::Unknown { frame_type, payload } => {
                self.note_control_frame()?;
                if is_last {
                    self.finish_push_stream(stream_id)?;
                }
                self.unknown_frame_event(frame_type, stream_id, payload)
            }
            _ => {
                self.abort_push_stream(stream_id, st.push_id, false);
                return Err(H3Error::FrameUnexpected);
            }
        };
        Ok((ev, consumed))
    }
    #[doc = "Signals stream `FIN` on a bound Push unidirectional stream without an accompanying frame payload."]
    pub fn finish_push_stream(&mut self, stream_id: u64) -> Result<(), H3Error> {
        self.ensure_open()?;
        bail_if!(stream_id > MAX_VARINT || (stream_id & 0x03) != 0x03, H3Error::IdError);
        if let Some(ext) = self.ext.as_deref_mut() {
            if let Some(q) = ext.blocked_push_meta.get_mut(stream_id)
                && let Some(last) = q.back_mut()
            {
                last.fin = true;
                return Ok(());
            } else if let Some(st) = ext.push_streams.remove(stream_id) {
                ext.push_id_to_stream.remove(st.push_id);
                ext.push_priorities.remove(st.push_id);
                ext.push_methods.remove(st.push_id);
                bail_if!(st.awaiting_final_response(), H3Error::FrameUnexpected);
                st.finish_body()?;
            }
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn finalize_push_promise<'a>(&mut self, stream_id: u64, push_id: u64, ric: u64, is_last: bool) -> Result<H3Event<'a>, H3Error> {
        bail_if!(self.local_max_push_id().is_none_or(|m| push_id > m) || self.ext.as_deref().is_some_and(|e| e.promised_pushes.contains(push_id)), H3Error::IdError);
        bail_if!(self.local_goaway_id != NO_ID && push_id >= self.local_goaway_id, H3Error::RequestRejected);
        let head = validate_h3_request(self.header_scratch(), &self.config.header_security)?;
        let method = head.method(self.header_scratch());
        let is_head = method == b"HEAD";
        bail_if!(method != b"GET" && !is_head, H3Error::InvalidPseudoHeader);
        bail_if!(head.content_length.is_some(), H3Error::HeaderSecurity(SecureError::UnexpectedBody));
        if is_last {
            bail_if!(self.streams.get(stream_id).is_none_or(|e| (e.flags & ST_AWAIT_FINAL) != 0), H3Error::FrameUnexpected);
            self.finish_request_stream(stream_id)?;
        }
        self.emit_section_ack_cold(stream_id, ric)?;
        let cap = self.metadata_cap().max(1);
        let ext = self.ext_mut();
        ext.promised_pushes.insert_monotonic(push_id, cap);
        if is_head {
            ext.push_methods.record(push_id, RequestMethod::Head, true, false, cap);
        }
        ext.max_received_push_id_plus1 = ext.max_received_push_id_plus1.max(push_id.saturating_add(1));
        Ok(H3Event::PushPromise { stream_id, push_id, head })
    }
    #[cold]
    #[inline(never)]
    fn handle_push_promise<'a>(&mut self, stream_id: u64, push_id: u64, encoded_field_section: &[u8], is_last: bool) -> Result<H3Event<'a>, H3Error> {
        if self.config.role != H3Role::Client || self.streams.get(stream_id).is_some_and(|e| (e.flags & (ST_TRAILERS_RECV | ST_TRAILERS_PEND | ST_CONNECT)) != 0) {
            self.cleanup_stream_on_err(stream_id);
            return Err(H3Error::FrameUnexpected);
        }
        let stream_blocked = !self.streams.is_idle() && self.streams.has_blocked(stream_id);
        if stream_blocked && self.streams.blocked_closed_or_has_trailers(stream_id).unwrap_or(false) {
            self.cleanup_stream_on_err(stream_id);
            return Err(H3Error::FrameUnexpected);
        }
        if !stream_blocked && !self.streams.has_active(stream_id) {
            bail_if!(self.streams.active_count() + self.streams.blocked_unstarted_count() >= self.config.max_concurrent_streams as usize, H3Error::MaxConcurrentStreamsExceeded);
        }
        bail_if!(self.local_max_push_id().is_none_or(|m| push_id > m) || self.ext.as_deref().is_some_and(|e| e.promised_pushes.contains(push_id)), H3Error::IdError);
        bail_if!(self.local_goaway_id != NO_ID && push_id >= self.local_goaway_id, H3Error::RequestRejected);
        let ric = match self.decode_section_or_block(stream_id, encoded_field_section, stream_blocked) {
            Ok(QpackDecodeStatus::Decoded(ric)) => ric,
            Ok(QpackDecodeStatus::Blocked { .. }) => {
                let level = self.lifecycle.app_data_level().unwrap_or(self.lifecycle.level());
                self.streams.push_blocked(stream_id, BlockedStreamMeta { fin: is_last, level, kind: BlockedKind::PushPromise(push_id) });
                return Ok(H3Event::HeadersBlocked { stream_id });
            }
            Err(e) => {
                self.cleanup_stream_on_err(stream_id);
                return Err(e);
            }
        };
        self.finalize_push_promise(stream_id, push_id, ric, is_last).inspect_err(|_| self.cleanup_stream_on_err(stream_id))
    }
    #[inline]
    fn cleanup_stream_on_err(&mut self, sid: u64) {
        if self.streams.has_blocked(sid) {
            self.reset_request_stream(sid);
        } else {
            self.remove_stream(sid);
            self.streams.clear_request_method(sid);
        }
    }
    #[cold]
    #[inline(never)]
    fn check_outbound_headers_stream<'a>(
        &self, stream_id: u64, (is_trailers, is_client_req, allow_ext_connect, _allow_wt_connect, track_prio): (bool, bool, bool, bool, bool), feed: impl FnOnce(&mut dyn FnMut(&[u8], &'a [u8])),
    ) -> Result<OutboundChecked<'a>, H3Error> {
        let (cfg, peer_max, mut total_size, mut size_exceeded) = (&self.config.header_security, self.peer_settings.max_field_section_size, 0u64, false);
        let mut val = OutboundHeaderValidator::new(outbound_mode(is_trailers, is_client_req));
        if is_client_req {
            val = val.with_allow_extended_connect(allow_ext_connect);
        }
        let (mut first_err, mut method_raw, mut protocol, mut has_capsule_hdr, mut prio, mut prio_updated, base_prio) = (
            None::<H3Error>,
            None::<&'a [u8]>,
            None::<&'a [u8]>,
            false,
            None::<H3Priority>,
            false,
            if !is_trailers && !is_client_req && track_prio { self.streams.stream_priority(stream_id) } else { H3Priority::DEFAULT },
        );
        feed(&mut |k, v| {
            total_size = total_size.saturating_add((k.len() as u64).saturating_add(v.len() as u64).saturating_add(32));
            if peer_max.is_some_and(|limit| total_size > limit) {
                size_exceeded = true;
            }
            if first_err.is_some() {
                return;
            }
            if let Err(e) = val.push(k, v, cfg).map_err(map_bin_err) {
                first_err = Some(e);
                return;
            }
            if is_client_req {
                match k {
                    b":method" => method_raw = Some(v),
                    b":protocol" => {
                        if !allow_ext_connect {
                            first_err = Some(H3Error::InvalidPseudoHeader);
                            return;
                        }
                        protocol = Some(v);
                    }
                    b"capsule-protocol" if crate::qpack::is_capsule_protocol_true(v) => has_capsule_hdr = true,
                    _ => {}
                }
            } else if !is_trailers && track_prio && k == b"priority" && prio.get_or_insert(base_prio).merge(v).is_some() {
                prio_updated = true;
            }
        });
        bail_if!(size_exceeded, H3Error::FieldSectionTooLarge);
        if let Some(e) = first_err {
            return Err(e);
        }
        let summary = val.finish(cfg).map_err(map_bin_err)?;
        if is_trailers {
            return Ok(OutboundChecked::default());
        }
        if is_client_req {
            Ok(OutboundChecked { method: summary.method, expected_body: summary.content_length, is_get_or_head: matches!(method_raw, Some(b"GET" | b"HEAD")), protocol, has_capsule_hdr, ..OutboundChecked::default() })
        } else {
            let (status, req_m) = (summary.status.unwrap_or(0), self.streams.request_method(stream_id));
            bail_if!(req_m == RequestMethod::Connect && (200..300).contains(&status) && summary.content_length.is_some(), H3Error::HeaderSecurity(SecureError::UnexpectedBody));
            Ok(OutboundChecked {
                expected_body: expected_response_body_len(status, summary.content_length, req_m),
                is_info: (100..200).contains(&status),
                is_2xx: (200..300).contains(&status),
                merged_prio: prio_updated.then_some(prio).flatten(),
                ..OutboundChecked::default()
            })
        }
    }
    #[cold]
    #[inline(never)]
    fn check_outbound_headers_slow<'a, I: Iterator<Item = (&'a [u8], &'a [u8])>>(&self, stream_id: u64, flags: (bool, bool, bool, bool, bool), headers: I) -> Result<OutboundChecked<'a>, H3Error> {
        self.check_outbound_headers_stream(stream_id, flags, |emit| {
            for (k, v) in headers {
                emit(k, v);
            }
        })
    }
    #[inline]
    fn make_outbound_val<'a, 'c>(
        cfg: &'c SecureConfig, peer_max: Option<u64>, req_m: RequestMethod, base_prio: H3Priority, hdr_len: usize, (is_trailers, is_client_req, track_prio): (bool, bool, bool),
        (body_len, fin, check_body): (usize, bool, bool),
    ) -> OutboundVal<'a, 'c> {
        let mode = outbound_mode(is_trailers, is_client_req);
        OutboundVal { hdr_len, is_trailers, is_client_req, track_prio, body_len, fin, check_body, peer_max, cfg, req_m, base_prio, val: OutboundHeaderValidator::new(mode), prio: None, prio_updated: false, ok: true }
    }
    #[inline(always)]
    fn apply_outbound_post_state(&mut self, stream_id: u64, checked: OutboundChecked<'_>, is_trailers: bool, fin: bool) {
        if (self.fast_flags & FAST_H3_DATAGRAM) != 0 {
            if !is_trailers && self.config.role == H3Role::Client {
                self.note_active_datagram_stream_cold(stream_id);
            } else if self.config.role == H3Role::Server && fin && (is_trailers || !checked.is_info) {
                self.clear_active_datagram_stream(stream_id);
            }
        }
        if let Some(m) = checked.method {
            if m != RequestMethod::Other {
                self.register_request_method(stream_id, m);
            }
        } else if !is_trailers && !checked.is_info && self.config.role == H3Role::Server {
            self.streams.clear_request_method(stream_id);
            if (stream_id & 0x03) == 0 && (!checked.is_2xx || (self.fast_flags & FAST_HAS_EXT) != 0) {
                self.on_server_response_connect_cold(stream_id, checked.is_2xx, fin);
            }
        }
    }
    #[inline]
    fn finish_outbound_headers(
        &mut self, stream_id: u64, checked: OutboundChecked<'_>, (is_trailers, body_len, fin): (bool, usize, bool), encode: impl FnOnce(&mut QpackEncoder) -> Result<usize, H3Error>,
    ) -> OutboundHdrResult {
        if !is_trailers {
            if checked.is_info {
                bail_if!(fin || body_len > 0, H3Error::FrameUnexpected);
            } else if let Some(exp) = checked.expected_body {
                let b = body_len as u64;
                bail_if!(b > exp || (fin && b != exp), H3Error::ContentLengthMismatch);
            }
        }
        let (is_ext_connect, is_wt_connect) =
            if checked.method == Some(RequestMethod::Connect) && self.config.role == H3Role::Client { self.check_client_ext_connect(stream_id, checked.protocol, checked.has_capsule_hdr)? } else { (false, false) };
        let written = encode(self.encoder_mut())?;
        self.apply_outbound_post_state(stream_id, checked, is_trailers, fin);
        if checked.method.is_some() {
            if is_wt_connect {
                self.ext_mut().wt_set_flag(stream_id, WT_ST_PENDING_CLIENT);
            } else if is_ext_connect {
                self.ext_mut().wt_set_flag(stream_id, WT_ST_EXT_CONNECT_PENDING);
            }
        }
        Ok((written, checked.expected_body, checked.is_info, checked.merged_prio))
    }
    #[cold]
    #[inline(never)]
    fn encode_headers_fallback_cold<'a, I: Iterator<Item = (&'a [u8], &'a [u8])>>(
        &mut self, stream_id: u64, (is_trailers, is_client_req, body_len, fin, track_prio): (bool, bool, usize, bool, bool), headers: I, encode: impl FnOnce(&mut QpackEncoder) -> Result<usize, H3Error>,
    ) -> OutboundHdrResult {
        let checked = self.check_outbound_headers_slow(stream_id, (is_trailers, is_client_req, self.peer_settings.enable_connect_protocol, self.peer_enable_webtransport(), track_prio), headers)?;
        self.finish_outbound_headers(stream_id, checked, (is_trailers, body_len, fin), encode)
    }
    #[inline(always)]
    fn prepare_outbound_ctx(&self, stream_id: u64, is_trailers: bool, track_prio: bool) -> Result<(bool, RequestMethod, H3Priority), H3Error> {
        let is_client_req = !is_trailers && self.config.role == H3Role::Client;
        bail_if!(is_client_req && self.peer_goaway_id != NO_ID && stream_id >= self.peer_goaway_id, H3Error::RequestRejected);
        Ok((
            is_client_req,
            if !is_trailers && !is_client_req { self.streams.request_method(stream_id) } else { RequestMethod::Other },
            if track_prio { self.streams.stream_priority(stream_id) } else { H3Priority::DEFAULT },
        ))
    }
    #[inline(always)]
    fn record_outbound_hdr_stats(&mut self, stream_id: u64, written: usize) {
        self.inc_stat_1(0);
        self.add_stat_bytes(2, written);
        self.emit_qlog_frame(true, stream_id, 0x01, written as u64);
    }
    #[inline(always)]
    fn complete_outbound_headers(&mut self, stream_id: u64, written: usize, checked: OutboundChecked<'_>, is_trailers: bool, fin: bool) -> OutboundHdrOk {
        self.apply_outbound_post_state(stream_id, checked, is_trailers, fin);
        self.record_outbound_hdr_stats(stream_id, written);
        (written, checked.expected_body, checked.is_info, checked.merged_prio)
    }
    #[inline(always)]
    fn encode_headers_modes_fused(
        &mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], (is_trailers, body_len, fin, track_prio): (bool, usize, bool, bool), out: &mut dyn ByteSink, mut encoder_stream_out: Option<&mut dyn ByteSink>,
    ) -> OutboundHdrResult {
        let (is_client_req, req_m, base_prio) = self.prepare_outbound_ctx(stream_id, is_trailers, track_prio)?;
        let mut val = Self::make_outbound_val(&self.config.header_security, self.peer_settings.max_field_section_size, req_m, base_prio, headers.len(), (is_trailers, is_client_req, track_prio), (body_len, fin, true));
        let (cfg, peer, seed, cap) = (&self.config, self.peer_settings, self.streams.hash_seed(), self.metadata_cap());
        let enc = self.encoder.get_or_insert_with(|| Self::alloc_encoder_box(cfg, peer, seed, cap));
        if let Some((written, checked)) = enc.encode_framed_modes_fused(stream_id, headers, out, encoder_stream_out.as_deref_mut(), &mut val)? {
            return Ok(self.complete_outbound_headers(stream_id, written, checked, is_trailers, fin));
        }
        let res = self.encode_headers_fallback_cold(stream_id, (is_trailers, is_client_req, body_len, fin, track_prio), headers.iter().map(|&(k, v, _)| (k, v)), |enc| {
            enc.encode_framed_headers_with_modes(stream_id, headers, out, encoder_stream_out)
        })?;
        self.record_outbound_hdr_stats(stream_id, res.0);
        Ok(res)
    }
    #[inline(always)]
    pub(crate) fn try_encode_headers_cached_into_slice(
        &mut self, stream_id: u64, headers: &[(&[u8], &[u8])], (body_len, fin, track_prio, merge_prio): (usize, bool, bool, bool), dst: &mut [u8],
    ) -> Result<Option<(usize, Option<u64>, bool)>, H3Error> {
        let Some(enc) = self.encoder.as_deref() else {
            return Ok(None);
        };
        if !enc.is_static_only() || enc.needs_capacity_announcement() {
            return Ok(None);
        }
        let fast_srv = (self.fast_flags & (FAST_CFG_SERVER | FAST_HAS_EXT)) == FAST_CFG_SERVER && !self.streams.has_slow_methods();
        let (is_client_req, req_m) = if fast_srv {
            (false, RequestMethod::Other)
        } else {
            let (c, m, _) = self.prepare_outbound_ctx(stream_id, false, false)?;
            (c, m)
        };
        let Some((wire, meta)) = enc.try_encode_framed_static_cached_slice(headers, 0) else {
            return Ok(None);
        };
        let wlen = wire.len();
        if wlen > dst.len() {
            return Ok(None);
        }
        let Some(checked) = OutboundVal::check_cached_raw(meta, &self.config.header_security, self.peer_settings.max_field_section_size, req_m, headers.len(), (false, is_client_req, track_prio), (body_len, fin, true))?
        else {
            return Ok(None);
        };
        if merge_prio && checked.merged_prio.is_some() {
            return Ok(None);
        }
        marbhttp_header_secure::binary_http::copy_short_inline(&mut dst[..wlen], wire);
        if !(fast_srv && checked.is_2xx) {
            self.apply_outbound_post_state(stream_id, checked, false, fin);
        }
        self.inc_stat_1(0);
        self.add_stat_bytes(2, wlen);
        if !fast_srv {
            self.emit_qlog_frame(true, stream_id, 0x01, wlen as u64);
        }
        Ok(Some((wlen, checked.expected_body, checked.is_info)))
    }
    #[inline(always)]
    fn check_tpl_cached_outbound<'a>(
        hdr_sec: &SecureConfig, max_fs: Option<u64>, req_m: RequestMethod, hdr_count: usize, flags: (bool, bool, bool), body: (usize, bool), tpl: (u8, &[u8], &[u8], u64, u16, crate::qpack_enc::OutboundMeta),
    ) -> Result<Option<OutboundChecked<'a>>, H3Error> {
        OutboundVal::check_tpl_cached_raw(tpl, hdr_sec, max_fs, req_m, hdr_count, flags, (body.0, body.1, true))
    }
    #[inline(never)]
    fn try_encode_static_tpl_fused(
        &mut self, stream_id: u64, headers: &[(&[u8], &[u8])], sens_mask: u32, (is_trailers, is_client_req, track_prio, req_m): (bool, bool, bool, RequestMethod), (body_len, fin): (usize, bool), out: &mut dyn ByteSink,
    ) -> Result<Option<OutboundHdrOk>, H3Error> {
        let Some(enc) = self.encoder.as_deref_mut() else {
            return Ok(None);
        };
        let (hdr_sec, max_fs) = (&self.config.header_security, self.peer_settings.max_field_section_size);
        if let Some((written, checked)) = enc.try_encode_framed_static_tpl(headers, sens_mask, out, |vk, vn, vv, fts, fmv, meta| {
            Self::check_tpl_cached_outbound(hdr_sec, max_fs, req_m, headers.len(), (is_trailers, is_client_req, track_prio), (body_len, fin), (vk, vn, vv, fts, fmv, meta))
        })? {
            return Ok(Some(self.complete_outbound_headers(stream_id, written, checked, is_trailers, fin)));
        }
        Ok(None)
    }
    #[inline]
    fn encode_headers_fused(
        &mut self, stream_id: u64, headers: &[(&[u8], &[u8])], sens_mask: u32, (is_trailers, body_len, fin, track_prio): (bool, usize, bool, bool), out: &mut dyn ByteSink,
        mut encoder_stream_out: Option<&mut dyn ByteSink>,
    ) -> OutboundHdrResult {
        let (is_client_req, req_m, base_prio) = self.prepare_outbound_ctx(stream_id, is_trailers, track_prio)?;
        let (cfg, peer, seed, cap) = (&self.config, self.peer_settings, self.streams.hash_seed(), self.metadata_cap());
        let enc = self.encoder.get_or_insert_with(|| Self::alloc_encoder_box(cfg, peer, seed, cap));
        let is_static = enc.is_static_only();
        let (hdr_sec, max_fs, flags) = (&self.config.header_security, self.peer_settings.max_field_section_size, (is_trailers, is_client_req, track_prio));
        if is_static {
            if !enc.prefer_static_tpl(headers)
                && let Some((wire, meta)) = enc.try_encode_framed_static_cached_slice(headers, sens_mask)
                && let Some(checked) = OutboundVal::check_cached_raw(meta, hdr_sec, max_fs, req_m, headers.len(), flags, (body_len, fin, true))?
            {
                let written = wire.len();
                out.try_extend_from_slice(wire).map_err(H3Error::from)?;
                return Ok(self.complete_outbound_headers(stream_id, written, checked, is_trailers, fin));
            }
            if let Some(res) = self.try_encode_static_tpl_fused(stream_id, headers, sens_mask, (is_trailers, is_client_req, track_prio, req_m), (body_len, fin), out)? {
                return Ok(res);
            }
        } else if let Some((written, checked)) = enc.try_encode_framed_dyn_cached(
            (stream_id, sens_mask, encoder_stream_out.is_some()),
            headers,
            out,
            |meta| OutboundVal::check_cached_raw(meta, hdr_sec, max_fs, req_m, headers.len(), flags, (body_len, fin, true)),
            |vk, vn, vv, fts, fmv, meta| Self::check_tpl_cached_outbound(hdr_sec, max_fs, req_m, headers.len(), flags, (body_len, fin), (vk, vn, vv, fts, fmv, meta)),
        )? {
            return Ok(self.complete_outbound_headers(stream_id, written, checked, is_trailers, fin));
        }
        let mut val = Self::make_outbound_val(&self.config.header_security, self.peer_settings.max_field_section_size, req_m, base_prio, headers.len(), flags, (body_len, fin, true));
        let encoded = if let Some(enc) = self.encoder.as_deref_mut() {
            if is_static {
                enc.encode_framed_static_fused_miss(headers, sens_mask, out, encoder_stream_out.as_deref_mut(), &mut val)?
            } else {
                enc.encode_framed_dyn_fused((stream_id, sens_mask, None), headers, out, encoder_stream_out.as_deref_mut(), &mut val, |_| Ok(()))?
            }
        } else {
            None
        };
        if let Some((written, checked)) = encoded {
            return Ok(self.complete_outbound_headers(stream_id, written, checked, is_trailers, fin));
        }
        let res = self.encode_headers_fallback_cold(stream_id, (is_trailers, is_client_req, body_len, fin, track_prio), headers.iter().copied(), |enc| {
            if sens_mask == 0 {
                enc.encode_framed_headers(stream_id, headers, out, encoder_stream_out)
            } else {
                enc.encode_framed_headers_with_sens_mask(stream_id, headers, sens_mask, out, encoder_stream_out)
            }
        })?;
        self.record_outbound_hdr_stats(stream_id, res.0);
        Ok(res)
    }
    #[inline(never)]
    fn encode_header_map_fast(
        &mut self, stream_id: u64, prefix: &[(&[u8], &[u8])], headers: &marbhttp_header_secure::HeaderMap, (is_trailer, skip_host, skip_protocol, body_len, fin): (bool, bool, bool, usize, bool), out: &mut dyn ByteSink,
        mut encoder_stream_out: Option<&mut dyn ByteSink>,
    ) -> OutboundHdrResult {
        if let Some(res) = crate::qpack_enc::with_header_map_stack(prefix, headers, (skip_host, skip_protocol), |slice, sens_mask| {
            self.ensure_open()?;
            bail_if!(stream_id > MAX_VARINT || (stream_id & 0x03) != 0x00, H3Error::IdError);
            let track_prio = !is_trailer && self.config.role == H3Role::Server && (stream_id & 0x03) == 0;
            self.encode_headers_fused(stream_id, slice, sens_mask, (is_trailer, body_len, fin, track_prio), out, encoder_stream_out.take())
        }) {
            return res;
        }
        self.encode_header_map_slow(stream_id, prefix, headers, (is_trailer, skip_host, skip_protocol, body_len, fin), out, encoder_stream_out)
    }
    #[inline]
    fn encode_header_map_checked(
        &mut self, stream_id: u64, prefix: &[(&[u8], &[u8])], headers: &marbhttp_header_secure::HeaderMap, flags: (bool, bool, bool, usize, bool), out: &mut dyn ByteSink, encoder_stream_out: Option<&mut dyn ByteSink>,
    ) -> OutboundHdrResult {
        if prefix.len().saturating_add(headers.len()) <= crate::qpack_enc::ENC_SEC_HDR_MAX {
            return self.encode_header_map_fast(stream_id, prefix, headers, flags, out, encoder_stream_out);
        }
        self.encode_header_map_slow(stream_id, prefix, headers, flags, out, encoder_stream_out)
    }
    #[cold]
    #[inline(never)]
    fn encode_header_map_slow(
        &mut self, stream_id: u64, prefix: &[(&[u8], &[u8])], headers: &marbhttp_header_secure::HeaderMap, (is_trailer, skip_host, skip_protocol, body_len, fin): (bool, bool, bool, usize, bool), out: &mut dyn ByteSink,
        encoder_stream_out: Option<&mut dyn ByteSink>,
    ) -> OutboundHdrResult {
        self.ensure_open()?;
        bail_if!(stream_id > MAX_VARINT || (stream_id & 0x03) != 0x00, H3Error::IdError);
        let track_prio = !is_trailer && self.config.role == H3Role::Server && (stream_id & 0x03) == 0;
        let (is_client_req, _, _) = self.prepare_outbound_ctx(stream_id, is_trailer, track_prio)?;
        let checked = self.check_outbound_headers_stream(stream_id, (is_trailer, is_client_req, self.peer_settings.enable_connect_protocol, self.peer_enable_webtransport(), track_prio), |emit| {
            crate::qpack_enc::for_each_header_map_entry(prefix, headers, (skip_host, skip_protocol), |name, value, _| {
                emit(name, value);
            });
        })?;
        let res = self.finish_outbound_headers(stream_id, checked, (is_trailer, body_len, fin), |enc| {
            enc.encode_header_map_heap_cold((Some(stream_id), true), prefix, headers, (skip_host, skip_protocol), out, encoder_stream_out)
        })?;
        self.record_outbound_hdr_stats(stream_id, res.0);
        Ok(res)
    }
    #[doc = "Encodes a client request `HEADERS` frame from a [`marbhttp_header_secure::RequestHead`] into any [`ByteSink`] (client role only)."]
    #[inline(always)]
    pub fn encode_request_head<S: ByteSink + ?Sized>(
        &mut self, stream_id: u64, head: &marbhttp_header_secure::RequestHead, scheme: &[u8], authority: Option<&[u8]>, out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>,
    ) -> Result<usize, H3Error> {
        self.encode_request_head_checked(stream_id, head, (scheme, authority), (0, false), out, encoder_stream_out).map(|(w, _, _, _)| w)
    }
    #[inline(always)]
    pub(crate) fn encode_request_head_checked<S: ByteSink + ?Sized>(
        &mut self, stream_id: u64, head: &marbhttp_header_secure::RequestHead, (scheme, authority): (&[u8], Option<&[u8]>), (body_len, fin): (usize, bool), out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>,
    ) -> OutboundHdrResult {
        self.encode_request_head_checked_dyn(stream_id, head, (scheme, authority), (body_len, fin), &mut as_dyn_sink(out), encoder_stream_out.map(|v| v as &mut dyn ByteSink))
    }
    #[inline(never)]
    fn encode_request_head_checked_dyn(
        &mut self, stream_id: u64, head: &marbhttp_header_secure::RequestHead, (scheme, authority): (&[u8], Option<&[u8]>), (body_len, fin): (usize, bool), out: &mut dyn ByteSink,
        encoder_stream_out: Option<&mut dyn ByteSink>,
    ) -> OutboundHdrResult {
        bail_if!(self.config.role != H3Role::Client, H3Error::FrameUnexpected);
        let pfx = marbhttp_header_secure::binary_http::build_request_head_prefix(head, scheme, authority, true);
        self.encode_header_map_checked(stream_id, pfx.as_slice(), head.headers(), (false, pfx.skip_host, pfx.skip_protocol, body_len, fin), out, encoder_stream_out)
    }
    #[doc = "Encodes a server response `HEADERS` frame from a [`marbhttp_header_secure::ResponseHead`] into any [`ByteSink`] (server role only)."]
    #[inline(always)]
    pub fn encode_response_head<S: ByteSink + ?Sized>(&mut self, stream_id: u64, head: &marbhttp_header_secure::ResponseHead, out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
        self.encode_response_head_checked(stream_id, head, 0, false, out, encoder_stream_out).map(|(w, _, _, _)| w)
    }
    #[inline(always)]
    pub(crate) fn encode_response_head_checked<S: ByteSink + ?Sized>(
        &mut self, stream_id: u64, head: &marbhttp_header_secure::ResponseHead, body_len: usize, fin: bool, out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>,
    ) -> OutboundHdrResult {
        self.encode_response_head_checked_dyn(stream_id, head, body_len, fin, &mut as_dyn_sink(out), encoder_stream_out.map(|v| v as &mut dyn ByteSink))
    }
    #[inline(never)]
    fn encode_response_head_checked_dyn(
        &mut self, stream_id: u64, head: &marbhttp_header_secure::ResponseHead, body_len: usize, fin: bool, out: &mut dyn ByteSink, encoder_stream_out: Option<&mut dyn ByteSink>,
    ) -> OutboundHdrResult {
        bail_if!(self.config.role != H3Role::Server, H3Error::FrameUnexpected);
        let status_bytes = marbhttp_header_secure::binary_http::format_status_bytes(head.status());
        let prefix = marbhttp_header_secure::binary_http::response_head_prefix(&status_bytes);
        self.encode_header_map_checked(stream_id, &prefix, head.headers(), (false, false, false, body_len, fin), out, encoder_stream_out)
    }
    #[doc = "Encodes the local HTTP/3 Control unidirectional stream preamble (`0x00`) and initial `SETTINGS` frame into any [`ByteSink`]."]
    #[inline(always)]
    pub fn encode_local_control_stream<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, H3Error> {
        self.encode_local_control_stream_dyn(&mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn encode_local_control_stream_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        self.ensure_app_data()?;
        crate::write_atomic(out, |out| {
            UniStreamType::Control.encode(out)?;
            let (mut s, mut len, mut has_grease) = ([H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 0 }; 32], 3usize, false);
            (s[0], s[1], s[2]) = (
                H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: self.config.qpack_max_table_capacity as u64 },
                H3Setting { id: H3SettingId::MaxFieldSectionSize, value: self.config.max_field_section_size as u64 },
                H3Setting { id: H3SettingId::QpackBlockedStreams, value: self.config.qpack_blocked_streams },
            );
            for (cond, id, value) in [
                (self.config.enable_connect_protocol, H3SettingId::EnableConnectProtocol, 1),
                (self.config.enable_h3_datagram, H3SettingId::H3Datagram, 1),
                (self.config.enable_webtransport, H3SettingId::EnableWebTransport, 1),
                (self.config.webtransport_max_sessions > 0, H3SettingId::WebTransportMaxSessions, self.config.webtransport_max_sessions),
                (self.config.wt_enabled, H3SettingId::WtEnabled, 1),
                (self.config.wt_max_sessions > 0, H3SettingId::WtMaxSessions, self.config.wt_max_sessions),
                (self.config.wt_initial_max_data > 0, H3SettingId::WtInitialMaxData, self.config.wt_initial_max_data),
                (self.config.wt_initial_max_streams_uni > 0, H3SettingId::WtInitialMaxStreamsUni, self.config.wt_initial_max_streams_uni),
                (self.config.wt_initial_max_streams_bidi > 0, H3SettingId::WtInitialMaxStreamsBidi, self.config.wt_initial_max_streams_bidi),
            ] {
                if cond {
                    s[len] = H3Setting { id, value };
                    len += 1;
                }
            }
            for &cs in self.custom_settings() {
                has_grease |= cs.id == H3SettingId::Unknown(0x21);
                s[len] = cs;
                len += 1;
            }
            if self.config.grease && !has_grease {
                s[len] = H3Setting { id: H3SettingId::Unknown(0x21), value: 0 };
                len += 1;
            }
            encode_h3_settings(&s[..len], out)?;
            if self.config.grease {
                encode_h3_frame(&H3Frame::Unknown { frame_type: 0x21, payload: &[] }, out)?;
            }
            Ok(())
        })
    }
    #[doc = "Registers a peer-initiated unidirectional stream by decoding its stream type VarInt."]
    pub fn open_uni_stream(&mut self, stream_id: u64, buf: &[u8]) -> Result<(UniStreamType, usize), H3Error> {
        self.ensure_app_data()?;
        self.check_peer_stream_id(stream_id, true)?;
        let (stream_type, consumed) = UniStreamType::decode(buf)?;
        self.open_uni_stream_decoded(stream_id, stream_type)?;
        Ok((stream_type, consumed))
    }
    pub(crate) fn open_uni_stream_decoded(&mut self, stream_id: u64, stream_type: UniStreamType) -> Result<(), H3Error> {
        if stream_type == UniStreamType::Push && self.config.role == H3Role::Server {
            self.record_error(H3Error::StreamCreationError, Some(stream_id));
            return Err(H3Error::StreamCreationError);
        }
        if stream_type == UniStreamType::WebTransport && !self.local_enable_webtransport() && self.active_webtransport_session_count() == 0 {
            self.record_error(H3Error::StreamCreationError, Some(stream_id));
            return Err(H3Error::StreamCreationError);
        }
        let slot = match stream_type {
            UniStreamType::Control => Some(&mut self.control_stream_id),
            UniStreamType::QpackEncoder => Some(&mut self.qpack_encoder_stream_id),
            UniStreamType::QpackDecoder => Some(&mut self.qpack_decoder_stream_id),
            _ => None,
        };
        if let Some(slot) = slot {
            if *slot != NO_ID {
                self.record_error(H3Error::DuplicateCriticalStream, Some(stream_id));
                return Err(H3Error::DuplicateCriticalStream);
            }
            *slot = stream_id;
        } else if let UniStreamType::Unknown(raw) = stream_type
            && self.is_extension_uni_stream_type_registered(raw)
        {
            let max_uni = self.config.max_uni_streams;
            let ext = self.ext_mut();
            if ext.ext_uni_streams.contains_key(stream_id) {
                self.record_error(H3Error::IdError, Some(stream_id));
                return Err(H3Error::IdError);
            }
            if ext.ext_uni_streams.len() >= max_uni {
                self.record_error(H3Error::MaxConcurrentStreamsExceeded, Some(stream_id));
                return Err(H3Error::MaxConcurrentStreamsExceeded);
            }
            ext.ext_uni_streams.insert(stream_id, raw);
            ext.cold_stats.extension_uni_streams_opened += 1;
        }
        self.emit_qlog(H3QlogEvent::StreamTypeSet { owner: H3QlogOwner::Remote, stream_id, stream_type: stream_type.as_u64() });
        Ok(())
    }
    #[inline]
    fn note_control_frame(&mut self) -> Result<(), H3Error> {
        let next = self.control_frame_streak.saturating_add(1);
        bail_if!(next > self.config.max_control_frames, H3Error::ControlFrameLimitExceeded);
        self.control_frame_streak = next;
        self.fast_flags |= FAST_HAS_STREAK;
        Ok(())
    }
    #[doc = "Processes a single HTTP/3 frame from the peer's Control stream (`0x00`), enforcing RFC 9114 §6.2.1 & role rules."]
    pub fn feed_control_frame<'a>(&mut self, buf: &'a [u8]) -> Result<(H3Event<'a>, usize), H3Error> {
        self.ensure_open()?;
        let allow_init_client_settings =
            self.config.role == H3Role::Client && self.lifecycle.level() == EncryptionLevel::Initial && self.control_stream_id == NO_ID && !self.remote_settings_received() && buf.first() == Some(&0x04);
        bail_if!(self.lifecycle.app_data_level().is_none() && !allow_init_client_settings, H3Error::InvalidEncryptionState);
        let (frame, consumed) = parse_h3_frame(buf, self.config.max_frame_payload_size)?;
        let control_id = if self.control_stream_id != NO_ID {
            self.control_stream_id
        } else if self.config.role == H3Role::Server {
            2
        } else {
            3
        };
        if !self.remote_settings_received() {
            let H3Frame::Settings { payload } = frame else {
                self.record_error(H3Error::MissingSettings, Some(control_id));
                return Err(H3Error::MissingSettings);
            };
            let settings = match self.parse_and_apply_settings(payload) {
                Ok(s) => s,
                Err(e) => {
                    self.record_error(e, Some(control_id));
                    return Err(e);
                }
            };
            self.fast_flags |= FAST_REMOTE_SETTINGS_RECV;
            self.inc_stat_1(1);
            self.emit_qlog(H3QlogEvent::FrameParsed { stream_id: control_id, frame_type: 0x04, length: payload.len() as u64 });
            self.emit_qlog(H3QlogEvent::ParametersSet {
                owner: H3QlogOwner::Remote,
                max_field_section_size: settings.max_field_section_size,
                qpack_max_table_capacity: settings.qpack_max_table_capacity,
                qpack_blocked_streams: settings.qpack_blocked_streams,
                enable_connect_protocol: settings.enable_connect_protocol,
                h3_datagram: settings.h3_datagram,
            });
            return Ok((H3Event::Settings(settings), consumed));
        }
        self.note_control_frame()?;
        let (event, ft_raw, flen) = match frame {
            H3Frame::Settings { .. } | H3Frame::Data { .. } | H3Frame::Headers { .. } | H3Frame::PushPromise { .. } => {
                self.record_error(H3Error::FrameUnexpected, Some(control_id));
                return Err(H3Error::FrameUnexpected);
            }
            H3Frame::GoAway { id } => {
                bail_if!((self.config.role == H3Role::Client && (id & 0x03) != 0) || (self.peer_goaway_id != NO_ID && id > self.peer_goaway_id), H3Error::IdError);
                self.peer_goaway_id = id;
                (H3Event::GoAway { id }, 0x07, consumed as u64)
            }
            H3Frame::CancelPush { push_id } => {
                self.record_cancel_push(push_id)?;
                (H3Event::CancelPush { push_id }, 0x03, consumed as u64)
            }
            H3Frame::MaxPushId { push_id } => {
                bail_if!(self.config.role == H3Role::Client, H3Error::FrameUnexpected);
                bail_if!(self.peer_max_push_id().is_some_and(|p| push_id < p), H3Error::IdError);
                self.ext_mut().peer_max_push_id = Some(push_id);
                (H3Event::MaxPushId { push_id }, 0x0d, consumed as u64)
            }
            H3Frame::Origin { payload } => {
                bail_if!(self.config.role == H3Role::Server, H3Error::FrameUnexpected);
                for entry in H3OriginIter::new(payload) {
                    entry?;
                }
                (H3Event::Origin { payload }, 0x0c, payload.len() as u64)
            }
            H3Frame::PriorityUpdateRequest { element_id, priority_field_value } => {
                bail_if!(self.config.role == H3Role::Client, H3Error::FrameUnexpected);
                bail_if!((element_id & 0x03) != 0, H3Error::IdError);
                if (self.local_goaway_id == NO_ID || element_id < self.local_goaway_id)
                    && let Some(prio) = H3Priority::parse(priority_field_value)
                {
                    let cap = self.metadata_cap();
                    self.streams.record_priority(element_id, prio, true, cap, self.qpack.is_stream_blocked(element_id));
                }
                (H3Event::PriorityUpdate { is_push: false, element_id, priority_field_value }, 0x0f0700, priority_field_value.len() as u64)
            }
            H3Frame::PriorityUpdatePush { element_id, priority_field_value } => {
                bail_if!(self.config.role == H3Role::Client, H3Error::FrameUnexpected);
                bail_if!(self.peer_max_push_id().is_none_or(|m| element_id > m), H3Error::IdError);
                if !self.ext.as_deref().is_some_and(|e| e.cancelled_pushes.contains(element_id))
                    && let Some(prio) = H3Priority::parse(priority_field_value)
                {
                    let cap = self.metadata_cap();
                    self.ext_mut().push_priorities.record(element_id, prio, true, false, cap);
                }
                (H3Event::PriorityUpdate { is_push: true, element_id, priority_field_value }, 0x0f0701, priority_field_value.len() as u64)
            }
            H3Frame::Unknown { frame_type, payload } => (self.unknown_frame_event(frame_type, control_id, payload), frame_type, payload.len() as u64),
        };
        self.inc_stat_1(1);
        self.emit_qlog_frame(false, control_id, ft_raw, flen);
        Ok((event, consumed))
    }
    fn parse_and_apply_settings(&mut self, payload: &[u8]) -> Result<PeerSettings, H3Error> {
        let (mut seen, mut out, mut unk_vec, mut unk_seen) = (0u16, PeerSettings::default(), Vec::<H3Setting>::new(), IntSet::with_seed(self.hash_seed()));
        for item in H3SettingsIter::new(payload) {
            let s = item?;
            let bit: u16 = match s.id {
                H3SettingId::QpackMaxTableCapacity => (out.qpack_max_table_capacity = s.value, 1).1,
                H3SettingId::MaxFieldSectionSize => (out.max_field_section_size = Some(s.value), 2).1,
                H3SettingId::QpackBlockedStreams => (out.qpack_blocked_streams = s.value, 4).1,
                H3SettingId::EnableConnectProtocol => (out.enable_connect_protocol = s.value == 1, 8).1,
                H3SettingId::H3Datagram => (out.h3_datagram = s.value == 1, 16).1,
                H3SettingId::EnableWebTransport => (out.enable_webtransport = s.value == 1, 32).1,
                H3SettingId::WebTransportMaxSessions => (out.webtransport_max_sessions = s.value, 64).1,
                H3SettingId::WtEnabled => (out.wt_enabled = s.value == 1, 128).1,
                H3SettingId::WtMaxSessions => (out.wt_max_sessions = s.value, 256).1,
                H3SettingId::WtInitialMaxData => (out.wt_initial_max_data = s.value, 512).1,
                H3SettingId::WtInitialMaxStreamsUni => (out.wt_initial_max_streams_uni = s.value, 1024).1,
                H3SettingId::WtInitialMaxStreamsBidi => (out.wt_initial_max_streams_bidi = s.value, 2048).1,
                H3SettingId::Unknown(raw) => {
                    bail_if!(unk_vec.len() >= 64 || unk_seen.contains(raw), H3Error::SettingsError);
                    unk_seen.insert(raw);
                    unk_vec.push(s);
                    0
                }
            };
            bail_if!((seen & bit) != 0, H3Error::SettingsError);
            seen |= bit;
        }
        if let Some(z) = self.zero_rtt_peer_settings() {
            bail_if!(
                (z.qpack_max_table_capacity > 0 && out.qpack_max_table_capacity != z.qpack_max_table_capacity)
                    || out.qpack_blocked_streams < z.qpack_blocked_streams
                    || (z.enable_connect_protocol && !out.enable_connect_protocol)
                    || (z.h3_datagram && !out.h3_datagram)
                    || (z.enable_webtransport && !out.enable_webtransport)
                    || out.webtransport_max_sessions < z.webtransport_max_sessions
                    || (z.wt_enabled && !out.wt_enabled)
                    || out.wt_max_sessions < z.wt_max_sessions
                    || out.wt_initial_max_data < z.wt_initial_max_data
                    || out.wt_initial_max_streams_uni < z.wt_initial_max_streams_uni
                    || out.wt_initial_max_streams_bidi < z.wt_initial_max_streams_bidi
                    || matches!((z.max_field_section_size, out.max_field_section_size), (None, Some(_)))
                    || matches!((z.max_field_section_size, out.max_field_section_size), (Some(o), Some(n)) if n < o),
                H3Error::SettingsError
            );
        }
        if !unk_vec.is_empty() {
            self.ext_mut().unknown_peer_settings = unk_vec;
        } else if let Some(ext) = self.ext.as_deref_mut() {
            ext.unknown_peer_settings.clear();
        }
        self.apply_peer_settings(out);
        Ok(out)
    }
    pub(crate) fn poll_unblocked_with_stream(&mut self) -> Option<(u64, Result<H3Event<'static>, H3Error>)> {
        let (stream_id, decode_res) = self.qpack.pop_unblocked_with_stream(&mut self.scratch)?;
        let decode_err = decode_res.is_err();
        if (stream_id & 0x03) == 0x03 {
            let Some(meta) = self.ext.as_deref_mut().and_then(|e| {
                let (m, empty) = {
                    let q = e.blocked_push_meta.get_mut(stream_id)?;
                    (q.pop(|m| m.is_trailers), q.is_empty())
                };
                if empty {
                    e.blocked_push_meta.remove(stream_id);
                }
                m
            }) else {
                return Some((stream_id, Err(H3Error::IdError)));
            };
            let res = decode_res.and_then(|ric| self.finalize_push_headers(stream_id, meta.push_id, ric, meta.fin, meta.is_trailers));
            if res.is_err() {
                self.abort_push_stream(stream_id, meta.push_id, decode_err);
            }
            return Some((stream_id, res));
        }
        let meta = self.streams.pop_blocked(stream_id, self.qpack.is_stream_blocked(stream_id)).unwrap_or(BlockedStreamMeta {
            fin: false,
            level: self.lifecycle.app_data_level().unwrap_or(self.lifecycle.level()),
            kind: BlockedKind::Headers,
        });
        let res = decode_res.and_then(|ric| match meta.kind {
            BlockedKind::PushPromise(push_id) => self.finalize_push_promise(stream_id, push_id, ric, meta.fin),
            BlockedKind::Headers => self.finalize_decoded_headers(stream_id, ric, meta.fin, meta.level, false, false),
            BlockedKind::Trailers => self.finalize_decoded_headers(stream_id, ric, meta.fin, meta.level, true, false),
        });
        if res.is_err() {
            let cancelled = self.streams.abort_stream(stream_id, self.config.role, &mut self.qpack);
            if cancelled {
                self.push_decoder_inst(QpackDecoderInstruction::StreamCancellation(stream_id));
            }
            if self.ext.is_some() {
                self.cleanup_ext_stream_cold(stream_id);
            }
            if decode_err && !cancelled {
                self.push_decoder_inst(QpackDecoderInstruction::StreamCancellation(stream_id));
            }
        }
        Some((stream_id, res))
    }
    #[cold]
    #[inline(never)]
    fn check_bidi_stream_slow(&self, stream_id: u64) -> Result<EncryptionLevel, H3Error> {
        let level = self.ensure_app_data()?;
        bail_if!(stream_id > MAX_VARINT || (stream_id & 0x03) != 0x00, H3Error::IdError);
        Ok(level)
    }
    #[inline(always)]
    fn check_bidi_stream(&self, stream_id: u64) -> Result<EncryptionLevel, H3Error> {
        if self.lifecycle.is_one_rtt_open() {
            bail_if!(stream_id > MAX_VARINT || (stream_id & 0x03) != 0x00, H3Error::IdError);
            return Ok(EncryptionLevel::OneRtt);
        }
        self.check_bidi_stream_slow(stream_id)
    }
    #[cold]
    #[inline(never)]
    fn feed_request_frame_slow<'a>(&mut self, stream_id: u64, buf: &'a [u8], fin: bool, level: EncryptionLevel) -> Result<(H3Event<'a>, usize), H3Error> {
        let (frame, consumed) = match parse_h3_request_frame(buf, self.config.max_frame_payload_size, self.config.role == H3Role::Client) {
            Ok(v) => v,
            Err(H3Error::Incomplete) => return Err(H3Error::Incomplete),
            Err(e) => {
                self.cleanup_stream_on_err(stream_id);
                return Err(e);
            }
        };
        let is_last = fin && consumed == buf.len();
        let ev = match frame {
            H3Frame::PushPromise { push_id, encoded_field_section } => self.handle_push_promise(stream_id, push_id, encoded_field_section, is_last)?,
            H3Frame::Headers { encoded_field_section } => self.dispatch_request_frame(stream_id, H3FrameType::Headers, encoded_field_section, is_last, level)?,
            H3Frame::Data { payload } => self.dispatch_request_frame(stream_id, H3FrameType::Data, payload, is_last, level)?,
            H3Frame::Unknown { frame_type, payload } => self.dispatch_request_frame(stream_id, H3FrameType::Unknown(frame_type), payload, is_last, level)?,
            _ => {
                self.cleanup_stream_on_err(stream_id);
                return Err(H3Error::FrameUnexpected);
            }
        };
        Ok((ev, consumed))
    }
    #[inline(always)]
    pub(crate) fn try_feed_request_headers_data_fin<'a, F: FnMut(H3Event<'a>, &Self)>(&mut self, stream_id: u64, data: &'a [u8], on_event: &mut F) -> bool {
        if self.lifecycle.is_one_rtt_open()
            && (stream_id & 0xc000_0000_0000_0003) == 0
            && (self.fast_flags & (FAST_CFG_SERVER | FAST_HAS_GOAWAY | FAST_HAS_EXT | FAST_HAS_STREAK)) == FAST_CFG_SERVER
            && self.streams.is_idle()
            && self.config.max_concurrent_streams > 0
            && let Some(&c1) = data.first_chunk::<3>()
            && c1[0] == 1
            && c1[1] < 0x80
        {
            let (hlen1, plen1) = if c1[1] < 0x40 { (2usize, c1[1] as usize) } else { (3usize, (((c1[1] & 0x3f) as usize) << 8) | (c1[2] as usize)) };
            let end1 = hlen1 + plen1;
            let max_p = self.config.max_frame_payload_size;
            if plen1 <= max_p
                && end1 + 2 <= data.len()
                && let rest = &data[end1..]
                && rest[0] == 0
                && rest[1] < 0x80
            {
                let (hlen2, plen2) = if rest[1] < 0x40 {
                    (2usize, rest[1] as usize)
                } else if rest.len() >= 3 {
                    (3usize, (((rest[1] & 0x3f) as usize) << 8) | (rest[2] as usize))
                } else {
                    return false;
                };
                if plen2 <= max_p && hlen2 + plen2 == rest.len() && (plen2 as u64) <= self.config.max_body {
                    let hdr_sec = &data[hlen1..end1];
                    let fast_head = if let Some(cl_opt) = self.scratch.try_cached_conn_request_cl::<false>(hdr_sec) {
                        cl_opt.is_none_or(|cl| cl <= self.config.max_body && cl == plen2 as u64).then(|| H3RequestHead::from(self.scratch.cached_conn_request_head(cl_opt)))
                    } else if hdr_sec.len() >= 2
                        && (hdr_sec[0] | hdr_sec[1]) == 0
                        && matches!(self.qpack.try_decode_static_template_inline(&hdr_sec[2..], &mut self.scratch, self.config.max_field_section_size), Ok(true))
                        && let Some((h, false)) = self.scratch.try_fast_request(&self.config.header_security)
                        && h.content_length.is_none_or(|cl| cl <= self.config.max_body && cl == plen2 as u64)
                    {
                        Some(H3RequestHead::from(h))
                    } else {
                        None
                    };
                    if let Some(head) = fast_head {
                        self.note_accepted_request_fast(stream_id);
                        let (f, c1) = self.stats.0[1].overflowing_add(2);
                        let (b3, c3) = self.stats.0[3].overflowing_add(hdr_sec.len() as u32);
                        let (b5, c5) = self.stats.0[5].overflowing_add(plen2 as u32);
                        let (s6, c6) = self.stats.0[6].overflowing_add(1);
                        let (s7, c7) = self.stats.0[7].overflowing_add(1);
                        (self.stats.0[1], self.stats.0[3], self.stats.0[5], self.stats.0[6], self.stats.0[7]) = (f, b3, b5, s6, s7);
                        let hi3 = ((hdr_sec.len() as u64) >> 32) + u64::from(c3);
                        let hi5 = ((plen2 as u64) >> 32) + u64::from(c5);
                        if ((c1 as u64) | (c6 as u64) | (c7 as u64) | hi3 | hi5) != 0 {
                            self.add_stat_hi_pair_cold(c1, c6, 6, 3, hi3 as u32);
                            if c7 || hi5 != 0 {
                                self.add_stat_hi_pair_cold(false, c7, 7, 5, hi5 as u32);
                            }
                        }
                        on_event(H3Event::RequestHeaders { stream_id, head, fin: false, level: EncryptionLevel::OneRtt }, self);
                        on_event(H3Event::Data { stream_id, data: &rest[hlen2..], fin: true }, self);
                        return true;
                    }
                }
            }
        }
        false
    }
    #[inline(always)]
    pub(crate) fn feed_request_frame_with<'a, F: FnOnce(H3Event<'a>, &Self)>(&mut self, stream_id: u64, buf: &'a [u8], fin: bool, on_event: F) -> Result<(bool, usize), H3Error> {
        if buf.first().is_some_and(|&b| (b & 0x3f) == 0)
            && (buf[0] != 0 || buf.get(1).is_some_and(|&b| b >= 0x80) || self.config.max_frame_payload_size < 16_384)
            && crate::H3FrameHeader::decode(buf).is_ok_and(|(h, _)| h.frame_type == H3FrameType::Data && h.length > self.config.max_frame_payload_size as u64)
        {
            return Err(H3Error::Incomplete);
        }
        let (ev, consumed) = self.feed_request_frame(stream_id, buf, fin)?;
        let blocked = matches!(ev, H3Event::HeadersBlocked { .. });
        on_event(ev, self);
        Ok((blocked, consumed))
    }
    #[doc = "Processes a single HTTP/3 frame from a client-initiated bidirectional stream (`stream_id % 4 == 0`)."]
    #[inline(always)]
    pub fn feed_request_frame<'a>(&mut self, stream_id: u64, buf: &'a [u8], fin: bool) -> Result<(H3Event<'a>, usize), H3Error> {
        let level = if self.lifecycle.is_one_rtt_open() {
            bail_if!((stream_id & 0xc000_0000_0000_0003) != 0, H3Error::IdError);
            if let Some(&c3) = buf.first_chunk::<3>()
                && ((c3[0] <= 1) & (c3[1] < 0x80))
            {
                let (hlen, plen) = if c3[1] < 0x40 { (2usize, c3[1] as usize) } else { (3usize, (((c3[1] & 0x3f) as usize) << 8) | (c3[2] as usize)) };
                if plen <= self.config.max_frame_payload_size {
                    let consumed = hlen + plen;
                    if buf.len() < consumed {
                        return Err(H3Error::Incomplete);
                    }
                    let (payload, is_last) = (&buf[hlen..consumed], fin && consumed == buf.len());
                    if c3[0] == 0 {
                        self.handle_request_data(stream_id, payload, is_last)?;
                        return Ok((H3Event::Data { stream_id, data: payload, fin: is_last }, consumed));
                    }
                    return Ok((self.handle_request_headers::<true>(stream_id, payload, is_last, EncryptionLevel::OneRtt)?, consumed));
                }
            }
            EncryptionLevel::OneRtt
        } else {
            self.check_bidi_stream_slow(stream_id)?
        };
        self.feed_request_frame_slow(stream_id, buf, fin, level)
    }
    #[inline]
    fn dispatch_request_frame<'a>(&mut self, stream_id: u64, frame_type: H3FrameType, payload: &'a [u8], is_last: bool, level: EncryptionLevel) -> Result<H3Event<'a>, H3Error> {
        match frame_type {
            H3FrameType::Headers => self.handle_request_headers::<false>(stream_id, payload, is_last, level),
            H3FrameType::Data => {
                self.handle_request_data(stream_id, payload, is_last)?;
                Ok(H3Event::Data { stream_id, data: payload, fin: is_last })
            }
            H3FrameType::PushPromise => {
                if self.config.role != H3Role::Client {
                    self.cleanup_stream_on_err(stream_id);
                    self.record_error(H3Error::FrameUnexpected, Some(stream_id));
                    return Err(H3Error::FrameUnexpected);
                }
                let (push_id, n) = decode_varint(payload).map_err(|_| H3Error::FrameError)?;
                let ev = self.handle_push_promise(stream_id, push_id, &payload[n..], is_last)?;
                self.inc_stat_1(1);
                self.add_stat_bytes(3, payload.len() - n);
                self.emit_qlog_frame(false, stream_id, 0x05, payload.len() as u64);
                Ok(ev)
            }
            H3FrameType::Unknown(frame_type) => {
                self.note_control_frame()?;
                if is_last {
                    self.finish_request_stream(stream_id)?;
                }
                self.inc_stat_1(1);
                self.emit_qlog_frame(false, stream_id, frame_type, payload.len() as u64);
                Ok(self.unknown_frame_event(frame_type, stream_id, payload))
            }
            _ => {
                self.cleanup_stream_on_err(stream_id);
                self.record_error(H3Error::FrameUnexpected, Some(stream_id));
                Err(H3Error::FrameUnexpected)
            }
        }
    }
    #[inline]
    pub(crate) fn feed_request_frame_parsed<'a>(&mut self, stream_id: u64, frame_type: H3FrameType, payload: &'a [u8], is_last: bool) -> Result<H3Event<'a>, H3Error> {
        let level = self.check_bidi_stream(stream_id)?;
        self.dispatch_request_frame(stream_id, frame_type, payload, is_last, level)
    }
    #[doc = "Delivers an incremental `DATA` frame payload chunk on a bidirectional stream without buffering the full frame."]
    #[inline]
    pub fn feed_request_data_chunk<'a>(&mut self, stream_id: u64, data: &'a [u8], fin: bool) -> Result<H3Event<'a>, H3Error> {
        let _ = self.check_bidi_stream(stream_id)?;
        self.handle_request_data(stream_id, data, fin)?;
        Ok(H3Event::Data { stream_id, data, fin })
    }
    #[doc = "Client-role alias for [`Self::feed_request_frame`] to process incoming response `HEADERS`/`DATA`/trailers frames."]
    #[inline]
    pub fn feed_response_frame<'a>(&mut self, stream_id: u64, buf: &'a [u8], fin: bool) -> Result<(H3Event<'a>, usize), H3Error> {
        self.feed_request_frame(stream_id, buf, fin)
    }

    #[cold]
    #[inline(never)]
    fn check_blocked_stream_trailers(&self, stream_id: u64) -> Result<bool, H3Error> {
        let Some(closed_or_trl) = self.streams.blocked_closed_or_has_trailers(stream_id) else {
            return Err(H3Error::FrameUnexpected);
        };
        bail_if!(closed_or_trl || self.streams.get(stream_id).is_some_and(RequestStreamState::is_connect_tunnel), H3Error::FrameUnexpected);
        Ok(self.config.role == H3Role::Server || self.streams.get(stream_id).is_some_and(|e| (e.flags & ST_AWAIT_FINAL) == 0))
    }
    #[cold]
    #[inline(never)]
    fn check_existing_stream_trailers(&mut self, stream_id: u64) -> Result<bool, H3Error> {
        let Some(entry) = self.streams.get(stream_id) else {
            return Err(H3Error::FrameUnexpected);
        };
        if (entry.flags & (ST_TRAILERS_RECV | ST_TRAILERS_PEND | ST_CONNECT)) != 0 {
            if (entry.flags & ST_TRAILERS_PEND) != 0 {
                self.reset_request_stream(stream_id);
            } else {
                self.remove_stream(stream_id);
            }
            return Err(H3Error::FrameUnexpected);
        }
        Ok((entry.flags & ST_AWAIT_FINAL) == 0)
    }
    #[cold]
    #[inline(never)]
    fn record_blocked_headers<'a>(&mut self, stream_id: u64, fin: bool, level: EncryptionLevel, is_trailers: bool) -> H3Event<'a> {
        if self.config.role == H3Role::Server && !is_trailers {
            self.max_received_stream_id_plus1 = self.max_received_stream_id_plus1.max(stream_id + 1);
        }
        if is_trailers && let Some(e) = self.streams.get_mut(stream_id) {
            e.flags |= ST_TRAILERS_PEND;
        }
        self.streams.push_blocked(stream_id, BlockedStreamMeta { fin, level, kind: if is_trailers { BlockedKind::Trailers } else { BlockedKind::Headers } });
        H3Event::HeadersBlocked { stream_id }
    }
    #[cold]
    #[inline(never)]
    fn emit_section_ack_cold(&mut self, stream_id: u64, ric: u64) -> Result<(), H3Error> {
        if ric == 0 {
            return Ok(());
        }
        bail_if!(!self.push_decoder_inst(QpackDecoderInstruction::SectionAck(stream_id)), H3Error::FrameTooLarge);
        self.qpack.note_section_acknowledged(ric);
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn record_header_priority_cold(&mut self, stream_id: u64, prio_span: marbhttp_header_secure::Span) {
        if let Some(prio) = H3Priority::parse(prio_span.as_slice(self.header_scratch().buffer())) {
            let cap = self.metadata_cap();
            self.streams.record_priority(stream_id, prio, false, cap, self.qpack.is_stream_blocked(stream_id));
        }
    }
    #[cold]
    #[inline(never)]
    fn finalize_trailers<'a>(&mut self, stream_id: u64, ric: u64, fin: bool) -> Result<H3Event<'a>, H3Error> {
        let res = (|| -> Result<(), H3Error> {
            bail_if!(!self.streams.has_active(stream_id), H3Error::FrameUnexpected);
            validate_h3_trailers(self.header_scratch(), &self.config.header_security)?;
            if let Some(e) = self.streams.get(stream_id) {
                bail_if!((e.flags & (ST_TRAILERS_RECV | ST_CONNECT)) != 0, H3Error::FrameUnexpected);
                e.finish_body()?;
            }
            self.emit_section_ack_cold(stream_id, ric)?;
            if let Some(e) = self.streams.get_mut(stream_id) {
                e.flags = (e.flags & !ST_TRAILERS_PEND) | ST_TRAILERS_RECV;
            }
            Ok(())
        })();
        if res.is_err() {
            self.remove_stream(stream_id);
            self.streams.clear_request_method(stream_id);
        } else if fin {
            self.remove_stream(stream_id);
        }
        res?;
        Ok(H3Event::Trailers { stream_id })
    }
    #[inline]
    fn record_resp_priority(&mut self, stream_id: u64, resp_prio: Option<H3Priority>) {
        if let Some(prio) = resp_prio {
            let cap = self.metadata_cap();
            self.streams.record_priority(stream_id, prio, true, cap, self.qpack.is_stream_blocked(stream_id));
        }
    }
    #[cold]
    #[inline(never)]
    fn finalize_client_response_inner<'a>(&mut self, stream_id: u64, ric: u64, fin: bool) -> Result<H3Event<'a>, H3Error> {
        let (head, resp_prio) = crate::validate::validate_h3_response_with_priority(self.header_scratch(), &self.config.header_security)?;
        if (100..200).contains(&head.status) {
            bail_if!(fin, H3Error::FrameUnexpected);
            self.note_control_frame()?;
            let max_info = self.config.max_informational_responses;
            let existing_next = if let Some(e) = self.streams.get(stream_id) {
                let next = e.informational_count.saturating_add(1);
                bail_if!(next > max_info, H3Error::ControlFrameLimitExceeded);
                Some(next)
            } else {
                bail_if!(max_info == 0, H3Error::ControlFrameLimitExceeded);
                None
            };
            let new_st = if existing_next.is_none() { Some(RequestStreamState::new(None, self.config.max_body, ST_AWAIT_FINAL, 1)?) } else { None };
            self.emit_section_ack_cold(stream_id, ric)?;
            if let Some(next) = existing_next {
                if let Some(e) = self.streams.get_mut(stream_id) {
                    e.informational_count = next;
                }
            } else if let Some(st) = new_st {
                self.streams.insert(stream_id, st);
            }
            self.record_resp_priority(stream_id, resp_prio);
            return Ok(H3Event::InformationalResponse { stream_id, head });
        }
        let req_method = self.streams.request_method(stream_id);
        let is_connect_tunnel = req_method == RequestMethod::Connect && (200..300).contains(&head.status);
        bail_if!(is_connect_tunnel && head.content_length.is_some(), H3Error::HeaderSecurity(SecureError::UnexpectedBody));
        let mut st_body = RequestStreamState::new(expected_response_body_len(head.status, head.content_length, req_method), if is_connect_tunnel { u64::MAX } else { self.config.max_body }, 0, 0)?;
        let was_wt_pending = self.ext.as_deref_mut().is_some_and(|e| e.wt_clear_flag(stream_id, WT_ST_PENDING_CLIENT));
        let is_wt = !fin && is_connect_tunnel && was_wt_pending;
        if fin {
            st_body.finish_body()?;
        } else if is_wt {
            self.register_webtransport_session(stream_id)?;
        }
        if was_wt_pending && !is_wt {
            self.mark_wt_session_closed(stream_id);
        }
        self.emit_section_ack_cold(stream_id, ric)?;
        self.control_frame_streak = 0;
        self.fast_flags &= !FAST_HAS_STREAK;
        if fin {
            self.clear_active_datagram_stream(stream_id);
            self.remove_stream(stream_id);
        } else {
            let is_ext = is_wt || (is_connect_tunnel && (self.ext.as_deref_mut().is_some_and(|e| e.wt_clear_flag(stream_id, WT_ST_EXT_CONNECT_PENDING)) || self.header_scratch().has_capsule_protocol()));
            if is_ext {
                self.fast_flags |= FAST_HAS_EXT_CONNECT;
            }
            st_body.flags |= if is_ext {
                ST_CONNECT | ST_EXT_CONNECT
            } else if is_connect_tunnel {
                ST_CONNECT
            } else {
                0
            };
            if let Some(e) = self.streams.get_mut(stream_id) {
                *e = st_body;
            } else {
                self.streams.insert(stream_id, st_body);
            }
            self.record_resp_priority(stream_id, resp_prio);
        }
        Ok(H3Event::Response { stream_id, head, fin })
    }
    #[cold]
    #[inline(never)]
    fn finalize_client_response<'a>(&mut self, stream_id: u64, ric: u64, fin: bool) -> Result<H3Event<'a>, H3Error> {
        if self.streams.get(stream_id).is_some_and(|e| (e.flags & ST_AWAIT_FINAL) == 0) {
            return self.finalize_trailers(stream_id, ric, fin);
        }
        self.finalize_client_response_inner(stream_id, ric, fin).inspect_err(|_| {
            self.remove_stream(stream_id);
        })
    }
    #[cold]
    #[inline(never)]
    fn decode_headers_or_block_cold(&mut self, stream_id: u64, encoded_field_section: &[u8]) -> Result<QpackDecodeStatus, H3Error> {
        self.qpack.decode_field_section_or_block(stream_id, encoded_field_section, &mut self.scratch, self.config.max_field_section_size)
    }
    #[inline]
    fn decode_section_or_block(&mut self, stream_id: u64, encoded_field_section: &[u8], stream_blocked: bool) -> Result<QpackDecodeStatus, H3Error> {
        if self.config.qpack_blocked_streams == 0 {
            self.qpack.decode_field_section(encoded_field_section, &mut self.scratch, self.config.max_field_section_size).map(QpackDecodeStatus::Decoded)
        } else if !stream_blocked {
            self.qpack.decode_field_section_or_block(stream_id, encoded_field_section, &mut self.scratch, self.config.max_field_section_size)
        } else {
            self.decode_headers_or_block_cold(stream_id, encoded_field_section)
        }
    }
    #[cold]
    #[inline(never)]
    fn register_method_cold(&mut self, stream_id: u64, method: RequestMethod) {
        self.register_request_method(stream_id, method);
    }
    #[inline(never)]
    fn try_accept_fast_request(&mut self, stream_id: u64, content_length: Option<u64>, fin: bool, hdr_bytes: usize) -> Option<Result<(), H3Error>> {
        if fin {
            if !self.streams.is_idle() {
                return None;
            }
            if let Err(e) = RequestStreamState::new(content_length, self.config.max_body, 0, 0).and_then(|s| s.finish_body()) {
                return Some(Err(e));
            }
            self.inc_stat_1(7);
        } else if let Err(e) = self.streams.try_insert_new_fast(stream_id, self.config.max_concurrent_streams as usize, content_length, self.config.max_body)? {
            return Some(Err(e));
        }
        self.note_accepted_request_fast(stream_id);
        self.record_fast_rx_stats::<6, 3>(hdr_bytes);
        Some(Ok(()))
    }
    #[cold]
    #[inline(never)]
    fn handle_request_headers_general<'a>(&mut self, stream_id: u64, encoded_field_section: &[u8], fin: bool, level: EncryptionLevel) -> Result<H3Event<'a>, H3Error> {
        let (stream_blocked, is_trailers, is_new) = if !self.streams.is_idle() && self.streams.has_blocked(stream_id) {
            (true, self.check_blocked_stream_trailers(stream_id)?, false)
        } else if !self.streams.is_idle() && self.streams.has_active(stream_id) {
            (false, self.check_existing_stream_trailers(stream_id)?, false)
        } else {
            bail_if!(self.config.role == H3Role::Server && level == EncryptionLevel::ZeroRtt && self.lifecycle.zero_rtt_policy() == ZeroRttPolicy::Disabled, H3Error::ZeroRttReplayRejected);
            bail_if!(self.config.role == H3Role::Server && self.local_goaway_id != NO_ID && stream_id >= self.local_goaway_id, H3Error::RequestRejected);
            bail_if!(self.streams.active_count() + self.streams.blocked_unstarted_count() >= self.config.max_concurrent_streams as usize, H3Error::MaxConcurrentStreamsExceeded);
            (false, false, true)
        };
        let ric = match self.decode_section_or_block(stream_id, encoded_field_section, stream_blocked) {
            Ok(QpackDecodeStatus::Decoded(ric)) => ric,
            Ok(QpackDecodeStatus::Blocked { .. }) => {
                self.inc_stat_1(1);
                self.add_stat_bytes(3, encoded_field_section.len());
                self.emit_qlog_frame(false, stream_id, 0x01, encoded_field_section.len() as u64);
                return Ok(self.record_blocked_headers(stream_id, fin, level, is_trailers));
            }
            Err(e) => {
                self.reset_request_stream(stream_id);
                return Err(e);
            }
        };
        let ev = self.finalize_decoded_headers(stream_id, ric, fin, level, is_trailers, is_new)?;
        self.inc_stat_1(1);
        self.add_stat_bytes(3, encoded_field_section.len());
        self.emit_qlog_frame(false, stream_id, 0x01, encoded_field_section.len() as u64);
        Ok(ev)
    }
    #[inline(never)]
    fn handle_request_headers_slow<'a>(&mut self, stream_id: u64, encoded_field_section: &[u8], fin: bool, level: EncryptionLevel) -> Result<H3Event<'a>, H3Error> {
        let is_idle = self.streams.is_idle();
        if (self.fast_flags & (FAST_CFG_SERVER | FAST_HAS_GOAWAY | FAST_HAS_QLOG | FAST_HAS_STREAK | FAST_H3_DATAGRAM)) == FAST_CFG_SERVER
            && level == EncryptionLevel::OneRtt
            && encoded_field_section.len() >= 2
            && (encoded_field_section[0] | encoded_field_section[1]) == 0
        {
            let prepared = if is_idle { None } else { self.streams.try_prepare_new_fast(stream_id, self.config.max_concurrent_streams as usize) };
            let can_fast = is_idle
                || prepared.is_some()
                || (!self.streams.has_active(stream_id) && !self.streams.has_blocked(stream_id) && self.streams.active_count() + self.streams.blocked_unstarted_count() < self.config.max_concurrent_streams as usize);
            if can_fast {
                if let Err(e) = self.qpack.decode_static_body_inline(&encoded_field_section[2..], &mut self.scratch, self.config.max_field_section_size) {
                    self.reset_request_stream(stream_id);
                    return Err(e);
                }
                if let Some((h, false)) = self.scratch.try_fast_request(&self.config.header_security) {
                    if fin {
                        RequestStreamState::new(h.content_length, self.config.max_body, 0, 0).and_then(|s| s.finish_body())?;
                        self.inc_stat_1(7);
                    } else if is_idle {
                        self.streams.insert_idle_fast(stream_id, h.content_length, self.config.max_body)?;
                    } else {
                        let st = RequestStreamState::new(h.content_length, self.config.max_body, 0, 0)?;
                        if let Some(slot) = prepared {
                            self.streams.insert_prepared_fast(stream_id, slot, st);
                        } else {
                            self.streams.insert_new(stream_id, st);
                        }
                    }
                    self.note_accepted_request_fast(stream_id);
                    self.record_fast_rx_stats::<6, 3>(encoded_field_section.len());
                    self.scratch.mark_conn_request_ok();
                    return Ok(H3Event::RequestHeaders { stream_id, head: H3RequestHead::from(h), fin, level });
                }
                let ev = self.finalize_decoded_headers(stream_id, 0, fin, level, false, true)?;
                self.inc_stat_1(1);
                self.add_stat_bytes(3, encoded_field_section.len());
                return Ok(ev);
            }
        }
        self.handle_request_headers_general(stream_id, encoded_field_section, fin, level)
    }
    #[inline(always)]
    fn note_accepted_request_fast(&mut self, stream_id: u64) {
        self.max_received_stream_id_plus1 = self.max_received_stream_id_plus1.max(stream_id + 1);
    }
    #[inline(never)]
    fn handle_request_headers_template_or_slow<'a>(&mut self, stream_id: u64, encoded_field_section: &[u8], fin: bool, level: EncryptionLevel, fast_ok: bool) -> Result<H3Event<'a>, H3Error> {
        if fast_ok
            && encoded_field_section.len() >= 2
            && (encoded_field_section[0] | encoded_field_section[1]) == 0
            && let Some(prepared) = self.streams.try_prepare_new_fast(stream_id, self.config.max_concurrent_streams as usize)
            && match self.qpack.try_decode_static_template_inline(&encoded_field_section[2..], &mut self.scratch, self.config.max_field_section_size) {
                Ok(hit) => hit,
                Err(e) => {
                    self.reset_request_stream(stream_id);
                    return Err(e);
                }
            }
            && let Some((h, false)) = self.scratch.try_fast_request(&self.config.header_security)
        {
            if !fin && h.content_length.is_none_or(|cl| cl <= self.config.max_body) {
                self.streams.insert_prepared_fast(stream_id, prepared, RequestStreamState::from_prechecked(h.content_length, self.config.max_body));
            } else {
                let st = RequestStreamState::new(h.content_length, self.config.max_body, 0, 0)?;
                if fin {
                    st.finish_body()?;
                    self.inc_stat_1(7);
                } else {
                    self.streams.insert_prepared_fast(stream_id, prepared, st);
                }
            }
            self.note_accepted_request_fast(stream_id);
            self.record_fast_rx_stats::<6, 3>(encoded_field_section.len());
            return Ok(H3Event::RequestHeaders { stream_id, head: H3RequestHead::from(h), fin, level });
        }
        self.handle_request_headers_slow(stream_id, encoded_field_section, fin, level)
    }
    #[inline(always)]
    fn handle_request_headers<'a, const KNOWN_ONE_RTT: bool>(&mut self, stream_id: u64, encoded_field_section: &[u8], fin: bool, level: EncryptionLevel) -> Result<H3Event<'a>, H3Error> {
        let fast_ok = (self.fast_flags & (FAST_CFG_SERVER | FAST_HAS_GOAWAY | FAST_HAS_QLOG | FAST_HAS_STREAK | FAST_H3_DATAGRAM)) == FAST_CFG_SERVER && (KNOWN_ONE_RTT || level == EncryptionLevel::OneRtt);
        if fast_ok && let Some(cl_opt) = self.scratch.try_cached_conn_request_cl::<true>(encoded_field_section) {
            if !fin {
                if self.streams.try_insert_new_prechecked(stream_id, self.config.max_concurrent_streams as usize, cl_opt, self.config.max_body).is_some() {
                    self.note_accepted_request_fast(stream_id);
                    self.record_fast_rx_stats::<6, 3>(encoded_field_section.len());
                    let head = self.scratch.cached_conn_request_head(cl_opt);
                    return Ok(H3Event::RequestHeaders { stream_id, head: H3RequestHead::from(head), fin: false, level });
                }
            } else if let Some(res) = self.try_accept_fast_request(stream_id, cl_opt, true, encoded_field_section.len()) {
                res?;
                let head = self.scratch.cached_conn_request_head(cl_opt);
                return Ok(H3Event::RequestHeaders { stream_id, head: H3RequestHead::from(head), fin: true, level });
            }
        }
        self.handle_request_headers_template_or_slow(stream_id, encoded_field_section, fin, level, fast_ok)
    }
    #[cold]
    #[inline(never)]
    fn validate_request_slow(&self, level: EncryptionLevel) -> Result<(H3RequestHead, Option<marbhttp_header_secure::Span>, u8), H3Error> {
        let scratch = self.header_scratch();
        let (head, priority) = validate_h3_request_with_priority(scratch, &self.config.header_security)?;
        let method = head.method(scratch);
        if level != EncryptionLevel::OneRtt {
            self.lifecycle.check_method_allowed_at_level(level, method)?;
        };
        let is_head = method.len() == 4 && method == b"HEAD";
        let is_connect_tunnel = method.len() == 7 && method == b"CONNECT";
        let proto = if is_connect_tunnel { head.protocol(scratch) } else { None };
        if let Some(p) = proto {
            bail_if!(!self.config.enable_connect_protocol, H3Error::InvalidPseudoHeader);
            if Self::is_wt_protocol(p) && self.local_enable_webtransport() {
                crate::webtransport::validate_wt_origin_header(&head, scratch, self.wt_origin_policy())?;
            }
        }
        let is_ext_connect = proto.is_some_and(|p| Self::is_capsule_protocol(p, scratch.has_capsule_protocol()));
        let is_wt_connect = is_ext_connect && self.local_enable_webtransport() && proto.is_some_and(Self::is_wt_protocol);
        let flags = u8::from(is_head) | (u8::from(is_connect_tunnel) << 1) | (u8::from(is_ext_connect) << 2) | (u8::from(is_wt_connect) << 3);
        Ok((head, priority, flags))
    }
    #[inline(never)]
    fn finalize_decoded_headers<'a>(&mut self, stream_id: u64, ric: u64, fin: bool, level: EncryptionLevel, is_trailers: bool, is_new: bool) -> Result<H3Event<'a>, H3Error> {
        if is_trailers {
            return self.finalize_trailers(stream_id, ric, fin);
        } else if self.config.role == H3Role::Client {
            return self.finalize_client_response(stream_id, ric, fin);
        }
        if !is_new {
            bail_if!(self.streams.has_active(stream_id), H3Error::FrameUnexpected);
            bail_if!(self.local_goaway_id != NO_ID && stream_id >= self.local_goaway_id, H3Error::RequestRejected);
        }
        let (head, priority, rflags) = if level == EncryptionLevel::OneRtt
            && let Some((h, is_head)) = self.header_scratch().try_fast_request(&self.config.header_security)
        {
            (H3RequestHead::from(h), None, u8::from(is_head))
        } else {
            self.validate_request_slow(level)?
        };
        let (is_head, is_connect_tunnel, is_ext_connect, is_wt_connect) = ((rflags & 1) != 0, (rflags & 2) != 0, (rflags & 4) != 0, (rflags & 8) != 0);
        let fl = if is_ext_connect {
            ST_CONNECT | ST_EXT_CONNECT
        } else if is_connect_tunnel {
            ST_CONNECT
        } else {
            0
        };
        let st = RequestStreamState::new(head.content_length, if head.content_length.is_none() && is_connect_tunnel { u64::MAX } else { self.config.max_body }, fl, 0)?;
        if fin {
            st.finish_body()?;
        }
        if is_wt_connect {
            if fin {
                self.mark_wt_session_closed(stream_id);
            } else if let Err(err) = self.check_wt_session_slot(stream_id) {
                self.mark_wt_session_closed(stream_id);
                return Err(err);
            }
        }
        if ric > 0 {
            self.emit_section_ack_cold(stream_id, ric)?;
        }
        if !fin && is_wt_connect {
            self.on_server_wt_connect_cold(stream_id, false)?;
        }
        if is_ext_connect {
            self.fast_flags |= FAST_HAS_EXT_CONNECT;
        }
        if is_connect_tunnel {
            self.register_method_cold(stream_id, RequestMethod::Connect);
        } else if is_head {
            self.register_method_cold(stream_id, RequestMethod::Head);
        }
        self.max_received_stream_id_plus1 = self.max_received_stream_id_plus1.max(stream_id + 1);
        if let Some(prio_span) = priority {
            self.record_header_priority_cold(stream_id, prio_span);
        };
        self.control_frame_streak = 0;
        self.fast_flags &= !FAST_HAS_STREAK;
        self.inc_stat_1(6);
        if self.config.enable_h3_datagram {
            self.note_active_datagram_stream_cold(stream_id);
        }
        if !fin {
            if is_new {
                self.streams.insert_new(stream_id, st);
            } else {
                self.streams.insert(stream_id, st);
            }
        } else {
            self.inc_stat_1(7);
        }
        Ok(H3Event::RequestHeaders { stream_id, head, fin, level })
    }
    #[cold]
    #[inline(never)]
    fn handle_request_data_slow(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<(), H3Error> {
        if data.is_empty() && !fin {
            self.note_control_frame()?;
        } else if self.control_frame_streak > 0 && data.len() >= 64 {
            self.control_frame_streak = self.control_frame_streak.saturating_sub((data.len() >> 6).min(u32::MAX as usize) as u32);
            if self.control_frame_streak == 0 {
                self.fast_flags &= !FAST_HAS_STREAK;
            }
        }
        let Some(entry) = self.streams.get_mut(stream_id) else { return Err(H3Error::FrameUnexpected) };
        let had_pending_trl = (entry.flags & ST_TRAILERS_PEND) != 0;
        let res = if (entry.flags & ST_WT_CLOSED) != 0 {
            if data.is_empty() {
                Ok(())
            } else {
                Err(H3Error::CapsuleError)
            }
        } else if (entry.flags & (ST_TRAILERS_RECV | ST_TRAILERS_PEND | ST_AWAIT_FINAL)) != 0 {
            Err(H3Error::FrameUnexpected)
        } else {
            entry.push_body(data.len()).and_then(|()| if fin { entry.finish_body() } else { Ok(()) })
        };
        if res.is_err() || fin {
            if had_pending_trl {
                self.reset_request_stream(stream_id);
            } else {
                self.remove_stream(stream_id);
                self.inc_stat_1(7);
                if res.is_err() {
                    self.streams.clear_request_method(stream_id);
                }
            }
        }
        if res.is_ok() {
            self.inc_stat_1(1);
            self.add_stat_bytes(5, data.len());
            self.emit_qlog_frame(false, stream_id, 0x00, data.len() as u64);
        }
        res
    }
    #[inline(always)]
    fn handle_request_data(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<(), H3Error> {
        if fin
            && (self.fast_flags & (FAST_CFG_SERVER | FAST_HAS_EXT | FAST_HAS_STREAK)) == FAST_CFG_SERVER
            && let Some(res) = self.streams.finish_fast_data_server(stream_id, data.len())
        {
            if res.is_ok() {
                self.record_fast_rx_stats::<7, 5>(data.len());
            } else {
                self.inc_stat_1(7);
            }
            return res;
        }
        self.handle_request_data_slow(stream_id, data, fin)
    }
}

struct OutboundVal<'a, 'c> {
    hdr_len: usize,
    is_trailers: bool,
    is_client_req: bool,
    track_prio: bool,
    body_len: usize,
    fin: bool,
    check_body: bool,
    peer_max: Option<u64>,
    cfg: &'c SecureConfig,
    req_m: RequestMethod,
    base_prio: H3Priority,
    val: OutboundHeaderValidator<'a>,
    prio: Option<H3Priority>,
    prio_updated: bool,
    ok: bool,
}
impl<'a> OutboundVal<'a, '_> {
    #[inline(always)]
    fn check_body_len_raw(check_body: bool, body_len: usize, fin: bool, expected_body: Option<u64>, is_info: bool) -> Result<(), H3Error> {
        if check_body {
            if is_info {
                bail_if!(fin || body_len > 0, H3Error::FrameUnexpected);
            } else if let Some(exp) = expected_body {
                let b = body_len as u64;
                bail_if!(b > exp || (fin && b != exp), H3Error::ContentLengthMismatch);
            }
        }
        Ok(())
    }
    #[inline(always)]
    fn check_body_len(&self, expected_body: Option<u64>, is_info: bool) -> Result<(), H3Error> {
        Self::check_body_len_raw(self.check_body, self.body_len, self.fin, expected_body, is_info)
    }
    #[inline(always)]
    fn finish_response_raw(req_m: RequestMethod, (check_body, body_len, fin): (bool, usize, bool), c: u16, cl_opt: Option<u64>, merged_prio: Option<H3Priority>) -> Result<OutboundChecked<'a>, H3Error> {
        bail_if!((c < 200 || c == 204 || (req_m == RequestMethod::Connect && (200..300).contains(&c))) && cl_opt.is_some(), H3Error::HeaderSecurity(SecureError::UnexpectedBody));
        let (is_info, expected_body) = ((100..200).contains(&c), expected_response_body_len(c, cl_opt, req_m));
        Self::check_body_len_raw(check_body, body_len, fin, expected_body, is_info)?;
        Ok(OutboundChecked { expected_body, is_info, is_2xx: (200..300).contains(&c), merged_prio, ..OutboundChecked::default() })
    }
    #[inline]
    fn finish_response(&self, c: u16, cl_opt: Option<u64>, merged_prio: Option<H3Priority>) -> Result<OutboundChecked<'a>, H3Error> {
        Self::finish_response_raw(self.req_m, (self.check_body, self.body_len, self.fin), c, cl_opt, merged_prio)
    }
    #[inline(always)]
    fn check_cached_raw(
        m: OutboundMeta, cfg: &SecureConfig, peer_max: Option<u64>, req_m: RequestMethod, hdr_len: usize, (is_trailers, is_client_req, track_prio): (bool, bool, bool), (body_len, fin, check_body): (usize, bool, bool),
    ) -> Result<Option<OutboundChecked<'a>>, H3Error> {
        if m.is_trailers != is_trailers || m.is_client_req != is_client_req || (track_prio && m.has_priority) || hdr_len > cfg.max_headers || (m.max_name as usize) > cfg.max_name || (m.max_val as usize) > cfg.max_value {
            return Ok(None);
        }
        bail_if!(peer_max.is_some_and(|limit| m.total_size > limit), H3Error::FieldSectionTooLarge);
        if is_trailers {
            return Ok(Some(OutboundChecked::default()));
        }
        if is_client_req {
            if (m.path_len as usize) > cfg.max_target || (m.has_cl && m.cl > cfg.max_content_length) || (!m.has_auth_or_host && cfg.require_authority_or_host) {
                return Ok(None);
            }
            let expected_body = m.has_cl.then_some(m.cl);
            Self::check_body_len_raw(check_body, body_len, fin, expected_body, false)?;
            return Ok(Some(OutboundChecked {
                method: Some(if m.method_code == 1 { RequestMethod::Head } else { RequestMethod::Other }),
                expected_body,
                is_get_or_head: m.method_code != 2,
                ..OutboundChecked::default()
            }));
        }
        if m.has_cl && m.cl > cfg.max_content_length {
            return Ok(None);
        }
        Self::finish_response_raw(req_m, (check_body, body_len, fin), m.status, m.has_cl.then_some(m.cl), None).map(Some)
    }
    #[inline(always)]
    fn check_tpl_cached_raw(
        (var_kind, var_name, var_val, fixed_total_size, fixed_max_val, mut m): (u8, &[u8], &[u8], u64, u16, OutboundMeta), cfg: &SecureConfig, peer_max: Option<u64>, req_m: RequestMethod, hdr_len: usize,
        ctx: (bool, bool, bool), body: (usize, bool, bool),
    ) -> Result<Option<OutboundChecked<'a>>, H3Error> {
        if var_val.len() > cfg.max_value || var_val.len() > (u16::MAX as usize) {
            return Ok(None);
        }
        if var_kind == TPL_VAR_PATH {
            if var_val.is_empty() || var_val.len() > cfg.max_target || var_val[0] != b'/' || (var_val.len() > 1 && (var_val[1] == b'/' || !is_valid_strict_pchar(&var_val[1..]))) {
                return Ok(None);
            }
            m.path_len = var_val.len() as u16;
        } else if var_kind == TPL_VAR_REG {
            if !is_valid_strict_header_value(var_val) {
                return Ok(None);
            }
        } else {
            return Ok(None);
        }
        m.total_size = fixed_total_size.saturating_add(var_name.len() as u64).saturating_add(var_val.len() as u64).saturating_add(32);
        m.max_val = fixed_max_val.max(var_val.len() as u16);
        Self::check_cached_raw(m, cfg, peer_max, req_m, hdr_len, ctx, body)
    }
}
impl<'a> OutboundValidator<'a> for OutboundVal<'a, '_> {
    type Output = OutboundChecked<'a>;
    #[inline(always)]
    fn check_cached(&self, m: OutboundMeta) -> Result<Option<Self::Output>, H3Error> {
        Self::check_cached_raw(m, self.cfg, self.peer_max, self.req_m, self.hdr_len, (self.is_trailers, self.is_client_req, self.track_prio), (self.body_len, self.fin, self.check_body))
    }
    #[inline]
    fn step(&mut self, k: &'a [u8], v: &'a [u8], safe_reg: bool, safe_trl: bool) -> Result<OutboundStep, H3Error> {
        let next_size = (self.val.total_list_size() as u64).saturating_add(k.len() as u64).saturating_add(v.len() as u64).saturating_add(32);
        bail_if!(self.peer_max.is_some_and(|limit| next_size > limit), H3Error::FieldSectionTooLarge);
        if !self.ok || (k == b":method" && v == b"CONNECT") || k == b":protocol" {
            self.ok = false;
            return Ok(OutboundStep::AbortFastPath);
        }
        let Ok(info) = self.val.step(k, v, safe_reg, safe_trl, self.cfg) else {
            self.ok = false;
            return Ok(OutboundStep::AbortFastPath);
        };
        if info.is_pseudo {
            return Ok(OutboundStep::Continue(0));
        }
        if info.is_priority {
            if self.track_prio && self.prio.get_or_insert(self.base_prio).merge(v).is_some() {
                self.prio_updated = true;
            }
            return Ok(OutboundStep::Continue(0));
        }
        if (safe_reg && (!self.is_trailers || safe_trl)) || info.is_capsule_protocol || k == b"host" || k == b"content-length" {
            return Ok(OutboundStep::Continue(0));
        }
        Ok(OutboundStep::Continue(1 | if !is_forbidden_trailer_name(k) { 2 } else { 0 }))
    }
    #[inline]
    fn finish(&self) -> Result<Option<(OutboundMeta, Self::Output)>, H3Error> {
        if !self.ok {
            return Ok(None);
        }
        let Ok(summary) = self.val.finish(self.cfg) else {
            return Ok(None);
        };
        let cm = self.val.cache_meta();
        let base_meta = OutboundMeta {
            valid: cm.max_name_len <= (u16::MAX as usize) && cm.max_val_len <= (u16::MAX as usize) && cm.path_len <= (u16::MAX as usize),
            is_trailers: self.is_trailers,
            is_client_req: self.is_client_req,
            has_auth_or_host: cm.has_auth_or_host,
            has_cl: summary.content_length.is_some(),
            has_priority: cm.has_priority,
            method_code: if summary.method == Some(RequestMethod::Head) {
                1
            } else if cm.is_get_or_head {
                0
            } else {
                2
            },
            status: summary.status.unwrap_or(0),
            max_name: cm.max_name_len as u16,
            max_val: cm.max_val_len as u16,
            path_len: cm.path_len as u16,
            cl: summary.content_length.unwrap_or(0),
            total_size: cm.total_list_size as u64,
        };
        if self.is_trailers {
            return Ok(Some((base_meta, OutboundChecked::default())));
        }
        if self.is_client_req {
            self.check_body_len(summary.content_length, false)?;
            return Ok(Some((base_meta, OutboundChecked { method: summary.method, expected_body: summary.content_length, is_get_or_head: cm.is_get_or_head, ..OutboundChecked::default() })));
        }
        let Some(c) = summary.status else {
            return Ok(None);
        };
        self.finish_response(c, summary.content_length, self.prio_updated.then_some(self.prio).flatten()).map(|out| Some((base_meta, out)))
    }
}
