//! RFC 9114 HTTP/3 connection and stream state machine integrating [`QuicLifecycle`],
//! QPACK, `marbhttp-header-secure`, RFC 9218 priorities, body-length enforcement, and [`transport`].

use alloc::boxed::Box;
use alloc::vec::Vec;
use marbhttp_header_secure::binary_http::{expected_response_body_len, is_forbidden_header_name, is_valid_strict_header_name, is_valid_strict_header_value, is_valid_strict_pchar, BodyTracker};
use marbhttp_header_secure::{is_forbidden_trailer_name, parse_content_length, ByteSink, SecureConfig, SliceSink};

use crate::conn_state::{BlockedStreamMeta, ExtConnState, PushStreamState, RequestStreamState, StreamRegistry};
use crate::error::{H3Error, H3ErrorCode};
use crate::frame::{
    decode_h3_datagram, decode_webtransport_bidi_header, encode_h3_frame, encode_h3_origin, encode_h3_settings, parse_h3_frame, parse_h3_request_frame, H3Frame, H3FrameType, H3OriginIter, H3Priority, H3Setting,
    H3SettingId, H3SettingsIter, UniStreamType,
};
use crate::qpack::{encode_decoder_instruction_into, IndexingMode, QpackDecodeStatus, QpackDecoder, QpackDecoderInstruction, QpackEncoder, QpackScratch, DEFAULT_QPACK_TABLE_CAPACITY};
use crate::quic::{EncryptionLevel, QuicLifecycle, ZeroRttPolicy};
pub use crate::transport;
use crate::validate::{validate_h3_request, validate_h3_request_with_priority, validate_h3_response, validate_h3_trailers, H3RequestHead, H3ResponseHead, RequestMethod};
use crate::varint::{decode_varint, encode_varint_vec, MAX_CLIENT_BIDI_STREAM_ID, MAX_VARINT};

doc_enum! {
    /// Endpoint role of an [`H3Connection`] (RFC 9114 §3).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub enum H3Role {
        "Server endpoint receiving client requests and sending responses (default)." => #[default] Server;
        "Client endpoint sending requests and receiving 1xx/final responses." => Client;
    }
}

macro_rules! define_builder_struct {
    ($sdoc:literal, $ndoc:literal, pub struct $name:ident { $($field:ident: $ty:ty = $default:expr, $setter:ident, $doc:literal;)* }) => {
        #[doc = $sdoc] #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $name { $(#[doc = $doc] pub $field: $ty,)* }
        impl $name {
            #[doc = $ndoc] pub const fn new() -> Self { Self { $($field: $default,)* } }
            $(#[doc = $doc] pub const fn $setter(mut self, $field: $ty) -> Self { self.$field = $field; self })*
        }
        impl Default for $name { fn default() -> Self { Self::new() } }
    };
}

define_builder_struct! {
    "Security-hardened configuration for an [`H3Connection`].", "Creates a fail-closed HTTP/3 configuration with RFC 9114/9204 defaults and DoS guards.",
    pub struct H3Config {
        role: H3Role = H3Role::Server, with_role, "Endpoint role (`H3Role::Server` by default, or `H3Role::Client`).";
        max_field_section_size: usize = 65_536, with_max_field_section_size, "Maximum decoded HTTP/3 field section size (`SETTINGS_MAX_FIELD_SECTION_SIZE`, default `65_536`).";
        qpack_max_table_capacity: usize = DEFAULT_QPACK_TABLE_CAPACITY, with_qpack_max_table_capacity, "Maximum QPACK dynamic table capacity (`SETTINGS_QPACK_MAX_TABLE_CAPACITY`, default `4096`).";
        qpack_blocked_streams: u64 = 0, with_qpack_blocked_streams, "Maximum QPACK blocked streams (`SETTINGS_QPACK_BLOCKED_STREAMS`, default `0` for zero-blocking).";
        enable_connect_protocol: bool = false, with_enable_connect_protocol, "Whether to advertise RFC 9220 `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`0x08`, default `false`).";
        enable_h3_datagram: bool = false, with_enable_h3_datagram, "Whether to advertise RFC 9297 `SETTINGS_H3_DATAGRAM` (`0x33`, default `false`).";
        enable_webtransport: bool = false, with_enable_webtransport, "Whether to advertise `SETTINGS_ENABLE_WEBTRANSPORT` (`0x2b603742`, default `false`).";
        webtransport_max_sessions: u64 = 0, with_webtransport_max_sessions, "Maximum concurrent WebTransport sessions (`SETTINGS_WEBTRANSPORT_MAX_SESSIONS` `0xc671706a`, default `0`).";
        max_frame_payload_size: usize = 1_048_576, with_max_frame_payload_size, "Maximum accepted single HTTP/3 frame payload length (default `1_048_576`).";
        max_concurrent_streams: u32 = 100, with_max_concurrent_streams, "Maximum concurrent active bidirectional request streams (default `100`).";
        max_uni_streams: usize = 16, with_max_uni_streams, "Maximum concurrent tracked non-critical/pending unidirectional streams (default `16`).";
        zero_rtt_policy: ZeroRttPolicy = ZeroRttPolicy::RejectNonIdempotent, with_zero_rtt_policy, "Replay-safety policy for `0-RTT` early-data HTTP/3 requests (default `RejectNonIdempotent`).";
        header_security: SecureConfig = SecureConfig::new(), with_header_security, "`marbhttp-header-secure` validation policy.";
        max_body: u64 = 16 * 1024 * 1024, with_max_body, "Maximum allowed request/response body size in bytes across `DATA` frames (default `16 MiB`).";
        max_control_frames: u32 = 1_000, with_max_control_frames, "Maximum consecutive control, unknown/GREASE, empty non-FIN `DATA`, or `1xx` frames before closing with `ControlFrameLimitExceeded` (default `1_000`).";
        max_informational_responses: u32 = 8, with_max_informational_responses, "Maximum consecutive `1xx` informational responses permitted per stream before rejecting with `ControlFrameLimitExceeded` (default `8`).";
        max_total_buffered_bytes: usize = 4 * 1024 * 1024, with_max_total_buffered_bytes, "Maximum aggregate bytes buffered across all inbound and outbound bidirectional streams in `H3TransportDriver` (default `4 MiB`).";
    }
}

define_builder_struct! {
    "Peer-advertised HTTP/3 `SETTINGS` values.", "Creates default peer HTTP/3 `SETTINGS` values (`0` / `None` / `false`).",
    pub struct PeerSettings {
        qpack_max_table_capacity: u64 = 0, with_qpack_max_table_capacity, "Peer `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (`0x01`).";
        max_field_section_size: Option<u64> = None, with_max_field_section_size, "Peer `SETTINGS_MAX_FIELD_SECTION_SIZE` (`0x06`), if advertised.";
        qpack_blocked_streams: u64 = 0, with_qpack_blocked_streams, "Peer `SETTINGS_QPACK_BLOCKED_STREAMS` (`0x07`).";
        enable_connect_protocol: bool = false, with_enable_connect_protocol, "Peer `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`0x08`, RFC 9220).";
        h3_datagram: bool = false, with_h3_datagram, "Peer `SETTINGS_H3_DATAGRAM` (`0x33`, RFC 9297).";
        enable_webtransport: bool = false, with_enable_webtransport, "Peer `SETTINGS_ENABLE_WEBTRANSPORT` (`0x2b603742`).";
        webtransport_max_sessions: u64 = 0, with_webtransport_max_sessions, "Peer `SETTINGS_WEBTRANSPORT_MAX_SESSIONS` (`0xc671706a`).";
    }
}

doc_enum! {
    /// Events emitted by [`H3Connection`] frame processing methods.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum H3Event<'a> {
        "Initial `SETTINGS` frame on the peer Control stream was validated." => Settings(PeerSettings);
        "`GOAWAY` frame received on the peer Control stream." => GoAway { "Highest stream ID (or push ID) processed by the peer." => id: u64 };
        "`CANCEL_PUSH` frame received on the peer Control stream." => CancelPush { "Cancelled push ID." => push_id: u64 };
        "`MAX_PUSH_ID` frame received on the peer Control stream." => MaxPushId { "Maximum permitted push ID." => push_id: u64 };
        "RFC 9412 `ORIGIN` (`0x0c`) frame received on the server Control stream (iterate with [`crate::H3OriginIter`])." => Origin { "Raw 16-bit length-prefixed origin entries." => payload: &'a [u8] };
        "Validated `PUSH_PROMISE` frame received on a client request stream (spans index into [`H3Connection::header_scratch`])." => PushPromise { "Request stream ID carrying the promise." => stream_id: u64, "Promised push ID." => push_id: u64, "Validated promised request head." => head: H3RequestHead };
        "Validated `HEADERS` frame received on a server-initiated push unidirectional stream (spans index into [`H3Connection::header_scratch`])." => PushHeaders { "Push unidirectional stream ID." => stream_id: u64, "Associated push ID." => push_id: u64, "Validated response head." => head: H3ResponseHead, "Whether stream carried `FIN`." => fin: bool };
        "Validated `DATA` frame payload received on a server-initiated push unidirectional stream." => PushData { "Push unidirectional stream ID." => stream_id: u64, "Associated push ID." => push_id: u64, "Payload slice borrowed from wire buffer." => data: &'a [u8], "Whether stream carried `FIN`." => fin: bool };
        "Validated trailing `HEADERS` block received on a server-initiated push unidirectional stream." => PushTrailers { "Push unidirectional stream ID." => stream_id: u64, "Associated push ID." => push_id: u64 };
        "WebTransport unidirectional stream (`0x54`) payload associated with an active session." => WebTransportUniData { "Unidirectional QUIC stream ID." => stream_id: u64, "Associated WebTransport session ID." => session_id: u64, "Stream payload bytes." => data: &'a [u8], "Whether stream carried `FIN`." => fin: bool };
        "WebTransport bidirectional stream (`0x41`) payload associated with an active session." => WebTransportBidiData { "Bidirectional QUIC stream ID." => stream_id: u64, "Associated WebTransport session ID." => session_id: u64, "Stream payload bytes." => data: &'a [u8], "Whether stream carried `FIN`." => fin: bool };
        "RFC 9218 `PRIORITY_UPDATE` frame received on the peer Control stream." => PriorityUpdate { "`true` for push stream (`0x0f0701`), `false` for request stream (`0x0f0700`)." => is_push: bool, "Prioritized stream or push ID." => element_id: u64, "Structured Fields Priority value." => priority_field_value: &'a [u8] };
        "RFC 9297 HTTP/3 Datagram associated with a client-initiated bidirectional stream." => Datagram { "Associated bidirectional stream ID (`quarter_stream_id * 4`)." => stream_id: u64, "Datagram payload bytes." => payload: &'a [u8] };
        "Validated HTTP/3 request head decoded from a `HEADERS` frame (spans index into [`H3Connection::header_scratch`])." => RequestHeaders { "QUIC bidirectional stream ID." => stream_id: u64, "Validated HTTP/3 request head." => head: H3RequestHead, "Whether stream carried `FIN`." => fin: bool, "Encryption level (`ZeroRtt` or `OneRtt`)." => level: EncryptionLevel };
        "Validated HTTP/3 `1xx` informational response head (client role; spans index into [`H3Connection::header_scratch`])." => InformationalResponse { "QUIC bidirectional stream ID." => stream_id: u64, "Validated HTTP/3 1xx response head." => head: H3ResponseHead };
        "Validated final HTTP/3 response head (client role; spans index into [`H3Connection::header_scratch`])." => Response { "QUIC bidirectional stream ID." => stream_id: u64, "Validated HTTP/3 response head." => head: H3ResponseHead, "Whether stream carried `FIN`." => fin: bool };
        "A `HEADERS` frame was buffered waiting for QPACK encoder stream inserts to advance `insert_count`." => HeadersBlocked { "QUIC bidirectional stream ID." => stream_id: u64 };
        "Validated trailing `HEADERS` block on a bidirectional stream." => Trailers { "QUIC bidirectional stream ID." => stream_id: u64 };
        "Validated `DATA` frame payload on a bidirectional stream." => Data { "QUIC bidirectional stream ID." => stream_id: u64, "Payload slice borrowed from wire buffer." => data: &'a [u8], "Whether stream carried `FIN`." => fin: bool };
        "Peer reset a bidirectional stream with an HTTP/3 error code." => StreamReset { "QUIC bidirectional stream ID." => stream_id: u64, "HTTP/3 error code reported by peer." => error_code: H3ErrorCode };
        "Unknown / GREASE extension frame ignored per RFC 9114 §7.2.8." => Ignored { "Raw frame type identifier." => frame_type: u64, "Stream ID on which the frame arrived." => stream_id: u64 };
    }
}

compact_items! {
    impl H3Event<'_> {
        #[doc = "Returns the associated QUIC stream ID for stream-scoped events, or `None` for connection-level events."] #[inline] pub const fn stream_id(&self) -> Option<u64> { match *self { Self::PushPromise { stream_id, .. } | Self::PushHeaders { stream_id, .. } | Self::PushData { stream_id, .. } | Self::PushTrailers { stream_id, .. } | Self::WebTransportUniData { stream_id, .. } | Self::WebTransportBidiData { stream_id, .. } | Self::Datagram { stream_id, .. } | Self::RequestHeaders { stream_id, .. } | Self::InformationalResponse { stream_id, .. } | Self::Response { stream_id, .. } | Self::HeadersBlocked { stream_id } | Self::Trailers { stream_id } | Self::Data { stream_id, .. } | Self::StreamReset { stream_id, .. } | Self::Ignored { stream_id, .. } => Some(stream_id), Self::Settings(_) | Self::GoAway { .. } | Self::CancelPush { .. } | Self::MaxPushId { .. } | Self::Origin { .. } | Self::PriorityUpdate { .. } => None } }
        #[doc = "Returns `true` if this event carried stream `FIN` (`END_STREAM`)."] #[inline] pub const fn is_fin(&self) -> bool { match *self { Self::PushHeaders { fin, .. } | Self::PushData { fin, .. } | Self::WebTransportUniData { fin, .. } | Self::WebTransportBidiData { fin, .. } | Self::RequestHeaders { fin, .. } | Self::Response { fin, .. } | Self::Data { fin, .. } => fin, _ => false } }
        #[doc = "Alias for [`Self::is_fin`] matching `marbhttp-h2`'s `end_stream` terminology."] #[inline] pub const fn is_end_stream(&self) -> bool { self.is_fin() }
    }
}

macro_rules! define_encode_hdr_methods {
    ($($doc:literal => $(@push $push:tt)? $fn_name:ident / $chk_name:ident($arg:ident: $ty:ty, $is_trl:expr, $iter:expr, $enc_m:ident);)*) => {
        $(#[doc = $doc] pub fn $fn_name<S: ByteSink + ?Sized>(&mut self, stream_id: u64, $arg: $ty, out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> { self.$chk_name(stream_id, $arg, 0, false, out, encoder_stream_out).map(|(w, _, _)| w) }
        pub(crate) fn $chk_name<S: ByteSink + ?Sized>(&mut self, stream_id: u64, $arg: $ty, body_len: usize, fin: bool, out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<(usize, Option<u64>, bool), H3Error> {
            self.ensure_open()?;
            define_encode_hdr_methods!(@guard self, stream_id $(, $push)?);
            let (method, expected_body, is_info) = self.check_outbound_headers(stream_id, $is_trl, $iter)?;
            if !$is_trl {
                if is_info { bail_if!(fin || body_len > 0, H3Error::FrameUnexpected); }
                else if let Some(exp) = expected_body { let b = body_len as u64; bail_if!(b > exp || (fin && b != exp), H3Error::ContentLengthMismatch); }
            }
            let written = self.encoder.$enc_m(stream_id, $arg, &mut self.hdr_enc_buf, out, encoder_stream_out)?;
            if let Some(m) = method { self.register_request_method(stream_id, m); if m == RequestMethod::Connect { self.maybe_track_client_wt_connect(stream_id, $iter); } }
            Ok((written, expected_body, is_info))
        })*
    };
    (@guard $self:ident, $sid:ident) => { bail_if!(($sid & 0x03) != 0x00, H3Error::IdError); };
    (@guard $self:ident, $sid:ident, push) => { bail_if!($self.config.role != H3Role::Server, H3Error::FrameUnexpected); bail_if!(($sid & 0x03) != 0x03, H3Error::IdError); };
}

compact_items! {
    static EMPTY_SCRATCH: QpackScratch = QpackScratch::new();
    #[inline] pub(crate) fn push_decoder_inst_bounded(inst: QpackDecoderInstruction, out: &mut Vec<u8>, max_buf: usize) -> bool { let mut tmp = [0u8; 16]; let Ok(n) = encode_decoder_instruction_into(inst, &mut SliceSink::new(&mut tmp)) else { return false; }; if out.len().saturating_add(n) > max_buf { return false; } out.extend_from_slice(&tmp[..n]); true }

    #[doc = "RFC 9114 HTTP/3 connection engine (server or client) integrating [`QuicLifecycle`], QPACK, `marbhttp-header-secure`, RFC 9218 priorities, and `content-length` / `max_body` enforcement."]
    #[derive(Clone, Debug)] pub struct H3Connection {
        config: H3Config, effective_header_sec: SecureConfig, lifecycle: QuicLifecycle, qpack: QpackDecoder, encoder: QpackEncoder, scratch: Option<Box<QpackScratch>>, decoder_stream_out: Vec<u8>, hdr_enc_buf: Vec<u8>,
        control_stream_id: Option<u64>, qpack_encoder_stream_id: Option<u64>, qpack_decoder_stream_id: Option<u64>, remote_settings_received: bool, peer_settings: PeerSettings, zero_rtt_peer_settings: Option<PeerSettings>,
        peer_goaway_id: Option<u64>, local_goaway_id: Option<u64>, max_received_stream_id: Option<u64>, control_frame_streak: u32, streams: StreamRegistry, ext: Option<Box<ExtConnState>>,
    }
    impl_default! { H3Connection => Self::new(H3Config::new()); }

    impl H3Connection {
        fn with_lifecycle(config: H3Config, lifecycle: QuicLifecycle) -> Self {
            let mut encoder = QpackEncoder::new(0, true); encoder.set_max_blocked_streams(0); encoder.set_max_tracked_sections((config.max_concurrent_streams as usize).saturating_mul(2).max(64));
            let allow_ext_connect = config.enable_connect_protocol || config.enable_webtransport || config.webtransport_max_sessions > 0;
            Self { effective_header_sec: config.header_security.with_allow_extended_connect(allow_ext_connect), qpack: QpackDecoder::new(config.qpack_max_table_capacity, config.qpack_blocked_streams), encoder, scratch: None, decoder_stream_out: Vec::new(), hdr_enc_buf: Vec::new(), lifecycle, config, control_stream_id: None, qpack_encoder_stream_id: None, qpack_decoder_stream_id: None, remote_settings_received: false, peer_settings: PeerSettings::default(), zero_rtt_peer_settings: None, peer_goaway_id: None, local_goaway_id: None, max_received_stream_id: None, control_frame_streak: 0, streams: StreamRegistry::new(), ext: None }
        }
        #[doc = "Creates a new [`H3Connection`] starting at [`EncryptionLevel::Initial`]."] pub fn new(config: H3Config) -> Self { Self::with_lifecycle(config, QuicLifecycle::new(config.zero_rtt_policy)) }
        #[doc = "Creates a new [`H3Connection`] whose QUIC handshake is already confirmed at `1-RTT`."] #[inline] pub fn new_established(config: H3Config) -> Self { Self::with_lifecycle(config, QuicLifecycle::established(config.zero_rtt_policy)) }
        #[doc = "Creates a new client-role [`H3Connection`] starting at [`EncryptionLevel::Initial`]."] pub fn new_client(config: H3Config) -> Self { Self::new(config.with_role(H3Role::Client)) }
        #[doc = "Creates a new client-role [`H3Connection`] already confirmed at `1-RTT`."] #[inline] pub fn new_client_established(config: H3Config) -> Self { Self::new_established(config.with_role(H3Role::Client)) }
        #[doc = "Creates a new [`H3Connection`] with an explicit [`H3Role`] (matching `marbhttp-h2`'s `H2Connection::with_role`)."] pub fn with_role(config: H3Config, role: H3Role) -> Self { Self::new(config.with_role(role)) }
        #[doc = "Creates a new `1-RTT` established [`H3Connection`] with an explicit [`H3Role`]."] #[inline] pub fn with_role_established(config: H3Config, role: H3Role) -> Self { Self::new_established(config.with_role(role)) }

        pub_getters! {
            "Returns the active [`H3Config`]." => pub const fn config(&self) -> &H3Config { &self.config };
            "Returns the endpoint [`H3Role`] (`Server` or `Client`)." => pub const fn role(&self) -> H3Role { self.config.role };
            "Returns a shared reference to the [`QuicLifecycle`] state machine." => pub const fn lifecycle(&self) -> &QuicLifecycle { &self.lifecycle };
            "Returns a shared reference to the [`QpackDecoder`]." => pub const fn qpack(&self) -> &QpackDecoder { &self.qpack };
            "Returns a shared reference to the [`QpackEncoder`]." => pub const fn encoder(&self) -> &QpackEncoder { &self.encoder };
            "Returns peer-advertised [`PeerSettings`]." => pub const fn peer_settings(&self) -> PeerSettings { self.peer_settings };
            "Returns remembered 0-RTT [`PeerSettings`], if restored via [`Self::restore_zero_rtt_settings`]." => pub const fn zero_rtt_peer_settings(&self) -> Option<PeerSettings> { self.zero_rtt_peer_settings };
            "Returns `true` if the local endpoint advertises RFC 9220 `SETTINGS_ENABLE_CONNECT_PROTOCOL`." => pub const fn local_enable_connect_protocol(&self) -> bool { self.config.enable_connect_protocol };
            "Returns `true` if the peer advertised RFC 9220 `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`." => pub const fn peer_enable_connect_protocol(&self) -> bool { self.peer_settings.enable_connect_protocol };
            "Returns `true` if the local endpoint advertises RFC 9297 `SETTINGS_H3_DATAGRAM`." => pub const fn local_h3_datagram(&self) -> bool { self.config.enable_h3_datagram };
            "Returns `true` if the peer advertised RFC 9297 `SETTINGS_H3_DATAGRAM = 1`." => pub const fn peer_h3_datagram(&self) -> bool { self.peer_settings.h3_datagram };
            "Returns `true` if RFC 9297 HTTP/3 Datagrams are negotiated by both endpoints." => pub const fn h3_datagram_enabled(&self) -> bool { self.config.enable_h3_datagram && self.peer_settings.h3_datagram };
            "Returns `true` if the local endpoint advertises WebTransport (`enable_webtransport` or `webtransport_max_sessions > 0`)." => pub const fn local_enable_webtransport(&self) -> bool { self.config.enable_webtransport || self.config.webtransport_max_sessions > 0 };
            "Returns `true` if the peer advertised WebTransport (`enable_webtransport` or `webtransport_max_sessions > 0`)." => pub const fn peer_enable_webtransport(&self) -> bool { self.peer_settings.enable_webtransport || self.peer_settings.webtransport_max_sessions > 0 };
            "Returns the local `SETTINGS_WEBTRANSPORT_MAX_SESSIONS` value." => pub const fn local_webtransport_max_sessions(&self) -> u64 { self.config.webtransport_max_sessions };
            "Returns the peer `SETTINGS_WEBTRANSPORT_MAX_SESSIONS` value." => pub const fn peer_webtransport_max_sessions(&self) -> u64 { self.peer_settings.webtransport_max_sessions };
            "Returns `true` if WebTransport over HTTP/3 is negotiated by both endpoints." => pub const fn webtransport_enabled(&self) -> bool { self.local_enable_webtransport() && self.peer_enable_webtransport() };
            "Returns `true` if the peer's initial `SETTINGS` frame has been received." => pub const fn remote_settings_received(&self) -> bool { self.remote_settings_received };
            "Returns the registered peer Control stream ID, if opened." => pub const fn control_stream_id(&self) -> Option<u64> { self.control_stream_id };
            "Returns the registered peer QPACK encoder stream ID, if opened." => pub const fn qpack_encoder_stream_id(&self) -> Option<u64> { self.qpack_encoder_stream_id };
            "Returns the registered peer QPACK decoder stream ID, if opened." => pub const fn qpack_decoder_stream_id(&self) -> Option<u64> { self.qpack_decoder_stream_id };
            "Returns the last `GOAWAY` ID received from the peer, if any." => pub const fn peer_goaway_id(&self) -> Option<u64> { self.peer_goaway_id };
            "Alias for [`Self::peer_goaway_id`] matching `marbhttp-h2` naming." => pub const fn remote_goaway_id(&self) -> Option<u64> { self.peer_goaway_id };
            "Returns the last `GOAWAY` ID sent by this endpoint, if any." => pub const fn local_goaway_id(&self) -> Option<u64> { self.local_goaway_id };
            "Returns `true` if the underlying QUIC connection is closed." => pub const fn is_closed(&self) -> bool { self.lifecycle.is_closed() };
            "Returns the highest client-initiated bidirectional stream ID accepted so far, if any." => pub const fn max_received_stream_id(&self) -> Option<u64> { self.max_received_stream_id };
            "Computes the RFC 9114 §5.2 Phase-2 `GOAWAY` stream ID (`0` if no requests received, else `max_received_stream_id + 4`)." => pub const fn next_goaway_stream_id(&self) -> u64 { match self.max_received_stream_id { None => 0, Some(id) if id >= MAX_CLIENT_BIDI_STREAM_ID => MAX_CLIENT_BIDI_STREAM_ID, Some(id) => id + 4 } };
        }
        pub_getters! {
            "Returns the reusable [`QpackScratch`] containing the most recently decoded header block." => pub fn header_scratch(&self) -> &QpackScratch { self.scratch.as_deref().unwrap_or(&EMPTY_SCRATCH) };
            "Returns the number of currently active bidirectional request streams." => pub fn active_stream_count(&self) -> usize { self.streams.active_count() };
            "Returns `true` after a final graceful `GOAWAY` has been sent and all active bidirectional streams have drained (matching `marbhttp-h2`'s `H2Connection::is_drained`)." => pub fn is_drained(&self) -> bool { self.local_goaway_id.is_some_and(|id| id < if self.config.role == H3Role::Server { MAX_CLIENT_BIDI_STREAM_ID } else { MAX_VARINT }) && self.active_stream_count() == 0 };
            "Returns `true` if `stream_id` is currently tracked as an active bidirectional stream." => pub fn has_active_stream(&self, stream_id: u64) -> bool { self.streams.has_active(stream_id) };
            "Returns `true` if `stream_id` currently has a QPACK-blocked header block." => pub fn is_stream_blocked(&self, stream_id: u64) -> bool { self.qpack.is_stream_blocked(stream_id) };
            "Returns the effective RFC 9218 [`H3Priority`] for `stream_id` (defaulting to [`H3Priority::DEFAULT`])." => pub fn stream_priority(&self, stream_id: u64) -> H3Priority { self.streams.stream_priority(stream_id) };
            "Returns the effective RFC 9218 [`H3Priority`] for server push `push_id` (defaulting to [`H3Priority::DEFAULT`])." => pub fn push_priority(&self, push_id: u64) -> H3Priority { self.ext.as_deref().map_or(H3Priority::DEFAULT, |e| e.push_priorities.get(push_id)) };
            "Internal check whether `stream_id` is an active CONNECT / Extended CONNECT stream." => pub(crate) fn is_connect_stream(&self, stream_id: u64) -> bool { self.is_webtransport_session(stream_id) || self.streams.get(stream_id).is_some_and(|s| s.is_connect_tunnel) || self.streams.request_method(stream_id) == RequestMethod::Connect };
            "Returns the peer-advertised `MAX_PUSH_ID`, if received." => pub fn peer_max_push_id(&self) -> Option<u64> { self.ext.as_deref().and_then(|e| e.peer_max_push_id) };
            "Returns the locally sent `MAX_PUSH_ID`, if any." => pub fn local_max_push_id(&self) -> Option<u64> { self.ext.as_deref().and_then(|e| e.local_max_push_id) };
            "Returns `true` if `session_id` is currently an active WebTransport session." => pub fn is_webtransport_session(&self, session_id: u64) -> bool { self.ext.as_deref().is_some_and(|e| e.wt_sessions.contains(session_id)) };
            "Returns the number of currently active WebTransport sessions." => pub fn active_webtransport_session_count(&self) -> usize { self.ext.as_deref().map_or(0, |e| e.wt_sessions.len()) };
            "Returns the bound WebTransport session ID for unidirectional `stream_id`, if any." => pub fn webtransport_uni_session(&self, stream_id: u64) -> Option<u64> { self.ext.as_deref().and_then(|e| e.wt_uni_streams.get(stream_id).copied()) };
            "Returns the bound WebTransport session ID for bidirectional `stream_id`, if any." => pub fn webtransport_bidi_session(&self, stream_id: u64) -> Option<u64> { self.ext.as_deref().and_then(|e| e.wt_bidi_streams.get(stream_id).copied()) };
            "Returns the bound push ID for unidirectional push `stream_id`, if any." => pub fn push_stream_id(&self, stream_id: u64) -> Option<u64> { self.ext.as_deref().and_then(|e| e.push_streams.get(stream_id).map(|s| s.push_id)) };
            "Notifies the connection that a peer unidirectional stream was closed or reset, returning [`H3Error::ClosedCriticalStream`] for critical streams." => pub fn close_uni_stream(&self, stream_id: u64) -> Result<(), H3Error> { bail_if!([self.control_stream_id, self.qpack_encoder_stream_id, self.qpack_decoder_stream_id].contains(&Some(stream_id)), H3Error::ClosedCriticalStream); Ok(()) };
            "Internal closed check." => fn ensure_open(&self) -> Result<(), H3Error> { if self.lifecycle.is_closed() { Err(H3Error::ConnectionClosed) } else { Ok(()) } };
            "Internal app-data encryption check." => pub(crate) fn ensure_app_data(&self) -> Result<EncryptionLevel, H3Error> { self.ensure_open()?; self.lifecycle.app_data_level().ok_or(H3Error::InvalidEncryptionState) };
            "Internal metadata cap." => pub(crate) fn metadata_cap(&self) -> usize { (self.config.max_concurrent_streams as usize).saturating_mul(2).max(64) };
            "Internal decoder stream buffer cap." => pub(crate) fn max_decoder_buf(&self) -> usize { self.config.qpack_max_table_capacity.max(4096).saturating_mul(2).saturating_add(16).min(self.config.max_total_buffered_bytes) };
            "Internal decoder stream pending check." => pub(crate) fn has_decoder_stream_bytes(&self) -> bool { !self.decoder_stream_out.is_empty() };
            "Internal decoder stream slice." => pub(crate) fn decoder_stream_out_slice(&self) -> &[u8] { &self.decoder_stream_out };
        }
        pub_getters! {
            "Returns a mutable reference to the [`QuicLifecycle`] state machine." => pub fn lifecycle_mut(&mut self) -> &mut QuicLifecycle { &mut self.lifecycle };
            "Returns a mutable reference to the [`QpackEncoder`]." => pub fn encoder_mut(&mut self) -> &mut QpackEncoder { &mut self.encoder };
            "Registers the originating [`RequestMethod`] for client-role response framing (e.g. `HEAD` or `CONNECT`)." => pub fn register_request_method(&mut self, stream_id: u64, method: RequestMethod) { let cap = self.metadata_cap(); self.streams.register_request_method(stream_id, method, cap); };
            "Emits an RFC 9204 §4.4.3 `InsertCountIncrement` instruction into the outgoing QPACK decoder stream buffer if unacknowledged inserts exist." => pub fn emit_qpack_insert_count_increment(&mut self) -> u64 { let (ic, ack) = (self.qpack.dynamic_table().insert_count(), self.qpack.acknowledged_insert_count()); if ic <= ack { return 0; } let mut tmp = [0u8; 16]; let mut sink = SliceSink::new(&mut tmp); if let Ok(n) = encode_decoder_instruction_into(QpackDecoderInstruction::InsertCountIncrement(ic - ack), &mut sink) && self.decoder_stream_out.len().saturating_add(n) <= self.max_decoder_buf() { self.qpack.emit_insert_count_increment(&mut self.decoder_stream_out) } else { 0 } };
            "Returns queued outgoing QPACK decoder stream instruction bytes (e.g. `SectionAck`)." => pub fn take_decoder_stream_bytes(&mut self) -> Vec<u8> { core::mem::take(&mut self.decoder_stream_out) };
            "Consumes `n` leading bytes from the outgoing QPACK decoder stream buffer." => pub(crate) fn consume_decoder_stream_bytes(&mut self, n: usize) { if n >= self.decoder_stream_out.len() { self.decoder_stream_out.clear(); } else if n > 0 { self.decoder_stream_out.drain(..n); } };
            "Feeds QPACK encoder stream bytes (`0x02`) into the internal [`QpackDecoder`]." => pub fn feed_qpack_encoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> { self.ensure_app_data()?; self.qpack.feed_encoder_stream(buf) };
            "Feeds QPACK decoder stream bytes (`0x03`), enforcing RFC 9204 §4.4 semantic checks and updating [`QpackEncoder`] KRC and references." => pub fn feed_qpack_decoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> { self.ensure_app_data()?; self.encoder.feed_decoder_stream(buf) };
            "Signals stream `FIN` on a bidirectional stream without an accompanying frame payload." => pub fn finish_request_stream(&mut self, stream_id: u64) -> Result<(), H3Error> { self.ensure_open()?; bail_if!((stream_id & 0x03) != 0x00, H3Error::IdError); let res = self.streams.finish_stream(stream_id, self.config.role, self.qpack.is_stream_blocked(stream_id)); if self.ext.is_some() { self.cleanup_ext_stream_cold(stream_id); } res };
            "Processes a peer stream reset (`RESET_STREAM` / `STOP_SENDING`), releasing state and returning [`H3Event::StreamReset`]." => pub fn on_stream_reset(&mut self, stream_id: u64, error_code: H3ErrorCode) -> H3Event<'static> { self.reset_request_stream(stream_id); H3Event::StreamReset { stream_id, error_code } };
            "Releases state for a reset or aborted bidirectional stream, emitting QPACK `StreamCancellation` if blocked." => pub fn reset_request_stream(&mut self, stream_id: u64) { let cap = self.max_decoder_buf(); self.streams.abort_stream(stream_id, self.config.role, &mut self.qpack, &mut self.decoder_stream_out, cap); if self.ext.is_some() { self.cleanup_ext_stream_cold(stream_id); } };
            "Sets or overrides the RFC 9218 [`H3Priority`] for `stream_id` in O(1), bounded by `metadata_cap()`." => pub fn set_stream_priority(&mut self, stream_id: u64, priority: H3Priority) { let cap = self.metadata_cap(); self.streams.record_priority(stream_id, priority, true, cap, self.qpack.is_stream_blocked(stream_id)); };
            "Releases stored RFC 9218 [`H3Priority`] metadata for `stream_id`." => pub fn clear_stream_priority(&mut self, stream_id: u64) { self.streams.clear_priority(stream_id); };
            "Sets or overrides the RFC 9218 [`H3Priority`] for push `push_id` in bounded connection state." => pub fn set_push_priority(&mut self, push_id: u64, priority: H3Priority) { let cap = self.metadata_cap(); self.ext_mut().push_priorities.record(push_id, priority, true, false, cap); };
            "Releases stored RFC 9218 [`H3Priority`] metadata for push `push_id`." => pub fn clear_push_priority(&mut self, push_id: u64) { if let Some(ext) = self.ext.as_deref_mut() { ext.push_priorities.remove(push_id); } };
            "Drains the next QPACK-unblocked stream header block (if any), validating it and returning its [`H3Event`]." => pub fn poll_unblocked(&mut self) -> Option<Result<H3Event<'static>, H3Error>> { self.poll_unblocked_with_stream().map(|(_, res)| res) };
        }

        #[doc = "Encodes `payload` into one or more bounded `DATA` frames (auto-chunked to `max_frame_payload_size`) into any [`ByteSink`]."] #[inline] pub fn encode_data<S: ByteSink + ?Sized>(&self, payload: &[u8], out: &mut S) -> Result<usize, H3Error> { self.ensure_open()?; let max = self.config.max_frame_payload_size; if payload.len() <= max { return encode_h3_frame(&H3Frame::Data { payload }, out); } bail_if!(max == 0, H3Error::FrameTooLarge); crate::write_atomic(out, |out| { for chunk in payload.chunks(max) { encode_h3_frame(&H3Frame::Data { payload: chunk }, out)?; } Ok(()) }) }
        #[doc = "Alias for [`Self::encode_data`] matching `marbhttp-h2`'s `send_data` naming."] #[inline] pub fn send_data<S: ByteSink + ?Sized>(&self, payload: &[u8], out: &mut S) -> Result<usize, H3Error> { self.encode_data(payload, out) }
        #[doc = "Encodes an RFC 9218 `PRIORITY_UPDATE` frame for a request or push stream into any [`ByteSink`] (client role only)."] #[inline] pub fn encode_priority_update<S: ByteSink + ?Sized>(&self, is_push: bool, element_id: u64, priority_field_value: &[u8], out: &mut S) -> Result<usize, H3Error> { self.ensure_app_data()?; bail_if!(self.config.role == H3Role::Server, H3Error::FrameUnexpected); bail_if!(!is_push && (element_id & 0x03) != 0, H3Error::IdError); encode_h3_frame(&if is_push { H3Frame::PriorityUpdatePush { element_id, priority_field_value } } else { H3Frame::PriorityUpdateRequest { element_id, priority_field_value } }, out) }
        #[doc = "Encodes an RFC 9412 `ORIGIN` (`0x0c`) frame advertising `origins` into any [`ByteSink`] (server role only)."] #[inline] pub fn encode_origin<S: ByteSink + ?Sized>(&self, origins: &[&[u8]], out: &mut S) -> Result<usize, H3Error> { self.ensure_app_data()?; bail_if!(self.config.role != H3Role::Server, H3Error::FrameUnexpected); encode_h3_origin(origins, out) }
        #[doc = "Alias for [`Self::encode_priority_update`] matching `marbhttp-h2`'s `send_priority_update` naming."] #[inline] pub fn send_priority_update<S: ByteSink + ?Sized>(&self, is_push: bool, element_id: u64, priority_field_value: &[u8], out: &mut S) -> Result<usize, H3Error> { self.encode_priority_update(is_push, element_id, priority_field_value, out) }
        fn apply_peer_settings(&mut self, settings: PeerSettings) { self.peer_settings = settings; self.encoder.set_max_blocked_streams(settings.qpack_blocked_streams); let peer_cap = usize::try_from(settings.qpack_max_table_capacity).unwrap_or(usize::MAX); self.encoder.set_max_table_capacity(peer_cap.min(self.config.qpack_max_table_capacity), None); self.encoder.set_peer_max_table_capacity(peer_cap); }
        #[doc = "Restores remembered 0-RTT [`PeerSettings`] prior to receiving the peer's 1-RTT `SETTINGS` frame per RFC 9114 §7.2.4.2."] pub fn restore_zero_rtt_settings(&mut self, remembered: PeerSettings) -> Result<(), H3Error> { self.ensure_open()?; bail_if!(self.remote_settings_received, H3Error::SettingsError); self.zero_rtt_peer_settings = Some(remembered); self.apply_peer_settings(remembered); Ok(()) }
        #[doc = "Decodes an incoming RFC 9297 HTTP/3 Datagram, returning [`H3Event::Datagram`]."] pub fn feed_datagram<'a>(&self, buf: &'a [u8]) -> Result<H3Event<'a>, H3Error> { self.ensure_app_data()?; bail_if!(!self.config.enable_h3_datagram || (self.remote_settings_received && !self.peer_settings.h3_datagram), H3Error::SettingsError); let (stream_id, payload) = decode_h3_datagram(buf)?; Ok(H3Event::Datagram { stream_id, payload }) }
        #[doc = "Records and encodes a graceful `GOAWAY` frame for the local Control stream, enforcing monotonic non-increasing IDs."] pub fn encode_goaway<S: ByteSink + ?Sized>(&mut self, id: u64, out: &mut S) -> Result<usize, H3Error> { self.ensure_app_data()?; bail_if!((self.config.role == H3Role::Server && (id & 0x03) != 0) || self.local_goaway_id.is_some_and(|prev| id > prev), H3Error::IdError); let written = encode_h3_frame(&H3Frame::GoAway { id }, out)?; self.local_goaway_id = Some(id); Ok(written) }
        #[doc = "Alias for [`Self::encode_goaway`] matching `marbhttp-h2`'s `send_goaway` naming."] #[inline] pub fn send_goaway<S: ByteSink + ?Sized>(&mut self, id: u64, out: &mut S) -> Result<usize, H3Error> { self.encode_goaway(id, out) }
        #[doc = "Encodes RFC 9114 §5.2 Phase-1 graceful `GOAWAY` (`MAX_CLIENT_BIDI_STREAM_ID` on server, `MAX_VARINT` on client)."] pub fn encode_graceful_goaway_initial<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, H3Error> { self.encode_goaway(if self.config.role == H3Role::Server { MAX_CLIENT_BIDI_STREAM_ID } else { MAX_VARINT }, out) }
        #[doc = "Alias for [`Self::encode_graceful_goaway_initial`] matching `marbhttp-h2`'s `begin_graceful_shutdown`."] #[inline] pub fn begin_graceful_shutdown<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, H3Error> { self.encode_graceful_goaway_initial(out) }
        #[doc = "Encodes RFC 9114 §5.2 Phase-2 graceful `GOAWAY` (`next_goaway_stream_id()` on server, `0` on client)."] pub fn encode_graceful_goaway_final<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, H3Error> { self.encode_goaway(if self.config.role == H3Role::Server { self.next_goaway_stream_id() } else { 0 }, out) }
        #[doc = "Alias for [`Self::encode_graceful_goaway_final`] matching `marbhttp-h2`'s `finish_graceful_shutdown`."] #[inline] pub fn finish_graceful_shutdown<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, H3Error> { self.encode_graceful_goaway_final(out) }
        #[doc = "Alias for [`Self::encode_local_control_stream`] matching `marbhttp-h2`'s `send_local_settings`."] #[inline] pub fn send_local_settings<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, H3Error> { self.encode_local_control_stream(out) }
        #[doc = "Alias for [`Self::encode_headers`] matching `marbhttp-h2`'s `send_headers`."] #[inline] pub fn send_headers<S: ByteSink + ?Sized>(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> { self.encode_headers(stream_id, headers, out, encoder_stream_out) }
        #[doc = "Alias for [`Self::encode_trailers`] matching `marbhttp-h2`'s `send_trailers`."] #[inline] pub fn send_trailers<S: ByteSink + ?Sized>(&mut self, stream_id: u64, trailers: &[(&[u8], &[u8])], out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> { self.encode_trailers(stream_id, trailers, out, encoder_stream_out) }

        define_encode_hdr_methods! {
            "Encodes a trailing `HEADERS` frame for `stream_id` into `out`." => encode_trailers / encode_trailers_checked(trailers: &[(&[u8], &[u8])], true, trailers.iter().copied(), encode_framed_headers);
            "Encodes a trailing `HEADERS` frame for `stream_id` with per-header [`IndexingMode`] controls." => encode_trailers_with_modes / encode_trailers_with_modes_checked(trailers: &[(&[u8], &[u8], IndexingMode)], true, trailers.iter().map(|&(k, v, _)| (k, v)), encode_framed_headers_with_modes);
            "Encodes a `HEADERS` frame for `stream_id` into `out` (enforcing peer `GOAWAY`, `SETTINGS_MAX_FIELD_SECTION_SIZE`, RFC 9114 validation, and RFC 9220 `:protocol` gating)." => encode_headers / encode_headers_checked(headers: &[(&[u8], &[u8])], false, headers.iter().copied(), encode_framed_headers);
            "Encodes a `HEADERS` frame for `stream_id` with per-header [`IndexingMode`] controls." => encode_headers_with_modes / encode_headers_with_modes_checked(headers: &[(&[u8], &[u8], IndexingMode)], false, headers.iter().map(|&(k, v, _)| (k, v)), encode_framed_headers_with_modes);
            "Encodes a push response `HEADERS` frame for server unidirectional push `stream_id` (`stream_id % 4 == 3`, server role only)." => @push push encode_push_headers / encode_push_headers_checked(headers: &[(&[u8], &[u8])], false, headers.iter().copied(), encode_framed_headers);
            "Encodes a push response `HEADERS` frame for server unidirectional push `stream_id` with per-header [`IndexingMode`] controls (server role only)." => @push push encode_push_headers_with_modes / encode_push_headers_with_modes_checked(headers: &[(&[u8], &[u8], IndexingMode)], false, headers.iter().map(|&(k, v, _)| (k, v)), encode_framed_headers_with_modes);
            "Encodes a trailing `HEADERS` frame for server unidirectional push `stream_id` (`stream_id % 4 == 3`, server role only)." => @push push encode_push_trailers / encode_push_trailers_checked(trailers: &[(&[u8], &[u8])], true, trailers.iter().copied(), encode_framed_headers);
            "Encodes a trailing `HEADERS` frame for server unidirectional push `stream_id` with per-header [`IndexingMode`] controls (server role only)." => @push push encode_push_trailers_with_modes / encode_push_trailers_with_modes_checked(trailers: &[(&[u8], &[u8], IndexingMode)], true, trailers.iter().map(|&(k, v, _)| (k, v)), encode_framed_headers_with_modes);
        }

        #[inline] fn remove_stream(&mut self, id: u64) -> Option<RequestStreamState> { let r = self.streams.remove(id, self.config.role, self.qpack.is_stream_blocked(id)); if self.ext.is_some() { self.cleanup_ext_stream_cold(id); } r }
        #[cold] #[inline(never)] fn ext_mut(&mut self) -> &mut ExtConnState { self.ext.get_or_insert_with(|| Box::new(ExtConnState::default())) }
        #[cold] #[inline(never)] fn cleanup_ext_stream_cold(&mut self, id: u64) { if let Some(ext) = self.ext.as_deref_mut() { ext.close_wt_session(id); ext.wt_bidi_streams.remove(id); } }
        #[cold] #[inline(never)] fn maybe_track_client_wt_connect<'a, I: Iterator<Item = (&'a [u8], &'a [u8])>>(&mut self, stream_id: u64, headers: I) { if headers.into_iter().any(|(k, v)| k == b":protocol" && v == b"webtransport") { self.ext_mut().wt_pending_client_sessions.insert(stream_id); } }
        #[cold] #[inline(never)] fn on_server_wt_connect_cold(&mut self, stream_id: u64, fin: bool) -> Result<(), H3Error> { if !fin { self.register_webtransport_session(stream_id)?; } Ok(()) }
        #[doc = "Explicitly registers `session_id` as an active WebTransport session, enforcing `webtransport_max_sessions`."] pub fn register_webtransport_session(&mut self, session_id: u64) -> Result<(), H3Error> { self.ensure_open()?; bail_if!((session_id & 0x03) != 0, H3Error::IdError); let max_s = self.config.webtransport_max_sessions; let ext = self.ext_mut(); bail_if!(max_s > 0 && !ext.wt_sessions.contains(session_id) && (ext.wt_sessions.len() as u64) >= max_s, H3Error::MaxConcurrentStreamsExceeded); ext.wt_sessions.insert(session_id); Ok(()) }
        #[doc = "Removes `session_id` from active WebTransport sessions."] pub fn close_webtransport_session(&mut self, session_id: u64) { if let Some(ext) = self.ext.as_deref_mut() { ext.close_wt_session(session_id); } }
        #[doc = "Releases any tracked push or WebTransport state associated with a closed unidirectional `stream_id`."] pub fn release_uni_stream_state(&mut self, stream_id: u64) { if let Some(ext) = self.ext.as_deref_mut() { ext.push_streams.remove(stream_id); ext.wt_uni_streams.remove(stream_id); } }
        #[doc = "Binds a peer-initiated WebTransport unidirectional stream (`0x54`) by decoding its `session_id` VarInt and validating it against active sessions."] pub fn bind_webtransport_uni_stream(&mut self, stream_id: u64, buf: &[u8]) -> Result<(u64, usize), H3Error> { self.ensure_app_data()?; bail_if!((stream_id & 0x03) != if self.config.role == H3Role::Server { 0x02 } else { 0x03 }, H3Error::IdError); let (session_id, n) = decode_varint(buf)?; bail_if!((session_id & 0x03) != 0 || !self.is_webtransport_session(session_id), H3Error::IdError); bail_if!(self.ext.as_deref().is_some_and(|e| !e.wt_uni_streams.contains_key(stream_id) && e.wt_uni_streams.len() >= self.config.max_uni_streams), H3Error::MaxConcurrentStreamsExceeded); self.ext_mut().wt_uni_streams.insert(stream_id, session_id); Ok((session_id, n)) }
        #[doc = "Decodes and binds a WebTransport bidirectional stream signal header (`0x41` + `session_id`), validating against active sessions."] pub fn feed_webtransport_bidi_header(&mut self, stream_id: u64, buf: &[u8]) -> Result<(u64, usize), H3Error> { self.ensure_app_data()?; bail_if!((stream_id & 0x02) != 0, H3Error::IdError); let (session_id, n) = decode_webtransport_bidi_header(buf)?; bail_if!(!self.is_webtransport_session(session_id), H3Error::IdError); bail_if!(self.ext.as_deref().is_some_and(|e| !e.wt_bidi_streams.contains_key(stream_id) && e.wt_bidi_streams.len() >= self.metadata_cap()), H3Error::MaxConcurrentStreamsExceeded); self.ext_mut().wt_bidi_streams.insert(stream_id, session_id); Ok((session_id, n)) }
        #[doc = "Encodes a client `MAX_PUSH_ID` frame into `out`, enforcing monotonic non-decreasing push IDs."] pub fn encode_max_push_id<S: ByteSink + ?Sized>(&mut self, push_id: u64, out: &mut S) -> Result<usize, H3Error> { self.ensure_app_data()?; bail_if!(self.config.role != H3Role::Client, H3Error::FrameUnexpected); bail_if!(self.local_max_push_id().is_some_and(|prev| push_id < prev), H3Error::IdError); let written = encode_h3_frame(&H3Frame::MaxPushId { push_id }, out)?; self.ext_mut().local_max_push_id = Some(push_id); Ok(written) }
        #[doc = "Encodes a `CANCEL_PUSH` frame into `out`, enforcing `MAX_PUSH_ID` bounds."] pub fn encode_cancel_push<S: ByteSink + ?Sized>(&mut self, push_id: u64, out: &mut S) -> Result<usize, H3Error> { self.ensure_app_data()?; let max_id = if self.config.role == H3Role::Server { self.peer_max_push_id() } else { self.local_max_push_id() }; bail_if!(max_id.is_none_or(|m| push_id > m), H3Error::IdError); let written = encode_h3_frame(&H3Frame::CancelPush { push_id }, out)?; let ext = self.ext_mut(); ext.cancelled_pushes.insert(push_id); ext.push_priorities.remove(push_id); Ok(written) }
        #[doc = "Encodes a server `PUSH_PROMISE` frame on `stream_id` into `out`, validating headers and `MAX_PUSH_ID` / duplicate guards."] pub fn encode_push_promise<S: ByteSink + ?Sized>(&mut self, stream_id: u64, push_id: u64, headers: &[(&[u8], &[u8])], out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            self.ensure_app_data()?; bail_if!(self.config.role != H3Role::Server, H3Error::FrameUnexpected); bail_if!((stream_id & 0x03) != 0 || self.peer_max_push_id().is_none_or(|m| push_id > m) || self.ext.as_deref().is_some_and(|e| e.promised_pushes.contains(push_id) || e.cancelled_pushes.contains(push_id)), H3Error::IdError);
            bail_if!(self.peer_goaway_id.is_some_and(|gid| push_id >= gid), H3Error::RequestRejected); let (mut total_size, mut sc) = (0u64, QpackScratch::new());
            for &(k, v) in headers { total_size = total_size.saturating_add((k.len() as u64).saturating_add(v.len() as u64).saturating_add(32)); bail_if!(self.peer_settings.max_field_section_size.is_some_and(|lim| total_size > lim), H3Error::FieldSectionTooLarge); sc.push(k, v); }
            validate_h3_request(&sc, &self.config.header_security)?; self.hdr_enc_buf.clear(); self.encoder.encode_field_section_for_stream_into(stream_id, headers, &mut self.hdr_enc_buf, encoder_stream_out)?;
            let written = encode_h3_frame(&H3Frame::PushPromise { push_id, encoded_field_section: &self.hdr_enc_buf }, out)?; self.ext_mut().promised_pushes.insert(push_id); Ok(written)
        }
        #[doc = "Encodes a server Push unidirectional stream header (`0x01` + `push_id` VarInt) into `out`, enforcing `MAX_PUSH_ID` and duplicate guards."] pub fn encode_push_stream_header<S: ByteSink + ?Sized>(&mut self, push_id: u64, out: &mut S) -> Result<usize, H3Error> {
            self.ensure_app_data()?; bail_if!(self.config.role != H3Role::Server, H3Error::StreamCreationError); bail_if!(self.peer_max_push_id().is_none_or(|m| push_id > m) || self.ext.as_deref().is_some_and(|e| e.opened_push_ids.contains(push_id) || e.cancelled_pushes.contains(push_id)), H3Error::IdError);
            let written = crate::write_atomic(out, |out| { UniStreamType::Push.encode(out)?; encode_varint_vec(push_id, out)?; Ok::<(), H3Error>(()) })?; self.ext_mut().opened_push_ids.insert(push_id); Ok(written)
        }
        #[doc = "Binds an incoming server-initiated Push unidirectional stream (`0x01`) by decoding its `push_id` VarInt and enforcing `MAX_PUSH_ID` and duplicate guards."] pub fn bind_push_stream(&mut self, stream_id: u64, buf: &[u8]) -> Result<(u64, usize), H3Error> {
            self.ensure_app_data()?; bail_if!(self.config.role != H3Role::Client, H3Error::StreamCreationError); bail_if!((stream_id & 0x03) != 0x03, H3Error::IdError);
            let (push_id, n) = decode_varint(buf)?; bail_if!(self.local_max_push_id().is_none_or(|m| push_id > m) || self.ext.as_deref().is_some_and(|e| e.opened_push_ids.contains(push_id) || e.push_streams.contains_key(stream_id)), H3Error::IdError);
            bail_if!(self.ext.as_deref().is_some_and(|e| e.push_streams.len() >= self.config.max_uni_streams), H3Error::MaxConcurrentStreamsExceeded);
            let body = BodyTracker::new(None, self.config.max_body)?; let ext = self.ext_mut(); ext.opened_push_ids.insert(push_id); ext.push_streams.insert(stream_id, PushStreamState { push_id, headers_received: false, awaiting_final_response: true, trailers_received: false, informational_count: 0, body }); Ok((push_id, n))
        }
        #[doc = "Processes a single HTTP/3 frame from a bound incoming Push unidirectional stream, emitting `PushHeaders`, `PushData`, `PushTrailers`, or `Ignored`."] pub fn feed_push_frame<'a>(&mut self, stream_id: u64, buf: &'a [u8], fin: bool) -> Result<(H3Event<'a>, usize), H3Error> {
            self.ensure_app_data()?; bail_if!(self.config.role != H3Role::Client, H3Error::StreamCreationError); bail_if!((stream_id & 0x03) != 0x03, H3Error::IdError);
            let Some(&st) = self.ext.as_deref().and_then(|e| e.push_streams.get(stream_id)) else { return Err(H3Error::IdError) };
            let (frame, consumed) = parse_h3_frame(buf, self.config.max_frame_payload_size)?; let is_last = fin && consumed == buf.len();
            let ev = match frame {
                H3Frame::Headers { encoded_field_section } => {
                    if self.scratch.is_none() { self.alloc_scratch(); }
                    let ric = self.qpack.decode_field_section(encoded_field_section, self.scratch.as_deref_mut().unwrap(), self.config.max_field_section_size)?; if ric > 0 { self.emit_section_ack_cold(stream_id)?; }
                    if !st.headers_received || st.awaiting_final_response {
                        let head = validate_h3_response(self.header_scratch(), &self.config.header_security)?;
                        if (100..200).contains(&head.status) { bail_if!(is_last, H3Error::FrameUnexpected); self.note_control_frame()?; let next = st.informational_count.saturating_add(1); bail_if!(next > self.config.max_informational_responses, H3Error::ControlFrameLimitExceeded); if let Some(p) = self.ext_mut().push_streams.get_mut(stream_id) { (p.headers_received, p.informational_count) = (true, next); } }
                        else { let body = BodyTracker::new(expected_response_body_len(head.status, head.content_length, RequestMethod::Other), self.config.max_body)?; if is_last { body.finish()?; let ext = self.ext_mut(); ext.push_streams.remove(stream_id); ext.push_priorities.remove(st.push_id); } else if let Some(p) = self.ext_mut().push_streams.get_mut(stream_id) { (p.headers_received, p.awaiting_final_response, p.body) = (true, false, body); } }
                        H3Event::PushHeaders { stream_id, push_id: st.push_id, head, fin: is_last }
                    } else { bail_if!(st.trailers_received, H3Error::FrameUnexpected); validate_h3_trailers(self.header_scratch(), &self.config.header_security)?; st.body.finish()?; if is_last { let ext = self.ext_mut(); ext.push_streams.remove(stream_id); ext.push_priorities.remove(st.push_id); } else if let Some(p) = self.ext_mut().push_streams.get_mut(stream_id) { p.trailers_received = true; } H3Event::PushTrailers { stream_id, push_id: st.push_id } }
                }
                H3Frame::Data { payload } => { bail_if!(!st.headers_received || st.awaiting_final_response || st.trailers_received, H3Error::FrameUnexpected); if payload.is_empty() && !is_last { self.note_control_frame()?; } let mut body = st.body; body.push(payload.len())?; if is_last { body.finish()?; let ext = self.ext_mut(); ext.push_streams.remove(stream_id); ext.push_priorities.remove(st.push_id); } else if let Some(p) = self.ext_mut().push_streams.get_mut(stream_id) { p.body = body; } H3Event::PushData { stream_id, push_id: st.push_id, data: payload, fin: is_last } }
                H3Frame::Unknown { frame_type, .. } => { self.note_control_frame()?; if is_last { self.finish_push_stream(stream_id)?; } H3Event::Ignored { frame_type, stream_id } }
                _ => { let ext = self.ext_mut(); ext.push_streams.remove(stream_id); ext.push_priorities.remove(st.push_id); return Err(H3Error::FrameUnexpected); }
            }; Ok((ev, consumed))
        }
        #[doc = "Signals stream `FIN` on a bound Push unidirectional stream without an accompanying frame payload."] pub fn finish_push_stream(&mut self, stream_id: u64) -> Result<(), H3Error> { self.ensure_open()?; if let Some(ext) = self.ext.as_deref_mut() && let Some(st) = ext.push_streams.remove(stream_id) { ext.push_priorities.remove(st.push_id); bail_if!(st.awaiting_final_response, H3Error::FrameUnexpected); st.body.finish()?; } Ok(()) }
        #[cold] #[inline(never)] fn handle_push_promise<'a>(&mut self, stream_id: u64, push_id: u64, encoded_field_section: &[u8], is_last: bool) -> Result<H3Event<'a>, H3Error> {
            if self.config.role != H3Role::Client || self.streams.get(stream_id).is_some_and(|e| e.trailers_received || e.trailers_pending || e.is_connect_tunnel) { self.cleanup_stream_on_err(stream_id); return Err(H3Error::FrameUnexpected); }
            bail_if!(self.local_max_push_id().is_none_or(|m| push_id > m) || self.ext.as_deref().is_some_and(|e| e.promised_pushes.contains(push_id)), H3Error::IdError);
            if self.scratch.is_none() { self.alloc_scratch(); }
            let ric = self.qpack.decode_field_section(encoded_field_section, self.scratch.as_deref_mut().unwrap(), self.config.max_field_section_size)?; if ric > 0 { self.emit_section_ack_cold(stream_id)?; }
            let head = validate_h3_request(self.header_scratch(), &self.config.header_security)?; self.ext_mut().promised_pushes.insert(push_id);
            if is_last { self.finish_request_stream(stream_id)?; } Ok(H3Event::PushPromise { stream_id, push_id, head })
        }
        #[inline] fn cleanup_stream_on_err(&mut self, sid: u64) { if self.streams.has_blocked(sid) { self.reset_request_stream(sid); } else { self.remove_stream(sid); } }
        #[cold] #[inline(never)] fn check_outbound_headers_slow<'a, I: Iterator<Item = (&'a [u8], &'a [u8])>>(&self, stream_id: u64, is_trailers: bool, is_client_req: bool, headers: I) -> Result<(Option<RequestMethod>, Option<u64>, bool), H3Error> {
            let mut sc = QpackScratch::new(); for (k, v) in headers { sc.push(k, v); }
            if is_trailers { validate_h3_trailers(&sc, &self.config.header_security)?; Ok((None, None, false)) }
            else if is_client_req { let cfg = self.config.header_security.with_allow_extended_connect(self.peer_settings.enable_connect_protocol); let head = validate_h3_request(&sc, &cfg)?; Ok((Some(head.request_method(&sc)), head.content_length, false)) }
            else { let head = validate_h3_response(&sc, &self.config.header_security)?; Ok((None, expected_response_body_len(head.status, head.content_length, self.streams.request_method(stream_id)), (100..200).contains(&head.status))) }
        }
        #[inline] fn check_outbound_headers<'a, I: Iterator<Item = (&'a [u8], &'a [u8])> + Clone>(&self, stream_id: u64, is_trailers: bool, headers: I) -> Result<(Option<RequestMethod>, Option<u64>, bool), H3Error> {
            let is_client_req = !is_trailers && self.config.role == H3Role::Client; bail_if!(is_client_req && self.peer_goaway_id.is_some_and(|gid| stream_id >= gid), H3Error::RequestRejected);
            let (peer_max, cfg, mut total_size, mut count, mut cl, mut in_reg, mut status, mut method, mut scheme, mut has_auth, mut has_path, mut ok) = (self.peer_settings.max_field_section_size, &self.config.header_security, 0u64, 0usize, None::<u64>, is_trailers, None::<u16>, None::<RequestMethod>, false, false, false, true);
            for (k, v) in headers.clone() {
                total_size = total_size.saturating_add((k.len() as u64).saturating_add(v.len() as u64).saturating_add(32)); bail_if!(peer_max.is_some_and(|limit| total_size > limit), H3Error::FieldSectionTooLarge); count += 1;
                if !ok || count > cfg.max_headers || k.is_empty() || k.len() > cfg.max_name || v.len() > cfg.max_value { ok = false; continue; }
                if !in_reg && k[0] == b':' {
                    if is_client_req { match k { b":method" if method.is_none() => match v { b"GET" | b"POST" | b"PUT" | b"DELETE" | b"OPTIONS" | b"PATCH" => method = Some(RequestMethod::Other), b"HEAD" => method = Some(RequestMethod::Head), _ => ok = false }, b":scheme" if !scheme && (v == b"https" || v == b"http") => scheme = true, b":authority" if !has_auth && !v.is_empty() && v.iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b':')) && v[0] != b'.' && v[0] != b'-' && v[v.len() - 1] != b'-' && v[v.len() - 1] != b':' => has_auth = true, b":path" if !has_path && !v.is_empty() && v[0] == b'/' && (v.len() == 1 || v[1] != b'/') && v.len() <= cfg.max_target && is_valid_strict_pchar(v) => has_path = true, _ => ok = false } }
                    else if k == b":status" && status.is_none() && v.len() == 3 && v.iter().all(u8::is_ascii_digit) { let c = ((v[0] - b'0') as u16) * 100 + ((v[1] - b'0') as u16) * 10 + ((v[2] - b'0') as u16); if (100..=599).contains(&c) { status = Some(c); } else { ok = false; } } else { ok = false; }
                    continue;
                }
                in_reg = true; if k[0] == b':' || !is_valid_strict_header_name(k) || !is_valid_strict_header_value(v) || is_forbidden_header_name(k) || k == b"te" || (is_trailers && is_forbidden_trailer_name(k)) || (is_client_req && k == b"host") { ok = false; continue; }
                if !is_trailers && k == b"content-length" { if let Some(n) = parse_content_length(v).filter(|&n| n <= cfg.max_content_length && cl.is_none_or(|p| p == n)) { cl = Some(n); } else { ok = false; } }
            }
            if ok {
                if is_trailers { return Ok((None, None, false)); }
                if is_client_req { if let Some(m) = method && scheme && has_path && (has_auth || !cfg.require_authority_or_host) { return Ok((Some(m), cl, false)); } }
                else if let Some(c) = status && !((c < 200 || c == 204) && cl.is_some()) { return Ok((None, expected_response_body_len(c, cl, self.streams.request_method(stream_id)), (100..200).contains(&c))); }
            }
            self.check_outbound_headers_slow(stream_id, is_trailers, is_client_req, headers)
        }
        #[doc = "Encodes the local HTTP/3 Control unidirectional stream preamble (`0x00`) and initial `SETTINGS` frame into any [`ByteSink`]."] pub fn encode_local_control_stream<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, H3Error> {
            self.ensure_app_data()?; crate::write_atomic(out, |out| {
                UniStreamType::Control.encode(out)?;
                let mut s = [H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: self.config.qpack_max_table_capacity as u64 }, H3Setting { id: H3SettingId::MaxFieldSectionSize, value: self.config.max_field_section_size as u64 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: self.config.qpack_blocked_streams }, H3Setting { id: H3SettingId::H3Datagram, value: 1 }, H3Setting { id: H3SettingId::H3Datagram, value: 1 }, H3Setting { id: H3SettingId::EnableWebTransport, value: 1 }, H3Setting { id: H3SettingId::WebTransportMaxSessions, value: self.config.webtransport_max_sessions }];
                let mut len = 3;
                for (cond, id, value) in [(self.config.enable_connect_protocol, H3SettingId::EnableConnectProtocol, 1), (self.config.enable_h3_datagram, H3SettingId::H3Datagram, 1), (self.config.enable_webtransport, H3SettingId::EnableWebTransport, 1), (self.config.webtransport_max_sessions > 0, H3SettingId::WebTransportMaxSessions, self.config.webtransport_max_sessions)] { if cond { s[len] = H3Setting { id, value }; len += 1; } }
                encode_h3_settings(&s[..len], out)?; Ok(())
            })
        }
        #[doc = "Registers a peer-initiated unidirectional stream by decoding its stream type VarInt."] pub fn open_uni_stream(&mut self, stream_id: u64, buf: &[u8]) -> Result<(UniStreamType, usize), H3Error> { self.ensure_app_data()?; bail_if!((stream_id & 0x03) != if self.config.role == H3Role::Server { 0x02 } else { 0x03 }, H3Error::IdError); let (stream_type, consumed) = UniStreamType::decode(buf)?; bail_if!(stream_type == UniStreamType::Push && self.config.role == H3Role::Server, H3Error::StreamCreationError); bail_if!(stream_type == UniStreamType::WebTransport && !self.local_enable_webtransport() && self.active_webtransport_session_count() == 0, H3Error::StreamCreationError); let slot = match stream_type { UniStreamType::Control => Some(&mut self.control_stream_id), UniStreamType::QpackEncoder => Some(&mut self.qpack_encoder_stream_id), UniStreamType::QpackDecoder => Some(&mut self.qpack_decoder_stream_id), _ => None }; if let Some(slot) = slot { bail_if!(slot.is_some(), H3Error::DuplicateCriticalStream); *slot = Some(stream_id); } Ok((stream_type, consumed)) }
        #[inline] fn note_control_frame(&mut self) -> Result<(), H3Error> { let next = self.control_frame_streak.saturating_add(1); bail_if!(next > self.config.max_control_frames, H3Error::ControlFrameLimitExceeded); self.control_frame_streak = next; Ok(()) }
        #[doc = "Processes a single HTTP/3 frame from the peer's Control stream (`0x00`), enforcing RFC 9114 §6.2.1 & role rules."] pub fn feed_control_frame<'a>(&mut self, buf: &'a [u8]) -> Result<(H3Event<'a>, usize), H3Error> {
            self.ensure_open()?; let allow_init_client_settings = self.config.role == H3Role::Client && self.lifecycle.level() == EncryptionLevel::Initial && self.control_stream_id.is_none() && !self.remote_settings_received && buf.first() == Some(&0x04);
            bail_if!(self.lifecycle.app_data_level().is_none() && !allow_init_client_settings, H3Error::InvalidEncryptionState);
            let (frame, consumed) = parse_h3_frame(buf, self.config.max_frame_payload_size)?; let control_id = self.control_stream_id.unwrap_or(if self.config.role == H3Role::Server { 2 } else { 3 });
            if !self.remote_settings_received { let H3Frame::Settings { payload } = frame else { return Err(H3Error::MissingSettings) }; let settings = self.parse_and_apply_settings(payload)?; self.remote_settings_received = true; return Ok((H3Event::Settings(settings), consumed)); }
            self.note_control_frame()?;
            let event = match frame {
                H3Frame::Settings { .. } | H3Frame::Data { .. } | H3Frame::Headers { .. } | H3Frame::PushPromise { .. } => return Err(H3Error::FrameUnexpected),
                H3Frame::GoAway { id } => { bail_if!((self.config.role == H3Role::Client && (id & 0x03) != 0) || self.peer_goaway_id.is_some_and(|p| id > p), H3Error::IdError); self.peer_goaway_id = Some(id); H3Event::GoAway { id } }
                H3Frame::CancelPush { push_id } => { let max_id = if self.config.role == H3Role::Server { self.peer_max_push_id() } else { self.local_max_push_id() }; bail_if!(max_id.is_none_or(|m| push_id > m), H3Error::IdError); let ext = self.ext_mut(); ext.cancelled_pushes.insert(push_id); ext.push_priorities.remove(push_id); H3Event::CancelPush { push_id } }
                H3Frame::MaxPushId { push_id } => { bail_if!(self.config.role == H3Role::Client, H3Error::FrameUnexpected); bail_if!(self.peer_max_push_id().is_some_and(|p| push_id < p), H3Error::IdError); self.ext_mut().peer_max_push_id = Some(push_id); H3Event::MaxPushId { push_id } }
                H3Frame::Origin { payload } => { bail_if!(self.config.role == H3Role::Server, H3Error::FrameUnexpected); for entry in H3OriginIter::new(payload) { entry?; } H3Event::Origin { payload } }
                H3Frame::PriorityUpdateRequest { element_id, priority_field_value } => { bail_if!(self.config.role == H3Role::Client, H3Error::FrameUnexpected); bail_if!((element_id & 0x03) != 0, H3Error::IdError); if self.local_goaway_id.is_none_or(|gid| element_id < gid) && let Some(prio) = H3Priority::parse(priority_field_value) { let cap = self.metadata_cap(); self.streams.record_priority(element_id, prio, true, cap, self.qpack.is_stream_blocked(element_id)); } H3Event::PriorityUpdate { is_push: false, element_id, priority_field_value } }
                H3Frame::PriorityUpdatePush { element_id, priority_field_value } => { bail_if!(self.config.role == H3Role::Client, H3Error::FrameUnexpected); bail_if!(self.peer_max_push_id().is_none_or(|m| element_id > m), H3Error::IdError); if !self.ext.as_deref().is_some_and(|e| e.cancelled_pushes.contains(element_id)) && let Some(prio) = H3Priority::parse(priority_field_value) { let cap = self.metadata_cap(); self.ext_mut().push_priorities.record(element_id, prio, true, false, cap); } H3Event::PriorityUpdate { is_push: true, element_id, priority_field_value } }
                H3Frame::Unknown { frame_type, .. } => H3Event::Ignored { frame_type, stream_id: control_id },
            }; Ok((event, consumed))
        }
        fn parse_and_apply_settings(&mut self, payload: &[u8]) -> Result<PeerSettings, H3Error> {
            let (mut seen, mut out, mut unk_keys, mut unk_used, mut unk_count) = (0u8, PeerSettings::default(), [0u64; 128], [0u64; 2], 0usize);
            for item in H3SettingsIter::new(payload) {
                let s = item?;
                let bit = match s.id { H3SettingId::QpackMaxTableCapacity => { out.qpack_max_table_capacity = s.value; 1 } H3SettingId::MaxFieldSectionSize => { out.max_field_section_size = Some(s.value); 2 } H3SettingId::QpackBlockedStreams => { out.qpack_blocked_streams = s.value; 4 } H3SettingId::EnableConnectProtocol => { out.enable_connect_protocol = s.value == 1; 8 } H3SettingId::H3Datagram => { out.h3_datagram = s.value == 1; 16 } H3SettingId::EnableWebTransport => { out.enable_webtransport = s.value == 1; 32 } H3SettingId::WebTransportMaxSessions => { out.webtransport_max_sessions = s.value; 64 } H3SettingId::Unknown(raw) => { let mut idx = (raw.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 57) as usize; loop { let (w, m) = (idx >> 6, 1u64 << (idx & 63)); if (unk_used[w] & m) == 0 { bail_if!(unk_count >= 64, H3Error::SettingsError); unk_used[w] |= m; unk_keys[idx] = raw; unk_count += 1; break; } bail_if!(unk_keys[idx] == raw, H3Error::SettingsError); idx = (idx + 1) & 127; } 0 } };
                bail_if!((seen & bit) != 0, H3Error::SettingsError); seen |= bit;
            }
            if let Some(z) = self.zero_rtt_peer_settings { bail_if!((z.qpack_max_table_capacity > 0 && out.qpack_max_table_capacity != z.qpack_max_table_capacity) || out.qpack_blocked_streams < z.qpack_blocked_streams || (z.enable_connect_protocol && !out.enable_connect_protocol) || (z.h3_datagram && !out.h3_datagram) || (z.enable_webtransport && !out.enable_webtransport) || out.webtransport_max_sessions < z.webtransport_max_sessions || matches!((z.max_field_section_size, out.max_field_section_size), (None, Some(_))) || matches!((z.max_field_section_size, out.max_field_section_size), (Some(o), Some(n)) if n < o), H3Error::SettingsError); }
            self.apply_peer_settings(out); Ok(out)
        }
        #[cold] #[inline(never)] fn alloc_scratch(&mut self) -> &mut QpackScratch { self.scratch.insert(Box::new(QpackScratch::new())) }
        #[inline(always)] fn scratch_mut(&mut self) -> &mut QpackScratch { if self.scratch.is_some() { self.scratch.as_deref_mut().unwrap() } else { self.alloc_scratch() } }
        pub(crate) fn poll_unblocked_with_stream(&mut self) -> Option<(u64, Result<H3Event<'static>, H3Error>)> {
            let _ = self.scratch_mut(); let (stream_id, decode_res) = self.qpack.pop_unblocked_with_stream(self.scratch.as_deref_mut().unwrap())?;
            let meta = self.streams.pop_blocked(stream_id, self.qpack.is_stream_blocked(stream_id)).unwrap_or(BlockedStreamMeta { fin: false, level: self.lifecycle.app_data_level().unwrap_or(self.lifecycle.level()), is_trailers: false });
            let decode_err = decode_res.is_err(); let res = decode_res.and_then(|ric| self.finalize_decoded_headers(stream_id, ric, meta.fin, meta.level, meta.is_trailers, false));
            if res.is_err() { let cap = self.max_decoder_buf(); let cancelled = self.streams.abort_stream(stream_id, self.config.role, &mut self.qpack, &mut self.decoder_stream_out, cap); if decode_err && !cancelled { push_decoder_inst_bounded(QpackDecoderInstruction::StreamCancellation(stream_id), &mut self.decoder_stream_out, cap); } }
            Some((stream_id, res))
        }
        #[inline(always)] fn check_bidi_stream(&self, stream_id: u64) -> Result<EncryptionLevel, H3Error> { let level = self.ensure_app_data()?; bail_if!((stream_id & 0x03) != 0x00, H3Error::IdError); Ok(level) }
        #[doc = "Processes a single HTTP/3 frame from a client-initiated bidirectional stream (`stream_id % 4 == 0`)."] #[inline] pub fn feed_request_frame<'a>(&mut self, stream_id: u64, buf: &'a [u8], fin: bool) -> Result<(H3Event<'a>, usize), H3Error> {
            let level = self.check_bidi_stream(stream_id)?;
            if buf.len() >= 2 && buf[0] <= 1 && buf[1] < 0x80 {
                let (hlen, plen) = if buf[1] < 0x40 { (2usize, buf[1] as usize) } else if buf.len() >= 3 { (3usize, (u16::from_be_bytes([buf[1], buf[2]]) & 0x3fff) as usize) } else { return Err(H3Error::Incomplete); };
                if plen <= self.config.max_frame_payload_size {
                    let consumed = hlen + plen; if buf.len() < consumed { return Err(H3Error::Incomplete); }
                    let (payload, is_last) = (&buf[hlen..consumed], fin && consumed == buf.len());
                    return if buf[0] == 1 { Ok((self.handle_request_headers(stream_id, payload, is_last, level)?, consumed)) } else { self.handle_request_data(stream_id, payload, is_last)?; Ok((H3Event::Data { stream_id, data: payload, fin: is_last }, consumed)) };
                }
            }
            let (frame, consumed) = match parse_h3_request_frame(buf, self.config.max_frame_payload_size, self.config.role == H3Role::Client) { Ok(v) => v, Err(H3Error::Incomplete) => return Err(H3Error::Incomplete), Err(e) => { self.cleanup_stream_on_err(stream_id); return Err(e); } };
            let is_last = fin && consumed == buf.len();
            let ev = match frame { H3Frame::Headers { encoded_field_section } => self.handle_request_headers(stream_id, encoded_field_section, is_last, level)?, H3Frame::Data { payload } => { self.handle_request_data(stream_id, payload, is_last)?; H3Event::Data { stream_id, data: payload, fin: is_last } } H3Frame::PushPromise { push_id, encoded_field_section } => self.handle_push_promise(stream_id, push_id, encoded_field_section, is_last)?, H3Frame::Unknown { frame_type, .. } => { self.note_control_frame()?; if is_last { self.finish_request_stream(stream_id)?; } H3Event::Ignored { frame_type, stream_id } } _ => { self.cleanup_stream_on_err(stream_id); return Err(H3Error::FrameUnexpected); } };
            Ok((ev, consumed))
        }
        #[inline] fn dispatch_request_frame<'a>(&mut self, stream_id: u64, frame_type: H3FrameType, payload: &'a [u8], is_last: bool, level: EncryptionLevel) -> Result<H3Event<'a>, H3Error> {
            match frame_type { H3FrameType::Headers => self.handle_request_headers(stream_id, payload, is_last, level), H3FrameType::Data => { self.handle_request_data(stream_id, payload, is_last)?; Ok(H3Event::Data { stream_id, data: payload, fin: is_last }) } H3FrameType::PushPromise => { if self.config.role != H3Role::Client { self.cleanup_stream_on_err(stream_id); return Err(H3Error::FrameUnexpected); } let (push_id, n) = decode_varint(payload).map_err(|_| H3Error::FrameError)?; self.handle_push_promise(stream_id, push_id, &payload[n..], is_last) } H3FrameType::Unknown(frame_type) => { self.note_control_frame()?; if is_last { self.finish_request_stream(stream_id)?; } Ok(H3Event::Ignored { frame_type, stream_id }) } _ => { self.cleanup_stream_on_err(stream_id); Err(H3Error::FrameUnexpected) } }
        }
        #[inline] pub(crate) fn feed_request_frame_parsed<'a>(&mut self, stream_id: u64, frame_type: H3FrameType, payload: &'a [u8], is_last: bool) -> Result<H3Event<'a>, H3Error> { let level = self.check_bidi_stream(stream_id)?; self.dispatch_request_frame(stream_id, frame_type, payload, is_last, level) }
        #[doc = "Delivers an incremental `DATA` frame payload chunk on a bidirectional stream without buffering the full frame."] #[inline] pub fn feed_request_data_chunk<'a>(&mut self, stream_id: u64, data: &'a [u8], fin: bool) -> Result<H3Event<'a>, H3Error> { let _ = self.check_bidi_stream(stream_id)?; self.handle_request_data(stream_id, data, fin)?; Ok(H3Event::Data { stream_id, data, fin }) }
        #[doc = "Client-role alias for [`Self::feed_request_frame`] to process incoming response `HEADERS`/`DATA`/trailers frames."] #[inline] pub fn feed_response_frame<'a>(&mut self, stream_id: u64, buf: &'a [u8], fin: bool) -> Result<(H3Event<'a>, usize), H3Error> { self.feed_request_frame(stream_id, buf, fin) }

        #[cold] #[inline(never)] fn check_blocked_stream_trailers(&self, stream_id: u64) -> Result<bool, H3Error> { let q = self.streams.blocked_queue(stream_id).unwrap(); bail_if!(q.back().is_some_and(|m| m.fin) || q.iter().any(|m| m.is_trailers) || self.streams.get(stream_id).is_some_and(|e| e.is_connect_tunnel), H3Error::FrameUnexpected); Ok(self.config.role == H3Role::Server || self.streams.get(stream_id).is_some_and(|e| !e.awaiting_final_response)) }
        #[cold] #[inline(never)] fn check_existing_stream_trailers(&mut self, stream_id: u64) -> Result<bool, H3Error> { let entry = self.streams.get(stream_id).unwrap(); if entry.trailers_received || entry.trailers_pending || entry.is_connect_tunnel { if entry.trailers_pending { self.reset_request_stream(stream_id); } else { self.remove_stream(stream_id); } return Err(H3Error::FrameUnexpected); } Ok(!entry.awaiting_final_response) }
        #[cold] #[inline(never)] fn record_blocked_headers<'a>(&mut self, stream_id: u64, fin: bool, level: EncryptionLevel, is_trailers: bool) -> H3Event<'a> {
            if self.config.role == H3Role::Server && !is_trailers { self.max_received_stream_id = Some(self.max_received_stream_id.map_or(stream_id, |m| m.max(stream_id))); }
            if is_trailers && let Some(e) = self.streams.get_mut(stream_id) { e.trailers_pending = true; } self.streams.push_blocked(stream_id, BlockedStreamMeta { fin, level, is_trailers }); H3Event::HeadersBlocked { stream_id }
        }
        #[cold] #[inline(never)] fn emit_section_ack_cold(&mut self, stream_id: u64) -> Result<(), H3Error> { let cap = self.max_decoder_buf(); bail_if!(!push_decoder_inst_bounded(QpackDecoderInstruction::SectionAck(stream_id), &mut self.decoder_stream_out, cap), H3Error::FrameTooLarge); Ok(()) }
        #[cold] #[inline(never)] fn record_header_priority_cold(&mut self, stream_id: u64, prio_span: marbhttp_header_secure::Span) { if let Some(prio) = H3Priority::parse(prio_span.as_slice(self.header_scratch().buffer())) { let cap = self.metadata_cap(); self.streams.record_priority(stream_id, prio, false, cap, self.qpack.is_stream_blocked(stream_id)); } }
        #[cold] #[inline(never)] fn finalize_trailers<'a>(&mut self, stream_id: u64, fin: bool) -> Result<H3Event<'a>, H3Error> { let res = if !self.streams.has_active(stream_id) { Err(H3Error::FrameUnexpected) } else { validate_h3_trailers(self.header_scratch(), &self.config.header_security).and_then(|()| { if let Some(e) = self.streams.get_mut(stream_id) { bail_if!(e.trailers_received || e.is_connect_tunnel, H3Error::FrameUnexpected); e.body.finish()?; (e.trailers_pending, e.trailers_received) = (false, true); } Ok(()) }) }; if res.is_err() || fin { self.remove_stream(stream_id); } res?; Ok(H3Event::Trailers { stream_id }) }
        #[cold] #[inline(never)] fn finalize_client_response<'a>(&mut self, stream_id: u64, fin: bool) -> Result<H3Event<'a>, H3Error> {
            if self.streams.get(stream_id).is_some_and(|e| !e.awaiting_final_response) { return self.finalize_trailers(stream_id, fin); }
            let head = validate_h3_response(self.header_scratch(), &self.config.header_security).inspect_err(|_| { self.remove_stream(stream_id); })?;
            if (100..200).contains(&head.status) {
                if fin { self.remove_stream(stream_id); return Err(H3Error::FrameUnexpected); } self.note_control_frame()?; let max_info = self.config.max_informational_responses;
                if let Some(e) = self.streams.get_mut(stream_id) { let next = e.informational_count.saturating_add(1); if next > max_info { self.remove_stream(stream_id); return Err(H3Error::ControlFrameLimitExceeded); } e.informational_count = next; } else { bail_if!(max_info == 0, H3Error::ControlFrameLimitExceeded); self.streams.insert(stream_id, RequestStreamState { body: BodyTracker::new(None, self.config.max_body)?, trailers_received: false, trailers_pending: false, awaiting_final_response: true, is_connect_tunnel: false, informational_count: 1 }); }
                return Ok(H3Event::InformationalResponse { stream_id, head });
            }
            self.control_frame_streak = 0; let req_method = self.streams.request_method(stream_id); let is_connect_tunnel = req_method == RequestMethod::Connect && (200..300).contains(&head.status);
            let body = BodyTracker::new(expected_response_body_len(head.status, head.content_length, req_method), if is_connect_tunnel { u64::MAX } else { self.config.max_body }).map_err(H3Error::from).inspect_err(|_| { self.remove_stream(stream_id); })?;
            if fin { self.remove_stream(stream_id); body.finish()?; } else { let _ = (is_connect_tunnel && self.ext.as_deref_mut().is_some_and(|e| e.wt_pending_client_sessions.remove(stream_id))).then(|| self.register_webtransport_session(stream_id)).transpose()?; if let Some(e) = self.streams.get_mut(stream_id) { (e.body, e.trailers_received, e.trailers_pending, e.awaiting_final_response, e.is_connect_tunnel) = (body, false, false, false, is_connect_tunnel); } else { self.streams.insert(stream_id, RequestStreamState { body, trailers_received: false, trailers_pending: false, awaiting_final_response: false, is_connect_tunnel, informational_count: 0 }); } }
            Ok(H3Event::Response { stream_id, head, fin })
        }
        #[cold] #[inline(never)] fn decode_headers_or_block_cold(&mut self, stream_id: u64, encoded_field_section: &[u8]) -> Result<QpackDecodeStatus, H3Error> { if self.scratch.is_none() { self.alloc_scratch(); } self.qpack.decode_field_section_or_block(stream_id, encoded_field_section, self.scratch.as_deref_mut().unwrap(), self.config.max_field_section_size) }
        #[inline] fn handle_request_headers<'a>(&mut self, stream_id: u64, encoded_field_section: &[u8], fin: bool, level: EncryptionLevel) -> Result<H3Event<'a>, H3Error> {
            let stream_blocked = self.streams.has_blocked(stream_id);
            let (is_trailers, is_new) = if stream_blocked { (self.check_blocked_stream_trailers(stream_id)?, false) }
            else if self.streams.has_active(stream_id) { (self.check_existing_stream_trailers(stream_id)?, false) }
            else { bail_if!(self.config.role == H3Role::Server && level == EncryptionLevel::ZeroRtt && self.lifecycle.zero_rtt_policy() == ZeroRttPolicy::Disabled, H3Error::ZeroRttReplayRejected); bail_if!(self.config.role == H3Role::Server && self.local_goaway_id.is_some_and(|gid| stream_id >= gid), H3Error::RequestRejected); bail_if!(self.streams.active_count() + self.streams.blocked_unstarted_count() >= self.config.max_concurrent_streams as usize, H3Error::MaxConcurrentStreamsExceeded); (false, true) };
            let ric = if self.config.qpack_blocked_streams == 0 || (!stream_blocked && encoded_field_section.first() == Some(&0)) {
                if self.scratch.is_none() { self.alloc_scratch(); }
                match self.qpack.decode_field_section(encoded_field_section, self.scratch.as_deref_mut().unwrap(), self.config.max_field_section_size) { Ok(ric) => ric, Err(e) => { self.reset_request_stream(stream_id); return Err(e); } }
            } else { match self.decode_headers_or_block_cold(stream_id, encoded_field_section) { Ok(QpackDecodeStatus::Decoded(ric)) => ric, Ok(QpackDecodeStatus::Blocked { .. }) => return Ok(self.record_blocked_headers(stream_id, fin, level, is_trailers)), Err(e) => { self.reset_request_stream(stream_id); return Err(e); } } };
            self.finalize_decoded_headers(stream_id, ric, fin, level, is_trailers, is_new)
        }
        #[inline] fn finalize_decoded_headers<'a>(&mut self, stream_id: u64, ric: u64, fin: bool, level: EncryptionLevel, is_trailers: bool, is_new: bool) -> Result<H3Event<'a>, H3Error> {
            if ric > 0 { self.emit_section_ack_cold(stream_id)?; }
            if is_trailers { return self.finalize_trailers(stream_id, fin); }
            if self.config.role == H3Role::Client { return self.finalize_client_response(stream_id, fin); }
            if !is_new { bail_if!(self.streams.has_active(stream_id), H3Error::FrameUnexpected); }
            let scratch = self.header_scratch(); let (head, priority) = validate_h3_request_with_priority(scratch, &self.effective_header_sec)?;
            let method = head.method(scratch); if level != EncryptionLevel::OneRtt { self.lifecycle.check_method_allowed_at_level(level, method)?; }
            let is_connect_tunnel = method.len() == 7 && method == b"CONNECT";
            if is_connect_tunnel && head.protocol(scratch) == Some(b"webtransport") { self.on_server_wt_connect_cold(stream_id, fin)?; }
            self.max_received_stream_id = Some(self.max_received_stream_id.map_or(stream_id, |m| m.max(stream_id)));
            let body = BodyTracker::new(head.content_length, if head.content_length.is_none() && is_connect_tunnel { u64::MAX } else { self.config.max_body })?; if fin { body.finish()?; }
            if let Some(prio_span) = priority { self.record_header_priority_cold(stream_id, prio_span); } self.control_frame_streak = 0;
            if !fin { let st = RequestStreamState { body, trailers_received: false, trailers_pending: false, awaiting_final_response: false, is_connect_tunnel, informational_count: 0 }; if is_new { self.streams.insert_new(stream_id, st); } else { self.streams.insert(stream_id, st); } }
            Ok(H3Event::RequestHeaders { stream_id, head, fin, level })
        }
        #[inline] fn handle_request_data(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<(), H3Error> {
            if data.is_empty() && !fin { self.note_control_frame()?; } else if self.control_frame_streak > 0 && data.len() >= 64 { self.control_frame_streak = self.control_frame_streak.saturating_sub((data.len() >> 6).min(u32::MAX as usize) as u32); }
            if fin && let Some(mut st) = self.streams.take_fast_fin(stream_id, self.config.role, self.qpack.blocked_stream_count() > 0 && self.qpack.is_stream_blocked(stream_id)) { st.body.push(data.len())?; st.body.finish()?; return Ok(()); }
            let Some(entry) = self.streams.get_mut(stream_id) else { return Err(H3Error::FrameUnexpected) };
            let had_pending_trl = entry.trailers_pending;
            let res = if entry.trailers_received || had_pending_trl || entry.awaiting_final_response { Err(H3Error::FrameUnexpected) } else { entry.body.push(data.len()).and_then(|()| if fin { entry.body.finish() } else { Ok(()) }).map_err(Into::into) };
            if res.is_err() || fin { if had_pending_trl { self.reset_request_stream(stream_id); } else { self.remove_stream(stream_id); } } res
        }
    }
}
