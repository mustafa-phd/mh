//! RFC 9114 HTTP/3 connection and stream state machine integrating [`QuicLifecycle`],
//! QPACK, `marbhttp-header-secure`, RFC 9218 priorities, body-length enforcement, and [`transport`].

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use marbhttp_header_secure::binary_http::{expected_response_body_len, BodyTracker};
use marbhttp_header_secure::{ByteSink, SecureConfig};

use crate::error::{H3Error, H3ErrorCode};
use crate::frame::{decode_h3_datagram, encode_h3_frame, encode_h3_settings, parse_h3_frame, H3Frame, H3Priority, H3Setting, H3SettingId, H3SettingsIter, UniStreamType};
use crate::map::U64Map;
use crate::qpack::{encode_decoder_instruction, IndexingMode, QpackDecodeStatus, QpackDecoder, QpackDecoderInstruction, QpackEncoder, QpackScratch, DEFAULT_QPACK_TABLE_CAPACITY};
use crate::quic::{EncryptionLevel, QuicLifecycle, ZeroRttPolicy};
use crate::validate::{validate_h3_request_with_priority, validate_h3_response, validate_h3_trailers, H3RequestHead, H3ResponseHead, RequestMethod};
use crate::varint::{encode_varint, MAX_CLIENT_BIDI_STREAM_ID, MAX_VARINT};

doc_enum! {
    /// Endpoint role of an [`H3Connection`] (RFC 9114 §3).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub enum H3Role {
        "Server endpoint receiving client requests and sending responses (default)." => #[default] Server;
        "Client endpoint sending requests and receiving 1xx/final responses." => Client;
    }
}

macro_rules! define_h3_config {
    ($($field:ident: $ty:ty = $default:expr, $setter:ident, $doc:literal;)*) => {
        /// Security-hardened configuration for an [`H3Connection`].
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct H3Config { $(#[doc = $doc] pub $field: $ty,)* }
        impl H3Config {
            /// Creates a fail-closed HTTP/3 configuration with RFC 9114/9204 defaults and DoS guards.
            pub const fn new() -> Self { Self { $($field: $default,)* } }
            $(#[doc = $doc] pub const fn $setter(mut self, $field: $ty) -> Self { self.$field = $field; self })*
        }
        impl Default for H3Config { fn default() -> Self { Self::new() } }
    };
}

define_h3_config! {
    role: H3Role = H3Role::Server, with_role, "Endpoint role (`H3Role::Server` by default, or `H3Role::Client`).";
    max_field_section_size: usize = 65_536, with_max_field_section_size, "Maximum decoded HTTP/3 field section size (`SETTINGS_MAX_FIELD_SECTION_SIZE`, default `65_536`).";
    qpack_max_table_capacity: usize = DEFAULT_QPACK_TABLE_CAPACITY, with_qpack_max_table_capacity, "Maximum QPACK dynamic table capacity (`SETTINGS_QPACK_MAX_TABLE_CAPACITY`, default `4096`).";
    qpack_blocked_streams: u64 = 0, with_qpack_blocked_streams, "Maximum QPACK blocked streams (`SETTINGS_QPACK_BLOCKED_STREAMS`, default `0` for zero-blocking).";
    enable_connect_protocol: bool = false, with_enable_connect_protocol, "Whether to advertise RFC 9220 `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`0x08`, default `false`).";
    enable_h3_datagram: bool = false, with_enable_h3_datagram, "Whether to advertise RFC 9297 `SETTINGS_H3_DATAGRAM` (`0x33`, default `false`).";
    max_frame_payload_size: usize = 1_048_576, with_max_frame_payload_size, "Maximum accepted single HTTP/3 frame payload length (default `1_048_576`).";
    max_concurrent_streams: u32 = 100, with_max_concurrent_streams, "Maximum concurrent active bidirectional request streams (default `100`).";
    max_uni_streams: usize = 16, with_max_uni_streams, "Maximum concurrent tracked non-critical/pending unidirectional streams (default `16`).";
    zero_rtt_policy: ZeroRttPolicy = ZeroRttPolicy::RejectNonIdempotent, with_zero_rtt_policy, "Replay-safety policy for `0-RTT` early-data HTTP/3 requests (default `RejectNonIdempotent`).";
    header_security: SecureConfig = SecureConfig::new(), with_header_security, "`marbhttp-header-secure` validation policy.";
    max_body: u64 = 16 * 1024 * 1024, with_max_body, "Maximum allowed request/response body size in bytes across `DATA` frames (default `16 MiB`).";
}

doc_struct! {
    /// Peer-advertised HTTP/3 `SETTINGS` values.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct PeerSettings {
        "Peer `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (`0x01`)." => pub qpack_max_table_capacity: u64,
        "Peer `SETTINGS_MAX_FIELD_SECTION_SIZE` (`0x06`), if advertised." => pub max_field_section_size: Option<u64>,
        "Peer `SETTINGS_QPACK_BLOCKED_STREAMS` (`0x07`)." => pub qpack_blocked_streams: u64,
        "Peer `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`0x08`, RFC 9220)." => pub enable_connect_protocol: bool,
        "Peer `SETTINGS_H3_DATAGRAM` (`0x33`, RFC 9297)." => pub h3_datagram: bool,
    }
}

doc_enum! {
    /// Events emitted by [`H3Connection`] frame processing methods.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum H3Event<'a> {
        "Initial `SETTINGS` frame on the peer Control stream was validated." => Settings(PeerSettings);
        "`GOAWAY` frame received on the peer Control stream." => GoAway { "Highest stream ID (or push ID) processed by the peer." => id: u64 };
        "`CANCEL_PUSH` frame received on the peer Control stream." => CancelPush { "Cancelled push ID." => push_id: u64 };
        "`MAX_PUSH_ID` frame received on the peer Control stream." => MaxPushId { "Maximum permitted push ID." => push_id: u64 };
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

#[derive(Clone, Copy, Debug)]
struct RequestStreamState {
    body: BodyTracker,
    trailers_received: bool,
    awaiting_final_response: bool,
}

#[derive(Clone, Copy, Debug)]
struct BlockedStreamMeta {
    fin: bool,
    level: EncryptionLevel,
    is_trailers: bool,
}

#[derive(Clone, Debug, Default)]
struct BlockedMetaQueue {
    queue: VecDeque<BlockedStreamMeta>,
    counted_unstarted: bool,
}

/// RFC 9114 HTTP/3 connection engine (server or client) integrating [`QuicLifecycle`],
/// QPACK, `marbhttp-header-secure`, RFC 9218 priorities, and `content-length` / `max_body` enforcement.
#[derive(Clone, Debug)]
pub struct H3Connection {
    config: H3Config,
    effective_header_sec: SecureConfig,
    lifecycle: QuicLifecycle,
    qpack: QpackDecoder,
    encoder: QpackEncoder,
    scratch: QpackScratch,
    decoder_stream_out: Vec<u8>,
    control_stream_id: Option<u64>,
    qpack_encoder_stream_id: Option<u64>,
    qpack_decoder_stream_id: Option<u64>,
    remote_settings_received: bool,
    peer_settings: PeerSettings,
    peer_goaway_id: Option<u64>,
    local_goaway_id: Option<u64>,
    peer_max_push_id: Option<u64>,
    max_received_stream_id: Option<u64>,
    fast_stream: Option<(u64, RequestStreamState)>,
    streams: U64Map<RequestStreamState>,
    request_methods: U64Map<RequestMethod>,
    stream_priorities: U64Map<H3Priority>,
    blocked_meta: U64Map<BlockedMetaQueue>,
    blocked_unstarted: usize,
}

impl_default! { H3Connection => Self::new(H3Config::new()); }

impl H3Connection {
    fn with_lifecycle(config: H3Config, lifecycle: QuicLifecycle) -> Self {
        let mut encoder = QpackEncoder::new(0, true);
        encoder.set_max_blocked_streams(0);
        encoder.set_max_tracked_sections((config.max_concurrent_streams as usize).saturating_mul(2).max(64));
        let effective_header_sec = config.header_security.with_allow_extended_connect(config.enable_connect_protocol);
        Self {
            qpack: QpackDecoder::new(config.qpack_max_table_capacity, config.qpack_blocked_streams),
            encoder,
            scratch: QpackScratch::new(),
            decoder_stream_out: Vec::new(),
            lifecycle,
            config,
            effective_header_sec,
            control_stream_id: None,
            qpack_encoder_stream_id: None,
            qpack_decoder_stream_id: None,
            remote_settings_received: false,
            peer_settings: PeerSettings::default(),
            peer_goaway_id: None,
            local_goaway_id: None,
            peer_max_push_id: None,
            max_received_stream_id: None,
            fast_stream: None,
            streams: U64Map::new(),
            request_methods: U64Map::new(),
            stream_priorities: U64Map::new(),
            blocked_meta: U64Map::new(),
            blocked_unstarted: 0,
        }
    }

    /// Creates a new [`H3Connection`] starting at [`EncryptionLevel::Initial`].
    pub fn new(config: H3Config) -> Self {
        Self::with_lifecycle(config, QuicLifecycle::new(config.zero_rtt_policy))
    }
    /// Creates a new [`H3Connection`] whose QUIC handshake is already confirmed at `1-RTT`.
    #[inline]
    pub fn new_established(config: H3Config) -> Self {
        Self::with_lifecycle(config, QuicLifecycle::established(config.zero_rtt_policy))
    }
    /// Creates a new client-role [`H3Connection`] starting at [`EncryptionLevel::Initial`].
    pub fn new_client(config: H3Config) -> Self {
        Self::new(config.with_role(H3Role::Client))
    }
    /// Creates a new client-role [`H3Connection`] already confirmed at `1-RTT`.
    #[inline]
    pub fn new_client_established(config: H3Config) -> Self {
        Self::new_established(config.with_role(H3Role::Client))
    }

    pub_getters! {
        "Returns the active [`H3Config`]." => pub const fn config(&self) -> &H3Config { &self.config };
        "Returns the endpoint [`H3Role`] (`Server` or `Client`)." => pub const fn role(&self) -> H3Role { self.config.role };
        "Returns a shared reference to the [`QuicLifecycle`] state machine." => pub const fn lifecycle(&self) -> &QuicLifecycle { &self.lifecycle };
        "Returns a shared reference to the [`QpackDecoder`]." => pub const fn qpack(&self) -> &QpackDecoder { &self.qpack };
        "Returns a shared reference to the [`QpackEncoder`]." => pub const fn encoder(&self) -> &QpackEncoder { &self.encoder };
        "Returns the reusable [`QpackScratch`] containing the most recently decoded header block." => pub const fn header_scratch(&self) -> &QpackScratch { &self.scratch };
        "Returns peer-advertised [`PeerSettings`]." => pub const fn peer_settings(&self) -> PeerSettings { self.peer_settings };
        "Returns `true` if the local endpoint advertises RFC 9220 `SETTINGS_ENABLE_CONNECT_PROTOCOL`." => pub const fn local_enable_connect_protocol(&self) -> bool { self.config.enable_connect_protocol };
        "Returns `true` if the peer advertised RFC 9220 `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`." => pub const fn peer_enable_connect_protocol(&self) -> bool { self.peer_settings.enable_connect_protocol };
        "Returns `true` if the local endpoint advertises RFC 9297 `SETTINGS_H3_DATAGRAM`." => pub const fn local_h3_datagram(&self) -> bool { self.config.enable_h3_datagram };
        "Returns `true` if the peer advertised RFC 9297 `SETTINGS_H3_DATAGRAM = 1`." => pub const fn peer_h3_datagram(&self) -> bool { self.peer_settings.h3_datagram };
        "Returns `true` if RFC 9297 HTTP/3 Datagrams are negotiated by both endpoints." => pub const fn h3_datagram_enabled(&self) -> bool { self.config.enable_h3_datagram && self.peer_settings.h3_datagram };
        "Returns `true` if the peer's initial `SETTINGS` frame has been received." => pub const fn remote_settings_received(&self) -> bool { self.remote_settings_received };
        "Returns the registered peer Control stream ID, if opened." => pub const fn control_stream_id(&self) -> Option<u64> { self.control_stream_id };
        "Returns the registered peer QPACK encoder stream ID, if opened." => pub const fn qpack_encoder_stream_id(&self) -> Option<u64> { self.qpack_encoder_stream_id };
        "Returns the registered peer QPACK decoder stream ID, if opened." => pub const fn qpack_decoder_stream_id(&self) -> Option<u64> { self.qpack_decoder_stream_id };
        "Returns the last `GOAWAY` ID received from the peer, if any." => pub const fn peer_goaway_id(&self) -> Option<u64> { self.peer_goaway_id };
        "Returns the last `GOAWAY` ID sent by this endpoint, if any." => pub const fn local_goaway_id(&self) -> Option<u64> { self.local_goaway_id };
        "Returns the highest client-initiated bidirectional stream ID accepted so far, if any." => pub const fn max_received_stream_id(&self) -> Option<u64> { self.max_received_stream_id };
        "Computes the RFC 9114 §5.2 Phase-2 `GOAWAY` stream ID (`0` if no requests received, else `max_received_stream_id + 4`)." => pub const fn next_goaway_stream_id(&self) -> u64 {
            match self.max_received_stream_id {
                None => 0,
                Some(id) if id >= MAX_CLIENT_BIDI_STREAM_ID => MAX_CLIENT_BIDI_STREAM_ID,
                Some(id) => id + 4,
            }
        };
    }
    pub_getters! {
        "Returns the number of currently active bidirectional request streams." => pub fn active_stream_count(&self) -> usize { self.streams.len() + usize::from(self.fast_stream.is_some()) };
        "Returns `true` if `stream_id` is currently tracked as an active bidirectional stream." => pub fn has_active_stream(&self, stream_id: u64) -> bool { self.get_stream(stream_id).is_some() };
        "Returns `true` if `stream_id` currently has a QPACK-blocked header block." => pub fn is_stream_blocked(&self, stream_id: u64) -> bool { self.qpack.is_stream_blocked(stream_id) };
        "Returns the effective RFC 9218 [`H3Priority`] for `stream_id` (defaulting to [`H3Priority::DEFAULT`])." => pub fn stream_priority(&self, stream_id: u64) -> H3Priority { self.stream_priorities.get(stream_id).copied().unwrap_or(H3Priority::DEFAULT) };
        "Notifies the connection that a peer unidirectional stream was closed or reset, returning [`H3Error::ClosedCriticalStream`] for critical streams." => pub fn close_uni_stream(&self, stream_id: u64) -> Result<(), H3Error> { bail_if!([self.control_stream_id, self.qpack_encoder_stream_id, self.qpack_decoder_stream_id].contains(&Some(stream_id)), H3Error::ClosedCriticalStream); Ok(()) };
        "Internal closed check." => fn ensure_open(&self) -> Result<(), H3Error> { if self.lifecycle.is_closed() { Err(H3Error::ConnectionClosed) } else { Ok(()) } };
        "Internal stream lookup." => fn get_stream(&self, id: u64) -> Option<&RequestStreamState> {
            match self.fast_stream {
                Some((fid, ref st)) if fid == id => Some(st),
                _ if self.streams.is_empty() => None,
                _ => self.streams.get(id),
            }
        };
        "Internal count of QPACK-blocked streams not yet active (O(1))." => fn blocked_unstarted_count(&self) -> usize {
            self.blocked_unstarted
        };
        "Internal metadata cap." => fn metadata_cap(&self) -> usize { (self.config.max_concurrent_streams as usize).saturating_mul(2).max(64) };
    }

    /// Encodes a `DATA` frame carrying `payload` into any [`ByteSink`].
    #[inline]
    pub fn encode_data<S: ByteSink + ?Sized>(&self, payload: &[u8], out: &mut S) -> Result<usize, H3Error> {
        self.ensure_open()?;
        encode_h3_frame(&H3Frame::Data { payload }, out)
    }

    /// Encodes an RFC 9218 `PRIORITY_UPDATE` frame for a request or push stream into any [`ByteSink`] (client role only).
    #[inline]
    pub fn encode_priority_update<S: ByteSink + ?Sized>(&self, is_push: bool, element_id: u64, priority_field_value: &[u8], out: &mut S) -> Result<usize, H3Error> {
        self.ensure_open()?;
        bail_if!(self.config.role == H3Role::Server, H3Error::FrameUnexpected);
        bail_if!(!is_push && (element_id & 0x03) != 0, H3Error::IdError);
        let frame = if is_push { H3Frame::PriorityUpdatePush { element_id, priority_field_value } } else { H3Frame::PriorityUpdateRequest { element_id, priority_field_value } };
        encode_h3_frame(&frame, out)
    }

    /// Decodes an incoming RFC 9297 HTTP/3 Datagram, returning [`H3Event::Datagram`].
    pub fn feed_datagram<'a>(&self, buf: &'a [u8]) -> Result<H3Event<'a>, H3Error> {
        self.ensure_open()?;
        bail_if!(!self.h3_datagram_enabled(), H3Error::SettingsError);
        let (stream_id, payload) = decode_h3_datagram(buf)?;
        Ok(H3Event::Datagram { stream_id, payload })
    }

    /// Records and encodes a graceful `GOAWAY` frame for the local Control stream, enforcing monotonic non-increasing IDs.
    pub fn encode_goaway<S: ByteSink + ?Sized>(&mut self, id: u64, out: &mut S) -> Result<usize, H3Error> {
        self.ensure_open()?;
        bail_if!((self.config.role == H3Role::Server && (id & 0x03) != 0) || self.local_goaway_id.is_some_and(|prev| id > prev), H3Error::IdError);
        let written = encode_h3_frame(&H3Frame::GoAway { id }, out)?;
        self.local_goaway_id = Some(id);
        Ok(written)
    }

    /// Encodes RFC 9114 §5.2 Phase-1 graceful `GOAWAY` (`MAX_CLIENT_BIDI_STREAM_ID` on server, `MAX_VARINT` on client).
    pub fn encode_graceful_goaway_initial<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, H3Error> {
        let id = if self.config.role == H3Role::Server { MAX_CLIENT_BIDI_STREAM_ID } else { MAX_VARINT };
        self.encode_goaway(id, out)
    }

    /// Encodes RFC 9114 §5.2 Phase-2 graceful `GOAWAY` (`next_goaway_stream_id()` on server, `0` on client).
    pub fn encode_graceful_goaway_final<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, H3Error> {
        let id = if self.config.role == H3Role::Server { self.next_goaway_stream_id() } else { 0 };
        self.encode_goaway(id, out)
    }

    pub_getters! {
        "Returns a mutable reference to the [`QuicLifecycle`] state machine." => pub fn lifecycle_mut(&mut self) -> &mut QuicLifecycle { &mut self.lifecycle };
        "Returns a mutable reference to the [`QpackEncoder`]." => pub fn encoder_mut(&mut self) -> &mut QpackEncoder { &mut self.encoder };
        "Registers the originating [`RequestMethod`] for client-role response framing (e.g. `HEAD` or `CONNECT`), bounded by connection stream limits." => pub fn register_request_method(&mut self, stream_id: u64, method: RequestMethod) {
            if method != RequestMethod::Other {
                let cap = self.metadata_cap();
                if self.request_methods.contains_key(stream_id) || self.request_methods.len() < cap {
                    self.request_methods.insert(stream_id, method);
                }
            }
        };
        "Emits an RFC 9204 §4.4.3 `InsertCountIncrement` instruction into the outgoing QPACK decoder stream buffer if unacknowledged inserts exist, returning the increment." => pub fn emit_qpack_insert_count_increment(&mut self) -> u64 {
            self.qpack.emit_insert_count_increment(&mut self.decoder_stream_out)
        };
        "Returns queued outgoing QPACK decoder stream instruction bytes (e.g. `SectionAck`)." => pub fn take_decoder_stream_bytes(&mut self) -> Vec<u8> { core::mem::take(&mut self.decoder_stream_out) };
        "Restores unsent QPACK decoder stream bytes back to the front of the outgoing queue." => pub(crate) fn restore_decoder_stream_bytes(&mut self, bytes: Vec<u8>) {
            let mut bytes = bytes;
            if self.decoder_stream_out.is_empty() {
                self.decoder_stream_out = bytes;
            } else {
                bytes.extend_from_slice(&self.decoder_stream_out);
                self.decoder_stream_out = bytes;
            }
        };
        "Encodes a trailing `HEADERS` frame for `stream_id` into `out`." => pub fn encode_trailers(&mut self, stream_id: u64, trailers: &[(&[u8], &[u8])], out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            let est = self.check_outbound_headers(stream_id, false, trailers.iter().copied())?;
            self.encode_headers_raw(stream_id, est, out, |enc, buf| enc.encode_field_section_for_stream(stream_id, trailers, buf, encoder_stream_out))
        };
        "Encodes a trailing `HEADERS` frame for `stream_id` with per-header [`IndexingMode`] controls." => pub fn encode_trailers_with_modes(&mut self, stream_id: u64, trailers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            let est = self.check_outbound_headers(stream_id, false, trailers.iter().map(|&(k, v, _)| (k, v)))?;
            self.encode_headers_raw(stream_id, est, out, |enc, buf| enc.encode_field_section_for_stream_with_modes(stream_id, trailers, buf, encoder_stream_out))
        };
        "Encodes a `HEADERS` frame for `stream_id` into `out` (enforcing peer `GOAWAY`, `SETTINGS_MAX_FIELD_SECTION_SIZE`, and RFC 9220 `:protocol` gating)." => pub fn encode_headers(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            let est = self.check_outbound_headers(stream_id, true, headers.iter().copied())?;
            self.encode_headers_raw(stream_id, est, out, |enc, buf| enc.encode_field_section_for_stream(stream_id, headers, buf, encoder_stream_out))
        };
        "Encodes a `HEADERS` frame for `stream_id` with per-header [`IndexingMode`] controls." => pub fn encode_headers_with_modes(&mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            let est = self.check_outbound_headers(stream_id, true, headers.iter().map(|&(k, v, _)| (k, v)))?;
            self.encode_headers_raw(stream_id, est, out, |enc, buf| enc.encode_field_section_for_stream_with_modes(stream_id, headers, buf, encoder_stream_out))
        };
        "Feeds QPACK encoder stream bytes (`0x02`) into the internal [`QpackDecoder`]. Call [`Self::poll_unblocked`] afterwards to drain any streams unblocked by new inserts." => pub fn feed_qpack_encoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> { self.ensure_open()?; self.qpack.feed_encoder_stream(buf) };
        "Signals stream `FIN` on a bidirectional stream without an accompanying frame payload." => pub fn finish_request_stream(&mut self, stream_id: u64) -> Result<(), H3Error> { if let Some(entry) = self.remove_stream(stream_id) { bail_if!(entry.awaiting_final_response, H3Error::FrameUnexpected); entry.body.finish()?; } Ok(()) };
        "Processes a peer stream reset (`RESET_STREAM` / `STOP_SENDING`), releasing stream & QPACK blocked state and returning [`H3Event::StreamReset`]." => pub fn on_stream_reset(&mut self, stream_id: u64, error_code: H3ErrorCode) -> H3Event<'static> { self.reset_request_stream(stream_id); H3Event::StreamReset { stream_id, error_code } };
        "Releases state for a reset or aborted bidirectional stream without checking `content-length`, emitting a QPACK `StreamCancellation` if the stream was blocked." => pub fn reset_request_stream(&mut self, stream_id: u64) { self.remove_stream(stream_id); self.clear_stream_priority(stream_id); self.remove_blocked_meta(stream_id); if self.qpack.cancel_stream(stream_id) { encode_decoder_instruction(QpackDecoderInstruction::StreamCancellation(stream_id), &mut self.decoder_stream_out); } };
        "Releases stored RFC 9218 [`H3Priority`] metadata for `stream_id` once response scheduling is complete or the stream closes." => pub fn clear_stream_priority(&mut self, stream_id: u64) { if !self.stream_priorities.is_empty() { self.stream_priorities.remove(stream_id); } };
        "Internal mutable stream lookup." => fn get_stream_mut(&mut self, id: u64) -> Option<&mut RequestStreamState> {
            match self.fast_stream {
                Some((fid, ref mut st)) if fid == id => Some(st),
                _ if self.streams.is_empty() => None,
                _ => self.streams.get_mut(id),
            }
        };
        "Internal stream insertion." => fn insert_stream(&mut self, id: u64, state: RequestStreamState) {
            let was_active = self.get_stream(id).is_some();
            if !was_active && !self.blocked_meta.is_empty() {
                if let Some(bm) = self.blocked_meta.get_mut(id) {
                    if bm.counted_unstarted {
                        bm.counted_unstarted = false;
                        self.blocked_unstarted = self.blocked_unstarted.saturating_sub(1);
                    }
                }
            }
            match self.fast_stream {
                Some((fid, ref mut st)) if fid == id => *st = state,
                None if self.streams.is_empty() || !self.streams.contains_key(id) => self.fast_stream = Some((id, state)),
                _ => { self.streams.insert(id, state); }
            }
        };
        "Internal stream removal." => fn remove_stream(&mut self, id: u64) -> Option<RequestStreamState> {
            if !self.request_methods.is_empty() { self.request_methods.remove(id); }
            if self.config.role == H3Role::Client && !self.stream_priorities.is_empty() { self.stream_priorities.remove(id); }
            if self.fast_stream.as_ref().is_some_and(|(fid, _)| *fid == id) {
                self.fast_stream.take().map(|(_, st)| st)
            } else if self.streams.is_empty() {
                None
            } else {
                self.streams.remove(id)
            }
        };
        "Internal push to blocked_meta maintaining O(1) blocked_unstarted counter." => fn push_blocked_meta(&mut self, stream_id: u64, meta: BlockedStreamMeta) {
            if let Some(bm) = self.blocked_meta.get_mut(stream_id) {
                bm.queue.push_back(meta);
                return;
            }
            let counted_unstarted = self.get_stream(stream_id).is_none();
            if counted_unstarted {
                self.blocked_unstarted += 1;
            }
            let mut queue = VecDeque::new();
            queue.push_back(meta);
            self.blocked_meta.insert(stream_id, BlockedMetaQueue { queue, counted_unstarted });
        };
        "Internal removal of all blocked_meta for a stream maintaining O(1) blocked_unstarted counter." => fn remove_blocked_meta(&mut self, stream_id: u64) {
            if let Some(bm) = self.blocked_meta.remove(stream_id) {
                if bm.counted_unstarted {
                    self.blocked_unstarted = self.blocked_unstarted.saturating_sub(1);
                }
            }
        };
        "Internal pop of front blocked_meta for a stream maintaining O(1) blocked_unstarted counter." => fn pop_blocked_meta(&mut self, stream_id: u64) -> Option<BlockedStreamMeta> {
            let (meta, empty) = {
                let bm = self.blocked_meta.get_mut(stream_id)?;
                (bm.queue.pop_front(), bm.queue.is_empty())
            };
            if empty {
                self.remove_blocked_meta(stream_id);
            }
            meta
        };
    }

    #[inline]
    fn encode_headers_raw<F: FnOnce(&mut QpackEncoder, &mut Vec<u8>)>(&mut self, stream_id: u64, est_bytes: usize, out: &mut Vec<u8>, encode_fn: F) -> Result<usize, H3Error> {
        self.ensure_open()?;
        bail_if!((stream_id & 0x03) != 0x00, H3Error::IdError);
        let start = out.len();
        let pre_2b = est_bytes > 80;
        if pre_2b {
            out.extend_from_slice(&[0x01, 0x00, 0x00]);
        } else {
            out.extend_from_slice(&[0x01, 0x00]);
        }
        let payload_start = out.len();
        encode_fn(&mut self.encoder, out);
        let payload_len = out.len() - payload_start;
        let slot_len = if pre_2b { 2 } else { 1 };
        let len_pos = payload_start - slot_len;
        if payload_len <= 63 && !pre_2b {
            out[len_pos] = payload_len as u8;
        } else if (64..=16_383).contains(&payload_len) && pre_2b {
            out[len_pos..len_pos + 2].copy_from_slice(&((payload_len as u16) | 0x4000).to_be_bytes());
        } else if payload_len <= 63 {
            out[len_pos] = payload_len as u8;
            out.copy_within(payload_start..payload_start + payload_len, len_pos + 1);
            out.truncate(len_pos + 1 + payload_len);
        } else {
            let mut tmp = [0u8; 8];
            let n = encode_varint(payload_len as u64, &mut tmp)?;
            let extra = n - slot_len;
            out.resize(payload_start + payload_len + extra, 0);
            out.copy_within(payload_start..payload_start + payload_len, payload_start + extra);
            out[len_pos..len_pos + n].copy_from_slice(&tmp[..n]);
        }
        Ok(out.len() - start)
    }

    fn check_outbound_headers<'a, I: Iterator<Item = (&'a [u8], &'a [u8])>>(&mut self, stream_id: u64, is_request: bool, headers: I) -> Result<usize, H3Error> {
        let is_client_req = is_request && self.config.role == H3Role::Client;
        if is_client_req {
            bail_if!(self.peer_goaway_id.is_some_and(|gid| stream_id >= gid), H3Error::RequestRejected);
        }
        let peer_max = self.peer_settings.max_field_section_size;
        let (mut total_size, mut est_bytes, mut method) = (0u64, 0usize, RequestMethod::Other);
        for (k, v) in headers {
            total_size = total_size.saturating_add((k.len() as u64).saturating_add(v.len() as u64).saturating_add(32));
            if let Some(limit) = peer_max {
                bail_if!(total_size > limit, H3Error::FieldSectionTooLarge);
            }
            est_bytes = est_bytes.saturating_add(k.len()).saturating_add(v.len());
            if is_client_req {
                if k == b":protocol" && !self.peer_settings.enable_connect_protocol {
                    return Err(H3Error::InvalidPseudoHeader);
                }
                if k == b":method" {
                    method = RequestMethod::from_bytes(v);
                }
            }
        }
        if is_client_req {
            self.register_request_method(stream_id, method);
        }
        Ok(est_bytes)
    }

    /// Encodes the local HTTP/3 Control unidirectional stream preamble (`0x00`) and initial `SETTINGS` frame into any [`ByteSink`].
    pub fn encode_local_control_stream<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, H3Error> {
        self.ensure_open()?;
        crate::write_atomic(out, |out| {
            UniStreamType::Control.encode(out)?;
            let mut settings = [H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 0 }; 5];
            settings[0] = H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: self.config.qpack_max_table_capacity as u64 };
            settings[1] = H3Setting { id: H3SettingId::MaxFieldSectionSize, value: self.config.max_field_section_size as u64 };
            settings[2] = H3Setting { id: H3SettingId::QpackBlockedStreams, value: self.config.qpack_blocked_streams };
            let mut len = 3;
            if self.config.enable_connect_protocol {
                settings[len] = H3Setting { id: H3SettingId::EnableConnectProtocol, value: 1 };
                len += 1;
            }
            if self.config.enable_h3_datagram {
                settings[len] = H3Setting { id: H3SettingId::H3Datagram, value: 1 };
                len += 1;
            }
            encode_h3_settings(&settings[..len], out)?;
            Ok(())
        })
    }

    /// Registers a peer-initiated unidirectional stream by decoding its stream type VarInt,
    /// rejecting duplicate critical streams and client-initiated push streams on server.
    pub fn open_uni_stream(&mut self, stream_id: u64, buf: &[u8]) -> Result<(UniStreamType, usize), H3Error> {
        self.ensure_open()?;
        bail_if!((stream_id & 0x03) != if self.config.role == H3Role::Server { 0x02 } else { 0x03 }, H3Error::IdError);
        let (stream_type, consumed) = UniStreamType::decode(buf)?;
        bail_if!(stream_type == UniStreamType::Push && self.config.role == H3Role::Server, H3Error::StreamCreationError);
        let slot = match stream_type {
            UniStreamType::Control => Some(&mut self.control_stream_id),
            UniStreamType::QpackEncoder => Some(&mut self.qpack_encoder_stream_id),
            UniStreamType::QpackDecoder => Some(&mut self.qpack_decoder_stream_id),
            UniStreamType::Push | UniStreamType::Unknown(_) => None,
        };
        if let Some(slot) = slot {
            bail_if!(slot.is_some(), H3Error::DuplicateCriticalStream);
            *slot = Some(stream_id);
        }
        Ok((stream_type, consumed))
    }

    #[inline]
    fn record_stream_priority(&mut self, stream_id: u64, prio: H3Priority, override_existing: bool) {
        let cap = self.metadata_cap();
        if override_existing {
            if self.stream_priorities.contains_key(stream_id) || self.stream_priorities.len() < cap {
                self.stream_priorities.insert(stream_id, prio);
            }
        } else if !self.stream_priorities.contains_key(stream_id) && self.stream_priorities.len() < cap {
            self.stream_priorities.insert(stream_id, prio);
        }
    }

    /// Processes a single HTTP/3 frame from the peer's Control stream (`0x00`), enforcing RFC 9114 §6.2.1 & role rules.
    pub fn feed_control_frame<'a>(&mut self, buf: &'a [u8]) -> Result<(H3Event<'a>, usize), H3Error> {
        self.ensure_open()?;
        let (frame, consumed) = parse_h3_frame(buf, self.config.max_frame_payload_size)?;
        let control_id = self.control_stream_id.unwrap_or(if self.config.role == H3Role::Server { 2 } else { 3 });
        if !self.remote_settings_received {
            let H3Frame::Settings { payload } = frame else { return Err(H3Error::MissingSettings) };
            let settings = self.parse_and_apply_settings(payload)?;
            self.remote_settings_received = true;
            return Ok((H3Event::Settings(settings), consumed));
        }
        let event = match frame {
            H3Frame::Settings { .. } | H3Frame::Data { .. } | H3Frame::Headers { .. } | H3Frame::PushPromise { .. } => return Err(H3Error::FrameUnexpected),
            H3Frame::GoAway { id } => {
                bail_if!(self.config.role == H3Role::Client && (id & 0x03) != 0, H3Error::IdError);
                bail_if!(self.peer_goaway_id.is_some_and(|prev| id > prev), H3Error::IdError);
                self.peer_goaway_id = Some(id);
                H3Event::GoAway { id }
            }
            H3Frame::CancelPush { push_id } => H3Event::CancelPush { push_id },
            H3Frame::MaxPushId { push_id } => {
                bail_if!(self.config.role == H3Role::Client, H3Error::FrameUnexpected);
                bail_if!(self.peer_max_push_id.is_some_and(|prev| push_id < prev), H3Error::IdError);
                self.peer_max_push_id = Some(push_id);
                H3Event::MaxPushId { push_id }
            }
            H3Frame::PriorityUpdateRequest { element_id, priority_field_value } => {
                bail_if!(self.config.role == H3Role::Client, H3Error::FrameUnexpected);
                bail_if!((element_id & 0x03) != 0, H3Error::IdError);
                if let Some(prio) = H3Priority::parse(priority_field_value) {
                    self.record_stream_priority(element_id, prio, true);
                }
                H3Event::PriorityUpdate { is_push: false, element_id, priority_field_value }
            }
            H3Frame::PriorityUpdatePush { element_id, priority_field_value } => {
                bail_if!(self.config.role == H3Role::Client, H3Error::FrameUnexpected);
                H3Event::PriorityUpdate { is_push: true, element_id, priority_field_value }
            }
            H3Frame::Unknown { frame_type, .. } => H3Event::Ignored { frame_type, stream_id: control_id },
        };
        Ok((event, consumed))
    }

    fn parse_and_apply_settings(&mut self, payload: &[u8]) -> Result<PeerSettings, H3Error> {
        const MAX_UNKNOWN_SETTINGS: usize = 64;
        const TABLE_LEN: usize = 128;
        let (mut seen, mut out) = (0u8, PeerSettings::default());
        let (mut unk_keys, mut unk_used, mut unk_count) = ([0u64; TABLE_LEN], [0u64; 2], 0usize);
        for item in H3SettingsIter::new(payload) {
            let s = item?;
            let bit = match s.id {
                H3SettingId::QpackMaxTableCapacity => {
                    out.qpack_max_table_capacity = s.value;
                    1
                }
                H3SettingId::MaxFieldSectionSize => {
                    out.max_field_section_size = Some(s.value);
                    2
                }
                H3SettingId::QpackBlockedStreams => {
                    out.qpack_blocked_streams = s.value;
                    4
                }
                H3SettingId::EnableConnectProtocol => {
                    out.enable_connect_protocol = s.value == 1;
                    8
                }
                H3SettingId::H3Datagram => {
                    out.h3_datagram = s.value == 1;
                    16
                }
                H3SettingId::Unknown(raw) => {
                    let mut idx = (raw.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 57) as usize;
                    loop {
                        let (word, mask) = (idx >> 6, 1u64 << (idx & 63));
                        if (unk_used[word] & mask) == 0 {
                            bail_if!(unk_count >= MAX_UNKNOWN_SETTINGS, H3Error::SettingsError);
                            unk_used[word] |= mask;
                            unk_keys[idx] = raw;
                            unk_count += 1;
                            break;
                        }
                        bail_if!(unk_keys[idx] == raw, H3Error::SettingsError);
                        idx = (idx + 1) & (TABLE_LEN - 1);
                    }
                    0
                }
            };
            bail_if!((seen & bit) != 0, H3Error::SettingsError);
            seen |= bit;
        }
        self.peer_settings = out;
        self.encoder.set_max_blocked_streams(out.qpack_blocked_streams);
        Ok(out)
    }

    /// Drains the next QPACK-unblocked stream header block (if any), validating it and returning its [`H3Event`].
    pub fn poll_unblocked(&mut self) -> Option<Result<H3Event<'static>, H3Error>> {
        self.poll_unblocked_with_stream().map(|(_, res)| res)
    }

    pub(crate) fn poll_unblocked_with_stream(&mut self) -> Option<(u64, Result<H3Event<'static>, H3Error>)> {
        let (stream_id, decode_res) = self.qpack.pop_unblocked_with_stream(&mut self.scratch)?;
        let meta = self.pop_blocked_meta(stream_id).unwrap_or(BlockedStreamMeta { fin: false, level: self.lifecycle.app_data_level().unwrap_or(self.lifecycle.level()), is_trailers: false });
        let res = decode_res.and_then(|ric| self.finalize_decoded_headers(stream_id, ric, meta.fin, meta.level, meta.is_trailers));
        if res.is_err() {
            self.reset_request_stream(stream_id);
        }
        Some((stream_id, res))
    }

    /// Feeds QPACK decoder stream bytes (`0x03`), enforcing RFC 9204 §4.4 semantic checks unconditionally
    /// (even when the dynamic table is empty) and updating [`QpackEncoder`] KRC and references.
    pub fn feed_qpack_decoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> {
        self.ensure_open()?;
        self.encoder.feed_decoder_stream(buf)
    }

    /// Processes a single HTTP/3 frame from a client-initiated bidirectional stream (`stream_id % 4 == 0`).
    /// For [`H3Role::Server`] this decodes requests; for [`H3Role::Client`] this decodes 1xx/final responses.
    #[inline]
    pub fn feed_request_frame<'a>(&mut self, stream_id: u64, buf: &'a [u8], fin: bool) -> Result<(H3Event<'a>, usize), H3Error> {
        self.ensure_open()?;
        bail_if!((stream_id & 0x03) != 0x00, H3Error::IdError);
        let level = self.lifecycle.app_data_level().ok_or(H3Error::InvalidEncryptionState)?;
        let (frame, consumed) = match parse_h3_frame(buf, self.config.max_frame_payload_size) {
            Ok(v) => v,
            Err(H3Error::Incomplete) => return Err(H3Error::Incomplete),
            Err(e) => {
                self.remove_stream(stream_id);
                return Err(e);
            }
        };
        let is_last = fin && consumed == buf.len();
        let event = match frame {
            H3Frame::Settings { .. }
            | H3Frame::GoAway { .. }
            | H3Frame::CancelPush { .. }
            | H3Frame::MaxPushId { .. }
            | H3Frame::PushPromise { .. }
            | H3Frame::PriorityUpdateRequest { .. }
            | H3Frame::PriorityUpdatePush { .. } => {
                self.remove_stream(stream_id);
                return Err(H3Error::FrameUnexpected);
            }
            H3Frame::Unknown { frame_type, .. } => {
                if is_last {
                    self.finish_request_stream(stream_id)?;
                }
                H3Event::Ignored { frame_type, stream_id }
            }
            H3Frame::Headers { encoded_field_section } => self.handle_request_headers(stream_id, encoded_field_section, is_last, level)?,
            H3Frame::Data { payload } => {
                self.handle_request_data(stream_id, payload, is_last)?;
                H3Event::Data { stream_id, data: payload, fin: is_last }
            }
        };
        Ok((event, consumed))
    }

    /// Delivers an incremental `DATA` frame payload chunk on a bidirectional stream without buffering the full frame.
    #[inline]
    pub fn feed_request_data_chunk<'a>(&mut self, stream_id: u64, data: &'a [u8], fin: bool) -> Result<H3Event<'a>, H3Error> {
        self.ensure_open()?;
        bail_if!((stream_id & 0x03) != 0x00, H3Error::IdError);
        let _level = self.lifecycle.app_data_level().ok_or(H3Error::InvalidEncryptionState)?;
        self.handle_request_data(stream_id, data, fin)?;
        Ok(H3Event::Data { stream_id, data, fin })
    }

    /// Client-role alias for [`Self::feed_request_frame`] to process incoming response `HEADERS`/`DATA`/trailers frames.
    #[inline]
    pub fn feed_response_frame<'a>(&mut self, stream_id: u64, buf: &'a [u8], fin: bool) -> Result<(H3Event<'a>, usize), H3Error> {
        self.feed_request_frame(stream_id, buf, fin)
    }

    #[cold]
    #[inline(never)]
    fn check_blocked_stream_trailers(&self, stream_id: u64) -> Result<bool, H3Error> {
        let q = &self.blocked_meta.get(stream_id).unwrap().queue;
        bail_if!(q.back().is_some_and(|m| m.fin), H3Error::FrameUnexpected);
        bail_if!(q.iter().any(|m| m.is_trailers), H3Error::FrameUnexpected);
        if self.config.role == H3Role::Server {
            Ok(true)
        } else {
            Ok(self.get_stream(stream_id).is_some_and(|e| !e.awaiting_final_response))
        }
    }

    #[cold]
    #[inline(never)]
    fn check_existing_stream_trailers(&mut self, stream_id: u64) -> Result<bool, H3Error> {
        let entry = self.get_stream(stream_id).unwrap();
        if entry.trailers_received {
            self.remove_stream(stream_id);
            return Err(H3Error::FrameUnexpected);
        }
        Ok(!entry.awaiting_final_response)
    }

    #[cold]
    #[inline(never)]
    fn record_blocked_headers<'a>(&mut self, stream_id: u64, fin: bool, level: EncryptionLevel, is_trailers: bool) -> H3Event<'a> {
        if self.config.role == H3Role::Server && !is_trailers {
            self.max_received_stream_id = Some(self.max_received_stream_id.map_or(stream_id, |m| m.max(stream_id)));
        }
        self.push_blocked_meta(stream_id, BlockedStreamMeta { fin, level, is_trailers });
        H3Event::HeadersBlocked { stream_id }
    }

    #[cold]
    #[inline(never)]
    fn emit_section_ack_cold(&mut self, stream_id: u64) {
        encode_decoder_instruction(QpackDecoderInstruction::SectionAck(stream_id), &mut self.decoder_stream_out);
    }

    #[cold]
    #[inline(never)]
    fn record_header_priority_cold(&mut self, stream_id: u64, prio_span: marbhttp_header_secure::Span) {
        if let Some(prio) = H3Priority::parse(prio_span.as_slice(self.scratch.buffer())) {
            self.record_stream_priority(stream_id, prio, false);
        }
    }

    #[cold]
    #[inline(never)]
    fn finalize_trailers<'a>(&mut self, stream_id: u64, fin: bool) -> Result<H3Event<'a>, H3Error> {
        let res = if self.get_stream(stream_id).is_none() {
            Err(H3Error::FrameUnexpected)
        } else {
            validate_h3_trailers(&self.scratch, &self.config.header_security).and_then(|()| {
                if let Some(entry) = self.get_stream_mut(stream_id) {
                    bail_if!(entry.trailers_received, H3Error::FrameUnexpected);
                    entry.body.finish()?;
                    entry.trailers_received = true;
                }
                Ok(())
            })
        };
        if res.is_err() || fin {
            self.remove_stream(stream_id);
        }
        res?;
        Ok(H3Event::Trailers { stream_id })
    }

    #[cold]
    #[inline(never)]
    fn finalize_client_response<'a>(&mut self, stream_id: u64, fin: bool) -> Result<H3Event<'a>, H3Error> {
        if self.get_stream(stream_id).is_some_and(|e| !e.awaiting_final_response) {
            return self.finalize_trailers(stream_id, fin);
        }
        let head = match validate_h3_response(&self.scratch, &self.config.header_security) {
            Ok(h) => h,
            Err(e) => {
                self.remove_stream(stream_id);
                return Err(e);
            }
        };
        if (100..200).contains(&head.status) {
            if fin {
                self.remove_stream(stream_id);
                return Err(H3Error::FrameUnexpected);
            }
            if self.get_stream(stream_id).is_none() {
                let body = BodyTracker::new(None, self.config.max_body)?;
                self.insert_stream(stream_id, RequestStreamState { body, trailers_received: false, awaiting_final_response: true });
            }
            return Ok(H3Event::InformationalResponse { stream_id, head });
        }
        let req_method = self.request_methods.get(stream_id).copied().unwrap_or(RequestMethod::Other);
        let expected_len = expected_response_body_len(head.status, head.content_length, req_method);
        let body = match BodyTracker::new(expected_len, self.config.max_body) {
            Ok(b) => b,
            Err(e) => {
                self.remove_stream(stream_id);
                return Err(e.into());
            }
        };
        if fin {
            self.remove_stream(stream_id);
            body.finish()?;
        } else if let Some(entry) = self.get_stream_mut(stream_id) {
            (entry.body, entry.trailers_received, entry.awaiting_final_response) = (body, false, false);
        } else {
            self.insert_stream(stream_id, RequestStreamState { body, trailers_received: false, awaiting_final_response: false });
        }
        Ok(H3Event::Response { stream_id, head, fin })
    }

    #[inline(never)]
    fn handle_request_headers<'a>(&mut self, stream_id: u64, encoded_field_section: &[u8], fin: bool, level: EncryptionLevel) -> Result<H3Event<'a>, H3Error> {
        let is_trailers = if !self.blocked_meta.is_empty() && self.blocked_meta.contains_key(stream_id) {
            self.check_blocked_stream_trailers(stream_id)?
        } else if self.get_stream(stream_id).is_some() {
            self.check_existing_stream_trailers(stream_id)?
        } else {
            bail_if!(self.config.role == H3Role::Server && level == EncryptionLevel::ZeroRtt && self.lifecycle.zero_rtt_policy() == ZeroRttPolicy::Disabled, H3Error::ZeroRttReplayRejected);
            bail_if!(self.config.role == H3Role::Server && self.local_goaway_id.is_some_and(|gid| stream_id >= gid), H3Error::RequestRejected);
            bail_if!(self.active_stream_count() + self.blocked_unstarted_count() >= self.config.max_concurrent_streams as usize, H3Error::MaxConcurrentStreamsExceeded);
            false
        };
        let status = if self.config.qpack_blocked_streams == 0 {
            self.qpack.decode_field_section(encoded_field_section, &mut self.scratch, self.config.max_field_section_size).map(QpackDecodeStatus::Decoded)
        } else {
            self.qpack.decode_field_section_or_block(stream_id, encoded_field_section, &mut self.scratch, self.config.max_field_section_size)
        };
        let ric = match status {
            Ok(QpackDecodeStatus::Decoded(ric)) => ric,
            Ok(QpackDecodeStatus::Blocked { .. }) => return Ok(self.record_blocked_headers(stream_id, fin, level, is_trailers)),
            Err(e) => {
                if is_trailers || self.get_stream(stream_id).is_some() {
                    self.remove_stream(stream_id);
                }
                return Err(e);
            }
        };
        self.finalize_decoded_headers(stream_id, ric, fin, level, is_trailers)
    }

    #[inline]
    fn finalize_decoded_headers<'a>(&mut self, stream_id: u64, ric: u64, fin: bool, level: EncryptionLevel, is_trailers: bool) -> Result<H3Event<'a>, H3Error> {
        if ric > 0 {
            self.emit_section_ack_cold(stream_id);
        }
        if is_trailers {
            return self.finalize_trailers(stream_id, fin);
        }
        if self.config.role == H3Role::Client {
            return self.finalize_client_response(stream_id, fin);
        }
        bail_if!(self.get_stream(stream_id).is_some(), H3Error::FrameUnexpected);
        let (head, priority) = validate_h3_request_with_priority(&self.scratch, &self.effective_header_sec)?;
        self.lifecycle.check_method_allowed_at_level(level, head.method(&self.scratch))?;
        self.max_received_stream_id = Some(self.max_received_stream_id.map_or(stream_id, |m| m.max(stream_id)));
        let body = BodyTracker::new(head.content_length, self.config.max_body)?;
        if fin {
            body.finish()?;
            if let Some(prio_span) = priority {
                self.record_header_priority_cold(stream_id, prio_span);
            }
        } else {
            if let Some(prio_span) = priority {
                self.record_header_priority_cold(stream_id, prio_span);
            }
            self.insert_stream(stream_id, RequestStreamState { body, trailers_received: false, awaiting_final_response: false });
        }
        Ok(H3Event::RequestHeaders { stream_id, head, fin, level })
    }

    #[inline]
    fn handle_request_data(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<(), H3Error> {
        let Some(entry) = self.get_stream_mut(stream_id) else { return Err(H3Error::FrameUnexpected) };
        let res = if entry.trailers_received || entry.awaiting_final_response {
            Err(H3Error::FrameUnexpected)
        } else {
            entry.body.push(data.len()).and_then(|()| if fin { entry.body.finish() } else { Ok(()) }).map_err(Into::into)
        };
        if res.is_err() || fin {
            self.remove_stream(stream_id);
        }
        res
    }
}

/// Zero-dependency QUIC transport integration trait ([`transport::QuicTransport`]) and driver
/// ([`transport::H3TransportDriver`]) for plugging `marbhttp-h3` into `tokio-quiche`, `quiche`, or
/// custom QUIC stacks.
pub mod transport {
    use alloc::collections::VecDeque;
    use alloc::vec::Vec;

    use crate::conn::{H3Connection, H3Event, H3Role};
    use crate::error::{H3Error, H3ErrorCode};
    use crate::frame::{encode_h3_datagram, H3FrameHeader, H3FrameType, UniStreamType};
    use crate::map::{U64Map, U64Set};
    use crate::qpack::IndexingMode;
    use crate::quic::{ConnectionCloseFrame, QuicPacketHeader};

    const FRAME_HEADER_OVERHEAD: usize = 16;
    const MAX_QPACK_DECODER_BUF: usize = 1024;

    #[derive(Clone, Debug, Default)]
    struct CursorBuf {
        buf: Vec<u8>,
        pos: usize,
    }

    impl CursorBuf {
        #[inline]
        fn as_slice(&self) -> &[u8] {
            &self.buf[self.pos..]
        }
        #[inline]
        fn len(&self) -> usize {
            self.buf.len() - self.pos
        }
        #[inline]
        fn is_empty(&self) -> bool {
            self.pos == self.buf.len()
        }
        #[inline]
        fn clear(&mut self) {
            self.buf.clear();
            self.pos = 0;
        }
        #[inline]
        fn compact(&mut self) {
            if self.pos > 0 {
                let rem = self.len();
                self.buf.copy_within(self.pos.., 0);
                self.buf.truncate(rem);
                self.pos = 0;
            }
        }
        #[inline]
        fn consume(&mut self, n: usize) {
            self.pos = self.pos.saturating_add(n).min(self.buf.len());
            if self.pos == self.buf.len() {
                self.clear();
            } else if self.pos >= 4096 && self.pos * 2 >= self.buf.len() {
                self.compact();
            }
        }
        #[inline]
        fn append(&mut self, data: &[u8], max_buf: usize) -> Result<(), H3Error> {
            if self.len().saturating_add(data.len()) > max_buf {
                return Err(H3Error::FrameTooLarge);
            }
            if self.pos > 0 && self.buf.len().saturating_add(data.len()) > max_buf {
                self.compact();
            }
            self.buf.extend_from_slice(data);
            Ok(())
        }
    }

    #[derive(Clone, Debug, Default)]
    struct BidiStreamState {
        buf: CursorBuf,
        remaining_data: u64,
        pending_fin: bool,
        counted_unstarted: bool,
    }

    #[derive(Clone, Debug, Default)]
    struct PendingBidiOut {
        buf: CursorBuf,
        fin: bool,
        in_prio_queue: bool,
        queued_urgency: u8,
    }

    doc_enum! {
        /// Stream- and connection-level transport event delivered from a QUIC implementation into [`H3TransportDriver`].
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum TransportEvent<'a> {
            "Bytes received on a peer-initiated unidirectional stream (`stream_id % 4 == 2` for server, `3` for client)." => UniStreamData { "QUIC unidirectional stream ID." => stream_id: u64, "Payload bytes read from the QUIC stream." => data: &'a [u8], "Whether the stream reached `FIN`." => fin: bool };
            "Peer-initiated unidirectional stream was closed or reset." => UniStreamClosed { "QUIC unidirectional stream ID." => stream_id: u64 };
            "Bytes received on a client-initiated bidirectional stream (`stream_id % 4 == 0`)." => BidiStreamData { "QUIC bidirectional stream ID." => stream_id: u64, "Payload bytes read from the QUIC stream." => data: &'a [u8], "Whether the stream reached `FIN`." => fin: bool };
            "Peer reset a bidirectional stream with an HTTP/3 error code." => BidiStreamReset { "QUIC bidirectional stream ID." => stream_id: u64, "HTTP/3 error code reported by peer." => error_code: H3ErrorCode };
            "Incoming RFC 9297 HTTP/3 Datagram payload from a QUIC `DATAGRAM` frame." => Datagram { "Raw HTTP/3 datagram bytes (quarter stream ID + payload)." => data: &'a [u8] };
            "TLS 1.3 ALPN negotiated during the QUIC handshake." => HandshakeAlpn { "Negotiated ALPN token (must be `b\"h3\"`)." => alpn: &'a [u8] };
            "QUIC TLS 1.3 handshake confirmed (transitions lifecycle to `1-RTT`)." => HandshakeConfirmed;
            "Peer IP address validated (lifts RFC 9000 §8.1 3x anti-amplification limit)." => AddressValidated;
            "Incoming QUIC `0-RTT` early-data packet header." => ZeroRttPacket { "Parsed QUIC `0-RTT` Long Header." => header: QuicPacketHeader<'a> };
            "Incoming QUIC `CONNECTION_CLOSE` frame." => ConnectionClose { "Parsed transport or application close frame." => frame: ConnectionCloseFrame<'a> };
            "Verified QUIC Stateless Reset received from peer." => StatelessReset;
        }
    }

    /// Zero-dependency abstraction over a QUIC transport (e.g. `tokio-quiche`, `quiche`, or in-memory mock).
    pub trait QuicTransport {
        /// Transport-specific I/O error type.
        type Error;
        /// Writes `data` to a local unidirectional QUIC stream (e.g. Control or QPACK Decoder stream).
        fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, Self::Error>;
        /// Writes `data` to a bidirectional QUIC stream, optionally setting `FIN`.
        fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error>;
        /// Closes the QUIC connection with an HTTP/3 application error code and reason phrase.
        fn close_connection(&mut self, error_code: H3ErrorCode, reason: &[u8]) -> Result<(), Self::Error>;
        /// Resets a bidirectional QUIC stream with an HTTP/3 application error code (optional, no-op by default).
        fn reset_stream(&mut self, _stream_id: u64, _error_code: H3ErrorCode) -> Result<(), Self::Error> {
            Ok(())
        }
        /// Sends a QUIC `STOP_SENDING` frame for a peer-initiated stream (optional, no-op by default).
        fn stop_sending(&mut self, _stream_id: u64, _error_code: H3ErrorCode) -> Result<(), Self::Error> {
            Ok(())
        }
        /// Sends an RFC 9221 / RFC 9297 QUIC `DATAGRAM` frame payload (optional, no-op by default).
        fn send_datagram(&mut self, _data: &[u8]) -> Result<usize, Self::Error> {
            Ok(0)
        }
    }

    /// High-level driver that routes [`TransportEvent`]s from any [`QuicTransport`] into an [`H3Connection`]
    /// with bounded unidirectional tracking, backpressure-safe outbound queues, RFC 9218 priority scheduling,
    /// incremental `DATA` streaming, fragmented reassembly, and zero-copy buffer reuse.
    #[derive(Clone, Debug)]
    pub struct H3TransportDriver {
        conn: H3Connection,
        unknown_uni_streams: U64Set,
        pending_uni_types: U64Map<([u8; 8], u8)>,
        control_buf: CursorBuf,
        qpack_enc_buf: CursorBuf,
        qpack_dec_buf: CursorBuf,
        bidi_streams: U64Map<BidiStreamState>,
        unstarted_bidi: usize,
        pending_control_out: CursorBuf,
        pending_encoder_out: CursorBuf,
        pending_decoder_out: CursorBuf,
        pending_bidi_out: U64Map<PendingBidiOut>,
        prio_queues: [VecDeque<u64>; 8],
        prio_mask: u8,
        tx_wire_buf: Vec<u8>,
        tx_enc_buf: Vec<u8>,
        local_control_stream_id: Option<u64>,
        local_qpack_encoder_stream_id: Option<u64>,
        local_qpack_encoder_opened: bool,
        local_qpack_decoder_stream_id: Option<u64>,
        local_qpack_decoder_opened: bool,
    }

    impl H3TransportDriver {
        /// Wraps an [`H3Connection`] in a transport driver.
        pub fn new(conn: H3Connection) -> Self {
            Self {
                conn,
                unknown_uni_streams: U64Set::new(),
                pending_uni_types: U64Map::new(),
                control_buf: CursorBuf::default(),
                qpack_enc_buf: CursorBuf::default(),
                qpack_dec_buf: CursorBuf::default(),
                bidi_streams: U64Map::new(),
                unstarted_bidi: 0,
                pending_control_out: CursorBuf::default(),
                pending_encoder_out: CursorBuf::default(),
                pending_decoder_out: CursorBuf::default(),
                pending_bidi_out: U64Map::new(),
                prio_queues: core::array::from_fn(|_| VecDeque::new()),
                prio_mask: 0,
                tx_wire_buf: Vec::new(),
                tx_enc_buf: Vec::new(),
                local_control_stream_id: None,
                local_qpack_encoder_stream_id: None,
                local_qpack_encoder_opened: false,
                local_qpack_decoder_stream_id: None,
                local_qpack_decoder_opened: false,
            }
        }
        pub_getters! {
            "Returns a shared reference to the underlying [`H3Connection`]." => pub const fn connection(&self) -> &H3Connection { &self.conn };
            "Returns the configured local Control stream ID, if set." => pub const fn local_control_stream_id(&self) -> Option<u64> { self.local_control_stream_id };
            "Returns the configured local QPACK encoder stream ID, if set." => pub const fn local_qpack_encoder_stream_id(&self) -> Option<u64> { self.local_qpack_encoder_stream_id };
            "Returns the configured local QPACK decoder stream ID, if set." => pub const fn local_qpack_decoder_stream_id(&self) -> Option<u64> { self.local_qpack_decoder_stream_id };
        }
        pub_getters! {
            "Returns the number of currently tracked non-critical/pending unidirectional streams." => pub fn tracked_uni_stream_count(&self) -> usize { self.unknown_uni_streams.len() + self.pending_uni_types.len() };
            "Returns `true` if any outbound control, QPACK, or bidirectional stream bytes are queued awaiting QUIC flow control." => pub fn has_pending_writes(&self) -> bool {
                !self.pending_control_out.is_empty() || !self.pending_encoder_out.is_empty() || !self.pending_decoder_out.is_empty() || !self.pending_bidi_out.is_empty()
            };
            "Internal frame buffer limit." => fn max_frame_buf(&self) -> usize { self.conn.config().max_frame_payload_size.saturating_add(FRAME_HEADER_OVERHEAD) };
            "Internal QPACK encoder buffer limit." => fn max_qpack_buf(&self) -> usize { self.conn.config().qpack_max_table_capacity.max(4096).saturating_mul(2).saturating_add(FRAME_HEADER_OVERHEAD) };
            "Internal unstarted buffered bidi stream count in O(1)." => fn unstarted_bidi_count(&self) -> usize { self.unstarted_bidi };
            "Internal known uni stream lookup." => fn known_uni_type(&self, stream_id: u64) -> Option<UniStreamType> {
                let sid = Some(stream_id);
                if self.conn.control_stream_id() == sid { Some(UniStreamType::Control) }
                else if self.conn.qpack_encoder_stream_id() == sid { Some(UniStreamType::QpackEncoder) }
                else if self.conn.qpack_decoder_stream_id() == sid { Some(UniStreamType::QpackDecoder) }
                else if self.unknown_uni_streams.contains(stream_id) { Some(UniStreamType::Unknown(0)) }
                else { None }
            };
        }
        pub_getters! {
            "Sets the local Control unidirectional stream ID used to send `SETTINGS`, `GOAWAY`, and `PRIORITY_UPDATE`." => pub fn set_local_control_stream(&mut self, stream_id: u64) { self.local_control_stream_id = Some(stream_id); };
            "Sets the local QPACK encoder unidirectional stream ID used to flush dynamic table instructions." => pub fn set_local_qpack_encoder_stream(&mut self, stream_id: u64) { if self.local_qpack_encoder_stream_id != Some(stream_id) { self.local_qpack_encoder_stream_id = Some(stream_id); self.local_qpack_encoder_opened = false; self.pending_encoder_out.clear(); } };
            "Sets the local QPACK decoder unidirectional stream ID used to flush `SectionAck` / `StreamCancellation`." => pub fn set_local_qpack_decoder_stream(&mut self, stream_id: u64) { if self.local_qpack_decoder_stream_id != Some(stream_id) { self.local_qpack_decoder_stream_id = Some(stream_id); self.local_qpack_decoder_opened = false; self.pending_decoder_out.clear(); } };
            "Returns a mutable reference to the underlying [`H3Connection`]." => pub fn connection_mut(&mut self) -> &mut H3Connection { &mut self.conn };
            "Releases buffered bytes and connection state for a reset bidirectional request stream." => pub fn reset_bidi_stream(&mut self, stream_id: u64) { self.remove_bidi_stream(stream_id); if let Some(entry) = self.pending_bidi_out.remove(stream_id) { if entry.in_prio_queue { self.remove_prio(stream_id, entry.queued_urgency as usize); } } self.conn.reset_request_stream(stream_id); };
        }

        #[inline]
        fn insert_bidi_stream(&mut self, stream_id: u64, mut st: BidiStreamState) {
            let unstarted = !self.conn.has_active_stream(stream_id);
            st.counted_unstarted = unstarted;
            if unstarted {
                self.unstarted_bidi += 1;
            }
            if let Some(prev) = self.bidi_streams.insert(stream_id, st) {
                if prev.counted_unstarted {
                    self.unstarted_bidi = self.unstarted_bidi.saturating_sub(1);
                }
            }
        }

        #[inline]
        fn remove_bidi_stream(&mut self, stream_id: u64) -> Option<BidiStreamState> {
            let prev = self.bidi_streams.remove(stream_id)?;
            if prev.counted_unstarted {
                self.unstarted_bidi = self.unstarted_bidi.saturating_sub(1);
            }
            Some(prev)
        }

        #[inline]
        fn enqueue_prio(&mut self, stream_id: u64) -> u8 {
            let u = self.conn.stream_priority(stream_id).urgency.min(7) as usize;
            self.prio_queues[u].push_back(stream_id);
            self.prio_mask |= 1u8 << u;
            u as u8
        }

        #[inline]
        fn remove_prio(&mut self, stream_id: u64, u: usize) {
            if u < 8 {
                let q = &mut self.prio_queues[u];
                if let Some(pos) = q.iter().position(|&id| id == stream_id) {
                    q.remove(pos);
                }
                if q.is_empty() {
                    self.prio_mask &= !(1u8 << u);
                }
            }
        }

        fn flush_uni_queue<T: QuicTransport>(transport: &mut T, stream_id: u64, queue: &mut CursorBuf) -> Result<usize, H3Error> {
            let mut total = 0usize;
            while !queue.is_empty() {
                match transport.send_uni_stream(stream_id, queue.as_slice()) {
                    Ok(0) => break,
                    Ok(n) => {
                        let adv = n.min(queue.len());
                        queue.consume(adv);
                        total += adv;
                    }
                    Err(_) => return Err(H3Error::ConnectionClosed),
                }
            }
            Ok(total)
        }

        fn send_or_queue_uni<T: QuicTransport>(transport: &mut T, stream_id: u64, queue: &mut CursorBuf, data: &[u8], max_buf: usize) -> Result<usize, H3Error> {
            let mut total = Self::flush_uni_queue(transport, stream_id, queue)?;
            if !queue.is_empty() {
                queue.append(data, max_buf)?;
                return Ok(total);
            }
            let mut sent = 0usize;
            while sent < data.len() {
                match transport.send_uni_stream(stream_id, &data[sent..]) {
                    Ok(0) => {
                        queue.append(&data[sent..], max_buf)?;
                        break;
                    }
                    Ok(n) => {
                        let adv = n.min(data.len() - sent);
                        sent += adv;
                        total += adv;
                    }
                    Err(_) => return Err(H3Error::ConnectionClosed),
                }
            }
            Ok(total)
        }

        fn flush_bidi_entry<T: QuicTransport>(transport: &mut T, stream_id: u64, buf: &mut CursorBuf, pending_fin: &mut bool) -> Result<usize, H3Error> {
            let mut total = 0usize;
            while !buf.is_empty() || *pending_fin {
                let slice = buf.as_slice();
                match transport.send_bidi_stream(stream_id, slice, *pending_fin) {
                    Ok(0) => {
                        if slice.is_empty() && *pending_fin {
                            *pending_fin = false;
                        }
                        break;
                    }
                    Ok(n) => {
                        let adv = n.min(slice.len());
                        if *pending_fin && adv == slice.len() {
                            *pending_fin = false;
                        }
                        buf.consume(adv);
                        total += adv;
                    }
                    Err(_) => return Err(H3Error::ConnectionClosed),
                }
            }
            Ok(total)
        }

        fn send_or_queue_bidi<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, data: &[u8], fin: bool, error_on_zero_fresh: bool) -> Result<usize, H3Error> {
            let max_buf = self.max_frame_buf();
            if let Some(mut entry) = self.pending_bidi_out.remove(stream_id) {
                let mut total = match Self::flush_bidi_entry(transport, stream_id, &mut entry.buf, &mut entry.fin) {
                    Ok(n) => n,
                    Err(e) => {
                        self.pending_bidi_out.insert(stream_id, entry);
                        return Err(e);
                    }
                };
                if !entry.buf.is_empty() || entry.fin {
                    if let Err(e) = entry.buf.append(data, max_buf) {
                        self.pending_bidi_out.insert(stream_id, entry);
                        return Err(e);
                    }
                    entry.fin |= fin;
                    let flush_res = Self::flush_bidi_entry(transport, stream_id, &mut entry.buf, &mut entry.fin);
                    if !entry.buf.is_empty() || entry.fin {
                        if !entry.in_prio_queue {
                            entry.in_prio_queue = true;
                            entry.queued_urgency = self.enqueue_prio(stream_id);
                        }
                        self.pending_bidi_out.insert(stream_id, entry);
                    } else if fin {
                        self.conn.clear_stream_priority(stream_id);
                    }
                    total += flush_res?;
                    return Ok(total);
                }
            }
            if data.is_empty() {
                let _ = transport.send_bidi_stream(stream_id, &[], fin).map_err(|_| H3Error::ConnectionClosed)?;
                if fin {
                    self.conn.clear_stream_priority(stream_id);
                }
                return Ok(0);
            }
            let mut sent = 0usize;
            while sent < data.len() {
                match transport.send_bidi_stream(stream_id, &data[sent..], fin) {
                    Ok(0) => {
                        if sent == 0 && error_on_zero_fresh {
                            return Err(H3Error::BufferTooSmall);
                        }
                        bail_if!(self.pending_bidi_out.len() >= self.conn.metadata_cap(), H3Error::MaxConcurrentStreamsExceeded);
                        let mut q = CursorBuf::default();
                        q.append(&data[sent..], max_buf)?;
                        let queued_urgency = self.enqueue_prio(stream_id);
                        self.pending_bidi_out.insert(stream_id, PendingBidiOut { buf: q, fin, in_prio_queue: true, queued_urgency });
                        break;
                    }
                    Ok(n) => {
                        sent = sent.saturating_add(n).min(data.len());
                    }
                    Err(_) => return Err(H3Error::ConnectionClosed),
                }
            }
            if fin && sent == data.len() {
                self.conn.clear_stream_priority(stream_id);
            }
            Ok(sent)
        }

        /// Flushes all outbound bytes queued under QUIC flow-control backpressure across Control, QPACK,
        /// and bidirectional streams (scheduled in RFC 9218 urgency order with incremental round-robin).
        pub fn flush_pending<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> {
            let mut total = 0usize;
            if let Some(id) = self.local_control_stream_id {
                total += Self::flush_uni_queue(transport, id, &mut self.pending_control_out)?;
            }
            if let Some(id) = self.local_qpack_encoder_stream_id {
                total += Self::flush_uni_queue(transport, id, &mut self.pending_encoder_out)?;
            }
            if self.local_qpack_decoder_stream_id.is_some() {
                total += self.flush_decoder_out_inner(transport)?;
            }
            if !self.pending_bidi_out.is_empty() {
                let mut stalled: Vec<(usize, u64)> = Vec::new();
                while self.prio_mask != 0 {
                    let u = self.prio_mask.trailing_zeros() as usize;
                    let Some(sid) = self.prio_queues[u].pop_front() else {
                        self.prio_mask &= !(1u8 << u);
                        continue;
                    };
                    if self.prio_queues[u].is_empty() {
                        self.prio_mask &= !(1u8 << u);
                    }
                    let Some(mut entry) = self.pending_bidi_out.remove(sid) else {
                        continue;
                    };
                    let prio = self.conn.stream_priority(sid);
                    let actual_u = prio.urgency.min(7) as usize;
                    if actual_u != u {
                        entry.queued_urgency = actual_u as u8;
                        self.pending_bidi_out.insert(sid, entry);
                        self.prio_queues[actual_u].push_back(sid);
                        self.prio_mask |= 1u8 << actual_u;
                        continue;
                    }
                    let had_fin = entry.fin;
                    if !prio.incremental {
                        let res = Self::flush_bidi_entry(transport, sid, &mut entry.buf, &mut entry.fin);
                        if !entry.buf.is_empty() || entry.fin {
                            self.pending_bidi_out.insert(sid, entry);
                            stalled.push((u, sid));
                        } else if had_fin {
                            self.conn.clear_stream_priority(sid);
                        }
                        match res {
                            Ok(n) => total += n,
                            Err(e) => {
                                for (su, ssid) in stalled {
                                    self.prio_queues[su].push_back(ssid);
                                    self.prio_mask |= 1u8 << su;
                                }
                                return Err(e);
                            }
                        }
                    } else {
                        let slice = entry.buf.as_slice();
                        match transport.send_bidi_stream(sid, slice, entry.fin) {
                            Ok(0) => {
                                if slice.is_empty() && entry.fin {
                                    entry.fin = false;
                                }
                                if !entry.buf.is_empty() || entry.fin {
                                    self.pending_bidi_out.insert(sid, entry);
                                    stalled.push((u, sid));
                                } else if had_fin {
                                    self.conn.clear_stream_priority(sid);
                                }
                            }
                            Ok(n) => {
                                let adv = n.min(slice.len());
                                if entry.fin && adv == slice.len() {
                                    entry.fin = false;
                                }
                                entry.buf.consume(adv);
                                total += adv;
                                if !entry.buf.is_empty() || entry.fin {
                                    self.pending_bidi_out.insert(sid, entry);
                                    self.prio_queues[u].push_back(sid);
                                    self.prio_mask |= 1u8 << u;
                                } else if had_fin {
                                    self.conn.clear_stream_priority(sid);
                                }
                            }
                            Err(_) => {
                                self.pending_bidi_out.insert(sid, entry);
                                stalled.push((u, sid));
                                for (su, ssid) in stalled {
                                    self.prio_queues[su].push_back(ssid);
                                    self.prio_mask |= 1u8 << su;
                                }
                                return Err(H3Error::ConnectionClosed);
                            }
                        }
                    }
                }
                for (su, ssid) in stalled {
                    self.prio_queues[su].push_back(ssid);
                    self.prio_mask |= 1u8 << su;
                }
            }
            Ok(total)
        }

        fn flush_decoder_out_inner<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> {
            let Some(id) = self.local_qpack_decoder_stream_id else { return Ok(0) };
            let mut total = Self::flush_uni_queue(transport, id, &mut self.pending_decoder_out)?;
            let ack = self.conn.take_decoder_stream_bytes();
            let max_out = self.max_qpack_buf();
            if !ack.is_empty() {
                let need_hdr = !self.local_qpack_decoder_opened;
                let hdr_len = usize::from(need_hdr);
                if self.pending_decoder_out.len().saturating_add(hdr_len).saturating_add(ack.len()) > max_out {
                    self.conn.restore_decoder_stream_bytes(ack);
                    return Ok(total);
                }
                if need_hdr {
                    let mut hdr = [0u8; 8];
                    let mut sink = marbhttp_header_secure::SliceSink::new(&mut hdr);
                    let _ = UniStreamType::QpackDecoder.encode(&mut sink);
                    let _ = self.pending_decoder_out.append(sink.as_slice(), max_out);
                    self.local_qpack_decoder_opened = true;
                }
                let _ = self.pending_decoder_out.append(&ack, max_out);
            }
            total += Self::flush_uni_queue(transport, id, &mut self.pending_decoder_out)?;
            Ok(total)
        }

        fn flush_decoder_out<T: QuicTransport>(&mut self, transport: &mut T) -> Result<(), H3Error> {
            self.flush_decoder_out_inner(transport).map(|_| ())
        }

        fn drain_buffered<F: FnMut(&[u8]) -> (usize, Option<H3Error>)>(buf: &mut CursorBuf, data: &[u8], max_buf: usize, mut drain: F) -> Result<(), H3Error> {
            if buf.is_empty() {
                let (pos, err) = drain(data);
                let rem = &data[pos..];
                if err.is_none() && !rem.is_empty() {
                    buf.append(rem, max_buf)?;
                }
                return err.map_or(Ok(()), Err);
            }
            buf.append(data, max_buf)?;
            let (pos, err) = drain(buf.as_slice());
            if pos > 0 {
                buf.consume(pos);
            }
            err.map_or(Ok(()), Err)
        }

        fn feed_control_chunk<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, data: &[u8], on_event: &mut F) -> Result<(), H3Error> {
            let (max_buf, mut buf) = (self.max_frame_buf(), core::mem::take(&mut self.control_buf));
            let res = Self::drain_buffered(&mut buf, data, max_buf, |slice| {
                let mut pos = 0;
                while pos < slice.len() {
                    match self.conn.feed_control_frame(&slice[pos..]) {
                        Ok((ev, n)) => {
                            on_event(ev, &self.conn);
                            pos += n;
                        }
                        Err(H3Error::Incomplete) => return (pos, None),
                        Err(e) => return (pos, Some(e)),
                    }
                }
                (pos, None)
            });
            self.control_buf = buf;
            res
        }

        fn feed_qpack_stream(is_encoder: bool, conn: &mut H3Connection, buf: &mut CursorBuf, data: &[u8], max_buf: usize) -> Result<(), H3Error> {
            Self::drain_buffered(buf, data, max_buf, |s| {
                let r = if is_encoder { conn.feed_qpack_encoder_stream(s) } else { conn.feed_qpack_decoder_stream(s) };
                match r {
                    Ok(n) => (n, None),
                    Err(e) => (0, Some(e)),
                }
            })
        }

        fn handle_uni_data<T: QuicTransport, F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, transport: &mut T, stream_id: u64, data: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
            let (ty, pos) = if let Some(ty) = self.known_uni_type(stream_id) {
                (ty, 0)
            } else {
                let pending = self.pending_uni_types.remove(stream_id);
                if pending.is_none() && data.is_empty() {
                    return Ok(());
                }
                let (mut hdr, prev_len) = pending.unwrap_or(([0u8; 8], 0));
                let take = data.len().min(8 - prev_len as usize);
                hdr[prev_len as usize..prev_len as usize + take].copy_from_slice(&data[..take]);
                let total = prev_len as usize + take;
                match self.conn.open_uni_stream(stream_id, &hdr[..total]) {
                    Ok((ty, consumed)) => {
                        if !ty.is_critical() && !fin {
                            if pending.is_none() && self.tracked_uni_stream_count() >= self.conn.config().max_uni_streams {
                                let _ = transport.stop_sending(stream_id, H3ErrorCode::NoError);
                                return Err(H3Error::MaxConcurrentStreamsExceeded);
                            }
                            self.unknown_uni_streams.insert(stream_id);
                        }
                        (ty, consumed.saturating_sub(prev_len as usize))
                    }
                    Err(H3Error::Incomplete) if !fin => {
                        if pending.is_none() && self.tracked_uni_stream_count() >= self.conn.config().max_uni_streams {
                            let _ = transport.stop_sending(stream_id, H3ErrorCode::NoError);
                            return Err(H3Error::MaxConcurrentStreamsExceeded);
                        }
                        self.pending_uni_types.insert(stream_id, (hdr, total as u8));
                        return Ok(());
                    }
                    Err(H3Error::Incomplete) => return Err(H3Error::FrameError),
                    Err(e) => {
                        if e == H3Error::StreamCreationError {
                            let _ = transport.stop_sending(stream_id, H3ErrorCode::StreamCreationError);
                        }
                        return Err(e);
                    }
                }
            };

            let rem = &data[pos..];
            if !rem.is_empty() {
                match ty {
                    UniStreamType::Control => self.feed_control_chunk(rem, on_event)?,
                    UniStreamType::QpackEncoder => {
                        let max_buf = self.max_qpack_buf();
                        Self::feed_qpack_stream(true, &mut self.conn, &mut self.qpack_enc_buf, rem, max_buf)?;
                        let mut unblocked_ids = Vec::new();
                        while let Some((sid, res)) = self.conn.poll_unblocked_with_stream() {
                            match res {
                                Ok(ev) => {
                                    on_event(ev, &self.conn);
                                    if self.bidi_streams.contains_key(sid) {
                                        unblocked_ids.push(sid);
                                    }
                                }
                                Err(e) if e.is_stream_error() => self.isolate_bidi_stream_error(transport, sid, e),
                                Err(e) => return Err(e),
                            }
                        }
                        for sid in unblocked_ids {
                            if let Some(st) = self.remove_bidi_stream(sid) {
                                let pfin = st.pending_fin;
                                if let Err(e) = self.drain_bidi_state(sid, st, &[], pfin, on_event) {
                                    if e.is_stream_error() {
                                        self.isolate_bidi_stream_error(transport, sid, e);
                                    } else {
                                        return Err(e);
                                    }
                                }
                            }
                        }
                        self.conn.emit_qpack_insert_count_increment();
                    }
                    UniStreamType::QpackDecoder => {
                        Self::feed_qpack_stream(false, &mut self.conn, &mut self.qpack_dec_buf, rem, MAX_QPACK_DECODER_BUF)?;
                    }
                    UniStreamType::Push | UniStreamType::Unknown(_) => {}
                }
            }
            if fin {
                self.conn.close_uni_stream(stream_id)?;
                self.unknown_uni_streams.remove(stream_id);
                self.pending_uni_types.remove(stream_id);
            }
            Ok(())
        }

        fn drain_bidi_slice<F: FnMut(H3Event<'_>, &H3Connection)>(conn: &mut H3Connection, stream_id: u64, slice: &[u8], fin: bool, remaining_data: &mut u64, on_event: &mut F) -> Result<(usize, bool), H3Error> {
            let max_payload = conn.config().max_frame_payload_size as u64;
            let mut pos = 0usize;
            while pos < slice.len() {
                if *remaining_data > 0 {
                    let avail = (slice.len() - pos) as u64;
                    let take = avail.min(*remaining_data) as usize;
                    *remaining_data -= take as u64;
                    let is_last = fin && (pos + take == slice.len()) && *remaining_data == 0;
                    let ev = conn.feed_request_data_chunk(stream_id, &slice[pos..pos + take], is_last)?;
                    on_event(ev, conn);
                    pos += take;
                    continue;
                }
                let (hdr, hdr_len) = match H3FrameHeader::decode(&slice[pos..]) {
                    Ok(v) => v,
                    Err(H3Error::Incomplete) => return Ok((pos, false)),
                    Err(e) => return Err(e),
                };
                if hdr.frame_type == H3FrameType::Data {
                    bail_if!(hdr.length > max_payload, H3Error::FrameTooLarge);
                    pos += hdr_len;
                    if hdr.length == 0 {
                        let is_last = fin && pos == slice.len();
                        let ev = conn.feed_request_data_chunk(stream_id, &[], is_last)?;
                        on_event(ev, conn);
                    } else {
                        *remaining_data = hdr.length;
                    }
                    continue;
                }
                match conn.feed_request_frame(stream_id, &slice[pos..], fin) {
                    Ok((ev, n)) => {
                        let blocked = matches!(ev, H3Event::HeadersBlocked { .. });
                        on_event(ev, conn);
                        pos += n;
                        if blocked {
                            return Ok((pos, true));
                        }
                    }
                    Err(H3Error::Incomplete) => return Ok((pos, false)),
                    Err(e) => return Err(e),
                }
            }
            Ok((pos, false))
        }

        fn drain_bidi_state<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, stream_id: u64, mut st: BidiStreamState, data: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
            let max_buf = self.max_frame_buf();
            if self.conn.is_stream_blocked(stream_id) {
                if !data.is_empty() {
                    if let Err(e) = st.buf.append(data, max_buf) {
                        self.conn.reset_request_stream(stream_id);
                        return Err(e);
                    }
                }
                st.pending_fin |= fin;
                self.insert_bidi_stream(stream_id, st);
                return Ok(());
            }
            let use_buf = !st.buf.is_empty();
            if use_buf {
                if let Err(e) = st.buf.append(data, max_buf) {
                    self.conn.reset_request_stream(stream_id);
                    return Err(e);
                }
            }
            let had_data = !data.is_empty() || use_buf;
            let slice = if use_buf { st.buf.as_slice() } else { data };
            let (pos, blocked) = match Self::drain_bidi_slice(&mut self.conn, stream_id, slice, fin, &mut st.remaining_data, on_event) {
                Ok(v) => v,
                Err(e) => {
                    self.conn.reset_request_stream(stream_id);
                    return Err(e);
                }
            };
            if use_buf {
                st.buf.consume(pos);
            } else if pos < data.len() {
                if let Err(e) = st.buf.append(&data[pos..], max_buf) {
                    self.conn.reset_request_stream(stream_id);
                    return Err(e);
                }
            }
            if blocked {
                st.pending_fin = fin;
                self.insert_bidi_stream(stream_id, st);
                return Ok(());
            }
            if !st.buf.is_empty() || st.remaining_data > 0 {
                if fin {
                    self.conn.reset_request_stream(stream_id);
                    return Err(H3Error::FrameError);
                }
                self.insert_bidi_stream(stream_id, st);
            } else if fin && !had_data {
                self.conn.finish_request_stream(stream_id)?;
            }
            Ok(())
        }

        fn handle_bidi_data<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, stream_id: u64, data: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
            let st = match self.remove_bidi_stream(stream_id) {
                Some(st) => st,
                None => {
                    if !self.conn.has_active_stream(stream_id) {
                        bail_if!(self.conn.active_stream_count() + self.unstarted_bidi_count() >= self.conn.config().max_concurrent_streams as usize, H3Error::MaxConcurrentStreamsExceeded);
                    }
                    BidiStreamState::default()
                }
            };
            self.drain_bidi_state(stream_id, st, data, fin, on_event)
        }

        fn isolate_bidi_stream_error<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, err: H3Error) {
            self.reset_bidi_stream(stream_id);
            let code = err.h3_error_code();
            let _ = transport.reset_stream(stream_id, code);
            let _ = transport.stop_sending(stream_id, code);
        }

        /// Processes a [`TransportEvent`], invoking `on_event` for every decoded [`H3Event`],
        /// flushing any generated QPACK decoder instructions, and propagating connection-level
        /// errors to `close_connection` and stream-level errors to `reset_stream` / `stop_sending`.
        pub fn process_event<T: QuicTransport, F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, transport: &mut T, event: TransportEvent<'_>, mut on_event: F) -> Result<(), H3Error> {
            let mut err_stream_id = None;
            let res = match event {
                TransportEvent::UniStreamClosed { stream_id } => self.conn.close_uni_stream(stream_id).map(|()| {
                    self.unknown_uni_streams.remove(stream_id);
                    self.pending_uni_types.remove(stream_id);
                }),
                TransportEvent::UniStreamData { stream_id, data, fin } => {
                    let r = self.handle_uni_data(transport, stream_id, data, fin, &mut on_event);
                    let flush_res = self.flush_decoder_out(transport);
                    r.and(flush_res)
                }
                TransportEvent::BidiStreamData { stream_id, data, fin } => {
                    err_stream_id = Some(stream_id);
                    let r = self.handle_bidi_data(stream_id, data, fin, &mut on_event);
                    let flush_res = self.flush_decoder_out(transport);
                    r.and(flush_res)
                }
                TransportEvent::BidiStreamReset { stream_id, error_code } => {
                    self.remove_bidi_stream(stream_id);
                    if let Some(entry) = self.pending_bidi_out.remove(stream_id) {
                        if entry.in_prio_queue {
                            self.remove_prio(stream_id, entry.queued_urgency as usize);
                        }
                    }
                    let ev = self.conn.on_stream_reset(stream_id, error_code);
                    on_event(ev, &self.conn);
                    self.flush_decoder_out(transport)
                }
                TransportEvent::Datagram { data } => self.conn.feed_datagram(data).map(|ev| on_event(ev, &self.conn)),
                TransportEvent::HandshakeAlpn { alpn } => self.conn.lifecycle_mut().on_handshake_alpn(alpn),
                TransportEvent::HandshakeConfirmed => self.conn.lifecycle_mut().confirm_handshake(),
                TransportEvent::AddressValidated => {
                    self.conn.lifecycle_mut().validate_address();
                    Ok(())
                }
                TransportEvent::ZeroRttPacket { header } => self.conn.lifecycle_mut().on_zero_rtt_packet(&header),
                TransportEvent::ConnectionClose { frame } => {
                    self.conn.lifecycle_mut().on_connection_close(&frame);
                    Ok(())
                }
                TransportEvent::StatelessReset => {
                    self.conn.lifecycle_mut().on_stateless_reset();
                    Ok(())
                }
            };
            if let Err(e) = res {
                if let Some(sid) = err_stream_id.filter(|_| e.is_stream_error()) {
                    self.isolate_bidi_stream_error(transport, sid, e);
                } else if e.is_connection_error() && e != H3Error::ConnectionClosed {
                    let _ = transport.close_connection(e.h3_error_code(), &[]);
                }
                return Err(e);
            }
            Ok(())
        }

        /// Sends `STOP_SENDING` for a non-critical peer unidirectional stream and releases its tracked slot.
        pub fn stop_sending_uni_stream<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, error_code: H3ErrorCode) -> Result<(), H3Error> {
            self.conn.close_uni_stream(stream_id)?;
            self.unknown_uni_streams.remove(stream_id);
            self.pending_uni_types.remove(stream_id);
            transport.stop_sending(stream_id, error_code).map_err(|_| H3Error::ConnectionClosed)
        }

        /// Opens the local HTTP/3 Control unidirectional stream (`stream_id`) and sends the initial `SETTINGS` frame.
        pub fn open_local_control_stream<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64) -> Result<usize, H3Error> {
            self.tx_wire_buf.clear();
            self.conn.encode_local_control_stream(&mut self.tx_wire_buf)?;
            self.local_control_stream_id = Some(stream_id);
            let max_buf = self.max_frame_buf();
            Self::send_or_queue_uni(transport, stream_id, &mut self.pending_control_out, &self.tx_wire_buf, max_buf)
        }

        fn send_control_frame<T: QuicTransport, F: FnOnce(&mut H3Connection, &mut Vec<u8>) -> Result<usize, H3Error>>(&mut self, transport: &mut T, encode: F) -> Result<usize, H3Error> {
            let ctrl_id = self.local_control_stream_id.ok_or(H3Error::IdError)?;
            self.tx_wire_buf.clear();
            encode(&mut self.conn, &mut self.tx_wire_buf)?;
            let max_buf = self.max_frame_buf();
            Self::send_or_queue_uni(transport, ctrl_id, &mut self.pending_control_out, &self.tx_wire_buf, max_buf)
        }

        /// Sends a graceful `GOAWAY` frame on the local Control stream, enforcing monotonic IDs.
        pub fn send_goaway<T: QuicTransport>(&mut self, transport: &mut T, id: u64) -> Result<usize, H3Error> {
            self.send_control_frame(transport, |c, buf| c.encode_goaway(id, buf))
        }

        /// Sends RFC 9114 §5.2 Phase-1 graceful `GOAWAY` on the local Control stream.
        pub fn send_graceful_goaway_initial<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> {
            self.send_control_frame(transport, |c, buf| c.encode_graceful_goaway_initial(buf))
        }

        /// Sends RFC 9114 §5.2 Phase-2 graceful `GOAWAY` on the local Control stream.
        pub fn send_graceful_goaway_final<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> {
            self.send_control_frame(transport, |c, buf| c.encode_graceful_goaway_final(buf))
        }

        /// Sends an RFC 9218 `PRIORITY_UPDATE` frame on the local Control stream (client role only).
        pub fn send_priority_update<T: QuicTransport>(&mut self, transport: &mut T, is_push: bool, element_id: u64, priority_field_value: &[u8]) -> Result<usize, H3Error> {
            self.send_control_frame(transport, |c, buf| c.encode_priority_update(is_push, element_id, priority_field_value, buf))
        }

        /// Encodes and sends an RFC 9297 HTTP/3 Datagram associated with client-initiated bidirectional `stream_id`.
        pub fn send_datagram<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, payload: &[u8]) -> Result<usize, H3Error> {
            bail_if!(self.conn.lifecycle().is_closed(), H3Error::ConnectionClosed);
            bail_if!(!self.conn.h3_datagram_enabled(), H3Error::SettingsError);
            self.tx_wire_buf.clear();
            encode_h3_datagram(stream_id, payload, &mut self.tx_wire_buf)?;
            transport.send_datagram(&self.tx_wire_buf).map_err(|_| H3Error::ConnectionClosed)
        }

        fn prepare_qpack_encoder_stream(&mut self) -> Option<u64> {
            let enc_id = self.local_qpack_encoder_stream_id?;
            self.tx_enc_buf.clear();
            if !self.local_qpack_encoder_opened {
                let _ = UniStreamType::QpackEncoder.encode(&mut self.tx_enc_buf);
            }
            let peer_cap = usize::try_from(self.conn.peer_settings().qpack_max_table_capacity).unwrap_or(usize::MAX);
            let cap = peer_cap.min(self.conn.config().qpack_max_table_capacity);
            if cap > 0 && self.conn.encoder().dynamic_table().max_capacity() == 0 {
                self.conn.encoder_mut().set_max_table_capacity(cap, None);
            }
            Some(enc_id)
        }

        fn flush_qpack_encoder_stream<T: QuicTransport>(&mut self, transport: &mut T, enc_id: Option<u64>) -> Result<(), H3Error> {
            let Some(id) = enc_id else { return Ok(()) };
            let header_only = !self.local_qpack_encoder_opened && self.tx_enc_buf.len() <= 1;
            if self.tx_enc_buf.is_empty() || header_only {
                return Ok(());
            }
            let max_buf = self.max_qpack_buf();
            Self::send_or_queue_uni(transport, id, &mut self.pending_encoder_out, &self.tx_enc_buf, max_buf)?;
            self.local_qpack_encoder_opened = true;
            Ok(())
        }

        fn send_headers_inner<T: QuicTransport, F: FnOnce(&mut H3Connection, &mut Vec<u8>, Option<&mut Vec<u8>>) -> Result<usize, H3Error>>(
            &mut self, transport: &mut T, stream_id: u64, body: Option<&[u8]>, fin: bool, encode: F,
        ) -> Result<usize, H3Error> {
            let enc_id = self.prepare_qpack_encoder_stream();
            self.tx_wire_buf.clear();
            let enc_out = enc_id.map(|_| &mut self.tx_enc_buf);
            encode(&mut self.conn, &mut self.tx_wire_buf, enc_out)?;
            if let Some(payload) = body.filter(|p| !p.is_empty()) {
                self.conn.encode_data(payload, &mut self.tx_wire_buf)?;
            }
            self.flush_qpack_encoder_stream(transport, enc_id)?;
            let wire = core::mem::take(&mut self.tx_wire_buf);
            let res = self.send_or_queue_bidi(transport, stream_id, &wire, fin, false);
            self.tx_wire_buf = wire;
            res
        }

        /// Encodes and sends a `HEADERS` frame on bidirectional `stream_id`.
        pub fn send_headers<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8])], fin: bool) -> Result<usize, H3Error> {
            self.send_headers_inner(transport, stream_id, None, fin, |c, w, e| c.encode_headers(stream_id, headers, w, e))
        }

        /// Encodes and sends a `HEADERS` frame on bidirectional `stream_id` with per-header [`IndexingMode`] controls.
        pub fn send_headers_with_modes<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], fin: bool) -> Result<usize, H3Error> {
            self.send_headers_inner(transport, stream_id, None, fin, |c, w, e| c.encode_headers_with_modes(stream_id, headers, w, e))
        }

        /// Encodes an HTTP/3 request (`HEADERS` frame plus optional `DATA` frame) and sends it on `stream_id` (client role only).
        pub fn send_request<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> {
            bail_if!(self.conn.role() != H3Role::Client, H3Error::FrameUnexpected);
            self.send_headers_inner(transport, stream_id, body, fin, |c, w, e| c.encode_headers(stream_id, headers, w, e))
        }

        /// Encodes an HTTP/3 request with per-header [`IndexingMode`] controls and sends it on `stream_id` (client role only).
        pub fn send_request_with_modes<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> {
            bail_if!(self.conn.role() != H3Role::Client, H3Error::FrameUnexpected);
            self.send_headers_inner(transport, stream_id, body, fin, |c, w, e| c.encode_headers_with_modes(stream_id, headers, w, e))
        }

        /// Encodes an HTTP/3 response (`HEADERS` frame plus optional `DATA` frame) and sends it on `stream_id` (server role only).
        pub fn send_response<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> {
            bail_if!(self.conn.role() != H3Role::Server, H3Error::FrameUnexpected);
            self.send_headers_inner(transport, stream_id, body, fin, |c, w, e| c.encode_trailers(stream_id, headers, w, e))
        }

        /// Encodes an HTTP/3 response with per-header [`IndexingMode`] controls and sends it on `stream_id` (server role only).
        pub fn send_response_with_modes<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> {
            bail_if!(self.conn.role() != H3Role::Server, H3Error::FrameUnexpected);
            self.send_headers_inner(transport, stream_id, body, fin, |c, w, e| c.encode_trailers_with_modes(stream_id, headers, w, e))
        }

        /// Sends a streaming `DATA` frame chunk on `stream_id` (or empty `FIN` if `payload` is empty and `fin == true`).
        pub fn send_data<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, payload: &[u8], fin: bool) -> Result<usize, H3Error> {
            bail_if!(self.conn.lifecycle().is_closed(), H3Error::ConnectionClosed);
            bail_if!((stream_id & 0x03) != 0x00, H3Error::IdError);
            if payload.is_empty() {
                return self.send_or_queue_bidi(transport, stream_id, &[], fin, false);
            }
            self.tx_wire_buf.clear();
            self.conn.encode_data(payload, &mut self.tx_wire_buf)?;
            let wire = core::mem::take(&mut self.tx_wire_buf);
            let res = self.send_or_queue_bidi(transport, stream_id, &wire, fin, true);
            self.tx_wire_buf = wire;
            res
        }

        /// Sends a trailing `HEADERS` frame on `stream_id` with `FIN = true`.
        pub fn send_trailers<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, trailers: &[(&[u8], &[u8])]) -> Result<usize, H3Error> {
            self.send_headers_inner(transport, stream_id, None, true, |c, w, e| c.encode_trailers(stream_id, trailers, w, e))
        }

        /// Sends a trailing `HEADERS` frame on `stream_id` with per-header [`IndexingMode`] controls and `FIN = true`.
        pub fn send_trailers_with_modes<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, trailers: &[(&[u8], &[u8], IndexingMode)]) -> Result<usize, H3Error> {
            self.send_headers_inner(transport, stream_id, None, true, |c, w, e| c.encode_trailers_with_modes(stream_id, trailers, w, e))
        }

        /// Resets `stream_id` locally and notifies `transport` with `error_code`, flushing any QPACK cancellation.
        pub fn reset_stream<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, error_code: H3ErrorCode) -> Result<(), H3Error> {
            self.reset_bidi_stream(stream_id);
            self.flush_decoder_out(transport)?;
            transport.reset_stream(stream_id, error_code).map_err(|_| H3Error::ConnectionClosed)
        }
    }

    /// Minimal [`QuicTransport`] adapter wrapping a mutable [`tokio_quiche::quic::QuicheConnection`]
    /// with O(1) stream dispatch.
    #[cfg(feature = "tokio-quiche")]
    pub struct TokioQuicheTransport<'a> {
        conn: &'a mut tokio_quiche::quic::QuicheConnection,
    }

    #[cfg(feature = "tokio-quiche")]
    impl<'a> TokioQuicheTransport<'a> {
        /// Wraps a mutable `tokio-quiche` connection handle.
        #[inline]
        pub fn new(conn: &'a mut tokio_quiche::quic::QuicheConnection) -> Self {
            Self { conn }
        }

        /// Returns a shared reference to the underlying `tokio-quiche` connection.
        #[inline]
        pub fn connection(&self) -> &tokio_quiche::quic::QuicheConnection {
            self.conn
        }

        /// Returns a mutable reference to the underlying `tokio-quiche` connection.
        #[inline]
        pub fn connection_mut(&mut self) -> &mut tokio_quiche::quic::QuicheConnection {
            self.conn
        }

        /// Drains all currently readable QUIC streams into `driver` using `scratch`,
        /// dispatching unidirectional vs. bidirectional streams in O(1) via RFC 9000 §2.1 stream-ID bits.
        pub fn poll_readable<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, driver: &mut H3TransportDriver, scratch: &mut [u8], mut on_event: F) -> Result<(), H3Error> {
            bail_if!(scratch.is_empty(), H3Error::BufferTooSmall);
            for stream_id in self.conn.readable() {
                let is_uni = (stream_id & 0x02) != 0;
                loop {
                    match self.conn.stream_recv(stream_id, scratch) {
                        Ok((len, fin)) => {
                            let ev = if is_uni { TransportEvent::UniStreamData { stream_id, data: &scratch[..len], fin } } else { TransportEvent::BidiStreamData { stream_id, data: &scratch[..len], fin } };
                            driver.process_event(self, ev, &mut on_event)?;
                            if fin {
                                break;
                            }
                        }
                        Err(tokio_quiche::quiche::Error::Done) => break,
                        Err(tokio_quiche::quiche::Error::StreamReset(code)) => {
                            let ev = if is_uni { TransportEvent::UniStreamClosed { stream_id } } else { TransportEvent::BidiStreamReset { stream_id, error_code: H3ErrorCode::from_u64(code) } };
                            driver.process_event(self, ev, &mut on_event)?;
                            break;
                        }
                        Err(_) => return Err(H3Error::ConnectionClosed),
                    }
                }
            }
            Ok(())
        }
    }

    #[cfg(feature = "tokio-quiche")]
    impl QuicTransport for TokioQuicheTransport<'_> {
        type Error = tokio_quiche::quiche::Error;

        #[inline]
        fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, Self::Error> {
            match self.conn.stream_send(stream_id, data, false) {
                Ok(n) => Ok(n),
                Err(tokio_quiche::quiche::Error::Done) => Ok(0),
                Err(e) => Err(e),
            }
        }

        #[inline]
        fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error> {
            match self.conn.stream_send(stream_id, data, fin) {
                Ok(n) => Ok(n),
                Err(tokio_quiche::quiche::Error::Done) => Ok(0),
                Err(e) => Err(e),
            }
        }

        #[inline]
        fn close_connection(&mut self, error_code: H3ErrorCode, reason: &[u8]) -> Result<(), Self::Error> {
            match self.conn.close(true, error_code.as_u64(), reason) {
                Ok(()) | Err(tokio_quiche::quiche::Error::Done) => Ok(()),
                Err(e) => Err(e),
            }
        }

        #[inline]
        fn reset_stream(&mut self, stream_id: u64, error_code: H3ErrorCode) -> Result<(), Self::Error> {
            match self.conn.stream_shutdown(stream_id, tokio_quiche::quiche::Shutdown::Write, error_code.as_u64()) {
                Ok(()) | Err(tokio_quiche::quiche::Error::Done) => Ok(()),
                Err(e) => Err(e),
            }
        }

        #[inline]
        fn stop_sending(&mut self, stream_id: u64, error_code: H3ErrorCode) -> Result<(), Self::Error> {
            match self.conn.stream_shutdown(stream_id, tokio_quiche::quiche::Shutdown::Read, error_code.as_u64()) {
                Ok(()) | Err(tokio_quiche::quiche::Error::Done) => Ok(()),
                Err(e) => Err(e),
            }
        }

        #[inline]
        fn send_datagram(&mut self, data: &[u8]) -> Result<usize, Self::Error> {
            match self.conn.dgram_send(data) {
                Ok(()) => Ok(data.len()),
                Err(tokio_quiche::quiche::Error::Done) => Ok(0),
                Err(e) => Err(e),
            }
        }
    }
}
