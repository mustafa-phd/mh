//! RFC 9114 HTTP/3 connection and stream state machine integrating [`QuicLifecycle`],
//! QPACK, `marbhttp-header-secure`, and body-length enforcement for both server and client roles.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use marbhttp_header_secure::binary_http::BodyTracker;
use marbhttp_header_secure::SecureConfig;

use crate::error::{H3Error, H3ErrorCode};
use crate::frame::{decode_h3_datagram, encode_h3_frame, encode_h3_settings, parse_h3_frame, H3Frame, H3Setting, H3SettingId, H3SettingsIter, UniStreamType};
use crate::qpack::{decode_decoder_instruction, encode_decoder_instruction, IndexingMode, QpackDecodeStatus, QpackDecoder, QpackDecoderInstruction, QpackEncoder, QpackScratch, DEFAULT_QPACK_TABLE_CAPACITY};
use crate::quic::{EncryptionLevel, QuicLifecycle, ZeroRttPolicy};
use crate::validate::{validate_h3_request, validate_h3_response, validate_h3_trailers, Framing, H3RequestHead, H3ResponseHead, RequestMethod};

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

/// RFC 9114 HTTP/3 connection engine (server or client) integrating [`QuicLifecycle`],
/// QPACK, `marbhttp-header-secure`, and `content-length` / `max_body` enforcement.
#[derive(Clone, Debug)]
pub struct H3Connection {
    config: H3Config,
    lifecycle: QuicLifecycle,
    qpack: QpackDecoder,
    encoder: QpackEncoder,
    scratch: QpackScratch,
    enc_scratch: Vec<u8>,
    decoder_stream_out: Vec<u8>,
    control_stream_id: Option<u64>,
    qpack_encoder_stream_id: Option<u64>,
    qpack_decoder_stream_id: Option<u64>,
    remote_settings_received: bool,
    peer_settings: PeerSettings,
    peer_goaway_id: Option<u64>,
    local_goaway_id: Option<u64>,
    fast_stream: Option<(u64, RequestStreamState)>,
    streams: BTreeMap<u64, RequestStreamState>,
    request_methods: BTreeMap<u64, RequestMethod>,
    blocked_meta: BTreeMap<u64, VecDeque<BlockedStreamMeta>>,
}

impl_default! { H3Connection => Self::new(H3Config::new()); }

impl H3Connection {
    fn with_lifecycle(config: H3Config, lifecycle: QuicLifecycle) -> Self {
        Self {
            qpack: QpackDecoder::new(config.qpack_max_table_capacity, config.qpack_blocked_streams),
            encoder: QpackEncoder::new(0, true),
            scratch: QpackScratch::new(),
            enc_scratch: Vec::new(),
            decoder_stream_out: Vec::new(),
            lifecycle,
            config,
            control_stream_id: None,
            qpack_encoder_stream_id: None,
            qpack_decoder_stream_id: None,
            remote_settings_received: false,
            peer_settings: PeerSettings::default(),
            peer_goaway_id: None,
            local_goaway_id: None,
            fast_stream: None,
            streams: BTreeMap::new(),
            request_methods: BTreeMap::new(),
            blocked_meta: BTreeMap::new(),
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
    }
    pub_getters! {
        "Returns the number of currently active bidirectional request streams." => pub fn active_stream_count(&self) -> usize { self.streams.len() + usize::from(self.fast_stream.is_some()) };
        "Returns `true` if `stream_id` is currently tracked as an active bidirectional stream." => pub fn has_active_stream(&self, stream_id: u64) -> bool { self.get_stream(stream_id).is_some() };
        "Returns `true` if `stream_id` currently has a QPACK-blocked header block." => pub fn is_stream_blocked(&self, stream_id: u64) -> bool { self.qpack.is_stream_blocked(stream_id) };
        "Encodes a `DATA` frame carrying `payload` into `out`." => pub fn encode_data(&self, payload: &[u8], out: &mut Vec<u8>) -> Result<usize, H3Error> { self.ensure_open()?; encode_h3_frame(&H3Frame::Data { payload }, out) };
        "Encodes an RFC 9218 `PRIORITY_UPDATE` frame for a request or push stream into `out`." => pub fn encode_priority_update(&self, is_push: bool, element_id: u64, priority_field_value: &[u8], out: &mut Vec<u8>) -> Result<usize, H3Error> {
            self.ensure_open()?;
            bail_if!(!is_push && (element_id & 0x03) != 0, H3Error::IdError);
            let frame = if is_push { H3Frame::PriorityUpdatePush { element_id, priority_field_value } } else { H3Frame::PriorityUpdateRequest { element_id, priority_field_value } };
            encode_h3_frame(&frame, out)
        };
        "Notifies the connection that a peer unidirectional stream was closed or reset, returning [`H3Error::ClosedCriticalStream`] for critical streams." => pub fn close_uni_stream(&self, stream_id: u64) -> Result<(), H3Error> { bail_if!([self.control_stream_id, self.qpack_encoder_stream_id, self.qpack_decoder_stream_id].contains(&Some(stream_id)), H3Error::ClosedCriticalStream); Ok(()) };
        "Internal closed check." => fn ensure_open(&self) -> Result<(), H3Error> { if self.lifecycle.is_closed() { Err(H3Error::ConnectionClosed) } else { Ok(()) } };
        "Internal stream lookup." => fn get_stream(&self, id: u64) -> Option<&RequestStreamState> { self.fast_stream.as_ref().filter(|(fid, _)| *fid == id).map(|(_, st)| st).or_else(|| self.streams.get(&id)) };
    }
    /// Decodes an incoming RFC 9297 HTTP/3 Datagram, returning [`H3Event::Datagram`].
    pub fn feed_datagram<'a>(&self, buf: &'a [u8]) -> Result<H3Event<'a>, H3Error> {
        self.ensure_open()?;
        bail_if!(!self.h3_datagram_enabled(), H3Error::SettingsError);
        let (stream_id, payload) = decode_h3_datagram(buf)?;
        Ok(H3Event::Datagram { stream_id, payload })
    }
    pub_getters! {
        "Returns a mutable reference to the [`QuicLifecycle`] state machine." => pub fn lifecycle_mut(&mut self) -> &mut QuicLifecycle { &mut self.lifecycle };
        "Returns a mutable reference to the [`QpackEncoder`]." => pub fn encoder_mut(&mut self) -> &mut QpackEncoder { &mut self.encoder };
        "Registers the originating [`RequestMethod`] for client-role response framing (e.g. `HEAD` or `CONNECT`)." => pub fn register_request_method(&mut self, stream_id: u64, method: RequestMethod) { if method != RequestMethod::Other { self.request_methods.insert(stream_id, method); } };
        "Returns queued outgoing QPACK decoder stream instruction bytes (e.g. `SectionAck`)." => pub fn take_decoder_stream_bytes(&mut self) -> Vec<u8> { core::mem::take(&mut self.decoder_stream_out) };
        "Encodes a trailing `HEADERS` frame for `stream_id` into `out`." => pub fn encode_trailers(&mut self, stream_id: u64, trailers: &[(&[u8], &[u8])], out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> { self.encode_headers_frame(stream_id, trailers, out, encoder_stream_out) };
        "Encodes a trailing `HEADERS` frame for `stream_id` with per-header [`IndexingMode`] controls." => pub fn encode_trailers_with_modes(&mut self, stream_id: u64, trailers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> { self.encode_headers_frame_with_modes(stream_id, trailers, out, encoder_stream_out) };
        "Encodes a `HEADERS` frame for `stream_id` into `out` (enforcing peer `GOAWAY` and RFC 9220 `:protocol` gating for client requests)." => pub fn encode_headers(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            self.check_client_request_headers(stream_id, headers.iter().copied())?;
            self.encode_headers_frame(stream_id, headers, out, encoder_stream_out)
        };
        "Encodes a `HEADERS` frame for `stream_id` with per-header [`IndexingMode`] controls." => pub fn encode_headers_with_modes(&mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            self.check_client_request_headers(stream_id, headers.iter().map(|&(k, v, _)| (k, v)))?;
            self.encode_headers_frame_with_modes(stream_id, headers, out, encoder_stream_out)
        };
        "Records and encodes a graceful `GOAWAY` frame for the local Control stream, enforcing monotonic non-increasing IDs." => pub fn encode_goaway(&mut self, id: u64, out: &mut Vec<u8>) -> Result<usize, H3Error> {
            self.ensure_open()?;
            bail_if!((self.config.role == H3Role::Server && (id & 0x03) != 0) || self.local_goaway_id.is_some_and(|prev| id > prev), H3Error::IdError);
            self.local_goaway_id = Some(id);
            encode_h3_frame(&H3Frame::GoAway { id }, out)
        };
        "Feeds QPACK encoder stream bytes (`0x02`) into the internal [`QpackDecoder`]. Call [`Self::poll_unblocked`] afterwards to drain any streams unblocked by new inserts." => pub fn feed_qpack_encoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> { self.ensure_open()?; self.qpack.feed_encoder_stream(buf) };
        "Signals stream `FIN` on a bidirectional stream without an accompanying frame payload." => pub fn finish_request_stream(&mut self, stream_id: u64) -> Result<(), H3Error> { if let Some(entry) = self.remove_stream(stream_id) { bail_if!(entry.awaiting_final_response, H3Error::FrameUnexpected); entry.body.finish()?; } Ok(()) };
        "Processes a peer stream reset (`RESET_STREAM` / `STOP_SENDING`), releasing stream & QPACK blocked state and returning [`H3Event::StreamReset`]." => pub fn on_stream_reset(&mut self, stream_id: u64, error_code: H3ErrorCode) -> H3Event<'static> { self.reset_request_stream(stream_id); H3Event::StreamReset { stream_id, error_code } };
        "Releases state for a reset or aborted bidirectional stream without checking `content-length`, emitting a QPACK `StreamCancellation` if the stream was blocked." => pub fn reset_request_stream(&mut self, stream_id: u64) { self.remove_stream(stream_id); self.blocked_meta.remove(&stream_id); if self.qpack.cancel_stream(stream_id) { encode_decoder_instruction(QpackDecoderInstruction::StreamCancellation(stream_id), &mut self.decoder_stream_out); } };
        "Internal headers frame encoder." => fn encode_headers_frame(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            self.ensure_open()?;
            bail_if!((stream_id & 0x03) != 0x00, H3Error::IdError);
            self.enc_scratch.clear();
            self.encoder.encode_field_section_for_stream(stream_id, headers, &mut self.enc_scratch, encoder_stream_out);
            encode_h3_frame(&H3Frame::Headers { encoded_field_section: &self.enc_scratch }, out)
        };
        "Internal headers frame encoder with per-header modes." => fn encode_headers_frame_with_modes(&mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            self.ensure_open()?;
            bail_if!((stream_id & 0x03) != 0x00, H3Error::IdError);
            self.enc_scratch.clear();
            self.encoder.encode_field_section_for_stream_with_modes(stream_id, headers, &mut self.enc_scratch, encoder_stream_out);
            encode_h3_frame(&H3Frame::Headers { encoded_field_section: &self.enc_scratch }, out)
        };
        "Internal mutable stream lookup." => fn get_stream_mut(&mut self, id: u64) -> Option<&mut RequestStreamState> { match self.fast_stream { Some((fid, ref mut st)) if fid == id => Some(st), _ => self.streams.get_mut(&id) } };
        "Internal stream insertion." => fn insert_stream(&mut self, id: u64, state: RequestStreamState) { if self.fast_stream.is_none() { self.fast_stream = Some((id, state)); } else { self.streams.insert(id, state); } };
        "Internal stream removal." => fn remove_stream(&mut self, id: u64) -> Option<RequestStreamState> { self.request_methods.remove(&id); if self.fast_stream.as_ref().is_some_and(|(fid, _)| *fid == id) { self.fast_stream.take().map(|(_, st)| st) } else { self.streams.remove(&id) } };
    }

    fn check_client_request_headers<'a, I: Iterator<Item = (&'a [u8], &'a [u8])>>(&mut self, stream_id: u64, headers: I) -> Result<(), H3Error> {
        if self.config.role != H3Role::Client {
            return Ok(());
        }
        bail_if!(self.peer_goaway_id.is_some_and(|gid| stream_id >= gid), H3Error::IdError);
        let mut method = RequestMethod::Other;
        for (k, v) in headers {
            if k == b":protocol" && !self.peer_settings.enable_connect_protocol {
                return Err(H3Error::InvalidPseudoHeader);
            }
            if k == b":method" {
                method = RequestMethod::from_bytes(v);
            }
        }
        self.register_request_method(stream_id, method);
        Ok(())
    }

    /// Encodes the local HTTP/3 Control unidirectional stream preamble (`0x00`) and initial `SETTINGS` frame into `out`.
    pub fn encode_local_control_stream(&self, out: &mut Vec<u8>) -> Result<usize, H3Error> {
        self.ensure_open()?;
        let start = out.len();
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
        Ok(out.len() - start)
    }

    /// Registers a peer-initiated unidirectional stream by decoding its stream type VarInt,
    /// rejecting duplicate critical streams with [`H3Error::DuplicateCriticalStream`].
    pub fn open_uni_stream(&mut self, stream_id: u64, buf: &[u8]) -> Result<(UniStreamType, usize), H3Error> {
        self.ensure_open()?;
        bail_if!((stream_id & 0x03) != if self.config.role == H3Role::Server { 0x02 } else { 0x03 }, H3Error::IdError);
        let (stream_type, consumed) = UniStreamType::decode(buf)?;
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

    /// Processes a single HTTP/3 frame from the peer's Control stream (`0x00`), enforcing RFC 9114 §6.2.1.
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
            H3Frame::MaxPushId { push_id } => H3Event::MaxPushId { push_id },
            H3Frame::PriorityUpdateRequest { element_id, priority_field_value } => {
                bail_if!((element_id & 0x03) != 0, H3Error::IdError);
                H3Event::PriorityUpdate { is_push: false, element_id, priority_field_value }
            }
            H3Frame::PriorityUpdatePush { element_id, priority_field_value } => H3Event::PriorityUpdate { is_push: true, element_id, priority_field_value },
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
        Ok(out)
    }

    /// Drains the next QPACK-unblocked stream header block (if any), validating it and returning its [`H3Event`].
    pub fn poll_unblocked(&mut self) -> Option<Result<H3Event<'static>, H3Error>> {
        let (stream_id, ric) = match self.qpack.pop_unblocked(&mut self.scratch)? {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        let meta = if let Some(q) = self.blocked_meta.get_mut(&stream_id) {
            let m = q.pop_front();
            if q.is_empty() {
                self.blocked_meta.remove(&stream_id);
            }
            m
        } else {
            None
        }
        .unwrap_or(BlockedStreamMeta { fin: false, level: self.lifecycle.level(), is_trailers: false });
        Some(self.finalize_decoded_headers(stream_id, ric, meta.fin, meta.level, meta.is_trailers))
    }

    /// Feeds QPACK decoder stream bytes (`0x03`), updating [`QpackEncoder`] KRC/references when tracked,
    /// or validating instruction syntax otherwise.
    pub fn feed_qpack_decoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> {
        self.ensure_open()?;
        if self.encoder.has_tracked_sections() || self.encoder.dynamic_table().insert_count() > 0 {
            return self.encoder.feed_decoder_stream(buf);
        }
        let mut pos = 0;
        while pos < buf.len() {
            match decode_decoder_instruction(&buf[pos..]) {
                Ok((_, n)) => pos += n,
                Err(H3Error::Incomplete) => break,
                Err(H3Error::QpackIntegerOverflow) => return Err(H3Error::QpackDecoderStreamError),
                Err(e) => return Err(e),
            }
        }
        Ok(pos)
    }

    /// Processes a single HTTP/3 frame from a client-initiated bidirectional stream (`stream_id % 4 == 0`).
    /// For [`H3Role::Server`] this decodes requests; for [`H3Role::Client`] this decodes 1xx/final responses.
    #[inline]
    pub fn feed_request_frame<'a>(&mut self, stream_id: u64, buf: &'a [u8], fin: bool) -> Result<(H3Event<'a>, usize), H3Error> {
        self.ensure_open()?;
        bail_if!((stream_id & 0x03) != 0x00, H3Error::IdError);
        let level = self.lifecycle.level();
        bail_if!(!matches!(level, EncryptionLevel::ZeroRtt | EncryptionLevel::OneRtt), H3Error::InvalidEncryptionState);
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
        let level = self.lifecycle.level();
        bail_if!(!matches!(level, EncryptionLevel::ZeroRtt | EncryptionLevel::OneRtt), H3Error::InvalidEncryptionState);
        self.handle_request_data(stream_id, data, fin)?;
        Ok(H3Event::Data { stream_id, data, fin })
    }

    /// Client-role alias for [`Self::feed_request_frame`] to process incoming response `HEADERS`/`DATA`/trailers frames.
    #[inline]
    pub fn feed_response_frame<'a>(&mut self, stream_id: u64, buf: &'a [u8], fin: bool) -> Result<(H3Event<'a>, usize), H3Error> {
        self.feed_request_frame(stream_id, buf, fin)
    }

    #[inline]
    fn handle_request_headers<'a>(&mut self, stream_id: u64, encoded_field_section: &[u8], fin: bool, level: EncryptionLevel) -> Result<H3Event<'a>, H3Error> {
        let is_trailers = if let Some(entry) = self.get_stream(stream_id) {
            if entry.trailers_received {
                self.remove_stream(stream_id);
                return Err(H3Error::FrameUnexpected);
            }
            !entry.awaiting_final_response
        } else {
            bail_if!(self.config.role == H3Role::Server && level == EncryptionLevel::ZeroRtt && self.lifecycle.zero_rtt_policy() == ZeroRttPolicy::Disabled, H3Error::ZeroRttReplayRejected);
            bail_if!(self.config.role == H3Role::Server && self.local_goaway_id.is_some_and(|gid| stream_id >= gid), H3Error::IdError);
            bail_if!(self.active_stream_count() >= self.config.max_concurrent_streams as usize, H3Error::MaxConcurrentStreamsExceeded);
            false
        };
        let status = if self.config.qpack_blocked_streams == 0 {
            self.qpack.decode_field_section(encoded_field_section, &mut self.scratch, self.config.max_field_section_size).map(QpackDecodeStatus::Decoded)
        } else {
            self.qpack.decode_field_section_or_block(stream_id, encoded_field_section, &mut self.scratch, self.config.max_field_section_size)
        };
        let ric = match status {
            Ok(QpackDecodeStatus::Decoded(ric)) => ric,
            Ok(QpackDecodeStatus::Blocked { .. }) => {
                self.blocked_meta.entry(stream_id).or_default().push_back(BlockedStreamMeta { fin, level, is_trailers });
                return Ok(H3Event::HeadersBlocked { stream_id });
            }
            Err(e) => {
                if is_trailers {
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
            encode_decoder_instruction(QpackDecoderInstruction::SectionAck(stream_id), &mut self.decoder_stream_out);
        }
        if is_trailers {
            let res = validate_h3_trailers(&self.scratch, &self.config.header_security).and_then(|()| {
                if let Some(entry) = self.get_stream_mut(stream_id) {
                    entry.body.finish()?;
                    entry.trailers_received = true;
                }
                Ok(())
            });
            if res.is_err() || fin {
                self.remove_stream(stream_id);
            }
            res?;
            return Ok(H3Event::Trailers { stream_id });
        }
        if self.config.role == H3Role::Client {
            let head = validate_h3_response(&self.scratch, &self.config.header_security)?;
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
            let req_method = self.request_methods.get(&stream_id).copied().unwrap_or(RequestMethod::Other);
            let expected_len = match head.framing(req_method) {
                Framing::NoBody => Some(0),
                Framing::ContentLength(cl) => Some(cl),
                Framing::StreamDelimited => None,
            };
            let body = BodyTracker::new(expected_len, self.config.max_body)?;
            if fin {
                self.remove_stream(stream_id);
                body.finish()?;
            } else if let Some(entry) = self.get_stream_mut(stream_id) {
                (entry.body, entry.trailers_received, entry.awaiting_final_response) = (body, false, false);
            } else {
                self.insert_stream(stream_id, RequestStreamState { body, trailers_received: false, awaiting_final_response: false });
            }
            return Ok(H3Event::Response { stream_id, head, fin });
        }
        let head = if self.config.header_security.allow_extended_connect == self.config.enable_connect_protocol {
            validate_h3_request(&self.scratch, &self.config.header_security)?
        } else {
            validate_h3_request(&self.scratch, &self.config.header_security.with_allow_extended_connect(self.config.enable_connect_protocol))?
        };
        self.lifecycle.check_method_allowed_at_level(level, head.method(&self.scratch))?;
        let body = BodyTracker::new(head.content_length, self.config.max_body)?;
        if fin {
            body.finish()?;
        } else {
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
