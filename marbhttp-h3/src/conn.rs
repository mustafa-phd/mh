//! RFC 9114 HTTP/3 connection and stream state machine integrating [`QuicLifecycle`],
//! QPACK, `marbhttp-header-secure`, and body-length enforcement.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use marbhttp_header_secure::SecureConfig;

use crate::error::H3Error;
use crate::frame::{parse_h3_frame, H3Frame, H3SettingId, H3SettingsIter, UniStreamType};
use crate::qpack::{decode_decoder_instruction, encode_decoder_instruction, QpackDecoder, QpackDecoderInstruction, QpackScratch, DEFAULT_QPACK_TABLE_CAPACITY};
use crate::quic::{EncryptionLevel, QuicLifecycle, ZeroRttPolicy};
use crate::validate::{validate_h3_request, validate_h3_trailers, H3RequestHead};

macro_rules! define_h3_config {
    ($($field:ident: $ty:ty = $default:expr, $setter:ident, $doc:literal;)*) => {
        /// Security-hardened configuration for an [`H3Connection`].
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
    max_field_section_size: usize = 65_536, with_max_field_section_size, "Maximum decoded HTTP/3 field section size (`SETTINGS_MAX_FIELD_SECTION_SIZE`, default `65_536`).";
    qpack_max_table_capacity: usize = DEFAULT_QPACK_TABLE_CAPACITY, with_qpack_max_table_capacity, "Maximum QPACK dynamic table capacity (`SETTINGS_QPACK_MAX_TABLE_CAPACITY`, default `4096`).";
    qpack_blocked_streams: u64 = 0, with_qpack_blocked_streams, "Maximum QPACK blocked streams (`SETTINGS_QPACK_BLOCKED_STREAMS`, default `0` for zero-blocking).";
    max_frame_payload_size: usize = 1_048_576, with_max_frame_payload_size, "Maximum accepted single HTTP/3 frame payload length (default `1_048_576`).";
    max_concurrent_streams: usize = 100, with_max_concurrent_streams, "Maximum concurrent active bidirectional request streams (default `100`).";
    max_uni_streams: usize = 16, with_max_uni_streams, "Maximum concurrent tracked non-critical/pending unidirectional streams (default `16`).";
    zero_rtt_policy: ZeroRttPolicy = ZeroRttPolicy::RejectNonIdempotent, with_zero_rtt_policy, "Replay-safety policy for `0-RTT` early-data HTTP/3 requests (default `RejectNonIdempotent`).";
    header_security: SecureConfig = SecureConfig::new(), with_header_security, "`marbhttp-header-secure` validation policy.";
    max_body: u64 = 16 * 1024 * 1024, with_max_body, "Maximum allowed request body size in bytes across `DATA` frames (default `16 MiB`).";
}

doc_struct! {
    /// Peer-advertised HTTP/3 `SETTINGS` values.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct PeerSettings {
        "Peer `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (`0x01`)." => pub qpack_max_table_capacity: u64,
        "Peer `SETTINGS_MAX_FIELD_SECTION_SIZE` (`0x06`), if advertised." => pub max_field_section_size: Option<u64>,
        "Peer `SETTINGS_QPACK_BLOCKED_STREAMS` (`0x07`)." => pub qpack_blocked_streams: u64,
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
        "Validated HTTP/3 request head decoded from a `HEADERS` frame (spans index into [`H3Connection::header_scratch`])." => RequestHeaders { "QUIC bidirectional stream ID." => stream_id: u64, "Validated HTTP/3 request head." => head: H3RequestHead, "Whether stream carried `FIN`." => fin: bool, "Encryption level (`ZeroRtt` or `OneRtt`)." => level: EncryptionLevel };
        "Validated trailing `HEADERS` block on a bidirectional request stream." => Trailers { "QUIC bidirectional stream ID." => stream_id: u64 };
        "Validated `DATA` frame payload on a bidirectional request stream." => Data { "QUIC bidirectional stream ID." => stream_id: u64, "Payload slice borrowed from wire buffer." => data: &'a [u8], "Whether stream carried `FIN`." => fin: bool };
        "Unknown / GREASE extension frame ignored per RFC 9114 §7.2.8." => Ignored { "Raw frame type identifier." => frame_type: u64, "Stream ID on which the frame arrived." => stream_id: u64 };
    }
}

#[derive(Clone, Copy, Debug)]
struct BodyTracker {
    expected: Option<u64>,
    received: u64,
    max_body: u64,
}

impl BodyTracker {
    #[inline(always)]
    const fn new(expected: Option<u64>, max_body: u64) -> Result<Self, H3Error> {
        match expected {
            Some(cl) if cl > max_body => Err(H3Error::BodyTooLarge),
            _ => Ok(Self { expected, received: 0, max_body }),
        }
    }
    #[inline(always)]
    fn push(&mut self, len: usize) -> Result<(), H3Error> {
        let n = len as u64;
        if let Some(cl) = self.expected {
            bail_if!(n > cl - self.received, H3Error::ContentLengthMismatch);
        } else {
            bail_if!(n > self.max_body - self.received, H3Error::BodyTooLarge);
        }
        self.received += n;
        Ok(())
    }
    #[inline(always)]
    const fn finish(&self) -> Result<(), H3Error> {
        match self.expected {
            Some(cl) if self.received != cl => Err(H3Error::ContentLengthMismatch),
            _ => Ok(()),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct RequestStreamState {
    body: BodyTracker,
    trailers_received: bool,
}

/// Server-side RFC 9114 HTTP/3 connection engine integrating [`QuicLifecycle`],
/// QPACK, `marbhttp-header-secure`, and `content-length` / `max_body` enforcement.
#[derive(Clone, Debug)]
pub struct H3Connection {
    config: H3Config,
    lifecycle: QuicLifecycle,
    qpack: QpackDecoder,
    scratch: QpackScratch,
    decoder_stream_out: Vec<u8>,
    control_stream_id: Option<u64>,
    qpack_encoder_stream_id: Option<u64>,
    qpack_decoder_stream_id: Option<u64>,
    remote_settings_received: bool,
    peer_settings: PeerSettings,
    last_goaway_id: Option<u64>,
    fast_stream: Option<(u64, RequestStreamState)>,
    streams: BTreeMap<u64, RequestStreamState>,
}

impl_default! { H3Connection => Self::new(H3Config::new()); }

impl H3Connection {
    /// Creates a new [`H3Connection`] starting at [`EncryptionLevel::Initial`].
    pub fn new(config: H3Config) -> Self {
        Self {
            qpack: QpackDecoder::new(config.qpack_max_table_capacity, config.qpack_blocked_streams),
            scratch: QpackScratch::new(),
            decoder_stream_out: Vec::new(),
            lifecycle: QuicLifecycle::new(config.zero_rtt_policy),
            config,
            control_stream_id: None,
            qpack_encoder_stream_id: None,
            qpack_decoder_stream_id: None,
            remote_settings_received: false,
            peer_settings: PeerSettings::default(),
            last_goaway_id: None,
            fast_stream: None,
            streams: BTreeMap::new(),
        }
    }

    /// Creates a new [`H3Connection`] whose QUIC handshake is already confirmed at `1-RTT`.
    #[inline(always)]
    pub fn new_established(config: H3Config) -> Self {
        Self {
            qpack: QpackDecoder::new(config.qpack_max_table_capacity, config.qpack_blocked_streams),
            scratch: QpackScratch::new(),
            decoder_stream_out: Vec::new(),
            lifecycle: QuicLifecycle::established(config.zero_rtt_policy),
            config,
            control_stream_id: None,
            qpack_encoder_stream_id: None,
            qpack_decoder_stream_id: None,
            remote_settings_received: false,
            peer_settings: PeerSettings::default(),
            last_goaway_id: None,
            fast_stream: None,
            streams: BTreeMap::new(),
        }
    }

    pub_getters! {
        "Returns the active [`H3Config`]." => pub const fn config(&self) -> &H3Config { &self.config };
        "Returns a shared reference to the [`QuicLifecycle`] state machine." => pub const fn lifecycle(&self) -> &QuicLifecycle { &self.lifecycle };
        "Returns a shared reference to the [`QpackDecoder`]." => pub const fn qpack(&self) -> &QpackDecoder { &self.qpack };
        "Returns the reusable [`QpackScratch`] containing the most recently decoded header block." => pub const fn header_scratch(&self) -> &QpackScratch { &self.scratch };
        "Returns peer-advertised [`PeerSettings`]." => pub const fn peer_settings(&self) -> PeerSettings { self.peer_settings };
        "Returns `true` if the peer's initial `SETTINGS` frame has been received." => pub const fn remote_settings_received(&self) -> bool { self.remote_settings_received };
        "Returns the registered peer Control stream ID, if opened." => pub const fn control_stream_id(&self) -> Option<u64> { self.control_stream_id };
        "Returns the registered peer QPACK encoder stream ID, if opened." => pub const fn qpack_encoder_stream_id(&self) -> Option<u64> { self.qpack_encoder_stream_id };
        "Returns the registered peer QPACK decoder stream ID, if opened." => pub const fn qpack_decoder_stream_id(&self) -> Option<u64> { self.qpack_decoder_stream_id };
    }
    pub_getters! {
        "Returns the number of currently active bidirectional request streams." => pub fn active_stream_count(&self) -> usize { self.streams.len() + usize::from(self.fast_stream.is_some()) };
        "Internal closed check." => fn ensure_open(&self) -> Result<(), H3Error> { if self.lifecycle.is_closed() { Err(H3Error::ConnectionClosed) } else { Ok(()) } };
        "Internal stream lookup." => fn get_stream(&self, id: u64) -> Option<&RequestStreamState> { self.fast_stream.as_ref().filter(|(fid, _)| *fid == id).map(|(_, st)| st).or_else(|| self.streams.get(&id)) };
    }
    pub_getters! {
        "Returns a mutable reference to the [`QuicLifecycle`] state machine." => pub fn lifecycle_mut(&mut self) -> &mut QuicLifecycle { &mut self.lifecycle };
        "Returns queued outgoing QPACK decoder stream instruction bytes (e.g. `SectionAck`)." => pub fn take_decoder_stream_bytes(&mut self) -> Vec<u8> { core::mem::take(&mut self.decoder_stream_out) };
        "Internal mutable stream lookup." => fn get_stream_mut(&mut self, id: u64) -> Option<&mut RequestStreamState> { match self.fast_stream { Some((fid, ref mut st)) if fid == id => Some(st), _ => self.streams.get_mut(&id) } };
        "Internal stream insertion." => fn insert_stream(&mut self, id: u64, state: RequestStreamState) { if self.fast_stream.is_none() { self.fast_stream = Some((id, state)); } else { self.streams.insert(id, state); } };
        "Internal stream removal." => fn remove_stream(&mut self, id: u64) -> Option<RequestStreamState> { if self.fast_stream.as_ref().is_some_and(|(fid, _)| *fid == id) { self.fast_stream.take().map(|(_, st)| st) } else { self.streams.remove(&id) } };
    }

    /// Registers a peer-initiated unidirectional stream by decoding its stream type VarInt,
    /// rejecting duplicate critical streams with [`H3Error::DuplicateCriticalStream`].
    pub fn open_uni_stream(&mut self, stream_id: u64, buf: &[u8]) -> Result<(UniStreamType, usize), H3Error> {
        self.ensure_open()?;
        bail_if!((stream_id & 0x03) != 0x02, H3Error::IdError);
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

    /// Notifies the connection that a peer unidirectional stream was closed or reset,
    /// returning [`H3Error::ClosedCriticalStream`] for critical streams.
    pub fn close_uni_stream(&self, stream_id: u64) -> Result<(), H3Error> {
        bail_if!([self.control_stream_id, self.qpack_encoder_stream_id, self.qpack_decoder_stream_id].contains(&Some(stream_id)), H3Error::ClosedCriticalStream);
        Ok(())
    }

    /// Processes a single HTTP/3 frame from the peer's Control stream (`0x00`), enforcing RFC 9114 §6.2.1.
    pub fn feed_control_frame<'a>(&mut self, buf: &'a [u8]) -> Result<(H3Event<'a>, usize), H3Error> {
        self.ensure_open()?;
        let (frame, consumed) = parse_h3_frame(buf, self.config.max_frame_payload_size)?;
        let control_id = self.control_stream_id.unwrap_or(2);
        if !self.remote_settings_received {
            let H3Frame::Settings { payload } = frame else { return Err(H3Error::MissingSettings) };
            let settings = self.parse_and_apply_settings(payload)?;
            self.remote_settings_received = true;
            return Ok((H3Event::Settings(settings), consumed));
        }
        let event = match frame {
            H3Frame::Settings { .. } | H3Frame::Data { .. } | H3Frame::Headers { .. } | H3Frame::PushPromise { .. } => return Err(H3Error::FrameUnexpected),
            H3Frame::GoAway { id } => {
                bail_if!(self.last_goaway_id.is_some_and(|prev| id > prev), H3Error::IdError);
                self.last_goaway_id = Some(id);
                H3Event::GoAway { id }
            }
            H3Frame::CancelPush { push_id } => H3Event::CancelPush { push_id },
            H3Frame::MaxPushId { push_id } => H3Event::MaxPushId { push_id },
            H3Frame::Unknown { frame_type, .. } => H3Event::Ignored { frame_type, stream_id: control_id },
        };
        Ok((event, consumed))
    }

    fn parse_and_apply_settings(&mut self, payload: &[u8]) -> Result<PeerSettings, H3Error> {
        let (mut seen, mut out, mut unknown_ids) = (0u8, PeerSettings::default(), Vec::new());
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
                H3SettingId::Unknown(raw) => {
                    bail_if!(unknown_ids.contains(&raw), H3Error::SettingsError);
                    unknown_ids.push(raw);
                    0
                }
            };
            bail_if!((seen & bit) != 0, H3Error::SettingsError);
            seen |= bit;
        }
        self.peer_settings = out;
        Ok(out)
    }

    /// Feeds QPACK encoder stream bytes (`0x02`) into the internal [`QpackDecoder`].
    pub fn feed_qpack_encoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> {
        self.ensure_open()?;
        self.qpack.feed_encoder_stream(buf)
    }

    /// Feeds QPACK decoder stream bytes (`0x03`), validating instruction syntax and returning bytes consumed.
    pub fn feed_qpack_decoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> {
        self.ensure_open()?;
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

    /// Processes a single HTTP/3 frame from a client-initiated bidirectional request stream (`stream_id % 4 == 0`).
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
            H3Frame::Settings { .. } | H3Frame::GoAway { .. } | H3Frame::CancelPush { .. } | H3Frame::MaxPushId { .. } | H3Frame::PushPromise { .. } => {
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

    #[inline]
    fn handle_request_headers<'a>(&mut self, stream_id: u64, encoded_field_section: &[u8], fin: bool, level: EncryptionLevel) -> Result<H3Event<'a>, H3Error> {
        let is_trailers = if let Some(entry) = self.get_stream(stream_id) {
            if entry.trailers_received {
                self.remove_stream(stream_id);
                return Err(H3Error::FrameUnexpected);
            }
            true
        } else {
            bail_if!(self.active_stream_count() >= self.config.max_concurrent_streams, H3Error::MaxConcurrentStreamsExceeded);
            false
        };
        let ric = match self.qpack.decode_field_section(encoded_field_section, &mut self.scratch, self.config.max_field_section_size) {
            Ok(ric) => ric,
            Err(e) => {
                if is_trailers {
                    self.remove_stream(stream_id);
                }
                return Err(e);
            }
        };
        if ric > 0 {
            encode_decoder_instruction(QpackDecoderInstruction::SectionAck(stream_id), &mut self.decoder_stream_out);
        }
        if is_trailers {
            if let Err(e) = validate_h3_trailers(&self.scratch, &self.config.header_security) {
                self.remove_stream(stream_id);
                return Err(e);
            }
            if let Some(entry) = self.get_stream_mut(stream_id) {
                if let Err(e) = entry.body.finish() {
                    self.remove_stream(stream_id);
                    return Err(e);
                }
                if fin {
                    self.remove_stream(stream_id);
                } else {
                    entry.trailers_received = true;
                }
            }
            return Ok(H3Event::Trailers { stream_id });
        }
        let head = validate_h3_request(&self.scratch, &self.config.header_security)?;
        self.lifecycle.check_method_allowed(head.method(&self.scratch))?;
        let body = BodyTracker::new(head.content_length, self.config.max_body)?;
        if fin {
            body.finish()?;
        } else {
            self.insert_stream(stream_id, RequestStreamState { body, trailers_received: false });
        }
        Ok(H3Event::RequestHeaders { stream_id, head, fin, level })
    }

    #[inline]
    fn handle_request_data(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<(), H3Error> {
        let Some(entry) = self.get_stream_mut(stream_id) else { return Err(H3Error::FrameUnexpected) };
        if entry.trailers_received {
            self.remove_stream(stream_id);
            return Err(H3Error::FrameUnexpected);
        }
        if let Err(e) = entry.body.push(data.len()) {
            self.remove_stream(stream_id);
            return Err(e);
        }
        if fin {
            let res = entry.body.finish();
            self.remove_stream(stream_id);
            res?;
        }
        Ok(())
    }

    /// Signals stream `FIN` on a bidirectional request stream without an accompanying frame payload.
    pub fn finish_request_stream(&mut self, stream_id: u64) -> Result<(), H3Error> {
        if let Some(entry) = self.remove_stream(stream_id) {
            entry.body.finish()?;
        }
        Ok(())
    }

    /// Releases state for a reset or aborted bidirectional request stream without checking `content-length`.
    #[inline]
    pub fn reset_request_stream(&mut self, stream_id: u64) {
        self.remove_stream(stream_id);
    }
}
