//! RFC 9114 HTTP/3 connection and stream state machine integrating [`QuicLifecycle`],
//! QPACK, `marbhttp-header-secure`, and `marbhttp-body-secure`.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use marbhttp_body_secure::{SecureBodyConfig, SecureBodyError, SecureClDecoder};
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
        pub struct H3Config {
            $(#[doc = $doc] pub $field: $ty,)*
        }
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
    zero_rtt_policy: ZeroRttPolicy = ZeroRttPolicy::RejectNonIdempotent, with_zero_rtt_policy, "Replay-safety policy for `0-RTT` early-data HTTP/3 requests (default `RejectNonIdempotent`).";
    header_security: SecureConfig = SecureConfig::new(), with_header_security, "`marbhttp-header-secure` validation policy.";
    body_security: SecureBodyConfig = SecureBodyConfig::new(), with_body_security, "`marbhttp-body-secure` content-length and body-size policy.";
}

/// Peer-advertised HTTP/3 `SETTINGS` values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerSettings {
    /// Peer `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (`0x01`).
    pub qpack_max_table_capacity: u64,
    /// Peer `SETTINGS_MAX_FIELD_SECTION_SIZE` (`0x06`), if advertised.
    pub max_field_section_size: Option<u64>,
    /// Peer `SETTINGS_QPACK_BLOCKED_STREAMS` (`0x07`).
    pub qpack_blocked_streams: u64,
}

/// Events emitted by [`H3Connection`] frame processing methods.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum H3Event<'a> {
    /// Initial `SETTINGS` frame on the peer Control stream was validated.
    Settings(PeerSettings),
    /// `GOAWAY` frame received on the peer Control stream.
    GoAway {
        /// Highest stream ID (or push ID) processed by the peer.
        id: u64,
    },
    /// `CANCEL_PUSH` frame received on the peer Control stream.
    CancelPush {
        /// Cancelled push ID.
        push_id: u64,
    },
    /// `MAX_PUSH_ID` frame received on the peer Control stream.
    MaxPushId {
        /// Maximum permitted push ID.
        push_id: u64,
    },
    /// Validated HTTP/3 request head decoded from a `HEADERS` frame on a bidirectional stream.
    ///
    /// Spans inside `head` index into [`H3Connection::header_scratch`].
    RequestHeaders {
        /// QUIC bidirectional stream identifier (client-initiated: `stream_id % 4 == 0`).
        stream_id: u64,
        /// Validated HTTP/3 request head metadata.
        head: H3RequestHead,
        /// Whether the QUIC stream carried `FIN` with this frame.
        fin: bool,
        /// Encryption level at which this request was accepted (`ZeroRtt` or `OneRtt`).
        level: EncryptionLevel,
    },
    /// Validated trailing `HEADERS` block on a bidirectional request stream.
    Trailers {
        /// QUIC bidirectional stream identifier.
        stream_id: u64,
    },
    /// Validated `DATA` frame payload on a bidirectional request stream.
    Data {
        /// QUIC bidirectional stream identifier.
        stream_id: u64,
        /// Payload slice borrowed from input wire buffer.
        data: &'a [u8],
        /// Whether the QUIC stream carried `FIN` with this frame.
        fin: bool,
    },
    /// Unknown / GREASE extension frame ignored per RFC 9114 §7.2.8.
    Ignored {
        /// Raw frame type identifier.
        frame_type: u64,
        /// Stream identifier on which the frame arrived.
        stream_id: u64,
    },
}

#[derive(Clone, Debug)]
struct RequestStreamState {
    headers_received: bool,
    cl_decoder: Option<SecureClDecoder>,
    total_data_received: u64,
    fin_received: bool,
}

/// Server-side RFC 9114 HTTP/3 connection engine integrating [`QuicLifecycle`],
/// QPACK, `marbhttp-header-secure`, and `marbhttp-body-secure`.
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
    fast_stream: Option<(u64, RequestStreamState)>,
    streams: BTreeMap<u64, RequestStreamState>,
}

impl Default for H3Connection {
    fn default() -> Self {
        Self::new(H3Config::new())
    }
}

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
            fast_stream: None,
            streams: BTreeMap::new(),
        }
    }

    /// Creates a new [`H3Connection`] whose QUIC handshake is already confirmed at `1-RTT`.
    #[inline]
    pub fn new_established(config: H3Config) -> Self {
        let mut conn = Self::new(config);
        conn.lifecycle = QuicLifecycle::established(config.zero_rtt_policy);
        conn
    }

    /// Returns the active [`H3Config`].
    #[inline]
    pub const fn config(&self) -> &H3Config {
        &self.config
    }

    /// Returns a shared reference to the [`QuicLifecycle`] state machine.
    #[inline]
    pub const fn lifecycle(&self) -> &QuicLifecycle {
        &self.lifecycle
    }

    /// Returns a mutable reference to the [`QuicLifecycle`] state machine.
    #[inline]
    pub fn lifecycle_mut(&mut self) -> &mut QuicLifecycle {
        &mut self.lifecycle
    }

    /// Returns a shared reference to the [`QpackDecoder`].
    #[inline]
    pub const fn qpack(&self) -> &QpackDecoder {
        &self.qpack
    }

    /// Returns the reusable [`QpackScratch`] containing the most recently decoded header block.
    #[inline]
    pub fn header_scratch(&self) -> &QpackScratch {
        &self.scratch
    }

    /// Returns peer-advertised [`PeerSettings`].
    #[inline]
    pub const fn peer_settings(&self) -> PeerSettings {
        self.peer_settings
    }

    /// Returns `true` if the peer's initial `SETTINGS` frame has been received.
    #[inline]
    pub const fn remote_settings_received(&self) -> bool {
        self.remote_settings_received
    }

    /// Returns the number of currently active bidirectional request streams.
    #[inline]
    pub fn active_stream_count(&self) -> usize {
        self.streams.len() + usize::from(self.fast_stream.is_some())
    }

    #[inline(always)]
    fn get_stream(&self, stream_id: u64) -> Option<&RequestStreamState> {
        if let Some((id, ref st)) = self.fast_stream {
            if id == stream_id {
                return Some(st);
            }
        }
        self.streams.get(&stream_id)
    }

    #[inline(always)]
    fn get_stream_mut(&mut self, stream_id: u64) -> Option<&mut RequestStreamState> {
        if let Some((id, ref mut st)) = self.fast_stream {
            if id == stream_id {
                return Some(st);
            }
        }
        self.streams.get_mut(&stream_id)
    }

    #[inline(always)]
    fn insert_stream(&mut self, stream_id: u64, state: RequestStreamState) {
        if self.fast_stream.is_none() {
            self.fast_stream = Some((stream_id, state));
        } else {
            self.streams.insert(stream_id, state);
        }
    }

    #[inline(always)]
    fn remove_stream(&mut self, stream_id: u64) -> Option<RequestStreamState> {
        if self.fast_stream.as_ref().is_some_and(|(id, _)| *id == stream_id) {
            self.fast_stream.take().map(|(_, st)| st)
        } else {
            self.streams.remove(&stream_id)
        }
    }

    /// Returns queued outgoing QPACK decoder stream instruction bytes (e.g. `SectionAck`).
    #[inline]
    pub fn take_decoder_stream_bytes(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.decoder_stream_out)
    }

    #[inline(always)]
    fn ensure_open(&self) -> Result<(), H3Error> {
        if self.lifecycle.is_closed() {
            return Err(H3Error::ConnectionClosed);
        }
        Ok(())
    }

    /// Registers a peer-initiated unidirectional stream by decoding its stream type VarInt.
    ///
    /// Rejects duplicate critical streams (`Control`, `QpackEncoder`, `QpackDecoder`) with
    /// [`H3Error::DuplicateCriticalStream`] (`H3_STREAM_CREATION_ERROR = 0x0103`).
    pub fn open_uni_stream(&mut self, stream_id: u64, buf: &[u8]) -> Result<(UniStreamType, usize), H3Error> {
        self.ensure_open()?;
        // Client-initiated unidirectional QUIC streams satisfy stream_id % 4 == 2.
        if (stream_id & 0x03) != 0x02 {
            return Err(H3Error::IdError);
        }
        let (stream_type, consumed) = UniStreamType::decode(buf)?;
        let slot = match stream_type {
            UniStreamType::Control => Some(&mut self.control_stream_id),
            UniStreamType::QpackEncoder => Some(&mut self.qpack_encoder_stream_id),
            UniStreamType::QpackDecoder => Some(&mut self.qpack_decoder_stream_id),
            UniStreamType::Push | UniStreamType::Unknown(_) => None,
        };
        if let Some(slot) = slot {
            if slot.is_some() {
                return Err(H3Error::DuplicateCriticalStream);
            }
            *slot = Some(stream_id);
        }
        Ok((stream_type, consumed))
    }

    /// Notifies the connection that a peer unidirectional stream was closed or reset.
    ///
    /// Closing any critical stream (`Control`, `QpackEncoder`, `QpackDecoder`) returns
    /// [`H3Error::ClosedCriticalStream`] (`H3_CLOSED_CRITICAL_STREAM = 0x0104`).
    pub fn close_uni_stream(&self, stream_id: u64) -> Result<(), H3Error> {
        if self.control_stream_id == Some(stream_id) || self.qpack_encoder_stream_id == Some(stream_id) || self.qpack_decoder_stream_id == Some(stream_id) {
            return Err(H3Error::ClosedCriticalStream);
        }
        Ok(())
    }

    /// Processes a single HTTP/3 frame from the peer's Control stream (`0x00`).
    ///
    /// Enforces RFC 9114 §6.2.1:
    /// - First frame MUST be `SETTINGS` (`H3_MISSING_SETTINGS = 0x010a`).
    /// - Duplicate `SETTINGS` is rejected (`H3_FRAME_UNEXPECTED = 0x0105`).
    /// - `DATA`, `HEADERS`, and `PUSH_PROMISE` are forbidden on the Control stream (`H3_FRAME_UNEXPECTED`).
    pub fn feed_control_frame<'a>(&mut self, buf: &'a [u8]) -> Result<(H3Event<'a>, usize), H3Error> {
        self.ensure_open()?;
        let (frame, consumed) = parse_h3_frame(buf, self.config.max_frame_payload_size)?;
        let control_id = self.control_stream_id.unwrap_or(2);

        if !self.remote_settings_received {
            let H3Frame::Settings { payload } = frame else {
                return Err(H3Error::MissingSettings);
            };
            let settings = self.parse_and_apply_settings(payload)?;
            self.remote_settings_received = true;
            return Ok((H3Event::Settings(settings), consumed));
        }

        let event = match frame {
            H3Frame::Settings { .. } | H3Frame::Data { .. } | H3Frame::Headers { .. } | H3Frame::PushPromise { .. } => return Err(H3Error::FrameUnexpected),
            H3Frame::GoAway { id } => H3Event::GoAway { id },
            H3Frame::CancelPush { push_id } => H3Event::CancelPush { push_id },
            H3Frame::MaxPushId { push_id } => H3Event::MaxPushId { push_id },
            H3Frame::Unknown { frame_type, .. } => H3Event::Ignored { frame_type, stream_id: control_id },
        };
        Ok((event, consumed))
    }

    fn parse_and_apply_settings(&mut self, payload: &[u8]) -> Result<PeerSettings, H3Error> {
        let mut seen = 0u8;
        let mut out = PeerSettings::default();
        for item in H3SettingsIter::new(payload) {
            let setting = item?;
            let bit = match setting.id {
                H3SettingId::QpackMaxTableCapacity => {
                    out.qpack_max_table_capacity = setting.value;
                    1
                }
                H3SettingId::MaxFieldSectionSize => {
                    out.max_field_section_size = Some(setting.value);
                    2
                }
                H3SettingId::QpackBlockedStreams => {
                    out.qpack_blocked_streams = setting.value;
                    4
                }
                H3SettingId::Unknown(_) => 0,
            };
            if (seen & bit) != 0 {
                return Err(H3Error::SettingsError);
            }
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
                Err(e) => return Err(e),
            }
        }
        Ok(pos)
    }

    /// Processes a single HTTP/3 frame from a client-initiated bidirectional request stream.
    ///
    /// Enforces:
    /// - Client-initiated bidirectional stream ID (`stream_id % 4 == 0`).
    /// - Rejects Control-only frames (`SETTINGS`, `GOAWAY`, `CANCEL_PUSH`, `MAX_PUSH_ID`, `PUSH_PROMISE`) with `H3_FRAME_UNEXPECTED`.
    /// - Requires encryption level `ZeroRtt` or `OneRtt`, enforcing `0-RTT` replay policy on methods.
    /// - Validates decoded headers with `marbhttp-header-secure`.
    /// - Enforces `content-length` against `DATA` frames and stream `FIN` via `marbhttp-body-secure::SecureClDecoder`.
    #[inline]
    pub fn feed_request_frame<'a>(&mut self, stream_id: u64, buf: &'a [u8], fin: bool) -> Result<(H3Event<'a>, usize), H3Error> {
        self.ensure_open()?;
        // Client-initiated bidirectional QUIC streams satisfy stream_id % 4 == 0.
        if (stream_id & 0x03) != 0x00 {
            return Err(H3Error::IdError);
        }
        let level = self.lifecycle.level();
        if !matches!(level, EncryptionLevel::ZeroRtt | EncryptionLevel::OneRtt) {
            return Err(H3Error::InvalidEncryptionState);
        }

        let (frame, consumed) = parse_h3_frame(buf, self.config.max_frame_payload_size)?;
        let is_last_frame = fin && consumed == buf.len();

        let event = match frame {
            H3Frame::Settings { .. } | H3Frame::GoAway { .. } | H3Frame::CancelPush { .. } | H3Frame::MaxPushId { .. } | H3Frame::PushPromise { .. } => {
                return Err(H3Error::FrameUnexpected);
            }
            H3Frame::Unknown { frame_type, .. } => H3Event::Ignored { frame_type, stream_id },
            H3Frame::Headers { encoded_field_section } => self.handle_request_headers(stream_id, encoded_field_section, is_last_frame, level)?,
            H3Frame::Data { payload } => {
                self.handle_request_data(stream_id, payload, is_last_frame)?;
                H3Event::Data { stream_id, data: payload, fin: is_last_frame }
            }
        };

        Ok((event, consumed))
    }

    #[inline]
    fn handle_request_headers<'a>(&mut self, stream_id: u64, encoded_field_section: &[u8], fin: bool, level: EncryptionLevel) -> Result<H3Event<'a>, H3Error> {
        let is_trailers = if let Some(entry) = self.get_stream(stream_id) {
            if entry.fin_received {
                return Err(H3Error::FrameUnexpected);
            }
            entry.headers_received
        } else {
            if self.active_stream_count() >= self.config.max_concurrent_streams {
                return Err(H3Error::MaxConcurrentStreamsExceeded);
            }
            false
        };

        let ric = self.qpack.decode_field_section(encoded_field_section, &mut self.scratch, self.config.max_field_section_size)?;
        if ric > 0 {
            encode_decoder_instruction(QpackDecoderInstruction::SectionAck(stream_id), &mut self.decoder_stream_out);
        }

        if is_trailers {
            validate_h3_trailers(&self.scratch, &self.config.header_security)?;
            if let Some(entry) = self.get_stream_mut(stream_id) {
                if let Some(cl_dec) = entry.cl_decoder.as_mut() {
                    if cl_dec.finish_eof().is_err() {
                        return Err(H3Error::ContentLengthMismatch);
                    }
                }
                if fin {
                    entry.fin_received = true;
                    self.remove_stream(stream_id);
                }
            }
            return Ok(H3Event::Trailers { stream_id });
        }

        let head = validate_h3_request(&self.scratch, &self.config.header_security)?;
        self.lifecycle.check_method_allowed(head.method(&self.scratch))?;

        let cl_decoder = if let Some(cl) = head.content_length {
            let mut dec = SecureClDecoder::new(cl, self.config.body_security)?;
            if fin && dec.finish_eof().is_err() {
                return Err(H3Error::ContentLengthMismatch);
            }
            Some(dec)
        } else {
            None
        };

        if !fin {
            self.insert_stream(stream_id, RequestStreamState { headers_received: true, cl_decoder, total_data_received: 0, fin_received: false });
        }

        Ok(H3Event::RequestHeaders { stream_id, head, fin, level })
    }

    #[inline]
    fn handle_request_data(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<(), H3Error> {
        let max_body = self.config.body_security.max_body;
        let entry = self.get_stream_mut(stream_id).ok_or(H3Error::FrameUnexpected)?;
        if entry.fin_received || !entry.headers_received {
            return Err(H3Error::FrameUnexpected);
        }

        if let Some(cl_dec) = entry.cl_decoder.as_mut() {
            if (data.len() as u64) > cl_dec.remaining() {
                return Err(H3Error::ContentLengthMismatch);
            }
            let _ = cl_dec.step(data)?;
            if fin && cl_dec.finish_eof().is_err() {
                return Err(H3Error::ContentLengthMismatch);
            }
        } else {
            let next_total = entry.total_data_received.saturating_add(data.len() as u64);
            if next_total > max_body {
                return Err(H3Error::BodySecurity(SecureBodyError::BodyTooLarge));
            }
            entry.total_data_received = next_total;
        }

        if fin {
            entry.fin_received = true;
            self.remove_stream(stream_id);
        }
        Ok(())
    }

    /// Signals stream `FIN` on a bidirectional request stream without an accompanying frame payload.
    ///
    /// Verifies that any active `SecureClDecoder` has reached `0` remaining bytes, returning
    /// [`H3Error::ContentLengthMismatch`] (`H3_MESSAGE_ERROR`) on premature EOF.
    pub fn finish_request_stream(&mut self, stream_id: u64) -> Result<(), H3Error> {
        if let Some(mut entry) = self.remove_stream(stream_id) {
            if let Some(cl_dec) = entry.cl_decoder.as_mut() {
                if cl_dec.finish_eof().is_err() {
                    return Err(H3Error::ContentLengthMismatch);
                }
            }
        }
        Ok(())
    }
}
