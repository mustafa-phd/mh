//! RFC 9113 HTTP/2 connection and stream state machine with security hardening and `marbhttp-body-secure` integration.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use marbhttp_body_secure::{SecureBodyConfig, SecureBodyError, SecureClDecoder};
use marbhttp_header::span::{parse_request_secure, Request as Http1Request, RequestN, SecureStatus};
use marbhttp_header_secure::SecureConfig;

use crate::error::{ErrorCode, H2Error};
use crate::frame::{parse_frame, Frame, FrameType, PrioritySpec, SettingId, SettingsIter, DEFAULT_INITIAL_WINDOW_SIZE, MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE, MIN_MAX_FRAME_SIZE};
use crate::h2c::{validate_and_extract_h2c_upgrade, SettingsBuf};
use crate::hpack::{HeaderBlockScratch, HpackDecoder, DEFAULT_HEADER_TABLE_SIZE};
use crate::validate::{validate_h2_request, validate_h2_trailers, H2RequestHead};

/// Security-hardened configuration for an [`H2Connection`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct H2Config {
    /// Maximum accepted frame payload size (`16_384..=16_777_215`, default `16_384`).
    pub max_frame_size: u32,
    /// Maximum decoded header list size in RFC 9113 §6.5.2 bytes (default `65_536`).
    pub max_header_list_size: usize,
    /// Maximum concurrent active remote streams (default `100`).
    pub max_concurrent_streams: u32,
    /// Maximum `CONTINUATION` frames allowed per header block (flood protection, default `8`).
    pub max_continuation_frames: u32,
    /// Maximum `RST_STREAM` frames allowed per connection (CVE-2023-44487 Rapid Reset guard, default `100`).
    pub max_rst_stream_per_conn: u32,
    /// Initial stream flow-control window size (`0..=2^31 - 1`, default `65_535`).
    pub initial_window_size: u32,
    /// HPACK `SETTINGS_HEADER_TABLE_SIZE` upper bound (default `4096`).
    pub header_table_size: usize,
    /// `marbhttp-header-secure` policy applied to decoded HTTP/2 headers.
    pub header_security: SecureConfig,
    /// `marbhttp-body-secure` policy applied to HTTP/2 `DATA` frames and `content-length`.
    pub body_security: SecureBodyConfig,
    /// Whether HTTP/1.1 `Upgrade: h2c` cleartext upgrades are permitted (default `true`).
    pub allow_h2c_upgrade: bool,
}

impl Default for H2Config {
    fn default() -> Self {
        Self::new()
    }
}

macro_rules! config_setters {
    ($($(#[$doc:meta])* $method:ident($field:ident: $ty:ty);)*) => {
        $($(#[$doc])* pub const fn $method(mut self, $field: $ty) -> Self { self.$field = $field; self })*
    };
}

impl H2Config {
    /// Creates a fail-closed HTTP/2 configuration with RFC 9113 defaults and DoS guards.
    pub const fn new() -> Self {
        Self {
            max_frame_size: MIN_MAX_FRAME_SIZE,
            max_header_list_size: 65_536,
            max_concurrent_streams: 100,
            max_continuation_frames: 8,
            max_rst_stream_per_conn: 100,
            initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            header_table_size: DEFAULT_HEADER_TABLE_SIZE,
            header_security: SecureConfig::new(),
            body_security: SecureBodyConfig::new(),
            allow_h2c_upgrade: true,
        }
    }

    /// Sets `max_frame_size`, clamped to RFC 9113 bounds `16_384..=16_777_215`.
    pub const fn with_max_frame_size(mut self, max_frame_size: u32) -> Self {
        self.max_frame_size = if max_frame_size < MIN_MAX_FRAME_SIZE {
            MIN_MAX_FRAME_SIZE
        } else if max_frame_size > MAX_MAX_FRAME_SIZE {
            MAX_MAX_FRAME_SIZE
        } else {
            max_frame_size
        };
        self
    }

    /// Sets `initial_window_size`, clamped to `0..=2^31 - 1`.
    pub const fn with_initial_window_size(mut self, initial_window_size: u32) -> Self {
        self.initial_window_size = if initial_window_size > MAX_WINDOW_SIZE { MAX_WINDOW_SIZE } else { initial_window_size };
        self
    }

    config_setters! {
        /// Sets `max_header_list_size` (HPACK-bomb protection).
        with_max_header_list_size(max_header_list_size: usize);
        /// Sets `max_concurrent_streams`.
        with_max_concurrent_streams(max_concurrent_streams: u32);
        /// Sets `max_continuation_frames` (CONTINUATION flood protection).
        with_max_continuation_frames(max_continuation_frames: u32);
        /// Sets `max_rst_stream_per_conn` (CVE-2023-44487 Rapid Reset guard).
        with_max_rst_stream_per_conn(max_rst_stream_per_conn: u32);
        /// Sets HPACK `header_table_size`.
        with_header_table_size(header_table_size: usize);
        /// Sets the `marbhttp-header-secure` [`SecureConfig`].
        with_header_security(header_security: SecureConfig);
        /// Sets the `marbhttp-body-secure` [`SecureBodyConfig`].
        with_body_security(body_security: SecureBodyConfig);
        /// Enables or disables HTTP/1.1 `Upgrade: h2c` cleartext upgrades.
        with_allow_h2c_upgrade(allow_h2c_upgrade: bool);
    }
}

/// RFC 9113 §5.1 HTTP/2 stream lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamState {
    /// Stream has not been opened yet.
    Idle,
    /// Stream is open in both directions.
    Open,
    /// Remote peer sent `END_STREAM`; no further `DATA` or `HEADERS` allowed from remote.
    HalfClosedRemote,
    /// Local peer sent `END_STREAM`.
    HalfClosedLocal,
    /// Stream is closed.
    Closed,
}

#[derive(Clone, Debug)]
struct StreamEntry {
    state: StreamState,
    recv_window: i64,
    send_window: i64,
    cl_decoder: Option<SecureClDecoder>,
    total_data_received: u64,
    headers_received: bool,
}

#[derive(Clone, Debug)]
struct ContinuationState {
    stream_id: u32,
    end_stream: bool,
    is_trailers: bool,
    frames_seen: u32,
    header_block: Vec<u8>,
}

/// Events emitted by [`H2Connection::feed_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum H2Event<'a> {
    /// A validated `SETTINGS` frame (or `SETTINGS ACK`) was processed.
    Settings {
        /// Whether the `ACK` flag was set.
        ack: bool,
    },
    /// A `PING` frame (or `PING ACK`) was received.
    Ping {
        /// Whether the `ACK` flag was set.
        ack: bool,
        /// 8-byte opaque ping payload.
        opaque_data: [u8; 8],
    },
    /// A `WINDOW_UPDATE` frame updated the connection (`stream_id == 0`) or stream send window.
    WindowUpdate {
        /// Target stream ID (`0` for connection).
        stream_id: u32,
        /// Applied window increment.
        increment: u32,
    },
    /// A `GOAWAY` frame was received.
    GoAway {
        /// Highest stream ID the peer processed.
        last_stream_id: u32,
        /// Peer error code.
        error_code: ErrorCode,
        /// Opaque debug data slice.
        debug_data: &'a [u8],
    },
    /// A `RST_STREAM` frame closed `stream_id`.
    RstStream {
        /// Reset stream identifier.
        stream_id: u32,
        /// Peer error code.
        error_code: ErrorCode,
    },
    /// A `PRIORITY` frame was received.
    Priority {
        /// Target stream identifier.
        stream_id: u32,
        /// Priority specification.
        priority: PrioritySpec,
    },
    /// A complete, HPACK-decoded, and `marbhttp-header-secure`-validated HTTP/2 request head.
    ///
    /// Spans inside `head` index into [`H2Connection::header_scratch`].
    RequestHeaders {
        /// Stream identifier.
        stream_id: u32,
        /// Validated request head metadata.
        head: H2RequestHead,
        /// Whether `END_STREAM` was set on the `HEADERS` frame.
        end_stream: bool,
    },
    /// A complete, validated HTTP/2 trailing header block (spans in [`H2Connection::header_scratch`]).
    Trailers {
        /// Stream identifier.
        stream_id: u32,
    },
    /// A validated `DATA` frame payload for `stream_id`.
    Data {
        /// Stream identifier.
        stream_id: u32,
        /// Unpadded application payload slice.
        data: &'a [u8],
        /// Whether `END_STREAM` was set.
        end_stream: bool,
    },
    /// A `HEADERS` or `CONTINUATION` frame without `END_HEADERS` was buffered.
    ContinuationPending {
        /// Stream identifier awaiting further `CONTINUATION` frames.
        stream_id: u32,
    },
    /// An unknown extension frame was ignored per RFC 9113 §4.1.
    Ignored {
        /// Unknown frame type.
        frame_type: FrameType,
        /// Stream identifier.
        stream_id: u32,
    },
}

/// Server-side RFC 9113 HTTP/2 connection and stream state machine.
///
/// Integrates HPACK decoding, `marbhttp-header-secure` request/trailer validation,
/// `marbhttp-body-secure` `SecureClDecoder` content-length enforcement, and CVE-2023-44487
/// Rapid Reset / CONTINUATION flood / flow-control hardening.
#[derive(Clone, Debug)]
pub struct H2Connection {
    config: H2Config,
    preface_received: bool,
    hpack: HpackDecoder,
    scratch: HeaderBlockScratch,
    /// Inline fast-path slot for the primary active stream (avoids `BTreeMap` allocation for 1-stream traffic).
    primary_stream: Option<(u32, StreamEntry)>,
    /// Overflow storage for additional concurrent streams.
    streams: BTreeMap<u32, StreamEntry>,
    last_remote_stream_id: u32,
    conn_recv_window: i64,
    conn_send_window: i64,
    remote_initial_window_size: u32,
    rst_stream_count: u32,
    continuation: Option<ContinuationState>,
}

impl Default for H2Connection {
    fn default() -> Self {
        Self::new(H2Config::new())
    }
}

macro_rules! conn_getters {
    ($($(#[$doc:meta])* $field:ident: $ty:ty;)*) => {
        $($(#[$doc])* #[inline] pub const fn $field(&self) -> $ty { self.$field })*
    };
}

impl H2Connection {
    /// Creates a new server-side [`H2Connection`] with the given [`H2Config`].
    pub fn new(config: H2Config) -> Self {
        Self {
            hpack: HpackDecoder::new(config.header_table_size),
            scratch: HeaderBlockScratch::new(),
            primary_stream: None,
            streams: BTreeMap::new(),
            last_remote_stream_id: 0,
            conn_recv_window: DEFAULT_INITIAL_WINDOW_SIZE as i64,
            conn_send_window: DEFAULT_INITIAL_WINDOW_SIZE as i64,
            remote_initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            rst_stream_count: 0,
            continuation: None,
            config,
            preface_received: false,
        }
    }

    /// Returns the active [`H2Config`].
    #[inline]
    pub const fn config(&self) -> &H2Config {
        &self.config
    }

    /// Returns `true` after the 24-byte client connection preface has been verified.
    #[inline]
    pub const fn preface_received(&self) -> bool {
        self.preface_received
    }

    /// Returns the reusable [`HeaderBlockScratch`] containing the most recently decoded header block.
    #[inline]
    pub fn header_scratch(&self) -> &HeaderBlockScratch {
        &self.scratch
    }

    /// Returns the number of currently active (non-closed) streams.
    #[inline]
    pub fn active_stream_count(&self) -> usize {
        usize::from(self.primary_stream.is_some()) + self.streams.len()
    }

    #[inline]
    fn get_stream(&self, stream_id: u32) -> Option<&StreamEntry> {
        if let Some((id, entry)) = &self.primary_stream {
            if *id == stream_id {
                return Some(entry);
            }
        }
        self.streams.get(&stream_id)
    }

    #[inline]
    fn get_stream_mut(&mut self, stream_id: u32) -> Option<&mut StreamEntry> {
        if let Some((id, entry)) = &mut self.primary_stream {
            if *id == stream_id {
                return Some(entry);
            }
        }
        self.streams.get_mut(&stream_id)
    }

    #[inline]
    fn insert_stream(&mut self, stream_id: u32, entry: StreamEntry) {
        if self.primary_stream.is_none() {
            self.primary_stream = Some((stream_id, entry));
        } else {
            self.streams.insert(stream_id, entry);
        }
    }

    #[inline]
    fn remove_stream(&mut self, stream_id: u32) {
        if let Some((id, _)) = &self.primary_stream {
            if *id == stream_id {
                self.primary_stream = None;
                return;
            }
        }
        self.streams.remove(&stream_id);
    }

    #[inline]
    fn close_stream_side(&mut self, stream_id: u32, expected_other: StreamState, next_state: StreamState) {
        if let Some((id, entry)) = &mut self.primary_stream {
            if *id == stream_id {
                if entry.state == expected_other {
                    self.primary_stream = None;
                } else {
                    entry.state = next_state;
                }
                return;
            }
        }
        if let Some(entry) = self.streams.get_mut(&stream_id) {
            if entry.state == expected_other {
                self.streams.remove(&stream_id);
            } else {
                entry.state = next_state;
            }
        }
    }

    #[inline]
    fn close_stream_remote(&mut self, stream_id: u32) {
        self.close_stream_side(stream_id, StreamState::HalfClosedLocal, StreamState::HalfClosedRemote);
    }

    /// Returns the current [`StreamState`] of `stream_id`.
    pub fn stream_state(&self, stream_id: u32) -> StreamState {
        if let Some(entry) = self.get_stream(stream_id) {
            entry.state
        } else if stream_id > 0 && stream_id <= self.last_remote_stream_id && (stream_id & 1) == 1 {
            StreamState::Closed
        } else {
            StreamState::Idle
        }
    }

    conn_getters! {
        /// Returns the current connection-level send window.
        conn_send_window: i64;
        /// Returns the current connection-level receive window.
        conn_recv_window: i64;
        /// Returns the total number of `RST_STREAM` frames observed on this connection.
        rst_stream_count: u32;
        /// Returns the peer's advertised `SETTINGS_INITIAL_WINDOW_SIZE`.
        remote_initial_window_size: u32;
        /// Returns the highest client-initiated stream identifier processed so far.
        last_remote_stream_id: u32;
    }

    /// Accepts a cleartext HTTP/1.1 `Upgrade: h2c` request from raw wire bytes (RFC 7540 §3.2).
    ///
    /// Parses and validates `raw` with `marbhttp-header` + `marbhttp-header-secure`, validates
    /// `Upgrade: h2c`, `Connection: Upgrade, HTTP2-Settings`, and the base64url `HTTP2-Settings`
    /// payload, applies the decoded peer `SETTINGS`, initializes Stream 1 in
    /// [`StreamState::HalfClosedRemote`], sets `last_remote_stream_id = 1`, and returns
    /// `(connection, validated_request_head, bytes_consumed)`.
    pub fn from_h2c_upgrade(config: H2Config, raw: &[u8]) -> Result<(Self, H2RequestHead, usize), H2Error> {
        if !config.allow_h2c_upgrade {
            return Err(H2Error::H2cUpgradeDisabled);
        }
        let mut req = Http1Request::default();
        let outcome = match parse_request_secure(raw, &mut req, &config.header_security)? {
            SecureStatus::Complete(outcome) => outcome,
            SecureStatus::Partial => return Err(H2Error::Incomplete),
        };
        let (conn, head) = Self::finish_h2c_upgrade(config, raw, &req, outcome.host)?;
        Ok((conn, head, outcome.consumed))
    }

    /// Accepts a cleartext HTTP/1.1 `Upgrade: h2c` from an already-parsed `marbhttp-header` [`RequestN`].
    ///
    /// Validates the request headers via `marbhttp-header-secure` using `config.header_security`,
    /// verifies `h2c` upgrade invariants, applies the decoded peer `SETTINGS`, initializes
    /// Stream 1 in [`StreamState::HalfClosedRemote`], sets `last_remote_stream_id = 1`, and
    /// returns `(connection, validated_request_head)`.
    pub fn from_h2c_upgrade_request<const N: usize>(config: H2Config, raw: &[u8], req: &RequestN<N>) -> Result<(Self, H2RequestHead), H2Error> {
        Self::finish_h2c_upgrade(config, raw, req, None)
    }

    fn finish_h2c_upgrade<const N: usize>(config: H2Config, raw: &[u8], req: &RequestN<N>, prevalidated_host: Option<marbhttp_header_secure::Span>) -> Result<(Self, H2RequestHead), H2Error> {
        if config.max_concurrent_streams == 0 {
            return Err(H2Error::MaxConcurrentStreamsExceeded);
        }
        let mut conn = Self::new(config);
        let mut settings_buf = SettingsBuf::new();
        let head = validate_and_extract_h2c_upgrade(raw, req, prevalidated_host, &conn.config, &mut settings_buf, &mut conn.scratch)?;
        conn.apply_remote_settings(settings_buf.as_slice())?;
        conn.last_remote_stream_id = 1;
        conn.insert_stream(
            1,
            StreamEntry {
                state: StreamState::HalfClosedRemote,
                recv_window: conn.config.initial_window_size as i64,
                send_window: conn.remote_initial_window_size as i64,
                cl_decoder: None,
                total_data_received: 0,
                headers_received: true,
            },
        );
        Ok((conn, head))
    }

    /// Marks `stream_id` as locally closed (e.g. after sending a response with `END_STREAM`).
    pub fn close_local(&mut self, stream_id: u32) {
        self.close_stream_side(stream_id, StreamState::HalfClosedRemote, StreamState::HalfClosedLocal);
    }

    /// Verifies and consumes the 24-byte client connection preface from `buf`.
    pub fn feed_preface(&mut self, buf: &[u8]) -> Result<usize, H2Error> {
        let consumed = crate::frame::verify_preface(buf)?;
        self.preface_received = true;
        Ok(consumed)
    }

    /// Parses and processes a single HTTP/2 frame from `buf`.
    ///
    /// Returns `(H2Event, bytes_consumed)` on success.
    pub fn feed_frame<'a>(&mut self, buf: &'a [u8]) -> Result<(H2Event<'a>, usize), H2Error> {
        let (frame, consumed) = parse_frame(buf, self.config.max_frame_size)?;

        // RFC 9113 §6.10: Strict CONTINUATION interleaving enforcement.
        if let Some(cont) = &self.continuation {
            match frame {
                Frame::Continuation { stream_id, .. } if stream_id == cont.stream_id => {}
                _ => return Err(H2Error::ContinuationRequired),
            }
        }

        let event = match frame {
            Frame::Settings { ack, payload } => {
                if !ack {
                    self.apply_remote_settings(payload)?;
                }
                H2Event::Settings { ack }
            }
            Frame::Ping { ack, opaque_data } => H2Event::Ping { ack, opaque_data },
            Frame::GoAway { last_stream_id, error_code, debug_data } => H2Event::GoAway { last_stream_id, error_code, debug_data },
            Frame::Priority { stream_id, priority } => H2Event::Priority { stream_id, priority },
            Frame::WindowUpdate { stream_id, increment } => {
                self.apply_window_update(stream_id, increment)?;
                H2Event::WindowUpdate { stream_id, increment }
            }
            Frame::RstStream { stream_id, error_code } => {
                self.handle_rst_stream(stream_id)?;
                H2Event::RstStream { stream_id, error_code }
            }
            Frame::Headers { stream_id, end_stream, end_headers, header_block, .. } => self.handle_headers(stream_id, end_stream, end_headers, header_block)?,
            Frame::Continuation { stream_id, end_headers, header_block } => self.handle_continuation(stream_id, end_headers, header_block)?,
            Frame::Data { stream_id, end_stream, data, pad_len } => {
                let flow_len = data.len() as i64 + if pad_len > 0 { 1 + pad_len as i64 } else { 0 };
                self.handle_data(stream_id, end_stream, data, flow_len)?;
                H2Event::Data { stream_id, data, end_stream }
            }
            Frame::PushPromise { .. } => return Err(H2Error::ProtocolError),
            Frame::Unknown { header, .. } => H2Event::Ignored { frame_type: header.frame_type, stream_id: header.stream_id },
        };

        Ok((event, consumed))
    }

    fn apply_remote_settings(&mut self, payload: &[u8]) -> Result<(), H2Error> {
        for item in SettingsIter::new(payload) {
            let setting = item?;
            if setting.id == SettingId::InitialWindowSize {
                let delta = (setting.value as i64) - (self.remote_initial_window_size as i64);
                self.remote_initial_window_size = setting.value;
                if let Some((_, entry)) = &mut self.primary_stream {
                    let next = entry.send_window + delta;
                    if next > MAX_WINDOW_SIZE as i64 {
                        return Err(H2Error::WindowOverflow);
                    }
                    entry.send_window = next;
                }
                for entry in self.streams.values_mut() {
                    let next = entry.send_window + delta;
                    if next > MAX_WINDOW_SIZE as i64 {
                        return Err(H2Error::WindowOverflow);
                    }
                    entry.send_window = next;
                }
            }
        }
        Ok(())
    }

    fn apply_window_update(&mut self, stream_id: u32, increment: u32) -> Result<(), H2Error> {
        if stream_id == 0 {
            let next = self.conn_send_window + increment as i64;
            if next > MAX_WINDOW_SIZE as i64 {
                return Err(H2Error::WindowOverflow);
            }
            self.conn_send_window = next;
            return Ok(());
        }

        if let Some(entry) = self.get_stream_mut(stream_id) {
            let next = entry.send_window + increment as i64;
            if next > MAX_WINDOW_SIZE as i64 {
                return Err(H2Error::WindowOverflow);
            }
            entry.send_window = next;
            Ok(())
        } else if stream_id > self.last_remote_stream_id {
            Err(H2Error::ProtocolError)
        } else {
            Ok(())
        }
    }

    fn handle_rst_stream(&mut self, stream_id: u32) -> Result<(), H2Error> {
        if self.stream_state(stream_id) == StreamState::Idle {
            return Err(H2Error::ProtocolError);
        }
        self.rst_stream_count = self.rst_stream_count.saturating_add(1);
        if self.rst_stream_count > self.config.max_rst_stream_per_conn {
            return Err(H2Error::RapidResetLimitExceeded);
        }
        self.remove_stream(stream_id);
        Ok(())
    }

    fn handle_headers<'a>(&mut self, stream_id: u32, end_stream: bool, end_headers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        let is_trailers = if let Some(entry) = self.get_stream(stream_id) {
            if entry.state == StreamState::HalfClosedRemote || entry.state == StreamState::Closed {
                return Err(H2Error::StreamClosed);
            }
            if entry.headers_received {
                if !end_stream {
                    return Err(H2Error::ProtocolError);
                }
                true
            } else {
                false
            }
        } else {
            if (stream_id & 1) == 0 || stream_id <= self.last_remote_stream_id {
                return Err(H2Error::InvalidStreamId);
            }
            if self.active_stream_count() >= self.config.max_concurrent_streams as usize {
                return Err(H2Error::MaxConcurrentStreamsExceeded);
            }
            self.last_remote_stream_id = stream_id;
            self.insert_stream(
                stream_id,
                StreamEntry {
                    state: StreamState::Open,
                    recv_window: self.config.initial_window_size as i64,
                    send_window: self.remote_initial_window_size as i64,
                    cl_decoder: None,
                    total_data_received: 0,
                    headers_received: false,
                },
            );
            false
        };

        if !end_headers {
            if header_block.len() > self.config.max_header_list_size {
                return Err(H2Error::HeaderListTooLarge);
            }
            self.continuation = Some(ContinuationState { stream_id, end_stream, is_trailers, frames_seen: 0, header_block: header_block.to_vec() });
            return Ok(H2Event::ContinuationPending { stream_id });
        }

        self.finalize_header_block(stream_id, end_stream, is_trailers, header_block)
    }

    fn handle_continuation<'a>(&mut self, stream_id: u32, end_headers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        let Some(cont) = self.continuation.as_mut() else {
            return Err(H2Error::UnexpectedContinuation);
        };
        if cont.stream_id != stream_id {
            return Err(H2Error::ContinuationRequired);
        }
        cont.frames_seen += 1;
        if cont.frames_seen > self.config.max_continuation_frames {
            self.continuation = None;
            return Err(H2Error::ContinuationLimitExceeded);
        }
        if cont.header_block.len().saturating_add(header_block.len()) > self.config.max_header_list_size {
            self.continuation = None;
            return Err(H2Error::HeaderListTooLarge);
        }
        cont.header_block.extend_from_slice(header_block);

        if !end_headers {
            return Ok(H2Event::ContinuationPending { stream_id });
        }

        let completed = self.continuation.take().ok_or(H2Error::UnexpectedContinuation)?;
        self.finalize_header_block(completed.stream_id, completed.end_stream, completed.is_trailers, &completed.header_block)
    }

    fn finalize_header_block<'a>(&mut self, stream_id: u32, end_stream: bool, is_trailers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        self.hpack.decode_into(header_block, &mut self.scratch, self.config.max_header_list_size)?;

        if is_trailers {
            validate_h2_trailers(&self.scratch, &self.config.header_security)?;
            if let Some(entry) = self.get_stream_mut(stream_id) {
                if let Some(cl_dec) = entry.cl_decoder.as_mut() {
                    if cl_dec.finish_eof().is_err() {
                        return Err(H2Error::ContentLengthMismatch);
                    }
                }
            }
            self.close_stream_remote(stream_id);
            return Ok(H2Event::Trailers { stream_id });
        }

        let head = validate_h2_request(&self.scratch, &self.config.header_security)?;
        let body_sec = self.config.body_security;
        if let Some(entry) = self.get_stream_mut(stream_id) {
            entry.headers_received = true;
            if let Some(cl) = head.content_length {
                let mut dec = SecureClDecoder::new(cl, body_sec)?;
                if end_stream && dec.finish_eof().is_err() {
                    return Err(H2Error::ContentLengthMismatch);
                }
                entry.cl_decoder = Some(dec);
            }
        }
        if end_stream {
            self.close_stream_remote(stream_id);
        }

        Ok(H2Event::RequestHeaders { stream_id, head, end_stream })
    }

    fn handle_data(&mut self, stream_id: u32, end_stream: bool, data: &[u8], flow_len: i64) -> Result<(), H2Error> {
        if flow_len > self.conn_recv_window {
            // Check stream state before returning flow control error on idle/closed streams.
            match self.stream_state(stream_id) {
                StreamState::Idle => return Err(H2Error::ProtocolError),
                StreamState::HalfClosedRemote | StreamState::Closed => return Err(H2Error::StreamClosed),
                StreamState::Open | StreamState::HalfClosedLocal => return Err(H2Error::FlowControlError),
            }
        }

        let last_remote = self.last_remote_stream_id;
        let max_body = self.config.body_security.max_body;
        let Some(entry) = self.get_stream_mut(stream_id) else {
            return if stream_id > 0 && stream_id <= last_remote && (stream_id & 1) == 1 { Err(H2Error::StreamClosed) } else { Err(H2Error::ProtocolError) };
        };
        if entry.state == StreamState::HalfClosedRemote || entry.state == StreamState::Closed {
            return Err(H2Error::StreamClosed);
        }
        if flow_len > entry.recv_window {
            return Err(H2Error::FlowControlError);
        }
        entry.recv_window -= flow_len;

        if let Some(cl_dec) = entry.cl_decoder.as_mut() {
            if (data.len() as u64) > cl_dec.remaining() {
                return Err(H2Error::ContentLengthMismatch);
            }
            let _ = cl_dec.step(data)?;
            if end_stream && cl_dec.finish_eof().is_err() {
                return Err(H2Error::ContentLengthMismatch);
            }
        } else {
            let next_total = entry.total_data_received.saturating_add(data.len() as u64);
            if next_total > max_body {
                return Err(H2Error::Body(SecureBodyError::BodyTooLarge));
            }
            entry.total_data_received = next_total;
        }

        self.conn_recv_window -= flow_len;
        if end_stream {
            self.close_stream_remote(stream_id);
        }
        Ok(())
    }
}
