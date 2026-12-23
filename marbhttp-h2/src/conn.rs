//! RFC 9113 HTTP/2 connection and stream state machine with security hardening and body-length enforcement.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use marbhttp_header::span::{parse_request_secure, Request as Http1Request, RequestN, SecureStatus};
use marbhttp_header_secure::SecureConfig;

use crate::error::{ErrorCode, H2Error};
use crate::frame::{parse_frame, Frame, FrameType, PrioritySpec, DEFAULT_INITIAL_WINDOW_SIZE, FRAME_HEADER_LEN, MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE, MIN_MAX_FRAME_SIZE};
use crate::h2c::{validate_and_extract_h2c_upgrade, SettingsBuf};
use crate::hpack::{HeaderBlockScratch, HpackDecoder, DEFAULT_HEADER_TABLE_SIZE};
use crate::validate::{validate_h2_request, validate_h2_trailers, H2RequestHead};

doc_struct! {
    /// Security-hardened configuration for an [`H2Connection`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct H2Config {
        max_frame_size: u32 => "Maximum accepted frame payload size (`16_384..=16_777_215`, default `16_384`).";
        max_header_list_size: usize => "Maximum decoded header list size in RFC 9113 §6.5.2 bytes (default `65_536`).";
        max_concurrent_streams: u32 => "Maximum concurrent active remote streams (default `100`).";
        max_continuation_frames: u32 => "Maximum `CONTINUATION` frames allowed per header block (flood protection, default `8`).";
        max_rst_stream_per_conn: u32 => "Maximum `RST_STREAM` frames allowed per connection (CVE-2023-44487 Rapid Reset guard, default `100`).";
        max_control_frames: u32 => "Maximum consecutive control or empty `DATA` frames allowed without productive request/data progress (default `1_000`).";
        initial_window_size: u32 => "Initial stream flow-control window size (`0..=2^31 - 1`, default `65_535`).";
        header_table_size: usize => "HPACK `SETTINGS_HEADER_TABLE_SIZE` upper bound (default `4096`).";
        header_security: SecureConfig => "`marbhttp-header-secure` policy applied to decoded HTTP/2 headers.";
        max_body: u64 => "Maximum allowed request body size in bytes across `DATA` frames (default `16 MiB`).";
        allow_h2c_upgrade: bool => "Whether HTTP/1.1 `Upgrade: h2c` cleartext upgrades are permitted (default `true`).";
    }
}

impl_default!(H2Config => Self::new());

macro_rules! config_setters {
    ($($method:ident($arg:ident: $ty:ty) => $field:ident = $val:expr, $doc:literal;)*) => {
        $(#[doc = $doc] pub const fn $method(mut self, $arg: $ty) -> Self { self.$field = $val; self })*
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
            max_control_frames: 1_000,
            initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            header_table_size: DEFAULT_HEADER_TABLE_SIZE,
            header_security: SecureConfig::new(),
            max_body: 16 * 1024 * 1024,
            allow_h2c_upgrade: true,
        }
    }

    config_setters! {
        with_max_frame_size(v: u32) => max_frame_size = match v { ..MIN_MAX_FRAME_SIZE => MIN_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE.. => MAX_MAX_FRAME_SIZE, v => v }, "Sets `max_frame_size`, clamped to RFC 9113 bounds `16_384..=16_777_215`.";
        with_initial_window_size(v: u32) => initial_window_size = if v > MAX_WINDOW_SIZE { MAX_WINDOW_SIZE } else { v }, "Sets `initial_window_size`, clamped to `0..=2^31 - 1`.";
        with_max_header_list_size(v: usize) => max_header_list_size = v, "Sets `max_header_list_size` (HPACK-bomb protection).";
        with_max_concurrent_streams(v: u32) => max_concurrent_streams = v, "Sets `max_concurrent_streams`.";
        with_max_continuation_frames(v: u32) => max_continuation_frames = v, "Sets `max_continuation_frames` (CONTINUATION flood protection).";
        with_max_rst_stream_per_conn(v: u32) => max_rst_stream_per_conn = v, "Sets `max_rst_stream_per_conn` (CVE-2023-44487 Rapid Reset guard).";
        with_max_control_frames(v: u32) => max_control_frames = v, "Sets `max_control_frames` (PING/SETTINGS/PRIORITY/empty-DATA flood guard).";
        with_header_table_size(v: usize) => header_table_size = v, "Sets HPACK `header_table_size`.";
        with_header_security(v: SecureConfig) => header_security = v, "Sets the `marbhttp-header-secure` [`SecureConfig`].";
        with_max_body(v: u64) => max_body = v, "Sets the maximum allowed request body size in bytes.";
        with_allow_h2c_upgrade(v: bool) => allow_h2c_upgrade = v, "Enables or disables HTTP/1.1 `Upgrade: h2c` cleartext upgrades.";
    }
}

doc_enum! {
    /// RFC 9113 §5.1 HTTP/2 stream lifecycle state.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum StreamState {
        Idle => "Stream has not been opened yet.";
        Open => "Stream is open in both directions.";
        HalfClosedRemote => "Remote peer sent `END_STREAM`; no further `DATA` or `HEADERS` allowed from remote.";
        HalfClosedLocal => "Local peer sent `END_STREAM`.";
        Closed => "Stream is closed.";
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
    const fn new(expected: Option<u64>, max_body: u64) -> Result<Self, H2Error> {
        if let Some(cl) = expected {
            if cl > max_body {
                return Err(H2Error::BodyTooLarge);
            }
        }
        Ok(Self { expected, received: 0, max_body })
    }

    #[inline(always)]
    fn push(&mut self, len: usize) -> Result<(), H2Error> {
        let n = len as u64;
        match self.expected {
            Some(cl) => ensure!(n <= cl - self.received, H2Error::ContentLengthMismatch),
            None => ensure!(n <= self.max_body - self.received, H2Error::BodyTooLarge),
        }
        self.received += n;
        Ok(())
    }

    #[inline(always)]
    const fn finish(&self) -> Result<(), H2Error> {
        match self.expected {
            Some(cl) if self.received != cl => Err(H2Error::ContentLengthMismatch),
            _ => Ok(()),
        }
    }
}

#[derive(Clone, Debug)]
struct StreamEntry {
    state: StreamState,
    recv_window: i64,
    send_window: i64,
    body: BodyTracker,
}

#[derive(Clone, Debug)]
struct ContinuationState {
    stream_id: u32,
    end_stream: bool,
    is_trailers: bool,
    frames_seen: u32,
    header_block: Vec<u8>,
}

doc_struct_enum! {
    /// Events emitted by [`H2Connection::feed_frame`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum H2Event<'a> {
        Settings => "A validated `SETTINGS` frame (or `SETTINGS ACK`) was processed." { ack: bool => "Whether the `ACK` flag was set.", }
        Ping => "A `PING` frame (or `PING ACK`) was received." { ack: bool => "Whether the `ACK` flag was set.", opaque_data: [u8; 8] => "8-byte opaque ping payload.", }
        WindowUpdate => "A `WINDOW_UPDATE` frame updated the connection (`stream_id == 0`) or stream send window." { stream_id: u32 => "Target stream ID (`0` for connection).", increment: u32 => "Applied window increment.", }
        GoAway => "A `GOAWAY` frame was received." { last_stream_id: u32 => "Highest stream ID the peer processed.", error_code: ErrorCode => "Peer error code.", debug_data: &'a [u8] => "Opaque debug data slice.", }
        RstStream => "A `RST_STREAM` frame closed `stream_id`." { stream_id: u32 => "Reset stream identifier.", error_code: ErrorCode => "Peer error code.", }
        Priority => "A `PRIORITY` frame was received." { stream_id: u32 => "Target stream identifier.", priority: PrioritySpec => "Priority specification.", }
        RequestHeaders => "A complete, HPACK-decoded, and `marbhttp-header-secure`-validated HTTP/2 request head.\n\nSpans inside `head` index into [`H2Connection::header_scratch`]." { stream_id: u32 => "Stream identifier.", head: H2RequestHead => "Validated request head metadata.", end_stream: bool => "Whether `END_STREAM` was set on the `HEADERS` frame.", }
        Trailers => "A complete, validated HTTP/2 trailing header block (spans in [`H2Connection::header_scratch`])." { stream_id: u32 => "Stream identifier.", }
        Data => "A validated `DATA` frame payload for `stream_id`." { stream_id: u32 => "Stream identifier.", data: &'a [u8] => "Unpadded application payload slice.", end_stream: bool => "Whether `END_STREAM` was set.", }
        ContinuationPending => "A `HEADERS` or `CONTINUATION` frame without `END_HEADERS` was buffered." { stream_id: u32 => "Stream identifier awaiting further `CONTINUATION` frames.", }
        Ignored => "An unknown extension frame was ignored per RFC 9113 §4.1." { frame_type: FrameType => "Unknown frame type.", stream_id: u32 => "Stream identifier.", }
    }
}

/// Server-side RFC 9113 HTTP/2 connection and stream state machine.
#[derive(Clone, Debug)]
pub struct H2Connection {
    config: H2Config,
    preface_received: bool,
    hpack: HpackDecoder,
    scratch: HeaderBlockScratch,
    primary_stream: Option<(u32, StreamEntry)>,
    streams: BTreeMap<u32, StreamEntry>,
    last_remote_stream_id: u32,
    conn_recv_window: i64,
    conn_send_window: i64,
    remote_initial_window_size: u32,
    rst_stream_count: u32,
    control_frame_streak: u32,
    continuation: Option<ContinuationState>,
}

impl_default!(H2Connection => Self::new(H2Config::new()));

#[inline(always)]
fn add_window(win: &mut i64, delta: i64) -> Result<(), H2Error> {
    let next = *win + delta;
    ensure!(next <= MAX_WINDOW_SIZE as i64, H2Error::WindowOverflow);
    *win = next;
    Ok(())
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
            control_frame_streak: 0,
            continuation: None,
            config,
            preface_received: false,
        }
    }

    pub_getters! {
        #[inline] const config(&self) -> &H2Config => &self.config, "Returns the active [`H2Config`].";
        #[inline] const preface_received(&self) -> bool => self.preface_received, "Returns `true` after the 24-byte client connection preface has been verified.";
        #[inline] const conn_send_window(&self) -> i64 => self.conn_send_window, "Returns the current connection-level send window.";
        #[inline] const conn_recv_window(&self) -> i64 => self.conn_recv_window, "Returns the current connection-level receive window.";
        #[inline] const rst_stream_count(&self) -> u32 => self.rst_stream_count, "Returns the total number of `RST_STREAM` frames observed on this connection.";
        #[inline] const remote_initial_window_size(&self) -> u32 => self.remote_initial_window_size, "Returns the peer's advertised `SETTINGS_INITIAL_WINDOW_SIZE`.";
        #[inline] const last_remote_stream_id(&self) -> u32 => self.last_remote_stream_id, "Returns the highest client-initiated stream identifier processed so far.";
        #[inline] const header_scratch(&self) -> &HeaderBlockScratch => &self.scratch, "Returns the reusable [`HeaderBlockScratch`] containing the most recently decoded header block.";
        #[inline] active_stream_count(&self) -> usize => usize::from(self.primary_stream.is_some()) + self.streams.len(), "Returns the number of currently active (non-closed) streams.";
        #[inline] stream_recv_window(&self, stream_id: u32) -> Option<i64> => self.get_stream(stream_id).map(|e| e.recv_window), "Returns the current receive flow-control window of active `stream_id`, if open.";
        #[inline] stream_send_window(&self, stream_id: u32) -> Option<i64> => self.get_stream(stream_id).map(|e| e.send_window), "Returns the current send flow-control window of active `stream_id`, if open.";
        stream_state(&self, stream_id: u32) -> StreamState => self.get_stream(stream_id).map_or_else(|| if stream_id > 0 && stream_id <= self.last_remote_stream_id && (stream_id & 1) == 1 { StreamState::Closed } else { StreamState::Idle }, |e| e.state), "Returns the current [`StreamState`] of `stream_id`.";
    }

    #[inline]
    fn get_stream(&self, stream_id: u32) -> Option<&StreamEntry> {
        self.primary_stream.as_ref().filter(|(id, _)| *id == stream_id).map(|(_, e)| e).or_else(|| self.streams.get(&stream_id))
    }

    #[inline]
    fn get_stream_mut(&mut self, stream_id: u32) -> Option<&mut StreamEntry> {
        match &mut self.primary_stream {
            Some((id, e)) if *id == stream_id => Some(e),
            _ => self.streams.get_mut(&stream_id),
        }
    }

    #[inline]
    fn insert_stream(&mut self, stream_id: u32, state: StreamState, body: BodyTracker) {
        let entry = StreamEntry { state, recv_window: self.config.initial_window_size as i64, send_window: self.remote_initial_window_size as i64, body };
        if self.primary_stream.is_none() {
            self.primary_stream = Some((stream_id, entry));
        } else {
            self.streams.insert(stream_id, entry);
        }
    }

    #[inline]
    fn remove_stream(&mut self, stream_id: u32) {
        if self.primary_stream.as_ref().is_some_and(|(id, _)| *id == stream_id) {
            self.primary_stream = None;
        } else {
            self.streams.remove(&stream_id);
        }
    }

    #[inline]
    fn close_stream_side(&mut self, stream_id: u32, expected_other: StreamState, next_state: StreamState) {
        if let Some(e) = self.get_stream_mut(stream_id) {
            if e.state != expected_other {
                e.state = next_state;
                return;
            }
            self.remove_stream(stream_id);
        }
    }

    #[inline]
    fn close_stream_remote(&mut self, stream_id: u32) {
        self.close_stream_side(stream_id, StreamState::HalfClosedLocal, StreamState::HalfClosedRemote);
    }

    /// Accepts a cleartext HTTP/1.1 `Upgrade: h2c` request from raw wire bytes (RFC 7540 §3.2).
    pub fn from_h2c_upgrade(config: H2Config, raw: &[u8]) -> Result<(Self, H2RequestHead, usize), H2Error> {
        ensure!(config.allow_h2c_upgrade, H2Error::H2cUpgradeDisabled);
        let mut req16 = RequestN::<16>::default();
        match parse_request_secure(raw, &mut req16, &config.header_security) {
            Ok(SecureStatus::Complete(outcome)) => {
                let (conn, head) = Self::finish_h2c_upgrade(config, raw, &req16, Some((outcome.host, outcome.is_chunked, outcome.content_length)))?;
                return Ok((conn, head, outcome.consumed));
            }
            Ok(SecureStatus::Partial) => return Err(H2Error::Incomplete),
            Err(marbhttp_header_secure::SecureError::TooLarge) if config.header_security.max_headers > 16 => {}
            Err(e) => return Err(e.into()),
        }
        let mut req = Http1Request::default();
        let SecureStatus::Complete(outcome) = parse_request_secure(raw, &mut req, &config.header_security)? else { return Err(H2Error::Incomplete) };
        let (conn, head) = Self::finish_h2c_upgrade(config, raw, &req, Some((outcome.host, outcome.is_chunked, outcome.content_length)))?;
        Ok((conn, head, outcome.consumed))
    }

    /// Accepts a cleartext HTTP/1.1 `Upgrade: h2c` from an already-parsed `marbhttp-header` [`RequestN`].
    pub fn from_h2c_upgrade_request<const N: usize>(config: H2Config, raw: &[u8], req: &RequestN<N>) -> Result<(Self, H2RequestHead), H2Error> {
        Self::finish_h2c_upgrade(config, raw, req, None)
    }

    fn finish_h2c_upgrade<const N: usize>(config: H2Config, raw: &[u8], req: &RequestN<N>, prevalidated: Option<(Option<marbhttp_header_secure::Span>, bool, Option<u64>)>) -> Result<(Self, H2RequestHead), H2Error> {
        ensure!(config.max_concurrent_streams > 0, H2Error::MaxConcurrentStreamsExceeded);
        let (mut conn, mut settings_buf) = (Self::new(config), SettingsBuf::new());
        let head = validate_and_extract_h2c_upgrade(raw, req, prevalidated, &conn.config, &mut settings_buf, &mut conn.scratch)?;
        conn.apply_remote_settings(settings_buf.as_slice())?;
        conn.last_remote_stream_id = 1;
        conn.insert_stream(1, StreamState::HalfClosedRemote, BodyTracker::new(head.content_length, conn.config.max_body)?);
        Ok((conn, head))
    }

    /// Replenishes the connection (`stream_id == 0`) or stream (`stream_id > 0`) receive flow-control window
    /// after the application consumes `DATA` and emits a `WINDOW_UPDATE` frame.
    pub fn replenish_recv_window(&mut self, stream_id: u32, increment: u32) -> Result<(), H2Error> {
        ensure!(increment != 0 && increment <= MAX_WINDOW_SIZE, H2Error::WindowOverflow);
        if stream_id == 0 {
            return add_window(&mut self.conn_recv_window, increment as i64);
        }
        if let Some(entry) = self.get_stream_mut(stream_id) {
            add_window(&mut entry.recv_window, increment as i64)
        } else if (stream_id & 1) == 1 && stream_id <= self.last_remote_stream_id {
            Err(H2Error::StreamClosed)
        } else {
            Err(H2Error::ProtocolError)
        }
    }

    #[inline(always)]
    fn record_control_frame(&mut self) -> Result<(), H2Error> {
        self.control_frame_streak = self.control_frame_streak.saturating_add(1);
        ensure!(self.control_frame_streak <= self.config.max_control_frames, H2Error::ControlFrameLimitExceeded);
        Ok(())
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

    /// Parses and processes a single HTTP/2 frame from `buf`, returning `(H2Event, bytes_consumed)`.
    pub fn feed_frame<'a>(&mut self, buf: &'a [u8]) -> Result<(H2Event<'a>, usize), H2Error> {
        let (frame, consumed) = parse_frame(buf, self.config.max_frame_size)?;
        if let Some(cont) = &self.continuation {
            ensure!(matches!(frame, Frame::Continuation { stream_id, .. } if stream_id == cont.stream_id), H2Error::ContinuationRequired);
        }
        let event = match frame {
            Frame::Settings { ack, payload } => {
                if !ack {
                    self.record_control_frame()?;
                    self.apply_remote_settings(payload)?;
                }
                H2Event::Settings { ack }
            }
            Frame::Ping { ack, opaque_data } => {
                if !ack {
                    self.record_control_frame()?;
                }
                H2Event::Ping { ack, opaque_data }
            }
            Frame::GoAway { last_stream_id, error_code, debug_data } => H2Event::GoAway { last_stream_id, error_code, debug_data },
            Frame::Priority { stream_id, priority } => {
                self.record_control_frame()?;
                H2Event::Priority { stream_id, priority }
            }
            Frame::WindowUpdate { stream_id, increment } => self.apply_window_update(stream_id, increment).map(|()| H2Event::WindowUpdate { stream_id, increment })?,
            Frame::RstStream { stream_id, error_code } => self.handle_rst_stream(stream_id).map(|()| H2Event::RstStream { stream_id, error_code })?,
            Frame::Headers { stream_id, end_stream, end_headers, header_block, .. } => self.handle_headers(stream_id, end_stream, end_headers, header_block)?,
            Frame::Continuation { stream_id, end_headers, header_block } => self.handle_continuation(stream_id, end_headers, header_block)?,
            Frame::Data { stream_id, end_stream, data, .. } => {
                let flow_len = (consumed - FRAME_HEADER_LEN) as i64;
                self.handle_data(stream_id, end_stream, data, flow_len).map(|()| H2Event::Data { stream_id, data, end_stream })?
            }
            Frame::PushPromise { .. } => return Err(H2Error::ProtocolError),
            Frame::Unknown { header, .. } => {
                self.record_control_frame()?;
                H2Event::Ignored { frame_type: header.frame_type, stream_id: header.stream_id }
            }
        };
        Ok((event, consumed))
    }

    fn apply_remote_settings(&mut self, payload: &[u8]) -> Result<(), H2Error> {
        for c in payload.as_chunks::<6>().0 {
            if u16::from_be_bytes([c[0], c[1]]) == 0x4 {
                let value = u32::from_be_bytes([c[2], c[3], c[4], c[5]]);
                let delta = (value as i64) - (self.remote_initial_window_size as i64);
                self.remote_initial_window_size = value;
                for entry in self.primary_stream.as_mut().map(|(_, e)| e).into_iter().chain(self.streams.values_mut()) {
                    add_window(&mut entry.send_window, delta)?;
                }
            }
        }
        Ok(())
    }

    fn apply_window_update(&mut self, stream_id: u32, increment: u32) -> Result<(), H2Error> {
        if stream_id == 0 {
            return add_window(&mut self.conn_send_window, increment as i64);
        }
        if let Some(entry) = self.get_stream_mut(stream_id) {
            add_window(&mut entry.send_window, increment as i64)
        } else if (stream_id & 1) == 0 || stream_id > self.last_remote_stream_id {
            Err(H2Error::ProtocolError)
        } else {
            Ok(())
        }
    }

    fn handle_rst_stream(&mut self, stream_id: u32) -> Result<(), H2Error> {
        ensure!(self.stream_state(stream_id) != StreamState::Idle, H2Error::ProtocolError);
        self.rst_stream_count = self.rst_stream_count.saturating_add(1);
        ensure!(self.rst_stream_count <= self.config.max_rst_stream_per_conn, H2Error::RapidResetLimitExceeded);
        self.remove_stream(stream_id);
        Ok(())
    }

    fn handle_headers<'a>(&mut self, stream_id: u32, end_stream: bool, end_headers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        let is_trailers = if let Some(entry) = self.get_stream(stream_id) {
            ensure!(entry.state != StreamState::HalfClosedRemote, H2Error::StreamClosed);
            ensure!(end_stream, H2Error::ProtocolError);
            true
        } else {
            ensure!((stream_id & 1) == 1 && stream_id > self.last_remote_stream_id, H2Error::InvalidStreamId);
            ensure!(self.active_stream_count() < self.config.max_concurrent_streams as usize, H2Error::MaxConcurrentStreamsExceeded);
            self.last_remote_stream_id = stream_id;
            false
        };
        if !end_headers {
            ensure!(header_block.len() <= self.config.max_header_list_size, H2Error::HeaderListTooLarge);
            self.continuation = Some(ContinuationState { stream_id, end_stream, is_trailers, frames_seen: 0, header_block: header_block.to_vec() });
            return Ok(H2Event::ContinuationPending { stream_id });
        }
        self.finalize_header_block(stream_id, end_stream, is_trailers, header_block)
    }

    fn handle_continuation<'a>(&mut self, stream_id: u32, end_headers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        let cont = self.continuation.as_mut().ok_or(H2Error::UnexpectedContinuation)?;
        ensure!(cont.stream_id == stream_id, H2Error::ContinuationRequired);
        cont.frames_seen += 1;
        let is_trailers = cont.is_trailers;
        macro_rules! abort_if {
            ($cond:expr, $err:expr) => {
                if $cond {
                    self.continuation = None;
                    if is_trailers {
                        self.remove_stream(stream_id);
                    }
                    return Err($err);
                }
            };
        }
        abort_if!(cont.frames_seen > self.config.max_continuation_frames, H2Error::ContinuationLimitExceeded);
        abort_if!(cont.header_block.len().saturating_add(header_block.len()) > self.config.max_header_list_size, H2Error::HeaderListTooLarge);
        cont.header_block.extend_from_slice(header_block);
        if !end_headers {
            return Ok(H2Event::ContinuationPending { stream_id });
        }
        let c = self.continuation.take().ok_or(H2Error::UnexpectedContinuation)?;
        self.finalize_header_block(c.stream_id, c.end_stream, c.is_trailers, &c.header_block)
    }

    fn finalize_header_block<'a>(&mut self, stream_id: u32, end_stream: bool, is_trailers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        if let Err(e) = self.hpack.decode_into(header_block, &mut self.scratch, self.config.max_header_list_size) {
            if is_trailers {
                self.remove_stream(stream_id);
            }
            return Err(e);
        }
        if is_trailers {
            let res = validate_h2_trailers(&self.scratch, &self.config.header_security).and_then(|()| self.get_stream_mut(stream_id).map_or(Ok(()), |e| e.body.finish()));
            if let Err(e) = res {
                self.remove_stream(stream_id);
                return Err(e);
            }
            self.close_stream_remote(stream_id);
            return Ok(H2Event::Trailers { stream_id });
        }
        let head = validate_h2_request(&self.scratch, &self.config.header_security)?;
        let body = BodyTracker::new(head.content_length, self.config.max_body)?;
        if end_stream {
            body.finish()?;
        }
        self.insert_stream(stream_id, if end_stream { StreamState::HalfClosedRemote } else { StreamState::Open }, body);
        self.control_frame_streak = 0;
        Ok(H2Event::RequestHeaders { stream_id, head, end_stream })
    }

    fn handle_data(&mut self, stream_id: u32, end_stream: bool, data: &[u8], flow_len: i64) -> Result<(), H2Error> {
        if flow_len > self.conn_recv_window {
            return Err(match self.stream_state(stream_id) {
                StreamState::Idle => H2Error::ProtocolError,
                StreamState::HalfClosedRemote | StreamState::Closed => H2Error::StreamClosed,
                StreamState::Open | StreamState::HalfClosedLocal => H2Error::FlowControlError,
            });
        }
        let last_remote = self.last_remote_stream_id;
        let Some(entry) = self.get_stream_mut(stream_id) else {
            return Err(if stream_id > 0 && stream_id <= last_remote && (stream_id & 1) == 1 { H2Error::StreamClosed } else { H2Error::ProtocolError });
        };
        ensure!(entry.state != StreamState::HalfClosedRemote, H2Error::StreamClosed);
        ensure!(flow_len <= entry.recv_window, H2Error::FlowControlError);
        entry.recv_window -= flow_len;
        let body_res = entry.body.push(data.len()).and_then(|()| if end_stream { entry.body.finish() } else { Ok(()) });
        self.conn_recv_window -= flow_len;
        if let Err(e) = body_res {
            self.remove_stream(stream_id);
            return Err(e);
        }
        if data.is_empty() && !end_stream {
            self.record_control_frame()?;
        } else {
            self.control_frame_streak = 0;
        }
        if end_stream {
            self.close_stream_remote(stream_id);
        }
        Ok(())
    }
}
