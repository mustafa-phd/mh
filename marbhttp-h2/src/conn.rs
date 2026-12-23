//! RFC 9113 HTTP/2 connection and stream state machine with security hardening and body-length enforcement.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use marbhttp_header::span::{parse_request_secure, Request as Http1Request, RequestN, SecureStatus};
use marbhttp_header_secure::binary_http::BodyTracker;
use marbhttp_header_secure::SecureConfig;

use crate::error::{ErrorCode, H2Error};
use crate::frame::{
    encode_frame, encode_settings, parse_frame, write_client_preface, Frame, FrameType, PrioritySpec, Setting, SettingId, DEFAULT_INITIAL_WINDOW_SIZE, FRAME_HEADER_LEN, MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE,
    MIN_MAX_FRAME_SIZE,
};
use crate::h2c::{validate_and_extract_h2c_upgrade, SettingsBuf};
use crate::hpack::{HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, DEFAULT_HEADER_TABLE_SIZE};
use crate::validate::{validate_h2_request, validate_h2_response, validate_h2_trailers, Framing, H2RequestHead, H2ResponseHead, RequestMethod};

doc_enum! {
    /// Endpoint role for an [`H2Connection`] (RFC 9113 §5.1.1).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum H2Role {
        Server => "Server role: accepts client-initiated odd streams and emits responses.";
        Client => "Client role: initiates odd streams and receives server responses.";
    }
}

impl_default!(H2Role => Self::Server);

macro_rules! define_h2_config {
    ($($field:ident: $ty:ty = $default:expr, $setter:ident($arg:ident) = $val:expr, $doc:literal;)*) => {
        /// Security-hardened configuration for an [`H2Connection`].
        #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct H2Config { $(#[doc = $doc] pub $field: $ty,)* }
        impl H2Config {
            /// Creates a fail-closed HTTP/2 configuration with RFC 9113 defaults and DoS guards.
            pub const fn new() -> Self { Self { $($field: $default,)* } }
            $(#[doc = $doc] pub const fn $setter(mut self, $arg: $ty) -> Self { self.$field = $val; self })*
        }
        impl Default for H2Config { fn default() -> Self { Self::new() } }
    };
}

define_h2_config! {
    max_frame_size: u32 = MIN_MAX_FRAME_SIZE, with_max_frame_size(v) = match v { ..MIN_MAX_FRAME_SIZE => MIN_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE.. => MAX_MAX_FRAME_SIZE, v => v }, "Maximum accepted frame payload size (`16_384..=16_777_215`, default `16_384`).";
    max_header_list_size: usize = 65_536, with_max_header_list_size(v) = v, "Maximum decoded header list size in RFC 9113 §6.5.2 bytes (default `65_536`).";
    max_concurrent_streams: u32 = 100, with_max_concurrent_streams(v) = v, "Maximum concurrent active remote streams (default `100`).";
    max_continuation_frames: u32 = 8, with_max_continuation_frames(v) = v, "Maximum `CONTINUATION` frames allowed per header block (flood protection, default `8`).";
    max_rst_stream_per_conn: u32 = 100, with_max_rst_stream_per_conn(v) = v, "Maximum `RST_STREAM` frames allowed per connection (CVE-2023-44487 Rapid Reset guard, default `100`).";
    max_control_frames: u32 = 1_000, with_max_control_frames(v) = v, "Maximum consecutive control or empty `DATA` frames allowed without productive request/data progress (default `1_000`).";
    initial_window_size: u32 = DEFAULT_INITIAL_WINDOW_SIZE, with_initial_window_size(v) = if v > MAX_WINDOW_SIZE { MAX_WINDOW_SIZE } else { v }, "Initial stream flow-control window size (`0..=2^31 - 1`, default `65_535`).";
    header_table_size: usize = DEFAULT_HEADER_TABLE_SIZE, with_header_table_size(v) = v, "HPACK `SETTINGS_HEADER_TABLE_SIZE` upper bound (default `4096`).";
    header_security: SecureConfig = SecureConfig::new(), with_header_security(v) = v, "`marbhttp-header-secure` policy applied to decoded HTTP/2 headers.";
    max_body: u64 = 16 * 1024 * 1024, with_max_body(v) = v, "Maximum allowed request body size in bytes across `DATA` frames (default `16 MiB`).";
    allow_h2c_upgrade: bool = true, with_allow_h2c_upgrade(v) = v, "Whether HTTP/1.1 `Upgrade: h2c` cleartext upgrades are permitted (default `true`).";
    role: H2Role = H2Role::Server, with_role(v) = v, "Connection endpoint role (`Server` or `Client`, default `Server`).";
    enable_connect_protocol: bool = false, with_enable_connect_protocol(v) = v, "Whether to advertise RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`0x08`, default `false`).";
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

#[derive(Clone, Debug)]
struct StreamEntry {
    state: StreamState,
    recv_window: i64,
    send_window: i64,
    body: BodyTracker,
    headers_received: bool,
    local_headers_sent: bool,
    request_method: RequestMethod,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeaderBlockKind {
    Request,
    Response,
    Trailers,
}

#[derive(Clone, Debug)]
struct ContinuationState {
    stream_id: u32,
    end_stream: bool,
    kind: HeaderBlockKind,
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
        InformationalResponse => "A validated HTTP/2 `1xx` informational response head (client role).\n\nSpans inside `head` index into [`H2Connection::header_scratch`]." { stream_id: u32 => "Stream identifier.", head: H2ResponseHead => "Validated 1xx response head metadata.", }
        Response => "A complete, HPACK-decoded, and `marbhttp-header-secure`-validated HTTP/2 final response head (client role).\n\nSpans inside `head` index into [`H2Connection::header_scratch`]." { stream_id: u32 => "Stream identifier.", head: H2ResponseHead => "Validated response head metadata.", end_stream: bool => "Whether `END_STREAM` was set on the `HEADERS` frame.", }
        Trailers => "A complete, validated HTTP/2 trailing header block (spans in [`H2Connection::header_scratch`])." { stream_id: u32 => "Stream identifier.", }
        Data => "A validated `DATA` frame payload for `stream_id`." { stream_id: u32 => "Stream identifier.", data: &'a [u8] => "Unpadded application payload slice.", end_stream: bool => "Whether `END_STREAM` was set.", }
        ContinuationPending => "A `HEADERS` or `CONTINUATION` frame without `END_HEADERS` was buffered." { stream_id: u32 => "Stream identifier awaiting further `CONTINUATION` frames.", }
        Ignored => "An unknown extension frame was ignored per RFC 9113 §4.1." { frame_type: FrameType => "Unknown frame type.", stream_id: u32 => "Stream identifier.", }
    }
}

#[derive(Clone, Debug)]
struct OutboundEncoder {
    hpack: HpackEncoder,
    buf: Vec<u8>,
}

/// RFC 9113 HTTP/2 connection and stream state machine supporting both server and client roles.
#[derive(Clone, Debug)]
pub struct H2Connection {
    config: H2Config,
    preface_received: bool,
    hpack: HpackDecoder,
    scratch: HeaderBlockScratch,
    outbound: Option<Box<OutboundEncoder>>,
    primary_stream: Option<(u32, StreamEntry)>,
    streams: BTreeMap<u32, StreamEntry>,
    last_remote_stream_id: u32,
    last_local_stream_id: u32,
    next_local_stream_id: u32,
    conn_recv_window: i64,
    conn_send_window: i64,
    remote_initial_window_size: u32,
    remote_max_frame_size: u32,
    remote_header_table_size: usize,
    remote_max_concurrent_streams: Option<u32>,
    remote_enable_connect_protocol: bool,
    local_goaway_last_stream_id: Option<u32>,
    remote_goaway_last_stream_id: Option<u32>,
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

#[inline]
fn write_header_frames(stream_id: u32, end_stream: bool, block: &[u8], max_frame_size: u32, out: &mut Vec<u8>) -> Result<usize, H2Error> {
    let (start, max_f) = (out.len(), max_frame_size as usize);
    let (first, mut rem) = block.split_at(block.len().min(max_f));
    encode_frame(&Frame::Headers { stream_id, end_stream, end_headers: rem.is_empty(), priority: None, header_block: first, pad_len: 0 }, out)?;
    while !rem.is_empty() {
        let (chunk, next) = rem.split_at(rem.len().min(max_f));
        encode_frame(&Frame::Continuation { stream_id, end_headers: next.is_empty(), header_block: chunk }, out)?;
        rem = next;
    }
    Ok(out.len() - start)
}

impl H2Connection {
    /// Creates a new [`H2Connection`] using `config` (defaults to [`H2Role::Server`]).
    pub fn new(mut config: H2Config) -> Self {
        config.max_frame_size = config.max_frame_size.clamp(MIN_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE);
        config.initial_window_size = config.initial_window_size.min(MAX_WINDOW_SIZE);
        let next_local_stream_id = match config.role {
            H2Role::Client => 1,
            H2Role::Server => 2,
        };
        Self {
            hpack: HpackDecoder::new(config.header_table_size),
            scratch: HeaderBlockScratch::new(),
            outbound: None,
            primary_stream: None,
            streams: BTreeMap::new(),
            last_remote_stream_id: 0,
            last_local_stream_id: 0,
            next_local_stream_id,
            conn_recv_window: DEFAULT_INITIAL_WINDOW_SIZE as i64,
            conn_send_window: DEFAULT_INITIAL_WINDOW_SIZE as i64,
            remote_initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            remote_max_frame_size: MIN_MAX_FRAME_SIZE,
            remote_header_table_size: DEFAULT_HEADER_TABLE_SIZE,
            remote_max_concurrent_streams: None,
            remote_enable_connect_protocol: false,
            local_goaway_last_stream_id: None,
            remote_goaway_last_stream_id: None,
            rst_stream_count: 0,
            control_frame_streak: 0,
            continuation: None,
            config,
            preface_received: false,
        }
    }

    /// Creates a new client-role [`H2Connection`] with the given [`H2Config`].
    pub fn new_client(config: H2Config) -> Self {
        Self::new(config.with_role(H2Role::Client))
    }

    /// Creates a new [`H2Connection`] with an explicit [`H2Role`].
    pub fn with_role(config: H2Config, role: H2Role) -> Self {
        Self::new(config.with_role(role))
    }

    pub_getters! {
        #[inline] const config(&self) -> &H2Config => &self.config, "Returns the active [`H2Config`].";
        #[inline] const role(&self) -> H2Role => self.config.role, "Returns the endpoint [`H2Role`].";
        #[inline] const preface_received(&self) -> bool => self.preface_received, "Returns `true` after the 24-byte client connection preface has been verified.";
        #[inline] const conn_send_window(&self) -> i64 => self.conn_send_window, "Returns the current connection-level send window.";
        #[inline] const conn_recv_window(&self) -> i64 => self.conn_recv_window, "Returns the current connection-level receive window.";
        #[inline] const rst_stream_count(&self) -> u32 => self.rst_stream_count, "Returns the total number of `RST_STREAM` frames observed on this connection.";
        #[inline] const remote_initial_window_size(&self) -> u32 => self.remote_initial_window_size, "Returns the peer's advertised `SETTINGS_INITIAL_WINDOW_SIZE`.";
        #[inline] const remote_max_frame_size(&self) -> u32 => self.remote_max_frame_size, "Returns the peer's advertised `SETTINGS_MAX_FRAME_SIZE`.";
        #[inline] const local_enable_connect_protocol(&self) -> bool => self.config.enable_connect_protocol, "Returns whether RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL` is enabled locally.";
        #[inline] const peer_enable_connect_protocol(&self) -> bool => self.remote_enable_connect_protocol, "Returns whether the peer has advertised RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`.";
        #[inline] const last_remote_stream_id(&self) -> u32 => self.last_remote_stream_id, "Returns the highest peer-initiated stream identifier processed so far.";
        #[inline] const last_local_stream_id(&self) -> u32 => self.last_local_stream_id, "Returns the highest locally-initiated stream identifier sent so far.";
        #[inline] const local_goaway_last_stream_id(&self) -> Option<u32> => self.local_goaway_last_stream_id, "Returns the `last_stream_id` sent in our `GOAWAY` frame, if any.";
        #[inline] const remote_goaway_last_stream_id(&self) -> Option<u32> => self.remote_goaway_last_stream_id, "Returns the `last_stream_id` received in a peer `GOAWAY` frame, if any.";
        #[inline] const header_scratch(&self) -> &HeaderBlockScratch => &self.scratch, "Returns the reusable [`HeaderBlockScratch`] containing the most recently decoded header block.";
        #[inline] active_stream_count(&self) -> usize => usize::from(self.primary_stream.is_some()) + self.streams.len(), "Returns the number of currently active (non-closed) streams.";
        #[inline] stream_recv_window(&self, stream_id: u32) -> Option<i64> => self.get_stream(stream_id).map(|e| e.recv_window), "Returns the current receive flow-control window of active `stream_id`, if open.";
        #[inline] stream_send_window(&self, stream_id: u32) -> Option<i64> => self.get_stream(stream_id).map(|e| e.send_window), "Returns the current send flow-control window of active `stream_id`, if open.";
        stream_state(&self, stream_id: u32) -> StreamState => self.get_stream(stream_id).map_or_else(|| if self.is_known_closed(stream_id) { StreamState::Closed } else { StreamState::Idle }, |e| e.state), "Returns the current [`StreamState`] of `stream_id`.";
    }

    #[inline(always)]
    const fn is_peer_initiated(&self, stream_id: u32) -> bool {
        stream_id > 0 && ((stream_id & 1) == 1) == matches!(self.config.role, H2Role::Server)
    }

    #[inline(always)]
    const fn is_local_initiated(&self, stream_id: u32) -> bool {
        stream_id > 0 && ((stream_id & 1) == 1) == matches!(self.config.role, H2Role::Client)
    }

    #[inline(always)]
    const fn is_known_closed(&self, stream_id: u32) -> bool {
        (self.is_peer_initiated(stream_id) && stream_id <= self.last_remote_stream_id) || (self.is_local_initiated(stream_id) && stream_id <= self.last_local_stream_id)
    }

    #[inline]
    fn encode_and_write_headers(&mut self, stream_id: u32, end_stream: bool, out: &mut Vec<u8>, encode: impl FnOnce(&mut HpackEncoder, &mut Vec<u8>)) -> Result<usize, H2Error> {
        let (cap, max_f) = (self.remote_header_table_size, self.remote_max_frame_size);
        let ob = self.outbound.get_or_insert_with(|| Box::new(OutboundEncoder { hpack: HpackEncoder::new(cap), buf: Vec::new() }));
        ob.buf.clear();
        encode(&mut ob.hpack, &mut ob.buf);
        write_header_frames(stream_id, end_stream, &ob.buf, max_f, out)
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
    fn insert_stream(&mut self, stream_id: u32, state: StreamState, body: BodyTracker, headers_received: bool, local_headers_sent: bool, request_method: RequestMethod) {
        let entry = StreamEntry { state, recv_window: self.config.initial_window_size as i64, send_window: self.remote_initial_window_size as i64, body, headers_received, local_headers_sent, request_method };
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
        ensure!(config.role == H2Role::Server, H2Error::ProtocolError);
        ensure!(config.max_concurrent_streams > 0, H2Error::MaxConcurrentStreamsExceeded);
        let (mut conn, mut settings_buf) = (Self::new(config), SettingsBuf::new());
        let head = validate_and_extract_h2c_upgrade(raw, req, prevalidated, &conn.config, &mut settings_buf, &mut conn.scratch)?;
        conn.apply_remote_settings(settings_buf.as_slice())?;
        conn.last_remote_stream_id = 1;
        let method = head.request_method(&conn.scratch);
        conn.insert_stream(1, StreamState::HalfClosedRemote, BodyTracker::new(head.content_length, conn.config.max_body)?, true, false, method);
        Ok((conn, head))
    }

    /// Replenishes the connection (`stream_id == 0`) or stream (`stream_id > 0`) receive flow-control window
    /// after the application consumes `DATA` and emits a `WINDOW_UPDATE` frame.
    pub fn replenish_recv_window(&mut self, stream_id: u32, increment: u32) -> Result<(), H2Error> {
        ensure!(increment != 0 && increment <= MAX_WINDOW_SIZE, H2Error::WindowOverflow);
        if stream_id == 0 {
            return add_window(&mut self.conn_recv_window, increment as i64);
        }
        let closed = self.is_known_closed(stream_id);
        if let Some(entry) = self.get_stream_mut(stream_id) {
            add_window(&mut entry.recv_window, increment as i64)
        } else if closed {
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

    /// Appends the 24-byte client connection preface to `out` (client role only).
    pub fn write_client_preface(&mut self, out: &mut Vec<u8>) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        Ok(write_client_preface(out))
    }

    /// Encodes a client request (`HEADERS` + `CONTINUATION` if needed) into `out`, returning the allocated odd stream ID.
    pub fn send_request(&mut self, headers: &[(&[u8], &[u8])], end_stream: bool, out: &mut Vec<u8>) -> Result<u32, H2Error> {
        let method = headers.iter().find(|&&(n, _)| n == b":method").map_or(RequestMethod::Other, |&(_, v)| RequestMethod::from_bytes(v));
        self.send_request_inner(end_stream, method, out, |enc, buf| enc.encode_into(headers, buf))
    }

    /// Encodes a client request with per-header [`IndexingMode`] control into `out`, returning the allocated odd stream ID.
    pub fn send_request_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], end_stream: bool, out: &mut Vec<u8>) -> Result<u32, H2Error> {
        let method = headers.iter().find(|&&(n, _, _)| n == b":method").map_or(RequestMethod::Other, |&(_, v, _)| RequestMethod::from_bytes(v));
        self.send_request_inner(end_stream, method, out, |enc, buf| enc.encode_headers_with_modes(headers, buf))
    }

    fn send_request_inner(&mut self, end_stream: bool, method: RequestMethod, out: &mut Vec<u8>, encode: impl FnOnce(&mut HpackEncoder, &mut Vec<u8>)) -> Result<u32, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        let stream_id = self.next_local_stream_id;
        ensure!(stream_id <= 0x7FFF_FFFF, H2Error::InvalidStreamId);
        ensure!(self.remote_goaway_last_stream_id.is_none_or(|last| stream_id <= last), H2Error::RefusedStream);
        ensure!(self.remote_max_concurrent_streams.is_none_or(|max| self.active_stream_count() < max as usize), H2Error::MaxConcurrentStreamsExceeded);
        self.encode_and_write_headers(stream_id, end_stream, out, encode)?;
        self.next_local_stream_id = stream_id.saturating_add(2);
        self.last_local_stream_id = stream_id;
        let state = if end_stream { StreamState::HalfClosedLocal } else { StreamState::Open };
        self.insert_stream(stream_id, state, BodyTracker::new(None, self.config.max_body)?, false, true, method);
        Ok(stream_id)
    }

    /// Encodes a server `1xx` informational response (`HEADERS` + `CONTINUATION` if needed) into `out`.
    pub fn send_informational_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        let is_1xx = headers.iter().any(|&(n, v)| n == b":status" && v.len() == 3 && v[0] == b'1' && v[1].is_ascii_digit() && v[2].is_ascii_digit());
        ensure!(is_1xx, H2Error::InvalidPseudoHeader);
        let closed = self.is_known_closed(stream_id);
        let Some(entry) = self.get_stream(stream_id) else {
            return Err(if closed { H2Error::StreamClosed } else { H2Error::ProtocolError });
        };
        ensure!(matches!(entry.state, StreamState::Open | StreamState::HalfClosedRemote), H2Error::StreamClosed);
        ensure!(!entry.local_headers_sent, H2Error::ProtocolError);
        self.encode_and_write_headers(stream_id, false, out, |enc, buf| enc.encode_into(headers, buf))
    }

    /// Encodes a server final response (`HEADERS` + `CONTINUATION` if needed) into `out`.
    pub fn send_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool, out: &mut Vec<u8>) -> Result<usize, H2Error> {
        self.send_response_inner(stream_id, end_stream, out, |enc, buf| enc.encode_into(headers, buf))
    }

    /// Encodes a server final response with per-header [`IndexingMode`] control into `out`.
    pub fn send_response_with_modes(&mut self, stream_id: u32, headers: &[(&[u8], &[u8], IndexingMode)], end_stream: bool, out: &mut Vec<u8>) -> Result<usize, H2Error> {
        self.send_response_inner(stream_id, end_stream, out, |enc, buf| enc.encode_headers_with_modes(headers, buf))
    }

    fn send_response_inner(&mut self, stream_id: u32, end_stream: bool, out: &mut Vec<u8>, encode: impl FnOnce(&mut HpackEncoder, &mut Vec<u8>)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        let closed = self.is_known_closed(stream_id);
        let Some(entry) = self.get_stream(stream_id) else {
            return Err(if closed { H2Error::StreamClosed } else { H2Error::ProtocolError });
        };
        ensure!(matches!(entry.state, StreamState::Open | StreamState::HalfClosedRemote), H2Error::StreamClosed);
        ensure!(!entry.local_headers_sent, H2Error::ProtocolError);
        let written = self.encode_and_write_headers(stream_id, end_stream, out, encode)?;
        if let Some(e) = self.get_stream_mut(stream_id) {
            e.local_headers_sent = true;
        }
        if end_stream {
            self.close_local(stream_id);
        }
        Ok(written)
    }

    /// Encodes trailing `HEADERS` (`END_STREAM`, splitting into `CONTINUATION` if needed) into `out`.
    pub fn send_trailers(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) -> Result<usize, H2Error> {
        self.send_trailers_inner(stream_id, out, |enc, buf| enc.encode_into(headers, buf))
    }

    /// Encodes trailing `HEADERS` with per-header [`IndexingMode`] control into `out`.
    pub fn send_trailers_with_modes(&mut self, stream_id: u32, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>) -> Result<usize, H2Error> {
        self.send_trailers_inner(stream_id, out, |enc, buf| enc.encode_headers_with_modes(headers, buf))
    }

    fn send_trailers_inner(&mut self, stream_id: u32, out: &mut Vec<u8>, encode: impl FnOnce(&mut HpackEncoder, &mut Vec<u8>)) -> Result<usize, H2Error> {
        let closed = self.is_known_closed(stream_id);
        let Some(entry) = self.get_stream(stream_id) else {
            return Err(if closed { H2Error::StreamClosed } else { H2Error::ProtocolError });
        };
        ensure!(matches!(entry.state, StreamState::Open | StreamState::HalfClosedRemote), H2Error::StreamClosed);
        ensure!(entry.local_headers_sent, H2Error::ProtocolError);
        let written = self.encode_and_write_headers(stream_id, true, out, encode)?;
        self.close_local(stream_id);
        Ok(written)
    }

    /// Encodes `DATA` frame(s) respecting peer `max_frame_size` and deducting connection & stream send windows.
    pub fn send_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool, out: &mut Vec<u8>) -> Result<usize, H2Error> {
        let closed = self.is_known_closed(stream_id);
        let Some(entry) = self.get_stream(stream_id) else {
            return Err(if closed { H2Error::StreamClosed } else { H2Error::ProtocolError });
        };
        ensure!(matches!(entry.state, StreamState::Open | StreamState::HalfClosedRemote), H2Error::StreamClosed);
        ensure!(entry.local_headers_sent, H2Error::ProtocolError);
        let len = data.len() as i64;
        if !data.is_empty() {
            ensure!(len <= self.conn_send_window && len <= entry.send_window, H2Error::FlowControlError);
        }
        let (start, max_f) = (out.len(), self.remote_max_frame_size as usize);
        if data.is_empty() {
            encode_frame(&Frame::Data { stream_id, end_stream, data: &[], pad_len: 0 }, out)?;
        } else {
            let mut rem = data;
            while !rem.is_empty() {
                let (chunk, next) = rem.split_at(rem.len().min(max_f));
                encode_frame(&Frame::Data { stream_id, end_stream: end_stream && next.is_empty(), data: chunk, pad_len: 0 }, out)?;
                rem = next;
            }
            self.conn_send_window -= len;
            if let Some(e) = self.get_stream_mut(stream_id) {
                e.send_window -= len;
            }
        }
        if end_stream {
            self.close_local(stream_id);
        }
        Ok(out.len() - start)
    }

    /// Encodes a `SETTINGS` frame into `out`, validating all parameters and tracking local RFC 8441 state.
    pub fn send_settings(&mut self, settings: &[Setting], out: &mut Vec<u8>) -> Result<usize, H2Error> {
        let mut enable_connect = self.config.enable_connect_protocol;
        for s in settings {
            s.validate()?;
            if s.id == SettingId::EnableConnectProtocol {
                if s.value == 0 {
                    ensure!(!enable_connect, H2Error::ProtocolError);
                } else {
                    enable_connect = true;
                }
            }
        }
        let written = encode_settings(settings, out)?;
        self.config.enable_connect_protocol = enable_connect;
        Ok(written)
    }

    /// Encodes this connection's configured local [`H2Config`] parameters as a `SETTINGS` frame into `out`.
    pub fn send_local_settings(&mut self, out: &mut Vec<u8>) -> Result<usize, H2Error> {
        let mut settings = [
            Setting { id: SettingId::HeaderTableSize, value: self.config.header_table_size.min(u32::MAX as usize) as u32 },
            Setting { id: SettingId::MaxConcurrentStreams, value: self.config.max_concurrent_streams },
            Setting { id: SettingId::InitialWindowSize, value: self.config.initial_window_size },
            Setting { id: SettingId::MaxFrameSize, value: self.config.max_frame_size },
            Setting { id: SettingId::MaxHeaderListSize, value: self.config.max_header_list_size.min(u32::MAX as usize) as u32 },
            Setting { id: SettingId::EnableConnectProtocol, value: 1 },
        ];
        let count = if self.config.enable_connect_protocol {
            6
        } else {
            settings[5].value = 0;
            5
        };
        encode_settings(&settings[..count], out)
    }

    /// Encodes a `SETTINGS ACK` frame into `out`.
    pub fn send_settings_ack(&mut self, out: &mut Vec<u8>) -> Result<usize, H2Error> {
        encode_frame(&Frame::Settings { ack: true, payload: &[] }, out)
    }

    /// Encodes a `PING` or `PING ACK` frame into `out`.
    pub fn send_ping(&mut self, opaque_data: [u8; 8], ack: bool, out: &mut Vec<u8>) -> Result<usize, H2Error> {
        encode_frame(&Frame::Ping { ack, opaque_data }, out)
    }

    /// Replenishes the connection (`stream_id == 0`) or stream receive window and encodes a `WINDOW_UPDATE` frame into `out`.
    pub fn send_window_update(&mut self, stream_id: u32, increment: u32, out: &mut Vec<u8>) -> Result<usize, H2Error> {
        self.replenish_recv_window(stream_id, increment)?;
        encode_frame(&Frame::WindowUpdate { stream_id, increment }, out)
    }

    /// Resets `stream_id`, removes it from active streams, and encodes a `RST_STREAM` frame into `out`.
    pub fn send_rst_stream(&mut self, stream_id: u32, error_code: ErrorCode, out: &mut Vec<u8>) -> Result<usize, H2Error> {
        ensure!(stream_id != 0 && self.stream_state(stream_id) != StreamState::Idle, H2Error::ProtocolError);
        let written = encode_frame(&Frame::RstStream { stream_id, error_code }, out)?;
        self.remove_stream(stream_id);
        Ok(written)
    }

    /// Records `last_stream_id` (preventing new peer streams above it) and encodes a `GOAWAY` frame into `out`.
    pub fn send_goaway(&mut self, last_stream_id: u32, error_code: ErrorCode, debug_data: &[u8], out: &mut Vec<u8>) -> Result<usize, H2Error> {
        ensure!(last_stream_id <= 0x7FFF_FFFF, H2Error::InvalidStreamId);
        ensure!(self.local_goaway_last_stream_id.is_none_or(|prev| last_stream_id <= prev), H2Error::ProtocolError);
        let written = encode_frame(&Frame::GoAway { last_stream_id, error_code, debug_data }, out)?;
        self.local_goaway_last_stream_id = Some(last_stream_id);
        Ok(written)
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
            Frame::GoAway { last_stream_id, error_code, debug_data } => {
                self.remote_goaway_last_stream_id = Some(self.remote_goaway_last_stream_id.map_or(last_stream_id, |prev| prev.min(last_stream_id)));
                H2Event::GoAway { last_stream_id, error_code, debug_data }
            }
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
            let id = u16::from_be_bytes([c[0], c[1]]);
            let value = u32::from_be_bytes([c[2], c[3], c[4], c[5]]);
            match id {
                0x1 => {
                    self.remote_header_table_size = value as usize;
                    if let Some(ob) = self.outbound.as_mut() {
                        ob.hpack.set_max_table_size(value as usize);
                    }
                }
                0x3 => self.remote_max_concurrent_streams = Some(value),
                0x4 => {
                    let delta = (value as i64) - (self.remote_initial_window_size as i64);
                    self.remote_initial_window_size = value;
                    for entry in self.primary_stream.as_mut().map(|(_, e)| e).into_iter().chain(self.streams.values_mut()) {
                        add_window(&mut entry.send_window, delta)?;
                    }
                }
                0x5 => self.remote_max_frame_size = value,
                0x8 => {
                    ensure!(value <= 1, H2Error::ProtocolError);
                    if value == 0 {
                        ensure!(!self.remote_enable_connect_protocol, H2Error::ProtocolError);
                    } else {
                        self.remote_enable_connect_protocol = true;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn apply_window_update(&mut self, stream_id: u32, increment: u32) -> Result<(), H2Error> {
        if stream_id == 0 {
            return add_window(&mut self.conn_send_window, increment as i64);
        }
        let closed = self.is_known_closed(stream_id);
        if let Some(entry) = self.get_stream_mut(stream_id) {
            add_window(&mut entry.send_window, increment as i64)
        } else if closed {
            Ok(())
        } else {
            Err(H2Error::ProtocolError)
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
        let kind = match self.config.role {
            H2Role::Server => {
                if let Some(entry) = self.get_stream(stream_id) {
                    ensure!(entry.state != StreamState::HalfClosedRemote, H2Error::StreamClosed);
                    ensure!(end_stream, H2Error::ProtocolError);
                    HeaderBlockKind::Trailers
                } else {
                    ensure!(self.is_peer_initiated(stream_id) && stream_id > self.last_remote_stream_id, H2Error::InvalidStreamId);
                    ensure!(self.local_goaway_last_stream_id.is_none_or(|last| stream_id <= last), H2Error::RefusedStream);
                    ensure!(self.active_stream_count() < self.config.max_concurrent_streams as usize, H2Error::MaxConcurrentStreamsExceeded);
                    self.last_remote_stream_id = stream_id;
                    HeaderBlockKind::Request
                }
            }
            H2Role::Client => {
                if let Some(entry) = self.get_stream(stream_id) {
                    ensure!(entry.state != StreamState::HalfClosedRemote, H2Error::StreamClosed);
                    if !entry.headers_received {
                        HeaderBlockKind::Response
                    } else {
                        ensure!(end_stream, H2Error::ProtocolError);
                        HeaderBlockKind::Trailers
                    }
                } else if self.is_known_closed(stream_id) {
                    return Err(H2Error::StreamClosed);
                } else {
                    return Err(H2Error::InvalidStreamId);
                }
            }
        };
        if !end_headers {
            ensure!(header_block.len() <= self.config.max_header_list_size, H2Error::HeaderListTooLarge);
            self.continuation = Some(ContinuationState { stream_id, end_stream, kind, frames_seen: 0, header_block: header_block.to_vec() });
            return Ok(H2Event::ContinuationPending { stream_id });
        }
        self.finalize_header_block(stream_id, end_stream, kind, header_block)
    }

    fn handle_continuation<'a>(&mut self, stream_id: u32, end_headers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        let cont = self.continuation.as_mut().ok_or(H2Error::UnexpectedContinuation)?;
        ensure!(cont.stream_id == stream_id, H2Error::ContinuationRequired);
        cont.frames_seen += 1;
        let kind = cont.kind;
        macro_rules! abort_if {
            ($cond:expr, $err:expr) => {
                if $cond {
                    self.continuation = None;
                    if kind != HeaderBlockKind::Request {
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
        self.finalize_header_block(c.stream_id, c.end_stream, c.kind, &c.header_block)
    }

    fn finalize_header_block<'a>(&mut self, stream_id: u32, end_stream: bool, kind: HeaderBlockKind, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        if let Err(e) = self.hpack.decode_into(header_block, &mut self.scratch, self.config.max_header_list_size) {
            if kind != HeaderBlockKind::Request {
                self.remove_stream(stream_id);
            }
            return Err(e);
        }
        match kind {
            HeaderBlockKind::Trailers => {
                let res = validate_h2_trailers(&self.scratch, &self.config.header_security).and_then(|()| self.get_stream_mut(stream_id).map_or(Ok(()), |e| e.body.finish().map_err(H2Error::from)));
                if let Err(e) = res {
                    self.remove_stream(stream_id);
                    return Err(e);
                }
                self.close_stream_remote(stream_id);
                Ok(H2Event::Trailers { stream_id })
            }
            HeaderBlockKind::Request => {
                let head = validate_h2_request(&self.scratch, &self.config.header_security)?;
                let body = BodyTracker::new(head.content_length, self.config.max_body)?;
                if end_stream {
                    body.finish()?;
                }
                let method = head.request_method(&self.scratch);
                self.insert_stream(stream_id, if end_stream { StreamState::HalfClosedRemote } else { StreamState::Open }, body, true, false, method);
                self.control_frame_streak = 0;
                Ok(H2Event::RequestHeaders { stream_id, head, end_stream })
            }
            HeaderBlockKind::Response => self.finalize_response_block(stream_id, end_stream),
        }
    }

    #[inline(never)]
    fn finalize_response_block<'a>(&mut self, stream_id: u32, end_stream: bool) -> Result<H2Event<'a>, H2Error> {
        let head = match validate_h2_response(&self.scratch, &self.config.header_security) {
            Ok(h) => h,
            Err(e) => {
                self.remove_stream(stream_id);
                return Err(e);
            }
        };
        if head.status < 200 {
            if end_stream {
                self.remove_stream(stream_id);
                return Err(H2Error::ProtocolError);
            }
            self.control_frame_streak = 0;
            return Ok(H2Event::InformationalResponse { stream_id, head });
        }
        let max_body = self.config.max_body;
        if let Some(entry) = self.get_stream_mut(stream_id) {
            let expected = match head.framing(entry.request_method) {
                Framing::NoBody => Some(0),
                Framing::ContentLength(cl) => Some(cl),
                Framing::StreamDelimited => None,
            };
            let body = match BodyTracker::new(expected, max_body).and_then(|b| {
                if end_stream {
                    b.finish()?;
                }
                Ok(b)
            }) {
                Ok(b) => b,
                Err(e) => {
                    self.remove_stream(stream_id);
                    return Err(e.into());
                }
            };
            entry.body = body;
            entry.headers_received = true;
        }
        if end_stream {
            self.close_stream_remote(stream_id);
        }
        self.control_frame_streak = 0;
        Ok(H2Event::Response { stream_id, head, end_stream })
    }

    fn handle_data(&mut self, stream_id: u32, end_stream: bool, data: &[u8], flow_len: i64) -> Result<(), H2Error> {
        if flow_len > self.conn_recv_window {
            return Err(match self.stream_state(stream_id) {
                StreamState::Idle => H2Error::ProtocolError,
                StreamState::HalfClosedRemote | StreamState::Closed => H2Error::StreamClosed,
                StreamState::Open | StreamState::HalfClosedLocal => H2Error::FlowControlError,
            });
        }
        let closed = self.is_known_closed(stream_id);
        let Some(entry) = self.get_stream_mut(stream_id) else {
            return Err(if closed { H2Error::StreamClosed } else { H2Error::ProtocolError });
        };
        ensure!(entry.state != StreamState::HalfClosedRemote, H2Error::StreamClosed);
        ensure!(entry.headers_received, H2Error::ProtocolError);
        ensure!(flow_len <= entry.recv_window, H2Error::FlowControlError);
        entry.recv_window -= flow_len;
        let body_res = entry.body.push(data.len()).and_then(|()| if end_stream { entry.body.finish() } else { Ok(()) });
        self.conn_recv_window -= flow_len;
        if let Err(e) = body_res {
            self.remove_stream(stream_id);
            return Err(e.into());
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
