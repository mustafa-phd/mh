//! RFC 9113 HTTP/2 connection and stream state machine with security hardening, O(1) stream lookup, `h2c` upgrade, RFC 9218 priority scheduling, opt-in Server Push, and body-length enforcement.
//!
//! ```
//! use marbhttp_h2::{H2Config, H2Connection, H2Event};
//! let mut client = H2Connection::new_client_with_seed(H2Config::new(), 0x1234_5678);
//! let mut server = H2Connection::with_seed(H2Config::new(), 0x8765_4321);
//! let mut wire = Vec::new();
//! client.write_client_preface(&mut wire).unwrap();
//! let sid = client.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")], true, &mut wire).unwrap();
//! let pos = server.feed_preface(&wire).unwrap();
//! let (H2Event::RequestHeaders { stream_id, end_stream, .. }, _) = server.feed_frame(&wire[pos..]).unwrap() else { unreachable!() };
//! assert_eq!((stream_id, end_stream), (sid, true));
//! ```

mod inbound;
mod outbound;
mod settings;

pub(crate) use settings::{collect_local_settings, RemoteSettingsState};

use crate::{
    error::{ErrorCode, H2Error, StreamErrorContext},
    frame::{Capsule, CapsuleReader, FrameType, PrioritySpec, StreamPriority, DEFAULT_INITIAL_WINDOW_SIZE, MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE, MIN_MAX_FRAME_SIZE},
    h2c::{decode_h2c_settings_state, parse_h2c_upgrade_into_scratch, precheck_h2c_upgrade, H2cPreLine},
    hpack::{HeaderBlockScratch, HpackDecoder, HpackEncoder, HpackStreamState, DEFAULT_HEADER_TABLE_SIZE},
    lifecycle::{PendingLocalSettings, PendingReply, StreamRecvWindow, TimerState},
    outbound::OutboundEncoder,
    sched::{next_seed32, StreamEntry, StreamInit, StreamQueues, StreamTable, QUEUE_READY, QUEUE_WRITABLE},
    validate::{H2RequestHead, H2ResponseHead, RequestMethod},
};
pub use crate::{h2c, sched::PriorityScheduler};
use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use marbhttp_header_secure::{
    binary_http::{next_intmap_seed, BodyTracker, BoundedIdSet, IntMap, IntSet},
    ByteSink, SecureConfig,
};

macro_rules! h2_getter_aliases { ($s:ident; $($a:ident / $($b:ident)/+ : $t:ty => $e:expr, $d:literal;)*) => { $(#[doc = $d] #[inline] pub const fn $a(&$s) -> $t { $e } $(#[doc = $d] #[inline] pub const fn $b(&$s) -> $t { $s.$a() })+)* }; }

doc_enum! {
    /// Endpoint role for an [`H2Connection`] (RFC 9113 §5.1.1).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum H2Role { Server => "Server role: accepts odd streams and emits responses."; Client => "Client role: initiates odd streams and receives responses."; }
}
impl_default!(H2Role => Self::Server);

/// Declarative RFC 9113 §10.7 outbound padding policy for `DATA`, `HEADERS`, and `PUSH_PROMISE` frames.
///
/// ```
/// use marbhttp_h2::{parse_frame, Frame, H2Config, H2Connection, H2PaddingPolicy};
///
/// assert_eq!(H2PaddingPolicy::BlockAlign(255).normalize(), H2PaddingPolicy::BlockAlign(128));
/// let cfg = H2Config::new().with_outbound_padding(H2PaddingPolicy::Fixed(8));
/// let mut client = H2Connection::new_client(cfg);
/// let mut wire = Vec::new();
/// let sid = client.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")], false, &mut wire).unwrap();
/// wire.clear();
/// client.send_data(sid, b"hello", true, &mut wire).unwrap();
/// let (Frame::Data { data, pad_len, .. }, _) = parse_frame(&wire, 16_384).unwrap() else { unreachable!() };
/// assert_eq!((data, pad_len), (b"hello".as_slice(), 8));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum H2PaddingPolicy {
    /// Disable outbound frame padding (default; uses the unpadded fast path).
    #[default]
    Disabled,
    /// Append a fixed number of zero padding bytes (`0` behaves as [`Self::Disabled`]).
    Fixed(u8),
    /// Align padded frame wire payload length to a multiple of the given block size (`2..=128`; `0` or `1` behaves as [`Self::Disabled`], values above `128` clamp to `128`).
    BlockAlign(u8),
    /// Append a deterministic seeded pseudo-random number of zero padding bytes in `min..=max` (if `min > max`, bounds are swapped).
    RandomRange {
        /// Inclusive minimum padding length in bytes.
        min: u8,
        /// Inclusive maximum padding length in bytes.
        max: u8,
    },
}

impl H2PaddingPolicy {
    /// Normalizes invalid or degenerate padding parameters into canonical form.
    pub const fn normalize(self) -> Self {
        match self {
            Self::Disabled | Self::Fixed(0) | Self::BlockAlign(0 | 1) | Self::RandomRange { min: 0, max: 0 } => Self::Disabled,
            Self::Fixed(n) => Self::Fixed(n),
            Self::BlockAlign(a) => Self::BlockAlign(if a > 128 { 128 } else { a }),
            Self::RandomRange { min, max } => {
                if min == max {
                    Self::Fixed(min)
                } else if min < max {
                    Self::RandomRange { min, max }
                } else {
                    Self::RandomRange { min: max, max: min }
                }
            }
        }
    }
}

macro_rules! define_h2_config {
    ($($field:ident: $ty:ty = $default:expr, $setter:ident($arg:ident) = $val:expr, $doc:literal;)*) => {
        /// Security-hardened configuration for an [`H2Connection`].
        #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct H2Config { $(#[doc = $doc] pub $field: $ty,)* }
        impl H2Config {
            /// Creates a fail-closed HTTP/2 configuration with RFC 9113 defaults and DoS guards.
            ///
            /// Preserves `require_preface = false`, `allow_h2c_upgrade = true`, and
            /// `header_security.require_authority_or_host = false` for backwards compatibility with
            /// cleartext / framing-only callers. For production TLS servers and clients, prefer
            /// [`Self::secure`] (or [`Self::strict`]), which enforces client preface + initial
            /// `SETTINGS`, requires `:authority` / `host`, disables cleartext `h2c` upgrade, and
            /// enables conservative timeout/DoS guards.
            pub const fn new() -> Self { Self { $($field: $default,)* } }
            /// Creates a hardened, secure-by-default production HTTP/2 configuration:
            /// - `require_preface = true` (RFC 9113 §3.4/§3.5 client preface + initial `SETTINGS`)
            /// - `header_security.require_authority_or_host = true` (strict `:authority` / `host` validation)
            /// - `allow_h2c_upgrade = false` (rejects unrequested cleartext `h2c` upgrades; opt in with [`Self::with_h2c_upgrade`])
            /// - `settings_ack_timeout_us = 10_000_000` (10s `SETTINGS` ACK timeout)
            /// - `keep_alive_min_ping_interval_us = 300_000_000` (5m server `PING` strike interval)
            /// - `graceful_shutdown_timeout_us = 5_000_000` (5s graceful `GOAWAY` fallback)
            /// - `max_connection_idle_us = 300_000_000` (5m idle connection timeout)
            pub const fn secure() -> Self {
                Self::new()
                    .with_require_preface(true)
                    .with_header_security(SecureConfig::new().with_require_authority_or_host(true))
                    .with_allow_h2c_upgrade(false)
                    .with_settings_ack_timeout_us(10_000_000)
                    .with_keep_alive_min_ping_interval_us(300_000_000)
                    .with_graceful_shutdown_timeout_us(5_000_000)
                    .with_max_connection_idle_us(300_000_000)
            }
            /// Creates a strict RFC 9113 §3.4/§3.5/§8.3.1 HTTP/2 configuration matching [`Self::secure`].
            pub const fn strict() -> Self { Self::secure() }
            /// Ergonomic alias for [`Self::with_allow_h2c_upgrade`] to explicitly opt in to cleartext `h2c` upgrades.
            pub const fn with_h2c_upgrade(self, v: bool) -> Self { self.with_allow_h2c_upgrade(v) }
            /// Explicitly opts out of strict client preface + initial `SETTINGS` enforcement (`require_preface = false`).
            pub const fn with_lenient_preface(self) -> Self { self.with_require_preface(false) }
            $(#[doc = $doc] pub const fn $setter(mut self, $arg: $ty) -> Self { self.$field = $val; self })*
        }
        impl Default for H2Config { fn default() -> Self { Self::new() } }
    };
}

define_h2_config! {
    max_frame_size: u32 = MIN_MAX_FRAME_SIZE, with_max_frame_size(v) = match v { ..MIN_MAX_FRAME_SIZE => MIN_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE.. => MAX_MAX_FRAME_SIZE, v => v }, "Max accepted frame payload size (`16_384..=16_777_215`).";
    max_send_frame_size: u32 = 0, with_max_send_frame_size(v) = match v { 0 => 0, 1..64 => 64, MAX_MAX_FRAME_SIZE.. => MAX_MAX_FRAME_SIZE, v => v }, "Optional local cap on outbound frame payload size in bytes (`64..=16_777_215`; `0` disables and uses peer `SETTINGS_MAX_FRAME_SIZE`).";
    max_header_list_size: usize = 65_536, with_max_header_list_size(v) = v, "Max decoded header list size in RFC 9113 §6.5.2 bytes.";
    max_concurrent_streams: u32 = 100, with_max_concurrent_streams(v) = v, "Max concurrent active remote streams.";
    max_local_concurrent_streams: u32 = 1_024, with_max_local_concurrent_streams(v) = v, "Local O(1) upper bound on concurrent active locally-initiated outbound streams.";
    max_local_reset_streams: usize = DEFAULT_MAX_LOCAL_RESET_STREAMS, with_max_local_reset_streams(v) = v, "Max locally reset stream IDs retained in the RFC 9113 §5.1 grace window before FIFO eviction (default `1_024`).";
    max_peer_reset_streams: usize = DEFAULT_MAX_PEER_RESET_STREAMS, with_max_peer_reset_streams(v) = v, "Max peer-reset stream IDs retained before FIFO eviction (default `64`).";
    max_settings_entries: usize = DEFAULT_MAX_SETTINGS_ENTRIES, with_max_settings_entries(v) = if v > MAX_SETTINGS_ENTRIES_LIMIT { MAX_SETTINGS_ENTRIES_LIMIT } else { v }, "Max parameters accepted or emitted per `SETTINGS` frame or `h2c` `HTTP2-Settings` header (`0..=4_096`, default `64`).";
    max_continuation_frames: u32 = 8, with_max_continuation_frames(v) = v, "Max `CONTINUATION` frames per header block.";
    max_rst_stream_per_conn: u32 = 100, with_max_rst_stream_per_conn(v) = v, "Max `RST_STREAM` frames or stream errors per connection burst (CVE-2023-44487 / CVE-2025-8671 guard).";
    rst_stream_window_us: u64 = 10_000_000, with_rst_stream_window_us(v) = v, "Token-bucket refill window in microseconds for `max_rst_stream_per_conn` (`0` disables time-based refill).";
    max_control_frames: u32 = 1_000, with_max_control_frames(v) = v, "Max consecutive control, error, or empty `DATA` frames without progress.";
    max_outbound_control_frames: usize = DEFAULT_MAX_OUTBOUND_CONTROL_FRAMES, with_max_outbound_control_frames(v) = v, "Max deferred automatic outbound control replies queued under write backpressure before returning [`H2Error::OutboundControlFrameLimitExceeded`] (default `1_000`).";
    data_frame_budget: Option<u32> = None, with_data_frame_budget(v) = v, "Connection-level small `DATA` framing overhead budget in bytes (`None` defaults to `(initial_connection_window_size / 2).max(25_600)`; `Some(0)` disables).";
    outbound_padding: H2PaddingPolicy = H2PaddingPolicy::Disabled, with_outbound_padding(v) = v.normalize(), "Declarative RFC 9113 §10.7 outbound padding policy for `DATA`, `HEADERS`, and `PUSH_PROMISE` frames.";
    max_informational_responses: u32 = 8, with_max_informational_responses(v) = v, "Max `1xx` informational responses per stream.";
    initial_window_size: u32 = DEFAULT_INITIAL_WINDOW_SIZE, with_initial_window_size(v) = if v > MAX_WINDOW_SIZE { MAX_WINDOW_SIZE } else { v }, "Initial stream flow-control window size (`0..=2^31 - 1`).";
    initial_connection_window_size: u32 = DEFAULT_INITIAL_WINDOW_SIZE, with_initial_connection_window_size(v) = match v { ..DEFAULT_INITIAL_WINDOW_SIZE => DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE.. => MAX_WINDOW_SIZE, v => v },
        "Initial connection receive flow-control window size (`65_535..=2^31 - 1`).";
    window_update_threshold: u32 = 0, with_window_update_threshold(v) = if v > MAX_WINDOW_SIZE { MAX_WINDOW_SIZE } else { v }, "Min accumulated released bytes before `release_capacity` emits a coalesced `WINDOW_UPDATE`.";
    header_table_size: usize = DEFAULT_HEADER_TABLE_SIZE, with_header_table_size(v) = v, "HPACK `SETTINGS_HEADER_TABLE_SIZE` upper bound.";
    encoder_header_table_size: Option<usize> = None, with_encoder_header_table_size(v) = v, "Optional separate HPACK encoder dynamic table cap (`None` defaults to `header_table_size`).";
    use_huffman: bool = true, with_use_huffman(v) = v, "Whether outbound HPACK header encoding uses RFC 7541 Appendix B Huffman compression (default `true`).";
    crumble_cookies: bool = false, with_crumble_cookies(v) = v, "Whether outbound HTTP/2 header encoding automatically splits `cookie` values on `';'` into separate RFC 9113 §8.2.3 `cookie` field lines (default `false`).";
    recombine_cookies: bool = false, with_recombine_cookies(v) = v, "Whether inbound HTTP/2 header decoding automatically recombines multiple RFC 9113 §8.2.3 `cookie` field lines with `\"; \"` in [`H2Connection::header_scratch`] (default `false`).";
    header_security: SecureConfig = SecureConfig::new(), with_header_security(v) = v, "`marbhttp-header-secure` policy applied to decoded HTTP/2 headers.";
    max_body: u64 = 16 * 1024 * 1024, with_max_body(v) = v, "Max allowed request or response body size in bytes across `DATA` frames (exempting established `2xx` `CONNECT` tunnels).";
    allow_h2c_upgrade: bool = true, with_allow_h2c_upgrade(v) = v, "Whether HTTP/1.1 `Upgrade: h2c` cleartext upgrades are permitted.";
    role: H2Role = H2Role::Server, with_role(v) = v, "Connection endpoint role (`Server` or `Client`).";
    enable_push: bool = false, with_enable_push(v) = v, "Opt-in RFC 9113 §8.4 HTTP/2 Server Push (`false` by default for security: clients advertise `SETTINGS_ENABLE_PUSH = 0` and servers reject `send_push_promise`).";
    enable_connect_protocol: bool = false, with_enable_connect_protocol(v) = v, "Whether to advertise RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL`.";
    wt_max_sessions: u32 = 0, with_wt_max_sessions(v) = v, "Maximum concurrent WebTransport-over-HTTP/2 sessions (`SETTINGS_WT_MAX_SESSIONS`, `0x2b60`; `0` disables advertisement, non-zero automatically enables `enable_connect_protocol`).";
    no_rfc7540_priorities: bool = false, with_no_rfc7540_priorities(v) = v, "Whether to advertise RFC 9218 `SETTINGS_NO_RFC7540_PRIORITIES`.";
    require_preface: bool = false, with_require_preface(v) = v, "Enforce RFC 9113 §3.4 client connection preface and mandatory initial `SETTINGS` frame.";
    bdp_auto_tune_stream_window: bool = false, with_bdp_auto_tune_stream_window(v) = v, "Whether [`H2Connection::on_bdp_ping_ack`] also scales local `SETTINGS_INITIAL_WINDOW_SIZE`.";
    bdp_max_window_size: u32 = 0, with_bdp_max_window_size(v) = if v > MAX_WINDOW_SIZE { MAX_WINDOW_SIZE } else { v }, "Max connection receive window for automatic BDP scaling in [`H2Connection::feed_frame_into`] (`0` disables).";
    settings_ack_timeout_us: u64 = 0, with_settings_ack_timeout_us(v) = v, "Timeout in microseconds for unacknowledged local `SETTINGS` (`0` disables).";
    keep_alive_interval_us: u64 = 0, with_keep_alive_interval_us(v) = v, "Idle interval in microseconds before sending a keep-alive `PING` (`0` disables).";
    keep_alive_timeout_us: u64 = 0, with_keep_alive_timeout_us(v) = v, "Timeout in microseconds awaiting a keep-alive `PING ACK` (`0` disables).";
    keep_alive_while_idle: bool = false, with_keep_alive_while_idle(v) = v, "Whether to send keep-alive `PING` probes when no streams are active (`false` by default to avoid `ENHANCE_YOUR_CALM` on idle pooled connections).";
    graceful_shutdown_timeout_us: u64 = 0, with_graceful_shutdown_timeout_us(v) = v, "Fallback timeout in microseconds to emit Phase-2 `GOAWAY(last_remote_stream_id)` if the peer does not acknowledge the Phase-1 graceful-shutdown `PING` (`0` disables).";
    keep_alive_min_ping_interval_us: u64 = 0, with_keep_alive_min_ping_interval_us(v) = v, "Minimum interval in microseconds between incoming client `PING` frames on server connections (`0` disables strike enforcement).";
    keep_alive_permit_without_stream: bool = false, with_keep_alive_permit_without_stream(v) = v, "Whether server connections permit incoming client `PING` frames at `keep_alive_min_ping_interval_us` when no streams are active (`false` enforces a 2-hour idle minimum).";
    keep_alive_max_ping_strikes: u32 = 2, with_keep_alive_max_ping_strikes(v) = v, "Maximum consecutive early client `PING` strikes allowed on server connections before sending `GOAWAY(ENHANCE_YOUR_CALM, \"too_many_pings\")`.";
    max_connection_idle_us: u64 = 0, with_max_connection_idle_us(v) = v, "Server-side maximum idle duration in microseconds with zero active streams before emitting `GOAWAY(NO_ERROR)` (`0` disables).";
    max_connection_age_us: u64 = 0, with_max_connection_age_us(v) = v, "Server-side maximum connection lifetime in microseconds before starting two-phase graceful `GOAWAY` rotation (`0` disables).";
    max_connection_age_grace_us: u64 = 0, with_max_connection_age_grace_us(v) = v, "Server-side grace period in microseconds after max-age rotation begins before returning [`H2Error::ConnectionAgeGraceExpired`] if streams remain active (`0` disables).";
    max_connection_age_jitter_pct: u8 = 10, with_max_connection_age_jitter_pct(v) = if v > 50 { 50 } else { v }, "Percentage (`0..=50`, default `10`) of +/- random jitter applied to `max_connection_age_us` to avoid synchronized reconnect storms.";
}

doc_enum! {
    /// RFC 9113 §5.1 HTTP/2 stream lifecycle state.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum StreamState {
        Idle => "Not opened yet.";
        ReservedLocal => "Reserved locally via outbound `PUSH_PROMISE` (RFC 9113 §5.1).";
        ReservedRemote => "Reserved remotely via inbound `PUSH_PROMISE` (RFC 9113 §5.1).";
        Open => "Open in both directions.";
        HalfClosedRemote => "Remote sent `END_STREAM`.";
        HalfClosedLocal => "Local sent `END_STREAM`.";
        Closed => "Closed.";
    }
}
impl StreamState {
    #[inline(always)]
    pub(crate) const fn is_counted_active(self) -> bool {
        matches!(self, Self::Open | Self::HalfClosedRemote | Self::HalfClosedLocal)
    }
    #[inline(always)]
    pub(crate) const fn has_active_send_window(self) -> bool {
        matches!(self, Self::Open | Self::HalfClosedRemote)
    }
    #[inline(always)]
    pub(crate) const fn has_active_recv_window(self) -> bool {
        matches!(self, Self::Open | Self::HalfClosedLocal)
    }
}

doc_struct_enum! {
    /// Events emitted by [`H2Connection::feed_frame`].
    #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum H2Event<'a> {
        Settings => "Validated `SETTINGS` or `SETTINGS ACK`." { ack: bool => "`ACK` flag.", }
        Ping => "Received `PING` or `PING ACK`." { ack: bool => "`ACK` flag.", opaque_data: [u8; 8] => "8-byte opaque payload.", }
        WindowUpdate => "Received `WINDOW_UPDATE`." { stream_id: u32 => "Target stream ID (`0` for connection).", increment: u32 => "Applied window increment.", }
        GoAway => "Received `GOAWAY`." { last_stream_id: u32 => "Highest stream ID processed by peer.", error_code: ErrorCode => "Peer error code.", debug_data: &'a [u8] => "Opaque debug data.", }
        RstStream => "Received `RST_STREAM`." { stream_id: u32 => "Reset stream ID.", error_code: ErrorCode => "Peer error code.", }
        Priority => "Received `PRIORITY`." { stream_id: u32 => "Target stream ID.", priority: PrioritySpec => "Priority spec.", }
        PriorityUpdate => "Received RFC 9218 `PRIORITY_UPDATE` (`0x10`/`0x11`)." { push: bool => "`true` for push (`0x11`), `false` for request (`0x10`).", prioritized_element_id: u32 => "Prioritized stream/push ID.", priority_field_value: &'a [u8] => "Structured Fields priority value.", }
        AltSvc => "Received RFC 7838 `ALTSVC` (`0x0a`) frame." { stream_id: u32 => "Target stream ID (`0` when `origin` is non-empty).", origin: &'a [u8] => "ASCII origin (non-empty only when `stream_id == 0`).", field_value: &'a [u8] => "Alt-Svc field value.", }
        Origin => "Received RFC 8336 `ORIGIN` (`0x0c`) frame (iterate with [`crate::OriginIter`])." { payload: &'a [u8] => "Raw 16-bit length-prefixed ASCII origin entries.", }
        RequestHeaders => "Validated HTTP/2 request head (spans in [`H2Connection::header_scratch`])." { stream_id: u32 => "Stream ID.", head: H2RequestHead => "Request head metadata.", end_stream: bool => "`END_STREAM` flag.", }
        InformationalResponse => "Validated `1xx` informational response head (spans in [`H2Connection::header_scratch`])." { stream_id: u32 => "Stream ID.", head: H2ResponseHead => "1xx response head metadata.", }
        Response => "Validated final response head (spans in [`H2Connection::header_scratch`])." { stream_id: u32 => "Stream ID.", head: H2ResponseHead => "Response head metadata.", end_stream: bool => "`END_STREAM` flag.", }
        Trailers => "Validated trailing header block (spans in [`H2Connection::header_scratch`])." { stream_id: u32 => "Stream ID.", }
        Data => "Validated `DATA` frame payload." { stream_id: u32 => "Stream ID.", data: &'a [u8] => "Unpadded payload slice.", end_stream: bool => "`END_STREAM` flag.", }
        Capsule => "Decoded RFC 9297 HTTP Capsule received on an Extended CONNECT stream." { stream_id: u32 => "Extended CONNECT stream ID.", capsule: Capsule<'a> => "Decoded capsule.", }
        ContinuationPending => "`HEADERS`/`CONTINUATION` without `END_HEADERS` buffered." { stream_id: u32 => "Stream ID awaiting `CONTINUATION`.", }
        PushPromise => "Validated RFC 9113 §8.4 `PUSH_PROMISE` request head (spans in [`H2Connection::header_scratch`]); delivered on clients when `enable_push` is enabled." {
            stream_id: u32 => "Associated client-initiated request stream ID.",
            promised_stream_id: u32 => "Promised server-initiated even stream ID.",
            head: H2RequestHead => "Validated promised request head metadata.",
        }
        PushPromiseCancelled => "Pre-ACK `PUSH_PROMISE` decoded to keep HPACK synchronized; caller should emit `RST_STREAM(CANCEL)` for `promised_stream_id`." { stream_id: u32 => "Associated request stream ID.", promised_stream_id: u32 => "Promised server stream ID to cancel.", }
        ExtensionFrame => "Received registered HTTP/2 extension frame." { frame_type: u8 => "Raw extension frame type identifier.", flags: u8 => "Raw 8-bit frame flags.", stream_id: u32 => "Stream ID (`0` for connection-level).", payload: &'a [u8] => "Zero-copy frame payload slice.", }
        Ignored => "Unknown or grace-window frame ignored per RFC 9113." { frame_type: FrameType => "Frame type.", stream_id: u32 => "Stream ID.", }
    }
}

doc_struct! {
    /// Error outcome of [`H2Connection::feed_frame_into`], preserving consumed input bytes and automatic reply bytes written.
    #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct FeedError { error: H2Error => "Triggering [`H2Error`]."; consumed: usize => "Input wire bytes consumed from `buf`."; written: usize => "Automatic reply bytes written into `out`."; }
}

doc_struct! {
    /// Error outcome of [`H2Connection::feed_frames_batch_progress`], preserving frames emitted and wire bytes consumed before the error.
    #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct BatchFeedError {
        error: H2Error => "Triggering [`H2Error`].";
        frames_consumed: usize => "Number of complete frames processed and emitted before the error.";
        bytes_consumed: usize => "Total input wire bytes consumed from `buf` (including any frame whose state was committed or skipped on a stream error).";
    }
}

doc_struct! {
    /// Point-in-time O(1) observability snapshot of an [`H2Connection`]'s stream counts, DoS guard counters, and HPACK dynamic table sizes.
    ///
    /// ```
    /// use marbhttp_h2::{H2Config, H2Connection, H2ConnectionStats};
    ///
    /// let mut client = H2Connection::new_client(H2Config::new());
    /// let initial: H2ConnectionStats = client.stats();
    /// assert_eq!(initial.active_streams, 0);
    /// assert_eq!(initial.local_open_streams, 0);
    /// assert_eq!(initial.hpack_encoder_table_size, 0);
    ///
    /// let mut wire = Vec::new();
    /// client.send_local_settings(&mut wire).unwrap();
    /// let _sid = client
    ///     .send_request(
    ///         &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")],
    ///         false,
    ///         &mut wire,
    ///     )
    ///     .unwrap();
    /// let after = client.stats();
    /// assert_eq!((after.active_streams, after.local_open_streams, after.pending_settings_acks), (1, 1, 1));
    /// ```
    #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
    pub struct H2ConnectionStats {
        active_streams: usize => "Total currently active (non-closed) streams.";
        local_open_streams: u32 => "Currently open locally-initiated streams.";
        remote_open_streams: u32 => "Currently open peer-initiated streams.";
        reserved_local_streams: u32 => "Currently reserved local streams (outbound `PUSH_PROMISE`).";
        reserved_remote_streams: u32 => "Currently reserved remote streams (inbound `PUSH_PROMISE`).";
        rst_stream_count: u32 => "Current `RST_STREAM` and peer-induced stream error counter.";
        control_frame_streak: u32 => "Current consecutive control, error, or empty `DATA` frame streak.";
        data_frame_overhead: u32 => "Current accumulated small `DATA` frame overhead in bytes.";
        pending_settings_acks: u32 => "Number of unacknowledged local `SETTINGS` frames in flight.";
        hpack_decoder_table_size: usize => "Current HPACK decoder dynamic table size in bytes.";
        hpack_encoder_table_size: usize => "Current HPACK encoder dynamic table size in bytes (`0` if encoder not yet initialized).";
    }
}

pub(super) const MAX_PENDING_PRIORITIES: usize = 64;
pub(crate) const MAX_PENDING_LOCAL_SETTINGS: usize = 64;
pub(super) const DEFAULT_MAX_LOCAL_RESET_STREAMS: usize = 1_024;
pub(super) const DEFAULT_MAX_PEER_RESET_STREAMS: usize = 64;
pub(super) const DEFAULT_MAX_OUTBOUND_CONTROL_FRAMES: usize = 1_000;
const MAX_PENDING_EOF_CAPSULES: usize = 64;
const MAX_REMOTE_EXTENSION_SETTINGS: usize = 32;
pub(crate) const DEFAULT_MAX_SETTINGS_ENTRIES: usize = 64;
pub(crate) const MAX_SETTINGS_ENTRIES_LIMIT: usize = 4_096;
pub(crate) const MAX_LOCAL_SETTINGS_COUNT: usize = 14;
pub(super) const IDLE_MIN_PING_INTERVAL_US: u64 = 7_200_000_000;
pub(super) const DEFAULT_PRE_ACK_MAX_CONCURRENT_STREAMS: u32 = 100;
pub(crate) const DATA_FRAME_OVERHEAD_THRESHOLD: usize = 64;
const DEFAULT_MIN_DATA_FRAME_BUDGET: u32 = 25_600;
const RST_DECAY_CLEAN_STREAMS: u8 = 8;
pub(super) const FLAG_METHOD_MASK: u16 = 3 << 3;
pub(super) const F_FAST_READY: u16 = 1 << 0;
pub(super) const F_PREFACE_RECV: u16 = 1 << 1;
pub(super) const F_REM_SETTINGS_RECV: u16 = 1 << 2;
pub(super) const F_LOC_SETTINGS_SENT: u16 = 1 << 3;
pub(super) const F_LOC_PUSH_DISABLED: u16 = 1 << 4;
pub(crate) const F_CONN_WIN_ANNOUNCED: u16 = 1 << 5;
pub(super) const F_REM_EXT_CONNECT: u16 = 1 << 6;
pub(super) const F_SERVER: u16 = 1 << 7;
pub(super) const F_LOC_NO_PRIO_SET: u16 = 1 << 8;
pub(super) const F_LOC_NO_PRIO_VAL: u16 = 1 << 9;
pub(super) const F_REM_NO_PRIO_SET: u16 = 1 << 10;
pub(super) const F_REM_NO_PRIO_VAL: u16 = 1 << 11;
pub(super) const F_REM_PUSH_DISABLED: u16 = 1 << 12;
pub(super) const F_HAS_REM_MAX_HDR_LIST: u16 = 1 << 13;
pub(super) const F_HAS_REM_MAX_CONCURRENT: u16 = 1 << 14;
pub(super) const F_RECOMBINE_COOKIES: u16 = 1 << 15;
pub(crate) const GOAWAY_NONE: u32 = 0;

#[inline(always)]
pub(super) const fn is_builtin_frame_type(frame_type: u8) -> bool {
    matches!(frame_type, 0x00..=0x09 | 0x0a | 0x0c | 0x10 | 0x11)
}
#[inline]
pub(super) fn is_valid_h2_field_value(value: &[u8]) -> bool {
    if let (Some(&f), Some(&l)) = (value.first(), value.last())
        && (matches!(f, b' ' | b'\t') || matches!(l, b' ' | b'\t'))
    {
        return false;
    }
    !value.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f)
}
#[inline]
fn int_map_with_seed<V>(seed: u64) -> IntMap<V> {
    if seed != 0 {
        IntMap::with_seed(seed)
    } else {
        IntMap::new()
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct ExtState {
    pub(super) extension_frame_mask: [u64; 4],
    pub(super) remote_ext_settings: IntMap<u32>,
    pub(super) remote_ext_setting_ids: Vec<u16>,
}
impl ExtState {
    #[inline]
    fn with_seed(seed: u64) -> Self {
        Self { extension_frame_mask: [0; 4], remote_ext_settings: int_map_with_seed(seed), remote_ext_setting_ids: Vec::new() }
    }
    #[inline(always)]
    const fn ext_frame_bit(frame_type: u8) -> (usize, u64) {
        ((frame_type >> 6) as usize, 1u64 << (frame_type & 63))
    }
    #[inline(always)]
    fn set_ext_frame(&mut self, frame_type: u8, set: bool) {
        let (word, bit) = Self::ext_frame_bit(frame_type);
        if set {
            self.extension_frame_mask[word] |= bit;
        } else {
            self.extension_frame_mask[word] &= !bit;
        }
    }
    #[inline(always)]
    const fn has_ext_frame(&self, frame_type: u8) -> bool {
        let (word, bit) = Self::ext_frame_bit(frame_type);
        (self.extension_frame_mask[word] & bit) != 0
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct CapsuleState {
    pub(super) capsule_readers: IntMap<CapsuleReader>,
    pub(super) capsule_buffered_bytes: usize,
    pending_eof_capsule_queue: VecDeque<u32>,
    pub(super) pending_eof_capsules: IntSet,
}
impl CapsuleState {
    #[inline]
    fn with_seed(seed: u64) -> Self {
        Self { capsule_readers: int_map_with_seed(seed), capsule_buffered_bytes: 0, pending_eof_capsule_queue: VecDeque::new(), pending_eof_capsules: if seed != 0 { IntSet::with_seed(seed) } else { IntSet::new() } }
    }
    #[inline]
    fn record_pending_eof(&mut self, sid: u32) {
        if self.pending_eof_capsules.insert(sid as u64) {
            if self.pending_eof_capsule_queue.len() >= MAX_PENDING_EOF_CAPSULES {
                self.pending_eof_capsule_queue.retain(|&id| self.pending_eof_capsules.contains(id as u64));
                if self.pending_eof_capsule_queue.len() >= MAX_PENDING_EOF_CAPSULES
                    && let Some(ev) = self.pending_eof_capsule_queue.pop_front()
                {
                    self.pending_eof_capsules.remove(ev as u64);
                    if let Some(r) = self.capsule_readers.remove(ev as u64) {
                        self.capsule_buffered_bytes = self.capsule_buffered_bytes.saturating_sub(r.buffered_len());
                    }
                }
            }
            self.pending_eof_capsule_queue.push_back(sid);
        }
    }
    #[inline]
    fn take_pending_eof(&mut self, sid: u32) -> bool {
        if !self.pending_eof_capsules.remove(sid as u64) {
            return false;
        }
        if self.pending_eof_capsules.is_empty() {
            self.pending_eof_capsule_queue.clear();
        } else {
            while self.pending_eof_capsule_queue.front().is_some_and(|&f| !self.pending_eof_capsules.contains(f as u64)) {
                self.pending_eof_capsule_queue.pop_front();
            }
        }
        true
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PeerWtSettings {
    pub(crate) max_sessions: Option<u32>,
    pub(crate) initial_max_data: Option<u32>,
    pub(crate) initial_max_stream_data_uni: Option<u32>,
    pub(crate) initial_max_stream_data_bidi: Option<u32>,
    pub(crate) initial_max_streams_uni: Option<u32>,
    pub(crate) initial_max_streams_bidi: Option<u32>,
}

impl PeerWtSettings {
    #[inline]
    pub(crate) fn apply(&mut self, id: crate::frame::SettingId, value: u32) {
        match id {
            crate::frame::SettingId::WtMaxSessions => self.max_sessions = Some(value),
            crate::frame::SettingId::WtInitialMaxData => self.initial_max_data = Some(value),
            crate::frame::SettingId::WtInitialMaxStreamDataUni => self.initial_max_stream_data_uni = Some(value),
            crate::frame::SettingId::WtInitialMaxStreamDataBidi => self.initial_max_stream_data_bidi = Some(value),
            crate::frame::SettingId::WtInitialMaxStreamsUni => self.initial_max_streams_uni = Some(value),
            crate::frame::SettingId::WtInitialMaxStreamsBidi => self.initial_max_streams_bidi = Some(value),
            _ => {}
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ColdQueues {
    pub(super) pending_priorities: IntMap<StreamPriority>,
    pub(super) pending_priority_min_sid: u32,
    pub(crate) stream_recv_windows: IntMap<StreamRecvWindow>,
    pub(crate) stream_pending_release: IntMap<u32>,
    pub(super) out_body_remaining: IntMap<u64>,
    pub(super) large_in_bodies: IntMap<BodyTracker>,
    pub(crate) pending_local_settings: VecDeque<PendingLocalSettings>,
    pub(super) local_reset_streams: BoundedIdSet,
    pub(super) peer_reset_streams: BoundedIdSet,
    pub(super) active_wt_sessions: u32,
    pub(super) goaway_aborted_streams: Vec<u32>,
    pub(super) outbound_pending_min: Option<u32>,
    pub(super) outbound_pending_final: Option<u32>,
    unblocked_log: VecDeque<(u64, u32)>,
    pub(super) pending_replies: VecDeque<PendingReply>,
    pub(super) pending_conn_window_update: bool,
    pub(super) queued_goaway_last_stream_id: u32,
    pub(super) local_goaway_fatal: bool,
    pub(super) queued_goaway_fatal: bool,
    pub(super) local_open_streams: u32,
    pub(super) active_max_frame_size: Option<u32>,
    pub(super) active_max_concurrent_streams: Option<u32>,
    pub(super) active_max_header_list_size: Option<u32>,
    pub(crate) active_initial_window_size: Option<u32>,
    window_epoch: u64,
    pub(crate) active_conn_recv_window: u32,
    pub(crate) pending_conn_release: u32,
    pub(super) peer_header_table_size: Option<u32>,
    pub(super) reserved_remote_streams: u32,
    pub(super) reserved_local_streams: u32,
    pub(crate) clean_stream_completions: u8,
    hash_seed: u64,
    pub(super) padding_rng_state: u64,
    pub(crate) data_frame_overhead: u32,
    pub(crate) small_data_bytes: u32,
    pub(super) control_frame_streak: u32,
    pub(super) continuation: Option<Box<ContinuationState>>,
    pub(crate) timers: Option<Box<TimerState>>,
    pub(super) ext: Option<Box<ExtState>>,
    pub(super) capsules: Option<Box<CapsuleState>>,
    pub(super) local_wt_settings: Option<PeerWtSettings>,
    pub(super) peer_wt_settings: Option<PeerWtSettings>,
}
impl ColdQueues {
    #[inline]
    pub(super) fn new_with_seed(seed: u64) -> Self {
        if seed == 0 {
            return Self::default();
        }
        Self {
            pending_priorities: IntMap::with_seed(seed),
            stream_recv_windows: IntMap::with_seed(seed),
            stream_pending_release: IntMap::with_seed(seed),
            out_body_remaining: IntMap::with_seed(seed),
            large_in_bodies: IntMap::with_seed(seed),
            local_reset_streams: BoundedIdSet::with_seed(seed),
            peer_reset_streams: BoundedIdSet::with_seed(seed),
            hash_seed: seed,
            ..Self::default()
        }
    }
    #[inline]
    pub(crate) fn timers_mut(&mut self) -> &mut TimerState {
        crate::get_or_alloc_boxed(&mut self.timers, TimerState::default)
    }
    #[inline]
    pub(super) fn ext_mut(&mut self) -> &mut ExtState {
        let seed = self.hash_seed;
        crate::get_or_alloc_boxed(&mut self.ext, || ExtState::with_seed(seed))
    }
    #[inline]
    pub(super) fn capsules_mut(&mut self) -> &mut CapsuleState {
        let seed = self.hash_seed;
        crate::get_or_alloc_boxed(&mut self.capsules, || CapsuleState::with_seed(seed))
    }
    #[inline]
    pub(super) fn record_remote_ext_setting(&mut self, id: u16, value: u32) {
        let ext = self.ext_mut();
        if let Some(slot) = ext.remote_ext_settings.get_mut(id as u64) {
            *slot = value;
        } else if ext.remote_ext_settings.len() < MAX_REMOTE_EXTENSION_SETTINGS {
            ext.remote_ext_settings.insert(id as u64, value);
            ext.remote_ext_setting_ids.push(id);
        }
    }
    #[cold]
    #[inline(never)]
    pub(super) fn record_remote_wt_setting(&mut self, id: crate::frame::SettingId, value: u32) {
        self.peer_wt_settings.get_or_insert_with(PeerWtSettings::default).apply(id, value);
    }
    #[inline]
    pub(super) fn record_window_unblocked(&mut self, sid: u32, cap: usize) {
        if self.window_epoch <= 1 {
            self.window_epoch = ((next_seed32() as u64) << 32) | 1;
        }
        self.window_epoch = self.window_epoch.wrapping_add(1);
        if sid == 0 {
            self.unblocked_log.clear();
        } else if self.unblocked_log.len() >= cap {
            self.unblocked_log.pop_front();
        }
        self.unblocked_log.push_back((self.window_epoch, sid));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HeaderBlockKind {
    Request,
    Response,
    Trailers,
    Refused(H2Error),
    Ignored,
    PushPromise { promised_stream_id: u32 },
}

#[derive(Clone, Debug)]
pub(super) struct ContinuationState {
    pub(super) stream_id: u32,
    pub(super) end_stream: bool,
    pub(super) kind: HeaderBlockKind,
    pub(super) frames_seen: u32,
    pub(super) hpack: HpackStreamState,
}

/// Zero-allocation iterator over active `(stream_id, StreamState)` entries in an [`H2Connection`].
#[derive(Clone, Debug)]
pub struct ActiveStreams<'a> {
    streams: &'a StreamTable,
    cur: Option<u32>,
    remaining: usize,
}
impl Iterator for ActiveStreams<'_> {
    type Item = (u32, StreamState);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let slot = self.cur?;
        self.cur = self.streams.next_active(slot);
        self.remaining -= 1;
        let e = self.streams.get_slot(slot);
        Some((e.sid, e.state))
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for ActiveStreams<'_> {}
impl core::iter::FusedIterator for ActiveStreams<'_> {}

/// Zero-allocation iterator over bounded peer extension `(id, value)` `SETTINGS` parameters received by an [`H2Connection`].
#[derive(Clone, Debug)]
pub struct RemoteExtensionSettings<'a> {
    ids: core::slice::Iter<'a, u16>,
    map: Option<&'a IntMap<u32>>,
}
impl Iterator for RemoteExtensionSettings<'_> {
    type Item = (u16, u32);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let map = self.map?;
        for &id in self.ids.by_ref() {
            if let Some(&val) = map.get(id as u64) {
                return Some((id, val));
            }
        }
        None
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.ids.len();
        (n, Some(n))
    }
}
impl ExactSizeIterator for RemoteExtensionSettings<'_> {}
impl core::iter::FusedIterator for RemoteExtensionSettings<'_> {}

#[inline(always)]
pub(super) fn add_window_i32(win: &mut i32, delta: i64) -> Result<(), H2Error> {
    let next = (*win as i64) + delta;
    ensure!(next <= MAX_WINDOW_SIZE as i64 && next >= i32::MIN as i64, H2Error::WindowOverflow);
    *win = next as i32;
    Ok(())
}

impl H2Event<'_> {
    /// Returns the associated HTTP/2 stream ID for stream-scoped events, or `None` for connection-level events (`stream_id == 0`).
    #[inline]
    pub const fn stream_id(&self) -> Option<u32> {
        match *self {
            Self::WindowUpdate { stream_id, .. } | Self::AltSvc { stream_id, .. } | Self::ExtensionFrame { stream_id, .. } | Self::Ignored { stream_id, .. } => {
                if stream_id != 0 {
                    Some(stream_id)
                } else {
                    None
                }
            }
            Self::RstStream { stream_id, .. }
            | Self::Priority { stream_id, .. }
            | Self::RequestHeaders { stream_id, .. }
            | Self::InformationalResponse { stream_id, .. }
            | Self::Response { stream_id, .. }
            | Self::Trailers { stream_id }
            | Self::Data { stream_id, .. }
            | Self::Capsule { stream_id, .. }
            | Self::ContinuationPending { stream_id }
            | Self::PushPromise { stream_id, .. }
            | Self::PushPromiseCancelled { stream_id, .. } => Some(stream_id),
            Self::Settings { .. } | Self::Ping { .. } | Self::GoAway { .. } | Self::PriorityUpdate { .. } | Self::Origin { .. } => None,
        }
    }
    /// Returns `true` if this event carried `END_STREAM` (including trailing `HEADERS`).
    #[inline]
    pub const fn is_end_stream(&self) -> bool {
        match *self {
            Self::RequestHeaders { end_stream, .. } | Self::Response { end_stream, .. } | Self::Data { end_stream, .. } => end_stream,
            Self::Trailers { .. } => true,
            _ => false,
        }
    }
}

/// Successful outcome of [`H2Connection::feed_frame_into`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeedOutcome<'a> {
    /// Decoded and validated HTTP/2 event.
    pub event: H2Event<'a>,
    /// Number of input wire bytes consumed from `buf`.
    pub consumed: usize,
    /// Number of automatic reply bytes written into `out`.
    pub written: usize,
}
impl core::fmt::Display for FeedError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(&self.error, f)
    }
}
impl core::error::Error for FeedError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.error)
    }
}
#[inline]
pub(super) fn sink_has_capacity(out: &mut (impl ByteSink + ?Sized), n: usize) -> bool {
    if out.is_unbounded() {
        return true;
    }
    let start = out.len();
    let ok = out.try_claim_slice(n).is_some() || out.try_extend_zeros(n).is_ok();
    out.truncate(start);
    ok
}

/// RFC 9113 HTTP/2 connection and stream state machine supporting both server and client roles.
#[derive(Clone, Debug)]
pub struct H2Connection {
    pub(crate) config: H2Config,
    pub(crate) flags: u16,
    pub(super) hpack: HpackDecoder,
    pub(super) scratch: HeaderBlockScratch,
    pub(super) outbound: Option<Box<OutboundEncoder>>,
    pub(crate) streams: StreamTable,
    pub(super) queues: StreamQueues,
    pub(crate) cold: Option<Box<ColdQueues>>,
    pub(crate) last_remote_stream_id: u32,
    pub(super) last_local_stream_id: u32,
    pub(super) remote_open_streams: u32,
    pub(crate) conn_recv_window: i32,
    pub(super) conn_send_window: i32,
    pub(super) last_data_flow_len: u32,
    pub(super) last_consumed_frame_len: u32,
    pub(super) remote_initial_window_size: u32,
    pub(super) remote_max_frame_size: u32,
    pub(super) remote_max_header_list_size: u32,
    pub(super) remote_header_table_size: u32,
    pub(super) remote_max_concurrent_streams: u32,
    pub(crate) local_goaway_last_stream_id: u32,
    pub(super) remote_goaway_last_stream_id: u32,
    pub(crate) rst_stream_count: u32,
    pub(super) last_stream_error: Option<(u32, H2Error)>,
}
const _: () = assert!(core::mem::size_of::<H2Connection>() <= 896);
impl_default!(H2Connection => Self::new(H2Config::new()));

impl H2Connection {
    #[inline(always)]
    pub(crate) const fn has_flag(&self, f: u16) -> bool {
        (self.flags & f) != 0
    }
    #[inline(always)]
    pub(super) fn set_flag(&mut self, f: u16, v: bool) {
        self.flags = if v { self.flags | f } else { self.flags & !f };
    }
    #[inline(always)]
    pub(super) const fn opt_bool_flag(&self, set_bit: u16, val_bit: u16) -> Option<bool> {
        match self.flags & set_bit {
            0 => None,
            _ => Some((self.flags & val_bit) != 0),
        }
    }
    #[inline(always)]
    pub(super) fn set_opt_bool_flag(&mut self, set_bit: u16, val_bit: u16, v: Option<bool>) {
        self.flags &= !(set_bit | val_bit);
        if let Some(b) = v {
            self.flags |= set_bit | if b { val_bit } else { 0 };
        }
    }
    #[inline(always)]
    const fn goaway_opt(v: u32) -> Option<u32> {
        match v {
            GOAWAY_NONE => None,
            n => Some(n - 1),
        }
    }
    #[inline(always)]
    pub(crate) fn active_conn_recv_window(&self) -> u32 {
        self.cold.as_deref().map_or(self.config.initial_connection_window_size, |c| if c.active_conn_recv_window == 0 { self.config.initial_connection_window_size } else { c.active_conn_recv_window })
    }
    #[inline(always)]
    pub(crate) fn pending_conn_release(&self) -> u32 {
        self.cold.as_deref().map_or(0, |c| c.pending_conn_release)
    }
    #[inline(always)]
    pub(super) const fn next_local_stream_id(&self) -> u32 {
        match (self.last_local_stream_id, self.config.role) {
            (0, H2Role::Client) => 1,
            (0, H2Role::Server) => 2,
            (n, _) => n.saturating_add(2),
        }
    }
    #[inline(always)]
    pub(super) fn has_continuation(&self) -> bool {
        self.cold.as_deref().is_some_and(|c| c.continuation.is_some())
    }
    /// Returns the effective maximum outbound frame payload size in bytes (`min(remote_max_frame_size, config.max_send_frame_size)` when non-zero).
    #[inline(always)]
    pub const fn effective_max_send_frame_size(&self) -> u32 {
        match self.config.max_send_frame_size {
            cap if cap != 0 && cap < self.remote_max_frame_size => cap,
            _ => self.remote_max_frame_size,
        }
    }
    #[inline(always)]
    pub(crate) const fn effective_data_frame_budget(&self) -> u32 {
        match self.config.data_frame_budget {
            Some(v) => v,
            None => match self.config.initial_connection_window_size / 2 {
                h if h > DEFAULT_MIN_DATA_FRAME_BUDGET => h,
                _ => DEFAULT_MIN_DATA_FRAME_BUDGET,
            },
        }
    }
    #[inline(always)]
    pub(crate) fn replenish_data_frame_overhead(&mut self, bytes: u32) {
        if bytes > 0
            && let Some(c) = self.cold.as_deref_mut()
            && (c.data_frame_overhead > 0 || c.small_data_bytes > 0)
        {
            let absorbed = bytes.min(c.small_data_bytes);
            c.small_data_bytes -= absorbed;
            let credit = bytes - absorbed;
            if credit > 0 {
                c.data_frame_overhead = c.data_frame_overhead.saturating_sub(credit);
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn next_padding_rand(&mut self) -> u64 {
        let seed = self.stream_hash_seed();
        let c = self.cold_mut();
        if c.padding_rng_state == 0 {
            let init = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
            c.padding_rng_state = if init == 0 { 0xA076_1D64_78BD_642F } else { init };
        }
        c.padding_rng_state = c.padding_rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = c.padding_rng_state;
        if z == 0 {
            c.padding_rng_state = 1;
            z = 1;
        }
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    #[inline]
    pub(super) fn select_pad_len(&mut self, payload_len: usize, max_pad_budget: usize) -> u8 {
        if max_pad_budget < 2 {
            return 0;
        }
        let max_pad = (max_pad_budget - 1).min(u8::MAX as usize) as u8;
        match self.config.outbound_padding {
            H2PaddingPolicy::Disabled => 0,
            H2PaddingPolicy::Fixed(n) => n.min(max_pad),
            H2PaddingPolicy::BlockAlign(align) => {
                let a = align as usize;
                if a <= 1 || payload_len.is_multiple_of(a) {
                    0
                } else {
                    let want = (a - ((payload_len + 1) % a)) as u8;
                    want.min(max_pad)
                }
            }
            H2PaddingPolicy::RandomRange { min, max } => {
                let span = (max - min) as u64 + 1;
                let raw = min + (self.next_padding_rand() % span) as u8;
                raw.min(max_pad)
            }
        }
    }
    #[inline(always)]
    fn config_enc_cap_and_flags(c: &H2Config) -> (usize, u16) {
        let enc_cap = c.encoder_header_table_size.unwrap_or(c.header_table_size);
        let flags = (u16::from(!c.require_preface) * F_FAST_READY)
            | (u16::from(c.initial_connection_window_size == DEFAULT_INITIAL_WINDOW_SIZE) * F_CONN_WIN_ANNOUNCED)
            | (u16::from(c.role == H2Role::Server) * F_SERVER)
            | (u16::from(c.recombine_cookies) * F_RECOMBINE_COOKIES);
        (enc_cap, flags)
    }
    #[inline]
    pub(crate) fn normalize_config_in_place(c: &mut H2Config) -> (usize, u16) {
        c.max_frame_size = c.max_frame_size.clamp(MIN_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE);
        c.max_send_frame_size = if c.max_send_frame_size == 0 { 0 } else { c.max_send_frame_size.clamp(64, MAX_MAX_FRAME_SIZE) };
        c.max_settings_entries = c.max_settings_entries.min(MAX_SETTINGS_ENTRIES_LIMIT);
        c.initial_window_size = c.initial_window_size.min(MAX_WINDOW_SIZE);
        c.initial_connection_window_size = c.initial_connection_window_size.clamp(DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE);
        c.window_update_threshold = c.window_update_threshold.min(MAX_WINDOW_SIZE);
        c.bdp_max_window_size = c.bdp_max_window_size.min(MAX_WINDOW_SIZE);
        if c.wt_max_sessions > 0 {
            c.enable_connect_protocol = true;
        }
        c.header_security.allow_extended_connect = c.enable_connect_protocol;
        c.outbound_padding = c.outbound_padding.normalize();
        Self::config_enc_cap_and_flags(c)
    }
    #[inline]
    pub(crate) fn normalize_config(mut config: H2Config) -> (H2Config, usize, u16) {
        let (enc_cap, flags) = Self::normalize_config_in_place(&mut config);
        (config, enc_cap, flags)
    }
    #[inline]
    fn reset_for_upgrade(&mut self, config: &H2Config, clear_scratch: bool) {
        let (enc_cap, flags) = if &self.config == config {
            Self::config_enc_cap_and_flags(&self.config)
        } else {
            self.config = *config;
            Self::normalize_config_in_place(&mut self.config)
        };
        self.hpack.reset_for_upgrade(self.config.header_table_size);
        if clear_scratch {
            self.scratch.clear();
        }
        if self.outbound.is_some() {
            self.outbound = None;
        }
        if self.cold.is_some() {
            self.cold = None;
        }
        self.streams.reset_for_upgrade(self.config.max_concurrent_streams);
        self.queues.reset();
        (self.last_remote_stream_id, self.last_local_stream_id, self.remote_open_streams, self.last_data_flow_len, self.last_consumed_frame_len, self.rst_stream_count) = (0, 0, 0, 0, 0, 0);
        (self.conn_recv_window, self.conn_send_window) = (self.config.initial_connection_window_size as i32, DEFAULT_INITIAL_WINDOW_SIZE as i32);
        (self.remote_initial_window_size, self.remote_max_frame_size, self.remote_max_header_list_size, self.remote_header_table_size, self.remote_max_concurrent_streams) =
            (DEFAULT_INITIAL_WINDOW_SIZE, MIN_MAX_FRAME_SIZE, 0, DEFAULT_HEADER_TABLE_SIZE.min(enc_cap) as u32, 0);
        (self.local_goaway_last_stream_id, self.remote_goaway_last_stream_id, self.last_stream_error, self.flags) = (GOAWAY_NONE, GOAWAY_NONE, None, flags);
    }
    #[inline]
    fn new_inner(config: H2Config, hpack: HpackDecoder) -> Self {
        let (config, enc_cap, flags) = Self::normalize_config(config);
        let mut streams = StreamTable::new();
        streams.set_retain_cap(config.max_concurrent_streams);
        Self {
            hpack,
            scratch: HeaderBlockScratch::new(),
            outbound: None,
            streams,
            queues: StreamQueues::new(),
            cold: None,
            last_remote_stream_id: 0,
            last_local_stream_id: 0,
            remote_open_streams: 0,
            conn_recv_window: config.initial_connection_window_size as i32,
            conn_send_window: DEFAULT_INITIAL_WINDOW_SIZE as i32,
            last_data_flow_len: 0,
            last_consumed_frame_len: 0,
            remote_initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            remote_max_frame_size: MIN_MAX_FRAME_SIZE,
            remote_max_header_list_size: 0,
            remote_header_table_size: DEFAULT_HEADER_TABLE_SIZE.min(enc_cap) as u32,
            remote_max_concurrent_streams: 0,
            local_goaway_last_stream_id: GOAWAY_NONE,
            remote_goaway_last_stream_id: GOAWAY_NONE,
            rst_stream_count: 0,
            last_stream_error: None,
            flags,
            config,
        }
    }
    /// Creates a new [`H2Connection`] using `config` (defaults to [`H2Role::Server`]).
    #[inline]
    pub fn new(config: H2Config) -> Self {
        let seed = next_intmap_seed();
        let hpack = HpackDecoder::with_seed(config.header_table_size, seed);
        Self::new_inner(config, hpack)
    }
    /// Creates a new [`H2Connection`] with an explicit `no_std` CSPRNG hash seed for HashDoS resistance parity with [`marbhttp_header_secure::HeaderMap::with_seed`].
    #[inline]
    pub fn with_seed(config: H2Config, seed: u64) -> Self {
        let hpack = HpackDecoder::with_seed(config.header_table_size, seed);
        Self::new_inner(config, hpack)
    }
    /// Creates a new client-role [`H2Connection`].
    pub fn new_client(config: H2Config) -> Self {
        Self::new(config.with_role(H2Role::Client))
    }
    /// Creates a new client-role [`H2Connection`] with an explicit `no_std` CSPRNG hash seed.
    #[inline]
    pub fn new_client_with_seed(config: H2Config, seed: u64) -> Self {
        Self::with_seed(config.with_role(H2Role::Client), seed)
    }
    /// Creates a new [`H2Connection`] with an explicit [`H2Role`].
    pub fn with_role(config: H2Config, role: H2Role) -> Self {
        Self::new(config.with_role(role))
    }
    /// Creates a new [`H2Connection`] with an explicit [`H2Role`] and `no_std` CSPRNG hash seed.
    #[inline]
    pub fn with_role_and_seed(config: H2Config, role: H2Role, seed: u64) -> Self {
        Self::with_seed(config.with_role(role), seed)
    }
    /// Marks `stream_id` as locally closed.
    pub fn close_local(&mut self, stream_id: u32) {
        self.close_stream_side(stream_id, StreamState::HalfClosedRemote, StreamState::HalfClosedLocal);
    }
    #[inline(always)]
    pub(super) fn sync_fast_ready(&mut self) {
        self.set_flag(
            F_FAST_READY,
            (!self.config.require_preface || (self.has_flag(F_REM_SETTINGS_RECV) && (self.config.role != H2Role::Server || self.has_flag(F_PREFACE_RECV)))) && self.cold.is_none() && self.last_stream_error.is_none(),
        );
    }
    /// Consumes and returns the most recent stream-level [`StreamErrorContext`], if any.
    #[inline]
    pub fn take_last_stream_error(&mut self) -> Option<StreamErrorContext> {
        let res = self.last_stream_error.take().map(|(stream_id, error)| StreamErrorContext { stream_id, error_code: error.error_code(), error });
        if res.is_some() {
            self.sync_fast_ready();
        }
        res
    }
    /// Updates the RFC 9218 [`StreamPriority`] of an active stream, returning `true` if active.
    #[inline]
    pub fn set_stream_priority(&mut self, stream_id: u32, priority: StreamPriority) -> bool {
        self.queues.set_priority(&mut self.streams, stream_id, priority)
    }
    /// Marks an active stream as data-ready (`ready = true`) or idle (`ready = false`) in O(1).
    #[inline]
    pub fn set_stream_data_ready(&mut self, stream_id: u32, ready: bool) -> bool {
        self.queues.set_data_ready(&mut self.streams, stream_id, ready)
    }
    /// Returns the highest-priority active writable stream in O(1).
    #[inline(always)]
    pub fn next_writable_stream(&self) -> Option<u32> {
        self.queues.next::<QUEUE_WRITABLE>(&self.streams, self.conn_send_window)
    }
    /// Returns the highest-priority active data-ready writable stream in O(1).
    #[inline(always)]
    pub fn next_ready_writable_stream(&self) -> Option<u32> {
        self.queues.next::<QUEUE_READY>(&self.streams, self.conn_send_window)
    }
    #[inline(always)]
    pub(crate) fn stream_sched_info(&self, stream_id: u32) -> Option<(StreamState, StreamPriority, i32)> {
        self.streams.get(stream_id).map(|e| (e.state, e.priority(), e.send_window))
    }
    /// Consumes and returns local stream IDs aborted by peer `GOAWAY(last_stream_id)`.
    #[inline]
    pub fn take_goaway_aborted_streams(&mut self) -> Vec<u32> {
        self.cold.as_deref_mut().map_or_else(Vec::new, |c| core::mem::take(&mut c.goaway_aborted_streams))
    }
    /// Clears the recorded list of local stream IDs aborted by peer `GOAWAY`.
    #[inline]
    pub fn clear_goaway_aborted_streams(&mut self) {
        if let Some(c) = self.cold.as_deref_mut() {
            c.goaway_aborted_streams.clear();
        }
    }
    /// Registers an HTTP/2 extension frame type to be delivered as [`H2Event::ExtensionFrame`] instead of [`H2Event::Ignored`]. Rejects core RFC 9113 (`0x00..=0x09`) and built-in handled (`0x0a`, `0x0c`, `0x10`, `0x11`) frame types.
    pub fn register_extension_frame_type(&mut self, frame_type: u8) -> Result<(), H2Error> {
        ensure!(!is_builtin_frame_type(frame_type), H2Error::ProtocolError);
        self.cold_mut().ext_mut().set_ext_frame(frame_type, true);
        Ok(())
    }
    /// Unregisters a previously registered HTTP/2 extension frame type so future frames revert to [`H2Event::Ignored`].
    #[inline]
    pub fn unregister_extension_frame_type(&mut self, frame_type: u8) {
        if let Some(e) = self.cold.as_deref_mut().and_then(|c| c.ext.as_deref_mut()) {
            e.set_ext_frame(frame_type, false);
        }
    }
    #[inline]
    pub(super) fn is_extension_frame_registered(&self, frame_type: u8) -> bool {
        self.cold.as_deref().and_then(|c| c.ext.as_deref()).is_some_and(|e| e.has_ext_frame(frame_type))
    }
    #[inline(always)]
    pub(super) const fn is_peer_initiated(&self, sid: u32) -> bool {
        sid > 0 && ((sid & 1) == 1) == matches!(self.config.role, H2Role::Server)
    }
    #[inline(always)]
    pub(super) const fn is_local_initiated(&self, sid: u32) -> bool {
        sid > 0 && ((sid & 1) == 1) == matches!(self.config.role, H2Role::Client)
    }
    #[inline(always)]
    pub(super) const fn is_known_closed(&self, sid: u32) -> bool {
        (self.is_peer_initiated(sid) && sid <= self.last_remote_stream_id) || (self.is_local_initiated(sid) && sid <= self.last_local_stream_id)
    }
    #[inline(always)]
    pub(crate) fn effective_local_goaway_encoded(&self) -> u32 {
        match (self.local_goaway_last_stream_id, self.cold.as_deref().map_or(GOAWAY_NONE, |c| c.queued_goaway_last_stream_id)) {
            (GOAWAY_NONE, b) => b,
            (a, GOAWAY_NONE) => a,
            (a, b) => a.min(b),
        }
    }
    #[inline(always)]
    pub(super) fn has_fatal_local_goaway(&self) -> bool {
        self.cold.as_deref().is_some_and(|c| c.local_goaway_fatal || c.queued_goaway_fatal)
    }
    #[inline(always)]
    pub(super) fn is_goaway_refused(&self, sid: u32) -> bool {
        let ga = self.effective_local_goaway_encoded();
        self.is_peer_initiated(sid) && ga != GOAWAY_NONE && sid >= ga
    }
    #[inline(always)]
    pub(super) fn is_known_stream(&self, sid: u32) -> bool {
        self.streams.get(sid).is_some() || self.is_known_closed(sid) || self.is_goaway_refused(sid)
    }
    #[cold]
    #[inline(never)]
    pub(super) fn clear_stream_cold(&mut self, sid: u32, keep_capsules: bool) {
        let c = if keep_capsules {
            self.cold_mut()
        } else {
            let Some(c) = self.cold.as_deref_mut() else { return };
            c
        };
        let k = sid as u64;
        if !c.stream_recv_windows.is_empty() {
            c.stream_recv_windows.remove(k);
        }
        if !c.stream_pending_release.is_empty() {
            c.stream_pending_release.remove(k);
        }
        if !c.out_body_remaining.is_empty() {
            c.out_body_remaining.remove(k);
        }
        if !c.large_in_bodies.is_empty() {
            c.large_in_bodies.remove(k);
        }
        if keep_capsules {
            c.capsules_mut().record_pending_eof(sid);
        } else if let Some(cap) = c.capsules.as_deref_mut() {
            if !cap.capsule_readers.is_empty()
                && let Some(r) = cap.capsule_readers.remove(k)
            {
                cap.capsule_buffered_bytes = cap.capsule_buffered_bytes.saturating_sub(r.buffered_len());
            }
            if !cap.pending_eof_capsules.is_empty() {
                cap.take_pending_eof(sid);
            }
        }
    }
    #[inline(always)]
    pub(crate) fn active_max_frame_size(&self) -> u32 {
        self.cold.as_deref().and_then(|c| c.active_max_frame_size).unwrap_or(self.config.max_frame_size)
    }
    #[inline(always)]
    pub(crate) fn active_max_concurrent_streams(&self) -> u32 {
        self.cold.as_deref().and_then(|c| c.active_max_concurrent_streams).unwrap_or(self.config.max_concurrent_streams)
    }
    #[inline(always)]
    pub(crate) fn active_max_header_list_size(&self) -> u32 {
        self.cold.as_deref().and_then(|c| c.active_max_header_list_size).unwrap_or_else(|| self.config.max_header_list_size.min(u32::MAX as usize) as u32)
    }
    #[inline(always)]
    pub(crate) fn active_initial_window_size(&self) -> u32 {
        self.cold.as_deref().and_then(|c| c.active_initial_window_size).unwrap_or(self.config.initial_window_size)
    }
    #[inline(always)]
    pub(super) fn local_open_streams(&self) -> u32 {
        self.cold.as_deref().map_or(0, |c| c.local_open_streams)
    }
    #[inline(always)]
    pub(crate) fn stream_hash_seed(&self) -> u64 {
        let s = self.hpack.hash_seed();
        if s == 0 {
            0
        } else {
            s.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x517C_C1B7_2722_0A95
        }
    }
    #[inline(always)]
    pub(super) fn inc_open_stream(&mut self, sid: u32) {
        if self.is_peer_initiated(sid) {
            self.remote_open_streams += 1;
        } else {
            self.cold_mut().local_open_streams += 1;
        }
    }
    #[inline(always)]
    pub(super) fn dec_open_stream(&mut self, sid: u32) {
        if self.is_peer_initiated(sid) {
            self.remote_open_streams -= 1;
        } else if let Some(c) = self.cold.as_deref_mut() {
            c.local_open_streams = c.local_open_streams.saturating_sub(1);
        }
    }
    #[inline(always)]
    pub(super) fn reserved_remote_streams(&self) -> u32 {
        self.cold.as_deref().map_or(0, |c| c.reserved_remote_streams)
    }
    #[inline(always)]
    pub(super) fn reserved_local_streams(&self) -> u32 {
        self.cold.as_deref().map_or(0, |c| c.reserved_local_streams)
    }
    #[inline(always)]
    pub(super) fn dec_reserved_stream(&mut self, remote: bool) {
        if let Some(c) = self.cold.as_deref_mut() {
            let cnt = if remote { &mut c.reserved_remote_streams } else { &mut c.reserved_local_streams };
            *cnt = cnt.saturating_sub(1);
        }
    }
    #[inline(always)]
    pub(super) fn max_reserved_remote_streams(&self) -> u32 {
        match self.active_max_concurrent_streams() {
            0 => 0,
            1..=7 => 8,
            1_025.. => 1_024,
            v => v,
        }
    }
    #[inline]
    pub(super) fn remove_stream_slot_inner(&mut self, slot: u32, keep_capsules: bool) {
        let e = self.streams.get_slot(slot);
        let (sid, state, is_wt) = (e.sid, e.state, e.has_flag(crate::sched::FLAG_WT_SESSION));
        if state.is_counted_active() {
            self.dec_open_stream(sid);
        } else if matches!(state, StreamState::ReservedRemote | StreamState::ReservedLocal) {
            self.dec_reserved_stream(state == StreamState::ReservedRemote);
        }
        if is_wt && let Some(c) = self.cold.as_deref_mut() {
            c.active_wt_sessions = c.active_wt_sessions.saturating_sub(1);
        }
        self.queues.remove_slot(&mut self.streams, slot);
        if keep_capsules || self.cold.is_some() {
            self.clear_stream_cold(sid, keep_capsules);
            if self.streams.is_empty() {
                self.on_streams_empty_cold();
            }
        }
    }
    #[inline(always)]
    pub(super) fn remove_stream_slot(&mut self, slot: u32) {
        self.remove_stream_slot_inner(slot, false);
    }
    #[inline(always)]
    pub(super) fn remove_stream(&mut self, sid: u32) -> bool {
        let Some(slot) = self.streams.slot_of(sid) else { return false };
        self.remove_stream_slot(slot);
        true
    }
    #[inline]
    pub(super) fn record_clean_completion(&mut self) {
        if self.rst_stream_count > 0 {
            let c = self.cold_mut();
            c.clean_stream_completions = c.clean_stream_completions.wrapping_add(1);
            if c.clean_stream_completions >= RST_DECAY_CLEAN_STREAMS {
                c.clean_stream_completions = 0;
                self.rst_stream_count -= 1;
            }
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn cold_mut(&mut self) -> &mut ColdQueues {
        self.flags &= !F_FAST_READY;
        let seed = self.stream_hash_seed();
        crate::get_or_alloc_boxed(&mut self.cold, || ColdQueues::new_with_seed(seed))
    }
    #[inline(always)]
    pub(super) fn set_stream_out_body_expected(&mut self, slot: u32, sid: u32, expected: Option<u64>) {
        self.streams.get_slot_mut(slot).set_flag(crate::sched::FLAG_HAS_OUT_CL, expected.is_some());
        if let Some(cl) = expected {
            self.cold_mut().out_body_remaining.insert(sid as u64, cl);
        } else if let Some(c) = self.cold.as_deref_mut()
            && !c.out_body_remaining.is_empty()
        {
            c.out_body_remaining.remove(sid as u64);
        }
    }
    #[inline]
    pub(super) fn check_stream_out_body(&self, slot: u32, sid: u32, len: usize, end_stream: bool) -> Result<(), H2Error> {
        if self.streams.get_slot(slot).has_flag(crate::sched::FLAG_HAS_OUT_CL) {
            let rem = self.cold.as_deref().and_then(|c| c.out_body_remaining.get(sid as u64).copied()).unwrap_or(0);
            let n = len as u64;
            ensure!(n <= rem, H2Error::ContentLengthMismatch);
            ensure!(!end_stream || n == rem, H2Error::ContentLengthMismatch);
        }
        Ok(())
    }
    #[inline(always)]
    pub(super) fn advance_stream_out_body(&mut self, slot: u32, sid: u32, len: usize) {
        if self.streams.get_slot(slot).has_flag(crate::sched::FLAG_HAS_OUT_CL)
            && let Some(rem) = self.cold.as_deref_mut().and_then(|c| c.out_body_remaining.get_mut(sid as u64))
        {
            *rem -= len as u64;
        }
    }
    #[inline(always)]
    pub(super) fn finish_stream_out_body(&self, slot: u32, sid: u32) -> Result<(), H2Error> {
        if self.streams.get_slot(slot).has_flag(crate::sched::FLAG_HAS_OUT_CL) {
            let rem = self.cold.as_deref().and_then(|c| c.out_body_remaining.get(sid as u64).copied()).unwrap_or(0);
            ensure!(rem == 0, H2Error::ContentLengthMismatch);
        }
        Ok(())
    }
    #[inline(always)]
    pub(super) fn push_stream_in_body(&mut self, slot: u32, sid: u32, len: usize) -> Result<(), H2Error> {
        let e = self.streams.get_slot_mut(slot);
        if !e.is_large_in_body() {
            return e.push_body_inline(len);
        }
        self.cold.as_deref_mut().and_then(|c| c.large_in_bodies.get_mut(sid as u64)).map_or(Ok(()), |bt| bt.push(len).map_err(H2Error::from))
    }
    #[inline(always)]
    pub(super) fn finish_stream_in_body(&self, slot: u32, sid: u32) -> Result<(), H2Error> {
        let e = self.streams.get_slot(slot);
        if !e.is_large_in_body() {
            return e.finish_body_inline();
        }
        self.cold.as_deref().and_then(|c| c.large_in_bodies.get(sid as u64)).map_or(Ok(()), |bt| bt.finish().map_err(|_| H2Error::ContentLengthMismatch))
    }
    #[inline]
    pub(super) fn set_stream_in_body_expected(&mut self, slot: u32, sid: u32, expected: Option<u64>, max_body: u64) -> Result<(), H2Error> {
        let large = self.streams.get_slot_mut(slot).set_body_expected_inline(expected, max_body)?;
        if let Some(bt) = large {
            self.cold_mut().large_in_bodies.insert(sid as u64, bt);
        } else if let Some(c) = self.cold.as_deref_mut()
            && !c.large_in_bodies.is_empty()
        {
            c.large_in_bodies.remove(sid as u64);
        }
        Ok(())
    }
    #[inline(always)]
    pub(crate) fn timers(&self) -> Option<&TimerState> {
        self.cold.as_deref().and_then(|c| c.timers.as_deref())
    }
    #[inline(always)]
    pub(crate) fn timers_mut_existing(&mut self) -> Option<&mut TimerState> {
        self.cold.as_deref_mut().and_then(|c| c.timers.as_deref_mut())
    }
    #[inline]
    pub(crate) fn timers_mut(&mut self) -> &mut TimerState {
        self.cold_mut().timers_mut()
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn record_reset(&mut self, sid: u32, local: bool) {
        let cap = if local { self.config.max_local_reset_streams } else { self.config.max_peer_reset_streams };
        if sid == 0 || cap == 0 {
            return;
        }
        let c = self.cold_mut();
        (if local { &mut c.local_reset_streams } else { &mut c.peer_reset_streams }).insert(sid as u64, cap);
    }
    #[inline]
    pub(super) fn is_locally_reset(&self, sid: u32) -> bool {
        sid != 0 && self.cold.as_deref().is_some_and(|c| c.local_reset_streams.contains(sid as u64))
    }
    /// Returns the number of locally reset stream IDs currently retained in the grace window.
    #[inline]
    pub fn local_reset_stream_count(&self) -> usize {
        self.cold.as_deref().map_or(0, |c| c.local_reset_streams.len())
    }
    /// Prunes locally reset stream IDs `<= max_stream_id` from the grace window (e.g. after a peer `PING ACK` or `GOAWAY` confirms no earlier frames remain in flight).
    #[inline]
    pub fn prune_local_reset_streams(&mut self, max_stream_id: u32) {
        if let Some(c) = self.cold.as_deref_mut() {
            c.local_reset_streams.retain(|id| id > max_stream_id as u64);
        }
    }
    #[inline]
    pub(super) fn closed_stream_error(&self, sid: u32) -> Option<H2Error> {
        if self.is_locally_reset(sid) {
            None
        } else if self.cold.as_deref().is_some_and(|c| c.peer_reset_streams.contains(sid as u64)) {
            Some(H2Error::StreamClosed)
        } else {
            Some(H2Error::ConnectionStreamClosed)
        }
    }
    #[inline]
    pub(crate) fn active_stream_mut(&mut self, sid: u32) -> Result<&mut StreamEntry, H2Error> {
        let c = self.is_known_closed(sid);
        self.streams.get_mut(sid).ok_or(if c { H2Error::StreamClosed } else { H2Error::ProtocolError })
    }
    #[inline]
    pub(super) fn fail_stream<T>(&mut self, sid: u32, res: Result<T, H2Error>) -> Result<T, H2Error> {
        res.inspect_err(|_| {
            self.remove_stream(sid);
        })
    }
    #[inline(always)]
    pub(super) fn record_control_frame(&mut self) -> Result<(), H2Error> {
        let max_cf = self.config.max_control_frames;
        let c = self.cold_mut();
        c.control_frame_streak = c.control_frame_streak.saturating_add(1);
        ensure!(c.control_frame_streak <= max_cf, H2Error::ControlFrameLimitExceeded);
        Ok(())
    }
    #[inline]
    pub(super) fn effective_stream_send_window(&self, e: &StreamEntry) -> i64 {
        match e.state {
            StreamState::ReservedLocal => (e.send_window as i64) + ((self.remote_initial_window_size as i64) - (e.recv_window as i64)),
            StreamState::ReservedRemote => self.remote_initial_window_size as i64,
            _ => e.send_window as i64,
        }
    }
    #[inline]
    pub(super) fn effective_stream_recv_window(&self, e: &StreamEntry) -> i64 {
        match e.state {
            StreamState::ReservedRemote => (e.recv_window as i64) + ((self.active_initial_window_size() as i64) - (e.send_window as i64)),
            StreamState::ReservedLocal => self.active_initial_window_size() as i64,
            _ => e.recv_window as i64,
        }
    }

    pub_getters! {
        #[inline] const config(&self) -> &H2Config => &self.config, "Returns the active [`H2Config`].";
        #[inline] const role(&self) -> H2Role => self.config.role, "Returns the endpoint [`H2Role`].";
        #[inline] const preface_received(&self) -> bool => self.has_flag(F_PREFACE_RECV), "Returns `true` after the 24-byte client connection preface has been verified.";
        #[inline] const conn_send_window(&self) -> i64 => self.conn_send_window as i64, "Returns the current connection-level send window.";
        #[inline] const conn_recv_window(&self) -> i64 => self.conn_recv_window as i64, "Returns the current connection-level receive window.";
        #[inline] const last_data_flow_len(&self) -> u32 => self.last_data_flow_len, "Returns the total flow-controlled byte length (including padding) of the most recent `DATA` frame.";
        #[inline] const last_consumed_frame_len(&self) -> usize => self.last_consumed_frame_len as usize, "Returns the wire byte length of the frame processed by the most recent [`Self::feed_frame`] call.";
        #[inline] const rst_stream_count(&self) -> u32 => self.rst_stream_count, "Returns the total number of `RST_STREAM` frames and peer-induced stream errors observed.";
        #[inline] const last_stream_error(&self) -> Option<StreamErrorContext> => match self.last_stream_error { Some((stream_id, error)) => Some(StreamErrorContext { stream_id, error_code: error.error_code(), error }), None => None },
            "Returns the [`StreamErrorContext`] of the most recent stream-level error, if any.";
        #[inline] pending_settings_acks(&self) -> u32 => self.cold.as_ref().map_or(0, |c| c.pending_local_settings.len() as u32), "Returns the number of unacknowledged local `SETTINGS` frames in flight.";
        #[inline] const local_enable_push(&self) -> bool => self.config.enable_push, "Returns whether RFC 9113 §8.4 HTTP/2 Server Push is enabled locally.";
        #[inline] const local_enable_connect_protocol(&self) -> bool => self.config.enable_connect_protocol, "Returns whether RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL` is enabled locally.";
        #[inline] const local_no_rfc7540_priorities(&self) -> bool => match self.opt_bool_flag(F_LOC_NO_PRIO_SET, F_LOC_NO_PRIO_VAL) { Some(v) => v, None => self.config.no_rfc7540_priorities }, "Returns whether RFC 9218 `SETTINGS_NO_RFC7540_PRIORITIES` is enabled locally.";
        #[inline] const last_remote_stream_id(&self) -> u32 => self.last_remote_stream_id, "Returns the highest peer-initiated stream ID processed so far.";
        #[inline] const last_local_stream_id(&self) -> u32 => self.last_local_stream_id, "Returns the highest locally-initiated stream ID sent so far.";
        #[inline] const header_scratch(&self) -> &HeaderBlockScratch => &self.scratch, "Returns the reusable [`HeaderBlockScratch`] containing the most recently decoded header block.";
        #[inline] const hpack(&self) -> &HpackDecoder => &self.hpack, "Returns a shared reference to the internal [`HpackDecoder`] (matching `marbhttp-h3::H3Connection::qpack`).";
        #[inline] hpack_encoder(&self) -> Option<&HpackEncoder> => self.outbound.as_deref().map(|o| &o.hpack), "Returns a shared reference to the internal outbound [`HpackEncoder`], if lazily initialized.";
        #[inline] const active_stream_count(&self) -> usize => self.streams.len(), "Returns the number of currently active (non-closed) streams.";
        #[inline] has_active_stream(&self, stream_id: u32) -> bool => self.streams.get(stream_id).is_some(), "Returns `true` if `stream_id` is currently tracked as an active stream (matching `marbhttp-h3::H3Connection::has_active_stream`).";
        #[inline] is_pushed_stream(&self, stream_id: u32) -> bool => self.streams.get(stream_id).is_some_and(StreamEntry::is_pushed), "Returns `true` if `stream_id` is an active server-pushed stream.";
        #[inline] stream_recv_window(&self, stream_id: u32) -> Option<i64> => self.streams.get(stream_id).map(|e| self.effective_stream_recv_window(e)), "Returns the current receive flow-control window of active `stream_id`.";
        #[inline] stream_send_window(&self, stream_id: u32) -> Option<i64> => self.streams.get(stream_id).map(|e| self.effective_stream_send_window(e)), "Returns the current send flow-control window of active `stream_id`.";
        #[inline] available_send_window(&self, stream_id: u32) -> Option<usize> => self.streams.get(stream_id).map(|e| (self.conn_send_window as i64).min(self.effective_stream_send_window(e)).max(0) as usize), "Returns the minimum of connection and stream send windows for active `stream_id`.";
        stream_state(&self, stream_id: u32) -> StreamState => self.streams.get(stream_id).map_or_else(|| if self.is_known_closed(stream_id) { StreamState::Closed } else { StreamState::Idle }, |e| e.state), "Returns the current [`StreamState`] of `stream_id`.";
        #[inline] has_stream_overflow(&self) -> bool => self.streams.has_overflow(), "Returns `true` if the internal stream table currently holds a heap-allocated multi-stream overflow buffer.";
        #[inline] stream_priority(&self, stream_id: u32) -> StreamPriority => self.streams.get(stream_id).map(|e| e.priority()).or_else(|| self.cold.as_ref()?.pending_priorities.get(stream_id as u64).copied()).unwrap_or_default(),
            "Returns the RFC 9218 [`StreamPriority`] of `stream_id` (active, pending idle, or default).";
        #[inline] is_stream_data_ready(&self, stream_id: u32) -> bool => self.streams.get(stream_id).is_some_and(StreamEntry::is_data_ready), "Returns `true` if `stream_id` is active and marked data-ready.";
        #[inline] active_streams(&self) -> ActiveStreams<'_> => ActiveStreams { streams: &self.streams, cur: self.streams.active_head(), remaining: self.streams.len() }, "Returns a zero-allocation iterator over all currently active `(stream_id, StreamState)` pairs.";
        #[inline] goaway_aborted_streams(&self) -> &[u32] => self.cold.as_deref().map_or(&[], |c| c.goaway_aborted_streams.as_slice()), "Returns local stream IDs aborted by peer `GOAWAY(last_stream_id)` that have not yet been cleared or taken.";
        #[inline] remote_extension_setting(&self, id: u16) -> Option<u32> => self.cold.as_deref().and_then(|c| c.ext.as_deref()).and_then(|e| e.remote_ext_settings.get(id as u64).copied()),
            "Returns the most recent value of a peer-advertised extension `SETTINGS` parameter (`SettingId::Unknown(id)`), if stored (capped at 32 distinct IDs).";
        #[inline] remote_extension_settings(&self) -> RemoteExtensionSettings<'_> =>
            match self.cold.as_deref().and_then(|c| c.ext.as_deref()) { Some(e) => RemoteExtensionSettings { ids: e.remote_ext_setting_ids.iter(), map: Some(&e.remote_ext_settings) }, None => RemoteExtensionSettings { ids: [].iter(), map: None } },
            "Returns a zero-allocation iterator over stored peer extension `(id, value)` `SETTINGS` parameters.";
        #[inline] is_extended_connect_stream(&self, stream_id: u32) -> bool => self.streams.get(stream_id).is_some_and(StreamEntry::is_ext_connect), "Returns `true` if `stream_id` is an active RFC 8441 Extended CONNECT stream.";
        #[inline] capsule_buffered_bytes(&self) -> usize => self.cold.as_deref().and_then(|c| c.capsules.as_deref()).map_or(0, |cap| cap.capsule_buffered_bytes), "Returns total partial RFC 9297 capsule bytes currently buffered across all Extended CONNECT streams.";
    }

    /// Returns an O(1) point-in-time [`H2ConnectionStats`] snapshot without mutating or forcing lazy allocation of internal queues or the outbound HPACK encoder.
    ///
    /// ```
    /// use marbhttp_h2::{H2Config, H2Connection};
    ///
    /// let conn = H2Connection::new(H2Config::new());
    /// let stats = conn.stats();
    /// assert_eq!((stats.active_streams, stats.rst_stream_count, stats.hpack_decoder_table_size), (0, 0, 0));
    /// ```
    #[inline]
    pub fn stats(&self) -> H2ConnectionStats {
        let (reserved_local_streams, reserved_remote_streams, control_frame_streak, data_frame_overhead, pending_settings_acks) = match self.cold.as_deref() {
            Some(c) => (c.reserved_local_streams, c.reserved_remote_streams, c.control_frame_streak, c.data_frame_overhead, c.pending_local_settings.len() as u32),
            None => (0, 0, 0, 0, 0),
        };
        H2ConnectionStats {
            active_streams: self.streams.len(),
            local_open_streams: self.local_open_streams(),
            remote_open_streams: self.remote_open_streams,
            reserved_local_streams,
            reserved_remote_streams,
            rst_stream_count: self.rst_stream_count,
            control_frame_streak,
            data_frame_overhead,
            pending_settings_acks,
            hpack_decoder_table_size: self.hpack.dynamic_table().size(),
            hpack_encoder_table_size: self.outbound.as_deref().map_or(0, |o| o.hpack.dynamic_table().size()),
        }
    }
    h2_getter_aliases! {
        self;
        remote_settings_received / peer_settings_received: bool => self.has_flag(F_REM_SETTINGS_RECV), "Returns `true` after the peer's initial non-ACK `SETTINGS` frame has been processed.";
        remote_initial_window_size / peer_initial_window_size: u32 => self.remote_initial_window_size, "Returns the peer's advertised `SETTINGS_INITIAL_WINDOW_SIZE`.";
        remote_max_frame_size / peer_max_frame_size: u32 => self.remote_max_frame_size, "Returns the peer's advertised `SETTINGS_MAX_FRAME_SIZE`.";
        remote_max_header_list_size / peer_max_header_list_size: Option<usize> => if self.has_flag(F_HAS_REM_MAX_HDR_LIST) { Some(self.remote_max_header_list_size as usize) } else { None }, "Returns the peer's advertised `SETTINGS_MAX_HEADER_LIST_SIZE`, if any.";
        remote_max_concurrent_streams / peer_max_concurrent_streams: Option<u32> => if self.has_flag(F_HAS_REM_MAX_CONCURRENT) { Some(self.remote_max_concurrent_streams) } else { None }, "Returns the peer's advertised `SETTINGS_MAX_CONCURRENT_STREAMS`, if any.";
        remote_header_table_size / peer_header_table_size: usize => self.remote_header_table_size as usize, "Returns the effective outbound HPACK dynamic table size (clamped to local cap).";
        peer_enable_push / remote_enable_push: bool => self.has_flag(F_SERVER) && !self.has_flag(F_REM_PUSH_DISABLED), "Returns whether the peer permits RFC 9113 §8.4 Server Push (server role only; defaults to `true` until client sends `SETTINGS_ENABLE_PUSH = 0`).";
        peer_enable_connect_protocol / remote_enable_connect_protocol: bool => self.has_flag(F_REM_EXT_CONNECT), "Returns whether the peer advertised RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`.";
        peer_no_rfc7540_priorities / remote_no_rfc7540_priorities: bool => self.has_flag(F_REM_NO_PRIO_SET) && self.has_flag(F_REM_NO_PRIO_VAL), "Returns whether the peer advertised RFC 9218 `SETTINGS_NO_RFC7540_PRIORITIES = 1`.";
        local_goaway_last_stream_id / local_goaway_id: Option<u32> => Self::goaway_opt(self.local_goaway_last_stream_id), "Returns the `last_stream_id` sent in our `GOAWAY` frame, if any.";
        remote_goaway_last_stream_id / remote_goaway_id / peer_goaway_last_stream_id / peer_goaway_id: Option<u32> => Self::goaway_opt(self.remote_goaway_last_stream_id), "Returns the `last_stream_id` received in a peer `GOAWAY` frame, if any.";
    }

    #[inline]
    fn peer_wt_settings(&self) -> Option<PeerWtSettings> {
        self.cold.as_deref().and_then(|c| c.peer_wt_settings)
    }
    /// Returns the peer's advertised `SETTINGS_WT_MAX_SESSIONS` (`0x2b60`), if received.
    #[inline]
    pub fn peer_wt_max_sessions(&self) -> Option<u32> {
        self.peer_wt_settings().and_then(|w| w.max_sessions)
    }
    /// Returns the current number of active WebTransport session streams tracked on this connection.
    #[inline]
    pub fn active_wt_sessions(&self) -> u32 {
        self.cold.as_deref().map_or(0, |c| c.active_wt_sessions)
    }
    /// Returns the peer's advertised `SETTINGS_WT_INITIAL_MAX_DATA` (`0x2b61`), if received.
    #[inline]
    pub fn peer_wt_initial_max_data(&self) -> Option<u32> {
        self.peer_wt_settings().and_then(|w| w.initial_max_data)
    }
    /// Returns the peer's advertised `SETTINGS_WT_INITIAL_MAX_STREAM_DATA_UNI` (`0x2b62`), if received.
    #[inline]
    pub fn peer_wt_initial_max_stream_data_uni(&self) -> Option<u32> {
        self.peer_wt_settings().and_then(|w| w.initial_max_stream_data_uni)
    }
    /// Returns the peer's advertised `SETTINGS_WT_INITIAL_MAX_STREAM_DATA_BIDI` (`0x2b63`), if received.
    #[inline]
    pub fn peer_wt_initial_max_stream_data_bidi(&self) -> Option<u32> {
        self.peer_wt_settings().and_then(|w| w.initial_max_stream_data_bidi)
    }
    /// Returns the peer's advertised `SETTINGS_WT_INITIAL_MAX_STREAMS_UNI` (`0x2b64`), if received.
    #[inline]
    pub fn peer_wt_initial_max_streams_uni(&self) -> Option<u32> {
        self.peer_wt_settings().and_then(|w| w.initial_max_streams_uni)
    }
    /// Returns the peer's advertised `SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI` (`0x2b65`), if received.
    #[inline]
    pub fn peer_wt_initial_max_streams_bidi(&self) -> Option<u32> {
        self.peer_wt_settings().and_then(|w| w.initial_max_streams_bidi)
    }

    /// Returns `true` when both endpoints have negotiated RFC 8441 Extended `CONNECT` (`SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`) and WebTransport-over-HTTP/2 (`SETTINGS_WT_MAX_SESSIONS > 0`).
    #[inline]
    pub fn webtransport_negotiated(&self) -> bool {
        self.config.enable_connect_protocol && self.config.wt_max_sessions > 0 && self.peer_enable_connect_protocol() && self.peer_wt_max_sessions().is_some_and(|n| n > 0)
    }

    /// Configures optional local Draft-15 WebTransport-over-HTTP/2 initial flow-control and stream-limit `SETTINGS` (`0x2b61..=0x2b65`) to advertise in [`Self::send_local_settings`] and seed into [`Self::webtransport_session_config`].
    pub fn set_local_wt_settings(&mut self, cfg: &crate::webtransport::WebTransportConfig) {
        self.cold_mut().local_wt_settings = Some(PeerWtSettings {
            max_sessions: (self.config.wt_max_sessions > 0).then_some(self.config.wt_max_sessions),
            initial_max_data: Some(cfg.initial_max_data.min(u32::MAX as u64) as u32),
            initial_max_stream_data_uni: Some(cfg.initial_max_stream_data_uni.min(u32::MAX as u64) as u32),
            initial_max_stream_data_bidi: Some(cfg.initial_max_stream_data_bidi.min(u32::MAX as u64) as u32),
            initial_max_streams_uni: Some(cfg.initial_max_streams_uni.min(u32::MAX as u64) as u32),
            initial_max_streams_bidi: Some(cfg.initial_max_streams_bidi.min(u32::MAX as u64) as u32),
        });
    }

    /// Builds a [`crate::webtransport::WebTransportConfig`] seeded from this connection's local WebTransport settings (if configured via [`Self::set_local_wt_settings`]) and the peer's advertised `SETTINGS_WT_INITIAL_*` parameters.
    pub fn webtransport_session_config(&self) -> crate::webtransport::WebTransportConfig {
        let mut cfg = crate::webtransport::WebTransportConfig::new();
        if let Some(loc) = self.cold.as_deref().and_then(|c| c.local_wt_settings) {
            if let Some(v) = loc.initial_max_data {
                cfg = cfg.with_initial_max_data(v as u64);
            }
            if let Some(v) = loc.initial_max_stream_data_uni {
                cfg = cfg.with_initial_max_stream_data_uni(v as u64);
            }
            if let Some(v) = loc.initial_max_stream_data_bidi {
                cfg = cfg.with_initial_max_stream_data_bidi(v as u64);
            }
            if let Some(v) = loc.initial_max_streams_uni {
                cfg = cfg.with_initial_max_streams_uni(v as u64);
            }
            if let Some(v) = loc.initial_max_streams_bidi {
                cfg = cfg.with_initial_max_streams_bidi(v as u64);
            }
        }
        if let Some(peer) = self.peer_wt_settings() {
            if let Some(v) = peer.initial_max_data {
                cfg = cfg.with_peer_initial_max_data(v as u64);
            }
            if let Some(v) = peer.initial_max_stream_data_uni {
                cfg = cfg.with_peer_initial_max_stream_data_uni(v as u64);
            }
            if let Some(v) = peer.initial_max_stream_data_bidi {
                cfg = cfg.with_peer_initial_max_stream_data_bidi(v as u64);
            }
            if let Some(v) = peer.initial_max_streams_uni {
                cfg = cfg.with_peer_initial_max_streams_uni(v as u64);
            }
            if let Some(v) = peer.initial_max_streams_bidi {
                cfg = cfg.with_peer_initial_max_streams_bidi(v as u64);
            }
        }
        cfg
    }

    /// Creates a new [`crate::webtransport::WebTransportSession`] configured from the negotiated HTTP/2 WebTransport settings on this connection.
    ///
    /// Returns [`H2Error::ProtocolError`] if [`Self::webtransport_negotiated`] is `false`.
    pub fn open_webtransport_session(&self) -> Result<crate::webtransport::WebTransportSession, H2Error> {
        ensure!(self.webtransport_negotiated(), H2Error::ProtocolError);
        Ok(crate::webtransport::WebTransportSession::with_seed(self.config.role, self.webtransport_session_config(), self.stream_hash_seed()))
    }

    #[cold]
    #[inline(never)]
    pub(super) fn record_stream_error(&mut self, stream_id: u32, err: H2Error) -> H2Error {
        self.last_stream_error = Some((stream_id, err));
        self.flags &= !F_FAST_READY;
        if stream_id != 0 && !matches!(err, H2Error::StreamClosed | H2Error::RefusedStream | H2Error::MaxConcurrentStreamsExceeded) {
            self.record_reset(stream_id, false);
        }
        self.record_rst_event().err().or_else(|| self.record_control_frame().err()).unwrap_or(err)
    }
    #[inline(always)]
    pub(crate) fn window_epoch(&self) -> u64 {
        self.cold.as_deref().map_or(1, |c| if c.window_epoch == 0 { 1 } else { c.window_epoch })
    }
    #[cold]
    #[inline(never)]
    pub(super) fn record_window_unblocked(&mut self, sid: u32) {
        let cap = self.streams.len().saturating_mul(2).max(256);
        self.cold_mut().record_window_unblocked(sid, cap);
    }
    #[inline]
    pub(crate) fn for_each_unblocked_since(&self, since: u64, mut f: impl FnMut(u32)) -> bool {
        let diff = self.window_epoch().wrapping_sub(since);
        if diff == 0 {
            return true;
        }
        let Some(c) = self.cold.as_deref() else { return false };
        if (c.unblocked_log.len() as u64) < diff {
            return false;
        }
        for &(ep, sid) in c.unblocked_log.range(c.unblocked_log.len() - (diff as usize)..) {
            if sid == 0 || ep.wrapping_sub(since).wrapping_sub(1) >= diff {
                return false;
            }
            f(sid);
        }
        true
    }
    #[inline(always)]
    pub(super) fn effective_encoder_header_table_size(&self) -> usize {
        self.config.encoder_header_table_size.unwrap_or(self.config.header_table_size)
    }
    #[inline(always)]
    pub(super) fn advance_last_remote_stream_id(&mut self, sid: u32, inclusive: bool) {
        self.last_remote_stream_id = sid;
        let max_sid = if inclusive { sid } else { sid.saturating_sub(1) };
        if let Some(c) = self.cold.as_deref()
            && c.pending_priority_min_sid != 0
            && c.pending_priority_min_sid <= max_sid
        {
            self.prune_pending_priorities(max_sid);
        }
    }
    #[cold]
    #[inline(never)]
    fn prune_pending_priorities(&mut self, max_sid: u32) {
        let Some(c) = self.cold.as_deref_mut() else { return };
        if c.pending_priorities.is_empty() {
            c.pending_priority_min_sid = 0;
            return;
        }
        let (mut stale, mut n, mut next_min) = ([0u32; MAX_PENDING_PRIORITIES], 0usize, 0u32);
        c.pending_priorities.for_each_mut(|k, _| {
            let sid = k as u32;
            if sid <= max_sid {
                if n < stale.len() {
                    stale[n] = sid;
                    n += 1;
                }
            } else if next_min == 0 || sid < next_min {
                next_min = sid;
            }
        });
        for &sid in &stale[..n] {
            c.pending_priorities.remove(sid as u64);
        }
        c.pending_priority_min_sid = next_min;
    }
    #[cold]
    #[inline(never)]
    pub(super) fn abort_unprocessed_local_streams(&mut self, last_stream_id: u32) {
        let (start, mut cur) = (self.cold.as_deref().map_or(0, |c| c.goaway_aborted_streams.len()), self.streams.active_head());
        while let Some(slot) = cur {
            cur = self.streams.next_active(slot);
            let sid = self.streams.get_slot(slot).sid;
            if self.is_local_initiated(sid) && sid > last_stream_id {
                self.remove_stream_slot(slot);
                self.cold_mut().goaway_aborted_streams.push(sid);
            }
        }
        if let Some(c) = self.cold.as_deref_mut()
            && c.goaway_aborted_streams.len() > start + 1
        {
            c.goaway_aborted_streams[start..].sort_unstable();
        }
    }
    #[inline]
    pub(super) fn insert_stream(&mut self, stream_id: u32, init: StreamInit) -> Result<(), H2Error> {
        let counted = init.state.is_counted_active();
        let (e, large) = StreamEntry::new(stream_id, self.active_initial_window_size(), self.remote_initial_window_size, if init.method == RequestMethod::Connect { u64::MAX } else { self.config.max_body }, init)?;
        let seed = self.stream_hash_seed();
        self.queues.insert_stream(&mut self.streams, stream_id, e, seed);
        if let Some(bt) = large {
            self.cold_mut().large_in_bodies.insert(stream_id as u64, bt);
        }
        if let Some(cl) = init.out_expected {
            self.cold_mut().out_body_remaining.insert(stream_id as u64, cl);
        }
        if counted {
            self.inc_open_stream(stream_id);
        }
        if let Some(t) = self.timers_mut_existing() {
            t.idle_deadline_us = None;
        }
        Ok(())
    }
    #[inline]
    pub(super) fn close_stream_side_slot(&mut self, slot: u32, expected_other: StreamState, next_state: StreamState) {
        let e = self.streams.get_slot_mut(slot);
        if e.state == expected_other {
            self.remove_stream_slot(slot);
            self.record_clean_completion();
        } else {
            e.state = next_state;
            if next_state == StreamState::HalfClosedLocal {
                self.queues.on_half_closed_local_slot(&mut self.streams, slot);
            }
        }
    }
    #[inline]
    pub(super) fn close_stream_side(&mut self, stream_id: u32, expected_other: StreamState, next_state: StreamState) {
        if let Some(slot) = self.streams.slot_of(stream_id) {
            self.close_stream_side_slot(slot, expected_other, next_state);
        }
    }
    #[inline]
    pub(super) fn writable_stream_slot(&self, stream_id: u32, expect_headers_sent: bool) -> Result<u32, H2Error> {
        let slot = self.streams.slot_of(stream_id).ok_or(if self.is_known_closed(stream_id) { H2Error::StreamClosed } else { H2Error::ProtocolError })?;
        let e = self.streams.get_slot(slot);
        ensure!(matches!(e.state, StreamState::Open | StreamState::HalfClosedRemote | StreamState::ReservedLocal), H2Error::StreamClosed);
        ensure!(e.local_headers_sent() == expect_headers_sent, H2Error::ProtocolError);
        Ok(slot)
    }
    #[inline]
    fn finish_h2c_upgrade_prechecked(&mut self, raw: &[u8], pre: H2cPreLine) -> Result<(H2RequestHead, usize), H2Error> {
        let eff_enc_hts = self.effective_encoder_header_table_size();
        let parsed = parse_h2c_upgrade_into_scratch(raw, &self.config, self.hpack.hash_seed(), &mut self.scratch, pre)?;
        let st = decode_h2c_settings_state(parsed.settings_raw, self.config.max_frame_size, self.config.max_settings_entries, eff_enc_hts, |id, val| self.cold_mut().record_remote_ext_setting(id, val))?;
        self.last_remote_stream_id = 1;
        let iws = st.iws;
        self.commit_remote_settings(st);
        let method = if parsed.is_head { RequestMethod::Head } else { RequestMethod::Other };
        self.remote_open_streams = 1;
        let (entry, large) = StreamEntry::new_fast(
            1,
            self.config.initial_window_size,
            iws,
            self.config.max_body,
            StreamInit { state: StreamState::HalfClosedRemote, expected: parsed.head.content_length, out_expected: None, headers_received: true, local_headers_sent: false, method, priority: parsed.priority },
        );
        self.queues.insert_first(&mut self.streams, entry);
        if let Some(bt) = large {
            self.cold_mut().large_in_bodies.insert(1, bt);
        }
        Ok((parsed.head, parsed.consumed))
    }
    /// Accepts a cleartext HTTP/1.1 `Upgrade: h2c` request from raw wire bytes into an existing pooled [`H2Connection`], reusing its retained header scratch capacity without heap allocation (RFC 7540 §3.2). On error, `self` is left cleanly reset.
    ///
    /// Accepts either `&H2Config` (zero-copy) or `H2Config` via [`core::borrow::Borrow`].
    #[inline]
    pub fn from_h2c_upgrade_into(&mut self, config: impl core::borrow::Borrow<H2Config>, raw: &[u8]) -> Result<(H2RequestHead, usize), H2Error> {
        self.apply_h2c_upgrade_into(config.borrow(), raw)
    }

    #[inline(never)]
    fn apply_h2c_upgrade_into(&mut self, config: &H2Config, raw: &[u8]) -> Result<(H2RequestHead, usize), H2Error> {
        let pre = match precheck_h2c_upgrade(config, raw) {
            Ok(p) => p,
            Err(e) => {
                self.reset_for_upgrade(config, true);
                return Err(e);
            }
        };
        self.reset_for_upgrade(config, false);
        self.finish_h2c_upgrade_prechecked(raw, pre).inspect_err(|_| {
            self.scratch.clear();
            self.cold = None;
            self.sync_fast_ready();
        })
    }
    #[inline(always)]
    fn new_maybe_seeded(config: H2Config, seed: Option<u64>) -> Self {
        if let Some(s) = seed {
            Self::with_seed(config, s)
        } else {
            Self::new(config)
        }
    }
    #[inline(always)]
    fn from_h2c_upgrade_new(config: H2Config, raw: &[u8], seed: Option<u64>) -> Result<(Self, H2RequestHead, usize), H2Error> {
        let pre = precheck_h2c_upgrade(&config, raw)?;
        let mut conn = Self::new_maybe_seeded(config, seed);
        let (head, consumed) = conn.finish_h2c_upgrade_prechecked(raw, pre)?;
        Ok((conn, head, consumed))
    }
    /// Accepts a cleartext HTTP/1.1 `Upgrade: h2c` request from raw wire bytes (RFC 7540 §3.2).
    #[inline]
    pub fn from_h2c_upgrade(config: H2Config, raw: &[u8]) -> Result<(Self, H2RequestHead, usize), H2Error> {
        Self::from_h2c_upgrade_new(config, raw, None)
    }
    /// Accepts a cleartext HTTP/1.1 `Upgrade: h2c` request from raw wire bytes (RFC 7540 §3.2) with an explicit `no_std` CSPRNG hash seed.
    #[inline]
    pub fn from_h2c_upgrade_with_seed(config: H2Config, raw: &[u8], seed: u64) -> Result<(Self, H2RequestHead, usize), H2Error> {
        Self::from_h2c_upgrade_new(config, raw, Some(seed))
    }
    #[inline]
    fn validate_client_h2c_upgrade(config: &H2Config, method: RequestMethod) -> Result<(), H2Error> {
        ensure!(config.allow_h2c_upgrade, H2Error::H2cUpgradeDisabled);
        ensure!(method != RequestMethod::Connect, H2Error::InvalidH2cUpgrade);
        ensure!(config.max_local_concurrent_streams > 0, H2Error::MaxConcurrentStreamsExceeded);
        Ok(())
    }
    #[inline]
    fn finish_client_h2c_upgrade(&mut self, method: RequestMethod, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let written = marbhttp_header_secure::binary_http::write_atomic(out, |out| -> Result<(), H2Error> {
            self.write_client_preface(out)?;
            self.send_local_settings(out)?;
            Ok(())
        })?;
        self.last_local_stream_id = 1;
        self.insert_stream(1, StreamInit { state: StreamState::HalfClosedLocal, expected: None, out_expected: None, headers_received: false, local_headers_sent: true, method, priority: StreamPriority::DEFAULT })?;
        Ok(written)
    }
    #[inline(never)]
    fn from_client_h2c_upgrade_inner(config: H2Config, method: RequestMethod, seed: Option<u64>, out: &mut dyn ByteSink) -> Result<(Self, usize), H2Error> {
        Self::validate_client_h2c_upgrade(&config, method)?;
        let mut conn = Self::new_maybe_seeded(config.with_role(H2Role::Client), seed);
        let written = conn.finish_client_h2c_upgrade(method, out)?;
        Ok((conn, written))
    }
    /// Completes a client-side cleartext HTTP/1.1 `Upgrade: h2c` handshake after receiving `101 Switching Protocols` (RFC
    /// 7540 §3.2): atomically writes the 24-byte client connection preface and initial local `SETTINGS` into `out`, seeds
    /// stream 1 as [`StreamState::HalfClosedLocal`], and advances the next client stream ID to `3`.
    #[inline(always)]
    pub fn from_client_h2c_upgrade(config: H2Config, out: &mut (impl ByteSink + ?Sized)) -> Result<(Self, usize), H2Error> {
        Self::from_client_h2c_upgrade_inner(config, RequestMethod::Other, None, &mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
    }
    /// Completes a client-side cleartext HTTP/1.1 `Upgrade: h2c` handshake with an explicit `no_std` CSPRNG hash seed.
    #[inline(always)]
    pub fn from_client_h2c_upgrade_with_seed(config: H2Config, seed: u64, out: &mut (impl ByteSink + ?Sized)) -> Result<(Self, usize), H2Error> {
        Self::from_client_h2c_upgrade_inner(config, RequestMethod::Other, Some(seed), &mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
    }
    /// Completes a client-side cleartext HTTP/1.1 `Upgrade: h2c` handshake for an explicit HTTP/1.1 request [`RequestMethod`] (e.g. [`RequestMethod::Head`]); rejects [`RequestMethod::Connect`] with [`H2Error::InvalidH2cUpgrade`].
    #[inline(always)]
    pub fn from_client_h2c_upgrade_with_method(config: H2Config, method: RequestMethod, out: &mut (impl ByteSink + ?Sized)) -> Result<(Self, usize), H2Error> {
        Self::from_client_h2c_upgrade_inner(config, method, None, &mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
    }
    /// Completes a client-side cleartext HTTP/1.1 `Upgrade: h2c` handshake for an explicit HTTP/1.1 request [`RequestMethod`] and `no_std` CSPRNG hash seed; rejects [`RequestMethod::Connect`] with [`H2Error::InvalidH2cUpgrade`].
    #[inline(always)]
    pub fn from_client_h2c_upgrade_with_method_and_seed(config: H2Config, method: RequestMethod, seed: u64, out: &mut (impl ByteSink + ?Sized)) -> Result<(Self, usize), H2Error> {
        Self::from_client_h2c_upgrade_inner(config, method, Some(seed), &mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
    }
    #[inline(never)]
    fn reset_client_h2c_upgrade_into(&mut self, config: H2Config, method: RequestMethod, raw_response: Option<&[u8]>, out: &mut dyn ByteSink) -> Result<(usize, usize), H2Error> {
        Self::validate_client_h2c_upgrade(&config, method)?;
        let consumed = match raw_response {
            Some(raw) => crate::h2c::validate_h2c_upgrade_response(raw, &config.header_security)?,
            None => 0,
        };
        let cli_cfg = config.with_role(H2Role::Client);
        self.reset_for_upgrade(&cli_cfg, true);
        let written = self.finish_client_h2c_upgrade(method, out)?;
        Ok((consumed, written))
    }
    /// Completes a client-side cleartext HTTP/1.1 `Upgrade: h2c` handshake into an existing pooled [`H2Connection`], reusing its retained capacity without heap allocation.
    #[inline(always)]
    pub fn from_client_h2c_upgrade_into(&mut self, config: H2Config, method: RequestMethod, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.reset_client_h2c_upgrade_into(config, method, None, &mut marbhttp_header_secure::binary_http::as_dyn_sink(out)).map(|(_, w)| w)
    }
    /// Validates a raw HTTP/1.1 `101 Switching Protocols` server response (`Connection: Upgrade`, `Upgrade: h2c`, rejecting
    /// `Connection: close`) and completes the client-side cleartext `h2c` upgrade into an existing pooled [`H2Connection`],
    /// returning `(response_bytes_consumed, preface_and_settings_bytes_written)`.
    #[inline(always)]
    pub fn from_client_h2c_upgrade_response_into(&mut self, config: H2Config, method: RequestMethod, raw_response: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<(usize, usize), H2Error> {
        self.reset_client_h2c_upgrade_into(config, method, Some(raw_response), &mut marbhttp_header_secure::binary_http::as_dyn_sink(out))
    }
}
