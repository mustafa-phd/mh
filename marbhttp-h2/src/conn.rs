//! RFC 9113 HTTP/2 connection and stream state machine with security hardening, O(1) stream lookup, `h2c` upgrade, RFC 9218 priority scheduling, and body-length enforcement.

use crate::{
    error::{ErrorCode, H2Error, StreamErrorContext},
    frame::{
        decode_raw_header, encode_frame, encode_settings_unchecked, encode_settings_with, fast_unpadded_stream_payload, parse_frame_for_conn_raw, write_client_preface, Capsule, CapsuleReader, Frame, FrameFlags,
        FrameHeader, FrameType, PrioritySpec, RawHeader, Setting, SettingId, StreamPriority, DEFAULT_INITIAL_WINDOW_SIZE, FRAME_HEADER_LEN, MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE, MIN_MAX_FRAME_SIZE, STREAM_ID_MASK,
    },
    h2c::{decode_h2c_settings_state, parse_h2c_upgrade_into_scratch, precheck_h2c_upgrade, H2cPreLine},
    hpack::{HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, DEFAULT_HEADER_TABLE_SIZE},
    lifecycle::{PendingLocalSettings, PendingReply, StreamRecvWindow, TimerState},
    outbound::{with_lowered_name, write_header_frames, H2OutboundKind, H2OutboundMeta, H2OutboundValidator, OutboundEncoder, OutboundHeaders},
    sched::{next_seed32, StreamEntry, StreamInit, StreamQueues, StreamTable, QUEUE_READY, QUEUE_WRITABLE, SLOT_NONE},
    validate::{validate_h2_response, validate_h2_trailers, validate_req_cold, H2RequestHead, H2ResponseHead, RequestMethod},
};
pub use crate::{h2c, sched::PriorityScheduler};
use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use marbhttp_header_secure::{
    binary_http::{expected_response_body_len, write_atomic, BoundedIdSet, IntMap, IntSet},
    ByteSink, SecureConfig, SecureError,
};

macro_rules! h2_getter_aliases { ($s:ident; $($a:ident / $($b:ident)/+ : $t:ty => $e:expr, $d:literal;)*) => { $(#[doc = $d] #[inline] pub const fn $a(&$s) -> $t { $e } $(#[doc = $d] #[inline] pub const fn $b(&$s) -> $t { $s.$a() })+)* }; }
macro_rules! h2_encode_aliases { ($($alias:ident($($arg:ident : $ty:ty),*) -> $target:ident, $doc:literal;)*) => { $(#[doc = $doc] #[inline] pub fn $alias(&mut self, $($arg: $ty,)* out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { self.$target($($arg,)* out) })* }; }

doc_enum! {
    /// Endpoint role for an [`H2Connection`] (RFC 9113 §5.1.1).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum H2Role { Server => "Server role: accepts odd streams and emits responses."; Client => "Client role: initiates odd streams and receives responses."; }
}
impl_default!(H2Role => Self::Server);

macro_rules! define_h2_config {
    ($($field:ident: $ty:ty = $default:expr, $setter:ident($arg:ident) = $val:expr, $doc:literal;)*) => {
        /// Security-hardened configuration for an [`H2Connection`].
        #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct H2Config { $(#[doc = $doc] pub $field: $ty,)* }
        impl H2Config {
            /// Creates a fail-closed HTTP/2 configuration with RFC 9113 defaults and DoS guards.
            ///
            /// `header_security` defaults to `SecureConfig::new()` (`require_authority_or_host = false`)
            /// to preserve compatibility with HTTP/2 requests that omit `:authority`/`host` for non-origin
            /// or legacy cases. Use [`Self::strict`] to enforce `require_preface = true` and
            /// `header_security.require_authority_or_host = true` (matching `marbhttp-h3`'s `H3Config::new()`).
            pub const fn new() -> Self { Self { $($field: $default,)* } }
            /// Creates a strict RFC 9113 §3.4/§3.5/§8.3.1 HTTP/2 configuration with `require_preface: true`
            /// and `header_security` requiring `:authority` or `host` (`require_authority_or_host = true`),
            /// matching `marbhttp-h3`'s `H3Config::new()` default.
            pub const fn strict() -> Self { Self::new().with_require_preface(true).with_header_security(SecureConfig::new().with_require_authority_or_host(true)) }
            $(#[doc = $doc] pub const fn $setter(mut self, $arg: $ty) -> Self { self.$field = $val; self })*
        }
        impl Default for H2Config { fn default() -> Self { Self::new() } }
    };
}

define_h2_config! {
    max_frame_size: u32 = MIN_MAX_FRAME_SIZE, with_max_frame_size(v) = match v { ..MIN_MAX_FRAME_SIZE => MIN_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE.. => MAX_MAX_FRAME_SIZE, v => v }, "Max accepted frame payload size (`16_384..=16_777_215`)."; max_header_list_size: usize = 65_536, with_max_header_list_size(v) = v, "Max decoded header list size in RFC 9113 §6.5.2 bytes.";
    max_concurrent_streams: u32 = 100, with_max_concurrent_streams(v) = v, "Max concurrent active remote streams."; max_local_concurrent_streams: u32 = 1_024, with_max_local_concurrent_streams(v) = v, "Local O(1) upper bound on concurrent active locally-initiated outbound streams.";
    max_continuation_frames: u32 = 8, with_max_continuation_frames(v) = v, "Max `CONTINUATION` frames per header block."; max_rst_stream_per_conn: u32 = 100, with_max_rst_stream_per_conn(v) = v, "Max `RST_STREAM` frames or stream errors per connection burst (CVE-2023-44487 / CVE-2025-8671 guard).";
    rst_stream_window_us: u64 = 10_000_000, with_rst_stream_window_us(v) = v, "Token-bucket refill window in microseconds for `max_rst_stream_per_conn` (`0` disables time-based refill)."; max_control_frames: u32 = 1_000, with_max_control_frames(v) = v, "Max consecutive control, error, or empty `DATA` frames without progress.";
    max_informational_responses: u32 = 8, with_max_informational_responses(v) = v, "Max `1xx` informational responses per stream."; initial_window_size: u32 = DEFAULT_INITIAL_WINDOW_SIZE, with_initial_window_size(v) = if v > MAX_WINDOW_SIZE { MAX_WINDOW_SIZE } else { v }, "Initial stream flow-control window size (`0..=2^31 - 1`).";
    initial_connection_window_size: u32 = DEFAULT_INITIAL_WINDOW_SIZE, with_initial_connection_window_size(v) = match v { ..DEFAULT_INITIAL_WINDOW_SIZE => DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE.. => MAX_WINDOW_SIZE, v => v }, "Initial connection receive flow-control window size (`65_535..=2^31 - 1`)."; window_update_threshold: u32 = 0, with_window_update_threshold(v) = if v > MAX_WINDOW_SIZE { MAX_WINDOW_SIZE } else { v }, "Min accumulated released bytes before `release_capacity` emits a coalesced `WINDOW_UPDATE`.";
    header_table_size: usize = DEFAULT_HEADER_TABLE_SIZE, with_header_table_size(v) = v, "HPACK `SETTINGS_HEADER_TABLE_SIZE` upper bound."; encoder_header_table_size: Option<usize> = None, with_encoder_header_table_size(v) = v, "Optional separate HPACK encoder dynamic table cap (`None` defaults to `header_table_size`)."; header_security: SecureConfig = SecureConfig::new(), with_header_security(v) = v, "`marbhttp-header-secure` policy applied to decoded HTTP/2 headers.";
    max_body: u64 = 16 * 1024 * 1024, with_max_body(v) = v, "Max allowed request or response body size in bytes across `DATA` frames (exempting established `2xx` `CONNECT` tunnels)."; allow_h2c_upgrade: bool = true, with_allow_h2c_upgrade(v) = v, "Whether HTTP/1.1 `Upgrade: h2c` cleartext upgrades are permitted.";
    role: H2Role = H2Role::Server, with_role(v) = v, "Connection endpoint role (`Server` or `Client`)."; enable_connect_protocol: bool = false, with_enable_connect_protocol(v) = v, "Whether to advertise RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL`.";
    no_rfc7540_priorities: bool = false, with_no_rfc7540_priorities(v) = v, "Whether to advertise RFC 9218 `SETTINGS_NO_RFC7540_PRIORITIES`."; require_preface: bool = false, with_require_preface(v) = v, "Enforce RFC 9113 §3.4 client connection preface and mandatory initial `SETTINGS` frame.";
    bdp_auto_tune_stream_window: bool = false, with_bdp_auto_tune_stream_window(v) = v, "Whether [`H2Connection::on_bdp_ping_ack`] also scales local `SETTINGS_INITIAL_WINDOW_SIZE`."; bdp_max_window_size: u32 = 0, with_bdp_max_window_size(v) = if v > MAX_WINDOW_SIZE { MAX_WINDOW_SIZE } else { v }, "Max connection receive window for automatic BDP scaling in [`H2Connection::feed_frame_into`] (`0` disables)."; settings_ack_timeout_us: u64 = 0, with_settings_ack_timeout_us(v) = v, "Timeout in microseconds for unacknowledged local `SETTINGS` (`0` disables).";
    keep_alive_interval_us: u64 = 0, with_keep_alive_interval_us(v) = v, "Idle interval in microseconds before sending a keep-alive `PING` (`0` disables)."; keep_alive_timeout_us: u64 = 0, with_keep_alive_timeout_us(v) = v, "Timeout in microseconds awaiting a keep-alive `PING ACK` (`0` disables).";
    keep_alive_while_idle: bool = false, with_keep_alive_while_idle(v) = v, "Whether to send keep-alive `PING` probes when no streams are active (`false` by default to avoid `ENHANCE_YOUR_CALM` on idle pooled connections)."; graceful_shutdown_timeout_us: u64 = 0, with_graceful_shutdown_timeout_us(v) = v, "Fallback timeout in microseconds to emit Phase-2 `GOAWAY(last_remote_stream_id)` if the peer does not acknowledge the Phase-1 graceful-shutdown `PING` (`0` disables).";
    keep_alive_min_ping_interval_us: u64 = 0, with_keep_alive_min_ping_interval_us(v) = v, "Minimum interval in microseconds between incoming client `PING` frames on server connections (`0` disables strike enforcement)."; keep_alive_permit_without_stream: bool = false, with_keep_alive_permit_without_stream(v) = v, "Whether server connections permit incoming client `PING` frames at `keep_alive_min_ping_interval_us` when no streams are active (`false` enforces a 2-hour idle minimum).";
    keep_alive_max_ping_strikes: u32 = 2, with_keep_alive_max_ping_strikes(v) = v, "Maximum consecutive early client `PING` strikes allowed on server connections before sending `GOAWAY(ENHANCE_YOUR_CALM, \"too_many_pings\")`.";
    max_connection_idle_us: u64 = 0, with_max_connection_idle_us(v) = v, "Server-side maximum idle duration in microseconds with zero active streams before emitting `GOAWAY(NO_ERROR)` (`0` disables)."; max_connection_age_us: u64 = 0, with_max_connection_age_us(v) = v, "Server-side maximum connection lifetime in microseconds before starting two-phase graceful `GOAWAY` rotation (`0` disables).";
    max_connection_age_grace_us: u64 = 0, with_max_connection_age_grace_us(v) = v, "Server-side grace period in microseconds after max-age rotation begins before returning [`H2Error::ConnectionAgeGraceExpired`] if streams remain active (`0` disables)."; max_connection_age_jitter_pct: u8 = 10, with_max_connection_age_jitter_pct(v) = if v > 50 { 50 } else { v }, "Percentage (`0..=50`, default `10`) of +/- random jitter applied to `max_connection_age_us` to avoid synchronized reconnect storms.";
}

doc_enum! {
    /// RFC 9113 §5.1 HTTP/2 stream lifecycle state.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum StreamState { Idle => "Not opened yet."; Open => "Open in both directions."; HalfClosedRemote => "Remote sent `END_STREAM`."; HalfClosedLocal => "Local sent `END_STREAM`."; Closed => "Closed."; }
}

const MAX_PENDING_PRIORITIES: usize = 64;
pub(crate) const MAX_PENDING_LOCAL_SETTINGS: usize = 64;
const MAX_LOCAL_RESET_STREAMS: usize = 64;
const MAX_PENDING_EOF_CAPSULES: usize = 64;
const MAX_REMOTE_EXTENSION_SETTINGS: usize = 32;
const MAX_SETTINGS_PARAMS: usize = 64;
const IDLE_MIN_PING_INTERVAL_US: u64 = 7_200_000_000;
const DEFAULT_PRE_ACK_MAX_CONCURRENT_STREAMS: u32 = 100;
const RST_DECAY_CLEAN_STREAMS: u8 = 8;
const FLAG_METHOD_MASK: u16 = 3 << 3;
const F_FAST_READY: u16 = 1 << 0;
const F_PREFACE_RECV: u16 = 1 << 1;
const F_REM_SETTINGS_RECV: u16 = 1 << 2;
const F_LOC_SETTINGS_SENT: u16 = 1 << 3;
const F_LOC_PUSH_DISABLED: u16 = 1 << 4;
pub(crate) const F_CONN_WIN_ANNOUNCED: u16 = 1 << 5;
const F_REM_EXT_CONNECT: u16 = 1 << 6;
const F_SERVER: u16 = 1 << 7;
const F_LOC_NO_PRIO_SET: u16 = 1 << 8;
const F_LOC_NO_PRIO_VAL: u16 = 1 << 9;
const F_REM_NO_PRIO_SET: u16 = 1 << 10;
const F_REM_NO_PRIO_VAL: u16 = 1 << 11;
pub(crate) const GOAWAY_NONE: u32 = 0;
#[inline(always)]
const fn is_builtin_frame_type(frame_type: u8) -> bool {
    matches!(frame_type, 0x00..=0x09 | 0x0a | 0x0c | 0x10 | 0x11)
}
#[derive(Clone, Debug, Default)]
struct ExtState {
    extension_frame_mask: [u64; 4],
    remote_ext_settings: IntMap<u32>,
    remote_ext_setting_ids: Vec<u16>,
}
impl ExtState {
    #[inline]
    fn with_seed(seed: u64) -> Self {
        Self { extension_frame_mask: [0; 4], remote_ext_settings: if seed != 0 { IntMap::with_seed(seed) } else { IntMap::new() }, remote_ext_setting_ids: Vec::new() }
    }
}
#[derive(Clone, Debug, Default)]
struct CapsuleState {
    capsule_readers: IntMap<CapsuleReader>,
    capsule_buffered_bytes: usize,
    pending_eof_capsule_queue: VecDeque<u32>,
    pending_eof_capsules: IntSet,
}
impl CapsuleState {
    #[inline]
    fn with_seed(seed: u64) -> Self {
        Self {
            capsule_readers: if seed != 0 { IntMap::with_seed(seed) } else { IntMap::new() },
            capsule_buffered_bytes: 0,
            pending_eof_capsule_queue: VecDeque::new(),
            pending_eof_capsules: if seed != 0 { IntSet::with_seed(seed) } else { IntSet::new() },
        }
    }
    #[inline]
    fn record_pending_eof(&mut self, sid: u32) {
        if self.pending_eof_capsules.insert(sid as u64) {
            if self.pending_eof_capsule_queue.len() >= MAX_PENDING_EOF_CAPSULES
                && let Some(evicted) = self.pending_eof_capsule_queue.pop_front()
            {
                self.pending_eof_capsules.remove(evicted as u64);
                if let Some(r) = self.capsule_readers.remove(evicted as u64) {
                    self.capsule_buffered_bytes = self.capsule_buffered_bytes.saturating_sub(r.buffered_len());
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
#[derive(Clone, Debug, Default)]
pub(crate) struct ColdQueues {
    pending_priorities: IntMap<StreamPriority>,
    pub(crate) stream_recv_windows: IntMap<StreamRecvWindow>,
    pub(crate) pending_local_settings: VecDeque<PendingLocalSettings>,
    local_reset_streams: BoundedIdSet,
    peer_reset_streams: BoundedIdSet,
    goaway_aborted_streams: Vec<u32>,
    outbound_pending_min: Option<u32>,
    outbound_pending_final: Option<u32>,
    unblocked_log: VecDeque<(u64, u32)>,
    pending_reply: Option<PendingReply>,
    window_epoch: u64,
    pub(crate) active_conn_recv_window: u32,
    pub(crate) pending_conn_release: u32,
    peer_header_table_size: Option<u32>,
    pub(crate) clean_stream_completions: u8,
    hash_seed: u64,
    continuation: Option<Box<ContinuationState>>,
    pub(crate) timers: Option<Box<TimerState>>,
    ext: Option<Box<ExtState>>,
    capsules: Option<Box<CapsuleState>>,
}
impl ColdQueues {
    #[inline]
    fn new_with_seed(seed: u64) -> Self {
        if seed == 0 {
            return Self::default();
        }
        Self {
            pending_priorities: IntMap::with_seed(seed),
            stream_recv_windows: IntMap::with_seed(seed),
            local_reset_streams: BoundedIdSet::with_seed(seed),
            peer_reset_streams: BoundedIdSet::with_seed(seed),
            hash_seed: seed,
            ..Self::default()
        }
    }
    #[inline]
    pub(crate) fn timers_mut(&mut self) -> &mut TimerState {
        self.timers.get_or_insert_with(|| Box::new(TimerState::default()))
    }
    #[inline]
    fn ext_mut(&mut self) -> &mut ExtState {
        let seed = self.hash_seed;
        self.ext.get_or_insert_with(|| Box::new(ExtState::with_seed(seed)))
    }
    #[inline]
    fn capsules_mut(&mut self) -> &mut CapsuleState {
        let seed = self.hash_seed;
        self.capsules.get_or_insert_with(|| Box::new(CapsuleState::with_seed(seed)))
    }
    #[inline]
    fn record_remote_ext_setting(&mut self, id: u16, value: u32) {
        let ext = self.ext_mut();
        if ext.remote_ext_settings.contains_key(id as u64) {
            ext.remote_ext_settings.insert(id as u64, value);
        } else if ext.remote_ext_settings.len() < MAX_REMOTE_EXTENSION_SETTINGS {
            ext.remote_ext_settings.insert(id as u64, value);
            ext.remote_ext_setting_ids.push(id);
        }
    }
    #[inline]
    fn record_pending_eof_capsule(&mut self, sid: u32) {
        self.capsules_mut().record_pending_eof(sid);
    }
    #[inline]
    fn take_pending_eof_capsule(&mut self, sid: u32) -> bool {
        self.capsules.as_deref_mut().is_some_and(|cap| cap.take_pending_eof(sid))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeaderBlockKind {
    Request,
    Response,
    Trailers,
    Refused(H2Error),
    Ignored,
    PushPromise { promised_stream_id: u32 },
}
#[derive(Clone, Debug)]
struct ContinuationState {
    stream_id: u32,
    end_stream: bool,
    kind: HeaderBlockKind,
    frames_seen: u32,
    header_block: Vec<u8>,
}
#[doc = "Zero-allocation iterator over active `(stream_id, StreamState)` entries in an [`H2Connection`]."]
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
#[doc = "Zero-allocation iterator over bounded peer extension `(id, value)` `SETTINGS` parameters received by an [`H2Connection`]."]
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
fn add_window_i32(win: &mut i32, delta: i64) -> Result<(), H2Error> {
    let next = (*win as i64) + delta;
    ensure!(next <= MAX_WINDOW_SIZE as i64 && next >= i32::MIN as i64, H2Error::WindowOverflow);
    *win = next as i32;
    Ok(())
}
#[inline(always)]
fn track_min_final(min_slot: &mut Option<usize>, final_slot: &mut Option<usize>, val: usize) {
    *min_slot = Some(min_slot.map_or(val, |m| m.min(val)));
    *final_slot = Some(val);
}
#[derive(Clone, Copy)]
pub(crate) struct RemoteSettingsState {
    pub(crate) mcs: Option<u32>,
    pub(crate) iws: u32,
    pub(crate) mfs: u32,
    pub(crate) mhls: Option<u32>,
    pub(crate) ecp: bool,
    pub(crate) nrp: Option<bool>,
    pub(crate) peer_hts: usize,
    pub(crate) hts_min: Option<usize>,
    pub(crate) hts_final: Option<usize>,
    pub(crate) hts_shrunk: bool,
}
impl RemoteSettingsState {
    #[inline(always)]
    pub(crate) const fn default_initial() -> Self {
        Self { mcs: None, iws: DEFAULT_INITIAL_WINDOW_SIZE, mfs: MIN_MAX_FRAME_SIZE, mhls: None, ecp: false, nrp: None, peer_hts: DEFAULT_HEADER_TABLE_SIZE, hts_min: None, hts_final: None, hts_shrunk: false }
    }
    #[inline(always)]
    pub(crate) fn apply_setting(&mut self, s: Setting, eff_enc_hts: usize, check_enable_push_client: bool) -> Result<(), H2Error> {
        match s.id {
            SettingId::HeaderTableSize => {
                let (peer_sz, capped) = (s.value as usize, (s.value as usize).min(eff_enc_hts));
                self.hts_shrunk |= peer_sz < self.peer_hts;
                self.peer_hts = peer_sz;
                track_min_final(&mut self.hts_min, &mut self.hts_final, capped);
            }
            SettingId::EnablePush => ensure!(!check_enable_push_client || s.value == 0, H2Error::ProtocolError),
            SettingId::MaxConcurrentStreams => self.mcs = Some(s.value),
            SettingId::InitialWindowSize => self.iws = s.value,
            SettingId::MaxFrameSize => self.mfs = s.value,
            SettingId::MaxHeaderListSize => self.mhls = Some(s.value),
            SettingId::EnableConnectProtocol => update_connect_protocol(&mut self.ecp, s.value)?,
            SettingId::NoRfc7540Priorities => update_immutable_bool_setting(&mut self.nrp, s.value)?,
            _ => {}
        }
        Ok(())
    }
}
#[inline(always)]
fn update_connect_protocol(flag: &mut bool, val: u32) -> Result<(), H2Error> {
    ensure!(val <= 1 && (val == 1 || !*flag), H2Error::ProtocolError);
    *flag |= val == 1;
    Ok(())
}
#[inline(always)]
fn update_immutable_bool_setting(slot: &mut Option<bool>, val: u32) -> Result<(), H2Error> {
    ensure!(val <= 1, H2Error::ProtocolError);
    let b = val == 1;
    if let Some(prev) = *slot {
        ensure!(prev == b, H2Error::ProtocolError);
    } else {
        *slot = Some(b);
    }
    Ok(())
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
        PushPromiseCancelled => "Pre-ACK `PUSH_PROMISE` decoded to keep HPACK synchronized; caller should emit `RST_STREAM(CANCEL)` for `promised_stream_id`." { stream_id: u32 => "Associated request stream ID.", promised_stream_id: u32 => "Promised server stream ID to cancel.", }
        ExtensionFrame => "Received registered HTTP/2 extension frame." { frame_type: u8 => "Raw extension frame type identifier.", flags: u8 => "Raw 8-bit frame flags.", stream_id: u32 => "Stream ID (`0` for connection-level).", payload: &'a [u8] => "Zero-copy frame payload slice.", }
        Ignored => "Unknown or grace-window frame ignored per RFC 9113." { frame_type: FrameType => "Frame type.", stream_id: u32 => "Stream ID.", }
    }
}

impl H2Event<'_> {
    #[doc = "Returns the associated HTTP/2 stream ID for stream-scoped events, or `None` for connection-level events (`stream_id == 0`)."]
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
            | Self::PushPromiseCancelled { stream_id, .. } => Some(stream_id),
            Self::Settings { .. } | Self::Ping { .. } | Self::GoAway { .. } | Self::PriorityUpdate { .. } | Self::Origin { .. } => None,
        }
    }
    #[doc = "Returns `true` if this event carried `END_STREAM` (including trailing `HEADERS`)."]
    #[inline]
    pub const fn is_end_stream(&self) -> bool {
        match *self {
            Self::RequestHeaders { end_stream, .. } | Self::Response { end_stream, .. } | Self::Data { end_stream, .. } => end_stream,
            Self::Trailers { .. } => true,
            _ => false,
        }
    }
}

doc_struct! {
    /// Error outcome of [`H2Connection::feed_frame_into`], preserving consumed input bytes and automatic reply bytes written.
    #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct FeedError { error: H2Error => "Triggering [`H2Error`]."; consumed: usize => "Input wire bytes consumed from `buf`."; written: usize => "Automatic reply bytes written into `out`."; }
}

#[doc = "Successful outcome of [`H2Connection::feed_frame_into`]."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeedOutcome<'a> {
    #[doc = "Decoded and validated HTTP/2 event."]
    pub event: H2Event<'a>,
    #[doc = "Number of input wire bytes consumed from `buf`."]
    pub consumed: usize,
    #[doc = "Number of automatic reply bytes written into `out`."]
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
fn sink_has_capacity(out: &mut (impl ByteSink + ?Sized), n: usize) -> bool {
    if out.is_unbounded() {
        return true;
    }
    let start = out.len();
    if out.try_claim_slice(n).is_some() {
        out.truncate(start);
        true
    } else {
        false
    }
}
#[doc = "RFC 9113 HTTP/2 connection and stream state machine supporting both server and client roles."]
#[derive(Clone, Debug)]
pub struct H2Connection {
    pub(crate) config: H2Config,
    pub(crate) flags: u16,
    hpack: HpackDecoder,
    scratch: HeaderBlockScratch,
    outbound: Option<Box<OutboundEncoder>>,
    pub(crate) streams: StreamTable,
    queues: StreamQueues,
    pub(crate) cold: Option<Box<ColdQueues>>,
    pub(crate) last_remote_stream_id: u32,
    last_local_stream_id: u32,
    next_local_stream_id: u32,
    pub(crate) conn_recv_window: i32,
    conn_send_window: i32,
    last_data_flow_len: u32,
    last_consumed_frame_len: u32,
    remote_initial_window_size: u32,
    remote_max_frame_size: u32,
    remote_max_header_list_size: Option<u32>,
    active_max_frame_size: u32,
    active_max_concurrent_streams: u32,
    active_max_header_list_size: usize,
    pub(crate) active_initial_window_size: u32,
    remote_header_table_size: u32,
    remote_max_concurrent_streams: Option<u32>,
    pub(crate) local_goaway_last_stream_id: u32,
    remote_goaway_last_stream_id: u32,
    pub(crate) rst_stream_count: u32,
    control_frame_streak: u32,
    last_stream_error: Option<StreamErrorContext>,
}

const _: () = assert!(core::mem::size_of::<H2Connection>() <= 896);

impl_default!(H2Connection => Self::new(H2Config::new()));

impl H2Connection {
    #[inline(always)]
    pub(crate) const fn has_flag(&self, f: u16) -> bool {
        (self.flags & f) != 0
    }
    #[inline(always)]
    fn set_flag(&mut self, f: u16, v: bool) {
        if v {
            self.flags |= f;
        } else {
            self.flags &= !f;
        }
    }
    #[inline(always)]
    const fn opt_bool_flag(&self, set_bit: u16, val_bit: u16) -> Option<bool> {
        if (self.flags & set_bit) != 0 {
            Some((self.flags & val_bit) != 0)
        } else {
            None
        }
    }
    #[inline(always)]
    fn set_opt_bool_flag(&mut self, set_bit: u16, val_bit: u16, v: Option<bool>) {
        self.flags &= !(set_bit | val_bit);
        if let Some(b) = v {
            self.flags |= set_bit | if b { val_bit } else { 0 };
        }
    }
    #[inline(always)]
    const fn goaway_opt(v: u32) -> Option<u32> {
        if v == GOAWAY_NONE {
            None
        } else {
            Some(v - 1)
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
    fn has_continuation(&self) -> bool {
        self.cold.as_deref().is_some_and(|c| c.continuation.is_some())
    }
    #[inline(always)]
    fn normalize_config(mut config: H2Config) -> (H2Config, usize, u16) {
        (config.max_frame_size, config.initial_window_size, config.initial_connection_window_size, config.window_update_threshold, config.bdp_max_window_size, config.header_security.allow_extended_connect) = (
            config.max_frame_size.clamp(MIN_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE),
            config.initial_window_size.min(MAX_WINDOW_SIZE),
            config.initial_connection_window_size.clamp(DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE),
            config.window_update_threshold.min(MAX_WINDOW_SIZE),
            config.bdp_max_window_size.min(MAX_WINDOW_SIZE),
            config.enable_connect_protocol,
        );
        let enc_cap = match config.encoder_header_table_size {
            Some(v) => v,
            None => config.header_table_size,
        };
        let flags = (u16::from(!config.require_preface) * F_FAST_READY)
            | (u16::from(config.initial_connection_window_size == DEFAULT_INITIAL_WINDOW_SIZE) * F_CONN_WIN_ANNOUNCED)
            | (u16::from(config.role == H2Role::Server) * F_SERVER);
        (config, enc_cap, flags)
    }
    #[inline]
    fn reset_for_upgrade(&mut self, config: H2Config) {
        let (config, enc_cap, flags) = Self::normalize_config(config);
        self.scratch.clear();
        (self.hpack, self.outbound, self.streams, self.queues, self.cold) = (HpackDecoder::new(config.header_table_size), None, StreamTable::new(), StreamQueues::new(), None);
        (self.last_remote_stream_id, self.last_local_stream_id, self.next_local_stream_id) = (0, 0, if config.role == H2Role::Client { 1 } else { 2 });
        (self.conn_recv_window, self.conn_send_window, self.last_data_flow_len, self.last_consumed_frame_len) = (config.initial_connection_window_size as i32, DEFAULT_INITIAL_WINDOW_SIZE as i32, 0, 0);
        (self.remote_initial_window_size, self.remote_max_frame_size, self.remote_max_header_list_size, self.remote_max_concurrent_streams) = (DEFAULT_INITIAL_WINDOW_SIZE, MIN_MAX_FRAME_SIZE, None, None);
        (self.active_max_frame_size, self.active_max_concurrent_streams, self.active_max_header_list_size, self.active_initial_window_size) =
            (config.max_frame_size, config.max_concurrent_streams, config.max_header_list_size, config.initial_window_size);
        (self.remote_header_table_size, self.local_goaway_last_stream_id, self.remote_goaway_last_stream_id, self.rst_stream_count, self.control_frame_streak, self.last_stream_error, self.flags, self.config) =
            (DEFAULT_HEADER_TABLE_SIZE.min(enc_cap) as u32, GOAWAY_NONE, GOAWAY_NONE, 0, 0, None, flags, config);
    }
    #[doc = "Creates a new [`H2Connection`] using `config` (defaults to [`H2Role::Server`])."]
    #[inline]
    pub fn new(config: H2Config) -> Self {
        let (config, enc_cap, flags) = Self::normalize_config(config);
        Self {
            hpack: HpackDecoder::new(config.header_table_size),
            scratch: HeaderBlockScratch::new(),
            outbound: None,
            streams: StreamTable::new(),
            queues: StreamQueues::new(),
            cold: None,
            last_remote_stream_id: 0,
            last_local_stream_id: 0,
            next_local_stream_id: if config.role == H2Role::Client { 1 } else { 2 },
            conn_recv_window: config.initial_connection_window_size as i32,
            conn_send_window: DEFAULT_INITIAL_WINDOW_SIZE as i32,
            last_data_flow_len: 0,
            last_consumed_frame_len: 0,
            remote_initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            remote_max_frame_size: MIN_MAX_FRAME_SIZE,
            remote_max_header_list_size: None,
            active_max_frame_size: config.max_frame_size,
            active_max_concurrent_streams: config.max_concurrent_streams,
            active_max_header_list_size: config.max_header_list_size,
            active_initial_window_size: config.initial_window_size,
            remote_header_table_size: DEFAULT_HEADER_TABLE_SIZE.min(enc_cap) as u32,
            remote_max_concurrent_streams: None,
            local_goaway_last_stream_id: GOAWAY_NONE,
            remote_goaway_last_stream_id: GOAWAY_NONE,
            rst_stream_count: 0,
            control_frame_streak: 0,
            last_stream_error: None,
            flags,
            config,
        }
    }
    #[doc = "Creates a new [`H2Connection`] with an explicit `no_std` CSPRNG hash seed for HashDoS resistance parity with [`marbhttp_header_secure::HeaderMap::with_seed`]."]
    #[inline]
    pub fn with_seed(config: H2Config, seed: u64) -> Self {
        let mut conn = Self::new(config);
        conn.hpack = HpackDecoder::with_seed(conn.config.header_table_size, seed);
        conn.streams.set_hash_seed(seed);
        conn
    }
    #[doc = "Creates a new client-role [`H2Connection`]."]
    pub fn new_client(config: H2Config) -> Self {
        Self::new(config.with_role(H2Role::Client))
    }
    #[doc = "Creates a new client-role [`H2Connection`] with an explicit `no_std` CSPRNG hash seed."]
    #[inline]
    pub fn new_client_with_seed(config: H2Config, seed: u64) -> Self {
        Self::with_seed(config.with_role(H2Role::Client), seed)
    }
    #[doc = "Creates a new [`H2Connection`] with an explicit [`H2Role`]."]
    pub fn with_role(config: H2Config, role: H2Role) -> Self {
        Self::new(config.with_role(role))
    }
    #[doc = "Marks `stream_id` as locally closed."]
    pub fn close_local(&mut self, stream_id: u32) {
        self.close_stream_side(stream_id, StreamState::HalfClosedRemote, StreamState::HalfClosedLocal);
    }
    #[doc = "Appends the 24-byte client connection preface to `out` (client role only)."]
    pub fn write_client_preface(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        write_client_preface(out)
    }
    #[doc = "Encodes a client request (`HEADERS` + `CONTINUATION`) into `out`, returning the allocated odd stream ID."]
    pub fn send_request(&mut self, headers: &[(&[u8], &[u8])], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        self.send_request_inner(end_stream, out, OutboundHeaders::Pairs(headers))
    }
    #[doc = "Encodes a client request from a [`marbhttp_header_secure::RequestHead`] into `out`, returning the allocated odd stream ID."]
    pub fn send_request_head(&mut self, head: &marbhttp_header_secure::RequestHead, scheme: &[u8], authority: Option<&[u8]>, end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        let auth = authority.or_else(|| head.headers().get(b"host"));
        let mut pre = [(&[][..], &[][..]); 4];
        let mut pn = 2usize;
        pre[0] = (b":method", head.method());
        pre[1] = (b":scheme", scheme);
        if let Some(a) = auth {
            pre[pn] = (b":authority", a);
            pn += 1;
        }
        pre[pn] = (b":path", head.target());
        pn += 1;
        self.send_request_inner(end_stream, out, OutboundHeaders::Head { prefix: &pre[..pn], headers: head.headers(), skip_host: authority.is_some() })
    }
    #[doc = "Encodes a client request with per-header [`IndexingMode`] control into `out`."]
    pub fn send_request_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        self.send_request_inner(end_stream, out, OutboundHeaders::Modes(headers))
    }
    fn send_informational_response_inner(&mut self, stream_id: u32, out: &mut (impl ByteSink + ?Sized), headers: OutboundHeaders<'_>) -> Result<usize, H2Error> {
        let (_, (), written) =
            self.validate_and_write_headers(stream_id, false, H2OutboundKind::Response { informational: true, is_connect: false }, headers, out, |this, _| this.writable_stream(stream_id, false).map(|_| ()))?;
        Ok(written)
    }
    #[doc = "Encodes a server `1xx` informational response into `out`."]
    pub fn send_informational_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        self.send_informational_response_inner(stream_id, out, OutboundHeaders::Pairs(headers))
    }
    #[doc = "Encodes a server final response (`HEADERS` + `CONTINUATION`) into `out`."]
    pub fn send_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        self.send_response_inner(stream_id, end_stream, out, OutboundHeaders::Pairs(headers))
    }
    #[doc = "Encodes a server response from a [`marbhttp_header_secure::ResponseHead`] into `out`."]
    pub fn send_response_head(&mut self, stream_id: u32, head: &marbhttp_header_secure::ResponseHead, end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        let st = head.status();
        let status_bytes = [b'0' + ((st / 100) as u8), b'0' + (((st / 10) % 10) as u8), b'0' + ((st % 10) as u8)];
        let pre = [(b":status".as_slice(), status_bytes.as_slice())];
        let hdrs = OutboundHeaders::Head { prefix: &pre, headers: head.headers(), skip_host: false };
        if st < 200 {
            self.send_informational_response_inner(stream_id, out, hdrs)
        } else {
            self.send_response_inner(stream_id, end_stream, out, hdrs)
        }
    }
    #[doc = "Encodes a server final response with per-header [`IndexingMode`] control into `out`."]
    pub fn send_response_with_modes(&mut self, stream_id: u32, headers: &[(&[u8], &[u8], IndexingMode)], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        self.send_response_inner(stream_id, end_stream, out, OutboundHeaders::Modes(headers))
    }
    #[doc = "Encodes trailing `HEADERS` (`END_STREAM`) into `out`."]
    pub fn send_trailers(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_trailers_inner(stream_id, out, OutboundHeaders::Pairs(headers))
    }
    #[doc = "Encodes trailing `HEADERS` with per-header [`IndexingMode`] control into `out`."]
    pub fn send_trailers_with_modes(&mut self, stream_id: u32, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_trailers_inner(stream_id, out, OutboundHeaders::Modes(headers))
    }
    #[doc = "Encodes a `SETTINGS ACK` frame into `out`."]
    pub fn send_settings_ack(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        encode_frame(&Frame::Settings { ack: true, payload: &[] }, out)
    }
    #[doc = "Encodes a `PING` or `PING ACK` frame into `out`."]
    pub fn send_ping(&mut self, opaque_data: [u8; 8], ack: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        encode_frame(&Frame::Ping { ack, opaque_data }, out)
    }
    #[inline]
    pub(crate) fn apply_recv_window_inc(&mut self, stream_id: u32, increment: u32) {
        if stream_id == 0 {
            self.conn_recv_window += increment as i32;
            let new_win = self.conn_recv_window.max(0) as u32;
            let cur_active = self.active_conn_recv_window();
            if new_win > cur_active || self.cold.is_some() {
                let c = self.cold_mut();
                c.pending_conn_release = c.pending_conn_release.saturating_sub(increment);
                c.active_conn_recv_window = cur_active.max(new_win);
            }
        } else if let Some(e) = self.streams.get_mut(stream_id) {
            e.recv_window += increment as i32;
            e.pending_release = e.pending_release.saturating_sub(increment);
            let new_win = e.recv_window.max(0) as u32;
            if let Some(c) = self.cold.as_deref_mut()
                && let Some(w) = c.stream_recv_windows.get_mut(stream_id as u64)
            {
                w.active = w.active.max(new_win);
            }
        }
    }
    #[doc = "Transactionally replenishes the connection or stream receive window and encodes `WINDOW_UPDATE` into `out`."]
    pub fn send_window_update(&mut self, stream_id: u32, increment: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(increment != 0 && increment <= MAX_WINDOW_SIZE, H2Error::WindowOverflow);
        let cur = if stream_id == 0 { self.conn_recv_window } else { self.active_stream_mut(stream_id)?.recv_window };
        ensure!((cur as i64) + (increment as i64) <= MAX_WINDOW_SIZE as i64, H2Error::WindowOverflow);
        let w = encode_frame(&Frame::WindowUpdate { stream_id, increment }, out)?;
        self.apply_recv_window_inc(stream_id, increment);
        Ok(w)
    }
    #[doc = "Resets `stream_id`, records it in the local-reset grace window, and encodes `RST_STREAM` into `out`."]
    pub fn send_rst_stream(&mut self, stream_id: u32, error_code: ErrorCode, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(stream_id != 0 && self.is_known_stream(stream_id), H2Error::ProtocolError);
        let w = encode_frame(&Frame::RstStream { stream_id, error_code }, out)?;
        self.remove_stream(stream_id);
        self.record_local_reset(stream_id);
        Ok(w)
    }
    #[doc = "Records `last_stream_id` and encodes a `GOAWAY` frame into `out`."]
    pub fn send_goaway(&mut self, last_stream_id: u32, error_code: ErrorCode, debug_data: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(last_stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
        ensure!(self.local_goaway_last_stream_id == GOAWAY_NONE || last_stream_id < self.local_goaway_last_stream_id, H2Error::ProtocolError);
        ensure!(8usize.saturating_add(debug_data.len()) <= self.remote_max_frame_size as usize, H2Error::FrameSizeError);
        let w = encode_frame(&Frame::GoAway { last_stream_id, error_code, debug_data }, out)?;
        self.local_goaway_last_stream_id = last_stream_id + 1;
        let empty = self.streams.is_empty();
        if let Some(t) = self.timers_mut_existing() {
            (t.idle_deadline_us, t.max_age_deadline_us) = (None, None);
            if last_stream_id < STREAM_ID_MASK {
                (t.graceful_shutdown_ping, t.graceful_shutdown_deadline_us) = (None, None);
                if empty {
                    t.max_age_grace_deadline_us = None;
                }
            }
        }
        Ok(w)
    }
    #[doc = "Encodes an RFC 9218 `PRIORITY_UPDATE` frame (`0x10`) into `out` (client role only)."]
    pub fn send_priority_update(&mut self, prioritized_element_id: u32, priority_field_value: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        ensure!(4usize.saturating_add(priority_field_value.len()) <= self.remote_max_frame_size as usize, H2Error::FrameSizeError);
        encode_frame(&Frame::PriorityUpdate { push: false, prioritized_element_id, priority_field_value }, out)
    }
    #[doc = "Encodes an RFC 7838 `ALTSVC` frame (`0x0a`) into `out` (server role only)."]
    pub fn send_altsvc(&mut self, stream_id: u32, origin: &[u8], field_value: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        ensure!(stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
        ensure!((stream_id == 0) != origin.is_empty(), H2Error::ProtocolError);
        ensure!(origin.len() <= u16::MAX as usize && 2usize.checked_add(origin.len()).and_then(|n| n.checked_add(field_value.len())).is_some_and(|l| l <= self.remote_max_frame_size as usize), H2Error::FrameSizeError);
        encode_frame(&Frame::AltSvc { stream_id, origin, field_value }, out)
    }
    #[doc = "Encodes an RFC 8336 `ORIGIN` frame (`0x0c`) into `out` (server role only)."]
    pub fn send_origin(&mut self, origins: &[&[u8]], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        let mut plen = 0usize;
        for &o in origins {
            ensure!(o.len() <= u16::MAX as usize, H2Error::FrameSizeError);
            plen = plen.checked_add(2 + o.len()).ok_or(H2Error::FrameSizeError)?;
        }
        ensure!(plen <= self.remote_max_frame_size as usize, H2Error::FrameSizeError);
        out.reserve(FRAME_HEADER_LEN + plen);
        write_atomic(out, |out| -> Result<(), H2Error> {
            FrameHeader { length: plen as u32, frame_type: FrameType::Origin, flags: 0, stream_id: 0 }.encode_into(out)?;
            for &o in origins {
                out.try_extend_from_slice(&(o.len() as u16).to_be_bytes())?;
                if !o.is_empty() {
                    out.try_extend_from_slice(o)?;
                }
            }
            Ok(())
        })
    }
    #[doc = "Verifies and consumes the 24-byte client connection preface from `buf`."]
    pub fn feed_preface(&mut self, buf: &[u8]) -> Result<usize, H2Error> {
        let c = crate::frame::verify_preface(buf)?;
        self.flags |= F_PREFACE_RECV;
        self.sync_fast_ready();
        Ok(c)
    }
    #[inline(always)]
    fn sync_fast_ready(&mut self) {
        self.set_flag(F_FAST_READY, (!self.config.require_preface || (self.has_flag(F_REM_SETTINGS_RECV) && (self.config.role != H2Role::Server || self.has_flag(F_PREFACE_RECV)))) && !self.has_continuation());
    }
    #[doc = "Consumes and returns the most recent stream-level [`StreamErrorContext`], if any."]
    #[inline]
    pub fn take_last_stream_error(&mut self) -> Option<StreamErrorContext> {
        self.last_stream_error.take()
    }
    #[doc = "Updates the RFC 9218 [`StreamPriority`] of an active stream, returning `true` if active."]
    #[inline]
    pub fn set_stream_priority(&mut self, stream_id: u32, priority: StreamPriority) -> bool {
        self.queues.set_priority(&mut self.streams, stream_id, priority)
    }
    #[doc = "Marks an active stream as data-ready (`ready = true`) or idle (`ready = false`) in O(1)."]
    #[inline]
    pub fn set_stream_data_ready(&mut self, stream_id: u32, ready: bool) -> bool {
        self.queues.set_data_ready(&mut self.streams, stream_id, ready)
    }
    #[doc = "Returns the highest-priority active writable stream in O(1)."]
    #[inline(always)]
    pub fn next_writable_stream(&self) -> Option<u32> {
        self.queues.next::<QUEUE_WRITABLE>(&self.streams, self.conn_send_window)
    }
    #[doc = "Returns the highest-priority active data-ready writable stream in O(1)."]
    #[inline(always)]
    pub fn next_ready_writable_stream(&self) -> Option<u32> {
        self.queues.next::<QUEUE_READY>(&self.streams, self.conn_send_window)
    }
    h2_encode_aliases! {
        encode_origin(origins: &[&[u8]]) -> send_origin, "Alias for [`Self::send_origin`] matching `marbhttp-h3::H3Connection::encode_origin`.";
        encode_data(stream_id: u32, data: &[u8], end_stream: bool) -> send_data, "Encodes `DATA` frame(s) into `out` (alias for [`Self::send_data`] matching `marbhttp-h3::H3Connection::encode_data`).";
        encode_trailers(stream_id: u32, headers: &[(&[u8], &[u8])]) -> send_trailers, "Encodes trailing `HEADERS` into `out` (alias for [`Self::send_trailers`] matching `marbhttp-h3::H3Connection::encode_trailers`).";
        encode_goaway(last_stream_id: u32, error_code: ErrorCode, debug_data: &[u8]) -> send_goaway, "Records `last_stream_id` and encodes a `GOAWAY` frame into `out` (alias for [`Self::send_goaway`] matching `marbhttp-h3::H3Connection::encode_goaway`).";
        encode_priority_update(prioritized_element_id: u32, priority_field_value: &[u8]) -> send_priority_update, "Encodes an RFC 9218 `PRIORITY_UPDATE` frame into `out` (alias for [`Self::send_priority_update`] matching `marbhttp-h3::H3Connection::encode_priority_update`).";
    }
    #[doc = "Consumes and returns local stream IDs aborted by peer `GOAWAY(last_stream_id)`."]
    #[inline]
    pub fn take_goaway_aborted_streams(&mut self) -> Vec<u32> {
        self.cold.as_deref_mut().map_or_else(Vec::new, |c| core::mem::take(&mut c.goaway_aborted_streams))
    }
    #[doc = "Clears the recorded list of local stream IDs aborted by peer `GOAWAY`."]
    #[inline]
    pub fn clear_goaway_aborted_streams(&mut self) {
        if let Some(c) = self.cold.as_deref_mut() {
            c.goaway_aborted_streams.clear();
        }
    }
    #[inline(always)]
    const fn is_peer_initiated(&self, sid: u32) -> bool {
        sid > 0 && ((sid & 1) == 1) == matches!(self.config.role, H2Role::Server)
    }
    #[inline(always)]
    const fn is_local_initiated(&self, sid: u32) -> bool {
        sid > 0 && ((sid & 1) == 1) == matches!(self.config.role, H2Role::Client)
    }
    #[inline(always)]
    const fn is_known_closed(&self, sid: u32) -> bool {
        (self.is_peer_initiated(sid) && sid <= self.last_remote_stream_id) || (self.is_local_initiated(sid) && sid <= self.last_local_stream_id)
    }
    #[inline(always)]
    const fn is_goaway_refused(&self, sid: u32) -> bool {
        self.is_peer_initiated(sid) && self.local_goaway_last_stream_id != GOAWAY_NONE && sid >= self.local_goaway_last_stream_id
    }
    #[inline(always)]
    fn is_known_stream(&self, sid: u32) -> bool {
        self.streams.get(sid).is_some() || self.is_known_closed(sid) || self.is_goaway_refused(sid)
    }
    #[cold]
    #[inline(never)]
    fn clear_stream_recv_window_cold(&mut self, sid: u32) {
        if let Some(c) = self.cold.as_deref_mut() {
            if !c.stream_recv_windows.is_empty() {
                c.stream_recv_windows.remove(sid as u64);
            }
            if let Some(cap) = c.capsules.as_deref_mut() {
                if !cap.capsule_readers.is_empty()
                    && let Some(r) = cap.capsule_readers.remove(sid as u64)
                {
                    cap.capsule_buffered_bytes = cap.capsule_buffered_bytes.saturating_sub(r.buffered_len());
                }
                if !cap.pending_eof_capsules.is_empty() {
                    cap.take_pending_eof(sid);
                }
            }
        }
    }
    #[inline(always)]
    fn remove_stream_slot(&mut self, slot: u32) {
        if self.cold.is_some() {
            let sid = self.streams.get_slot(slot).sid;
            self.queues.remove_slot(&mut self.streams, slot);
            self.clear_stream_recv_window_cold(sid);
            if self.streams.is_empty() {
                self.on_streams_empty_cold();
            }
        } else {
            self.queues.remove_slot(&mut self.streams, slot);
        }
    }
    #[inline(always)]
    fn remove_stream(&mut self, sid: u32) -> bool {
        let removed = self.queues.remove_stream(&mut self.streams, sid);
        if removed && self.cold.is_some() {
            self.clear_stream_recv_window_cold(sid);
            if self.streams.is_empty() {
                self.on_streams_empty_cold();
            }
        }
        removed
    }
    #[inline]
    fn record_clean_completion(&mut self) {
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
        let seed = self.streams.hash_seed();
        self.cold.get_or_insert_with(|| Box::new(ColdQueues::new_with_seed(seed)))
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
    fn record_local_reset(&mut self, sid: u32) {
        self.cold_mut().local_reset_streams.insert(sid as u64, MAX_LOCAL_RESET_STREAMS);
    }
    #[cold]
    #[inline(never)]
    fn record_peer_reset(&mut self, sid: u32) {
        self.cold_mut().peer_reset_streams.insert(sid as u64, MAX_LOCAL_RESET_STREAMS);
    }
    #[inline]
    fn is_locally_reset(&self, sid: u32) -> bool {
        self.cold.as_deref().is_some_and(|c| c.local_reset_streams.contains(sid as u64))
    }
    #[inline]
    fn closed_stream_error(&self, sid: u32) -> Option<H2Error> {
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
    fn fail_stream<T>(&mut self, sid: u32, res: Result<T, H2Error>) -> Result<T, H2Error> {
        res.inspect_err(|_| {
            self.remove_stream(sid);
        })
    }
    #[inline(always)]
    fn record_control_frame(&mut self) -> Result<(), H2Error> {
        self.control_frame_streak = self.control_frame_streak.saturating_add(1);
        ensure!(self.control_frame_streak <= self.config.max_control_frames, H2Error::ControlFrameLimitExceeded);
        Ok(())
    }

    pub_getters! {
        #[inline] const config(&self) -> &H2Config => &self.config, "Returns the active [`H2Config`]."; #[inline] const role(&self) -> H2Role => self.config.role, "Returns the endpoint [`H2Role`].";
        #[inline] const preface_received(&self) -> bool => self.has_flag(F_PREFACE_RECV), "Returns `true` after the 24-byte client connection preface has been verified."; #[inline] const conn_send_window(&self) -> i64 => self.conn_send_window as i64, "Returns the current connection-level send window.";
        #[inline] const conn_recv_window(&self) -> i64 => self.conn_recv_window as i64, "Returns the current connection-level receive window."; #[inline] const last_data_flow_len(&self) -> u32 => self.last_data_flow_len, "Returns the total flow-controlled byte length (including padding) of the most recent `DATA` frame.";
        #[inline] const last_consumed_frame_len(&self) -> usize => self.last_consumed_frame_len as usize, "Returns the wire byte length of the frame processed by the most recent [`Self::feed_frame`] call."; #[inline] const rst_stream_count(&self) -> u32 => self.rst_stream_count, "Returns the total number of `RST_STREAM` frames and peer-induced stream errors observed.";
        #[inline] const last_stream_error(&self) -> Option<StreamErrorContext> => self.last_stream_error, "Returns the [`StreamErrorContext`] of the most recent stream-level error, if any."; #[inline] pending_settings_acks(&self) -> u32 => self.cold.as_ref().map_or(0, |c| c.pending_local_settings.len() as u32), "Returns the number of unacknowledged local `SETTINGS` frames in flight.";
        #[inline] const local_enable_connect_protocol(&self) -> bool => self.config.enable_connect_protocol, "Returns whether RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL` is enabled locally."; #[inline] const local_no_rfc7540_priorities(&self) -> bool => match self.opt_bool_flag(F_LOC_NO_PRIO_SET, F_LOC_NO_PRIO_VAL) { Some(v) => v, None => self.config.no_rfc7540_priorities }, "Returns whether RFC 9218 `SETTINGS_NO_RFC7540_PRIORITIES` is enabled locally.";
        #[inline] const last_remote_stream_id(&self) -> u32 => self.last_remote_stream_id, "Returns the highest peer-initiated stream ID processed so far."; #[inline] const last_local_stream_id(&self) -> u32 => self.last_local_stream_id, "Returns the highest locally-initiated stream ID sent so far.";
        #[inline] const header_scratch(&self) -> &HeaderBlockScratch => &self.scratch, "Returns the reusable [`HeaderBlockScratch`] containing the most recently decoded header block."; #[inline] const hpack(&self) -> &HpackDecoder => &self.hpack, "Returns a shared reference to the internal [`HpackDecoder`] (matching `marbhttp-h3::H3Connection::qpack`)."; #[inline] const active_stream_count(&self) -> usize => self.streams.len(), "Returns the number of currently active (non-closed) streams.";
        #[inline] has_active_stream(&self, stream_id: u32) -> bool => self.streams.get(stream_id).is_some(), "Returns `true` if `stream_id` is currently tracked as an active stream (matching `marbhttp-h3::H3Connection::has_active_stream`)."; #[inline] stream_recv_window(&self, stream_id: u32) -> Option<i64> => self.streams.get(stream_id).map(|e| e.recv_window as i64), "Returns the current receive flow-control window of active `stream_id`.";
        #[inline] stream_send_window(&self, stream_id: u32) -> Option<i64> => self.streams.get(stream_id).map(|e| e.send_window as i64), "Returns the current send flow-control window of active `stream_id`."; #[inline] available_send_window(&self, stream_id: u32) -> Option<usize> => self.streams.get(stream_id).map(|e| self.conn_send_window.min(e.send_window).max(0) as usize), "Returns the minimum of connection and stream send windows for active `stream_id`.";
        stream_state(&self, stream_id: u32) -> StreamState => self.streams.get(stream_id).map_or_else(|| if self.is_known_closed(stream_id) { StreamState::Closed } else { StreamState::Idle }, |e| e.state), "Returns the current [`StreamState`] of `stream_id`.";
        #[inline] has_stream_overflow(&self) -> bool => self.streams.has_overflow(), "Returns `true` if the internal stream table currently holds a heap-allocated multi-stream overflow buffer."; #[inline] stream_priority(&self, stream_id: u32) -> StreamPriority => self.streams.get(stream_id).map(|e| e.priority).or_else(|| self.cold.as_ref()?.pending_priorities.get(stream_id as u64).copied()).unwrap_or_default(), "Returns the RFC 9218 [`StreamPriority`] of `stream_id` (active, pending idle, or default).";
        #[inline] is_stream_data_ready(&self, stream_id: u32) -> bool => self.streams.get(stream_id).is_some_and(StreamEntry::is_data_ready), "Returns `true` if `stream_id` is active and marked data-ready."; #[inline] active_streams(&self) -> ActiveStreams<'_> => ActiveStreams { streams: &self.streams, cur: self.streams.active_head(), remaining: self.streams.len() }, "Returns a zero-allocation iterator over all currently active `(stream_id, StreamState)` pairs.";
        #[inline] goaway_aborted_streams(&self) -> &[u32] => self.cold.as_deref().map_or(&[], |c| c.goaway_aborted_streams.as_slice()), "Returns local stream IDs aborted by peer `GOAWAY(last_stream_id)` that have not yet been cleared or taken."; #[inline] remote_extension_setting(&self, id: u16) -> Option<u32> => self.cold.as_deref().and_then(|c| c.ext.as_deref()).and_then(|e| e.remote_ext_settings.get(id as u64).copied()), "Returns the most recent value of a peer-advertised extension `SETTINGS` parameter (`SettingId::Unknown(id)`), if stored (capped at 32 distinct IDs).";
        #[inline] remote_extension_settings(&self) -> RemoteExtensionSettings<'_> => match self.cold.as_deref().and_then(|c| c.ext.as_deref()) { Some(e) => RemoteExtensionSettings { ids: e.remote_ext_setting_ids.iter(), map: Some(&e.remote_ext_settings) }, None => RemoteExtensionSettings { ids: [].iter(), map: None } }, "Returns a zero-allocation iterator over stored peer extension `(id, value)` `SETTINGS` parameters.";
        #[inline] is_extended_connect_stream(&self, stream_id: u32) -> bool => self.streams.get(stream_id).is_some_and(StreamEntry::is_ext_connect), "Returns `true` if `stream_id` is an active RFC 8441 Extended CONNECT stream."; #[inline] capsule_buffered_bytes(&self) -> usize => self.cold.as_deref().and_then(|c| c.capsules.as_deref()).map_or(0, |cap| cap.capsule_buffered_bytes), "Returns total partial RFC 9297 capsule bytes currently buffered across all Extended CONNECT streams.";
    }
    h2_getter_aliases! {
        self;
        remote_settings_received / peer_settings_received: bool => self.has_flag(F_REM_SETTINGS_RECV), "Returns `true` after the peer's initial non-ACK `SETTINGS` frame has been processed."; remote_initial_window_size / peer_initial_window_size: u32 => self.remote_initial_window_size, "Returns the peer's advertised `SETTINGS_INITIAL_WINDOW_SIZE`.";
        remote_max_frame_size / peer_max_frame_size: u32 => self.remote_max_frame_size, "Returns the peer's advertised `SETTINGS_MAX_FRAME_SIZE`."; remote_max_header_list_size / peer_max_header_list_size: Option<usize> => match self.remote_max_header_list_size { Some(v) => Some(v as usize), None => None }, "Returns the peer's advertised `SETTINGS_MAX_HEADER_LIST_SIZE`, if any.";
        remote_max_concurrent_streams / peer_max_concurrent_streams: Option<u32> => self.remote_max_concurrent_streams, "Returns the peer's advertised `SETTINGS_MAX_CONCURRENT_STREAMS`, if any."; remote_header_table_size / peer_header_table_size: usize => self.remote_header_table_size as usize, "Returns the effective outbound HPACK dynamic table size (clamped to local cap).";
        peer_enable_connect_protocol / remote_enable_connect_protocol: bool => self.has_flag(F_REM_EXT_CONNECT), "Returns whether the peer advertised RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`."; peer_no_rfc7540_priorities / remote_no_rfc7540_priorities: bool => self.has_flag(F_REM_NO_PRIO_SET) && self.has_flag(F_REM_NO_PRIO_VAL), "Returns whether the peer advertised RFC 9218 `SETTINGS_NO_RFC7540_PRIORITIES = 1`.";
        local_goaway_last_stream_id / local_goaway_id: Option<u32> => Self::goaway_opt(self.local_goaway_last_stream_id), "Returns the `last_stream_id` sent in our `GOAWAY` frame, if any."; remote_goaway_last_stream_id / remote_goaway_id / peer_goaway_last_stream_id / peer_goaway_id: Option<u32> => Self::goaway_opt(self.remote_goaway_last_stream_id), "Returns the `last_stream_id` received in a peer `GOAWAY` frame, if any.";
    }

    #[cold]
    #[inline(never)]
    fn record_stream_error(&mut self, stream_id: u32, err: H2Error) -> H2Error {
        self.last_stream_error = Some(StreamErrorContext { stream_id, error_code: err.error_code(), error: err });
        if stream_id != 0 && !matches!(err, H2Error::StreamClosed | H2Error::RefusedStream | H2Error::MaxConcurrentStreamsExceeded) {
            self.record_peer_reset(stream_id);
        }
        self.record_rst_event().err().or_else(|| self.record_control_frame().err()).unwrap_or(err)
    }
    #[inline(always)]
    pub(crate) fn window_epoch(&self) -> u64 {
        self.cold.as_deref().map_or(1, |c| if c.window_epoch == 0 { 1 } else { c.window_epoch })
    }
    #[cold]
    #[inline(never)]
    fn record_window_unblocked(&mut self, sid: u32) {
        let cap = self.streams.len().saturating_mul(2).max(256);
        let c = self.cold_mut();
        if c.window_epoch <= 1 {
            c.window_epoch = ((next_seed32() as u64) << 32) | 1;
        }
        c.window_epoch = c.window_epoch.wrapping_add(1);
        let ep = c.window_epoch;
        if sid == 0 {
            c.unblocked_log.clear();
        } else if c.unblocked_log.len() >= cap {
            c.unblocked_log.pop_front();
        }
        c.unblocked_log.push_back((ep, sid));
    }
    #[inline]
    pub(crate) fn for_each_unblocked_since(&self, since: u64, mut f: impl FnMut(u32)) -> bool {
        let cur_epoch = self.window_epoch();
        let diff = cur_epoch.wrapping_sub(since);
        if diff == 0 {
            return true;
        }
        let Some(c) = self.cold.as_deref() else { return false };
        if (c.unblocked_log.len() as u64) < diff {
            return false;
        }
        let start = c.unblocked_log.len() - (diff as usize);
        for &(ep, sid) in c.unblocked_log.range(start..) {
            if sid == 0 || ep.wrapping_sub(since).wrapping_sub(1) >= diff {
                return false;
            }
            f(sid);
        }
        true
    }
    #[inline(always)]
    const fn effective_encoder_header_table_size(&self) -> usize {
        match self.config.encoder_header_table_size {
            Some(v) => v,
            None => self.config.header_table_size,
        }
    }
    #[inline(always)]
    fn ensure_outbound(&mut self) -> &mut OutboundEncoder {
        let (cap, default_cap, seed) = (self.remote_header_table_size as usize, DEFAULT_HEADER_TABLE_SIZE.min(self.effective_encoder_header_table_size()), self.hpack.hash_seed());
        let (pmin, pfin) = self.cold.as_deref_mut().map_or((None, None), |c| (c.outbound_pending_min.take(), c.outbound_pending_final.take()));
        self.outbound.get_or_insert_with(|| {
            let init_cap = if pmin.is_some() { default_cap } else { cap };
            let mut hpack = if seed != 0 { HpackEncoder::with_seed(init_cap, seed) } else { HpackEncoder::new(init_cap) };
            if let Some(m) = pmin {
                hpack.queue_size_update(m as usize);
                if let Some(f) = pfin
                    && f != m
                {
                    hpack.queue_size_update(f as usize);
                }
            }
            Box::new(OutboundEncoder { hpack, buf: Vec::new() })
        })
    }
    #[inline]
    fn validate_and_write_headers<'a, T>(
        &mut self, stream_id: u32, end_stream: bool, kind: H2OutboundKind, headers: OutboundHeaders<'a>, out: &mut (impl ByteSink + ?Sized), mut check_precond: impl FnMut(&Self, H2OutboundMeta) -> Result<T, H2Error>,
    ) -> Result<(H2OutboundMeta, T, usize), H2Error> {
        let (max_f, max_list, sec_cfg) = (self.remote_max_frame_size, self.remote_max_header_list_size, self.config.header_security);
        let mut val = H2OutboundValidator::new(kind, max_list, &sec_cfg);
        let mut prefix_n = 0usize;
        let mut prefix_bytes = [0u8; 64];
        if let OutboundHeaders::Pairs(h) = headers
            && h.len() <= max_f as usize
            && let Some(ob) = self.outbound.as_ref()
        {
            let start = out.len();
            if let Some(dst) = out.try_claim_slice(FRAME_HEADER_LEN + h.len()) {
                match ob.hpack.try_encode_warm_indexed_validated(h, &mut dst[FRAME_HEADER_LEN..], |n, v| val.push(n, v)) {
                    Ok(Ok(n)) => match val.finish().and_then(|meta| check_precond(self, meta).map(|t| (meta, t))) {
                        Ok((meta, t)) => {
                            let mut hdr = [0u8; FRAME_HEADER_LEN];
                            FrameHeader { length: n as u32, frame_type: FrameType::Headers, flags: 0x04 | u8::from(end_stream), stream_id }.encode(&mut hdr)?;
                            dst[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
                            if let Some(t) = self.timers_mut_existing() {
                                t.reset_ping_strikes = true;
                            }
                            return Ok((meta, t, FRAME_HEADER_LEN + n));
                        }
                        Err(e) => {
                            out.truncate(start);
                            return Err(e);
                        }
                    },
                    Ok(Err(p)) => {
                        if p <= prefix_bytes.len() {
                            prefix_bytes[..p].copy_from_slice(&dst[FRAME_HEADER_LEN..FRAME_HEADER_LEN + p]);
                            prefix_n = p;
                        } else {
                            val = H2OutboundValidator::new(kind, max_list, &sec_cfg);
                        }
                        out.truncate(start);
                    }
                    Err(e) => {
                        out.truncate(start);
                        return Err(e);
                    }
                }
            }
        }
        match headers {
            OutboundHeaders::Pairs(h) => {
                for &(n, v) in &h[prefix_n..] {
                    val.push(n, v)?;
                }
            }
            OutboundHeaders::Modes(h) => {
                for &(n, v, _) in &h[prefix_n..] {
                    val.push(n, v)?;
                }
            }
            OutboundHeaders::Head { prefix, headers: hm, skip_host } => {
                for &(n, v) in prefix {
                    val.push(n, v)?;
                }
                for (n, v) in hm.iter() {
                    if skip_host && n.eq_ignore_ascii_case(b"host") {
                        continue;
                    }
                    with_lowered_name(n, |ln| val.push(ln, v))?;
                }
            }
        }
        let meta = val.finish()?;
        let extra = check_precond(self, meta)?;
        let (had_outbound, (saved_min, saved_fin)) = (self.outbound.is_some(), self.cold.as_deref().map_or((None, None), |c| (c.outbound_pending_min, c.outbound_pending_final)));
        let ob = self.ensure_outbound();
        ob.buf.clear();
        ob.buf.extend_from_slice(&[0u8; FRAME_HEADER_LEN]);
        if prefix_n > 0 {
            ob.buf.extend_from_slice(&prefix_bytes[..prefix_n]);
        }
        let deferred = if out.is_unbounded() {
            ob.hpack.encode_prevalidated_direct(headers, prefix_n, &mut ob.buf);
            None
        } else {
            Some(ob.hpack.encode_prevalidated_deferred(headers, prefix_n, &mut ob.buf))
        };
        let payload_len = ob.buf.len() - FRAME_HEADER_LEN;
        let write_res = if payload_len <= max_f as usize {
            let mut hdr = [0u8; FRAME_HEADER_LEN];
            FrameHeader { length: payload_len as u32, frame_type: FrameType::Headers, flags: 0x04 | u8::from(end_stream), stream_id }
                .encode(&mut hdr)
                .and_then(|()| {
                    ob.buf[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
                    out.try_extend_from_slice(&ob.buf).map_err(H2Error::from)
                })
                .map(|()| ob.buf.len())
        } else {
            write_header_frames(stream_id, end_stream, &ob.buf[FRAME_HEADER_LEN..], max_f, out)
        };
        match write_res {
            Ok(w) => {
                if let Some(log) = deferred {
                    ob.hpack.commit_tx_log(&log);
                }
                ob.hpack.commit_pending_size_updates();
                if let Some(t) = self.timers_mut_existing() {
                    t.reset_ping_strikes = true;
                }
                Ok((meta, extra, w))
            }
            Err(e) => {
                if !had_outbound {
                    self.outbound = None;
                }
                if let Some(c) = self.cold.as_deref_mut() {
                    (c.outbound_pending_min, c.outbound_pending_final) = (saved_min, saved_fin);
                }
                Err(e)
            }
        }
    }
    #[inline(always)]
    fn advance_last_remote_stream_id(&mut self, sid: u32, inclusive: bool) {
        self.last_remote_stream_id = sid;
        if self.cold.is_some() {
            self.prune_pending_priorities(if inclusive { sid } else { sid.saturating_sub(1) });
        }
    }
    #[cold]
    #[inline(never)]
    fn prune_pending_priorities(&mut self, max_sid: u32) {
        let Some(c) = self.cold.as_deref_mut() else { return };
        if c.pending_priorities.is_empty() {
            return;
        }
        let (mut stale, mut n) = ([0u32; MAX_PENDING_PRIORITIES], 0usize);
        c.pending_priorities.for_each_mut(|k, _| {
            if k <= max_sid as u64 && n < stale.len() {
                stale[n] = k as u32;
                n += 1;
            }
        });
        for &sid in &stale[..n] {
            c.pending_priorities.remove(sid as u64);
        }
    }
    #[cold]
    #[inline(never)]
    fn abort_unprocessed_local_streams(&mut self, last_stream_id: u32) {
        let start = self.cold.as_deref().map_or(0, |c| c.goaway_aborted_streams.len());
        let mut cur = self.streams.active_head();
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
    #[inline(always)]
    fn insert_stream(&mut self, stream_id: u32, init: StreamInit) -> Result<(), H2Error> {
        let e = StreamEntry::new(stream_id, self.active_initial_window_size, self.remote_initial_window_size, if init.method == RequestMethod::Connect { u64::MAX } else { self.config.max_body }, init)?;
        self.queues.insert_stream(&mut self.streams, stream_id, e);
        if let Some(t) = self.timers_mut_existing() {
            t.idle_deadline_us = None;
        }
        Ok(())
    }
    #[inline]
    fn close_stream_side_slot(&mut self, slot: u32, expected_other: StreamState, next_state: StreamState) {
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
    fn close_stream_side(&mut self, stream_id: u32, expected_other: StreamState, next_state: StreamState) {
        if let Some(slot) = self.streams.slot_of(stream_id) {
            self.close_stream_side_slot(slot, expected_other, next_state);
        }
    }
    #[inline]
    fn writable_stream_slot(&self, stream_id: u32, expect_headers_sent: bool) -> Result<u32, H2Error> {
        let slot = self.streams.slot_of(stream_id).ok_or(if self.is_known_closed(stream_id) { H2Error::StreamClosed } else { H2Error::ProtocolError })?;
        let e = self.streams.get_slot(slot);
        ensure!(matches!(e.state, StreamState::Open | StreamState::HalfClosedRemote), H2Error::StreamClosed);
        ensure!(e.local_headers_sent() == expect_headers_sent, H2Error::ProtocolError);
        Ok(slot)
    }
    #[inline]
    fn writable_stream(&self, stream_id: u32, expect_headers_sent: bool) -> Result<&StreamEntry, H2Error> {
        self.writable_stream_slot(stream_id, expect_headers_sent).map(|slot| self.streams.get_slot(slot))
    }
    #[inline(always)]
    fn commit_remote_settings(&mut self, st: RemoteSettingsState) {
        (self.remote_max_concurrent_streams, self.remote_initial_window_size, self.remote_max_frame_size, self.remote_max_header_list_size) = (st.mcs, st.iws, st.mfs, st.mhls);
        self.set_opt_bool_flag(F_REM_NO_PRIO_SET, F_REM_NO_PRIO_VAL, st.nrp);
        self.set_flag(F_REM_EXT_CONNECT, st.ecp);
        if let (Some(min_c), Some(fin_c)) = (st.hts_min, st.hts_final) {
            self.apply_remote_hts(st.peer_hts, min_c, fin_c, st.hts_shrunk);
        }
    }
    #[inline(always)]
    fn finish_h2c_upgrade_prechecked(&mut self, raw: &[u8], pre: H2cPreLine<'_>) -> Result<(H2RequestHead, usize), H2Error> {
        let eff_enc_hts = self.config.encoder_header_table_size.unwrap_or(self.config.header_table_size);
        let parsed = parse_h2c_upgrade_into_scratch(raw, &self.config, &mut self.scratch, pre)?;
        let st = decode_h2c_settings_state(parsed.settings_raw, self.active_max_frame_size, eff_enc_hts, |id, val| self.cold_mut().record_remote_ext_setting(id, val))?;
        self.last_remote_stream_id = 1;
        let iws = st.iws;
        self.commit_remote_settings(st);
        let method = if parsed.is_head { RequestMethod::Head } else { RequestMethod::Other };
        self.queues.insert_first(
            &mut self.streams,
            StreamEntry::new_fast(
                1,
                self.active_initial_window_size,
                iws,
                self.config.max_body,
                StreamInit { state: StreamState::HalfClosedRemote, expected: parsed.head.content_length, out_expected: None, headers_received: true, local_headers_sent: false, method, priority: parsed.priority },
            ),
        );
        Ok((parsed.head, parsed.consumed))
    }
    #[doc = "Accepts a cleartext HTTP/1.1 `Upgrade: h2c` request from raw wire bytes into an existing pooled [`H2Connection`], reusing its inline header scratch without heap allocation (RFC 7540 §3.2). On error, `self` is left cleanly reset."]
    #[inline]
    pub fn from_h2c_upgrade_into(&mut self, config: H2Config, raw: &[u8]) -> Result<(H2RequestHead, usize), H2Error> {
        let pre = match precheck_h2c_upgrade(&config, raw) {
            Ok(p) => p,
            Err(e) => {
                self.reset_for_upgrade(config);
                return Err(e);
            }
        };
        self.reset_for_upgrade(config);
        self.finish_h2c_upgrade_prechecked(raw, pre).inspect_err(|_| {
            self.scratch.clear();
            self.cold = None;
        })
    }
    #[doc = "Accepts a cleartext HTTP/1.1 `Upgrade: h2c` request from raw wire bytes (RFC 7540 §3.2)."]
    #[inline(always)]
    pub fn from_h2c_upgrade(config: H2Config, raw: &[u8]) -> Result<(Self, H2RequestHead, usize), H2Error> {
        let pre = precheck_h2c_upgrade(&config, raw)?;
        let mut conn = Self::new(config);
        let (head, consumed) = conn.finish_h2c_upgrade_prechecked(raw, pre)?;
        Ok((conn, head, consumed))
    }
    #[cold]
    #[inline(never)]
    fn apply_remote_hts(&mut self, peer_hts: usize, min_c: usize, fin_c: usize, hts_shrunk: bool) {
        self.cold_mut().peer_header_table_size = Some(peer_hts.min(u32::MAX as usize) as u32);
        let cur_hts = self.remote_header_table_size as usize;
        let (min_u32, fin_u32) = (min_c.min(u32::MAX as usize) as u32, fin_c.min(u32::MAX as usize) as u32);
        if let Some(ob) = self.outbound.as_mut() {
            if hts_shrunk || min_c < cur_hts {
                ob.hpack.queue_size_update(min_c);
                if fin_c != min_c {
                    ob.hpack.queue_size_update(fin_c);
                }
            } else if fin_c != cur_hts {
                ob.hpack.set_max_table_size(fin_c);
            }
        } else if hts_shrunk || min_c != cur_hts || fin_c != cur_hts || self.cold.as_deref().is_some_and(|c| c.outbound_pending_min.is_some()) {
            let c = self.cold_mut();
            (c.outbound_pending_min, c.outbound_pending_final) = (Some(c.outbound_pending_min.map_or(min_u32, |m| m.min(min_u32))), Some(fin_u32));
        }
        self.remote_header_table_size = fin_u32;
    }
    fn send_request_inner(&mut self, end_stream: bool, out: &mut (impl ByteSink + ?Sized), headers: OutboundHeaders<'_>) -> Result<u32, H2Error> {
        let sid = self.next_local_stream_id;
        let (meta, (), _) = self.validate_and_write_headers(sid, end_stream, H2OutboundKind::Request { allow_connect_proto: self.remote_enable_connect_protocol() }, headers, out, |this, meta| {
            ensure!(sid <= STREAM_ID_MASK, H2Error::InvalidStreamId);
            ensure!(this.remote_goaway_last_stream_id == GOAWAY_NONE, H2Error::RefusedStream);
            ensure!(!(end_stream && meta.content_length.is_some_and(|cl| cl != 0)), H2Error::ContentLengthMismatch);
            let max_out = this.remote_max_concurrent_streams.map_or(this.config.max_local_concurrent_streams, |m| m.min(this.config.max_local_concurrent_streams));
            ensure!(this.active_stream_count() < max_out as usize, H2Error::MaxConcurrentStreamsExceeded);
            Ok(())
        })?;
        (self.next_local_stream_id, self.last_local_stream_id) = (sid.saturating_add(2), sid);
        self.insert_stream(
            sid,
            StreamInit {
                state: if end_stream { StreamState::HalfClosedLocal } else { StreamState::Open },
                expected: None,
                out_expected: meta.content_length,
                headers_received: false,
                local_headers_sent: true,
                method: meta.method,
                priority: StreamPriority::default(),
            },
        )?;
        if meta.is_ext_connect
            && let Some(e) = self.streams.get_mut(sid)
        {
            e.set_ext_connect(true);
        }
        Ok(sid)
    }
    fn send_response_inner(&mut self, stream_id: u32, end_stream: bool, out: &mut (impl ByteSink + ?Sized), headers: OutboundHeaders<'_>) -> Result<usize, H2Error> {
        let is_c = self.streams.get(stream_id).is_some_and(|e| e.request_method() == RequestMethod::Connect);
        let (meta, expected, w) = self.validate_and_write_headers(stream_id, end_stream, H2OutboundKind::Response { informational: false, is_connect: is_c }, headers, out, |this, meta| {
            let method = this.writable_stream(stream_id, false)?.request_method();
            let expected = expected_response_body_len(meta.status, meta.content_length, method);
            ensure!(!(end_stream && expected.is_some_and(|cl| cl != 0)), H2Error::ContentLengthMismatch);
            Ok(expected)
        })?;
        if let Some(e) = self.streams.get_mut(stream_id) {
            e.set_local_headers_sent();
            e.set_out_body_expected(expected);
            if meta.status >= 300 && e.request_method() == RequestMethod::Connect {
                e.flags &= !FLAG_METHOD_MASK;
                e.set_ext_connect(false);
            }
        }
        if end_stream {
            self.close_local(stream_id);
        }
        Ok(w)
    }
    fn send_trailers_inner(&mut self, stream_id: u32, out: &mut (impl ByteSink + ?Sized), headers: OutboundHeaders<'_>) -> Result<usize, H2Error> {
        let (_, (), w) = self.validate_and_write_headers(stream_id, true, H2OutboundKind::Trailers, headers, out, |this, _| {
            let e = this.writable_stream(stream_id, true)?;
            ensure!(e.request_method() != RequestMethod::Connect, H2Error::ProtocolError);
            e.finish_out_body()
        })?;
        self.close_local(stream_id);
        Ok(w)
    }
    fn write_data_slice(&mut self, stream_id: u32, slot: u32, slice: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.write_data_parts(stream_id, slot, slice, &[], end_stream, out)
    }
    fn write_data_parts(&mut self, stream_id: u32, slot: u32, p0: &[u8], p1: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let max_f = self.remote_max_frame_size as usize;
        let total = p0.len().checked_add(p1.len()).ok_or(H2Error::FrameSizeError)?;
        let written = write_atomic(out, |out| -> Result<(), H2Error> {
            if total == 0 {
                encode_frame(&Frame::Data { stream_id, end_stream, data: &[], pad_len: 0 }, out)?;
            } else if p1.is_empty() {
                let mut rem = p0;
                while !rem.is_empty() {
                    let (chunk, next) = rem.split_at(rem.len().min(max_f));
                    encode_frame(&Frame::Data { stream_id, end_stream: end_stream && next.is_empty(), data: chunk, pad_len: 0 }, out)?;
                    rem = next;
                }
            } else if total <= max_f {
                let hdr = FrameHeader { length: total as u32, frame_type: FrameType::Data, flags: if end_stream { FrameFlags::END_STREAM } else { 0 }, stream_id };
                hdr.encode_into(out)?;
                if !p0.is_empty() {
                    out.try_extend_from_slice(p0)?;
                }
                out.try_extend_from_slice(p1)?;
            } else {
                let mut r0 = p0;
                let mut r1 = p1;
                while !r0.is_empty() || !r1.is_empty() {
                    let take0 = r0.len().min(max_f);
                    let take1 = r1.len().min(max_f - take0);
                    let flen = take0 + take1;
                    let is_last = take0 == r0.len() && take1 == r1.len();
                    let hdr = FrameHeader { length: flen as u32, frame_type: FrameType::Data, flags: if end_stream && is_last { FrameFlags::END_STREAM } else { 0 }, stream_id };
                    hdr.encode_into(out)?;
                    if take0 > 0 {
                        out.try_extend_from_slice(&r0[..take0])?;
                        r0 = &r0[take0..];
                    }
                    if take1 > 0 {
                        out.try_extend_from_slice(&r1[..take1])?;
                        r1 = &r1[take1..];
                    }
                }
            }
            Ok(())
        })?;
        if let Some(t) = self.timers_mut_existing() {
            t.reset_ping_strikes = true;
        }
        if total > 0 {
            let len = total as i32;
            self.conn_send_window -= len;
            let e = self.streams.get_slot_mut(slot);
            e.send_window -= len;
            e.advance_out_body(total);
            let (u, dep, inc) = (e.priority.urgency.min(7) as usize, e.send_window <= 0, e.priority.incremental);
            if !end_stream {
                let e = self.streams.get_slot(slot);
                let (rw, rr) = (
                    inc && (self.queues.is_lazy_u3() && self.streams.len() > 1 || e.links[QUEUE_WRITABLE].next != SLOT_NONE && e.is_linked(QUEUE_WRITABLE)),
                    inc && e.links[QUEUE_READY].next != SLOT_NONE && e.is_linked(QUEUE_READY),
                );
                self.queues.on_data_sent_slot(&mut self.streams, slot, u, dep, rw, rr);
            }
        }
        if end_stream {
            self.close_stream_side_slot(slot, StreamState::HalfClosedRemote, StreamState::HalfClosedLocal);
        }
        Ok(written)
    }
    #[doc = "Encodes `DATA` frame(s) respecting peer `max_frame_size` and deducting connection & stream send windows."]
    pub fn send_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let slot = self.writable_stream_slot(stream_id, true)?;
        let e = self.streams.get_slot(slot);
        e.check_out_body(data.len(), end_stream)?;
        let send_win = e.send_window as i64;
        ensure!(data.is_empty() || ((data.len() as i64) <= (self.conn_send_window as i64) && (data.len() as i64) <= send_win), H2Error::FlowControlError);
        self.write_data_slice(stream_id, slot, data, end_stream, out)
    }
    #[doc = "Encodes as much of `data` as fits in available send windows, returning `(payload_bytes_sent, wire_bytes_written)`."]
    pub fn send_data_partial(&mut self, stream_id: u32, data: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<(usize, usize), H2Error> {
        let slot = self.writable_stream_slot(stream_id, true)?;
        let e = self.streams.get_slot(slot);
        e.check_out_body(data.len(), end_stream)?;
        let send_win = e.send_window;
        if data.is_empty() {
            return self.write_data_slice(stream_id, slot, &[], end_stream, out).map(|w| (0, w));
        }
        let avail = self.conn_send_window.min(send_win).max(0) as usize;
        if avail == 0 {
            return Ok((0, 0));
        }
        let n = data.len().min(avail);
        Ok((n, self.write_data_slice(stream_id, slot, &data[..n], end_stream && n == data.len(), out)?))
    }
    #[doc = "Encodes a `SETTINGS` frame into `out`, validating parameters and queuing changes to take effect on `SETTINGS ACK`."]
    pub fn send_settings(&mut self, settings: &[Setting], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.pending_settings_acks() < MAX_PENDING_LOCAL_SETTINGS as u32, H2Error::ControlFrameLimitExceeded);
        ensure!(settings.len().checked_mul(6).is_some_and(|l| l <= self.remote_max_frame_size as usize), H2Error::FrameSizeError);
        let (role, mut enable_connect, mut no_prio, mut pending) = (self.config.role, self.config.enable_connect_protocol, self.opt_bool_flag(F_LOC_NO_PRIO_SET, F_LOC_NO_PRIO_VAL), PendingLocalSettings::default());
        let written = encode_settings_with(settings, out, |s| {
            s.validate()?;
            match s.id {
                SettingId::EnablePush => {
                    ensure!(role != H2Role::Server || s.value == 0, H2Error::ProtocolError);
                    pending.enable_push = Some(s.value != 0);
                }
                SettingId::EnableConnectProtocol => update_connect_protocol(&mut enable_connect, s.value)?,
                SettingId::NoRfc7540Priorities => update_immutable_bool_setting(&mut no_prio, s.value)?,
                SettingId::HeaderTableSize => track_min_final(&mut pending.header_table_size_min, &mut pending.header_table_size, s.value as usize),
                SettingId::MaxFrameSize => pending.max_frame_size = Some(s.value),
                SettingId::MaxConcurrentStreams => pending.max_concurrent_streams = Some(s.value),
                SettingId::MaxHeaderListSize => pending.max_header_list_size = Some(s.value as usize),
                SettingId::InitialWindowSize => pending.initial_window_size = Some(pending.initial_window_size.map_or((s.value, s.value, s.value), |(lo, hi, _)| (lo.min(s.value), hi.max(s.value), s.value))),
                _ => {}
            }
            Ok(())
        })?;
        (self.config.enable_connect_protocol, self.config.header_security.allow_extended_connect) = (enable_connect, enable_connect);
        self.set_opt_bool_flag(F_LOC_NO_PRIO_SET, F_LOC_NO_PRIO_VAL, no_prio);
        if let Some(v) = no_prio {
            self.config.no_rfc7540_priorities = v;
        }
        if let Some(sz) = pending.header_table_size
            && sz > self.hpack.protocol_max_table_size()
        {
            self.hpack.set_protocol_max_table_size(sz);
        }
        (self.active_max_frame_size, self.active_max_concurrent_streams, self.active_max_header_list_size) = (
            pending.max_frame_size.map_or(self.active_max_frame_size, |v| self.active_max_frame_size.max(v)),
            pending.max_concurrent_streams.map_or(self.active_max_concurrent_streams, |v| self.active_max_concurrent_streams.max(v)),
            pending.max_header_list_size.map_or(self.active_max_header_list_size, |v| self.active_max_header_list_size.max(v)),
        );
        self.push_pending_local_settings(pending);
        Ok(written)
    }
    #[doc = "Registers an HTTP/2 extension frame type to be delivered as [`H2Event::ExtensionFrame`] instead of [`H2Event::Ignored`]. Rejects core RFC 9113 (`0x00..=0x09`) and built-in handled (`0x0a`, `0x0c`, `0x10`, `0x11`) frame types."]
    pub fn register_extension_frame_type(&mut self, frame_type: u8) -> Result<(), H2Error> {
        ensure!(!is_builtin_frame_type(frame_type), H2Error::ProtocolError);
        self.cold_mut().ext_mut().extension_frame_mask[(frame_type >> 6) as usize] |= 1u64 << (frame_type & 63);
        Ok(())
    }
    #[doc = "Unregisters a previously registered HTTP/2 extension frame type so future frames revert to [`H2Event::Ignored`]."]
    #[inline]
    pub fn unregister_extension_frame_type(&mut self, frame_type: u8) {
        if let Some(e) = self.cold.as_deref_mut().and_then(|c| c.ext.as_deref_mut()) {
            e.extension_frame_mask[(frame_type >> 6) as usize] &= !(1u64 << (frame_type & 63));
        }
    }
    #[inline]
    fn is_extension_frame_registered(&self, frame_type: u8) -> bool {
        self.cold.as_deref().and_then(|c| c.ext.as_deref()).is_some_and(|e| (e.extension_frame_mask[(frame_type >> 6) as usize] & (1u64 << (frame_type & 63))) != 0)
    }
    #[doc = "Encodes a validated HTTP/2 extension frame into `out`, rejecting core RFC 9113 (`0x00..=0x09`) and built-in handled (`0x0a`, `0x0c`, `0x10`, `0x11`) frame types and enforcing `STREAM_ID_MASK` and `remote_max_frame_size`."]
    pub fn send_extension_frame(&mut self, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(!is_builtin_frame_type(frame_type), H2Error::ProtocolError);
        ensure!(stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
        ensure!(payload.len() <= self.remote_max_frame_size as usize, H2Error::FrameSizeError);
        encode_frame(&Frame::Unknown { header: FrameHeader { length: payload.len() as u32, frame_type: FrameType::from_u8(frame_type), flags, stream_id }, payload }, out)
    }
    #[doc = "Encodes this connection's local [`H2Config`] parameters plus custom `SettingId::Unknown` extension settings in one atomic `SETTINGS` frame (plus connection `WINDOW_UPDATE` if `initial_connection_window_size > 65_535`)."]
    pub fn send_local_settings_with_extensions(&mut self, extensions: &[Setting], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.pending_settings_acks() < MAX_PENDING_LOCAL_SETTINGS as u32, H2Error::ControlFrameLimitExceeded);
        for &s in extensions {
            ensure!(matches!(s.id, SettingId::Unknown(_)), H2Error::ProtocolError);
        }
        if self.has_flag(F_LOC_SETTINGS_SENT) {
            ensure!(extensions.len() <= MAX_SETTINGS_PARAMS, H2Error::ControlFrameLimitExceeded);
            ensure!(extensions.len().checked_mul(6).is_some_and(|l| l <= self.remote_max_frame_size as usize), H2Error::FrameSizeError);
            let written = encode_settings_unchecked(extensions, out)?;
            self.push_pending_local_settings(PendingLocalSettings::default());
            return Ok(written);
        }
        let (mut settings, mut n) = ([Setting { id: SettingId::HeaderTableSize, value: 0 }; MAX_SETTINGS_PARAMS], 0usize);
        let mut push = |id, value| {
            settings[n] = Setting { id, value };
            n += 1;
        };
        push(SettingId::HeaderTableSize, self.config.header_table_size.min(u32::MAX as usize) as u32);
        if self.config.role == H2Role::Client {
            push(SettingId::EnablePush, 0);
        }
        for (id, v) in [
            (SettingId::MaxConcurrentStreams, self.config.max_concurrent_streams),
            (SettingId::InitialWindowSize, self.config.initial_window_size),
            (SettingId::MaxFrameSize, self.config.max_frame_size),
            (SettingId::MaxHeaderListSize, self.config.max_header_list_size.min(u32::MAX as usize) as u32),
        ] {
            push(id, v);
        }
        for (cond, id) in [(self.config.enable_connect_protocol, SettingId::EnableConnectProtocol), (self.config.no_rfc7540_priorities, SettingId::NoRfc7540Priorities)] {
            if cond {
                push(id, 1);
            }
        }
        ensure!(n.checked_add(extensions.len()).is_some_and(|tot| tot <= MAX_SETTINGS_PARAMS), H2Error::ControlFrameLimitExceeded);
        let total = n + extensions.len();
        ensure!(total.checked_mul(6).is_some_and(|l| l <= self.remote_max_frame_size as usize), H2Error::FrameSizeError);
        settings[n..total].copy_from_slice(extensions);
        let written = write_atomic(out, |out| -> Result<(), H2Error> {
            encode_settings_unchecked(&settings[..total], out)?;
            let d = self.config.initial_connection_window_size - DEFAULT_INITIAL_WINDOW_SIZE;
            if !self.has_flag(F_CONN_WIN_ANNOUNCED) && d > 0 {
                encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: d }, out)?;
            }
            Ok(())
        })?;
        self.flags |= F_CONN_WIN_ANNOUNCED | F_LOC_SETTINGS_SENT;
        if self.config.no_rfc7540_priorities && !self.has_flag(F_LOC_NO_PRIO_SET) {
            self.flags |= F_LOC_NO_PRIO_SET | F_LOC_NO_PRIO_VAL;
        }
        if self.hpack.protocol_max_table_size() < DEFAULT_HEADER_TABLE_SIZE {
            self.hpack.raise_initial_max_table_size(DEFAULT_HEADER_TABLE_SIZE);
        }
        (self.active_initial_window_size, self.active_max_concurrent_streams, self.active_max_header_list_size) =
            (self.active_initial_window_size.max(DEFAULT_INITIAL_WINDOW_SIZE), self.active_max_concurrent_streams.max(DEFAULT_PRE_ACK_MAX_CONCURRENT_STREAMS), self.active_max_header_list_size.max(65_536));
        let iws = self.config.initial_window_size;
        self.push_pending_local_settings(PendingLocalSettings {
            header_table_size_min: Some(self.config.header_table_size),
            header_table_size: Some(self.config.header_table_size),
            max_frame_size: Some(self.config.max_frame_size),
            max_concurrent_streams: Some(self.config.max_concurrent_streams),
            max_header_list_size: Some(self.config.max_header_list_size),
            initial_window_size: Some((iws, iws, iws)),
            enable_push: (self.config.role == H2Role::Client).then_some(false),
        });
        Ok(written)
    }
    #[doc = "Encodes this connection's local [`H2Config`] parameters as `SETTINGS` (plus connection `WINDOW_UPDATE` if `initial_connection_window_size > 65_535`)."]
    #[inline]
    pub fn send_local_settings(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_local_settings_with_extensions(&[], out)
    }
    fn max_pending<T: Ord + Default>(&self, f: fn(&PendingLocalSettings) -> Option<T>) -> T {
        self.cold.as_deref().and_then(|c| c.pending_local_settings.iter().filter_map(f).max()).unwrap_or_default()
    }
    fn check_stream_windows(&self, d_lo: i64, d_hi: i64, recv: bool) -> Result<(), H2Error> {
        if let Some((lo, hi)) = self.streams.window_bounds(recv) {
            ensure!((hi as i64) + d_hi <= MAX_WINDOW_SIZE as i64 && (lo as i64) + d_lo >= i32::MIN as i64, H2Error::WindowOverflow);
        }
        Ok(())
    }
    fn apply_acked_local_settings(&mut self) -> Result<(), H2Error> {
        let acked = self.cold.as_deref().and_then(|c| c.pending_local_settings.front().copied()).ok_or(H2Error::ProtocolError)?;
        if let Some((lo, hi, _)) = acked.initial_window_size
            && !self.streams.is_empty()
            && (lo != self.active_initial_window_size || hi != self.active_initial_window_size)
        {
            self.check_stream_windows((lo as i64) - (self.active_initial_window_size as i64), (hi as i64) - (self.active_initial_window_size as i64), true)?;
        }
        if let Some(c) = self.cold.as_deref_mut() {
            c.pending_local_settings.pop_front();
            if let Some(t) = c.timers.as_deref_mut() {
                t.settings_deadline_us = t.last_now_us.filter(|_| !c.pending_local_settings.is_empty() && self.config.settings_ack_timeout_us > 0).map(|now| now.saturating_add(self.config.settings_ack_timeout_us));
            }
        }
        if let Some(ep) = acked.enable_push {
            self.set_flag(F_LOC_PUSH_DISABLED, !ep);
        }
        if let Some(min_sz) = acked.header_table_size_min {
            self.hpack.set_protocol_max_table_size(min_sz);
        }
        if let Some(sz) = acked.header_table_size {
            self.config.header_table_size = sz;
            self.hpack.set_protocol_max_table_size(sz.max(self.max_pending(|p| p.header_table_size)));
        }
        if let Some(v) = acked.max_frame_size {
            (self.config.max_frame_size, self.active_max_frame_size) = (v, v.max(self.max_pending(|p| p.max_frame_size)));
        }
        if let Some(v) = acked.max_concurrent_streams {
            (self.config.max_concurrent_streams, self.active_max_concurrent_streams) = (v, v.max(self.max_pending(|p| p.max_concurrent_streams)));
        }
        if let Some(v) = acked.max_header_list_size {
            (self.config.max_header_list_size, self.active_max_header_list_size) = (v, v.max(self.max_pending(|p| p.max_header_list_size)));
        }
        if let Some((_, _, iws)) = acked.initial_window_size {
            let d = (iws as i64) - (self.active_initial_window_size as i64);
            (self.config.initial_window_size, self.active_initial_window_size) = (iws, iws);
            if d != 0 {
                let _ = self.streams.try_for_each_mut(|e| {
                    e.recv_window = ((e.recv_window as i64) + d) as i32;
                    Ok(())
                });
                if let Some(c) = self.cold.as_deref_mut() {
                    c.stream_recv_windows.for_each_mut(|_, w| {
                        w.active = ((w.active as i64) + d).clamp(0, MAX_WINDOW_SIZE as i64) as u32;
                    });
                }
            }
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn handle_parse_error_raw(&mut self, raw: RawHeader, err: H2Error) -> H2Error {
        self.last_consumed_frame_len = 0;
        if !err.is_stream_error() {
            return err;
        }
        if self.config.require_preface && !self.has_flag(F_REM_SETTINGS_RECV) {
            return H2Error::ProtocolError;
        } else if self.has_continuation() {
            return H2Error::ContinuationRequired;
        } else if !self.is_known_stream(raw.sid) {
            return H2Error::ProtocolError;
        }
        self.last_consumed_frame_len = (FRAME_HEADER_LEN as u32) + raw.length();
        self.remove_stream(raw.sid);
        self.record_stream_error(raw.sid, err)
    }
    #[cold]
    #[inline(never)]
    fn feed_frame_incomplete(&mut self) -> H2Error {
        self.last_consumed_frame_len = 0;
        if self.config.require_preface && self.config.role == H2Role::Server && !self.has_flag(F_PREFACE_RECV) {
            H2Error::InvalidPreface
        } else {
            H2Error::Incomplete
        }
    }
    #[inline(always)]
    fn finish_frame<'a>(&mut self, sid: u32, consumed: usize, res: Result<H2Event<'a>, H2Error>) -> Result<(H2Event<'a>, usize), H2Error> {
        match res {
            Ok(ev) => Ok((ev, consumed)),
            Err(e) => Err(if e.is_stream_error() { self.record_stream_error(sid, e) } else { e }),
        }
    }
    #[inline(always)]
    fn feed_frame_raw<'a>(&mut self, raw: RawHeader, rest: &'a [u8]) -> Result<(H2Event<'a>, usize), H2Error> {
        if self.last_stream_error.is_some() {
            self.last_stream_error = None;
        }
        if self.has_flag(F_FAST_READY)
            && let Some((ty, payload, consumed)) = fast_unpadded_stream_payload(raw, rest, self.active_max_frame_size)
        {
            self.last_consumed_frame_len = consumed as u32;
            let r = if ty == 0 {
                self.handle_data(raw.sid, (raw.flags & FrameFlags::END_STREAM) != 0, payload, payload.len() as i32, 0)
            } else {
                self.handle_headers(raw.sid, (raw.flags & FrameFlags::END_STREAM) != 0, (raw.flags & FrameFlags::END_HEADERS) != 0, payload)
            };
            return self.finish_frame(raw.sid, consumed, r);
        }
        self.feed_frame_slow_raw(raw, rest)
    }
    #[doc = "Parses and processes a single HTTP/2 frame from `buf`, returning `(H2Event, bytes_consumed)` and recording [`Self::last_consumed_frame_len`]."]
    #[inline(always)]
    pub fn feed_frame<'a>(&mut self, buf: &'a [u8]) -> Result<(H2Event<'a>, usize), H2Error> {
        if let Some((hdr_bytes, rest)) = buf.split_first_chunk::<FRAME_HEADER_LEN>() {
            self.feed_frame_raw(decode_raw_header(hdr_bytes), rest)
        } else {
            if self.last_stream_error.is_some() {
                self.last_stream_error = None;
            }
            Err(self.feed_frame_incomplete())
        }
    }
    #[cold]
    #[inline(never)]
    fn feed_frame_slow_raw<'a>(&mut self, raw: RawHeader, rest: &'a [u8]) -> Result<(H2Event<'a>, usize), H2Error> {
        if self.config.require_preface && self.config.role == H2Role::Server && !self.has_flag(F_PREFACE_RECV) {
            self.last_consumed_frame_len = 0;
            return Err(H2Error::InvalidPreface);
        }
        let (frame, consumed) = match parse_frame_for_conn_raw(raw, rest, self.active_max_frame_size) {
            Ok(v) => v,
            Err(err) => return Err(self.handle_parse_error_raw(raw, err)),
        };
        if self.config.require_preface && !self.has_flag(F_REM_SETTINGS_RECV) && !matches!(frame, Frame::Settings { ack: false, .. }) {
            self.last_consumed_frame_len = 0;
            return Err(H2Error::ProtocolError);
        }
        if let Some(cont) = self.cold.as_deref().and_then(|c| c.continuation.as_deref())
            && !matches!(frame, Frame::Continuation { stream_id, .. } if stream_id == cont.stream_id)
        {
            self.last_consumed_frame_len = 0;
            return Err(H2Error::ContinuationRequired);
        }
        self.last_consumed_frame_len = consumed as u32;
        let mut frame_sid = 0u32;
        let res = match frame {
            Frame::Headers { stream_id, end_stream, end_headers, header_block, .. } => {
                frame_sid = stream_id;
                self.handle_headers(stream_id, end_stream, end_headers, header_block)
            }
            Frame::Data { stream_id, end_stream, data, .. } => {
                frame_sid = stream_id;
                let fl = consumed - FRAME_HEADER_LEN;
                self.handle_data(stream_id, end_stream, data, fl as i32, fl.saturating_sub(data.len()) as u32)
            }
            other => self.handle_control_frame(other, &mut frame_sid),
        };
        self.finish_frame(frame_sid, consumed, res)
    }
    #[doc = "Parses and processes a single HTTP/2 frame from `buf`, returning `Err((error, consumed))` on failure so callers can advance past stream-scoped errors."]
    #[inline]
    pub fn feed_frame_with_consumed<'a>(&mut self, buf: &'a [u8]) -> Result<(H2Event<'a>, usize), (H2Error, usize)> {
        self.feed_frame(buf).map_err(|err| (err, self.last_consumed_frame_len as usize))
    }
    #[doc = "Encodes an RFC 9297 [`Capsule`] directly as `DATA` frame(s) on an active Extended CONNECT `stream_id` with zero intermediate heap allocations."]
    pub fn send_capsule(&mut self, stream_id: u32, capsule: &Capsule<'_>, end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.is_extended_connect_stream(stream_id), H2Error::CapsuleError);
        let payload = capsule.payload();
        let mut hdr = [0u8; 16];
        let hdr_len = marbhttp_header_secure::capsule::encode_raw_capsule_header(capsule.capsule_type(), payload.len() as u64, &mut hdr).map_err(|_| H2Error::CapsuleError)?;
        let total = hdr_len.checked_add(payload.len()).ok_or(H2Error::CapsuleError)?;
        let slot = self.writable_stream_slot(stream_id, true)?;
        let e = self.streams.get_slot(slot);
        e.check_out_body(total, end_stream)?;
        let send_win = e.send_window as i64;
        ensure!((total as i64) <= (self.conn_send_window as i64) && (total as i64) <= send_win, H2Error::FlowControlError);
        self.write_data_parts(stream_id, slot, &hdr[..hdr_len], payload, end_stream, out)
    }
    #[cold]
    #[inline(never)]
    fn fail_capsule_stream(&mut self, stream_id: u32) -> H2Error {
        let err = self.record_stream_error(stream_id, H2Error::CapsuleError);
        self.remove_stream(stream_id);
        err
    }
    #[doc = "Feeds incremental `DATA` bytes from an active (or pending-EOF) Extended CONNECT stream into its bounded RFC 9297 [`CapsuleReader`], emitting [`H2Event::Capsule`] events and isolating framing errors to `stream_id`."]
    pub fn feed_capsule_data<F: FnMut(H2Event<'_>, &H2Connection)>(&mut self, stream_id: u32, data: &[u8], end_stream: bool, mut on_event: F) -> Result<(), H2Error> {
        let is_active = self.is_extended_connect_stream(stream_id);
        let is_pending_eof = !is_active && self.cold.as_deref_mut().is_some_and(|c| c.take_pending_eof_capsule(stream_id));
        ensure!(is_active || is_pending_eof, H2Error::CapsuleError);
        let reader = self.cold.as_deref_mut().and_then(|c| c.capsules.as_deref_mut()).and_then(|cap| {
            let r = cap.capsule_readers.remove(stream_id as u64)?;
            cap.capsule_buffered_bytes = cap.capsule_buffered_bytes.saturating_sub(r.buffered_len());
            Some(r)
        });
        let max_budget = self.config.max_body.min(1024 * 1024) as usize;
        let rem_budget = max_budget.saturating_sub(self.capsule_buffered_bytes());
        let mut reader = match reader {
            Some(mut r) => {
                r.set_max_capsule_len(rem_budget);
                r
            }
            None => CapsuleReader::new(rem_budget),
        };
        if !data.is_empty() && reader.feed(data, |capsule| on_event(H2Event::Capsule { stream_id, capsule }, self)).is_err() {
            return Err(self.fail_capsule_stream(stream_id));
        }
        if end_stream || is_pending_eof {
            if reader.finish().is_err() {
                return Err(self.fail_capsule_stream(stream_id));
            }
        } else if !reader.is_empty() {
            if reader.buffered_len() > rem_budget {
                return Err(self.fail_capsule_stream(stream_id));
            }
            let cap = self.cold_mut().capsules_mut();
            cap.capsule_buffered_bytes = cap.capsule_buffered_bytes.saturating_add(reader.buffered_len());
            if let Some(prev) = cap.capsule_readers.insert(stream_id as u64, reader) {
                cap.capsule_buffered_bytes = cap.capsule_buffered_bytes.saturating_sub(prev.buffered_len());
            }
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn emit_pending_reply(&mut self, reply: PendingReply, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        match reply {
            PendingReply::SettingsAck => encode_frame(&Frame::Settings { ack: true, payload: &[] }, out),
            PendingReply::PingAck(opaque_data) => encode_frame(&Frame::Ping { ack: true, opaque_data }, out),
            PendingReply::RstStream(stream_id, error_code) => {
                let w = encode_frame(&Frame::RstStream { stream_id, error_code }, out)?;
                self.record_local_reset(stream_id);
                Ok(w)
            }
            PendingReply::GoAway(last_stream_id, error_code, debug_data) => self.send_goaway(last_stream_id, error_code, debug_data, out),
            PendingReply::ConnWindowUpdate => self.release_capacity_inner(0, 0, 0, out),
        }
    }
    #[cold]
    #[inline(never)]
    fn flush_pending_reply(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, FeedError> {
        let Some(reply) = self.cold.as_deref().and_then(|c| c.pending_reply) else { return Ok(0) };
        let w = self.emit_pending_reply(reply, out).map_err(|error| FeedError { error, consumed: 0, written: 0 })?;
        if let Some(c) = self.cold.as_deref_mut() {
            c.pending_reply = None;
        }
        Ok(w)
    }
    #[cold]
    #[inline(never)]
    fn precheck_reply_capacity_raw(&self, raw: RawHeader, rest: &[u8], out: &mut (impl ByteSink + ?Sized)) -> bool {
        if out.is_unbounded() || self.has_continuation() || (self.config.require_preface && self.config.role == H2Role::Server && !self.has_flag(F_PREFACE_RECV)) {
            return true;
        }
        let length = raw.length();
        if (length as usize) > rest.len() {
            return true;
        }
        let need = match raw.ty() {
            0 if length > 0 && raw.sid != 0 && self.streams.get(raw.sid).is_none() && (self.is_goaway_refused(raw.sid) || self.is_locally_reset(raw.sid)) => 13,
            4 if (raw.flags & FrameFlags::ACK) == 0 => 9,
            6 if (raw.flags & FrameFlags::ACK) == 0 => 17,
            6 if length == 8 && self.timers().and_then(|t| t.graceful_shutdown_ping).is_some_and(|p| rest[..8] == p) => 17,
            5 => 13,
            _ => return true,
        };
        sink_has_capacity(out, need)
    }
    #[cold]
    #[inline(never)]
    fn auto_bdp_on_event(&mut self, event: &H2Event<'_>, out: &mut (impl ByteSink + ?Sized)) -> usize {
        let max_win = self.config.bdp_max_window_size;
        if max_win <= self.config.initial_connection_window_size {
            return 0;
        }
        match *event {
            H2Event::Data { data, .. } if !data.is_empty() && !self.timers().is_some_and(|t| t.bdp.is_in_flight()) => {
                let (now, seq) = {
                    let t = self.timers_mut();
                    t.bdp_ping_seq = t.bdp_ping_seq.wrapping_add(1);
                    (t.last_now_us.unwrap_or(0), t.bdp_ping_seq)
                };
                self.send_bdp_ping(now, (0x4244_5000_0000_0000u64 | (seq & 0x0000_FFFF_FFFF_FFFF)).to_be_bytes(), out).unwrap_or(0)
            }
            H2Event::Ping { ack: true, opaque_data } if self.timers().and_then(|t| t.bdp.match_ack(opaque_data)).is_some() => {
                let (now, before) = (self.timers().and_then(|t| t.last_now_us).unwrap_or(0), out.len());
                if self.on_bdp_ping_ack(opaque_data, now, max_win, out).is_ok() {
                    out.len().saturating_sub(before)
                } else {
                    0
                }
            }
            _ => 0,
        }
    }
    #[doc = "Drains any queued automatic control reply (`GOAWAY`, `RST_STREAM`, `SETTINGS ACK`, `PING ACK`, or `WINDOW_UPDATE`) into `out`."]
    #[inline]
    pub fn drain_pending_into(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        if self.cold.as_deref().is_some_and(|c| c.pending_reply.is_some()) {
            self.flush_pending_reply(out).map_err(|fe| fe.error)
        } else {
            Ok(0)
        }
    }
    #[cold]
    #[inline(never)]
    fn finish_feed_into_err(&mut self, error: H2Error, consumed: usize, prev_written: usize, out: &mut (impl ByteSink + ?Sized)) -> FeedError {
        let reply = if error.is_stream_error() {
            self.take_last_stream_error().map(|c| PendingReply::RstStream(c.stream_id, c.error_code))
        } else if error.is_connection_error() && (self.local_goaway_last_stream_id == GOAWAY_NONE || self.last_remote_stream_id < self.local_goaway_last_stream_id) {
            let debug = if error == H2Error::PingStrikeLimitExceeded { b"too_many_pings".as_slice() } else { &[] };
            Some(PendingReply::GoAway(self.last_remote_stream_id, error.error_code(), debug))
        } else {
            None
        };
        if let Some(r) = reply {
            match self.emit_pending_reply(r, out) {
                Ok(w) => return FeedError { error, consumed, written: prev_written + w },
                Err(e) => {
                    if e == H2Error::BufferTooSmall {
                        self.cold_mut().pending_reply = Some(r);
                    }
                }
            }
        }
        FeedError { error, consumed, written: prev_written }
    }
    #[doc = "Transactionally processes a single HTTP/2 frame from `buf` and emits mandatory RFC 9113 replies (`SETTINGS ACK`, `PING ACK`, `RST_STREAM`, `GOAWAY`, ignored `DATA` connection `WINDOW_UPDATE`, and optional automatic BDP probes/updates) atomically into `out`."]
    #[inline]
    pub fn feed_frame_into<'a>(&mut self, buf: &'a [u8], out: &mut (impl ByteSink + ?Sized)) -> Result<FeedOutcome<'a>, FeedError> {
        let prev_w = if self.cold.as_deref().is_some_and(|c| c.pending_reply.is_some()) { self.flush_pending_reply(out)? } else { 0 };
        let res = if let Some((hdr_bytes, rest)) = buf.split_first_chunk::<FRAME_HEADER_LEN>() {
            let raw = decode_raw_header(hdr_bytes);
            if !out.is_unbounded() && !self.precheck_reply_capacity_raw(raw, rest, out) {
                return Err(FeedError { error: H2Error::BufferTooSmall, consumed: 0, written: prev_w });
            }
            self.feed_frame_raw(raw, rest).map_err(|err| (err, self.last_consumed_frame_len as usize))
        } else {
            if self.last_stream_error.is_some() {
                self.last_stream_error = None;
            }
            Err((self.feed_frame_incomplete(), 0))
        };
        match res {
            Ok((event, consumed)) => {
                let reply = match event {
                    H2Event::Settings { ack: false } => Some(PendingReply::SettingsAck),
                    H2Event::Ping { ack: false, opaque_data } => Some(PendingReply::PingAck(opaque_data)),
                    H2Event::Ping { ack: true, opaque_data } if self.timers().and_then(|t| t.graceful_shutdown_ping) == Some(opaque_data) => {
                        Some(PendingReply::GoAway(self.last_remote_stream_id, ErrorCode::NoError, &[]))
                    }
                    H2Event::PushPromiseCancelled { promised_stream_id, .. } => Some(PendingReply::RstStream(promised_stream_id, ErrorCode::Cancel)),
                    H2Event::Ignored { frame_type: FrameType::Data, .. } if self.pending_conn_release() > 0 => Some(PendingReply::ConnWindowUpdate),
                    _ => None,
                };
                let mut written = prev_w;
                if let Some(r) = reply {
                    match self.emit_pending_reply(r, out) {
                        Ok(w) => written += w,
                        Err(error) => {
                            if error == H2Error::BufferTooSmall {
                                self.cold_mut().pending_reply = Some(r);
                            }
                            return Err(FeedError { error, consumed, written });
                        }
                    }
                }
                if self.config.bdp_max_window_size > self.config.initial_connection_window_size {
                    written += self.auto_bdp_on_event(&event, out);
                }
                Ok(FeedOutcome { event, consumed, written })
            }
            Err((err, consumed)) => Err(self.finish_feed_into_err(err, consumed, prev_w, out)),
        }
    }
    #[cold]
    #[inline(never)]
    fn handle_control_frame<'a>(&mut self, frame: Frame<'a>, frame_sid: &mut u32) -> Result<H2Event<'a>, H2Error> {
        match frame {
            Frame::Settings { ack, payload } => {
                if ack {
                    self.apply_acked_local_settings()?;
                } else {
                    ensure!(self.control_frame_streak < self.config.max_control_frames, H2Error::ControlFrameLimitExceeded);
                    self.apply_remote_settings(payload)?;
                    self.control_frame_streak = self.control_frame_streak.saturating_add(1);
                    self.flags |= F_REM_SETTINGS_RECV;
                    self.sync_fast_ready();
                }
                Ok(H2Event::Settings { ack })
            }
            Frame::Ping { ack, opaque_data } => {
                self.record_control_frame()?;
                if ack {
                    let ka_int = self.config.keep_alive_interval_us;
                    if let Some(t) = self.timers_mut_existing()
                        && t.keep_alive_ping_deadline_us.is_some()
                        && t.keep_alive_opaque == opaque_data
                    {
                        t.keep_alive_ping_deadline_us = None;
                        if ka_int > 0 {
                            t.keep_alive_next_probe_us = t.last_now_us.map(|now| now.saturating_add(ka_int));
                        }
                    }
                } else if self.config.role == H2Role::Server && self.config.keep_alive_min_ping_interval_us > 0 {
                    let min_int = if self.active_stream_count() == 0 && !self.config.keep_alive_permit_without_stream { IDLE_MIN_PING_INTERVAL_US } else { self.config.keep_alive_min_ping_interval_us };
                    let max_strikes = self.config.keep_alive_max_ping_strikes;
                    if let Some(t) = self.timers_mut_existing()
                        && let Some(now) = t.last_now_us
                    {
                        if t.reset_ping_strikes {
                            (t.ping_strikes, t.reset_ping_strikes) = (0, false);
                        }
                        if let Some(last) = t.last_peer_ping_us
                            && now.saturating_sub(last) < min_int
                        {
                            t.ping_strikes = t.ping_strikes.saturating_add(1);
                            ensure!(t.ping_strikes <= max_strikes, H2Error::PingStrikeLimitExceeded);
                        } else {
                            t.ping_strikes = 0;
                        }
                        t.last_peer_ping_us = Some(now);
                    }
                }
                Ok(H2Event::Ping { ack, opaque_data })
            }
            Frame::GoAway { last_stream_id, error_code, debug_data } => {
                self.record_control_frame()?;
                ensure!(self.remote_goaway_last_stream_id == GOAWAY_NONE || last_stream_id < self.remote_goaway_last_stream_id, H2Error::ProtocolError);
                self.remote_goaway_last_stream_id = last_stream_id + 1;
                self.abort_unprocessed_local_streams(last_stream_id);
                Ok(H2Event::GoAway { last_stream_id, error_code, debug_data })
            }
            Frame::Priority { stream_id, priority } => self.record_control_frame().map(|()| H2Event::Priority { stream_id, priority }),
            Frame::PriorityUpdate { push, prioritized_element_id, priority_field_value } => {
                ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
                self.record_control_frame()?;
                if !push
                    && let Some(prio) = StreamPriority::try_parse(priority_field_value)
                    && !self.set_stream_priority(prioritized_element_id, prio)
                    && !self.is_known_closed(prioritized_element_id)
                {
                    let m = &mut self.cold_mut().pending_priorities;
                    if m.get(prioritized_element_id as u64).is_some() || m.len() < MAX_PENDING_PRIORITIES {
                        m.insert(prioritized_element_id as u64, prio);
                    }
                }
                Ok(H2Event::PriorityUpdate { push, prioritized_element_id, priority_field_value })
            }
            Frame::WindowUpdate { stream_id, increment } => {
                *frame_sid = stream_id;
                self.record_control_frame()?;
                self.apply_window_update(stream_id, increment).map(|()| H2Event::WindowUpdate { stream_id, increment })
            }
            Frame::RstStream { stream_id, error_code } => {
                *frame_sid = stream_id;
                self.handle_rst_stream(stream_id).map(|()| H2Event::RstStream { stream_id, error_code })
            }
            Frame::Continuation { stream_id, end_headers, header_block } => {
                *frame_sid = stream_id;
                self.handle_continuation(stream_id, end_headers, header_block)
            }
            Frame::PushPromise { stream_id, end_headers, promised_stream_id, header_block, .. } => {
                *frame_sid = stream_id;
                self.handle_push_promise(stream_id, end_headers, promised_stream_id, header_block)
            }
            Frame::AltSvc { stream_id, origin, field_value } => {
                self.record_control_frame()?;
                if self.config.role == H2Role::Server || (stream_id == 0) == origin.is_empty() {
                    Ok(H2Event::Ignored { frame_type: FrameType::AltSvc, stream_id })
                } else {
                    Ok(H2Event::AltSvc { stream_id, origin, field_value })
                }
            }
            Frame::Origin { payload } => {
                self.record_control_frame()?;
                if self.config.role == H2Role::Server {
                    Ok(H2Event::Ignored { frame_type: FrameType::Origin, stream_id: 0 })
                } else {
                    Ok(H2Event::Origin { payload })
                }
            }
            Frame::Unknown { header, payload } => {
                self.record_control_frame()?;
                let raw_ty = header.frame_type.as_u8();
                if self.is_extension_frame_registered(raw_ty) {
                    Ok(H2Event::ExtensionFrame { frame_type: raw_ty, flags: header.flags, stream_id: header.stream_id, payload })
                } else {
                    Ok(H2Event::Ignored { frame_type: header.frame_type, stream_id: header.stream_id })
                }
            }
            Frame::Headers { .. } | Frame::Data { .. } => Err(H2Error::ProtocolError),
        }
    }
    #[cold]
    #[inline(never)]
    fn apply_remote_settings(&mut self, payload: &[u8]) -> Result<(), H2Error> {
        ensure!(payload.len() <= MAX_SETTINGS_PARAMS * 6, H2Error::ControlFrameLimitExceeded);
        let (orig_iws, mut seen_iws, mut min_delta, mut max_delta, mut final_delta) = (self.remote_initial_window_size as i64, false, 0i64, 0i64, 0i64);
        let eff_enc_hts = self.effective_encoder_header_table_size();
        let is_client = self.config.role == H2Role::Client;
        let mut st = RemoteSettingsState {
            mcs: self.remote_max_concurrent_streams,
            iws: self.remote_initial_window_size,
            mfs: self.remote_max_frame_size,
            mhls: self.remote_max_header_list_size,
            ecp: self.has_flag(F_REM_EXT_CONNECT),
            nrp: self.opt_bool_flag(F_REM_NO_PRIO_SET, F_REM_NO_PRIO_VAL),
            peer_hts: self.cold.as_deref().and_then(|c| c.peer_header_table_size).map_or(DEFAULT_HEADER_TABLE_SIZE, |v| v as usize),
            hts_min: None,
            hts_final: None,
            hts_shrunk: false,
        };
        let (mut ext_buf, mut ext_n) = ([(0u16, 0u32); MAX_SETTINGS_PARAMS], 0usize);
        for c in payload.as_chunks::<6>().0 {
            let s = Setting { id: SettingId::from_u16(u16::from_be_bytes([c[0], c[1]])), value: u32::from_be_bytes([c[2], c[3], c[4], c[5]]) };
            if let Err(e) = s.validate() {
                self.last_consumed_frame_len = 0;
                return Err(e);
            }
            if let SettingId::Unknown(id) = s.id {
                ext_buf[ext_n] = (id, s.value);
                ext_n += 1;
                continue;
            }
            st.apply_setting(s, eff_enc_hts, is_client)?;
            if s.id == SettingId::InitialWindowSize {
                let d = (s.value as i64) - orig_iws;
                if !seen_iws {
                    (seen_iws, min_delta, max_delta) = (true, d, d);
                } else {
                    (min_delta, max_delta) = (min_delta.min(d), max_delta.max(d));
                }
                final_delta = d;
            }
        }
        if seen_iws && (min_delta != 0 || max_delta != 0) && !self.streams.is_empty() {
            self.check_stream_windows(min_delta, max_delta, false)?;
        }
        self.commit_remote_settings(st);
        if ext_n > 0 {
            let c = self.cold_mut();
            for &(id, val) in &ext_buf[..ext_n] {
                c.record_remote_ext_setting(id, val);
            }
        }
        if seen_iws && final_delta != 0 && !self.streams.is_empty() {
            self.queues.apply_send_window_delta(&mut self.streams, final_delta);
            if final_delta > 0 {
                self.record_window_unblocked(0);
            }
        }
        Ok(())
    }
    fn apply_window_update(&mut self, stream_id: u32, increment: u32) -> Result<(), H2Error> {
        if stream_id == 0 {
            return add_window_i32(&mut self.conn_send_window, increment as i64);
        }
        let closed = self.is_known_closed(stream_id) || self.is_goaway_refused(stream_id);
        if let Some(slot) = self.streams.slot_of(stream_id) {
            let entry = self.streams.get_slot_mut(slot);
            let (was_blocked, u, ready, next) = (entry.send_window <= 0, entry.priority.urgency.min(7) as usize, entry.is_data_ready(), (entry.send_window as i64) + (increment as i64));
            if next > MAX_WINDOW_SIZE as i64 {
                self.remove_stream_slot(slot);
                return Err(H2Error::StreamFlowControlError);
            }
            entry.send_window = next as i32;
            if was_blocked && entry.send_window > 0 && matches!(entry.state, StreamState::Open | StreamState::HalfClosedRemote) {
                self.queues.on_window_opened_slot(&mut self.streams, slot, u, ready);
                self.record_window_unblocked(stream_id);
            }
            Ok(())
        } else if closed {
            Ok(())
        } else {
            Err(H2Error::ProtocolError)
        }
    }
    fn finish_or_buffer_headers<'a>(&mut self, stream_id: u32, end_stream: bool, end_headers: bool, kind: HeaderBlockKind, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        if end_headers {
            return self.finalize_header_block(stream_id, end_stream, kind, header_block);
        }
        ensure!(header_block.len() <= self.active_max_header_list_size, H2Error::HeaderListTooLarge);
        self.cold_mut().continuation = Some(Box::new(ContinuationState { stream_id, end_stream, kind, frames_seen: 0, header_block: header_block.to_vec() }));
        self.flags &= !F_FAST_READY;
        Ok(H2Event::ContinuationPending { stream_id })
    }
    fn handle_push_promise<'a>(&mut self, stream_id: u32, end_headers: bool, promised_stream_id: u32, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        ensure!(self.config.role == H2Role::Client && !self.has_flag(F_LOC_PUSH_DISABLED), H2Error::ProtocolError);
        let assoc_ok = self.is_local_initiated(stream_id) && (self.streams.get(stream_id).is_some_and(|e| matches!(e.state, StreamState::Open | StreamState::HalfClosedLocal)) || self.is_locally_reset(stream_id));
        ensure!(assoc_ok && promised_stream_id > self.last_remote_stream_id, H2Error::ProtocolError);
        self.advance_last_remote_stream_id(promised_stream_id, true);
        self.finish_or_buffer_headers(stream_id, false, end_headers, HeaderBlockKind::PushPromise { promised_stream_id }, header_block)
    }
    fn handle_rst_stream(&mut self, stream_id: u32) -> Result<(), H2Error> {
        let removed = self.remove_stream(stream_id);
        ensure!(removed || self.is_known_closed(stream_id) || self.is_goaway_refused(stream_id), H2Error::ProtocolError);
        if !removed && self.cold.is_some() {
            self.clear_stream_recv_window_cold(stream_id);
        }
        self.record_peer_reset(stream_id);
        self.record_rst_event()?;
        self.record_control_frame()
    }
    #[cold]
    #[inline(never)]
    fn resolve_request_priority(&mut self, stream_id: u32) -> StreamPriority {
        if let Some(c) = self.cold.as_deref_mut() {
            if let Some(t) = c.timers.as_deref_mut() {
                t.idle_deadline_us = None;
            }
            if let Some(p) = c.pending_priorities.remove(stream_id as u64) {
                return p;
            }
        }
        self.scratch.priority_value().map_or(StreamPriority::DEFAULT, |v| StreamPriority::parse_or_default(v.as_slice(self.scratch.buffer())))
    }
    #[cold]
    #[inline(never)]
    fn mark_ext_connect_cold(&mut self, stream_id: u32) {
        if let Some(e) = self.streams.get_mut(stream_id) {
            e.set_ext_connect(true);
        }
    }
    #[inline(always)]
    fn finish_request_headers<'a>(&mut self, stream_id: u32, end_stream: bool) -> Result<H2Event<'a>, H2Error> {
        let (head, method, is_ext_connect) = if let Some(h) = self.scratch.try_fast_request(&self.config.header_security) {
            (h.into(), RequestMethod::Other, false)
        } else {
            let h = validate_req_cold(&self.scratch, &self.config.header_security)?;
            (h, h.request_method(&self.scratch), h.protocol.is_some())
        };
        if let Some(cl) = head.content_length {
            ensure!(cl <= self.config.max_body, H2Error::BodyTooLarge);
            if end_stream {
                ensure!(cl == 0, H2Error::ContentLengthMismatch);
            }
        }
        let prio = if self.cold.is_none() && self.scratch.priority_value().is_none() { StreamPriority::DEFAULT } else { self.resolve_request_priority(stream_id) };
        self.queues.insert_request_stream(
            &mut self.streams,
            stream_id,
            (self.active_initial_window_size, self.remote_initial_window_size),
            if method == RequestMethod::Connect { u64::MAX } else { self.config.max_body },
            head.content_length,
            (end_stream, method, prio),
        );
        if is_ext_connect {
            self.mark_ext_connect_cold(stream_id);
        }
        if self.control_frame_streak > 0 {
            self.control_frame_streak = self.control_frame_streak.saturating_sub(2);
        }
        Ok(H2Event::RequestHeaders { stream_id, head, end_stream })
    }
    #[inline(always)]
    fn handle_headers<'a>(&mut self, stream_id: u32, end_stream: bool, end_headers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        if self.has_flag(F_SERVER)
            && end_headers
            && (stream_id & 1) == 1
            && stream_id > self.last_remote_stream_id
            && self.local_goaway_last_stream_id == GOAWAY_NONE
            && self.active_stream_count() < self.active_max_concurrent_streams as usize
        {
            self.advance_last_remote_stream_id(stream_id, false);
            self.hpack.decode_for_conn(header_block, &mut self.scratch, self.active_max_header_list_size)?;
            return self.finish_request_headers(stream_id, end_stream);
        }
        self.handle_headers_slow(stream_id, end_stream, end_headers, header_block)
    }
    #[cold]
    #[inline(never)]
    fn handle_headers_slow<'a>(&mut self, stream_id: u32, end_stream: bool, end_headers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        let kind = if self.config.role == H2Role::Server && (stream_id & 1) == 1 && stream_id > self.last_remote_stream_id {
            if self.local_goaway_last_stream_id != GOAWAY_NONE && stream_id >= self.local_goaway_last_stream_id {
                if self.is_locally_reset(stream_id) {
                    HeaderBlockKind::Ignored
                } else {
                    HeaderBlockKind::Refused(H2Error::RefusedStream)
                }
            } else if self.active_stream_count() >= self.active_max_concurrent_streams as usize {
                HeaderBlockKind::Refused(H2Error::MaxConcurrentStreamsExceeded)
            } else {
                self.advance_last_remote_stream_id(stream_id, false);
                HeaderBlockKind::Request
            }
        } else if let Some(entry) = self.streams.get(stream_id) {
            if entry.state == StreamState::HalfClosedRemote {
                HeaderBlockKind::Refused(H2Error::StreamClosed)
            } else if self.config.role == H2Role::Client && !entry.headers_received() {
                HeaderBlockKind::Response
            } else {
                ensure!(end_stream && entry.request_method() != RequestMethod::Connect, H2Error::ProtocolError);
                HeaderBlockKind::Trailers
            }
        } else if self.is_known_closed(stream_id) {
            self.closed_stream_error(stream_id).map_or(HeaderBlockKind::Ignored, HeaderBlockKind::Refused)
        } else {
            return Err(H2Error::InvalidStreamId);
        };
        self.finish_or_buffer_headers(stream_id, end_stream, end_headers, kind, header_block)
    }
    fn handle_continuation<'a>(&mut self, stream_id: u32, end_headers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        let cont = self.cold.as_deref_mut().and_then(|c| c.continuation.as_mut()).ok_or(H2Error::UnexpectedContinuation)?;
        ensure!(cont.stream_id == stream_id, H2Error::ContinuationRequired);
        cont.frames_seen += 1;
        let (kind, frames_seen, new_len) = (cont.kind, cont.frames_seen, cont.header_block.len().saturating_add(header_block.len()));
        let abort_err = if frames_seen > self.config.max_continuation_frames {
            Some(H2Error::ContinuationLimitExceeded)
        } else if new_len > self.active_max_header_list_size {
            Some(H2Error::HeaderListTooLarge)
        } else {
            self.record_control_frame().err()
        };
        if let Some(err) = abort_err {
            if let Some(c) = self.cold.as_deref_mut() {
                c.continuation = None;
            }
            self.sync_fast_ready();
            if matches!(kind, HeaderBlockKind::Response | HeaderBlockKind::Trailers) {
                self.remove_stream(stream_id);
            }
            return Err(err);
        }
        let cont = self.cold.as_deref_mut().and_then(|c| c.continuation.as_mut()).ok_or(H2Error::UnexpectedContinuation)?;
        cont.header_block.extend_from_slice(header_block);
        if !end_headers {
            return Ok(H2Event::ContinuationPending { stream_id });
        }
        let c = self.cold.as_deref_mut().and_then(|c| c.continuation.take()).ok_or(H2Error::UnexpectedContinuation)?;
        self.sync_fast_ready();
        self.finalize_header_block(c.stream_id, c.end_stream, c.kind, &c.header_block)
    }
    fn finalize_header_block<'a>(&mut self, stream_id: u32, end_stream: bool, kind: HeaderBlockKind, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        if let Err(e) = self.hpack.decode_into(header_block, &mut self.scratch, self.active_max_header_list_size) {
            if matches!(kind, HeaderBlockKind::Response | HeaderBlockKind::Trailers) {
                self.remove_stream(stream_id);
            }
            return Err(e);
        }
        match kind {
            HeaderBlockKind::Ignored => {
                self.record_control_frame()?;
                Ok(H2Event::Ignored { frame_type: FrameType::Headers, stream_id })
            }
            HeaderBlockKind::PushPromise { promised_stream_id } => {
                self.record_control_frame()?;
                self.record_local_reset(promised_stream_id);
                Ok(H2Event::PushPromiseCancelled { stream_id, promised_stream_id })
            }
            HeaderBlockKind::Refused(err) => {
                if err == H2Error::MaxConcurrentStreamsExceeded && stream_id > self.last_remote_stream_id {
                    self.advance_last_remote_stream_id(stream_id, true);
                } else if err == H2Error::StreamClosed {
                    self.remove_stream(stream_id);
                }
                Err(err)
            }
            HeaderBlockKind::Trailers => {
                let res = validate_h2_trailers(&self.scratch, &self.config.header_security).and_then(|()| self.streams.get(stream_id).map_or(Ok(()), StreamEntry::finish_body));
                self.fail_stream(stream_id, res)?;
                self.close_stream_side(stream_id, StreamState::HalfClosedLocal, StreamState::HalfClosedRemote);
                Ok(H2Event::Trailers { stream_id })
            }
            HeaderBlockKind::Request => self.finish_request_headers(stream_id, end_stream),
            HeaderBlockKind::Response => self.finalize_response_block(stream_id, end_stream),
        }
    }
    #[inline(never)]
    fn finalize_response_block<'a>(&mut self, stream_id: u32, end_stream: bool) -> Result<H2Event<'a>, H2Error> {
        let head = self.fail_stream(stream_id, validate_h2_response(&self.scratch, &self.config.header_security))?;
        if head.status < 200 {
            self.fail_stream(stream_id, if end_stream { Err(H2Error::StreamProtocolError) } else { Ok(()) })?;
            let max_info = self.config.max_informational_responses;
            if let Some(e) = self.streams.get_mut(stream_id) {
                e.informational_count = e.informational_count.saturating_add(1);
                if (e.informational_count as u32) > max_info {
                    self.remove_stream(stream_id);
                    return Err(H2Error::ControlFrameLimitExceeded);
                }
            }
            self.record_control_frame()?;
            return Ok(H2Event::InformationalResponse { stream_id, head });
        }
        if let Some(slot) = self.streams.slot_of(stream_id) {
            let e = self.streams.get_slot_mut(slot);
            let tunnel = e.request_method() == RequestMethod::Connect
                && if head.status < 300 {
                    true
                } else {
                    e.flags &= !FLAG_METHOD_MASK;
                    e.set_ext_connect(false);
                    false
                };
            if tunnel && head.content_length.is_some() {
                self.remove_stream_slot(slot);
                return Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody));
            }
            let expected = expected_response_body_len(head.status, head.content_length, e.request_method());
            if let Err(err) = e.set_body_expected(expected, if tunnel { u64::MAX } else { self.config.max_body }).and_then(|()| if end_stream { e.finish_body() } else { Ok(()) }) {
                self.remove_stream_slot(slot);
                return Err(err);
            }
            e.set_headers_received();
            if end_stream {
                if e.state == StreamState::HalfClosedLocal {
                    self.remove_stream_slot(slot);
                    self.record_clean_completion();
                } else {
                    e.state = StreamState::HalfClosedRemote;
                }
            }
        }
        self.control_frame_streak = self.control_frame_streak.saturating_sub(2);
        Ok(H2Event::Response { stream_id, head, end_stream })
    }
    #[inline(always)]
    fn consume_rejected_data(&mut self, conn_win: i32, flow_len: i32) {
        (self.conn_recv_window, self.last_data_flow_len) = (conn_win - flow_len, flow_len as u32);
        if flow_len > 0 {
            let c = self.cold_mut();
            c.pending_conn_release = c.pending_conn_release.saturating_add(flow_len as u32);
        }
    }
    #[cold]
    #[inline(never)]
    fn reject_data_slot(&mut self, slot: u32, conn_win: i32, flow_len: i32, err: H2Error) -> H2Error {
        self.consume_rejected_data(conn_win, flow_len);
        self.remove_stream_slot(slot);
        err
    }
    #[cold]
    #[inline(never)]
    fn finish_data_remove(&mut self, slot: u32) {
        let e = self.streams.get_slot(slot);
        if e.is_ext_connect() {
            let sid = e.sid;
            self.queues.remove_slot(&mut self.streams, slot);
            let c = self.cold_mut();
            if !c.stream_recv_windows.is_empty() {
                c.stream_recv_windows.remove(sid as u64);
            }
            c.record_pending_eof_capsule(sid);
            if self.streams.is_empty() {
                self.on_streams_empty_cold();
            }
        } else {
            self.remove_stream_slot(slot);
        }
        self.record_clean_completion();
    }
    #[cold]
    #[inline(never)]
    fn handle_data_guard_err(&mut self, slot: u32, conn_win: i32, flow_len: i32) -> H2Error {
        if flow_len > 0 && flow_len > conn_win {
            return H2Error::FlowControlError;
        }
        let entry = self.streams.get_slot(slot);
        if entry.state == StreamState::HalfClosedRemote {
            return self.reject_data_slot(slot, conn_win, flow_len, H2Error::StreamClosed);
        }
        if !entry.headers_received() {
            return H2Error::ProtocolError;
        }
        self.reject_data_slot(slot, conn_win, flow_len, H2Error::StreamFlowControlError)
    }
    #[inline(always)]
    fn handle_data<'a>(&mut self, stream_id: u32, end_stream: bool, data: &'a [u8], flow_len: i32, pad_bytes: u32) -> Result<H2Event<'a>, H2Error> {
        let conn_win = self.conn_recv_window;
        if let Some(slot) = self.streams.slot_of_nonzero(stream_id) {
            let entry = self.streams.get_slot_mut(slot);
            if (entry.state == StreamState::HalfClosedRemote) | !entry.headers_received() | ((flow_len > 0) & (flow_len > conn_win.min(entry.recv_window))) {
                return Err(self.handle_data_guard_err(slot, conn_win, flow_len));
            }
            entry.recv_window -= flow_len;
            if pad_bytes != 0 {
                entry.pending_release = entry.pending_release.saturating_add(pad_bytes);
            }
            let body_res = entry.push_body(data.len()).and_then(|()| if end_stream { entry.finish_body() } else { Ok(()) });
            let close_both = end_stream && entry.state == StreamState::HalfClosedLocal;
            if let Err(e) = body_res {
                return Err(self.reject_data_slot(slot, conn_win, flow_len, e));
            }
            if end_stream && !close_both {
                entry.state = StreamState::HalfClosedRemote;
            }
            (self.conn_recv_window, self.last_data_flow_len) = (conn_win - flow_len, flow_len as u32);
            if pad_bytes != 0 {
                let c = self.cold_mut();
                c.pending_conn_release = c.pending_conn_release.saturating_add(pad_bytes);
            }
            if close_both {
                self.finish_data_remove(slot);
            }
            if data.is_empty() && !end_stream {
                self.record_control_frame()?;
            } else if self.control_frame_streak > 0 && data.len() >= 64 {
                self.control_frame_streak = self.control_frame_streak.saturating_sub((data.len() >> 6) as u32);
            }
            if let Some(t) = self.timers_mut_existing() {
                t.bdp.record_bytes(data.len());
            }
            return Ok(H2Event::Data { stream_id, data, end_stream });
        }
        self.handle_data_closed(stream_id, conn_win, flow_len)
    }
    #[cold]
    #[inline(never)]
    fn handle_data_closed<'a>(&mut self, stream_id: u32, conn_win: i32, flow_len: i32) -> Result<H2Event<'a>, H2Error> {
        let goaway_refused = self.is_goaway_refused(stream_id);
        ensure!(self.is_known_closed(stream_id) || goaway_refused, H2Error::ProtocolError);
        ensure!(flow_len == 0 || flow_len <= conn_win, H2Error::FlowControlError);
        self.consume_rejected_data(conn_win, flow_len);
        if goaway_refused {
            self.record_control_frame()?;
            return Ok(H2Event::Ignored { frame_type: FrameType::Data, stream_id });
        }
        match self.closed_stream_error(stream_id) {
            None => {
                self.record_control_frame()?;
                Ok(H2Event::Ignored { frame_type: FrameType::Data, stream_id })
            }
            Some(err) => Err(err),
        }
    }
}
