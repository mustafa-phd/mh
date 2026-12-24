//! RFC 9113 HTTP/2 connection and stream state machine with security hardening,
//! O(1) stream lookup, cleartext `h2c` upgrade support, RFC 9218 priority scheduling,
//! and body-length enforcement.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use marbhttp_header::span::{parse_request_secure, Request as Http1Request, RequestN, SecureStatus};
use marbhttp_header_secure::binary_http::{expected_response_body_len, write_atomic};
use marbhttp_header_secure::{ByteSink, Header as SpanHeader, SecureConfig, Span};

use crate::error::{ErrorCode, H2Error, StreamErrorContext};
use crate::frame::{
    encode_frame, encode_settings, parse_frame, write_client_preface, Frame, FrameType, PrioritySpec, Setting, SettingId, SettingsIter, StreamPriority, DEFAULT_INITIAL_WINDOW_SIZE, FRAME_HEADER_LEN, MAX_MAX_FRAME_SIZE,
    MAX_WINDOW_SIZE, MIN_MAX_FRAME_SIZE,
};
use crate::hpack::{HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, DEFAULT_HEADER_TABLE_SIZE, HPACK_ENTRY_OVERHEAD};
use crate::validate::{validate_h2_request, validate_h2_response, validate_h2_trailers, H2RequestHead, H2ResponseHead, RequestMethod};

macro_rules! c_items { ($($i:item)*) => { $($i)* }; }

/// Cleartext HTTP/2 (`h2c`) support: prior-knowledge detection (RFC 9113 §3.4)
/// and HTTP/1.1 `Upgrade: h2c` validation & `HTTP2-Settings` decoding (RFC 7540 §3.2).
pub mod h2c {
    use alloc::vec::Vec;
    use marbhttp_header_secure::binary_http::{http1_target_to_path, path_valid};
    use marbhttp_header_secure::{validate_request_headers_strict, Header as SpanHeader, SecureError, Span, TE_TOKEN_CHARS};

    use crate::conn::H2Config;
    use crate::error::H2Error;
    use crate::frame::{SettingsIter, CLIENT_PREFACE};
    use crate::hpack::{HeaderBlockScratch, HPACK_ENTRY_OVERHEAD};
    use crate::validate::{map_err, H2RequestHead};

    /// Standard HTTP/1.1 `101 Switching Protocols` response for accepted `h2c` upgrades (RFC 7540 §3.2).
    pub const H2C_UPGRADE_RESPONSE: &[u8; 71] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";
    const MAX_H2C_SETTINGS_BYTES: usize = 64 * 6;

    doc_enum! {
        /// Result of inspecting the leading bytes of a cleartext TCP connection.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum CleartextProtocol {
            H2cPriorKnowledge => "Complete 24-byte HTTP/2 client connection preface (`h2c` prior knowledge, RFC 9113 §3.4).";
            Http1 => "Leading bytes represent an HTTP/1.x request (not HTTP/2 prior knowledge).";
            Incomplete => "Input is too short to distinguish `h2c` prior knowledge from HTTP/1.x; read more bytes.";
            Invalid => "Input is neither a valid HTTP/2 preface nor a valid HTTP/1.x request start (e.g. malformed `PRI` or binary/TLS).";
        }
    }

    const B64URL_DEC: [u8; 256] = {
        let (mut t, mut i) = ([0xFFu8; 256], 0usize);
        while i < 26 {
            (t[b'A' as usize + i], t[b'a' as usize + i]) = (i as u8, (i + 26) as u8);
            if i < 10 {
                t[b'0' as usize + i] = (i + 52) as u8;
            }
            i += 1;
        }
        (t[b'-' as usize], t[b'_' as usize]) = (62, 63);
        t
    };

    /// Stack-first buffer for decoded `HTTP2-Settings` payloads (avoids heap allocation for <= 60B settings).
    pub(crate) struct SettingsBuf {
        stack: [u8; 64],
        stack_len: usize,
        heap: Vec<u8>,
    }

    c_items! {
        /// Fast, zero-allocation cleartext protocol detector (RFC 9113 §3.4).
        #[inline] pub fn detect_cleartext_protocol(buf: &[u8]) -> CleartextProtocol {
            if buf.is_empty() { return CleartextProtocol::Incomplete; }
            if buf[0] == b'P' {
                if buf.len() >= CLIENT_PREFACE.len() && &buf[..CLIENT_PREFACE.len()] == CLIENT_PREFACE { return CleartextProtocol::H2cPriorKnowledge; }
                if buf.len() < CLIENT_PREFACE.len() && CLIENT_PREFACE.starts_with(buf) { return CleartextProtocol::Incomplete; }
                if buf.starts_with(b"PRI ") { return CleartextProtocol::Invalid; }
            }
            for (idx, &b) in buf.iter().enumerate() {
                if b == b' ' { return if idx == 0 { CleartextProtocol::Invalid } else { CleartextProtocol::Http1 }; }
                if !TE_TOKEN_CHARS[b as usize] { return CleartextProtocol::Invalid; }
            }
            CleartextProtocol::Http1
        }
        #[inline] fn decode_base64url_into_slice(input: &[u8], dst: &mut [u8]) -> Result<usize, H2Error> {
            let (mut w, (chunks, tail)) = (0usize, input.as_chunks::<4>());
            for &[c0, c1, c2, c3] in chunks {
                let (a, b, c, d) = (B64URL_DEC[c0 as usize], B64URL_DEC[c1 as usize], B64URL_DEC[c2 as usize], B64URL_DEC[c3 as usize]);
                ensure!((a | b | c | d) != 0xFF, H2Error::InvalidH2cUpgrade);
                (dst[w], dst[w + 1], dst[w + 2], w) = ((a << 2) | (b >> 4), (b << 4) | (c >> 2), (c << 6) | d, w + 3);
            }
            match tail {
                [c0, c1] => { let (a, b) = (B64URL_DEC[*c0 as usize], B64URL_DEC[*c1 as usize]); ensure!((a | b) != 0xFF && (b & 0x0F) == 0, H2Error::InvalidH2cUpgrade); (dst[w], w) = ((a << 2) | (b >> 4), w + 1); }
                [c0, c1, c2] => { let (a, b, c) = (B64URL_DEC[*c0 as usize], B64URL_DEC[*c1 as usize], B64URL_DEC[*c2 as usize]); ensure!((a | b | c) != 0xFF && (c & 0x03) == 0, H2Error::InvalidH2cUpgrade); (dst[w], dst[w + 1], w) = ((a << 2) | (b >> 4), (b << 4) | (c >> 2), w + 2); }
                _ => {}
            }
            Ok(w)
        }
        #[inline] fn b64url_decoded_len(input_len: usize) -> Result<usize, H2Error> { let rem = input_len & 3; ensure!(rem != 1, H2Error::InvalidH2cUpgrade); Ok((input_len / 4) * 3 + rem.saturating_sub(1)) }
        /// Decodes unpadded base64url bytes (RFC 4648 §5) into `out`, returning the number of bytes written.
        pub fn decode_base64url_no_pad(input: &[u8], out: &mut Vec<u8>) -> Result<usize, H2Error> {
            let (decoded_len, start_len) = (b64url_decoded_len(input.len())?, out.len());
            out.resize(start_len + decoded_len, 0);
            decode_base64url_into_slice(input, &mut out[start_len..]).inspect_err(|_| out.truncate(start_len))?;
            Ok(decoded_len)
        }
        /// Decodes and validates an `HTTP2-Settings` header value (RFC 7540 §3.2.1).
        pub fn decode_http2_settings(input: &[u8], max_frame_size: u32, out: &mut Vec<u8>) -> Result<(), H2Error> {
            out.clear();
            let decoded_len = decode_base64url_no_pad(input, out)?;
            if decoded_len > max_frame_size as usize || !decoded_len.is_multiple_of(6) { out.clear(); return Err(H2Error::FrameSizeError); }
            SettingsIter::new(out).try_for_each(|item| item.map(|_| ()))
        }
        #[inline] fn trim_ows(s: &[u8]) -> &[u8] {
            let is_ows = |b: &u8| matches!(*b, b' ' | b'\t');
            let start = s.iter().position(|b| !is_ows(b)).unwrap_or(s.len());
            &s[start..s[start..].iter().rposition(|b| !is_ows(b)).map_or(start, |i| start + i + 1)]
        }
        #[inline] fn push_checked(scratch: &mut HeaderBlockScratch, name: &[u8], val_prefix: &[u8], value: &[u8], list_size: &mut usize, max_list_size: usize) -> Result<Span, H2Error> {
            let next = list_size.saturating_add(name.len() + val_prefix.len() + value.len() + HPACK_ENTRY_OVERHEAD);
            ensure!(next <= max_list_size, H2Error::HeaderListTooLarge);
            *list_size = next;
            Ok(scratch.push_raw_prefixed(name, val_prefix, value)?.value)
        }
        impl SettingsBuf {
            #[inline] pub(crate) const fn new() -> Self { Self { stack: [0u8; 64], stack_len: 0, heap: Vec::new() } }
            #[inline] pub(crate) fn as_slice(&self) -> &[u8] { if self.heap.is_empty() { &self.stack[..self.stack_len] } else { &self.heap } }
            fn decode_raw(&mut self, input: &[u8], max_frame_size: u32) -> Result<(), H2Error> {
                let decoded_len = b64url_decoded_len(input.len())?;
                ensure!(decoded_len <= MAX_H2C_SETTINGS_BYTES, H2Error::ControlFrameLimitExceeded);
                ensure!(decoded_len <= max_frame_size as usize && decoded_len.is_multiple_of(6), H2Error::FrameSizeError);
                if decoded_len <= self.stack.len() { self.stack_len = decode_base64url_into_slice(input, &mut self.stack)?; }
                else { self.heap.clear(); decode_base64url_no_pad(input, &mut self.heap)?; }
                Ok(())
            }
        }
        #[cold] #[inline(never)] fn is_listed_in_connection_headers(raw: &[u8], headers: &[SpanHeader], target: &[u8]) -> bool {
            headers.iter().any(|h| { let n = h.name.as_slice(raw); n.len() == 10 && n.eq_ignore_ascii_case(b"connection") && h.value.as_slice(raw).split(|&b| b == b',').map(trim_ows).any(|t| t.eq_ignore_ascii_case(target)) })
        }
        #[inline(always)] fn is_std_hop_token(t: &[u8]) -> bool {
            match t.len() {
                2 => t.eq_ignore_ascii_case(b"te"), 7 => t.eq_ignore_ascii_case(b"upgrade"),
                10 => t.eq_ignore_ascii_case(b"connection") || t.eq_ignore_ascii_case(b"keep-alive"),
                14 => t.eq_ignore_ascii_case(b"http2-settings"), 16 => t.eq_ignore_ascii_case(b"proxy-connection"), 17 => t.eq_ignore_ascii_case(b"transfer-encoding"), _ => false,
            }
        }
        pub(crate) fn validate_and_extract_h2c_upgrade(
            raw: &[u8], (version, method_span, req_path_span, headers): (u8, Span, Span, &[SpanHeader]), prevalidated: Option<(Option<Span>, bool, Option<u64>)>, config: &H2Config, settings_out: &mut SettingsBuf, scratch: &mut HeaderBlockScratch,
        ) -> Result<H2RequestHead, H2Error> {
            ensure!(config.allow_h2c_upgrade, H2Error::H2cUpgradeDisabled);
            ensure!(version == 1, H2Error::InvalidH2cUpgrade);
            let (host_opt, is_chunked, content_length) = match prevalidated {
                Some(v) => v,
                None => { let m = validate_request_headers_strict(raw, headers, &config.header_security, Some(req_path_span), version, Some(method_span))?; (m.host, m.is_chunked, m.content_length) }
            };
            let host_bytes = host_opt.ok_or(H2Error::InvalidH2cUpgrade)?.as_slice(raw);
            ensure!(!is_chunked && content_length.is_none_or(|cl| cl == 0), H2Error::InvalidH2cUpgrade);
            let method = method_span.as_slice(raw);
            ensure!(method != b"CONNECT", H2Error::InvalidH2cUpgrade);
            let (mut has_conn_upgrade, mut has_conn_settings, mut has_upgrade_h2c, mut has_extra_hop, mut http2_settings) = (false, false, false, false, None);
            for h in headers {
                let (name, value) = (h.name.as_slice(raw), h.value.as_slice(raw));
                match name.len() {
                    7 if name.eq_ignore_ascii_case(b"upgrade") => {
                        if value.eq_ignore_ascii_case(b"h2c") { has_upgrade_h2c = true; }
                        else { for t in value.split(|&b| b == b',').map(trim_ows) { ensure!(!t.eq_ignore_ascii_case(b"h2"), H2Error::InvalidH2cUpgrade); has_upgrade_h2c |= t.eq_ignore_ascii_case(b"h2c"); } }
                    }
                    10 if name.eq_ignore_ascii_case(b"connection") => {
                        if value.eq_ignore_ascii_case(b"upgrade, http2-settings") || value.eq_ignore_ascii_case(b"http2-settings, upgrade") { (has_conn_upgrade, has_conn_settings) = (true, true); }
                        else {
                            for t in value.split(|&b| b == b',').map(trim_ows).filter(|t| !t.is_empty()) {
                                if t.eq_ignore_ascii_case(b"upgrade") { has_conn_upgrade = true; }
                                else if t.eq_ignore_ascii_case(b"http2-settings") { has_conn_settings = true; }
                                else if !is_std_hop_token(t) { has_extra_hop = true; }
                            }
                        }
                    }
                    14 if name.eq_ignore_ascii_case(b"http2-settings") => { ensure!(http2_settings.is_none(), H2Error::InvalidH2cUpgrade); http2_settings = Some(trim_ows(value)); }
                    _ => {}
                }
            }
            ensure!(has_conn_upgrade && has_conn_settings && has_upgrade_h2c, H2Error::InvalidH2cUpgrade);
            settings_out.decode_raw(http2_settings.ok_or(H2Error::InvalidH2cUpgrade)?, config.max_frame_size)?;
            if !scratch.is_empty() { scratch.clear(); }
            let (mut list_size, max_list, raw_target) = (0usize, config.max_header_list_size, req_path_span.as_slice(raw));
            let scheme: &[u8] = if raw_target.len() >= 8 && raw_target[..8].eq_ignore_ascii_case(b"https://") { b"https" }
                else if raw_target.len() >= 7 && raw_target[..7].eq_ignore_ascii_case(b"http://") { b"http" }
                else if host_bytes.ends_with(b":443") { b"https" } else { b"http" };
            let method_span = push_checked(scratch, b":method", b"", method, &mut list_size, max_list)?;
            let scheme_span = push_checked(scratch, b":scheme", b"", scheme, &mut list_size, max_list)?;
            let authority_span = push_checked(scratch, b":authority", b"", host_bytes, &mut list_size, max_list)?;
            let (path_pre, path_tail) = http1_target_to_path(raw_target);
            let path_span = push_checked(scratch, b":path", path_pre, path_tail, &mut list_size, max_list)?;
            if prevalidated.is_some() && path_pre.is_empty() && path_tail.len() == raw_target.len() {
                let p = path_span.as_slice(scratch.buffer());
                ensure!(!p.is_empty(), H2Error::InvalidPseudoHeader);
                if p == b"*" { ensure!(method == b"OPTIONS", H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)); }
                else { ensure!(p[0] == b'/' && !(p.len() > 1 && p[1] == b'/'), H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)); }
            } else { path_valid(path_span.as_slice(scratch.buffer()), method, &config.header_security).map_err(map_err)?; }
            for h in headers {
                let (name, value) = (h.name.as_slice(raw), h.value.as_slice(raw));
                match name.len() {
                    2 if name.eq_ignore_ascii_case(b"te") => { if trim_ows(value).eq_ignore_ascii_case(b"trailers") { push_checked(scratch, b"te", b"", b"trailers", &mut list_size, max_list)?; } continue; }
                    4 if name.eq_ignore_ascii_case(b"host") => continue,
                    7 if name.eq_ignore_ascii_case(b"upgrade") => continue,
                    10 if name.eq_ignore_ascii_case(b"connection") || name.eq_ignore_ascii_case(b"keep-alive") => continue,
                    14 if name.eq_ignore_ascii_case(b"http2-settings") => continue,
                    16 if name.eq_ignore_ascii_case(b"proxy-connection") => continue,
                    17 if name.eq_ignore_ascii_case(b"transfer-encoding") => continue,
                    _ => {}
                }
                if has_extra_hop && is_listed_in_connection_headers(raw, headers, name) { continue; }
                let val = trim_ows(value);
                let next = list_size.saturating_add(name.len() + val.len() + HPACK_ENTRY_OVERHEAD);
                ensure!(next <= max_list, H2Error::HeaderListTooLarge);
                list_size = next;
                scratch.push_raw_lower_name(name, val)?;
            }
            ensure!(scratch.len() <= config.header_security.max_headers, H2Error::HeaderSecurity(SecureError::TooLarge));
            Ok(H2RequestHead { method: method_span, scheme: Some(scheme_span), authority: Some(authority_span), path: Some(path_span), protocol: None, host: None, content_length, regular_start: 4, header_count: scratch.len() })
        }
    }
}

use h2c::{validate_and_extract_h2c_upgrade, SettingsBuf};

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
    max_rst_stream_per_conn: u32 = 100, with_max_rst_stream_per_conn(v) = v, "Maximum `RST_STREAM` frames or peer-induced stream errors allowed per connection (CVE-2023-44487 / CVE-2025-8671 guard, default `100`).";
    max_control_frames: u32 = 1_000, with_max_control_frames(v) = v, "Maximum consecutive control, error, or empty `DATA` frames allowed without productive request/data progress (default `1_000`).";
    max_informational_responses: u32 = 8, with_max_informational_responses(v) = v, "Maximum `1xx` informational responses allowed per stream (flood protection, default `8`).";
    initial_window_size: u32 = DEFAULT_INITIAL_WINDOW_SIZE, with_initial_window_size(v) = if v > MAX_WINDOW_SIZE { MAX_WINDOW_SIZE } else { v }, "Initial stream flow-control window size (`0..=2^31 - 1`, default `65_535`).";
    initial_connection_window_size: u32 = DEFAULT_INITIAL_WINDOW_SIZE, with_initial_connection_window_size(v) = match v { ..DEFAULT_INITIAL_WINDOW_SIZE => DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE.. => MAX_WINDOW_SIZE, v => v }, "Initial connection-level receive flow-control window size (`65_535..=2^31 - 1`, default `65_535`).";
    window_update_threshold: u32 = 0, with_window_update_threshold(v) = if v > MAX_WINDOW_SIZE { MAX_WINDOW_SIZE } else { v }, "Minimum accumulated released bytes before `release_capacity` emits a coalesced `WINDOW_UPDATE` (`0` = emit immediately, e.g. `32_768` for half-window coalescing).";
    header_table_size: usize = DEFAULT_HEADER_TABLE_SIZE, with_header_table_size(v) = v, "HPACK `SETTINGS_HEADER_TABLE_SIZE` upper bound (default `4096`).";
    header_security: SecureConfig = SecureConfig::new(), with_header_security(v) = v, "`marbhttp-header-secure` policy applied to decoded HTTP/2 headers.";
    max_body: u64 = 16 * 1024 * 1024, with_max_body(v) = v, "Maximum allowed request body size in bytes across `DATA` frames (default `16 MiB`).";
    allow_h2c_upgrade: bool = true, with_allow_h2c_upgrade(v) = v, "Whether HTTP/1.1 `Upgrade: h2c` cleartext upgrades are permitted (default `true`).";
    role: H2Role = H2Role::Server, with_role(v) = v, "Connection endpoint role (`Server` or `Client`, default `Server`).";
    enable_connect_protocol: bool = false, with_enable_connect_protocol(v) = v, "Whether to advertise RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`0x08`, default `false`).";
    no_rfc7540_priorities: bool = false, with_no_rfc7540_priorities(v) = v, "Whether to advertise RFC 9218 `SETTINGS_NO_RFC7540_PRIORITIES` (`0x09`, default `false`).";
    require_preface: bool = false, with_require_preface(v) = v, "Enforce RFC 9113 §3.4 client connection preface (server) and mandatory initial `SETTINGS` frame before accepting other frames (default `false`).";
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

#[inline(always)]
const fn hash_stream_id(sid: u32, mask: usize) -> usize {
    let mut h = sid.wrapping_mul(0x9E37_79B1);
    h ^= h >> 15;
    h = h.wrapping_mul(0x85EB_CA6B);
    ((h ^ (h >> 13)) as usize) & mask
}

/// True O(1) RFC 9218 §9 priority scheduler using 8 urgency buckets (`0..=7`), a non-empty bitmask,
/// and a generation-stamped O(1) active-stream hash map for lazy deduplication, removal, and reprioritization.
#[derive(Clone, Debug, Default)]
pub struct PriorityScheduler {
    buckets: [VecDeque<(u32, u32)>; 8],
    non_empty_mask: u8,
    /// Open-addressing map `(stream_id, (gen << 3) | urgency)` (`stream_id == 0` = empty).
    active: Vec<(u32, u32)>,
    active_len: usize,
    next_gen: u32,
}

c_items! {
    impl PriorityScheduler {
        /// Creates an empty [`PriorityScheduler`].
        #[inline] pub const fn new() -> Self { Self { buckets: [VecDeque::new(), VecDeque::new(), VecDeque::new(), VecDeque::new(), VecDeque::new(), VecDeque::new(), VecDeque::new(), VecDeque::new()], non_empty_mask: 0, active: Vec::new(), active_len: 0, next_gen: 1 } }
        /// Returns `true` if no streams are currently queued.
        #[inline(always)] pub const fn is_empty(&self) -> bool { self.active_len == 0 }
        #[cold] #[inline(never)] fn grow_active(&mut self) {
            let cap = (self.active.len() * 2).max(16);
            let (mut next, mask) = (alloc::vec![(0u32, 0u32); cap], cap - 1);
            for &(sid, meta) in &self.active {
                if sid != 0 {
                    let mut i = hash_stream_id(sid, mask);
                    while next[i].0 != 0 { i = (i + 1) & mask; }
                    next[i] = (sid, meta);
                }
            }
            self.active = next;
        }
        #[inline(always)] fn active_get(&self, sid: u32) -> Option<u32> {
            if self.active_len == 0 { return None; }
            let (mask, mut i) = (self.active.len() - 1, hash_stream_id(sid, self.active.len() - 1));
            loop {
                let (id, meta) = self.active[i];
                if id == sid { return Some(meta); }
                if id == 0 { return None; }
                i = (i + 1) & mask;
            }
        }
        #[inline] fn active_remove(&mut self, sid: u32) {
            if self.active_len == 0 { return; }
            let (mask, mut i) = (self.active.len() - 1, hash_stream_id(sid, self.active.len() - 1));
            loop {
                let id = self.active[i].0;
                if id == sid { break; }
                if id == 0 { return; }
                i = (i + 1) & mask;
            }
            self.active[i].0 = 0;
            self.active_len -= 1;
            let (mut hole, mut cur) = (i, (i + 1) & mask);
            while self.active[cur].0 != 0 {
                let home = hash_stream_id(self.active[cur].0, mask);
                if (hole.wrapping_sub(home) & mask) < (cur.wrapping_sub(home) & mask) {
                    self.active[hole] = self.active[cur];
                    self.active[cur].0 = 0;
                    hole = cur;
                }
                cur = (cur + 1) & mask;
            }
        }
        /// Queues `stream_id` into its RFC 9218 urgency bucket (`0..=7`) in O(1).
        #[inline] pub fn push(&mut self, stream_id: u32, priority: StreamPriority) {
            if stream_id == 0 { return; }
            let u = priority.urgency.min(7) as u32;
            if self.active.is_empty() || (self.active_len + 1) * 4 > self.active.len() * 3 { self.grow_active(); }
            let (mask, mut i) = (self.active.len() - 1, hash_stream_id(stream_id, self.active.len() - 1));
            let mut is_new = true;
            while self.active[i].0 != 0 {
                if self.active[i].0 == stream_id {
                    if (self.active[i].1 & 7) == u { return; }
                    is_new = false;
                    break;
                }
                i = (i + 1) & mask;
            }
            let g = self.next_gen;
            self.next_gen = (g.wrapping_add(1)) & 0x1FFF_FFFF;
            if self.next_gen == 0 { self.next_gen = 1; }
            self.active[i] = (stream_id, (g << 3) | u);
            if is_new { self.active_len += 1; }
            self.buckets[u as usize].push_back((stream_id, g));
            self.non_empty_mask |= 1u8 << u;
        }
        /// Removes `stream_id` in O(1) via lazy generation invalidation (stale deque entries are discarded on pop).
        #[inline] pub fn remove(&mut self, stream_id: u32) { self.active_remove(stream_id); }
        /// Updates `stream_id`'s bucket when its RFC 9218 [`StreamPriority`] changes in O(1).
        #[inline] pub fn reprioritize(&mut self, stream_id: u32, priority: StreamPriority) { self.push(stream_id, priority); }
        /// Pops the next highest-priority stream in O(1) amortized via `trailing_zeros()`.
        #[inline] pub fn next_stream(&mut self, conn: &H2Connection, requeue_if_incremental: bool) -> Option<u32> {
            while self.non_empty_mask != 0 {
                let u = self.non_empty_mask.trailing_zeros() as usize;
                let Some((sid, g)) = self.buckets[u].pop_front() else { self.non_empty_mask &= !(1u8 << u); continue; };
                if self.buckets[u].is_empty() { self.non_empty_mask &= !(1u8 << u); }
                let Some(meta) = self.active_get(sid) else { continue };
                if (meta >> 3) != g || (meta & 7) as usize != u { continue; }
                if !matches!(conn.stream_state(sid), StreamState::Open | StreamState::HalfClosedRemote) { self.active_remove(sid); continue; }
                let prio = conn.stream_priority(sid);
                if prio.urgency.min(7) as usize != u { self.push(sid, prio); continue; }
                if requeue_if_incremental {
                    if prio.incremental { self.buckets[u].push_back((sid, g)); } else { self.buckets[u].push_front((sid, g)); }
                    self.non_empty_mask |= 1u8 << u;
                } else {
                    self.active_remove(sid);
                }
                return Some(sid);
            }
            None
        }
    }
}

const MAX_PENDING_PRIORITIES: usize = 64;
const MAX_LOCAL_RESET_STREAMS: usize = 64;
const RST_DECAY_CLEAN_STREAMS: u8 = 8;
const FLAG_HAS_CL: u8 = 1 << 0;
const FLAG_HEADERS_RECV: u8 = 1 << 1;
const FLAG_LOCAL_HDRS_SENT: u8 = 1 << 2;
const FLAG_METHOD_SHIFT: u8 = 3;
const FLAG_WRITABLE_LINKED: u8 = 1 << 5;

#[inline(always)]
const fn pack_method(m: RequestMethod) -> u8 {
    match m {
        RequestMethod::Other => 0,
        RequestMethod::Head => 1,
        RequestMethod::Connect => 2,
    }
}

#[inline(always)]
const fn unpack_method(flags: u8) -> RequestMethod {
    match (flags >> FLAG_METHOD_SHIFT) & 0x3 {
        1 => RequestMethod::Head,
        2 => RequestMethod::Connect,
        _ => RequestMethod::Other,
    }
}

/// Compact 48-byte stream state slot with intrusive O(1) writable-list links.
#[derive(Clone, Copy, Debug)]
struct StreamEntry {
    sid: u32,
    recv_window: i32,
    send_window: i32,
    pending_release: u32,
    informational_count: u32,
    w_prev: u32,
    w_next: u32,
    body_expected: u64,
    body_received: u64,
    priority: StreamPriority,
    state: StreamState,
    flags: u8,
}

#[derive(Clone, Copy, Debug)]
struct StreamInit {
    state: StreamState,
    expected: Option<u64>,
    headers_received: bool,
    local_headers_sent: bool,
    method: RequestMethod,
    priority: StreamPriority,
}

#[derive(Clone, Debug, Default)]
struct ColdQueues {
    pending_priorities: Vec<(u32, StreamPriority)>,
    pending_local_settings: VecDeque<PendingLocalSettings>,
    local_reset_streams: VecDeque<u32>,
}

c_items! {
    impl StreamEntry {
        const EMPTY: Self = Self { sid: 0, recv_window: 0, send_window: 0, pending_release: 0, informational_count: 0, w_prev: 0, w_next: 0, body_expected: 0, body_received: 0, priority: StreamPriority { urgency: 3, incremental: false }, state: StreamState::Idle, flags: 0 };
        #[inline(always)] fn new(sid: u32, recv_window: u32, send_window: u32, max_body: u64, init: StreamInit) -> Result<Self, H2Error> {
            let (body_expected, has_cl) = match init.expected { Some(cl) => { ensure!(cl <= max_body, H2Error::BodyTooLarge); (cl, FLAG_HAS_CL) } None => (0, 0) };
            let flags = has_cl | if init.headers_received { FLAG_HEADERS_RECV } else { 0 } | if init.local_headers_sent { FLAG_LOCAL_HDRS_SENT } else { 0 } | (pack_method(init.method) << FLAG_METHOD_SHIFT);
            Ok(Self { sid, recv_window: recv_window as i32, send_window: send_window as i32, pending_release: 0, informational_count: 0, w_prev: 0, w_next: 0, body_expected, body_received: 0, priority: init.priority, state: init.state, flags })
        }
        #[inline(always)] const fn headers_received(&self) -> bool { (self.flags & FLAG_HEADERS_RECV) != 0 }
        #[inline(always)] const fn local_headers_sent(&self) -> bool { (self.flags & FLAG_LOCAL_HDRS_SENT) != 0 }
        #[inline(always)] const fn request_method(&self) -> RequestMethod { unpack_method(self.flags) }
        #[inline(always)] fn set_headers_received(&mut self) { self.flags |= FLAG_HEADERS_RECV; }
        #[inline(always)] fn set_local_headers_sent(&mut self) { self.flags |= FLAG_LOCAL_HDRS_SENT; }
        #[inline(always)] fn set_body_expected(&mut self, expected: Option<u64>, max_body: u64) -> Result<(), H2Error> {
            match expected {
                Some(cl) => { ensure!(cl <= max_body, H2Error::BodyTooLarge); (self.body_expected, self.body_received) = (cl, 0); self.flags |= FLAG_HAS_CL; }
                None => { (self.body_expected, self.body_received) = (0, 0); self.flags &= !FLAG_HAS_CL; }
            }
            Ok(())
        }
        #[inline(always)] fn push_body(&mut self, len: usize, max_body: u64) -> Result<(), H2Error> {
            let n = len as u64;
            if (self.flags & FLAG_HAS_CL) != 0 { ensure!(n <= self.body_expected - self.body_received, H2Error::ContentLengthMismatch); } else { ensure!(n <= max_body - self.body_received, H2Error::BodyTooLarge); }
            self.body_received += n;
            Ok(())
        }
        #[inline(always)] const fn finish_body(&self) -> Result<(), H2Error> {
            if (self.flags & FLAG_HAS_CL) != 0 && self.body_received != self.body_expected { return Err(H2Error::ContentLengthMismatch); }
            Ok(())
        }
    }
}

c_items! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] enum HeaderBlockKind { Request, Response, Trailers, Refused(H2Error), Ignored }
    #[derive(Clone, Debug)] struct ContinuationState { stream_id: u32, end_stream: bool, kind: HeaderBlockKind, frames_seen: u32, header_block: Vec<u8> }
    #[derive(Clone, Debug)] struct OutboundEncoder { hpack: HpackEncoder, buf: Vec<u8> }
    #[derive(Clone, Copy, Debug, Default)] struct PendingLocalSettings { header_table_size: Option<usize>, max_frame_size: Option<u32>, max_concurrent_streams: Option<u32>, max_header_list_size: Option<usize>, initial_window_size: Option<u32> }
    #[inline(always)] fn add_window(win: &mut i64, delta: i64) -> Result<(), H2Error> { let next = *win + delta; ensure!(next <= MAX_WINDOW_SIZE as i64, H2Error::WindowOverflow); *win = next; Ok(()) }
    #[inline(always)] fn add_window_i32(win: &mut i32, delta: i64) -> Result<(), H2Error> { let next = (*win as i64) + delta; ensure!(next <= MAX_WINDOW_SIZE as i64 && next >= i32::MIN as i64, H2Error::WindowOverflow); *win = next as i32; Ok(()) }
    #[inline(always)] fn update_connect_protocol(flag: &mut bool, val: u32) -> Result<(), H2Error> { ensure!(val <= 1 && (val == 1 || !*flag), H2Error::ProtocolError); *flag |= val == 1; Ok(()) }
    #[inline(always)] fn update_immutable_bool_setting(slot: &mut Option<bool>, val: u32) -> Result<(), H2Error> {
        ensure!(val <= 1, H2Error::ProtocolError);
        let b = val == 1;
        if let Some(prev) = *slot { ensure!(prev == b, H2Error::ProtocolError); } else { *slot = Some(b); }
        Ok(())
    }
    #[inline] fn header_list_size<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> usize {
        let mut total = 0usize;
        for (n, v) in iter {
            total = total.saturating_add(n.len()).saturating_add(v.len()).saturating_add(HPACK_ENTRY_OVERHEAD);
        }
        total
    }
    #[inline] fn scan_req_meta<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> (RequestMethod, Option<&'a [u8]>, usize) {
        let (mut method, mut proto, mut total) = (RequestMethod::Other, None, 0usize);
        for (n, v) in iter {
            total = total.saturating_add(n.len()).saturating_add(v.len()).saturating_add(HPACK_ENTRY_OVERHEAD);
            if n == b":method" { method = RequestMethod::from_bytes(v); } else if n == b":protocol" { proto = Some(v); }
        }
        (method, proto, total)
    }
    #[inline] fn validate_response_outbound<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> Result<usize, H2Error> {
        let mut total = 0usize;
        for (n, v) in iter {
            total = total.saturating_add(n.len()).saturating_add(v.len()).saturating_add(HPACK_ENTRY_OVERHEAD);
            if n == b":status" && matches!(v, [b'1', b'0'..=b'9', b'0'..=b'9']) {
                return Err(H2Error::InvalidPseudoHeader);
            }
        }
        Ok(total)
    }
    #[inline] fn validate_trailers_outbound<'a>(iter: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> Result<usize, H2Error> {
        let mut total = 0usize;
        for (n, v) in iter {
            ensure!(n.first() != Some(&b':'), H2Error::InvalidPseudoHeader);
            total = total.saturating_add(n.len()).saturating_add(v.len()).saturating_add(HPACK_ENTRY_OVERHEAD);
        }
        Ok(total)
    }
    #[inline] fn write_header_frames(stream_id: u32, end_stream: bool, block: &[u8], max_frame_size: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let max_f = max_frame_size as usize;
        write_atomic(out, |out| {
            let (first, mut rem) = block.split_at(block.len().min(max_f));
            encode_frame(&Frame::Headers { stream_id, end_stream, end_headers: rem.is_empty(), priority: None, header_block: first, pad_len: 0 }, out)?;
            while !rem.is_empty() {
                let (chunk, next) = rem.split_at(rem.len().min(max_f));
                encode_frame(&Frame::Continuation { stream_id, end_headers: next.is_empty(), header_block: chunk }, out)?;
                rem = next;
            }
            Ok(())
        })
    }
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
        PriorityUpdate => "An RFC 9218 `PRIORITY_UPDATE` frame (`0x10` / `0x11`) was received." { push: bool => "`true` for push-stream (`0x11`), `false` for request-stream (`0x10`).", prioritized_element_id: u32 => "Non-zero 31-bit prioritized stream or push identifier.", priority_field_value: &'a [u8] => "Structured Fields priority value bytes.", }
        RequestHeaders => "A complete, HPACK-decoded, and `marbhttp-header-secure`-validated HTTP/2 request head.\n\nSpans inside `head` index into [`H2Connection::header_scratch`]." { stream_id: u32 => "Stream identifier.", head: H2RequestHead => "Validated request head metadata.", end_stream: bool => "Whether `END_STREAM` was set on the `HEADERS` frame.", }
        InformationalResponse => "A validated HTTP/2 `1xx` informational response head (client role).\n\nSpans inside `head` index into [`H2Connection::header_scratch`]." { stream_id: u32 => "Stream identifier.", head: H2ResponseHead => "Validated 1xx response head metadata.", }
        Response => "A complete, HPACK-decoded, and `marbhttp-header-secure`-validated HTTP/2 final response head (client role).\n\nSpans inside `head` index into [`H2Connection::header_scratch`]." { stream_id: u32 => "Stream identifier.", head: H2ResponseHead => "Validated response head metadata.", end_stream: bool => "Whether `END_STREAM` was set on the `HEADERS` frame.", }
        Trailers => "A complete, validated HTTP/2 trailing header block (spans in [`H2Connection::header_scratch`])." { stream_id: u32 => "Stream identifier.", }
        Data => "A validated `DATA` frame payload for `stream_id`." { stream_id: u32 => "Stream identifier.", data: &'a [u8] => "Unpadded application payload slice.", end_stream: bool => "Whether `END_STREAM` was set.", }
        ContinuationPending => "A `HEADERS` or `CONTINUATION` frame without `END_HEADERS` was buffered." { stream_id: u32 => "Stream identifier awaiting further `CONTINUATION` frames.", }
        Ignored => "An unknown extension frame was ignored per RFC 9113 §4.1." { frame_type: FrameType => "Unknown frame type.", stream_id: u32 => "Stream identifier.", }
    }
}

/// Lazily allocated O(1) open-addressing hash table for active streams (`sid == 0` = empty sentinel, backward-shift delete)
/// with zero-allocation intrusive O(1) writable-stream urgency buckets.
#[derive(Clone, Debug)]
struct StreamTable {
    slots: Vec<StreamEntry>,
    len: usize,
    w_head: [u32; 8],
    w_tail: [u32; 8],
    w_mask: u8,
}

c_items! {
    impl StreamTable {
        #[inline(always)] const fn new() -> Self { Self { slots: Vec::new(), len: 0, w_head: [0; 8], w_tail: [0; 8], w_mask: 0 } }
        #[inline(always)] const fn len(&self) -> usize { self.len }
        #[inline(always)] const fn bucket(sid: u32, mask: usize) -> usize { hash_stream_id(sid, mask) }
        #[inline(always)] fn find_slot(&self, sid: u32) -> Option<usize> {
            if self.len == 0 { return None; }
            let (mask, mut i) = (self.slots.len() - 1, Self::bucket(sid, self.slots.len() - 1));
            loop {
                let id = self.slots[i].sid;
                if id == sid { return Some(i); }
                if id == 0 { return None; }
                i = (i + 1) & mask;
            }
        }
        #[inline(always)] fn get(&self, sid: u32) -> Option<&StreamEntry> { self.find_slot(sid).map(|i| &self.slots[i]) }
        #[inline(always)] fn get_mut(&mut self, sid: u32) -> Option<&mut StreamEntry> { self.find_slot(sid).map(|i| &mut self.slots[i]) }
        #[cold] #[inline(never)] fn grow(&mut self) {
            let new_cap = (self.slots.len() * 2).max(16);
            let (mut next, mask) = (alloc::vec![StreamEntry::EMPTY; new_cap], new_cap - 1);
            for entry in &self.slots {
                if entry.sid != 0 {
                    let mut i = Self::bucket(entry.sid, mask);
                    while next[i].sid != 0 { i = (i + 1) & mask; }
                    next[i] = *entry;
                }
            }
            self.slots = next;
        }
        #[inline] fn insert(&mut self, entry: StreamEntry) {
            if self.slots.is_empty() || (self.len + 1) * 4 > self.slots.len() * 3 { self.grow(); }
            let (mask, mut i) = (self.slots.len() - 1, Self::bucket(entry.sid, self.slots.len() - 1));
            while self.slots[i].sid != 0 {
                if self.slots[i].sid == entry.sid { self.slots[i] = entry; return; }
                i = (i + 1) & mask;
            }
            self.slots[i] = entry;
            self.len += 1;
        }
        #[inline] fn remove_at(&mut self, i: usize) -> StreamEntry {
            let (removed, mask) = (self.slots[i], self.slots.len() - 1);
            self.slots[i].sid = 0;
            self.len -= 1;
            let (mut hole, mut cur) = (i, (i + 1) & mask);
            while self.slots[cur].sid != 0 {
                let home = Self::bucket(self.slots[cur].sid, mask);
                if (hole.wrapping_sub(home) & mask) < (cur.wrapping_sub(home) & mask) {
                    self.slots[hole] = self.slots[cur];
                    self.slots[cur].sid = 0;
                    hole = cur;
                }
                cur = (cur + 1) & mask;
            }
            removed
        }
        #[inline] fn try_for_each_mut(&mut self, mut f: impl FnMut(&mut StreamEntry) -> Result<(), H2Error>) -> Result<(), H2Error> {
            for e in &mut self.slots { if e.sid != 0 { f(e)?; } }
            Ok(())
        }
    }
}

/// RFC 9113 HTTP/2 connection and stream state machine supporting both server and client roles.
#[derive(Clone, Debug)]
pub struct H2Connection {
    config: H2Config,
    preface_received: bool,
    remote_settings_received: bool,
    local_settings_sent: bool,
    conn_window_announced: bool,
    remote_enable_connect_protocol: bool,
    local_no_rfc7540_priorities: Option<bool>,
    remote_no_rfc7540_priorities: Option<bool>,
    hpack: HpackDecoder,
    scratch: HeaderBlockScratch,
    outbound: Option<Box<OutboundEncoder>>,
    primary_stream: StreamEntry,
    streams: StreamTable,
    cold: Option<Box<ColdQueues>>,
    last_remote_stream_id: u32,
    last_local_stream_id: u32,
    next_local_stream_id: u32,
    conn_recv_window: i64,
    conn_send_window: i64,
    pending_conn_release: u32,
    last_data_flow_len: u32,
    remote_initial_window_size: u32,
    remote_max_frame_size: u32,
    remote_max_header_list_size: Option<u32>,
    active_max_frame_size: u32,
    active_max_concurrent_streams: u32,
    active_max_header_list_size: usize,
    active_initial_window_size: u32,
    remote_header_table_size: usize,
    outbound_pending_min: Option<u32>,
    outbound_pending_final: Option<u32>,
    remote_max_concurrent_streams: Option<u32>,
    local_goaway_last_stream_id: Option<u32>,
    remote_goaway_last_stream_id: Option<u32>,
    rst_stream_count: u32,
    clean_stream_completions: u8,
    control_frame_streak: u32,
    last_stream_error: Option<StreamErrorContext>,
    continuation: Option<ContinuationState>,
}

impl_default!(H2Connection => Self::new(H2Config::new()));

#[inline(always)]
const fn is_entry_writable(e: &StreamEntry) -> bool {
    e.sid != 0 && e.send_window > 0 && matches!(e.state, StreamState::Open | StreamState::HalfClosedRemote)
}

impl H2Connection {
    /// Creates a new [`H2Connection`] using `config` (defaults to [`H2Role::Server`]).
    pub fn new(mut config: H2Config) -> Self {
        config.max_frame_size = config.max_frame_size.clamp(MIN_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE);
        config.initial_window_size = config.initial_window_size.min(MAX_WINDOW_SIZE);
        config.initial_connection_window_size = config.initial_connection_window_size.clamp(DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE);
        config.window_update_threshold = config.window_update_threshold.min(MAX_WINDOW_SIZE);
        config.header_security.allow_extended_connect = config.enable_connect_protocol;
        let next_local_stream_id = if config.role == H2Role::Client { 1 } else { 2 };
        let conn_recv_window = config.initial_connection_window_size as i64;
        let conn_window_announced = config.initial_connection_window_size == DEFAULT_INITIAL_WINDOW_SIZE;
        let remote_header_table_size = DEFAULT_HEADER_TABLE_SIZE.min(config.header_table_size);
        let active_max_frame_size = config.max_frame_size;
        let active_max_concurrent_streams = config.max_concurrent_streams;
        let active_max_header_list_size = config.max_header_list_size;
        let active_initial_window_size = config.initial_window_size;
        Self {
            hpack: HpackDecoder::new(config.header_table_size),
            scratch: HeaderBlockScratch::new(),
            outbound: None,
            primary_stream: StreamEntry::EMPTY,
            streams: StreamTable::new(),
            cold: None,
            last_remote_stream_id: 0,
            last_local_stream_id: 0,
            next_local_stream_id,
            conn_recv_window,
            conn_send_window: DEFAULT_INITIAL_WINDOW_SIZE as i64,
            pending_conn_release: 0,
            last_data_flow_len: 0,
            conn_window_announced,
            remote_initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            remote_max_frame_size: MIN_MAX_FRAME_SIZE,
            remote_max_header_list_size: None,
            active_max_frame_size,
            active_max_concurrent_streams,
            active_max_header_list_size,
            active_initial_window_size,
            remote_header_table_size,
            outbound_pending_min: None,
            outbound_pending_final: None,
            remote_max_concurrent_streams: None,
            remote_enable_connect_protocol: false,
            local_no_rfc7540_priorities: None,
            remote_no_rfc7540_priorities: None,
            local_goaway_last_stream_id: None,
            remote_goaway_last_stream_id: None,
            rst_stream_count: 0,
            clean_stream_completions: 0,
            control_frame_streak: 0,
            last_stream_error: None,
            continuation: None,
            config,
            preface_received: false,
            remote_settings_received: false,
            local_settings_sent: false,
        }
    }

    c_items! {
        /// Creates a new client-role [`H2Connection`] with the given [`H2Config`].
        pub fn new_client(config: H2Config) -> Self { Self::new(config.with_role(H2Role::Client)) }
        /// Creates a new [`H2Connection`] with an explicit [`H2Role`].
        pub fn with_role(config: H2Config, role: H2Role) -> Self { Self::new(config.with_role(role)) }
        /// Marks `stream_id` as locally closed (e.g. after sending a response with `END_STREAM`).
        pub fn close_local(&mut self, stream_id: u32) { self.close_stream_side(stream_id, StreamState::HalfClosedRemote, StreamState::HalfClosedLocal); }
        /// Appends the 24-byte client connection preface to `out` (client role only).
        pub fn write_client_preface(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError); write_client_preface(out) }
        /// Accepts a cleartext HTTP/1.1 `Upgrade: h2c` from an already-parsed `marbhttp-header` [`RequestN`].
        pub fn from_h2c_upgrade_request<const N: usize>(config: H2Config, raw: &[u8], req: &RequestN<N>) -> Result<(Self, H2RequestHead), H2Error> {
            let mut conn = Self::new(config);
            let head = conn.init_h2c_upgrade(raw, req.version, req.method, req.path, req.headers_slice(), None)?;
            Ok((conn, head))
        }
        /// Encodes a client request (`HEADERS` + `CONTINUATION` if needed) into `out`, returning the allocated odd stream ID.
        pub fn send_request(&mut self, headers: &[(&[u8], &[u8])], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> { let (m, p, sz) = scan_req_meta(headers.iter().copied()); self.send_request_inner(end_stream, m, p, sz, out, |enc, buf| enc.encode_into(headers, buf)) }
        /// Encodes a client request with per-header [`IndexingMode`] control into `out`, returning the allocated odd stream ID.
        pub fn send_request_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> { let (m, p, sz) = scan_req_meta(headers.iter().map(|&(n, v, _)| (n, v))); self.send_request_inner(end_stream, m, p, sz, out, |enc, buf| enc.encode_headers_with_modes(headers, buf)) }
        /// Encodes a server final response (`HEADERS` + `CONTINUATION` if needed) into `out`.
        pub fn send_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { let sz = validate_response_outbound(headers.iter().copied())?; self.send_response_inner(stream_id, end_stream, sz, out, |enc, buf| enc.encode_into(headers, buf)) }
        /// Encodes a server final response with per-header [`IndexingMode`] control into `out`.
        pub fn send_response_with_modes(&mut self, stream_id: u32, headers: &[(&[u8], &[u8], IndexingMode)], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { let sz = validate_response_outbound(headers.iter().map(|&(n, v, _)| (n, v)))?; self.send_response_inner(stream_id, end_stream, sz, out, |enc, buf| enc.encode_headers_with_modes(headers, buf)) }
        /// Encodes trailing `HEADERS` (`END_STREAM`, splitting into `CONTINUATION` if needed) into `out`.
        pub fn send_trailers(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { let sz = validate_trailers_outbound(headers.iter().copied())?; self.send_trailers_inner(stream_id, sz, out, |enc, buf| enc.encode_into(headers, buf)) }
        /// Encodes trailing `HEADERS` with per-header [`IndexingMode`] control into `out`.
        pub fn send_trailers_with_modes(&mut self, stream_id: u32, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { let sz = validate_trailers_outbound(headers.iter().map(|&(n, v, _)| (n, v)))?; self.send_trailers_inner(stream_id, sz, out, |enc, buf| enc.encode_headers_with_modes(headers, buf)) }
        /// Encodes a `SETTINGS ACK` frame into `out`.
        pub fn send_settings_ack(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { encode_frame(&Frame::Settings { ack: true, payload: &[] }, out) }
        /// Encodes a `PING` or `PING ACK` frame into `out`.
        pub fn send_ping(&mut self, opaque_data: [u8; 8], ack: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { encode_frame(&Frame::Ping { ack, opaque_data }, out) }
        /// Replenishes the connection (`stream_id == 0`) or stream receive window and encodes a `WINDOW_UPDATE` frame into `out`.
        ///
        /// Transactional: if `out` overflows (`BufferTooSmall`), no window state is mutated.
        pub fn send_window_update(&mut self, stream_id: u32, increment: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            ensure!(increment != 0 && increment <= MAX_WINDOW_SIZE, H2Error::WindowOverflow);
            if stream_id == 0 {
                ensure!(self.conn_recv_window + (increment as i64) <= MAX_WINDOW_SIZE as i64, H2Error::WindowOverflow);
                let written = encode_frame(&Frame::WindowUpdate { stream_id: 0, increment }, out)?;
                self.conn_recv_window += increment as i64;
                self.pending_conn_release = self.pending_conn_release.saturating_sub(increment);
                return Ok(written);
            }
            let next = (self.active_stream_mut(stream_id)?.recv_window as i64) + (increment as i64);
            ensure!(next <= MAX_WINDOW_SIZE as i64, H2Error::WindowOverflow);
            let written = encode_frame(&Frame::WindowUpdate { stream_id, increment }, out)?;
            if let Some(e) = self.get_stream_mut(stream_id) {
                e.recv_window = next as i32;
                e.pending_release = e.pending_release.saturating_sub(increment);
            }
            Ok(written)
        }
        /// Resets `stream_id`, removes it from active streams, records it in the local-reset grace window, and encodes a `RST_STREAM` frame into `out`.
        pub fn send_rst_stream(&mut self, stream_id: u32, error_code: ErrorCode, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            ensure!(stream_id != 0 && (self.get_stream(stream_id).is_some() || self.is_known_closed(stream_id)), H2Error::ProtocolError);
            let w = encode_frame(&Frame::RstStream { stream_id, error_code }, out)?;
            self.remove_stream(stream_id);
            self.record_local_reset(stream_id);
            Ok(w)
        }
        /// Records `last_stream_id` (preventing new peer streams above it) and encodes a `GOAWAY` frame into `out`.
        pub fn send_goaway(&mut self, last_stream_id: u32, error_code: ErrorCode, debug_data: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { ensure!(last_stream_id <= 0x7FFF_FFFF, H2Error::InvalidStreamId); ensure!(self.local_goaway_last_stream_id.is_none_or(|p| last_stream_id <= p), H2Error::ProtocolError); let w = encode_frame(&Frame::GoAway { last_stream_id, error_code, debug_data }, out)?; self.local_goaway_last_stream_id = Some(last_stream_id); Ok(w) }
        /// Phase 1 of RFC 9113 §6.8 two-phase graceful shutdown: sends `GOAWAY(2^31 - 1, NO_ERROR)` plus a `PING` probe so in-flight client streams complete cleanly.
        pub fn begin_graceful_shutdown(&mut self, ping_data: [u8; 8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            let prev_goaway = self.local_goaway_last_stream_id;
            write_atomic(out, |out| self.send_goaway(0x7FFF_FFFF, ErrorCode::NoError, &[], out).and_then(|_| self.send_ping(ping_data, false, out)).map(|_| ())).inspect_err(|_| {
                self.local_goaway_last_stream_id = prev_goaway;
            })
        }
        /// Phase 2 of RFC 9113 §6.8 two-phase graceful shutdown (after `PING ACK`): sends `GOAWAY(last_remote_stream_id, NO_ERROR)` refusing any higher peer streams.
        pub fn finish_graceful_shutdown(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { self.send_goaway(self.last_remote_stream_id, ErrorCode::NoError, &[], out) }
        /// Returns `true` when a final `GOAWAY` (`last_stream_id < 2^31 - 1`) has been sent and all active streams have drained.
        #[inline] pub fn is_drained(&self) -> bool { self.local_goaway_last_stream_id.is_some_and(|last| last < 0x7FFF_FFFF) && self.active_stream_count() == 0 }
        /// Encodes an RFC 9218 `PRIORITY_UPDATE` frame (`0x10`) for `prioritized_element_id` into `out`.
        pub fn send_priority_update(&mut self, prioritized_element_id: u32, priority_field_value: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { encode_frame(&Frame::PriorityUpdate { push: false, prioritized_element_id, priority_field_value }, out) }
        /// Verifies and consumes the 24-byte client connection preface from `buf`.
        pub fn feed_preface(&mut self, buf: &[u8]) -> Result<usize, H2Error> { let c = crate::frame::verify_preface(buf)?; self.preface_received = true; Ok(c) }
        /// Consumes and returns the most recent stream-level [`StreamErrorContext`], if any.
        #[inline] pub fn take_last_stream_error(&mut self) -> Option<StreamErrorContext> { self.last_stream_error.take() }
        /// Returns the RFC 9218 [`StreamPriority`] associated with `stream_id` (active, pending idle, or default `u=3, i=?0`).
        #[inline] pub fn stream_priority(&self, stream_id: u32) -> StreamPriority {
            if let Some(e) = self.get_stream(stream_id) { return e.priority; }
            self.cold.as_ref().and_then(|c| c.pending_priorities.iter().find(|&&(id, _)| id == stream_id)).map_or_else(StreamPriority::default, |&(_, p)| p)
        }
        /// Updates the RFC 9218 [`StreamPriority`] of an active stream, returning `true` if the stream was active.
        #[inline] pub fn set_stream_priority(&mut self, stream_id: u32, priority: StreamPriority) -> bool {
            let new_prio = StreamPriority { urgency: priority.urgency.min(7), incremental: priority.incremental };
            let Some(e) = self.get_stream_mut(stream_id) else { return false };
            let old_u = e.priority.urgency.min(7) as usize;
            let new_u = new_prio.urgency as usize;
            if old_u == new_u {
                e.priority = new_prio;
                return true;
            }
            let was_linked = (e.flags & FLAG_WRITABLE_LINKED) != 0;
            if was_linked {
                self.unlink_writable_entry(stream_id, old_u);
            }
            if let Some(e) = self.get_stream_mut(stream_id) {
                e.priority = new_prio;
                if is_entry_writable(e) {
                    self.link_writable_entry(stream_id, new_u);
                }
            }
            true
        }
        #[inline(always)] const fn is_peer_initiated(&self, sid: u32) -> bool { sid > 0 && ((sid & 1) == 1) == matches!(self.config.role, H2Role::Server) }
        #[inline(always)] const fn is_local_initiated(&self, sid: u32) -> bool { sid > 0 && ((sid & 1) == 1) == matches!(self.config.role, H2Role::Client) }
        #[inline(always)] const fn is_known_closed(&self, sid: u32) -> bool { (self.is_peer_initiated(sid) && sid <= self.last_remote_stream_id) || (self.is_local_initiated(sid) && sid <= self.last_local_stream_id) }
        #[inline(always)] fn get_stream(&self, sid: u32) -> Option<&StreamEntry> {
            if self.primary_stream.sid == sid && sid != 0 { return Some(&self.primary_stream); }
            self.streams.get(sid)
        }
        #[inline(always)] fn get_stream_mut(&mut self, sid: u32) -> Option<&mut StreamEntry> {
            if self.primary_stream.sid == sid && sid != 0 { return Some(&mut self.primary_stream); }
            self.streams.get_mut(sid)
        }
        #[inline(always)] fn remove_stream(&mut self, sid: u32) -> bool {
            if self.primary_stream.sid == sid && sid != 0 {
                let (flags, prev, next, u) = (self.primary_stream.flags, self.primary_stream.w_prev, self.primary_stream.w_next, self.primary_stream.priority.urgency.min(7) as usize);
                self.primary_stream.sid = 0;
                if (flags & FLAG_WRITABLE_LINKED) != 0 {
                    self.unlink_writable_links(prev, next, u);
                }
                return true;
            }
            if let Some(slot) = self.streams.find_slot(sid) {
                let e = self.streams.remove_at(slot);
                if (e.flags & FLAG_WRITABLE_LINKED) != 0 {
                    self.unlink_writable_links(e.w_prev, e.w_next, e.priority.urgency.min(7) as usize);
                }
                return true;
            }
            false
        }
        #[inline] fn record_clean_completion(&mut self) {
            if self.rst_stream_count > 0 {
                self.clean_stream_completions = self.clean_stream_completions.wrapping_add(1);
                if self.clean_stream_completions >= RST_DECAY_CLEAN_STREAMS {
                    self.clean_stream_completions = 0;
                    self.rst_stream_count -= 1;
                }
            }
        }
        #[cold] #[inline(never)] fn record_local_reset(&mut self, sid: u32) {
            let q = &mut self.cold.get_or_insert_with(|| Box::new(ColdQueues::default())).local_reset_streams;
            if q.len() >= MAX_LOCAL_RESET_STREAMS {
                q.pop_front();
            }
            q.push_back(sid);
        }
        #[inline] fn is_locally_reset(&self, sid: u32) -> bool {
            self.cold.as_deref().is_some_and(|c| c.local_reset_streams.contains(&sid))
        }
        #[inline] fn active_stream_mut(&mut self, sid: u32) -> Result<&mut StreamEntry, H2Error> { let c = self.is_known_closed(sid); self.get_stream_mut(sid).ok_or(if c { H2Error::StreamClosed } else { H2Error::ProtocolError }) }
        #[inline] fn fail_stream<T>(&mut self, sid: u32, res: Result<T, H2Error>) -> Result<T, H2Error> { res.inspect_err(|_| { self.remove_stream(sid); }) }
        #[inline] fn close_stream_remote(&mut self, sid: u32) { self.close_stream_side(sid, StreamState::HalfClosedLocal, StreamState::HalfClosedRemote); }
        #[inline(always)] fn record_control_frame(&mut self) -> Result<(), H2Error> { self.control_frame_streak = self.control_frame_streak.saturating_add(1); ensure!(self.control_frame_streak <= self.config.max_control_frames, H2Error::ControlFrameLimitExceeded); Ok(()) }
    }

    pub_getters! {
        #[inline] const config(&self) -> &H2Config => &self.config, "Returns the active [`H2Config`].";
        #[inline] const role(&self) -> H2Role => self.config.role, "Returns the endpoint [`H2Role`].";
        #[inline] const preface_received(&self) -> bool => self.preface_received, "Returns `true` after the 24-byte client connection preface has been verified.";
        #[inline] const remote_settings_received(&self) -> bool => self.remote_settings_received, "Returns `true` after the peer's initial non-ACK `SETTINGS` frame has been processed.";
        #[inline] const conn_send_window(&self) -> i64 => self.conn_send_window, "Returns the current connection-level send window.";
        #[inline] const conn_recv_window(&self) -> i64 => self.conn_recv_window, "Returns the current connection-level receive window.";
        #[inline] const last_data_flow_len(&self) -> u32 => self.last_data_flow_len, "Returns the total flow-controlled byte length (including padding) of the most recent `DATA` frame.";
        #[inline] const rst_stream_count(&self) -> u32 => self.rst_stream_count, "Returns the total number of `RST_STREAM` frames and peer-induced stream errors observed on this connection.";
        #[inline] const last_stream_error(&self) -> Option<StreamErrorContext> => self.last_stream_error, "Returns the [`StreamErrorContext`] of the most recent stream-level error, if any.";
        #[inline] const remote_initial_window_size(&self) -> u32 => self.remote_initial_window_size, "Returns the peer's advertised `SETTINGS_INITIAL_WINDOW_SIZE`.";
        #[inline] const remote_max_frame_size(&self) -> u32 => self.remote_max_frame_size, "Returns the peer's advertised `SETTINGS_MAX_FRAME_SIZE`.";
        #[inline] const remote_max_header_list_size(&self) -> Option<usize> => match self.remote_max_header_list_size { Some(v) => Some(v as usize), None => None }, "Returns the peer's advertised `SETTINGS_MAX_HEADER_LIST_SIZE`, if any.";
        #[inline] const remote_header_table_size(&self) -> usize => self.remote_header_table_size, "Returns the effective outbound HPACK dynamic table size (clamped to local cap).";
        #[inline] pending_settings_acks(&self) -> u32 => self.cold.as_ref().map_or(0, |c| c.pending_local_settings.len() as u32), "Returns the number of unacknowledged local `SETTINGS` frames in flight.";
        #[inline] const local_enable_connect_protocol(&self) -> bool => self.config.enable_connect_protocol, "Returns whether RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL` is enabled locally.";
        #[inline] const peer_enable_connect_protocol(&self) -> bool => self.remote_enable_connect_protocol, "Returns whether the peer has advertised RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`.";
        #[inline] const local_no_rfc7540_priorities(&self) -> bool => match self.local_no_rfc7540_priorities { Some(v) => v, None => self.config.no_rfc7540_priorities }, "Returns whether RFC 9218 `SETTINGS_NO_RFC7540_PRIORITIES` is enabled locally.";
        #[inline] const peer_no_rfc7540_priorities(&self) -> bool => matches!(self.remote_no_rfc7540_priorities, Some(true)), "Returns whether the peer has advertised RFC 9218 `SETTINGS_NO_RFC7540_PRIORITIES = 1`.";
        #[inline] const last_remote_stream_id(&self) -> u32 => self.last_remote_stream_id, "Returns the highest peer-initiated stream identifier processed so far.";
        #[inline] const last_local_stream_id(&self) -> u32 => self.last_local_stream_id, "Returns the highest locally-initiated stream identifier sent so far.";
        #[inline] const local_goaway_last_stream_id(&self) -> Option<u32> => self.local_goaway_last_stream_id, "Returns the `last_stream_id` sent in our `GOAWAY` frame, if any.";
        #[inline] const remote_goaway_last_stream_id(&self) -> Option<u32> => self.remote_goaway_last_stream_id, "Returns the `last_stream_id` received in a peer `GOAWAY` frame, if any.";
        #[inline] const header_scratch(&self) -> &HeaderBlockScratch => &self.scratch, "Returns the reusable [`HeaderBlockScratch`] containing the most recently decoded header block.";
        #[inline] const active_stream_count(&self) -> usize => ((self.primary_stream.sid != 0) as usize) + self.streams.len(), "Returns the number of currently active (non-closed) streams.";
        #[inline] stream_recv_window(&self, stream_id: u32) -> Option<i64> => self.get_stream(stream_id).map(|e| e.recv_window as i64), "Returns the current receive flow-control window of active `stream_id`, if open.";
        #[inline] stream_send_window(&self, stream_id: u32) -> Option<i64> => self.get_stream(stream_id).map(|e| e.send_window as i64), "Returns the current send flow-control window of active `stream_id`, if open.";
        #[inline] available_send_window(&self, stream_id: u32) -> Option<usize> => self.get_stream(stream_id).map(|e| self.conn_send_window.min(e.send_window as i64).max(0) as usize), "Returns the minimum of connection and stream send windows for active `stream_id` (`0` if blocked).";
        stream_state(&self, stream_id: u32) -> StreamState => self.get_stream(stream_id).map_or_else(|| if self.is_known_closed(stream_id) { StreamState::Closed } else { StreamState::Idle }, |e| e.state), "Returns the current [`StreamState`] of `stream_id`.";
    }

    c_items! {
        #[inline(always)] fn link_writable_entry(&mut self, sid: u32, u: usize) {
            let tail = self.streams.w_tail[u];
            let Some(e) = self.get_stream_mut(sid) else { return };
            if (e.flags & FLAG_WRITABLE_LINKED) != 0 { return; }
            (e.w_prev, e.w_next, e.flags) = (tail, 0, e.flags | FLAG_WRITABLE_LINKED);
            if tail == 0 { self.streams.w_head[u] = sid; } else if let Some(te) = self.get_stream_mut(tail) { te.w_next = sid; }
            self.streams.w_tail[u] = sid;
            self.streams.w_mask |= 1u8 << u;
        }
        #[inline(always)] fn unlink_writable_links(&mut self, prev: u32, next: u32, u: usize) {
            if prev == 0 { self.streams.w_head[u] = next; } else if let Some(pe) = self.get_stream_mut(prev) { pe.w_next = next; }
            if next == 0 { self.streams.w_tail[u] = prev; } else if let Some(ne) = self.get_stream_mut(next) { ne.w_prev = prev; }
            if self.streams.w_head[u] == 0 { self.streams.w_mask &= !(1u8 << u); }
        }
        #[inline(always)] fn unlink_writable_entry(&mut self, sid: u32, u: usize) {
            let Some(e) = self.get_stream_mut(sid) else { return };
            if (e.flags & FLAG_WRITABLE_LINKED) == 0 { return; }
            let (prev, next) = (e.w_prev, e.w_next);
            (e.w_prev, e.w_next, e.flags) = (0, 0, e.flags & !FLAG_WRITABLE_LINKED);
            self.unlink_writable_links(prev, next, u);
        }
        #[cold] #[inline(never)] fn refresh_writable_after_window_delta(&mut self) {
            (self.streams.w_head, self.streams.w_tail, self.streams.w_mask) = ([0; 8], [0; 8], 0);
            if self.primary_stream.sid != 0 {
                (self.primary_stream.flags, self.primary_stream.w_prev, self.primary_stream.w_next) = (self.primary_stream.flags & !FLAG_WRITABLE_LINKED, 0, 0);
                if is_entry_writable(&self.primary_stream) { self.link_writable_entry(self.primary_stream.sid, self.primary_stream.priority.urgency.min(7) as usize); }
            }
            for i in 0..self.streams.slots.len() {
                let sid = self.streams.slots[i].sid;
                if sid != 0 {
                    let e = &mut self.streams.slots[i];
                    (e.flags, e.w_prev, e.w_next) = (e.flags & !FLAG_WRITABLE_LINKED, 0, 0);
                    if is_entry_writable(e) { let u = e.priority.urgency.min(7) as usize; self.link_writable_entry(sid, u); }
                }
            }
        }
        /// Returns the highest-priority active writable stream with positive send window (RFC 9218 urgency order) in O(1).
        #[inline(always)] pub fn next_writable_stream(&self) -> Option<u32> {
            if self.conn_send_window <= 0 || self.streams.w_mask == 0 { return None; }
            Some(self.streams.w_head[self.streams.w_mask.trailing_zeros() as usize])
        }
        #[cold] #[inline(never)] fn record_stream_error(&mut self, stream_id: u32, err: H2Error) -> H2Error {
            self.last_stream_error = Some(StreamErrorContext { stream_id, error_code: err.error_code(), error: err });
            self.rst_stream_count = self.rst_stream_count.saturating_add(1);
            if self.rst_stream_count > self.config.max_rst_stream_per_conn { return H2Error::RapidResetLimitExceeded; }
            if let Err(limit_err) = self.record_control_frame() { return limit_err; }
            err
        }
        #[inline] fn check_remote_header_list_size(&self, list_size: usize) -> Result<(), H2Error> { ensure!(self.remote_max_header_list_size.is_none_or(|max| list_size <= max as usize), H2Error::HeaderListTooLarge); Ok(()) }
        #[inline(always)] fn ensure_outbound(&mut self) -> &mut OutboundEncoder {
            let (cap, default_cap) = (self.remote_header_table_size, DEFAULT_HEADER_TABLE_SIZE.min(self.config.header_table_size));
            let (pmin, pfin) = (self.outbound_pending_min.take(), self.outbound_pending_final.take());
            self.outbound.get_or_insert_with(|| {
                let mut hpack = HpackEncoder::new(if pmin.is_some() { default_cap } else { cap });
                if let Some(m) = pmin { hpack.set_max_table_size(m as usize); if let Some(f) = pfin { hpack.set_max_table_size(f as usize); } }
                Box::new(OutboundEncoder { hpack, buf: Vec::new() })
            })
        }
        #[cold] #[inline(never)] fn encode_and_write_headers_checked(&mut self, stream_id: u32, end_stream: bool, out: &mut (impl ByteSink + ?Sized), encode: impl FnOnce(&mut HpackEncoder, &mut Vec<u8>)) -> Result<usize, H2Error> {
            let (max_f, had_outbound, saved_min, saved_fin) = (self.remote_max_frame_size, self.outbound.is_some(), self.outbound_pending_min, self.outbound_pending_final);
            let ob = self.ensure_outbound();
            let snapshot = if had_outbound && (ob.hpack.dynamic_table().max_size() > 0 || ob.hpack.has_pending_size_updates()) { Some(ob.hpack.clone()) } else { None };
            ob.buf.clear();
            encode(&mut ob.hpack, &mut ob.buf);
            match write_header_frames(stream_id, end_stream, &ob.buf, max_f, out) {
                Ok(w) => Ok(w),
                Err(e) => {
                    if had_outbound { if let Some(prev) = snapshot { ob.hpack = prev; } } else { self.outbound = None; }
                    (self.outbound_pending_min, self.outbound_pending_final) = (saved_min, saved_fin);
                    Err(e)
                }
            }
        }
        #[inline] fn encode_and_write_headers(&mut self, stream_id: u32, end_stream: bool, list_size: usize, out: &mut (impl ByteSink + ?Sized), encode: impl FnOnce(&mut HpackEncoder, &mut Vec<u8>)) -> Result<usize, H2Error> {
            let (max_f, max_encoded, start) = (self.remote_max_frame_size, list_size.saturating_add(24), out.len());
            let max_wire = max_encoded.div_ceil(max_f as usize).max(1).saturating_mul(FRAME_HEADER_LEN).saturating_add(max_encoded);
            if out.try_claim_slice(max_wire).is_some() {
                out.truncate(start);
                let ob = self.ensure_outbound();
                ob.buf.clear();
                encode(&mut ob.hpack, &mut ob.buf);
                return write_header_frames(stream_id, end_stream, &ob.buf, max_f, out);
            }
            self.encode_and_write_headers_checked(stream_id, end_stream, out, encode)
        }
        #[inline] fn take_pending_priority(&mut self, stream_id: u32) -> Option<StreamPriority> {
            let v = &mut self.cold.as_mut()?.pending_priorities;
            let pos = v.iter().position(|&(id, _)| id == stream_id)?;
            Some(v.swap_remove(pos).1)
        }
        #[inline] fn record_pending_priority(&mut self, stream_id: u32, priority: StreamPriority) {
            let v = &mut self.cold.get_or_insert_with(|| Box::new(ColdQueues::default())).pending_priorities;
            if let Some(slot) = v.iter_mut().find(|(id, _)| *id == stream_id) { slot.1 = priority; return; }
            if v.len() < MAX_PENDING_PRIORITIES { v.push((stream_id, priority)); }
        }
        #[inline] fn insert_stream(&mut self, stream_id: u32, init: StreamInit) -> Result<(), H2Error> {
            let mut entry = StreamEntry::new(stream_id, self.active_initial_window_size, self.remote_initial_window_size, self.config.max_body, init)?;
            if is_entry_writable(&entry) {
                let u = entry.priority.urgency.min(7) as usize;
                let tail = self.streams.w_tail[u];
                (entry.w_prev, entry.flags) = (tail, entry.flags | FLAG_WRITABLE_LINKED);
                if tail == 0 { self.streams.w_head[u] = stream_id; } else if let Some(te) = self.get_stream_mut(tail) { te.w_next = stream_id; }
                self.streams.w_tail[u] = stream_id;
                self.streams.w_mask |= 1u8 << u;
            }
            if self.primary_stream.sid == 0 { self.primary_stream = entry; } else { self.streams.insert(entry); }
            Ok(())
        }
        #[inline] fn close_stream_side(&mut self, stream_id: u32, expected_other: StreamState, next_state: StreamState) {
            let (should_remove, unlink) = if let Some(e) = self.get_stream_mut(stream_id) {
                if e.state == expected_other {
                    (true, None)
                } else {
                    e.state = next_state;
                    if next_state == StreamState::HalfClosedLocal && (e.flags & FLAG_WRITABLE_LINKED) != 0 {
                        let info = (e.w_prev, e.w_next, e.priority.urgency.min(7) as usize);
                        (e.w_prev, e.w_next, e.flags) = (0, 0, e.flags & !FLAG_WRITABLE_LINKED);
                        (false, Some(info))
                    } else { (false, None) }
                }
            } else { return; };
            if should_remove { self.remove_stream(stream_id); self.record_clean_completion(); }
            else if let Some((prev, next, u)) = unlink { self.unlink_writable_links(prev, next, u); }
        }
        #[inline] fn writable_stream(&self, stream_id: u32, expect_headers_sent: bool) -> Result<&StreamEntry, H2Error> {
            let entry = self.get_stream(stream_id).ok_or(if self.is_known_closed(stream_id) { H2Error::StreamClosed } else { H2Error::ProtocolError })?;
            ensure!(matches!(entry.state, StreamState::Open | StreamState::HalfClosedRemote), H2Error::StreamClosed);
            ensure!(entry.local_headers_sent() == expect_headers_sent, H2Error::ProtocolError);
            Ok(entry)
        }
        #[cold] #[inline(never)] fn from_h2c_upgrade_large(config: H2Config, raw: &[u8]) -> Result<(Self, H2RequestHead, usize), H2Error> {
            let mut req = Http1Request::default();
            let SecureStatus::Complete(outcome) = parse_request_secure(raw, &mut req, &config.header_security)? else { return Err(H2Error::Incomplete) };
            let mut conn = Self::new(config);
            let head = conn.init_h2c_upgrade(raw, req.version, req.method, req.path, req.headers_slice(), Some((outcome.host, outcome.is_chunked, outcome.content_length)))?;
            Ok((conn, head, outcome.consumed))
        }
        /// Accepts a cleartext HTTP/1.1 `Upgrade: h2c` request from raw wire bytes (RFC 7540 §3.2).
        pub fn from_h2c_upgrade(config: H2Config, raw: &[u8]) -> Result<(Self, H2RequestHead, usize), H2Error> {
            ensure!(config.allow_h2c_upgrade, H2Error::H2cUpgradeDisabled);
            let mut req16 = RequestN::<16>::default();
            match parse_request_secure(raw, &mut req16, &config.header_security) {
                Ok(SecureStatus::Complete(outcome)) => {
                    let mut conn = Self::new(config);
                    let head = conn.init_h2c_upgrade(raw, req16.version, req16.method, req16.path, req16.headers_slice(), Some((outcome.host, outcome.is_chunked, outcome.content_length)))?;
                    Ok((conn, head, outcome.consumed))
                }
                Ok(SecureStatus::Partial) => Err(H2Error::Incomplete),
                Err(marbhttp_header_secure::SecureError::TooLarge) if config.header_security.max_headers > 16 => Self::from_h2c_upgrade_large(config, raw),
                Err(e) => Err(e.into()),
            }
        }
        #[inline(always)] fn init_h2c_upgrade(&mut self, raw: &[u8], version: u8, method_span: Span, path_span: Span, headers: &[SpanHeader], prevalidated: Option<(Option<Span>, bool, Option<u64>)>) -> Result<H2RequestHead, H2Error> {
            ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
            ensure!(self.config.max_concurrent_streams > 0, H2Error::MaxConcurrentStreamsExceeded);
            let mut settings_buf = SettingsBuf::new();
            let head = validate_and_extract_h2c_upgrade(raw, (version, method_span, path_span, headers), prevalidated, &self.config, &mut settings_buf, &mut self.scratch)?;
            self.apply_remote_settings(settings_buf.as_slice())?;
            self.last_remote_stream_id = 1;
            let method = head.request_method(&self.scratch);
            self.insert_stream(1, StreamInit { state: StreamState::HalfClosedRemote, expected: head.content_length, headers_received: true, local_headers_sent: false, method, priority: StreamPriority::default() })?;
            Ok(head)
        }
        /// Replenishes the connection (`stream_id == 0`) or stream (`stream_id > 0`) receive flow-control window after the application consumes `DATA` and emits a `WINDOW_UPDATE` frame.
        pub fn replenish_recv_window(&mut self, stream_id: u32, increment: u32) -> Result<(), H2Error> {
            ensure!(increment != 0 && increment <= MAX_WINDOW_SIZE, H2Error::WindowOverflow);
            if stream_id == 0 {
                add_window(&mut self.conn_recv_window, increment as i64)?;
                self.pending_conn_release = self.pending_conn_release.saturating_sub(increment);
                Ok(())
            } else {
                let e = self.active_stream_mut(stream_id)?;
                add_window_i32(&mut e.recv_window, increment as i64)?;
                e.pending_release = e.pending_release.saturating_sub(increment);
                Ok(())
            }
        }
        /// Releases `consumed` bytes of received `DATA` capacity (plus any accumulated `DATA` padding or rejected closed-stream `DATA` bytes so connection flow-control never deadlocks), emitting coalesced connection and stream `WINDOW_UPDATE` frames once [`H2Config::window_update_threshold`] is reached.
        ///
        /// Transactional: if `out` overflows (`BufferTooSmall`), no window or pending-release state is mutated.
        pub fn release_capacity(&mut self, stream_id: u32, consumed: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { self.release_capacity_inner(stream_id, consumed, self.config.window_update_threshold, out) }
        /// Flushes all accumulated coalesced receive-window bytes for the connection (and `stream_id` if `Some`) immediately into `out`, regardless of [`H2Config::window_update_threshold`].
        pub fn flush_window_updates(&mut self, stream_id: Option<u32>, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { self.release_capacity_inner(stream_id.unwrap_or(0), 0, 0, out) }
        fn release_capacity_inner(&mut self, stream_id: u32, consumed: u32, threshold: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            let total_conn = self.pending_conn_release.saturating_add(consumed);
            let emit_conn = total_conn > 0 && (threshold == 0 || total_conn >= threshold);
            let (stream_can_recv, total_stream, stream_win) = if stream_id != 0 {
                self.get_stream(stream_id).map_or((false, 0, 0), |e| {
                    let ok = matches!(e.state, StreamState::Open | StreamState::HalfClosedLocal);
                    (ok, if ok { e.pending_release.saturating_add(consumed) } else { 0 }, e.recv_window as i64)
                })
            } else { (false, 0, 0) };
            let emit_stream = stream_can_recv && total_stream > 0 && (threshold == 0 || total_stream >= threshold);
            if emit_conn { ensure!(total_conn <= MAX_WINDOW_SIZE && self.conn_recv_window + (total_conn as i64) <= MAX_WINDOW_SIZE as i64, H2Error::WindowOverflow); }
            if emit_stream { ensure!(total_stream <= MAX_WINDOW_SIZE && stream_win + (total_stream as i64) <= MAX_WINDOW_SIZE as i64, H2Error::WindowOverflow); }
            let written = write_atomic(out, |out| -> Result<(), H2Error> {
                if emit_conn { encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: total_conn }, out)?; }
                if emit_stream { encode_frame(&Frame::WindowUpdate { stream_id, increment: total_stream }, out)?; }
                Ok(())
            })?;
            if emit_conn { self.conn_recv_window += total_conn as i64; self.pending_conn_release = 0; } else { self.pending_conn_release = total_conn; }
            if stream_can_recv { if let Some(e) = self.get_stream_mut(stream_id) { if emit_stream { e.recv_window += total_stream as i32; e.pending_release = 0; } else { e.pending_release = total_stream; } } }
            Ok(written)
        }
        fn send_request_inner(&mut self, end_stream: bool, method: RequestMethod, protocol: Option<&[u8]>, list_size: usize, out: &mut (impl ByteSink + ?Sized), encode: impl FnOnce(&mut HpackEncoder, &mut Vec<u8>)) -> Result<u32, H2Error> {
            ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
            self.check_remote_header_list_size(list_size)?;
            if let Some(proto) = protocol { ensure!(self.remote_enable_connect_protocol, H2Error::ProtocolError); ensure!(method == RequestMethod::Connect && !proto.is_empty(), H2Error::InvalidPseudoHeader); }
            let stream_id = self.next_local_stream_id;
            ensure!(stream_id <= 0x7FFF_FFFF, H2Error::InvalidStreamId);
            ensure!(self.remote_goaway_last_stream_id.is_none_or(|last| stream_id <= last), H2Error::RefusedStream);
            ensure!(self.remote_max_concurrent_streams.is_none_or(|max| self.active_stream_count() < max as usize), H2Error::MaxConcurrentStreamsExceeded);
            self.encode_and_write_headers(stream_id, end_stream, list_size, out, encode)?;
            (self.next_local_stream_id, self.last_local_stream_id) = (stream_id.saturating_add(2), stream_id);
            self.insert_stream(stream_id, StreamInit { state: if end_stream { StreamState::HalfClosedLocal } else { StreamState::Open }, expected: None, headers_received: false, local_headers_sent: true, method, priority: StreamPriority::default() })?;
            Ok(stream_id)
        }
        /// Encodes a server `1xx` informational response (`HEADERS` + `CONTINUATION` if needed) into `out`.
        pub fn send_informational_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
            ensure!(headers.iter().any(|&(n, v)| n == b":status" && matches!(v, [b'1', b'0'..=b'9', b'0'..=b'9']) && v != b"101"), H2Error::InvalidPseudoHeader);
            let list_size = header_list_size(headers.iter().copied());
            self.check_remote_header_list_size(list_size)?;
            self.writable_stream(stream_id, false)?;
            self.encode_and_write_headers(stream_id, false, list_size, out, |enc, buf| enc.encode_into(headers, buf))
        }
        fn send_response_inner(&mut self, stream_id: u32, end_stream: bool, list_size: usize, out: &mut (impl ByteSink + ?Sized), encode: impl FnOnce(&mut HpackEncoder, &mut Vec<u8>)) -> Result<usize, H2Error> {
            ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
            self.check_remote_header_list_size(list_size)?;
            self.writable_stream(stream_id, false)?;
            let written = self.encode_and_write_headers(stream_id, end_stream, list_size, out, encode)?;
            if let Some(e) = self.get_stream_mut(stream_id) { e.set_local_headers_sent(); }
            if end_stream { self.close_local(stream_id); }
            Ok(written)
        }
        fn send_trailers_inner(&mut self, stream_id: u32, list_size: usize, out: &mut (impl ByteSink + ?Sized), encode: impl FnOnce(&mut HpackEncoder, &mut Vec<u8>)) -> Result<usize, H2Error> {
            self.check_remote_header_list_size(list_size)?;
            self.writable_stream(stream_id, true)?;
            let written = self.encode_and_write_headers(stream_id, true, list_size, out, encode)?;
            self.close_local(stream_id);
            Ok(written)
        }
        fn write_data_slice(&mut self, stream_id: u32, slice: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            let max_f = self.remote_max_frame_size as usize;
            let written = write_atomic(out, |out| -> Result<(), H2Error> {
                if slice.is_empty() {
                    encode_frame(&Frame::Data { stream_id, end_stream, data: &[], pad_len: 0 }, out)?;
                } else {
                    let mut rem = slice;
                    while !rem.is_empty() {
                        let (chunk, next) = rem.split_at(rem.len().min(max_f));
                        encode_frame(&Frame::Data { stream_id, end_stream: end_stream && next.is_empty(), data: chunk, pad_len: 0 }, out)?;
                        rem = next;
                    }
                }
                Ok(())
            })?;
            if !slice.is_empty() {
                let len = slice.len() as i64;
                self.conn_send_window -= len;
                if let Some(e) = self.get_stream_mut(stream_id) {
                    e.send_window -= len as i32;
                    let (u, depleted) = (e.priority.urgency.min(7) as usize, e.send_window <= 0);
                    if !end_stream && depleted { self.unlink_writable_entry(stream_id, u); }
                }
            }
            if end_stream { self.close_local(stream_id); }
            Ok(written)
        }
        /// Encodes `DATA` frame(s) respecting peer `max_frame_size` and deducting connection & stream send windows.
        pub fn send_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            let send_win = self.writable_stream(stream_id, true)?.send_window as i64;
            let len = data.len() as i64;
            ensure!(data.is_empty() || (len <= self.conn_send_window && len <= send_win), H2Error::FlowControlError);
            self.write_data_slice(stream_id, data, end_stream, out)
        }
        /// Encodes as much of `data` as fits in the available connection and stream send windows, returning `(payload_bytes_sent, wire_bytes_written)`. Sets `END_STREAM` only when the entire slice is sent.
        pub fn send_data_partial(&mut self, stream_id: u32, data: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<(usize, usize), H2Error> {
            let send_win = self.writable_stream(stream_id, true)?.send_window as i64;
            if data.is_empty() { return self.write_data_slice(stream_id, &[], end_stream, out).map(|w| (0, w)); }
            let avail = self.conn_send_window.min(send_win).max(0) as usize;
            if avail == 0 { return Ok((0, 0)); }
            let to_send = data.len().min(avail);
            Ok((to_send, self.write_data_slice(stream_id, &data[..to_send], end_stream && to_send == data.len(), out)?))
        }
        /// Encodes a `SETTINGS` frame into `out`, validating all parameters and queuing local setting changes to take effect cleanly upon receipt of `SETTINGS ACK` (RFC 9113 §6.5.3).
        pub fn send_settings(&mut self, settings: &[Setting], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            let (mut enable_connect, mut no_prio, mut pending) = (self.config.enable_connect_protocol, self.local_no_rfc7540_priorities, PendingLocalSettings::default());
            for s in settings {
                s.validate()?;
                match s.id {
                    SettingId::EnablePush if self.config.role == H2Role::Server && s.value == 1 => return Err(H2Error::ProtocolError),
                    SettingId::EnableConnectProtocol => update_connect_protocol(&mut enable_connect, s.value)?,
                    SettingId::NoRfc7540Priorities => update_immutable_bool_setting(&mut no_prio, s.value)?,
                    SettingId::HeaderTableSize => pending.header_table_size = Some(s.value as usize),
                    SettingId::MaxFrameSize => pending.max_frame_size = Some(s.value),
                    SettingId::MaxConcurrentStreams => pending.max_concurrent_streams = Some(s.value),
                    SettingId::MaxHeaderListSize => pending.max_header_list_size = Some(s.value as usize),
                    SettingId::InitialWindowSize => pending.initial_window_size = Some(s.value),
                    _ => {}
                }
            }
            let written = encode_settings(settings, out)?;
            (self.config.enable_connect_protocol, self.config.header_security.allow_extended_connect, self.local_no_rfc7540_priorities) = (enable_connect, enable_connect, no_prio);
            if let Some(v) = no_prio { self.config.no_rfc7540_priorities = v; }
            if let Some(sz) = pending.header_table_size { if sz > self.hpack.protocol_max_table_size() { self.hpack.set_protocol_max_table_size(sz); } }
            if let Some(mfs) = pending.max_frame_size { self.active_max_frame_size = self.active_max_frame_size.max(mfs); }
            if let Some(mcs) = pending.max_concurrent_streams { self.active_max_concurrent_streams = self.active_max_concurrent_streams.max(mcs); }
            if let Some(mhls) = pending.max_header_list_size { self.active_max_header_list_size = self.active_max_header_list_size.max(mhls); }
            self.cold.get_or_insert_with(|| Box::new(ColdQueues::default())).pending_local_settings.push_back(pending);
            Ok(written)
        }
        /// Encodes this connection's configured local [`H2Config`] parameters as a `SETTINGS` frame into `out` (plus a connection-level `WINDOW_UPDATE` if `initial_connection_window_size > 65_535`).
        pub fn send_local_settings(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
            let (mut settings, mut n) = ([Setting { id: SettingId::HeaderTableSize, value: 0 }; 8], 0usize);
            let mut push = |id, value| { settings[n] = Setting { id, value }; n += 1; };
            push(SettingId::HeaderTableSize, self.config.header_table_size.min(u32::MAX as usize) as u32);
            if self.config.role == H2Role::Client { push(SettingId::EnablePush, 0); }
            push(SettingId::MaxConcurrentStreams, self.config.max_concurrent_streams);
            push(SettingId::InitialWindowSize, self.config.initial_window_size);
            push(SettingId::MaxFrameSize, self.config.max_frame_size);
            push(SettingId::MaxHeaderListSize, self.config.max_header_list_size.min(u32::MAX as usize) as u32);
            if self.config.enable_connect_protocol { push(SettingId::EnableConnectProtocol, 1); }
            if self.config.no_rfc7540_priorities { push(SettingId::NoRfc7540Priorities, 1); }
            let written = write_atomic(out, |out| -> Result<(), H2Error> {
                encode_settings(&settings[..n], out)?;
                if !self.conn_window_announced {
                    let delta = self.config.initial_connection_window_size - DEFAULT_INITIAL_WINDOW_SIZE;
                    if delta > 0 { encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: delta }, out)?; }
                }
                Ok(())
            })?;
            self.conn_window_announced = true;
            if self.config.no_rfc7540_priorities && self.local_no_rfc7540_priorities.is_none() { self.local_no_rfc7540_priorities = Some(true); }
            let pending = if !self.local_settings_sent {
                self.local_settings_sent = true;
                if self.hpack.protocol_max_table_size() < DEFAULT_HEADER_TABLE_SIZE { self.hpack.raise_initial_max_table_size(DEFAULT_HEADER_TABLE_SIZE); }
                self.active_initial_window_size = self.active_initial_window_size.max(DEFAULT_INITIAL_WINDOW_SIZE);
                self.active_max_concurrent_streams = u32::MAX;
                self.active_max_header_list_size = self.active_max_header_list_size.max(65_536);
                PendingLocalSettings {
                    header_table_size: Some(self.config.header_table_size),
                    max_frame_size: Some(self.config.max_frame_size),
                    max_concurrent_streams: Some(self.config.max_concurrent_streams),
                    max_header_list_size: Some(self.config.max_header_list_size),
                    initial_window_size: Some(self.config.initial_window_size),
                }
            } else {
                PendingLocalSettings::default()
            };
            self.cold.get_or_insert_with(|| Box::new(ColdQueues::default())).pending_local_settings.push_back(pending);
            Ok(written)
        }
        fn apply_acked_local_settings(&mut self, acked: PendingLocalSettings) -> Result<(), H2Error> {
            let pending_slice = self.cold.as_deref().map(|c| &c.pending_local_settings);
            if let Some(sz) = acked.header_table_size {
                self.config.header_table_size = sz;
                self.hpack.set_protocol_max_table_size(sz.max(pending_slice.map_or(0, |q| q.iter().filter_map(|p| p.header_table_size).max().unwrap_or(0))));
            }
            if let Some(mfs) = acked.max_frame_size { self.config.max_frame_size = mfs; self.active_max_frame_size = mfs.max(pending_slice.map_or(0, |q| q.iter().filter_map(|p| p.max_frame_size).max().unwrap_or(0))); }
            if let Some(mcs) = acked.max_concurrent_streams { self.config.max_concurrent_streams = mcs; self.active_max_concurrent_streams = mcs.max(pending_slice.map_or(0, |q| q.iter().filter_map(|p| p.max_concurrent_streams).max().unwrap_or(0))); }
            if let Some(mhls) = acked.max_header_list_size { self.config.max_header_list_size = mhls; self.active_max_header_list_size = mhls.max(pending_slice.map_or(0, |q| q.iter().filter_map(|p| p.max_header_list_size).max().unwrap_or(0))); }
            if let Some(iws) = acked.initial_window_size {
                let delta = (iws as i64) - (self.active_initial_window_size as i64);
                self.config.initial_window_size = iws;
                self.active_initial_window_size = iws;
                if self.primary_stream.sid != 0 { add_window_i32(&mut self.primary_stream.recv_window, delta)?; }
                self.streams.try_for_each_mut(|e| add_window_i32(&mut e.recv_window, delta))?;
            }
            Ok(())
        }
        /// Parses and processes a single HTTP/2 frame from `buf`, returning `(H2Event, bytes_consumed)`.
        pub fn feed_frame<'a>(&mut self, buf: &'a [u8]) -> Result<(H2Event<'a>, usize), H2Error> {
            if self.last_stream_error.is_some() { self.last_stream_error = None; }
            if self.config.require_preface && self.config.role == H2Role::Server && !self.preface_received { return Err(H2Error::InvalidPreface); }
            let (frame, consumed) = match parse_frame(buf, self.active_max_frame_size) {
                Ok(v) => v,
                Err(err) => {
                    if err.is_stream_error() && buf.len() >= FRAME_HEADER_LEN {
                        if self.continuation.is_some() { return Err(H2Error::ContinuationRequired); }
                        let sid = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7FFF_FFFF;
                        self.remove_stream(sid);
                        return Err(self.record_stream_error(sid, err));
                    }
                    return Err(err);
                }
            };
            if self.config.require_preface && !self.remote_settings_received && !matches!(frame, Frame::Settings { ack: false, .. }) { return Err(H2Error::ProtocolError); }
            if let Some(cont) = &self.continuation { ensure!(matches!(frame, Frame::Continuation { stream_id, .. } if stream_id == cont.stream_id), H2Error::ContinuationRequired); }
            let mut frame_sid = 0u32;
            let res = match frame {
                Frame::Headers { stream_id, end_stream, end_headers, header_block, .. } => { frame_sid = stream_id; self.handle_headers(stream_id, end_stream, end_headers, header_block) }
                Frame::Data { stream_id, end_stream, data, .. } => { frame_sid = stream_id; self.handle_data(stream_id, end_stream, data, (consumed - FRAME_HEADER_LEN) as i64) }
                other => self.handle_control_frame(other, &mut frame_sid),
            };
            match res { Ok(event) => Ok((event, consumed)), Err(err) => Err(if err.is_stream_error() { self.record_stream_error(frame_sid, err) } else { err }) }
        }
        #[cold] #[inline(never)] fn handle_control_frame<'a>(&mut self, frame: Frame<'a>, frame_sid: &mut u32) -> Result<H2Event<'a>, H2Error> {
            match frame {
                Frame::Settings { ack, payload } => {
                    if ack {
                        let acked = self.cold.as_mut().and_then(|c| c.pending_local_settings.pop_front()).ok_or(H2Error::ProtocolError)?;
                        self.apply_acked_local_settings(acked)?;
                    } else { self.record_control_frame()?; self.apply_remote_settings(payload)?; self.remote_settings_received = true; }
                    Ok(H2Event::Settings { ack })
                }
                Frame::Ping { ack, opaque_data } => self.record_control_frame().map(|()| H2Event::Ping { ack, opaque_data }),
                Frame::GoAway { last_stream_id, error_code, debug_data } => {
                    self.record_control_frame()?;
                    ensure!(self.remote_goaway_last_stream_id.is_none_or(|prev| last_stream_id <= prev), H2Error::ProtocolError);
                    self.remote_goaway_last_stream_id = Some(last_stream_id);
                    Ok(H2Event::GoAway { last_stream_id, error_code, debug_data })
                }
                Frame::Priority { stream_id, priority } => self.record_control_frame().map(|()| H2Event::Priority { stream_id, priority }),
                Frame::PriorityUpdate { push, prioritized_element_id, priority_field_value } => {
                    ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
                    self.record_control_frame()?;
                    if !push {
                        if let Some(prio) = StreamPriority::try_parse(priority_field_value) {
                            if !self.set_stream_priority(prioritized_element_id, prio) && !self.is_known_closed(prioritized_element_id) { self.record_pending_priority(prioritized_element_id, prio); }
                        }
                    }
                    Ok(H2Event::PriorityUpdate { push, prioritized_element_id, priority_field_value })
                }
                Frame::WindowUpdate { stream_id, increment } => { *frame_sid = stream_id; self.record_control_frame()?; self.apply_window_update(stream_id, increment).map(|()| H2Event::WindowUpdate { stream_id, increment }) }
                Frame::RstStream { stream_id, error_code } => { *frame_sid = stream_id; self.handle_rst_stream(stream_id).map(|()| H2Event::RstStream { stream_id, error_code }) }
                Frame::Continuation { stream_id, end_headers, header_block } => { *frame_sid = stream_id; self.handle_continuation(stream_id, end_headers, header_block) }
                Frame::PushPromise { .. } => Err(H2Error::ProtocolError),
                Frame::Unknown { header, .. } => self.record_control_frame().map(|()| H2Event::Ignored { frame_type: header.frame_type, stream_id: header.stream_id }),
                Frame::Headers { .. } | Frame::Data { .. } => unreachable!(),
            }
        }
        fn apply_remote_settings(&mut self, payload: &[u8]) -> Result<(), H2Error> {
            for item in SettingsIter::new(payload) {
                let s = item?;
                match s.id {
                    SettingId::HeaderTableSize => {
                        let (capped, capped_u32) = ((s.value as usize).min(self.config.header_table_size), (s.value as usize).min(self.config.header_table_size).min(u32::MAX as usize) as u32);
                        if let Some(ob) = self.outbound.as_mut() { ob.hpack.set_max_table_size(capped); }
                        else if capped != self.remote_header_table_size || self.outbound_pending_min.is_some() {
                            (self.outbound_pending_min, self.outbound_pending_final) = (Some(self.outbound_pending_min.map_or(capped_u32, |m| m.min(capped_u32))), Some(capped_u32));
                        }
                        self.remote_header_table_size = capped;
                    }
                    SettingId::EnablePush => ensure!(self.config.role != H2Role::Client || s.value == 0, H2Error::ProtocolError),
                    SettingId::MaxConcurrentStreams => self.remote_max_concurrent_streams = Some(s.value),
                    SettingId::InitialWindowSize => {
                        let delta = (s.value as i64) - (self.remote_initial_window_size as i64);
                        self.remote_initial_window_size = s.value;
                        if self.primary_stream.sid != 0 || self.streams.len() > 0 {
                            if self.primary_stream.sid != 0 { add_window_i32(&mut self.primary_stream.send_window, delta)?; }
                            self.streams.try_for_each_mut(|e| add_window_i32(&mut e.send_window, delta))?;
                            self.refresh_writable_after_window_delta();
                        }
                    }
                    SettingId::MaxFrameSize => self.remote_max_frame_size = s.value,
                    SettingId::MaxHeaderListSize => self.remote_max_header_list_size = Some(s.value),
                    SettingId::EnableConnectProtocol => update_connect_protocol(&mut self.remote_enable_connect_protocol, s.value)?,
                    SettingId::NoRfc7540Priorities => update_immutable_bool_setting(&mut self.remote_no_rfc7540_priorities, s.value)?,
                    _ => {}
                }
            }
            Ok(())
        }
        fn apply_window_update(&mut self, stream_id: u32, increment: u32) -> Result<(), H2Error> {
            if stream_id == 0 { return add_window(&mut self.conn_send_window, increment as i64); }
            let closed = self.is_known_closed(stream_id);
            if let Some(entry) = self.get_stream_mut(stream_id) {
                let (was_blocked, u, next) = (entry.send_window <= 0, entry.priority.urgency.min(7) as usize, (entry.send_window as i64) + (increment as i64));
                if next > MAX_WINDOW_SIZE as i64 { self.remove_stream(stream_id); return Err(H2Error::StreamFlowControlError); }
                entry.send_window = next as i32;
                if was_blocked && entry.send_window > 0 && matches!(entry.state, StreamState::Open | StreamState::HalfClosedRemote) { self.link_writable_entry(stream_id, u); }
                Ok(())
            } else if closed { Ok(()) } else { Err(H2Error::ProtocolError) }
        }
        fn handle_rst_stream(&mut self, stream_id: u32) -> Result<(), H2Error> {
            ensure!(self.remove_stream(stream_id) || self.is_known_closed(stream_id), H2Error::ProtocolError);
            self.rst_stream_count = self.rst_stream_count.saturating_add(1);
            ensure!(self.rst_stream_count <= self.config.max_rst_stream_per_conn, H2Error::RapidResetLimitExceeded);
            self.record_control_frame()
        }
        fn handle_headers<'a>(&mut self, stream_id: u32, end_stream: bool, end_headers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
            let kind = match self.config.role {
                H2Role::Server => {
                    if let Some(entry) = self.get_stream(stream_id) {
                        if entry.state == StreamState::HalfClosedRemote { HeaderBlockKind::Refused(H2Error::StreamClosed) } else { ensure!(end_stream, H2Error::ProtocolError); HeaderBlockKind::Trailers }
                    } else if !self.is_peer_initiated(stream_id) { return Err(H2Error::InvalidStreamId); }
                    else if stream_id <= self.last_remote_stream_id { if self.is_locally_reset(stream_id) { HeaderBlockKind::Ignored } else { HeaderBlockKind::Refused(H2Error::StreamClosed) } }
                    else if self.local_goaway_last_stream_id.is_some_and(|last| stream_id > last) { HeaderBlockKind::Refused(H2Error::RefusedStream) }
                    else if self.active_stream_count() >= self.active_max_concurrent_streams as usize { HeaderBlockKind::Refused(H2Error::MaxConcurrentStreamsExceeded) }
                    else { self.last_remote_stream_id = stream_id; HeaderBlockKind::Request }
                }
                H2Role::Client => {
                    if let Some(entry) = self.get_stream(stream_id) {
                        if entry.state == StreamState::HalfClosedRemote { HeaderBlockKind::Refused(H2Error::StreamClosed) }
                        else if !entry.headers_received() { HeaderBlockKind::Response }
                        else { ensure!(end_stream, H2Error::ProtocolError); HeaderBlockKind::Trailers }
                    } else if self.is_known_closed(stream_id) { if self.is_locally_reset(stream_id) { HeaderBlockKind::Ignored } else { HeaderBlockKind::Refused(H2Error::StreamClosed) } }
                    else { return Err(H2Error::InvalidStreamId); }
                }
            };
            if !end_headers {
                ensure!(header_block.len() <= self.active_max_header_list_size, H2Error::HeaderListTooLarge);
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
            let abort_err = if cont.frames_seen > self.config.max_continuation_frames { Some(H2Error::ContinuationLimitExceeded) }
                else if cont.header_block.len().saturating_add(header_block.len()) > self.active_max_header_list_size { Some(H2Error::HeaderListTooLarge) }
                else { None };
            if let Some(err) = abort_err {
                self.continuation = None;
                if !matches!(kind, HeaderBlockKind::Request | HeaderBlockKind::Refused(_) | HeaderBlockKind::Ignored) { self.remove_stream(stream_id); }
                return Err(err);
            }
            cont.header_block.extend_from_slice(header_block);
            if !end_headers { return Ok(H2Event::ContinuationPending { stream_id }); }
            let c = self.continuation.take().ok_or(H2Error::UnexpectedContinuation)?;
            self.finalize_header_block(c.stream_id, c.end_stream, c.kind, &c.header_block)
        }
        fn finalize_header_block<'a>(&mut self, stream_id: u32, end_stream: bool, kind: HeaderBlockKind, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
            if let Err(e) = self.hpack.decode_into(header_block, &mut self.scratch, self.active_max_header_list_size) {
                if !matches!(kind, HeaderBlockKind::Request | HeaderBlockKind::Refused(_) | HeaderBlockKind::Ignored) { self.remove_stream(stream_id); }
                return Err(e);
            }
            match kind {
                HeaderBlockKind::Ignored => Ok(H2Event::Ignored { frame_type: FrameType::Headers, stream_id }),
                HeaderBlockKind::Refused(err) => {
                    if err == H2Error::MaxConcurrentStreamsExceeded && stream_id > self.last_remote_stream_id { self.last_remote_stream_id = stream_id; }
                    else if err == H2Error::StreamClosed { self.remove_stream(stream_id); }
                    Err(err)
                }
                HeaderBlockKind::Trailers => {
                    let res = validate_h2_trailers(&self.scratch, &self.config.header_security).and_then(|()| self.get_stream(stream_id).map_or(Ok(()), StreamEntry::finish_body));
                    self.fail_stream(stream_id, res)?;
                    self.close_stream_remote(stream_id);
                    Ok(H2Event::Trailers { stream_id })
                }
                HeaderBlockKind::Request => {
                    let head = validate_h2_request(&self.scratch, &self.config.header_security)?;
                    if let Some(cl) = head.content_length { ensure!(cl <= self.config.max_body, H2Error::BodyTooLarge); if end_stream { ensure!(cl == 0, H2Error::ContentLengthMismatch); } }
                    let method = head.request_method(&self.scratch);
                    let prio = self.take_pending_priority(stream_id).unwrap_or_else(|| self.scratch.priority_value().map_or_else(StreamPriority::default, |v| StreamPriority::parse(v.as_slice(self.scratch.buffer()))));
                    self.insert_stream(stream_id, StreamInit { state: if end_stream { StreamState::HalfClosedRemote } else { StreamState::Open }, expected: head.content_length, headers_received: true, local_headers_sent: false, method, priority: prio })?;
                    self.control_frame_streak = 0;
                    Ok(H2Event::RequestHeaders { stream_id, head, end_stream })
                }
                HeaderBlockKind::Response => self.finalize_response_block(stream_id, end_stream),
            }
        }
        #[inline(never)] fn finalize_response_block<'a>(&mut self, stream_id: u32, end_stream: bool) -> Result<H2Event<'a>, H2Error> {
            let head = self.fail_stream(stream_id, validate_h2_response(&self.scratch, &self.config.header_security))?;
            if head.status < 200 {
                self.fail_stream(stream_id, if end_stream { Err(H2Error::ProtocolError) } else { Ok(()) })?;
                let max_info = self.config.max_informational_responses;
                if let Some(e) = self.get_stream_mut(stream_id) {
                    e.informational_count = e.informational_count.saturating_add(1);
                    if e.informational_count > max_info { self.remove_stream(stream_id); return Err(H2Error::ControlFrameLimitExceeded); }
                }
                self.record_control_frame()?;
                return Ok(H2Event::InformationalResponse { stream_id, head });
            }
            let max_body = self.config.max_body;
            if let Some(e) = self.get_stream_mut(stream_id) {
                let expected = expected_response_body_len(head.status, head.content_length, e.request_method());
                if let Err(err) = e.set_body_expected(expected, max_body).and_then(|()| if end_stream { e.finish_body() } else { Ok(()) }) { self.remove_stream(stream_id); return Err(err); }
                e.set_headers_received();
                if end_stream {
                    if e.state == StreamState::HalfClosedLocal { self.remove_stream(stream_id); self.record_clean_completion(); } else { e.state = StreamState::HalfClosedRemote; }
                }
            }
            self.control_frame_streak = 0;
            Ok(H2Event::Response { stream_id, head, end_stream })
        }
        #[inline(always)] fn consume_rejected_data(&mut self, conn_win: i64, flow_len: i64) {
            self.conn_recv_window = conn_win - flow_len;
            self.pending_conn_release = self.pending_conn_release.saturating_add(flow_len as u32);
            self.last_data_flow_len = flow_len as u32;
        }
        fn handle_data<'a>(&mut self, stream_id: u32, end_stream: bool, data: &'a [u8], flow_len: i64) -> Result<H2Event<'a>, H2Error> {
            let (max_body, conn_win, pad_bytes) = (self.config.max_body, self.conn_recv_window, (flow_len as usize).saturating_sub(data.len()) as u32);
            if let Some(entry) = self.get_stream_mut(stream_id) {
                ensure!(flow_len == 0 || flow_len <= conn_win, H2Error::FlowControlError);
                if entry.state == StreamState::HalfClosedRemote { self.consume_rejected_data(conn_win, flow_len); self.remove_stream(stream_id); return Err(H2Error::StreamClosed); }
                ensure!(entry.headers_received(), H2Error::ProtocolError);
                if flow_len > 0 && flow_len > entry.recv_window as i64 { self.consume_rejected_data(conn_win, flow_len); self.remove_stream(stream_id); return Err(H2Error::StreamFlowControlError); }
                entry.recv_window -= flow_len as i32;
                entry.pending_release = entry.pending_release.saturating_add(pad_bytes);
                let body_res = entry.push_body(data.len(), max_body).and_then(|()| if end_stream { entry.finish_body() } else { Ok(()) });
                let closed_clean = body_res.is_ok() && end_stream && entry.state == StreamState::HalfClosedLocal;
                let should_remove = body_res.is_err() || closed_clean;
                if !should_remove && end_stream { entry.state = StreamState::HalfClosedRemote; }
                (self.conn_recv_window, self.last_data_flow_len) = (conn_win - flow_len, flow_len as u32);
                if let Err(e) = body_res { self.pending_conn_release = self.pending_conn_release.saturating_add(flow_len as u32); self.remove_stream(stream_id); return Err(e); }
                self.pending_conn_release = self.pending_conn_release.saturating_add(pad_bytes);
                if should_remove { self.remove_stream(stream_id); if closed_clean { self.record_clean_completion(); } }
                if data.is_empty() && !end_stream { self.record_control_frame()?; } else if data.len() >= 64 { self.control_frame_streak = self.control_frame_streak.saturating_sub((data.len() >> 6) as u32); }
                return Ok(H2Event::Data { stream_id, data, end_stream });
            }
            ensure!(self.is_known_closed(stream_id), H2Error::ProtocolError);
            ensure!(flow_len == 0 || flow_len <= conn_win, H2Error::FlowControlError);
            self.consume_rejected_data(conn_win, flow_len);
            if self.is_locally_reset(stream_id) { Ok(H2Event::Ignored { frame_type: FrameType::Data, stream_id }) } else { Err(H2Error::StreamClosed) }
        }
    }
}
