//! WebTransport over HTTP/2 (`draft-ietf-webtrans-http2`) handshake validation, subprotocol negotiation,
//! RFC 9297 HTTP Capsule multiplexing codecs, and bounded per-session flow-control state.
//!
//! Builds on `marbhttp-h2`'s Extended `CONNECT` (RFC 8441) and HTTP Capsules (RFC 9297) support in
//! `#![no_std]` + `alloc` with zero external runtime dependencies.
//!
//! ```
//! use marbhttp_h2::webtransport::{
//!     decode_wt_capsule_wire, encode_wt_capsule, WebTransportConfig, WebTransportSession,
//!     WebTransportStreamDir, WtCapsule,
//! };
//! use marbhttp_h2::H2Role;
//!
//! let mut client = WebTransportSession::new(H2Role::Client, WebTransportConfig::new());
//! let mut server = WebTransportSession::new(H2Role::Server, WebTransportConfig::new());
//! let sid = client.open_stream(WebTransportStreamDir::Bidi).unwrap();
//! let mut wire = Vec::new();
//! client.send_stream_capsule(sid, b"hello wt", true, &mut wire).unwrap();
//! let (cap, used) = decode_wt_capsule_wire(&wire, 65_536).unwrap();
//! assert_eq!(used, wire.len());
//! assert_eq!(cap, WtCapsule::Stream { stream_id: sid, data: b"hello wt", fin: true });
//! server.on_capsule(&cap).unwrap();
//! ```

use crate::{
    conn::H2Role,
    error::H2Error,
    frame::{map_capsule_err, Capsule, CAPSULE_TYPE_DATAGRAM},
    hpack::HeaderBlockScratch,
    validate::H2RequestHead,
};
use alloc::{collections::VecDeque, vec::Vec};
pub use marbhttp_header_secure::webtransport::{
    check_same_origin, webtransport_request_headers, webtransport_request_headers_with_protocols, webtransport_response_headers, webtransport_response_headers_with_protocol, wt_stream_dir, wt_stream_is_bidi,
    wt_stream_is_client, OriginPolicy, WebTransportRequest, WebTransportSessionState, WebTransportStreamDir, CAPSULE_TYPE_WT_CLOSE_SESSION, CAPSULE_TYPE_WT_DATA_BLOCKED, CAPSULE_TYPE_WT_DRAIN_SESSION,
    CAPSULE_TYPE_WT_MAX_DATA, CAPSULE_TYPE_WT_MAX_STREAMS_BIDI, CAPSULE_TYPE_WT_MAX_STREAMS_UNI, CAPSULE_TYPE_WT_MAX_STREAM_DATA, CAPSULE_TYPE_WT_RESET_STREAM, CAPSULE_TYPE_WT_STOP_SENDING, CAPSULE_TYPE_WT_STREAM,
    CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI, CAPSULE_TYPE_WT_STREAMS_BLOCKED_UNI, CAPSULE_TYPE_WT_STREAM_DATA_BLOCKED, CAPSULE_TYPE_WT_STREAM_FIN, ORIGIN_HEADER, PROTOCOL_WEBTRANSPORT, WT_AVAILABLE_PROTOCOLS_HEADER,
    WT_CLOSE_MESSAGE_MAX_LEN, WT_MAX_STREAMS_LIMIT, WT_PROTOCOL_HEADER,
};
use marbhttp_header_secure::{
    binary_http::{as_dyn_sink, write_atomic, IntMap},
    capsule::{decode_raw_capsule, encode_raw_capsule_header},
    uri::parse_authority_bytes,
    varint::{decode_varint, encode_varint, varint_len, VarIntError, MAX_VARINT},
    webtransport::{self as wt, advance_flow_counter, WtFcMetric, WtFlowControlState, WtProtocolError},
    ByteSink,
};
const fn map_wt_err(err: WtProtocolError) -> H2Error {
    match err {
        WtProtocolError::BufferTooSmall => H2Error::BufferTooSmall,
        WtProtocolError::OriginRejected => H2Error::StreamProtocolError,
        _ => H2Error::InvalidHeaderValue,
    }
}
const fn map_varint_err(err: VarIntError) -> H2Error {
    match err {
        VarIntError::BufferTooSmall => H2Error::BufferTooSmall,
        _ => H2Error::CapsuleError,
    }
}
/// Transactionally encodes a non-empty list of WebTransport subprotocols as an RFC 9651 Structured Field List of Strings for `WT-Available-Protocols`.
pub fn encode_wt_available_protocols<S: ByteSink + ?Sized>(protocols: &[&[u8]], out: &mut S) -> Result<usize, H2Error> {
    wt::encode_wt_available_protocols(protocols, out).map_err(map_wt_err)
}
/// Transactionally encodes a single selected WebTransport subprotocol as an RFC 9651 Structured Field String for `WT-Protocol`.
pub fn encode_wt_protocol<S: ByteSink + ?Sized>(protocol: &[u8], out: &mut S) -> Result<usize, H2Error> {
    wt::encode_wt_protocol(protocol, out).map_err(map_wt_err)
}
#[doc = "Parses a `WT-Available-Protocols` RFC 9651 Structured Field List of Strings, unescaping `\\\"` and `\\\\` and ignoring unknown item parameters."]
pub fn parse_wt_available_protocols(header_value: &[u8]) -> Result<Vec<Vec<u8>>, H2Error> {
    wt::parse_wt_available_protocols(header_value).map_err(map_wt_err)
}
#[doc = "Decodes a `WT-Protocol` RFC 9651 Structured Field String item, unescaping `\\\"` and `\\\\` and ignoring unknown item parameters."]
pub fn decode_wt_protocol(header_value: &[u8]) -> Result<Vec<u8>, H2Error> {
    wt::decode_wt_protocol(header_value).map_err(map_wt_err)
}
/// Selects the first client-offered subprotocol in `offered_header` (`WT-Available-Protocols`) that appears in `supported`, preserving client preference order.
pub fn negotiate_wt_protocol<'a>(offered_header: &[u8], supported: &[&'a [u8]]) -> Result<Option<&'a [u8]>, H2Error> {
    wt::negotiate_wt_protocol(offered_header, supported).map_err(map_wt_err)
}
/// Server-side WebTransport-over-HTTP/2 Extended `CONNECT` request validator.
///
/// Validates `:method = CONNECT`, `:protocol = webtransport`, `:scheme` (`https` or `http`), valid non-empty `:authority`,
/// and non-empty `:path`, enforces `origin_policy` against the `Origin` header (rejecting duplicate `Origin`
/// headers with [`H2Error::InvalidHeaderValue`] and disallowed origins with [`H2Error::StreamProtocolError`]),
/// and negotiates an optional subprotocol from `WT-Available-Protocols` via [`negotiate_wt_protocol`].
pub fn parse_webtransport_request<'a, 'b>(head: &H2RequestHead, scratch: &'a HeaderBlockScratch, origin_policy: OriginPolicy<'_>, supported_protocols: &[&'b [u8]]) -> Result<WebTransportRequest<'a, 'b>, H2Error> {
    ensure!(head.method(scratch) == b"CONNECT" && head.protocol(scratch) == Some(PROTOCOL_WEBTRANSPORT), H2Error::InvalidPseudoHeader);
    let scheme = head.scheme(scratch).filter(|&s| matches!(s, b"http" | b"https")).ok_or(H2Error::InvalidPseudoHeader)?;
    let authority = head.authority(scratch).filter(|a| !a.is_empty()).ok_or(H2Error::InvalidPseudoHeader)?;
    let path = head.path(scratch).filter(|p| !p.is_empty()).ok_or(H2Error::InvalidPseudoHeader)?;
    let parsed_auth = parse_authority_bytes(authority).map_err(|_| H2Error::InvalidPseudoHeader)?;
    let buf = scratch.buffer();
    let (mut origin, mut negotiated_protocol) = (None, None);
    for hdr in scratch.headers().get(head.regular_start..).unwrap_or(&[]) {
        let name = hdr.name.as_slice(buf);
        if name == ORIGIN_HEADER {
            ensure!(origin.is_none(), H2Error::InvalidHeaderValue);
            origin = Some(hdr.value.as_slice(buf));
        } else if name == WT_AVAILABLE_PROTOCOLS_HEADER {
            let matched = negotiate_wt_protocol(hdr.value.as_slice(buf), supported_protocols)?;
            if negotiated_protocol.is_none() {
                negotiated_protocol = matched;
            }
        }
    }
    wt::validate_origin_policy(origin, scheme, parsed_auth.host_slice(authority), parsed_auth.port(), origin_policy).map_err(map_wt_err)?;
    Ok(WebTransportRequest { scheme, authority, path, origin, negotiated_protocol })
}

doc_struct_enum! {
    /// Zero-copy WebTransport-over-HTTP/2 (`draft-ietf-webtrans-http2`) and RFC 9297 HTTP Capsule representation.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum WtCapsule<'a> {
        Datagram => "RFC 9297 §3.5 `DATAGRAM` capsule (`0x00`)." { payload: &'a [u8] => "Datagram payload bytes.", }
        Stream => "`WT_STREAM` (`0x190b_4d3b`/`0x190b_4d3c` FIN)." { stream_id: u64 => "62-bit stream ID.", data: &'a [u8] => "Stream payload bytes.", fin: bool => "`true` if final bytes (`0x190b_4d3c`).", }
        ResetStream => "`WT_RESET_STREAM` capsule (`0x190b_4d39`)." { stream_id: u64 => "Target stream identifier.", error_code: u64 => "Application protocol error code.", }
        StopSending => "`WT_STOP_SENDING` capsule (`0x190b_4d3a`)." { stream_id: u64 => "Target stream identifier.", error_code: u64 => "Application protocol error code.", }
        MaxData => "`WT_MAX_DATA` capsule (`0x190b_4d3d`)." { max_data: u64 => "Session-level maximum data limit.", }
        MaxStreamData => "`WT_MAX_STREAM_DATA` capsule (`0x190b_4d3e`)." { stream_id: u64 => "Target stream identifier.", max_stream_data: u64 => "Per-stream maximum data limit.", }
        MaxStreams => "`WT_MAX_STREAMS` (`0x190b_4d3f` bidi / `0x190b_4d40` uni)." { bidi: bool => "`true` for bidi, `false` for uni.", max_streams: u64 => "Max cumulative streams (`<= 2^60`).", }
        DataBlocked => "`WT_DATA_BLOCKED` capsule (`0x190b_4d41`)." { max_data: u64 => "Session-level data limit at which blocking occurred.", }
        StreamDataBlocked => "`WT_STREAM_DATA_BLOCKED` capsule (`0x190b_4d42`)." { stream_id: u64 => "Blocked stream identifier.", max_stream_data: u64 => "Per-stream data limit at which blocking occurred.", }
        StreamsBlocked => "`WT_STREAMS_BLOCKED` (`0x190b_4d43` bidi / `0x190b_4d44` uni)." { bidi: bool => "`true` for bidi, `false` for uni.", max_streams: u64 => "Blocking stream count limit (`<= 2^60`).", }
        CloseSession => "`WT_CLOSE_SESSION` capsule (`0x2843`)." { error_code: u32 => "32-bit big-endian application error code.", message: &'a [u8] => "UTF-8 error message (`<= 1024` bytes).", }
        DrainSession => "`WT_DRAIN_SESSION` capsule (`0x78ae`)." {}
        Unknown => "Unrecognized extension capsule type (ignored per RFC 9297 §3.2)." { capsule_type: u64 => "Raw capsule type VarInt.", value: &'a [u8] => "Raw capsule value bytes.", }
    }
}

impl WtCapsule<'_> {
    /// Returns the wire VarInt capsule type identifier for this WebTransport capsule.
    pub const fn capsule_type(&self) -> u64 {
        match *self {
            Self::Datagram { .. } => CAPSULE_TYPE_DATAGRAM,
            Self::Stream { fin: false, .. } => CAPSULE_TYPE_WT_STREAM,
            Self::Stream { fin: true, .. } => CAPSULE_TYPE_WT_STREAM_FIN,
            Self::ResetStream { .. } => CAPSULE_TYPE_WT_RESET_STREAM,
            Self::StopSending { .. } => CAPSULE_TYPE_WT_STOP_SENDING,
            Self::MaxData { .. } => CAPSULE_TYPE_WT_MAX_DATA,
            Self::MaxStreamData { .. } => CAPSULE_TYPE_WT_MAX_STREAM_DATA,
            Self::MaxStreams { bidi: true, .. } => CAPSULE_TYPE_WT_MAX_STREAMS_BIDI,
            Self::MaxStreams { bidi: false, .. } => CAPSULE_TYPE_WT_MAX_STREAMS_UNI,
            Self::DataBlocked { .. } => CAPSULE_TYPE_WT_DATA_BLOCKED,
            Self::StreamDataBlocked { .. } => CAPSULE_TYPE_WT_STREAM_DATA_BLOCKED,
            Self::StreamsBlocked { bidi: true, .. } => CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI,
            Self::StreamsBlocked { bidi: false, .. } => CAPSULE_TYPE_WT_STREAMS_BLOCKED_UNI,
            Self::CloseSession { .. } => CAPSULE_TYPE_WT_CLOSE_SESSION,
            Self::DrainSession {} => CAPSULE_TYPE_WT_DRAIN_SESSION,
            Self::Unknown { capsule_type, .. } => capsule_type,
        }
    }
}
fn decode_single_varint_exact(buf: &[u8]) -> Result<u64, H2Error> {
    let (v, n) = decode_varint(buf).map_err(map_varint_err)?;
    ensure!(n == buf.len(), H2Error::CapsuleError);
    Ok(v)
}
fn decode_pair_varint_exact(buf: &[u8]) -> Result<(u64, u64), H2Error> {
    let (v0, n0) = decode_varint(buf).map_err(map_varint_err)?;
    Ok((v0, decode_single_varint_exact(&buf[n0..])?))
}
fn decode_stream_limit_exact(buf: &[u8]) -> Result<u64, H2Error> {
    let max_streams = decode_single_varint_exact(buf)?;
    ensure!(max_streams <= WT_MAX_STREAMS_LIMIT, H2Error::CapsuleError);
    Ok(max_streams)
}
fn validate_close_message(message: &[u8]) -> Result<(), H2Error> {
    ensure!(message.len() <= WT_CLOSE_MESSAGE_MAX_LEN && core::str::from_utf8(message).is_ok(), H2Error::CapsuleError);
    Ok(())
}
/// Decodes a typed [`WtCapsule`] from a generic RFC 9297 [`Capsule`].
pub fn decode_wt_capsule<'a>(capsule: &Capsule<'a>) -> Result<WtCapsule<'a>, H2Error> {
    decode_wt_capsule_parts(capsule.capsule_type(), capsule.payload())
}
fn decode_wt_capsule_parts<'a>(capsule_type: u64, value: &'a [u8]) -> Result<WtCapsule<'a>, H2Error> {
    match capsule_type {
        CAPSULE_TYPE_DATAGRAM => Ok(WtCapsule::Datagram { payload: value }),
        CAPSULE_TYPE_WT_STREAM | CAPSULE_TYPE_WT_STREAM_FIN => {
            let (stream_id, n) = decode_varint(value).map_err(map_varint_err)?;
            Ok(WtCapsule::Stream { stream_id, data: &value[n..], fin: capsule_type == CAPSULE_TYPE_WT_STREAM_FIN })
        }
        CAPSULE_TYPE_WT_RESET_STREAM => decode_pair_varint_exact(value).map(|(stream_id, error_code)| WtCapsule::ResetStream { stream_id, error_code }),
        CAPSULE_TYPE_WT_STOP_SENDING => decode_pair_varint_exact(value).map(|(stream_id, error_code)| WtCapsule::StopSending { stream_id, error_code }),
        CAPSULE_TYPE_WT_MAX_DATA => decode_single_varint_exact(value).map(|max_data| WtCapsule::MaxData { max_data }),
        CAPSULE_TYPE_WT_MAX_STREAM_DATA => decode_pair_varint_exact(value).map(|(stream_id, max_stream_data)| WtCapsule::MaxStreamData { stream_id, max_stream_data }),
        CAPSULE_TYPE_WT_MAX_STREAMS_BIDI | CAPSULE_TYPE_WT_MAX_STREAMS_UNI | CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI | CAPSULE_TYPE_WT_STREAMS_BLOCKED_UNI => {
            let max_streams = decode_stream_limit_exact(value)?;
            Ok(if matches!(capsule_type, CAPSULE_TYPE_WT_MAX_STREAMS_BIDI | CAPSULE_TYPE_WT_MAX_STREAMS_UNI) {
                WtCapsule::MaxStreams { bidi: capsule_type == CAPSULE_TYPE_WT_MAX_STREAMS_BIDI, max_streams }
            } else {
                WtCapsule::StreamsBlocked { bidi: capsule_type == CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI, max_streams }
            })
        }
        CAPSULE_TYPE_WT_DATA_BLOCKED => decode_single_varint_exact(value).map(|max_data| WtCapsule::DataBlocked { max_data }),
        CAPSULE_TYPE_WT_STREAM_DATA_BLOCKED => decode_pair_varint_exact(value).map(|(stream_id, max_stream_data)| WtCapsule::StreamDataBlocked { stream_id, max_stream_data }),
        CAPSULE_TYPE_WT_CLOSE_SESSION => {
            let (code_bytes, message) = value.split_first_chunk::<4>().ok_or(H2Error::CapsuleError)?;
            validate_close_message(message)?;
            Ok(WtCapsule::CloseSession { error_code: u32::from_be_bytes(*code_bytes), message })
        }
        CAPSULE_TYPE_WT_DRAIN_SESSION => {
            ensure!(value.is_empty(), H2Error::CapsuleError);
            Ok(WtCapsule::DrainSession {})
        }
        other => Ok(WtCapsule::Unknown { capsule_type: other, value }),
    }
}
/// Decodes a single RFC 9297 wire capsule from `buf` directly into a typed [`WtCapsule`], returning `(capsule, bytes_consumed)`.
pub fn decode_wt_capsule_wire<'a>(buf: &'a [u8], max_capsule_len: usize) -> Result<(WtCapsule<'a>, usize), H2Error> {
    let (ty, value, used) = decode_raw_capsule(buf, max_capsule_len).map_err(map_capsule_err)?;
    Ok((decode_wt_capsule_parts(ty, value)?, used))
}
/// Encodes a [`WtCapsule`]'s header and fixed varint prefix into `prefix_buf`, returning `(prefix_len, trailing_body)` with zero heap allocation.
pub(crate) fn encode_wt_capsule_parts<'a>(capsule: &WtCapsule<'a>, prefix_buf: &mut [u8; 32]) -> Result<(usize, &'a [u8]), H2Error> {
    let ty = capsule.capsule_type();
    let (mut pre, mut plen, mut body): ([u8; 16], usize, &'a [u8]) = ([0u8; 16], 0, &[]);
    match *capsule {
        WtCapsule::Datagram { payload } => body = payload,
        WtCapsule::Stream { stream_id, data, .. } => (plen, body) = (encode_varint(stream_id, &mut pre).map_err(map_varint_err)?, data),
        WtCapsule::ResetStream { stream_id, error_code: v }
        | WtCapsule::StopSending { stream_id, error_code: v }
        | WtCapsule::MaxStreamData { stream_id, max_stream_data: v }
        | WtCapsule::StreamDataBlocked { stream_id, max_stream_data: v } => {
            let n0 = encode_varint(stream_id, &mut pre).map_err(map_varint_err)?;
            plen = n0 + encode_varint(v, &mut pre[n0..]).map_err(map_varint_err)?;
        }
        WtCapsule::MaxData { max_data } | WtCapsule::DataBlocked { max_data } => plen = encode_varint(max_data, &mut pre).map_err(map_varint_err)?,
        WtCapsule::MaxStreams { max_streams, .. } | WtCapsule::StreamsBlocked { max_streams, .. } => {
            ensure!(max_streams <= WT_MAX_STREAMS_LIMIT, H2Error::CapsuleError);
            plen = encode_varint(max_streams, &mut pre).map_err(map_varint_err)?;
        }
        WtCapsule::CloseSession { error_code, message } => {
            validate_close_message(message)?;
            pre[..4].copy_from_slice(&error_code.to_be_bytes());
            (plen, body) = (4, message);
        }
        WtCapsule::DrainSession {} => {}
        WtCapsule::Unknown { capsule_type, value } => {
            ensure!(varint_len(capsule_type).is_some(), H2Error::CapsuleError);
            body = value;
        }
    }
    let val_len = plen.checked_add(body.len()).ok_or(H2Error::CapsuleError)?;
    let mut hdr = [0u8; 16];
    let hdr_len = encode_raw_capsule_header(ty, val_len as u64, &mut hdr).map_err(map_capsule_err)?;
    prefix_buf[..hdr_len].copy_from_slice(&hdr[..hdr_len]);
    prefix_buf[hdr_len..hdr_len + plen].copy_from_slice(&pre[..plen]);
    Ok((hdr_len + plen, body))
}
#[inline(never)]
fn encode_wt_capsule_dyn(capsule: &WtCapsule<'_>, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    let mut pre = [0u8; 32];
    let (plen, body) = encode_wt_capsule_parts(capsule, &mut pre)?;
    write_atomic(out, |sink| -> Result<(), H2Error> {
        sink.try_extend_from_slice(&pre[..plen])?;
        (!body.is_empty()).then(|| sink.try_extend_from_slice(body)).transpose()?;
        Ok(())
    })
}
/// Transactionally encodes a typed [`WtCapsule`] directly into any [`ByteSink`] with zero intermediate heap allocations.
pub fn encode_wt_capsule<S: ByteSink + ?Sized>(capsule: &WtCapsule<'_>, out: &mut S) -> Result<usize, H2Error> {
    encode_wt_capsule_dyn(capsule, &mut as_dyn_sink(out))
}

macro_rules! define_wt_config {
    ($($field:ident: $ty:ty = $default:expr, $setter:ident($arg:ident) = $val:expr, $doc:literal;)*) => {
        /// Flow-control and anti-DoS configuration for a [`WebTransportSession`].
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct WebTransportConfig {
            $(#[doc = $doc] pub $field: $ty,)*
        }
        impl WebTransportConfig {
            /// Creates a bounded, DoS-hardened default WebTransport-over-HTTP/2 session configuration.
            pub const fn new() -> Self { Self { $($field: $default,)* } }
            $(#[doc = $doc] pub const fn $setter(mut self, $arg: $ty) -> Self { self.$field = $val; self })*
        }
        impl Default for WebTransportConfig {
            fn default() -> Self { Self::new() }
        }
    };
}
define_wt_config! {
    initial_max_data: u64 = 1_048_576, with_initial_max_data(v) = if v > MAX_VARINT { MAX_VARINT } else { v }, "Local session-level receive data limit in bytes (default 1 MiB).";
    initial_max_stream_data_bidi: u64 = 262_144, with_initial_max_stream_data_bidi(v) = if v > MAX_VARINT { MAX_VARINT } else { v }, "Local per-stream receive data limit for bidirectional streams (default 256 KiB).";
    initial_max_stream_data_uni: u64 = 262_144, with_initial_max_stream_data_uni(v) = if v > MAX_VARINT { MAX_VARINT } else { v }, "Local per-stream receive data limit for unidirectional streams (default 256 KiB).";
    initial_max_streams_bidi: u64 = 64, with_initial_max_streams_bidi(v) = if v > WT_MAX_STREAMS_LIMIT { WT_MAX_STREAMS_LIMIT } else { v }, "Local maximum cumulative peer-initiated bidirectional streams (default `64`).";
    initial_max_streams_uni: u64 = 64, with_initial_max_streams_uni(v) = if v > WT_MAX_STREAMS_LIMIT { WT_MAX_STREAMS_LIMIT } else { v }, "Local maximum cumulative peer-initiated unidirectional streams (default `64`).";
    peer_initial_max_data: u64 = 1_048_576, with_peer_initial_max_data(v) = if v > MAX_VARINT { MAX_VARINT } else { v }, "Peer initial session-level receive data limit in bytes (default 1 MiB).";
    peer_initial_max_stream_data_bidi: u64 = 262_144, with_peer_initial_max_stream_data_bidi(v) = if v > MAX_VARINT { MAX_VARINT } else { v }, "Peer initial per-stream receive limit for bidi streams.";
    peer_initial_max_stream_data_uni: u64 = 262_144, with_peer_initial_max_stream_data_uni(v) = if v > MAX_VARINT { MAX_VARINT } else { v }, "Peer initial per-stream receive limit for uni streams.";
    peer_initial_max_streams_bidi: u64 = 64, with_peer_initial_max_streams_bidi(v) = if v > WT_MAX_STREAMS_LIMIT { WT_MAX_STREAMS_LIMIT } else { v }, "Peer initial max cumulative local bidi streams.";
    peer_initial_max_streams_uni: u64 = 64, with_peer_initial_max_streams_uni(v) = if v > WT_MAX_STREAMS_LIMIT { WT_MAX_STREAMS_LIMIT } else { v }, "Peer initial max cumulative local uni streams.";
    max_capsule_len: usize = 65_536, with_max_capsule_len(v) = if (v as u64) > MAX_VARINT { MAX_VARINT as usize } else { v }, "Anti-DoS cap on a single decoded WebTransport capsule payload in bytes (default 64 KiB).";
    max_datagram_len: usize = 65_535, with_max_datagram_len(v) = if (v as u64) > MAX_VARINT { MAX_VARINT as usize } else { v }, "Anti-DoS cap on a WebTransport `DATAGRAM` capsule payload in bytes (default 65_535).";
    max_tracked_streams: usize = 256, with_max_tracked_streams(v) = v, "Anti-DoS upper bound on concurrently tracked WebTransport stream entries in memory (default `256`).";
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WtStreamEntry {
    recv_bytes: u64,
    recv_max_data: u64,
    recv_fin: bool,
    recv_reset: Option<u64>,
    send_bytes: u64,
    send_max_data: u64,
    send_fin: bool,
    send_stopped: Option<u64>,
}

impl WtStreamEntry {
    #[inline(always)]
    const fn recv_closed(self) -> bool {
        self.recv_fin || self.recv_reset.is_some()
    }
    #[inline(always)]
    const fn is_closed(self) -> bool {
        self.recv_closed() && self.send_fin
    }
}
#[derive(Clone, Debug, Default)]
struct WtFlowState {
    close_error_code: Option<u32>,
    closed_peer_watermark: [u64; 2],
    closed_peer: [VecDeque<(u64, u64)>; 2],
}
/// Bounded, `#![no_std]` + `alloc` WebTransport-over-HTTP/2 session state machine with stream multiplexing,
/// per-session and per-stream flow control, and anti-DoS resource bounds.
#[derive(Clone, Debug)]
pub struct WebTransportSession {
    role: H2Role,
    config: WebTransportConfig,
    state: WebTransportSessionState,
    fc: WtFlowControlState,
    flow: WtFlowState,
    streams: IntMap<WtStreamEntry>,
}

impl WebTransportSession {
    /// Creates a new WebTransport-over-HTTP/2 session for `role` with `config`.
    pub fn new(role: H2Role, config: WebTransportConfig) -> Self {
        Self::with_seed(role, config, 0)
    }
    /// Creates a new WebTransport-over-HTTP/2 session with an explicit hash seed for deterministic testing.
    pub fn with_seed(role: H2Role, mut config: WebTransportConfig, seed: u64) -> Self {
        let c = &mut config;
        [&mut c.initial_max_data, &mut c.initial_max_stream_data_bidi, &mut c.initial_max_stream_data_uni, &mut c.peer_initial_max_data, &mut c.peer_initial_max_stream_data_bidi, &mut c.peer_initial_max_stream_data_uni]
            .into_iter()
            .for_each(|v| *v = (*v).min(MAX_VARINT));
        [&mut c.initial_max_streams_bidi, &mut c.initial_max_streams_uni, &mut c.peer_initial_max_streams_bidi, &mut c.peer_initial_max_streams_uni].into_iter().for_each(|v| *v = (*v).min(WT_MAX_STREAMS_LIMIT));
        (c.max_capsule_len, c.max_datagram_len) = (c.max_capsule_len.min(MAX_VARINT as usize), c.max_datagram_len.min(MAX_VARINT as usize));
        let fc = WtFlowControlState::from_limits_enforced(
            (true, config.initial_max_data, config.initial_max_streams_bidi, config.initial_max_streams_uni),
            (true, config.peer_initial_max_data, config.peer_initial_max_streams_bidi, config.peer_initial_max_streams_uni),
        );
        let streams = if seed != 0 { IntMap::with_seed(seed) } else { IntMap::new() };
        Self { role, config, state: WebTransportSessionState::Active, fc, flow: WtFlowState::default(), streams }
    }
    pub_getters! {
        #[inline] const role(&self) -> H2Role => self.role, "Returns the endpoint role (`Client` or `Server`).";
        #[inline] const config(&self) -> &WebTransportConfig => &self.config, "Returns the session configuration.";
        #[inline] const state(&self) -> WebTransportSessionState => self.state, "Returns the current session lifecycle state.";
        #[inline] const close_error_code(&self) -> Option<u32> => self.flow.close_error_code, "Returns the `WT_CLOSE_SESSION` application error code if the session is closed.";
        #[inline] tracked_stream_count(&self) -> usize => self.streams.len(), "Returns the number of currently tracked WebTransport streams.";
        #[inline] const session_recv_bytes(&self) -> u64 => self.fc.local_data_recv, "Returns cumulative received stream payload bytes across the session.";
        #[inline] const session_send_bytes(&self) -> u64 => self.fc.peer_data_sent, "Returns cumulative sent stream payload bytes across the session.";
        #[inline] const local_max_data(&self) -> u64 => self.fc.local_max_data, "Returns the local session-level receive data limit (`WT_MAX_DATA`).";
        #[inline] const peer_max_data(&self) -> u64 => self.fc.peer_max_data, "Returns the peer's advertised session-level receive data limit.";
        #[inline] const local_max_streams(&self, dir: WebTransportStreamDir) -> u64 => match dir {
            WebTransportStreamDir::Bidi => self.fc.local_max_streams_bidi,
            WebTransportStreamDir::Uni => self.fc.local_max_streams_uni,
        }, "Returns the local cumulative peer-initiated stream limit for `dir`.";
        #[inline] const peer_max_streams(&self, dir: WebTransportStreamDir) -> u64 => match dir {
            WebTransportStreamDir::Bidi => self.fc.peer_max_streams_bidi,
            WebTransportStreamDir::Uni => self.fc.peer_max_streams_uni,
        }, "Returns the peer's advertised cumulative stream limit for locally-initiated `dir` streams.";
        #[inline] stream_recv_window(&self, stream_id: u64) -> Option<(u64, u64)> => self.streams.get(stream_id).map(|e| (e.recv_bytes, e.recv_max_data)), "Returns `(recv_bytes, recv_max_data)` if tracked.";
        #[inline] stream_send_window(&self, stream_id: u64) -> Option<(u64, u64)> => self.streams.get(stream_id).map(|e| (e.send_bytes, e.send_max_data)), "Returns `(send_bytes, send_max_data)` if tracked.";
    }
    #[inline(always)]
    const fn is_local_stream(&self, stream_id: u64) -> bool {
        wt_stream_is_client(stream_id) == matches!(self.role, H2Role::Client)
    }
    #[inline(always)]
    const fn can_receive_on(&self, stream_id: u64) -> bool {
        wt_stream_is_bidi(stream_id) || !self.is_local_stream(stream_id)
    }
    #[inline(always)]
    const fn can_send_on(&self, stream_id: u64) -> bool {
        wt_stream_is_bidi(stream_id) || self.is_local_stream(stream_id)
    }
    fn default_entry(&self, stream_id: u64) -> WtStreamEntry {
        let (c, can_recv, can_send) = (&self.config, self.can_receive_on(stream_id), self.can_send_on(stream_id));
        let (r, s) = if wt_stream_is_bidi(stream_id) { (c.initial_max_stream_data_bidi, c.peer_initial_max_stream_data_bidi) } else { (c.initial_max_stream_data_uni, c.peer_initial_max_stream_data_uni) };
        let (recv_max_data, send_max_data) = (if can_recv { r } else { 0 }, if can_send { s } else { 0 });
        WtStreamEntry { recv_bytes: 0, recv_max_data, recv_fin: !can_recv, recv_reset: None, send_bytes: 0, send_max_data, send_fin: !can_send, send_stopped: None }
    }
    const fn ensure_open(&self) -> Result<(), H2Error> {
        ensure!(!matches!(self.state, WebTransportSessionState::Closed), H2Error::CapsuleError);
        Ok(())
    }
    const fn ensure_stream_dir(&self, stream_id: u64, allowed: bool) -> Result<(), H2Error> {
        ensure!(stream_id <= MAX_VARINT && allowed, H2Error::StreamProtocolError);
        Ok(())
    }
    fn check_stream_id_bounds(&self, stream_id: u64) -> Result<(), H2Error> {
        ensure!(stream_id <= MAX_VARINT, H2Error::InvalidStreamId);
        let (seq, is_uni) = (stream_id >> 2, ((stream_id >> 1) & 1) != 0);
        if self.is_local_stream(stream_id) {
            let next_local = if is_uni { self.fc.peer_streams_uni_sent } else { self.fc.peer_streams_bidi_sent };
            ensure!(seq < next_local, H2Error::InvalidStreamId);
        } else {
            let local_max = if is_uni { self.fc.local_max_streams_uni } else { self.fc.local_max_streams_bidi };
            ensure!(seq.checked_add(1).ok_or(H2Error::InvalidStreamId)? <= local_max, H2Error::MaxConcurrentStreamsExceeded);
        }
        Ok(())
    }
    fn peer_closed_pos(&self, stream_id: u64) -> Option<(u64, usize, usize)> {
        (!self.is_local_stream(stream_id)).then(|| {
            let (seq, di) = (stream_id >> 2, ((stream_id >> 1) & 1) as usize);
            (seq, di, self.flow.closed_peer[di].partition_point(|&(s, _)| s <= seq))
        })
    }
    fn is_peer_stream_closed(&self, stream_id: u64) -> bool {
        let Some((seq, di, idx)) = self.peer_closed_pos(stream_id) else { return false };
        seq < self.flow.closed_peer_watermark[di] || (idx > 0 && seq < self.flow.closed_peer[di][idx - 1].1)
    }
    fn can_mark_peer_stream_closed(&self, stream_id: u64) -> bool {
        let Some((seq, di, idx)) = self.peer_closed_pos(stream_id) else { return true };
        let ivs = &self.flow.closed_peer[di];
        seq <= self.flow.closed_peer_watermark[di]
            || ivs.len() < self.config.max_tracked_streams.saturating_mul(2).max(64)
            || (idx > 0 && seq <= ivs[idx - 1].1)
            || (idx < ivs.len() && seq.saturating_add(1) == ivs[idx].0)
    }
    fn mark_peer_stream_closed(&mut self, stream_id: u64) -> Result<(), H2Error> {
        let Some((seq, di, idx)) = self.peer_closed_pos(stream_id) else { return Ok(()) };
        let max_ooo = self.config.max_tracked_streams.saturating_mul(2).max(64);
        let (wm, ivs) = (&mut self.flow.closed_peer_watermark[di], &mut self.flow.closed_peer[di]);
        if seq < *wm || (idx > 0 && seq < ivs[idx - 1].1) {
            return Ok(());
        }
        if seq == *wm {
            *wm = wm.saturating_add(1);
            if ivs.front().is_some_and(|&(s, _)| s == *wm)
                && let Some((_, end)) = ivs.pop_front()
            {
                *wm = end;
            }
            return Ok(());
        }
        match (idx > 0 && ivs[idx - 1].1 == seq, idx < ivs.len() && ivs[idx].0 == seq.saturating_add(1)) {
            (true, true) => {
                if let Some((_, end)) = ivs.remove(idx) {
                    ivs[idx - 1].1 = end;
                }
            }
            (true, false) => ivs[idx - 1].1 = seq.saturating_add(1),
            (false, true) => ivs[idx].0 = seq,
            (false, false) => {
                ensure!(ivs.len() < max_ooo, H2Error::MaxConcurrentStreamsExceeded);
                ivs.insert(idx, (seq, seq.saturating_add(1)));
            }
        }
        Ok(())
    }
    fn reclaim_if_closed(&mut self, stream_id: u64) -> Result<(), H2Error> {
        if self.streams.get(stream_id).is_some_and(|e| e.is_closed()) {
            self.mark_peer_stream_closed(stream_id)?;
            self.streams.remove(stream_id);
        }
        Ok(())
    }
    fn close_session_state(&mut self, error_code: u32) {
        (self.state, self.flow.close_error_code) = (WebTransportSessionState::Closed, Some(error_code));
        self.streams.clear();
        self.flow.closed_peer.iter_mut().for_each(VecDeque::clear);
    }
    fn update_tracked_stream(&mut self, stream_id: u64, f: impl FnOnce(&mut WtStreamEntry)) -> Result<(), H2Error> {
        self.check_stream_id_bounds(stream_id)?;
        if let Some(entry) = self.streams.get_mut(stream_id) {
            f(entry);
        } else if !self.is_local_stream(stream_id) && !self.is_peer_stream_closed(stream_id) {
            ensure!(self.streams.len() < self.config.max_tracked_streams, H2Error::MaxConcurrentStreamsExceeded);
            let mut entry = self.default_entry(stream_id);
            f(&mut entry);
            self.streams.insert(stream_id, entry);
        }
        Ok(())
    }
    /// Allocates and tracks a new locally-initiated WebTransport stream ID with the appropriate role parity.
    pub fn open_stream(&mut self, dir: WebTransportStreamDir) -> Result<u64, H2Error> {
        ensure!(self.state == WebTransportSessionState::Active, H2Error::RefusedStream);
        ensure!(self.streams.len() < self.config.max_tracked_streams, H2Error::MaxConcurrentStreamsExceeded);
        let (di, metric, seq) = match dir {
            WebTransportStreamDir::Bidi => (0u64, WtFcMetric::Bidi, self.fc.peer_streams_bidi_sent),
            WebTransportStreamDir::Uni => (1u64, WtFcMetric::Uni, self.fc.peer_streams_uni_sent),
        };
        self.fc.check(false, metric, 1, H2Error::MaxConcurrentStreamsExceeded)?;
        ensure!(seq.checked_add(1).is_some_and(|next_seq| next_seq <= WT_MAX_STREAMS_LIMIT), H2Error::MaxConcurrentStreamsExceeded);
        let stream_id = (seq << 2) | (di << 1) | u64::from(matches!(self.role, H2Role::Server));
        ensure!(stream_id <= MAX_VARINT, H2Error::InvalidStreamId);
        let entry = self.default_entry(stream_id);
        self.fc.check_and_add(false, metric, 1, H2Error::MaxConcurrentStreamsExceeded)?;
        self.streams.insert(stream_id, entry);
        Ok(stream_id)
    }
    fn apply_recv_capsule(&mut self, stream_id: u64, allow_closed: bool, fin: bool, update: impl FnOnce(&mut WtStreamEntry) -> Result<(), H2Error>) -> Result<(), H2Error> {
        self.ensure_stream_dir(stream_id, self.can_receive_on(stream_id))?;
        self.check_stream_id_bounds(stream_id)?;
        if let Some(&entry) = self.streams.get(stream_id) {
            if entry.recv_closed() {
                return if allow_closed { Ok(()) } else { Err(H2Error::StreamClosed) };
            }
            let mut next = entry;
            update(&mut next)?;
            ensure!(!(fin && next.send_fin) || self.can_mark_peer_stream_closed(stream_id), H2Error::MaxConcurrentStreamsExceeded);
            if let Some(e) = self.streams.get_mut(stream_id) {
                *e = next;
            }
            if fin {
                self.reclaim_if_closed(stream_id)?;
            }
        } else if self.is_local_stream(stream_id) || self.is_peer_stream_closed(stream_id) {
            ensure!(allow_closed, H2Error::StreamClosed);
        } else {
            let mut entry = self.default_entry(stream_id);
            update(&mut entry)?;
            if entry.is_closed() {
                self.mark_peer_stream_closed(stream_id)?;
            } else {
                ensure!(self.streams.len() < self.config.max_tracked_streams, H2Error::MaxConcurrentStreamsExceeded);
                self.streams.insert(stream_id, entry);
            }
        }
        Ok(())
    }
    /// Validates and applies a decoded inbound [`WtCapsule`] to this session's stream and flow-control state.
    pub fn on_capsule(&mut self, capsule: &WtCapsule<'_>) -> Result<(), H2Error> {
        self.ensure_open()?;
        match *capsule {
            WtCapsule::Datagram { payload } => ensure!(payload.len() <= self.config.max_datagram_len, H2Error::CapsuleError),
            WtCapsule::Stream { stream_id, data, fin } => {
                let data_len = data.len() as u64;
                let mut next_fc = self.fc;
                self.apply_recv_capsule(stream_id, false, fin, |e| {
                    next_fc.check_and_add(true, WtFcMetric::Data, data_len, H2Error::FlowControlError)?;
                    e.recv_bytes = advance_flow_counter(e.recv_bytes, data_len, e.recv_max_data, H2Error::StreamFlowControlError)?;
                    e.recv_fin |= fin;
                    Ok(())
                })?;
                self.fc = next_fc;
            }
            WtCapsule::ResetStream { stream_id, error_code } => {
                ensure!(error_code <= MAX_VARINT, H2Error::CapsuleError);
                self.apply_recv_capsule(stream_id, true, true, |e| {
                    (e.recv_reset, e.recv_fin) = (Some(error_code), true);
                    Ok(())
                })?;
            }
            WtCapsule::StopSending { stream_id, error_code } => {
                ensure!(error_code <= MAX_VARINT, H2Error::CapsuleError);
                self.ensure_stream_dir(stream_id, self.can_send_on(stream_id))?;
                self.update_tracked_stream(stream_id, |e| _ = e.send_stopped.get_or_insert(error_code))?;
            }
            WtCapsule::MaxData { max_data } => {
                ensure!(max_data <= MAX_VARINT, H2Error::CapsuleError);
                self.fc.update_limit(false, WtFcMetric::Data, max_data);
            }
            WtCapsule::MaxStreamData { stream_id, max_stream_data } => {
                self.ensure_stream_dir(stream_id, max_stream_data <= MAX_VARINT && self.can_send_on(stream_id))?;
                self.update_tracked_stream(stream_id, |e| e.send_max_data = e.send_max_data.max(max_stream_data))?;
            }
            WtCapsule::MaxStreams { bidi, max_streams } => {
                ensure!(max_streams <= WT_MAX_STREAMS_LIMIT, H2Error::CapsuleError);
                self.fc.update_limit(false, if bidi { WtFcMetric::Bidi } else { WtFcMetric::Uni }, max_streams);
            }
            WtCapsule::DataBlocked { max_data } => ensure!(max_data <= MAX_VARINT, H2Error::CapsuleError),
            WtCapsule::StreamDataBlocked { stream_id, max_stream_data } => {
                self.ensure_stream_dir(stream_id, max_stream_data <= MAX_VARINT && self.can_receive_on(stream_id))?;
                self.check_stream_id_bounds(stream_id)?;
            }
            WtCapsule::StreamsBlocked { max_streams, .. } => ensure!(max_streams <= WT_MAX_STREAMS_LIMIT, H2Error::CapsuleError),
            WtCapsule::CloseSession { error_code, message } => {
                validate_close_message(message)?;
                self.close_session_state(error_code);
            }
            WtCapsule::DrainSession {} if self.state == WebTransportSessionState::Active => self.state = WebTransportSessionState::Draining,
            WtCapsule::DrainSession {} | WtCapsule::Unknown { .. } => {}
        }
        Ok(())
    }
    /// Decodes a generic RFC 9297 [`Capsule`] (e.g. from [`crate::H2Connection::feed_capsule_data`]) and applies it to this session.
    pub fn feed_h2_capsule<'a>(&mut self, capsule: &Capsule<'a>) -> Result<WtCapsule<'a>, H2Error> {
        ensure!(capsule.payload().len() <= self.config.max_capsule_len, H2Error::CapsuleError);
        let wt = decode_wt_capsule(capsule)?;
        self.on_capsule(&wt)?;
        Ok(wt)
    }
    fn get_tracked_or_err(&self, stream_id: u64) -> Result<WtStreamEntry, H2Error> {
        let next_local = if ((stream_id >> 1) & 1) != 0 { self.fc.peer_streams_uni_sent } else { self.fc.peer_streams_bidi_sent };
        let closed = (self.is_local_stream(stream_id) && (stream_id >> 2) < next_local) || self.is_peer_stream_closed(stream_id);
        self.streams.get(stream_id).copied().ok_or(if closed { H2Error::StreamClosed } else { H2Error::InvalidStreamId })
    }
    fn prepare_send_stream(&self, stream_id: u64, check_stopped: bool, closing: bool, check_bounds: bool) -> Result<WtStreamEntry, H2Error> {
        self.ensure_open()?;
        self.ensure_stream_dir(stream_id, self.can_send_on(stream_id))?;
        if check_bounds {
            self.check_stream_id_bounds(stream_id)?;
        }
        let entry = self.get_tracked_or_err(stream_id)?;
        ensure!(!entry.send_fin && (!check_stopped || entry.send_stopped.is_none()), H2Error::StreamClosed);
        ensure!(!(closing && entry.recv_closed()) || self.can_mark_peer_stream_closed(stream_id), H2Error::MaxConcurrentStreamsExceeded);
        Ok(entry)
    }
    #[inline(never)]
    fn send_stream_capsule_dyn(&mut self, stream_id: u64, data: &[u8], fin: bool, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let data_len = data.len() as u64;
        let entry = self.prepare_send_stream(stream_id, true, fin, false)?;
        let sid_len = varint_len(stream_id).ok_or(H2Error::InvalidStreamId)?;
        ensure!(sid_len.checked_add(data.len()).is_some_and(|n| n <= self.config.max_capsule_len), H2Error::CapsuleError);
        self.fc.check(false, WtFcMetric::Data, data_len, H2Error::FlowControlError)?;
        let next_stream_send = advance_flow_counter(entry.send_bytes, data_len, entry.send_max_data, H2Error::StreamFlowControlError)?;
        let w = encode_wt_capsule_dyn(&WtCapsule::Stream { stream_id, data, fin }, out)?;
        if let Some(e) = self.streams.get_mut(stream_id) {
            (e.send_bytes, e.send_fin) = (next_stream_send, e.send_fin | fin);
        }
        let _ = self.fc.check_and_add(false, WtFcMetric::Data, data_len, H2Error::FlowControlError);
        if fin {
            self.reclaim_if_closed(stream_id)?;
        }
        Ok(w)
    }
    /// Transactionally validates flow-control windows and `max_capsule_len`, encodes a `WT_STREAM` capsule into `out`, and commits send counters.
    pub fn send_stream_capsule<S: ByteSink + ?Sized>(&mut self, stream_id: u64, data: &[u8], fin: bool, out: &mut S) -> Result<usize, H2Error> {
        self.send_stream_capsule_dyn(stream_id, data, fin, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_reset_stream_capsule_dyn(&mut self, stream_id: u64, error_code: u64, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let _ = self.prepare_send_stream(stream_id, false, true, true)?;
        let w = encode_wt_capsule_dyn(&WtCapsule::ResetStream { stream_id, error_code }, out)?;
        if let Some(e) = self.streams.get_mut(stream_id) {
            e.send_fin = true;
            self.reclaim_if_closed(stream_id)?;
        }
        Ok(w)
    }
    /// Transactionally encodes a `WT_RESET_STREAM` capsule into `out` and marks the local send side closed.
    pub fn send_reset_stream_capsule<S: ByteSink + ?Sized>(&mut self, stream_id: u64, error_code: u64, out: &mut S) -> Result<usize, H2Error> {
        self.send_reset_stream_capsule_dyn(stream_id, error_code, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_stop_sending_capsule_dyn(&mut self, stream_id: u64, error_code: u64, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        self.ensure_open()?;
        self.ensure_stream_dir(stream_id, self.can_receive_on(stream_id))?;
        self.check_stream_id_bounds(stream_id)?;
        ensure!(self.streams.get(stream_id).map_or(!self.is_local_stream(stream_id) && !self.is_peer_stream_closed(stream_id), |e| !e.recv_closed()), H2Error::StreamClosed);
        encode_wt_capsule_dyn(&WtCapsule::StopSending { stream_id, error_code }, out)
    }
    /// Transactionally encodes a `WT_STOP_SENDING` capsule into `out` without closing the local receive side early.
    pub fn send_stop_sending_capsule<S: ByteSink + ?Sized>(&mut self, stream_id: u64, error_code: u64, out: &mut S) -> Result<usize, H2Error> {
        self.send_stop_sending_capsule_dyn(stream_id, error_code, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn grant_max_data_dyn(&mut self, new_max_data: u64, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        ensure!(self.state != WebTransportSessionState::Closed && new_max_data <= MAX_VARINT && new_max_data >= self.fc.local_max_data, H2Error::FlowControlError);
        encode_wt_capsule_dyn(&WtCapsule::MaxData { max_data: new_max_data }, out).inspect(|_| self.fc.update_limit(true, WtFcMetric::Data, new_max_data))
    }
    /// Advances the local session-level receive data limit and encodes a `WT_MAX_DATA` capsule into `out`.
    pub fn grant_max_data<S: ByteSink + ?Sized>(&mut self, new_max_data: u64, out: &mut S) -> Result<usize, H2Error> {
        self.grant_max_data_dyn(new_max_data, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn grant_max_stream_data_dyn(&mut self, stream_id: u64, new_max_stream_data: u64, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        ensure!(self.state != WebTransportSessionState::Closed && new_max_stream_data <= MAX_VARINT && self.can_receive_on(stream_id), H2Error::StreamFlowControlError);
        let entry = self.get_tracked_or_err(stream_id)?;
        ensure!(!entry.recv_closed(), H2Error::StreamClosed);
        ensure!(new_max_stream_data >= entry.recv_max_data, H2Error::StreamFlowControlError);
        encode_wt_capsule_dyn(&WtCapsule::MaxStreamData { stream_id, max_stream_data: new_max_stream_data }, out).inspect(|_| _ = self.streams.get_mut(stream_id).map(|e| e.recv_max_data = new_max_stream_data))
    }
    /// Advances the local per-stream receive data limit for `stream_id` and encodes a `WT_MAX_STREAM_DATA` capsule into `out`.
    pub fn grant_max_stream_data<S: ByteSink + ?Sized>(&mut self, stream_id: u64, new_max_stream_data: u64, out: &mut S) -> Result<usize, H2Error> {
        self.grant_max_stream_data_dyn(stream_id, new_max_stream_data, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn grant_max_streams_dyn(&mut self, dir: WebTransportStreamDir, new_max_streams: u64, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let (bidi, metric, cur) = match dir {
            WebTransportStreamDir::Bidi => (true, WtFcMetric::Bidi, self.fc.local_max_streams_bidi),
            WebTransportStreamDir::Uni => (false, WtFcMetric::Uni, self.fc.local_max_streams_uni),
        };
        ensure!(self.state != WebTransportSessionState::Closed && new_max_streams <= WT_MAX_STREAMS_LIMIT && new_max_streams >= cur, H2Error::FlowControlError);
        encode_wt_capsule_dyn(&WtCapsule::MaxStreams { bidi, max_streams: new_max_streams }, out).inspect(|_| self.fc.update_limit(true, metric, new_max_streams))
    }
    /// Advances the local cumulative peer stream limit for `dir` and encodes a `WT_MAX_STREAMS` capsule into `out`.
    pub fn grant_max_streams<S: ByteSink + ?Sized>(&mut self, dir: WebTransportStreamDir, new_max_streams: u64, out: &mut S) -> Result<usize, H2Error> {
        self.grant_max_streams_dyn(dir, new_max_streams, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_datagram_capsule_dyn(&self, payload: &[u8], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        self.ensure_open()?;
        ensure!(payload.len() <= self.config.max_datagram_len, H2Error::CapsuleError);
        encode_wt_capsule_dyn(&WtCapsule::Datagram { payload }, out)
    }
    /// Encodes a `DATAGRAM` capsule into `out`, enforcing `max_datagram_len` and session open state.
    pub fn send_datagram_capsule<S: ByteSink + ?Sized>(&self, payload: &[u8], out: &mut S) -> Result<usize, H2Error> {
        self.send_datagram_capsule_dyn(payload, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_drain_session_dyn(&mut self, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        self.ensure_open()?;
        encode_wt_capsule_dyn(&WtCapsule::DrainSession {}, out).inspect(|_| self.state = WebTransportSessionState::Draining)
    }
    /// Encodes a `WT_DRAIN_SESSION` capsule into `out` and transitions the session to [`WebTransportSessionState::Draining`].
    pub fn send_drain_session<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, H2Error> {
        self.send_drain_session_dyn(&mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_close_session_dyn(&mut self, error_code: u32, message: &[u8], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        self.ensure_open()?;
        encode_wt_capsule_dyn(&WtCapsule::CloseSession { error_code, message }, out).inspect(|_| self.close_session_state(error_code))
    }
    /// Encodes a `WT_CLOSE_SESSION` capsule into `out` and transitions the session to [`WebTransportSessionState::Closed`].
    pub fn send_close_session<S: ByteSink + ?Sized>(&mut self, error_code: u32, message: &[u8], out: &mut S) -> Result<usize, H2Error> {
        self.send_close_session_dyn(error_code, message, &mut as_dyn_sink(out))
    }
}
