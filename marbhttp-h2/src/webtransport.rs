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
    frame::{Capsule, CAPSULE_TYPE_DATAGRAM},
    hpack::HeaderBlockScratch,
    validate::H2RequestHead,
};
use alloc::vec::Vec;
use core::fmt;
use marbhttp_header_secure::{
    binary_http::{as_dyn_sink, write_atomic, IntMap},
    capsule::{decode_raw_capsule, encode_raw_capsule_header, CapsuleCodecError},
    cors::{parse_origin, Origin},
    sfv::{self, BareItem, ListMember, SfvError},
    uri::parse_authority_bytes,
    varint::{decode_varint, encode_varint, varint_len, VarIntError, MAX_VARINT},
    ByteSink,
};

pub_consts! {
    "WebTransport Extended CONNECT `:protocol` token (`\"webtransport\"`)." => PROTOCOL_WEBTRANSPORT: &[u8] = b"webtransport";
    "Lowercase HTTP/2 header name for client-offered WebTransport subprotocols (`\"wt-available-protocols\"`)." => WT_AVAILABLE_PROTOCOLS_HEADER: &[u8] = b"wt-available-protocols";
    "Lowercase HTTP/2 header name for the server-selected WebTransport subprotocol (`\"wt-protocol\"`)." => WT_PROTOCOL_HEADER: &[u8] = b"wt-protocol";
    "Lowercase HTTP/2 header name for the RFC 6454 / Fetch `Origin` header (`\"origin\"`)." => ORIGIN_HEADER: &[u8] = b"origin";
    "Maximum byte length of a `WT_CLOSE_SESSION` UTF-8 application error message (`1024`)." => WT_CLOSE_MESSAGE_MAX_LEN: usize = 1_024;
    "Maximum allowed WebTransport stream count limit (`2^60`)." => WT_MAX_STREAMS_LIMIT: u64 = 1u64 << 60;
    "WebTransport-over-HTTP/2 `WT_RESET_STREAM` capsule type (`0x190b_4d39`)." => CAPSULE_TYPE_WT_RESET_STREAM: u64 = 0x190b_4d39;
    "WebTransport-over-HTTP/2 `WT_STOP_SENDING` capsule type (`0x190b_4d3a`)." => CAPSULE_TYPE_WT_STOP_SENDING: u64 = 0x190b_4d3a;
    "WebTransport-over-HTTP/2 `WT_STREAM` (without FIN) capsule type (`0x190b_4d3b`)." => CAPSULE_TYPE_WT_STREAM: u64 = 0x190b_4d3b;
    "WebTransport-over-HTTP/2 `WT_STREAM` (with FIN) capsule type (`0x190b_4d3c`)." => CAPSULE_TYPE_WT_STREAM_FIN: u64 = 0x190b_4d3c;
    "WebTransport-over-HTTP/2 `WT_MAX_DATA` capsule type (`0x190b_4d3d`)." => CAPSULE_TYPE_WT_MAX_DATA: u64 = 0x190b_4d3d;
    "WebTransport-over-HTTP/2 `WT_MAX_STREAM_DATA` capsule type (`0x190b_4d3e`)." => CAPSULE_TYPE_WT_MAX_STREAM_DATA: u64 = 0x190b_4d3e;
    "WebTransport-over-HTTP/2 `WT_MAX_STREAMS` (bidirectional) capsule type (`0x190b_4d3f`)." => CAPSULE_TYPE_WT_MAX_STREAMS_BIDI: u64 = 0x190b_4d3f;
    "WebTransport-over-HTTP/2 `WT_MAX_STREAMS` (unidirectional) capsule type (`0x190b_4d40`)." => CAPSULE_TYPE_WT_MAX_STREAMS_UNI: u64 = 0x190b_4d40;
    "WebTransport-over-HTTP/2 `WT_DATA_BLOCKED` capsule type (`0x190b_4d41`)." => CAPSULE_TYPE_WT_DATA_BLOCKED: u64 = 0x190b_4d41;
    "WebTransport-over-HTTP/2 `WT_STREAM_DATA_BLOCKED` capsule type (`0x190b_4d42`)." => CAPSULE_TYPE_WT_STREAM_DATA_BLOCKED: u64 = 0x190b_4d42;
    "WebTransport-over-HTTP/2 `WT_STREAMS_BLOCKED` (bidirectional) capsule type (`0x190b_4d43`)." => CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI: u64 = 0x190b_4d43;
    "WebTransport-over-HTTP/2 `WT_STREAMS_BLOCKED` (unidirectional) capsule type (`0x190b_4d44`)." => CAPSULE_TYPE_WT_STREAMS_BLOCKED_UNI: u64 = 0x190b_4d44;
    "WebTransport `WT_CLOSE_SESSION` capsule type (`0x2843`)." => CAPSULE_TYPE_WT_CLOSE_SESSION: u64 = 0x2843;
    "WebTransport `WT_DRAIN_SESSION` capsule type (`0x78ae`)." => CAPSULE_TYPE_WT_DRAIN_SESSION: u64 = 0x78ae;
}

#[inline]
const fn map_sfv_err(err: SfvError) -> H2Error {
    match err {
        SfvError::Overflow => H2Error::BufferTooSmall,
        _ => H2Error::InvalidHeaderValue,
    }
}

#[inline]
const fn map_varint_err(err: VarIntError) -> H2Error {
    match err {
        VarIntError::BufferTooSmall => H2Error::BufferTooSmall,
        _ => H2Error::CapsuleError,
    }
}

#[inline]
const fn map_raw_capsule_err(err: CapsuleCodecError) -> H2Error {
    match err {
        CapsuleCodecError::Incomplete => H2Error::Incomplete,
        CapsuleCodecError::BufferTooSmall => H2Error::BufferTooSmall,
        _ => H2Error::CapsuleError,
    }
}

#[inline(never)]
fn encode_wt_available_protocols_dyn(protocols: &[&[u8]], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    ensure!(!protocols.is_empty(), H2Error::InvalidHeaderValue);
    write_atomic(out, |sink| {
        for (idx, &proto) in protocols.iter().enumerate() {
            if idx > 0 {
                sink.try_extend_from_slice(b", ")?;
            }
            sfv::encode_item(BareItem::String(proto), &[], sink).map_err(map_sfv_err)?;
        }
        Ok(())
    })
}

/// Transactionally encodes a non-empty list of WebTransport subprotocols as an RFC 9651 Structured Field List of Strings for `WT-Available-Protocols`.
#[inline(always)]
pub fn encode_wt_available_protocols<S: ByteSink + ?Sized>(protocols: &[&[u8]], out: &mut S) -> Result<usize, H2Error> {
    encode_wt_available_protocols_dyn(protocols, &mut as_dyn_sink(out))
}

#[inline(never)]
fn encode_wt_protocol_dyn(protocol: &[u8], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    write_atomic(out, |sink| {
        sfv::encode_item(BareItem::String(protocol), &[], sink).map_err(map_sfv_err)?;
        Ok(())
    })
}

/// Transactionally encodes a single selected WebTransport subprotocol as an RFC 9651 Structured Field String for `WT-Protocol`.
#[inline(always)]
pub fn encode_wt_protocol<S: ByteSink + ?Sized>(protocol: &[u8], out: &mut S) -> Result<usize, H2Error> {
    encode_wt_protocol_dyn(protocol, &mut as_dyn_sink(out))
}

fn for_each_wt_protocol_raw(header_value: &[u8], mut f: impl FnMut(&[u8]) -> Result<(), H2Error>) -> Result<(), H2Error> {
    let mut saw_any = false;
    for member in sfv::parse_list(header_value) {
        let member = member.map_err(map_sfv_err)?;
        let ListMember::Item(item) = member else {
            return Err(H2Error::InvalidHeaderValue);
        };
        let BareItem::String(raw) = item.bare else {
            return Err(H2Error::InvalidHeaderValue);
        };
        saw_any = true;
        f(raw)?;
    }
    ensure!(saw_any, H2Error::InvalidHeaderValue);
    Ok(())
}

#[inline]
fn unescape_sfv_string(raw: &[u8]) -> Result<Vec<u8>, H2Error> {
    let mut unescaped = Vec::with_capacity(raw.len());
    sfv::unescape_string(raw, &mut unescaped).map_err(map_sfv_err)?;
    Ok(unescaped)
}

/// Parses a `WT-Available-Protocols` RFC 9651 Structured Field List of Strings, unescaping `\"` and `\\` and ignoring unknown item parameters.
pub fn parse_wt_available_protocols(header_value: &[u8]) -> Result<Vec<Vec<u8>>, H2Error> {
    let mut protocols = Vec::new();
    for_each_wt_protocol_raw(header_value, |raw| {
        protocols.push(unescape_sfv_string(raw)?);
        Ok(())
    })?;
    Ok(protocols)
}

/// Decodes a `WT-Protocol` RFC 9651 Structured Field String item, unescaping `\"` and `\\` and ignoring unknown item parameters.
pub fn decode_wt_protocol(header_value: &[u8]) -> Result<Vec<u8>, H2Error> {
    let item = sfv::parse_item(header_value).map_err(map_sfv_err)?;
    let BareItem::String(raw) = item.bare else {
        return Err(H2Error::InvalidHeaderValue);
    };
    unescape_sfv_string(raw)
}

/// Selects the first client-offered subprotocol in `offered_header` (`WT-Available-Protocols`) that appears in `supported`, preserving client preference order.
pub fn negotiate_wt_protocol<'a>(offered_header: &[u8], supported: &[&'a [u8]]) -> Result<Option<&'a [u8]>, H2Error> {
    let mut selected: Option<&'a [u8]> = None;
    let mut scratch = Vec::new();
    for_each_wt_protocol_raw(offered_header, |raw| {
        let candidate: &[u8] = if raw.contains(&b'\\') {
            scratch.clear();
            sfv::unescape_string(raw, &mut scratch).map_err(map_sfv_err)?;
            scratch.as_slice()
        } else {
            raw
        };
        if selected.is_none()
            && let Some(&matched) = supported.iter().find(|&&cand| cand == candidate)
        {
            selected = Some(matched);
        }
        Ok(())
    })?;
    Ok(selected)
}

/// Builds WebTransport-over-HTTP/2 Extended `CONNECT` request headers (`:method`, `:protocol`, `:scheme`, `:authority`, `:path`).
#[inline]
pub const fn webtransport_request_headers<'a>(authority: &'a [u8], path: &'a [u8]) -> [(&'a [u8], &'a [u8]); 5] {
    [(b":method", b"CONNECT"), (b":protocol", PROTOCOL_WEBTRANSPORT), (b":scheme", b"https"), (b":authority", authority), (b":path", path)]
}

/// Builds WebTransport-over-HTTP/2 Extended `CONNECT` request headers including a pre-encoded `wt-available-protocols` header value.
#[inline]
pub const fn webtransport_request_headers_with_protocols<'a>(authority: &'a [u8], path: &'a [u8], available_protocols: &'a [u8]) -> [(&'a [u8], &'a [u8]); 6] {
    [(b":method", b"CONNECT"), (b":protocol", PROTOCOL_WEBTRANSPORT), (b":scheme", b"https"), (b":authority", authority), (b":path", path), (WT_AVAILABLE_PROTOCOLS_HEADER, available_protocols)]
}

/// Builds WebTransport-over-HTTP/2 `200` Extended `CONNECT` response headers.
#[inline]
pub const fn webtransport_response_headers() -> [(&'static [u8], &'static [u8]); 1] {
    [(b":status", b"200")]
}

/// Builds WebTransport-over-HTTP/2 `200` Extended `CONNECT` response headers including a pre-encoded `wt-protocol` header value.
#[inline]
pub const fn webtransport_response_headers_with_protocol(protocol: &[u8]) -> [(&[u8], &[u8]); 2] {
    [(b":status", b"200"), (WT_PROTOCOL_HEADER, protocol)]
}

#[inline]
fn default_port_for_scheme(scheme: &[u8]) -> Option<u16> {
    if scheme.eq_ignore_ascii_case(b"https") {
        Some(443)
    } else if scheme.eq_ignore_ascii_case(b"http") {
        Some(80)
    } else {
        None
    }
}

#[inline]
fn origins_match_tuple(scheme_a: &[u8], host_a: &[u8], port_a: Option<u16>, scheme_b: &[u8], host_b: &[u8], port_b: Option<u16>) -> bool {
    if !scheme_a.eq_ignore_ascii_case(scheme_b) || !host_a.eq_ignore_ascii_case(host_b) {
        return false;
    }
    port_a.or_else(|| default_port_for_scheme(scheme_a)) == port_b.or_else(|| default_port_for_scheme(scheme_b))
}

/// Checks whether an RFC 6454 / Fetch `Origin` header value matches the request's `(:scheme, :authority)` tuple (same-origin check).
pub fn check_same_origin(origin: &[u8], request_scheme: &[u8], request_authority: &[u8]) -> bool {
    let Ok(Origin::Tuple { scheme: orig_scheme, host: orig_host, port: orig_port, .. }) = parse_origin(origin) else {
        return false;
    };
    let Ok(auth) = parse_authority_bytes(request_authority) else {
        return false;
    };
    origins_match_tuple(orig_scheme, orig_host, orig_port, request_scheme, auth.host_slice(request_authority), auth.port())
}

/// Policy for validating the HTTP `Origin` header on incoming WebTransport-over-HTTP/2 Extended `CONNECT` requests.
#[derive(Default)]
pub enum OriginPolicy<'a> {
    /// Requires any present `Origin` header to match the request's `(:scheme, :authority)` via [`check_same_origin`] (permits non-browser clients that omit `Origin`).
    #[default]
    SameOrigin,
    /// Requires a present `Origin` header matching one of the allowed serialized origins (e.g. `b"https://app.example.com"`), compared by normalized `(scheme, host, effective_port)`.
    AllowList(&'a [&'a [u8]]),
    /// Delegates `Origin` validation to a caller-supplied predicate receiving `Option<&[u8]>` (`None` when `Origin` is absent).
    Custom(&'a dyn Fn(Option<&[u8]>) -> bool),
    /// Accepts any request regardless of `Origin` (use only when authentication is enforced out-of-band).
    AllowAny,
}

impl Clone for OriginPolicy<'_> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl Copy for OriginPolicy<'_> {}

impl fmt::Debug for OriginPolicy<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SameOrigin => f.write_str("OriginPolicy::SameOrigin"),
            Self::AllowList(list) => f.debug_tuple("OriginPolicy::AllowList").field(list).finish(),
            Self::Custom(_) => f.write_str("OriginPolicy::Custom(<fn>)"),
            Self::AllowAny => f.write_str("OriginPolicy::AllowAny"),
        }
    }
}

/// Validated server-side WebTransport-over-HTTP/2 Extended `CONNECT` request metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WebTransportRequest<'a, 'b> {
    /// Validated `:scheme` pseudo-header value.
    pub scheme: &'a [u8],
    /// Validated `:authority` pseudo-header value.
    pub authority: &'a [u8],
    /// Validated `:path` pseudo-header value.
    pub path: &'a [u8],
    /// Validated `Origin` header value, if present on the request.
    pub origin: Option<&'a [u8]>,
    /// First client-offered subprotocol from `WT-Available-Protocols` matching `supported_protocols`, if any.
    pub negotiated_protocol: Option<&'b [u8]>,
}

type OriginTuple<'a> = (&'a [u8], &'a [u8], Option<u16>);

#[inline]
fn parse_origin_tuple(raw: &[u8]) -> Result<OriginTuple<'_>, H2Error> {
    let Origin::Tuple { scheme, host, port, .. } = parse_origin(raw).map_err(|_| H2Error::InvalidHeaderValue)? else {
        return Err(H2Error::StreamProtocolError);
    };
    Ok((scheme, host, port))
}

/// Server-side WebTransport-over-HTTP/2 Extended `CONNECT` request validator.
///
/// Validates `:method = CONNECT`, `:protocol = webtransport`, non-empty `:scheme`, valid non-empty `:authority`,
/// and non-empty `:path`, enforces `origin_policy` against the `Origin` header (rejecting duplicate `Origin`
/// headers with [`H2Error::InvalidHeaderValue`] and disallowed origins with [`H2Error::StreamProtocolError`]),
/// and negotiates an optional subprotocol from `WT-Available-Protocols` via [`negotiate_wt_protocol`].
pub fn parse_webtransport_request<'a, 'b>(head: &H2RequestHead, scratch: &'a HeaderBlockScratch, origin_policy: OriginPolicy<'_>, supported_protocols: &[&'b [u8]]) -> Result<WebTransportRequest<'a, 'b>, H2Error> {
    ensure!(head.method(scratch) == b"CONNECT" && head.protocol(scratch) == Some(PROTOCOL_WEBTRANSPORT), H2Error::InvalidPseudoHeader);
    let scheme = head.scheme(scratch).filter(|s| !s.is_empty()).ok_or(H2Error::InvalidPseudoHeader)?;
    let authority = head.authority(scratch).filter(|a| !a.is_empty()).ok_or(H2Error::InvalidPseudoHeader)?;
    let path = head.path(scratch).filter(|p| !p.is_empty()).ok_or(H2Error::InvalidPseudoHeader)?;
    let parsed_auth = parse_authority_bytes(authority).map_err(|_| H2Error::InvalidPseudoHeader)?;

    let buf = scratch.buffer();
    let (mut origin, mut negotiated_protocol) = (None, None);
    for hdr in scratch.headers() {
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

    match origin_policy {
        OriginPolicy::SameOrigin => {
            if let Some(raw) = origin {
                let (os, oh, op) = parse_origin_tuple(raw)?;
                ensure!(origins_match_tuple(os, oh, op, scheme, parsed_auth.host_slice(authority), parsed_auth.port()), H2Error::StreamProtocolError);
            }
        }
        OriginPolicy::AllowList(allowed) => {
            let (os, oh, op) = parse_origin_tuple(origin.ok_or(H2Error::StreamProtocolError)?)?;
            let matched = allowed.iter().any(|&cand| {
                matches!(
                    parse_origin(cand),
                    Ok(Origin::Tuple { scheme: cs, host: ch, port: cp, .. }) if origins_match_tuple(os, oh, op, cs, ch, cp)
                )
            });
            ensure!(matched, H2Error::StreamProtocolError);
        }
        OriginPolicy::Custom(pred) => ensure!(pred(origin), H2Error::StreamProtocolError),
        OriginPolicy::AllowAny => {}
    }

    Ok(WebTransportRequest { scheme, authority, path, origin, negotiated_protocol })
}

doc_struct_enum! {
    /// Zero-copy WebTransport-over-HTTP/2 (`draft-ietf-webtrans-http2`) and RFC 9297 HTTP Capsule representation.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum WtCapsule<'a> {
        Datagram => "RFC 9297 §3.5 `DATAGRAM` capsule (`0x00`)." { payload: &'a [u8] => "Datagram payload bytes.", }
        Stream => "`WT_STREAM` capsule (`0x190b_4d3b` / `0x190b_4d3c` with `FIN`)." { stream_id: u64 => "62-bit WebTransport stream identifier.", data: &'a [u8] => "Stream payload bytes.", fin: bool => "`true` if this capsule carries the final bytes of the stream (`0x190b_4d3c`).", }
        ResetStream => "`WT_RESET_STREAM` capsule (`0x190b_4d39`)." { stream_id: u64 => "Target stream identifier.", error_code: u64 => "Application protocol error code.", }
        StopSending => "`WT_STOP_SENDING` capsule (`0x190b_4d3a`)." { stream_id: u64 => "Target stream identifier.", error_code: u64 => "Application protocol error code.", }
        MaxData => "`WT_MAX_DATA` capsule (`0x190b_4d3d`)." { max_data: u64 => "Session-level maximum data limit.", }
        MaxStreamData => "`WT_MAX_STREAM_DATA` capsule (`0x190b_4d3e`)." { stream_id: u64 => "Target stream identifier.", max_stream_data: u64 => "Per-stream maximum data limit.", }
        MaxStreams => "`WT_MAX_STREAMS` capsule (`0x190b_4d3f` bidi / `0x190b_4d40` uni)." { bidi: bool => "`true` for bidirectional streams, `false` for unidirectional streams.", max_streams: u64 => "Maximum cumulative stream count (`<= 2^60`).", }
        DataBlocked => "`WT_DATA_BLOCKED` capsule (`0x190b_4d41`)." { max_data: u64 => "Session-level data limit at which blocking occurred.", }
        StreamDataBlocked => "`WT_STREAM_DATA_BLOCKED` capsule (`0x190b_4d42`)." { stream_id: u64 => "Blocked stream identifier.", max_stream_data: u64 => "Per-stream data limit at which blocking occurred.", }
        StreamsBlocked => "`WT_STREAMS_BLOCKED` capsule (`0x190b_4d43` bidi / `0x190b_4d44` uni)." { bidi: bool => "`true` for bidirectional streams, `false` for unidirectional streams.", max_streams: u64 => "Stream count limit at which blocking occurred (`<= 2^60`).", }
        CloseSession => "`WT_CLOSE_SESSION` capsule (`0x2843`)." { error_code: u32 => "32-bit big-endian application error code.", message: &'a [u8] => "UTF-8 error message (`<= 1024` bytes).", }
        DrainSession => "`WT_DRAIN_SESSION` capsule (`0x78ae`)." {}
        Unknown => "Unrecognized extension capsule type (ignored per RFC 9297 §3.2)." { capsule_type: u64 => "Raw capsule type VarInt.", value: &'a [u8] => "Raw capsule value bytes.", }
    }
}

impl WtCapsule<'_> {
    /// Returns the wire VarInt capsule type identifier for this WebTransport capsule.
    #[inline]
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

#[inline]
fn decode_single_varint_exact(buf: &[u8]) -> Result<u64, H2Error> {
    let (v, n) = decode_varint(buf).map_err(map_varint_err)?;
    ensure!(n == buf.len(), H2Error::CapsuleError);
    Ok(v)
}

#[inline]
fn decode_pair_varint_exact(buf: &[u8]) -> Result<(u64, u64), H2Error> {
    let (v0, n0) = decode_varint(buf).map_err(map_varint_err)?;
    let (v1, n1) = decode_varint(&buf[n0..]).map_err(map_varint_err)?;
    ensure!(n0 + n1 == buf.len(), H2Error::CapsuleError);
    Ok((v0, v1))
}

#[inline]
fn decode_stream_limit_exact(buf: &[u8]) -> Result<u64, H2Error> {
    let max_streams = decode_single_varint_exact(buf)?;
    ensure!(max_streams <= WT_MAX_STREAMS_LIMIT, H2Error::CapsuleError);
    Ok(max_streams)
}

#[inline]
fn validate_close_message(message: &[u8]) -> Result<(), H2Error> {
    ensure!(message.len() <= WT_CLOSE_MESSAGE_MAX_LEN && core::str::from_utf8(message).is_ok(), H2Error::CapsuleError);
    Ok(())
}

/// Decodes a typed [`WtCapsule`] from a generic RFC 9297 [`Capsule`].
pub fn decode_wt_capsule<'a>(capsule: &Capsule<'a>) -> Result<WtCapsule<'a>, H2Error> {
    decode_wt_capsule_parts(capsule.capsule_type(), capsule.payload())
}

#[inline]
fn decode_wt_capsule_parts<'a>(capsule_type: u64, value: &'a [u8]) -> Result<WtCapsule<'a>, H2Error> {
    match capsule_type {
        CAPSULE_TYPE_DATAGRAM => Ok(WtCapsule::Datagram { payload: value }),
        CAPSULE_TYPE_WT_STREAM | CAPSULE_TYPE_WT_STREAM_FIN => {
            let (stream_id, n) = decode_varint(value).map_err(map_varint_err)?;
            Ok(WtCapsule::Stream { stream_id, data: &value[n..], fin: capsule_type == CAPSULE_TYPE_WT_STREAM_FIN })
        }
        CAPSULE_TYPE_WT_RESET_STREAM => {
            let (stream_id, error_code) = decode_pair_varint_exact(value)?;
            Ok(WtCapsule::ResetStream { stream_id, error_code })
        }
        CAPSULE_TYPE_WT_STOP_SENDING => {
            let (stream_id, error_code) = decode_pair_varint_exact(value)?;
            Ok(WtCapsule::StopSending { stream_id, error_code })
        }
        CAPSULE_TYPE_WT_MAX_DATA => Ok(WtCapsule::MaxData { max_data: decode_single_varint_exact(value)? }),
        CAPSULE_TYPE_WT_MAX_STREAM_DATA => {
            let (stream_id, max_stream_data) = decode_pair_varint_exact(value)?;
            Ok(WtCapsule::MaxStreamData { stream_id, max_stream_data })
        }
        CAPSULE_TYPE_WT_MAX_STREAMS_BIDI | CAPSULE_TYPE_WT_MAX_STREAMS_UNI => Ok(WtCapsule::MaxStreams { bidi: capsule_type == CAPSULE_TYPE_WT_MAX_STREAMS_BIDI, max_streams: decode_stream_limit_exact(value)? }),
        CAPSULE_TYPE_WT_DATA_BLOCKED => Ok(WtCapsule::DataBlocked { max_data: decode_single_varint_exact(value)? }),
        CAPSULE_TYPE_WT_STREAM_DATA_BLOCKED => {
            let (stream_id, max_stream_data) = decode_pair_varint_exact(value)?;
            Ok(WtCapsule::StreamDataBlocked { stream_id, max_stream_data })
        }
        CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI | CAPSULE_TYPE_WT_STREAMS_BLOCKED_UNI => {
            Ok(WtCapsule::StreamsBlocked { bidi: capsule_type == CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI, max_streams: decode_stream_limit_exact(value)? })
        }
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
    let (ty, value, used) = decode_raw_capsule(buf, max_capsule_len).map_err(map_raw_capsule_err)?;
    Ok((decode_wt_capsule_parts(ty, value)?, used))
}

#[inline]
fn write_capsule_with_prefix(capsule_type: u64, prefix: &[u8], body: &[u8], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    let val_len = prefix.len().checked_add(body.len()).ok_or(H2Error::CapsuleError)?;
    let mut hdr = [0u8; 16];
    let hdr_len = encode_raw_capsule_header(capsule_type, val_len as u64, &mut hdr).map_err(map_raw_capsule_err)?;
    write_atomic(out, |sink| {
        sink.try_extend_from_slice(&hdr[..hdr_len])?;
        if !prefix.is_empty() {
            sink.try_extend_from_slice(prefix)?;
        }
        if !body.is_empty() {
            sink.try_extend_from_slice(body)?;
        }
        Ok(())
    })
}

#[inline]
fn write_varint1(ty: u64, v0: u64, body: &[u8], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    let mut pre = [0u8; 8];
    let n = encode_varint(v0, &mut pre).map_err(map_varint_err)?;
    write_capsule_with_prefix(ty, &pre[..n], body, out)
}

#[inline]
fn write_varint2(ty: u64, v0: u64, v1: u64, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    let mut pre = [0u8; 16];
    let n0 = encode_varint(v0, &mut pre).map_err(map_varint_err)?;
    let n1 = encode_varint(v1, &mut pre[n0..]).map_err(map_varint_err)?;
    write_capsule_with_prefix(ty, &pre[..n0 + n1], &[], out)
}

#[inline(never)]
fn encode_wt_capsule_dyn(capsule: &WtCapsule<'_>, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    let ty = capsule.capsule_type();
    match *capsule {
        WtCapsule::Datagram { payload } => write_capsule_with_prefix(ty, &[], payload, out),
        WtCapsule::Stream { stream_id, data, .. } => write_varint1(ty, stream_id, data, out),
        WtCapsule::ResetStream { stream_id, error_code } | WtCapsule::StopSending { stream_id, error_code } => write_varint2(ty, stream_id, error_code, out),
        WtCapsule::MaxData { max_data } | WtCapsule::DataBlocked { max_data } => write_varint1(ty, max_data, &[], out),
        WtCapsule::MaxStreamData { stream_id, max_stream_data } | WtCapsule::StreamDataBlocked { stream_id, max_stream_data } => write_varint2(ty, stream_id, max_stream_data, out),
        WtCapsule::MaxStreams { max_streams, .. } | WtCapsule::StreamsBlocked { max_streams, .. } => {
            ensure!(max_streams <= WT_MAX_STREAMS_LIMIT, H2Error::CapsuleError);
            write_varint1(ty, max_streams, &[], out)
        }
        WtCapsule::CloseSession { error_code, message } => {
            validate_close_message(message)?;
            write_capsule_with_prefix(ty, &error_code.to_be_bytes(), message, out)
        }
        WtCapsule::DrainSession {} => write_capsule_with_prefix(ty, &[], &[], out),
        WtCapsule::Unknown { capsule_type, value } => {
            ensure!(varint_len(capsule_type).is_some(), H2Error::CapsuleError);
            write_capsule_with_prefix(capsule_type, &[], value, out)
        }
    }
}

/// Transactionally encodes a typed [`WtCapsule`] directly into any [`ByteSink`] with zero intermediate heap allocations.
#[inline(always)]
pub fn encode_wt_capsule<S: ByteSink + ?Sized>(capsule: &WtCapsule<'_>, out: &mut S) -> Result<usize, H2Error> {
    encode_wt_capsule_dyn(capsule, &mut as_dyn_sink(out))
}

doc_enum! {
    /// WebTransport stream directionality (QUIC RFC 9000 §2.1 bit 1).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum WebTransportStreamDir {
        Bidi => "Bidirectional WebTransport stream (`(stream_id & 0x02) == 0`).";
        Uni => "Unidirectional WebTransport stream (`(stream_id & 0x02) != 0`).";
    }
}

doc_enum! {
    /// Lifecycle state of a [`WebTransportSession`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum WebTransportSessionState {
        Active => "Session is open and accepting new streams, data, and datagrams.";
        Draining => "Session received or sent `WT_DRAIN_SESSION`; existing streams may finish, new local streams are rejected.";
        Closed => "Session received or sent `WT_CLOSE_SESSION` and rejects further capsules.";
    }
}

/// Returns `true` if `stream_id` is client-initiated (`(stream_id & 1) == 0`).
#[inline(always)]
pub const fn wt_stream_is_client(stream_id: u64) -> bool {
    (stream_id & 1) == 0
}

/// Returns `true` if `stream_id` is bidirectional (`(stream_id & 2) == 0`).
#[inline(always)]
pub const fn wt_stream_is_bidi(stream_id: u64) -> bool {
    (stream_id & 2) == 0
}

/// Returns the [`WebTransportStreamDir`] of `stream_id`.
#[inline(always)]
pub const fn wt_stream_dir(stream_id: u64) -> WebTransportStreamDir {
    if wt_stream_is_bidi(stream_id) {
        WebTransportStreamDir::Bidi
    } else {
        WebTransportStreamDir::Uni
    }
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
    peer_initial_max_stream_data_bidi: u64 = 262_144, with_peer_initial_max_stream_data_bidi(v) = if v > MAX_VARINT { MAX_VARINT } else { v }, "Peer initial per-stream receive data limit for bidirectional streams (default 256 KiB).";
    peer_initial_max_stream_data_uni: u64 = 262_144, with_peer_initial_max_stream_data_uni(v) = if v > MAX_VARINT { MAX_VARINT } else { v }, "Peer initial per-stream receive data limit for unidirectional streams (default 256 KiB).";
    peer_initial_max_streams_bidi: u64 = 64, with_peer_initial_max_streams_bidi(v) = if v > WT_MAX_STREAMS_LIMIT { WT_MAX_STREAMS_LIMIT } else { v }, "Peer initial maximum cumulative locally-initiated bidirectional streams (default `64`).";
    peer_initial_max_streams_uni: u64 = 64, with_peer_initial_max_streams_uni(v) = if v > WT_MAX_STREAMS_LIMIT { WT_MAX_STREAMS_LIMIT } else { v }, "Peer initial maximum cumulative locally-initiated unidirectional streams (default `64`).";
    max_capsule_len: usize = 65_536, with_max_capsule_len(v) = v, "Anti-DoS cap on a single decoded WebTransport capsule payload in bytes (default 64 KiB).";
    max_datagram_len: usize = 65_535, with_max_datagram_len(v) = v, "Anti-DoS cap on a single WebTransport `DATAGRAM` capsule payload in bytes (default 65_535).";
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
    const fn is_closed(self) -> bool {
        (self.recv_fin || self.recv_reset.is_some()) && (self.send_fin || self.send_stopped.is_some())
    }
}

/// Bounded, `#![no_std]` + `alloc` WebTransport-over-HTTP/2 session state machine with stream multiplexing,
/// per-session and per-stream flow control, and anti-DoS resource bounds.
#[derive(Clone, Debug)]
pub struct WebTransportSession {
    role: H2Role,
    config: WebTransportConfig,
    state: WebTransportSessionState,
    close_error_code: Option<u32>,
    local_max_data: u64,
    session_recv_bytes: u64,
    local_max_streams_bidi: u64,
    local_max_streams_uni: u64,
    peer_max_data: u64,
    session_send_bytes: u64,
    peer_max_streams_bidi: u64,
    peer_max_streams_uni: u64,
    next_local_bidi_seq: u64,
    next_local_uni_seq: u64,
    closed_peer_bidi_watermark: u64,
    closed_peer_uni_watermark: u64,
    closed_peer_bidi: IntMap<()>,
    closed_peer_uni: IntMap<()>,
    streams: IntMap<WtStreamEntry>,
}

impl WebTransportSession {
    /// Creates a new WebTransport-over-HTTP/2 session for `role` with `config`.
    pub fn new(role: H2Role, config: WebTransportConfig) -> Self {
        Self::with_seed(role, config, 0)
    }

    /// Creates a new WebTransport-over-HTTP/2 session with an explicit hash seed for deterministic testing.
    pub fn with_seed(role: H2Role, config: WebTransportConfig, seed: u64) -> Self {
        fn new_map<V>(seed: u64) -> IntMap<V> {
            if seed != 0 {
                IntMap::with_seed(seed)
            } else {
                IntMap::new()
            }
        }
        Self {
            role,
            config,
            state: WebTransportSessionState::Active,
            close_error_code: None,
            local_max_data: config.initial_max_data,
            session_recv_bytes: 0,
            local_max_streams_bidi: config.initial_max_streams_bidi,
            local_max_streams_uni: config.initial_max_streams_uni,
            peer_max_data: config.peer_initial_max_data,
            session_send_bytes: 0,
            peer_max_streams_bidi: config.peer_initial_max_streams_bidi,
            peer_max_streams_uni: config.peer_initial_max_streams_uni,
            next_local_bidi_seq: 0,
            next_local_uni_seq: 0,
            closed_peer_bidi_watermark: 0,
            closed_peer_uni_watermark: 0,
            closed_peer_bidi: new_map(seed),
            closed_peer_uni: new_map(seed),
            streams: new_map(seed),
        }
    }

    pub_getters! {
        #[inline] const role(&self) -> H2Role => self.role, "Returns the endpoint role (`Client` or `Server`).";
        #[inline] const config(&self) -> &WebTransportConfig => &self.config, "Returns the session configuration.";
        #[inline] const state(&self) -> WebTransportSessionState => self.state, "Returns the current session lifecycle state.";
        #[inline] const close_error_code(&self) -> Option<u32> => self.close_error_code, "Returns the `WT_CLOSE_SESSION` application error code if the session is closed.";
        #[inline] tracked_stream_count(&self) -> usize => self.streams.len(), "Returns the number of currently tracked WebTransport streams.";
        #[inline] const session_recv_bytes(&self) -> u64 => self.session_recv_bytes, "Returns cumulative received stream payload bytes across the session.";
        #[inline] const session_send_bytes(&self) -> u64 => self.session_send_bytes, "Returns cumulative sent stream payload bytes across the session.";
        #[inline] const local_max_data(&self) -> u64 => self.local_max_data, "Returns the local session-level receive data limit (`WT_MAX_DATA`).";
        #[inline] const peer_max_data(&self) -> u64 => self.peer_max_data, "Returns the peer's advertised session-level receive data limit.";
        #[inline] const local_max_streams(&self, dir: WebTransportStreamDir) -> u64 => match dir { WebTransportStreamDir::Bidi => self.local_max_streams_bidi, WebTransportStreamDir::Uni => self.local_max_streams_uni }, "Returns the local cumulative peer-initiated stream limit for `dir`.";
        #[inline] const peer_max_streams(&self, dir: WebTransportStreamDir) -> u64 => match dir { WebTransportStreamDir::Bidi => self.peer_max_streams_bidi, WebTransportStreamDir::Uni => self.peer_max_streams_uni }, "Returns the peer's advertised cumulative stream limit for locally-initiated `dir` streams.";
        #[inline] stream_recv_window(&self, stream_id: u64) -> Option<(u64, u64)> => self.streams.get(stream_id).map(|e| (e.recv_bytes, e.recv_max_data)), "Returns `(received_bytes, recv_max_data)` for `stream_id`, if tracked.";
        #[inline] stream_send_window(&self, stream_id: u64) -> Option<(u64, u64)> => self.streams.get(stream_id).map(|e| (e.send_bytes, e.send_max_data)), "Returns `(sent_bytes, send_max_data)` for `stream_id`, if tracked.";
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

    #[inline]
    fn default_entry(&self, stream_id: u64) -> WtStreamEntry {
        let bidi = wt_stream_is_bidi(stream_id);
        let recv_max = if bidi { self.config.initial_max_stream_data_bidi } else { self.config.initial_max_stream_data_uni };
        let send_max = if bidi { self.config.peer_initial_max_stream_data_bidi } else { self.config.peer_initial_max_stream_data_uni };
        WtStreamEntry {
            recv_bytes: 0,
            recv_max_data: if self.can_receive_on(stream_id) { recv_max } else { 0 },
            recv_fin: !self.can_receive_on(stream_id),
            recv_reset: None,
            send_bytes: 0,
            send_max_data: if self.can_send_on(stream_id) { send_max } else { 0 },
            send_fin: !self.can_send_on(stream_id),
            send_stopped: None,
        }
    }

    #[inline(always)]
    const fn ensure_open(&self) -> Result<(), H2Error> {
        ensure!(!matches!(self.state, WebTransportSessionState::Closed), H2Error::CapsuleError);
        Ok(())
    }

    #[inline(always)]
    const fn ensure_stream_dir(&self, stream_id: u64, allowed: bool) -> Result<(), H2Error> {
        ensure!(stream_id <= MAX_VARINT && allowed, H2Error::StreamProtocolError);
        Ok(())
    }

    #[inline(always)]
    const fn local_opened_seq(&self, stream_id: u64) -> u64 {
        if wt_stream_is_bidi(stream_id) {
            self.next_local_bidi_seq
        } else {
            self.next_local_uni_seq
        }
    }

    #[inline]
    fn check_stream_id_bounds(&self, stream_id: u64) -> Result<(), H2Error> {
        ensure!(stream_id <= MAX_VARINT, H2Error::InvalidStreamId);
        let seq = stream_id >> 2;
        if self.is_local_stream(stream_id) {
            ensure!(seq < self.local_opened_seq(stream_id), H2Error::InvalidStreamId);
        } else {
            let count_needed = seq.checked_add(1).ok_or(H2Error::InvalidStreamId)?;
            let limit = if wt_stream_is_bidi(stream_id) { self.local_max_streams_bidi } else { self.local_max_streams_uni };
            ensure!(count_needed <= limit, H2Error::MaxConcurrentStreamsExceeded);
        }
        Ok(())
    }

    #[inline]
    fn is_peer_stream_closed(&self, stream_id: u64) -> bool {
        if self.is_local_stream(stream_id) {
            return false;
        }
        let seq = stream_id >> 2;
        let (wm, set) = if wt_stream_is_bidi(stream_id) { (self.closed_peer_bidi_watermark, &self.closed_peer_bidi) } else { (self.closed_peer_uni_watermark, &self.closed_peer_uni) };
        seq < wm || set.get(seq).is_some()
    }

    #[inline]
    fn mark_peer_stream_closed(&mut self, stream_id: u64) -> Result<(), H2Error> {
        if self.is_local_stream(stream_id) {
            return Ok(());
        }
        let seq = stream_id >> 2;
        let max_out_of_order = self.config.max_tracked_streams.saturating_mul(2).max(64);
        let (wm, set) = if wt_stream_is_bidi(stream_id) { (&mut self.closed_peer_bidi_watermark, &mut self.closed_peer_bidi) } else { (&mut self.closed_peer_uni_watermark, &mut self.closed_peer_uni) };
        if seq < *wm {
            return Ok(());
        }
        if seq == *wm {
            *wm = wm.saturating_add(1);
            while set.remove(*wm).is_some() {
                *wm = wm.saturating_add(1);
            }
        } else if set.get(seq).is_none() {
            ensure!(set.len() < max_out_of_order, H2Error::MaxConcurrentStreamsExceeded);
            set.insert(seq, ());
        }
        Ok(())
    }

    #[inline]
    fn reclaim_if_closed(&mut self, stream_id: u64) -> Result<(), H2Error> {
        if self.streams.get(stream_id).is_some_and(|e| e.is_closed()) {
            self.mark_peer_stream_closed(stream_id)?;
            self.streams.remove(stream_id);
        }
        Ok(())
    }

    #[inline]
    fn close_session_state(&mut self, error_code: u32) {
        self.state = WebTransportSessionState::Closed;
        self.close_error_code = Some(error_code);
        self.streams.clear();
        self.closed_peer_bidi.clear();
        self.closed_peer_uni.clear();
    }

    #[inline]
    fn update_tracked_stream(&mut self, stream_id: u64, reclaim: bool, f: impl FnOnce(&mut WtStreamEntry)) -> Result<(), H2Error> {
        self.check_stream_id_bounds(stream_id)?;
        if let Some(entry) = self.streams.get_mut(stream_id) {
            f(entry);
            if reclaim {
                self.reclaim_if_closed(stream_id)?;
            }
        }
        Ok(())
    }

    fn ensure_recv_stream_entry(&mut self, stream_id: u64) -> Result<&mut WtStreamEntry, H2Error> {
        self.check_stream_id_bounds(stream_id)?;
        if self.streams.get(stream_id).is_none() {
            // Locally-initiated streams are inserted by `open_stream`; if absent after passing
            // `seq < local_opened_seq`, the stream was already closed and reclaimed.
            ensure!(!self.is_local_stream(stream_id), H2Error::StreamClosed);
            ensure!(!self.is_peer_stream_closed(stream_id), H2Error::StreamClosed);
            ensure!(self.streams.len() < self.config.max_tracked_streams, H2Error::MaxConcurrentStreamsExceeded);
            let entry = self.default_entry(stream_id);
            self.streams.insert(stream_id, entry);
        }
        self.streams.get_mut(stream_id).ok_or(H2Error::StreamClosed)
    }

    /// Allocates and tracks a new locally-initiated WebTransport stream ID with the appropriate role parity.
    pub fn open_stream(&mut self, dir: WebTransportStreamDir) -> Result<u64, H2Error> {
        ensure!(self.state == WebTransportSessionState::Active, H2Error::RefusedStream);
        ensure!(self.streams.len() < self.config.max_tracked_streams, H2Error::MaxConcurrentStreamsExceeded);
        let (seq, limit, dir_bit) = match dir {
            WebTransportStreamDir::Bidi => (self.next_local_bidi_seq, self.peer_max_streams_bidi, 0u64),
            WebTransportStreamDir::Uni => (self.next_local_uni_seq, self.peer_max_streams_uni, 2u64),
        };
        let next_seq = seq.checked_add(1).ok_or(H2Error::MaxConcurrentStreamsExceeded)?;
        ensure!(next_seq <= limit && next_seq <= WT_MAX_STREAMS_LIMIT, H2Error::MaxConcurrentStreamsExceeded);
        let role_bit = match self.role {
            H2Role::Client => 0u64,
            H2Role::Server => 1u64,
        };
        let stream_id = (seq << 2) | dir_bit | role_bit;
        ensure!(stream_id <= MAX_VARINT, H2Error::InvalidStreamId);
        let entry = self.default_entry(stream_id);
        self.streams.insert(stream_id, entry);
        match dir {
            WebTransportStreamDir::Bidi => self.next_local_bidi_seq = next_seq,
            WebTransportStreamDir::Uni => self.next_local_uni_seq = next_seq,
        }
        Ok(stream_id)
    }

    /// Validates and applies a decoded inbound [`WtCapsule`] to this session's stream and flow-control state.
    pub fn on_capsule(&mut self, capsule: &WtCapsule<'_>) -> Result<(), H2Error> {
        self.ensure_open()?;
        match *capsule {
            WtCapsule::Datagram { payload } => {
                ensure!(payload.len() <= self.config.max_datagram_len, H2Error::CapsuleError);
                Ok(())
            }
            WtCapsule::Stream { stream_id, data, fin } => {
                self.ensure_stream_dir(stream_id, self.can_receive_on(stream_id))?;
                let data_len = data.len() as u64;
                let next_session_recv = self.session_recv_bytes.checked_add(data_len).ok_or(H2Error::FlowControlError)?;
                ensure!(next_session_recv <= self.local_max_data, H2Error::FlowControlError);
                let entry = self.ensure_recv_stream_entry(stream_id)?;
                ensure!(!entry.recv_fin && entry.recv_reset.is_none(), H2Error::StreamClosed);
                let next_stream_recv = entry.recv_bytes.checked_add(data_len).ok_or(H2Error::StreamFlowControlError)?;
                ensure!(next_stream_recv <= entry.recv_max_data, H2Error::StreamFlowControlError);
                entry.recv_bytes = next_stream_recv;
                entry.recv_fin |= fin;
                self.session_recv_bytes = next_session_recv;
                if fin {
                    self.reclaim_if_closed(stream_id)?;
                }
                Ok(())
            }
            WtCapsule::ResetStream { stream_id, error_code } => {
                self.ensure_stream_dir(stream_id, self.can_receive_on(stream_id))?;
                self.check_stream_id_bounds(stream_id)?;
                if let Some(entry) = self.streams.get_mut(stream_id) {
                    if entry.recv_reset.is_none() {
                        entry.recv_reset = Some(error_code);
                        entry.recv_fin = true;
                    }
                    self.reclaim_if_closed(stream_id)?;
                } else if !self.is_local_stream(stream_id) && !self.is_peer_stream_closed(stream_id) {
                    if wt_stream_is_bidi(stream_id) {
                        ensure!(self.streams.len() < self.config.max_tracked_streams, H2Error::MaxConcurrentStreamsExceeded);
                        let mut entry = self.default_entry(stream_id);
                        entry.recv_reset = Some(error_code);
                        entry.recv_fin = true;
                        self.streams.insert(stream_id, entry);
                    } else {
                        self.mark_peer_stream_closed(stream_id)?;
                    }
                }
                Ok(())
            }
            WtCapsule::StopSending { stream_id, error_code } => {
                self.ensure_stream_dir(stream_id, self.can_send_on(stream_id))?;
                self.update_tracked_stream(stream_id, true, |entry| {
                    if entry.send_stopped.is_none() {
                        entry.send_stopped = Some(error_code);
                    }
                })
            }
            WtCapsule::MaxData { max_data } => {
                ensure!(max_data <= MAX_VARINT, H2Error::CapsuleError);
                self.peer_max_data = self.peer_max_data.max(max_data);
                Ok(())
            }
            WtCapsule::MaxStreamData { stream_id, max_stream_data } => {
                self.ensure_stream_dir(stream_id, max_stream_data <= MAX_VARINT && self.can_send_on(stream_id))?;
                self.update_tracked_stream(stream_id, false, |entry| entry.send_max_data = entry.send_max_data.max(max_stream_data))
            }
            WtCapsule::MaxStreams { bidi, max_streams } => {
                ensure!(max_streams <= WT_MAX_STREAMS_LIMIT, H2Error::CapsuleError);
                if bidi {
                    self.peer_max_streams_bidi = self.peer_max_streams_bidi.max(max_streams);
                } else {
                    self.peer_max_streams_uni = self.peer_max_streams_uni.max(max_streams);
                }
                Ok(())
            }
            WtCapsule::DataBlocked { max_data } => {
                ensure!(max_data <= MAX_VARINT, H2Error::CapsuleError);
                Ok(())
            }
            WtCapsule::StreamDataBlocked { stream_id, max_stream_data } => {
                self.ensure_stream_dir(stream_id, max_stream_data <= MAX_VARINT && self.can_receive_on(stream_id))?;
                self.check_stream_id_bounds(stream_id)
            }
            WtCapsule::StreamsBlocked { max_streams, .. } => {
                ensure!(max_streams <= WT_MAX_STREAMS_LIMIT, H2Error::CapsuleError);
                Ok(())
            }
            WtCapsule::CloseSession { error_code, message } => {
                validate_close_message(message)?;
                self.close_session_state(error_code);
                Ok(())
            }
            WtCapsule::DrainSession {} => {
                if self.state == WebTransportSessionState::Active {
                    self.state = WebTransportSessionState::Draining;
                }
                Ok(())
            }
            WtCapsule::Unknown { .. } => Ok(()),
        }
    }

    /// Decodes a generic RFC 9297 [`Capsule`] (e.g. from [`crate::H2Connection::feed_capsule_data`]) and applies it to this session.
    pub fn feed_h2_capsule<'a>(&mut self, capsule: &Capsule<'a>) -> Result<WtCapsule<'a>, H2Error> {
        ensure!(capsule.payload().len() <= self.config.max_capsule_len, H2Error::CapsuleError);
        let wt = decode_wt_capsule(capsule)?;
        self.on_capsule(&wt)?;
        Ok(wt)
    }

    /// Transactionally validates flow-control windows, encodes a `WT_STREAM` capsule into `out`, and commits send counters.
    pub fn send_stream_capsule<S: ByteSink + ?Sized>(&mut self, stream_id: u64, data: &[u8], fin: bool, out: &mut S) -> Result<usize, H2Error> {
        self.ensure_open()?;
        self.ensure_stream_dir(stream_id, self.can_send_on(stream_id))?;
        let data_len = data.len() as u64;
        let next_session_send = self.session_send_bytes.checked_add(data_len).ok_or(H2Error::FlowControlError)?;
        ensure!(next_session_send <= self.peer_max_data, H2Error::FlowControlError);
        let entry = self.streams.get(stream_id).copied().ok_or_else(|| {
            if (self.is_local_stream(stream_id) && (stream_id >> 2) < self.local_opened_seq(stream_id)) || self.is_peer_stream_closed(stream_id) {
                H2Error::StreamClosed
            } else {
                H2Error::InvalidStreamId
            }
        })?;
        ensure!(!entry.send_fin && entry.send_stopped.is_none(), H2Error::StreamClosed);
        let next_stream_send = entry.send_bytes.checked_add(data_len).ok_or(H2Error::StreamFlowControlError)?;
        ensure!(next_stream_send <= entry.send_max_data, H2Error::StreamFlowControlError);
        let w = encode_wt_capsule(&WtCapsule::Stream { stream_id, data, fin }, out)?;
        if let Some(e) = self.streams.get_mut(stream_id) {
            e.send_bytes = next_stream_send;
            e.send_fin |= fin;
        }
        self.session_send_bytes = next_session_send;
        if fin {
            let _ = self.reclaim_if_closed(stream_id);
        }
        Ok(w)
    }

    /// Transactionally encodes a `WT_RESET_STREAM` capsule into `out` and marks the local send side closed.
    pub fn send_reset_stream_capsule<S: ByteSink + ?Sized>(&mut self, stream_id: u64, error_code: u64, out: &mut S) -> Result<usize, H2Error> {
        self.ensure_open()?;
        self.ensure_stream_dir(stream_id, self.can_send_on(stream_id))?;
        let w = encode_wt_capsule(&WtCapsule::ResetStream { stream_id, error_code }, out)?;
        if let Some(e) = self.streams.get_mut(stream_id) {
            e.send_fin = true;
            let _ = self.reclaim_if_closed(stream_id);
        }
        Ok(w)
    }

    /// Transactionally encodes a `WT_STOP_SENDING` capsule into `out`.
    pub fn send_stop_sending_capsule<S: ByteSink + ?Sized>(&mut self, stream_id: u64, error_code: u64, out: &mut S) -> Result<usize, H2Error> {
        self.ensure_open()?;
        self.ensure_stream_dir(stream_id, self.can_receive_on(stream_id))?;
        encode_wt_capsule(&WtCapsule::StopSending { stream_id, error_code }, out)
    }

    /// Advances the local session-level receive data limit and encodes a `WT_MAX_DATA` capsule into `out`.
    pub fn grant_max_data<S: ByteSink + ?Sized>(&mut self, new_max_data: u64, out: &mut S) -> Result<usize, H2Error> {
        ensure!(self.state != WebTransportSessionState::Closed && new_max_data <= MAX_VARINT && new_max_data >= self.local_max_data, H2Error::FlowControlError);
        let w = encode_wt_capsule(&WtCapsule::MaxData { max_data: new_max_data }, out)?;
        self.local_max_data = new_max_data;
        Ok(w)
    }

    /// Advances the local per-stream receive data limit for `stream_id` and encodes a `WT_MAX_STREAM_DATA` capsule into `out`.
    pub fn grant_max_stream_data<S: ByteSink + ?Sized>(&mut self, stream_id: u64, new_max_stream_data: u64, out: &mut S) -> Result<usize, H2Error> {
        ensure!(self.state != WebTransportSessionState::Closed && new_max_stream_data <= MAX_VARINT && self.can_receive_on(stream_id), H2Error::StreamFlowControlError);
        let cur = self.streams.get(stream_id).ok_or(H2Error::InvalidStreamId)?.recv_max_data;
        ensure!(new_max_stream_data >= cur, H2Error::StreamFlowControlError);
        let w = encode_wt_capsule(&WtCapsule::MaxStreamData { stream_id, max_stream_data: new_max_stream_data }, out)?;
        if let Some(e) = self.streams.get_mut(stream_id) {
            e.recv_max_data = new_max_stream_data;
        }
        Ok(w)
    }

    /// Advances the local cumulative peer stream limit for `dir` and encodes a `WT_MAX_STREAMS` capsule into `out`.
    pub fn grant_max_streams<S: ByteSink + ?Sized>(&mut self, dir: WebTransportStreamDir, new_max_streams: u64, out: &mut S) -> Result<usize, H2Error> {
        let cur = self.local_max_streams(dir);
        ensure!(self.state != WebTransportSessionState::Closed && new_max_streams <= WT_MAX_STREAMS_LIMIT && new_max_streams >= cur, H2Error::FlowControlError);
        let bidi = matches!(dir, WebTransportStreamDir::Bidi);
        let w = encode_wt_capsule(&WtCapsule::MaxStreams { bidi, max_streams: new_max_streams }, out)?;
        match dir {
            WebTransportStreamDir::Bidi => self.local_max_streams_bidi = new_max_streams,
            WebTransportStreamDir::Uni => self.local_max_streams_uni = new_max_streams,
        }
        Ok(w)
    }

    /// Encodes a `DATAGRAM` capsule into `out`, enforcing `max_datagram_len` and session open state.
    pub fn send_datagram_capsule<S: ByteSink + ?Sized>(&self, payload: &[u8], out: &mut S) -> Result<usize, H2Error> {
        self.ensure_open()?;
        ensure!(payload.len() <= self.config.max_datagram_len, H2Error::CapsuleError);
        encode_wt_capsule(&WtCapsule::Datagram { payload }, out)
    }

    /// Encodes a `WT_DRAIN_SESSION` capsule into `out` and transitions the session to [`WebTransportSessionState::Draining`].
    pub fn send_drain_session<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, H2Error> {
        self.ensure_open()?;
        let w = encode_wt_capsule(&WtCapsule::DrainSession {}, out)?;
        self.state = WebTransportSessionState::Draining;
        Ok(w)
    }

    /// Encodes a `WT_CLOSE_SESSION` capsule into `out` and transitions the session to [`WebTransportSessionState::Closed`].
    pub fn send_close_session<S: ByteSink + ?Sized>(&mut self, error_code: u32, message: &[u8], out: &mut S) -> Result<usize, H2Error> {
        self.ensure_open()?;
        let w = encode_wt_capsule(&WtCapsule::CloseSession { error_code, message }, out)?;
        self.close_session_state(error_code);
        Ok(w)
    }
}
