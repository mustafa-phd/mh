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
use alloc::vec::Vec;
use marbhttp_header_secure::{
    binary_http::{as_dyn_sink, write_atomic, IntMap},
    capsule::{decode_raw_capsule, encode_raw_capsule_header},
    uri::parse_authority_bytes,
    varint::{decode_varint, encode_varint, varint_len, VarIntError, MAX_VARINT},
    webtransport::{self as wt, WtProtocolError},
    ByteSink,
};

pub use marbhttp_header_secure::webtransport::{
    check_same_origin, webtransport_request_headers, webtransport_request_headers_with_protocols, webtransport_response_headers, webtransport_response_headers_with_protocol, OriginPolicy, WebTransportRequest,
    CAPSULE_TYPE_WT_CLOSE_SESSION, CAPSULE_TYPE_WT_DATA_BLOCKED, CAPSULE_TYPE_WT_DRAIN_SESSION, CAPSULE_TYPE_WT_MAX_DATA, CAPSULE_TYPE_WT_MAX_STREAMS_BIDI, CAPSULE_TYPE_WT_MAX_STREAMS_UNI,
    CAPSULE_TYPE_WT_MAX_STREAM_DATA, CAPSULE_TYPE_WT_RESET_STREAM, CAPSULE_TYPE_WT_STOP_SENDING, CAPSULE_TYPE_WT_STREAM, CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI, CAPSULE_TYPE_WT_STREAMS_BLOCKED_UNI,
    CAPSULE_TYPE_WT_STREAM_DATA_BLOCKED, CAPSULE_TYPE_WT_STREAM_FIN, ORIGIN_HEADER, PROTOCOL_WEBTRANSPORT, WT_AVAILABLE_PROTOCOLS_HEADER, WT_CLOSE_MESSAGE_MAX_LEN, WT_MAX_STREAMS_LIMIT, WT_PROTOCOL_HEADER,
};

#[inline]
const fn map_wt_err(err: WtProtocolError) -> H2Error {
    match err {
        WtProtocolError::BufferTooSmall => H2Error::BufferTooSmall,
        WtProtocolError::OriginRejected => H2Error::StreamProtocolError,
        _ => H2Error::InvalidHeaderValue,
    }
}
#[inline]
const fn map_varint_err(err: VarIntError) -> H2Error {
    if matches!(err, VarIntError::BufferTooSmall) {
        H2Error::BufferTooSmall
    } else {
        H2Error::CapsuleError
    }
}

/// Transactionally encodes a non-empty list of WebTransport subprotocols as an RFC 9651 Structured Field List of Strings for `WT-Available-Protocols`.
#[inline]
pub fn encode_wt_available_protocols<S: ByteSink + ?Sized>(protocols: &[&[u8]], out: &mut S) -> Result<usize, H2Error> {
    wt::encode_wt_available_protocols(protocols, out).map_err(map_wt_err)
}

/// Transactionally encodes a single selected WebTransport subprotocol as an RFC 9651 Structured Field String for `WT-Protocol`.
#[inline]
pub fn encode_wt_protocol<S: ByteSink + ?Sized>(protocol: &[u8], out: &mut S) -> Result<usize, H2Error> {
    wt::encode_wt_protocol(protocol, out).map_err(map_wt_err)
}

#[doc = "Parses a `WT-Available-Protocols` RFC 9651 Structured Field List of Strings, unescaping `\\\"` and `\\\\` and ignoring unknown item parameters."]
#[inline]
pub fn parse_wt_available_protocols(header_value: &[u8]) -> Result<Vec<Vec<u8>>, H2Error> {
    wt::parse_wt_available_protocols(header_value).map_err(map_wt_err)
}
#[doc = "Decodes a `WT-Protocol` RFC 9651 Structured Field String item, unescaping `\\\"` and `\\\\` and ignoring unknown item parameters."]
#[inline]
pub fn decode_wt_protocol(header_value: &[u8]) -> Result<Vec<u8>, H2Error> {
    wt::decode_wt_protocol(header_value).map_err(map_wt_err)
}
/// Selects the first client-offered subprotocol in `offered_header` (`WT-Available-Protocols`) that appears in `supported`, preserving client preference order.
#[inline]
pub fn negotiate_wt_protocol<'a>(offered_header: &[u8], supported: &[&'a [u8]]) -> Result<Option<&'a [u8]>, H2Error> {
    wt::negotiate_wt_protocol(offered_header, supported).map_err(map_wt_err)
}

#[inline]
const fn default_port_for_scheme(scheme: &[u8]) -> Option<u16> {
    if matches!(scheme, b"http") {
        Some(80)
    } else if matches!(scheme, b"https") {
        Some(443)
    } else {
        None
    }
}

/// Server-side WebTransport-over-HTTP/2 Extended `CONNECT` request validator.
///
/// Validates `:method = CONNECT`, `:protocol = webtransport`, `:scheme` (`https` or `http`), valid non-empty `:authority`,
/// and non-empty `:path`, enforces `origin_policy` against the `Origin` header (rejecting duplicate `Origin`
/// headers with [`H2Error::InvalidHeaderValue`] and disallowed origins with [`H2Error::StreamProtocolError`]),
/// and negotiates an optional subprotocol from `WT-Available-Protocols` via [`negotiate_wt_protocol`].
pub fn parse_webtransport_request<'a, 'b>(head: &H2RequestHead, scratch: &'a HeaderBlockScratch, origin_policy: OriginPolicy<'_>, supported_protocols: &[&'b [u8]]) -> Result<WebTransportRequest<'a, 'b>, H2Error> {
    ensure!(head.method(scratch) == b"CONNECT" && head.protocol(scratch) == Some(PROTOCOL_WEBTRANSPORT), H2Error::InvalidPseudoHeader);
    let scheme = head.scheme(scratch).filter(|s| default_port_for_scheme(s).is_some()).ok_or(H2Error::InvalidPseudoHeader)?;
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

    wt::validate_origin_policy(origin, scheme, parsed_auth.host_slice(authority), parsed_auth.port(), origin_policy).map_err(map_wt_err)?;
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
        CAPSULE_TYPE_WT_RESET_STREAM => decode_pair_varint_exact(value).map(|(stream_id, error_code)| WtCapsule::ResetStream { stream_id, error_code }),
        CAPSULE_TYPE_WT_STOP_SENDING => decode_pair_varint_exact(value).map(|(stream_id, error_code)| WtCapsule::StopSending { stream_id, error_code }),
        CAPSULE_TYPE_WT_MAX_DATA => decode_single_varint_exact(value).map(|max_data| WtCapsule::MaxData { max_data }),
        CAPSULE_TYPE_WT_MAX_STREAM_DATA => decode_pair_varint_exact(value).map(|(stream_id, max_stream_data)| WtCapsule::MaxStreamData { stream_id, max_stream_data }),
        CAPSULE_TYPE_WT_MAX_STREAMS_BIDI | CAPSULE_TYPE_WT_MAX_STREAMS_UNI => {
            decode_stream_limit_exact(value).map(|max_streams| WtCapsule::MaxStreams { bidi: capsule_type == CAPSULE_TYPE_WT_MAX_STREAMS_BIDI, max_streams })
        }
        CAPSULE_TYPE_WT_DATA_BLOCKED => decode_single_varint_exact(value).map(|max_data| WtCapsule::DataBlocked { max_data }),
        CAPSULE_TYPE_WT_STREAM_DATA_BLOCKED => decode_pair_varint_exact(value).map(|(stream_id, max_stream_data)| WtCapsule::StreamDataBlocked { stream_id, max_stream_data }),
        CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI | CAPSULE_TYPE_WT_STREAMS_BLOCKED_UNI => {
            decode_stream_limit_exact(value).map(|max_streams| WtCapsule::StreamsBlocked { bidi: capsule_type == CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI, max_streams })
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
    let (ty, value, used) = decode_raw_capsule(buf, max_capsule_len).map_err(map_capsule_err)?;
    Ok((decode_wt_capsule_parts(ty, value)?, used))
}

#[inline]
fn write_capsule_with_prefix(capsule_type: u64, prefix: &[u8], body: &[u8], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    let val_len = prefix.len().checked_add(body.len()).ok_or(H2Error::CapsuleError)?;
    let mut hdr = [0u8; 16];
    let hdr_len = encode_raw_capsule_header(capsule_type, val_len as u64, &mut hdr).map_err(map_capsule_err)?;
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

/// Encodes a [`WtCapsule`]'s header and fixed varint prefix into `prefix_buf`, returning `(prefix_len, trailing_body)` with zero heap allocation.
pub(crate) fn encode_wt_capsule_parts<'a>(capsule: &WtCapsule<'a>, prefix_buf: &mut [u8; 32]) -> Result<(usize, &'a [u8]), H2Error> {
    let ty = capsule.capsule_type();
    let (mut pre, mut plen, body): ([u8; 16], usize, &'a [u8]) = ([0u8; 16], 0, &[]);
    match *capsule {
        WtCapsule::Datagram { payload } => return finish_wt_parts(ty, &[], payload, prefix_buf),
        WtCapsule::Stream { stream_id, data, .. } => {
            plen = encode_varint(stream_id, &mut pre).map_err(map_varint_err)?;
            return finish_wt_parts(ty, &pre[..plen], data, prefix_buf);
        }
        WtCapsule::ResetStream { stream_id, error_code } | WtCapsule::StopSending { stream_id, error_code } => {
            let n0 = encode_varint(stream_id, &mut pre).map_err(map_varint_err)?;
            plen = n0 + encode_varint(error_code, &mut pre[n0..]).map_err(map_varint_err)?;
        }
        WtCapsule::MaxData { max_data } | WtCapsule::DataBlocked { max_data } => {
            plen = encode_varint(max_data, &mut pre).map_err(map_varint_err)?;
        }
        WtCapsule::MaxStreamData { stream_id, max_stream_data } | WtCapsule::StreamDataBlocked { stream_id, max_stream_data } => {
            let n0 = encode_varint(stream_id, &mut pre).map_err(map_varint_err)?;
            plen = n0 + encode_varint(max_stream_data, &mut pre[n0..]).map_err(map_varint_err)?;
        }
        WtCapsule::MaxStreams { max_streams, .. } | WtCapsule::StreamsBlocked { max_streams, .. } => {
            ensure!(max_streams <= WT_MAX_STREAMS_LIMIT, H2Error::CapsuleError);
            plen = encode_varint(max_streams, &mut pre).map_err(map_varint_err)?;
        }
        WtCapsule::CloseSession { error_code, message } => {
            validate_close_message(message)?;
            pre[..4].copy_from_slice(&error_code.to_be_bytes());
            return finish_wt_parts(ty, &pre[..4], message, prefix_buf);
        }
        WtCapsule::DrainSession {} => {}
        WtCapsule::Unknown { capsule_type, value } => {
            ensure!(varint_len(capsule_type).is_some(), H2Error::CapsuleError);
            return finish_wt_parts(capsule_type, &[], value, prefix_buf);
        }
    }
    finish_wt_parts(ty, &pre[..plen], body, prefix_buf)
}

#[inline]
fn finish_wt_parts<'a>(capsule_type: u64, prefix: &[u8], body: &'a [u8], prefix_buf: &mut [u8; 32]) -> Result<(usize, &'a [u8]), H2Error> {
    let val_len = prefix.len().checked_add(body.len()).ok_or(H2Error::CapsuleError)?;
    let mut hdr = [0u8; 16];
    let hdr_len = encode_raw_capsule_header(capsule_type, val_len as u64, &mut hdr).map_err(map_capsule_err)?;
    prefix_buf[..hdr_len].copy_from_slice(&hdr[..hdr_len]);
    prefix_buf[hdr_len..hdr_len + prefix.len()].copy_from_slice(prefix);
    Ok((hdr_len + prefix.len(), body))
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

#[inline(always)]
const fn dir_idx(dir: WebTransportStreamDir) -> usize {
    matches!(dir, WebTransportStreamDir::Uni) as usize
}
#[inline(always)]
const fn sid_dir_idx(stream_id: u64) -> usize {
    ((stream_id >> 1) & 1) as usize
}
#[inline(always)]
fn advance_flow_counter(cur: u64, add: u64, limit: u64, err: H2Error) -> Result<u64, H2Error> {
    let next = cur.checked_add(add).ok_or(err)?;
    ensure!(next <= limit, err);
    Ok(next)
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
    local_max_streams: [u64; 2],
    peer_max_data: u64,
    session_send_bytes: u64,
    peer_max_streams: [u64; 2],
    next_local_seq: [u64; 2],
    closed_peer_watermark: [u64; 2],
    closed_peer: [Vec<(u64, u64)>; 2],
    streams: IntMap<WtStreamEntry>,
}

impl WebTransportSession {
    /// Creates a new WebTransport-over-HTTP/2 session for `role` with `config`.
    pub fn new(role: H2Role, config: WebTransportConfig) -> Self {
        Self::with_seed(role, config, 0)
    }

    /// Creates a new WebTransport-over-HTTP/2 session with an explicit hash seed for deterministic testing.
    pub fn with_seed(role: H2Role, config: WebTransportConfig, seed: u64) -> Self {
        Self {
            role,
            config,
            state: WebTransportSessionState::Active,
            close_error_code: None,
            local_max_data: config.initial_max_data,
            session_recv_bytes: 0,
            local_max_streams: [config.initial_max_streams_bidi, config.initial_max_streams_uni],
            peer_max_data: config.peer_initial_max_data,
            session_send_bytes: 0,
            peer_max_streams: [config.peer_initial_max_streams_bidi, config.peer_initial_max_streams_uni],
            next_local_seq: [0, 0],
            closed_peer_watermark: [0, 0],
            closed_peer: [Vec::new(), Vec::new()],
            streams: if seed != 0 { IntMap::with_seed(seed) } else { IntMap::new() },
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
        #[inline] const local_max_streams(&self, dir: WebTransportStreamDir) -> u64 => self.local_max_streams[dir_idx(dir)], "Returns the local cumulative peer-initiated stream limit for `dir`.";
        #[inline] const peer_max_streams(&self, dir: WebTransportStreamDir) -> u64 => self.peer_max_streams[dir_idx(dir)], "Returns the peer's advertised cumulative stream limit for locally-initiated `dir` streams.";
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
        let (bidi, can_recv, can_send) = (wt_stream_is_bidi(stream_id), self.can_receive_on(stream_id), self.can_send_on(stream_id));
        let recv_max = if bidi { self.config.initial_max_stream_data_bidi } else { self.config.initial_max_stream_data_uni };
        let send_max = if bidi { self.config.peer_initial_max_stream_data_bidi } else { self.config.peer_initial_max_stream_data_uni };
        WtStreamEntry {
            recv_bytes: 0,
            recv_max_data: if can_recv { recv_max } else { 0 },
            recv_fin: !can_recv,
            recv_reset: None,
            send_bytes: 0,
            send_max_data: if can_send { send_max } else { 0 },
            send_fin: !can_send,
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

    #[inline]
    fn check_stream_id_bounds(&self, stream_id: u64) -> Result<(), H2Error> {
        ensure!(stream_id <= MAX_VARINT, H2Error::InvalidStreamId);
        let (seq, di) = (stream_id >> 2, sid_dir_idx(stream_id));
        if self.is_local_stream(stream_id) {
            ensure!(seq < self.next_local_seq[di], H2Error::InvalidStreamId);
        } else {
            ensure!(seq.checked_add(1).ok_or(H2Error::InvalidStreamId)? <= self.local_max_streams[di], H2Error::MaxConcurrentStreamsExceeded);
        }
        Ok(())
    }

    #[inline]
    fn is_peer_stream_closed(&self, stream_id: u64) -> bool {
        if self.is_local_stream(stream_id) {
            return false;
        }
        let (seq, di) = (stream_id >> 2, sid_dir_idx(stream_id));
        if seq < self.closed_peer_watermark[di] {
            return true;
        }
        let intervals = &self.closed_peer[di];
        let idx = intervals.partition_point(|&(start, _)| start <= seq);
        idx > 0 && seq < intervals[idx - 1].1
    }

    #[inline]
    fn can_mark_peer_stream_closed(&self, stream_id: u64) -> bool {
        if self.is_local_stream(stream_id) {
            return true;
        }
        let (seq, di) = (stream_id >> 2, sid_dir_idx(stream_id));
        let wm = self.closed_peer_watermark[di];
        if seq <= wm {
            return true;
        }
        let intervals = &self.closed_peer[di];
        let max_out_of_order = self.config.max_tracked_streams.saturating_mul(2).max(64);
        if intervals.len() < max_out_of_order {
            return true;
        }
        let idx = intervals.partition_point(|&(start, _)| start <= seq);
        let in_or_adj_left = idx > 0 && seq <= intervals[idx - 1].1;
        let adj_right = idx < intervals.len() && seq.saturating_add(1) == intervals[idx].0;
        in_or_adj_left || adj_right
    }

    #[inline]
    fn mark_peer_stream_closed(&mut self, stream_id: u64) -> Result<(), H2Error> {
        if self.is_local_stream(stream_id) {
            return Ok(());
        }
        let (seq, di) = (stream_id >> 2, sid_dir_idx(stream_id));
        let max_out_of_order = self.config.max_tracked_streams.saturating_mul(2).max(64);
        let (wm, intervals) = (&mut self.closed_peer_watermark[di], &mut self.closed_peer[di]);
        if seq < *wm {
            return Ok(());
        }
        if seq == *wm {
            *wm = wm.saturating_add(1);
            if let Some(&(start, end)) = intervals.first()
                && start == *wm
            {
                *wm = end;
                intervals.remove(0);
            }
            return Ok(());
        }
        let idx = intervals.partition_point(|&(start, _)| start <= seq);
        if idx > 0 && seq < intervals[idx - 1].1 {
            return Ok(());
        }
        let merge_left = idx > 0 && intervals[idx - 1].1 == seq;
        let merge_right = idx < intervals.len() && intervals[idx].0 == seq.saturating_add(1);
        match (merge_left, merge_right) {
            (true, true) => {
                intervals[idx - 1].1 = intervals[idx].1;
                intervals.remove(idx);
            }
            (true, false) => intervals[idx - 1].1 = seq.saturating_add(1),
            (false, true) => intervals[idx].0 = seq,
            (false, false) => {
                ensure!(intervals.len() < max_out_of_order, H2Error::MaxConcurrentStreamsExceeded);
                intervals.insert(idx, (seq, seq.saturating_add(1)));
            }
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
        self.closed_peer[0].clear();
        self.closed_peer[1].clear();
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

    /// Allocates and tracks a new locally-initiated WebTransport stream ID with the appropriate role parity.
    pub fn open_stream(&mut self, dir: WebTransportStreamDir) -> Result<u64, H2Error> {
        ensure!(self.state == WebTransportSessionState::Active, H2Error::RefusedStream);
        ensure!(self.streams.len() < self.config.max_tracked_streams, H2Error::MaxConcurrentStreamsExceeded);
        let di = dir_idx(dir);
        let seq = self.next_local_seq[di];
        let next_seq = seq.checked_add(1).ok_or(H2Error::MaxConcurrentStreamsExceeded)?;
        ensure!(next_seq <= self.peer_max_streams[di] && next_seq <= WT_MAX_STREAMS_LIMIT, H2Error::MaxConcurrentStreamsExceeded);
        let stream_id = (seq << 2) | ((di as u64) << 1) | u64::from(matches!(self.role, H2Role::Server));
        ensure!(stream_id <= MAX_VARINT, H2Error::InvalidStreamId);
        let entry = self.default_entry(stream_id);
        self.streams.insert(stream_id, entry);
        self.next_local_seq[di] = next_seq;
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
                let next_session_recv = advance_flow_counter(self.session_recv_bytes, data_len, self.local_max_data, H2Error::FlowControlError)?;
                self.check_stream_id_bounds(stream_id)?;
                if let Some(entry) = self.streams.get_mut(stream_id) {
                    ensure!(!entry.recv_fin && entry.recv_reset.is_none(), H2Error::StreamClosed);
                    entry.recv_bytes = advance_flow_counter(entry.recv_bytes, data_len, entry.recv_max_data, H2Error::StreamFlowControlError)?;
                    entry.recv_fin |= fin;
                    self.session_recv_bytes = next_session_recv;
                    if fin {
                        self.reclaim_if_closed(stream_id)?;
                    }
                } else {
                    // Locally-initiated streams are inserted by `open_stream`; if absent after passing
                    // `seq < next_local_seq[di]`, the stream was already closed and reclaimed.
                    ensure!(!self.is_local_stream(stream_id) && !self.is_peer_stream_closed(stream_id), H2Error::StreamClosed);
                    ensure!(self.streams.len() < self.config.max_tracked_streams, H2Error::MaxConcurrentStreamsExceeded);
                    let mut entry = self.default_entry(stream_id);
                    entry.recv_bytes = advance_flow_counter(0, data_len, entry.recv_max_data, H2Error::StreamFlowControlError)?;
                    entry.recv_fin |= fin;
                    if entry.is_closed() {
                        self.mark_peer_stream_closed(stream_id)?;
                    } else {
                        self.streams.insert(stream_id, entry);
                    }
                    self.session_recv_bytes = next_session_recv;
                }
                Ok(())
            }
            WtCapsule::ResetStream { stream_id, error_code } => {
                self.ensure_stream_dir(stream_id, self.can_receive_on(stream_id))?;
                self.check_stream_id_bounds(stream_id)?;
                if let Some(entry) = self.streams.get_mut(stream_id) {
                    if entry.recv_reset.is_none() {
                        (entry.recv_reset, entry.recv_fin) = (Some(error_code), true);
                    }
                    self.reclaim_if_closed(stream_id)?;
                } else if !self.is_local_stream(stream_id) && !self.is_peer_stream_closed(stream_id) {
                    if wt_stream_is_bidi(stream_id) {
                        ensure!(self.streams.len() < self.config.max_tracked_streams, H2Error::MaxConcurrentStreamsExceeded);
                        let mut entry = self.default_entry(stream_id);
                        (entry.recv_reset, entry.recv_fin) = (Some(error_code), true);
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
                let slot = &mut self.peer_max_streams[usize::from(!bidi)];
                *slot = (*slot).max(max_streams);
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
        let next_session_send = advance_flow_counter(self.session_send_bytes, data_len, self.peer_max_data, H2Error::FlowControlError)?;
        let entry = self.streams.get(stream_id).copied().ok_or_else(|| {
            if (self.is_local_stream(stream_id) && (stream_id >> 2) < self.next_local_seq[sid_dir_idx(stream_id)]) || self.is_peer_stream_closed(stream_id) {
                H2Error::StreamClosed
            } else {
                H2Error::InvalidStreamId
            }
        })?;
        ensure!(!entry.send_fin && entry.send_stopped.is_none(), H2Error::StreamClosed);
        let next_stream_send = advance_flow_counter(entry.send_bytes, data_len, entry.send_max_data, H2Error::StreamFlowControlError)?;
        let would_close = fin && (entry.recv_fin || entry.recv_reset.is_some());
        ensure!(!would_close || self.can_mark_peer_stream_closed(stream_id), H2Error::MaxConcurrentStreamsExceeded);
        let w = encode_wt_capsule(&WtCapsule::Stream { stream_id, data, fin }, out)?;
        if let Some(e) = self.streams.get_mut(stream_id) {
            (e.send_bytes, e.send_fin) = (next_stream_send, e.send_fin | fin);
        }
        self.session_send_bytes = next_session_send;
        if fin {
            self.reclaim_if_closed(stream_id)?;
        }
        Ok(w)
    }

    /// Transactionally encodes a `WT_RESET_STREAM` capsule into `out` and marks the local send side closed.
    pub fn send_reset_stream_capsule<S: ByteSink + ?Sized>(&mut self, stream_id: u64, error_code: u64, out: &mut S) -> Result<usize, H2Error> {
        self.ensure_open()?;
        self.ensure_stream_dir(stream_id, self.can_send_on(stream_id))?;
        self.check_stream_id_bounds(stream_id)?;
        let would_close = self.streams.get(stream_id).is_some_and(|e| e.recv_fin || e.recv_reset.is_some());
        ensure!(!would_close || self.can_mark_peer_stream_closed(stream_id), H2Error::MaxConcurrentStreamsExceeded);
        let w = encode_wt_capsule(&WtCapsule::ResetStream { stream_id, error_code }, out)?;
        if let Some(e) = self.streams.get_mut(stream_id) {
            e.send_fin = true;
            self.reclaim_if_closed(stream_id)?;
        }
        Ok(w)
    }

    /// Transactionally encodes a `WT_STOP_SENDING` capsule into `out` without closing the local receive side early.
    pub fn send_stop_sending_capsule<S: ByteSink + ?Sized>(&mut self, stream_id: u64, error_code: u64, out: &mut S) -> Result<usize, H2Error> {
        self.ensure_open()?;
        self.ensure_stream_dir(stream_id, self.can_receive_on(stream_id))?;
        self.check_stream_id_bounds(stream_id)?;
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
        let di = dir_idx(dir);
        ensure!(self.state != WebTransportSessionState::Closed && new_max_streams <= WT_MAX_STREAMS_LIMIT && new_max_streams >= self.local_max_streams[di], H2Error::FlowControlError);
        let w = encode_wt_capsule(&WtCapsule::MaxStreams { bidi: di == 0, max_streams: new_max_streams }, out)?;
        self.local_max_streams[di] = new_max_streams;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_open_early_stream_does_not_brick_closed_peer_set() {
        let cfg = WebTransportConfig::new().with_initial_max_streams_bidi(256).with_initial_max_streams_uni(256).with_max_tracked_streams(16);
        let mut srv = WebTransportSession::new(H2Role::Server, cfg);
        let mut out = Vec::new();
        // Hold seq 0 open on both bidi and uni.
        srv.on_capsule(&WtCapsule::Stream { stream_id: 0, data: b"hold", fin: false }).unwrap();
        srv.on_capsule(&WtCapsule::Stream { stream_id: 2, data: b"hold", fin: false }).unwrap();
        // Close 200 contiguous higher streams (far beyond 64) — coalesced into 1 interval.
        for seq in 1u64..=200 {
            let bsid = seq << 2;
            srv.on_capsule(&WtCapsule::Stream { stream_id: bsid, data: b"", fin: true }).unwrap();
            out.clear();
            srv.send_stream_capsule(bsid, b"", true, &mut out).unwrap();
            let usid = (seq << 2) | 2;
            srv.on_capsule(&WtCapsule::Stream { stream_id: usid, data: b"", fin: true }).unwrap();
        }
        assert_eq!(srv.tracked_stream_count(), 2);
        // None of the closed streams can be resurrected.
        assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: 100 << 2, data: b"x", fin: false }), Err(H2Error::StreamClosed));
        assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: (100 << 2) | 2, data: b"x", fin: false }), Err(H2Error::StreamClosed));
    }

    #[test]
    fn outbound_reclaim_failure_is_transactional_and_prevents_resurrection() {
        let cfg = WebTransportConfig::new().with_initial_max_streams_bidi(512).with_max_tracked_streams(16);
        let mut srv = WebTransportSession::new(H2Role::Server, cfg);
        let mut out = Vec::new();
        // Create 64 disjoint closed intervals by closing odd sequences 1, 3, 5, ..., 127 (keeping even seqs open/unclosed).
        for k in 0u64..64 {
            let sid = (2 * k + 1) << 2;
            srv.on_capsule(&WtCapsule::Stream { stream_id: sid, data: b"", fin: true }).unwrap();
            out.clear();
            srv.send_stream_capsule(sid, b"", true, &mut out).unwrap();
        }
        // Now open disjoint stream seq 129 (sid 129 << 2) with recv fin=true.
        let sid_fail = 129u64 << 2;
        srv.on_capsule(&WtCapsule::Stream { stream_id: sid_fail, data: b"r", fin: true }).unwrap();
        assert_eq!(srv.tracked_stream_count(), 1);
        out.clear();
        // Outbound send_stream_capsule fails transactionally: no bytes written, stream stays tracked (no resurrection).
        assert_eq!(srv.send_stream_capsule(sid_fail, b"w", true, &mut out), Err(H2Error::MaxConcurrentStreamsExceeded));
        assert!(out.is_empty());
        assert_eq!(srv.tracked_stream_count(), 1);
        assert_eq!(srv.stream_send_window(sid_fail), Some((0, cfg.peer_initial_max_stream_data_bidi)));
    }

    #[test]
    fn send_stop_sending_does_not_close_recv_side_early() {
        let cfg = WebTransportConfig::new().with_initial_max_streams_uni(16);
        let mut srv = WebTransportSession::new(H2Role::Server, cfg);
        let mut out = Vec::new();
        srv.on_capsule(&WtCapsule::Stream { stream_id: 2, data: b"hi", fin: false }).unwrap();
        srv.send_stop_sending_capsule(2, 0x42, &mut out).unwrap();
        // Receive side remains open until peer sends FIN or RESET_STREAM.
        assert_eq!(srv.tracked_stream_count(), 1);
        srv.on_capsule(&WtCapsule::Stream { stream_id: 2, data: b"!", fin: true }).unwrap();
        assert_eq!(srv.tracked_stream_count(), 0);
        assert_eq!(srv.on_capsule(&WtCapsule::Stream { stream_id: 2, data: b"late", fin: false }), Err(H2Error::StreamClosed));
    }
}
