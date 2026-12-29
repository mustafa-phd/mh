//! WebTransport over HTTP/3 subprotocol negotiation (`WT-Available-Protocols`, `WT-Protocol`)
//! and Extended `CONNECT` header builders.
//!
//! Reuses `marbhttp_header_secure::sfv` for allocation-free RFC 9651 Structured Field
//! serialization and parsing.
//!
//! ```
//! use marbhttp_h3::webtransport::{
//!     decode_wt_protocol, encode_wt_available_protocols, encode_wt_protocol, negotiate_wt_protocol,
//!     webtransport_request_headers_with_protocols, webtransport_response_headers_with_protocol,
//! };
//! let mut offered = Vec::new();
//! encode_wt_available_protocols(&[b"chat-v2", b"chat-v1"], &mut offered).unwrap();
//! assert_eq!(offered, br#""chat-v2", "chat-v1""#);
//! let chosen = negotiate_wt_protocol(&offered, &[b"chat-v1", b"chat-v2"]).unwrap();
//! assert_eq!(chosen, Some(b"chat-v2".as_slice()));
//! let mut selected = Vec::new();
//! encode_wt_protocol(chosen.unwrap(), &mut selected).unwrap();
//! assert_eq!(decode_wt_protocol(&selected).unwrap(), b"chat-v2");
//! let req = webtransport_request_headers_with_protocols(b"wt.example", b"/session", &offered);
//! assert_eq!(req.len(), 6);
//! let resp = webtransport_response_headers_with_protocol(&selected);
//! assert_eq!(resp.len(), 2);
//! ```

use crate::{error::H3Error, write_atomic};
use alloc::vec::Vec;
use marbhttp_header_secure::{
    binary_http::as_dyn_sink,
    sfv::{self, BareItem, ListMember, SfvError},
    ByteSink,
};

#[doc = "WebTransport over HTTP/3 Extended CONNECT `:protocol` token (`\"webtransport\"`)."]
pub const PROTOCOL_WEBTRANSPORT: &[u8] = b"webtransport";
#[doc = "Lowercase HTTP/3 header name for WebTransport client-offered subprotocols (`\"wt-available-protocols\"`)."]
pub const WT_AVAILABLE_PROTOCOLS_HEADER: &[u8] = b"wt-available-protocols";
#[doc = "Lowercase HTTP/3 header name for the server-selected WebTransport subprotocol (`\"wt-protocol\"`)."]
pub const WT_PROTOCOL_HEADER: &[u8] = b"wt-protocol";

#[inline]
const fn map_sfv_err(err: SfvError) -> H3Error {
    match err {
        SfvError::Overflow => H3Error::BufferTooSmall,
        _ => H3Error::InvalidHeaderValue,
    }
}

#[inline]
fn validate_sfv_string_bytes(bytes: &[u8]) -> Result<(), H3Error> {
    bail_if!(bytes.iter().any(|&b| !(0x20..=0x7e).contains(&b)), H3Error::InvalidHeaderValue);
    Ok(())
}

#[inline(never)]
fn encode_wt_available_protocols_dyn(protocols: &[&[u8]], out: &mut dyn ByteSink) -> Result<usize, H3Error> {
    bail_if!(protocols.is_empty(), H3Error::InvalidHeaderValue);
    for &proto in protocols {
        validate_sfv_string_bytes(proto)?;
    }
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

#[doc = "Transactionally encodes a non-empty list of WebTransport subprotocols as an RFC 9651 Structured Field List of Strings for the `WT-Available-Protocols` header."]
#[inline(always)]
pub fn encode_wt_available_protocols<S: ByteSink + ?Sized>(protocols: &[&[u8]], out: &mut S) -> Result<usize, H3Error> {
    encode_wt_available_protocols_dyn(protocols, &mut as_dyn_sink(out))
}

#[inline(never)]
fn encode_wt_protocol_dyn(protocol: &[u8], out: &mut dyn ByteSink) -> Result<usize, H3Error> {
    validate_sfv_string_bytes(protocol)?;
    write_atomic(out, |sink| {
        sfv::encode_item(BareItem::String(protocol), &[], sink).map_err(map_sfv_err)?;
        Ok(())
    })
}

#[doc = "Transactionally encodes a single selected WebTransport subprotocol as an RFC 9651 Structured Field String for the `WT-Protocol` header."]
#[inline(always)]
pub fn encode_wt_protocol<S: ByteSink + ?Sized>(protocol: &[u8], out: &mut S) -> Result<usize, H3Error> {
    encode_wt_protocol_dyn(protocol, &mut as_dyn_sink(out))
}

#[doc = "Parses a `WT-Available-Protocols` RFC 9651 Structured Field List of Strings, unescaping `\\\"` and `\\\\` and ignoring unknown item parameters.\n\nRejects empty lists, inner lists, non-string items, and malformed SFV syntax with [`H3Error::InvalidHeaderValue`]."]
pub fn parse_wt_available_protocols(header_value: &[u8]) -> Result<Vec<Vec<u8>>, H3Error> {
    let mut protocols = Vec::new();
    for member in sfv::parse_list(header_value) {
        let member = member.map_err(map_sfv_err)?;
        let ListMember::Item(item) = member else {
            return Err(H3Error::InvalidHeaderValue);
        };
        let BareItem::String(raw) = item.bare else {
            return Err(H3Error::InvalidHeaderValue);
        };
        let mut unescaped = Vec::with_capacity(raw.len());
        sfv::unescape_string(raw, &mut unescaped).map_err(map_sfv_err)?;
        protocols.push(unescaped);
    }
    bail_if!(protocols.is_empty(), H3Error::InvalidHeaderValue);
    Ok(protocols)
}

#[doc = "Decodes a `WT-Protocol` RFC 9651 Structured Field String item, unescaping `\\\"` and `\\\\` and ignoring unknown item parameters.\n\nRejects non-string items and malformed SFV syntax with [`H3Error::InvalidHeaderValue`]."]
pub fn decode_wt_protocol(header_value: &[u8]) -> Result<Vec<u8>, H3Error> {
    let item = sfv::parse_item(header_value).map_err(map_sfv_err)?;
    let BareItem::String(raw) = item.bare else {
        return Err(H3Error::InvalidHeaderValue);
    };
    let mut unescaped = Vec::with_capacity(raw.len());
    sfv::unescape_string(raw, &mut unescaped).map_err(map_sfv_err)?;
    Ok(unescaped)
}

#[doc = "Selects the first client-offered subprotocol in `offered_header` (`WT-Available-Protocols`) that appears in `supported`, preserving client preference order.\n\nValidates all members in `offered_header`, ignores unknown SFV item parameters, and returns `Ok(None)` when no offered subprotocol matches `supported`."]
pub fn negotiate_wt_protocol<'a>(offered_header: &[u8], supported: &[&'a [u8]]) -> Result<Option<&'a [u8]>, H3Error> {
    let mut saw_any = false;
    let mut selected: Option<&'a [u8]> = None;
    let mut scratch = Vec::new();
    for member in sfv::parse_list(offered_header) {
        let member = member.map_err(map_sfv_err)?;
        let ListMember::Item(item) = member else {
            return Err(H3Error::InvalidHeaderValue);
        };
        let BareItem::String(raw) = item.bare else {
            return Err(H3Error::InvalidHeaderValue);
        };
        saw_any = true;
        scratch.clear();
        sfv::unescape_string(raw, &mut scratch).map_err(map_sfv_err)?;
        if selected.is_none()
            && let Some(&matched) = supported.iter().find(|&&cand| cand == scratch.as_slice())
        {
            selected = Some(matched);
        }
    }
    bail_if!(!saw_any, H3Error::InvalidHeaderValue);
    Ok(selected)
}

#[doc = "Builds WebTransport over HTTP/3 Extended CONNECT request headers (`:method`, `:protocol`, `:scheme`, `:authority`, `:path`)."]
#[inline]
pub const fn webtransport_request_headers<'a>(authority: &'a [u8], path: &'a [u8]) -> [(&'a [u8], &'a [u8]); 5] {
    [(b":method", b"CONNECT"), (b":protocol", PROTOCOL_WEBTRANSPORT), (b":scheme", b"https"), (b":authority", authority), (b":path", path)]
}

#[doc = "Builds WebTransport over HTTP/3 Extended CONNECT request headers including a pre-encoded `wt-available-protocols` header value."]
#[inline]
pub const fn webtransport_request_headers_with_protocols<'a>(authority: &'a [u8], path: &'a [u8], available_protocols: &'a [u8]) -> [(&'a [u8], &'a [u8]); 6] {
    [(b":method", b"CONNECT"), (b":protocol", PROTOCOL_WEBTRANSPORT), (b":scheme", b"https"), (b":authority", authority), (b":path", path), (WT_AVAILABLE_PROTOCOLS_HEADER, available_protocols)]
}

#[doc = "Builds WebTransport over HTTP/3 `200` Extended CONNECT response headers."]
#[inline]
pub const fn webtransport_response_headers() -> [(&'static [u8], &'static [u8]); 1] {
    [(b":status", b"200")]
}

#[doc = "Builds WebTransport over HTTP/3 `200` Extended CONNECT response headers including a pre-encoded `wt-protocol` header value."]
#[inline]
pub const fn webtransport_response_headers_with_protocol(protocol: &[u8]) -> [(&[u8], &[u8]); 2] {
    [(b":status", b"200"), (WT_PROTOCOL_HEADER, protocol)]
}
