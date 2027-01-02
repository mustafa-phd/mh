//! WebTransport over HTTP/3 subprotocol negotiation (`WT-Available-Protocols`, `WT-Protocol`) and Extended `CONNECT` header builders.
//! Delegates shared SFV subprotocol codecs and RFC 6454 origin validation to `marbhttp_header_secure::webtransport`.
//!
//! ```
//! use marbhttp_h3::webtransport::{check_same_origin, encode_wt_available_protocols, negotiate_wt_protocol};
//!
//! let mut offered = Vec::new();
//! encode_wt_available_protocols(&[b"h3.v2", b"h3.v1"], &mut offered).unwrap();
//! assert_eq!(negotiate_wt_protocol(&offered, &[b"h3.v1"]).unwrap(), Some(b"h3.v1".as_slice()));
//! assert!(check_same_origin(b"https://app.example.com", b"https", b"app.example.com"));
//! ```
use crate::{error::H3Error, qpack::QpackScratch, validate::H3RequestHead};
use alloc::vec::Vec;
pub use marbhttp_header_secure::webtransport::{
    check_same_origin, webtransport_request_headers, webtransport_request_headers_with_protocols, webtransport_response_headers, webtransport_response_headers_with_protocol, OriginPolicy, WebTransportRequest,
    ORIGIN_HEADER, PROTOCOL_WEBTRANSPORT, WT_AVAILABLE_PROTOCOLS_HEADER, WT_PROTOCOL_HEADER,
};
#[doc = "Legacy draft-ietf-webtransport-http3 `:protocol` pseudo-header token (`\"webtransport-h3\"`)."]
pub const PROTOCOL_WEBTRANSPORT_H3: &[u8] = b"webtransport-h3";
#[doc = "Returns `true` if `protocol` is a recognized WebTransport over HTTP/3 `:protocol` token (`\"webtransport\"` or `\"webtransport-h3\"`)."]
#[inline]
pub fn is_webtransport_protocol(protocol: &[u8]) -> bool {
    protocol == PROTOCOL_WEBTRANSPORT || protocol == PROTOCOL_WEBTRANSPORT_H3
}
use marbhttp_header_secure::{
    uri::parse_authority_bytes,
    webtransport::{self as wt, WtProtocolError},
    ByteSink,
};
const fn map_wt_err(err: WtProtocolError) -> H3Error {
    match err {
        WtProtocolError::BufferTooSmall => H3Error::BufferTooSmall,
        WtProtocolError::OriginRejected => H3Error::RequestRejected,
        _ => H3Error::InvalidHeaderValue,
    }
}
#[doc = "Transactionally encodes a non-empty list of WebTransport subprotocols as an RFC 9651 Structured Field List of Strings for the `WT-Available-Protocols` header."]
#[inline]
pub fn encode_wt_available_protocols<S: ByteSink + ?Sized>(protocols: &[&[u8]], out: &mut S) -> Result<usize, H3Error> {
    wt::encode_wt_available_protocols(protocols, out).map_err(map_wt_err)
}
#[doc = "Transactionally encodes a single selected WebTransport subprotocol as an RFC 9651 Structured Field String for the `WT-Protocol` header."]
#[inline]
pub fn encode_wt_protocol<S: ByteSink + ?Sized>(protocol: &[u8], out: &mut S) -> Result<usize, H3Error> {
    wt::encode_wt_protocol(protocol, out).map_err(map_wt_err)
}
/// Parses a `WT-Available-Protocols` RFC 9651 Structured Field List of Strings, unescaping `\"` and `\\` and ignoring unknown item parameters.
///
/// Rejects empty lists, inner lists, non-string items, and malformed SFV syntax with [`H3Error::InvalidHeaderValue`].
#[inline]
pub fn parse_wt_available_protocols(header_value: &[u8]) -> Result<Vec<Vec<u8>>, H3Error> {
    wt::parse_wt_available_protocols(header_value).map_err(map_wt_err)
}
/// Decodes a `WT-Protocol` RFC 9651 Structured Field String item, unescaping `\"` and `\\` and ignoring unknown item parameters.
///
/// Rejects non-string items and malformed SFV syntax with [`H3Error::InvalidHeaderValue`].
#[inline]
pub fn decode_wt_protocol(header_value: &[u8]) -> Result<Vec<u8>, H3Error> {
    wt::decode_wt_protocol(header_value).map_err(map_wt_err)
}
/// Selects the first client-offered subprotocol in `offered_header` (`WT-Available-Protocols`) that appears in `supported`, preserving client preference order.
///
/// Validates all members in `offered_header`, ignores unknown SFV item parameters, and returns `Ok(None)` when no offered subprotocol matches `supported`.
#[inline]
pub fn negotiate_wt_protocol<'a>(offered_header: &[u8], supported: &[&'a [u8]]) -> Result<Option<&'a [u8]>, H3Error> {
    wt::negotiate_wt_protocol(offered_header, supported).map_err(map_wt_err)
}
/// Owned connection-level policy for validating the HTTP `Origin` header on incoming WebTransport Extended CONNECT requests.
///
/// Defaults to [`Self::SameOrigin`] to protect against Cross-Site WebTransport Hijacking.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum H3OriginPolicy {
    #[doc = "Requires any present `Origin` header to match the request's `(:scheme, :authority)` via [`check_same_origin`] (permits non-browser clients that omit `Origin`)."]
    #[default]
    SameOrigin,
    #[doc = "Requires a present `Origin` header matching one of the allowed serialized origins (e.g. `b\"https://app.example.com\"`), compared by normalized `(scheme, host, effective_port)`."]
    AllowList(Vec<Vec<u8>>),
    #[doc = "Accepts any request regardless of `Origin` (use only when authentication is enforced out-of-band)."]
    AllowAny,
}
fn extract_wt_origin_parts<'a>(head: &H3RequestHead, scratch: &'a QpackScratch) -> Result<([&'a [u8]; 3], Option<u16>), H3Error> {
    let scheme = head.scheme(scratch).filter(|s| *s == b"https").ok_or(H3Error::InvalidPseudoHeader)?;
    let authority = head.authority(scratch).filter(|a| !a.is_empty()).ok_or(H3Error::InvalidPseudoHeader)?;
    let parsed_auth = parse_authority_bytes(authority).map_err(|_| H3Error::InvalidPseudoHeader)?;
    Ok(([scheme, authority, parsed_auth.host_slice(authority)], parsed_auth.port()))
}
pub(crate) fn validate_wt_origin_header(head: &H3RequestHead, scratch: &QpackScratch, policy: &H3OriginPolicy) -> Result<(), H3Error> {
    let ([scheme, _, host], port) = extract_wt_origin_parts(head, scratch)?;
    let (buf, mut origin) = (scratch.buffer(), None);
    for hdr in scratch.headers() {
        if hdr.name.as_slice(buf) == ORIGIN_HEADER {
            bail_if!(origin.is_some(), H3Error::InvalidHeaderValue);
            origin = Some(hdr.value.as_slice(buf));
        }
    }
    let res = match policy {
        H3OriginPolicy::SameOrigin => wt::validate_origin_same_origin(origin, scheme, host, port),
        H3OriginPolicy::AllowList(allowed) => wt::validate_origin_allowlist(origin, allowed.iter().map(Vec::as_slice)),
        H3OriginPolicy::AllowAny => Ok(()),
    };
    res.map_err(map_wt_err)
}
/// Server-side WebTransport over HTTP/3 Extended CONNECT request validator.
///
/// Validates `:method = CONNECT`, `:protocol = webtransport`, non-empty `:scheme`, valid non-empty `:authority`, and
/// non-empty `:path`, enforces `origin_policy` against the `Origin` header (rejecting duplicate `Origin` headers with
/// [`H3Error::InvalidHeaderValue`] and disallowed origins with [`H3Error::RequestRejected`]), and negotiates an optional subprotocol from `WT-Available-Protocols` via [`negotiate_wt_protocol`].
pub fn parse_webtransport_request<'a, 'b>(head: &H3RequestHead, scratch: &'a QpackScratch, origin_policy: OriginPolicy<'_>, supported_protocols: &[&'b [u8]]) -> Result<WebTransportRequest<'a, 'b>, H3Error> {
    bail_if!(head.method(scratch) != b"CONNECT" || !head.protocol(scratch).is_some_and(is_webtransport_protocol), H3Error::InvalidPseudoHeader);
    let ([scheme, authority, host], port) = extract_wt_origin_parts(head, scratch)?;
    let path = head.path(scratch).filter(|p| !p.is_empty()).ok_or(H3Error::InvalidPseudoHeader)?;
    let (buf, mut origin, mut negotiated_protocol) = (scratch.buffer(), None, None);
    for hdr in scratch.headers() {
        let name = hdr.name.as_slice(buf);
        if name == ORIGIN_HEADER {
            bail_if!(origin.is_some(), H3Error::InvalidHeaderValue);
            origin = Some(hdr.value.as_slice(buf));
        } else if name == WT_AVAILABLE_PROTOCOLS_HEADER {
            let matched = negotiate_wt_protocol(hdr.value.as_slice(buf), supported_protocols)?;
            if negotiated_protocol.is_none() {
                negotiated_protocol = matched;
            }
        }
    }
    wt::validate_origin_policy(origin, scheme, host, port, origin_policy).map_err(map_wt_err)?;
    Ok(WebTransportRequest { scheme, authority, path, origin, negotiated_protocol })
}
