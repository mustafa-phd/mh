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

use crate::{error::H3Error, qpack::QpackScratch, validate::H3RequestHead, write_atomic};
use alloc::vec::Vec;
use core::fmt;
use marbhttp_header_secure::{
    binary_http::as_dyn_sink,
    cors::{parse_origin, Origin},
    sfv::{self, BareItem, ListMember, SfvError},
    uri::parse_authority_bytes,
    ByteSink,
};

#[doc = "WebTransport over HTTP/3 Extended CONNECT `:protocol` token (`\"webtransport\"`)."]
pub const PROTOCOL_WEBTRANSPORT: &[u8] = b"webtransport";
#[doc = "Lowercase HTTP/3 header name for WebTransport client-offered subprotocols (`\"wt-available-protocols\"`)."]
pub const WT_AVAILABLE_PROTOCOLS_HEADER: &[u8] = b"wt-available-protocols";
#[doc = "Lowercase HTTP/3 header name for the server-selected WebTransport subprotocol (`\"wt-protocol\"`)."]
pub const WT_PROTOCOL_HEADER: &[u8] = b"wt-protocol";
#[doc = "Lowercase HTTP/3 header name for the RFC 6454 / Fetch `Origin` header (`\"origin\"`)."]
pub const ORIGIN_HEADER: &[u8] = b"origin";

#[inline]
const fn map_sfv_err(err: SfvError) -> H3Error {
    match err {
        SfvError::Overflow => H3Error::BufferTooSmall,
        _ => H3Error::InvalidHeaderValue,
    }
}

#[inline(never)]
fn encode_wt_available_protocols_dyn(protocols: &[&[u8]], out: &mut dyn ByteSink) -> Result<usize, H3Error> {
    bail_if!(protocols.is_empty(), H3Error::InvalidHeaderValue);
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

fn for_each_wt_protocol_raw(header_value: &[u8], mut f: impl FnMut(&[u8]) -> Result<(), H3Error>) -> Result<(), H3Error> {
    let mut saw_any = false;
    for member in sfv::parse_list(header_value) {
        let member = member.map_err(map_sfv_err)?;
        let ListMember::Item(item) = member else {
            return Err(H3Error::InvalidHeaderValue);
        };
        let BareItem::String(raw) = item.bare else {
            return Err(H3Error::InvalidHeaderValue);
        };
        saw_any = true;
        f(raw)?;
    }
    bail_if!(!saw_any, H3Error::InvalidHeaderValue);
    Ok(())
}

#[doc = "Parses a `WT-Available-Protocols` RFC 9651 Structured Field List of Strings, unescaping `\\\"` and `\\\\` and ignoring unknown item parameters.\n\nRejects empty lists, inner lists, non-string items, and malformed SFV syntax with [`H3Error::InvalidHeaderValue`]."]
pub fn parse_wt_available_protocols(header_value: &[u8]) -> Result<Vec<Vec<u8>>, H3Error> {
    let mut protocols = Vec::new();
    for_each_wt_protocol_raw(header_value, |raw| {
        let mut unescaped = Vec::with_capacity(raw.len());
        sfv::unescape_string(raw, &mut unescaped).map_err(map_sfv_err)?;
        protocols.push(unescaped);
        Ok(())
    })?;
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
    let eff_a = port_a.or_else(|| default_port_for_scheme(scheme_a));
    let eff_b = port_b.or_else(|| default_port_for_scheme(scheme_b));
    eff_a == eff_b
}

#[doc = "Checks whether an RFC 6454 / Fetch `Origin` header value matches the request's `(:scheme, :authority)` tuple (same-origin check).\n\nReuses `marbhttp_header_secure::cors::parse_origin` and `marbhttp_header_secure::uri::parse_authority_bytes`, comparing scheme and host ASCII case-insensitively and normalizing default ports (`443` for `https`, `80` for `http`). Rejects opaque `null` origins and malformed values."]
pub fn check_same_origin(origin: &[u8], request_scheme: &[u8], request_authority: &[u8]) -> bool {
    let Ok(Origin::Tuple { scheme: orig_scheme, host: orig_host, port: orig_port, .. }) = parse_origin(origin) else {
        return false;
    };
    let Ok(auth) = parse_authority_bytes(request_authority) else {
        return false;
    };
    origins_match_tuple(orig_scheme, orig_host, orig_port, request_scheme, auth.host_slice(request_authority), auth.port())
}

#[doc = "Policy for validating the HTTP `Origin` header on incoming WebTransport Extended CONNECT requests.\n\nDefaults to [`Self::SameOrigin`] to protect against Cross-Site WebTransport Hijacking."]
#[derive(Default)]
pub enum OriginPolicy<'a> {
    #[doc = "Requires any present `Origin` header to match the request's `(:scheme, :authority)` via [`check_same_origin`] (permits non-browser clients that omit `Origin`)."]
    #[default]
    SameOrigin,
    #[doc = "Requires a present `Origin` header matching one of the allowed serialized origins (e.g. `b\"https://app.example.com\"`), compared by normalized `(scheme, host, effective_port)`."]
    AllowList(&'a [&'a [u8]]),
    #[doc = "Delegates `Origin` validation to a caller-supplied predicate receiving `Option<&[u8]>` (`None` when the `Origin` header is absent)."]
    Custom(&'a dyn Fn(Option<&[u8]>) -> bool),
    #[doc = "Accepts any request regardless of `Origin` (use only when authentication is enforced out-of-band)."]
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

#[doc = "Owned connection-level policy for validating the HTTP `Origin` header on incoming WebTransport Extended CONNECT requests.\n\nDefaults to [`Self::SameOrigin`] to protect against Cross-Site WebTransport Hijacking."]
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

pub(crate) fn validate_wt_origin_header(head: &H3RequestHead, scratch: &QpackScratch, policy: &H3OriginPolicy) -> Result<(), H3Error> {
    if matches!(policy, H3OriginPolicy::AllowAny) {
        return Ok(());
    }
    let scheme = head.scheme(scratch).filter(|s| !s.is_empty()).ok_or(H3Error::InvalidPseudoHeader)?;
    let authority = head.authority(scratch).filter(|a| !a.is_empty()).ok_or(H3Error::InvalidPseudoHeader)?;
    let parsed_auth = parse_authority_bytes(authority).map_err(|_| H3Error::InvalidPseudoHeader)?;
    let buf = scratch.buffer();
    let mut origin: Option<&[u8]> = None;
    for hdr in scratch.headers() {
        if hdr.name.as_slice(buf) == ORIGIN_HEADER {
            bail_if!(origin.is_some(), H3Error::InvalidHeaderValue);
            origin = Some(hdr.value.as_slice(buf));
        }
    }
    match policy {
        H3OriginPolicy::SameOrigin => {
            if let Some(raw_origin) = origin {
                let parsed_origin = parse_origin(raw_origin).map_err(|_| H3Error::InvalidHeaderValue)?;
                let Origin::Tuple { scheme: orig_scheme, host: orig_host, port: orig_port, .. } = parsed_origin else {
                    return Err(H3Error::RequestRejected);
                };
                bail_if!(!origins_match_tuple(orig_scheme, orig_host, orig_port, scheme, parsed_auth.host_slice(authority), parsed_auth.port()), H3Error::RequestRejected);
            }
        }
        H3OriginPolicy::AllowList(allowed) => {
            let raw_origin = origin.ok_or(H3Error::RequestRejected)?;
            let parsed_origin = parse_origin(raw_origin).map_err(|_| H3Error::InvalidHeaderValue)?;
            let Origin::Tuple { scheme: orig_scheme, host: orig_host, port: orig_port, .. } = parsed_origin else {
                return Err(H3Error::RequestRejected);
            };
            let matched = allowed.iter().any(|cand| {
                matches!(
                    parse_origin(cand.as_slice()),
                    Ok(Origin::Tuple { scheme: cs, host: ch, port: cp, .. }) if origins_match_tuple(orig_scheme, orig_host, orig_port, cs, ch, cp)
                )
            });
            bail_if!(!matched, H3Error::RequestRejected);
        }
        H3OriginPolicy::AllowAny => {}
    }
    Ok(())
}

#[doc = "Validated server-side WebTransport over HTTP/3 Extended CONNECT request metadata."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WebTransportRequest<'a, 'b> {
    #[doc = "Validated `:scheme` pseudo-header value."]
    pub scheme: &'a [u8],
    #[doc = "Validated `:authority` pseudo-header value."]
    pub authority: &'a [u8],
    #[doc = "Validated `:path` pseudo-header value."]
    pub path: &'a [u8],
    #[doc = "Validated `Origin` header value, if present on the request."]
    pub origin: Option<&'a [u8]>,
    #[doc = "First client-offered subprotocol from `WT-Available-Protocols` matching `supported_protocols`, if any."]
    pub negotiated_protocol: Option<&'b [u8]>,
}

#[doc = "Server-side WebTransport over HTTP/3 Extended CONNECT request validator.\n\nValidates `:method = CONNECT`, `:protocol = webtransport`, non-empty `:scheme`, valid non-empty `:authority`, and non-empty `:path`, enforces `origin_policy` against the `Origin` header (rejecting duplicate `Origin` headers with [`H3Error::InvalidHeaderValue`] and disallowed origins with [`H3Error::RequestRejected`]), and negotiates an optional subprotocol from `WT-Available-Protocols` via [`negotiate_wt_protocol`]."]
pub fn parse_webtransport_request<'a, 'b>(head: &H3RequestHead, scratch: &'a QpackScratch, origin_policy: OriginPolicy<'_>, supported_protocols: &[&'b [u8]]) -> Result<WebTransportRequest<'a, 'b>, H3Error> {
    bail_if!(head.method(scratch) != b"CONNECT" || head.protocol(scratch) != Some(PROTOCOL_WEBTRANSPORT), H3Error::InvalidPseudoHeader);
    let scheme = head.scheme(scratch).filter(|s| !s.is_empty()).ok_or(H3Error::InvalidPseudoHeader)?;
    let authority = head.authority(scratch).filter(|a| !a.is_empty()).ok_or(H3Error::InvalidPseudoHeader)?;
    let path = head.path(scratch).filter(|p| !p.is_empty()).ok_or(H3Error::InvalidPseudoHeader)?;
    let parsed_auth = parse_authority_bytes(authority).map_err(|_| H3Error::InvalidPseudoHeader)?;

    let buf = scratch.buffer();
    let mut origin: Option<&'a [u8]> = None;
    let mut negotiated_protocol: Option<&'b [u8]> = None;

    for hdr in scratch.headers() {
        let name = hdr.name.as_slice(buf);
        if name == ORIGIN_HEADER {
            bail_if!(origin.is_some(), H3Error::InvalidHeaderValue);
            origin = Some(hdr.value.as_slice(buf));
        } else if name == WT_AVAILABLE_PROTOCOLS_HEADER {
            let val = hdr.value.as_slice(buf);
            let matched = negotiate_wt_protocol(val, supported_protocols)?;
            if negotiated_protocol.is_none() {
                negotiated_protocol = matched;
            }
        }
    }

    match origin_policy {
        OriginPolicy::SameOrigin => {
            if let Some(raw_origin) = origin {
                let parsed_origin = parse_origin(raw_origin).map_err(|_| H3Error::InvalidHeaderValue)?;
                let Origin::Tuple { scheme: orig_scheme, host: orig_host, port: orig_port, .. } = parsed_origin else {
                    return Err(H3Error::RequestRejected);
                };
                bail_if!(!origins_match_tuple(orig_scheme, orig_host, orig_port, scheme, parsed_auth.host_slice(authority), parsed_auth.port()), H3Error::RequestRejected);
            }
        }
        OriginPolicy::AllowList(allowed) => {
            let raw_origin = origin.ok_or(H3Error::RequestRejected)?;
            let parsed_origin = parse_origin(raw_origin).map_err(|_| H3Error::InvalidHeaderValue)?;
            let Origin::Tuple { scheme: orig_scheme, host: orig_host, port: orig_port, .. } = parsed_origin else {
                return Err(H3Error::RequestRejected);
            };
            let matched = allowed.iter().any(|&cand| {
                matches!(
                    parse_origin(cand),
                    Ok(Origin::Tuple { scheme: cs, host: ch, port: cp, .. }) if origins_match_tuple(orig_scheme, orig_host, orig_port, cs, ch, cp)
                )
            });
            bail_if!(!matched, H3Error::RequestRejected);
        }
        OriginPolicy::Custom(pred) => {
            bail_if!(!pred(origin), H3Error::RequestRejected);
        }
        OriginPolicy::AllowAny => {}
    }

    Ok(WebTransportRequest { scheme, authority, path, origin, negotiated_protocol })
}
