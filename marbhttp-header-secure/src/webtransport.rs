//! Shared `#![no_std]` WebTransport Extended `CONNECT` constants, RFC 9651 subprotocol negotiation
//! (`WT-Available-Protocols`, `WT-Protocol`), and RFC 6454 `Origin` validation helpers shared by
//! `marbhttp-h2` and `marbhttp-h3`.
//!
//! ```
//! use marbhttp_header_secure::webtransport::{check_same_origin, encode_wt_available_protocols, negotiate_wt_protocol};
//! use marbhttp_header_secure::SliceSink;
//!
//! let mut buf = [0u8; 64];
//! let mut sink = SliceSink::new(&mut buf);
//! let n = encode_wt_available_protocols(&[b"chat.v2", b"chat.v1"], &mut sink).unwrap();
//! assert_eq!(negotiate_wt_protocol(&buf[..n], &[b"chat.v1"]).unwrap(), Some(b"chat.v1".as_slice()));
//! assert!(check_same_origin(b"https://wt.example.com", b"https", b"wt.example.com:443"));
//! ```

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::fmt;

use crate::{
    cors::{parse_origin, Origin},
    doc_err_enum, ensure,
    sfv::{self, BareItem, ListMember, SfvError},
    sink::{stage_atomic, DynSinkRef},
    uri::{default_port_for_scheme, parse_authority_bytes},
    ByteSink,
};

/// WebTransport Extended CONNECT `:protocol` token (`"webtransport"`).
pub const PROTOCOL_WEBTRANSPORT: &[u8] = b"webtransport";
/// Lowercase header name for client-offered WebTransport subprotocols (`"wt-available-protocols"`).
pub const WT_AVAILABLE_PROTOCOLS_HEADER: &[u8] = b"wt-available-protocols";
/// Lowercase header name for the server-selected WebTransport subprotocol (`"wt-protocol"`).
pub const WT_PROTOCOL_HEADER: &[u8] = b"wt-protocol";
/// Lowercase header name for the RFC 6454 / Fetch `Origin` header (`"origin"`).
pub const ORIGIN_HEADER: &[u8] = b"origin";
/// Maximum byte length of a `WT_CLOSE_SESSION` UTF-8 application error message (`1024`).
pub const WT_CLOSE_MESSAGE_MAX_LEN: usize = 1_024;
/// Maximum allowed WebTransport stream count limit (`2^60`).
pub const WT_MAX_STREAMS_LIMIT: u64 = 1u64 << 60;
/// WebTransport `WT_RESET_STREAM` capsule type (`0x190b_4d39`).
pub const CAPSULE_TYPE_WT_RESET_STREAM: u64 = 0x190b_4d39;
/// WebTransport `WT_STOP_SENDING` capsule type (`0x190b_4d3a`).
pub const CAPSULE_TYPE_WT_STOP_SENDING: u64 = 0x190b_4d3a;
/// WebTransport `WT_STREAM` (without FIN) capsule type (`0x190b_4d3b`).
pub const CAPSULE_TYPE_WT_STREAM: u64 = 0x190b_4d3b;
/// WebTransport `WT_STREAM` (with FIN) capsule type (`0x190b_4d3c`).
pub const CAPSULE_TYPE_WT_STREAM_FIN: u64 = 0x190b_4d3c;
/// WebTransport `WT_MAX_DATA` capsule type (`0x190b_4d3d`).
pub const CAPSULE_TYPE_WT_MAX_DATA: u64 = 0x190b_4d3d;
/// WebTransport `WT_MAX_STREAM_DATA` capsule type (`0x190b_4d3e`).
pub const CAPSULE_TYPE_WT_MAX_STREAM_DATA: u64 = 0x190b_4d3e;
/// WebTransport `WT_MAX_STREAMS` (bidirectional) capsule type (`0x190b_4d3f`).
pub const CAPSULE_TYPE_WT_MAX_STREAMS_BIDI: u64 = 0x190b_4d3f;
/// WebTransport `WT_MAX_STREAMS` (unidirectional) capsule type (`0x190b_4d40`).
pub const CAPSULE_TYPE_WT_MAX_STREAMS_UNI: u64 = 0x190b_4d40;
/// WebTransport `WT_DATA_BLOCKED` capsule type (`0x190b_4d41`).
pub const CAPSULE_TYPE_WT_DATA_BLOCKED: u64 = 0x190b_4d41;
/// WebTransport `WT_STREAM_DATA_BLOCKED` capsule type (`0x190b_4d42`).
pub const CAPSULE_TYPE_WT_STREAM_DATA_BLOCKED: u64 = 0x190b_4d42;
/// WebTransport `WT_STREAMS_BLOCKED` (bidirectional) capsule type (`0x190b_4d43`).
pub const CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI: u64 = 0x190b_4d43;
/// WebTransport `WT_STREAMS_BLOCKED` (unidirectional) capsule type (`0x190b_4d44`).
pub const CAPSULE_TYPE_WT_STREAMS_BLOCKED_UNI: u64 = 0x190b_4d44;
/// WebTransport `WT_CLOSE_SESSION` capsule type (`0x2843`).
pub const CAPSULE_TYPE_WT_CLOSE_SESSION: u64 = 0x2843;
/// WebTransport `WT_DRAIN_SESSION` capsule type (`0x78ae`).
pub const CAPSULE_TYPE_WT_DRAIN_SESSION: u64 = 0x78ae;

doc_err_enum! {
    /// Error returned by shared WebTransport handshake, subprotocol, and `Origin` helpers.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum WtProtocolError {
        BufferTooSmall => "Destination sink did not have enough space.", "WebTransport buffer too small";
        InvalidHeaderValue => "WebTransport header value violated RFC 9651 or RFC 6454 syntax.", "invalid WebTransport header value";
        OriginRejected => "Request `Origin` header was rejected by the configured `OriginPolicy`.", "WebTransport origin rejected";
    }
}

crate::impl_from_sink_overflow!(WtProtocolError => BufferTooSmall);

impl From<SfvError> for WtProtocolError {
    #[inline]
    fn from(err: SfvError) -> Self {
        if matches!(err, SfvError::Overflow) {
            Self::BufferTooSmall
        } else {
            Self::InvalidHeaderValue
        }
    }
}

#[inline(never)]
fn encode_wt_available_protocols_dyn(protocols: &[&[u8]], out: &mut dyn ByteSink) -> Result<usize, WtProtocolError> {
    ensure!(!protocols.is_empty(), WtProtocolError::InvalidHeaderValue);
    let est = protocols.iter().fold(protocols.len().saturating_sub(1).saturating_mul(2), |acc, p| acc.saturating_add(p.len().saturating_add(2)));
    stage_atomic::<256, _>(out, est, |sink| {
        for (idx, &proto) in protocols.iter().enumerate() {
            if idx > 0 {
                sink.try_extend_from_slice(b", ")?;
            }
            sfv::write_bare_item(BareItem::String(proto), sink).map_err(WtProtocolError::from)?;
        }
        Ok(())
    })
}

/// Transactionally encodes a non-empty list of WebTransport subprotocols as an RFC 9651 Structured Field List of Strings for `WT-Available-Protocols`.
#[inline]
pub fn encode_wt_available_protocols<S: ByteSink + ?Sized>(protocols: &[&[u8]], out: &mut S) -> Result<usize, WtProtocolError> {
    encode_wt_available_protocols_dyn(protocols, &mut DynSinkRef(out))
}

/// Transactionally encodes a single selected WebTransport subprotocol as an RFC 9651 Structured Field String for `WT-Protocol`.
#[inline]
pub fn encode_wt_protocol<S: ByteSink + ?Sized>(protocol: &[u8], out: &mut S) -> Result<usize, WtProtocolError> {
    encode_wt_available_protocols_dyn(&[protocol], &mut DynSinkRef(out))
}

/// Iterates over the raw SFV string slices in a `WT-Available-Protocols` header value.
pub fn for_each_wt_protocol_raw(header_value: &[u8], mut f: impl FnMut(&[u8]) -> Result<(), WtProtocolError>) -> Result<(), WtProtocolError> {
    let mut saw_any = false;
    for member in sfv::parse_list(header_value) {
        let ListMember::Item(item) = member.map_err(WtProtocolError::from)? else {
            return Err(WtProtocolError::InvalidHeaderValue);
        };
        let BareItem::String(raw) = item.bare else {
            return Err(WtProtocolError::InvalidHeaderValue);
        };
        saw_any = true;
        f(raw)?;
    }
    ensure!(saw_any, WtProtocolError::InvalidHeaderValue);
    Ok(())
}

#[cfg(feature = "alloc")]
#[inline]
fn unescape_sfv_string(raw: &[u8]) -> Result<Vec<u8>, WtProtocolError> {
    let mut unescaped = Vec::with_capacity(raw.len());
    sfv::unescape_string(raw, &mut unescaped).map_err(WtProtocolError::from)?;
    Ok(unescaped)
}

/// Parses a `WT-Available-Protocols` RFC 9651 Structured Field List of Strings, unescaping `\"` and `\\` and ignoring unknown item parameters.
#[cfg(feature = "alloc")]
pub fn parse_wt_available_protocols(header_value: &[u8]) -> Result<Vec<Vec<u8>>, WtProtocolError> {
    let mut protocols = Vec::new();
    for_each_wt_protocol_raw(header_value, |raw| {
        protocols.push(unescape_sfv_string(raw)?);
        Ok(())
    })?;
    Ok(protocols)
}

/// Decodes a `WT-Protocol` RFC 9651 Structured Field String item, unescaping `\"` and `\\` and ignoring unknown item parameters.
#[cfg(feature = "alloc")]
pub fn decode_wt_protocol(header_value: &[u8]) -> Result<Vec<u8>, WtProtocolError> {
    let item = sfv::parse_item(header_value).map_err(WtProtocolError::from)?;
    let BareItem::String(raw) = item.bare else {
        return Err(WtProtocolError::InvalidHeaderValue);
    };
    unescape_sfv_string(raw)
}

/// Selects the first client-offered subprotocol in `offered_header` (`WT-Available-Protocols`) that appears in `supported`, preserving client preference order.
pub fn negotiate_wt_protocol<'a>(offered_header: &[u8], supported: &[&'a [u8]]) -> Result<Option<&'a [u8]>, WtProtocolError> {
    let mut selected: Option<&'a [u8]> = None;
    for_each_wt_protocol_raw(offered_header, |raw| {
        if raw.contains(&b'\\') {
            if selected.is_none() {
                for &cand in supported {
                    if sfv::unescaped_string_eq(raw, cand).map_err(WtProtocolError::from)? {
                        selected = Some(cand);
                        break;
                    }
                }
            } else {
                // Still validate escape syntax for remaining entries.
                let _ = sfv::unescaped_string_eq(raw, b"").map_err(WtProtocolError::from)?;
            }
        } else if selected.is_none()
            && let Some(&matched) = supported.iter().find(|&&cand| cand == raw)
        {
            selected = Some(matched);
        }
        Ok(())
    })?;
    Ok(selected)
}

/// Builds WebTransport Extended `CONNECT` request headers (`:method`, `:protocol`, `:scheme`, `:authority`, `:path`).
#[inline]
pub const fn webtransport_request_headers<'a>(authority: &'a [u8], path: &'a [u8]) -> [(&'a [u8], &'a [u8]); 5] {
    [(b":method", b"CONNECT"), (b":protocol", PROTOCOL_WEBTRANSPORT), (b":scheme", b"https"), (b":authority", authority), (b":path", path)]
}

/// Builds WebTransport Extended `CONNECT` request headers including a pre-encoded `wt-available-protocols` header value.
#[inline]
pub const fn webtransport_request_headers_with_protocols<'a>(authority: &'a [u8], path: &'a [u8], available_protocols: &'a [u8]) -> [(&'a [u8], &'a [u8]); 6] {
    [(b":method", b"CONNECT"), (b":protocol", PROTOCOL_WEBTRANSPORT), (b":scheme", b"https"), (b":authority", authority), (b":path", path), (WT_AVAILABLE_PROTOCOLS_HEADER, available_protocols)]
}

/// Builds WebTransport `200` Extended `CONNECT` response headers.
#[inline]
pub const fn webtransport_response_headers() -> [(&'static [u8], &'static [u8]); 1] {
    [(b":status", b"200")]
}

/// Builds WebTransport `200` Extended `CONNECT` response headers including a pre-encoded `wt-protocol` header value.
#[inline]
pub const fn webtransport_response_headers_with_protocol(protocol: &[u8]) -> [(&[u8], &[u8]); 2] {
    [(b":status", b"200"), (WT_PROTOCOL_HEADER, protocol)]
}

/// Compares two normalized `(scheme, host, port)` origin tuples ASCII case-insensitively with default port normalization (`443`/`80`).
#[inline]
pub fn origins_match_tuple(scheme_a: &[u8], host_a: &[u8], port_a: Option<u16>, scheme_b: &[u8], host_b: &[u8], port_b: Option<u16>) -> bool {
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

/// Policy for validating the HTTP `Origin` header on incoming WebTransport Extended `CONNECT` requests.
///
/// Defaults to [`Self::SameOrigin`] to protect against Cross-Site WebTransport Hijacking.
#[derive(Clone, Copy, Default)]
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

/// Validated server-side WebTransport Extended `CONNECT` request metadata.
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
fn parse_origin_tuple(raw: &[u8]) -> Result<OriginTuple<'_>, WtProtocolError> {
    let Origin::Tuple { scheme, host, port, .. } = parse_origin(raw).map_err(|_| WtProtocolError::InvalidHeaderValue)? else {
        return Err(WtProtocolError::OriginRejected);
    };
    Ok((scheme, host, port))
}

/// Validates an optional `Origin` header under same-origin rules against `(scheme, host, port)`.
pub fn validate_origin_same_origin(origin: Option<&[u8]>, scheme: &[u8], host: &[u8], port: Option<u16>) -> Result<(), WtProtocolError> {
    if let Some(raw_origin) = origin {
        let (os, oh, op) = parse_origin_tuple(raw_origin)?;
        ensure!(origins_match_tuple(os, oh, op, scheme, host, port), WtProtocolError::OriginRejected);
    }
    Ok(())
}

/// Validates a required `Origin` header against an iterator of allowed serialized origins.
pub fn validate_origin_allowlist<'a>(origin: Option<&[u8]>, mut allowed: impl Iterator<Item = &'a [u8]>) -> Result<(), WtProtocolError> {
    let raw_origin = origin.ok_or(WtProtocolError::OriginRejected)?;
    let raw_trimmed = crate::trim_ows(raw_origin);
    let (os, oh, op) = parse_origin_tuple(raw_trimmed)?;
    let eff_port = op.or_else(|| default_port_for_scheme(os));
    let min_prefix = os.len() + 3 + oh.len();
    let matched = allowed.any(|cand| {
        if cand == raw_origin || cand == raw_trimmed {
            return true;
        }
        let c = crate::trim_ows(cand);
        if c.len() < min_prefix || &c[os.len()..os.len() + 3] != b"://" || !c[..os.len()].eq_ignore_ascii_case(os) || !c[os.len() + 3..min_prefix].eq_ignore_ascii_case(oh) {
            return false;
        }
        if c.len() == min_prefix {
            return eff_port == default_port_for_scheme(os);
        }
        matches!(parse_origin(c), Ok(Origin::Tuple { scheme: cs, host: ch, port: cp, .. }) if origins_match_tuple(os, oh, op, cs, ch, cp))
    });
    ensure!(matched, WtProtocolError::OriginRejected);
    Ok(())
}

/// Enforces `policy` against an optional `Origin` header and the request's `(scheme, host, port)`.
pub fn validate_origin_policy(origin: Option<&[u8]>, scheme: &[u8], host: &[u8], port: Option<u16>, policy: OriginPolicy<'_>) -> Result<(), WtProtocolError> {
    match policy {
        OriginPolicy::SameOrigin => validate_origin_same_origin(origin, scheme, host, port),
        OriginPolicy::AllowList(allowed) => validate_origin_allowlist(origin, allowed.iter().copied()),
        OriginPolicy::Custom(pred) => {
            ensure!(pred(origin), WtProtocolError::OriginRejected);
            Ok(())
        }
        OriginPolicy::AllowAny => Ok(()),
    }
}
