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

/// WebTransport stream direction (`Bidi` or `Uni`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WebTransportStreamDir {
    /// Bidirectional WebTransport stream (`(stream_id & 0x02) == 0`).
    Bidi,
    /// Unidirectional WebTransport stream (`(stream_id & 0x02) != 0`).
    Uni,
}

/// Lifecycle state of a WebTransport session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WebTransportSessionState {
    /// Session is active and may open streams and exchange data.
    Active,
    /// Session is draining (`WT_DRAIN_SESSION` sent or received); no new streams may be opened.
    Draining,
    /// Session is closed (`WT_CLOSE_SESSION` sent or received).
    Closed,
}

/// Returns `true` if `stream_id` is client-initiated (even parity: `(stream_id & 0x01) == 0`).
#[inline(always)]
pub const fn wt_stream_is_client(stream_id: u64) -> bool {
    (stream_id & 0x01) == 0
}

/// Returns `true` if `stream_id` is bidirectional (`(stream_id & 0x02) == 0`).
#[inline(always)]
pub const fn wt_stream_is_bidi(stream_id: u64) -> bool {
    (stream_id & 0x02) == 0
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

/// Advances a monotonic flow-control counter by `add`, returning `Err(err)` on overflow or limit breach.
#[inline(always)]
pub fn advance_flow_counter<E>(cur: u64, add: u64, limit: u64, err: E) -> Result<u64, E> {
    match cur.checked_add(add) {
        Some(next) if next <= limit => Ok(next),
        _ => Err(err),
    }
}

/// Bitmask bit for session `MAX_DATA` enforcement in [`WtFlowControlState`].
pub const WT_FC_DATA: u8 = 1;
/// Bitmask bit for session `MAX_STREAMS_BIDI` enforcement in [`WtFlowControlState`].
pub const WT_FC_BIDI: u8 = 2;
/// Bitmask bit for session `MAX_STREAMS_UNI` enforcement in [`WtFlowControlState`].
pub const WT_FC_UNI: u8 = 4;

/// Metric selector for [`WtFlowControlState`] credit checks and updates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WtFcMetric {
    /// Session-wide cumulative stream payload bytes (`WT_MAX_DATA`).
    Data,
    /// Cumulative bidirectional streams opened (`WT_MAX_STREAMS_BIDI`).
    Bidi,
    /// Cumulative unidirectional streams opened (`WT_MAX_STREAMS_UNI`).
    Uni,
}

impl WtFcMetric {
    /// Returns the enforcement bitmask flag for this metric.
    #[inline(always)]
    pub const fn bit(self) -> u8 {
        match self {
            Self::Data => WT_FC_DATA,
            Self::Bidi => WT_FC_BIDI,
            Self::Uni => WT_FC_UNI,
        }
    }
}

/// Compact O(1) per-session WebTransport draft-15 flow-control credit state shared across H2 and H3.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WtFlowControlState {
    /// Local advertised maximum cumulative inbound session data bytes.
    pub local_max_data: u64,
    /// Cumulative inbound session data bytes received so far.
    pub local_data_recv: u64,
    /// Peer advertised maximum cumulative outbound session data bytes.
    pub peer_max_data: u64,
    /// Cumulative outbound session data bytes sent so far.
    pub peer_data_sent: u64,
    /// Local advertised maximum cumulative peer-initiated bidirectional streams.
    pub local_max_streams_bidi: u64,
    /// Cumulative peer-initiated bidirectional streams opened so far.
    pub local_streams_bidi_recv: u64,
    /// Peer advertised maximum cumulative locally initiated bidirectional streams.
    pub peer_max_streams_bidi: u64,
    /// Cumulative locally initiated bidirectional streams opened so far.
    pub peer_streams_bidi_sent: u64,
    /// Local advertised maximum cumulative peer-initiated unidirectional streams.
    pub local_max_streams_uni: u64,
    /// Cumulative peer-initiated unidirectional streams opened so far.
    pub local_streams_uni_recv: u64,
    /// Peer advertised maximum cumulative locally initiated unidirectional streams.
    pub peer_max_streams_uni: u64,
    /// Cumulative locally initiated unidirectional streams opened so far.
    pub peer_streams_uni_sent: u64,
    /// Whether any inbound draft-15 session flow-control limit is enforced.
    pub enforced_local: bool,
    /// Whether any outbound draft-15 session flow-control limit is enforced.
    pub enforced_peer: bool,
    local_mask: u8,
    peer_mask: u8,
}

impl WtFlowControlState {
    /// Constructs a [`WtFlowControlState`] from local and peer `(enforced, max_data, max_bidi, max_uni)` tuples.
    #[inline]
    pub const fn from_limits_enforced(
        (local_enforced, local_max_data, local_max_streams_bidi, local_max_streams_uni): (bool, u64, u64, u64), (peer_enforced, peer_max_data, peer_max_streams_bidi, peer_max_streams_uni): (bool, u64, u64, u64),
    ) -> Self {
        const fn mask(enforced: bool, d: u64, b: u64, u: u64) -> u8 {
            if enforced {
                WT_FC_DATA | WT_FC_BIDI | WT_FC_UNI
            } else {
                ((d > 0) as u8) | (((b > 0) as u8) << 1) | (((u > 0) as u8) << 2)
            }
        }
        let local_mask = mask(local_enforced, local_max_data, local_max_streams_bidi, local_max_streams_uni);
        let peer_mask = mask(peer_enforced, peer_max_data, peer_max_streams_bidi, peer_max_streams_uni);
        Self {
            local_max_data,
            local_data_recv: 0,
            peer_max_data,
            peer_data_sent: 0,
            local_max_streams_bidi,
            local_streams_bidi_recv: 0,
            peer_max_streams_bidi,
            peer_streams_bidi_sent: 0,
            local_max_streams_uni,
            local_streams_uni_recv: 0,
            peer_max_streams_uni,
            peer_streams_uni_sent: 0,
            enforced_local: local_mask != 0,
            enforced_peer: peer_mask != 0,
            local_mask,
            peer_mask,
        }
    }
    /// Returns `true` if inbound session `MAX_DATA` enforcement is active.
    #[inline]
    pub const fn is_local_data_enforced(&self) -> bool {
        (self.local_mask & WT_FC_DATA) != 0
    }
    /// Returns `true` if inbound session `MAX_STREAMS_BIDI` enforcement is active.
    #[inline]
    pub const fn is_local_streams_bidi_enforced(&self) -> bool {
        (self.local_mask & WT_FC_BIDI) != 0
    }
    /// Returns `true` if inbound session `MAX_STREAMS_UNI` enforcement is active.
    #[inline]
    pub const fn is_local_streams_uni_enforced(&self) -> bool {
        (self.local_mask & WT_FC_UNI) != 0
    }
    /// Returns `true` if outbound session `MAX_DATA` enforcement is active.
    #[inline]
    pub const fn is_peer_data_enforced(&self) -> bool {
        (self.peer_mask & WT_FC_DATA) != 0
    }
    /// Returns `true` if outbound session `MAX_STREAMS_BIDI` enforcement is active.
    #[inline]
    pub const fn is_peer_streams_bidi_enforced(&self) -> bool {
        (self.peer_mask & WT_FC_BIDI) != 0
    }
    /// Returns `true` if outbound session `MAX_STREAMS_UNI` enforcement is active.
    #[inline]
    pub const fn is_peer_streams_uni_enforced(&self) -> bool {
        (self.peer_mask & WT_FC_UNI) != 0
    }
    #[inline(always)]
    fn slot_mut(&mut self, is_local: bool, metric: WtFcMetric) -> (&mut u64, &mut u64, &mut u8, &mut bool) {
        let (mask, flag) = if is_local { (&mut self.local_mask, &mut self.enforced_local) } else { (&mut self.peer_mask, &mut self.enforced_peer) };
        let (cur, max) = match (is_local, metric) {
            (true, WtFcMetric::Data) => (&mut self.local_data_recv, &mut self.local_max_data),
            (true, WtFcMetric::Bidi) => (&mut self.local_streams_bidi_recv, &mut self.local_max_streams_bidi),
            (true, WtFcMetric::Uni) => (&mut self.local_streams_uni_recv, &mut self.local_max_streams_uni),
            (false, WtFcMetric::Data) => (&mut self.peer_data_sent, &mut self.peer_max_data),
            (false, WtFcMetric::Bidi) => (&mut self.peer_streams_bidi_sent, &mut self.peer_max_streams_bidi),
            (false, WtFcMetric::Uni) => (&mut self.peer_streams_uni_sent, &mut self.peer_max_streams_uni),
        };
        (cur, max, mask, flag)
    }
    /// Monotonically advances the limit for `(is_local, metric)` and enables enforcement for it.
    #[inline]
    pub fn update_limit(&mut self, is_local: bool, metric: WtFcMetric, val: u64) {
        let (_, target, mask, flag) = self.slot_mut(is_local, metric);
        (*target, *mask, *flag) = ((*target).max(val), *mask | metric.bit(), true);
    }
    /// Checks whether adding `add` to `(is_local, metric)` fits within the enforced limit without mutating state.
    #[inline]
    pub fn check<E>(&self, is_local: bool, metric: WtFcMetric, add: u64, err: E) -> Result<(), E> {
        let mut copy = *self;
        copy.check_and_add(is_local, metric, add, err)
    }
    /// Checks and commits adding `add` to `(is_local, metric)`, returning `Err(err)` if enforced limit is exceeded.
    #[inline]
    pub fn check_and_add<E>(&mut self, is_local: bool, metric: WtFcMetric, add: u64, err: E) -> Result<(), E> {
        let bit = metric.bit();
        let (cur, max, mask, _) = self.slot_mut(is_local, metric);
        if (*mask & bit) == 0 {
            return Ok(());
        }
        match cur.checked_add(add) {
            Some(next) if next <= *max => {
                *cur = next;
                Ok(())
            }
            _ => Err(err),
        }
    }
    /// Rolls back `sub` from an outbound peer counter (e.g. when a speculative send fails).
    #[inline]
    pub fn rollback_peer(&mut self, metric: WtFcMetric, sub: u64) {
        let cur = self.slot_mut(false, metric).0;
        *cur = cur.saturating_sub(sub);
    }
    #[inline(always)]
    const fn peer_slot(&self, metric: WtFcMetric) -> Option<(u64, u64)> {
        let (enforced, cur, max) = match metric {
            WtFcMetric::Data => (self.is_peer_data_enforced(), self.peer_data_sent, self.peer_max_data),
            WtFcMetric::Bidi => (self.is_peer_streams_bidi_enforced(), self.peer_streams_bidi_sent, self.peer_max_streams_bidi),
            WtFcMetric::Uni => (self.is_peer_streams_uni_enforced(), self.peer_streams_uni_sent, self.peer_max_streams_uni),
        };
        if enforced {
            Some((cur, max))
        } else {
            None
        }
    }
    /// Returns remaining outbound credit for `metric`, or `None` if not enforced.
    #[inline]
    pub const fn peer_available(&self, metric: WtFcMetric) -> Option<u64> {
        let Some((cur, max)) = self.peer_slot(metric) else {
            return None;
        };
        Some(max.saturating_sub(cur))
    }
    /// Returns the peer's advertised limit for `metric`, or `None` if not enforced.
    #[inline]
    pub const fn peer_limit(&self, metric: WtFcMetric) -> Option<u64> {
        let Some((_, max)) = self.peer_slot(metric) else {
            return None;
        };
        Some(max)
    }
}
