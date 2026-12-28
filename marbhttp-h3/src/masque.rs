//! RFC 9298 (CONNECT-UDP) and RFC 9484 (CONNECT-IP) MASQUE datagram codecs,
//! bounded zero-copy IP-proxying capsule codecs, and URI-template request helpers.
//!
//! ```
//! use marbhttp_h3::masque::{decode_h3_masque_datagram, encode_h3_masque_datagram, expand_connect_udp_template, MASQUE_CONTEXT_ID_ZERO};
//! let path = expand_connect_udp_template("/.well-known/masque/udp/{target_host}/{target_port}/", "192.0.2.1", 443).unwrap();
//! assert_eq!(path, "/.well-known/masque/udp/192.0.2.1/443/");
//! let mut wire = Vec::new();
//! encode_h3_masque_datagram(0, MASQUE_CONTEXT_ID_ZERO, b"ping", &mut wire).unwrap();
//! assert_eq!(decode_h3_masque_datagram(&wire).unwrap(), (0, 0, b"ping".as_slice()));
//! ```

use crate::{
    error::H3Error,
    frame::{decode_h3_datagram, h3_max_datagram_payload_size, Capsule},
    qpack::QpackScratch,
    validate::H3RequestHead,
    varint::{decode_varint, encode_varint_into, varint_len, MAX_VARINT},
    write_atomic,
};
use alloc::string::{String, ToString};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use marbhttp_header_secure::{
    _swar::write_u64_slice,
    binary_http::as_dyn_sink,
    uri::{percent_decode_cow, percent_encode_cow, EncodeSet},
    ByteSink,
};

#[doc = "RFC 9298 §5 / RFC 9484 §6 default MASQUE datagram Context ID (`0x00`)."]
pub const MASQUE_CONTEXT_ID_ZERO: u64 = 0x00;
#[doc = "RFC 9484 §4.7.1 `ADDRESS_ASSIGN` HTTP Capsule type identifier (`0x01`)."]
pub const CAPSULE_TYPE_ADDRESS_ASSIGN: u64 = 0x01;
#[doc = "RFC 9484 §4.7.2 `ADDRESS_REQUEST` HTTP Capsule type identifier (`0x02`)."]
pub const CAPSULE_TYPE_ADDRESS_REQUEST: u64 = 0x02;
#[doc = "RFC 9484 §4.7.3 `ROUTE_ADVERTISEMENT` HTTP Capsule type identifier (`0x03`)."]
pub const CAPSULE_TYPE_ROUTE_ADVERTISEMENT: u64 = 0x03;
#[doc = "Maximum number of address or route entries permitted in a single RFC 9484 IP capsule (`8192`)."]
pub const MAX_MASQUE_IP_ENTRIES: usize = 8192;
#[doc = "RFC 9298 Extended CONNECT `:protocol` token for CONNECT-UDP (`\"connect-udp\"`)."]
pub const PROTOCOL_CONNECT_UDP: &[u8] = b"connect-udp";
#[doc = "RFC 9484 Extended CONNECT `:protocol` token for CONNECT-IP (`\"connect-ip\"`)."]
pub const PROTOCOL_CONNECT_IP: &[u8] = b"connect-ip";
#[doc = "RFC 9297 §3.4 Structured Field header enabling the HTTP Capsule Protocol (`capsule-protocol: ?1`)."]
pub const CAPSULE_PROTOCOL_HEADER: (&[u8], &[u8]) = (b"capsule-protocol", b"?1");

#[doc = "Decodes a single-pass MASQUE datagram payload (`Context ID` VarInt + payload) per RFC 9298 §5 / RFC 9484 §6."]
#[inline]
pub fn decode_masque_datagram(buf: &[u8]) -> Result<(u64, &[u8]), H3Error> {
    let (context_id, n) = decode_varint(buf).map_err(|_| H3Error::FrameError)?;
    Ok((context_id, &buf[n..]))
}
#[doc = "Decodes a MASQUE datagram payload, returning `Ok(Some(payload))` for Context ID `0x00` and `Ok(None)` for unknown non-zero contexts."]
#[inline]
pub fn decode_masque_context_zero(buf: &[u8]) -> Result<Option<&[u8]>, H3Error> {
    let (context_id, payload) = decode_masque_datagram(buf)?;
    Ok((context_id == MASQUE_CONTEXT_ID_ZERO).then_some(payload))
}
#[doc = "Computes the maximum MASQUE datagram payload size in bytes for a given QUIC `DATAGRAM` frame limit, client-initiated bidirectional `stream_id`, and MASQUE `context_id`, accounting for both the HTTP/3 Quarter Stream ID and MASQUE Context ID VarInt headers."]
#[inline]
pub const fn masque_max_datagram_payload_size(max_quic_datagram: usize, stream_id: u64, context_id: u64) -> Option<usize> {
    let Some(h3_max) = h3_max_datagram_payload_size(max_quic_datagram, stream_id) else { return None };
    let Some(ctx_len) = varint_len(context_id) else { return None };
    h3_max.checked_sub(ctx_len)
}
#[inline(never)]
fn encode_masque_datagram_dyn(context_id: u64, payload: &[u8], out: &mut dyn ByteSink) -> Result<usize, H3Error> {
    write_atomic(out, |out| {
        encode_varint_into(context_id, out)?;
        if !payload.is_empty() {
            out.try_extend_from_slice(payload)?;
        }
        Ok(())
    })
}
#[doc = "Encodes a MASQUE datagram payload (`Context ID` VarInt + `payload`) directly into `out` with zero heap allocations."]
#[inline(always)]
pub fn encode_masque_datagram<S: ByteSink + ?Sized>(context_id: u64, payload: &[u8], out: &mut S) -> Result<usize, H3Error> {
    encode_masque_datagram_dyn(context_id, payload, &mut as_dyn_sink(out))
}
#[doc = "Decodes a combined RFC 9297 HTTP/3 Datagram + MASQUE Context ID (`Quarter Stream ID` + `Context ID` + payload). Returns `(client_bidi_stream_id, context_id, payload)`."]
#[inline]
pub fn decode_h3_masque_datagram(buf: &[u8]) -> Result<(u64, u64, &[u8]), H3Error> {
    let (stream_id, rest) = decode_h3_datagram(buf)?;
    let (context_id, payload) = decode_masque_datagram(rest)?;
    Ok((stream_id, context_id, payload))
}
#[inline(never)]
fn encode_h3_masque_datagram_dyn(stream_id: u64, context_id: u64, payload: &[u8], out: &mut dyn ByteSink) -> Result<usize, H3Error> {
    bail_if!((stream_id & 0x03) != 0 || stream_id > MAX_VARINT, H3Error::IdError);
    write_atomic(out, |out| {
        encode_varint_into(stream_id >> 2, out)?;
        encode_varint_into(context_id, out)?;
        if !payload.is_empty() {
            out.try_extend_from_slice(payload)?;
        }
        Ok(())
    })
}
#[doc = "Encodes a combined RFC 9297 HTTP/3 Datagram + MASQUE Context ID (`Quarter Stream ID` + `Context ID` + `payload`) into `out`."]
#[inline(always)]
pub fn encode_h3_masque_datagram<S: ByteSink + ?Sized>(stream_id: u64, context_id: u64, payload: &[u8], out: &mut S) -> Result<usize, H3Error> {
    encode_h3_masque_datagram_dyn(stream_id, context_id, payload, &mut as_dyn_sink(out))
}

/// A single assigned IP prefix entry from an RFC 9484 §4.7.1 `ADDRESS_ASSIGN` capsule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AssignedAddress {
    #[doc = "Request ID correlating with an `ADDRESS_REQUEST` (`0` if unsolicited)."]
    pub request_id: u64,
    #[doc = "Assigned IPv4 or IPv6 network address (all host bits zero)."]
    pub addr: IpAddr,
    #[doc = "Prefix length in bits (`1..=32` for IPv4, `1..=128` for IPv6)."]
    pub prefix_len: u8,
}
/// A single requested IP prefix entry from an RFC 9484 §4.7.2 `ADDRESS_REQUEST` capsule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RequestedAddress {
    #[doc = "Client-chosen request ID (`<= MAX_VARINT`)."]
    pub request_id: u64,
    #[doc = "Requested IPv4 or IPv6 network address (all zeroes when `prefix_len == 0`, host bits zero otherwise)."]
    pub addr: IpAddr,
    #[doc = "Requested prefix length in bits (`0..=32` for IPv4, `0..=128` for IPv6)."]
    pub prefix_len: u8,
}
/// A single inclusive IP address range entry from an RFC 9484 §4.7.3 `ROUTE_ADVERTISEMENT` capsule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpAddressRange {
    #[doc = "Inclusive starting IPv4 or IPv6 address."]
    pub start: IpAddr,
    #[doc = "Inclusive ending IPv4 or IPv6 address (same IP version as `start`, `start <= end`)."]
    pub end: IpAddr,
    #[doc = "IP protocol number (`0` matches all IP protocols)."]
    pub ip_protocol: u8,
}
/// Zero-copy decoded RFC 9484 IP-proxying HTTP Capsule backed by borrowing iterators.
#[derive(Clone, Copy, Debug)]
pub enum IpCapsule<'a> {
    #[doc = "RFC 9484 §4.7.1 `ADDRESS_ASSIGN` (`0x01`)."]
    AddressAssign(AssignedAddressIter<'a>),
    #[doc = "RFC 9484 §4.7.2 `ADDRESS_REQUEST` (`0x02`)."]
    AddressRequest(RequestedAddressIter<'a>),
    #[doc = "RFC 9484 §4.7.3 `ROUTE_ADVERTISEMENT` (`0x03`)."]
    RouteAdvertisement(IpAddressRangeIter<'a>),
}
#[doc = "Zero-allocation borrowing iterator over validated [`AssignedAddress`] entries."]
#[derive(Clone, Copy, Debug)]
pub struct AssignedAddressIter<'a> {
    buf: &'a [u8],
}
#[doc = "Zero-allocation borrowing iterator over validated [`RequestedAddress`] entries."]
#[derive(Clone, Copy, Debug)]
pub struct RequestedAddressIter<'a> {
    buf: &'a [u8],
}
#[doc = "Zero-allocation borrowing iterator over validated [`IpAddressRange`] entries."]
#[derive(Clone, Copy, Debug)]
pub struct IpAddressRangeIter<'a> {
    buf: &'a [u8],
}

#[inline]
const fn ip_to_u128_bits(addr: IpAddr) -> (u128, u8) {
    match addr {
        IpAddr::V4(v4) => (u32::from_be_bytes(v4.octets()) as u128, 32),
        IpAddr::V6(v6) => (u128::from_be_bytes(v6.octets()), 128),
    }
}
#[inline]
const fn has_nonzero_host_bits(ip: u128, bits: u8, prefix_len: u8) -> bool {
    if prefix_len >= bits {
        false
    } else if prefix_len == 0 {
        ip != 0
    } else {
        (ip & ((1u128 << (bits - prefix_len)) - 1)) != 0
    }
}
#[inline]
const fn validate_ip_prefix(addr: IpAddr, prefix_len: u8, allow_zero_prefix: bool) -> Result<(), H3Error> {
    if !allow_zero_prefix && prefix_len == 0 {
        return Err(H3Error::CapsuleError);
    }
    let (ip, bits) = ip_to_u128_bits(addr);
    if prefix_len > bits || has_nonzero_host_bits(ip, bits, prefix_len) {
        Err(H3Error::CapsuleError)
    } else {
        Ok(())
    }
}
#[inline]
fn decode_ip_addr(ver: u8, buf: &[u8]) -> Option<(IpAddr, &[u8])> {
    match ver {
        4 => {
            let (&o, r) = buf.split_first_chunk::<4>()?;
            Some((IpAddr::V4(Ipv4Addr::from(o)), r))
        }
        6 => {
            let (&o, r) = buf.split_first_chunk::<16>()?;
            Some((IpAddr::V6(Ipv6Addr::from(o)), r))
        }
        _ => None,
    }
}
#[inline]
fn decode_addr_entry(buf: &[u8]) -> Option<(u64, IpAddr, u8, &[u8])> {
    let (request_id, n) = decode_varint(buf).ok()?;
    let (&ver, rest) = buf[n..].split_first()?;
    let (addr, rest) = decode_ip_addr(ver, rest)?;
    let (&prefix_len, rest) = rest.split_first()?;
    Some((request_id, addr, prefix_len, rest))
}
#[inline]
fn decode_route_entry(buf: &[u8]) -> Option<(IpAddressRange, &[u8])> {
    let (&ver, rest) = buf.split_first()?;
    let (start, rest) = decode_ip_addr(ver, rest)?;
    let (end, rest) = decode_ip_addr(ver, rest)?;
    let (&ip_protocol, rest) = rest.split_first()?;
    Some((IpAddressRange { start, end, ip_protocol }, rest))
}
#[inline]
fn next_addr_entry(buf: &mut &[u8]) -> Option<(u64, IpAddr, u8)> {
    let (request_id, addr, prefix_len, rest) = decode_addr_entry(buf)?;
    *buf = rest;
    Some((request_id, addr, prefix_len))
}
impl Iterator for AssignedAddressIter<'_> {
    type Item = AssignedAddress;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (request_id, addr, prefix_len) = next_addr_entry(&mut self.buf)?;
        Some(AssignedAddress { request_id, addr, prefix_len })
    }
}
impl Iterator for RequestedAddressIter<'_> {
    type Item = RequestedAddress;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (request_id, addr, prefix_len) = next_addr_entry(&mut self.buf)?;
        Some(RequestedAddress { request_id, addr, prefix_len })
    }
}
impl Iterator for IpAddressRangeIter<'_> {
    type Item = IpAddressRange;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (range, rest) = decode_route_entry(self.buf)?;
        self.buf = rest;
        Some(range)
    }
}
#[inline]
const fn check_route_range(r: IpAddressRange) -> Result<(), H3Error> {
    let ((s, sb), (e, eb)) = (ip_to_u128_bits(r.start), ip_to_u128_bits(r.end));
    if sb != eb || s > e {
        Err(H3Error::CapsuleError)
    } else {
        Ok(())
    }
}
fn validate_entries(mut buf: &[u8], mut step: impl FnMut(&[u8]) -> Result<&[u8], H3Error>) -> Result<(), H3Error> {
    let mut count = 0usize;
    while !buf.is_empty() {
        count += 1;
        bail_if!(count > MAX_MASQUE_IP_ENTRIES, H3Error::CapsuleError);
        buf = step(buf)?;
    }
    Ok(())
}
fn validate_addr_capsule(buf: &[u8], is_request: bool) -> Result<(), H3Error> {
    validate_entries(buf, |b| {
        let (req_id, addr, prefix_len, rest) = decode_addr_entry(b).ok_or(H3Error::CapsuleError)?;
        bail_if!(is_request && req_id == 0, H3Error::CapsuleError);
        validate_ip_prefix(addr, prefix_len, is_request)?;
        Ok(rest)
    })
}
#[doc = "Validates and decodes an RFC 9484 IP-proxying capsule from raw `(capsule_type, value)` in a single zero-allocation pass."]
pub fn decode_ip_capsule_raw(capsule_type: u64, value: &[u8]) -> Result<IpCapsule<'_>, H3Error> {
    match capsule_type {
        CAPSULE_TYPE_ADDRESS_ASSIGN => {
            validate_addr_capsule(value, false)?;
            Ok(IpCapsule::AddressAssign(AssignedAddressIter { buf: value }))
        }
        CAPSULE_TYPE_ADDRESS_REQUEST => {
            validate_addr_capsule(value, true)?;
            Ok(IpCapsule::AddressRequest(RequestedAddressIter { buf: value }))
        }
        CAPSULE_TYPE_ROUTE_ADVERTISEMENT => {
            validate_entries(value, |b| {
                let (r, rest) = decode_route_entry(b).ok_or(H3Error::CapsuleError)?;
                check_route_range(r)?;
                Ok(rest)
            })?;
            Ok(IpCapsule::RouteAdvertisement(IpAddressRangeIter { buf: value }))
        }
        _ => Err(H3Error::CapsuleError),
    }
}
#[doc = "Validates and decodes an RFC 9484 IP-proxying [`IpCapsule`] from a decoded HTTP [`Capsule`]."]
#[inline]
pub fn decode_ip_capsule<'a>(capsule: Capsule<'a>) -> Result<IpCapsule<'a>, H3Error> {
    match capsule {
        Capsule::Unknown { capsule_type, value } => decode_ip_capsule_raw(capsule_type, value),
        _ => Err(H3Error::CapsuleError),
    }
}
#[inline]
fn write_ip_octets(addr: IpAddr, out: &mut dyn ByteSink) -> Result<(), H3Error> {
    match addr {
        IpAddr::V4(v4) => out.try_extend_from_slice(&v4.octets())?,
        IpAddr::V6(v6) => out.try_extend_from_slice(&v6.octets())?,
    }
    Ok(())
}
#[inline(never)]
fn encode_addr_capsule_iter<I: ExactSizeIterator<Item = (u64, IpAddr, u8)> + Clone>(capsule_type: u64, is_request: bool, entries: I, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
    bail_if!(entries.len() > MAX_MASQUE_IP_ENTRIES, H3Error::CapsuleError);
    let mut payload_len = 0u64;
    for (req_id, addr, prefix_len) in entries.clone() {
        bail_if!(is_request && req_id == 0, H3Error::CapsuleError);
        validate_ip_prefix(addr, prefix_len, is_request)?;
        let id_len = varint_len(req_id).ok_or(H3Error::VarIntOverflow)? as u64;
        payload_len = payload_len.checked_add(id_len + 2 + if addr.is_ipv4() { 4 } else { 16 }).ok_or(H3Error::FrameTooLarge)?;
    }
    write_atomic(out, |out| {
        encode_varint_into(capsule_type, out)?;
        encode_varint_into(payload_len, out)?;
        for (req_id, addr, prefix_len) in entries {
            encode_varint_into(req_id, out)?;
            out.try_push(if addr.is_ipv4() { 4 } else { 6 })?;
            write_ip_octets(addr, out)?;
            out.try_push(prefix_len)?;
        }
        Ok(())
    })
}
#[doc = "Validates and encodes an RFC 9484 §4.7.1 `ADDRESS_ASSIGN` (`0x01`) capsule directly into `out`."]
#[inline(always)]
pub fn encode_address_assign<S: ByteSink + ?Sized>(entries: &[AssignedAddress], out: &mut S) -> Result<usize, H3Error> {
    encode_addr_capsule_iter(CAPSULE_TYPE_ADDRESS_ASSIGN, false, entries.iter().map(|e| (e.request_id, e.addr, e.prefix_len)), &mut as_dyn_sink(out))
}
#[doc = "Validates and encodes an RFC 9484 §4.7.2 `ADDRESS_REQUEST` (`0x02`) capsule directly into `out`."]
#[inline(always)]
pub fn encode_address_request<S: ByteSink + ?Sized>(entries: &[RequestedAddress], out: &mut S) -> Result<usize, H3Error> {
    encode_addr_capsule_iter(CAPSULE_TYPE_ADDRESS_REQUEST, true, entries.iter().map(|e| (e.request_id, e.addr, e.prefix_len)), &mut as_dyn_sink(out))
}
#[inline(never)]
fn encode_route_advertisement_dyn(ranges: &[IpAddressRange], out: &mut dyn ByteSink) -> Result<usize, H3Error> {
    bail_if!(ranges.len() > MAX_MASQUE_IP_ENTRIES, H3Error::CapsuleError);
    let mut payload_len = 0u64;
    for &r in ranges {
        check_route_range(r)?;
        payload_len = payload_len.checked_add(if r.start.is_ipv4() { 10 } else { 34 }).ok_or(H3Error::FrameTooLarge)?;
    }
    write_atomic(out, |out| {
        encode_varint_into(CAPSULE_TYPE_ROUTE_ADVERTISEMENT, out)?;
        encode_varint_into(payload_len, out)?;
        for &r in ranges {
            out.try_push(if r.start.is_ipv4() { 4 } else { 6 })?;
            write_ip_octets(r.start, out)?;
            write_ip_octets(r.end, out)?;
            out.try_push(r.ip_protocol)?;
        }
        Ok(())
    })
}
#[doc = "Validates and encodes an RFC 9484 §4.7.3 `ROUTE_ADVERTISEMENT` (`0x03`) capsule directly into `out`."]
#[inline(always)]
pub fn encode_route_advertisement<S: ByteSink + ?Sized>(ranges: &[IpAddressRange], out: &mut S) -> Result<usize, H3Error> {
    encode_route_advertisement_dyn(ranges, &mut as_dyn_sink(out))
}

#[inline]
fn is_dot_token(b: &[u8]) -> Option<usize> {
    if b.first() == Some(&b'.') {
        Some(1)
    } else if b.len() >= 3 && b[0] == b'%' && b[1] == b'2' && matches!(b[2], b'e' | b'E') {
        Some(3)
    } else {
        None
    }
}
#[inline]
fn is_dot_segment(seg: &[u8]) -> bool {
    let Some(n1) = is_dot_token(seg) else { return false };
    n1 == seg.len() || is_dot_token(&seg[n1..]).is_some_and(|n2| n1 + n2 == seg.len())
}
#[doc = "Expands an RFC 9298 §3 CONNECT-UDP URI template (RFC 6570 Level 1) containing `{target_host}` and `{target_port}`.\n\nPercent-encodes `target_host` (including IPv6 `:` characters; surrounding `[...]` brackets if present are stripped before encoding). Rejects empty templates/hosts, port `0`, dot-segment path traversal (`.` / `..` or `%2e` equivalents), unclosed/stray braces, unknown or duplicate variables, or templates missing either required variable."]
pub fn expand_connect_udp_template(template: &str, target_host: &str, target_port: u16) -> Result<String, H3Error> {
    bail_if!(template.is_empty() || target_host.is_empty() || target_port == 0, H3Error::InvalidPseudoHeader);
    let host = target_host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(target_host);
    bail_if!(host.is_empty() || host.contains('[') || host.contains(']') || is_dot_segment(host.as_bytes()), H3Error::InvalidPseudoHeader);
    let (bytes, mut out, mut i, mut saw_host, mut saw_port) = (template.as_bytes(), String::with_capacity(template.len() + host.len() + 8), 0usize, false, false);
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                let start = i + 1;
                let rel_end = bytes[start..].iter().position(|&b| b == b'}').ok_or(H3Error::InvalidPseudoHeader)?;
                match &template[start..start + rel_end] {
                    "target_host" => {
                        bail_if!(saw_host, H3Error::InvalidPseudoHeader);
                        let encoded = percent_encode_cow(host.as_bytes(), EncodeSet::Unreserved);
                        out.push_str(core::str::from_utf8(&encoded).map_err(|_| H3Error::InvalidPseudoHeader)?);
                        saw_host = true;
                    }
                    "target_port" => {
                        bail_if!(saw_port, H3Error::InvalidPseudoHeader);
                        let mut d = [0u8; 5];
                        if let Some(n) = write_u64_slice(target_port as u64, &mut d) {
                            for &c in &d[..n] {
                                out.push(c as char);
                            }
                        }
                        saw_port = true;
                    }
                    _ => return Err(H3Error::InvalidPseudoHeader),
                }
                i = start + rel_end + 1;
            }
            b'}' => return Err(H3Error::InvalidPseudoHeader),
            _ => {
                let next = bytes[i..].iter().position(|&b| b == b'{' || b == b'}').map_or(bytes.len(), |p| i + p);
                out.push_str(&template[i..next]);
                i = next;
            }
        }
    }
    bail_if!(!saw_host || !saw_port || out.split(['?', '#']).next().unwrap_or(&out).as_bytes().split(|&b| b == b'/').any(is_dot_segment), H3Error::InvalidPseudoHeader);
    Ok(out)
}

/// Parsed and validated RFC 9298 §3 `CONNECT-UDP` target (`target_host`, `target_port`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConnectUdpTarget {
    #[doc = "Percent-decoded, validated target host (IPv4 literal, unbracketed IPv6 literal, or DNS `reg-name`)."]
    pub host: String,
    #[doc = "Validated target UDP port (`1..=65535`)."]
    pub port: u16,
}
impl ConnectUdpTarget {
    #[doc = "Returns the parsed [`IpAddr`] if [`Self::host`] is an IPv4 or IPv6 literal, or `None` for a domain name."]
    #[inline]
    pub fn ip(&self) -> Option<IpAddr> {
        self.host.parse::<IpAddr>().ok()
    }
}

struct ParsedConnectUdpTemplate<'a> {
    lit0: &'a str,
    lit1: &'a str,
    lit2: &'a str,
    host_first: bool,
}
fn parse_udp_template(template: &str) -> Result<ParsedConnectUdpTemplate<'_>, H3Error> {
    bail_if!(template.is_empty() || template.as_bytes().iter().any(|&b| b <= 0x20 || b == 0x7f || matches!(b, b'#' | b'\\')), H3Error::InvalidPseudoHeader);
    let (bytes, mut i, mut var_count) = (template.as_bytes(), 0usize, 0u8);
    let (mut lit0_end, mut var1_end, mut lit1_end, mut var2_end) = (0usize, 0usize, 0usize, 0usize);
    let (mut saw_host, mut saw_port, mut host_first) = (false, false, false);
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                let start = i + 1;
                let rel_end = bytes[start..].iter().position(|&b| b == b'}').ok_or(H3Error::InvalidPseudoHeader)?;
                let is_host = match &template[start..start + rel_end] {
                    "target_host" => {
                        bail_if!(saw_host, H3Error::InvalidPseudoHeader);
                        saw_host = true;
                        true
                    }
                    "target_port" => {
                        bail_if!(saw_port, H3Error::InvalidPseudoHeader);
                        saw_port = true;
                        false
                    }
                    _ => return Err(H3Error::InvalidPseudoHeader),
                };
                if var_count == 0 {
                    lit0_end = i;
                    var1_end = start + rel_end + 1;
                    host_first = is_host;
                } else {
                    lit1_end = i;
                    var2_end = start + rel_end + 1;
                }
                var_count += 1;
                i = start + rel_end + 1;
            }
            b'}' => return Err(H3Error::InvalidPseudoHeader),
            _ => i += 1,
        }
    }
    bail_if!(!saw_host || !saw_port || var_count != 2 || var1_end == lit1_end, H3Error::InvalidPseudoHeader);
    Ok(ParsedConnectUdpTemplate { lit0: &template[..lit0_end], lit1: &template[var1_end..lit1_end], lit2: &template[var2_end..], host_first })
}
fn parse_connect_udp_port(raw: &str) -> Result<u16, H3Error> {
    let b = raw.as_bytes();
    bail_if!(b.is_empty() || b.len() > 5 || b[0] == b'0' || !b.iter().all(u8::is_ascii_digit), H3Error::InvalidPseudoHeader);
    let port = raw.parse::<u16>().map_err(|_| H3Error::InvalidPseudoHeader)?;
    bail_if!(port == 0, H3Error::InvalidPseudoHeader);
    Ok(port)
}
fn validate_connect_udp_host(host: &str) -> Result<&str, H3Error> {
    let b = host.as_bytes();
    bail_if!(b.is_empty() || b.len() > 255, H3Error::InvalidPseudoHeader);
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        bail_if!(inner.parse::<Ipv6Addr>().is_err(), H3Error::InvalidPseudoHeader);
        return Ok(inner);
    }
    if host.parse::<Ipv4Addr>().is_ok() || host.parse::<Ipv6Addr>().is_ok() {
        return Ok(host);
    }
    bail_if!(b[0] == b'.' || is_dot_segment(b), H3Error::InvalidPseudoHeader);
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    bail_if!(trimmed.is_empty() || trimmed.ends_with('.'), H3Error::InvalidPseudoHeader);
    let mut last_all_digits = false;
    for label in trimmed.split('.') {
        let lb = label.as_bytes();
        bail_if!(lb.is_empty() || lb.len() > 63 || lb[0] == b'-' || lb[lb.len() - 1] == b'-', H3Error::InvalidPseudoHeader);
        bail_if!(!lb.iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')), H3Error::InvalidPseudoHeader);
        last_all_digits = lb.iter().all(u8::is_ascii_digit);
    }
    bail_if!(last_all_digits, H3Error::InvalidPseudoHeader);
    Ok(host)
}
#[doc = "Server-side RFC 9298 §3 `CONNECT-UDP` URI-template parser extracting and validating `(target_host, target_port)` from `request_target`.\n\nMatches `template` literals strictly, percent-decodes `target_host`, normalizes bracketed IPv6 literals to canonical unbracketed form, and rejects path traversal (`.` / `..` / `%2e`), path/query smuggling delimiters, duplicate or missing template variables, invalid ports (`0`, `> 65535`, leading zeros, non-digits), invalid percent-encoding, and non-IPv4/IPv6/DNS hosts (including `host:port` smuggling)."]
pub fn parse_connect_udp_template(template: &str, request_target: &str) -> Result<ConnectUdpTarget, H3Error> {
    let tpl = parse_udp_template(template)?;
    bail_if!(request_target.is_empty() || request_target.as_bytes().iter().any(|&b| b <= 0x20 || b == 0x7f || matches!(b, b'#' | b'\\')), H3Error::InvalidPseudoHeader);
    bail_if!(request_target.split('?').next().unwrap_or(request_target).as_bytes().split(|&b| b == b'/').any(is_dot_segment), H3Error::InvalidPseudoHeader);
    let rest = request_target.strip_prefix(tpl.lit0).ok_or(H3Error::InvalidPseudoHeader)?;
    let mid = rest.strip_suffix(tpl.lit2).ok_or(H3Error::InvalidPseudoHeader)?;
    let (raw_host, raw_port) = if tpl.host_first {
        let pos = mid.rfind(tpl.lit1).ok_or(H3Error::InvalidPseudoHeader)?;
        (&mid[..pos], &mid[pos + tpl.lit1.len()..])
    } else {
        let pos = mid.find(tpl.lit1).ok_or(H3Error::InvalidPseudoHeader)?;
        (&mid[pos + tpl.lit1.len()..], &mid[..pos])
    };
    bail_if!(raw_host.is_empty() || raw_host.as_bytes().iter().any(|&b| matches!(b, b'/' | b'?' | b'#' | b'&' | b'=' | b'\\')), H3Error::InvalidPseudoHeader);
    let port = parse_connect_udp_port(raw_port)?;
    let decoded = percent_decode_cow(raw_host.as_bytes()).map_err(|_| H3Error::InvalidPseudoHeader)?;
    let host_str = core::str::from_utf8(&decoded).map_err(|_| H3Error::InvalidPseudoHeader)?;
    let norm_host = validate_connect_udp_host(host_str)?;
    Ok(ConnectUdpTarget { host: norm_host.to_string(), port })
}
#[doc = "Server-side RFC 9298 §3 `CONNECT-UDP` request parser validating Extended CONNECT pseudo-headers (`:method = CONNECT`, `:protocol = connect-udp`, `:scheme`, `:authority`, `:path`) and parsing `(target_host, target_port)` against `template`."]
pub fn parse_connect_udp_request(template: &str, head: &H3RequestHead, scratch: &QpackScratch) -> Result<ConnectUdpTarget, H3Error> {
    bail_if!(
        head.method(scratch) != b"CONNECT" || head.protocol(scratch) != Some(PROTOCOL_CONNECT_UDP) || head.scheme(scratch).is_none_or(<[u8]>::is_empty) || head.authority(scratch).is_none_or(<[u8]>::is_empty),
        H3Error::InvalidPseudoHeader
    );
    let path = head.path(scratch).ok_or(H3Error::InvalidPseudoHeader)?;
    let path_str = core::str::from_utf8(path).map_err(|_| H3Error::InvalidPseudoHeader)?;
    parse_connect_udp_template(template, path_str)
}
#[doc = "Builds RFC 9298 Extended CONNECT request headers for `connect-udp` with `capsule-protocol: ?1`."]
#[inline]
pub const fn connect_udp_request_headers<'a>(authority: &'a [u8], path: &'a [u8]) -> [(&'a [u8], &'a [u8]); 6] {
    [(b":method", b"CONNECT"), (b":protocol", PROTOCOL_CONNECT_UDP), (b":scheme", b"https"), (b":authority", authority), (b":path", path), CAPSULE_PROTOCOL_HEADER]
}
#[doc = "Builds RFC 9484 Extended CONNECT request headers for `connect-ip` with `capsule-protocol: ?1`."]
#[inline]
pub const fn connect_ip_request_headers<'a>(authority: &'a [u8], path: &'a [u8]) -> [(&'a [u8], &'a [u8]); 6] {
    [(b":method", b"CONNECT"), (b":protocol", PROTOCOL_CONNECT_IP), (b":scheme", b"https"), (b":authority", authority), (b":path", path), CAPSULE_PROTOCOL_HEADER]
}
#[doc = "Builds RFC 9297/9298/9484 `200` Extended CONNECT response headers with `capsule-protocol: ?1`."]
#[inline]
pub const fn masque_response_headers() -> [(&'static [u8], &'static [u8]); 2] {
    [(b":status", b"200"), CAPSULE_PROTOCOL_HEADER]
}
