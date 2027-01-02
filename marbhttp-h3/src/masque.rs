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
use alloc::{borrow::Cow, string::String, vec::Vec};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use marbhttp_header_secure::{
    binary_http::{as_dyn_sink, IntSet},
    sfv::{self, BareItem},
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
#[doc = "Lowercase HTTP/3 header name for RFC 9209 `Proxy-Status` (`\"proxy-status\"`)."]
pub const PROXY_STATUS_HEADER: &[u8] = b"proxy-status";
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
/// Computes the maximum MASQUE datagram payload size in bytes for a given QUIC `DATAGRAM` frame limit, client-initiated bidirectional `stream_id`, and MASQUE `context_id`, accounting for both the HTTP/3 Quarter Stream
/// ID and MASQUE Context ID VarInt headers.
#[inline]
pub const fn masque_max_datagram_payload_size(max_quic_datagram: usize, stream_id: u64, context_id: u64) -> Option<usize> {
    let Some(h3_max) = h3_max_datagram_payload_size(max_quic_datagram, stream_id) else { return None };
    let Some(ctx_len) = varint_len(context_id) else { return None };
    h3_max.checked_sub(ctx_len)
}
#[inline(always)]
fn encode_masque_datagram_inner<S: ByteSink + ?Sized>(stream_id: Option<u64>, context_id: u64, payload: &[u8], out: &mut S) -> Result<usize, H3Error> {
    if let Some(sid) = stream_id
        && (sid & 0x03) == 0
        && sid < 256
        && context_id < 64
        && let Some(dst) = out.try_claim_slice(2 + payload.len())
    {
        dst[0] = (sid >> 2) as u8;
        dst[1] = context_id as u8;
        dst[2..].copy_from_slice(payload);
        return Ok(2 + payload.len());
    }
    let mut hdr = [0u8; 16];
    let hlen = if let Some(sid) = stream_id {
        bail_if!((sid & 0x03) != 0 || sid > MAX_VARINT, H3Error::IdError);
        let n = crate::varint::encode_varint(sid >> 2, &mut hdr)?;
        n + crate::varint::encode_varint(context_id, &mut hdr[n..])?
    } else if context_id < 64 {
        hdr[0] = context_id as u8;
        1
    } else {
        crate::varint::encode_varint(context_id, &mut hdr)?
    };
    let total = hlen.checked_add(payload.len()).ok_or(H3Error::FrameTooLarge)?;
    if let Some(dst) = out.try_claim_slice(total) {
        dst[..hlen].copy_from_slice(&hdr[..hlen]);
        dst[hlen..].copy_from_slice(payload);
        return Ok(total);
    }
    write_atomic(out, |out| {
        out.try_extend_from_slice(&hdr[..hlen])?;
        out.try_extend_from_slice(payload)?;
        Ok(())
    })
}
#[doc = "Encodes a MASQUE datagram payload (`Context ID` VarInt + `payload`) directly into `out` with zero heap allocations."]
#[inline(always)]
pub fn encode_masque_datagram<S: ByteSink + ?Sized>(context_id: u64, payload: &[u8], out: &mut S) -> Result<usize, H3Error> {
    encode_masque_datagram_inner(None, context_id, payload, out)
}
#[doc = "Decodes a combined RFC 9297 HTTP/3 Datagram + MASQUE Context ID (`Quarter Stream ID` + `Context ID` + payload). Returns `(client_bidi_stream_id, context_id, payload)`."]
#[inline(always)]
pub fn decode_h3_masque_datagram(buf: &[u8]) -> Result<(u64, u64, &[u8]), H3Error> {
    if let Some((&[q, c], rest)) = buf.split_first_chunk::<2>()
        && (q | c) < 0x40
    {
        return Ok(((q as u64) << 2, c as u64, rest));
    }
    let (stream_id, rest) = decode_h3_datagram(buf)?;
    let (context_id, payload) = decode_masque_datagram(rest)?;
    Ok((stream_id, context_id, payload))
}
#[doc = "Encodes a combined RFC 9297 HTTP/3 Datagram + MASQUE Context ID (`Quarter Stream ID` + `Context ID` + `payload`) into `out`."]
#[inline(always)]
pub fn encode_h3_masque_datagram<S: ByteSink + ?Sized>(stream_id: u64, context_id: u64, payload: &[u8], out: &mut S) -> Result<usize, H3Error> {
    encode_masque_datagram_inner(Some(stream_id), context_id, payload, out)
}
pub use marbhttp_header_secure::masque_ip::{
    build_icmpv4_dest_unreachable, build_icmpv4_error, build_icmpv4_fragmentation_needed, build_icmpv4_time_exceeded, build_icmpv6_dest_unreachable, build_icmpv6_error, build_icmpv6_packet_too_big,
    build_icmpv6_time_exceeded, decrement_ip_ttl, icmpv6_checksum, ipv4_checksum, parse_icmp_error_packet, validate_ip_packet, validate_tunneled_icmp_error, AssignedAddress, ConnectIpTarget, ConnectUdpTarget,
    IcmpErrorInfo, Icmpv4Error, Icmpv6Error, IpAddressRange, IpPacketError, IpPacketInfo, ICMPV4_CODE_FRAGMENTATION_NEEDED, ICMPV4_MAX_PACKET_LEN, ICMPV4_TYPE_DEST_UNREACHABLE, ICMPV4_TYPE_TIME_EXCEEDED,
    ICMPV6_MAX_PACKET_LEN, ICMPV6_TYPE_DEST_UNREACHABLE, ICMPV6_TYPE_PACKET_TOO_BIG, ICMPV6_TYPE_TIME_EXCEEDED, IP_PROTOCOL_ICMPV4, IP_PROTOCOL_ICMPV6,
};
/// A single requested IP prefix entry from an RFC 9484 §4.7.2 `ADDRESS_REQUEST` capsule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RequestedAddress {
    /// Client-chosen request ID (`<= MAX_VARINT`).
    pub request_id: u64,
    /// Requested IPv4 or IPv6 network address (all zeroes when `prefix_len == 0`, host bits zero otherwise).
    pub addr: IpAddr,
    /// Requested prefix length in bits (`0..=32` for IPv4, `0..=128` for IPv6).
    pub prefix_len: u8,
}
/// Zero-copy decoded RFC 9484 IP-proxying HTTP Capsule backed by borrowing iterators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpCapsule<'a> {
    /// RFC 9484 §4.7.1 `ADDRESS_ASSIGN` (`0x01`).
    AddressAssign(AssignedAddressIter<'a>),
    /// RFC 9484 §4.7.2 `ADDRESS_REQUEST` (`0x02`).
    AddressRequest(RequestedAddressIter<'a>),
    /// RFC 9484 §4.7.3 `ROUTE_ADVERTISEMENT` (`0x03`).
    RouteAdvertisement(IpAddressRangeIter<'a>),
}
macro_rules! define_ip_iters {
    ($($iter:ident, $item:ident, $doc:literal => $next:expr;)*) => {$(
        #[doc = $doc] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct $iter<'a> { buf: &'a [u8] }
        impl Iterator for $iter<'_> { type Item = $item; #[inline] fn next(&mut self) -> Option<Self::Item> { ($next)(&mut self.buf) } }
    )*};
}
define_ip_iters! {
    AssignedAddressIter, AssignedAddress, "Zero-allocation borrowing iterator over validated [`AssignedAddress`] entries."
        => |b: &mut &[u8]| next_addr_entry(b).map(|(request_id, addr, prefix_len)| AssignedAddress { request_id, addr, prefix_len });
    RequestedAddressIter, RequestedAddress, "Zero-allocation borrowing iterator over validated [`RequestedAddress`] entries."
        => |b: &mut &[u8]| next_addr_entry(b).map(|(request_id, addr, prefix_len)| RequestedAddress { request_id, addr, prefix_len });
    IpAddressRangeIter, IpAddressRange, "Zero-allocation borrowing iterator over validated [`IpAddressRange`] entries." => |b: &mut &[u8]| { let (range, rest) = decode_route_entry(b)?; *b = rest; Some(range) };
}
const fn validate_ip_prefix(addr: IpAddr, prefix_len: u8, allow_zero_prefix: bool) -> Result<(), H3Error> {
    bail_if!(!marbhttp_header_secure::masque_ip::is_valid_ip_prefix(addr, prefix_len, allow_zero_prefix), H3Error::CapsuleError);
    Ok(())
}
fn decode_ip_addr(ver: u8, buf: &[u8]) -> Option<(IpAddr, &[u8])> {
    match ver {
        4 => buf.split_first_chunk::<4>().map(|(&o, r)| (IpAddr::V4(Ipv4Addr::from(o)), r)),
        6 => buf.split_first_chunk::<16>().map(|(&o, r)| (IpAddr::V6(Ipv6Addr::from(o)), r)),
        _ => None,
    }
}
fn decode_addr_entry(buf: &[u8]) -> Option<(u64, IpAddr, u8, &[u8])> {
    let (request_id, n) = decode_varint(buf).ok()?;
    let (&ver, rest) = buf[n..].split_first()?;
    let (addr, rest) = decode_ip_addr(ver, rest)?;
    let (&prefix_len, rest) = rest.split_first()?;
    Some((request_id, addr, prefix_len, rest))
}
fn decode_route_entry(buf: &[u8]) -> Option<(IpAddressRange, &[u8])> {
    let (&ver, rest) = buf.split_first()?;
    let (start, rest) = decode_ip_addr(ver, rest)?;
    let (end, rest) = decode_ip_addr(ver, rest)?;
    let (&ip_protocol, rest) = rest.split_first()?;
    Some((IpAddressRange { start, end, ip_protocol }, rest))
}
fn next_addr_entry(buf: &mut &[u8]) -> Option<(u64, IpAddr, u8)> {
    let (request_id, addr, prefix_len, rest) = decode_addr_entry(buf)?;
    *buf = rest;
    Some((request_id, addr, prefix_len))
}
const fn check_route_range(r: IpAddressRange) -> Result<(), H3Error> {
    let ((s, sb), (e, eb)) = (marbhttp_header_secure::masque_ip::ip_addr_to_u128_bits(r.start), marbhttp_header_secure::masque_ip::ip_addr_to_u128_bits(r.end));
    bail_if!(sb != eb || s > e, H3Error::CapsuleError);
    Ok(())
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
        CAPSULE_TYPE_ADDRESS_ASSIGN | CAPSULE_TYPE_ADDRESS_REQUEST => {
            let is_req = capsule_type == CAPSULE_TYPE_ADDRESS_REQUEST;
            validate_addr_capsule(value, is_req)?;
            Ok(if is_req { IpCapsule::AddressRequest(RequestedAddressIter { buf: value }) } else { IpCapsule::AddressAssign(AssignedAddressIter { buf: value }) })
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
/// Validates and decodes an RFC 9484 IP-proxying [`IpCapsule`] from a decoded HTTP [`Capsule`].
#[inline]
pub fn decode_ip_capsule<'a>(capsule: Capsule<'a>) -> Result<IpCapsule<'a>, H3Error> {
    let Capsule::Unknown { capsule_type, value } = capsule else { return Err(H3Error::CapsuleError) };
    decode_ip_capsule_raw(capsule_type, value)
}
fn write_ip_octets(addr: IpAddr, out: &mut dyn ByteSink) -> Result<(), H3Error> {
    match addr {
        IpAddr::V4(v4) => out.try_extend_from_slice(&v4.octets())?,
        IpAddr::V6(v6) => out.try_extend_from_slice(&v6.octets())?,
    }
    Ok(())
}
fn write_ip_capsule_frame(capsule_type: u64, payload_len: u64, out: &mut dyn ByteSink, body: impl FnOnce(&mut dyn ByteSink) -> Result<(), H3Error>) -> Result<usize, H3Error> {
    write_atomic(out, |out| {
        encode_varint_into(capsule_type, out)?;
        encode_varint_into(payload_len, out)?;
        body(out)
    })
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
    write_ip_capsule_frame(capsule_type, payload_len, out, |out| {
        for (req_id, addr, prefix_len) in entries {
            encode_varint_into(req_id, out)?;
            out.try_push(if addr.is_ipv4() { 4 } else { 6 })?;
            write_ip_octets(addr, out)?;
            out.try_push(prefix_len)?;
        }
        Ok(())
    })
}
#[inline(never)]
fn encode_route_advertisement_dyn(ranges: &[IpAddressRange], out: &mut dyn ByteSink) -> Result<usize, H3Error> {
    bail_if!(ranges.len() > MAX_MASQUE_IP_ENTRIES, H3Error::CapsuleError);
    let mut payload_len = 0u64;
    for &r in ranges {
        check_route_range(r)?;
        payload_len = payload_len.checked_add(if r.start.is_ipv4() { 10 } else { 34 }).ok_or(H3Error::FrameTooLarge)?;
    }
    write_ip_capsule_frame(CAPSULE_TYPE_ROUTE_ADVERTISEMENT, payload_len, out, |out| {
        for &r in ranges {
            out.try_push(if r.start.is_ipv4() { 4 } else { 6 })?;
            write_ip_octets(r.start, out)?;
            write_ip_octets(r.end, out)?;
            out.try_push(r.ip_protocol)?;
        }
        Ok(())
    })
}
fn validate_connect_path<'a>(head: &H3RequestHead, scratch: &'a QpackScratch, proto: &[u8]) -> Result<&'a str, H3Error> {
    bail_if!(
        head.method(scratch) != b"CONNECT" || head.protocol(scratch) != Some(proto) || head.scheme(scratch).is_none_or(<[u8]>::is_empty) || head.authority(scratch).is_none_or(<[u8]>::is_empty),
        H3Error::InvalidPseudoHeader
    );
    let path = head.path(scratch).ok_or(H3Error::InvalidPseudoHeader)?;
    core::str::from_utf8(path).map_err(|_| H3Error::InvalidPseudoHeader)
}
macro_rules! masque_wrap {
    ($($doc:literal => $fn:ident $(<$g:ident: ByteSink + ?Sized>)? ($($a:ident: $ty:ty),*) -> $ret:ty = $body:expr;)*) => {$(
        #[doc = $doc] #[inline] pub fn $fn $(<$g: ByteSink + ?Sized>)? ($($a: $ty),*) -> $ret { $body }
    )*};
}
masque_wrap! {
    "Validates and encodes an RFC 9484 §4.7.1 `ADDRESS_ASSIGN` (`0x01`) capsule directly into `out`."
        => encode_address_assign<S: ByteSink + ?Sized>(entries: &[AssignedAddress], out: &mut S) -> Result<usize, H3Error>
        = encode_addr_capsule_iter(CAPSULE_TYPE_ADDRESS_ASSIGN, false, entries.iter().map(|e| (e.request_id, e.addr, e.prefix_len)), &mut as_dyn_sink(out));
    "Validates and encodes an RFC 9484 §4.7.2 `ADDRESS_REQUEST` (`0x02`) capsule directly into `out`."
        => encode_address_request<S: ByteSink + ?Sized>(entries: &[RequestedAddress], out: &mut S) -> Result<usize, H3Error>
        = encode_addr_capsule_iter(CAPSULE_TYPE_ADDRESS_REQUEST, true, entries.iter().map(|e| (e.request_id, e.addr, e.prefix_len)), &mut as_dyn_sink(out));
    "Validates and encodes an RFC 9484 §4.7.3 `ROUTE_ADVERTISEMENT` (`0x03`) capsule directly into `out`."
        => encode_route_advertisement<S: ByteSink + ?Sized>(ranges: &[IpAddressRange], out: &mut S) -> Result<usize, H3Error>
        = encode_route_advertisement_dyn(ranges, &mut as_dyn_sink(out));
    "Expands an RFC 9298 §3 CONNECT-UDP URI template (RFC 6570 Level 1) containing `{target_host}` and `{target_port}`."
        => expand_connect_udp_template(template: &str, target_host: &str, target_port: u16) -> Result<String, H3Error>
        = marbhttp_header_secure::masque_ip::expand_connect_udp_template(template, target_host, target_port).map_err(|_| H3Error::InvalidPseudoHeader);
    "Server-side RFC 9298 §3 `CONNECT-UDP` URI-template parser extracting and validating `(target_host, target_port)` from `request_target`."
        => parse_connect_udp_template(template: &str, request_target: &str) -> Result<ConnectUdpTarget, H3Error>
        = marbhttp_header_secure::masque_ip::parse_connect_udp_template(template, request_target).map_err(|_| H3Error::InvalidPseudoHeader);
    "Server-side RFC 9298 §3 `CONNECT-UDP` request parser validating Extended CONNECT pseudo-headers and parsing `(target_host, target_port)` against `template`."
        => parse_connect_udp_request(template: &str, head: &H3RequestHead, scratch: &QpackScratch) -> Result<ConnectUdpTarget, H3Error>
        = parse_connect_udp_template(template, validate_connect_path(head, scratch, PROTOCOL_CONNECT_UDP)?);
    "Expands an RFC 9484 §3 CONNECT-IP URI template (RFC 6570 Level 1) supporting static paths, `{target}`, and `{ipproto}`."
        => expand_connect_ip_template(template: &str, target: Option<&str>, ip_protocol: Option<u8>) -> Result<String, H3Error>
        = marbhttp_header_secure::masque_ip::expand_connect_ip_template(template, target, ip_protocol).map_err(|_| H3Error::InvalidPseudoHeader);
    "Server-side RFC 9484 §3 `CONNECT-IP` URI-template parser extracting and validating `ConnectIpTarget` from `request_target`."
        => parse_connect_ip_template(template: &str, request_target: &str) -> Result<ConnectIpTarget, H3Error>
        = marbhttp_header_secure::masque_ip::parse_connect_ip_template(template, request_target).map_err(|_| H3Error::InvalidPseudoHeader);
    "Transactionally encodes a single RFC 9209 `Proxy-Status` entry into `out`, returning the number of bytes written."
        => encode_proxy_status_entry<S: ByteSink + ?Sized>(entry: &ProxyStatusEntry<'_>, out: &mut S) -> Result<usize, H3Error>
        = marbhttp_header_secure::proxy_status::encode_proxy_status_entry(entry, out).map_err(map_proxy_status_err);
    "Transactionally encodes an RFC 9209 `Proxy-Status` Structured Field List (`1..=64` entries) into `out`."
        => encode_proxy_status<S: ByteSink + ?Sized>(entries: &[ProxyStatusEntry<'_>], out: &mut S) -> Result<usize, H3Error>
        = marbhttp_header_secure::proxy_status::encode_proxy_status(entries, out).map_err(map_proxy_status_err);
    "Parses an RFC 9209 `Proxy-Status` Structured Field List in a single pass."
        => parse_proxy_status(header_value: &[u8]) -> Result<Vec<ProxyStatusEntry<'_>>, H3Error>
        = match parse_proxy_status_fast(header_value) { Some(v) => Ok(v), None => parse_proxy_status_slow(header_value) };
    "Transactionally encodes `entry` into `out` as an RFC 9209 `Proxy-Status` header value and returns `(recommended_status_bytes, bytes_written)` for constructing a MASQUE error response."
        => encode_masque_error_response<S: ByteSink + ?Sized>(entry: &ProxyStatusEntry<'_>, out: &mut S) -> Result<(&'static [u8], usize), H3Error>
        = Ok((entry.recommended_status_bytes(), encode_proxy_status_entry(entry, out)?));
}
/// Builds RFC 9298 Extended CONNECT request headers for `connect-udp` with `capsule-protocol: ?1`.
#[inline]
pub const fn connect_udp_request_headers<'a>(authority: &'a [u8], path: &'a [u8]) -> [(&'a [u8], &'a [u8]); 6] {
    [(b":method", b"CONNECT"), (b":protocol", PROTOCOL_CONNECT_UDP), (b":scheme", b"https"), (b":authority", authority), (b":path", path), CAPSULE_PROTOCOL_HEADER]
}
/// Builds RFC 9484 Extended CONNECT request headers for `connect-ip` with `capsule-protocol: ?1`.
#[inline]
pub const fn connect_ip_request_headers<'a>(authority: &'a [u8], path: &'a [u8]) -> [(&'a [u8], &'a [u8]); 6] {
    [(b":method", b"CONNECT"), (b":protocol", PROTOCOL_CONNECT_IP), (b":scheme", b"https"), (b":authority", authority), (b":path", path), CAPSULE_PROTOCOL_HEADER]
}
#[doc = "Builds RFC 9297/9298/9484 `200` Extended CONNECT response headers with `capsule-protocol: ?1`."]
#[inline]
pub const fn masque_response_headers() -> [(&'static [u8], &'static [u8]); 2] {
    [(b":status", b"200"), CAPSULE_PROTOCOL_HEADER]
}
/// Server-side RFC 9484 §3 `CONNECT-IP` request parser validating Extended CONNECT pseudo-headers (`:method = CONNECT`, `:protocol = connect-ip`, `:scheme`, `:authority`, `:path`), RFC 9297 §3.4 `capsule-protocol:
/// ?1`, and URI template matching.
pub fn parse_connect_ip_request(template: &str, head: &H3RequestHead, scratch: &QpackScratch) -> Result<ConnectIpTarget, H3Error> {
    let path_str = validate_connect_path(head, scratch, PROTOCOL_CONNECT_IP)?;
    let buf = scratch.buffer();
    let mut saw_capsule_true = false;
    for hdr in head.regular_headers(scratch) {
        if hdr.name.as_slice(buf) == b"capsule-protocol" {
            bail_if!(saw_capsule_true, H3Error::InvalidPseudoHeader);
            let item = sfv::parse_item(hdr.value.as_slice(buf)).map_err(|_| H3Error::InvalidPseudoHeader)?;
            bail_if!(!matches!(item.bare, BareItem::Boolean(true)), H3Error::InvalidPseudoHeader);
            saw_capsule_true = true;
        }
    }
    bail_if!(!saw_capsule_true, H3Error::InvalidPseudoHeader);
    parse_connect_ip_template(template, path_str)
}
pub use marbhttp_header_secure::proxy_status::{ProxyErrorType, ProxyId, ProxyStatusEntry, MAX_PROXY_STATUS_ENTRIES, MAX_PROXY_STATUS_HEADER_LEN, MAX_PROXY_STATUS_PARAMS, MAX_PROXY_STATUS_PARAM_LEN};
const fn map_proxy_status_err(err: marbhttp_header_secure::proxy_status::ProxyStatusError) -> H3Error {
    if matches!(err, marbhttp_header_secure::proxy_status::ProxyStatusError::BufferTooSmall) {
        H3Error::BufferTooSmall
    } else {
        H3Error::InvalidHeaderValue
    }
}
const PS_TOK: u8 = 1;
const PS_TOK_START: u8 = 2;
const PS_QSTR: u8 = 4;
const PS_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        let mut f = 0u8;
        if b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~' | b':' | b'/') {
            f |= PS_TOK;
        }
        if b.is_ascii_alphabetic() || b == b'*' {
            f |= PS_TOK_START;
        }
        if b >= 0x20 && b <= 0x7e && b != b'"' && b != b'\\' {
            f |= PS_QSTR;
        }
        t[i] = f;
        i += 1;
    }
    t
};
#[inline(always)]
fn ps_scan_tok(b: &[u8]) -> usize {
    let Some((&first, tail)) = b.split_first() else { return 0 };
    ret_if!((PS_LUT[first as usize] & PS_TOK_START) == 0, 0);
    let mut n = 1;
    for &c in tail {
        if (PS_LUT[c as usize] & PS_TOK) == 0 {
            break;
        }
        n += 1;
    }
    n
}
#[inline(always)]
const fn swar_bad_qstr(w: u64) -> u64 {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let non_ascii_or_del = (w | w.wrapping_add(LO)) & HI;
    let below_sp = w.wrapping_sub(0x2020_2020_2020_2020) & HI;
    let q = w ^ 0x2222_2222_2222_2222;
    let has_q = q.wrapping_sub(LO) & !q & HI;
    let bs = w ^ 0x5c5c_5c5c_5c5c_5c5c;
    let has_bs = bs.wrapping_sub(LO) & !bs & HI;
    non_ascii_or_del | below_sp | has_q | has_bs
}
#[inline(always)]
fn ps_scan_qstr_end(b: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    let (chunks, rem) = b.as_chunks::<8>();
    for chunk in chunks {
        let bad = swar_bad_qstr(u64::from_ne_bytes(*chunk));
        if bad != 0 {
            let off = (bad.trailing_zeros() >> 3) as usize;
            return (chunk[off] == b'"').then_some(i + off);
        }
        i += 8;
    }
    for &c in rem {
        ret_if!((PS_LUT[c as usize] & PS_QSTR) == 0, (c == b'"').then_some(i));
        i += 1;
    }
    None
}
#[cold]
#[inline(never)]
fn ps_scan_qstr_cold(b: &[u8]) -> Option<usize> {
    ps_scan_qstr_end(b)
}
#[cold]
#[inline(never)]
fn ps_scan_tok_cold(b: &[u8]) -> usize {
    ps_scan_tok(b)
}
#[inline(always)]
fn parse_proxy_status_fast(header_value: &[u8]) -> Option<Vec<ProxyStatusEntry<'_>>> {
    ret_if!(header_value.len() > MAX_PROXY_STATUS_PARAM_LEN, None);
    let s = core::str::from_utf8(header_value).ok()?;
    let b = s.as_bytes();
    let len = b.len();
    let mut i = 0usize;
    while i < len && (b[i] == b' ' || b[i] == b'\t') {
        i += 1;
    }
    ret_if!(i >= len, None);
    let mut out = Vec::with_capacity(if len <= 64 { 1 } else { 2 });
    loop {
        ret_if!(out.len() >= MAX_PROXY_STATUS_ENTRIES, None);
        let proxy = if b[i] == b'"' {
            let k = ps_scan_qstr_cold(&b[i + 1..])?;
            let val = &s[i + 1..i + 1 + k];
            i += k + 2;
            ProxyId::String(Cow::Borrowed(val))
        } else {
            let n = ps_scan_tok(&b[i..]);
            ret_if!(n == 0, None);
            let val = &s[i..i + n];
            i += n;
            ProxyId::Token(Cow::Borrowed(val))
        };
        out.push(ProxyStatusEntry { proxy, error: None, next_hop: None, next_protocol: None, received_status: None, details: None, rcode: None });
        let entry = out.last_mut()?;
        let mut params = 0usize;
        while i < len && b[i] == b';' {
            i += 1;
            while i < len && b[i] == b' ' {
                i += 1;
            }
            params += 1;
            ret_if!(params > MAX_PROXY_STATUS_PARAMS || i >= len, None);
            let rest = &b[i..];
            let qslot: Option<&mut Option<Cow<'_, str>>> = match rest[0] {
                b'e' if let Some(val) = rest.strip_prefix(b"error=") => {
                    let n = ps_scan_tok(val);
                    ret_if!(n == 0, None);
                    entry.error = ProxyErrorType::from_token(&val[..n]);
                    i += 6 + n;
                    None
                }
                b'd' if rest.starts_with(b"details=") => {
                    i += 8;
                    Some(&mut entry.details)
                }
                b'r' if rest.starts_with(b"rcode=") => {
                    i += 6;
                    Some(&mut entry.rcode)
                }
                b'r' if let Some(val) = rest.strip_prefix(b"received-status=") => {
                    let &[d0, d1, d2] = val.first_chunk::<3>()?;
                    ret_if!(!matches!(d0, b'1'..=b'9') || !d1.is_ascii_digit() || !d2.is_ascii_digit() || matches!(val.get(3), Some(b'0'..=b'9' | b'.')), None);
                    entry.received_status = Some(((d0 - b'0') as u16) * 100 + ((d1 - b'0') as u16) * 10 + ((d2 - b'0') as u16));
                    i += 19;
                    None
                }
                b'n' if let Some(val) = rest.strip_prefix(b"next-protocol=") => {
                    let n = ps_scan_tok(val);
                    ret_if!(n == 0, None);
                    entry.next_protocol = Some(Cow::Borrowed(&val[..n]));
                    i += 14 + n;
                    None
                }
                b'n' if let Some(val) = rest.strip_prefix(b"next-hop=") => {
                    i += 9;
                    if val.first() == Some(&b'"') {
                        let k = ps_scan_qstr_cold(&val[1..])?;
                        entry.next_hop = Some(Cow::Borrowed(&s[i + 1..i + 1 + k]));
                        i += k + 2;
                    } else {
                        let n = ps_scan_tok_cold(val);
                        ret_if!(n == 0, None);
                        entry.next_hop = Some(Cow::Borrowed(&s[i..i + n]));
                        i += n;
                    }
                    None
                }
                _ => return None,
            };
            if let Some(slot) = qslot {
                ret_if!(b.get(i) != Some(&b'"'), None);
                let k = ps_scan_qstr_end(&b[i + 1..])?;
                *slot = Some(Cow::Borrowed(&s[i + 1..i + 1 + k]));
                i += k + 2;
            }
        }
        ret_if!(i >= len, Some(out));
        if b[i] != b',' {
            while i < len && (b[i] == b' ' || b[i] == b'\t') {
                i += 1;
            }
            ret_if!(i >= len, Some(out));
            ret_if!(b[i] != b',', None);
        }
        i += 1;
        while i < len && (b[i] == b' ' || b[i] == b'\t') {
            i += 1;
        }
        ret_if!(i >= len, None);
    }
}
#[cold]
#[inline(never)]
fn parse_proxy_status_slow(header_value: &[u8]) -> Result<Vec<ProxyStatusEntry<'_>>, H3Error> {
    marbhttp_header_secure::proxy_status::parse_proxy_status(header_value).map_err(map_proxy_status_err)
}
/// Builds RFC 9209 MASQUE error response headers pairing the recommended HTTP `:status` for `error` with a pre-encoded `proxy-status` header value.
#[inline]
pub const fn masque_error_response_headers(error: ProxyErrorType, encoded_proxy_status: &[u8]) -> [(&[u8], &[u8]); 2] {
    [(b":status", error.recommended_status_bytes()), (PROXY_STATUS_HEADER, encoded_proxy_status)]
}
fn collect_bounded<T>(iter: impl Iterator<Item = T>, max: usize) -> Result<Vec<T>, H3Error> {
    let mut out = Vec::new();
    for item in iter {
        bail_if!(out.len() >= max, H3Error::CapsuleError);
        out.push(item);
    }
    Ok(out)
}
fn merge_u32_intervals(v: &mut Vec<(u32, u32)>) {
    ret_if!(v.len() < 2);
    v.sort_unstable();
    let mut w = 0usize;
    for r in 1..v.len() {
        let (s, e) = v[r];
        if s <= v[w].1.saturating_add(1) {
            v[w].1 = v[w].1.max(e);
        } else {
            w += 1;
            v[w] = (s, e);
        }
    }
    v.truncate(w + 1);
}
fn merge_u128_intervals(v: &mut Vec<(u128, u128)>) {
    ret_if!(v.len() < 2);
    v.sort_unstable();
    let mut w = 0usize;
    for r in 1..v.len() {
        let (s, e) = v[r];
        if s <= v[w].1.saturating_add(1) {
            v[w].1 = v[w].1.max(e);
        } else {
            w += 1;
            v[w] = (s, e);
        }
    }
    v.truncate(w + 1);
}
fn merge_proto_u32_intervals(v: &mut Vec<(u8, u32, u32)>) {
    ret_if!(v.len() < 2);
    v.sort_unstable();
    let mut w = 0usize;
    for r in 1..v.len() {
        let (p, s, e) = v[r];
        if p == v[w].0 && s <= v[w].2.saturating_add(1) {
            v[w].2 = v[w].2.max(e);
        } else {
            w += 1;
            v[w] = (p, s, e);
        }
    }
    v.truncate(w + 1);
}
fn merge_proto_u128_intervals(v: &mut Vec<(u8, u128, u128)>) {
    ret_if!(v.len() < 2);
    v.sort_unstable();
    let mut w = 0usize;
    for r in 1..v.len() {
        let (p, s, e) = v[r];
        if p == v[w].0 && s <= v[w].2.saturating_add(1) {
            v[w].2 = v[w].2.max(e);
        } else {
            w += 1;
            v[w] = (p, s, e);
        }
    }
    v.truncate(w + 1);
}
#[inline]
fn contains_u32(v: &[(u32, u32)], val: u32) -> bool {
    let idx = v.partition_point(|&(s, _)| s <= val);
    idx > 0 && val <= v[idx - 1].1
}
#[inline]
fn contains_u128(v: &[(u128, u128)], val: u128) -> bool {
    let idx = v.partition_point(|&(s, _)| s <= val);
    idx > 0 && val <= v[idx - 1].1
}
#[inline]
fn contains_proto_u32(v: &[(u8, u32, u32)], proto: u8, val: u32) -> bool {
    let idx = v.partition_point(|&(p, s, _)| (p, s) <= (proto, val));
    idx > 0 && v[idx - 1].0 == proto && val <= v[idx - 1].2
}
#[inline]
fn contains_proto_u128(v: &[(u8, u128, u128)], proto: u8, val: u128) -> bool {
    let idx = v.partition_point(|&(p, s, _)| (p, s) <= (proto, val));
    idx > 0 && v[idx - 1].0 == proto && val <= v[idx - 1].2
}
#[inline]
const fn assigned_v4_range(addr: Ipv4Addr, prefix_len: u8) -> (u32, u32) {
    let base = u32::from_be_bytes(addr.octets());
    let mask = if prefix_len == 0 { 0 } else { u32::MAX << (32 - prefix_len) };
    let start = base & mask;
    (start, start | !mask)
}
#[inline]
const fn assigned_v6_range(addr: Ipv6Addr, prefix_len: u8) -> (u128, u128) {
    let base = u128::from_be_bytes(addr.octets());
    let mask = if prefix_len == 0 { 0 } else { u128::MAX << (128 - prefix_len) };
    let start = base & mask;
    (start, start | !mask)
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct AssignedIpIndex {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}
impl AssignedIpIndex {
    const fn new() -> Self {
        Self { v4: Vec::new(), v6: Vec::new() }
    }
    fn rebuild(&mut self, addrs: &[AssignedAddress]) {
        self.v4.clear();
        self.v6.clear();
        for a in addrs {
            match a.addr {
                IpAddr::V4(v4) if a.prefix_len <= 32 => self.v4.push(assigned_v4_range(v4, a.prefix_len)),
                IpAddr::V6(v6) if a.prefix_len <= 128 => self.v6.push(assigned_v6_range(v6, a.prefix_len)),
                _ => {}
            }
        }
        merge_u32_intervals(&mut self.v4);
        merge_u128_intervals(&mut self.v6);
    }
    #[inline]
    fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => contains_u32(&self.v4, u32::from_be_bytes(v4.octets())),
            IpAddr::V6(v6) => contains_u128(&self.v6, u128::from_be_bytes(v6.octets())),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct RouteIpIndex {
    v4_any: Vec<(u32, u32)>,
    v6_any: Vec<(u128, u128)>,
    v4_proto: Vec<(u8, u32, u32)>,
    v6_proto: Vec<(u8, u128, u128)>,
}
impl RouteIpIndex {
    const fn new() -> Self {
        Self { v4_any: Vec::new(), v6_any: Vec::new(), v4_proto: Vec::new(), v6_proto: Vec::new() }
    }
    fn rebuild(&mut self, routes: &[IpAddressRange]) {
        self.v4_any.clear();
        self.v6_any.clear();
        self.v4_proto.clear();
        self.v6_proto.clear();
        for r in routes {
            match (r.start, r.end) {
                (IpAddr::V4(s), IpAddr::V4(e)) => {
                    let (sv, ev) = (u32::from_be_bytes(s.octets()), u32::from_be_bytes(e.octets()));
                    if sv <= ev {
                        if r.ip_protocol == 0 {
                            self.v4_any.push((sv, ev));
                        } else {
                            self.v4_proto.push((r.ip_protocol, sv, ev));
                        }
                    }
                }
                (IpAddr::V6(s), IpAddr::V6(e)) => {
                    let (sv, ev) = (u128::from_be_bytes(s.octets()), u128::from_be_bytes(e.octets()));
                    if sv <= ev {
                        if r.ip_protocol == 0 {
                            self.v6_any.push((sv, ev));
                        } else {
                            self.v6_proto.push((r.ip_protocol, sv, ev));
                        }
                    }
                }
                _ => {}
            }
        }
        merge_u32_intervals(&mut self.v4_any);
        merge_u128_intervals(&mut self.v6_any);
        merge_proto_u32_intervals(&mut self.v4_proto);
        merge_proto_u128_intervals(&mut self.v6_proto);
    }
    #[inline]
    fn matches(&self, dst: IpAddr, ip_protocol: u8) -> bool {
        match dst {
            IpAddr::V4(v4) => {
                let v = u32::from_be_bytes(v4.octets());
                contains_u32(&self.v4_any, v) || (!self.v4_proto.is_empty() && contains_proto_u32(&self.v4_proto, ip_protocol, v))
            }
            IpAddr::V6(v6) => {
                let v = u128::from_be_bytes(v6.octets());
                contains_u128(&self.v6_any, v) || (!self.v6_proto.is_empty() && contains_proto_u128(&self.v6_proto, ip_protocol, v))
            }
        }
    }
}
/// Stateful RFC 9484 `connect-ip` session driver tracking assigned IP addresses, advertised routes, and pending address requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectIpSession {
    assigned_addresses: Vec<AssignedAddress>,
    assigned_index: AssignedIpIndex,
    peer_routes: Vec<IpAddressRange>,
    peer_route_index: RouteIpIndex,
    local_routes: Vec<IpAddressRange>,
    pending_requests: Vec<RequestedAddress>,
    max_entries: usize,
}
impl Default for ConnectIpSession {
    fn default() -> Self {
        Self::new()
    }
}
impl ConnectIpSession {
    #[doc = "Creates an empty RFC 9484 `connect-ip` session bounded by [`MAX_MASQUE_IP_ENTRIES`]."]
    #[inline]
    pub const fn new() -> Self {
        Self::with_max_entries(MAX_MASQUE_IP_ENTRIES)
    }
    #[doc = "Creates an empty RFC 9484 `connect-ip` session with a custom per-list entry cap (clamped to `1..=MAX_MASQUE_IP_ENTRIES`)."]
    #[inline]
    pub const fn with_max_entries(max_entries: usize) -> Self {
        let cap = match max_entries {
            0 => 1,
            n if n > MAX_MASQUE_IP_ENTRIES => MAX_MASQUE_IP_ENTRIES,
            n => n,
        };
        Self {
            assigned_addresses: Vec::new(),
            assigned_index: AssignedIpIndex::new(),
            peer_routes: Vec::new(),
            peer_route_index: RouteIpIndex::new(),
            local_routes: Vec::new(),
            pending_requests: Vec::new(),
            max_entries: cap,
        }
    }
    #[doc = "Sets locally advertised routes, enforcing the session entry cap and IP range invariants."]
    pub fn set_local_routes(&mut self, routes: &[IpAddressRange]) -> Result<(), H3Error> {
        bail_if!(routes.len() > self.max_entries, H3Error::CapsuleError);
        for &r in routes {
            check_route_range(r)?;
        }
        self.local_routes.clear();
        self.local_routes.extend_from_slice(routes);
        Ok(())
    }
    #[doc = "Adds a single validated [`AssignedAddress`] to the session, enforcing RFC 9484 §4.7.1 prefix/host-bit invariants and the entry cap."]
    pub fn assign_address(&mut self, entry: AssignedAddress) -> Result<(), H3Error> {
        validate_ip_prefix(entry.addr, entry.prefix_len, false)?;
        bail_if!(self.assigned_addresses.len() >= self.max_entries, H3Error::CapsuleError);
        self.pending_requests.retain(|r| r.request_id != entry.request_id);
        self.assigned_addresses.push(entry);
        self.assigned_index.rebuild(&self.assigned_addresses);
        Ok(())
    }
    /// Applies a decoded RFC 9484 [`IpCapsule`] (`ADDRESS_ASSIGN`, `ADDRESS_REQUEST`, or `ROUTE_ADVERTISEMENT`) to session state.
    pub fn apply_capsule(&mut self, capsule: &IpCapsule<'_>) -> Result<(), H3Error> {
        match capsule {
            IpCapsule::AddressAssign(iter) => {
                let next = collect_bounded(*iter, self.max_entries)?;
                if !self.pending_requests.is_empty() && !next.is_empty() {
                    if next.len() <= 8 || self.pending_requests.len() <= 8 {
                        self.pending_requests.retain(|r| !next.iter().any(|e| e.request_id == r.request_id));
                    } else {
                        let mut assigned_ids = IntSet::with_seed(crate::default_hash_seed());
                        for e in &next {
                            assigned_ids.insert(e.request_id);
                        }
                        self.pending_requests.retain(|r| !assigned_ids.contains(r.request_id));
                    }
                }
                self.assigned_addresses = next;
                self.assigned_index.rebuild(&self.assigned_addresses);
            }
            IpCapsule::AddressRequest(iter) => self.pending_requests = collect_bounded(*iter, self.max_entries)?,
            IpCapsule::RouteAdvertisement(iter) => {
                self.peer_routes = collect_bounded(*iter, self.max_entries)?;
                self.peer_route_index.rebuild(&self.peer_routes);
            }
        }
        Ok(())
    }
    #[doc = "Decodes and applies a raw RFC 9484 capsule payload (`capsule_type`, `value`)."]
    #[inline]
    pub fn apply_raw_capsule(&mut self, capsule_type: u64, value: &[u8]) -> Result<(), H3Error> {
        self.apply_capsule(&decode_ip_capsule_raw(capsule_type, value)?)
    }
    /// Returns the currently assigned IP prefixes for this tunnel.
    #[inline]
    pub fn assigned_addresses(&self) -> &[AssignedAddress] {
        &self.assigned_addresses
    }
    /// Returns the peer's advertised [`IpAddressRange`] routes.
    #[inline]
    pub fn peer_routes(&self) -> &[IpAddressRange] {
        &self.peer_routes
    }
    /// Returns the locally advertised [`IpAddressRange`] routes.
    #[inline]
    pub fn local_routes(&self) -> &[IpAddressRange] {
        &self.local_routes
    }
    /// Returns any currently pending [`RequestedAddress`] entries.
    #[inline]
    pub fn pending_requests(&self) -> &[RequestedAddress] {
        &self.pending_requests
    }
    /// Returns `true` if `ip` falls within any currently assigned IP prefix.
    #[inline]
    pub fn is_assigned(&self, ip: IpAddr) -> bool {
        self.assigned_index.contains(ip)
    }
    /// Returns `true` if `(dst, ip_protocol)` is permitted by the peer's advertised routes.
    #[inline]
    pub fn is_route_permitted(&self, dst: IpAddr, ip_protocol: u8) -> bool {
        self.peer_route_index.matches(dst, ip_protocol)
    }
    /// Validates an outbound IP packet against RFC 9484 header rules, assigned source addresses, and peer routes (failing closed when either list is empty).
    #[inline]
    pub fn validate_outbound_packet(&self, packet: &[u8]) -> Result<IpPacketInfo, IpPacketError> {
        let info = validate_ip_packet(packet)?;
        bail_if!(!self.is_assigned(info.src), IpPacketError::AddressNotAssigned);
        bail_if!(!self.is_route_permitted(info.dst, info.ip_protocol), IpPacketError::RouteNotPermitted);
        Ok(info)
    }
    /// Validates an inbound IP packet against RFC 9484 header rules and assigned destination addresses (failing closed when no address is assigned).
    #[inline]
    pub fn validate_inbound_packet(&self, packet: &[u8]) -> Result<IpPacketInfo, IpPacketError> {
        let info = validate_ip_packet(packet)?;
        bail_if!(!self.is_assigned(info.dst), IpPacketError::AddressNotAssigned);
        Ok(info)
    }
    /// Validates a tunneled ICMPv4/ICMPv6 error packet against this session's assigned addresses and peer routes.
    #[inline]
    pub fn validate_icmp_error(&self, packet: &[u8]) -> Result<IcmpErrorInfo, IpPacketError> {
        validate_tunneled_icmp_error(packet, &self.assigned_addresses, &self.peer_routes)
    }
}
pub(crate) fn encode_masque_wire(mut encode: impl FnMut(&mut dyn marbhttp_header_secure::ByteSink) -> Result<usize, H3Error>) -> Result<marbhttp_header_secure::binary_http::StageBuf, H3Error> {
    let mut wire = marbhttp_header_secure::binary_http::StageBuf::new(0);
    encode(&mut wire)?;
    Ok(wire)
}
