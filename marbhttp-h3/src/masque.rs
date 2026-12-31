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
use alloc::{
    borrow::Cow,
    string::{String, ToString},
    vec::Vec,
};
use core::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use marbhttp_header_secure::{
    _swar::write_u64_slice,
    base64,
    binary_http::as_dyn_sink,
    sfv::{self, BareItem, ListMember, ParamEntry, SfvError},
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
#[doc = "Computes the maximum MASQUE datagram payload size in bytes for a given QUIC `DATAGRAM` frame limit, client-initiated bidirectional `stream_id`, and MASQUE `context_id`, accounting for both the HTTP/3 Quarter Stream ID and MASQUE Context ID VarInt headers."]
#[inline]
pub const fn masque_max_datagram_payload_size(max_quic_datagram: usize, stream_id: u64, context_id: u64) -> Option<usize> {
    let Some(h3_max) = h3_max_datagram_payload_size(max_quic_datagram, stream_id) else { return None };
    let Some(ctx_len) = varint_len(context_id) else { return None };
    h3_max.checked_sub(ctx_len)
}
#[inline(never)]
fn encode_masque_datagram_inner(stream_id: Option<u64>, context_id: u64, payload: &[u8], out: &mut dyn ByteSink) -> Result<usize, H3Error> {
    if let Some(sid) = stream_id {
        bail_if!((sid & 0x03) != 0 || sid > MAX_VARINT, H3Error::IdError);
    }
    write_atomic(out, |out| {
        if let Some(sid) = stream_id {
            encode_varint_into(sid >> 2, out)?;
        }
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
    encode_masque_datagram_inner(None, context_id, payload, &mut as_dyn_sink(out))
}
#[doc = "Decodes a combined RFC 9297 HTTP/3 Datagram + MASQUE Context ID (`Quarter Stream ID` + `Context ID` + payload). Returns `(client_bidi_stream_id, context_id, payload)`."]
#[inline]
pub fn decode_h3_masque_datagram(buf: &[u8]) -> Result<(u64, u64, &[u8]), H3Error> {
    let (stream_id, rest) = decode_h3_datagram(buf)?;
    let (context_id, payload) = decode_masque_datagram(rest)?;
    Ok((stream_id, context_id, payload))
}
#[doc = "Encodes a combined RFC 9297 HTTP/3 Datagram + MASQUE Context ID (`Quarter Stream ID` + `Context ID` + `payload`) into `out`."]
#[inline(always)]
pub fn encode_h3_masque_datagram<S: ByteSink + ?Sized>(stream_id: u64, context_id: u64, payload: &[u8], out: &mut S) -> Result<usize, H3Error> {
    encode_masque_datagram_inner(Some(stream_id), context_id, payload, &mut as_dyn_sink(out))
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpCapsule<'a> {
    #[doc = "RFC 9484 §4.7.1 `ADDRESS_ASSIGN` (`0x01`)."]
    AddressAssign(AssignedAddressIter<'a>),
    #[doc = "RFC 9484 §4.7.2 `ADDRESS_REQUEST` (`0x02`)."]
    AddressRequest(RequestedAddressIter<'a>),
    #[doc = "RFC 9484 §4.7.3 `ROUTE_ADVERTISEMENT` (`0x03`)."]
    RouteAdvertisement(IpAddressRangeIter<'a>),
}
#[doc = "Zero-allocation borrowing iterator over validated [`AssignedAddress`] entries."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssignedAddressIter<'a> {
    buf: &'a [u8],
}
#[doc = "Zero-allocation borrowing iterator over validated [`RequestedAddress`] entries."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestedAddressIter<'a> {
    buf: &'a [u8],
}
#[doc = "Zero-allocation borrowing iterator over validated [`IpAddressRange`] entries."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpAddressRangeIter<'a> {
    buf: &'a [u8],
}

impl AssignedAddress {
    #[doc = "Returns `true` if `addr` belongs to this assigned IP prefix (`1..=32` for IPv4, `1..=128` for IPv6)."]
    #[inline]
    pub const fn contains(&self, addr: IpAddr) -> bool {
        let ((net, nbits), (a, abits)) = (ip_to_u128_bits(self.addr), ip_to_u128_bits(addr));
        if nbits != abits || self.prefix_len == 0 || self.prefix_len > nbits {
            return false;
        }
        let shift = nbits - self.prefix_len;
        (a >> shift) == (net >> shift)
    }
}
impl IpAddressRange {
    #[doc = "Returns `true` if `addr` falls within `[self.start, self.end]` (same IP version) and `ip_protocol` matches `self.ip_protocol` (where `0` is a wildcard matching all IP protocols)."]
    #[inline]
    pub const fn matches(&self, addr: IpAddr, ip_protocol: u8) -> bool {
        if self.ip_protocol != 0 && self.ip_protocol != ip_protocol {
            return false;
        }
        let ((s, sb), (e, eb), (a, ab)) = (ip_to_u128_bits(self.start), ip_to_u128_bits(self.end), ip_to_u128_bits(addr));
        sb == ab && eb == ab && s <= a && a <= e
    }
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

const BF_INVALID_URI: u8 = 1 << 0;
const BF_TPL_VAR_FORBIDDEN: u8 = 1 << 1;
const BF_DNS_LABEL: u8 = 1 << 2;
const BF_DIGIT: u8 = 1 << 3;
const BF_BRACKET: u8 = 1 << 4;

#[repr(C, align(64))]
struct AlignedMasqueFlags([u8; 256]);

static MASQUE_BYTE_FLAGS: AlignedMasqueFlags = {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        let mut f = 0u8;
        if b <= 0x20 || b == 0x7f || b == b'#' || b == b'\\' {
            f |= BF_INVALID_URI;
        }
        if matches!(b, b'/' | b'?' | b'#' | b'&' | b'=' | b'\\') {
            f |= BF_TPL_VAR_FORBIDDEN;
        }
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
            f |= BF_DNS_LABEL;
        }
        if b.is_ascii_digit() {
            f |= BF_DIGIT;
        }
        if b == b'[' || b == b']' {
            f |= BF_BRACKET;
        }
        t[i] = f;
        i += 1;
    }
    AlignedMasqueFlags(t)
};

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
struct ParsedTwoVarTemplate<'a> {
    lit0: &'a str,
    lit1: &'a str,
    lit2: &'a str,
    var_count: u8,
    first_is_a: bool,
    saw_a: bool,
    saw_b: bool,
}
fn parse_two_var_template<'a>(template: &'a str, var_a: &str, var_b: &str, require_both: bool) -> Result<ParsedTwoVarTemplate<'a>, H3Error> {
    bail_if!(template.is_empty(), H3Error::InvalidPseudoHeader);
    let (bytes, mut i, mut var_count) = (template.as_bytes(), 0usize, 0u8);
    let (mut lit0_end, mut var1_end, mut lit1_end, mut var2_end) = (0usize, 0usize, 0usize, 0usize);
    let (mut saw_a, mut saw_b, mut first_is_a) = (false, false, false);
    while i < bytes.len() {
        let b = bytes[i];
        bail_if!(is_invalid_uri_byte(b), H3Error::InvalidPseudoHeader);
        match b {
            b'{' => {
                let start = i + 1;
                let mut rel_end = 0usize;
                while start + rel_end < bytes.len() {
                    let vb = bytes[start + rel_end];
                    if vb == b'}' {
                        break;
                    }
                    bail_if!(is_invalid_uri_byte(vb), H3Error::InvalidPseudoHeader);
                    rel_end += 1;
                }
                bail_if!(start + rel_end >= bytes.len(), H3Error::InvalidPseudoHeader);
                let var = &template[start..start + rel_end];
                let is_a = if var == var_a {
                    bail_if!(saw_a, H3Error::InvalidPseudoHeader);
                    saw_a = true;
                    true
                } else if var == var_b {
                    bail_if!(saw_b, H3Error::InvalidPseudoHeader);
                    saw_b = true;
                    false
                } else {
                    return Err(H3Error::InvalidPseudoHeader);
                };
                let end = start + rel_end + 1;
                if var_count == 0 {
                    (lit0_end, var1_end, first_is_a) = (i, end, is_a);
                } else {
                    (lit1_end, var2_end) = (i, end);
                }
                var_count += 1;
                i = end;
            }
            b'}' => return Err(H3Error::InvalidPseudoHeader),
            _ => i += 1,
        }
    }
    bail_if!(require_both && (!saw_a || !saw_b || var_count != 2), H3Error::InvalidPseudoHeader);
    let (lit0, lit1, lit2) = match var_count {
        0 => (template, "", ""),
        1 => (&template[..lit0_end], &template[var1_end..], ""),
        _ => {
            let mid = &template[var1_end..lit1_end];
            bail_if!(mid.is_empty(), H3Error::InvalidPseudoHeader);
            (&template[..lit0_end], mid, &template[var2_end..])
        }
    };
    Ok(ParsedTwoVarTemplate { lit0, lit1, lit2, var_count, first_is_a, saw_a, saw_b })
}
impl<'a> ParsedTwoVarTemplate<'a> {
    fn expand(&self, val_a: &str, val_b: &str) -> Result<String, H3Error> {
        let mut out = String::with_capacity(self.lit0.len() + self.lit1.len() + self.lit2.len() + val_a.len() + val_b.len());
        out.push_str(self.lit0);
        if self.var_count >= 1 {
            let (v0, v1) = if self.first_is_a { (val_a, val_b) } else { (val_b, val_a) };
            out.push_str(v0);
            out.push_str(self.lit1);
            if self.var_count == 2 {
                out.push_str(v1);
                out.push_str(self.lit2);
            }
        }
        bail_if!(has_dot_segments(&out), H3Error::InvalidPseudoHeader);
        Ok(out)
    }
    fn extract<'b>(&self, request_target: &'b str) -> Result<(Option<&'b str>, Option<&'b str>), H3Error> {
        bail_if!(request_target.is_empty() || has_invalid_uri_or_dot_segment(request_target), H3Error::InvalidPseudoHeader);
        match self.var_count {
            0 => {
                bail_if!(request_target != self.lit0, H3Error::InvalidPseudoHeader);
                Ok((None, None))
            }
            1 => {
                let val = request_target.strip_prefix(self.lit0).and_then(|r| r.strip_suffix(self.lit1)).ok_or(H3Error::InvalidPseudoHeader)?;
                Ok(if self.first_is_a { (Some(val), None) } else { (None, Some(val)) })
            }
            _ => {
                let mid = request_target.strip_prefix(self.lit0).and_then(|r| r.strip_suffix(self.lit2)).ok_or(H3Error::InvalidPseudoHeader)?;
                if self.first_is_a {
                    let pos = mid.rfind(self.lit1).ok_or(H3Error::InvalidPseudoHeader)?;
                    Ok((Some(&mid[..pos]), Some(&mid[pos + self.lit1.len()..])))
                } else {
                    let pos = mid.find(self.lit1).ok_or(H3Error::InvalidPseudoHeader)?;
                    Ok((Some(&mid[pos + self.lit1.len()..]), Some(&mid[..pos])))
                }
            }
        }
    }
}
fn decode_template_var(raw: &str) -> Result<alloc::borrow::Cow<'_, [u8]>, H3Error> {
    bail_if!(raw.is_empty() || raw.as_bytes().iter().any(|&b| (MASQUE_BYTE_FLAGS.0[b as usize] & BF_TPL_VAR_FORBIDDEN) != 0), H3Error::InvalidPseudoHeader);
    percent_decode_cow(raw.as_bytes()).map_err(|_| H3Error::InvalidPseudoHeader)
}
fn validate_connect_path<'a>(head: &H3RequestHead, scratch: &'a QpackScratch, proto: &[u8]) -> Result<&'a str, H3Error> {
    bail_if!(
        head.method(scratch) != b"CONNECT" || head.protocol(scratch) != Some(proto) || head.scheme(scratch).is_none_or(<[u8]>::is_empty) || head.authority(scratch).is_none_or(<[u8]>::is_empty),
        H3Error::InvalidPseudoHeader
    );
    let path = head.path(scratch).ok_or(H3Error::InvalidPseudoHeader)?;
    core::str::from_utf8(path).map_err(|_| H3Error::InvalidPseudoHeader)
}
#[inline]
fn parse_udp_template(template: &str) -> Result<ParsedTwoVarTemplate<'_>, H3Error> {
    parse_two_var_template(template, "target_host", "target_port", true)
}
#[doc = "Expands an RFC 9298 §3 CONNECT-UDP URI template (RFC 6570 Level 1) containing `{target_host}` and `{target_port}`.\n\nPercent-encodes `target_host` (including IPv6 `:` characters; surrounding `[...]` brackets if present are stripped before encoding). Rejects empty templates/hosts, port `0`, invalid URI characters, adjacent variables, dot-segment path traversal (`.` / `..` or `%2e` equivalents), unclosed/stray braces, unknown or duplicate variables, or templates missing either required variable."]
pub fn expand_connect_udp_template(template: &str, target_host: &str, target_port: u16) -> Result<String, H3Error> {
    bail_if!(target_host.is_empty() || target_port == 0, H3Error::InvalidPseudoHeader);
    let host = target_host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(target_host);
    bail_if!(host.is_empty() || host.as_bytes().iter().any(|&b| (MASQUE_BYTE_FLAGS.0[b as usize] & BF_BRACKET) != 0) || is_dot_segment(host.as_bytes()), H3Error::InvalidPseudoHeader);
    let parts = parse_udp_template(template)?;
    let enc_host = percent_encode_cow(host.as_bytes(), EncodeSet::Unreserved);
    let enc_host = core::str::from_utf8(&enc_host).map_err(|_| H3Error::InvalidPseudoHeader)?;
    let mut port_buf = [0u8; 5];
    let port_len = write_u64_slice(target_port as u64, &mut port_buf).unwrap_or(0);
    let port_str = core::str::from_utf8(&port_buf[..port_len]).map_err(|_| H3Error::InvalidPseudoHeader)?;
    parts.expand(enc_host, port_str)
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

#[inline(always)]
fn is_invalid_uri_byte(b: u8) -> bool {
    (MASQUE_BYTE_FLAGS.0[b as usize] & BF_INVALID_URI) != 0
}
#[inline]
fn has_invalid_uri_chars(s: &str) -> bool {
    s.as_bytes().iter().any(|&b| is_invalid_uri_byte(b))
}
#[inline]
fn has_dot_segments(s: &str) -> bool {
    s.split(['?', '#']).next().unwrap_or(s).as_bytes().split(|&b| b == b'/').any(is_dot_segment)
}
#[inline]
fn has_invalid_uri_or_dot_segment(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut seg_start = 0usize;
    let mut in_path = true;
    for (i, &b) in bytes.iter().enumerate() {
        if (MASQUE_BYTE_FLAGS.0[b as usize] & BF_INVALID_URI) != 0 {
            return true;
        }
        if in_path {
            if b == b'/' {
                if is_dot_segment(&bytes[seg_start..i]) {
                    return true;
                }
                seg_start = i + 1;
            } else if b == b'?' {
                if is_dot_segment(&bytes[seg_start..i]) {
                    return true;
                }
                in_path = false;
            }
        }
    }
    in_path && is_dot_segment(&bytes[seg_start..])
}
fn parse_connect_udp_port(raw: &str) -> Result<u16, H3Error> {
    let b = raw.as_bytes();
    bail_if!(b.first() == Some(&b'0'), H3Error::InvalidPseudoHeader);
    match marbhttp_header_secure::uri::_parse_port_tail(b, 0, false) {
        Some((Some(port), end)) if port != 0 && end == b.len() => Ok(port),
        _ => Err(H3Error::InvalidPseudoHeader),
    }
}
fn validate_connect_udp_host(host: &str) -> Result<&str, H3Error> {
    use marbhttp_header_secure::uri::{_fast_canonical_ipv4, parse_authority_bytes, HostKind};
    let b = host.as_bytes();
    bail_if!(b.is_empty() || b.len() > 255, H3Error::InvalidPseudoHeader);
    if _fast_canonical_ipv4(b) {
        return Ok(host);
    }
    if b[0] == b'[' {
        let auth = parse_authority_bytes(b).map_err(|_| H3Error::InvalidPseudoHeader)?;
        bail_if!(auth.kind() != HostKind::Ipv6 || auth.port().is_some(), H3Error::InvalidPseudoHeader);
        return core::str::from_utf8(auth.host_unbracketed(b)).map_err(|_| H3Error::InvalidPseudoHeader);
    }
    if b.contains(&b':') {
        bail_if!(b.len() > 45, H3Error::InvalidPseudoHeader);
        let mut bracketed = [0u8; 47];
        bracketed[0] = b'[';
        bracketed[1..1 + b.len()].copy_from_slice(b);
        bracketed[1 + b.len()] = b']';
        let auth = parse_authority_bytes(&bracketed[..b.len() + 2]).map_err(|_| H3Error::InvalidPseudoHeader)?;
        bail_if!(auth.kind() != HostKind::Ipv6 || auth.port().is_some(), H3Error::InvalidPseudoHeader);
        return Ok(host);
    }
    let auth = parse_authority_bytes(b).map_err(|_| H3Error::InvalidPseudoHeader)?;
    bail_if!(auth.port().is_some(), H3Error::InvalidPseudoHeader);
    if auth.kind() == HostKind::Ipv4 {
        return Ok(host);
    }
    bail_if!(b[0] == b'.' || is_dot_segment(b), H3Error::InvalidPseudoHeader);
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    bail_if!(trimmed.is_empty() || trimmed.ends_with('.'), H3Error::InvalidPseudoHeader);
    let mut last_all_digits = false;
    for label in trimmed.split('.') {
        let lb = label.as_bytes();
        bail_if!(lb.is_empty() || lb.len() > 63 || lb[0] == b'-' || lb[lb.len() - 1] == b'-', H3Error::InvalidPseudoHeader);
        let mut all_digits = true;
        for &c in lb {
            let f = MASQUE_BYTE_FLAGS.0[c as usize];
            bail_if!((f & BF_DNS_LABEL) == 0, H3Error::InvalidPseudoHeader);
            all_digits &= (f & BF_DIGIT) != 0;
        }
        last_all_digits = all_digits;
    }
    bail_if!(last_all_digits, H3Error::InvalidPseudoHeader);
    Ok(host)
}
#[doc = "Server-side RFC 9298 §3 `CONNECT-UDP` URI-template parser extracting and validating `(target_host, target_port)` from `request_target`.\n\nMatches `template` literals strictly, percent-decodes `target_host`, normalizes bracketed IPv6 literals to canonical unbracketed form, and rejects path traversal (`.` / `..` / `%2e`), path/query smuggling delimiters, duplicate or missing template variables, invalid ports (`0`, `> 65535`, leading zeros, non-digits), invalid percent-encoding, and non-IPv4/IPv6/DNS hosts (including `host:port` smuggling)."]
pub fn parse_connect_udp_template(template: &str, request_target: &str) -> Result<ConnectUdpTarget, H3Error> {
    let tpl = parse_udp_template(template)?;
    let (Some(raw_host), Some(raw_port)) = tpl.extract(request_target)? else {
        return Err(H3Error::InvalidPseudoHeader);
    };
    let port = parse_connect_udp_port(raw_port)?;
    let decoded = decode_template_var(raw_host)?;
    let host_str = core::str::from_utf8(&decoded).map_err(|_| H3Error::InvalidPseudoHeader)?;
    let norm_host = validate_connect_udp_host(host_str)?;
    Ok(ConnectUdpTarget { host: norm_host.to_string(), port })
}
#[doc = "Server-side RFC 9298 §3 `CONNECT-UDP` request parser validating Extended CONNECT pseudo-headers (`:method = CONNECT`, `:protocol = connect-udp`, `:scheme`, `:authority`, `:path`) and parsing `(target_host, target_port)` against `template`."]
pub fn parse_connect_udp_request(template: &str, head: &H3RequestHead, scratch: &QpackScratch) -> Result<ConnectUdpTarget, H3Error> {
    parse_connect_udp_template(template, validate_connect_path(head, scratch, PROTOCOL_CONNECT_UDP)?)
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

/// Parsed and validated RFC 9484 §3 `CONNECT-IP` target (`target`, `ip_protocol`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConnectIpTarget {
    #[doc = "Percent-decoded, validated target (IPv4, unbracketed IPv6, CIDR prefix, or DNS hostname), or `None` for wildcard `*` / static templates."]
    pub target: Option<String>,
    #[doc = "Validated IP protocol number (`0..=255`), or `None` for wildcard `*` / templates without `{ipproto}`."]
    pub ip_protocol: Option<u8>,
}

fn parse_strict_u8(raw: &str) -> Result<u8, H3Error> {
    let b = raw.as_bytes();
    bail_if!(b.is_empty() || b.len() > 3 || (b.len() > 1 && b[0] == b'0'), H3Error::InvalidPseudoHeader);
    let mut val = 0u16;
    for &c in b {
        let d = c.wrapping_sub(b'0');
        bail_if!(d > 9, H3Error::InvalidPseudoHeader);
        val = val * 10 + d as u16;
    }
    bail_if!(val > 255, H3Error::InvalidPseudoHeader);
    Ok(val as u8)
}
fn parse_connect_ip_proto(raw: &str) -> Result<Option<u8>, H3Error> {
    if raw == "*" {
        return Ok(None);
    }
    parse_strict_u8(raw).map(Some)
}
fn validate_connect_ip_target(raw: &str) -> Result<Option<alloc::borrow::Cow<'_, str>>, H3Error> {
    bail_if!(raw.is_empty() || has_invalid_uri_chars(raw) || is_dot_segment(raw.as_bytes()), H3Error::InvalidPseudoHeader);
    if raw == "*" {
        return Ok(None);
    }
    if let Some((addr_part, prefix_part)) = raw.split_once('/') {
        bail_if!(prefix_part.contains('/'), H3Error::InvalidPseudoHeader);
        let unbracketed = addr_part.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(addr_part);
        let ip: IpAddr =
            if addr_part.starts_with('[') { IpAddr::V6(unbracketed.parse::<Ipv6Addr>().map_err(|_| H3Error::InvalidPseudoHeader)?) } else { unbracketed.parse::<IpAddr>().map_err(|_| H3Error::InvalidPseudoHeader)? };
        let prefix_len = parse_strict_u8(prefix_part)?;
        validate_ip_prefix(ip, prefix_len, true).map_err(|_| H3Error::InvalidPseudoHeader)?;
        return Ok(Some(alloc::borrow::Cow::Owned(alloc::format!("{ip}/{prefix_len}"))));
    }
    Ok(Some(alloc::borrow::Cow::Borrowed(validate_connect_udp_host(raw)?)))
}

#[doc = "Expands an RFC 9484 §3 CONNECT-IP URI template (RFC 6570 Level 1) supporting static paths, `{target}`, and `{ipproto}`.\n\nPercent-encodes reserved characters in `target` (such as IPv6 `:` and CIDR `/`), substitutes `*` for `None` when a variable is present, and rejects invalid URI characters, adjacent variables, dot-segment traversal, or invalid targets."]
pub fn expand_connect_ip_template(template: &str, target: Option<&str>, ip_protocol: Option<u8>) -> Result<String, H3Error> {
    let tpl = parse_two_var_template(template, "target", "ipproto", false)?;
    let norm_storage;
    let enc_bytes;
    let enc_target: &str = if tpl.saw_a {
        match target {
            None | Some("*") => "*",
            Some(raw) => match validate_connect_ip_target(raw)? {
                None => "*",
                Some(s) => {
                    norm_storage = s;
                    enc_bytes = percent_encode_cow(norm_storage.as_bytes(), EncodeSet::Unreserved);
                    core::str::from_utf8(&enc_bytes).map_err(|_| H3Error::InvalidPseudoHeader)?
                }
            },
        }
    } else {
        ""
    };
    let mut proto_buf = [0u8; 3];
    let proto_str = if tpl.saw_b {
        match ip_protocol {
            None => "*",
            Some(p) => {
                let len = write_u64_slice(p as u64, &mut proto_buf).unwrap_or(0);
                core::str::from_utf8(&proto_buf[..len]).map_err(|_| H3Error::InvalidPseudoHeader)?
            }
        }
    } else {
        ""
    };
    tpl.expand(enc_target, proto_str)
}

#[doc = "Server-side RFC 9484 §3 `CONNECT-IP` URI-template parser extracting and validating `ConnectIpTarget` from `request_target`."]
pub fn parse_connect_ip_template(template: &str, request_target: &str) -> Result<ConnectIpTarget, H3Error> {
    let tpl = parse_two_var_template(template, "target", "ipproto", false)?;
    let (raw_target, raw_proto) = tpl.extract(request_target)?;
    let target = if let Some(rt) = raw_target {
        let decoded = decode_template_var(rt)?;
        let decoded_str = core::str::from_utf8(&decoded).map_err(|_| H3Error::InvalidPseudoHeader)?;
        validate_connect_ip_target(decoded_str)?.map(alloc::borrow::Cow::into_owned)
    } else {
        None
    };
    let ip_protocol = raw_proto.map(parse_connect_ip_proto).transpose()?.flatten();
    Ok(ConnectIpTarget { target, ip_protocol })
}

#[doc = "Server-side RFC 9484 §3 `CONNECT-IP` request parser validating Extended CONNECT pseudo-headers (`:method = CONNECT`, `:protocol = connect-ip`, `:scheme`, `:authority`, `:path`), RFC 9297 §3.4 `capsule-protocol: ?1`, and URI template matching."]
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

/// Validated metadata extracted from an encapsulated IPv4 or IPv6 packet (RFC 9484 §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpPacketInfo {
    #[doc = "IP version (`4` or `6`)."]
    pub version: u8,
    #[doc = "IP header length in bytes (`20..=60` for IPv4, `40` for IPv6)."]
    pub header_len: usize,
    #[doc = "Total packet length in bytes (matches the validated slice length)."]
    pub total_len: usize,
    #[doc = "Source IPv4 or IPv6 address."]
    pub src: IpAddr,
    #[doc = "Destination IPv4 or IPv6 address."]
    pub dst: IpAddr,
    #[doc = "IPv4 Protocol or IPv6 Next Header number."]
    pub ip_protocol: u8,
    #[doc = "IPv4 TTL or IPv6 Hop Limit (post-decrement value when returned from [`decrement_ip_ttl`])."]
    pub ttl: u8,
}

/// Validation or forwarding error returned by [`validate_ip_packet`] and [`decrement_ip_ttl`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpPacketError {
    #[doc = "Packet slice was shorter than the minimum IPv4 (20 bytes) or IPv6 (40 bytes) header."]
    Truncated,
    #[doc = "IP version nibble was neither `4` nor `6`."]
    UnsupportedVersion,
    #[doc = "IPv4 IHL was `< 5` or exceeded the packet slice length."]
    InvalidHeaderLength,
    #[doc = "IPv4 Total Length or IPv6 `40 + Payload Length` did not equal the packet slice length."]
    LengthMismatch,
    #[doc = "IPv4 header 16-bit one's-complement checksum was invalid."]
    InvalidChecksum,
    #[doc = "IPv4 TTL or IPv6 Hop Limit was `<= 1` and cannot be forwarded."]
    TtlExpired,
    #[doc = "Output [`ByteSink`] did not have enough capacity to write the IP/ICMP packet."]
    BufferTooSmall,
    #[doc = "Packet was not an ICMPv4 or ICMPv6 error message."]
    NotIcmpError,
    #[doc = "ICMPv4 or ICMPv6 16-bit one's-complement checksum was invalid."]
    InvalidIcmpChecksum,
    #[doc = "Embedded invoking IP packet inside an ICMP error was malformed or mismatched the outer IP version."]
    InvalidInvokingPacket,
    #[doc = "Embedded invoking IP packet failed outer-destination, assigned-address, or route-authorization anti-spoofing checks."]
    SpoofedInvokingPacket,
}
impl core::fmt::Display for IpPacketError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Truncated => "IP packet is truncated",
            Self::UnsupportedVersion => "unsupported IP version",
            Self::InvalidHeaderLength => "invalid IPv4 header length",
            Self::LengthMismatch => "IP packet length mismatch",
            Self::InvalidChecksum => "invalid IPv4 header checksum",
            Self::TtlExpired => "IP packet TTL/Hop Limit expired",
            Self::BufferTooSmall => "output buffer too small",
            Self::NotIcmpError => "packet is not an ICMPv4 or ICMPv6 error message",
            Self::InvalidIcmpChecksum => "invalid ICMPv4 or ICMPv6 checksum",
            Self::InvalidInvokingPacket => "malformed or mismatched invoking IP packet in ICMP error",
            Self::SpoofedInvokingPacket => "invoking IP packet failed anti-spoofing validation",
        })
    }
}
impl core::error::Error for IpPacketError {}

#[doc = "IPv4 Protocol number for ICMPv4 (`1`, RFC 792)."]
pub const IP_PROTOCOL_ICMPV4: u8 = 1;
#[doc = "IPv6 Next Header number for ICMPv6 (`58`, RFC 4443)."]
pub const IP_PROTOCOL_ICMPV6: u8 = 58;
#[doc = "ICMPv4 Destination Unreachable message type (`3`, RFC 792)."]
pub const ICMPV4_TYPE_DEST_UNREACHABLE: u8 = 3;
#[doc = "ICMPv4 Destination Unreachable code for Fragmentation Needed and DF Set (`4`, RFC 792 / RFC 1191)."]
pub const ICMPV4_CODE_FRAGMENTATION_NEEDED: u8 = 4;
#[doc = "ICMPv4 Time Exceeded message type (`11`, RFC 792)."]
pub const ICMPV4_TYPE_TIME_EXCEEDED: u8 = 11;
#[doc = "ICMPv6 Destination Unreachable message type (`1`, RFC 4443)."]
pub const ICMPV6_TYPE_DEST_UNREACHABLE: u8 = 1;
#[doc = "ICMPv6 Packet Too Big message type (`2`, RFC 4443)."]
pub const ICMPV6_TYPE_PACKET_TOO_BIG: u8 = 2;
#[doc = "ICMPv6 Time Exceeded message type (`3`, RFC 4443)."]
pub const ICMPV6_TYPE_TIME_EXCEEDED: u8 = 3;
#[doc = "Maximum total IPv4 packet length for a generated ICMPv4 error message (`576` bytes, RFC 1812 §4.3.2.3)."]
pub const ICMPV4_MAX_PACKET_LEN: usize = 576;
#[doc = "Maximum total IPv6 packet length for a generated ICMPv6 error message (`1280` bytes, RFC 4443 §2.4)."]
pub const ICMPV6_MAX_PACKET_LEN: usize = 1280;

#[inline]
fn ones_complement_sum(mut sum: u32, data: &[u8]) -> u32 {
    let (chunks, rem) = data.as_chunks::<2>();
    for &c in chunks {
        sum += u16::from_be_bytes(c) as u32;
    }
    if let Some(&last) = rem.first() {
        sum += (last as u32) << 8;
    }
    sum
}
#[inline]
const fn fold_ones_complement(mut sum: u32) -> u16 {
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    !(sum as u16)
}
#[doc = "Computes the RFC 1071 16-bit one's-complement internet checksum over `data` (used by IPv4 headers and ICMPv4 messages)."]
#[inline]
pub fn ipv4_checksum(data: &[u8]) -> u16 {
    fold_ones_complement(ones_complement_sum(0, data))
}
#[inline]
fn icmpv6_pseudo_sum(src: Ipv6Addr, dst: Ipv6Addr, payload_len: usize) -> u32 {
    let mut sum = ones_complement_sum(0, &src.octets());
    sum = ones_complement_sum(sum, &dst.octets());
    sum = ones_complement_sum(sum, &(payload_len as u32).to_be_bytes());
    sum + IP_PROTOCOL_ICMPV6 as u32
}
#[doc = "Computes the RFC 4443 §2.3 / RFC 8200 §8.1 ICMPv6 checksum over the IPv6 pseudo-header (`src`, `dst`, `icmpv6_packet.len()`, `58`) and `icmpv6_packet`."]
#[inline]
pub fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, icmpv6_packet: &[u8]) -> u16 {
    fold_ones_complement(ones_complement_sum(icmpv6_pseudo_sum(src, dst, icmpv6_packet.len()), icmpv6_packet))
}
#[inline]
fn verify_ipv4_checksum(header: &[u8]) -> bool {
    ipv4_checksum(header) == 0
}

/// RFC 792 / RFC 1191 / RFC 9484 ICMPv4 error message parameters.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Icmpv4Error {
    #[doc = "Destination Unreachable (Type `3`, caller-supplied `code`, e.g. `0` Net, `1` Host, `3` Port, `13` Admin Prohibited)."]
    DestinationUnreachable {
        #[doc = "ICMPv4 Destination Unreachable code."]
        code: u8,
    },
    #[doc = "Fragmentation Needed and DF Set (Type `3`, Code `4`) carrying the RFC 1191 `next_hop_mtu`."]
    FragmentationNeeded {
        #[doc = "Next-hop path MTU in bytes."]
        next_hop_mtu: u16,
    },
    #[doc = "Time Exceeded (Type `11`, `code = 0` for TTL exceeded in transit)."]
    TimeExceeded {
        #[doc = "ICMPv4 Time Exceeded code (`0` for TTL exceeded in transit)."]
        code: u8,
    },
}
impl Icmpv4Error {
    #[inline]
    const fn header_fields(self) -> (u8, u8, [u8; 4]) {
        match self {
            Self::DestinationUnreachable { code } => (ICMPV4_TYPE_DEST_UNREACHABLE, code, [0, 0, 0, 0]),
            Self::FragmentationNeeded { next_hop_mtu } => {
                let mtu = next_hop_mtu.to_be_bytes();
                (ICMPV4_TYPE_DEST_UNREACHABLE, ICMPV4_CODE_FRAGMENTATION_NEEDED, [0, 0, mtu[0], mtu[1]])
            }
            Self::TimeExceeded { code } => (ICMPV4_TYPE_TIME_EXCEEDED, code, [0, 0, 0, 0]),
        }
    }
}

/// RFC 4443 / RFC 9484 ICMPv6 error message parameters.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Icmpv6Error {
    #[doc = "Destination Unreachable (Type `1`, caller-supplied `code`, e.g. `0` No Route, `1` Admin Prohibited, `3` Address, `4` Port)."]
    DestinationUnreachable {
        #[doc = "ICMPv6 Destination Unreachable code."]
        code: u8,
    },
    #[doc = "Packet Too Big (Type `2`, Code `0`) carrying the 32-bit next-hop `mtu`."]
    PacketTooBig {
        #[doc = "Next-hop link MTU in bytes."]
        mtu: u32,
    },
    #[doc = "Time Exceeded (Type `3`, `code = 0` for Hop Limit exceeded in transit)."]
    TimeExceeded {
        #[doc = "ICMPv6 Time Exceeded code (`0` for Hop Limit exceeded in transit)."]
        code: u8,
    },
}
impl Icmpv6Error {
    #[inline]
    const fn header_fields(self) -> (u8, u8, [u8; 4]) {
        match self {
            Self::DestinationUnreachable { code } => (ICMPV6_TYPE_DEST_UNREACHABLE, code, [0, 0, 0, 0]),
            Self::PacketTooBig { mtu } => (ICMPV6_TYPE_PACKET_TOO_BIG, 0, mtu.to_be_bytes()),
            Self::TimeExceeded { code } => (ICMPV6_TYPE_TIME_EXCEEDED, code, [0, 0, 0, 0]),
        }
    }
}

#[inline(never)]
fn build_icmpv4_error_dyn(src: Ipv4Addr, invoking_packet: &[u8], error: Icmpv4Error, out: &mut dyn ByteSink) -> Result<usize, IpPacketError> {
    let info = validate_ip_packet(invoking_packet)?;
    let IpAddr::V4(dst) = info.src else {
        return Err(IpPacketError::UnsupportedVersion);
    };
    let embedded = &invoking_packet[..invoking_packet.len().min(ICMPV4_MAX_PACKET_LEN - 28)];
    let total_len = 28 + embedded.len();
    let mut ip_hdr = [0u8; 20];
    ip_hdr[0] = 0x45;
    ip_hdr[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    ip_hdr[8] = 64;
    ip_hdr[9] = IP_PROTOCOL_ICMPV4;
    ip_hdr[12..16].copy_from_slice(&src.octets());
    ip_hdr[16..20].copy_from_slice(&dst.octets());
    let ip_csum = ipv4_checksum(&ip_hdr);
    ip_hdr[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    write_icmp_error(out, &ip_hdr, 0, error.header_fields(), embedded)
}
fn write_icmp_error(out: &mut dyn ByteSink, ip_hdr: &[u8], pseudo_sum: u32, (icmp_type, icmp_code, rest): (u8, u8, [u8; 4]), embedded: &[u8]) -> Result<usize, IpPacketError> {
    let mut icmp_hdr = [icmp_type, icmp_code, 0, 0, rest[0], rest[1], rest[2], rest[3]];
    let sum = ones_complement_sum(ones_complement_sum(pseudo_sum, &icmp_hdr), embedded);
    icmp_hdr[2..4].copy_from_slice(&fold_ones_complement(sum).to_be_bytes());
    let start = out.len();
    if out.try_extend_from_slice(ip_hdr).is_err() || out.try_extend_from_slice(&icmp_hdr).is_err() || out.try_extend_from_slice(embedded).is_err() {
        out.truncate(start);
        return Err(IpPacketError::BufferTooSmall);
    }
    Ok(ip_hdr.len() + 8 + embedded.len())
}
/// Builds a complete RFC 792 / RFC 9484 IPv4 + ICMPv4 error packet addressed to `invoking_packet`'s source IP with accurate RFC 1071 IPv4 and ICMPv4 checksums, capped at 576 bytes total.
///
/// ```
/// use core::net::Ipv4Addr;
/// use marbhttp_h3::masque::{build_icmpv4_time_exceeded, ipv4_checksum, parse_icmp_error_packet};
///
/// let mut invoking: [u8; 20] = [
///     0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x01, 0x11, 0x00, 0x00,
///     192, 0, 2, 10, 198, 51, 100, 1,
/// ];
/// let csum = ipv4_checksum(&invoking);
/// invoking[10..12].copy_from_slice(&csum.to_be_bytes());
/// let mut icmp = Vec::new();
/// let len = build_icmpv4_time_exceeded(Ipv4Addr::new(192, 0, 2, 1), &invoking, &mut icmp).unwrap();
/// assert_eq!(len, icmp.len());
/// let info = parse_icmp_error_packet(&icmp).unwrap();
/// assert_eq!((info.version, info.icmp_type, info.icmp_code), (4, 11, 0));
/// ```
#[inline(always)]
pub fn build_icmpv4_error<S: ByteSink + ?Sized>(src: Ipv4Addr, invoking_packet: &[u8], error: Icmpv4Error, out: &mut S) -> Result<usize, IpPacketError> {
    build_icmpv4_error_dyn(src, invoking_packet, error, &mut as_dyn_sink(out))
}
#[doc = "Builds an ICMPv4 Time Exceeded (Type `11`, Code `0`: TTL exceeded in transit) packet for `invoking_packet`."]
#[inline(always)]
pub fn build_icmpv4_time_exceeded<S: ByteSink + ?Sized>(src: Ipv4Addr, invoking_packet: &[u8], out: &mut S) -> Result<usize, IpPacketError> {
    build_icmpv4_error(src, invoking_packet, Icmpv4Error::TimeExceeded { code: 0 }, out)
}
#[doc = "Builds an ICMPv4 Fragmentation Needed (Type `3`, Code `4`) packet advertising `next_hop_mtu` for `invoking_packet`."]
#[inline(always)]
pub fn build_icmpv4_fragmentation_needed<S: ByteSink + ?Sized>(src: Ipv4Addr, invoking_packet: &[u8], next_hop_mtu: u16, out: &mut S) -> Result<usize, IpPacketError> {
    build_icmpv4_error(src, invoking_packet, Icmpv4Error::FragmentationNeeded { next_hop_mtu }, out)
}
#[doc = "Builds an ICMPv4 Destination Unreachable (Type `3`, `code`) packet for `invoking_packet`."]
#[inline(always)]
pub fn build_icmpv4_dest_unreachable<S: ByteSink + ?Sized>(src: Ipv4Addr, invoking_packet: &[u8], code: u8, out: &mut S) -> Result<usize, IpPacketError> {
    build_icmpv4_error(src, invoking_packet, Icmpv4Error::DestinationUnreachable { code }, out)
}

#[inline(never)]
fn build_icmpv6_error_dyn(src: Ipv6Addr, invoking_packet: &[u8], error: Icmpv6Error, out: &mut dyn ByteSink) -> Result<usize, IpPacketError> {
    let info = validate_ip_packet(invoking_packet)?;
    let IpAddr::V6(dst) = info.src else {
        return Err(IpPacketError::UnsupportedVersion);
    };
    let embedded = &invoking_packet[..invoking_packet.len().min(ICMPV6_MAX_PACKET_LEN - 48)];
    let payload_len = 8 + embedded.len();
    let mut ip_hdr = [0u8; 40];
    ip_hdr[0] = 0x60;
    ip_hdr[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    ip_hdr[6] = IP_PROTOCOL_ICMPV6;
    ip_hdr[7] = 64;
    ip_hdr[8..24].copy_from_slice(&src.octets());
    ip_hdr[24..40].copy_from_slice(&dst.octets());
    write_icmp_error(out, &ip_hdr, icmpv6_pseudo_sum(src, dst, payload_len), error.header_fields(), embedded)
}
#[doc = "Builds a complete RFC 4443 / RFC 9484 IPv6 + ICMPv6 error packet addressed to `invoking_packet`'s source IP with accurate IPv6 pseudo-header checksum, capped at 1280 bytes total."]
#[inline(always)]
pub fn build_icmpv6_error<S: ByteSink + ?Sized>(src: Ipv6Addr, invoking_packet: &[u8], error: Icmpv6Error, out: &mut S) -> Result<usize, IpPacketError> {
    build_icmpv6_error_dyn(src, invoking_packet, error, &mut as_dyn_sink(out))
}
#[doc = "Builds an ICMPv6 Time Exceeded (Type `3`, Code `0`: Hop Limit exceeded in transit) packet for `invoking_packet`."]
#[inline(always)]
pub fn build_icmpv6_time_exceeded<S: ByteSink + ?Sized>(src: Ipv6Addr, invoking_packet: &[u8], out: &mut S) -> Result<usize, IpPacketError> {
    build_icmpv6_error(src, invoking_packet, Icmpv6Error::TimeExceeded { code: 0 }, out)
}
#[doc = "Builds an ICMPv6 Packet Too Big (Type `2`, Code `0`) packet advertising `mtu` for `invoking_packet`."]
#[inline(always)]
pub fn build_icmpv6_packet_too_big<S: ByteSink + ?Sized>(src: Ipv6Addr, invoking_packet: &[u8], mtu: u32, out: &mut S) -> Result<usize, IpPacketError> {
    build_icmpv6_error(src, invoking_packet, Icmpv6Error::PacketTooBig { mtu }, out)
}
#[doc = "Builds an ICMPv6 Destination Unreachable (Type `1`, `code`) packet for `invoking_packet`."]
#[inline(always)]
pub fn build_icmpv6_dest_unreachable<S: ByteSink + ?Sized>(src: Ipv6Addr, invoking_packet: &[u8], code: u8, out: &mut S) -> Result<usize, IpPacketError> {
    build_icmpv6_error(src, invoking_packet, Icmpv6Error::DestinationUnreachable { code }, out)
}

/// Validated metadata extracted from an ICMPv4 or ICMPv6 error packet and its embedded invoking IP header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IcmpErrorInfo {
    #[doc = "IP version (`4` for ICMPv4, `6` for ICMPv6)."]
    pub version: u8,
    #[doc = "ICMPv4 or ICMPv6 error type."]
    pub icmp_type: u8,
    #[doc = "ICMPv4 or ICMPv6 error code."]
    pub icmp_code: u8,
    #[doc = "Four-byte ICMP rest-of-header field (e.g. next-hop MTU)."]
    pub rest_of_header: [u8; 4],
    #[doc = "Validated outer IP header metadata."]
    pub outer: IpPacketInfo,
    #[doc = "Validated embedded invoking IP header metadata (note: `total_len` reflects the invoking header's declared length, which may exceed `invoking_len`)."]
    pub invoking: IpPacketInfo,
    #[doc = "Number of embedded invoking packet bytes actually present in the ICMP error payload."]
    pub invoking_len: usize,
}

fn parse_ip_header_inner(packet: &[u8], require_full_len: bool) -> Result<IpPacketInfo, IpPacketError> {
    let &v_ihl = packet.first().ok_or(IpPacketError::Truncated)?;
    match v_ihl >> 4 {
        4 => {
            bail_if!(packet.len() < 20, IpPacketError::Truncated);
            let ihl = (v_ihl & 0x0f) as usize;
            let header_len = ihl * 4;
            bail_if!(ihl < 5 || header_len > packet.len(), IpPacketError::InvalidHeaderLength);
            let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            bail_if!(total_len < header_len || (require_full_len && total_len != packet.len()), IpPacketError::LengthMismatch);
            bail_if!(!verify_ipv4_checksum(&packet[..header_len]), IpPacketError::InvalidChecksum);
            let src = IpAddr::V4(Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]));
            Ok(IpPacketInfo { version: 4, header_len, total_len, src, dst, ip_protocol: packet[9], ttl: packet[8] })
        }
        6 => {
            bail_if!(packet.len() < 40, IpPacketError::Truncated);
            let total_len = 40 + u16::from_be_bytes([packet[4], packet[5]]) as usize;
            bail_if!(require_full_len && total_len != packet.len(), IpPacketError::LengthMismatch);
            let (Some(src), Some(dst)) = (packet[8..24].first_chunk::<16>(), packet[24..40].first_chunk::<16>()) else {
                return Err(IpPacketError::Truncated);
            };
            Ok(IpPacketInfo { version: 6, header_len: 40, total_len, src: IpAddr::V6(Ipv6Addr::from(*src)), dst: IpAddr::V6(Ipv6Addr::from(*dst)), ip_protocol: packet[6], ttl: packet[7] })
        }
        _ => Err(IpPacketError::UnsupportedVersion),
    }
}

fn parse_invoking_ip_header(expected_version: u8, embedded: &[u8]) -> Result<IpPacketInfo, IpPacketError> {
    let info = parse_ip_header_inner(embedded, false).map_err(|_| IpPacketError::InvalidInvokingPacket)?;
    bail_if!(info.version != expected_version, IpPacketError::InvalidInvokingPacket);
    Ok(info)
}

#[doc = "Validates an ICMPv4 or ICMPv6 error packet (outer IP header, ICMP checksum, ICMP error type, and embedded invoking IP header) in a single zero-allocation pass."]
pub fn parse_icmp_error_packet(packet: &[u8]) -> Result<IcmpErrorInfo, IpPacketError> {
    let outer = validate_ip_packet(packet)?;
    let icmp = &packet[outer.header_len..];
    let Some((&hdr, embedded)) = icmp.split_first_chunk::<8>() else {
        return Err(IpPacketError::NotIcmpError);
    };
    let (icmp_type, icmp_code, rest_of_header) = (hdr[0], hdr[1], [hdr[4], hdr[5], hdr[6], hdr[7]]);
    match (outer.version, outer.ip_protocol) {
        (4, IP_PROTOCOL_ICMPV4) => {
            bail_if!(!matches!(icmp_type, 3 | 4 | 5 | 11 | 12), IpPacketError::NotIcmpError);
            bail_if!(ipv4_checksum(icmp) != 0, IpPacketError::InvalidIcmpChecksum);
        }
        (6, IP_PROTOCOL_ICMPV6) => {
            bail_if!(icmp_type >= 128, IpPacketError::NotIcmpError);
            let (IpAddr::V6(src), IpAddr::V6(dst)) = (outer.src, outer.dst) else {
                return Err(IpPacketError::UnsupportedVersion);
            };
            bail_if!(icmpv6_checksum(src, dst, icmp) != 0, IpPacketError::InvalidIcmpChecksum);
        }
        _ => return Err(IpPacketError::NotIcmpError),
    }
    let invoking = parse_invoking_ip_header(outer.version, embedded)?;
    Ok(IcmpErrorInfo { version: outer.version, icmp_type, icmp_code, rest_of_header, outer, invoking, invoking_len: embedded.len() })
}

#[doc = "Validates a tunneled ICMPv4/ICMPv6 error packet for a CONNECT-IP client per RFC 9484 §6/§9, verifying outer/invoking consistency (`outer.dst == invoking.src`), assigned client IP ownership, and (when non-empty) advertised route authorization to block cross-client ICMP spoofing."]
pub fn validate_tunneled_icmp_error(packet: &[u8], assigned_addresses: &[AssignedAddress], allowed_routes: &[IpAddressRange]) -> Result<IcmpErrorInfo, IpPacketError> {
    let info = parse_icmp_error_packet(packet)?;
    bail_if!(info.outer.dst != info.invoking.src, IpPacketError::SpoofedInvokingPacket);
    bail_if!(!assigned_addresses.iter().any(|a| a.contains(info.invoking.src)), IpPacketError::SpoofedInvokingPacket);
    bail_if!(!allowed_routes.is_empty() && !allowed_routes.iter().any(|r| r.matches(info.invoking.dst, info.invoking.ip_protocol)), IpPacketError::SpoofedInvokingPacket);
    Ok(info)
}

#[doc = "Validates an encapsulated IPv4 or IPv6 packet in a single O(1), allocation-free pass per RFC 9484 §6."]
pub fn validate_ip_packet(packet: &[u8]) -> Result<IpPacketInfo, IpPacketError> {
    parse_ip_header_inner(packet, true)
}

#[doc = "Validates an encapsulated IPv4 or IPv6 packet and decrements its TTL (IPv4) or Hop Limit (IPv6) in O(1) with an incremental RFC 1624 IPv4 header checksum update.\n\nIf TTL or Hop Limit is `<= 1`, returns [`IpPacketError::TtlExpired`] without mutating `packet`."]
pub fn decrement_ip_ttl(packet: &mut [u8]) -> Result<IpPacketInfo, IpPacketError> {
    let mut info = validate_ip_packet(packet)?;
    bail_if!(info.ttl <= 1, IpPacketError::TtlExpired);
    info.ttl -= 1;
    if info.version == 4 {
        packet[8] = info.ttl;
        let sum = (u16::from_be_bytes([packet[10], packet[11]]) as u32) + 0x0100;
        let mut new_csum = ((sum & 0xffff) + (sum >> 16)) as u16;
        if new_csum == 0xffff {
            new_csum = 0;
        }
        packet[10..12].copy_from_slice(&new_csum.to_be_bytes());
    } else {
        packet[7] = info.ttl;
    }
    Ok(info)
}

#[inline]
const fn map_proxy_status_sfv_err(err: SfvError) -> H3Error {
    match err {
        SfvError::Overflow => H3Error::BufferTooSmall,
        _ => H3Error::InvalidHeaderValue,
    }
}

/// RFC 9209 §2.3 standard `Proxy-Status` `error` parameter tokens and recommended HTTP status mappings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProxyErrorType {
    /// RFC 9209 §2.3.1: `dns_timeout` (recommended HTTP `504`).
    DnsTimeout,
    /// RFC 9209 §2.3.2: `dns_error` (recommended HTTP `502`).
    DnsError,
    /// RFC 9209 §2.3.3: `destination_not_found` (recommended HTTP `500`).
    DestinationNotFound,
    /// RFC 9209 §2.3.4: `destination_unavailable` (recommended HTTP `503`).
    DestinationUnavailable,
    /// RFC 9209 §2.3.5: `destination_ip_prohibited` (recommended HTTP `403`).
    DestinationIpProhibited,
    /// RFC 9209 §2.3.6: `destination_ip_unroutable` (recommended HTTP `502`).
    DestinationIpUnroutable,
    /// RFC 9209 §2.3.7: `connection_refused` (recommended HTTP `502`).
    ConnectionRefused,
    /// RFC 9209 §2.3.8: `connection_terminated` (recommended HTTP `502`).
    ConnectionTerminated,
    /// RFC 9209 §2.3.9: `connection_timeout` (recommended HTTP `504`).
    ConnectionTimeout,
    /// RFC 9209 §2.3.10: `connection_read_timeout` (recommended HTTP `504`).
    ConnectionReadTimeout,
    /// RFC 9209 §2.3.11: `connection_write_timeout` (recommended HTTP `504`).
    ConnectionWriteTimeout,
    /// RFC 9209 §2.3.12: `connection_limit_reached` (recommended HTTP `503`).
    ConnectionLimitReached,
    /// RFC 9209 §2.3.13: `tls_protocol_error` (recommended HTTP `502`).
    TlsProtocolError,
    /// RFC 9209 §2.3.14: `tls_certificate_error` (recommended HTTP `502`).
    TlsCertificateError,
    /// RFC 9209 §2.3.15: `http_request_denied` (recommended HTTP `403`).
    HttpRequestDenied,
    /// RFC 9209 §2.3.16: `http_request_error` (recommended HTTP `400`).
    HttpRequestError,
    /// RFC 9209 §2.3.17: `http_response_incomplete` (recommended HTTP `502`).
    HttpResponseIncomplete,
    /// RFC 9209 §2.3.18: `http_response_header_section_size` (recommended HTTP `502`).
    HttpResponseHeaderSectionSize,
    /// RFC 9209 §2.3.19: `http_response_header_size` (recommended HTTP `502`).
    HttpResponseHeaderSize,
    /// RFC 9209 §2.3.20: `http_response_body_size` (recommended HTTP `502`).
    HttpResponseBodySize,
    /// RFC 9209 §2.3.21: `http_response_trailer_section_size` (recommended HTTP `502`).
    HttpResponseTrailerSectionSize,
    /// RFC 9209 §2.3.22: `http_response_trailer_size` (recommended HTTP `502`).
    HttpResponseTrailerSize,
    /// RFC 9209 §2.3.23: `http_response_transfer_coding` (recommended HTTP `502`).
    HttpResponseTransferCoding,
    /// RFC 9209 §2.3.24: `http_response_content_coding` (recommended HTTP `502`).
    HttpResponseContentCoding,
    /// RFC 9209 §2.3.25: `http_response_timeout` (recommended HTTP `504`).
    HttpResponseTimeout,
    /// RFC 9209 §2.3.26: `http_upgrade_failed` (recommended HTTP `502`).
    HttpUpgradeFailed,
    /// RFC 9209 §2.3.27: `http_protocol_error` (recommended HTTP `502`).
    HttpProtocolError,
    /// RFC 9209 §2.3.28: `proxy_internal_response` (recommended HTTP `500`).
    ProxyInternalResponse,
    /// RFC 9209 §2.3.29: `proxy_internal_error` (recommended HTTP `500`).
    ProxyInternalError,
    /// RFC 9209 §2.3.30: `proxy_configuration_error` (recommended HTTP `500`).
    ProxyConfigurationError,
    /// RFC 9209 §2.3.31: `proxy_loop_detected` (recommended HTTP `502`).
    ProxyLoopDetected,
}

impl ProxyErrorType {
    #[doc = "Returns the RFC 9209 §2.3 wire token string for this proxy error type in O(1)."]
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DnsTimeout => "dns_timeout",
            Self::DnsError => "dns_error",
            Self::DestinationNotFound => "destination_not_found",
            Self::DestinationUnavailable => "destination_unavailable",
            Self::DestinationIpProhibited => "destination_ip_prohibited",
            Self::DestinationIpUnroutable => "destination_ip_unroutable",
            Self::ConnectionRefused => "connection_refused",
            Self::ConnectionTerminated => "connection_terminated",
            Self::ConnectionTimeout => "connection_timeout",
            Self::ConnectionReadTimeout => "connection_read_timeout",
            Self::ConnectionWriteTimeout => "connection_write_timeout",
            Self::ConnectionLimitReached => "connection_limit_reached",
            Self::TlsProtocolError => "tls_protocol_error",
            Self::TlsCertificateError => "tls_certificate_error",
            Self::HttpRequestDenied => "http_request_denied",
            Self::HttpRequestError => "http_request_error",
            Self::HttpResponseIncomplete => "http_response_incomplete",
            Self::HttpResponseHeaderSectionSize => "http_response_header_section_size",
            Self::HttpResponseHeaderSize => "http_response_header_size",
            Self::HttpResponseBodySize => "http_response_body_size",
            Self::HttpResponseTrailerSectionSize => "http_response_trailer_section_size",
            Self::HttpResponseTrailerSize => "http_response_trailer_size",
            Self::HttpResponseTransferCoding => "http_response_transfer_coding",
            Self::HttpResponseContentCoding => "http_response_content_coding",
            Self::HttpResponseTimeout => "http_response_timeout",
            Self::HttpUpgradeFailed => "http_upgrade_failed",
            Self::HttpProtocolError => "http_protocol_error",
            Self::ProxyInternalResponse => "proxy_internal_response",
            Self::ProxyInternalError => "proxy_internal_error",
            Self::ProxyConfigurationError => "proxy_configuration_error",
            Self::ProxyLoopDetected => "proxy_loop_detected",
        }
    }

    #[doc = "Returns the RFC 9209 §2.3 wire token bytes for this proxy error type in O(1)."]
    #[inline]
    pub const fn as_bytes(self) -> &'static [u8] {
        self.as_str().as_bytes()
    }

    #[doc = "Parses an RFC 9209 §2.3 wire token into a [`ProxyErrorType`], returning `None` for unknown extension tokens."]
    #[inline]
    pub fn from_token(token: &[u8]) -> Option<Self> {
        match token {
            b"dns_timeout" => Some(Self::DnsTimeout),
            b"dns_error" => Some(Self::DnsError),
            b"destination_not_found" => Some(Self::DestinationNotFound),
            b"destination_unavailable" => Some(Self::DestinationUnavailable),
            b"destination_ip_prohibited" => Some(Self::DestinationIpProhibited),
            b"destination_ip_unroutable" => Some(Self::DestinationIpUnroutable),
            b"connection_refused" => Some(Self::ConnectionRefused),
            b"connection_terminated" => Some(Self::ConnectionTerminated),
            b"connection_timeout" => Some(Self::ConnectionTimeout),
            b"connection_read_timeout" => Some(Self::ConnectionReadTimeout),
            b"connection_write_timeout" => Some(Self::ConnectionWriteTimeout),
            b"connection_limit_reached" => Some(Self::ConnectionLimitReached),
            b"tls_protocol_error" => Some(Self::TlsProtocolError),
            b"tls_certificate_error" => Some(Self::TlsCertificateError),
            b"http_request_denied" => Some(Self::HttpRequestDenied),
            b"http_request_error" => Some(Self::HttpRequestError),
            b"http_response_incomplete" => Some(Self::HttpResponseIncomplete),
            b"http_response_header_section_size" => Some(Self::HttpResponseHeaderSectionSize),
            b"http_response_header_size" => Some(Self::HttpResponseHeaderSize),
            b"http_response_body_size" => Some(Self::HttpResponseBodySize),
            b"http_response_trailer_section_size" => Some(Self::HttpResponseTrailerSectionSize),
            b"http_response_trailer_size" => Some(Self::HttpResponseTrailerSize),
            b"http_response_transfer_coding" => Some(Self::HttpResponseTransferCoding),
            b"http_response_content_coding" => Some(Self::HttpResponseContentCoding),
            b"http_response_timeout" => Some(Self::HttpResponseTimeout),
            b"http_upgrade_failed" => Some(Self::HttpUpgradeFailed),
            b"http_protocol_error" => Some(Self::HttpProtocolError),
            b"proxy_internal_response" => Some(Self::ProxyInternalResponse),
            b"proxy_internal_error" => Some(Self::ProxyInternalError),
            b"proxy_configuration_error" => Some(Self::ProxyConfigurationError),
            b"proxy_loop_detected" => Some(Self::ProxyLoopDetected),
            _ => None,
        }
    }

    #[doc = "Returns the RFC 9209 §2.3 recommended HTTP status code (`400`, `403`, `500`, `502`, `503`, or `504`) in O(1)."]
    #[inline]
    pub const fn recommended_status_code(self) -> u16 {
        match self {
            Self::HttpRequestError => 400,
            Self::DestinationIpProhibited | Self::HttpRequestDenied => 403,
            Self::DestinationNotFound | Self::ProxyInternalResponse | Self::ProxyInternalError | Self::ProxyConfigurationError => 500,
            Self::DestinationUnavailable | Self::ConnectionLimitReached => 503,
            Self::DnsTimeout | Self::ConnectionTimeout | Self::ConnectionReadTimeout | Self::ConnectionWriteTimeout | Self::HttpResponseTimeout => 504,
            Self::DnsError
            | Self::DestinationIpUnroutable
            | Self::ConnectionRefused
            | Self::ConnectionTerminated
            | Self::TlsProtocolError
            | Self::TlsCertificateError
            | Self::HttpResponseIncomplete
            | Self::HttpResponseHeaderSectionSize
            | Self::HttpResponseHeaderSize
            | Self::HttpResponseBodySize
            | Self::HttpResponseTrailerSectionSize
            | Self::HttpResponseTrailerSize
            | Self::HttpResponseTransferCoding
            | Self::HttpResponseContentCoding
            | Self::HttpUpgradeFailed
            | Self::HttpProtocolError
            | Self::ProxyLoopDetected => 502,
        }
    }

    #[doc = "Returns the RFC 9209 §2.3 recommended HTTP status code as an ASCII byte slice (e.g. `b\"502\"`) in O(1)."]
    #[inline]
    pub const fn recommended_status_bytes(self) -> &'static [u8] {
        match self.recommended_status_code() {
            400 => b"400",
            403 => b"403",
            500 => b"500",
            503 => b"503",
            504 => b"504",
            _ => b"502",
        }
    }
}

impl fmt::Display for ProxyErrorType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// RFC 9209 §2 proxy identifier in a `Proxy-Status` Structured Field List member (either a Token or String).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ProxyId<'a> {
    /// RFC 9651 Token proxy identifier (e.g. `example-proxy`).
    Token(Cow<'a, str>),
    /// RFC 9651 String proxy identifier (e.g. `"Example Proxy"`).
    String(Cow<'a, str>),
}

impl<'a> ProxyId<'a> {
    #[doc = "Returns the proxy identifier as a string slice."]
    #[inline]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Token(s) | Self::String(s) => s.as_ref(),
        }
    }
}

/// A single hop entry in an RFC 9209 `Proxy-Status` Structured Field List.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProxyStatusEntry<'a> {
    #[doc = "Proxy identifier (RFC 9651 Token or String)."]
    pub proxy: ProxyId<'a>,
    #[doc = "RFC 9209 §2.1.1 `error` parameter (standard [`ProxyErrorType`] token, if present and recognized)."]
    pub error: Option<ProxyErrorType>,
    #[doc = "RFC 9209 §2.1.2 `next-hop` parameter (hostname, IP, or `host:port`)."]
    pub next_hop: Option<Cow<'a, str>>,
    #[doc = "RFC 9209 §2.1.3 `next-protocol` parameter (raw ALPN protocol identifier bytes, wire-encoded as an SFV Byte Sequence)."]
    pub next_protocol: Option<Cow<'a, [u8]>>,
    #[doc = "RFC 9209 §2.1.4 `received-status` parameter (HTTP status code received from the next hop, `100..=999`)."]
    pub received_status: Option<u16>,
    #[doc = "RFC 9209 §2.1.5 `details` parameter (human-readable diagnostic string)."]
    pub details: Option<Cow<'a, str>>,
    #[doc = "RFC 9209 §2.3.2 `rcode` extra parameter for `dns_error` (e.g. `\"NXDOMAIN\"`, `\"SERVFAIL\"`)."]
    pub rcode: Option<Cow<'a, str>>,
}

#[inline]
fn is_sfv_token_str(s: &str) -> bool {
    let b = s.as_bytes();
    let Some(&first) = b.first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'*') {
        return false;
    }
    b[1..].iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~' | b':' | b'/'))
}

impl<'a> ProxyStatusEntry<'a> {
    #[doc = "Creates a new [`ProxyStatusEntry`], choosing [`ProxyId::Token`] when `proxy` is a valid RFC 9651 Token and [`ProxyId::String`] otherwise."]
    #[inline]
    pub fn new(proxy: impl Into<Cow<'a, str>>) -> Self {
        let proxy = proxy.into();
        let id = if is_sfv_token_str(proxy.as_ref()) { ProxyId::Token(proxy) } else { ProxyId::String(proxy) };
        Self::from_id(id)
    }

    #[doc = "Creates a new [`ProxyStatusEntry`] with an explicit [`ProxyId::Token`]."]
    #[inline]
    pub fn with_token(token: impl Into<Cow<'a, str>>) -> Self {
        Self::from_id(ProxyId::Token(token.into()))
    }

    #[doc = "Creates a new [`ProxyStatusEntry`] with an explicit [`ProxyId::String`]."]
    #[inline]
    pub fn with_string(name: impl Into<Cow<'a, str>>) -> Self {
        Self::from_id(ProxyId::String(name.into()))
    }

    #[inline]
    const fn from_id(proxy: ProxyId<'a>) -> Self {
        Self { proxy, error: None, next_hop: None, next_protocol: None, received_status: None, details: None, rcode: None }
    }

    #[doc = "Sets the RFC 9209 `error` parameter."]
    #[inline]
    pub const fn with_error(mut self, error: ProxyErrorType) -> Self {
        self.error = Some(error);
        self
    }

    #[doc = "Sets the RFC 9209 `next-hop` parameter."]
    #[inline]
    pub fn with_next_hop(mut self, next_hop: impl Into<Cow<'a, str>>) -> Self {
        self.next_hop = Some(next_hop.into());
        self
    }

    #[doc = "Sets the RFC 9209 `next-protocol` parameter (raw ALPN bytes, e.g. `b\"h3\"`)."]
    #[inline]
    pub fn with_next_protocol(mut self, next_protocol: impl Into<Cow<'a, [u8]>>) -> Self {
        self.next_protocol = Some(next_protocol.into());
        self
    }

    #[doc = "Sets the RFC 9209 `received-status` parameter (`100..=999`)."]
    #[inline]
    pub const fn with_received_status(mut self, status: u16) -> Self {
        self.received_status = Some(status);
        self
    }

    #[doc = "Sets the RFC 9209 `details` parameter."]
    #[inline]
    pub fn with_details(mut self, details: impl Into<Cow<'a, str>>) -> Self {
        self.details = Some(details.into());
        self
    }

    #[doc = "Sets the RFC 9209 §2.3.2 `rcode` parameter (for `dns_error`)."]
    #[inline]
    pub fn with_rcode(mut self, rcode: impl Into<Cow<'a, str>>) -> Self {
        self.rcode = Some(rcode.into());
        self
    }

    #[doc = "Returns the RFC 9209 recommended HTTP status code for [`Self::error`], defaulting to `502` when no error is set."]
    #[inline]
    pub const fn recommended_status_code(&self) -> u16 {
        match self.error {
            Some(err) => err.recommended_status_code(),
            None => 502,
        }
    }

    #[doc = "Returns the RFC 9209 recommended HTTP status code bytes for [`Self::error`], defaulting to `b\"502\"` when no error is set."]
    #[inline]
    pub const fn recommended_status_bytes(&self) -> &'static [u8] {
        match self.error {
            Some(err) => err.recommended_status_bytes(),
            None => b"502",
        }
    }
}

fn encode_proxy_status_entry_into(entry: &ProxyStatusEntry<'_>, sink: &mut dyn ByteSink) -> Result<(), H3Error> {
    let bare = match &entry.proxy {
        ProxyId::Token(s) => BareItem::Token(s.as_bytes()),
        ProxyId::String(s) => BareItem::String(s.as_bytes()),
    };

    let mut stack_b64 = [0u8; 64];
    let mut heap_b64 = Vec::new();
    let mut params: [ParamEntry<'_>; 6] = [(b"", BareItem::Boolean(false)); 6];
    let mut n_params = 0usize;

    if let Some(err) = entry.error {
        params[n_params] = (b"error", BareItem::Token(err.as_bytes()));
        n_params += 1;
    }
    if let Some(ref next_hop) = entry.next_hop {
        params[n_params] = (b"next-hop", BareItem::String(next_hop.as_bytes()));
        n_params += 1;
    }
    if let Some(ref next_proto) = entry.next_protocol {
        let raw = next_proto.as_ref();
        let b64_slice: &[u8] = if raw.is_empty() {
            b""
        } else if raw.len() <= 48 {
            let written = base64::encode_standard(raw, &mut stack_b64);
            &stack_b64[..written]
        } else {
            let b64_len = raw.len().div_ceil(3).checked_mul(4).ok_or(H3Error::InvalidHeaderValue)?;
            heap_b64.resize(b64_len, 0);
            let written = base64::encode_standard(raw, &mut heap_b64);
            &heap_b64[..written]
        };
        params[n_params] = (b"next-protocol", BareItem::ByteSequence(b64_slice));
        n_params += 1;
    }
    if let Some(status) = entry.received_status {
        bail_if!(!(100..=999).contains(&status), H3Error::InvalidHeaderValue);
        params[n_params] = (b"received-status", BareItem::Integer(status as i64));
        n_params += 1;
    }
    if let Some(ref details) = entry.details {
        params[n_params] = (b"details", BareItem::String(details.as_bytes()));
        n_params += 1;
    }
    if let Some(ref rcode) = entry.rcode {
        params[n_params] = (b"rcode", BareItem::String(rcode.as_bytes()));
        n_params += 1;
    }

    sfv::encode_item(bare, &params[..n_params], sink).map_err(map_proxy_status_sfv_err)?;
    Ok(())
}

#[inline(never)]
fn encode_proxy_status_entry_dyn(entry: &ProxyStatusEntry<'_>, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
    write_atomic(out, |sink| encode_proxy_status_entry_into(entry, sink))
}

#[doc = "Transactionally encodes a single [`ProxyStatusEntry`] as an RFC 9209 / RFC 9651 Structured Field Item into `out`."]
#[inline(always)]
pub fn encode_proxy_status_entry<S: ByteSink + ?Sized>(entry: &ProxyStatusEntry<'_>, out: &mut S) -> Result<usize, H3Error> {
    encode_proxy_status_entry_dyn(entry, &mut as_dyn_sink(out))
}

#[inline(never)]
fn encode_proxy_status_dyn(entries: &[ProxyStatusEntry<'_>], out: &mut dyn ByteSink) -> Result<usize, H3Error> {
    bail_if!(entries.is_empty(), H3Error::InvalidHeaderValue);
    write_atomic(out, |sink| {
        for (idx, entry) in entries.iter().enumerate() {
            if idx > 0 {
                sink.try_extend_from_slice(b", ")?;
            }
            encode_proxy_status_entry_into(entry, sink)?;
        }
        Ok(())
    })
}

#[doc = "Transactionally encodes a non-empty slice of [`ProxyStatusEntry`] hops as an RFC 9209 `Proxy-Status` Structured Field List into `out`."]
#[inline(always)]
pub fn encode_proxy_status<S: ByteSink + ?Sized>(entries: &[ProxyStatusEntry<'_>], out: &mut S) -> Result<usize, H3Error> {
    encode_proxy_status_dyn(entries, &mut as_dyn_sink(out))
}

fn unescape_sfv_str<'a>(raw: &'a [u8]) -> Result<Cow<'a, str>, H3Error> {
    if raw.contains(&b'\\') {
        let mut buf = Vec::with_capacity(raw.len());
        sfv::unescape_string(raw, &mut buf).map_err(map_proxy_status_sfv_err)?;
        let s = String::from_utf8(buf).map_err(|_| H3Error::InvalidHeaderValue)?;
        Ok(Cow::Owned(s))
    } else {
        let s = core::str::from_utf8(raw).map_err(|_| H3Error::InvalidHeaderValue)?;
        Ok(Cow::Borrowed(s))
    }
}

#[doc = "Parses an RFC 9209 `Proxy-Status` Structured Field List in a single pass.\n\nExtracts each proxy hop (Token or String) and known parameters (`error`, `next-hop`, `next-protocol`, `received-status`, `details`, `rcode`), tolerating unknown extension parameters and unknown `error` tokens while rejecting empty lists, inner lists, invalid parameter types, or malformed RFC 9651 syntax with [`H3Error::InvalidHeaderValue`]."]
pub fn parse_proxy_status(header_value: &[u8]) -> Result<Vec<ProxyStatusEntry<'_>>, H3Error> {
    let mut entries = Vec::new();
    for member in sfv::parse_list(header_value) {
        let member = member.map_err(map_proxy_status_sfv_err)?;
        let ListMember::Item(item) = member else {
            return Err(H3Error::InvalidHeaderValue);
        };
        let proxy = match item.bare {
            BareItem::Token(raw) => ProxyId::Token(Cow::Borrowed(core::str::from_utf8(raw).map_err(|_| H3Error::InvalidHeaderValue)?)),
            BareItem::String(raw) => ProxyId::String(unescape_sfv_str(raw)?),
            _ => return Err(H3Error::InvalidHeaderValue),
        };
        let mut entry = ProxyStatusEntry::from_id(proxy);
        for (key, val) in item.params.iter() {
            match key {
                b"error" => {
                    let BareItem::Token(tok) = val else {
                        return Err(H3Error::InvalidHeaderValue);
                    };
                    entry.error = ProxyErrorType::from_token(tok);
                }
                b"next-hop" => match val {
                    BareItem::String(raw) => entry.next_hop = Some(unescape_sfv_str(raw)?),
                    BareItem::Token(raw) => entry.next_hop = Some(Cow::Borrowed(core::str::from_utf8(raw).map_err(|_| H3Error::InvalidHeaderValue)?)),
                    _ => return Err(H3Error::InvalidHeaderValue),
                },
                b"next-protocol" => match val {
                    BareItem::Token(raw) => entry.next_protocol = Some(Cow::Borrowed(raw)),
                    BareItem::ByteSequence(raw) => {
                        if raw.is_empty() {
                            entry.next_protocol = Some(Cow::Borrowed(&[]));
                        } else {
                            let max_len = (raw.len() / 4) * 3;
                            let mut decoded = alloc::vec![0u8; max_len];
                            let (dec_len, bad) = base64::decode_standard_ct(raw, &mut decoded).ok_or(H3Error::InvalidHeaderValue)?;
                            bail_if!(bad != 0, H3Error::InvalidHeaderValue);
                            decoded.truncate(dec_len);
                            entry.next_protocol = Some(Cow::Owned(decoded));
                        }
                    }
                    _ => return Err(H3Error::InvalidHeaderValue),
                },
                b"received-status" => {
                    let BareItem::Integer(code) = val else {
                        return Err(H3Error::InvalidHeaderValue);
                    };
                    bail_if!(!(100..=999).contains(&code), H3Error::InvalidHeaderValue);
                    entry.received_status = Some(code as u16);
                }
                b"details" => {
                    let BareItem::String(raw) = val else {
                        return Err(H3Error::InvalidHeaderValue);
                    };
                    entry.details = Some(unescape_sfv_str(raw)?);
                }
                b"rcode" => {
                    let BareItem::String(raw) = val else {
                        return Err(H3Error::InvalidHeaderValue);
                    };
                    entry.rcode = Some(unescape_sfv_str(raw)?);
                }
                _ => {}
            }
        }
        entries.push(entry);
    }
    bail_if!(entries.is_empty(), H3Error::InvalidHeaderValue);
    Ok(entries)
}

#[doc = "Builds RFC 9209 MASQUE error response headers pairing the recommended HTTP `:status` for `error` with a pre-encoded `proxy-status` header value."]
#[inline]
pub const fn masque_error_response_headers(error: ProxyErrorType, encoded_proxy_status: &[u8]) -> [(&[u8], &[u8]); 2] {
    [(b":status", error.recommended_status_bytes()), (PROXY_STATUS_HEADER, encoded_proxy_status)]
}

#[doc = "Transactionally encodes `entry` into `out` as an RFC 9209 `Proxy-Status` header value and returns `(recommended_status_bytes, bytes_written)` for constructing a MASQUE error response."]
#[inline]
pub fn encode_masque_error_response<S: ByteSink + ?Sized>(entry: &ProxyStatusEntry<'_>, out: &mut S) -> Result<(&'static [u8], usize), H3Error> {
    let written = encode_proxy_status_entry(entry, out)?;
    Ok((entry.recommended_status_bytes(), written))
}
