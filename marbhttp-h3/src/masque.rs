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
    sfv::{self, BareItem, ParamEntry, SfvError},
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

/// Decodes a single-pass MASQUE datagram payload (`Context ID` VarInt + payload) per RFC 9298 §5 / RFC 9484 §6.
#[inline]
pub fn decode_masque_datagram(buf: &[u8]) -> Result<(u64, &[u8]), H3Error> {
    let (context_id, n) = decode_varint(buf).map_err(|_| H3Error::FrameError)?;
    Ok((context_id, &buf[n..]))
}
/// Decodes a MASQUE datagram payload, returning `Ok(Some(payload))` for Context ID `0x00` and `Ok(None)` for unknown non-zero contexts.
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
    /// Request ID correlating with an `ADDRESS_REQUEST` (`0` if unsolicited).
    pub request_id: u64,
    /// Assigned IPv4 or IPv6 network address (all host bits zero).
    pub addr: IpAddr,
    /// Prefix length in bits (`1..=32` for IPv4, `1..=128` for IPv6).
    pub prefix_len: u8,
}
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
/// A single inclusive IP address range entry from an RFC 9484 §4.7.3 `ROUTE_ADVERTISEMENT` capsule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpAddressRange {
    /// Inclusive starting IPv4 or IPv6 address.
    pub start: IpAddr,
    /// Inclusive ending IPv4 or IPv6 address (same IP version as `start`, `start <= end`).
    pub end: IpAddr,
    /// IP protocol number (`0` matches all IP protocols).
    pub ip_protocol: u8,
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
    AssignedAddressIter, AssignedAddress, "Zero-allocation borrowing iterator over validated [`AssignedAddress`] entries." => |b: &mut &[u8]| next_addr_entry(b).map(|(request_id, addr, prefix_len)| AssignedAddress { request_id, addr, prefix_len });
    RequestedAddressIter, RequestedAddress, "Zero-allocation borrowing iterator over validated [`RequestedAddress`] entries." => |b: &mut &[u8]| next_addr_entry(b).map(|(request_id, addr, prefix_len)| RequestedAddress { request_id, addr, prefix_len });
    IpAddressRangeIter, IpAddressRange, "Zero-allocation borrowing iterator over validated [`IpAddressRange`] entries." => |b: &mut &[u8]| { let (range, rest) = decode_route_entry(b)?; *b = rest; Some(range) };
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
/// Validates and decodes an RFC 9484 IP-proxying [`IpCapsule`] from a decoded HTTP [`Capsule`].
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

static MASQUE_BYTE_FLAGS: marbhttp_header_secure::Aligned64<[u8; 256]> = {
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
    marbhttp_header_secure::Aligned64(t)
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
        bail_if!(request_target.is_empty() || has_invalid_uri_chars(request_target) || has_dot_segments(request_target), H3Error::InvalidPseudoHeader);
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
fn format_u64_stack(value: u64, buf: &mut [u8]) -> Result<&str, H3Error> {
    let len = write_u64_slice(value, buf).unwrap_or(0);
    core::str::from_utf8(&buf[..len]).map_err(|_| H3Error::InvalidPseudoHeader)
}
/// Expands an RFC 9298 §3 CONNECT-UDP URI template (RFC 6570 Level 1) containing `{target_host}` and `{target_port}`.
///
/// Percent-encodes `target_host` (including IPv6 `:` characters; surrounding `[...]` brackets if present are stripped
/// before encoding). Rejects empty templates/hosts, port `0`, invalid URI characters, adjacent variables, dot-segment
/// path traversal (`.` / `..` or `%2e` equivalents), unclosed/stray braces, unknown or duplicate variables, or
/// templates missing either required variable.
pub fn expand_connect_udp_template(template: &str, target_host: &str, target_port: u16) -> Result<String, H3Error> {
    bail_if!(target_host.is_empty() || target_port == 0, H3Error::InvalidPseudoHeader);
    let host = target_host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(target_host);
    bail_if!(host.is_empty() || host.as_bytes().iter().any(|&b| (MASQUE_BYTE_FLAGS.0[b as usize] & BF_BRACKET) != 0) || is_dot_segment(host.as_bytes()), H3Error::InvalidPseudoHeader);
    let parts = parse_two_var_template(template, "target_host", "target_port", true)?;
    let enc_host = percent_encode_cow(host.as_bytes(), EncodeSet::Unreserved);
    let enc_host = core::str::from_utf8(&enc_host).map_err(|_| H3Error::InvalidPseudoHeader)?;
    let mut port_buf = [0u8; 5];
    let port_str = format_u64_stack(target_port as u64, &mut port_buf)?;
    parts.expand(enc_host, port_str)
}

/// Parsed and validated RFC 9298 §3 `CONNECT-UDP` target (`target_host`, `target_port`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConnectUdpTarget {
    /// Percent-decoded, validated target host (IPv4 literal, unbracketed IPv6 literal, or DNS `reg-name`).
    pub host: String,
    /// Validated target UDP port (`1..=65535`).
    pub port: u16,
}
impl ConnectUdpTarget {
    /// Returns the parsed [`IpAddr`] if [`Self::host`] is an IPv4 or IPv6 literal, or `None` for a domain name.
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
fn parse_connect_udp_port(raw: &str) -> Result<u16, H3Error> {
    let b = raw.as_bytes();
    bail_if!(b.first() == Some(&b'0'), H3Error::InvalidPseudoHeader);
    match marbhttp_header_secure::uri::_parse_port_tail(b, 0, false) {
        Some((Some(port), end)) if port != 0 && end == b.len() => Ok(port),
        _ => Err(H3Error::InvalidPseudoHeader),
    }
}
fn parse_ipv6_authority(bracketed: &[u8]) -> Result<&[u8], H3Error> {
    use marbhttp_header_secure::uri::{parse_authority_bytes, HostKind};
    let auth = parse_authority_bytes(bracketed).map_err(|_| H3Error::InvalidPseudoHeader)?;
    bail_if!(auth.kind() != HostKind::Ipv6 || auth.port().is_some(), H3Error::InvalidPseudoHeader);
    Ok(auth.host_unbracketed(bracketed))
}
fn validate_connect_udp_host(host: &str) -> Result<&str, H3Error> {
    use marbhttp_header_secure::uri::{_fast_canonical_ipv4, parse_authority_bytes, HostKind};
    let b = host.as_bytes();
    bail_if!(b.is_empty() || b.len() > 255, H3Error::InvalidPseudoHeader);
    if _fast_canonical_ipv4(b) {
        return Ok(host);
    }
    if b[0] == b'[' {
        return core::str::from_utf8(parse_ipv6_authority(b)?).map_err(|_| H3Error::InvalidPseudoHeader);
    }
    if b.contains(&b':') {
        bail_if!(b.len() > 45, H3Error::InvalidPseudoHeader);
        let mut bracketed = [0u8; 47];
        bracketed[0] = b'[';
        bracketed[1..1 + b.len()].copy_from_slice(b);
        bracketed[1 + b.len()] = b']';
        parse_ipv6_authority(&bracketed[..b.len() + 2])?;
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
/// Server-side RFC 9298 §3 `CONNECT-UDP` URI-template parser extracting and validating `(target_host, target_port)`
/// from `request_target`.
///
/// Matches `template` literals strictly, percent-decodes `target_host`, normalizes bracketed IPv6 literals to
/// canonical unbracketed form, and rejects path traversal (`.` / `..` / `%2e`), path/query smuggling delimiters,
/// duplicate or missing template variables, invalid ports (`0`, `> 65535`, leading zeros, non-digits), invalid
/// percent-encoding, and non-IPv4/IPv6/DNS hosts (including `host:port` smuggling).
pub fn parse_connect_udp_template(template: &str, request_target: &str) -> Result<ConnectUdpTarget, H3Error> {
    let tpl = parse_two_var_template(template, "target_host", "target_port", true)?;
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
/// Builds RFC 9297/9298/9484 `200` Extended CONNECT response headers with `capsule-protocol: ?1`.
#[inline]
pub const fn masque_response_headers() -> [(&'static [u8], &'static [u8]); 2] {
    [(b":status", b"200"), CAPSULE_PROTOCOL_HEADER]
}

/// Parsed and validated RFC 9484 §3 `CONNECT-IP` target (`target`, `ip_protocol`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConnectIpTarget {
    /// Percent-decoded, validated target (IPv4, unbracketed IPv6, CIDR prefix, or DNS hostname), or `None` for wildcard `*` / static templates.
    pub target: Option<String>,
    /// Validated IP protocol number (`0..=255`), or `None` for wildcard `*` / templates without `{ipproto}`.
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

/// Expands an RFC 9484 §3 CONNECT-IP URI template (RFC 6570 Level 1) supporting static paths, `{target}`, and
/// `{ipproto}`.
///
/// Percent-encodes reserved characters in `target` (such as IPv6 `:` and CIDR `/`), substitutes `*` for `None` when a
/// variable is present, and rejects invalid URI characters, adjacent variables, dot-segment traversal, or invalid
/// targets.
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
            Some(p) => format_u64_stack(p as u64, &mut proto_buf)?,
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
    let ip_protocol = raw_proto.filter(|&p| p != "*").map(parse_strict_u8).transpose()?;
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
    /// IP version (`4` or `6`).
    pub version: u8,
    /// IP header length in bytes (`20..=60` for IPv4, `40` for IPv6).
    pub header_len: usize,
    /// Total packet length in bytes (matches the validated slice length).
    pub total_len: usize,
    /// Source IPv4 or IPv6 address.
    pub src: IpAddr,
    /// Destination IPv4 or IPv6 address.
    pub dst: IpAddr,
    /// IPv4 Protocol or IPv6 Next Header number.
    pub ip_protocol: u8,
    /// IPv4 TTL or IPv6 Hop Limit (post-decrement value when returned from [`decrement_ip_ttl`]).
    pub ttl: u8,
}

marbhttp_header_secure::doc_err_enum! {
    /// Validation or forwarding error returned by [`validate_ip_packet`] and [`decrement_ip_ttl`].
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum IpPacketError {
        Truncated => "Packet slice was shorter than the minimum IPv4 (20 bytes) or IPv6 (40 bytes) header.", "IP packet is truncated";
        UnsupportedVersion => "IP version nibble was neither `4` nor `6`.", "unsupported IP version";
        InvalidHeaderLength => "IPv4 IHL was `< 5` or exceeded the packet slice length.", "invalid IPv4 header length";
        LengthMismatch => "IPv4 Total Length or IPv6 `40 + Payload Length` did not equal the packet slice length.", "IP packet length mismatch";
        InvalidChecksum => "IPv4 header 16-bit one's-complement checksum was invalid.", "invalid IPv4 header checksum";
        TtlExpired => "IPv4 TTL or IPv6 Hop Limit was `<= 1` and cannot be forwarded.", "IP packet TTL/Hop Limit expired";
        BufferTooSmall => "Output [`ByteSink`] did not have enough capacity to write the IP/ICMP packet.", "output buffer too small";
        NotIcmpError => "Packet was not an ICMPv4 or ICMPv6 error message.", "packet is not an ICMPv4 or ICMPv6 error message";
        InvalidIcmpChecksum => "ICMPv4 or ICMPv6 16-bit one's-complement checksum was invalid.", "invalid ICMPv4 or ICMPv6 checksum";
        InvalidInvokingPacket => "Embedded invoking IP packet inside an ICMP error was malformed or mismatched the outer IP version.", "malformed or mismatched invoking IP packet in ICMP error";
        SpoofedInvokingPacket => "Embedded invoking IP packet failed outer-destination, assigned-address, or route-authorization anti-spoofing checks.", "invoking IP packet failed anti-spoofing validation";
        AddressNotAssigned => "IP packet source or destination address does not belong to any address assigned to this `connect-ip` session.", "IP address not assigned to connect-ip session";
        RouteNotPermitted => "IP packet destination or protocol is not permitted by any advertised route on this `connect-ip` session.", "IP route not permitted by connect-ip session";
    }
}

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
/// Computes the RFC 1071 16-bit one's-complement internet checksum over `data` (used by IPv4 headers and ICMPv4 messages).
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
/// Computes the RFC 4443 §2.3 / RFC 8200 §8.1 ICMPv6 checksum over the IPv6 pseudo-header (`src`, `dst`, `icmpv6_packet.len()`, `58`) and `icmpv6_packet`.
#[inline]
pub fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, icmpv6_packet: &[u8]) -> u16 {
    fold_ones_complement(ones_complement_sum(icmpv6_pseudo_sum(src, dst, icmpv6_packet.len()), icmpv6_packet))
}

/// RFC 792 / RFC 1191 / RFC 9484 ICMPv4 error message parameters.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Icmpv4Error {
    /// Destination Unreachable (Type `3`, caller-supplied `code`, e.g. `0` Net, `1` Host, `3` Port, `13` Admin Prohibited).
    DestinationUnreachable {
        /// ICMPv4 Destination Unreachable code.
        code: u8,
    },
    /// Fragmentation Needed and DF Set (Type `3`, Code `4`) carrying the RFC 1191 `next_hop_mtu`.
    FragmentationNeeded {
        /// Next-hop path MTU in bytes.
        next_hop_mtu: u16,
    },
    /// Time Exceeded (Type `11`, `code = 0` for TTL exceeded in transit).
    TimeExceeded {
        /// ICMPv4 Time Exceeded code (`0` for TTL exceeded in transit).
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
    /// Destination Unreachable (Type `1`, caller-supplied `code`, e.g. `0` No Route, `1` Admin Prohibited, `3` Address, `4` Port).
    DestinationUnreachable {
        /// ICMPv6 Destination Unreachable code.
        code: u8,
    },
    /// Packet Too Big (Type `2`, Code `0`) carrying the 32-bit next-hop `mtu`.
    PacketTooBig {
        /// Next-hop link MTU in bytes.
        mtu: u32,
    },
    /// Time Exceeded (Type `3`, `code = 0` for Hop Limit exceeded in transit).
    TimeExceeded {
        /// ICMPv6 Time Exceeded code (`0` for Hop Limit exceeded in transit).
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
macro_rules! icmp_builders {
    ($base:ident, $addr:ty => $($doc:literal $name:ident ($($arg:ident: $ty:ty),*) => $err:expr;)*) => {$(
        #[doc = $doc] #[inline(always)]
        pub fn $name<S: ByteSink + ?Sized>(src: $addr, invoking_packet: &[u8], $($arg: $ty,)* out: &mut S) -> Result<usize, IpPacketError> {
            $base(src, invoking_packet, $err, out)
        }
    )*};
}
icmp_builders!(build_icmpv4_error, Ipv4Addr =>
    "Builds an ICMPv4 Time Exceeded (Type `11`, Code `0`: TTL exceeded in transit) packet for `invoking_packet`." build_icmpv4_time_exceeded() => Icmpv4Error::TimeExceeded { code: 0 };
    "Builds an ICMPv4 Fragmentation Needed (Type `3`, Code `4`) packet advertising `next_hop_mtu` for `invoking_packet`." build_icmpv4_fragmentation_needed(next_hop_mtu: u16) => Icmpv4Error::FragmentationNeeded { next_hop_mtu };
    "Builds an ICMPv4 Destination Unreachable (Type `3`, `code`) packet for `invoking_packet`." build_icmpv4_dest_unreachable(code: u8) => Icmpv4Error::DestinationUnreachable { code };
);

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
icmp_builders!(build_icmpv6_error, Ipv6Addr =>
    "Builds an ICMPv6 Time Exceeded (Type `3`, Code `0`: Hop Limit exceeded in transit) packet for `invoking_packet`." build_icmpv6_time_exceeded() => Icmpv6Error::TimeExceeded { code: 0 };
    "Builds an ICMPv6 Packet Too Big (Type `2`, Code `0`) packet advertising `mtu` for `invoking_packet`." build_icmpv6_packet_too_big(mtu: u32) => Icmpv6Error::PacketTooBig { mtu };
    "Builds an ICMPv6 Destination Unreachable (Type `1`, `code`) packet for `invoking_packet`." build_icmpv6_dest_unreachable(code: u8) => Icmpv6Error::DestinationUnreachable { code };
);

/// Validated metadata extracted from an ICMPv4 or ICMPv6 error packet and its embedded invoking IP header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IcmpErrorInfo {
    /// IP version (`4` for ICMPv4, `6` for ICMPv6).
    pub version: u8,
    /// ICMPv4 or ICMPv6 error type.
    pub icmp_type: u8,
    /// ICMPv4 or ICMPv6 error code.
    pub icmp_code: u8,
    /// Four-byte ICMP rest-of-header field (e.g. next-hop MTU).
    pub rest_of_header: [u8; 4],
    /// Validated outer IP header metadata.
    pub outer: IpPacketInfo,
    /// Validated embedded invoking IP header metadata (note: `total_len` reflects the invoking header's declared length, which may exceed `invoking_len`).
    pub invoking: IpPacketInfo,
    /// Number of embedded invoking packet bytes actually present in the ICMP error payload.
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
            bail_if!(ipv4_checksum(&packet[..header_len]) != 0, IpPacketError::InvalidChecksum);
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
    let invoking = parse_ip_header_inner(embedded, false).map_err(|_| IpPacketError::InvalidInvokingPacket)?;
    bail_if!(invoking.version != outer.version, IpPacketError::InvalidInvokingPacket);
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

/// Validates an encapsulated IPv4 or IPv6 packet in a single O(1), allocation-free pass per RFC 9484 §6.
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

macro_rules! define_proxy_errors {
    ($($var:ident => ($tok:literal, $code:literal);)*) => {
        /// RFC 9209 §2.3 standard `Proxy-Status` `error` parameter tokens and recommended HTTP status mappings.
        #[repr(u8)] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum ProxyErrorType { $(#[doc = concat!("RFC 9209 §2.3 `", $tok, "` (recommended HTTP `", stringify!($code), "`).")] $var,)* }
        const PROXY_ERROR_TABLE: &[(&str, u16)] = &[$(($tok, $code),)*];
        impl ProxyErrorType {
            #[inline]
            fn from_token_str(token: &str) -> Option<Self> {
                let b = token.as_bytes();
                let &first = b.first()?;
                match (first, b.len()) {
                    (b'd', 9) if token == "dns_error" => Some(Self::DnsError),
                    (b'd', 11) if token == "dns_timeout" => Some(Self::DnsTimeout),
                    (b'd', 21) if token == "destination_not_found" => Some(Self::DestinationNotFound),
                    (b'd', 23) if token == "destination_unavailable" => Some(Self::DestinationUnavailable),
                    (b'd', 25) => match token {
                        "destination_ip_prohibited" => Some(Self::DestinationIpProhibited),
                        "destination_ip_unroutable" => Some(Self::DestinationIpUnroutable),
                        _ => None,
                    },
                    (b'c', 18) => match token {
                        "connection_refused" => Some(Self::ConnectionRefused),
                        "connection_timeout" => Some(Self::ConnectionTimeout),
                        _ => None,
                    },
                    (b'c', 21) if token == "connection_terminated" => Some(Self::ConnectionTerminated),
                    (b'c', 23) if token == "connection_read_timeout" => Some(Self::ConnectionReadTimeout),
                    (b'c', 24) => match token {
                        "connection_write_timeout" => Some(Self::ConnectionWriteTimeout),
                        "connection_limit_reached" => Some(Self::ConnectionLimitReached),
                        _ => None,
                    },
                    (b't', 18) if token == "tls_protocol_error" => Some(Self::TlsProtocolError),
                    (b't', 21) if token == "tls_certificate_error" => Some(Self::TlsCertificateError),
                    (b'h', 18) if token == "http_request_error" => Some(Self::HttpRequestError),
                    (b'h', 19) => match token {
                        "http_request_denied" => Some(Self::HttpRequestDenied),
                        "http_upgrade_failed" => Some(Self::HttpUpgradeFailed),
                        "http_protocol_error" => Some(Self::HttpProtocolError),
                        _ => None,
                    },
                    (b'h', 21) if token == "http_response_timeout" => Some(Self::HttpResponseTimeout),
                    (b'h', 23) if token == "http_response_body_size" => Some(Self::HttpResponseBodySize),
                    (b'h', 24) if token == "http_response_incomplete" => Some(Self::HttpResponseIncomplete),
                    (b'h', 25) if token == "http_response_header_size" => Some(Self::HttpResponseHeaderSize),
                    (b'h', 26) if token == "http_response_trailer_size" => Some(Self::HttpResponseTrailerSize),
                    (b'h', 28) if token == "http_response_content_coding" => Some(Self::HttpResponseContentCoding),
                    (b'h', 29) if token == "http_response_transfer_coding" => Some(Self::HttpResponseTransferCoding),
                    (b'h', 33) if token == "http_response_header_section_size" => Some(Self::HttpResponseHeaderSectionSize),
                    (b'h', 34) if token == "http_response_trailer_section_size" => Some(Self::HttpResponseTrailerSectionSize),
                    (b'p', 19) if token == "proxy_loop_detected" => Some(Self::ProxyLoopDetected),
                    (b'p', 20) if token == "proxy_internal_error" => Some(Self::ProxyInternalError),
                    (b'p', 23) if token == "proxy_internal_response" => Some(Self::ProxyInternalResponse),
                    (b'p', 25) if token == "proxy_configuration_error" => Some(Self::ProxyConfigurationError),
                    _ => None,
                }
            }
        }
    };
}
define_proxy_errors! {
    DnsTimeout => ("dns_timeout", 504); DnsError => ("dns_error", 502); DestinationNotFound => ("destination_not_found", 500);
    DestinationUnavailable => ("destination_unavailable", 503); DestinationIpProhibited => ("destination_ip_prohibited", 403);
    DestinationIpUnroutable => ("destination_ip_unroutable", 502); ConnectionRefused => ("connection_refused", 502);
    ConnectionTerminated => ("connection_terminated", 502); ConnectionTimeout => ("connection_timeout", 504);
    ConnectionReadTimeout => ("connection_read_timeout", 504); ConnectionWriteTimeout => ("connection_write_timeout", 504);
    ConnectionLimitReached => ("connection_limit_reached", 503); TlsProtocolError => ("tls_protocol_error", 502);
    TlsCertificateError => ("tls_certificate_error", 502); HttpRequestDenied => ("http_request_denied", 403);
    HttpRequestError => ("http_request_error", 400); HttpResponseIncomplete => ("http_response_incomplete", 502);
    HttpResponseHeaderSectionSize => ("http_response_header_section_size", 502); HttpResponseHeaderSize => ("http_response_header_size", 502);
    HttpResponseBodySize => ("http_response_body_size", 502); HttpResponseTrailerSectionSize => ("http_response_trailer_section_size", 502);
    HttpResponseTrailerSize => ("http_response_trailer_size", 502); HttpResponseTransferCoding => ("http_response_transfer_coding", 502);
    HttpResponseContentCoding => ("http_response_content_coding", 502); HttpResponseTimeout => ("http_response_timeout", 504);
    HttpUpgradeFailed => ("http_upgrade_failed", 502); HttpProtocolError => ("http_protocol_error", 502);
    ProxyInternalResponse => ("proxy_internal_response", 500); ProxyInternalError => ("proxy_internal_error", 500);
    ProxyConfigurationError => ("proxy_configuration_error", 500); ProxyLoopDetected => ("proxy_loop_detected", 502);
}

impl ProxyErrorType {
    /// Returns the RFC 9209 §2.3 wire token string for this proxy error type in O(1).
    #[inline]
    pub const fn as_str(self) -> &'static str {
        PROXY_ERROR_TABLE[self as usize].0
    }
    /// Returns the RFC 9209 §2.3 wire token bytes for this proxy error type in O(1).
    #[inline]
    pub const fn as_bytes(self) -> &'static [u8] {
        self.as_str().as_bytes()
    }
    /// Parses an RFC 9209 §2.3 wire token into a [`ProxyErrorType`], returning `None` for unknown extension tokens.
    #[inline]
    pub fn from_token(token: &[u8]) -> Option<Self> {
        if !(9..=34).contains(&token.len()) {
            return None;
        }
        core::str::from_utf8(token).ok().and_then(Self::from_token_str)
    }
    /// Returns the RFC 9209 §2.3 recommended HTTP status code (`400`, `403`, `500`, `502`, `503`, or `504`) in O(1).
    #[inline]
    pub const fn recommended_status_code(self) -> u16 {
        PROXY_ERROR_TABLE[self as usize].1
    }
    /// Returns the RFC 9209 §2.3 recommended HTTP status code as an ASCII byte slice (e.g. `b"502"`) in O(1).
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
    /// Returns the proxy identifier as a string slice.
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
    /// Proxy identifier (RFC 9651 Token or String).
    pub proxy: ProxyId<'a>,
    /// RFC 9209 §2.1.1 `error` parameter (standard [`ProxyErrorType`] token, if present and recognized).
    pub error: Option<ProxyErrorType>,
    /// RFC 9209 §2.1.2 `next-hop` parameter (hostname, IP, or `host:port`).
    pub next_hop: Option<Cow<'a, str>>,
    /// RFC 9209 §2.1.3 `next-protocol` parameter (raw ALPN protocol identifier bytes, wire-encoded as an SFV Byte Sequence).
    pub next_protocol: Option<Cow<'a, [u8]>>,
    /// RFC 9209 §2.1.4 `received-status` parameter (HTTP status code received from the next hop, `100..=999`).
    pub received_status: Option<u16>,
    /// RFC 9209 §2.1.5 `details` parameter (human-readable diagnostic string).
    pub details: Option<Cow<'a, str>>,
    /// RFC 9209 §2.3.2 `rcode` extra parameter for `dns_error` (e.g. `"NXDOMAIN"`, `"SERVFAIL"`).
    pub rcode: Option<Cow<'a, str>>,
}

/// Maximum number of `Proxy-Status` hops accepted by [`parse_proxy_status`] (RFC 9209).
pub const MAX_PROXY_STATUS_ENTRIES: usize = 64;
/// Maximum total `Proxy-Status` header value length in bytes accepted by [`parse_proxy_status`].
pub const MAX_PROXY_STATUS_HEADER_LEN: usize = 8192;
/// Maximum number of Structured Field parameters per `Proxy-Status` hop accepted by [`parse_proxy_status`].
pub const MAX_PROXY_STATUS_PARAMS: usize = 16;
/// Maximum raw byte length of a single `Proxy-Status` proxy identifier or parameter value accepted by [`parse_proxy_status`].
pub const MAX_PROXY_STATUS_PARAM_LEN: usize = 1024;

#[inline]
fn is_sfv_token_str(s: &str) -> bool {
    matches!(sfv::parse_item(s.as_bytes()), Ok(item) if matches!(item.bare, BareItem::Token(t) if t.len() == s.len()) && item.params.is_empty())
}

macro_rules! proxy_status_setters {
    (@const $($doc:literal $name:ident ($field:ident: $ty:ty);)*) => {$(
        #[doc = $doc] #[inline] pub const fn $name(mut self, v: $ty) -> Self { self.$field = Some(v); self }
    )*};
    (@cow $($doc:literal $name:ident ($field:ident: $ty:ty);)*) => {$(
        #[doc = $doc] #[inline] pub fn $name(mut self, v: impl Into<Cow<'a, $ty>>) -> Self { self.$field = Some(v.into()); self }
    )*};
}
impl<'a> ProxyStatusEntry<'a> {
    /// Creates a new [`ProxyStatusEntry`], choosing [`ProxyId::Token`] when `proxy` is a valid RFC 9651 Token and [`ProxyId::String`] otherwise.
    #[inline]
    pub fn new(proxy: impl Into<Cow<'a, str>>) -> Self {
        let proxy = proxy.into();
        Self::from_id(if is_sfv_token_str(proxy.as_ref()) { ProxyId::Token(proxy) } else { ProxyId::String(proxy) })
    }
    /// Creates a new [`ProxyStatusEntry`] with an explicit [`ProxyId::Token`].
    #[inline]
    pub fn with_token(token: impl Into<Cow<'a, str>>) -> Self {
        Self::from_id(ProxyId::Token(token.into()))
    }
    /// Creates a new [`ProxyStatusEntry`] with an explicit [`ProxyId::String`].
    #[inline]
    pub fn with_string(name: impl Into<Cow<'a, str>>) -> Self {
        Self::from_id(ProxyId::String(name.into()))
    }
    #[inline]
    const fn from_id(proxy: ProxyId<'a>) -> Self {
        Self { proxy, error: None, next_hop: None, next_protocol: None, received_status: None, details: None, rcode: None }
    }
    proxy_status_setters!(@const
        "Sets the RFC 9209 `error` parameter." with_error(error: ProxyErrorType);
        "Sets the RFC 9209 `received-status` parameter (`100..=999`)." with_received_status(received_status: u16);
    );
    proxy_status_setters!(@cow
        "Sets the RFC 9209 `next-hop` parameter." with_next_hop(next_hop: str);
        "Sets the RFC 9209 `next-protocol` parameter (raw ALPN bytes, e.g. `b\"h3\"`)." with_next_protocol(next_protocol: [u8]);
        "Sets the RFC 9209 `details` parameter." with_details(details: str);
        "Sets the RFC 9209 §2.3.2 `rcode` parameter (for `dns_error`)." with_rcode(rcode: str);
    );
    /// Returns the RFC 9209 recommended HTTP status code for [`Self::error`], defaulting to `502` when no error is set.
    #[inline]
    pub const fn recommended_status_code(&self) -> u16 {
        match self.error {
            Some(err) => err.recommended_status_code(),
            None => 502,
        }
    }
    /// Returns the RFC 9209 recommended HTTP status code bytes for [`Self::error`], defaulting to `b"502"` when no error is set.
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

    let mut push = |k: &'static [u8], v| {
        params[n_params] = (k, v);
        n_params += 1;
    };
    if let Some(err) = entry.error {
        push(b"error", BareItem::Token(err.as_bytes()));
    }
    if let Some(ref next_hop) = entry.next_hop {
        push(b"next-hop", BareItem::String(next_hop.as_bytes()));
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
        push(b"next-protocol", BareItem::ByteSequence(b64_slice));
    }
    if let Some(status) = entry.received_status {
        bail_if!(!(100..=999).contains(&status), H3Error::InvalidHeaderValue);
        push(b"received-status", BareItem::Integer(status as i64));
    }
    if let Some(ref details) = entry.details {
        push(b"details", BareItem::String(details.as_bytes()));
    }
    if let Some(ref rcode) = entry.rcode {
        push(b"rcode", BareItem::String(rcode.as_bytes()));
    }

    sfv::encode_item(bare, &params[..n_params], sink).map_err(map_proxy_status_sfv_err)?;
    Ok(())
}

#[doc = "Transactionally encodes a single [`ProxyStatusEntry`] as an RFC 9209 / RFC 9651 Structured Field Item into `out`."]
#[inline(always)]
pub fn encode_proxy_status_entry<S: ByteSink + ?Sized>(entry: &ProxyStatusEntry<'_>, out: &mut S) -> Result<usize, H3Error> {
    encode_proxy_status_dyn(core::slice::from_ref(entry), &mut as_dyn_sink(out))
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

const PS_TOK_START: u8 = 1 << 0;
const PS_TOK: u8 = 1 << 1;
const PS_KEY_START: u8 = 1 << 2;
const PS_KEY: u8 = 1 << 3;
const PS_QSTR: u8 = 1 << 4;
const PS_B64: u8 = 1 << 5;

#[repr(C, align(64))]
struct AlignedPsLut([u8; 256]);

static PS_LUT: AlignedPsLut = {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        let mut f = 0u8;
        if b.is_ascii_alphabetic() || b == b'*' {
            f |= PS_TOK_START;
        }
        if b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~' | b':' | b'/') {
            f |= PS_TOK;
        }
        if b.is_ascii_lowercase() || b == b'*' {
            f |= PS_KEY_START;
        }
        if b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'*') {
            f |= PS_KEY;
        }
        if matches!(b, 0x20..=0x7e) && b != b'"' && b != b'\\' {
            f |= PS_QSTR;
        }
        if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' {
            f |= PS_B64;
        }
        t[i] = f;
        i += 1;
    }
    AlignedPsLut(t)
};

#[inline(always)]
fn ps_parse_token<'a, const CHECK_LEN: bool>(s: &'a str, b: &[u8], i: &mut usize) -> Result<&'a str, H3Error> {
    let start = *i;
    let rest = b.get(start..).ok_or(H3Error::InvalidHeaderValue)?;
    let (&first, tail) = rest.split_first().ok_or(H3Error::InvalidHeaderValue)?;
    bail_if!((PS_LUT.0[first as usize] & PS_TOK_START) == 0, H3Error::InvalidHeaderValue);
    let mut n = 1usize;
    for &c in tail {
        if (PS_LUT.0[c as usize] & PS_TOK) == 0 {
            break;
        }
        n += 1;
    }
    bail_if!(CHECK_LEN && n > MAX_PROXY_STATUS_PARAM_LEN, H3Error::InvalidHeaderValue);
    let end = start + n;
    *i = end;
    Ok(&s[start..end])
}

#[cold]
#[inline(never)]
fn ps_parse_string_escaped<'a>(b: &[u8], i: &mut usize, start: usize, first_esc: usize, check_len: bool) -> Result<Cow<'a, str>, H3Error> {
    let mut j = first_esc;
    while j < b.len() {
        let c = b[j];
        if (PS_LUT.0[c as usize] & PS_QSTR) != 0 {
            j += 1;
        } else if c == b'"' {
            bail_if!(check_len && j - start > MAX_PROXY_STATUS_PARAM_LEN, H3Error::InvalidHeaderValue);
            *i = j + 1;
            let mut out = String::with_capacity(j - start);
            let mut k = start;
            while k < j {
                if b[k] == b'\\' {
                    k += 1;
                }
                out.push(b[k] as char);
                k += 1;
            }
            return Ok(Cow::Owned(out));
        } else if c == b'\\' {
            j += 1;
            bail_if!(j >= b.len() || !matches!(b[j], b'"' | b'\\'), H3Error::InvalidHeaderValue);
            j += 1;
        } else {
            return Err(H3Error::InvalidHeaderValue);
        }
    }
    Err(H3Error::InvalidHeaderValue)
}

#[inline(always)]
fn ps_scan_qstr_fast(rest: &[u8]) -> usize {
    let mut j = 0usize;
    for &c in rest.as_chunks::<8>().0 {
        let w = u64::from_ne_bytes(c);
        let oob = (w.wrapping_sub(0x2020_2020_2020_2020) | w.wrapping_add(0x0101_0101_0101_0101)) & 0x8080_8080_8080_8080;
        let q = w ^ 0x2222_2222_2222_2222;
        let eq_q = q.wrapping_sub(0x0101_0101_0101_0101) & !q & 0x8080_8080_8080_8080;
        let bs = w ^ 0x5c5c_5c5c_5c5c_5c5c;
        let eq_bs = bs.wrapping_sub(0x0101_0101_0101_0101) & !bs & 0x8080_8080_8080_8080;
        if (oob | eq_q | eq_bs) != 0 {
            break;
        }
        j += 8;
    }
    for &c in &rest[j..] {
        if (PS_LUT.0[c as usize] & PS_QSTR) == 0 {
            break;
        }
        j += 1;
    }
    j
}

#[inline(always)]
fn ps_parse_string<'a, const CHECK_LEN: bool>(s: &'a str, b: &[u8], i: &mut usize) -> Result<Cow<'a, str>, H3Error> {
    let open = *i;
    bail_if!(b.get(open) != Some(&b'"'), H3Error::InvalidHeaderValue);
    let start = open + 1;
    let rest = &b[start..];
    let rel = ps_scan_qstr_fast(rest);
    let Some(&term) = rest.get(rel) else {
        return Err(H3Error::InvalidHeaderValue);
    };
    let end = start + rel;
    if term == b'"' {
        bail_if!(CHECK_LEN && rel > MAX_PROXY_STATUS_PARAM_LEN, H3Error::InvalidHeaderValue);
        *i = end + 1;
        return Ok(Cow::Borrowed(&s[start..end]));
    }
    if term == b'\\' {
        return ps_parse_string_escaped(b, i, start, end, CHECK_LEN);
    }
    Err(H3Error::InvalidHeaderValue)
}

#[inline(always)]
fn ps_parse_tok_or_str<'a, const CHECK_LEN: bool>(s: &'a str, b: &[u8], i: &mut usize) -> Result<(bool, Cow<'a, str>), H3Error> {
    match b.get(*i) {
        Some(b'"') => Ok((false, ps_parse_string::<CHECK_LEN>(s, b, i)?)),
        Some(&c) if (PS_LUT.0[c as usize] & PS_TOK_START) != 0 => Ok((true, Cow::Borrowed(ps_parse_token::<CHECK_LEN>(s, b, i)?))),
        _ => Err(H3Error::InvalidHeaderValue),
    }
}

#[inline(always)]
fn ps_parse_status_int(b: &[u8], i: &mut usize) -> Result<u16, H3Error> {
    let rest = b.get(*i..).ok_or(H3Error::InvalidHeaderValue)?;
    let Some(&[d0, d1, d2]) = rest.first_chunk::<3>() else {
        return Err(H3Error::InvalidHeaderValue);
    };
    bail_if!(!matches!(d0, b'1'..=b'9') || !d1.is_ascii_digit() || !d2.is_ascii_digit() || matches!(rest.get(3), Some(b'0'..=b'9' | b'.')), H3Error::InvalidHeaderValue);
    *i += 3;
    Ok(((d0 - b'0') as u16) * 100 + ((d1 - b'0') as u16) * 10 + ((d2 - b'0') as u16))
}

#[cold]
#[inline(never)]
fn ps_parse_next_proto_b64<'a>(b: &[u8], i: &mut usize, check_len: bool) -> Result<Cow<'a, [u8]>, H3Error> {
    *i += 1;
    let bstart = *i;
    while *i < b.len() && (PS_LUT.0[b[*i] as usize] & PS_B64) != 0 {
        *i += 1;
    }
    let mut pad = 0usize;
    while *i < b.len() && b[*i] == b'=' && pad < 2 {
        *i += 1;
        pad += 1;
    }
    bail_if!(b.get(*i) != Some(&b':'), H3Error::InvalidHeaderValue);
    let raw = &b[bstart..*i];
    *i += 1;
    bail_if!(check_len && raw.len() > MAX_PROXY_STATUS_PARAM_LEN, H3Error::InvalidHeaderValue);
    if raw.is_empty() {
        return Ok(Cow::Borrowed(&[]));
    }
    bail_if!((raw.len() & 3) != 0, H3Error::InvalidHeaderValue);
    let max_len = (raw.len() / 4) * 3;
    let mut decoded = alloc::vec![0u8; max_len];
    let (dec_len, bad) = base64::decode_standard_ct(raw, &mut decoded).ok_or(H3Error::InvalidHeaderValue)?;
    bail_if!(bad != 0, H3Error::InvalidHeaderValue);
    decoded.truncate(dec_len);
    Ok(Cow::Owned(decoded))
}

#[cold]
#[inline(never)]
fn ps_skip_unknown_bare(b: &[u8], i: &mut usize) -> Result<(), H3Error> {
    let start = *i;
    let first = *b.get(start).ok_or(H3Error::InvalidHeaderValue)?;
    let mut end = start + 1;
    if first == b'"' || (first == b'%' && b.get(start + 1) == Some(&b'"')) {
        if first == b'%' {
            end += 1;
        }
        while end < b.len() {
            if b[end] == b'\\' && first == b'"' {
                end += 2;
            } else if b[end] == b'"' {
                end += 1;
                break;
            } else {
                end += 1;
            }
        }
        bail_if!(end > b.len() || b.get(end - 1) != Some(&b'"'), H3Error::InvalidHeaderValue);
    } else if first == b':' {
        while end < b.len() && b[end] != b':' {
            end += 1;
        }
        bail_if!(end >= b.len(), H3Error::InvalidHeaderValue);
        end += 1;
    } else {
        while end < b.len() && !matches!(b[end], b';' | b',' | b' ' | b'\t') {
            end += 1;
        }
    }
    sfv::parse_item(&b[start..end]).map_err(map_proxy_status_sfv_err)?;
    *i = end;
    Ok(())
}

#[cold]
#[inline(never)]
fn ps_skip_unknown_param(b: &[u8], i: &mut usize, k0: u8) -> Result<(), H3Error> {
    bail_if!((PS_LUT.0[k0 as usize] & PS_KEY_START) == 0, H3Error::InvalidHeaderValue);
    let start = *i;
    let mut j = start + 1;
    while j < b.len() && (PS_LUT.0[b[j] as usize] & PS_KEY) != 0 {
        j += 1;
    }
    let key = &b[start..j];
    *i = j;
    if b.get(j) == Some(&b'=') {
        *i = j + 1;
        ps_skip_unknown_bare(b, i)
    } else if matches!(key, b"error" | b"next-hop" | b"next-protocol" | b"received-status" | b"details" | b"rcode") {
        Err(H3Error::InvalidHeaderValue)
    } else {
        Ok(())
    }
}

#[inline]
fn parse_proxy_status_inner<const CHECK_LEN: bool>(s: &str) -> Result<Vec<ProxyStatusEntry<'_>>, H3Error> {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() && b[i] == b' ' {
        i += 1;
    }
    bail_if!(i >= b.len(), H3Error::InvalidHeaderValue);
    let mut entries = Vec::with_capacity(if b.len() <= 64 { 1 } else { 2 });
    loop {
        bail_if!(entries.len() >= MAX_PROXY_STATUS_ENTRIES, H3Error::InvalidHeaderValue);
        let (is_token, proxy_name) = ps_parse_tok_or_str::<CHECK_LEN>(s, b, &mut i)?;
        let idx = entries.len();
        entries.push(ProxyStatusEntry::from_id(if is_token { ProxyId::Token(proxy_name) } else { ProxyId::String(proxy_name) }));
        let entry = &mut entries[idx];
        let mut param_count = 0usize;
        while i < b.len() && b[i] == b';' {
            i += 1;
            if i < b.len() && b[i] == b' ' {
                i += 1;
                while i < b.len() && b[i] == b' ' {
                    i += 1;
                }
            }
            let krest = b.get(i..).ok_or(H3Error::InvalidHeaderValue)?;
            let k0 = *krest.first().ok_or(H3Error::InvalidHeaderValue)?;
            param_count += 1;
            bail_if!(param_count > MAX_PROXY_STATUS_PARAMS, H3Error::InvalidHeaderValue);
            match (k0, krest.get(1)) {
                (b'e', Some(b'r')) if krest.starts_with(b"error=") => {
                    i += 6;
                    let tok = ps_parse_token::<CHECK_LEN>(s, b, &mut i)?;
                    entry.error = ProxyErrorType::from_token_str(tok);
                }
                (b'r', Some(b'c')) if krest.starts_with(b"rcode=") => {
                    i += 6;
                    entry.rcode = Some(ps_parse_string::<CHECK_LEN>(s, b, &mut i)?);
                }
                (b'r', Some(b'e')) if krest.starts_with(b"received-status=") => {
                    i += 16;
                    entry.received_status = Some(ps_parse_status_int(b, &mut i)?);
                }
                (b'd', Some(b'e')) if krest.starts_with(b"details=") => {
                    i += 8;
                    entry.details = Some(ps_parse_string::<CHECK_LEN>(s, b, &mut i)?);
                }
                (b'n', Some(b'e')) if krest.starts_with(b"next-protocol=") => {
                    i += 14;
                    match b.get(i) {
                        Some(b':') => entry.next_protocol = Some(ps_parse_next_proto_b64(b, &mut i, CHECK_LEN)?),
                        Some(&c) if (PS_LUT.0[c as usize] & PS_TOK_START) != 0 => {
                            let tok = ps_parse_token::<CHECK_LEN>(s, b, &mut i)?;
                            entry.next_protocol = Some(Cow::Borrowed(tok.as_bytes()));
                        }
                        _ => return Err(H3Error::InvalidHeaderValue),
                    }
                }
                (b'n', Some(b'e')) if krest.starts_with(b"next-hop=") => {
                    i += 9;
                    entry.next_hop = Some(ps_parse_tok_or_str::<CHECK_LEN>(s, b, &mut i)?.1);
                }
                _ => ps_skip_unknown_param(b, &mut i, k0)?,
            }
        }
        while i < b.len() && matches!(b[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        bail_if!(b[i] != b',', H3Error::InvalidHeaderValue);
        i += 1;
        if i < b.len() && b[i] == b' ' {
            i += 1;
        }
        while i < b.len() && matches!(b[i], b' ' | b'\t') {
            i += 1;
        }
        bail_if!(i >= b.len(), H3Error::InvalidHeaderValue);
    }
    Ok(entries)
}

#[cold]
#[inline(never)]
fn parse_proxy_status_long(s: &str) -> Result<Vec<ProxyStatusEntry<'_>>, H3Error> {
    parse_proxy_status_inner::<true>(s)
}

/// Parses an RFC 9209 `Proxy-Status` Structured Field List in a single pass.
///
/// Extracts each proxy hop (Token or String) and known parameters (`error`, `next-hop`, `next-protocol`,
/// `received-status`, `details`, `rcode`), tolerating unknown extension parameters and unknown `error` tokens while
/// enforcing DoS bounds ([`MAX_PROXY_STATUS_HEADER_LEN`], [`MAX_PROXY_STATUS_ENTRIES`], [`MAX_PROXY_STATUS_PARAMS`],
/// [`MAX_PROXY_STATUS_PARAM_LEN`]) and rejecting empty lists, inner lists, invalid parameter types, or malformed
/// RFC 9651 syntax with [`H3Error::InvalidHeaderValue`].
pub fn parse_proxy_status(header_value: &[u8]) -> Result<Vec<ProxyStatusEntry<'_>>, H3Error> {
    bail_if!(header_value.len() > MAX_PROXY_STATUS_HEADER_LEN, H3Error::InvalidHeaderValue);
    let s = core::str::from_utf8(header_value).map_err(|_| H3Error::InvalidHeaderValue)?;
    if header_value.len() <= MAX_PROXY_STATUS_PARAM_LEN {
        parse_proxy_status_inner::<false>(s)
    } else {
        parse_proxy_status_long(s)
    }
}

/// Builds RFC 9209 MASQUE error response headers pairing the recommended HTTP `:status` for `error` with a pre-encoded `proxy-status` header value.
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

fn collect_bounded<T>(iter: impl Iterator<Item = T>, max: usize) -> Result<Vec<T>, H3Error> {
    let mut out = Vec::new();
    for item in iter {
        bail_if!(out.len() >= max, H3Error::CapsuleError);
        out.push(item);
    }
    Ok(out)
}

/// Stateful RFC 9484 `connect-ip` session driver tracking assigned IP addresses, advertised routes, and pending address requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectIpSession {
    assigned_addresses: Vec<AssignedAddress>,
    peer_routes: Vec<IpAddressRange>,
    local_routes: Vec<IpAddressRange>,
    pending_requests: Vec<RequestedAddress>,
    max_entries: usize,
}
impl Default for ConnectIpSession {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}
impl ConnectIpSession {
    /// Creates an empty RFC 9484 `connect-ip` session bounded by [`MAX_MASQUE_IP_ENTRIES`].
    #[inline]
    pub const fn new() -> Self {
        Self::with_max_entries(MAX_MASQUE_IP_ENTRIES)
    }
    /// Creates an empty RFC 9484 `connect-ip` session with a custom per-list entry cap (clamped to `1..=MAX_MASQUE_IP_ENTRIES`).
    #[inline]
    pub const fn with_max_entries(max_entries: usize) -> Self {
        let cap = if max_entries == 0 {
            1
        } else if max_entries > MAX_MASQUE_IP_ENTRIES {
            MAX_MASQUE_IP_ENTRIES
        } else {
            max_entries
        };
        Self { assigned_addresses: Vec::new(), peer_routes: Vec::new(), local_routes: Vec::new(), pending_requests: Vec::new(), max_entries: cap }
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
    /// Sets locally advertised routes, enforcing the session entry cap and IP range invariants.
    pub fn set_local_routes(&mut self, routes: &[IpAddressRange]) -> Result<(), H3Error> {
        bail_if!(routes.len() > self.max_entries, H3Error::CapsuleError);
        for r in routes {
            let ((s, sb), (e, eb)) = (ip_to_u128_bits(r.start), ip_to_u128_bits(r.end));
            bail_if!(sb != eb || s > e, H3Error::CapsuleError);
        }
        self.local_routes.clear();
        self.local_routes.extend_from_slice(routes);
        Ok(())
    }
    /// Adds a single validated [`AssignedAddress`] to the session, enforcing the entry cap.
    pub fn assign_address(&mut self, entry: AssignedAddress) -> Result<(), H3Error> {
        let (_, bits) = ip_to_u128_bits(entry.addr);
        bail_if!(entry.prefix_len == 0 || entry.prefix_len > bits || self.assigned_addresses.len() >= self.max_entries, H3Error::CapsuleError);
        self.pending_requests.retain(|r| r.request_id != entry.request_id);
        self.assigned_addresses.push(entry);
        Ok(())
    }
    /// Applies a decoded RFC 9484 [`IpCapsule`] (`ADDRESS_ASSIGN`, `ADDRESS_REQUEST`, or `ROUTE_ADVERTISEMENT`) to session state.
    pub fn apply_capsule(&mut self, capsule: &IpCapsule<'_>) -> Result<(), H3Error> {
        match capsule {
            IpCapsule::AddressAssign(iter) => {
                let next = collect_bounded(*iter, self.max_entries)?;
                self.pending_requests.retain(|r| !next.iter().any(|e| e.request_id == r.request_id));
                self.assigned_addresses = next;
            }
            IpCapsule::AddressRequest(iter) => self.pending_requests = collect_bounded(*iter, self.max_entries)?,
            IpCapsule::RouteAdvertisement(iter) => self.peer_routes = collect_bounded(*iter, self.max_entries)?,
        }
        Ok(())
    }
    /// Decodes and applies a raw RFC 9484 capsule payload (`capsule_type`, `value`).
    #[inline]
    pub fn apply_raw_capsule(&mut self, capsule_type: u64, value: &[u8]) -> Result<(), H3Error> {
        self.apply_capsule(&decode_ip_capsule_raw(capsule_type, value)?)
    }
    /// Returns `true` if `ip` falls within any currently assigned IP prefix.
    #[inline]
    pub fn is_assigned(&self, ip: IpAddr) -> bool {
        self.assigned_addresses.iter().any(|a| a.contains(ip))
    }
    /// Returns `true` if `(dst, ip_protocol)` is permitted by the peer's advertised routes.
    #[inline]
    pub fn is_route_permitted(&self, dst: IpAddr, ip_protocol: u8) -> bool {
        self.peer_routes.iter().any(|r| r.matches(dst, ip_protocol))
    }
    /// Validates an outbound IP packet against RFC 9484 header rules, assigned source addresses, and peer routes.
    pub fn validate_outbound_packet(&self, packet: &[u8]) -> Result<IpPacketInfo, IpPacketError> {
        let info = validate_ip_packet(packet)?;
        bail_if!(!self.assigned_addresses.is_empty() && !self.is_assigned(info.src), IpPacketError::AddressNotAssigned);
        bail_if!(!self.peer_routes.is_empty() && !self.is_route_permitted(info.dst, info.ip_protocol), IpPacketError::RouteNotPermitted);
        Ok(info)
    }
    /// Validates an inbound IP packet against RFC 9484 header rules and assigned destination addresses.
    pub fn validate_inbound_packet(&self, packet: &[u8]) -> Result<IpPacketInfo, IpPacketError> {
        let info = validate_ip_packet(packet)?;
        bail_if!(!self.assigned_addresses.is_empty() && !self.is_assigned(info.dst), IpPacketError::AddressNotAssigned);
        Ok(info)
    }
    /// Validates a tunneled ICMPv4/ICMPv6 error packet against this session's assigned addresses and peer routes.
    #[inline]
    pub fn validate_icmp_error(&self, packet: &[u8]) -> Result<IcmpErrorInfo, IpPacketError> {
        validate_tunneled_icmp_error(packet, &self.assigned_addresses, &self.peer_routes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::Ipv4Addr;

    #[test]
    fn connect_ip_session_applies_capsules_and_validates_packets() {
        let mut sess = ConnectIpSession::new();
        let (mut wire, mut rwire) = (Vec::new(), Vec::new());
        let assigned = [AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), prefix_len: 32 }];
        let routes = [IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), end: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 255)), ip_protocol: 0 }];
        assert!(encode_address_assign(&assigned, &mut wire).is_ok() && encode_route_advertisement(&routes, &mut rwire).is_ok());
        for raw in [&wire, &rwire] {
            assert!(crate::frame::decode_capsule(raw, 4096).and_then(|(c, _)| decode_ip_capsule(c)).and_then(|ic| sess.apply_capsule(&ic)).is_ok());
        }
        assert!(sess.is_assigned(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))) && !sess.is_assigned(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3))));
        assert!(sess.is_route_permitted(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)), 17) && !sess.is_route_permitted(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 17));
    }
}
