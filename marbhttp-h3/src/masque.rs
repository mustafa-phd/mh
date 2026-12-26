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

use alloc::string::String;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use marbhttp_header_secure::{
    _swar::{write_u64_slice, HEX_UPPER},
    ByteSink,
};

use crate::{
    error::H3Error,
    frame::{decode_h3_datagram, h3_max_datagram_payload_size, Capsule},
    varint::{decode_varint, encode_varint_into, varint_len, MAX_VARINT},
    write_atomic,
};

/// RFC 9298 §5 / RFC 9484 §6 default MASQUE datagram Context ID (`0x00`).
pub const MASQUE_CONTEXT_ID_ZERO: u64 = 0x00;
/// RFC 9484 §4.7.1 `ADDRESS_ASSIGN` HTTP Capsule type identifier (`0x01`).
pub const CAPSULE_TYPE_ADDRESS_ASSIGN: u64 = 0x01;
/// RFC 9484 §4.7.2 `ADDRESS_REQUEST` HTTP Capsule type identifier (`0x02`).
pub const CAPSULE_TYPE_ADDRESS_REQUEST: u64 = 0x02;
/// RFC 9484 §4.7.3 `ROUTE_ADVERTISEMENT` HTTP Capsule type identifier (`0x03`).
pub const CAPSULE_TYPE_ROUTE_ADVERTISEMENT: u64 = 0x03;
/// Maximum number of address or route entries permitted in a single RFC 9484 IP capsule (`8192`).
pub const MAX_MASQUE_IP_ENTRIES: usize = 8192;
/// RFC 9298 Extended CONNECT `:protocol` token for CONNECT-UDP (`"connect-udp"`).
pub const PROTOCOL_CONNECT_UDP: &[u8] = b"connect-udp";
/// RFC 9484 Extended CONNECT `:protocol` token for CONNECT-IP (`"connect-ip"`).
pub const PROTOCOL_CONNECT_IP: &[u8] = b"connect-ip";
/// RFC 9297 §3.4 Structured Field header enabling the HTTP Capsule Protocol (`capsule-protocol: ?1`).
pub const CAPSULE_PROTOCOL_HEADER: (&[u8], &[u8]) = (b"capsule-protocol", b"?1");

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
    if context_id == MASQUE_CONTEXT_ID_ZERO {
        Ok(Some(payload))
    } else {
        Ok(None)
    }
}

/// Computes the maximum MASQUE datagram payload size in bytes for a given QUIC `DATAGRAM` frame limit,
/// client-initiated bidirectional `stream_id`, and MASQUE `context_id`, accounting for both the
/// HTTP/3 Quarter Stream ID and MASQUE Context ID VarInt headers.
#[inline]
pub const fn masque_max_datagram_payload_size(max_quic_datagram: usize, stream_id: u64, context_id: u64) -> Option<usize> {
    let Some(h3_max) = h3_max_datagram_payload_size(max_quic_datagram, stream_id) else {
        return None;
    };
    let Some(ctx_len) = varint_len(context_id) else {
        return None;
    };
    h3_max.checked_sub(ctx_len)
}

/// Encodes a MASQUE datagram payload (`Context ID` VarInt + `payload`) directly into `out` with zero heap allocations.
#[inline]
pub fn encode_masque_datagram<S: ByteSink + ?Sized>(context_id: u64, payload: &[u8], out: &mut S) -> Result<usize, H3Error> {
    write_atomic(out, |out| {
        encode_varint_into(context_id, out)?;
        if !payload.is_empty() {
            out.try_extend_from_slice(payload)?;
        }
        Ok(())
    })
}

/// Decodes a combined RFC 9297 HTTP/3 Datagram + MASQUE Context ID (`Quarter Stream ID` + `Context ID` + payload).
///
/// Returns `(client_bidi_stream_id, context_id, payload)`.
#[inline]
pub fn decode_h3_masque_datagram(buf: &[u8]) -> Result<(u64, u64, &[u8]), H3Error> {
    let (stream_id, rest) = decode_h3_datagram(buf)?;
    let (context_id, payload) = decode_masque_datagram(rest)?;
    Ok((stream_id, context_id, payload))
}

/// Encodes a combined RFC 9297 HTTP/3 Datagram + MASQUE Context ID (`Quarter Stream ID` + `Context ID` + `payload`) into `out`.
#[inline]
pub fn encode_h3_masque_datagram<S: ByteSink + ?Sized>(stream_id: u64, context_id: u64, payload: &[u8], out: &mut S) -> Result<usize, H3Error> {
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
#[derive(Clone, Copy, Debug)]
pub enum IpCapsule<'a> {
    /// RFC 9484 §4.7.1 `ADDRESS_ASSIGN` (`0x01`).
    AddressAssign(AssignedAddressIter<'a>),
    /// RFC 9484 §4.7.2 `ADDRESS_REQUEST` (`0x02`).
    AddressRequest(RequestedAddressIter<'a>),
    /// RFC 9484 §4.7.3 `ROUTE_ADVERTISEMENT` (`0x03`).
    RouteAdvertisement(IpAddressRangeIter<'a>),
}

/// Zero-allocation borrowing iterator over validated [`AssignedAddress`] entries.
#[derive(Clone, Copy, Debug)]
pub struct AssignedAddressIter<'a> {
    buf: &'a [u8],
}

/// Zero-allocation borrowing iterator over validated [`RequestedAddress`] entries.
#[derive(Clone, Copy, Debug)]
pub struct RequestedAddressIter<'a> {
    buf: &'a [u8],
}

/// Zero-allocation borrowing iterator over validated [`IpAddressRange`] entries.
#[derive(Clone, Copy, Debug)]
pub struct IpAddressRangeIter<'a> {
    buf: &'a [u8],
}

#[inline]
const fn has_nonzero_host_bits_v4(ip: u32, prefix_len: u8) -> bool {
    if prefix_len >= 32 {
        false
    } else if prefix_len == 0 {
        ip != 0
    } else {
        (ip & ((1u32 << (32 - prefix_len)) - 1)) != 0
    }
}

#[inline]
const fn has_nonzero_host_bits_v6(ip: u128, prefix_len: u8) -> bool {
    if prefix_len >= 128 {
        false
    } else if prefix_len == 0 {
        ip != 0
    } else {
        (ip & ((1u128 << (128 - prefix_len)) - 1)) != 0
    }
}

#[inline]
const fn validate_ip_prefix(addr: IpAddr, prefix_len: u8, allow_zero_prefix: bool) -> Result<(), H3Error> {
    if !allow_zero_prefix && prefix_len == 0 {
        return Err(H3Error::CapsuleError);
    }
    match addr {
        IpAddr::V4(v4) => {
            if prefix_len > 32 || has_nonzero_host_bits_v4(u32::from_be_bytes(v4.octets()), prefix_len) {
                return Err(H3Error::CapsuleError);
            }
        }
        IpAddr::V6(v6) => {
            if prefix_len > 128 || has_nonzero_host_bits_v6(u128::from_be_bytes(v6.octets()), prefix_len) {
                return Err(H3Error::CapsuleError);
            }
        }
    }
    Ok(())
}

#[inline]
fn decode_addr_entry(buf: &[u8]) -> Option<(u64, IpAddr, u8, &[u8])> {
    let (request_id, n) = decode_varint(buf).ok()?;
    let rest = &buf[n..];
    let (&ver, rest) = rest.split_first()?;
    match ver {
        4 => {
            let (&octets, rest) = rest.split_first_chunk::<4>()?;
            let (&prefix_len, rest) = rest.split_first()?;
            Some((request_id, IpAddr::V4(Ipv4Addr::from(octets)), prefix_len, rest))
        }
        6 => {
            let (&octets, rest) = rest.split_first_chunk::<16>()?;
            let (&prefix_len, rest) = rest.split_first()?;
            Some((request_id, IpAddr::V6(Ipv6Addr::from(octets)), prefix_len, rest))
        }
        _ => None,
    }
}

#[inline]
fn decode_route_entry(buf: &[u8]) -> Option<(IpAddressRange, &[u8])> {
    let (&ver, rest) = buf.split_first()?;
    match ver {
        4 => {
            let (&s, rest) = rest.split_first_chunk::<4>()?;
            let (&e, rest) = rest.split_first_chunk::<4>()?;
            let (&ip_protocol, rest) = rest.split_first()?;
            Some((IpAddressRange { start: IpAddr::V4(Ipv4Addr::from(s)), end: IpAddr::V4(Ipv4Addr::from(e)), ip_protocol }, rest))
        }
        6 => {
            let (&s, rest) = rest.split_first_chunk::<16>()?;
            let (&e, rest) = rest.split_first_chunk::<16>()?;
            let (&ip_protocol, rest) = rest.split_first()?;
            Some((IpAddressRange { start: IpAddr::V6(Ipv6Addr::from(s)), end: IpAddr::V6(Ipv6Addr::from(e)), ip_protocol }, rest))
        }
        _ => None,
    }
}

impl Iterator for AssignedAddressIter<'_> {
    type Item = AssignedAddress;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.is_empty() {
            return None;
        }
        let (request_id, addr, prefix_len, rest) = decode_addr_entry(self.buf)?;
        self.buf = rest;
        Some(AssignedAddress { request_id, addr, prefix_len })
    }
}

impl Iterator for RequestedAddressIter<'_> {
    type Item = RequestedAddress;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.is_empty() {
            return None;
        }
        let (request_id, addr, prefix_len, rest) = decode_addr_entry(self.buf)?;
        self.buf = rest;
        Some(RequestedAddress { request_id, addr, prefix_len })
    }
}

impl Iterator for IpAddressRangeIter<'_> {
    type Item = IpAddressRange;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.is_empty() {
            return None;
        }
        let (range, rest) = decode_route_entry(self.buf)?;
        self.buf = rest;
        Some(range)
    }
}

fn validate_addr_capsule(mut buf: &[u8], is_request: bool) -> Result<(), H3Error> {
    let mut count = 0usize;
    while !buf.is_empty() {
        count += 1;
        bail_if!(count > MAX_MASQUE_IP_ENTRIES, H3Error::CapsuleError);
        let (req_id, addr, prefix_len, rest) = decode_addr_entry(buf).ok_or(H3Error::CapsuleError)?;
        bail_if!(is_request && req_id == 0, H3Error::CapsuleError);
        validate_ip_prefix(addr, prefix_len, is_request)?;
        buf = rest;
    }
    Ok(())
}

#[inline]
fn check_route_range(range: IpAddressRange) -> Result<(), H3Error> {
    let (s, e) = match (range.start, range.end) {
        (IpAddr::V4(sv), IpAddr::V4(ev)) => (u32::from_be_bytes(sv.octets()) as u128, u32::from_be_bytes(ev.octets()) as u128),
        (IpAddr::V6(sv), IpAddr::V6(ev)) => (u128::from_be_bytes(sv.octets()), u128::from_be_bytes(ev.octets())),
        _ => return Err(H3Error::CapsuleError),
    };
    bail_if!(s > e, H3Error::CapsuleError);
    Ok(())
}

fn validate_route_capsule(mut buf: &[u8]) -> Result<(), H3Error> {
    let mut count = 0usize;
    while !buf.is_empty() {
        count += 1;
        bail_if!(count > MAX_MASQUE_IP_ENTRIES, H3Error::CapsuleError);
        let (range, rest) = decode_route_entry(buf).ok_or(H3Error::CapsuleError)?;
        check_route_range(range)?;
        buf = rest;
    }
    Ok(())
}

/// Validates and decodes an RFC 9484 IP-proxying capsule from raw `(capsule_type, value)` in a single zero-allocation pass.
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
            validate_route_capsule(value)?;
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

fn encode_addr_capsule_iter<S: ByteSink + ?Sized, I: ExactSizeIterator<Item = (u64, IpAddr, u8)> + Clone>(capsule_type: u64, is_request: bool, entries: I, out: &mut S) -> Result<usize, H3Error> {
    bail_if!(entries.len() > MAX_MASQUE_IP_ENTRIES, H3Error::CapsuleError);
    let mut payload_len = 0u64;
    for (req_id, addr, prefix_len) in entries.clone() {
        bail_if!(is_request && req_id == 0, H3Error::CapsuleError);
        validate_ip_prefix(addr, prefix_len, is_request)?;
        let id_len = varint_len(req_id).ok_or(H3Error::VarIntOverflow)? as u64;
        let ip_len = if addr.is_ipv4() { 4u64 } else { 16u64 };
        payload_len = payload_len.checked_add(id_len + 1 + ip_len + 1).ok_or(H3Error::FrameTooLarge)?;
    }
    write_atomic(out, |out| {
        encode_varint_into(capsule_type, out)?;
        encode_varint_into(payload_len, out)?;
        for (req_id, addr, prefix_len) in entries {
            let mut entry = [0u8; 26];
            let mut sink = marbhttp_header_secure::SliceSink::new(&mut entry);
            encode_varint_into(req_id, &mut sink)?;
            match addr {
                IpAddr::V4(v4) => {
                    sink.try_push(4)?;
                    sink.try_extend_from_slice(&v4.octets())?;
                }
                IpAddr::V6(v6) => {
                    sink.try_push(6)?;
                    sink.try_extend_from_slice(&v6.octets())?;
                }
            }
            sink.try_push(prefix_len)?;
            out.try_extend_from_slice(sink.as_slice())?;
        }
        Ok(())
    })
}

/// Validates and encodes an RFC 9484 §4.7.1 `ADDRESS_ASSIGN` (`0x01`) capsule directly into `out`.
pub fn encode_address_assign<S: ByteSink + ?Sized>(entries: &[AssignedAddress], out: &mut S) -> Result<usize, H3Error> {
    encode_addr_capsule_iter(CAPSULE_TYPE_ADDRESS_ASSIGN, false, entries.iter().map(|e| (e.request_id, e.addr, e.prefix_len)), out)
}

/// Validates and encodes an RFC 9484 §4.7.2 `ADDRESS_REQUEST` (`0x02`) capsule directly into `out`.
pub fn encode_address_request<S: ByteSink + ?Sized>(entries: &[RequestedAddress], out: &mut S) -> Result<usize, H3Error> {
    encode_addr_capsule_iter(CAPSULE_TYPE_ADDRESS_REQUEST, true, entries.iter().map(|e| (e.request_id, e.addr, e.prefix_len)), out)
}

/// Validates and encodes an RFC 9484 §4.7.3 `ROUTE_ADVERTISEMENT` (`0x03`) capsule directly into `out`.
pub fn encode_route_advertisement<S: ByteSink + ?Sized>(ranges: &[IpAddressRange], out: &mut S) -> Result<usize, H3Error> {
    bail_if!(ranges.len() > MAX_MASQUE_IP_ENTRIES, H3Error::CapsuleError);
    let mut payload_len = 0u64;
    for &r in ranges {
        check_route_range(r)?;
        let entry_len = if r.start.is_ipv4() { 1 + 4 + 4 + 1 } else { 1 + 16 + 16 + 1 };
        payload_len = payload_len.checked_add(entry_len).ok_or(H3Error::FrameTooLarge)?;
    }
    write_atomic(out, |out| {
        encode_varint_into(CAPSULE_TYPE_ROUTE_ADVERTISEMENT, out)?;
        encode_varint_into(payload_len, out)?;
        for &r in ranges {
            match (r.start, r.end) {
                (IpAddr::V4(sv), IpAddr::V4(ev)) => {
                    let mut entry = [0u8; 10];
                    entry[0] = 4;
                    entry[1..5].copy_from_slice(&sv.octets());
                    entry[5..9].copy_from_slice(&ev.octets());
                    entry[9] = r.ip_protocol;
                    out.try_extend_from_slice(&entry)?;
                }
                (IpAddr::V6(sv), IpAddr::V6(ev)) => {
                    let mut entry = [0u8; 34];
                    entry[0] = 6;
                    entry[1..17].copy_from_slice(&sv.octets());
                    entry[17..33].copy_from_slice(&ev.octets());
                    entry[33] = r.ip_protocol;
                    out.try_extend_from_slice(&entry)?;
                }
                _ => return Err(H3Error::CapsuleError),
            }
        }
        Ok(())
    })
}

#[inline]
const fn is_rfc6570_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn push_percent_encoded(out: &mut String, input: &str) {
    for b in input.bytes() {
        if is_rfc6570_unreserved(b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX_UPPER[(b >> 4) as usize] as char);
            out.push(HEX_UPPER[(b & 0x0f) as usize] as char);
        }
    }
}

fn push_u16_decimal(out: &mut String, v: u16) {
    let mut digits = [0u8; 5];
    if let Some(n) = write_u64_slice(v as u64, &mut digits) {
        for &d in &digits[..n] {
            out.push(d as char);
        }
    }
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
    let Some(n1) = is_dot_token(seg) else {
        return false;
    };
    if n1 == seg.len() {
        return true;
    }
    is_dot_token(&seg[n1..]).is_some_and(|n2| n1 + n2 == seg.len())
}

/// Expands an RFC 9298 §3 CONNECT-UDP URI template (RFC 6570 Level 1) containing `{target_host}` and `{target_port}`.
///
/// Percent-encodes `target_host` (including IPv6 `:` characters; surrounding `[...]` brackets if present are stripped before encoding).
/// Rejects empty templates/hosts, port `0`, dot-segment path traversal (`.` / `..` or `%2e` equivalents), unclosed/stray braces, unknown variables, or templates missing either required variable.
pub fn expand_connect_udp_template(template: &str, target_host: &str, target_port: u16) -> Result<String, H3Error> {
    bail_if!(template.is_empty() || target_host.is_empty() || target_port == 0, H3Error::InvalidPseudoHeader);
    let host = target_host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(target_host);
    bail_if!(host.is_empty() || host.contains('[') || host.contains(']') || is_dot_segment(host.as_bytes()), H3Error::InvalidPseudoHeader);
    let bytes = template.as_bytes();
    let (mut out, mut i, mut saw_host, mut saw_port) = (String::with_capacity(template.len() + host.len() + 8), 0usize, false, false);
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                let start = i + 1;
                let Some(rel_end) = bytes[start..].iter().position(|&b| b == b'}') else {
                    return Err(H3Error::InvalidPseudoHeader);
                };
                let var = &template[start..start + rel_end];
                match var {
                    "target_host" => {
                        push_percent_encoded(&mut out, host);
                        saw_host = true;
                    }
                    "target_port" => {
                        push_u16_decimal(&mut out, target_port);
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
    bail_if!(!saw_host || !saw_port, H3Error::InvalidPseudoHeader);
    let path_part = out.split(['?', '#']).next().unwrap_or(&out);
    bail_if!(path_part.as_bytes().split(|&b| b == b'/').any(is_dot_segment), H3Error::InvalidPseudoHeader);
    Ok(out)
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
