//! HTTP-version-independent RFC 9484 IPv4/IPv6/ICMP packet validation, TTL decrement,
//! ICMP error builders, and RFC 9298/9484 URI-template codecs shared across HTTP/2 and HTTP/3.

use crate::{binary_http::as_dyn_sink, ByteSink};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

macro_rules! bail_if {
    ($cond:expr, $err:expr) => {
        if $cond {
            return Err($err);
        }
    };
}
macro_rules! ret_if {
    ($cond:expr, $val:expr) => {
        if $cond {
            return $val;
        }
    };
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

impl AssignedAddress {
    #[doc = "Returns `true` if `addr` belongs to this assigned IP prefix (`1..=32` for IPv4, `1..=128` for IPv6)."]
    #[inline]
    pub const fn contains(&self, addr: IpAddr) -> bool {
        let ((net, nbits), (a, abits)) = (ip_to_u128_bits(self.addr), ip_to_u128_bits(addr));
        ret_if!(nbits != abits || self.prefix_len == 0 || self.prefix_len > nbits, false);
        let shift = nbits - self.prefix_len;
        (a >> shift) == (net >> shift)
    }
}
impl IpAddressRange {
    #[doc = "Returns `true` if `addr` falls within `[self.start, self.end]` (same IP version) and `ip_protocol` matches `self.ip_protocol` (where `0` is a wildcard matching all IP protocols)."]
    #[inline]
    pub const fn matches(&self, addr: IpAddr, ip_protocol: u8) -> bool {
        ret_if!(self.ip_protocol != 0 && self.ip_protocol != ip_protocol, false);
        let ((s, sb), (e, eb), (a, ab)) = (ip_to_u128_bits(self.start), ip_to_u128_bits(self.end), ip_to_u128_bits(addr));
        sb == ab && eb == ab && s <= a && a <= e
    }
}
const fn ip_to_u128_bits(addr: IpAddr) -> (u128, u8) {
    match addr {
        IpAddr::V4(v4) => (u32::from_be_bytes(v4.octets()) as u128, 32),
        IpAddr::V6(v6) => (u128::from_be_bytes(v6.octets()), 128),
    }
}
const fn has_nonzero_host_bits(ip: u128, bits: u8, prefix_len: u8) -> bool {
    if prefix_len >= bits {
        false
    } else if prefix_len == 0 {
        ip != 0
    } else {
        (ip & ((1u128 << (bits - prefix_len)) - 1)) != 0
    }
}

/// Validates that `addr`/`prefix_len` has no non-zero host bits (`allow_zero_prefix` permits `/0`).
#[doc(hidden)]
#[inline]
pub const fn is_valid_ip_prefix(addr: IpAddr, prefix_len: u8, allow_zero_prefix: bool) -> bool {
    if !allow_zero_prefix && prefix_len == 0 {
        return false;
    }
    let (ip, bits) = ip_to_u128_bits(addr);
    prefix_len <= bits && !has_nonzero_host_bits(ip, bits, prefix_len)
}

/// Returns `(u128_value, bit_width)` for `addr`.
#[doc(hidden)]
#[inline]
pub const fn ip_addr_to_u128_bits(addr: IpAddr) -> (u128, u8) {
    ip_to_u128_bits(addr)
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
crate::doc_err_enum! {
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
fn ones_complement_sum(mut sum: u32, data: &[u8]) -> u32 {
    let (chunks8, rem8) = data.as_chunks::<8>();
    if !chunks8.is_empty() {
        let mut acc = 0u128;
        for &c in chunks8 {
            acc += u64::from_ne_bytes(c) as u128;
        }
        let (lo, carry) = (acc as u64).overflowing_add((acc >> 64) as u64);
        let mut f = (lo & 0xffff_ffff) + (lo >> 32) + u64::from(carry);
        f = (f & 0xffff) + (f >> 16);
        f = (f & 0xffff) + (f >> 16);
        f = (f & 0xffff) + (f >> 16);
        sum += u16::from_be_bytes((f as u16).to_ne_bytes()) as u32;
    }
    let (chunks, rem) = rem8.as_chunks::<2>();
    for &c in chunks {
        sum += u16::from_be_bytes(c) as u32;
    }
    if let Some(&last) = rem.first() {
        sum += (last as u32) << 8;
    }
    sum
}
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
    let IpAddr::V4(dst) = validate_ip_packet(invoking_packet)?.src else { return Err(IpPacketError::UnsupportedVersion) };
    let embedded = &invoking_packet[..invoking_packet.len().min(ICMPV4_MAX_PACKET_LEN - 28)];
    let mut ip_hdr = [0u8; 20];
    (ip_hdr[0], ip_hdr[8], ip_hdr[9]) = (0x45, 64, IP_PROTOCOL_ICMPV4);
    ip_hdr[2..4].copy_from_slice(&((28 + embedded.len()) as u16).to_be_bytes());
    ip_hdr[12..16].copy_from_slice(&src.octets());
    ip_hdr[16..20].copy_from_slice(&dst.octets());
    let csum = ipv4_checksum(&ip_hdr).to_be_bytes();
    ip_hdr[10..12].copy_from_slice(&csum);
    write_icmp_error(out, &ip_hdr, 0, error.header_fields(), embedded)
}
fn write_icmp_error(out: &mut dyn ByteSink, ip_hdr: &[u8], pseudo_sum: u32, (icmp_type, icmp_code, rest): (u8, u8, [u8; 4]), embedded: &[u8]) -> Result<usize, IpPacketError> {
    let mut icmp_hdr = [icmp_type, icmp_code, 0, 0, rest[0], rest[1], rest[2], rest[3]];
    let sum = ones_complement_sum(ones_complement_sum(pseudo_sum, &icmp_hdr), embedded);
    icmp_hdr[2..4].copy_from_slice(&fold_ones_complement(sum).to_be_bytes());
    let total = ip_hdr.len() + 8 + embedded.len();
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(total)
    {
        let il = ip_hdr.len();
        dst[..il].copy_from_slice(ip_hdr);
        dst[il..il + 8].copy_from_slice(&icmp_hdr);
        dst[il + 8..].copy_from_slice(embedded);
        return Ok(total);
    }
    out.reserve(total);
    let start = out.len();
    if out.try_extend_from_slice(ip_hdr).is_err() || out.try_extend_from_slice(&icmp_hdr).is_err() || out.try_extend_from_slice(embedded).is_err() {
        out.truncate(start);
        return Err(IpPacketError::BufferTooSmall);
    }
    Ok(total)
}
/// Builds a complete RFC 792 / RFC 9484 IPv4 + ICMPv4 error packet addressed to `invoking_packet`'s source IP with accurate RFC 1071 IPv4 and ICMPv4 checksums, capped at 576 bytes total.
///
/// ```
/// use core::net::Ipv4Addr;
/// use marbhttp_header_secure::masque_ip::{build_icmpv4_time_exceeded, ipv4_checksum, parse_icmp_error_packet};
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
    "Builds an ICMPv4 Fragmentation Needed (Type `3`, Code `4`) packet advertising `next_hop_mtu` for `invoking_packet`." build_icmpv4_fragmentation_needed(next_hop_mtu: u16)
        => Icmpv4Error::FragmentationNeeded { next_hop_mtu };
    "Builds an ICMPv4 Destination Unreachable (Type `3`, `code`) packet for `invoking_packet`." build_icmpv4_dest_unreachable(code: u8) => Icmpv4Error::DestinationUnreachable { code };
);
#[inline(never)]
fn build_icmpv6_error_dyn(src: Ipv6Addr, invoking_packet: &[u8], error: Icmpv6Error, out: &mut dyn ByteSink) -> Result<usize, IpPacketError> {
    let IpAddr::V6(dst) = validate_ip_packet(invoking_packet)?.src else { return Err(IpPacketError::UnsupportedVersion) };
    let embedded = &invoking_packet[..invoking_packet.len().min(ICMPV6_MAX_PACKET_LEN - 48)];
    let payload_len = 8 + embedded.len();
    let mut ip_hdr = [0u8; 40];
    (ip_hdr[0], ip_hdr[6], ip_hdr[7]) = (0x60, IP_PROTOCOL_ICMPV6, 64);
    ip_hdr[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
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
            bail_if!(ipv4_checksum(&packet[..header_len]) != 0, IpPacketError::InvalidChecksum);
            let src = IpAddr::V4(Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]));
            Ok(IpPacketInfo { version: 4, header_len, total_len, src, dst, ip_protocol: packet[9], ttl: packet[8] })
        }
        6 => {
            bail_if!(packet.len() < 40, IpPacketError::Truncated);
            let total_len = 40 + u16::from_be_bytes([packet[4], packet[5]]) as usize;
            bail_if!(require_full_len && total_len != packet.len(), IpPacketError::LengthMismatch);
            let (Some(src), Some(dst)) = (packet[8..24].first_chunk::<16>(), packet[24..40].first_chunk::<16>()) else { return Err(IpPacketError::Truncated) };
            Ok(IpPacketInfo { version: 6, header_len: 40, total_len, src: IpAddr::V6(Ipv6Addr::from(*src)), dst: IpAddr::V6(Ipv6Addr::from(*dst)), ip_protocol: packet[6], ttl: packet[7] })
        }
        _ => Err(IpPacketError::UnsupportedVersion),
    }
}
#[doc = "Validates an ICMPv4 or ICMPv6 error packet (outer IP header, ICMP checksum, ICMP error type, and embedded invoking IP header) in a single zero-allocation pass."]
pub fn parse_icmp_error_packet(packet: &[u8]) -> Result<IcmpErrorInfo, IpPacketError> {
    let outer = validate_ip_packet(packet)?;
    let icmp = &packet[outer.header_len..];
    let Some((&hdr, embedded)) = icmp.split_first_chunk::<8>() else { return Err(IpPacketError::NotIcmpError) };
    let (icmp_type, icmp_code, rest_of_header) = (hdr[0], hdr[1], [hdr[4], hdr[5], hdr[6], hdr[7]]);
    match (outer.version, outer.ip_protocol) {
        (4, IP_PROTOCOL_ICMPV4) => {
            bail_if!(!matches!(icmp_type, 3 | 4 | 5 | 11 | 12), IpPacketError::NotIcmpError);
            bail_if!(ipv4_checksum(icmp) != 0, IpPacketError::InvalidIcmpChecksum);
        }
        (6, IP_PROTOCOL_ICMPV6) => {
            bail_if!(icmp_type >= 128, IpPacketError::NotIcmpError);
            let (IpAddr::V6(src), IpAddr::V6(dst)) = (outer.src, outer.dst) else { return Err(IpPacketError::UnsupportedVersion) };
            bail_if!(icmpv6_checksum(src, dst, icmp) != 0, IpPacketError::InvalidIcmpChecksum);
        }
        _ => return Err(IpPacketError::NotIcmpError),
    }
    let invoking = parse_ip_header_inner(embedded, false).map_err(|_| IpPacketError::InvalidInvokingPacket)?;
    bail_if!(invoking.version != outer.version, IpPacketError::InvalidInvokingPacket);
    Ok(IcmpErrorInfo { version: outer.version, icmp_type, icmp_code, rest_of_header, outer, invoking, invoking_len: embedded.len() })
}
/// Validates a tunneled ICMPv4/ICMPv6 error packet for a CONNECT-IP client per RFC 9484 §6/§9, verifying outer/invoking consistency (`outer.dst == invoking.src`), assigned client IP ownership, and advertised route
/// authorization to block cross-client ICMP spoofing (failing closed when either `assigned_addresses` or `allowed_routes` is empty).
pub fn validate_tunneled_icmp_error(packet: &[u8], assigned_addresses: &[AssignedAddress], allowed_routes: &[IpAddressRange]) -> Result<IcmpErrorInfo, IpPacketError> {
    let info = parse_icmp_error_packet(packet)?;
    bail_if!(info.outer.dst != info.invoking.src, IpPacketError::SpoofedInvokingPacket);
    bail_if!(!assigned_addresses.iter().any(|a| a.contains(info.invoking.src)), IpPacketError::SpoofedInvokingPacket);
    bail_if!(!allowed_routes.iter().any(|r| r.matches(info.invoking.dst, info.invoking.ip_protocol)), IpPacketError::SpoofedInvokingPacket);
    Ok(info)
}
/// Validates an encapsulated IPv4 or IPv6 packet in a single O(1), allocation-free pass per RFC 9484 §6.
pub fn validate_ip_packet(packet: &[u8]) -> Result<IpPacketInfo, IpPacketError> {
    parse_ip_header_inner(packet, true)
}
/// Validates an encapsulated IPv4 or IPv6 packet and decrements its TTL (IPv4) or Hop Limit (IPv6) in O(1) with an incremental RFC 1624 IPv4 header checksum update.
///
/// If TTL or Hop Limit is `<= 1`, returns [`IpPacketError::TtlExpired`] without mutating `packet`.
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

#[cfg(feature = "alloc")]
mod templates {
    use super::{is_valid_ip_prefix, IpAddr, Ipv6Addr};
    use crate::{
        _swar::write_u64_slice,
        uri::{percent_decode_cow, percent_encode_cow, EncodeSet},
    };
    use alloc::string::{String, ToString};

    crate::doc_err_enum! {
        /// Error returned by RFC 9298 / RFC 9484 URI template expansion and parsing.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum MasqueTemplateError {
            InvalidTemplate => "URI template, target host/IP, port, or request target was invalid.", "invalid MASQUE URI template or target";
        }
    }

    const fn validate_ip_prefix(addr: IpAddr, prefix_len: u8, allow_zero_prefix: bool) -> Result<(), MasqueTemplateError> {
        if is_valid_ip_prefix(addr, prefix_len, allow_zero_prefix) {
            Ok(())
        } else {
            Err(MasqueTemplateError::InvalidTemplate)
        }
    }

    const BF_INVALID_URI: u8 = 1 << 0;
    const BF_TPL_VAR_FORBIDDEN: u8 = 1 << 1;
    const BF_DNS_LABEL: u8 = 1 << 2;
    const BF_DIGIT: u8 = 1 << 3;
    const BF_BRACKET: u8 = 1 << 4;
    const fn mask_if(c: bool, m: u8) -> u8 {
        if c {
            m
        } else {
            0
        }
    }
    static MASQUE_BYTE_FLAGS: crate::Aligned64<[u8; 256]> = {
        let mut t = [0u8; 256];
        let mut i = 0usize;
        while i < 256 {
            let b = i as u8;
            t[i] = mask_if(b <= 0x20 || b == 0x7f || b == b'#' || b == b'\\', BF_INVALID_URI)
                | mask_if(matches!(b, b'/' | b'?' | b'#' | b'&' | b'=' | b'\\'), BF_TPL_VAR_FORBIDDEN)
                | mask_if(b.is_ascii_alphanumeric() || b == b'-' || b == b'_', BF_DNS_LABEL)
                | mask_if(b.is_ascii_digit(), BF_DIGIT)
                | mask_if(b == b'[' || b == b']', BF_BRACKET);
            i += 1;
        }
        crate::Aligned64(t)
    };
    fn is_dot_token(b: &[u8]) -> Option<usize> {
        if b.first() == Some(&b'.') {
            Some(1)
        } else if b.len() >= 3 && b[0] == b'%' && b[1] == b'2' && matches!(b[2], b'e' | b'E') {
            Some(3)
        } else {
            None
        }
    }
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
    fn parse_two_var_template<'a>(template: &'a str, var_a: &str, var_b: &str, require_both: bool) -> Result<ParsedTwoVarTemplate<'a>, MasqueTemplateError> {
        bail_if!(template.is_empty(), MasqueTemplateError::InvalidTemplate);
        let (bytes, mut i, mut var_count) = (template.as_bytes(), 0usize, 0u8);
        let (mut lit0_end, mut var1_end, mut lit1_end, mut var2_end) = (0usize, 0usize, 0usize, 0usize);
        let (mut saw_a, mut saw_b, mut first_is_a) = (false, false, false);
        while i < bytes.len() {
            let b = bytes[i];
            bail_if!(is_invalid_uri_byte(b), MasqueTemplateError::InvalidTemplate);
            match b {
                b'{' => {
                    let start = i + 1;
                    let mut rel_end = 0usize;
                    while start + rel_end < bytes.len() {
                        let vb = bytes[start + rel_end];
                        if vb == b'}' {
                            break;
                        }
                        bail_if!(is_invalid_uri_byte(vb), MasqueTemplateError::InvalidTemplate);
                        rel_end += 1;
                    }
                    bail_if!(start + rel_end >= bytes.len(), MasqueTemplateError::InvalidTemplate);
                    let var = &template[start..start + rel_end];
                    let is_a = if var == var_a {
                        bail_if!(saw_a, MasqueTemplateError::InvalidTemplate);
                        saw_a = true;
                        true
                    } else if var == var_b {
                        bail_if!(saw_b, MasqueTemplateError::InvalidTemplate);
                        saw_b = true;
                        false
                    } else {
                        return Err(MasqueTemplateError::InvalidTemplate);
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
                b'}' => return Err(MasqueTemplateError::InvalidTemplate),
                _ => i += 1,
            }
        }
        bail_if!(require_both && (!saw_a || !saw_b || var_count != 2), MasqueTemplateError::InvalidTemplate);
        let (lit0, lit1, lit2) = match var_count {
            0 => (template, "", ""),
            1 => (&template[..lit0_end], &template[var1_end..], ""),
            _ => {
                let mid = &template[var1_end..lit1_end];
                bail_if!(mid.is_empty(), MasqueTemplateError::InvalidTemplate);
                (&template[..lit0_end], mid, &template[var2_end..])
            }
        };
        Ok(ParsedTwoVarTemplate { lit0, lit1, lit2, var_count, first_is_a, saw_a, saw_b })
    }
    impl<'a> ParsedTwoVarTemplate<'a> {
        fn expand(&self, val_a: &str, val_b: &str) -> Result<String, MasqueTemplateError> {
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
            bail_if!(has_dot_segments(&out), MasqueTemplateError::InvalidTemplate);
            Ok(out)
        }
        fn extract<'b>(&self, request_target: &'b str) -> Result<(Option<&'b str>, Option<&'b str>), MasqueTemplateError> {
            bail_if!(request_target.is_empty() || has_invalid_uri_or_dot_segment(request_target), MasqueTemplateError::InvalidTemplate);
            match self.var_count {
                0 => {
                    bail_if!(request_target != self.lit0, MasqueTemplateError::InvalidTemplate);
                    Ok((None, None))
                }
                1 => {
                    let val = request_target.strip_prefix(self.lit0).and_then(|r| r.strip_suffix(self.lit1)).ok_or(MasqueTemplateError::InvalidTemplate)?;
                    Ok(if self.first_is_a { (Some(val), None) } else { (None, Some(val)) })
                }
                _ => {
                    let mid = request_target.strip_prefix(self.lit0).and_then(|r| r.strip_suffix(self.lit2)).ok_or(MasqueTemplateError::InvalidTemplate)?;
                    if self.first_is_a {
                        let pos = mid.rfind(self.lit1).ok_or(MasqueTemplateError::InvalidTemplate)?;
                        Ok((Some(&mid[..pos]), Some(&mid[pos + self.lit1.len()..])))
                    } else {
                        let pos = mid.find(self.lit1).ok_or(MasqueTemplateError::InvalidTemplate)?;
                        Ok((Some(&mid[pos + self.lit1.len()..]), Some(&mid[..pos])))
                    }
                }
            }
        }
    }
    fn decode_template_var(raw: &str) -> Result<alloc::borrow::Cow<'_, [u8]>, MasqueTemplateError> {
        bail_if!(raw.is_empty() || raw.as_bytes().iter().any(|&b| (MASQUE_BYTE_FLAGS.0[b as usize] & BF_TPL_VAR_FORBIDDEN) != 0), MasqueTemplateError::InvalidTemplate);
        percent_decode_cow(raw.as_bytes()).map_err(|_| MasqueTemplateError::InvalidTemplate)
    }
    fn format_u64_stack(value: u64, buf: &mut [u8]) -> Result<&str, MasqueTemplateError> {
        let len = write_u64_slice(value, buf).unwrap_or(0);
        core::str::from_utf8(&buf[..len]).map_err(|_| MasqueTemplateError::InvalidTemplate)
    }
    /// Expands an RFC 9298 §3 CONNECT-UDP URI template (RFC 6570 Level 1) containing `{target_host}` and `{target_port}`.
    ///
    /// Percent-encodes `target_host` (including IPv6 `:` characters; surrounding `[...]` brackets if present are stripped
    /// before encoding). Rejects empty templates/hosts, port `0`, invalid URI characters, adjacent variables, dot-segment
    /// path traversal (`.` / `..` or `%2e` equivalents), unclosed/stray braces, unknown or duplicate variables, or templates missing either required variable.
    pub fn expand_connect_udp_template(template: &str, target_host: &str, target_port: u16) -> Result<String, MasqueTemplateError> {
        bail_if!(target_host.is_empty() || target_port == 0, MasqueTemplateError::InvalidTemplate);
        let host = target_host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(target_host);
        bail_if!(host.is_empty() || host.as_bytes().iter().any(|&b| (MASQUE_BYTE_FLAGS.0[b as usize] & BF_BRACKET) != 0) || is_dot_segment(host.as_bytes()), MasqueTemplateError::InvalidTemplate);
        let parts = parse_two_var_template(template, "target_host", "target_port", true)?;
        let enc_host = percent_encode_cow(host.as_bytes(), EncodeSet::Unreserved);
        let enc_host = core::str::from_utf8(&enc_host).map_err(|_| MasqueTemplateError::InvalidTemplate)?;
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
    fn has_invalid_uri_chars(s: &str) -> bool {
        s.as_bytes().iter().any(|&b| is_invalid_uri_byte(b))
    }
    fn has_dot_segments(s: &str) -> bool {
        s.split(['?', '#']).next().unwrap_or(s).as_bytes().split(|&b| b == b'/').any(is_dot_segment)
    }
    fn has_invalid_uri_or_dot_segment(s: &str) -> bool {
        let bytes = s.as_bytes();
        let mut seg_start = 0usize;
        let mut in_path = true;
        for (i, &b) in bytes.iter().enumerate() {
            if is_invalid_uri_byte(b) {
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
    fn parse_connect_udp_port(raw: &str) -> Result<u16, MasqueTemplateError> {
        let b = raw.as_bytes();
        bail_if!(b.first() == Some(&b'0'), MasqueTemplateError::InvalidTemplate);
        match crate::uri::_parse_port_tail(b, 0, false) {
            Some((Some(port), end)) if port != 0 && end == b.len() => Ok(port),
            _ => Err(MasqueTemplateError::InvalidTemplate),
        }
    }
    fn parse_ipv6_authority(bracketed: &[u8]) -> Result<&[u8], MasqueTemplateError> {
        use crate::uri::{parse_authority_bytes, HostKind};
        let auth = parse_authority_bytes(bracketed).map_err(|_| MasqueTemplateError::InvalidTemplate)?;
        bail_if!(auth.kind() != HostKind::Ipv6 || auth.port().is_some(), MasqueTemplateError::InvalidTemplate);
        Ok(auth.host_unbracketed(bracketed))
    }
    fn validate_connect_udp_host(host: &str) -> Result<&str, MasqueTemplateError> {
        use crate::uri::_fast_canonical_ipv4;
        let b = host.as_bytes();
        bail_if!(b.is_empty() || b.len() > 255, MasqueTemplateError::InvalidTemplate);
        ret_if!(_fast_canonical_ipv4(b), Ok(host));
        ret_if!(b[0] == b'[', core::str::from_utf8(parse_ipv6_authority(b)?).map_err(|_| MasqueTemplateError::InvalidTemplate));
        if b.contains(&b':') {
            bail_if!(b.len() > 45, MasqueTemplateError::InvalidTemplate);
            let mut bracketed = [0u8; 47];
            bracketed[0] = b'[';
            bracketed[1..1 + b.len()].copy_from_slice(b);
            bracketed[1 + b.len()] = b']';
            parse_ipv6_authority(&bracketed[..b.len() + 2])?;
            return Ok(host);
        }
        bail_if!(b[0] == b'.' || is_dot_segment(b), MasqueTemplateError::InvalidTemplate);
        let trimmed = host.strip_suffix('.').unwrap_or(host);
        bail_if!(trimmed.is_empty() || trimmed.ends_with('.'), MasqueTemplateError::InvalidTemplate);
        let mut last_all_digits = false;
        for label in trimmed.split('.') {
            let lb = label.as_bytes();
            bail_if!(lb.is_empty() || lb.len() > 63 || lb[0] == b'-' || lb[lb.len() - 1] == b'-', MasqueTemplateError::InvalidTemplate);
            let mut all_digits = true;
            for &c in lb {
                let f = MASQUE_BYTE_FLAGS.0[c as usize];
                bail_if!((f & BF_DNS_LABEL) == 0, MasqueTemplateError::InvalidTemplate);
                all_digits &= (f & BF_DIGIT) != 0;
            }
            last_all_digits = all_digits;
        }
        bail_if!(last_all_digits, MasqueTemplateError::InvalidTemplate);
        Ok(host)
    }
    /// Server-side RFC 9298 §3 `CONNECT-UDP` URI-template parser extracting and validating `(target_host, target_port)` from `request_target`.
    ///
    /// Matches `template` literals strictly, percent-decodes `target_host`, normalizes bracketed IPv6 literals to
    /// canonical unbracketed form, and rejects path traversal (`.` / `..` / `%2e`), path/query smuggling delimiters,
    /// duplicate or missing template variables, invalid ports (`0`, `> 65535`, leading zeros, non-digits), invalid percent-encoding, and non-IPv4/IPv6/DNS hosts (including `host:port` smuggling).
    pub fn parse_connect_udp_template(template: &str, request_target: &str) -> Result<ConnectUdpTarget, MasqueTemplateError> {
        let tpl = parse_two_var_template(template, "target_host", "target_port", true)?;
        let (Some(raw_host), Some(raw_port)) = tpl.extract(request_target)? else { return Err(MasqueTemplateError::InvalidTemplate) };
        let port = parse_connect_udp_port(raw_port)?;
        let decoded = decode_template_var(raw_host)?;
        let host = match decoded {
            alloc::borrow::Cow::Borrowed(bytes) => {
                let host_str = core::str::from_utf8(bytes).map_err(|_| MasqueTemplateError::InvalidTemplate)?;
                validate_connect_udp_host(host_str)?.to_string()
            }
            alloc::borrow::Cow::Owned(bytes) => {
                let s = String::from_utf8(bytes).map_err(|_| MasqueTemplateError::InvalidTemplate)?;
                let valid = validate_connect_udp_host(&s)?;
                if valid.len() == s.len() {
                    s
                } else {
                    valid.to_string()
                }
            }
        };
        Ok(ConnectUdpTarget { host, port })
    }

    /// Parsed and validated RFC 9484 §3 `CONNECT-IP` target (`target`, `ip_protocol`).
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    pub struct ConnectIpTarget {
        /// Percent-decoded, validated target (IPv4, unbracketed IPv6, CIDR prefix, or DNS hostname), or `None` for wildcard `*` / static templates.
        pub target: Option<String>,
        /// Validated IP protocol number (`0..=255`), or `None` for wildcard `*` / templates without `{ipproto}`.
        pub ip_protocol: Option<u8>,
    }
    fn parse_strict_u8(raw: &str) -> Result<u8, MasqueTemplateError> {
        let b = raw.as_bytes();
        bail_if!(b.is_empty() || b.len() > 3 || (b.len() > 1 && b[0] == b'0'), MasqueTemplateError::InvalidTemplate);
        let mut val = 0u16;
        for &c in b {
            let d = c.wrapping_sub(b'0');
            bail_if!(d > 9, MasqueTemplateError::InvalidTemplate);
            val = val * 10 + d as u16;
        }
        bail_if!(val > 255, MasqueTemplateError::InvalidTemplate);
        Ok(val as u8)
    }
    fn validate_connect_ip_target(raw: &str) -> Result<Option<alloc::borrow::Cow<'_, str>>, MasqueTemplateError> {
        bail_if!(raw.is_empty() || has_invalid_uri_chars(raw) || is_dot_segment(raw.as_bytes()), MasqueTemplateError::InvalidTemplate);
        ret_if!(raw == "*", Ok(None));
        if let Some((addr_part, prefix_part)) = raw.split_once('/') {
            bail_if!(prefix_part.contains('/'), MasqueTemplateError::InvalidTemplate);
            let unbracketed = addr_part.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(addr_part);
            let ip: IpAddr = if addr_part.starts_with('[') {
                IpAddr::V6(unbracketed.parse::<Ipv6Addr>().map_err(|_| MasqueTemplateError::InvalidTemplate)?)
            } else {
                unbracketed.parse::<IpAddr>().map_err(|_| MasqueTemplateError::InvalidTemplate)?
            };
            let prefix_len = parse_strict_u8(prefix_part)?;
            validate_ip_prefix(ip, prefix_len, true).map_err(|_| MasqueTemplateError::InvalidTemplate)?;
            return Ok(Some(alloc::borrow::Cow::Owned(alloc::format!("{ip}/{prefix_len}"))));
        }
        Ok(Some(alloc::borrow::Cow::Borrowed(validate_connect_udp_host(raw)?)))
    }
    /// Expands an RFC 9484 §3 CONNECT-IP URI template (RFC 6570 Level 1) supporting static paths, `{target}`, and `{ipproto}`.
    ///
    /// Percent-encodes reserved characters in `target` (such as IPv6 `:` and CIDR `/`), substitutes `*` for `None` when a
    /// variable is present, and rejects invalid URI characters, adjacent variables, dot-segment traversal, or invalid targets.
    pub fn expand_connect_ip_template(template: &str, target: Option<&str>, ip_protocol: Option<u8>) -> Result<String, MasqueTemplateError> {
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
                        core::str::from_utf8(&enc_bytes).map_err(|_| MasqueTemplateError::InvalidTemplate)?
                    }
                },
            }
        } else {
            ""
        };
        let mut proto_buf = [0u8; 3];
        let proto_str = if !tpl.saw_b {
            ""
        } else if let Some(p) = ip_protocol {
            format_u64_stack(p as u64, &mut proto_buf)?
        } else {
            "*"
        };
        tpl.expand(enc_target, proto_str)
    }
    #[doc = "Server-side RFC 9484 §3 `CONNECT-IP` URI-template parser extracting and validating `ConnectIpTarget` from `request_target`."]
    pub fn parse_connect_ip_template(template: &str, request_target: &str) -> Result<ConnectIpTarget, MasqueTemplateError> {
        let tpl = parse_two_var_template(template, "target", "ipproto", false)?;
        let (raw_target, raw_proto) = tpl.extract(request_target)?;
        let target = if let Some(rt) = raw_target {
            let decoded = decode_template_var(rt)?;
            let decoded_str = core::str::from_utf8(&decoded).map_err(|_| MasqueTemplateError::InvalidTemplate)?;
            validate_connect_ip_target(decoded_str)?.map(alloc::borrow::Cow::into_owned)
        } else {
            None
        };
        let ip_protocol = raw_proto.filter(|&p| p != "*").map(parse_strict_u8).transpose()?;
        Ok(ConnectIpTarget { target, ip_protocol })
    }
}

#[cfg(feature = "alloc")]
pub use templates::{expand_connect_ip_template, expand_connect_udp_template, parse_connect_ip_template, parse_connect_udp_template, ConnectIpTarget, ConnectUdpTarget, MasqueTemplateError};
