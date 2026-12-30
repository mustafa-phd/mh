//! Zero-copy, allocation-free RFC 7239 `Forwarded`, `X-Forwarded-*`, and RFC 9110 `Via` parsers and [`ByteSink`] formatters.
//!
//! ```
//! use marbhttp_header_secure::forwarded::{parse_forwarded, parse_x_forwarded_for, resolve_x_forwarded_for_client, NodeId};
//! let el = parse_forwarded(b"for=\"[2001:db8::1]:4711\";proto=https;host=example.com").next().unwrap().unwrap();
//! assert_eq!((el.for_node.unwrap().id, el.proto, el.host), (NodeId::Ipv6(b"2001:db8::1"), Some(b"https".as_slice()), Some(b"example.com".as_slice())));
//! assert_eq!(resolve_x_forwarded_for_client(b"203.0.113.195, 70.41.3.18, 150.172.238.178", 1).unwrap(), Some(b"70.41.3.18".as_slice()));
//! assert_eq!(parse_x_forwarded_for(b"192.0.2.1, ::1").count(), 2);
//! ```

use crate::{
    _swar, bail_if, doc_enum, ensure, eq_ascii_4, impl_error_display, is_all_vchar_sp, is_ctl_byte, is_tchar, is_tchar_byte, read_le_u64, scan_quoted_checked, scan_tchar_end,
    sink::write_atomic,
    skip_ows, split_byte_swar, swar_bad_vchar8, trim_ows, unescape_quoted_to_sink,
    uri::{self, Authority},
    write_quoted_escaped, write_raw_quoted, write_u64_sink, ByteSink, Span, StreamCursor,
};

/// Maximum number of unknown extension parameters recorded per RFC 7239 `Forwarded` element.
pub const MAX_FORWARDED_EXTENSIONS: usize = 8;

doc_enum! { /// Error returned when parsing or formatting `Forwarded`, `X-Forwarded-*`, or `Via` headers.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum ForwardedError {
    Empty => "Forwarding header value was empty."; InvalidSyntax => "Forwarding header violated RFC 7239 / RFC 9110 syntax or contained control bytes.";
    InvalidNode => "RFC 7239 `for`/`by` node identifier or port was invalid."; InvalidHost => "`host` / `X-Forwarded-Host` authority was invalid.";
    InvalidProto => "`proto` / `X-Forwarded-Proto` scheme was invalid."; InvalidVia => "RFC 9110 `Via` hop entry was malformed.";
    InvalidCidr => "CIDR block syntax or prefix length was invalid.";
    TooManyExtensions => "`Forwarded` element exceeded `MAX_FORWARDED_EXTENSIONS`."; Overflow => "Destination [`ByteSink`] overflowed.";
} }
#[doc = "Validated RFC 7239 §6 `nodename` identifier."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeId<'a> {
    #[doc = "Canonical dotted-quad IPv4 address (e.g. `192.0.2.60`)."]
    Ipv4(&'a [u8]),
    #[doc = "Unbracketed validated IPv6 address (e.g. `2001:db8::1`)."]
    Ipv6(&'a [u8]),
    #[doc = "Literal `unknown` identifier."]
    Unknown,
    #[doc = "Obfuscated `_node` identifier per RFC 7239 §6.3."]
    Obfuscated(&'a [u8]),
}
#[doc = "Validated RFC 7239 §6.2 `node-port`."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodePort<'a> {
    #[doc = "Numeric TCP port (`0..=65535`)."]
    Numeric(u16),
    #[doc = "Obfuscated `_port` identifier."]
    Obfuscated(&'a [u8]),
}
#[doc = "Validated RFC 7239 `for` / `by` node (`nodename[:port]`)."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Node<'a> {
    #[doc = "Node identifier."]
    pub id: NodeId<'a>,
    #[doc = "Optional node port."]
    pub port: Option<NodePort<'a>>,
}
#[doc = "Zero-copy parsed RFC 7239 `forwarded-element`."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardedElement<'a> {
    #[doc = "`by` parameter (proxy interface)."]
    pub by: Option<Node<'a>>,
    #[doc = "`for` parameter (client / upstream node)."]
    pub for_node: Option<Node<'a>>,
    #[doc = "`host` parameter (validated RFC 3986 authority)."]
    pub host: Option<&'a [u8]>,
    #[doc = "`proto` parameter (validated RFC 3986 scheme)."]
    pub proto: Option<&'a [u8]>,
    extensions: [(&'a [u8], &'a [u8]); MAX_FORWARDED_EXTENSIONS],
    extension_count: u8,
    raw_ext_mask: u8,
}
#[doc = "Zero-copy streaming iterator over comma-separated RFC 7239 `Forwarded` elements."]
#[derive(Clone, Debug)]
pub struct ForwardedIter<'a>(StreamCursor<'a>);
#[doc = "Zero-copy streaming iterator over comma-separated `X-Forwarded-For` IP hops."]
#[derive(Clone, Debug)]
pub struct XForwardedForIter<'a>(StreamCursor<'a>);
#[doc = "Zero-copy parsed RFC 9110 §7.6.3 `Via` hop entry."]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ViaHop<'a> {
    #[doc = "Optional `protocol-name` before `/` (defaults to HTTP when `None`)."]
    pub protocol_name: Option<&'a [u8]>,
    #[doc = "Required `protocol-version` token (e.g. `1.1`, `2`)."]
    pub protocol_version: &'a [u8],
    #[doc = "Required `received-by` authority (`host[:port]`) or pseudonym token."]
    pub received_by: &'a [u8],
    #[doc = "Optional outer `comment` slice (including enclosing `(...)`)."]
    pub comment: Option<&'a [u8]>,
}
#[doc = "Zero-copy streaming iterator over comma-separated RFC 9110 `Via` hops."]
#[derive(Clone, Debug)]
pub struct ViaIter<'a>(StreamCursor<'a>);
impl_error_display!(ForwardedError { Empty => "empty forwarding header", InvalidSyntax => "invalid forwarding header syntax", InvalidNode => "invalid Forwarded node", InvalidHost => "invalid forwarded host", InvalidProto => "invalid forwarded proto", InvalidVia => "invalid Via header", InvalidCidr => "invalid CIDR block", TooManyExtensions => "too many Forwarded extension parameters", Overflow => "forwarding sink overflow" });
crate::impl_from_sink_overflow!(ForwardedError => Overflow);

/// Validated `no_std` IPv4 CIDR block (`network/prefix_len`, `prefix_len <= 32`) with O(1) bitmask membership checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    network: u32,
    mask: u32,
    prefix_len: u8,
}

impl Ipv4Cidr {
    /// Creates an [`Ipv4Cidr`] from raw big-endian octets and `prefix_len` (`0..=32`), masking host bits.
    #[inline]
    pub const fn new(octets: [u8; 4], prefix_len: u8) -> Result<Self, ForwardedError> {
        if prefix_len > 32 {
            return Err(ForwardedError::InvalidCidr);
        }
        let mask = if prefix_len == 0 { 0 } else { u32::MAX << (32 - prefix_len) };
        let network = u32::from_be_bytes(octets) & mask;
        Ok(Self { network, mask, prefix_len })
    }

    /// Creates an [`Ipv4Cidr`] from a [`core::net::Ipv4Addr`] and `prefix_len` (`0..=32`), masking host bits.
    #[inline]
    pub const fn from_ipv4(addr: core::net::Ipv4Addr, prefix_len: u8) -> Result<Self, ForwardedError> {
        Self::new(addr.octets(), prefix_len)
    }

    /// Parses a canonical IPv4 CIDR byte slice (e.g. `b"10.0.0.0/8"`, `b"192.0.2.1/32"`).
    #[inline]
    pub fn parse(input: &[u8]) -> Result<Self, ForwardedError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), ForwardedError::Empty);
        let (addr_raw, prefix_raw) = match split_byte_swar(s, b'/') {
            (a, Some(p)) => (a, p),
            (_, None) => return Err(ForwardedError::InvalidCidr),
        };
        let addr = parse_ipv4_addr(addr_raw).ok_or(ForwardedError::InvalidCidr)?;
        let prefix_len = parse_prefix_len(prefix_raw, 32).ok_or(ForwardedError::InvalidCidr)?;
        Self::from_ipv4(addr, prefix_len)
    }

    /// Returns the masked IPv4 network address.
    #[inline(always)]
    pub const fn network(&self) -> core::net::Ipv4Addr {
        core::net::Ipv4Addr::from_bits(self.network)
    }

    /// Returns the CIDR prefix length (`0..=32`).
    #[inline(always)]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Returns `true` if `octets` falls inside this IPv4 CIDR range in O(1) time.
    #[inline(always)]
    pub const fn contains_octets(&self, octets: [u8; 4]) -> bool {
        (u32::from_be_bytes(octets) & self.mask) == self.network
    }

    /// Returns `true` if `addr` falls inside this IPv4 CIDR range in O(1) time.
    #[inline(always)]
    pub const fn contains(&self, addr: core::net::Ipv4Addr) -> bool {
        self.contains_octets(addr.octets())
    }
}

/// Validated `no_std` IPv6 CIDR block (`network/prefix_len`, `prefix_len <= 128`) with O(1) bitmask membership checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ipv6Cidr {
    network: u128,
    mask: u128,
    prefix_len: u8,
}

impl Ipv6Cidr {
    /// Creates an [`Ipv6Cidr`] from raw big-endian octets and `prefix_len` (`0..=128`), masking host bits.
    #[inline]
    pub const fn new(octets: [u8; 16], prefix_len: u8) -> Result<Self, ForwardedError> {
        if prefix_len > 128 {
            return Err(ForwardedError::InvalidCidr);
        }
        let mask = if prefix_len == 0 { 0 } else { u128::MAX << (128 - prefix_len) };
        let network = u128::from_be_bytes(octets) & mask;
        Ok(Self { network, mask, prefix_len })
    }

    /// Creates an [`Ipv6Cidr`] from a [`core::net::Ipv6Addr`] and `prefix_len` (`0..=128`), masking host bits.
    #[inline]
    pub const fn from_ipv6(addr: core::net::Ipv6Addr, prefix_len: u8) -> Result<Self, ForwardedError> {
        Self::new(addr.octets(), prefix_len)
    }

    /// Parses a canonical IPv6 CIDR byte slice (e.g. `b"2001:db8::/32"`, `b"::1/128"`).
    #[inline]
    pub fn parse(input: &[u8]) -> Result<Self, ForwardedError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), ForwardedError::Empty);
        let (addr_raw, prefix_raw) = match split_byte_swar(s, b'/') {
            (a, Some(p)) => (a, p),
            (_, None) => return Err(ForwardedError::InvalidCidr),
        };
        let addr = parse_ipv6_addr(addr_raw).ok_or(ForwardedError::InvalidCidr)?;
        let prefix_len = parse_prefix_len(prefix_raw, 128).ok_or(ForwardedError::InvalidCidr)?;
        Self::from_ipv6(addr, prefix_len)
    }

    /// Returns the masked IPv6 network address.
    #[inline(always)]
    pub const fn network(&self) -> core::net::Ipv6Addr {
        core::net::Ipv6Addr::from_bits(self.network)
    }

    /// Returns the CIDR prefix length (`0..=128`).
    #[inline(always)]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Returns `true` if `octets` falls inside this IPv6 CIDR range in O(1) time.
    #[inline(always)]
    pub const fn contains_octets(&self, octets: [u8; 16]) -> bool {
        (u128::from_be_bytes(octets) & self.mask) == self.network
    }

    /// Returns `true` if `addr` falls inside this IPv6 CIDR range in O(1) time.
    #[inline(always)]
    pub const fn contains(&self, addr: core::net::Ipv6Addr) -> bool {
        self.contains_octets(addr.octets())
    }
}

/// Validated `no_std` IPv4 or IPv6 CIDR block for trusted-proxy matching.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpCidr {
    /// IPv4 CIDR block.
    V4(Ipv4Cidr),
    /// IPv6 CIDR block.
    V6(Ipv6Cidr),
}

impl From<Ipv4Cidr> for IpCidr {
    #[inline(always)]
    fn from(v: Ipv4Cidr) -> Self {
        Self::V4(v)
    }
}

impl From<Ipv6Cidr> for IpCidr {
    #[inline(always)]
    fn from(v: Ipv6Cidr) -> Self {
        Self::V6(v)
    }
}

impl IpCidr {
    /// Parses either an IPv4 or IPv6 CIDR byte slice (e.g. `b"10.0.0.0/8"` or `b"2001:db8::/32"`).
    #[inline]
    pub fn parse(input: &[u8]) -> Result<Self, ForwardedError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), ForwardedError::Empty);
        if _swar::find_byte_swar(s, b':').is_some() {
            Ipv6Cidr::parse(s).map(Self::V6)
        } else {
            Ipv4Cidr::parse(s).map(Self::V4)
        }
    }

    /// Returns `true` if `ip` matches this CIDR block in O(1) time.
    #[inline(always)]
    pub const fn contains(&self, ip: core::net::IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4(c), core::net::IpAddr::V4(a)) => c.contains(a),
            (Self::V6(c), core::net::IpAddr::V6(a)) => c.contains(a),
            _ => false,
        }
    }

    /// Parses a validated IP byte slice (including optional `[...]` brackets for IPv6) and checks CIDR membership.
    #[inline]
    pub fn contains_bytes(&self, ip: &[u8]) -> bool {
        parse_ip_addr(ip).is_some_and(|a| self.contains(a))
    }
}

#[inline]
fn parse_prefix_len(s: &[u8], max: u8) -> Option<u8> {
    if s.is_empty() || s.len() > 3 || (s.len() > 1 && s[0] == b'0') {
        return None;
    }
    let mut val = 0u16;
    for &b in s {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        val = val * 10 + d as u16;
    }
    (val <= max as u16).then_some(val as u8)
}

/// Parses a canonical dotted-quad IPv4 byte slice (`0.0.0.0`..`255.255.255.255`, no leading zeros) into a [`core::net::Ipv4Addr`].
#[inline]
pub fn parse_ipv4_addr(s: &[u8]) -> Option<core::net::Ipv4Addr> {
    if !(7..=15).contains(&s.len()) {
        return None;
    }
    let mut octets = [0u8; 4];
    let mut idx = 0usize;
    let mut i = 0usize;
    while idx < 4 {
        let d0 = s.get(i)?.wrapping_sub(b'0');
        if d0 > 9 {
            return None;
        }
        i += 1;
        let mut val = d0 as u16;
        if d0 != 0
            && let Some(&b1) = s.get(i)
            && b1.is_ascii_digit()
        {
            val = val * 10 + (b1 - b'0') as u16;
            i += 1;
            if let Some(&b2) = s.get(i)
                && b2.is_ascii_digit()
            {
                val = val * 10 + (b2 - b'0') as u16;
                i += 1;
            }
        }
        if val > 255 {
            return None;
        }
        octets[idx] = val as u8;
        idx += 1;
        if idx < 4 {
            if s.get(i) != Some(&b'.') {
                return None;
            }
            i += 1;
        }
    }
    (i == s.len()).then(|| core::net::Ipv4Addr::from(octets))
}

/// Parses a bare (unbracketed) RFC 3986 / RFC 5952 IPv6 byte slice (including embedded IPv4 tails) into a [`core::net::Ipv6Addr`].
pub fn parse_ipv6_addr(s: &[u8]) -> Option<core::net::Ipv6Addr> {
    if !(2..=45).contains(&s.len()) {
        return None;
    }
    let mut segs = [0u16; 8];
    let mut count = 0usize;
    let mut compress_at: Option<usize> = None;
    let mut i = 0usize;

    if s[0] == b':' {
        if s.get(1) != Some(&b':') {
            return None;
        }
        compress_at = Some(0);
        i = 2;
        if i == s.len() {
            return Some(core::net::Ipv6Addr::from(segs));
        }
    }

    while i < s.len() {
        if count >= 8 {
            return None;
        }
        let seg_start = i;
        let mut val = 0u16;
        let mut digits = 0usize;
        let mut saw_dot = false;
        while i < s.len() {
            let b = s[i];
            if b == b':' {
                break;
            }
            if b == b'.' {
                saw_dot = true;
                break;
            }
            let h = crate::hex_nibble(b);
            if h == 0xFF {
                return None;
            }
            digits += 1;
            if digits > 4 {
                return None;
            }
            val = (val << 4) | h as u16;
            i += 1;
        }
        if saw_dot {
            if count > 6 {
                return None;
            }
            let v4 = parse_ipv4_addr(&s[seg_start..])?.octets();
            segs[count] = u16::from_be_bytes([v4[0], v4[1]]);
            segs[count + 1] = u16::from_be_bytes([v4[2], v4[3]]);
            count += 2;
            break;
        }
        if digits == 0 {
            return None;
        }
        segs[count] = val;
        count += 1;
        if i == s.len() {
            break;
        }
        // s[i] == b':'
        i += 1;
        if i == s.len() {
            // Trailing single ':' is invalid.
            return None;
        }
        if s[i] == b':' {
            if compress_at.is_some() {
                return None;
            }
            compress_at = Some(count);
            i += 1;
            if i == s.len() {
                break;
            }
        }
    }

    if let Some(at) = compress_at {
        if count >= 8 {
            return None;
        }
        let tail_len = count - at;
        let shift = 8 - count;
        let mut k = tail_len;
        while k > 0 {
            k -= 1;
            segs[at + shift + k] = segs[at + k];
        }
        for slot in &mut segs[at..at + shift] {
            *slot = 0;
        }
    } else if count != 8 {
        return None;
    }
    Some(core::net::Ipv6Addr::from(segs))
}

/// Parses a validated IPv4 or IPv6 byte slice (accepting optional `[...]` brackets for IPv6) into a [`core::net::IpAddr`].
#[inline]
pub fn parse_ip_addr(s: &[u8]) -> Option<core::net::IpAddr> {
    if s.len() >= 4 && s[0] == b'[' && s[s.len() - 1] == b']' {
        parse_ipv6_addr(&s[1..s.len() - 1]).map(core::net::IpAddr::V6)
    } else if s.len() >= 2 && s[..s.len().min(5)].contains(&b':') {
        parse_ipv6_addr(s).map(core::net::IpAddr::V6)
    } else {
        parse_ipv4_addr(s).map(core::net::IpAddr::V4)
    }
}

impl NodeId<'_> {
    /// Converts an IPv4 or IPv6 [`NodeId`] into a [`core::net::IpAddr`], returning `None` for `Unknown` or `Obfuscated`.
    #[inline]
    pub fn to_ip_addr(&self) -> Option<core::net::IpAddr> {
        match *self {
            Self::Ipv4(ip) => parse_ipv4_addr(ip).map(core::net::IpAddr::V4),
            Self::Ipv6(ip) => parse_ipv6_addr(ip).map(core::net::IpAddr::V6),
            Self::Unknown | Self::Obfuscated(_) => None,
        }
    }
}
#[inline(always)]
fn is_obf(s: &[u8]) -> bool {
    s.len() >= 2 && s[0] == b'_' && s[1..].iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
#[inline(always)]
fn is_bad_ascii_qbyte(b: u8) -> bool {
    is_ctl_byte(b) || !b.is_ascii()
}
#[inline]
fn is_valid_host(s: &[u8]) -> bool {
    uri::parse_authority_no_empty_port(s).is_some()
}
fn parse_node_port(p: &[u8]) -> Result<NodePort<'_>, ForwardedError> {
    if let Some(n) = uri::parse_port_u16(p) {
        Ok(NodePort::Numeric(n))
    } else if is_obf(p) {
        Ok(NodePort::Obfuscated(p))
    } else {
        Err(ForwardedError::InvalidNode)
    }
}
#[cold]
#[inline(never)]
fn parse_node_ipv4_slow(s: &[u8]) -> Result<Node<'_>, ForwardedError> {
    let (head, port) = match s.iter().position(|&b| b == b':') {
        Some(c) => (&s[..c], Some(parse_node_port(&s[c + 1..])?)),
        None => (s, None),
    };
    let id = if head.eq_ignore_ascii_case(b"unknown") {
        NodeId::Unknown
    } else if is_obf(head) {
        NodeId::Obfuscated(head)
    } else if uri::_fast_canonical_ipv4(head) {
        NodeId::Ipv4(head)
    } else {
        return Err(ForwardedError::InvalidNode);
    };
    Ok(Node { id, port })
}
#[inline]
fn parse_node(s: &[u8]) -> Result<Node<'_>, ForwardedError> {
    ensure!(!s.is_empty(), ForwardedError::InvalidNode);
    if s[0] == b'[' {
        let close = _swar::find_byte_swar(s, b']').ok_or(ForwardedError::InvalidNode)?;
        let ip = &s[1..close];
        ensure!(uri::is_bare_ipv6(ip), ForwardedError::InvalidNode);
        let rest = &s[close + 1..];
        return Ok(Node {
            id: NodeId::Ipv6(ip),
            port: if rest.is_empty() {
                None
            } else {
                ensure!(rest[0] == b':', ForwardedError::InvalidNode);
                Some(parse_node_port(&rest[1..])?)
            },
        });
    }
    if s[0].is_ascii_digit() && uri::_fast_canonical_ipv4(s) {
        return Ok(Node { id: NodeId::Ipv4(s), port: None });
    }
    parse_node_ipv4_slow(s)
}
fn parse_forwarded_step<'a>(s: &'a [u8], allow_comma: bool) -> Result<(ForwardedElement<'a>, Option<&'a [u8]>), ForwardedError> {
    let mut i = skip_ows(s, 0);
    if i == s.len() || (allow_comma && s[i] == b',') {
        return Err(ForwardedError::Empty);
    }
    let mut el = ForwardedElement::empty();
    loop {
        i = skip_ows(s, i);
        let ks = i;
        i = scan_tchar_end(s, i);
        ensure!(i > ks && i < s.len() && s[i] == b'=', ForwardedError::InvalidSyntax);
        let key = &s[ks..i];
        i += 1;
        ensure!(i < s.len(), ForwardedError::InvalidSyntax);
        let (val, had_esc) = if s[i] == b'"' {
            let (inner, next, esc) = scan_quoted_checked(s, i + 1, is_bad_ascii_qbyte, ForwardedError::InvalidSyntax, ForwardedError::InvalidSyntax)?;
            i = next;
            (inner, esc)
        } else {
            let vs = i;
            i = scan_tchar_end(s, i);
            ensure!(i > vs, ForwardedError::InvalidSyntax);
            (&s[vs..i], false)
        };
        match (key.len(), key[0] | 0x20) {
            (2, b'b') if (key[1] | 0x20) == b'y' => {
                bail_if!(el.by.is_some() || had_esc, ForwardedError::InvalidSyntax);
                el.by = Some(parse_node(val)?);
            }
            (3, b'f') if (key[1] | 0x20) == b'o' && (key[2] | 0x20) == b'r' => {
                bail_if!(el.for_node.is_some() || had_esc, ForwardedError::InvalidSyntax);
                el.for_node = Some(parse_node(val)?);
            }
            (4, b'h') if eq_ascii_4(key, 0, b"host") => {
                bail_if!(el.host.is_some() || had_esc, ForwardedError::InvalidSyntax);
                ensure!(is_valid_host(val), ForwardedError::InvalidHost);
                el.host = Some(val);
            }
            (5, b'p') if eq_ascii_4(key, 0, b"prot") && (key[4] | 0x20) == b'o' => {
                bail_if!(el.proto.is_some() || had_esc, ForwardedError::InvalidSyntax);
                ensure!(uri::scheme_valid(val), ForwardedError::InvalidProto);
                el.proto = Some(val);
            }
            _ => {
                let cnt = el.extension_count as usize;
                ensure!(cnt < MAX_FORWARDED_EXTENSIONS, ForwardedError::TooManyExtensions);
                if had_esc {
                    el.raw_ext_mask |= 1u8 << cnt;
                }
                el.extensions[cnt] = (key, val);
                el.extension_count += 1;
            }
        }
        i = skip_ows(s, i);
        if i == s.len() {
            return Ok((el, None));
        }
        if allow_comma && s[i] == b',' {
            return Ok((el, Some(&s[i + 1..])));
        }
        ensure!(s[i] == b';', ForwardedError::InvalidSyntax);
        i += 1;
        ensure!(i < s.len(), ForwardedError::InvalidSyntax);
    }
}
impl<'a> ForwardedElement<'a> {
    #[doc = "Creates an empty [`ForwardedElement`] for builder-style construction before encoding."]
    #[inline]
    pub const fn empty() -> Self {
        Self { by: None, for_node: None, host: None, proto: None, extensions: [(b"", b""); MAX_FORWARDED_EXTENSIONS], extension_count: 0, raw_ext_mask: 0 }
    }
    #[doc = "Returns the slice of parsed extension `(key, value)` pairs."]
    #[inline]
    pub fn extensions(&self) -> &[(&'a [u8], &'a [u8])] {
        &self.extensions[..self.extension_count as usize]
    }
    #[doc = "Appends an unescaped extension `(key, value)` pair for builder-style construction."]
    #[inline]
    pub fn push_extension(&mut self, key: &'a [u8], value: &'a [u8]) -> Result<(), ForwardedError> {
        let cnt = self.extension_count as usize;
        ensure!(cnt < MAX_FORWARDED_EXTENSIONS, ForwardedError::TooManyExtensions);
        ensure!(is_tchar(key) && (is_all_vchar_sp(value) || !value.iter().any(|&b| is_bad_ascii_qbyte(b))), ForwardedError::InvalidSyntax);
        self.extensions[cnt] = (key, value);
        self.extension_count += 1;
        Ok(())
    }
    #[doc = "Parses a single RFC 7239 `forwarded-element` (semicolon-separated parameters)."]
    #[inline]
    pub fn parse(raw: &'a [u8]) -> Result<Self, ForwardedError> {
        parse_forwarded_step(raw, false).map(|(el, _)| el)
    }
    #[inline(never)]
    fn encode_into(&self, s: &mut dyn ByteSink) -> Result<(), ForwardedError> {
        let mut wrote = false;
        let mut sep = |s: &mut dyn ByteSink| -> Result<(), ForwardedError> {
            if wrote {
                s.try_push(b';')?;
            }
            wrote = true;
            Ok(())
        };
        if let Some(node) = self.by {
            sep(s)?;
            s.try_extend_from_slice(b"by=")?;
            encode_node(node, s)?;
        }
        if let Some(node) = self.for_node {
            sep(s)?;
            s.try_extend_from_slice(b"for=")?;
            encode_node(node, s)?;
        }
        if let Some(host) = self.host {
            ensure!(is_valid_host(host), ForwardedError::InvalidHost);
            sep(s)?;
            s.try_extend_from_slice(b"host=")?;
            if is_tchar(host) {
                s.try_extend_from_slice(host)?;
            } else {
                s.try_push(b'"')?;
                s.try_extend_from_slice(host)?;
                s.try_push(b'"')?;
            }
        }
        if let Some(proto) = self.proto {
            ensure!(uri::scheme_valid(proto), ForwardedError::InvalidProto);
            sep(s)?;
            s.try_extend_from_slice(b"proto=")?;
            s.try_extend_from_slice(proto)?;
        }
        for (idx, &(k, v)) in self.extensions().iter().enumerate() {
            ensure!(is_tchar(k), ForwardedError::InvalidSyntax);
            sep(s)?;
            s.try_extend_from_slice(k)?;
            s.try_push(b'=')?;
            if (self.raw_ext_mask & (1u8 << idx)) != 0 {
                encode_raw_quoted(v, s)?;
            } else {
                encode_param_val(v, s)?;
            }
        }
        ensure!(wrote, ForwardedError::Empty);
        Ok(())
    }
    #[doc = "Transactionally formats this [`ForwardedElement`] into `out`, automatically quoting IPv6/port/host values without double-escaping parsed extensions."]
    #[inline(always)]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, ForwardedError> {
        if out.is_unbounded() {
            out.reserve(32 + self.host.map_or(0, <[u8]>::len) + self.proto.map_or(0, <[u8]>::len) + self.extension_count as usize * 16);
        }
        write_atomic(&mut crate::sink::DynSinkRef(out), |s| self.encode_into(s))
    }
}
fn encode_raw_quoted(val: &[u8], out: &mut dyn ByteSink) -> Result<(), ForwardedError> {
    write_raw_quoted(val, is_bad_ascii_qbyte, ForwardedError::InvalidSyntax, ForwardedError::InvalidSyntax, out)
}
#[inline(never)]
fn unescape_quoted_dyn(raw: &[u8], out: &mut dyn ByteSink) -> Result<usize, ForwardedError> {
    unescape_quoted_to_sink(raw, is_bad_ascii_qbyte, ForwardedError::InvalidSyntax, ForwardedError::InvalidSyntax, out)
}
#[doc = "Unescapes a parsed RFC 7239 quoted-string extension value (`quoted-pair`) into `out` without heap allocation."]
#[inline(always)]
pub fn unescape_quoted<S: ByteSink + ?Sized>(raw: &[u8], out: &mut S) -> Result<usize, ForwardedError> {
    unescape_quoted_dyn(raw, &mut crate::sink::DynSinkRef(out))
}
fn encode_param_val(val: &[u8], out: &mut dyn ByteSink) -> Result<(), ForwardedError> {
    if is_tchar(val) {
        Ok(out.try_extend_from_slice(val)?)
    } else {
        write_quoted_escaped(val, is_bad_ascii_qbyte, ForwardedError::InvalidSyntax, out)
    }
}
#[inline(never)]
fn encode_node(node: Node<'_>, out: &mut dyn ByteSink) -> Result<(), ForwardedError> {
    let needs_quote = matches!(node.id, NodeId::Ipv6(_)) || node.port.is_some();
    if needs_quote {
        out.try_push(b'"')?;
    }
    match node.id {
        NodeId::Ipv4(ip) => {
            ensure!(uri::_fast_canonical_ipv4(ip), ForwardedError::InvalidNode);
            out.try_extend_from_slice(ip)?;
        }
        NodeId::Ipv6(ip) => {
            ensure!(uri::is_bare_ipv6(ip), ForwardedError::InvalidNode);
            out.try_push(b'[')?;
            out.try_extend_from_slice(ip)?;
            out.try_push(b']')?;
        }
        NodeId::Unknown => out.try_extend_from_slice(b"unknown")?,
        NodeId::Obfuscated(id) => {
            ensure!(is_obf(id), ForwardedError::InvalidNode);
            out.try_extend_from_slice(id)?;
        }
    }
    if let Some(p) = node.port {
        out.try_push(b':')?;
        match p {
            NodePort::Numeric(n) => write_u64_sink(n as u64, out)?,
            NodePort::Obfuscated(o) => {
                ensure!(is_obf(o), ForwardedError::InvalidNode);
                out.try_extend_from_slice(o)?;
            }
        }
    }
    if needs_quote {
        out.try_push(b'"')?;
    }
    Ok(())
}
#[inline(never)]
fn append_with_existing<'a>(
    existing: Option<&'a [u8]>, out: &mut dyn ByteSink, step: &mut dyn FnMut(&'a [u8]) -> Result<Option<&'a [u8]>, ForwardedError>, write_new: &mut dyn FnMut(&mut dyn ByteSink) -> Result<(), ForwardedError>,
) -> Result<usize, ForwardedError> {
    let valid_existing = if let Some(trimmed) = existing.map(trim_ows).filter(|e| !e.is_empty()) {
        let mut rem = trimmed;
        while let Some(r) = step(rem)? {
            rem = r;
        }
        Some(trimmed)
    } else {
        None
    };
    if out.is_unbounded() {
        out.reserve(valid_existing.map_or(0, |e| e.len() + 2) + 32);
    }
    write_atomic(out, |s| {
        if let Some(trimmed) = valid_existing {
            s.try_extend_from_slice(trimmed)?;
            s.try_extend_from_slice(b", ")?;
        }
        write_new(s)
    })
}
impl<'a> Iterator for ForwardedIter<'a> {
    type Item = Result<ForwardedElement<'a>, ForwardedError>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.step(Some(ForwardedError::Empty), |r| parse_forwarded_step(r, true))
    }
}
impl core::iter::FusedIterator for ForwardedIter<'_> {}
#[doc = "Parses an RFC 7239 `Forwarded` header value into a zero-copy streaming [`ForwardedIter`]."]
#[inline]
pub const fn parse_forwarded(input: &[u8]) -> ForwardedIter<'_> {
    ForwardedIter(StreamCursor::new(input))
}
#[doc = "Transactionally formats or appends a [`ForwardedElement`] hop onto an optional existing `Forwarded` value."]
#[inline(always)]
pub fn append_forwarded<S: ByteSink + ?Sized>(existing: Option<&[u8]>, hop: &ForwardedElement<'_>, out: &mut S) -> Result<usize, ForwardedError> {
    append_with_existing(existing, &mut crate::sink::DynSinkRef(out), &mut |r| parse_forwarded_step(r, true).map(|(_, nx)| nx), &mut |s| hop.encode_into(s))
}
#[inline(always)]
fn rsplit_byte_swar(s: &[u8], delim: u8) -> (&[u8], Option<&[u8]>) {
    let mut i = s.len();
    while i >= 8 {
        i -= 8;
        let m = _swar::word_has_mask(read_le_u64(s, i).swap_bytes(), delim);
        if m != 0 {
            let p = i + 7 - (m.trailing_zeros() >> 3) as usize;
            return (&s[p + 1..], Some(&s[..p]));
        }
    }
    while i > 0 {
        i -= 1;
        if s[i] == delim {
            return (&s[i + 1..], Some(&s[..i]));
        }
    }
    (s, None)
}
#[inline]
fn is_valid_xff_ip(s: &[u8]) -> bool {
    if s.len() < 2 {
        false
    } else if s[0] == b'[' {
        s.len() >= 4 && s[s.len() - 1] == b']' && uri::is_bare_ipv6(&s[1..s.len() - 1])
    } else if s[..s.len().min(5)].contains(&b':') {
        uri::is_bare_ipv6(s)
    } else {
        uri::_fast_canonical_ipv4(s)
    }
}
impl<'a> Iterator for XForwardedForIter<'a> {
    type Item = Result<&'a [u8], ForwardedError>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.step(Some(ForwardedError::Empty), |r| {
            let (seg, nx) = split_byte_swar(r, b',');
            let ip = trim_ows(seg);
            ensure!(is_valid_xff_ip(ip), ForwardedError::InvalidNode);
            Ok((ip, nx))
        })
    }
}
impl core::iter::FusedIterator for XForwardedForIter<'_> {}
#[doc = "Parses an `X-Forwarded-For` header value into a zero-copy iterator of validated IP hops."]
#[inline]
pub const fn parse_x_forwarded_for(input: &[u8]) -> XForwardedForIter<'_> {
    XForwardedForIter(StreamCursor::new(input))
}
#[doc = "Validates all hops in `X-Forwarded-For` and resolves the client IP right-to-left skipping `trusted_proxies` rightmost hops."]
#[inline]
pub fn resolve_x_forwarded_for_client(input: &[u8], trusted_proxies: usize) -> Result<Option<&[u8]>, ForwardedError> {
    let mut rem = trim_ows(input);
    ensure!(!rem.is_empty(), ForwardedError::Empty);
    let (mut idx, mut resolved) = (0usize, None);
    loop {
        let (seg, next_rem) = rsplit_byte_swar(rem, b',');
        let ip = trim_ows(seg);
        ensure!(is_valid_xff_ip(ip), ForwardedError::InvalidNode);
        if idx == trusted_proxies {
            resolved = Some(ip);
        }
        idx += 1;
        match next_rem {
            Some(r) => rem = r,
            None => return Ok(resolved),
        }
    }
}

/// Validates all hops across multiple `X-Forwarded-For` header values in a single zero-allocation pass
/// and returns the rightmost IP hop for which `is_trusted(ip)` returns `false`.
///
/// Returns `Ok(None)` when every hop is trusted, `Err(ForwardedError::Empty)` when no headers or an
/// empty header value is supplied, or `Err(ForwardedError::InvalidNode)` if any hop is malformed.
pub fn resolve_x_forwarded_for_client_by<'a, I>(headers: I, mut is_trusted: impl FnMut(&'a [u8]) -> bool) -> Result<Option<&'a [u8]>, ForwardedError>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let mut last_untrusted: Option<&'a [u8]> = None;
    let mut saw_any = false;
    for header in headers {
        let trimmed = trim_ows(header);
        ensure!(!trimmed.is_empty(), ForwardedError::Empty);
        for hop in parse_x_forwarded_for(trimmed) {
            let ip = hop?;
            saw_any = true;
            if !is_trusted(ip) {
                last_untrusted = Some(ip);
            }
        }
    }
    ensure!(saw_any, ForwardedError::Empty);
    Ok(last_untrusted)
}

/// Validates all hops across multiple `X-Forwarded-For` header values in a single zero-allocation pass
/// and returns the rightmost IP hop not matching any CIDR in `trusted_cidrs`.
///
/// Scans each header right-to-left, parsing each rightmost hop once until the rightmost untrusted hop
/// is found, and only syntax-validating remaining attacker-controlled prefix hops without redundant
/// IP parsing or CIDR checks.
///
/// Returns `Ok(None)` when every hop matches a trusted CIDR, `Err(ForwardedError::Empty)` when no
/// headers or an empty header value is supplied, or `Err(ForwardedError::InvalidNode)` on malformed hops.
#[inline]
pub fn resolve_x_forwarded_for_client_cidrs<'a, I>(headers: I, trusted_cidrs: &[IpCidr]) -> Result<Option<&'a [u8]>, ForwardedError>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let mut last_untrusted: Option<&'a [u8]> = None;
    let mut saw_any = false;
    for header in headers {
        let mut rem = trim_ows(header);
        ensure!(!rem.is_empty(), ForwardedError::Empty);
        let mut header_untrusted: Option<&'a [u8]> = None;
        loop {
            let (seg, next_rem) = rsplit_byte_swar(rem, b',');
            let ip = trim_ows(seg);
            if header_untrusted.is_none() {
                let addr = parse_ip_addr(ip).ok_or(ForwardedError::InvalidNode)?;
                if !trusted_cidrs.iter().any(|c| c.contains(addr)) {
                    header_untrusted = Some(ip);
                }
            } else {
                ensure!(is_valid_xff_ip(ip), ForwardedError::InvalidNode);
            }
            saw_any = true;
            match next_rem {
                Some(r) => rem = r,
                None => break,
            }
        }
        if header_untrusted.is_some() {
            last_untrusted = header_untrusted;
        }
    }
    ensure!(saw_any, ForwardedError::Empty);
    Ok(last_untrusted)
}

#[inline]
fn rsplit_forwarded_comma(s: &[u8]) -> (&[u8], Option<&[u8]>) {
    let mut i = s.len();
    let mut in_quote = false;
    while i > 0 {
        if !in_quote {
            while i >= 8 {
                let w = read_le_u64(s, i - 8).swap_bytes();
                let m = _swar::word_has_mask(w, b',') | _swar::word_has_mask(w, b'"');
                if m != 0 {
                    i -= 1 + (m.trailing_zeros() >> 3) as usize;
                    if s[i] == b',' {
                        return (&s[i + 1..], Some(&s[..i]));
                    }
                    let mut bs = 0usize;
                    let mut j = i;
                    while j > 0 && s[j - 1] == b'\\' {
                        bs += 1;
                        j -= 1;
                    }
                    if (bs & 1) == 0 {
                        in_quote = true;
                    }
                    break;
                }
                i -= 8;
            }
            if in_quote || i == 0 {
                continue;
            }
        }
        i -= 1;
        let b = s[i];
        if b == b'"' {
            let mut bs = 0usize;
            let mut j = i;
            while j > 0 && s[j - 1] == b'\\' {
                bs += 1;
                j -= 1;
            }
            if (bs & 1) == 0 {
                in_quote = !in_quote;
            }
        } else if b == b',' && !in_quote {
            return (&s[i + 1..], Some(&s[..i]));
        }
    }
    (s, None)
}

#[inline]
fn parse_node_with_ip(s: &[u8]) -> Result<(Node<'_>, Option<core::net::IpAddr>), ForwardedError> {
    ensure!(!s.is_empty(), ForwardedError::InvalidNode);
    if s[0] == b'[' {
        let close = _swar::find_byte_swar(s, b']').ok_or(ForwardedError::InvalidNode)?;
        let ip = &s[1..close];
        let v6 = parse_ipv6_addr(ip).ok_or(ForwardedError::InvalidNode)?;
        let rest = &s[close + 1..];
        let port = if rest.is_empty() {
            None
        } else {
            ensure!(rest[0] == b':', ForwardedError::InvalidNode);
            Some(parse_node_port(&rest[1..])?)
        };
        return Ok((Node { id: NodeId::Ipv6(ip), port }, Some(core::net::IpAddr::V6(v6))));
    }
    if s[0].is_ascii_digit()
        && let Some(v4) = parse_ipv4_addr(s)
    {
        return Ok((Node { id: NodeId::Ipv4(s), port: None }, Some(core::net::IpAddr::V4(v4))));
    }
    let (head, port) = match s.iter().position(|&b| b == b':') {
        Some(c) => (&s[..c], Some(parse_node_port(&s[c + 1..])?)),
        None => (s, None),
    };
    if head.eq_ignore_ascii_case(b"unknown") {
        Ok((Node { id: NodeId::Unknown, port }, None))
    } else if is_obf(head) {
        Ok((Node { id: NodeId::Obfuscated(head), port }, None))
    } else if let Some(v4) = parse_ipv4_addr(head) {
        Ok((Node { id: NodeId::Ipv4(head), port }, Some(core::net::IpAddr::V4(v4))))
    } else {
        Err(ForwardedError::InvalidNode)
    }
}

fn parse_forwarded_elem_for_ip(s: &[u8]) -> Result<(Option<NodeId<'_>>, Option<core::net::IpAddr>), ForwardedError> {
    let mut i = skip_ows(s, 0);
    if i == s.len() {
        return Err(ForwardedError::Empty);
    }
    let (mut has_by, mut has_host, mut has_proto, mut ext_cnt) = (false, false, false, 0usize);
    let (mut for_id, mut for_ip) = (None, None);
    loop {
        i = skip_ows(s, i);
        let ks = i;
        i = scan_tchar_end(s, i);
        ensure!(i > ks && i < s.len() && s[i] == b'=', ForwardedError::InvalidSyntax);
        let key = &s[ks..i];
        i += 1;
        ensure!(i < s.len(), ForwardedError::InvalidSyntax);
        let (val, had_esc) = if s[i] == b'"' {
            let (inner, next, esc) = scan_quoted_checked(s, i + 1, is_bad_ascii_qbyte, ForwardedError::InvalidSyntax, ForwardedError::InvalidSyntax)?;
            i = next;
            (inner, esc)
        } else {
            let vs = i;
            i = scan_tchar_end(s, i);
            ensure!(i > vs, ForwardedError::InvalidSyntax);
            (&s[vs..i], false)
        };
        match (key.len(), key[0] | 0x20) {
            (2, b'b') if (key[1] | 0x20) == b'y' => {
                bail_if!(has_by || had_esc, ForwardedError::InvalidSyntax);
                let _ = parse_node(val)?;
                has_by = true;
            }
            (3, b'f') if (key[1] | 0x20) == b'o' && (key[2] | 0x20) == b'r' => {
                bail_if!(for_id.is_some() || had_esc, ForwardedError::InvalidSyntax);
                let (node, ip) = parse_node_with_ip(val)?;
                for_id = Some(node.id);
                for_ip = ip;
            }
            (4, b'h') if eq_ascii_4(key, 0, b"host") => {
                bail_if!(has_host || had_esc, ForwardedError::InvalidSyntax);
                ensure!(is_valid_host(val), ForwardedError::InvalidHost);
                has_host = true;
            }
            (5, b'p') if eq_ascii_4(key, 0, b"prot") && (key[4] | 0x20) == b'o' => {
                bail_if!(has_proto || had_esc, ForwardedError::InvalidSyntax);
                ensure!(uri::scheme_valid(val), ForwardedError::InvalidProto);
                has_proto = true;
            }
            _ => {
                ensure!(ext_cnt < MAX_FORWARDED_EXTENSIONS, ForwardedError::TooManyExtensions);
                ext_cnt += 1;
            }
        }
        i = skip_ows(s, i);
        if i == s.len() {
            return Ok((for_id, for_ip));
        }
        ensure!(s[i] == b';', ForwardedError::InvalidSyntax);
        i += 1;
        ensure!(i < s.len(), ForwardedError::InvalidSyntax);
    }
}

/// Validates all elements across multiple RFC 7239 `Forwarded` header values in a single zero-allocation pass
/// and returns the rightmost `for=` [`NodeId`] for which `is_trusted(node_id)` returns `false`.
///
/// Elements without a `for=` parameter are still syntax-validated and skipped when selecting the client node.
/// Returns `Ok(None)` when all `for=` nodes are trusted (or no `for=` parameters were present),
/// `Err(ForwardedError::Empty)` when no headers or an empty header value is supplied, or an error on malformed syntax/nodes.
pub fn resolve_forwarded_client_by<'a, I>(headers: I, mut is_trusted: impl FnMut(NodeId<'a>) -> bool) -> Result<Option<NodeId<'a>>, ForwardedError>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let mut last_untrusted: Option<NodeId<'a>> = None;
    let mut saw_any = false;
    for header in headers {
        let trimmed = trim_ows(header);
        ensure!(!trimmed.is_empty(), ForwardedError::Empty);
        for elem in parse_forwarded(trimmed) {
            let el = elem?;
            saw_any = true;
            if let Some(node) = el.for_node
                && !is_trusted(node.id)
            {
                last_untrusted = Some(node.id);
            }
        }
    }
    ensure!(saw_any, ForwardedError::Empty);
    Ok(last_untrusted)
}

/// Validates all elements across multiple RFC 7239 `Forwarded` header values in a single zero-allocation pass
/// and returns the rightmost `for=` [`NodeId`] whose IP address does not match any CIDR in `trusted_cidrs`.
///
/// Scans each header right-to-left, parsing each rightmost `for=` node once until the rightmost untrusted
/// hop is found, and only syntax-validating remaining attacker-controlled prefix elements without redundant
/// IP parsing or CIDR checks.
///
/// Non-IP nodes (`NodeId::Unknown` and `NodeId::Obfuscated`) never match an IP CIDR and are treated as untrusted.
/// Returns `Ok(None)` when all `for=` nodes match a trusted CIDR (or none were present).
#[inline]
pub fn resolve_forwarded_client_cidrs<'a, I>(headers: I, trusted_cidrs: &[IpCidr]) -> Result<Option<NodeId<'a>>, ForwardedError>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let mut last_untrusted: Option<NodeId<'a>> = None;
    let mut saw_any = false;
    for header in headers {
        let mut rem = trim_ows(header);
        ensure!(!rem.is_empty(), ForwardedError::Empty);
        let mut header_untrusted: Option<NodeId<'a>> = None;
        loop {
            let (seg, next_rem) = rsplit_forwarded_comma(rem);
            let (for_id, for_ip) = parse_forwarded_elem_for_ip(seg)?;
            saw_any = true;
            if let Some(node_id) = for_id {
                let trusted = for_ip.is_some_and(|addr| trusted_cidrs.iter().any(|c| c.contains(addr)));
                if !trusted {
                    header_untrusted = Some(node_id);
                    if let Some(prefix) = next_rem {
                        for elem in parse_forwarded(prefix) {
                            let _ = elem?;
                        }
                    }
                    break;
                }
            }
            match next_rem {
                Some(r) => rem = r,
                None => break,
            }
        }
        if header_untrusted.is_some() {
            last_untrusted = header_untrusted;
        }
    }
    ensure!(saw_any, ForwardedError::Empty);
    Ok(last_untrusted)
}
#[doc = "Transactionally formats or appends a validated IP hop onto an optional existing `X-Forwarded-For` value."]
#[inline(always)]
pub fn append_x_forwarded_for<S: ByteSink + ?Sized>(existing: Option<&[u8]>, ip: &[u8], out: &mut S) -> Result<usize, ForwardedError> {
    let ip = trim_ows(ip);
    ensure!(is_valid_xff_ip(ip), ForwardedError::InvalidNode);
    append_with_existing(
        existing,
        &mut crate::sink::DynSinkRef(out),
        &mut |r| {
            ensure!(!r.is_empty(), ForwardedError::Empty);
            let (seg, nx) = split_byte_swar(r, b',');
            ensure!(is_valid_xff_ip(trim_ows(seg)), ForwardedError::InvalidNode);
            Ok(nx)
        },
        &mut |s| Ok(s.try_extend_from_slice(ip)?),
    )
}
#[doc = "Parses and validates an `X-Forwarded-Proto` scheme (RFC 3986 scheme syntax)."]
#[inline]
pub fn parse_x_forwarded_proto(input: &[u8]) -> Result<&[u8], ForwardedError> {
    let s = trim_ows(input);
    ensure!(!s.is_empty(), ForwardedError::Empty);
    ensure!(uri::scheme_valid(s), ForwardedError::InvalidProto);
    Ok(s)
}
#[doc = "Transactionally encodes an `X-Forwarded-Proto` scheme into `out`."]
#[inline]
pub fn encode_x_forwarded_proto<S: ByteSink + ?Sized>(proto: &[u8], out: &mut S) -> Result<usize, ForwardedError> {
    let p = parse_x_forwarded_proto(proto)?;
    write_atomic(out, |s| Ok(s.try_extend_from_slice(p)?))
}
#[doc = "Parses and validates an `X-Forwarded-Host` RFC 3986 authority (rejecting empty ports), returning an [`Authority`] whose span offsets are anchored to `input`."]
#[inline]
pub fn parse_x_forwarded_host(input: &[u8]) -> Result<Authority, ForwardedError> {
    let start = skip_ows(input, 0);
    let s = trim_ows(&input[start..]);
    ensure!(!s.is_empty(), ForwardedError::Empty);
    ensure!(s.last() != Some(&b':'), ForwardedError::InvalidHost);
    let span = Span { off: u32::try_from(start).map_err(|_| ForwardedError::InvalidHost)?, len: u32::try_from(s.len()).map_err(|_| ForwardedError::InvalidHost)? };
    uri::parse_authority(input, span).map_err(|_| ForwardedError::InvalidHost)
}
#[doc = "Transactionally encodes a validated `X-Forwarded-Host` authority into `out`."]
#[inline]
pub fn encode_x_forwarded_host<S: ByteSink + ?Sized>(host: &[u8], out: &mut S) -> Result<usize, ForwardedError> {
    let s = trim_ows(host);
    ensure!(!s.is_empty(), ForwardedError::Empty);
    ensure!(is_valid_host(s), ForwardedError::InvalidHost);
    write_atomic(out, |o| Ok(o.try_extend_from_slice(s)?))
}
#[inline(always)]
fn scan_clean_comment(s: &[u8], mut i: usize) -> usize {
    while i + 8 <= s.len() {
        let w = read_le_u64(s, i);
        let m = swar_bad_vchar8(w) | _swar::word_has_mask(w, b'(') | _swar::word_has_mask(w, b')') | _swar::word_has_mask(w, b'\\');
        if m != 0 {
            return i + (m.trailing_zeros() >> 3) as usize;
        }
        i += 8;
    }
    while i < s.len() {
        let b = s[i];
        if !(0x20..=0x7e).contains(&b) || matches!(b, b'(' | b')' | b'\\') {
            break;
        }
        i += 1;
    }
    i
}
fn scan_comment(s: &[u8], start: usize) -> Result<usize, ForwardedError> {
    ensure!(s.get(start) == Some(&b'('), ForwardedError::InvalidVia);
    let (mut i, mut depth) = (start + 1, 1usize);
    while i < s.len() && depth > 0 {
        i = scan_clean_comment(s, i);
        if i >= s.len() {
            break;
        }
        let b = s[i];
        if b == b'\\' {
            i += 1;
            bail_if!(is_bad_ascii_qbyte(*s.get(i).ok_or(ForwardedError::InvalidVia)?), ForwardedError::InvalidVia);
        } else if b == b'(' {
            depth += 1;
            ensure!(depth <= 8, ForwardedError::InvalidVia);
        } else if b == b')' {
            depth -= 1;
        } else {
            bail_if!(is_bad_ascii_qbyte(b), ForwardedError::InvalidVia);
        }
        i += 1;
    }
    ensure!(depth == 0, ForwardedError::InvalidVia);
    Ok(i)
}
fn parse_via_step<'a>(s: &'a [u8], allow_comma: bool) -> Result<(ViaHop<'a>, Option<&'a [u8]>), ForwardedError> {
    let mut i = skip_ows(s, 0);
    if i == s.len() || (allow_comma && s[i] == b',') {
        return Err(ForwardedError::Empty);
    }
    let p_start = i;
    i = scan_tchar_end(s, i);
    ensure!(i > p_start, ForwardedError::InvalidVia);
    let (protocol_name, protocol_version) = if i < s.len() && s[i] == b'/' {
        let pn = &s[p_start..i];
        i += 1;
        let pv_start = i;
        i = scan_tchar_end(s, i);
        ensure!(i > pv_start, ForwardedError::InvalidVia);
        (Some(pn), &s[pv_start..i])
    } else {
        (None, &s[p_start..i])
    };
    let ws_start = i;
    i = skip_ows(s, i);
    ensure!(i > ws_start && i < s.len(), ForwardedError::InvalidVia);
    let (rb_start, mut all_tchar) = (i, true);
    while i < s.len() {
        let b = s[i];
        if matches!(b, b' ' | b'\t') || (allow_comma && b == b',') {
            break;
        }
        all_tchar &= is_tchar_byte(b);
        i += 1;
    }
    let received_by = &s[rb_start..i];
    ensure!(!received_by.is_empty() && (all_tchar || is_valid_host(received_by)), ForwardedError::InvalidVia);
    i = skip_ows(s, i);
    let comment = if i < s.len() && !(allow_comma && s[i] == b',') {
        let end = scan_comment(s, i)?;
        let c = Some(&s[i..end]);
        i = skip_ows(s, end);
        c
    } else {
        None
    };
    let hop = ViaHop { protocol_name, protocol_version, received_by, comment };
    if i == s.len() {
        Ok((hop, None))
    } else if allow_comma && s[i] == b',' {
        Ok((hop, Some(&s[i + 1..])))
    } else {
        Err(ForwardedError::InvalidVia)
    }
}
impl<'a> ViaHop<'a> {
    #[doc = "Parses a single RFC 9110 §7.6.3 `Via` hop (`[proto/]version received-by [comment]`)."]
    #[inline]
    pub fn parse(raw: &'a [u8]) -> Result<Self, ForwardedError> {
        parse_via_step(raw, false).map(|(hop, _)| hop)
    }
    #[inline(never)]
    fn encode_into(&self, s: &mut dyn ByteSink) -> Result<(), ForwardedError> {
        if let Some(pn) = self.protocol_name {
            ensure!(is_tchar(pn), ForwardedError::InvalidVia);
            s.try_extend_from_slice(pn)?;
            s.try_push(b'/')?;
        }
        ensure!(is_tchar(self.protocol_version), ForwardedError::InvalidVia);
        s.try_extend_from_slice(self.protocol_version)?;
        s.try_push(b' ')?;
        ensure!(is_tchar(self.received_by) || is_valid_host(self.received_by), ForwardedError::InvalidVia);
        s.try_extend_from_slice(self.received_by)?;
        if let Some(c) = self.comment {
            ensure!(scan_comment(c, 0)? == c.len(), ForwardedError::InvalidVia);
            s.try_push(b' ')?;
            s.try_extend_from_slice(c)?;
        }
        Ok(())
    }
    #[doc = "Transactionally encodes this [`ViaHop`] into `out`."]
    #[inline(always)]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, ForwardedError> {
        if out.is_unbounded() {
            out.reserve(self.protocol_name.map_or(0, |p| p.len() + 1) + self.protocol_version.len() + 1 + self.received_by.len() + self.comment.map_or(0, |c| c.len() + 1));
        }
        write_atomic(&mut crate::sink::DynSinkRef(out), |s| self.encode_into(s))
    }
}
impl<'a> Iterator for ViaIter<'a> {
    type Item = Result<ViaHop<'a>, ForwardedError>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.step(Some(ForwardedError::Empty), |r| parse_via_step(r, true))
    }
}
impl core::iter::FusedIterator for ViaIter<'_> {}
#[doc = "Parses an RFC 9110 §7.6.3 `Via` header value into a zero-copy [`ViaIter`]."]
#[inline]
pub const fn parse_via(input: &[u8]) -> ViaIter<'_> {
    ViaIter(StreamCursor::new(input))
}
#[doc = "Transactionally formats or appends a [`ViaHop`] onto an optional existing `Via` value."]
#[inline(always)]
pub fn append_via<S: ByteSink + ?Sized>(existing: Option<&[u8]>, hop: &ViaHop<'_>, out: &mut S) -> Result<usize, ForwardedError> {
    append_with_existing(existing, &mut crate::sink::DynSinkRef(out), &mut |r| parse_via_step(r, true).map(|(_, nx)| nx), &mut |s| hop.encode_into(s))
}
