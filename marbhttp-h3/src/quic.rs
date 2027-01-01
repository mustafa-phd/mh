//! RFC 9000 / RFC 9001 QUIC packet header codecs, `StatelessReset`, `CONNECTION_CLOSE`, and encryption-level lifecycle state machine.
//!
//! ```
//! use marbhttp_h3::quic::{encode_quic_packet_header, parse_quic_packet_header, QuicPacketHeader};
//! let hdr = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: true, pn_len: 2, dcid: b"\x01\x02\x03\x04" };
//! let mut buf = Vec::new();
//! encode_quic_packet_header(&hdr, &mut buf).unwrap();
//! let (parsed, n) = parse_quic_packet_header(&buf, 4).unwrap();
//! assert_eq!((parsed, n), (hdr, buf.len()));
//! ```
use crate::{
    error::H3Error,
    varint::{decode_varint, encode_varint, encode_varint_vec, MAX_VARINT, MAX_VARINT_1B, MAX_VARINT_2B},
};
use marbhttp_header_secure::{binary_http::as_dyn_sink, ByteSink};
#[doc = "QUIC version 1 (RFC 9000)."]
pub const QUIC_VERSION_1: u32 = 0x0000_0001;
#[doc = "QUIC version 2 (RFC 9369)."]
pub const QUIC_VERSION_2: u32 = 0x6b33_43cf;
#[doc = "RFC 9000 §14.1 minimum UDP datagram size for a client `Initial` packet."]
pub const MIN_INITIAL_DATAGRAM_LEN: usize = 1200;
#[doc = "RFC 9000 §8.1 anti-amplification multiplier before client address validation."]
pub const ANTI_AMPLIFICATION_FACTOR: u64 = 3;
#[doc = "RFC 9001 §5.8 Retry Integrity Tag length in bytes."]
pub const RETRY_INTEGRITY_TAG_LEN: usize = 16;
#[doc = "RFC 9000 §10.3 Stateless Reset token length in bytes."]
pub const STATELESS_RESET_TOKEN_LEN: usize = 16;
#[doc = "Minimum length of a QUIC Stateless Reset datagram (5 bytes + 16-byte token)."]
pub const MIN_STATELESS_RESET_LEN: usize = 21;
#[doc = "Maximum Connection ID length in QUIC v1/v2 (RFC 9000 §17.2)."]
pub const MAX_CID_LEN: usize = 20;
#[doc = "HTTP/3 TLS ALPN token (RFC 9114 §3.1)."]
pub const ALPN_H3: &[u8] = b"h3";
#[doc = "RFC 9000 §19.19 `CONNECTION_CLOSE` transport frame type (`0x1c`)."]
pub const FRAME_CONNECTION_CLOSE_TRANSPORT: u64 = 0x1c;
#[doc = "RFC 9000 §19.19 `CONNECTION_CLOSE` application frame type (`0x1d`)."]
pub const FRAME_CONNECTION_CLOSE_APP: u64 = 0x1d;
/// RFC 9001 §4.1.3 QUIC encryption levels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EncryptionLevel {
    /// Initial keys derived from client DCID.
    Initial,
    /// 0-RTT early-data keys (subject to replay protection).
    ZeroRtt,
    /// TLS 1.3 Handshake keys.
    Handshake,
    /// 1-RTT application data keys (post-handshake confirmation).
    OneRtt,
}
/// Replay-safety policy for HTTP/3 requests received at [`EncryptionLevel::ZeroRtt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum ZeroRttPolicy {
    #[default]
    /// Reject non-idempotent / unsafe HTTP methods on `0-RTT`; allow safe methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`).
    RejectNonIdempotent,
    /// Explicitly permit all HTTP methods on `0-RTT` (application handles replay protection).
    AllowAll,
    /// Reject all `0-RTT` early-data requests.
    Disabled,
}
/// Parsed QUIC Long Header or Short Header packet header (RFC 9000 §17).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QuicPacketHeader<'a> {
    #[doc = "Long Header `Initial` packet (RFC 9000 §17.2.2)."]
    Initial {
        #[doc = "Negotiated QUIC version."]
        version: u32,
        #[doc = "Destination CID (`0..=20`B)."]
        dcid: &'a [u8],
        #[doc = "Source CID (`0..=20`B)."]
        scid: &'a [u8],
        #[doc = "Address validation token."]
        token: &'a [u8],
        #[doc = "Payload length."]
        payload_len: u64,
        #[doc = "Packet number length (`1..=4`)."]
        pn_len: u8,
    },
    #[doc = "Long Header `0-RTT` early-data packet (RFC 9000 §17.2.3)."]
    ZeroRtt {
        #[doc = "Negotiated QUIC version."]
        version: u32,
        #[doc = "Destination CID (`0..=20`B)."]
        dcid: &'a [u8],
        #[doc = "Source CID (`0..=20`B)."]
        scid: &'a [u8],
        #[doc = "Payload length."]
        payload_len: u64,
        #[doc = "Packet number length (`1..=4`)."]
        pn_len: u8,
    },
    #[doc = "Long Header `Handshake` packet (RFC 9000 §17.2.4)."]
    Handshake {
        #[doc = "Negotiated QUIC version."]
        version: u32,
        #[doc = "Destination CID (`0..=20`B)."]
        dcid: &'a [u8],
        #[doc = "Source CID (`0..=20`B)."]
        scid: &'a [u8],
        #[doc = "Payload length."]
        payload_len: u64,
        #[doc = "Packet number length (`1..=4`)."]
        pn_len: u8,
    },
    #[doc = "Long Header `Retry` packet (RFC 9000 §17.2.5)."]
    Retry {
        #[doc = "Negotiated QUIC version."]
        version: u32,
        #[doc = "Destination CID (`0..=20`B)."]
        dcid: &'a [u8],
        #[doc = "Source CID (`0..=20`B)."]
        scid: &'a [u8],
        #[doc = "Opaque Retry Token."]
        retry_token: &'a [u8],
        #[doc = "16-byte Retry Integrity Tag."]
        integrity_tag: [u8; RETRY_INTEGRITY_TAG_LEN],
    },
    #[doc = "Long Header `VersionNegotiation` packet (`version == 0`, RFC 9000 §17.2.1)."]
    VersionNegotiation {
        #[doc = "Destination CID."]
        dcid: &'a [u8],
        #[doc = "Source CID."]
        scid: &'a [u8],
        #[doc = "Raw big-endian 4-byte supported version list."]
        versions: &'a [u8],
    },
    #[doc = "Short Header `1-RTT` protected packet (RFC 9000 §17.3.1)."]
    ShortOneRtt {
        #[doc = "Latency spin bit (`0x20`)."]
        spin_bit: bool,
        #[doc = "Key phase bit (`0x04`)."]
        key_phase: bool,
        #[doc = "Packet number length (`1..=4`)."]
        pn_len: u8,
        #[doc = "Destination CID."]
        dcid: &'a [u8],
    },
}
/// RFC 9000 §19.19 `CONNECTION_CLOSE` frame (`0x1c` transport or `0x1d` application).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConnectionCloseFrame<'a> {
    #[doc = "Transport-layer `CONNECTION_CLOSE` (`0x1c`)."]
    Transport {
        #[doc = "QUIC transport error code."]
        error_code: u64,
        #[doc = "Triggering QUIC frame type (`0` if unknown)."]
        frame_type: u64,
        #[doc = "UTF-8 diagnostic reason phrase."]
        reason: &'a [u8],
    },
    #[doc = "Application-layer `CONNECTION_CLOSE` (`0x1d`, carrying an HTTP/3 error code)."]
    Application {
        #[doc = "Application error code (see [`crate::error::H3ErrorCode`])."]
        error_code: u64,
        #[doc = "UTF-8 diagnostic reason phrase."]
        reason: &'a [u8],
    },
}
impl<'a> QuicPacketHeader<'a> {
    #[doc = "Returns the [`EncryptionLevel`] associated with this packet header, or `None` for `Retry` / `VersionNegotiation`."]
    #[inline]
    pub const fn encryption_level(&self) -> Option<EncryptionLevel> {
        match self {
            Self::Initial { .. } => Some(EncryptionLevel::Initial),
            Self::ZeroRtt { .. } => Some(EncryptionLevel::ZeroRtt),
            Self::Handshake { .. } => Some(EncryptionLevel::Handshake),
            Self::ShortOneRtt { .. } => Some(EncryptionLevel::OneRtt),
            Self::Retry { .. } | Self::VersionNegotiation { .. } => None,
        }
    }
    #[doc = "Returns an iterator over supported `u32` versions for a `VersionNegotiation` header."]
    #[inline]
    pub fn version_list(&self) -> Option<VersionListIter<'a>> {
        match self {
            Self::VersionNegotiation { versions, .. } => Some(VersionListIter { data: versions }),
            _ => None,
        }
    }
}
#[doc = "Zero-allocation iterator over `u32` versions in a [`QuicPacketHeader::VersionNegotiation`] packet."]
#[derive(Clone, Copy, Debug)]
pub struct VersionListIter<'a> {
    data: &'a [u8],
}
impl Iterator for VersionListIter<'_> {
    type Item = u32;
    fn next(&mut self) -> Option<Self::Item> {
        let (&c, r) = self.data.split_first_chunk::<4>()?;
        self.data = r;
        Some(u32::from_be_bytes(c))
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.data.len() / 4, Some(self.data.len() / 4))
    }
}
impl ExactSizeIterator for VersionListIter<'_> {}
#[inline(always)]
const fn long_pkt_type(v: u32, raw: u8, enc: bool) -> u8 {
    if v == QUIC_VERSION_2 {
        (if enc { raw + 1 } else { raw.wrapping_sub(1) }) & 3
    } else {
        raw
    }
}
#[cold]
#[inline(never)]
fn parse_quic_long_slow(buf: &[u8]) -> Result<(QuicPacketHeader<'_>, usize), H3Error> {
    let first = buf[0];
    bail_if!(buf.len() < 7, H3Error::Incomplete);
    let (version, dcid_len) = (u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]), buf[5] as usize);
    bail_if!(version != 0 && dcid_len > MAX_CID_LEN, H3Error::InvalidQuicPacket);
    bail_if!(buf.len() < 7 + dcid_len, H3Error::Incomplete);
    let (dcid, scid_len, pos) = (&buf[6..6 + dcid_len], buf[6 + dcid_len] as usize, 7 + dcid_len);
    bail_if!(version != 0 && scid_len > MAX_CID_LEN, H3Error::InvalidQuicPacket);
    bail_if!(buf.len() < pos + scid_len, H3Error::Incomplete);
    let (scid, mut pos) = (&buf[pos..pos + scid_len], pos + scid_len);
    if version == 0 {
        let versions = &buf[pos..];
        bail_if!(versions.is_empty() || (versions.len() & 3) != 0, H3Error::InvalidQuicPacket);
        return Ok((QuicPacketHeader::VersionNegotiation { dcid, scid, versions }, buf.len()));
    }
    bail_if!((first & 0x40) == 0, H3Error::InvalidQuicPacket);
    let (pkt_type, pn_len) = (long_pkt_type(version, (first >> 4) & 0x03, false), (first & 0x03) + 1);
    if pkt_type == 3 {
        bail_if!(buf.len() < pos + RETRY_INTEGRITY_TAG_LEN, H3Error::Incomplete);
        let tag_start = buf.len() - RETRY_INTEGRITY_TAG_LEN;
        bail_if!(tag_start == pos, H3Error::InvalidQuicPacket);
        let mut integrity_tag = [0u8; RETRY_INTEGRITY_TAG_LEN];
        integrity_tag.copy_from_slice(&buf[tag_start..]);
        return Ok((QuicPacketHeader::Retry { version, dcid, scid, retry_token: &buf[pos..tag_start], integrity_tag }, buf.len()));
    }
    bail_if!((first & 0x0c) != 0, H3Error::InvalidQuicPacket);
    let token = if pkt_type == 0 {
        let (tl, n1) = decode_varint(&buf[pos..])?;
        pos += n1;
        let tlen = usize::try_from(tl).map_err(|_| H3Error::InvalidQuicPacket)?;
        bail_if!(buf.len() < pos.saturating_add(tlen), H3Error::Incomplete);
        let t = &buf[pos..pos + tlen];
        pos += tlen;
        t
    } else {
        &[]
    };
    let (payload_len, n2) = decode_varint(&buf[pos..])?;
    Ok((
        match pkt_type {
            0 => QuicPacketHeader::Initial { version, dcid, scid, token, payload_len, pn_len },
            1 => QuicPacketHeader::ZeroRtt { version, dcid, scid, payload_len, pn_len },
            _ => QuicPacketHeader::Handshake { version, dcid, scid, payload_len, pn_len },
        },
        pos + n2,
    ))
}
#[cold]
#[inline(never)]
fn short_header_err(first: u8, expected_short_dcid_len: usize) -> H3Error {
    if (first & 0x58) != 0x40 || expected_short_dcid_len > MAX_CID_LEN {
        H3Error::InvalidQuicPacket
    } else {
        H3Error::Incomplete
    }
}
#[doc = "Parses a QUIC Long Header or Short Header packet header from `buf`, returning `(QuicPacketHeader, bytes_consumed)`."]
#[inline(always)]
pub fn parse_quic_packet_header(buf: &[u8], expected_short_dcid_len: usize) -> Result<(QuicPacketHeader<'_>, usize), H3Error> {
    let &first = buf.first().ok_or(H3Error::Incomplete)?;
    if (first & 0xd8) == 0x40 && expected_short_dcid_len <= MAX_CID_LEN && expected_short_dcid_len < buf.len() {
        let hlen = 1 + expected_short_dcid_len;
        return Ok((QuicPacketHeader::ShortOneRtt { spin_bit: (first & 0x20) != 0, key_phase: (first & 0x04) != 0, pn_len: (first & 0x03) + 1, dcid: &buf[1..hlen] }, hlen));
    }
    if (first & 0xfc) == 0xc0
        && let Some(c) = buf.first_chunk::<26>()
        && u32::from_be_bytes([c[1], c[2], c[3], c[4]]) == QUIC_VERSION_1
        && c[5] == 8
        && c[14] == 8
        && c[23] == 0
        && (c[24] & 0xc0) == 0x40
    {
        return Ok((
            QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: &buf[6..14], scid: &buf[15..23], token: &[], payload_len: (u16::from_be_bytes([c[24], c[25]]) & 0x3fff) as u64, pn_len: (first & 0x03) + 1 },
            26,
        ));
    }
    bail_if!((first & 0x80) == 0, short_header_err(first, expected_short_dcid_len));
    parse_quic_long_slow(buf)
}
#[inline(always)]
fn write_long_prefix(first: u8, version: u32, dcid: &[u8], scid: &[u8], hdr: &mut [u8; 64]) -> usize {
    hdr[0] = first;
    hdr[1..5].copy_from_slice(&version.to_be_bytes());
    hdr[5] = dcid.len() as u8;
    let pos = 6 + dcid.len();
    hdr[6..pos].copy_from_slice(dcid);
    hdr[pos] = scid.len() as u8;
    hdr[pos + 1..pos + 1 + scid.len()].copy_from_slice(scid);
    pos + 1 + scid.len()
}
#[inline(always)]
fn check_long_hdr(version: u32, dcid: &[u8], scid: &[u8], pn_len: u8) -> Result<(), H3Error> {
    bail_if!(version == 0 || dcid.len() > MAX_CID_LEN || scid.len() > MAX_CID_LEN || !(1..=4).contains(&pn_len), H3Error::InvalidQuicPacket);
    Ok(())
}
#[cold]
#[inline(never)]
fn encode_quic_packet_header_slow(header: &QuicPacketHeader<'_>, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
    match *header {
        QuicPacketHeader::ShortOneRtt { spin_bit, key_phase, pn_len, dcid } => {
            bail_if!(dcid.len() > MAX_CID_LEN || !(1..=4).contains(&pn_len), H3Error::InvalidQuicPacket);
            let mut hdr = [0u8; 1 + MAX_CID_LEN];
            hdr[0] = short_header_first_byte(spin_bit, key_phase, pn_len);
            hdr[1..1 + dcid.len()].copy_from_slice(dcid);
            out.try_extend_from_slice(&hdr[..1 + dcid.len()])?;
            Ok(1 + dcid.len())
        }
        QuicPacketHeader::Initial { version, dcid, scid, token, payload_len, pn_len } => {
            check_long_hdr(version, dcid, scid, pn_len)?;
            let mut hdr = [0u8; 64];
            let mut pos = write_long_prefix(0xc0 | (long_pkt_type(version, 0, true) << 4) | (pn_len - 1), version, dcid, scid, &mut hdr);
            if token.is_empty() {
                hdr[pos] = 0;
                pos += 1 + encode_varint(payload_len, &mut hdr[pos + 1..])?;
                out.try_extend_from_slice(&hdr[..pos])?;
                return Ok(pos);
            }
            pos += encode_varint(token.len() as u64, &mut hdr[pos..])?;
            if pos + token.len() + 8 <= hdr.len() {
                hdr[pos..pos + token.len()].copy_from_slice(token);
                pos += token.len();
                pos += encode_varint(payload_len, &mut hdr[pos..])?;
                out.try_extend_from_slice(&hdr[..pos])?;
                Ok(pos)
            } else {
                crate::write_atomic(out, |out| {
                    out.reserve(pos + token.len() + 8);
                    out.try_extend_from_slice(&hdr[..pos])?;
                    out.try_extend_from_slice(token)?;
                    encode_varint_vec(payload_len, out)?;
                    Ok(())
                })
            }
        }
        QuicPacketHeader::ZeroRtt { version, dcid, scid, payload_len, pn_len } | QuicPacketHeader::Handshake { version, dcid, scid, payload_len, pn_len } => {
            check_long_hdr(version, dcid, scid, pn_len)?;
            let mut hdr = [0u8; 64];
            let mut pos = write_long_prefix(0xc0 | (long_pkt_type(version, if matches!(*header, QuicPacketHeader::ZeroRtt { .. }) { 1 } else { 2 }, true) << 4) | (pn_len - 1), version, dcid, scid, &mut hdr);
            pos += encode_varint(payload_len, &mut hdr[pos..])?;
            out.try_extend_from_slice(&hdr[..pos])?;
            Ok(pos)
        }
        QuicPacketHeader::Retry { version, dcid, scid, retry_token, integrity_tag } => {
            check_long_hdr(version, dcid, scid, 1)?;
            bail_if!(retry_token.is_empty(), H3Error::InvalidQuicPacket);
            let mut hdr = [0u8; 64];
            let pos = write_long_prefix(0xc0 | (long_pkt_type(version, 3, true) << 4), version, dcid, scid, &mut hdr);
            crate::write_atomic(out, |out| {
                out.reserve(pos + retry_token.len() + RETRY_INTEGRITY_TAG_LEN);
                for p in [&hdr[..pos], retry_token, &integrity_tag] {
                    out.try_extend_from_slice(p)?;
                }
                Ok(())
            })
        }
        QuicPacketHeader::VersionNegotiation { dcid, scid, versions } => {
            bail_if!(dcid.len() > 255 || scid.len() > 255 || versions.is_empty() || (versions.len() & 3) != 0, H3Error::InvalidQuicPacket);
            crate::write_atomic(out, |out| {
                out.reserve(7 + dcid.len() + scid.len() + versions.len());
                for p in [&[0x80, 0, 0, 0, 0, dcid.len() as u8][..], dcid, &[scid.len() as u8], scid, versions] {
                    out.try_extend_from_slice(p)?;
                }
                Ok(())
            })
        }
    }
}
#[inline(always)]
fn short_header_first_byte(spin_bit: bool, key_phase: bool, pn_len: u8) -> u8 {
    0x40 | (u8::from(spin_bit) << 5) | (u8::from(key_phase) << 2) | (pn_len - 1)
}
#[cold]
#[inline(never)]
fn encode_quic_packet_header_into_slice_slow(header: &QuicPacketHeader<'_>, dst: &mut [u8]) -> Result<usize, H3Error> {
    let mut sink = crate::SliceSink::new(dst);
    encode_quic_packet_header_slow(header, &mut sink)
}
#[inline(always)]
fn try_encode_quic_header_fast(header: &QuicPacketHeader<'_>, emit: impl FnOnce(&[u8]) -> Result<usize, H3Error>) -> Option<Result<usize, H3Error>> {
    if let QuicPacketHeader::ShortOneRtt { spin_bit, key_phase, pn_len, dcid } = *header
        && pn_len.wrapping_sub(1) < 4
        && let Ok(&d) = <&[u8; 8]>::try_from(dcid)
    {
        return Some(emit(&[short_header_first_byte(spin_bit, key_phase, pn_len), d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]));
    }
    if let QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid, scid, token, payload_len, pn_len } = *header
        && pn_len.wrapping_sub(1) < 4
        && token.is_empty()
        && payload_len.wrapping_sub(MAX_VARINT_1B + 1) < (MAX_VARINT_2B - MAX_VARINT_1B)
        && let (Ok(&d), Ok(&s)) = (<&[u8; 8]>::try_from(dcid), <&[u8; 8]>::try_from(scid))
    {
        let p = ((payload_len as u16) | 0x4000).to_be_bytes();
        return Some(emit(&[0xc0 | (pn_len - 1), 0, 0, 0, 1, 8, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], 8, s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], 0, p[0], p[1]]));
    }
    None
}
#[doc = "Encodes a [`QuicPacketHeader`] directly into `dst`, returning the number of bytes written or [`H3Error::BufferTooSmall`]."]
#[inline(always)]
pub fn encode_quic_packet_header_into_slice(header: &QuicPacketHeader<'_>, dst: &mut [u8]) -> Result<usize, H3Error> {
    if let Some(res) = try_encode_quic_header_fast(header, |bytes| {
        let out = dst.get_mut(..bytes.len()).ok_or(H3Error::BufferTooSmall)?;
        out.copy_from_slice(bytes);
        Ok(bytes.len())
    }) {
        return res;
    }
    encode_quic_packet_header_into_slice_slow(header, dst)
}
#[inline(always)]
fn encode_quic_packet_header_dyn(header: &QuicPacketHeader<'_>, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
    if let Some(res) = try_encode_quic_header_fast(header, |bytes| {
        out.try_extend_from_slice(bytes)?;
        Ok(bytes.len())
    }) {
        return res;
    }
    encode_quic_packet_header_slow(header, out)
}
#[doc = "Encodes a [`QuicPacketHeader`] into any [`ByteSink`], returning the number of bytes written."]
#[inline(always)]
pub fn encode_quic_packet_header<S: ByteSink + ?Sized>(header: &QuicPacketHeader<'_>, out: &mut S) -> Result<usize, H3Error> {
    encode_quic_packet_header_dyn(header, &mut as_dyn_sink(out))
}
#[doc = "Detects an RFC 9000 §10.3 Stateless Reset datagram in constant time over the trailing 16-byte token."]
#[inline]
pub fn detect_stateless_reset(datagram: &[u8], expected_token: &[u8; STATELESS_RESET_TOKEN_LEN]) -> bool {
    datagram.len() >= MIN_STATELESS_RESET_LEN && (datagram[0] & 0xc0) == 0x40 && datagram[datagram.len() - STATELESS_RESET_TOKEN_LEN..].iter().zip(expected_token).fold(0u8, |acc, (&a, &b)| acc | (a ^ b)) == 0
}
#[doc = "Parses an RFC 9000 §19.19 `CONNECTION_CLOSE` frame from `buf`."]
pub fn parse_connection_close(buf: &[u8]) -> Result<(ConnectionCloseFrame<'_>, usize), H3Error> {
    let (ty, mut pos) = decode_varint(buf)?;
    bail_if!(ty != FRAME_CONNECTION_CLOSE_TRANSPORT && ty != FRAME_CONNECTION_CLOSE_APP, H3Error::InvalidConnectionClose);
    let (error_code, n1) = decode_varint(&buf[pos..])?;
    pos += n1;
    let frame_type = if ty == FRAME_CONNECTION_CLOSE_TRANSPORT {
        let (ft, n2) = decode_varint(&buf[pos..])?;
        pos += n2;
        Some(ft)
    } else {
        None
    };
    let (reason_len_u64, n3) = decode_varint(&buf[pos..])?;
    pos += n3;
    let reason_len = usize::try_from(reason_len_u64).map_err(|_| H3Error::InvalidConnectionClose)?;
    bail_if!(buf.len() < pos.saturating_add(reason_len), H3Error::Incomplete);
    let reason = &buf[pos..pos + reason_len];
    Ok((frame_type.map_or(ConnectionCloseFrame::Application { error_code, reason }, |frame_type| ConnectionCloseFrame::Transport { error_code, frame_type, reason }), pos + reason_len))
}
#[inline(never)]
fn encode_connection_close_dyn(frame: &ConnectionCloseFrame<'_>, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
    let (ty, error_code, frame_type, reason) = match *frame {
        ConnectionCloseFrame::Transport { error_code, frame_type, reason } => (FRAME_CONNECTION_CLOSE_TRANSPORT, error_code, Some(frame_type), reason),
        ConnectionCloseFrame::Application { error_code, reason } => (FRAME_CONNECTION_CLOSE_APP, error_code, None, reason),
    };
    let mut hdr = [0u8; 32];
    let mut pos = encode_varint(ty, &mut hdr)?;
    pos += encode_varint(error_code, &mut hdr[pos..])?;
    if let Some(ft) = frame_type {
        pos += encode_varint(ft, &mut hdr[pos..])?;
    }
    pos += encode_varint(reason.len() as u64, &mut hdr[pos..])?;
    if reason.is_empty() {
        out.try_extend_from_slice(&hdr[..pos])?;
        Ok(pos)
    } else {
        crate::write_atomic(out, |out| {
            out.reserve(pos + reason.len());
            out.try_extend_from_slice(&hdr[..pos])?;
            out.try_extend_from_slice(reason)?;
            Ok(())
        })
    }
}
#[doc = "Encodes an RFC 9000 §19.19 `CONNECTION_CLOSE` frame into any [`ByteSink`]."]
#[inline(always)]
pub fn encode_connection_close<S: ByteSink + ?Sized>(frame: &ConnectionCloseFrame<'_>, out: &mut S) -> Result<usize, H3Error> {
    encode_connection_close_dyn(frame, &mut as_dyn_sink(out))
}
#[doc = "RFC 8470 §5.1 `Early-Data: 1` HTTP header indicating a request was received in 0-RTT early data."]
pub const EARLY_DATA_HEADER: (&[u8], &[u8]) = (b"early-data", b"1");
#[doc = "RFC 8470 §5.2 HTTP `425 Too Early` status code."]
pub const STATUS_TOO_EARLY: u16 = 425;
#[doc = "Returns `true` if `method` is an RFC 9110 §9.2.1 safe HTTP method permitted on `0-RTT`."]
#[inline]
pub fn is_safe_zero_rtt_method(method: &[u8]) -> bool {
    marbhttp_header_secure::early_data::is_safe_method(method)
}
/// Returns `true` if `headers` contains an RFC 8470 §5.1 `Early-Data: 1` header field.
#[inline]
pub fn has_early_data_header<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> bool {
    marbhttp_header_secure::early_data::has_early_data_header(headers)
}
/// Single-pass scan for RFC 8470 `Early-Data: 1` and credential headers (`authorization`, `proxy-authorization`, `cookie`).
pub(crate) fn scan_early_data_and_credentials<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> (bool, bool) {
    let (mut has_early_data, mut has_credentials) = (false, false);
    for (name, value) in headers {
        if !has_early_data && name.len() == 10 && name.eq_ignore_ascii_case(b"early-data") && marbhttp_header_secure::early_data::has_early_data_header(core::iter::once((name, value))) {
            has_early_data = true;
        } else if !has_credentials
            && (name.len() == 6 && name.eq_ignore_ascii_case(b"cookie") || name.len() == 13 && name.eq_ignore_ascii_case(b"authorization") || name.len() == 19 && name.eq_ignore_ascii_case(b"proxy-authorization"))
        {
            has_credentials = true;
        }
        if has_early_data && has_credentials {
            break;
        }
    }
    (has_early_data, has_credentials)
}
#[doc = "RFC 9000 / RFC 9001 QUIC encryption-level and anti-amplification lifecycle state machine."]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicLifecycle {
    level: EncryptionLevel,
    zero_rtt_accepted: bool,
    alpn_h3_negotiated: bool,
    handshake_confirmed: bool,
    address_validated: bool,
    bytes_received_before_validation: u64,
    bytes_sent_before_validation: u64,
    key_phase: bool,
    key_updates: u32,
    highest_pn_by_phase: [u64; 2],
    zero_rtt_policy: ZeroRttPolicy,
    path_challenges_pending: u32,
    migrations_completed: u32,
    closed: bool,
    one_rtt_open: bool,
    is_server: bool,
    close_kind: u8,
    close_code: u64,
}
macro_rules! quic_getters {
    (@const $($doc:literal $name:ident($($arg:ident: $ty:ty),*) -> $ret:ty = |$s:ident| $body:expr;)*) => {$(
        #[doc = $doc] #[inline] pub const fn $name(&self $(, $arg: $ty)*) -> $ret { let $s = self; $body }
    )*};
    (@fn $($doc:literal $name:ident($($arg:ident: $ty:ty),*) -> $ret:ty = |$s:ident| $body:expr;)*) => {$(
        #[doc = $doc] #[inline] pub fn $name(&self $(, $arg: $ty)*) -> $ret { let $s = self; $body }
    )*};
    (@mut $($doc:literal $name:ident($($arg:ident: $ty:ty),*) $(-> $ret:ty)? = |$s:ident| $body:expr;)*) => {$(
        #[doc = $doc] #[inline] pub fn $name(&mut self $(, $arg: $ty)*) $(-> $ret)? { let $s = self; $body }
    )*};
}
impl Default for QuicLifecycle {
    fn default() -> Self {
        Self::new(ZeroRttPolicy::RejectNonIdempotent)
    }
}
impl QuicLifecycle {
    #[doc = "Creates a new [`QuicLifecycle`] starting at [`EncryptionLevel::Initial`]."]
    pub const fn new(zero_rtt_policy: ZeroRttPolicy) -> Self {
        Self {
            level: EncryptionLevel::Initial,
            zero_rtt_accepted: false,
            alpn_h3_negotiated: false,
            handshake_confirmed: false,
            address_validated: false,
            bytes_received_before_validation: 0,
            bytes_sent_before_validation: 0,
            key_phase: false,
            key_updates: 0,
            highest_pn_by_phase: [u64::MAX, u64::MAX],
            zero_rtt_policy,
            path_challenges_pending: 0,
            migrations_completed: 0,
            closed: false,
            one_rtt_open: false,
            is_server: false,
            close_kind: 0,
            close_code: 0,
        }
    }
    #[doc = "Configures whether this [`QuicLifecycle`] represents a server endpoint (`true`) or client endpoint (`false`)."]
    #[inline]
    pub const fn with_server(mut self, is_server: bool) -> Self {
        self.is_server = is_server;
        self
    }
    #[doc = "Creates a [`QuicLifecycle`] already confirmed at [`EncryptionLevel::OneRtt`]."]
    pub const fn established(zero_rtt_policy: ZeroRttPolicy) -> Self {
        let mut s = Self::new(zero_rtt_policy);
        (s.level, s.alpn_h3_negotiated, s.handshake_confirmed, s.address_validated, s.one_rtt_open) = (EncryptionLevel::OneRtt, true, true, true, true);
        s
    }
    quic_getters!(@const
        "Returns the active [`EncryptionLevel`]." level() -> EncryptionLevel = |s| s.level;
        "Returns `true` if `0-RTT` early-data has been accepted on this connection." zero_rtt_accepted() -> bool = |s| s.zero_rtt_accepted;
        "Returns `true` if TLS ALPN `h3` has been negotiated." alpn_h3_negotiated() -> bool = |s| s.alpn_h3_negotiated;
        "Returns `true` if the TLS 1.3 handshake has been confirmed (`1-RTT` active)." handshake_confirmed() -> bool = |s| s.handshake_confirmed;
        "Returns `true` if the peer address has been validated." address_validated() -> bool = |s| s.address_validated;
        "Returns the current `1-RTT` key phase bit." key_phase() -> bool = |s| s.key_phase;
        "Returns the number of `1-RTT` key-phase flips observed." key_updates() -> u32 = |s| s.key_updates;
        "Returns the active [`ZeroRttPolicy`]." zero_rtt_policy() -> ZeroRttPolicy = |s| s.zero_rtt_policy;
        "Returns the number of completed connection migrations." migrations_completed() -> u32 = |s| s.migrations_completed;
        "Returns `true` if the connection has been closed." is_closed() -> bool = |s| s.closed;
        "Returns `true` if this lifecycle represents a QUIC server endpoint." is_server() -> bool = |s| s.is_server;
        "Returns the error code from the received `CONNECTION_CLOSE` frame, if any." close_error_code() -> Option<u64> = |s| if s.close_kind == 0 { None } else { Some(s.close_code) };
        "Returns `Some(true)` for an application `CONNECTION_CLOSE`, `Some(false)` for a transport `CONNECTION_CLOSE`, or `None` if no close frame was recorded." close_is_application() -> Option<bool>
            = |s| match s.close_kind { 1 => Some(false), 2 => Some(true), _ => None };
        "Returns the effective [`EncryptionLevel`] for incoming application stream data." app_data_level() -> Option<EncryptionLevel>
            = |s| if matches!(s.level, EncryptionLevel::OneRtt) {
                Some(EncryptionLevel::OneRtt)
            } else if matches!(s.level, EncryptionLevel::ZeroRtt) || (matches!(s.level, EncryptionLevel::Handshake) && s.zero_rtt_accepted) {
                Some(EncryptionLevel::ZeroRtt)
            } else {
                None
            };
        "Checks whether `len` bytes can be sent under the RFC 9000 §8.1 3x anti-amplification rule." can_send_bytes(len: usize) -> bool = |s| (len as u64) <= s.remaining_amplification_budget();
    );
    #[doc = "Returns remaining bytes transmittable before address validation (`u64::MAX` once validated)."]
    #[inline]
    pub const fn remaining_amplification_budget(&self) -> u64 {
        if self.address_validated {
            u64::MAX
        } else {
            self.bytes_received_before_validation.saturating_mul(ANTI_AMPLIFICATION_FACTOR).saturating_sub(self.bytes_sent_before_validation)
        }
    }
    #[doc = "Caps a requested UDP GSO batch size in bytes to the remaining RFC 9000 §8.1 anti-amplification budget (`requested_bytes` once address validated)."]
    #[inline]
    pub const fn cap_gso_batch_bytes(&self, requested_bytes: usize) -> usize {
        let rem = self.remaining_amplification_budget();
        if (requested_bytes as u64) <= rem {
            requested_bytes
        } else {
            rem as usize
        }
    }
    #[doc = "Returns `true` if a packet with `(pkt_level, pkt_key_phase)` may share a UDP GSO batch with packets at `(batch_level, batch_key_phase)` without crossing an encryption-level or 1-RTT key-phase boundary."]
    #[inline]
    pub const fn can_coalesce_in_gso_batch(&self, batch_level: EncryptionLevel, batch_key_phase: bool, pkt_level: EncryptionLevel, pkt_key_phase: bool) -> bool {
        same_gso_epoch(batch_level, batch_key_phase, pkt_level, pkt_key_phase)
    }
    quic_getters!(@fn
        "Checks whether an HTTP method is allowed at a specific [`EncryptionLevel`]." check_method_allowed_at_level(level: EncryptionLevel, method: &[u8]) -> Result<(), H3Error>
            = |s| match level {
                EncryptionLevel::OneRtt => Ok(()),
                EncryptionLevel::ZeroRtt => if s.is_zero_rtt_method_allowed(method) { Ok(()) } else { Err(H3Error::ZeroRttReplayRejected) },
                _ => Err(H3Error::InvalidEncryptionState),
            };
        "Checks whether an HTTP method is allowed at the current encryption level." check_method_allowed(method: &[u8]) -> Result<(), H3Error>
            = |s| s.check_method_allowed_at_level(s.app_data_level().unwrap_or(s.level), method);
        "Returns `true` if a request received at `level` (or carrying RFC 8470 `Early-Data: 1` when `has_early_data` is `true`) should be rejected with HTTP `425 Too Early` under the active [`ZeroRttPolicy`]."
            should_reject_too_early(level: EncryptionLevel, method: &[u8], has_early_data: bool) -> bool = |s| (level == EncryptionLevel::ZeroRtt || has_early_data) && !s.is_zero_rtt_method_allowed(method);
    );
    quic_getters!(@mut
        "Sets whether this [`QuicLifecycle`] represents a server endpoint (`true`) or client endpoint (`false`)." set_server(is_server: bool) = |s| s.is_server = is_server;
        "Records `len` bytes received from an unvalidated peer to credit the 3x anti-amplification budget." record_received_bytes(len: usize)
            = |s| if !s.address_validated { s.bytes_received_before_validation = s.bytes_received_before_validation.saturating_add(len as u64); };
        "Marks the peer address as validated." validate_address() = |s| s.address_validated = true;
        "Marks the connection closed after detecting a verified Stateless Reset." on_stateless_reset() = |s| (s.closed, s.one_rtt_open) = (true, false);
        "Processes an incoming client `Initial` packet datagram, enforcing RFC 9000 §14.1 (`>= 1200` bytes)." on_client_initial(datagram_len: usize, header: &QuicPacketHeader<'_>) -> Result<(), H3Error>
            = |s| s.on_client_initial_with_verified_token(datagram_len, header, false);
        "Accounts for `bytes` flushed in a UDP GSO batch against the RFC 9000 §8.1 anti-amplification budget." record_gso_batch_sent(bytes: usize) -> Result<(), H3Error> = |s| s.record_sent_bytes(bytes);
    );
    #[inline(always)]
    pub(crate) const fn is_one_rtt_open(&self) -> bool {
        self.one_rtt_open
    }
    #[inline]
    pub(crate) const fn ensure_open(&self) -> Result<(), H3Error> {
        if self.closed {
            Err(H3Error::ConnectionClosed)
        } else {
            Ok(())
        }
    }
    fn is_zero_rtt_method_allowed(&self, method: &[u8]) -> bool {
        match self.zero_rtt_policy {
            ZeroRttPolicy::AllowAll => true,
            ZeroRttPolicy::Disabled => false,
            ZeroRttPolicy::RejectNonIdempotent => is_safe_zero_rtt_method(method),
        }
    }
    #[doc = "Records a `PATH_CHALLENGE` sent during RFC 9000 §9 connection migration, resetting per-path anti-amplification state."]
    #[inline]
    pub fn on_path_challenge(&mut self) -> Result<(), H3Error> {
        self.ensure_open()?;
        bail_if!(self.level != EncryptionLevel::OneRtt, H3Error::InvalidEncryptionState);
        (self.address_validated, self.bytes_received_before_validation, self.bytes_sent_before_validation) = (false, 0, 0);
        self.path_challenges_pending = self.path_challenges_pending.saturating_add(1);
        Ok(())
    }
    #[doc = "Marks the connection closed after receiving a `CONNECTION_CLOSE` frame."]
    #[inline]
    pub fn on_connection_close(&mut self, frame: &ConnectionCloseFrame<'_>) {
        let (kind, code) = match *frame {
            ConnectionCloseFrame::Transport { error_code, .. } => (1u8, error_code),
            ConnectionCloseFrame::Application { error_code, .. } => (2u8, error_code),
        };
        if !self.closed || self.close_kind == 0 {
            (self.close_kind, self.close_code) = (kind, code);
        }
        (self.closed, self.one_rtt_open) = (true, false);
    }
    #[doc = "Accepts an incoming `0-RTT` early-data packet during `Initial`, `ZeroRtt`, or pre-confirmation `Handshake` per RFC 9001 §4.6."]
    #[inline]
    pub fn on_zero_rtt_packet(&mut self, header: &QuicPacketHeader<'_>) -> Result<(), H3Error> {
        self.ensure_open()?;
        let QuicPacketHeader::ZeroRtt { version, dcid, scid, pn_len, .. } = *header else { return Err(H3Error::InvalidEncryptionState) };
        bail_if!(version == 0 || dcid.len() > MAX_CID_LEN || scid.len() > MAX_CID_LEN || !(1..=4).contains(&pn_len), H3Error::InvalidQuicPacket);
        bail_if!(self.level == EncryptionLevel::OneRtt, H3Error::InvalidEncryptionState);
        bail_if!(self.zero_rtt_policy == ZeroRttPolicy::Disabled, H3Error::ZeroRttReplayRejected);
        self.zero_rtt_accepted = true;
        if self.level == EncryptionLevel::Initial {
            self.level = EncryptionLevel::ZeroRtt;
        }
        Ok(())
    }
    #[doc = "Advances the lifecycle into [`EncryptionLevel::Handshake`] upon TLS 1.3 ALPN negotiation (`b\"h3\"`)."]
    #[inline]
    pub fn on_handshake_alpn(&mut self, alpn: &[u8]) -> Result<(), H3Error> {
        self.ensure_open()?;
        bail_if!(alpn != ALPN_H3, H3Error::InvalidAlpn);
        bail_if!(self.level == EncryptionLevel::OneRtt, H3Error::InvalidEncryptionState);
        (self.alpn_h3_negotiated, self.level) = (true, EncryptionLevel::Handshake);
        Ok(())
    }
    #[doc = "Processes an authenticated client `Handshake` packet, validating the peer address per RFC 9000 §8.1."]
    #[inline]
    pub fn on_client_handshake(&mut self, header: &QuicPacketHeader<'_>) -> Result<(), H3Error> {
        self.ensure_open()?;
        bail_if!(!matches!(header, QuicPacketHeader::Handshake { .. }) || !self.alpn_h3_negotiated || self.level != EncryptionLevel::Handshake, H3Error::InvalidEncryptionState);
        self.address_validated = true;
        Ok(())
    }
    #[doc = "Confirms the TLS 1.3 handshake and transitions from [`EncryptionLevel::Handshake`] to [`EncryptionLevel::OneRtt`]."]
    #[inline]
    pub fn confirm_handshake(&mut self) -> Result<(), H3Error> {
        self.ensure_open()?;
        bail_if!(!self.alpn_h3_negotiated || self.level != EncryptionLevel::Handshake, H3Error::InvalidEncryptionState);
        (self.handshake_confirmed, self.address_validated, self.level, self.one_rtt_open) = (true, true, EncryptionLevel::OneRtt, true);
        Ok(())
    }
    #[doc = "Completes a pending `PATH_RESPONSE` and increments the connection migration counter."]
    #[inline]
    pub fn on_path_response_migrated(&mut self) -> Result<(), H3Error> {
        self.ensure_open()?;
        bail_if!(self.level != EncryptionLevel::OneRtt || self.path_challenges_pending == 0, H3Error::InvalidEncryptionState);
        (self.path_challenges_pending, self.migrations_completed) = (self.path_challenges_pending - 1, self.migrations_completed.saturating_add(1));
        if self.path_challenges_pending == 0 {
            self.address_validated = true;
        }
        Ok(())
    }
    #[doc = "Processes an incoming client `Initial` packet datagram with an explicit token verification result."]
    pub fn on_client_initial_with_verified_token(&mut self, datagram_len: usize, header: &QuicPacketHeader<'_>, token_verified: bool) -> Result<(), H3Error> {
        self.ensure_open()?;
        bail_if!(self.level == EncryptionLevel::OneRtt || self.handshake_confirmed || self.path_challenges_pending > 0, H3Error::InvalidEncryptionState);
        let QuicPacketHeader::Initial { token, .. } = header else { return Err(H3Error::InvalidEncryptionState) };
        bail_if!(datagram_len < MIN_INITIAL_DATAGRAM_LEN, H3Error::InitialDatagramTooSmall);
        if !self.address_validated {
            self.bytes_received_before_validation = self.bytes_received_before_validation.saturating_add(datagram_len as u64);
            if token_verified && !token.is_empty() {
                self.address_validated = true;
            }
        }
        Ok(())
    }
    #[doc = "Accounts for `len` bytes sent to the peer, rejecting sends beyond the 3x budget before address validation."]
    pub fn record_sent_bytes(&mut self, len: usize) -> Result<(), H3Error> {
        self.ensure_open()?;
        if !self.address_validated {
            let next = self.bytes_sent_before_validation.saturating_add(len as u64);
            bail_if!(next > self.bytes_received_before_validation.saturating_mul(ANTI_AMPLIFICATION_FACTOR), H3Error::AntiAmplificationLimit);
            self.bytes_sent_before_validation = next;
        }
        Ok(())
    }
    #[doc = "Processes a `1-RTT` Short Header packet with its decoded packet number per RFC 9001 §6.1, returning `Ok(true)` if the key phase flipped."]
    pub fn on_short_header_with_pn(&mut self, header: &QuicPacketHeader<'_>, packet_number: u64) -> Result<bool, H3Error> {
        self.ensure_open()?;
        let QuicPacketHeader::ShortOneRtt { key_phase, .. } = *header else { return Err(H3Error::InvalidEncryptionState) };
        bail_if!(self.level != EncryptionLevel::OneRtt, H3Error::InvalidEncryptionState);
        bail_if!(packet_number > MAX_VARINT, H3Error::InvalidQuicPacket);
        let (cur, next) = (usize::from(self.key_phase), usize::from(key_phase));
        let cur_hi = self.highest_pn_by_phase[cur];
        bail_if!(key_phase != self.key_phase && cur_hi == u64::MAX, H3Error::InvalidEncryptionState);
        let flipped = key_phase != self.key_phase && packet_number > cur_hi;
        let next_hi = self.highest_pn_by_phase[next];
        self.highest_pn_by_phase[next] = if next_hi == u64::MAX { packet_number } else { next_hi.max(packet_number) };
        if flipped {
            (self.key_phase, self.key_updates) = (key_phase, self.key_updates.saturating_add(1));
        }
        Ok(flipped)
    }
    #[doc = "Processes a `1-RTT` Short Header packet in monotonic order, returning `Ok(true)` if the key phase bit flipped."]
    pub fn on_short_header(&mut self, header: &QuicPacketHeader<'_>) -> Result<bool, H3Error> {
        let cur_hi = self.highest_pn_by_phase[usize::from(self.key_phase)];
        self.on_short_header_with_pn(header, if cur_hi == u64::MAX { 0 } else { cur_hi.saturating_add(1) })
    }
}
const fn same_gso_epoch(batch_level: EncryptionLevel, batch_key_phase: bool, pkt_level: EncryptionLevel, pkt_key_phase: bool) -> bool {
    batch_level as u8 == pkt_level as u8 && (!matches!(batch_level, EncryptionLevel::OneRtt) || batch_key_phase == pkt_key_phase)
}
#[doc = "Default maximum number of UDP datagram segments per GSO batch (matches Linux `UDP_MAX_SEGMENTS`)."]
pub const DEFAULT_GSO_MAX_SEGMENTS: usize = 64;
#[doc = "Maximum UDP GSO payload size in bytes (`65535 - 40 - 8 = 65487`, safe for both IPv4 and IPv6 without `EMSGSIZE`)."]
pub const MAX_GSO_PAYLOAD_BYTES: usize = 65_487;
/// Explicit Congestion Notification (RFC 3168 / RFC 9000 §13.4) codepoint for a QUIC UDP GSO batch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum QuicEcnCodepoint {
    /// Not-ECT (`0b00`).
    #[default]
    None,
    /// ECT(0) (`0b10`).
    Ect0,
    /// ECT(1) (`0b01`).
    Ect1,
    /// Congestion Experienced (`0b11`).
    Ce,
}
/// A contiguous UDP GSO transmit batch sharing a single segment size, encryption level, 1-RTT key phase, and ECN codepoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct QuicGsoSegment<'a> {
    #[doc = "Contiguous UDP payload containing `packet_count` packets."]
    pub data: &'a [u8],
    #[doc = "UDP GSO segment size (`UDP_SEGMENT`) in bytes."]
    pub segment_size: usize,
    #[doc = "Number of packets packed in `data`."]
    pub packet_count: usize,
    #[doc = "QUIC encryption level shared by all packets in this batch."]
    pub level: EncryptionLevel,
    #[doc = "1-RTT key phase shared by all packets in this batch (`false` for non-1-RTT)."]
    pub key_phase: bool,
    #[doc = "ECN codepoint shared by all packets in this batch."]
    pub ecn: QuicEcnCodepoint,
}
/// Result of attempting to append a QUIC packet to a [`QuicGsoBatcher`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QuicGsoPushOutcome {
    /// The packet was appended to the active GSO batch.
    Queued,
    /// The active GSO batch must be flushed before queueing this packet (segment limit, size mismatch, short tail, encryption/key-phase/ECN boundary, or anti-amplification budget).
    FlushRequired,
}
/// Pure-safe sans-IO UDP GSO batcher for QUIC 0-RTT and 1-RTT packets.
///
/// Enforces UDP GSO segmentation invariants (all segments equal to `segment_size` except an optional shorter final segment), splits automatically on encryption-level, 1-RTT key-phase,
/// or ECN codepoint boundaries, enforces path MTU / GSO payload caps, and respects RFC 9000 §8.1 anti-amplification limits via [`QuicLifecycle`].
#[derive(Clone, Debug)]
pub struct QuicGsoBatcher {
    buf: alloc::vec::Vec<u8>,
    segment_size: usize,
    leading_partial: usize,
    max_segments: usize,
    max_payload_bytes: usize,
    max_segment_size: usize,
    packet_count: usize,
    has_short_tail: bool,
    level: EncryptionLevel,
    key_phase: bool,
    ecn: QuicEcnCodepoint,
}
impl Default for QuicGsoBatcher {
    fn default() -> Self {
        Self::new(DEFAULT_GSO_MAX_SEGMENTS)
    }
}
impl QuicGsoBatcher {
    #[doc = "Creates a new [`QuicGsoBatcher`] allowing up to `max_segments` packets per GSO batch (clamped to at least 1)."]
    #[inline]
    pub fn new(max_segments: usize) -> Self {
        Self::with_capacity(max_segments, 0)
    }
    #[doc = "Creates a new [`QuicGsoBatcher`] pre-allocated for `max_segments` segments of `segment_hint` bytes."]
    #[inline]
    pub fn with_capacity(max_segments: usize, segment_hint: usize) -> Self {
        let max_segments = max_segments.max(1);
        Self {
            buf: alloc::vec::Vec::with_capacity(max_segments.saturating_mul(segment_hint)),
            segment_size: 0,
            leading_partial: 0,
            max_segments,
            max_payload_bytes: MAX_GSO_PAYLOAD_BYTES,
            max_segment_size: MAX_GSO_PAYLOAD_BYTES,
            packet_count: 0,
            has_short_tail: false,
            level: EncryptionLevel::OneRtt,
            key_phase: false,
            ecn: QuicEcnCodepoint::None,
        }
    }
    quic_getters!(@fn
        "Returns `true` if no packets are currently queued." is_empty() -> bool = |s| s.packet_count == 0;
        "Returns the total buffered payload bytes currently queued in this batch." buffered_bytes() -> usize = |s| s.buf.len();
    );
    quic_getters!(@const
        "Returns the number of packets currently queued in this batch." packet_count() -> usize = |s| s.packet_count;
        "Returns the active UDP GSO segment size in bytes (or the leading partial-segment remainder length after an unaligned partial send), or `0` when empty." segment_size() -> usize
            = |s| if s.leading_partial > 0 { s.leading_partial } else { s.segment_size };
        "Returns the maximum number of segments permitted per batch." max_segments() -> usize = |s| s.max_segments;
        "Returns the configured maximum total UDP GSO payload bytes per batch." max_payload_bytes() -> usize = |s| s.max_payload_bytes;
        "Returns the configured path MTU / maximum per-segment size in bytes." path_mtu() -> usize = |s| s.max_segment_size;
        "Returns the active ECN codepoint for queued packets." ecn() -> QuicEcnCodepoint = |s| s.ecn;
    );
    quic_getters!(@mut
        "Updates the maximum number of segments permitted per batch (clamped to at least 1)." set_max_segments(max_segments: usize) = |s| s.max_segments = max_segments.max(1);
        "Updates the maximum total UDP GSO payload size in bytes (clamped to `1..=MAX_GSO_PAYLOAD_BYTES`)." set_max_payload_bytes(max_bytes: usize) = |s| s.max_payload_bytes = max_bytes.clamp(1, MAX_GSO_PAYLOAD_BYTES);
        "Updates the path MTU / maximum single-segment size in bytes (clamped to `1..=MAX_GSO_PAYLOAD_BYTES`)." set_path_mtu(mtu: usize) = |s| s.max_segment_size = mtu.clamp(1, MAX_GSO_PAYLOAD_BYTES);
        "Clears the queued batch while retaining allocated buffer capacity." clear() = |s| {
            s.buf.clear();
            (s.segment_size, s.leading_partial, s.packet_count, s.has_short_tail, s.ecn) = (0, 0, 0, false, QuicEcnCodepoint::None);
        };
    );
    #[doc = "Attempts to append `packet` at `(level, key_phase)` with `QuicEcnCodepoint::None` to the active GSO batch, honoring optional `lifecycle` encryption-level and anti-amplification bounds."]
    #[inline]
    pub fn try_push(&mut self, packet: &[u8], level: EncryptionLevel, key_phase: bool, lifecycle: Option<&QuicLifecycle>) -> Result<QuicGsoPushOutcome, H3Error> {
        self.try_push_with_ecn(packet, level, key_phase, QuicEcnCodepoint::None, lifecycle)
    }
    fn recompute_aligned_tail(&mut self) {
        let rem = self.buf.len();
        if rem == 0 {
            self.clear();
        } else if rem <= self.segment_size {
            self.segment_size = rem;
            self.packet_count = 1;
            self.has_short_tail = false;
        } else {
            self.packet_count = rem.div_ceil(self.segment_size);
            self.has_short_tail = !rem.is_multiple_of(self.segment_size);
        }
    }
    /// Returns the currently queued GSO batch without clearing it. After an unaligned partial send, returns only the leading partial-segment remainder as a single segment so adjacent packet boundaries are never
    /// spliced.
    #[inline]
    pub fn peek(&self) -> Option<QuicGsoSegment<'_>> {
        ret_if!(self.packet_count == 0, None);
        if self.leading_partial > 0 {
            return Some(QuicGsoSegment { data: &self.buf[..self.leading_partial], segment_size: self.leading_partial, packet_count: 1, level: self.level, key_phase: self.key_phase, ecn: self.ecn });
        }
        Some(QuicGsoSegment { data: &self.buf, segment_size: self.segment_size, packet_count: self.packet_count, level: self.level, key_phase: self.key_phase, ecn: self.ecn })
    }
    #[doc = "Attempts to append `packet` at `(level, key_phase, ecn)` to the active GSO batch, enforcing path MTU, GSO payload caps, ECN/epoch batch splitting, and optional `lifecycle` anti-amplification bounds."]
    pub fn try_push_with_ecn(&mut self, packet: &[u8], level: EncryptionLevel, key_phase: bool, ecn: QuicEcnCodepoint, lifecycle: Option<&QuicLifecycle>) -> Result<QuicGsoPushOutcome, H3Error> {
        let max_seg = self.max_segment_size.min(self.max_payload_bytes);
        bail_if!(packet.is_empty() || packet.len() > max_seg, H3Error::InvalidQuicPacket);
        bail_if!(!matches!(level, EncryptionLevel::ZeroRtt | EncryptionLevel::OneRtt), H3Error::InvalidEncryptionState);
        let kp = matches!(level, EncryptionLevel::OneRtt) && key_phase;
        if let Some(lc) = lifecycle {
            lc.ensure_open()?;
            match level {
                EncryptionLevel::ZeroRtt => bail_if!(lc.is_server() || lc.zero_rtt_policy() == ZeroRttPolicy::Disabled || lc.level() == EncryptionLevel::OneRtt, H3Error::InvalidEncryptionState),
                EncryptionLevel::OneRtt => bail_if!(lc.level() != EncryptionLevel::OneRtt, H3Error::InvalidEncryptionState),
                _ => return Err(H3Error::InvalidEncryptionState),
            }
            let next_total = self.buf.len().saturating_add(packet.len());
            ret_if!(next_total > lc.cap_gso_batch_bytes(next_total), if self.packet_count > 0 { Ok(QuicGsoPushOutcome::FlushRequired) } else { Err(H3Error::AntiAmplificationLimit) });
        }
        if self.packet_count == 0 {
            self.segment_size = packet.len();
            self.leading_partial = 0;
            self.level = level;
            self.key_phase = kp;
            self.ecn = ecn;
            self.has_short_tail = false;
            self.packet_count = 1;
            self.buf.extend_from_slice(packet);
            return Ok(QuicGsoPushOutcome::Queued);
        }
        let same_epoch = same_gso_epoch(self.level, self.key_phase, level, kp) && self.ecn == ecn;
        if self.leading_partial > 0
            || self.packet_count >= self.max_segments
            || self.has_short_tail
            || !same_epoch
            || packet.len() > self.segment_size
            || self.buf.len().saturating_add(packet.len()) > self.max_payload_bytes
        {
            return Ok(QuicGsoPushOutcome::FlushRequired);
        }
        self.buf.extend_from_slice(packet);
        self.packet_count += 1;
        self.has_short_tail = packet.len() < self.segment_size;
        Ok(QuicGsoPushOutcome::Queued)
    }
    /// Flushes the queued GSO batch through `send_batch`, charging anti-amplification budget only for bytes actually
    /// transmitted and preserving exact packet boundaries on zero, aligned-partial, or unaligned-partial sends.
    ///
    /// If `send_batch` returns `0 < sent < seg.data.len()` where `sent` is not a multiple of `segment_size`, the
    /// unsent remainder of that partially transmitted packet is isolated as a standalone leading segment on the next
    /// [`Self::peek`] / drain call before resuming the remaining intact packets at their original `segment_size`.
    pub fn drain_bytes_with<F>(&mut self, lifecycle: Option<&mut QuicLifecycle>, send_batch: F) -> Result<usize, H3Error>
    where
        F: FnOnce(QuicGsoSegment<'_>) -> Result<usize, H3Error>,
    {
        let Some(seg) = self.peek() else {
            return Ok(0);
        };
        let bytes = seg.data.len();
        if let Some(lc) = lifecycle.as_deref() {
            lc.ensure_open()?;
            bail_if!(!lc.can_send_bytes(bytes), H3Error::AntiAmplificationLimit);
        }
        let sent = send_batch(seg)?.min(bytes);
        ret_if!(sent == 0, Ok(0));
        if let Some(lc) = lifecycle {
            lc.record_gso_batch_sent(sent)?;
        }
        if self.leading_partial > 0 {
            self.buf.drain(..sent);
            self.leading_partial -= sent;
            if self.leading_partial == 0 {
                self.recompute_aligned_tail();
            }
        } else if sent >= bytes {
            self.clear();
        } else {
            let offset_in_seg = sent % self.segment_size;
            self.buf.drain(..sent);
            if offset_in_seg == 0 {
                self.recompute_aligned_tail();
            } else {
                let rem = self.buf.len();
                let lead = (self.segment_size - offset_in_seg).min(rem);
                if lead == rem {
                    self.segment_size = rem;
                    self.leading_partial = 0;
                    self.packet_count = 1;
                    self.has_short_tail = false;
                } else {
                    self.leading_partial = lead;
                    let tail = rem - lead;
                    self.packet_count = 1 + tail.div_ceil(self.segment_size);
                    self.has_short_tail = !tail.is_multiple_of(self.segment_size);
                }
            }
        }
        Ok(sent)
    }
    /// Flushes the queued GSO batch through `send_batch`, enforcing RFC 9000 §8.1 anti-amplification limits on optional `lifecycle` before invoking `send_batch` and advancing past the transmitted segment(s) on
    /// success.
    pub fn drain_with<R, F>(&mut self, lifecycle: Option<&mut QuicLifecycle>, send_batch: F) -> Result<Option<R>, H3Error>
    where
        F: FnOnce(QuicGsoSegment<'_>) -> Result<R, H3Error>,
    {
        let Some(seg) = self.peek() else {
            return Ok(None);
        };
        let bytes = seg.data.len();
        if let Some(lc) = lifecycle.as_deref() {
            lc.ensure_open()?;
            bail_if!(!lc.can_send_bytes(bytes), H3Error::AntiAmplificationLimit);
        }
        let out = send_batch(seg)?;
        if let Some(lc) = lifecycle {
            lc.record_gso_batch_sent(bytes)?;
        }
        if self.leading_partial > 0 {
            self.buf.drain(..bytes);
            self.leading_partial = 0;
            self.recompute_aligned_tail();
        } else {
            self.clear();
        }
        Ok(Some(out))
    }
}
/// Zero-copy iterator splitting a UDP GRO coalesced receive buffer into individual datagrams.
#[derive(Clone, Debug)]
pub struct QuicGroIter<'a> {
    rem: &'a [u8],
    segment_size: usize,
}
impl<'a> Iterator for QuicGroIter<'a> {
    type Item = &'a [u8];
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        ret_if!(self.rem.is_empty(), None);
        let take = if self.segment_size == 0 || self.rem.len() <= self.segment_size { self.rem.len() } else { self.segment_size };
        let (head, tail) = self.rem.split_at(take);
        self.rem = tail;
        Some(head)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.len();
        (n, Some(n))
    }
}
impl ExactSizeIterator for QuicGroIter<'_> {
    fn len(&self) -> usize {
        if self.rem.is_empty() {
            0
        } else if self.segment_size == 0 {
            1
        } else {
            self.rem.len().div_ceil(self.segment_size)
        }
    }
}
impl core::iter::FusedIterator for QuicGroIter<'_> {}
#[doc = "Splits a UDP GRO coalesced receive buffer `buf` into individual datagram slices of up to `segment_size` bytes (or one slice if `segment_size == 0`)."]
#[inline]
pub const fn split_gro_datagrams(buf: &[u8], segment_size: usize) -> QuicGroIter<'_> {
    QuicGroIter { rem: buf, segment_size }
}
/// A single QUIC packet slice extracted from a coalesced UDP datagram (RFC 9000 §12.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CoalescedQuicPacket<'a> {
    #[doc = "Parsed QUIC Long or Short packet header."]
    pub header: QuicPacketHeader<'a>,
    #[doc = "Raw wire bytes of this packet within the coalesced UDP datagram."]
    pub raw: &'a [u8],
}
/// Zero-copy iterator over RFC 9000 §12.2 coalesced QUIC packets inside a single UDP datagram.
#[derive(Clone, Debug)]
pub struct CoalescedQuicPacketIter<'a> {
    rem: &'a [u8],
    short_dcid_len: usize,
    expected_dcid: Option<&'a [u8]>,
}
impl<'a> CoalescedQuicPacketIter<'a> {
    fn parse_next_packet(rem: &'a [u8], short_dcid_len: usize, expected_dcid: Option<&'a [u8]>) -> Result<(CoalescedQuicPacket<'a>, &'a [u8], &'a [u8]), H3Error> {
        let (header, hdr_len) = parse_quic_packet_header(rem, short_dcid_len)?;
        let (pkt_len, dcid) = match header {
            QuicPacketHeader::Initial { payload_len, pn_len, dcid, .. } | QuicPacketHeader::ZeroRtt { payload_len, pn_len, dcid, .. } | QuicPacketHeader::Handshake { payload_len, pn_len, dcid, .. } => {
                bail_if!(payload_len < pn_len as u64, H3Error::InvalidQuicPacket);
                let pl = usize::try_from(payload_len).map_err(|_| H3Error::InvalidQuicPacket)?;
                (hdr_len.checked_add(pl).filter(|&total| total <= rem.len()).ok_or(H3Error::Incomplete)?, dcid)
            }
            QuicPacketHeader::ShortOneRtt { pn_len, dcid, .. } => {
                bail_if!(rem.len() < hdr_len.saturating_add(pn_len as usize), H3Error::Incomplete);
                (rem.len(), dcid)
            }
            QuicPacketHeader::Retry { dcid, .. } | QuicPacketHeader::VersionNegotiation { dcid, .. } => {
                bail_if!(expected_dcid.is_some(), H3Error::InvalidQuicPacket);
                (rem.len(), dcid)
            }
        };
        if let Some(exp) = expected_dcid {
            bail_if!(dcid != exp, H3Error::InvalidQuicPacket);
        }
        let (raw, tail) = rem.split_at(pkt_len);
        Ok((CoalescedQuicPacket { header, raw }, tail, dcid))
    }
}
impl<'a> Iterator for CoalescedQuicPacketIter<'a> {
    type Item = Result<CoalescedQuicPacket<'a>, H3Error>;
    fn next(&mut self) -> Option<Self::Item> {
        ret_if!(self.rem.is_empty(), None);
        match Self::parse_next_packet(self.rem, self.short_dcid_len, self.expected_dcid) {
            Ok((packet, tail, dcid)) => {
                self.rem = tail;
                self.expected_dcid = Some(dcid);
                Some(Ok(packet))
            }
            Err(err) => {
                self.rem = &[];
                Some(Err(err))
            }
        }
    }
}
impl core::iter::FusedIterator for CoalescedQuicPacketIter<'_> {}
#[doc = "Iterates over RFC 9000 §12.2 coalesced QUIC packets inside a single UDP `datagram`."]
#[inline]
pub const fn iter_coalesced_quic_packets(datagram: &[u8], short_dcid_len: usize) -> CoalescedQuicPacketIter<'_> {
    CoalescedQuicPacketIter { rem: datagram, short_dcid_len, expected_dcid: None }
}
#[doc = "RFC 9368 §3 `version_information` QUIC transport parameter ID (`0x11`)."]
pub const TP_VERSION_INFORMATION: u64 = 0x11;
#[doc = "Returns `true` if `version` is a QUIC GREASE version (`0x?a?a?a?a`, RFC 9000 §15)."]
#[inline]
pub const fn is_grease_quic_version(version: u32) -> bool {
    (version & 0x0f0f_0f0f) == 0x0a0a_0a0a
}
#[doc = "Returns `true` if `original` can be compatibly upgraded to `target` without an extra round trip (RFC 9368 §5 / RFC 9369: QUIC v1 <-> v2)."]
#[inline]
pub const fn is_compatible_quic_version(original: u32, target: u32) -> bool {
    original != 0 && target != 0 && (original == target || matches!((original, target), (QUIC_VERSION_1, QUIC_VERSION_2) | (QUIC_VERSION_2, QUIC_VERSION_1)))
}
/// Zero-copy parsed RFC 9368 §3 `version_information` QUIC transport parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VersionInformation<'a> {
    #[doc = "Chosen QUIC version (big-endian `u32`, non-zero)."]
    pub chosen_version: u32,
    #[doc = "Raw big-endian 4-byte-aligned slice of `other_versions` (offered by client or available on server)."]
    pub other_versions: &'a [u8],
}
impl<'a> VersionInformation<'a> {
    #[doc = "Returns the number of 32-bit version entries in [`Self::other_versions`]."]
    #[inline]
    pub const fn other_version_count(&self) -> usize {
        self.other_versions.len() / 4
    }
    #[doc = "Iterates over all big-endian `u32` versions in [`Self::other_versions`]."]
    #[inline]
    pub fn other_versions_iter(&self) -> impl Iterator<Item = u32> + 'a {
        self.other_versions.as_chunks::<4>().0.iter().copied().map(u32::from_be_bytes)
    }
    #[doc = "Returns `true` if `version` is listed in [`Self::other_versions`]."]
    #[inline]
    pub fn contains_other_version(&self, version: u32) -> bool {
        self.other_versions_iter().any(|v| v == version)
    }
}
/// Decodes an RFC 9368 §3 `version_information` transport parameter in zero-copy `O(n)`.
///
/// Rejects payloads shorter than 4 bytes, trailing bytes not a multiple of 4, a zero `chosen_version`, or any zero entry in `other_versions`.
pub fn decode_version_information(buf: &[u8]) -> Result<VersionInformation<'_>, H3Error> {
    let Some((&chosen_be, other_versions)) = buf.split_first_chunk::<4>() else {
        return Err(H3Error::InvalidQuicPacket);
    };
    bail_if!(other_versions.len() % 4 != 0, H3Error::InvalidQuicPacket);
    let chosen_version = u32::from_be_bytes(chosen_be);
    bail_if!(chosen_version == 0, H3Error::InvalidQuicPacket);
    for &c in other_versions.as_chunks::<4>().0 {
        bail_if!(u32::from_be_bytes(c) == 0, H3Error::InvalidQuicPacket);
    }
    Ok(VersionInformation { chosen_version, other_versions })
}
/// Transactionally encodes an RFC 9368 §3 `version_information` transport parameter into `out`.
pub fn encode_version_information<S: ByteSink + ?Sized>(chosen_version: u32, other_versions: &[u32], out: &mut S) -> Result<usize, H3Error> {
    bail_if!(chosen_version == 0 || other_versions.contains(&0), H3Error::InvalidQuicPacket);
    let start = out.len();
    if out.try_extend_from_slice(&chosen_version.to_be_bytes()).is_err() {
        out.truncate(start);
        return Err(H3Error::BufferTooSmall);
    }
    for &v in other_versions {
        if out.try_extend_from_slice(&v.to_be_bytes()).is_err() {
            out.truncate(start);
            return Err(H3Error::BufferTooSmall);
        }
    }
    Ok(4 + other_versions.len() * 4)
}
/// Server-side RFC 9368 §5.2 compatible QUIC version selection.
///
/// Validates `client_info.chosen_version == client_initial_version` and returns the first version in
/// `client_info.other_versions` that is both present in `server_supported` and compatible with `client_initial_version`.
pub fn select_compatible_version(client_initial_version: u32, client_info: &VersionInformation<'_>, server_supported: &[u32]) -> Result<u32, H3Error> {
    bail_if!(client_initial_version == 0 || client_info.chosen_version != client_initial_version, H3Error::InvalidQuicPacket);
    for offered in client_info.other_versions_iter() {
        if !is_grease_quic_version(offered) && is_compatible_quic_version(client_initial_version, offered) && server_supported.contains(&offered) {
            return Ok(offered);
        }
    }
    Err(H3Error::InvalidQuicPacket)
}
/// Client-side RFC 9368 §6.2 downgrade-protection verification of the server's `version_information` transport parameter.
///
/// Verifies `server_info.chosen_version == negotiated_version`, that `negotiated_version` appears in `server_info.other_versions`,
/// and that no higher-priority version offered by the client before `negotiated_version` was also advertised by the server (blocking downgrade attacks).
pub fn validate_server_version_information(negotiated_version: u32, client_offered: &[u32], server_info: &VersionInformation<'_>) -> Result<(), H3Error> {
    bail_if!(negotiated_version == 0 || server_info.chosen_version != negotiated_version || !server_info.contains_other_version(negotiated_version), H3Error::InvalidQuicPacket);
    for &preferred in client_offered {
        if preferred == negotiated_version {
            return Ok(());
        }
        if !is_grease_quic_version(preferred) && server_info.contains_other_version(preferred) {
            return Err(H3Error::InvalidQuicPacket);
        }
    }
    Err(H3Error::InvalidQuicPacket)
}
/// Transactionally encodes an RFC 9000 §17.2.1 / RFC 9368 §4 QUIC Version Negotiation packet into `out`.
pub fn encode_version_negotiation_packet<S: ByteSink + ?Sized>(dcid: &[u8], scid: &[u8], supported_versions: &[u32], out: &mut S) -> Result<usize, H3Error> {
    bail_if!(dcid.len() > u8::MAX as usize || scid.len() > u8::MAX as usize || supported_versions.is_empty() || supported_versions.contains(&0), H3Error::InvalidQuicPacket);
    let start = out.len();
    let ok = out.try_extend_from_slice(&[0xc0, 0, 0, 0, 0, dcid.len() as u8]).is_ok()
        && out.try_extend_from_slice(dcid).is_ok()
        && out.try_push(scid.len() as u8).is_ok()
        && out.try_extend_from_slice(scid).is_ok()
        && supported_versions.iter().all(|v| out.try_extend_from_slice(&v.to_be_bytes()).is_ok());
    if !ok {
        out.truncate(start);
        return Err(H3Error::BufferTooSmall);
    }
    Ok(7 + dcid.len() + scid.len() + supported_versions.len() * 4)
}
