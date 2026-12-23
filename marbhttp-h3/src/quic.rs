//! RFC 9000 / RFC 9001 QUIC packet header codecs, `StatelessReset`, `CONNECTION_CLOSE`,
//! and encryption-level lifecycle state machine.

use alloc::vec::Vec;

use crate::error::H3Error;
use crate::varint::{decode_varint, encode_varint, encode_varint_vec};

/// QUIC version 1 (RFC 9000).
pub const QUIC_VERSION_1: u32 = 0x0000_0001;

/// QUIC version 2 (RFC 9369).
pub const QUIC_VERSION_2: u32 = 0x6b33_43cf;

/// RFC 9000 §14.1 minimum UDP datagram size for a client `Initial` packet.
pub const MIN_INITIAL_DATAGRAM_LEN: usize = 1200;

/// RFC 9000 §8.1 anti-amplification multiplier before client address validation.
pub const ANTI_AMPLIFICATION_FACTOR: u64 = 3;

/// RFC 9001 §5.8 Retry Integrity Tag length in bytes.
pub const RETRY_INTEGRITY_TAG_LEN: usize = 16;

/// RFC 9000 §10.3 Stateless Reset token length in bytes.
pub const STATELESS_RESET_TOKEN_LEN: usize = 16;

/// Minimum length of a QUIC Stateless Reset datagram (5 random/fixed bytes + 16-byte token).
pub const MIN_STATELESS_RESET_LEN: usize = 21;

/// Maximum Connection ID length in QUIC v1/v2 (RFC 9000 §17.2).
pub const MAX_CID_LEN: usize = 20;

/// HTTP/3 TLS ALPN token (RFC 9114 §3.1).
pub const ALPN_H3: &[u8] = b"h3";

/// RFC 9000 §19.19 `CONNECTION_CLOSE` transport frame type (`0x1c`).
pub const FRAME_CONNECTION_CLOSE_TRANSPORT: u64 = 0x1c;

/// RFC 9000 §19.19 `CONNECTION_CLOSE` application frame type (`0x1d`).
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ZeroRttPolicy {
    /// Reject non-idempotent / unsafe HTTP methods (`POST`, `DELETE`, `PATCH`, `PUT`, `CONNECT`)
    /// on `0-RTT`; allow safe methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`).
    #[default]
    RejectNonIdempotent,
    /// Explicitly permit all HTTP methods on `0-RTT` (application handles replay protection).
    AllowAll,
    /// Reject all `0-RTT` early-data requests.
    Disabled,
}

/// Parsed QUIC Long Header or Short Header packet header (RFC 9000 §17).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicPacketHeader<'a> {
    /// Long Header `Initial` packet (RFC 9000 §17.2.2).
    Initial {
        /// Negotiated QUIC version (`QUIC_VERSION_1` or `QUIC_VERSION_2`).
        version: u32,
        /// Destination Connection ID (`0..=20` bytes).
        dcid: &'a [u8],
        /// Source Connection ID (`0..=20` bytes).
        scid: &'a [u8],
        /// Address validation token slice (empty if none).
        token: &'a [u8],
        /// Payload length (packet number + encrypted payload).
        payload_len: u64,
        /// Packet number length in bytes (`1..=4`).
        pn_len: u8,
    },
    /// Long Header `0-RTT` early-data packet (RFC 9000 §17.2.3).
    ZeroRtt {
        /// Negotiated QUIC version.
        version: u32,
        /// Destination Connection ID (`0..=20` bytes).
        dcid: &'a [u8],
        /// Source Connection ID (`0..=20` bytes).
        scid: &'a [u8],
        /// Payload length (packet number + encrypted payload).
        payload_len: u64,
        /// Packet number length in bytes (`1..=4`).
        pn_len: u8,
    },
    /// Long Header `Handshake` packet (RFC 9000 §17.2.4).
    Handshake {
        /// Negotiated QUIC version.
        version: u32,
        /// Destination Connection ID (`0..=20` bytes).
        dcid: &'a [u8],
        /// Source Connection ID (`0..=20` bytes).
        scid: &'a [u8],
        /// Payload length (packet number + encrypted payload).
        payload_len: u64,
        /// Packet number length in bytes (`1..=4`).
        pn_len: u8,
    },
    /// Long Header `Retry` packet (RFC 9000 §17.2.5).
    Retry {
        /// Negotiated QUIC version.
        version: u32,
        /// Destination Connection ID (`0..=20` bytes).
        dcid: &'a [u8],
        /// Source Connection ID (`0..=20` bytes).
        scid: &'a [u8],
        /// Opaque Retry Token.
        retry_token: &'a [u8],
        /// 16-byte Retry Integrity Tag (RFC 9001 §5.8).
        integrity_tag: [u8; RETRY_INTEGRITY_TAG_LEN],
    },
    /// Long Header `VersionNegotiation` packet (`version == 0`, RFC 9000 §17.2.1).
    VersionNegotiation {
        /// Destination Connection ID.
        dcid: &'a [u8],
        /// Source Connection ID.
        scid: &'a [u8],
        /// Raw big-endian 4-byte supported version list (length is a non-zero multiple of 4).
        versions: &'a [u8],
    },
    /// Short Header `1-RTT` protected packet (RFC 9000 §17.3.1).
    ShortOneRtt {
        /// Latency spin bit (`0x20`).
        spin_bit: bool,
        /// Key phase bit (`0x04`) used for RFC 9001 §6 key updates.
        key_phase: bool,
        /// Packet number length in bytes (`1..=4`).
        pn_len: u8,
        /// Destination Connection ID slice of `expected_short_dcid_len` bytes.
        dcid: &'a [u8],
    },
}

impl<'a> QuicPacketHeader<'a> {
    /// Returns the [`EncryptionLevel`] associated with this packet header, or `None` for
    /// `Retry` and `VersionNegotiation` packets.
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

    /// Returns an iterator over supported `u32` versions for a `VersionNegotiation` header.
    #[inline]
    pub fn version_list(&self) -> Option<VersionListIter<'a>> {
        match self {
            Self::VersionNegotiation { versions, .. } => Some(VersionListIter { data: versions }),
            _ => None,
        }
    }
}

/// Zero-allocation iterator over `u32` versions in a [`QuicPacketHeader::VersionNegotiation`] packet.
#[derive(Clone, Copy, Debug)]
pub struct VersionListIter<'a> {
    data: &'a [u8],
}

impl Iterator for VersionListIter<'_> {
    type Item = u32;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.data.len() < 4 {
            return None;
        }
        let v = u32::from_be_bytes([self.data[0], self.data[1], self.data[2], self.data[3]]);
        self.data = &self.data[4..];
        Some(v)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.data.len() / 4;
        (rem, Some(rem))
    }
}

impl ExactSizeIterator for VersionListIter<'_> {}

/// Maps raw 2-bit long packet type field (`0..=3`) for QUIC v1 and QUIC v2 (RFC 9369 §3.2)
/// into canonical v1 ordering (`0=Initial, 1=0-RTT, 2=Handshake, 3=Retry`).
#[inline(always)]
const fn decode_long_packet_type(version: u32, raw_type: u8) -> u8 {
    if version == QUIC_VERSION_2 {
        raw_type.wrapping_sub(1) & 3
    } else {
        raw_type
    }
}

/// Maps canonical packet type (`0=Initial, 1=0-RTT, 2=Handshake, 3=Retry`) to wire bits for v1/v2.
#[inline(always)]
const fn encode_long_packet_type(version: u32, canonical: u8) -> u8 {
    if version == QUIC_VERSION_2 {
        (canonical + 1) & 3
    } else {
        canonical
    }
}

/// Parses a QUIC Long Header or Short Header packet header from `buf`.
///
/// For Short Header (`1-RTT`) packets, `expected_short_dcid_len` specifies the local
/// Connection ID length. Returns `(QuicPacketHeader, header_bytes_consumed)`.
#[inline]
pub fn parse_quic_packet_header(buf: &[u8], expected_short_dcid_len: usize) -> Result<(QuicPacketHeader<'_>, usize), H3Error> {
    let Some(&first) = buf.first() else {
        return Err(H3Error::Incomplete);
    };

    // Short Header (1-RTT): Form bit (0x80) == 0.
    if (first & 0x80) == 0 {
        // RFC 9000 §17.3.1: Fixed bit (0x40) MUST be 1.
        if (first & 0x40) == 0 {
            return Err(H3Error::InvalidQuicPacket);
        }
        if expected_short_dcid_len > MAX_CID_LEN {
            return Err(H3Error::InvalidQuicPacket);
        }
        let header_len = 1 + expected_short_dcid_len;
        if buf.len() < header_len {
            return Err(H3Error::Incomplete);
        }
        let spin_bit = (first & 0x20) != 0;
        let key_phase = (first & 0x04) != 0;
        let pn_len = (first & 0x03) + 1;
        let dcid = &buf[1..header_len];
        return Ok((QuicPacketHeader::ShortOneRtt { spin_bit, key_phase, pn_len, dcid }, header_len));
    }

    // Long Header: at least 1 (flags) + 4 (version) + 1 (dcid_len) + 1 (scid_len) = 7 bytes.
    if buf.len() < 7 {
        return Err(H3Error::Incomplete);
    }
    let version = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let dcid_len = buf[5] as usize;
    let mut pos = 6;
    if version != 0 && dcid_len > MAX_CID_LEN {
        return Err(H3Error::InvalidQuicPacket);
    }
    if buf.len() < pos + dcid_len + 1 {
        return Err(H3Error::Incomplete);
    }
    let dcid = &buf[pos..pos + dcid_len];
    pos += dcid_len;

    let scid_len = buf[pos] as usize;
    pos += 1;
    if version != 0 && scid_len > MAX_CID_LEN {
        return Err(H3Error::InvalidQuicPacket);
    }
    if buf.len() < pos + scid_len {
        return Err(H3Error::Incomplete);
    }
    let scid = &buf[pos..pos + scid_len];
    pos += scid_len;

    // Version Negotiation packet (RFC 9000 §17.2.1): version == 0.
    if version == 0 {
        let versions = &buf[pos..];
        if versions.is_empty() || (versions.len() & 3) != 0 {
            return Err(H3Error::InvalidQuicPacket);
        }
        return Ok((QuicPacketHeader::VersionNegotiation { dcid, scid, versions }, buf.len()));
    }

    // RFC 9000 §17.2: Fixed bit (0x40) MUST be 1 for all versioned Long Headers.
    if (first & 0x40) == 0 {
        return Err(H3Error::InvalidQuicPacket);
    }

    let pkt_type = decode_long_packet_type(version, (first >> 4) & 0x03);
    let pn_len = (first & 0x03) + 1;

    match pkt_type {
        0 => {
            // Initial: Token Length (VarInt) + Token + Payload Length (VarInt).
            let (token_len_u64, n1) = decode_varint(&buf[pos..])?;
            pos += n1;
            let token_len = usize::try_from(token_len_u64).map_err(|_| H3Error::InvalidQuicPacket)?;
            if buf.len() < pos.saturating_add(token_len) {
                return Err(H3Error::Incomplete);
            }
            let token = &buf[pos..pos + token_len];
            pos += token_len;
            let (payload_len, n2) = decode_varint(&buf[pos..])?;
            pos += n2;
            Ok((QuicPacketHeader::Initial { version, dcid, scid, token, payload_len, pn_len }, pos))
        }
        1 | 2 => {
            let (payload_len, n) = decode_varint(&buf[pos..])?;
            pos += n;
            let hdr = if pkt_type == 1 { QuicPacketHeader::ZeroRtt { version, dcid, scid, payload_len, pn_len } } else { QuicPacketHeader::Handshake { version, dcid, scid, payload_len, pn_len } };
            Ok((hdr, pos))
        }
        _ => {
            // Retry: Retry Token + 16-byte Retry Integrity Tag.
            if buf.len() < pos + RETRY_INTEGRITY_TAG_LEN {
                return Err(H3Error::Incomplete);
            }
            let tag_start = buf.len() - RETRY_INTEGRITY_TAG_LEN;
            let retry_token = &buf[pos..tag_start];
            let mut integrity_tag = [0u8; RETRY_INTEGRITY_TAG_LEN];
            integrity_tag.copy_from_slice(&buf[tag_start..]);
            Ok((QuicPacketHeader::Retry { version, dcid, scid, retry_token, integrity_tag }, buf.len()))
        }
    }
}

#[inline(always)]
fn write_long_prefix(first: u8, version: u32, dcid: &[u8], scid: &[u8], hdr: &mut [u8; 64]) -> usize {
    hdr[0] = first;
    hdr[1..5].copy_from_slice(&version.to_be_bytes());
    hdr[5] = dcid.len() as u8;
    let mut pos = 6;
    hdr[pos..pos + dcid.len()].copy_from_slice(dcid);
    pos += dcid.len();
    hdr[pos] = scid.len() as u8;
    pos += 1;
    hdr[pos..pos + scid.len()].copy_from_slice(scid);
    pos + scid.len()
}

/// Encodes a [`QuicPacketHeader`] into `out`, returning the number of bytes written.
#[inline]
pub fn encode_quic_packet_header(header: &QuicPacketHeader<'_>, out: &mut Vec<u8>) -> Result<usize, H3Error> {
    let start = out.len();
    match *header {
        QuicPacketHeader::ShortOneRtt { spin_bit, key_phase, pn_len, dcid } => {
            if dcid.len() > MAX_CID_LEN || !(1..=4).contains(&pn_len) {
                return Err(H3Error::InvalidQuicPacket);
            }
            out.reserve(1 + dcid.len());
            out.push(0x40 | if spin_bit { 0x20 } else { 0 } | if key_phase { 0x04 } else { 0 } | (pn_len - 1));
            out.extend_from_slice(dcid);
        }
        QuicPacketHeader::Initial { version, dcid, scid, token, payload_len, pn_len } => {
            if version == 0 || dcid.len() > MAX_CID_LEN || scid.len() > MAX_CID_LEN || !(1..=4).contains(&pn_len) {
                return Err(H3Error::InvalidQuicPacket);
            }
            let first = 0xc0 | (encode_long_packet_type(version, 0) << 4) | (pn_len - 1);
            let mut hdr = [0u8; 64];
            let mut pos = write_long_prefix(first, version, dcid, scid, &mut hdr);
            pos += encode_varint(token.len() as u64, &mut hdr[pos..])?;
            if token.is_empty() {
                pos += encode_varint(payload_len, &mut hdr[pos..])?;
                out.extend_from_slice(&hdr[..pos]);
            } else {
                out.reserve(pos + token.len() + 8);
                out.extend_from_slice(&hdr[..pos]);
                out.extend_from_slice(token);
                encode_varint_vec(payload_len, out)?;
            }
        }
        QuicPacketHeader::ZeroRtt { version, dcid, scid, payload_len, pn_len } | QuicPacketHeader::Handshake { version, dcid, scid, payload_len, pn_len } => {
            if version == 0 || dcid.len() > MAX_CID_LEN || scid.len() > MAX_CID_LEN || !(1..=4).contains(&pn_len) {
                return Err(H3Error::InvalidQuicPacket);
            }
            let canonical = if matches!(*header, QuicPacketHeader::ZeroRtt { .. }) { 1 } else { 2 };
            let first = 0xc0 | (encode_long_packet_type(version, canonical) << 4) | (pn_len - 1);
            let mut hdr = [0u8; 64];
            let mut pos = write_long_prefix(first, version, dcid, scid, &mut hdr);
            pos += encode_varint(payload_len, &mut hdr[pos..])?;
            out.extend_from_slice(&hdr[..pos]);
        }
        QuicPacketHeader::Retry { version, dcid, scid, retry_token, integrity_tag } => {
            if version == 0 || dcid.len() > MAX_CID_LEN || scid.len() > MAX_CID_LEN {
                return Err(H3Error::InvalidQuicPacket);
            }
            let first = 0xc0 | (encode_long_packet_type(version, 3) << 4);
            let mut hdr = [0u8; 64];
            let pos = write_long_prefix(first, version, dcid, scid, &mut hdr);
            out.reserve(pos + retry_token.len() + RETRY_INTEGRITY_TAG_LEN);
            out.extend_from_slice(&hdr[..pos]);
            out.extend_from_slice(retry_token);
            out.extend_from_slice(&integrity_tag);
        }
        QuicPacketHeader::VersionNegotiation { dcid, scid, versions } => {
            if dcid.len() > 255 || scid.len() > 255 || versions.is_empty() || (versions.len() & 3) != 0 {
                return Err(H3Error::InvalidQuicPacket);
            }
            out.reserve(7 + dcid.len() + scid.len() + versions.len());
            out.push(0x80);
            out.extend_from_slice(&0u32.to_be_bytes());
            out.push(dcid.len() as u8);
            out.extend_from_slice(dcid);
            out.push(scid.len() as u8);
            out.extend_from_slice(scid);
            out.extend_from_slice(versions);
        }
    }
    Ok(out.len() - start)
}

/// Detects an RFC 9000 §10.3 Stateless Reset datagram by verifying the Short Header fixed bit,
/// minimum length (`>= 21` bytes), and trailing 16-byte stateless reset token.
#[inline]
pub fn detect_stateless_reset(datagram: &[u8], expected_token: &[u8; STATELESS_RESET_TOKEN_LEN]) -> bool {
    if datagram.len() < MIN_STATELESS_RESET_LEN {
        return false;
    }
    if (datagram[0] & 0xc0) != 0x40 {
        return false;
    }
    let tail = &datagram[datagram.len() - STATELESS_RESET_TOKEN_LEN..];
    let mut diff = 0u8;
    for (&a, &b) in tail.iter().zip(expected_token.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// RFC 9000 §19.19 `CONNECTION_CLOSE` frame (`0x1c` transport or `0x1d` application).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionCloseFrame<'a> {
    /// Transport-layer `CONNECTION_CLOSE` (`0x1c`).
    Transport {
        /// QUIC transport error code.
        error_code: u64,
        /// Triggering QUIC frame type (`0` if unknown).
        frame_type: u64,
        /// UTF-8 diagnostic reason phrase.
        reason: &'a [u8],
    },
    /// Application-layer `CONNECTION_CLOSE` (`0x1d`, carrying an HTTP/3 error code).
    Application {
        /// Application error code (see [`crate::error::H3ErrorCode`]).
        error_code: u64,
        /// UTF-8 diagnostic reason phrase.
        reason: &'a [u8],
    },
}

/// Parses an RFC 9000 §19.19 `CONNECTION_CLOSE` frame from `buf`.
pub fn parse_connection_close(buf: &[u8]) -> Result<(ConnectionCloseFrame<'_>, usize), H3Error> {
    let (ty, mut pos) = decode_varint(buf)?;
    if ty != FRAME_CONNECTION_CLOSE_TRANSPORT && ty != FRAME_CONNECTION_CLOSE_APP {
        return Err(H3Error::InvalidConnectionClose);
    }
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
    if buf.len() < pos.saturating_add(reason_len) {
        return Err(H3Error::Incomplete);
    }
    let reason = &buf[pos..pos + reason_len];
    pos += reason_len;
    let frame = match frame_type {
        Some(ft) => ConnectionCloseFrame::Transport { error_code, frame_type: ft, reason },
        None => ConnectionCloseFrame::Application { error_code, reason },
    };
    Ok((frame, pos))
}

/// Encodes an RFC 9000 §19.19 `CONNECTION_CLOSE` frame into `out`.
pub fn encode_connection_close(frame: &ConnectionCloseFrame<'_>, out: &mut Vec<u8>) -> Result<usize, H3Error> {
    let start = out.len();
    let (ty, error_code, frame_type, reason) = match *frame {
        ConnectionCloseFrame::Transport { error_code, frame_type, reason } => (FRAME_CONNECTION_CLOSE_TRANSPORT, error_code, Some(frame_type), reason),
        ConnectionCloseFrame::Application { error_code, reason } => (FRAME_CONNECTION_CLOSE_APP, error_code, None, reason),
    };
    encode_varint_vec(ty, out)?;
    encode_varint_vec(error_code, out)?;
    if let Some(ft) = frame_type {
        encode_varint_vec(ft, out)?;
    }
    encode_varint_vec(reason.len() as u64, out)?;
    out.extend_from_slice(reason);
    Ok(out.len() - start)
}

/// Returns `true` if `method` is an RFC 9110 §9.2.1 safe HTTP method permitted on `0-RTT`
/// under [`ZeroRttPolicy::RejectNonIdempotent`].
#[inline]
pub fn is_safe_zero_rtt_method(method: &[u8]) -> bool {
    matches!(method, b"GET" | b"HEAD" | b"OPTIONS" | b"TRACE")
}

/// RFC 9000 / RFC 9001 QUIC encryption-level and anti-amplification lifecycle state machine.
///
/// Tracks `Initial -> Handshake -> OneRtt` transitions, optional `0-RTT` early-data replay
/// policy, client `Initial` 1200-byte minimum enforcement, 3x anti-amplification budget before
/// address validation, `1-RTT` key-phase flips, path validation / migration counters, and close state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicLifecycle {
    level: EncryptionLevel,
    alpn_h3_negotiated: bool,
    handshake_confirmed: bool,
    address_validated: bool,
    bytes_received_before_validation: u64,
    bytes_sent_before_validation: u64,
    key_phase: bool,
    key_updates: u32,
    zero_rtt_policy: ZeroRttPolicy,
    path_challenges_pending: u32,
    migrations_completed: u32,
    closed: bool,
}

impl Default for QuicLifecycle {
    fn default() -> Self {
        Self::new(ZeroRttPolicy::RejectNonIdempotent)
    }
}

impl QuicLifecycle {
    /// Creates a new [`QuicLifecycle`] starting at [`EncryptionLevel::Initial`].
    pub const fn new(zero_rtt_policy: ZeroRttPolicy) -> Self {
        Self {
            level: EncryptionLevel::Initial,
            alpn_h3_negotiated: false,
            handshake_confirmed: false,
            address_validated: false,
            bytes_received_before_validation: 0,
            bytes_sent_before_validation: 0,
            key_phase: false,
            key_updates: 0,
            zero_rtt_policy,
            path_challenges_pending: 0,
            migrations_completed: 0,
            closed: false,
        }
    }

    /// Creates a [`QuicLifecycle`] already confirmed at [`EncryptionLevel::OneRtt`]
    /// (useful when an external QUIC transport such as `tokio-quiche` has completed the handshake).
    pub const fn established(zero_rtt_policy: ZeroRttPolicy) -> Self {
        let mut s = Self::new(zero_rtt_policy);
        s.level = EncryptionLevel::OneRtt;
        s.alpn_h3_negotiated = true;
        s.handshake_confirmed = true;
        s.address_validated = true;
        s
    }

    /// Returns the active [`EncryptionLevel`].
    #[inline]
    pub const fn level(&self) -> EncryptionLevel {
        self.level
    }
    /// Returns `true` if TLS ALPN `h3` has been negotiated.
    #[inline]
    pub const fn alpn_h3_negotiated(&self) -> bool {
        self.alpn_h3_negotiated
    }
    /// Returns `true` if the TLS 1.3 handshake has been confirmed (`1-RTT` active).
    #[inline]
    pub const fn handshake_confirmed(&self) -> bool {
        self.handshake_confirmed
    }
    /// Returns `true` if the peer address has been validated (lifting the 3x anti-amplification cap).
    #[inline]
    pub const fn address_validated(&self) -> bool {
        self.address_validated
    }
    /// Returns the current `1-RTT` key phase bit.
    #[inline]
    pub const fn key_phase(&self) -> bool {
        self.key_phase
    }
    /// Returns the number of `1-RTT` key-phase flips observed.
    #[inline]
    pub const fn key_updates(&self) -> u32 {
        self.key_updates
    }
    /// Returns the active [`ZeroRttPolicy`].
    #[inline]
    pub const fn zero_rtt_policy(&self) -> ZeroRttPolicy {
        self.zero_rtt_policy
    }
    /// Returns the number of completed connection migrations.
    #[inline]
    pub const fn migrations_completed(&self) -> u32 {
        self.migrations_completed
    }
    /// Returns `true` if the connection has been closed via `CONNECTION_CLOSE` or Stateless Reset.
    #[inline]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Returns the remaining bytes that may be transmitted before address validation
    /// (`u64::MAX` once the peer address is validated).
    #[inline]
    pub const fn remaining_amplification_budget(&self) -> u64 {
        if self.address_validated {
            u64::MAX
        } else {
            let max_send = self.bytes_received_before_validation.saturating_mul(ANTI_AMPLIFICATION_FACTOR);
            max_send.saturating_sub(self.bytes_sent_before_validation)
        }
    }

    #[inline(always)]
    const fn ensure_open(&self) -> Result<(), H3Error> {
        if self.closed {
            Err(H3Error::ConnectionClosed)
        } else {
            Ok(())
        }
    }

    /// Processes an incoming client `Initial` packet datagram.
    ///
    /// Enforces RFC 9000 §14.1 (`datagram_len >= 1200`) and credits the 3x anti-amplification budget.
    pub fn on_client_initial(&mut self, datagram_len: usize, header: &QuicPacketHeader<'_>) -> Result<(), H3Error> {
        self.ensure_open()?;
        let QuicPacketHeader::Initial { token, .. } = header else {
            return Err(H3Error::InvalidEncryptionState);
        };
        if datagram_len < MIN_INITIAL_DATAGRAM_LEN {
            return Err(H3Error::InitialDatagramTooSmall);
        }
        if !self.address_validated {
            self.bytes_received_before_validation = self.bytes_received_before_validation.saturating_add(datagram_len as u64);
            if !token.is_empty() {
                self.address_validated = true;
            }
        }
        Ok(())
    }

    /// Records `len` bytes received from an unvalidated peer to credit the 3x anti-amplification budget.
    #[inline]
    pub fn record_received_bytes(&mut self, len: usize) {
        if !self.address_validated {
            self.bytes_received_before_validation = self.bytes_received_before_validation.saturating_add(len as u64);
        }
    }

    /// Checks whether `len` bytes can be sent under the RFC 9000 §8.1 3x anti-amplification rule.
    #[inline]
    pub const fn can_send_bytes(&self, len: usize) -> bool {
        (len as u64) <= self.remaining_amplification_budget()
    }

    /// Accounts for `len` bytes sent to the peer, rejecting sends that exceed the 3x budget
    /// prior to address validation.
    pub fn record_sent_bytes(&mut self, len: usize) -> Result<(), H3Error> {
        self.ensure_open()?;
        if !self.address_validated {
            let next = self.bytes_sent_before_validation.saturating_add(len as u64);
            let max_send = self.bytes_received_before_validation.saturating_mul(ANTI_AMPLIFICATION_FACTOR);
            if next > max_send {
                return Err(H3Error::AntiAmplificationLimit);
            }
            self.bytes_sent_before_validation = next;
        }
        Ok(())
    }

    /// Marks the peer address as validated (e.g. after verifying a `Retry` token or `Handshake` packet).
    #[inline]
    pub fn validate_address(&mut self) {
        self.address_validated = true;
    }

    /// Transitions to [`EncryptionLevel::ZeroRtt`] when a `0-RTT` early-data packet is accepted.
    pub fn on_zero_rtt_packet(&mut self, header: &QuicPacketHeader<'_>) -> Result<(), H3Error> {
        self.ensure_open()?;
        if !matches!(header, QuicPacketHeader::ZeroRtt { .. }) {
            return Err(H3Error::InvalidEncryptionState);
        }
        if self.zero_rtt_policy == ZeroRttPolicy::Disabled {
            return Err(H3Error::ZeroRttReplayRejected);
        }
        if self.level == EncryptionLevel::Initial || self.level == EncryptionLevel::ZeroRtt {
            self.level = EncryptionLevel::ZeroRtt;
            Ok(())
        } else {
            Err(H3Error::InvalidEncryptionState)
        }
    }

    /// Checks whether an HTTP method is allowed at the current encryption level.
    ///
    /// Under [`ZeroRttPolicy::RejectNonIdempotent`], rejects non-safe methods (e.g. `POST`,
    /// `DELETE`, `PATCH`) during `0-RTT` with [`H3Error::ZeroRttReplayRejected`].
    #[inline]
    pub fn check_method_allowed(&self, method: &[u8]) -> Result<(), H3Error> {
        if self.level != EncryptionLevel::ZeroRtt {
            return Ok(());
        }
        match self.zero_rtt_policy {
            ZeroRttPolicy::AllowAll => Ok(()),
            ZeroRttPolicy::Disabled => Err(H3Error::ZeroRttReplayRejected),
            ZeroRttPolicy::RejectNonIdempotent => {
                if is_safe_zero_rtt_method(method) {
                    Ok(())
                } else {
                    Err(H3Error::ZeroRttReplayRejected)
                }
            }
        }
    }

    /// Advances the lifecycle into [`EncryptionLevel::Handshake`] upon TLS 1.3 ALPN negotiation.
    ///
    /// Rejects any ALPN other than `b"h3"` with [`H3Error::InvalidAlpn`].
    pub fn on_handshake_alpn(&mut self, alpn: &[u8]) -> Result<(), H3Error> {
        self.ensure_open()?;
        if alpn != ALPN_H3 {
            return Err(H3Error::InvalidAlpn);
        }
        if self.level == EncryptionLevel::OneRtt {
            return Err(H3Error::InvalidEncryptionState);
        }
        self.alpn_h3_negotiated = true;
        self.address_validated = true;
        self.level = EncryptionLevel::Handshake;
        Ok(())
    }

    /// Confirms the TLS 1.3 handshake and transitions from [`EncryptionLevel::Handshake`]
    /// to [`EncryptionLevel::OneRtt`].
    pub fn confirm_handshake(&mut self) -> Result<(), H3Error> {
        self.ensure_open()?;
        if !self.alpn_h3_negotiated || self.level != EncryptionLevel::Handshake {
            return Err(H3Error::InvalidEncryptionState);
        }
        self.handshake_confirmed = true;
        self.address_validated = true;
        self.level = EncryptionLevel::OneRtt;
        Ok(())
    }

    /// Processes a `1-RTT` Short Header packet, returning `Ok(true)` if the key phase bit flipped.
    pub fn on_short_header(&mut self, header: &QuicPacketHeader<'_>) -> Result<bool, H3Error> {
        self.ensure_open()?;
        let QuicPacketHeader::ShortOneRtt { key_phase, .. } = *header else {
            return Err(H3Error::InvalidEncryptionState);
        };
        if self.level != EncryptionLevel::OneRtt {
            return Err(H3Error::InvalidEncryptionState);
        }
        if key_phase != self.key_phase {
            self.key_phase = key_phase;
            self.key_updates = self.key_updates.saturating_add(1);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Records a `PATH_CHALLENGE` sent during RFC 9000 §9 connection migration.
    #[inline]
    pub fn on_path_challenge(&mut self) {
        self.path_challenges_pending = self.path_challenges_pending.saturating_add(1);
    }

    /// Completes a pending `PATH_RESPONSE` and increments the connection migration counter.
    pub fn on_path_response_migrated(&mut self) -> Result<(), H3Error> {
        self.ensure_open()?;
        if self.path_challenges_pending == 0 {
            return Err(H3Error::InvalidEncryptionState);
        }
        self.path_challenges_pending -= 1;
        self.migrations_completed = self.migrations_completed.saturating_add(1);
        Ok(())
    }

    /// Marks the connection closed after receiving a `CONNECTION_CLOSE` frame.
    #[inline]
    pub fn on_connection_close(&mut self, _frame: &ConnectionCloseFrame<'_>) {
        self.closed = true;
    }

    /// Marks the connection closed after detecting a verified Stateless Reset.
    #[inline]
    pub fn on_stateless_reset(&mut self) {
        self.closed = true;
    }
}
