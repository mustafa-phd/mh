//! RFC 9000 / RFC 9001 QUIC packet header codecs, `StatelessReset`, `CONNECTION_CLOSE`, and encryption-level lifecycle state machine.

use marbhttp_header_secure::ByteSink;

use crate::{
    error::H3Error,
    varint::{decode_varint, encode_varint, encode_varint_vec, MAX_VARINT_1B, MAX_VARINT_2B},
};

pub_consts! {
    "QUIC version 1 (RFC 9000)." => QUIC_VERSION_1: u32 = 0x0000_0001;
    "QUIC version 2 (RFC 9369)." => QUIC_VERSION_2: u32 = 0x6b33_43cf;
    "RFC 9000 §14.1 minimum UDP datagram size for a client `Initial` packet." => MIN_INITIAL_DATAGRAM_LEN: usize = 1200;
    "RFC 9000 §8.1 anti-amplification multiplier before client address validation." => ANTI_AMPLIFICATION_FACTOR: u64 = 3;
    "RFC 9001 §5.8 Retry Integrity Tag length in bytes." => RETRY_INTEGRITY_TAG_LEN: usize = 16;
    "RFC 9000 §10.3 Stateless Reset token length in bytes." => STATELESS_RESET_TOKEN_LEN: usize = 16;
    "Minimum length of a QUIC Stateless Reset datagram (5 bytes + 16-byte token)." => MIN_STATELESS_RESET_LEN: usize = 21;
    "Maximum Connection ID length in QUIC v1/v2 (RFC 9000 §17.2)." => MAX_CID_LEN: usize = 20;
    "HTTP/3 TLS ALPN token (RFC 9114 §3.1)." => ALPN_H3: &[u8] = b"h3";
    "RFC 9000 §19.19 `CONNECTION_CLOSE` transport frame type (`0x1c`)." => FRAME_CONNECTION_CLOSE_TRANSPORT: u64 = 0x1c;
    "RFC 9000 §19.19 `CONNECTION_CLOSE` application frame type (`0x1d`)." => FRAME_CONNECTION_CLOSE_APP: u64 = 0x1d;
}
doc_enum! {
    /// RFC 9001 §4.1.3 QUIC encryption levels.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum EncryptionLevel { "Initial keys derived from client DCID." => Initial; "0-RTT early-data keys (subject to replay protection)." => ZeroRtt; "TLS 1.3 Handshake keys." => Handshake; "1-RTT application data keys (post-handshake confirmation)." => OneRtt; }
}
doc_enum! {
    /// Replay-safety policy for HTTP/3 requests received at [`EncryptionLevel::ZeroRtt`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
    pub enum ZeroRttPolicy { "Reject non-idempotent / unsafe HTTP methods on `0-RTT`; allow safe methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`)." => #[default] RejectNonIdempotent; "Explicitly permit all HTTP methods on `0-RTT` (application handles replay protection)." => AllowAll; "Reject all `0-RTT` early-data requests." => Disabled; }
}
doc_enum! {
    /// Parsed QUIC Long Header or Short Header packet header (RFC 9000 §17).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum QuicPacketHeader<'a> {
        "Long Header `Initial` packet (RFC 9000 §17.2.2)." => Initial { "Negotiated QUIC version." => version: u32, "Destination CID (`0..=20`B)." => dcid: &'a [u8], "Source CID (`0..=20`B)." => scid: &'a [u8], "Address validation token." => token: &'a [u8], "Payload length." => payload_len: u64, "Packet number length (`1..=4`)." => pn_len: u8 };
        "Long Header `0-RTT` early-data packet (RFC 9000 §17.2.3)." => ZeroRtt { "Negotiated QUIC version." => version: u32, "Destination CID (`0..=20`B)." => dcid: &'a [u8], "Source CID (`0..=20`B)." => scid: &'a [u8], "Payload length." => payload_len: u64, "Packet number length (`1..=4`)." => pn_len: u8 };
        "Long Header `Handshake` packet (RFC 9000 §17.2.4)." => Handshake { "Negotiated QUIC version." => version: u32, "Destination CID (`0..=20`B)." => dcid: &'a [u8], "Source CID (`0..=20`B)." => scid: &'a [u8], "Payload length." => payload_len: u64, "Packet number length (`1..=4`)." => pn_len: u8 };
        "Long Header `Retry` packet (RFC 9000 §17.2.5)." => Retry { "Negotiated QUIC version." => version: u32, "Destination CID (`0..=20`B)." => dcid: &'a [u8], "Source CID (`0..=20`B)." => scid: &'a [u8], "Opaque Retry Token." => retry_token: &'a [u8], "16-byte Retry Integrity Tag." => integrity_tag: [u8; RETRY_INTEGRITY_TAG_LEN] };
        "Long Header `VersionNegotiation` packet (`version == 0`, RFC 9000 §17.2.1)." => VersionNegotiation { "Destination CID." => dcid: &'a [u8], "Source CID." => scid: &'a [u8], "Raw big-endian 4-byte supported version list." => versions: &'a [u8] };
        "Short Header `1-RTT` protected packet (RFC 9000 §17.3.1)." => ShortOneRtt { "Latency spin bit (`0x20`)." => spin_bit: bool, "Key phase bit (`0x04`)." => key_phase: bool, "Packet number length (`1..=4`)." => pn_len: u8, "Destination CID." => dcid: &'a [u8] };
    }
}
doc_enum! {
    /// RFC 9000 §19.19 `CONNECTION_CLOSE` frame (`0x1c` transport or `0x1d` application).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ConnectionCloseFrame<'a> {
        "Transport-layer `CONNECTION_CLOSE` (`0x1c`)." => Transport { "QUIC transport error code." => error_code: u64, "Triggering QUIC frame type (`0` if unknown)." => frame_type: u64, "UTF-8 diagnostic reason phrase." => reason: &'a [u8] };
        "Application-layer `CONNECTION_CLOSE` (`0x1d`, carrying an HTTP/3 error code)." => Application { "Application error code (see [`crate::error::H3ErrorCode`])." => error_code: u64, "UTF-8 diagnostic reason phrase." => reason: &'a [u8] };
    }
}

compact_items! {
    impl<'a> QuicPacketHeader<'a> {
        /// Returns the [`EncryptionLevel`] associated with this packet header, or `None` for `Retry` / `VersionNegotiation`.
        #[inline] pub const fn encryption_level(&self) -> Option<EncryptionLevel> { match self { Self::Initial { .. } => Some(EncryptionLevel::Initial), Self::ZeroRtt { .. } => Some(EncryptionLevel::ZeroRtt), Self::Handshake { .. } => Some(EncryptionLevel::Handshake), Self::ShortOneRtt { .. } => Some(EncryptionLevel::OneRtt), Self::Retry { .. } | Self::VersionNegotiation { .. } => None } }
        /// Returns an iterator over supported `u32` versions for a `VersionNegotiation` header.
        #[inline] pub fn version_list(&self) -> Option<VersionListIter<'a>> { match self { Self::VersionNegotiation { versions, .. } => Some(VersionListIter { data: versions }), _ => None } }
    }
    /// Zero-allocation iterator over `u32` versions in a [`QuicPacketHeader::VersionNegotiation`] packet.
    #[derive(Clone, Copy, Debug)] pub struct VersionListIter<'a> { data: &'a [u8] }
    impl Iterator for VersionListIter<'_> {
        type Item = u32;
        #[inline] fn next(&mut self) -> Option<Self::Item> { let (&c, r) = self.data.split_first_chunk::<4>()?; self.data = r; Some(u32::from_be_bytes(c)) }
        #[inline] fn size_hint(&self) -> (usize, Option<usize>) { (self.data.len() / 4, Some(self.data.len() / 4)) }
    }
    impl ExactSizeIterator for VersionListIter<'_> {}
    #[inline(always)] const fn long_pkt_type(v: u32, raw: u8, enc: bool) -> u8 { if v == QUIC_VERSION_2 { (if enc { raw + 1 } else { raw.wrapping_sub(1) }) & 3 } else { raw } }

    #[cold] #[inline(never)] fn parse_quic_long_slow(buf: &[u8]) -> Result<(QuicPacketHeader<'_>, usize), H3Error> {
        let first = buf[0]; bail_if!(buf.len() < 7, H3Error::Incomplete);
        let (version, dcid_len) = (u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]), buf[5] as usize);
        bail_if!(version != 0 && dcid_len > MAX_CID_LEN, H3Error::InvalidQuicPacket); bail_if!(buf.len() < 7 + dcid_len, H3Error::Incomplete);
        let (dcid, scid_len, pos) = (&buf[6..6 + dcid_len], buf[6 + dcid_len] as usize, 7 + dcid_len);
        bail_if!(version != 0 && scid_len > MAX_CID_LEN, H3Error::InvalidQuicPacket); bail_if!(buf.len() < pos + scid_len, H3Error::Incomplete);
        let (scid, mut pos) = (&buf[pos..pos + scid_len], pos + scid_len);
        if version == 0 { let versions = &buf[pos..]; bail_if!(versions.is_empty() || (versions.len() & 3) != 0, H3Error::InvalidQuicPacket); return Ok((QuicPacketHeader::VersionNegotiation { dcid, scid, versions }, buf.len())); }
        bail_if!((first & 0x40) == 0, H3Error::InvalidQuicPacket);
        let (pkt_type, pn_len) = (long_pkt_type(version, (first >> 4) & 0x03, false), (first & 0x03) + 1);
        match pkt_type {
            0 => { bail_if!((first & 0x0c) != 0, H3Error::InvalidQuicPacket); let (tlen_u64, n1) = decode_varint(&buf[pos..])?; pos += n1; let tlen = usize::try_from(tlen_u64).map_err(|_| H3Error::InvalidQuicPacket)?; bail_if!(buf.len() < pos.saturating_add(tlen), H3Error::Incomplete); let token = &buf[pos..pos + tlen]; pos += tlen; let (payload_len, n2) = decode_varint(&buf[pos..])?; Ok((QuicPacketHeader::Initial { version, dcid, scid, token, payload_len, pn_len }, pos + n2)) }
            1 | 2 => { bail_if!((first & 0x0c) != 0, H3Error::InvalidQuicPacket); let (payload_len, n) = decode_varint(&buf[pos..])?; Ok((if pkt_type == 1 { QuicPacketHeader::ZeroRtt { version, dcid, scid, payload_len, pn_len } } else { QuicPacketHeader::Handshake { version, dcid, scid, payload_len, pn_len } }, pos + n)) }
            _ => { bail_if!(buf.len() < pos + RETRY_INTEGRITY_TAG_LEN, H3Error::Incomplete); let tag_start = buf.len() - RETRY_INTEGRITY_TAG_LEN; bail_if!(tag_start == pos, H3Error::InvalidQuicPacket); let mut integrity_tag = [0u8; RETRY_INTEGRITY_TAG_LEN]; integrity_tag.copy_from_slice(&buf[tag_start..]); Ok((QuicPacketHeader::Retry { version, dcid, scid, retry_token: &buf[pos..tag_start], integrity_tag }, buf.len())) }
        }
    }
    /// Parses a QUIC Long Header or Short Header packet header from `buf`, returning `(QuicPacketHeader, bytes_consumed)`.
    #[inline(always)] pub fn parse_quic_packet_header(buf: &[u8], expected_short_dcid_len: usize) -> Result<(QuicPacketHeader<'_>, usize), H3Error> {
        let &first = buf.first().ok_or(H3Error::Incomplete)?;
        if (first & 0x80) == 0 {
            bail_if!((first & 0x40) == 0 || (first & 0x18) != 0 || expected_short_dcid_len > MAX_CID_LEN, H3Error::InvalidQuicPacket);
            let hlen = 1 + expected_short_dcid_len; bail_if!(buf.len() < hlen, H3Error::Incomplete);
            return Ok((QuicPacketHeader::ShortOneRtt { spin_bit: (first & 0x20) != 0, key_phase: (first & 0x04) != 0, pn_len: (first & 0x03) + 1, dcid: &buf[1..hlen] }, hlen));
        }
        if (first & 0x7c) == 0x40 && let Some(c) = buf.first_chunk::<32>() && u32::from_be_bytes([c[1], c[2], c[3], c[4]]) == QUIC_VERSION_1 {
            let (dl, pos1) = (c[5] as usize, 6 + c[5] as usize);
            if dl <= MAX_CID_LEN && pos1 < 24 {
                let (sl, pos2) = (c[pos1] as usize, pos1 + 1 + c[pos1] as usize);
                if sl <= MAX_CID_LEN && pos2 < 24 && c[pos2] == 0 {
                    let (payload_len, n2) = decode_varint(&buf[pos2 + 1..])?;
                    return Ok((QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: &buf[6..pos1], scid: &buf[pos1 + 1..pos2], token: &[], payload_len, pn_len: (first & 0x03) + 1 }, pos2 + 1 + n2));
                }
            }
        }
        parse_quic_long_slow(buf)
    }
    #[inline(always)] fn write_long_prefix(first: u8, version: u32, dcid: &[u8], scid: &[u8], hdr: &mut [u8; 64]) -> usize {
        hdr[0] = first; hdr[1..5].copy_from_slice(&version.to_be_bytes()); hdr[5] = dcid.len() as u8;
        let pos = 6 + dcid.len(); hdr[6..pos].copy_from_slice(dcid); hdr[pos] = scid.len() as u8; hdr[pos + 1..pos + 1 + scid.len()].copy_from_slice(scid); pos + 1 + scid.len()
    }
    #[inline(always)] fn check_long_hdr(version: u32, dcid: &[u8], scid: &[u8], pn_len: u8) -> Result<(), H3Error> { bail_if!(version == 0 || dcid.len() > MAX_CID_LEN || scid.len() > MAX_CID_LEN || !(1..=4).contains(&pn_len), H3Error::InvalidQuicPacket); Ok(()) }
    #[cold] #[inline(never)] fn encode_quic_packet_header_slow<S: ByteSink + ?Sized>(header: &QuicPacketHeader<'_>, out: &mut S) -> Result<usize, H3Error> {
        match *header {
            QuicPacketHeader::ShortOneRtt { spin_bit, key_phase, pn_len, dcid } => {
                bail_if!(dcid.len() > MAX_CID_LEN || !(1..=4).contains(&pn_len), H3Error::InvalidQuicPacket);
                let mut hdr = [0u8; 1 + MAX_CID_LEN]; hdr[0] = 0x40 | (u8::from(spin_bit) << 5) | (u8::from(key_phase) << 2) | (pn_len - 1);
                hdr[1..1 + dcid.len()].copy_from_slice(dcid); out.try_extend_from_slice(&hdr[..1 + dcid.len()])?; Ok(1 + dcid.len())
            }
            QuicPacketHeader::Initial { version, dcid, scid, token, payload_len, pn_len } => {
                check_long_hdr(version, dcid, scid, pn_len)?; let mut hdr = [0u8; 64];
                let mut pos = write_long_prefix(0xc0 | (long_pkt_type(version, 0, true) << 4) | (pn_len - 1), version, dcid, scid, &mut hdr);
                if token.is_empty() { hdr[pos] = 0; pos += 1 + encode_varint(payload_len, &mut hdr[pos + 1..])?; out.try_extend_from_slice(&hdr[..pos])?; return Ok(pos); }
                pos += encode_varint(token.len() as u64, &mut hdr[pos..])?;
                if pos + token.len() + 8 <= hdr.len() { hdr[pos..pos + token.len()].copy_from_slice(token); pos += token.len(); pos += encode_varint(payload_len, &mut hdr[pos..])?; out.try_extend_from_slice(&hdr[..pos])?; Ok(pos) }
                else { crate::write_atomic(out, |out| { out.reserve(pos + token.len() + 8); out.try_extend_from_slice(&hdr[..pos])?; out.try_extend_from_slice(token)?; encode_varint_vec(payload_len, out)?; Ok(()) }) }
            }
            QuicPacketHeader::ZeroRtt { version, dcid, scid, payload_len, pn_len } | QuicPacketHeader::Handshake { version, dcid, scid, payload_len, pn_len } => {
                check_long_hdr(version, dcid, scid, pn_len)?; let mut hdr = [0u8; 64];
                let mut pos = write_long_prefix(0xc0 | (long_pkt_type(version, if matches!(*header, QuicPacketHeader::ZeroRtt { .. }) { 1 } else { 2 }, true) << 4) | (pn_len - 1), version, dcid, scid, &mut hdr);
                pos += encode_varint(payload_len, &mut hdr[pos..])?; out.try_extend_from_slice(&hdr[..pos])?; Ok(pos)
            }
            QuicPacketHeader::Retry { version, dcid, scid, retry_token, integrity_tag } => {
                check_long_hdr(version, dcid, scid, 1)?; bail_if!(retry_token.is_empty(), H3Error::InvalidQuicPacket); let mut hdr = [0u8; 64];
                let pos = write_long_prefix(0xc0 | (long_pkt_type(version, 3, true) << 4), version, dcid, scid, &mut hdr);
                crate::write_atomic(out, |out| { out.reserve(pos + retry_token.len() + RETRY_INTEGRITY_TAG_LEN); for p in [&hdr[..pos], retry_token, &integrity_tag] { out.try_extend_from_slice(p)?; } Ok(()) })
            }
            QuicPacketHeader::VersionNegotiation { dcid, scid, versions } => {
                bail_if!(dcid.len() > 255 || scid.len() > 255 || versions.is_empty() || (versions.len() & 3) != 0, H3Error::InvalidQuicPacket);
                crate::write_atomic(out, |out| { out.reserve(7 + dcid.len() + scid.len() + versions.len()); for p in [&[0x80, 0, 0, 0, 0, dcid.len() as u8][..], dcid, &[scid.len() as u8], scid, versions] { out.try_extend_from_slice(p)?; } Ok(()) })
            }
        }
    }
    /// Encodes a [`QuicPacketHeader`] into any [`ByteSink`], returning the number of bytes written.
    #[inline(always)] pub fn encode_quic_packet_header<S: ByteSink + ?Sized>(header: &QuicPacketHeader<'_>, out: &mut S) -> Result<usize, H3Error> {
        match *header {
            QuicPacketHeader::ShortOneRtt { spin_bit, key_phase, pn_len, dcid } if (1..=4).contains(&pn_len) && let Ok(&d) = <&[u8; 8]>::try_from(dcid) => { out.try_extend_from_slice(&[0x40 | (u8::from(spin_bit) << 5) | (u8::from(key_phase) << 2) | (pn_len - 1), d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])?; Ok(9) }
            QuicPacketHeader::Initial { version, dcid, scid, token, payload_len, pn_len } if version != 0 && (1..=4).contains(&pn_len) && token.is_empty() && payload_len > MAX_VARINT_1B && payload_len <= MAX_VARINT_2B && let (Ok(&d), Ok(&s)) = (<&[u8; 8]>::try_from(dcid), <&[u8; 8]>::try_from(scid)) => { let (first, v, p) = (0xc0 | (long_pkt_type(version, 0, true) << 4) | (pn_len - 1), version.to_be_bytes(), ((payload_len as u16) | 0x4000).to_be_bytes()); out.try_extend_from_slice(&[first, v[0], v[1], v[2], v[3], 8, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], 8, s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], 0, p[0], p[1]])?; Ok(26) }
            _ => encode_quic_packet_header_slow(header, out),
        }
    }
    /// Detects an RFC 9000 §10.3 Stateless Reset datagram in constant time over the trailing 16-byte token.
    #[inline] pub fn detect_stateless_reset(datagram: &[u8], expected_token: &[u8; STATELESS_RESET_TOKEN_LEN]) -> bool { datagram.len() >= MIN_STATELESS_RESET_LEN && (datagram[0] & 0xc0) == 0x40 && datagram[datagram.len() - STATELESS_RESET_TOKEN_LEN..].iter().zip(expected_token).fold(0u8, |acc, (&a, &b)| acc | (a ^ b)) == 0 }
    /// Parses an RFC 9000 §19.19 `CONNECTION_CLOSE` frame from `buf`.
    pub fn parse_connection_close(buf: &[u8]) -> Result<(ConnectionCloseFrame<'_>, usize), H3Error> {
        let (ty, mut pos) = decode_varint(buf)?; bail_if!(ty != FRAME_CONNECTION_CLOSE_TRANSPORT && ty != FRAME_CONNECTION_CLOSE_APP, H3Error::InvalidConnectionClose);
        let (error_code, n1) = decode_varint(&buf[pos..])?; pos += n1;
        let frame_type = if ty == FRAME_CONNECTION_CLOSE_TRANSPORT { let (ft, n2) = decode_varint(&buf[pos..])?; pos += n2; Some(ft) } else { None };
        let (reason_len_u64, n3) = decode_varint(&buf[pos..])?; pos += n3;
        let reason_len = usize::try_from(reason_len_u64).map_err(|_| H3Error::InvalidConnectionClose)?; bail_if!(buf.len() < pos.saturating_add(reason_len), H3Error::Incomplete);
        let reason = &buf[pos..pos + reason_len]; Ok((frame_type.map_or(ConnectionCloseFrame::Application { error_code, reason }, |frame_type| ConnectionCloseFrame::Transport { error_code, frame_type, reason }), pos + reason_len))
    }
    /// Encodes an RFC 9000 §19.19 `CONNECTION_CLOSE` frame into any [`ByteSink`].
    pub fn encode_connection_close<S: ByteSink + ?Sized>(frame: &ConnectionCloseFrame<'_>, out: &mut S) -> Result<usize, H3Error> {
        let (ty, error_code, frame_type, reason) = match *frame { ConnectionCloseFrame::Transport { error_code, frame_type, reason } => (FRAME_CONNECTION_CLOSE_TRANSPORT, error_code, Some(frame_type), reason), ConnectionCloseFrame::Application { error_code, reason } => (FRAME_CONNECTION_CLOSE_APP, error_code, None, reason) };
        crate::write_atomic(out, |out| { encode_varint_vec(ty, out)?; encode_varint_vec(error_code, out)?; if let Some(ft) = frame_type { encode_varint_vec(ft, out)?; } encode_varint_vec(reason.len() as u64, out)?; out.try_extend_from_slice(reason)?; Ok(()) })
    }
    /// Returns `true` if `method` is an RFC 9110 §9.2.1 safe HTTP method permitted on `0-RTT`.
    #[inline] pub fn is_safe_zero_rtt_method(method: &[u8]) -> bool { matches!(method, b"GET" | b"HEAD" | b"OPTIONS" | b"TRACE") }

    /// RFC 9000 / RFC 9001 QUIC encryption-level and anti-amplification lifecycle state machine.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct QuicLifecycle {
        level: EncryptionLevel, zero_rtt_accepted: bool, alpn_h3_negotiated: bool, handshake_confirmed: bool, address_validated: bool,
        bytes_received_before_validation: u64, bytes_sent_before_validation: u64, key_phase: bool, key_updates: u32, highest_pn_by_phase: [Option<u64>; 2],
        zero_rtt_policy: ZeroRttPolicy, path_challenges_pending: u32, migrations_completed: u32, closed: bool,
    }
    impl_default! { QuicLifecycle => Self::new(ZeroRttPolicy::RejectNonIdempotent); }
    impl QuicLifecycle {
        /// Creates a new [`QuicLifecycle`] starting at [`EncryptionLevel::Initial`].
        pub const fn new(zero_rtt_policy: ZeroRttPolicy) -> Self { Self { level: EncryptionLevel::Initial, zero_rtt_accepted: false, alpn_h3_negotiated: false, handshake_confirmed: false, address_validated: false, bytes_received_before_validation: 0, bytes_sent_before_validation: 0, key_phase: false, key_updates: 0, highest_pn_by_phase: [None, None], zero_rtt_policy, path_challenges_pending: 0, migrations_completed: 0, closed: false } }
        /// Creates a [`QuicLifecycle`] already confirmed at [`EncryptionLevel::OneRtt`].
        pub const fn established(zero_rtt_policy: ZeroRttPolicy) -> Self { let mut s = Self::new(zero_rtt_policy); (s.level, s.alpn_h3_negotiated, s.handshake_confirmed, s.address_validated) = (EncryptionLevel::OneRtt, true, true, true); s }
        pub_getters! {
            "Returns the active [`EncryptionLevel`]." => pub const fn level(&self) -> EncryptionLevel { self.level };
            "Returns `true` if `0-RTT` early-data has been accepted on this connection." => pub const fn zero_rtt_accepted(&self) -> bool { self.zero_rtt_accepted };
            "Returns the effective [`EncryptionLevel`] for incoming application stream data." => pub const fn app_data_level(&self) -> Option<EncryptionLevel> { match self.level { EncryptionLevel::OneRtt => Some(EncryptionLevel::OneRtt), EncryptionLevel::ZeroRtt => Some(EncryptionLevel::ZeroRtt), EncryptionLevel::Handshake if self.zero_rtt_accepted => Some(EncryptionLevel::ZeroRtt), _ => None } };
            "Returns `true` if TLS ALPN `h3` has been negotiated." => pub const fn alpn_h3_negotiated(&self) -> bool { self.alpn_h3_negotiated };
            "Returns `true` if the TLS 1.3 handshake has been confirmed (`1-RTT` active)." => pub const fn handshake_confirmed(&self) -> bool { self.handshake_confirmed };
            "Returns `true` if the peer address has been validated." => pub const fn address_validated(&self) -> bool { self.address_validated };
            "Returns the current `1-RTT` key phase bit." => pub const fn key_phase(&self) -> bool { self.key_phase };
            "Returns the number of `1-RTT` key-phase flips observed." => pub const fn key_updates(&self) -> u32 { self.key_updates };
            "Returns the active [`ZeroRttPolicy`]." => pub const fn zero_rtt_policy(&self) -> ZeroRttPolicy { self.zero_rtt_policy };
            "Returns the number of completed connection migrations." => pub const fn migrations_completed(&self) -> u32 { self.migrations_completed };
            "Returns `true` if the connection has been closed." => pub const fn is_closed(&self) -> bool { self.closed };
            "Returns remaining bytes transmittable before address validation (`u64::MAX` once validated)." => pub const fn remaining_amplification_budget(&self) -> u64 { if self.address_validated { u64::MAX } else { self.bytes_received_before_validation.saturating_mul(ANTI_AMPLIFICATION_FACTOR).saturating_sub(self.bytes_sent_before_validation) } };
            "Checks whether `len` bytes can be sent under the RFC 9000 §8.1 3x anti-amplification rule." => pub const fn can_send_bytes(&self, len: usize) -> bool { (len as u64) <= self.remaining_amplification_budget() };
            "Internal closed check." => const fn ensure_open(&self) -> Result<(), H3Error> { if self.closed { Err(H3Error::ConnectionClosed) } else { Ok(()) } };
        }
        pub_getters! {
            "Checks whether an HTTP method is allowed at a specific [`EncryptionLevel`]." => pub fn check_method_allowed_at_level(&self, level: EncryptionLevel, method: &[u8]) -> Result<(), H3Error> { match level { EncryptionLevel::OneRtt => Ok(()), EncryptionLevel::ZeroRtt => match self.zero_rtt_policy { ZeroRttPolicy::AllowAll => Ok(()), ZeroRttPolicy::Disabled => Err(H3Error::ZeroRttReplayRejected), ZeroRttPolicy::RejectNonIdempotent => if is_safe_zero_rtt_method(method) { Ok(()) } else { Err(H3Error::ZeroRttReplayRejected) } }, EncryptionLevel::Initial | EncryptionLevel::Handshake => Err(H3Error::InvalidEncryptionState) } };
            "Checks whether an HTTP method is allowed at the current encryption level." => pub fn check_method_allowed(&self, method: &[u8]) -> Result<(), H3Error> { self.check_method_allowed_at_level(self.app_data_level().unwrap_or(self.level), method) };
        }
        pub_getters! {
            "Records `len` bytes received from an unvalidated peer to credit the 3x anti-amplification budget." => pub fn record_received_bytes(&mut self, len: usize) { if !self.address_validated { self.bytes_received_before_validation = self.bytes_received_before_validation.saturating_add(len as u64); } };
            "Marks the peer address as validated." => pub fn validate_address(&mut self) { self.address_validated = true; };
            "Records a `PATH_CHALLENGE` sent during RFC 9000 §9 connection migration, resetting per-path anti-amplification state." => pub fn on_path_challenge(&mut self) -> Result<(), H3Error> { self.ensure_open()?; bail_if!(self.level != EncryptionLevel::OneRtt, H3Error::InvalidEncryptionState); (self.address_validated, self.bytes_received_before_validation, self.bytes_sent_before_validation) = (false, 0, 0); self.path_challenges_pending = self.path_challenges_pending.saturating_add(1); Ok(()) };
            "Marks the connection closed after receiving a `CONNECTION_CLOSE` frame." => pub fn on_connection_close(&mut self, _frame: &ConnectionCloseFrame<'_>) { self.closed = true; };
            "Marks the connection closed after detecting a verified Stateless Reset." => pub fn on_stateless_reset(&mut self) { self.closed = true; };
            "Processes an incoming client `Initial` packet datagram, enforcing RFC 9000 §14.1 (`>= 1200` bytes)." => pub fn on_client_initial(&mut self, datagram_len: usize, header: &QuicPacketHeader<'_>) -> Result<(), H3Error> { self.on_client_initial_with_verified_token(datagram_len, header, false) };
            "Accepts an incoming `0-RTT` early-data packet during `Initial`, `ZeroRtt`, or pre-confirmation `Handshake` per RFC 9001 §4.6." => pub fn on_zero_rtt_packet(&mut self, header: &QuicPacketHeader<'_>) -> Result<(), H3Error> { self.ensure_open()?; bail_if!(!matches!(header, QuicPacketHeader::ZeroRtt { .. }) || self.level == EncryptionLevel::OneRtt, H3Error::InvalidEncryptionState); bail_if!(self.zero_rtt_policy == ZeroRttPolicy::Disabled, H3Error::ZeroRttReplayRejected); self.zero_rtt_accepted = true; if self.level == EncryptionLevel::Initial { self.level = EncryptionLevel::ZeroRtt; } Ok(()) };
            "Advances the lifecycle into [`EncryptionLevel::Handshake`] upon TLS 1.3 ALPN negotiation (`b\"h3\"`)." => pub fn on_handshake_alpn(&mut self, alpn: &[u8]) -> Result<(), H3Error> { self.ensure_open()?; bail_if!(alpn != ALPN_H3, H3Error::InvalidAlpn); bail_if!(self.level == EncryptionLevel::OneRtt, H3Error::InvalidEncryptionState); (self.alpn_h3_negotiated, self.level) = (true, EncryptionLevel::Handshake); Ok(()) };
            "Processes an authenticated client `Handshake` packet, validating the peer address per RFC 9000 §8.1." => pub fn on_client_handshake(&mut self, header: &QuicPacketHeader<'_>) -> Result<(), H3Error> { self.ensure_open()?; bail_if!(!matches!(header, QuicPacketHeader::Handshake { .. }) || !self.alpn_h3_negotiated || self.level != EncryptionLevel::Handshake, H3Error::InvalidEncryptionState); self.address_validated = true; Ok(()) };
            "Confirms the TLS 1.3 handshake and transitions from [`EncryptionLevel::Handshake`] to [`EncryptionLevel::OneRtt`]." => pub fn confirm_handshake(&mut self) -> Result<(), H3Error> { self.ensure_open()?; bail_if!(!self.alpn_h3_negotiated || self.level != EncryptionLevel::Handshake, H3Error::InvalidEncryptionState); (self.handshake_confirmed, self.address_validated, self.level) = (true, true, EncryptionLevel::OneRtt); Ok(()) };
            "Completes a pending `PATH_RESPONSE` and increments the connection migration counter." => pub fn on_path_response_migrated(&mut self) -> Result<(), H3Error> { self.ensure_open()?; bail_if!(self.level != EncryptionLevel::OneRtt || self.path_challenges_pending == 0, H3Error::InvalidEncryptionState); (self.path_challenges_pending, self.migrations_completed) = (self.path_challenges_pending - 1, self.migrations_completed.saturating_add(1)); if self.path_challenges_pending == 0 { self.address_validated = true; } Ok(()) };
        }
        /// Processes an incoming client `Initial` packet datagram with an explicit token verification result.
        pub fn on_client_initial_with_verified_token(&mut self, datagram_len: usize, header: &QuicPacketHeader<'_>, token_verified: bool) -> Result<(), H3Error> {
            self.ensure_open()?; let QuicPacketHeader::Initial { token, .. } = header else { return Err(H3Error::InvalidEncryptionState) };
            bail_if!(datagram_len < MIN_INITIAL_DATAGRAM_LEN, H3Error::InitialDatagramTooSmall);
            if !self.address_validated { self.bytes_received_before_validation = self.bytes_received_before_validation.saturating_add(datagram_len as u64); if token_verified && !token.is_empty() { self.address_validated = true; } } Ok(())
        }
        /// Accounts for `len` bytes sent to the peer, rejecting sends beyond the 3x budget before address validation.
        pub fn record_sent_bytes(&mut self, len: usize) -> Result<(), H3Error> {
            self.ensure_open()?;
            if !self.address_validated { let next = self.bytes_sent_before_validation.saturating_add(len as u64); bail_if!(next > self.bytes_received_before_validation.saturating_mul(ANTI_AMPLIFICATION_FACTOR), H3Error::AntiAmplificationLimit); self.bytes_sent_before_validation = next; } Ok(())
        }
        /// Processes a `1-RTT` Short Header packet with its decoded packet number per RFC 9001 §6.1, returning `Ok(true)` if the key phase flipped.
        pub fn on_short_header_with_pn(&mut self, header: &QuicPacketHeader<'_>, packet_number: u64) -> Result<bool, H3Error> {
            self.ensure_open()?; let QuicPacketHeader::ShortOneRtt { key_phase, .. } = *header else { return Err(H3Error::InvalidEncryptionState) };
            bail_if!(self.level != EncryptionLevel::OneRtt, H3Error::InvalidEncryptionState);
            let (cur, next) = (usize::from(self.key_phase), usize::from(key_phase));
            let flipped = key_phase != self.key_phase && self.highest_pn_by_phase[cur].is_none_or(|hi| packet_number > hi);
            self.highest_pn_by_phase[next] = Some(self.highest_pn_by_phase[next].map_or(packet_number, |hi| hi.max(packet_number)));
            if flipped { (self.key_phase, self.key_updates) = (key_phase, self.key_updates.saturating_add(1)); } Ok(flipped)
        }
        /// Processes a `1-RTT` Short Header packet in monotonic order, returning `Ok(true)` if the key phase bit flipped.
        pub fn on_short_header(&mut self, header: &QuicPacketHeader<'_>) -> Result<bool, H3Error> { let next_pn = self.highest_pn_by_phase[usize::from(self.key_phase)].map_or(0, |hi| hi.saturating_add(1)); self.on_short_header_with_pn(header, next_pn) }
    }
}
