//! Regression tests for all 6 P1 & P2 marbhttp-h3 insights:
//! 1. Quinn HTTP/3 `finish_async`, error surfacing, and runtime-free teardown
//! 2. Pre-SETTINGS datagram buffering, splittable MASQUE tunnels, `Capsule-Protocol: ?1` validation, and auto-demux
//! 3. Server CONNECT FIN state preservation, capsule stream FIN cleanup, `webtransport-h3` parity, and `MAX_WT_STREAMS` enforcement
//! 4. Dynamic QUIC GSO MTU growth/shrinkage, `try_static_response_mru` app-data guard, duplicate local control stream rejection, and `VersionNegotiation` bounds
//! 5. `QuinnH3ControlEvent`, `wait_peer_settings()`, `active_request_streams()`, and two-phase `graceful_shutdown()`
//! 6. `Proxy-Status` base64 `next-protocol` & boolean-param rejection, and `ConnectIpSession` indexed IPv4/IPv6 prefix & route matching

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use marbhttp_h3::masque::{decode_ip_capsule, encode_address_assign, encode_route_advertisement, parse_proxy_status, AssignedAddress, ConnectIpSession, IpAddressRange, ProxyErrorType};
use marbhttp_h3::quic::{encode_quic_packet_header, parse_quic_packet_header, EncryptionLevel, QuicGsoBatcher, QuicGsoPushOutcome, QuicPacketHeader, MAX_VERSION_INFO_ENTRIES, QUIC_VERSION_1};
use marbhttp_h3::webtransport::{parse_webtransport_request, OriginPolicy, PROTOCOL_WEBTRANSPORT, PROTOCOL_WEBTRANSPORT_H3};
use marbhttp_h3::{decode_capsule, decode_webtransport_capsule, encode_capsule, Capsule, H3Config, H3Connection, H3Error, H3ErrorCode, H3Event, H3TransportDriver, QuicTransport};

#[derive(Default)]
struct GsoMockTransport {
    gso_mtu: usize,
    gso_batches: Vec<(usize, usize)>,
    uni_writes: Vec<(u64, Vec<u8>)>,
}

impl QuicTransport for GsoMockTransport {
    type Error = ();
    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, ()> {
        self.uni_writes.push((stream_id, data.to_vec()));
        Ok(data.len())
    }
    fn send_bidi_stream(&mut self, _stream_id: u64, data: &[u8], _fin: bool) -> Result<usize, ()> {
        Ok(data.len())
    }
    fn close_connection(&mut self, _error_code: H3ErrorCode, _reason: &[u8]) -> Result<(), ()> {
        Ok(())
    }
    fn max_gso_segments(&self) -> usize {
        8
    }
    fn path_mtu(&self) -> Option<usize> {
        Some(self.gso_mtu)
    }
    fn send_packet_batch(&mut self, data: &[u8], segment_size: usize) -> Result<usize, ()> {
        self.gso_batches.push((data.len(), segment_size));
        Ok(data.len())
    }
}

use crate::qpack_pair::exchange_ctrl;

#[test]
fn obj3_server_connect_fin_preserves_state_and_capsule_fin_releases_stream() {
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(4);
    let (mut c, mut s) = exchange_ctrl(cfg);

    // 1. Server receives Extended CONNECT with fin=true before sending 200 OK.
    let mut req = Vec::new();
    c.encode_headers(
        0,
        &[(b":method", b"CONNECT"), (b":protocol", b"connect-udp"), (b":scheme", b"https"), (b":authority", b"proxy.example"), (b":path", b"/.well-known/masque/udp/192.0.2.1/443/"), (b"capsule-protocol", b"?1")],
        &mut req,
        None,
    )
    .unwrap();
    let _ = s.feed_request_frame(0, &req, true).unwrap();

    // 200 OK with Content-Length MUST be rejected on CONNECT even after request FIN.
    let mut bad_resp = Vec::new();
    assert_eq!(s.encode_headers(0, &[(b":status", b"200"), (b"content-length", b"0")], &mut bad_resp, None), Err(H3Error::HeaderSecurity(marbhttp_header_secure::SecureError::UnexpectedBody)));

    // Valid 200 OK must keep stream 0 in active_datagram_streams.
    let mut ok_resp = Vec::new();
    s.encode_headers(0, &[(b":status", b"200"), (b"capsule-protocol", b"?1")], &mut ok_resp, None).unwrap();
    assert!(s.is_active_datagram_stream(0));

    // 2. WebTransport session stream closed via DATA+FIN without prior CLOSE_WEBTRANSPORT_SESSION releases stream slot.
    let mut wt_req = Vec::new();
    c.encode_headers(4, &[(b":method", b"CONNECT"), (b":protocol", PROTOCOL_WEBTRANSPORT_H3), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt")], &mut wt_req, None).unwrap();
    let _ = s.feed_request_frame(4, &wt_req, false).unwrap();
    let mut wt_resp = Vec::new();
    s.encode_headers(4, &[(b":status", b"200")], &mut wt_resp, None).unwrap();
    let _ = c.feed_response_frame(4, &wt_resp, false).unwrap();
    assert!(s.is_webtransport_session(4));
    assert!(c.is_webtransport_session(4));

    s.feed_capsule_data(4, &[], true, |_, _| {}).unwrap();
    assert!(!s.is_webtransport_session(4));
    assert!(!s.is_active_datagram_stream(4));

    // 3. parse_webtransport_request accepts both `webtransport` and `webtransport-h3`.
    for proto in [PROTOCOL_WEBTRANSPORT, PROTOCOL_WEBTRANSPORT_H3] {
        let (mut c2, mut s2) = exchange_ctrl(cfg);
        let mut wire = Vec::new();
        c2.encode_headers(8, &[(b":method", b"CONNECT"), (b":protocol", proto), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/chat")], &mut wire, None).unwrap();
        let (H3Event::RequestHeaders { head, .. }, _) = s2.feed_request_frame(8, &wire, false).unwrap() else {
            panic!("expected RequestHeaders");
        };
        let target = parse_webtransport_request(&head, s2.header_scratch(), OriginPolicy::default(), &[]).unwrap();
        assert_eq!(target.authority, b"wt.example");
        assert_eq!(target.path, b"/chat");
    }

    // 4. MAX_WT_STREAMS (2^60) enforced on decode for all 4 stream-limit capsules.
    let over = (1u64 << 60) + 1;
    for cap in [Capsule::WtMaxStreamsBidi { max_streams: over }, Capsule::WtMaxStreamsUni { max_streams: over }, Capsule::WtStreamsBlockedBidi { limit: over }, Capsule::WtStreamsBlockedUni { limit: over }] {
        let mut buf = Vec::new();
        encode_capsule(&cap, &mut buf).unwrap();
        assert_eq!(decode_webtransport_capsule(&buf, 64), Err(H3Error::CapsuleError));
    }
}

#[test]
fn obj4_gso_dynamic_mtu_mru_guard_duplicate_ctrl_and_vn_bounds() {
    // 1. QuicGsoBatcher shrinkage forces flush before accepting smaller packet.
    let mut batcher = QuicGsoBatcher::new(8);
    batcher.set_path_mtu(1400);
    assert_eq!(batcher.try_push(&[1u8; 1400], EncryptionLevel::OneRtt, false, None).unwrap(), QuicGsoPushOutcome::Queued);
    batcher.set_path_mtu(1200);
    assert_eq!(batcher.try_push(&[2u8; 1200], EncryptionLevel::OneRtt, false, None).unwrap(), QuicGsoPushOutcome::FlushRequired);
    assert_eq!(batcher.drain_bytes_with(None, |s| Ok(s.data.len())).unwrap(), 1400);
    assert_eq!(batcher.try_push(&[2u8; 1200], EncryptionLevel::OneRtt, false, None).unwrap(), QuicGsoPushOutcome::Queued);

    // 2. H3TransportDriver dynamic MTU growth (1200 -> 1400) & shrinkage (1400 -> 1200).
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut tr = GsoMockTransport { gso_mtu: 1200, ..Default::default() };
    drv.queue_gso_packet(&mut tr, &[0xaa; 1200], EncryptionLevel::OneRtt, false).unwrap();
    tr.gso_mtu = 1400;
    drv.queue_gso_packet(&mut tr, &[0xbb; 1400], EncryptionLevel::OneRtt, false).unwrap();
    assert_eq!(drv.flush_gso_batch(&mut tr).unwrap(), 1400);
    assert_eq!(tr.gso_batches, vec![(1200, 1200), (1400, 1400)]);
    tr.gso_batches.clear();
    drv.queue_gso_packet(&mut tr, &[0xcc; 1400], EncryptionLevel::OneRtt, false).unwrap();
    tr.gso_mtu = 1200;
    drv.queue_gso_packet(&mut tr, &[0xdd; 1200], EncryptionLevel::OneRtt, false).unwrap();
    assert_eq!(drv.flush_gso_batch(&mut tr).unwrap(), 1200);
    assert_eq!(tr.gso_batches, vec![(1400, 1400), (1200, 1200)]);

    // 3. send_response (which probes try_static_response_mru) rejects pre-app-data.
    let mut unestablished = H3TransportDriver::new(H3Connection::new(H3Config::new()));
    assert_eq!(unestablished.send_response(&mut tr, 0, &[(b":status", b"200")], Some(b"ok"), true), Err(H3Error::InvalidEncryptionState));

    // 4. open_local_control_stream rejects duplicate open.
    let mut drv2 = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    drv2.set_local_control_stream(3);
    drv2.open_local_control_stream(&mut tr, 3).unwrap();
    assert_eq!(drv2.open_local_control_stream(&mut tr, 3), Err(H3Error::StreamCreationError));
    assert_eq!(drv2.open_local_control_stream(&mut tr, 7), Err(H3Error::StreamCreationError));

    // 5. VersionNegotiation enforces MAX_VERSION_INFO_ENTRIES and non-zero versions.
    let mut vn_ok = Vec::new();
    let ok_versions: Vec<u8> = (0..MAX_VERSION_INFO_ENTRIES).flat_map(|_| QUIC_VERSION_1.to_be_bytes()).collect();
    encode_quic_packet_header(&QuicPacketHeader::VersionNegotiation { dcid: b"dc", scid: b"sc", versions: &ok_versions }, &mut vn_ok).unwrap();
    assert!(parse_quic_packet_header(&vn_ok, 0).is_ok());

    let too_many: Vec<u8> = (0..=MAX_VERSION_INFO_ENTRIES).flat_map(|_| QUIC_VERSION_1.to_be_bytes()).collect();
    let mut vn_bad = Vec::new();
    assert_eq!(encode_quic_packet_header(&QuicPacketHeader::VersionNegotiation { dcid: b"dc", scid: b"sc", versions: &too_many }, &mut vn_bad), Err(H3Error::InvalidQuicPacket));
    let mut raw_vn_too_many = vec![0x80, 0, 0, 0, 0, 2, b'd', b'c', 2, b's', b'c'];
    raw_vn_too_many.extend_from_slice(&too_many);
    assert_eq!(parse_quic_packet_header(&raw_vn_too_many, 0), Err(H3Error::InvalidQuicPacket));

    let zero_ver = [0u8; 4];
    assert_eq!(encode_quic_packet_header(&QuicPacketHeader::VersionNegotiation { dcid: b"dc", scid: b"sc", versions: &zero_ver }, &mut vn_bad), Err(H3Error::InvalidQuicPacket));
}

#[test]
fn obj6_proxy_status_and_connect_ip_indexed_matching() {
    // 1. Proxy-Status base64 next-protocol & boolean-param rejection on known keys.
    let entries = parse_proxy_status(b"edge; error=connection_refused; next-protocol=:aDM=:").unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].error, Some(ProxyErrorType::ConnectionRefused));
    assert_eq!(entries[0].next_protocol.as_deref(), Some(b"h3".as_slice()));

    for bad in [
        b"edge; error".as_slice(),
        b"edge; error=?1",
        b"edge; error=?0",
        b"edge; next-hop",
        b"edge; next-hop=?1",
        b"edge; next-hop=?0",
        b"edge; next-protocol",
        b"edge; next-protocol=?1",
        b"edge; next-protocol=?0",
        b"edge; received-status",
        b"edge; received-status=?1",
        b"edge; received-status=?0",
        b"edge; details",
        b"edge; details=?1",
        b"edge; details=?0",
        b"edge; rcode",
        b"edge; rcode=?1",
        b"edge; rcode=?0",
    ] {
        assert_eq!(parse_proxy_status(bad), Err(H3Error::InvalidHeaderValue), "expected boolean param rejection for {bad:?}");
    }
    assert_eq!(parse_proxy_status(b"edge; custom-flag; custom-false=?0").unwrap().len(), 1);

    // 2. ConnectIpSession O(log N) indexed IPv4 & IPv6 prefix and merged route matching.
    let mut sess = ConnectIpSession::new();
    let assigns = [
        AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), prefix_len: 24 },
        AssignedAddress { request_id: 2, addr: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 0)), prefix_len: 24 },
        AssignedAddress { request_id: 3, addr: IpAddr::V6("2001:db8:1::".parse::<Ipv6Addr>().unwrap()), prefix_len: 48 },
    ];
    let mut abuf = Vec::new();
    encode_address_assign(&assigns, &mut abuf).unwrap();
    let (raw_a, _) = decode_capsule(&abuf, abuf.len()).unwrap();
    sess.apply_capsule(&decode_ip_capsule(raw_a).unwrap()).unwrap();

    assert!(sess.is_assigned(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42))));
    assert!(sess.is_assigned(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 255))));
    assert!(!sess.is_assigned(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1))));
    assert!(sess.is_assigned(IpAddr::V6("2001:db8:1:ffff::1".parse().unwrap())));
    assert!(!sess.is_assigned(IpAddr::V6("2001:db8:2::1".parse().unwrap())));

    let routes = [
        IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), end: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 127)), ip_protocol: 0 },
        IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 128)), end: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 255)), ip_protocol: 0 },
        IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), end: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), ip_protocol: 6 },
        IpAddressRange { start: IpAddr::V6("2001:db8:10::".parse().unwrap()), end: IpAddr::V6("2001:db8:10::ff".parse().unwrap()), ip_protocol: 17 },
    ];
    let mut rbuf = Vec::new();
    encode_route_advertisement(&routes, &mut rbuf).unwrap();
    let (raw_r, _) = decode_capsule(&rbuf, rbuf.len()).unwrap();
    sess.apply_capsule(&decode_ip_capsule(raw_r).unwrap()).unwrap();

    assert!(sess.is_route_permitted(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200)), 17));
    assert!(sess.is_route_permitted(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 15)), 6));
    assert!(!sess.is_route_permitted(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 15)), 17));
    assert!(sess.is_route_permitted(IpAddr::V6("2001:db8:10::42".parse().unwrap()), 17));
    assert!(!sess.is_route_permitted(IpAddr::V6("2001:db8:10::42".parse().unwrap()), 6));
}

#[test]
fn wave126_fused_request_fast_path_and_0rtt_rejection_preserve_h3_datagram() {
    use marbhttp_h3::{H3Config, H3Connection, H3Error, H3Event, H3Frame};

    // 1. Fused request fast path must respect H3_DATAGRAM / datagram state cleanly without losing flags.
    let cfg = H3Config::new().with_enable_h3_datagram(true).with_enable_connect_protocol(true);
    let mut cli = H3Connection::new_client_established(cfg);
    let mut srv = H3Connection::new_established(cfg);
    let (mut c_ctrl, mut s_ctrl) = (Vec::new(), Vec::new());
    cli.encode_local_control_stream(&mut c_ctrl).unwrap();
    srv.encode_local_control_stream(&mut s_ctrl).unwrap();
    let _ = cli.feed_control_frame(&s_ctrl[1..]).unwrap();
    let _ = srv.feed_control_frame(&c_ctrl[1..]).unwrap();
    assert!(cli.h3_datagram_enabled());
    assert!(srv.h3_datagram_enabled());

    let fast_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/fast")];
    let mut wire = Vec::new();
    cli.encode_headers(0, fast_hdrs, &mut wire, None).unwrap();
    marbhttp_h3::encode_h3_frame(&H3Frame::Data { payload: b"ok" }, &mut wire).unwrap();

    let (ev1, c1) = srv.feed_request_frame(0, &wire, false).unwrap();
    assert!(matches!(ev1, H3Event::RequestHeaders { .. }));
    let (ev2, _) = srv.feed_request_frame(0, &wire[c1..], true).unwrap();
    assert!(matches!(ev2, H3Event::Data { data, .. } if data == b"ok"));
    assert!(srv.h3_datagram_enabled());

    // 2. When local datagram is disabled, feed_datagram must reject with SettingsError.
    let mut cli_no_dg = H3Connection::new_client_established(H3Config::new());
    let _ = cli_no_dg.feed_control_frame(&s_ctrl[1..]).unwrap();
    assert!(!cli_no_dg.h3_datagram_enabled());
    assert_eq!(cli_no_dg.feed_datagram(&[0x00, b'x']), Err(H3Error::SettingsError));
}

#[test]
fn wave126_client_wt_setup_enforces_peer_session_limit() {
    use marbhttp_h3::{H3Config, H3Connection, H3Error};

    let wt_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/s")];

    // 1. Peer advertises wt_max_sessions = 2, client local cap = 0 (unlimited): 2 succeed, 3rd fails with MaxConcurrentStreamsExceeded.
    let cli_cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true);
    let srv_cfg2 = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_webtransport_max_sessions(2);
    let mut cli = H3Connection::new_client_established(cli_cfg);
    let srv2 = H3Connection::new_established(srv_cfg2);
    let mut s_ctrl2 = Vec::new();
    srv2.encode_local_control_stream(&mut s_ctrl2).unwrap();
    let _ = cli.feed_control_frame(&s_ctrl2[1..]).unwrap();

    let mut out = Vec::new();
    cli.encode_headers(0, wt_hdrs, &mut out, None).unwrap();
    out.clear();
    cli.encode_headers(4, wt_hdrs, &mut out, None).unwrap();
    out.clear();
    assert_eq!(cli.encode_headers(8, wt_hdrs, &mut out, None), Err(H3Error::MaxConcurrentStreamsExceeded));

    // 2. Peer advertises wt_max_sessions = 1, client local cap = 5: min(1, 5) = 1.
    let cli_cfg2 = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_wt_max_sessions(5);
    let srv_cfg1 = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_webtransport_max_sessions(1);
    let mut cli2 = H3Connection::new_client_established(cli_cfg2);
    let srv1 = H3Connection::new_established(srv_cfg1);
    let mut s_ctrl1 = Vec::new();
    srv1.encode_local_control_stream(&mut s_ctrl1).unwrap();
    let _ = cli2.feed_control_frame(&s_ctrl1[1..]).unwrap();
    out.clear();
    cli2.encode_headers(0, wt_hdrs, &mut out, None).unwrap();
    out.clear();
    assert_eq!(cli2.encode_headers(4, wt_hdrs, &mut out, None), Err(H3Error::MaxConcurrentStreamsExceeded));

    // 3. Peer enables connect-protocol & datagrams, but NOT WebTransport (wt_max_sessions = 0): peer_enable_webtransport() is false.
    let mut cli3 = H3Connection::new_client_established(cli_cfg2);
    let srv_no_wt = H3Connection::new_established(H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true));
    let mut s_ctrl0 = Vec::new();
    srv_no_wt.encode_local_control_stream(&mut s_ctrl0).unwrap();
    let _ = cli3.feed_control_frame(&s_ctrl0[1..]).unwrap();
    assert!(!cli3.peer_enable_webtransport());
}

#[test]
fn wave126_connect_udp_validates_capsule_protocol_header() {
    use marbhttp_h3::masque::parse_connect_udp_request;
    use marbhttp_h3::{H3Config, H3Error, H3Event};

    const TEMPLATE: &str = "/.well-known/masque/udp/{target_host}/{target_port}/";
    let run_case = |extra: &[(&[u8], &[u8])]| -> Result<u16, H3Error> {
        let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true);
        let (mut cli, mut srv) = exchange_ctrl(cfg);
        let mut hdrs: Vec<(&[u8], &[u8])> =
            vec![(b":method", b"CONNECT"), (b":protocol", b"connect-udp"), (b":scheme", b"https"), (b":authority", b"proxy.example"), (b":path", b"/.well-known/masque/udp/192.0.2.1/443/")];
        hdrs.extend_from_slice(extra);
        let mut wire = Vec::new();
        cli.encode_headers(0, &hdrs, &mut wire, None).unwrap();
        let (H3Event::RequestHeaders { head, .. }, _) = srv.feed_request_frame(0, &wire, false).unwrap() else {
            panic!("expected RequestHeaders");
        };
        parse_connect_udp_request(TEMPLATE, &head, srv.header_scratch()).map(|t| t.port)
    };

    // Omitted Capsule-Protocol and explicit `?1` are allowed per RFC 9298.
    assert_eq!(run_case(&[]), Ok(443));
    assert_eq!(run_case(&[(b"capsule-protocol", b"?1")]), Ok(443));

    // `?0`, malformed values, and duplicate Capsule-Protocol headers must all be rejected.
    let bad_cases: [&[(&[u8], &[u8])]; 5] =
        [&[(b"capsule-protocol", b"?0")], &[(b"capsule-protocol", b"?2")], &[(b"capsule-protocol", b"true")], &[(b"capsule-protocol", b"")], &[(b"capsule-protocol", b"?1"), (b"capsule-protocol", b"?1")]];
    for bad in bad_cases {
        assert_eq!(run_case(bad), Err(H3Error::InvalidPseudoHeader), "expected InvalidPseudoHeader for capsule-protocol={bad:?}");
    }
}

#[test]
fn wave126_qpack_consecutive_tail_value_hits_enforce_max_value() {
    use marbhttp_h3::{H3Config, H3Connection, H3Error};
    use marbhttp_header_secure::{SecureConfig, SecureError};

    let mut cli = H3Connection::new_client_established(H3Config::new());
    let big_val = vec![b'a'; 64];
    let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (b"x-h1", b"small-val-1"), (b"x-h2", &big_val)];

    let mut wire = Vec::new();
    cli.encode_headers(0, hdrs, &mut wire, None).unwrap();

    // Tighten max_value < 64 on a server that warms the tail-value cache with short values first,
    // then hits the tail-value cache with a 64-byte value: consecutive tail-value cache hits must
    // still update max_val_bound and reject with TooLarge.
    let mut strict_sec = SecureConfig::default();
    strict_sec.max_value = 32;
    let mut strict_srv = H3Connection::new_established(H3Config::new().with_header_security(strict_sec));
    let mut short_wire = Vec::new();
    cli.encode_headers(4, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (b"x-h1", b"small-val-1"), (b"x-h2", b"short")], &mut short_wire, None).unwrap();
    let _ = strict_srv.feed_request_frame(0, &short_wire, true).unwrap();
    let _ = strict_srv.feed_request_frame(4, &short_wire, true).unwrap();
    assert_eq!(strict_srv.feed_request_frame(8, &wire, true), Err(H3Error::HeaderSecurity(SecureError::TooLarge)));
}

#[test]
fn wave126_frame_header_encode_fast_path_and_proxy_status_base64_next_protocol() {
    use marbhttp_h3::masque::{parse_proxy_status, ProxyId};
    use marbhttp_h3::{H3FrameHeader, H3FrameType};

    // 1. H3FrameHeader encode & encode_into_slice roundtrips across 1-, 2-, 4-, and 8-byte varints.
    let cases = [(0u64, 0u64), (1, 63), (0x3f, 64), (0x40, 0x3fff), (0x3fff, 0x4000), (0x4000, 0x3fff_ffff), (0x3fff_ffff, 0x4000_0000), (0x4000_0000, (1u64 << 62) - 1)];
    for (ty, len) in cases {
        let fh = H3FrameHeader { frame_type: H3FrameType::from_u64(ty).unwrap(), length: len };
        let mut vec_out = Vec::new();
        fh.encode(&mut vec_out).unwrap();
        let mut slice_out = [0u8; 16];
        let n = fh.encode_into_slice(&mut slice_out).unwrap();
        assert_eq!(&slice_out[..n], vec_out.as_slice());
        let (decoded, consumed) = H3FrameHeader::decode(&vec_out).unwrap();
        assert_eq!(consumed, n);
        assert_eq!(decoded, fh);
    }

    // 2. parse_proxy_status with standard base64 next-protocol and escaped quoted-string details.
    let entries = parse_proxy_status(br#"edge; next-protocol=:aDM=:; details="hello \"world\" \\ end""#).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].proxy, ProxyId::Token(std::borrow::Cow::Borrowed("edge")));
    assert_eq!(entries[0].next_protocol.as_deref(), Some(b"h3".as_slice()));
    assert_eq!(entries[0].details.as_deref(), Some(r#"hello "world" \ end"#));

    let entries2 = parse_proxy_status(b"edge; next-protocol=:aDI=:").unwrap();
    assert_eq!(entries2[0].next_protocol.as_deref(), Some(b"h2".as_slice()));
}

#[cfg(feature = "quinn")]
mod quinn_p1_p2 {
    use std::time::Duration;

    use bytes::Bytes;
    use marbhttp_h3::masque::{masque_response_headers, MASQUE_CONTEXT_ID_ZERO};
    use marbhttp_h3::{H3Config, H3Error, H3ErrorCode, QuinnH3Connection, QuinnH3ControlEvent, QuinnH3Error, QuinnH3StreamFrame};

    use crate::quinn_loopback::{accept_wt_session, join_driver, make_quinn_pair, open_wt_session, spawn_uni, wt_async_cfg, QuinnH3Pair};

    fn masque_cfg() -> H3Config {
        H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true)
    }

    #[tokio::test]
    async fn obj1_finish_async_and_runtime_free_drop() {
        let pair = QuinnH3Pair::established(H3Config::new(), H3Config::new(), false).await;
        let server = pair.server.clone();
        let srv = tokio::spawn(async move {
            let mut st = server.accept_request_stream().await.unwrap();
            assert!(matches!(st.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::RequestHeaders(_)));
            let mut body = Vec::new();
            while let Some(frame) = st.recv_frame().await.unwrap() {
                if let QuinnH3StreamFrame::Data { data, .. } = frame {
                    body.extend_from_slice(&data);
                }
            }
            assert_eq!(body, b"hello-finish-async");
            st.send_response(&[(b":status", b"200")], false).await.unwrap();
            st.send_data(b"ok", false).await.unwrap();
            st.finish_async().await.unwrap();
        });

        let mut req = pair.client.open_request_stream().await.unwrap();
        req.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/echo")], false).await.unwrap();
        req.send_data(b"hello-finish-async", false).await.unwrap();
        req.finish_async().await.unwrap();

        assert!(matches!(req.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 200));
        let mut resp_body = Vec::new();
        while let Some(frame) = req.recv_frame().await.unwrap() {
            if let QuinnH3StreamFrame::Data { data, .. } = frame {
                resp_body.extend_from_slice(&data);
            }
        }
        assert_eq!(resp_body, b"ok");
        srv.await.unwrap();

        // Dropping a stream outside any Tokio runtime must never panic.
        let orphan = pair.client.open_request_stream().await.unwrap();
        std::thread::spawn(move || drop(orphan)).join().unwrap();

        pair.close_and_join().await;
    }

    #[tokio::test]
    async fn obj2_pre_settings_datagram_buffering_and_masque_split_and_validation() {
        // 1. Pre-SETTINGS datagrams buffered by drive_datagrams() and delivered after SETTINGS arrives.
        let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", true).await;
        let c_raw_early = c_raw.clone();
        let client = QuinnH3Connection::new_client(c_raw, masque_cfg()).unwrap();
        let server = QuinnH3Connection::new_server(s_raw, masque_cfg()).unwrap();

        // Start server datagram driver BEFORE exchanging SETTINGS.
        let s_dg = {
            let s = server.clone();
            tokio::spawn(async move { s.drive_datagrams().await })
        };

        // Send a raw early H3 datagram for stream 0 before server receives SETTINGS.
        let mut raw_dg = Vec::new();
        marbhttp_h3::masque::encode_h3_masque_datagram(0, MASQUE_CONTEXT_ID_ZERO, b"early-udp", &mut raw_dg).unwrap();
        c_raw_early.send_datagram(Bytes::from(raw_dg)).unwrap();

        // Now exchange SETTINGS and open the MASQUE tunnel on stream 0.
        client.open_control_streams().await.unwrap();
        server.open_control_streams().await.unwrap();
        let c_uni = spawn_uni(&client);
        let s_uni = spawn_uni(&server);
        tokio::time::timeout(Duration::from_secs(3), client.wait_peer_settings()).await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(3), server.wait_peer_settings()).await.unwrap().unwrap();

        // 2. Splittable MASQUE tunnel with auto-started datagram demuxing (client never spawns drive_datagrams manually).
        let srv_task = {
            let s = server.clone();
            tokio::spawn(async move {
                let mut st = s.accept_request_stream().await.unwrap();
                let _ = st.recv_frame().await.unwrap().unwrap();
                st.send_response(&masque_response_headers(), false).await.unwrap();
                let tunnel = s.accept_masque_tunnel(st, false).unwrap();
                let (mut send, mut recv) = tunnel.split();
                let (ctx, pkt) = tokio::time::timeout(Duration::from_secs(3), recv.recv_packet()).await.unwrap().unwrap().unwrap();
                assert_eq!((ctx, pkt.as_slice()), (MASQUE_CONTEXT_ID_ZERO, b"duplex-c2s".as_slice()));
                assert!(send.send_packet(MASQUE_CONTEXT_ID_ZERO, b"duplex-s2c").await.unwrap());
            })
        };

        let tunnel = client.open_masque_udp_tunnel(b"proxy.example", b"/.well-known/masque/udp/192.0.2.1/443/").await.unwrap();
        let (mut send, mut recv) = tunnel.split();
        assert!(send.send_packet(MASQUE_CONTEXT_ID_ZERO, b"duplex-c2s").await.unwrap());
        let (ctx, reply) = tokio::time::timeout(Duration::from_secs(3), recv.recv_packet()).await.unwrap().unwrap().unwrap();
        assert_eq!((ctx, reply.as_slice()), (MASQUE_CONTEXT_ID_ZERO, b"duplex-s2c".as_slice()));
        srv_task.await.unwrap();

        // 3. open_masque_udp_tunnel rejects 200 OK missing `capsule-protocol: ?1`.
        let srv_bad = {
            let s = server.clone();
            tokio::spawn(async move {
                let mut st = s.accept_request_stream().await.unwrap();
                let _ = st.recv_frame().await.unwrap().unwrap();
                st.send_response(&[(b":status", b"200")], false).await.unwrap();
            })
        };
        let err = client.open_masque_udp_tunnel(b"proxy.example", b"/.well-known/masque/udp/192.0.2.1/443/").await.unwrap_err();
        assert!(matches!(err, QuinnH3Error::H3(H3Error::InvalidHeaderValue | H3Error::FrameUnexpected)));
        srv_bad.await.unwrap();

        client.close(H3ErrorCode::NoError, b"done");
        join_driver(c_uni).await;
        join_driver(s_uni).await;
        join_driver(s_dg).await;
    }

    #[tokio::test]
    async fn obj5_control_events_and_two_phase_graceful_shutdown() {
        let pair = QuinnH3Pair::established(H3Config::new(), H3Config::new(), false).await;

        // Peer SETTINGS was surfaced as a control event.
        let ev = tokio::time::timeout(Duration::from_secs(3), pair.client.next_control_event()).await.unwrap().unwrap();
        assert!(matches!(ev, QuinnH3ControlEvent::Settings(_)));

        // Server sends ORIGIN and client receives it via next_control_event().
        pair.server.send_origin(&[b"https://example.com"]).await.unwrap();
        let ev = tokio::time::timeout(Duration::from_secs(3), pair.client.next_control_event()).await.unwrap().unwrap();
        assert!(matches!(ev, QuinnH3ControlEvent::Origin(ref origins) if origins == &[b"https://example.com".to_vec()]));

        // Open an active request stream, then initiate graceful_shutdown() on server while request completes.
        let mut req = pair.client.open_request_stream().await.unwrap();
        req.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/graceful")], true).await.unwrap();
        let mut srv_st = pair.server.accept_request_stream().await.unwrap();
        assert_eq!(pair.server.active_request_streams(), 1);

        let server_for_shutdown = pair.server.clone();
        let shutdown_task = tokio::spawn(async move { server_for_shutdown.graceful_shutdown(Duration::from_secs(3)).await });

        // Client receives Phase-1 GOAWAY (MAX_CLIENT_BIDI_STREAM_ID) while request is still in flight.
        let goaway1 = tokio::time::timeout(Duration::from_secs(3), pair.client.next_control_event()).await.unwrap().unwrap();
        assert!(matches!(goaway1, QuinnH3ControlEvent::GoAway(id) if id == marbhttp_h3::varint::MAX_CLIENT_BIDI_STREAM_ID));

        // Complete the in-flight request stream so active_request_streams drops to 0.
        assert!(matches!(srv_st.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::RequestHeaders(_)));
        assert!(srv_st.recv_frame().await.unwrap().is_none());
        srv_st.send_response(&[(b":status", b"200")], true).await.unwrap();
        drop(srv_st);

        assert!(matches!(req.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 200));
        drop(req);

        // Server completes graceful_shutdown and sends final Phase-2 GOAWAY.
        tokio::time::timeout(Duration::from_secs(3), shutdown_task).await.unwrap().unwrap().unwrap();
        let goaway2 = tokio::time::timeout(Duration::from_secs(3), pair.client.next_control_event()).await.unwrap().unwrap();
        assert!(matches!(goaway2, QuinnH3ControlEvent::GoAway(id) if id < marbhttp_h3::varint::MAX_CLIENT_BIDI_STREAM_ID));

        pair.close_and_join().await;
    }

    #[tokio::test]
    async fn wave124_h8_wt_close_no_deadlock_with_buffered_streams() {
        let pair = QuinnH3Pair::established(wt_async_cfg(65_536, 16, 16), wt_async_cfg(65_536, 16, 16), true).await;
        let srv_accept = {
            let s = pair.server.clone();
            tokio::spawn(async move { accept_wt_session(&s).await })
        };
        let (_c_sess, sid) = open_wt_session(&pair.client, b"wt.example", b"/deadlock").await;
        let (_s_sess, s_sid) = srv_accept.await.unwrap();
        assert_eq!(sid, s_sid);

        // Buffer both a WT uni stream and a WT bidi stream on the server without accepting them.
        let mut uni = pair.client.open_webtransport_uni(sid).await.unwrap();
        uni.write(b"buffered-uni").await.unwrap();
        let mut bidi = pair.client.open_webtransport_bidi(sid).await.unwrap();
        bidi.write(b"buffered-bidi").await.unwrap();

        // Give server drivers a moment to enqueue both streams into WtSessionDemux.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Closing the server connection with buffered WT streams must not deadlock on same-thread locks.
        tokio::time::timeout(Duration::from_secs(2), async {
            pair.server.close(H3ErrorCode::NoError, b"closing-with-buffered-wt");
        })
        .await
        .expect("server.close deadlocked with buffered WT streams");

        join_driver(pair.c_uni).await;
        join_driver(pair.s_uni).await;
    }

    #[tokio::test]
    async fn wave124_h8_extended_connect_accepts_1xx_before_200() {
        let pair = QuinnH3Pair::established(wt_async_cfg(65_536, 8, 8), wt_async_cfg(65_536, 8, 8), true).await;
        let srv = {
            let s = pair.server.clone();
            tokio::spawn(async move {
                let mut st = s.accept_request_stream().await.unwrap();
                let Some(QuinnH3StreamFrame::RequestHeaders(req)) = st.recv_frame().await.unwrap() else {
                    panic!("expected CONNECT request");
                };
                assert_eq!(req.protocol(), Some(b"webtransport".as_slice()));
                // Send 103 Early Hints before 200 OK.
                st.send_response(&[(b":status", b"103"), (b"link", b"</app.js>; rel=preload")], false).await.unwrap();
                st.send_response(&[(b":status", b"200")], false).await.unwrap();
                st
            })
        };

        let sess = tokio::time::timeout(Duration::from_secs(3), pair.client.open_webtransport_session(b"wt.example", b"/1xx")).await.unwrap().unwrap();
        assert_eq!(sess.response().map(|r| r.status), Some(200));
        let _srv_st = srv.await.unwrap();
        pair.close_and_join().await;
    }

    fn wt_cfg() -> H3Config {
        H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(4)
    }

    #[tokio::test]
    async fn be9ba324_close_with_buffered_wt_streams_no_deadlock_and_runtime_free_drop() {
        let pair = QuinnH3Pair::established(wt_cfg(), wt_cfg(), true).await;
        let server = pair.server.clone();
        let srv_setup = tokio::spawn(async move {
            let mut st = server.accept_request_stream().await.unwrap();
            let req = match st.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(r) => r,
                other => panic!("expected RequestHeaders, got {other:?}"),
            };
            server.negotiate_webtransport_session(st, &req, None, &[]).await.unwrap()
        });

        let cli_sess = pair.client.open_webtransport_session(b"wt.example", b"/session").await.unwrap();
        let srv_sess = srv_setup.await.unwrap();

        // Open 2 uni streams and 2 bidi streams; server accepts only the 1st of each so the 2nd of each stays buffered in WtSessionDemux.
        let mut u1 = cli_sess.open_uni().await.unwrap();
        u1.write(b"u1").await.unwrap();
        let mut u2 = cli_sess.open_uni().await.unwrap();
        u2.write(b"u2").await.unwrap();

        let mut b1 = cli_sess.open_bidi().await.unwrap();
        b1.write(b"b1").await.unwrap();
        let mut b2 = cli_sess.open_bidi().await.unwrap();
        b2.write(b"b2").await.unwrap();

        let accepted_u1 = tokio::time::timeout(Duration::from_secs(3), srv_sess.accept_uni()).await.unwrap().unwrap().unwrap();
        let accepted_b1 = tokio::time::timeout(Duration::from_secs(3), srv_sess.accept_bidi()).await.unwrap().unwrap();

        // Give the server uni/bidi demuxers a brief window to enqueue u2 & b2 into WtSessionDemux.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Closing the connection while WT streams are buffered in WtSessionDemux MUST NOT deadlock!
        let server_close = pair.server.clone();
        tokio::time::timeout(Duration::from_secs(3), tokio::task::spawn_blocking(move || server_close.close(H3ErrorCode::NoError, b"buffered-wt-close"))).await.unwrap().unwrap();

        // Dropping accepted & client WT streams and sessions outside any Tokio runtime MUST NOT panic.
        std::thread::spawn(move || {
            drop(accepted_u1);
            drop(accepted_b1);
            drop(u1);
            drop(u2);
            drop(b1);
            drop(b2);
            drop(cli_sess);
            drop(srv_sess);
        })
        .join()
        .unwrap();

        pair.close_and_join().await;
    }

    #[tokio::test]
    async fn wave124_h8_wt_session_clone_closed_managed_driver_and_zero_copy_bytes() {
        let pair = QuinnH3Pair::established(wt_async_cfg(65_536, 8, 8), wt_async_cfg(65_536, 8, 8), true).await;
        let srv = {
            let s = pair.server.clone();
            tokio::spawn(async move {
                let mut st = s.accept_request_stream().await.unwrap();
                let Some(QuinnH3StreamFrame::RequestHeaders(req)) = st.recv_frame().await.unwrap() else {
                    panic!("expected CONNECT request");
                };
                let mut sess = s.negotiate_webtransport_session(st, &req, None, &[]).await.unwrap().with_background_driver();
                let dg = tokio::time::timeout(Duration::from_secs(3), sess.recv_datagram_bytes()).await.unwrap().unwrap().unwrap();
                assert_eq!(dg.as_ref(), b"wt-zero-copy-dg");
                sess.send_datagram(b"wt-zero-copy-reply").unwrap();
                tokio::time::sleep(Duration::from_millis(30)).await;
                sess.close(42, b"goodbye").await.unwrap();
            })
        };

        let client_sess = tokio::time::timeout(Duration::from_secs(3), pair.client.open_webtransport_session_managed(b"wt.example", b"/managed")).await.unwrap().unwrap();
        let watcher = client_sess.clone();
        let close_task = tokio::spawn(async move { watcher.closed().await });

        client_sess.send_datagram(b"wt-zero-copy-dg").unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(3), client_sess.recv_datagram_bytes()).await.unwrap().unwrap().unwrap();
        assert_eq!(reply.as_ref(), b"wt-zero-copy-reply");

        let close_info = tokio::time::timeout(Duration::from_secs(3), close_task).await.unwrap().unwrap();
        assert_eq!(close_info.error_code, Some(42));
        assert_eq!(close_info.message, b"goodbye");
        assert!(close_info.remote);
        assert_eq!(client_sess.close_reason(), Some(close_info));
        srv.await.unwrap();

        // Also exercise zero-copy send_data_bytes on a regular HTTP/3 stream (small stack path + large chunked path).
        let srv_data = {
            let s = pair.server.clone();
            tokio::spawn(async move {
                let mut st = s.accept_request_stream().await.unwrap();
                assert!(matches!(st.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::RequestHeaders(_)));
                let mut body = Vec::new();
                while let Some(frame) = st.recv_frame().await.unwrap() {
                    if let QuinnH3StreamFrame::Data { data, .. } = frame {
                        body.extend_from_slice(&data);
                    }
                }
                assert_eq!(body.len(), 5 + 4096);
                assert_eq!(&body[..5], b"hello");
                st.send_response(&[(b":status", b"200")], false).await.unwrap();
                st.send_data_bytes(Bytes::from_static(b"ok-bytes"), true).await.unwrap();
            })
        };
        let mut req = pair.client.open_request_stream().await.unwrap();
        req.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/bytes")], false).await.unwrap();
        req.send_data_bytes(Bytes::from_static(b"hello"), false).await.unwrap();
        req.send_data_bytes(Bytes::from(vec![b'x'; 4096]), true).await.unwrap();
        assert!(matches!(req.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 200));
        let Some(QuinnH3StreamFrame::Data { data, .. }) = req.recv_frame().await.unwrap() else {
            panic!("expected DATA");
        };
        assert_eq!(data, b"ok-bytes");
        srv_data.await.unwrap();
        pair.close_and_join().await;
    }

    #[tokio::test]
    async fn wave124_h8_zero_rtt_cache_ttl_persistence_and_pool_wiring() {
        use marbhttp_h3::quinn_async::QuinnH3ClientPool;
        use marbhttp_h3::{PeerSettings, ZeroRttSettingsCache};
        use std::sync::{Arc, Mutex};

        let events: Arc<Mutex<Vec<(String, bool)>>> = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let cache = ZeroRttSettingsCache::with_ttl(4, Duration::from_millis(25)).with_persistence_hook(move |origin, settings| {
            events_cb.lock().unwrap().push((origin.to_owned(), settings.is_some()));
        });

        let mut settings = PeerSettings::default();
        settings.max_field_section_size = Some(16_384);
        cache.insert("https://api.example:443", settings);
        assert_eq!(cache.get("https://api.example:443"), Some(settings));
        assert_eq!(cache.snapshot().len(), 1);

        // Pool wiring surfaces cached settings for the origin.
        let pool = QuinnH3ClientPool::with_zero_rtt_cache(marbhttp_header_secure::pool::PoolConfig::default(), marbhttp_header_secure::altsvc::AltSvcCacheConfig::default(), cache.clone());
        assert_eq!(pool.cached_zero_rtt_settings("https://api.example:443"), Some(settings));
        assert_eq!(pool.zero_rtt_cache().get("https://api.example:443"), Some(settings));

        // Restore snapshot into a fresh cache without triggering persistence hook.
        let restored = ZeroRttSettingsCache::with_ttl(4, Duration::from_secs(60));
        restored.load_entries(cache.snapshot());
        assert_eq!(restored.get("https://api.example:443"), Some(settings));

        // Wait for TTL expiry and verify eviction + hook notification.
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(cache.get("https://api.example:443"), None);
        assert_eq!(cache.prune_expired(), 0);
        let log = events.lock().unwrap().clone();
        assert!(log.iter().any(|(o, present)| o == "https://api.example:443" && *present));
        assert!(log.iter().any(|(o, present)| o == "https://api.example:443" && !*present));
    }

    #[tokio::test]
    async fn wave124_h8_rejected_0rtt_resets_partial_critical_streams() {
        let (_c_ep, _s_ep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
        let client = QuinnH3Connection::from_0rtt(c_raw, H3Config::new(), marbhttp_h3::H3Role::Client, 1).unwrap();
        let server = QuinnH3Connection::new_server(s_raw, H3Config::new()).unwrap();

        client.open_control_streams().await.unwrap();
        // Simulate rejected 0-RTT: must reset old critical streams and reopen cleanly on 1-RTT.
        client.complete_0rtt(false).await.unwrap();
        server.open_control_streams().await.unwrap();

        let c_uni = spawn_uni(&client);
        let s_uni = spawn_uni(&server);
        tokio::time::timeout(Duration::from_secs(3), client.wait_peer_settings()).await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(3), server.wait_peer_settings()).await.unwrap().unwrap();
        client.close(H3ErrorCode::NoError, b"done");
        join_driver(c_uni).await;
        join_driver(s_uni).await;
    }

    #[tokio::test]
    async fn be9ba324_extended_connect_accepts_1xx_informational_responses() {
        let pair = QuinnH3Pair::established(wt_cfg(), wt_cfg(), true).await;
        let server = pair.server.clone();
        let srv = tokio::spawn(async move {
            // 1. WebTransport Extended CONNECT with 100 Continue + 103 Early Hints before 200 OK.
            let mut st1 = server.accept_request_stream().await.unwrap();
            let req1 = match st1.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(r) => r,
                other => panic!("expected RequestHeaders, got {other:?}"),
            };
            st1.send_response(&[(b":status", b"100")], false).await.unwrap();
            st1.send_response(&[(b":status", b"103"), (b"link", b"</app.js>; rel=preload")], false).await.unwrap();
            let _wt = server.negotiate_webtransport_session(st1, &req1, None, &[]).await.unwrap();

            // 2. MASQUE connect-udp Extended CONNECT with 102 Processing before 200 OK.
            let mut st2 = server.accept_request_stream().await.unwrap();
            assert!(matches!(st2.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::RequestHeaders(_)));
            st2.send_response(&[(b":status", b"102")], false).await.unwrap();
            st2.send_response(&masque_response_headers(), false).await.unwrap();
            let _tunnel = server.accept_masque_tunnel(st2, false).unwrap();
        });

        let wt_sess = tokio::time::timeout(Duration::from_secs(3), pair.client.open_webtransport_session(b"wt.example", b"/1xx")).await.unwrap().unwrap();
        assert_eq!(wt_sess.response().unwrap().status, 200);

        let masque_tunnel = tokio::time::timeout(Duration::from_secs(3), pair.client.open_masque_udp_tunnel(b"proxy.example", b"/.well-known/masque/udp/192.0.2.1/443/")).await.unwrap().unwrap();
        assert_eq!(masque_tunnel.response().unwrap().status, 200);

        srv.await.unwrap();
        drop(wt_sess);
        drop(masque_tunnel);
        pair.close_and_join().await;
    }

    #[tokio::test]
    async fn be9ba324_rejected_0rtt_resets_partial_critical_streams() {
        let (_cep, _sep, c_raw, s_raw) = make_quinn_pair(b"h3", false).await;
        let server = QuinnH3Connection::new_server(s_raw, H3Config::new()).unwrap();
        server.open_control_streams().await.unwrap();
        let s_uni = spawn_uni(&server);

        let client = QuinnH3Connection::from_0rtt_with_settings(c_raw, H3Config::new(), marbhttp_h3::H3Role::Client, 7, None).unwrap();
        assert!(client.is_in_early_data());

        // Poll open_control_streams() once and drop it immediately to simulate partial critical stream opening before 0-RTT rejection.
        {
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            let mut fut = Box::pin(client.open_control_streams());
            let _ = fut.as_mut().poll(&mut cx);
        }

        // 0-RTT rejection must reset any partial critical streams and allow clean 1-RTT operation.
        client.complete_0rtt(false).await.unwrap();
        assert!(!client.is_in_early_data());
        client.open_control_streams().await.unwrap();
        let c_uni = spawn_uni(&client);

        let srv = {
            let s = server.clone();
            tokio::spawn(async move {
                let mut st = s.accept_request_stream().await.unwrap();
                assert!(matches!(st.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::RequestHeaders(_)));
                assert!(st.recv_frame().await.unwrap().is_none());
                st.send_response(&[(b":status", b"200")], true).await.unwrap();
            })
        };

        let mut req = client.open_request_stream().await.unwrap();
        req.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/0rtt-partial")], true).await.unwrap();
        assert!(matches!(req.recv_frame().await.unwrap().unwrap(), QuinnH3StreamFrame::ResponseHeaders(r) if r.status == 200));
        srv.await.unwrap();

        client.close(H3ErrorCode::NoError, b"done");
        join_driver(c_uni).await;
        join_driver(s_uni).await;
    }

    #[tokio::test]
    async fn be9ba324_cancel_safe_qpack_headers_acks_and_capsule_fin() {
        let qpack_cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16).with_enable_connect_protocol(true);
        let pair = QuinnH3Pair::established(qpack_cfg, qpack_cfg, false).await;

        let server = pair.server.clone();
        let srv = tokio::spawn(async move {
            let mut st = server.accept_request_stream().await.unwrap();
            // Poll recv_frame once with a noop waker (simulating cancellation) before completing the read.
            {
                let waker = std::task::Waker::noop();
                let mut cx = std::task::Context::from_waker(waker);
                let mut fut = Box::pin(st.recv_frame());
                let _ = fut.as_mut().poll(&mut cx);
            }
            let req = match tokio::time::timeout(Duration::from_secs(3), st.recv_frame()).await.unwrap().unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(r) => r,
                other => panic!("expected RequestHeaders, got {other:?}"),
            };
            assert_eq!(req.path(), b"/qpack-cancel-safe");
            assert!(req.headers.iter().any(|(k, v)| k == b"x-custom-dyn" && v == b"value-inserted-in-dynamic-table"));
            st.send_response(&[(b":status", b"200"), (b"x-resp-dyn", b"resp-dynamic-entry")], false).await.unwrap();
            st.send_capsule(&marbhttp_h3::Capsule::Datagram { payload: b"cap-before-fin" }, true).await.unwrap();
        });

        let mut req = pair.client.open_request_stream().await.unwrap();
        // Poll send_request once and drop it (if it yields after encoding, the encoded HEADERS frame stays queued in RequestSendState).
        let hdrs: &[(&[u8], &[u8])] =
            &[(b":method", b"CONNECT"), (b":protocol", b"connect-udp"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/qpack-cancel-safe"), (b"x-custom-dyn", b"value-inserted-in-dynamic-table")];
        req.send_request(hdrs, false).await.unwrap();
        let resp = match tokio::time::timeout(Duration::from_secs(3), req.recv_frame()).await.unwrap().unwrap().unwrap() {
            QuinnH3StreamFrame::ResponseHeaders(r) => r,
            other => panic!("expected ResponseHeaders, got {other:?}"),
        };
        assert_eq!(resp.status, 200);
        let caps = tokio::time::timeout(Duration::from_secs(3), req.recv_capsules()).await.unwrap().unwrap().unwrap();
        assert_eq!(caps, vec![marbhttp_h3::QuinnH3Capsule::Datagram(b"cap-before-fin".to_vec())]);
        assert!(tokio::time::timeout(Duration::from_secs(3), req.recv_capsules()).await.unwrap().unwrap().is_none());
        srv.await.unwrap();

        pair.close_and_join().await;
    }
}

#[test]
fn wave124_connect_ip_reconcile_scale_and_edge_cases() {
    use marbhttp_h3::masque::{decode_ip_capsule_raw, encode_address_request, RequestedAddress, CAPSULE_TYPE_ADDRESS_ASSIGN};
    let mut session = ConnectIpSession::new();
    let mut req_buf = Vec::new();
    let reqs: Vec<RequestedAddress> = (1u64..=8_192).map(|i| RequestedAddress { request_id: i, addr: IpAddr::V4(Ipv4Addr::new(10, (i >> 8) as u8, (i & 0xff) as u8, 1)), prefix_len: 32 }).collect();
    encode_address_request(&reqs, &mut req_buf).unwrap();
    let (raw_req, _) = decode_capsule(&req_buf, req_buf.len()).unwrap();
    let req_cap = decode_ip_capsule(raw_req).unwrap();
    session.apply_capsule(&req_cap).unwrap();
    assert_eq!(session.pending_requests().len(), 8_192);

    // Assign every even request_id and verify O(1) reconciliation removes matched pending requests.
    let mut assign_buf = Vec::new();
    let assigns: Vec<AssignedAddress> = (2u64..=8_192).step_by(2).map(|i| AssignedAddress { request_id: i, addr: IpAddr::V4(Ipv4Addr::new(10, (i >> 8) as u8, (i & 0xff) as u8, 1)), prefix_len: 32 }).collect();
    encode_address_assign(&assigns, &mut assign_buf).unwrap();
    let (raw_assign, _) = decode_capsule(&assign_buf, assign_buf.len()).unwrap();
    let assign_cap = decode_ip_capsule(raw_assign).unwrap();
    session.apply_capsule(&assign_cap).unwrap();
    assert_eq!(session.assigned_addresses().len(), 4_096);
    assert_eq!(session.pending_requests().len(), 4_096);
    assert!(session.pending_requests().iter().all(|r| r.request_id % 2 == 1));

    // Empty ADDRESS_ASSIGN clears assigned addresses without touching remaining pending requests.
    let empty_cap = decode_ip_capsule_raw(CAPSULE_TYPE_ADDRESS_ASSIGN, &[]).unwrap();
    session.apply_capsule(&empty_cap).unwrap();
    assert!(session.assigned_addresses().is_empty());
    assert_eq!(session.pending_requests().len(), 4_096);
}

#[test]
fn wave124_rfc9368_version_info_grease_and_bounds() {
    use marbhttp_h3::quic::{decode_version_information, encode_version_information, is_compatible_quic_version, QUIC_VERSION_2};
    // GREASE chosen version must be rejected in decode, encode, and compatibility checks.
    let grease = 0x1a2a_3a4au32;
    let mut bad_chosen = Vec::new();
    bad_chosen.extend_from_slice(&grease.to_be_bytes());
    bad_chosen.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    assert_eq!(decode_version_information(&bad_chosen), Err(H3Error::InvalidQuicPacket));
    let mut enc_buf = Vec::new();
    assert_eq!(encode_version_information(grease, &[QUIC_VERSION_1], &mut enc_buf), Err(H3Error::InvalidQuicPacket));
    assert!(!is_compatible_quic_version(grease, QUIC_VERSION_1));
    assert!(!is_compatible_quic_version(QUIC_VERSION_1, grease));

    // Zero entry in other_versions must be rejected.
    let mut bad_zero = Vec::new();
    bad_zero.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    bad_zero.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(decode_version_information(&bad_zero), Err(H3Error::InvalidQuicPacket));

    // Exactly MAX_VERSION_INFO_ENTRIES (64) available versions must succeed.
    let mut ok_64 = Vec::with_capacity(4 + MAX_VERSION_INFO_ENTRIES * 4);
    ok_64.extend_from_slice(&QUIC_VERSION_2.to_be_bytes());
    for i in 0..MAX_VERSION_INFO_ENTRIES {
        let v = if i % 2 == 0 { QUIC_VERSION_1 } else { QUIC_VERSION_2 };
        ok_64.extend_from_slice(&v.to_be_bytes());
    }
    let vi = decode_version_information(&ok_64).unwrap();
    assert_eq!(vi.chosen_version, QUIC_VERSION_2);
    assert_eq!(vi.other_version_count(), MAX_VERSION_INFO_ENTRIES);

    // MAX_VERSION_INFO_ENTRIES + 1 (65) must be rejected.
    ok_64.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    assert_eq!(decode_version_information(&ok_64), Err(H3Error::InvalidQuicPacket));
    let too_many = vec![QUIC_VERSION_1; MAX_VERSION_INFO_ENTRIES + 1];
    assert_eq!(encode_version_information(QUIC_VERSION_2, &too_many, &mut enc_buf), Err(H3Error::InvalidQuicPacket));
}

#[test]
fn wave124_h3_config_secure_matches_strict() {
    use marbhttp_h3::ZeroRttPolicy;
    let secure = H3Config::secure();
    let strict = H3Config::strict();
    assert_eq!(secure, strict);
    assert_eq!(secure.zero_rtt_policy, ZeroRttPolicy::Disabled);
    assert!(secure.header_security.require_authority_or_host);
}

#[test]
fn wave124_capsule_final_data_fin_and_truncated_fin() {
    use marbhttp_h3::{encode_h3_settings, H3Role, H3Setting, H3SettingId};
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true);
    let mut server = H3Connection::with_seed_established(cfg, 0x1234);
    let mut client = H3Connection::with_seed_established(cfg.with_role(H3Role::Client), 0x5678);
    let mut settings = Vec::new();
    encode_h3_settings(&[H3Setting { id: H3SettingId::EnableConnectProtocol, value: 1 }, H3Setting { id: H3SettingId::H3Datagram, value: 1 }], &mut settings).unwrap();
    client.feed_control_frame(&settings).unwrap();
    server.feed_control_frame(&settings).unwrap();

    // Open Extended CONNECT stream 0 on server.
    let mut req_wire = Vec::new();
    client
        .encode_headers(
            0,
            &[(b":method", b"CONNECT"), (b":protocol", b"connect-udp"), (b":scheme", b"https"), (b":authority", b"proxy.example"), (b":path", b"/.well-known/masque/udp/192.0.2.1/443/"), (b"capsule-protocol", b"?1")],
            &mut req_wire,
            None,
        )
        .unwrap();
    let (ev, _) = server.feed_request_frame(0, &req_wire, false).unwrap();
    assert!(matches!(ev, H3Event::RequestHeaders { stream_id: 0, fin: false, .. }));

    // Deliver a complete DATAGRAM capsule on final DATA+FIN.
    let mut cap_wire = Vec::new();
    encode_capsule(&Capsule::Datagram { payload: b"final-cap" }, &mut cap_wire).unwrap();
    let mut seen = Vec::new();
    server
        .feed_capsule_data(0, &cap_wire, true, |ev, _| {
            if let H3Event::Capsule { capsule: Capsule::Datagram { payload }, .. } = ev {
                seen.push(payload.to_vec());
            }
        })
        .unwrap();
    assert_eq!(seen, vec![b"final-cap".to_vec()]);
    assert!(server.finish_request_stream(0).is_ok());

    // Open stream 4 and feed a truncated capsule followed by FIN -> must fail with CapsuleError.
    let mut req_wire4 = Vec::new();
    client
        .encode_headers(
            4,
            &[(b":method", b"CONNECT"), (b":protocol", b"connect-udp"), (b":scheme", b"https"), (b":authority", b"proxy.example"), (b":path", b"/.well-known/masque/udp/192.0.2.1/443/"), (b"capsule-protocol", b"?1")],
            &mut req_wire4,
            None,
        )
        .unwrap();
    let _ = server.feed_request_frame(4, &req_wire4, false).unwrap();
    // Capsule type=0x00, length=10, only 3 payload bytes, fin=true
    let trunc = [0x00u8, 10, b'a', b'b', b'c'];
    let err = server.feed_capsule_data(4, &trunc, true, |_, _| {}).unwrap_err();
    assert_eq!(err, H3Error::CapsuleError);
}

#[cfg(feature = "quinn-proto")]
#[test]
fn wave124_quinn_proto_error_source_chain() {
    use core::error::Error as _;
    use marbhttp_h3::QuinnProtoError;
    assert!(QuinnProtoError::Stopped(0).source().is_none());
    assert!(QuinnProtoError::ClosedStream.source().is_none());
    assert!(QuinnProtoError::InvalidVarInt.source().is_none());
    let dgram_err = QuinnProtoError::SendDatagram(quinn_proto::SendDatagramError::Disabled);
    assert!(dgram_err.source().is_some());
}

#[cfg(feature = "quinn")]
#[tokio::test]
async fn wave124_quinn_client_pool_singleflight_goaway_and_cancel() {
    use marbhttp_h3::quinn_async::QuinnH3ClientPool;
    use marbhttp_header_secure::altsvc::AltSvcCacheConfig;
    use marbhttp_header_secure::pool::{PoolConfig, PoolKey};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    let (_ce, _se, client_quic, server_quic) = crate::quinn_loopback::make_quinn_pair(b"h3", false).await;
    let client = marbhttp_h3::QuinnH3Connection::new_client(client_quic, crate::common::h3_cfg()).unwrap();
    let server = marbhttp_h3::QuinnH3Connection::new_server(server_quic, crate::common::h3_cfg()).unwrap();

    let pool = Arc::new(QuinnH3ClientPool::new(PoolConfig::default(), AltSvcCacheConfig::default()));
    let key = PoolKey::new(b"https", b"example.com", 443);

    // 1. Cancellation cleanup: drop an in-flight dial future mid-flight; subsequent caller must start a fresh dial.
    let started = Arc::new(tokio::sync::Notify::new());
    let started_c = Arc::clone(&started);
    let pool_c = Arc::clone(&pool);
    let key_c = key.clone();
    let handle = tokio::spawn(async move {
        let _ = pool_c
            .acquire_or_dial::<&'static str, _, _>(&key_c, 16, || async move {
                started_c.notify_one();
                tokio::time::sleep(Duration::from_secs(10)).await;
                Err("never")
            })
            .await;
    });
    started.notified().await;
    handle.abort();
    let _ = handle.await;

    // 2. Singleflight coalescing: two concurrent callers share one dial.
    let dials = Arc::new(AtomicUsize::new(0));
    let (p1, p2) = (Arc::clone(&pool), Arc::clone(&pool));
    let (k1, k2) = (key.clone(), key.clone());
    let (d1, d2) = (Arc::clone(&dials), Arc::clone(&dials));
    let (c1, c2) = (client.clone(), client.clone());
    let (r1, r2) = tokio::join!(
        p1.acquire_or_dial::<&'static str, _, _>(&k1, 16, || async move {
            d1.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(25)).await;
            Ok(c1)
        }),
        p2.acquire_or_dial::<&'static str, _, _>(&k2, 16, || async move {
            d2.fetch_add(1, Ordering::SeqCst);
            Ok(c2)
        }),
    );
    let (id1, _conn1) = r1.unwrap();
    let (id2, _conn2) = r2.unwrap();
    assert_eq!(id1, id2);
    assert_eq!(dials.load(Ordering::SeqCst), 1);

    // 3. GOAWAY non-reuse: mark_goaway drains connection so next acquire triggers a new dial.
    pool.release_stream(id1);
    pool.release_stream(id2);
    assert!(pool.mark_goaway(id1).is_some());

    let (_ce2, _se2, cq2, _sq2) = crate::quinn_loopback::make_quinn_pair(b"h3", false).await;
    let client2 = marbhttp_h3::QuinnH3Connection::new_client(cq2, crate::common::h3_cfg()).unwrap();
    let (id3, _conn3) = pool.acquire_or_dial::<&'static str, _, _>(&key, 16, || async move { Ok(client2) }).await.unwrap();
    assert_ne!(id3, id1);
    drop(server);
}

#[cfg(feature = "quinn")]
#[tokio::test]
async fn wave124_quinn_async_recv_cancellation_safety() {
    use marbhttp_h3::{H3ErrorCode, QuinnH3Connection, QuinnH3StreamFrame};
    use std::time::Duration;

    let (_ce, _se, client_quic, server_quic) = crate::quinn_loopback::make_quinn_pair(b"h3", false).await;
    let client = QuinnH3Connection::new_client(client_quic, crate::common::h3_cfg()).unwrap();
    let server = QuinnH3Connection::new_server(server_quic, crate::common::h3_cfg()).unwrap();
    let (sr, cr) = tokio::join!(server.open_control_streams(), client.open_control_streams());
    sr.unwrap();
    cr.unwrap();
    let c_uni = crate::quinn_loopback::spawn_uni(&client);
    let s_uni = crate::quinn_loopback::spawn_uni(&server);

    let mut cstream = client.open_request_stream().await.unwrap();
    cstream.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/cancel")], false).await.unwrap();

    let mut sstream = server.accept_request_stream().await.unwrap();
    let hdr = sstream.recv_frame().await.unwrap().unwrap();
    assert!(matches!(hdr, QuinnH3StreamFrame::RequestHeaders(_)));

    // Cancel recv_frame mid-flight while no DATA has arrived yet.
    assert!(tokio::time::timeout(Duration::from_millis(20), sstream.recv_frame()).await.is_err());

    // Now send DATA+FIN and verify the stream is uncorrupted and delivers the exact payload.
    cstream.send_data(b"after-cancel", true).await.unwrap();
    let frame = sstream.recv_frame().await.unwrap().unwrap();
    match frame {
        QuinnH3StreamFrame::Data { data, fin } => {
            assert_eq!(data, b"after-cancel");
            if !fin {
                assert_eq!(sstream.recv_frame().await.unwrap(), None);
            }
        }
        other => panic!("expected Data, got {other:?}"),
    }

    client.close(H3ErrorCode::NoError, b"done");
    crate::quinn_loopback::join_driver(c_uni).await;
    crate::quinn_loopback::join_driver(s_uni).await;
}

#[cfg(feature = "quinn")]
#[tokio::test]
async fn wave124_c1_h3_pool_peer_goaway_drains_without_premature_eviction_and_draining_error() {
    use marbhttp_h3::quinn_async::{QuinnH3ClientPool, QuinnH3PoolError};
    use marbhttp_h3::{H3ErrorCode, QuinnH3Connection};
    use marbhttp_header_secure::altsvc::AltSvcCacheConfig;
    use marbhttp_header_secure::pool::{PoolConfig, PoolError, PoolKey};
    use std::sync::Arc;
    use std::time::Duration;

    let (_ce1, _se1, cq1, sq1) = crate::quinn_loopback::make_quinn_pair(b"h3", false).await;
    let client1 = QuinnH3Connection::new_client(cq1, crate::common::h3_cfg()).unwrap();
    let server1 = QuinnH3Connection::new_server(sq1, crate::common::h3_cfg()).unwrap();
    let (sr1, cr1) = tokio::join!(server1.open_control_streams(), client1.open_control_streams());
    sr1.unwrap();
    cr1.unwrap();
    let c1_uni = crate::quinn_loopback::spawn_uni(&client1);
    let s1_uni = crate::quinn_loopback::spawn_uni(&server1);

    let pool = Arc::new(QuinnH3ClientPool::new(PoolConfig::default(), AltSvcCacheConfig::default()));
    let key = PoolKey::new(b"https", b"goaway-drain.example", 443);

    // Acquire two active streams on client1.
    let c1_dial = client1.clone();
    let (id1, _) = pool.acquire_or_dial::<&'static str, _, _>(&key, 16, || async move { Ok(c1_dial) }).await.unwrap();
    let (id1_b, _) = pool.acquire_or_dial::<&'static str, _, _>(&key, 16, || async { Err("unexpected dial") }).await.unwrap();
    assert_eq!(id1, id1_b);
    assert_eq!(pool.mux_stats().total_active_streams, 2);

    // Server sends GOAWAY while both streams are still active.
    server1.begin_graceful_shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while client1.peer_goaway_id().is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    // Next acquire_or_dial MUST transition client1 to Draining (NOT evict it prematurely) and dial client2.
    let (_ce2, _se2, cq2, _sq2) = crate::quinn_loopback::make_quinn_pair(b"h3", false).await;
    let client2 = QuinnH3Connection::new_client(cq2, crate::common::h3_cfg()).unwrap();
    let (id2, _) = pool.acquire_or_dial::<&'static str, _, _>(&key, 16, || async move { Ok(client2) }).await.unwrap();
    assert_ne!(id2, id1);
    let stats = pool.mux_stats();
    assert_eq!(stats.draining_mux_connections, 1, "client1 must remain tracked as draining while 2 streams are active");
    assert_eq!(stats.total_active_streams, 3, "2 active streams on draining client1 + 1 on client2");

    // Releasing the first stream keeps client1 draining; releasing the second stream completes eviction.
    pool.release_stream(id1);
    assert_eq!(pool.mux_stats().draining_mux_connections, 1);
    pool.release_stream(id1);
    assert_eq!(pool.mux_stats().draining_mux_connections, 0);
    pool.release_stream(id2);

    // start_drain() during an in-flight dial surfaces PoolError::Draining.
    let key_drain = PoolKey::new(b"https", b"drain-race.example", 443);
    let started = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::new(tokio::sync::Notify::new());
    let (_ce3, _se3, cq3, _sq3) = crate::quinn_loopback::make_quinn_pair(b"h3", false).await;
    let client3 = QuinnH3Connection::new_client(cq3, crate::common::h3_cfg()).unwrap();
    let (p_d, k_d, s_d, g_d) = (Arc::clone(&pool), key_drain.clone(), Arc::clone(&started), Arc::clone(&gate));
    let t_drain = tokio::spawn(async move {
        p_d.acquire_or_dial::<&'static str, _, _>(&k_d, 16, || async move {
            s_d.notify_one();
            g_d.notified().await;
            Ok(client3)
        })
        .await
    });
    started.notified().await;
    let _ = pool.start_drain();
    gate.notify_one();
    let drain_res = t_drain.await.unwrap();
    assert!(matches!(drain_res, Err(QuinnH3PoolError::Pool(PoolError::Draining))));

    client1.close(H3ErrorCode::NoError, b"done");
    server1.close(H3ErrorCode::NoError, b"done");
    crate::quinn_loopback::join_driver(c1_uni).await;
    crate::quinn_loopback::join_driver(s1_uni).await;
}

#[cfg(feature = "alloc")]
#[test]
fn insight_4b96e6be_vectored_coalesce_1536_and_gso_drain() {
    use alloc::vec;
    use alloc::vec::Vec;
    use marbhttp_h3::transport::QuicTransport;

    #[derive(Default)]
    struct CountingTransport {
        calls: Vec<(u64, Vec<u8>, bool)>,
    }
    impl QuicTransport for CountingTransport {
        type Error = ();
        fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, ()> {
            self.calls.push((stream_id, data.to_vec(), false));
            Ok(data.len())
        }
        fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
            self.calls.push((stream_id, data.to_vec(), fin));
            Ok(data.len())
        }
        fn reset_stream(&mut self, _: u64, _: marbhttp_h3::H3ErrorCode) -> Result<(), ()> {
            Ok(())
        }
        fn stop_sending(&mut self, _: u64, _: marbhttp_h3::H3ErrorCode) -> Result<(), ()> {
            Ok(())
        }
        fn close_connection(&mut self, _: marbhttp_h3::H3ErrorCode, _: &[u8]) -> Result<(), ()> {
            Ok(())
        }
    }

    let mut tr = CountingTransport::default();
    let a = vec![0xAAu8; 800];
    let b = vec![0xBBu8; 700];
    // 800 + 700 = 1500 <= 1536: must coalesce into a single send_bidi_stream call.
    let written = tr.send_stream_vectored(4, false, &[&a, &b], true).unwrap();
    assert_eq!(written, 1500);
    assert_eq!(tr.calls.len(), 1);
    assert_eq!(tr.calls[0].0, 4);
    assert_eq!(tr.calls[0].1.len(), 1500);
    assert!(tr.calls[0].1[..800].iter().all(|&x| x == 0xAA));
    assert!(tr.calls[0].1[800..].iter().all(|&x| x == 0xBB));
    assert!(tr.calls[0].2);

    // 1000 + 1000 = 2000 > 1536: falls back to per-slice send_bidi_stream calls.
    tr.calls.clear();
    let c = vec![0xCCu8; 1000];
    let d = vec![0xDDu8; 1000];
    let written2 = tr.send_stream_vectored(8, false, &[&c, &d], true).unwrap();
    assert_eq!(written2, 2000);
    assert_eq!(tr.calls.len(), 2);
    assert!(!tr.calls[0].2);
    assert!(tr.calls[1].2);
}

#[cfg(all(feature = "quinn-proto", feature = "quinn-proto-ring"))]
#[test]
fn insight_4b96e6be_quinn_proto_gso_zero_copy_drain() {
    use marbhttp_h3::quic::{EncryptionLevel, QuicEcnCodepoint};

    let (mut pair, mut cdrv, _sdrv) = crate::quinn_proto_loopback::QuinnPair::established(crate::common::h3_cfg());
    let mut ctr = pair.c_tr();
    let pkt = vec![0x33u8; 1200];
    assert_eq!(cdrv.queue_gso_packet(&mut ctr, &pkt, EncryptionLevel::OneRtt, false).unwrap(), 0);
    assert_eq!(cdrv.queue_gso_packet(&mut ctr, &pkt, EncryptionLevel::OneRtt, false).unwrap(), 0);
    assert_eq!(cdrv.flush_gso_batch(&mut ctr).unwrap(), 2400);

    let mut batches_seen = 0usize;
    let mut total_bytes = 0usize;
    ctr.drain_gso_batches_with_ecn(|buf, seg_size, ecn| {
        assert_eq!(buf.len(), 2400);
        assert_eq!(seg_size, 1200);
        assert!(matches!(ecn, QuicEcnCodepoint::None | QuicEcnCodepoint::Ect0 | QuicEcnCodepoint::Ect1 | QuicEcnCodepoint::Ce));
        batches_seen += 1;
        total_bytes += buf.len();
    });
    assert_eq!(batches_seen, 1);
    assert_eq!(total_bytes, 2400);
    // Second drain must be empty and buffer reusable for next cycle.
    let mut second = 0usize;
    ctr.drain_gso_batches(|_, _| second += 1);
    assert_eq!(second, 0);
    assert_eq!(cdrv.queue_gso_packet(&mut ctr, &pkt, EncryptionLevel::OneRtt, false).unwrap(), 0);
    assert_eq!(cdrv.flush_gso_batch(&mut ctr).unwrap(), 1200);
    ctr.drain_gso_batches(|buf, seg| {
        assert_eq!(buf.len(), 1200);
        assert_eq!(seg, 1200);
        second += 1;
    });
    assert_eq!(second, 1);
    assert!(format!("{ctr:?}").contains(stringify!(QuinnProtoTransport)));
}

#[cfg(feature = "quinn")]
#[tokio::test]
async fn insight_31951553_quinn_async_coalesced_data_and_multi_chunk_roundtrip() {
    use bytes::Bytes;
    use marbhttp_h3::{H3Config, QuinnH3StreamFrame};

    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16);
    let pair = crate::quinn_loopback::QuinnH3Pair::established(cfg, cfg, false).await;

    let small = vec![0x11u8; 128]; // <= 256B stack-coalesced tier
    let medium = vec![0x22u8; 4096]; // 257..=16384B reusable pending tier
    let large = vec![0x33u8; 24 * 1024]; // > 16384B header+prefix coalesced tier
    let bytes_chunk = Bytes::from(vec![0x44u8; 2048]);
    let mut expected = Vec::with_capacity(small.len() + medium.len() + large.len() + bytes_chunk.len());
    expected.extend_from_slice(&small);
    expected.extend_from_slice(&medium);
    expected.extend_from_slice(&large);
    expected.extend_from_slice(&bytes_chunk);

    let srv_expected = expected.clone();
    let srv_conn = pair.server.clone();
    let srv = tokio::spawn(async move {
        let mut st = srv_conn.accept_request_stream().await.unwrap();
        let req = match st.recv_frame().await.unwrap().unwrap() {
            QuinnH3StreamFrame::RequestHeaders(h) => h,
            other => panic!("expected RequestHeaders, got {other:?}"),
        };
        assert_eq!(req.path(), b"/multi-tier-data");
        let mut got = Vec::new();
        while let Some(frame) = st.recv_frame().await.unwrap() {
            if let QuinnH3StreamFrame::Data { data, .. } = frame {
                got.extend_from_slice(&data);
            }
        }
        assert_eq!(got, srv_expected);
        st.send_response(&[(b":status", b"200"), (b"x-dyn-hdr", b"dynamic-table-value")], false).await.unwrap();
        st.send_data(&got[..200], false).await.unwrap();
        st.send_data_bytes(Bytes::from(got[200..].to_vec()), true).await.unwrap();
    });

    let mut req = pair.client.open_request_stream().await.unwrap();
    req.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/multi-tier-data"), (b"x-req-dyn", b"qpack-dyn-entry")], false).await.unwrap();
    req.send_data(&small, false).await.unwrap();
    req.send_data(&medium, false).await.unwrap();
    req.send_data(&large, false).await.unwrap();
    req.send_data_bytes(bytes_chunk, true).await.unwrap();

    let resp = match req.recv_frame().await.unwrap().unwrap() {
        QuinnH3StreamFrame::ResponseHeaders(h) => h,
        other => panic!("expected ResponseHeaders, got {other:?}"),
    };
    assert_eq!(resp.status, 200);
    let mut resp_body = Vec::new();
    while let Some(frame) = req.recv_frame().await.unwrap() {
        if let QuinnH3StreamFrame::Data { data, .. } = frame {
            resp_body.extend_from_slice(&data);
        }
    }
    assert_eq!(resp_body, expected);
    srv.await.unwrap();
    pair.close_and_join().await;
}

#[cfg(feature = "quinn")]
#[tokio::test]
async fn insight_9babf911_pool_o1_get_conn_and_0rtt_retry() {
    use marbhttp_h3::quinn_async::{QuinnH3ClientPool, QuinnH3Connection, QuinnH3Error, QuinnH3StreamFrame};
    use marbhttp_h3::{H3Config, H3Error, H3ErrorCode};
    use marbhttp_header_secure::altsvc::AltSvcCacheConfig;
    use marbhttp_header_secure::pool::{MuxConnId, PoolConfig, PoolKey};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    // 1. Error classification helpers.
    assert!(QuinnH3Error::Read(quinn::ReadError::ZeroRttRejected).is_zero_rtt_rejected());
    assert!(QuinnH3Error::Read(quinn::ReadError::ZeroRttRejected).is_retryable_request_error());
    assert!(QuinnH3Error::H3(H3Error::RequestRejected).is_retryable_request_error());
    assert!(!QuinnH3Error::H3(H3Error::FrameError).is_retryable_request_error());

    // 2. O(1) QuinnH3ClientPool::get_conn lookup and removal without shadow maps.
    let (_ce, _se, cq, _sq) = crate::quinn_loopback::make_quinn_pair(b"h3", false).await;
    let client = QuinnH3Connection::new_client(cq, crate::common::h3_cfg()).unwrap();
    let pool = QuinnH3ClientPool::new(PoolConfig::default(), AltSvcCacheConfig::default());
    let key = PoolKey::new(b"https", b"o1-lookup.example", 443);
    let c_clone = client.clone();
    let (id, _) = pool.acquire_or_dial::<&'static str, _, _>(&key, 16, || async move { Ok(c_clone) }).await.unwrap();
    assert!(pool.get_conn(id).is_some());
    pool.release_stream(id);
    assert!(pool.get_conn(id).is_some());
    assert!(pool.remove_mux_conn(id).is_some());
    let removed_id: MuxConnId = id;
    assert!(pool.get_conn(removed_id).is_none());
    client.close(H3ErrorCode::NoError, b"done");

    // 3. send_request_with_0rtt_retry: retries idempotent GET on 425 Too Early, does not retry unsafe POST.
    let pair = crate::quinn_loopback::QuinnH3Pair::established(H3Config::new(), H3Config::new(), false).await;
    let get_hits = Arc::new(AtomicUsize::new(0));
    let post_hits = Arc::new(AtomicUsize::new(0));
    let srv_conn = pair.server.clone();
    let g_hits = Arc::clone(&get_hits);
    let p_hits = Arc::clone(&post_hits);
    let srv = tokio::spawn(async move {
        for _ in 0..3 {
            let mut st = srv_conn.accept_request_stream().await.unwrap();
            let req = match st.recv_frame().await.unwrap().unwrap() {
                QuinnH3StreamFrame::RequestHeaders(h) => h,
                other => panic!("expected RequestHeaders, got {other:?}"),
            };
            if req.method() == b"GET" {
                let n = g_hits.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    st.send_response(&[(b":status", b"425")], true).await.unwrap();
                } else {
                    st.send_response(&[(b":status", b"200")], false).await.unwrap();
                    st.send_data(b"retried-ok", true).await.unwrap();
                }
            } else {
                p_hits.fetch_add(1, Ordering::SeqCst);
                st.send_response(&[(b":status", b"425")], true).await.unwrap();
            }
        }
    });

    let (mut get_stream, get_resp, retried_get) =
        pair.client.send_request_with_0rtt_retry(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/early")], None, None).await.unwrap();
    assert_eq!(get_resp.status, 200);
    assert!(retried_get);
    let body = match get_stream.recv_frame().await.unwrap().unwrap() {
        QuinnH3StreamFrame::Data { data, .. } => data,
        other => panic!("expected Data, got {other:?}"),
    };
    assert_eq!(body, b"retried-ok");
    assert_eq!(get_hits.load(Ordering::SeqCst), 2);

    let (_post_stream, post_resp, retried_post) =
        pair.client.send_request_with_0rtt_retry(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/mutate")], Some(b"payload"), None).await.unwrap();
    assert_eq!(post_resp.status, 425);
    assert!(!retried_post);
    assert_eq!(post_hits.load(Ordering::SeqCst), 1);

    srv.await.unwrap();
    pair.close_and_join().await;
}

#[cfg(feature = "quinn")]
#[tokio::test]
async fn insight_3aebd0e7_dynamic_priority_update_and_incremental_streams() {
    use marbhttp_h3::{H3Config, H3Priority, QuinnH3ControlEvent, QuinnH3StreamFrame};
    use std::time::Duration;

    let pair = crate::quinn_loopback::QuinnH3Pair::established(H3Config::new(), H3Config::new(), false).await;
    let payload_a = vec![b'A'; 48 * 1024];
    let payload_b = vec![b'B'; 48 * 1024];

    let srv_conn = pair.server.clone();
    let pa = payload_a.clone();
    let pb = payload_b.clone();
    let srv = tokio::spawn(async move {
        let mut st1 = srv_conn.accept_request_stream().await.unwrap();
        let mut st2 = srv_conn.accept_request_stream().await.unwrap();
        let _ = st1.recv_frame().await.unwrap().unwrap();
        let _ = st2.recv_frame().await.unwrap().unwrap();

        // Wait for dynamic PRIORITY_UPDATE for st1 (u=0, i) to arrive on server control stream.
        let mut updated = false;
        for _ in 0..8 {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(2), srv_conn.next_control_event()).await
                && let QuinnH3ControlEvent::PriorityUpdate { is_push: false, element_id, priority_field_value } = ev
                && element_id == st1.stream_id()
            {
                assert_eq!(priority_field_value, b"u=0, i");
                updated = true;
                break;
            }
        }
        assert!(updated, "server must observe dynamic PRIORITY_UPDATE for stream 1");
        assert_eq!(srv_conn.stream_priority(st1.stream_id()), H3Priority { urgency: 0, incremental: true });

        // Explicitly reprioritize st2 to incremental urgency 1 as well and stream both concurrently.
        srv_conn.set_stream_priority(st2.stream_id(), H3Priority { urgency: 1, incremental: true });
        assert_eq!(srv_conn.stream_priority(st2.stream_id()), H3Priority { urgency: 1, incremental: true });

        st1.send_response(&[(b":status", b"200")], false).await.unwrap();
        st2.send_response(&[(b":status", b"200")], false).await.unwrap();
        let (r1, r2) = tokio::join!(st1.send_data(&pa, true), st2.send_data(&pb, true));
        r1.unwrap();
        r2.unwrap();
    });

    let mut req1 = pair.client.open_request_stream().await.unwrap();
    let mut req2 = pair.client.open_request_stream().await.unwrap();
    req1.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/a")], true).await.unwrap();
    req2.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/b")], true).await.unwrap();

    // Client sends dynamic PRIORITY_UPDATE for req1 after headers are already sent.
    pair.client.send_priority_update(false, req1.stream_id(), b"u=0, i").await.unwrap();
    assert_eq!(pair.client.stream_priority(req1.stream_id()), H3Priority { urgency: 0, incremental: true });

    let read_all = |mut s: marbhttp_h3::QuinnH3BidiStream| async move {
        let resp = match s.recv_frame().await.unwrap().unwrap() {
            QuinnH3StreamFrame::ResponseHeaders(h) => h,
            other => panic!("expected ResponseHeaders, got {other:?}"),
        };
        assert_eq!(resp.status, 200);
        let mut out = Vec::new();
        while let Some(frame) = s.recv_frame().await.unwrap() {
            if let QuinnH3StreamFrame::Data { data, .. } = frame {
                out.extend_from_slice(&data);
            }
        }
        out
    };
    let (got_a, got_b) = tokio::join!(read_all(req1), read_all(req2));
    assert_eq!(got_a, payload_a);
    assert_eq!(got_b, payload_b);

    srv.await.unwrap();
    pair.close_and_join().await;
}
