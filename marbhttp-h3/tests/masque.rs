use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use marbhttp_h3::masque::*;
use marbhttp_h3::*;

#[test]
fn masque_datagram_context_id_roundtrip_and_h3_composition() {
    // 1. Context ID 0 (RFC 9298 UDP payload / RFC 9484 IP packet) round-trip.
    let mut wire = Vec::new();
    encode_masque_datagram(MASQUE_CONTEXT_ID_ZERO, b"hello-udp", &mut wire).unwrap();
    assert_eq!(wire[0], 0x00);
    assert_eq!(decode_masque_datagram(&wire).unwrap(), (0, b"hello-udp".as_slice()));
    assert_eq!(decode_masque_context_zero(&wire).unwrap(), Some(b"hello-udp".as_slice()));

    // 2. Non-zero arbitrary QUIC VarInt context ID.
    wire.clear();
    encode_masque_datagram(16_384, b"ext-payload", &mut wire).unwrap();
    assert_eq!(decode_masque_datagram(&wire).unwrap(), (16_384, b"ext-payload".as_slice()));
    assert_eq!(decode_masque_context_zero(&wire).unwrap(), None);

    // 3. Truncated / empty / invalid VarInt context ID errors.
    assert_eq!(decode_masque_datagram(&[]), Err(H3Error::FrameError));
    assert_eq!(decode_masque_datagram(&[0x40]), Err(H3Error::FrameError));
    assert_eq!(encode_masque_datagram(MAX_VARINT + 1, b"x", &mut Vec::new()), Err(H3Error::VarIntOverflow));

    // 4. H3 Datagram + MASQUE Context ID single-pass composition.
    let mut h3_dg = Vec::new();
    encode_h3_masque_datagram(12, MASQUE_CONTEXT_ID_ZERO, b"ip-pkt", &mut h3_dg).unwrap();
    assert_eq!(decode_h3_masque_datagram(&h3_dg).unwrap(), (12, 0, b"ip-pkt".as_slice()));
    assert_eq!(encode_h3_masque_datagram(1, 0, b"x", &mut Vec::new()), Err(H3Error::IdError));
}

#[test]
fn masque_connect_ip_capsules_ipv4_ipv6_roundtrip_and_validation() {
    // 1. ADDRESS_ASSIGN (0x01) with IPv4 + IPv6.
    let assigned = [
        AssignedAddress { request_id: 0, addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), prefix_len: 32 },
        AssignedAddress { request_id: 7, addr: IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)), prefix_len: 128 },
    ];
    let mut wire = Vec::new();
    encode_address_assign(&assigned, &mut wire).unwrap();
    let (cap, n) = decode_capsule(&wire, 4096).unwrap();
    assert_eq!(n, wire.len());
    let IpCapsule::AddressAssign(iter) = decode_ip_capsule(cap).unwrap() else {
        panic!("expected AddressAssign");
    };
    assert_eq!(iter.collect::<Vec<_>>(), assigned);

    // 2. ADDRESS_REQUEST (0x02) including prefix_len=0 with all-zero address.
    let requested = [
        RequestedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED), prefix_len: 0 },
        RequestedAddress { request_id: 2, addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), prefix_len: 8 },
        RequestedAddress { request_id: 3, addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED), prefix_len: 0 },
        RequestedAddress { request_id: 4, addr: IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0)), prefix_len: 32 },
    ];
    wire.clear();
    encode_address_request(&requested, &mut wire).unwrap();
    let (cap, _) = decode_capsule(&wire, 4096).unwrap();
    let IpCapsule::AddressRequest(iter) = decode_ip_capsule(cap).unwrap() else {
        panic!("expected AddressRequest");
    };
    assert_eq!(iter.collect::<Vec<_>>(), requested);

    // 3. ROUTE_ADVERTISEMENT (0x03) sorted, non-overlapping IPv4 and IPv6 ranges.
    let routes = [
        IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), end: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 255)), ip_protocol: 0 },
        IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), end: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 255)), ip_protocol: 6 },
        IpAddressRange { start: IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0)), end: IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0xffff)), ip_protocol: 17 },
    ];
    wire.clear();
    encode_route_advertisement(&routes, &mut wire).unwrap();
    let (cap, _) = decode_capsule(&wire, 4096).unwrap();
    let IpCapsule::RouteAdvertisement(iter) = decode_ip_capsule(cap).unwrap() else {
        panic!("expected RouteAdvertisement");
    };
    assert_eq!(iter.collect::<Vec<_>>(), routes);

    // 4. Rejections:
    // - prefix_len == 0 in ADDRESS_ASSIGN
    assert_eq!(encode_address_assign(&[AssignedAddress { request_id: 0, addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED), prefix_len: 0 }], &mut Vec::new()), Err(H3Error::CapsuleError));
    // - prefix_len > 32 for IPv4 / > 128 for IPv6
    assert_eq!(encode_address_assign(&[AssignedAddress { request_id: 0, addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), prefix_len: 33 }], &mut Vec::new()), Err(H3Error::CapsuleError));
    assert_eq!(encode_address_assign(&[AssignedAddress { request_id: 0, addr: IpAddr::V6(Ipv6Addr::LOCALHOST), prefix_len: 129 }], &mut Vec::new()), Err(H3Error::CapsuleError));
    // - non-zero host bits in ADDRESS_REQUEST
    assert_eq!(encode_address_request(&[RequestedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), prefix_len: 24 }], &mut Vec::new()), Err(H3Error::CapsuleError));
    // - non-zero address with prefix_len == 0 in ADDRESS_REQUEST
    assert_eq!(encode_address_request(&[RequestedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 1)), prefix_len: 0 }], &mut Vec::new()), Err(H3Error::CapsuleError));
    // - invalid IP version byte (e.g., 5) on wire
    assert_eq!(decode_ip_capsule_raw(CAPSULE_TYPE_ADDRESS_ASSIGN, &[0x00, 5]).unwrap_err(), H3Error::CapsuleError);
    // - truncated payload
    assert_eq!(decode_ip_capsule_raw(CAPSULE_TYPE_ADDRESS_ASSIGN, &[0x00, 4, 10, 0]).unwrap_err(), H3Error::CapsuleError);
    // - start > end in ROUTE_ADVERTISEMENT
    assert_eq!(encode_route_advertisement(&[IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)), end: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), ip_protocol: 0 }], &mut Vec::new()), Err(H3Error::CapsuleError));
    // - mismatched IP family between start and end
    assert_eq!(encode_route_advertisement(&[IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), end: IpAddr::V6(Ipv6Addr::LOCALHOST), ip_protocol: 0 }], &mut Vec::new()), Err(H3Error::CapsuleError));
    // - overlapping/unsorted/per-protocol routes in ROUTE_ADVERTISEMENT are valid per RFC 9484 §4.7.3
    let overlapping = [
        IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)), end: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 20)), ip_protocol: 6 },
        IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), end: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)), ip_protocol: 0 },
    ];
    let mut ov_wire = Vec::new();
    encode_route_advertisement(&overlapping, &mut ov_wire).unwrap();
    let (ov_cap, _) = decode_capsule(&ov_wire, 1024).unwrap();
    let Capsule::Unknown { capsule_type: CAPSULE_TYPE_ROUTE_ADVERTISEMENT, value: ov_val } = ov_cap else { panic!("expected ROUTE_ADVERTISEMENT") };
    let IpCapsule::RouteAdvertisement(it) = decode_ip_capsule_raw(CAPSULE_TYPE_ROUTE_ADVERTISEMENT, ov_val).unwrap() else { panic!("expected RouteAdvertisement") };
    assert_eq!(it.collect::<Vec<_>>(), overlapping);
    // - entry count > MAX_MASQUE_IP_ENTRIES rejected on decode
    let mut over_wire = Vec::new();
    for _ in 0..=MAX_MASQUE_IP_ENTRIES {
        over_wire.extend_from_slice(&[0x00, 4, 10, 0, 0, 1, 32]);
    }
    assert_eq!(decode_ip_capsule_raw(CAPSULE_TYPE_ADDRESS_ASSIGN, &over_wire).unwrap_err(), H3Error::CapsuleError);
}

#[test]
fn masque_connect_udp_uri_template_expansion_and_errors() {
    assert_eq!(expand_connect_udp_template("/.well-known/masque/udp/{target_host}/{target_port}/", "192.0.2.6", 443).unwrap(), "/.well-known/masque/udp/192.0.2.6/443/");
    assert_eq!(expand_connect_udp_template("/masque?h={target_host}&p={target_port}", "example.com", 53).unwrap(), "/masque?h=example.com&p=53");
    // IPv6 address is percent-encoded (colons -> %3A), and bracketed IPv6 strips outer brackets.
    assert_eq!(expand_connect_udp_template("/.well-known/masque/udp/{target_host}/{target_port}/", "2001:db8::1", 443).unwrap(), "/.well-known/masque/udp/2001%3Adb8%3A%3A1/443/");
    assert_eq!(expand_connect_udp_template("/.well-known/masque/udp/{target_host}/{target_port}/", "[2001:db8::1]", 8443).unwrap(), "/.well-known/masque/udp/2001%3Adb8%3A%3A1/8443/");

    // Invalid inputs: port 0, empty host, missing variables, unknown variable, unclosed brace.
    assert_eq!(expand_connect_udp_template("/{target_host}/{target_port}", "example.com", 0), Err(H3Error::InvalidPseudoHeader));
    assert_eq!(expand_connect_udp_template("/{target_host}/{target_port}", "", 443), Err(H3Error::InvalidPseudoHeader));
    assert_eq!(expand_connect_udp_template("/{target_host}/only", "example.com", 443), Err(H3Error::InvalidPseudoHeader));
    assert_eq!(expand_connect_udp_template("/{unknown}/{target_port}", "example.com", 443), Err(H3Error::InvalidPseudoHeader));
    assert_eq!(expand_connect_udp_template("/{target_host/{target_port}", "example.com", 443), Err(H3Error::InvalidPseudoHeader));
}

#[test]
fn masque_end_to_end_connect_udp_and_connect_ip_over_h3_connection() {
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true);
    let mut cli = H3Connection::new_client_established(cfg);
    let mut srv = H3Connection::new_established(cfg);
    let (mut c_ctrl, mut s_ctrl) = (Vec::new(), Vec::new());
    cli.encode_local_control_stream(&mut c_ctrl).unwrap();
    srv.encode_local_control_stream(&mut s_ctrl).unwrap();
    let (_, n_c) = srv.open_uni_stream(2, &c_ctrl).unwrap();
    srv.feed_control_frame(&c_ctrl[n_c..]).unwrap();
    let (_, n_s) = cli.open_uni_stream(3, &s_ctrl).unwrap();
    cli.feed_control_frame(&s_ctrl[n_s..]).unwrap();

    // 1. CONNECT-UDP stream 0 + HTTP/3 Datagram with MASQUE Context ID 0.
    let path = expand_connect_udp_template("/.well-known/masque/udp/{target_host}/{target_port}/", "192.0.2.6", 443).unwrap();
    let udp_req = connect_udp_request_headers(b"proxy.example", path.as_bytes());
    let mut req0 = Vec::new();
    cli.encode_headers(0, &udp_req, &mut req0, None).unwrap();
    let (ev, _) = srv.feed_request_frame(0, &req0, false).unwrap();
    let H3Event::RequestHeaders { stream_id: 0, head, .. } = ev else {
        panic!("expected RequestHeaders");
    };
    assert_eq!(head.protocol(srv.header_scratch()), Some(PROTOCOL_CONNECT_UDP));
    let resp_hdrs = masque_response_headers();
    let mut resp0 = Vec::new();
    srv.encode_headers(0, &resp_hdrs, &mut resp0, None).unwrap();
    cli.feed_response_frame(0, &resp0, false).unwrap();

    // Send MASQUE UDP datagram on stream 0 and decode through H3Connection::feed_datagram.
    let mut h3_masque_dg = Vec::new();
    encode_h3_masque_datagram(0, MASQUE_CONTEXT_ID_ZERO, b"dns-query", &mut h3_masque_dg).unwrap();
    let H3Event::Datagram { stream_id: 0, payload } = srv.feed_datagram(&h3_masque_dg).unwrap() else {
        panic!("expected Datagram");
    };
    assert_eq!(decode_masque_context_zero(payload).unwrap(), Some(b"dns-query".as_slice()));

    // 2. CONNECT-IP stream 4 + ADDRESS_ASSIGN capsule delivered via H3Connection::feed_capsule_data.
    let ip_req = connect_ip_request_headers(b"vpn.example", b"/.well-known/masque/ip/*/*/");
    let mut req4 = Vec::new();
    cli.encode_headers(4, &ip_req, &mut req4, None).unwrap();
    srv.feed_request_frame(4, &req4, false).unwrap();
    let mut resp4 = Vec::new();
    srv.encode_headers(4, &resp_hdrs, &mut resp4, None).unwrap();
    cli.feed_response_frame(4, &resp4, false).unwrap();

    let assigned = [AssignedAddress { request_id: 0, addr: IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)), prefix_len: 32 }];
    let mut assign_cap_wire = Vec::new();
    encode_address_assign(&assigned, &mut assign_cap_wire).unwrap();
    let mut got_assigned = Vec::new();
    cli.feed_capsule_data(4, &assign_cap_wire, false, |ev, _| {
        if let H3Event::Capsule { stream_id: 4, capsule } = ev
            && let Ok(IpCapsule::AddressAssign(iter)) = decode_ip_capsule(capsule)
        {
            got_assigned.extend(iter);
        }
    })
    .unwrap();
    assert_eq!(got_assigned, assigned);
}
