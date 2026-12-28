use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use marbhttp_h3::masque::*;
use marbhttp_h3::*;

const V4: fn(u8, u8, u8, u8) -> IpAddr = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
const V6: fn(u16, u16, u16, u16, u16, u16, u16, u16) -> IpAddr = |a, b, c, d, e, f, g, h| IpAddr::V6(Ipv6Addr::new(a, b, c, d, e, f, g, h));

#[test]
fn masque_datagram_context_id_roundtrip_and_h3_composition() {
    let mut wire = Vec::new();
    for (ctx, payload, exp_zero) in [(MASQUE_CONTEXT_ID_ZERO, b"hello-udp".as_slice(), Some(b"hello-udp".as_slice())), (16_384, b"ext-payload", None)] {
        wire.clear();
        encode_masque_datagram(ctx, payload, &mut wire).unwrap();
        if ctx == 0 {
            assert_eq!(wire[0], 0x00);
        }
        assert_eq!((decode_masque_datagram(&wire).unwrap(), decode_masque_context_zero(&wire).unwrap()), ((ctx, payload), exp_zero));
    }
    for bad in [&[][..], &[0x40]] {
        assert_eq!(decode_masque_datagram(bad), Err(H3Error::FrameError));
    }
    assert_eq!(encode_masque_datagram(MAX_VARINT + 1, b"x", &mut Vec::new()), Err(H3Error::VarIntOverflow));
    let mut h3_dg = Vec::new();
    encode_h3_masque_datagram(12, MASQUE_CONTEXT_ID_ZERO, b"ip-pkt", &mut h3_dg).unwrap();
    assert_eq!(decode_h3_masque_datagram(&h3_dg).unwrap(), (12, 0, b"ip-pkt".as_slice()));
    assert_eq!(encode_h3_masque_datagram(1, 0, b"x", &mut Vec::new()), Err(H3Error::IdError));
}

#[test]
fn masque_connect_ip_capsules_ipv4_ipv6_roundtrip_and_validation() {
    let assigned = [AssignedAddress { request_id: 0, addr: V4(192, 0, 2, 10), prefix_len: 32 }, AssignedAddress { request_id: 7, addr: V6(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1), prefix_len: 128 }];
    let mut wire = Vec::new();
    encode_address_assign(&assigned, &mut wire).unwrap();
    let (cap, n) = decode_capsule(&wire, 4096).unwrap();
    assert_eq!(n, wire.len());
    let IpCapsule::AddressAssign(iter) = decode_ip_capsule(cap).unwrap() else { panic!("expected AddressAssign") };
    assert_eq!(iter.collect::<Vec<_>>(), assigned);

    let requested = [
        RequestedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED), prefix_len: 0 },
        RequestedAddress { request_id: 2, addr: V4(10, 0, 0, 0), prefix_len: 8 },
        RequestedAddress { request_id: 3, addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED), prefix_len: 0 },
        RequestedAddress { request_id: 4, addr: V6(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), prefix_len: 32 },
    ];
    wire.clear();
    encode_address_request(&requested, &mut wire).unwrap();
    let IpCapsule::AddressRequest(iter) = decode_ip_capsule(decode_capsule(&wire, 4096).unwrap().0).unwrap() else { panic!("expected AddressRequest") };
    assert_eq!(iter.collect::<Vec<_>>(), requested);

    for routes in [
        vec![
            IpAddressRange { start: V4(10, 0, 0, 0), end: V4(10, 0, 0, 255), ip_protocol: 0 },
            IpAddressRange { start: V4(192, 168, 1, 0), end: V4(192, 168, 1, 255), ip_protocol: 6 },
            IpAddressRange { start: V6(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), end: V6(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0xffff), ip_protocol: 17 },
        ],
        vec![IpAddressRange { start: V4(10, 0, 0, 10), end: V4(10, 0, 0, 20), ip_protocol: 6 }, IpAddressRange { start: V4(10, 0, 0, 0), end: V4(10, 0, 0, 10), ip_protocol: 0 }],
    ] {
        wire.clear();
        encode_route_advertisement(&routes, &mut wire).unwrap();
        let IpCapsule::RouteAdvertisement(iter) = decode_ip_capsule(decode_capsule(&wire, 4096).unwrap().0).unwrap() else { panic!("expected RouteAdvertisement") };
        assert_eq!(iter.collect::<Vec<_>>(), routes);
    }

    for bad in [
        AssignedAddress { request_id: 0, addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED), prefix_len: 0 },
        AssignedAddress { request_id: 0, addr: V4(10, 0, 0, 1), prefix_len: 33 },
        AssignedAddress { request_id: 0, addr: IpAddr::V6(Ipv6Addr::LOCALHOST), prefix_len: 129 },
    ] {
        assert_eq!(encode_address_assign(&[bad], &mut Vec::new()), Err(H3Error::CapsuleError));
    }
    for bad in [RequestedAddress { request_id: 1, addr: V4(10, 0, 0, 1), prefix_len: 24 }, RequestedAddress { request_id: 1, addr: V4(0, 0, 0, 1), prefix_len: 0 }] {
        assert_eq!(encode_address_request(&[bad], &mut Vec::new()), Err(H3Error::CapsuleError));
    }
    for bad in [IpAddressRange { start: V4(10, 0, 0, 10), end: V4(10, 0, 0, 5), ip_protocol: 0 }, IpAddressRange { start: V4(10, 0, 0, 0), end: IpAddr::V6(Ipv6Addr::LOCALHOST), ip_protocol: 0 }] {
        assert_eq!(encode_route_advertisement(&[bad], &mut Vec::new()), Err(H3Error::CapsuleError));
    }
    let over_wire: Vec<u8> = core::iter::repeat_n([0x00, 4, 10, 0, 0, 1, 32], MAX_MASQUE_IP_ENTRIES + 1).flatten().collect();
    for raw in [&[0x00, 5][..], &[0x00, 4, 10, 0], &over_wire] {
        assert_eq!(decode_ip_capsule_raw(CAPSULE_TYPE_ADDRESS_ASSIGN, raw).unwrap_err(), H3Error::CapsuleError);
    }
}

#[test]
fn masque_connect_udp_uri_template_expansion_and_errors() {
    for (tpl, host, port, exp) in [
        ("/.well-known/masque/udp/{target_host}/{target_port}/", "192.0.2.6", 443, "/.well-known/masque/udp/192.0.2.6/443/"),
        ("/masque?h={target_host}&p={target_port}", "example.com", 53, "/masque?h=example.com&p=53"),
        ("/.well-known/masque/udp/{target_host}/{target_port}/", "2001:db8::1", 443, "/.well-known/masque/udp/2001%3Adb8%3A%3A1/443/"),
        ("/.well-known/masque/udp/{target_host}/{target_port}/", "[2001:db8::1]", 8443, "/.well-known/masque/udp/2001%3Adb8%3A%3A1/8443/"),
    ] {
        assert_eq!(expand_connect_udp_template(tpl, host, port).unwrap(), exp);
    }
    for (tpl, host, port) in [
        ("/{target_host}/{target_port}", "example.com", 0),
        ("/{target_host}/{target_port}", "", 443),
        ("/{target_host}/only", "example.com", 443),
        ("/{unknown}/{target_port}", "example.com", 443),
        ("/{target_host/{target_port}", "example.com", 443),
    ] {
        assert_eq!(expand_connect_udp_template(tpl, host, port), Err(H3Error::InvalidPseudoHeader));
    }
}

#[test]
fn masque_end_to_end_connect_udp_and_connect_ip_over_h3_connection() {
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true);
    let (mut cli, mut srv, mut c_ctrl, mut s_ctrl) = (H3Connection::new_client_established(cfg), H3Connection::new_established(cfg), Vec::new(), Vec::new());
    cli.encode_local_control_stream(&mut c_ctrl).unwrap();
    srv.encode_local_control_stream(&mut s_ctrl).unwrap();
    let (_, n_c) = srv.open_uni_stream(2, &c_ctrl).unwrap();
    srv.feed_control_frame(&c_ctrl[n_c..]).unwrap();
    let (_, n_s) = cli.open_uni_stream(3, &s_ctrl).unwrap();
    cli.feed_control_frame(&s_ctrl[n_s..]).unwrap();

    let path = expand_connect_udp_template("/.well-known/masque/udp/{target_host}/{target_port}/", "192.0.2.6", 443).unwrap();
    let resp_hdrs = masque_response_headers();
    let (mut req0, mut resp0) = (Vec::new(), Vec::new());
    cli.encode_headers(0, &connect_udp_request_headers(b"proxy.example", path.as_bytes()), &mut req0, None).unwrap();
    let (H3Event::RequestHeaders { stream_id: 0, head, .. }, _) = srv.feed_request_frame(0, &req0, false).unwrap() else { panic!("expected RequestHeaders") };
    assert_eq!(head.protocol(srv.header_scratch()), Some(PROTOCOL_CONNECT_UDP));
    srv.encode_headers(0, &resp_hdrs, &mut resp0, None).unwrap();
    cli.feed_response_frame(0, &resp0, false).unwrap();

    let mut h3_masque_dg = Vec::new();
    encode_h3_masque_datagram(0, MASQUE_CONTEXT_ID_ZERO, b"dns-query", &mut h3_masque_dg).unwrap();
    let H3Event::Datagram { stream_id: 0, payload } = srv.feed_datagram(&h3_masque_dg).unwrap() else { panic!("expected Datagram") };
    assert_eq!(decode_masque_context_zero(payload).unwrap(), Some(b"dns-query".as_slice()));

    let (mut req4, mut resp4) = (Vec::new(), Vec::new());
    cli.encode_headers(4, &connect_ip_request_headers(b"vpn.example", b"/.well-known/masque/ip/*/*/"), &mut req4, None).unwrap();
    srv.feed_request_frame(4, &req4, false).unwrap();
    srv.encode_headers(4, &resp_hdrs, &mut resp4, None).unwrap();
    cli.feed_response_frame(4, &resp4, false).unwrap();

    let assigned = [AssignedAddress { request_id: 0, addr: V4(10, 20, 30, 40), prefix_len: 32 }];
    let (mut assign_cap_wire, mut got_assigned) = (Vec::new(), Vec::new());
    encode_address_assign(&assigned, &mut assign_cap_wire).unwrap();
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

#[test]
fn masque_and_ip_capsule_error_paths_return_specific_errors() {
    // 1. Odd/unaligned stream ID for H3 MASQUE datagram (quarter stream ID must be bidi client stream, divisible by 4).
    let mut out = Vec::new();
    assert_eq!(encode_h3_masque_datagram(1, MASQUE_CONTEXT_ID_ZERO, b"x", &mut out), Err(H3Error::IdError));
    assert_eq!(encode_h3_masque_datagram(2, MASQUE_CONTEXT_ID_ZERO, b"x", &mut out), Err(H3Error::IdError));

    // 2. Truncated/empty context ID in decode_masque_context_zero -> FrameError.
    assert_eq!(decode_masque_context_zero(&[]), Err(H3Error::FrameError));
    // Non-zero context ID returns Ok(None).
    assert_eq!(decode_masque_context_zero(&[0x01, b'a', b'b']), Ok(None));

    // 3. Malformed IP capsules (truncated / invalid IP version / bad prefix len) -> CapsuleError.
    let bad_assign = marbhttp_h3::Capsule::Unknown { capsule_type: marbhttp_h3::CAPSULE_TYPE_ADDRESS_ASSIGN, value: &[0x00, 0x04, 10, 0] };
    assert_eq!(decode_ip_capsule(bad_assign).err(), Some(H3Error::CapsuleError));
    let bad_ver = marbhttp_h3::Capsule::Unknown { capsule_type: marbhttp_h3::CAPSULE_TYPE_ADDRESS_REQUEST, value: &[0x00, 0x05, 10, 0, 0, 1, 32] };
    assert_eq!(decode_ip_capsule(bad_ver).err(), Some(H3Error::CapsuleError));
    let bad_route = marbhttp_h3::Capsule::Unknown { capsule_type: marbhttp_h3::CAPSULE_TYPE_ROUTE_ADVERTISEMENT, value: &[0x04, 10, 0, 0, 1] };
    assert_eq!(decode_ip_capsule(bad_route).err(), Some(H3Error::CapsuleError));
}

#[test]
fn masque_connect_udp_server_parser_roundtrips_ipv6_and_smuggling_guards() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    // 1. Round-trips with expand_connect_udp_template across path, query, and reversed variable templates.
    let templates = ["/.well-known/masque/udp/{target_host}/{target_port}/", "/masque?h={target_host}&p={target_port}", "/udp/{target_port}/{target_host}"];
    let cases = [
        ("192.0.2.6", 443u16, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 6)))),
        ("2001:db8::1", 53, Some(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()))),
        ("dns.example.com", 1, None),
        ("sub-1.example.org", 65535, None),
    ];
    for tpl in templates {
        for (host, port, expected_ip) in cases {
            let expanded = expand_connect_udp_template(tpl, host, port).unwrap();
            let parsed = parse_connect_udp_template(tpl, &expanded).unwrap();
            assert_eq!(parsed, ConnectUdpTarget { host: host.to_string(), port });
            assert_eq!(parsed.ip(), expected_ip);
        }
    }

    // 2. Bracketed and percent-encoded IPv6 host forms normalize to canonical IPv6 address.
    let tpl = "/.well-known/masque/udp/{target_host}/{target_port}/";
    let p_br = parse_connect_udp_template(tpl, "/.well-known/masque/udp/[2001:db8::42]/443/").unwrap();
    assert_eq!(p_br, ConnectUdpTarget { host: "2001:db8::42".to_string(), port: 443 });
    assert_eq!(p_br.ip(), Some(IpAddr::V6("2001:db8::42".parse::<Ipv6Addr>().unwrap())));
    let p_pct = parse_connect_udp_template(tpl, "/.well-known/masque/udp/%5B2001%3Adb8%3A%3A42%5D/443/").unwrap();
    assert_eq!(p_pct, p_br);

    // 3. End-to-end parse_connect_udp_request over H3Connection.
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true);
    let (mut cli, mut srv, mut c_ctrl, mut s_ctrl) = (H3Connection::new_client_established(cfg), H3Connection::new_established(cfg), Vec::new(), Vec::new());
    cli.encode_local_control_stream(&mut c_ctrl).unwrap();
    srv.encode_local_control_stream(&mut s_ctrl).unwrap();
    let (_, n_c) = srv.open_uni_stream(2, &c_ctrl).unwrap();
    srv.feed_control_frame(&c_ctrl[n_c..]).unwrap();
    let (_, n_s) = cli.open_uni_stream(3, &s_ctrl).unwrap();
    cli.feed_control_frame(&s_ctrl[n_s..]).unwrap();
    let target_path = expand_connect_udp_template(tpl, "2001:db8::9", 8443).unwrap();
    let mut req_wire = Vec::new();
    cli.encode_headers(0, &connect_udp_request_headers(b"proxy.example", target_path.as_bytes()), &mut req_wire, None).unwrap();
    let (H3Event::RequestHeaders { head, .. }, _) = srv.feed_request_frame(0, &req_wire, false).unwrap() else { panic!("expected RequestHeaders") };
    assert_eq!(parse_connect_udp_request(tpl, &head, srv.header_scratch()).unwrap(), ConnectUdpTarget { host: "2001:db8::9".to_string(), port: 8443 });

    // Non-connect-udp requests (GET or connect-ip) are rejected.
    let mut get_wire = Vec::new();
    cli.encode_headers(4, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"proxy.example"), (b":path", target_path.as_bytes())], &mut get_wire, None).unwrap();
    let (H3Event::RequestHeaders { head: get_head, .. }, _) = srv.feed_request_frame(4, &get_wire, true).unwrap() else { panic!("expected RequestHeaders") };
    assert_eq!(parse_connect_udp_request(tpl, &get_head, srv.header_scratch()), Err(H3Error::InvalidPseudoHeader));
    let mut ip_wire = Vec::new();
    cli.encode_headers(8, &connect_ip_request_headers(b"proxy.example", target_path.as_bytes()), &mut ip_wire, None).unwrap();
    let (H3Event::RequestHeaders { head: ip_head, .. }, _) = srv.feed_request_frame(8, &ip_wire, false).unwrap() else { panic!("expected RequestHeaders") };
    assert_eq!(parse_connect_udp_request(tpl, &ip_head, srv.header_scratch()), Err(H3Error::InvalidPseudoHeader));

    // 4. Duplicate/missing template variables rejected in both expand and parse; adjacent variables rejected in parse.
    for dup_tpl in [
        "/.well-known/masque/udp/{target_host}/{target_host}/{target_port}/",
        "/.well-known/masque/udp/{target_host}/{target_port}/{target_port}/",
        "/.well-known/masque/udp/{target_host}/",
        "/.well-known/masque/udp/{target_port}/",
    ] {
        assert_eq!(expand_connect_udp_template(dup_tpl, "example.com", 443), Err(H3Error::InvalidPseudoHeader));
        assert_eq!(parse_connect_udp_template(dup_tpl, "/.well-known/masque/udp/example.com/443/"), Err(H3Error::InvalidPseudoHeader));
    }
    assert_eq!(parse_connect_udp_template("/.well-known/masque/udp/{target_host}{target_port}/", "/.well-known/masque/udp/example.com443/"), Err(H3Error::InvalidPseudoHeader));

    // 5. Invalid ports, path smuggling, traversal, and malformed percent-encoding rejected.
    for bad_target in [
        "/.well-known/masque/udp/192.0.2.6/0/",
        "/.well-known/masque/udp/192.0.2.6/65536/",
        "/.well-known/masque/udp/192.0.2.6/0443/",
        "/.well-known/masque/udp/192.0.2.6/443a/",
        "/.well-known/masque/udp/192.0.2.6/+443/",
        "/.well-known/masque/udp/192.0.2.6//",
        "/.well-known/masque/udp/../443/",
        "/.well-known/masque/udp/%2e%2e/443/",
        "/.well-known/masque/udp/evil.com%2fadmin/443/",
        "/.well-known/masque/udp/evil.com%3Ffoo=1/443/",
        "/.well-known/masque/udp/evil.com%23frag/443/",
        "/.well-known/masque/udp/user%40evil.com/443/",
        "/.well-known/masque/udp/evil.com:80/443/",
        "/.well-known/masque/udp/evil.com%00/443/",
        "/.well-known/masque/udp/evil%2/443/",
        "/.well-known/masque/udp/evil%ZZ/443/",
        "/.well-known/masque/udp/[not-an-ipv6]/443/",
        "/.well-known/masque/udp//443/",
        "/other-prefix/192.0.2.6/443/",
        "/.well-known/masque/udp/192.0.2.6/443/extra",
    ] {
        assert_eq!(parse_connect_udp_template(tpl, bad_target), Err(H3Error::InvalidPseudoHeader), "must reject {bad_target}");
    }
}
