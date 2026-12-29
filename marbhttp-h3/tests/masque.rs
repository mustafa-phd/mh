use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use marbhttp_h3::masque::*;
use marbhttp_h3::*;

const V4: fn(u8, u8, u8, u8) -> IpAddr = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
const V6: fn(u16, u16, u16, u16, u16, u16, u16, u16) -> IpAddr = |a, b, c, d, e, f, g, h| IpAddr::V6(Ipv6Addr::new(a, b, c, d, e, f, g, h));

fn setup_masque_pair() -> (H3Connection, H3Connection) {
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true);
    let (mut cli, mut srv, mut c_ctrl, mut s_ctrl) = (H3Connection::new_client_established(cfg), H3Connection::new_established(cfg), Vec::new(), Vec::new());
    cli.encode_local_control_stream(&mut c_ctrl).unwrap();
    srv.encode_local_control_stream(&mut s_ctrl).unwrap();
    let (_, n_c) = srv.open_uni_stream(2, &c_ctrl).unwrap();
    srv.feed_control_frame(&c_ctrl[n_c..]).unwrap();
    let (_, n_s) = cli.open_uni_stream(3, &s_ctrl).unwrap();
    cli.feed_control_frame(&s_ctrl[n_s..]).unwrap();
    (cli, srv)
}

fn feed_req_hdrs(cli: &mut H3Connection, srv: &mut H3Connection, sid: u64, hdrs: &[(&[u8], &[u8])], fin: bool) -> H3RequestHead {
    let mut wire = Vec::new();
    cli.encode_headers(sid, hdrs, &mut wire, None).unwrap();
    let (H3Event::RequestHeaders { head, .. }, _) = srv.feed_request_frame(sid, &wire, fin).unwrap() else { panic!("expected RequestHeaders") };
    head
}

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
        ("/{target_host}/{target_port}\r\nX-Injected: 1", "example.com", 443),
        ("/{target_host}/{target_port}\0", "example.com", 443),
        ("/masque udp/{target_host}/{target_port}", "example.com", 443),
        ("/{target_host}/{target_port}#frag", "example.com", 443),
        ("/{target_host}\\{target_port}", "example.com", 443),
        ("/{target_host}{target_port}", "example.com", 443),
    ] {
        assert_eq!(expand_connect_udp_template(tpl, host, port), Err(H3Error::InvalidPseudoHeader));
    }
}

#[test]
fn masque_end_to_end_connect_udp_and_connect_ip_over_h3_connection() {
    let (mut cli, mut srv) = setup_masque_pair();
    let path = expand_connect_udp_template("/.well-known/masque/udp/{target_host}/{target_port}/", "192.0.2.6", 443).unwrap();
    let (resp_hdrs, mut resp) = (masque_response_headers(), Vec::new());
    let head = feed_req_hdrs(&mut cli, &mut srv, 0, &connect_udp_request_headers(b"proxy.example", path.as_bytes()), false);
    assert_eq!(head.protocol(srv.header_scratch()), Some(PROTOCOL_CONNECT_UDP));
    srv.encode_headers(0, &resp_hdrs, &mut resp, None).unwrap();
    cli.feed_response_frame(0, &resp, false).unwrap();

    let mut h3_masque_dg = Vec::new();
    encode_h3_masque_datagram(0, MASQUE_CONTEXT_ID_ZERO, b"dns-query", &mut h3_masque_dg).unwrap();
    let H3Event::Datagram { stream_id: 0, payload } = srv.feed_datagram(&h3_masque_dg).unwrap() else { panic!("expected Datagram") };
    assert_eq!(decode_masque_context_zero(payload).unwrap(), Some(b"dns-query".as_slice()));

    feed_req_hdrs(&mut cli, &mut srv, 4, &connect_ip_request_headers(b"vpn.example", b"/.well-known/masque/ip/*/*/"), false);
    resp.clear();
    srv.encode_headers(4, &resp_hdrs, &mut resp, None).unwrap();
    cli.feed_response_frame(4, &resp, false).unwrap();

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
    let mut out = Vec::new();
    for bad_sid in [1u64, 2] {
        assert_eq!(encode_h3_masque_datagram(bad_sid, MASQUE_CONTEXT_ID_ZERO, b"x", &mut out), Err(H3Error::IdError));
    }
    assert_eq!((decode_masque_context_zero(&[]), decode_masque_context_zero(&[0x01, b'a', b'b'])), (Err(H3Error::FrameError), Ok(None)));
    for (capsule_type, value) in [(CAPSULE_TYPE_ADDRESS_ASSIGN, &[0x00, 0x04, 10, 0][..]), (CAPSULE_TYPE_ADDRESS_REQUEST, &[0x00, 0x05, 10, 0, 0, 1, 32]), (CAPSULE_TYPE_ROUTE_ADVERTISEMENT, &[0x04, 10, 0, 0, 1])] {
        assert_eq!(decode_ip_capsule(Capsule::Unknown { capsule_type, value }).err(), Some(H3Error::CapsuleError));
    }
}

#[test]
fn masque_connect_udp_server_parser_roundtrips_ipv6_and_smuggling_guards() {
    let templates = ["/.well-known/masque/udp/{target_host}/{target_port}/", "/masque?h={target_host}&p={target_port}", "/udp/{target_port}/{target_host}"];
    let cases = [("192.0.2.6", 443u16, Some(V4(192, 0, 2, 6))), ("2001:db8::1", 53, Some(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()))), ("dns.example.com", 1, None), ("sub-1.example.org", 65535, None)];
    for tpl in templates {
        for (host, port, expected_ip) in cases {
            let parsed = parse_connect_udp_template(tpl, &expand_connect_udp_template(tpl, host, port).unwrap()).unwrap();
            assert_eq!((&parsed, parsed.ip()), (&ConnectUdpTarget { host: host.to_string(), port }, expected_ip));
        }
    }

    let tpl = "/.well-known/masque/udp/{target_host}/{target_port}/";
    let p_br = parse_connect_udp_template(tpl, "/.well-known/masque/udp/[2001:db8::42]/443/").unwrap();
    assert_eq!((&p_br, p_br.ip()), (&ConnectUdpTarget { host: "2001:db8::42".to_string(), port: 443 }, Some(IpAddr::V6("2001:db8::42".parse::<Ipv6Addr>().unwrap()))));
    assert_eq!(parse_connect_udp_template(tpl, "/.well-known/masque/udp/%5B2001%3Adb8%3A%3A42%5D/443/").unwrap(), p_br);

    let (mut cli, mut srv) = setup_masque_pair();
    let target_path = expand_connect_udp_template(tpl, "2001:db8::9", 8443).unwrap();
    let head = feed_req_hdrs(&mut cli, &mut srv, 0, &connect_udp_request_headers(b"proxy.example", target_path.as_bytes()), false);
    assert_eq!(parse_connect_udp_request(tpl, &head, srv.header_scratch()).unwrap(), ConnectUdpTarget { host: "2001:db8::9".to_string(), port: 8443 });

    for (sid, hdrs, fin) in [
        (4u64, &[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"proxy.example"), (b":path", target_path.as_bytes())][..], true),
        (8, &connect_ip_request_headers(b"proxy.example", target_path.as_bytes())[..], false),
    ] {
        let h = feed_req_hdrs(&mut cli, &mut srv, sid, hdrs, fin);
        assert_eq!(parse_connect_udp_request(tpl, &h, srv.header_scratch()), Err(H3Error::InvalidPseudoHeader));
    }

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

#[test]
fn ip_capsule_and_iterators_implement_partial_eq_eq() {
    let mut assign_wire = Vec::new();
    encode_address_assign(&[AssignedAddress { request_id: 1, addr: IpAddr::V4([192, 0, 2, 10].into()), prefix_len: 32 }], &mut assign_wire).unwrap();
    let (cap_a, _) = decode_capsule(&assign_wire, 1024).unwrap();
    let (cap_b, _) = decode_capsule(&assign_wire, 1024).unwrap();
    let (ip_a, ip_b) = (decode_ip_capsule(cap_a).unwrap(), decode_ip_capsule(cap_b).unwrap());
    assert_eq!(ip_a, ip_b);
    let (IpCapsule::AddressAssign(mut iter_a), IpCapsule::AddressAssign(iter_b)) = (ip_a, ip_b) else { panic!("expected AddressAssign") };
    assert_eq!(iter_a, iter_b);
    assert!(iter_a.next().is_some());
    assert_ne!(iter_a, iter_b);

    let mut req_wire = Vec::new();
    encode_address_request(&[RequestedAddress { request_id: 2, addr: IpAddr::V4([10, 0, 0, 0].into()), prefix_len: 24 }], &mut req_wire).unwrap();
    let (rcap_a, _) = decode_capsule(&req_wire, 1024).unwrap();
    let (rcap_b, _) = decode_capsule(&req_wire, 1024).unwrap();
    assert_eq!(decode_ip_capsule(rcap_a).unwrap(), decode_ip_capsule(rcap_b).unwrap());

    let mut route_wire = Vec::new();
    encode_route_advertisement(&[IpAddressRange { start: IpAddr::V4([10, 0, 0, 0].into()), end: IpAddr::V4([10, 0, 0, 255].into()), ip_protocol: 0 }], &mut route_wire).unwrap();
    let (rt_a, _) = decode_capsule(&route_wire, 1024).unwrap();
    let (rt_b, _) = decode_capsule(&route_wire, 1024).unwrap();
    assert_eq!(decode_ip_capsule(rt_a).unwrap(), decode_ip_capsule(rt_b).unwrap());
    assert_ne!(decode_ip_capsule(rcap_a).unwrap(), decode_ip_capsule(rt_a).unwrap());
}

fn ipv4_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, _) = hdr.as_chunks::<2>();
    for &c in chunks {
        sum += u16::from_be_bytes(c) as u32;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    !(sum as u16)
}

fn make_ipv4_packet(src: [u8; 4], dst: [u8; 4], proto: u8, ttl: u8, options: &[u8], payload: &[u8]) -> Vec<u8> {
    assert_eq!(options.len() % 4, 0);
    let ihl = 5 + options.len() / 4;
    let total_len = 20 + options.len() + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = (4 << 4) | (ihl as u8);
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = ttl;
    pkt[9] = proto;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    pkt[20..20 + options.len()].copy_from_slice(options);
    pkt[20 + options.len()..].copy_from_slice(payload);
    let csum = ipv4_checksum(&pkt[..20 + options.len()]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt
}

fn make_ipv6_packet(src: [u8; 16], dst: [u8; 16], next_hdr: u8, hop_limit: u8, payload: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0u8; 40 + payload.len()];
    pkt[0] = 6 << 4;
    pkt[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    pkt[6] = next_hdr;
    pkt[7] = hop_limit;
    pkt[8..24].copy_from_slice(&src);
    pkt[24..40].copy_from_slice(&dst);
    pkt[40..].copy_from_slice(payload);
    pkt
}

#[test]
fn masque_connect_ip_template_and_request_helpers() {
    let tpl = "/.well-known/masque/ip/{target}/{ipproto}/";
    for (target, proto, exp_path, exp_parsed) in [
        (None, None, "/.well-known/masque/ip/*/*/", ConnectIpTarget { target: None, ip_protocol: None }),
        (Some("*"), Some(6), "/.well-known/masque/ip/*/6/", ConnectIpTarget { target: None, ip_protocol: Some(6) }),
        (Some("192.0.2.1"), Some(17), "/.well-known/masque/ip/192.0.2.1/17/", ConnectIpTarget { target: Some("192.0.2.1".into()), ip_protocol: Some(17) }),
        (Some("2001:db8::1"), Some(0), "/.well-known/masque/ip/2001%3Adb8%3A%3A1/0/", ConnectIpTarget { target: Some("2001:db8::1".into()), ip_protocol: Some(0) }),
        (Some("[2001:db8::1]"), Some(255), "/.well-known/masque/ip/2001%3Adb8%3A%3A1/255/", ConnectIpTarget { target: Some("2001:db8::1".into()), ip_protocol: Some(255) }),
        (Some("192.0.2.0/24"), None, "/.well-known/masque/ip/192.0.2.0%2F24/*/", ConnectIpTarget { target: Some("192.0.2.0/24".into()), ip_protocol: None }),
        (Some("2001:db8::/32"), Some(58), "/.well-known/masque/ip/2001%3Adb8%3A%3A%2F32/58/", ConnectIpTarget { target: Some("2001:db8::/32".into()), ip_protocol: Some(58) }),
        (Some("vpn.example.com"), Some(6), "/.well-known/masque/ip/vpn.example.com/6/", ConnectIpTarget { target: Some("vpn.example.com".into()), ip_protocol: Some(6) }),
    ] {
        let path = expand_connect_ip_template(tpl, target, proto).unwrap();
        assert_eq!(path, exp_path);
        assert_eq!(parse_connect_ip_template(tpl, &path).unwrap(), exp_parsed);
    }

    assert_eq!(expand_connect_ip_template("/vpn", None, None).unwrap(), "/vpn");
    assert_eq!(parse_connect_ip_template("/vpn", "/vpn").unwrap(), ConnectIpTarget { target: None, ip_protocol: None });
    assert_eq!(parse_connect_ip_template("/vpn", "/other"), Err(H3Error::InvalidPseudoHeader));
    let rev = "/ip?p={ipproto}&t={target}";
    let rev_path = expand_connect_ip_template(rev, Some("198.51.100.0/24"), Some(6)).unwrap();
    assert_eq!(parse_connect_ip_template(rev, &rev_path).unwrap(), ConnectIpTarget { target: Some("198.51.100.0/24".into()), ip_protocol: Some(6) });
    assert_eq!(parse_connect_ip_template("/ip/{target}", "/ip/192.0.2.5").unwrap(), ConnectIpTarget { target: Some("192.0.2.5".into()), ip_protocol: None });
    assert_eq!(parse_connect_ip_template("/ip/{ipproto}", "/ip/17").unwrap(), ConnectIpTarget { target: None, ip_protocol: Some(17) });

    for (bad_tpl, bad_req) in [
        ("/ip/{target}{ipproto}", "/ip/*6"),
        ("/ip/{target}/{ipproto}", "/ip/*/06"),
        ("/ip/{target}/{ipproto}", "/ip/*/256"),
        ("/ip/{target}/{ipproto}", "/ip/192.0.2.1%2F24/*"),
        ("/ip/{target}/{ipproto}", "/ip/../*"),
        ("/ip/{target}/{ipproto}", "/ip/%2e%2e/*"),
        ("/ip/{target}/{ipproto}", "/ip/192.0.2.1%ZZ/*"),
        ("/ip/{target}/{ipproto}", "/ip/192.0.2.1?x=1/*"),
    ] {
        assert_eq!(parse_connect_ip_template(bad_tpl, bad_req), Err(H3Error::InvalidPseudoHeader));
    }

    let (mut cli, mut srv) = setup_masque_pair();
    let path = expand_connect_ip_template(tpl, Some("10.0.0.0/8"), Some(6)).unwrap();
    let head = feed_req_hdrs(&mut cli, &mut srv, 0, &connect_ip_request_headers(b"vpn.example", path.as_bytes()), false);
    assert_eq!(parse_connect_ip_request(tpl, &head, srv.header_scratch()).unwrap(), ConnectIpTarget { target: Some("10.0.0.0/8".into()), ip_protocol: Some(6) });

    let no_cap = [(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", PROTOCOL_CONNECT_IP), (b":scheme", b"https"), (b":authority", b"vpn.example"), (b":path", path.as_bytes())];
    let head_nocap = feed_req_hdrs(&mut cli, &mut srv, 4, &no_cap, false);
    assert_eq!(parse_connect_ip_request(tpl, &head_nocap, srv.header_scratch()), Err(H3Error::InvalidPseudoHeader));

    let cap_false =
        [(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", PROTOCOL_CONNECT_IP), (b":scheme", b"https"), (b":authority", b"vpn.example"), (b":path", path.as_bytes()), (b"capsule-protocol", b"?0")];
    let head_false = feed_req_hdrs(&mut cli, &mut srv, 8, &cap_false, false);
    assert_eq!(parse_connect_ip_request(tpl, &head_false, srv.header_scratch()), Err(H3Error::InvalidPseudoHeader));

    let wrong_proto = connect_udp_request_headers(b"vpn.example", path.as_bytes());
    let head_udp = feed_req_hdrs(&mut cli, &mut srv, 12, &wrong_proto, false);
    assert_eq!(parse_connect_ip_request(tpl, &head_udp, srv.header_scratch()), Err(H3Error::InvalidPseudoHeader));
}

#[test]
fn masque_connect_ip_packet_validation_ttl_decrement_and_route_matching() {
    let mut v4 = make_ipv4_packet([10, 0, 0, 1], [192, 0, 2, 10], 17, 64, &[], b"hello");
    let info = validate_ip_packet(&v4).unwrap();
    assert_eq!(info, IpPacketInfo { version: 4, header_len: 20, total_len: 25, src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), dst: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), ip_protocol: 17, ttl: 64 });
    let dec = decrement_ip_ttl(&mut v4).unwrap();
    assert_eq!(dec.ttl, 63);
    assert_eq!(validate_ip_packet(&v4).unwrap(), dec);

    let mut v4_opt = make_ipv4_packet([10, 0, 0, 2], [192, 0, 2, 20], 6, 10, &[1, 1, 1, 1], b"opt");
    assert_eq!(validate_ip_packet(&v4_opt).unwrap().header_len, 24);
    assert_eq!(decrement_ip_ttl(&mut v4_opt).unwrap().ttl, 9);
    assert_eq!(validate_ip_packet(&v4_opt).unwrap().ttl, 9);

    let mut v4_wrap = make_ipv4_packet([0, 0, 0, 0], [0, 0, 0, 0], 0, 2, &[], &[]);
    let cur = u16::from_be_bytes([v4_wrap[10], v4_wrap[11]]);
    let want_sum = !0xfeffu16;
    let cur_sum = !cur;
    let id_val = if want_sum >= cur_sum { want_sum - cur_sum } else { (0xffff - cur_sum) + want_sum };
    v4_wrap[4..6].copy_from_slice(&id_val.to_be_bytes());
    v4_wrap[10..12].copy_from_slice(&[0, 0]);
    let csum = ipv4_checksum(&v4_wrap[..20]);
    v4_wrap[10..12].copy_from_slice(&csum.to_be_bytes());
    assert_eq!(csum, 0xfeff);
    assert_eq!(decrement_ip_ttl(&mut v4_wrap).unwrap().ttl, 1);
    assert_eq!(u16::from_be_bytes([v4_wrap[10], v4_wrap[11]]), 0x0000);
    assert_eq!(validate_ip_packet(&v4_wrap).unwrap().ttl, 1);

    let snap = v4_wrap.clone();
    assert_eq!(decrement_ip_ttl(&mut v4_wrap), Err(IpPacketError::TtlExpired));
    assert_eq!(v4_wrap, snap);

    let src6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let dst6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    let mut v6 = make_ipv6_packet(src6.octets(), dst6.octets(), 17, 2, b"v6data");
    let info6 = validate_ip_packet(&v6).unwrap();
    assert_eq!((info6.version, info6.header_len, info6.total_len, info6.src, info6.dst, info6.ip_protocol, info6.ttl), (6, 40, 46, IpAddr::V6(src6), IpAddr::V6(dst6), 17, 2));
    assert_eq!(decrement_ip_ttl(&mut v6).unwrap().ttl, 1);
    let snap6 = v6.clone();
    assert_eq!(decrement_ip_ttl(&mut v6), Err(IpPacketError::TtlExpired));
    assert_eq!(v6, snap6);

    assert_eq!(validate_ip_packet(&[]), Err(IpPacketError::Truncated));
    assert_eq!(validate_ip_packet(&[0x45; 19]), Err(IpPacketError::Truncated));
    assert_eq!(validate_ip_packet(&[0x60; 39]), Err(IpPacketError::Truncated));
    assert_eq!(validate_ip_packet(&[0x50; 20]), Err(IpPacketError::UnsupportedVersion));
    let mut bad_ihl = make_ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], 6, 64, &[], &[]);
    bad_ihl[0] = 0x44;
    assert_eq!(validate_ip_packet(&bad_ihl), Err(IpPacketError::InvalidHeaderLength));
    let mut bad_len = make_ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], 6, 64, &[], &[]);
    bad_len.push(0);
    assert_eq!(validate_ip_packet(&bad_len), Err(IpPacketError::LengthMismatch));
    let mut bad_csum = make_ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], 6, 64, &[], &[]);
    bad_csum[10] ^= 0xff;
    assert_eq!(validate_ip_packet(&bad_csum), Err(IpPacketError::InvalidChecksum));
    assert!(!format!("{}", IpPacketError::TtlExpired).is_empty());

    let r4 = IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), end: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)), ip_protocol: 0 };
    assert!(r4.matches(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 6));
    assert!(r4.matches(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)), 17));
    assert!(!r4.matches(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 11)), 6));
    assert!(!r4.matches(IpAddr::V6(src6), 6));
    let r4_tcp = IpAddressRange { ip_protocol: 6, ..r4 };
    assert!(r4_tcp.matches(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 6));
    assert!(!r4_tcp.matches(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 17));

    let a4 = AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), prefix_len: 24 };
    assert!(a4.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0))));
    assert!(a4.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 255))));
    assert!(!a4.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 3, 0))));
    assert!(!a4.contains(IpAddr::V6(src6)));

    let a6 = AssignedAddress { request_id: 2, addr: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0)), prefix_len: 32 };
    assert!(a6.contains(IpAddr::V6(src6)));
    assert!(!a6.contains(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 1))));
    assert!(!a6.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
}
