use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use marbhttp_h3::masque::*;
use marbhttp_h3::*;

const V4: fn(u8, u8, u8, u8) -> IpAddr = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
const V6: fn(u16, u16, u16, u16, u16, u16, u16, u16) -> IpAddr = |a, b, c, d, e, f, g, h| IpAddr::V6(Ipv6Addr::new(a, b, c, d, e, f, g, h));

fn setup_masque_pair() -> (H3Connection, H3Connection) {
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true);
    let (mut cli, mut srv, mut cw, mut sw) = (H3Connection::new_client_established(cfg), H3Connection::new_established(cfg), Vec::new(), Vec::new());
    cli.encode_local_control_stream(&mut cw).unwrap();
    srv.encode_local_control_stream(&mut sw).unwrap();
    srv.feed_control_frame(&cw[1..]).unwrap();
    cli.feed_control_frame(&sw[1..]).unwrap();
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
    fn dec(w: &[u8]) -> IpCapsule<'_> {
        decode_ip_capsule(decode_capsule(w, 1024).unwrap().0).unwrap()
    }
    let (mut assign_wire, mut req_wire, mut route_wire) = (Vec::new(), Vec::new(), Vec::new());
    encode_address_assign(&[AssignedAddress { request_id: 1, addr: V4(192, 0, 2, 10), prefix_len: 32 }], &mut assign_wire).unwrap();
    encode_address_request(&[RequestedAddress { request_id: 2, addr: V4(10, 0, 0, 0), prefix_len: 24 }], &mut req_wire).unwrap();
    encode_route_advertisement(&[IpAddressRange { start: V4(10, 0, 0, 0), end: V4(10, 0, 0, 255), ip_protocol: 0 }], &mut route_wire).unwrap();
    let (ip_a, ip_b) = (dec(&assign_wire), dec(&assign_wire));
    assert_eq!(ip_a, ip_b);
    let (IpCapsule::AddressAssign(mut iter_a), IpCapsule::AddressAssign(iter_b)) = (ip_a, ip_b) else { panic!("expected AddressAssign") };
    assert!(iter_a == iter_b && iter_a.next().is_some() && iter_a != iter_b);
    assert!(dec(&req_wire) == dec(&req_wire) && dec(&route_wire) == dec(&route_wire) && dec(&req_wire) != dec(&route_wire));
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
    let cap_false =
        [(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", PROTOCOL_CONNECT_IP), (b":scheme", b"https"), (b":authority", b"vpn.example"), (b":path", path.as_bytes()), (b"capsule-protocol", b"?0")];
    let wrong_proto = connect_udp_request_headers(b"vpn.example", path.as_bytes());
    for (sid, hdrs) in [(4u64, no_cap.as_slice()), (8, &cap_false), (12, &wrong_proto)] {
        let h = feed_req_hdrs(&mut cli, &mut srv, sid, hdrs, false);
        assert_eq!(parse_connect_ip_request(tpl, &h, srv.header_scratch()), Err(H3Error::InvalidPseudoHeader));
    }
}

#[test]
fn masque_connect_ip_packet_validation_ttl_decrement_and_route_matching() {
    let mut v4 = make_ipv4_packet([10, 0, 0, 1], [192, 0, 2, 10], 17, 64, &[], b"hello");
    assert_eq!(validate_ip_packet(&v4).unwrap(), IpPacketInfo { version: 4, header_len: 20, total_len: 25, src: V4(10, 0, 0, 1), dst: V4(192, 0, 2, 10), ip_protocol: 17, ttl: 64 });
    let dec = decrement_ip_ttl(&mut v4).unwrap();
    assert_eq!((dec.ttl, validate_ip_packet(&v4).unwrap()), (63, dec));

    let mut v4_opt = make_ipv4_packet([10, 0, 0, 2], [192, 0, 2, 20], 6, 10, &[1, 1, 1, 1], b"opt");
    assert_eq!((validate_ip_packet(&v4_opt).unwrap().header_len, decrement_ip_ttl(&mut v4_opt).unwrap().ttl, validate_ip_packet(&v4_opt).unwrap().ttl), (24, 9, 9));

    let mut v4_wrap = make_ipv4_packet([0, 0, 0, 0], [0, 0, 0, 0], 0, 2, &[], &[]);
    let (want_sum, cur_sum) = (!0xfeffu16, !u16::from_be_bytes([v4_wrap[10], v4_wrap[11]]));
    let id_val = if want_sum >= cur_sum { want_sum - cur_sum } else { (0xffff - cur_sum) + want_sum };
    v4_wrap[4..6].copy_from_slice(&id_val.to_be_bytes());
    v4_wrap[10..12].copy_from_slice(&[0, 0]);
    let csum = ipv4_checksum(&v4_wrap[..20]);
    v4_wrap[10..12].copy_from_slice(&csum.to_be_bytes());
    assert_eq!((csum, decrement_ip_ttl(&mut v4_wrap).unwrap().ttl, u16::from_be_bytes([v4_wrap[10], v4_wrap[11]]), validate_ip_packet(&v4_wrap).unwrap().ttl), (0xfeff, 1, 0x0000, 1));
    let snap = v4_wrap.clone();
    assert_eq!((decrement_ip_ttl(&mut v4_wrap), v4_wrap), (Err(IpPacketError::TtlExpired), snap));

    let (src6, dst6) = (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
    let mut v6 = make_ipv6_packet(src6.octets(), dst6.octets(), 17, 2, b"v6data");
    let info6 = validate_ip_packet(&v6).unwrap();
    assert_eq!((info6.version, info6.header_len, info6.total_len, info6.src, info6.dst, info6.ip_protocol, info6.ttl), (6, 40, 46, IpAddr::V6(src6), IpAddr::V6(dst6), 17, 2));
    assert_eq!(decrement_ip_ttl(&mut v6).unwrap().ttl, 1);
    let snap6 = v6.clone();
    assert_eq!((decrement_ip_ttl(&mut v6), v6), (Err(IpPacketError::TtlExpired), snap6));

    let (mut bad_ihl, mut bad_len, mut bad_csum) =
        (make_ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], 6, 64, &[], &[]), make_ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], 6, 64, &[], &[]), make_ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], 6, 64, &[], &[]));
    (bad_ihl[0], bad_csum[10]) = (0x44, bad_csum[10] ^ 0xff);
    bad_len.push(0);
    for (pkt, exp) in [
        (&[][..], IpPacketError::Truncated),
        (&[0x45; 19], IpPacketError::Truncated),
        (&[0x60; 39], IpPacketError::Truncated),
        (&[0x50; 20], IpPacketError::UnsupportedVersion),
        (&bad_ihl, IpPacketError::InvalidHeaderLength),
        (&bad_len, IpPacketError::LengthMismatch),
        (&bad_csum, IpPacketError::InvalidChecksum),
    ] {
        assert_eq!(validate_ip_packet(pkt), Err(exp));
    }
    assert!(!format!("{}", IpPacketError::TtlExpired).is_empty());

    let r4 = IpAddressRange { start: V4(10, 0, 0, 1), end: V4(10, 0, 0, 10), ip_protocol: 0 };
    let r4_tcp = IpAddressRange { ip_protocol: 6, ..r4 };
    assert!(r4.matches(V4(10, 0, 0, 1), 6) && r4.matches(V4(10, 0, 0, 10), 17) && !r4.matches(V4(10, 0, 0, 11), 6) && !r4.matches(IpAddr::V6(src6), 6));
    assert!(r4_tcp.matches(V4(10, 0, 0, 5), 6) && !r4_tcp.matches(V4(10, 0, 0, 5), 17));
    let (a4, a6) = (AssignedAddress { request_id: 1, addr: V4(192, 0, 2, 0), prefix_len: 24 }, AssignedAddress { request_id: 2, addr: V6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), prefix_len: 32 });
    assert!(a4.contains(V4(192, 0, 2, 0)) && a4.contains(V4(192, 0, 2, 255)) && !a4.contains(V4(192, 0, 3, 0)) && !a4.contains(IpAddr::V6(src6)));
    assert!(a6.contains(IpAddr::V6(src6)) && !a6.contains(V6(0x2001, 0xdb9, 0, 0, 0, 0, 0, 1)) && !a6.contains(V4(192, 0, 2, 1)));
}

#[test]
fn masque_connect_ip_icmpv4_and_icmpv6_builders_checksums_and_truncation() {
    let proxy_v4 = Ipv4Addr::new(192, 0, 2, 254);
    let client_v4 = [10, 0, 0, 5];
    let remote_v4 = [198, 51, 100, 42];
    // Odd-length payload to exercise RFC 1071 odd-byte checksum folding.
    let invoking_v4 = make_ipv4_packet(client_v4, remote_v4, 17, 1, &[], b"odd-payload!");

    let mut out = Vec::new();
    let te_len = build_icmpv4_time_exceeded(proxy_v4, &invoking_v4, &mut out).unwrap();
    assert_eq!(te_len, out.len());
    let info = parse_icmp_error_packet(&out).unwrap();
    assert_eq!(info.outer.version, 4);
    assert_eq!(info.outer.src, IpAddr::V4(proxy_v4));
    assert_eq!(info.outer.dst, IpAddr::V4(Ipv4Addr::from(client_v4)));
    assert_eq!(info.outer.ip_protocol, IP_PROTOCOL_ICMPV4);
    assert_eq!(info.icmp_type, ICMPV4_TYPE_TIME_EXCEEDED);
    assert_eq!(info.icmp_code, 0);
    assert_eq!(info.rest_of_header, [0, 0, 0, 0]);
    assert_eq!(info.invoking.src, IpAddr::V4(Ipv4Addr::from(client_v4)));
    assert_eq!(info.invoking.dst, IpAddr::V4(Ipv4Addr::from(remote_v4)));
    assert_eq!(info.invoking.ip_protocol, 17);

    // Fragmentation Needed with Next-Hop MTU.
    out.clear();
    let fn_len = build_icmpv4_fragmentation_needed(proxy_v4, &invoking_v4, 1280, &mut out).unwrap();
    assert_eq!(fn_len, out.len());
    let fn_info = parse_icmp_error_packet(&out).unwrap();
    assert_eq!(fn_info.icmp_type, ICMPV4_TYPE_DEST_UNREACHABLE);
    assert_eq!(fn_info.icmp_code, ICMPV4_CODE_FRAGMENTATION_NEEDED);
    assert_eq!(u16::from_be_bytes([fn_info.rest_of_header[2], fn_info.rest_of_header[3]]), 1280);

    // Destination Unreachable (e.g., code 1 = Host Unreachable).
    out.clear();
    let du_len = build_icmpv4_dest_unreachable(proxy_v4, &invoking_v4, 1, &mut out).unwrap();
    assert_eq!(du_len, out.len());
    let du_info = parse_icmp_error_packet(&out).unwrap();
    assert_eq!(du_info.icmp_type, ICMPV4_TYPE_DEST_UNREACHABLE);
    assert_eq!(du_info.icmp_code, 1);
    assert_eq!(du_info.rest_of_header, [0, 0, 0, 0]);

    // Oversized invoking IPv4 packet must truncate cleanly to ICMPV4_MAX_PACKET_LEN (576 B).
    let big_v4 = make_ipv4_packet(client_v4, remote_v4, 6, 1, &[], &[0xabu8; 1000]);
    out.clear();
    let big_len = build_icmpv4_time_exceeded(proxy_v4, &big_v4, &mut out).unwrap();
    assert_eq!(big_len, ICMPV4_MAX_PACKET_LEN);
    assert_eq!(parse_icmp_error_packet(&out).unwrap().invoking.dst, IpAddr::V4(Ipv4Addr::from(remote_v4)));

    // BufferTooSmall error when fixed output sink is insufficient.
    let mut tiny_buf = [0u8; 20];
    let mut tiny = SliceSink::new(&mut tiny_buf);
    assert_eq!(build_icmpv4_time_exceeded(proxy_v4, &invoking_v4, &mut tiny), Err(IpPacketError::BufferTooSmall));
    assert_eq!(tiny.as_slice().len(), 0);

    // ICMPv6 builders: Time Exceeded, Packet Too Big, Destination Unreachable, and 1280-byte truncation.
    let proxy_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xff);
    let client_v6 = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1).octets();
    let remote_v6 = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 9).octets();
    let invoking_v6 = make_ipv6_packet(client_v6, remote_v6, 17, 1, b"v6-odd-data");

    let mut out6 = Vec::new();
    let ptb_len = build_icmpv6_packet_too_big(proxy_v6, &invoking_v6, 1280, &mut out6).unwrap();
    assert_eq!(ptb_len, out6.len());
    let ptb_info = parse_icmp_error_packet(&out6).unwrap();
    assert_eq!(ptb_info.outer.version, 6);
    assert_eq!(ptb_info.outer.src, IpAddr::V6(proxy_v6));
    assert_eq!(ptb_info.outer.dst, IpAddr::V6(Ipv6Addr::from(client_v6)));
    assert_eq!(ptb_info.outer.ip_protocol, IP_PROTOCOL_ICMPV6);
    assert_eq!(ptb_info.icmp_type, ICMPV6_TYPE_PACKET_TOO_BIG);
    assert_eq!(ptb_info.icmp_code, 0);
    assert_eq!(u32::from_be_bytes(ptb_info.rest_of_header), 1280);
    assert_eq!(ptb_info.invoking.src, IpAddr::V6(Ipv6Addr::from(client_v6)));
    assert_eq!(ptb_info.invoking.dst, IpAddr::V6(Ipv6Addr::from(remote_v6)));

    out6.clear();
    let te6_len = build_icmpv6_time_exceeded(proxy_v6, &invoking_v6, &mut out6).unwrap();
    assert_eq!(te6_len, out6.len());
    assert_eq!(parse_icmp_error_packet(&out6).unwrap().icmp_type, ICMPV6_TYPE_TIME_EXCEEDED);

    out6.clear();
    let du6_len = build_icmpv6_dest_unreachable(proxy_v6, &invoking_v6, 1, &mut out6).unwrap();
    assert_eq!(du6_len, out6.len());
    let du6_info = parse_icmp_error_packet(&out6).unwrap();
    assert_eq!((du6_info.icmp_type, du6_info.icmp_code), (ICMPV6_TYPE_DEST_UNREACHABLE, 1));

    let big_v6 = make_ipv6_packet(client_v6, remote_v6, 6, 1, &[0xcdu8; 1500]);
    out6.clear();
    let big6_len = build_icmpv6_packet_too_big(proxy_v6, &big_v6, 1280, &mut out6).unwrap();
    assert_eq!(big6_len, ICMPV6_MAX_PACKET_LEN);
    assert_eq!(u32::from_be_bytes(parse_icmp_error_packet(&out6).unwrap().rest_of_header), 1280);

    // Version mismatch on invoking packet must be rejected.
    out.clear();
    out6.clear();
    assert_eq!(build_icmpv4_time_exceeded(proxy_v4, &invoking_v6, &mut out), Err(IpPacketError::UnsupportedVersion));
    assert_eq!(build_icmpv6_time_exceeded(proxy_v6, &invoking_v4, &mut out6), Err(IpPacketError::UnsupportedVersion));
}

#[test]
fn masque_connect_ip_icmp_tunneled_validation_blocks_spoofing() {
    let proxy_v4 = Ipv4Addr::new(192, 0, 2, 254);
    let client_a_v4 = [10, 0, 0, 10];
    let client_b_v4 = [10, 0, 0, 20];
    let allowed_dst_v4 = [198, 51, 100, 5];
    let forbidden_dst_v4 = [203, 0, 113, 9];

    let assigned_a = [AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::from(client_a_v4)), prefix_len: 32 }];
    let routes_a = [IpAddressRange { start: V4(198, 51, 100, 0), end: V4(198, 51, 100, 255), ip_protocol: 17 }];

    // Valid ICMPv4 error for client A's assigned IP and allowed UDP route.
    let invoking_ok = make_ipv4_packet(client_a_v4, allowed_dst_v4, 17, 1, &[], b"udp-datagram");
    let mut pkt = Vec::new();
    build_icmpv4_time_exceeded(proxy_v4, &invoking_ok, &mut pkt).unwrap();
    let validated = validate_tunneled_icmp_error(&pkt, &assigned_a, &routes_a).unwrap();
    assert_eq!(validated.invoking.src, IpAddr::V4(Ipv4Addr::from(client_a_v4)));

    // Corrupted ICMP checksum must be rejected.
    let mut bad_csum = pkt.clone();
    bad_csum[22] ^= 0xff;
    assert_eq!(parse_icmp_error_packet(&bad_csum), Err(IpPacketError::InvalidIcmpChecksum));

    // Spoofed invoking packet: outer dst is client A, but embedded invoking src is client B.
    let invoking_b = make_ipv4_packet(client_b_v4, allowed_dst_v4, 17, 1, &[], b"victim-flow");
    let mut spoof_icmp = Vec::with_capacity(8 + invoking_b.len());
    spoof_icmp.extend_from_slice(&[ICMPV4_TYPE_TIME_EXCEEDED, 0, 0, 0, 0, 0, 0, 0]);
    spoof_icmp.extend_from_slice(&invoking_b);
    let csum = marbhttp_h3::ipv4_checksum(&spoof_icmp);
    spoof_icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    let spoofed_pkt = make_ipv4_packet(proxy_v4.octets(), client_a_v4, IP_PROTOCOL_ICMPV4, 64, &[], &spoof_icmp);
    assert_eq!(validate_tunneled_icmp_error(&spoofed_pkt, &assigned_a, &routes_a), Err(IpPacketError::SpoofedInvokingPacket));

    // Unassigned client IP (outer dst == invoking src == client B, which is NOT assigned to client A).
    pkt.clear();
    build_icmpv4_time_exceeded(proxy_v4, &invoking_b, &mut pkt).unwrap();
    assert_eq!(validate_tunneled_icmp_error(&pkt, &assigned_a, &routes_a), Err(IpPacketError::SpoofedInvokingPacket));

    // Unauthorized destination route (invoking dst outside routes_a).
    let invoking_bad_dst = make_ipv4_packet(client_a_v4, forbidden_dst_v4, 17, 1, &[], b"unrouted");
    pkt.clear();
    build_icmpv4_time_exceeded(proxy_v4, &invoking_bad_dst, &mut pkt).unwrap();
    assert_eq!(validate_tunneled_icmp_error(&pkt, &assigned_a, &routes_a), Err(IpPacketError::SpoofedInvokingPacket));

    // Unauthorized protocol (TCP = 6 when route only authorizes UDP = 17).
    let invoking_bad_proto = make_ipv4_packet(client_a_v4, allowed_dst_v4, 6, 1, &[], b"tcp-seg!");
    pkt.clear();
    build_icmpv4_time_exceeded(proxy_v4, &invoking_bad_proto, &mut pkt).unwrap();
    assert_eq!(validate_tunneled_icmp_error(&pkt, &assigned_a, &routes_a), Err(IpPacketError::SpoofedInvokingPacket));

    // Non-error ICMP (Echo Request type 8) must fail with NotIcmpError.
    let mut echo = vec![8u8, 0, 0, 0, 0, 1, 0, 1];
    let echo_csum = marbhttp_h3::ipv4_checksum(&echo);
    echo[2..4].copy_from_slice(&echo_csum.to_be_bytes());
    let echo_pkt = make_ipv4_packet(proxy_v4.octets(), client_a_v4, IP_PROTOCOL_ICMPV4, 64, &[], &echo);
    assert_eq!(parse_icmp_error_packet(&echo_pkt), Err(IpPacketError::NotIcmpError));

    // ICMPv6 spoofing validation: valid + corrupted checksum + mismatched invoking src.
    let proxy_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xff);
    let client_a_v6 = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1).octets();
    let client_b_v6 = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 2).octets();
    let remote_v6 = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 5).octets();
    let assigned_v6 = [AssignedAddress { request_id: 2, addr: IpAddr::V6(Ipv6Addr::from(client_a_v6)), prefix_len: 128 }];
    let routes_v6 = [IpAddressRange { start: V6(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0), end: V6(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0xffff), ip_protocol: 0 }];

    let inv6_ok = make_ipv6_packet(client_a_v6, remote_v6, 17, 1, b"hello-v6");
    let mut pkt6 = Vec::new();
    build_icmpv6_packet_too_big(proxy_v6, &inv6_ok, 1280, &mut pkt6).unwrap();
    assert_eq!(u32::from_be_bytes(validate_tunneled_icmp_error(&pkt6, &assigned_v6, &routes_v6).unwrap().rest_of_header), 1280);

    let mut bad6 = pkt6.clone();
    bad6[42] ^= 0x01;
    assert_eq!(parse_icmp_error_packet(&bad6), Err(IpPacketError::InvalidIcmpChecksum));

    let inv6_b = make_ipv6_packet(client_b_v6, remote_v6, 17, 1, b"spoof-v6");
    pkt6.clear();
    build_icmpv6_packet_too_big(proxy_v6, &inv6_b, 1280, &mut pkt6).unwrap();
    assert_eq!(validate_tunneled_icmp_error(&pkt6, &assigned_v6, &routes_v6), Err(IpPacketError::SpoofedInvokingPacket));

    for e in [IpPacketError::BufferTooSmall, IpPacketError::NotIcmpError, IpPacketError::InvalidIcmpChecksum, IpPacketError::InvalidInvokingPacket, IpPacketError::SpoofedInvokingPacket] {
        assert!(!format!("{e}").is_empty());
    }
}

#[test]
fn masque_direct_icmpv4_and_icmpv6_builders_and_errors() {
    use marbhttp_h3::masque::{
        build_icmpv4_dest_unreachable, build_icmpv4_error, build_icmpv4_fragmentation_needed, build_icmpv4_time_exceeded, build_icmpv6_dest_unreachable, build_icmpv6_error, build_icmpv6_packet_too_big,
        build_icmpv6_time_exceeded, parse_icmp_error_packet, Icmpv4Error, Icmpv6Error, IpPacketError,
    };
    use marbhttp_h3::SliceSink;

    let proxy_v4 = Ipv4Addr::new(192, 0, 2, 1);
    let cli_v4 = [192, 0, 2, 10];
    let dst_v4 = [198, 51, 100, 20];
    let inv4 = make_ipv4_packet(cli_v4, dst_v4, 17, 1, &[], b"udp-v4");

    let proxy_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let cli_v6 = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 10).octets();
    let dst_v6 = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 20).octets();
    let inv6 = make_ipv6_packet(cli_v6, dst_v6, 17, 1, b"udp-v6");

    // Direct ICMPv4 builders + generic build_icmpv4_error.
    let mut out = Vec::new();
    let n = build_icmpv4_time_exceeded(proxy_v4, &inv4, &mut out).unwrap();
    assert_eq!(n, out.len());
    let info = parse_icmp_error_packet(&out).unwrap();
    assert_eq!((info.version, info.icmp_type, info.icmp_code), (4, 11, 0));

    out.clear();
    build_icmpv4_fragmentation_needed(proxy_v4, &inv4, 1280, &mut out).unwrap();
    let info = parse_icmp_error_packet(&out).unwrap();
    assert_eq!((info.icmp_type, info.icmp_code, u16::from_be_bytes([info.rest_of_header[2], info.rest_of_header[3]])), (3, 4, 1280));

    out.clear();
    build_icmpv4_dest_unreachable(proxy_v4, &inv4, 13, &mut out).unwrap();
    let info = parse_icmp_error_packet(&out).unwrap();
    assert_eq!((info.icmp_type, info.icmp_code), (3, 13));

    out.clear();
    build_icmpv4_error(proxy_v4, &inv4, Icmpv4Error::TimeExceeded { code: 1 }, &mut out).unwrap();
    let info = parse_icmp_error_packet(&out).unwrap();
    assert_eq!((info.icmp_type, info.icmp_code), (11, 1));

    // Version mismatch & SliceSink BufferTooSmall rollback for ICMPv4.
    assert_eq!(build_icmpv4_time_exceeded(proxy_v4, &inv6, &mut Vec::new()), Err(IpPacketError::UnsupportedVersion));
    let mut tiny = [0u8; 16];
    let mut sink = SliceSink::new(&mut tiny);
    assert_eq!(build_icmpv4_time_exceeded(proxy_v4, &inv4, &mut sink), Err(IpPacketError::BufferTooSmall));
    assert!(sink.as_slice().is_empty());

    // Direct ICMPv6 builders + generic build_icmpv6_error.
    out.clear();
    build_icmpv6_time_exceeded(proxy_v6, &inv6, &mut out).unwrap();
    let info = parse_icmp_error_packet(&out).unwrap();
    assert_eq!((info.version, info.icmp_type, info.icmp_code), (6, 3, 0));

    out.clear();
    build_icmpv6_packet_too_big(proxy_v6, &inv6, 1350, &mut out).unwrap();
    let info = parse_icmp_error_packet(&out).unwrap();
    assert_eq!((info.icmp_type, info.icmp_code, u32::from_be_bytes(info.rest_of_header)), (2, 0, 1350));

    out.clear();
    build_icmpv6_dest_unreachable(proxy_v6, &inv6, 4, &mut out).unwrap();
    let info = parse_icmp_error_packet(&out).unwrap();
    assert_eq!((info.icmp_type, info.icmp_code), (1, 4));

    out.clear();
    build_icmpv6_error(proxy_v6, &inv6, Icmpv6Error::TimeExceeded { code: 1 }, &mut out).unwrap();
    let info = parse_icmp_error_packet(&out).unwrap();
    assert_eq!((info.icmp_type, info.icmp_code), (3, 1));

    // Version mismatch & SliceSink BufferTooSmall rollback for ICMPv6.
    assert_eq!(build_icmpv6_time_exceeded(proxy_v6, &inv4, &mut Vec::new()), Err(IpPacketError::UnsupportedVersion));
    let mut tiny6 = [0u8; 32];
    let mut sink6 = SliceSink::new(&mut tiny6);
    assert_eq!(build_icmpv6_time_exceeded(proxy_v6, &inv6, &mut sink6), Err(IpPacketError::BufferTooSmall));
    assert!(sink6.as_slice().is_empty());
}
