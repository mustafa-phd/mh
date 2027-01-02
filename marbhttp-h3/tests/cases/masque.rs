extern crate alloc;

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use marbhttp_h3::masque::*;
use marbhttp_h3::*;

const V4: fn(u8, u8, u8, u8) -> IpAddr = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
const V6: fn(u16, u16, u16, u16, u16, u16, u16, u16) -> IpAddr = |a, b, c, d, e, f, g, h| IpAddr::V6(Ipv6Addr::new(a, b, c, d, e, f, g, h));

fn setup_masque_pair() -> (H3Connection, H3Connection) {
    let cfg = crate::common::h3_cfg().with_enable_connect_protocol(true).with_enable_h3_datagram(true);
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

fn build_parse_icmp(build: impl FnOnce(&mut Vec<u8>) -> Result<usize, IpPacketError>) -> (Vec<u8>, IcmpErrorInfo) {
    let mut out = Vec::new();
    let len = build(&mut out).unwrap();
    assert_eq!(len, out.len());
    let info = parse_icmp_error_packet(&out).unwrap();
    (out, info)
}

fn assert_icmp_buf_too_small<const N: usize>(build: impl FnOnce(&mut SliceSink<'_>) -> Result<usize, IpPacketError>) {
    let mut tiny = [0u8; N];
    let mut sink = SliceSink::new(&mut tiny);
    assert_eq!(build(&mut sink), Err(IpPacketError::BufferTooSmall));
    assert!(sink.as_slice().is_empty());
}

#[test]
fn masque_connect_ip_icmpv4_and_icmpv6_builders_checksums_and_truncation() {
    let (proxy_v4, client_v4, remote_v4) = (Ipv4Addr::new(192, 0, 2, 254), [10, 0, 0, 5], [198, 51, 100, 42]);
    // Odd-length payload to exercise RFC 1071 odd-byte checksum folding.
    let invoking_v4 = make_ipv4_packet(client_v4, remote_v4, 17, 1, &[], b"odd-payload!");

    let (_, info) = build_parse_icmp(|o| build_icmpv4_time_exceeded(proxy_v4, &invoking_v4, o));
    assert_eq!(
        (info.outer.version, info.outer.src, info.outer.dst, info.outer.ip_protocol, info.icmp_type, info.icmp_code, info.rest_of_header),
        (4, IpAddr::V4(proxy_v4), IpAddr::V4(Ipv4Addr::from(client_v4)), IP_PROTOCOL_ICMPV4, ICMPV4_TYPE_TIME_EXCEEDED, 0, [0, 0, 0, 0])
    );
    assert_eq!((info.invoking.src, info.invoking.dst, info.invoking.ip_protocol), (IpAddr::V4(Ipv4Addr::from(client_v4)), IpAddr::V4(Ipv4Addr::from(remote_v4)), 17));

    let (_, fn_info) = build_parse_icmp(|o| build_icmpv4_fragmentation_needed(proxy_v4, &invoking_v4, 1280, o));
    assert_eq!((fn_info.icmp_type, fn_info.icmp_code, u16::from_be_bytes([fn_info.rest_of_header[2], fn_info.rest_of_header[3]])), (ICMPV4_TYPE_DEST_UNREACHABLE, ICMPV4_CODE_FRAGMENTATION_NEEDED, 1280));

    let (_, du_info) = build_parse_icmp(|o| build_icmpv4_dest_unreachable(proxy_v4, &invoking_v4, 1, o));
    assert_eq!((du_info.icmp_type, du_info.icmp_code, du_info.rest_of_header), (ICMPV4_TYPE_DEST_UNREACHABLE, 1, [0, 0, 0, 0]));

    // Oversized invoking IPv4 packet must truncate cleanly to ICMPV4_MAX_PACKET_LEN (576 B).
    let big_v4 = make_ipv4_packet(client_v4, remote_v4, 6, 1, &[], &[0xabu8; 1000]);
    let (big_out, big_info) = build_parse_icmp(|o| build_icmpv4_time_exceeded(proxy_v4, &big_v4, o));
    assert_eq!((big_out.len(), big_info.invoking.dst), (ICMPV4_MAX_PACKET_LEN, IpAddr::V4(Ipv4Addr::from(remote_v4))));
    assert_icmp_buf_too_small::<20>(|s| build_icmpv4_time_exceeded(proxy_v4, &invoking_v4, s));

    // ICMPv6 builders: Time Exceeded, Packet Too Big, Destination Unreachable, and 1280-byte truncation.
    let proxy_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xff);
    let client_v6 = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1).octets();
    let remote_v6 = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 9).octets();
    let invoking_v6 = make_ipv6_packet(client_v6, remote_v6, 17, 1, b"v6-odd-data");

    let (_, ptb) = build_parse_icmp(|o| build_icmpv6_packet_too_big(proxy_v6, &invoking_v6, 1280, o));
    assert_eq!(
        (ptb.outer.version, ptb.outer.src, ptb.outer.dst, ptb.outer.ip_protocol, ptb.icmp_type, ptb.icmp_code, u32::from_be_bytes(ptb.rest_of_header)),
        (6, IpAddr::V6(proxy_v6), IpAddr::V6(Ipv6Addr::from(client_v6)), IP_PROTOCOL_ICMPV6, ICMPV6_TYPE_PACKET_TOO_BIG, 0, 1280)
    );
    assert_eq!((ptb.invoking.src, ptb.invoking.dst), (IpAddr::V6(Ipv6Addr::from(client_v6)), IpAddr::V6(Ipv6Addr::from(remote_v6))));

    assert_eq!(build_parse_icmp(|o| build_icmpv6_time_exceeded(proxy_v6, &invoking_v6, o)).1.icmp_type, ICMPV6_TYPE_TIME_EXCEEDED);
    let (_, du6) = build_parse_icmp(|o| build_icmpv6_dest_unreachable(proxy_v6, &invoking_v6, 1, o));
    assert_eq!((du6.icmp_type, du6.icmp_code), (ICMPV6_TYPE_DEST_UNREACHABLE, 1));

    let big_v6 = make_ipv6_packet(client_v6, remote_v6, 6, 1, &[0xcdu8; 1500]);
    let (big6_out, big6_info) = build_parse_icmp(|o| build_icmpv6_packet_too_big(proxy_v6, &big_v6, 1280, o));
    assert_eq!((big6_out.len(), u32::from_be_bytes(big6_info.rest_of_header)), (ICMPV6_MAX_PACKET_LEN, 1280));

    // Version mismatch on invoking packet must be rejected.
    assert_eq!(build_icmpv4_time_exceeded(proxy_v4, &invoking_v6, &mut Vec::new()), Err(IpPacketError::UnsupportedVersion));
    assert_eq!(build_icmpv6_time_exceeded(proxy_v6, &invoking_v4, &mut Vec::new()), Err(IpPacketError::UnsupportedVersion));
}

#[test]
fn masque_connect_ip_icmp_tunneled_validation_blocks_spoofing() {
    let (proxy_v4, client_a_v4, client_b_v4, allowed_dst_v4, forbidden_dst_v4) = (Ipv4Addr::new(192, 0, 2, 254), [10, 0, 0, 10], [10, 0, 0, 20], [198, 51, 100, 5], [203, 0, 113, 9]);
    let assigned_a = [AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::from(client_a_v4)), prefix_len: 32 }];
    let routes_a = [IpAddressRange { start: V4(198, 51, 100, 0), end: V4(198, 51, 100, 255), ip_protocol: 17 }];

    // Valid ICMPv4 error for client A's assigned IP and allowed UDP route.
    let invoking_ok = make_ipv4_packet(client_a_v4, allowed_dst_v4, 17, 1, &[], b"udp-datagram");
    let (pkt, _) = build_parse_icmp(|o| build_icmpv4_time_exceeded(proxy_v4, &invoking_ok, o));
    assert_eq!(validate_tunneled_icmp_error(&pkt, &assigned_a, &routes_a).unwrap().invoking.src, IpAddr::V4(Ipv4Addr::from(client_a_v4)));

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

    // Unassigned client IP, unauthorized destination route, and unauthorized protocol (TCP when route is UDP).
    for inv in [invoking_b, make_ipv4_packet(client_a_v4, forbidden_dst_v4, 17, 1, &[], b"unrouted"), make_ipv4_packet(client_a_v4, allowed_dst_v4, 6, 1, &[], b"tcp-seg!")] {
        let (p, _) = build_parse_icmp(|o| build_icmpv4_time_exceeded(proxy_v4, &inv, o));
        assert_eq!(validate_tunneled_icmp_error(&p, &assigned_a, &routes_a), Err(IpPacketError::SpoofedInvokingPacket));
    }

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
    let (pkt6, _) = build_parse_icmp(|o| build_icmpv6_packet_too_big(proxy_v6, &inv6_ok, 1280, o));
    assert_eq!(u32::from_be_bytes(validate_tunneled_icmp_error(&pkt6, &assigned_v6, &routes_v6).unwrap().rest_of_header), 1280);

    let mut bad6 = pkt6.clone();
    bad6[42] ^= 0x01;
    assert_eq!(parse_icmp_error_packet(&bad6), Err(IpPacketError::InvalidIcmpChecksum));

    let inv6_b = make_ipv6_packet(client_b_v6, remote_v6, 17, 1, b"spoof-v6");
    let (pkt6_b, _) = build_parse_icmp(|o| build_icmpv6_packet_too_big(proxy_v6, &inv6_b, 1280, o));
    assert_eq!(validate_tunneled_icmp_error(&pkt6_b, &assigned_v6, &routes_v6), Err(IpPacketError::SpoofedInvokingPacket));

    for e in [IpPacketError::BufferTooSmall, IpPacketError::NotIcmpError, IpPacketError::InvalidIcmpChecksum, IpPacketError::InvalidInvokingPacket, IpPacketError::SpoofedInvokingPacket] {
        assert!(!format!("{e}").is_empty());
    }
}

#[test]
fn masque_direct_icmpv4_and_icmpv6_builders_and_errors() {
    use marbhttp_h3::masque::{build_icmpv4_error, build_icmpv6_error, Icmpv4Error, Icmpv6Error};

    let (proxy_v4, inv4) = (Ipv4Addr::new(192, 0, 2, 1), make_ipv4_packet([192, 0, 2, 10], [198, 51, 100, 20], 17, 1, &[], b"udp-v4"));
    let proxy_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let inv6 = make_ipv6_packet(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 10).octets(), Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 20).octets(), 17, 1, b"udp-v6");

    let (_, info) = build_parse_icmp(|o| build_icmpv4_time_exceeded(proxy_v4, &inv4, o));
    assert_eq!((info.version, info.icmp_type, info.icmp_code), (4, 11, 0));
    let (_, info) = build_parse_icmp(|o| build_icmpv4_fragmentation_needed(proxy_v4, &inv4, 1280, o));
    assert_eq!((info.icmp_type, info.icmp_code, u16::from_be_bytes([info.rest_of_header[2], info.rest_of_header[3]])), (3, 4, 1280));
    let (_, info) = build_parse_icmp(|o| build_icmpv4_dest_unreachable(proxy_v4, &inv4, 13, o));
    assert_eq!((info.icmp_type, info.icmp_code), (3, 13));
    let (_, info) = build_parse_icmp(|o| build_icmpv4_error(proxy_v4, &inv4, Icmpv4Error::TimeExceeded { code: 1 }, o));
    assert_eq!((info.icmp_type, info.icmp_code), (11, 1));
    assert_eq!(build_icmpv4_time_exceeded(proxy_v4, &inv6, &mut Vec::new()), Err(IpPacketError::UnsupportedVersion));
    assert_icmp_buf_too_small::<16>(|s| build_icmpv4_time_exceeded(proxy_v4, &inv4, s));

    let (_, info) = build_parse_icmp(|o| build_icmpv6_time_exceeded(proxy_v6, &inv6, o));
    assert_eq!((info.version, info.icmp_type, info.icmp_code), (6, 3, 0));
    let (_, info) = build_parse_icmp(|o| build_icmpv6_packet_too_big(proxy_v6, &inv6, 1350, o));
    assert_eq!((info.icmp_type, info.icmp_code, u32::from_be_bytes(info.rest_of_header)), (2, 0, 1350));
    let (_, info) = build_parse_icmp(|o| build_icmpv6_dest_unreachable(proxy_v6, &inv6, 4, o));
    assert_eq!((info.icmp_type, info.icmp_code), (1, 4));
    let (_, info) = build_parse_icmp(|o| build_icmpv6_error(proxy_v6, &inv6, Icmpv6Error::TimeExceeded { code: 1 }, o));
    assert_eq!((info.icmp_type, info.icmp_code), (3, 1));
    assert_eq!(build_icmpv6_time_exceeded(proxy_v6, &inv4, &mut Vec::new()), Err(IpPacketError::UnsupportedVersion));
    assert_icmp_buf_too_small::<32>(|s| build_icmpv6_time_exceeded(proxy_v6, &inv6, s));
}

#[test]
fn masque_proxy_status_codec_and_error_mapping() {
    use alloc::borrow::Cow;

    // 1. All 31 RFC 9209 §2.3 ProxyErrorType variants roundtrip through token and status mappings.
    let all_errors = [
        (ProxyErrorType::DnsTimeout, "dns_timeout", 504u16, b"504".as_slice()),
        (ProxyErrorType::DnsError, "dns_error", 502, b"502"),
        (ProxyErrorType::DestinationNotFound, "destination_not_found", 500, b"500"),
        (ProxyErrorType::DestinationUnavailable, "destination_unavailable", 503, b"503"),
        (ProxyErrorType::DestinationIpProhibited, "destination_ip_prohibited", 403, b"403"),
        (ProxyErrorType::DestinationIpUnroutable, "destination_ip_unroutable", 502, b"502"),
        (ProxyErrorType::ConnectionRefused, "connection_refused", 502, b"502"),
        (ProxyErrorType::ConnectionTerminated, "connection_terminated", 502, b"502"),
        (ProxyErrorType::ConnectionTimeout, "connection_timeout", 504, b"504"),
        (ProxyErrorType::ConnectionReadTimeout, "connection_read_timeout", 504, b"504"),
        (ProxyErrorType::ConnectionWriteTimeout, "connection_write_timeout", 504, b"504"),
        (ProxyErrorType::ConnectionLimitReached, "connection_limit_reached", 503, b"503"),
        (ProxyErrorType::TlsProtocolError, "tls_protocol_error", 502, b"502"),
        (ProxyErrorType::TlsCertificateError, "tls_certificate_error", 502, b"502"),
        (ProxyErrorType::HttpRequestDenied, "http_request_denied", 403, b"403"),
        (ProxyErrorType::HttpRequestError, "http_request_error", 400, b"400"),
        (ProxyErrorType::HttpResponseIncomplete, "http_response_incomplete", 502, b"502"),
        (ProxyErrorType::HttpResponseHeaderSectionSize, "http_response_header_section_size", 502, b"502"),
        (ProxyErrorType::HttpResponseHeaderSize, "http_response_header_size", 502, b"502"),
        (ProxyErrorType::HttpResponseBodySize, "http_response_body_size", 502, b"502"),
        (ProxyErrorType::HttpResponseTrailerSectionSize, "http_response_trailer_section_size", 502, b"502"),
        (ProxyErrorType::HttpResponseTrailerSize, "http_response_trailer_size", 502, b"502"),
        (ProxyErrorType::HttpResponseTransferCoding, "http_response_transfer_coding", 502, b"502"),
        (ProxyErrorType::HttpResponseContentCoding, "http_response_content_coding", 502, b"502"),
        (ProxyErrorType::HttpResponseTimeout, "http_response_timeout", 504, b"504"),
        (ProxyErrorType::HttpUpgradeFailed, "http_upgrade_failed", 502, b"502"),
        (ProxyErrorType::HttpProtocolError, "http_protocol_error", 502, b"502"),
        (ProxyErrorType::ProxyInternalResponse, "proxy_internal_response", 500, b"500"),
        (ProxyErrorType::ProxyInternalError, "proxy_internal_error", 500, b"500"),
        (ProxyErrorType::ProxyConfigurationError, "proxy_configuration_error", 500, b"500"),
        (ProxyErrorType::ProxyLoopDetected, "proxy_loop_detected", 502, b"502"),
    ];
    for (variant, token, status, status_bytes) in all_errors {
        assert_eq!(variant.as_str(), token);
        assert_eq!(variant.as_bytes(), token.as_bytes());
        assert_eq!(alloc::format!("{variant}"), token);
        assert_eq!(ProxyErrorType::from_token(token.as_bytes()), Some(variant));
        assert_eq!(variant.recommended_status_code(), status);
        assert_eq!(variant.recommended_status_bytes(), status_bytes);
    }
    assert_eq!(ProxyErrorType::from_token(b"unknown_custom_error"), None);

    // 2. Single-hop DNS error with rcode and details, plus masque_error_response_headers.
    let dns_entry = ProxyStatusEntry::new("masque-edge-1").with_error(ProxyErrorType::DnsError).with_rcode("NXDOMAIN").with_details("no A/AAAA record for target");
    assert_eq!(dns_entry.proxy, ProxyId::Token(Cow::Borrowed("masque-edge-1")));
    let mut encoded = Vec::new();
    let (st_bytes, n) = encode_masque_error_response(&dns_entry, &mut encoded).unwrap();
    assert_eq!((st_bytes, n), (b"502".as_slice(), encoded.len()));
    assert_eq!(encoded, br#"masque-edge-1;error=dns_error;details="no A/AAAA record for target";rcode="NXDOMAIN""#);
    let hdrs = masque_error_response_headers(ProxyErrorType::DnsError, &encoded);
    assert_eq!(hdrs, [(b":status".as_slice(), b"502".as_slice()), (PROXY_STATUS_HEADER, encoded.as_slice())]);
    assert_eq!(parse_proxy_status(&encoded).unwrap(), alloc::vec![dns_entry.clone()]);

    // 3. Multi-hop list with both Token and String proxy IDs, escaped quotes/backslashes, next-hop, next-protocol, received-status.
    let hop1 = ProxyStatusEntry::with_string(r#"Edge "Proxy" \1"#)
        .with_error(ProxyErrorType::ConnectionRefused)
        .with_next_hop("198.51.100.42:443")
        .with_next_protocol(b"h3".as_slice())
        .with_received_status(502)
        .with_details(r#"dial "tcp" failed\refused"#);
    let hop2 = ProxyStatusEntry::with_token("origin-gw").with_error(ProxyErrorType::ConnectionTimeout).with_next_hop("backend.internal");
    let mut multi = Vec::new();
    encode_proxy_status(&[hop1.clone(), hop2.clone()], &mut multi).unwrap();
    let parsed = parse_proxy_status(&multi).unwrap();
    assert_eq!(parsed, alloc::vec![hop1, hop2]);

    // 4. Unknown extension parameters and unknown error tokens are tolerated during parsing.
    let ext_raw = br#"cdn-pop;error=custom_ext_err;next-hop=upstream.example;next-protocol=:aHR0cC8xLjE=:;received-status=503;custom-flag;custom-int=42;details="ok""#;
    let ext_parsed = parse_proxy_status(ext_raw).unwrap();
    assert_eq!(ext_parsed.len(), 1);
    assert_eq!(ext_parsed[0].proxy.as_str(), "cdn-pop");
    assert_eq!(ext_parsed[0].error, None);
    assert_eq!(ext_parsed[0].next_hop.as_deref(), Some("upstream.example"));
    assert_eq!(ext_parsed[0].next_protocol.as_deref(), Some(b"http/1.1".as_slice()));
    assert_eq!(ext_parsed[0].received_status, Some(503));
    assert_eq!(ext_parsed[0].details.as_deref(), Some("ok"));

    // 5. Reject malformed SFV, empty lists, inner lists, non-Token/non-String items, invalid Base64, and wrong parameter types.
    for bad in [
        b"".as_slice(),
        b"   ",
        b"(a b)",
        b"123",
        b"?1",
        b"proxy;error=\"dns_error\"",
        b"proxy;next-hop=123",
        b"proxy;next-protocol=\"h3\"",
        b"proxy;next-protocol=:not*b64!:",
        b"proxy;next-protocol=:abc:",
        b"proxy;received-status=\"502\"",
        b"proxy;received-status=99",
        b"proxy;received-status=1000",
        b"proxy;details=token",
        b"proxy;rcode=token",
        br#"proxy;details="unterminated"#,
    ] {
        assert_eq!(parse_proxy_status(bad), Err(H3Error::InvalidHeaderValue), "expected InvalidHeaderValue for {bad:?}");
    }
    assert_eq!(encode_proxy_status(&[], &mut Vec::new()), Err(H3Error::InvalidHeaderValue));
    assert_eq!(encode_proxy_status_entry(&ProxyStatusEntry::new("p").with_received_status(99), &mut Vec::new()), Err(H3Error::InvalidHeaderValue));

    // 5a. Enforce MAX_PROXY_STATUS_ENTRIES cap (RFC 9209 hop-count DoS bound).
    let at_cap = alloc::vec!["p"; MAX_PROXY_STATUS_ENTRIES].join(", ");
    assert_eq!(parse_proxy_status(at_cap.as_bytes()).unwrap().len(), MAX_PROXY_STATUS_ENTRIES);
    let over_cap = alloc::vec!["p"; MAX_PROXY_STATUS_ENTRIES + 1].join(", ");
    assert_eq!(parse_proxy_status(over_cap.as_bytes()), Err(H3Error::InvalidHeaderValue));

    // 5b. Empty next-protocol, >48B heap Base64 next-protocol, invalid ProxyId::Token, control bytes, and default 502 when error == None.
    let empty_np = ProxyStatusEntry::new("empty-np").with_next_protocol(b"".as_slice());
    let mut empty_np_buf = Vec::new();
    encode_proxy_status_entry(&empty_np, &mut empty_np_buf).unwrap();
    assert_eq!(empty_np_buf, b"empty-np;next-protocol=::");
    assert_eq!(parse_proxy_status(&empty_np_buf).unwrap(), alloc::vec![empty_np]);

    let long_proto: Vec<u8> = (0u8..60).collect();
    let heap_np = ProxyStatusEntry::new("heap-np").with_next_protocol(long_proto.as_slice());
    let mut heap_np_buf = Vec::new();
    encode_proxy_status_entry(&heap_np, &mut heap_np_buf).unwrap();
    assert_eq!(parse_proxy_status(&heap_np_buf).unwrap(), alloc::vec![heap_np]);

    for bad_entry in [
        ProxyStatusEntry::with_token("bad token"),
        ProxyStatusEntry::with_token("123bad"),
        ProxyStatusEntry::with_string("bad\x01id"),
        ProxyStatusEntry::new("p").with_details("bad\r\ndetails"),
        ProxyStatusEntry::new("p").with_rcode("bad\x7f"),
    ] {
        assert_eq!(encode_proxy_status_entry(&bad_entry, &mut Vec::new()), Err(H3Error::InvalidHeaderValue), "expected InvalidHeaderValue for {bad_entry:?}");
    }

    let no_err = ProxyStatusEntry::new("edge-no-err").with_details("upstream reset");
    assert_eq!(no_err.recommended_status_code(), 502);
    assert_eq!(no_err.recommended_status_bytes(), b"502");
    let mut no_err_buf = Vec::new();
    let (default_st, default_len) = encode_masque_error_response(&no_err, &mut no_err_buf).unwrap();
    assert_eq!((default_st, default_len), (b"502".as_slice(), no_err_buf.len()));

    // 6. Transactional write_atomic behavior on small SliceSink (single-entry and second-entry rollback with sentinel).
    let mut small = [0u8; 8];
    let mut sink = SliceSink::new(&mut small);
    assert_eq!(encode_proxy_status_entry(&dns_entry, &mut sink), Err(H3Error::BufferTooSmall));
    assert!(sink.as_slice().is_empty());

    let mut hop1_only = Vec::new();
    encode_proxy_status_entry(&ProxyStatusEntry::with_token("first-hop"), &mut hop1_only).unwrap();
    let mut two_buf = [0u8; 32];
    let cap = 4 + hop1_only.len() + 4;
    let mut two_sink = SliceSink::new(&mut two_buf[..cap]);
    marbhttp_header_secure::ByteSink::try_extend_from_slice(&mut two_sink, b"HDR:").unwrap();
    assert_eq!(encode_proxy_status(&[ProxyStatusEntry::with_token("first-hop"), ProxyStatusEntry::with_token("second-hop-overflow").with_error(ProxyErrorType::DnsError)], &mut two_sink), Err(H3Error::BufferTooSmall));
    assert_eq!(two_sink.as_slice(), b"HDR:");

    // 7. End-to-end MASQUE error response over H3Connection for key error types.
    let (mut cli, mut srv) = setup_masque_pair();
    let req_hdrs = connect_udp_request_headers(b"proxy.example", b"/.well-known/masque/udp/192.0.2.1/443/");
    let udp_tpl = "/.well-known/masque/udp/{target_host}/{target_port}/";
    let head0 = feed_req_hdrs(&mut cli, &mut srv, 0, &req_hdrs, false);
    assert!(parse_connect_udp_request(udp_tpl, &head0, srv.header_scratch()).is_ok());
    for (idx, (err_ty, expected_status)) in
        [(ProxyErrorType::DnsError, 502u16), (ProxyErrorType::ConnectionRefused, 502), (ProxyErrorType::ConnectionTimeout, 504), (ProxyErrorType::HttpRequestDenied, 403), (ProxyErrorType::ProxyInternalError, 500)]
            .into_iter()
            .enumerate()
    {
        let sid = (idx as u64) * 4;
        if sid > 0 {
            let head = feed_req_hdrs(&mut cli, &mut srv, sid, &req_hdrs, false);
            assert!(parse_connect_udp_request(udp_tpl, &head, srv.header_scratch()).is_ok());
        }
        let mut ps = Vec::new();
        let entry = ProxyStatusEntry::new("masque-gw").with_error(err_ty);
        encode_proxy_status_entry(&entry, &mut ps).unwrap();
        let resp_hdrs = masque_error_response_headers(err_ty, &ps);
        let mut resp_wire = Vec::new();
        srv.encode_headers(sid, &resp_hdrs, &mut resp_wire, None).unwrap();
        let (H3Event::Response { head, .. }, _) = cli.feed_response_frame(sid, &resp_wire, true).unwrap() else {
            panic!("expected Response");
        };
        assert_eq!(head.status, expected_status);
        let got_ps = cli.header_scratch().iter().find(|(k, _)| *k == PROXY_STATUS_HEADER).unwrap().1;
        assert_eq!(parse_proxy_status(got_ps).unwrap(), alloc::vec![entry]);
    }
}

#[test]
fn p1_proxy_status_next_protocol_accepts_token_and_byte_sequence() {
    let tok_entries = parse_proxy_status(b"edge-gw; next-protocol=h2, origin-gw; next-protocol=http/1.1").unwrap();
    assert_eq!(tok_entries.len(), 2);
    assert_eq!(tok_entries[0].next_protocol.as_deref(), Some(b"h2".as_slice()));
    assert_eq!(tok_entries[1].next_protocol.as_deref(), Some(b"http/1.1".as_slice()));

    let bs_entries = parse_proxy_status(b"edge-gw; next-protocol=:aDM=:").unwrap();
    assert_eq!(bs_entries.len(), 1);
    assert_eq!(bs_entries[0].next_protocol.as_deref(), Some(b"h3".as_slice()));
}

#[test]
fn proxy_status_dos_bounds_header_len_params_and_param_len() {
    // 1. MAX_PROXY_STATUS_HEADER_LEN: exact limit passes, +1 byte rejected.
    let mut at_hdr_len = b"p;details=\"".to_vec();
    // Build multiple entries to reach exact MAX_PROXY_STATUS_HEADER_LEN without violating MAX_PROXY_STATUS_PARAM_LEN.
    at_hdr_len.clear();
    let entry_chunk = format!("p;details=\"{}\"", "a".repeat(200));
    while at_hdr_len.len() + entry_chunk.len() + 2 <= MAX_PROXY_STATUS_HEADER_LEN {
        if !at_hdr_len.is_empty() {
            at_hdr_len.extend_from_slice(b", ");
        }
        at_hdr_len.extend_from_slice(entry_chunk.as_bytes());
    }
    let rem = MAX_PROXY_STATUS_HEADER_LEN - at_hdr_len.len();
    if rem > 0 {
        at_hdr_len.extend(core::iter::repeat_n(b' ', rem));
    }
    assert_eq!(at_hdr_len.len(), MAX_PROXY_STATUS_HEADER_LEN);
    assert!(parse_proxy_status(&at_hdr_len).is_ok());

    let mut over_hdr_len = at_hdr_len.clone();
    over_hdr_len.push(b' ');
    assert_eq!(parse_proxy_status(&over_hdr_len), Err(H3Error::InvalidHeaderValue));

    // 2. MAX_PROXY_STATUS_PARAMS: exact limit (16) passes, 17 rejected.
    let mut at_params = alloc::string::String::from("edge-gw");
    for i in 0..MAX_PROXY_STATUS_PARAMS {
        at_params.push_str(&format!(";p{i}={i}"));
    }
    assert!(parse_proxy_status(at_params.as_bytes()).is_ok());
    let over_params = format!("{at_params};p_extra=1");
    assert_eq!(parse_proxy_status(over_params.as_bytes()), Err(H3Error::InvalidHeaderValue));

    // 3. MAX_PROXY_STATUS_PARAM_LEN: exact limit (1024) passes, 1025 rejected for proxy ID, details, next-hop, and next-protocol.
    let exact_1024 = "x".repeat(MAX_PROXY_STATUS_PARAM_LEN);
    let over_1025 = "x".repeat(MAX_PROXY_STATUS_PARAM_LEN + 1);

    assert!(parse_proxy_status(exact_1024.as_bytes()).is_ok());
    assert_eq!(parse_proxy_status(over_1025.as_bytes()), Err(H3Error::InvalidHeaderValue));

    assert!(parse_proxy_status(format!("edge;details=\"{exact_1024}\"").as_bytes()).is_ok());
    assert_eq!(parse_proxy_status(format!("edge;details=\"{over_1025}\"").as_bytes()), Err(H3Error::InvalidHeaderValue));

    assert!(parse_proxy_status(format!("edge;next-hop=\"{exact_1024}\"").as_bytes()).is_ok());
    assert_eq!(parse_proxy_status(format!("edge;next-hop=\"{over_1025}\"").as_bytes()), Err(H3Error::InvalidHeaderValue));

    assert!(parse_proxy_status(format!("edge;next-protocol={exact_1024}").as_bytes()).is_ok());
    assert_eq!(parse_proxy_status(format!("edge;next-protocol={over_1025}").as_bytes()), Err(H3Error::InvalidHeaderValue));
}

#[test]
fn connect_ip_session_applies_capsules_and_validates_packets() {
    let mut sess = ConnectIpSession::new();
    let (mut wire, mut rwire) = (Vec::new(), Vec::new());
    let assigned = [AssignedAddress { request_id: 1, addr: V4(10, 0, 0, 2), prefix_len: 32 }];
    let routes = [IpAddressRange { start: V4(192, 0, 2, 0), end: V4(192, 0, 2, 255), ip_protocol: 0 }];
    assert!(encode_address_assign(&assigned, &mut wire).is_ok() && encode_route_advertisement(&routes, &mut rwire).is_ok());
    for raw in [&wire, &rwire] {
        assert!(decode_capsule(raw, 4096).and_then(|(c, _)| decode_ip_capsule(c)).and_then(|ic| sess.apply_capsule(&ic)).is_ok());
    }
    assert!(sess.is_assigned(V4(10, 0, 0, 2)) && !sess.is_assigned(V4(10, 0, 0, 3)));
    assert!(sess.is_route_permitted(V4(192, 0, 2, 42), 17) && !sess.is_route_permitted(V4(198, 51, 100, 1), 17));
}

#[test]
fn connect_ip_malformed_capsules_and_ipv6_session_edge_cases() {
    use core::net::Ipv6Addr;

    // 1. decode_ip_capsule_raw rejects malformed payloads for all three RFC 9484 types and unknown types.
    let bad_assign_cases: &[&[u8]] = &[
        &[0x01, 0x04, 10, 0, 0],               // truncated IPv4
        &[0x01, 0x04, 10, 0, 0, 1, 0],         // prefix_len == 0 forbidden in ADDRESS_ASSIGN
        &[0x01, 0x04, 10, 0, 0, 1, 24],        // non-zero host bits for /24
        &[0x01, 0x05, 10, 0, 0, 1, 32],        // invalid IP version 5
        &[0x01, 0x06, 0x20, 0x01, 0x0d, 0xb8], // truncated IPv6
    ];
    for bad in bad_assign_cases {
        assert_eq!(decode_ip_capsule_raw(CAPSULE_TYPE_ADDRESS_ASSIGN, bad), Err(H3Error::CapsuleError));
    }
    // ADDRESS_REQUEST forbids request_id == 0 and non-zero host bits.
    assert_eq!(decode_ip_capsule_raw(CAPSULE_TYPE_ADDRESS_REQUEST, &[0x00, 0x04, 10, 0, 0, 1, 32]), Err(H3Error::CapsuleError));
    assert_eq!(decode_ip_capsule_raw(CAPSULE_TYPE_ADDRESS_REQUEST, &[0x01, 0x04, 10, 0, 0, 1, 24]), Err(H3Error::CapsuleError));
    // ROUTE_ADVERTISEMENT forbids start > end and truncated ranges.
    assert_eq!(decode_ip_capsule_raw(CAPSULE_TYPE_ROUTE_ADVERTISEMENT, &[0x04, 10, 0, 0, 2, 10, 0, 0, 1, 0]), Err(H3Error::CapsuleError));
    assert_eq!(decode_ip_capsule_raw(CAPSULE_TYPE_ROUTE_ADVERTISEMENT, &[0x04, 10, 0, 0, 1, 10, 0, 0, 2]), Err(H3Error::CapsuleError));
    // Unknown capsule type returns CapsuleError from decode_ip_capsule_raw.
    assert_eq!(decode_ip_capsule_raw(0x99, b"any"), Err(H3Error::CapsuleError));

    // 2. IPv6 prefix containment and protocol-specific vs wildcard route matching on ConnectIpSession.
    let mut sess = ConnectIpSession::with_max_entries(2);
    let v6_net = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0, 0, 0, 0, 0));
    let v6_in = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0, 0, 0, 0, 0x42));
    let v6_out = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0002, 0, 0, 0, 0, 0x42));
    let mut assign_wire = Vec::new();
    encode_address_assign(&[AssignedAddress { request_id: 1, addr: v6_net, prefix_len: 48 }], &mut assign_wire).unwrap();
    let (cap, _) = decode_capsule(&assign_wire, 1024).unwrap();
    sess.apply_capsule(&decode_ip_capsule(cap).unwrap()).unwrap();
    assert!(sess.is_assigned(v6_in));
    assert!(!sess.is_assigned(v6_out));
    assert!(!sess.is_assigned(V4(10, 0, 0, 1)));

    let mut route_wire = Vec::new();
    let r_start = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1));
    let r_end = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x00ff));
    encode_route_advertisement(&[IpAddressRange { start: r_start, end: r_end, ip_protocol: 6 }], &mut route_wire).unwrap();
    let (rcap, _) = decode_capsule(&route_wire, 1024).unwrap();
    sess.apply_capsule(&decode_ip_capsule(rcap).unwrap()).unwrap();
    assert!(sess.is_route_permitted(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x10)), 6));
    assert!(!sess.is_route_permitted(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x10)), 17));

    // 3. max_entries cap rejects oversized ADDRESS_ASSIGN capsules.
    let mut too_many = Vec::new();
    encode_address_assign(
        &[
            AssignedAddress { request_id: 1, addr: V4(10, 0, 0, 1), prefix_len: 32 },
            AssignedAddress { request_id: 2, addr: V4(10, 0, 0, 2), prefix_len: 32 },
            AssignedAddress { request_id: 3, addr: V4(10, 0, 0, 3), prefix_len: 32 },
        ],
        &mut too_many,
    )
    .unwrap();
    let (over_cap, _) = decode_capsule(&too_many, 1024).unwrap();
    assert_eq!(sess.apply_capsule(&decode_ip_capsule(over_cap).unwrap()), Err(H3Error::CapsuleError));
}

#[test]
fn connect_ip_fail_closed_and_non_zero_host_bits_rejected() {
    fn mk_v4(src: [u8; 4], dst: [u8; 4], proto: u8) -> [u8; 24] {
        let mut p = [0u8; 24];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&24u16.to_be_bytes());
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        let mut sum: u32 = p[..20].as_chunks::<2>().0.iter().map(|&c| u16::from_be_bytes(c) as u32).sum();
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        p
    }
    let mut sess = ConnectIpSession::new();
    let pkt = mk_v4([10, 0, 0, 2], [192, 0, 2, 10], 6);

    // 1. Fresh session with empty assigned_addresses and peer_routes MUST fail CLOSED.
    assert_eq!(sess.validate_outbound_packet(&pkt), Err(IpPacketError::AddressNotAssigned));
    assert_eq!(sess.validate_inbound_packet(&pkt), Err(IpPacketError::AddressNotAssigned));

    // 2. Non-zero host bits in assign_address MUST be rejected.
    assert_eq!(sess.assign_address(AssignedAddress { request_id: 1, addr: V4(10, 0, 0, 5), prefix_len: 24 }), Err(H3Error::CapsuleError));
    assert_eq!(sess.assign_address(AssignedAddress { request_id: 2, addr: IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)), prefix_len: 64 }), Err(H3Error::CapsuleError));

    // 3. Assign valid host address: inbound to assigned dest now allowed, outbound still denied until peer_routes populated.
    sess.assign_address(AssignedAddress { request_id: 1, addr: V4(10, 0, 0, 2), prefix_len: 32 }).unwrap();
    assert_eq!(sess.validate_outbound_packet(&pkt), Err(IpPacketError::RouteNotPermitted), "outbound must remain fail-closed when peer_routes is empty");
    let in_pkt = mk_v4([192, 0, 2, 10], [10, 0, 0, 2], 6);
    assert!(sess.validate_inbound_packet(&in_pkt).is_ok());

    // 4. Advertise matching peer route: outbound now permitted.
    let mut route_wire = Vec::new();
    encode_route_advertisement(&[IpAddressRange { start: V4(192, 0, 2, 0), end: V4(192, 0, 2, 255), ip_protocol: 0 }], &mut route_wire).unwrap();
    let (rcap, _) = decode_capsule(&route_wire, 1024).unwrap();
    sess.apply_capsule(&decode_ip_capsule(rcap).unwrap()).unwrap();
    assert!(sess.validate_outbound_packet(&pkt).is_ok());
}

#[test]
fn connect_ip_empty_policies_always_fail_closed() {
    let proxy_v4 = Ipv4Addr::new(192, 0, 2, 254);
    let client_v4 = [10, 0, 0, 10];
    let dst_v4 = [198, 51, 100, 5];
    let assigned_v4 = [AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::from(client_v4)), prefix_len: 32 }];
    let routes_v4 = [IpAddressRange { start: V4(198, 51, 100, 0), end: V4(198, 51, 100, 255), ip_protocol: 17 }];
    let invoking_v4 = make_ipv4_packet(client_v4, dst_v4, 17, 1, &[], b"udp-datagram");
    let (icmp_v4, _) = build_parse_icmp(|o| build_icmpv4_time_exceeded(proxy_v4, &invoking_v4, o));

    // Empty allowed_routes, empty assigned_addresses, and both empty MUST fail closed.
    assert_eq!(validate_tunneled_icmp_error(&icmp_v4, &assigned_v4, &[]), Err(IpPacketError::SpoofedInvokingPacket));
    assert_eq!(validate_tunneled_icmp_error(&icmp_v4, &[], &routes_v4), Err(IpPacketError::SpoofedInvokingPacket));
    assert_eq!(validate_tunneled_icmp_error(&icmp_v4, &[], &[]), Err(IpPacketError::SpoofedInvokingPacket));
    assert!(validate_tunneled_icmp_error(&icmp_v4, &assigned_v4, &routes_v4).is_ok());

    // IPv6 / ICMPv6 empty policies MUST also fail closed.
    let proxy_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xff);
    let client_v6 = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1).octets();
    let dst_v6 = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 5).octets();
    let assigned_v6 = [AssignedAddress { request_id: 2, addr: IpAddr::V6(Ipv6Addr::from(client_v6)), prefix_len: 128 }];
    let routes_v6 = [IpAddressRange { start: V6(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0), end: V6(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0xffff), ip_protocol: 0 }];
    let invoking_v6 = make_ipv6_packet(client_v6, dst_v6, 17, 1, b"hello-v6");
    let (icmp_v6, _) = build_parse_icmp(|o| build_icmpv6_packet_too_big(proxy_v6, &invoking_v6, 1280, o));
    assert_eq!(validate_tunneled_icmp_error(&icmp_v6, &assigned_v6, &[]), Err(IpPacketError::SpoofedInvokingPacket));
    assert_eq!(validate_tunneled_icmp_error(&icmp_v6, &[], &routes_v6), Err(IpPacketError::SpoofedInvokingPacket));
    assert_eq!(validate_tunneled_icmp_error(&icmp_v6, &[], &[]), Err(IpPacketError::SpoofedInvokingPacket));
    assert!(validate_tunneled_icmp_error(&icmp_v6, &assigned_v6, &routes_v6).is_ok());

    // ConnectIpSession fail-closed checks across empty assigned_addresses, empty peer_routes, and both empty.
    let mut sess = ConnectIpSession::new();
    let outbound = make_ipv4_packet(client_v4, dst_v4, 17, 64, &[], b"out");
    let inbound = make_ipv4_packet(dst_v4, client_v4, 17, 64, &[], b"in");
    assert_eq!(sess.validate_outbound_packet(&outbound), Err(IpPacketError::AddressNotAssigned));
    assert_eq!(sess.validate_inbound_packet(&inbound), Err(IpPacketError::AddressNotAssigned));
    assert_eq!(sess.validate_icmp_error(&icmp_v4), Err(IpPacketError::SpoofedInvokingPacket));

    // Only assigned_addresses populated (peer_routes still empty): outbound + ICMP must fail closed.
    sess.assign_address(assigned_v4[0]).unwrap();
    assert!(sess.validate_inbound_packet(&inbound).is_ok());
    assert_eq!(sess.validate_outbound_packet(&outbound), Err(IpPacketError::RouteNotPermitted));
    assert_eq!(sess.validate_icmp_error(&icmp_v4), Err(IpPacketError::SpoofedInvokingPacket));

    // Only peer_routes populated (assigned_addresses empty): outbound, inbound, and ICMP must fail closed.
    let mut route_only = ConnectIpSession::new();
    let mut route_wire = Vec::new();
    encode_route_advertisement(&routes_v4, &mut route_wire).unwrap();
    let (rcap, _) = decode_capsule(&route_wire, 1024).unwrap();
    route_only.apply_capsule(&decode_ip_capsule(rcap).unwrap()).unwrap();
    assert_eq!(route_only.validate_outbound_packet(&outbound), Err(IpPacketError::AddressNotAssigned));
    assert_eq!(route_only.validate_inbound_packet(&inbound), Err(IpPacketError::AddressNotAssigned));
    assert_eq!(route_only.validate_icmp_error(&icmp_v4), Err(IpPacketError::SpoofedInvokingPacket));

    // Both populated: outbound, inbound, and ICMP all succeed.
    sess.apply_capsule(&decode_ip_capsule(rcap).unwrap()).unwrap();
    assert!(sess.validate_outbound_packet(&outbound).is_ok());
    assert!(sess.validate_icmp_error(&icmp_v4).is_ok());
}

#[test]
fn masque_large_varint_datagram_and_spill_capsule_roundtrip() {
    use marbhttp_h3::SliceSink;
    let payload = [0xABu8; 96];
    let mut vec_out = Vec::new();
    let n1 = encode_masque_datagram(16_384, &payload, &mut vec_out).unwrap();
    assert_eq!(decode_masque_datagram(&vec_out[..n1]).unwrap(), (16_384, payload.as_slice()));

    let mut slice_buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut slice_buf);
    let n2 = encode_h3_masque_datagram(1024, 16_384, &payload, &mut sink).unwrap();
    assert_eq!(decode_h3_masque_datagram(&slice_buf[..n2]).unwrap(), (1024, 16_384, payload.as_slice()));

    // >256B ADDRESS_ASSIGN capsule exercises StageBuf heap spill cleanly without retry re-encoding.
    let entries: Vec<AssignedAddress> = (1..=48u64).map(|i| AssignedAddress { request_id: i, addr: IpAddr::V4(Ipv4Addr::new(10, 0, i as u8, 0)), prefix_len: 24 }).collect();
    let mut wire = Vec::new();
    let n = encode_address_assign(&entries, &mut wire).unwrap();
    assert!(n > 256);
    let (cap, consumed) = decode_capsule(&wire, 4096).unwrap();
    assert_eq!(consumed, n);
    let IpCapsule::AddressAssign(iter) = decode_ip_capsule(cap).unwrap() else { unreachable!() };
    assert_eq!(iter.collect::<Vec<_>>(), entries);
}
