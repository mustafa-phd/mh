use marbhttp_header_secure::{
    auth::{decode_basic_into, encode_basic, encode_bearer, encode_challenge, encode_challenge_token68, is_valid_token68, parse_authorization, parse_challenges, AuthError, AuthPayload, AuthScheme, Credentials},
    classify_known_header,
    cors::{
        encode_allow_credentials, encode_allow_methods, encode_header_names, encode_max_age, parse_allow_credentials, parse_allow_headers, parse_allow_methods, parse_allow_origin, parse_expose_headers, parse_max_age,
        parse_origin, parse_request_headers, parse_request_method, AccessControlAllowOrigin, CorsError, CorsHeaderList, CorsMethod, CorsMethods, Origin,
    },
    forwarded::{
        append_forwarded, append_via, append_x_forwarded_for, encode_x_forwarded_host, encode_x_forwarded_proto, parse_forwarded, parse_via, parse_x_forwarded_for, parse_x_forwarded_host, parse_x_forwarded_proto,
        resolve_x_forwarded_for_client, ForwardedElement, ForwardedError, Node, NodeId, NodePort, ViaHop,
    },
    uri::HostKind,
    ByteSink, Header, HeaderIndex, KnownHeader, SliceSink, Span,
};

#[test]
fn known_header_x_forwarded_host_and_65_variants() {
    assert_eq!(KnownHeader::COUNT, 65);
    assert_eq!(classify_known_header(b"X-Forwarded-Host"), Some(KnownHeader::XForwardedHost));
    assert_eq!(classify_known_header(b"x-forwarded-host"), Some(KnownHeader::XForwardedHost));
    assert_eq!(classify_known_header(b"X-FORWARDED-HOST"), Some(KnownHeader::XForwardedHost));
    for kh in KnownHeader::ALL {
        assert_eq!(classify_known_header(kh.as_bytes()), Some(kh));
    }

    // Verify HeaderIndex tracks single and duplicate occurrences for all 65 variants including index 64.
    let mut raw = Vec::new();
    let mut hdrs = Vec::new();
    for kh in [KnownHeader::Host, KnownHeader::XForwardedHost, KnownHeader::XForwardedHost, KnownHeader::XForwardedProto, KnownHeader::XForwardedProto] {
        let no = raw.len() as u32;
        raw.extend_from_slice(kh.as_bytes());
        let nl = kh.as_bytes().len() as u32;
        let vo = raw.len() as u32;
        raw.extend_from_slice(b"v");
        hdrs.push(Header { name: Span { off: no, len: nl }, value: Span { off: vo, len: 1 } });
    }
    let idx = HeaderIndex::from_headers(&raw, &hdrs);
    assert!(idx.contains(KnownHeader::Host) && !idx.has_multiple(KnownHeader::Host));
    assert!(idx.contains(KnownHeader::XForwardedHost) && idx.has_multiple(KnownHeader::XForwardedHost));
    assert!(idx.contains(KnownHeader::XForwardedProto) && idx.has_multiple(KnownHeader::XForwardedProto));
    assert_eq!(idx.get_all(KnownHeader::XForwardedHost, &raw, &hdrs).count(), 2);
    assert_eq!(idx.get_all(KnownHeader::XForwardedProto, &raw, &hdrs).count(), 2);
}

#[test]
fn cors_origin_and_all_access_control_headers() {
    // Origin valid cases
    assert_eq!(parse_origin(b"null").unwrap(), Origin::Null);
    assert_eq!(parse_origin(b" \tnull \t").unwrap(), Origin::Null);
    assert_eq!(parse_origin(b"https://example.com").unwrap(), Origin::Tuple { scheme: b"https", host: b"example.com", host_kind: HostKind::RegName, port: None });
    assert_eq!(parse_origin(b"http://localhost:8080").unwrap(), Origin::Tuple { scheme: b"http", host: b"localhost", host_kind: HostKind::RegName, port: Some(8080) });
    assert_eq!(parse_origin(b"https://[::1]:8443").unwrap(), Origin::Tuple { scheme: b"https", host: b"[::1]", host_kind: HostKind::Ipv6, port: Some(8443) });
    assert_eq!(parse_origin(b"http://127.0.0.1:80").unwrap(), Origin::Tuple { scheme: b"http", host: b"127.0.0.1", host_kind: HostKind::Ipv4, port: Some(80) });

    // Origin invalid cases
    for bad in [
        b"".as_slice(),
        b"   ",
        b"NULL",
        b"Null",
        b"https://user@example.com",
        b"https://example.com/",
        b"https://example.com/path",
        b"https://example.com?q=1",
        b"https://example.com#frag",
        b"https://example.com:",
        b"https://[::1]:",
        b"https://example.com:99999",
        b"https://example.com\r\n",
        b"1http://example.com",
    ] {
        assert!(parse_origin(bad).is_err(), "should reject origin: {:?}", core::str::from_utf8(bad));
    }

    // Access-Control-Allow-Origin
    assert_eq!(parse_allow_origin(b"*").unwrap(), AccessControlAllowOrigin::Any);
    assert_eq!(parse_allow_origin(b"null").unwrap(), AccessControlAllowOrigin::Null);
    let acao = parse_allow_origin(b"https://app.example.com:8443").unwrap();
    let mut buf = [0u8; 64];
    let mut sink = SliceSink::new(&mut buf);
    acao.encode(&mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"https://app.example.com:8443");

    // Atomic overflow rollback
    let mut tiny = [0u8; 8];
    let mut tsink = SliceSink::new(&mut tiny);
    assert_eq!(acao.encode(&mut tsink), Err(CorsError::Overflow));
    assert_eq!(tsink.as_slice(), b"");

    // Access-Control-Allow-Credentials (strict case-sensitive true)
    assert_eq!(parse_allow_credentials(b"true"), Ok(true));
    assert_eq!(parse_allow_credentials(b" true "), Ok(true));
    for bad in [b"True".as_slice(), b"TRUE", b"false", b"1", b""] {
        assert!(parse_allow_credentials(bad).is_err());
    }
    sink.clear();
    assert_eq!(encode_allow_credentials(false, &mut sink), Err(CorsError::InvalidCredentials));
    assert_eq!(encode_allow_credentials(true, &mut sink), Ok(4));
    assert_eq!(sink.as_slice(), b"true");

    // Access-Control-Max-Age
    assert_eq!(parse_max_age(b"0"), Ok(0));
    assert_eq!(parse_max_age(b" 86400 "), Ok(86400));
    assert_eq!(parse_max_age(b"18446744073709551615"), Ok(u64::MAX));
    assert_eq!(parse_max_age(b"18446744073709551616"), Err(CorsError::Overflow));
    assert_eq!(parse_max_age(b"-1"), Err(CorsError::InvalidMaxAge));
    assert_eq!(parse_max_age(b""), Err(CorsError::Empty));
    sink.clear();
    encode_max_age(86400, &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"86400");

    // Access-Control-Request-Method & Access-Control-Allow-Methods
    assert_eq!(parse_request_method(b"POST").unwrap(), CorsMethod::Post);
    assert_eq!(parse_request_method(b"PROPFIND").unwrap(), CorsMethod::Other(b"PROPFIND"));
    assert!(parse_request_method(b"GET POST").is_err());
    assert!(parse_request_method(b"").is_err());

    assert_eq!(parse_allow_methods(b"*").unwrap(), CorsMethods::Any);
    let acam = parse_allow_methods(b"GET, POST, PATCH, PURGE").unwrap();
    assert!(acam.allows(CorsMethod::Get) && acam.allows(CorsMethod::Patch) && acam.allows(CorsMethod::Other(b"PURGE")));
    assert!(!acam.allows(CorsMethod::Delete) && !acam.allows(CorsMethod::Other(b"MKCOL")));
    sink.clear();
    acam.encode(&mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"GET, POST, PATCH, PURGE");
    sink.clear();
    encode_allow_methods(&[CorsMethod::Get, CorsMethod::Options], &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"GET, OPTIONS");

    // Access-Control-Request-Headers, Allow-Headers, Expose-Headers
    let req_h = parse_request_headers(b"Authorization, Content-Type, X-Forwarded-Host, X-Custom-Token").unwrap();
    assert!(req_h.contains_known(KnownHeader::Authorization));
    assert!(req_h.contains_known(KnownHeader::ContentType));
    assert!(req_h.contains_known(KnownHeader::XForwardedHost));
    assert!(req_h.has_custom());
    assert!(req_h.contains(b"x-custom-token"));
    assert!(!req_h.contains(b"x-other"));
    assert_eq!(req_h.iter().count(), 4);

    assert_eq!(parse_allow_headers(b"*").unwrap(), CorsHeaderList::Any);
    let exp_h = parse_expose_headers(b"ETag, X-Request-Id").unwrap();
    assert!(exp_h.allows_known(KnownHeader::ETag) && exp_h.allows(b"x-request-id") && !exp_h.allows(b"set-cookie"));
    sink.clear();
    exp_h.encode(&mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"ETag, X-Request-Id");
    sink.clear();
    encode_header_names(&[b"Content-Type", b"X-Trace"], &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"Content-Type, X-Trace");
    assert!(parse_request_headers(b"X-Bad\r\nName").is_err());
    assert!(parse_request_headers(b"X-A, , X-B").is_err());
}

#[test]
fn forwarded_xff_proto_host_and_via() {
    // RFC 7239 Forwarded with IPv4, quoted IPv6+port, obfuscated _node, quoted-pair extension, multiple hops
    let input = br#"for=192.0.2.60;proto=http;by=203.0.113.43, for="[2001:db8:cafe::17]:4711";by="_hidden:_p1";host="example.com:8443";proto=https;ext="a\"b\\c""#;
    let elems: Vec<_> = parse_forwarded(input).collect::<Result<_, _>>().unwrap();
    assert_eq!(elems.len(), 2);
    assert_eq!(elems[0].for_node, Some(Node { id: NodeId::Ipv4(b"192.0.2.60"), port: None }));
    assert_eq!(elems[0].by, Some(Node { id: NodeId::Ipv4(b"203.0.113.43"), port: None }));
    assert_eq!(elems[0].proto, Some(b"http".as_slice()));
    assert_eq!(elems[1].for_node, Some(Node { id: NodeId::Ipv6(b"2001:db8:cafe::17"), port: Some(NodePort::Numeric(4711)) }));
    assert_eq!(elems[1].by, Some(Node { id: NodeId::Obfuscated(b"_hidden"), port: Some(NodePort::Obfuscated(b"_p1")) }));
    assert_eq!(elems[1].host, Some(b"example.com:8443".as_slice()));
    assert_eq!(elems[1].proto, Some(b"https".as_slice()));
    assert_eq!(elems[1].extensions(), &[(b"ext".as_slice(), br#"a\"b\\c"#.as_slice())]);

    // Encode & hop-append round-trip
    let mut hop = ForwardedElement::empty();
    hop.for_node = Some(Node { id: NodeId::Ipv6(b"::1"), port: Some(NodePort::Numeric(443)) });
    hop.host = Some(b"api.example.com:8443");
    hop.proto = Some(b"https");
    let mut buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut buf);
    append_forwarded(Some(b"for=192.0.2.1"), &hop, &mut sink).unwrap();
    assert_eq!(sink.as_slice(), br#"for=192.0.2.1, for="[::1]:443";host="api.example.com:8443";proto=https"#);
    let reparsed: Vec<_> = parse_forwarded(sink.as_slice()).collect::<Result<_, _>>().unwrap();
    assert_eq!(reparsed.len(), 2);
    assert_eq!(reparsed[1].for_node, hop.for_node);

    // Malformed Forwarded rejection
    for bad in [b"".as_slice(), b"for=192.0.2.1;for=192.0.2.2", b"for=\"unclosed", b"for=192.0.2.1\r\n", b"for=not-an-ip", b"host=example.com:", b"proto=1bad", b"a=1;b=2;c=3;d=4;e=5;f=6;g=7;h=8;i=9"] {
        assert!(parse_forwarded(bad).any(|r| r.is_err()), "should reject forwarded: {:?}", bad);
    }

    // X-Forwarded-For right-to-left resolution & append
    let xff = b"203.0.113.195, 2001:db8::1, 150.172.238.178";
    assert_eq!(resolve_x_forwarded_for_client(xff, 0).unwrap(), Some(b"150.172.238.178".as_slice()));
    assert_eq!(resolve_x_forwarded_for_client(xff, 1).unwrap(), Some(b"2001:db8::1".as_slice()));
    assert_eq!(resolve_x_forwarded_for_client(xff, 2).unwrap(), Some(b"203.0.113.195".as_slice()));
    assert_eq!(resolve_x_forwarded_for_client(xff, 3).unwrap(), None);
    assert!(parse_x_forwarded_for(b"192.0.2.1, bogus").any(|r| r.is_err()));
    sink.clear();
    append_x_forwarded_for(Some(b"192.0.2.1"), b"2001:db8::2", &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"192.0.2.1, 2001:db8::2");

    // X-Forwarded-Proto & X-Forwarded-Host
    assert_eq!(parse_x_forwarded_proto(b" https ").unwrap(), b"https");
    assert_eq!(parse_x_forwarded_proto(b"9bad"), Err(ForwardedError::InvalidProto));
    let xfh = parse_x_forwarded_host(b"edge.example.com:8443").unwrap();
    assert_eq!(xfh.port(), Some(8443));
    assert_eq!(parse_x_forwarded_host(b"edge.example.com:"), Err(ForwardedError::InvalidHost));
    sink.clear();
    encode_x_forwarded_proto(b"https", &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"https");
    sink.clear();
    encode_x_forwarded_host(b"[::1]:8443", &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"[::1]:8443");

    // RFC 9110 Via
    let via_raw = b"1.0 fred, 1.1 p.example.net:8080 (Apache/1.1 (nested, comma)), HTTP/2 edge1";
    let hops: Vec<_> = parse_via(via_raw).collect::<Result<_, _>>().unwrap();
    assert_eq!(hops.len(), 3);
    assert_eq!(hops[0], ViaHop { protocol_name: None, protocol_version: b"1.0", received_by: b"fred", comment: None });
    assert_eq!(hops[1].comment, Some(b"(Apache/1.1 (nested, comma))".as_slice()));
    assert_eq!(hops[2], ViaHop { protocol_name: Some(b"HTTP"), protocol_version: b"2", received_by: b"edge1", comment: None });
    sink.clear();
    append_via(Some(b"1.1 proxy1"), &hops[2], &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"1.1 proxy1, HTTP/2 edge1");
    assert!(parse_via(b"1.1 proxy (unclosed").any(|r| r.is_err()));
    assert!(parse_via(b"1.1").any(|r| r.is_err()));

    // Deterministic arbitrary-byte fuzz smoke test (must never panic or loop infinitely)
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut fbuf = [0u8; 64];
    for iter in 0..512 {
        let len = (iter % 64) + 1;
        for b in &mut fbuf[..len] {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (state >> 56) as u8;
        }
        let _ = parse_forwarded(&fbuf[..len]).take(32).count();
        let _ = parse_via(&fbuf[..len]).take(32).count();
    }

    // Bare IPv6, single-pass XFF, and fused Forwarded/Via edge cases
    for ok_ip in [b"::".as_slice(), b"::1", b"2001:db8::", b"::ffff:192.0.2.1", b"1:2:3:4:5:6:192.0.2.1", b"1:2:3:4:5:6:7:8", b"[::1]", b"[2001:db8::1]"] {
        assert_eq!(resolve_x_forwarded_for_client(ok_ip, 0), Ok(Some(ok_ip)), "should accept ip: {:?}", ok_ip);
    }
    for bad_ip in [
        b":".as_slice(),
        b":::",
        b"::1:",
        b":1::",
        b"1::2::3",
        b"1:2:3:4:5:6:7:8:9",
        b"1:2:3:4:5:6:7:192.0.2.1",
        b"::1:2:3:4:5:6:192.0.2.1",
        b"12345::1",
        b"1:2:3:4:5:6:7:8::",
        b"::.1.2.3",
        b"[::1",
        b"::1]",
        b"192.0.2.01",
        b"1::g",
    ] {
        assert_eq!(resolve_x_forwarded_for_client(bad_ip, 0), Err(ForwardedError::InvalidNode), "should reject ip: {:?}", bad_ip);
    }
    assert_eq!(resolve_x_forwarded_for_client(b"bogus, 192.0.2.1", 0), Err(ForwardedError::InvalidNode));
    assert_eq!(resolve_x_forwarded_for_client(b"   ", 0), Err(ForwardedError::Empty));
    for bad_xff in [b", 192.0.2.1".as_slice(), b"192.0.2.1,", b"192.0.2.1, , 10.0.0.1"] {
        assert_eq!(resolve_x_forwarded_for_client(bad_xff, 0), Err(ForwardedError::InvalidNode));
    }

    let fwd_q = parse_forwarded(br#"FoR=192.0.2.1;By=10.0.0.1;HoSt=example.com;PrOtO=https;ext="a,b", for=10.0.0.2"#).collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(fwd_q.len(), 2);
    assert_eq!(fwd_q[0].extensions(), &[(b"ext".as_slice(), b"a,b".as_slice())]);
    for bad_fwd in [b"for=192.0.2.1, ".as_slice(), b", for=192.0.2.1", b"for=192.0.2.1, , for=10.0.0.1", b"for=192.0.2.1; , for=10.0.0.1", b"for=192.0.2.1;ext=\"a\x01b\""] {
        assert!(parse_forwarded(bad_fwd).any(|r| r.is_err()), "should reject forwarded: {:?}", bad_fwd);
    }

    let via_esc = parse_via(br#"1.1 p1 (a \(b\), (c, d)), HTTP/2 p2"#).collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(via_esc.len(), 2);
    assert_eq!(via_esc[0].comment, Some(br#"(a \(b\), (c, d))"#.as_slice()));
    for bad_via in [b"1.1 p1, ".as_slice(), b", 1.1 p1", b"1.1 p1, , 1.1 p2", b"1.1 p1 (ok) extra", b"1.1 p1 )", b"1.1 p1 ((((((((()))))))))"] {
        assert!(parse_via(bad_via).any(|r| r.is_err()), "should reject via: {:?}", bad_via);
    }

    // CORS prefix fast-paths, SWAR comma boundaries, and classification edge cases
    assert_eq!(parse_origin(b"HTTPS://example.com").unwrap(), Origin::Tuple { scheme: b"HTTPS", host: b"example.com", host_kind: HostKind::RegName, port: None });
    assert_eq!(parse_origin(b"app+v1://host:1234").unwrap(), Origin::Tuple { scheme: b"app+v1", host: b"host", host_kind: HostKind::RegName, port: Some(1234) });
    assert!(parse_origin(b"https://").is_err() && parse_origin(b"http://").is_err());
    assert!(parse_allow_origin(b"https://").is_err() && parse_allow_origin(b"http://").is_err());
    assert!(parse_allow_methods(b"GET, POST, BAD METHOD").is_err());
    assert!(parse_allow_methods(b"GET, ").is_err());
    assert!(parse_request_headers(b"Accept, Content-Type, Bad Header").is_err());
    assert!(parse_allow_headers(b"Authorization, X-Custom-1, ").is_err());
    let wide = parse_request_headers(b"Accept, Origin, Host, Authorization, Content-Type, X-Trace-Id, Cache-Control").unwrap();
    assert_eq!(wide.iter().count(), 7);
    assert!(wide.contains_known(KnownHeader::CacheControl) && wide.contains(b"x-trace-id"));
}

#[test]
fn auth_credentials_basic_ct_and_challenges() {
    // Scheme classification (case-insensitive)
    assert_eq!(AuthScheme::parse(b"basic").unwrap(), AuthScheme::Basic);
    assert_eq!(AuthScheme::parse(b"BEARER").unwrap(), AuthScheme::Bearer);
    assert_eq!(AuthScheme::parse(b"DiGeSt").unwrap(), AuthScheme::Digest);
    assert_eq!(AuthScheme::parse(b"HOBA").unwrap(), AuthScheme::Other(b"HOBA"));
    assert!(AuthScheme::parse(b"").is_err());

    // Basic encode/parse/decode round-trip (including empty password and colons in password)
    let mut wire = [0u8; 128];
    let mut dec = [0u8; 128];
    for &(user, pass) in &[(b"Aladdin".as_slice(), b"open sesame".as_slice()), (b"alice", b""), (b"bob", b"p:a:s:s"), (b"", b"secret")] {
        let mut sink = SliceSink::new(&mut wire);
        encode_basic(user, pass, &mut sink).unwrap();
        let creds = parse_authorization(sink.as_slice()).unwrap();
        // Verify Debug redacts secrets
        let dbg = format!("{creds:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("open sesame") && !dbg.contains("secret") && !dbg.contains("QWxh"));
        let Credentials::Basic(b64) = creds else { panic!("expected Basic") };
        let pair = decode_basic_into(b64, &mut dec).unwrap();
        assert_eq!((pair.user_id, pair.password), (user, pass));
        let pdbg = format!("{pair:?}");
        assert!(pdbg.contains("<redacted>") && !pdbg.contains("Aladdin") && !pdbg.contains("secret"));
    }

    // Reject invalid base64, non-canonical trailing bits, bad padding, missing colon, CTLs
    assert_eq!(decode_basic_into(b"abc", &mut dec), Err(AuthError::InvalidBase64));
    assert_eq!(decode_basic_into(b"AB==", &mut dec), Err(AuthError::InvalidBase64)); // low 4 bits of 'B' (1) non-zero
    assert_eq!(decode_basic_into(b"AAB=", &mut dec), Err(AuthError::InvalidBase64)); // low 2 bits of 'B' (1) non-zero
    assert_eq!(decode_basic_into(b"A=AA", &mut dec), Err(AuthError::InvalidBase64));
    assert_eq!(decode_basic_into(b"YWJj", &mut dec), Err(AuthError::MissingColon)); // "abc" has no ':'
    assert_eq!(decode_basic_into(b"YToA", &mut dec), Err(AuthError::InvalidControlByte)); // "a:\0"
    assert_eq!(encode_basic(b"a:b", b"c", &mut SliceSink::new(&mut wire)), Err(AuthError::InvalidSyntax));
    assert_eq!(encode_basic(b"a", b"b\r\nc", &mut SliceSink::new(&mut wire)), Err(AuthError::InvalidControlByte));

    // Bearer encode & parse + atomic rollback
    let mut sink = SliceSink::new(&mut wire);
    encode_bearer(b"eyJhbGciOiJIUzI1NiJ9.payload.sig==", &mut sink).unwrap();
    let bcred = parse_authorization(sink.as_slice()).unwrap();
    assert!(matches!(bcred, Credentials::Bearer(b"eyJhbGciOiJIUzI1NiJ9.payload.sig==")));
    assert!(!format!("{bcred:?}").contains("eyJhbGci"));
    let mut tiny = [0u8; 4];
    let mut tsink = SliceSink::new(&mut tiny);
    assert_eq!(encode_bearer(b"abcdef", &mut tsink), Err(AuthError::BufferTooSmall));
    assert_eq!(tsink.as_slice(), b"");

    // Digest & custom scheme authorization
    let dcred = parse_authorization(br#"Digest username="Mufasa", realm="http-auth@example.org", qop=auth"#).unwrap();
    let Credentials::Digest(iter) = dcred else { panic!("expected Digest") };
    let params: Vec<_> = iter.collect::<Result<_, _>>().unwrap();
    assert_eq!(params.len(), 3);
    assert_eq!((params[0].name, params[0].value, params[0].quoted), (b"username".as_slice(), b"Mufasa".as_slice(), true));
    assert_eq!((params[2].name, params[2].value, params[2].quoted), (b"qop".as_slice(), b"auth".as_slice(), false));
    assert!(parse_authorization(b"Digest bad_param").is_err());
    assert!(parse_authorization(b"Basic abc\r\n").is_err());
    assert!(is_valid_token68(b"abc-_~+/=="));
    assert!(!is_valid_token68(b"a=b"));

    // RFC 9110 §11.6.1 multi-challenge WWW-Authenticate / Proxy-Authenticate
    let www = br#"Newauth realm="apps", type=1, title="Login to \"apps\"", Basic realm="simple", Negotiate YII=, Custom"#;
    let chs: Vec<_> = parse_challenges(www).collect::<Result<_, _>>().unwrap();
    assert_eq!(chs.len(), 4);
    assert_eq!(chs[0].scheme, AuthScheme::Other(b"Newauth"));
    let AuthPayload::Params(p0) = chs[0].payload else { panic!("expected params") };
    assert_eq!(p0.collect::<Result<Vec<_>, _>>().unwrap().len(), 3);
    assert_eq!(chs[1].scheme, AuthScheme::Basic);
    assert_eq!(chs[2].scheme, AuthScheme::Other(b"Negotiate"));
    assert!(matches!(chs[2].payload, AuthPayload::Token68(b"YII=")));
    assert_eq!(chs[3].scheme, AuthScheme::Other(b"Custom"));
    assert!(matches!(chs[3].payload, AuthPayload::Empty));

    // Challenge encoders round-trip
    sink.clear();
    encode_challenge(AuthScheme::Basic, &[(b"realm", br#"api "v1""#), (b"charset", b"UTF-8")], &mut sink).unwrap();
    assert_eq!(sink.as_slice(), br#"Basic realm="api \"v1\"", charset="UTF-8""#);
    assert_eq!(parse_challenges(sink.as_slice()).collect::<Result<Vec<_>, _>>().unwrap().len(), 1);
    sink.clear();
    encode_challenge_token68(AuthScheme::Other(b"Negotiate"), b"YII=", &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"Negotiate YII=");
}

#[test]
fn auth_simd_token68_and_chunked_basic_boundaries() {
    // Exhaustive 256-byte token68 validation across scalar (<16) and SIMD (>=16 head & tail) positions
    for b in 0u8..=255 {
        let valid_body = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/');
        assert_eq!(is_valid_token68(&[b'a', b, b'z']), valid_body, "scalar byte {b:#x}");
        let mut simd_head = [b'a'; 20];
        simd_head[3] = b;
        assert_eq!(is_valid_token68(&simd_head), valid_body, "simd head byte {b:#x}");
        let mut simd_tail = [b'a'; 20];
        simd_tail[18] = b;
        assert_eq!(is_valid_token68(&simd_tail), valid_body, "simd tail byte {b:#x}");
    }
    for len in 1..=48 {
        let mut tok = vec![b'A'; len];
        assert!(is_valid_token68(&tok));
        tok.push(b'=');
        assert!(is_valid_token68(&tok));
        tok.push(b'=');
        assert!(is_valid_token68(&tok));
    }
    assert!(!is_valid_token68(b"") && !is_valid_token68(b"=") && !is_valid_token68(b"===") && !is_valid_token68(b"aaaaaaaaaaaaaaaa=a"));

    // Error precedence on fast-path Bearer / Basic and encoders
    assert_eq!(parse_authorization(b"Bearer tok\x01"), Err(AuthError::InvalidControlByte));
    assert_eq!(parse_authorization(b"Basic tok\x01"), Err(AuthError::InvalidControlByte));
    assert_eq!(parse_authorization(b"Bearer bad tok"), Err(AuthError::InvalidToken68));
    assert_eq!(parse_authorization(b"Basic\tabc"), Err(AuthError::InvalidSyntax));
    assert_eq!(parse_authorization(b"Basic\tabc\x01"), Err(AuthError::InvalidControlByte));
    assert_eq!(parse_authorization(b"bEaReR   abc.def-123=="), Ok(Credentials::Bearer(b"abc.def-123==")));
    assert_eq!(parse_authorization(b"bAsIc   QWxhZGRpbjpvcGVuIHNlc2FtZQ=="), Ok(Credentials::Basic(b"QWxhZGRpbjpvcGVuIHNlc2FtZQ==")));
    let mut tmp = [0u8; 64];
    assert_eq!(encode_bearer(b"tok\x01", &mut SliceSink::new(&mut tmp)), Err(AuthError::InvalidControlByte));
    assert_eq!(encode_bearer(b"bad tok", &mut SliceSink::new(&mut tmp)), Err(AuthError::InvalidToken68));
    assert_eq!(encode_challenge_token68(AuthScheme::Bearer, b"tok\x01", &mut SliceSink::new(&mut tmp)), Err(AuthError::InvalidControlByte));
    assert_eq!(encode_basic(b"u:s\x01", b"p", &mut SliceSink::new(&mut tmp)), Err(AuthError::InvalidSyntax));

    // Basic encode/decode round-trip across all length remainders (<=60 fast path, >60 bridge, >128 streaming Vec sink)
    let mut wire = [0u8; 512];
    let mut dec = [0u8; 512];
    for ulen in [0usize, 1, 2, 3, 7, 11, 12, 13, 25, 48, 70] {
        for plen in [0usize, 1, 2, 3, 11, 12, 13, 35, 60, 110] {
            let user: Vec<u8> = (0..ulen).map(|i| b'a' + (i % 26) as u8).collect();
            let pass: Vec<u8> = (0..plen).map(|i| b'0' + (i % 10) as u8).collect();
            let mut sink = SliceSink::new(&mut wire);
            let n = encode_basic(&user, &pass, &mut sink).unwrap();
            assert_eq!(n, sink.as_slice().len());
            let Credentials::Basic(b64) = parse_authorization(sink.as_slice()).unwrap() else { panic!("expected Basic") };
            let pair = decode_basic_into(b64, &mut dec).unwrap();
            assert_eq!((pair.user_id, pair.password), (user.as_slice(), pass.as_slice()));
            #[cfg(feature = "alloc")]
            {
                let mut vsink = Vec::new();
                let vn = encode_basic(&user, &pass, &mut vsink).unwrap();
                assert_eq!((vn, vsink.as_slice()), (n, sink.as_slice()));
            }
        }
    }
    // Zeroization on decode error
    dec[..16].fill(0xAA);
    assert_eq!(decode_basic_into(b"YWJj", &mut dec), Err(AuthError::MissingColon));
    assert_eq!(&dec[..3], &[0, 0, 0]);
}

#[test]
fn proxy_header_appenders_reject_malformed_existing() {
    let mut hop = ForwardedElement::empty();
    hop.for_node = Some(Node { id: NodeId::Ipv4(b"10.0.0.1"), port: None });
    let via_hop = ViaHop { protocol_name: Some(b"HTTP"), protocol_version: b"2", received_by: b"edge1", comment: None };
    let mut buf = [0u8; 128];

    // append_forwarded rejects unterminated quotes, trailing commas, CTLs, invalid nodes, and duplicate params
    for bad in [b"for=\"unclosed".as_slice(), b"for=192.0.2.1,", b"for=192.0.2.1\r\n", b"for=not-an-ip", b"for=1.1.1.1;for=2.2.2.2", b"for=192.0.2.1;ext=\"a\x00b\""] {
        let mut sink = SliceSink::new(&mut buf);
        sink.try_extend_from_slice(b"keep").unwrap();
        assert!(append_forwarded(Some(bad), &hop, &mut sink).is_err(), "should reject existing Forwarded: {bad:?}");
        assert_eq!(sink.as_slice(), b"keep");
    }

    // append_x_forwarded_for rejects malformed IPs, trailing commas, quotes, and CTLs
    for bad in [b"bogus".as_slice(), b"192.0.2.1,", b"192.0.2.1, bogus", b"\"unclosed", b"192.0.2.1\r\n", b"192.0.2.1, , 10.0.0.2"] {
        let mut sink = SliceSink::new(&mut buf);
        sink.try_extend_from_slice(b"keep").unwrap();
        assert!(append_x_forwarded_for(Some(bad), b"10.0.0.1", &mut sink).is_err(), "should reject existing XFF: {bad:?}");
        assert_eq!(sink.as_slice(), b"keep");
    }

    // append_via rejects unterminated comments, trailing commas, missing received-by, and CTLs
    for bad in [b"1.1 proxy (unclosed".as_slice(), b"1.1 proxy,", b"1.1", b"1.1 proxy\r\n", b"1.1 proxy (ok) extra"] {
        let mut sink = SliceSink::new(&mut buf);
        sink.try_extend_from_slice(b"keep").unwrap();
        assert!(append_via(Some(bad), &via_hop, &mut sink).is_err(), "should reject existing Via: {bad:?}");
        assert_eq!(sink.as_slice(), b"keep");
    }

    // OWS-only existing behaves as absent; valid multi-hop existing succeeds
    let mut sink = SliceSink::new(&mut buf);
    append_forwarded(Some(b" \t "), &hop, &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"for=10.0.0.1");
    sink.clear();
    append_x_forwarded_for(Some(b"   "), b"10.0.0.1", &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"10.0.0.1");
    sink.clear();
    append_via(Some(b" \t "), &via_hop, &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"HTTP/2 edge1");
}
