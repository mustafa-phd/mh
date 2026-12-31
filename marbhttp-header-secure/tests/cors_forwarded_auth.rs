#[path = "common/enc.rs"]
mod enc;

use enc::enc_with;
use marbhttp_header_secure::{
    auth::{decode_basic_into, encode_basic, encode_bearer, encode_challenge, encode_challenge_token68, is_valid_token68, parse_authorization, parse_challenges, AuthError, AuthPayload, AuthScheme, Credentials},
    classify_known_header,
    cors::{
        encode_allow_credentials, encode_allow_methods, encode_header_names, encode_max_age, parse_allow_credentials, parse_allow_headers, parse_allow_methods, parse_allow_origin, parse_expose_headers, parse_max_age,
        parse_origin, parse_request_headers, parse_request_method, AccessControlAllowOrigin, CorsError, CorsHeaderList, CorsMethod, CorsMethods, KnownHeaderMask, Origin,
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
    assert_eq!(KnownHeader::COUNT, 70);
    assert_eq!(core::mem::size_of::<HeaderIndex>(), 80);
    for raw in [b"X-Forwarded-Host".as_slice(), b"x-forwarded-host", b"X-FORWARDED-HOST"] {
        assert_eq!(classify_known_header(raw), Some(KnownHeader::XForwardedHost));
    }
    for kh in KnownHeader::ALL {
        assert_eq!(classify_known_header(kh.as_bytes()), Some(kh));
    }
    let (mut raw, mut hdrs) = (Vec::new(), Vec::new());
    for kh in [KnownHeader::Host, KnownHeader::XForwardedHost, KnownHeader::XForwardedHost, KnownHeader::XForwardedProto, KnownHeader::XForwardedProto] {
        let no = raw.len() as u32;
        raw.extend_from_slice(kh.as_bytes());
        let vo = raw.len() as u32;
        raw.extend_from_slice(b"v");
        hdrs.push(Header { name: Span { off: no, len: kh.as_bytes().len() as u32 }, value: Span { off: vo, len: 1 } });
    }
    let idx = HeaderIndex::from_headers(&raw, &hdrs);
    assert!(
        idx.contains(KnownHeader::Host)
            && !idx.has_multiple(KnownHeader::Host)
            && idx.contains(KnownHeader::XForwardedHost)
            && idx.has_multiple(KnownHeader::XForwardedHost)
            && idx.contains(KnownHeader::XForwardedProto)
            && idx.has_multiple(KnownHeader::XForwardedProto)
            && idx.get_all(KnownHeader::XForwardedHost, &raw, &hdrs).count() == 2
            && idx.get_all(KnownHeader::XForwardedProto, &raw, &hdrs).count() == 2
    );
}
#[test]
fn cors_origin_and_all_access_control_headers() {
    for &(raw, exp) in &[
        (b"null".as_slice(), Origin::Null),
        (b" \tnull \t", Origin::Null),
        (b"https://example.com", Origin::Tuple { scheme: b"https", host: b"example.com", host_kind: HostKind::RegName, port: None }),
        (b"http://localhost:8080", Origin::Tuple { scheme: b"http", host: b"localhost", host_kind: HostKind::RegName, port: Some(8080) }),
        (b"https://[::1]:8443", Origin::Tuple { scheme: b"https", host: b"[::1]", host_kind: HostKind::Ipv6, port: Some(8443) }),
        (b"http://127.0.0.1:80", Origin::Tuple { scheme: b"http", host: b"127.0.0.1", host_kind: HostKind::Ipv4, port: Some(80) }),
    ] {
        assert_eq!(parse_origin(raw).unwrap(), exp);
    }
    for (err, cases) in [
        (CorsError::Empty, &[b"".as_slice(), b"   "][..]),
        (
            CorsError::InvalidOrigin,
            &[
                b"NULL".as_slice(),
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
            ][..],
        ),
    ] {
        for &bad in cases {
            assert_eq!(parse_origin(bad), Err(err), "bad={bad:?}");
        }
    }
    let acao = parse_allow_origin(b"https://app.example.com:8443").unwrap();
    let mut tiny = [0u8; 8];
    let mut tsink = SliceSink::new(&mut tiny);
    assert_eq!(
        (
            parse_allow_origin(b"*").unwrap(),
            parse_allow_origin(b"null").unwrap(),
            enc_with(64, |s| acao.encode(s)).as_slice(),
            acao.encode(&mut tsink),
            tsink.as_slice(),
            parse_allow_credentials(b"true"),
            parse_allow_credentials(b" true ")
        ),
        (AccessControlAllowOrigin::Any, AccessControlAllowOrigin::Null, b"https://app.example.com:8443".as_slice(), Err(CorsError::Overflow), b"".as_slice(), Ok(true), Ok(true))
    );
    for &(bad, err) in
        &[(b"True".as_slice(), CorsError::InvalidCredentials), (b"TRUE", CorsError::InvalidCredentials), (b"false", CorsError::InvalidCredentials), (b"1", CorsError::InvalidCredentials), (b"", CorsError::Empty)]
    {
        assert_eq!(parse_allow_credentials(bad), Err(err));
    }
    assert_eq!((encode_allow_credentials(false, &mut SliceSink::new(&mut [0u8; 8])), enc_with(8, |s| encode_allow_credentials(true, s)).as_slice()), (Err(CorsError::InvalidCredentials), b"true".as_slice()));
    for &(raw, exp) in &[
        (b"0".as_slice(), Ok(0)),
        (b" 86400 ", Ok(86400)),
        (b"18446744073709551615", Ok(u64::MAX)),
        (b"18446744073709551616", Err(CorsError::Overflow)),
        (b"-1", Err(CorsError::InvalidMaxAge)),
        (b"", Err(CorsError::Empty)),
    ] {
        assert_eq!(parse_max_age(raw), exp);
    }
    assert_eq!(
        (
            enc_with(16, |s| encode_max_age(86400, s)).as_slice(),
            parse_request_method(b"POST").unwrap(),
            parse_request_method(b"PROPFIND").unwrap(),
            parse_request_method(b"GET POST"),
            parse_request_method(b""),
            parse_allow_methods(b"*").unwrap()
        ),
        (b"86400".as_slice(), CorsMethod::Post, CorsMethod::Other(b"PROPFIND"), Err(CorsError::InvalidMethod), Err(CorsError::Empty), CorsMethods::Any)
    );
    let acam = parse_allow_methods(b"GET, POST, PATCH, PURGE").unwrap();
    assert!(acam.allows(CorsMethod::Get) && acam.allows(CorsMethod::Patch) && acam.allows(CorsMethod::Other(b"PURGE")) && !acam.allows(CorsMethod::Delete) && !acam.allows(CorsMethod::Other(b"MKCOL")));
    assert_eq!(enc_with(64, |s| acam.encode(s)), b"GET, POST, PATCH, PURGE");
    assert_eq!(enc_with(64, |s| encode_allow_methods(&[CorsMethod::Get, CorsMethod::Options], s)), b"GET, OPTIONS");
    let (req_h, exp_h) = (parse_request_headers(b"Authorization, Content-Type, X-Forwarded-Host, X-Custom-Token").unwrap(), parse_expose_headers(b"ETag, X-Request-Id").unwrap());
    assert!(
        req_h.contains_known(KnownHeader::Authorization)
            && req_h.contains_known(KnownHeader::ContentType)
            && req_h.contains_known(KnownHeader::XForwardedHost)
            && req_h.has_custom()
            && req_h.contains(b"x-custom-token")
            && !req_h.contains(b"x-other")
            && req_h.iter().count() == 4
            && parse_allow_headers(b"*").unwrap() == CorsHeaderList::Any
            && exp_h.allows_known(KnownHeader::ETag)
            && exp_h.allows(b"x-request-id")
            && !exp_h.allows(b"set-cookie")
            && parse_request_headers(b"X-Bad\r\nName") == Err(CorsError::InvalidHeaderName)
            && parse_request_headers(b"X-A, , X-B") == Err(CorsError::InvalidHeaderName)
    );
    assert_eq!(enc_with(64, |s| exp_h.encode(s)), b"ETag, X-Request-Id");
    assert_eq!(enc_with(64, |s| encode_header_names(&[b"Content-Type", b"X-Trace"], s)), b"Content-Type, X-Trace");
}
#[test]
fn forwarded_xff_proto_host_and_via() {
    let elems: Vec<_> =
        parse_forwarded(br#"for=192.0.2.60;proto=http;by=203.0.113.43, for="[2001:db8:cafe::17]:4711";by="_hidden:_p1";host="example.com:8443";proto=https;ext="a\"b\\c""#).collect::<Result<_, _>>().unwrap();
    assert_eq!(
        (elems.len(), elems[0].for_node, elems[0].by, elems[0].proto, elems[1].for_node, elems[1].by, elems[1].host, elems[1].proto, elems[1].extensions()),
        (
            2,
            Some(Node { id: NodeId::Ipv4(b"192.0.2.60"), port: None }),
            Some(Node { id: NodeId::Ipv4(b"203.0.113.43"), port: None }),
            Some(b"http".as_slice()),
            Some(Node { id: NodeId::Ipv6(b"2001:db8:cafe::17"), port: Some(NodePort::Numeric(4711)) }),
            Some(Node { id: NodeId::Obfuscated(b"_hidden"), port: Some(NodePort::Obfuscated(b"_p1")) }),
            Some(b"example.com:8443".as_slice()),
            Some(b"https".as_slice()),
            &[(b"ext".as_slice(), br#"a\"b\\c"#.as_slice())][..]
        )
    );
    let mut hop = ForwardedElement::empty();
    hop.for_node = Some(Node { id: NodeId::Ipv6(b"::1"), port: Some(NodePort::Numeric(443)) });
    hop.host = Some(b"api.example.com:8443");
    hop.proto = Some(b"https");
    let fwd_wire = enc_with(128, |s| append_forwarded(Some(b"for=192.0.2.1"), &hop, s));
    let reparsed: Vec<_> = parse_forwarded(&fwd_wire).collect::<Result<_, _>>().unwrap();
    assert_eq!((fwd_wire.as_slice(), reparsed.len(), reparsed[1].for_node), (br#"for=192.0.2.1, for="[::1]:443";host="api.example.com:8443";proto=https"#.as_slice(), 2, hop.for_node));
    for &(bad, err) in &[
        (b"".as_slice(), ForwardedError::Empty),
        (b"for=192.0.2.1;for=192.0.2.2", ForwardedError::InvalidSyntax),
        (b"for=\"unclosed", ForwardedError::InvalidSyntax),
        (b"for=192.0.2.1\r\n", ForwardedError::InvalidSyntax),
        (b"for=not-an-ip", ForwardedError::InvalidNode),
        (b"host=example.com:", ForwardedError::InvalidSyntax),
        (b"proto=1bad", ForwardedError::InvalidProto),
        (b"a=1;b=2;c=3;d=4;e=5;f=6;g=7;h=8;i=9", ForwardedError::TooManyExtensions),
    ] {
        assert_eq!(parse_forwarded(bad).find_map(Result::err), Some(err), "bad={bad:?}");
    }
    let xff = b"203.0.113.195, 2001:db8::1, 150.172.238.178";
    for (i, exp) in [(0, Some(b"150.172.238.178".as_slice())), (1, Some(b"2001:db8::1")), (2, Some(b"203.0.113.195")), (3, None)] {
        assert_eq!(resolve_x_forwarded_for_client(xff, i).unwrap(), exp);
    }
    assert_eq!(parse_x_forwarded_for(b"192.0.2.1, bogus").find_map(Result::err), Some(ForwardedError::InvalidNode));
    assert_eq!(enc_with(128, |s| append_x_forwarded_for(Some(b"192.0.2.1"), b"2001:db8::2", s)), b"192.0.2.1, 2001:db8::2");
    assert_eq!(
        (parse_x_forwarded_proto(b" https ").unwrap(), parse_x_forwarded_proto(b"9bad"), parse_x_forwarded_host(b"edge.example.com:8443").unwrap().port(), parse_x_forwarded_host(b"edge.example.com:")),
        (b"https".as_slice(), Err(ForwardedError::InvalidProto), Some(8443), Err(ForwardedError::InvalidHost))
    );
    assert_eq!((enc_with(32, |s| encode_x_forwarded_proto(b"https", s)), enc_with(32, |s| encode_x_forwarded_host(b"[::1]:8443", s))), (b"https".to_vec(), b"[::1]:8443".to_vec()));
    let hops: Vec<_> = parse_via(b"1.0 fred, 1.1 p.example.net:8080 (Apache/1.1 (nested, comma)), HTTP/2 edge1").collect::<Result<_, _>>().unwrap();
    assert_eq!(
        (hops.len(), hops[0], hops[1].comment, hops[2]),
        (
            3,
            ViaHop { protocol_name: None, protocol_version: b"1.0", received_by: b"fred", comment: None },
            Some(b"(Apache/1.1 (nested, comma))".as_slice()),
            ViaHop { protocol_name: Some(b"HTTP"), protocol_version: b"2", received_by: b"edge1", comment: None }
        )
    );
    assert!(
        enc_with(64, |s| append_via(Some(b"1.1 proxy1"), &hops[2], s)) == b"1.1 proxy1, HTTP/2 edge1"
            && parse_via(b"1.1 proxy (unclosed").find_map(Result::err) == Some(ForwardedError::InvalidVia)
            && parse_via(b"1.1").find_map(Result::err) == Some(ForwardedError::InvalidVia)
    );
    let (mut state, mut fbuf) = (0x1234_5678_9abc_def0u64, [0u8; 64]);
    for iter in 0..512 {
        let len = (iter % 64) + 1;
        for b in &mut fbuf[..len] {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (state >> 56) as u8;
        }
        let _ = (parse_forwarded(&fbuf[..len]).take(32).count(), parse_via(&fbuf[..len]).take(32).count());
    }
    for ok_ip in [b"::".as_slice(), b"::1", b"2001:db8::", b"::ffff:192.0.2.1", b"1:2:3:4:5:6:192.0.2.1", b"1:2:3:4:5:6:7:8", b"[::1]", b"[2001:db8::1]"] {
        assert_eq!(resolve_x_forwarded_for_client(ok_ip, 0), Ok(Some(ok_ip)));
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
        assert_eq!(resolve_x_forwarded_for_client(bad_ip, 0), Err(ForwardedError::InvalidNode), "bad_ip={bad_ip:?}");
    }
    assert_eq!((resolve_x_forwarded_for_client(b"bogus, 192.0.2.1", 0), resolve_x_forwarded_for_client(b"   ", 0)), (Err(ForwardedError::InvalidNode), Err(ForwardedError::Empty)));
    for bad_xff in [b", 192.0.2.1".as_slice(), b"192.0.2.1,", b"192.0.2.1, , 10.0.0.1"] {
        assert_eq!(resolve_x_forwarded_for_client(bad_xff, 0), Err(ForwardedError::InvalidNode));
    }
    let (fwd_q, via_esc): (Vec<_>, Vec<_>) = (
        parse_forwarded(br#"FoR=192.0.2.1;By=10.0.0.1;HoSt=example.com;PrOtO=https;ext="a,b", for=10.0.0.2"#).collect::<Result<_, _>>().unwrap(),
        parse_via(br#"1.1 p1 (a \(b\), (c, d)), HTTP/2 p2"#).collect::<Result<_, _>>().unwrap(),
    );
    assert_eq!((fwd_q.len(), fwd_q[0].extensions(), via_esc.len(), via_esc[0].comment), (2, &[(b"ext".as_slice(), b"a,b".as_slice())][..], 2, Some(br#"(a \(b\), (c, d))"#.as_slice())));
    for &(bad_fwd, err) in &[
        (b"for=192.0.2.1, ".as_slice(), ForwardedError::Empty),
        (b", for=192.0.2.1", ForwardedError::Empty),
        (b"for=192.0.2.1, , for=10.0.0.1", ForwardedError::Empty),
        (b"for=192.0.2.1; , for=10.0.0.1", ForwardedError::InvalidSyntax),
        (b"for=192.0.2.1;ext=\"a\x01b\"", ForwardedError::InvalidSyntax),
    ] {
        assert_eq!(parse_forwarded(bad_fwd).find_map(Result::err), Some(err), "bad_fwd={bad_fwd:?}");
    }
    for bad_via in [b"1.1 p1, ".as_slice(), b", 1.1 p1", b"1.1 p1, , 1.1 p2", b"1.1 p1 (ok) extra", b"1.1 p1 )", b"1.1 p1 ((((((((()))))))))"] {
        assert_eq!(parse_via(bad_via).find_map(Result::err), Some(if bad_via.contains(&b',') { ForwardedError::Empty } else { ForwardedError::InvalidVia }), "bad_via={bad_via:?}");
    }
    let mut tiny = [0u8; 4];
    let mut tsink = SliceSink::new(&mut tiny);
    assert_eq!(
        (hop.encode(&mut tsink), tsink.is_empty(), append_x_forwarded_for(None, b"192.0.2.1", &mut tsink), append_via(None, &hops[2], &mut tsink)),
        (Err(ForwardedError::Overflow), true, Err(ForwardedError::Overflow), Err(ForwardedError::Overflow))
    );
    assert_eq!(
        (parse_origin(b"HTTPS://example.com").unwrap(), parse_origin(b"app+v1://host:1234").unwrap()),
        (Origin::Tuple { scheme: b"HTTPS", host: b"example.com", host_kind: HostKind::RegName, port: None }, Origin::Tuple { scheme: b"app+v1", host: b"host", host_kind: HostKind::RegName, port: Some(1234) })
    );
    let wide = parse_request_headers(b"Accept, Origin, Host, Authorization, Content-Type, X-Trace-Id, Cache-Control").unwrap();
    assert!(
        parse_origin(b"https://") == Err(CorsError::InvalidOrigin)
            && parse_origin(b"http://") == Err(CorsError::InvalidOrigin)
            && parse_allow_origin(b"https://") == Err(CorsError::InvalidOrigin)
            && parse_allow_origin(b"http://") == Err(CorsError::InvalidOrigin)
            && parse_allow_methods(b"GET, POST, BAD METHOD") == Err(CorsError::InvalidMethod)
            && parse_allow_methods(b"GET, ") == Err(CorsError::InvalidMethod)
            && parse_request_headers(b"Accept, Content-Type, Bad Header") == Err(CorsError::InvalidHeaderName)
            && parse_allow_headers(b"Authorization, X-Custom-1, ") == Err(CorsError::InvalidHeaderName)
            && wide.iter().count() == 7
            && wide.contains_known(KnownHeader::CacheControl)
            && wide.contains(b"x-trace-id")
    );
}
#[test]
fn auth_credentials_basic_ct_and_challenges() {
    for &(raw, exp) in &[(b"basic".as_slice(), AuthScheme::Basic), (b"BEARER", AuthScheme::Bearer), (b"DiGeSt", AuthScheme::Digest), (b"HOBA", AuthScheme::Other(b"HOBA"))] {
        assert_eq!(AuthScheme::parse(raw).unwrap(), exp);
    }
    assert_eq!((AuthScheme::parse(b""), AuthScheme::parse(b"bad scheme"), parse_authorization(b"\"bad\" tok")), (Err(AuthError::InvalidScheme), Err(AuthError::InvalidScheme), Err(AuthError::InvalidScheme)));
    let mut dec = [0u8; 128];
    for &(user, pass) in &[(b"Aladdin".as_slice(), b"open sesame".as_slice()), (b"alice", b""), (b"bob", b"p:a:s:s"), (b"", b"secret")] {
        let wire = enc_with(128, |s| encode_basic(user, pass, s));
        let creds = parse_authorization(&wire).unwrap();
        let dbg = format!("{creds:?}");
        assert!(dbg.contains("<redacted>") && !dbg.contains("open sesame") && !dbg.contains("secret") && !dbg.contains("QWxh"));
        let Credentials::Basic(b64) = creds else { panic!("expected Basic") };
        let pair = decode_basic_into(b64, &mut dec).unwrap();
        let pdbg = format!("{pair:?}");
        assert!((pair.user_id, pair.password) == (user, pass) && pdbg.contains("<redacted>") && !pdbg.contains("Aladdin") && !pdbg.contains("secret"));
    }
    for &(b64, err) in &[
        (b"abc".as_slice(), AuthError::InvalidBase64),
        (b"AB==", AuthError::InvalidBase64),
        (b"AAB=", AuthError::InvalidBase64),
        (b"A=AA", AuthError::InvalidBase64),
        (b"YWJj", AuthError::MissingColon),
        (b"YToA", AuthError::InvalidControlByte),
    ] {
        assert_eq!(decode_basic_into(b64, &mut dec), Err(err));
    }
    let (mut wire, mut tiny) = ([0u8; 128], [0u8; 4]);
    assert_eq!((encode_basic(b"a:b", b"c", &mut SliceSink::new(&mut wire)), encode_basic(b"a", b"b\r\nc", &mut SliceSink::new(&mut wire))), (Err(AuthError::InvalidSyntax), Err(AuthError::InvalidControlByte)));
    let bwire = enc_with(128, |s| encode_bearer(b"eyJhbGciOiJIUzI1NiJ9.payload.sig==", s));
    let (bcred, mut tsink) = (parse_authorization(&bwire).unwrap(), SliceSink::new(&mut tiny));
    assert!(
        matches!(bcred, Credentials::Bearer(b"eyJhbGciOiJIUzI1NiJ9.payload.sig=="))
            && !format!("{bcred:?}").contains("eyJhbGci")
            && encode_bearer(b"abcdef", &mut tsink) == Err(AuthError::BufferTooSmall)
            && tsink.as_slice().is_empty()
    );
    let Credentials::Digest(iter) = parse_authorization(br#"Digest username="Mufasa", realm="http-auth@example.org", qop=auth"#).unwrap() else { panic!("expected Digest") };
    let params: Vec<_> = iter.collect::<Result<_, _>>().unwrap();
    assert_eq!(
        (params.len(), (params[0].name, params[0].value, params[0].quoted), (params[2].name, params[2].value, params[2].quoted)),
        (3, (b"username".as_slice(), b"Mufasa".as_slice(), true), (b"qop".as_slice(), b"auth".as_slice(), false))
    );
    assert!(
        parse_authorization(b"Digest bad_param") == Err(AuthError::InvalidParam)
            && parse_authorization(b"Basic abc\r\n") == Err(AuthError::InvalidControlByte)
            && is_valid_token68(b"abc-_~+/==")
            && !is_valid_token68(b"a=b")
    );
    let chs: Vec<_> = parse_challenges(br#"Newauth realm="apps", type=1, title="Login to \"apps\"", Basic realm="simple", Negotiate YII=, Custom"#).collect::<Result<_, _>>().unwrap();
    let AuthPayload::Params(p0) = chs[0].payload else { panic!("expected params") };
    assert_eq!(
        (chs.len(), chs[0].scheme, p0.collect::<Result<Vec<_>, _>>().unwrap().len(), chs[1].scheme, chs[2].scheme, chs[3].scheme),
        (4, AuthScheme::Other(b"Newauth"), 3, AuthScheme::Basic, AuthScheme::Other(b"Negotiate"), AuthScheme::Other(b"Custom"))
    );
    assert!(matches!(chs[2].payload, AuthPayload::Token68(b"YII=")) && matches!(chs[3].payload, AuthPayload::Empty));
    let ch_wire = enc_with(128, |s| encode_challenge(AuthScheme::Basic, &[(b"realm", br#"api "v1""#), (b"charset", b"UTF-8")], s));
    assert_eq!((ch_wire.as_slice(), parse_challenges(&ch_wire).collect::<Result<Vec<_>, _>>().unwrap().len()), (br#"Basic realm="api \"v1\"", charset="UTF-8""#.as_slice(), 1));
    assert_eq!(enc_with(64, |s| encode_challenge_token68(AuthScheme::Other(b"Negotiate"), b"YII=", s)), b"Negotiate YII=");
}
#[test]
fn auth_simd_token68_and_chunked_basic_boundaries() {
    for b in 0u8..=255 {
        let valid = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/');
        let (mut head, mut tail) = ([b'a'; 20], [b'a'; 20]);
        (head[3], tail[18]) = (b, b);
        assert_eq!((is_valid_token68(&[b'a', b, b'z']), is_valid_token68(&head), is_valid_token68(&tail)), (valid, valid, valid), "b={b:#x}");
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
    for &(raw, exp) in &[
        (b"Bearer tok\x01".as_slice(), Err(AuthError::InvalidControlByte)),
        (b"Basic tok\x01", Err(AuthError::InvalidControlByte)),
        (b"Bearer bad tok", Err(AuthError::InvalidToken68)),
        (b"Basic\tabc", Err(AuthError::InvalidSyntax)),
        (b"Basic\tabc\x01", Err(AuthError::InvalidControlByte)),
        (b"bEaReR   abc.def-123==", Ok(Credentials::Bearer(b"abc.def-123=="))),
        (b"bAsIc   QWxhZGRpbjpvcGVuIHNlc2FtZQ==", Ok(Credentials::Basic(b"QWxhZGRpbjpvcGVuIHNlc2FtZQ=="))),
    ] {
        assert_eq!(parse_authorization(raw), exp);
    }
    let mut tmp = [0u8; 64];
    assert_eq!(
        (
            encode_bearer(b"tok\x01", &mut SliceSink::new(&mut tmp)),
            encode_bearer(b"bad tok", &mut SliceSink::new(&mut tmp)),
            encode_challenge_token68(AuthScheme::Bearer, b"tok\x01", &mut SliceSink::new(&mut tmp)),
            encode_basic(b"u:s\x01", b"p", &mut SliceSink::new(&mut tmp))
        ),
        (Err(AuthError::InvalidControlByte), Err(AuthError::InvalidToken68), Err(AuthError::InvalidControlByte), Err(AuthError::InvalidSyntax))
    );
    let (mut wire, mut dec) = ([0u8; 512], [0u8; 512]);
    for ulen in [0usize, 1, 2, 3, 7, 11, 12, 13, 25, 48, 70] {
        for plen in [0usize, 1, 2, 3, 11, 12, 13, 35, 60, 110] {
            let (user, pass): (Vec<u8>, Vec<u8>) = ((0..ulen).map(|i| b'a' + (i % 26) as u8).collect(), (0..plen).map(|i| b'0' + (i % 10) as u8).collect());
            let mut sink = SliceSink::new(&mut wire);
            let n = encode_basic(&user, &pass, &mut sink).unwrap();
            assert_eq!(n, sink.as_slice().len());
            let Credentials::Basic(b64) = parse_authorization(sink.as_slice()).unwrap() else { panic!("expected Basic") };
            let pair = decode_basic_into(b64, &mut dec).unwrap();
            assert_eq!((pair.user_id, pair.password), (user.as_slice(), pass.as_slice()));
            #[cfg(feature = "alloc")]
            {
                let mut vsink = Vec::new();
                assert_eq!((encode_basic(&user, &pass, &mut vsink).unwrap(), vsink.as_slice()), (n, sink.as_slice()));
            }
        }
    }
    dec[..16].fill(0xAA);
    assert_eq!(decode_basic_into(b"YWJj", &mut dec), Err(AuthError::MissingColon));
    assert_eq!(&dec[..3], &[0, 0, 0]);
}
#[test]
fn auth_basic_bridge_61_to_96_byte_credentials_regression() {
    let (mut wire, mut dec) = ([0u8; 256], [0u8; 128]);
    // Exhaustively cover total credential lengths 61..=96 (the bridge-buffer window inside
    // encode_basic_into and encode_basic_sink's enc_len <= 128 path) across all ulen % 3
    // residues as well as empty-password tail cases (blen = 1, 2, 3).
    for total in 61usize..=96 {
        for &plen in &[0usize, 1, 2, 3, total / 2, total - 1] {
            let ulen = total - 1 - plen;
            let user: Vec<u8> = (0..ulen).map(|i| b'a' + (i % 26) as u8).collect();
            let pass: Vec<u8> = (0..plen).map(|i| b'!' + (i % 90) as u8).collect();
            let mut sink = SliceSink::new(&mut wire);
            let n = encode_basic(&user, &pass, &mut sink).unwrap();
            let expected_len = 6 + total.div_ceil(3) * 4;
            assert_eq!((n, sink.as_slice().len()), (expected_len, expected_len), "total={total}, ulen={ulen}, plen={plen}");
            let Credentials::Basic(b64) = parse_authorization(sink.as_slice()).unwrap() else { panic!("expected Basic") };
            let pair = decode_basic_into(b64, &mut dec).unwrap();
            assert_eq!((pair.user_id, pair.password), (user.as_slice(), pass.as_slice()));
            #[cfg(feature = "alloc")]
            {
                let mut vsink = Vec::new();
                assert_eq!((encode_basic(&user, &pass, &mut vsink).unwrap(), vsink.as_slice()), (n, sink.as_slice()));
            }
            let mut short = [0u8; 256];
            let mut short_sink = SliceSink::new(&mut short[..expected_len - 1]);
            short_sink.try_extend_from_slice(b"keep").unwrap();
            assert_eq!((encode_basic(&user, &pass, &mut short_sink), short_sink.as_slice()), (Err(AuthError::BufferTooSmall), b"keep".as_slice()));
        }
    }
}
#[test]
fn proxy_header_appenders_reject_malformed_existing() {
    let (mut hop, via_hop, mut buf) = (ForwardedElement::empty(), ViaHop { protocol_name: Some(b"HTTP"), protocol_version: b"2", received_by: b"edge1", comment: None }, [0u8; 128]);
    hop.for_node = Some(Node { id: NodeId::Ipv4(b"10.0.0.1"), port: None });
    fn check_err(buf: &mut [u8], cases: &[(&[u8], ForwardedError)], f: impl Fn(&[u8], &mut SliceSink<'_>) -> Result<usize, ForwardedError>) {
        for &(bad, err) in cases {
            let mut sink = SliceSink::new(buf);
            sink.try_extend_from_slice(b"keep").unwrap();
            assert_eq!((f(bad, &mut sink), sink.as_slice()), (Err(err), b"keep".as_slice()));
        }
    }
    check_err(
        &mut buf,
        &[
            (b"for=\"unclosed", ForwardedError::InvalidSyntax),
            (b"for=192.0.2.1,", ForwardedError::Empty),
            (b"for=192.0.2.1\r\n", ForwardedError::InvalidSyntax),
            (b"for=not-an-ip", ForwardedError::InvalidNode),
            (b"for=1.1.1.1;for=2.2.2.2", ForwardedError::InvalidSyntax),
            (b"for=192.0.2.1;ext=\"a\x00b\"", ForwardedError::InvalidSyntax),
        ],
        |bad, s| append_forwarded(Some(bad), &hop, s),
    );
    check_err(
        &mut buf,
        &[
            (b"bogus", ForwardedError::InvalidNode),
            (b"192.0.2.1,", ForwardedError::Empty),
            (b"192.0.2.1, bogus", ForwardedError::InvalidNode),
            (b"\"unclosed", ForwardedError::InvalidNode),
            (b"192.0.2.1\r\n", ForwardedError::InvalidNode),
            (b"192.0.2.1, , 10.0.0.2", ForwardedError::InvalidNode),
        ],
        |bad, s| append_x_forwarded_for(Some(bad), b"10.0.0.1", s),
    );
    check_err(
        &mut buf,
        &[
            (b"1.1 proxy (unclosed", ForwardedError::InvalidVia),
            (b"1.1 proxy,", ForwardedError::Empty),
            (b"1.1", ForwardedError::InvalidVia),
            (b"1.1 proxy\r\n", ForwardedError::InvalidVia),
            (b"1.1 proxy (ok) extra", ForwardedError::InvalidVia),
        ],
        |bad, s| append_via(Some(bad), &via_hop, s),
    );
    assert_eq!(
        (enc_with(64, |s| append_forwarded(Some(b" \t "), &hop, s)), enc_with(64, |s| append_x_forwarded_for(Some(b"   "), b"10.0.0.1", s)), enc_with(64, |s| append_via(Some(b" \t "), &via_hop, s))),
        (b"for=10.0.0.1".to_vec(), b"10.0.0.1".to_vec(), b"HTTP/2 edge1".to_vec())
    );
}
#[test]
fn cors_method_bit_known_header_mask_bits_u64_and_known_mask() {
    let std_methods = [CorsMethod::Get, CorsMethod::Head, CorsMethod::Post, CorsMethod::Put, CorsMethod::Delete, CorsMethod::Connect, CorsMethod::Options, CorsMethod::Trace, CorsMethod::Patch];
    for (i, m) in std_methods.iter().enumerate() {
        assert_eq!(m.bit(), 1u16 << i);
    }
    assert_eq!(CorsMethod::Other(b"PURGE").bit(), 0);

    let mut mask = KnownHeaderMask::EMPTY;
    assert_eq!(mask.bits_u64(), 0);
    mask.insert(KnownHeader::Host);
    mask.insert(KnownHeader::Authorization);
    assert_eq!(mask.bits_u64(), (1u64 << KnownHeader::Host.index()) | (1u64 << KnownHeader::Authorization.index()));

    let mut hi_only = KnownHeaderMask::EMPTY;
    hi_only.insert(KnownHeader::XForwardedProto);
    assert_eq!(hi_only.bits_u64(), 0);
    assert_eq!(hi_only.bits(), 1u128 << KnownHeader::XForwardedProto.index());

    let parsed = parse_request_headers(b"Host, Authorization, X-Forwarded-Proto, X-Custom").unwrap();
    let km = parsed.known_mask();
    assert!(km.contains(KnownHeader::Host) && km.contains(KnownHeader::Authorization) && km.contains(KnownHeader::XForwardedProto) && !km.contains(KnownHeader::Cookie));
    assert_eq!(km.bits_u64(), (1u64 << KnownHeader::Host.index()) | (1u64 << KnownHeader::Authorization.index()));
}
#[test]
fn decode_basic_into_zeroes_output_on_error() {
    let mut out = [0xAAu8; 32];
    assert_eq!(decode_basic_into(b"dXNlcjpwYXNzBw==", &mut out), Err(AuthError::InvalidControlByte));
    assert!(out[..10].iter().all(|&b| b == 0));
    let mut out2 = [0xBBu8; 32];
    assert_eq!(decode_basic_into(b"bm9jb2xvbg==", &mut out2), Err(AuthError::MissingColon));
    assert!(out2[..7].iter().all(|&b| b == 0));
    let mut out3 = [0u8; 32];
    let creds = decode_basic_into(b"QWxhZGRpbjpvcGVuIHNlc2FtZQ==", &mut out3).unwrap();
    assert_eq!((creds.user_id, creds.password), (b"Aladdin".as_slice(), b"open sesame".as_slice()));
}
#[test]
fn challenge_iter_lazy_ctl_and_precedence() {
    let mut it = parse_challenges(b"Basic realm=\"ok\", Bearer error=\"bad\x01\"");
    assert!(it.next().unwrap().is_ok());
    assert_eq!((it.next(), it.next()), (Some(Err(AuthError::InvalidControlByte)), None));
}
#[test]
fn forwarded_uppercase_and_mixed_case_unknown() {
    for raw in [b"for=UNKNOWN".as_slice(), b"for=Unknown", b"for=uNkNoWn", b"for=\"UNKNOWN\""] {
        let el = parse_forwarded(raw).next().unwrap().unwrap();
        assert_eq!((el.for_node.unwrap().id, el.for_node.unwrap().port), (NodeId::Unknown, None), "raw={raw:?}");
    }
    let with_port = parse_forwarded(b"by=\"UNKNOWN:8080\";for=\"Unknown:_obf\";proto=https;host=example.com").next().unwrap().unwrap();
    assert_eq!(
        (with_port.by.unwrap().id, with_port.by.unwrap().port, with_port.for_node.unwrap().id, with_port.for_node.unwrap().port),
        (NodeId::Unknown, Some(NodePort::Numeric(8080)), NodeId::Unknown, Some(NodePort::Obfuscated(b"_obf")))
    );
    assert_eq!(enc_with(128, |s| with_port.encode(s)), b"by=\"unknown:8080\";for=\"unknown:_obf\";host=example.com;proto=https");
}
#[test]
fn rsplit_byte_swar_no_adjacent_borrow_false_split() {
    for bad in [
        b"192.0.2.1,-10.0.0.1".as_slice(),
        b"192.0.2.10,-10.0.0.1",
        b"192.0.2.100,-10.0.0.1",
        b"203.0.113.195, 70.41.3.18,-10.0.0.1",
        b"1.1.1.1,-2.2.2.2, 3.3.3.3",
        b"12.34.56.78,-9.8.7.6",
        b"123.45.67.89,-1.2.3.4",
        b"10.0.0.1, 10.0.0.2,-10.0.0.3",
    ] {
        assert_eq!((resolve_x_forwarded_for_client(bad, 0), resolve_x_forwarded_for_client(bad, 1)), (Err(ForwardedError::InvalidNode), Err(ForwardedError::InvalidNode)));
    }
    for (skip, exp) in [(0, Some(b"150.172.238.178".as_slice())), (1, Some(b"70.41.3.18")), (2, Some(b"203.0.113.195")), (3, None)] {
        assert_eq!(resolve_x_forwarded_for_client(b"203.0.113.195, 70.41.3.18, 150.172.238.178", skip), Ok(exp));
    }
}
#[test]
fn forwarded_xff_via_swar_and_round_trip() {
    use marbhttp_header_secure::SliceSink;
    let xff = b"203.0.113.195, 2001:db8::1, [2001:db8:85a3::8a2e:370:7334], 70.41.3.18, ::1";
    assert_eq!(
        (parse_x_forwarded_for(xff).map(Result::unwrap).collect::<Vec<_>>(), resolve_x_forwarded_for_client(b"192.0.2.1,-bad-ip", 0)),
        (vec![b"203.0.113.195".as_slice(), b"2001:db8::1", b"[2001:db8:85a3::8a2e:370:7334]", b"70.41.3.18", b"::1"], Err(ForwardedError::InvalidNode))
    );
    for (i, exp) in [(0, Some(b"::1".as_slice())), (2, Some(b"[2001:db8:85a3::8a2e:370:7334]")), (4, Some(b"203.0.113.195")), (5, None)] {
        assert_eq!(resolve_x_forwarded_for_client(xff, i).unwrap(), exp);
    }
    let mut el = ForwardedElement::empty();
    el.for_node = Some(Node { id: NodeId::Ipv6(b"2001:db8::1"), port: Some(NodePort::Numeric(4711)) });
    el.by = Some(Node { id: NodeId::Obfuscated(b"_edge-01"), port: None });
    el.host = Some(b"api.example.com:8443");
    el.proto = Some(b"https");
    el.push_extension(b"x-trace", b"prefix_01234567\"quoted\\slash_89abcdef").unwrap();
    let mut raw_out = [0u8; 256];
    let fwd_wire = enc_with(256, |s| el.encode(s));
    let parsed = parse_forwarded(&fwd_wire).next().unwrap().unwrap();
    assert_eq!((parsed.for_node, parsed.by, parsed.host, parsed.proto), (el.for_node, el.by, el.host, el.proto));
    let hop = ViaHop { protocol_name: Some(b"HTTP"), protocol_version: b"2", received_by: b"[::1]:8080", comment: Some(b"(edge (v2))") };
    let mut out = SliceSink::new(&mut raw_out);
    assert_eq!(
        (append_forwarded(Some(b"for=192.0.2.1;x=\"\x80\""), &el, &mut out), out.is_empty(), append_via(Some(b"1.1 proxy (\x80)"), &hop, &mut out), out.is_empty()),
        (Err(ForwardedError::InvalidSyntax), true, Err(ForwardedError::InvalidVia), true)
    );
    let via_wire = enc_with(256, |s| append_via(Some(b"1.1 edge-a.example.com:8080, 1.1 pseudonym_01"), &hop, s));
    let via_hops: Vec<_> = parse_via(&via_wire).map(Result::unwrap).collect();
    assert_eq!((via_hops.len(), via_hops[2]), (3, hop));
}
#[test]
fn websocket_rfc6455_codecs_and_typed_headers() {
    use marbhttp_header_secure::websocket::{SecWebSocketAccept, SecWebSocketExtensions, SecWebSocketKey, SecWebSocketProtocol, SecWebSocketVersion, Upgrade, UpgradeProtocol, WebSocketError};
    // 5 new Sec-WebSocket-* known headers classified case-insensitively in O(1).
    for (raw, expected) in [
        (b"Sec-WebSocket-Key".as_slice(), KnownHeader::SecWebSocketKey),
        (b"sec-websocket-accept", KnownHeader::SecWebSocketAccept),
        (b"SEC-WEBSOCKET-VERSION", KnownHeader::SecWebSocketVersion),
        (b"Sec-WebSocket-Protocol", KnownHeader::SecWebSocketProtocol),
        (b"sec-websocket-extensions", KnownHeader::SecWebSocketExtensions),
    ] {
        assert_eq!(classify_known_header(raw), Some(expected));
    }

    // RFC 6455 Section 1.2 canonical test vector + key/accept validation edge cases.
    let key = SecWebSocketKey::parse(b"dGhlIHNhbXBsZSBub25jZQ==").unwrap();
    let accept = SecWebSocketAccept::from(key);
    assert_eq!((accept.as_bytes(), SecWebSocketAccept::parse(accept.as_bytes()), SecWebSocketKey::from_nonce(*b"the sample nonce")), (b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", Ok(accept), key));
    for (bad, err) in [
        (b"".as_slice(), WebSocketError::Empty),
        (b"dGhlIHNhbXBsZSBub25jZQ=", WebSocketError::InvalidKey),
        (b"dGhlIHNhbXBsZSBub25jZQ===", WebSocketError::InvalidKey),
        (b"dGhlIHNhbXBsZSBub25jZQ=A", WebSocketError::InvalidKey),
        (b"dGhlIHNhbXBsZSBub25jZR==", WebSocketError::InvalidKey),
        (b"dGhlIHNhbXBsZSBub25jZ!== ", WebSocketError::InvalidKey),
        (b"dGhl\r\nNhbXBsZSBub25jZQ==", WebSocketError::InvalidControlByte),
    ] {
        assert_eq!(SecWebSocketKey::parse(bad), Err(err), "bad key {bad:?}");
    }
    for (bad, err) in [
        (b"".as_slice(), WebSocketError::Empty),
        (b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo", WebSocketError::InvalidAccept),
        (b"s3pPLMBiTxaQ9kYGzzhZRbK+xOp=", WebSocketError::InvalidAccept),
        (b"s3pPLMBiTxaQ9kYGzzhZRbK+xO==", WebSocketError::InvalidAccept),
        (b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo\n", WebSocketError::InvalidControlByte),
    ] {
        assert_eq!(SecWebSocketAccept::parse(bad), Err(err), "bad accept {bad:?}");
    }

    // Upgrade & Sec-WebSocket-Version headers.
    let up = Upgrade::parse(b"h2c, HTTP/2.0, WebSocket").unwrap();
    assert!(up.contains_websocket() && Upgrade::websocket().contains_websocket() && !Upgrade::parse(b"h2c").unwrap().contains_websocket());
    assert_eq!(up.iter().collect::<Vec<_>>(), vec![UpgradeProtocol { name: b"h2c", version: None }, UpgradeProtocol { name: b"HTTP", version: Some(b"2.0") }, UpgradeProtocol { name: b"WebSocket", version: None }]);
    for (bad, expected) in [
        (b"   ".as_slice(), WebSocketError::Empty),
        (b"HTTP/", WebSocketError::InvalidProtocol),
        (b"/2.0", WebSocketError::InvalidProtocol),
        (b"HTTP/2/3", WebSocketError::InvalidProtocol),
        (b"ws\r\n", WebSocketError::InvalidControlByte),
        (b",", WebSocketError::Empty),
    ] {
        assert_eq!(Upgrade::parse(bad), Err(expected), "bad upgrade {bad:?}");
    }
    assert_eq!((SecWebSocketVersion::parse(b" 13 "), SecWebSocketVersion::V13.as_bytes()), (Ok(SecWebSocketVersion::V13), b"13".as_slice()));
    for (bad, err) in [
        (b"".as_slice(), WebSocketError::Empty),
        (b"12", WebSocketError::InvalidVersion),
        (b"14", WebSocketError::InvalidVersion),
        (b"13, 8", WebSocketError::InvalidVersion),
        (b"13\r\n", WebSocketError::InvalidControlByte),
    ] {
        assert_eq!(SecWebSocketVersion::parse(bad), Err(err));
    }

    // Sec-WebSocket-Protocol + negotiate + Sec-WebSocket-Extensions.
    let sp = SecWebSocketProtocol::parse(b"graphql-ws, chat, superchat").unwrap();
    assert_eq!(
        (
            sp.negotiate(&[b"mqtt", b"chat", b"graphql-ws"]),
            sp.negotiate(&[b"mqtt", b"superchat"]),
            sp.negotiate(&[b"mqtt"]),
            SecWebSocketProtocol::single(b"chat").unwrap().as_bytes(),
            SecWebSocketProtocol::single(b"bad proto"),
            SecWebSocketProtocol::parse(b"a, , b").unwrap().iter().collect::<Vec<_>>(),
            SecWebSocketProtocol::parse(b"a, bad proto, b"),
        ),
        (Some(b"graphql-ws".as_slice()), Some(b"superchat".as_slice()), None, b"chat".as_slice(), Err(WebSocketError::InvalidSubprotocol), vec![b"a".as_slice(), b"b"], Err(WebSocketError::InvalidSubprotocol))
    );
    let exts = SecWebSocketExtensions::parse(br#"permessage-deflate; client_max_window_bits; server_max_window_bits="12", x-custom; key="a\"b""#).unwrap();
    let ext_vec: Vec<_> = exts.iter().collect();
    let p0: Vec<_> = ext_vec[0].params().collect();
    assert_eq!(
        (
            ext_vec.len(),
            ext_vec[0].name,
            ext_vec[1].name,
            p0.len(),
            (p0[0].name, p0[0].value, p0[0].quoted),
            (p0[1].name, p0[1].value, p0[1].quoted),
            SecWebSocketExtensions::parse(b"permessage-deflate; bad=\"unterminated")
        ),
        (
            2,
            b"permessage-deflate".as_slice(),
            b"x-custom".as_slice(),
            2,
            (b"client_max_window_bits".as_slice(), None, false),
            (b"server_max_window_bits".as_slice(), Some(b"12".as_slice()), true),
            Err(WebSocketError::InvalidExtension)
        )
    );

    // Encode into SliceSink + transactional overflow check.
    let mut tiny = [0u8; 4];
    let mut tsink = SliceSink::new(&mut tiny);
    assert_eq!((enc_with(64, |s| accept.encode(s)).as_slice(), accept.encode(&mut tsink), tsink.is_empty()), (b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".as_slice(), Err(marbhttp_header_secure::SinkOverflow), true));

    // TypedHeader round-trip via HeaderIndex, HeaderMap, RequestHead, ResponseHead.
    let raw_req = b"Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat, superchat\r\nSec-WebSocket-Extensions: permessage-deflate\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n";
    let sp_of = |needle: &[u8]| {
        let off = raw_req.windows(needle.len()).position(|w| w == needle).unwrap() as u32;
        Span { off, len: needle.len() as u32 }
    };
    let hdrs = [
        (b"Upgrade".as_slice(), b"websocket".as_slice()),
        (b"Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
        (b"Sec-WebSocket-Version", b"13"),
        (b"Sec-WebSocket-Protocol", b"chat, superchat"),
        (b"Sec-WebSocket-Extensions", b"permessage-deflate"),
        (b"Sec-WebSocket-Accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
    ]
    .map(|(n, v)| Header { name: sp_of(n), value: sp_of(v) });
    let idx = HeaderIndex::from_headers(raw_req, &hdrs);
    assert_eq!(
        (
            idx.typed_get::<Upgrade<'_>>(raw_req, &hdrs).unwrap().unwrap().contains_websocket(),
            idx.typed_get::<SecWebSocketKey>(raw_req, &hdrs).unwrap(),
            idx.typed_get::<SecWebSocketVersion>(raw_req, &hdrs).unwrap(),
            idx.typed_get::<SecWebSocketAccept>(raw_req, &hdrs).unwrap(),
            idx.typed_get::<SecWebSocketProtocol<'_>>(raw_req, &hdrs).unwrap().unwrap().negotiate(&[b"chat"]),
            idx.typed_get::<SecWebSocketExtensions<'_>>(raw_req, &hdrs).unwrap().unwrap().iter().count(),
        ),
        (true, Ok(key), Ok(SecWebSocketVersion::V13), Ok(accept), Some(b"chat".as_slice()), 1)
    );

    #[cfg(feature = "alloc")]
    {
        use marbhttp_header_secure::{RequestHead, ResponseHead};
        let req = RequestHead::new(b"GET", b"/chat")
            .unwrap()
            .header(KnownHeader::Host, b"server.example.com")
            .unwrap()
            .header(KnownHeader::Connection, b"Upgrade")
            .unwrap()
            .typed_header(&Upgrade::websocket())
            .unwrap()
            .typed_header(&key)
            .unwrap()
            .typed_header(&SecWebSocketVersion::V13)
            .unwrap()
            .typed_header(&SecWebSocketProtocol::single(b"chat").unwrap())
            .unwrap();
        assert_eq!(req.headers().typed_get::<SecWebSocketKey>().unwrap(), Ok(key));
        let resp = ResponseHead::new(101)
            .unwrap()
            .header(KnownHeader::Connection, b"Upgrade")
            .unwrap()
            .typed_header(&Upgrade::websocket())
            .unwrap()
            .typed_header(&SecWebSocketAccept::from(key))
            .unwrap()
            .typed_header(&SecWebSocketProtocol::single(b"chat").unwrap())
            .unwrap();
        assert_eq!(resp.headers().typed_get::<SecWebSocketAccept>().unwrap(), Ok(accept));
    }
}

#[test]
fn link_and_auth_single_pass_streaming_visitors() {
    use marbhttp_header_secure::{
        auth::{parse_auth_params_each, AuthParam, AuthParamIter},
        link::{parse_link, parse_link_each, LinkError, LinkParam},
    };

    assert_eq!(core::mem::size_of::<AuthParamIter<'_>>(), 16);

    // Link streaming visitor parity with parse_link + Link::iter() across valid inputs.
    for raw in [
        b"<https://example.com/p/2>; rel=\"next\", </style.css>; rel=preload; as=style; crossorigin".as_slice(),
        b" , </a,b>; title=\"x, y; \\\"z\\\"\" , </c>; rel=\"prev next\"; hreflang=en , ",
        b"<https://cdn.example.org/app.js>; rel=modulepreload; integrity=\"sha384-abc\"",
    ] {
        let parsed = parse_link(raw).unwrap();
        let expected: Vec<_> = parsed.iter().collect();
        let mut streamed = Vec::new();
        let count = parse_link_each(raw, |lv| streamed.push(lv)).unwrap();
        assert_eq!((count, streamed.len()), (expected.len(), expected.len()));
        for (a, b) in streamed.iter().zip(expected.iter()) {
            assert_eq!(a, b);
            let pa: Vec<LinkParam<'_>> = a.params().collect();
            let pb: Vec<LinkParam<'_>> = b.params().collect();
            assert_eq!(pa, pb);
        }
    }

    // Link streaming visitor malformed inputs match parse_link errors exactly.
    for &(bad, expected) in &[
        (b"".as_slice(), LinkError::Empty),
        (b"  , , \t ".as_slice(), LinkError::Empty),
        (b"no-angle; rel=next", LinkError::MissingOpenAngle),
        (b"</unclosed", LinkError::MissingCloseAngle),
        (b"<>", LinkError::InvalidTarget),
        (b"</bad target>", LinkError::InvalidTarget),
        (b"</ok>; ", LinkError::InvalidParameter),
        (b"</ok>; rel=\"unterminated", LinkError::InvalidParameter),
        (b"</ok>; rel=\"\x01\"", LinkError::InvalidParameter),
        (b"</first>; rel=next, </second>; bad=", LinkError::InvalidParameter),
    ] {
        assert_eq!(parse_link(bad), Err(expected), "parse_link bad={bad:?}");
        let mut seen = 0usize;
        assert_eq!(parse_link_each(bad, |_| seen += 1), Err(expected), "parse_link_each bad={bad:?}");
        if bad.starts_with(b"</first>") {
            assert_eq!(seen, 1, "first valid entry visited before second entry fails");
        }
    }

    // Auth streaming visitor parity with parse_authorization + AuthParamIter across valid inputs.
    for raw in [
        b"realm=\"api\", qop=auth, nonce=\"abc\\\"def\", algorithm=SHA-256".as_slice(),
        b" , username=\"Mufasa\" , realm = \"test, realm\" , opaque=5ccc069c403ebaf9f0171e9517f40e41 , ",
        b"a=1, b=\"2\", c=3, d=\"4\", e=5, f=\"6\"",
    ] {
        let mut hdr = b"Digest ".to_vec();
        hdr.extend_from_slice(raw);
        let Credentials::Digest(iter) = parse_authorization(&hdr).unwrap() else {
            panic!("expected Digest credentials");
        };
        let expected: Vec<AuthParam<'_>> = iter.collect::<Result<_, _>>().unwrap();
        let mut streamed = Vec::new();
        let count = parse_auth_params_each(raw, |p| streamed.push(p)).unwrap();
        assert_eq!((count, streamed), (expected.len(), expected));
    }

    // Auth streaming visitor malformed inputs match exact AuthError variants.
    for &(bad, expected) in &[
        (b"".as_slice(), AuthError::InvalidParam),
        (b" , , ".as_slice(), AuthError::InvalidParam),
        (b"missing_equals", AuthError::InvalidParam),
        (b"key=", AuthError::InvalidParam),
        (b"=val", AuthError::InvalidParam),
        (b"realm=\"unterminated", AuthError::InvalidParam),
        (b"realm=\"bad\x01ctl\"", AuthError::InvalidControlByte),
        (b"a=1, b=\x01", AuthError::InvalidControlByte),
        (b"a=1, bad param=2", AuthError::InvalidParam),
    ] {
        let mut seen = 0usize;
        assert_eq!(parse_auth_params_each(bad, |_| seen += 1), Err(expected), "bad={bad:?}");
        if bad.starts_with(b"a=1, ") {
            assert_eq!(seen, 1, "first valid param visited before second param fails");
        }
    }
}

#[test]
fn cors_private_network_access_preflight_policy_and_compiled() {
    use marbhttp_header_secure::cors::{CorsAllowedOrigins, CorsMethodMask, CorsPolicy, CorsRejectReason};

    let mut methods = CorsMethodMask::EMPTY;
    methods.insert(CorsMethod::Get);
    methods.insert(CorsMethod::Post);
    let origins: &[&[u8]] = &[b"https://app.example.com", b"https://admin.example.com"];
    let denied_policy = CorsPolicy::new(CorsAllowedOrigins::List(origins)).with_methods(methods);
    let allowed_policy = denied_policy.with_allow_private_network(true);
    let compiled_denied = denied_policy.compile();
    let compiled_allowed = allowed_policy.compile();

    // Default policy rejects PNA preflight with PrivateNetworkNotAllowed, and rejects malformed values with InvalidRequestPrivateNetwork.
    assert_eq!(denied_policy.evaluate_preflight_with_pna(Some(b"https://app.example.com"), Some(b"GET"), None, Some(b"true")), Err(CorsRejectReason::PrivateNetworkNotAllowed));
    assert_eq!(compiled_denied.evaluate_preflight_with_pna(Some(b"https://app.example.com"), Some(b"GET"), None, Some(b"true")), Err(CorsRejectReason::PrivateNetworkNotAllowed));
    for bad in [b"".as_slice(), b"false", b"TRUE", b"True", b"1", b"true, true"] {
        assert_eq!(allowed_policy.evaluate_preflight_with_pna(Some(b"https://app.example.com"), Some(b"GET"), None, Some(bad)), Err(CorsRejectReason::InvalidRequestPrivateNetwork));
        assert_eq!(denied_policy.evaluate_preflight_with_pna(Some(b"https://app.example.com"), Some(b"GET"), None, Some(bad)), Err(CorsRejectReason::InvalidRequestPrivateNetwork));
    }

    // Opt-in policy allows PNA preflight (including trimmed OWS) and sets allow_private_network + vary_request_private_network.
    let d1 = allowed_policy.evaluate_preflight_with_pna(Some(b"https://app.example.com"), Some(b"POST"), None, Some(b" \ttrue ")).unwrap();
    let d2 = compiled_allowed.evaluate_preflight_with_pna(Some(b"https://app.example.com"), Some(b"POST"), None, Some(b"true")).unwrap();
    assert_eq!(d1, d2);
    assert!(d1.allow_private_network && d1.vary_request_private_network && d1.vary_origin && d1.vary_request_method && d1.vary_request_headers);

    // Absent PNA request header: allow_private_network is false, vary_request_private_network reflects policy opt-in.
    let no_pna_allowed = allowed_policy.evaluate_preflight_with_pna(Some(b"https://app.example.com"), Some(b"GET"), None, None).unwrap();
    assert!(!no_pna_allowed.allow_private_network && no_pna_allowed.vary_request_private_network);
    let no_pna_denied = denied_policy.evaluate_preflight_with_pna(Some(b"https://app.example.com"), Some(b"GET"), None, None).unwrap();
    assert!(!no_pna_denied.allow_private_network && !no_pna_denied.vary_request_private_network);
}

#[cfg(feature = "alloc")]
#[test]
fn cors_pna_header_emission_and_canonical_vary_merging() {
    use marbhttp_header_secure::{
        cors::{CorsAllowedOrigins, CorsMethodMask, CorsPolicy},
        HeaderMap,
    };

    let mut methods = CorsMethodMask::EMPTY;
    methods.insert(CorsMethod::Get);
    let policy = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://app.example.com")).with_methods(methods).with_allow_private_network(true);

    // 1. Fresh HeaderMap emits Access-Control-Allow-Private-Network: true and full canonical Vary.
    let dec = policy.evaluate_preflight_with_pna(Some(b"https://app.example.com"), Some(b"GET"), None, Some(b"true")).unwrap();
    let mut headers = HeaderMap::new();
    dec.apply_to_headers(&mut headers).unwrap();
    assert_eq!(headers.get(b"access-control-allow-private-network"), Some(b"true".as_slice()));
    assert_eq!(headers.get(KnownHeader::Vary), Some(b"Origin, Access-Control-Request-Method, Access-Control-Request-Headers, Access-Control-Request-Private-Network".as_slice()));
    assert_eq!(headers.get_all(KnownHeader::Vary).count(), 1);

    // 2. Existing Vary headers (multiple lines, mixed casing, duplicates) merge into a single deduplicated Vary header.
    let mut h_merge = HeaderMap::new();
    h_merge.append(KnownHeader::Vary, b"Accept-Encoding, origin").unwrap();
    h_merge.append(KnownHeader::Vary, b"ACCEPT-ENCODING, access-control-request-method").unwrap();
    dec.apply_to_headers(&mut h_merge).unwrap();
    assert_eq!(h_merge.get_all(KnownHeader::Vary).count(), 1);
    assert_eq!(h_merge.get(KnownHeader::Vary), Some(b"Accept-Encoding, origin, access-control-request-method, Access-Control-Request-Headers, Access-Control-Request-Private-Network".as_slice()));

    // 3. Existing Vary: * is preserved untouched (RFC 9110 §12.5.5 dominance).
    let mut h_star = HeaderMap::new();
    h_star.insert(KnownHeader::Vary, b"*").unwrap();
    dec.apply_to_headers(&mut h_star).unwrap();
    assert_eq!(h_star.get_all(KnownHeader::Vary).count(), 1);
    assert_eq!(h_star.get(KnownHeader::Vary), Some(b"*".as_slice()));

    // 4. Existing multi-token / multi-line Vary containing `*` collapses to canonical `Vary: *`.
    let mut h_star_multi = HeaderMap::new();
    h_star_multi.append(KnownHeader::Vary, b"Accept-Encoding").unwrap();
    h_star_multi.append(KnownHeader::Vary, b"Origin, *").unwrap();
    dec.apply_to_headers(&mut h_star_multi).unwrap();
    assert_eq!(h_star_multi.get_all(KnownHeader::Vary).count(), 1);
    assert_eq!(h_star_multi.get(KnownHeader::Vary), Some(b"*".as_slice()));
}

#[test]
fn forwarded_cidr_primitives_and_multi_header_resolution() {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use marbhttp_header_secure::{
        forwarded::{parse_ip_addr, resolve_forwarded_client_by, resolve_forwarded_client_cidrs, resolve_x_forwarded_for_client_by, resolve_x_forwarded_for_client_cidrs},
        IpCidr, Ipv4Cidr, Ipv6Cidr,
    };

    // CIDR parsing, host-bit masking, and boundary prefixes (/0, /32, /128).
    let v4 = Ipv4Cidr::parse(b"10.1.2.3/8").unwrap();
    assert_eq!((v4.network(), v4.prefix_len()), (Ipv4Addr::new(10, 0, 0, 0), 8));
    assert!(v4.contains(Ipv4Addr::new(10, 255, 255, 254)) && !v4.contains(Ipv4Addr::new(11, 0, 0, 1)));
    let v4_all = Ipv4Cidr::parse(b"0.0.0.0/0").unwrap();
    assert!(v4_all.contains(Ipv4Addr::new(203, 0, 113, 1)));
    let v4_host = Ipv4Cidr::parse(b"192.0.2.5/32").unwrap();
    assert!(v4_host.contains(Ipv4Addr::new(192, 0, 2, 5)) && !v4_host.contains(Ipv4Addr::new(192, 0, 2, 6)));

    let v6 = Ipv6Cidr::parse(b"2001:db8:cafe::1/32").unwrap();
    assert_eq!((v6.network(), v6.prefix_len()), (Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), 32));
    assert!(v6.contains(Ipv6Addr::new(0x2001, 0x0db8, 0xffff, 0, 0, 0, 0, 1)) && !v6.contains(Ipv6Addr::new(0x2001, 0x0db9, 0, 0, 0, 0, 0, 1)));
    let v6_all = Ipv6Cidr::parse(b"::/0").unwrap();
    assert!(v6_all.contains(Ipv6Addr::LOCALHOST));
    let v6_mapped = Ipv6Cidr::parse(b"::ffff:192.0.2.0/120").unwrap();
    assert!(IpCidr::V6(v6_mapped).contains_bytes(b"[::ffff:192.0.2.42]"));
    assert!(!IpCidr::V6(v6_mapped).contains_bytes(b"::ffff:192.0.3.1"));

    for bad in [b"10.0.0.0/33".as_slice(), b"10.0.0.0/08", b"10.0.0.0", b"10.0.0.0/", b"2001:db8::/129", b"::1/-1", b"bad/8"] {
        assert_eq!(IpCidr::parse(bad), Err(ForwardedError::InvalidCidr), "bad={bad:?}");
    }
    assert_eq!(IpCidr::parse(b"   "), Err(ForwardedError::Empty));
    assert_eq!(parse_ip_addr(b"[2001:db8::1]"), Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1))));

    // Multi-header X-Forwarded-For right-to-left resolution with trusted CIDRs blocks spoofed leftmost IP.
    let trusted = [IpCidr::parse(b"10.0.0.0/8").unwrap(), IpCidr::parse(b"172.16.0.0/12").unwrap(), IpCidr::parse(b"2001:db8:ff00::/40").unwrap()];
    let xff_headers = [b"198.51.100.99, 203.0.113.42".as_slice(), b"10.1.2.3, [2001:db8:ff01::7]", b"172.20.0.5"];
    assert_eq!(resolve_x_forwarded_for_client_cidrs(xff_headers, &trusted), Ok(Some(b"203.0.113.42".as_slice())));

    // All hops trusted -> Ok(None); malformed hop -> Err(InvalidNode); empty iterator -> Err(Empty).
    assert_eq!(resolve_x_forwarded_for_client_cidrs([b"10.0.0.1".as_slice(), b"172.16.0.2"], &trusted), Ok(None));
    assert_eq!(resolve_x_forwarded_for_client_cidrs([b"not-an-ip, 203.0.113.1".as_slice(), b"10.0.0.1"], &trusted), Err(ForwardedError::InvalidNode));
    assert_eq!(resolve_x_forwarded_for_client_cidrs(core::iter::empty::<&[u8]>(), &trusted), Err(ForwardedError::Empty));

    // Custom predicate resolver for XFF.
    assert_eq!(resolve_x_forwarded_for_client_by([b"203.0.113.1, 192.0.2.10".as_slice(), b"192.0.2.11"], |ip| ip.starts_with(b"192.0.2.")), Ok(Some(b"203.0.113.1".as_slice())));

    // Multi-header RFC 7239 Forwarded right-to-left resolution with CIDRs & predicates.
    let fwd_headers = [br#"for=198.51.100.1;proto=https, for="[2001:db8:cafe::9]:4711";host=app.example"#.as_slice(), br#"proto=https;host=edge.example, for=10.2.3.4;by=_lb1"#, br#"for="[2001:db8:ff00::1]:443""#];
    assert_eq!(resolve_forwarded_client_cidrs(fwd_headers, &trusted), Ok(Some(NodeId::Ipv6(b"2001:db8:cafe::9"))));
    assert_eq!(resolve_forwarded_client_cidrs([br#"for=10.0.0.1"#.as_slice(), br#"for="[2001:db8:ff00::2]""#], &trusted), Ok(None));
    assert_eq!(resolve_forwarded_client_cidrs([br#"for=203.0.113.5, for=_obf_proxy, for=10.0.0.1"#.as_slice()], &trusted), Ok(Some(NodeId::Obfuscated(b"_obf_proxy"))));
    assert_eq!(resolve_forwarded_client_cidrs([br#"for=203.0.113.5, for=unknown, for=10.0.0.1"#.as_slice()], &trusted), Ok(Some(NodeId::Unknown)));
    assert_eq!(
        resolve_forwarded_client_by([br#"for=203.0.113.5, for=_obf_proxy, for=10.0.0.1"#.as_slice()], |n| matches!(n, NodeId::Obfuscated(b"_obf_proxy")) || n.to_ip_addr().is_some_and(|a| trusted[0].contains(a))),
        Ok(Some(NodeId::Ipv4(b"203.0.113.5")))
    );
    assert_eq!(resolve_forwarded_client_cidrs([b"for=bad-node".as_slice(), b"for=10.0.0.1"], &trusted), Err(ForwardedError::InvalidNode));
    assert_eq!(resolve_forwarded_client_cidrs([b"for=\"unclosed".as_slice()], &trusted), Err(ForwardedError::InvalidSyntax));
    assert_eq!(resolve_forwarded_client_cidrs(core::iter::empty::<&[u8]>(), &trusted), Err(ForwardedError::Empty));
}

#[cfg(feature = "alloc")]
#[test]
fn forwarded_multi_header_resolution_from_header_map_get_all() {
    use marbhttp_header_secure::{
        forwarded::{resolve_forwarded_client_cidrs, resolve_x_forwarded_for_client_cidrs},
        HeaderMap, IpCidr,
    };

    let trusted = [IpCidr::parse(b"10.0.0.0/8").unwrap()];
    let mut map = HeaderMap::new();
    map.append(KnownHeader::XForwardedFor, b"198.51.100.7, 203.0.113.8").unwrap();
    map.append(KnownHeader::XForwardedFor, b"10.0.0.1").unwrap();
    assert_eq!(resolve_x_forwarded_for_client_cidrs(map.get_all(KnownHeader::XForwardedFor), &trusted), Ok(Some(b"203.0.113.8".as_slice())));

    map.append(KnownHeader::Forwarded, br#"for=198.51.100.7, for="203.0.113.9:1234""#).unwrap();
    map.append(KnownHeader::Forwarded, b"for=10.0.0.2;proto=https").unwrap();
    assert_eq!(resolve_forwarded_client_cidrs(map.get_all(KnownHeader::Forwarded), &trusted), Ok(Some(NodeId::Ipv4(b"203.0.113.9"))));
}

#[cfg(feature = "alloc")]
#[test]
fn forwarded_and_xff_cidr_64_spoofed_prefix_and_quoted_commas() {
    use marbhttp_header_secure::{
        forwarded::{resolve_forwarded_client_cidrs, resolve_x_forwarded_for_client_cidrs, ForwardedError, NodeId},
        IpCidr,
    };

    let trusted = [IpCidr::parse(b"10.0.0.0/8").unwrap(), IpCidr::parse(b"2001:db8:ff00::/40").unwrap()];

    // 64 attacker-spoofed prefix hops + real client + 2 trusted proxies (XFF)
    let mut xff = Vec::new();
    for i in 1..=64u8 {
        xff.extend_from_slice(format!("198.51.100.{i}, ").as_bytes());
    }
    xff.extend_from_slice(b"203.0.113.77, 10.1.2.3, [2001:db8:ff00::1]");
    assert_eq!(resolve_x_forwarded_for_client_cidrs([xff.as_slice()], &trusted), Ok(Some(b"203.0.113.77".as_slice())));

    // Malformed hop buried in attacker prefix must still be rejected
    let mut bad_xff = b"not-an-ip, ".to_vec();
    bad_xff.extend_from_slice(&xff);
    assert_eq!(resolve_x_forwarded_for_client_cidrs([bad_xff.as_slice()], &trusted), Err(ForwardedError::InvalidNode));

    // 64 attacker-spoofed prefix hops + quoted commas/escapes + real client + trusted proxy (Forwarded)
    let mut fwd = Vec::new();
    for i in 1..=64u8 {
        fwd.extend_from_slice(format!("for=198.51.100.{i};ext=\"a,b\\\"c\", ").as_bytes());
    }
    fwd.extend_from_slice(br#"for="[2001:db8:cafe::42]:8080";ext="x,y\\";proto=https, for=10.9.8.7;by=_edge"#);
    assert_eq!(resolve_forwarded_client_cidrs([fwd.as_slice()], &trusted), Ok(Some(NodeId::Ipv6(b"2001:db8:cafe::42"))));

    // Malformed element in attacker prefix must still be rejected
    let mut bad_fwd = b"for=bad-host, ".to_vec();
    bad_fwd.extend_from_slice(&fwd);
    assert_eq!(resolve_forwarded_client_cidrs([bad_fwd.as_slice()], &trusted), Err(ForwardedError::InvalidNode));

    // Leading / trailing empty comma elements must still return Empty
    assert_eq!(resolve_forwarded_client_cidrs([b", for=203.0.113.1, for=10.0.0.1".as_slice()], &trusted), Err(ForwardedError::Empty));
    assert_eq!(resolve_forwarded_client_cidrs([b"for=203.0.113.1, ".as_slice()], &trusted), Err(ForwardedError::Empty));
}

#[test]
fn websocket_subprotocol_negotiate_all_tiers_and_static_luts() {
    use marbhttp_header_secure::_swar;
    use marbhttp_header_secure::websocket::SecWebSocketProtocol;

    // Verify shared static .rodata LUTs.
    assert_eq!(&_swar::HEX_LOWER_STATIC, b"0123456789abcdef");
    assert_eq!(&_swar::HEX_UPPER_STATIC, b"0123456789ABCDEF");
    assert_eq!(&_swar::DEC_PAIRS_STATIC[0..4], b"0001");
    assert_eq!(&_swar::DEC_PAIRS_STATIC[198..200], b"99");
    assert_eq!(_swar::SHA256_K[0], 0x428a_2f98);
    assert_eq!(_swar::SHA512_K[0], 0x428a_2f98_d728_ae22);

    // Empty supported list.
    let offered = SecWebSocketProtocol::parse(b"alpha, beta, proto-42, proto-200, proto-350").unwrap();
    assert_eq!(offered.negotiate(&[]), None);

    // Tier 1 (<= 8), Tier 2 (9..=64), Tier 3 (65..=256), Tier 4 (> 256).
    for (count, target_idx) in [(4usize, 2usize), (48, 42), (220, 200), (384, 350)] {
        let owned: Vec<String> = (0..count).map(|i| format!("proto-{i}")).collect();
        let mut refs: Vec<&[u8]> = owned.iter().map(|s| s.as_bytes()).collect();
        // Include a duplicate entry to verify deduplication in open-addressed tables.
        refs.push(owned[target_idx].as_bytes());
        let expected = format!("proto-{target_idx}");
        let hdr = format!("miss-a, PROTO-{target_idx}, {expected}, proto-0");
        let parsed = SecWebSocketProtocol::parse(hdr.as_bytes()).unwrap();
        // Case-sensitive per RFC 6455 §11.3.4: skips PROTO-{target_idx}, picks client-preferred {expected} before proto-0.
        assert_eq!(parsed.negotiate(&refs), Some(expected.as_bytes()));
        let miss = SecWebSocketProtocol::parse(b"nope-1, nope-2, nope-3").unwrap();
        assert_eq!(miss.negotiate(&refs), None);
    }
}
