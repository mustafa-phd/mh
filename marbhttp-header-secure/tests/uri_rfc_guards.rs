//! Regression and round-trip tests for URI fast paths and RFC compliance across
//! `uri`, `cors`, `forwarded`, `auth`, `priority` (`sfv` / `ExtensiblePriority`), and `cookie`.

use marbhttp_header_secure::{
    auth::{decode_basic_into, encode_basic, encode_bearer, encode_challenge, encode_challenge_token68, is_valid_token68, parse_authorization, parse_challenges, AuthError, AuthPayload, AuthScheme, Credentials},
    compact_items,
    cookie::{parse_set_cookie, CookieError, SameSite, SetCookie},
    cors::{
        encode_allow_credentials, encode_allow_methods, encode_header_names, encode_max_age, parse_allow_credentials, parse_allow_headers, parse_allow_methods, parse_allow_origin, parse_expose_headers, parse_max_age,
        parse_origin, parse_request_headers, parse_request_method, AccessControlAllowOrigin, CorsError, CorsHeaderList, CorsMethod, CorsMethods, Origin,
    },
    forwarded::{append_forwarded, append_via, parse_forwarded, parse_via, parse_x_forwarded_for, ForwardedElement, ForwardedError, Node, NodeId, NodePort, ViaHop},
    sfv::{encode_dict, encode_item, encode_list, parse_dict, parse_item, parse_list, BareItem, ListMember, SfvError},
    uri::{parse_authority_bytes, parse_target_bytes, HostKind, TargetForm},
    ExtensiblePriority, SliceSink,
};

compact_items! {
    #[test] fn uri_fast_path_and_slow_path_parity_and_boundaries() {
        let (raw_o, abs_raw, v6_raw) = (b"/v1/items/42?sort=desc&limit=50", b"https://api.example.com:8443/v1/items?a=1&b=2", b"http://[2001:db8::1]:8080/health?check=full");
        let (origin, abs, v6) = (parse_target_bytes(raw_o).unwrap(), parse_target_bytes(abs_raw).unwrap(), parse_target_bytes(v6_raw).unwrap());
        assert_eq!((origin.form(), origin.path_slice(raw_o), origin.query_slice(raw_o)), (TargetForm::Origin, Some(b"/v1/items/42".as_slice()), Some(b"sort=desc&limit=50".as_slice())));
        assert_eq!((abs.form(), abs.scheme_slice(abs_raw), abs.host_slice(abs_raw), abs.port(), abs.path_slice(abs_raw), abs.query_slice(abs_raw)), (TargetForm::Absolute, Some(b"https".as_slice()), Some(b"api.example.com".as_slice()), Some(8443), Some(b"/v1/items".as_slice()), Some(b"a=1&b=2".as_slice())));
        assert_eq!((v6.form(), v6.scheme_slice(v6_raw), v6.authority().unwrap().kind(), v6.authority().unwrap().host_unbracketed(v6_raw), v6.port(), v6.path_slice(v6_raw), v6.query_slice(v6_raw)), (TargetForm::Absolute, Some(b"http".as_slice()), HostKind::Ipv6, b"2001:db8::1".as_slice(), Some(8080), Some(b"/health".as_slice()), Some(b"check=full".as_slice())));
        for ok in [b"/users/@alice/~profile?tab=1".as_slice(), b"https://example.com/users/@alice/~doc?k=v", b"http://[::1]:80/0123456789abcdef?q=1", b"http://[::ffff:192.0.2.1]:443/v1/items?a=1", b"http://[0000:0000:0000:0000:0000:ffff:255.255.255.255]:65535/ok", b"http://example.com:0/zero-port", b"http://example.com:/empty-port", b"https://127.0.0.1:8080/ipv4/path", b"custom+1.0://example.com/path", b"*", b"example.com:443", b"[::1]:443"] { assert!(parse_target_bytes(ok).is_ok(), "ok={ok:?}"); }
        for bad in [b"".as_slice(), b"//double-slash", b"http://", b"https://", b"http://example.com:65536/p", b"http://example.com:000000/p", b"http://[::1]:65536/p", b"http://[::1]extra/p", b"http://[1:2:3:4:5:6:7:8:9]/p", b"http://[::ffff:999.0.2.1]/p", b"http://[::1/p", b"http://[:1]/p", b"http://[1::2::3]/p", b"/bad space", b"/bad%2G"] { assert!(parse_target_bytes(bad).is_err(), "bad={bad:?}"); }
        assert_eq!((parse_authority_bytes(b"[::]:0").unwrap().port(), parse_authority_bytes(b"[::ffff:192.0.2.1]:65535").unwrap().port(), parse_authority_bytes(b"[::1]:65536").is_err(), parse_authority_bytes(b"[::1]x").is_err()), (Some(0), Some(65535), true, true));
    }
    #[test] fn cors_wildcard_classification_and_round_trips() {
        assert_eq!((parse_allow_headers(b"*"), parse_allow_headers(b"\t * \t"), parse_expose_headers(b"*"), parse_request_headers(b"*")), (Ok(CorsHeaderList::Any), Ok(CorsHeaderList::Any), Ok(CorsHeaderList::Any), Err(CorsError::InvalidHeaderName)));
        for bad in [b"*, Authorization".as_slice(), b"Authorization, *", b"*, *", b"X-A, *, X-B", b"*,", b", *"] { assert_eq!((parse_allow_headers(bad), parse_expose_headers(bad), parse_request_headers(bad)), (Err(CorsError::InvalidHeaderName), Err(CorsError::InvalidHeaderName), Err(CorsError::InvalidHeaderName))); }
        let mut buf = [0u8; 128]; let mut sink = SliceSink::new(&mut buf);
        assert_eq!((encode_header_names(&[b"*"], &mut sink), sink.as_slice(), parse_allow_headers(sink.as_slice())), (Ok(1), b"*".as_slice(), Ok(CorsHeaderList::Any)));
        sink.clear(); assert_eq!((encode_header_names(&[b"*", b"Content-Type"], &mut sink), sink.as_slice().is_empty()), (Err(CorsError::InvalidHeaderName), true));
        for raw in [b"null".as_slice(), b"https://example.com", b"http://[::1]:8080", b"https://127.0.0.1:443"] { let o = parse_origin(raw).unwrap(); sink.clear(); o.encode(&mut sink).unwrap(); assert_eq!(parse_origin(sink.as_slice()).unwrap(), o); }
        for raw in [b"*".as_slice(), b"null", b"https://app.example.com:8443"] { let a = parse_allow_origin(raw).unwrap(); sink.clear(); a.encode(&mut sink).unwrap(); assert_eq!(parse_allow_origin(sink.as_slice()).unwrap(), a); }
        assert!(parse_allow_origin(b"*").unwrap() == AccessControlAllowOrigin::Any && parse_allow_origin(b"null").unwrap() == AccessControlAllowOrigin::Null && matches!(parse_origin(b"https://example.com").unwrap(), Origin::Tuple { scheme: b"https", host: b"example.com", .. }));
        sink.clear(); encode_allow_methods(&[CorsMethod::Get, CorsMethod::Post, CorsMethod::Other(b"PURGE")], &mut sink).unwrap();
        let ms = parse_allow_methods(sink.as_slice()).unwrap();
        assert!(matches!(ms, CorsMethods::List { has_custom: true, .. }) && ms.allows(CorsMethod::Get) && ms.allows(CorsMethod::Other(b"PURGE")) && parse_request_method(b"PATCH").unwrap() == CorsMethod::Patch);
        sink.clear(); encode_max_age(3600, &mut sink).unwrap(); assert_eq!(parse_max_age(sink.as_slice()), Ok(3600));
        sink.clear(); encode_allow_credentials(true, &mut sink).unwrap(); assert_eq!(parse_allow_credentials(sink.as_slice()), Ok(true));
    }
    #[test] fn forwarded_escaped_quotes_htab_case_variants_and_non_ascii() {
        let mut hop = ForwardedElement::empty(); hop.for_node = Some(Node { id: NodeId::Ipv6(b"2001:db8::1"), port: Some(NodePort::Numeric(443)) }); hop.host = Some(b"example.com:8443"); hop.proto = Some(b"https");
        let mut buf = [0u8; 256]; let mut sink = SliceSink::new(&mut buf);
        hop.encode(&mut sink).unwrap(); assert_eq!(ForwardedElement::parse(sink.as_slice()).unwrap(), hop);
        let el = ForwardedElement::parse(br#"for=192.0.2.1;ext1="a\"b\\c";ext2="";ext3="\\";ext4="\"";ext5="tab	here""#).unwrap();
        assert_eq!((el.extensions(), ForwardedElement::parse(br#"for=192.0.2.1;ext="\""#), ForwardedElement::parse(br#"for="192\.0.2.1""#)), (&[(b"ext1".as_slice(), br#"a\"b\\c"#.as_slice()), (b"ext2", b""), (b"ext3", br#"\\"#), (b"ext4", br#"\""#), (b"ext5", b"tab\there")][..], Err(ForwardedError::InvalidSyntax), Err(ForwardedError::InvalidSyntax)));
        let hops: Vec<_> = parse_forwarded(b"\tFor=192.0.2.10 ;\tBy=\"[2001:db8::2]:8080\" ;\tHost=api.example.com ;\tProto=https\t,\tFOR=unknown;BY=_proxy;HOST=\"[::1]:443\";PROTO=http\t").collect::<Result<_, _>>().unwrap();
        assert_eq!((hops.len(), hops[0].for_node, hops[0].by, hops[0].host, hops[0].proto, hops[1].for_node, hops[1].by, hops[1].host, hops[1].proto), (2, Some(Node { id: NodeId::Ipv4(b"192.0.2.10"), port: None }), Some(Node { id: NodeId::Ipv6(b"2001:db8::2"), port: Some(NodePort::Numeric(8080)) }), Some(b"api.example.com".as_slice()), Some(b"https".as_slice()), Some(Node { id: NodeId::Unknown, port: None }), Some(Node { id: NodeId::Obfuscated(b"_proxy"), port: None }), Some(b"[::1]:443".as_slice()), Some(b"http".as_slice())));
        for bad in [b"for=192.0.2.1;ext=\"a\x80b\"".as_slice(), b"for=192.0.2.1;ext=\"a\xffb\"", b"for=192.0.2.1;ext=\"a\\\x80b\"", b"for=192.0.2.1;ext=\"a\x7fb\""] { sink.clear(); assert!(ForwardedElement::parse(bad) == Err(ForwardedError::InvalidSyntax) && parse_forwarded(bad).any(|r| r == Err(ForwardedError::InvalidSyntax)) && append_forwarded(Some(bad), &hop, &mut sink).is_err() && sink.as_slice().is_empty()); }
        let (vh_bad, vh_ok) = (ViaHop { protocol_name: None, protocol_version: b"1.1", received_by: b"proxy", comment: Some(b"(a\x80b)") }, ViaHop { protocol_name: None, protocol_version: b"1.1", received_by: b"p", comment: None });
        for bad_via in [b"1.1 proxy (a\x80b)".as_slice(), b"1.1 proxy (a\xffb)", b"1.1 proxy (a\\\x80b)", b"1.1 proxy (a\x7fb)"] { sink.clear(); assert!(ViaHop::parse(bad_via) == Err(ForwardedError::InvalidVia) && parse_via(bad_via).any(|r| r == Err(ForwardedError::InvalidVia)) && vh_bad.encode(&mut sink) == Err(ForwardedError::InvalidVia) && append_via(Some(bad_via), &vh_ok, &mut sink).is_err()); }
        let via_htab = parse_via(b"\t1.1\tproxy1 (a\tb)\t,\tHTTP/2\tproxy2\t").collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!((via_htab.len(), via_htab[0].comment, parse_x_forwarded_for(b"\t192.0.2.1\t,\t2001:db8::1\t,\t[::ffff:192.0.2.2]\t").collect::<Result<Vec<_>, _>>().unwrap()), (2, Some(b"(a\tb)".as_slice()), vec![b"192.0.2.1".as_slice(), b"2001:db8::1", b"[::ffff:192.0.2.2]"]));
        let _ = &mut hop;
    }
    #[test] fn auth_quoted_round_trips_comma_only_and_token68_edge_cases() {
        let (mut buf, mut dec) = ([0u8; 256], [0u8; 64]); let mut sink = SliceSink::new(&mut buf);
        encode_challenge(AuthScheme::Basic, &[(b"realm", br#"a"b\c"#), (b"scope", b"read write")], &mut sink).unwrap();
        assert_eq!(sink.as_slice(), br#"Basic realm="a\"b\\c", scope="read write""#);
        let chs: Vec<_> = parse_challenges(sink.as_slice()).collect::<Result<_, _>>().unwrap();
        let AuthPayload::Params(params) = chs[0].payload else { panic!("expected params") };
        let pv: Vec<_> = params.collect::<Result<_, _>>().unwrap();
        assert_eq!((chs.len(), (pv[0].name, pv[0].value, pv[0].quoted), (pv[1].name, pv[1].value, pv[1].quoted)), (1, (b"realm".as_slice(), br#"a\"b\\c"#.as_slice(), true), (b"scope".as_slice(), b"read write".as_slice(), true)));
        for raw in [b"".as_slice(), b" ", b"\t", b",", b",,,", b" , , \t , "] { let mut it = parse_challenges(raw); assert_eq!((it.next(), it.next()), (Some(Err(AuthError::Empty)), None)); }
        for ok in [b"a".as_slice(), b"a=", b"a==", b"a===", b"abc-_~+/==", b"0123456789abcdef=="] { assert!(is_valid_token68(ok)); }
        for bad in [b"".as_slice(), b"=", b"==", b"=a", b"a=b", b"a b", b"a,b", b"0123456789abcdef=g"] { assert!(!is_valid_token68(bad)); }
        for bad_b64 in [b"".as_slice(), b"a", b"ab", b"abc", b"====", b"A===", b"A=AA", b"AA=A", b"AB==", b"AAB="] { assert_eq!(decode_basic_into(bad_b64, &mut dec), Err(AuthError::InvalidBase64)); }
        sink.clear(); encode_basic(b"user", b"pass:with:colons", &mut sink).unwrap();
        let Credentials::Basic(b64) = parse_authorization(sink.as_slice()).unwrap() else { panic!("expected Basic") };
        let pair = decode_basic_into(b64, &mut dec).unwrap(); assert_eq!((pair.user_id, pair.password), (b"user".as_slice(), b"pass:with:colons".as_slice()));
        sink.clear(); encode_bearer(b"tok.en_123+456/789==", &mut sink).unwrap(); assert_eq!(parse_authorization(sink.as_slice()), Ok(Credentials::Bearer(b"tok.en_123+456/789==")));
        sink.clear(); encode_challenge_token68(AuthScheme::Other(b"Negotiate"), b"YII=", &mut sink).unwrap();
        let ch = parse_challenges(sink.as_slice()).next().unwrap().unwrap(); assert_eq!((ch.scheme, ch.payload), (AuthScheme::Other(b"Negotiate"), AuthPayload::Token68(b"YII=")));
    }
    #[test] fn priority_sfv_rejects_forbidden_htab_and_malformed_base64() {
        assert_eq!((parse_item(b"  42  ").unwrap().bare, parse_item(b"\t42"), parse_item(b"42\t"), parse_item(b"\"a\tb\""), parse_item(b"1;\tk=1")), (BareItem::Integer(42), Err(SfvError::InvalidSyntax), Err(SfvError::InvalidSyntax), Err(SfvError::InvalidSyntax), Err(SfvError::InvalidKey)));
        for bad_l in [b"\t1, 2".as_slice(), b"1, 2\t", b"(1\t2)"] { assert!(parse_list(bad_l).any(|r| r.is_err())); }
        for bad_d in [b"\tu=1".as_slice(), b"u=1\t", b"\t"] { assert!(parse_dict(bad_d).any(|r| r.is_err())); }
        let dict_ows: Vec<_> = parse_dict(b" u=1\t, \ti ").collect::<Result<_, _>>().unwrap();
        assert!(parse_list(b" 1\t, \t2 ").collect::<Result<Vec<_>, _>>().unwrap().len() == 2 && dict_ows.len() == 2 && matches!(dict_ows[0], (b"u", ListMember::Item(_))));
        assert_eq!((ExtensiblePriority::parse(b"\tu=1"), ExtensiblePriority::parse(b"u=1\t"), ExtensiblePriority::parse(b"\t"), ExtensiblePriority::parse(b" u=2 , i ")), (None, None, None, Some(ExtensiblePriority { urgency: 2, incremental: true })));
        let mut buf = [0u8; 128]; let mut sink = SliceSink::new(&mut buf);
        for bad_b64 in [b"a".as_slice(), b"ab", b"abc", b"abcde", b"====", b"A===", b"A=AA", b"AA=A", b"AB==", b"AAB=", b"AQ!D"] { let wire = [b":".as_slice(), bad_b64, b":"].concat(); sink.clear(); assert_eq!((parse_item(&wire), BareItem::ByteSequence(bad_b64).encode(&mut sink), sink.as_slice().is_empty()), (Err(SfvError::InvalidSyntax), Err(SfvError::InvalidValue), true)); }
        for ok_b64 in [b"".as_slice(), b"AQID", b"AAA=", b"AA==", b"cHJldGVuZA=="] { sink.clear(); encode_item(BareItem::ByteSequence(ok_b64), &[], &mut sink).unwrap(); assert_eq!(parse_item(sink.as_slice()).unwrap().bare, BareItem::ByteSequence(ok_b64)); }
        sink.clear(); encode_list(&[(BareItem::ByteSequence(b""), &[]), (BareItem::ByteSequence(b"AQID"), &[])], &mut sink).unwrap();
        assert_eq!((sink.as_slice(), parse_list(sink.as_slice()).collect::<Result<Vec<_>, _>>().unwrap().len()), (b"::, :AQID:".as_slice(), 2));
        sink.clear(); encode_dict(&[(b"b", BareItem::ByteSequence(b"cHJldGVuZA=="), &[])], &mut sink).unwrap();
        assert_eq!(parse_dict(sink.as_slice()).collect::<Result<Vec<_>, _>>().unwrap().len(), 1);
    }
    #[test] fn cookie_set_cookie_attribute_boundaries_and_prefixes() {
        let mut buf = [0u8; 256]; let mut sink = SliceSink::new(&mut buf);
        for &(raw, exp) in &[(b"k=v; Max-Age=0".as_slice(), 0i64), (b"k=v; Max-Age=-0", 0), (b"k=v; Max-Age=9223372036854775807", i64::MAX), (b"k=v; Max-Age=-9223372036854775808", i64::MIN)] { assert_eq!(parse_set_cookie(raw).unwrap().max_age, Some(exp)); }
        for bad_attr in [b"k=v; Max-Age=9223372036854775808".as_slice(), b"k=v; Max-Age=-9223372036854775809", b"k=v; Max-Age=+0", b"k=v; Max-Age=-", b"k=v; Max-Age=", b"k=v; Max-Age", b"k=v; Max-Age=12s", b"k=v; Domain=", b"k=v; Domain=example.com\x80", b"k=v; Domain=ex\tample.com", b"k=v; Path=", b"k=v; Path=/\x7f", b"k=v; Path=/a\tb", b"k=v; Expires=", b"k=v; Expires=Wed\x01GMT", b"k=v; SameSite=Invalid", b"k=v; SameSite=", b"k=v; Secure=", b"k=v; HttpOnly=", b"k=v; Partitioned="] { assert_eq!(parse_set_cookie(bad_attr), Err(CookieError::InvalidAttribute), "bad_attr={bad_attr:?}"); }
        let (host_ok, sec_ok) = (parse_set_cookie(b"__Host-id=abc; Path=/; Secure; HttpOnly; SameSite=Strict").unwrap(), parse_set_cookie(b"__Secure-id=abc; Domain=example.com; Path=/app; Secure; SameSite=None; Partitioned").unwrap());
        assert_eq!((host_ok.validate_security(), sec_ok.validate_security(), sec_ok.same_site), (Ok(()), Ok(()), Some(SameSite::None)));
        host_ok.encode(&mut sink).unwrap(); assert_eq!(parse_set_cookie(sink.as_slice()).unwrap(), host_ok);
        sink.clear(); sec_ok.encode(&mut sink).unwrap(); assert_eq!(parse_set_cookie(sink.as_slice()).unwrap(), sec_ok);
        for (raw, err) in [(b"__Host-a=1; Path=/".as_slice(), CookieError::InsecurePrefix), (b"__Host-a=1; Path=/sub; Secure", CookieError::InsecurePrefix), (b"__Host-a=1; Path=/; Domain=example.com; Secure", CookieError::InsecurePrefix), (b"__host-a=1; Secure", CookieError::InsecurePrefix), (b"__Secure-a=1; Path=/", CookieError::InsecurePrefix), (b"__secure-a=1; HttpOnly", CookieError::InsecurePrefix), (b"sid=1; SameSite=None", CookieError::SameSiteNoneWithoutSecure)] { let parsed = parse_set_cookie(raw).unwrap(); sink.clear(); assert_eq!((parsed.validate_security(), parsed.encode(&mut sink), sink.as_slice().is_empty()), (Err(err), Err(err), true)); }
        for bad_sc in [SetCookie { domain: Some(b"example.com; Secure"), ..SetCookie::new(b"k", b"v") }, SetCookie { path: Some(b"/a\x80b"), ..SetCookie::new(b"k", b"v") }, SetCookie { expires: Some(b"Mon\tGMT"), ..SetCookie::new(b"k", b"v") }] { sink.clear(); assert_eq!((bad_sc.encode(&mut sink), sink.as_slice().is_empty()), (Err(CookieError::InvalidAttribute), true)); }
    }
    #[test] fn uri_long_query_and_deep_normalize_paths() {
        use marbhttp_header_secure::uri::{normalize_path, Decoded, UriNormalizeError};
        let long_target = b"/api/v2/organizations/acme-corp/projects/42/deployments?env=production&limit=100&cursor=abc123";
        let t = parse_target_bytes(long_target).unwrap();
        assert_eq!((t.form(), t.path_slice(long_target), t.query_slice(long_target)), (TargetForm::Origin, Some(b"/api/v2/organizations/acme-corp/projects/42/deployments".as_slice()), Some(b"env=production&limit=100&cursor=abc123".as_slice())));
        let mut clean_long = Vec::from(b"/seg".as_slice()); while clean_long.len() < 600 { clean_long.extend_from_slice(b"/abcdefgh"); }
        let mut scratch_buf = [0u8; 2048]; let mut scratch = SliceSink::new(&mut scratch_buf);
        assert_eq!((normalize_path(&clean_long, &mut scratch).unwrap(), scratch.as_slice().is_empty()), (Decoded::Borrowed(&clean_long), true));
        for depth in [20usize, 64, 255] {
            let mut p = Vec::new(); for i in 0..depth { p.extend_from_slice(format!("/s{i}").as_bytes()); } p.extend_from_slice(b"/./x/..");
            let mut s = SliceSink::new(&mut scratch_buf);
            assert!(matches!(normalize_path(&p, &mut s).unwrap(), Decoded::Written(_)) && s.as_slice().starts_with(b"/s0/s1/"));
        }
        let mut too_deep = Vec::new(); for i in 0..257 { too_deep.extend_from_slice(format!("/d{i}").as_bytes()); }
        assert_eq!(normalize_path(&too_deep, &mut SliceSink::new(&mut scratch_buf)), Err(UriNormalizeError::PathTooDeep));
    }
    #[test] fn abs_uri_ipv4_port_and_long_path_single_pass() {
        use marbhttp_header_secure::SecureError;
        type UriCase<'a> = (&'a [u8], HostKind, Option<u16>, &'a [u8], Option<&'a [u8]>);
        let cases: &[UriCase<'_>] = &[
            (b"http://127.0.0.1:8080/api/v1", HostKind::Ipv4, Some(8080), b"/api/v1", None),
            (b"https://10.0.0.1/x", HostKind::Ipv4, None, b"/x", None),
            (b"http://192.168.1.1:443/very/long/path/exceeding/thirty-two/bytes/easily?a=1&b=2", HostKind::Ipv4, Some(443), b"/very/long/path/exceeding/thirty-two/bytes/easily", Some(b"a=1&b=2")),
            (b"http://127.0.0.1.example.com/ok", HostKind::RegName, None, b"/ok", None),
            (b"http://example.com:8080/very/long/path/with/%20percent/encoding/over/32/bytes?q=1", HostKind::RegName, Some(8080), b"/very/long/path/with/%20percent/encoding/over/32/bytes", Some(b"q=1")),
        ];
        for &(raw, kind, port, path, query) in cases {
            let t = parse_target_bytes(raw).expect("valid abs URI");
            let auth = t.authority().unwrap();
            assert_eq!((t.form(), auth.kind(), auth.port(), t.path_slice(raw), t.query_slice(raw)), (TargetForm::Absolute, kind, port, Some(path), query));
        }
        for bad in [b"http://01.02.03.04/bad".as_slice(), b"http://127.0.0.1./bad", b"http://256.0.0.1/bad", b"http://127.0.0.1:99999/bad"] {
            assert_eq!(parse_target_bytes(bad), Err(SecureError::MalformedRequestTarget));
        }
    }
    #[cfg(feature = "alloc")] #[test] fn uri_swar_simd_query_normalize_and_ipv6_boundaries() {
        use marbhttp_header_secure::{uri::{normalize_path, parse_authority, Decoded, QueryIter, UriNormalizeError}, Span};
        for klen in [0usize, 1, 7, 8, 9, 15, 16, 17] {
            let mut q = vec![b'k'; klen]; q.push(b'='); q.extend_from_slice(b"val=with=eq&next_key_12345678=v2&flag");
            let pairs: Vec<_> = QueryIter::new(&q).collect();
            assert_eq!((pairs.len(), pairs[0].0.len(), pairs[0].1, pairs[1], pairs[2]), (3, klen, b"val=with=eq".as_slice(), (b"next_key_12345678".as_slice(), b"v2".as_slice()), (b"flag".as_slice(), b"".as_slice())));
        }
        let mut out = Vec::new();
        assert_eq!(normalize_path(b"/api/v2/organizations/acme/projects/web/builds", &mut out).unwrap(), Decoded::Borrowed(b"/api/v2/organizations/acme/projects/web/builds"));
        for &(input, expected) in &[
            (b"/a/.hidden/..".as_slice(), b"/a/".as_slice()), (b"/api/v2/organizations/acme/projects/web/builds/12345/logs%202026/latest", b"/api/v2/organizations/acme/projects/web/builds/12345/logs 2026/latest"),
            (b"/api/v2/organizations/acme/projects/web/builds/12345/../67890/./output//summary", b"/api/v2/organizations/acme/projects/web/builds/67890/output/summary"), (b"/s1/s2/s3/s4/s5/s6/s7/s8/s9/s10/s11/s12/s13/s14/s15/s16/s17/s18/../final", b"/s1/s2/s3/s4/s5/s6/s7/s8/s9/s10/s11/s12/s13/s14/s15/s16/s17/final"),
        ] { out.clear(); assert!(matches!(normalize_path(input, &mut out).unwrap(), Decoded::Written(n) if n == expected.len()) && out == expected); }
        out.clear(); out.extend_from_slice(b"KEEP");
        assert_eq!((normalize_path(b"/a/b/../../../etc/passwd", &mut out), out.as_slice()), (Err(UriNormalizeError::PathTraversal), b"KEEP".as_slice()));
        assert_eq!((normalize_path(b"/a/b/c\x00d", &mut out), out.as_slice()), (Err(UriNormalizeError::EmbeddedNul), b"KEEP".as_slice()));
        for ok in [b"[::1]:443".as_slice(), b"[2001:db8::1]:8080", b"[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:443", b"[::ffff:192.0.2.128]:8443", b"[fe80::1ff:fe23:4567:890a]"] { assert!(parse_authority(ok, Span { off: 0, len: ok.len() as u32 }).is_ok()); }
        for bad in [b"[2001:db8:::1]:443".as_slice(), b"[2001:db8:85a3:0:0:8a2e:370:7334:1]:443", b"[::ffff:999.0.2.1]:443", b"[2001:db8::g]:443"] { assert!(parse_authority(bad, Span { off: 0, len: bad.len() as u32 }).is_err()); }
    }
}
