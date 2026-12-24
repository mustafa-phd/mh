//! Regression and round-trip tests for URI fast paths and RFC compliance across
//! `uri`, `cors`, `forwarded`, `auth`, `priority` (`sfv` / `ExtensiblePriority`), and `cookie`.

use marbhttp_header_secure::{
    auth::{decode_basic_into, encode_basic, encode_bearer, encode_challenge, encode_challenge_token68, is_valid_token68, parse_authorization, parse_challenges, AuthError, AuthPayload, AuthScheme, Credentials},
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

#[test]
fn uri_fast_path_and_slow_path_parity_and_boundaries() {
    // Benchmark targets and fast-path origin/abs/ipv6 forms
    let origin = parse_target_bytes(b"/v1/items/42?sort=desc&limit=50").unwrap();
    assert_eq!(origin.form(), TargetForm::Origin);
    assert_eq!(origin.path_slice(b"/v1/items/42?sort=desc&limit=50"), Some(b"/v1/items/42".as_slice()));
    assert_eq!(origin.query_slice(b"/v1/items/42?sort=desc&limit=50"), Some(b"sort=desc&limit=50".as_slice()));

    let abs_raw = b"https://api.example.com:8443/v1/items?a=1&b=2";
    let abs = parse_target_bytes(abs_raw).unwrap();
    assert_eq!(abs.form(), TargetForm::Absolute);
    assert_eq!(abs.scheme_slice(abs_raw), Some(b"https".as_slice()));
    assert_eq!(abs.host_slice(abs_raw), Some(b"api.example.com".as_slice()));
    assert_eq!(abs.port(), Some(8443));
    assert_eq!(abs.path_slice(abs_raw), Some(b"/v1/items".as_slice()));
    assert_eq!(abs.query_slice(abs_raw), Some(b"a=1&b=2".as_slice()));

    let v6_raw = b"http://[2001:db8::1]:8080/health?check=full";
    let v6 = parse_target_bytes(v6_raw).unwrap();
    assert_eq!(v6.form(), TargetForm::Absolute);
    assert_eq!(v6.scheme_slice(v6_raw), Some(b"http".as_slice()));
    assert_eq!(v6.authority().unwrap().kind(), HostKind::Ipv6);
    assert_eq!(v6.authority().unwrap().host_unbracketed(v6_raw), b"2001:db8::1");
    assert_eq!(v6.port(), Some(8080));
    assert_eq!(v6.path_slice(v6_raw), Some(b"/health".as_slice()));
    assert_eq!(v6.query_slice(v6_raw), Some(b"check=full".as_slice()));

    // 16..=32-byte paths containing `@`, `~`, `%20`, and `?` at chunk boundaries
    for ok in [
        b"/users/@alice/~profile?tab=1".as_slice(),
        b"https://example.com/users/@alice/~doc?k=v",
        b"http://[::1]:80/0123456789abcdef?q=1",
        b"http://[::ffff:192.0.2.1]:443/v1/items?a=1",
        b"http://[0000:0000:0000:0000:0000:ffff:255.255.255.255]:65535/ok",
        b"http://example.com:0/zero-port",
        b"http://example.com:/empty-port",
        b"https://127.0.0.1:8080/ipv4/path",
        b"custom+1.0://example.com/path",
        b"*",
        b"example.com:443",
        b"[::1]:443",
    ] {
        assert!(parse_target_bytes(ok).is_ok(), "should accept target {ok:?}");
    }

    // Invalid IPv6, ports, and malformed targets
    for bad in [
        b"".as_slice(),
        b"//double-slash",
        b"http://",
        b"https://",
        b"http://example.com:65536/p",
        b"http://example.com:000000/p",
        b"http://[::1]:65536/p",
        b"http://[::1]extra/p",
        b"http://[1:2:3:4:5:6:7:8:9]/p",
        b"http://[::ffff:999.0.2.1]/p",
        b"http://[::1/p",
        b"http://[:1]/p",
        b"http://[1::2::3]/p",
        b"/bad space",
        b"/bad%2G",
    ] {
        assert!(parse_target_bytes(bad).is_err(), "should reject target {bad:?}");
    }

    // Standalone IPv6 authority edge cases
    assert_eq!(parse_authority_bytes(b"[::]:0").unwrap().port(), Some(0));
    assert_eq!(parse_authority_bytes(b"[::ffff:192.0.2.1]:65535").unwrap().port(), Some(65535));
    assert!(parse_authority_bytes(b"[::1]:65536").is_err());
    assert!(parse_authority_bytes(b"[::1]x").is_err());
}

#[test]
fn cors_wildcard_classification_and_round_trips() {
    // Wildcard `*` classification across all header-list APIs
    assert_eq!(parse_allow_headers(b"*"), Ok(CorsHeaderList::Any));
    assert_eq!(parse_allow_headers(b"\t * \t"), Ok(CorsHeaderList::Any));
    assert_eq!(parse_expose_headers(b"*"), Ok(CorsHeaderList::Any));
    assert_eq!(parse_request_headers(b"*"), Err(CorsError::InvalidHeaderName));

    for bad in [b"*, Authorization".as_slice(), b"Authorization, *", b"*, *", b"X-A, *, X-B", b"*,", b", *"] {
        assert_eq!(parse_allow_headers(bad), Err(CorsError::InvalidHeaderName));
        assert_eq!(parse_expose_headers(bad), Err(CorsError::InvalidHeaderName));
        assert_eq!(parse_request_headers(bad), Err(CorsError::InvalidHeaderName));
    }

    let mut buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!(encode_header_names(&[b"*"], &mut sink), Ok(1));
    assert_eq!(sink.as_slice(), b"*");
    assert_eq!(parse_allow_headers(sink.as_slice()), Ok(CorsHeaderList::Any));

    sink.clear();
    assert_eq!(encode_header_names(&[b"*", b"Content-Type"], &mut sink), Err(CorsError::InvalidHeaderName));
    assert!(sink.as_slice().is_empty());

    // Round-trips for Origin, Allow-Origin, Methods, Max-Age, Credentials
    for raw in [b"null".as_slice(), b"https://example.com", b"http://[::1]:8080", b"https://127.0.0.1:443"] {
        let o = parse_origin(raw).unwrap();
        sink.clear();
        o.encode(&mut sink).unwrap();
        assert_eq!(parse_origin(sink.as_slice()).unwrap(), o);
    }
    for raw in [b"*".as_slice(), b"null", b"https://app.example.com:8443"] {
        let a = parse_allow_origin(raw).unwrap();
        sink.clear();
        a.encode(&mut sink).unwrap();
        assert_eq!(parse_allow_origin(sink.as_slice()).unwrap(), a);
    }
    assert_eq!(parse_allow_origin(b"*").unwrap(), AccessControlAllowOrigin::Any);
    assert_eq!(parse_allow_origin(b"null").unwrap(), AccessControlAllowOrigin::Null);
    assert!(matches!(parse_origin(b"https://example.com").unwrap(), Origin::Tuple { scheme: b"https", host: b"example.com", .. }));

    sink.clear();
    encode_allow_methods(&[CorsMethod::Get, CorsMethod::Post, CorsMethod::Other(b"PURGE")], &mut sink).unwrap();
    let ms = parse_allow_methods(sink.as_slice()).unwrap();
    assert!(matches!(ms, CorsMethods::List { has_custom: true, .. }));
    assert!(ms.allows(CorsMethod::Get) && ms.allows(CorsMethod::Other(b"PURGE")));
    assert_eq!(parse_request_method(b"PATCH").unwrap(), CorsMethod::Patch);

    sink.clear();
    encode_max_age(3600, &mut sink).unwrap();
    assert_eq!(parse_max_age(sink.as_slice()), Ok(3600));
    sink.clear();
    encode_allow_credentials(true, &mut sink).unwrap();
    assert_eq!(parse_allow_credentials(sink.as_slice()), Ok(true));
}

#[test]
fn forwarded_escaped_quotes_htab_case_variants_and_non_ascii() {
    // Escaped quoted-string round-trips (\" and \\)
    let mut hop = ForwardedElement::empty();
    hop.for_node = Some(Node { id: NodeId::Ipv6(b"2001:db8::1"), port: Some(NodePort::Numeric(443)) });
    hop.host = Some(b"example.com:8443");
    hop.proto = Some(b"https");
    let mut buf = [0u8; 256];
    let mut sink = SliceSink::new(&mut buf);
    hop.encode(&mut sink).unwrap();
    let reparsed = ForwardedElement::parse(sink.as_slice()).unwrap();
    assert_eq!(reparsed, hop);

    // Extension with escaped quotes, backslashes, empty quoted string, and HTAB
    let ext_raw = br#"for=192.0.2.1;ext1="a\"b\\c";ext2="";ext3="\\";ext4="\"";ext5="tab	here""#;
    let el = ForwardedElement::parse(ext_raw).unwrap();
    assert_eq!(el.extensions(), &[(b"ext1".as_slice(), br#"a\"b\\c"#.as_slice()), (b"ext2", b""), (b"ext3", br#"\\"#), (b"ext4", br#"\""#), (b"ext5", b"tab\there"),]);
    // Unterminated quote after escaped quote must fail
    assert_eq!(ForwardedElement::parse(br#"for=192.0.2.1;ext="\""#), Err(ForwardedError::InvalidSyntax));
    // Escaped standard parameter values must be rejected to prevent smuggling
    assert_eq!(ForwardedElement::parse(br#"for="192\.0.2.1""#), Err(ForwardedError::InvalidSyntax));

    // Case-variant parameter names + valid HTAB OWS
    let mixed = b"\tFor=192.0.2.10 ;\tBy=\"[2001:db8::2]:8080\" ;\tHost=api.example.com ;\tProto=https\t,\tFOR=unknown;BY=_proxy;HOST=\"[::1]:443\";PROTO=http\t";
    let hops: Vec<_> = parse_forwarded(mixed).collect::<Result<_, _>>().unwrap();
    assert_eq!(hops.len(), 2);
    assert_eq!(hops[0].for_node, Some(Node { id: NodeId::Ipv4(b"192.0.2.10"), port: None }));
    assert_eq!(hops[0].by, Some(Node { id: NodeId::Ipv6(b"2001:db8::2"), port: Some(NodePort::Numeric(8080)) }));
    assert_eq!(hops[0].host, Some(b"api.example.com".as_slice()));
    assert_eq!(hops[0].proto, Some(b"https".as_slice()));
    assert_eq!(hops[1].for_node, Some(Node { id: NodeId::Unknown, port: None }));
    assert_eq!(hops[1].by, Some(Node { id: NodeId::Obfuscated(b"_proxy"), port: None }));
    assert_eq!(hops[1].host, Some(b"[::1]:443".as_slice()));
    assert_eq!(hops[1].proto, Some(b"http".as_slice()));

    // Non-ASCII (0x80..=0xFF) and DEL (0x7F) rejected in Forwarded and Via parsing & encoding
    for bad in [b"for=192.0.2.1;ext=\"a\x80b\"".as_slice(), b"for=192.0.2.1;ext=\"a\xffb\"", b"for=192.0.2.1;ext=\"a\\\x80b\"", b"for=192.0.2.1;ext=\"a\x7fb\""] {
        assert_eq!(ForwardedElement::parse(bad), Err(ForwardedError::InvalidSyntax), "parse({bad:?})");
        assert!(parse_forwarded(bad).any(|r| r == Err(ForwardedError::InvalidSyntax)));
        sink.clear();
        assert!(append_forwarded(Some(bad), &hop, &mut sink).is_err());
        assert!(sink.as_slice().is_empty());
    }

    for bad_via in [b"1.1 proxy (a\x80b)".as_slice(), b"1.1 proxy (a\xffb)", b"1.1 proxy (a\\\x80b)", b"1.1 proxy (a\x7fb)"] {
        assert_eq!(ViaHop::parse(bad_via), Err(ForwardedError::InvalidVia), "via({bad_via:?})");
        assert!(parse_via(bad_via).any(|r| r == Err(ForwardedError::InvalidVia)));
        let vh = ViaHop { protocol_name: None, protocol_version: b"1.1", received_by: b"proxy", comment: Some(b"(a\x80b)") };
        sink.clear();
        assert_eq!(vh.encode(&mut sink), Err(ForwardedError::InvalidVia));
        assert!(append_via(Some(bad_via), &ViaHop { protocol_name: None, protocol_version: b"1.1", received_by: b"p", comment: None }, &mut sink).is_err());
    }

    // Valid HTAB in Via and XFF
    let via_htab = parse_via(b"\t1.1\tproxy1 (a\tb)\t,\tHTTP/2\tproxy2\t").collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(via_htab.len(), 2);
    assert_eq!(via_htab[0].comment, Some(b"(a\tb)".as_slice()));
    let xff_htab = parse_x_forwarded_for(b"\t192.0.2.1\t,\t2001:db8::1\t,\t[::ffff:192.0.2.2]\t").collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(xff_htab, vec![b"192.0.2.1".as_slice(), b"2001:db8::1", b"[::ffff:192.0.2.2]"]);
}

#[test]
fn auth_quoted_round_trips_comma_only_and_token68_edge_cases() {
    let mut buf = [0u8; 256];
    let mut sink = SliceSink::new(&mut buf);

    // Escaped quoted-string round-trip in challenges
    encode_challenge(AuthScheme::Basic, &[(b"realm", br#"a"b\c"#), (b"scope", b"read write")], &mut sink).unwrap();
    assert_eq!(sink.as_slice(), br#"Basic realm="a\"b\\c", scope="read write""#);
    let chs: Vec<_> = parse_challenges(sink.as_slice()).collect::<Result<_, _>>().unwrap();
    assert_eq!(chs.len(), 1);
    let AuthPayload::Params(params) = chs[0].payload else { panic!("expected params") };
    let pv: Vec<_> = params.collect::<Result<_, _>>().unwrap();
    assert_eq!(pv[0].name, b"realm");
    assert_eq!(pv[0].value, br#"a\"b\\c"#);
    assert!(pv[0].quoted);
    assert_eq!((pv[1].name, pv[1].value, pv[1].quoted), (b"scope".as_slice(), b"read write".as_slice(), true));

    // Comma-only and empty challenges must yield Err(AuthError::Empty) and fuse
    for raw in [b"".as_slice(), b" ", b"\t", b",", b",,,", b" , , \t , "] {
        let mut it = parse_challenges(raw);
        assert_eq!(it.next(), Some(Err(AuthError::Empty)), "raw={raw:?}");
        assert_eq!(it.next(), None);
    }

    // Token68 & base64 edge cases
    for ok in [b"a".as_slice(), b"a=", b"a==", b"a===", b"abc-_~+/==", b"0123456789abcdef=="] {
        assert!(is_valid_token68(ok), "should accept token68 {ok:?}");
    }
    for bad in [b"".as_slice(), b"=", b"==", b"=a", b"a=b", b"a b", b"a,b", b"0123456789abcdef=g"] {
        assert!(!is_valid_token68(bad), "should reject token68 {bad:?}");
    }

    let mut dec = [0u8; 64];
    for bad_b64 in [b"".as_slice(), b"a", b"ab", b"abc", b"====", b"A===", b"A=AA", b"AA=A", b"AB==", b"AAB="] {
        assert_eq!(decode_basic_into(bad_b64, &mut dec), Err(AuthError::InvalidBase64), "b64={bad_b64:?}");
    }

    // Basic / Bearer / challenge_token68 round-trips
    sink.clear();
    encode_basic(b"user", b"pass:with:colons", &mut sink).unwrap();
    let Credentials::Basic(b64) = parse_authorization(sink.as_slice()).unwrap() else { panic!("expected Basic") };
    let pair = decode_basic_into(b64, &mut dec).unwrap();
    assert_eq!((pair.user_id, pair.password), (b"user".as_slice(), b"pass:with:colons".as_slice()));

    sink.clear();
    encode_bearer(b"tok.en_123+456/789==", &mut sink).unwrap();
    assert_eq!(parse_authorization(sink.as_slice()), Ok(Credentials::Bearer(b"tok.en_123+456/789==")));

    sink.clear();
    encode_challenge_token68(AuthScheme::Other(b"Negotiate"), b"YII=", &mut sink).unwrap();
    let ch = parse_challenges(sink.as_slice()).next().unwrap().unwrap();
    assert_eq!((ch.scheme, ch.payload), (AuthScheme::Other(b"Negotiate"), AuthPayload::Token68(b"YII=")));
}

#[test]
fn priority_sfv_rejects_forbidden_htab_and_malformed_base64() {
    // RFC 8941 / 9651: SP (0x20) allowed at item/list/dict edges, HTAB (0x09) forbidden
    assert_eq!(parse_item(b"  42  ").unwrap().bare, BareItem::Integer(42));
    assert_eq!(parse_item(b"\t42"), Err(SfvError::InvalidSyntax));
    assert_eq!(parse_item(b"42\t"), Err(SfvError::InvalidSyntax));
    assert_eq!(parse_item(b"\"a\tb\""), Err(SfvError::InvalidSyntax));
    assert_eq!(parse_item(b"1;\tk=1"), Err(SfvError::InvalidKey));

    assert!(parse_list(b"\t1, 2").any(|r| r.is_err()));
    assert!(parse_list(b"1, 2\t").any(|r| r.is_err()));
    assert!(parse_list(b"(1\t2)").any(|r| r.is_err()));
    // OWS around ',' between members IS permitted by RFC 8941 §3.1 / §3.2
    let list_ows: Vec<_> = parse_list(b" 1\t, \t2 ").collect::<Result<_, _>>().unwrap();
    assert_eq!(list_ows.len(), 2);

    assert!(parse_dict(b"\tu=1").any(|r| r.is_err()));
    assert!(parse_dict(b"u=1\t").any(|r| r.is_err()));
    assert!(parse_dict(b"\t").any(|r| r.is_err()));
    let dict_ows: Vec<_> = parse_dict(b" u=1\t, \ti ").collect::<Result<_, _>>().unwrap();
    assert_eq!(dict_ows.len(), 2);
    assert!(matches!(dict_ows[0], (b"u", ListMember::Item(_))));

    assert_eq!(ExtensiblePriority::parse(b"\tu=1"), None);
    assert_eq!(ExtensiblePriority::parse(b"u=1\t"), None);
    assert_eq!(ExtensiblePriority::parse(b"\t"), None);
    assert_eq!(ExtensiblePriority::parse(b" u=2 , i "), Some(ExtensiblePriority { urgency: 2, incremental: true }));

    // Malformed base64 byte sequences / invalid padding rejected on BOTH parse and encode
    let mut buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut buf);
    for bad_b64 in [b"a".as_slice(), b"ab", b"abc", b"abcde", b"====", b"A===", b"A=AA", b"AA=A", b"AB==", b"AAB=", b"AQ!D"] {
        let mut wire = Vec::with_capacity(bad_b64.len() + 2);
        wire.push(b':');
        wire.extend_from_slice(bad_b64);
        wire.push(b':');
        assert_eq!(parse_item(&wire), Err(SfvError::InvalidSyntax), "parse_item({wire:?})");
        sink.clear();
        assert_eq!(BareItem::ByteSequence(bad_b64).encode(&mut sink), Err(SfvError::InvalidValue), "encode({bad_b64:?})");
        assert!(sink.as_slice().is_empty());
    }

    // Valid base64 byte sequences (empty, unpadded, 1-pad, 2-pad) round-trip cleanly
    for ok_b64 in [b"".as_slice(), b"AQID", b"AAA=", b"AA==", b"cHJldGVuZA=="] {
        sink.clear();
        encode_item(BareItem::ByteSequence(ok_b64), &[], &mut sink).unwrap();
        assert_eq!(parse_item(sink.as_slice()).unwrap().bare, BareItem::ByteSequence(ok_b64));
    }

    sink.clear();
    encode_list(&[(BareItem::ByteSequence(b""), &[]), (BareItem::ByteSequence(b"AQID"), &[])], &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"::, :AQID:");
    assert_eq!(parse_list(sink.as_slice()).collect::<Result<Vec<_>, _>>().unwrap().len(), 2);

    sink.clear();
    encode_dict(&[(b"b", BareItem::ByteSequence(b"cHJldGVuZA=="), &[])], &mut sink).unwrap();
    assert_eq!(parse_dict(sink.as_slice()).collect::<Result<Vec<_>, _>>().unwrap().len(), 1);
}

#[test]
fn cookie_set_cookie_attribute_boundaries_and_prefixes() {
    let mut buf = [0u8; 256];
    let mut sink = SliceSink::new(&mut buf);

    // Max-Age exact boundaries: 0, -0, i64::MIN, i64::MAX, and overflow +/- 1
    assert_eq!(parse_set_cookie(b"k=v; Max-Age=0").unwrap().max_age, Some(0));
    assert_eq!(parse_set_cookie(b"k=v; Max-Age=-0").unwrap().max_age, Some(0));
    assert_eq!(parse_set_cookie(b"k=v; Max-Age=9223372036854775807").unwrap().max_age, Some(i64::MAX));
    assert_eq!(parse_set_cookie(b"k=v; Max-Age=-9223372036854775808").unwrap().max_age, Some(i64::MIN));
    for bad_ma in [b"k=v; Max-Age=9223372036854775808".as_slice(), b"k=v; Max-Age=-9223372036854775809", b"k=v; Max-Age=+0", b"k=v; Max-Age=-", b"k=v; Max-Age=", b"k=v; Max-Age", b"k=v; Max-Age=12s"] {
        assert_eq!(parse_set_cookie(bad_ma), Err(CookieError::InvalidAttribute), "bad_ma={bad_ma:?}");
    }

    // Domain, Path, Expires, SameSite, Secure, HttpOnly, Partitioned boundaries
    for bad_attr in [
        b"k=v; Domain=".as_slice(),
        b"k=v; Domain=example.com\x80",
        b"k=v; Domain=ex\tample.com",
        b"k=v; Path=",
        b"k=v; Path=/\x7f",
        b"k=v; Path=/a\tb",
        b"k=v; Expires=",
        b"k=v; Expires=Wed\x01GMT",
        b"k=v; SameSite=Invalid",
        b"k=v; SameSite=",
        b"k=v; Secure=",
        b"k=v; HttpOnly=",
        b"k=v; Partitioned=",
    ] {
        assert_eq!(parse_set_cookie(bad_attr), Err(CookieError::InvalidAttribute), "bad_attr={bad_attr:?}");
    }

    // __Host- and __Secure- prefix invariants (case-insensitive) + round-trip
    let host_ok = parse_set_cookie(b"__Host-id=abc; Path=/; Secure; HttpOnly; SameSite=Strict").unwrap();
    assert_eq!(host_ok.validate_security(), Ok(()));
    host_ok.encode(&mut sink).unwrap();
    assert_eq!(parse_set_cookie(sink.as_slice()).unwrap(), host_ok);

    let sec_ok = parse_set_cookie(b"__Secure-id=abc; Domain=example.com; Path=/app; Secure; SameSite=None; Partitioned").unwrap();
    assert_eq!(sec_ok.validate_security(), Ok(()));
    assert_eq!(sec_ok.same_site, Some(SameSite::None));
    sink.clear();
    sec_ok.encode(&mut sink).unwrap();
    assert_eq!(parse_set_cookie(sink.as_slice()).unwrap(), sec_ok);

    for (raw, err) in [
        (b"__Host-a=1; Path=/".as_slice(), CookieError::InsecurePrefix),
        (b"__Host-a=1; Path=/sub; Secure", CookieError::InsecurePrefix),
        (b"__Host-a=1; Path=/; Domain=example.com; Secure", CookieError::InsecurePrefix),
        (b"__host-a=1; Secure", CookieError::InsecurePrefix),
        (b"__Secure-a=1; Path=/", CookieError::InsecurePrefix),
        (b"__secure-a=1; HttpOnly", CookieError::InsecurePrefix),
        (b"sid=1; SameSite=None", CookieError::SameSiteNoneWithoutSecure),
    ] {
        let parsed = parse_set_cookie(raw).unwrap();
        assert_eq!(parsed.validate_security(), Err(err), "raw={raw:?}");
        sink.clear();
        assert_eq!(parsed.encode(&mut sink), Err(err));
        assert!(sink.as_slice().is_empty());
    }

    // Manual SetCookie struct with semicolon/CTL/non-ASCII rejected on encode
    for bad_sc in [
        SetCookie { domain: Some(b"example.com; Secure"), ..SetCookie::new(b"k", b"v") },
        SetCookie { path: Some(b"/a\x80b"), ..SetCookie::new(b"k", b"v") },
        SetCookie { expires: Some(b"Mon\tGMT"), ..SetCookie::new(b"k", b"v") },
    ] {
        sink.clear();
        assert_eq!(bad_sc.encode(&mut sink), Err(CookieError::InvalidAttribute));
        assert!(sink.as_slice().is_empty());
    }
}
