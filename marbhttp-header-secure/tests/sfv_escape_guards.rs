//! Regression guards for parser-to-encoder double-escape prevention (SFV, Forwarded, Auth)
//! and RFC 9651 Structured Field Values compliance.

use marbhttp_header_secure::auth::{encode_challenge, encode_challenge_params, parse_challenges, unescape_quoted as auth_unescape_quoted, AuthError, AuthParam, AuthPayload, AuthScheme};
use marbhttp_header_secure::binary_http::{write_http1_request, write_http1_response, BinaryHttpError};
use marbhttp_header_secure::cors::{encode_allow_methods, parse_allow_methods, CorsError, CorsMethod, CorsMethods};
use marbhttp_header_secure::forwarded::{parse_forwarded, unescape_quoted as fwd_unescape_quoted, ForwardedElement, ForwardedError, Node, NodeId};
use marbhttp_header_secure::sfv::{encode_dict_members, encode_item, encode_list_members, encode_params, parse_dict, parse_item, parse_list, unescape_string, BareItem, ListMember, MemberEntry, SfvError};
use marbhttp_header_secure::{compact_items, ByteSink, Header, SecureError, SliceSink, Span};

compact_items! {
    fn enc_with<E: core::fmt::Debug>(cap: usize, f: impl FnOnce(&mut SliceSink<'_>) -> Result<usize, E>) -> Vec<u8> {
        let mut buf = vec![0u8; cap]; let mut sink = SliceSink::new(&mut buf);
        assert_eq!(f(&mut sink).expect("encode should succeed"), sink.len());
        sink.as_slice().to_vec()
    }

    #[test]
    fn sfv_quoted_string_round_trip_no_double_escape() {
        let wire = br#""a\"b\\c""#; let item = parse_item(wire).expect("parse item");
        assert_eq!((item.bare, enc_with(32, |s| unescape_string(br#"a\"b\\c"#, s)).as_slice()), (BareItem::String(br#"a\"b\\c"#), br#"a"b\c"#.as_slice()));
        let reencoded = enc_with(64, |s| item.encode_parsed(s));
        assert_eq!((reencoded.as_slice(), parse_item(&reencoded).unwrap(), enc_with(64, |s| BareItem::RawString(br#"a\"b\\c"#).encode(s)).as_slice()), (wire.as_slice(), item, wire.as_slice()));
        for bad in [br#"a"b"#.as_slice(), br#"a\"#, br#"a\xb"#, b"a\x00b", b"a\tb"] {
            let mut buf = [0u8; 32]; let mut sink = SliceSink::new(&mut buf);
            assert_eq!((BareItem::RawString(bad).encode(&mut sink), sink.is_empty()), (Err(SfvError::InvalidValue), true));
        }
        let parsed = parse_item(br#""a\"b\\c"; k="x\"y\\z"; flag=?1; k="p\"q\\r""#).unwrap();
        let canon = enc_with(128, |s| parsed.encode_parsed(s));
        assert_eq!(canon, br#""a\"b\\c";k="p\"q\\r";flag"#);
        let reparsed = parse_item(&canon).unwrap();
        assert_eq!((enc_with(128, |s| reparsed.encode_parsed(s)).as_slice(), reparsed.params.get(b"k"), reparsed.params.get(b"flag")), (canon.as_slice(), Some(BareItem::String(br#"p\"q\\r"#)), Some(BareItem::Boolean(true))));
        let members: Vec<_> = parse_list(br#"("a\"b\\c";p="1\\2" "d\"e");il="z\"w", "solo\"\\x";b=?1"#).collect::<Result<_, _>>().unwrap();
        let (m0, m1) = (enc_with(128, |s| members[0].encode(s)), enc_with(128, |s| members[1].encode(s)));
        assert_eq!((members.len(), m0.as_slice(), m1.as_slice()), (2, br#"("a\"b\\c";p="1\\2" "d\"e");il="z\"w""#.as_slice(), br#""solo\"\\x";b"#.as_slice()));
        let combined = format!("{}, {}", String::from_utf8(m0).unwrap(), String::from_utf8(m1).unwrap());
        let rm: Vec<_> = parse_list(combined.as_bytes()).collect::<Result<_, _>>().unwrap();
        assert_eq!((rm.len(), enc_with(128, |s| rm[0].encode(s)).as_slice(), enc_with(128, |s| rm[1].encode(s)).as_slice()), (2, br#"("a\"b\\c";p="1\\2" "d\"e");il="z\"w""#.as_slice(), br#""solo\"\\x";b"#.as_slice()));
    }

    #[test]
    fn sfv_strict_base64_and_display_string_validation() {
        for valid in [b"".as_slice(), b"AQ==", b"AQI=", b"AQID", b"+/8="] {
            let wire = [b":".as_slice(), valid, b":"].concat(); let it = parse_item(&wire).unwrap();
            assert_eq!((it.bare, enc_with(64, |s| it.encode_parsed(s)).as_slice()), (BareItem::ByteSequence(valid), wire.as_slice()));
        }
        for bad in [b"A".as_slice(), b"AB", b"ABC", b"ABCDE", b"AQ!?", b"AQ =", b"A=AA", b"AA=A", b"=AAA", b"===A", b"====", b"AR==", b"AQJ=", b"AP==", b"AQJ="] {
            let wire = [b":".as_slice(), bad, b":"].concat(); let mut buf = [0u8; 32]; let mut sink = SliceSink::new(&mut buf);
            assert_eq!((parse_item(&wire), BareItem::ByteSequence(bad).encode(&mut sink), sink.is_empty()), (Err(SfvError::InvalidSyntax), Err(SfvError::InvalidValue), true));
        }
        for valid in [b"".as_slice(), b"hello world", b"caf%c3%a9", b"%e2%82%ac", b"%f0%9f%98%80", b"%22%25"] {
            let wire = [b"%\"".as_slice(), valid, b"\""].concat(); let it = parse_item(&wire).unwrap();
            assert_eq!((it.bare, enc_with(64, |s| it.encode_parsed(s)).as_slice()), (BareItem::DisplayString(valid), wire.as_slice()));
        }
        for bad in [b"%C3%a9".as_slice(), b"%c3%A9", b"%2F", b"%", b"%a", b"%zz", b"%2g", b"%c0%af", b"%c1%bf", b"%e0%80%af", b"%f0%80%80%af", b"%ed%a0%80", b"%ed%bf%bf", b"%f4%90%80%80", b"%f5%80%80%80", b"%c3", b"%c3a", b"%e2%82", b"%f0%9f%98", b"%80", b"%bf", b"a\x00b", b"a\tb"] {
            let wire = [b"%\"".as_slice(), bad, b"\""].concat(); let mut buf = [0u8; 64]; let mut sink = SliceSink::new(&mut buf);
            assert_eq!((parse_item(&wire), BareItem::DisplayString(bad).encode(&mut sink), sink.is_empty()), (Err(SfvError::InvalidSyntax), Err(SfvError::InvalidValue), true));
        }
    }

    #[test]
    fn sfv_canonical_params_and_nested_inner_lists() {
        assert_eq!(enc_with(64, |s| encode_params(&[(b"a", BareItem::Integer(1)), (b"b", BareItem::Boolean(true)), (b"a", BareItem::Boolean(true)), (b"c", BareItem::Boolean(false))], s)), b";a;b;c=?0");
        assert_eq!(enc_with(64, |s| encode_item(BareItem::Token(b"tok"), &[(b"x", BareItem::Integer(1)), (b"x", BareItem::Integer(2)), (b"flag", BareItem::Boolean(true))], s)), b"tok;x=2;flag");
        let inner_items = [(BareItem::Token(b"a"), &[(b"q".as_slice(), BareItem::Decimal(500))][..]), (BareItem::String(br#"x"y"#), &[][..])];
        let list_bytes = enc_with(128, |s| encode_list_members(&[MemberEntry::InnerList(&inner_items, &[(b"lvl", BareItem::Integer(1)), (b"ok", BareItem::Boolean(true))]), MemberEntry::Item(BareItem::Integer(42), &[]), MemberEntry::InnerList(&[], &[])], s));
        assert_eq!(list_bytes, br#"(a;q=0.5 "x\"y");lvl=1;ok, 42, ()"#);
        let pl: Vec<_> = parse_list(&list_bytes).collect::<Result<_, _>>().unwrap();
        assert!(pl.len() == 3 && matches!(pl[0], ListMember::InnerList(_)) && matches!(pl[1], ListMember::Item(_)) && matches!(pl[2], ListMember::InnerList(_)));
        let dict_bytes = enc_with(128, |s| encode_dict_members(&[(b"k1", MemberEntry::InnerList(&inner_items, &[(b"p", BareItem::Boolean(true))])), (b"flag", MemberEntry::Item(BareItem::Boolean(true), &[(b"v", BareItem::Integer(7))])), (b"k2", MemberEntry::Item(BareItem::Token(b"foo"), &[]))], s));
        assert_eq!(dict_bytes, br#"k1=(a;q=0.5 "x\"y");p, flag;v=7, k2=foo"#);
        let pd: Vec<_> = parse_dict(&dict_bytes).collect::<Result<_, _>>().unwrap();
        assert!(pd.len() == 3 && pd[0].0 == b"k1" && matches!(pd[0].1, ListMember::InnerList(_)) && pd[1].0 == b"flag" && pd[2].0 == b"k2");
    }

    #[test]
    fn sfv_param_dedup_inline_boundary_and_spill() {
        for n in [1usize, 32, 33, 64, 128] {
            let keys: Vec<Vec<u8>> = (0..n).map(|i| format!("k{i}").into_bytes()).collect();
            let mut entries: Vec<(&[u8], BareItem<'_>)> = keys.iter().enumerate().map(|(i, k)| (k.as_slice(), BareItem::Integer(i as i64))).collect();
            entries.push((keys[0].as_slice(), BareItem::Boolean(true)));
            entries.push((keys[n - 1].as_slice(), BareItem::Integer(999)));
            if n > 1 { entries.push((keys[n / 2].as_slice(), BareItem::String(br#"v"x\y"#))); }
            let mut expected = Vec::new();
            for (i, k) in keys.iter().enumerate() {
                expected.push(b';'); expected.extend_from_slice(k);
                if i == 0 {
                    if n == 1 { expected.extend_from_slice(b"=999"); }
                } else if i == n - 1 { expected.extend_from_slice(b"=999"); }
                else if n > 1 && i == n / 2 { expected.extend_from_slice(br#"="v\"x\\y""#); }
                else { expected.extend_from_slice(format!("={i}").as_bytes()); }
            }
            let enc = enc_with(expected.len() + 64, |s| encode_params(&entries, s));
            assert_eq!(enc, expected, "encode_params mismatch for n={n}");
            let mut wire = b"tok".to_vec();
            for &(k, v) in &entries {
                wire.push(b';'); wire.extend_from_slice(k); wire.push(b'=');
                match v {
                    BareItem::Integer(x) => wire.extend_from_slice(x.to_string().as_bytes()),
                    BareItem::Boolean(true) => wire.extend_from_slice(b"?1"),
                    BareItem::String(_) => wire.extend_from_slice(br#""v\"x\\y""#),
                    _ => unreachable!(),
                }
            }
            let parsed = parse_item(&wire).unwrap();
            let penc = enc_with(expected.len() + 64, |s| parsed.params.encode(s));
            assert_eq!(penc, expected, "Params::encode mismatch for n={n}");
            let mut small = vec![0u8; expected.len().saturating_sub(1)];
            let mut ssink = SliceSink::new(&mut small);
            assert_eq!((encode_params(&entries, &mut ssink), ssink.is_empty()), (Err(SfvError::Overflow), true));
            assert_eq!((parsed.params.encode(&mut ssink), ssink.is_empty()), (Err(SfvError::Overflow), true));
            let mut bad_key = entries.clone();
            bad_key.push((b"BadKey", BareItem::Integer(1)));
            let mut buf = vec![0u8; expected.len() + 64];
            let mut sink = SliceSink::new(&mut buf);
            assert_eq!((encode_params(&bad_key, &mut sink), sink.is_empty()), (Err(SfvError::InvalidKey), true));
            let mut bad_val = entries.clone();
            bad_val.push((keys[n - 1].as_slice(), BareItem::Token(b"bad token")));
            assert_eq!((encode_params(&bad_val, &mut sink), sink.is_empty()), (Err(SfvError::InvalidValue), true));
        }
    }

    #[test]
    fn forwarded_quoted_extension_round_trip_no_double_escape() {
        let wire = br#"for=192.0.2.1;proto=https;ext="a\"b\\c""#; let el = ForwardedElement::parse(wire).unwrap();
        assert_eq!(el.extensions(), &[(b"ext".as_slice(), br#"a\"b\\c"#.as_slice())]);
        let re = enc_with(128, |s| el.encode(s)); let reparsed = ForwardedElement::parse(&re).unwrap();
        assert_eq!((re.as_slice(), reparsed, enc_with(128, |s| reparsed.encode(s)).as_slice()), (wire.as_slice(), el, wire.as_slice()));
        let hops: Vec<_> = parse_forwarded(br#"for=192.0.2.1;ext="a\"b\\c", for="[2001:db8::1]";note="x\"y""#).collect::<Result<_, _>>().unwrap();
        assert_eq!((hops.len(), enc_with(128, |s| hops[0].encode(s)).as_slice(), enc_with(128, |s| hops[1].encode(s)).as_slice()), (2, br#"for=192.0.2.1;ext="a\"b\\c""#.as_slice(), br#"for="[2001:db8::1]";note="x\"y""#.as_slice()));
        let mut built = ForwardedElement::empty(); built.for_node = Some(Node { id: NodeId::Ipv4(b"192.0.2.1"), port: None });
        built.push_extension(b"ext", br#"a"b\c"#).unwrap();
        let bw = enc_with(128, |s| built.encode(s));
        assert_eq!((bw.as_slice(), enc_with(128, |s| ForwardedElement::parse(&bw).unwrap().encode(s)).as_slice()), (br#"for=192.0.2.1;ext="a\"b\\c""#.as_slice(), bw.as_slice()));
        assert_eq!(enc_with(32, |s| fwd_unescape_quoted(br#"a\"b\\c"#, s)), br#"a"b\c"#);
        for bad in [br#"a"b"#.as_slice(), br#"a\"#, b"a\x00b", b"a\x80b"] { assert_eq!(fwd_unescape_quoted(bad, &mut SliceSink::new(&mut [0u8; 32])), Err(ForwardedError::InvalidSyntax)); }
    }

    #[test]
    fn auth_quoted_challenge_round_trip_no_double_escape() {
        let chs: Vec<_> = parse_challenges(br#"Basic realm="a\"b\\c", Digest realm="x\"y\\z", qop=auth"#).collect::<Result<_, _>>().unwrap();
        let (c0, c1) = (enc_with(128, |s| chs[0].encode(s)), enc_with(128, |s| chs[1].encode(s)));
        assert_eq!((chs.len(), c0.as_slice(), c1.as_slice()), (2, br#"Basic realm="a\"b\\c""#.as_slice(), br#"Digest realm="x\"y\\z", qop=auth"#.as_slice()));
        assert_eq!(enc_with(128, |s| parse_challenges(&c0).next().unwrap().unwrap().encode(s)), c0);
        let AuthPayload::Params(mut iter) = chs[0].payload else { panic!("expected params") };
        let p0 = iter.next().unwrap().unwrap();
        assert_eq!((p0.value, enc_with(32, |s| p0.unescape_value(s)).as_slice(), enc_with(32, |s| auth_unescape_quoted(p0.value, s)).as_slice()), (br#"a\"b\\c"#.as_slice(), br#"a"b\c"#.as_slice(), br#"a"b\c"#.as_slice()));
        let AuthPayload::Params(diter) = chs[1].payload else { panic!("expected digest params") };
        let dparams: Vec<AuthParam<'_>> = diter.collect::<Result<_, _>>().unwrap();
        assert_eq!((enc_with(128, |s| encode_challenge_params(AuthScheme::Digest, &dparams, s)), enc_with(64, |s| encode_challenge(AuthScheme::Basic, &[(b"realm", br#"a"b\c"#)], s)).as_slice()), (c1, br#"Basic realm="a\"b\\c""#.as_slice()));
        let mut buf = [0u8; 32]; let mut sink = SliceSink::new(&mut buf);
        for &(raw, err) in &[(br#"a\"#.as_slice(), AuthError::InvalidParam), (br#"a"b"#, AuthError::InvalidParam), (b"a\x00b", AuthError::InvalidControlByte)] { assert_eq!(auth_unescape_quoted(raw, &mut sink), Err(err)); }
    }

    #[test]
    fn cors_rejects_wildcard_in_method_lists() {
        assert_eq!((parse_allow_methods(b"*"), parse_allow_methods(b" * "), enc_with(16, |s| encode_allow_methods(&[CorsMethod::Other(b"*")], s)).as_slice()), (Ok(CorsMethods::Any), Ok(CorsMethods::Any), b"*".as_slice()));
        for bad in [b"GET, *".as_slice(), b"*, GET", b"*, *", b"GET, *, POST", b"*, ", b", *"] { assert_eq!(parse_allow_methods(bad), Err(CorsError::InvalidMethod)); }
        for bad in [[CorsMethod::Get, CorsMethod::Other(b"*")].as_slice(), &[CorsMethod::Other(b"*"), CorsMethod::Get], &[CorsMethod::Other(b"*"), CorsMethod::Other(b"*")]] {
            let mut buf = [0u8; 32]; let mut sink = SliceSink::new(&mut buf);
            assert_eq!((encode_allow_methods(bad, &mut sink), sink.is_empty()), (Err(CorsError::InvalidMethod), true));
        }
    }

    #[test]
    fn auth_challenge_iter_requires_sp_not_htab_after_scheme() {
        for bad in [b"Basic\trealm=\"x\"".as_slice(), b"Bearer\tabc=", b"Basic \trealm=\"x\"", b"Basic\t realm=\"x\"", b"Digest\trealm=\"a\", qop=auth"] {
            assert_eq!(parse_challenges(bad).collect::<Result<Vec<_>, _>>(), Err(AuthError::InvalidSyntax));
        }
        let multi_sp: Vec<_> = parse_challenges(b"Basic   realm=\"x\", Bearer  abc=").collect::<Result<_, _>>().unwrap();
        assert_eq!((multi_sp.len(), multi_sp[0].scheme, multi_sp[1].scheme, multi_sp[1].payload), (2, AuthScheme::Basic, AuthScheme::Bearer, AuthPayload::Token68(b"abc=")));
        let empty_ows: Vec<_> = parse_challenges(b"Basic\t, Bearer realm=\"ok\"").collect::<Result<_, _>>().unwrap();
        assert_eq!((empty_ows.len(), empty_ows[0].payload, empty_ows[1].scheme), (2, AuthPayload::Empty, AuthScheme::Bearer));
    }

    #[test]
    fn binary_http_write_http1_validates_content_length_syntax_and_duplicates() {
        let pack = |pairs: &[(&[u8], &[u8])]| -> (Vec<u8>, Vec<Header>, Span, Span, Span) {
            let (mut buf, mut hdrs) = (Vec::new(), Vec::with_capacity(pairs.len()));
            for &(n, v) in pairs {
                let no = buf.len() as u32; buf.extend_from_slice(n);
                let vo = buf.len() as u32; buf.extend_from_slice(v);
                hdrs.push(Header { name: Span { off: no, len: n.len() as u32 }, value: Span { off: vo, len: v.len() as u32 } });
            }
            let mut ps = |b: &[u8]| { let off = buf.len() as u32; buf.extend_from_slice(b); Span { off, len: b.len() as u32 } };
            let (m, a, p) = (ps(b"POST"), ps(b"example.com"), ps(b"/upload"));
            (buf, hdrs, m, a, p)
        };
        let (buf, reg, m, a, p) = pack(&[(b"content-length", b"42")]);
        let mut out = [0u8; 256]; let mut sink = SliceSink::new(&mut out);
        write_http1_request(m, Some(a), Some(p), None, &reg, &buf, &mut sink).unwrap();
        assert_eq!(sink.as_slice(), b"POST /upload HTTP/1.1\r\nhost: example.com\r\ncontent-length: 42\r\n\r\n");
        for bad_cl in [b"".as_slice(), b"abc", b"-1", b"+5", b"5, 5", b"12a", b"99999999999999999999999"] {
            let (buf, reg, m, a, p) = pack(&[(b"content-length", bad_cl)]);
            let (mut o1, mut o2) = ([0u8; 256], [0u8; 256]); let (mut s1, mut s2) = (SliceSink::new(&mut o1), SliceSink::new(&mut o2));
            assert_eq!((write_http1_request(m, Some(a), Some(p), None, &reg, &buf, &mut s1), s1.is_empty()), (Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedContentLength)), true));
            assert_eq!((write_http1_response(200, &reg, &buf, &mut s2), s2.is_empty()), (Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedContentLength)), true));
        }
        for dup in [(b"5".as_slice(), b"10".as_slice()), (b"5", b"5")] {
            let (buf, reg, m, a, p) = pack(&[(b"content-length", dup.0), (b"content-length", dup.1)]);
            let (mut o1, mut o2) = ([0u8; 256], [0u8; 256]); let (mut s1, mut s2) = (SliceSink::new(&mut o1), SliceSink::new(&mut o2));
            assert_eq!((write_http1_request(m, Some(a), Some(p), None, &reg, &buf, &mut s1), s1.is_empty()), (Err(BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength)), true));
            assert_eq!((write_http1_response(200, &reg, &buf, &mut s2), s2.is_empty()), (Err(BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength)), true));
        }
        let (buf, reg, _, _, _) = pack(&[(b"content-length", b"0")]);
        let mut rout = [0u8; 128]; let mut rsink = SliceSink::new(&mut rout);
        assert_eq!((write_http1_response(204, &reg, &buf, &mut rsink), rsink.is_empty()), (Err(BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody)), true));
    }
}
