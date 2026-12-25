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
        assert_eq!(f(&mut sink).expect("encode should succeed"), sink.len()); sink.as_slice().to_vec()
    }
    #[test] fn sfv_quoted_string_round_trip_no_double_escape() {
        let (wire, item) = (br#""a\"b\\c""#, parse_item(br#""a\"b\\c""#).expect("parse item"));
        let reencoded = enc_with(64, |s| item.encode_parsed(s));
        assert_eq!((item.bare, enc_with(32, |s| unescape_string(br#"a\"b\\c"#, s)).as_slice(), reencoded.as_slice(), parse_item(&reencoded).unwrap(), enc_with(64, |s| BareItem::RawString(br#"a\"b\\c"#).encode(s)).as_slice()), (BareItem::String(br#"a\"b\\c"#), br#"a"b\c"#.as_slice(), wire.as_slice(), item, wire.as_slice()));
        for bad in [br#"a"b"#.as_slice(), br#"a\"#, br#"a\xb"#, b"a\x00b", b"a\tb"] { let mut buf = [0u8; 32]; let mut sink = SliceSink::new(&mut buf); assert_eq!((BareItem::RawString(bad).encode(&mut sink), sink.is_empty()), (Err(SfvError::InvalidValue), true)); }
        let parsed = parse_item(br#""a\"b\\c"; k="x\"y\\z"; flag=?1; k="p\"q\\r""#).unwrap();
        let canon = enc_with(128, |s| parsed.encode_parsed(s)); assert_eq!(canon, br#""a\"b\\c";k="p\"q\\r";flag"#);
        let reparsed = parse_item(&canon).unwrap();
        assert_eq!((enc_with(128, |s| reparsed.encode_parsed(s)).as_slice(), reparsed.params.get(b"k"), reparsed.params.get(b"flag")), (canon.as_slice(), Some(BareItem::String(br#"p\"q\\r"#)), Some(BareItem::Boolean(true))));
        let members: Vec<_> = parse_list(br#"("a\"b\\c";p="1\\2" "d\"e");il="z\"w", "solo\"\\x";b=?1"#).collect::<Result<_, _>>().unwrap();
        let (m0, m1) = (enc_with(128, |s| members[0].encode(s)), enc_with(128, |s| members[1].encode(s)));
        assert_eq!((members.len(), m0.as_slice(), m1.as_slice()), (2, br#"("a\"b\\c";p="1\\2" "d\"e");il="z\"w""#.as_slice(), br#""solo\"\\x";b"#.as_slice()));
        let combined = format!("{}, {}", String::from_utf8(m0).unwrap(), String::from_utf8(m1).unwrap());
        let rm: Vec<_> = parse_list(combined.as_bytes()).collect::<Result<_, _>>().unwrap();
        assert_eq!((rm.len(), enc_with(128, |s| rm[0].encode(s)).as_slice(), enc_with(128, |s| rm[1].encode(s)).as_slice()), (2, br#"("a\"b\\c";p="1\\2" "d\"e");il="z\"w""#.as_slice(), br#""solo\"\\x";b"#.as_slice()));
    }
    #[test] fn sfv_strict_base64_and_display_string_validation() {
        for valid in [b"".as_slice(), b"AQ==", b"AQI=", b"AQID", b"+/8="] { let wire = [b":".as_slice(), valid, b":"].concat(); let it = parse_item(&wire).unwrap(); assert_eq!((it.bare, enc_with(64, |s| it.encode_parsed(s)).as_slice()), (BareItem::ByteSequence(valid), wire.as_slice())); }
        for bad in [b"A".as_slice(), b"AB", b"ABC", b"ABCDE", b"AQ!?", b"AQ =", b"A=AA", b"AA=A", b"=AAA", b"===A", b"====", b"AR==", b"AQJ=", b"AP==", b"AQJ="] { let wire = [b":".as_slice(), bad, b":"].concat(); let mut buf = [0u8; 32]; let mut sink = SliceSink::new(&mut buf); assert_eq!((parse_item(&wire), BareItem::ByteSequence(bad).encode(&mut sink), sink.is_empty()), (Err(SfvError::InvalidSyntax), Err(SfvError::InvalidValue), true)); }
        for valid in [b"".as_slice(), b"hello world", b"caf%c3%a9", b"%e2%82%ac", b"%f0%9f%98%80", b"%22%25"] { let wire = [b"%\"".as_slice(), valid, b"\""].concat(); let it = parse_item(&wire).unwrap(); assert_eq!((it.bare, enc_with(64, |s| it.encode_parsed(s)).as_slice()), (BareItem::DisplayString(valid), wire.as_slice())); }
        for bad in [b"%C3%a9".as_slice(), b"%c3%A9", b"%2F", b"%", b"%a", b"%zz", b"%2g", b"%c0%af", b"%c1%bf", b"%e0%80%af", b"%f0%80%80%af", b"%ed%a0%80", b"%ed%bf%bf", b"%f4%90%80%80", b"%f5%80%80%80", b"%c3", b"%c3a", b"%e2%82", b"%f0%9f%98", b"%80", b"%bf", b"a\x00b", b"a\tb"] { let wire = [b"%\"".as_slice(), bad, b"\""].concat(); let mut buf = [0u8; 64]; let mut sink = SliceSink::new(&mut buf); assert_eq!((parse_item(&wire), BareItem::DisplayString(bad).encode(&mut sink), sink.is_empty()), (Err(SfvError::InvalidSyntax), Err(SfvError::InvalidValue), true)); }
    }
    #[test] fn sfv_canonical_params_and_nested_inner_lists() {
        assert_eq!((enc_with(64, |s| encode_params(&[(b"a", BareItem::Integer(1)), (b"b", BareItem::Boolean(true)), (b"a", BareItem::Boolean(true)), (b"c", BareItem::Boolean(false))], s)).as_slice(), enc_with(64, |s| encode_item(BareItem::Token(b"tok"), &[(b"x", BareItem::Integer(1)), (b"x", BareItem::Integer(2)), (b"flag", BareItem::Boolean(true))], s)).as_slice()), (b";a;b;c=?0".as_slice(), b"tok;x=2;flag".as_slice()));
        let inner_items = [(BareItem::Token(b"a"), &[(b"q".as_slice(), BareItem::Decimal(500))][..]), (BareItem::String(br#"x"y"#), &[][..])];
        let list_bytes = enc_with(128, |s| encode_list_members(&[MemberEntry::InnerList(&inner_items, &[(b"lvl", BareItem::Integer(1)), (b"ok", BareItem::Boolean(true))]), MemberEntry::Item(BareItem::Integer(42), &[]), MemberEntry::InnerList(&[], &[])], s));
        let dict_bytes = enc_with(128, |s| encode_dict_members(&[(b"k1", MemberEntry::InnerList(&inner_items, &[(b"p", BareItem::Boolean(true))])), (b"flag", MemberEntry::Item(BareItem::Boolean(true), &[(b"v", BareItem::Integer(7))])), (b"k2", MemberEntry::Item(BareItem::Token(b"foo"), &[]))], s));
        assert_eq!((list_bytes.as_slice(), dict_bytes.as_slice()), (br#"(a;q=0.5 "x\"y");lvl=1;ok, 42, ()"#.as_slice(), br#"k1=(a;q=0.5 "x\"y");p, flag;v=7, k2=foo"#.as_slice()));
        let (pl, pd): (Vec<_>, Vec<_>) = (parse_list(&list_bytes).collect::<Result<_, _>>().unwrap(), parse_dict(&dict_bytes).collect::<Result<_, _>>().unwrap());
        assert!(pl.len() == 3 && matches!(pl[0], ListMember::InnerList(_)) && matches!(pl[1], ListMember::Item(_)) && matches!(pl[2], ListMember::InnerList(_)) && pd.len() == 3 && pd[0].0 == b"k1" && matches!(pd[0].1, ListMember::InnerList(_)) && pd[1].0 == b"flag" && pd[2].0 == b"k2");
        for n in [0usize, 1, 32, 33, 64, 128] {
            let keys: Vec<Vec<u8>> = (0..n).map(|i| format!("k{i}").into_bytes()).collect();
            let mut entries: Vec<(&[u8], BareItem<'_>)> = keys.iter().enumerate().map(|(i, k)| (k.as_slice(), BareItem::Integer(i as i64))).collect();
            if n > 0 { entries.push((keys[0].as_slice(), BareItem::Integer(999))); }
            if n > 1 { entries.push((keys[n - 1].as_slice(), BareItem::Boolean(true))); entries.push((keys[n / 2].as_slice(), BareItem::String(br#"v"x\y"#))); }
            let encoded = enc_with(4096, |s| encode_params(&entries, s)); let wire = [b"1".as_slice(), &encoded].concat(); let parsed = parse_item(&wire).unwrap();
            assert_eq!((enc_with(4096, |s| parsed.params.encode(s)).as_slice(), enc_with(4096, |s| parsed.encode_parsed(s)).as_slice()), (encoded.as_slice(), wire.as_slice()));
            if n > 0 {
                assert_eq!(parsed.params.get(&keys[0]), Some(BareItem::Integer(999)));
                if n > 1 { assert_eq!((parsed.params.get(&keys[n - 1]), parsed.params.get(&keys[n / 2])), (Some(BareItem::Boolean(true)), Some(BareItem::String(br#"v\"x\\y"#)))); }
                let parsed_keys: Vec<&[u8]> = parsed.params.iter().map(|(k, _)| k).collect();
                assert_eq!((parsed_keys.len(), parsed_keys[0], parsed_keys[n - 1]), (n, keys[0].as_slice(), keys[n - 1].as_slice()));
                let (mut small, mut vbuf) = (vec![0u8; encoded.len() - 1], vec![0u8; encoded.len() + 64]);
                let (mut ssink, mut vsink) = (SliceSink::new(&mut small), SliceSink::new(&mut vbuf));
                let mut bad_val = entries.clone(); bad_val.push((keys[n - 1].as_slice(), BareItem::Token(b"bad token")));
                assert_eq!((encode_params(&entries, &mut ssink), ssink.is_empty(), parsed.params.encode(&mut ssink), ssink.is_empty(), encode_params(&bad_val, &mut vsink), vsink.is_empty()), (Err(SfvError::Overflow), true, Err(SfvError::Overflow), true, Err(SfvError::InvalidValue), true));
            }
        }
        let keys33: Vec<Vec<u8>> = (0..32).map(|i| format!("p{i}").into_bytes()).collect();
        let mut bad_entries: Vec<(&[u8], BareItem<'_>)> = keys33.iter().map(|k| (k.as_slice(), BareItem::Boolean(true))).collect(); bad_entries.push((b"BAD", BareItem::Integer(1)));
        let mut buf = [0u8; 512]; let mut sink = SliceSink::new(&mut buf);
        assert_eq!((encode_params(&bad_entries, &mut sink), sink.is_empty()), (Err(SfvError::InvalidKey), true));
    }
    #[test] fn forwarded_quoted_extension_round_trip_no_double_escape() {
        let (wire, el) = (br#"for=192.0.2.1;proto=https;ext="a\"b\\c""#, ForwardedElement::parse(br#"for=192.0.2.1;proto=https;ext="a\"b\\c""#).unwrap());
        let re = enc_with(128, |s| el.encode(s)); let reparsed = ForwardedElement::parse(&re).unwrap();
        assert_eq!((el.extensions(), re.as_slice(), reparsed, enc_with(128, |s| reparsed.encode(s)).as_slice()), (&[(b"ext".as_slice(), br#"a\"b\\c"#.as_slice())][..], wire.as_slice(), el, wire.as_slice()));
        let hops: Vec<_> = parse_forwarded(br#"for=192.0.2.1;ext="a\"b\\c", for="[2001:db8::1]";note="x\"y""#).collect::<Result<_, _>>().unwrap();
        assert_eq!((hops.len(), enc_with(128, |s| hops[0].encode(s)).as_slice(), enc_with(128, |s| hops[1].encode(s)).as_slice()), (2, br#"for=192.0.2.1;ext="a\"b\\c""#.as_slice(), br#"for="[2001:db8::1]";note="x\"y""#.as_slice()));
        let mut built = ForwardedElement::empty(); built.for_node = Some(Node { id: NodeId::Ipv4(b"192.0.2.1"), port: None });
        built.push_extension(b"ext", br#"a"b\c"#).unwrap(); let bw = enc_with(128, |s| built.encode(s));
        assert_eq!((bw.as_slice(), enc_with(128, |s| ForwardedElement::parse(&bw).unwrap().encode(s)).as_slice(), enc_with(32, |s| fwd_unescape_quoted(br#"a\"b\\c"#, s)).as_slice()), (br#"for=192.0.2.1;ext="a\"b\\c""#.as_slice(), bw.as_slice(), br#"a"b\c"#.as_slice()));
        for bad in [br#"a"b"#.as_slice(), br#"a\"#, b"a\x00b", b"a\x80b"] { assert_eq!(fwd_unescape_quoted(bad, &mut SliceSink::new(&mut [0u8; 32])), Err(ForwardedError::InvalidSyntax)); }
    }
    #[test] fn auth_quoted_challenge_round_trip_no_double_escape() {
        let chs: Vec<_> = parse_challenges(br#"Basic realm="a\"b\\c", Digest realm="x\"y\\z", qop=auth"#).collect::<Result<_, _>>().unwrap();
        let (c0, c1) = (enc_with(128, |s| chs[0].encode(s)), enc_with(128, |s| chs[1].encode(s)));
        assert_eq!((chs.len(), c0.as_slice(), c1.as_slice(), enc_with(128, |s| parse_challenges(&c0).next().unwrap().unwrap().encode(s)).as_slice()), (2, br#"Basic realm="a\"b\\c""#.as_slice(), br#"Digest realm="x\"y\\z", qop=auth"#.as_slice(), c0.as_slice()));
        let (AuthPayload::Params(mut iter), AuthPayload::Params(diter)) = (chs[0].payload, chs[1].payload) else { panic!("expected params") };
        let (p0, dparams) = (iter.next().unwrap().unwrap(), diter.collect::<Result<Vec<AuthParam<'_>>, _>>().unwrap());
        assert_eq!((p0.value, enc_with(32, |s| p0.unescape_value(s)).as_slice(), enc_with(32, |s| auth_unescape_quoted(p0.value, s)).as_slice(), enc_with(128, |s| encode_challenge_params(AuthScheme::Digest, &dparams, s)), enc_with(64, |s| encode_challenge(AuthScheme::Basic, &[(b"realm", br#"a"b\c"#)], s)).as_slice()), (br#"a\"b\\c"#.as_slice(), br#"a"b\c"#.as_slice(), br#"a"b\c"#.as_slice(), c1, br#"Basic realm="a\"b\\c""#.as_slice()));
        let mut buf = [0u8; 32]; let mut sink = SliceSink::new(&mut buf);
        for &(raw, err) in &[(br#"a\"#.as_slice(), AuthError::InvalidParam), (br#"a"b"#, AuthError::InvalidParam), (b"a\x00b", AuthError::InvalidControlByte)] { assert_eq!(auth_unescape_quoted(raw, &mut sink), Err(err)); }
    }
    #[test] fn cors_rejects_wildcard_in_method_lists() {
        assert_eq!((parse_allow_methods(b"*"), parse_allow_methods(b" * "), enc_with(16, |s| encode_allow_methods(&[CorsMethod::Other(b"*")], s)).as_slice()), (Ok(CorsMethods::Any), Ok(CorsMethods::Any), b"*".as_slice()));
        for bad in [b"GET, *".as_slice(), b"*, GET", b"*, *", b"GET, *, POST", b"*, ", b", *"] { assert_eq!(parse_allow_methods(bad), Err(CorsError::InvalidMethod)); }
        for bad in [[CorsMethod::Get, CorsMethod::Other(b"*")].as_slice(), &[CorsMethod::Other(b"*"), CorsMethod::Get], &[CorsMethod::Other(b"*"), CorsMethod::Other(b"*")]] { let mut buf = [0u8; 32]; let mut sink = SliceSink::new(&mut buf); assert_eq!((encode_allow_methods(bad, &mut sink), sink.is_empty()), (Err(CorsError::InvalidMethod), true)); }
    }
    #[test] fn auth_challenge_iter_requires_sp_not_htab_after_scheme() {
        for bad in [b"Basic\trealm=\"x\"".as_slice(), b"Bearer\tabc=", b"Basic \trealm=\"x\"", b"Basic\t realm=\"x\"", b"Digest\trealm=\"a\", qop=auth"] { assert_eq!(parse_challenges(bad).collect::<Result<Vec<_>, _>>(), Err(AuthError::InvalidSyntax)); }
        let (multi_sp, empty_ows): (Vec<_>, Vec<_>) = (parse_challenges(b"Basic   realm=\"x\", Bearer  abc=").collect::<Result<_, _>>().unwrap(), parse_challenges(b"Basic\t, Bearer realm=\"ok\"").collect::<Result<_, _>>().unwrap());
        assert_eq!((multi_sp.len(), multi_sp[0].scheme, multi_sp[1].scheme, multi_sp[1].payload, empty_ows.len(), empty_ows[0].payload, empty_ows[1].scheme), (2, AuthScheme::Basic, AuthScheme::Bearer, AuthPayload::Token68(b"abc="), 2, AuthPayload::Empty, AuthScheme::Bearer));
    }
    #[test] fn binary_http_write_http1_validates_content_length_syntax_and_duplicates() {
        let pack = |pairs: &[(&[u8], &[u8])]| -> (Vec<u8>, Vec<Header>, Span, Span, Span) {
            let (mut buf, mut hdrs) = (Vec::new(), Vec::with_capacity(pairs.len()));
            for &(n, v) in pairs { let no = buf.len() as u32; buf.extend_from_slice(n); let vo = buf.len() as u32; buf.extend_from_slice(v); hdrs.push(Header { name: Span { off: no, len: n.len() as u32 }, value: Span { off: vo, len: v.len() as u32 } }); }
            let mut ps = |b: &[u8]| { let off = buf.len() as u32; buf.extend_from_slice(b); Span { off, len: b.len() as u32 } };
            let (m, a, p) = (ps(b"POST"), ps(b"example.com"), ps(b"/upload")); (buf, hdrs, m, a, p)
        };
        let (buf, reg, m, a, p) = pack(&[(b"content-length", b"42")]);
        let mut out = [0u8; 256]; let mut sink = SliceSink::new(&mut out);
        write_http1_request(m, Some(a), Some(p), None, &reg, &buf, &mut sink).unwrap(); assert_eq!(sink.as_slice(), b"POST /upload HTTP/1.1\r\nhost: example.com\r\ncontent-length: 42\r\n\r\n");
        for bad_cl in [b"".as_slice(), b"abc", b"-1", b"+5", b"5, 5", b"12a", b"99999999999999999999999"] {
            let (buf, reg, m, a, p) = pack(&[(b"content-length", bad_cl)]); let (mut o1, mut o2) = ([0u8; 256], [0u8; 256]); let (mut s1, mut s2) = (SliceSink::new(&mut o1), SliceSink::new(&mut o2));
            assert_eq!((write_http1_request(m, Some(a), Some(p), None, &reg, &buf, &mut s1), s1.is_empty(), write_http1_response(200, &reg, &buf, &mut s2), s2.is_empty()), (Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedContentLength)), true, Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedContentLength)), true));
        }
        for dup in [(b"5".as_slice(), b"10".as_slice()), (b"5", b"5")] {
            let (buf, reg, m, a, p) = pack(&[(b"content-length", dup.0), (b"content-length", dup.1)]); let (mut o1, mut o2) = ([0u8; 256], [0u8; 256]); let (mut s1, mut s2) = (SliceSink::new(&mut o1), SliceSink::new(&mut o2));
            assert_eq!((write_http1_request(m, Some(a), Some(p), None, &reg, &buf, &mut s1), s1.is_empty(), write_http1_response(200, &reg, &buf, &mut s2), s2.is_empty()), (Err(BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength)), true, Err(BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength)), true));
        }
        let (buf, reg, _, _, _) = pack(&[(b"content-length", b"0")]); let mut rout = [0u8; 128]; let mut rsink = SliceSink::new(&mut rout);
        assert_eq!((write_http1_response(204, &reg, &buf, &mut rsink), rsink.is_empty()), (Err(BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody)), true));
    }
    #[test] fn content_disposition_rfc6266_and_rfc8187() {
        use marbhttp_header_secure::content_disposition::{parse_content_disposition, ContentDisposition, DispositionError, DispositionType, ExtValue};
        let cd = parse_content_disposition(b"attachment; filename=\"a \\\"quoted\\\" \\\\file.txt\"; filename*=UTF-8'en'hello%20%E2%82%AC%F0%9F%9A%80.txt").unwrap();
        assert_eq!((cd.kind, cd.filename_quoted, cd.filename), (DispositionType::Attachment, true, Some(b"a \\\"quoted\\\" \\\\file.txt".as_slice())));
        let mut unesc_buf = [0u8; 64]; let mut unesc = SliceSink::new(&mut unesc_buf);
        assert_eq!((cd.unescape_filename(&mut unesc).unwrap().unwrap(), unesc.as_slice()), (20, b"a \"quoted\" \\file.txt".as_slice()));
        let ext = cd.filename_ext.unwrap();
        assert_eq!((ext.charset, ext.language), (b"UTF-8".as_slice(), Some(b"en".as_slice())));
        let mut dec_buf = [0u8; 64]; let mut decoded = SliceSink::new(&mut dec_buf);
        ext.decode(&mut decoded).unwrap();
        assert_eq!(decoded.as_slice(), "hello €🚀.txt".as_bytes());
        let fd = parse_content_disposition(b"form-data; name=avatar; filename=pic.png").unwrap();
        assert_eq!((fd.kind, fd.name, fd.filename, fd.filename_quoted), (DispositionType::FormData, Some(b"avatar".as_slice()), Some(b"pic.png".as_slice()), false));
        assert_eq!(parse_content_disposition(b"signal; custom=1").unwrap().kind, DispositionType::Other(b"signal"));
        let mut enc_buf = [0u8; 128]; let mut enc = SliceSink::new(&mut enc_buf);
        fd.encode(&mut enc).unwrap();
        assert_eq!(enc.as_slice(), b"form-data; name=\"avatar\"; filename=\"pic.png\"");
        let reparsed = ContentDisposition::parse(enc.as_slice()).unwrap();
        assert_eq!((reparsed.name, reparsed.filename), (Some(b"avatar".as_slice()), Some(b"pic.png".as_slice())));
        let mut small = [0u8; 10]; let mut sink = SliceSink::new(&mut small); sink.try_extend_from_slice(b"PRE:").unwrap();
        assert_eq!((fd.encode(&mut sink), sink.as_slice()), (Err(DispositionError::BufferTooSmall), b"PRE:".as_slice()));
        assert_eq!((parse_content_disposition(b""), parse_content_disposition(b"attachment; filename=a; filename=b"), parse_content_disposition(b"attachment; filename*=\"UTF-8''a\""), parse_content_disposition(b"attachment; filename*=UTF-8''%GG")), (Err(DispositionError::Empty), Err(DispositionError::DuplicateParameter), Err(DispositionError::InvalidExtValue), Err(DispositionError::InvalidPercentEncoding)));
        let bad_utf8 = parse_content_disposition(b"attachment; filename*=UTF-8''%C0%AF").unwrap();
        let mut sink_arr = [0u8; 64]; let mut sink_buf = SliceSink::new(&mut sink_arr);
        assert_eq!((bad_utf8.filename_ext.unwrap().decode(&mut sink_buf), sink_buf.as_slice().is_empty()), (Err(DispositionError::InvalidUtf8), true));
        assert_eq!(parse_content_disposition(b"attachment; filename*=UTF-8''a%0Db"), Err(DispositionError::ControlChar));
        let raw_ctl_ext = ExtValue { charset: b"UTF-8", language: None, value: b"a%0Db" };
        assert_eq!((raw_ctl_ext.decode(&mut sink_buf), sink_buf.as_slice().is_empty()), (Err(DispositionError::ControlChar), true));
    }
    #[test] fn forwarded_and_verify_http1_and_sfv_many_params() {
        use marbhttp_header_secure::{binary_http::verify_http1_request_head, sfv::ParamEntry, SecureConfig};
        let elems: Vec<_> = parse_forwarded(b"for=192.0.2.60;proto=https;by=\"_gazonk\";ext=\"quoted\\\"val\";host=example.com").collect::<Result<_, _>>().unwrap();
        assert_eq!((elems.len(), elems[0].for_node.unwrap().id), (1, NodeId::Ipv4(b"192.0.2.60")));
        let req = b"GET /items?a=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: marbhttp/1.0\r\nAccept: */*\r\n\r\n";
        let outcome = verify_http1_request_head(req, &SecureConfig::default()).unwrap();
        assert_eq!((outcome.consumed, outcome.header_count), (req.len(), 3));
        let mut owned_keys: Vec<String> = (0..40).map(|i| format!("k{i:02}")).collect(); owned_keys.push("k05".to_string());
        let params: Vec<ParamEntry<'_>> = owned_keys.iter().enumerate().map(|(i, k)| (k.as_bytes(), BareItem::Integer(i as i64))).collect();
        let mut out_buf = [0u8; 512]; let mut out = SliceSink::new(&mut out_buf);
        encode_item(BareItem::Token(b"tok"), &params, &mut out).unwrap();
        let s = core::str::from_utf8(out.as_slice()).unwrap();
        assert!(s.contains(";k05=40") && !s.contains(";k05=5;"));
    }
    #[test] fn wave24a_content_disposition_ctl_lang_and_raw_helpers() {
        use marbhttp_header_secure::content_disposition::{_parse_disposition_raw, _parse_ext_value, ContentDisposition, DispositionError};
        assert_eq!(ContentDisposition::parse(b"attachment; filename*=UTF-8''a%20b\x01"), Err(DispositionError::ControlChar));
        assert_eq!(ContentDisposition::parse(b"attachment; filename*=UTF-8'-en'a"), Err(DispositionError::InvalidExtValue));
        assert_eq!(ContentDisposition::parse(b"attachment; filename*=UTF-8'en-'a"), Err(DispositionError::InvalidExtValue));
        assert!(ContentDisposition::parse(b"attachment; filename*=UTF-8'en-US'a%20b.txt").is_ok());
        let ext = _parse_ext_value(b"UTF-8'en'hello%20world").unwrap();
        assert_eq!((ext.charset, ext.language, ext.value), (b"UTF-8".as_slice(), Some(b"en".as_slice()), b"hello%20world".as_slice()));
        let (kind, name, filename, quoted, filename_ext) = _parse_disposition_raw(b"form-data; name=\"File\"; filename=\"A.txt\"; filename*=UTF-8''B.txt").unwrap();
        assert_eq!((kind, name, filename, quoted, filename_ext), (b"form-data".as_slice(), Some(b"File".as_slice()), Some(b"A.txt".as_slice()), true, Some(b"UTF-8''B.txt".as_slice())));
    }
    #[test] fn wave24a_priority_merge_transactional() {
        use marbhttp_header_secure::ExtensiblePriority;
        let mut p = ExtensiblePriority::parse(b"u=1, i").unwrap();
        assert_eq!(p.merge(b"u=5"), Some(()));
        assert_eq!((p.urgency, p.incremental), (5, true));
        assert_eq!(p.merge(b"u=2, bad=\"unterminated"), None);
        assert_eq!((p.urgency, p.incremental), (5, true));
    }
    #[test] fn wave24a_binary_http_outbound_options_star_and_multi_cookie_rollback() {
        use marbhttp_header_secure::{binary_http::{validate_outbound_request, validate_outbound_response, validate_outbound_trailers, validate_request_ex, ValidationProvenance}, SecureConfig};
        let cfg = SecureConfig::default();
        assert_eq!(validate_outbound_request(b"GET", Some(b"https"), Some(b"example.com"), Some(b"/ok"), [(b"accept".as_slice(), b"*/*".as_slice())], &cfg), Ok(None));
        assert_eq!(validate_outbound_request(b"GET", Some(b"https"), Some(b"example.com"), Some(b"/ok"), [(b"connection".as_slice(), b"keep-alive".as_slice())], &cfg), Err(BinaryHttpError::ForbiddenHeader));
        assert_eq!(validate_outbound_response(200, [(b"content-length".as_slice(), b"42".as_slice())], &cfg), Ok(Some(42)));
        assert_eq!(validate_outbound_response(204, [(b"content-length".as_slice(), b"0".as_slice())], &cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody)));
        assert_eq!(validate_outbound_trailers([(b"x-checksum".as_slice(), b"abc".as_slice())], &cfg), Ok(()));
        assert_eq!(validate_outbound_trailers([(b"content-length".as_slice(), b"5".as_slice())], &cfg), Err(BinaryHttpError::ForbiddenHeader));
        let mut buf = Vec::new();
        let mut push_hdr = |k: &[u8], v: &[u8]| { let no = buf.len() as u32; buf.extend_from_slice(k); let vo = buf.len() as u32; buf.extend_from_slice(v); Header { name: Span { off: no, len: k.len() as u32 }, value: Span { off: vo, len: v.len() as u32 } } };
        let hs = [push_hdr(b":method", b"OPTIONS"), push_hdr(b":scheme", b"https"), push_hdr(b":path", b"*")];
        let req_host_cfg = SecureConfig::new().with_require_authority_or_host(true);
        assert_eq!(validate_request_ex::<false, true, false>(&hs, &buf, ValidationProvenance::default(), &req_host_cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::MissingHost)));
        assert!(validate_request_ex::<false, true, true>(&hs, &buf, ValidationProvenance::default(), &req_host_cfg).is_ok());
        let mut hbuf = Vec::new();
        let mut add = |s: &[u8]| { let off = hbuf.len() as u32; hbuf.extend_from_slice(s); Span { off, len: s.len() as u32 } };
        let (m, a, p) = (add(b"GET"), add(b"example.com"), add(b"/"));
        let reg = [Header { name: add(b"cookie"), value: add(b"a=1") }, Header { name: add(b"x-id"), value: add(b"9") }, Header { name: add(b"cookie"), value: add(b"b=2") }];
        let mut out = [0u8; 128]; let mut sink = SliceSink::new(&mut out);
        write_http1_request(m, Some(a), Some(p), None, &reg, &hbuf, &mut sink).unwrap();
        assert_eq!(sink.as_slice(), b"GET / HTTP/1.1\r\nhost: example.com\r\nx-id: 9\r\ncookie: a=1; b=2\r\n\r\n");
        let mut tiny = [0u8; 12]; let mut tsink = SliceSink::new(&mut tiny);
        assert_eq!((write_http1_request(m, Some(a), Some(p), None, &reg, &hbuf, &mut tsink), tsink.as_slice().is_empty()), (Err(BinaryHttpError::BufferTooSmall), true));
    }
    #[test] fn content_disposition_raw_and_ext_reject_percent_decoded_ctls() {
        use marbhttp_header_secure::content_disposition::{_parse_disposition_raw, _parse_ext_value, parse_content_disposition, DispositionError};
        for bad_ext in [b"UTF-8''a%00b.txt".as_slice(), b"UTF-8''a%0Db.txt", b"UTF-8''a%0db.txt", b"UTF-8''a%0Ab.txt", b"UTF-8''a%0ab.txt", b"UTF-8''a%01b.txt", b"UTF-8''a%1Fb.txt", b"UTF-8''a%7Fb.txt"] {
            assert_eq!(_parse_ext_value(bad_ext), Err(DispositionError::ControlChar));
            let mut hdr = Vec::from(b"attachment; filename*=".as_slice()); hdr.extend_from_slice(bad_ext);
            assert_eq!((_parse_disposition_raw(&hdr), parse_content_disposition(&hdr)), (Err(DispositionError::ControlChar), Err(DispositionError::ControlChar)));
        }
    }
    #[test] fn sfv_keyed_hash_linear_scaling_on_fnv1a_collisions() {
        use marbhttp_header_secure::sfv::ParamEntry;
        let fnv1a_folded = |k: &[u8]| -> usize { let mut h = 0xcbf2_9ce4_8422_2325u64; for &b in k { h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3); } (h ^ (h >> 32)) as usize };
        let (mut keys, mut n) = (Vec::with_capacity(256), 0u64);
        while keys.len() < 256 { let candidate = format!("k{n:x}"); if (fnv1a_folded(candidate.as_bytes()) & 511) == 0 { keys.push(candidate); } n += 1; }
        let mut params: Vec<ParamEntry<'_>> = keys.iter().enumerate().map(|(i, k)| (k.as_bytes(), BareItem::Integer(i as i64))).collect();
        params.push((keys[10].as_bytes(), BareItem::Integer(999_999)));
        let mut out_arr = vec![0u8; 8192]; let mut sink = SliceSink::new(&mut out_arr);
        encode_item(BareItem::Token(b"tok"), &params, &mut sink).unwrap();
        let encoded = core::str::from_utf8(sink.as_slice()).unwrap();
        assert!(encoded.contains(&format!(";{}=999999", keys[10])) && !encoded.contains(&format!(";{}=10;", keys[10])) && encoded.bytes().filter(|&b| b == b';').count() == 256);
    }
    #[cfg(feature = "alloc")] #[test] fn sfv_swar_rejects_htab() {
        for bad in [b"\t42".as_slice(), b"42\t", b"\"\t\"", b"1;\tk=1", b"1;k=\t1", b"1;k=1\t"] { assert!(parse_item(bad).is_err(), "sfv_item={bad:?}"); }
        for bad in [b"\t1, 2".as_slice(), b"1, 2\t", b"(1\t2)", b"(\t1)", b"(1\t)"] { assert!(parse_list(bad).any(|r| r.is_err()), "sfv_list={bad:?}"); }
        for bad in [b"\t".as_slice(), b"\tu=1", b"u=1\t", b"a=(1\t2)", b"u=1;\ti"] { assert!(parse_dict(bad).any(|r| r.is_err()), "sfv_dict={bad:?}"); }
        assert_eq!(encode_item(BareItem::String(b"a\tb"), &[], &mut Vec::new()), Err(SfvError::InvalidValue));
    }
    #[cfg(feature = "alloc")] #[test] fn sfv_swar_simd_boundaries_and_round_trip() {
        use marbhttp_header_secure::sfv::{encode_dict, encode_list};
        let raw_bytes: Vec<u8> = (0..48u8).collect(); const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for n in 0..=48 {
            let mut b64 = Vec::new();
            for chunk in raw_bytes[..n].chunks(3) {
                let (b0, b1, b2) = (chunk[0] as usize, *chunk.get(1).unwrap_or(&0) as usize, *chunk.get(2).unwrap_or(&0) as usize);
                b64.extend_from_slice(&[B64[b0 >> 2], B64[((b0 & 3) << 4) | (b1 >> 4)], if chunk.len() > 1 { B64[((b1 & 0x0f) << 2) | (b2 >> 6)] } else { b'=' }, if chunk.len() > 2 { B64[b2 & 0x3f] } else { b'=' }]);
            }
            let wire = [b":".as_slice(), &b64, b":"].concat(); assert_eq!(parse_item(&wire).unwrap().bare, BareItem::ByteSequence(&b64));
            for pos in 0..b64.iter().take_while(|&&c| c != b'=').count() { let mut bad = wire.clone(); bad[1 + pos] = b'!'; assert!(parse_item(&bad).is_err(), "n={n} pos={pos}"); }
        }
        assert!(parse_item(b":AB==:").is_err() && parse_item(b":AAB=:").is_err() && parse_item(b":AA=A:").is_err());
        for esc_pos in [0usize, 1, 7, 8, 9, 15, 16, 17, 31, 32] {
            let mut plain = vec![b'a'; esc_pos]; plain.push(b'"'); plain.extend_from_slice(b"mid\\tail_0123456789abcdef");
            let (mut encoded, mut unescaped, mut raw_enc) = (Vec::new(), Vec::new(), Vec::new());
            encode_item(BareItem::String(&plain), &[], &mut encoded).unwrap();
            let BareItem::String(raw) = parse_item(&encoded).unwrap().bare else { panic!("expected string") };
            unescape_string(raw, &mut unescaped).unwrap(); encode_item(BareItem::RawString(raw), &[], &mut raw_enc).unwrap();
            assert_eq!((unescaped, raw_enc), (plain, encoded));
        }
        let (mut dict_wire, mut list_wire) = (Vec::new(), Vec::new());
        encode_dict(&[(b"long_key_0123456789-._*", BareItem::Token(b"tok/0123456789:abcdef-xyz"), &[(b"p_0123456789", BareItem::Integer(42))]), (b"b64_key", BareItem::ByteSequence(b"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5+w=="), &[]), (b"disp", BareItem::DisplayString(b"hello%20%c3%a9"), &[])], &mut dict_wire).unwrap();
        let entries: Vec<_> = parse_dict(&dict_wire).map(Result::unwrap).collect();
        encode_list(&[(BareItem::String(b"alpha\"beta\\gamma_0123456789"), &[]), (BareItem::Boolean(true), &[])], &mut list_wire).unwrap();
        assert!(entries.len() == 3 && entries[0].0 == b"long_key_0123456789-._*" && matches!(entries[1].1, ListMember::Item(it) if it.bare == BareItem::ByteSequence(b"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5+w==")) && parse_list(&list_wire).map(Result::unwrap).count() == 2);
    }
    #[cfg(feature = "alloc")] #[test] fn binary_http_write_http1_swar_and_multi_cookie_round_trip() {
        use marbhttp_header_secure::{binary_http::verify_http1_request_head, SecureConfig};
        let sp = |buf: &mut Vec<u8>, s: &[u8]| { let off = buf.len() as u32; buf.extend_from_slice(s); Span { off, len: s.len() as u32 } };
        let mut buf = Vec::new();
        let (m, auth, path, host_val) = (sp(&mut buf, b"POST"), sp(&mut buf, b"api.example.com:443"), sp(&mut buf, b"/v1/orders?limit=25"), sp(&mut buf, b"API.EXAMPLE.COM:443"));
        let hdrs = vec![Header { name: sp(&mut buf, b"host"), value: host_val }, Header { name: sp(&mut buf, b"cookie"), value: sp(&mut buf, b"sid=abc123") }, Header { name: sp(&mut buf, b"content-type"), value: sp(&mut buf, b"application/json") }, Header { name: sp(&mut buf, b"cookie"), value: sp(&mut buf, b"theme=dark") }, Header { name: sp(&mut buf, b"cookie"), value: sp(&mut buf, b"lang=en-US") }, Header { name: sp(&mut buf, b"te"), value: sp(&mut buf, b"trailers") }];
        let (mut wire_vec, mut raw_slice, cfg) = (Vec::new(), [0u8; 512], SecureConfig::default());
        write_http1_request(m, Some(auth), Some(path), Some(host_val), &hdrs, &buf, &mut wire_vec).unwrap();
        let mut slice_sink = SliceSink::new(&mut raw_slice); write_http1_request(m, Some(auth), Some(path), Some(host_val), &hdrs, &buf, &mut slice_sink).unwrap();
        assert!(wire_vec.as_slice() == slice_sink.into_written() && wire_vec.windows(b"cookie: sid=abc123; theme=dark; lang=en-US\r\n".len()).any(|w| w == b"cookie: sid=abc123; theme=dark; lang=en-US\r\n") && verify_http1_request_head(&wire_vec, &cfg).is_ok());
        let (mut lbuf, big_val, mut big_wire) = (Vec::new(), vec![b'x'; 300], Vec::new());
        let (lm, lauth, lpath) = (sp(&mut lbuf, b"GET"), sp(&mut lbuf, b"example.com"), sp(&mut lbuf, b"/big"));
        let lhdrs = vec![Header { name: sp(&mut lbuf, b"cookie"), value: sp(&mut lbuf, &big_val) }, Header { name: sp(&mut lbuf, b"cookie"), value: sp(&mut lbuf, &big_val) }];
        write_http1_request(lm, Some(lauth), Some(lpath), None, &lhdrs, &lbuf, &mut big_wire).unwrap(); assert!(verify_http1_request_head(&big_wire, &cfg).is_ok());
        for forbidden in [b"connection".as_slice(), b"upgrade", b"keep-alive", b"proxy-connection", b"transfer-encoding"] { let mut fbuf = Vec::new(); let (fm, fa, fp) = (sp(&mut fbuf, b"GET"), sp(&mut fbuf, b"example.com"), sp(&mut fbuf, b"/")); let fh = [Header { name: sp(&mut fbuf, forbidden), value: sp(&mut fbuf, b"close") }]; assert_eq!(write_http1_request(fm, Some(fa), Some(fp), None, &fh, &fbuf, &mut Vec::new()), Err(BinaryHttpError::ForbiddenHeader)); }
        let mut mbuf = Vec::new(); let (mm, ma, mp, mh_val) = (sp(&mut mbuf, b"GET"), sp(&mut mbuf, b"a.example.com"), sp(&mut mbuf, b"/"), sp(&mut mbuf, b"b.example.com"));
        let mhdrs = [Header { name: sp(&mut mbuf, b"host"), value: mh_val }];
        assert_eq!(write_http1_request(mm, Some(ma), Some(mp), Some(mh_val), &mhdrs, &mbuf, &mut Vec::new()), Err(BinaryHttpError::HeaderSecurity(SecureError::HostAuthorityMismatch)));
        let (mut rbuf, mut out) = (Vec::new(), Vec::new()); let cl = [Header { name: sp(&mut rbuf, b"content-length"), value: sp(&mut rbuf, b"10") }];
        assert_eq!(write_http1_response(204, &cl, &rbuf, &mut out), Err(BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody)));
        write_http1_response(200, &cl, &rbuf, &mut out).unwrap(); assert_eq!(out, b"HTTP/1.1 200 \r\ncontent-length: 10\r\n\r\n");
    }
    #[test] fn wave26a1_sfv_1_to_3_param_dedup_swar_display_string_and_quoted_unescape() {
        // 1, 2, 3 params inline dedup fast paths
        assert_eq!(enc_with(64, |s| encode_params(&[(b"a", BareItem::Integer(1))], s)).as_slice(), b";a=1");
        assert_eq!(enc_with(64, |s| encode_params(&[(b"a", BareItem::Integer(1)), (b"a", BareItem::Integer(2))], s)).as_slice(), b";a=2");
        assert_eq!(enc_with(64, |s| encode_params(&[(b"a", BareItem::Integer(1)), (b"b", BareItem::Integer(2)), (b"a", BareItem::Integer(3))], s)).as_slice(), b";a=3;b=2");
        assert_eq!(enc_with(64, |s| encode_params(&[(b"a", BareItem::Integer(1)), (b"b", BareItem::Integer(2)), (b"b", BareItem::Boolean(true))], s)).as_slice(), b";a=1;b");
        assert_eq!(enc_with(64, |s| encode_params(&[(b"a", BareItem::Integer(1)), (b"a", BareItem::Integer(2)), (b"a", BareItem::Integer(3))], s)).as_slice(), b";a=3");
        // Parsed 2-param & 3-param dedup fast path
        let p3 = parse_item(b"tok;a=1;b=2;a=3").unwrap();
        assert_eq!(enc_with(64, |s| p3.encode_parsed(s)).as_slice(), b"tok;a=3;b=2");
        // Long SWAR display string (>= 16B clean and with %xx)
        let long_disp = b"abcdefghijklmno0123456789%20caf%c3%a9_0123456789abcdef";
        let wire = [b"%\"".as_slice(), long_disp, b"\""].concat();
        assert_eq!(enc_with(128, |s| parse_item(&wire).unwrap().encode_parsed(s)).as_slice(), wire.as_slice());
        assert_eq!(BareItem::DisplayString(b"0123456789abcdef\x01tail").encode(&mut SliceSink::new(&mut [0u8; 64])), Err(SfvError::InvalidValue));
        // SWAR quoted-pair unescaping across 8-byte boundaries
        let long_quoted = br#"0123456789abcdef\"middle-0123456789abcdef\\tail-0123456789"#;
        assert_eq!(enc_with(128, |s| auth_unescape_quoted(long_quoted, s)).as_slice(), b"0123456789abcdef\"middle-0123456789abcdef\\tail-0123456789");
        assert_eq!(enc_with(128, |s| fwd_unescape_quoted(long_quoted, s)).as_slice(), b"0123456789abcdef\"middle-0123456789abcdef\\tail-0123456789");
    }
}
