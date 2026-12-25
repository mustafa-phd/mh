//! Regression guards for parser-to-encoder double-escape prevention (SFV, Forwarded, Auth)
//! and RFC 9651 Structured Field Values compliance.

use marbhttp_header_secure::auth::{encode_challenge, encode_challenge_params, parse_challenges, unescape_quoted as auth_unescape_quoted, AuthError, AuthParam, AuthPayload, AuthScheme};
use marbhttp_header_secure::binary_http::{write_http1_request, write_http1_response, BinaryHttpError};
use marbhttp_header_secure::cors::{encode_allow_methods, parse_allow_methods, CorsError, CorsMethod, CorsMethods};
use marbhttp_header_secure::forwarded::{parse_forwarded, unescape_quoted as fwd_unescape_quoted, ForwardedElement, ForwardedError, Node, NodeId};
use marbhttp_header_secure::sfv::{encode_dict_members, encode_item, encode_list_members, encode_params, parse_dict, parse_item, parse_list, unescape_string, BareItem, ListMember, MemberEntry, SfvError};
use marbhttp_header_secure::{ByteSink, Header, SecureError, SliceSink, Span};

fn enc_with<E: core::fmt::Debug>(cap: usize, f: impl FnOnce(&mut SliceSink<'_>) -> Result<usize, E>) -> Vec<u8> {
    let mut buf = vec![0u8; cap];
    let mut sink = SliceSink::new(&mut buf);
    let n = f(&mut sink).expect("encode should succeed");
    assert_eq!(n, sink.len());
    sink.as_slice().to_vec()
}

#[test]
fn sfv_quoted_string_round_trip_no_double_escape() {
    let wire = br#""a\"b\\c""#;
    let item = parse_item(wire).expect("parse item");
    assert_eq!(item.bare, BareItem::String(br#"a\"b\\c"#));

    // Unescaping yields the logical string.
    let unescaped = enc_with(32, |s| unescape_string(br#"a\"b\\c"#, s));
    assert_eq!(unescaped, br#"a"b\c"#);

    // Re-encoding a parsed Item via encode_parsed must NOT double-escape.
    let reencoded = enc_with(64, |s| item.encode_parsed(s));
    assert_eq!(reencoded, wire);
    assert_eq!(parse_item(&reencoded).expect("reparse"), item);

    // RawString emits pre-escaped bytes verbatim without double-escaping.
    let raw_enc = enc_with(64, |s| BareItem::RawString(br#"a\"b\\c"#).encode(s));
    assert_eq!(raw_enc, wire);

    // RawString rejects invalid wire escapes, unescaped quotes, and CTLs.
    for bad in [br#"a"b"#.as_slice(), br#"a\"#, br#"a\xb"#, b"a\x00b", b"a\tb"] {
        let mut buf = [0u8; 32];
        let mut sink = SliceSink::new(&mut buf);
        assert_eq!(BareItem::RawString(bad).encode(&mut sink), Err(SfvError::InvalidValue), "bad={bad:?}");
        assert!(sink.is_empty());
    }

    // Item with escaped string bare item AND escaped string parameters + duplicate key overwrite + ?1 omission.
    let complex = br#""a\"b\\c"; k="x\"y\\z"; flag=?1; k="p\"q\\r""#;
    let parsed = parse_item(complex).expect("parse complex");
    let canon = enc_with(128, |s| parsed.encode_parsed(s));
    assert_eq!(canon, br#""a\"b\\c";k="p\"q\\r";flag"#);
    let reparsed = parse_item(&canon).expect("reparse canonical");
    assert_eq!(enc_with(128, |s| reparsed.encode_parsed(s)), canon);
    assert_eq!(reparsed.params.get(b"k"), Some(BareItem::String(br#"p\"q\\r"#)));
    assert_eq!(reparsed.params.get(b"flag"), Some(BareItem::Boolean(true)));

    // InnerList and ListMember parsed round-trip without double-escaping.
    let list_wire = br#"("a\"b\\c";p="1\\2" "d\"e");il="z\"w", "solo\"\\x";b=?1"#;
    let members: Vec<_> = parse_list(list_wire).collect::<Result<_, _>>().expect("parse list");
    assert_eq!(members.len(), 2);
    let m0 = enc_with(128, |s| members[0].encode(s));
    let m1 = enc_with(128, |s| members[1].encode(s));
    assert_eq!(m0, br#"("a\"b\\c";p="1\\2" "d\"e");il="z\"w""#);
    assert_eq!(m1, br#""solo\"\\x";b"#);
    let combined = format!("{}, {}", String::from_utf8(m0).unwrap(), String::from_utf8(m1).unwrap());
    let reparsed_members: Vec<_> = parse_list(combined.as_bytes()).collect::<Result<_, _>>().expect("reparse list");
    assert_eq!(reparsed_members.len(), 2);
    assert_eq!(enc_with(128, |s| reparsed_members[0].encode(s)), br#"("a\"b\\c";p="1\\2" "d\"e");il="z\"w""#);
    assert_eq!(enc_with(128, |s| reparsed_members[1].encode(s)), br#""solo\"\\x";b"#);
}

#[test]
fn sfv_strict_base64_and_display_string_validation() {
    // Valid Base64 byte sequences.
    for valid in [b"".as_slice(), b"AQ==", b"AQI=", b"AQID", b"+/8="] {
        let wire = [b":".as_slice(), valid, b":"].concat();
        let it = parse_item(&wire).expect("valid base64 should parse");
        assert_eq!(it.bare, BareItem::ByteSequence(valid));
        assert_eq!(enc_with(64, |s| it.encode_parsed(s)), wire);
    }

    // Invalid Base64 byte sequences (bad len, invalid chars, middle '=', bad pad placement, non-zero pad bits, whitespace).
    for bad in [b"A".as_slice(), b"AB", b"ABC", b"ABCDE", b"AQ!?", b"AQ =", b"A=AA", b"AA=A", b"=AAA", b"===A", b"====", b"AR==", b"AQJ=", b"AP==", b"AQJ="] {
        let wire = [b":".as_slice(), bad, b":"].concat();
        assert_eq!(parse_item(&wire), Err(SfvError::InvalidSyntax), "parse should reject {bad:?}");
        let mut buf = [0u8; 32];
        let mut sink = SliceSink::new(&mut buf);
        assert_eq!(BareItem::ByteSequence(bad).encode(&mut sink), Err(SfvError::InvalidValue), "encode should reject {bad:?}");
        assert!(sink.is_empty());
    }

    // Valid Display Strings (ASCII + valid multi-byte UTF-8 with lowercase hex).
    for valid in [b"".as_slice(), b"hello world", b"caf%c3%a9", b"%e2%82%ac", b"%f0%9f%98%80", b"%22%25"] {
        let wire = [b"%\"".as_slice(), valid, b"\""].concat();
        let it = parse_item(&wire).expect("valid display string should parse");
        assert_eq!(it.bare, BareItem::DisplayString(valid));
        assert_eq!(enc_with(64, |s| it.encode_parsed(s)), wire);
    }

    // Invalid Display Strings (uppercase hex, truncated %, non-hex, overlong UTF-8, surrogates, > U+10FFFF, truncated/stray continuation, CTL).
    for bad in [
        b"%C3%a9".as_slice(),
        b"%c3%A9",
        b"%2F",
        b"%",
        b"%a",
        b"%zz",
        b"%2g",
        b"%c0%af",
        b"%c1%bf",
        b"%e0%80%af",
        b"%f0%80%80%af",
        b"%ed%a0%80",
        b"%ed%bf%bf",
        b"%f4%90%80%80",
        b"%f5%80%80%80",
        b"%c3",
        b"%c3a",
        b"%e2%82",
        b"%f0%9f%98",
        b"%80",
        b"%bf",
        b"a\x00b",
        b"a\tb",
    ] {
        let wire = [b"%\"".as_slice(), bad, b"\""].concat();
        assert_eq!(parse_item(&wire), Err(SfvError::InvalidSyntax), "parse should reject display string {bad:?}");
        let mut buf = [0u8; 64];
        let mut sink = SliceSink::new(&mut buf);
        assert_eq!(BareItem::DisplayString(bad).encode(&mut sink), Err(SfvError::InvalidValue), "encode should reject display string {bad:?}");
        assert!(sink.is_empty());
    }
}

#[test]
fn sfv_canonical_params_and_nested_inner_lists() {
    // Canonical parameter emission: deduplicates overwritten keys, omits =?1, strips spaces.
    let params = enc_with(64, |s| encode_params(&[(b"a", BareItem::Integer(1)), (b"b", BareItem::Boolean(true)), (b"a", BareItem::Boolean(true)), (b"c", BareItem::Boolean(false))], s));
    assert_eq!(params, b";a;b;c=?0");

    let item_enc = enc_with(64, |s| encode_item(BareItem::Token(b"tok"), &[(b"x", BareItem::Integer(1)), (b"x", BareItem::Integer(2)), (b"flag", BareItem::Boolean(true))], s));
    assert_eq!(item_enc, b"tok;x=2;flag");

    // Inner lists inside lists via encode_list_members.
    let inner_items = [(BareItem::Token(b"a"), &[(b"q".as_slice(), BareItem::Decimal(500))][..]), (BareItem::String(br#"x"y"#), &[][..])];
    let list_bytes = enc_with(128, |s| {
        encode_list_members(
            &[MemberEntry::InnerList(&inner_items, &[(b"lvl", BareItem::Integer(1)), (b"ok", BareItem::Boolean(true))]), MemberEntry::Item(BareItem::Integer(42), &[]), MemberEntry::InnerList(&[], &[])],
            s,
        )
    });
    assert_eq!(list_bytes, br#"(a;q=0.5 "x\"y");lvl=1;ok, 42, ()"#);
    let parsed_list: Vec<_> = parse_list(&list_bytes).collect::<Result<_, _>>().expect("parse list members");
    assert_eq!(parsed_list.len(), 3);
    assert!(matches!(parsed_list[0], ListMember::InnerList(_)));
    assert!(matches!(parsed_list[1], ListMember::Item(_)));
    assert!(matches!(parsed_list[2], ListMember::InnerList(_)));

    // Inner lists inside dictionaries via encode_dict_members.
    let dict_bytes = enc_with(128, |s| {
        encode_dict_members(
            &[
                (b"k1", MemberEntry::InnerList(&inner_items, &[(b"p", BareItem::Boolean(true))])),
                (b"flag", MemberEntry::Item(BareItem::Boolean(true), &[(b"v", BareItem::Integer(7))])),
                (b"k2", MemberEntry::Item(BareItem::Token(b"foo"), &[])),
            ],
            s,
        )
    });
    assert_eq!(dict_bytes, br#"k1=(a;q=0.5 "x\"y");p, flag;v=7, k2=foo"#);
    let parsed_dict: Vec<_> = parse_dict(&dict_bytes).collect::<Result<_, _>>().expect("parse dict members");
    assert_eq!(parsed_dict.len(), 3);
    assert_eq!(parsed_dict[0].0, b"k1");
    assert!(matches!(parsed_dict[0].1, ListMember::InnerList(_)));
    assert_eq!(parsed_dict[1].0, b"flag");
    assert_eq!(parsed_dict[2].0, b"k2");
}

#[test]
fn forwarded_quoted_extension_round_trip_no_double_escape() {
    let wire = br#"for=192.0.2.1;proto=https;ext="a\"b\\c""#;
    let el = ForwardedElement::parse(wire).expect("parse forwarded");
    assert_eq!(el.extensions(), &[(b"ext".as_slice(), br#"a\"b\\c"#.as_slice())]);

    // Re-encoding parsed ForwardedElement must NOT double-escape.
    let reencoded = enc_with(128, |s| el.encode(s));
    assert_eq!(reencoded, wire);
    let reparsed = ForwardedElement::parse(&reencoded).expect("reparse forwarded");
    assert_eq!(reparsed, el);
    assert_eq!(enc_with(128, |s| reparsed.encode(s)), wire);

    // Multi-element Forwarded header round-trip.
    let multi = br#"for=192.0.2.1;ext="a\"b\\c", for="[2001:db8::1]";note="x\"y""#;
    let hops: Vec<_> = parse_forwarded(multi).collect::<Result<_, _>>().expect("parse multi");
    assert_eq!(hops.len(), 2);
    assert_eq!(enc_with(128, |s| hops[0].encode(s)), br#"for=192.0.2.1;ext="a\"b\\c""#);
    assert_eq!(enc_with(128, |s| hops[1].encode(s)), br#"for="[2001:db8::1]";note="x\"y""#);

    // Builder path with push_extension escapes unescaped caller input once, then round-trips idempotently.
    let mut built = ForwardedElement::empty();
    built.for_node = Some(Node { id: NodeId::Ipv4(b"192.0.2.1"), port: None });
    built.push_extension(b"ext", br#"a"b\c"#).expect("push extension");
    let built_wire = enc_with(128, |s| built.encode(s));
    assert_eq!(built_wire, br#"for=192.0.2.1;ext="a\"b\\c""#);
    let parsed_built = ForwardedElement::parse(&built_wire).expect("parse built");
    assert_eq!(enc_with(128, |s| parsed_built.encode(s)), built_wire);

    // unescape_quoted yields the logical value and rejects malformed wire strings.
    let logical = enc_with(32, |s| fwd_unescape_quoted(br#"a\"b\\c"#, s));
    assert_eq!(logical, br#"a"b\c"#);
    for bad in [br#"a"b"#.as_slice(), br#"a\"#, b"a\x00b", b"a\x80b"] {
        let mut buf = [0u8; 32];
        let mut sink = SliceSink::new(&mut buf);
        assert_eq!(fwd_unescape_quoted(bad, &mut sink), Err(ForwardedError::InvalidSyntax));
    }
}

#[test]
fn auth_quoted_challenge_round_trip_no_double_escape() {
    let wire = br#"Basic realm="a\"b\\c", Digest realm="x\"y\\z", qop=auth"#;
    let challenges: Vec<_> = parse_challenges(wire).collect::<Result<_, _>>().expect("parse challenges");
    assert_eq!(challenges.len(), 2);

    // Challenge::encode must NOT double-escape parsed quoted params.
    let c0 = enc_with(128, |s| challenges[0].encode(s));
    let c1 = enc_with(128, |s| challenges[1].encode(s));
    assert_eq!(c0, br#"Basic realm="a\"b\\c""#);
    assert_eq!(c1, br#"Digest realm="x\"y\\z", qop=auth"#);

    // Re-parsing yields identical params and is idempotent.
    let re0 = parse_challenges(&c0).next().unwrap().expect("reparse c0");
    assert_eq!(enc_with(128, |s| re0.encode(s)), c0);

    // AuthParam::unescape_value and unescape_quoted yield logical strings.
    let AuthPayload::Params(mut iter) = challenges[0].payload else { panic!("expected params") };
    let p0 = iter.next().unwrap().expect("param 0");
    assert_eq!(p0.value, br#"a\"b\\c"#);
    assert_eq!(enc_with(32, |s| p0.unescape_value(s)), br#"a"b\c"#);
    assert_eq!(enc_with(32, |s| auth_unescape_quoted(p0.value, s)), br#"a"b\c"#);

    // encode_challenge_params round-trips parsed AuthParam slices without double-escaping.
    let AuthPayload::Params(diter) = challenges[1].payload else { panic!("expected digest params") };
    let dparams: Vec<AuthParam<'_>> = diter.collect::<Result<_, _>>().expect("digest params");
    assert_eq!(enc_with(128, |s| encode_challenge_params(AuthScheme::Digest, &dparams, s)), c1);

    // Existing encode_challenge still escapes unescaped caller input once.
    let fresh = enc_with(64, |s| encode_challenge(AuthScheme::Basic, &[(b"realm", br#"a"b\c"#)], s));
    assert_eq!(fresh, br#"Basic realm="a\"b\\c""#);

    // unescape_quoted rejects dangling backslash, unescaped quote, and CTLs.
    let mut buf = [0u8; 32];
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!(auth_unescape_quoted(br#"a\"#, &mut sink), Err(AuthError::InvalidParam));
    assert_eq!(auth_unescape_quoted(br#"a"b"#, &mut sink), Err(AuthError::InvalidParam));
    assert_eq!(auth_unescape_quoted(b"a\x00b", &mut sink), Err(AuthError::InvalidControlByte));
}

#[test]
fn cors_rejects_wildcard_in_method_lists() {
    // Standalone wildcard '*' remains valid.
    assert_eq!(parse_allow_methods(b"*"), Ok(CorsMethods::Any));
    assert_eq!(parse_allow_methods(b" * "), Ok(CorsMethods::Any));
    assert_eq!(enc_with(16, |s| encode_allow_methods(&[CorsMethod::Other(b"*")], s)), b"*");

    // Wildcard '*' inside multi-item lists must be rejected on parse.
    for bad in [b"GET, *".as_slice(), b"*, GET", b"*, *", b"GET, *, POST", b"*, ", b", *"] {
        assert_eq!(parse_allow_methods(bad), Err(CorsError::InvalidMethod), "parse should reject {bad:?}");
    }

    // Wildcard '*' inside multi-item lists must be rejected transactionally on encode.
    for bad in [[CorsMethod::Get, CorsMethod::Other(b"*")].as_slice(), [CorsMethod::Other(b"*"), CorsMethod::Get].as_slice(), [CorsMethod::Other(b"*"), CorsMethod::Other(b"*")].as_slice()] {
        let mut buf = [0u8; 32];
        let mut sink = SliceSink::new(&mut buf);
        assert_eq!(encode_allow_methods(bad, &mut sink), Err(CorsError::InvalidMethod));
        assert!(sink.is_empty());
    }
}

#[test]
fn auth_challenge_iter_requires_sp_not_htab_after_scheme() {
    // RFC 9110 §11.1 requires 1*SP between auth-scheme and params/token68; HTAB must be rejected.
    for bad in [b"Basic\trealm=\"x\"".as_slice(), b"Bearer\tabc=", b"Basic \trealm=\"x\"", b"Basic\t realm=\"x\"", b"Digest\trealm=\"a\", qop=auth"] {
        let res: Result<Vec<_>, _> = parse_challenges(bad).collect();
        assert_eq!(res, Err(AuthError::InvalidSyntax), "ChallengeIter should reject {bad:?}");
    }

    // Multiple SP between scheme and params/token68 remain valid per 1*SP.
    let multi_sp: Vec<_> = parse_challenges(b"Basic   realm=\"x\", Bearer  abc=").collect::<Result<_, _>>().expect("1*SP should parse");
    assert_eq!(multi_sp.len(), 2);
    assert_eq!(multi_sp[0].scheme, AuthScheme::Basic);
    assert_eq!(multi_sp[1].scheme, AuthScheme::Bearer);
    assert_eq!(multi_sp[1].payload, AuthPayload::Token68(b"abc="));

    // OWS (including HTAB) before a comma on an empty challenge remains valid.
    let empty_ows: Vec<_> = parse_challenges(b"Basic\t, Bearer realm=\"ok\"").collect::<Result<_, _>>().expect("OWS before comma should parse");
    assert_eq!(empty_ows.len(), 2);
    assert_eq!(empty_ows[0].payload, AuthPayload::Empty);
    assert_eq!(empty_ows[1].scheme, AuthScheme::Bearer);
}

#[test]
fn binary_http_write_http1_validates_content_length_syntax_and_duplicates() {
    fn pack_headers(pairs: &[(&[u8], &[u8])]) -> (Vec<u8>, Vec<Header>) {
        let (mut buf, mut hdrs) = (Vec::new(), Vec::with_capacity(pairs.len()));
        for &(n, v) in pairs {
            let no = buf.len() as u32;
            buf.extend_from_slice(n);
            let vo = buf.len() as u32;
            buf.extend_from_slice(v);
            hdrs.push(Header { name: Span { off: no, len: n.len() as u32 }, value: Span { off: vo, len: v.len() as u32 } });
        }
        (buf, hdrs)
    }

    let push_span = |buf: &mut Vec<u8>, bytes: &[u8]| -> Span {
        let off = buf.len() as u32;
        buf.extend_from_slice(bytes);
        Span { off, len: bytes.len() as u32 }
    };

    // Valid single numeric Content-Length succeeds.
    {
        let (mut buf, reg) = pack_headers(&[(b"content-length", b"42")]);
        let (m, a, p) = (push_span(&mut buf, b"POST"), push_span(&mut buf, b"example.com"), push_span(&mut buf, b"/upload"));
        let mut out = [0u8; 256];
        let mut sink = SliceSink::new(&mut out);
        write_http1_request(m, Some(a), Some(p), None, &reg, &buf, &mut sink).expect("valid CL should encode");
        assert_eq!(sink.as_slice(), b"POST /upload HTTP/1.1\r\nhost: example.com\r\ncontent-length: 42\r\n\r\n");
    }

    // Malformed non-digit or overflowing Content-Length rejected in write_http1_request & write_http1_response.
    for bad_cl in [b"".as_slice(), b"abc", b"-1", b"+5", b"5, 5", b"12a", b"99999999999999999999999"] {
        let (mut buf, reg) = pack_headers(&[(b"content-length", bad_cl)]);
        let (m, a, p) = (push_span(&mut buf, b"POST"), push_span(&mut buf, b"example.com"), push_span(&mut buf, b"/upload"));
        let mut out = [0u8; 256];
        let mut sink = SliceSink::new(&mut out);
        assert_eq!(write_http1_request(m, Some(a), Some(p), None, &reg, &buf, &mut sink), Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedContentLength)), "req bad_cl={bad_cl:?}");
        assert!(sink.is_empty());

        let mut rout = [0u8; 256];
        let mut rsink = SliceSink::new(&mut rout);
        assert_eq!(write_http1_response(200, &reg, &buf, &mut rsink), Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedContentLength)), "resp bad_cl={bad_cl:?}");
        assert!(rsink.is_empty());
    }

    // Duplicate (conflicting or identical) Content-Length rejected in write_http1_request & write_http1_response.
    for dup in [(b"5".as_slice(), b"10".as_slice()), (b"5".as_slice(), b"5".as_slice())] {
        let (mut buf, reg) = pack_headers(&[(b"content-length", dup.0), (b"content-length", dup.1)]);
        let (m, a, p) = (push_span(&mut buf, b"POST"), push_span(&mut buf, b"example.com"), push_span(&mut buf, b"/upload"));
        let mut out = [0u8; 256];
        let mut sink = SliceSink::new(&mut out);
        assert_eq!(write_http1_request(m, Some(a), Some(p), None, &reg, &buf, &mut sink), Err(BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength)), "req dup={dup:?}");
        assert!(sink.is_empty());

        let mut rout = [0u8; 256];
        let mut rsink = SliceSink::new(&mut rout);
        assert_eq!(write_http1_response(200, &reg, &buf, &mut rsink), Err(BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength)), "resp dup={dup:?}");
        assert!(rsink.is_empty());
    }

    // CONNECT / 1xx / 204 still reject Content-Length with UnexpectedBody.
    {
        let (buf, reg) = pack_headers(&[(b"content-length", b"0")]);
        let mut rout = [0u8; 128];
        let mut rsink = SliceSink::new(&mut rout);
        assert_eq!(write_http1_response(204, &reg, &buf, &mut rsink), Err(BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody)));
        assert!(rsink.is_empty());
    }
}
