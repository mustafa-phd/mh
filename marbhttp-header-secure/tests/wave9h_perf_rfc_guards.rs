#![cfg(feature = "alloc")]

extern crate alloc;

use alloc::{vec, vec::Vec};
use marbhttp_header_secure::{
    auth::{parse_authorization, parse_challenges, AuthError, Credentials},
    binary_http::{verify_http1_request_head, write_http1_request, write_http1_response, BinaryHttpError},
    cors::{encode_allow_methods, parse_allow_methods, CorsError, CorsMethod, CorsMethodMask, CorsMethods},
    forwarded::{append_forwarded, append_via, parse_forwarded, parse_via, parse_x_forwarded_for, resolve_x_forwarded_for_client, ForwardedElement, ForwardedError, Node, NodeId, NodePort, ViaHop},
    huffman::{huffman_decode, huffman_encode, HuffmanError},
    sfv::{encode_dict, encode_item, encode_list, parse_dict, parse_item, parse_list, unescape_string, BareItem, ListMember, SfvError},
    uri::{normalize_path, parse_authority, Decoded, QueryIter, UriNormalizeError},
    Header, SecureConfig, SecureError, SliceSink, Span,
};

fn span(buf: &mut Vec<u8>, s: &[u8]) -> Span {
    let off = buf.len() as u32;
    buf.extend_from_slice(s);
    Span { off, len: s.len() as u32 }
}

#[test]
fn cors_methods_rejects_wildcard_in_multi_item_lists() {
    // Standalone wildcard remains valid.
    assert_eq!(parse_allow_methods(b"*").unwrap(), CorsMethods::Any);
    let mut out = Vec::new();
    CorsMethods::Any.encode(&mut out).unwrap();
    assert_eq!(out, b"*");
    out.clear();
    encode_allow_methods(&[CorsMethod::Other(b"*")], &mut out).unwrap();
    assert_eq!(out, b"*");

    // Wildcard inside any multi-item list must be rejected on parse.
    for bad in [b"GET, *".as_slice(), b"*, GET", b"*, *", b"GET, *, POST", b"GET,*", b"*,GET", b"*,", b", *", b"GET, \t*"] {
        assert_eq!(parse_allow_methods(bad), Err(CorsError::InvalidMethod), "input={bad:?}");
    }

    // Wildcard inside multi-item list must be rejected on CorsMethods::List::encode and encode_allow_methods.
    for bad_list in [b"GET, *".as_slice(), b"*, GET", b"*, *"] {
        out.clear();
        assert_eq!(CorsMethods::List { raw: bad_list, standard: CorsMethodMask::default(), has_custom: true }.encode(&mut out), Err(CorsError::InvalidMethod));
        assert!(out.is_empty());
    }
    for bad_slice in [&[CorsMethod::Get, CorsMethod::Other(b"*")][..], &[CorsMethod::Other(b"*"), CorsMethod::Post][..], &[CorsMethod::Other(b"*"), CorsMethod::Other(b"*")][..]] {
        out.clear();
        assert_eq!(encode_allow_methods(bad_slice, &mut out), Err(CorsError::InvalidMethod));
        assert!(out.is_empty());
    }

    // Valid multi-item list round-trips cleanly.
    let parsed = parse_allow_methods(b"GET, POST, DELETE").unwrap();
    out.clear();
    parsed.encode(&mut out).unwrap();
    assert_eq!(out, b"GET, POST, DELETE");
    assert_eq!(parse_allow_methods(&out).unwrap(), parsed);
}

#[test]
fn strict_htab_rejected_in_auth_and_sfv() {
    // RFC 9110 §11.6.2: auth-scheme 1*SP payload (HTAB is not SP).
    for bad_auth in [b"Basic\tdXNlcjpwYXNz".as_slice(), b"Bearer\ttoken123", b"Digest\tusername=\"alice\"", b"Digest \tusername=\"alice\"", b"Custom\tpayload", b"Custom \tpayload"] {
        assert_eq!(parse_authorization(bad_auth), Err(AuthError::InvalidSyntax), "auth={bad_auth:?}");
    }
    assert!(matches!(parse_authorization(b"Basic dXNlcjpwYXNz"), Ok(Credentials::Basic(_))));
    assert!(matches!(parse_authorization(b"Bearer token123"), Ok(Credentials::Bearer(b"token123"))));
    assert!(matches!(parse_authorization(b"Digest username=\"alice\""), Ok(Credentials::Digest(_))));
    assert!(matches!(parse_authorization(b"Custom payload"), Ok(Credentials::Other { scheme: b"Custom", .. })));

    // RFC 9110 §11.6.1 WWW-Authenticate challenges: scheme 1*SP payload.
    for bad_chal in [b"Basic\trealm=\"a\"".as_slice(), b"Basic \trealm=\"a\"", b"Bearer\ttok", b"Custom\tfoo=bar"] {
        let mut iter = parse_challenges(bad_chal);
        assert!(matches!(iter.next(), Some(Err(AuthError::InvalidSyntax))), "chal={bad_chal:?}");
    }
    // Empty challenge followed by OWS + comma remains valid.
    let chals: Vec<_> = parse_challenges(b"Basic\t, Bearer realm=\"a\"").collect();
    assert_eq!(chals.len(), 2);
    assert!(chals[0].is_ok());
    assert!(chals[1].is_ok());

    // RFC 9651 SFV: strict SP-only whitespace (no HTAB).
    for bad_item in [b"\t42".as_slice(), b"42\t", b"\"\t\"", b"1;\tk=1", b"1;k=\t1", b"1;k=1\t"] {
        assert!(parse_item(bad_item).is_err(), "sfv_item={bad_item:?}");
    }
    for bad_list in [b"\t1, 2".as_slice(), b"1, 2\t", b"(1\t2)", b"(\t1)", b"(1\t)"] {
        let errs: Vec<_> = parse_list(bad_list).filter(Result::is_err).collect();
        assert!(!errs.is_empty(), "sfv_list={bad_list:?}");
    }
    for bad_dict in [b"\t".as_slice(), b"\tu=1", b"u=1\t", b"a=(1\t2)", b"u=1;\ti"] {
        let errs: Vec<_> = parse_dict(bad_dict).filter(Result::is_err).collect();
        assert!(!errs.is_empty(), "sfv_dict={bad_dict:?}");
    }
    let mut out = Vec::new();
    assert_eq!(encode_item(BareItem::String(b"a\tb"), &[], &mut out), Err(SfvError::InvalidValue));
}

#[test]
fn huffman_large_and_tight_limit_decode_edge_cases() {
    // 1) Large ASCII payload (>2200B) exercising 4x-unrolled fast path + multiple 512B flushes.
    let mut large = Vec::new();
    for i in 0..40 {
        large.extend_from_slice(b"https://api.example.com/v2/items/0123456789abcdef?page=");
        large.push(b'0' + (i % 10));
        large.push(b'\n');
    }
    let mut encoded = Vec::new();
    huffman_encode(&large, &mut encoded);

    // Exact max_out_len == decoded_len succeeds.
    let mut out = Vec::from(&b"PREFIX:"[..]);
    let exact_lim = out.len() + large.len();
    huffman_decode(&encoded, &mut out, exact_lim).unwrap();
    assert_eq!(&out[7..], large.as_slice());

    // Tight limit: max_out_len == decoded_len - 1 fails atomically preserving prefix.
    let mut tight = Vec::from(&b"PREFIX:"[..]);
    let tight_lim = tight.len() + large.len() - 1;
    assert_eq!(huffman_decode(&encoded, &mut tight, tight_lim), Err(HuffmanError::OutputTooLarge));
    assert_eq!(tight, b"PREFIX:");

    // 2) Medium (~412B) with exact max_out_len (rem_limit < max_possible triggers chunked fast path).
    let med = &large[..412];
    let mut med_enc = Vec::new();
    huffman_encode(med, &mut med_enc);
    let mut med_out = Vec::new();
    huffman_decode(&med_enc, &mut med_out, med.len()).unwrap();
    assert_eq!(med_out, med);
    med_out.clear();
    assert_eq!(huffman_decode(&med_enc, &mut med_out, med.len() - 1), Err(HuffmanError::OutputTooLarge));
    assert!(med_out.is_empty());

    // 3) Large payload with rare >12-bit symbols (bytes 0x00, 0x01, 0xff) triggering fallback cleanly.
    let mut rare = large.clone();
    rare[100] = 0x00;
    rare[700] = 0xff;
    rare[1500] = 0x01;
    let mut rare_enc = Vec::new();
    huffman_encode(&rare, &mut rare_enc);
    let mut rare_out = Vec::new();
    huffman_decode(&rare_enc, &mut rare_out, rare.len()).unwrap();
    assert_eq!(rare_out, rare);

    // 4) Forbidden EOS symbol (30+ consecutive 1-bits) in large encoded buffer fails atomically.
    let mut bad_enc = encoded.clone();
    bad_enc.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
    let mut atomic = Vec::from(&b"KEEP"[..]);
    assert!(huffman_decode(&bad_enc, &mut atomic, large.len() + 64).is_err());
    assert_eq!(atomic, b"KEEP");
}

#[test]
fn sfv_swar_simd_boundaries_and_round_trip() {
    // Base64 lengths spanning 0..64 (16B SIMD chunk boundaries and 0/1/2 '=' padding).
    let raw_bytes: Vec<u8> = (0..48u8).collect();
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for n in 0..=48 {
        let mut b64 = Vec::new();
        for chunk in raw_bytes[..n].chunks(3) {
            let b0 = chunk[0] as usize;
            let b1 = *chunk.get(1).unwrap_or(&0) as usize;
            let b2 = *chunk.get(2).unwrap_or(&0) as usize;
            b64.push(B64[b0 >> 2]);
            b64.push(B64[((b0 & 3) << 4) | (b1 >> 4)]);
            b64.push(if chunk.len() > 1 { B64[((b1 & 0x0f) << 2) | (b2 >> 6)] } else { b'=' });
            b64.push(if chunk.len() > 2 { B64[b2 & 0x3f] } else { b'=' });
        }
        let mut wire = Vec::with_capacity(b64.len() + 2);
        wire.push(b':');
        wire.extend_from_slice(&b64);
        wire.push(b':');
        let item = parse_item(&wire).unwrap();
        assert_eq!(item.bare, BareItem::ByteSequence(&b64));

        // Corrupt each non-pad byte position and verify rejection.
        let body_len = b64.iter().take_while(|&&c| c != b'=').count();
        for pos in 0..body_len {
            let mut bad = wire.clone();
            bad[1 + pos] = b'!';
            assert!(parse_item(&bad).is_err(), "n={n} pos={pos}");
        }
    }
    // Non-canonical trailing pad bits rejected.
    assert!(parse_item(b":AB==:").is_err()); // 0x01 in low 4 bits of 'B'
    assert!(parse_item(b":AAB=:").is_err()); // 0x01 in low 2 bits of 'B'
    assert!(parse_item(b":AA=A:").is_err());

    // Quoted strings & unescape_string with escapes at 7/8/9/15/16/17 boundaries.
    for esc_pos in [0usize, 1, 7, 8, 9, 15, 16, 17, 31, 32] {
        let mut plain = vec![b'a'; esc_pos];
        plain.push(b'"');
        plain.extend_from_slice(b"mid\\tail_0123456789abcdef");
        let mut encoded = Vec::new();
        encode_item(BareItem::String(&plain), &[], &mut encoded).unwrap();
        let parsed = parse_item(&encoded).unwrap();
        let BareItem::String(raw) = parsed.bare else { panic!("expected string") };
        let mut unescaped = Vec::new();
        unescape_string(raw, &mut unescaped).unwrap();
        assert_eq!(unescaped, plain, "esc_pos={esc_pos}");

        // RawString round-trip preserves exact wire bytes.
        let mut raw_enc = Vec::new();
        encode_item(BareItem::RawString(raw), &[], &mut raw_enc).unwrap();
        assert_eq!(raw_enc, encoded);
    }

    // Long keys, tokens, DisplayString, and dict/list round-trip.
    let mut dict_wire = Vec::new();
    encode_dict(
        &[
            (b"long_key_0123456789-._*", BareItem::Token(b"tok/0123456789:abcdef-xyz"), &[(b"p_0123456789", BareItem::Integer(42))]),
            (b"b64_key", BareItem::ByteSequence(b"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5+w=="), &[]),
            (b"disp", BareItem::DisplayString(b"hello%20%c3%a9"), &[]),
        ],
        &mut dict_wire,
    )
    .unwrap();
    let entries: Vec<_> = parse_dict(&dict_wire).map(Result::unwrap).collect();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].0, b"long_key_0123456789-._*");
    assert!(matches!(entries[1].1, ListMember::Item(it) if it.bare == BareItem::ByteSequence(b"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5+w==")));

    let mut list_wire = Vec::new();
    encode_list(&[(BareItem::String(b"alpha\"beta\\gamma_0123456789"), &[]), (BareItem::Boolean(true), &[])], &mut list_wire).unwrap();
    let list_items: Vec<_> = parse_list(&list_wire).map(Result::unwrap).collect();
    assert_eq!(list_items.len(), 2);
}

#[test]
fn uri_swar_simd_query_normalize_and_ipv6_boundaries() {
    // QueryIter: '&' and '=' at 0, 7, 8, 9, 15, 16 boundaries.
    for klen in [0usize, 1, 7, 8, 9, 15, 16, 17] {
        let mut q = vec![b'k'; klen];
        q.push(b'=');
        q.extend_from_slice(b"val=with=eq&next_key_12345678=v2&flag");
        let pairs: Vec<_> = QueryIter::new(&q).collect();
        assert_eq!(pairs.len(), 3);
        assert_eq!(pairs[0].0.len(), klen);
        assert_eq!(pairs[0].1, b"val=with=eq");
        assert_eq!(pairs[1], (b"next_key_12345678".as_slice(), b"v2".as_slice()));
        assert_eq!(pairs[2], (b"flag".as_slice(), b"".as_slice()));
    }

    // normalize_path: clean prefix >32B followed by dirty segments, /.hidden/.., deep >16 segments.
    let mut out = Vec::new();
    assert_eq!(normalize_path(b"/api/v2/organizations/acme/projects/web/builds", &mut out).unwrap(), Decoded::Borrowed(b"/api/v2/organizations/acme/projects/web/builds"));

    let cases: &[(&[u8], &[u8])] = &[
        (b"/a/.hidden/..", b"/a/"),
        (b"/api/v2/organizations/acme/projects/web/builds/12345/logs%202026/latest", b"/api/v2/organizations/acme/projects/web/builds/12345/logs 2026/latest"),
        (b"/api/v2/organizations/acme/projects/web/builds/12345/../67890/./output//summary", b"/api/v2/organizations/acme/projects/web/builds/67890/output/summary"),
        (b"/s1/s2/s3/s4/s5/s6/s7/s8/s9/s10/s11/s12/s13/s14/s15/s16/s17/s18/../final", b"/s1/s2/s3/s4/s5/s6/s7/s8/s9/s10/s11/s12/s13/s14/s15/s16/s17/final"),
    ];
    for &(input, expected) in cases {
        out.clear();
        let dec = normalize_path(input, &mut out).unwrap();
        assert!(matches!(dec, Decoded::Written(n) if n == expected.len()), "input={input:?}");
        assert_eq!(out, expected, "input={input:?}");
    }

    // Traversal and NUL roll back atomically.
    out.clear();
    out.extend_from_slice(b"KEEP");
    assert_eq!(normalize_path(b"/a/b/../../../etc/passwd", &mut out), Err(UriNormalizeError::PathTraversal));
    assert_eq!(out, b"KEEP");
    assert_eq!(normalize_path(b"/a/b/c\x00d", &mut out), Err(UriNormalizeError::EmbeddedNul));
    assert_eq!(out, b"KEEP");

    // IPv6 authority boundaries (16B/32B/39B + embedded IPv4).
    for ok in [b"[::1]:443".as_slice(), b"[2001:db8::1]:8080", b"[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:443", b"[::ffff:192.0.2.128]:8443", b"[fe80::1ff:fe23:4567:890a]"] {
        assert!(parse_authority(ok, Span { off: 0, len: ok.len() as u32 }).is_ok(), "auth={ok:?}");
    }
    for bad in [b"[2001:db8:::1]:443".as_slice(), b"[2001:db8:85a3:0:0:8a2e:370:7334:1]:443", b"[::ffff:999.0.2.1]:443", b"[2001:db8::g]:443"] {
        assert!(parse_authority(bad, Span { off: 0, len: bad.len() as u32 }).is_err(), "auth={bad:?}");
    }
}

#[test]
fn forwarded_xff_via_swar_and_round_trip() {
    // X-Forwarded-For with mixed IPv4, bare IPv6, bracketed IPv6, and right-to-left resolution.
    let xff = b"203.0.113.195, 2001:db8::1, [2001:db8:85a3::8a2e:370:7334], 70.41.3.18, ::1";
    let hops: Vec<_> = parse_x_forwarded_for(xff).map(Result::unwrap).collect();
    assert_eq!(hops, vec![b"203.0.113.195".as_slice(), b"2001:db8::1", b"[2001:db8:85a3::8a2e:370:7334]", b"70.41.3.18", b"::1"]);
    assert_eq!(resolve_x_forwarded_for_client(xff, 0).unwrap(), Some(b"::1".as_slice()));
    assert_eq!(resolve_x_forwarded_for_client(xff, 2).unwrap(), Some(b"[2001:db8:85a3::8a2e:370:7334]".as_slice()));
    assert_eq!(resolve_x_forwarded_for_client(xff, 4).unwrap(), Some(b"203.0.113.195".as_slice()));
    assert_eq!(resolve_x_forwarded_for_client(xff, 5).unwrap(), None);

    // Carry-free rsplit_byte_swar check: ',' (0x2C) next to '-' (0x2D) must not mis-split.
    assert_eq!(resolve_x_forwarded_for_client(b"192.0.2.1,-bad-ip", 0), Err(ForwardedError::InvalidNode));

    // ForwardedElement with long clean extension + escapes at 7/8/9/15/16 boundaries round-trips.
    let mut el = ForwardedElement::empty();
    el.for_node = Some(Node { id: NodeId::Ipv6(b"2001:db8::1"), port: Some(NodePort::Numeric(4711)) });
    el.by = Some(Node { id: NodeId::Obfuscated(b"_edge-01"), port: None });
    el.host = Some(b"api.example.com:8443");
    el.proto = Some(b"https");
    el.push_extension(b"x-trace", b"prefix_01234567\"quoted\\slash_89abcdef").unwrap();
    let mut buf = Vec::new();
    el.encode(&mut buf).unwrap();
    let parsed = parse_forwarded(&buf).next().unwrap().unwrap();
    assert_eq!(parsed.for_node, el.for_node);
    assert_eq!(parsed.by, el.by);
    assert_eq!(parsed.host, el.host);
    assert_eq!(parsed.proto, el.proto);

    // append_forwarded and append_via reject non-ASCII in existing values without pre-scan.
    let mut out = Vec::new();
    assert!(append_forwarded(Some(b"for=192.0.2.1;x=\"\x80\""), &el, &mut out).is_err());
    assert!(out.is_empty());
    let hop = ViaHop { protocol_name: Some(b"HTTP"), protocol_version: b"2", received_by: b"[::1]:8080", comment: Some(b"(edge (v2))") };
    assert!(append_via(Some(b"1.1 proxy (\x80)"), &hop, &mut out).is_err());
    assert!(out.is_empty());

    // Valid Via append + parse round-trip.
    append_via(Some(b"1.1 edge-a.example.com:8080, 1.1 pseudonym_01"), &hop, &mut out).unwrap();
    let via_hops: Vec<_> = parse_via(&out).map(Result::unwrap).collect();
    assert_eq!(via_hops.len(), 3);
    assert_eq!(via_hops[2], hop);
}

#[test]
fn binary_http_write_http1_swar_and_multi_cookie_round_trip() {
    let mut buf = Vec::new();
    let m = span(&mut buf, b"POST");
    let auth = span(&mut buf, b"api.example.com:443");
    let path = span(&mut buf, b"/v1/orders?limit=25");
    let host_val = span(&mut buf, b"API.EXAMPLE.COM:443");
    let hdrs = vec![
        Header { name: span(&mut buf, b"host"), value: host_val },
        Header { name: span(&mut buf, b"cookie"), value: span(&mut buf, b"sid=abc123") },
        Header { name: span(&mut buf, b"content-type"), value: span(&mut buf, b"application/json") },
        Header { name: span(&mut buf, b"cookie"), value: span(&mut buf, b"theme=dark") },
        Header { name: span(&mut buf, b"cookie"), value: span(&mut buf, b"lang=en-US") },
        Header { name: span(&mut buf, b"te"), value: span(&mut buf, b"trailers") },
    ];

    // Vec (try_claim_slice path) and SliceSink (stack <=512B path) produce identical output.
    let mut wire_vec = Vec::new();
    write_http1_request(m, Some(auth), Some(path), Some(host_val), &hdrs, &buf, &mut wire_vec).unwrap();
    let mut raw_slice = [0u8; 512];
    let mut slice_sink = SliceSink::new(&mut raw_slice);
    write_http1_request(m, Some(auth), Some(path), Some(host_val), &hdrs, &buf, &mut slice_sink).unwrap();
    assert_eq!(wire_vec.as_slice(), slice_sink.into_written());
    assert!(wire_vec.windows(b"cookie: sid=abc123; theme=dark; lang=en-US\r\n".len()).any(|w| w == b"cookie: sid=abc123; theme=dark; lang=en-US\r\n"));

    // Round-trip through verify_http1_request_head.
    let cfg = SecureConfig::default();
    assert!(verify_http1_request_head(&wire_vec, &cfg).is_ok());

    // Large >512B multi-cookie block exercises streaming fallback cleanly.
    let mut lbuf = Vec::new();
    let lm = span(&mut lbuf, b"GET");
    let lauth = span(&mut lbuf, b"example.com");
    let lpath = span(&mut lbuf, b"/big");
    let big_val = vec![b'x'; 300];
    let lhdrs = vec![Header { name: span(&mut lbuf, b"cookie"), value: span(&mut lbuf, &big_val) }, Header { name: span(&mut lbuf, b"cookie"), value: span(&mut lbuf, &big_val) }];
    let mut big_wire = Vec::new();
    write_http1_request(lm, Some(lauth), Some(lpath), None, &lhdrs, &lbuf, &mut big_wire).unwrap();
    assert!(verify_http1_request_head(&big_wire, &cfg).is_ok());

    // Forbidden headers and host mismatch are rejected.
    for forbidden in [b"connection".as_slice(), b"upgrade", b"keep-alive", b"proxy-connection", b"transfer-encoding"] {
        let mut fbuf = Vec::new();
        let fm = span(&mut fbuf, b"GET");
        let fa = span(&mut fbuf, b"example.com");
        let fp = span(&mut fbuf, b"/");
        let fh = [Header { name: span(&mut fbuf, forbidden), value: span(&mut fbuf, b"close") }];
        let mut out = Vec::new();
        assert_eq!(write_http1_request(fm, Some(fa), Some(fp), None, &fh, &fbuf, &mut out), Err(BinaryHttpError::ForbiddenHeader));
    }
    let mut mbuf = Vec::new();
    let mm = span(&mut mbuf, b"GET");
    let ma = span(&mut mbuf, b"a.example.com");
    let mp = span(&mut mbuf, b"/");
    let mh_val = span(&mut mbuf, b"b.example.com");
    let mhdrs = [Header { name: span(&mut mbuf, b"host"), value: mh_val }];
    let mut out = Vec::new();
    assert_eq!(write_http1_request(mm, Some(ma), Some(mp), Some(mh_val), &mhdrs, &mbuf, &mut out), Err(BinaryHttpError::HeaderSecurity(SecureError::HostAuthorityMismatch)));

    // Response with 204 forbids content-length; 200 succeeds.
    let mut rbuf = Vec::new();
    let cl = [Header { name: span(&mut rbuf, b"content-length"), value: span(&mut rbuf, b"10") }];
    out.clear();
    assert_eq!(write_http1_response(204, &cl, &rbuf, &mut out), Err(BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody)));
    write_http1_response(200, &cl, &rbuf, &mut out).unwrap();
    assert_eq!(out, b"HTTP/1.1 200 \r\ncontent-length: 10\r\n\r\n");
}
