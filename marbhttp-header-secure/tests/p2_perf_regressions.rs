use marbhttp_header_secure::{
    content_disposition::{encode_ext_value, parse_content_disposition, DispositionError},
    csp::{ContentSecurityPolicy, CspBuilder, CspDirective, CspError, CspKeyword, CspSource},
    digest::{encode_digests, encode_want_digests, ContentDigest, DigestEntry, DigestPreference, WantContentDigest},
    huffman::{huffman_decode_into_slice, huffman_encode_into_slice},
    trace_context::{TraceContextError, Traceparent, Tracestate},
    uri::{encode_query_component, encode_query_pairs, percent_encode, Decoded, EncodeSet, QueryEncoder, UriBuildError, UriBuilder},
    validate_response_headers,
    websocket::{SecWebSocketExtensions, SecWebSocketProtocol, Upgrade},
    ByteSink, Header, Location, Referer, SecureConfig, SecureError, SliceSink, Span,
};

#[test]
fn websocket_encoders_slice_overflow_and_round_trip() {
    let upg = Upgrade::parse(b"h2c, websocket, HTTP/2.0").unwrap();
    let mut small = [0u8; 4];
    assert!(upg.encode(&mut SliceSink::new(&mut small)).is_err());

    let mut out = [0u8; 128];
    let mut sink = SliceSink::new(&mut out);
    let n = upg.encode(&mut sink).unwrap();
    assert_eq!(&out[..n], b"h2c, websocket, HTTP/2.0");

    let protos = SecWebSocketProtocol::parse(b"chat, superchat, graphql-ws").unwrap();
    let mut pbuf = [0u8; 64];
    let mut psink = SliceSink::new(&mut pbuf);
    let pn = protos.encode(&mut psink).unwrap();
    assert_eq!(&pbuf[..pn], b"chat, superchat, graphql-ws");

    let exts = SecWebSocketExtensions::parse(b"permessage-deflate; client_max_window_bits=15; server_no_context_takeover, x-custom; foo=\"bar\\\"baz\"").unwrap();
    let mut ebuf = [0u8; 256];
    let mut esink = SliceSink::new(&mut ebuf);
    let en = exts.encode(&mut esink).unwrap();
    let reparsed = SecWebSocketExtensions::parse(&ebuf[..en]).unwrap();
    assert_eq!(exts.iter().count(), reparsed.iter().count());
}

#[test]
fn uri_ref_location_referer_simd_boundaries_and_obstext() {
    for len in [1usize, 7, 8, 15, 16, 17, 31, 32, 33, 64, 172] {
        let mut buf = [b'a'; 172];
        let s = &buf[..len];
        assert_eq!(Location::parse(s).unwrap().as_bytes(), s);
        assert_eq!(Referer::parse(s).unwrap().as_bytes(), s);

        for pos in [0, len / 2, len - 1] {
            for bad in [0x00u8, 0x09, 0x0a, 0x0d, 0x1f, b' ', 0x7f] {
                if matches!(bad, b' ' | b'\t') && (pos == 0 || pos == len - 1) {
                    continue;
                }
                buf[pos] = bad;
                assert!(Location::parse(&buf[..len]).is_err(), "loc len={len} pos={pos} bad=0x{bad:02x}");
                assert!(Referer::parse(&buf[..len]).is_err(), "ref len={len} pos={pos} bad=0x{bad:02x}");
            }
            buf[pos] = 0x80;
            assert_eq!(Location::parse(&buf[..len]).unwrap().as_bytes()[pos], 0x80);
            assert_eq!(Referer::parse(&buf[..len]).unwrap().as_bytes()[pos], 0x80);
            buf[pos] = b'a';
        }
    }
}

#[test]
fn uri_builder_prevalidation_atomicity_and_long_paths() {
    let mut dst = [0xAAu8; 128];
    let mut sink = SliceSink::new(&mut dst);
    let bad = UriBuilder::new().scheme(b"https").host(b"example.com").path(b"/v1/items").query(b"a=1\r\nb=2");
    assert_eq!(bad.write_into(&mut sink), Err(UriBuildError::InvalidControlByte));
    assert_eq!(sink.len(), 0);
    assert!(dst.iter().all(|&b| b == 0xAA));

    let long_path = [b'p'; 300];
    let mut path_buf = [0u8; 301];
    path_buf[0] = b'/';
    path_buf[1..].copy_from_slice(&long_path);
    let mut big = [0u8; 512];
    let written = UriBuilder::new().scheme(b"https").host(b"::1").port(8443).path(&path_buf).query(b"k=v").write_slice(&mut big).unwrap();
    assert!(written.starts_with(b"https://[::1]:8443/ppp"));
    assert!(written.ends_with(b"?k=v"));
}

#[test]
fn trace_context_parse_boundaries_and_error_precedence() {
    let tp = Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap();
    assert_eq!(tp.version, 0);
    assert_eq!(tp.trace_flags, 1);
    assert_eq!(Traceparent::parse(b"00-4BF92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"), Err(TraceContextError::InvalidHex));
    assert_eq!(Traceparent::parse(b"00-00000000000000000000000000000000-00f067aa0ba902b7-01"), Err(TraceContextError::ZeroTraceId));
    assert_eq!(Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"), Err(TraceContextError::ZeroParentId));

    let ts = Tracestate::parse(b"vendor1=val1, tenant@vendor2=val_2 , empty_ok , a=1").unwrap_err();
    assert_eq!(ts, TraceContextError::InvalidValue);
    assert_eq!(Tracestate::parse(b"BadKey=val"), Err(TraceContextError::InvalidKey));
    assert!(Tracestate::parse(b"k=v\r\n").is_err());

    let valid = Tracestate::parse(b"congo=t61rcWkgMzE, rojo@tenant1=1234567890abcdef, vend_3=a b c").unwrap();
    assert_eq!(valid.get(b"congo"), Some(&b"t61rcWkgMzE"[..]));
    assert_eq!(valid.get(b"rojo@tenant1"), Some(&b"1234567890abcdef"[..]));
    assert_eq!(valid.get(b"vend_3"), Some(&b"a b c"[..]));
}

#[test]
fn scan_clean_quoted_and_relaxed_response_validation_boundaries() {
    for len in [1usize, 7, 8, 15, 16, 17, 31, 32, 33, 64, 128] {
        let mut raw = [b'v'; 200];
        let prefix = b"HTTP/1.1 200 OK\r\nx-relaxed: ";
        raw[..prefix.len()].copy_from_slice(prefix);
        let v_start = prefix.len();
        let v_end = v_start + len;
        raw[v_end..v_end + 4].copy_from_slice(b"\r\n\r\n");
        let total = v_end + 4;
        let hdr = [Header { name: Span { off: 17, len: 9 }, value: Span { off: v_start as u32, len: len as u32 } }];
        let cfg = SecureConfig::default().with_allow_relaxed_header_values(true);
        assert!(validate_response_headers(&raw[..total], &hdr, &cfg, 1, Some(200)).is_ok());

        for pos in [0, len / 2, len - 1] {
            raw[v_start + pos] = 0x01;
            assert!(validate_response_headers(&raw[..total], &hdr, &cfg, 1, Some(200)).is_ok());
            for bad in [0x00u8, 0x0a, 0x0d] {
                raw[v_start + pos] = bad;
                assert_eq!(validate_response_headers(&raw[..total], &hdr, &cfg, 1, Some(200)), Err(SecureError::MalformedHeaderValue), "len={len} pos={pos} bad=0x{bad:02x}");
            }
            raw[v_start + pos] = b'v';
        }
    }
}

#[test]
fn percent_encode_and_query_helpers_coalescing_boundaries() {
    let inputs: &[&[u8]] = &[b"", b"clean_ascii_1234567890", b"a b c d e f g h i j k l m n o p q r s t u v w x y z 0 1 2 3 4 5 6 7 8 9", b"hello world/foo?bar=1&baz=a+b%20c~d-e_f.g", "héllo wörld ✓ 2026".as_bytes()];
    for &inp in inputs {
        let mut a = [0u8; 512];
        let mut sa = SliceSink::new(&mut a);
        let dec = percent_encode(inp, EncodeSet::Unreserved, &mut sa).unwrap();
        let encoded_a = match dec {
            Decoded::Borrowed(s) => s,
            Decoded::Written(n) => &sa.as_slice()[..n],
        };

        let mut b = [0u8; 512];
        let mut sb = SliceSink::new(&mut b);
        let n2 = encode_query_component(inp, &mut sb).unwrap();
        assert_eq!(encoded_a, &b[..n2]);
    }

    let mut qbuf = [0u8; 256];
    let mut qsink = SliceSink::new(&mut qbuf);
    let n = encode_query_pairs(&[(b"page", b"1"), (b"q", b"hello world/100%"), (b"sort", b"desc")], &mut qsink).unwrap();
    assert_eq!(&qbuf[..n], b"page=1&q=hello%20world%2F100%25&sort=desc");

    let mut ebuf = [0u8; 256];
    let mut esink = SliceSink::new(&mut ebuf);
    {
        let mut enc = QueryEncoder::new(&mut esink);
        enc.pair(b"page", b"1").unwrap().pair(b"q", b"hello world/100%").unwrap().flag(b"raw").unwrap();
    }
    assert_eq!(esink.as_slice(), b"page=1&q=hello%20world%2F100%25&raw");

    let mut ext_buf = [0u8; 256];
    let mut ext_sink = SliceSink::new(&mut ext_buf);
    let en = encode_ext_value(b"UTF-8", Some(b"en"), "report 2026 ✓.pdf".as_bytes(), &mut ext_sink).unwrap();
    assert_eq!(&ext_buf[..en], b"UTF-8'en'report%202026%20%E2%9C%93.pdf");
}

#[test]
fn huffman_long_decode_4way_boundaries() {
    let mut plain = [0u8; 300];
    for (i, b) in plain.iter_mut().enumerate() {
        *b = b'a' + (i % 26) as u8;
    }
    for len in [1usize, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 255, 256, 300] {
        let mut enc = [0u8; 512];
        let enc_len = huffman_encode_into_slice(&plain[..len], &mut enc).unwrap();
        let mut dec = [0u8; 512];
        let dec_len = huffman_decode_into_slice(&enc[..enc_len], &mut dec).unwrap();
        assert_eq!(&dec[..dec_len], &plain[..len], "huffman roundtrip len={len}");
    }
}

#[test]
fn digest_trusted_iter_and_flattened_encoders() {
    let cd = ContentDigest::parse(b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:, sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:").unwrap();
    assert_eq!(cd.get(b"sha-256"), Some(&b"X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE="[..]));
    assert_eq!(cd.get(b"sha-512"), Some(&b"WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew=="[..]));
    assert_eq!(cd.get(b"missing"), None);

    let mut dbuf = [0u8; 256];
    let mut dsink = SliceSink::new(&mut dbuf);
    let dn = encode_digests(&[DigestEntry { algorithm: b"sha-256", value: b"X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=" }, DigestEntry { algorithm: b"blake2b-256", value: b"AAAA" }], &mut dsink).unwrap();
    assert_eq!(&dbuf[..dn], b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:, blake2b-256=:AAAA:");

    let wd = WantContentDigest::parse(b"sha-512=10, sha-256=5, custom-alg=0").unwrap();
    assert_eq!(wd.get(b"sha-512"), Some(10));
    assert_eq!(wd.get(b"sha-256"), Some(5));
    assert_eq!(wd.get(b"custom-alg"), Some(0));
    assert_eq!(wd.get(b"missing"), None);

    let mut wbuf = [0u8; 128];
    let mut wsink = SliceSink::new(&mut wbuf);
    let wn = encode_want_digests(&[DigestPreference { algorithm: b"sha-512", weight: 10 }, DigestPreference { algorithm: b"sha-256", weight: 5 }], &mut wsink).unwrap();
    assert_eq!(&wbuf[..wn], b"sha-512=10, sha-256=5");

    assert!(encode_want_digests(&[DigestPreference { algorithm: b"sha-256", weight: 11 }], &mut SliceSink::new(&mut wbuf)).is_err());
}

#[test]
fn ext_value_decode_pure_ascii_and_utf8_percent_coalescing() {
    let cd_ascii = parse_content_disposition(b"attachment; filename*=UTF-8''quarterly_report_2026_final_v2.pdf").unwrap();
    let mut out = [0u8; 128];
    let mut sink = SliceSink::new(&mut out);
    let n = cd_ascii.filename_ext.unwrap().decode(&mut sink).unwrap();
    assert_eq!(&out[..n], b"quarterly_report_2026_final_v2.pdf");

    let cd_utf8 = parse_content_disposition(b"attachment; filename*=UTF-8'en'report%202026%20%E2%9C%93%20%C3%A9t%C3%A9%20final.pdf").unwrap();
    let mut out2 = [0u8; 128];
    let mut sink2 = SliceSink::new(&mut out2);
    let n2 = cd_utf8.filename_ext.unwrap().decode(&mut sink2).unwrap();
    assert_eq!(&out2[..n2], "report 2026 ✓ été final.pdf".as_bytes());

    let cd_bad_utf8 = parse_content_disposition(b"attachment; filename*=UTF-8''ok%FFbad").unwrap();
    let mut out3 = [0u8; 64];
    let mut sink3 = SliceSink::new(&mut out3);
    assert_eq!(cd_bad_utf8.filename_ext.unwrap().decode(&mut sink3), Err(DispositionError::InvalidUtf8));
    assert_eq!(sink3.len(), 0);
}

#[test]
fn csp_vectorized_parse_get_b64_precedence_and_builder() {
    let wire = b"default-src 'none'; script-src 'self' 'nonce-YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4' 'strict-dynamic'; img-src 'self' data: https://cdn.example.com; frame-ancestors 'none'; upgrade-insecure-requests";
    let csp = ContentSecurityPolicy::parse(wire).unwrap();
    let policy = csp.first_policy();
    assert_eq!(policy.get(CspDirective::FrameAncestors).map(|d| d.value), Some(&b"'none'"[..]));
    assert_eq!(policy.get(CspDirective::UpgradeInsecureRequests).map(|d| d.value), Some(&b""[..]));
    assert_eq!(policy.get_name(b"FRAME-ANCESTORS").map(|d| d.value), Some(&b"'none'"[..]));
    assert_eq!(policy.get_name(b"missing-dir"), None);

    let mut cbuf = [0u8; 256];
    let mut csink = SliceSink::new(&mut cbuf);
    {
        let mut b = CspBuilder::new(&mut csink);
        b.directive(CspDirective::DefaultSrc, &[CspSource::Keyword(CspKeyword::None)])
            .unwrap()
            .directive(CspDirective::ScriptSrc, &[CspSource::Keyword(CspKeyword::Self_), CspSource::Nonce(b"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4")])
            .unwrap()
            .flag(CspDirective::UpgradeInsecureRequests)
            .unwrap();
    }
    assert_eq!(csink.as_slice(), b"default-src 'none'; script-src 'self' 'nonce-YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4'; upgrade-insecure-requests");

    let mut bad_buf = [0u8; 64];
    let mut bad_sink = SliceSink::new(&mut bad_buf);
    let mut b2 = CspBuilder::new(&mut bad_sink);
    assert_eq!(b2.directive(CspDirective::ScriptSrc, &[CspSource::Nonce(b"bad!\r\n")]).err(), Some(CspError::InvalidControlByte));
    assert_eq!(b2.directive(CspDirective::ScriptSrc, &[CspSource::Nonce(b"not valid b64!")]).err(), Some(CspError::InvalidSource));
}

#[cfg(feature = "alloc")]
#[test]
fn request_head_with_uri_builder_inline_and_heap_targets() {
    use marbhttp_header_secure::RequestHead;

    let cfg = SecureConfig::default();
    let inline_req = RequestHead::with_uri_builder(b"GET", &UriBuilder::new().path(b"/v2/orders/12345").query(b"limit=50"), &cfg).unwrap();
    assert_eq!(inline_req.target(), b"/v2/orders/12345?limit=50");

    let heap_req = RequestHead::with_uri_builder(b"GET", &UriBuilder::new().scheme(b"https").host(b"api.example.com").port(8443).path(b"/v2/orders/12345/items").query(b"limit=50&cursor=abc_123"), &cfg).unwrap();
    assert_eq!(heap_req.target(), b"https://api.example.com:8443/v2/orders/12345/items?limit=50&cursor=abc_123");
}
