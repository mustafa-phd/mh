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

fn enc_into<const N: usize, E: core::fmt::Debug>(f: impl FnOnce(&mut SliceSink<'_>) -> Result<usize, E>) -> Vec<u8> {
    let mut buf = [0u8; N];
    let mut sink = SliceSink::new(&mut buf);
    let n = f(&mut sink).unwrap();
    buf[..n].to_vec()
}

#[test]
fn websocket_encoders_slice_overflow_and_round_trip() {
    let upg = Upgrade::parse(b"h2c, websocket, HTTP/2.0").unwrap();
    assert!(upg.encode(&mut SliceSink::new(&mut [0u8; 4])).is_err());
    assert_eq!(enc_into::<128, _>(|s| upg.encode(s)), b"h2c, websocket, HTTP/2.0");
    assert_eq!(enc_into::<64, _>(|s| SecWebSocketProtocol::parse(b"chat, superchat, graphql-ws").unwrap().encode(s)), b"chat, superchat, graphql-ws");
    let exts = SecWebSocketExtensions::parse(b"permessage-deflate; client_max_window_bits=15; server_no_context_takeover, x-custom; foo=\"bar\\\"baz\"").unwrap();
    let wire = enc_into::<256, _>(|s| exts.encode(s));
    assert_eq!(exts.iter().count(), SecWebSocketExtensions::parse(&wire).unwrap().iter().count());
}

#[test]
fn uri_ref_location_referer_simd_boundaries_and_obstext() {
    for len in [1usize, 7, 8, 15, 16, 17, 31, 32, 33, 64, 172] {
        let mut buf = [b'a'; 172];
        assert_eq!((Location::parse(&buf[..len]).unwrap().as_bytes(), Referer::parse(&buf[..len]).unwrap().as_bytes()), (&buf[..len], &buf[..len]));
        for pos in [0, len / 2, len - 1] {
            for bad in [0x00u8, 0x09, 0x0a, 0x0d, 0x1f, b' ', 0x7f] {
                if matches!(bad, b' ' | b'\t') && (pos == 0 || pos == len - 1) {
                    continue;
                }
                buf[pos] = bad;
                assert!(Location::parse(&buf[..len]).is_err() && Referer::parse(&buf[..len]).is_err());
            }
            buf[pos] = 0x80;
            assert_eq!((Location::parse(&buf[..len]).unwrap().as_bytes()[pos], Referer::parse(&buf[..len]).unwrap().as_bytes()[pos]), (0x80, 0x80));
            buf[pos] = b'a';
        }
    }
}

#[test]
fn uri_builder_prevalidation_atomicity_and_long_paths() {
    let mut dst = [0xAAu8; 128];
    let mut sink = SliceSink::new(&mut dst);
    let bad = UriBuilder::new().scheme(b"https").host(b"example.com").path(b"/v1/items").query(b"a=1\r\nb=2");
    assert_eq!((bad.write_into(&mut sink), sink.len()), (Err(UriBuildError::InvalidControlByte), 0));
    assert!(dst.iter().all(|&b| b == 0xAA));

    let mut path_buf = [b'p'; 301];
    path_buf[0] = b'/';
    let mut big = [0u8; 512];
    let written = UriBuilder::new().scheme(b"https").host(b"::1").port(8443).path(&path_buf).query(b"k=v").write_slice(&mut big).unwrap();
    assert!(written.starts_with(b"https://[::1]:8443/ppp") && written.ends_with(b"?k=v"));
}

#[test]
fn trace_context_parse_boundaries_and_error_precedence() {
    let tp = Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap();
    assert_eq!((tp.version, tp.trace_flags), (0, 1));
    for (bad, err) in [
        (b"00-4BF92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".as_slice(), TraceContextError::InvalidHex),
        (b"00-00000000000000000000000000000000-00f067aa0ba902b7-01", TraceContextError::ZeroTraceId),
        (b"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01", TraceContextError::ZeroParentId),
    ] {
        assert_eq!(Traceparent::parse(bad), Err(err));
    }
    assert_eq!((Tracestate::parse(b"vendor1=val1, tenant@vendor2=val_2 , empty_ok , a=1"), Tracestate::parse(b"BadKey=val")), (Err(TraceContextError::InvalidValue), Err(TraceContextError::InvalidKey)));
    assert!(Tracestate::parse(b"k=v\r\n").is_err());
    let valid = Tracestate::parse(b"congo=t61rcWkgMzE, rojo@tenant1=1234567890abcdef, vend_3=a b c").unwrap();
    assert_eq!((valid.get(b"congo"), valid.get(b"rojo@tenant1"), valid.get(b"vend_3")), (Some(b"t61rcWkgMzE".as_slice()), Some(b"1234567890abcdef".as_slice()), Some(b"a b c".as_slice())));
}

#[test]
fn scan_clean_quoted_and_relaxed_response_validation_boundaries() {
    let cfg = SecureConfig::default().with_allow_relaxed_header_values(true);
    let prefix = b"HTTP/1.1 200 OK\r\nx-relaxed: ";
    for len in [1usize, 7, 8, 15, 16, 17, 31, 32, 33, 64, 128] {
        let mut raw = [b'v'; 200];
        raw[..prefix.len()].copy_from_slice(prefix);
        let (v_start, v_end) = (prefix.len(), prefix.len() + len);
        raw[v_end..v_end + 4].copy_from_slice(b"\r\n\r\n");
        let hdr = [Header { name: Span { off: 17, len: 9 }, value: Span { off: v_start as u32, len: len as u32 } }];
        assert!(validate_response_headers(&raw[..v_end + 4], &hdr, &cfg, 1, Some(200)).is_ok());
        for pos in [0, len / 2, len - 1] {
            raw[v_start + pos] = 0x01;
            assert!(validate_response_headers(&raw[..v_end + 4], &hdr, &cfg, 1, Some(200)).is_ok());
            for bad in [0x00u8, 0x0a, 0x0d] {
                raw[v_start + pos] = bad;
                assert_eq!(validate_response_headers(&raw[..v_end + 4], &hdr, &cfg, 1, Some(200)), Err(SecureError::MalformedHeaderValue));
            }
            raw[v_start + pos] = b'v';
        }
    }
}

#[test]
fn percent_encode_and_query_helpers_coalescing_boundaries() {
    for &inp in &[b"".as_slice(), b"clean_ascii_1234567890", b"a b c d e f g h i j k l m n o p q r s t u v w x y z 0 1 2 3 4 5 6 7 8 9", b"hello world/foo?bar=1&baz=a+b%20c~d-e_f.g", "héllo wörld ✓ 2026".as_bytes()]
    {
        let mut a = [0u8; 512];
        let mut sa = SliceSink::new(&mut a);
        let encoded_a = match percent_encode(inp, EncodeSet::Unreserved, &mut sa).unwrap() {
            Decoded::Borrowed(s) => s,
            Decoded::Written(n) => &sa.as_slice()[..n],
        };
        assert_eq!(encoded_a, enc_into::<512, _>(|s| encode_query_component(inp, s)).as_slice());
    }
    assert_eq!(enc_into::<256, _>(|s| encode_query_pairs(&[(b"page", b"1"), (b"q", b"hello world/100%"), (b"sort", b"desc")], s)), b"page=1&q=hello%20world%2F100%25&sort=desc");
    let mut ebuf = [0u8; 256];
    let mut esink = SliceSink::new(&mut ebuf);
    QueryEncoder::new(&mut esink).pair(b"page", b"1").unwrap().pair(b"q", b"hello world/100%").unwrap().flag(b"raw").unwrap();
    assert_eq!(esink.as_slice(), b"page=1&q=hello%20world%2F100%25&raw");
    assert_eq!(enc_into::<256, _>(|s| encode_ext_value(b"UTF-8", Some(b"en"), "report 2026 ✓.pdf".as_bytes(), s)), b"UTF-8'en'report%202026%20%E2%9C%93.pdf");
}

#[test]
fn huffman_long_decode_4way_boundaries() {
    let plain: [u8; 300] = core::array::from_fn(|i| b'a' + (i % 26) as u8);
    let (mut enc, mut dec) = ([0u8; 512], [0u8; 512]);
    for len in [1usize, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 255, 256, 300] {
        let enc_len = huffman_encode_into_slice(&plain[..len], &mut enc).unwrap();
        let dec_len = huffman_decode_into_slice(&enc[..enc_len], &mut dec).unwrap();
        assert_eq!(&dec[..dec_len], &plain[..len]);
    }
}

#[test]
fn digest_trusted_iter_and_flattened_encoders() {
    let cd = ContentDigest::parse(b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:, sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:").unwrap();
    assert_eq!(
        (cd.get(b"sha-256"), cd.get(b"sha-512"), cd.get(b"missing")),
        (Some(b"X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=".as_slice()), Some(b"WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==".as_slice()), None)
    );
    assert_eq!(
        enc_into::<256, _>(|s| encode_digests(&[DigestEntry { algorithm: b"sha-256", value: b"X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=" }, DigestEntry { algorithm: b"blake2b-256", value: b"AAAA" }], s)),
        b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:, blake2b-256=:AAAA:"
    );

    let wd = WantContentDigest::parse(b"sha-512=10, sha-256=5, custom-alg=0").unwrap();
    assert_eq!((wd.get(b"sha-512"), wd.get(b"sha-256"), wd.get(b"custom-alg"), wd.get(b"missing")), (Some(10), Some(5), Some(0), None));
    assert_eq!(enc_into::<128, _>(|s| encode_want_digests(&[DigestPreference { algorithm: b"sha-512", weight: 10 }, DigestPreference { algorithm: b"sha-256", weight: 5 }], s)), b"sha-512=10, sha-256=5");
    assert!(encode_want_digests(&[DigestPreference { algorithm: b"sha-256", weight: 11 }], &mut SliceSink::new(&mut [0u8; 64])).is_err());
}

#[test]
fn ext_value_decode_pure_ascii_and_utf8_percent_coalescing() {
    let cd_ascii = parse_content_disposition(b"attachment; filename*=UTF-8''quarterly_report_2026_final_v2.pdf").unwrap();
    assert_eq!(enc_into::<128, _>(|s| cd_ascii.filename_ext.unwrap().decode(s)), b"quarterly_report_2026_final_v2.pdf");
    let cd_utf8 = parse_content_disposition(b"attachment; filename*=UTF-8'en'report%202026%20%E2%9C%93%20%C3%A9t%C3%A9%20final.pdf").unwrap();
    assert_eq!(enc_into::<128, _>(|s| cd_utf8.filename_ext.unwrap().decode(s)), "report 2026 ✓ été final.pdf".as_bytes());
    let cd_bad = parse_content_disposition(b"attachment; filename*=UTF-8''ok%FFbad").unwrap();
    let mut out = [0u8; 64];
    let mut sink = SliceSink::new(&mut out);
    assert_eq!((cd_bad.filename_ext.unwrap().decode(&mut sink), sink.len()), (Err(DispositionError::InvalidUtf8), 0));
}

#[test]
fn csp_vectorized_parse_get_b64_precedence_and_builder() {
    let csp = ContentSecurityPolicy::parse(
        b"default-src 'none'; script-src 'self' 'nonce-YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4' 'strict-dynamic'; img-src 'self' data: https://cdn.example.com; frame-ancestors 'none'; upgrade-insecure-requests",
    )
    .unwrap();
    let policy = csp.first_policy();
    assert_eq!(
        (
            policy.get(CspDirective::FrameAncestors).map(|d| d.value),
            policy.get(CspDirective::UpgradeInsecureRequests).map(|d| d.value),
            policy.get_name(b"FRAME-ANCESTORS").map(|d| d.value),
            policy.get_name(b"missing-dir")
        ),
        (Some(b"'none'".as_slice()), Some(b"".as_slice()), Some(b"'none'".as_slice()), None)
    );
    let mut cbuf = [0u8; 256];
    let mut csink = SliceSink::new(&mut cbuf);
    CspBuilder::new(&mut csink)
        .directive(CspDirective::DefaultSrc, &[CspSource::Keyword(CspKeyword::None)])
        .unwrap()
        .directive(CspDirective::ScriptSrc, &[CspSource::Keyword(CspKeyword::Self_), CspSource::Nonce(b"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4")])
        .unwrap()
        .flag(CspDirective::UpgradeInsecureRequests)
        .unwrap();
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
    let heap_req = RequestHead::with_uri_builder(b"GET", &UriBuilder::new().scheme(b"https").host(b"api.example.com").port(8443).path(b"/v2/orders/12345/items").query(b"limit=50&cursor=abc_123"), &cfg).unwrap();
    assert_eq!((inline_req.target(), heap_req.target()), (b"/v2/orders/12345?limit=50".as_slice(), b"https://api.example.com:8443/v2/orders/12345/items?limit=50&cursor=abc_123".as_slice()));
}
