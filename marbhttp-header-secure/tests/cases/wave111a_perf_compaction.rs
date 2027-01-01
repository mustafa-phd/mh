use core::net::Ipv6Addr;
#[cfg(feature = "alloc")]
use marbhttp_header_secure::cors;
use marbhttp_header_secure::{base64, client_cert, compression_dict, csp, forwarded, http_sig, redirect, transcode, value_control_free, SliceSink};

#[test]
fn ipv6_direct_parser_matches_stdlib_across_edge_cases() {
    let cases: &[&str] = &[
        "::",
        "::1",
        "1::",
        "2001:db8::1",
        "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
        "fe80::1ff:fe23:4567:890a",
        "::ffff:192.0.2.128",
        "64:ff9b::192.0.2.33",
        "2001:db8:3:4::192.0.2.33",
        "0:0:0:0:0:0:192.0.2.1",
        "1:2:3:4:5:6:1.2.3.4",
        "::0.0.0.0",
        "::255.255.255.255",
        "FFFF:ffff:0000:0001:abcd:EF01:2345:6789",
        // Invalid cases
        "",
        ":",
        ":::",
        "1::2::3",
        "2001:db8:::1",
        "1:2:3:4:5:6:7",
        "1:2:3:4:5:6:7:8:9",
        "1:2:3:4:5:6:7:8::",
        "::1:2:3:4:5:6:7:8",
        "12345::1",
        "2001:db8::g",
        "2001:db8::1:",
        ":2001:db8::1",
        "::ffff:256.0.0.1",
        "::ffff:01.0.0.1",
        "::ffff:1.2.3",
        "::ffff:1.2.3.4.5",
        "::ffff:1.2.3.4:",
        "1:2:3:4:5:6:7:1.2.3.4",
        " 2001:db8::1",
        "2001:db8::1 ",
        "2001:db8::1%eth0",
    ];
    for &s in cases {
        let std_ok = s.parse::<Ipv6Addr>().ok();
        let ours = forwarded::parse_ipv6_addr(s.as_bytes());
        assert_eq!(ours, std_ok, "mismatch for IPv6 input {s:?}");
    }
}

#[test]
fn value_control_free_avx2_chunk_boundaries() {
    for &len in &[0usize, 1, 3, 4, 7, 8, 15, 16, 31, 32, 33, 63, 64, 65, 95, 96, 127, 128, 129, 255, 256, 512, 1024, 2048, 4096] {
        let mut buf = vec![b'a'; len];
        assert!(value_control_free(&buf), "clean len={len}");
        if len > 0 {
            for &pos in &[0, len / 2, len - 1, 31.min(len - 1), 32.min(len - 1), 63.min(len - 1), 64.min(len - 1)] {
                for &bad in &[0x00u8, 0x01, 0x0a, 0x0d, 0x1f, 0x7f] {
                    buf[pos] = bad;
                    assert!(!value_control_free(&buf), "expected false for len={len} pos={pos} bad={bad:#x}");
                }
                buf[pos] = b'\t';
                assert!(value_control_free(&buf), "HTAB allowed at len={len} pos={pos}");
                buf[pos] = 0x80;
                assert!(value_control_free(&buf), "obs-text allowed at len={len} pos={pos}");
                buf[pos] = b'a';
            }
        }
    }
}

#[test]
fn http_sig_trusted_dict_lookup_duplicate_and_escapes() {
    let raw_sig = br#"sig1=:AQID:, sig2=:BAUG:;extra="hello\"world";disp=%"hi%22there", sig1=:BwgJ:"#;
    let sig = http_sig::Signature::parse(raw_sig).unwrap();
    assert_eq!(sig.get(b"sig1").unwrap().value_b64, b"BwgJ");
    assert_eq!(sig.get(b"sig2").unwrap().value_b64, b"BAUG");
    assert!(sig.get(b"missing").is_none());

    let raw_input = br#"sig1=("@method" "@path");created=100;tag="first", sig2=("@authority");created=200, sig1=("@status");created=300;tag="second""#;
    let si = http_sig::SignatureInput::parse(raw_input).unwrap();
    let m1 = si.get(b"sig1").unwrap();
    assert_eq!(m1.params.created, Some(300));
    assert_eq!(m1.params.tag, Some(&b"second"[..]));
    let m2 = si.get(b"sig2").unwrap();
    assert_eq!(m2.params.created, Some(200));
    assert!(si.get(b"nope").is_none());
}

#[cfg(feature = "alloc")]
#[test]
fn cors_vary_mask_all_16_combinations() {
    for mask in 0u8..16 {
        let dec = cors::CorsDecision {
            allow_origin: cors::AccessControlAllowOrigin::Any,
            allow_credentials: false,
            vary_origin: (mask & 1) != 0,
            allow_methods: cors::CorsMethodMask::EMPTY,
            max_age: None,
            allow_headers: &[],
            allow_any_header: false,
            expose_headers: &[],
            vary_request_method: (mask & 2) != 0,
            vary_request_headers: (mask & 4) != 0,
            allow_private_network: false,
            vary_request_private_network: (mask & 8) != 0,
        };
        let mut expected = Vec::new();
        for (bit, name) in [(1u8, &b"Origin"[..]), (2, b"Access-Control-Request-Method"), (4, b"Access-Control-Request-Headers"), (8, b"Access-Control-Request-Private-Network")] {
            if (mask & bit) != 0 {
                if !expected.is_empty() {
                    expected.extend_from_slice(b", ");
                }
                expected.extend_from_slice(name);
            }
        }
        let mut headers = marbhttp_header_secure::HeaderMap::new();
        dec.apply_to_headers(&mut headers).unwrap();
        if expected.is_empty() {
            assert!(headers.get(b"vary").is_none(), "mask={mask}");
        } else {
            assert_eq!(headers.get(b"vary"), Some(expected.as_slice()), "mask={mask}");
        }
    }
}

#[test]
fn transcode_csp_redirect_compression_client_cert_base64_wave111a() {
    assert!(transcode::has_no_transform(b"public, max-age=60, No-Transform"));
    assert!(!transcode::has_no_transform(b"public, foo=\"no-transform\", max-age=60"));
    assert!(!transcode::has_no_transform(b"no-store"));
    assert!(transcode::is_valid_etag(b"\"0123456789abcdef0123456789abcdef\""));
    assert!(!transcode::is_valid_etag(b"\"0123456789\x7fabcdef\""));

    let origin = redirect::parse_uri_origin(b"HTTPS://Example.COM:8443/a/b?c=1#frag").unwrap();
    assert_eq!((origin.scheme, origin.host, origin.port), (&b"HTTPS"[..], &b"Example.COM"[..], Some(8443)));

    let pol = csp::ContentSecurityPolicy::parse(b"default-src 'self'   https://a.example\thttps://b.example; script-src 'nonce-abc'").unwrap();
    assert_eq!(pol.get(csp::CspDirective::ScriptSrc).unwrap().value, &b"'nonce-abc'"[..]);
    assert_eq!(pol.get_name(b"default-src").unwrap().sources().count(), 3);

    let uad = compression_dict::UseAsDictionary::parse(b"match=\"/app/*\", id=\"v1\", type=raw").unwrap();
    let mut enc = [0u8; 128];
    let mut sink = SliceSink::new(&mut enc);
    uad.encode(&mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"match=\"/app/*\", id=\"v1\", type=raw");

    let der = [0x30u8; 128];
    let mut cert_buf = [0u8; 256];
    let mut cert_sink = SliceSink::new(&mut cert_buf);
    client_cert::encode_client_cert(&der, &mut cert_sink).unwrap();
    let parsed = client_cert::ClientCert::parse(cert_sink.as_slice()).unwrap();
    let mut decoded_buf = [0u8; 128];
    let mut decoded_sink = SliceSink::new(&mut decoded_buf);
    parsed.decode_der_into(&mut decoded_sink).unwrap();
    assert_eq!(decoded_sink.as_slice(), &der);

    let mut b64_out = [0u8; 64];
    let n = base64::decode_url_nopad_into(b"SGVsbG8td29ybGRfMTIz", &mut b64_out).unwrap();
    assert_eq!(&b64_out[..n], b"Hello-world_123");
    assert!(base64::decode_url_nopad_into(b"SGVsbG8!d29ybGQ", &mut b64_out).is_none());
}

#[cfg(feature = "alloc")]
#[test]
fn header_map_retain_small_multi_value_and_single_value() {
    let mut m = marbhttp_header_secure::HeaderMap::new();
    m.append(b"x-a", b"1").unwrap();
    m.append(b"set-cookie", b"c1=v1").unwrap();
    m.append(b"host", b"example.com").unwrap();
    m.append(b"set-cookie", b"c2=v2").unwrap();
    m.append(b"x-b", b"2").unwrap();
    m.append(b"set-cookie", b"c3=v3").unwrap();
    m.retain(|name, val| !(name.eq_ignore_ascii_case(b"set-cookie") && val == b"c2=v2") && !name.eq_ignore_ascii_case(b"x-a"));
    assert_eq!(m.len(), 4);
    assert_eq!(m.get(b"host"), Some(&b"example.com"[..]));
    assert_eq!(m.get(b"x-a"), None);
    assert_eq!(m.get(b"x-b"), Some(&b"2"[..]));
    let cookies: Vec<&[u8]> = m.get_all(b"set-cookie").collect();
    assert_eq!(cookies, vec![&b"c1=v1"[..], &b"c3=v3"[..]]);
}
