use marbhttp_header_secure::{
    auth::{encode_challenge, parse_authorization, parse_challenges, AuthError, AuthParam, AuthPayload, AuthScheme, Credentials},
    host_valid, validate_preparsed_request_headers, validate_preparsed_response_headers, validate_request_headers_strict, FramingState, Header, SecureConfig, SecureError, SliceSink, Span,
};

fn build_req_with_headers(method: &[u8], path: &[u8], ver: u8, headers: &[(&[u8], &[u8])]) -> (Vec<u8>, Span, Span, Vec<Header>) {
    let mut buf = Vec::new();
    let ms = Span { off: 0, len: method.len() as u32 };
    buf.extend_from_slice(method);
    buf.push(b' ');
    let ps = Span { off: buf.len() as u32, len: path.len() as u32 };
    buf.extend_from_slice(path);
    buf.extend_from_slice(if ver == 1 { b" HTTP/1.1\r\n" } else { b" HTTP/1.0\r\n" });
    let mut hs = Vec::with_capacity(headers.len());
    for &(k, v) in headers {
        let no = buf.len() as u32;
        buf.extend_from_slice(k);
        buf.extend_from_slice(b": ");
        let vo = buf.len() as u32;
        buf.extend_from_slice(v);
        buf.extend_from_slice(b"\r\n");
        hs.push(Header { name: Span { off: no, len: k.len() as u32 }, value: Span { off: vo, len: v.len() as u32 } });
    }
    buf.extend_from_slice(b"\r\n");
    (buf, ms, ps, hs)
}

#[test]
fn auth_digest_and_multi_challenge_edge_cases() {
    // Full RFC 7616 Digest header with quoted, unquoted, long (>64B), escaped, BWS, and extra commas.
    let digest = concat!(
        "Digest username=\"Mufasa\\\"Jr\\\\1\", realm = \"http-auth@example.org\", ",
        "uri=\"/dir/index.html\", , algorithm=SHA-256, ",
        "nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v0123456789abcdef0123456789\", ",
        "nc = 00000001, cnonce=\"f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ\", ",
        "qop=auth, response=\"753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1\", ",
        "very-long-custom-param-name-exceeding-16-bytes=long-unquoted-token-value-1234567890, "
    );
    let Credentials::Digest(it) = parse_authorization(digest.as_bytes()).unwrap() else { panic!("expected Digest") };
    let params: Vec<AuthParam<'_>> = it.collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(params.len(), 10);
    assert_eq!((params[0].name, params[0].value, params[0].quoted), (b"username".as_slice(), b"Mufasa\\\"Jr\\\\1".as_slice(), true));
    assert_eq!((params[1].name, params[1].value, params[1].quoted), (b"realm".as_slice(), b"http-auth@example.org".as_slice(), true));
    assert_eq!((params[3].name, params[3].value, params[3].quoted), (b"algorithm".as_slice(), b"SHA-256".as_slice(), false));
    assert_eq!((params[5].name, params[5].value, params[5].quoted), (b"nc".as_slice(), b"00000001".as_slice(), false));
    assert_eq!((params[9].name, params[9].value, params[9].quoted), (b"very-long-custom-param-name-exceeding-16-bytes".as_slice(), b"long-unquoted-token-value-1234567890".as_slice(), false));

    // Control byte precedence over syntax errors.
    assert_eq!(parse_authorization(b"Digest bad=\x00"), Err(AuthError::InvalidControlByte));
    assert_eq!(parse_authorization(b"Digest realm=\"ok\r\n\""), Err(AuthError::InvalidControlByte));
    assert_eq!(parse_authorization(b"Bearer bad token\x07"), Err(AuthError::InvalidControlByte));
    assert_eq!(parse_authorization(b"Basic bad!\x7f"), Err(AuthError::InvalidControlByte));
    assert_eq!(parse_challenges(b"Basic realm=\"ok\", Bearer error=\"x\n\"").next(), Some(Err(AuthError::InvalidControlByte)));

    // Unterminated quote and trailing lone backslash.
    assert_eq!(parse_authorization(b"Digest realm=\"unterminated"), Err(AuthError::InvalidParam));
    assert_eq!(parse_authorization(b"Digest realm=\"abc\\"), Err(AuthError::InvalidParam));
    assert_eq!(parse_authorization(b"Digest realm=\"0123456789abcdef\\"), Err(AuthError::InvalidParam));

    // Multi-challenge with Empty, Token68 (with ==), and Params + custom scheme.
    let multi = b"Negotiate, CustomTok abcDEF0123456789-_~+/==, Basic realm=\"api\", charset=\"UTF-8\", Bearer error=\"invalid_token\", error_description=\"expired token\", Digest realm=\"r\", qop=\"auth, auth-int\", algorithm=SHA-256";
    let chs = parse_challenges(multi).collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(chs.len(), 5);
    assert_eq!(chs[0].scheme, AuthScheme::Other(b"Negotiate"));
    assert!(matches!(chs[0].payload, AuthPayload::Empty));
    assert_eq!(chs[1].scheme, AuthScheme::Other(b"CustomTok"));
    assert!(matches!(chs[1].payload, AuthPayload::Token68(b"abcDEF0123456789-_~+/==")));
    assert_eq!(chs[2].scheme, AuthScheme::Basic);
    let AuthPayload::Params(p2) = chs[2].payload else { panic!("expected params") };
    assert_eq!(p2.collect::<Result<Vec<_>, _>>().unwrap().len(), 2);
    assert_eq!(chs[3].scheme, AuthScheme::Bearer);
    let AuthPayload::Params(p3) = chs[3].payload else { panic!("expected params") };
    assert_eq!(p3.collect::<Result<Vec<_>, _>>().unwrap().len(), 2);
    assert_eq!(chs[4].scheme, AuthScheme::Digest);
    let AuthPayload::Params(p4) = chs[4].payload else { panic!("expected params") };
    assert_eq!(p4.collect::<Result<Vec<_>, _>>().unwrap().len(), 3);

    // encode_challenge clean fast path (including 8..15B SWAR and >=16B SIMD), escaped slow path, CTL rejection, and rollback.
    let mut out = [0u8; 256];
    let mut sink = SliceSink::new(&mut out);
    let clean_params: &[(&[u8], &[u8])] = &[(b"realm", b"example.com"), (b"qop", b"auth,auth-int"), (b"nonce", b"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v")];
    let n = encode_challenge(AuthScheme::Digest, clean_params, &mut sink).unwrap();
    assert_eq!(&sink.as_slice()[..n], b"Digest realm=\"example.com\", qop=\"auth,auth-int\", nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\"");

    let mut out2 = [0u8; 128];
    let mut sink2 = SliceSink::new(&mut out2);
    encode_challenge(AuthScheme::Basic, &[(b"realm", b"a\"b\\c")], &mut sink2).unwrap();
    assert_eq!(sink2.as_slice(), b"Basic realm=\"a\\\"b\\\\c\"");

    let mut out3 = [0u8; 128];
    let mut sink3 = SliceSink::new(&mut out3);
    assert_eq!(encode_challenge(AuthScheme::Basic, &[(b"realm", b"bad\r\n")], &mut sink3), Err(AuthError::InvalidControlByte));
    assert!(sink3.as_slice().is_empty());

    let mut tiny = [0u8; 10];
    let mut tiny_sink = SliceSink::new(&mut tiny);
    assert_eq!(encode_challenge(AuthScheme::Digest, clean_params, &mut tiny_sink), Err(AuthError::BufferTooSmall));
    assert!(tiny_sink.as_slice().is_empty());
}

#[test]
fn long_path_boundaries_and_invalid_byte_detection() {
    let cfg = SecureConfig::default();
    let br_cfg = SecureConfig::new().with_allow_browser_target(true);
    for len in [1usize, 2, 15, 16, 17, 31, 32, 33, 62, 63, 64, 65, 127, 128, 129, 256] {
        let mut path = vec![b'a'; len];
        path[0] = b'/';
        if len >= 4 {
            path[len - 2] = b'-';
            path[len - 1] = b'9';
        }
        let (buf, ms, ps, hs) = build_req_with_headers(b"GET", &path, 1, &[(b"Host", b"www.example.com")]);
        let m1 = validate_preparsed_request_headers(&buf, &hs, &cfg, Some(ps), 1, Some(ms)).unwrap();
        let m2 = validate_request_headers_strict(&buf, &hs, &cfg, Some(ps), 1, Some(ms)).unwrap();
        assert_eq!(m1, m2);

        // Inject an invalid byte at key boundaries inside the path.
        if len >= 2 {
            for &bad_pos in &[1usize, len / 2, len - 1] {
                let mut bad = path.clone();
                bad[bad_pos] = b' ';
                let (bbuf, bms, bps, bhs) = build_req_with_headers(b"GET", &bad, 1, &[(b"Host", b"www.example.com")]);
                assert_eq!(validate_preparsed_request_headers(&bbuf, &bhs, &cfg, Some(bps), 1, Some(bms)), Err(SecureError::MalformedRequestTarget));
                assert_eq!(validate_request_headers_strict(&bbuf, &bhs, &cfg, Some(bps), 1, Some(bms)), Err(SecureError::MalformedRequestTarget));
            }
        }
        // Percent-encoded and browser-target characters in long paths (>64B).
        if len >= 65 {
            let mut pct = path.clone();
            pct[20..23].copy_from_slice(b"%2F");
            pct[60] = b'?';
            let (pbuf, pms, pps, phs) = build_req_with_headers(b"GET", &pct, 1, &[(b"Host", b"www.kittyhell.com")]);
            assert!(validate_preparsed_request_headers(&pbuf, &phs, &cfg, Some(pps), 1, Some(pms)).is_ok());

            let mut brp = path.clone();
            brp[32] = b'|';
            let (brbuf, brms, brps, brhs) = build_req_with_headers(b"GET", &brp, 1, &[(b"Host", b"www.kittyhell.com")]);
            assert_eq!(validate_preparsed_request_headers(&brbuf, &brhs, &cfg, Some(brps), 1, Some(brms)), Err(SecureError::MalformedRequestTarget));
            assert!(validate_preparsed_request_headers(&brbuf, &brhs, &br_cfg, Some(brps), 1, Some(brms)).is_ok());
        }
    }
    // Reject protocol-relative //path even when >= 16B.
    let (buf, ms, ps, hs) = build_req_with_headers(b"GET", b"//evil.example.com/path/longer/than/16", 1, &[(b"Host", b"www.example.com")]);
    assert_eq!(validate_preparsed_request_headers(&buf, &hs, &cfg, Some(ps), 1, Some(ms)), Err(SecureError::MalformedRequestTarget));
}

#[test]
fn host_valid_dot_and_length_boundary_edge_cases() {
    for len in 1usize..=35 {
        let valid = vec![b'a'; len];
        assert!(host_valid(&valid), "len={len}");

        // Leading dot must be rejected; single trailing dot (FQDN root) is allowed for len >= 2,
        // while double trailing dot must be rejected.
        let mut lead = valid.clone();
        lead[0] = b'.';
        assert!(!host_valid(&lead), "leading dot len={len}");
        let mut trail = valid.clone();
        trail[len - 1] = b'.';
        assert_eq!(host_valid(&trail), len >= 2, "trailing dot len={len}");
        if len >= 2 {
            let mut trail2 = valid.clone();
            trail2[len - 2] = b'.';
            trail2[len - 1] = b'.';
            assert!(!host_valid(&trail2), "double trailing dot len={len}");
        }

        // Single interior dot is valid.
        if len >= 3 {
            let mut one_dot = valid.clone();
            one_dot[len / 2] = b'.';
            assert!(host_valid(&one_dot), "single dot len={len}");
        }
        // Adjacent double dot at EVERY index must be rejected (covers 7-8 and 15-16 boundaries).
        if len >= 4 {
            for pos in 1..len - 2 {
                let mut dbl = valid.clone();
                dbl[pos] = b'.';
                dbl[pos + 1] = b'.';
                assert!(!host_valid(&dbl), "double dot at pos={pos} len={len}");
            }
        }
    }
    // Ports, digits, hyphens, IPv4, IPv6.
    for ok in [b"example.com:".as_slice(), b"example.com:80", b"api-01.example.com:65535", b"127.0.0.1:8080", b"[::1]", b"[2001:db8::1]:8443", b"a.b-c.d", b"WWW.KITTYHELL.COM"] {
        assert!(host_valid(ok), "expected valid host {:?}", core::str::from_utf8(ok));
    }
    for bad in [b"".as_slice(), b".", b"..", b"a..b", b"example.com:abc", b"example.com:65536", b"bad host.com", b"bad/host.com", b"www.ex..ample.com"] {
        assert!(!host_valid(bad), "expected invalid host {:?}", core::str::from_utf8(bad));
    }
}

#[test]
fn fused_vs_unfused_request_and_response_parity() {
    let cfg = SecureConfig::default();
    type Case<'a> = (&'a [u8], &'a [u8], u8, &'a [(&'a [u8], &'a [u8])]);
    let cases: &[Case<'_>] = &[
        (b"GET", b"/wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg", 1, &[(b"Host", b"www.kittyhell.com"), (b"Connection", b"keep-alive"), (b"Accept", b"*/*")]),
        (b"POST", b"/api/v1/submit", 1, &[(b"Host", b"api.example.com"), (b"Content-Length", b"42"), (b"Connection", b"close")]),
        (b"POST", b"/upload", 1, &[(b"Host", b"api.example.com"), (b"Transfer-Encoding", b"chunked")]),
        (b"GET", b"/", 1, &[(b"Host", b"example.com"), (b"Upgrade", b"h2c"), (b"HTTP2-Settings", b"AAMAAABkAAQAAP__"), (b"Connection", b"Upgrade, HTTP2-Settings")]),
        (b"POST", b"/expect", 1, &[(b"Host", b"example.com"), (b"Expect", b"100-continue"), (b"Content-Length", b"0")]),
    ];
    for &(method, path, ver, hdrs) in cases {
        let (buf, ms, ps, hs) = build_req_with_headers(method, path, ver, hdrs);
        let m_pre = validate_preparsed_request_headers(&buf, &hs, &cfg, Some(ps), ver, Some(ms)).unwrap();
        let m_str = validate_request_headers_strict(&buf, &hs, &cfg, Some(ps), ver, Some(ms)).unwrap();
        assert_eq!(m_pre, m_str);

        let mut fr = FramingState::new(&cfg);
        fr.headers_no_underscores(&buf, &hs, ver);
        let m_fr = fr.finish(&buf, Some(ms), Some(ps), ver, None).unwrap();
        assert_eq!(m_pre, m_fr);

        if let Some((host_p, cl_val, rem, fl)) = FramingState::_scan_fused_fast::<false>(&buf, &hs, ver, 0, &cfg)
            && rem == 0
        {
            assert_eq!((fl & 4 != 0).then_some(cl_val), m_pre.content_length);
            assert_eq!(fl & 8 != 0, m_pre.is_chunked);
            let fused_host = (fl & 16 != 0).then_some(Span { off: host_p as u32, len: (host_p >> 32) as u32 });
            assert_eq!(fused_host, m_pre.host);
        }
    }

    // Response framing parity (200 with CL, 204 rejecting CL, 304 rejecting TE).
    let (rbuf, _, _, rhs) = build_req_with_headers(b"HTTP/1.1", b"200", 1, &[(b"Content-Length", b"128"), (b"Connection", b"keep-alive")]);
    let rm_200 = validate_preparsed_response_headers(&rbuf, &rhs, &cfg, 1, Some(200)).unwrap();
    assert_eq!(rm_200.content_length, Some(128));
    assert_eq!(validate_preparsed_response_headers(&rbuf, &rhs, &cfg, 1, Some(204)), Err(SecureError::UnexpectedBody));
    assert!(FramingState::_scan_fused_fast::<true>(&rbuf, &rhs, 1, 204, &cfg).is_none());
    let (_, cl_200, _, fl_200) = FramingState::_scan_fused_fast::<true>(&rbuf, &rhs, 1, 200, &cfg).unwrap();
    assert_eq!((fl_200 & 4 != 0, cl_200), (true, 128));

    // Adversarial: duplicate Host, CL+TE conflict, malformed Host, underscore header.
    let (dup_h, ms, ps, hs) = build_req_with_headers(b"GET", b"/", 1, &[(b"Host", b"a.com"), (b"Host", b"b.com")]);
    assert_eq!(validate_preparsed_request_headers(&dup_h, &hs, &cfg, Some(ps), 1, Some(ms)), Err(SecureError::DuplicateHost));
    assert!(FramingState::_scan_fused_fast::<false>(&dup_h, &hs, 1, 0, &cfg).is_none());

    let (cl_te, ms, ps, hs) = build_req_with_headers(b"POST", b"/", 1, &[(b"Host", b"a.com"), (b"Content-Length", b"5"), (b"Transfer-Encoding", b"chunked")]);
    assert_eq!(validate_preparsed_request_headers(&cl_te, &hs, &cfg, Some(ps), 1, Some(ms)), Err(SecureError::ContentLengthAndTransferEncoding));
    assert!(FramingState::_scan_fused_fast::<false>(&cl_te, &hs, 1, 0, &cfg).is_none());
}
