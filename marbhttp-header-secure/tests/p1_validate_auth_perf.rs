use marbhttp_header_secure::{
    auth::{encode_challenge, parse_authorization, parse_challenges, AuthError, AuthParam, AuthPayload, AuthScheme, Credentials},
    compact_items, host_valid, validate_preparsed_request_headers, validate_preparsed_response_headers, validate_request_headers_strict, FramingState, Header, SecureConfig, SecureError, SliceSink, Span,
};

compact_items! {
    fn build_req_with_headers(method: &[u8], path: &[u8], ver: u8, headers: &[(&[u8], &[u8])]) -> (Vec<u8>, Span, Span, Vec<Header>) {
        let (mut buf, ms) = (Vec::new(), Span { off: 0, len: method.len() as u32 });
        buf.extend_from_slice(method); buf.push(b' ');
        let ps = Span { off: buf.len() as u32, len: path.len() as u32 };
        buf.extend_from_slice(path); buf.extend_from_slice(if ver == 1 { b" HTTP/1.1\r\n" } else { b" HTTP/1.0\r\n" });
        let mut hs = Vec::with_capacity(headers.len());
        for &(k, v) in headers {
            let no = buf.len() as u32; buf.extend_from_slice(k); buf.extend_from_slice(b": ");
            let vo = buf.len() as u32; buf.extend_from_slice(v); buf.extend_from_slice(b"\r\n");
            hs.push(Header { name: Span { off: no, len: k.len() as u32 }, value: Span { off: vo, len: v.len() as u32 } });
        }
        buf.extend_from_slice(b"\r\n"); (buf, ms, ps, hs)
    }

    #[test]
    fn auth_digest_and_multi_challenge_edge_cases() {
        let digest = concat!("Digest username=\"Mufasa\\\"Jr\\\\1\", realm = \"http-auth@example.org\", ", "uri=\"/dir/index.html\", , algorithm=SHA-256, ", "nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v0123456789abcdef0123456789\", ", "nc = 00000001, cnonce=\"f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ\", ", "qop=auth, response=\"753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1\", ", "very-long-custom-param-name-exceeding-16-bytes=long-unquoted-token-value-1234567890, ");
        let Credentials::Digest(it) = parse_authorization(digest.as_bytes()).unwrap() else { panic!("expected Digest") };
        let p: Vec<AuthParam<'_>> = it.collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!((p.len(), (p[0].name, p[0].value, p[0].quoted), (p[1].name, p[1].value, p[1].quoted), (p[3].name, p[3].value, p[3].quoted), (p[5].name, p[5].value, p[5].quoted), (p[9].name, p[9].value, p[9].quoted)), (10, (b"username".as_slice(), b"Mufasa\\\"Jr\\\\1".as_slice(), true), (b"realm".as_slice(), b"http-auth@example.org".as_slice(), true), (b"algorithm".as_slice(), b"SHA-256".as_slice(), false), (b"nc".as_slice(), b"00000001".as_slice(), false), (b"very-long-custom-param-name-exceeding-16-bytes".as_slice(), b"long-unquoted-token-value-1234567890".as_slice(), false)));
        for &(raw, err) in &[(b"Digest bad=\x00".as_slice(), AuthError::InvalidControlByte), (b"Digest realm=\"ok\r\n\"", AuthError::InvalidControlByte), (b"Bearer bad token\x07", AuthError::InvalidControlByte), (b"Basic bad!\x7f", AuthError::InvalidControlByte), (b"Digest realm=\"unterminated", AuthError::InvalidParam), (b"Digest realm=\"abc\\", AuthError::InvalidParam), (b"Digest realm=\"0123456789abcdef\\", AuthError::InvalidParam)] {
            assert_eq!(parse_authorization(raw), Err(err));
        }
        assert_eq!(parse_challenges(b"Basic realm=\"ok\", Bearer error=\"x\n\"").next(), Some(Err(AuthError::InvalidControlByte)));
        let chs = parse_challenges(b"Negotiate, CustomTok abcDEF0123456789-_~+/==, Basic realm=\"api\", charset=\"UTF-8\", Bearer error=\"invalid_token\", error_description=\"expired token\", Digest realm=\"r\", qop=\"auth, auth-int\", algorithm=SHA-256").collect::<Result<Vec<_>, _>>().unwrap();
        let (AuthPayload::Params(p2), AuthPayload::Params(p3), AuthPayload::Params(p4)) = (chs[2].payload, chs[3].payload, chs[4].payload) else { panic!("expected params") };
        assert_eq!((chs.len(), chs[0].scheme, chs[1].scheme, chs[2].scheme, chs[3].scheme, chs[4].scheme, p2.collect::<Result<Vec<_>, _>>().unwrap().len(), p3.collect::<Result<Vec<_>, _>>().unwrap().len(), p4.collect::<Result<Vec<_>, _>>().unwrap().len()), (5, AuthScheme::Other(b"Negotiate"), AuthScheme::Other(b"CustomTok"), AuthScheme::Basic, AuthScheme::Bearer, AuthScheme::Digest, 2, 2, 3));
        assert!(matches!(chs[0].payload, AuthPayload::Empty) && matches!(chs[1].payload, AuthPayload::Token68(b"abcDEF0123456789-_~+/==")));
        let (mut out, mut out2, mut out3, mut tiny) = ([0u8; 256], [0u8; 128], [0u8; 128], [0u8; 10]);
        let (mut sink, mut sink2, mut sink3, mut tsink) = (SliceSink::new(&mut out), SliceSink::new(&mut out2), SliceSink::new(&mut out3), SliceSink::new(&mut tiny));
        let clean_params: &[(&[u8], &[u8])] = &[(b"realm", b"example.com"), (b"qop", b"auth,auth-int"), (b"nonce", b"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v")];
        let n = encode_challenge(AuthScheme::Digest, clean_params, &mut sink).unwrap();
        assert_eq!(&sink.as_slice()[..n], b"Digest realm=\"example.com\", qop=\"auth,auth-int\", nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\"");
        encode_challenge(AuthScheme::Basic, &[(b"realm", b"a\"b\\c")], &mut sink2).unwrap(); assert_eq!(sink2.as_slice(), b"Basic realm=\"a\\\"b\\\\c\"");
        assert_eq!((encode_challenge(AuthScheme::Basic, &[(b"realm", b"bad\r\n")], &mut sink3), sink3.as_slice().is_empty()), (Err(AuthError::InvalidControlByte), true));
        assert_eq!((encode_challenge(AuthScheme::Digest, clean_params, &mut tsink), tsink.as_slice().is_empty()), (Err(AuthError::BufferTooSmall), true));
    }

    #[test]
    fn long_path_boundaries_and_invalid_byte_detection() {
        let (cfg, br_cfg) = (SecureConfig::default(), SecureConfig::new().with_allow_browser_target(true));
        for len in [1usize, 2, 15, 16, 17, 31, 32, 33, 62, 63, 64, 65, 127, 128, 129, 256] {
            let mut path = vec![b'a'; len]; path[0] = b'/'; if len >= 4 { (path[len - 2], path[len - 1]) = (b'-', b'9'); }
            let (buf, ms, ps, hs) = build_req_with_headers(b"GET", &path, 1, &[(b"Host", b"www.example.com")]);
            assert_eq!(validate_preparsed_request_headers(&buf, &hs, &cfg, Some(ps), 1, Some(ms)).unwrap(), validate_request_headers_strict(&buf, &hs, &cfg, Some(ps), 1, Some(ms)).unwrap());
            if len >= 2 {
                for &bad_pos in &[1usize, len / 2, len - 1] {
                    let mut bad = path.clone(); bad[bad_pos] = b' ';
                    let (bbuf, bms, bps, bhs) = build_req_with_headers(b"GET", &bad, 1, &[(b"Host", b"www.example.com")]);
                    assert_eq!((validate_preparsed_request_headers(&bbuf, &bhs, &cfg, Some(bps), 1, Some(bms)), validate_request_headers_strict(&bbuf, &bhs, &cfg, Some(bps), 1, Some(bms))), (Err(SecureError::MalformedRequestTarget), Err(SecureError::MalformedRequestTarget)));
                }
            }
            if len >= 65 {
                let (mut pct, mut brp) = (path.clone(), path.clone()); pct[20..23].copy_from_slice(b"%2F"); pct[60] = b'?'; brp[32] = b'|';
                let (pbuf, pms, pps, phs) = build_req_with_headers(b"GET", &pct, 1, &[(b"Host", b"www.kittyhell.com")]);
                let (brbuf, brms, brps, brhs) = build_req_with_headers(b"GET", &brp, 1, &[(b"Host", b"www.kittyhell.com")]);
                assert!(validate_preparsed_request_headers(&pbuf, &phs, &cfg, Some(pps), 1, Some(pms)).is_ok() && validate_preparsed_request_headers(&brbuf, &brhs, &cfg, Some(brps), 1, Some(brms)) == Err(SecureError::MalformedRequestTarget) && validate_preparsed_request_headers(&brbuf, &brhs, &br_cfg, Some(brps), 1, Some(brms)).is_ok());
            }
        }
        let (buf, ms, ps, hs) = build_req_with_headers(b"GET", b"//evil.example.com/path/longer/than/16", 1, &[(b"Host", b"www.example.com")]);
        assert_eq!(validate_preparsed_request_headers(&buf, &hs, &cfg, Some(ps), 1, Some(ms)), Err(SecureError::MalformedRequestTarget));
    }

    #[test]
    fn host_valid_dot_and_length_boundary_edge_cases() {
        for len in 1usize..=35 {
            let valid = vec![b'a'; len]; assert!(host_valid(&valid), "len={len}");
            let (mut lead, mut trail) = (valid.clone(), valid.clone()); (lead[0], trail[len - 1]) = (b'.', b'.');
            assert!(!host_valid(&lead) && host_valid(&trail) == (len >= 2));
            if len >= 2 { let mut t2 = valid.clone(); (t2[len - 2], t2[len - 1]) = (b'.', b'.'); assert!(!host_valid(&t2)); }
            if len >= 3 { let mut d1 = valid.clone(); d1[len / 2] = b'.'; assert!(host_valid(&d1)); }
            if len >= 4 { for pos in 1..len - 2 { let mut dbl = valid.clone(); (dbl[pos], dbl[pos + 1]) = (b'.', b'.'); assert!(!host_valid(&dbl)); } }
        }
        for ok in [b"example.com:".as_slice(), b"example.com:80", b"api-01.example.com:65535", b"127.0.0.1:8080", b"[::1]", b"[2001:db8::1]:8443", b"a.b-c.d", b"WWW.KITTYHELL.COM"] { assert!(host_valid(ok)); }
        for bad in [b"".as_slice(), b".", b"..", b"a..b", b"example.com:abc", b"example.com:65536", b"bad host.com", b"bad/host.com", b"www.ex..ample.com"] { assert!(!host_valid(bad)); }
    }

    #[test]
    fn fused_vs_unfused_request_and_response_parity() {
        let cfg = SecureConfig::default();
        type Case<'a> = (&'a [u8], &'a [u8], u8, &'a [(&'a [u8], &'a [u8])]);
        for &(method, path, ver, hdrs) in &[
            (b"GET".as_slice(), b"/wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg".as_slice(), 1u8, &[(b"Host".as_slice(), b"www.kittyhell.com".as_slice()), (b"Connection", b"keep-alive"), (b"Accept", b"*/*")][..]),
            (b"POST", b"/api/v1/submit", 1, &[(b"Host", b"api.example.com"), (b"Content-Length", b"42"), (b"Connection", b"close")]),
            (b"POST", b"/upload", 1, &[(b"Host", b"api.example.com"), (b"Transfer-Encoding", b"chunked")]),
            (b"GET", b"/", 1, &[(b"Host", b"example.com"), (b"Upgrade", b"h2c"), (b"HTTP2-Settings", b"AAMAAABkAAQAAP__"), (b"Connection", b"Upgrade, HTTP2-Settings")]),
            (b"POST", b"/expect", 1, &[(b"Host", b"example.com"), (b"Expect", b"100-continue"), (b"Content-Length", b"0")]),
        ] as &[Case<'_>] {
            let (buf, ms, ps, hs) = build_req_with_headers(method, path, ver, hdrs);
            let m_pre = validate_preparsed_request_headers(&buf, &hs, &cfg, Some(ps), ver, Some(ms)).unwrap();
            let mut fr = FramingState::new(&cfg); fr.headers_no_underscores(&buf, &hs, ver);
            assert_eq!((m_pre, m_pre), (validate_request_headers_strict(&buf, &hs, &cfg, Some(ps), ver, Some(ms)).unwrap(), fr.finish(&buf, Some(ms), Some(ps), ver, None).unwrap()));
            if let Some((hp, cl_val, 0, fl)) = FramingState::_scan_fused_fast::<false>(&buf, &hs, ver, 0, &cfg) {
                assert_eq!(((fl & 4 != 0).then_some(cl_val), fl & 8 != 0, (fl & 16 != 0).then_some(Span { off: hp as u32, len: (hp >> 32) as u32 })), (m_pre.content_length, m_pre.is_chunked, m_pre.host));
            }
        }
        let (rbuf, _, _, rhs) = build_req_with_headers(b"HTTP/1.1", b"200", 1, &[(b"Content-Length", b"128"), (b"Connection", b"keep-alive")]);
        assert_eq!((validate_preparsed_response_headers(&rbuf, &rhs, &cfg, 1, Some(200)).unwrap().content_length, validate_preparsed_response_headers(&rbuf, &rhs, &cfg, 1, Some(204)), FramingState::_scan_fused_fast::<true>(&rbuf, &rhs, 1, 204, &cfg)), (Some(128), Err(SecureError::UnexpectedBody), None));
        let (_, cl_200, _, fl_200) = FramingState::_scan_fused_fast::<true>(&rbuf, &rhs, 1, 200, &cfg).unwrap();
        assert_eq!((fl_200 & 4 != 0, cl_200), (true, 128));
        let (dup_h, ms, ps, hs) = build_req_with_headers(b"GET", b"/", 1, &[(b"Host", b"a.com"), (b"Host", b"b.com")]);
        assert_eq!((validate_preparsed_request_headers(&dup_h, &hs, &cfg, Some(ps), 1, Some(ms)), FramingState::_scan_fused_fast::<false>(&dup_h, &hs, 1, 0, &cfg)), (Err(SecureError::DuplicateHost), None));
        let (cl_te, ms, ps, hs) = build_req_with_headers(b"POST", b"/", 1, &[(b"Host", b"a.com"), (b"Content-Length", b"5"), (b"Transfer-Encoding", b"chunked")]);
        assert_eq!((validate_preparsed_request_headers(&cl_te, &hs, &cfg, Some(ps), 1, Some(ms)), FramingState::_scan_fused_fast::<false>(&cl_te, &hs, 1, 0, &cfg)), (Err(SecureError::ContentLengthAndTransferEncoding), None));
    }
}
