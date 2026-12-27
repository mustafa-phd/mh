//! HeaderMap and RFC 9651 Structured Field Values integration tests.

#[cfg(feature = "alloc")]
mod header_map {

    extern crate alloc;

    use alloc::{format, vec, vec::Vec};
    use marbhttp_header_secure::{
        encode_http1_request_head, encode_http1_request_head_map, encode_http1_response_head, encode_http1_response_head_map, Header, HeaderMap, Http1EncodeError, KnownHeader, ParseError, SecureConfig, SecureError,
        SliceSink, Span,
    };

    #[test]
    fn empty_and_capacity_and_clear() {
        let mut m = HeaderMap::new();
        assert_eq!(m.len(), 0);
        assert!(
            m.is_empty()
                && !m.contains_key(KnownHeader::Host)
                && !m.contains_key("X-Custom")
                && m.get(KnownHeader::Host).is_none()
                && m.get(b"X-Custom").is_none()
                && m.get_all(KnownHeader::SetCookie).next().is_none()
                && m.iter().next().is_none()
                && !m.remove(KnownHeader::Host)
                && !m.remove("X-Custom")
        );
        let mut cap = HeaderMap::with_capacity(16);
        assert!(cap.is_empty());
        cap.insert(KnownHeader::Host, b"example.com").unwrap();
        cap.insert("X-Trace-Id", b"abc-123").unwrap();
        assert_eq!(cap.len(), 2);
        cap.clear();
        assert_eq!(cap.len(), 0);
        assert!(cap.is_empty() && !cap.contains_key(KnownHeader::Host) && !cap.contains_key("x-trace-id") && cap.iter().count() == 0);
        cap.insert("Host", "reused.example").unwrap();
        assert_eq!((cap.get(KnownHeader::Host), cap.len()), (Some(b"reused.example".as_slice()), 1));
    }
    #[test]
    fn with_seed_and_next_intmap_seed_behavior() {
        let (s1, s2, s3) = (marbhttp_header_secure::_swar::next_intmap_seed(), marbhttp_header_secure::_swar::next_intmap_seed(), marbhttp_header_secure::_swar::next_intmap_seed());
        assert!(s1 != 0 && s2 != 0 && s3 != 0 && (s1 & 1) == 1 && (s2 & 1) == 1 && (s3 & 1) == 1 && s1 != s2 && s2 != s3 && s1 != s3);
        for seed in [0u64, 1, 0xdead_beef_cafe_babe, u64::MAX] {
            let mut m = HeaderMap::with_seed(seed);
            assert!(m.is_empty());
            for i in 0..32usize {
                assert!(!m.insert(format!("X-Seeded-{i}").as_str(), format!("v-{i}").as_bytes()).unwrap());
            }
            m.insert(KnownHeader::Host, b"seeded.example").unwrap();
            assert_eq!((m.len(), m.get(KnownHeader::Host), m.get("x-seeded-17")), (33, Some(b"seeded.example".as_slice()), Some(b"v-17".as_slice())));
            assert!(m.remove("X-SEEDED-17") && !m.contains_key("x-seeded-17"));
            m.clear();
            assert!(m.is_empty());
            m.insert("X-After-Clear", "ok").unwrap();
            assert_eq!(m.get("x-after-clear"), Some(b"ok".as_slice()));
        }
    }
    #[test]
    fn all_65_known_headers_roundtrip() {
        let mut m = HeaderMap::with_capacity(KnownHeader::COUNT);
        for (i, &kh) in KnownHeader::ALL.iter().enumerate() {
            assert!(!m.insert(kh, format!("val-{i}").as_bytes()).unwrap());
        }
        assert_eq!(m.len(), KnownHeader::COUNT);
        for (i, &kh) in KnownHeader::ALL.iter().enumerate() {
            assert!(m.contains_key(kh) && m.contains_key(kh.as_str()) && m.get(kh) == Some(format!("val-{i}").as_bytes()));
        }
        for (i, &kh) in KnownHeader::ALL.iter().enumerate() {
            assert!(m.insert(kh, format!("new-{i}").as_bytes()).unwrap());
        }
        assert_eq!(m.len(), KnownHeader::COUNT);
        for &kh in KnownHeader::ALL.iter() {
            assert!(m.remove(kh) && !m.contains_key(kh) && !m.remove(kh));
        }
        assert!(m.is_empty());
    }
    #[test]
    fn multi_value_set_cookie_and_casing_preservation() {
        let mut m = HeaderMap::new();
        for (k, v) in [("Set-Cookie", "sid=1; HttpOnly"), ("X-Custom-Header", "first"), ("SET-COOKIE", "prefs=dark; Secure")] {
            m.append(k, v).unwrap();
        }
        m.append(KnownHeader::SetCookie, "theme=blue").unwrap();
        m.append("x-custom-header", "second").unwrap();
        assert_eq!((m.len(), m.get(KnownHeader::SetCookie), m.get("set-cookie"), m.get("X-CUSTOM-HEADER")), (5, Some(b"sid=1; HttpOnly".as_slice()), Some(b"sid=1; HttpOnly".as_slice()), Some(b"first".as_slice())));
        let cookies: Vec<&[u8]> = m.get_all(KnownHeader::SetCookie).collect();
        assert_eq!(
            (cookies.as_slice(), m.get_all("Set-Cookie").collect::<Vec<_>>(), m.get_all("X-Custom-Header").collect::<Vec<_>>()),
            (&[b"sid=1; HttpOnly".as_slice(), b"prefs=dark; Secure", b"theme=blue"][..], cookies.clone(), vec![b"first".as_slice(), b"second"])
        );
        assert_eq!(
            (m.iter().collect::<Vec<_>>(), m.iter().len()),
            (vec![(b"Set-Cookie".as_slice(), b"sid=1; HttpOnly".as_slice()), (b"X-Custom-Header", b"first"), (b"SET-COOKIE", b"prefs=dark; Secure"), (b"set-cookie", b"theme=blue"), (b"x-custom-header", b"second")], 5)
        );
        assert!(m.insert("Set-Cookie", "only=one").unwrap() && m.len() == 3);
        assert_eq!((m.get_all(KnownHeader::SetCookie).collect::<Vec<_>>(), m.get_all("x-custom-header").collect::<Vec<_>>()), (vec![b"only=one".as_slice()], vec![b"first".as_slice(), b"second"]));
        assert!(m.remove("X-CUSTOM-HEADER") && m.len() == 1 && !m.contains_key("X-Custom-Header") && m.get_all("X-Custom-Header").next().is_none());
    }
    #[test]
    fn custom_keys_growth_backward_shift_removal_and_reinsert() {
        let (mut m, count) = (HeaderMap::new(), 250usize);
        for i in 0..count {
            assert!(!m.insert(format!("X-Custom-Key-{i}").as_str(), format!("value-{i}").as_bytes()).unwrap());
        }
        assert_eq!(m.len(), count);
        for i in (0..count).step_by(2) {
            let n = format!("x-custom-key-{i}");
            assert!(m.remove(n.as_str()) && !m.remove(n.as_str()));
        }
        assert_eq!(m.len(), count / 2);
        for i in 0..count {
            let n = format!("X-CUSTOM-KEY-{i}");
            if i % 2 == 0 {
                assert!(!m.contains_key(n.as_str()) && m.get(n.as_str()).is_none());
            } else {
                assert!(m.contains_key(n.as_str()) && m.get(n.as_str()) == Some(format!("value-{i}").as_bytes()));
            }
        }
        for i in (0..count).step_by(2) {
            assert!(!m.insert(format!("X-Custom-Key-{i}").as_str(), format!("reinserted-{i}").as_bytes()).unwrap());
        }
        assert_eq!((m.len(), m.iter().count()), (count, count));
        for i in 0..count {
            let exp = if i % 2 == 0 { format!("reinserted-{i}") } else { format!("value-{i}") };
            assert_eq!(m.get(format!("x-custom-key-{i}").as_str()), Some(exp.as_bytes()));
        }
    }
    #[test]
    fn crlf_and_invalid_input_rejected_without_mutation() {
        let mut m = HeaderMap::new();
        m.insert("Host", "safe.example").unwrap();
        m.insert("X-Safe", "ok").unwrap();
        for bad in [b"".as_slice(), b"Bad Name", b"Bad:Name", b"Bad\r\nName", b"Bad\nName", b"Bad\0Name", b"Bad\x7fName", b"Bad\x80Name"] {
            assert_eq!((m.insert(bad, b"val"), m.append(bad, b"val")), (Err(SecureError::MalformedHeaderName), Err(SecureError::MalformedHeaderName)));
        }
        for bad in [b"a\r\nEvil: 1".as_slice(), b"a\nb", b"a\rb", b"a\0b", b"a\x01b", b"a\x1fb", b"a\x7fb"] {
            assert_eq!(
                (m.insert(KnownHeader::Host, bad), m.append(KnownHeader::Host, bad), m.insert("X-Safe", bad), m.append("X-New", bad)),
                (Err(SecureError::MalformedHeaderValue), Err(SecureError::MalformedHeaderValue), Err(SecureError::MalformedHeaderValue), Err(SecureError::MalformedHeaderValue))
            );
        }
        assert_eq!((m.len(), m.get(KnownHeader::Host), m.get("X-Safe"), m.contains_key("X-New")), (2, Some(b"safe.example".as_slice()), Some(b"ok".as_slice()), false));
        m.insert("X-Tab", b"a\tb").unwrap();
        m.insert("X-Obs", b"v\x80\xff").unwrap();
        assert_eq!((m.get("x-tab"), m.get("x-obs")), (Some(b"a\tb".as_slice()), Some(b"v\x80\xff".as_slice())));
    }
    #[test]
    fn from_headers_reverse_proxy_rewrite_and_encode() {
        let raw = b"GET /api/v1/items HTTP/1.1\r\nHost: edge.example\r\nConnection: keep-alive\r\nX-Client-Id: c42\r\nX-Forwarded-For: 198.51.100.1\r\n\r\n";
        let sp = |needle: &[u8]| Span { off: raw.windows(needle.len()).position(|w| w == needle).unwrap() as u32, len: needle.len() as u32 };
        let parsed = [
            Header { name: sp(b"Host"), value: sp(b"edge.example") },
            Header { name: sp(b"Connection"), value: sp(b"keep-alive") },
            Header { name: sp(b"X-Client-Id"), value: sp(b"c42") },
            Header { name: sp(b"X-Forwarded-For"), value: sp(b"198.51.100.1") },
        ];
        let mut map = HeaderMap::from_headers(raw, &parsed).unwrap();
        assert!(map.len() == 4 && map.remove(KnownHeader::Connection) && map.insert("Host", "origin.internal:8080").unwrap());
        map.append(KnownHeader::XForwardedFor, "203.0.113.9").unwrap();
        let (cfg, mut map_out, mut slice_out) = (SecureConfig::new(), Vec::new(), Vec::new());
        let (n_map, slice_pairs) = (encode_http1_request_head_map(b"GET", b"/api/v1/items", &map, &cfg, &mut map_out).unwrap(), map.iter().collect::<Vec<_>>());
        let n_slice = encode_http1_request_head(b"GET", b"/api/v1/items", &slice_pairs, &cfg, &mut slice_out).unwrap();
        assert_eq!(
            (n_map, map_out.len(), &map_out, map_out.as_slice()),
            (n_slice, n_map, &slice_out, b"GET /api/v1/items HTTP/1.1\r\nX-Client-Id: c42\r\nX-Forwarded-For: 198.51.100.1\r\nHost: origin.internal:8080\r\nx-forwarded-for: 203.0.113.9\r\n\r\n".as_slice())
        );
        let before_len = map.len();
        assert_eq!(
            (
                HeaderMap::from_headers(raw, &[Header { name: Span { off: 0, len: 4 }, value: Span { off: 9999, len: 2 } }]).unwrap_err(),
                map.extend_from_headers(raw, &[Header { name: sp(b"X-Client-Id"), value: sp(b"c42") }, Header { name: Span { off: 0, len: 3 }, value: Span { off: 0, len: 28 } }]),
                map.len()
            ),
            (SecureError::Parse(ParseError::Invalid), Err(SecureError::MalformedHeaderValue), before_len)
        );
    }
    #[test]
    fn outbound_http1_response_and_security_parity() {
        let (cfg, mut resp, mut out_vec, mut ref_vec) = (SecureConfig::new(), HeaderMap::new(), Vec::new(), Vec::new());
        resp.insert("Content-Type", "application/json").unwrap();
        resp.insert(KnownHeader::ContentLength, "2").unwrap();
        resp.append("Set-Cookie", "a=1; Path=/").unwrap();
        resp.append("Set-Cookie", "b=2; Secure").unwrap();
        let (n, pairs) = (encode_http1_response_head_map(200, &resp, &cfg, &mut out_vec).unwrap(), resp.iter().collect::<Vec<_>>());
        encode_http1_response_head(200, &pairs, &cfg, &mut ref_vec).unwrap();
        assert_eq!(
            (n, out_vec.as_slice(), ref_vec.as_slice(), encode_http1_response_head_map(200, &resp, &cfg, &mut SliceSink::new(&mut [0u8; 8]))),
            (
                out_vec.len(),
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\ncontent-length: 2\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2; Secure\r\n\r\n".as_slice(),
                out_vec.as_slice(),
                Err(Http1EncodeError::BufferTooSmall)
            )
        );
        let mk = |xs: &[(&str, &str)]| {
            let mut h = HeaderMap::new();
            for &(k, v) in xs {
                h.append(k, v).unwrap();
            }
            h
        };
        let (no_host, dup_host, cl_te, us) = (
            mk(&[("User-Agent", "test")]),
            mk(&[("Host", "a.example"), ("Host", "b.example")]),
            mk(&[("Host", "a.example"), ("Content-Length", "5"), ("Transfer-Encoding", "chunked")]),
            mk(&[("Host", "a.example"), ("X_Bad", "1")]),
        );
        for (m, method, c, exp) in [
            (&no_host, b"GET".as_slice(), cfg, Err(Http1EncodeError::Security(SecureError::MissingHost))),
            (&dup_host, b"GET", cfg, Err(Http1EncodeError::Security(SecureError::DuplicateHost))),
            (&cl_te, b"POST", cfg, Err(Http1EncodeError::Security(SecureError::ContentLengthAndTransferEncoding))),
            (&us, b"GET", cfg, Err(Http1EncodeError::Security(SecureError::UnderscoreInHeaderName))),
            (&us, b"GET", cfg.with_max_headers(1), Err(Http1EncodeError::Security(SecureError::TooLarge))),
        ] {
            assert_eq!(encode_http1_request_head_map(method, b"/", m, &c, &mut Vec::new()), exp);
        }
        assert!(encode_http1_request_head_map(b"GET", b"/", &us, &cfg.with_strict_no_underscores(false), &mut Vec::new()).is_ok());
    }
    #[test]
    fn extend_from_headers_and_map_encode_rollback_atomicity() {
        let raw = b"Host: ok.example\r\nX-Bad: a\nb\r\n";
        let ok_hdr = Header { name: Span { off: 0, len: 4 }, value: Span { off: 6, len: 10 } };
        let bad_hdr = Header { name: Span { off: 18, len: 5 }, value: Span { off: 25, len: 3 } };
        let mut empty = HeaderMap::new();
        assert_eq!(empty.extend_from_headers(raw, &[ok_hdr, bad_hdr]), Err(SecureError::MalformedHeaderValue));
        assert!(empty.is_empty());
        let mut non_empty = HeaderMap::new();
        non_empty.insert("X-Keep", "1").unwrap();
        assert_eq!(non_empty.extend_from_headers(raw, &[ok_hdr, bad_hdr]), Err(SecureError::MalformedHeaderValue));
        assert_eq!((non_empty.len(), non_empty.get("X-Keep"), non_empty.get("Host")), (1, Some(b"1".as_slice()), None));

        let cfg = SecureConfig::new();
        let mut prefix_vec = Vec::from(&b"KEEP:"[..]);
        assert_eq!(encode_http1_request_head_map(b"GET", b"/", &non_empty, &cfg, &mut prefix_vec), Err(Http1EncodeError::Security(SecureError::MissingHost)));
        assert_eq!(prefix_vec.as_slice(), b"KEEP:");
        let mut small = [0u8; 16];
        let mut ssink = SliceSink::new(&mut small);
        non_empty.insert("Host", "ok.example").unwrap();
        assert_eq!(encode_http1_request_head_map(b"GET", b"/", &non_empty, &cfg, &mut ssink), Err(Http1EncodeError::BufferTooSmall));
        assert!(ssink.as_slice().is_empty());
    }
    #[test]
    fn binary_http_to_verified_http1_exact_parity_with_verify() {
        use marbhttp_header_secure::binary_http::{verify_http1_request_head, write_verified_http1_request, BinaryHttpError};
        let mut cfg = SecureConfig::new();
        cfg.max_content_length = 100;
        let sp = |b: &mut Vec<u8>, s: &[u8]| {
            let off = b.len() as u32;
            b.extend_from_slice(s);
            Span { off, len: s.len() as u32 }
        };
        let run_case = |method: &[u8], auth: Option<&[u8]>, path: Option<&[u8]>, hdrs: &[(&[u8], &[u8])], c: &SecureConfig| {
            let mut buf = Vec::new();
            let (m, a, p) = (sp(&mut buf, method), auth.map(|x| sp(&mut buf, x)), path.map(|x| sp(&mut buf, x)));
            let mut host = None;
            let mut hs = Vec::new();
            for &(k, v) in hdrs {
                let (ks, vs) = (sp(&mut buf, k), sp(&mut buf, v));
                if k.eq_ignore_ascii_case(b"host") {
                    host = Some(vs);
                }
                hs.push(Header { name: ks, value: vs });
            }
            let mut wire = Vec::new();
            let res = write_verified_http1_request((m, a, p, host), &hs, &buf, c, &mut wire);
            (res, wire)
        };
        type Case<'a> = (&'a [u8], Option<&'a [u8]>, Option<&'a [u8]>, &'a [(&'a [u8], &'a [u8])]);
        let cases: &[Case<'_>] = &[
            (b"GET", Some(b"synth.example:8080"), Some(b"/a?b=1"), &[(&b"accept"[..], &b"*/*"[..])]),
            (
                b"POST",
                Some(b"api.example"),
                Some(b"/items"),
                &[(&b"cookie"[..], &b"a=1"[..]), (&b"cookie"[..], &b"b=2"[..]), (&b"host"[..], &b"API.EXAMPLE"[..]), (&b"content-length"[..], &b"42"[..]), (&b"expect"[..], &b"100-continue"[..])],
            ),
            (b"DELETE", Some(b"ex.test"), Some(b"/x"), &[(&b"host"[..], &b"ex.test"[..]), (&b"content-length"[..], &b"0"[..])]),
        ];
        for &(m, a, p, hs) in cases {
            let (res, wire) = run_case(m, a, p, hs, &cfg);
            let direct = res.unwrap();
            let verified = verify_http1_request_head(&wire, &cfg).unwrap();
            assert_eq!(direct, verified);
            assert_eq!(direct.host.map(|s| s.as_slice(&wire)), verified.host.map(|s| s.as_slice(&wire)));
        }
        assert_eq!(run_case(b"GET", Some(b"ex.test"), Some(b"/"), &[(&b"x_bad"[..], &b"1"[..])], &cfg).0, Err(BinaryHttpError::HeaderSecurity(SecureError::UnderscoreInHeaderName)));
        assert!(run_case(b"GET", Some(b"ex.test"), Some(b"/"), &[(&b"x_bad"[..], &b"1"[..])], &cfg.with_strict_no_underscores(false)).0.is_ok());
        assert_eq!(run_case(b"POST", Some(b"ex.test"), Some(b"/"), &[(&b"content-length"[..], &b"101"[..])], &cfg).0, Err(BinaryHttpError::HeaderSecurity(SecureError::ContentLengthTooLarge)));
        assert_eq!(run_case(b"PURGE", Some(b"ex.test"), Some(b"/"), &[], &cfg).0, Err(BinaryHttpError::HeaderSecurity(SecureError::UnknownMethod)));
        assert_eq!(run_case(b"GET", Some(b"ex.test"), Some(b"/"), &[(&b"x-a"[..], &b"1"[..]), (&b"x-b"[..], &b"2"[..])], &cfg.with_max_headers(2)).0, Err(BinaryHttpError::HeaderSecurity(SecureError::TooLarge)));
    }
    #[test]
    fn header_map_entry_keys_values_and_into_iter() {
        use marbhttp_header_secure::Entry;
        let mut map = HeaderMap::new();
        match map.entry(KnownHeader::Host) {
            Entry::Vacant(v) => {
                assert_eq!(*v.key(), KnownHeader::Host);
                v.insert(b"example.com").unwrap();
            }
            Entry::Occupied(_) => panic!("expected vacant Host"),
        }
        assert_eq!(map.entry("X-Trace-Id").or_insert(b"abc-123").unwrap().to_vec(), b"abc-123");
        assert_eq!(map.entry("x-trace-id").or_insert(b"ignored").unwrap().to_vec(), b"abc-123");
        match map.entry("X-TRACE-ID") {
            Entry::Occupied(mut o) => {
                assert_eq!((o.key(), o.get()), (b"X-Trace-Id".as_slice(), b"abc-123".as_slice()));
                o.append(b"def-456").unwrap();
                assert_eq!(o.get_all().collect::<Vec<_>>(), vec![b"abc-123".as_slice(), b"def-456".as_slice()]);
                assert_eq!(o.append(b"bad\r\nval"), Err(SecureError::MalformedHeaderValue));
                assert_eq!(o.get_all().count(), 2);
            }
            Entry::Vacant(_) => panic!("expected occupied X-Trace-Id"),
        }
        map.append(KnownHeader::SetCookie, b"a=1").unwrap();
        map.append(KnownHeader::SetCookie, b"b=2").unwrap();
        assert_eq!(map.keys().collect::<Vec<_>>(), vec![b"host".as_slice(), b"X-Trace-Id".as_slice(), b"set-cookie".as_slice()]);
        let vals_iter = map.values();
        assert_eq!(vals_iter.len(), 5);
        assert_eq!(vals_iter.collect::<Vec<_>>(), vec![b"example.com".as_slice(), b"abc-123", b"def-456", b"a=1", b"b=2"]);
        let pairs: Vec<(&[u8], &[u8])> = (&map).into_iter().collect();
        assert_eq!((pairs.len(), pairs[0], pairs[2]), (5, (b"host".as_slice(), b"example.com".as_slice()), (b"X-Trace-Id".as_slice(), b"def-456".as_slice())));
        if let Entry::Occupied(mut o) = map.entry("x-trace-id") {
            o.insert(b"only-one").unwrap();
            assert_eq!(o.get_all().collect::<Vec<_>>(), vec![b"only-one".as_slice()]);
            assert!(o.remove());
        } else {
            panic!("expected occupied");
        }
        assert!(!map.contains_key("x-trace-id") && map.len() == 3);
    }
    #[test]
    fn header_map_underscore_enforcement_on_prevalidated_encode() {
        let mut cfg = SecureConfig::default();
        cfg.strict_no_underscores = true;
        let mut map = HeaderMap::new();
        map.insert(KnownHeader::Host, b"example.com").unwrap();
        map.insert("X_Custom", b"val").unwrap();
        let mut out = Vec::new();
        assert_eq!(encode_http1_request_head_map(b"GET", b"/", &map, &cfg, &mut out), Err(Http1EncodeError::Security(SecureError::UnderscoreInHeaderName)));
        assert!(out.is_empty());
        let mut lax = SecureConfig::default();
        lax.strict_no_underscores = false;
        let mut obf_map = HeaderMap::new();
        obf_map.insert(KnownHeader::Host, b"example.com").unwrap();
        obf_map.insert("Content_Length", b"5").unwrap();
        assert_eq!(encode_http1_request_head_map(b"POST", b"/", &obf_map, &lax, &mut out), Err(Http1EncodeError::Security(SecureError::UnderscoreInHeaderName)));
        assert_eq!(encode_http1_response_head_map(200, &obf_map, &lax, &mut out), Err(Http1EncodeError::Security(SecureError::UnderscoreInHeaderName)));
        map.clear();
        map.insert(KnownHeader::Host, b"example.com").unwrap();
        assert!(encode_http1_request_head_map(b"GET", b"/", &map, &cfg, &mut out).is_ok());
        assert!(out.starts_with(b"GET / HTTP/1.1\r\nhost: example.com\r\n\r\n"));
    }
    #[test]
    fn header_map_custom_key_stress_all_lengths() {
        let mut map = HeaderMap::with_capacity(4096);
        for i in 0..4096usize {
            let name = match i % 5 {
                0 => format!("X{i}"),
                1 => format!("X-K-{i}"),
                2 => format!("X-Mid-Key-{i:04}"),
                3 => format!("X-Long-Custom-Header-{i:04}"),
                _ => format!("X-Very-Long-Custom-Header-Name-Entry-{i:04}"),
            };
            map.insert(name.as_str(), format!("v-{i}").as_bytes()).unwrap();
        }
        assert_eq!(map.len(), 4096);
        for i in 0..4096usize {
            let upper = match i % 5 {
                0 => format!("x{i}"),
                1 => format!("x-k-{i}"),
                2 => format!("X-MID-KEY-{i:04}"),
                3 => format!("x-long-custom-header-{i:04}"),
                _ => format!("X-VERY-LONG-CUSTOM-HEADER-NAME-ENTRY-{i:04}"),
            };
            assert_eq!(map.get(upper.as_str()), Some(format!("v-{i}").as_bytes()));
        }
    }
    #[test]
    fn header_map_contiguous_and_non_contiguous_encode_parity() {
        let cfg = SecureConfig::new();
        let mut map = HeaderMap::new();
        for (k, v) in [(b"Host".as_slice(), b"api.example.com".as_slice()), (b"Te", b"trailers"), (b"Vary", b"Accept-Encoding"), (b"Origin", b"https://example.com"), (b"Content-Length", b"42"), (b"X-Custom-1", b"val")] {
            map.insert(k, v).unwrap();
        }
        let (mut out_map, mut out_slice) = (Vec::new(), Vec::new());
        encode_http1_request_head_map(b"POST", b"/v1/items", &map, &cfg, &mut out_map).unwrap();
        encode_http1_request_head(b"POST", b"/v1/items", &map.iter().collect::<Vec<_>>(), &cfg, &mut out_slice).unwrap();
        assert_eq!(out_map, out_slice);
        map.remove(KnownHeader::Vary);
        map.insert(b"X-Added", b"after-remove").unwrap();
        out_map.clear();
        out_slice.clear();
        encode_http1_request_head_map(b"POST", b"/v1/items", &map, &cfg, &mut out_map).unwrap();
        encode_http1_request_head(b"POST", b"/v1/items", &map.iter().collect::<Vec<_>>(), &cfg, &mut out_slice).unwrap();
        assert_eq!(out_map, out_slice);
        map.append(b"Transfer-Encoding", b"chunked").unwrap();
        out_map.clear();
        assert_eq!(encode_http1_request_head_map(b"POST", b"/v1/items", &map, &cfg, &mut out_map), Err(Http1EncodeError::Security(SecureError::ContentLengthAndTransferEncoding)));
        assert!(out_map.is_empty());
        let mut rmap = HeaderMap::new();
        rmap.insert(b"Content-Length", b"5").unwrap();
        let mut rout = Vec::new();
        assert_eq!(encode_http1_response_head_map(204, &rmap, &cfg, &mut rout), Err(Http1EncodeError::Security(SecureError::UnexpectedBody)));
        rmap.remove(KnownHeader::ContentLength);
        rmap.insert(b"Vary", b"Accept").unwrap();
        let mut rout_slice = Vec::new();
        encode_http1_response_head_map(204, &rmap, &cfg, &mut rout).unwrap();
        encode_http1_response_head(204, &rmap.iter().collect::<Vec<_>>(), &cfg, &mut rout_slice).unwrap();
        assert_eq!(rout, rout_slice);
    }
    #[test]
    fn header_map_mutate_val_compaction_and_churn() {
        use marbhttp_header_secure::Entry;
        let mut map = HeaderMap::new();
        map.insert(KnownHeader::Host, b"keep.example").unwrap();
        map.insert("X-Anchor", b"stable-value").unwrap();
        map.insert("X-Churn", b"initial").unwrap();
        map.append("X-Churn", b"second").unwrap();
        // Repeatedly replace values via OccupiedEntry::insert to trigger pre-check arena compaction.
        for i in 0..64usize {
            let payload = format!("replacement-value-payload-number-{i:04}-padding-to-grow-arena");
            if let Entry::Occupied(mut o) = map.entry("x-churn") {
                o.insert(payload.as_bytes()).unwrap();
            } else {
                panic!("expected occupied custom entry");
            }
            if let Entry::Occupied(mut o) = map.entry(KnownHeader::UserAgent) {
                o.insert(payload.as_bytes()).unwrap();
            } else {
                map.insert(KnownHeader::UserAgent, payload.as_bytes()).unwrap();
            }
        }
        assert_eq!(map.len(), 4);
        assert_eq!(map.get(KnownHeader::Host), Some(b"keep.example".as_slice()));
        assert_eq!(map.get("X-Anchor"), Some(b"stable-value".as_slice()));
        let last = b"replacement-value-payload-number-0063-padding-to-grow-arena".as_slice();
        assert_eq!(map.get("x-churn"), Some(last));
        assert_eq!(map.get(KnownHeader::UserAgent), Some(last));
        assert_eq!(map.keys().collect::<Vec<_>>(), vec![b"host".as_slice(), b"X-Anchor", b"X-Churn", b"user-agent"]);
    }
    #[test]
    fn header_map_extend_from_headers_atomic_rollback_on_populated_map() {
        let mut map = HeaderMap::new();
        map.insert(KnownHeader::Host, b"origin.example").unwrap();
        map.append(KnownHeader::SetCookie, b"c1=a").unwrap();
        map.append(KnownHeader::SetCookie, b"c2=b").unwrap();
        map.insert("X-Temp", b"will-remove").unwrap();
        map.remove("X-Temp");
        map.append("X-Multi", b"m1").unwrap();
        map.append("X-Multi", b"m2").unwrap();
        let snapshot: Vec<(Vec<u8>, Vec<u8>)> = map.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
        let keys_before: Vec<Vec<u8>> = map.keys().map(|k| k.to_vec()).collect();

        // Batch appends to existing known, existing custom, brand-new known, brand-new custom,
        // then fails on a malformed value. All mutations must roll back atomically.
        let raw = b"Set-Cookiec3=cX-Multim3Content-Typeapplication/jsonX-Brand-NewokBad-Valbad\r\nline";
        let sp = |needle: &[u8]| Span { off: raw.windows(needle.len()).position(|w| w == needle).unwrap() as u32, len: needle.len() as u32 };
        let batch = [
            Header { name: sp(b"Set-Cookie"), value: sp(b"c3=c") },
            Header { name: sp(b"X-Multi"), value: sp(b"m3") },
            Header { name: sp(b"Content-Type"), value: sp(b"application/json") },
            Header { name: sp(b"X-Brand-New"), value: sp(b"ok") },
            Header { name: sp(b"Bad-Val"), value: sp(b"bad\r\nline") },
        ];
        assert_eq!(map.extend_from_headers(raw, &batch), Err(SecureError::MalformedHeaderValue));

        let after: Vec<(Vec<u8>, Vec<u8>)> = map.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
        let keys_after: Vec<Vec<u8>> = map.keys().map(|k| k.to_vec()).collect();
        assert_eq!(after, snapshot);
        assert_eq!(keys_after, keys_before);
        assert!(!map.contains_key(KnownHeader::ContentType));
        assert!(!map.contains_key("X-Brand-New"));
        assert_eq!(map.get_all(KnownHeader::SetCookie).collect::<Vec<_>>(), vec![b"c1=a".as_slice(), b"c2=b"]);
        assert_eq!(map.get_all("x-multi").collect::<Vec<_>>(), vec![b"m1".as_slice(), b"m2"]);

        // Subsequent valid operations must still work cleanly on rolled-back map.
        map.append("X-Multi", b"m3-ok").unwrap();
        map.insert(KnownHeader::ContentType, b"text/plain").unwrap();
        assert_eq!(map.get_all("X-Multi").collect::<Vec<_>>(), vec![b"m1".as_slice(), b"m2", b"m3-ok"]);
        assert_eq!(map.get(KnownHeader::ContentType), Some(b"text/plain".as_slice()));
    }
    #[test]
    fn huffman_bf64_round_trip_all_bytes_and_sizes() {
        use marbhttp_header_secure::huffman::{huffman_decode, huffman_encode, huffman_encoded_len};
        let all_bytes: Vec<u8> = (0u8..=255).collect();
        let (mut enc, mut dec) = (Vec::new(), Vec::new());
        huffman_encode(&all_bytes, &mut enc);
        assert_eq!(enc.len(), huffman_encoded_len(&all_bytes));
        huffman_decode(&enc, &mut dec, 1024).unwrap();
        assert_eq!(dec, all_bytes);
        for len in [0usize, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 127, 255, 512] {
            let input: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
            enc.clear();
            dec.clear();
            huffman_encode(&input, &mut enc);
            assert_eq!(enc.len(), huffman_encoded_len(&input));
            huffman_decode(&enc, &mut dec, len + 16).unwrap();
            assert_eq!(dec, input);
        }
    }
    #[test]
    fn huffman_heap_spill_provenance_and_late_slow_resume() {
        use marbhttp_header_secure::{
            binary_http::FieldBlock,
            huffman::{huffman_decode, huffman_encode_into_slice, HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_CLEAN_VALUE, HUFF_FLAG_HAS_OWS, HUFF_FLAG_HAS_UNDERSCORE, HUFF_FLAG_LOWER_TCHAR},
        };
        let mut fb = FieldBlock::new();
        let long_val = vec![b'v'; 600];
        let mut enc = vec![0u8; 1024];
        let elen = huffman_encode_into_slice(&long_val, &mut enc).unwrap();
        let mut wire = Vec::new();
        wire.push(0x80 | 0x7f);
        let mut rem = elen - 0x7f;
        while rem >= 128 {
            wire.push(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        wire.push(rem as u8);
        wire.extend_from_slice(&enc[..elen]);
        let (sp, consumed, fl) = fb.decode_string_with_flags::<7, 0x80>(&wire, 2048).unwrap();
        assert_eq!((consumed, sp.as_slice(fb.buffer())), (wire.len(), long_val.as_slice()));
        assert!(fl & HUFF_FLAG_CLEAN_VALUE != 0 && fl & HUFF_FLAG_CLEAN_NAME != 0 && fl & HUFF_FLAG_CLEAN_PCHAR != 0 && fl & HUFF_FLAG_LOWER_TCHAR != 0 && fl & (HUFF_FLAG_HAS_OWS | HUFF_FLAG_HAS_UNDERSCORE) == 0);
        let mut late = vec![b'x'; 620];
        late.extend_from_slice(b"~end");
        let mut enc2 = vec![0u8; 2048];
        let elen2 = huffman_encode_into_slice(&late, &mut enc2).unwrap();
        let mut out = Vec::new();
        huffman_decode(&enc2[..elen2], &mut out, 1024).unwrap();
        assert_eq!(out, late);
    }
    #[test]
    fn huffman_large_and_tight_limit_decode_edge_cases() {
        use marbhttp_header_secure::huffman::{huffman_decode, huffman_encode, HuffmanError};
        let mut large = Vec::new();
        for i in 0..40 {
            large.extend_from_slice(b"https://api.example.com/v2/items/0123456789abcdef?page=");
            large.push(b'0' + (i % 10));
            large.push(b'\n');
        }
        let (mut encoded, mut out, mut tight) = (Vec::new(), Vec::from(&b"PREFIX:"[..]), Vec::from(&b"PREFIX:"[..]));
        huffman_encode(&large, &mut encoded);
        let (exact_lim, tight_lim) = (out.len() + large.len(), tight.len() + large.len() - 1);
        huffman_decode(&encoded, &mut out, exact_lim).unwrap();
        assert_eq!((&out[7..], huffman_decode(&encoded, &mut tight, tight_lim), tight.as_slice()), (large.as_slice(), Err(HuffmanError::OutputTooLarge), b"PREFIX:".as_slice()));
        let (med, mut med_enc, mut med_out, mut rare, mut rare_enc, mut rare_out) = (&large[..412], Vec::new(), Vec::new(), large.clone(), Vec::new(), Vec::new());
        huffman_encode(med, &mut med_enc);
        huffman_decode(&med_enc, &mut med_out, med.len()).unwrap();
        assert_eq!(med_out, med);
        med_out.clear();
        assert_eq!((huffman_decode(&med_enc, &mut med_out, med.len() - 1), med_out.is_empty()), (Err(HuffmanError::OutputTooLarge), true));
        (rare[100], rare[700], rare[1500]) = (0x00, 0xff, 0x01);
        huffman_encode(&rare, &mut rare_enc);
        huffman_decode(&rare_enc, &mut rare_out, rare.len()).unwrap();
        assert_eq!(rare_out, rare);
        let (mut bad_enc, mut atomic) = (encoded.clone(), Vec::from(&b"KEEP"[..]));
        bad_enc.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!((huffman_decode(&bad_enc, &mut atomic, large.len() + 64), atomic.as_slice()), (Err(HuffmanError::InvalidCode), b"KEEP".as_slice()));
    }
    #[test]
    fn header_map_entry_or_insert_with() {
        use marbhttp_header_secure::Entry;
        let mut map = HeaderMap::new();
        let mut called = 0usize;
        let v1 = map
            .entry(KnownHeader::Host)
            .or_insert_with(|| {
                called += 1;
                b"first.example"
            })
            .unwrap();
        assert_eq!((v1, called), (b"first.example".as_slice(), 1));
        let v2 = map
            .entry(KnownHeader::Host)
            .or_insert_with(|| {
                called += 1;
                b"second.example"
            })
            .unwrap();
        assert_eq!((v2, called), (b"first.example".as_slice(), 1));
        let c1 = map
            .entry("X-Lazy")
            .or_insert_with(|| {
                called += 1;
                b"init"
            })
            .unwrap();
        assert_eq!((c1, called), (b"init".as_slice(), 2));
        let c2 = map
            .entry("x-lazy")
            .or_insert_with(|| {
                called += 1;
                b"ignored"
            })
            .unwrap();
        assert_eq!((c2, called), (b"init".as_slice(), 2));
        assert!(matches!(map.entry("x-lazy"), Entry::Occupied(_)));
    }
    #[test]
    fn header_map_bounded_compaction_under_churn_and_inline_parts_debug() {
        use marbhttp_header_secure::{binary_http::FieldBlock, Entry};
        let mut map = HeaderMap::new();
        map.insert(KnownHeader::Host, b"churn.example.com").unwrap();
        map.insert("X-Keep", b"stable-value").unwrap();
        let big_val = [b'a'; 128];
        for i in 0..2000usize {
            map.insert("X-Churn-Custom", big_val).unwrap();
            map.insert(KnownHeader::UserAgent, big_val).unwrap();
            if i % 3 == 0
                && let Entry::Occupied(mut o) = map.entry("x-churn-custom")
            {
                o.insert(b"short").unwrap();
            }
            if i % 5 == 0 {
                assert!(map.remove("X-Churn-Custom"));
            }
        }
        assert_eq!(map.get(KnownHeader::Host), Some(b"churn.example.com".as_slice()));
        assert_eq!(map.get("x-keep"), Some(b"stable-value".as_slice()));
        assert_eq!(map.get(KnownHeader::UserAgent), Some(big_val.as_slice()));
        let (cfg, mut out_map, mut out_slice) = (SecureConfig::new(), Vec::new(), Vec::new());
        encode_http1_request_head_map(b"GET", b"/", &map, &cfg, &mut out_map).unwrap();
        encode_http1_request_head(b"GET", b"/", &map.iter().collect::<Vec<_>>(), &cfg, &mut out_slice).unwrap();
        assert_eq!(out_map, out_slice);

        // FieldBlockInlineParts implements Debug
        let mut fb = FieldBlock::new();
        let parts = fb.inline_parts_mut().unwrap();
        assert!(!format!("{parts:?}").is_empty());
    }
    #[test]
    fn sensitive_headers_redacted_debug_extensions_retain_and_drain() {
        use marbhttp_header_secure::{Entry, Extensions, IndexingMode, RequestHead, ResponseHead};

        // Compact stack-size invariants.
        assert!(core::mem::size_of::<HeaderMap>() <= 200);
        assert_eq!(core::mem::size_of::<Extensions>(), core::mem::size_of::<usize>());

        // Sensitivity flags via insert_sensitive, append_sensitive, set_sensitive, Entry API.
        let mut map = HeaderMap::new();
        map.insert(KnownHeader::Host, b"api.example.com").unwrap();
        map.insert_sensitive(KnownHeader::Authorization, b"Bearer super-secret-jwt").unwrap();
        map.append_sensitive(KnownHeader::Cookie, b"sid=secret-1").unwrap();
        map.append(KnownHeader::Cookie, b"theme=dark").unwrap();
        map.insert("X-Api-Key", b"raw-key-123").unwrap();
        assert!(!map.is_sensitive(KnownHeader::Host));
        assert!(map.is_sensitive(KnownHeader::Authorization));
        assert!(map.is_sensitive(KnownHeader::Cookie));
        assert!(!map.is_sensitive("x-api-key"));
        assert!(map.set_sensitive("X-Api-Key", true));
        assert!(map.is_sensitive("x-api-key"));
        assert!(!map.set_sensitive("X-Missing", true));

        // Entry API sensitivity.
        match map.entry("X-Entry-Secret") {
            Entry::Vacant(v) => {
                v.insert_sensitive(b"entry-secret").unwrap();
            }
            Entry::Occupied(_) => panic!("expected vacant"),
        }
        match map.entry("x-entry-secret") {
            Entry::Occupied(mut o) => {
                assert!(o.is_sensitive());
                o.set_sensitive(false);
                assert!(!o.is_sensitive());
                o.set_sensitive(true);
                assert!(o.is_sensitive());
            }
            Entry::Vacant(_) => panic!("expected occupied"),
        }

        // Redacted Debug on HeaderMap, RequestHead, ResponseHead.
        let dbg_map = format!("{map:?}");
        assert!(dbg_map.contains("Sensitive"));
        assert!(dbg_map.contains("api.example.com"));
        assert!(dbg_map.contains("theme=dark"));
        assert!(!dbg_map.contains("super-secret-jwt"));
        assert!(!dbg_map.contains("sid=secret-1"));
        assert!(!dbg_map.contains("raw-key-123"));
        assert!(!dbg_map.contains("entry-secret"));

        let req = RequestHead::new(b"GET", b"/v1")
            .unwrap()
            .header(KnownHeader::Host, b"api.example.com")
            .unwrap()
            .sensitive_header(KnownHeader::Authorization, b"Bearer top-secret")
            .unwrap()
            .append_sensitive_header(KnownHeader::Cookie, b"tok=xyz")
            .unwrap();
        let dbg_req = format!("{req:?}");
        assert!(dbg_req.contains("Sensitive") && !dbg_req.contains("top-secret") && !dbg_req.contains("tok=xyz"));

        let resp = ResponseHead::new(200).unwrap().sensitive_header(KnownHeader::SetCookie, b"session=secret-cookie").unwrap();
        let dbg_resp = format!("{resp:?}");
        assert!(dbg_resp.contains("Sensitive") && !dbg_resp.contains("secret-cookie"));

        // iter_with_flags and iter_with_indexing_modes.
        let flags: Vec<_> = map.iter_with_flags().collect();
        assert_eq!(flags.len(), map.len());
        let modes: Vec<_> = map.iter_with_indexing_modes().collect();
        assert_eq!(modes.len(), map.len());
        for ((n1, v1, sens), (n2, v2, mode)) in flags.iter().zip(modes.iter()) {
            assert_eq!((n1, v1), (n2, v2));
            assert_eq!(*mode, if *sens { IndexingMode::NeverIndexed } else { IndexingMode::Indexed });
        }

        // from_headers_with_flags + rollback_extend preserves SENSITIVE_BIT.
        let mk_hdrs = |pairs: &[(&[u8], &[u8])]| -> (Vec<u8>, Vec<Header>) {
            let (mut raw, mut hs) = (Vec::new(), Vec::new());
            for &(k, v) in pairs {
                let no = raw.len() as u32;
                raw.extend_from_slice(k);
                let vo = raw.len() as u32;
                raw.extend_from_slice(v);
                hs.push(Header { name: Span { off: no, len: k.len() as u32 }, value: Span { off: vo, len: v.len() as u32 } });
            }
            (raw, hs)
        };
        let (raw_ok, hs_ok) = mk_hdrs(&[(b"Host", b"h.example"), (b"Authorization", b"Bearer s1"), (b"X-Custom-S", b"secret")]);
        let mut m2 = HeaderMap::from_headers_with_flags(&raw_ok, &hs_ok, |i| i >= 1).unwrap();
        assert!((!m2.is_sensitive(KnownHeader::Host), m2.is_sensitive(KnownHeader::Authorization), m2.is_sensitive("x-custom-s")) == (true, true, true));
        let (raw_bad, hs_bad) = mk_hdrs(&[(b"X-Ok", b"ok"), (b"Bad Name", b"oops")]);
        assert_eq!(m2.extend_from_headers_with_flags(&raw_bad, &hs_bad, |_| true), Err(SecureError::MalformedHeaderName));
        assert_eq!(m2.len(), 3);
        assert!(m2.is_sensitive(KnownHeader::Authorization));
        assert!(m2.is_sensitive("x-custom-s"));
        assert!(!m2.contains_key("X-Ok"));

        // Compaction under churn preserves SENSITIVE_BIT.
        let mut churn = HeaderMap::new();
        churn.insert_sensitive(KnownHeader::Authorization, b"Bearer keep-me").unwrap();
        churn.insert_sensitive("X-Secret-Keep", b"keep-custom").unwrap();
        for i in 0..512usize {
            churn.insert("X-Temp", b"0123456789abcdef0123456789abcdef").unwrap();
            if i % 2 == 0 {
                churn.remove("X-Temp");
            }
        }
        assert!(churn.is_sensitive(KnownHeader::Authorization));
        assert!(churn.is_sensitive("x-secret-keep"));
        assert!(!format!("{churn:?}").contains("keep-me"));
        assert!(!format!("{churn:?}").contains("keep-custom"));

        // HeaderMap::retain: known + custom + multi-value + sensitive preservation.
        let mut rmap = HeaderMap::new();
        rmap.insert(KnownHeader::Host, b"example.com").unwrap();
        rmap.append_sensitive(KnownHeader::Cookie, b"a=1").unwrap();
        rmap.append(KnownHeader::Cookie, b"b=2").unwrap();
        rmap.append_sensitive(KnownHeader::Cookie, b"c=3").unwrap();
        rmap.insert("X-Drop", b"bye").unwrap();
        rmap.insert_sensitive("X-Keep", b"secret-keep").unwrap();
        rmap.retain(|name, val| !name.eq_ignore_ascii_case(b"x-drop") && val != b"b=2");
        assert_eq!(rmap.len(), 4);
        assert!(!rmap.contains_key("x-drop"));
        assert_eq!(rmap.get(KnownHeader::Host), Some(b"example.com".as_slice()));
        let cookies: Vec<_> = rmap.get_all(KnownHeader::Cookie).collect();
        assert_eq!(cookies, vec![b"a=1".as_slice(), b"c=3"]);
        assert!(rmap.is_sensitive(KnownHeader::Cookie));
        assert!(rmap.is_sensitive("x-keep"));
        let dbg_rmap = format!("{rmap:?}");
        assert!(!dbg_rmap.contains("a=1") && !dbg_rmap.contains("c=3") && !dbg_rmap.contains("secret-keep"));
        // Retain none.
        rmap.retain(|_, _| false);
        assert!(rmap.is_empty() && !rmap.contains_key(KnownHeader::Host));
        // Capacity reuse after retain.
        rmap.insert(KnownHeader::Host, b"reused.example").unwrap();
        assert_eq!(rmap.get(KnownHeader::Host), Some(b"reused.example".as_slice()));

        // HeaderMap::drain: order, ExactSizeIterator, early drop clears map, capacity reuse.
        let mut dmap = HeaderMap::new();
        dmap.insert(KnownHeader::Host, b"drain.example").unwrap();
        dmap.append(KnownHeader::Cookie, b"k1=v1").unwrap();
        dmap.append(KnownHeader::Cookie, b"k2=v2").unwrap();
        dmap.insert("X-Tail", b"end").unwrap();
        {
            let mut dr = dmap.drain();
            assert_eq!(dr.len(), 4);
            assert_eq!(dr.next(), Some((b"host".to_vec(), b"drain.example".to_vec())));
            assert_eq!(dr.len(), 3);
            // Drop early without consuming remaining items.
        }
        assert!(dmap.is_empty() && !dmap.contains_key("X-Tail"));
        dmap.insert(KnownHeader::Host, b"after-drain.example").unwrap();
        assert_eq!(dmap.get(KnownHeader::Host), Some(b"after-drain.example".as_slice()));

        // Extensions: lazily boxed, full CRUD, Clone, Debug, Send + Sync, RequestHead/ResponseHead integration.
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Extensions>();

        #[derive(Clone, Debug, PartialEq, Eq)]
        struct TraceId(u64);
        #[derive(Clone, Debug, PartialEq, Eq, Default)]
        struct Counter(u32);

        let mut ext = Extensions::new();
        assert!(ext.is_empty() && !ext.contains::<TraceId>());
        assert_eq!(ext.insert(TraceId(42)), None);
        assert_eq!(ext.len(), 1);
        assert_eq!(ext.get::<TraceId>(), Some(&TraceId(42)));
        assert_eq!(ext.insert(TraceId(99)), Some(TraceId(42)));
        assert_eq!(ext.get_or_insert(Counter(7)), &mut Counter(7));
        assert_eq!(ext.get_or_insert_with(|| b"tag".to_vec()), &mut b"tag".to_vec());
        ext.get_mut::<Counter>().unwrap().0 += 1;
        assert_eq!(ext.get::<Counter>(), Some(&Counter(8)));
        assert_eq!(ext.len(), 3);

        let cloned = ext.clone();
        assert_eq!(cloned.get::<TraceId>(), Some(&TraceId(99)));
        assert_eq!(cloned.get::<Counter>(), Some(&Counter(8)));
        assert!(!format!("{cloned:?}").is_empty());

        let mut other = Extensions::with_seed(12345);
        other.get_or_insert_default::<Counter>().0 = 55;
        other.insert(true);
        ext.extend(other);
        assert_eq!(ext.get::<Counter>(), Some(&Counter(55)));
        assert_eq!(ext.get::<bool>(), Some(&true));
        assert_eq!(ext.remove::<TraceId>(), Some(TraceId(99)));
        assert!(!ext.contains::<TraceId>());
        ext.clear();
        assert!(ext.is_empty());

        let req_ext = RequestHead::new(b"GET", b"/ext").unwrap().extension(TraceId(777));
        assert_eq!(req_ext.extensions().get::<TraceId>(), Some(&TraceId(777)));
        let req_ext_clone = req_ext.clone();
        assert_eq!(req_ext_clone.extensions().get::<TraceId>(), Some(&TraceId(777)));

        let mut resp_ext = ResponseHead::new(200).unwrap().with_extensions(cloned);
        assert_eq!(resp_ext.extensions().get::<TraceId>(), Some(&TraceId(99)));
        resp_ext.extensions_mut().insert(TraceId(100));
        assert_eq!(resp_ext.extensions().get::<TraceId>(), Some(&TraceId(100)));
    }
}

mod sfv_escape {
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
        assert_eq!(f(&mut sink).expect("encode should succeed"), sink.len());
        sink.as_slice().to_vec()
    }
    #[test]
    fn sfv_quoted_string_round_trip_no_double_escape() {
        let (wire, item) = (br#""a\"b\\c""#, parse_item(br#""a\"b\\c""#).expect("parse item"));
        let reencoded = enc_with(64, |s| item.encode_parsed(s));
        assert_eq!(
            (item.bare, enc_with(32, |s| unescape_string(br#"a\"b\\c"#, s)).as_slice(), reencoded.as_slice(), parse_item(&reencoded).unwrap(), enc_with(64, |s| BareItem::RawString(br#"a\"b\\c"#).encode(s)).as_slice()),
            (BareItem::String(br#"a\"b\\c"#), br#"a"b\c"#.as_slice(), wire.as_slice(), item, wire.as_slice())
        );
        for bad in [br#"a"b"#.as_slice(), br#"a\"#, br#"a\xb"#, b"a\x00b", b"a\tb"] {
            let mut buf = [0u8; 32];
            let mut sink = SliceSink::new(&mut buf);
            assert_eq!((BareItem::RawString(bad).encode(&mut sink), sink.is_empty()), (Err(SfvError::InvalidValue), true));
        }
        let parsed = parse_item(br#""a\"b\\c"; k="x\"y\\z"; flag=?1; k="p\"q\\r""#).unwrap();
        let canon = enc_with(128, |s| parsed.encode_parsed(s));
        assert_eq!(canon, br#""a\"b\\c";k="p\"q\\r";flag"#);
        let reparsed = parse_item(&canon).unwrap();
        assert_eq!(
            (enc_with(128, |s| reparsed.encode_parsed(s)).as_slice(), reparsed.params.get(b"k"), reparsed.params.get(b"flag")),
            (canon.as_slice(), Some(BareItem::String(br#"p\"q\\r"#)), Some(BareItem::Boolean(true)))
        );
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
            let wire = [b":".as_slice(), valid, b":"].concat();
            let it = parse_item(&wire).unwrap();
            assert_eq!((it.bare, enc_with(64, |s| it.encode_parsed(s)).as_slice()), (BareItem::ByteSequence(valid), wire.as_slice()));
        }
        for bad in [b"A".as_slice(), b"AB", b"ABC", b"ABCDE", b"AQ!?", b"AQ =", b"A=AA", b"AA=A", b"=AAA", b"===A", b"====", b"AR==", b"AQJ=", b"AP==", b"AQJ="] {
            let wire = [b":".as_slice(), bad, b":"].concat();
            let mut buf = [0u8; 32];
            let mut sink = SliceSink::new(&mut buf);
            assert_eq!((parse_item(&wire), BareItem::ByteSequence(bad).encode(&mut sink), sink.is_empty()), (Err(SfvError::InvalidSyntax), Err(SfvError::InvalidValue), true));
        }
        for valid in [b"".as_slice(), b"hello world", b"caf%c3%a9", b"%e2%82%ac", b"%f0%9f%98%80", b"%22%25"] {
            let wire = [b"%\"".as_slice(), valid, b"\""].concat();
            let it = parse_item(&wire).unwrap();
            assert_eq!((it.bare, enc_with(64, |s| it.encode_parsed(s)).as_slice()), (BareItem::DisplayString(valid), wire.as_slice()));
        }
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
            let mut buf = [0u8; 64];
            let mut sink = SliceSink::new(&mut buf);
            assert_eq!((parse_item(&wire), BareItem::DisplayString(bad).encode(&mut sink), sink.is_empty()), (Err(SfvError::InvalidSyntax), Err(SfvError::InvalidValue), true));
        }
    }
    #[test]
    fn sfv_canonical_params_and_nested_inner_lists() {
        assert_eq!(
            (
                enc_with(64, |s| encode_params(&[(b"a", BareItem::Integer(1)), (b"b", BareItem::Boolean(true)), (b"a", BareItem::Boolean(true)), (b"c", BareItem::Boolean(false))], s)).as_slice(),
                enc_with(64, |s| encode_item(BareItem::Token(b"tok"), &[(b"x", BareItem::Integer(1)), (b"x", BareItem::Integer(2)), (b"flag", BareItem::Boolean(true))], s)).as_slice()
            ),
            (b";a;b;c=?0".as_slice(), b"tok;x=2;flag".as_slice())
        );
        let inner_items = [(BareItem::Token(b"a"), &[(b"q".as_slice(), BareItem::Decimal(500))][..]), (BareItem::String(br#"x"y"#), &[][..])];
        let list_bytes = enc_with(128, |s| {
            encode_list_members(
                &[MemberEntry::InnerList(&inner_items, &[(b"lvl", BareItem::Integer(1)), (b"ok", BareItem::Boolean(true))]), MemberEntry::Item(BareItem::Integer(42), &[]), MemberEntry::InnerList(&[], &[])],
                s,
            )
        });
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
        assert_eq!((list_bytes.as_slice(), dict_bytes.as_slice()), (br#"(a;q=0.5 "x\"y");lvl=1;ok, 42, ()"#.as_slice(), br#"k1=(a;q=0.5 "x\"y");p, flag;v=7, k2=foo"#.as_slice()));
        let (pl, pd): (Vec<_>, Vec<_>) = (parse_list(&list_bytes).collect::<Result<_, _>>().unwrap(), parse_dict(&dict_bytes).collect::<Result<_, _>>().unwrap());
        assert!(
            pl.len() == 3
                && matches!(pl[0], ListMember::InnerList(_))
                && matches!(pl[1], ListMember::Item(_))
                && matches!(pl[2], ListMember::InnerList(_))
                && pd.len() == 3
                && pd[0].0 == b"k1"
                && matches!(pd[0].1, ListMember::InnerList(_))
                && pd[1].0 == b"flag"
                && pd[2].0 == b"k2"
        );
        for n in [0usize, 1, 32, 33, 64, 128] {
            let keys: Vec<Vec<u8>> = (0..n).map(|i| format!("k{i}").into_bytes()).collect();
            let mut entries: Vec<(&[u8], BareItem<'_>)> = keys.iter().enumerate().map(|(i, k)| (k.as_slice(), BareItem::Integer(i as i64))).collect();
            if n > 0 {
                entries.push((keys[0].as_slice(), BareItem::Integer(999)));
            }
            if n > 1 {
                entries.push((keys[n - 1].as_slice(), BareItem::Boolean(true)));
                entries.push((keys[n / 2].as_slice(), BareItem::String(br#"v"x\y"#)));
            }
            let encoded = enc_with(4096, |s| encode_params(&entries, s));
            let wire = [b"1".as_slice(), &encoded].concat();
            let parsed = parse_item(&wire).unwrap();
            assert_eq!((enc_with(4096, |s| parsed.params.encode(s)).as_slice(), enc_with(4096, |s| parsed.encode_parsed(s)).as_slice()), (encoded.as_slice(), wire.as_slice()));
            if n > 0 {
                assert_eq!(parsed.params.get(&keys[0]), Some(BareItem::Integer(999)));
                if n > 1 {
                    assert_eq!((parsed.params.get(&keys[n - 1]), parsed.params.get(&keys[n / 2])), (Some(BareItem::Boolean(true)), Some(BareItem::String(br#"v\"x\\y"#))));
                }
                let parsed_keys: Vec<&[u8]> = parsed.params.iter().map(|(k, _)| k).collect();
                assert_eq!((parsed_keys.len(), parsed_keys[0], parsed_keys[n - 1]), (n, keys[0].as_slice(), keys[n - 1].as_slice()));
                let (mut small, mut vbuf) = (vec![0u8; encoded.len() - 1], vec![0u8; encoded.len() + 64]);
                let (mut ssink, mut vsink) = (SliceSink::new(&mut small), SliceSink::new(&mut vbuf));
                let mut bad_val = entries.clone();
                bad_val.push((keys[n - 1].as_slice(), BareItem::Token(b"bad token")));
                assert_eq!(
                    (encode_params(&entries, &mut ssink), ssink.is_empty(), parsed.params.encode(&mut ssink), ssink.is_empty(), encode_params(&bad_val, &mut vsink), vsink.is_empty()),
                    (Err(SfvError::Overflow), true, Err(SfvError::Overflow), true, Err(SfvError::InvalidValue), true)
                );
            }
        }
        let keys33: Vec<Vec<u8>> = (0..32).map(|i| format!("p{i}").into_bytes()).collect();
        let mut bad_entries: Vec<(&[u8], BareItem<'_>)> = keys33.iter().map(|k| (k.as_slice(), BareItem::Boolean(true))).collect();
        bad_entries.push((b"BAD", BareItem::Integer(1)));
        let mut buf = [0u8; 512];
        let mut sink = SliceSink::new(&mut buf);
        assert_eq!((encode_params(&bad_entries, &mut sink), sink.is_empty()), (Err(SfvError::InvalidKey), true));
    }
    #[test]
    fn forwarded_quoted_extension_round_trip_no_double_escape() {
        let (wire, el) = (br#"for=192.0.2.1;proto=https;ext="a\"b\\c""#, ForwardedElement::parse(br#"for=192.0.2.1;proto=https;ext="a\"b\\c""#).unwrap());
        let re = enc_with(128, |s| el.encode(s));
        let reparsed = ForwardedElement::parse(&re).unwrap();
        assert_eq!((el.extensions(), re.as_slice(), reparsed, enc_with(128, |s| reparsed.encode(s)).as_slice()), (&[(b"ext".as_slice(), br#"a\"b\\c"#.as_slice())][..], wire.as_slice(), el, wire.as_slice()));
        let hops: Vec<_> = parse_forwarded(br#"for=192.0.2.1;ext="a\"b\\c", for="[2001:db8::1]";note="x\"y""#).collect::<Result<_, _>>().unwrap();
        assert_eq!(
            (hops.len(), enc_with(128, |s| hops[0].encode(s)).as_slice(), enc_with(128, |s| hops[1].encode(s)).as_slice()),
            (2, br#"for=192.0.2.1;ext="a\"b\\c""#.as_slice(), br#"for="[2001:db8::1]";note="x\"y""#.as_slice())
        );
        let mut built = ForwardedElement::empty();
        built.for_node = Some(Node { id: NodeId::Ipv4(b"192.0.2.1"), port: None });
        built.push_extension(b"ext", br#"a"b\c"#).unwrap();
        let bw = enc_with(128, |s| built.encode(s));
        assert_eq!(
            (bw.as_slice(), enc_with(128, |s| ForwardedElement::parse(&bw).unwrap().encode(s)).as_slice(), enc_with(32, |s| fwd_unescape_quoted(br#"a\"b\\c"#, s)).as_slice()),
            (br#"for=192.0.2.1;ext="a\"b\\c""#.as_slice(), bw.as_slice(), br#"a"b\c"#.as_slice())
        );
        for bad in [br#"a"b"#.as_slice(), br#"a\"#, b"a\x00b", b"a\x80b"] {
            assert_eq!(fwd_unescape_quoted(bad, &mut SliceSink::new(&mut [0u8; 32])), Err(ForwardedError::InvalidSyntax));
        }
    }
    #[test]
    fn auth_quoted_challenge_round_trip_no_double_escape() {
        let chs: Vec<_> = parse_challenges(br#"Basic realm="a\"b\\c", Digest realm="x\"y\\z", qop=auth"#).collect::<Result<_, _>>().unwrap();
        let (c0, c1) = (enc_with(128, |s| chs[0].encode(s)), enc_with(128, |s| chs[1].encode(s)));
        assert_eq!(
            (chs.len(), c0.as_slice(), c1.as_slice(), enc_with(128, |s| parse_challenges(&c0).next().unwrap().unwrap().encode(s)).as_slice()),
            (2, br#"Basic realm="a\"b\\c""#.as_slice(), br#"Digest realm="x\"y\\z", qop=auth"#.as_slice(), c0.as_slice())
        );
        let (AuthPayload::Params(mut iter), AuthPayload::Params(diter)) = (chs[0].payload, chs[1].payload) else { panic!("expected params") };
        let (p0, dparams) = (iter.next().unwrap().unwrap(), diter.collect::<Result<Vec<AuthParam<'_>>, _>>().unwrap());
        assert_eq!(
            (
                p0.value,
                enc_with(32, |s| p0.unescape_value(s)).as_slice(),
                enc_with(32, |s| auth_unescape_quoted(p0.value, s)).as_slice(),
                enc_with(128, |s| encode_challenge_params(AuthScheme::Digest, &dparams, s)),
                enc_with(64, |s| encode_challenge(AuthScheme::Basic, &[(b"realm", br#"a"b\c"#)], s)).as_slice()
            ),
            (br#"a\"b\\c"#.as_slice(), br#"a"b\c"#.as_slice(), br#"a"b\c"#.as_slice(), c1, br#"Basic realm="a\"b\\c""#.as_slice())
        );
        let mut buf = [0u8; 32];
        let mut sink = SliceSink::new(&mut buf);
        for &(raw, err) in &[(br#"a\"#.as_slice(), AuthError::InvalidParam), (br#"a"b"#, AuthError::InvalidParam), (b"a\x00b", AuthError::InvalidControlByte)] {
            assert_eq!(auth_unescape_quoted(raw, &mut sink), Err(err));
        }
    }
    #[test]
    fn cors_rejects_wildcard_in_method_lists() {
        assert_eq!(
            (parse_allow_methods(b"*"), parse_allow_methods(b" * "), enc_with(16, |s| encode_allow_methods(&[CorsMethod::Other(b"*")], s)).as_slice()),
            (Ok(CorsMethods::Any), Ok(CorsMethods::Any), b"*".as_slice())
        );
        for bad in [b"GET, *".as_slice(), b"*, GET", b"*, *", b"GET, *, POST", b"*, ", b", *"] {
            assert_eq!(parse_allow_methods(bad), Err(CorsError::InvalidMethod));
        }
        for bad in [[CorsMethod::Get, CorsMethod::Other(b"*")].as_slice(), &[CorsMethod::Other(b"*"), CorsMethod::Get], &[CorsMethod::Other(b"*"), CorsMethod::Other(b"*")]] {
            let mut buf = [0u8; 32];
            let mut sink = SliceSink::new(&mut buf);
            assert_eq!((encode_allow_methods(bad, &mut sink), sink.is_empty()), (Err(CorsError::InvalidMethod), true));
        }
    }
    #[test]
    fn auth_challenge_iter_requires_sp_not_htab_after_scheme() {
        for bad in [b"Basic\trealm=\"x\"".as_slice(), b"Bearer\tabc=", b"Basic \trealm=\"x\"", b"Basic\t realm=\"x\"", b"Digest\trealm=\"a\", qop=auth"] {
            assert_eq!(parse_challenges(bad).collect::<Result<Vec<_>, _>>(), Err(AuthError::InvalidSyntax));
        }
        let (multi_sp, empty_ows): (Vec<_>, Vec<_>) =
            (parse_challenges(b"Basic   realm=\"x\", Bearer  abc=").collect::<Result<_, _>>().unwrap(), parse_challenges(b"Basic\t, Bearer realm=\"ok\"").collect::<Result<_, _>>().unwrap());
        assert_eq!(
            (multi_sp.len(), multi_sp[0].scheme, multi_sp[1].scheme, multi_sp[1].payload, empty_ows.len(), empty_ows[0].payload, empty_ows[1].scheme),
            (2, AuthScheme::Basic, AuthScheme::Bearer, AuthPayload::Token68(b"abc="), 2, AuthPayload::Empty, AuthScheme::Bearer)
        );
    }
    #[test]
    fn binary_http_write_http1_validates_content_length_syntax_and_duplicates() {
        let pack = |pairs: &[(&[u8], &[u8])]| -> (Vec<u8>, Vec<Header>, Span, Span, Span) {
            let (mut buf, mut hdrs) = (Vec::new(), Vec::with_capacity(pairs.len()));
            for &(n, v) in pairs {
                let no = buf.len() as u32;
                buf.extend_from_slice(n);
                let vo = buf.len() as u32;
                buf.extend_from_slice(v);
                hdrs.push(Header { name: Span { off: no, len: n.len() as u32 }, value: Span { off: vo, len: v.len() as u32 } });
            }
            let mut ps = |b: &[u8]| {
                let off = buf.len() as u32;
                buf.extend_from_slice(b);
                Span { off, len: b.len() as u32 }
            };
            let (m, a, p) = (ps(b"POST"), ps(b"example.com"), ps(b"/upload"));
            (buf, hdrs, m, a, p)
        };
        let (buf, reg, m, a, p) = pack(&[(b"content-length", b"42")]);
        let mut out = [0u8; 256];
        let mut sink = SliceSink::new(&mut out);
        write_http1_request(m, Some(a), Some(p), None, &reg, &buf, &mut sink).unwrap();
        assert_eq!(sink.as_slice(), b"POST /upload HTTP/1.1\r\nhost: example.com\r\ncontent-length: 42\r\n\r\n");
        for bad_cl in [b"".as_slice(), b"abc", b"-1", b"+5", b"5, 5", b"12a", b"99999999999999999999999"] {
            let (buf, reg, m, a, p) = pack(&[(b"content-length", bad_cl)]);
            let (mut o1, mut o2) = ([0u8; 256], [0u8; 256]);
            let (mut s1, mut s2) = (SliceSink::new(&mut o1), SliceSink::new(&mut o2));
            assert_eq!(
                (write_http1_request(m, Some(a), Some(p), None, &reg, &buf, &mut s1), s1.is_empty(), write_http1_response(200, &reg, &buf, &mut s2), s2.is_empty()),
                (Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedContentLength)), true, Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedContentLength)), true)
            );
        }
        for dup in [(b"5".as_slice(), b"10".as_slice()), (b"5", b"5")] {
            let (buf, reg, m, a, p) = pack(&[(b"content-length", dup.0), (b"content-length", dup.1)]);
            let (mut o1, mut o2) = ([0u8; 256], [0u8; 256]);
            let (mut s1, mut s2) = (SliceSink::new(&mut o1), SliceSink::new(&mut o2));
            assert_eq!(
                (write_http1_request(m, Some(a), Some(p), None, &reg, &buf, &mut s1), s1.is_empty(), write_http1_response(200, &reg, &buf, &mut s2), s2.is_empty()),
                (Err(BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength)), true, Err(BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength)), true)
            );
        }
        let (buf, reg, _, _, _) = pack(&[(b"content-length", b"0")]);
        let mut rout = [0u8; 128];
        let mut rsink = SliceSink::new(&mut rout);
        assert_eq!((write_http1_response(204, &reg, &buf, &mut rsink), rsink.is_empty()), (Err(BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody)), true));
    }
    #[test]
    fn content_disposition_rfc6266_and_rfc8187() {
        use marbhttp_header_secure::content_disposition::{parse_content_disposition, ContentDisposition, DispositionError, DispositionType, ExtValue};
        let cd = parse_content_disposition(b"attachment; filename=\"a \\\"quoted\\\" \\\\file.txt\"; filename*=UTF-8'en'hello%20%E2%82%AC%F0%9F%9A%80.txt").unwrap();
        assert_eq!((cd.kind, cd.filename_quoted, cd.filename), (DispositionType::Attachment, true, Some(b"a \\\"quoted\\\" \\\\file.txt".as_slice())));
        let mut unesc_buf = [0u8; 64];
        let mut unesc = SliceSink::new(&mut unesc_buf);
        assert_eq!((cd.unescape_filename(&mut unesc).unwrap().unwrap(), unesc.as_slice()), (20, b"a \"quoted\" \\file.txt".as_slice()));
        let ext = cd.filename_ext.unwrap();
        assert_eq!((ext.charset, ext.language), (b"UTF-8".as_slice(), Some(b"en".as_slice())));
        let mut dec_buf = [0u8; 64];
        let mut decoded = SliceSink::new(&mut dec_buf);
        ext.decode(&mut decoded).unwrap();
        assert_eq!(decoded.as_slice(), "hello €🚀.txt".as_bytes());
        let fd = parse_content_disposition(b"form-data; name=avatar; filename=pic.png").unwrap();
        assert_eq!((fd.kind, fd.name, fd.filename, fd.filename_quoted), (DispositionType::FormData, Some(b"avatar".as_slice()), Some(b"pic.png".as_slice()), false));
        assert_eq!(parse_content_disposition(b"signal; custom=1").unwrap().kind, DispositionType::Other(b"signal"));
        let mut enc_buf = [0u8; 128];
        let mut enc = SliceSink::new(&mut enc_buf);
        fd.encode(&mut enc).unwrap();
        assert_eq!(enc.as_slice(), b"form-data; name=\"avatar\"; filename=\"pic.png\"");
        let reparsed = ContentDisposition::parse(enc.as_slice()).unwrap();
        assert_eq!((reparsed.name, reparsed.filename), (Some(b"avatar".as_slice()), Some(b"pic.png".as_slice())));
        let mut small = [0u8; 10];
        let mut sink = SliceSink::new(&mut small);
        sink.try_extend_from_slice(b"PRE:").unwrap();
        assert_eq!((fd.encode(&mut sink), sink.as_slice()), (Err(DispositionError::BufferTooSmall), b"PRE:".as_slice()));
        assert_eq!(
            (
                parse_content_disposition(b""),
                parse_content_disposition(b"attachment; filename=a; filename=b"),
                parse_content_disposition(b"attachment; filename*=\"UTF-8''a\""),
                parse_content_disposition(b"attachment; filename*=UTF-8''%GG")
            ),
            (Err(DispositionError::Empty), Err(DispositionError::DuplicateParameter), Err(DispositionError::InvalidExtValue), Err(DispositionError::InvalidPercentEncoding))
        );
        let bad_utf8 = parse_content_disposition(b"attachment; filename*=UTF-8''%C0%AF").unwrap();
        let mut sink_arr = [0u8; 64];
        let mut sink_buf = SliceSink::new(&mut sink_arr);
        assert_eq!((bad_utf8.filename_ext.unwrap().decode(&mut sink_buf), sink_buf.as_slice().is_empty()), (Err(DispositionError::InvalidUtf8), true));
        assert_eq!(parse_content_disposition(b"attachment; filename*=UTF-8''a%0Db"), Err(DispositionError::ControlChar));
        let raw_ctl_ext = ExtValue { charset: b"UTF-8", language: None, value: b"a%0Db" };
        assert_eq!((raw_ctl_ext.decode(&mut sink_buf), sink_buf.as_slice().is_empty()), (Err(DispositionError::ControlChar), true));
    }
    #[test]
    fn forwarded_and_verify_http1_and_sfv_many_params() {
        use marbhttp_header_secure::{binary_http::verify_http1_request_head, sfv::ParamEntry, SecureConfig};
        let elems: Vec<_> = parse_forwarded(b"for=192.0.2.60;proto=https;by=\"_gazonk\";ext=\"quoted\\\"val\";host=example.com").collect::<Result<_, _>>().unwrap();
        assert_eq!((elems.len(), elems[0].for_node.unwrap().id), (1, NodeId::Ipv4(b"192.0.2.60")));
        let req = b"GET /items?a=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: marbhttp/1.0\r\nAccept: */*\r\n\r\n";
        let outcome = verify_http1_request_head(req, &SecureConfig::default()).unwrap();
        assert_eq!((outcome.consumed, outcome.header_count), (req.len(), 3));
        let mut owned_keys: Vec<String> = (0..40).map(|i| format!("k{i:02}")).collect();
        owned_keys.push("k05".to_string());
        let params: Vec<ParamEntry<'_>> = owned_keys.iter().enumerate().map(|(i, k)| (k.as_bytes(), BareItem::Integer(i as i64))).collect();
        let mut out_buf = [0u8; 512];
        let mut out = SliceSink::new(&mut out_buf);
        encode_item(BareItem::Token(b"tok"), &params, &mut out).unwrap();
        let s = core::str::from_utf8(out.as_slice()).unwrap();
        assert!(s.contains(";k05=40") && !s.contains(";k05=5;"));
    }
    #[test]
    fn content_disposition_ctl_lang_raw_helpers_and_quoted_name_round_trip() {
        use marbhttp_header_secure::content_disposition::{_parse_disposition_raw, _parse_ext_value, ContentDisposition, DispositionError};
        assert_eq!(ContentDisposition::parse(b"attachment; filename*=UTF-8''a%20b\x01"), Err(DispositionError::ControlChar));
        assert_eq!(ContentDisposition::parse(b"attachment; filename*=UTF-8'-en'a"), Err(DispositionError::InvalidExtValue));
        assert_eq!(ContentDisposition::parse(b"attachment; filename*=UTF-8'en-'a"), Err(DispositionError::InvalidExtValue));
        assert!(ContentDisposition::parse(b"attachment; filename*=UTF-8'en-US'a%20b.txt").is_ok());
        let ext = _parse_ext_value(b"UTF-8'en'hello%20world").unwrap();
        assert_eq!((ext.charset, ext.language, ext.value), (b"UTF-8".as_slice(), Some(b"en".as_slice()), b"hello%20world".as_slice()));
        let (kind, name, filename, quoted, filename_ext) = _parse_disposition_raw(b"form-data; name=\"File\"; filename=\"A.txt\"; filename*=UTF-8''B.txt").unwrap();
        assert_eq!((kind, name, filename, quoted, filename_ext), (b"form-data".as_slice(), Some(b"File".as_slice()), Some(b"A.txt".as_slice()), true, Some(b"UTF-8''B.txt".as_slice())));

        // Quoted name & filename round-trip preserves escapes byte-for-byte without double-escaping.
        let wire = br#"form-data; name="a\"b\\c"; filename="x\"y.txt""#;
        let parsed = ContentDisposition::parse(wire).unwrap();
        assert!(parsed.name_quoted && parsed.filename_quoted);
        let mut enc_buf = [0u8; 128];
        let mut enc_sink = SliceSink::new(&mut enc_buf);
        parsed.encode(&mut enc_sink).unwrap();
        assert_eq!(enc_sink.as_slice(), wire.as_slice());
        let reparsed = ContentDisposition::parse(enc_sink.as_slice()).unwrap();
        assert_eq!(reparsed, parsed);
        let mut name_buf = [0u8; 32];
        let mut name_sink = SliceSink::new(&mut name_buf);
        assert_eq!(parsed.unescape_name(&mut name_sink), Ok(Some(5)));
        assert_eq!(name_sink.as_slice(), br#"a"b\c"#);
        let mut fname_buf = [0u8; 32];
        let mut fname_sink = SliceSink::new(&mut fname_buf);
        assert_eq!(parsed.unescape_filename(&mut fname_sink), Ok(Some(7)));
        assert_eq!(fname_sink.as_slice(), br#"x"y.txt"#);
    }
    #[test]
    fn priority_merge_transactional() {
        use marbhttp_header_secure::ExtensiblePriority;
        let mut p = ExtensiblePriority::parse(b"u=1, i").unwrap();
        assert_eq!(p.merge(b"u=5"), Some(()));
        assert_eq!((p.urgency, p.incremental), (5, true));
        assert_eq!(p.merge(b"u=2, bad=\"unterminated"), None);
        assert_eq!((p.urgency, p.incremental), (5, true));
    }
    #[test]
    fn binary_http_outbound_validation_and_options_star() {
        use marbhttp_header_secure::{
            binary_http::{validate_outbound_request, validate_outbound_response, validate_outbound_trailers, validate_request_ex, ValidationProvenance},
            SecureConfig,
        };
        let cfg = SecureConfig::default();
        assert_eq!(validate_outbound_request(b"GET", Some(b"https"), Some(b"example.com"), Some(b"/ok"), [(b"accept".as_slice(), b"*/*".as_slice())], &cfg), Ok(None));
        assert_eq!(validate_outbound_request(b"GET", Some(b"https"), Some(b"example.com"), Some(b"/ok"), [(b"connection".as_slice(), b"keep-alive".as_slice())], &cfg), Err(BinaryHttpError::ForbiddenHeader));
        assert_eq!(validate_outbound_response(200, [(b"content-length".as_slice(), b"42".as_slice())], &cfg), Ok(Some(42)));
        assert_eq!(validate_outbound_response(204, [(b"content-length".as_slice(), b"0".as_slice())], &cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody)));
        assert_eq!(validate_outbound_trailers([(b"x-checksum".as_slice(), b"abc".as_slice())], &cfg), Ok(()));
        assert_eq!(validate_outbound_trailers([(b"content-length".as_slice(), b"5".as_slice())], &cfg), Err(BinaryHttpError::ForbiddenHeader));
        let mut buf = Vec::new();
        let mut push_hdr = |k: &[u8], v: &[u8]| {
            let no = buf.len() as u32;
            buf.extend_from_slice(k);
            let vo = buf.len() as u32;
            buf.extend_from_slice(v);
            Header { name: Span { off: no, len: k.len() as u32 }, value: Span { off: vo, len: v.len() as u32 } }
        };
        let hs = [push_hdr(b":method", b"OPTIONS"), push_hdr(b":scheme", b"https"), push_hdr(b":path", b"*")];
        let req_host_cfg = SecureConfig::new().with_require_authority_or_host(true);
        assert_eq!(validate_request_ex::<false, true, false>(&hs, &buf, ValidationProvenance::default(), &req_host_cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::MissingHost)));
        assert!(validate_request_ex::<false, true, true>(&hs, &buf, ValidationProvenance::default(), &req_host_cfg).is_ok());
    }
    #[test]
    fn binary_http_multi_cookie_write_and_rollback() {
        let mut hbuf = Vec::new();
        let mut add = |s: &[u8]| {
            let off = hbuf.len() as u32;
            hbuf.extend_from_slice(s);
            Span { off, len: s.len() as u32 }
        };
        let (m, a, p) = (add(b"GET"), add(b"example.com"), add(b"/"));
        let reg = [Header { name: add(b"cookie"), value: add(b"a=1") }, Header { name: add(b"x-id"), value: add(b"9") }, Header { name: add(b"cookie"), value: add(b"b=2") }];
        let mut out = [0u8; 128];
        let mut sink = SliceSink::new(&mut out);
        write_http1_request(m, Some(a), Some(p), None, &reg, &hbuf, &mut sink).unwrap();
        assert_eq!(sink.as_slice(), b"GET / HTTP/1.1\r\nhost: example.com\r\nx-id: 9\r\ncookie: a=1; b=2\r\n\r\n");
        let mut tiny = [0u8; 12];
        let mut tsink = SliceSink::new(&mut tiny);
        assert_eq!((write_http1_request(m, Some(a), Some(p), None, &reg, &hbuf, &mut tsink), tsink.as_slice().is_empty()), (Err(BinaryHttpError::BufferTooSmall), true));
    }
    #[test]
    fn content_disposition_raw_and_ext_reject_percent_decoded_ctls() {
        use marbhttp_header_secure::content_disposition::{_parse_disposition_raw, _parse_disposition_raw_strict, _parse_ext_value, parse_content_disposition, DispositionError};
        for bad_ext in [b"UTF-8''a%00b.txt".as_slice(), b"UTF-8''a%0Db.txt", b"UTF-8''a%0db.txt", b"UTF-8''a%0Ab.txt", b"UTF-8''a%0ab.txt", b"UTF-8''a%01b.txt", b"UTF-8''a%1Fb.txt", b"UTF-8''a%7Fb.txt"] {
            assert_eq!(_parse_ext_value(bad_ext), Err(DispositionError::ControlChar));
            let mut hdr = Vec::from(b"attachment; filename*=".as_slice());
            hdr.extend_from_slice(bad_ext);
            assert_eq!(
                (_parse_disposition_raw(&hdr), _parse_disposition_raw_strict(&hdr), parse_content_disposition(&hdr)),
                (Err(DispositionError::ControlChar), Err(DispositionError::ControlChar), Err(DispositionError::ControlChar))
            );
        }
        for tab_hdr in [
            b"form-data; name=\"a\tb\"".as_slice(),
            b"form-data; name=\"a\\\tb\"",
            b"form-data; name=\"k\"; filename=\"a\tb\"",
            b"form-data; name=\"k\"; filename=\"a\\\tb\"",
            b"form-data; name=\"k\"; filename*=UTF-8''a%09b.txt",
        ] {
            assert!(_parse_disposition_raw(tab_hdr).is_ok(), "non-strict should accept RFC 9110 HTAB: {tab_hdr:?}");
            assert!(parse_content_disposition(tab_hdr).is_ok(), "ContentDisposition::parse should accept RFC 9110 HTAB: {tab_hdr:?}");
            assert_eq!(_parse_disposition_raw_strict(tab_hdr), Err(DispositionError::ControlChar), "strict must reject HTAB: {tab_hdr:?}");
        }
        let ows_and_unknown = b"form-data;\t name\t=\t\"field\"\t;\tunknown=\"ok\tval\";\tfilename*=UTF-8''hello%20world.txt\t;\tfilename=\"a.txt\"";
        let expected = (b"form-data".as_slice(), Some(b"field".as_slice()), Some(b"a.txt".as_slice()), true, Some(b"UTF-8''hello%20world.txt".as_slice()));
        assert_eq!(_parse_disposition_raw(ows_and_unknown), Ok(expected));
        assert_eq!(_parse_disposition_raw_strict(ows_and_unknown), Ok(expected));
    }
    #[test]
    fn sfv_keyed_hash_linear_scaling_on_fnv1a_collisions() {
        use marbhttp_header_secure::sfv::ParamEntry;
        const FNV1A_BUCKET0_KEYS: [&[u8]; 256] = [
            b"k28b", b"k439", b"k6e1", b"k981", b"kf38", b"k13f0", b"k1517", b"k1706", b"k193a", b"k1980", b"k1a05", b"k21e8", b"k2495", b"k2613", b"k268d", b"k2749", b"k27af", b"k28aa", b"k2bf5", b"k2c9e", b"k2f03",
            b"k340b", b"k3499", b"k37d5", b"k3c24", b"k3d52", b"k3f3f", b"k3f87", b"k41c5", b"k4275", b"k4687", b"k47aa", b"k4936", b"k4b62", b"k5086", b"k51a4", b"k521b", b"k5525", b"k56bb", b"k59d3", b"k5ad6",
            b"k5b0a", b"k5ffc", b"k6258", b"k62fa", b"k6302", b"k6c30", b"k6c9f", b"k6f71", b"k7278", b"k7749", b"k781d", b"k79b8", b"k7a20", b"k7e1e", b"k8090", b"k81d2", b"k84ad", b"k86c8", b"k8753", b"k8a81",
            b"k8ffd", b"k900e", b"k9092", b"k921d", b"k93b0", b"k94c8", b"k97e9", b"k9827", b"k99f6", b"k9d46", b"ka0b3", b"ka485", b"ka7d2", b"kaa23", b"kab5a", b"kac65", b"kacdc", b"kad44", b"kb09d", b"kb0b9",
            b"kb2c0", b"kb507", b"kb56a", b"kb865", b"kbff9", b"kc081", b"kc1a7", b"kc30b", b"kcaab", b"kcbf8", b"kcc1d", b"kcdd4", b"kcecd", b"kcf46", b"kcf9e", b"kd323", b"kd38a", b"kd442", b"kd5d3", b"kd9cf",
            b"kdbb3", b"kdd03", b"ke019", b"ke0bd", b"ke35f", b"ke41e", b"ke598", b"ke5a0", b"ke693", b"ke921", b"ke99d", b"kee86", b"kef37", b"kf37e", b"kf601", b"kf83f", b"kf999", b"kf9a1", b"kfd98", b"kfda0",
            b"kff31", b"kff8d", b"k10307", b"k105b7", b"k1083a", b"k11387", b"k11d5b", b"k121ff", b"k12306", b"k12575", b"k1268c", b"k12c25", b"k12e52", b"k1337a", b"k13450", b"k134f9", b"k13656", b"k138ed", b"k1390c",
            b"k13998", b"k13a00", b"k13b8c", b"k13cb8", b"k13ec1", b"k141a3", b"k1425d", b"k144f7", b"k14e5f", b"k14ed9", b"k1518b", b"k15335", b"k1542a", b"k15674", b"k157b6", b"k158cb", b"k15a88", b"k1617f",
            b"k16293", b"k165a4", b"k16712", b"k168ae", b"k16b6d", b"k16fae", b"k17195", b"k171f8", b"k17313", b"k17450", b"k175df", b"k178c2", b"k17a86", b"k17d19", b"k180f8", b"k182a3", b"k1849a", b"k185e0",
            b"k18622", b"k18860", b"k18d17", b"k18f34", b"k191c2", b"k19752", b"k19891", b"k19d98", b"k19feb", b"k1a026", b"k1a1bc", b"k1a2e9", b"k1a347", b"k1a541", b"k1a6db", b"k1a750", b"k1aab6", b"k1ae31",
            b"k1afd7", b"k1b1e4", b"k1b27a", b"k1b5c6", b"k1b6f2", b"k1b846", b"k1baa3", b"k1bc46", b"k1bdda", b"k1bf25", b"k1bf9d", b"k1c0e3", b"k1c1bc", b"k1c61e", b"k1c798", b"k1c7a0", b"k1c967", b"k1cbdc",
            b"k1cce5", b"k1cd09", b"k1ce00", b"k1d190", b"k1d316", b"k1d4ee", b"k1d801", b"k1d9fb", b"k1dae3", b"k1dbc2", b"k1de7e", b"k1df98", b"k1dfa0", b"k1e0ee", b"k1e1b9", b"k1e486", b"k1e6c1", b"k1e7af",
            b"k1ea62", b"k1eba0", b"k1f4e6", b"k1f57a", b"k1f5d8", b"k1f650", b"k1f852", b"k1f9c1", b"k1fad6", b"k1fc71", b"k1fe28", b"k1ff0e", b"k20189", b"k204bb", b"k2056c", b"k20628", b"k20916", b"k20a21",
            b"k20c8a", b"k20ec6", b"k20f40", b"k210f7", b"k2120c", b"k21405", b"k21917", b"k21a23",
        ];
        let fnv1a_folded = |k: &[u8]| -> usize {
            let mut h = 0xcbf2_9ce4_8422_2325u64;
            for &b in k {
                h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3);
            }
            (h ^ (h >> 32)) as usize
        };
        debug_assert!(FNV1A_BUCKET0_KEYS.iter().all(|k| (fnv1a_folded(k) & 511) == 0));
        let mut params: [ParamEntry<'_>; 257] = [(b"", BareItem::Integer(0)); 257];
        for (i, &k) in FNV1A_BUCKET0_KEYS.iter().enumerate() {
            params[i] = (k, BareItem::Integer(i as i64));
        }
        params[256] = (FNV1A_BUCKET0_KEYS[10], BareItem::Integer(999_999));
        let mut out_arr = [0u8; 8192];
        let mut sink = SliceSink::new(&mut out_arr);
        encode_item(BareItem::Token(b"tok"), &params, &mut sink).unwrap();
        let encoded = core::str::from_utf8(sink.as_slice()).unwrap();
        assert!(encoded.contains(";k1a05=999999") && !encoded.contains(";k1a05=10;") && encoded.bytes().filter(|&b| b == b';').count() == 256);
    }
    #[test]
    fn sfv_swar_rejects_htab() {
        for &(bad, err) in &[
            (b"\t42".as_slice(), SfvError::InvalidSyntax),
            (b"42\t", SfvError::InvalidSyntax),
            (b"\"\t\"", SfvError::InvalidSyntax),
            (b"1;\tk=1", SfvError::InvalidKey),
            (b"1;k=\t1", SfvError::InvalidSyntax),
            (b"1;k=1\t", SfvError::InvalidSyntax),
        ] {
            assert_eq!(parse_item(bad), Err(err), "sfv_item={bad:?}");
        }
        for bad in [b"\t".as_slice(), b"\t1, 2", b"1, 2\t", b"(1\t2)", b"(\t1)", b"(1\t)"] {
            assert_eq!(parse_list(bad).find_map(Result::err), Some(SfvError::InvalidSyntax), "sfv_list={bad:?}");
        }
        for &(bad, err) in &[(b"\t".as_slice(), SfvError::InvalidKey), (b"\tu=1", SfvError::InvalidKey), (b"u=1\t", SfvError::InvalidSyntax), (b"a=(1\t2)", SfvError::InvalidSyntax), (b"u=1;\ti", SfvError::InvalidKey)] {
            assert_eq!(parse_dict(bad).find_map(Result::err), Some(err), "sfv_dict={bad:?}");
        }
        let mut out = [0u8; 32];
        assert_eq!(encode_item(BareItem::String(b"a\tb"), &[], &mut SliceSink::new(&mut out)), Err(SfvError::InvalidValue));
    }
    #[test]
    fn sfv_swar_simd_boundaries_and_round_trip() {
        use marbhttp_header_secure::sfv::{encode_dict, encode_list};
        let mut raw_bytes = [0u8; 48];
        for (i, b) in raw_bytes.iter_mut().enumerate() {
            *b = i as u8;
        }
        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for n in 0..=48 {
            let mut b64_buf = [0u8; 64];
            let mut b64_len = 0usize;
            for chunk in raw_bytes[..n].chunks(3) {
                let (b0, b1, b2) = (chunk[0] as usize, *chunk.get(1).unwrap_or(&0) as usize, *chunk.get(2).unwrap_or(&0) as usize);
                b64_buf[b64_len..b64_len + 4].copy_from_slice(&[
                    B64[b0 >> 2],
                    B64[((b0 & 3) << 4) | (b1 >> 4)],
                    if chunk.len() > 1 { B64[((b1 & 0x0f) << 2) | (b2 >> 6)] } else { b'=' },
                    if chunk.len() > 2 { B64[b2 & 0x3f] } else { b'=' },
                ]);
                b64_len += 4;
            }
            let b64 = &b64_buf[..b64_len];
            let mut wire_buf = [0u8; 66];
            wire_buf[0] = b':';
            wire_buf[1..1 + b64_len].copy_from_slice(b64);
            wire_buf[1 + b64_len] = b':';
            let wire = &wire_buf[..b64_len + 2];
            assert_eq!(parse_item(wire).unwrap().bare, BareItem::ByteSequence(b64));
            for pos in 0..b64.iter().take_while(|&&c| c != b'=').count() {
                let mut bad = wire_buf;
                bad[1 + pos] = b'!';
                assert_eq!(parse_item(&bad[..b64_len + 2]), Err(SfvError::InvalidSyntax), "n={n} pos={pos}");
            }
        }
        assert_eq!((parse_item(b":AB==:"), parse_item(b":AAB=:"), parse_item(b":AA=A:")), (Err(SfvError::InvalidSyntax), Err(SfvError::InvalidSyntax), Err(SfvError::InvalidSyntax)));
        for esc_pos in [0usize, 1, 7, 8, 9, 15, 16, 17, 31, 32] {
            let suffix = b"mid\\tail_0123456789abcdef";
            let mut plain_buf = [b'a'; 64];
            plain_buf[esc_pos] = b'"';
            plain_buf[esc_pos + 1..esc_pos + 1 + suffix.len()].copy_from_slice(suffix);
            let plain = &plain_buf[..esc_pos + 1 + suffix.len()];
            let (mut enc_arr, mut unesc_arr, mut raw_arr) = ([0u8; 128], [0u8; 128], [0u8; 128]);
            let (mut encoded, mut unescaped, mut raw_enc) = (SliceSink::new(&mut enc_arr), SliceSink::new(&mut unesc_arr), SliceSink::new(&mut raw_arr));
            encode_item(BareItem::String(plain), &[], &mut encoded).unwrap();
            let BareItem::String(raw) = parse_item(encoded.as_slice()).unwrap().bare else { panic!("expected string") };
            unescape_string(raw, &mut unescaped).unwrap();
            encode_item(BareItem::RawString(raw), &[], &mut raw_enc).unwrap();
            assert_eq!((unescaped.as_slice(), raw_enc.as_slice()), (plain, encoded.as_slice()));
        }
        let (mut dict_arr, mut list_arr) = ([0u8; 256], [0u8; 128]);
        let (mut dict_wire, mut list_wire) = (SliceSink::new(&mut dict_arr), SliceSink::new(&mut list_arr));
        encode_dict(
            &[
                (b"long_key_0123456789-._*", BareItem::Token(b"tok/0123456789:abcdef-xyz"), &[(b"p_0123456789", BareItem::Integer(42))]),
                (b"b64_key", BareItem::ByteSequence(b"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5+w=="), &[]),
                (b"disp", BareItem::DisplayString(b"hello%20%c3%a9"), &[]),
            ],
            &mut dict_wire,
        )
        .unwrap();
        let mut dit = parse_dict(dict_wire.as_slice());
        let e0 = dit.next().unwrap().unwrap();
        let e1 = dit.next().unwrap().unwrap();
        let e2 = dit.next().unwrap().unwrap();
        assert!(
            dit.next().is_none()
                && e0.0 == b"long_key_0123456789-._*"
                && matches!(e1.1, ListMember::Item(it) if it.bare == BareItem::ByteSequence(b"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5+w=="))
                && e2.0 == b"disp"
        );
        encode_list(&[(BareItem::String(b"alpha\"beta\\gamma_0123456789"), &[]), (BareItem::Boolean(true), &[])], &mut list_wire).unwrap();
        assert_eq!(parse_list(list_wire.as_slice()).map(Result::unwrap).count(), 2);
    }
    #[test]
    fn binary_http_write_http1_swar_and_multi_cookie_round_trip() {
        use marbhttp_header_secure::{binary_http::verify_http1_request_head, SecureConfig};
        let sp = |buf: &mut [u8], pos: &mut usize, s: &[u8]| {
            let off = *pos as u32;
            buf[*pos..*pos + s.len()].copy_from_slice(s);
            *pos += s.len();
            Span { off, len: s.len() as u32 }
        };
        let (mut buf, mut pos) = ([0u8; 256], 0usize);
        let (m, auth, path, host_val) = (sp(&mut buf, &mut pos, b"POST"), sp(&mut buf, &mut pos, b"api.example.com:443"), sp(&mut buf, &mut pos, b"/v1/orders?limit=25"), sp(&mut buf, &mut pos, b"API.EXAMPLE.COM:443"));
        let hdrs = [
            Header { name: sp(&mut buf, &mut pos, b"host"), value: host_val },
            Header { name: sp(&mut buf, &mut pos, b"cookie"), value: sp(&mut buf, &mut pos, b"sid=abc123") },
            Header { name: sp(&mut buf, &mut pos, b"content-type"), value: sp(&mut buf, &mut pos, b"application/json") },
            Header { name: sp(&mut buf, &mut pos, b"cookie"), value: sp(&mut buf, &mut pos, b"theme=dark") },
            Header { name: sp(&mut buf, &mut pos, b"cookie"), value: sp(&mut buf, &mut pos, b"lang=en-US") },
            Header { name: sp(&mut buf, &mut pos, b"te"), value: sp(&mut buf, &mut pos, b"trailers") },
        ];
        let (mut raw_a, mut raw_b, cfg) = ([0u8; 512], [0u8; 512], SecureConfig::default());
        let (mut sink_a, mut sink_b) = (SliceSink::new(&mut raw_a), SliceSink::new(&mut raw_b));
        write_http1_request(m, Some(auth), Some(path), Some(host_val), &hdrs, &buf[..pos], &mut sink_a).unwrap();
        write_http1_request(m, Some(auth), Some(path), Some(host_val), &hdrs, &buf[..pos], &mut sink_b).unwrap();
        let wire = sink_a.as_slice();
        assert!(
            wire == sink_b.into_written()
                && wire.windows(b"cookie: sid=abc123; theme=dark; lang=en-US\r\n".len()).any(|w| w == b"cookie: sid=abc123; theme=dark; lang=en-US\r\n")
                && verify_http1_request_head(wire, &cfg).is_ok()
        );

        let (mut lbuf, mut lpos, big_val, mut big_arr) = ([0u8; 768], 0usize, [b'x'; 300], [0u8; 1024]);
        let (lm, lauth, lpath) = (sp(&mut lbuf, &mut lpos, b"GET"), sp(&mut lbuf, &mut lpos, b"example.com"), sp(&mut lbuf, &mut lpos, b"/big"));
        let lhdrs = [Header { name: sp(&mut lbuf, &mut lpos, b"cookie"), value: sp(&mut lbuf, &mut lpos, &big_val) }, Header { name: sp(&mut lbuf, &mut lpos, b"cookie"), value: sp(&mut lbuf, &mut lpos, &big_val) }];
        let mut big_sink = SliceSink::new(&mut big_arr);
        write_http1_request(lm, Some(lauth), Some(lpath), None, &lhdrs, &lbuf[..lpos], &mut big_sink).unwrap();
        assert!(verify_http1_request_head(big_sink.as_slice(), &cfg).is_ok());

        for forbidden in [b"connection".as_slice(), b"upgrade", b"keep-alive", b"proxy-connection", b"transfer-encoding"] {
            let (mut fbuf, mut fpos, mut out_arr) = ([0u8; 64], 0usize, [0u8; 128]);
            let (fm, fa, fp) = (sp(&mut fbuf, &mut fpos, b"GET"), sp(&mut fbuf, &mut fpos, b"example.com"), sp(&mut fbuf, &mut fpos, b"/"));
            let fh = [Header { name: sp(&mut fbuf, &mut fpos, forbidden), value: sp(&mut fbuf, &mut fpos, b"close") }];
            assert_eq!(write_http1_request(fm, Some(fa), Some(fp), None, &fh, &fbuf[..fpos], &mut SliceSink::new(&mut out_arr)), Err(BinaryHttpError::ForbiddenHeader));
        }
        let (mut mbuf, mut mpos, mut mout) = ([0u8; 64], 0usize, [0u8; 128]);
        let (mm, ma, mp, mh_val) = (sp(&mut mbuf, &mut mpos, b"GET"), sp(&mut mbuf, &mut mpos, b"a.example.com"), sp(&mut mbuf, &mut mpos, b"/"), sp(&mut mbuf, &mut mpos, b"b.example.com"));
        let mhdrs = [Header { name: sp(&mut mbuf, &mut mpos, b"host"), value: mh_val }];
        assert_eq!(write_http1_request(mm, Some(ma), Some(mp), Some(mh_val), &mhdrs, &mbuf[..mpos], &mut SliceSink::new(&mut mout)), Err(BinaryHttpError::HeaderSecurity(SecureError::HostAuthorityMismatch)));

        let (mut rbuf, mut rpos, mut rout_arr) = ([0u8; 64], 0usize, [0u8; 128]);
        let cl = [Header { name: sp(&mut rbuf, &mut rpos, b"content-length"), value: sp(&mut rbuf, &mut rpos, b"10") }];
        let mut rout = SliceSink::new(&mut rout_arr);
        assert_eq!(write_http1_response(204, &cl, &rbuf[..rpos], &mut rout), Err(BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody)));
        write_http1_response(200, &cl, &rbuf[..rpos], &mut rout).unwrap();
        assert_eq!(rout.as_slice(), b"HTTP/1.1 200 \r\ncontent-length: 10\r\n\r\n");
    }
    #[test]
    fn sfv_1_to_3_param_dedup_and_swar_display_string() {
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
    }
    #[test]
    fn quoted_pair_unescape_swar_8b_boundaries() {
        let long_quoted = br#"0123456789abcdef\"middle-0123456789abcdef\\tail-0123456789"#;
        assert_eq!(enc_with(128, |s| auth_unescape_quoted(long_quoted, s)).as_slice(), b"0123456789abcdef\"middle-0123456789abcdef\\tail-0123456789");
        assert_eq!(enc_with(128, |s| fwd_unescape_quoted(long_quoted, s)).as_slice(), b"0123456789abcdef\"middle-0123456789abcdef\\tail-0123456789");
    }
    #[test]
    fn perf_track1_chunked_te_fast_path_and_smuggling_guards() {
        use marbhttp_header_secure::{binary_http::verify_http1_request_head, validate_preparsed_response_headers, Header, SecureConfig, SecureError, Span};
        let cfg = SecureConfig::default();
        let req_ok = b"POST /upload HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
        let out = verify_http1_request_head(req_ok, &cfg).unwrap();
        assert_eq!((out.is_chunked, out.header_count), (true, 2));
        // HTTP/1.0 chunked rejected
        assert_eq!(verify_http1_request_head(b"POST /up HTTP/1.0\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n", &cfg), Err(SecureError::MalformedTransferEncoding));
        // CL + TE and TE + CL smuggling rejected
        assert_eq!(verify_http1_request_head(b"POST /up HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", &cfg), Err(SecureError::ContentLengthAndTransferEncoding));
        assert_eq!(verify_http1_request_head(b"POST /up HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n", &cfg), Err(SecureError::ContentLengthAndTransferEncoding));
        // Duplicate TE: chunked rejected
        assert_eq!(verify_http1_request_head(b"POST /up HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", &cfg), Err(SecureError::DuplicateTransferEncoding));
        // Response chunked fast path & forbidden statuses (1xx, 204, 304)
        let resp_buf = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let hdrs = [Header { name: Span { off: 17, len: 17 }, value: Span { off: 36, len: 7 } }];
        assert!(validate_preparsed_response_headers(resp_buf, &hdrs, &cfg, 1, Some(200)).unwrap().is_chunked);
        for code in [100u16, 204, 304] {
            assert_eq!(validate_preparsed_response_headers(resp_buf, &hdrs, &cfg, 1, Some(code)), Err(SecureError::UnexpectedBody), "code={code}");
        }
    }
    #[test]
    fn perf_track2_huffman_13bit_vchar_and_mid_codec_string() {
        use marbhttp_header_secure::{
            binary_http::encode_string_prefixed,
            huffman::{huffman_decode_into_slice_checked, huffman_encode_into_slice, HUFF_FLAG_CLEAN_VALUE},
        };
        // 5 printable 13-bit VCHARs must take fast table and preserve HUFF_FLAG_CLEAN_VALUE
        for &sym in b"$@[]~" {
            let inp = [b'a', sym, b'z'];
            let mut enc = [0u8; 16];
            let n = huffman_encode_into_slice(&inp, &mut enc).unwrap();
            let mut dec = [0u8; 16];
            let (dn, flags) = huffman_decode_into_slice_checked(&enc[..n], &mut dec).unwrap();
            assert_eq!((&dec[..dn], (flags & HUFF_FLAG_CLEAN_VALUE) != 0), (inp.as_slice(), true), "sym={sym:#x}");
        }
        // NUL (0x00) is 13-bit non-VCHAR and must clear HUFF_FLAG_CLEAN_VALUE
        let mut enc_nul = [0u8; 16];
        let n = huffman_encode_into_slice(b"a\x00z", &mut enc_nul).unwrap();
        let mut dec_nul = [0u8; 16];
        let (_, flags) = huffman_decode_into_slice_checked(&enc_nul[..n], &mut dec_nul).unwrap();
        assert_eq!(flags & HUFF_FLAG_CLEAN_VALUE, 0);
        // Mid-size string (128..=512B) round-trip and overflow rollback
        let mid = [b'e'; 300];
        let mut out = [0u8; 512];
        let mut sink = SliceSink::new(&mut out);
        encode_string_prefixed(&mid, 7, 0x80, 0, true, &mut sink).unwrap();
        assert!(!sink.is_empty() && sink.len() < mid.len());
        let mut tiny = [0u8; 16];
        let mut tsink = SliceSink::new(&mut tiny);
        assert_eq!((encode_string_prefixed(&mid, 7, 0x80, 0, true, &mut tsink), tsink.is_empty()), (Err(marbhttp_header_secure::SinkOverflow), true));
    }
    #[cfg(feature = "alloc")]
    #[test]
    fn perf_track4_sanitize_hop_by_hop_and_header_map_rollback() {
        use marbhttp_header_secure::{sanitize_hop_by_hop, Header, HeaderMap, KnownHeader, Span};
        // Single Connection: keep-alive / close fast paths + clean TE: trailers preserving contiguous
        for conn in [b"keep-alive".as_slice(), b"close", b"KEEP-ALIVE"] {
            let mut h = HeaderMap::new();
            h.append(b"host", b"example.com").unwrap();
            h.append(b"connection", conn).unwrap();
            h.append(b"te", b"trailers").unwrap();
            h.append(b"proxy-authorization", b"Basic abc").unwrap();
            sanitize_hop_by_hop(&mut h, true);
            assert_eq!(h.get(KnownHeader::Connection), None);
            assert_eq!(h.get(KnownHeader::ProxyAuthorization), None);
            assert_eq!(h.get(KnownHeader::Te), Some(b"trailers".as_slice()));
            assert_eq!(h.get(KnownHeader::Host), Some(b"example.com".as_slice()));
        }
        // Stack-spill (> 16 nominated headers and > 256B) + protected headers preserved
        let mut h = HeaderMap::new();
        h.append(b"host", b"example.com").unwrap();
        h.append(b"authorization", b"Bearer tok").unwrap();
        let mut conn_val = String::from("host, authorization");
        for i in 0..20 {
            let name = format!("x-custom-hop-header-{i:02}-padding");
            h.append(name.as_bytes(), b"v").unwrap();
            conn_val.push_str(", ");
            conn_val.push_str(&name);
        }
        h.append(b"connection", conn_val.as_bytes()).unwrap();
        sanitize_hop_by_hop(&mut h, true);
        assert_eq!(h.get(KnownHeader::Host), Some(b"example.com".as_slice()));
        assert_eq!(h.get(KnownHeader::Authorization), Some(b"Bearer tok".as_slice()));
        assert_eq!(h.get(b"x-custom-hop-header-00-padding"), None);
        assert_eq!(h.get(b"x-custom-hop-header-19-padding"), None);
        // HeaderMap empty-map fast-path rollback on error leaves map empty
        let mut map = HeaderMap::new();
        let raw = b"hostexample.combad\x00namev";
        let hdrs = [Header { name: Span { off: 0, len: 4 }, value: Span { off: 4, len: 11 } }, Header { name: Span { off: 15, len: 8 }, value: Span { off: 23, len: 1 } }];
        assert_eq!(map.extend_from_headers(raw, &hdrs), Err(marbhttp_header_secure::SecureError::MalformedHeaderName));
        assert!(map.is_empty() && map.get(KnownHeader::Host).is_none());
        assert!(core::mem::size_of::<HeaderMap>() <= 200);
    }
    #[test]
    fn perf_track6_forwarded_cd_and_sfv_edge_cases() {
        use marbhttp_header_secure::{
            content_disposition::{parse_content_disposition, ContentDisposition, DispositionError, ExtValue},
            forwarded::{append_forwarded, ForwardedElement, ForwardedError, Node, NodeId},
            sfv::{encode_params, ParamEntry},
            SliceSink,
        };
        let mut hop = ForwardedElement::empty();
        hop.for_node = Some(Node { id: NodeId::Ipv4(b"10.0.0.1"), port: None });
        // append_forwarded error-equivalence with parse_forwarded
        for (bad, expected) in [
            (b"for=1.2.3.4,".as_slice(), ForwardedError::Empty),
            (b"for=1.2.3.4, , for=5.6.7.8", ForwardedError::Empty),
            (b"for=1.2.3.4;for=5.6.7.8", ForwardedError::InvalidSyntax),
            (b"host=bad host", ForwardedError::InvalidSyntax),
            (b"proto=1bad", ForwardedError::InvalidProto),
            (b"a=1;b=2;c=3;d=4;e=5;f=6;g=7;h=8;i=9", ForwardedError::TooManyExtensions),
        ] {
            let mut buf = [0u8; 128];
            let mut out = SliceSink::new(&mut buf);
            assert_eq!(append_forwarded(Some(bad), &hop, &mut out), Err(expected), "bad={bad:?}");
            assert!(out.is_empty());
        }
        // ContentDisposition single-pass filename* error precedence + >32B batched percent-decoding
        assert_eq!(parse_content_disposition(b"attachment; filename*=; a=1"), Err(DispositionError::InvalidParameter));
        assert_eq!(parse_content_disposition(b"attachment; filename*=UTF-8''a; filename*=UTF-8''b"), Err(DispositionError::DuplicateParameter));
        assert_eq!(parse_content_disposition(b"attachment; filename*=UTF-8''a%2; b=1"), Err(DispositionError::InvalidPercentEncoding));
        assert_eq!(parse_content_disposition(b"attachment; filename*=UTF-8''a%\x01; b=1"), Err(DispositionError::InvalidPercentEncoding));
        let many_pct = b"%C3%A9".repeat(25); // 50 decoded bytes (> 32B batch buffer)
        let ext = ExtValue { charset: b"UTF-8", language: None, value: &many_pct };
        let mut dec_buf = [0u8; 128];
        let mut dec = SliceSink::new(&mut dec_buf);
        ext.decode(&mut dec).unwrap();
        assert_eq!(dec.as_slice(), "é".repeat(25).as_bytes());
        let cd = ContentDisposition::parse(b"attachment; filename=\"a.txt\"; filename*=UTF-8'en'b%20c.txt").unwrap();
        let mut enc_buf = [0u8; 128];
        let mut enc = SliceSink::new(&mut enc_buf);
        cd.encode(&mut enc).unwrap();
        assert_eq!(enc.as_slice(), b"attachment; filename=\"a.txt\"; filename*=UTF-8'en'b%20c.txt");
        // SFV write_params 4..=32 direct slice dedup + invalid key rejection
        let params_6: [ParamEntry<'_>; 6] =
            [(b"k1", BareItem::Integer(1)), (b"k2", BareItem::Integer(2)), (b"k3", BareItem::Integer(3)), (b"k4", BareItem::Integer(4)), (b"k2", BareItem::Integer(20)), (b"k5", BareItem::Boolean(true))];
        let mut sfv_buf = [0u8; 128];
        let mut sfv_out = SliceSink::new(&mut sfv_buf);
        encode_params(&params_6, &mut sfv_out).unwrap();
        assert_eq!(sfv_out.as_slice(), b";k1=1;k2=20;k3=3;k4=4;k5");
        let mut bad_buf = [0u8; 64];
        assert_eq!(
            encode_params(&[(b"a", BareItem::Integer(1)), (b"b", BareItem::Integer(2)), (b"c", BareItem::Integer(3)), (b"BAD", BareItem::Integer(4))], &mut SliceSink::new(&mut bad_buf)),
            Err(SfvError::InvalidKey)
        );
        // RFC 9651 duplicate dictionary keys: last-write-wins in encode_dict & encode_dict_members
        let mut d_buf = [0u8; 128];
        let mut d_out = SliceSink::new(&mut d_buf);
        marbhttp_header_secure::sfv::encode_dict(&[(b"a", BareItem::Integer(1), &[]), (b"b", BareItem::Integer(2), &[]), (b"a", BareItem::Integer(3), &[(b"x", BareItem::Boolean(true))])], &mut d_out).unwrap();
        assert_eq!(d_out.as_slice(), b"a=3;x, b=2");
        let mut d_out = SliceSink::new(&mut d_buf);
        encode_dict_members(
            &[(b"k1", MemberEntry::Item(BareItem::Integer(1), &[])), (b"k2", MemberEntry::Item(BareItem::Boolean(true), &[])), (b"k1", MemberEntry::InnerList(&[(BareItem::Token(b"v"), &[])], &[]))],
            &mut d_out,
        )
        .unwrap();
        assert_eq!(d_out.as_slice(), b"k1=(v), k2");
        // ContentDisposition: ControlChar on HTAB in ext-value charset/lang + InvalidType, InvalidQuotedString, InvalidCharset
        assert_eq!(marbhttp_header_secure::content_disposition::_parse_disposition_raw_strict(b"attachment; filename*=UTF-8\t''a"), Err(DispositionError::ControlChar));
        assert_eq!(marbhttp_header_secure::content_disposition::_parse_disposition_raw_strict(b"attachment; filename*=UTF-8'en\t'a"), Err(DispositionError::ControlChar));
        assert_eq!(parse_content_disposition(b"; filename=a"), Err(DispositionError::InvalidType));
        assert_eq!(parse_content_disposition(b"attachment; filename=\"unclosed"), Err(DispositionError::InvalidQuotedString));
        assert_eq!(parse_content_disposition(b"attachment; filename*=''abc"), Err(DispositionError::InvalidCharset));
        // Framing::StreamDelimited & IndexingMode::{WithoutIndexing, NeverIndexed}
        use marbhttp_header_secure::binary_http::{expected_response_body_len, response_framing, Framing, IndexingMode, RequestMethod};
        assert_eq!(response_framing(200, None, RequestMethod::Other), Framing::StreamDelimited);
        assert_eq!(expected_response_body_len(200, None, RequestMethod::Other), None);
        assert_ne!(IndexingMode::WithoutIndexing, IndexingMode::NeverIndexed);
        assert_ne!(IndexingMode::Indexed, IndexingMode::WithoutIndexing);
    }
    #[cfg(feature = "alloc")]
    #[test]
    fn perf_hot_paths_edge_cases_and_invariants() {
        use marbhttp_header_secure::{
            content_disposition::{DispositionError, ExtValue},
            cors::{parse_max_age, CorsError},
            forwarded::{append_via, ForwardedElement, ForwardedError, Node, NodeId, NodePort, ViaHop},
            parse_hsts,
            sfv::{encode_dict, encode_params, parse_item, BareItem, ParamEntry, Params},
            ByteSink, HeaderMap, HstsError, KnownHeader, SecureError, SinkOverflow, SliceSink, StrictTransportSecurity, TypedHeader, TypedHeaderName, TypedInsertError,
        };

        // 1. sfv::Params size & >4 overflow + 8/32-entry dedup tiers.
        #[cfg(target_pointer_width = "64")]
        assert_eq!(core::mem::size_of::<Params<'_>>(), 56);
        let item = parse_item(b"1;a=1;b=2;c=3;d=4;e=5;b=20;f=6").unwrap();
        assert_eq!(
            (item.params.get(b"a"), item.params.get(b"b"), item.params.get(b"e"), item.params.get(b"f")),
            (Some(BareItem::Integer(1)), Some(BareItem::Integer(20)), Some(BareItem::Integer(5)), Some(BareItem::Integer(6)))
        );
        let mut p8: Vec<ParamEntry<'_>> = (0..8)
            .map(|i| {
                (
                    match i {
                        0 => b"k0".as_slice(),
                        1 => b"k1",
                        2 => b"k2",
                        3 => b"k3",
                        4 => b"k4",
                        5 => b"k5",
                        6 => b"k6",
                        _ => b"k7",
                    },
                    BareItem::Integer(i),
                )
            })
            .collect();
        p8.push((b"k3", BareItem::Integer(99)));
        let mut out = Vec::new();
        encode_params(&p8, &mut out).unwrap();
        assert_eq!(out.as_slice(), b";k0=0;k1=1;k2=2;k3=99;k4=4;k5=5;k6=6;k7=7");
        let mut keys36: Vec<String> = (0..36).map(|i| format!("k{i:02}")).collect();
        keys36.push("k05".to_string());
        let dict36: Vec<(&[u8], BareItem<'_>, &[ParamEntry<'_>])> = keys36.iter().enumerate().map(|(i, k)| (k.as_bytes(), BareItem::Integer(i as i64), &[][..])).collect();
        out.clear();
        encode_dict(&dict36, &mut out).unwrap();
        assert!(out.starts_with(b"k00=0, k01=1, k02=2, k03=3, k04=4, k05=36, k06=6"));

        // 2. ExtValue::decode truncated UTF-8 before ASCII + SWAR re-entry after %XX.
        let mut dec_buf = [0u8; 128];
        assert_eq!(ExtValue { charset: b"UTF-8", language: None, value: b"%C3a" }.decode(&mut SliceSink::new(&mut dec_buf)), Err(DispositionError::InvalidUtf8));
        let long_ascii_after_pct = b"%200123456789abcdef_ghijklmnop%C3%A9_0123456789abcdef";
        let mut dec = SliceSink::new(&mut dec_buf);
        ExtValue { charset: b"UTF-8", language: None, value: long_ascii_after_pct }.decode(&mut dec).unwrap();
        assert_eq!(dec.as_slice(), " 0123456789abcdef_ghijklmnopé_0123456789abcdef".as_bytes());

        // 3. HSTS error precedence (InvalidSyntax > DuplicateDirective > InvalidMaxAge) + 19/20-digit u64 boundaries.
        assert_eq!(parse_hsts(b"max-age=1; max-age=2 bad"), Err(HstsError::InvalidSyntax));
        assert_eq!(parse_hsts(b"max-age=1; max-age=abc"), Err(HstsError::DuplicateDirective));
        assert_eq!(parse_hsts(b"max-age=1; max-age"), Err(HstsError::DuplicateDirective));
        assert_eq!(parse_hsts(b"max-age=1; max-age bad"), Err(HstsError::InvalidSyntax));
        assert_eq!(parse_hsts(b"max-age=9999999999999999999").unwrap().max_age, 9_999_999_999_999_999_999);
        assert_eq!(parse_hsts(b"max-age=18446744073709551615").unwrap().max_age, u64::MAX);
        assert_eq!(parse_hsts(b"max-age=18446744073709551616"), Err(HstsError::InvalidMaxAge));
        assert_eq!(parse_max_age(b"9999999999999999999"), Ok(9_999_999_999_999_999_999));
        assert_eq!(parse_max_age(b"18446744073709551615"), Ok(u64::MAX));
        assert_eq!(parse_max_age(b"18446744073709551616"), Err(CorsError::Overflow));

        // 4. Forwarded IPv6 bracket parsing, quoted host encoding, and append_via rollback.
        let mut hop = ForwardedElement::empty();
        hop.for_node = Some(Node { id: NodeId::Ipv6(b"2001:db8:85a3:0:0:8a2e:370:7334"), port: Some(NodePort::Numeric(8443)) });
        hop.host = Some(b"[2001:db8::1]:8443");
        let mut fbuf = [0u8; 128];
        let mut fsink = SliceSink::new(&mut fbuf);
        hop.encode(&mut fsink).unwrap();
        assert_eq!(fsink.as_slice(), br#"for="[2001:db8:85a3:0:0:8a2e:370:7334]:8443";host="[2001:db8::1]:8443""#);
        assert_eq!(ForwardedElement::parse(fsink.as_slice()).unwrap(), hop);
        let mut tiny_via = [0u8; 12];
        let mut vsink = SliceSink::new(&mut tiny_via);
        vsink.try_extend_from_slice(b"keep").unwrap();
        let vhop = ViaHop { protocol_name: Some(b"HTTP"), protocol_version: b"2", received_by: b"edge-proxy", comment: None };
        assert_eq!(append_via(Some(b"1.1 p1"), &vhop, &mut vsink), Err(ForwardedError::Overflow));
        assert_eq!(vsink.as_slice(), b"keep");

        // 5. HeaderMap::typed_insert / typed_append rollback on encode error and invalid value.
        struct BadValHeader;
        impl<'a> TypedHeader<'a> for BadValHeader {
            type DecodeError = SecureError;
            type EncodeError = SinkOverflow;
            const NAME: TypedHeaderName = TypedHeaderName::Custom(b"x-bad-typed");
            fn decode(_: &'a [u8]) -> Result<Self, Self::DecodeError> {
                Ok(Self)
            }
            fn encode<S: ByteSink + ?Sized>(&self, sink: &mut S) -> Result<usize, Self::EncodeError> {
                sink.try_extend_from_slice(b"bad\r\nval")?;
                Ok(8)
            }
        }
        let mut hmap = HeaderMap::new();
        hmap.typed_insert(&StrictTransportSecurity { max_age: 60, include_sub_domains: true, preload: false }).unwrap();
        assert_eq!(hmap.get(KnownHeader::StrictTransportSecurity), Some(b"max-age=60; includeSubDomains".as_slice()));
        assert!(matches!(hmap.typed_insert(&BadValHeader), Err(TypedInsertError::Header(SecureError::MalformedHeaderValue))));
        assert!(matches!(hmap.typed_append(&BadValHeader), Err(TypedInsertError::Header(SecureError::MalformedHeaderValue))));
        assert_eq!((hmap.len(), hmap.get("x-bad-typed")), (1, None));
    }
}

mod wave_46a_nostd {
    use marbhttp_header_secure::cookie::{encode_cookies, Cookie, CookieError, SameSite, SetCookie};
    use marbhttp_header_secure::cors::{CorsAllowedOrigins, CorsMethod, CorsMethodMask, CorsPolicy, CorsRejectReason};
    use marbhttp_header_secure::link::{encode_link_value, parse_link, LinkError, LinkValue};
    use marbhttp_header_secure::{hex_nibble, is_tchar_byte, ByteSink, SliceSink, HEX_LUT_STATIC};

    #[test]
    fn rfc8288_link_nostd_parse_encode_roundtrip_and_non_ascii_reject() {
        let raw = br#"<https://api.example.com/items?page=2>; rel="next"; type="application/json"; title="Page \"2\" \\ Next"; hreflang=en, </style.css>; rel=preload; as="style"; crossorigin"#;
        let link = parse_link(raw).expect("valid Link header");
        assert_eq!(link.as_bytes(), raw);
        let mut it = link.iter();
        let v0 = it.next().unwrap();
        let v1 = it.next().unwrap();
        assert!(it.next().is_none());
        assert_eq!(v0.target, b"https://api.example.com/items?page=2");
        assert_eq!(v0.rel(), Some(b"next".as_slice()));
        assert!(v0.has_rel(b"NEXT"));
        assert_eq!(v0.media_type(), Some(b"application/json".as_slice()));
        assert_eq!(v0.title(), Some(br#"Page \"2\" \\ Next"#.as_slice()));
        assert_eq!(v0.hreflang(), Some(b"en".as_slice()));
        assert_eq!(v1.target, b"/style.css");
        assert_eq!(v1.rel(), Some(b"preload".as_slice()));
        assert_eq!(v1.param(b"as").map(|p| p.value), Some(b"style".as_slice()));
        assert_eq!(v1.param(b"crossorigin").map(|p| p.value), Some(b"".as_slice()));
        assert_eq!(link.find_rel(b"NEXT").map(|v| v.target), Some(b"https://api.example.com/items?page=2".as_slice()));
        assert_eq!(link.find_rel(b"preload").map(|v| v.target), Some(b"/style.css".as_slice()));
        assert_eq!(link.find_rel(b"prev"), None);

        // Quoted-string parameter round-trip must NOT double-escape \" or \\!
        let mut buf = [0u8; 256];
        let mut sink = SliceSink::new(&mut buf);
        v0.encode(&mut sink).unwrap();
        assert_eq!(sink.as_slice(), br#"<https://api.example.com/items?page=2>; rel=next; type="application/json"; title="Page \"2\" \\ Next"; hreflang=en"#);
        let reparsed = LinkValue::parse(sink.as_slice()).unwrap();
        assert_eq!(reparsed.title(), v0.title());

        // LinkValue::new and encode_link_value
        let mut sink2 = SliceSink::new(&mut buf);
        LinkValue::new(b"/bare").encode(&mut sink2).unwrap();
        assert_eq!(sink2.as_slice(), b"</bare>");
        let mut sink3 = SliceSink::new(&mut buf);
        encode_link_value(b"/next", &[(b"rel", b"next"), (b"title", b"Next \"Page\""), (b"nopreload", b"")], &mut sink3).unwrap();
        assert_eq!(sink3.as_slice(), br#"</next>; rel=next; title="Next \"Page\""; nopreload="""#);

        // Non-ASCII bytes in Link target must be rejected per RFC 8288
        assert_eq!(parse_link(b"</caf\xc3\xa9>; rel=next"), Err(LinkError::InvalidTarget));
        assert_eq!(LinkValue::parse(b"</bad\x80target>"), Err(LinkError::InvalidTarget));
        let mut sink_err = SliceSink::new(&mut buf);
        assert_eq!(LinkValue::new(b"/caf\xc3\xa9").encode(&mut sink_err), Err(LinkError::InvalidTarget));
        assert_eq!(encode_link_value(b"/\xff", &[], &mut sink_err), Err(LinkError::InvalidTarget));
        assert!(sink_err.as_slice().is_empty());

        // Transactional rollback on overflow
        let mut tiny = [0u8; 8];
        let mut tsink = SliceSink::new(&mut tiny);
        tsink.try_extend_from_slice(b"KEEP").unwrap();
        assert_eq!(v0.encode(&mut tsink), Err(LinkError::Overflow));
        assert_eq!(tsink.as_slice(), b"KEEP");

        // Error cases
        assert_eq!(parse_link(b"   "), Err(LinkError::Empty));
        assert_eq!(parse_link(b"/no-angle; rel=next"), Err(LinkError::MissingOpenAngle));
        assert_eq!(parse_link(b"</unclosed"), Err(LinkError::MissingCloseAngle));
        assert_eq!(parse_link(b"</bad\r\ntarget>"), Err(LinkError::InvalidTarget));
        assert_eq!(parse_link(b"</ok>; bad param=1"), Err(LinkError::InvalidParameter));
        assert_eq!(parse_link(b"</ok>; title=\"unterminated"), Err(LinkError::InvalidParameter));
    }

    #[test]
    fn cookie_nostd_builders_and_get_lookup() {
        const BUILT: SetCookie<'static> = SetCookie::new(b"__Host-sid", b"abc123")
            .with_expires(b"Wed, 21 Oct 2015 07:28:00 GMT")
            .with_max_age(3600)
            .with_path(b"/")
            .with_secure(true)
            .with_http_only(true)
            .with_same_site(SameSite::Strict)
            .with_partitioned(true);
        let mut buf = [0u8; 256];
        let mut sink = SliceSink::new(&mut buf);
        BUILT.encode(&mut sink).unwrap();
        let reparsed = SetCookie::parse(sink.as_slice()).unwrap();
        assert_eq!(reparsed.name, b"__Host-sid");
        assert_eq!(reparsed.value, b"abc123");
        assert_eq!(reparsed.max_age, Some(3600));
        assert!(reparsed.secure && reparsed.http_only && reparsed.partitioned);
        assert_eq!(reparsed.same_site, Some(SameSite::Strict));

        let with_dom = SetCookie::new(b"pref", b"dark").with_domain(b"example.com");
        assert_eq!(with_dom.domain, Some(b"example.com".as_slice()));

        const RM: SetCookie<'static> = SetCookie::removal(b"sid");
        let mut sink2 = SliceSink::new(&mut buf);
        RM.encode(&mut sink2).unwrap();
        assert_eq!(sink2.as_slice(), b"sid=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0");

        let mut sink3 = SliceSink::new(&mut buf);
        encode_cookies(&[(b"a", b"1"), (b"b", b"two"), (b"c", b"three=3")], &mut sink3).unwrap();
        assert_eq!(sink3.as_slice(), b"a=1; b=two; c=three=3");
        let parsed = Cookie::parse(sink3.as_slice()).unwrap();
        assert_eq!(parsed.as_bytes(), b"a=1; b=two; c=three=3");
        assert_eq!(parsed.get(b"a"), Some(b"1".as_slice()));
        assert_eq!(parsed.get(b"b"), Some(b"two".as_slice()));
        assert_eq!(parsed.get(b"c"), Some(b"three=3".as_slice()));
        assert_eq!(parsed.get(b"c=three"), None);
        assert_eq!(parsed.get(b""), None);
        assert_eq!(parsed.get(b"missing"), None);
        assert_eq!(parsed.iter().count(), 3);

        let mut sink_err = SliceSink::new(&mut buf);
        assert_eq!(encode_cookies(&[], &mut sink_err), Err(CookieError::EmptyName));
        assert_eq!(encode_cookies(&[(b"bad name", b"1")], &mut sink_err), Err(CookieError::InvalidName));
        assert_eq!(encode_cookies(&[(b"a", b"bad;val")], &mut sink_err), Err(CookieError::InvalidValue));
        let mut tiny = [0u8; 6];
        let mut tsink = SliceSink::new(&mut tiny);
        tsink.try_extend_from_slice(b"OK").unwrap();
        assert_eq!(encode_cookies(&[(b"a", b"1"), (b"b", b"2")], &mut tsink), Err(CookieError::Overflow));
        assert_eq!(tsink.as_slice(), b"OK");
    }

    #[test]
    fn cors_policy_nostd_authorization_with_wildcard_and_static_lut_helpers() {
        const AUTH_ONLY: &[&[u8]] = &[b"Authorization"];
        let mut methods = CorsMethodMask::EMPTY;
        methods.insert(CorsMethod::Get);
        methods.insert(CorsMethod::Post);
        let origin = Some(b"https://app.example.com".as_slice());

        // Wildcard allow_any_header without explicit Authorization rejects Authorization
        let wild_no_auth = CorsPolicy::new(CorsAllowedOrigins::Any).with_allow_any_header(true).with_methods(methods);
        assert_eq!(wild_no_auth.evaluate_preflight(origin, Some(b"GET"), Some(b"Authorization")), Err(CorsRejectReason::HeaderNotAllowed));

        // Wildcard allow_any_header WITH explicit Authorization accepts Authorization and preserves it in allow_headers
        let wild_with_auth = CorsPolicy::new(CorsAllowedOrigins::Any).with_allow_any_header(true).with_headers(AUTH_ONLY).with_methods(methods);
        let dec = wild_with_auth.evaluate_preflight(origin, Some(b"GET"), Some(b"Authorization, X-Custom")).unwrap();
        assert!(dec.allow_any_header);
        assert_eq!(dec.allow_headers, AUTH_ONLY);

        // Static LUT helpers
        assert!(is_tchar_byte(b'A') && is_tchar_byte(b'-') && !is_tchar_byte(b' ') && !is_tchar_byte(b':'));
        assert_eq!(hex_nibble(b'0'), 0);
        assert_eq!(hex_nibble(b'f'), 15);
        assert_eq!(hex_nibble(b'G'), 0xFF);
        assert_eq!(HEX_LUT_STATIC[b'A' as usize], 10);
    }
}

#[cfg(feature = "alloc")]
mod wave_46a_parity {
    use marbhttp_header_secure::auth::{parse_authorization, Credentials};
    use marbhttp_header_secure::binary_http::BinaryHttpError;
    use marbhttp_header_secure::cookie::Cookie;
    use marbhttp_header_secure::cors::{AccessControlAllowOrigin, CorsAllowedOrigins, CorsDecision, CorsHeaderList, CorsMethod, CorsMethodMask, CorsPolicy, CorsRejectReason, CorsRequestHeaders};
    use marbhttp_header_secure::forwarded::{ForwardedElement, ViaHop};
    use marbhttp_header_secure::link::{parse_link, Link};
    use marbhttp_header_secure::{HeaderMap, KnownHeader, SecureConfig, SecureError, SliceSink};

    #[test]
    fn rfc8288_link_typed_header_integration() {
        let raw = br#"<https://api.example.com/items?page=2>; rel="next"; type="application/json", </style.css>; rel=preload; as="style"; crossorigin"#;
        let link = parse_link(raw).expect("valid Link header");
        let mut map = HeaderMap::new();
        map.typed_insert(&link).unwrap();
        let decoded = map.typed_get::<Link<'_>>().unwrap().unwrap();
        assert_eq!(decoded, link);
    }

    #[test]
    fn header_map_ergonomics_eq_keys_len_and_utf8_accessors() {
        let mut a = HeaderMap::new();
        assert_eq!(a.keys_len(), 0);
        a.insert(KnownHeader::Host, b"example.com").unwrap();
        a.append(KnownHeader::SetCookie, b"a=1").unwrap();
        a.append(KnownHeader::SetCookie, b"b=2").unwrap();
        a.insert("X-Custom", b"hello").unwrap();
        a.append("x-custom", b"world").unwrap();
        assert_eq!(a.len(), 5);
        assert_eq!(a.keys_len(), 3);

        // UTF-8 helpers
        assert_eq!(a.get_str(KnownHeader::Host), Some(Ok("example.com")));
        assert_eq!(a.get_str(KnownHeader::UserAgent), None);
        let cookies: Vec<_> = a.get_all_str(KnownHeader::SetCookie).collect();
        assert_eq!(cookies, vec![Ok("a=1"), Ok("b=2")]);

        // Non-UTF-8 value returns Some(Err(_))
        a.insert("X-Bin", [0x80, 0xff]).unwrap();
        assert_eq!(a.keys_len(), 4);
        assert!(matches!(a.get_str("x-bin"), Some(Err(_))));
        let bins: Vec<_> = a.get_all_str("X-Bin").collect();
        assert_eq!(bins.len(), 1);
        assert_eq!(bins[0].unwrap_err().valid_up_to(), 0);

        // PartialEq / Eq: order-independent keys, order-sensitive multi-values, case-insensitive names
        let mut b = HeaderMap::new();
        b.insert("x-bin", [0x80, 0xff]).unwrap();
        b.insert("X-CUSTOM", b"hello").unwrap();
        b.append("x-custom", b"world").unwrap();
        b.append(KnownHeader::SetCookie, b"a=1").unwrap();
        b.append(KnownHeader::SetCookie, b"b=2").unwrap();
        b.insert(KnownHeader::Host, b"example.com").unwrap();
        assert_eq!(a, b);

        // Multi-value order matters
        let mut c = HeaderMap::new();
        c.insert("x-bin", [0x80, 0xff]).unwrap();
        c.insert("x-custom", b"world").unwrap();
        c.append("x-custom", b"hello").unwrap();
        c.append(KnownHeader::SetCookie, b"a=1").unwrap();
        c.append(KnownHeader::SetCookie, b"b=2").unwrap();
        c.insert(KnownHeader::Host, b"example.com").unwrap();
        assert_ne!(a, c);

        // keys_len tracks remove / retain / drain / clear
        assert!(a.remove("X-Bin"));
        assert_eq!(a.keys_len(), 3);
        a.retain(|name, _| !name.eq_ignore_ascii_case(b"x-custom"));
        assert_eq!(a.keys_len(), 2);
        let drained: Vec<_> = a.drain().collect();
        assert_eq!(drained.len(), 3);
        assert_eq!(a.keys_len(), 0);
        b.clear();
        assert_eq!(b.keys_len(), 0);
        assert_eq!(a, b);
    }

    #[test]
    fn header_map_eq_stale_custom_slots_no_oob_panic_and_cross_seed() {
        // Regression for HeaderMap::eq OOB panic / stale custom_chains slots after remove + clear/compact.
        let mut m1 = HeaderMap::with_seed(111);
        for i in 0..32u32 {
            let k = format!("x-custom-{i:02}");
            m1.insert(k.as_bytes(), b"val").unwrap();
        }
        // Remove many keys so backward-shift delete leaves stale custom_chains indices
        for i in 0..30u32 {
            let k = format!("x-custom-{i:02}");
            assert!(m1.remove(k.as_bytes()));
        }
        // Trigger compaction / clear + re-insert with fewer entries (shrinks entries.len() below stale indices!)
        m1.clear();
        m1.insert("x-live", b"1").unwrap();

        let mut m2 = HeaderMap::with_seed(111);
        m2.insert("X-LIVE", b"1").unwrap();
        assert_eq!(m1, m2);
        assert_eq!(m2, m1);

        // Cross-seed equality
        let mut m3 = HeaderMap::with_seed(999);
        m3.insert("x-live", b"1").unwrap();
        assert_eq!(m1, m3);
        assert_eq!(m3, m1);

        // Different wire_bytes fast reject
        let mut m4 = HeaderMap::with_seed(111);
        m4.insert("x-live", b"12").unwrap();
        assert_ne!(m1, m4);
    }

    #[test]
    fn cors_policy_expose_headers_apply_to_headers_and_large_allowlist() {
        const ALLOWED_ORIGINS: &[&[u8]] = &[b"https://app.example.com"];
        const CUSTOM_HEADERS: &[&[u8]] =
            &[b"X-Custom-01", b"X-Custom-02", b"X-Custom-03", b"X-Custom-04", b"X-Custom-05", b"X-Custom-06", b"X-Custom-07", b"X-Custom-08", b"X-Custom-09", b"X-Custom-10", b"X-Custom-11", b"X-Custom-12"];
        const EXPOSE: &[&[u8]] = &[b"X-Request-Id", b"X-RateLimit-Remaining"];
        let mut methods = CorsMethodMask::EMPTY;
        methods.insert(CorsMethod::Get);
        methods.insert(CorsMethod::Post);

        let policy = CorsPolicy::new(CorsAllowedOrigins::List(ALLOWED_ORIGINS)).with_methods(methods).with_headers(CUSTOM_HEADERS).with_expose_headers(EXPOSE).with_credentials(true).with_max_age(600);

        let origin = Some(b"https://app.example.com".as_slice());

        // Actual request: sets ACAO, ACAC, ACEH, Vary: Origin
        let dec_actual = policy.evaluate_actual(origin).unwrap();
        assert_eq!(dec_actual.expose_headers, EXPOSE);
        let mut h_actual = HeaderMap::new();
        h_actual.insert(KnownHeader::Vary, b"Accept-Encoding").unwrap();
        dec_actual.apply_to_headers(&mut h_actual).unwrap();
        assert_eq!(h_actual.get(KnownHeader::AccessControlAllowOrigin), Some(b"https://app.example.com".as_slice()));
        assert_eq!(h_actual.get(KnownHeader::AccessControlAllowCredentials), Some(b"true".as_slice()));
        assert_eq!(h_actual.get(KnownHeader::AccessControlExposeHeaders), Some(b"X-Request-Id, X-RateLimit-Remaining".as_slice()));
        let vary_vals: Vec<_> = h_actual.get_all(KnownHeader::Vary).collect();
        assert_eq!(vary_vals, vec![b"Accept-Encoding".as_slice(), b"Origin".as_slice()]);

        // Preflight with >8 custom headers (exercises Bloom + hash table path)
        let dec_pre = policy.evaluate_preflight(origin, Some(b"POST"), Some(b"x-custom-01, X-Custom-12, x-custom-07")).unwrap();
        assert!(dec_pre.vary_origin && dec_pre.vary_request_method && dec_pre.vary_request_headers);
        let mut h_pre = HeaderMap::new();
        dec_pre.apply_to_headers(&mut h_pre).unwrap();
        assert_eq!(h_pre.get(KnownHeader::AccessControlAllowOrigin), Some(b"https://app.example.com".as_slice()));
        assert_eq!(h_pre.get(KnownHeader::AccessControlAllowCredentials), Some(b"true".as_slice()));
        assert_eq!(h_pre.get(KnownHeader::AccessControlAllowMethods), Some(b"GET, POST".as_slice()));
        assert_eq!(
            h_pre.get(KnownHeader::AccessControlAllowHeaders),
            Some(b"X-Custom-01, X-Custom-02, X-Custom-03, X-Custom-04, X-Custom-05, X-Custom-06, X-Custom-07, X-Custom-08, X-Custom-09, X-Custom-10, X-Custom-11, X-Custom-12".as_slice())
        );
        assert_eq!(h_pre.get(KnownHeader::AccessControlMaxAge), Some(b"600".as_slice()));
        assert_eq!(h_pre.get(KnownHeader::Vary), Some(b"Origin, Access-Control-Request-Method, Access-Control-Request-Headers".as_slice()));

        // Preflight rejects unlisted header even with >8 custom headers
        assert_eq!(policy.evaluate_preflight(origin, Some(b"POST"), Some(b"x-custom-01, x-not-allowed")), Err(CorsRejectReason::HeaderNotAllowed));

        // Wildcard allow_any_header emits `*`
        let wild_policy = CorsPolicy::new(CorsAllowedOrigins::Any).with_allow_any_header(true).with_methods(methods);
        let dec_wild = wild_policy.evaluate_preflight(origin, Some(b"GET"), Some(b"x-custom-01")).unwrap();
        assert!(dec_wild.allow_any_header);
        let mut h_wild = HeaderMap::new();
        dec_wild.apply_to_headers(&mut h_wild).unwrap();
        assert_eq!(h_wild.get(KnownHeader::AccessControlAllowOrigin), Some(b"*".as_slice()));
        assert_eq!(h_wild.get(KnownHeader::AccessControlAllowHeaders), Some(b"*".as_slice()));

        // Wildcard allow_any_header + explicit Authorization emits `*, Authorization`
        let wild_auth = CorsPolicy::new(CorsAllowedOrigins::Any).with_allow_any_header(true).with_headers(&[b"Authorization"]).with_methods(methods);
        let dec_wa = wild_auth.evaluate_preflight(origin, Some(b"GET"), Some(b"Authorization, X-Foo")).unwrap();
        let mut h_wa = HeaderMap::new();
        dec_wa.apply_to_headers(&mut h_wa).unwrap();
        assert_eq!(h_wa.get(KnownHeader::AccessControlAllowHeaders), Some(b"*, Authorization".as_slice()));

        // Transactional apply_to_headers: invalid expose_headers or allow_headers leaves HeaderMap untouched
        let bad_dec = CorsDecision {
            allow_origin: AccessControlAllowOrigin::Any,
            allow_credentials: true,
            vary_origin: true,
            allow_methods: methods,
            max_age: Some(60),
            allow_headers: &[b"Bad Header\r\n"],
            allow_any_header: false,
            expose_headers: &[],
            vary_request_method: true,
            vary_request_headers: true,
        };
        let mut h_tx = HeaderMap::new();
        h_tx.insert(KnownHeader::Host, b"keep.example").unwrap();
        let before = h_tx.clone();
        assert_eq!(bad_dec.apply_to_headers(&mut h_tx), Err(SecureError::MalformedHeaderValue));
        assert_eq!(h_tx, before);
    }

    #[test]
    fn core_typed_headers_and_credentials_encode_roundtrips() {
        let mut map = HeaderMap::new();

        // Authorization / Credentials (Basic, Bearer, Digest, Other)
        for raw in [b"Basic dXNlcjpwYXNz".as_slice(), b"Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig", br#"Digest username="Mufasa", realm="testrealm@host.com""#, b"CustomScheme tok68=="] {
            let creds = parse_authorization(raw).unwrap();
            map.typed_insert(&creds).unwrap();
            let got = map.typed_get::<Credentials<'_>>().unwrap().unwrap();
            let mut b1 = [0u8; 128];
            let mut b2 = [0u8; 128];
            let mut s1 = SliceSink::new(&mut b1);
            let mut s2 = SliceSink::new(&mut b2);
            creds.encode(&mut s1).unwrap();
            got.encode(&mut s2).unwrap();
            assert_eq!(s1.as_slice(), s2.as_slice());
        }

        // Cookie
        let ck = Cookie::parse(b"sid=123; theme=dark").unwrap();
        map.typed_insert(&ck).unwrap();
        assert_eq!(map.typed_get::<Cookie<'_>>().unwrap().unwrap(), ck);

        // CORS typed headers
        map.typed_insert(&CorsMethod::Patch).unwrap();
        assert_eq!(map.typed_get::<CorsMethod<'_>>().unwrap().unwrap(), CorsMethod::Patch);

        let crh = CorsRequestHeaders::parse(b"Content-Type, X-Trace").unwrap();
        map.typed_insert(&crh).unwrap();
        let got_crh = map.typed_get::<CorsRequestHeaders<'_>>().unwrap().unwrap();
        assert!(got_crh.contains(b"content-type") && got_crh.contains(b"x-trace"));

        let cah = CorsHeaderList::parse(b"Content-Type, Authorization").unwrap();
        map.typed_insert(&cah).unwrap();
        assert_eq!(map.typed_get::<CorsHeaderList<'_>>().unwrap().unwrap(), cah);

        // Forwarded & Via
        let fwd = ForwardedElement::parse(b"for=192.0.2.60;proto=https;by=203.0.113.43").unwrap();
        map.typed_insert(&fwd).unwrap();
        assert_eq!(map.typed_get::<ForwardedElement<'_>>().unwrap().unwrap(), fwd);

        let via = ViaHop::parse(b"1.1 edge-proxy").unwrap();
        map.typed_insert(&via).unwrap();
        assert_eq!(map.typed_get::<ViaHop<'_>>().unwrap().unwrap(), via);

        // Digit-bearing lowercase header names in binary_http
        let cfg = SecureConfig::new();
        for valid in [b"x-http2-id".as_slice(), b"content-md5", b"x-b3-traceid-1234567890", b"h2"] {
            marbhttp_header_secure::binary_http::validate_name(valid, &cfg).unwrap();
        }
        assert_eq!(marbhttp_header_secure::binary_http::validate_name(b"X-Upper-1", &cfg), Err(BinaryHttpError::InvalidHeaderName));
    }

    #[test]
    fn header_map_outbound_metadata_and_iter_outbound() {
        use marbhttp_header_secure::{Header, Span};

        // 1. Empty map invariants
        let mut map = HeaderMap::new();
        assert_eq!((map._max_name_len(), map._max_value_len(), map._may_have_underscore(), map._all_custom_names_lowercase()), (0, 0, false, true));
        assert!(map._iter_outbound().next().is_none());

        // 2. Known headers with mixed/upper case do NOT flip _all_custom_names_lowercase, and _iter_outbound emits canonical lowercase
        map.insert("Host", b"example.com").unwrap();
        map.insert_sensitive("Authorization", b"Bearer tok").unwrap();
        assert_eq!((map._max_name_len(), map._max_value_len(), map._may_have_underscore(), map._all_custom_names_lowercase()), (13, 11, false, true));

        // 3. Lowercase custom header preserves _all_custom_names_lowercase == true
        map.append("x-trace-id", b"0123456789abcdef").unwrap();
        assert_eq!((map._max_name_len(), map._max_value_len(), map._may_have_underscore(), map._all_custom_names_lowercase()), (13, 16, false, true));

        // 4. Uppercase custom header flips _all_custom_names_lowercase to false; underscore flips _may_have_underscore
        map.append("X-Custom-Upper", b"val").unwrap();
        assert!(!map._all_custom_names_lowercase() && !map._may_have_underscore());
        map.append("x_under", b"1").unwrap();
        assert!(map._may_have_underscore());

        // Verify _iter_outbound yields (canonical_name_or_raw_custom, value, Option<KnownHeader>, sensitive)
        let out: Vec<_> = map._iter_outbound().collect();
        assert_eq!(
            out,
            vec![
                (b"host".as_slice(), b"example.com".as_slice(), Some(KnownHeader::Host), false),
                (b"authorization", b"Bearer tok", Some(KnownHeader::Authorization), true),
                (b"x-trace-id", b"0123456789abcdef", None, false),
                (b"X-Custom-Upper", b"val", None, false),
                (b"x_under", b"1", None, false),
            ]
        );

        // 5. Removing uppercase/underscore headers and triggering compaction resets both flags accurately
        map.remove("X-Custom-Upper");
        map.remove("x_under");
        for i in 0..300u32 {
            let v = format!("pad-{i:04}");
            map.insert("x-churn", v.as_bytes()).unwrap();
        }
        map.remove("x-churn");
        assert!(map._all_custom_names_lowercase() && !map._may_have_underscore());

        // 6. VacantEntry tracks uppercase custom names
        let _ = map.entry("X-Vacant-Upper").or_insert(b"v").unwrap();
        assert!(!map._all_custom_names_lowercase());

        // 7. clear() resets all outbound metadata
        map.clear();
        assert_eq!((map._max_name_len(), map._max_value_len(), map._may_have_underscore(), map._all_custom_names_lowercase()), (0, 0, false, true));

        // 8. extend_from_headers tracks custom uppercase & rolls back cleanly on error
        let raw = b"Hostexample.comX-Up1bad\x00namev";
        let ok_hdrs = [Header { name: Span { off: 0, len: 4 }, value: Span { off: 4, len: 11 } }, Header { name: Span { off: 15, len: 4 }, value: Span { off: 19, len: 1 } }];
        let bad_hdrs = [ok_hdrs[0], ok_hdrs[1], Header { name: Span { off: 20, len: 8 }, value: Span { off: 28, len: 1 } }];
        assert!(map.extend_from_headers(raw, &bad_hdrs).is_err());
        assert!(map.is_empty() && map._all_custom_names_lowercase());
        map.extend_from_headers(raw, &ok_hdrs).unwrap();
        assert!(!map._all_custom_names_lowercase() && map._max_name_len() == 4 && map._max_value_len() == 11);
    }

    #[test]
    fn verify_http1_swar_value_eol_boundaries() {
        use marbhttp_header_secure::binary_http::verify_http1_request_head;
        let cfg = SecureConfig::default();
        for len in [0usize, 1, 7, 8, 9, 15, 16, 17, 23, 24, 25, 31, 32, 33, 64] {
            let val = vec![b'v'; len];
            let mut req = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Test: ".to_vec();
            req.extend_from_slice(&val);
            req.extend_from_slice(b"\r\n\r\n");
            let out = verify_http1_request_head(&req, &cfg).unwrap();
            assert_eq!((out.consumed, out.header_count), (req.len(), 2), "len={len}");

            // Reject CTL byte (0x01 and 0x7F) at start, middle, and end of value
            if len > 0 {
                for &bad_b in &[0x01u8, 0x7Fu8, b'\r', b'\n'] {
                    for pos in [0, len / 2, len - 1] {
                        let mut bad = req.clone();
                        bad[43 + pos] = bad_b;
                        assert!(verify_http1_request_head(&bad, &cfg).is_err(), "len={len} pos={pos} bad_b={bad_b:#x}");
                    }
                }
            }
        }
    }
}
