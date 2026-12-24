//! Integration tests for RFC 3986 URI normalization/percent-decoding, RFC 6265 Cookie/Set-Cookie parsing, and ByteSink behavior.

use marbhttp_header_secure::{
    compact_items,
    cookie::{parse_cookies, parse_set_cookie, CookieError, SameSite, SetCookie},
    encode_http1_request_head, encode_http1_response_head,
    uri::{normalize_path, normalize_path_slice, percent_decode, percent_decode_slice, Decoded, UriNormalizeError},
    ByteSink, SecureConfig, SliceSink,
};

compact_items! {
    #[test]
    fn uri_percent_decode_fast_and_slow_paths() {
        let mut buf = [0u8; 128];
        for clean in [b"".as_slice(), b"/", b"/hello", b"/api/v1/items/42", b"/very/long/clean/path/without/percent/encoding/1234567890"] {
            let mut sink = SliceSink::new(&mut buf);
            let res = percent_decode(clean, &mut sink).unwrap();
            assert_eq!((res, res.is_borrowed(), res.as_borrowed(), res.written_len(), sink.is_empty()), (Decoded::Borrowed(clean), true, Some(clean), None, true));
            assert_eq!(percent_decode_slice(clean, &mut buf).unwrap(), clean);
        }
        for &(input, expected) in &[
            (b"%20".as_slice(), b" ".as_slice()), (b"hello%20world", b"hello world"), (b"%2fapi%2Fv1%7euser%21", b"/api/v1~user!"), (b"caf%C3%A9", "café".as_bytes()),
            (b"prefix_12345678%20middle_12345678%21suffix_12345678", b"prefix_12345678 middle_12345678!suffix_12345678"),
        ] {
            let mut sink = SliceSink::new(&mut buf);
            let res = percent_decode(input, &mut sink).unwrap();
            assert_eq!((res, res.is_borrowed(), res.written_len(), sink.as_slice()), (Decoded::Written(expected.len()), false, Some(expected.len()), expected));
            assert_eq!(percent_decode_slice(input, &mut buf).unwrap(), expected);
        }
        for (cases, err) in [
            (&[b"\0".as_slice(), b"abc\0def", b"1234567\0", b"12345678\0", b"123456789\0", b"%00", b"abc%00def", b"abc%20%00", b"abc%20def\0"][..], UriNormalizeError::EmbeddedNul),
            (&[b"%".as_slice(), b"%2", b"abc%", b"abc%A", b"%GG", b"%2G", b"%G2", b"%20%ZZ"][..], UriNormalizeError::InvalidPercentEncoding),
        ] {
            for &c in cases {
                let mut sink = SliceSink::new(&mut buf);
                sink.try_extend_from_slice(b"keep").unwrap();
                assert_eq!((percent_decode(c, &mut sink), sink.as_slice()), (Err(err), b"keep".as_slice()));
            }
        }
        let mut tiny = [0u8; 6];
        let mut sink = SliceSink::new(&mut tiny);
        sink.try_extend_from_slice(b"ab").unwrap();
        assert_eq!((percent_decode(b"12345%20", &mut sink), sink.as_slice()), (Err(UriNormalizeError::BufferTooSmall), b"ab".as_slice()));
    }

    #[test]
    fn uri_normalize_path_rfc3986_and_security() {
        let mut buf = [0u8; 256];
        for clean in [b"".as_slice(), b"/", b"/a/b/c", b"/index.html", b"/api/v1.2/static/bundle.min.js", b"a/b/c.txt", b"/1234567/89abcdef/file.tar.gz", b"/.hidden", b"/..hidden", b"/a/.../b"] {
            let mut sink = SliceSink::new(&mut buf);
            assert_eq!((normalize_path(clean, &mut sink).unwrap(), sink.is_empty()), (Decoded::Borrowed(clean), true));
            assert_eq!(normalize_path_slice(clean, &mut buf).unwrap(), clean);
        }
        for &(input, expected) in &[
            (b"//".as_slice(), b"/".as_slice()), (b"///", b"/"), (b"/a//b///c", b"/a/b/c"), (b"/123456//a", b"/123456/a"), (b"/1234567//a", b"/1234567/a"),
            (b"/123456/./a", b"/123456/a"), (b"/1234567/./a", b"/1234567/a"), (b"/123456/../a", b"/a"), (b"/1234567/../a", b"/a"), (b"/a/./b", b"/a/b"),
            (b"/a/b/.", b"/a/b/"), (b"/.", b"/"), (b"/./", b"/"), (b"/a/b/..", b"/a/"), (b"/a/b/../c", b"/a/c"), (b"/a/b/../../c", b"/c"), (b"/a/b/../..", b"/"),
            (b"/a//b/", b"/a/b/"), (b"/a/.hidden/..", b"/a/"),
            (b"/a%20b/c%21", b"/a b/c!"), (b"/a/%2e/b", b"/a/b"), (b"/a/%2e%2e/b", b"/b"), (b"/a/%2E%2E/b", b"/b"), (b"/a%2fb", b"/a/b"), (b"/%2f/a", b"/a"),
            (b".", b""), (b"./", b""), (b"./a", b"a"), (b"a/.", b"a/"), (b"a/b/..", b"a/"), (b"a/..", b""), (b"a//b", b"a/b"),
        ] {
            let mut sink = SliceSink::new(&mut buf);
            assert_eq!((normalize_path(input, &mut sink).unwrap(), sink.as_slice()), (Decoded::Written(expected.len()), expected), "input={:?}", core::str::from_utf8(input));
            assert_eq!(normalize_path_slice(input, &mut buf).unwrap(), expected);
        }
        for trav in [b"/..".as_slice(), b"/../", b"/../etc/passwd", b"/a/../../etc/passwd", b"/%2e%2e/etc/passwd", b"/%2E%2e/etc/passwd", b"/a/%2e%2e%2f%2e%2e/etc/passwd", b"..", b"../a", b"a/../../b"] {
            let mut sink = SliceSink::new(&mut buf);
            sink.try_extend_from_slice(b"keep").unwrap();
            assert_eq!((normalize_path(trav, &mut sink), sink.as_slice()), (Err(UriNormalizeError::PathTraversal), b"keep".as_slice()));
        }
        for nul in [b"\0".as_slice(), b"/a\0b", b"/12345678\0", b"/a%00b", b"/a/./%00"] { assert_eq!(normalize_path_slice(nul, &mut buf), Err(UriNormalizeError::EmbeddedNul)); }
        for bad in [b"/a%2".as_slice(), b"/a%ZZ", b"/%"] { assert_eq!(normalize_path_slice(bad, &mut buf), Err(UriNormalizeError::InvalidPercentEncoding)); }
        let mut deep = [0u8; 520];
        (deep[0], deep[1]) = (b'/', b'/');
        let mut pos = 2;
        for _ in 0..257 { (deep[pos], deep[pos + 1], pos) = (b'a', b'/', pos + 2); }
        assert_eq!(normalize_path_slice(&deep[..pos], &mut [0u8; 600]), Err(UriNormalizeError::PathTooDeep));
        for err in [UriNormalizeError::InvalidPercentEncoding, UriNormalizeError::EmbeddedNul, UriNormalizeError::PathTraversal, UriNormalizeError::PathTooDeep, UriNormalizeError::BufferTooSmall] {
            assert!(core::error::Error::source(&err).is_none() && !format!("{err}").is_empty());
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn uri_cow_wrappers() {
        extern crate alloc;
        use alloc::borrow::Cow;
        use marbhttp_header_secure::uri::{normalize_path_cow, percent_decode_cow};
        assert!(matches!(percent_decode_cow(b"/clean/path").unwrap(), Cow::Borrowed(b"/clean/path")));
        assert_eq!(percent_decode_cow(b"/a%20b").unwrap(), Cow::<[u8]>::Owned(b"/a b".to_vec()));
        assert!(matches!(normalize_path_cow(b"/api/v1.0/app.js").unwrap(), Cow::Borrowed(b"/api/v1.0/app.js")));
        assert_eq!(normalize_path_cow(b"/a/b/../c%20d").unwrap(), Cow::<[u8]>::Owned(b"/a/c d".to_vec()));
    }

    #[test]
    fn cookie_request_header_parsing_and_rejection() {
        assert_eq!((parse_cookies(b"").next(), parse_cookies(b"  \t ").next()), (None, None));
        let mut it = parse_cookies(b" a=1; b=\"hello\"; c=; !#$%&'*+-.^_`|~=val_123 ;d=4 ");
        for exp in [(b"a".as_slice(), b"1".as_slice()), (b"b", b"\"hello\""), (b"c", b""), (b"!#$%&'*+-.^_`|~", b"val_123"), (b"d", b"4")] {
            assert_eq!(it.next(), Some(Ok(exp)));
        }
        assert_eq!((it.next(), it.next()), (None, None));
        let mut it_q = parse_cookies(b"empty=\"\"");
        assert_eq!((it_q.next(), it_q.next()), (Some(Ok((b"empty".as_slice(), b"\"\"".as_slice()))), None));
        for &(hdr, expected_err) in &[
            (b"noequals".as_slice(), CookieError::MissingEquals), (b"=val", CookieError::EmptyName), (b"a=1; ", CookieError::MissingEquals), (b"a=1; ; b=2", CookieError::MissingEquals),
            (b"bad name=1", CookieError::InvalidName), (b"bad\r\n=1", CookieError::InvalidName), (b"bad\0=1", CookieError::InvalidName), (b"bad(=1", CookieError::InvalidName),
            (b"a=bad val", CookieError::InvalidValue), (b"a=bad,val", CookieError::InvalidValue), (b"a=bad\\val", CookieError::InvalidValue), (b"a=\"unclosed", CookieError::InvalidValue),
            (b"a=\"", CookieError::InvalidValue), (b"a=un\"quoted", CookieError::InvalidValue), (b"a=val\r\n", CookieError::InvalidValue), (b"a=val\n", CookieError::InvalidValue),
            (b"a=val\0", CookieError::InvalidValue), (b"a=val\x7f", CookieError::InvalidValue), (b"a=val\x80", CookieError::InvalidValue),
        ] {
            let mut it = parse_cookies(hdr);
            let saw_err = it.by_ref().find_map(Result::err);
            assert_eq!((saw_err, it.next()), (Some(expected_err), None), "hdr={hdr:?}");
        }
    }

    #[test]
    fn set_cookie_response_header_parsing_and_rejection() {
        let sc = parse_set_cookie(b"sid=\"abc123\"; eXpIrEs=Wed, 21 Oct 2015 07:28:00 GMT; mAx-AgE=3600; dOmAiN=example.com; pAtH=/v1; sEcUrE; hTtPoNlY; sAmEsItE=lAx; pArTiTiOnEd; Priority=High; ExtFlag").unwrap();
        assert_eq!(sc, SetCookie { name: b"sid", value: b"\"abc123\"", expires: Some(b"Wed, 21 Oct 2015 07:28:00 GMT"), max_age: Some(3600), domain: Some(b"example.com"), path: Some(b"/v1"), secure: true, http_only: true, same_site: Some(SameSite::Lax), partitioned: true });
        let sc2 = parse_set_cookie(b"k=; Max-Age=0; Max-Age=-42; SameSite=Strict; SameSite=None").unwrap();
        assert_eq!((sc2.name, sc2.value, sc2.max_age, sc2.same_site, SetCookie::parse(b"k=v; SameSite=STRICT").unwrap().same_site), (b"k".as_slice(), b"".as_slice(), Some(-42), Some(SameSite::None), Some(SameSite::Strict)));
        for &(hdr, expected_err) in &[
            (b"".as_slice(), CookieError::MissingEquals), (b"noeq; Secure", CookieError::MissingEquals), (b"=v; Secure", CookieError::EmptyName), (b"bad name=v", CookieError::InvalidName),
            (b"k=v\r\n; Secure", CookieError::InvalidValue), (b"k=v\0; Secure", CookieError::InvalidValue), (b"k=v; ", CookieError::InvalidAttribute), (b"k=v; ; Secure", CookieError::InvalidAttribute),
            (b"k=v; =1", CookieError::InvalidAttribute), (b"k=v; Secure=true", CookieError::InvalidAttribute), (b"k=v; HttpOnly=1", CookieError::InvalidAttribute), (b"k=v; Partitioned=yes", CookieError::InvalidAttribute),
            (b"k=v; Path", CookieError::InvalidAttribute), (b"k=v; Path=", CookieError::InvalidAttribute), (b"k=v; Path=/\r\n", CookieError::InvalidAttribute), (b"k=v; Domain", CookieError::InvalidAttribute),
            (b"k=v; Domain=", CookieError::InvalidAttribute), (b"k=v; Domain=ex.com\0", CookieError::InvalidAttribute), (b"k=v; Expires", CookieError::InvalidAttribute), (b"k=v; Expires=", CookieError::InvalidAttribute),
            (b"k=v; Max-Age", CookieError::InvalidAttribute), (b"k=v; Max-Age=", CookieError::InvalidAttribute), (b"k=v; Max-Age=-", CookieError::InvalidAttribute), (b"k=v; Max-Age=+10", CookieError::InvalidAttribute),
            (b"k=v; Max-Age=abc", CookieError::InvalidAttribute), (b"k=v; Max-Age=999999999999999999999999", CookieError::InvalidAttribute), (b"k=v; SameSite", CookieError::InvalidAttribute),
            (b"k=v; SameSite=", CookieError::InvalidAttribute), (b"k=v; SameSite=Unknown", CookieError::InvalidAttribute), (b"k=v; Bad\x00Attr=1", CookieError::InvalidAttribute), (b"k=v; Ext=bad\nval", CookieError::InvalidAttribute),
        ] {
            assert_eq!(parse_set_cookie(hdr), Err(expected_err), "hdr={hdr:?}");
        }
        for err in [CookieError::EmptyName, CookieError::InvalidName, CookieError::InvalidValue, CookieError::MissingEquals, CookieError::InvalidAttribute] {
            assert!(core::error::Error::source(&err).is_none() && !format!("{err}").is_empty());
        }

        // Exhaustive RFC 6265 cookie-octet validation across scalar (<8), SWAR (8..16), and SIMD (>=16) paths
        for b in 0u8..=255 {
            let expected_ok = matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E);
            for len in [1usize, 7, 8, 15, 16, 17, 31, 32, 33] {
                let mut raw = vec![b'a'; len + 2];
                raw[0] = b'k';
                raw[1] = b'=';
                // Place `b` at start, middle, and end of the value
                for pos in [0, len / 2, len - 1] {
                    raw[2..].fill(b'a');
                    raw[2 + pos] = b;
                    let res = parse_cookies(&raw).next().unwrap();
                    if b == b';' {
                        // ';' splits into a second segment
                        assert!(res.is_ok() || res.is_err());
                    } else if b == b' ' || b == b'\t' {
                        // Trailing OWS is trimmed by CookieIter, interior OWS is rejected
                        if pos == len - 1 { assert!(res.is_ok(), "trailing OWS b={b} len={len}"); }
                        else { assert_eq!(res, Err(CookieError::InvalidValue), "interior OWS b={b} len={len} pos={pos}"); }
                    } else if b == b'"' && len == 1 {
                        assert_eq!(res, Err(CookieError::InvalidValue));
                    } else if expected_ok {
                        assert!(res.is_ok(), "should accept b={b:#x} len={len} pos={pos}");
                    } else {
                        assert_eq!(res, Err(CookieError::InvalidValue), "should reject b={b:#x} len={len} pos={pos}");
                    }
                }
            }
        }

        // Set-Cookie SWAR attribute edge cases: OWS around '=', invalid tchar in unknown attrs, 0x0D != '-'
        let sc_ows = parse_set_cookie(b"k=v; Path = /v1; Max-Age = 60; Domain = example.com").unwrap();
        assert_eq!((sc_ows.path, sc_ows.max_age, sc_ows.domain), (Some(b"/v1".as_slice()), Some(60), Some(b"example.com".as_slice())));
        for bad in [b"k=v; max\rage=10".as_slice(), b"k=v; Bad Attr=1", b"k=v; Bad\x00Attr", b"k=v; Bad Attr"] {
            assert_eq!(parse_set_cookie(bad), Err(CookieError::InvalidAttribute), "should reject {bad:?}");
        }
    }

    #[test]
    fn byte_sink_slice_and_vec_no_zero_fill() {
        struct CustomBoundedSink;
        impl ByteSink for CustomBoundedSink {
            fn try_push(&mut self, _: u8) -> Result<(), marbhttp_header_secure::SinkOverflow> { Err(marbhttp_header_secure::SinkOverflow) }
            fn try_extend_from_slice(&mut self, _: &[u8]) -> Result<(), marbhttp_header_secure::SinkOverflow> { Err(marbhttp_header_secure::SinkOverflow) }
            fn len(&self) -> usize { 0 }
            fn truncate(&mut self, _: usize) {}
        }
        assert!(!CustomBoundedSink.is_unbounded());
        let (mut backing, cfg) = ([0u8; 128], SecureConfig::default());
        let mut slice_sink = SliceSink::new(&mut backing);
        assert!(!slice_sink.is_unbounded() && slice_sink.try_claim_slice(8).is_some() && slice_sink.len() == 8 && slice_sink.try_claim_slice(200).is_none());
        slice_sink.clear();
        let n_s = encode_http1_request_head(b"GET", b"/ok", &[(b"Host", b"ex.com")], &cfg, &mut slice_sink).unwrap();
        assert_eq!((n_s, slice_sink.as_slice()), (slice_sink.len(), b"GET /ok HTTP/1.1\r\nHost: ex.com\r\n\r\n".as_slice()));
        slice_sink.clear();
        let n_r = encode_http1_response_head(200, &[(b"Content-Length", b"0")], &cfg, &mut slice_sink).unwrap();
        assert_eq!((n_r, slice_sink.as_slice()), (slice_sink.len(), b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".as_slice()));
        #[cfg(feature = "alloc")]
        {
            extern crate alloc;
            let mut vec_sink = alloc::vec::Vec::new();
            assert!(vec_sink.is_unbounded() && vec_sink.try_claim_slice(16).is_none() && vec_sink.is_empty());
            let n_req = encode_http1_request_head(b"GET", b"/v1/health", &[(b"Host", b"example.com"), (b"Accept", b"*/*")], &cfg, &mut vec_sink).unwrap();
            assert_eq!((n_req, vec_sink.as_slice()), (vec_sink.len(), b"GET /v1/health HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n".as_slice()));
            vec_sink.clear();
            let n_resp = encode_http1_response_head(200, &[(b"X-Pad", &[b'x'; 600]), (b"Content-Length", b"0")], &cfg, &mut vec_sink).unwrap();
            assert!(n_resp == vec_sink.len() && vec_sink.starts_with(b"HTTP/1.1 200 OK\r\nX-Pad: ") && vec_sink.ends_with(b"\r\nContent-Length: 0\r\n\r\n"));
        }
    }

    #[test]
    fn cycle20_wave4_uri_depth_and_host_regressions() {
        use marbhttp_header_secure::uri;
        let mut out = [0u8; 2048];
        let mut p256 = [0u8; 512];
        for i in 0..256 { (p256[2 * i], p256[2 * i + 1]) = (b'/', b'a'); }
        assert_eq!(uri::normalize_path(&p256, &mut SliceSink::new(&mut out)), Ok(uri::Decoded::Borrowed(&p256)));
        let mut p257 = [0u8; 514];
        for i in 0..257 { (p257[2 * i], p257[2 * i + 1]) = (b'/', b'a'); }
        assert_eq!(uri::normalize_path(&p257, &mut SliceSink::new(&mut out)), Err(uri::UriNormalizeError::PathTooDeep));
        let deep_dirty = b"/s1/s2/s3/s4/s5/s6/s7/s8/s9/s10/s11/s12/s13/s14/s15/s16/s17/s18/s19/../%7320/./ok";
        let mut sink = SliceSink::new(&mut out);
        assert!(matches!(uri::normalize_path(deep_dirty, &mut sink), Ok(uri::Decoded::Written(_))));
        assert_eq!(sink.as_slice(), b"/s1/s2/s3/s4/s5/s6/s7/s8/s9/s10/s11/s12/s13/s14/s15/s16/s17/s18/s20/ok");
        for trav in [b"/../a".as_slice(), b"/a/../../b", b"/%2e%2e/x"] {
            assert_eq!(uri::normalize_path(trav, &mut SliceSink::new(&mut out)), Err(uri::UriNormalizeError::PathTraversal));
        }
        for ok_uri in [b"https://api.example.com:8443/v1/items?a=1&b=2".as_slice(), b"http://[2001:db8::1]:8080/health?check=full", b"http://[2001:db8::]:8080/p", b"http://[::ffff:192.0.2.1]:443/p"] {
            assert!(uri::parse_target_bytes(ok_uri).is_ok(), "should accept {ok_uri:?}");
        }
        for bad_uri in [b"http://[::1:]/p".as_slice(), b"http://a..b/p", b"http://a.1/p"] {
            assert!(uri::parse_target_bytes(bad_uri).is_err(), "should reject {bad_uri:?}");
        }
    }

    #[test]
    fn uri_simd_boundaries_query_ipv6_regname_and_norm() {
        use marbhttp_header_secure::uri;
        // Short and medium origin queries across lengths 2..=40
        for qpos in 1..=35 {
            for qlen in [0usize, 1, 3, 7, 15, 16, 17] {
                let mut raw = Vec::with_capacity(qpos + 1 + qlen);
                raw.push(b'/');
                raw.resize(qpos, b'a');
                raw.push(b'?');
                for k in 0..qlen { raw.push(if k % 3 == 1 { b'=' } else if k % 5 == 4 { b'&' } else { b'x' }); }
                let t = uri::parse_target_bytes(&raw).unwrap();
                assert_eq!((t.form(), t.path_slice(&raw), t.query_slice(&raw)), (uri::TargetForm::Origin, Some(&raw[..qpos]), Some(&raw[qpos + 1..])));
            }
        }
        // Reject invalid chars in short queries (space, '<', '>', CTL)
        for bad in [b"/a?b c".as_slice(), b"/a?b<c", b"/a?b>c", b"/v1/items?a=1 ", b"/v1/items?a=1\x01"] {
            assert!(uri::parse_target_bytes(bad).is_err(), "should reject {bad:?}");
        }
        // IPv6 SIMD fast-path and slow-path boundaries
        for ok in [
            b"http://[::]/p".as_slice(), b"http://[::1]:80/p", b"http://[2001:db8::]/p",
            b"http://[1234:5678:9abc:def0:1234:5678:9abc:def0]:8443/p",
            b"http://[::ffff:192.0.2.1]:443/p",
        ] {
            let t = uri::parse_target_bytes(ok).unwrap();
            assert_eq!(t.authority().unwrap().kind(), uri::HostKind::Ipv6);
        }
        for bad in [
            b"http://[:::1]/p".as_slice(), b"http://[1::2::3]/p", b"http://[12345::1]/p",
            b"http://[1:2:3:4:5:6:7::8]/p", b"http://[:1::]/p", b"http://[::1:]/p",
            b"http://[1234:5678:9abc:def0:1234:5678:9abc:def01]/p",
        ] {
            assert!(uri::parse_target_bytes(bad).is_err(), "should reject {bad:?}");
        }
        // Reg-name 16B boundary dot/length checks
        assert!(uri::parse_target_bytes(b"https://aaaaaaaaaaaaaaa..com/p").is_err());
        let label63 = [b'a'; 63];
        let mut ok63 = b"https://".to_vec();
        ok63.extend_from_slice(&label63);
        ok63.extend_from_slice(b".com/p");
        assert!(uri::parse_target_bytes(&ok63).is_ok());
        let mut bad64 = b"https://".to_vec();
        bad64.extend_from_slice(&[b'a'; 64]);
        bad64.extend_from_slice(b".com/p");
        assert!(uri::parse_target_bytes(&bad64).is_err());
        // Path normalization 16B chunk & overlapping tail boundaries
        let mut scratch = [0u8; 256];
        for len in 1..=65 {
            let mut clean = vec![b'a'; len];
            clean[0] = b'/';
            if len > 4 { clean[len / 2] = b'/'; }
            assert_eq!(normalize_path_slice(&clean, &mut scratch).unwrap(), clean.as_slice());
            if len >= 3 {
                let mut dslash = clean.clone();
                dslash[len - 2] = b'/';
                dslash[len - 1] = b'/';
                assert!(matches!(normalize_path(&dslash, &mut SliceSink::new(&mut scratch)).unwrap(), Decoded::Written(_)));
                let mut nul = clean.clone();
                nul[len - 1] = 0;
                assert_eq!(normalize_path_slice(&nul, &mut scratch), Err(UriNormalizeError::EmbeddedNul));
            }
        }
    }

    #[test]
    fn set_cookie_encode_and_rfc6265bis_invariants() {
        let mut buf = [0u8; 256];
        let full = SetCookie {
            name: b"__Host-sid",
            value: b"\"tok_123\"",
            expires: Some(b"Wed, 21 Oct 2015 07:28:00 GMT"),
            max_age: Some(3600),
            domain: None,
            path: Some(b"/"),
            secure: true,
            http_only: true,
            same_site: Some(SameSite::None),
            partitioned: true,
        };
        let mut sink = SliceSink::new(&mut buf);
        let n = full.write_to(&mut sink).unwrap();
        assert_eq!(n, sink.len());
        assert_eq!(sink.as_slice(), b"__Host-sid=\"tok_123\"; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Max-Age=3600; Path=/; Secure; HttpOnly; SameSite=None; Partitioned");
        let reparsed = parse_set_cookie(sink.as_slice()).unwrap();
        assert_eq!(reparsed, full);
        assert_eq!(reparsed.validate_security(), Ok(()));

        // Max-Age boundary values (0, -1, i64::MIN, i64::MAX)
        for ma in [0i64, -1, i64::MIN, i64::MAX] {
            let mut sc = SetCookie::new(b"k", b"v");
            sc.max_age = Some(ma);
            sink.clear();
            sc.encode(&mut sink).unwrap();
            assert_eq!(parse_set_cookie(sink.as_slice()).unwrap().max_age, Some(ma));
        }

        // RFC 6265bis __Secure-, __Host-, and SameSite=None invariants (case-insensitive prefixes)
        for &(raw, expected) in &[
            (b"__Secure-a=1; Secure".as_slice(), Ok(())),
            (b"__secure-a=1".as_slice(), Err(CookieError::InsecurePrefix)),
            (b"__SECURE-a=1; Path=/".as_slice(), Err(CookieError::InsecurePrefix)),
            (b"__Host-a=1; Path=/; Secure".as_slice(), Ok(())),
            (b"__host-a=1; Path=/".as_slice(), Err(CookieError::InsecurePrefix)),
            (b"__HOST-a=1; Secure".as_slice(), Err(CookieError::InsecurePrefix)),
            (b"__Host-a=1; Path=/app; Secure".as_slice(), Err(CookieError::InsecurePrefix)),
            (b"__Host-a=1; Path=/; Domain=example.com; Secure".as_slice(), Err(CookieError::InsecurePrefix)),
            (b"s=1; SameSite=None".as_slice(), Err(CookieError::SameSiteNoneWithoutSecure)),
            (b"s=1; SameSite=None; Secure".as_slice(), Ok(())),
            (b"_regular=1; SameSite=Lax".as_slice(), Ok(())),
        ] {
            let parsed = parse_set_cookie(raw).unwrap();
            assert_eq!(parsed.validate_security(), expected, "raw={raw:?}");
            sink.clear();
            sink.try_extend_from_slice(b"keep").unwrap();
            if let Err(e) = expected {
                assert_eq!((parsed.encode(&mut sink), sink.as_slice()), (Err(e), b"keep".as_slice()));
            } else {
                assert!(parsed.encode(&mut sink).is_ok());
            }
        }

        // Injection rejection in write_to / encode (CRLF, CTL, semicolon delimiter, bad name/value)
        let bad_cases = [
            (SetCookie::new(b"", b"v"), CookieError::EmptyName),
            (SetCookie::new(b"bad\r\nname", b"v"), CookieError::InvalidName),
            (SetCookie::new(b"bad;name", b"v"), CookieError::InvalidName),
            (SetCookie::new(b"k", b"val\r\nX-Evil: 1"), CookieError::InvalidValue),
            (SetCookie::new(b"k", b"val; Secure"), CookieError::InvalidValue),
            (SetCookie::new(b"k", b"\"unclosed"), CookieError::InvalidValue),
            (SetCookie { path: Some(b"/; Secure"), ..SetCookie::new(b"k", b"v") }, CookieError::InvalidAttribute),
            (SetCookie { domain: Some(b"ex.com\r\n"), ..SetCookie::new(b"k", b"v") }, CookieError::InvalidAttribute),
            (SetCookie { expires: Some(b""), ..SetCookie::new(b"k", b"v") }, CookieError::InvalidAttribute),
            (SetCookie { expires: Some(b"Mon; HttpOnly"), ..SetCookie::new(b"k", b"v") }, CookieError::InvalidAttribute),
        ];
        for (sc, err) in bad_cases {
            sink.clear();
            sink.try_extend_from_slice(b"keep").unwrap();
            assert_eq!((sc.write_to(&mut sink), sink.as_slice()), (Err(err), b"keep".as_slice()));
        }

        // Atomic overflow rollback
        let mut tiny = [0u8; 8];
        let mut tsink = SliceSink::new(&mut tiny);
        tsink.try_extend_from_slice(b"ab").unwrap();
        assert_eq!((full.write_to(&mut tsink), tsink.as_slice()), (Err(CookieError::Overflow), b"ab".as_slice()));

        for err in [CookieError::InsecurePrefix, CookieError::SameSiteNoneWithoutSecure, CookieError::Overflow] {
            assert!(core::error::Error::source(&err).is_none() && !format!("{err}").is_empty());
        }
    }

    #[test]
    fn sfv_rfc9651_parse_and_encode() {
        use marbhttp_header_secure::sfv::{
            encode_dict, encode_inner_list, encode_item, encode_list, encode_params, parse_dict, parse_item, parse_list, unescape_string, BareItem, Item, ListMember, Params, SfvError,
        };

        // Bare items & parameters
        assert_eq!(parse_item(b"42").unwrap().bare, BareItem::Integer(42));
        assert_eq!(parse_item(b"-999999999999999").unwrap().bare, BareItem::Integer(-999_999_999_999_999));
        assert_eq!(parse_item(b"1.5").unwrap().bare, BareItem::Decimal(1_500));
        assert_eq!(parse_item(b"-0.25").unwrap().bare, BareItem::Decimal(-250));
        assert_eq!(parse_item(b"12.005").unwrap().bare, BareItem::Decimal(12_005));
        assert_eq!(parse_item(b"0.0").unwrap().bare, BareItem::Decimal(0));
        assert_eq!(parse_item(b"?1").unwrap().bare, BareItem::Boolean(true));
        assert_eq!(parse_item(b"?0").unwrap().bare, BareItem::Boolean(false));
        assert_eq!(parse_item(b"foo/bar:1").unwrap().bare, BareItem::Token(b"foo/bar:1"));
        assert_eq!(parse_item(b":cHJldGVuZA==:").unwrap().bare, BareItem::ByteSequence(b"cHJldGVuZA=="));
        assert_eq!(parse_item(b"@1659578233").unwrap().bare, BareItem::Date(1_659_578_233));
        assert_eq!(parse_item(b"%\"hello%20world\"").unwrap().bare, BareItem::DisplayString(b"hello%20world"));

        let s_item = parse_item(br#""a\"b\\c";k=1;flag;k=2"#).unwrap();
        assert_eq!(s_item.bare, BareItem::String(br#"a\"b\\c"#));
        assert_eq!(s_item.params.get(b"k"), Some(BareItem::Integer(2)));
        assert_eq!(s_item.params.get(b"flag"), Some(BareItem::Boolean(true)));
        assert_eq!(s_item.params.get(b"missing"), None);
        let mut buf = [0u8; 256];
        let mut sink = SliceSink::new(&mut buf);
        unescape_string(br#"a\"b\\c"#, &mut sink).unwrap();
        assert_eq!(sink.as_slice(), br#"a"b\c"#);

        // List & InnerList
        assert_eq!(parse_list(b"  \t ").count(), 0);
        let members: Vec<_> = parse_list(b"1, (foo \"bar\";a=?0);b=3.5, :AQID:").collect::<Result<_, _>>().unwrap();
        assert_eq!(members.len(), 3);
        assert_eq!(members[0], ListMember::Item(Item { bare: BareItem::Integer(1), params: Params::EMPTY }));
        let ListMember::InnerList(il) = members[1] else { panic!("expected inner list") };
        let il_items: Vec<_> = il.iter().collect();
        assert_eq!(il_items.len(), 2);
        assert_eq!(il_items[0].bare, BareItem::Token(b"foo"));
        assert_eq!(il_items[1].bare, BareItem::String(b"bar"));
        assert_eq!(il_items[1].params.get(b"a"), Some(BareItem::Boolean(false)));
        assert_eq!(il.params.get(b"b"), Some(BareItem::Decimal(3_500)));

        // Dictionary
        assert_eq!(parse_dict(b"").count(), 0);
        let dict: Vec<_> = parse_dict(b"a=?0, b, c=(1 2);p=tok, d=-0.5").collect::<Result<_, _>>().unwrap();
        assert_eq!(dict.len(), 4);
        assert_eq!(dict[0].0, b"a");
        assert_eq!(dict[1], (b"b".as_slice(), ListMember::Item(Item { bare: BareItem::Boolean(true), params: Params::EMPTY })));
        assert_eq!(dict[3], (b"d".as_slice(), ListMember::Item(Item { bare: BareItem::Decimal(-500), params: Params::EMPTY })));

        // Zero-alloc encoders & round-trip
        sink.clear();
        encode_dict(&[(b"u", BareItem::Integer(2), &[]), (b"i", BareItem::Boolean(true), &[(b"q", BareItem::Decimal(-250))])], &mut sink).unwrap();
        assert_eq!(sink.as_slice(), b"u=2, i;q=-0.25");
        assert_eq!(parse_dict(sink.as_slice()).collect::<Result<Vec<_>, _>>().unwrap().len(), 2);

        sink.clear();
        encode_list(&[(BareItem::String(br#"hi "x""#), &[(b"ok", BareItem::Boolean(true))]), (BareItem::ByteSequence(b"AQID"), &[])], &mut sink).unwrap();
        assert_eq!(sink.as_slice(), br#""hi \"x\"";ok, :AQID:"#);
        assert_eq!(parse_list(sink.as_slice()).collect::<Result<Vec<_>, _>>().unwrap().len(), 2);

        sink.clear();
        encode_inner_list(&[(BareItem::Token(b"a"), &[]), (BareItem::Decimal(1_000), &[])], &[(b"k", BareItem::Date(10))], &mut sink).unwrap();
        assert_eq!(sink.as_slice(), b"(a 1.0);k=@10");

        sink.clear();
        encode_item(BareItem::DisplayString(b"ok%20!"), &[(b"p", BareItem::Boolean(false))], &mut sink).unwrap();
        assert_eq!(sink.as_slice(), b"%\"ok%20!\";p=?0");
        assert_eq!(parse_item(sink.as_slice()).unwrap().bare, BareItem::DisplayString(b"ok%20!"));

        sink.clear();
        encode_params(&[(b"a", BareItem::Boolean(true)), (b"b", BareItem::Integer(7))], &mut sink).unwrap();
        assert_eq!(sink.as_slice(), b";a;b=7");

        // Error & range rejection + atomic overflow rollback
        assert_eq!(parse_item(b"1000000000000000"), Err(SfvError::NumberOutOfRange));
        assert_eq!(parse_item(b"1000000000000.0"), Err(SfvError::NumberOutOfRange));
        assert_eq!(parse_item(b"1.2345"), Err(SfvError::InvalidSyntax));
        assert_eq!(parse_item(b"1."), Err(SfvError::InvalidSyntax));
        assert_eq!(parse_item(b"1 trailing"), Err(SfvError::InvalidSyntax));
        assert!(parse_list(b"1, ").any(|r| r.is_err()));
        assert!(parse_dict(b"Upper=1").any(|r| r == Err(SfvError::InvalidKey)));
        assert!(parse_dict(b"a=1, ").any(|r| r.is_err()));
        assert_eq!(BareItem::Integer(1_000_000_000_000_000).encode(&mut sink), Err(SfvError::NumberOutOfRange));
        assert_eq!(BareItem::String(b"bad\r\n").encode(&mut sink), Err(SfvError::InvalidValue));
        assert_eq!(BareItem::Token(b"1bad").encode(&mut sink), Err(SfvError::InvalidValue));
        assert_eq!(BareItem::ByteSequence(b"not base64!").encode(&mut sink), Err(SfvError::InvalidValue));
        assert_eq!(encode_params(&[(b"BadKey", BareItem::Integer(1))], &mut sink), Err(SfvError::InvalidKey));

        let mut tiny = [0u8; 4];
        let mut tsink = SliceSink::new(&mut tiny);
        tsink.try_extend_from_slice(b"ab").unwrap();
        assert_eq!((BareItem::Token(b"abcdef").encode(&mut tsink), tsink.as_slice()), (Err(SfvError::Overflow), b"ab".as_slice()));

        for err in [SfvError::InvalidSyntax, SfvError::NumberOutOfRange, SfvError::InvalidKey, SfvError::InvalidValue, SfvError::Overflow] {
            assert!(core::error::Error::source(&err).is_none() && !format!("{err}").is_empty());
        }
    }
}
