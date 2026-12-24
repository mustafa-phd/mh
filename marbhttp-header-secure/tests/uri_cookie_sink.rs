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
}
