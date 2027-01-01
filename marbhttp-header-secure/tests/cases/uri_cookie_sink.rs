//! Integration tests for RFC 3986 URI normalization/percent-decoding, RFC 6265 Cookie/Set-Cookie parsing, and ByteSink behavior.

use crate::common::enc_with;
use marbhttp_header_secure::{
    cookie::{parse_cookies, parse_set_cookie, CookieError, SameSite, SetCookie},
    encode_http1_request_head, encode_http1_response_head,
    uri::{normalize_path, normalize_path_slice, percent_decode, percent_decode_slice, Decoded, UriNormalizeError},
    ByteSink, SecureConfig, SliceSink,
};

fn assert_rollback<T: PartialEq + core::fmt::Debug, E: PartialEq + core::fmt::Debug>(buf: &mut [u8], prefix: &[u8], expected: E, f: impl FnOnce(&mut SliceSink<'_>) -> Result<T, E>) {
    let mut sink = SliceSink::new(buf);
    sink.try_extend_from_slice(prefix).unwrap();
    assert_eq!((f(&mut sink), sink.as_slice()), (Err(expected), prefix));
}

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
        (b"%20".as_slice(), b" ".as_slice()),
        (b"hello%20world", b"hello world"),
        (b"%2fapi%2Fv1%7euser%21", b"/api/v1~user!"),
        (b"caf%C3%A9", "café".as_bytes()),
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
            assert_rollback(&mut buf, b"keep", err, |s| percent_decode(c, s));
        }
    }
    assert_rollback(&mut [0u8; 6], b"ab", UriNormalizeError::BufferTooSmall, |s| percent_decode(b"12345%20", s));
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
        (b"//".as_slice(), b"/".as_slice()),
        (b"///", b"/"),
        (b"/a//b///c", b"/a/b/c"),
        (b"/123456//a", b"/123456/a"),
        (b"/1234567//a", b"/1234567/a"),
        (b"/123456/./a", b"/123456/a"),
        (b"/1234567/./a", b"/1234567/a"),
        (b"/123456/../a", b"/a"),
        (b"/1234567/../a", b"/a"),
        (b"/a/./b", b"/a/b"),
        (b"/a/b/.", b"/a/b/"),
        (b"/.", b"/"),
        (b"/./", b"/"),
        (b"/a/b/..", b"/a/"),
        (b"/a/b/../c", b"/a/c"),
        (b"/a/b/../../c", b"/c"),
        (b"/a/b/../..", b"/"),
        (b"/a//b/", b"/a/b/"),
        (b"/a/.hidden/..", b"/a/"),
        (b"/a%20b/c%21", b"/a b/c!"),
        (b"/a/%2e/b", b"/a/b"),
        (b"/a/%2e%2e/b", b"/b"),
        (b"/a/%2E%2E/b", b"/b"),
        (b"/a%2fb", b"/a/b"),
        (b"/%2f/a", b"/a"),
        (b".", b""),
        (b"./", b""),
        (b"./a", b"a"),
        (b"a/.", b"a/"),
        (b"a/b/..", b"a/"),
        (b"a/..", b""),
        (b"a//b", b"a/b"),
    ] {
        let mut sink = SliceSink::new(&mut buf);
        assert_eq!((normalize_path(input, &mut sink).unwrap(), sink.as_slice()), (Decoded::Written(expected.len()), expected), "input={:?}", core::str::from_utf8(input));
        assert_eq!(normalize_path_slice(input, &mut buf).unwrap(), expected);
    }
    for trav in [b"/..".as_slice(), b"/../", b"/../etc/passwd", b"/a/../../etc/passwd", b"/%2e%2e/etc/passwd", b"/%2E%2e/etc/passwd", b"/a/%2e%2e%2f%2e%2e/etc/passwd", b"..", b"../a", b"a/../../b"] {
        assert_rollback(&mut buf, b"keep", UriNormalizeError::PathTraversal, |s| normalize_path(trav, s));
    }
    for nul in [b"\0".as_slice(), b"/a\0b", b"/12345678\0", b"/a%00b", b"/a/./%00"] {
        assert_eq!(normalize_path_slice(nul, &mut buf), Err(UriNormalizeError::EmbeddedNul));
    }
    for bad in [b"/a%2".as_slice(), b"/a%ZZ", b"/%"] {
        assert_eq!(normalize_path_slice(bad, &mut buf), Err(UriNormalizeError::InvalidPercentEncoding));
    }
    let deep = [b"//".as_slice(), &b"a/".repeat(257)].concat();
    assert_eq!(normalize_path_slice(&deep, &mut [0u8; 600]), Err(UriNormalizeError::PathTooDeep));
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
    assert!(
        matches!(percent_decode_cow(b"/clean/path").unwrap(), Cow::Borrowed(b"/clean/path"))
            && percent_decode_cow(b"/a%20b").unwrap() == Cow::<[u8]>::Owned(b"/a b".to_vec())
            && matches!(normalize_path_cow(b"/api/v1.0/app.js").unwrap(), Cow::Borrowed(b"/api/v1.0/app.js"))
            && normalize_path_cow(b"/a/b/../c%20d").unwrap() == Cow::<[u8]>::Owned(b"/a/c d".to_vec())
    );
}
#[test]
fn cookie_request_header_parsing_and_rejection() {
    let (mut it, mut it_q) = (parse_cookies(b" a=1; b=\"hello\"; c=; !#$%&'*+-.^_`|~=val_123 ;d=4 "), parse_cookies(b"empty=\"\""));
    assert_eq!((parse_cookies(b"").next(), parse_cookies(b"  \t ").next(), it_q.next(), it_q.next()), (None, None, Some(Ok((b"empty".as_slice(), b"\"\"".as_slice()))), None));
    for exp in [(b"a".as_slice(), b"1".as_slice()), (b"b", b"\"hello\""), (b"c", b""), (b"!#$%&'*+-.^_`|~", b"val_123"), (b"d", b"4")] {
        assert_eq!(it.next(), Some(Ok(exp)));
    }
    assert_eq!((it.next(), it.next()), (None, None));
    for (expected_err, cases) in [
        (CookieError::MissingEquals, &[b"noequals".as_slice(), b"a=1; ", b"a=1; ; b=2"][..]),
        (CookieError::EmptyName, &[b"=val".as_slice()][..]),
        (CookieError::InvalidName, &[b"bad name=1".as_slice(), b"bad\r\n=1", b"bad\0=1", b"bad(=1"][..]),
        (CookieError::InvalidValue, &[b"a=bad val".as_slice(), b"a=bad,val", b"a=bad\\val", b"a=\"unclosed", b"a=\"", b"a=un\"quoted", b"a=val\r\n", b"a=val\n", b"a=val\0", b"a=val\x7f", b"a=val\x80"][..]),
    ] {
        for &hdr in cases {
            let mut it = parse_cookies(hdr);
            assert_eq!((it.by_ref().find_map(Result::err), it.next()), (Some(expected_err), None), "hdr={hdr:?}");
        }
    }
}
#[test]
fn set_cookie_response_header_parsing_and_rejection() {
    let sc = parse_set_cookie(b"sid=\"abc123\"; eXpIrEs=Wed, 21 Oct 2015 07:28:00 GMT; mAx-AgE=3600; dOmAiN=example.com; pAtH=/v1; sEcUrE; hTtPoNlY; sAmEsItE=lAx; pArTiTiOnEd; Priority=High; ExtFlag").unwrap();
    assert_eq!(
        sc,
        SetCookie {
            name: b"sid",
            value: b"\"abc123\"",
            expires: Some(b"Wed, 21 Oct 2015 07:28:00 GMT"),
            max_age: Some(3600),
            domain: Some(b"example.com"),
            path: Some(b"/v1"),
            secure: true,
            http_only: true,
            same_site: Some(SameSite::Lax),
            partitioned: true
        }
    );
    let (sc2, sc_ows) = (parse_set_cookie(b"k=; Max-Age=0; Max-Age=-42; SameSite=Strict; SameSite=None").unwrap(), parse_set_cookie(b"k=v; Path = /v1; Max-Age = 60; Domain = example.com").unwrap());
    assert_eq!(
        (sc2.name, sc2.value, sc2.max_age, sc2.same_site, SetCookie::parse(b"k=v; SameSite=STRICT").unwrap().same_site, sc_ows.path, sc_ows.max_age, sc_ows.domain),
        (b"k".as_slice(), b"".as_slice(), Some(-42), Some(SameSite::None), Some(SameSite::Strict), Some(b"/v1".as_slice()), Some(60), Some(b"example.com".as_slice()))
    );
    for (expected_err, cases) in [
        (CookieError::MissingEquals, &[b"".as_slice(), b"noeq; Secure"][..]),
        (CookieError::EmptyName, &[b"=v; Secure".as_slice()][..]),
        (CookieError::InvalidName, &[b"bad name=v".as_slice()][..]),
        (CookieError::InvalidValue, &[b"k=v\r\n; Secure".as_slice(), b"k=v\0; Secure"][..]),
        (
            CookieError::InvalidAttribute,
            &[
                b"k=v; ".as_slice(),
                b"k=v; ; Secure",
                b"k=v; =1",
                b"k=v; Secure=true",
                b"k=v; HttpOnly=1",
                b"k=v; Partitioned=yes",
                b"k=v; Path",
                b"k=v; Path=",
                b"k=v; Path=/\r\n",
                b"k=v; Domain",
                b"k=v; Domain=",
                b"k=v; Domain=ex.com\0",
                b"k=v; Expires",
                b"k=v; Expires=",
                b"k=v; Max-Age",
                b"k=v; Max-Age=",
                b"k=v; Max-Age=-",
                b"k=v; Max-Age=+10",
                b"k=v; Max-Age=abc",
                b"k=v; Max-Age=999999999999999999999999",
                b"k=v; SameSite",
                b"k=v; SameSite=",
                b"k=v; SameSite=Unknown",
                b"k=v; Bad\x00Attr=1",
                b"k=v; Ext=bad\nval",
                b"k=v; max\rage=10",
                b"k=v; Bad Attr=1",
                b"k=v; Bad\x00Attr",
                b"k=v; Bad Attr",
            ][..],
        ),
    ] {
        for &hdr in cases {
            assert_eq!(parse_set_cookie(hdr), Err(expected_err), "hdr={hdr:?}");
        }
    }
    for err in [CookieError::EmptyName, CookieError::InvalidName, CookieError::InvalidValue, CookieError::MissingEquals, CookieError::InvalidAttribute] {
        assert!(core::error::Error::source(&err).is_none() && !format!("{err}").is_empty());
    }
    for b in 0u8..=255 {
        let ok = matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E);
        for len in [1usize, 7, 8, 15, 16, 17, 31, 32, 33] {
            let mut raw = vec![b'a'; len + 2];
            (raw[0], raw[1]) = (b'k', b'=');
            for pos in [0, len / 2, len - 1] {
                raw[2..].fill(b'a');
                raw[2 + pos] = b;
                let res = parse_cookies(&raw).next().unwrap();
                if b == b';' {
                    assert_eq!(res, Ok((b"k".as_slice(), &raw[2..2 + pos])));
                } else if b == b' ' || b == b'\t' {
                    assert_eq!(res.is_ok(), pos == len - 1);
                } else if b == b'"' && len == 1 {
                    assert_eq!(res, Err(CookieError::InvalidValue));
                } else if ok {
                    assert!(res.is_ok(), "b={b:#x} len={len} pos={pos}");
                } else {
                    assert_eq!(res, Err(CookieError::InvalidValue), "b={b:#x} len={len} pos={pos}");
                }
            }
        }
    }
}
#[test]
fn byte_sink_slice_and_vec_no_zero_fill() {
    let (mut backing, cfg) = ([0u8; 128], SecureConfig::default());
    let mut slice_sink = SliceSink::new(&mut backing);
    assert!(!crate::common::NoClaimSink::new(0).is_unbounded() && !slice_sink.is_unbounded() && slice_sink.try_claim_slice(8).is_some() && slice_sink.len() == 8 && slice_sink.try_claim_slice(200).is_none());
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
        assert!(vec_sink.is_unbounded() && vec_sink.try_claim_slice(16).is_some() && vec_sink.len() == 16);
        vec_sink.clear();
        let n_req = encode_http1_request_head(b"GET", b"/v1/health", &[(b"Host", b"example.com"), (b"Accept", b"*/*")], &cfg, &mut vec_sink).unwrap();
        assert_eq!((n_req, vec_sink.as_slice()), (vec_sink.len(), b"GET /v1/health HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n".as_slice()));
        vec_sink.clear();
        let n_resp = encode_http1_response_head(200, &[(b"X-Pad", &[b'x'; 600]), (b"Content-Length", b"0")], &cfg, &mut vec_sink).unwrap();
        assert!(n_resp == vec_sink.len() && vec_sink.starts_with(b"HTTP/1.1 200 OK\r\nX-Pad: ") && vec_sink.ends_with(b"\r\nContent-Length: 0\r\n\r\n"));
    }
}
#[test]
fn uri_depth_and_host_regressions() {
    use marbhttp_header_secure::uri;
    let (mut out, p256, p257) = ([0u8; 2048], b"/a".repeat(256), b"/a".repeat(257));
    assert_eq!((uri::normalize_path(&p256, &mut SliceSink::new(&mut out)), uri::normalize_path(&p257, &mut SliceSink::new(&mut out))), (Ok(uri::Decoded::Borrowed(&p256)), Err(uri::UriNormalizeError::PathTooDeep)));
    let mut sink = SliceSink::new(&mut out);
    assert!(
        matches!(uri::normalize_path(b"/s1/s2/s3/s4/s5/s6/s7/s8/s9/s10/s11/s12/s13/s14/s15/s16/s17/s18/s19/../%7320/./ok", &mut sink), Ok(uri::Decoded::Written(_)))
            && sink.as_slice() == b"/s1/s2/s3/s4/s5/s6/s7/s8/s9/s10/s11/s12/s13/s14/s15/s16/s17/s18/s20/ok"
    );
    for trav in [b"/../a".as_slice(), b"/a/../../b", b"/%2e%2e/x"] {
        assert_eq!(uri::normalize_path(trav, &mut SliceSink::new(&mut out)), Err(uri::UriNormalizeError::PathTraversal));
    }
    for ok_uri in [b"https://api.example.com:8443/v1/items?a=1&b=2".as_slice(), b"http://[2001:db8::1]:8080/health?check=full", b"http://[2001:db8::]:8080/p", b"http://[::ffff:192.0.2.1]:443/p"] {
        assert!(uri::parse_target_bytes(ok_uri).is_ok());
    }
    for bad_uri in [b"http://[::1:]/p".as_slice(), b"http://a..b/p", b"http://a.1/p"] {
        assert_eq!(uri::parse_target_bytes(bad_uri), Err(marbhttp_header_secure::SecureError::MalformedRequestTarget));
    }
}
#[test]
fn uri_simd_boundaries_query_ipv6_regname_and_norm() {
    use marbhttp_header_secure::uri;
    for qpos in 1..=35 {
        for qlen in [0usize, 1, 3, 7, 15, 16, 17] {
            let mut raw = Vec::with_capacity(qpos + 1 + qlen);
            raw.push(b'/');
            raw.resize(qpos, b'a');
            raw.push(b'?');
            for k in 0..qlen {
                raw.push(if k % 3 == 1 {
                    b'='
                } else if k % 5 == 4 {
                    b'&'
                } else {
                    b'x'
                });
            }
            let t = uri::parse_target_bytes(&raw).unwrap();
            assert_eq!((t.form(), t.path_slice(&raw), t.query_slice(&raw)), (uri::TargetForm::Origin, Some(&raw[..qpos]), Some(&raw[qpos + 1..])));
        }
    }
    for bad in [
        b"/a?b c".as_slice(),
        b"/a?b<c",
        b"/a?b>c",
        b"/v1/items?a=1 ",
        b"/v1/items?a=1\x01",
        b"http://[:::1]/p",
        b"http://[1::2::3]/p",
        b"http://[12345::1]/p",
        b"http://[1:2:3:4:5:6:7::8]/p",
        b"http://[:1::]/p",
        b"http://[::1:]/p",
        b"http://[1234:5678:9abc:def0:1234:5678:9abc:def01]/p",
        b"https://aaaaaaaaaaaaaaa..com/p",
    ] {
        assert_eq!(uri::parse_target_bytes(bad), Err(marbhttp_header_secure::SecureError::MalformedRequestTarget), "bad={bad:?}");
    }
    for ok in [b"http://[::]/p".as_slice(), b"http://[::1]:80/p", b"http://[2001:db8::]/p", b"http://[1234:5678:9abc:def0:1234:5678:9abc:def0]:8443/p", b"http://[::ffff:192.0.2.1]:443/p"] {
        assert_eq!(uri::parse_target_bytes(ok).unwrap().authority().unwrap().kind(), uri::HostKind::Ipv6);
    }
    let (mut ok63, mut bad64, mut scratch) = (b"https://".to_vec(), b"https://".to_vec(), [0u8; 256]);
    ok63.extend_from_slice(&[b'a'; 63]);
    ok63.extend_from_slice(b".com/p");
    bad64.extend_from_slice(&[b'a'; 64]);
    bad64.extend_from_slice(b".com/p");
    assert!(uri::parse_target_bytes(&ok63).is_ok() && uri::parse_target_bytes(&bad64) == Err(marbhttp_header_secure::SecureError::MalformedRequestTarget));
    for len in 1..=65 {
        let mut clean = vec![b'a'; len];
        clean[0] = b'/';
        if len > 4 {
            clean[len / 2] = b'/';
        }
        assert_eq!(normalize_path_slice(&clean, &mut scratch).unwrap(), clean.as_slice());
        if len >= 3 {
            let (mut dslash, mut nul) = (clean.clone(), clean.clone());
            (dslash[len - 2], dslash[len - 1], nul[len - 1]) = (b'/', b'/', 0);
            assert!(matches!(normalize_path(&dslash, &mut SliceSink::new(&mut scratch)).unwrap(), Decoded::Written(_)) && normalize_path_slice(&nul, &mut scratch) == Err(UriNormalizeError::EmbeddedNul));
        }
    }
}
#[test]
fn set_cookie_encode_and_rfc6265bis_invariants() {
    let (mut buf, mut tiny) = ([0u8; 256], [0u8; 8]);
    let mut sink = SliceSink::new(&mut buf);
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
    assert_eq!(
        (full.write_to(&mut sink).unwrap(), sink.as_slice()),
        (sink.len(), b"__Host-sid=\"tok_123\"; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Max-Age=3600; Path=/; Secure; HttpOnly; SameSite=None; Partitioned".as_slice())
    );
    let reparsed = parse_set_cookie(sink.as_slice()).unwrap();
    assert_eq!((reparsed, reparsed.validate_security()), (full, Ok(())));
    for ma in [0i64, -1, i64::MIN, i64::MAX] {
        let sc = SetCookie { max_age: Some(ma), ..SetCookie::new(b"k", b"v") };
        assert_eq!(parse_set_cookie(&enc_with(64, |s| sc.encode(s))).unwrap().max_age, Some(ma));
    }
    for &(raw, expected) in &[
        (b"__Secure-a=1; Secure".as_slice(), Ok(())),
        (b"__secure-a=1", Err(CookieError::InsecurePrefix)),
        (b"__SECURE-a=1; Path=/", Err(CookieError::InsecurePrefix)),
        (b"__Host-a=1; Path=/; Secure", Ok(())),
        (b"__host-a=1; Path=/", Err(CookieError::InsecurePrefix)),
        (b"__HOST-a=1; Secure", Err(CookieError::InsecurePrefix)),
        (b"__Host-a=1; Path=/app; Secure", Err(CookieError::InsecurePrefix)),
        (b"__Host-a=1; Path=/; Domain=example.com; Secure", Err(CookieError::InsecurePrefix)),
        (b"s=1; SameSite=None", Err(CookieError::SameSiteNoneWithoutSecure)),
        (b"s=1; SameSite=None; Secure", Ok(())),
        (b"p=1; Partitioned", Err(CookieError::PartitionedWithoutSecure)),
        (b"p=1; Partitioned; Secure", Ok(())),
        (b"_regular=1; SameSite=Lax", Ok(())),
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
    for (sc, err) in [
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
    ] {
        assert_rollback(&mut buf, b"keep", err, |s| sc.write_to(s));
    }
    assert_rollback(&mut tiny, b"ab", CookieError::Overflow, |s| full.write_to(s));
    for err in [CookieError::InsecurePrefix, CookieError::SameSiteNoneWithoutSecure, CookieError::PartitionedWithoutSecure, CookieError::Overflow] {
        assert!(core::error::Error::source(&err).is_none() && !format!("{err}").is_empty());
    }
}
#[test]
fn sfv_rfc9651_parse_and_encode() {
    use marbhttp_header_secure::sfv::{encode_dict, encode_inner_list, encode_item, encode_list, encode_params, parse_dict, parse_item, parse_list, unescape_string, BareItem, Item, ListMember, Params, SfvError};
    for &(wire, exp) in &[
        (b"42".as_slice(), BareItem::Integer(42)),
        (b"-999999999999999", BareItem::Integer(-999_999_999_999_999)),
        (b"1.5", BareItem::Decimal(1_500)),
        (b"-0.25", BareItem::Decimal(-250)),
        (b"12.005", BareItem::Decimal(12_005)),
        (b"0.0", BareItem::Decimal(0)),
        (b"?1", BareItem::Boolean(true)),
        (b"?0", BareItem::Boolean(false)),
        (b"foo/bar:1", BareItem::Token(b"foo/bar:1")),
        (b":cHJldGVuZA==:", BareItem::ByteSequence(b"cHJldGVuZA==")),
        (b"@1659578233", BareItem::Date(1_659_578_233)),
        (b"%\"hello%20world\"", BareItem::DisplayString(b"hello%20world")),
    ] {
        assert_eq!(parse_item(wire).unwrap().bare, exp);
    }
    let s_item = parse_item(br#""a\"b\\c";k=1;flag;k=2"#).unwrap();
    assert_eq!(
        (
            s_item.bare,
            s_item.params.get(b"k"),
            s_item.params.get(b"flag"),
            s_item.params.get(b"missing"),
            enc_with(64, |s| unescape_string(br#"a\"b\\c"#, s)).as_slice(),
            parse_list(b"   ").count(),
            parse_dict(b"").count()
        ),
        (BareItem::String(br#"a\"b\\c"#), Some(BareItem::Integer(2)), Some(BareItem::Boolean(true)), None, br#"a"b\c"#.as_slice(), 0, 0)
    );
    assert_eq!(parse_list(b"  \t ").find_map(Result::err), Some(SfvError::InvalidSyntax));
    let (members, dict): (Vec<_>, Vec<_>) = (parse_list(b"1, (foo \"bar\";a=?0);b=3.5, :AQID:").collect::<Result<_, _>>().unwrap(), parse_dict(b"a=?0, b, c=(1 2);p=tok, d=-0.5").collect::<Result<_, _>>().unwrap());
    let ListMember::InnerList(il) = members[1] else { panic!("expected inner list") };
    let il_items: Vec<_> = il.iter().collect();
    assert_eq!(
        (members.len(), members[0], il_items.len(), il_items[0].bare, il_items[1].bare, il_items[1].params.get(b"a"), il.params.get(b"b"), dict.len(), dict[0].0, dict[1], dict[3]),
        (
            3,
            ListMember::Item(Item { bare: BareItem::Integer(1), params: Params::EMPTY }),
            2,
            BareItem::Token(b"foo"),
            BareItem::String(b"bar"),
            Some(BareItem::Boolean(false)),
            Some(BareItem::Decimal(3_500)),
            4,
            b"a".as_slice(),
            (b"b".as_slice(), ListMember::Item(Item { bare: BareItem::Boolean(true), params: Params::EMPTY })),
            (b"d".as_slice(), ListMember::Item(Item { bare: BareItem::Decimal(-500), params: Params::EMPTY }))
        )
    );
    let d_wire = enc_with(256, |s| encode_dict(&[(b"u", BareItem::Integer(2), &[]), (b"i", BareItem::Boolean(true), &[(b"q", BareItem::Decimal(-250))])], s));
    assert_eq!((d_wire.as_slice(), parse_dict(&d_wire).collect::<Result<Vec<_>, _>>().unwrap().len()), (b"u=2, i;q=-0.25".as_slice(), 2));
    let l_wire = enc_with(256, |s| encode_list(&[(BareItem::String(br#"hi "x""#), &[(b"ok", BareItem::Boolean(true))]), (BareItem::ByteSequence(b"AQID"), &[])], s));
    assert_eq!((l_wire.as_slice(), parse_list(&l_wire).collect::<Result<Vec<_>, _>>().unwrap().len()), (br#""hi \"x\"";ok, :AQID:"#.as_slice(), 2));
    assert_eq!(enc_with(256, |s| encode_inner_list(&[(BareItem::Token(b"a"), &[]), (BareItem::Decimal(1_000), &[])], &[(b"k", BareItem::Date(10))], s)), b"(a 1.0);k=@10");
    let i_wire = enc_with(256, |s| encode_item(BareItem::DisplayString(b"ok%20!"), &[(b"p", BareItem::Boolean(false))], s));
    assert_eq!((i_wire.as_slice(), parse_item(&i_wire).unwrap().bare), (b"%\"ok%20!\";p=?0".as_slice(), BareItem::DisplayString(b"ok%20!")));
    assert_eq!(enc_with(64, |s| encode_params(&[(b"a", BareItem::Boolean(true)), (b"b", BareItem::Integer(7))], s)), b";a;b=7");
    for &(wire, err) in &[
        (b"1000000000000000".as_slice(), SfvError::NumberOutOfRange),
        (b"1000000000000.0", SfvError::NumberOutOfRange),
        (b"1.2345", SfvError::InvalidSyntax),
        (b"1.", SfvError::InvalidSyntax),
        (b"1 trailing", SfvError::InvalidSyntax),
    ] {
        assert_eq!(parse_item(wire), Err(err));
    }
    assert!(
        parse_list(b"1, ").find_map(Result::err) == Some(SfvError::InvalidSyntax)
            && parse_dict(b"Upper=1").find_map(Result::err) == Some(SfvError::InvalidKey)
            && parse_dict(b"a=1, ").find_map(Result::err) == Some(SfvError::InvalidSyntax)
    );
    let mut buf = [0u8; 64];
    for (bi, err) in [
        (BareItem::Integer(1_000_000_000_000_000), SfvError::NumberOutOfRange),
        (BareItem::String(b"bad\r\n"), SfvError::InvalidValue),
        (BareItem::Token(b"1bad"), SfvError::InvalidValue),
        (BareItem::ByteSequence(b"not base64!"), SfvError::InvalidValue),
    ] {
        assert_eq!(bi.encode(&mut SliceSink::new(&mut buf)), Err(err));
    }
    assert_eq!(encode_params(&[(b"BadKey", BareItem::Integer(1))], &mut SliceSink::new(&mut buf)), Err(SfvError::InvalidKey));
    assert_rollback(&mut [0u8; 4], b"ab", SfvError::Overflow, |s| BareItem::Token(b"abcdef").encode(s));
    for err in [SfvError::InvalidSyntax, SfvError::NumberOutOfRange, SfvError::InvalidKey, SfvError::InvalidValue, SfvError::Overflow] {
        assert!(core::error::Error::source(&err).is_none() && !format!("{err}").is_empty());
    }
}
#[cfg(feature = "alloc")]
#[test]
fn vec_bytesink_try_claim_slice_and_rollback() {
    use marbhttp_header_secure::{auth::encode_basic, encode_http1_request_head, huffman, ByteSink, SecureConfig};
    let mut v = Vec::new();
    assert_eq!((v.try_claim_slice(0).map(|s| s.len()), v.is_empty()), (Some(0), true));
    v.try_claim_slice(4).unwrap().copy_from_slice(b"HEAD");
    v.try_claim_slice(3).unwrap().copy_from_slice(b" / ");
    assert_eq!((v.try_claim_slice(usize::MAX).is_none(), v.as_slice()), (true, b"HEAD / ".as_slice()));
    // Transactional rollback on Vec<u8> via public encoders:
    assert_eq!(
        (encode_basic(b"bad:user", b"pw", &mut v), encode_http1_request_head(b"GET", b"/bad\r\n", &[(b"host", b"example.com")], &SecureConfig::default(), &mut v), v.as_slice()),
        (Err(marbhttp_header_secure::auth::AuthError::InvalidSyntax), Err(marbhttp_header_secure::Http1EncodeError::Security(marbhttp_header_secure::SecureError::MalformedRequestTarget)), b"HEAD / ".as_slice())
    );
    let (mut enc, mut auth_out, mut huff, mut dec) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let n = encode_http1_request_head(b"GET", b"/v1/items", &[(b"host", b"example.com"), (b"accept", b"application/json")], &SecureConfig::default(), &mut enc).unwrap();
    let an = encode_basic(b"aladdin", b"opensesame", &mut auth_out).unwrap();
    huffman::huffman_encode_into(b"www.example.com", &mut huff).unwrap();
    huffman::huffman_decode(&huff, &mut dec, 64).unwrap();
    assert_eq!(
        (n, enc.as_slice(), an, auth_out.as_slice(), dec.as_slice()),
        (enc.len(), b"GET /v1/items HTTP/1.1\r\nhost: example.com\r\naccept: application/json\r\n\r\n".as_slice(), auth_out.len(), b"Basic YWxhZGRpbjpvcGVuc2VzYW1l".as_slice(), b"www.example.com".as_slice())
    );
}

mod uri_rfc_guards {
    //! Regression and round-trip tests for URI fast paths and RFC compliance across
    //! `uri`, `cors`, `forwarded`, `auth`, `priority` (`sfv` / `ExtensiblePriority`), and `cookie`.

    use super::{assert_rollback, enc_with};
    use marbhttp_header_secure::{
        auth::{decode_basic_into, encode_basic, encode_bearer, encode_challenge, encode_challenge_token68, is_valid_token68, parse_authorization, parse_challenges, AuthError, AuthPayload, AuthScheme, Credentials},
        cookie::{parse_set_cookie, CookieError, SameSite, SetCookie},
        cors::{
            encode_allow_credentials, encode_allow_methods, encode_max_age, parse_allow_credentials, parse_allow_methods, parse_allow_origin, parse_max_age, parse_origin, parse_request_method, AccessControlAllowOrigin,
            CorsMethod, CorsMethods, Origin,
        },
        forwarded::{append_forwarded, append_via, parse_forwarded, parse_via, parse_x_forwarded_for, ForwardedElement, ForwardedError, Node, NodeId, NodePort, ViaHop},
        sfv::{encode_dict, encode_item, encode_list, parse_dict, parse_item, parse_list, BareItem, ListMember, SfvError},
        uri::{parse_authority_bytes, parse_target_bytes, HostKind, TargetForm},
        ExtensiblePriority, SliceSink,
    };

    #[test]
    fn uri_fast_path_and_slow_path_parity_and_boundaries() {
        let (raw_o, abs_raw, v6_raw) = (b"/v1/items/42?sort=desc&limit=50", b"https://api.example.com:8443/v1/items?a=1&b=2", b"http://[2001:db8::1]:8080/health?check=full");
        let (origin, abs, v6) = (parse_target_bytes(raw_o).unwrap(), parse_target_bytes(abs_raw).unwrap(), parse_target_bytes(v6_raw).unwrap());
        assert_eq!((origin.form(), origin.path_slice(raw_o), origin.query_slice(raw_o)), (TargetForm::Origin, Some(b"/v1/items/42".as_slice()), Some(b"sort=desc&limit=50".as_slice())));
        assert_eq!(
            (abs.form(), abs.scheme_slice(abs_raw), abs.host_slice(abs_raw), abs.port(), abs.path_slice(abs_raw), abs.query_slice(abs_raw)),
            (TargetForm::Absolute, Some(b"https".as_slice()), Some(b"api.example.com".as_slice()), Some(8443), Some(b"/v1/items".as_slice()), Some(b"a=1&b=2".as_slice()))
        );
        assert_eq!(
            (v6.form(), v6.scheme_slice(v6_raw), v6.authority().unwrap().kind(), v6.authority().unwrap().host_unbracketed(v6_raw), v6.port(), v6.path_slice(v6_raw), v6.query_slice(v6_raw)),
            (TargetForm::Absolute, Some(b"http".as_slice()), HostKind::Ipv6, b"2001:db8::1".as_slice(), Some(8080), Some(b"/health".as_slice()), Some(b"check=full".as_slice()))
        );
        for ok in [
            b"/users/@alice/~profile?tab=1".as_slice(),
            b"https://example.com/users/@alice/~doc?k=v",
            b"http://[::1]:80/0123456789abcdef?q=1",
            b"http://[::ffff:192.0.2.1]:443/v1/items?a=1",
            b"http://[0000:0000:0000:0000:0000:ffff:255.255.255.255]:65535/ok",
            b"http://example.com:0/zero-port",
            b"http://example.com:/empty-port",
            b"https://127.0.0.1:8080/ipv4/path",
            b"custom+1.0://example.com/path",
            b"*",
            b"example.com:443",
            b"[::1]:443",
        ] {
            assert!(parse_target_bytes(ok).is_ok(), "ok={ok:?}");
        }
        for bad in [
            b"".as_slice(),
            b"//double-slash",
            b"http://",
            b"https://",
            b"http://example.com:65536/p",
            b"http://example.com:000000/p",
            b"http://[::1]:65536/p",
            b"http://[::1]extra/p",
            b"http://[1:2:3:4:5:6:7:8:9]/p",
            b"http://[::ffff:999.0.2.1]/p",
            b"http://[::1/p",
            b"http://[:1]/p",
            b"http://[1::2::3]/p",
            b"/bad space",
            b"/bad%2G",
        ] {
            assert_eq!(parse_target_bytes(bad), Err(marbhttp_header_secure::SecureError::MalformedRequestTarget), "bad={bad:?}");
        }
        assert_eq!(
            (parse_authority_bytes(b"[::]:0").unwrap().port(), parse_authority_bytes(b"[::ffff:192.0.2.1]:65535").unwrap().port(), parse_authority_bytes(b"[::1]:65536"), parse_authority_bytes(b"[::1]x")),
            (Some(0), Some(65535), Err(marbhttp_header_secure::SecureError::MalformedHost), Err(marbhttp_header_secure::SecureError::MalformedHost))
        );
    }
    #[test]
    fn cors_wildcard_classification_and_round_trips() {
        for raw in [b"null".as_slice(), b"https://example.com", b"http://[::1]:8080", b"https://127.0.0.1:443"] {
            let o = parse_origin(raw).unwrap();
            assert_eq!(parse_origin(&super::enc_with(128, |s| o.encode(s))).unwrap(), o);
        }
        for raw in [b"*".as_slice(), b"null", b"https://app.example.com:8443"] {
            let a = parse_allow_origin(raw).unwrap();
            assert_eq!(parse_allow_origin(&super::enc_with(128, |s| a.encode(s))).unwrap(), a);
        }
        assert!(
            parse_allow_origin(b"*").unwrap() == AccessControlAllowOrigin::Any
                && parse_allow_origin(b"null").unwrap() == AccessControlAllowOrigin::Null
                && matches!(parse_origin(b"https://example.com").unwrap(), Origin::Tuple { scheme: b"https", host: b"example.com", .. })
        );
        let ms_wire = super::enc_with(128, |s| encode_allow_methods(&[CorsMethod::Get, CorsMethod::Post, CorsMethod::Other(b"PURGE")], s));
        let ms = parse_allow_methods(&ms_wire).unwrap();
        assert!(matches!(ms, CorsMethods::List { has_custom: true, .. }) && ms.allows(CorsMethod::Get) && ms.allows(CorsMethod::Other(b"PURGE")) && parse_request_method(b"PATCH").unwrap() == CorsMethod::Patch);
        assert_eq!(parse_max_age(&super::enc_with(32, |s| encode_max_age(3600, s))), Ok(3600));
        assert_eq!(parse_allow_credentials(&super::enc_with(32, |s| encode_allow_credentials(true, s))), Ok(true));
    }
    #[test]
    fn forwarded_escaped_quotes_htab_case_variants_and_non_ascii() {
        let mut hop = ForwardedElement::empty();
        hop.for_node = Some(Node { id: NodeId::Ipv6(b"2001:db8::1"), port: Some(NodePort::Numeric(443)) });
        hop.host = Some(b"example.com:8443");
        hop.proto = Some(b"https");
        let mut buf = [0u8; 256];
        let mut sink = SliceSink::new(&mut buf);
        hop.encode(&mut sink).unwrap();
        assert_eq!(ForwardedElement::parse(sink.as_slice()).unwrap(), hop);
        let el = ForwardedElement::parse(br#"for=192.0.2.1;ext1="a\"b\\c";ext2="";ext3="\\";ext4="\"";ext5="tab	here""#).unwrap();
        assert_eq!(
            (el.extensions(), ForwardedElement::parse(br#"for=192.0.2.1;ext="\""#), ForwardedElement::parse(br#"for="192\.0.2.1""#)),
            (
                &[(b"ext1".as_slice(), br#"a\"b\\c"#.as_slice()), (b"ext2", b""), (b"ext3", br#"\\"#), (b"ext4", br#"\""#), (b"ext5", b"tab\there")][..],
                Err(ForwardedError::InvalidSyntax),
                Err(ForwardedError::InvalidSyntax)
            )
        );
        let hops: Vec<_> =
            parse_forwarded(b"\tFor=192.0.2.10 ;\tBy=\"[2001:db8::2]:8080\" ;\tHost=api.example.com ;\tProto=https\t,\tFOR=unknown;BY=_proxy;HOST=\"[::1]:443\";PROTO=http\t").collect::<Result<_, _>>().unwrap();
        assert_eq!(
            (hops.len(), hops[0].for_node, hops[0].by, hops[0].host, hops[0].proto, hops[1].for_node, hops[1].by, hops[1].host, hops[1].proto),
            (
                2,
                Some(Node { id: NodeId::Ipv4(b"192.0.2.10"), port: None }),
                Some(Node { id: NodeId::Ipv6(b"2001:db8::2"), port: Some(NodePort::Numeric(8080)) }),
                Some(b"api.example.com".as_slice()),
                Some(b"https".as_slice()),
                Some(Node { id: NodeId::Unknown, port: None }),
                Some(Node { id: NodeId::Obfuscated(b"_proxy"), port: None }),
                Some(b"[::1]:443".as_slice()),
                Some(b"http".as_slice())
            )
        );
        for bad in [b"for=192.0.2.1;ext=\"a\x80b\"".as_slice(), b"for=192.0.2.1;ext=\"a\xffb\"", b"for=192.0.2.1;ext=\"a\\\x80b\"", b"for=192.0.2.1;ext=\"a\x7fb\""] {
            sink.clear();
            assert!(
                ForwardedElement::parse(bad) == Err(ForwardedError::InvalidSyntax)
                    && parse_forwarded(bad).find_map(Result::err) == Some(ForwardedError::InvalidSyntax)
                    && append_forwarded(Some(bad), &hop, &mut sink) == Err(ForwardedError::InvalidSyntax)
                    && sink.as_slice().is_empty()
            );
        }
        let (vh_bad, vh_ok) =
            (ViaHop { protocol_name: None, protocol_version: b"1.1", received_by: b"proxy", comment: Some(b"(a\x80b)") }, ViaHop { protocol_name: None, protocol_version: b"1.1", received_by: b"p", comment: None });
        for bad_via in [b"1.1 proxy (a\x80b)".as_slice(), b"1.1 proxy (a\xffb)", b"1.1 proxy (a\\\x80b)", b"1.1 proxy (a\x7fb)"] {
            sink.clear();
            assert!(
                ViaHop::parse(bad_via) == Err(ForwardedError::InvalidVia)
                    && parse_via(bad_via).find_map(Result::err) == Some(ForwardedError::InvalidVia)
                    && vh_bad.encode(&mut sink) == Err(ForwardedError::InvalidVia)
                    && append_via(Some(bad_via), &vh_ok, &mut sink) == Err(ForwardedError::InvalidVia)
            );
        }
        let via_htab = parse_via(b"\t1.1\tproxy1 (a\tb)\t,\tHTTP/2\tproxy2\t").collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(
            (via_htab.len(), via_htab[0].comment, parse_x_forwarded_for(b"\t192.0.2.1\t,\t2001:db8::1\t,\t[::ffff:192.0.2.2]\t").collect::<Result<Vec<_>, _>>().unwrap()),
            (2, Some(b"(a\tb)".as_slice()), vec![b"192.0.2.1".as_slice(), b"2001:db8::1", b"[::ffff:192.0.2.2]"])
        );
        let _ = &mut hop;
    }
    #[test]
    fn auth_quoted_round_trips_comma_only_and_token68_edge_cases() {
        let mut dec = [0u8; 64];
        let ch_wire = super::enc_with(256, |s| encode_challenge(AuthScheme::Basic, &[(b"realm", br#"a"b\c"#), (b"scope", b"read write")], s));
        assert_eq!(ch_wire, br#"Basic realm="a\"b\\c", scope="read write""#);
        let chs: Vec<_> = parse_challenges(&ch_wire).collect::<Result<_, _>>().unwrap();
        let AuthPayload::Params(params) = chs[0].payload else { panic!("expected params") };
        let pv: Vec<_> = params.collect::<Result<_, _>>().unwrap();
        assert_eq!(
            (chs.len(), (pv[0].name, pv[0].value, pv[0].quoted), (pv[1].name, pv[1].value, pv[1].quoted)),
            (1, (b"realm".as_slice(), br#"a\"b\\c"#.as_slice(), true), (b"scope".as_slice(), b"read write".as_slice(), true))
        );
        for ok in [b"a".as_slice(), b"a=", b"a==", b"a===", b"abc-_~+/==", b"0123456789abcdef=="] {
            assert!(is_valid_token68(ok));
        }
        for bad in [b"".as_slice(), b"=", b"==", b"=a", b"a=b", b"a b", b"a,b", b"0123456789abcdef=g"] {
            assert!(!is_valid_token68(bad));
        }
        for bad_b64 in [b"".as_slice(), b"a", b"ab", b"abc", b"====", b"A===", b"A=AA", b"AA=A", b"AB==", b"AAB="] {
            assert_eq!(decode_basic_into(bad_b64, &mut dec), Err(AuthError::InvalidBase64));
        }
        let basic_wire = super::enc_with(128, |s| encode_basic(b"user", b"pass:with:colons", s));
        let Credentials::Basic(b64) = parse_authorization(&basic_wire).unwrap() else { panic!("expected Basic") };
        let pair = decode_basic_into(b64, &mut dec).unwrap();
        assert_eq!((pair.user_id, pair.password), (b"user".as_slice(), b"pass:with:colons".as_slice()));
        assert_eq!(parse_authorization(&super::enc_with(128, |s| encode_bearer(b"tok.en_123+456/789==", s))), Ok(Credentials::Bearer(b"tok.en_123+456/789==")));
        let ch_tok = super::enc_with(128, |s| encode_challenge_token68(AuthScheme::Other(b"Negotiate"), b"YII=", s));
        let ch = parse_challenges(&ch_tok).next().unwrap().unwrap();
        assert_eq!((ch.scheme, ch.payload), (AuthScheme::Other(b"Negotiate"), AuthPayload::Token68(b"YII=")));
    }
    #[test]
    fn priority_sfv_rejects_forbidden_htab_and_malformed_base64() {
        assert_eq!(
            (parse_item(b"  42  ").unwrap().bare, parse_item(b"\t42"), parse_item(b"42\t"), parse_item(b"\"a\tb\""), parse_item(b"1;\tk=1")),
            (BareItem::Integer(42), Err(SfvError::InvalidSyntax), Err(SfvError::InvalidSyntax), Err(SfvError::InvalidSyntax), Err(SfvError::InvalidKey))
        );
        for bad_l in [b"\t1, 2".as_slice(), b"1, 2\t", b"(1\t2)"] {
            assert_eq!(parse_list(bad_l).find_map(Result::err), Some(SfvError::InvalidSyntax));
        }
        for bad_d in [b"\tu=1".as_slice(), b"u=1\t", b"\t"] {
            assert_eq!(parse_dict(bad_d).find_map(Result::err), Some(if bad_d[0] == b'\t' { SfvError::InvalidKey } else { SfvError::InvalidSyntax }));
        }
        let dict_ows: Vec<_> = parse_dict(b" u=1\t, \ti ").collect::<Result<_, _>>().unwrap();
        assert!(parse_list(b" 1\t, \t2 ").collect::<Result<Vec<_>, _>>().unwrap().len() == 2 && dict_ows.len() == 2 && matches!(dict_ows[0], (b"u", ListMember::Item(_))));
        assert_eq!(
            (ExtensiblePriority::parse(b"\tu=1"), ExtensiblePriority::parse(b"u=1\t"), ExtensiblePriority::parse(b"\t"), ExtensiblePriority::parse(b" u=2 , i ")),
            (None, None, None, Some(ExtensiblePriority { urgency: 2, incremental: true }))
        );
        let mut buf = [0u8; 128];
        let mut sink = SliceSink::new(&mut buf);
        for bad_b64 in [b"a".as_slice(), b"ab", b"abc", b"abcde", b"====", b"A===", b"A=AA", b"AA=A", b"AB==", b"AAB=", b"AQ!D"] {
            let wire = [b":".as_slice(), bad_b64, b":"].concat();
            sink.clear();
            assert_eq!((parse_item(&wire), BareItem::ByteSequence(bad_b64).encode(&mut sink), sink.as_slice().is_empty()), (Err(SfvError::InvalidSyntax), Err(SfvError::InvalidValue), true));
        }
        for ok_b64 in [b"".as_slice(), b"AQID", b"AAA=", b"AA==", b"cHJldGVuZA=="] {
            assert_eq!(parse_item(&super::enc_with(128, |s| encode_item(BareItem::ByteSequence(ok_b64), &[], s))).unwrap().bare, BareItem::ByteSequence(ok_b64));
        }
        let l_wire = super::enc_with(128, |s| encode_list(&[(BareItem::ByteSequence(b""), &[]), (BareItem::ByteSequence(b"AQID"), &[])], s));
        assert_eq!((l_wire.as_slice(), parse_list(&l_wire).collect::<Result<Vec<_>, _>>().unwrap().len()), (b"::, :AQID:".as_slice(), 2));
        let d_wire = super::enc_with(128, |s| encode_dict(&[(b"b", BareItem::ByteSequence(b"cHJldGVuZA=="), &[])], s));
        assert_eq!(parse_dict(&d_wire).collect::<Result<Vec<_>, _>>().unwrap().len(), 1);
    }
    #[test]
    fn cookie_set_cookie_attribute_boundaries_and_prefixes() {
        let mut buf = [0u8; 256];
        let mut sink = SliceSink::new(&mut buf);
        for &(raw, exp) in &[(b"k=v; Max-Age=0".as_slice(), 0i64), (b"k=v; Max-Age=-0", 0), (b"k=v; Max-Age=9223372036854775807", i64::MAX), (b"k=v; Max-Age=-9223372036854775808", i64::MIN)] {
            assert_eq!(parse_set_cookie(raw).unwrap().max_age, Some(exp));
        }
        for bad_attr in [
            b"k=v; Max-Age=9223372036854775808".as_slice(),
            b"k=v; Max-Age=-9223372036854775809",
            b"k=v; Max-Age=+0",
            b"k=v; Max-Age=-",
            b"k=v; Max-Age=",
            b"k=v; Max-Age",
            b"k=v; Max-Age=12s",
            b"k=v; Domain=",
            b"k=v; Domain=example.com\x80",
            b"k=v; Domain=ex\tample.com",
            b"k=v; Path=",
            b"k=v; Path=/\x7f",
            b"k=v; Path=/a\tb",
            b"k=v; Expires=",
            b"k=v; Expires=Wed\x01GMT",
            b"k=v; SameSite=Invalid",
            b"k=v; SameSite=",
            b"k=v; Secure=",
            b"k=v; HttpOnly=",
            b"k=v; Partitioned=",
        ] {
            assert_eq!(parse_set_cookie(bad_attr), Err(CookieError::InvalidAttribute), "bad_attr={bad_attr:?}");
        }
        let (host_ok, sec_ok) =
            (parse_set_cookie(b"__Host-id=abc; Path=/; Secure; HttpOnly; SameSite=Strict").unwrap(), parse_set_cookie(b"__Secure-id=abc; Domain=example.com; Path=/app; Secure; SameSite=None; Partitioned").unwrap());
        assert_eq!((host_ok.validate_security(), sec_ok.validate_security(), sec_ok.same_site), (Ok(()), Ok(()), Some(SameSite::None)));
        for sc in [host_ok, sec_ok] {
            assert_eq!(parse_set_cookie(&super::enc_with(256, |s| sc.encode(s))).unwrap(), sc);
        }
        for (raw, err) in [
            (b"__Host-a=1; Path=/".as_slice(), CookieError::InsecurePrefix),
            (b"__Host-a=1; Path=/sub; Secure", CookieError::InsecurePrefix),
            (b"__Host-a=1; Path=/; Domain=example.com; Secure", CookieError::InsecurePrefix),
            (b"__host-a=1; Secure", CookieError::InsecurePrefix),
            (b"__Secure-a=1; Path=/", CookieError::InsecurePrefix),
            (b"__secure-a=1; HttpOnly", CookieError::InsecurePrefix),
            (b"sid=1; SameSite=None", CookieError::SameSiteNoneWithoutSecure),
        ] {
            let parsed = parse_set_cookie(raw).unwrap();
            sink.clear();
            assert_eq!((parsed.validate_security(), parsed.encode(&mut sink), sink.as_slice().is_empty()), (Err(err), Err(err), true));
        }
        for bad_sc in [
            SetCookie { domain: Some(b"example.com; Secure"), ..SetCookie::new(b"k", b"v") },
            SetCookie { path: Some(b"/a\x80b"), ..SetCookie::new(b"k", b"v") },
            SetCookie { expires: Some(b"Mon\tGMT"), ..SetCookie::new(b"k", b"v") },
        ] {
            sink.clear();
            assert_eq!((bad_sc.encode(&mut sink), sink.as_slice().is_empty()), (Err(CookieError::InvalidAttribute), true));
        }
    }
    #[test]
    fn abs_uri_ipv4_port_and_long_path_single_pass() {
        use marbhttp_header_secure::SecureError;
        type UriCase<'a> = (&'a [u8], HostKind, Option<u16>, &'a [u8], Option<&'a [u8]>);
        let cases: &[UriCase<'_>] = &[
            (b"http://127.0.0.1:8080/api/v1", HostKind::Ipv4, Some(8080), b"/api/v1", None),
            (b"https://10.0.0.1/x", HostKind::Ipv4, None, b"/x", None),
            (b"http://192.168.1.1:443/very/long/path/exceeding/thirty-two/bytes/easily?a=1&b=2", HostKind::Ipv4, Some(443), b"/very/long/path/exceeding/thirty-two/bytes/easily", Some(b"a=1&b=2")),
            (b"http://127.0.0.1.example.com/ok", HostKind::RegName, None, b"/ok", None),
            (b"http://example.com:8080/very/long/path/with/%20percent/encoding/over/32/bytes?q=1", HostKind::RegName, Some(8080), b"/very/long/path/with/%20percent/encoding/over/32/bytes", Some(b"q=1")),
        ];
        for &(raw, kind, port, path, query) in cases {
            let t = parse_target_bytes(raw).expect("valid abs URI");
            let auth = t.authority().unwrap();
            assert_eq!((t.form(), auth.kind(), auth.port(), t.path_slice(raw), t.query_slice(raw)), (TargetForm::Absolute, kind, port, Some(path), query));
        }
        for bad in [b"http://01.02.03.04/bad".as_slice(), b"http://127.0.0.1./bad", b"http://256.0.0.1/bad", b"http://127.0.0.1:99999/bad"] {
            assert_eq!(parse_target_bytes(bad), Err(SecureError::MalformedRequestTarget));
        }
    }
    #[test]
    fn uri_swar_simd_query_normalize_and_ipv6_boundaries() {
        use marbhttp_header_secure::{
            uri::{normalize_path, parse_authority, Decoded, QueryIter, UriNormalizeError},
            ByteSink, SliceSink, Span,
        };
        for klen in [0usize, 1, 7, 8, 9, 15, 16, 17] {
            let mut q = vec![b'k'; klen];
            q.push(b'=');
            q.extend_from_slice(b"val=with=eq&next_key_12345678=v2&flag");
            let pairs: Vec<_> = QueryIter::new(&q).collect();
            assert_eq!((pairs.len(), pairs[0].0.len(), pairs[0].1, pairs[1], pairs[2]), (3, klen, b"val=with=eq".as_slice(), (b"next_key_12345678".as_slice(), b"v2".as_slice()), (b"flag".as_slice(), b"".as_slice())));
        }
        let mut raw_out = [0u8; 256];
        let mut out = SliceSink::new(&mut raw_out);
        assert_eq!(normalize_path(b"/api/v2/organizations/acme/projects/web/builds", &mut out).unwrap(), Decoded::Borrowed(b"/api/v2/organizations/acme/projects/web/builds"));
        for &(input, expected) in &[
            (b"/a/.hidden/..".as_slice(), b"/a/".as_slice()),
            (b"/api/v2/organizations/acme/projects/web/builds/12345/logs%202026/latest", b"/api/v2/organizations/acme/projects/web/builds/12345/logs 2026/latest"),
            (b"/api/v2/organizations/acme/projects/web/builds/12345/../67890/./output//summary", b"/api/v2/organizations/acme/projects/web/builds/67890/output/summary"),
            (b"/s1/s2/s3/s4/s5/s6/s7/s8/s9/s10/s11/s12/s13/s14/s15/s16/s17/s18/../final", b"/s1/s2/s3/s4/s5/s6/s7/s8/s9/s10/s11/s12/s13/s14/s15/s16/s17/final"),
        ] {
            let mut out = SliceSink::new(&mut raw_out);
            assert!(matches!(normalize_path(input, &mut out).unwrap(), Decoded::Written(n) if n == expected.len()) && out.as_slice() == expected);
        }
        let mut out = SliceSink::new(&mut raw_out);
        out.push_slice(b"KEEP").unwrap();
        assert_eq!((normalize_path(b"/a/b/../../../etc/passwd", &mut out), out.as_slice()), (Err(UriNormalizeError::PathTraversal), b"KEEP".as_slice()));
        assert_eq!((normalize_path(b"/a/b/c\x00d", &mut out), out.as_slice()), (Err(UriNormalizeError::EmbeddedNul), b"KEEP".as_slice()));
        for ok in [b"[::1]:443".as_slice(), b"[2001:db8::1]:8080", b"[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:443", b"[::ffff:192.0.2.128]:8443", b"[fe80::1ff:fe23:4567:890a]"] {
            assert!(parse_authority(ok, Span { off: 0, len: ok.len() as u32 }).is_ok());
        }
        for bad in [b"[2001:db8:::1]:443".as_slice(), b"[2001:db8:85a3:0:0:8a2e:370:7334:1]:443", b"[::ffff:999.0.2.1]:443", b"[2001:db8::g]:443"] {
            assert_eq!(parse_authority(bad, Span { off: 0, len: bad.len() as u32 }), Err(marbhttp_header_secure::SecureError::MalformedHost));
        }
    }
    #[test]
    fn compact_body_tracker_16b_and_edge_cases() {
        use marbhttp_header_secure::binary_http::{BodyTracker, BodyTrackerError};
        assert_eq!(core::mem::size_of::<BodyTracker>(), 16);
        assert_eq!(BodyTracker::new(Some(11), 10).unwrap_err(), BodyTrackerError::BodyTooLarge);
        let mut exact = BodyTracker::new(Some(10), 10).unwrap();
        assert_eq!((exact.push(0), exact.push(4), exact.finish()), (Ok(()), Ok(()), Err(BodyTrackerError::ContentLengthMismatch)));
        assert_eq!(exact.push(7), Err(BodyTrackerError::ContentLengthMismatch));
        assert_eq!((exact.push(6), exact.finish(), exact.push(1)), (Ok(()), Ok(()), Err(BodyTrackerError::ContentLengthMismatch)));
        let mut zero = BodyTracker::new(Some(0), 0).unwrap();
        assert_eq!((zero.push(0), zero.finish(), zero.push(1)), (Ok(()), Ok(()), Err(BodyTrackerError::ContentLengthMismatch)));
        let mut stream = BodyTracker::new(None, 8).unwrap();
        assert_eq!((stream.push(5), stream.finish(), stream.push(4), stream.push(3), stream.push(1)), (Ok(()), Ok(()), Err(BodyTrackerError::BodyTooLarge), Ok(()), Err(BodyTrackerError::BodyTooLarge)));
        let mut tunnel = BodyTracker::new(None, u64::MAX).unwrap();
        assert_eq!((tunnel.push(usize::MAX), tunnel.finish()), (Ok(()), Ok(())));
        const UNBOUNDED_CONST: BodyTracker = BodyTracker::UNBOUNDED;
        let mut unbounded = UNBOUNDED_CONST;
        assert_eq!((unbounded.push(0), unbounded.push(1024), unbounded.push(usize::MAX - 1024), unbounded.finish()), (Ok(()), Ok(()), Ok(()), Ok(())));
        let mut max_cl = BodyTracker::new(Some(u64::MAX), u64::MAX).unwrap();
        assert_eq!((max_cl.push(1), max_cl.finish()), (Ok(()), Err(BodyTrackerError::ContentLengthMismatch)));
    }
    #[cfg(feature = "alloc")]
    #[test]
    fn bounded_vec_sink_and_monotonic_id_set() {
        extern crate alloc;
        use marbhttp_header_secure::{
            binary_http::{write_atomic, BoundedIdSet},
            BoundedVecSink, ByteSink, SinkOverflow,
        };
        let mut buf = alloc::vec::Vec::new();
        let mut sink = BoundedVecSink::new(&mut buf, 10);
        assert!(!sink.is_unbounded() && sink.limit() == 10 && sink.remaining() == 10 && sink.is_empty());
        sink.reserve(1000);
        assert_eq!((sink.try_push(b'a'), sink.try_extend_from_slice(b"bcde"), sink.try_extend_zeros(2), sink.len(), sink.remaining()), (Ok(()), Ok(()), Ok(()), 7, 3));
        assert_eq!(sink.try_extend_from_slice(b"1234"), Err(SinkOverflow));
        let claimed = sink.try_claim_slice(3).unwrap();
        claimed.copy_from_slice(b"xyz");
        assert_eq!((sink.as_slice(), sink.remaining()), (b"abcde\0\0xyz".as_slice(), 0));
        assert_eq!((sink.try_push(b'!'), sink.try_claim_slice(1)), (Err(SinkOverflow), None));
        sink.truncate(5);
        assert_eq!(
            write_atomic(&mut sink, |s| {
                s.try_extend_from_slice(b"1234")?;
                s.try_extend_from_slice(b"56")
            }),
            Err(SinkOverflow)
        );
        assert_eq!(sink.as_slice(), b"abcde");
        sink.clear();
        assert!(sink.is_empty() && sink.remaining() == 10);
        let mut ids = BoundedIdSet::with_seed(13);
        for i in 0..16u64 {
            assert!(ids.insert_monotonic(i, 4));
        }
        assert_eq!((ids.contiguous_below(), ids.len(), ids.is_empty()), (16, 0, true));
        assert!(!ids.insert_monotonic(5, 4) && ids.contains(0) && ids.contains(15) && !ids.contains(16));
        assert!(ids.insert_monotonic(17, 4) && ids.insert_monotonic(18, 4) && ids.insert_monotonic(20, 4));
        assert_eq!((ids.contiguous_below(), ids.len()), (16, 3));
        assert!(ids.insert_monotonic(16, 4));
        assert_eq!((ids.contiguous_below(), ids.len(), ids.contains(17), ids.contains(18), ids.contains(20)), (19, 1, true, true, true));
        assert!(ids.remove(20) && !ids.remove(20) && ids.is_empty());
        assert!(ids.insert(30, 3) && ids.insert(31, 3) && ids.insert(32, 3));
        ids.retain(|x| x != 31);
        assert_eq!((ids.len(), ids.contains(30), ids.contains(31), ids.contains(32)), (2, true, false, true));
        assert!(ids.insert(33, 3) && ids.insert(34, 3));
        assert_eq!((ids.len(), ids.contains(30), ids.contains(32), ids.contains(33), ids.contains(34)), (3, false, true, true, true));
        assert!(ids.insert_monotonic(u64::MAX, 4) && ids.contains(u64::MAX));
        ids.clear();
        assert_eq!((ids.contiguous_below(), ids.len(), ids.contains(0), ids.contains(u64::MAX)), (0, 0, false, false));
    }
    #[test]
    fn uri_normalize_path_overlap_and_deep_boundaries() {
        use marbhttp_header_secure::uri::{normalize_path, Decoded, UriNormalizeError};
        let mut out = [0u8; 64];
        let mk_path = |len: usize, fill: u8| {
            let mut p = vec![fill; len];
            p[0] = b'/';
            p
        };
        // Lengths 7..=17 clean paths (exercise 8..15 overlapping 2x8B SWAR path and 16B chunk boundary)
        for len in 7..=17 {
            let p = mk_path(len, b'a');
            assert_eq!(normalize_path(&p, &mut SliceSink::new(&mut out)).unwrap(), Decoded::Borrowed(p.as_slice()), "clean len={len}");
        }
        // /.hidden at lengths 8..=16 (dot not a dot-segment)
        for len in 8..=16 {
            let mut p = mk_path(len, b'x');
            p[1] = b'.';
            assert_eq!(normalize_path(&p, &mut SliceSink::new(&mut out)).unwrap(), Decoded::Borrowed(p.as_slice()), "hidden len={len}");
        }
        // Dirty bytes placed at every position across 8..=16 overlap boundary
        for len in 8..=16 {
            for pos in 1..len {
                let mut p = mk_path(len, b'a');
                p[pos] = 0x00;
                assert_eq!(normalize_path(&p, &mut SliceSink::new(&mut out)), Err(UriNormalizeError::EmbeddedNul), "nul len={len} pos={pos}");
                if pos + 1 < len {
                    let mut p = mk_path(len, b'a');
                    (p[pos], p[pos + 1]) = (b'/', b'/');
                    assert_eq!(normalize_path(&p, &mut SliceSink::new(&mut out)).unwrap(), Decoded::Written(len - if pos == 1 { 2 } else { 1 }), "double slash len={len} pos={pos}");
                }
                if pos + 2 < len {
                    let mut p = mk_path(len, b'a');
                    p[pos..pos + 3].copy_from_slice(b"/./");
                    assert!(matches!(normalize_path(&p, &mut SliceSink::new(&mut out)).unwrap(), Decoded::Written(_)), "dotseg len={len} pos={pos}");
                    p[pos..pos + 3].copy_from_slice(b"%41");
                    let mut sink = SliceSink::new(&mut out);
                    normalize_path(&p, &mut sink).unwrap();
                    assert!(sink.as_slice().contains(&b'A'), "pct len={len} pos={pos}");
                    p[pos + 1..pos + 3].copy_from_slice(b"00");
                    assert_eq!(normalize_path(&p, &mut SliceSink::new(&mut out)), Err(UriNormalizeError::EmbeddedNul), "pct nul len={len} pos={pos}");
                }
            }
        }
        // Deep-path boundaries: 510, 511, 512 bytes (255, 256, 257 segments) + long clean path & dot-segment collapse
        let long_target = b"/api/v2/organizations/acme-corp/projects/42/deployments?env=production&limit=100&cursor=abc123";
        let lt = parse_target_bytes(long_target).unwrap();
        assert_eq!(
            (lt.form(), lt.path_slice(long_target), lt.query_slice(long_target)),
            (TargetForm::Origin, Some(b"/api/v2/organizations/acme-corp/projects/42/deployments".as_slice()), Some(b"env=production&limit=100&cursor=abc123".as_slice()))
        );
        let (p255, p256, p257, clean_long) = (b"/a".repeat(255), b"/a".repeat(256), b"/a".repeat(257), b"/abcdefgh".repeat(70));
        let mut p511 = b"/a".repeat(255);
        p511.push(b'b');
        let mut big = vec![0u8; 2048];
        for ok in [&p255, &p511, &p256, &clean_long] {
            assert_eq!(normalize_path(ok, &mut SliceSink::new(&mut big)).unwrap(), Decoded::Borrowed(ok.as_slice()));
        }
        for depth in [20usize, 64, 255] {
            let mut p = (0..depth).flat_map(|i| format!("/s{i}").into_bytes()).collect::<Vec<_>>();
            p.extend_from_slice(b"/./x/..");
            let mut s = SliceSink::new(&mut big);
            assert!(matches!(normalize_path(&p, &mut s).unwrap(), Decoded::Written(_)) && s.as_slice().starts_with(b"/s0/s1/"));
        }
        assert_eq!(normalize_path(&p257, &mut SliceSink::new(&mut big)), Err(UriNormalizeError::PathTooDeep));
    }

    const ENCODE_SET_SAMPLE: &[u8] = b"a b/c?d:e@f!$&'()*+,;=%\x00\xFF";
    const ENCODE_SET_CASES: &[(marbhttp_header_secure::uri::EncodeSet, &[u8])] = &[
        (marbhttp_header_secure::uri::EncodeSet::PathSegment, b"a%20b%2Fc%3Fd:e@f!$&'()*+,;=%25%00%FF"),
        (marbhttp_header_secure::uri::EncodeSet::Path, b"a%20b/c%3Fd:e@f!$&'()*+,;=%25%00%FF"),
        (marbhttp_header_secure::uri::EncodeSet::Query, b"a%20b/c?d:e@f!$&'()*+,;=%25%00%FF"),
        (marbhttp_header_secure::uri::EncodeSet::Userinfo, b"a%20b%2Fc%3Fd:e%40f!$&'()*+,;=%25%00%FF"),
    ];

    #[test]
    fn rfc3986_percent_encode_and_whatwg_form_decode() {
        use marbhttp_header_secure::uri::{form_decode, form_decode_slice, percent_decode_slice, percent_encode, percent_encode_slice, percent_encoded_len, Decoded, EncodeSet, UriNormalizeError};
        use marbhttp_header_secure::{SinkOverflow, SliceSink};

        // Zero-copy borrowed fast path when all bytes are in EncodeSet.
        let (clean, mut buf) = (b"azAZ09-._~", [0u8; 64]);
        assert_eq!(
            (percent_encoded_len(clean, EncodeSet::Unreserved), percent_encode(clean, EncodeSet::Unreserved, &mut SliceSink::new(&mut buf)), percent_encode_slice(clean, EncodeSet::Unreserved, &mut buf)),
            (clean.len(), Ok(Decoded::Borrowed(clean.as_slice())), Ok(clean.as_slice()))
        );

        // Character set differences across all 5 EncodeSet variants (no_std SliceSink).
        let (sample, mut out_buf) = (ENCODE_SET_SAMPLE, [0u8; 128]);
        let mut out_sink = SliceSink::new(&mut out_buf);
        let res = percent_encode(sample, EncodeSet::Unreserved, &mut out_sink);
        assert_eq!(
            (res, out_sink.as_slice().len(), out_sink.as_slice()),
            (Ok(Decoded::Written(out_sink.as_slice().len())), percent_encoded_len(sample, EncodeSet::Unreserved), b"a%20b%2Fc%3Fd%3Ae%40f%21%24%26%27%28%29%2A%2B%2C%3B%3D%25%00%FF".as_slice())
        );
        for &(set, exp) in ENCODE_SET_CASES {
            let mut sbuf = [0u8; 128];
            let enc = percent_encode_slice(sample, set, &mut sbuf).unwrap();
            assert_eq!((enc, enc.len()), (exp, percent_encoded_len(sample, set)));
        }

        // Overflow rollback on SliceSink + WHATWG form_decode.
        let mut tiny = [0u8; 4];
        let mut sink = SliceSink::new(&mut tiny);
        assert_eq!((percent_encode(b"a b", EncodeSet::Unreserved, &mut sink), sink.as_slice().len()), (Err(SinkOverflow), 0));
        assert_eq!(
            (
                form_decode(b"hello_world", &mut SliceSink::new(&mut [0u8; 64])),
                form_decode_slice(b"a+b%2Bc%20d", &mut [0u8; 64]).map(<[u8]>::to_vec),
                percent_decode_slice(b"a+b%2Bc", &mut buf),
                form_decode_slice(b"a+b+c", &mut tiny)
            ),
            (Ok(Decoded::Borrowed(b"hello_world".as_slice())), Ok(b"a b+c d".to_vec()), Ok(b"a+b+c".as_slice()), Err(UriNormalizeError::BufferTooSmall))
        );
        for &(raw, err) in &[(b"a%ZZb".as_slice(), UriNormalizeError::InvalidPercentEncoding), (b"a%00b", UriNormalizeError::EmbeddedNul), (b"a\0b", UriNormalizeError::EmbeddedNul)] {
            assert_eq!(form_decode_slice(raw, &mut buf), Err(err));
        }

        // SIMD/SWAR boundary lengths (0, 7, 8, 15, 16, 17, 31, 32, 33) across all 5 EncodeSets & rare safe bytes.
        let mut big = [0u8; 128];
        let mut dec = [0u8; 128];
        for (set, rare_safe) in [(EncodeSet::Unreserved, b"~-._".as_slice()), (EncodeSet::PathSegment, b"!$@~"), (EncodeSet::Path, b"/!$@~"), (EncodeSet::Query, b"/?!$@~"), (EncodeSet::Userinfo, b"!$:~")] {
            for len in [0usize, 7, 8, 15, 16, 17, 31, 32, 33] {
                let mut clean_in = vec![b'a'; len];
                for (i, &b) in rare_safe.iter().enumerate().take(len) {
                    clean_in[len - 1 - i] = b;
                }
                assert_eq!(percent_encode(&clean_in, set, &mut SliceSink::new(&mut big)), Ok(Decoded::Borrowed(clean_in.as_slice())), "set={set:?} len={len}");
                if len > 0 {
                    for pos in [0, len / 2, len - 1] {
                        let mut dirty = clean_in.clone();
                        dirty[pos] = b' ';
                        let enc = percent_encode_slice(&dirty, set, &mut big).unwrap();
                        assert_eq!((enc.len(), percent_encoded_len(&dirty, set)), (len + 2, len + 2), "set={set:?} len={len} pos={pos}");
                        assert_eq!(percent_decode_slice(enc, &mut dec).unwrap(), dirty.as_slice());
                    }
                }
            }
        }

        // form_decode SIMD/SWAR boundary lengths & dirty-byte precedence ('%'/'+' before and after NUL).
        for len in [0usize, 7, 8, 15, 16, 17, 31, 32, 33] {
            let clean_in = vec![b'x'; len];
            assert_eq!(form_decode(&clean_in, &mut SliceSink::new(&mut big)), Ok(Decoded::Borrowed(clean_in.as_slice())));
            if len > 0 {
                for pos in [0, len / 2, len - 1] {
                    let (mut plus_in, mut expected, mut nul_in) = (clean_in.clone(), clean_in.clone(), clean_in.clone());
                    (plus_in[pos], expected[pos], nul_in[pos]) = (b'+', b' ', 0);
                    assert_eq!(form_decode_slice(&plus_in, &mut big).unwrap(), expected.as_slice());
                    assert_eq!(form_decode_slice(&nul_in, &mut big), Err(UriNormalizeError::EmbeddedNul));
                }
            }
        }
        for &(raw, err) in &[
            (b"0123456789abcdef%ZZ\0".as_slice(), UriNormalizeError::InvalidPercentEncoding),
            (b"0123456789abcdef\0%ZZ", UriNormalizeError::EmbeddedNul),
            (b"0123456789abcdef+\0", UriNormalizeError::EmbeddedNul),
            (b"0123456789abcdef\0+", UriNormalizeError::EmbeddedNul),
        ] {
            assert_eq!(form_decode_slice(raw, &mut big), Err(err));
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn rfc3986_percent_encode_and_whatwg_form_decode_alloc() {
        use marbhttp_header_secure::uri::{form_decode_cow, percent_encode, percent_encode_cow, percent_encoded_len, Decoded, EncodeSet};
        let clean = b"azAZ09-._~";
        assert!(matches!(percent_encode_cow(clean, EncodeSet::Unreserved), std::borrow::Cow::Borrowed(s) if s == clean));
        let (sample, mut out) = (ENCODE_SET_SAMPLE, Vec::new());
        assert_eq!(
            (percent_encode(sample, EncodeSet::Unreserved, &mut out), out.len(), out.as_slice()),
            (Ok(Decoded::Written(out.len())), percent_encoded_len(sample, EncodeSet::Unreserved), b"a%20b%2Fc%3Fd%3Ae%40f%21%24%26%27%28%29%2A%2B%2C%3B%3D%25%00%FF".as_slice())
        );
        for &(set, exp) in ENCODE_SET_CASES {
            assert_eq!(percent_encode_cow(sample, set).as_ref(), exp);
        }
        assert!(matches!(form_decode_cow(b"hello_world"), Ok(std::borrow::Cow::Borrowed(b"hello_world"))));
        assert_eq!(form_decode_cow(b"a+b%2Bc+d").unwrap().as_ref(), b"a b+c d");
    }

    #[test]
    fn swar_borrow_boundary_vectors_all_lanes() {
        use marbhttp_header_secure::content_disposition::{encode_ext_value, DispositionError};
        use marbhttp_header_secure::uri::{encode_query_component, percent_decode_slice, percent_encode, percent_encode_slice, percent_encoded_len, EncodeSet, QueryEncoder, UriBuildError};

        fn ref_encode(input: &[u8], is_safe: impl Fn(u8) -> bool) -> Vec<u8> {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            let mut out = Vec::with_capacity(input.len() * 3);
            for &b in input {
                if is_safe(b) {
                    out.push(b);
                } else {
                    out.extend_from_slice(&[b'%', HEX[(b >> 4) as usize], HEX[(b & 0x0F) as usize]]);
                }
            }
            out
        }
        let is_unreserved = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        let is_sub_delim = |b: u8| matches!(b, b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=');
        let is_set_safe = |set: EncodeSet, b: u8| match set {
            EncodeSet::Unreserved => is_unreserved(b),
            EncodeSet::PathSegment => is_unreserved(b) || is_sub_delim(b) || matches!(b, b':' | b'@'),
            EncodeSet::Path => is_unreserved(b) || is_sub_delim(b) || matches!(b, b':' | b'@' | b'/'),
            EncodeSet::Query => is_unreserved(b) || is_sub_delim(b) || matches!(b, b':' | b'@' | b'/' | b'?'),
            EncodeSet::Userinfo => is_unreserved(b) || is_sub_delim(b) || b == b':',
        };
        let is_attr_char = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~');

        let pairs: &[&[u8]] = &[b"../", b"_^", b"-,", b"~\x7F"];
        let mut out_buf = [0u8; 256];
        let mut dec_buf = [0u8; 256];

        for &pair in pairs {
            for off in 0..8usize {
                let mut input = vec![b'a'; 16 + off];
                input[off..off + pair.len()].copy_from_slice(pair);
                assert!(input.len() >= 8);

                // 1. percent_encode*, percent_encoded_len across all 5 EncodeSets
                for set in [EncodeSet::Unreserved, EncodeSet::PathSegment, EncodeSet::Path, EncodeSet::Query, EncodeSet::Userinfo] {
                    let expected = ref_encode(&input, |b| is_set_safe(set, b));
                    assert_eq!(percent_encoded_len(&input, set), expected.len(), "len mismatch pair={pair:?} off={off} set={set:?}");
                    let enc = percent_encode_slice(&input, set, &mut out_buf).unwrap();
                    assert_eq!(enc, expected.as_slice(), "slice mismatch pair={pair:?} off={off} set={set:?}");
                    let mut sink_buf = [0u8; 256];
                    let mut sink = SliceSink::new(&mut sink_buf);
                    let d = percent_encode(&input, set, &mut sink).unwrap();
                    let actual = match d {
                        marbhttp_header_secure::uri::Decoded::Borrowed(b) => b,
                        marbhttp_header_secure::uri::Decoded::Written(n) => {
                            assert_eq!(n, sink.as_slice().len());
                            sink.as_slice()
                        }
                    };
                    assert_eq!(actual, expected.as_slice(), "sink mismatch pair={pair:?} off={off} set={set:?}");
                    assert_eq!(percent_decode_slice(actual, &mut dec_buf).unwrap(), input.as_slice());
                }

                // 2. encode_query_component & QueryEncoder
                if pair.contains(&0x7F) {
                    assert_eq!(encode_query_component(&input, &mut SliceSink::new(&mut [0u8; 256])), Err(UriBuildError::InvalidControlByte), "pair={pair:?} off={off}");
                    assert_eq!(QueryEncoder::new(&mut SliceSink::new(&mut [0u8; 256])).pair(b"k", &input).err(), Some(UriBuildError::InvalidControlByte), "pair={pair:?} off={off}");
                } else {
                    let expected = ref_encode(&input, is_unreserved);
                    assert_eq!(enc_with(256, |s| encode_query_component(&input, s).map(|_| ())), expected, "query pair={pair:?} off={off}");
                    let got = enc_with(256, |s| QueryEncoder::new(s).pair(b"k", &input).map(|_| ()));
                    assert_eq!(got, [b"k=".as_slice(), &expected].concat(), "QueryEncoder pair={pair:?} off={off}");
                }

                // 3. content_disposition::encode_ext_value
                if pair.contains(&0x7F) {
                    assert_eq!(encode_ext_value(b"UTF-8", None, &input, &mut SliceSink::new(&mut [0u8; 256])), Err(DispositionError::ControlChar), "cd pair={pair:?} off={off}");
                } else {
                    let expected = [b"UTF-8''".as_slice(), &ref_encode(&input, is_attr_char)].concat();
                    assert_eq!(enc_with(256, |s| encode_ext_value(b"UTF-8", None, &input, s).map(|_| ())), expected, "cd pair={pair:?} off={off}");
                }
            }
        }
    }
    #[test]
    fn uri_builder_and_rfc3986_reference_resolution() {
        use marbhttp_header_secure::uri::{resolve_parsed_reference, resolve_reference, resolve_reference_into, resolve_reference_slice, UriBuildError, UriBuilder, UriResolveError};

        // UriBuilder: all 4 RFC 9110 request-target forms, IPv6 auto-bracketing, and from_parsed override.
        let mut buf = [0u8; 256];
        let raw_abs = b"https://origin.example:443/old/path?k=1";
        let parsed_abs = parse_target_bytes(raw_abs).unwrap();
        for (builder, expected) in [
            (UriBuilder::new().path(b"/api/v2/items").query(b"page=2&limit=50"), b"/api/v2/items?page=2&limit=50".as_slice()),
            (UriBuilder::new().scheme(b"https").host(b"api.example.com").port(8443).path(b"/v1").query(b"a=1"), b"https://api.example.com:8443/v1?a=1"),
            (UriBuilder::new().scheme(b"http").host(b"::1").port(8080).path(b"/health"), b"http://[::1]:8080/health"),
            (UriBuilder::new().scheme(b"http").host(b"[2001:db8::1]").path(b"/"), b"http://[2001:db8::1]/"),
            (UriBuilder::new().host(b"proxy.example.com").port(443), b"proxy.example.com:443"),
            (UriBuilder::new().host(b"::1").port(443), b"[::1]:443"),
            (UriBuilder::asterisk(), b"*"),
            (UriBuilder::from_parsed(parsed_abs, raw_abs).path(b"/new/path").clear_port(), b"https://origin.example/new/path?k=1"),
        ] {
            assert_eq!(enc_with(256, |s| builder.write_into(s).map(|_| ())), expected);
        }

        // Validation errors + transactional rollback.
        for (builder, err) in [
            (UriBuilder::new().scheme(b"1bad").host(b"example.com"), UriBuildError::InvalidScheme),
            (UriBuilder::new().scheme(b"https").host(b"bad host"), UriBuildError::InvalidHost),
            (UriBuilder::new().path(b"no-leading-slash"), UriBuildError::InvalidPath),
            (UriBuilder::new().path(b"/bad#frag"), UriBuildError::InvalidControlByte),
            (UriBuilder::new().path(b"/ok").query(b"a=1#frag"), UriBuildError::InvalidControlByte),
            (UriBuilder::new().path(b"/ok").query(b"a=1\r\n"), UriBuildError::InvalidControlByte),
        ] {
            assert_rollback(&mut buf, b"KEEP", err, |s| builder.write_into(s));
        }
        assert_rollback(&mut [0u8; 4], b"", UriBuildError::BufferTooSmall, |s| UriBuilder::new().path(b"/too-long").write_into(s));

        // RFC 3986 §5.4.1 Normal Examples + §5.4.2 Abnormal Examples (fragments stripped).
        let base = b"http://a/b/c/d;p?q";
        let rfc_cases: &[(&[u8], &[u8])] = &[
            // §5.4.1 Normal
            (b"g:h", b"g:h"),
            (b"g", b"http://a/b/c/g"),
            (b"./g", b"http://a/b/c/g"),
            (b"g/", b"http://a/b/c/g/"),
            (b"/g", b"http://a/g"),
            (b"//g", b"http://g"),
            (b"?y", b"http://a/b/c/d;p?y"),
            (b"g?y", b"http://a/b/c/g?y"),
            (b"#s", b"http://a/b/c/d;p?q"),
            (b"g#s", b"http://a/b/c/g"),
            (b"g?y#s", b"http://a/b/c/g?y"),
            (b";x", b"http://a/b/c/;x"),
            (b"g;x", b"http://a/b/c/g;x"),
            (b"g;x?y#s", b"http://a/b/c/g;x?y"),
            (b"", b"http://a/b/c/d;p?q"),
            (b".", b"http://a/b/c/"),
            (b"./", b"http://a/b/c/"),
            (b"..", b"http://a/b/"),
            (b"../", b"http://a/b/"),
            (b"../g", b"http://a/b/g"),
            (b"../..", b"http://a/"),
            (b"../../", b"http://a/"),
            (b"../../g", b"http://a/g"),
            // §5.4.2 Abnormal
            (b"../../../g", b"http://a/g"),
            (b"../../../../g", b"http://a/g"),
            (b"/./g", b"http://a/g"),
            (b"/../g", b"http://a/g"),
            (b"g.", b"http://a/b/c/g."),
            (b".g", b"http://a/b/c/.g"),
            (b"g..", b"http://a/b/c/g.."),
            (b"..g", b"http://a/b/c/..g"),
            (b"./../g", b"http://a/b/g"),
            (b"./g/.", b"http://a/b/c/g/"),
            (b"g/./h", b"http://a/b/c/g/h"),
            (b"g/../h", b"http://a/b/c/h"),
            (b"g;x=1/./y", b"http://a/b/c/g;x=1/y"),
            (b"g;x=1/../y", b"http://a/b/c/y"),
            (b"g?y/./x", b"http://a/b/c/g?y/./x"),
            (b"g?y/../x", b"http://a/b/c/g?y/../x"),
            (b"g#s/./x", b"http://a/b/c/g"),
            (b"g#s/../x", b"http://a/b/c/g"),
            // Percent-encoding preserved verbatim without double-decoding.
            (b"../%2Fencoded%20path?q=%26", b"http://a/b/%2Fencoded%20path?q=%26"),
        ];
        let mut out_buf = [0u8; 256];
        for &(reference, expected) in rfc_cases {
            assert_eq!(resolve_reference_slice(base, reference, &mut out_buf).expect("resolve ok"), expected, "base={base:?} ref={reference:?}");
            assert_eq!(enc_with(256, |s| resolve_reference_into(base, reference, s).map(|_| ())), expected);
        }
        let parsed_base = parse_target_bytes(base).unwrap();
        assert_eq!(enc_with(256, |s| resolve_parsed_reference(parsed_base, base, b"../g", s).map(|_| ())), b"http://a/b/g");
        assert_eq!(enc_with(256, |s| resolve_reference(base, b"https://other.example/x/y?z=1", s).map(|_| ())), b"https://other.example/x/y?z=1");

        // Error cases: malformed base, embedded NUL, path too deep (>256 segments).
        assert_eq!(resolve_reference_slice(b"/not-absolute", b"g", &mut out_buf), Err(UriResolveError::InvalidBaseUri));
        assert_eq!(resolve_reference_slice(base, b"g\x00bad", &mut out_buf), Err(UriResolveError::EmbeddedNul));
        let deep = b"/s".repeat(257);
        assert_eq!(resolve_reference_slice(base, &deep, &mut vec![0u8; 4096]), Err(UriResolveError::PathTooDeep));

        #[cfg(feature = "alloc")]
        {
            use marbhttp_header_secure::{uri::resolve_reference_vec, KnownHeader, RequestHead, SecureConfig};
            let mut vec_built = Vec::new();
            UriBuilder::new().path(b"/hello").query(b"x=1").write_into(&mut vec_built).unwrap();
            assert_eq!(vec_built, b"/hello?x=1");
            let vec_res = resolve_reference_vec(base, b"../g").unwrap();
            assert_eq!(vec_res, b"http://a/b/g");

            let cfg = SecureConfig::new();
            let mut req = RequestHead::with_uri_builder(b"GET", &UriBuilder::new().path(b"/old/page").query(b"k=1"), &cfg).unwrap().header(KnownHeader::Host, b"example.com").unwrap();
            assert_eq!(req.target(), b"/old/page?k=1");
            req.set_target_from_builder(&UriBuilder::new().path(b"/v1/items/42"), &cfg).unwrap();
            assert_eq!(req.target(), b"/v1/items/42");
            req.resolve_redirect_target(b"../43?view=full#top", &cfg).unwrap();
            assert_eq!(req.target(), b"/v1/43?view=full");

            let mut abs_req = RequestHead::new(b"GET", b"http://a/b/c/d;p?q").unwrap();
            abs_req.resolve_redirect_target(b"../g", &cfg).unwrap();
            assert_eq!(abs_req.target(), b"http://a/b/g");
        }
    }

    #[test]
    fn wave55a_compact_spans_non_origin_simd_and_single_pass_resolve() {
        use core::mem::size_of;
        use marbhttp_header_secure::auth::{parse_authorization, AuthParamIter, AuthPayload, Challenge, Credentials};
        use marbhttp_header_secure::sfv::{parse_list, BareItem, InnerList, InnerListIter, Item, ListMember, Params};
        use marbhttp_header_secure::uri::{parse_target_bytes, resolve_reference_slice, HostKind, TargetForm, UriResolveError};

        // Compact Copy span types (no inline 4-entry span caches).
        assert_eq!(size_of::<AuthParamIter<'_>>(), 16);
        assert_eq!(size_of::<AuthPayload<'_>>(), 24);
        assert!(size_of::<Credentials<'_>>() <= 48);
        assert!(size_of::<Challenge<'_>>() <= 48);
        assert_eq!(size_of::<Params<'_>>(), 16);
        assert!(size_of::<Item<'_>>() <= 40);
        assert_eq!(size_of::<InnerList<'_>>(), 32);
        assert_eq!(size_of::<InnerListIter<'_>>(), 24);
        assert!(size_of::<ListMember<'_>>() <= 48);

        // Unified streaming iteration across <=4 and >4 params in auth and SFV.
        let Credentials::Digest(iter) = parse_authorization(b"Digest a=\"1\", b=2, c=\"3\", d=4, e=\"5\", f=6").unwrap() else {
            panic!("expected digest credentials");
        };
        let auth_params: Vec<_> = iter.collect::<Result<_, _>>().unwrap();
        assert_eq!(auth_params.len(), 6);
        assert_eq!((auth_params[0].name, auth_params[0].value), (b"a".as_slice(), b"1".as_slice()));
        assert_eq!((auth_params[5].name, auth_params[5].value), (b"f".as_slice(), b"6".as_slice()));

        let list: Vec<_> = parse_list(b"(1 2 3 4 5 6);a=1;b=2;c=3;d=4;e=5").collect::<Result<_, _>>().unwrap();
        let ListMember::InnerList(il) = list[0] else { panic!("expected inner list") };
        assert_eq!(il.iter().count(), 6);
        assert_eq!(il.params.iter().count(), 5);
        assert_eq!(il.params.get(b"e"), Some(BareItem::Integer(5)));

        // Non-origin URI SIMD/SWAR length boundaries (short <8B, 8..15B SWAR, >=16B SIMD, >16B continuation, non-http IPv6).
        for (raw, kind, port) in [
            (b"http://a.co/".as_slice(), HostKind::RegName, None),
            (b"http://ex.com/a".as_slice(), HostKind::RegName, None),
            (b"http://a.b.co:80/x".as_slice(), HostKind::RegName, Some(80)),
            (b"https://subdomain.example.org:8443/p?q=1".as_slice(), HostKind::RegName, Some(8443)),
            (b"http://[::1]/a".as_slice(), HostKind::Ipv6, None),
            (b"http://[fe80::1]:80/".as_slice(), HostKind::Ipv6, Some(80)),
            (b"http://[2001:0db8:85a3::8a2e:0370:7334]:8080/a".as_slice(), HostKind::Ipv6, Some(8080)),
            (b"ws://[::1]:8080/chat".as_slice(), HostKind::Ipv6, Some(8080)),
        ] {
            let t = parse_target_bytes(raw).unwrap();
            assert_eq!(t.form, TargetForm::Absolute, "raw={raw:?}");
            let a = t.authority.unwrap();
            assert_eq!((a.kind, a.port), (kind, port), "raw={raw:?}");
        }

        // Single-pass resolve_reference edge cases (NUL precedence in fragment, dot segments before ?/#, %XX).
        let base = b"http://a/b/c/d;p?q";
        let mut out = [0u8; 256];
        assert_eq!(resolve_reference_slice(base, b"bad space#frag\x00nul", &mut out), Err(UriResolveError::EmbeddedNul));
        assert_eq!(resolve_reference_slice(base, b"../g?x=1&y=%20#frag", &mut out).unwrap(), b"http://a/b/g?x=1&y=%20");
        assert_eq!(resolve_reference_slice(base, b"./h/./i/../j#f", &mut out).unwrap(), b"http://a/b/c/h/j");
        assert_eq!(resolve_reference_slice(base, b"plain/segment/path?k=v", &mut out).unwrap(), b"http://a/b/c/plain/segment/path?k=v");
    }

    #[test]
    fn buffer_too_small_variants_huffman_padded_and_imf_fixdate() {
        use marbhttp_header_secure::{
            capsule::{encode_raw_capsule_parts, CapsuleCodecError},
            cookie::HttpDate,
            huffman::{huffman_decode_into_slice, huffman_encode_into_slice, huffman_encode_into_slice_padded, huffman_encoded_len},
            uri::{resolve_reference, resolve_reference_slice, UriResolveError},
            varint::{encode_varint, encode_varint_into, VarIntError},
            websocket::{SecWebSocketKey, WebSocketError},
            SinkOverflow, SliceSink,
        };

        // 1. VarIntError::BufferTooSmall
        for (val, cap) in [(0u64, 0usize), (64, 1), (16_384, 3), (1 << 30, 7)] {
            assert_eq!(encode_varint(val, &mut vec![0u8; cap]), Err(VarIntError::BufferTooSmall));
        }
        assert_eq!(encode_varint_into(64, &mut SliceSink::new(&mut [0u8; 1])), Err(VarIntError::BufferTooSmall));

        // 2. CapsuleCodecError::BufferTooSmall (with atomic rollback)
        super::assert_rollback(&mut [0u8; 3], b"", CapsuleCodecError::BufferTooSmall, |s| encode_raw_capsule_parts(0x00, b"", b"ping", s));

        // 3. UriResolveError::BufferTooSmall
        let mut ubuf = [0u8; 8];
        assert_eq!(resolve_reference_slice(b"https://example.com/a/b", b"c", &mut ubuf), Err(UriResolveError::BufferTooSmall));
        super::assert_rollback(&mut ubuf, b"", UriResolveError::BufferTooSmall, |s| resolve_reference(b"https://example.com/a/b", b"c", s));

        // 4. WebSocketError::BufferTooSmall (via SinkOverflow conversion and Display)
        let key = SecWebSocketKey::parse(b"dGhlIHNhbXBsZSBub25jZQ==").unwrap();
        let mut wbuf = [0u8; 8];
        let overflow: SinkOverflow = key.encode(&mut SliceSink::new(&mut wbuf)).unwrap_err();
        let ws_err: WebSocketError = overflow.into();
        assert_eq!(ws_err, WebSocketError::BufferTooSmall);
        assert!(!format!("{ws_err}").is_empty());

        // 5. huffman_encode_into_slice_padded direct coverage (exact, too small max_out, missing 8B scratch, overflow)
        let inputs: &[&[u8]] = &[b"", b"a", b"www.example.com", b"application/json; charset=utf-8", b"\x00\xff\x80\xfe", &[b'e'; 96]];
        for &plain in inputs {
            let expected_len = huffman_encoded_len(plain);
            let mut exact = vec![0u8; expected_len];
            assert_eq!(huffman_encode_into_slice(plain, &mut exact), Some(expected_len));

            let mut padded = vec![0u8; expected_len + 8];
            assert_eq!(huffman_encode_into_slice_padded(plain, &mut padded, expected_len), Some(expected_len));
            assert_eq!(&padded[..expected_len], exact.as_slice());

            let mut dec = vec![0u8; plain.len().max(1)];
            assert_eq!(huffman_decode_into_slice(&padded[..expected_len], &mut dec), Ok(plain.len()));
            assert_eq!(&dec[..plain.len()], plain);

            // Missing 8-byte scratch padding returns None.
            let mut short_scratch = vec![0u8; expected_len + 7];
            assert_eq!(huffman_encode_into_slice_padded(plain, &mut short_scratch, expected_len), None);

            // max_out smaller than encoded length returns None.
            if expected_len > 0 {
                let mut tight = vec![0u8; expected_len + 8];
                assert_eq!(huffman_encode_into_slice_padded(plain, &mut tight, expected_len - 1), None);
            }
        }
        let mut scratch = [0u8; 16];
        assert_eq!(huffman_encode_into_slice_padded(b"abc", &mut scratch, usize::MAX), None);

        // 6. HttpDate::to_imf_fixdate direct coverage (valid + invalid dates)
        let dt = |year, month, day, hour, minute, second| HttpDate { year, month, day, hour, minute, second };
        for (date, expected) in [
            (dt(1970, 1, 1, 0, 0, 0), *b"Thu, 01 Jan 1970 00:00:00 GMT"),
            (dt(1994, 11, 6, 8, 49, 37), *b"Sun, 06 Nov 1994 08:49:37 GMT"),
            (dt(2020, 2, 29, 23, 59, 59), *b"Sat, 29 Feb 2020 23:59:59 GMT"),
            (dt(2016, 12, 31, 23, 59, 60), *b"Sat, 31 Dec 2016 23:59:60 GMT"),
            (dt(9999, 12, 31, 23, 59, 59), *b"Fri, 31 Dec 9999 23:59:59 GMT"),
        ] {
            let formatted = date.to_imf_fixdate().unwrap();
            assert_eq!((formatted, HttpDate::parse(&formatted).unwrap()), (expected, date));
        }
        for (y, mo, d, h, mi, s) in
            [(10_000, 1, 1, 0, 0, 0), (2024, 0, 1, 0, 0, 0), (2024, 13, 1, 0, 0, 0), (2024, 1, 0, 0, 0, 0), (2021, 2, 29, 0, 0, 0), (2024, 1, 1, 24, 0, 0), (2024, 1, 1, 0, 60, 0), (2024, 1, 1, 0, 0, 61)]
        {
            assert_eq!(dt(y, mo, d, h, mi, s).to_imf_fixdate(), None);
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn stage_buf_atomic_rollback_after_spill() {
        use marbhttp_header_secure::binary_http::StageBufN;
        use marbhttp_header_secure::{write_atomic, ByteSink};

        let mut stage = StageBufN::<8>::new(0);
        let res: Result<usize, ()> = write_atomic(&mut stage, |s| {
            s.try_extend_from_slice(b"1234").unwrap();
            s.try_extend_from_slice(b"567890123456").unwrap();
            assert_eq!(s.len(), 16);
            Err(())
        });
        assert_eq!(res, Err(()));
        assert_eq!(stage.len(), 0);
        assert!(stage.payload_from(0).is_empty());

        stage.try_extend_from_slice(b"ok").unwrap();
        assert_eq!(stage.payload_from(0), b"ok");
    }
}

#[test]
fn rfc6265bis_http_cookie_prefixes() {
    use marbhttp_header_secure::cookie::{parse_set_cookie_strict, CookieError, SetCookie};

    // __Http- requires Secure + HttpOnly
    assert!(parse_set_cookie_strict(b"__Http-sid=abc; Secure; HttpOnly").is_ok());
    assert_eq!(parse_set_cookie_strict(b"__Http-sid=abc; Secure"), Err(CookieError::InsecurePrefix));
    assert_eq!(parse_set_cookie_strict(b"__Http-sid=abc; HttpOnly"), Err(CookieError::InsecurePrefix));
    assert_eq!(parse_set_cookie_strict(b"__HTTP-sid=abc; Secure"), Err(CookieError::InsecurePrefix));

    // __Host-Http- requires Secure + HttpOnly + Path=/ + no Domain
    assert!(parse_set_cookie_strict(b"__Host-Http-sid=abc; Secure; HttpOnly; Path=/").is_ok());
    assert_eq!(parse_set_cookie_strict(b"__Host-Http-sid=abc; Secure; Path=/"), Err(CookieError::InsecurePrefix));
    assert_eq!(parse_set_cookie_strict(b"__Host-Http-sid=abc; Secure; HttpOnly; Path=/app"), Err(CookieError::InsecurePrefix));
    assert_eq!(parse_set_cookie_strict(b"__Host-Http-sid=abc; Secure; HttpOnly; Path=/; Domain=example.com"), Err(CookieError::InsecurePrefix));
    assert_eq!(SetCookie::new(b"__host-http-x", b"1").with_secure(true).with_path(b"/").validate_security(), Err(CookieError::InsecurePrefix));
}

#[cfg(feature = "alloc")]
#[test]
fn rfc6265bis_cookie_jar_400_day_cap_and_http_prefix() {
    use marbhttp_header_secure::cookie::{CookieError, CookieJar, MAX_COOKIE_LIFETIME_SECS};

    const NOW: i64 = 1_700_000_000;
    let mut jar = CookieJar::new();

    // Max-Age > 400 days is capped to 400 days
    assert!(jar.store_raw(b"long=1; Max-Age=99999999; Path=/", b"example.com", b"/", true, NOW).unwrap());
    let matched = jar.matching_cookies(b"example.com", b"/", true, true, NOW);
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].expires_at, Some(NOW + MAX_COOKIE_LIFETIME_SECS));

    // Expires > 400 days in the future is capped to 400 days
    assert!(jar.store_raw(b"far=2; Expires=Fri, 31 Dec 9999 23:59:59 GMT; Path=/", b"example.com", b"/", true, NOW).unwrap());
    let matched = jar.matching_cookies(b"example.com", b"/", true, true, NOW);
    let far = matched.iter().find(|c| c.name == b"far").unwrap();
    assert_eq!(far.expires_at, Some(NOW + MAX_COOKIE_LIFETIME_SECS));

    // __Http- rejected from insecure origin
    assert_eq!(jar.store_raw(b"__Http-tok=1; Secure; HttpOnly; Path=/", b"example.com", b"/", false, NOW), Err(CookieError::InsecurePrefix));
    assert!(jar.store_raw(b"__Http-tok=1; Secure; HttpOnly; Path=/", b"example.com", b"/", true, NOW).unwrap());
}

#[test]
fn ipv6_direct_parser_matches_stdlib_across_edge_cases() {
    use core::net::Ipv6Addr;
    use marbhttp_header_secure::forwarded;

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
