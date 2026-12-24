//! Integration tests for RFC 3986 URI normalization/percent-decoding, RFC 6265 Cookie/Set-Cookie parsing, and ByteSink behavior.

use marbhttp_header_secure::{
    cookie::{parse_cookies, parse_set_cookie, CookieError, SameSite, SetCookie},
    encode_http1_request_head, encode_http1_response_head,
    uri::{normalize_path, normalize_path_slice, percent_decode, percent_decode_slice, Decoded, UriNormalizeError},
    ByteSink, SecureConfig, SliceSink,
};

#[test]
fn uri_percent_decode_fast_and_slow_paths() {
    let mut buf = [0u8; 128];

    // Fast path: empty, short, SWAR (>= 8B, >= 32B) — zero-copy, sink untouched.
    for clean in [b"".as_slice(), b"/", b"/hello", b"/api/v1/items/42", b"/very/long/clean/path/without/percent/encoding/1234567890"] {
        let mut sink = SliceSink::new(&mut buf);
        let res = percent_decode(clean, &mut sink).unwrap();
        assert_eq!(res, Decoded::Borrowed(clean));
        assert!(res.is_borrowed());
        assert_eq!(res.as_borrowed(), Some(clean));
        assert_eq!(res.written_len(), None);
        assert!(sink.is_empty());
        assert_eq!(percent_decode_slice(clean, &mut buf).unwrap(), clean);
    }

    // Slow path: uppercase/lowercase hex, UTF-8, multiple runs, start/mid/end.
    let cases: &[(&[u8], &[u8])] = &[
        (b"%20", b" "),
        (b"hello%20world", b"hello world"),
        (b"%2fapi%2Fv1%7euser%21", b"/api/v1~user!"),
        (b"caf%C3%A9", "café".as_bytes()),
        (b"prefix_12345678%20middle_12345678%21suffix_12345678", b"prefix_12345678 middle_12345678!suffix_12345678"),
    ];
    for &(input, expected) in cases {
        let mut sink = SliceSink::new(&mut buf);
        let res = percent_decode(input, &mut sink).unwrap();
        assert_eq!(res, Decoded::Written(expected.len()));
        assert!(!res.is_borrowed());
        assert_eq!(res.written_len(), Some(expected.len()));
        assert_eq!(sink.as_slice(), expected);
        assert_eq!(percent_decode_slice(input, &mut buf).unwrap(), expected);
    }

    // Security rejections: NUL, %00, truncated %, invalid hex.
    for nul_case in [b"\0".as_slice(), b"abc\0def", b"1234567\0", b"12345678\0", b"123456789\0", b"%00", b"abc%00def", b"abc%20%00", b"abc%20def\0"] {
        let mut sink = SliceSink::new(&mut buf);
        sink.try_extend_from_slice(b"keep").unwrap();
        assert_eq!(percent_decode(nul_case, &mut sink), Err(UriNormalizeError::EmbeddedNul));
        assert_eq!(sink.as_slice(), b"keep");
    }

    for bad_hex in [b"%".as_slice(), b"%2", b"abc%", b"abc%A", b"%GG", b"%2G", b"%G2", b"%20%ZZ"] {
        let mut sink = SliceSink::new(&mut buf);
        sink.try_extend_from_slice(b"keep").unwrap();
        assert_eq!(percent_decode(bad_hex, &mut sink), Err(UriNormalizeError::InvalidPercentEncoding));
        assert_eq!(sink.as_slice(), b"keep");
    }

    // BufferTooSmall with atomic rollback.
    let mut tiny = [0u8; 6];
    let mut sink = SliceSink::new(&mut tiny);
    sink.try_extend_from_slice(b"ab").unwrap();
    assert_eq!(percent_decode(b"12345%20", &mut sink), Err(UriNormalizeError::BufferTooSmall));
    assert_eq!(sink.as_slice(), b"ab");
}

#[test]
fn uri_normalize_path_rfc3986_and_security() {
    let mut buf = [0u8; 256];

    // Fast path: clean paths including file extensions (.js, .html, v1.2) stay zero-copy!
    for clean in [b"".as_slice(), b"/", b"/a/b/c", b"/index.html", b"/api/v1.2/static/bundle.min.js", b"a/b/c.txt", b"/1234567/89abcdef/file.tar.gz"] {
        let mut sink = SliceSink::new(&mut buf);
        let res = normalize_path(clean, &mut sink).unwrap();
        assert_eq!(res, Decoded::Borrowed(clean), "expected zero-copy fast path for {:?}", core::str::from_utf8(clean));
        assert!(sink.is_empty());
        assert_eq!(normalize_path_slice(clean, &mut buf).unwrap(), clean);
    }

    // Slow path: dot-segments, duplicate slashes, SWAR 8-byte boundary straddling, percent-decoding, relative paths.
    let cases: &[(&[u8], &[u8])] = &[
        (b"//", b"/"),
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
        (b"/.hidden", b"/.hidden"),
        (b"/..hidden", b"/..hidden"),
        (b"/a/.../b", b"/a/.../b"),
        (b"/a/.hidden/..", b"/a/"),
        (b"/a%20b/c%21", b"/a b/c!"),
        (b"/a/%2e/b", b"/a/b"),
        (b"/a/%2e%2e/b", b"/b"),
        (b"/a/%2E%2E/b", b"/b"),
        (b"/a%2fb", b"/a/b"),
        (b"/%2f/a", b"/a"),
        // Relative paths
        (b".", b""),
        (b"./", b""),
        (b"./a", b"a"),
        (b"a/.", b"a/"),
        (b"a/b/..", b"a/"),
        (b"a/..", b""),
        (b"a//b", b"a/b"),
    ];
    for &(input, expected) in cases {
        let mut sink = SliceSink::new(&mut buf);
        let res = normalize_path(input, &mut sink).unwrap();
        assert_eq!(res, Decoded::Written(expected.len()), "input={:?}", core::str::from_utf8(input));
        assert_eq!(sink.as_slice(), expected, "input={:?}", core::str::from_utf8(input));
        assert_eq!(normalize_path_slice(input, &mut buf).unwrap(), expected);
    }

    // Security rejections: path traversal past root (plain & percent-encoded).
    for trav in [b"/..".as_slice(), b"/../", b"/../etc/passwd", b"/a/../../etc/passwd", b"/%2e%2e/etc/passwd", b"/%2E%2e/etc/passwd", b"/a/%2e%2e%2f%2e%2e/etc/passwd", b"..", b"../a", b"a/../../b"] {
        let mut sink = SliceSink::new(&mut buf);
        sink.try_extend_from_slice(b"keep").unwrap();
        assert_eq!(normalize_path(trav, &mut sink), Err(UriNormalizeError::PathTraversal), "input={:?}", core::str::from_utf8(trav));
        assert_eq!(sink.as_slice(), b"keep");
    }

    // Embedded NUL & invalid percent-encoding.
    for nul in [b"\0".as_slice(), b"/a\0b", b"/12345678\0", b"/a%00b", b"/a/./%00"] {
        assert_eq!(normalize_path_slice(nul, &mut buf), Err(UriNormalizeError::EmbeddedNul));
    }
    for bad in [b"/a%2".as_slice(), b"/a%ZZ", b"/%"] {
        assert_eq!(normalize_path_slice(bad, &mut buf), Err(UriNormalizeError::InvalidPercentEncoding));
    }

    // PathTooDeep (> 256 nested segments on slow path).
    let mut deep = [0u8; 520];
    deep[0] = b'/';
    deep[1] = b'/';
    let mut pos = 2;
    for _ in 0..257 {
        deep[pos] = b'a';
        deep[pos + 1] = b'/';
        pos += 2;
    }
    let mut out_deep = [0u8; 600];
    assert_eq!(normalize_path_slice(&deep[..pos], &mut out_deep), Err(UriNormalizeError::PathTooDeep));

    // Display & Error impl check.
    for err in [UriNormalizeError::InvalidPercentEncoding, UriNormalizeError::EmbeddedNul, UriNormalizeError::PathTraversal, UriNormalizeError::PathTooDeep, UriNormalizeError::BufferTooSmall] {
        assert!(core::error::Error::source(&err).is_none());
        assert!(!format!("{err}").is_empty());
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
    // Empty & OWS-only headers yield 0 pairs.
    assert_eq!(parse_cookies(b"").next(), None);
    assert_eq!(parse_cookies(b"  \t ").next(), None);

    // Multiple pairs, OWS, empty values, quoted values, full tchar names.
    let mut it = parse_cookies(b" a=1; b=\"hello\"; c=; !#$%&'*+-.^_`|~=val_123 ;d=4 ");
    assert_eq!(it.next(), Some(Ok((b"a".as_slice(), b"1".as_slice()))));
    assert_eq!(it.next(), Some(Ok((b"b".as_slice(), b"\"hello\"".as_slice()))));
    assert_eq!(it.next(), Some(Ok((b"c".as_slice(), b"".as_slice()))));
    assert_eq!(it.next(), Some(Ok((b"!#$%&'*+-.^_`|~".as_slice(), b"val_123".as_slice()))));
    assert_eq!(it.next(), Some(Ok((b"d".as_slice(), b"4".as_slice()))));
    assert_eq!(it.next(), None);
    assert_eq!(it.next(), None); // FusedIterator

    // Quoted empty value.
    let mut it_q = parse_cookies(b"empty=\"\"");
    assert_eq!(it_q.next(), Some(Ok((b"empty".as_slice(), b"\"\"".as_slice()))));
    assert_eq!(it_q.next(), None);

    // Malformed pairs fail closed and fuse to None.
    let bad_cases: &[(&[u8], CookieError)] = &[
        (b"noequals", CookieError::MissingEquals),
        (b"=val", CookieError::EmptyName),
        (b"a=1; ", CookieError::MissingEquals),
        (b"a=1; ; b=2", CookieError::MissingEquals),
        (b"bad name=1", CookieError::InvalidName),
        (b"bad\r\n=1", CookieError::InvalidName),
        (b"bad\0=1", CookieError::InvalidName),
        (b"bad(=1", CookieError::InvalidName),
        (b"a=bad val", CookieError::InvalidValue),
        (b"a=bad,val", CookieError::InvalidValue),
        (b"a=bad\\val", CookieError::InvalidValue),
        (b"a=\"unclosed", CookieError::InvalidValue),
        (b"a=\"", CookieError::InvalidValue),
        (b"a=un\"quoted", CookieError::InvalidValue),
        (b"a=val\r\n", CookieError::InvalidValue),
        (b"a=val\n", CookieError::InvalidValue),
        (b"a=val\0", CookieError::InvalidValue),
        (b"a=val\x7f", CookieError::InvalidValue),
        (b"a=val\x80", CookieError::InvalidValue),
    ];
    for &(hdr, expected_err) in bad_cases {
        let mut it = parse_cookies(hdr);
        let mut saw_err = None;
        for item in it.by_ref() {
            if let Err(e) = item {
                saw_err = Some(e);
                break;
            }
        }
        assert_eq!(saw_err, Some(expected_err), "hdr={hdr:?}");
        assert_eq!(it.next(), None, "iterator must fuse after error for hdr={hdr:?}");
    }
}

#[test]
fn set_cookie_response_header_parsing_and_rejection() {
    // Full attribute set with mixed casing.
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
            partitioned: true,
        }
    );

    // Minimal cookie & duplicate attributes (last wins) & negative/zero Max-Age & SameSite variants.
    let sc2 = parse_set_cookie(b"k=; Max-Age=0; Max-Age=-42; SameSite=Strict; SameSite=None").unwrap();
    assert_eq!((sc2.name, sc2.value, sc2.max_age, sc2.same_site), (b"k".as_slice(), b"".as_slice(), Some(-42), Some(SameSite::None)));
    let sc3 = SetCookie::parse(b"k=v; SameSite=STRICT").unwrap();
    assert_eq!(sc3.same_site, Some(SameSite::Strict));

    // Malformed Set-Cookie headers fail closed.
    let bad_set_cookies: &[(&[u8], CookieError)] = &[
        (b"", CookieError::MissingEquals),
        (b"noeq; Secure", CookieError::MissingEquals),
        (b"=v; Secure", CookieError::EmptyName),
        (b"bad name=v", CookieError::InvalidName),
        (b"k=v\r\n; Secure", CookieError::InvalidValue),
        (b"k=v\0; Secure", CookieError::InvalidValue),
        (b"k=v; ", CookieError::InvalidAttribute),
        (b"k=v; ; Secure", CookieError::InvalidAttribute),
        (b"k=v; =1", CookieError::InvalidAttribute),
        (b"k=v; Secure=true", CookieError::InvalidAttribute),
        (b"k=v; HttpOnly=1", CookieError::InvalidAttribute),
        (b"k=v; Partitioned=yes", CookieError::InvalidAttribute),
        (b"k=v; Path", CookieError::InvalidAttribute),
        (b"k=v; Path=", CookieError::InvalidAttribute),
        (b"k=v; Path=/\r\n", CookieError::InvalidAttribute),
        (b"k=v; Domain", CookieError::InvalidAttribute),
        (b"k=v; Domain=", CookieError::InvalidAttribute),
        (b"k=v; Domain=ex.com\0", CookieError::InvalidAttribute),
        (b"k=v; Expires", CookieError::InvalidAttribute),
        (b"k=v; Expires=", CookieError::InvalidAttribute),
        (b"k=v; Max-Age", CookieError::InvalidAttribute),
        (b"k=v; Max-Age=", CookieError::InvalidAttribute),
        (b"k=v; Max-Age=-", CookieError::InvalidAttribute),
        (b"k=v; Max-Age=+10", CookieError::InvalidAttribute),
        (b"k=v; Max-Age=abc", CookieError::InvalidAttribute),
        (b"k=v; Max-Age=999999999999999999999999", CookieError::InvalidAttribute),
        (b"k=v; SameSite", CookieError::InvalidAttribute),
        (b"k=v; SameSite=", CookieError::InvalidAttribute),
        (b"k=v; SameSite=Unknown", CookieError::InvalidAttribute),
        (b"k=v; Bad\x00Attr=1", CookieError::InvalidAttribute),
        (b"k=v; Ext=bad\nval", CookieError::InvalidAttribute),
    ];
    for &(hdr, expected_err) in bad_set_cookies {
        assert_eq!(parse_set_cookie(hdr), Err(expected_err), "hdr={hdr:?}");
    }

    for err in [CookieError::EmptyName, CookieError::InvalidName, CookieError::InvalidValue, CookieError::MissingEquals, CookieError::InvalidAttribute] {
        assert!(core::error::Error::source(&err).is_none());
        assert!(!format!("{err}").is_empty());
    }
}

#[test]
fn byte_sink_slice_and_vec_no_zero_fill() {
    struct CustomBoundedSink;
    impl ByteSink for CustomBoundedSink {
        fn try_push(&mut self, _byte: u8) -> Result<(), marbhttp_header_secure::SinkOverflow> {
            Err(marbhttp_header_secure::SinkOverflow)
        }
        fn try_extend_from_slice(&mut self, _bytes: &[u8]) -> Result<(), marbhttp_header_secure::SinkOverflow> {
            Err(marbhttp_header_secure::SinkOverflow)
        }
        fn len(&self) -> usize {
            0
        }
        fn truncate(&mut self, _len: usize) {}
    }

    assert!(!CustomBoundedSink.is_unbounded());

    let mut backing = [0u8; 128];
    let mut slice_sink = SliceSink::new(&mut backing);
    assert!(!slice_sink.is_unbounded());
    assert!(slice_sink.try_claim_slice(8).is_some());
    assert_eq!(slice_sink.len(), 8);
    assert!(slice_sink.try_claim_slice(200).is_none());
    slice_sink.clear();
    let cfg = SecureConfig::default();
    let n_s = encode_http1_request_head(b"GET", b"/ok", &[(b"Host", b"ex.com")], &cfg, &mut slice_sink).unwrap();
    assert_eq!((n_s, slice_sink.as_slice()), (slice_sink.len(), b"GET /ok HTTP/1.1\r\nHost: ex.com\r\n\r\n".as_slice()));
    slice_sink.clear();
    let n_r = encode_http1_response_head(200, &[(b"Content-Length", b"0")], &cfg, &mut slice_sink).unwrap();
    assert_eq!((n_r, slice_sink.as_slice()), (slice_sink.len(), b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".as_slice()));

    #[cfg(feature = "alloc")]
    {
        extern crate alloc;
        let mut vec_sink = alloc::vec::Vec::new();
        assert!(vec_sink.is_unbounded());
        // Vec<u8> must NOT zero-fill via try_claim_slice.
        assert!(vec_sink.try_claim_slice(16).is_none());
        assert!(vec_sink.is_empty());

        // Small head (<= 512B stack-staged single extend path)
        let n_req = encode_http1_request_head(b"GET", b"/v1/health", &[(b"Host", b"example.com"), (b"Accept", b"*/*")], &cfg, &mut vec_sink).unwrap();
        assert_eq!(n_req, vec_sink.len());
        assert_eq!(vec_sink.as_slice(), b"GET /v1/health HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n");

        // Large head (> 512B reserve + extend path)
        vec_sink.clear();
        let long_val = [b'x'; 600];
        let n_resp = encode_http1_response_head(200, &[(b"X-Pad", &long_val), (b"Content-Length", b"0")], &cfg, &mut vec_sink).unwrap();
        assert_eq!(n_resp, vec_sink.len());
        assert!(vec_sink.starts_with(b"HTTP/1.1 200 OK\r\nX-Pad: "));
        assert!(vec_sink.ends_with(b"\r\nContent-Length: 0\r\n\r\n"));
    }
}
