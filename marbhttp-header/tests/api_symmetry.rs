use marbhttp_header::{
    canonical_reason, cookie, encode_http1_request_head, encode_http1_response_head, host_valid, is_forbidden_trailer_name, parse_content_length, sfv, te_chunked, uri, value_control_free, ByteSink, ExtensiblePriority,
    Http1EncodeError, RequestMethod, ResponseFraming, SinkOverflow, SliceSink,
};

#[test]
fn header_secure_root_and_span_reexports_work() {
    let cfg = marbhttp_header::span::SecureConfig::new();
    assert_eq!(canonical_reason(200), "OK");
    assert!(host_valid(b"example.com:8080"));
    assert!(is_forbidden_trailer_name(b"Content-Length"));
    assert_eq!(parse_content_length(b"42"), Some(42));
    assert!(te_chunked(b"chunked", false));
    assert!(value_control_free(b"hello"));

    let mut buf = [0u8; 256];
    let mut sink = SliceSink::new(&mut buf);
    let n = encode_http1_request_head(b"GET", b"/ping", &[(b"Host", b"example.com")], &cfg, &mut sink).unwrap();
    assert_eq!(&sink.as_slice()[..n], b"GET /ping HTTP/1.1\r\nHost: example.com\r\n\r\n");

    let mut rbuf = [0u8; 256];
    let mut rsink = SliceSink::new(&mut rbuf);
    let rn = encode_http1_response_head(200, &[(b"Content-Length", b"0")], &cfg, &mut rsink).unwrap();
    assert_eq!(&rsink.as_slice()[..rn], b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");

    let mut tiny = [0u8; 2];
    let mut tsink = SliceSink::new(&mut tiny);
    let _: Result<(), SinkOverflow> = tsink.try_extend_from_slice(b"abc");
    let _: Result<usize, Http1EncodeError> = encode_http1_request_head(b"GET", b"/", &[], &cfg, &mut tsink);

    let _m: RequestMethod = marbhttp_header::span::RequestMethod::Head;
    let _f: ResponseFraming = marbhttp_header::span::ResponseFraming::NoBody;
    let _p = ExtensiblePriority::default();
    let _c = cookie::parse_cookies(b"a=1").next();
    let _i = sfv::parse_item(b"42").unwrap();
}

#[test]
fn uri_module_reexports_match_header_secure() {
    let mut out = [0u8; 64];
    let d: &[u8] = uri::percent_decode_slice(b"hello%20world", &mut out).unwrap();
    assert_eq!(d, b"hello world");

    let mut out2 = [0u8; 64];
    let n: &[u8] = uri::normalize_path_slice(b"/a/b/../c", &mut out2).unwrap();
    assert_eq!(n, b"/a/c");

    let _dec: uri::Decoded<'_> = uri::Decoded::Borrowed(b"/ok");
    let mut sbuf = [0u8; 64];
    let mut ssink = SliceSink::new(&mut sbuf);
    assert_eq!(uri::percent_decode_to_sink(b"hi%21", &mut ssink).unwrap(), uri::Decoded::Written(3));
    assert_eq!(ssink.as_slice(), b"hi!");
    let mut nbuf = [0u8; 64];
    let mut nsink = SliceSink::new(&mut nbuf);
    assert_eq!(uri::normalize_path_to_sink(b"/a/b/../c", &mut nsink).unwrap(), uri::Decoded::Written(4));
    assert_eq!(nsink.as_slice(), b"/a/c");
    let err: uri::UriNormalizeError = uri::normalize_path_slice(b"/../secret", &mut out2).unwrap_err();
    assert_eq!(err, uri::UriNormalizeError::PathTraversal);

    #[cfg(feature = "alloc")]
    {
        assert_eq!(uri::percent_decode_cow(b"a%2Fb").unwrap().as_ref(), b"a/b");
        assert_eq!(uri::normalize_path_cow(b"/x/./y").unwrap().as_ref(), b"/x/y");
        let mut hm = marbhttp_header::HeaderMap::new();
        hm.insert("Host", "example.com").unwrap();
        assert_eq!(hm.get("host"), Some(b"example.com".as_slice()));
        let cfg = marbhttp_header::span::SecureConfig::new();
        let mut rbuf = [0u8; 128];
        let mut rsink = SliceSink::new(&mut rbuf);
        let n = marbhttp_header::encode_http1_request_head_map(b"GET", b"/", &hm, &cfg, &mut rsink).unwrap();
        assert_eq!(&rsink.as_slice()[..n], b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    }
}
