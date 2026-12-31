//! Edge-case tests for header/media/URI/cookie/known-header hot-path optimizations.

use marbhttp_header::{
    cond::{parse_etag, CacheControl, Vary},
    media::{parse_accept, parse_accept_encoding, parse_accept_language, parse_content_encoding, parse_media_type, Accept, AcceptEncoding, AcceptLanguage, OfferedLanguages, OfferedMedia},
    uri::{parse_authority_bytes, parse_target_bytes, HostKind, TargetForm},
    ByteSink, SinkOverflow,
};
use marbhttp_header_secure::{
    classify_known_header,
    cookie::{CookieError, SameSite, SetCookie},
    uri::_split_digit_end_port,
    KnownHeader, SliceSink,
};

#[test]
fn accept_8_range_cache_and_negotiate_tiers() {
    let acc = parse_accept(b"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7").unwrap();
    let (first, last) = (acc.iter().next().unwrap(), acc.iter().last().unwrap());
    assert_eq!(
        (acc.iter().count(), first.ty, first.subtype, first.q, last.ty, last.subtype, last.q, last.params().next()),
        (8, b"text".as_slice(), b"html".as_slice(), 1000, b"application".as_slice(), b"signed-exchange".as_slice(), 700, Some((b"v".as_slice(), b"b3".as_slice())))
    );

    let acc10 = parse_accept(b"a/1,b/2,c/3,d/4,e/5,f/6,g/7,h/8,i/9;q=0.5,j/10;q=0.4").unwrap();
    let r9 = acc10.iter().nth(9).unwrap();
    assert_eq!((acc10.iter().count(), r9.subtype, r9.q), (10, b"10".as_slice(), 400));

    let offered_small: &[&[u8]] = &[b"application/json", b"image/webp", b"text/plain"];
    let mut offered_med = [b"application/octet-stream".as_slice(); 13];
    offered_med[12] = b"text/html";
    let mut offered_large = [b"application/octet-stream".as_slice(); 36];
    offered_large[35] = b"image/avif";
    assert_eq!(
        (acc.negotiate(offered_small), acc.negotiate_offered(&OfferedMedia::new(offered_small)), acc.negotiate(&offered_med), acc.negotiate_offered(&OfferedMedia::new(&offered_med)), acc.negotiate(&offered_large)),
        (Some(b"image/webp".as_slice()), Some(b"image/webp".as_slice()), Some(b"text/html".as_slice()), Some(b"text/html".as_slice()), Some(b"image/avif".as_slice()))
    );
    assert!(core::mem::size_of::<Accept<'_>>() <= 80);
}

#[test]
fn accept_language_8_range_and_offered_ows() {
    let al = parse_accept_language(b"fr-CH, fr;q=0.9, en;q=0.8, de;q=0.7, es;q=0.6, it;q=0.5, pt;q=0.4, ja;q=0.3, *;q=0.1").unwrap();
    let (first, last) = (al.iter().next().unwrap(), al.iter().nth(8).unwrap());
    assert_eq!((al.iter().count(), first.tag, first.q, last.tag, last.q), (9, b"fr-CH".as_slice(), 1000, b"*".as_slice(), 100));

    let offered: &[&[u8]] = &[b"  de-DE  ", b"\ten-US\t", b"  ja-JP  ", b"  pt-BR  ", b"   \t   es-MX   \t   "];
    let ol = OfferedLanguages::new(offered);
    let long_ows: &[&[u8]] = &[b"                    en-GB                    ", b"de"];
    assert_eq!((ol.len(), al.negotiate_offered(&ol), al.negotiate(offered), al.negotiate_offered(&OfferedLanguages::new(long_ows))), (5, Some(b"\ten-US\t".as_slice()), Some(b"\ten-US\t".as_slice()), Some(long_ows[0])));
    assert!(core::mem::size_of::<AcceptLanguage<'_>>() <= 56 && core::mem::size_of::<OfferedLanguages<'_>>() <= 640);
}

#[test]
fn accept_encoding_and_media_type_staged_encoders() {
    let ae = parse_accept_encoding(b"gzip;q=1, br;q=0.9, zstd;q=0.75, deflate;q=0.125, identity;q=0, *;q=0.5").unwrap();
    let mut out = [0u8; 128];
    let n = ae.encode(&mut SliceSink::new(&mut out)).unwrap();
    assert_eq!((&out[..n], ae.encode(&mut SliceSink::new(&mut [0u8; 8]))), (b"gzip, br;q=0.9, zstd;q=0.75, deflate;q=0.125, identity;q=0, *;q=0.5".as_slice(), Err(SinkOverflow)));
    assert_eq!(AcceptEncoding::default().encode(&mut SliceSink::new(&mut out)).unwrap(), 0);

    let mt_semi = parse_media_type(b"text/plain; ; ; ").unwrap();
    let mn = mt_semi.format_into(&mut out).unwrap();
    assert_eq!((mt_semi.params().count(), &out[..mn]), (0, b"text/plain".as_slice()));

    #[cfg(feature = "alloc")]
    {
        let long_val = "a;b".repeat(100);
        let raw = format!("multipart/form-data;  boundary=\"{long_val}\";  charset=\"utf-8\"");
        let mt = parse_media_type(raw.as_bytes()).unwrap();
        let mut vec_out = Vec::new();
        let wn = mt.encode(&mut vec_out).unwrap();
        assert_eq!((wn, vec_out.as_slice(), mt.to_string().as_bytes()), (vec_out.len(), format!("multipart/form-data; boundary=\"{long_val}\"; charset=utf-8").as_bytes(), vec_out.as_slice()));
        assert!(format!("{:?}", parse_accept(b"text/html, */*;q=0.5").unwrap()).contains("Accept") && format!("{:?}", parse_accept_language(b"en-US, en;q=0.9").unwrap()).contains("AcceptLanguage"));
    }
}

#[test]
fn cache_control_canonical_order_and_vary_staging() {
    let mut cc = CacheControl::default()
        .with_must_understand(true)
        .with_immutable(true)
        .with_proxy_revalidate(true)
        .with_must_revalidate(true)
        .with_only_if_cached(true)
        .with_no_transform(true)
        .with_no_store(true)
        .with_no_cache(true)
        .with_private(true)
        .with_public(true)
        .with_has_max_stale(true);
    (cc.max_stale, cc.max_age, cc.s_maxage, cc.min_fresh, cc.stale_while_revalidate, cc.stale_if_error) = (Some(u32::MAX), Some(u32::MAX), Some(u32::MAX), Some(u32::MAX), Some(u32::MAX), Some(u32::MAX));
    let expected = b"public, private, no-cache, no-store, no-transform, only-if-cached, must-revalidate, proxy-revalidate, immutable, must-understand, max-stale=4294967295, max-age=4294967295, s-maxage=4294967295, min-fresh=4294967295, stale-while-revalidate=4294967295, stale-if-error=4294967295";
    let (mut buf, mut ebuf) = ([0u8; 320], [0u8; 320]);
    let (n, en) = (cc.format_into(&mut buf).unwrap(), cc.encode(&mut SliceSink::new(&mut ebuf)).unwrap());
    assert_eq!((&buf[..n], &ebuf[..en]), (expected.as_slice(), expected.as_slice()));
    assert!(cc.format_into(&mut buf[..10]).is_none());

    let bn = CacheControl::default().with_has_max_stale(true).format_into(&mut buf).unwrap();
    let vn = Vary::parse(b"Accept-Encoding,  Origin ,User-Agent").unwrap().encode(&mut SliceSink::new(&mut ebuf)).unwrap();
    assert_eq!((&buf[..bn], &ebuf[..vn]), (b"max-stale".as_slice(), b"Accept-Encoding, Origin, User-Agent".as_slice()));

    #[cfg(feature = "alloc")]
    {
        assert_eq!(cc.to_string().as_bytes(), expected.as_slice());
        let mut cbuf = Vec::new();
        parse_content_encoding(vec!["gzip"; 70].join(",").as_bytes()).unwrap().encode(&mut cbuf).unwrap();
        assert_eq!(cbuf, vec!["gzip"; 70].join(", ").as_bytes());
    }
    #[cfg(not(feature = "alloc"))]
    {
        let cn = parse_content_encoding(b"gzip,  br").unwrap().encode(&mut SliceSink::new(&mut buf)).unwrap();
        assert_eq!(&buf[..cn], b"gzip, br");
    }
}

#[test]
fn set_cookie_staging_and_oversized_fallback() {
    let sc = SetCookie::new(b"__Host-sid", b"abc123")
        .with_expires(b"Wed, 21 Oct 2015 07:28:00 GMT")
        .with_max_age(3600)
        .with_path(b"/")
        .with_secure(true)
        .with_http_only(true)
        .with_same_site(SameSite::Lax)
        .with_partitioned(true);
    let mut sbuf = [0u8; 256];
    let n1 = sc.write_to(&mut SliceSink::new(&mut sbuf)).unwrap();
    assert_eq!(&sbuf[..n1], b"__Host-sid=abc123; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Max-Age=3600; Path=/; Secure; HttpOnly; SameSite=Lax; Partitioned");

    let big_sc = SetCookie::new(b"big", &[b'x'; 600]).with_secure(true).with_same_site(SameSite::Strict);
    let mut big_buf = [0u8; 700];
    let bn = big_sc.write_to(&mut SliceSink::new(&mut big_buf)).unwrap();
    assert!(big_buf[..bn].starts_with(b"big=xxx") && big_buf[..bn].ends_with(b"; Secure; SameSite=Strict"));
    let mut tiny = [0u8; 64];
    let mut tiny_sink = SliceSink::new(&mut tiny);
    assert_eq!((big_sc.write_to(&mut tiny_sink), tiny_sink.len()), (Err(CookieError::Overflow), 0));

    #[cfg(feature = "alloc")]
    {
        let mut vbuf = Vec::new();
        assert_eq!((sc.write_to(&mut vbuf).unwrap(), &sbuf[..n1]), (n1, vbuf.as_slice()));
    }
}

#[test]
fn uri_port_split_abs_target_and_etag_trim() {
    for (inp, exp) in [
        (b"a:8".as_slice(), Some((b"a".as_slice(), Some(8u16)))),
        (b"a:80", Some((b"a", Some(80)))),
        (b"a:443", Some((b"a", Some(443)))),
        (b"example.com:8080", Some((b"example.com", Some(8080)))),
        (b"example.com:65535", Some((b"example.com", Some(65535)))),
        (b"example.com:65536", None),
        (b":8080", None),
        (b":80", None),
        (b"192.168.1.1", Some((b"192.168.1.1", None))),
        (b"foo:a123", Some((b"foo:a123", None))),
    ] {
        assert_eq!(_split_digit_end_port(inp), exp);
    }
    let auth = parse_authority_bytes(b"api.example.com:8443").unwrap();
    let t = parse_target_bytes(b"https://api.example.com:8443/v1/items/1234567890/details?limit=50&offset=100").unwrap();
    assert_eq!((auth.port, auth.kind, t.form, t.authority.unwrap().port, t.path_and_query.unwrap().query.is_some()), (Some(8443), HostKind::RegName, TargetForm::Absolute, Some(8443), true));
    assert_eq!((parse_etag(b"\"abc\"").unwrap().tag, parse_etag(b" \tW/\"abc\"\t ").unwrap().tag), (b"abc".as_slice(), b"abc".as_slice()));

    for kh in KnownHeader::ALL {
        let mut upper = [0u8; 40];
        let b = kh.as_bytes();
        for (i, &c) in b.iter().enumerate() {
            upper[i] = c.to_ascii_uppercase();
        }
        assert_eq!((classify_known_header(b), classify_known_header(&upper[..b.len()])), (Some(kh), Some(kh)));
    }
    for miss in [b"".as_slice(), b"x", b"X-Custom-Unknown-Header-Name-12345"] {
        assert_eq!(classify_known_header(miss), None);
    }
}

#[test]
fn native_avx2_request_parser_edge_cases_and_fallback_parity() {
    use marbhttp_header::span::{parse_request, Error, Request, RequestN};

    // 1. Tiny 1-header fast path (Host + \r\n\r\n early exit)
    let tiny = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mut req = Request::default();
    assert_eq!(parse_request(tiny, &mut req), Ok(tiny.len()));
    assert_eq!((req.method_slice(tiny), req.path_slice(tiny), req.version, req.count), (b"GET".as_slice(), b"/".as_slice(), 1, 1));
    assert_eq!((req.headers[0].name.as_slice(tiny), req.headers[0].value.as_slice(tiny)), (b"Host".as_slice(), b"example.com".as_slice()));

    // 2. Small 2-3 header path (<= 96B remainder) + stale header tail clearing when cnt < prev
    let small = b"GET /api/v1 HTTP/1.1\r\nHost: api.example.com\r\nAccept: */*\r\n\r\n";
    assert_eq!(parse_request(small, &mut req), Ok(small.len()));
    assert_eq!(req.count, 2);
    assert_eq!(parse_request(tiny, &mut req), Ok(tiny.len()));
    assert_eq!(req.count, 1);
    assert_eq!(req.headers[1].name.len, 0);

    // 3. Long path with 16-31B header names (stays on native_long) + >128B value + >32B name fallback
    let mut long_req = b"GET /products/catalog/items/987654321?sort=price&dir=asc HTTP/1.1\r\nHost: shop.example.com\r\nUpgrade-Insecure-Requests: 1\r\nSec-Ch-Ua-Platform: \"Linux\"\r\nX-Long-Val: ".to_vec();
    long_req.extend_from_slice(&[b'v'; 180]);
    long_req.extend_from_slice(b"\r\nX-Very-Long-Header-Name-Over-Thirty-Two-Bytes: ok\r\n\r\n");
    assert_eq!(parse_request(&long_req, &mut req), Ok(long_req.len()));
    assert_eq!(req.count, 5);
    assert_eq!(req.headers[1].name.as_slice(&long_req), b"Upgrade-Insecure-Requests");
    assert_eq!(req.headers[3].value.as_slice(&long_req).len(), 180);
    assert_eq!(req.headers[4].name.as_slice(&long_req), b"X-Very-Long-Header-Name-Over-Thirty-Two-Bytes");

    // 4. N=0 and N=1 capacity limits + non-GET + HTTP/1.0 + trailing spaces + malformed inputs
    let mut req0 = RequestN::<0>::default();
    assert_eq!(parse_request(tiny, &mut req0), Err(Error::TooManyHeaders));
    let mut req1 = RequestN::<1>::default();
    assert_eq!(parse_request(tiny, &mut req1), Ok(tiny.len()));
    assert_eq!(parse_request(small, &mut req1), Err(Error::TooManyHeaders));

    let post = b"POST /submit HTTP/1.0\r\nHost: example.com  \r\nContent-Length: 0\r\n\r\n";
    assert_eq!(parse_request(post, &mut req), Ok(post.len()));
    assert_eq!((req.method_slice(post), req.version, req.headers[0].value.as_slice(post)), (b"POST".as_slice(), 0, b"example.com".as_slice()));

    for bad in [b"GET  / HTTP/1.1\r\nHost: a\r\n\r\n".as_slice(), b"GET / HTTP/2.0\r\nHost: a\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a\r\nBadName\r\n\r\n", b"GET / HTTP/1.1\r\n: val\r\n\r\n"] {
        assert_eq!(parse_request(bad, &mut req), Err(Error::Invalid));
    }
    assert_eq!(parse_request(b"GET / HTTP/1.1\r\nHost: a\r\n", &mut req), Err(Error::Incomplete));
}

#[test]
fn secure_fast_paths_and_resumable_short_and_long_parity() {
    use marbhttp_header::span::{
        parse_request_resume, parse_request_secure_default, parse_request_secure_default_resume, parse_response_secure_default, ParseCursor, Request, Response, SecureError, SecureResponseStatus, SecureStatus,
    };

    // Host at non-zero index + Connection: keep-alive / close in both orders
    let req_host_second = b"GET /items HTTP/1.1\r\nUser-Agent: marb-test/1.0\r\nHost: api.example.com\r\nConnection: keep-alive\r\nAccept: application/json\r\n\r\n";
    let mut r = Request::default();
    let SecureStatus::Complete(out) = parse_request_secure_default(req_host_second, &mut r).unwrap() else {
        panic!("expected Complete");
    };
    assert_eq!((out.consumed, out.header_count, out.connection.has_keep_alive(), out.connection.has_close()), (req_host_second.len(), 4, true, false));
    assert_eq!(out.host.unwrap().as_slice(req_host_second), b"api.example.com");

    let req_conn_first = b"GET /items HTTP/1.1\r\nConnection: close\r\nHost: api.example.com\r\nAccept: */*\r\nX-Extra: 12345678901234567890\r\n\r\n";
    let SecureStatus::Complete(out2) = parse_request_secure_default(req_conn_first, &mut r).unwrap() else {
        panic!("expected Complete");
    };
    assert_eq!((out2.connection.has_close(), out2.host.unwrap().as_slice(req_conn_first)), (true, b"api.example.com".as_slice()));

    // finish_secure_resp fast paths: sec_mask == 0 and single Content-Length
    let mut resp = Response::default();
    let resp_no_framing = b"HTTP/1.1 200 OK\r\nServer: marb\r\nX-Trace-Id: abcdef0123456789abcdef0123456789\r\nX-Region: us-east-1\r\n\r\n";
    let SecureResponseStatus::Complete(ro0) = parse_response_secure_default(resp_no_framing, &mut resp).unwrap() else {
        panic!("expected Complete");
    };
    assert_eq!((ro0.consumed, ro0.content_length), (resp_no_framing.len(), None));

    let resp_cl = b"HTTP/1.1 200 OK\r\nServer: marb\r\nContent-Length: 4096\r\nX-Trace-Id: abcdef0123456789abcdef0123456789\r\n\r\n";
    let SecureResponseStatus::Complete(ro1) = parse_response_secure_default(resp_cl, &mut resp).unwrap() else {
        panic!("expected Complete");
    };
    assert_eq!((ro1.consumed, ro1.content_length), (resp_cl.len(), Some(4096)));

    let resp_bad_cl = b"HTTP/1.1 200 OK\r\nServer: marb\r\nContent-Length: 40x6\r\nX-Trace-Id: abcdef0123456789abcdef0123456789\r\n\r\n";
    assert_eq!(parse_response_secure_default(resp_bad_cl, &mut resp), Err(SecureError::MalformedContentLength));

    // Resumable short partial chunk preserves cursor progress; fresh >80B eager path works both complete & partial
    let short_req = b"GET /ok HTTP/1.1\r\nHost: ex.com\r\nAccept: */*\r\n\r\n";
    let mut cur = ParseCursor::default();
    let mut r_res = Request::default();
    assert!(matches!(parse_request_secure_default_resume(&short_req[..32], &mut r_res, &mut cur), Ok(SecureStatus::Partial)));
    assert!(cur.offset() >= 18);
    let SecureStatus::Complete(ro_res) = parse_request_secure_default_resume(short_req, &mut r_res, &mut cur).unwrap() else {
        panic!("expected Complete after short resume");
    };
    assert_eq!((ro_res.consumed, ro_res.header_count), (short_req.len(), 2));

    let mut cur_long = ParseCursor::default();
    assert_eq!(parse_request_resume(req_host_second, &mut r_res, &mut cur_long), Ok(req_host_second.len()));
    let mut cur_long_sec = ParseCursor::default();
    assert!(matches!(parse_request_secure_default_resume(&req_host_second[..90], &mut r_res, &mut cur_long_sec), Ok(SecureStatus::Partial)));
    assert!(cur_long_sec.offset() > 0);
    let SecureStatus::Complete(ro_l) = parse_request_secure_default_resume(req_host_second, &mut r_res, &mut cur_long_sec).unwrap() else {
        panic!("expected Complete after >80B resume");
    };
    assert_eq!(ro_l.consumed, req_host_second.len());
}

#[cfg(feature = "alloc")]
#[test]
fn uri_extended_simd_range_partial_and_cache_fast_paths() {
    use marbhttp_header::cache::{CachePolicy, CacheRequest, CacheResponse};
    use marbhttp_header::range::{parse_byte_ranges_into, ByteRangeSpec};

    // Extended URI SIMD: >64B origin-form, absolute http/https, IPv6
    let long_origin = b"/api/v2/organizations/acme-corp/projects/marbhttp/deployments/2026/01/status?include=metrics&verbose=true";
    let t_long = parse_target_bytes(long_origin).unwrap();
    assert_eq!((t_long.form, t_long.path_and_query.unwrap().query.is_some()), (TargetForm::Origin, true));
    let t_ipv6 = parse_target_bytes(b"http://[2001:db8::1]:8080/v1/health/check/extended/endpoint/path?ok=1").unwrap();
    assert_eq!((t_ipv6.form, t_ipv6.authority.unwrap().kind, t_ipv6.authority.unwrap().port), (TargetForm::Absolute, HostKind::Ipv6, Some(8080)));

    // Range partial work preservation across >4-digit, open, and suffix ranges
    let mut specs = [ByteRangeSpec::Suffix(0); 8];
    let n = parse_byte_ranges_into(b"bytes=0-99, 10000-20000, 30000-, -500", &mut specs).unwrap();
    assert_eq!(&specs[..n], &[ByteRangeSpec::FromTo(0, 99), ByteRangeSpec::FromTo(10000, 20000), ByteRangeSpec::From(30000), ByteRangeSpec::Suffix(500)]);

    // CachePolicy early exits, GET/HEAD inline method match, and O(1) Vary bitset prefilter
    let t0 = 1_700_000_000u64;
    let req = CacheRequest::new(b"GET", b"/v1/feed", &[(b"Host", b"cdn.example.com"), (b"User-Agent", b"bench/1.0"), (b"Accept", b"application/json"), (b"Accept-Encoding", b"gzip, br"), (b"X-Request-Id", b"req-12345")]);
    let resp = CacheResponse::new(200, &[(b"Date", b"Tue, 14 Nov 2023 22:13:20 GMT"), (b"Cache-Control", b"public, max-age=60, must-revalidate"), (b"Vary", b"Accept-Encoding")]);
    let policy = CachePolicy::new(&req, &resp, t0);
    assert!(policy.satisfies_without_revalidation(&req, t0 + 30));
    let head_req = CacheRequest::new(b"HEAD", b"/v1/feed", req.headers);
    assert!(policy.satisfies_without_revalidation(&head_req, t0 + 30));
    // Stale + must-revalidate early exit
    assert!(!policy.satisfies_without_revalidation(&req, t0 + 120));
    // Request no-cache early exit
    let nc_req = CacheRequest::new(b"GET", b"/v1/feed", &[(b"Host", b"cdn.example.com"), (b"Cache-Control", b"no-cache"), (b"Accept-Encoding", b"gzip, br")]);
    assert!(!policy.satisfies_without_revalidation(&nc_req, t0 + 10));
}
