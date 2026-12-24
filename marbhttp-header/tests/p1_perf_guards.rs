use marbhttp_header::cond::parse_cache_control;
use marbhttp_header::lazy::{self, parse_head};
use marbhttp_header::media::parse_media_type;
use marbhttp_header::range::{parse_byte_ranges_into, ByteRangeSpec, ContentRange, ResolvedByteRange};
use marbhttp_header::span::{
    parse_request, parse_request_secure, parse_request_secure_default, parse_response, parse_response_secure, parse_response_secure_default, Error, Header, KnownHeader, Request, Response, SecureConfig, SecureError,
    SecureResponseStatus, SecureStatus,
};
use marbhttp_header::uri::{is_clean_path, normalize_path, NormalizedPath, PathNormError};
use marbhttp_header::{Status, EMPTY_HEADER};

#[test]
fn p1_incomplete_response_70_to_82b_no_shift_overflow() {
    for total in 70..=82 {
        // Case 1: long reason phrase whose \r\n ends right at `total` (pos == total == 76 => off == 64)
        let mut raw = Vec::with_capacity(total);
        raw.extend_from_slice(b"HTTP/1.1 200 ");
        raw.resize(total - 2, b'A');
        raw.extend_from_slice(b"\r\n");
        assert_eq!(raw.len(), total);

        let mut resp = Response::default();
        assert_eq!(parse_response(&raw, &mut resp), Err(Error::Incomplete), "total={total}");
        assert_eq!(parse_response_secure_default(&raw, &mut resp), Ok(SecureResponseStatus::Partial), "secure total={total}");
        let mut ch = [EMPTY_HEADER; 16];
        let mut cresp = marbhttp_header::Response::new(&mut ch);
        assert_eq!(cresp.parse(&raw), Ok(Status::Partial), "compat total={total}");

        // Case 2: reason phrase ending at `total - 1` (single trailing \r)
        let mut raw_cr = Vec::with_capacity(total);
        raw_cr.extend_from_slice(b"HTTP/1.1 200 ");
        raw_cr.resize(total - 3, b'B');
        raw_cr.extend_from_slice(b"\r\n\r");
        assert_eq!(parse_response(&raw_cr, &mut resp), Err(Error::Incomplete), "cr total={total}");
        assert_eq!(parse_response_secure_default(&raw_cr, &mut resp), Ok(SecureResponseStatus::Partial), "secure cr total={total}");

        // Case 3: response with one header whose \r\n ends right at `total`
        let mut raw_hdr = Vec::with_capacity(total);
        raw_hdr.extend_from_slice(b"HTTP/1.1 200 OK\r\nX-Pad: ");
        raw_hdr.resize(total - 2, b'z');
        raw_hdr.extend_from_slice(b"\r\n");
        assert_eq!(parse_response(&raw_hdr, &mut resp), Err(Error::Incomplete), "hdr total={total}");
        assert_eq!(parse_response_secure_default(&raw_hdr, &mut resp), Ok(SecureResponseStatus::Partial), "secure hdr total={total}");
    }
}

#[test]
fn p1_incomplete_request_70_to_82b_no_shift_overflow() {
    for total in 70..=82 {
        let mut raw = Vec::with_capacity(total);
        raw.extend_from_slice(b"GET /p HTTP/1.1\r\nHost: a.com\r\nX-Pad: ");
        raw.resize(total - 2, b'x');
        raw.extend_from_slice(b"\r\n");
        assert_eq!(raw.len(), total);

        let mut req = Request::default();
        assert_eq!(parse_request(&raw, &mut req), Err(Error::Incomplete), "req total={total}");
        assert_eq!(parse_request_secure_default(&raw, &mut req), Ok(SecureStatus::Partial), "secure req total={total}");
    }
}

#[test]
fn p2_cloud_hostname_over_63b_and_label_limits() {
    // 72-byte valid cloud hostname (each label <= 63B)
    let host_72 = b"svc-prod-us-east-1-blue-green.internal.elb.us-east-1.cloud.amazonaws.com";
    assert_eq!(host_72.len(), 72);
    let mut raw = Vec::new();
    raw.extend_from_slice(b"GET /health HTTP/1.1\r\nHost: ");
    raw.extend_from_slice(host_72);
    raw.extend_from_slice(b"\r\nUser-Agent: probe/1.0\r\n\r\n");

    let mut req = Request::default();
    let SecureStatus::Complete(out) = parse_request_secure_default(&raw, &mut req).unwrap() else {
        panic!("expected Complete");
    };
    assert_eq!(out.host.unwrap().as_slice(&raw), host_72.as_slice());

    // 63-byte single label: valid
    let lbl63 = [b'a'; 63];
    let mut raw63 = Vec::new();
    raw63.extend_from_slice(b"GET / HTTP/1.1\r\nHost: ");
    raw63.extend_from_slice(&lbl63);
    raw63.extend_from_slice(b".example.com\r\nAccept: */*\r\n\r\n");
    assert!(matches!(parse_request_secure_default(&raw63, &mut req), Ok(SecureStatus::Complete(_))));

    // 64-byte single label: invalid per RFC 1035
    let lbl64 = [b'a'; 64];
    let mut raw64 = Vec::new();
    raw64.extend_from_slice(b"GET / HTTP/1.1\r\nHost: ");
    raw64.extend_from_slice(&lbl64);
    raw64.extend_from_slice(b".example.com\r\nAccept: */*\r\n\r\n");
    assert_eq!(parse_request_secure_default(&raw64, &mut req), Err(SecureError::MalformedHost));
}

#[test]
fn p2_secure_fast_path_combined_headers() {
    let mut req = Request::default();

    // Content-Length + Expect: 100-continue
    let raw_cl_exp = b"POST /upload HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 1024\r\nExpect: 100-continue\r\nUser-Agent: test/1\r\n\r\n";
    let SecureStatus::Complete(out) = parse_request_secure_default(raw_cl_exp, &mut req).unwrap() else {
        panic!("expected Complete");
    };
    assert_eq!(out.content_length, Some(1024));
    assert!(out.expect_100_continue);
    assert!(!out.is_chunked);

    // Connection: keep-alive + Upgrade: websocket + Connection: Upgrade
    let raw_conn_upg = b"GET /ws HTTP/1.1\r\nHost: ws.example.com\r\nConnection: keep-alive\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUser-Agent: test/1\r\n\r\n";
    let SecureStatus::Complete(out) = parse_request_secure_default(raw_conn_upg, &mut req).unwrap() else {
        panic!("expected Complete");
    };
    assert!(out.connection.has_keep_alive());
    assert!(out.connection.has_upgrade());
    assert_eq!(out.upgrade.unwrap().as_slice(raw_conn_upg), b"websocket");

    // Transfer-Encoding: chunked + Expect: 100-continue
    let raw_te_exp = b"POST /stream HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\nUser-Agent: test/1\r\n\r\n";
    let SecureStatus::Complete(out) = parse_request_secure_default(raw_te_exp, &mut req).unwrap() else {
        panic!("expected Complete");
    };
    assert!(out.is_chunked);
    assert!(out.expect_100_continue);

    // Content-Length + Connection: Host must still be rejected
    let raw_bad_conn = b"POST /x HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\nConnection: Host\r\nUser-Agent: test/1\r\n\r\n";
    assert_eq!(parse_request_secure_default(raw_bad_conn, &mut req), Err(SecureError::ConnectionListsFramingHeader));
}

#[test]
fn p2_short_messages_methods_and_secure_conn_cl() {
    let mut req = Request::default();

    // Short POST, PUT, HEAD (32..=80B)
    for (raw, m) in [
        (b"POST /v1 HTTP/1.1\r\nHost: a.com\r\nContent-Length: 4\r\n\r\n".as_slice(), b"POST".as_slice()),
        (b"PUT /v1 HTTP/1.1\r\nHost: a.com\r\nContent-Length: 8\r\n\r\n".as_slice(), b"PUT".as_slice()),
        (b"HEAD /v1 HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\n\r\n".as_slice(), b"HEAD".as_slice()),
    ] {
        assert!((32..=80).contains(&raw.len()));
        assert_eq!(parse_request(raw, &mut req), Ok(raw.len()));
        assert_eq!(req.method_slice(raw), m);
        let SecureStatus::Complete(out) = parse_request_secure_default(raw, &mut req).unwrap() else {
            panic!("expected Complete");
        };
        assert_eq!(out.consumed, raw.len());
    }

    // Short secure GET with Connection + Content-Length
    let short_get = b"GET /ok HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    assert!((32..=80).contains(&short_get.len()));
    let SecureStatus::Complete(out) = parse_request_secure_default(short_get, &mut req).unwrap() else {
        panic!("expected Complete");
    };
    assert_eq!(out.content_length, Some(0));
    assert!(out.connection.has_close());
    assert!(!out.should_keep_alive());

    // Short secure response with Content-Length + Connection: keep-alive
    let short_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: keep-alive\r\n\r\n";
    assert!((32..=76).contains(&short_resp.len()));
    let mut resp = Response::default();
    let SecureResponseStatus::Complete(rout) = parse_response_secure_default(short_resp, &mut resp).unwrap() else {
        panic!("expected Complete");
    };
    assert_eq!(rout.content_length, Some(12));
    assert!(rout.connection.has_keep_alive());

    // Short secure 204 with Content-Length must still be rejected
    let bad_204 = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(parse_response_secure_default(bad_204, &mut resp), Err(SecureError::UnexpectedBody));

    // Short secure request exceeding max_content_length must be rejected
    let cfg = SecureConfig::new().with_max_content_length(10);
    let over_cl = b"GET /ok HTTP/1.1\r\nHost: a.com\r\nContent-Length: 99\r\n\r\n";
    assert_eq!(parse_request_secure(over_cl, &mut req, &cfg), Err(SecureError::ContentLengthTooLarge));

    // Short secure response exceeding max_content_length must be rejected
    let over_resp_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n";
    assert_eq!(parse_response_secure(over_resp_cl, &mut resp, &cfg), Err(SecureError::ContentLengthTooLarge));
}

#[test]
fn p2_lazy_index_and_get_all_multi_header() {
    let raw = b"GET /items HTTP/1.1\r\nHost: example.com\r\nSet-Cookie: a=1\r\nX-Trace: 42\r\nSet-Cookie: b=2\r\nConnection: keep-alive\r\nSet-Cookie: c=3\r\n\r\n";
    let (head, consumed) = parse_head(raw).unwrap();
    assert_eq!(consumed, raw.len());

    let cookies: Vec<&[u8]> = lazy::get_all(raw, &head, b"set-cookie").map(|sp| sp.as_slice(raw)).collect();
    assert_eq!(cookies, vec![b"a=1".as_slice(), b"b=2".as_slice(), b"c=3".as_slice()]);

    let mut hdrs = [Header::default(); 16];
    let (idx, active) = lazy::index_headers(raw, &head, &mut hdrs).unwrap();
    assert_eq!(active.len(), 6);
    assert_eq!(idx.get(KnownHeader::Host, raw, active), Some(b"example.com".as_slice()));
    let indexed_cookies: Vec<&[u8]> = idx.get_all(KnownHeader::SetCookie, raw, active).collect();
    assert_eq!(indexed_cookies, cookies);

    let bidx = lazy::build_header_index(raw, &head);
    assert_eq!(bidx.get(KnownHeader::Host, raw, active), Some(b"example.com".as_slice()));
    assert_eq!(bidx.get_all(KnownHeader::SetCookie, raw, active).collect::<Vec<_>>(), cookies);
}

#[test]
fn p2_normalize_path_over_512b_and_dirty_prefix() {
    // >512B clean path with 200 segments: zero-copy Borrowed
    let mut clean_200 = Vec::new();
    for i in 0..200 {
        clean_200.extend_from_slice(format!("/s{i:02}").as_bytes());
    }
    assert!(clean_200.len() > 512);
    assert!(is_clean_path(&clean_200));
    let mut out = [0u8; 2048];
    assert_eq!(normalize_path(&clean_200, &mut out), Ok(NormalizedPath::Borrowed(&clean_200)));

    // >512B clean path with 257 segments: PathTooDeep
    let mut deep_257 = Vec::new();
    for _ in 0..257 {
        deep_257.extend_from_slice(b"/a");
    }
    assert!(deep_257.len() > 512);
    assert_eq!(normalize_path(&deep_257, &mut out), Err(PathNormError::PathTooDeep));

    // Dirty path with long clean prefix
    let mut dirty = clean_200.clone();
    dirty.extend_from_slice(b"/hello%20world");
    let res = normalize_path(&dirty, &mut out).unwrap();
    assert!(!res.is_borrowed());
    assert!(res.as_bytes().ends_with(b"/hello world"));
    assert_eq!(res.as_bytes().len(), clean_200.len() + b"/hello world".len());

    // Dirty path with `..` popping into clean prefix
    let mut dotdot = [0u8; 64];
    assert_eq!(normalize_path(b"/a/b/c/../d", &mut dotdot).unwrap().as_bytes(), b"/a/b/d");
    assert_eq!(normalize_path(b"/a/b/../../..", &mut dotdot), Err(PathNormError::PathTraversal));

    // Hidden dotfile segment >16B remains clean
    let hidden = b"/assets/.well-known/acme-challenge/token123";
    assert_eq!(normalize_path(hidden, &mut dotdot), Ok(NormalizedPath::Borrowed(hidden)));
}

#[test]
fn p2_content_range_format_and_multi_digit_ranges() {
    let mut buf = [0u8; 64];
    let cr = ContentRange::bytes(ResolvedByteRange { start: 0, end: 99 }, Some(1000));
    assert_eq!(cr.format_into(&mut buf), Some("bytes 0-99/1000"));
    assert_eq!(cr.format_into(&mut buf[..15]), Some("bytes 0-99/1000"));
    assert_eq!(cr.format_into(&mut buf[..14]), None);

    let cr_max = ContentRange::bytes(ResolvedByteRange { start: 0, end: u64::MAX - 1 }, Some(u64::MAX));
    let s = cr_max.format_into(&mut buf).unwrap();
    assert_eq!(s, format!("bytes 0-{}/{}", u64::MAX - 1, u64::MAX));

    let cr_star = ContentRange::bytes(ResolvedByteRange { start: 10, end: 20 }, None);
    assert_eq!(cr_star.format_into(&mut buf), Some("bytes 10-20/*"));

    let cr_unsat = ContentRange::unsatisfied(9876543210);
    assert_eq!(cr_unsat.format_into(&mut buf), Some("bytes */9876543210"));

    // 5-, 6-, 7-digit multi-range headers (<=38B fast path and >38B)
    let mut specs = [ByteRangeSpec::From(0); 8];
    let n = parse_byte_ranges_into(b"bytes=10000-19999, 20000-29999", &mut specs).unwrap();
    assert_eq!(&specs[..n], &[ByteRangeSpec::FromTo(10000, 19999), ByteRangeSpec::FromTo(20000, 29999)]);

    let n = parse_byte_ranges_into(b"bytes=1000000-1999999, 2000000-2999999", &mut specs).unwrap();
    assert_eq!(&specs[..n], &[ByteRangeSpec::FromTo(1000000, 1999999), ByteRangeSpec::FromTo(2000000, 2999999)]);

    let n = parse_byte_ranges_into(b"bytes=100000-199999, 200000-299999, 300000-399999", &mut specs).unwrap();
    assert_eq!(&specs[..n], &[ByteRangeSpec::FromTo(100000, 199999), ByteRangeSpec::FromTo(200000, 299999), ByteRangeSpec::FromTo(300000, 399999),]);
}

#[test]
fn p2_token_quoted_media_and_cache_control() {
    let cc = parse_cache_control(b"public, max-age=3600, s-maxage=600, stale-while-revalidate=60, stale-if-error=120, must-revalidate, no-transform").unwrap();
    assert!(cc.public() && cc.must_revalidate() && cc.no_transform());
    assert_eq!(cc.max_age, Some(3600));
    assert_eq!(cc.s_maxage, Some(600));
    assert_eq!(cc.stale_while_revalidate, Some(60));
    assert_eq!(cc.stale_if_error, Some(120));

    let mt = parse_media_type(br#"multipart/form-data; boundary="----abc\"def;123"; charset=utf-8; ;"#).unwrap();
    assert_eq!(mt.ty, b"multipart");
    assert_eq!(mt.subtype, b"form-data");
    assert_eq!(mt.charset(), Some(b"utf-8".as_slice()));
    let mut unesc = [0u8; 32];
    assert_eq!(mt.param_unescaped(b"boundary", &mut unesc), Some(b"----abc\"def;123".as_slice()));
}
