macro_rules! def_items { ($($it:item)*) => { $($it)* }; }
def_items! {
    use marbhttp_header::cond::parse_cache_control;
    use marbhttp_header::lazy::{self, parse_head};
    use marbhttp_header::media::parse_media_type;
    use marbhttp_header::range::{parse_byte_ranges_into, ByteRangeSpec, ContentRange, ResolvedByteRange};
    use marbhttp_header::span::{parse_request, parse_request_secure, parse_request_secure_default, parse_response, parse_response_secure, parse_response_secure_default, Error, Header, KnownHeader, Request, Response, SecureConfig, SecureError, SecureResponseStatus, SecureStatus};
    use marbhttp_header::uri::{is_clean_path, normalize_path, NormalizedPath, PathNormError};
    use marbhttp_header::{Status, EMPTY_HEADER};

    #[test] fn p1_incomplete_response_70_to_82b_no_shift_overflow() {
        for total in 70..=82 {
            let mk = |pfx: &[u8], fill: u8, sfx: &[u8]| { let mut v = Vec::from(pfx); v.resize(total - sfx.len(), fill); v.extend_from_slice(sfx); assert_eq!(v.len(), total); v };
            let (raw, raw_cr, raw_hdr, mut resp) = (mk(b"HTTP/1.1 200 ", b'A', b"\r\n"), mk(b"HTTP/1.1 200 ", b'B', b"\r\n\r"), mk(b"HTTP/1.1 200 OK\r\nX-Pad: ", b'z', b"\r\n"), Response::default());
            for (b, tag) in [(&raw, "r"), (&raw_cr, "cr"), (&raw_hdr, "hdr")] {
                assert_eq!((parse_response(b, &mut resp), parse_response_secure_default(b, &mut resp)), (Err(Error::Incomplete), Ok(SecureResponseStatus::Partial)), "{tag} total={total}");
            }
            let mut ch = [EMPTY_HEADER; 16]; assert_eq!(marbhttp_header::Response::new(&mut ch).parse(&raw), Ok(Status::Partial), "compat total={total}");
        }
    }

    #[test] fn p1_incomplete_request_70_to_82b_no_shift_overflow() {
        for total in 70..=82 {
            let mut raw = Vec::from(&b"GET /p HTTP/1.1\r\nHost: a.com\r\nX-Pad: "[..]); raw.resize(total - 2, b'x'); raw.extend_from_slice(b"\r\n"); assert_eq!(raw.len(), total);
            let mut req = Request::default();
            assert_eq!((parse_request(&raw, &mut req), parse_request_secure_default(&raw, &mut req)), (Err(Error::Incomplete), Ok(SecureStatus::Partial)), "req total={total}");
        }
    }

    #[test] fn p2_cloud_hostname_over_63b_and_label_limits() {
        let host_72 = b"svc-prod-us-east-1-blue-green.internal.elb.us-east-1.cloud.amazonaws.com"; assert_eq!(host_72.len(), 72);
        let mk = |h: &[u8], tail: &[u8]| [b"GET /health HTTP/1.1\r\nHost: ".as_slice(), h, tail].concat();
        let (raw, raw63, raw64, mut req) = (mk(host_72, b"\r\nUser-Agent: probe/1.0\r\n\r\n"), mk(&[b'a'; 63], b".example.com\r\nAccept: */*\r\n\r\n"), mk(&[b'a'; 64], b".example.com\r\nAccept: */*\r\n\r\n"), Request::default());
        let SecureStatus::Complete(out) = parse_request_secure_default(&raw, &mut req).unwrap() else { panic!("expected Complete"); };
        assert_eq!(out.host.unwrap().as_slice(&raw), host_72.as_slice());
        assert!(matches!(parse_request_secure_default(&raw63, &mut req), Ok(SecureStatus::Complete(_))));
        assert_eq!(parse_request_secure_default(&raw64, &mut req), Err(SecureError::MalformedHost));
    }

    #[test] fn p2_secure_fast_path_combined_headers() {
        let mut req = Request::default();
        let SecureStatus::Complete(o1) = parse_request_secure_default(b"POST /upload HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 1024\r\nExpect: 100-continue\r\nUser-Agent: test/1\r\n\r\n", &mut req).unwrap() else { panic!("expected Complete"); };
        assert_eq!((o1.content_length, o1.expect_100_continue, o1.is_chunked), (Some(1024), true, false));
        let raw_cu = b"GET /ws HTTP/1.1\r\nHost: ws.example.com\r\nConnection: keep-alive\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUser-Agent: test/1\r\n\r\n";
        let SecureStatus::Complete(o2) = parse_request_secure_default(raw_cu, &mut req).unwrap() else { panic!("expected Complete"); };
        assert!(o2.connection.has_keep_alive() && o2.connection.has_upgrade() && o2.upgrade.unwrap().as_slice(raw_cu) == b"websocket");
        let SecureStatus::Complete(o3) = parse_request_secure_default(b"POST /stream HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\nUser-Agent: test/1\r\n\r\n", &mut req).unwrap() else { panic!("expected Complete"); };
        assert!(o3.is_chunked && o3.expect_100_continue);
        assert_eq!(parse_request_secure_default(b"POST /x HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\nConnection: Host\r\nUser-Agent: test/1\r\n\r\n", &mut req), Err(SecureError::ConnectionListsFramingHeader));
    }

    #[test] fn p2_short_messages_methods_and_secure_conn_cl() {
        let (mut req, mut resp) = (Request::default(), Response::default());
        for (raw, m) in [(b"POST /v1 HTTP/1.1\r\nHost: a.com\r\nContent-Length: 4\r\n\r\n".as_slice(), b"POST".as_slice()), (b"PUT /v1 HTTP/1.1\r\nHost: a.com\r\nContent-Length: 8\r\n\r\n", b"PUT"), (b"HEAD /v1 HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\n\r\n", b"HEAD")] {
            assert!((32..=80).contains(&raw.len()) && parse_request(raw, &mut req) == Ok(raw.len()) && req.method_slice(raw) == m);
            let SecureStatus::Complete(out) = parse_request_secure_default(raw, &mut req).unwrap() else { panic!("expected Complete"); };
            assert_eq!(out.consumed, raw.len());
        }
        let short_get = b"GET /ok HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        assert!((32..=80).contains(&short_get.len()));
        let SecureStatus::Complete(out) = parse_request_secure_default(short_get, &mut req).unwrap() else { panic!("expected Complete"); };
        assert!(out.content_length == Some(0) && out.connection.has_close() && !out.should_keep_alive());
        let short_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: keep-alive\r\n\r\n";
        assert!((32..=76).contains(&short_resp.len()));
        let SecureResponseStatus::Complete(rout) = parse_response_secure_default(short_resp, &mut resp).unwrap() else { panic!("expected Complete"); };
        assert!(rout.content_length == Some(12) && rout.connection.has_keep_alive());
        let cfg = SecureConfig::new().with_max_content_length(10);
        assert_eq!((parse_response_secure_default(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", &mut resp), parse_request_secure(b"GET /ok HTTP/1.1\r\nHost: a.com\r\nContent-Length: 99\r\n\r\n", &mut req, &cfg), parse_response_secure(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n", &mut resp, &cfg)), (Err(SecureError::UnexpectedBody), Err(SecureError::ContentLengthTooLarge), Err(SecureError::ContentLengthTooLarge)));
    }

    #[test] fn p2_lazy_index_and_get_all_multi_header() {
        let raw = b"GET /items HTTP/1.1\r\nHost: example.com\r\nSet-Cookie: a=1\r\nX-Trace: 42\r\nSet-Cookie: b=2\r\nConnection: keep-alive\r\nSet-Cookie: c=3\r\n\r\n";
        let ((head, consumed), mut hdrs) = (parse_head(raw).unwrap(), [Header::default(); 16]);
        let cookies: Vec<_> = lazy::get_all(raw, &head, b"set-cookie").map(|sp| sp.as_slice(raw)).collect();
        let ((idx, active), bidx) = (lazy::index_headers(raw, &head, &mut hdrs).unwrap(), lazy::build_header_index(raw, &head));
        assert_eq!((consumed, active.len(), &cookies, idx.get(KnownHeader::Host, raw, active), bidx.get(KnownHeader::Host, raw, active)), (raw.len(), 6, &vec![b"a=1".as_slice(), b"b=2", b"c=3"], Some(b"example.com".as_slice()), Some(b"example.com".as_slice())));
        assert_eq!((idx.get_all(KnownHeader::SetCookie, raw, active).collect::<Vec<_>>(), bidx.get_all(KnownHeader::SetCookie, raw, active).collect::<Vec<_>>()), (cookies.clone(), cookies));
    }

    #[test] fn p2_normalize_path_over_512b_and_dirty_prefix() {
        let mut clean_200 = Vec::new(); for i in 0..200 { clean_200.extend_from_slice(format!("/s{i:02}").as_bytes()); }
        let (deep_257, mut out, mut dotdot) = (b"/a".repeat(257), [0u8; 2048], [0u8; 64]);
        assert!(clean_200.len() > 512 && is_clean_path(&clean_200) && deep_257.len() > 512);
        assert_eq!(normalize_path(&clean_200, &mut out), Ok(NormalizedPath::Borrowed(&clean_200)));
        assert_eq!(normalize_path(&deep_257, &mut out), Err(PathNormError::PathTooDeep));
        let mut dirty = clean_200.clone(); dirty.extend_from_slice(b"/hello%20world");
        let res = normalize_path(&dirty, &mut out).unwrap();
        assert!(!res.is_borrowed() && res.as_bytes().ends_with(b"/hello world") && res.as_bytes().len() == clean_200.len() + b"/hello world".len());
        let hidden = b"/assets/.well-known/acme-challenge/token123";
        assert_eq!(normalize_path(b"/a/b/c/../d", &mut dotdot).unwrap().as_bytes(), b"/a/b/d");
        assert_eq!(normalize_path(b"/a/b/../../..", &mut dotdot), Err(PathNormError::PathTraversal));
        assert_eq!(normalize_path(hidden, &mut dotdot), Ok(NormalizedPath::Borrowed(hidden)));
    }

    #[test] fn p2_content_range_format_and_multi_digit_ranges() {
        let (mut buf, cr) = ([0u8; 64], ContentRange::bytes(ResolvedByteRange { start: 0, end: 99 }, Some(1000)));
        assert_eq!(cr.format_into(&mut buf), Some("bytes 0-99/1000"));
        assert_eq!(cr.format_into(&mut buf[..15]), Some("bytes 0-99/1000"));
        assert_eq!(cr.format_into(&mut buf[..14]), None);
        assert_eq!(ContentRange::bytes(ResolvedByteRange { start: 0, end: u64::MAX - 1 }, Some(u64::MAX)).format_into(&mut buf).unwrap(), format!("bytes 0-{}/{}", u64::MAX - 1, u64::MAX));
        assert_eq!(ContentRange::bytes(ResolvedByteRange { start: 10, end: 20 }, None).format_into(&mut buf), Some("bytes 10-20/*"));
        assert_eq!(ContentRange::unsatisfied(9876543210).format_into(&mut buf), Some("bytes */9876543210"));
        use ByteRangeSpec::*;
        for &(inp, exp) in &[
            (b"bytes=10000-19999, 20000-29999".as_slice(), [FromTo(10000, 19999), FromTo(20000, 29999)].as_slice()),
            (b"bytes=1000000-1999999, 2000000-2999999", &[FromTo(1000000, 1999999), FromTo(2000000, 2999999)]),
            (b"bytes=100000-199999, 200000-299999, 300000-399999", &[FromTo(100000, 199999), FromTo(200000, 299999), FromTo(300000, 399999)]),
        ] { let mut specs = [From(0); 8]; let n = parse_byte_ranges_into(inp, &mut specs).unwrap(); assert_eq!(&specs[..n], exp); }
    }

    #[test] fn p2_token_quoted_media_and_cache_control() {
        let cc = parse_cache_control(b"public, max-age=3600, s-maxage=600, stale-while-revalidate=60, stale-if-error=120, must-revalidate, no-transform").unwrap();
        assert!(cc.public() && cc.must_revalidate() && cc.no_transform() && (cc.max_age, cc.s_maxage, cc.stale_while_revalidate, cc.stale_if_error) == (Some(3600), Some(600), Some(60), Some(120)));
        let (mt, mut unesc) = (parse_media_type(br#"multipart/form-data; boundary="----abc\"def;123"; charset=utf-8; ;"#).unwrap(), [0u8; 32]);
        assert_eq!((mt.ty, mt.subtype, mt.charset(), mt.param_unescaped(b"boundary", &mut unesc)), (b"multipart".as_slice(), b"form-data".as_slice(), Some(b"utf-8".as_slice()), Some(b"----abc\"def;123".as_slice())));
    }
}
