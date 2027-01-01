use crate::tiers::{assert_range_simd_vs_scalar, assert_uri_simd_vs_scalar, with_all_tiers};
use marbhttp_header::lazy;
use marbhttp_header::media::Accept;
use marbhttp_header::range::{self, ByteRangeSpec};
use marbhttp_header::span::{self, RequestN, ResponseN, SecureConfig, SecureOutcome, SecureResponseOutcome, SecureResponseStatus, SecureStatus, Span};
use marbhttp_header::uri::{self, HostKind, TargetForm};

#[test]
fn batch_with_offsets_and_secure_batch_apis() {
    let req1 = b"GET /alpha HTTP/1.1\r\nHost: one.example\r\n\r\n";
    let req2 = b"POST /beta/path HTTP/1.1\r\nHost: two.example\r\nContent-Length: 0\r\n\r\n";
    let req3_partial = b"GET /gamma HTTP/1.1\r\nHost: inc";
    let mut rbuf = Vec::new();
    rbuf.extend_from_slice(req1);
    rbuf.extend_from_slice(req2);
    rbuf.extend_from_slice(req3_partial);

    with_all_tiers("batch_with_offsets_and_secure_batch", || {
        let mut reqs = [RequestN::<8>::default(), RequestN::<8>::default(), RequestN::<8>::default()];
        let mut offsets = [usize::MAX; 3];
        let (cnt, consumed) = span::parse_requests_batch_with_offsets(&rbuf, &mut reqs, &mut offsets).expect("batch reqs");
        assert_eq!(cnt, 2);
        assert_eq!(consumed, req1.len() + req2.len());
        assert_eq!(offsets[0], 0);
        assert_eq!(offsets[1], req1.len());
        assert_eq!(reqs[0].path.as_slice(&rbuf[offsets[0]..]), b"/alpha");
        assert_eq!(reqs[1].path.as_slice(&rbuf[offsets[1]..]), b"/beta/path");

        let cfg = SecureConfig::default();
        let mut sreqs = [RequestN::<8>::default(), RequestN::<8>::default(), RequestN::<8>::default()];
        let mut outcomes: [Option<SecureOutcome>; 3] = [None; 3];
        let (scnt, scons) = span::parse_requests_secure_batch(&rbuf, &mut sreqs, &mut outcomes, &cfg).expect("secure batch reqs");
        assert_eq!((scnt, scons), (2, req1.len() + req2.len()));
        assert_eq!(outcomes[1].expect("outcome 1").content_length, Some(0));

        let mut soff = [usize::MAX; 3];
        let (scnt2, scons2) = span::parse_requests_secure_batch_with_offsets(&rbuf, &mut sreqs, &mut outcomes, &mut soff, &cfg).expect("secure batch reqs offsets");
        assert_eq!((scnt2, scons2), (2, req1.len() + req2.len()));
        assert_eq!(&soff[..2], &[0, req1.len()]);
        assert_eq!(sreqs[1].headers[0].value.as_slice(&rbuf[soff[1]..]), b"two.example");

        let resp1 = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
        let resp2 = b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n";
        let resp3_partial = b"HTTP/1.1 200 OK\r\nX-Inc: 1";
        let mut sbuf = Vec::new();
        sbuf.extend_from_slice(resp1);
        sbuf.extend_from_slice(resp2);
        sbuf.extend_from_slice(resp3_partial);

        let mut resps = [ResponseN::<8>::default(), ResponseN::<8>::default(), ResponseN::<8>::default()];
        let mut roff = [usize::MAX; 3];
        let (rcnt, rcons) = span::parse_responses_batch_with_offsets(&sbuf, &mut resps, &mut roff).expect("batch resps");
        assert_eq!((rcnt, rcons), (2, resp1.len() + resp2.len()));
        assert_eq!(&roff[..2], &[0, resp1.len()]);
        assert_eq!(resps[0].code, 200);
        assert_eq!(resps[1].code, 201);

        let mut sresps = [ResponseN::<8>::default(), ResponseN::<8>::default(), ResponseN::<8>::default()];
        let mut routcomes: [Option<SecureResponseOutcome>; 3] = [None; 3];
        let mut sroff = [usize::MAX; 3];
        let (srcnt, srcons) = span::parse_responses_secure_batch(&sbuf, &mut sresps, &mut routcomes, &cfg).expect("secure batch resps");
        assert_eq!((srcnt, srcons), (2, resp1.len() + resp2.len()));
        assert_eq!(routcomes[0].expect("resp outcome 0").content_length, Some(5));
        assert!(routcomes[1].expect("resp outcome 1").is_chunked);

        let (srcnt2, srcons2) = span::parse_responses_secure_batch_with_offsets(&sbuf, &mut sresps, &mut routcomes, &mut sroff, &cfg).expect("secure batch resps offsets");
        assert_eq!((srcnt2, srcons2), (2, resp1.len() + resp2.len()));
        assert_eq!(&sroff[..2], &[0, resp1.len()]);

        // Lazy batch with offsets including 41-byte short messages.
        let short41 = b"GET /a HTTP/1.1\r\nHost: x.co\r\nA: 12345\r\n\r\n";
        assert_eq!(short41.len(), 41);
        let short42 = b"GET /a HTTP/1.1\r\nHost: x.co\r\nA: 123456\r\n\r\n";
        assert_eq!(short42.len(), 42);
        let mut lbuf = Vec::new();
        lbuf.extend_from_slice(short41);
        lbuf.extend_from_slice(short42);
        lbuf.extend_from_slice(req2);
        let mut heads = [lazy::LazyHead::default(); 4];
        let mut loff = [usize::MAX; 4];
        let (lcnt, lcons) = lazy::parse_heads_batch_with_offsets(&lbuf, &mut heads, &mut loff).expect("lazy batch offsets");
        assert_eq!(lcnt, 3);
        assert_eq!(lcons, lbuf.len());
        assert_eq!(&loff[..3], &[0, short41.len(), short41.len() + short42.len()]);
        assert_eq!(lazy::get_header(&lbuf[loff[0]..], &heads[0], b"Host").map(|s| s.as_slice(&lbuf[loff[0]..])), Some(&b"x.co"[..]));
        assert_eq!(lazy::get_header(&lbuf[loff[2]..], &heads[2], b"Content-Length").map(|s| s.as_slice(&lbuf[loff[2]..])), Some(&b"0"[..]));
        (cnt, consumed, scnt, scons, rcnt, rcons, srcnt, srcons, lcnt, lcons)
    });
}

#[test]
fn secure_long_header_names_numeric_host_and_tiny_response() {
    let cfg = SecureConfig::default();

    // 16..=31B header names (Transfer-Encoding, X-Custom-Long-Header-Name) + numeric Host with port.
    let req_te = b"POST /upload/stream HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: chunked\r\n\r\n";
    let mut out = RequestN::<8>::default();
    match span::parse_request_secure(req_te, &mut out, &cfg).expect("secure te req") {
        SecureStatus::Complete(o) => {
            assert_eq!(o.consumed, req_te.len());
            assert!(o.is_chunked);
            assert_eq!(o.host.map(|s| s.as_slice(req_te)), Some(&b"127.0.0.1:8080"[..]));
        }
        SecureStatus::Partial => panic!("expected complete"),
    }

    let req_3hdr = b"GET /api/v1/items HTTP/1.1\r\nHost: 10.0.0.1:9000\r\nX-Custom-Long-Header-Name: abc\r\nConnection: keep-alive\r\n\r\n";
    let mut out3 = RequestN::<8>::default();
    match span::parse_request_secure(req_3hdr, &mut out3, &cfg).expect("secure 3hdr") {
        SecureStatus::Complete(o) => {
            assert_eq!(o.consumed, req_3hdr.len());
            assert_eq!(o.header_count, 3);
            assert_eq!(o.host.map(|s| s.as_slice(req_3hdr)), Some(&b"10.0.0.1:9000"[..]));
        }
        SecureStatus::Partial => panic!("expected complete"),
    }

    // Tiny 1-header secure responses (<= 64B) without Connection header.
    let resp_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n";
    let mut rout = ResponseN::<8>::default();
    match span::parse_response_secure(resp_cl, &mut rout, &cfg).expect("tiny cl resp") {
        SecureResponseStatus::Complete(o) => {
            assert_eq!(o.consumed, resp_cl.len());
            assert_eq!(o.content_length, Some(42));
            assert!(!o.is_chunked);
        }
        SecureResponseStatus::Partial => panic!("expected complete"),
    }

    let resp_te = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    match span::parse_response_secure(resp_te, &mut rout, &cfg).expect("tiny te resp") {
        SecureResponseStatus::Complete(o) => {
            assert_eq!(o.consumed, resp_te.len());
            assert_eq!(o.content_length, None);
            assert!(o.is_chunked);
        }
        SecureResponseStatus::Partial => panic!("expected complete"),
    }
}

#[test]
fn uri_ipv4_long_host_full_ipv6_range_ows_and_media_64_fast_paths() {
    let u_v4 = b"http://192.168.1.42:8080/v1/items?page=2";
    let u_long = b"https://alpha-service.region-us-east-1.internal.example.com/healthz?ok=1";
    let u_v6 = b"http://[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:8443/api/v2";
    for raw in [u_v4.as_slice(), u_long.as_slice(), u_v6.as_slice()] {
        let _ = assert_uri_simd_vs_scalar("uri_abs_simd_vs_scalar", raw, Span { off: 0, len: raw.len() as u32 }, false);
    }
    let _ = assert_range_simd_vs_scalar("range_ows_simd_vs_scalar", b"bytes= 0-100 ,  200-300 , -50 ", 8);
    with_all_tiers("uri_ipv4_long_host_full_ipv6_range_ows", || {
        // Absolute HTTP URI with IPv4 + port + path + query.
        let p_v4 = uri::parse_target_bytes(u_v4).expect("ipv4 uri");
        assert_eq!(p_v4.form, TargetForm::Absolute);
        let auth_v4 = p_v4.authority.expect("v4 auth");
        assert_eq!(auth_v4.kind, HostKind::Ipv4);
        assert_eq!(auth_v4.host.as_slice(u_v4), b"192.168.1.42");
        assert_eq!(auth_v4.port, Some(8080));

        // Long multi-label DNS host (> 32B).
        let p_long = uri::parse_target_bytes(u_long).expect("long host uri");
        let auth_long = p_long.authority.expect("long auth");
        assert_eq!(auth_long.kind, HostKind::RegName);
        assert_eq!(auth_long.host.as_slice(u_long), b"alpha-service.region-us-east-1.internal.example.com");

        // Full 39-char IPv6 literal with port.
        let p_v6 = uri::parse_target_bytes(u_v6).expect("full ipv6 uri");
        let auth_v6 = p_v6.authority.expect("v6 auth");
        assert_eq!(auth_v6.kind, HostKind::Ipv6);
        assert_eq!(auth_v6.host.as_slice(u_v6), b"[2001:0db8:85a3:0000:0000:8a2e:0370:7334]");
        assert_eq!(auth_v6.port, Some(8443));

        // Range header with extra OWS around commas and bounds.
        let mut specs = [ByteRangeSpec::From(0); 8];
        let n = range::parse_byte_ranges_into(b"bytes= 0-100 ,  200-300 , -50 ", &mut specs).expect("range ows");
        assert_eq!(&specs[..n], &[ByteRangeSpec::FromTo(0, 100), ByteRangeSpec::FromTo(200, 300), ByteRangeSpec::Suffix(50)]);
        (p_v4, p_long, p_v6, n)
    });

    // Accept::negotiate with 48 offered types (hits 64-slot stack fast path).
    let offered_storage: Vec<String> = (0..48).map(|i| format!("application/vnd.test-{i}+json")).collect();
    let offered: Vec<&[u8]> = offered_storage.iter().map(|s| s.as_bytes()).collect();
    let acc = Accept::parse(b"text/html;q=0.5, application/vnd.test-41+json;q=0.9, */*;q=0.1").expect("accept");
    assert_eq!(acc.negotiate(&offered), Some(b"application/vnd.test-41+json".as_slice()));
}

#[cfg(feature = "alloc")]
#[test]
fn cache_policy_single_pass_multi_vary() {
    use marbhttp_header::cache::{CachePolicy, CacheRequest, CacheResponse};

    let req = CacheRequest::new(b"GET", b"/v1/data", &[(b"Accept-Encoding", b"gzip"), (b"X-Other", b"1"), (b"Accept-Language", b"en-US"), (b"Accept-Encoding", b"br"), (b"Accept-Language", b"fr-FR")]);
    let resp = CacheResponse::new(200, &[(b"Cache-Control", b"public, max-age=60"), (b"Vary", b"Accept-Encoding, Accept-Language")]);
    let policy = CachePolicy::new(&req, &resp, 1_000);
    assert!(policy.is_storable());

    let same = CacheRequest::new(b"GET", b"/v1/data", &[(b"Accept-Encoding", b"gzip, br"), (b"Accept-Language", b"en-US, fr-FR")]);
    assert!(policy.matches_request(&same));

    let diff = CacheRequest::new(b"GET", b"/v1/data", &[(b"Accept-Encoding", b"gzip"), (b"Accept-Language", b"en-US, fr-FR")]);
    assert!(!policy.matches_request(&diff));
}
