use marbhttp_header::lazy::{self, LazyHead};
use marbhttp_header::media::Accept;
use marbhttp_header::span::{self, Error as SpanError, ParseError, Request, Response, SecureConfig, SecureError, SecureResponseStatus, SecureStatus};
use marbhttp_header::uri::{self, HostKind, TargetForm};

use crate::tiers::with_all_tiers;

#[test]
fn wave111_header_names_16_to_32_boundaries_and_bailouts() {
    for name_len in [15usize, 16, 17, 24, 30, 31, 32, 33, 48] {
        let name = format!("X-{}", "a".repeat(name_len - 2));
        assert_eq!(name.len(), name_len);
        let req2 = format!("GET /b HTTP/1.1\r\nHost: a.co\r\n{name}: v1\r\n\r\n").into_bytes();
        let req3 = format!("GET /b HTTP/1.1\r\nHost: a.co\r\n{name}: v1\r\nAccept: */*\r\n\r\n").into_bytes();
        let req_wide = format!("GET /wide HTTP/1.1\r\nHost: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\n{name}: val-tail\r\nConnection: keep-alive\r\n\r\n").into_bytes();

        with_all_tiers(&format!("hdr_name_len_{name_len}"), || {
            for (raw, expected_count) in [(&req2, 2usize), (&req3, 3usize), (&req_wide, 4usize)] {
                let mut r_plain = Request::default();
                assert_eq!(span::parse_request(raw, &mut r_plain), Ok(raw.len()));
                assert_eq!(r_plain.count, expected_count);
                assert!(r_plain.get_header(raw, name.as_bytes()).is_some());

                let mut r_sec = Request::default();
                let s = span::parse_request_secure_default(raw, &mut r_sec).expect("secure ok");
                let SecureStatus::Complete(out) = s else { panic!("expected complete") };
                assert_eq!((out.consumed, r_sec.count), (raw.len(), expected_count));
                assert_eq!(r_sec.get_header(raw, name.as_bytes()), r_plain.get_header(raw, name.as_bytes()));
            }
            name_len
        });
    }

    // Invalid byte in a 20B header name must be rejected on both plain and secure paths.
    let bad_name_req = b"GET /b HTTP/1.1\r\nHost: a.co\r\nX-Header-Bad Name20: v\r\n\r\n";
    with_all_tiers("hdr_name_20_invalid_space", || {
        assert_eq!(span::parse_request(bad_name_req, &mut Request::default()), Err(SpanError::Invalid));
        assert_eq!(span::parse_request_secure_default(bad_name_req, &mut Request::default()), Err(SecureError::Parse(ParseError::Invalid)));
    });
}

#[test]
fn wave111_numeric_host_port_on_short_and_med_secure_paths() {
    let valid: &[(&[u8], usize)] = &[
        (b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n", 1),
        (b"GET /a HTTP/1.1\r\nHost: 10.0.0.1:443\r\nAccept: */*\r\n\r\n", 2),
        (b"GET /a HTTP/1.1\r\nHost: example.com:65535\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n", 3),
        (b"GET /a HTTP/1.1\r\nHost: example.com:0\r\nAccept: */*\r\n\r\n", 2),
        (b"GET /a HTTP/1.1\r\nHost: example.com:\r\nAccept: */*\r\nConnection: close\r\n\r\n", 3),
    ];
    let invalid: &[(&[u8], SecureError)] = &[
        (b"GET / HTTP/1.1\r\nHost: 127.0.0.1:65536\r\n\r\n", SecureError::MalformedHost),
        (b"GET /a HTTP/1.1\r\nHost: example.com:abc\r\nAccept: */*\r\n\r\n", SecureError::MalformedHost),
        (b"GET /a HTTP/1.1\r\nHost: example.com:80:80\r\nAccept: */*\r\nConnection: close\r\n\r\n", SecureError::MalformedHost),
        (b"GET /a HTTP/1.1\r\nHost: 999.0.0.1:80\r\nAccept: */*\r\n\r\n", SecureError::MalformedHost),
    ];
    with_all_tiers("numeric_host_port_short_med", || {
        for &(raw, expected_cnt) in valid {
            let mut req = Request::default();
            let SecureStatus::Complete(out) = span::parse_request_secure_default(raw, &mut req).expect("valid host:port") else { panic!("expected complete") };
            assert_eq!((out.consumed, req.count), (raw.len(), expected_cnt));
        }
        for &(raw, expected_err) in invalid {
            let mut req = Request::default();
            assert_eq!(span::parse_request_secure_default(raw, &mut req), Err(expected_err));
        }
    });
}

#[test]
fn wave111_tiny_1hdr_secure_responses_32_to_76_and_bailouts() {
    let valid: &[(&[u8], u16, Option<u64>, bool)] = &[
        (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", 200, Some(5), false),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 1234567890\r\n\r\n", 200, Some(1234567890), false),
        (b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", 200, None, true),
        (b"HTTP/1.1 204 No Content\r\nX-Req-Id: abcdef0123456789\r\n\r\n", 204, None, false),
        (b"HTTP/1.1 200 OK\r\nX-Long-Header-Name-Exactly-31BB: ok\r\n\r\n", 200, None, false),
        (b"HTTP/1.1 200 OK\r\nX-Long-Header-Name-Over-32-Bytes-Bail: ok\r\n\r\n", 200, None, false),
    ];
    let invalid: &[(&[u8], SecureError)] = &[
        (b"HTTP/1.1 20a OK\r\nContent-Length: 0\r\n\r\n", SecureError::Parse(ParseError::Invalid)),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 12x\r\n\r\n", SecureError::MalformedContentLength),
        (b"HTTP/1.1 200 OK\r\nX-Ctl: bad\x01val\r\n\r\n", SecureError::Parse(ParseError::Invalid)),
    ];
    with_all_tiers("tiny_1hdr_secure_responses", || {
        for &(raw, code, cl, close) in valid {
            assert!((32..=76).contains(&raw.len()), "len={}", raw.len());
            let mut resp = Response::default();
            let SecureResponseStatus::Complete(out) = span::parse_response_secure_default(raw, &mut resp).expect("valid resp") else { panic!("expected complete") };
            assert_eq!((out.consumed, resp.code, out.content_length, out.connection.has_close()), (raw.len(), code, cl, close));
        }
        for &(raw, expected_err) in invalid {
            let mut resp = Response::default();
            assert_eq!(span::parse_response_secure_default(raw, &mut resp), Err(expected_err));
        }
    });
}

#[test]
fn wave112_pipelined_batch_with_offsets_plain_and_secure() {
    let req0 = b"GET /a HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let req1 = b"POST /b HTTP/1.1\r\nHost: b.test\r\nContent-Length: 7\r\nConnection: keep-alive\r\n\r\n";
    let req_part = b"GET /partial HTTP/1.1\r\nHost: p.test\r\n";
    let mut req_wire = Vec::new();
    req_wire.extend_from_slice(req0);
    req_wire.extend_from_slice(req1);
    req_wire.extend_from_slice(req_part);

    let resp0 = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let resp1 = b"HTTP/1.1 204 No Content\r\nX-Id: 42\r\n\r\n";
    let resp_part = b"HTTP/1.1 200 OK\r\nServer: partial";
    let mut resp_wire = Vec::new();
    resp_wire.extend_from_slice(resp0);
    resp_wire.extend_from_slice(resp1);
    resp_wire.extend_from_slice(resp_part);

    let cfg = SecureConfig::default();
    with_all_tiers("pipelined_batch_with_offsets", || {
        let mut reqs = [Request::default(), Request::default(), Request::default()];
        let mut roffs = [0usize; 3];
        let (rn, rc) = span::parse_requests_batch_with_offsets(&req_wire, &mut reqs, &mut roffs).expect("plain req batch");
        assert_eq!((rn, rc, roffs[0], roffs[1]), (2, req0.len() + req1.len(), 0, req0.len()));

        let mut sreqs = [Request::default(), Request::default(), Request::default()];
        let mut souts = [None; 3];
        let mut soffs = [0usize; 3];
        let (sn, sc) = span::parse_requests_secure_batch(&req_wire, &mut sreqs, &mut souts, &cfg).expect("sec req batch");
        assert_eq!((sn, sc, souts[1].expect("out1").content_length), (2, req0.len() + req1.len(), Some(7)));
        let (sn2, sc2) = span::parse_requests_secure_batch_with_offsets(&req_wire, &mut sreqs, &mut souts, &mut soffs, &cfg).expect("sec req offsets");
        assert_eq!((sn2, sc2, soffs[0], soffs[1]), (2, req0.len() + req1.len(), 0, req0.len()));

        let mut resps = [Response::default(), Response::default(), Response::default()];
        let mut p_offs = [0usize; 3];
        let (pn, pc) = span::parse_responses_batch_with_offsets(&resp_wire, &mut resps, &mut p_offs).expect("plain resp batch");
        assert_eq!((pn, pc, p_offs[0], p_offs[1], resps[1].code), (2, resp0.len() + resp1.len(), 0, resp0.len(), 204));

        let mut sresps = [Response::default(), Response::default(), Response::default()];
        let mut spouts = [None; 3];
        let mut spoffs = [0usize; 3];
        let (spn, spc) = span::parse_responses_secure_batch(&resp_wire, &mut sresps, &mut spouts, &cfg).expect("sec resp batch");
        assert_eq!((spn, spc, spouts[0].expect("pout0").content_length), (2, resp0.len() + resp1.len(), Some(0)));
        let (spn2, spc2) = span::parse_responses_secure_batch_with_offsets(&resp_wire, &mut sresps, &mut spouts, &mut spoffs, &cfg).expect("sec resp offsets");
        assert_eq!((spn2, spc2, spoffs[0], spoffs[1]), (2, resp0.len() + resp1.len(), 0, resp0.len()));
    });
}

#[test]
fn wave112_lazy_batch_41b_boundary_and_offsets() {
    let f_under36 = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"; // 27B
    let f_36 = b"GET /123456 HTTP/1.1\r\nHost: a.co\r\n\r\n"; // 36B
    let f_41 = b"GET /12345678901 HTTP/1.1\r\nHost: a.co\r\n\r\n"; // 41B
    let f_over64 = b"GET /api/v1/items?limit=100 HTTP/1.1\r\nHost: api.example.com\r\nAccept: application/json\r\n\r\n";
    let f_partial = b"GET /inc HTTP/1.1\r\nHost: a.co\r\n";
    assert_eq!((f_under36.len(), f_36.len(), f_41.len()), (27, 36, 41));
    assert!(f_over64.len() > 64);

    let mut wire = Vec::new();
    let expected_offs = [0, f_under36.len(), f_under36.len() + f_36.len(), f_under36.len() + f_36.len() + f_41.len()];
    wire.extend_from_slice(f_under36);
    wire.extend_from_slice(f_36);
    wire.extend_from_slice(f_41);
    wire.extend_from_slice(f_over64);
    let complete_len = wire.len();
    wire.extend_from_slice(f_partial);

    with_all_tiers("lazy_batch_41b_boundary", || {
        let mut heads = [LazyHead::default(); 6];
        let mut offs = [0usize; 6];
        let (n, consumed) = lazy::parse_heads_batch(&wire, &mut heads).expect("lazy batch ok");
        assert_eq!((n, consumed), (4, complete_len));
        let (n2, consumed2) = lazy::parse_heads_batch_with_offsets(&wire, &mut heads, &mut offs).expect("lazy batch offsets ok");
        assert_eq!((n2, consumed2, &offs[..4]), (4, complete_len, &expected_offs[..]));
    });
}

#[test]
fn wave113_accept_negotiate_64_slot_and_overflow_fallback() {
    let offered64: Vec<String> = (0..64).map(|i| format!("application/vnd.t{i:02}+json; v=\"{i}\"")).collect();
    let refs64: Vec<&[u8]> = offered64.iter().map(|s| s.as_bytes()).collect();
    let acc64 = Accept::parse(b"application/vnd.t00+json;v=\"0\";q=0.5, application/vnd.t63+json;v=\"63\";q=0.9").expect("accept 64");
    assert_eq!(acc64.negotiate(&refs64), Some(refs64[63]));

    let offered72: Vec<String> = (0..72).map(|i| format!("application/vnd.t{i:02}+json; p=\"a\\\"{i}\"")).collect();
    let refs72: Vec<&[u8]> = offered72.iter().map(|s| s.as_bytes()).collect();
    let acc72 = Accept::parse(b"application/vnd.t70+json;p=\"a\\\"70\";q=0.7, application/vnd.t71+json;p=\"a\\\"71\";q=0.8").expect("accept 72");
    assert_eq!(acc72.negotiate(&refs72), Some(refs72[71]));
}

#[test]
fn wave113_uri_abs_http_ipv4_ipv6_and_long_host_boundaries() {
    let valid: &[(&[u8], HostKind, Option<u16>)] = &[
        (b"http://192.168.1.1:8080/api/v1?x=1", HostKind::Ipv4, Some(8080)),
        (b"http://255.255.255.255/b?k=v", HostKind::Ipv4, None),
        (b"http://[::1]:8080/v1", HostKind::Ipv6, Some(8080)),
        (b"https://[2001:db8:85a3:0000:0000:8a2e:0370:7334]:443/long/path?k=v", HostKind::Ipv6, Some(443)),
        (b"https://very-long-subdomain-exceeding-32-bytes.example.com:8443/ok", HostKind::RegName, Some(8443)),
    ];
    let invalid: &[&[u8]] = &[b"http://[2001::db8::1]/bad", b"http://[12345::1]/bad", b"http://[::1]:65536/bad", b"http://999.1.1.1:80/bad"];
    with_all_tiers("uri_abs_http_ipv4_ipv6_long", || {
        for &(raw, kind, port) in valid {
            let p = uri::parse_target_bytes(raw).expect("valid abs uri");
            assert_eq!(p.form(), TargetForm::Absolute);
            let auth = p.authority().expect("authority");
            assert_eq!((auth.kind(), auth.port()), (kind, port));
        }
        for &raw in invalid {
            assert_eq!(uri::parse_target_bytes(raw), Err(SecureError::MalformedRequestTarget));
        }
    });
}
