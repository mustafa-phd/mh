use crate::tiers::{assert_range_simd_vs_scalar, assert_req_simd_vs_scalar, assert_resp_simd_vs_scalar, assert_uri_simd_vs_scalar, with_all_tiers};
use marbhttp_header::lazy::{self, LazyHead};
use marbhttp_header::range::{parse_byte_ranges_into, ByteRangeSpec, RangeError};
use marbhttp_header::span::{self, Error as SpanError, Request, Response, SecureConfig, SecureError, SecureResponseStatus, SecureStatus, Span};
use marbhttp_header::uri::{self, HostKind, TargetForm};

#[test]
fn pipelined_requests_batch_complete_partial_capacity_and_error() {
    let r0 = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let r1 = b"GET /small HTTP/1.0\r\nHost: example.com\r\nCookie: session=60; user_id=1\r\n\r\n";
    let r2 = b"POST /items HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 42\r\nConnection: keep-alive\r\n\r\n";
    let mut wire = Vec::new();
    wire.extend_from_slice(r0);
    wire.extend_from_slice(r1);
    wire.extend_from_slice(r2);

    let mut with_bad = r0.to_vec();
    with_bad.extend_from_slice(b"BAD\x00 / HTTP/1.1\r\nHost: x\r\n\r\n");

    for raw in [r0.as_slice(), r1.as_slice(), r2.as_slice(), &with_bad] {
        let _ = assert_req_simd_vs_scalar::<64>("batch_req_item", raw);
    }
    with_all_tiers("pipelined_requests_batch", || {
        let mut out = [Request::default(), Request::default(), Request::default(), Request::default()];
        let (n, consumed) = span::parse_requests_batch(&wire, &mut out).expect("batch parse ok");
        assert_eq!(n, 3);
        assert_eq!(consumed, wire.len());
        assert_eq!(out[0].method.as_slice(&wire[..r0.len()]), b"GET");
        assert_eq!(out[0].count, 1);
        assert_eq!(out[1].path.as_slice(&wire[r0.len()..r0.len() + r1.len()]), b"/small");
        assert_eq!(out[1].count, 2);
        assert_eq!(out[2].method.as_slice(&wire[r0.len() + r1.len()..]), b"POST");
        assert_eq!(out[2].count, 3);

        let mut small_out = [Request::default(), Request::default()];
        let (n2, c2) = span::parse_requests_batch(&wire, &mut small_out).expect("cap batch ok");
        assert_eq!(n2, 2);
        assert_eq!(c2, r0.len() + r1.len());

        let (n0, c0) = span::parse_requests_batch(&wire, &mut [] as &mut [Request]).expect("empty out ok");
        assert_eq!((n0, c0), (0, 0));

        let mut with_partial = wire.clone();
        with_partial.extend_from_slice(b"GET /partial HTTP/1.1\r\nHost: p.test\r\n");
        let (np, cp) = span::parse_requests_batch(&with_partial, &mut out).expect("partial tail ok");
        assert_eq!(np, 3);
        assert_eq!(cp, wire.len());

        let mut single = Request::default();
        let c_single = span::parse_request(&wire, &mut single).expect("single pipelined ok");
        assert_eq!(c_single, r0.len());
        assert_eq!(single.count, 1);

        assert_eq!(span::parse_requests_batch(&with_bad, &mut out), Err(SpanError::Invalid));
        (n, consumed, np, cp)
    });
}

#[test]
fn pipelined_responses_batch_complete_partial_and_error() {
    let p0 = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let p1 = b"HTTP/1.1 204 No Content\r\nStrict-Transport-Security: max-age=63072000\r\nX-Content-Type-Options: nosniff\r\n\r\n";
    let mut wire = Vec::new();
    wire.extend_from_slice(p0);
    wire.extend_from_slice(p1);
    wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nDate: Wed");

    let mut bad = p0.to_vec();
    bad.extend_from_slice(b"HTXP/1.1 200 OK\r\n\r\n");
    for raw in [p0.as_slice(), p1.as_slice(), &bad] {
        let _ = assert_resp_simd_vs_scalar::<64>("batch_resp_item", raw);
    }
    with_all_tiers("pipelined_responses_batch", || {
        let mut out = [Response::default(), Response::default(), Response::default()];
        let (n, consumed) = span::parse_responses_batch(&wire, &mut out).expect("resp batch ok");
        assert_eq!(n, 2);
        assert_eq!(consumed, p0.len() + p1.len());
        assert_eq!(out[0].code, 200);
        assert_eq!(out[0].count, 1);
        assert_eq!(out[1].code, 204);
        assert_eq!(out[1].count, 2);

        let mut single = Response::default();
        assert_eq!(span::parse_response(&wire, &mut single).expect("single resp ok"), p0.len());
        assert_eq!(single.code, 200);

        assert_eq!(span::parse_responses_batch(&bad, &mut out), Err(SpanError::Invalid));
        (n, consumed, out[0].code, out[1].code)
    });
}

#[test]
fn pipelined_lazy_heads_batch_complete_partial_and_lookup() {
    let r0 = b"GET /one HTTP/1.1\r\nHost: one.example\r\n\r\n";
    let r1 = b"POST /two HTTP/1.1\r\nHost: two.example\r\nX-Custom-Long-Header: val-two\r\n\r\n";
    let mut wire = Vec::new();
    wire.extend_from_slice(r0);
    wire.extend_from_slice(r1);
    wire.extend_from_slice(b"GET /three HTTP/1.1\r\nHost: inc");

    for raw in [r0.as_slice(), r1.as_slice()] {
        let _ = assert_req_simd_vs_scalar::<64>("lazy_batch_item", raw);
    }
    with_all_tiers("pipelined_lazy_heads_batch", || {
        let mut out = [LazyHead::default(); 4];
        let (n, consumed) = lazy::parse_heads_batch(&wire, &mut out).expect("lazy batch ok");
        assert_eq!(n, 2);
        assert_eq!(consumed, r0.len() + r1.len());

        let s0 = &wire[..r0.len()];
        let s1 = &wire[r0.len()..r0.len() + r1.len()];
        assert_eq!(out[0].path.as_slice(s0), b"/one");
        assert_eq!(lazy::get_header(s0, &out[0], b"host").map(|sp| sp.as_slice(s0)), Some(&b"one.example"[..]));
        assert_eq!(out[1].path.as_slice(s1), b"/two");
        assert_eq!(lazy::get_header(s1, &out[1], b"x-custom-long-header").map(|sp| sp.as_slice(s1)), Some(&b"val-two"[..]));

        assert_eq!(lazy::parse_heads_batch(&wire, &mut []).expect("empty lazy batch ok"), (0, 0));
        (n, consumed)
    });
}

#[test]
fn long_header_names_over_16_bytes_main_and_tail_secure_parity() {
    let resp = b"HTTP/1.1 200 OK\r\n\
Date: Wed, 21 Oct 2015 07:28:00 GMT\r\n\
Content-Type: application/json; charset=utf-8\r\n\
Transfer-Encoding: chunked\r\n\
Connection: keep-alive\r\n\
Strict-Transport-Security: max-age=63072000; includeSubDomains; preload\r\n\
X-Content-Type-Options: nosniff\r\n\
Content-Security-Policy: default-src 'self'\r\n\r\n";

    let mut r_norm = Response::default();
    let n_norm = span::parse_response(resp, &mut r_norm).expect("normal resp ok");
    assert_eq!(n_norm, resp.len());
    assert_eq!(r_norm.count, 7);
    assert_eq!(r_norm.headers[2].name.as_slice(resp), b"Transfer-Encoding");
    assert_eq!(r_norm.headers[4].name.as_slice(resp), b"Strict-Transport-Security");
    assert_eq!(r_norm.headers[5].name.as_slice(resp), b"X-Content-Type-Options");
    assert_eq!(r_norm.headers[6].name.as_slice(resp), b"Content-Security-Policy");

    let mut r_sec = Response::default();
    let cfg = SecureConfig::default();
    let st = span::parse_response_secure(resp, &mut r_sec, &cfg).expect("secure resp ok");
    match st {
        SecureResponseStatus::Complete(out) => {
            assert_eq!(out.consumed, resp.len());
            assert_eq!(r_sec.count, r_norm.count);
            for i in 0..r_norm.count {
                assert_eq!(r_sec.headers[i].name.as_slice(resp), r_norm.headers[i].name.as_slice(resp));
                assert_eq!(r_sec.headers[i].value.as_slice(resp), r_norm.headers[i].value.as_slice(resp));
            }
        }
        SecureResponseStatus::Partial => panic!("expected complete secure response"),
    }
}

#[test]
fn secure_three_header_post_fast_path_and_rejections() {
    let cfg = SecureConfig::default();
    let valid_cases: &[(&[u8], u64, bool)] = &[
        (b"POST /submit HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 128\r\nConnection: keep-alive\r\n\r\n", 128, false),
        (b"POST /submit HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", 0, true),
        (b"POST /submit HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 99999\r\nContent-Type: application/json\r\n\r\n", 99999, false),
    ];
    for &(raw, expected_cl, expected_close) in valid_cases {
        let mut req = Request::default();
        let st = span::parse_request_secure(raw, &mut req, &cfg).expect("valid 3-hdr POST");
        match st {
            SecureStatus::Complete(out) => {
                assert_eq!(out.consumed, raw.len());
                assert_eq!(req.count, 3);
                assert_eq!(out.content_length, Some(expected_cl));
                assert_eq!(out.connection.has_close(), expected_close);
            }
            SecureStatus::Partial => panic!("expected complete"),
        }
    }

    let invalid_cases: &[(&[u8], SecureError)] = &[
        (b"POST /submit HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 10\r\nContent-Length: 20\r\n\r\n", SecureError::DuplicateContentLength),
        (b"POST /submit HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 12x\r\nConnection: keep-alive\r\n\r\n", SecureError::MalformedContentLength),
        (b"POST /submit HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 9999999999999999999999\r\nConnection: keep-alive\r\n\r\n", SecureError::MalformedContentLength),
    ];
    for &(raw, expected_err) in invalid_cases {
        let mut req = Request::default();
        assert_eq!(span::parse_request_secure(raw, &mut req, &cfg), Err(expected_err), "expected {expected_err:?} for {:?}", core::str::from_utf8(raw));
    }
}

#[test]
fn byte_range_short_mid_and_wide_boundaries() {
    let _ = assert_range_simd_vs_scalar("range_short_1", b"bytes=0-9", 8);
    let _ = assert_range_simd_vs_scalar("range_mid_26", b"bytes=0-499, 500-999, -500", 8);
    let _ = assert_range_simd_vs_scalar("range_mid_34", b"bytes=0-99, 200-299, 400-499, 600-", 8);
    let _ = assert_range_simd_vs_scalar("range_wide", b"bytes=0-99, 200-299, 400-499, 600-699, -9999", 8);
    let _ = assert_range_simd_vs_scalar("range_inv_bounds", b"bytes=10-5", 8);
    with_all_tiers("byte_range_short_mid_wide", || {
        let mut out = [ByteRangeSpec::Suffix(0); 8];

        let n1 = parse_byte_ranges_into(b"bytes=0-9", &mut out).expect("short range");
        assert_eq!(&out[..n1], &[ByteRangeSpec::FromTo(0, 9)]);

        let n2 = parse_byte_ranges_into(b"bytes=-500", &mut out).expect("short suffix");
        assert_eq!(&out[..n2], &[ByteRangeSpec::Suffix(500)]);

        let n3 = parse_byte_ranges_into(b"bytes=1234-", &mut out).expect("4-digit open");
        assert_eq!(&out[..n3], &[ByteRangeSpec::From(1234)]);

        let n4 = parse_byte_ranges_into(b"bytes=0-499, 500-999, -500", &mut out).expect("26B multi-range");
        assert_eq!(&out[..n4], &[ByteRangeSpec::FromTo(0, 499), ByteRangeSpec::FromTo(500, 999), ByteRangeSpec::Suffix(500)]);

        let n5 = parse_byte_ranges_into(b"bytes=0-99, 200-299, 400-499, 600-", &mut out).expect("34B multi-range");
        assert_eq!(&out[..n5], &[ByteRangeSpec::FromTo(0, 99), ByteRangeSpec::FromTo(200, 299), ByteRangeSpec::FromTo(400, 499), ByteRangeSpec::From(600)]);

        let n6 = parse_byte_ranges_into(b"bytes=0-99, 200-299, 400-499, 600-699, -9999", &mut out).expect(">38B multi-range");
        assert_eq!(n6, 5);
        assert_eq!(out[4], ByteRangeSpec::Suffix(9999));

        let n0 = parse_byte_ranges_into(b"bytes=-0", &mut out).expect("suffix 0 syntactically valid");
        assert_eq!(&out[..n0], &[ByteRangeSpec::Suffix(0)]);
        assert_eq!(parse_byte_ranges_into(b"bytes=-", &mut out), Err(RangeError::InvalidSyntax));
        assert_eq!(parse_byte_ranges_into(b"bytes=10-5", &mut out), Err(RangeError::InvalidBounds));
        (n1, n2, n3, n4, n5, n6, n0)
    });
}

#[test]
fn uri_origin_and_abs_http_boundaries_and_ports() {
    let origin31 = b"/api/v1/users/42?expand=profile";
    let origin_pct = b"/api/v1/items/%2Ffoo%20bar?q=1%2B2";
    let abs_short = b"http://a.io:80/x";
    let abs45 = b"http://api.example.com:8080/v1/items?page=2";
    let abs_max_port = b"https://example.com:65535/ok";
    let abs_bad_port = b"https://example.com:65536/bad";
    for raw in [origin31.as_slice(), origin_pct.as_slice(), abs_short.as_slice(), abs45.as_slice(), abs_max_port.as_slice(), abs_bad_port.as_slice()] {
        let _ = assert_uri_simd_vs_scalar("uri_boundaries", raw, Span { off: 0, len: raw.len() as u32 }, false);
    }
    with_all_tiers("uri_origin_and_abs_http_boundaries", || {
        let p = uri::parse_target(origin31, Span { off: 0, len: origin31.len() as u32 }).expect("origin 31B");
        assert_eq!(p.form, TargetForm::Origin);
        let pq = p.path_and_query.expect("pq");
        assert_eq!(pq.path.as_slice(origin31), b"/api/v1/users/42");
        assert_eq!(pq.query.expect("query").as_slice(origin31), b"expand=profile");

        let pp = uri::parse_target(origin_pct, Span { off: 0, len: origin_pct.len() as u32 }).expect("origin pct >32B");
        assert_eq!(pp.form, TargetForm::Origin);
        assert_eq!(pp.path_and_query.expect("pq").query.expect("q").as_slice(origin_pct), b"q=1%2B2");

        let ps = uri::parse_target(abs_short, Span { off: 0, len: abs_short.len() as u32 }).expect("short abs");
        assert_eq!(ps.form, TargetForm::Absolute);
        assert_eq!(ps.authority.expect("auth").port, Some(80));

        let pa = uri::parse_target(abs45, Span { off: 0, len: abs45.len() as u32 }).expect("abs 45B");
        assert_eq!(pa.form, TargetForm::Absolute);
        let auth = pa.authority.expect("auth");
        assert_eq!(auth.host.as_slice(abs45), b"api.example.com");
        assert_eq!(auth.port, Some(8080));
        assert_eq!(auth.kind, HostKind::RegName);

        let pm = uri::parse_target(abs_max_port, Span { off: 0, len: abs_max_port.len() as u32 }).expect("max port");
        assert_eq!(pm.authority.expect("auth").port, Some(65535));

        assert_eq!(uri::parse_target(abs_bad_port, Span { off: 0, len: abs_bad_port.len() as u32 }), Err(SecureError::MalformedRequestTarget));
    });
}

#[test]
fn pipelined_batch_with_offsets_plain_and_secure() {
    use crate::tiers::with_all_tiers;
    use marbhttp_header::span::{self, Request, Response, SecureConfig};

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
    for raw in [req0.as_slice(), req1.as_slice(), req_part.as_slice()] {
        let _ = crate::tiers::assert_req_simd_vs_scalar::<64>("batch_req_scalar", raw);
    }
    for raw in [resp0.as_slice(), resp1.as_slice(), resp_part.as_slice()] {
        let _ = crate::tiers::assert_resp_simd_vs_scalar::<64>("batch_resp_scalar", raw);
    }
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
fn lazy_batch_41b_boundary_and_offsets() {
    use crate::tiers::with_all_tiers;
    use marbhttp_header::lazy::{self, LazyHead};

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

    for raw in [f_under36.as_slice(), f_36.as_slice(), f_41.as_slice(), f_over64.as_slice(), f_partial.as_slice()] {
        let _ = crate::tiers::assert_req_simd_vs_scalar::<64>("lazy_batch_item_scalar", raw);
    }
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
fn accept_negotiate_64_slot_and_overflow_fallback() {
    use marbhttp_header::media::Accept;

    let offered64: Vec<String> = (0..64).map(|i| format!("application/vnd.t{i:02}+json; v=\"{i}\"")).collect();
    let refs64: Vec<&[u8]> = offered64.iter().map(|s| s.as_bytes()).collect();
    let acc64 = Accept::parse(b"application/vnd.t00+json;v=\"0\";q=0.5, application/vnd.t63+json;v=\"63\";q=0.9").expect("accept 64");
    assert_eq!(acc64.negotiate(&refs64), Some(refs64[63]));

    let offered72: Vec<String> = (0..72).map(|i| format!("application/vnd.t{i:02}+json; p=\"a\\\"{i}\"")).collect();
    let refs72: Vec<&[u8]> = offered72.iter().map(|s| s.as_bytes()).collect();
    let acc72 = Accept::parse(b"application/vnd.t70+json;p=\"a\\\"70\";q=0.7, application/vnd.t71+json;p=\"a\\\"71\";q=0.8").expect("accept 72");
    assert_eq!(acc72.negotiate(&refs72), Some(refs72[71]));
}
