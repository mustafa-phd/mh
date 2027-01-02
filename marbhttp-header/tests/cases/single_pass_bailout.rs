//! Regression tests for single-pass bailout resumption and cross-tier SIMD parity.

use marbhttp_header::span::{self, RequestN};
use marbhttp_header::{Header, Request, Status};

use crate::tiers::for_each_tier;

type ParsedSnap = (usize, Vec<(Vec<u8>, Vec<u8>)>);

#[test]
fn native_long_bail_preserves_prior_headers_across_tiers() {
    let cases: &[&[u8]] = &[
        // Underscore header name after valid headers (>96B triggers long CTL path)
        b"GET /api/v1/items?page=2 HTTP/1.1\r\nHost: example.com\r\nAccept: application/json\r\nUser-Agent: marb-test/1.0\r\nX_Custom_Header: val1\r\nConnection: keep-alive\r\n\r\n",
        // >31B header name after valid headers
        b"GET /api/v1/items?page=2 HTTP/1.1\r\nHost: example.com\r\nAccept: application/json\r\nX-Very-Long-Header-Name-Exceeding-31-Bytes: val2\r\nConnection: close\r\n\r\n",
        // Leading/trailing OWS after valid headers
        b"GET /api/v1/items?page=2 HTTP/1.1\r\nHost: example.com\r\nAccept: application/json\r\nUser-Agent: marb-test/1.0\r\nX-Ows:  \t padded value \t \r\nX-After: ok\r\n\r\n",
    ];
    for &buf in cases {
        let mut baseline: Option<ParsedSnap> = None;
        for_each_tier(|tier| {
            let mut req = RequestN::<32>::default();
            let n = span::parse_request(buf, &mut req).expect("parse_request must succeed");
            let hdrs: Vec<(Vec<u8>, Vec<u8>)> = req.headers[..req.count].iter().map(|h| (h.name.as_slice(buf).to_vec(), h.value.as_slice(buf).to_vec())).collect();
            match &baseline {
                None => baseline = Some((n, hdrs)),
                Some((bn, bh)) => {
                    assert_eq!(n, *bn, "consumed mismatch on tier {tier:#x}");
                    assert_eq!(&hdrs, bh, "headers mismatch on tier {tier:#x}");
                }
            }
        });
    }
}

#[test]
fn med_3hdr_bailout_no_corrupt_partial_writes() {
    // 68..=96B after request line -> enters try_parse_req_3hdr_med_avx2
    let cases: &[(&[u8], bool)] = &[
        (b"GET /med HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nX-Very-Long-Third-Header-Name-Over-31-Bytes: v\r\n\r\n", true),
        (b"GET /med HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nX-Spaced:   two-spaces-and-padding-here  \r\n\r\n", true),
        (b"GET /med HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nBad Header: invalid-space-in-header-name\r\n\r\n", false),
    ];
    type ParsedSnap = (usize, Vec<(Vec<u8>, Vec<u8>)>);
    for &(buf, should_ok) in cases {
        let mut baseline: Option<Option<ParsedSnap>> = None;
        for_each_tier(|tier| {
            let mut req = RequestN::<16>::default();
            let res = span::parse_request(buf, &mut req);
            assert_eq!(res.is_ok(), should_ok, "ok mismatch on tier {tier:#x}");
            let snap = res.ok().map(|n| (n, req.headers[..req.count].iter().map(|h| (h.name.as_slice(buf).to_vec(), h.value.as_slice(buf).to_vec())).collect()));
            if !should_ok {
                assert_eq!(req.count, 0, "error must leave count == 0 on tier {tier:#x}");
            }
            match &baseline {
                None => baseline = Some(snap),
                Some(b) => assert_eq!(&snap, b, "parity mismatch on tier {tier:#x}"),
            }
        });
    }
}

#[test]
fn compat_parse_headers_bailout_parity_across_tiers() {
    let valid = b"Host: example.com\r\nAccept: */*\r\nX_Under: val\r\nX-Ows:  padded  \r\nX-Very-Long-Header-Name-Exceeding-31-Bytes: ok\r\n\r\n";
    let invalid = b"Host: example.com\r\nAccept: */*\r\nBad Name: nope\r\n\r\n";
    let mut base_ok = None;
    for_each_tier(|tier| {
        let mut hdrs = [marbhttp_header::EMPTY_HEADER; 16];
        let Status::Complete((n, parsed)) = marbhttp_header::parse_headers(valid, &mut hdrs).expect("valid headers") else {
            panic!("expected Complete");
        };
        let snap: (usize, Vec<(&str, &[u8])>) = (n, parsed.iter().map(|h| (h.name, h.value)).collect());
        match &base_ok {
            None => base_ok = Some(snap),
            Some(b) => assert_eq!(&snap, b, "parse_headers parity mismatch on tier {tier:#x}"),
        }
        let mut err_hdrs = [marbhttp_header::EMPTY_HEADER; 16];
        assert_eq!(marbhttp_header::parse_headers(invalid, &mut err_hdrs), Err(marbhttp_header::Error::HeaderName), "error kind mismatch on tier {tier:#x}");
        let mut partial_hdrs = [marbhttp_header::EMPTY_HEADER; 16];
        let partial = b"Host: example.com\r\nAccept: */*\r\nX-Partial: incomplete";
        assert_eq!(marbhttp_header::parse_headers(partial, &mut partial_hdrs), Ok(Status::Partial), "partial mismatch on tier {tier:#x}");
        assert!(partial_hdrs.iter().all(|h| h.name.is_empty() && h.value.is_empty()), "partial must restore EMPTY_HEADER on tier {tier:#x}");

        // Also verify compat Request::parse with bailout
        let req_buf = b"GET /test HTTP/1.1\r\nHost: example.com\r\nX_Under: 1\r\nX-Ows:  two  \r\n\r\n";
        let mut rhdrs = [marbhttp_header::EMPTY_HEADER; 16];
        let mut r = Request::new(&mut rhdrs);
        let Status::Complete(rn) = r.parse(req_buf).expect("compat Request::parse") else {
            panic!("expected Complete");
        };
        assert_eq!(rn, req_buf.len());
        assert_eq!(r.headers.len(), 3);
        assert_eq!(r.headers[1], Header { name: "X_Under", value: b"1" });
        assert_eq!(r.headers[2], Header { name: "X-Ows", value: b"two" });
    });
}

#[test]
fn lazy_get_all_batch_sse42_and_boundary_parity() {
    use marbhttp_header::lazy;
    let mut many = b"GET /batch HTTP/1.1\r\nHost: example.com\r\nX-Key-Extra: skip\r\n".to_vec();
    for i in 0..11 {
        let name = if i % 2 == 0 { "X-Key" } else { "x-key" };
        many.extend_from_slice(format!("{name}:  val-{i:02} \t \r\nX-Pad-{i:02}: padding-0123456789abcdef\r\n").as_bytes());
    }
    many.extend_from_slice(b"X-Key:\r\nX-Key: final\r\n\r\n");
    let cases: &[(&[u8], &[u8])] =
        &[(b"GET /a HTTP/1.1\r\nX-K: 1\r\n\r\n", b"x-k"), (b"GET /a HTTP/1.1\r\nHost: a.b\r\nX-K: 1\r\nX-K: 2\r\n\r\n", b"X-K"), (b"GET /a HTTP/1.1\r\nHost: a.b\r\nX-Other: 0\r\n\r\n", b"x-missing"), (&many, b"X-KEY")];
    for &(buf, name) in cases {
        let mut baseline: Option<Vec<Vec<u8>>> = None;
        for_each_tier(|tier| {
            let (head, consumed) = lazy::parse_head(buf).expect("lazy parse_head");
            assert_eq!(consumed, buf.len(), "lazy consumed mismatch on tier {tier:#x}");
            let vals: Vec<Vec<u8>> = lazy::get_all(buf, &head, name).map(|sp| sp.as_slice(buf).to_vec()).collect();
            let folded: Vec<Vec<u8>> = lazy::get_all(buf, &head, name).fold(Vec::new(), |mut acc, sp| {
                acc.push(sp.as_slice(buf).to_vec());
                acc
            });
            assert_eq!(vals, folded, "get_all next vs fold mismatch on tier {tier:#x}");
            match &baseline {
                None => baseline = Some(vals),
                Some(b) => assert_eq!(&vals, b, "lazy::get_all parity mismatch on tier {tier:#x}"),
            }
        });
    }
}

#[test]
fn compat_and_span_request_response_boundary_parity() {
    use marbhttp_header::{lazy, Response};
    type HdrVec = Vec<(Vec<u8>, Vec<u8>)>;
    let reqs: Vec<Vec<u8>> =
        [0usize, 1, 5, 11, 12, 16, 20, 32, 48, 64, 80, 96, 128].into_iter().map(|pad| format!("GET /{} HTTP/1.1\r\nHost: ex.com\r\nX-Pad: {}\r\n\r\n", "p".repeat(pad % 19), "v".repeat(pad)).into_bytes()).collect();
    let resps: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nX-Long-Header-Name-Over-16: abcdefghijklmnopqrstuvwxyz\r\n\r\n",
        b"HTTP/1.0 404 Not Found\r\nServer: mh\r\nX-Ows:  trimmed  \r\n\r\n",
    ];
    for buf in &reqs {
        let mut base = None;
        for_each_tier(|tier| {
            let mut sreq = RequestN::<16>::default();
            let sn = span::parse_request(buf, &mut sreq).expect("span parse_request");
            let mut chdrs = [marbhttp_header::EMPTY_HEADER; 16];
            let mut creq = Request::new(&mut chdrs);
            let Status::Complete(cn) = creq.parse(buf).expect("compat Request::parse") else { panic!("expected Complete") };
            let (lhead, ln) = lazy::parse_head(buf).expect("lazy parse_head");
            assert_eq!((sn, cn, ln), (buf.len(), buf.len(), buf.len()), "consumed mismatch on tier {tier:#x}");
            let snap: (Vec<u8>, HdrVec) = (lhead.path.as_slice(buf).to_vec(), creq.headers.iter().map(|h| (h.name.as_bytes().to_vec(), h.value.to_vec())).collect());
            match &base {
                None => base = Some(snap),
                Some(b) => assert_eq!(&snap, b, "request parity mismatch on tier {tier:#x}"),
            }
        });
    }
    for &buf in resps {
        let mut base = None;
        for_each_tier(|tier| {
            let mut sresp = span::ResponseN::<16>::default();
            let sn = span::parse_response(buf, &mut sresp).expect("span parse_response");
            let mut chdrs = [marbhttp_header::EMPTY_HEADER; 16];
            let mut cresp = Response::new(&mut chdrs);
            let Status::Complete(cn) = cresp.parse(buf).expect("compat Response::parse") else { panic!("expected Complete") };
            assert_eq!((sn, cn), (buf.len(), buf.len()), "resp consumed mismatch on tier {tier:#x}");
            let snap: (u16, String, HdrVec) = (sresp.code, cresp.reason.unwrap_or("").to_string(), cresp.headers.iter().map(|h| (h.name.as_bytes().to_vec(), h.value.to_vec())).collect());
            match &base {
                None => base = Some(snap),
                Some(b) => assert_eq!(&snap, b, "response parity mismatch on tier {tier:#x}"),
            }
        });
    }
}
