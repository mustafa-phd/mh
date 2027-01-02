//! Regression tests for single-pass bailout resumption and cross-tier SIMD parity.

use marbhttp_header::span::{self, RequestN};
use marbhttp_header::{Header, Request, Status};

#[cfg(feature = "simd-tier-override")]
const TIERS: [u8; 4] = [0x00, 0x01, 0x03, 0xFF];
#[cfg(not(feature = "simd-tier-override"))]
const TIERS: [u8; 1] = [0xFF];

fn with_tier<F: FnMut()>(mask: u8, mut f: F) {
    #[cfg(feature = "simd-tier-override")]
    let prev = marbhttp_header::__set_simd_tier_cap(mask);
    #[cfg(not(feature = "simd-tier-override"))]
    let _ = mask;
    f();
    #[cfg(feature = "simd-tier-override")]
    let _ = marbhttp_header::__set_simd_tier_cap(prev);
}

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
        let mut baseline_n = 0usize;
        let mut baseline_hdrs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for (idx, &tier) in TIERS.iter().enumerate() {
            with_tier(tier, || {
                let mut req = RequestN::<32>::default();
                let n = span::parse_request(buf, &mut req).expect("parse_request must succeed");
                let hdrs: Vec<(Vec<u8>, Vec<u8>)> = req.headers[..req.count].iter().map(|h| (h.name.as_slice(buf).to_vec(), h.value.as_slice(buf).to_vec())).collect();
                if idx == 0 {
                    baseline_n = n;
                    baseline_hdrs = hdrs;
                } else {
                    assert_eq!(n, baseline_n, "consumed mismatch on tier {tier:#x}");
                    assert_eq!(hdrs, baseline_hdrs, "headers mismatch on tier {tier:#x}");
                }
            });
        }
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
        let mut baseline: Option<ParsedSnap> = None;
        for (idx, &tier) in TIERS.iter().enumerate() {
            with_tier(tier, || {
                let mut req = RequestN::<16>::default();
                let res = span::parse_request(buf, &mut req);
                assert_eq!(res.is_ok(), should_ok, "ok mismatch on tier {tier:#x}");
                let snap = res.ok().map(|n| (n, req.headers[..req.count].iter().map(|h| (h.name.as_slice(buf).to_vec(), h.value.as_slice(buf).to_vec())).collect()));
                if !should_ok {
                    assert_eq!(req.count, 0, "error must leave count == 0 on tier {tier:#x}");
                }
                if idx == 0 {
                    baseline = snap;
                } else {
                    assert_eq!(snap, baseline, "parity mismatch on tier {tier:#x}");
                }
            });
        }
    }
}

#[test]
fn compat_parse_headers_bailout_parity_across_tiers() {
    let valid = b"Host: example.com\r\nAccept: */*\r\nX_Under: val\r\nX-Ows:  padded  \r\nX-Very-Long-Header-Name-Exceeding-31-Bytes: ok\r\n\r\n";
    let invalid = b"Host: example.com\r\nAccept: */*\r\nBad Name: nope\r\n\r\n";
    let mut base_ok = None;
    for (idx, &tier) in TIERS.iter().enumerate() {
        with_tier(tier, || {
            let mut hdrs = [marbhttp_header::EMPTY_HEADER; 16];
            let Status::Complete((n, parsed)) = marbhttp_header::parse_headers(valid, &mut hdrs).expect("valid headers") else {
                panic!("expected Complete");
            };
            let snap: (usize, Vec<(&str, &[u8])>) = (n, parsed.iter().map(|h| (h.name, h.value)).collect());
            if idx == 0 {
                base_ok = Some(snap);
            } else {
                assert_eq!(Some(snap), base_ok, "parse_headers parity mismatch on tier {tier:#x}");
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
}
