use core::mem::MaybeUninit;
use marbhttp_header::span::{
    parse_request_secure, parse_requests_batch_uninit, parse_requests_batch_uninit_with_offsets, parse_requests_secure_batch_uninit, parse_requests_secure_batch_uninit_with_offsets, parse_response_secure,
    parse_responses_batch_uninit, parse_responses_batch_uninit_with_offsets, parse_responses_secure_batch_uninit, parse_responses_secure_batch_uninit_with_offsets, Error, Header, RequestN, ResponseN, SecureConfig,
    SecureError, SecureOutcome, SecureResponseOutcome, SecureResponseStatus, SecureStatus,
};
use marbhttp_header::{parse_headers, Status, EMPTY_HEADER};

#[cfg(feature = "simd-tier-override")]
const TIERS: &[u8] = &[0, 1, 3, 7];
#[cfg(not(feature = "simd-tier-override"))]
const TIERS: &[u8] = &[0xFF];

fn with_tiers(mut f: impl FnMut(u8)) {
    for &mask in TIERS {
        #[cfg(feature = "simd-tier-override")]
        let prev = marbhttp_header::__set_simd_tier_cap(mask);
        f(mask);
        #[cfg(feature = "simd-tier-override")]
        marbhttp_header::__set_simd_tier_cap(prev);
    }
}

fn assert_req_fully_init<const N: usize>(r: &RequestN<N>, buf: &[u8], expected_hdrs: usize) {
    assert_eq!(r.count, expected_hdrs);
    assert!(!r.method_slice(buf).is_empty());
    assert!(!r.path_slice(buf).is_empty());
    assert!(r.version <= 1);
    for (i, h) in r.headers.iter().enumerate() {
        if i < expected_hdrs {
            assert!(!h.name.as_slice(buf).is_empty());
            let _ = h.value.as_slice(buf);
        } else {
            assert_eq!(*h, Header::default(), "tail header slot {i} must be zero-initialized");
        }
    }
    let cloned = r.clone();
    assert_eq!(&cloned, r);
    assert!(!format!("{r:?}").is_empty());
}

fn assert_resp_fully_init<const N: usize>(r: &ResponseN<N>, buf: &[u8], expected_hdrs: usize) {
    assert_eq!(r.count, expected_hdrs);
    assert!(r.version <= 1);
    assert!((100..=599).contains(&r.code));
    let _ = r.reason_slice(buf);
    for (i, h) in r.headers.iter().enumerate() {
        if i < expected_hdrs {
            assert!(!h.name.as_slice(buf).is_empty());
            let _ = h.value.as_slice(buf);
        } else {
            assert_eq!(*h, Header::default(), "tail header slot {i} must be zero-initialized");
        }
    }
    let cloned = r.clone();
    assert_eq!(&cloned, r);
    assert!(!format!("{r:?}").is_empty());
}

fn run_batch_uninit_suite<const N: usize>() {
    let req0 = b"GET /a HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let req1 = b"POST /items/42 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
    let req2 = b"GET /very/long/path/to/exceed/short/fast/path/threshold/and/exercise/long/kernel/transition HTTP/1.1\r\nHost: long.example.com\r\nX-A: 1\r\nX-B: 2\r\n\r\n";
    let req_partial = b"GET /incomplete HTTP/1.1\r\nHost: inc";
    let mut req_buf = Vec::new();
    req_buf.extend_from_slice(req0);
    req_buf.extend_from_slice(req1);
    req_buf.extend_from_slice(req2);
    let req_complete_len = req_buf.len();
    req_buf.extend_from_slice(req_partial);

    let resp0 = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let resp1 = b"HTTP/1.1 204 No Content\r\nServer: marb\r\nConnection: keep-alive\r\nX-Trace: abc\r\n\r\n";
    let resp2 = b"HTTP/1.1 200 OK\r\nServer: very-long-server-header-to-exceed-76-byte-short-threshold\r\nContent-Length: 12\r\nX-Extra: yes\r\n\r\n";
    let resp_partial = b"HTTP/1.1 200 OK\r\nServer: partial";
    let mut resp_buf = Vec::new();
    resp_buf.extend_from_slice(resp0);
    resp_buf.extend_from_slice(resp1);
    resp_buf.extend_from_slice(resp2);
    let resp_complete_len = resp_buf.len();
    resp_buf.extend_from_slice(resp_partial);

    let cfg = SecureConfig::new().with_max_headers(N);

    with_tiers(|_| {
        // 1. parse_requests_batch_uninit
        let mut slots = [const { MaybeUninit::<RequestN<N>>::uninit() }; 5];
        let (init, consumed) = parse_requests_batch_uninit(&req_buf, &mut slots).unwrap();
        assert_eq!((init.len(), consumed), (3, req_complete_len));
        assert_req_fully_init(&init[0], &req_buf[..], 1);
        assert_req_fully_init(&init[1], &req_buf[req0.len()..], 3);
        assert_req_fully_init(&init[2], &req_buf[req0.len() + req1.len()..], 3);

        // 2. parse_requests_batch_uninit_with_offsets
        let mut slots = [const { MaybeUninit::<RequestN<N>>::uninit() }; 5];
        let mut offs = [usize::MAX; 5];
        let (init, consumed) = parse_requests_batch_uninit_with_offsets(&req_buf, &mut slots, &mut offs).unwrap();
        assert_eq!((init.len(), consumed), (3, req_complete_len));
        assert_eq!(&offs[..3], &[0, req0.len(), req0.len() + req1.len()]);
        for (i, (r, expected)) in init.iter().zip([1usize, 3, 3]).enumerate() {
            assert_req_fully_init(r, &req_buf[offs[i]..], expected);
        }

        // 3. parse_responses_batch_uninit
        let mut slots = [const { MaybeUninit::<ResponseN<N>>::uninit() }; 5];
        let (init, consumed) = parse_responses_batch_uninit(&resp_buf, &mut slots).unwrap();
        assert_eq!((init.len(), consumed), (3, resp_complete_len));
        assert_resp_fully_init(&init[0], &resp_buf[..], 1);
        assert_resp_fully_init(&init[1], &resp_buf[resp0.len()..], 3);
        assert_resp_fully_init(&init[2], &resp_buf[resp0.len() + resp1.len()..], 3);

        // 4. parse_responses_batch_uninit_with_offsets
        let mut slots = [const { MaybeUninit::<ResponseN<N>>::uninit() }; 5];
        let mut offs = [usize::MAX; 5];
        let (init, consumed) = parse_responses_batch_uninit_with_offsets(&resp_buf, &mut slots, &mut offs).unwrap();
        assert_eq!((init.len(), consumed), (3, resp_complete_len));
        assert_eq!(&offs[..3], &[0, resp0.len(), resp0.len() + resp1.len()]);
        for (i, (r, expected)) in init.iter().zip([1usize, 3, 3]).enumerate() {
            assert_resp_fully_init(r, &resp_buf[offs[i]..], expected);
        }

        // 5. parse_requests_secure_batch_uninit
        let mut slots = [const { MaybeUninit::<RequestN<N>>::uninit() }; 5];
        let mut outcomes: [Option<SecureOutcome>; 5] = [None; 5];
        let (init, consumed) = parse_requests_secure_batch_uninit(&req_buf, &mut slots, &mut outcomes, &cfg).unwrap();
        assert_eq!((init.len(), consumed), (3, req_complete_len));
        assert!(outcomes[..3].iter().all(Option::is_some));
        assert_req_fully_init(&init[0], &req_buf[..], 1);
        assert_req_fully_init(&init[1], &req_buf[req0.len()..], 3);
        assert_req_fully_init(&init[2], &req_buf[req0.len() + req1.len()..], 3);

        // 6. parse_requests_secure_batch_uninit_with_offsets
        let mut slots = [const { MaybeUninit::<RequestN<N>>::uninit() }; 5];
        let mut outcomes: [Option<SecureOutcome>; 5] = [None; 5];
        let mut offs = [usize::MAX; 5];
        let (init, consumed) = parse_requests_secure_batch_uninit_with_offsets(&req_buf, &mut slots, &mut outcomes, &mut offs, &cfg).unwrap();
        assert_eq!((init.len(), consumed), (3, req_complete_len));
        assert_eq!(&offs[..3], &[0, req0.len(), req0.len() + req1.len()]);
        for (i, (r, expected)) in init.iter().zip([1usize, 3, 3]).enumerate() {
            assert_req_fully_init(r, &req_buf[offs[i]..], expected);
        }

        // 7. parse_responses_secure_batch_uninit
        let mut slots = [const { MaybeUninit::<ResponseN<N>>::uninit() }; 5];
        let mut outcomes: [Option<SecureResponseOutcome>; 5] = [None; 5];
        let (init, consumed) = parse_responses_secure_batch_uninit(&resp_buf, &mut slots, &mut outcomes, &cfg).unwrap();
        assert_eq!((init.len(), consumed), (3, resp_complete_len));
        assert!(outcomes[..3].iter().all(Option::is_some));
        assert_resp_fully_init(&init[0], &resp_buf[..], 1);
        assert_resp_fully_init(&init[1], &resp_buf[resp0.len()..], 3);
        assert_resp_fully_init(&init[2], &resp_buf[resp0.len() + resp1.len()..], 3);

        // 8. parse_responses_secure_batch_uninit_with_offsets
        let mut slots = [const { MaybeUninit::<ResponseN<N>>::uninit() }; 5];
        let mut outcomes: [Option<SecureResponseOutcome>; 5] = [None; 5];
        let mut offs = [usize::MAX; 5];
        let (init, consumed) = parse_responses_secure_batch_uninit_with_offsets(&resp_buf, &mut slots, &mut outcomes, &mut offs, &cfg).unwrap();
        assert_eq!((init.len(), consumed), (3, resp_complete_len));
        assert_eq!(&offs[..3], &[0, resp0.len(), resp0.len() + resp1.len()]);
        for (i, (r, expected)) in init.iter().zip([1usize, 3, 3]).enumerate() {
            assert_resp_fully_init(r, &resp_buf[offs[i]..], expected);
        }

        // Error and empty paths must not expose uninitialized memory.
        let mut bad_req = req0.to_vec();
        bad_req.extend_from_slice(b"BAD\x00 / HTTP/1.1\r\n\r\n");
        let mut slots = [const { MaybeUninit::<RequestN<N>>::uninit() }; 4];
        assert_eq!(parse_requests_batch_uninit(&bad_req, &mut slots), Err(Error::Invalid));
        let (empty, consumed) = parse_requests_batch_uninit(b"", &mut slots).unwrap();
        assert_eq!((empty.len(), consumed), (0, 0));
    });
}

#[test]
fn batch_uninit_all_eight_apis_zero_uninit_reads() {
    run_batch_uninit_suite::<4>();
    run_batch_uninit_suite::<16>();
    run_batch_uninit_suite::<48>();
}

#[test]
fn parse_headers_compat_16_to_31_bytes_all_tiers() {
    let cases: &[&[u8]] = &[
        b"Host: a.com\r\n\r\n",                 // 15B
        b"Host: ab.com\r\n\r\n",                // 16B
        b"A: 1\r\nB: 2\r\n\r\n",                // 14B
        b"A: 12\r\nB: 34\r\n\r\n",              // 16B
        b"X_Key: val12345\r\n\r\n",             // 19B with underscore
        b"Host:   spaced \t \r\n\r\n",          // 21B with OWS
        b"X-Key: 12345678901234567890\r\n\r\n", // 31B
        b"A: 1\nB: 23456789012\n\n",            // 20B bare LF
        b"Bad Name: 12345678\r\n\r\n",          // 22B invalid name
        b"Host: bad\x00val123\r\n\r\n",         // 21B invalid value
        b"Host: incomplete12345\r\n",           // 23B incomplete
    ];

    for &input in cases {
        let mut baseline = None;
        with_tiers(|mask| {
            let mut hdrs = [EMPTY_HEADER; 4];
            let res = parse_headers(input, &mut hdrs).map(|st| match st {
                Status::Complete((n, hs)) => Some((n, hs.iter().map(|h| (h.name.to_string(), h.value.to_vec())).collect::<Vec<_>>())),
                Status::Partial => None,
            });
            if let Some(ref exp) = baseline {
                assert_eq!(&res, exp, "tier mask {mask} diverged on {:?}", core::str::from_utf8(input));
            } else {
                baseline = Some(res);
            }
        });
    }
}

#[cfg(feature = "simd-tier-override")]
#[test]
fn parse_compat_in_place_restores_on_error_and_unwind() {
    let buf = b"Host: example.com\r\n\r\n";
    let sentinel = marbhttp_header::Header { name: "Sentinel", value: b"ok" };

    // Error path restores clobbered prefix to EMPTY_HEADER.
    let mut dst = [sentinel; 8];
    assert_eq!(marbhttp_header::__test_parse_compat_in_place_restore(buf, &mut dst, 8, || {}), Err(Error::Invalid));
    for h in &dst {
        assert!(h == &EMPTY_HEADER || h == &sentinel);
        let _ = (h.name.as_bytes(), h.value);
    }
    assert_eq!(dst[0], EMPTY_HEADER);

    // Unwind (panic) path must ALSO restore clobbered prefix via RestoreGuard::drop.
    let mut dst = [sentinel; 8];
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = marbhttp_header::__test_parse_compat_in_place_restore(buf, &mut dst, 8, || panic!("simulated unwind"));
    }));
    assert!(caught.is_err());
    for h in &dst {
        assert!(h == &EMPTY_HEADER || h == &sentinel);
        let _ = (h.name.as_bytes(), h.value);
    }
    assert_eq!(dst[0], EMPTY_HEADER);
}

#[test]
fn secure_native_finalizer_reuses_parsed_headers_across_tiers() {
    let req = b"GET /0123456789abcdef HTTP/1.1\r\nHost: example.com\r\nX-Long-Header-Name: 0123456789abcdef\r\nX-Two: 2\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nServer: marb\r\nX-Long-Header-Name: 0123456789abcdef\r\nContent-Length: 5\r\n\r\n";

    let req_cfgs: &[(SecureConfig, Result<usize, SecureError>)] = &[
        (SecureConfig::new().with_max_name(32), Ok(req.len())),
        (SecureConfig::new().with_max_name(8), Err(SecureError::TooLarge)),
        (SecureConfig::new().with_max_target(8), Err(SecureError::TargetTooLarge)),
        (SecureConfig::new().with_max_headers(2), Err(SecureError::TooLarge)),
        (SecureConfig::new().with_max_value(8), Err(SecureError::TooLarge)),
        (SecureConfig::new().with_max_head(req.len() - 1), Err(SecureError::TooLarge)),
    ];
    let resp_cfgs: &[(SecureConfig, Result<usize, SecureError>)] = &[
        (SecureConfig::new().with_max_name(32), Ok(resp.len())),
        (SecureConfig::new().with_max_name(8), Err(SecureError::TooLarge)),
        (SecureConfig::new().with_max_headers(2), Err(SecureError::TooLarge)),
        (SecureConfig::new().with_max_value(8), Err(SecureError::TooLarge)),
        (SecureConfig::new().with_max_head(resp.len() - 1), Err(SecureError::TooLarge)),
    ];

    with_tiers(|mask| {
        for (cfg, exp) in req_cfgs {
            let mut r = RequestN::<16>::default();
            let got = parse_request_secure(req, &mut r, cfg).map(|st| match st {
                SecureStatus::Complete(o) => o.consumed,
                SecureStatus::Partial => 0,
            });
            assert_eq!(&got, exp, "req mismatch on tier {mask}");
            if got.is_ok() {
                assert_eq!(r.count, 3);
            }
        }
        for (cfg, exp) in resp_cfgs {
            let mut r = ResponseN::<16>::default();
            let got = parse_response_secure(resp, &mut r, cfg).map(|st| match st {
                SecureResponseStatus::Complete(o) => o.consumed,
                SecureResponseStatus::Partial => 0,
            });
            assert_eq!(&got, exp, "resp mismatch on tier {mask}");
            if got.is_ok() {
                assert_eq!(r.count, 3);
            }
        }
    });
}
