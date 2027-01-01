//! Regression tests for SIMD tier parity, bailout resumption, folded lines,
//! CTL/NUL/obs-text rejection, pipelined batch parsing, and URI/Range edge cases.

use core::mem::MaybeUninit;
use marbhttp_header::lazy::{self, LazyHead};
use marbhttp_header::range::{parse_byte_ranges_into, ByteRangeSpec};
use marbhttp_header::span::{
    self, parse_headers, parse_headers_resume, parse_request, parse_request_resume, parse_request_secure_default, parse_request_secure_default_resume, parse_requests_batch, parse_requests_batch_uninit,
    parse_requests_secure_batch, parse_response, parse_response_resume, parse_response_secure_default, parse_responses_batch, parse_responses_batch_uninit, parse_responses_secure_batch, Error, Header, ParseCursor,
    Request, RequestN, Response, SecureConfig, SecureOutcome, SecureResponseOutcome, SecureResponseStatus, SecureStatus,
};
use marbhttp_header::uri::{parse_target_bytes, HostKind, TargetForm};

#[cfg(feature = "simd-tier-override")]
mod tier_guard {
    use std::sync::{Mutex, MutexGuard};

    static LOCK: Mutex<()> = Mutex::new(());

    pub struct TierCapGuard {
        _lock: MutexGuard<'static, ()>,
    }

    impl TierCapGuard {
        pub fn set(mask: u8) -> Self {
            let lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
            marbhttp_header::__set_simd_tier_cap(mask);
            Self { _lock: lock }
        }
    }

    impl Drop for TierCapGuard {
        fn drop(&mut self) {
            marbhttp_header::__set_simd_tier_cap(0xFF);
        }
    }
}

#[cfg(feature = "simd-tier-override")]
const TIER_MASKS: [u8; 4] = [0x00, 0x01, 0x03, 0xFF];

fn run_for_all_tiers(mut f: impl FnMut()) {
    #[cfg(feature = "simd-tier-override")]
    {
        for mask in TIER_MASKS {
            let _g = tier_guard::TierCapGuard::set(mask);
            f();
        }
    }
    #[cfg(not(feature = "simd-tier-override"))]
    {
        f();
    }
}

fn collect_headers<'a>(buf: &'a [u8], hdrs: &[Header]) -> Vec<(&'a [u8], &'a [u8])> {
    hdrs.iter().map(|h| (h.name.as_slice(buf), h.value.as_slice(buf))).collect()
}

#[test]
fn request_bailout_and_tchar_parity_across_tiers() {
    type HeaderPairs<'a> = &'a [(&'a [u8], &'a [u8])];
    let cases: &[(&[u8], HeaderPairs<'_>)] = &[
        // >31B header name triggers AVX2/AVX-512 CTL bailout to fallback
        (
            b"GET /bail HTTP/1.1\r\nHost: example.com\r\nX-Very-Long-Custom-Header-Name-Exceeding-31-Bytes: val-1\r\nAccept: */*\r\n\r\n",
            &[(b"Host", b"example.com"), (b"X-Very-Long-Custom-Header-Name-Exceeding-31-Bytes", b"val-1"), (b"Accept", b"*/*")],
        ),
        // Non-alnum tchar symbols in header names + leading/trailing OWS + empty value + bare LF
        (
            b"POST /sym HTTP/1.1\r\nHost: example.com\r\nX_Under!#$%&'*+-.^_`|~: \t spaced value \t \r\nEmpty:\nAfter-Lf: ok\r\n\r\n",
            &[(b"Host", b"example.com"), (b"X_Under!#$%&'*+-.^_`|~", b"spaced value"), (b"Empty", b""), (b"After-Lf", b"ok")],
        ),
        // 1-header, 2-header, 3-header, and >64B multi-chunk payloads
        (b"GET /1 HTTP/1.1\r\nHost: a.io\r\n\r\n", &[(b"Host", b"a.io")]),
        (b"GET /2 HTTP/1.1\r\nHost: api.example.com\r\nConnection: keep-alive\r\n\r\n", &[(b"Host", b"api.example.com"), (b"Connection", b"keep-alive")]),
        (b"GET /3 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: marbhttp/1.0\r\nAccept: application/json\r\n\r\n", &[(b"Host", b"api.example.com"), (b"User-Agent", b"marbhttp/1.0"), (b"Accept", b"application/json")]),
    ];

    run_for_all_tiers(|| {
        for &(raw, expected) in cases {
            let mut req = Request::default();
            assert_eq!(parse_request(raw, &mut req), Ok(raw.len()));
            assert_eq!(collect_headers(raw, req.headers_slice()), expected);

            // Incremental byte-by-byte resume parity
            let mut r2 = Request::default();
            let mut cur = ParseCursor::new();
            for cut in 1..raw.len() {
                assert_eq!(parse_request_resume(&raw[..cut], &mut r2, &mut cur), Err(Error::Incomplete));
            }
            assert_eq!(parse_request_resume(raw, &mut r2, &mut cur), Ok(raw.len()));
            assert_eq!(collect_headers(raw, r2.headers_slice()), expected);
            assert!(cur.is_fresh());

            // Compat API parity
            let mut ch = [marbhttp_header::EMPTY_HEADER; 16];
            let mut creq = marbhttp_header::Request::new(&mut ch);
            assert_eq!(creq.parse(raw), Ok(marbhttp_header::Status::Complete(raw.len())));
            assert_eq!(creq.headers.len(), expected.len());
            for (h, &(en, ev)) in creq.headers.iter().zip(expected.iter()) {
                assert_eq!((h.name.as_bytes(), h.value), (en, ev));
            }
        }
    });
}

#[test]
fn ctl_nul_obs_fold_and_obs_text_rejection_parity() {
    let invalid_reqs: &[&[u8]] = &[
        // obs-fold (space and tab)
        b"GET / HTTP/1.1\r\nHost: example.com\r\n folded\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\tfolded\r\n\r\n",
        // NUL and CTL in header name, value, path
        b"GET / HTTP/1.1\r\nHost: ex\x00ample.com\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: ex\x01ample.com\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: ex\x7fample.com\r\n\r\n",
        b"GET /bad\x00path HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET /bad\x7fpath HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET / HTTP/1.1\r\nBad\x00Name: val\r\n\r\n",
        b"GET / HTTP/1.1\r\nSpace Name: val\r\n\r\n",
        // Bare CR inside value and after header
        b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: foo\rbar\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com\r\r\n",
    ];
    let invalid_resps: &[&[u8]] =
        &[b"HTTP/1.1 200 O\x00K\r\nContent-Length: 0\r\n\r\n", b"HTTP/1.1 200 O\x7fK\r\nContent-Length: 0\r\n\r\n", b"HTTP/1.1 200 OK\r\nX-A: ok\r\n folded\r\n\r\n", b"HTTP/1.1 200 OK\r\nX-A: \x0b\r\n\r\n"];

    run_for_all_tiers(|| {
        for &raw in invalid_reqs {
            let mut req = Request::default();
            assert_eq!(parse_request(raw, &mut req), Err(Error::Invalid), "req: {:?}", raw);
            let mut cur = ParseCursor::new();
            assert_eq!(parse_request_resume(raw, &mut req, &mut cur), Err(Error::Invalid));
            let mut sreq = Request::default();
            assert!(parse_request_secure_default(raw, &mut sreq).is_err());
        }
        for &raw in invalid_resps {
            let mut resp = Response::default();
            assert_eq!(parse_response(raw, &mut resp), Err(Error::Invalid), "resp: {:?}", raw);
            let mut cur = ParseCursor::new();
            assert_eq!(parse_response_resume(raw, &mut resp, &mut cur), Err(Error::Invalid));
        }

        // obs-text (0x80..=0xFF) is allowed in header values in span strict syntax,
        // and rejected in header names & request paths.
        let obs_val = b"GET /ok HTTP/1.1\r\nHost: example.com\r\nX-Latin1: caf\xe9\r\n\r\n";
        let mut req = Request::default();
        assert_eq!(parse_request(obs_val, &mut req), Ok(obs_val.len()));
        assert_eq!(req.get_header(obs_val, b"X-Latin1"), Some(&b"caf\xe9"[..]));

        let obs_name = b"GET /ok HTTP/1.1\r\nX-\x80: v\r\n\r\n";
        assert_eq!(parse_request(obs_name, &mut req), Err(Error::Invalid));

        // TooManyHeaders parity
        let mut small = RequestN::<1>::default();
        let two_hdrs = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Extra: 1\r\n\r\n";
        assert_eq!(parse_request(two_hdrs, &mut small), Err(Error::TooManyHeaders));
        let mut cur = ParseCursor::new();
        assert_eq!(parse_request_resume(two_hdrs, &mut small, &mut cur), Err(Error::TooManyHeaders));
    });
}

#[test]
fn pipelined_batch_and_lazy_parity_across_tiers() {
    let mut req_pipe = Vec::new();
    let reqs: &[&[u8]] = &[
        b"GET /a HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
        b"POST /b HTTP/1.1\r\nHost: b.example.com\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
        b"GET /c HTTP/1.1\r\nHost: c.example.com\r\nX-Long-Header-Name-Over-31-Bytes-For-Bailout: yes\r\n\r\n",
    ];
    for r in reqs {
        req_pipe.extend_from_slice(r);
    }
    let full_req_len = req_pipe.len();
    req_pipe.extend_from_slice(b"GET /partial HTTP/1.1\r\nHost: inc");

    let mut resp_pipe = Vec::new();
    let resps: &[&[u8]] = &[b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\nX-Long-Response-Header-Name-Exceeding-31: ok\r\n\r\n"];
    for r in resps {
        resp_pipe.extend_from_slice(r);
    }
    let full_resp_len = resp_pipe.len();
    resp_pipe.extend_from_slice(b"HTTP/1.1 200 ");

    run_for_all_tiers(|| {
        let mut out = [Request::default(), Request::default(), Request::default(), Request::default()];
        assert_eq!(parse_requests_batch(&req_pipe, &mut out), Ok((3, full_req_len)));
        assert_eq!(out[2].get_header(&req_pipe[reqs[0].len() + reqs[1].len()..], b"x-long-header-name-over-31-bytes-for-bailout"), Some(&b"yes"[..]));

        let mut uout: [MaybeUninit<Request>; 4] = [const { MaybeUninit::uninit() }; 4];
        let (init_reqs, consumed) = parse_requests_batch_uninit(&req_pipe, &mut uout).expect("uninit req batch");
        assert_eq!((init_reqs.len(), consumed), (3, full_req_len));

        let mut sout = [Request::default(), Request::default(), Request::default(), Request::default()];
        let mut outcomes: [Option<SecureOutcome>; 4] = [None; 4];
        assert_eq!(parse_requests_secure_batch(&req_pipe, &mut sout, &mut outcomes, &SecureConfig::new()), Ok((3, full_req_len)));
        assert_eq!(outcomes[1].as_ref().and_then(|o| o.content_length), Some(0));

        let mut rout = [Response::default(), Response::default(), Response::default()];
        assert_eq!(parse_responses_batch(&resp_pipe, &mut rout), Ok((2, full_resp_len)));
        assert_eq!((rout[0].code, rout[1].code), (200, 204));

        let mut urout: [MaybeUninit<Response>; 3] = [const { MaybeUninit::uninit() }; 3];
        let (init_resps, rconsumed) = parse_responses_batch_uninit(&resp_pipe, &mut urout).expect("uninit resp batch");
        assert_eq!((init_resps.len(), rconsumed), (2, full_resp_len));

        let mut srout = [Response::default(), Response::default(), Response::default()];
        let mut routcomes: [Option<SecureResponseOutcome>; 3] = [None; 3];
        assert_eq!(parse_responses_secure_batch(&resp_pipe, &mut srout, &mut routcomes, &SecureConfig::new()), Ok((2, full_resp_len)));
        assert_eq!(routcomes[0].as_ref().and_then(|o| o.content_length), Some(0));

        let mut lout = [LazyHead::default(); 4];
        let mut loffs = [0usize; 4];
        assert_eq!(lazy::parse_heads_batch_with_offsets(&req_pipe, &mut lout, &mut loffs), Ok((3, full_req_len)));
        assert_eq!(lazy::get_header(&req_pipe[loffs[0]..], &lout[0], b"Host").map(|s| s.as_slice(&req_pipe[loffs[0]..])), Some(&b"a.example.com"[..]));
        assert_eq!(lazy::get_header_checked(&req_pipe[loffs[1]..], &lout[1], b"content-length").map(|o| o.map(|s| s.as_slice(&req_pipe[loffs[1]..]))), Ok(Some(&b"0"[..])));
        assert!(!lazy::has_folded_line(&req_pipe[loffs[2]..], &lout[2]));
    });
}

#[test]
fn standalone_headers_and_secure_resume_parity() {
    let raw_hdrs = b"Host: example.com\r\nX-Very-Long-Header-Name-Exceeding-31-Bytes: 42\r\n\r\n";
    let raw_sec_req = b"POST /items HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 12\r\nConnection: keep-alive\r\n\r\n";
    let raw_sec_resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";

    run_for_all_tiers(|| {
        let mut hs = [Header::default(); 8];
        assert_eq!(parse_headers(raw_hdrs, &mut hs), Ok((raw_hdrs.len(), 2)));
        let mut hcur = ParseCursor::new();
        assert_eq!(parse_headers_resume(&raw_hdrs[..25], &mut hs, &mut hcur), Err(Error::Incomplete));
        assert_eq!(parse_headers_resume(raw_hdrs, &mut hs, &mut hcur), Ok((raw_hdrs.len(), 2)));

        let mut sreq = Request::default();
        let mut scur = ParseCursor::new();
        assert_eq!(parse_request_secure_default_resume(&raw_sec_req[..30], &mut sreq, &mut scur), Ok(SecureStatus::Partial));
        let SecureStatus::Complete(out) = parse_request_secure_default_resume(raw_sec_req, &mut sreq, &mut scur).expect("secure req resume") else {
            panic!("expected Complete");
        };
        assert_eq!((out.consumed, out.content_length, out.should_keep_alive()), (raw_sec_req.len(), Some(12), true));

        let mut sresp = Response::default();
        let SecureResponseStatus::Complete(rout) = parse_response_secure_default(raw_sec_resp, &mut sresp).expect("secure resp") else {
            panic!("expected Complete");
        };
        assert_eq!((rout.consumed, rout.code, rout.is_chunked), (raw_sec_resp.len(), 200, true));
    });
}

#[test]
fn uri_and_byte_range_edge_cases_across_tiers() {
    let long_host = b"http://subdomain-alpha-01.subdomain-beta-02.subdomain-gamma-03.example.com:8443/v1/items%20ok?k=v&a=1";
    let ipv6_short = b"http://[2001:db8::1]:8080/path?q=1";
    let ipv6_long = b"https://[2001:0db8:85a3:0000:0000:8a2e:0370:7334]/deep/path%2Fseg";
    let ipv4_uri = b"http://192.168.1.42:9000/status";

    run_for_all_tiers(|| {
        let p_long = parse_target_bytes(long_host).expect("long host");
        assert_eq!(p_long.form, TargetForm::Absolute);
        assert_eq!(p_long.authority.map(|a| (a.kind, a.port)), Some((HostKind::RegName, Some(8443))));

        let p_v6s = parse_target_bytes(ipv6_short).expect("ipv6 short");
        assert_eq!(p_v6s.authority.map(|a| (a.kind, a.port)), Some((HostKind::Ipv6, Some(8080))));

        let p_v6l = parse_target_bytes(ipv6_long).expect("ipv6 long");
        assert_eq!(p_v6l.authority.map(|a| (a.kind, a.port)), Some((HostKind::Ipv6, None)));

        let p_v4 = parse_target_bytes(ipv4_uri).expect("ipv4");
        assert_eq!(p_v4.authority.map(|a| (a.kind, a.port)), Some((HostKind::Ipv4, Some(9000))));

        assert!(parse_target_bytes(b"http://[::1]:99999/bad-port").is_err());
        assert!(parse_target_bytes(b"http://example.com/bad%2Gpct").is_err());

        // Byte-Range boundary cases: <16B, 16..=38B, >38B, >64B, OWS, suffix & open ranges
        let range_cases: &[(&[u8], &[ByteRangeSpec])] = &[
            (b"bytes=0-1", &[ByteRangeSpec::FromTo(0, 1)]),
            (b"bytes=0-499, 500-999", &[ByteRangeSpec::FromTo(0, 499), ByteRangeSpec::FromTo(500, 999)]),
            (
                b"bytes=0-0, 10-20, 30-40, 50-60, 70-80, 90-100, 110-, -500",
                &[
                    ByteRangeSpec::FromTo(0, 0),
                    ByteRangeSpec::FromTo(10, 20),
                    ByteRangeSpec::FromTo(30, 40),
                    ByteRangeSpec::FromTo(50, 60),
                    ByteRangeSpec::FromTo(70, 80),
                    ByteRangeSpec::FromTo(90, 100),
                    ByteRangeSpec::From(110),
                    ByteRangeSpec::Suffix(500),
                ],
            ),
            (b"bytes= \t 123456789012-123456789999 \t , \t 0-999999999999999999 \t ", &[ByteRangeSpec::FromTo(123456789012, 123456789999), ByteRangeSpec::FromTo(0, 999999999999999999)]),
        ];
        for &(raw, expected) in range_cases {
            let mut out = [ByteRangeSpec::From(0); 16];
            let n = parse_byte_ranges_into(raw, &mut out).expect("valid range");
            assert_eq!(&out[..n], expected, "range: {:?}", raw);
        }
        let mut out = [ByteRangeSpec::From(0); 4];
        assert!(parse_byte_ranges_into(b"bytes=10-5", &mut out).is_err());
        assert!(parse_byte_ranges_into(b"bytes=0-1, bad", &mut out).is_err());
    });
}

#[test]
fn span_config_leniency_and_diagnostics_parity() {
    let folded_resp = b"HTTP/1.1 200 OK\r\nX-Fold: a\r\n b\r\n\r\n";
    let cfg = span::SpanConfig::new().with_allow_obsolete_multiline_headers_in_responses(true);
    run_for_all_tiers(|| {
        let mut resp = Response::default();
        assert_eq!(span::parse_response_with_config(folded_resp, &mut resp, &cfg), Ok(folded_resp.len()));
        assert_eq!(resp.get_header(folded_resp, b"X-Fold"), Some(&b"a\r\n b"[..]));
    });
}
