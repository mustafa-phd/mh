use marbhttp_header::span::{
    parse_headers, parse_headers_with_config, parse_request, parse_request_resume_with_config, parse_request_secure, parse_request_secure_default, parse_request_with_config, parse_response,
    parse_response_resume_with_config, parse_response_secure, parse_response_secure_default, parse_response_with_config, Error, Header, ParseCursor, Request, RequestN, Response, ResponseN, SecureConfig, SecureError,
    SecureResponseStatus, SecureStatus, SpanConfig,
};

#[cfg(feature = "simd-tier-override")]
fn with_all_tiers<T: PartialEq + core::fmt::Debug>(label: &str, f: impl Fn() -> T) {
    use std::sync::{Mutex, MutexGuard};

    static LOCK: Mutex<()> = Mutex::new(());

    struct TierGuard {
        prev: u8,
        _lock: MutexGuard<'static, ()>,
    }

    impl TierGuard {
        fn new(cap: u8) -> Self {
            let lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let prev = marbhttp_header::__set_simd_tier_cap(cap);
            Self { prev, _lock: lock }
        }
    }

    impl Drop for TierGuard {
        fn drop(&mut self) {
            marbhttp_header::__set_simd_tier_cap(self.prev);
        }
    }

    let base = {
        let _guard = TierGuard::new(0);
        f()
    };
    for cap in [1u8, 3u8, 7u8] {
        let _guard = TierGuard::new(cap);
        assert_eq!(f(), base, "{label}: SIMD tier cap={cap} diverged from scalar baseline");
    }
}

#[cfg(not(feature = "simd-tier-override"))]
fn with_all_tiers<T: PartialEq + core::fmt::Debug>(label: &str, f: impl Fn() -> T) {
    assert_eq!(f(), f(), "{label}: non-deterministic result");
}

fn build_padded_req(headers: &[(&[u8], &[u8], &[u8])], tail_eol: &[u8]) -> Vec<u8> {
    let mut out = b"GET /api/v1/resource HTTP/1.1\r\n".to_vec();
    for (name, val, eol) in headers {
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(val);
        out.extend_from_slice(eol);
    }
    out.extend_from_slice(tail_eol);
    out
}

#[test]
fn underscore_headers_strict_rejected_and_lenient_accepted_all_positions() {
    let long_us_name: Vec<u8> = [b"X-".as_slice(), &[b'a'; 70], b"_Tail"].concat();
    let cases: Vec<Vec<u8>> = vec![
        // < 32B
        b"GET / HTTP/1.1\r\nX_A: 1\r\n\r\n".to_vec(),
        // 32..64B (AVX2-32 path)
        b"GET /ok HTTP/1.1\r\nHost: ex.com\r\nX_Mid: val\r\n\r\n".to_vec(),
        // >= 64B (AVX2-64 path): underscore in first header
        build_padded_req(&[(b"_Lead", b"1", b"\r\n"), (b"Host", b"api.example.com", b"\r\n"), (b"Accept", b"application/json", b"\r\n"), (b"User-Agent", b"marb-test/1.0", b"\r\n")], b"\r\n"),
        // >= 64B: underscore in middle header
        build_padded_req(&[(b"Host", b"api.example.com", b"\r\n"), (b"User-Agent", b"marb-test/1.0 (linux-x86_64)", b"\r\n"), (b"X_Mid_Header", b"middle-value", b"\r\n"), (b"Content-Length", b"0", b"\r\n")], b"\r\n"),
        // >= 64B: underscore in last header
        build_padded_req(&[(b"Host", b"api.example.com", b"\r\n"), (b"Accept", b"text/plain, application/json", b"\r\n"), (b"X-Pad", b"0123456789abcdef0123456789abcdef", b"\r\n"), (b"X_Last", b"end", b"\r\n")], b"\r\n"),
        // >= 64B: underscore after 64-byte header name boundary
        build_padded_req(&[(b"Host", b"api.example.com", b"\r\n"), (&long_us_name, b"long-ok", b"\r\n"), (b"Connection", b"keep-alive", b"\r\n")], b"\r\n"),
    ];

    let lenient_cfg = SecureConfig::new().with_strict_no_underscores(false);
    for (idx, raw) in cases.iter().enumerate() {
        with_all_tiers(&format!("underscore_req_{idx}"), || {
            let mut req_plain = Request::default();
            let plain = parse_request(raw, &mut req_plain);
            assert_eq!(plain, Ok(raw.len()), "plain parse failed at idx={idx}");

            let mut req_strict = Request::default();
            let strict_res = parse_request_secure_default(raw, &mut req_strict);
            if idx == 0 {
                assert!(matches!(strict_res, Err(SecureError::UnderscoreInHeaderName | SecureError::MissingHost)));
            } else {
                assert_eq!(strict_res, Err(SecureError::UnderscoreInHeaderName), "strict must reject underscore at idx={idx}");
            }

            let mut req_len = Request::default();
            let len_res = parse_request_secure(raw, &mut req_len, &lenient_cfg);
            if idx == 0 {
                assert_eq!(len_res, Err(SecureError::MissingHost));
            } else {
                let Ok(SecureStatus::Complete(out)) = len_res else {
                    panic!("lenient secure parse failed at idx={idx}: {len_res:?}");
                };
                assert_eq!(out.consumed, raw.len());
                assert_eq!(req_len.count, req_plain.count);
                for i in 0..req_len.count {
                    assert_eq!(req_len.header_slice(raw, i), req_plain.header_slice(raw, i));
                }
            }
            (plain, req_plain.count, strict_res, len_res)
        });
    }

    // Security-sensitive underscore lookalikes (e.g. Content_Length) must ALWAYS be rejected even when strict_no_underscores is false
    let smuggling = build_padded_req(&[(b"Host", b"api.example.com", b"\r\n"), (b"X-Pad", b"0123456789abcdef0123456789abcdef", b"\r\n"), (b"Content_Length", b"5", b"\r\n")], b"\r\n");
    with_all_tiers("underscore_smuggling_content_length", || {
        let mut req = Request::default();
        let res = parse_request_secure(&smuggling, &mut req, &lenient_cfg);
        assert_eq!(res, Err(SecureError::UnderscoreInHeaderName));
        res
    });
}

#[test]
fn bare_lf_headers_strict_rejected_and_lenient_accepted_including_with_underscore() {
    let long_us_name: Vec<u8> = [b"X-".as_slice(), &[b'b'; 70], b"_AfterLf"].concat();
    let cases: Vec<Vec<u8>> = vec![
        // Bare LF on request line
        b"GET /lf-reqline HTTP/1.1\nHost: api.example.com\r\nAccept: */*\r\nX-Pad: 0123456789abcdef\r\n\r\n".to_vec(),
        // Bare LF on first header (32..64B)
        b"GET /lf32 HTTP/1.1\r\nHost: ex.com\nX-A: 1\r\n\r\n".to_vec(),
        // Bare LF on middle header (>=64B), NO underscore
        build_padded_req(
            &[(b"Host", b"api.example.com", b"\r\n"), (b"User-Agent", b"marb-test/1.0", b"\n"), (b"Accept", b"application/json", b"\r\n"), (b"X-Trace", b"0123456789abcdef0123456789abcdef", b"\r\n")],
            b"\r\n",
        ),
        // Bare LF on last header and final blank line (>=64B)
        build_padded_req(&[(b"Host", b"api.example.com", b"\r\n"), (b"X-Pad", b"0123456789abcdef0123456789abcdef", b"\r\n"), (b"Connection", b"keep-alive", b"\n")], b"\n"),
        // Bare LF BEFORE underscore (triggers bare-LF continuation then in-place underscore switch)
        build_padded_req(&[(b"Host", b"api.example.com", b"\n"), (b"Accept", b"application/json", b"\r\n"), (b"X_After_Lf", b"ok", b"\r\n"), (b"X-Tail", b"0123456789abcdef", b"\r\n")], b"\r\n"),
        // Bare LF BEFORE long-name underscore (>64B name)
        build_padded_req(&[(b"Host", b"api.example.com", b"\n"), (&long_us_name, b"ok", b"\r\n"), (b"Connection", b"keep-alive", b"\r\n")], b"\r\n"),
        // Underscore BEFORE bare LF (triggers underscore continuation then tracks bare LF)
        build_padded_req(&[(b"Host", b"api.example.com", b"\r\n"), (b"X_Before_Lf", b"ok", b"\r\n"), (b"X-Pad", b"0123456789abcdef0123456789abcdef", b"\n"), (b"Connection", b"keep-alive", b"\r\n")], b"\r\n"),
    ];

    let lf_only_cfg = SecureConfig::new().with_strict_crlf(false);
    let both_cfg = SecureConfig::new().with_strict_crlf(false).with_strict_no_underscores(false);

    for (idx, raw) in cases.iter().enumerate() {
        let has_us = idx >= 4;
        with_all_tiers(&format!("bare_lf_req_{idx}"), || {
            let mut req_plain = Request::default();
            assert_eq!(parse_request(raw, &mut req_plain), Ok(raw.len()));

            let mut req_strict = Request::default();
            let strict_res = parse_request_secure_default(raw, &mut req_strict);
            assert!(matches!(strict_res, Err(SecureError::BareLineEnding | SecureError::UnderscoreInHeaderName)), "strict must reject bare LF at idx={idx}, got {strict_res:?}");

            let mut req_lf = Request::default();
            let lf_res = parse_request_secure(raw, &mut req_lf, &lf_only_cfg);
            if has_us {
                assert_eq!(lf_res, Err(SecureError::UnderscoreInHeaderName), "strict_no_underscores must still reject underscore after bare LF at idx={idx}");
            } else {
                let Ok(SecureStatus::Complete(out)) = lf_res else {
                    panic!("lf-lenient secure parse failed at idx={idx}: {lf_res:?}");
                };
                assert_eq!(out.consumed, raw.len());
                assert_eq!(req_lf.count, req_plain.count);
            }

            let mut req_both = Request::default();
            let both_res = parse_request_secure(raw, &mut req_both, &both_cfg);
            let Ok(SecureStatus::Complete(out)) = both_res else {
                panic!("both-lenient secure parse failed at idx={idx}: {both_res:?}");
            };
            assert_eq!(out.consumed, raw.len());
            assert_eq!(req_both.count, req_plain.count);
            for i in 0..req_both.count {
                assert_eq!(req_both.header_slice(raw, i), req_plain.header_slice(raw, i));
            }
            (req_plain.count, strict_res, lf_res, both_res)
        });
    }

    // Bare CR must always be rejected even with strict_crlf(false)
    let bare_cr = b"GET /cr HTTP/1.1\r\nHost: api.example.com\rAccept: */*\r\n\r\n";
    let mut req = Request::default();
    assert_eq!(parse_request(bare_cr, &mut req), Err(Error::Invalid));
    assert_eq!(parse_request_secure(bare_cr, &mut req, &both_cfg), Err(SecureError::Parse(marbhttp_header::span::ParseError::Invalid)));
}

#[test]
fn relaxed_header_values_accepted_with_config_and_rejected_strict() {
    let relaxed_cfg = SpanConfig::new().with_allow_relaxed_header_values(true);
    let strict_cfg = SpanConfig::new();

    // Test every permitted relaxed control byte (0x01..=0x08, 0x0b, 0x0c, 0x0e..=0x1f, 0x7f)
    for b in (0x01u8..=0x08).chain([0x0b, 0x0c]).chain(0x0e..=0x1f).chain([0x7f]) {
        let mut raw = b"GET /relaxed HTTP/1.1\r\nHost: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-Ctrl:  ".to_vec();
        raw.push(b);
        raw.extend_from_slice(b"mid");
        raw.push(b);
        raw.extend_from_slice(b"\t \r\nX-After: ok\r\n\r\n");

        let mut req_strict = Request::default();
        assert_eq!(parse_request(&raw, &mut req_strict), Err(Error::Invalid), "strict must reject control byte {b:#04x}");
        assert_eq!(parse_request_with_config(&raw, &mut req_strict, &strict_cfg), Err(Error::Invalid));

        let mut req_rel = Request::default();
        assert_eq!(parse_request_with_config(&raw, &mut req_rel, &relaxed_cfg), Ok(raw.len()), "relaxed must accept control byte {b:#04x}");
        assert_eq!(req_rel.count, 4);
        // Leading/trailing spaces/tabs trimmed, but leading/trailing control byte MUST be preserved!
        let expected_val = [b, b'm', b'i', b'd', b];
        assert_eq!(req_rel.get_header(&raw, b"X-Ctrl"), Some(expected_val.as_slice()), "control byte {b:#04x} must not be OWS-trimmed");
        assert_eq!(req_rel.get_header(&raw, b"X-After"), Some(b"ok".as_slice()));
    }

    // NUL (0x00) and bare CR must still be rejected even with allow_relaxed_header_values(true)
    let nul_req = b"GET /nul HTTP/1.1\r\nHost: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-Nul: a\x00b\r\n\r\n";
    let cr_req = b"GET /cr HTTP/1.1\r\nHost: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-Cr: a\rb\r\n\r\n";
    let mut req = Request::default();
    assert_eq!(parse_request_with_config(nul_req, &mut req, &relaxed_cfg), Err(Error::Invalid));
    assert_eq!(parse_request_with_config(cr_req, &mut req, &relaxed_cfg), Err(Error::Invalid));

    // Also test standalone header block and response secure with relaxed bytes across all SIMD tiers
    let hdr_block = b"Host: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-Rel: a\x0bb\x7fc\r\nX-End: done\r\n\r\n";
    let resp_raw = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-Rel: a\x0bb\x7fc\r\nServer: marb\r\n\r\n";
    let resp_sec_cfg = SecureConfig::new().with_allow_relaxed_header_values(true);

    with_all_tiers("relaxed_headers_and_resp", || {
        let mut hs = [Header::default(); 16];
        assert_eq!(parse_headers(hdr_block, &mut hs), Err(Error::Invalid));
        let hres = parse_headers_with_config(hdr_block, &mut hs, &relaxed_cfg);
        assert_eq!(hres, Ok((hdr_block.len(), 4)));
        assert_eq!(hs[2].value.as_slice(hdr_block), b"a\x0bb\x7fc");

        let mut resp_s = Response::default();
        assert_eq!(parse_response(resp_raw, &mut resp_s), Err(Error::Invalid));
        assert_eq!(parse_response_secure_default(resp_raw, &mut resp_s), Err(SecureError::Parse(marbhttp_header::span::ParseError::Invalid)));

        let mut resp_r = Response::default();
        let rres = parse_response_with_config(resp_raw, &mut resp_r, &relaxed_cfg);
        assert_eq!(rres, Ok(resp_raw.len()));
        assert_eq!(resp_r.get_header(resp_raw, b"X-Rel"), Some(b"a\x0bb\x7fc".as_slice()));

        let mut resp_sec = Response::default();
        let sres = parse_response_secure(resp_raw, &mut resp_sec, &resp_sec_cfg);
        assert!(matches!(sres, Ok(SecureResponseStatus::Complete(o)) if o.consumed == resp_raw.len() && o.content_length == Some(4)));
        (hres, rres, sres)
    });
}

#[test]
fn span_config_non_relaxed_leniencies_interleaved_and_resumed() {
    // Response with space after header name + obs-fold + normal headers before and after (>64B)
    let resp_raw = concat!(
        "HTTP/1.1  200   OK\r\n",
        "Date: Tue, 29 Dec 2026 12:00:00 GMT\r\n",
        "X-Pad-Before: 0123456789abcdef0123456789abcdef\r\n",
        "Server : upstream/1.0\r\n",
        "X-Fold: part1\r\n",
        " part2\r\n",
        "X-Pad-After: fedcba9876543210fedcba9876543210\r\n",
        "Content-Length: 0\r\n",
        "\r\n"
    )
    .as_bytes();
    let resp_cfg = SpanConfig::new().with_allow_multiple_spaces_in_response_status_delimiters(true).with_allow_spaces_after_header_name_in_responses(true).with_allow_obsolete_multiline_headers_in_responses(true);

    with_all_tiers("span_cfg_resp_interleaved", || {
        let mut r = Response::default();
        assert_eq!(parse_response_with_config(resp_raw, &mut r, &resp_cfg), Ok(resp_raw.len()));
        assert_eq!(r.code, 200);
        assert_eq!(r.reason_slice(resp_raw), b"OK");
        assert_eq!(r.count, 6);
        assert_eq!(r.get_header(resp_raw, b"Server"), Some(b"upstream/1.0".as_slice()));
        assert_eq!(r.get_header(resp_raw, b"X-Fold"), Some(b"part1\r\n part2".as_slice()));
        assert_eq!(r.get_header(resp_raw, b"Content-Length"), Some(b"0".as_slice()));

        // Resumable split across chunks
        let mut rr = Response::default();
        let mut cur = ParseCursor::new();
        for split in [10usize, 45, 95, resp_raw.len() - 5] {
            assert_eq!(parse_response_resume_with_config(&resp_raw[..split], &mut rr, &mut cur, &resp_cfg), Err(Error::Incomplete));
        }
        assert_eq!(parse_response_resume_with_config(resp_raw, &mut rr, &mut cur, &resp_cfg), Ok(resp_raw.len()));
        assert_eq!(rr.count, r.count);
        for i in 0..r.count {
            assert_eq!(rr.header_slice(resp_raw, i), r.header_slice(resp_raw, i));
        }
        r.count
    });

    // Request with ignore_invalid_headers_in_requests at exact header capacity (N=2)
    let ign_req = b"GET /ign HTTP/1.1\r\nHost: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nBad Header Line\r\n\r\n";
    let ign_cfg = SpanConfig::new().with_ignore_invalid_headers_in_requests(true);
    let mut r2 = RequestN::<2>::default();
    assert_eq!(parse_request_with_config(ign_req, &mut r2, &ign_cfg), Ok(ign_req.len()));
    assert_eq!(r2.count, 2);

    // Resumable request with allow_relaxed_header_values + allow_space_before_first_header_name
    let lead_sp_req = b"GET  /sp  HTTP/1.1\r\n  Host: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-Rel: a\x0bb\r\n\r\n";
    let lead_cfg = SpanConfig::new().with_allow_multiple_spaces_in_request_line_delimiters(true).with_allow_space_before_first_header_name(true).with_allow_relaxed_header_values(true);
    let mut req = RequestN::<8>::default();
    let mut cur = ParseCursor::new();
    assert_eq!(parse_request_resume_with_config(&lead_sp_req[..21], &mut req, &mut cur, &lead_cfg), Err(Error::Incomplete));
    assert_eq!(parse_request_resume_with_config(&lead_sp_req[..60], &mut req, &mut cur, &lead_cfg), Err(Error::Incomplete));
    assert_eq!(parse_request_resume_with_config(lead_sp_req, &mut req, &mut cur, &lead_cfg), Ok(lead_sp_req.len()));
    assert_eq!(req.count, 3);
    assert_eq!(req.get_header(lead_sp_req, b"X-Rel"), Some(b"a\x0bb".as_slice()));

    // Response secure with underscore & bare LF
    let resp_us_lf = b"HTTP/1.1 200 OK\r\nContent-Length: 0\nX_Custom_Resp: 123\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\n\r\n";
    let resp_both_cfg = SecureConfig::new().with_strict_crlf(false).with_strict_no_underscores(false);
    let mut resp_n = ResponseN::<16>::default();
    assert!(matches!(parse_response_secure(resp_us_lf, &mut resp_n, &resp_both_cfg), Ok(SecureResponseStatus::Complete(o)) if o.consumed == resp_us_lf.len()));
    assert!(matches!(parse_response_secure_default(resp_us_lf, &mut resp_n), Err(SecureError::BareLineEnding | SecureError::UnderscoreInHeaderName)));
}

#[test]
fn underscore_headers_across_simd_block_boundaries() {
    let lenient_cfg = SecureConfig::new().with_strict_no_underscores(false);
    let both_cfg = SecureConfig::new().with_strict_crlf(false).with_strict_no_underscores(false);

    // Sweep prefix lengths around 16B (SSE4.2), 32B (AVX2-32), and 64B (AVX2-64 / AVX-512)
    // block boundaries, with suffix lengths that place ':' both in the same SIMD block as '_'
    // and in subsequent blocks, plus multiple underscores in a single long header name.
    for prefix_len in [0usize, 1, 14, 15, 16, 17, 30, 31, 32, 33, 62, 63, 64, 65, 70, 79] {
        for suffix_len in [0usize, 1, 3, 7, 16] {
            let mut name = Vec::with_capacity(prefix_len + 1 + suffix_len);
            name.resize(prefix_len, b'a');
            name.push(b'_');
            name.resize(prefix_len + 1 + suffix_len, b'b');

            let req_raw = build_padded_req(&[(b"Host", b"api.example.com", b"\r\n"), (&name, b"boundary-val", b"\r\n"), (b"Connection", b"keep-alive", b"\r\n")], b"\r\n");
            with_all_tiers(&format!("us_boundary_req_p{prefix_len}_s{suffix_len}"), || {
                let mut req_plain = Request::default();
                assert_eq!(parse_request(&req_raw, &mut req_plain), Ok(req_raw.len()));

                let mut req_strict = Request::default();
                let strict_res = parse_request_secure_default(&req_raw, &mut req_strict);
                assert_eq!(strict_res, Err(SecureError::UnderscoreInHeaderName));

                let mut req_len = Request::default();
                let len_res = parse_request_secure(&req_raw, &mut req_len, &lenient_cfg);
                let Ok(SecureStatus::Complete(out)) = len_res else {
                    panic!("lenient request parse failed for p={prefix_len} s={suffix_len}: {len_res:?}");
                };
                assert_eq!(out.consumed, req_raw.len());
                assert_eq!(req_len.count, req_plain.count);
                for i in 0..req_len.count {
                    assert_eq!(req_len.header_slice(&req_raw, i), req_plain.header_slice(&req_raw, i));
                }
                (req_plain.count, strict_res, len_res)
            });
        }
    }

    // Multiple underscores in one long header name + bare LF on both request and response paths
    let multi_us: Vec<u8> = [b"X-".as_slice(), &[b'a'; 20], b"_", &[b'b'; 45], b"_End"].concat();
    let req_multi = build_padded_req(&[(b"Host", b"api.example.com", b"\n"), (&multi_us, b"multi-ok", b"\r\n"), (b"Accept", b"*/*", b"\r\n")], b"\r\n");
    let mut resp_multi = b"HTTP/1.1 200 OK\r\nContent-Length: 0\n".to_vec();
    resp_multi.extend_from_slice(&multi_us);
    resp_multi.extend_from_slice(b": resp-multi-ok\r\nServer: marb\r\n\r\n");

    with_all_tiers("us_boundary_multi_req_and_resp", || {
        let mut req = Request::default();
        let rres = parse_request_secure(&req_multi, &mut req, &both_cfg);
        let Ok(SecureStatus::Complete(ro)) = rres else {
            panic!("lenient multi-underscore request failed: {rres:?}");
        };
        assert_eq!(ro.consumed, req_multi.len());
        assert_eq!(req.get_header(&req_multi, &multi_us), Some(b"multi-ok".as_slice()));

        let mut resp_strict = Response::default();
        assert!(matches!(parse_response_secure_default(&resp_multi, &mut resp_strict), Err(SecureError::BareLineEnding | SecureError::UnderscoreInHeaderName)));

        let mut resp = Response::default();
        let sres = parse_response_secure(&resp_multi, &mut resp, &both_cfg);
        let Ok(SecureResponseStatus::Complete(so)) = sres else {
            panic!("lenient multi-underscore response failed: {sres:?}");
        };
        assert_eq!(so.consumed, resp_multi.len());
        assert_eq!(resp.get_header(&resp_multi, &multi_us), Some(b"resp-multi-ok".as_slice()));
        (rres, sres)
    });
}
