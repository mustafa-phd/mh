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
            Self { prev: marbhttp_header::__set_simd_tier_cap(cap), _lock: lock }
        }
    }
    impl Drop for TierGuard {
        fn drop(&mut self) {
            marbhttp_header::__set_simd_tier_cap(self.prev);
        }
    }
    let base = {
        let _g = TierGuard::new(0);
        f()
    };
    for cap in [1u8, 3u8, 7u8] {
        let _g = TierGuard::new(cap);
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

fn assert_req_matches_plain(raw: &[u8], cfg: &SecureConfig, plain: &Request) -> Result<SecureStatus, SecureError> {
    let mut req = Request::default();
    let res = parse_request_secure(raw, &mut req, cfg);
    let Ok(SecureStatus::Complete(out)) = res else {
        panic!("expected Complete, got {res:?}");
    };
    assert_eq!((out.consumed, req.count), (raw.len(), plain.count));
    for i in 0..req.count {
        assert_eq!(req.header_slice(raw, i), plain.header_slice(raw, i));
    }
    res
}

#[test]
fn underscore_headers_strict_rejected_and_lenient_accepted_all_positions() {
    let long_us_name: Vec<u8> = [b"X-".as_slice(), &[b'a'; 70], b"_Tail"].concat();
    let cases = [
        b"GET / HTTP/1.1\r\nX_A: 1\r\n\r\n".to_vec(),
        b"GET /ok HTTP/1.1\r\nHost: ex.com\r\nX_Mid: val\r\n\r\n".to_vec(),
        build_padded_req(&[(b"_Lead", b"1", b"\r\n"), (b"Host", b"api.example.com", b"\r\n"), (b"Accept", b"application/json", b"\r\n"), (b"User-Agent", b"marb-test/1.0", b"\r\n")], b"\r\n"),
        build_padded_req(&[(b"Host", b"api.example.com", b"\r\n"), (b"User-Agent", b"marb-test/1.0 (linux-x86_64)", b"\r\n"), (b"X_Mid_Header", b"middle-value", b"\r\n"), (b"Content-Length", b"0", b"\r\n")], b"\r\n"),
        build_padded_req(&[(b"Host", b"api.example.com", b"\r\n"), (b"Accept", b"text/plain, application/json", b"\r\n"), (b"X-Pad", b"0123456789abcdef0123456789abcdef", b"\r\n"), (b"X_Last", b"end", b"\r\n")], b"\r\n"),
        build_padded_req(&[(b"Host", b"api.example.com", b"\r\n"), (&long_us_name, b"long-ok", b"\r\n"), (b"Connection", b"keep-alive", b"\r\n")], b"\r\n"),
    ];
    let lenient_cfg = SecureConfig::new().with_strict_no_underscores(false);
    for (idx, raw) in cases.iter().enumerate() {
        with_all_tiers(&format!("underscore_req_{idx}"), || {
            let (mut req_plain, mut req_strict) = (Request::default(), Request::default());
            let plain = parse_request(raw, &mut req_plain);
            let strict_res = parse_request_secure_default(raw, &mut req_strict);
            assert_eq!(plain, Ok(raw.len()));
            let len_res = if idx == 0 {
                assert!(matches!(strict_res, Err(SecureError::UnderscoreInHeaderName | SecureError::MissingHost)));
                let r = parse_request_secure(raw, &mut Request::default(), &lenient_cfg);
                assert_eq!(r, Err(SecureError::MissingHost));
                r
            } else {
                assert_eq!(strict_res, Err(SecureError::UnderscoreInHeaderName));
                assert_req_matches_plain(raw, &lenient_cfg, &req_plain)
            };
            (plain, req_plain.count, strict_res, len_res)
        });
    }
    let smuggling = build_padded_req(&[(b"Host", b"api.example.com", b"\r\n"), (b"X-Pad", b"0123456789abcdef0123456789abcdef", b"\r\n"), (b"Content_Length", b"5", b"\r\n")], b"\r\n");
    with_all_tiers("underscore_smuggling_content_length", || {
        let res = parse_request_secure(&smuggling, &mut Request::default(), &lenient_cfg);
        assert_eq!(res, Err(SecureError::UnderscoreInHeaderName));
        res
    });
}

#[test]
fn bare_lf_headers_strict_rejected_and_lenient_accepted_including_with_underscore() {
    let long_us_name: Vec<u8> = [b"X-".as_slice(), &[b'b'; 70], b"_AfterLf"].concat();
    let cases = [
        b"GET /lf-reqline HTTP/1.1\nHost: api.example.com\r\nAccept: */*\r\nX-Pad: 0123456789abcdef\r\n\r\n".to_vec(),
        b"GET /lf32 HTTP/1.1\r\nHost: ex.com\nX-A: 1\r\n\r\n".to_vec(),
        build_padded_req(
            &[(b"Host", b"api.example.com", b"\r\n"), (b"User-Agent", b"marb-test/1.0", b"\n"), (b"Accept", b"application/json", b"\r\n"), (b"X-Trace", b"0123456789abcdef0123456789abcdef", b"\r\n")],
            b"\r\n",
        ),
        build_padded_req(&[(b"Host", b"api.example.com", b"\r\n"), (b"X-Pad", b"0123456789abcdef0123456789abcdef", b"\r\n"), (b"Connection", b"keep-alive", b"\n")], b"\n"),
        build_padded_req(&[(b"Host", b"api.example.com", b"\n"), (b"Accept", b"application/json", b"\r\n"), (b"X_After_Lf", b"ok", b"\r\n"), (b"X-Tail", b"0123456789abcdef", b"\r\n")], b"\r\n"),
        build_padded_req(&[(b"Host", b"api.example.com", b"\n"), (&long_us_name, b"ok", b"\r\n"), (b"Connection", b"keep-alive", b"\r\n")], b"\r\n"),
        build_padded_req(&[(b"Host", b"api.example.com", b"\r\n"), (b"X_Before_Lf", b"ok", b"\r\n"), (b"X-Pad", b"0123456789abcdef0123456789abcdef", b"\n"), (b"Connection", b"keep-alive", b"\r\n")], b"\r\n"),
    ];
    let lf_only_cfg = SecureConfig::new().with_strict_crlf(false);
    let both_cfg = SecureConfig::new().with_strict_crlf(false).with_strict_no_underscores(false);
    for (idx, raw) in cases.iter().enumerate() {
        with_all_tiers(&format!("bare_lf_req_{idx}"), || {
            let mut req_plain = Request::default();
            assert_eq!(parse_request(raw, &mut req_plain), Ok(raw.len()));
            let strict_res = parse_request_secure_default(raw, &mut Request::default());
            assert!(matches!(strict_res, Err(SecureError::BareLineEnding | SecureError::UnderscoreInHeaderName)));
            let lf_res = if idx >= 4 {
                let r = parse_request_secure(raw, &mut Request::default(), &lf_only_cfg);
                assert_eq!(r, Err(SecureError::UnderscoreInHeaderName));
                r
            } else {
                assert_req_matches_plain(raw, &lf_only_cfg, &req_plain)
            };
            let both_res = assert_req_matches_plain(raw, &both_cfg, &req_plain);
            (req_plain.count, strict_res, lf_res, both_res)
        });
    }
    let bare_cr = b"GET /cr HTTP/1.1\r\nHost: api.example.com\rAccept: */*\r\n\r\n";
    assert_eq!(
        (parse_request(bare_cr, &mut Request::default()), parse_request_secure(bare_cr, &mut Request::default(), &both_cfg)),
        (Err(Error::Invalid), Err(SecureError::Parse(marbhttp_header::span::ParseError::Invalid)))
    );
}

#[test]
fn relaxed_header_values_accepted_with_config_and_rejected_strict() {
    let (relaxed_cfg, strict_cfg) = (SpanConfig::new().with_allow_relaxed_header_values(true), SpanConfig::new());
    for b in (0x01u8..=0x08).chain([0x0b, 0x0c]).chain(0x0e..=0x1f).chain([0x7f]) {
        let raw = [b"GET /relaxed HTTP/1.1\r\nHost: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-Ctrl:  ".as_slice(), &[b], b"mid", &[b], b"\t \r\nX-After: ok\r\n\r\n"].concat();
        assert_eq!((parse_request(&raw, &mut Request::default()), parse_request_with_config(&raw, &mut Request::default(), &strict_cfg)), (Err(Error::Invalid), Err(Error::Invalid)));
        let mut req_rel = Request::default();
        assert_eq!(parse_request_with_config(&raw, &mut req_rel, &relaxed_cfg), Ok(raw.len()));
        assert_eq!((req_rel.count, req_rel.get_header(&raw, b"X-Ctrl"), req_rel.get_header(&raw, b"X-After")), (4, Some([b, b'm', b'i', b'd', b].as_slice()), Some(b"ok".as_slice())));
    }
    for bad in [
        b"GET /nul HTTP/1.1\r\nHost: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-Nul: a\x00b\r\n\r\n".as_slice(),
        b"GET /cr HTTP/1.1\r\nHost: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-Cr: a\rb\r\n\r\n",
    ] {
        assert_eq!(parse_request_with_config(bad, &mut Request::default(), &relaxed_cfg), Err(Error::Invalid));
    }
    let hdr_block = b"Host: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-Rel: a\x0bb\x7fc\r\nX-End: done\r\n\r\n";
    let resp_raw = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-Rel: a\x0bb\x7fc\r\nServer: marb\r\n\r\n";
    let resp_sec_cfg = SecureConfig::new().with_allow_relaxed_header_values(true);
    with_all_tiers("relaxed_headers_and_resp", || {
        let mut hs = [Header::default(); 16];
        assert_eq!(parse_headers(hdr_block, &mut hs), Err(Error::Invalid));
        let hres = parse_headers_with_config(hdr_block, &mut hs, &relaxed_cfg);
        assert_eq!((hres, hs[2].value.as_slice(hdr_block)), (Ok((hdr_block.len(), 4)), b"a\x0bb\x7fc".as_slice()));
        assert_eq!(
            (parse_response(resp_raw, &mut Response::default()), parse_response_secure_default(resp_raw, &mut Response::default())),
            (Err(Error::Invalid), Err(SecureError::Parse(marbhttp_header::span::ParseError::Invalid)))
        );
        let mut resp_r = Response::default();
        let rres = parse_response_with_config(resp_raw, &mut resp_r, &relaxed_cfg);
        assert_eq!((rres, resp_r.get_header(resp_raw, b"X-Rel")), (Ok(resp_raw.len()), Some(b"a\x0bb\x7fc".as_slice())));
        let sres = parse_response_secure(resp_raw, &mut Response::default(), &resp_sec_cfg);
        assert!(matches!(sres, Ok(SecureResponseStatus::Complete(o)) if o.consumed == resp_raw.len() && o.content_length == Some(4)));
        (hres, rres, sres)
    });
}

#[test]
fn span_config_non_relaxed_leniencies_interleaved_and_resumed() {
    let resp_raw = b"HTTP/1.1  200   OK\r\nDate: Tue, 29 Dec 2026 12:00:00 GMT\r\nX-Pad-Before: 0123456789abcdef0123456789abcdef\r\nServer : upstream/1.0\r\nX-Fold: part1\r\n part2\r\nX-Pad-After: fedcba9876543210fedcba9876543210\r\nContent-Length: 0\r\n\r\n";
    let resp_cfg = SpanConfig::new().with_allow_multiple_spaces_in_response_status_delimiters(true).with_allow_spaces_after_header_name_in_responses(true).with_allow_obsolete_multiline_headers_in_responses(true);
    with_all_tiers("span_cfg_resp_interleaved", || {
        let mut r = Response::default();
        assert_eq!(parse_response_with_config(resp_raw, &mut r, &resp_cfg), Ok(resp_raw.len()));
        assert_eq!(
            (r.code, r.reason_slice(resp_raw), r.count, r.get_header(resp_raw, b"Server"), r.get_header(resp_raw, b"X-Fold"), r.get_header(resp_raw, b"Content-Length")),
            (200, b"OK".as_slice(), 6, Some(b"upstream/1.0".as_slice()), Some(b"part1\r\n part2".as_slice()), Some(b"0".as_slice()))
        );
        let (mut rr, mut cur) = (Response::default(), ParseCursor::new());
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

    let ign_req = b"GET /ign HTTP/1.1\r\nHost: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nBad Header Line\r\n\r\n";
    let mut r2 = RequestN::<2>::default();
    assert_eq!((parse_request_with_config(ign_req, &mut r2, &SpanConfig::new().with_ignore_invalid_headers_in_requests(true)), r2.count), (Ok(ign_req.len()), 2));

    let lead_sp_req = b"GET  /sp  HTTP/1.1\r\n  Host: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-Rel: a\x0bb\r\n\r\n";
    let lead_cfg = SpanConfig::new().with_allow_multiple_spaces_in_request_line_delimiters(true).with_allow_space_before_first_header_name(true).with_allow_relaxed_header_values(true);
    let (mut req, mut cur) = (RequestN::<8>::default(), ParseCursor::new());
    for split in [21usize, 60] {
        assert_eq!(parse_request_resume_with_config(&lead_sp_req[..split], &mut req, &mut cur, &lead_cfg), Err(Error::Incomplete));
    }
    assert_eq!((parse_request_resume_with_config(lead_sp_req, &mut req, &mut cur, &lead_cfg), req.count, req.get_header(lead_sp_req, b"X-Rel")), (Ok(lead_sp_req.len()), 3, Some(b"a\x0bb".as_slice())));

    let resp_us_lf = b"HTTP/1.1 200 OK\r\nContent-Length: 0\nX_Custom_Resp: 123\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\n\r\n";
    let mut resp_n = ResponseN::<16>::default();
    assert!(
        matches!(parse_response_secure(resp_us_lf, &mut resp_n, &SecureConfig::new().with_strict_crlf(false).with_strict_no_underscores(false)), Ok(SecureResponseStatus::Complete(o)) if o.consumed == resp_us_lf.len())
    );
    assert!(matches!(parse_response_secure_default(resp_us_lf, &mut resp_n), Err(SecureError::BareLineEnding | SecureError::UnderscoreInHeaderName)));
}

#[test]
fn underscore_headers_across_simd_block_boundaries() {
    let lenient_cfg = SecureConfig::new().with_strict_no_underscores(false);
    let both_cfg = SecureConfig::new().with_strict_crlf(false).with_strict_no_underscores(false);
    for prefix_len in [0usize, 1, 14, 15, 16, 17, 30, 31, 32, 33, 62, 63, 64, 65, 70, 79] {
        for suffix_len in [0usize, 1, 3, 7, 16] {
            let name = [vec![b'a'; prefix_len].as_slice(), b"_", &vec![b'b'; suffix_len]].concat();
            let req_raw = build_padded_req(&[(b"Host", b"api.example.com", b"\r\n"), (&name, b"boundary-val", b"\r\n"), (b"Connection", b"keep-alive", b"\r\n")], b"\r\n");
            with_all_tiers(&format!("us_boundary_req_p{prefix_len}_s{suffix_len}"), || {
                let mut req_plain = Request::default();
                assert_eq!(parse_request(&req_raw, &mut req_plain), Ok(req_raw.len()));
                let strict_res = parse_request_secure_default(&req_raw, &mut Request::default());
                assert_eq!(strict_res, Err(SecureError::UnderscoreInHeaderName));
                let len_res = assert_req_matches_plain(&req_raw, &lenient_cfg, &req_plain);
                (req_plain.count, strict_res, len_res)
            });
        }
    }
    let multi_us: Vec<u8> = [b"X-".as_slice(), &[b'a'; 20], b"_", &[b'b'; 45], b"_End"].concat();
    let req_multi = build_padded_req(&[(b"Host", b"api.example.com", b"\n"), (&multi_us, b"multi-ok", b"\r\n"), (b"Accept", b"*/*", b"\r\n")], b"\r\n");
    let resp_multi = [b"HTTP/1.1 200 OK\r\nContent-Length: 0\n".as_slice(), &multi_us, b": resp-multi-ok\r\nServer: marb\r\n\r\n"].concat();
    with_all_tiers("us_boundary_multi_req_and_resp", || {
        let (mut req, mut resp) = (Request::default(), Response::default());
        let rres = parse_request_secure(&req_multi, &mut req, &both_cfg);
        assert!(matches!(rres, Ok(SecureStatus::Complete(o)) if o.consumed == req_multi.len()));
        assert_eq!(req.get_header(&req_multi, &multi_us), Some(b"multi-ok".as_slice()));
        assert!(matches!(parse_response_secure_default(&resp_multi, &mut Response::default()), Err(SecureError::BareLineEnding | SecureError::UnderscoreInHeaderName)));
        let sres = parse_response_secure(&resp_multi, &mut resp, &both_cfg);
        assert!(matches!(sres, Ok(SecureResponseStatus::Complete(o)) if o.consumed == resp_multi.len()));
        assert_eq!(resp.get_header(&resp_multi, &multi_us), Some(b"resp-multi-ok".as_slice()));
        (rres, sres)
    });
}
