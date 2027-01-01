use core::mem::MaybeUninit;
use marbhttp_header::{
    range::{self, ByteRangeSpec, RangeError, ResolvedByteRange},
    span::{self, Header, ParseCursor, ParseError, RequestHead, RequestN, ResponseHead, ResponseN, SecureConfig, SecureError, SecureResponseStatus, SecureStatus, Span},
    uri::{self, PathNormError},
    Error as CompatError, Request as CompatRequest, Response as CompatResponse, EMPTY_HEADER,
};

use crate::tiers;
use tiers::with_all_tiers;

const SENTINEL_HDR: Header = Header { name: Span { off: 0xDEAD_BEEF, len: 0x1234 }, value: Span { off: 0xCAFE_BABE, len: 0x5678 } };

fn assert_secure_req_parity<const N: usize>(raw: &[u8], cfg: &SecureConfig, is_default: bool) {
    let mut r_sec = RequestN::<N> { count: N, headers: [SENTINEL_HDR; N], ..Default::default() };
    let res_sec = span::parse_request_secure(raw, &mut r_sec, cfg);

    if is_default {
        let mut r_def = RequestN::<N> { count: N, headers: [SENTINEL_HDR; N], ..Default::default() };
        let res_def = span::parse_request_secure_default(raw, &mut r_def);
        assert_eq!(res_def, res_sec, "parse_request_secure_default mismatch for N={N}, raw={:?}", String::from_utf8_lossy(raw));
        assert_eq!((r_def.method, r_def.path, r_def.version, r_def.count), (r_sec.method, r_sec.path, r_sec.version, r_sec.count));
        assert_eq!(r_def.headers_slice(), r_sec.headers_slice());
        for slot in &r_def.headers[r_def.count..] {
            assert_eq!(*slot, Header::default(), "stale tail header in parse_request_secure_default");
        }
    }

    let mut head_wh = RequestHead::default();
    let mut hdrs_wh = [SENTINEL_HDR; N];
    let res_wh = span::parse_request_secure_with_headers(raw, &mut head_wh, &mut hdrs_wh, cfg);
    assert_eq!(res_wh, res_sec, "parse_request_secure_with_headers mismatch for N={N}, raw={:?}", String::from_utf8_lossy(raw));

    let mut head_wu = RequestHead::default();
    let mut hdrs_wu = [MaybeUninit::<Header>::uninit(); N];
    let res_wu = span::parse_request_secure_with_uninit_headers(raw, &mut head_wu, &mut hdrs_wu, cfg);
    assert_eq!(res_wu.map(|(st, _)| st), res_sec, "parse_request_secure_with_uninit_headers mismatch for N={N}, raw={:?}", String::from_utf8_lossy(raw));
    if let Ok((_, slice_wu)) = res_wu {
        assert_eq!(slice_wu, r_sec.headers_slice());
    }

    let mut r_res1 = RequestN::<N> { count: N, headers: [SENTINEL_HDR; N], ..Default::default() };
    let res_res1 = span::parse_request_secure_resume(raw, &mut r_res1, &mut ParseCursor::new(), cfg);
    assert_eq!(res_res1, res_sec, "parse_request_secure_resume (1-shot) mismatch for N={N}, raw={:?}", String::from_utf8_lossy(raw));

    let mut r_res2 = RequestN::<N> { count: N, headers: [SENTINEL_HDR; N], ..Default::default() };
    let mut cur2 = ParseCursor::new();
    let split = raw.len() / 2;
    let res_res2 = if split > 0 && split < raw.len() {
        match span::parse_request_secure_resume(&raw[..split], &mut r_res2, &mut cur2, cfg) {
            Ok(SecureStatus::Partial) => span::parse_request_secure_resume(raw, &mut r_res2, &mut cur2, cfg),
            other => other,
        }
    } else {
        span::parse_request_secure_resume(raw, &mut r_res2, &mut cur2, cfg)
    };
    assert_eq!(res_res2, res_sec, "parse_request_secure_resume (split) mismatch for N={N}, raw={:?}", String::from_utf8_lossy(raw));

    match res_sec {
        Ok(SecureStatus::Complete(out)) => {
            assert_eq!((head_wh.method, head_wh.path, head_wh.version, head_wh.count), (r_sec.method, r_sec.path, r_sec.version, r_sec.count));
            assert_eq!((head_wu.method, head_wu.path, head_wu.version, head_wu.count), (r_sec.method, r_sec.path, r_sec.version, r_sec.count));
            assert_eq!(r_sec.headers_slice(), &hdrs_wh[..head_wh.count]);
            assert_eq!(r_sec.headers_slice(), r_res1.headers_slice());
            assert_eq!(r_sec.headers_slice(), r_res2.headers_slice());
            assert_eq!(out.header_count, r_sec.count);
            for slot in &r_sec.headers[r_sec.count..] {
                assert_eq!(*slot, Header::default(), "stale tail header in parse_request_secure");
            }
            // Cross-check against standalone parse_request + scalar reference + validate_request on strict CRLF inputs
            let mut r_plain = RequestN::<N>::default();
            if let Ok(n) = span::parse_request(raw, &mut r_plain)
                && n == out.consumed
            {
                let s_ref = tiers::scalar_parse_request_ref(raw, N).expect("scalar reference request parser should agree");
                assert_eq!((s_ref.0, s_ref.1.as_slice(), s_ref.2.as_slice(), s_ref.3, s_ref.4.len()), (n, r_plain.method_slice(raw), r_plain.path_slice(raw), r_plain.version, r_plain.count));
                let meta = marbhttp_header_secure::validate_request_headers_strict(raw, r_plain.headers_slice(), cfg, Some(r_plain.path), r_plain.version, Some(r_plain.method))
                    .expect("standalone validate_request_headers_strict should agree with fused secure parse");
                assert_eq!(meta.content_length, out.content_length);
                assert_eq!(meta.is_chunked, out.is_chunked);
                assert_eq!(meta.host, out.host);
                assert_eq!(meta.upgrade, out.upgrade);
                assert_eq!(meta.h2c_upgrade, out.h2c_upgrade);
                assert_eq!(meta.connection, out.connection);
                assert_eq!(meta.expect_100_continue, out.expect_100_continue);
            }
        }
        Ok(SecureStatus::Partial) | Err(_) => {
            assert_eq!(r_sec.count, 0, "headers count not reset on non-Complete for raw={:?}", String::from_utf8_lossy(raw));
            for slot in &r_sec.headers {
                assert_eq!(*slot, Header::default(), "stale header leaked on non-Complete");
            }
        }
    }
}

fn assert_secure_resp_parity<const N: usize>(raw: &[u8], cfg: &SecureConfig, is_default: bool) {
    let mut r_sec = ResponseN::<N> { count: N, headers: [SENTINEL_HDR; N], ..Default::default() };
    let res_sec = span::parse_response_secure(raw, &mut r_sec, cfg);

    if is_default {
        let mut r_def = ResponseN::<N> { count: N, headers: [SENTINEL_HDR; N], ..Default::default() };
        let res_def = span::parse_response_secure_default(raw, &mut r_def);
        assert_eq!(res_def, res_sec, "parse_response_secure_default mismatch for N={N}, raw={:?}", String::from_utf8_lossy(raw));
        assert_eq!((r_def.version, r_def.code, r_def.reason, r_def.count), (r_sec.version, r_sec.code, r_sec.reason, r_sec.count));
        assert_eq!(r_def.headers_slice(), r_sec.headers_slice());
        for slot in &r_def.headers[r_def.count..] {
            assert_eq!(*slot, Header::default(), "stale tail header in parse_response_secure_default");
        }
    }

    let mut head_wh = ResponseHead::default();
    let mut hdrs_wh = [SENTINEL_HDR; N];
    let res_wh = span::parse_response_secure_with_headers(raw, &mut head_wh, &mut hdrs_wh, cfg);
    assert_eq!(res_wh, res_sec, "parse_response_secure_with_headers mismatch for N={N}, raw={:?}", String::from_utf8_lossy(raw));

    let mut head_wu = ResponseHead::default();
    let mut hdrs_wu = [MaybeUninit::<Header>::uninit(); N];
    let res_wu = span::parse_response_secure_with_uninit_headers(raw, &mut head_wu, &mut hdrs_wu, cfg);
    assert_eq!(res_wu.map(|(st, _)| st), res_sec, "parse_response_secure_with_uninit_headers mismatch for N={N}, raw={:?}", String::from_utf8_lossy(raw));
    if let Ok((_, slice_wu)) = res_wu {
        assert_eq!(slice_wu, r_sec.headers_slice());
    }

    let mut r_res1 = ResponseN::<N> { count: N, headers: [SENTINEL_HDR; N], ..Default::default() };
    let res_res1 = span::parse_response_secure_resume(raw, &mut r_res1, &mut ParseCursor::new(), cfg);
    assert_eq!(res_res1, res_sec, "parse_response_secure_resume (1-shot) mismatch for N={N}, raw={:?}", String::from_utf8_lossy(raw));

    let mut r_res2 = ResponseN::<N> { count: N, headers: [SENTINEL_HDR; N], ..Default::default() };
    let mut cur2 = ParseCursor::new();
    let split = raw.len() / 2;
    let res_res2 = if split > 0 && split < raw.len() {
        match span::parse_response_secure_resume(&raw[..split], &mut r_res2, &mut cur2, cfg) {
            Ok(SecureResponseStatus::Partial) => span::parse_response_secure_resume(raw, &mut r_res2, &mut cur2, cfg),
            other => other,
        }
    } else {
        span::parse_response_secure_resume(raw, &mut r_res2, &mut cur2, cfg)
    };
    assert_eq!(res_res2, res_sec, "parse_response_secure_resume (split) mismatch for N={N}, raw={:?}", String::from_utf8_lossy(raw));

    match res_sec {
        Ok(SecureResponseStatus::Complete(out)) => {
            assert_eq!((head_wh.version, head_wh.code, head_wh.reason, head_wh.count), (r_sec.version, r_sec.code, r_sec.reason, r_sec.count));
            assert_eq!((head_wu.version, head_wu.code, head_wu.reason, head_wu.count), (r_sec.version, r_sec.code, r_sec.reason, r_sec.count));
            assert_eq!(r_sec.headers_slice(), &hdrs_wh[..head_wh.count]);
            assert_eq!(r_sec.headers_slice(), r_res1.headers_slice());
            assert_eq!(r_sec.headers_slice(), r_res2.headers_slice());
            assert_eq!(out.header_count, r_sec.count);
            for slot in &r_sec.headers[r_sec.count..] {
                assert_eq!(*slot, Header::default(), "stale tail header in parse_response_secure");
            }
            let mut r_plain = ResponseN::<N>::default();
            if let Ok(n) = span::parse_response(raw, &mut r_plain)
                && n == out.consumed
            {
                let s_ref = tiers::scalar_parse_response_ref(raw, N).expect("scalar reference response parser should agree");
                assert_eq!((s_ref.0, s_ref.1, s_ref.2, s_ref.3.as_slice(), s_ref.4.len()), (n, r_plain.version, r_plain.code, r_plain.reason_slice(raw), r_plain.count));
                let meta = marbhttp_header_secure::validate_response_headers(raw, r_plain.headers_slice(), cfg, r_plain.version, Some(r_plain.code))
                    .expect("standalone validate_response_headers should agree with fused secure parse");
                assert_eq!(meta.content_length, out.content_length);
                assert_eq!(meta.is_chunked, out.is_chunked);
                assert_eq!(meta.upgrade, out.upgrade);
                assert_eq!(meta.h2c_upgrade, out.h2c_upgrade);
                assert_eq!(meta.connection, out.connection);
            }
        }
        Ok(SecureResponseStatus::Partial) | Err(_) => {
            assert_eq!(r_sec.count, 0, "headers count not reset on non-Complete for raw={:?}", String::from_utf8_lossy(raw));
            for slot in &r_sec.headers {
                assert_eq!(*slot, Header::default(), "stale header leaked on non-Complete");
            }
        }
    }
}

#[test]
fn fused_secure_request_cliff_lengths_15_to_140_all_tiers() {
    let cfg = SecureConfig::default();
    with_all_tiers("fused_secure_req_15_to_140", || {
        // 1. Minimal 0-header HTTP/1.0 requests for exact total lengths 15..=40 (covers 15, 16, 17, 18, 31, 32, 33)
        for total in 15usize..=40 {
            if total < 18 {
                // Truncated request line/CRLF to test Partial/Invalid across 15..=17
                let base = b"GET / HTTP/1.0\r\n\r\n";
                assert_secure_req_parity::<48>(&base[..total], &cfg, true);
                continue;
            }
            let pad = total - 18;
            let mut raw = b"GET /".to_vec();
            raw.extend(core::iter::repeat_n(b'p', pad));
            raw.extend_from_slice(b" HTTP/1.0\r\n\r\n");
            assert_eq!(raw.len(), total);
            assert_secure_req_parity::<48>(&raw, &cfg, true);
        }

        // 2. 1-header HTTP/1.1 requests for EVERY total length 27..=140
        //    "GET / HTTP/1.1\r\nHost: a\r\n\r\n" is 27 bytes.
        for total in 27usize..=140 {
            let pad = total - 27;
            let mut raw = b"GET /".to_vec();
            raw.extend(core::iter::repeat_n(b'p', pad));
            raw.extend_from_slice(b" HTTP/1.1\r\nHost: a\r\n\r\n");
            assert_eq!(raw.len(), total);
            assert_secure_req_parity::<48>(&raw, &cfg, true);
            if matches!(total, 31 | 32 | 33 | 63 | 64 | 65 | 95 | 96 | 97 | 127 | 128 | 129 | 140) {
                assert_secure_req_parity::<1>(&raw, &cfg, true);
                let mut pipe = raw.clone();
                pipe.extend_from_slice(b"GET /next HTTP/1.1\r\nHost: b\r\n\r\n");
                assert_secure_req_parity::<48>(&pipe, &cfg, true);
            }
        }

        // 3. 2-header HTTP/1.1 requests for EVERY total length 44..=140 (Host + Connection)
        //    "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n" is 46 bytes; use "X-A: 1\r\n" for 35..=140
        for total in 35usize..=140 {
            let pad = total - 35;
            let mut raw = b"GET / HTTP/1.1\r\nHost: a\r\nX-A: ".to_vec();
            raw.extend(core::iter::repeat_n(b'v', pad + 1));
            raw.extend_from_slice(b"\r\n\r\n");
            assert_eq!(raw.len(), total);
            assert_secure_req_parity::<48>(&raw, &cfg, true);
            if matches!(total, 48 | 63 | 64 | 65 | 80 | 95 | 96 | 97 | 127 | 128 | 129 | 140) {
                assert_secure_req_parity::<1>(&raw, &cfg, true);
                assert_secure_req_parity::<2>(&raw, &cfg, true);
            }
        }

        // 4. 3-header HTTP/1.1 requests for EVERY total length 60..=140 (Host + Content-Length + X-B)
        //    "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 42\r\nX-B: 1\r\n\r\n" is 56 bytes
        for total in 56usize..=140 {
            let pad = total - 56;
            let mut raw = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 42\r\nX-B: ".to_vec();
            raw.extend(core::iter::repeat_n(b'b', pad + 1));
            raw.extend_from_slice(b"\r\n\r\n");
            assert_eq!(raw.len(), total);
            assert_secure_req_parity::<48>(&raw, &cfg, true);
            if matches!(total, 63 | 64 | 65 | 83 | 84 | 85 | 95 | 96 | 97 | 111 | 112 | 113 | 127 | 128 | 129 | 140) {
                assert_secure_req_parity::<2>(&raw, &cfg, true);
                assert_secure_req_parity::<3>(&raw, &cfg, true);
            }
        }

        // 5. 4-header HTTP/1.1 requests for EVERY total length 78..=140 (Host + Connection + Expect + X-C)
        //    "PUT /a HTTP/1.1\r\nHost: a\r\nConnection: keep-alive\r\nExpect: 100-continue\r\nX-C: 1\r\n\r\n" is 82 bytes
        for total in 82usize..=140 {
            let pad = total - 82;
            let mut raw = b"PUT /a HTTP/1.1\r\nHost: a\r\nConnection: keep-alive\r\nExpect: 100-continue\r\nX-C: ".to_vec();
            raw.extend(core::iter::repeat_n(b'c', pad + 1));
            raw.extend_from_slice(b"\r\n\r\n");
            assert_eq!(raw.len(), total);
            assert_secure_req_parity::<48>(&raw, &cfg, true);
            if matches!(total, 82 | 95 | 96 | 97 | 111 | 112 | 113 | 127 | 128 | 129 | 140) {
                assert_secure_req_parity::<3>(&raw, &cfg, true);
                assert_secure_req_parity::<4>(&raw, &cfg, true);
            }
        }
    });
}

#[test]
fn fused_secure_response_cliff_lengths_15_to_140_all_tiers() {
    let cfg = SecureConfig::default();
    with_all_tiers("fused_secure_resp_15_to_140", || {
        // 1. Minimal 0-header responses across 15..=40 (15..=18 are truncated, 19+ are complete)
        for total in 15usize..=40 {
            if total < 19 {
                let base = b"HTTP/1.1 200 OK\r\n\r\n";
                assert_secure_resp_parity::<48>(&base[..total], &cfg, true);
                continue;
            }
            let pad = total - 19;
            let mut raw = b"HTTP/1.1 200 OK".to_vec();
            raw.extend(core::iter::repeat_n(b'!', pad));
            raw.extend_from_slice(b"\r\n\r\n");
            assert_eq!(raw.len(), total);
            assert_secure_resp_parity::<48>(&raw, &cfg, true);
        }

        // 2. 1-header responses for EVERY total length 38..=140
        //    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n" is 38 bytes
        for total in 38usize..=140 {
            let pad = total - 38;
            let mut raw = b"HTTP/1.1 200 OK".to_vec();
            raw.extend(core::iter::repeat_n(b'x', pad));
            raw.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
            assert_eq!(raw.len(), total);
            assert_secure_resp_parity::<48>(&raw, &cfg, true);
            if matches!(total, 38 | 47 | 48 | 63 | 64 | 65 | 95 | 96 | 97 | 127 | 128 | 129 | 140) {
                assert_secure_resp_parity::<1>(&raw, &cfg, true);
            }
        }

        // 3. 2-header responses for EVERY total length 52..=140 (Server + Content-Length)
        //    "HTTP/1.1 200 OK\r\nServer: m\r\nContent-Length: 12\r\n\r\n" is 50 bytes
        for total in 50usize..=140 {
            let pad = total - 50;
            let mut raw = b"HTTP/1.1 200 OK\r\nServer: ".to_vec();
            raw.extend(core::iter::repeat_n(b's', pad + 1));
            raw.extend_from_slice(b"\r\nContent-Length: 12\r\n\r\n");
            assert_eq!(raw.len(), total);
            assert_secure_resp_parity::<48>(&raw, &cfg, true);
            if matches!(total, 50 | 63 | 64 | 65 | 80 | 95 | 96 | 97 | 127 | 128 | 129 | 140) {
                assert_secure_resp_parity::<1>(&raw, &cfg, true);
                assert_secure_resp_parity::<2>(&raw, &cfg, true);
            }
        }

        // 4. 4-header responses for EVERY total length 90..=140 (Server + Connection + Transfer-Encoding + X-Tag)
        //    "HTTP/1.1 200 OK\r\nServer: m\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\nX-Tag: a\r\n\r\n" is 92 bytes
        for total in 92usize..=140 {
            let pad = total - 92;
            let mut raw = b"HTTP/1.1 200 OK\r\nServer: m\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\nX-Tag: ".to_vec();
            raw.extend(core::iter::repeat_n(b't', pad + 1));
            raw.extend_from_slice(b"\r\n\r\n");
            assert_eq!(raw.len(), total);
            assert_secure_resp_parity::<48>(&raw, &cfg, true);
            if matches!(total, 92 | 95 | 96 | 97 | 127 | 128 | 129 | 140) {
                assert_secure_resp_parity::<3>(&raw, &cfg, true);
                assert_secure_resp_parity::<4>(&raw, &cfg, true);
            }
        }
    });
}

#[test]
fn fused_secure_bailout_long_values_slot_gt_64_and_sec_first_hit() {
    let default_cfg = SecureConfig::default();
    let cfg_80 = SecureConfig::default().with_max_headers(80);
    let allow_under = SecureConfig::default().with_strict_no_underscores(false);
    let allow_lf = SecureConfig::default().with_strict_crlf(false);

    with_all_tiers("fused_secure_bailouts_and_long", || {
        // 1. >128B zero-CTL header values (exercises 128B skip loop in parse_headers_avx2_ctl_fused) followed by security headers
        for vlen in [64usize, 127, 128, 129, 192, 256, 320] {
            let mut req = b"POST /skip HTTP/1.1\r\nHost: api.example.com\r\nX-Blob: ".to_vec();
            req.extend(core::iter::repeat_n(b'z', vlen));
            req.extend_from_slice(b"\r\nContent-Length: 77\r\nConnection: keep-alive\r\n\r\n");
            assert_secure_req_parity::<48>(&req, &default_cfg, true);

            let mut resp = b"HTTP/1.1 200 OK\r\nX-Blob: ".to_vec();
            resp.extend(core::iter::repeat_n(b'q', vlen));
            resp.extend_from_slice(b"\r\nContent-Length: 77\r\nConnection: close\r\n\r\n");
            assert_secure_resp_parity::<48>(&resp, &default_cfg, true);
        }

        // 2. Bailouts mid-header-block (extra OWS, missing space after `:`, >31B header name) followed by security headers
        let bailout_reqs: &[&[u8]] = &[
            b"POST /b HTTP/1.1\r\nHost: api.example.com\r\nX-NoSpace:abc\r\nContent-Length: 10\r\n\r\n",
            b"POST /b HTTP/1.1\r\nHost: api.example.com\r\nX-TwoSpace:  abc\r\nContent-Length: 10\r\n\r\n",
            b"POST /b HTTP/1.1\r\nHost: api.example.com\r\nX-Trail: abc \r\nContent-Length: 10\r\n\r\n",
            b"POST /b HTTP/1.1\r\nHost: api.example.com\r\nX-Tab:\tabc\r\nContent-Length: 10\r\n\r\n",
            b"POST /b HTTP/1.1\r\nHost: api.example.com\r\nX-Very-Long-Header-Name-Over-31-Bytes: val\r\nContent-Length: 10\r\nConnection: close\r\n\r\n",
            // Same-length non-security headers colliding with SEC_FIRST_MASK_REQ lengths/first-letters
            b"GET /h2c HTTP/1.1\r\nHuge: 1\r\nEtag: \"1\"\r\nUser-Id: 7\r\nCustom-Key: v\r\nHost: example.com\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\nConnection: Upgrade, HTTP2-Settings\r\n\r\n",
            // Case-insensitive security headers
            b"POST /ci HTTP/1.1\r\nhOsT: example.com\r\ncOnTeNt-LeNgTh: 5\r\ncOnNeCtIoN: keep-alive\r\n\r\n",
        ];
        for &raw in bailout_reqs {
            assert_secure_req_parity::<48>(raw, &default_cfg, true);
        }

        // 3. Underscore and bare-LF at short, medium, and long offsets
        let under_cases: &[&[u8]] = &[b"GET /u HTTP/1.1\r\nHost: a.com\r\nX_A: 1\r\n\r\n", b"GET /u HTTP/1.1\r\nHost: a.com\r\nX-Pad: 0123456789abcdef0123456789abcdef0123456789abcdef\r\nX_Late: 1\r\n\r\n"];
        for &raw in under_cases {
            assert_secure_req_parity::<48>(raw, &default_cfg, true);
            assert_secure_req_parity::<48>(raw, &allow_under, false);
        }
        let lf_cases: &[&[u8]] = &[
            b"GET /lf HTTP/1.1\nHost: a.com\r\n\r\n",
            b"GET /lf HTTP/1.1\r\nHost: a.com\nX-A: 1\r\n\r\n",
            b"GET /lf HTTP/1.1\r\nHost: a.com\r\nX-Pad: 0123456789abcdef0123456789abcdef0123456789abcdef\nX-Late: 1\r\n\r\n",
        ];
        for &raw in lf_cases {
            assert_secure_req_parity::<48>(raw, &default_cfg, true);
            assert_secure_req_parity::<48>(raw, &allow_lf, false);
        }

        // 4. >64 headers where security headers appear at slot >= 64 (validates slot_bit overflow fallback)
        let mut req_gt64 = b"POST /many64 HTTP/1.1\r\n".to_vec();
        for i in 0..65u32 {
            req_gt64.extend_from_slice(format!("X-H-{i:02}: val-{i:02}\r\n").as_bytes());
        }
        req_gt64.extend_from_slice(b"Host: late-host.example.com\r\nContent-Length: 99\r\nConnection: close\r\n\r\n");
        assert_secure_req_parity::<80>(&req_gt64, &cfg_80, false);

        // Also duplicate Content-Length at slot >= 64 must be rejected!
        let mut req_gt64_dup = req_gt64[..req_gt64.len() - 2].to_vec();
        req_gt64_dup.extend_from_slice(b"Content-Length: 99\r\n\r\n");
        assert_secure_req_parity::<80>(&req_gt64_dup, &cfg_80, false);
        let mut r_dup = RequestN::<80>::default();
        assert_eq!(span::parse_request_secure(&req_gt64_dup, &mut r_dup, &cfg_80), Err(SecureError::DuplicateContentLength));

        // Same for response >64 headers
        let mut resp_gt64 = b"HTTP/1.1 200 OK\r\n".to_vec();
        for i in 0..65u32 {
            resp_gt64.extend_from_slice(format!("X-R-{i:02}: val-{i:02}\r\n").as_bytes());
        }
        resp_gt64.extend_from_slice(b"Content-Length: 123\r\nConnection: keep-alive\r\n\r\n");
        assert_secure_resp_parity::<80>(&resp_gt64, &cfg_80, false);
    });
}

#[test]
fn comprehensive_error_variant_coverage_all_simd_tiers() {
    with_all_tiers("error_variants_all_tiers", || {
        // 1. All span::Error variants
        let mut req = RequestN::<2>::default();
        assert_eq!(span::parse_request(b"GET / HTTP/1.1\r\nHost: a\r\n", &mut req), Err(span::Error::Incomplete));
        assert_eq!(span::parse_request(b"GET / HTTP/9.9\r\nHost: a\r\n\r\n", &mut req), Err(span::Error::Invalid));
        assert_eq!(span::parse_request(b"GET / HTTP/1.1\r\nHost: a\r\nX-1: 1\r\nX-2: 2\r\n\r\n", &mut req), Err(span::Error::TooManyHeaders));

        // 2. All marbhttp_header::Error (compat API) variants
        let mut ch = [EMPTY_HEADER; 1];
        assert_eq!(CompatRequest::new(&mut ch).parse(b"GET / HTTP/1.1\r\nBad Name: 1\r\n\r\n"), Err(CompatError::HeaderName));
        assert_eq!(CompatRequest::new(&mut ch).parse(b"GET / HTTP/1.1\r\nHost: a\x00b\r\n\r\n"), Err(CompatError::HeaderValue));
        assert_eq!(CompatRequest::new(&mut ch).parse(b"GET / HTTP/1.1\rHost: a\r\n\r\n"), Err(CompatError::NewLine));
        assert_eq!(CompatResponse::new(&mut ch).parse(b"HTTP/1.1 20A OK\r\n\r\n"), Err(CompatError::Status));
        assert_eq!(CompatRequest::new(&mut ch).parse(b"G@T / HTTP/1.1\r\nHost: a\r\n\r\n"), Err(CompatError::Token));
        assert_eq!(CompatRequest::new(&mut ch).parse(b"GET / HTTP/1.1\r\nHost: a\r\nX-2: 2\r\n\r\n"), Err(CompatError::TooManyHeaders));
        assert_eq!(CompatRequest::new(&mut ch).parse(b"GET / HTTP/2.0\r\nHost: a\r\n\r\n"), Err(CompatError::Version));

        // 3. Every reachable SecureError variant on both short (<64B) and long (>128B) messages
        let pad_hdr = b"X-Pad: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n";
        let req_err_cases: &[(&[u8], SecureConfig, SecureError)] = &[
            (b"GET / HTTP/1.2\r\nHost: a.com\r\n\r\n", SecureConfig::default(), SecureError::Parse(ParseError::Invalid)),
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nX-A: 1\r\n\r\n", SecureConfig::default().with_max_headers(1), SecureError::TooLarge),
            (b"POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n", SecureConfig::default(), SecureError::DuplicateContentLength),
            (b"POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", SecureConfig::default(), SecureError::DuplicateTransferEncoding),
            (b"POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", SecureConfig::default(), SecureError::ContentLengthAndTransferEncoding),
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n", SecureConfig::default(), SecureError::DuplicateHost),
            (b"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n", SecureConfig::default(), SecureError::MissingHost),
            (b"FOOBAR / HTTP/1.1\r\nHost: a.com\r\n\r\n", SecureConfig::default(), SecureError::UnknownMethod),
            (b"GET http://a.com/x HTTP/1.1\r\nHost: b.com\r\n\r\n", SecureConfig::default(), SecureError::HostAuthorityMismatch),
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nX_Bad: 1\r\n\r\n", SecureConfig::default(), SecureError::UnderscoreInHeaderName),
            (b"POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 12a\r\n\r\n", SecureConfig::default(), SecureError::MalformedContentLength),
            (b"POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 101\r\n\r\n", SecureConfig::default().with_max_content_length(100), SecureError::ContentLengthTooLarge),
            (b"POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip\r\n\r\n", SecureConfig::default(), SecureError::MalformedTransferEncoding),
            (b"GET / HTTP/1.1\r\nHost: bad host\r\n\r\n", SecureConfig::default(), SecureError::MalformedHost),
            (b"GET /bad#frag HTTP/1.1\r\nHost: a.com\r\n\r\n", SecureConfig::default(), SecureError::MalformedRequestTarget),
            (b"GET / HTTP/1.1\nHost: a.com\r\n\r\n", SecureConfig::default(), SecureError::BareLineEnding),
            (b"CONNECT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\nContent-Length: 5\r\n\r\n", SecureConfig::default(), SecureError::UnexpectedBody),
            (b"\r\n\r\nGET / HTTP/1.1\r\nHost: a.com\r\n\r\n", SecureConfig::default(), SecureError::TooManyLeadingEmptyLines),
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: Content-Length\r\n\r\n", SecureConfig::default(), SecureError::ConnectionListsFramingHeader),
            (b"GET /0123456789 HTTP/1.1\r\nHost: a.com\r\n\r\n", SecureConfig::default().with_max_target(5), SecureError::TargetTooLarge),
        ];
        for (raw, cfg, expected) in req_err_cases {
            let mut r = RequestN::<48>::default();
            assert_eq!(span::parse_request_secure(raw, &mut r, cfg), Err(*expected), "short req error mismatch for {:?}", String::from_utf8_lossy(raw));
            assert_eq!(r.count, 0);

            // Also test the long (>128B) variant by inserting a long padding header before the final CRLF when applicable
            if !matches!(expected, SecureError::TooLarge | SecureError::BareLineEnding | SecureError::TooManyLeadingEmptyLines | SecureError::Parse(_)) {
                let mut long_raw = raw[..raw.len() - 2].to_vec();
                long_raw.extend_from_slice(pad_hdr);
                long_raw.extend_from_slice(b"\r\n");
                let mut rl = RequestN::<48>::default();
                assert_eq!(span::parse_request_secure(&long_raw, &mut rl, cfg), Err(*expected), "long req error mismatch for {:?}", String::from_utf8_lossy(&long_raw));
                assert_eq!(rl.count, 0);
            }
        }

        // Response SecureError variants (short & long)
        let resp_err_cases: &[(&[u8], SecureConfig, SecureError)] = &[
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n", SecureConfig::default(), SecureError::DuplicateContentLength),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", SecureConfig::default(), SecureError::ContentLengthAndTransferEncoding),
            (b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n", SecureConfig::default(), SecureError::UnexpectedBody),
            (b"HTTP/1.1 200 OK\r\nX_Under: 1\r\n\r\n", SecureConfig::default(), SecureError::UnderscoreInHeaderName),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\n\r\n", SecureConfig::default().with_max_content_length(100), SecureError::ContentLengthTooLarge),
            (b"HTTP/1.1 200 OK\r\nConnection: Transfer-Encoding\r\n\r\n", SecureConfig::default(), SecureError::ConnectionListsFramingHeader),
        ];
        for (raw, cfg, expected) in resp_err_cases {
            let mut r = ResponseN::<48>::default();
            assert_eq!(span::parse_response_secure(raw, &mut r, cfg), Err(*expected));
            let mut long_raw = raw[..raw.len() - 2].to_vec();
            long_raw.extend_from_slice(pad_hdr);
            long_raw.extend_from_slice(b"\r\n");
            let mut rl = ResponseN::<48>::default();
            assert_eq!(span::parse_response_secure(&long_raw, &mut rl, cfg), Err(*expected));
        }

        // 4. All RangeError variants
        let mut rbuf = [ByteRangeSpec::From(0); 1];
        assert_eq!(range::parse_byte_ranges_into(b"bytes=", &mut rbuf), Err(RangeError::Empty));
        assert_eq!(range::parse_byte_ranges_into(b"items=0-10", &mut rbuf), Err(RangeError::InvalidUnit));
        assert_eq!(range::parse_byte_ranges_into(b"bytes=0-a", &mut rbuf), Err(RangeError::InvalidSyntax));
        assert_eq!(range::parse_byte_ranges_into(b"bytes=10-5", &mut rbuf), Err(RangeError::InvalidBounds));
        assert_eq!(range::parse_byte_ranges_into(b"bytes=0-999999999999999999999", &mut rbuf), Err(RangeError::Overflow));
        assert_eq!(range::parse_byte_ranges_into(b"bytes=0-1, 2-3", &mut rbuf), Err(RangeError::TooManyRanges));
        let mut resolved = [ResolvedByteRange { start: 0, end: 0 }; 4];
        assert_eq!(range::resolve_byte_ranges_coalesced(&[ByteRangeSpec::FromTo(0, 10), ByteRangeSpec::FromTo(5, 15)], 100, 0, &mut resolved), Err(RangeError::TooManyOverlaps));

        // 5. All PathNormError variants
        let mut pbuf = [0u8; 4];
        assert_eq!(uri::normalize_path(b"", &mut pbuf), Err(PathNormError::Empty));
        assert_eq!(uri::normalize_path(b"no-leading-slash", &mut pbuf), Err(PathNormError::InvalidPath));
        assert_eq!(uri::normalize_path(b"/%ZZ", &mut pbuf), Err(PathNormError::InvalidPercentEncoding));
        assert_eq!(uri::normalize_path(b"/a%00b", &mut pbuf), Err(PathNormError::EmbeddedNul));
        assert_eq!(uri::normalize_path(b"/a/./bcdef", &mut pbuf), Err(PathNormError::BufferTooSmall));
        assert_eq!(uri::normalize_path(b"/../etc", &mut pbuf), Err(PathNormError::PathTraversal));
        let mut deep = Vec::new();
        for _ in 0..260 {
            deep.extend_from_slice(b"/a");
        }
        deep.extend_from_slice(b"/./b");
        let mut big_pbuf = [0u8; 1024];
        assert_eq!(uri::normalize_path(&deep, &mut big_pbuf), Err(PathNormError::PathTooDeep));
    });
}

#[test]
fn secure_parser_over_64k_head_and_target_no_packed_overflow() {
    with_all_tiers("secure_over_64k", || {
        // Regression for 979880d9: when max_head > 65_536, 16-bit/17-bit packed native AVX2 fields
        // must never overflow `pe` into `ver` (version flipping / path truncation / OOB panic) or
        // `end` into `cnt` (smuggling / header count corruption).
        let cfg = SecureConfig::new().with_max_head(160 * 1024).with_max_target(100 * 1024).with_max_value(160 * 1024).with_max_headers(64);

        // 1. Long paths > 65_536 bytes for both HTTP/1.0 and HTTP/1.1 (previously overflowed 16-bit `pe` into `ver`)
        for &(ver_bytes, expected_ver) in &[(&b"HTTP/1.0"[..], 0u8), (&b"HTTP/1.1"[..], 1u8)] {
            for &path_len in &[65_536usize, 70_000usize] {
                let mut raw = Vec::with_capacity(path_len + 128);
                raw.extend_from_slice(b"GET /");
                raw.resize(4 + path_len, b'a');
                raw.extend_from_slice(b" ");
                raw.extend_from_slice(ver_bytes);
                raw.extend_from_slice(b"\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n");
                let head_len = raw.len();
                raw.extend_from_slice(b"hello");

                let mut req = RequestN::<16>::default();
                let st = span::parse_request_secure(&raw, &mut req, &cfg).expect("parse_request_secure must succeed for >64 KiB target");
                let SecureStatus::Complete(out) = st else {
                    panic!("expected Complete for path_len={path_len}, ver={expected_ver}");
                };
                assert_eq!(out.consumed, head_len);
                assert_eq!(out.version, expected_ver, "version must not flip on >64 KiB target");
                assert_eq!(out.header_count, 2);
                assert_eq!(out.content_length, Some(5));
                assert_eq!(out.path.len as usize, path_len, "path must not truncate");
                assert_eq!(req.path_slice(&raw).len(), path_len);
                assert_eq!(req.headers_slice().len(), 2);
                assert_secure_req_parity::<16>(&raw, &cfg, false);
            }
        }

        // 2. Large request header block > 131_072 bytes (previously overflowed 17-bit `end` into `cnt`)
        {
            let mut raw = Vec::with_capacity(140 * 1024);
            raw.extend_from_slice(b"GET /items HTTP/1.1\r\nHost: example.com\r\n");
            let val = vec![b'x'; 4096];
            for i in 0..33u8 {
                raw.extend_from_slice(format!("X-Pad-{i:02}: ").as_bytes());
                raw.extend_from_slice(&val);
                raw.extend_from_slice(b"\r\n");
            }
            raw.extend_from_slice(b"Content-Length: 0\r\n\r\n");
            let head_len = raw.len();
            assert!(head_len > 131_072 && head_len < 160 * 1024);

            let mut req = RequestN::<64>::default();
            let st = span::parse_request_secure(&raw, &mut req, &cfg).expect("parse_request_secure must succeed for >128 KiB head");
            let SecureStatus::Complete(out) = st else {
                panic!("expected Complete for >128 KiB request head");
            };
            assert_eq!(out.consumed, head_len);
            assert_eq!(out.version, 1);
            assert_eq!(out.header_count, 35);
            assert_eq!(out.content_length, Some(0));
            assert_secure_req_parity::<64>(&raw, &cfg, false);
        }

        // 3. Large response heads (70 KiB and >131_072 bytes) with trailing body bytes
        for &pad_headers in &[18usize, 33usize] {
            let mut raw = Vec::with_capacity(140 * 1024);
            raw.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n");
            let val = vec![b'y'; 4096];
            for i in 0..pad_headers {
                raw.extend_from_slice(format!("X-Resp-{i:02}: ").as_bytes());
                raw.extend_from_slice(&val);
                raw.extend_from_slice(b"\r\n");
            }
            raw.extend_from_slice(b"\r\n");
            let head_len = raw.len();
            assert!(head_len > 65_536 && head_len < 160 * 1024);
            raw.extend_from_slice(b"body");

            let mut resp = ResponseN::<64>::default();
            let st = span::parse_response_secure(&raw, &mut resp, &cfg).expect("parse_response_secure must succeed for >64 KiB head");
            let SecureResponseStatus::Complete(out) = st else {
                panic!("expected Complete for >64 KiB response head");
            };
            assert_eq!(out.consumed, head_len);
            assert_eq!(out.version, 1);
            assert_eq!(out.code, 200);
            assert_eq!(out.reason.as_slice(&raw), b"OK");
            assert_eq!(out.header_count, pad_headers + 1);
            assert_eq!(out.content_length, Some(4));
            assert_secure_resp_parity::<64>(&raw, &cfg, false);
        }
    });
}
