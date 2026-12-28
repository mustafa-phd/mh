use marbhttp_header::{
    lazy, range,
    span::{self, KnownHeader, ParseCursor, RequestN, ResponseN, SecureConfig, SecureResponseStatus, SecureStatus},
    uri, Request, Response, Status as CompatStatus, EMPTY_HEADER,
};

#[cfg(feature = "simd-tier-override")]
mod tier_override {
    use std::sync::Mutex;

    static TIER_LOCK: Mutex<()> = Mutex::new(());

    pub struct TierGuard {
        prev: u8,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl TierGuard {
        pub fn set(mask: u8) -> Self {
            let lock = TIER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let prev = marbhttp_header::__set_simd_tier_cap(mask);
            Self { prev, _lock: lock }
        }
    }

    impl Drop for TierGuard {
        fn drop(&mut self) {
            marbhttp_header::__set_simd_tier_cap(self.prev);
        }
    }
}

fn eval_base<T>(f: impl FnOnce() -> T) -> T {
    #[cfg(feature = "simd-tier-override")]
    let _g = tier_override::TierGuard::set(0);
    f()
}

fn check_all_tiers<T: PartialEq + core::fmt::Debug>(base: &T, label: &str, f: impl Fn() -> T) {
    #[cfg(feature = "simd-tier-override")]
    for cap in [1u8, 3u8, 7u8] {
        let _g = tier_override::TierGuard::set(cap);
        assert_eq!(&f(), base, "{label} parity mismatch at cap={cap}");
    }
    #[cfg(not(feature = "simd-tier-override"))]
    {
        assert_eq!(&f(), base, "{label} determinism mismatch");
    }
}

fn build_request_corpus() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = vec![
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec(),
        b"POST /api/v1/items?a=1&b=2 HTTP/1.1\r\nHost: api.example.com:8443\r\nUser-Agent: marb-tier-test/1.0\r\nAccept: text/html, application/json;q=0.9, */*;q=0.1\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 123\r\nX-Trace-Id: 0123456789abcdef0123456789abcdef\r\nConnection: keep-alive\r\n\r\n".to_vec(),
        b"GET /bad\x01path HTTP/1.1\r\nHost: ex.com\r\n\r\n".to_vec(),
        b"GET /ok HTTP/1.1\r\nHost: ex.com\r\nX_Under: 1\r\n\r\n".to_vec(),
        b"GET /ok HTTP/1.1\r\nHost: ex.com\nAccept: */*\r\n\r\n".to_vec(),
        b"GET /short HTTP/1.1\r\nHost: ex.com\r\n".to_vec(),
        b"GET /badhdr HTTP/1.1\r\nHost: ex.com\r\nBad Name: val\r\n\r\n".to_vec(),
        b"GET /badval HTTP/1.1\r\nHost: ex.com\r\nX-A: a\x00b\r\n\r\n".to_vec(),
    ];
    for pad in [0usize, 1, 7, 15, 16, 31, 32, 47, 48, 63, 64, 79, 80, 95, 96, 127, 128, 192] {
        let mut req = b"GET /p HTTP/1.1\r\nHost: ex.com\r\nX-Pad: ".to_vec();
        req.extend(core::iter::repeat_n(b'a', pad));
        req.extend_from_slice(b"\r\nX-End: ok\r\n\r\n");
        out.push(req);
    }
    let mut long_name = b"GET /long-name HTTP/1.1\r\nHost: ex.com\r\n".to_vec();
    long_name.extend(core::iter::repeat_n(b'x', 72));
    long_name.extend_from_slice(b": value\r\nContent-Length: 0\r\n\r\n");
    out.push(long_name);
    let mut long_path = b"GET /".to_vec();
    long_path.extend(core::iter::repeat_n(b'p', 80));
    long_path.extend_from_slice(b"?q=1 HTTP/1.1\r\nHost: ex.com\r\n\r\n");
    out.push(long_path);
    let mut many = b"GET /many HTTP/1.1\r\nHost: ex.com\r\n".to_vec();
    for i in 0..70u32 {
        many.extend_from_slice(format!("X-H-{i:02}: val-{i:02}\r\n").as_bytes());
    }
    many.extend_from_slice(b"\r\n");
    out.push(many);
    out
}

fn build_response_corpus() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = vec![
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
        b"HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes 0-99/1000\r\nContent-Length: 100\r\nETag: \"abc123\"\r\nServer: marbhttp/1.0\r\nX-Extra: 0123456789abcdefghijklmnopqrstuvwxyz\r\n\r\n".to_vec(),
        b"HTTP/1.1 999 Bad\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nX_Under: 1\r\nContent-Length: 0\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n".to_vec(),
    ];
    for pad in [0usize, 15, 31, 47, 63, 76, 95, 127, 160] {
        let mut resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Pad: ".to_vec();
        resp.extend(core::iter::repeat_n(b'z', pad));
        resp.extend_from_slice(b"\r\n\r\n");
        out.push(resp);
    }
    out
}

type LazyIndexTriple = (Option<span::Span>, Option<span::Span>, Option<span::Span>);

#[derive(Debug, PartialEq, Eq)]
struct ReqSnapshot {
    compat: Result<CompatStatus<usize>, marbhttp_header::Error>,
    compat_hdrs: Vec<(Vec<u8>, Vec<u8>)>,
    span_fast: Result<usize, span::Error>,
    span_count: usize,
    sec: Result<SecureStatus, span::SecureError>,
    sec_resume_full: Result<SecureStatus, span::SecureError>,
    sec_resume_split: Result<SecureStatus, span::SecureError>,
    lazy_host: Result<(usize, Option<span::Span>), span::Error>,
    lazy_index: Result<LazyIndexTriple, span::Error>,
}

fn eval_req(raw: &[u8], cfg: &SecureConfig) -> ReqSnapshot {
    let mut compat_buf = [EMPTY_HEADER; 80];
    let mut compat_req = Request::new(&mut compat_buf);
    let compat = compat_req.parse(raw);
    let compat_hdrs = if compat.is_ok() { compat_req.headers.iter().map(|h| (h.name.as_bytes().to_vec(), h.value.to_vec())).collect() } else { Vec::new() };

    let mut r1 = RequestN::<80>::default();
    let span_fast = span::parse_request(raw, &mut r1);
    let span_count = r1.count;

    let mut r2 = RequestN::<80>::default();
    let sec = span::parse_request_secure(raw, &mut r2, cfg);

    let mut r3 = RequestN::<80>::default();
    let mut cur3 = ParseCursor::new();
    let sec_resume_full = span::parse_request_secure_resume(raw, &mut r3, &mut cur3, cfg);

    let mut r4 = RequestN::<80>::default();
    let mut cur4 = ParseCursor::new();
    let mid = raw.len() / 2;
    let sec_resume_split = match span::parse_request_secure_resume(&raw[..mid], &mut r4, &mut cur4, cfg) {
        Ok(SecureStatus::Partial) => span::parse_request_secure_resume(raw, &mut r4, &mut cur4, cfg),
        other => other,
    };

    let lazy_host = lazy::parse_head(raw).map(|(h, n)| (n, lazy::get_header(raw, &h, b"host")));
    let lazy_index = lazy::parse_head(raw).map(|(h, _)| {
        let idx = lazy::build_header_index(raw, &h);
        let hdrs = r1.headers_slice();
        (idx.get_span(KnownHeader::Host, raw, hdrs), idx.get_span(KnownHeader::ContentLength, raw, hdrs), idx.get_span(KnownHeader::ContentType, raw, hdrs))
    });

    ReqSnapshot { compat, compat_hdrs, span_fast, span_count, sec, sec_resume_full, sec_resume_split, lazy_host, lazy_index }
}

#[derive(Debug, PartialEq, Eq)]
struct RespSnapshot {
    compat: Result<CompatStatus<usize>, marbhttp_header::Error>,
    compat_hdrs: Vec<(Vec<u8>, Vec<u8>)>,
    span_fast: Result<usize, span::Error>,
    span_count: usize,
    sec: Result<SecureResponseStatus, span::SecureError>,
    sec_resume_full: Result<SecureResponseStatus, span::SecureError>,
    sec_resume_split: Result<SecureResponseStatus, span::SecureError>,
}

fn eval_resp(raw: &[u8], cfg: &SecureConfig) -> RespSnapshot {
    let mut compat_buf = [EMPTY_HEADER; 80];
    let mut compat_resp = Response::new(&mut compat_buf);
    let compat = compat_resp.parse(raw);
    let compat_hdrs = if compat.is_ok() { compat_resp.headers.iter().map(|h| (h.name.as_bytes().to_vec(), h.value.to_vec())).collect() } else { Vec::new() };

    let mut r1 = ResponseN::<80>::default();
    let span_fast = span::parse_response(raw, &mut r1);
    let span_count = r1.count;

    let mut r2 = ResponseN::<80>::default();
    let sec = span::parse_response_secure(raw, &mut r2, cfg);

    let mut r3 = ResponseN::<80>::default();
    let mut cur3 = ParseCursor::new();
    let sec_resume_full = span::parse_response_secure_resume(raw, &mut r3, &mut cur3, cfg);

    let mut r4 = ResponseN::<80>::default();
    let mut cur4 = ParseCursor::new();
    let mid = raw.len() / 2;
    let sec_resume_split = match span::parse_response_secure_resume(&raw[..mid], &mut r4, &mut cur4, cfg) {
        Ok(SecureResponseStatus::Partial) => span::parse_response_secure_resume(raw, &mut r4, &mut cur4, cfg),
        other => other,
    };

    RespSnapshot { compat, compat_hdrs, span_fast, span_count, sec, sec_resume_full, sec_resume_split }
}

#[test]
fn simd_tier_differential_parity_all_apis() {
    let reqs = build_request_corpus();
    let resps = build_response_corpus();
    let cfg = SecureConfig::default().with_max_headers(80);

    let (base_reqs, base_resps): (Vec<ReqSnapshot>, Vec<RespSnapshot>) = eval_base(|| (reqs.iter().map(|r| eval_req(r, &cfg)).collect(), resps.iter().map(|r| eval_resp(r, &cfg)).collect()));
    for (i, r) in base_reqs.iter().enumerate() {
        assert_eq!(r.sec, r.sec_resume_full, "req sec vs resume_full mismatch at idx={i}");
        assert_eq!(r.sec, r.sec_resume_split, "req sec vs resume_split mismatch at idx={i}");
    }
    for (i, r) in base_resps.iter().enumerate() {
        assert_eq!(r.sec, r.sec_resume_full, "resp sec vs resume_full mismatch at idx={i}");
        assert_eq!(r.sec, r.sec_resume_split, "resp sec vs resume_split mismatch at idx={i}");
    }
    check_all_tiers(&(base_reqs, base_resps), "req/resp", || (reqs.iter().map(|r| eval_req(r, &cfg)).collect(), resps.iter().map(|r| eval_resp(r, &cfg)).collect()));
}

#[test]
fn simd_tier_parity_uri_and_range_boundaries() {
    let mut targets: Vec<Vec<u8>> = Vec::new();
    for len in [1usize, 8, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 80] {
        let mut p = vec![b'/'];
        p.extend(core::iter::repeat_n(b'a', len.saturating_sub(1)));
        targets.push(p.clone());
        if len >= 4 {
            let mut pq = p.clone();
            let qpos = len / 2;
            pq[qpos] = b'?';
            targets.push(pq);
            let mut bad = p;
            bad[qpos] = b' ';
            targets.push(bad);
        }
    }

    let ranges: &[&[u8]] = &[
        b"bytes=0-499",
        b"bytes=0-12345678901",
        b"bytes=0-123456789012",
        b"bytes=0-12345678901234567",
        b"bytes=0-12345678901234567890123",
        b"bytes=0-123456789012345678901234",
        b"bytes=0-9, 10-19, 20-29, 30-39, 40-49",
        b"bytes=-500",
        b"bytes=100-",
        b"bytes=99999999999999999999-100",
    ];

    let eval_ur = || {
        let ts: Vec<_> = targets.iter().map(|t| uri::parse_target_bytes(t)).collect();
        let rs: Vec<_> = ranges.iter().map(|r| range::parse_range_header(r).and_then(|it| it.collect::<Result<Vec<_>, _>>())).collect();
        (ts, rs)
    };
    let base = eval_base(eval_ur);
    check_all_tiers(&base, "uri/range", eval_ur);
}

#[test]
fn simd_tier_parity_fused_limits_and_lazy_get_all() {
    let req = b"GET /items HTTP/1.1\r\nHost: ex.com\r\nX-Dup: a\r\nX-Dup: b\r\nContent-Length: 42\r\nX-Val: 0123456789abcdef\r\n\r\n";
    let tight = SecureConfig::default().with_max_value(20).with_max_headers(32);
    let too_tight = SecureConfig::default().with_max_value(10).with_max_headers(32);

    let eval_extra = || {
        let mut r1 = RequestN::<32>::default();
        let ok_res = span::parse_request_secure(req, &mut r1, &tight);
        let mut r2 = RequestN::<32>::default();
        let err_res = span::parse_request_secure(req, &mut r2, &too_tight);
        let (head, _) = lazy::parse_head(req).unwrap();
        let dups: Vec<Vec<u8>> = lazy::get_all(req, &head, b"x-dup").map(|sp| sp.as_slice(req).to_vec()).collect();
        let checked = lazy::get_header_checked(req, &head, b"content-length").map(|o| o.map(|sp| sp.as_slice(req).to_vec()));
        let folded = lazy::has_folded_line(req, &head);
        let mut idx_hdrs = [span::Header::default(); 16];
        let (idx, hdrs_slice) = lazy::index_headers(req, &head, &mut idx_hdrs).unwrap();
        let cl = idx.get(KnownHeader::ContentLength, req, hdrs_slice).map(|s| s.to_vec());
        let mut r_res = RequestN::<32>::default();
        let mut cur = ParseCursor::new();
        let split = req.len() / 2;
        let res_plain = match span::parse_request_resume(&req[..split], &mut r_res, &mut cur) {
            Err(span::Error::Incomplete) => span::parse_request_resume(req, &mut r_res, &mut cur),
            other => other,
        };
        (ok_res, err_res, dups, checked, folded, cl, res_plain)
    };

    let base = eval_base(eval_extra);
    assert!(matches!(base.0, Ok(SecureStatus::Complete(_))));
    assert_eq!(base.1, Err(span::SecureError::TooLarge));
    assert_eq!(base.2, vec![b"a".to_vec(), b"b".to_vec()]);
    assert_eq!(base.3, Ok(Some(b"42".to_vec())));
    assert!(!base.4);
    assert_eq!(base.5, Some(b"42".to_vec()));
    assert_eq!(base.6, Ok(req.len()));

    check_all_tiers(&base, "extra", eval_extra);
}

#[test]
fn simd_tier_parity_avx2_headers_ranges_percent_uri_and_lazy() {
    let long_req = b"GET /api/v2/items/%20encoded%2Fpath/0123456789abcdef?q=hello%20world&tag=a%2Bb HTTP/1.1\r\n\
Host: api.example.com:8443\r\n\
User-Agent: marbhttp-simd-parity-agent/1.0 (x86_64; AVX2-check)\r\n\
Accept: application/json, text/plain;q=0.8, */*;q=0.1\r\n\
Accept-Encoding: br, gzip, zstd\r\n\
X-Trace-Id: 0123456789abcdef0123456789abcdef\r\n\
X-Multi: first-value-0123456789abcdef\r\n\
X-Multi: second-value-fedcba9876543210\r\n\
Content-Length: 1024\r\n\
Connection: keep-alive\r\n\r\n";

    let percent_uris: &[&[u8]] =
        &[b"/a%20b?x=1", b"/hello?q=a%20b", b"/0123456789abcdef/path%2Fseg?k=v", b"/0123456789abcdef?k=val%20encoded&y=2", b"/0123456789abcdef0123456789abcdef%20tail?z=1", b"/bad%ZZescape", b"/bad%2"];

    let range_inputs: &[&[u8]] = &[
        b"bytes=0-499",
        b"bytes=0-0, 1-1, 2-2, 3-3, 4-4, 5-5",
        b"bytes=0-99, 200-299, 400-499, 600-699, 800-899",
        b"bytes=100000000000000000-200000000000000000, -512, 999-",
        b"bytes=500-100",
        b"bytes=0-1, bad",
        b"items=0-10",
    ];

    let eval_suite = || {
        // 1. Standalone header-block parsing (short 16..=64B fast path + long) + full request parsing
        let hdr_block = &long_req[long_req.iter().position(|&b| b == b'\n').unwrap() + 1..];
        let mut h_spans = [span::Header::default(); 32];
        let parsed_hdrs = span::parse_headers(hdr_block, &mut h_spans).map(|(n, c)| (n, h_spans[..c].to_vec()));
        let short_hdr_blocks: &[&[u8]] = &[b"Host: ex.com\r\nX-A: 1\r\n\r\n", b"Host: api.example.com\r\nAccept: */*\r\n\r\n", b"Host: ex.com\r\nBad Name: 1\r\n\r\n"];
        let short_hdrs: Vec<_> = short_hdr_blocks
            .iter()
            .map(|hb| {
                let mut hs = [span::Header::default(); 8];
                span::parse_headers(hb, &mut hs).map(|(n, c)| (n, hs[..c].to_vec()))
            })
            .collect();
        let mut req_n = RequestN::<32>::default();
        let parsed_req = span::parse_request(long_req, &mut req_n).map(|n| (n, req_n.method, req_n.path, req_n.headers[..req_n.count].to_vec()));

        // 2. Byte-range parsing via both parse_byte_ranges_into (x86 AVX2/SSE2 fast path) and iterator
        let range_into: Vec<_> = range_inputs
            .iter()
            .map(|r| {
                let mut out = [range::ByteRangeSpec::From(0); 8];
                range::parse_byte_ranges_into(r, &mut out).map(|n| out[..n].to_vec())
            })
            .collect();

        // 3. Percent-encoded origin URIs across request parsing and URI parser
        let pct_results: Vec<_> = percent_uris
            .iter()
            .map(|u| {
                let mut raw = Vec::with_capacity(u.len() + 40);
                raw.extend_from_slice(b"GET ");
                raw.extend_from_slice(u);
                raw.extend_from_slice(b" HTTP/1.1\r\nHost: ex.com\r\n\r\n");
                let mut r = RequestN::<8>::default();
                let sp = span::parse_request(&raw, &mut r).map(|n| (n, r.path.as_slice(&raw).to_vec()));
                let up = uri::parse_target_bytes(u);
                (sp, up)
            })
            .collect();

        // 4. Lazy header indexing across all known and custom headers
        let (head, consumed) = lazy::parse_head(long_req).unwrap();
        let mut idx_hdrs = [span::Header::default(); 32];
        let (idx, hdrs_slice) = lazy::index_headers(long_req, &head, &mut idx_hdrs).unwrap();
        let lazy_vals = (
            consumed,
            hdrs_slice.len(),
            idx.get(KnownHeader::Host, long_req, hdrs_slice).map(|s| s.to_vec()),
            idx.get(KnownHeader::UserAgent, long_req, hdrs_slice).map(|s| s.to_vec()),
            idx.get(KnownHeader::AcceptEncoding, long_req, hdrs_slice).map(|s| s.to_vec()),
            idx.get(KnownHeader::ContentLength, long_req, hdrs_slice).map(|s| s.to_vec()),
            lazy::get_all(long_req, &head, b"x-multi").map(|sp| sp.as_slice(long_req).to_vec()).collect::<Vec<_>>(),
            lazy::get_header_checked(long_req, &head, b"x-trace-id").map(|o| o.map(|sp| sp.as_slice(long_req).to_vec())),
            lazy::has_folded_line(long_req, &head),
        );

        (parsed_hdrs, short_hdrs, parsed_req, range_into, pct_results, lazy_vals)
    };

    let base = eval_base(eval_suite);
    assert!(base.0.is_ok());
    assert!(base.1[0].is_ok() && base.1[1].is_ok() && base.1[2] == Err(span::Error::Invalid));
    assert!(base.2.is_ok());
    assert_eq!(base.3[0], Ok(vec![range::ByteRangeSpec::FromTo(0, 499)]));
    assert_eq!(base.3[4], Err(range::RangeError::InvalidBounds));
    assert_eq!(base.3[6], Err(range::RangeError::InvalidUnit));
    assert!(base.4[0].1.is_ok());
    assert_eq!(base.4[5].1, Err(span::SecureError::MalformedRequestTarget));
    assert_eq!(base.5 .1, 9);
    assert_eq!(base.5 .2, Some(b"api.example.com:8443".to_vec()));
    assert_eq!(base.5 .5, Some(b"1024".to_vec()));
    assert_eq!(base.5 .6.len(), 2);
    assert!(!base.5 .8);

    check_all_tiers(&base, "avx2/range/percent/lazy", eval_suite);
}

#[test]
#[cfg(target_arch = "x86_64")]
fn avx2_fused_secure_request_parity_across_tiers() {
    let mut big_ok = b"POST /api/v2/items HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 42\r\n".to_vec();
    for i in 0..70 {
        big_ok.extend_from_slice(format!("X-Custom-Header-{i:02}: value-{i:02}-padding-0123456789\r\n").as_bytes());
    }
    big_ok.extend_from_slice(b"\r\n");

    let mut big_dup_host = big_ok[..big_ok.len() - 2].to_vec();
    big_dup_host.extend_from_slice(b"Host: evil.example.com\r\n\r\n");

    let mut big_underscore = big_ok[..big_ok.len() - 2].to_vec();
    big_underscore.extend_from_slice(b"X_Late_Underscore: 1\r\n\r\n");

    let cases: [&[u8]; 9] = [
        b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: marb/1.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n",
        b"POST /upload HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: host\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.com\r\nX_Under: 1\r\n\r\n",
        &big_ok,
        &big_dup_host,
        &big_underscore,
    ];

    let eval_all = || {
        cases
            .iter()
            .map(|raw| {
                let mut req = RequestN::<96>::default();
                match span::parse_request_secure_default(raw, &mut req) {
                    Ok(SecureStatus::Complete(meta)) => Ok((meta.consumed, req.count, meta.content_length, meta.is_chunked, meta.expect_100_continue, meta.host.map(|s| s.as_slice(raw).to_vec()))),
                    Ok(SecureStatus::Partial) => panic!("unexpected partial"),
                    Err(e) => Err(e),
                }
            })
            .collect::<Vec<_>>()
    };

    let base = eval_base(eval_all);
    assert!(base[0].is_ok());
    assert!(base[1].as_ref().unwrap().3 && base[1].as_ref().unwrap().4);
    assert_eq!(base[2], Err(span::SecureError::DuplicateHost));
    assert_eq!(base[3], Err(span::SecureError::ContentLengthAndTransferEncoding));
    assert_eq!(base[4], Err(span::SecureError::ConnectionListsFramingHeader));
    assert_eq!(base[5], Err(span::SecureError::UnderscoreInHeaderName));
    assert_eq!(base[6].as_ref().unwrap().2, Some(42));
    assert_eq!(base[7], Err(span::SecureError::DuplicateHost));
    assert_eq!(base[8], Err(span::SecureError::UnderscoreInHeaderName));

    check_all_tiers(&base, "fused secure request", eval_all);
}

#[test]
fn simd_tier_parity_resume_full_header_slice() {
    let sentinel = span::Header { name: span::Span { off: 0xDEAD_BEEF, len: 0xCAFE_BABE }, value: span::Span { off: 0x1111_2222, len: 0x3333_4444 } };
    let hdr_raw = b"Host: example.com\r\nX-Long-Header-Name: value_0123456789abcdef0123456789\r\n\r\n";
    let hdr_mid_val = b"Host: example.com\r\nX-Long-Header-Name: value_0123".len();
    let hdr_mid_name = b"Host: example.com\r\nX-Long-Hea".len();
    let req_raw = b"GET /api/v1/items HTTP/1.1\r\nHost: api.example.com\r\nX-Second-Header: value_0123456789abcdef\r\n\r\n";
    let req_mid_val = b"GET /api/v1/items HTTP/1.1\r\nHost: api.example.com\r\nX-Second-Header: value_01".len();
    let resp_raw = b"HTTP/1.1 200 OK\r\nServer: marbhttp/1.0\r\nX-Second-Header: value_0123456789abcdef\r\n\r\n";
    let resp_mid_val = b"HTTP/1.1 200 OK\r\nServer: marbhttp/1.0\r\nX-Second-Header: value_01".len();
    let cfg = SecureConfig::default();

    let eval_resume_full = || {
        let mut out = Vec::new();
        for &split in &[hdr_mid_val, hdr_mid_name] {
            let (mut hs, mut cur) = ([sentinel; 2], ParseCursor::new());
            let r1 = span::parse_headers_resume(&hdr_raw[..split], &mut hs, &mut cur);
            hs[1] = sentinel;
            let r2 = span::parse_headers_resume(hdr_raw, &mut hs[..1], &mut cur);
            assert_eq!(hs[1], sentinel);
            out.push((r1, r2));

            let (mut hs_inc, mut cur_inc) = ([sentinel; 2], ParseCursor::new());
            let r3 = span::parse_headers_resume(&hdr_raw[..split], &mut hs_inc, &mut cur_inc);
            hs_inc[1] = sentinel;
            let r4 = span::parse_headers_resume(&hdr_raw[..split + 3], &mut hs_inc[..1], &mut cur_inc);
            assert_eq!(hs_inc[1], sentinel);
            out.push((r3, r4));
        }

        let (mut rhead, mut rcur, mut rhs) = (span::RequestHead::default(), ParseCursor::new(), [sentinel; 2]);
        let rr1 = span::parse_request_resume_with_headers(&req_raw[..req_mid_val], &mut rhead, &mut rhs, &mut rcur);
        rhs[1] = sentinel;
        let rr2 = span::parse_request_resume_with_headers(req_raw, &mut rhead, &mut rhs[..1], &mut rcur);
        assert_eq!(rhs[1], sentinel);

        let (mut srhead, mut srcur, mut srhs) = (span::RequestHead::default(), ParseCursor::new(), [sentinel; 2]);
        let sr1 = span::parse_request_secure_resume_with_headers(&req_raw[..req_mid_val], &mut srhead, &mut srhs, &mut srcur, &cfg);
        srhs[1] = sentinel;
        let sr2 = span::parse_request_secure_resume_with_headers(req_raw, &mut srhead, &mut srhs[..1], &mut srcur, &cfg);
        assert_eq!(srhs[1], sentinel);

        let (mut phead, mut pcur, mut phs) = (span::ResponseHead::default(), ParseCursor::new(), [sentinel; 2]);
        let pr1 = span::parse_response_resume_with_headers(&resp_raw[..resp_mid_val], &mut phead, &mut phs, &mut pcur);
        phs[1] = sentinel;
        let pr2 = span::parse_response_resume_with_headers(resp_raw, &mut phead, &mut phs[..1], &mut pcur);
        assert_eq!(phs[1], sentinel);

        let (mut sphead, mut spcur, mut sphs) = (span::ResponseHead::default(), ParseCursor::new(), [sentinel; 2]);
        let sp1 = span::parse_response_secure_resume_with_headers(&resp_raw[..resp_mid_val], &mut sphead, &mut sphs, &mut spcur, &cfg);
        sphs[1] = sentinel;
        let sp2 = span::parse_response_secure_resume_with_headers(resp_raw, &mut sphead, &mut sphs[..1], &mut spcur, &cfg);
        assert_eq!(sphs[1], sentinel);

        (out, (rr1, rr2), (sr1, sr2), (pr1, pr2), (sp1, sp2))
    };

    let base = eval_base(eval_resume_full);
    for &(r1, r2) in &base.0 {
        assert_eq!(r1, Err(span::Error::Incomplete));
        assert_eq!(r2, Err(span::Error::TooManyHeaders));
    }
    assert_eq!(base.1, (Err(span::Error::Incomplete), Err(span::Error::TooManyHeaders)));
    assert_eq!(base.2, (Ok(SecureStatus::Partial), Err(span::SecureError::TooLarge)));
    assert_eq!(base.3, (Err(span::Error::Incomplete), Err(span::Error::TooManyHeaders)));
    assert_eq!(base.4, (Ok(SecureResponseStatus::Partial), Err(span::SecureError::TooLarge)));

    check_all_tiers(&base, "resume full header slice", eval_resume_full);
}
