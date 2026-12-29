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

fn push_padded(out: &mut Vec<Vec<u8>>, pre: &[u8], fill: u8, pads: &[usize], suf: &[u8]) {
    for &pad in pads {
        let mut msg = Vec::with_capacity(pre.len() + pad + suf.len());
        msg.extend_from_slice(pre);
        msg.extend(core::iter::repeat_n(fill, pad));
        msg.extend_from_slice(suf);
        out.push(msg);
    }
}

fn build_request_corpus() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = [
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".as_slice(),
        b"POST /api/v1/items?a=1&b=2 HTTP/1.1\r\nHost: api.example.com:8443\r\nUser-Agent: marb-tier-test/1.0\r\nAccept: text/html, application/json;q=0.9, */*;q=0.1\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 123\r\nX-Trace-Id: 0123456789abcdef0123456789abcdef\r\nConnection: keep-alive\r\n\r\n",
        b"GET /bad\x01path HTTP/1.1\r\nHost: ex.com\r\n\r\n",
        b"GET /ok HTTP/1.1\r\nHost: ex.com\r\nX_Under: 1\r\n\r\n",
        b"GET /ok HTTP/1.1\r\nHost: ex.com\nAccept: */*\r\n\r\n",
        b"GET /short HTTP/1.1\r\nHost: ex.com\r\n",
        b"GET /badhdr HTTP/1.1\r\nHost: ex.com\r\nBad Name: val\r\n\r\n",
        b"GET /badval HTTP/1.1\r\nHost: ex.com\r\nX-A: a\x00b\r\n\r\n",
    ]
    .into_iter()
    .map(Vec::from)
    .collect();
    push_padded(&mut out, b"GET /p HTTP/1.1\r\nHost: ex.com\r\nX-Pad: ", b'a', &[0, 1, 7, 15, 16, 31, 32, 47, 48, 63, 64, 79, 80, 95, 96, 127, 128, 192], b"\r\nX-End: ok\r\n\r\n");
    push_padded(&mut out, b"GET /long-name HTTP/1.1\r\nHost: ex.com\r\n", b'x', &[72], b": value\r\nContent-Length: 0\r\n\r\n");
    push_padded(&mut out, b"GET /", b'p', &[80], b"?q=1 HTTP/1.1\r\nHost: ex.com\r\n\r\n");
    let mut many = b"GET /many HTTP/1.1\r\nHost: ex.com\r\n".to_vec();
    for i in 0..70u32 {
        many.extend_from_slice(format!("X-H-{i:02}: val-{i:02}\r\n").as_bytes());
    }
    many.extend_from_slice(b"\r\n");
    out.push(many);
    out
}

fn build_response_corpus() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = [
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
        b"HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes 0-99/1000\r\nContent-Length: 100\r\nETag: \"abc123\"\r\nServer: marbhttp/1.0\r\nX-Extra: 0123456789abcdefghijklmnopqrstuvwxyz\r\n\r\n",
        b"HTTP/1.1 999 Bad\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX_Under: 1\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n",
    ]
    .into_iter()
    .map(Vec::from)
    .collect();
    push_padded(&mut out, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Pad: ", b'z', &[0, 15, 31, 47, 63, 76, 95, 127, 160], b"\r\n\r\n");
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

fn resume_split<T, E>(raw: &[u8], is_partial: fn(&T) -> bool, mut step: impl FnMut(&[u8]) -> Result<T, E>) -> Result<T, E> {
    match step(&raw[..raw.len() / 2]) {
        Ok(ref v) if is_partial(v) => step(raw),
        other => other,
    }
}

fn eval_req(raw: &[u8], cfg: &SecureConfig) -> ReqSnapshot {
    let mut compat_buf = [EMPTY_HEADER; 80];
    let mut compat_req = Request::new(&mut compat_buf);
    let compat = compat_req.parse(raw);
    let compat_hdrs = if compat.is_ok() { compat_req.headers.iter().map(|h| (h.name.as_bytes().to_vec(), h.value.to_vec())).collect() } else { Vec::new() };
    let (mut r1, mut r2, mut r3, mut r4) = (RequestN::<80>::default(), RequestN::<80>::default(), RequestN::<80>::default(), RequestN::<80>::default());
    let span_fast = span::parse_request(raw, &mut r1);
    let sec = span::parse_request_secure(raw, &mut r2, cfg);
    let sec_resume_full = span::parse_request_secure_resume(raw, &mut r3, &mut ParseCursor::new(), cfg);
    let mut cur4 = ParseCursor::new();
    let sec_resume_split = resume_split(raw, |s| matches!(s, SecureStatus::Partial), |b| span::parse_request_secure_resume(b, &mut r4, &mut cur4, cfg));
    let lazy_host = lazy::parse_head(raw).map(|(h, n)| (n, lazy::get_header(raw, &h, b"host")));
    let lazy_index = lazy::parse_head(raw).map(|(h, _)| {
        let (idx, hdrs) = (lazy::build_header_index(raw, &h), r1.headers_slice());
        (idx.get_span(KnownHeader::Host, raw, hdrs), idx.get_span(KnownHeader::ContentLength, raw, hdrs), idx.get_span(KnownHeader::ContentType, raw, hdrs))
    });
    ReqSnapshot { compat, compat_hdrs, span_fast, span_count: r1.count, sec, sec_resume_full, sec_resume_split, lazy_host, lazy_index }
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
    let (mut r1, mut r2, mut r3, mut r4) = (ResponseN::<80>::default(), ResponseN::<80>::default(), ResponseN::<80>::default(), ResponseN::<80>::default());
    let span_fast = span::parse_response(raw, &mut r1);
    let sec = span::parse_response_secure(raw, &mut r2, cfg);
    let sec_resume_full = span::parse_response_secure_resume(raw, &mut r3, &mut ParseCursor::new(), cfg);
    let mut cur4 = ParseCursor::new();
    let sec_resume_split = resume_split(raw, |s| matches!(s, SecureResponseStatus::Partial), |b| span::parse_response_secure_resume(b, &mut r4, &mut cur4, cfg));
    RespSnapshot { compat, compat_hdrs, span_fast, span_count: r1.count, sec, sec_resume_full, sec_resume_split }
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
    assert_eq!((base.1, &base.2, &base.3, base.4, &base.5, base.6), (Err(span::SecureError::TooLarge), &vec![b"a".to_vec(), b"b".to_vec()], &Ok(Some(b"42".to_vec())), false, &Some(b"42".to_vec()), Ok(req.len())));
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
    assert!(base.0.is_ok() && base.1[0].is_ok() && base.1[1].is_ok() && base.1[2] == Err(span::Error::Invalid) && base.2.is_ok() && base.4[0].1.is_ok());
    assert_eq!(
        (&base.3[0], &base.3[4], &base.3[6], &base.4[5].1, base.5 .1, &base.5 .2, &base.5 .5, base.5 .6.len(), base.5 .8),
        (
            &Ok(vec![range::ByteRangeSpec::FromTo(0, 499)]),
            &Err(range::RangeError::InvalidBounds),
            &Err(range::RangeError::InvalidUnit),
            &Err(span::SecureError::MalformedRequestTarget),
            9,
            &Some(b"api.example.com:8443".to_vec()),
            &Some(b"1024".to_vec()),
            2,
            false
        )
    );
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
    assert!(base[0].is_ok() && base[1].as_ref().unwrap().3 && base[1].as_ref().unwrap().4 && base[6].as_ref().unwrap().2 == Some(42));
    for (idx, err) in [
        (2, span::SecureError::DuplicateHost),
        (3, span::SecureError::ContentLengthAndTransferEncoding),
        (4, span::SecureError::ConnectionListsFramingHeader),
        (5, span::SecureError::UnderscoreInHeaderName),
        (7, span::SecureError::DuplicateHost),
        (8, span::SecureError::UnderscoreInHeaderName),
    ] {
        assert_eq!(base[idx], Err(err));
    }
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
        fn check_two<H: Default, T>(sentinel: span::Header, part: &[u8], full: &[u8], mut f: impl FnMut(&[u8], &mut H, &mut [span::Header], &mut ParseCursor) -> T) -> (T, T) {
            let (mut head, mut cur, mut hs) = (H::default(), ParseCursor::new(), [sentinel; 2]);
            let r1 = f(part, &mut head, &mut hs, &mut cur);
            hs[1] = sentinel;
            let r2 = f(full, &mut head, &mut hs[..1], &mut cur);
            assert_eq!(hs[1], sentinel);
            (r1, r2)
        }
        let mut out = Vec::new();
        for &split in &[hdr_mid_val, hdr_mid_name] {
            out.push(check_two::<(), _>(sentinel, &hdr_raw[..split], hdr_raw, |b, _, hs, c| span::parse_headers_resume(b, hs, c)));
            out.push(check_two::<(), _>(sentinel, &hdr_raw[..split], &hdr_raw[..split + 3], |b, _, hs, c| span::parse_headers_resume(b, hs, c)));
        }
        let rr = check_two::<span::RequestHead, _>(sentinel, &req_raw[..req_mid_val], req_raw, span::parse_request_resume_with_headers);
        let sr = check_two::<span::RequestHead, _>(sentinel, &req_raw[..req_mid_val], req_raw, |b, h, hs, c| span::parse_request_secure_resume_with_headers(b, h, hs, c, &cfg));
        let pr = check_two::<span::ResponseHead, _>(sentinel, &resp_raw[..resp_mid_val], resp_raw, span::parse_response_resume_with_headers);
        let sp = check_two::<span::ResponseHead, _>(sentinel, &resp_raw[..resp_mid_val], resp_raw, |b, h, hs, c| span::parse_response_secure_resume_with_headers(b, h, hs, c, &cfg));
        (out, rr, sr, pr, sp)
    };

    let base = eval_base(eval_resume_full);
    for &(r1, r2) in &base.0 {
        assert_eq!((r1, r2), (Err(span::Error::Incomplete), Err(span::Error::TooManyHeaders)));
    }
    assert_eq!(
        (base.1, base.2, base.3, base.4),
        (
            (Err(span::Error::Incomplete), Err(span::Error::TooManyHeaders)),
            (Ok(SecureStatus::Partial), Err(span::SecureError::TooLarge)),
            (Err(span::Error::Incomplete), Err(span::Error::TooManyHeaders)),
            (Ok(SecureResponseStatus::Partial), Err(span::SecureError::TooLarge)),
        )
    );
    check_all_tiers(&base, "resume full header slice", eval_resume_full);
}

#[test]
fn simd_tier_parity_header_index_and_index_headers_into() {
    let mut boundary_req = b"GET /idx HTTP/1.1\r\nHost: a.example\r\n".to_vec();
    boundary_req.extend_from_slice(b"X-Pad-Name-To-Hit-Sixty-Four-Byte-Boundary: 0123456789abcdef\r\n");
    boundary_req.extend_from_slice(b"Content-Length: 123\r\nConnection: keep-alive\r\nUser-Agent: marb/1.0\r\n\r\n");

    let bare_lf_req = b"GET /lf HTTP/1.1\nHost: lf.example\nContent-Type: text/plain\nX-No-Colon-Long-Name-Spanning-More-Than-Sixty-Four-Bytes-Without-Any-Delimiter\nContent-Length: 7\n\n";
    let synth_raw = b"GET /s HTTP/1.1\r\nHost: synth.example\r\nContent-Length: 9\r\n";
    let synth_head = lazy::LazyHead { method: span::Span { off: 0, len: 3 }, path: span::Span { off: 4, len: 2 }, version: 1, headers_start: 17, headers_end: synth_raw.len() as u32 };

    let eval_idx = || {
        let (h1, _) = lazy::parse_head(&boundary_req).unwrap();
        let bi1 = lazy::build_header_index(&boundary_req, &h1);
        let mut out1 = [span::Header::default(); 16];
        let mut idx1 = marbhttp_header::HeaderIndex::empty();
        let act1 = lazy::index_headers_into(&boundary_req, &h1, &mut out1, &mut idx1).unwrap();
        let mut out1_pair = [span::Header::default(); 16];
        let (idx1_pair, act1_pair) = lazy::index_headers(&boundary_req, &h1, &mut out1_pair).unwrap();
        assert_eq!(idx1, idx1_pair);
        assert_eq!(act1.len(), act1_pair.len());

        let (h2, _) = lazy::parse_head(bare_lf_req).unwrap();
        let bi2 = lazy::build_header_index(bare_lf_req, &h2);
        let err2 = lazy::index_headers_into(bare_lf_req, &h2, &mut [span::Header::default(); 16], &mut marbhttp_header::HeaderIndex::empty()).unwrap_err();

        let mut out3 = [span::Header::default(); 8];
        let mut idx3 = marbhttp_header::HeaderIndex::empty();
        let act3 = lazy::index_headers_into(synth_raw, &synth_head, &mut out3, &mut idx3).unwrap();
        let s_host = idx3.get(KnownHeader::Host, synth_raw, act3).map(|v| v.to_vec());
        let s_cl = idx3.get(KnownHeader::ContentLength, synth_raw, act3).map(|v| v.to_vec());

        (bi1, idx1, idx1.get(KnownHeader::ContentLength, &boundary_req, act1).map(|v| v.to_vec()), bi2, err2, s_host, s_cl)
    };
    let base = eval_base(eval_idx);
    assert_eq!(base.0, base.1);
    assert_eq!(base.2.as_deref(), Some(b"123".as_slice()));
    assert_eq!(base.4, span::Error::Invalid);
    assert_eq!(base.5.as_deref(), Some(b"synth.example".as_slice()));
    assert_eq!(base.6.as_deref(), Some(b"9".as_slice()));
    check_all_tiers(&base, "header_index and index_headers_into", eval_idx);
}

#[test]
fn simd_tier_parity_compat_short_error_restoration() {
    let req_cases: &[&[u8]] =
        &[b"GET /a HTTP/1.1\r\nHost: a.b\r\n\r\n", b"GET /a HTTP/1.1\r\nHost: a.b\r\nX-A: 1\r\nX-B: 2\r\n\r\n", b"GET /a HTTP/1.1\r\nHost: a.b\r\nBad Header: x\r\n\r\n", b"GET /a HTTP/1.1\r\nHost: a.b\r\nX-Part: 1"];
    let resp_cases: &[&[u8]] = &[b"HTTP/1.1 200 OK\r\nHost: a.b\r\n\r\n", b"HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n", b"HTTP/1.1 200 OK\r\nA: 1\r\nBad Hdr: x\r\n\r\n", b"HTTP/1.1 200 OK\r\nA: 1\r\nB: 2"];
    let hdr_cases: &[&[u8]] = &[b"Host: a.b\r\nX-A: 1\r\n\r\n", b"A: 1\r\nB: 2\r\nC: 3\r\n\r\n", b"A: 1\r\nBad Hdr: x\r\n\r\n", b"A: 1\r\nB: 2"];
    let eval_compat = || {
        let mut results = Vec::new();
        for &raw in req_cases {
            let mut hs = [EMPTY_HEADER; 2];
            let mut req = Request::new(&mut hs);
            let r = req.parse(raw);
            if matches!(r, Ok(marbhttp_header::Status::Partial)) {
                assert!(req.headers.iter().all(|h| *h == EMPTY_HEADER), "req partial leaked header slot for {:?}", core::str::from_utf8(raw));
            } else if r.is_err() {
                for h in req.headers.iter() {
                    let _ = (h.name.as_bytes(), h.value);
                }
            }
            let mut uninit = [const { core::mem::MaybeUninit::uninit() }; 2];
            let mut req_u = Request::new(&mut []);
            let ru = req_u.parse_with_uninit_headers(raw, &mut uninit);
            assert_eq!(r, ru);
            results.push(r);
        }
        for &raw in resp_cases {
            let mut hs = [EMPTY_HEADER; 2];
            let mut resp = Response::new(&mut hs);
            let r = resp.parse(raw);
            if matches!(r, Ok(marbhttp_header::Status::Partial)) {
                assert!(resp.headers.iter().all(|h| *h == EMPTY_HEADER), "resp partial leaked header slot for {:?}", core::str::from_utf8(raw));
            } else if r.is_err() {
                for h in resp.headers.iter() {
                    let _ = (h.name.as_bytes(), h.value);
                }
            }
            results.push(r);
        }
        for &raw in hdr_cases {
            let mut hs = [EMPTY_HEADER; 2];
            let r = marbhttp_header::parse_headers(raw, &mut hs).map(|st| match st {
                marbhttp_header::Status::Complete((n, _)) => marbhttp_header::Status::Complete(n),
                marbhttp_header::Status::Partial => marbhttp_header::Status::Partial,
            });
            if matches!(r, Ok(marbhttp_header::Status::Partial)) {
                assert!(hs.iter().all(|h| *h == EMPTY_HEADER), "headers partial leaked header slot for {:?}", core::str::from_utf8(raw));
            } else if r.is_err() {
                for h in hs.iter() {
                    let _ = (h.name.as_bytes(), h.value);
                }
            }
            results.push(r);
        }
        results
    };
    let base = eval_base(eval_compat);
    check_all_tiers(&base, "compat short error restoration", eval_compat);
}

#[test]
fn simd_tier_parity_lazy_batch_iter_and_folded_tiers() {
    let mut multi = b"GET /batch HTTP/1.1\r\nHost: ex.com\r\n".to_vec();
    for i in 0..12 {
        multi.extend_from_slice(format!("X-Item: v{i:02}\r\nX-Other-{i:02}: pad-0123456789\r\n").as_bytes());
    }
    multi.extend_from_slice(b"\r\n");

    let fold_small_no = b"GET / HTTP/1.1\r\nA: 1\r\n\r\n";
    let fold_small_yes = b"GET / HTTP/1.1\r\nA: 1\r\n 2\r\n\r\n";
    let fold_mid_no = b"GET / HTTP/1.1\r\nHost: ex.com\r\nA: 1234\r\n\r\n";
    let fold_mid_yes = b"GET / HTTP/1.1\r\nHost: ex.com\r\n\tcont\r\n\r\n";
    let fold_big_yes = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Long-Header: 0123456789abcdef\r\n folded\r\n\r\n";

    let eval_lazy = || {
        let (head, _) = lazy::parse_head(&multi).unwrap();
        let iter = lazy::get_all(&multi, &head, b"x-item");
        let cloned = iter.clone();
        let mut by_next = Vec::new();
        let mut it = iter;
        for sp in it.by_ref() {
            by_next.push(sp.as_slice(&multi).to_vec());
        }
        assert_eq!(it.next(), None);
        let by_fold = cloned.fold(Vec::new(), |mut acc, sp| {
            acc.push(sp.as_slice(&multi).to_vec());
            acc
        });
        assert_eq!(by_next, by_fold);
        assert_eq!(by_next.len(), 12);

        for bad in [b"a:b".as_slice(), b"a\rb", b"a\nb"] {
            assert_eq!(lazy::get_header(&multi, &head, bad), None);
            assert_eq!(lazy::get_all(&multi, &head, bad).count(), 0);
        }

        let folds = [fold_small_no.as_slice(), fold_small_yes, fold_mid_no, fold_mid_yes, fold_big_yes]
            .into_iter()
            .map(|raw| {
                let (h, _) = lazy::parse_head(raw).unwrap();
                lazy::has_folded_line(raw, &h)
            })
            .collect::<Vec<_>>();
        (by_next, folds)
    };
    let base = eval_base(eval_lazy);
    assert_eq!(base.1, vec![false, true, false, true, true]);
    check_all_tiers(&base, "lazy batch iter and folded tiers", eval_lazy);
}

#[test]
fn simd_tier_parity_resume_64b_splits_and_pipelined() {
    let mut raw = b"GET /pipe HTTP/1.1\r\nHost: pipe.example.com\r\n".to_vec();
    for i in 0..8 {
        raw.extend_from_slice(format!("X-Line-{i:02}: val-{i:02}-0123456789abcdef\r\n").as_bytes());
    }
    raw.extend_from_slice(b"\r\nBODY-PAYLOAD-AND-NEXT-REQUEST");
    let head_len = raw.len() - b"BODY-PAYLOAD-AND-NEXT-REQUEST".len();

    let eval_pipe = || {
        let mut outs = Vec::new();
        for &split in &[31usize, 32, 63, 64, 95, 96, 127, 128, head_len - 2, head_len - 1] {
            let mut req = RequestN::<32>::default();
            let mut cur = ParseCursor::new();
            let r1 = span::parse_request_resume(&raw[..split], &mut req, &mut cur);
            assert_eq!(r1, Err(span::Error::Incomplete), "split={split}");
            let r2 = span::parse_request_resume(&raw, &mut req, &mut cur).unwrap();
            assert_eq!(r2, head_len);
            assert_eq!(req.count, 9);
            outs.push((split, r2, req.count));
        }
        let mut req_full = RequestN::<32>::default();
        let mut cur_full = ParseCursor::new();
        let r_full = span::parse_request_resume(&raw, &mut req_full, &mut cur_full).unwrap();
        assert_eq!(r_full, head_len);
        outs
    };
    let base = eval_base(eval_pipe);
    check_all_tiers(&base, "resume 64B splits and pipelined", eval_pipe);
}

#[test]
fn simd_tier_parity_short_rest_targets_and_max_target() {
    let valid_cases: &[(&[u8], &[u8])] = &[
        (b"GET /api_v1/items HTTP/1.1\r\nHost: a.com\r\n\r\n", b"/api_v1/items"),
        (b"GET /users?id=42&ok=1 HTTP/1.1\r\nHost: a.com\r\n\r\n", b"/users?id=42&ok=1"),
        (b"GET /v1/orders/1234567 HTTP/1.1\r\nHost: a.com\r\n\r\n", b"/v1/orders/1234567"),
        (b"GET /v1/resources/abc_def/items?page=2&lim=50 HTTP/1.1\r\nHost: a.co\r\n\r\n", b"/v1/resources/abc_def/items?page=2&lim=50"),
        (b"POST /api/v2/user_profile_settings/update_item?x=1 HTTP/1.1\r\nHost: a.b\r\n\r\n", b"/api/v2/user_profile_settings/update_item?x=1"),
    ];
    let invalid_cases: &[&[u8]] = &[
        b"GET //double/slash HTTP/1.1\r\nHost: a.com\r\n\r\n",
        b"GET /with#fragment HTTP/1.1\r\nHost: a.com\r\n\r\n",
        b"GET /ctl\x01bad HTTP/1.1\r\nHost: a.com\r\n\r\n",
        b"GET /long_invalid_path_with#frag HTTP/1.1\r\nHost: a.com\r\n\r\n",
    ];
    let eval_short = || {
        let mut results = Vec::new();
        for &(raw, expected_path) in valid_cases {
            assert!((32..=80).contains(&raw.len()), "len={}", raw.len());
            let mut req = span::Request::default();
            let n = span::parse_request(raw, &mut req).unwrap();
            assert_eq!((n, req.path.as_slice(raw)), (raw.len(), expected_path));

            let mut sreq = span::Request::default();
            let SecureStatus::Complete(o) = span::parse_request_secure_default(raw, &mut sreq).unwrap() else {
                panic!("expected complete");
            };
            assert_eq!((o.consumed, o.path.as_slice(raw)), (raw.len(), expected_path));

            // Exact max_target boundary: plen == max_target succeeds, plen == max_target + 1 fails with TooLarge.
            let cfg_exact = SecureConfig::new().with_max_target(expected_path.len());
            let mut sreq_exact = span::Request::default();
            assert!(matches!(span::parse_request_secure(raw, &mut sreq_exact, &cfg_exact), Ok(SecureStatus::Complete(co)) if co.path.as_slice(raw) == expected_path));
            let cfg_tight = SecureConfig::new().with_max_target(expected_path.len() - 1);
            let mut sreq_tight = span::Request::default();
            assert_eq!(span::parse_request_secure(raw, &mut sreq_tight, &cfg_tight), Err(span::SecureError::TargetTooLarge));
            results.push((n, o.header_count, expected_path.len()));
        }
        let mut inv_res = Vec::new();
        for &raw in invalid_cases {
            assert!((32..=80).contains(&raw.len()), "len={}", raw.len());
            let mut req = span::Request::default();
            let r_def = span::parse_request(raw, &mut req).map(|n| (n, req.path.len));
            let mut sreq = span::Request::default();
            let r_sec = span::parse_request_secure_default(raw, &mut sreq);
            assert!(r_sec.is_err(), "expected secure error for {:?}", core::str::from_utf8(raw));
            inv_res.push((r_def, r_sec.err()));
        }
        (results, inv_res)
    };
    let base = eval_base(eval_short);
    check_all_tiers(&base, "short REST targets and max_target", eval_short);
}
