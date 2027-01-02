use marbhttp_header::{
    lazy, range,
    span::{self, KnownHeader, ParseCursor, RequestN, ResponseN, SecureConfig, SecureResponseStatus, SecureStatus},
    uri, Request, Response, Status as CompatStatus, EMPTY_HEADER,
};

use crate::tiers::{
    assert_headers_simd_vs_scalar, assert_range_simd_vs_scalar, assert_req_simd_vs_scalar, assert_resp_simd_vs_scalar, assert_uri_simd_vs_scalar, scalar_parse_request_ref, scalar_parse_response_ref, with_all_tiers,
    with_all_tiers_vs_scalar,
};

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
        concat!(
            "POST /api/v1/items?a=1&b=2 HTTP/1.1\r\nHost: api.example.com:8443\r\n",
            "User-Agent: marb-tier-test/1.0\r\nAccept: text/html, application/json;q=0.9, */*;q=0.1\r\n",
            "Content-Type: application/json; charset=utf-8\r\nContent-Length: 123\r\n",
            "X-Trace-Id: 0123456789abcdef0123456789abcdef\r\nConnection: keep-alive\r\n\r\n"
        )
        .as_bytes(),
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
        concat!(
            "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\n",
            "Content-Range: bytes 0-99/1000\r\nContent-Length: 100\r\nETag: \"abc123\"\r\n",
            "Server: marbhttp/1.0\r\nX-Extra: 0123456789abcdefghijklmnopqrstuvwxyz\r\n\r\n"
        )
        .as_bytes(),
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
struct CommonSnapshot<S> {
    compat: Result<CompatStatus<usize>, marbhttp_header::Error>,
    compat_hdrs: Vec<(Vec<u8>, Vec<u8>)>,
    span_fast: Result<usize, span::Error>,
    span_count: usize,
    sec: Result<S, span::SecureError>,
    sec_resume_full: Result<S, span::SecureError>,
    sec_resume_split: Result<S, span::SecureError>,
}

type ReqSnapshot = (CommonSnapshot<SecureStatus>, Result<(usize, Option<span::Span>), span::Error>, Result<LazyIndexTriple, span::Error>);
type RespSnapshot = CommonSnapshot<SecureResponseStatus>;

fn resume_split<T, E>(raw: &[u8], is_partial: fn(&T) -> bool, mut step: impl FnMut(&[u8]) -> Result<T, E>) -> Result<T, E> {
    match step(&raw[..raw.len() / 2]) {
        Ok(ref v) if is_partial(v) => step(raw),
        other => other,
    }
}

fn collect_compat_hdrs(hdrs: &[marbhttp_header::Header<'_>], ok: bool) -> Vec<(Vec<u8>, Vec<u8>)> {
    if ok {
        hdrs.iter().map(|h| (h.name.as_bytes().to_vec(), h.value.to_vec())).collect()
    } else {
        Vec::new()
    }
}

fn eval_req(raw: &[u8], cfg: &SecureConfig) -> ReqSnapshot {
    let mut compat_buf = [EMPTY_HEADER; 80];
    let mut compat_req = Request::new(&mut compat_buf);
    let compat = compat_req.parse(raw);
    let compat_hdrs = collect_compat_hdrs(compat_req.headers, compat.is_ok());
    let (mut r1, mut r2, mut r3, mut r4, mut cur4) = (RequestN::<80>::default(), RequestN::<80>::default(), RequestN::<80>::default(), RequestN::<80>::default(), ParseCursor::new());
    let span_fast = span::parse_request(raw, &mut r1);
    let scalar_req = scalar_parse_request_ref(raw, 80);
    assert_eq!(span_fast, scalar_req.as_ref().map(|s| s.0).map_err(|&e| e), "active SIMD parse_request diverged from pure scalar oracle");
    if let Ok((_, ref sm, ref sp, sv, ref sh)) = scalar_req {
        assert_eq!((r1.method_slice(raw), r1.path_slice(raw), r1.version), (sm.as_slice(), sp.as_slice(), sv));
        let got_hdrs: Vec<(Vec<u8>, Vec<u8>)> = r1.headers_iter(raw).map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
        assert_eq!(&got_hdrs, sh);
    }
    let common = CommonSnapshot {
        compat,
        compat_hdrs,
        span_fast,
        span_count: r1.count,
        sec: span::parse_request_secure(raw, &mut r2, cfg),
        sec_resume_full: span::parse_request_secure_resume(raw, &mut r3, &mut ParseCursor::new(), cfg),
        sec_resume_split: resume_split(raw, |s| matches!(s, SecureStatus::Partial), |b| span::parse_request_secure_resume(b, &mut r4, &mut cur4, cfg)),
    };
    let lazy_host = lazy::parse_head(raw).map(|(h, n)| (n, lazy::get_header(raw, &h, b"host")));
    let lazy_index = lazy::parse_head(raw).map(|(h, _)| {
        let (idx, hdrs) = (lazy::build_header_index(raw, &h), r1.headers_slice());
        (idx.get_span(KnownHeader::Host, raw, hdrs), idx.get_span(KnownHeader::ContentLength, raw, hdrs), idx.get_span(KnownHeader::ContentType, raw, hdrs))
    });
    (common, lazy_host, lazy_index)
}

fn eval_resp(raw: &[u8], cfg: &SecureConfig) -> RespSnapshot {
    let mut compat_buf = [EMPTY_HEADER; 80];
    let mut compat_resp = Response::new(&mut compat_buf);
    let compat = compat_resp.parse(raw);
    let compat_hdrs = collect_compat_hdrs(compat_resp.headers, compat.is_ok());
    let (mut r1, mut r2, mut r3, mut r4, mut cur4) = (ResponseN::<80>::default(), ResponseN::<80>::default(), ResponseN::<80>::default(), ResponseN::<80>::default(), ParseCursor::new());
    let span_fast = span::parse_response(raw, &mut r1);
    let scalar_resp = scalar_parse_response_ref(raw, 80);
    assert_eq!(span_fast, scalar_resp.as_ref().map(|s| s.0).map_err(|&e| e), "active SIMD parse_response diverged from pure scalar oracle");
    if let Ok((_, sv, sc, ref sr, ref sh)) = scalar_resp {
        assert_eq!((r1.version, r1.code, r1.reason_slice(raw)), (sv, sc, sr.as_slice()));
        let got_hdrs: Vec<(Vec<u8>, Vec<u8>)> = r1.headers_iter(raw).map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
        assert_eq!(&got_hdrs, sh);
    }
    CommonSnapshot {
        compat,
        compat_hdrs,
        span_fast,
        span_count: r1.count,
        sec: span::parse_response_secure(raw, &mut r2, cfg),
        sec_resume_full: span::parse_response_secure_resume(raw, &mut r3, &mut ParseCursor::new(), cfg),
        sec_resume_split: resume_split(raw, |s| matches!(s, SecureResponseStatus::Partial), |b| span::parse_response_secure_resume(b, &mut r4, &mut cur4, cfg)),
    }
}

#[test]
fn simd_tier_differential_parity_all_apis() {
    let (reqs, resps, cfg) = (build_request_corpus(), build_response_corpus(), SecureConfig::default().with_max_headers(80));
    let (base_reqs, base_resps): (Vec<ReqSnapshot>, Vec<RespSnapshot>) = with_all_tiers("req/resp", || (reqs.iter().map(|r| eval_req(r, &cfg)).collect(), resps.iter().map(|r| eval_resp(r, &cfg)).collect()));
    for (i, (r, _, _)) in base_reqs.iter().enumerate() {
        assert_eq!((&r.sec, &r.sec), (&r.sec_resume_full, &r.sec_resume_split), "req sec resume mismatch at idx={i}");
    }
    for (i, r) in base_resps.iter().enumerate() {
        assert_eq!((&r.sec, &r.sec), (&r.sec_resume_full, &r.sec_resume_split), "resp sec resume mismatch at idx={i}");
    }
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

    let ranges = concat!(
        "bytes=0-499|bytes=0-12345678901|bytes=0-123456789012|bytes=0-12345678901234567|",
        "bytes=0-12345678901234567890123|bytes=0-123456789012345678901234|",
        "bytes=0-9, 10-19, 20-29, 30-39, 40-49|bytes=-500|bytes=100-|bytes=99999999999999999999-100"
    );
    with_all_tiers_vs_scalar(
        "uri/range",
        || {
            let uris = targets.iter().map(|t| uri::parse_target_bytes(t)).collect::<Vec<_>>();
            let rngs = ranges
                .split('|')
                .map(|r| {
                    let mut out = [range::ByteRangeSpec::From(0); 16];
                    range::parse_byte_ranges_into(r.as_bytes(), &mut out).map(|n| out[..n].to_vec())
                })
                .collect::<Vec<_>>();
            (uris, rngs)
        },
        || {
            let uris = targets.iter().map(|t| marbhttp_header_secure::uri::parse_target_bytes(t)).collect::<Vec<_>>();
            let rngs = ranges
                .split('|')
                .map(|r| {
                    let mut out = [range::ByteRangeSpec::From(0); 16];
                    marbhttp_header_secure::range::parse_byte_ranges_into(r.as_bytes(), &mut out).map(|n| out[..n].to_vec())
                })
                .collect::<Vec<_>>();
            (uris, rngs)
        },
    );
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

    let _ = assert_req_simd_vs_scalar::<32>("extra_req_scalar", req);
    let base = with_all_tiers("extra", eval_extra);
    assert!(matches!(base.0, Ok(SecureStatus::Complete(_))));
    assert_eq!((base.1, &base.2, &base.3, base.4, &base.5, base.6), (Err(span::SecureError::TooLarge), &vec![b"a".to_vec(), b"b".to_vec()], &Ok(Some(b"42".to_vec())), false, &Some(b"42".to_vec()), Ok(req.len())));
    let mut r_plain = RequestN::<32>::default();
    assert_eq!(span::parse_request(req, &mut r_plain), Ok(req.len()));
    assert!(marbhttp_header_secure::validate_request_headers_strict(req, r_plain.headers_slice(), &tight, Some(r_plain.path), r_plain.version, Some(r_plain.method)).is_ok());
    assert_eq!(marbhttp_header_secure::validate_request_headers_strict(req, r_plain.headers_slice(), &too_tight, Some(r_plain.path), r_plain.version, Some(r_plain.method)), Err(span::SecureError::TooLarge));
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

    let range_inputs = "bytes=0-499|bytes=0-0, 1-1, 2-2, 3-3, 4-4, 5-5|bytes=0-99, 200-299, 400-499, 600-699, 800-899|bytes=100000000000000000-200000000000000000, -512, 999-|bytes=500-100|bytes=0-1, bad|items=0-10";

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
            .split('|')
            .map(|r| {
                let mut out = [range::ByteRangeSpec::From(0); 8];
                range::parse_byte_ranges_into(r.as_bytes(), &mut out).map(|n| out[..n].to_vec())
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

    let hdr_block = &long_req[long_req.iter().position(|&b| b == b'\n').unwrap() + 1..];
    let _ = assert_headers_simd_vs_scalar::<32>("avx2_long_hdr_block", hdr_block);
    let _ = assert_req_simd_vs_scalar::<32>("avx2_long_req", long_req);
    for r in range_inputs.split('|') {
        let _ = assert_range_simd_vs_scalar("avx2_range", r.as_bytes(), 8);
    }
    for &u in percent_uris {
        let _ = assert_uri_simd_vs_scalar("avx2_percent_uri", u, span::Span { off: 0, len: u.len() as u32 }, false);
    }
    let base = with_all_tiers("avx2/range/percent/lazy", eval_suite);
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

    let base = with_all_tiers("fused secure request", eval_all);
    for (idx, raw) in cases.iter().enumerate() {
        let _ = assert_req_simd_vs_scalar::<96>(&format!("fused_sec_req_{idx}"), raw);
        let mut r_plain = RequestN::<96>::default();
        assert_eq!(span::parse_request(raw, &mut r_plain), Ok(raw.len()));
        let scalar_sec = marbhttp_header_secure::validate_request_headers_strict(raw, r_plain.headers_slice(), &SecureConfig::default().with_max_headers(96), Some(r_plain.path), r_plain.version, Some(r_plain.method));
        assert_eq!(base[idx].as_ref().err(), scalar_sec.as_ref().err(), "fused secure vs scalar validate mismatch at idx={idx}");
    }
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

    let _ = assert_headers_simd_vs_scalar::<1>("resume_full_hdr_cap1", hdr_raw);
    let _ = assert_req_simd_vs_scalar::<1>("resume_full_req_cap1", req_raw);
    let _ = assert_resp_simd_vs_scalar::<1>("resume_full_resp_cap1", resp_raw);
    let base = with_all_tiers("resume full header slice", eval_resume_full);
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
    let _ = assert_req_simd_vs_scalar::<16>("header_index_boundary_req", &boundary_req);
    let _ = assert_req_simd_vs_scalar::<16>("header_index_bare_lf_req", bare_lf_req);
    let base = with_all_tiers("header_index and index_headers_into", eval_idx);
    assert_eq!(base.0, base.1);
    assert_eq!(base.2.as_deref(), Some(b"123".as_slice()));
    assert_eq!(base.4, span::Error::Invalid);
    assert_eq!(base.5.as_deref(), Some(b"synth.example".as_slice()));
    assert_eq!(base.6.as_deref(), Some(b"9".as_slice()));
}

#[test]
fn simd_tier_parity_compat_short_error_restoration() {
    let req_cases: &[&[u8]] =
        &[b"GET /a HTTP/1.1\r\nHost: a.b\r\n\r\n", b"GET /a HTTP/1.1\r\nHost: a.b\r\nX-A: 1\r\nX-B: 2\r\n\r\n", b"GET /a HTTP/1.1\r\nHost: a.b\r\nBad Header: x\r\n\r\n", b"GET /a HTTP/1.1\r\nHost: a.b\r\nX-Part: 1"];
    let resp_cases: &[&[u8]] = &[b"HTTP/1.1 200 OK\r\nHost: a.b\r\n\r\n", b"HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n", b"HTTP/1.1 200 OK\r\nA: 1\r\nBad Hdr: x\r\n\r\n", b"HTTP/1.1 200 OK\r\nA: 1\r\nB: 2"];
    let hdr_cases: &[&[u8]] = &[b"Host: a.b\r\nX-A: 1\r\n\r\n", b"A: 1\r\nB: 2\r\nC: 3\r\n\r\n", b"A: 1\r\nBad Hdr: x\r\n\r\n", b"A: 1\r\nB: 2"];
    let eval_compat = || {
        let check_slots = |r: &marbhttp_header::Result<usize>, hs: &[marbhttp_header::Header<'_>], label: &str, raw: &[u8]| {
            if matches!(r, Ok(marbhttp_header::Status::Partial)) {
                assert!(hs.iter().all(|h| *h == EMPTY_HEADER), "{label} partial leaked header slot for {:?}", core::str::from_utf8(raw));
            } else if r.is_err() {
                for h in hs.iter() {
                    assert!(h.name.is_ascii());
                }
            }
        };
        let mut results = Vec::new();
        for &raw in req_cases {
            let (mut hs, mut uninit, mut req_u) = ([EMPTY_HEADER; 2], [const { core::mem::MaybeUninit::uninit() }; 2], Request::new(&mut []));
            let mut req = Request::new(&mut hs);
            let r = req.parse(raw);
            check_slots(&r, req.headers, "req", raw);
            assert_eq!(r, req_u.parse_with_uninit_headers(raw, &mut uninit));
            results.push(r);
        }
        for &raw in resp_cases {
            let mut hs = [EMPTY_HEADER; 2];
            let mut resp = Response::new(&mut hs);
            let r = resp.parse(raw);
            check_slots(&r, resp.headers, "resp", raw);
            results.push(r);
        }
        for &raw in hdr_cases {
            let mut hs = [EMPTY_HEADER; 2];
            let r = marbhttp_header::parse_headers(raw, &mut hs).map(|st| match st {
                marbhttp_header::Status::Complete((n, _)) => marbhttp_header::Status::Complete(n),
                marbhttp_header::Status::Partial => marbhttp_header::Status::Partial,
            });
            check_slots(&r, &hs, "headers", raw);
            results.push(r);
        }
        results
    };
    for &raw in req_cases {
        let _ = assert_req_simd_vs_scalar::<2>("compat_short_req", raw);
    }
    for &raw in resp_cases {
        let _ = assert_resp_simd_vs_scalar::<2>("compat_short_resp", raw);
    }
    for &raw in hdr_cases {
        let _ = assert_headers_simd_vs_scalar::<2>("compat_short_hdr", raw);
    }
    with_all_tiers("compat short error restoration", eval_compat);
}

#[test]
fn simd_tier_parity_lazy_batch_iter_and_folded_tiers() {
    let mut multi = b"GET /batch HTTP/1.1\r\nHost: ex.com\r\n".to_vec();
    for i in 0..12 {
        multi.extend_from_slice(format!("X-Item: v{i:02}\r\nX-Other-{i:02}: pad-0123456789\r\n").as_bytes());
    }
    multi.extend_from_slice(b"\r\n");

    let fold_cases: &[&[u8]] = &[
        b"GET / HTTP/1.1\r\nA: 1\r\n\r\n",
        b"GET / HTTP/1.1\r\nA: 1\r\n 2\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: ex.com\r\nA: 1234\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: ex.com\r\n\tcont\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Long-Header: 0123456789abcdef\r\n folded\r\n\r\n",
    ];

    let eval_lazy = || {
        let (head, _) = lazy::parse_head(&multi).unwrap();
        let iter = lazy::get_all(&multi, &head, b"x-item");
        let cloned = iter.clone();
        let mut it = iter;
        let by_next: Vec<Vec<u8>> = it.by_ref().map(|sp| sp.as_slice(&multi).to_vec()).collect();
        let by_fold = cloned.fold(Vec::new(), |mut acc, sp| {
            acc.push(sp.as_slice(&multi).to_vec());
            acc
        });
        assert_eq!((it.next(), by_next.len(), &by_next), (None, 12, &by_fold));
        for bad in [b"a:b".as_slice(), b"a\rb", b"a\nb"] {
            assert_eq!((lazy::get_header(&multi, &head, bad), lazy::get_all(&multi, &head, bad).count()), (None, 0));
        }
        let folds = fold_cases.iter().map(|&raw| lazy::has_folded_line(raw, &lazy::parse_head(raw).unwrap().0)).collect::<Vec<_>>();
        (by_next, folds)
    };
    let scalar_multi = assert_req_simd_vs_scalar::<32>("lazy_batch_multi", &multi).unwrap();
    let scalar_items: Vec<Vec<u8>> = scalar_multi.4.iter().filter(|(k, _)| k.eq_ignore_ascii_case(b"x-item")).map(|(_, v)| v.clone()).collect();
    let base = with_all_tiers("lazy batch iter and folded tiers", eval_lazy);
    assert_eq!(base.0, scalar_items);
    assert_eq!(base.1, vec![false, true, false, true, true]);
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
    let _ = assert_req_simd_vs_scalar::<32>("resume_64b_pipelined", &raw);
    with_all_tiers("resume 64B splits and pipelined", eval_pipe);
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
    let invalid_cases: &[(&[u8], span::SecureError)] = &[
        (b"GET //double/slash HTTP/1.1\r\nHost: a.com\r\n\r\n", span::SecureError::MalformedRequestTarget),
        (b"GET /with#fragment HTTP/1.1\r\nHost: a.com\r\n\r\n", span::SecureError::MalformedRequestTarget),
        (b"GET /ctl\x01bad HTTP/1.1\r\nHost: a.com\r\n\r\n", span::SecureError::Parse(span::ParseError::Invalid)),
        (b"GET /long_invalid_path_with#frag HTTP/1.1\r\nHost: a.com\r\n\r\n", span::SecureError::MalformedRequestTarget),
    ];
    let eval_short = || {
        let mut results = Vec::new();
        let mut req = span::Request::default();
        for &(raw, expected_path) in valid_cases {
            assert!((32..=80).contains(&raw.len()), "len={}", raw.len());
            let n = span::parse_request(raw, &mut req).unwrap();
            assert_eq!((n, req.path.as_slice(raw)), (raw.len(), expected_path));

            let SecureStatus::Complete(o) = span::parse_request_secure_default(raw, &mut req).unwrap() else { panic!("expected complete") };
            assert_eq!((o.consumed, o.path.as_slice(raw)), (raw.len(), expected_path));

            // Exact max_target boundary: plen == max_target succeeds, plen == max_target + 1 fails with TargetTooLarge.
            assert!(matches!(span::parse_request_secure(raw, &mut req, &SecureConfig::new().with_max_target(expected_path.len())), Ok(SecureStatus::Complete(co)) if co.path.as_slice(raw) == expected_path));
            assert_eq!(span::parse_request_secure(raw, &mut req, &SecureConfig::new().with_max_target(expected_path.len() - 1)), Err(span::SecureError::TargetTooLarge));
            results.push((n, o.header_count, expected_path.len()));
        }
        let inv_res = invalid_cases
            .iter()
            .map(|&(raw, expected_err)| {
                assert!((32..=80).contains(&raw.len()), "len={}", raw.len());
                let r_def = span::parse_request(raw, &mut req).map(|n| (n, req.path.len));
                let r_sec = span::parse_request_secure_default(raw, &mut req);
                assert_eq!(r_sec, Err(expected_err), "expected {expected_err:?} for {:?}", core::str::from_utf8(raw));
                (r_def, r_sec.err())
            })
            .collect::<Vec<_>>();
        (results, inv_res)
    };
    for &(raw, _) in valid_cases {
        let _ = assert_req_simd_vs_scalar::<64>("short_rest_valid", raw);
    }
    for &(raw, _) in invalid_cases {
        let _ = assert_req_simd_vs_scalar::<64>("short_rest_invalid", raw);
    }
    with_all_tiers("short REST targets and max_target", eval_short);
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

fn assert_req_matches_plain(raw: &[u8], cfg: &SecureConfig, plain: &span::Request) -> Result<SecureStatus, span::SecureError> {
    let mut req = span::Request::default();
    let res = span::parse_request_secure(raw, &mut req, cfg);
    let Ok(SecureStatus::Complete(out)) = res else { panic!("expected Complete, got {res:?}") };
    assert_eq!((out.consumed, req.count), (raw.len(), plain.count));
    for i in 0..req.count {
        assert_eq!(req.header_slice(raw, i), plain.header_slice(raw, i));
    }
    res
}

fn check_underscore_req(label: &str, raw: &[u8], lenient_cfg: &SecureConfig, missing_host: bool) {
    let _ = assert_req_simd_vs_scalar::<64>(label, raw);
    let (plain, count, strict_res, len_res) = with_all_tiers(label, || {
        let (mut req_plain, mut req_strict) = (span::Request::default(), span::Request::default());
        let plain = span::parse_request(raw, &mut req_plain);
        let strict_res = span::parse_request_secure_default(raw, &mut req_strict);
        assert_eq!(plain, Ok(raw.len()));
        let len_res = if missing_host {
            assert!(matches!(strict_res, Err(span::SecureError::UnderscoreInHeaderName | span::SecureError::MissingHost)));
            let r = span::parse_request_secure(raw, &mut span::Request::default(), lenient_cfg);
            assert_eq!(r, Err(span::SecureError::MissingHost));
            r
        } else {
            assert_eq!(strict_res, Err(span::SecureError::UnderscoreInHeaderName));
            assert_req_matches_plain(raw, lenient_cfg, &req_plain)
        };
        (plain, req_plain.count, strict_res, len_res)
    });
    assert!(plain.is_ok() && count > 0 && matches!(strict_res, Err(span::SecureError::UnderscoreInHeaderName | span::SecureError::MissingHost)) && len_res.is_ok() != missing_host);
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
        check_underscore_req(&format!("underscore_req_{idx}"), raw, &lenient_cfg, idx == 0);
    }
    let smuggling = build_padded_req(&[(b"Host", b"api.example.com", b"\r\n"), (b"X-Pad", b"0123456789abcdef0123456789abcdef", b"\r\n"), (b"Content_Length", b"5", b"\r\n")], b"\r\n");
    let _ = assert_req_simd_vs_scalar::<64>("underscore_smuggling_scalar", &smuggling);
    let res = with_all_tiers("underscore_smuggling_content_length", || span::parse_request_secure(&smuggling, &mut span::Request::default(), &lenient_cfg));
    assert_eq!(res, Err(span::SecureError::UnderscoreInHeaderName));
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
    let (lf_only_cfg, both_cfg) = (SecureConfig::new().with_strict_crlf(false), SecureConfig::new().with_strict_crlf(false).with_strict_no_underscores(false));
    for (idx, raw) in cases.iter().enumerate() {
        let _ = assert_req_simd_vs_scalar::<64>(&format!("bare_lf_req_scalar_{idx}"), raw);
        let (cnt, strict_res, lf_res, both_res) = with_all_tiers(&format!("bare_lf_req_{idx}"), || {
            let mut req_plain = span::Request::default();
            assert_eq!(span::parse_request(raw, &mut req_plain), Ok(raw.len()));
            let strict_res = span::parse_request_secure_default(raw, &mut span::Request::default());
            assert!(matches!(strict_res, Err(span::SecureError::BareLineEnding | span::SecureError::UnderscoreInHeaderName)));
            let lf_res = if idx >= 4 {
                let r = span::parse_request_secure(raw, &mut span::Request::default(), &lf_only_cfg);
                assert_eq!(r, Err(span::SecureError::UnderscoreInHeaderName));
                r
            } else {
                assert_req_matches_plain(raw, &lf_only_cfg, &req_plain)
            };
            (req_plain.count, strict_res, lf_res, assert_req_matches_plain(raw, &both_cfg, &req_plain))
        });
        assert!(cnt > 0 && matches!(strict_res, Err(span::SecureError::BareLineEnding | span::SecureError::UnderscoreInHeaderName)) && lf_res.is_ok() == (idx < 4) && both_res.is_ok());
    }
    let bare_cr = b"GET /cr HTTP/1.1\r\nHost: api.example.com\rAccept: */*\r\n\r\n";
    assert_eq!(
        (span::parse_request(bare_cr, &mut span::Request::default()), span::parse_request_secure(bare_cr, &mut span::Request::default(), &both_cfg)),
        (Err(span::Error::Invalid), Err(span::SecureError::Parse(span::ParseError::Invalid)))
    );
}

#[test]
fn relaxed_header_values_accepted_with_config_and_rejected_strict() {
    let (relaxed_cfg, strict_cfg) = (span::SpanConfig::new().with_allow_relaxed_header_values(true), span::SpanConfig::new());
    for b in (0x01u8..=0x08).chain([0x0b, 0x0c]).chain(0x0e..=0x1f).chain([0x7f]) {
        let raw = [b"GET /relaxed HTTP/1.1\r\nHost: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-Ctrl:  ".as_slice(), &[b], b"mid", &[b], b"\t \r\nX-After: ok\r\n\r\n"].concat();
        assert_eq!((span::parse_request(&raw, &mut span::Request::default()), span::parse_request_with_config(&raw, &mut span::Request::default(), &strict_cfg)), (Err(span::Error::Invalid), Err(span::Error::Invalid)));
        let mut req_rel = span::Request::default();
        assert_eq!(span::parse_request_with_config(&raw, &mut req_rel, &relaxed_cfg), Ok(raw.len()));
        assert_eq!((req_rel.count, req_rel.get_header(&raw, b"X-Ctrl"), req_rel.get_header(&raw, b"X-After")), (4, Some([b, b'm', b'i', b'd', b].as_slice()), Some(b"ok".as_slice())));
    }
    for bad in [
        b"GET /nul HTTP/1.1\r\nHost: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-Nul: a\x00b\r\n\r\n".as_slice(),
        b"GET /cr HTTP/1.1\r\nHost: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-Cr: a\rb\r\n\r\n",
    ] {
        assert_eq!(span::parse_request_with_config(bad, &mut span::Request::default(), &relaxed_cfg), Err(span::Error::Invalid));
    }
    let hdr_block = b"Host: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-Rel: a\x0bb\x7fc\r\nX-End: done\r\n\r\n";
    let resp_raw = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-Rel: a\x0bb\x7fc\r\nServer: marb\r\n\r\n";
    let resp_sec_cfg = SecureConfig::new().with_allow_relaxed_header_values(true);
    let _ = assert_headers_simd_vs_scalar::<16>("relaxed_hdr_strict_scalar", hdr_block);
    let _ = assert_resp_simd_vs_scalar::<64>("relaxed_resp_strict_scalar", resp_raw);
    assert_eq!(span::diagnostic::diagnose_headers_with_config(hdr_block, 16, &relaxed_cfg), None);
    assert_eq!(span::diagnostic::diagnose_response_with_config(resp_raw, 64, &relaxed_cfg), None);
    let (hres, rres, sres) = with_all_tiers("relaxed_headers_and_resp", || {
        let mut hs = [span::Header::default(); 16];
        assert_eq!(span::parse_headers(hdr_block, &mut hs), Err(span::Error::Invalid));
        let hres = span::parse_headers_with_config(hdr_block, &mut hs, &relaxed_cfg);
        assert_eq!((hres, hs[2].value.as_slice(hdr_block)), (Ok((hdr_block.len(), 4)), b"a\x0bb\x7fc".as_slice()));
        assert_eq!(
            (span::parse_response(resp_raw, &mut span::Response::default()), span::parse_response_secure_default(resp_raw, &mut span::Response::default())),
            (Err(span::Error::Invalid), Err(span::SecureError::Parse(span::ParseError::Invalid)))
        );
        let mut resp_r = span::Response::default();
        let rres = span::parse_response_with_config(resp_raw, &mut resp_r, &relaxed_cfg);
        assert_eq!((rres, resp_r.get_header(resp_raw, b"X-Rel")), (Ok(resp_raw.len()), Some(b"a\x0bb\x7fc".as_slice())));
        let sres = span::parse_response_secure(resp_raw, &mut span::Response::default(), &resp_sec_cfg);
        assert!(matches!(sres, Ok(SecureResponseStatus::Complete(o)) if o.consumed == resp_raw.len() && o.content_length == Some(4)));
        (hres, rres, sres)
    });
    assert!(hres.is_ok() && rres.is_ok() && sres.is_ok());
}

#[test]
fn span_config_non_relaxed_leniencies_interleaved_and_resumed() {
    let resp_raw = concat!(
        "HTTP/1.1  200   OK\r\nDate: Tue, 29 Dec 2026 12:00:00 GMT\r\n",
        "X-Pad-Before: 0123456789abcdef0123456789abcdef\r\nServer : upstream/1.0\r\n",
        "X-Fold: part1\r\n part2\r\nX-Pad-After: fedcba9876543210fedcba9876543210\r\n",
        "Content-Length: 0\r\n\r\n"
    )
    .as_bytes();
    let resp_cfg = span::SpanConfig::new().with_allow_multiple_spaces_in_response_status_delimiters(true).with_allow_spaces_after_header_name_in_responses(true).with_allow_obsolete_multiline_headers_in_responses(true);
    assert_eq!(span::diagnostic::diagnose_response_with_config(resp_raw, 64, &resp_cfg), None);
    let _ = assert_resp_simd_vs_scalar::<64>("span_cfg_resp_strict_scalar", resp_raw);
    with_all_tiers("span_cfg_resp_interleaved", || {
        let mut r = span::Response::default();
        assert_eq!(span::parse_response_with_config(resp_raw, &mut r, &resp_cfg), Ok(resp_raw.len()));
        assert_eq!(
            (r.code, r.reason_slice(resp_raw), r.count, r.get_header(resp_raw, b"Server"), r.get_header(resp_raw, b"X-Fold"), r.get_header(resp_raw, b"Content-Length")),
            (200, b"OK".as_slice(), 6, Some(b"upstream/1.0".as_slice()), Some(b"part1\r\n part2".as_slice()), Some(b"0".as_slice()))
        );
        let (mut rr, mut cur) = (span::Response::default(), ParseCursor::new());
        for split in [10usize, 45, 95, resp_raw.len() - 5] {
            assert_eq!(span::parse_response_resume_with_config(&resp_raw[..split], &mut rr, &mut cur, &resp_cfg), Err(span::Error::Incomplete));
        }
        assert_eq!(span::parse_response_resume_with_config(resp_raw, &mut rr, &mut cur, &resp_cfg), Ok(resp_raw.len()));
        assert_eq!(rr.count, r.count);
        for i in 0..r.count {
            assert_eq!(rr.header_slice(resp_raw, i), r.header_slice(resp_raw, i));
        }
        r.count
    });

    let ign_req = b"GET /ign HTTP/1.1\r\nHost: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nBad Header Line\r\n\r\n";
    let mut r2 = RequestN::<2>::default();
    assert_eq!((span::parse_request_with_config(ign_req, &mut r2, &span::SpanConfig::new().with_ignore_invalid_headers_in_requests(true)), r2.count), (Ok(ign_req.len()), 2));

    let lead_sp_req = b"GET  /sp  HTTP/1.1\r\n  Host: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-Rel: a\x0bb\r\n\r\n";
    let lead_cfg = span::SpanConfig::new().with_allow_multiple_spaces_in_request_line_delimiters(true).with_allow_space_before_first_header_name(true).with_allow_relaxed_header_values(true);
    let (mut req, mut cur) = (RequestN::<8>::default(), ParseCursor::new());
    for split in [21usize, 60] {
        assert_eq!(span::parse_request_resume_with_config(&lead_sp_req[..split], &mut req, &mut cur, &lead_cfg), Err(span::Error::Incomplete));
    }
    assert_eq!((span::parse_request_resume_with_config(lead_sp_req, &mut req, &mut cur, &lead_cfg), req.count, req.get_header(lead_sp_req, b"X-Rel")), (Ok(lead_sp_req.len()), 3, Some(b"a\x0bb".as_slice())));

    let resp_us_lf = b"HTTP/1.1 200 OK\r\nContent-Length: 0\nX_Custom_Resp: 123\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\n\r\n";
    let mut resp_n = ResponseN::<16>::default();
    let lenient_cfg = SecureConfig::new().with_strict_crlf(false).with_strict_no_underscores(false);
    assert!(matches!(
        span::parse_response_secure(resp_us_lf, &mut resp_n, &lenient_cfg),
        Ok(SecureResponseStatus::Complete(o)) if o.consumed == resp_us_lf.len()
    ));
    assert!(matches!(span::parse_response_secure_default(resp_us_lf, &mut resp_n), Err(span::SecureError::BareLineEnding | span::SecureError::UnderscoreInHeaderName)));
}

#[test]
fn underscore_headers_across_simd_block_boundaries() {
    let (lenient_cfg, both_cfg) = (SecureConfig::new().with_strict_no_underscores(false), SecureConfig::new().with_strict_crlf(false).with_strict_no_underscores(false));
    for prefix_len in [0usize, 1, 14, 15, 16, 17, 30, 31, 32, 33, 62, 63, 64, 65, 70, 79] {
        for suffix_len in [0usize, 1, 3, 7, 16] {
            let name = [vec![b'a'; prefix_len].as_slice(), b"_", &vec![b'b'; suffix_len]].concat();
            let req_raw = build_padded_req(&[(b"Host", b"api.example.com", b"\r\n"), (&name, b"boundary-val", b"\r\n"), (b"Connection", b"keep-alive", b"\r\n")], b"\r\n");
            check_underscore_req(&format!("us_boundary_req_p{prefix_len}_s{suffix_len}"), &req_raw, &lenient_cfg, false);
        }
    }
    let multi_us: Vec<u8> = [b"X-".as_slice(), &[b'a'; 20], b"_", &[b'b'; 45], b"_End"].concat();
    let req_multi = build_padded_req(&[(b"Host", b"api.example.com", b"\n"), (&multi_us, b"multi-ok", b"\r\n"), (b"Accept", b"*/*", b"\r\n")], b"\r\n");
    let resp_multi = [b"HTTP/1.1 200 OK\r\nContent-Length: 0\n".as_slice(), &multi_us, b": resp-multi-ok\r\nServer: marb\r\n\r\n"].concat();
    let _ = assert_req_simd_vs_scalar::<64>("us_boundary_multi_req_scalar", &req_multi);
    let _ = assert_resp_simd_vs_scalar::<64>("us_boundary_multi_resp_scalar", &resp_multi);
    let (rres, sres) = with_all_tiers("us_boundary_multi_req_and_resp", || {
        let (mut req, mut resp) = (span::Request::default(), span::Response::default());
        let rres = span::parse_request_secure(&req_multi, &mut req, &both_cfg);
        assert!(matches!(rres, Ok(SecureStatus::Complete(o)) if o.consumed == req_multi.len()));
        assert_eq!(req.get_header(&req_multi, &multi_us), Some(b"multi-ok".as_slice()));
        assert!(matches!(span::parse_response_secure_default(&resp_multi, &mut span::Response::default()), Err(span::SecureError::BareLineEnding | span::SecureError::UnderscoreInHeaderName)));
        let sres = span::parse_response_secure(&resp_multi, &mut resp, &both_cfg);
        assert!(matches!(sres, Ok(SecureResponseStatus::Complete(o)) if o.consumed == resp_multi.len()));
        assert_eq!(resp.get_header(&resp_multi, &multi_us), Some(b"resp-multi-ok".as_slice()));
        (rres, sres)
    });
    assert!(rres.is_ok() && sres.is_ok());
}

#[test]
fn secondary_scanners_simd_vs_scalar_parity_all_tiers() {
    // 1. checked_lookup (get_header_checked) across <16B, 16..32B, 32..64B, >=64B, obs-text, and invalid lines
    let checked_valid: Vec<Vec<u8>> = [
        b"GET / HTTP/1.1\r\nA: 1\r\n\r\n".to_vec(),
        b"GET / HTTP/1.1\r\nHost: ex.com\r\nX-Tag: ok\r\n\r\n".to_vec(),
        b"GET / HTTP/1.1\r\nHost: api.example.com\r\nX-Obs: \x80\xff\tmid\r\nX-Target: found-val\r\n\r\n".to_vec(),
        concat!(
            "GET / HTTP/1.1\r\nHost: api.example.com\r\n",
            "X-Pad-Sixty-Four-Bytes-Long-Header-Name-0123456789abcdef0123456789abcdef: ",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n",
            "X-Target:   after-long-value  \r\n\r\n"
        )
        .as_bytes()
        .to_vec(),
        b"GET / HTTP/1.1\nHost: lf.example\nX-Target: bare-lf-ok\n\n".to_vec(),
    ]
    .into_iter()
    .collect();
    for (idx, raw) in checked_valid.iter().enumerate() {
        let scalar = scalar_parse_request_ref(raw, 32).expect("scalar valid");
        let want = scalar.4.iter().find(|(k, _)| k.eq_ignore_ascii_case(b"x-target")).map(|(_, v)| v.clone());
        let _ = with_all_tiers_vs_scalar(
            &format!("checked_lookup_valid_{idx}"),
            || {
                let (head, _) = lazy::parse_head(raw).expect("lazy head ok");
                lazy::get_header_checked(raw, &head, b"X-TARGET").map(|o| o.map(|sp| sp.as_slice(raw).to_vec()))
            },
            || Ok(want.clone()),
        );
    }

    let checked_invalid: &[&[u8]] = &[
        b"GET / HTTP/1.1\r\nHost: ex.com\r\n folded: 1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: ex.com\r\nX-Pad: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\nBad Name: 1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: ex.com\r\nX-Pad: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\nX-Ctl: a\x01b\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: ex.com\r\nX-Pad: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\nX-Del: a\x7fb\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: ex.com\r\nX-Pad: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\nX-Cr: a\rb\r\n\r\n",
    ];
    for (idx, &raw) in checked_invalid.iter().enumerate() {
        let _ = with_all_tiers_vs_scalar(
            &format!("checked_lookup_invalid_{idx}"),
            || {
                let (head, _) = lazy::parse_head(raw).expect("lazy head ok");
                lazy::get_header_checked(raw, &head, b"host").map(|o| o.map(|sp| sp.as_slice(raw).to_vec()))
            },
            || Err(span::Error::Invalid),
        );
    }

    // 2. has_folded_line across 16B/32B/64B/128B boundaries (AVX-512, AVX2, SSE2, NEON, SWAR)
    for pad in [0usize, 10, 16, 31, 32, 33, 63, 64, 65, 96, 128] {
        for &(fold_bytes, expected) in &[(b"X-Next: ok\r\n".as_slice(), false), (b" folded-sp\r\n".as_slice(), true), (b"\tfolded-tab\r\n".as_slice(), true)] {
            let mut raw = b"GET /f HTTP/1.1\r\nHost: ex.com\r\nX-Pad: ".to_vec();
            raw.extend(core::iter::repeat_n(b'a', pad));
            raw.extend_from_slice(b"\r\n");
            raw.extend_from_slice(fold_bytes);
            raw.extend_from_slice(b"\r\n");
            let _ = with_all_tiers_vs_scalar(
                &format!("has_folded_pad_{pad}_{expected}"),
                || {
                    let (head, _) = lazy::parse_head(&raw).expect("lazy head");
                    lazy::has_folded_line(&raw, &head)
                },
                || expected,
            );
        }
    }

    // 3. extract_value_span / find_eol_avx512 / get_header on short and long (>64B, >128B) values
    for vlen in [1usize, 15, 16, 31, 32, 33, 63, 64, 65, 128, 160] {
        let val = vec![b'v'; vlen];
        let mut raw = b"GET /v HTTP/1.1\r\nHost: ex.com\r\nX-Val:  ".to_vec();
        raw.extend_from_slice(&val);
        raw.extend_from_slice(b" \t\r\nX-Tail: end\r\n\r\n");
        let _ = with_all_tiers_vs_scalar(
            &format!("extract_value_span_{vlen}"),
            || {
                let (head, _) = lazy::parse_head(&raw).expect("lazy head");
                lazy::get_header(&raw, &head, b"x-val").map(|sp| sp.as_slice(&raw).to_vec())
            },
            || Some(val.clone()),
        );
    }

    // 4. host_valid_fast (runtime AVX2 / SSE2 / NEON) across 1..=40B hosts via parse_request_secure
    let host_cases: &[&[u8]] = &[
        b"a",
        b"example.com",
        b"api.example.com:8443",
        b"sub.domain.example-host.org:443",
        b"very-long-hostname-over-32-bytes.example.com:8080",
        b"127.0.0.1:8080",
        b"[::1]:8443",
        b"bad host.com",
        b"example..com",
        b"example.com:99999",
    ];
    for &host in host_cases {
        let raw = [b"GET /h HTTP/1.1\r\nHost: ".as_slice(), host, b"\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\n\r\n"].concat();
        let expected_ok = marbhttp_header_secure::host_valid(host);
        let _ = with_all_tiers_vs_scalar("host_valid_fast_parity", || span::parse_request_secure_default(&raw, &mut span::Request::default()).is_ok(), || expected_ok);
    }

    // 5. scan_reason_fast across 0..=80B ASCII and non-ASCII reason phrases
    for rlen in [0usize, 2, 15, 16, 31, 32, 48, 63, 64, 72] {
        let mut raw = b"HTTP/1.1 200 ".to_vec();
        raw.extend(core::iter::repeat_n(b'R', rlen));
        raw.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        let _ = assert_resp_simd_vs_scalar::<16>(&format!("reason_scan_{rlen}"), &raw);
    }

    // 6. scan_uri_pq_fast (including SSE4.2 16B path on non-AVX2 tiers) across 15..=80B origin URIs
    for plen in [15usize, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 80] {
        let mut u = vec![b'/'];
        u.extend(core::iter::repeat_n(b'p', plen - 1));
        let _ = assert_uri_simd_vs_scalar(&format!("uri_pq_{plen}"), &u, span::Span { off: 0, len: u.len() as u32 }, false);
    }
}

#[test]
fn secure_batch_verify_head_and_error_display_parity_all_tiers() {
    let cfg = SecureConfig::default();
    let lenient_resp_cfg = SecureConfig::default().with_allow_spaces_after_header_name_in_responses(true);
    let req_wire = b"GET /a HTTP/1.1\r\nHost: a.example\r\n\r\nPOST /b HTTP/1.1\r\nHost: b.example\r\nContent-Length: 12\r\n\r\nGET /partial HTTP/1.1\r\n";
    let resp_wire = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 201 Created\r\nServer : lenient\r\nContent-Length: 4\r\n\r\nHTTP/1.1 200";

    with_all_tiers("secure_batch_and_verify_head", || {
        // Secure batch requests: compare against single-message parse_request_secure
        let mut sreqs = [RequestN::<16>::default(), RequestN::<16>::default(), RequestN::<16>::default()];
        let mut sout = [None; 3];
        let mut soffs = [0usize; 3];
        let (cnt, cons) = span::parse_requests_secure_batch_with_offsets(req_wire, &mut sreqs, &mut sout, &mut soffs, &cfg).expect("req secure batch");
        assert_eq!(cnt, 2);
        let mut off = 0usize;
        for i in 0..cnt {
            assert_eq!(soffs[i], off);
            let mut one = RequestN::<16>::default();
            let SecureStatus::Complete(o) = span::parse_request_secure(&req_wire[off..], &mut one, &cfg).expect("single req") else { panic!("expected complete") };
            assert_eq!(sout[i], Some(o));
            off += o.consumed;
        }
        assert_eq!(cons, off);

        // Secure batch responses with leniency config enabled (exercises non-native response batch path)
        let mut sresps = [ResponseN::<16>::default(), ResponseN::<16>::default(), ResponseN::<16>::default()];
        let mut rout = [None; 3];
        let mut roffs = [0usize; 3];
        let (rcnt, rcons) = span::parse_responses_secure_batch_with_offsets(resp_wire, &mut sresps, &mut rout, &mut roffs, &lenient_resp_cfg).expect("resp secure batch lenient");
        assert_eq!(rcnt, 2);
        let mut roff = 0usize;
        for i in 0..rcnt {
            assert_eq!(roffs[i], roff);
            let mut one = ResponseN::<16>::default();
            let SecureResponseStatus::Complete(o) = span::parse_response_secure(&resp_wire[roff..], &mut one, &lenient_resp_cfg).expect("single resp") else { panic!("expected complete") };
            assert_eq!(rout[i], Some(o));
            roff += o.consumed;
        }
        assert_eq!(rcons, roff);

        // Empty slices return Ok((0, 0))
        assert_eq!(span::parse_requests_secure_batch(b"", &mut sreqs, &mut sout, &cfg), Ok((0, 0)));
        assert_eq!(span::parse_responses_secure_batch(resp_wire, &mut sresps, &mut [], &cfg), Ok((0, 0)));

        // verify_http1_request_head across max_headers <= 64, 65..=128, > 128, partial, and error
        let valid_req = b"GET /verify HTTP/1.1\r\nHost: v.example\r\n\r\n";
        for max_h in [16usize, 64, 96, 128, 200] {
            let vcfg = SecureConfig::default().with_max_headers(max_h);
            let out = span::verify_http1_request_head(valid_req, &vcfg).expect("verify ok");
            assert_eq!((out.consumed, out.header_count), (valid_req.len(), 1));
        }
        assert_eq!(span::verify_http1_request_head(b"GET /inc HTTP/1.1\r\nHost: v\r\n", &cfg), Err(span::SecureError::Parse(span::ParseError::Invalid)));
        assert_eq!(span::verify_http1_request_head(b"GET / HTTP/1.1\r\nX_Bad: 1\r\n\r\n", &cfg), Err(span::SecureError::UnderscoreInHeaderName));

        // ParseCursor reset & state inspection
        let mut cur = ParseCursor::new();
        assert!(cur.is_fresh());
        let mut r = RequestN::<8>::default();
        assert_eq!(span::parse_request_resume(&valid_req[..20], &mut r, &mut cur), Err(span::Error::Incomplete));
        assert!(!cur.is_fresh());
        cur.reset();
        assert!(cur.is_fresh());
        assert_eq!(span::parse_request_resume(valid_req, &mut r, &mut cur), Ok(valid_req.len()));

        // Error Display implementations are non-empty
        assert!(!format!("{}", marbhttp_header::Error::HeaderName).is_empty());
        assert!(!format!("{}", span::Error::TooManyHeaders).is_empty());
        assert!(!format!("{}", span::SecureError::DuplicateHost).is_empty());
        assert!(!format!("{}", range::RangeError::InvalidBounds).is_empty());
        assert!(!format!("{}", uri::PathNormError::PathTraversal).is_empty());
        (cnt, cons, rcnt, rcons)
    });
}

#[test]
fn scan_uri_pq_avx2_16_to_31_byte_query_positions_regression() {
    // Exhaustively exercise `scan_uri_pq_avx2`'s 16..=31B overlapping low/high-16 lane remapping:
    // for every length 16..=31 and every `?` index in `0..len` (especially `16..len`), verify exact
    // path/query splits and full parity against the scalar reference across all SIMD tiers.
    let prefix = b"http://example.com";
    for len in 16usize..=31 {
        // 1. Origin-form without `?`
        let mut base = vec![b'a'; len];
        base[0] = b'/';
        let parsed = assert_uri_simd_vs_scalar(&format!("pq_16_31_noq_{len}"), &base, span::Span { off: 0, len: len as u32 }, false).expect("valid origin without query");
        let pq = parsed.path_and_query.expect("origin path_and_query");
        assert_eq!((pq.path, pq.query), (span::Span { off: 0, len: len as u32 }, None));

        // 2. Origin-form and absolute-form with `?` at every index `0..len`
        for q_idx in 0..len {
            let mut origin = vec![b'a'; len];
            origin[0] = b'/';
            origin[q_idx] = b'?';
            let res = assert_uri_simd_vs_scalar(&format!("pq_16_31_origin_len{len}_q{q_idx}"), &origin, span::Span { off: 0, len: len as u32 }, false);
            if q_idx == 0 {
                // Starts with `?` (not `/`), so not valid origin-form
                assert!(matches!(res, Err(span::SecureError::MalformedRequestTarget)), "len={len} q_idx=0 should fail");
            } else {
                let pq = res.expect("valid origin with query").path_and_query.expect("origin path_and_query");
                assert_eq!(pq.path, span::Span { off: 0, len: q_idx as u32 }, "origin path mismatch len={len} q={q_idx}");
                assert_eq!(pq.query, Some(span::Span { off: (q_idx + 1) as u32, len: (len - q_idx - 1) as u32 }), "origin query mismatch len={len} q={q_idx}");
            }

            if q_idx > 0 {
                // Absolute-form with non-zero base_off so `(base_off + idx)` is also exercised
                let mut abs = Vec::with_capacity(prefix.len() + len);
                abs.extend_from_slice(prefix);
                abs.extend_from_slice(&origin);
                let abs_res = assert_uri_simd_vs_scalar(&format!("pq_16_31_abs_len{len}_q{q_idx}"), &abs, span::Span { off: 0, len: abs.len() as u32 }, false).expect("valid absolute URI with query");
                let apq = abs_res.path_and_query.expect("absolute path_and_query");
                let base_off = prefix.len() as u32;
                assert_eq!(apq.path, span::Span { off: base_off, len: q_idx as u32 }, "abs path mismatch len={len} q={q_idx}");
                assert_eq!(apq.query, Some(span::Span { off: base_off + (q_idx + 1) as u32, len: (len - q_idx - 1) as u32 }), "abs query mismatch len={len} q={q_idx}");
            }
        }

        // 3. Multiple `?` characters: earliest `?` must always win (both low+high and high+high)
        for &(q1, q2) in &[(1usize, len - 1), (15, 16.min(len - 1)), (16.min(len - 1), len - 1)] {
            if q1 < q2 {
                let mut multi = vec![b'a'; len];
                multi[0] = b'/';
                multi[q1] = b'?';
                multi[q2] = b'?';
                let pq = assert_uri_simd_vs_scalar(&format!("pq_16_31_multiq_{len}_{q1}_{q2}"), &multi, span::Span { off: 0, len: len as u32 }, false)
                    .expect("valid multi-? origin")
                    .path_and_query
                    .expect("origin path_and_query");
                assert_eq!(pq.path, span::Span { off: 0, len: q1 as u32 });
                assert_eq!(pq.query, Some(span::Span { off: (q1 + 1) as u32, len: (len - q1 - 1) as u32 }));
            }
        }

        // 4. Valid and invalid percent-encoding + invalid byte across the 16-byte split
        if len >= 21 {
            let mut pct_ok = vec![b'a'; len];
            pct_ok[0] = b'/';
            pct_ok[14..17].copy_from_slice(b"%2F");
            pct_ok[17] = b'?';
            pct_ok[len - 3..len].copy_from_slice(b"%20");
            let pq = assert_uri_simd_vs_scalar(&format!("pq_16_31_pct_ok_{len}"), &pct_ok, span::Span { off: 0, len: len as u32 }, false).expect("valid pct origin").path_and_query.expect("origin path_and_query");
            assert_eq!(pq.path, span::Span { off: 0, len: 17 });
            assert_eq!(pq.query, Some(span::Span { off: 18, len: (len - 18) as u32 }));

            let mut pct_bad = pct_ok.clone();
            pct_bad[len - 2] = b'Z';
            assert!(matches!(assert_uri_simd_vs_scalar(&format!("pq_16_31_pct_bad_{len}"), &pct_bad, span::Span { off: 0, len: len as u32 }, false), Err(span::SecureError::MalformedRequestTarget)));

            let mut bad_hi = vec![b'a'; len];
            bad_hi[0] = b'/';
            bad_hi[len - 1] = b' ';
            assert!(matches!(assert_uri_simd_vs_scalar(&format!("pq_16_31_bad_hi_{len}"), &bad_hi, span::Span { off: 0, len: len as u32 }, false), Err(span::SecureError::MalformedRequestTarget)));
        }
    }
}

#[test]
fn avx512_boundary_length_parity_req_resp_lazy_uri_range() {
    // Exercise exact 16B/32B/64B SIMD lane boundaries (15, 16, 31, 32, 63, 64, 65B) across
    // request, response, standalone header-block, lazy head, URI, and byte-range parsers.
    const BOUNDS: [usize; 7] = [15, 16, 31, 32, 63, 64, 65];
    for &b in &BOUNDS {
        // 1. Request with header value and path at boundary length `b`
        let mut req = Vec::with_capacity(64 + b * 2);
        req.extend_from_slice(b"GET /");
        req.extend(core::iter::repeat_n(b'p', b.saturating_sub(1)));
        req.extend_from_slice(b" HTTP/1.1\r\nHost: ex.com\r\nX-B: ");
        req.extend(core::iter::repeat_n(b'v', b));
        req.extend_from_slice(b"\r\nX-Tail: ok\r\n\r\n");
        let _ = assert_req_simd_vs_scalar::<16>(&format!("avx512_req_{b}"), &req);

        // 2. Standalone header block + lazy head at boundary length `b`
        let hdr_off = req.iter().position(|&c| c == b'\n').unwrap() + 1;
        let _ = assert_headers_simd_vs_scalar::<16>(&format!("avx512_hdrs_{b}"), &req[hdr_off..]);
        let lazy_res = with_all_tiers(&format!("avx512_lazy_{b}"), || {
            let (head, n) = lazy::parse_head(&req).unwrap();
            (n, lazy::get_header(&req, &head, b"x-b").map(|s| s.as_slice(&req).to_vec()), lazy::get_header(&req, &head, b"x-tail").map(|s| s.as_slice(&req).to_vec()))
        });
        assert_eq!(lazy_res.0, req.len());
        assert_eq!(lazy_res.1.as_deref(), Some(vec![b'v'; b].as_slice()));
        assert_eq!(lazy_res.2.as_deref(), Some(b"ok".as_slice()));

        // 3. Response with reason & header value at boundary length `b`
        let mut resp = Vec::with_capacity(64 + b * 2);
        resp.extend_from_slice(b"HTTP/1.1 200 ");
        resp.extend(core::iter::repeat_n(b'R', b));
        resp.extend_from_slice(b"\r\nServer: ");
        resp.extend(core::iter::repeat_n(b's', b));
        resp.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        let _ = assert_resp_simd_vs_scalar::<16>(&format!("avx512_resp_{b}"), &resp);

        // 4. URI origin-form + query split at boundary length `b`
        let mut u = vec![b'a'; b];
        u[0] = b'/';
        u[b / 2] = b'?';
        let parsed = assert_uri_simd_vs_scalar(&format!("avx512_uri_{b}"), &u, span::Span { off: 0, len: b as u32 }, false).expect("valid boundary URI");
        let pq = parsed.path_and_query.expect("origin pq");
        assert_eq!(pq.path, span::Span { off: 0, len: (b / 2) as u32 });
        assert_eq!(pq.query, Some(span::Span { off: (b / 2 + 1) as u32, len: (b - b / 2 - 1) as u32 }));

        // 5. Byte-range header padded to boundary length `b`
        let mut rng = b"bytes=0-1".to_vec();
        let mut next = 2usize;
        while rng.len() < b {
            let chunk = format!(",{next}-{}", next + 1);
            next += 2;
            rng.extend_from_slice(chunk.as_bytes());
        }
        let exact = &rng[..rng.len().min(b.max(11))];
        // Ensure valid range ending on a digit if truncated
        let mut rng_valid = exact.to_vec();
        if matches!(rng_valid.last(), Some(b',' | b'-')) {
            rng_valid.push(b'9');
        }
        let _ = assert_range_simd_vs_scalar(&format!("avx512_range_{b}"), &rng_valid, 32);
    }
}
