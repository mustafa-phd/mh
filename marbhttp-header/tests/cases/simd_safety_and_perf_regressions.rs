use core::mem::MaybeUninit;
use marbhttp_header::lazy;
use marbhttp_header::range::parse_byte_ranges_into;
use marbhttp_header::span::{
    parse_request, parse_request_secure_default, parse_requests_batch, parse_requests_batch_uninit_with_offsets, parse_requests_secure_batch, parse_requests_secure_batch_uninit, parse_response,
    parse_responses_batch_uninit, parse_responses_secure_batch_uninit, Request, RequestN, Response, ResponseN, SecureConfig, SecureOutcome, SecureResponseOutcome, SecureStatus,
};
use marbhttp_header::uri::{parse_authority, parse_target};
use marbhttp_header::{parse_headers, EMPTY_HEADER};

#[test]
fn short_inputs_never_oob_across_all_parsers() {
    let sample = b"GET / HTTP/1.1\r\nHost: a.b\r\n\r\n";
    for len in 0..=sample.len() {
        let sl = &sample[..len];
        let mut req = Request::default();
        let _ = parse_request(sl, &mut req);
        let _ = parse_request_secure_default(sl, &mut req);
        let _ = lazy::parse_head(sl);
        let mut hdrs = [EMPTY_HEADER; 8];
        let _ = parse_headers(sl, &mut hdrs);
    }

    let resp_sample = b"HTTP/1.1 200 OK\r\nA: 1\r\n\r\n";
    for len in 0..=resp_sample.len() {
        let sl = &resp_sample[..len];
        let mut resp = Response::default();
        let _ = parse_response(sl, &mut resp);
    }

    let range_sample = b"bytes=0-1,2-3,4-5,6-7,8-9,10-11,12-13,14-15";
    for len in 0..=range_sample.len() {
        let mut out = [marbhttp_header::range::ByteRangeSpec::FromTo(0, 0); 16];
        let _ = parse_byte_ranges_into(&range_sample[..len], &mut out);
    }

    let host_sample = b"sub.example-host-0123456789abcdef.example.com:8080";
    for len in 0..=host_sample.len() {
        let sp = marbhttp_header::span::Span { off: 0, len: len as u32 };
        let _ = parse_authority(host_sample, sp);
    }
}

#[test]
fn case_insensitive_host_on_short_and_med_native_paths() {
    let cases: &[(&[u8], usize, &[u8])] = &[
        (b"GET / HTTP/1.1\r\nhost: example.com\r\n\r\n", 1, b"example.com"),
        (b"GET / HTTP/1.1\r\nHOST: example.com\r\n\r\n", 1, b"example.com"),
        (b"GET / HTTP/1.1\r\nhOsT: api-v1.example.org\r\n\r\n", 1, b"api-v1.example.org"),
        (b"GET / HTTP/1.1\r\nhost: example.com\r\nA: 1\r\n\r\n", 2, b"example.com"),
        (b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Short: 12345\r\n\r\n", 2, b"example.com"),
        (b"GET / HTTP/1.1\r\nhost: www.example.com\r\nUser-Agent: marbhttp-test-agent/1.0\r\nX: y\r\n\r\n", 3, b"www.example.com"),
    ];

    for &(raw, expected_hdrs, expected_host) in cases {
        let mut req = Request::default();
        let n = parse_request(raw, &mut req).expect("parse_request must succeed");
        assert_eq!(n, raw.len());
        assert_eq!(req.count, expected_hdrs);
        assert_eq!(req.headers[0].value.as_slice(raw), expected_host);

        let mut sreq = Request::default();
        let st = parse_request_secure_default(raw, &mut sreq).expect("parse_request_secure_default must succeed");
        let SecureStatus::Complete(out) = st else {
            panic!("expected Complete secure status");
        };
        assert_eq!(out.consumed, raw.len());
        assert_eq!(out.header_count, expected_hdrs);
        assert_eq!(sreq.headers[0].value.as_slice(raw), expected_host);
    }
}

#[test]
fn ctl_bailout_resumes_without_losing_prior_headers() {
    let raw = concat!("GET /items HTTP/1.1\r\n", "Host: api.example.com\r\n", "Accept: application/json\r\n", "X-Very-Long-Custom-Header-Name-Exceeding-32-Bytes: value-long\r\n", "Connection: keep-alive\r\n", "\r\n",)
        .as_bytes();

    let mut req = Request::default();
    let n = parse_request(raw, &mut req).expect("span parse_request must succeed across bailout");
    assert_eq!(n, raw.len());
    assert_eq!(req.count, 4);
    assert_eq!(req.headers[0].name.as_slice(raw), b"Host");
    assert_eq!(req.headers[1].name.as_slice(raw), b"Accept");
    assert_eq!(req.headers[2].name.as_slice(raw), b"X-Very-Long-Custom-Header-Name-Exceeding-32-Bytes");
    assert_eq!(req.headers[2].value.as_slice(raw), b"value-long");
    assert_eq!(req.headers[3].name.as_slice(raw), b"Connection");

    let mut compat_hdrs = [EMPTY_HEADER; 8];
    let mut compat_req = marbhttp_header::Request::new(&mut compat_hdrs);
    let status = compat_req.parse(raw).expect("compat parse must succeed across bailout");
    assert_eq!(status, marbhttp_header::Status::Complete(raw.len()));
    assert_eq!(compat_req.headers.len(), 4);
    assert_eq!(compat_req.headers[0].name, "Host");
    assert_eq!(compat_req.headers[2].name, "X-Very-Long-Custom-Header-Name-Exceeding-32-Bytes");
    assert_eq!(compat_req.headers[3].value, b"keep-alive");
}

#[test]
fn uninit_and_long_pipelined_batches_match_single_parsers() {
    let long_req = concat!(
        "GET /api/v1/resources/items?page=1&limit=50 HTTP/1.1\r\n",
        "Host: service.internal.example.com\r\n",
        "User-Agent: marbhttp-pipeline-test/1.0\r\n",
        "Accept: application/json\r\n",
        "X-Request-Id: 0123456789abcdef0123456789abcdef\r\n",
        "\r\n",
    )
    .as_bytes();
    let mut buf = Vec::new();
    for _ in 0..4 {
        buf.extend_from_slice(long_req);
    }
    buf.extend_from_slice(b"GET /partial HTTP/1.1\r\nHost: ex");

    let mut slots: [MaybeUninit<RequestN<16>>; 8] = [const { MaybeUninit::uninit() }; 8];
    let mut offs = [0usize; 8];
    let (parsed, consumed) = parse_requests_batch_uninit_with_offsets(&buf, &mut slots, &mut offs).expect("uninit request batch must succeed");
    assert_eq!(parsed.len(), 4);
    assert_eq!(consumed, long_req.len() * 4);
    for (i, r) in parsed.iter().enumerate() {
        assert_eq!(offs[i], i * long_req.len());
        assert_eq!(r.count, 4);
        assert_eq!(r.headers[0].value.as_slice(&buf[offs[i]..]), b"service.internal.example.com");
    }

    let mut init_slots: [RequestN<16>; 8] = core::array::from_fn(|_| RequestN::<16>::default());
    let (cnt2, cons2) = parse_requests_batch(&buf, &mut init_slots).expect("init request batch must succeed");
    assert_eq!((cnt2, cons2), (4, long_req.len() * 4));

    let cfg = SecureConfig::default();
    let mut sec_slots: [MaybeUninit<RequestN<16>>; 8] = [const { MaybeUninit::uninit() }; 8];
    let mut outcomes: [Option<SecureOutcome>; 8] = [const { None }; 8];
    let (sec_parsed, sec_cons) = parse_requests_secure_batch_uninit(&buf, &mut sec_slots, &mut outcomes, &cfg).expect("uninit secure request batch must succeed");
    assert_eq!(sec_parsed.len(), 4);
    assert_eq!(sec_cons, long_req.len() * 4);
    assert!(outcomes[..4].iter().all(Option::is_some));

    let mut sec_init_slots: [RequestN<16>; 8] = core::array::from_fn(|_| RequestN::<16>::default());
    let mut sec_init_outcomes: [Option<SecureOutcome>; 8] = [const { None }; 8];
    let (scnt2, scons2) = parse_requests_secure_batch(&buf, &mut sec_init_slots, &mut sec_init_outcomes, &cfg).expect("init secure request batch must succeed");
    assert_eq!((scnt2, scons2), (4, long_req.len() * 4));

    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Trace: abcdef\r\n\r\n";
    let mut rbuf = Vec::new();
    rbuf.extend_from_slice(resp);
    rbuf.extend_from_slice(resp);
    rbuf.extend_from_slice(b"HTTP/1.1 204");

    let mut rslots: [MaybeUninit<ResponseN<16>>; 4] = [const { MaybeUninit::uninit() }; 4];
    let (rparsed, rcons) = parse_responses_batch_uninit(&rbuf, &mut rslots).expect("uninit response batch must succeed");
    assert_eq!(rparsed.len(), 2);
    assert_eq!(rcons, resp.len() * 2);
    assert_eq!(rparsed[0].code, 200);

    let mut srslots: [MaybeUninit<ResponseN<16>>; 4] = [const { MaybeUninit::uninit() }; 4];
    let mut routcomes: [Option<SecureResponseOutcome>; 4] = [const { None }; 4];
    let (srparsed, srcons) = parse_responses_secure_batch_uninit(&rbuf, &mut srslots, &mut routcomes, &cfg).expect("uninit secure response batch must succeed");
    assert_eq!(srparsed.len(), 2);
    assert_eq!(srcons, resp.len() * 2);
    assert!(routcomes[..2].iter().all(Option::is_some));
}

#[test]
fn lazy_blank_search_and_header_lookup_across_chunk_boundaries() {
    for pad in 0..80 {
        let mut raw = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
        raw.extend(core::iter::repeat_n(b'a', pad));
        raw.extend_from_slice(b"\r\nHost: edge.example.com\r\n\r\n");

        let (head, consumed) = lazy::parse_head(&raw).expect("lazy::parse_head must succeed");
        assert_eq!(consumed, raw.len());
        let host = lazy::get_header(&raw, &head, b"Host").expect("Host must be found");
        assert_eq!(host.as_slice(&raw), b"edge.example.com");
        let checked = lazy::get_header_checked(&raw, &head, b"Host").expect("checked lookup must succeed").expect("Host must be found");
        assert_eq!(checked.as_slice(&raw), b"edge.example.com");
    }
}

#[test]
fn invalid_long_host_and_long_ipv6_absolute_uri() {
    let bad_long_host = b"very-long-hostname-exceeding-32-bytes-with-bad<char.example.com";
    let sp = marbhttp_header::span::Span { off: 0, len: bad_long_host.len() as u32 };
    assert!(parse_authority(bad_long_host, sp).is_err());

    let ipv6_uri = b"http://[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:8443/v1/test?k=1";
    let sp_uri = marbhttp_header::span::Span { off: 0, len: ipv6_uri.len() as u32 };
    assert!(parse_target(ipv6_uri, sp_uri).is_ok());

    let mut hdrs = [EMPTY_HEADER; 4];
    assert!(parse_headers(b"Bad\x00Name: val\r\n\r\n", &mut hdrs).is_err());
}

#[test]
fn pipelined_lazy_batch_cached_chunk_boundaries_match_single() {
    let msgs: [&[u8]; 5] = [
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: b.example\r\n\r\n",
        b"POST /api/v1/items?x=1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 0\r\nX-Trace: 0123456789abcdef\r\n\r\n",
        b"GET /ok HTTP/1.1\r\nHost: c\r\n\r\n",
        b"GET /long HTTP/1.1\r\nHost: d.example.com\r\nX-A: 11111111111111111111111111111111\r\nX-B: 22222222222222222222222222222222\r\n\r\n",
    ];
    let mut pipe = Vec::new();
    let mut expected_offs = Vec::new();
    for m in msgs {
        expected_offs.push(pipe.len());
        pipe.extend_from_slice(m);
    }
    let full_len = pipe.len();
    pipe.extend_from_slice(b"GET /partial HTTP/1.1\r\nHost: e");

    let mut heads = [lazy::LazyHead::default(); 8];
    let mut offs = [0usize; 8];
    let (cnt, consumed) = lazy::parse_heads_batch_with_offsets(&pipe, &mut heads, &mut offs).expect("lazy batch must succeed");
    assert_eq!((cnt, consumed), (msgs.len(), full_len));
    for i in 0..cnt {
        assert_eq!(offs[i], expected_offs[i]);
        let (single, single_n) = lazy::parse_head(msgs[i]).expect("single lazy parse must succeed");
        assert_eq!(heads[i], single);
        assert_eq!(single_n, msgs[i].len());
    }
}

#[test]
fn adaptive_response_batch_short_long_short_transitions() {
    let short_r = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let long_r = concat!("HTTP/1.1 200 OK\r\n", "Content-Type: application/json\r\n", "Content-Length: 42\r\n", "Cache-Control: no-store\r\n", "X-Request-Id: 0123456789abcdef0123456789abcdef\r\n", "\r\n",).as_bytes();
    let seq: [&[u8]; 4] = [short_r, long_r, long_r, short_r];
    let mut buf = Vec::new();
    for r in seq {
        buf.extend_from_slice(r);
    }
    let full_len = buf.len();
    buf.extend_from_slice(b"HTTP/1.1 204 No");

    let mut rslots: [MaybeUninit<ResponseN<16>>; 6] = [const { MaybeUninit::uninit() }; 6];
    let (parsed, cons) = parse_responses_batch_uninit(&buf, &mut rslots).expect("uninit resp batch must succeed");
    assert_eq!((parsed.len(), cons), (4, full_len));
    assert_eq!([parsed[0].count, parsed[1].count, parsed[2].count, parsed[3].count], [1, 4, 4, 1]);

    let cfg = SecureConfig::default();
    let mut srslots: [MaybeUninit<ResponseN<16>>; 6] = [const { MaybeUninit::uninit() }; 6];
    let mut outcomes: [Option<SecureResponseOutcome>; 6] = [const { None }; 6];
    let (sparsed, scons) = parse_responses_secure_batch_uninit(&buf, &mut srslots, &mut outcomes, &cfg).expect("uninit secure resp batch must succeed");
    assert_eq!((sparsed.len(), scons), (4, full_len));
    assert_eq!([sparsed[0].count, sparsed[1].count, sparsed[2].count, sparsed[3].count], [1, 4, 4, 1]);
    assert!(outcomes[..4].iter().all(Option::is_some));
}

#[test]
fn uri_and_range_16_to_32_byte_single_vector_boundaries() {
    for len in 16..=36 {
        let mut uri = b"/api/v1/".to_vec();
        while uri.len() + 4 < len {
            uri.push(b'a');
        }
        uri.extend_from_slice(b"?q=1");
        uri.truncate(len);
        let sp = marbhttp_header::span::Span { off: 0, len: uri.len() as u32 };
        let t = parse_target(&uri, sp).expect("origin target must parse");
        let pq = t.path_and_query.expect("origin target must have path_and_query");
        assert_eq!(pq.path.len as usize + pq.query.map_or(0, |q| q.len as usize + 1), uri.len());
    }
    let r31 = b"bytes=0-499, 500-999, 1000-1499";
    assert_eq!(r31.len(), 31);
    let mut out = [marbhttp_header::range::ByteRangeSpec::Suffix(0); 8];
    let n = marbhttp_header::range::parse_byte_ranges_into(r31, &mut out).expect("31B range must parse");
    assert_eq!(n, 3);
    assert_eq!(out[..3], [marbhttp_header::range::ByteRangeSpec::FromTo(0, 499), marbhttp_header::range::ByteRangeSpec::FromTo(500, 999), marbhttp_header::range::ByteRangeSpec::FromTo(1000, 1499),]);
}

#[cfg(feature = "simd-tier-override")]
fn for_each_simd_tier(mut f: impl FnMut(u8)) {
    struct TierRestore(u8);
    impl Drop for TierRestore {
        fn drop(&mut self) {
            marbhttp_header::__set_simd_tier_cap(self.0);
        }
    }
    let prev = marbhttp_header::__set_simd_tier_cap(0xFF);
    let _guard = TierRestore(prev);
    for mask in [0x00u8, 0x01, 0x03, 0x07, 0xFF] {
        marbhttp_header::__set_simd_tier_cap(mask);
        f(mask);
    }
}

#[cfg(not(feature = "simd-tier-override"))]
fn for_each_simd_tier(mut f: impl FnMut(u8)) {
    f(0xFF);
}

#[test]
fn all_eight_batch_uninit_parsers_initialize_full_struct_and_tail_all_tiers() {
    use marbhttp_header::span::{
        parse_requests_batch, parse_requests_batch_uninit, parse_requests_batch_uninit_with_offsets, parse_requests_batch_with_offsets, parse_requests_secure_batch, parse_requests_secure_batch_uninit,
        parse_requests_secure_batch_uninit_with_offsets, parse_requests_secure_batch_with_offsets, parse_responses_batch, parse_responses_batch_uninit_with_offsets, parse_responses_batch_with_offsets,
        parse_responses_secure_batch, parse_responses_secure_batch_uninit_with_offsets, parse_responses_secure_batch_with_offsets, Header as SpanHeader, RequestN, SecureOutcome,
    };

    let reqs: [&[u8]; 5] = [
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: b.example\r\n\r\n",
        b"GET /two HTTP/1.1\r\nHost: c.example\r\nAccept: */*\r\n\r\n",
        b"GET /three HTTP/1.1\r\nHost: d.example.com\r\nAccept: text/html\r\nUser-Agent: test-agent-123456\r\n\r\n",
        b"POST /long/path/v1/items HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 0\r\nAccept: application/json\r\nX-Trace-Id: 0123456789abcdef0123456789abcdef\r\nConnection: keep-alive\r\n\r\n",
    ];
    let mut req_buf = Vec::new();
    let mut req_offs_exp = Vec::new();
    for r in reqs {
        req_offs_exp.push(req_buf.len());
        req_buf.extend_from_slice(r);
    }
    let req_full = req_buf.len();
    req_buf.extend_from_slice(b"GET /partial HTTP/1.1\r\nHost: e");

    let resps: [&[u8]; 4] = [
        b"HTTP/1.1 204 No Content\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 42\r\nCache-Control: no-store\r\nX-Request-Id: 0123456789abcdef0123456789abcdef\r\n\r\n",
    ];
    let mut resp_buf = Vec::new();
    let mut resp_offs_exp = Vec::new();
    for r in resps {
        resp_offs_exp.push(resp_buf.len());
        resp_buf.extend_from_slice(r);
    }
    let resp_full = resp_buf.len();
    resp_buf.extend_from_slice(b"HTTP/1.1 200 OK\r\nX-Par");

    let cfg = SecureConfig::default();

    for_each_simd_tier(|mask| {
        // 1 & 2: parse_requests_batch_uninit & _with_offsets
        let mut init_r: [RequestN<16>; 8] = core::array::from_fn(|_| RequestN::default());
        let mut init_ro = [0usize; 8];
        let (rc, rn) = parse_requests_batch(&req_buf, &mut init_r).unwrap();
        let (rc2, rn2) = parse_requests_batch_with_offsets(&req_buf, &mut init_r, &mut init_ro).unwrap();
        assert_eq!((rc, rn), (reqs.len(), req_full), "tier={mask:#x}");
        assert_eq!((rc2, rn2), (reqs.len(), req_full), "tier={mask:#x}");

        let mut u_r = [const { MaybeUninit::<RequestN<16>>::uninit() }; 8];
        let (got_r, got_rn) = parse_requests_batch_uninit(&req_buf, &mut u_r).unwrap();
        assert_eq!((got_r.len(), got_rn), (reqs.len(), req_full), "tier={mask:#x}");
        for (i, item) in got_r.iter().enumerate() {
            let cloned = item.clone();
            let _dbg = format!("{cloned:?}");
            assert_eq!(cloned, init_r[i], "req uninit mismatch at {i} tier={mask:#x}");
            assert!(cloned.headers[cloned.count..].iter().all(|h| *h == SpanHeader::default()), "uninit tail at {i} tier={mask:#x}");
        }

        let mut u_r2 = [const { MaybeUninit::<RequestN<16>>::uninit() }; 8];
        let mut u_ro = [0usize; 8];
        let (got_r2, got_rn2) = parse_requests_batch_uninit_with_offsets(&req_buf, &mut u_r2, &mut u_ro).unwrap();
        assert_eq!((got_r2.len(), got_rn2), (reqs.len(), req_full), "tier={mask:#x}");
        assert_eq!(&u_ro[..got_r2.len()], &req_offs_exp[..], "tier={mask:#x}");
        assert_eq!(got_r2, &init_r[..reqs.len()], "tier={mask:#x}");

        // 3 & 4: parse_responses_batch_uninit & _with_offsets
        let mut init_p: [ResponseN<16>; 8] = core::array::from_fn(|_| ResponseN::default());
        let mut init_po = [0usize; 8];
        let (pc, pn) = parse_responses_batch(&resp_buf, &mut init_p).unwrap();
        let (pc2, pn2) = parse_responses_batch_with_offsets(&resp_buf, &mut init_p, &mut init_po).unwrap();
        assert_eq!((pc, pn), (resps.len(), resp_full), "tier={mask:#x}");
        assert_eq!((pc2, pn2), (resps.len(), resp_full), "tier={mask:#x}");

        let mut u_p = [const { MaybeUninit::<ResponseN<16>>::uninit() }; 8];
        let (got_p, got_pn) = parse_responses_batch_uninit(&resp_buf, &mut u_p).unwrap();
        assert_eq!((got_p.len(), got_pn), (resps.len(), resp_full), "tier={mask:#x}");
        for (i, item) in got_p.iter().enumerate() {
            let cloned = item.clone();
            let _dbg = format!("{cloned:?}");
            assert_eq!(cloned, init_p[i], "resp uninit mismatch at {i} tier={mask:#x}");
            assert!(cloned.headers[cloned.count..].iter().all(|h| *h == SpanHeader::default()), "uninit tail at {i} tier={mask:#x}");
        }

        let mut u_p2 = [const { MaybeUninit::<ResponseN<16>>::uninit() }; 8];
        let mut u_po = [0usize; 8];
        let (got_p2, got_pn2) = parse_responses_batch_uninit_with_offsets(&resp_buf, &mut u_p2, &mut u_po).unwrap();
        assert_eq!((got_p2.len(), got_pn2), (resps.len(), resp_full), "tier={mask:#x}");
        assert_eq!(&u_po[..got_p2.len()], &resp_offs_exp[..], "tier={mask:#x}");
        assert_eq!(got_p2, &init_p[..resps.len()], "tier={mask:#x}");

        // 5 & 6: parse_requests_secure_batch_uninit & _with_offsets
        let mut init_sr: [RequestN<16>; 8] = core::array::from_fn(|_| RequestN::default());
        let mut init_sro: [Option<SecureOutcome>; 8] = [const { None }; 8];
        let mut init_sroff = [0usize; 8];
        let (src, srn) = parse_requests_secure_batch(&req_buf, &mut init_sr, &mut init_sro, &cfg).unwrap();
        let (src2, srn2) = parse_requests_secure_batch_with_offsets(&req_buf, &mut init_sr, &mut init_sro, &mut init_sroff, &cfg).unwrap();
        assert_eq!((src, srn), (reqs.len(), req_full), "tier={mask:#x}");
        assert_eq!((src2, srn2), (reqs.len(), req_full), "tier={mask:#x}");

        let mut u_sr = [const { MaybeUninit::<RequestN<16>>::uninit() }; 8];
        let mut u_sro: [Option<SecureOutcome>; 8] = [const { None }; 8];
        let (got_sr, got_srn) = parse_requests_secure_batch_uninit(&req_buf, &mut u_sr, &mut u_sro, &cfg).unwrap();
        assert_eq!((got_sr.len(), got_srn), (reqs.len(), req_full), "tier={mask:#x}");
        for (i, item) in got_sr.iter().enumerate() {
            let cloned = item.clone();
            let _dbg = format!("{cloned:?}");
            assert_eq!(cloned, init_sr[i], "sec req uninit mismatch at {i} tier={mask:#x}");
            assert!(cloned.headers[cloned.count..].iter().all(|h| *h == SpanHeader::default()), "uninit tail at {i} tier={mask:#x}");
            assert!(u_sro[i].is_some());
        }

        let mut u_sr2 = [const { MaybeUninit::<RequestN<16>>::uninit() }; 8];
        let mut u_sro2: [Option<SecureOutcome>; 8] = [const { None }; 8];
        let mut u_sroff = [0usize; 8];
        let (got_sr2, got_srn2) = parse_requests_secure_batch_uninit_with_offsets(&req_buf, &mut u_sr2, &mut u_sro2, &mut u_sroff, &cfg).unwrap();
        assert_eq!((got_sr2.len(), got_srn2), (reqs.len(), req_full), "tier={mask:#x}");
        assert_eq!(&u_sroff[..got_sr2.len()], &req_offs_exp[..], "tier={mask:#x}");
        assert_eq!(got_sr2, &init_sr[..reqs.len()], "tier={mask:#x}");

        // 7 & 8: parse_responses_secure_batch_uninit & _with_offsets
        let mut init_sp: [ResponseN<16>; 8] = core::array::from_fn(|_| ResponseN::default());
        let mut init_spo: [Option<SecureResponseOutcome>; 8] = [const { None }; 8];
        let mut init_spoff = [0usize; 8];
        let (spc, spn) = parse_responses_secure_batch(&resp_buf, &mut init_sp, &mut init_spo, &cfg).unwrap();
        let (spc2, spn2) = parse_responses_secure_batch_with_offsets(&resp_buf, &mut init_sp, &mut init_spo, &mut init_spoff, &cfg).unwrap();
        assert_eq!((spc, spn), (resps.len(), resp_full), "tier={mask:#x}");
        assert_eq!((spc2, spn2), (resps.len(), resp_full), "tier={mask:#x}");

        let mut u_sp = [const { MaybeUninit::<ResponseN<16>>::uninit() }; 8];
        let mut u_spo: [Option<SecureResponseOutcome>; 8] = [const { None }; 8];
        let (got_sp, got_spn) = parse_responses_secure_batch_uninit(&resp_buf, &mut u_sp, &mut u_spo, &cfg).unwrap();
        assert_eq!((got_sp.len(), got_spn), (resps.len(), resp_full), "tier={mask:#x}");
        for (i, item) in got_sp.iter().enumerate() {
            let cloned = item.clone();
            let _dbg = format!("{cloned:?}");
            assert_eq!(cloned, init_sp[i], "sec resp uninit mismatch at {i} tier={mask:#x}");
            assert!(cloned.headers[cloned.count..].iter().all(|h| *h == SpanHeader::default()), "uninit tail at {i} tier={mask:#x}");
            assert!(u_spo[i].is_some());
        }

        let mut u_sp2 = [const { MaybeUninit::<ResponseN<16>>::uninit() }; 8];
        let mut u_spo2: [Option<SecureResponseOutcome>; 8] = [const { None }; 8];
        let mut u_spoff = [0usize; 8];
        let (got_sp2, got_spn2) = parse_responses_secure_batch_uninit_with_offsets(&resp_buf, &mut u_sp2, &mut u_spo2, &mut u_spoff, &cfg).unwrap();
        assert_eq!((got_sp2.len(), got_spn2), (resps.len(), resp_full), "tier={mask:#x}");
        assert_eq!(&u_spoff[..got_sp2.len()], &resp_offs_exp[..], "tier={mask:#x}");
        assert_eq!(got_sp2, &init_sp[..resps.len()], "tier={mask:#x}");
    });
}

#[test]
fn compat_and_span_16_to_31_byte_buffers_never_assert_across_tiers() {
    use marbhttp_header::span::{parse_request, parse_request_secure_default, parse_response, parse_response_secure_default, RequestN};
    use marbhttp_header::{Request as CompatRequest, Response as CompatResponse, Status};

    for_each_simd_tier(|mask| {
        for len in 16..=31 {
            // Valid header block of exact length `len`: "X-A: " (5) + 'v'*(len-9) + "\r\n\r\n" (4)
            let mut hbuf = b"X-A: ".to_vec();
            hbuf.resize(len - 4, b'v');
            hbuf.extend_from_slice(b"\r\n\r\n");
            assert_eq!(hbuf.len(), len);
            let mut hdrs = [EMPTY_HEADER; 8];
            let res = parse_headers(&hbuf, &mut hdrs).unwrap_or_else(|e| panic!("hdr len={len} tier={mask:#x}: {e:?}"));
            assert!(matches!(res, Status::Complete((n, hs)) if n == len && hs.len() == 1 && hs[0].name == "X-A"));

            // Malformed 16..=31B header block (CTL bailout path)
            let mut bad_h = hbuf.clone();
            bad_h[len - 5] = b'\x00';
            let mut hdrs_bad = [EMPTY_HEADER; 8];
            assert!(parse_headers(&bad_h, &mut hdrs_bad).is_err(), "bad hdr len={len} tier={mask:#x}");

            // Valid request of exact length `len` (for len >= 27: "GET / HTTP/1.1\r\nHost: a" + pad + "\r\n\r\n")
            if len >= 27 {
                let mut rbuf = b"GET / HTTP/1.1\r\nHost: ".to_vec();
                rbuf.resize(len - 4, b'a');
                rbuf.extend_from_slice(b"\r\n\r\n");
                assert_eq!(rbuf.len(), len);
                let mut ch = [EMPTY_HEADER; 8];
                let mut creq = CompatRequest::new(&mut ch);
                assert_eq!(creq.parse(&rbuf), Ok(Status::Complete(len)), "req len={len} tier={mask:#x}");
                let mut sreq = RequestN::<8>::default();
                assert_eq!(parse_request(&rbuf, &mut sreq), Ok(len), "span req len={len} tier={mask:#x}");
                assert!(parse_request_secure_default(&rbuf, &mut sreq).is_ok(), "sec req len={len} tier={mask:#x}");
            }

            // Valid response of exact length `len` (for len >= 19: "HTTP/1.1 200 OK\r\n\r\n" or with header)
            if len >= 19 {
                let mut pbuf = if len == 19 {
                    b"HTTP/1.1 200 OK\r\n\r\n".to_vec()
                } else {
                    let mut v = b"HTTP/1.1 200 ".to_vec();
                    v.resize(len - 4, b'O');
                    v.extend_from_slice(b"\r\n\r\n");
                    v
                };
                assert_eq!(pbuf.len(), len);
                let mut ch = [EMPTY_HEADER; 8];
                let mut cresp = CompatResponse::new(&mut ch);
                assert_eq!(cresp.parse(&pbuf), Ok(Status::Complete(len)), "resp len={len} tier={mask:#x}");
                let mut sresp = ResponseN::<8>::default();
                assert_eq!(parse_response(&pbuf, &mut sresp), Ok(len), "span resp len={len} tier={mask:#x}");
                assert!(parse_response_secure_default(&pbuf, &mut sresp).is_ok(), "sec resp len={len} tier={mask:#x}");
                pbuf[13] = b'\x00';
                let mut ch_bad = [EMPTY_HEADER; 8];
                let mut cresp_bad = CompatResponse::new(&mut ch_bad);
                assert!(cresp_bad.parse(&pbuf).is_err(), "bad resp len={len} tier={mask:#x}");
            }
        }
    });
}

#[cfg(feature = "simd-tier-override")]
#[test]
fn parse_compat_in_place_unwind_restores_empty_headers() {
    use marbhttp_header::Header as CompatHeader;
    let buf = b"Host: example.com\r\n\r\n";
    let mut hdrs = [CompatHeader { name: "Sentinel", value: b"value" }; 8];
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        marbhttp_header::__test_parse_compat_in_place_unwind(buf, &mut hdrs, |sp| {
            for slot in sp.iter_mut() {
                slot.write(marbhttp_header::span::Header { name: marbhttp_header::span::Span { off: 0xDEAD_BEEF, len: 0xCAFE_BABE }, value: marbhttp_header::span::Span { off: 0x1234_5678, len: 0x9ABC_DEF0 } });
            }
            panic!("simulated panic inside parse_compat_in_place");
        });
    }));
    assert!(caught.is_err(), "panic must propagate through parse_compat_in_place");
    let restored = (hdrs.len() * core::mem::size_of::<marbhttp_header::span::Header>()).div_ceil(core::mem::size_of::<CompatHeader<'static>>()).min(hdrs.len());
    for (i, h) in hdrs[..restored].iter().enumerate() {
        assert_eq!(*h, EMPTY_HEADER, "slot {i} must be restored to EMPTY_HEADER on unwind");
    }
    for (i, h) in hdrs[restored..].iter().enumerate() {
        assert_eq!(h.name, "Sentinel", "untouched slot {} must remain valid", restored + i);
    }
}

#[test]
fn uri_pq_16_to_31_byte_late_query_and_fragment_delimiters_all_tiers() {
    for_each_simd_tier(|mask| {
        for len in 16usize..=31 {
            // Test `?` at every valid position (especially late positions 16..len) with non-zero base_off
            let prefix = b"GET ";
            for qpos in 1..len {
                let mut buf = prefix.to_vec();
                buf.push(b'/');
                for pos in 1..len {
                    buf.push(if pos == qpos { b'?' } else { b'a' + (pos % 26) as u8 });
                }
                buf.extend_from_slice(b" HTTP/1.1\r\n");
                let sp = marbhttp_header::span::Span { off: prefix.len() as u32, len: len as u32 };
                let t = parse_target(&buf, sp).unwrap_or_else(|e| panic!("origin target len={len} qpos={qpos} tier={mask:#x} failed: {e:?}"));
                let pq = t.path_and_query.expect("origin target must have path_and_query");
                assert_eq!(pq.path.off as usize, prefix.len(), "path off len={len} qpos={qpos} tier={mask:#x}");
                assert_eq!(pq.path.len as usize, qpos, "path len len={len} qpos={qpos} tier={mask:#x}");
                let q = pq.query.expect("expected query span");
                assert_eq!(q.off as usize, prefix.len() + qpos + 1, "query off len={len} qpos={qpos} tier={mask:#x}");
                assert_eq!(q.len as usize, len - qpos - 1, "query len len={len} qpos={qpos} tier={mask:#x}");
            }

            // Test `#` (fragment delimiter, forbidden in RFC 9110/9112 request-target) at every position 1..len
            for fpos in 1..len {
                let mut uri = vec![b'/'];
                for pos in 1..len {
                    uri.push(if pos == fpos { b'#' } else { b'a' + (pos % 26) as u8 });
                }
                let sp = marbhttp_header::span::Span { off: 0, len: len as u32 };
                assert!(parse_target(&uri, sp).is_err(), "fragment `#` at len={len} fpos={fpos} tier={mask:#x} must be rejected");
            }

            // Test late `?` combined with `#` after `?` (must be rejected)
            if len >= 18 {
                let mut uri = vec![b'/'];
                uri.extend(core::iter::repeat_n(b'x', len - 3));
                uri.extend_from_slice(b"?#");
                assert_eq!(uri.len(), len);
                let sp = marbhttp_header::span::Span { off: 0, len: len as u32 };
                assert!(parse_target(&uri, sp).is_err(), "late ?# at len={len} tier={mask:#x} must be rejected");
            }

            // Test late `?` combined with valid percent-encoding `%20` in the upper 16B half
            if len >= 20 {
                let mut uri = vec![b'/'];
                uri.extend(core::iter::repeat_n(b'p', len - 5));
                uri.extend_from_slice(b"?%20");
                assert_eq!(uri.len(), len);
                let sp = marbhttp_header::span::Span { off: 0, len: len as u32 };
                let t = parse_target(&uri, sp).unwrap_or_else(|e| panic!("late ?%20 len={len} tier={mask:#x} failed: {e:?}"));
                let pq = t.path_and_query.expect("path_and_query");
                assert_eq!(pq.path.len as usize, len - 4);
                let q = pq.query.expect("query");
                assert_eq!(q.as_slice(&uri), b"%20");
            }
        }
    });
}

#[test]
fn abs_http_dns_label_63_64_65_byte_boundaries_match_scalar_across_tiers() {
    use marbhttp_header::uri::parse_target_bytes;
    use marbhttp_header_secure::uri::parse_target_bytes as parse_target_bytes_scalar;

    let label63 = "a".repeat(63);
    let label64 = "a".repeat(64);
    let label65 = "a".repeat(65);
    let valid_cases = [
        format!("http://{label63}"),
        format!("http://{label63}/"),
        format!("https://{label63}:8443/v1?ok=1"),
        format!("http://{label63}.{label63}/deep"),
        format!("https://{}.{}.{}.{}/x", "b".repeat(20), "c".repeat(20), "d".repeat(20), "e".repeat(20)),
        format!("http://{label63}.{label63}.{label63}.{}", "z".repeat(62)), // 254B total, all labels <= 63B
    ];
    let invalid_cases = [
        format!("http://{label64}"),
        format!("http://{label64}/"),
        format!("https://{label64}:8080/path"),
        format!("http://{label65}"),
        format!("http://{label65}/path"),
        format!("http://ok.{label64}.com/path"),
        format!("http://{label63}.{label64}/path"),
        format!("http://{label63}.{label65}/path"),
    ];

    for_each_simd_tier(|mask| {
        for raw in &valid_cases {
            let b = raw.as_bytes();
            let got = parse_target_bytes(b);
            let exp = parse_target_bytes_scalar(b);
            assert!(got.is_ok(), "expected valid URI len={} tier={mask:#x}: {raw}", b.len());
            assert_eq!(got, exp, "valid URI mismatch len={} tier={mask:#x}: {raw}", b.len());
        }
        for raw in &invalid_cases {
            let b = raw.as_bytes();
            let got = parse_target_bytes(b);
            let exp = parse_target_bytes_scalar(b);
            assert!(got.is_err(), "expected 64B+/invalid DNS label rejection len={} tier={mask:#x}: {raw}", b.len());
            assert_eq!(got, exp, "invalid URI mismatch len={} tier={mask:#x}: {raw}", b.len());
        }
    });
}
