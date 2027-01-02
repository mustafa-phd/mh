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
