use marbhttp_header::lazy::{get_all, parse_head};
use marbhttp_header::media::{parse_media_type, unescape_quoted_param};
use marbhttp_header::range::{parse_byte_ranges_into, parse_range_header, ByteRangeSpec};
use marbhttp_header::span::{
    parse_headers as span_parse_headers, parse_headers_resume, parse_request, parse_request_resume, parse_request_secure_default, parse_request_secure_default_resume, Error, Header, ParseCursor, RequestN,
};
use marbhttp_header::uri::{normalize_path, PathNormError};

#[test]
fn byte_ranges_bitwise_and_length_parity() {
    let cases: &[&[u8]] = &[
        b"bytes=0-0",
        b"bytes=0-9",
        b"bytes=-5",
        b"bytes=5-",
        b"bytes=0-1234",
        b"bytes=0-12345678",
        b"bytes=1-99999999",
        b"bytes=12345-12345678",
        b"bytes=0-1, 2-3",
        b"bytes=0-1,2-3,4-5",
        b"bytes=0-10, 20-30, 40-50, 60-70, 80-90, 100-110",
        b"bytes=0-99,100-199,200-299,300-399,400-499,500-599,600-699,700-799,800-899",
        b"bytes=0-10, 20-30, 40-50, 60-70, 80-90, 100-110, 120-130, -500, 999-",
        b"bytes=0-12345678, 12345679-23456789, 30000000-40000000, -12345678, 50000000-",
        // Invalid cases
        b"bytes=10-5",
        b"bytes=0-10, 20-15",
        b"bytes=-",
        b"bytes=0-1,",
        b"bytes=0-1,  2-3",
        b"bytes=abc-def",
        b"bytes=",
    ];
    for &inp in cases {
        let stream: Result<Vec<ByteRangeSpec>, _> = parse_range_header(inp).and_then(|it| it.collect());
        let mut out = [ByteRangeSpec::From(0); 16];
        let fast = parse_byte_ranges_into(inp, &mut out).map(|n| out[..n].to_vec());
        assert_eq!(fast.is_ok(), stream.is_ok(), "ok mismatch for {:?}", core::str::from_utf8(inp));
        if let (Ok(f), Ok(s)) = (fast, stream) {
            assert_eq!(f, s, "spec mismatch for {:?}", core::str::from_utf8(inp));
        }
    }
    // Verify buffer-too-small returns error cleanly on > 38B multi-range
    let long_inp = b"bytes=0-10, 20-30, 40-50, 60-70, 80-90, 100-110, 120-130";
    let mut small = [ByteRangeSpec::From(0); 3];
    assert!(parse_byte_ranges_into(long_inp, &mut small).is_err());
}

#[test]
fn normalize_path_dotdot_prefix_and_guards() {
    let prefix = "/".to_string() + &"segment/".repeat(16);
    let cases = [
        format!("{prefix}a/../b"),
        format!("{prefix}a/b/../../c"),
        format!("{prefix}./a//b/../c/"),
        format!("{prefix}a/.."),
        format!("{prefix}a/%2e%2e/z"),
        "/a/b/..".to_string(),
        "/a/b/../..".to_string(),
        "/a/..".to_string(),
        "/a/../../b".to_string(),
        "/..".to_string(),
        "/a/b/c/../../../..".to_string(),
    ];
    for path in &cases {
        let mut out1 = [0u8; 512];
        let mut out2 = [0u8; 512];
        let r1 = normalize_path(path.as_bytes(), &mut out1).map(|p| p.as_bytes().to_vec());
        let r2 = marbhttp_header_secure::uri::normalize_path_slice(path.as_bytes(), &mut out2).map(|p| p.to_vec());
        assert_eq!(r1.is_ok(), r2.is_ok(), "mismatch on {path}");
        if let (Ok(a), Ok(b)) = (r1, r2) {
            assert_eq!(a, b, "value mismatch on {path}");
        }
    }
    // Depth > 256 before `..` must fail with PathTooDeep
    let mut deep = String::new();
    for _ in 0..260 {
        deep.push_str("/a");
    }
    deep.push_str("/..");
    let mut buf = [0u8; 1024];
    assert_eq!(normalize_path(deep.as_bytes(), &mut buf), Err(PathNormError::PathTooDeep));
    // BufferTooSmall parity when output buffer is smaller than prefix
    let mut tiny = [0u8; 4];
    assert_eq!(normalize_path(b"/longsegment/..", &mut tiny), Err(PathNormError::BufferTooSmall));
}

#[test]
fn short_headers_fast_path_parity() {
    let valid: &[&[u8]] = &[
        b"\r\n",
        b"\n",
        b"Host: a\r\n\r\n",
        b"Host: example.com\r\n\r\n",
        b"Host: example.com\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n",
        b"Host: example.com\nAccept: */*\nX-Test: val  \n\n",
        b"A: \r\nB: 1\r\nC: 2\r\nD: 3\r\nE: 4\r\nF: 5\r\nG: 6\r\nH: 7\r\n\r\n",
    ];
    for &buf in valid {
        assert!(buf.len() <= 80);
        let mut sh = [Header::default(); 16];
        let (end_s, cnt_s) = span_parse_headers(buf, &mut sh).expect("span parse ok");
        let mut ch = [marbhttp_header::EMPTY_HEADER; 16];
        let marbhttp_header::Status::Complete((end_c, slice_c)) = marbhttp_header::parse_headers(buf, &mut ch).expect("compat parse ok") else {
            panic!("expected Complete");
        };
        assert_eq!((end_s, cnt_s), (end_c, slice_c.len()));
        for i in 0..cnt_s {
            assert_eq!(sh[i].name.get(buf).unwrap(), slice_c[i].name.as_bytes());
            assert_eq!(sh[i].value.get(buf).unwrap(), slice_c[i].value);
        }
    }
    let mut sh = [Header::default(); 2];
    assert_eq!(span_parse_headers(b"Host: example.com\r\nAccept: */*\r\nX: 1\r\n\r\n", &mut sh), Err(Error::TooManyHeaders));
    assert_eq!(span_parse_headers(b"Bad Name: example.com\r\n\r\n", &mut sh), Err(Error::Invalid));
    assert_eq!(span_parse_headers(b"Host: bad\x01val\r\n\r\n", &mut sh), Err(Error::Invalid));
    assert_eq!(span_parse_headers(b"Host: example.com\r\n", &mut sh), Err(Error::Incomplete));
}

#[test]
fn resumable_one_shot_vs_incremental_parity() {
    let hdr_block = b"Host: example.com\r\nUser-Agent: marb-test/1.0\r\nAccept: text/html,application/xhtml+xml\r\nConnection: keep-alive\r\n\r\n";
    let mut h_one = [Header::default(); 16];
    let mut cur_one = ParseCursor::default();
    let one = parse_headers_resume(hdr_block, &mut h_one, &mut cur_one).expect("one-shot ok");
    let mut h_inc = [Header::default(); 16];
    let mut cur_inc = ParseCursor::default();
    let mut inc = None;
    for end in 1..=hdr_block.len() {
        match parse_headers_resume(&hdr_block[..end], &mut h_inc, &mut cur_inc) {
            Ok((p, c)) => {
                inc = Some((p, c));
                break;
            }
            Err(Error::Incomplete) => {}
            Err(e) => panic!("unexpected err at {end}: {e:?}"),
        }
    }
    assert_eq!(Some(one), inc);
    assert_eq!(h_one[..one.1], h_inc[..one.1]);

    // Request resume (normal + secure default, CRLF + LF + underscore)
    let reqs: &[&[u8]] = &[
        b"GET /hello/world HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nUser-Agent: curl/8.0\r\n\r\n",
        b"GET /lf HTTP/1.1\nHost: example.com\nAccept: */*\n\n",
        b"GET /us HTTP/1.1\r\nHost: example.com\r\nX_Custom: 1\r\n\r\n",
    ];
    for &req in reqs {
        let mut o1 = RequestN::<16>::default();
        let r1 = parse_request(req, &mut o1);
        let (mut o2, mut c2) = (RequestN::<16>::default(), ParseCursor::default());
        let r2 = parse_request_resume(req, &mut o2, &mut c2);
        assert_eq!(r1, r2);
        assert_eq!((o1.method, o1.path, o1.version, o1.count), (o2.method, o2.path, o2.version, o2.count));
        assert_eq!(&o1.headers[..o1.count], &o2.headers[..o2.count]);

        let mut s1 = RequestN::<16>::default();
        let sr1 = parse_request_secure_default(req, &mut s1);
        let (mut s2, mut sc2) = (RequestN::<16>::default(), ParseCursor::default());
        let sr2 = parse_request_secure_default_resume(req, &mut s2, &mut sc2);
        assert_eq!(sr1.is_ok(), sr2.is_ok());
        if let (Ok(a), Ok(b)) = (sr1, sr2) {
            assert_eq!(a, b);
            assert_eq!(&s1.headers[..s1.count], &s2.headers[..s2.count]);
        }
    }
}

#[test]
fn lazy_get_all_fold_and_next_parity() {
    let mut raw = Vec::from(&b"GET /items HTTP/1.1\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n"[..]);
    for i in 0..10 {
        raw.extend_from_slice(format!("X-Pad-{i}: value-padding-for-avx2-span-{i:04}\r\n").as_bytes());
        if i % 3 == 0 {
            raw.extend_from_slice(format!("set-cookie: c{i}=v{i}\r\n").as_bytes());
        }
    }
    raw.extend_from_slice(b"SET-COOKIE: last=99\r\n\r\n");

    let (lazy, _) = parse_head(&raw).expect("lazy parse ok");
    let mut via_next = Vec::new();
    let it = get_all(&raw, &lazy, b"Set-Cookie");
    for v in it {
        via_next.push(v.as_slice(&raw));
    }
    let via_collect: Vec<&[u8]> = get_all(&raw, &lazy, b"Set-Cookie").map(|s| s.as_slice(&raw)).collect();
    let via_fold: Vec<&[u8]> = get_all(&raw, &lazy, b"Set-Cookie").fold(Vec::new(), |mut acc, v| {
        acc.push(v.as_slice(&raw));
        acc
    });
    let via_count = get_all(&raw, &lazy, b"Set-Cookie").count();
    assert_eq!(via_next.len(), 7);
    assert_eq!(via_next, via_collect);
    assert_eq!(via_next, via_fold);
    assert_eq!(via_next.len(), via_count);
}

#[test]
fn media_unescape_and_cached_params() {
    let mut out = [0u8; 128];
    let clean = b"no-backslashes-at-all-here";
    let u = unescape_quoted_param(clean, &mut out).unwrap();
    assert_eq!(u.as_ptr(), clean.as_ptr());

    let escaped = b"prefix-0123456789abcdef\\\"mid-0123456789abcdef\\\\tail\\!";
    let expected = b"prefix-0123456789abcdef\"mid-0123456789abcdef\\tail!";
    assert_eq!(unescape_quoted_param(escaped, &mut out).unwrap(), expected.as_slice());
    let mut exact = vec![0u8; expected.len()];
    assert_eq!(unescape_quoted_param(escaped, &mut exact).unwrap(), expected.as_slice());
    let mut too_small = vec![0u8; expected.len() - 1];
    assert_eq!(unescape_quoted_param(escaped, &mut too_small), None);
    assert_eq!(unescape_quoted_param(b"trailing\\", &mut out), None);

    let mt = parse_media_type(b"multipart/form-data; ; CHARSET=utf-8; boundary=\"----a\\\"b\\\\c\"; charset=latin1; foo=\"bar\\\"baz\"").unwrap();
    assert_eq!(mt.charset(), Some(b"utf-8".as_slice()));
    assert_eq!(mt.boundary(), Some(b"----a\\\"b\\\\c".as_slice()));
    assert_eq!(mt.param(b"charset"), mt.charset());
    assert_eq!(mt.param(b"BOUNDARY"), mt.boundary());
    assert_eq!(mt.param_unescaped(b"foo", &mut out), Some(b"bar\"baz".as_slice()));
}

#[test]
fn wave12c_range_short_and_large_offsets() {
    use marbhttp_header::range::{parse_content_range, ContentRange};
    let cases: &[(&[u8], &[ByteRangeSpec])] = &[
        (b"bytes=0-1023", &[ByteRangeSpec::FromTo(0, 1023)]),
        (b"bytes=-500", &[ByteRangeSpec::Suffix(500)]),
        (b"bytes=100-", &[ByteRangeSpec::From(100)]),
        (b"bytes=100000000-200000000", &[ByteRangeSpec::FromTo(100_000_000, 200_000_000)]),
        (b"bytes=100000000000000000-200000000000000000", &[ByteRangeSpec::FromTo(100_000_000_000_000_000, 200_000_000_000_000_000)]),
        (b"bytes=1234567890123456789-1234567890123456790", &[ByteRangeSpec::FromTo(1_234_567_890_123_456_789, 1_234_567_890_123_456_790)]),
        (b"bytes=0-9, 100000000-200000000, -1000000000", &[ByteRangeSpec::FromTo(0, 9), ByteRangeSpec::FromTo(100_000_000, 200_000_000), ByteRangeSpec::Suffix(1_000_000_000)]),
    ];
    for &(inp, exp) in cases {
        let mut out = [ByteRangeSpec::From(0); 8];
        let n = parse_byte_ranges_into(inp, &mut out).unwrap();
        assert_eq!(&out[..n], exp);
    }
    let mut out = [ByteRangeSpec::From(0); 4];
    assert!(parse_byte_ranges_into(b"bytes=99999999999999999999-99999999999999999999", &mut out).is_err());
    assert_eq!(parse_content_range(b"bytes 100000000-200000000/300000000"), Ok(ContentRange::Bytes { start: 100_000_000, end: 200_000_000, complete_len: Some(300_000_000) }));
}

#[test]
fn wave12c_short_headers_65_to_80b_and_lazy_guards() {
    use marbhttp_header::lazy::{build_header_index, get_header_checked, has_folded_line};
    use marbhttp_header::span::KnownHeader;

    // 65..=80B header blocks (tightened short-fast gate at 64B)
    for pad in 48..=63 {
        let mut raw = Vec::from(&b"Host: a\r\nX-P: "[..]);
        raw.resize(14 + pad, b'z');
        raw.extend_from_slice(b"\r\n\r\n");
        assert!((65..=81).contains(&raw.len()));
        let mut sh = [Header::default(); 8];
        let (end, cnt) = span_parse_headers(&raw, &mut sh).unwrap();
        assert_eq!((end, cnt), (raw.len(), 2));
        assert_eq!(sh[1].value.as_slice(&raw).len(), pad);
    }

    // checked_lookup_avx2 (>= 32B) valid, missing, invalid, and folded
    let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Alpha: one\r\nX-Beta: two\r\nUser-Agent: marb/1.0\r\n\r\n";
    let (h, _) = parse_head(raw).unwrap();
    assert_eq!(get_header_checked(raw, &h, b"user-agent").unwrap().unwrap().as_slice(raw), b"marb/1.0");
    assert_eq!(get_header_checked(raw, &h, b"X-Missing").unwrap(), None);
    let bad = b"GET / HTTP/1.1\r\nHost: example.com\r\nBad Name: oops\r\nUser-Agent: marb/1.0\r\n\r\n";
    let (hb, _) = parse_head(bad).unwrap();
    assert_eq!(get_header_checked(bad, &hb, b"host"), Err(Error::Invalid));

    // has_folded_line across SWAR (<17B), SSE2 (17..32B), and AVX2 (>=33B)
    for folded in
        [b"GET / HTTP/1.1\r\nA: 1\r\n B\r\n\r\n".as_slice(), b"GET / HTTP/1.1\r\nHost: example.com\r\n\tcont\r\n\r\n", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Long-Header: 0123456789abcdef\r\n folded\r\n\r\n"]
    {
        let (hf, _) = parse_head(folded).unwrap();
        assert!(has_folded_line(folded, &hf));
    }
    assert!(!has_folded_line(raw, &h));

    // build_header_index > 64 headers (triggers batch flush)
    let mut big = Vec::from(&b"GET / HTTP/1.1\r\nHost: big.example.com\r\n"[..]);
    for i in 0..70 {
        big.extend_from_slice(format!("X-H-{i:02}: val-{i:02}\r\n").as_bytes());
    }
    big.extend_from_slice(b"User-Agent: tail-ua\r\n\r\n");
    let (hbig, _) = parse_head(&big).unwrap();
    let mut hdrs = [Header::default(); 80];
    let (idx, active) = marbhttp_header::lazy::index_headers(&big, &hbig, &mut hdrs).unwrap();
    assert_eq!(active.len(), 72);
    assert_eq!(idx.get(KnownHeader::Host, &big, active), Some(b"big.example.com".as_slice()));
    assert_eq!(idx.get(KnownHeader::UserAgent, &big, active), Some(b"tail-ua".as_slice()));
    let bidx = build_header_index(&big, &hbig);
    assert_eq!(bidx.get(KnownHeader::UserAgent, &big, active), Some(b"tail-ua".as_slice()));
}

#[test]
fn wave12c_uri_empty_ipv4_connect_and_normalize_bounds() {
    use marbhttp_header::uri::{parse_target_bytes, HostKind, TargetForm};
    assert!(parse_target_bytes(b"").is_err());
    let ipv4 = parse_target_bytes(b"http://192.168.1.1:8080/v1/items?a=1").unwrap();
    assert_eq!(ipv4.form, TargetForm::Absolute);
    assert_eq!(ipv4.authority.unwrap().kind, HostKind::Ipv4);
    assert_eq!(ipv4.authority.unwrap().port, Some(8080));
    let conn = parse_target_bytes(b"example.com:443").unwrap();
    assert_eq!(conn.form, TargetForm::Authority);
    assert_eq!(conn.authority.unwrap().port, Some(443));
    assert_eq!(parse_target_bytes(b"*").unwrap().form, TargetForm::Asterisk);
    assert!(parse_target_bytes(b"/ok/%2Fpath").is_ok());
    assert!(parse_target_bytes(b"/bad/%ZZpath").is_err());

    // normalize_path 8..15B clean fast path & > 512B clean/dirty paths
    let mut out = [0u8; 1024];
    for clean in [b"/api/v1/ok".as_slice(), b"/short/1234567"] {
        assert_eq!(normalize_path(clean, &mut out).unwrap().as_bytes(), clean);
    }
    let long_clean = "/".to_string() + &"seg12345/".repeat(64);
    assert!(long_clean.len() > 512);
    assert_eq!(normalize_path(long_clean.as_bytes(), &mut out).unwrap().as_bytes(), long_clean.as_bytes());

    // scan_token_end with '.', '+', '_' & short unescape (< 16B)
    let mt = parse_media_type(b"application/vnd.api+json; x_key=\"a\\\"b\"").unwrap();
    assert_eq!(mt.subtype, b"vnd.api+json");
    assert_eq!(mt.param_unescaped(b"x_key", &mut out), Some(b"a\"b".as_slice()));
}
