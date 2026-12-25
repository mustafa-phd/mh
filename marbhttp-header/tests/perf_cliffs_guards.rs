macro_rules! def_items { ($($it:item)*) => { $($it)* }; }
def_items! {
    use marbhttp_header::lazy::{build_header_index, get_all, get_header_checked, has_folded_line, index_headers, parse_head};
    use marbhttp_header::media::{parse_media_type, unescape_quoted_param};
    use marbhttp_header::range::{parse_byte_ranges_into, parse_content_range, parse_range_header, ByteRangeSpec, ContentRange};
    use marbhttp_header::span::{parse_headers as span_parse_headers, parse_headers_resume, parse_request, parse_request_resume, parse_request_secure_default, parse_request_secure_default_resume, Error, Header, KnownHeader, ParseCursor, RequestN};
    use marbhttp_header::uri::{normalize_path, parse_target_bytes, HostKind, PathNormError, TargetForm};

    #[test] fn byte_ranges_bitwise_and_length_parity() {
        for inp in [
            b"bytes=0-0".as_slice(), b"bytes=0-9", b"bytes=-5", b"bytes=5-", b"bytes=0-1234", b"bytes=0-12345678", b"bytes=1-99999999", b"bytes=12345-12345678",
            b"bytes=0-1, 2-3", b"bytes=0-1,2-3,4-5", b"bytes=0-10, 20-30, 40-50, 60-70, 80-90, 100-110",
            b"bytes=0-99,100-199,200-299,300-399,400-499,500-599,600-699,700-799,800-899",
            b"bytes=0-10, 20-30, 40-50, 60-70, 80-90, 100-110, 120-130, -500, 999-",
            b"bytes=0-12345678, 12345679-23456789, 30000000-40000000, -12345678, 50000000-",
            b"bytes=10-5", b"bytes=0-10, 20-15", b"bytes=-", b"bytes=0-1,", b"bytes=0-1,  2-3", b"bytes=abc-def", b"bytes=",
        ] {
            let (stream, mut out) = (parse_range_header(inp).and_then(|it| it.collect::<Result<Vec<_>, _>>()), [ByteRangeSpec::From(0); 16]);
            let fast = parse_byte_ranges_into(inp, &mut out).map(|n| out[..n].to_vec());
            assert_eq!(fast.is_ok(), stream.is_ok(), "ok mismatch for {:?}", core::str::from_utf8(inp));
            if let (Ok(f), Ok(s)) = (fast, stream) { assert_eq!(f, s, "spec mismatch for {:?}", core::str::from_utf8(inp)); }
        }
        assert!(parse_byte_ranges_into(b"bytes=0-10, 20-30, 40-50, 60-70, 80-90, 100-110, 120-130", &mut [ByteRangeSpec::From(0); 3]).is_err());
    }

    #[test] fn normalize_path_dotdot_prefix_and_guards() {
        let prefix = "/".to_string() + &"segment/".repeat(16);
        for path in [format!("{prefix}a/../b"), format!("{prefix}a/b/../../c"), format!("{prefix}./a//b/../c/"), format!("{prefix}a/.."), format!("{prefix}a/%2e%2e/z"), "/a/b/..".into(), "/a/b/../..".into(), "/a/..".into(), "/a/../../b".into(), "/..".into(), "/a/b/c/../../../..".into()] {
            let (mut out1, mut out2) = ([0u8; 512], [0u8; 512]);
            let (r1, r2) = (normalize_path(path.as_bytes(), &mut out1).map(|p| p.as_bytes().to_vec()), marbhttp_header_secure::uri::normalize_path_slice(path.as_bytes(), &mut out2).map(|p| p.to_vec()));
            assert_eq!(r1.is_ok(), r2.is_ok(), "mismatch on {path}");
            if let (Ok(a), Ok(b)) = (r1, r2) { assert_eq!(a, b, "value mismatch on {path}"); }
        }
        let deep = "/a".repeat(260) + "/..";
        assert_eq!((normalize_path(deep.as_bytes(), &mut [0u8; 1024]), normalize_path(b"/longsegment/..", &mut [0u8; 4])), (Err(PathNormError::PathTooDeep), Err(PathNormError::BufferTooSmall)));
    }

    #[test] fn short_headers_fast_path_parity() {
        for buf in [b"\r\n".as_slice(), b"\n", b"Host: a\r\n\r\n", b"Host: example.com\r\n\r\n", b"Host: example.com\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n", b"Host: example.com\nAccept: */*\nX-Test: val  \n\n", b"A: \r\nB: 1\r\nC: 2\r\nD: 3\r\nE: 4\r\nF: 5\r\nG: 6\r\nH: 7\r\n\r\n"] {
            assert!(buf.len() <= 80);
            let (mut sh, mut ch) = ([Header::default(); 16], [marbhttp_header::EMPTY_HEADER; 16]);
            let (end_s, cnt_s) = span_parse_headers(buf, &mut sh).expect("span parse ok");
            let marbhttp_header::Status::Complete((end_c, slice_c)) = marbhttp_header::parse_headers(buf, &mut ch).expect("compat parse ok") else { panic!("expected Complete"); };
            assert_eq!((end_s, cnt_s), (end_c, slice_c.len()));
            for i in 0..cnt_s { assert_eq!((sh[i].name.get(buf).unwrap(), sh[i].value.get(buf).unwrap()), (slice_c[i].name.as_bytes(), slice_c[i].value)); }
        }
        let mut sh = [Header::default(); 2];
        for &(raw, err) in &[(b"Host: example.com\r\nAccept: */*\r\nX: 1\r\n\r\n".as_slice(), Error::TooManyHeaders), (b"Bad Name: example.com\r\n\r\n", Error::Invalid), (b"Host: bad\x01val\r\n\r\n", Error::Invalid), (b"Host: example.com\r\n", Error::Incomplete)] {
            assert_eq!(span_parse_headers(raw, &mut sh), Err(err));
        }
    }

    #[test] fn resumable_one_shot_vs_incremental_parity() {
        let hdr_block = b"Host: example.com\r\nUser-Agent: marb-test/1.0\r\nAccept: text/html,application/xhtml+xml\r\nConnection: keep-alive\r\n\r\n";
        let (mut h_one, mut cur_one, mut h_inc, mut cur_inc, mut inc) = ([Header::default(); 16], ParseCursor::default(), [Header::default(); 16], ParseCursor::default(), None);
        let one = parse_headers_resume(hdr_block, &mut h_one, &mut cur_one).expect("one-shot ok");
        for end in 1..=hdr_block.len() { match parse_headers_resume(&hdr_block[..end], &mut h_inc, &mut cur_inc) { Ok(v) => { inc = Some(v); break; } Err(Error::Incomplete) => {} Err(e) => panic!("unexpected err at {end}: {e:?}") } }
        assert_eq!((Some(one), &h_one[..one.1]), (inc, &h_inc[..one.1]));
        for req in [b"GET /hello/world HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nUser-Agent: curl/8.0\r\n\r\n".as_slice(), b"GET /lf HTTP/1.1\nHost: example.com\nAccept: */*\n\n", b"GET /us HTTP/1.1\r\nHost: example.com\r\nX_Custom: 1\r\n\r\n"] {
            let (mut o1, mut o2, mut c2) = (RequestN::<16>::default(), RequestN::<16>::default(), ParseCursor::default());
            assert_eq!(parse_request(req, &mut o1), parse_request_resume(req, &mut o2, &mut c2));
            assert_eq!((o1.method, o1.path, o1.version, o1.count, &o1.headers[..o1.count]), (o2.method, o2.path, o2.version, o2.count, &o2.headers[..o2.count]));
            let (mut s1, mut s2, mut sc2) = (RequestN::<16>::default(), RequestN::<16>::default(), ParseCursor::default());
            let (sr1, sr2) = (parse_request_secure_default(req, &mut s1), parse_request_secure_default_resume(req, &mut s2, &mut sc2));
            assert_eq!(sr1.is_ok(), sr2.is_ok());
            if let (Ok(a), Ok(b)) = (sr1, sr2) { assert_eq!((a, &s1.headers[..s1.count]), (b, &s2.headers[..s2.count])); }
        }
    }

    #[test] fn lazy_get_all_fold_and_next_parity() {
        let mut raw = Vec::from(&b"GET /items HTTP/1.1\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n"[..]);
        for i in 0..10 { raw.extend_from_slice(format!("X-Pad-{i}: value-padding-for-avx2-span-{i:04}\r\n").as_bytes()); if i % 3 == 0 { raw.extend_from_slice(format!("set-cookie: c{i}=v{i}\r\n").as_bytes()); } }
        raw.extend_from_slice(b"SET-COOKIE: last=99\r\n\r\n");
        let (lazy, mut via_next) = (parse_head(&raw).expect("lazy parse ok").0, Vec::new());
        for v in get_all(&raw, &lazy, b"Set-Cookie") { via_next.push(v.as_slice(&raw)); }
        let via_collect: Vec<_> = get_all(&raw, &lazy, b"Set-Cookie").map(|s| s.as_slice(&raw)).collect();
        let via_fold = get_all(&raw, &lazy, b"Set-Cookie").fold(Vec::new(), |mut acc, v| { acc.push(v.as_slice(&raw)); acc });
        assert_eq!((via_next.len(), &via_next, &via_next, via_next.len()), (7, &via_collect, &via_fold, get_all(&raw, &lazy, b"Set-Cookie").count()));
    }

    #[test] fn media_unescape_and_cached_params() {
        let (mut out, clean) = ([0u8; 128], b"no-backslashes-at-all-here");
        assert_eq!(unescape_quoted_param(clean, &mut out).unwrap().as_ptr(), clean.as_ptr());
        let (escaped, expected) = (b"prefix-0123456789abcdef\\\"mid-0123456789abcdef\\\\tail\\!", b"prefix-0123456789abcdef\"mid-0123456789abcdef\\tail!");
        assert_eq!((unescape_quoted_param(escaped, &mut out).unwrap(), unescape_quoted_param(escaped, &mut vec![0u8; expected.len()]).unwrap(), unescape_quoted_param(escaped, &mut vec![0u8; expected.len() - 1])), (expected.as_slice(), expected.as_slice(), None));
        assert_eq!(unescape_quoted_param(b"trailing\\", &mut out), None);
        let mt = parse_media_type(b"multipart/form-data; ; CHARSET=utf-8; boundary=\"----a\\\"b\\\\c\"; charset=latin1; foo=\"bar\\\"baz\"").unwrap();
        assert_eq!((mt.charset(), mt.boundary(), mt.param(b"charset"), mt.param(b"BOUNDARY"), mt.param_unescaped(b"foo", &mut out)), (Some(b"utf-8".as_slice()), Some(b"----a\\\"b\\\\c".as_slice()), mt.charset(), mt.boundary(), Some(b"bar\"baz".as_slice())));
    }

    #[test] fn wave12c_range_short_and_large_offsets() {
        use ByteRangeSpec::*;
        for &(inp, exp) in &[
            (b"bytes=0-1023".as_slice(), [FromTo(0, 1023)].as_slice()), (b"bytes=-500", &[Suffix(500)]), (b"bytes=100-", &[From(100)]),
            (b"bytes=100000000-200000000", &[FromTo(100_000_000, 200_000_000)]),
            (b"bytes=100000000000000000-200000000000000000", &[FromTo(100_000_000_000_000_000, 200_000_000_000_000_000)]),
            (b"bytes=1234567890123456789-1234567890123456790", &[FromTo(1_234_567_890_123_456_789, 1_234_567_890_123_456_790)]),
            (b"bytes=0-9, 100000000-200000000, -1000000000", &[FromTo(0, 9), FromTo(100_000_000, 200_000_000), Suffix(1_000_000_000)]),
        ] { let mut out = [From(0); 8]; let n = parse_byte_ranges_into(inp, &mut out).unwrap(); assert_eq!(&out[..n], exp); }
        assert!(parse_byte_ranges_into(b"bytes=99999999999999999999-99999999999999999999", &mut [From(0); 4]).is_err());
        assert_eq!(parse_content_range(b"bytes 100000000-200000000/300000000"), Ok(ContentRange::Bytes { start: 100_000_000, end: 200_000_000, complete_len: Some(300_000_000) }));
    }

    #[test] fn wave12c_short_headers_65_to_80b_and_lazy_guards() {
        for pad in 48..=63 {
            let mut raw = Vec::from(&b"Host: a\r\nX-P: "[..]); raw.resize(14 + pad, b'z'); raw.extend_from_slice(b"\r\n\r\n");
            assert!((65..=81).contains(&raw.len()));
            let mut sh = [Header::default(); 8]; let (end, cnt) = span_parse_headers(&raw, &mut sh).unwrap();
            assert_eq!((end, cnt, sh[1].value.as_slice(&raw).len()), (raw.len(), 2, pad));
        }
        let (raw, bad) = (b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Alpha: one\r\nX-Beta: two\r\nUser-Agent: marb/1.0\r\n\r\n", b"GET / HTTP/1.1\r\nHost: example.com\r\nBad Name: oops\r\nUser-Agent: marb/1.0\r\n\r\n");
        let ((h, _), (hb, _)) = (parse_head(raw).unwrap(), parse_head(bad).unwrap());
        assert_eq!((get_header_checked(raw, &h, b"user-agent").unwrap().unwrap().as_slice(raw), get_header_checked(raw, &h, b"X-Missing").unwrap(), get_header_checked(bad, &hb, b"host")), (b"marb/1.0".as_slice(), None, Err(Error::Invalid)));
        for folded in [b"GET / HTTP/1.1\r\nA: 1\r\n B\r\n\r\n".as_slice(), b"GET / HTTP/1.1\r\nHost: example.com\r\n\tcont\r\n\r\n", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Long-Header: 0123456789abcdef\r\n folded\r\n\r\n"] { assert!(has_folded_line(folded, &parse_head(folded).unwrap().0)); }
        assert!(!has_folded_line(raw, &h));
        let mut big = Vec::from(&b"GET / HTTP/1.1\r\nHost: big.example.com\r\n"[..]);
        for i in 0..70 { big.extend_from_slice(format!("X-H-{i:02}: val-{i:02}\r\n").as_bytes()); }
        big.extend_from_slice(b"User-Agent: tail-ua\r\n\r\n");
        let ((hbig, _), mut hdrs) = (parse_head(&big).unwrap(), [Header::default(); 80]);
        let (idx, active) = index_headers(&big, &hbig, &mut hdrs).unwrap();
        assert_eq!((active.len(), idx.get(KnownHeader::Host, &big, active), idx.get(KnownHeader::UserAgent, &big, active), build_header_index(&big, &hbig).get(KnownHeader::UserAgent, &big, active)), (72, Some(b"big.example.com".as_slice()), Some(b"tail-ua".as_slice()), Some(b"tail-ua".as_slice())));
    }

    #[test] fn wave12c_uri_empty_ipv4_connect_and_normalize_bounds() {
        assert!(parse_target_bytes(b"").is_err() && parse_target_bytes(b"/ok/%2Fpath").is_ok() && parse_target_bytes(b"/bad/%ZZpath").is_err());
        let (ipv4, conn) = (parse_target_bytes(b"http://192.168.1.1:8080/v1/items?a=1").unwrap(), parse_target_bytes(b"example.com:443").unwrap());
        assert_eq!((ipv4.form, ipv4.authority.unwrap().kind, ipv4.authority.unwrap().port, conn.form, conn.authority.unwrap().port, parse_target_bytes(b"*").unwrap().form), (TargetForm::Absolute, HostKind::Ipv4, Some(8080), TargetForm::Authority, Some(443), TargetForm::Asterisk));
        let (mut out, long_clean) = ([0u8; 1024], "/".to_string() + &"seg12345/".repeat(64));
        assert!(long_clean.len() > 512);
        for clean in [b"/api/v1/ok".as_slice(), b"/short/1234567", long_clean.as_bytes()] { assert_eq!(normalize_path(clean, &mut out).unwrap().as_bytes(), clean); }
        let mt = parse_media_type(b"application/vnd.api+json; x_key=\"a\\\"b\"").unwrap();
        assert_eq!((mt.subtype, mt.param_unescaped(b"x_key", &mut out)), (b"vnd.api+json".as_slice(), Some(b"a\"b".as_slice())));
    }

    #[test] fn range_shift_64_overflow_wide_digits_and_short_fast_path() {
        let mut out = [ByteRangeSpec::From(0); 8];
        let n = parse_byte_ranges_into(b"bytes=0-9", &mut out).unwrap();
        assert_eq!(&out[..n], &[ByteRangeSpec::FromTo(0, 9)]);
        let n = parse_byte_ranges_into(b"bytes=0-0", &mut out).unwrap();
        assert_eq!(&out[..n], &[ByteRangeSpec::FromTo(0, 0)]);
        let n = parse_byte_ranges_into(b"bytes=-5", &mut out).unwrap();
        assert_eq!(&out[..n], &[ByteRangeSpec::Suffix(5)]);
        let n = parse_byte_ranges_into(b"bytes=10-", &mut out).unwrap();
        assert_eq!(&out[..n], &[ByteRangeSpec::From(10)]);
        let n = parse_byte_ranges_into(b"bytes=0-1, 2-3", &mut out).unwrap();
        assert_eq!(&out[..n], &[ByteRangeSpec::FromTo(0, 1), ByteRangeSpec::FromTo(2, 3)]);
        assert!(parse_byte_ranges_into(b"bytes=5-2", &mut out).is_err());
        let n = parse_byte_ranges_into(b"bytes=-0", &mut out).unwrap();
        assert_eq!(&out[..n], &[ByteRangeSpec::Suffix(0)]);
        assert!(parse_byte_ranges_into(b"bytes=", &mut out).is_err());
        for pad in 0usize..12 {
            let mut hdr = b"bytes=0-1, 2-3, 4-5, 6-7, 8-9, 10-11, 12-13, 14-15, 16-17".to_vec();
            hdr.extend_from_slice(b", "); hdr.resize(hdr.len() + pad, b' '); hdr.extend_from_slice(b"18-19");
            let mut specs = [ByteRangeSpec::From(0); 16];
            assert_eq!(parse_byte_ranges_into(&hdr, &mut specs).unwrap(), 10, "len={}", hdr.len());
            assert_eq!(specs[9], ByteRangeSpec::FromTo(18, 19));
        }
        let exact69 = b"bytes=0-1, 2-3, 4-5, 6-7, 8-9, 10-11, 12-13, 14-15, 16-17, 18-19, 20-";
        assert_eq!(exact69.len(), 69);
        let mut specs = [ByteRangeSpec::From(0); 16];
        assert_eq!(parse_byte_ranges_into(exact69, &mut specs).unwrap(), 11);
        assert_eq!(specs[10], ByteRangeSpec::From(20));
        let trailing_comma = b"bytes=0-1, 2-3, 4-5, 6-7, 8-9, 10-11, 12-13, 14-15, 16-17, 18-19, 20-,";
        assert_eq!(trailing_comma.len(), 70);
        assert!(parse_byte_ranges_into(trailing_comma, &mut specs).is_err());
        let n = parse_byte_ranges_into(b"bytes=0-999999999999999999", &mut out).unwrap();
        assert_eq!(&out[..n], &[ByteRangeSpec::FromTo(0, 999_999_999_999_999_999)]);
        let n = parse_byte_ranges_into(b"bytes=1000000000-200000000000, -123456789012, 999999999999999999-", &mut out).unwrap();
        assert_eq!(&out[..n], &[ByteRangeSpec::FromTo(1_000_000_000, 200_000_000_000), ByteRangeSpec::Suffix(123_456_789_012), ByteRangeSpec::From(999_999_999_999_999_999)]);
    }

    #[test] fn short_non_get_methods_and_digit_headers() {
        use marbhttp_header::{span::{Request as SpanRequest, SecureStatus}, Request, Status, EMPTY_HEADER};
        let cases: &[(&[u8], &str, &str, usize)] = &[
            (b"GET /ok HTTP/1.1\r\nHost: a.co\r\nX-HTTP2-Id: 7\r\n\r\n", "GET", "/ok", 2),
            (b"POST /v1 HTTP/1.1\r\nHost: a.co\r\nX-B3-Id: 9\r\n\r\n", "POST", "/v1", 2),
            (b"PUT /item/1 HTTP/1.1\r\nHost: a.co\r\nContent-MD5: abc\r\n\r\n", "PUT", "/item/1", 2),
            (b"HEAD /ping HTTP/1.1\r\nHost: a.co\r\nX-2: ok\r\n\r\n", "HEAD", "/ping", 2),
            (b"DELETE /item/1 HTTP/1.1\r\nHost: a.co\r\n\r\n", "DELETE", "/item/1", 1),
            (b"PATCH /item/1 HTTP/1.1\r\nHost: a.co\r\nX-1: v\r\n\r\n", "PATCH", "/item/1", 2),
        ];
        for &(raw, method, path, cnt) in cases {
            let mut sreq = SpanRequest::default();
            assert_eq!(parse_request(raw, &mut sreq), Ok(raw.len()));
            assert_eq!((sreq.method_slice(raw), sreq.path_slice(raw), sreq.count), (method.as_bytes(), path.as_bytes(), cnt));
            let mut sec_req = SpanRequest::default();
            let SecureStatus::Complete(out) = parse_request_secure_default(raw, &mut sec_req).unwrap() else { panic!("expected complete for {method}"); };
            assert_eq!((out.consumed, sec_req.method_slice(raw), sec_req.path_slice(raw), sec_req.count), (raw.len(), method.as_bytes(), path.as_bytes(), cnt));
            let mut hdrs = [EMPTY_HEADER; 16];
            let mut creq = Request::new(&mut hdrs);
            assert_eq!(creq.parse(raw), Ok(Status::Complete(raw.len())));
            assert_eq!((creq.method, creq.path, creq.headers.len()), (Some(method), Some(path), cnt));
        }
    }

    #[test] fn underscore_headers_avx2_tail_and_secure_parity() {
        use marbhttp_header::span::{parse_request_secure, Request as SpanRequest, SecureConfig, SecureError, SecureStatus};
        let mut raw = b"GET /api/v2/items HTTP/1.1\r\nHost: api.example.com\r\nX_Custom_1: first\r\n".to_vec();
        for i in 0..16 { raw.extend_from_slice(format!("X-Header-{i:02}: value-{i:02}-padding\r\n").as_bytes()); }
        raw.extend_from_slice(b"Connection: keep-alive\r\n\r\n");
        let mut req = SpanRequest::default();
        assert_eq!(parse_request_secure_default(&raw, &mut req), Err(SecureError::UnderscoreInHeaderName));
        let allow_us = SecureConfig::new().with_strict_no_underscores(false);
        let SecureStatus::Complete(out) = parse_request_secure(&raw, &mut req, &allow_us).unwrap() else { panic!("expected complete with reject_underscores=false"); };
        assert_eq!((out.consumed, req.count), (raw.len(), 19));
        assert_eq!(req.get_header(&raw, b"X_Custom_1"), Some(b"first".as_slice()));
        assert!(out.connection.has_keep_alive());
        let mut bare_lf = raw.clone();
        let idx = bare_lf.windows(2).rposition(|w| w == b"\r\n").unwrap();
        bare_lf.remove(idx);
        assert_eq!(parse_request_secure(&bare_lf, &mut req, &allow_us), Err(SecureError::BareLineEnding));
    }

    #[test] fn short_32_63_byte_responses_and_digit_headers() {
        use marbhttp_header::span::{parse_response, parse_response_secure, parse_response_secure_default, Response as SpanResponse, SecureConfig, SecureError, SecureResponseStatus};
        let cases: &[&[u8]] = &[b"HTTP/1.1 200 OK\r\nX-HTTP2: 1\r\nContent-Length: 0\r\n\r\n", b"HTTP/1.1 204 No Content\r\nX-1: a\r\nX-2: b\r\n\r\n", b"HTTP/1.1 200 OK\r\nX_U: 1\r\nX-2: 2\r\n\r\n"];
        for &raw in cases {
            let mut resp = SpanResponse::default();
            assert_eq!(parse_response(raw, &mut resp), Ok(raw.len()));
            let allow_us = SecureConfig::new().with_strict_no_underscores(false);
            let SecureResponseStatus::Complete(out) = parse_response_secure(raw, &mut resp, &allow_us).unwrap() else { panic!("expected complete response"); };
            assert_eq!(out.consumed, raw.len());
        }
        let mut resp = SpanResponse::default();
        assert_eq!(parse_response_secure_default(cases[2], &mut resp), Err(SecureError::UnderscoreInHeaderName));
    }

    #[test] fn short_custom_method_differential_parity() {
        use marbhttp_header::span::{parse_request_secure, SecureStatus};
        use marbhttp_header_secure::{binary_http::verify_http1_request_head, SecureConfig};
        let mut cfg_any = SecureConfig::default(); cfg_any.allow_any_method = true;
        let cfg_strict = SecureConfig::default();
        let cases: &[&[u8]] = &[
            b"A / HTTP/1.1\r\nHost: example.com\r\n\r\n", b"A /a HTTP/1.1\r\nHost: example.com\r\n\r\n", b"AB / HTTP/1.1\r\nHost: example.com\r\n\r\n", b"AB /x?k=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", b"POST /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n", b"PURGE /cache HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b" / HTTP/1.1\r\nHost: example.com\r\n\r\n", b"   / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ];
        let mut req = RequestN::<16>::default();
        for &raw in cases {
            let (r_sec, r_hdr) = (verify_http1_request_head(raw, &cfg_any), parse_request_secure(raw, &mut req, &cfg_any));
            assert_eq!(r_sec.is_ok(), r_hdr.is_ok(), "parity mismatch (allow_any_method=true) on {:?}", core::str::from_utf8(raw));
            if let (Ok(os), Ok(SecureStatus::Complete(oh))) = (r_sec, r_hdr) { assert_eq!((os.method.as_slice(raw), os.path.as_slice(raw), os.consumed), (oh.method.as_slice(raw), oh.path.as_slice(raw), oh.consumed)); }
            assert_eq!(verify_http1_request_head(raw, &cfg_strict).is_ok(), parse_request_secure(raw, &mut req, &cfg_strict).is_ok(), "parity mismatch (allow_any_method=false) on {:?}", core::str::from_utf8(raw));
        }
        let o1 = verify_http1_request_head(b"A / HTTP/1.1\r\nHost: example.com\r\n\r\n", &cfg_any).unwrap();
        assert_eq!((o1.method.as_slice(b"A / HTTP/1.1\r\nHost: example.com\r\n\r\n"), o1.path.as_slice(b"A / HTTP/1.1\r\nHost: example.com\r\n\r\n")), (b"A".as_slice(), b"/".as_slice()));
        let o2 = verify_http1_request_head(b"AB / HTTP/1.1\r\nHost: example.com\r\n\r\n", &cfg_any).unwrap();
        assert_eq!((o2.method.as_slice(b"AB / HTTP/1.1\r\nHost: example.com\r\n\r\n"), o2.path.as_slice(b"AB / HTTP/1.1\r\nHost: example.com\r\n\r\n")), (b"AB".as_slice(), b"/".as_slice()));
    }

    #[test] fn wave26a1_range_5_to_8_digit_fast_path_and_avx2_64_resumable_lazy_parity() {
        let mut out = [ByteRangeSpec::From(0); 8];
        for &(inp, exp) in &[
            (b"bytes=10000-99999".as_slice(), [ByteRangeSpec::FromTo(10_000, 99_999)].as_slice()),
            (b"bytes=123456-789012", &[ByteRangeSpec::FromTo(123_456, 789_012)]),
            (b"bytes=10000000-99999999", &[ByteRangeSpec::FromTo(10_000_000, 99_999_999)]),
            (b"bytes=-12345678", &[ByteRangeSpec::Suffix(12_345_678)]),
            (b"bytes=99999999-", &[ByteRangeSpec::From(99_999_999)]),
            (b"bytes=10000-20000, 100000-200000, 10000000-99999999", &[ByteRangeSpec::FromTo(10_000, 20_000), ByteRangeSpec::FromTo(100_000, 200_000), ByteRangeSpec::FromTo(10_000_000, 99_999_999)]),
        ] {
            let n = parse_byte_ranges_into(inp, &mut out).unwrap();
            assert_eq!(&out[..n], exp);
        }
        assert!(parse_byte_ranges_into(b"bytes=99999-10000", &mut out).is_err());

        // > 64B header block exercises 64-byte AVX2 kernels for resumable, checked lookup, and build_header_index
        let mut req = Vec::from(b"GET /api/v2/items HTTP/1.1\r\nHost: api.example.com\r\n".as_slice());
        for i in 0..12 { req.extend_from_slice(format!("X-Custom-Header-{i:02}: value-payload-{i:02}-abcdefgh\r\n").as_bytes()); }
        req.extend_from_slice(b"User-Agent: marbhttp-avx2-64/1.0\r\nConnection: keep-alive\r\n\r\n");
        let (head, consumed) = parse_head(&req).unwrap();
        assert_eq!(consumed, req.len());
        assert_eq!(get_header_checked(&req, &head, b"user-agent").unwrap().unwrap().as_slice(&req), b"marbhttp-avx2-64/1.0");
        assert_eq!(get_header_checked(&req, &head, b"x-missing").unwrap(), None);
        let hdr_start = head.headers_start as usize;
        let (mut hs_one, mut cur_one, mut hs_inc, mut cur_inc) = ([Header::default(); 24], ParseCursor::new(), [Header::default(); 24], ParseCursor::new());
        let one = parse_headers_resume(&req[hdr_start..], &mut hs_one, &mut cur_one).unwrap();
        let mut inc = None;
        let hdr_len = req[hdr_start..].len();
        for step in (1..=hdr_len).step_by(17).chain(core::iter::once(hdr_len)) {
            match parse_headers_resume(&req[hdr_start..hdr_start + step], &mut hs_inc, &mut cur_inc) {
                Ok(v) => { inc = Some(v); break; }
                Err(Error::Incomplete) => {}
                Err(e) => panic!("unexpected err at {step}: {e:?}"),
            }
        }
        assert_eq!((Some(one), &hs_one[..one.1]), (inc, &hs_inc[..one.1]));
        let (idx, active) = index_headers(&req, &head, &mut hs_one).unwrap();
        assert_eq!(idx, build_header_index(&req, &head));
        assert_eq!(idx.get(KnownHeader::UserAgent, &req, active), Some(b"marbhttp-avx2-64/1.0".as_slice()));
    }
}
