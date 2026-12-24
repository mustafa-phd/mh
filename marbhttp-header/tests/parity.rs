use core::fmt::Write as _;
use marbhttp_header::cond::{if_match, if_none_match, parse_cache_control, parse_etag, parse_etag_list, parse_http_date, CacheControl, CondError, EntityTag, HttpDate};
use marbhttp_header::lazy;
use marbhttp_header::range::{
    coalesce_byte_ranges, format_content_range, format_unsatisfied_content_range, parse_byte_ranges_into, parse_content_range, parse_if_range, ByteRangeSpec, ContentRange, IfRange, RangeError, ResolvedByteRange,
};
use marbhttp_header::span::{self, get_headers_in, ParseCursor, Request as SRequest, RequestN, Response as SResponse, ResponseN};
use marbhttp_header::{parse_headers, Header as CompatHeader, Request, Response, Status, EMPTY_HEADER};
use marbhttp_header_secure::{validate_preparsed_request_headers as sv_req, validate_preparsed_response_headers as sv_resp, SecureConfig, SecureError as SE, SecureMetadata, SecureResponseStatus, SecureStatus};

fn mk_cfg(f: fn(&mut SecureConfig)) -> SecureConfig {
    let mut c = SecureConfig::default();
    f(&mut c);
    c
}

fn assert_hdrs_eq(buf: &[u8], compat: &[CompatHeader<'_>], spans: &[span::Header]) {
    assert_eq!(compat.len(), spans.len());
    for (a, b) in compat.iter().zip(spans) {
        assert_eq!((a.name.as_bytes(), a.value), (b.name.as_slice(buf), b.value.as_slice(buf)));
    }
}

fn check_req_sec(buf: &[u8], cfg: &SecureConfig, check_head_limit: bool) {
    let mut r_sec = SRequest::default();
    let got = span::parse_request_secure(buf, &mut r_sec, cfg);
    let mut r_raw = SRequest::default();
    let Ok(n) = span::parse_request(buf, &mut r_raw) else { return };
    let exp = if check_head_limit && n > cfg.max_head { Err(SE::TooLarge) } else { sv_req(buf, r_raw.headers_slice(), cfg, Some(r_raw.path), r_raw.version, Some(r_raw.method)) };
    match (got, exp) {
        (Ok(SecureStatus::Complete(o)), Ok(em)) => {
            assert_eq!(
                (o.consumed, o.header_count, o.host, o.content_length, o.upgrade, o.connection, o.expect_100_continue),
                (n, r_raw.count, em.host, em.content_length, em.upgrade, em.connection, em.has_expect_100_continue())
            );
            assert_eq!(r_sec.headers_slice(), r_raw.headers_slice());
        }
        (Err(ge), Err(ee)) => assert_eq!(ge, ee, "err mismatch for {:?}", core::str::from_utf8(buf)),
        (g, e) => panic!("parity mismatch for {:?}: got={g:?} exp={e:?}", core::str::from_utf8(buf)),
    }
}

fn check_resume_chunks<T: PartialEq + core::fmt::Debug>(buf: &[u8], whole: &T, mut step_fn: impl FnMut(&[u8], &mut ParseCursor) -> Option<T>) {
    for chunk in [1usize, 7, 17, 33, 65, 129] {
        let (mut cur, mut end) = (ParseCursor::new(), 0usize);
        let got = loop {
            end = (end + chunk).min(buf.len());
            if let Some(res) = step_fn(&buf[..end], &mut cur) {
                break res;
            }
            assert!(end < buf.len());
        };
        assert_eq!(&got, whole, "resume chunk={chunk}");
    }
}

#[test]
fn simd_length_sweep_and_byte_pairs() {
    for len in (0..=160).chain(4095..=4160) {
        let mut req_buf = Vec::with_capacity(84 + len);
        req_buf.extend_from_slice(b"GET /p HTTP/1.1\r\nHost: ex.com\r\nX-Pad: ");
        req_buf.resize(req_buf.len() + len, b'a');
        req_buf.extend_from_slice(b"\r\nX-Target: found\r\n\r\n");

        let mut sreq = SRequest::default();
        assert_eq!(span::parse_request(&req_buf, &mut sreq).unwrap(), req_buf.len());
        assert_eq!((sreq.headers_slice().len(), sreq.get_header(&req_buf, b"X-Target")), (3, Some(&b"found"[..])));

        let mut hs = [EMPTY_HEADER; 8];
        let mut r = Request::new(&mut hs);
        assert_eq!(r.parse(&req_buf), Ok(Status::Complete(req_buf.len())));
        assert_eq!((r.headers.len(), r.headers[1].value.len(), r.headers[2].value), (3, len, &b"found"[..]));

        let (lh, hlen) = lazy::parse_head(&req_buf).unwrap();
        assert_eq!(hlen, req_buf.len());
        assert_eq!(lazy::get_header(&req_buf, &lh, b"x-target").map(|s| s.as_slice(&req_buf)), Some(&b"found"[..]));
        assert_eq!(lazy::get_header_checked(&req_buf, &lh, b"X-TARGET").unwrap().map(|s| s.as_slice(&req_buf)), Some(&b"found"[..]));
        assert!(!lazy::has_folded_line(&req_buf, &lh));

        let mut hs2 = [EMPTY_HEADER; 8];
        let Status::Complete((n, parsed)) = parse_headers(&req_buf[17..], &mut hs2).unwrap() else { panic!("incomplete headers") };
        assert_eq!((n, parsed.len()), (req_buf.len() - 17, 3));

        if len <= 160 || len == 4096 || len == 4160 {
            let mut resp_buf = Vec::with_capacity(64 + len);
            resp_buf.extend_from_slice(b"HTTP/1.1 200 OK\r\nX-Pad: ");
            resp_buf.resize(resp_buf.len() + len, b'z');
            resp_buf.extend_from_slice(b"\r\nX-End: ok\r\n\r\n");
            let mut sresp = SResponse::default();
            assert_eq!(span::parse_response(&resp_buf, &mut sresp).unwrap(), resp_buf.len());
            assert_eq!(sresp.get_header(&resp_buf, b"x-end"), Some(&b"ok"[..]));
            let mut rhs = [EMPTY_HEADER; 8];
            let mut rr = Response::new(&mut rhs);
            assert_eq!(rr.parse(&resp_buf), Ok(Status::Complete(resp_buf.len())));
            assert_eq!((rr.headers[0].value.len(), rr.headers[1].value), (len, &b"ok"[..]));
        }
    }
    for offset in [0usize, 15, 31, 32, 63, 64] {
        for b in 0u8..=255 {
            let mut msg = b"GET / HTTP/1.1\r\nX: ".to_vec();
            msg.resize(msg.len() + offset, b'a');
            msg.extend_from_slice(&[b, b'z', b'\r', b'\n', b'\r', b'\n']);
            assert_eq!(span::parse_request(&msg, &mut SRequest::default()).is_ok(), b == b'\t' || (b >= 0x20 && b != 0x7f), "offset={offset} byte={b:#x}");
        }
    }
    let interesting = [0x00u8, 0x09, 0x0a, 0x0d, 0x1f, 0x20, 0x3a, 0x7e, 0x7f, 0x80, 0xff];
    for &b1 in &interesting {
        for &b2 in &interesting {
            let mut msg = b"GET / HTTP/1.1\r\nH: ".to_vec();
            msg.resize(msg.len() + 31, b'x');
            msg.extend_from_slice(&[b1, b2, b'y', b'\r', b'\n', b'\r', b'\n']);
            let mut hs = [EMPTY_HEADER; 8];
            assert_eq!(span::parse_request(&msg, &mut SRequest::default()).is_ok(), matches!(Request::new(&mut hs).parse(&msg), Ok(Status::Complete(_))), "pair=({b1:#x},{b2:#x})");
        }
    }
}

#[test]
fn fused_secure_request_and_response_headmeta_parity() {
    let cfgs = [
        SecureConfig::default(),
        mk_cfg(|c| c.strict_crlf = false),
        mk_cfg(|c| c.strict_no_underscores = false),
        mk_cfg(|c| c.max_leading_empty_lines = 0),
        mk_cfg(|c| {
            c.max_leading_empty_lines = 2;
            c.strict_crlf = false;
        }),
    ];
    for m in ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE", "PROPFIND", "MKCOL", "X-CUSTOM"] {
        let t = if m == "CONNECT" { "example.com:443" } else { "/api/v1" };
        let samples = [
            format!("{m} {t} HTTP/1.1\r\nHost: ex.com\r\n\r\n"),
            format!("\r\n{m} {t} HTTP/1.1\r\nHost: ex.com\r\n\r\n"),
            format!("\r\n\r\n{m} {t} HTTP/1.1\r\nHost: ex.com\r\n\r\n"),
            format!("\n{m} {t} HTTP/1.1\r\nHost: ex.com\r\n\r\n"),
            format!("{m} {t} HTTP/1.1\nHost: ex.com\r\n\r\n"),
            format!("{m} {t} HTTP/1.1\r\nHost: ex.com\n\r\n"),
            format!("{m} {t} HTTP/1.1\r\nHost: ex.com\r\n\n"),
            format!("{m} {t} HTTP/1.1\r\nX_First: 1\r\nHost: ex.com\r\n\r\n"),
            format!("{m} {t} HTTP/1.1\r\nHost: ex.com\r\nX_Mid: 1\r\nX-Last: 2\r\n\r\n"),
            format!("{m} {t} HTTP/1.1\r\nHost: ex.com\r\nX-A: 1\r\nX_Last: 2\r\n\r\n"),
        ];
        for s in &samples {
            let buf = s.as_bytes();
            let lead = buf.iter().take_while(|&&b| b == b'\r' || b == b'\n').filter(|&&b| b == b'\n').count();
            for cfg in &cfgs {
                let fused = span::parse_request_secure(buf, &mut SRequest::default(), cfg);
                if lead > cfg.max_leading_empty_lines {
                    assert_eq!(fused, Err(SE::TooManyLeadingEmptyLines));
                    continue;
                }
                let mut r_pre = SRequest::default();
                span::parse_request(buf, &mut r_pre).unwrap();
                let exp = sv_req(buf, r_pre.headers_slice(), cfg, Some(r_pre.path), r_pre.version, Some(r_pre.method));
                let fm = fused.map(|st| match st {
                    SecureStatus::Complete(o) => SecureMetadata::_new(o.content_length, o.is_chunked, o.host, o.upgrade, o.h2c_upgrade, o.connection),
                    SecureStatus::Partial => panic!("partial"),
                });
                if fm.is_ok() || exp.is_ok() {
                    assert_eq!(fm, exp, "method={m} buf={s:?}");
                }
            }
        }
    }
    let strict = SecureConfig::default();
    for bad in [&b"\nGET / HTTP/1.1\r\nHost: a\r\n\r\n"[..], b"GET / HTTP/1.1\nHost: a\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a\n\r\n", b"GET / HTTP/1.1\r\nHost: a\r\n\n"] {
        assert_eq!(span::parse_request_secure(bad, &mut SRequest::default(), &strict), Err(SE::BareLineEnding));
    }
    for bad in [&b"\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..], b"HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 0\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\n"] {
        assert_eq!(span::parse_response_secure(bad, &mut SResponse::default(), &strict), Err(SE::BareLineEnding));
    }
    for buf in [
        &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"[..],
        b"\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nX-Id: 1\r\n\r\n",
        b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n",
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX_A: 1\r\nContent-Length: 3\r\n\r\nabc",
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nX_B: 2\r\n\r\nabc",
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\n",
    ] {
        let lead = buf.iter().take_while(|&&b| b == b'\r' || b == b'\n').filter(|&&b| b == b'\n').count();
        for cfg in &cfgs {
            let fused = span::parse_response_secure(buf, &mut SResponse::default(), cfg);
            if lead > cfg.max_leading_empty_lines {
                assert_eq!(fused, Err(SE::TooManyLeadingEmptyLines));
                continue;
            }
            let mut r_pre = SResponse::default();
            span::parse_response(buf, &mut r_pre).unwrap();
            let exp = sv_resp(buf, r_pre.headers_slice(), cfg, r_pre.version, Some(r_pre.code));
            let fm = fused.map(|st| match st {
                SecureResponseStatus::Complete(o) => SecureMetadata::_new(o.content_length, o.is_chunked, None, o.upgrade, o.h2c_upgrade, o.connection),
                SecureResponseStatus::Partial => panic!("partial"),
            });
            assert_eq!(fm, exp, "resp={:?}", core::str::from_utf8(buf));
        }
    }
}

#[test]
fn fused_secure_resume_parity() {
    let req_cases: &[(&[u8], SecureConfig)] = &[
        (b"GET /hello HTTP/1.1\r\nHost: ex.com\r\nContent-Length: 4\r\n\r\nbody", SecureConfig::default()),
        (b"\r\nPOST /x HTTP/1.1\r\nHost: ex.com\r\nTransfer-Encoding: chunked\r\n\r\n", SecureConfig::default()),
        (b"PROPFIND /dav HTTP/1.1\r\nHost: ex.com\r\nX_Custom: 1\r\n\r\n", mk_cfg(|c| c.strict_no_underscores = false)),
        (b"GET / HTTP/1.1\r\nHost: ex.com\r\nX_Bad: 1\r\n\r\n", SecureConfig::default()),
        (b"GET / HTTP/1.1\r\nHost: ex.com\r\n\n", SecureConfig::default()),
        (b"GET / HTTP/1.1\r\nHost: ex.com\r\n\n", mk_cfg(|c| c.strict_crlf = false)),
    ];
    for (buf, cfg) in req_cases {
        let whole = span::parse_request_secure(buf, &mut SRequest::default(), cfg);
        let mut r = SRequest::default();
        check_resume_chunks(buf, &whole, |s, cur| match span::parse_request_secure_resume(s, &mut r, cur, cfg) {
            Ok(SecureStatus::Partial) => None,
            other => {
                r = SRequest::default();
                Some(other)
            }
        });
    }
    let resp_cases: &[(&[u8], SecureConfig)] = &[
        (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX-A: 1\r\n\r\nbody", SecureConfig::default()),
        (b"\r\nHTTP/1.1 204 No Content\r\nX-Id: 9\r\n\r\n", SecureConfig::default()),
        (b"HTTP/1.1 200 OK\r\nX_Custom: 1\r\nContent-Length: 0\r\n\r\n", mk_cfg(|c| c.strict_no_underscores = false)),
        (b"HTTP/1.1 200 OK\r\nX_Bad: 1\r\n\r\n", SecureConfig::default()),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\n", SecureConfig::default()),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\n", mk_cfg(|c| c.strict_crlf = false)),
    ];
    for (buf, cfg) in resp_cases {
        let whole = span::parse_response_secure(buf, &mut SResponse::default(), cfg);
        let mut r = SResponse::default();
        check_resume_chunks(buf, &whole, |s, cur| match span::parse_response_secure_resume(s, &mut r, cur, cfg) {
            Ok(SecureResponseStatus::Partial) => None,
            other => {
                r = SResponse::default();
                Some(other)
            }
        });
    }
}

#[test]
fn range_inverted_swar_content_range_and_if_range() {
    for (spec, len, exp) in
        [(ByteRangeSpec::FromTo(10, 5), 100, None), (ByteRangeSpec::FromTo(10, 5), 10, None), (ByteRangeSpec::FromTo(0, 0), 0, None), (ByteRangeSpec::FromTo(0, 0), 1, Some(ResolvedByteRange { start: 0, end: 0 }))]
    {
        assert_eq!(spec.resolve(len), exp);
    }
    let mut specs = [ByteRangeSpec::From(0); 8];
    for &(raw, exp) in &[
        (&b"bytes=1234567-12345678"[..], ByteRangeSpec::FromTo(1_234_567, 12_345_678)),
        (b"bytes=12345678-123456789", ByteRangeSpec::FromTo(12_345_678, 123_456_789)),
        (b"bytes=123456789012345-1234567890123456", ByteRangeSpec::FromTo(123_456_789_012_345, 1_234_567_890_123_456)),
        (b"bytes=1234567890123456-12345678901234567", ByteRangeSpec::FromTo(1_234_567_890_123_456, 12_345_678_901_234_567)),
        (b"bytes=000000000000000000000042-", ByteRangeSpec::From(42)),
        (b"bytes=18446744073709551615-", ByteRangeSpec::From(u64::MAX)),
    ] {
        assert_eq!((parse_byte_ranges_into(raw, &mut specs).unwrap(), specs[0]), (1, exp));
    }
    let mut r_sorted = [ResolvedByteRange { start: 0, end: 10 }, ResolvedByteRange { start: 11, end: 20 }, ResolvedByteRange { start: 30, end: 40 }];
    assert_eq!(coalesce_byte_ranges(&mut r_sorted), 2);
    assert_eq!(&r_sorted[..2], &[ResolvedByteRange { start: 0, end: 20 }, ResolvedByteRange { start: 30, end: 40 }]);
    let mut r_many: Vec<_> = (0u64..24).rev().map(|i| ResolvedByteRange { start: i * 10, end: i * 10 + 9 }).collect();
    assert_eq!((coalesce_byte_ranges(&mut r_many), r_many[0]), (1, ResolvedByteRange { start: 0, end: 239 }));

    let mut out = [0u8; 64];
    for (start, end, complete_len, exp) in [
        (0u64, 0u64, Some(1u64), "bytes 0-0/1"),
        (0, 499, Some(1234), "bytes 0-499/1234"),
        (9, 10, Some(99), "bytes 9-10/99"),
        (100, 9999, None, "bytes 100-9999/*"),
        (0, u64::MAX - 1, Some(u64::MAX), "bytes 0-18446744073709551614/18446744073709551615"),
    ] {
        let s = format_content_range(ResolvedByteRange { start, end }, complete_len, &mut out).unwrap();
        assert_eq!((s, parse_content_range(s.as_bytes()), ContentRange::parse(s.as_bytes())), (exp, Ok(ContentRange::Bytes { start, end, complete_len }), Ok(ContentRange::Bytes { start, end, complete_len })));
    }
    let s = format_unsatisfied_content_range(123456789, &mut out).unwrap();
    assert_eq!((s, parse_content_range(s.as_bytes())), ("bytes */123456789", Ok(ContentRange::Unsatisfied { complete_len: 123456789 })));
    assert_eq!(parse_content_range(b"  BYTES 10-20/30 \t"), Ok(ContentRange::Bytes { start: 10, end: 20, complete_len: Some(30) }));
    for (bad, err) in [
        (&b"items 0-1/2"[..], RangeError::InvalidUnit),
        (b"bytes 10-5/20", RangeError::InvalidBounds),
        (b"bytes 0-20/20", RangeError::InvalidBounds),
        (b"bytes */*", RangeError::InvalidSyntax),
        (b"bytes 0-1/", RangeError::InvalidSyntax),
        (b"bytes 0-1/18446744073709551616", RangeError::Overflow),
    ] {
        assert_eq!(parse_content_range(bad), Err(err));
    }
    for (raw, exp) in [
        (&b"\"abc123\""[..], IfRange::EntityTag(b"\"abc123\"")),
        (b" \t\"\"\t ", IfRange::EntityTag(b"\"\"")),
        (b"Wed, 21 Oct 2015 07:28:00 GMT", IfRange::HttpDate(b"Wed, 21 Oct 2015 07:28:00 GMT")),
        (b"Sunday, 06-Nov-94 08:49:37 GMT", IfRange::HttpDate(b"Sunday, 06-Nov-94 08:49:37 GMT")),
        (b"Sun Nov  6 08:49:37 1994", IfRange::HttpDate(b"Sun Nov  6 08:49:37 1994")),
    ] {
        assert_eq!(parse_if_range(raw), Ok(exp));
    }
    for bad in [&b""[..], b"   ", b"W/\"weak\"", b"w/\"weak\"", b"\"unclosed", b"\"inner\"quote\"", b"\"ctl\x01\"", b"not a date", b"2015-10-21", b"Wed, 32 Oct 2015 07:28:00 GMT", b"Wed, 21 Foo 2015 07:28:00 GMT"] {
        assert!(parse_if_range(bad).is_err(), "expected err for {:?}", core::str::from_utf8(bad));
    }
}

#[test]
fn multi_value_header_lookup() {
    let raw = b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nContent-Type: text/plain\r\nset-cookie: b=2\r\nX-Pad: 0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789\r\nSET-COOKIE: c=3\r\n\r\n";
    let mut sresp = SResponse::default();
    span::parse_response(raw, &mut sresp).unwrap();
    let exp = vec![&b"a=1"[..], &b"b=2"[..], &b"c=3"[..]];
    assert_eq!(sresp.get_all(raw, b"Set-Cookie").collect::<Vec<_>>(), exp);
    assert_eq!(sresp.headers_all(raw, b"set-cookie").rev().collect::<Vec<_>>(), vec![&b"c=3"[..], &b"b=2"[..], &b"a=1"[..]]);
    assert_eq!(get_headers_in(sresp.headers_slice(), raw, b"SET-COOKIE").collect::<Vec<_>>(), exp);
    assert_eq!(sresp.get_all(raw, b"X-Missing").count(), 0);

    let req_multi = b"GET / HTTP/1.1\r\nSet-Cookie: a=1\r\nContent-Type: text/plain\r\nset-cookie: b=2\r\nX-Pad: 0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789\r\nSET-COOKIE: c=3\r\n\r\n";
    let (lh, _) = lazy::parse_head(req_multi).unwrap();
    assert_eq!(lazy::get_all(req_multi, &lh, b"Set-Cookie").map(|s| s.as_slice(req_multi)).collect::<Vec<_>>(), exp);
    assert_eq!((lazy::get_all(req_multi, &lh, b"X-Missing").count(), lazy::get_all(req_multi, &lh, b"Bad Name").count()), (0, 0));

    let req_raw = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: keep-alive\r\nconnection: upgrade\r\n\r\n";
    let mut sreq = SRequest::default();
    span::parse_request(req_raw, &mut sreq).unwrap();
    let conn: Vec<_> = sreq.get_all(req_raw, b"connection").collect();
    assert_eq!((conn.clone(), sreq.headers_all(req_raw, b"CONNECTION").collect::<Vec<_>>()), (vec![&b"keep-alive"[..], &b"upgrade"[..]], conn));
}

#[test]
fn short_fast_secure_and_avx2_path_parity() {
    let cases: &[&[u8]] = &[
        b"GET / HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.0\r\nHost: a\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET /health HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET / HTTP/1.0\r\nHost: example.com\r\nCookie: a=1\r\n\r\n",
        b"GET /a/b-c.1 HTTP/1.0\r\nAccept: */*\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: a.b\r\nAccept: */*\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: example.com.\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: .example.com\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: ex..com\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: foo.123\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: bad/host\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        b"GET /a HTTP/1.1\r\nAccept: text/plain\r\n\r\n",
        b"GET //evil HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET /a%20b HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET /a%ZZb HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET /a<b>c HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: ex.com\r\nExpect: 100-continue\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: ex.com\r\nUpgrade: websocket\r\n\r\n",
        b"GET /search?q=hello+world&lang=en&sort=date HTTP/1.1\r\nHost: www.example.com\r\nAccept: text/html\r\n\r\n",
        b"GET /bad/<tag>/path?x=1&y=2&z=345678901234567890 HTTP/1.1\r\nHost: www.example.com\r\nAccept: */*\r\n\r\n",
        b"GET //double/slash/path/012345678901234567890123 HTTP/1.1\r\nHost: www.example.com\r\nAccept: */*\r\n\r\n",
        b"GET /ok_under~tilde/0123456789012345678901234567 HTTP/1.1\r\nHost: www.example.com\r\nAccept: */*\r\n\r\n",
    ];
    let cfgs = [
        SecureConfig::default(),
        SecureConfig::default().with_allow_browser_target(true),
        SecureConfig::default().with_max_headers(1),
        SecureConfig::default().with_max_target(5),
        SecureConfig::default().with_max_head(40),
    ];
    for &buf in cases {
        for cfg in &cfgs {
            check_req_sec(buf, cfg, true);
        }
    }
}

#[test]
fn forged_count_short_fast_no_panic() {
    let cfg = SecureConfig::default();
    macro_rules! check_forged {
        ($Ty:ident, $parse:path, $parse_sec:path, $cases:expr, $($N:literal),+) => {
            $(for &b in $cases {
                let (mut r, mut rs) = ($Ty::<$N>::default(), $Ty::<$N>::default());
                (r.count, rs.count) = (999, 999);
                let _ = ($parse(b, &mut r), $parse_sec(b, &mut rs, &cfg));
                assert!(r.count <= $N && rs.count <= $N);
            })+
        };
    }
    check_forged!(
        RequestN,
        span::parse_request,
        span::parse_request_secure,
        &[
            &b"GET / HTTP/1.1\r\n\r\n"[..],
            b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n",
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
            b"GET /a HTTP/1.1\r\nHost: a\r\nX-1: 1\r\nX-2: 2\r\nX-3: 3\r\n\r\n",
            b"GET /a HTTP/1.1\r\nHost: a\r\nX_Bad: 1\r\n\r\n",
        ],
        0,
        4,
        48
    );
    check_forged!(
        ResponseN,
        span::parse_response,
        span::parse_response_secure,
        &[
            &b"HTTP/1.1 200 OK\r\n\r\n"[..],
            b"HTTP/1.1 204 No Content\r\n\r\n",
            b"HTTP/1.1 304 Not Modified\r\nETag: \"1\"\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-A: 1\r\nX-B: 2\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nX_Bad: 1\r\n\r\n",
        ],
        0,
        4,
        48
    );
}

#[test]
fn cond_http_date_etag_and_cache_control() {
    let d1 = parse_http_date(b"Sun, 06 Nov 1994 08:49:37 GMT").unwrap();
    assert_eq!((parse_http_date(b"Sunday, 06-Nov-94 08:49:37 GMT").unwrap(), parse_http_date(b"Sun Nov  6 08:49:37 1994").unwrap(), d1.to_unix_secs()), (d1, d1, 784_111_777));
    let mut buf = [0u8; 29];
    assert_eq!((d1.format_into(&mut buf), format!("{d1}").as_str(), d1.format_into(&mut [0u8; 28])), (Some("Sun, 06 Nov 1994 08:49:37 GMT"), "Sun, 06 Nov 1994 08:49:37 GMT", None));
    assert_eq!(parse_http_date(b"Thu, 01 Jan 1970 00:00:00 GMT").unwrap().to_unix_secs(), 0);
    assert_eq!(parse_http_date(b"Tue, 29 Feb 2000 12:34:56 GMT").unwrap().format_into(&mut buf), Some("Tue, 29 Feb 2000 12:34:56 GMT"));
    let rfc850 = parse_http_date(b"Wednesday, 21-Oct-15 07:28:00 GMT").unwrap();
    assert_eq!((rfc850, rfc850.to_unix_secs()), (parse_http_date(b"Wed, 21 Oct 2015 07:28:00 GMT").unwrap(), 1_445_412_480));
    assert_eq!(HttpDate::parse(b"Mon Jan 15 23:59:59 2024").unwrap().day, 15);
    assert!(parse_http_date(b"Thu, 29 Feb 2024 00:00:00 GMT").is_ok());
    for bad in [
        &b""[..],
        b"Wed, 29 Feb 2023 00:00:00 GMT",
        b"Thu, 29 Feb 1900 00:00:00 GMT",
        b"Wed, 32 Oct 2015 07:28:00 GMT",
        b"Wed, 21 Oct 2015 24:00:00 GMT",
        b"Wed, 21 Oct 2015 07:60:00 GMT",
        b"Wed, 21 Foo 2015 07:28:00 GMT",
        b"Bad, 21 Oct 2015 07:28:00 GMT",
        b"Wed, 21 Oct 2015 07:28:00 UTC",
        b"Wed, 21 Oct 2015 07:28:00 GMT extra",
    ] {
        assert_eq!(parse_http_date(bad), Err(CondError::InvalidDate), "bad date {:?}", core::str::from_utf8(bad));
    }

    let (s1, w1, s2) = (parse_etag(b"\"abc\"").unwrap(), parse_etag(b"W/\"abc\"").unwrap(), EntityTag::parse(b"\"xyz\"").unwrap());
    assert!(!s1.weak && w1.weak && s1.tag == b"abc" && w1.tag == b"abc" && s1.strong_eq(&s1) && !s1.strong_eq(&w1) && !w1.strong_eq(&w1) && s1.weak_eq(&w1) && w1.weak_eq(&w1) && !s1.weak_eq(&s2));
    for bad in [&b""[..], b"w/\"abc\"", b"\"unclosed", b"\"a\"b\"", b"\"\x01\""] {
        assert_eq!(parse_etag(bad), Err(CondError::InvalidETag));
    }
    assert_eq!(parse_etag_list(b" , \"a\" , W/\"b\", \"c\" ").collect::<Result<Vec<_>, _>>().unwrap().len(), 3);
    for (hdr, cur, exp_m, exp_nm) in [(&b"*"[..], Some(&s1), true, false), (b"*", None, false, true), (b"W/\"abc\"", Some(&s1), false, false), (b"\"xyz\"", Some(&s1), false, true)] {
        assert_eq!((if_match(hdr, cur), if_none_match(hdr, cur)), (Ok(exp_m), Ok(exp_nm)));
    }
    assert_eq!((if_match(b"W/\"abc\", \"abc\"", Some(&s1)), if_match(b"\"abc\"", Some(&w1))), (Ok(true), Ok(false)));

    let cc = parse_cache_control(
        b"public, max-age=3600, s-maxage=\"7200\", no-cache=\"Set-Cookie, Authorization\", stale-while-revalidate=60, stale-if-error=300, max-stale, min-fresh=10, immutable, must-revalidate, proxy-revalidate, no-transform, must-understand, ext-flag, ext-val=\"a\\\"b\"",
    ).unwrap();
    assert!(
        cc.public()
            && cc.no_cache()
            && cc.immutable()
            && cc.must_revalidate()
            && cc.proxy_revalidate()
            && cc.no_transform()
            && cc.must_understand()
            && cc.has_max_stale()
            && !cc.private()
            && !cc.no_store()
            && !cc.only_if_cached()
    );
    assert_eq!((cc.max_age, cc.s_maxage, cc.max_stale, cc.min_fresh, cc.stale_while_revalidate, cc.stale_if_error), (Some(3600), Some(7200), None, Some(10), Some(60), Some(300)));

    let mut merged = CacheControl::default();
    merged.merge(parse_cache_control(b"private, max-age=60, max-stale=120").unwrap());
    merged.merge(parse_cache_control(b"no-store, only-if-cached, max-age=15").unwrap());
    assert!(merged.private() && merged.no_store() && merged.only_if_cached() && merged.has_max_stale());
    assert_eq!((merged.max_age, merged.max_stale), (Some(15), Some(120)));
    assert_eq!((parse_cache_control(b"max-age=999999999999999999999").unwrap().max_age, parse_cache_control(b"max-age, max-age=abc").unwrap().max_age), (Some(u32::MAX), None));
    for bad in [&b"max-age="[..], b"max-age=\"unclosed", b"=123", b"bad name=1", b"x=\"\x01\""] {
        assert_eq!(parse_cache_control(bad), Err(CondError::InvalidCacheControl), "bad cc {:?}", core::str::from_utf8(bad));
    }
}

#[test]
fn short_request_avx2_tiny_and_stale_slot_parity() {
    let cfg = SecureConfig::default();
    let cases: &[&[u8]] = &[
        b"GET / HTTP/1.0\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET /ok HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: ex.com\r\nCookie: k=v\r\n\r\n",
        b"GET /api/v1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: ex.com\r\nAuthorization: Bearer abc\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: ex.com\r\nConnection: keep-alive\r\n\r\n",
        b"GET /api/v1/items HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nCookie: a=1\r\n\r\n",
        b"GET /p HTTP/1.1\r\nHost: example.com\r\nAccept: text/html\r\nAuthorization: tok\r\n\r\n",
        b"GET /p HTTP/1.1\r\nHost: example.com\r\nX-Custom-Header: 1234567890123456789\r\n\r\n",
    ];
    let seed = b"GET / HTTP/1.1\r\nHost: s\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\n\r\n";
    for &buf in cases {
        assert!((16..=80).contains(&buf.len()), "expected 16..=80B, got {}", buf.len());
        let mut r_norm = SRequest::default();
        let n = span::parse_request(buf, &mut r_norm).unwrap();
        assert_eq!(n, buf.len());

        let mut r_reuse = SRequest::default();
        span::parse_request(seed, &mut r_reuse).unwrap();
        assert_eq!((r_reuse.count, span::parse_request(buf, &mut r_reuse).unwrap()), (5, n));
        assert_eq!(r_reuse.headers_slice(), r_norm.headers_slice());
        for h in &r_reuse.headers[r_reuse.count..5] {
            assert_eq!((h.name.off, h.name.len, h.value.off, h.value.len), (0, 0, 0, 0));
        }

        let mut r_sec = SRequest::default();
        span::parse_request(seed, &mut r_sec).unwrap();
        match (span::parse_request_secure(buf, &mut r_sec, &cfg), sv_req(buf, r_norm.headers_slice(), &cfg, Some(r_norm.path), r_norm.version, Some(r_norm.method))) {
            (Ok(SecureStatus::Complete(o)), Ok(em)) => {
                assert_eq!((o.consumed, o.header_count, o.host), (n, r_norm.count, em.host));
                assert_eq!(r_sec.headers_slice(), r_norm.headers_slice());
                for h in &r_sec.headers[r_sec.count..5] {
                    assert_eq!((h.name.off, h.name.len, h.value.off, h.value.len), (0, 0, 0, 0));
                }
            }
            (Err(ge), Err(ee)) => assert_eq!(ge, ee),
            (g, e) => panic!("secure mismatch for {:?}: got={g:?} exp={e:?}", core::str::from_utf8(buf)),
        }

        let (lh, ln) = lazy::parse_head(buf).unwrap();
        assert_eq!((ln, lh.method, lh.path, lh.version), (n, r_norm.method, r_norm.path, r_norm.version));
        for h in r_norm.headers_slice() {
            let upper: Vec<u8> = h.name.as_slice(buf).iter().map(u8::to_ascii_uppercase).collect();
            assert_eq!(lazy::get_header(buf, &lh, &upper).map(|s| s.as_slice(buf)), Some(h.value.as_slice(buf)));
        }
    }
    for target_len in [31usize, 32, 48, 49, 64, 65, 80, 81] {
        let mut msg = b"GET / HTTP/1.1\r\nHost: ".to_vec();
        msg.resize(target_len - 4, b'a');
        msg.extend_from_slice(b"\r\n\r\n");
        assert_eq!(span::parse_request(&msg, &mut SRequest::default()), Ok(target_len));
        assert!(matches!(span::parse_request_secure(&msg, &mut SRequest::default(), &cfg), Ok(SecureStatus::Complete(o)) if o.consumed == target_len));
        msg[target_len - 2] = b'\n';
        msg.pop();
        assert_eq!(span::parse_request_secure(&msg, &mut SRequest::default(), &cfg), Err(SE::BareLineEnding));
    }
    for target_len in [19usize, 31, 32, 64, 76, 77] {
        let mut msg = b"HTTP/1.1 200 OK\r\n".to_vec();
        if target_len > 19 {
            msg.extend_from_slice(b"X: ");
            msg.resize(target_len - 4, b'z');
            msg.extend_from_slice(b"\r\n");
        }
        msg.extend_from_slice(b"\r\n");
        assert_eq!(span::parse_response(&msg, &mut SResponse::default()), Ok(target_len));
        assert!(matches!(span::parse_response_secure(&msg, &mut SResponse::default(), &cfg), Ok(SecureResponseStatus::Complete(o)) if o.consumed == target_len));
        msg[target_len - 2] = b'\n';
        msg.pop();
        assert_eq!(span::parse_response_secure(&msg, &mut SResponse::default(), &cfg), Err(SE::BareLineEnding));
    }
    let mut big = Vec::from(&b"GET /big HTTP/1.1\r\n"[..]);
    for i in 0..16 {
        big.extend_from_slice(format!("H-NearMiss-{i:02}t: val-{i:02}\r\n").as_bytes());
    }
    big.extend_from_slice(b"A: one\r\nTE: trailers\r\nHost: target.example\r\nX-Tail: ok\r\n\r\n");
    let (lh, _) = lazy::parse_head(&big).unwrap();
    for (k, exp) in [(&b"a"[..], Some(&b"one"[..])), (b"te", Some(b"trailers")), (b"HOST", Some(b"target.example")), (b"x-tail", Some(b"ok")), (b"H-NearMiss-15t", Some(b"val-15")), (b"H-NearMiss-99t", None)] {
        assert_eq!(lazy::get_header(&big, &lh, k).map(|s| s.as_slice(&big)), exp);
    }
}

#[test]
fn cond_simd_swar_lut_edge_cases() {
    let valid_alphabet = [b'!', b'#', b'a', b'~', 0x80u8, 0xffu8];
    for len in 0..=64usize {
        let mut raw = Vec::with_capacity(len + 2);
        raw.push(b'"');
        raw.extend((0..len).map(|i| valid_alphabet[i % valid_alphabet.len()]));
        raw.push(b'"');
        let et = parse_etag(&raw).unwrap();
        assert!(!et.weak && et.tag == &raw[1..1 + len]);
        let mut weak = [b" \tW/".as_slice(), &raw, b"\t "].concat();
        let wet = parse_etag(&weak).unwrap();
        assert!(wet.weak && wet.tag == et.tag);
        weak.clear();
    }
    for &bad in &[0x00u8, 0x1f, 0x20, 0x22, 0x7f] {
        for &pos in &[0usize, 3, 7, 8, 15, 16, 23, 31, 32, 47] {
            let mut raw = vec![b'a'; pos + 4];
            raw[0] = b'"';
            *raw.last_mut().unwrap() = b'"';
            raw[pos + 1] = bad;
            assert_eq!(parse_etag(&raw), Err(CondError::InvalidETag), "bad={bad:#x} pos={pos}");
        }
    }
    assert_eq!((parse_etag_list(b"").count(), parse_etag_list(b" , , \t , ").count()), (0, 0));
    assert!(parse_etag_list(b"\"a\" \"b\"").collect::<Result<Vec<_>, _>>().is_err() && parse_etag_list(b"\"a\" junk").collect::<Result<Vec<_>, _>>().is_err());

    let mut dbuf = [0u8; 29];
    for (m_idx, m_name) in ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().enumerate() {
        let parsed = parse_http_date(format!("Mon, 15 {m_name} 2024 12:34:56 GMT").as_bytes()).unwrap();
        assert_eq!(parsed.month, (m_idx + 1) as u8);
        assert_eq!(parse_http_date(parsed.format_into(&mut dbuf).unwrap().as_bytes()).unwrap(), parsed);
    }
    let leap_sec = parse_http_date(b"Thu, 31 Dec 1998 23:59:60 GMT").unwrap();
    assert_eq!((leap_sec.hour, leap_sec.minute, leap_sec.second, leap_sec.format_into(&mut dbuf)), (23, 59, 60, Some("Thu, 31 Dec 1998 23:59:60 GMT")));
    let y0 = HttpDate { year: 0, month: 1, day: 1, hour: 0, minute: 0, second: 0 };
    let y9999 = HttpDate { year: 9999, month: 12, day: 31, hour: 23, minute: 59, second: 59 };
    assert_eq!(y0.format_into(&mut dbuf), Some("Sat, 01 Jan 0000 00:00:00 GMT"));
    assert_eq!(y9999.format_into(&mut dbuf), Some("Fri, 31 Dec 9999 23:59:59 GMT"));
    assert_eq!(parse_http_date(b"Fri, 31 Dec 9999 23:59:59 GMT").unwrap(), y9999);
    for m in [0u8, 13] {
        assert_eq!(HttpDate { year: 2024, month: m, day: 1, hour: 0, minute: 0, second: 0 }.format_into(&mut dbuf), None);
    }

    let cc_mix = parse_cache_control(
        b"PUBLIC, PRIVATE, NO-CACHE, NO-STORE, NO-TRANSFORM, MUST-REVALIDATE, PROXY-REVALIDATE, IMMUTABLE, ONLY-IF-CACHED, MUST-UNDERSTAND, MAX-AGE=999999999, S-MAXAGE=1000000000, MAX-STALE=4294967295, MIN-FRESH=4294967296, STALE-WHILE-REVALIDATE=0000000042, STALE-IF-ERROR=0",
    ).unwrap();
    assert!(
        cc_mix.public()
            && cc_mix.private()
            && cc_mix.no_cache()
            && cc_mix.no_store()
            && cc_mix.no_transform()
            && cc_mix.must_revalidate()
            && cc_mix.proxy_revalidate()
            && cc_mix.immutable()
            && cc_mix.only_if_cached()
            && cc_mix.must_understand()
            && cc_mix.has_max_stale()
    );
    assert_eq!(
        (cc_mix.max_age, cc_mix.s_maxage, cc_mix.max_stale, cc_mix.min_fresh, cc_mix.stale_while_revalidate, cc_mix.stale_if_error),
        (Some(999_999_999), Some(1_000_000_000), Some(u32::MAX), Some(u32::MAX), Some(42), Some(0))
    );
    assert!(parse_cache_control(b"ext=\"ok\\t\\\\\\\"\\x80\"").is_ok());
    assert_eq!((parse_cache_control(b"ext=\"bad\\\x01\""), parse_cache_control(b"ext=\"dangling\\")), (Err(CondError::InvalidCacheControl), Err(CondError::InvalidCacheControl)));
}

#[test]
fn rfc_and_formatter_edge_cases() {
    use marbhttp_header::span::{
        parse_response_secure, parse_response_secure_default, parse_response_secure_resume, parse_response_secure_with_headers, parse_response_secure_with_uninit_headers, Header, ParseError, ResponseHead, SecureError,
    };
    let (lenient_cfg, def_cfg) = (SecureConfig::new().with_allow_multiple_spaces_in_response_status_delimiters(true), SecureConfig::new());
    for code in ["000", "001", "099", "600", "601", "999"] {
        for raw in [format!("HTTP/1.1 {code} Bad\r\nX-A: 1\r\n\r\n"), format!("HTTP/1.1 {code} Bad\r\nX-Padding-Header: {}\r\n\r\n", "a".repeat(80))] {
            let raw = raw.as_bytes();
            let (mut resp, mut head, mut hdrs) = (ResponseN::<16>::default(), ResponseHead::default(), [Header::default(); 16]);
            let mut uhdrs = [const { core::mem::MaybeUninit::uninit() }; 16];
            let err = Err(SecureError::Parse(ParseError::Invalid));
            assert_eq!(parse_response_secure_default(raw, &mut resp), err, "default code={code}");
            assert_eq!(parse_response_secure(raw, &mut resp, &lenient_cfg), err, "lenient code={code}");
            assert_eq!(parse_response_secure_with_headers(raw, &mut head, &mut hdrs, &def_cfg), err);
            assert_eq!(parse_response_secure_with_uninit_headers(raw, &mut head, &mut uhdrs, &def_cfg), Err(SecureError::Parse(ParseError::Invalid)));
            let (mut cur, mut res_err) = (ParseCursor::new(), None);
            for i in 1..=raw.len() {
                match parse_response_secure_resume(&raw[..i], &mut resp, &mut cur, &def_cfg) {
                    Ok(SecureResponseStatus::Partial) => {}
                    other => {
                        res_err = Some(other);
                        break;
                    }
                }
            }
            assert_eq!(res_err, Some(err), "resume code={code}");
        }
    }
    for code in ["100", "101", "200", "204", "304", "400", "500", "599"] {
        for raw in [format!("HTTP/1.1 {code} OK\r\nX-A: 1\r\n\r\n"), format!("HTTP/1.1 {code} OK\r\nX-Padding-Header: {}\r\n\r\n", "a".repeat(80))] {
            assert!(matches!(parse_response_secure_default(raw.as_bytes(), &mut ResponseN::<16>::default()), Ok(SecureResponseStatus::Complete(_))), "valid code={code}");
        }
    }

    let mut dbuf = [0u8; 29];
    for (year, month, day, hour, minute, second) in [
        (10_000, 1, 1, 0, 0, 0),
        (u16::MAX, 1, 1, 0, 0, 0),
        (2024, 0, 1, 0, 0, 0),
        (2024, 13, 1, 0, 0, 0),
        (2024, 1, 0, 0, 0, 0),
        (2024, 1, 32, 0, 0, 0),
        (2023, 2, 29, 0, 0, 0),
        (1900, 2, 29, 0, 0, 0),
        (2024, 2, 30, 0, 0, 0),
        (2024, 4, 31, 0, 0, 0),
        (2024, 1, 1, 24, 0, 0),
        (2024, 1, 1, 0, 60, 0),
        (2024, 1, 1, 0, 0, 61),
        (2024, 1, 1, 255, 255, 255),
    ] {
        let d = HttpDate { year, month, day, hour, minute, second };
        assert!(d.format_into(&mut dbuf).is_none() && write!(&mut String::new(), "{d}").is_err(), "should reject {d:?}");
    }
    assert_eq!(HttpDate { year: 2024, month: 2, day: 29, hour: 23, minute: 59, second: 60 }.format_into(&mut dbuf), Some("Thu, 29 Feb 2024 23:59:60 GMT"));

    let mut rbuf = [0u8; 64];
    for cr in [
        ContentRange::Bytes { start: 10, end: 5, complete_len: None },
        ContentRange::Bytes { start: 10, end: 5, complete_len: Some(100) },
        ContentRange::Bytes { start: 0, end: 100, complete_len: Some(100) },
        ContentRange::Bytes { start: 0, end: 101, complete_len: Some(100) },
        ContentRange::Bytes { start: 0, end: 0, complete_len: Some(0) },
    ] {
        assert!(cr.format_into(&mut rbuf).is_none() && write!(&mut String::new(), "{cr}").is_err(), "should reject {cr:?}");
    }
    assert_eq!(format_content_range(ResolvedByteRange { start: 5, end: 4 }, Some(10), &mut rbuf), None);
    assert_eq!(format_content_range(ResolvedByteRange { start: 0, end: 10 }, Some(10), &mut rbuf), None);
    assert_eq!(ContentRange::Bytes { start: 0, end: 0, complete_len: Some(1) }.format_into(&mut rbuf), Some("bytes 0-0/1"));
    assert_eq!(ContentRange::Bytes { start: 0, end: 0, complete_len: None }.format_into(&mut rbuf), Some("bytes 0-0/*"));
    assert_eq!(ContentRange::Unsatisfied { complete_len: 0 }.format_into(&mut rbuf), Some("bytes */0"));

    for (raw, exp_ms, exp_nc) in
        [(&b"max-stale=60, max-stale"[..], None, false), (b"max-stale=60, no-cache, MAX-STALE", None, true), (b"max-stale, max-stale=60", Some(60), false), (b"max-stale=60, max-stale=bogus", Some(60), false)]
    {
        let cc = parse_cache_control(raw).unwrap();
        assert_eq!((cc.has_max_stale(), cc.max_stale, cc.no_cache()), (true, exp_ms, exp_nc));
    }
    for (a, b, exp_ms, exp_nc) in [(&b"max-stale=60"[..], &b"max-stale"[..], None, false), (b"max-stale=60", b"no-cache", Some(60), true), (b"max-stale", b"max-stale=30", Some(30), false)] {
        let mut m = parse_cache_control(a).unwrap();
        m.merge(parse_cache_control(b).unwrap());
        assert_eq!((m.has_max_stale(), m.max_stale, m.no_cache()), (true, exp_ms, exp_nc));
    }
}

#[test]
fn short_fast_hyphenated_and_long_names_parity() {
    let cfg = SecureConfig::default();
    for &raw in &[
        &b"GET / HTTP/1.1\r\nHost: a\r\nX-Id: 1\r\n\r\n"[..],
        b"GET / HTTP/1.1\r\nHost: ex.com\r\nContent-Length: 0\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: ex.com\r\nUser-Agent: curl/8\r\nX-Request-Id: ab\r\n\r\n",
        b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX-Very-Long-Hyphenated-Header-Name: ok\r\n\r\n",
    ] {
        assert!(raw.len() <= 80);
        let (mut sreq, mut hs) = (RequestN::<16>::default(), [EMPTY_HEADER; 16]);
        assert_eq!(span::parse_request(raw, &mut sreq).unwrap(), raw.len());
        let mut r = Request::new(&mut hs);
        assert_eq!(r.parse(raw), Ok(Status::Complete(raw.len())));
        assert_hdrs_eq(raw, r.headers, sreq.headers_slice());
        check_req_sec(raw, &cfg, false);
    }
    assert_eq!(span::parse_request_secure(b"GET / HTTP/1.1\r\nHost: a\r\nUser-Agent: x\r\n\r\n", &mut RequestN::<16>::default(), &mk_cfg(|c| c.max_name = 6)), Err(SE::TooLarge));
    for bad in [&b"GET / HTTP/1.1\r\nHost: a\r\nX-Bad Name: 1\r\n\r\n"[..], b"GET / HTTP/1.1\r\nHost: a\r\nX-Bad(1): 1\r\n\r\n", b"HTTP/1.1 200 OK\r\nX-Bad/1: 1\r\n\r\n"] {
        if bad.starts_with(b"HTTP/") {
            let mut hs = [EMPTY_HEADER; 16];
            assert!(span::parse_response(bad, &mut ResponseN::<16>::default()).is_err() && Response::new(&mut hs).parse(bad).is_err());
        } else {
            assert!(span::parse_request(bad, &mut RequestN::<16>::default()).is_err());
        }
    }
    for &raw in &[
        &b"HTTP/1.1 200 OK\r\n\r\n"[..],
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 12\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nX-Request-Id: 42\r\nConnection: close\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nCache-Control: no-cache\r\nX-A-B-C: 1\r\n\r\n",
    ] {
        assert!(raw.len() <= 76);
        let (mut sresp, mut hs) = (ResponseN::<16>::default(), [EMPTY_HEADER; 16]);
        assert_eq!(span::parse_response(raw, &mut sresp).unwrap(), raw.len());
        let mut rr = Response::new(&mut hs);
        assert_eq!((rr.parse(raw), rr.code), (Ok(Status::Complete(raw.len())), Some(sresp.code)));
        assert_hdrs_eq(raw, rr.headers, sresp.headers_slice());

        let (mut span_hs, mut sh) = ([span::Header::default(); 16], span::ResponseHead::default());
        assert_eq!((span::parse_response_with_headers(raw, &mut sh, &mut span_hs).unwrap(), sh.count, sh.code), (raw.len(), sresp.headers_slice().len(), sresp.code));

        let SecureResponseStatus::Complete(out) = span::parse_response_secure(raw, &mut ResponseN::<16>::default(), &cfg).unwrap() else { panic!("expected complete secure resp") };
        let ref_meta = sv_resp(raw, sresp.headers_slice(), &cfg, sresp.version, Some(sresp.code)).unwrap();
        assert_eq!((out.consumed, out.content_length, out.connection), (raw.len(), ref_meta.content_length, ref_meta.connection));
    }
}

#[test]
fn secure_host_sse2_parity() {
    let (cfg, pad) = (SecureConfig::default(), "x".repeat(80));
    let hosts: &[&[u8]] = &[
        b"",
        b"a",
        b"localhost",
        b"example.com",
        b"Example-01.Sub-Domain.COM",
        b"example.com.",
        b".example.com",
        b"example..com",
        b"a.b.123",
        b"127.0.0.1",
        b"127.0.0.1:8080",
        b"example.com:443",
        b"example.com:65535",
        b"example.com:65536",
        b"example.com:",
        b"[::1]",
        b"[::1]:443",
        b"[::1]:",
        b"[2001:db8::1]:8443",
        b"[bad",
        b"a_b.com",
        b"a%20b.com",
        b"a b.com",
        b"a@b.com",
        b"a/b.com",
        b"a:b:c",
        b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com",
        b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com.",
    ];
    for &h in hosts {
        let raw = [b"GET /p HTTP/1.1\r\nHost: ".as_slice(), h, b"\r\nX-Pad: ", pad.as_bytes(), b"\r\n\r\n"].concat();
        check_req_sec(&raw, &cfg, false);
    }
    for &raw in &[
        &b"GET /p HTTP/1.1\r\nHost: bad host\r\nContent-Length: 1\r\nContent-Length: 2\r\nX-Pad: 012345678901234567890123456789\r\n\r\n"[..],
        b"POST /p HTTP/1.1\r\nHost: ex.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nX-Pad: 012345678901234567890123456789\r\n\r\n",
        b"GET /p HTTP/1.1\r\nHost: ex.com\r\nHost: ex.com\r\nX-Pad: 0123456789012345678901234567890123456789\r\n\r\n",
        b"POST /p HTTP/1.1\r\nHost: ex.com\r\nExpect: 100-continue\r\nConnection: keep-alive\r\nX-Pad: 012345678901234567890123456789\r\n\r\n",
    ] {
        check_req_sec(raw, &cfg, false);
    }
}

#[test]
fn resumable_fresh_and_chunked_parity() {
    let cfg = SecureConfig::default();
    for &raw in &[
        &b"GET / HTTP/1.1\r\nHost: a\r\nX-Id: 1\r\n\r\n"[..],
        b"GET /api/v1/items?a=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent:   marb/1.0  \r\nAccept: */*\r\nX-Trace-Id: abcdef0123456789\r\nConnection: keep-alive\r\n\r\n",
    ] {
        let mut base = RequestN::<16>::default();
        assert_eq!(span::parse_request(raw, &mut base).unwrap(), raw.len());

        let (mut cur, mut out) = (ParseCursor::new(), RequestN::<16>::default());
        assert_eq!((span::parse_request_resume(raw, &mut out, &mut cur).unwrap(), out.headers_slice()), (raw.len(), base.headers_slice()));
        let (mut cur_h, mut head, mut hs) = (ParseCursor::new(), span::RequestHead::default(), [span::Header::default(); 16]);
        assert_eq!((span::parse_request_resume_with_headers(raw, &mut head, &mut hs, &mut cur_h).unwrap(), &hs[..head.count]), (raw.len(), base.headers_slice()));
        assert!(matches!(span::parse_request_secure_resume(raw, &mut RequestN::<16>::default(), &mut ParseCursor::new(), &cfg).unwrap(), SecureStatus::Complete(o) if o.consumed == raw.len()));

        let (mut ci, mut oi, mut csi, mut osi) = (ParseCursor::new(), RequestN::<16>::default(), ParseCursor::new(), RequestN::<16>::default());
        for end in 1..raw.len() {
            assert_eq!(span::parse_request_resume(&raw[..end], &mut oi, &mut ci), Err(span::Error::Incomplete));
            assert!(matches!(span::parse_request_secure_resume(&raw[..end], &mut osi, &mut csi, &cfg).unwrap(), SecureStatus::Partial));
        }
        assert_eq!((span::parse_request_resume(raw, &mut oi, &mut ci).unwrap(), oi.headers_slice()), (raw.len(), base.headers_slice()));
        assert!(matches!(span::parse_request_secure_resume(raw, &mut osi, &mut csi, &cfg).unwrap(), SecureStatus::Complete(o) if o.consumed == raw.len()));

        let hdr_raw = &raw[raw.iter().position(|&b| b == b'\n').unwrap() + 1..];
        let (mut hbuf, mut hbuf2, mut hcur2) = ([span::Header::default(); 16], [span::Header::default(); 16], ParseCursor::new());
        assert_eq!(span::parse_headers_resume(hdr_raw, &mut hbuf, &mut ParseCursor::new()).unwrap(), (hdr_raw.len(), base.headers_slice().len()));
        for end in 1..hdr_raw.len() {
            assert_eq!(span::parse_headers_resume(&hdr_raw[..end], &mut hbuf2, &mut hcur2), Err(span::Error::Incomplete));
        }
        assert_eq!(span::parse_headers_resume(hdr_raw, &mut hbuf2, &mut hcur2).unwrap(), (hdr_raw.len(), base.headers_slice().len()));
        assert_eq!(&hbuf2[..base.headers_slice().len()], &hbuf[..base.headers_slice().len()]);
    }
    for &raw in &[&b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"[..], b"HTTP/1.1 200 OK\r\nContent-Type:  application/json \r\nContent-Length: 123\r\nX-Request-Id: 0123456789abcdef\r\n\r\n"] {
        let mut base = ResponseN::<16>::default();
        assert_eq!(span::parse_response(raw, &mut base).unwrap(), raw.len());
        let (mut cur, mut out) = (ParseCursor::new(), ResponseN::<16>::default());
        assert_eq!((span::parse_response_resume(raw, &mut out, &mut cur).unwrap(), out.headers_slice()), (raw.len(), base.headers_slice()));
        assert!(matches!(span::parse_response_secure_resume(raw, &mut ResponseN::<16>::default(), &mut ParseCursor::new(), &cfg).unwrap(), SecureResponseStatus::Complete(o) if o.consumed == raw.len()));
        let (mut ci, mut oi) = (ParseCursor::new(), ResponseN::<16>::default());
        for end in 1..raw.len() {
            assert_eq!(span::parse_response_resume(&raw[..end], &mut oi, &mut ci), Err(span::Error::Incomplete));
        }
        assert_eq!((span::parse_response_resume(raw, &mut oi, &mut ci).unwrap(), oi.headers_slice()), (raw.len(), base.headers_slice()));
    }
}

#[test]
fn range_parser_swar_and_slow_path_parity() {
    let mut out = [ByteRangeSpec::Suffix(0); 8];
    for (raw, exp) in [
        (&b"bytes=0-0,1-9,10-99,100-999,1000-9999"[..], &[ByteRangeSpec::FromTo(0, 0), ByteRangeSpec::FromTo(1, 9), ByteRangeSpec::FromTo(10, 99), ByteRangeSpec::FromTo(100, 999), ByteRangeSpec::FromTo(1000, 9999)][..]),
        (b"bytes=10000-12345678, 0-18446744073709551615, 999999999-, -500", &[ByteRangeSpec::FromTo(10_000, 12_345_678), ByteRangeSpec::FromTo(0, u64::MAX), ByteRangeSpec::From(999_999_999), ByteRangeSpec::Suffix(500)]),
        (b"  \tBYTES= 0-1 , \t 2-3\t , -10 , -0 \t ", &[ByteRangeSpec::FromTo(0, 1), ByteRangeSpec::FromTo(2, 3), ByteRangeSpec::Suffix(10), ByteRangeSpec::Suffix(0)]),
    ] {
        let n = parse_byte_ranges_into(raw, &mut out).unwrap();
        assert_eq!(&out[..n], exp);
    }
    for bad in [
        &b"bytes=18446744073709551616-"[..],
        b"bytes=0-18446744073709551616",
        b"bytes=-18446744073709551616",
        b"bytes=10-5",
        b"bytes=-",
        b"bytes=",
        b"bytes=0-1,",
        b"bytes=,0-1",
        b"bytes=0-1,,2-3",
        b"bytes=0 -1",
        b"bytes=0- 1",
        b"items=0-1",
    ] {
        assert!(parse_byte_ranges_into(bad, &mut out).is_err(), "should reject {:?}", core::str::from_utf8(bad));
    }
    assert_eq!(parse_byte_ranges_into(b"bytes=0-1,2-3,4-5", &mut [ByteRangeSpec::Suffix(0); 2]), Err(RangeError::TooManyRanges));
}

#[test]
fn simd_tier_parity() {
    let strict = SecureConfig::default();
    for &b in &[
        &b"GET / HTTP/1.1\r\n\r\n"[..],
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET /api/v1/items?limit=20&offset=40 HTTP/1.1\r\nHost: api.example.com\r\nAccept: */*\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\n\r\n",
        b"POST /up HTTP/1.1\r\nHost: ex.com\r\nX_Under: 1\r\nContent-Length: 4\r\n\r\nbody",
        b"GET / HTTP/1.1\r\nHost: \t spaced \t \r\nX-LF: val\n\r\n",
        b"GET / HTTP/1.1\r\nBad Name: 1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX: \x01\r\n\r\n",
    ] {
        let (mut s_req, mut c_hdrs, mut r_res) = (RequestN::<16>::default(), [EMPTY_HEADER; 16], RequestN::<16>::default());
        let (r_span, mut c_req) = (span::parse_request(b, &mut s_req), Request::new(&mut c_hdrs));
        let (r_compat, r_resume) = (c_req.parse(b), span::parse_request_resume(b, &mut r_res, &mut ParseCursor::new()));
        assert_eq!(r_span.is_ok(), matches!(r_compat, Ok(Status::Complete(_))));
        assert_eq!((r_resume, r_res.method, r_res.path, r_res.version, r_res.headers_slice()), (r_span, s_req.method, s_req.path, s_req.version, s_req.headers_slice()));
        if let Ok(n) = r_span {
            assert_eq!(r_compat, Ok(Status::Complete(n)));
            assert_hdrs_eq(b, c_req.headers, s_req.headers_slice());
            let (mut inc, mut cur) = (RequestN::<16>::default(), ParseCursor::new());
            for end in 1..n {
                assert_eq!(span::parse_request_resume(&b[..end], &mut inc, &mut cur), Err(span::Error::Incomplete));
            }
            assert_eq!((span::parse_request_resume(b, &mut inc, &mut cur), inc.headers_slice()), (Ok(n), s_req.headers_slice()));
            let mut sec_req = RequestN::<16>::default();
            let (got_sec, exp_sec) = (span::parse_request_secure(b, &mut sec_req, &strict), sv_req(b, s_req.headers_slice(), &strict, Some(s_req.path), s_req.version, Some(s_req.method)));
            assert_eq!(got_sec.is_ok(), exp_sec.is_ok());
            if let (Ok(SecureStatus::Complete(o)), Ok(em)) = (got_sec, exp_sec) {
                assert_eq!((o.consumed, o.header_count, o.host, sec_req.headers_slice()), (n, s_req.count, em.host, s_req.headers_slice()));
            }
            let (lh, ln) = lazy::parse_head(b).unwrap();
            assert_eq!(ln, n);
            for h in s_req.headers_slice() {
                assert_eq!(lazy::get_header_checked(b, &lh, h.name.as_slice(b)).unwrap().map(|s| s.as_slice(b)), Some(h.value.as_slice(b)));
            }
            let hdr_off = b.iter().position(|&c| c == b'\n').unwrap() + 1;
            let mut h_only = [EMPTY_HEADER; 16];
            let Status::Complete((hn, parsed)) = parse_headers(&b[hdr_off..], &mut h_only).unwrap() else { panic!("incomplete headers") };
            assert_eq!((hdr_off + hn, parsed.len()), (n, s_req.count));
        } else {
            assert!(span::diagnostic::diagnose_request(b).is_some());
        }
    }
    for &b in &[
        &b"HTTP/1.1 200 OK\r\n\r\n"[..],
        b"HTTP/1.1 204 No Content\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\n\r\n",
        b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nX-Long: 0123456789abcdef0123456789abcdef0123456789abcdef\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nX-OWS:  \t trimmed \t \r\nX-LF: ok\n\r\n",
        b"HTTP/1.1 200 OK\r\nBad Name: 1\r\n\r\n",
    ] {
        let (mut s_resp, mut c_hdrs, mut r_res) = (ResponseN::<16>::default(), [EMPTY_HEADER; 16], ResponseN::<16>::default());
        let (r_span, mut c_resp) = (span::parse_response(b, &mut s_resp), Response::new(&mut c_hdrs));
        let (r_compat, r_resume) = (c_resp.parse(b), span::parse_response_resume(b, &mut r_res, &mut ParseCursor::new()));
        assert_eq!(r_span.is_ok(), matches!(r_compat, Ok(Status::Complete(_))));
        assert_eq!((r_resume, r_res.version, r_res.code, r_res.reason, r_res.headers_slice()), (r_span, s_resp.version, s_resp.code, s_resp.reason, s_resp.headers_slice()));
        if let Ok(n) = r_span {
            assert_eq!(r_compat, Ok(Status::Complete(n)));
            assert_hdrs_eq(b, c_resp.headers, s_resp.headers_slice());
            let (mut inc, mut cur) = (ResponseN::<16>::default(), ParseCursor::new());
            for end in 1..n {
                assert_eq!(span::parse_response_resume(&b[..end], &mut inc, &mut cur), Err(span::Error::Incomplete));
            }
            assert_eq!((span::parse_response_resume(b, &mut inc, &mut cur), inc.headers_slice()), (Ok(n), s_resp.headers_slice()));
            let mut sec_resp = ResponseN::<16>::default();
            let (got_sec, exp_sec) = (span::parse_response_secure(b, &mut sec_resp, &strict), sv_resp(b, s_resp.headers_slice(), &strict, s_resp.version, Some(s_resp.code)));
            assert_eq!(got_sec.is_ok(), exp_sec.is_ok());
            if let (Ok(SecureResponseStatus::Complete(o)), Ok(_)) = (got_sec, exp_sec) {
                assert_eq!((o.consumed, o.header_count, sec_resp.headers_slice()), (n, s_resp.count, s_resp.headers_slice()));
            }
        } else {
            assert!(span::diagnostic::diagnose_response(b).is_some());
        }
    }
}

#[test]
fn cond_http_date_non_digit_bytes_no_overflow() {
    const NON_DIGITS: [u8; 8] = [0x00, 0x20, 0x2F, 0x3A, 0x4A, 0x7F, 0x80, 0xFF];
    let imf_base = *b"Sun, 06 Nov 1994 08:49:37 GMT";
    for pos in [5, 6, 12, 13, 14, 15, 17, 18, 20, 21, 23, 24] {
        for &byte in &NON_DIGITS {
            let mut buf = imf_base;
            buf[pos] = byte;
            assert_eq!(parse_http_date(&buf), Err(CondError::InvalidDate), "imf pos={pos} byte=0x{byte:02x}");
        }
    }
    let rfc850_base = *b"Sunday, 06-Nov-94 08:49:37 GMT";
    for pos in [8, 9, 15, 16, 18, 19, 21, 22, 24, 25] {
        for &byte in &NON_DIGITS {
            let mut buf = rfc850_base;
            buf[pos] = byte;
            assert_eq!(parse_http_date(&buf), Err(CondError::InvalidDate), "rfc850 pos={pos} byte=0x{byte:02x}");
        }
    }
    let asctime_base = *b"Sun Nov 16 08:49:37 1994";
    for pos in [8, 9, 11, 12, 14, 15, 17, 18, 20, 21, 22, 23] {
        for &byte in &NON_DIGITS {
            if pos == 8 && byte == b' ' {
                continue;
            }
            let mut buf = asctime_base;
            buf[pos] = byte;
            assert_eq!(parse_http_date(&buf), Err(CondError::InvalidDate), "asctime pos={pos} byte=0x{byte:02x}");
        }
    }
    for &byte in &NON_DIGITS {
        let mut cc_short = *b"max-age=\"00\"";
        cc_short[9] = byte;
        match parse_cache_control(&cc_short) {
            Ok(cc) => assert_eq!(cc.max_age, None),
            Err(e) => assert_eq!(e, CondError::InvalidCacheControl),
        }
        let mut cc_long = *b"max-age=\"0000000000\"";
        cc_long[9] = byte;
        match parse_cache_control(&cc_long) {
            Ok(cc) => assert_eq!(cc.max_age, None),
            Err(e) => assert_eq!(e, CondError::InvalidCacheControl),
        }
    }
}
