use marbhttp_header::lazy;
use marbhttp_header::range::{
    coalesce_byte_ranges, format_content_range, format_unsatisfied_content_range, parse_byte_ranges_into, parse_content_range, parse_if_range, ByteRangeSpec, ContentRange, IfRange, RangeError, ResolvedByteRange,
};
use marbhttp_header::span::{self, get_headers_in, ParseCursor, Request as SRequest, Response as SResponse};
use marbhttp_header::{parse_headers, Request, Response, Status, EMPTY_HEADER};
use marbhttp_header_secure::{validate_preparsed_request_headers as sv_req, validate_preparsed_response_headers as sv_resp, SecureConfig, SecureError as SE, SecureMetadata, SecureResponseStatus, SecureStatus};

fn build_padded_req(val_len: usize, extra_hdr: &str) -> Vec<u8> {
    let mut b = Vec::with_capacity(64 + val_len + extra_hdr.len());
    b.extend_from_slice(b"GET /p HTTP/1.1\r\nHost: ex.com\r\nX-Pad: ");
    b.resize(b.len() + val_len, b'a');
    b.extend_from_slice(b"\r\n");
    b.extend_from_slice(extra_hdr.as_bytes());
    b.extend_from_slice(b"\r\n");
    b
}

#[test]
fn simd_length_sweep_and_byte_pairs() {
    // Length sweep across 0..=160 and 4095..=4160 (page + 32B/64B/128B SIMD boundaries).
    for len in (0..=160).chain(4095..=4160) {
        let req_buf = build_padded_req(len, "X-Target: found\r\n");
        let mut sreq = SRequest::default();
        assert_eq!(span::parse_request(&req_buf, &mut sreq).unwrap(), req_buf.len());
        assert_eq!(sreq.headers_slice().len(), 3);
        assert_eq!(sreq.get_header(&req_buf, b"X-Target"), Some(&b"found"[..]));

        let mut hs = [EMPTY_HEADER; 8];
        let mut r = Request::new(&mut hs);
        assert_eq!(r.parse(&req_buf), Ok(Status::Complete(req_buf.len())));
        assert_eq!(r.headers.len(), 3);
        assert_eq!(r.headers[1].value.len(), len);
        assert_eq!(r.headers[2].value, b"found");

        let (lh, hlen) = lazy::parse_head(&req_buf).unwrap();
        assert_eq!(hlen, req_buf.len());
        assert_eq!(lazy::get_header(&req_buf, &lh, b"x-target").map(|s| s.as_slice(&req_buf)), Some(&b"found"[..]));
        assert_eq!(lazy::get_header_checked(&req_buf, &lh, b"X-TARGET").unwrap().map(|s| s.as_slice(&req_buf)), Some(&b"found"[..]));
        assert!(!lazy::has_folded_line(&req_buf, &lh));

        // Standalone parse_headers on header block
        let hdr_block = &req_buf[17..];
        let mut hs2 = [EMPTY_HEADER; 8];
        let Status::Complete((n, parsed)) = parse_headers(hdr_block, &mut hs2).unwrap() else {
            panic!("incomplete headers");
        };
        assert_eq!((n, parsed.len()), (hdr_block.len(), 3));

        // Response sweep for select lengths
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
            assert_eq!(rr.headers[0].value.len(), len);
            assert_eq!(rr.headers[1].value, b"ok");
        }
    }

    // All 256 single-byte values in header value at multiple offsets (0, 15, 31, 32, 63, 64).
    for offset in [0usize, 15, 31, 32, 63, 64] {
        for b in 0u8..=255 {
            let mut msg = b"GET / HTTP/1.1\r\nX: ".to_vec();
            msg.resize(msg.len() + offset, b'a');
            msg.push(b);
            msg.extend_from_slice(b"z\r\n\r\n");
            let mut sreq = SRequest::default();
            let got = span::parse_request(&msg, &mut sreq);
            let valid = b == b'\t' || (b >= 0x20 && b != 0x7f);
            assert_eq!(got.is_ok(), valid, "offset={offset} byte={b:#x}");
        }
    }

    // Byte pairs around CR/LF/NUL/TAB/DEL/obs-text at SIMD boundary.
    let interesting = [0x00u8, 0x09, 0x0a, 0x0d, 0x1f, 0x20, 0x3a, 0x7e, 0x7f, 0x80, 0xff];
    for &b1 in &interesting {
        for &b2 in &interesting {
            let mut msg = b"GET / HTTP/1.1\r\nH: ".to_vec();
            msg.resize(msg.len() + 31, b'x');
            msg.push(b1);
            msg.push(b2);
            msg.extend_from_slice(b"y\r\n\r\n");
            let mut sreq = SRequest::default();
            let r1 = span::parse_request(&msg, &mut sreq);
            let mut hs = [EMPTY_HEADER; 8];
            let mut req = Request::new(&mut hs);
            let r2 = req.parse(&msg);
            assert_eq!(r1.is_ok(), matches!(r2, Ok(Status::Complete(_))), "pair=({b1:#x},{b2:#x})");
        }
    }
}

#[test]
fn fused_secure_request_and_response_headmeta_parity() {
    let methods = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE", "PROPFIND", "MKCOL", "X-CUSTOM"];
    let mk_cfg = |f: fn(&mut SecureConfig)| {
        let mut c = SecureConfig::default();
        f(&mut c);
        c
    };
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

    for m in methods {
        let target = if m == "CONNECT" { "example.com:443" } else { "/api/v1" };
        let samples = [
            format!("{m} {target} HTTP/1.1\r\nHost: ex.com\r\n\r\n"),
            format!("\r\n{m} {target} HTTP/1.1\r\nHost: ex.com\r\n\r\n"),
            format!("\r\n\r\n{m} {target} HTTP/1.1\r\nHost: ex.com\r\n\r\n"),
            format!("\n{m} {target} HTTP/1.1\r\nHost: ex.com\r\n\r\n"),
            format!("{m} {target} HTTP/1.1\nHost: ex.com\r\n\r\n"),
            format!("{m} {target} HTTP/1.1\r\nHost: ex.com\n\r\n"),
            format!("{m} {target} HTTP/1.1\r\nHost: ex.com\r\n\n"),
            format!("{m} {target} HTTP/1.1\r\nX_First: 1\r\nHost: ex.com\r\n\r\n"),
            format!("{m} {target} HTTP/1.1\r\nHost: ex.com\r\nX_Mid: 1\r\nX-Last: 2\r\n\r\n"),
            format!("{m} {target} HTTP/1.1\r\nHost: ex.com\r\nX-A: 1\r\nX_Last: 2\r\n\r\n"),
        ];
        for s in &samples {
            let buf = s.as_bytes();
            for cfg in &cfgs {
                let mut r_fused = SRequest::default();
                let fused = span::parse_request_secure(buf, &mut r_fused, cfg);
                let lead_empty = buf.iter().take_while(|&&b| b == b'\r' || b == b'\n').filter(|&&b| b == b'\n').count();
                if lead_empty > cfg.max_leading_empty_lines {
                    assert_eq!(fused, Err(SE::TooManyLeadingEmptyLines), "method={m} buf={s:?} cfg={cfg:?}");
                    continue;
                }
                let mut r_pre = SRequest::default();
                span::parse_request(buf, &mut r_pre).unwrap();
                let expected = sv_req(buf, r_pre.headers_slice(), cfg, Some(r_pre.path), r_pre.version, Some(r_pre.method));
                let fused_meta = fused.map(|st| match st {
                    SecureStatus::Complete(o) => SecureMetadata::_new(o.content_length, o.is_chunked, o.host, o.upgrade, o.h2c_upgrade, o.connection),
                    SecureStatus::Partial => panic!("unexpected partial"),
                });
                if fused_meta.is_ok() || expected.is_ok() {
                    assert_eq!(fused_meta, expected, "method={m} buf={s:?} cfg={cfg:?}");
                }
            }
        }
    }

    // Strict CRLF specifically rejects bare LF on every line position (leading, start, header, blank).
    let strict = SecureConfig::default();
    for bad in [&b"\nGET / HTTP/1.1\r\nHost: a\r\n\r\n"[..], b"GET / HTTP/1.1\nHost: a\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a\n\r\n", b"GET / HTTP/1.1\r\nHost: a\r\n\n"] {
        assert_eq!(span::parse_request_secure(bad, &mut SRequest::default(), &strict), Err(SE::BareLineEnding));
    }
    for bad in [&b"\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..], b"HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 0\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\n"] {
        assert_eq!(span::parse_response_secure(bad, &mut SResponse::default(), &strict), Err(SE::BareLineEnding));
    }

    // Response parity across underscores and bare LF.
    let resp_samples = [
        &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"[..],
        b"\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX_A: 1\r\nContent-Length: 3\r\n\r\nabc",
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nX_B: 2\r\n\r\nabc",
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\n",
    ];
    for buf in resp_samples {
        for cfg in &cfgs {
            let mut r_fused = SResponse::default();
            let fused = span::parse_response_secure(buf, &mut r_fused, cfg);
            let lead_empty = buf.iter().take_while(|&&b| b == b'\r' || b == b'\n').filter(|&&b| b == b'\n').count();
            if lead_empty > cfg.max_leading_empty_lines {
                assert_eq!(fused, Err(SE::TooManyLeadingEmptyLines), "resp={:?} cfg={cfg:?}", core::str::from_utf8(buf));
                continue;
            }
            let mut r_pre = SResponse::default();
            span::parse_response(buf, &mut r_pre).unwrap();
            let expected = sv_resp(buf, r_pre.headers_slice(), cfg, r_pre.version, Some(r_pre.code));
            let fused_meta = fused.map(|st| match st {
                SecureResponseStatus::Complete(o) => SecureMetadata::_new(o.content_length, o.is_chunked, None, o.upgrade, o.h2c_upgrade, o.connection),
                SecureResponseStatus::Partial => panic!("unexpected partial"),
            });
            assert_eq!(fused_meta, expected, "resp={:?} cfg={cfg:?}", core::str::from_utf8(buf));
        }
    }
}

#[test]
fn fused_secure_resume_parity() {
    let mk_cfg = |f: fn(&mut SecureConfig)| {
        let mut c = SecureConfig::default();
        f(&mut c);
        c
    };
    let req_cases: &[(&[u8], SecureConfig)] = &[
        (b"GET /hello HTTP/1.1\r\nHost: ex.com\r\nContent-Length: 4\r\n\r\nbody", SecureConfig::default()),
        (b"\r\nPOST /x HTTP/1.1\r\nHost: ex.com\r\nTransfer-Encoding: chunked\r\n\r\n", SecureConfig::default()),
        (b"PROPFIND /dav HTTP/1.1\r\nHost: ex.com\r\nX_Custom: 1\r\n\r\n", mk_cfg(|c| c.strict_no_underscores = false)),
        (b"GET / HTTP/1.1\r\nHost: ex.com\r\nX_Bad: 1\r\n\r\n", SecureConfig::default()),
        (b"GET / HTTP/1.1\r\nHost: ex.com\r\n\n", SecureConfig::default()),
        (b"GET / HTTP/1.1\r\nHost: ex.com\r\n\n", mk_cfg(|c| c.strict_crlf = false)),
    ];
    for (buf, cfg) in req_cases {
        let mut whole_req = SRequest::default();
        let whole = span::parse_request_secure(buf, &mut whole_req, cfg);
        for chunk in [1usize, 7, 17, 33, 65, 129] {
            let mut cur = ParseCursor::new();
            let mut r = SRequest::default();
            let mut end = 0usize;
            let got = loop {
                end = (end + chunk).min(buf.len());
                match span::parse_request_secure_resume(&buf[..end], &mut r, &mut cur, cfg) {
                    Ok(SecureStatus::Partial) if end < buf.len() => continue,
                    other => break other,
                }
            };
            assert_eq!(got, whole, "req resume chunk={chunk} buf={:?}", core::str::from_utf8(buf));
        }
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
        let mut whole_resp = SResponse::default();
        let whole = span::parse_response_secure(buf, &mut whole_resp, cfg);
        for chunk in [1usize, 7, 17, 33, 65, 129] {
            let mut cur = ParseCursor::new();
            let mut r = SResponse::default();
            let mut end = 0usize;
            let got = loop {
                end = (end + chunk).min(buf.len());
                match span::parse_response_secure_resume(&buf[..end], &mut r, &mut cur, cfg) {
                    Ok(SecureResponseStatus::Partial) if end < buf.len() => continue,
                    other => break other,
                }
            };
            assert_eq!(got, whole, "resp resume chunk={chunk} buf={:?}", core::str::from_utf8(buf));
        }
    }
}

#[test]
fn range_inverted_swar_content_range_and_if_range() {
    // Inverted ByteRangeSpec::FromTo must resolve to None.
    assert_eq!(ByteRangeSpec::FromTo(10, 5).resolve(100), None);
    assert_eq!(ByteRangeSpec::FromTo(10, 5).resolve(10), None);
    assert_eq!(ByteRangeSpec::FromTo(0, 0).resolve(0), None);
    assert_eq!(ByteRangeSpec::FromTo(0, 0).resolve(1), Some(ResolvedByteRange { start: 0, end: 0 }));

    // 8-digit & 16-digit SWAR digit-length boundary tests.
    let mut specs = [ByteRangeSpec::From(0); 8];
    let cases: &[(&[u8], ByteRangeSpec)] = &[
        (b"bytes=1234567-12345678", ByteRangeSpec::FromTo(1_234_567, 12_345_678)),
        (b"bytes=12345678-123456789", ByteRangeSpec::FromTo(12_345_678, 123_456_789)),
        (b"bytes=123456789012345-1234567890123456", ByteRangeSpec::FromTo(123_456_789_012_345, 1_234_567_890_123_456)),
        (b"bytes=1234567890123456-12345678901234567", ByteRangeSpec::FromTo(1_234_567_890_123_456, 12_345_678_901_234_567)),
        (b"bytes=000000000000000000000042-", ByteRangeSpec::From(42)),
        (b"bytes=18446744073709551615-", ByteRangeSpec::From(u64::MAX)),
    ];
    for &(raw, exp) in cases {
        let n = parse_byte_ranges_into(raw, &mut specs).unwrap();
        assert_eq!((n, specs[0]), (1, exp));
    }

    // Coalescing: sorted, reverse-sorted, >16 ranges.
    let mut r_sorted = [ResolvedByteRange { start: 0, end: 10 }, ResolvedByteRange { start: 11, end: 20 }, ResolvedByteRange { start: 30, end: 40 }];
    assert_eq!(coalesce_byte_ranges(&mut r_sorted), 2);
    assert_eq!(&r_sorted[..2], &[ResolvedByteRange { start: 0, end: 20 }, ResolvedByteRange { start: 30, end: 40 }]);

    let mut r_many: Vec<_> = (0u64..24).rev().map(|i| ResolvedByteRange { start: i * 10, end: i * 10 + 9 }).collect();
    assert_eq!(coalesce_byte_ranges(&mut r_many), 1);
    assert_eq!(r_many[0], ResolvedByteRange { start: 0, end: 239 });

    // Content-Range formatting and parsing roundtrips.
    let mut out = [0u8; 64];
    for (start, end, complete_len, exp) in [
        (0u64, 0u64, Some(1u64), "bytes 0-0/1"),
        (0, 499, Some(1234), "bytes 0-499/1234"),
        (9, 10, Some(99), "bytes 9-10/99"),
        (100, 9999, None, "bytes 100-9999/*"),
        (0, u64::MAX - 1, Some(u64::MAX), "bytes 0-18446744073709551614/18446744073709551615"),
    ] {
        let s = format_content_range(ResolvedByteRange { start, end }, complete_len, &mut out).unwrap();
        assert_eq!(s, exp);
        assert_eq!(parse_content_range(s.as_bytes()), Ok(ContentRange::Bytes { start, end, complete_len }));
        assert_eq!(ContentRange::parse(s.as_bytes()), Ok(ContentRange::Bytes { start, end, complete_len }));
    }
    let s = format_unsatisfied_content_range(123456789, &mut out).unwrap();
    assert_eq!(s, "bytes */123456789");
    assert_eq!(parse_content_range(s.as_bytes()), Ok(ContentRange::Unsatisfied { complete_len: 123456789 }));
    assert_eq!(parse_content_range(b"  BYTES 10-20/30 \t"), Ok(ContentRange::Bytes { start: 10, end: 20, complete_len: Some(30) }));
    for (bad, err) in [
        (&b"items 0-1/2"[..], RangeError::InvalidUnit),
        (b"bytes 10-5/20", RangeError::InvalidBounds),
        (b"bytes 0-20/20", RangeError::InvalidBounds),
        (b"bytes */*", RangeError::InvalidSyntax),
        (b"bytes 0-1/", RangeError::InvalidSyntax),
        (b"bytes 0-1/18446744073709551616", RangeError::Overflow),
    ] {
        assert_eq!(parse_content_range(bad), Err(err), "bad={:?}", core::str::from_utf8(bad));
    }

    // If-Range parsing.
    assert_eq!(parse_if_range(b"\"abc123\""), Ok(IfRange::EntityTag(b"\"abc123\"")));
    assert_eq!(parse_if_range(b" \t\"\"\t "), Ok(IfRange::EntityTag(b"\"\"")));
    assert_eq!(parse_if_range(b"Wed, 21 Oct 2015 07:28:00 GMT"), Ok(IfRange::HttpDate(b"Wed, 21 Oct 2015 07:28:00 GMT")));
    assert_eq!(parse_if_range(b"Sunday, 06-Nov-94 08:49:37 GMT"), Ok(IfRange::HttpDate(b"Sunday, 06-Nov-94 08:49:37 GMT")));
    assert_eq!(parse_if_range(b"Sun Nov  6 08:49:37 1994"), Ok(IfRange::HttpDate(b"Sun Nov  6 08:49:37 1994")));
    for bad in [&b""[..], b"   ", b"W/\"weak\"", b"w/\"weak\"", b"\"unclosed", b"\"inner\"quote\"", b"\"ctl\x01\"", b"not a date"] {
        assert!(parse_if_range(bad).is_err(), "expected err for {:?}", core::str::from_utf8(bad));
    }
}

#[test]
fn multi_value_header_lookup() {
    let raw = b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nContent-Type: text/plain\r\nset-cookie: b=2\r\nX-Pad: 0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789\r\nSET-COOKIE: c=3\r\n\r\n";
    let mut sresp = SResponse::default();
    span::parse_response(raw, &mut sresp).unwrap();
    let vals: Vec<_> = sresp.get_all(raw, b"Set-Cookie").collect();
    assert_eq!(vals, vec![&b"a=1"[..], &b"b=2"[..], &b"c=3"[..]]);
    let rev: Vec<_> = sresp.headers_all(raw, b"set-cookie").rev().collect();
    assert_eq!(rev, vec![&b"c=3"[..], &b"b=2"[..], &b"a=1"[..]]);
    let direct: Vec<_> = get_headers_in(sresp.headers_slice(), raw, b"SET-COOKIE").collect();
    assert_eq!(direct, vec![&b"a=1"[..], &b"b=2"[..], &b"c=3"[..]]);
    assert_eq!(sresp.get_all(raw, b"X-Missing").count(), 0);

    let req_multi = b"GET / HTTP/1.1\r\nSet-Cookie: a=1\r\nContent-Type: text/plain\r\nset-cookie: b=2\r\nX-Pad: 0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789\r\nSET-COOKIE: c=3\r\n\r\n";
    let (lh, _) = lazy::parse_head(req_multi).unwrap();
    let lazy_vals: Vec<_> = lazy::get_all(req_multi, &lh, b"Set-Cookie").map(|s| s.as_slice(req_multi)).collect();
    assert_eq!(lazy_vals, vec![&b"a=1"[..], &b"b=2"[..], &b"c=3"[..]]);
    let lazy_fn: Vec<_> = lazy::get_all(req_multi, &lh, b"set-cookie").map(|s| s.as_slice(req_multi)).collect();
    assert_eq!(lazy_fn, vec![&b"a=1"[..], &b"b=2"[..], &b"c=3"[..]]);
    assert_eq!(lazy::get_all(req_multi, &lh, b"X-Missing").count(), 0);

    let req_raw = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: keep-alive\r\nconnection: upgrade\r\n\r\n";
    let mut sreq = SRequest::default();
    span::parse_request(req_raw, &mut sreq).unwrap();
    let conn: Vec<_> = sreq.get_all(req_raw, b"connection").collect();
    assert_eq!(conn, vec![&b"keep-alive"[..], &b"upgrade"[..]]);
    let conn2: Vec<_> = sreq.headers_all(req_raw, b"CONNECTION").collect();
    assert_eq!(conn2, conn);
}

#[test]
fn short_fast_secure_and_avx2_path_parity() {
    let cases: &[&[u8]] = &[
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
        // Longer AVX2 fused path cases (>80B)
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
            let mut r_sec = SRequest::default();
            let got = span::parse_request_secure(buf, &mut r_sec, cfg);
            let mut r_raw = SRequest::default();
            let raw_ok = span::parse_request(buf, &mut r_raw);
            if let Ok(n) = raw_ok {
                let exp = if n > cfg.max_head { Err(SE::TooLarge) } else { sv_req(buf, r_raw.headers_slice(), cfg, Some(r_raw.path), r_raw.version, Some(r_raw.method)) };
                match (got, exp) {
                    (Ok(SecureStatus::Complete(o)), Ok(em)) => {
                        assert_eq!(
                            (o.consumed, o.header_count, o.host, o.upgrade, o.expect_100_continue),
                            (n, r_raw.count, em.host, em.upgrade, em.has_expect_100_continue()),
                            "buf={:?} cfg={cfg:?}",
                            core::str::from_utf8(buf)
                        );
                        assert_eq!(r_sec.headers_slice(), r_raw.headers_slice());
                    }
                    (Err(ge), Err(ee)) => assert_eq!(ge, ee, "buf={:?} cfg={cfg:?}", core::str::from_utf8(buf)),
                    (g, e) => panic!("mismatch for {:?} cfg={cfg:?}: got={g:?} exp={e:?}", core::str::from_utf8(buf)),
                }
            }
        }
    }
}
