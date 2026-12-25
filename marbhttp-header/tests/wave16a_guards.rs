use core::str::FromStr;
use marbhttp_header::cond::{parse_cache_control, parse_etag, CacheControl, EntityTag};
use marbhttp_header::lazy;
use marbhttp_header::media::{parse_accept, parse_accept_language};
use marbhttp_header::range::{parse_byte_ranges_into, ByteRangeSpec};
use marbhttp_header::span::{self, Error as SpanError, ParseCursor, Request as SpanRequest, Response as SpanResponse, SecureConfig, SecureResponseStatus, SecureStatus};
use marbhttp_header::uri::{parse_target_bytes, TargetForm};
use marbhttp_header::{Method, Request, Response, Status, StatusCode, EMPTY_HEADER};

#[test]
fn range_shift_64_overflow_wide_digits_and_short_fast_path() {
    // 1. Short (< 20B) fast path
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

    // 2. Exact 63B..74B headers, including exact 69B hitting after == 63
    for pad in 0usize..12 {
        let mut hdr = b"bytes=0-1, 2-3, 4-5, 6-7, 8-9, 10-11, 12-13, 14-15, 16-17".to_vec();
        hdr.extend_from_slice(b", ");
        hdr.resize(hdr.len() + pad, b' ');
        hdr.extend_from_slice(b"18-19");
        let mut specs = [ByteRangeSpec::From(0); 16];
        let count = parse_byte_ranges_into(&hdr, &mut specs).unwrap();
        assert_eq!(count, 10, "len={}", hdr.len());
        assert_eq!(specs[9], ByteRangeSpec::FromTo(18, 19));
    }

    // Exact 69-byte header: "bytes=" (6) + 63-byte body
    let exact69 = b"bytes=0-1, 2-3, 4-5, 6-7, 8-9, 10-11, 12-13, 14-15, 16-17, 18-19, 20-";
    assert_eq!(exact69.len(), 69);
    let mut specs = [ByteRangeSpec::From(0); 16];
    let count = parse_byte_ranges_into(exact69, &mut specs).unwrap();
    assert_eq!(count, 11);
    assert_eq!(specs[10], ByteRangeSpec::From(20));

    // Trailing comma at body offset 63 (total len 70) must be rejected cleanly without shift overflow
    let trailing_comma = b"bytes=0-1, 2-3, 4-5, 6-7, 8-9, 10-11, 12-13, 14-15, 16-17, 18-19, 20-,";
    assert_eq!(trailing_comma.len(), 70);
    assert!(parse_byte_ranges_into(trailing_comma, &mut specs).is_err());

    // 3. Wide 9..18 digit ranges (SWAR dec18 path)
    let n = parse_byte_ranges_into(b"bytes=0-999999999999999999", &mut out).unwrap();
    assert_eq!(&out[..n], &[ByteRangeSpec::FromTo(0, 999_999_999_999_999_999)]);

    let n = parse_byte_ranges_into(b"bytes=1000000000-200000000000, -123456789012, 999999999999999999-", &mut out).unwrap();
    assert_eq!(&out[..n], &[ByteRangeSpec::FromTo(1_000_000_000, 200_000_000_000), ByteRangeSpec::Suffix(123_456_789_012), ByteRangeSpec::From(999_999_999_999_999_999),]);
}

#[test]
fn lazy_and_span_incomplete_request_framing_boundaries() {
    let cfg = SecureConfig::default();
    // Incomplete requests ending right after the request line (hs == tot) across 32..80 byte lengths
    for path_len in 16usize..64 {
        let mut req = b"GET /".to_vec();
        req.resize(req.len() + path_len, b'a');
        req.extend_from_slice(b" HTTP/1.1\r\n");

        // Must return Incomplete / Partial across all parsers, never inverted header spans or panic
        assert_eq!(lazy::parse_head(&req), Err(SpanError::Incomplete), "path_len={path_len}");
        let mut hdrs = [EMPTY_HEADER; 8];
        let mut hreq = Request::new(&mut hdrs);
        assert_eq!(hreq.parse(&req), Ok(Status::Partial), "path_len={path_len}");

        let mut sreq = SpanRequest::default();
        let mut cur = ParseCursor::new();
        assert_eq!(span::parse_request(&req, &mut sreq), Err(SpanError::Incomplete));
        assert_eq!(span::parse_request_secure(&req, &mut sreq, &cfg), Ok(SecureStatus::Partial));
        assert_eq!(span::parse_request_resume(&req, &mut sreq, &mut cur), Err(SpanError::Incomplete));

        // Also test 1 byte before \r\n and 1 byte after \r\n (single \r)
        let trunc = &req[..req.len() - 1];
        assert_eq!(lazy::parse_head(trunc), Err(SpanError::Incomplete));
        let mut plus_cr = req.clone();
        plus_cr.push(b'\r');
        assert_eq!(lazy::parse_head(&plus_cr), Err(SpanError::Incomplete));

        // Completing with \r\n must succeed with empty header block (headers_start == headers_end)
        let mut complete = req;
        complete.extend_from_slice(b"\r\n");
        let (head, consumed) = lazy::parse_head(&complete).unwrap();
        assert_eq!(head.headers_start, head.headers_end);
        assert_eq!(consumed, complete.len());
    }
}

#[test]
fn non_200_response_status_lines_and_headers() {
    let cfg = SecureConfig::default();
    let cases: &[(&[u8], u16, &str, usize)] = &[
        (b"HTTP/1.1 204 No Content\r\nDate: Tue, 01 Jan 2026 00:00:00 GMT\r\n\r\n", 204, "No Content", 1),
        (b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://example.com/\r\nContent-Length: 0\r\n\r\n", 301, "Moved Permanently", 2),
        (b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n", 304, "Not Modified", 1),
        (b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", 400, "Bad Request", 1),
        (b"HTTP/1.1 404 Not Found\r\nServer: marb\r\nContent-Length: 9\r\n\r\nnot found", 404, "Not Found", 2),
        (b"HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\r\n", 500, "Internal Server Error", 1),
        (b"HTTP/1.1 204\r\n\r\n", 204, "", 0),
        (b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n", 200, "OK", 1),
    ];

    for &(raw, code, reason, nhdr) in cases {
        let mut hdrs = [EMPTY_HEADER; 8];
        let mut resp = Response::new(&mut hdrs);
        let Status::Complete(consumed) = resp.parse(raw).unwrap() else {
            panic!("expected Complete");
        };
        assert_eq!(resp.code, Some(code));
        assert_eq!(resp.reason, Some(reason));
        assert_eq!(resp.headers.len(), nhdr);

        let mut sresp = SpanResponse::default();
        let scons = span::parse_response(raw, &mut sresp).unwrap();
        assert_eq!(sresp.code, code);
        assert_eq!(sresp.reason_slice(raw), reason.as_bytes());
        assert_eq!(sresp.count, nhdr);
        assert_eq!(scons, consumed);

        let mut sec_resp = SpanResponse::default();
        let Ok(SecureResponseStatus::Complete(sec)) = span::parse_response_secure(raw, &mut sec_resp, &cfg) else {
            panic!("expected Complete");
        };
        assert_eq!(sec_resp.code, code);
        assert_eq!(sec.consumed, consumed);
    }

    for bad in [b"HTTP/1.1 99 Too Short\r\n\r\n".as_slice(), b"HTTP/1.1 abc Bad\r\n\r\n", b"HTTP/1.1 2000 Too Long\r\n\r\n"] {
        let mut hdrs = [EMPTY_HEADER; 8];
        let mut resp = Response::new(&mut hdrs);
        assert!(resp.parse(bad).is_err());
    }
}

#[test]
fn uri_short_paths_long_hosts_ipv6_and_ports() {
    // Short (< 8B) origin-form paths
    for &(raw, path, query) in &[
        (b"/".as_slice(), b"/".as_slice(), None),
        (b"/a", b"/a", None),
        (b"/health", b"/health", None),
        (b"/a?b=1", b"/a", Some(b"b=1".as_slice())),
        (b"/a?", b"/a", Some(b"".as_slice())),
        (b"/?x", b"/", Some(b"x".as_slice())),
    ] {
        let t = parse_target_bytes(raw).unwrap();
        assert_eq!(t.form, TargetForm::Origin);
        assert_eq!(t.path_slice(raw), Some(path));
        assert_eq!(t.query_slice(raw), query);
    }
    assert!(parse_target_bytes(b"/a\x01b").is_err());
    assert!(parse_target_bytes(b"/a?b\x7fc").is_err());
    // Invalid byte in the middle of a 17..32B path (between first 8 and last 8 bytes)
    assert!(parse_target_bytes(b"/v1/items?a\xe61&b=2&empty=&flag").is_err());
    assert!(parse_target_bytes(b"/evil.com\\@good.com").is_err());
    let t = parse_target_bytes(b"/v1/items?a=1&b=2&e@mpty=&flag").unwrap();
    assert_eq!(t.path_slice(b"/v1/items?a=1&b=2&e@mpty=&flag"), Some(b"/v1/items".as_slice()));
    assert_eq!(t.query_slice(b"/v1/items?a=1&b=2&e@mpty=&flag"), Some(b"a=1&b=2&e@mpty=&flag".as_slice()));

    // Long (>= 16B) hosts + 4-digit and non-4-digit ports
    let raw = b"https://api.production.example.com:8443/v1/items?k=v";
    let t = parse_target_bytes(raw).unwrap();
    assert_eq!(t.form, TargetForm::Absolute);
    assert_eq!(t.scheme_slice(raw), Some(b"https".as_slice()));
    assert_eq!(t.host_slice(raw), Some(b"api.production.example.com".as_slice()));
    assert_eq!(t.port(), Some(8443));
    assert_eq!(t.path_slice(raw), Some(b"/v1/items".as_slice()));
    assert_eq!(t.query_slice(raw), Some(b"k=v".as_slice()));

    let raw = b"http://very-long-service-name.internal.cluster.local/status";
    let t = parse_target_bytes(raw).unwrap();
    assert_eq!(t.host_slice(raw), Some(b"very-long-service-name.internal.cluster.local".as_slice()));
    assert_eq!(t.port(), None);
    assert_eq!(t.path_slice(raw), Some(b"/status".as_slice()));

    assert_eq!(parse_target_bytes(b"http://example.com:80/a").unwrap().port(), Some(80));
    assert_eq!(parse_target_bytes(b"http://example.com:65535/a").unwrap().port(), Some(65535));
    assert_eq!(parse_target_bytes(b"http://example.com:0080/a").unwrap().port(), Some(80));

    // IPv6 literals
    let raw = b"http://[2001:db8::1]:8080/health?check=full";
    let t = parse_target_bytes(raw).unwrap();
    assert_eq!(t.form, TargetForm::Absolute);
    assert_eq!(t.host_slice(raw), Some(b"[2001:db8::1]".as_slice()));
    assert_eq!(t.port(), Some(8080));
    assert_eq!(t.path_slice(raw), Some(b"/health".as_slice()));
    assert_eq!(t.query_slice(raw), Some(b"check=full".as_slice()));

    let raw = b"http://[::1]/";
    let t = parse_target_bytes(raw).unwrap();
    assert_eq!(t.host_slice(raw), Some(b"[::1]".as_slice()));
    assert_eq!(t.port(), None);
    assert_eq!(t.path_slice(raw), Some(b"/".as_slice()));

    assert_eq!(parse_target_bytes(b"http://example.com:/a").unwrap().port(), None);

    for bad in [b"http://api.production.example.com\x01/v1".as_slice(), b"http://example.com:65536/a", b"http://example.com:80a0/a", b"http://[2001:db8::1/a"] {
        assert!(parse_target_bytes(bad).is_err(), "expected err for {:?}", core::str::from_utf8(bad));
    }
}

#[test]
fn media_negotiate_multi_candidate_and_overflow_fallback() {
    // > 32 media ranges triggers stack-array overflow fallback to streaming
    let mut accept_hdr = Vec::new();
    for i in 0..38u32 {
        if i > 0 {
            accept_hdr.extend_from_slice(b", ");
        }
        accept_hdr.extend_from_slice(format!("application/vnd.x{i}+json;q=0.5").as_bytes());
    }
    accept_hdr.extend_from_slice(b", text/html;q=0.9, application/json;q=0.8");
    let acc = parse_accept(&accept_hdr).unwrap();
    let offered: &[&[u8]] = &[b"application/xml", b"application/json", b"text/html", b"application/vnd.x5+json"];
    assert_eq!(acc.negotiate(offered), Some(b"text/html".as_slice()));
    assert_eq!(acc.negotiate(&[b"application/vnd.x37+json", b"application/json"]), Some(b"application/json".as_slice()));
    assert_eq!(acc.negotiate(&[b"application/vnd.x37+json"]), Some(b"application/vnd.x37+json".as_slice()));

    // > 32 language ranges triggers stack-array overflow fallback
    let mut lang_hdr = Vec::new();
    for i in 0..38u8 {
        if i > 0 {
            lang_hdr.extend_from_slice(b", ");
        }
        let a = b'a' + (i / 26);
        let b = b'a' + (i % 26);
        lang_hdr.extend_from_slice(&[a, b]);
        lang_hdr.extend_from_slice(b"-latn;q=0.4");
    }
    lang_hdr.extend_from_slice(b", en-GB;q=0.95, fr;q=0.8");
    let al = parse_accept_language(&lang_hdr).unwrap();
    assert_eq!(al.negotiate(&[b"de", b"fr", b"en-GB", b"bl-latn"]), Some(b"en-GB".as_slice()));
    assert_eq!(al.negotiate(&[b"de", b"bl-latn", b"fr"]), Some(b"fr".as_slice()));
    assert_eq!(al.negotiate(&[b"bl-latn"]), Some(b"bl-latn".as_slice()));
}

#[test]
fn resumable_two_chunk_path_ok_connect_and_underscore_headers() {
    let cfg = SecureConfig::default();

    // Valid GET split across 2 chunks (chunk 1 ends mid-headers)
    let raw = b"GET /api/v1/items?page=2 HTTP/1.1\r\nHost: example.com\r\nX-Trace-Id: abcdef123456\r\n\r\n";
    let split = 48;
    let mut sreq = SpanRequest::default();
    let mut cur = ParseCursor::new();
    assert_eq!(span::parse_request_secure_resume(&raw[..split], &mut sreq, &mut cur, &cfg), Ok(SecureStatus::Partial));
    let Ok(SecureStatus::Complete(out)) = span::parse_request_secure_resume(raw, &mut sreq, &mut cur, &cfg) else {
        panic!("expected Complete");
    };
    assert_eq!(sreq.method_slice(raw), b"GET");
    assert_eq!(sreq.path_slice(raw), b"/api/v1/items?page=2");
    assert_eq!(out.header_count, 2);

    // CONNECT request split across 2 chunks (authority-form target, not starting with '/')
    let conn = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
    let mut sreq = SpanRequest::default();
    let mut cur = ParseCursor::new();
    assert_eq!(span::parse_request_secure_resume(&conn[..40], &mut sreq, &mut cur, &cfg), Ok(SecureStatus::Partial));
    let Ok(SecureStatus::Complete(out)) = span::parse_request_secure_resume(conn, &mut sreq, &mut cur, &cfg) else {
        panic!("expected Complete");
    };
    assert_eq!(sreq.method_slice(conn), b"CONNECT");
    assert_eq!(sreq.path_slice(conn), b"example.com:443");
    assert_eq!(out.header_count, 1);

    // Underscore header name rejected by secure resumable parser when split across chunks
    let bad_hdr = b"GET /ok HTTP/1.1\r\nHost: example.com\r\nX_Bad: 1\r\n\r\n";
    let mut sreq = SpanRequest::default();
    let mut cur = ParseCursor::new();
    assert_eq!(span::parse_request_secure_resume(&bad_hdr[..30], &mut sreq, &mut cur, &cfg), Ok(SecureStatus::Partial));
    assert!(span::parse_request_secure_resume(bad_hdr, &mut sreq, &mut cur, &cfg).is_err());
}

#[test]
fn method_and_status_code_ergonomics() {
    // Method conversions & comparisons
    assert_eq!(Method::Get.as_ref() as &str, "GET");
    assert_eq!(<Method as AsRef<[u8]>>::as_ref(&Method::Post), b"POST");
    assert_eq!(Method::try_from(b"DELETE".as_slice()), Ok(Method::Delete));
    assert_eq!(Method::try_from("PATCH"), Ok(Method::Patch));
    assert_eq!(Method::from_str("OPTIONS"), Ok(Method::Options));
    assert!(Method::try_from("UNKNOWN").is_err());
    assert!(Method::try_from(b"".as_slice()).is_err());
    assert!(Method::Get == "GET");
    assert!(Method::Get == *"GET");
    assert!(Method::Head == b"HEAD".as_slice());
    assert!(Method::Put == *b"PUT".as_slice());
    assert!(Method::Get != "POST");

    // StatusCode constants, Default, conversions & comparisons
    assert_eq!(StatusCode::default(), StatusCode::OK);
    assert_eq!(u16::from(StatusCode::OK), 200);
    assert_eq!(StatusCode::CONTINUE, 100u16);
    assert_eq!(StatusCode::SWITCHING_PROTOCOLS, 101u16);
    assert_eq!(StatusCode::CREATED, 201u16);
    assert_eq!(StatusCode::NO_CONTENT, 204u16);
    assert_eq!(StatusCode::PARTIAL_CONTENT, 206u16);
    assert_eq!(StatusCode::MOVED_PERMANENTLY, 301u16);
    assert_eq!(StatusCode::FOUND, 302u16);
    assert_eq!(StatusCode::NOT_MODIFIED, 304u16);
    assert_eq!(StatusCode::TEMPORARY_REDIRECT, 307u16);
    assert_eq!(StatusCode::PERMANENT_REDIRECT, 308u16);
    assert_eq!(StatusCode::BAD_REQUEST, 400u16);
    assert_eq!(StatusCode::UNAUTHORIZED, 401u16);
    assert_eq!(StatusCode::FORBIDDEN, 403u16);
    assert_eq!(StatusCode::NOT_FOUND, 404u16);
    assert_eq!(StatusCode::METHOD_NOT_ALLOWED, 405u16);
    assert_eq!(StatusCode::CONFLICT, 409u16);
    assert_eq!(StatusCode::PRECONDITION_FAILED, 412u16);
    assert_eq!(StatusCode::TOO_MANY_REQUESTS, 429u16);
    assert_eq!(StatusCode::INTERNAL_SERVER_ERROR, 500u16);
    assert_eq!(StatusCode::BAD_GATEWAY, 502u16);
    assert_eq!(StatusCode::SERVICE_UNAVAILABLE, 503u16);
    assert_eq!(StatusCode::GATEWAY_TIMEOUT, 504u16);
    assert_eq!(200u16, StatusCode::OK);

    assert_eq!(StatusCode::from_bytes(b"404"), Some(StatusCode::NOT_FOUND));
    assert_eq!(StatusCode::try_from(404u16), Ok(StatusCode::NOT_FOUND));
    assert_eq!(StatusCode::try_from(b"503".as_slice()), Ok(StatusCode::SERVICE_UNAVAILABLE));
    assert_eq!(StatusCode::try_from("201"), Ok(StatusCode::CREATED));
    assert_eq!(StatusCode::from_str("304"), Ok(StatusCode::NOT_MODIFIED));
    assert!(StatusCode::try_from(99u16).is_err());
    assert!(StatusCode::try_from(1000u16).is_err());
    assert_eq!(StatusCode::from_bytes(b"20"), None);
    assert_eq!(StatusCode::from_bytes(b"099"), None);
    assert!(StatusCode::from_str("abc").is_err());
}

#[test]
fn etag_and_cache_control_format_into_short_and_long() {
    let mut buf = [0u8; 128];

    // EntityTag short & long round-trips
    for &(weak, tag, expected) in &[
        (false, b"".as_slice(), b"\"\"".as_slice()),
        (false, b"v1", b"\"v1\""),
        (true, b"v1", b"W/\"v1\""),
        (false, b"short-15-bytes!", b"\"short-15-bytes!\""),
        (true, b"0123456789abcdef0123456789abcdef01234567", b"W/\"0123456789abcdef0123456789abcdef01234567\""),
    ] {
        let et = EntityTag { weak, tag };
        let n = et.format_into(&mut buf).unwrap();
        assert_eq!(&buf[..n], expected);
        assert_eq!(parse_etag(&buf[..n]).unwrap(), et);
    }
    assert_eq!(EntityTag { weak: false, tag: b"abc" }.format_into(&mut [0u8; 4]), None);

    // CacheControl format_into round-trip
    let mut cc = CacheControl::default().with_public(true).with_must_revalidate(true).with_immutable(true);
    cc.max_age = Some(3600);
    cc.s_maxage = Some(600);
    cc.stale_while_revalidate = Some(60);
    cc.stale_if_error = Some(120);
    let n = cc.format_into(&mut buf).unwrap();
    let parsed = parse_cache_control(&buf[..n]).unwrap();
    assert_eq!(parsed.max_age, Some(3600));
    assert_eq!(parsed.s_maxage, Some(600));
    assert_eq!(parsed.stale_while_revalidate, Some(60));
    assert_eq!(parsed.stale_if_error, Some(120));
    assert!(parsed.public() && parsed.must_revalidate() && parsed.immutable());
    assert_eq!(cc.format_into(&mut [0u8; 8]), None);
}
