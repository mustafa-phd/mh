use marbhttp_header::{
    span::{
        parse_request, parse_request_secure, parse_request_secure_default, parse_response, parse_response_secure, parse_response_secure_default, Request as SpanRequest, Response as SpanResponse, SecureConfig,
        SecureError, SecureResponseStatus, SecureStatus,
    },
    Request, Status, EMPTY_HEADER,
};

#[test]
fn short_non_get_methods_and_digit_headers() {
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
        let SecureStatus::Complete(out) = parse_request_secure_default(raw, &mut sec_req).unwrap() else {
            panic!("expected complete for {method}");
        };
        assert_eq!((out.consumed, sec_req.method_slice(raw), sec_req.path_slice(raw), sec_req.count), (raw.len(), method.as_bytes(), path.as_bytes(), cnt));

        let mut hdrs = [EMPTY_HEADER; 16];
        let mut creq = Request::new(&mut hdrs);
        assert_eq!(creq.parse(raw), Ok(Status::Complete(raw.len())));
        assert_eq!((creq.method, creq.path, creq.headers.len()), (Some(method), Some(path), cnt));
    }
}

#[test]
fn underscore_headers_avx2_tail_and_secure_parity() {
    let mut raw = b"GET /api/v2/items HTTP/1.1\r\nHost: api.example.com\r\nX_Custom_1: first\r\n".to_vec();
    for i in 0..16 {
        raw.extend_from_slice(format!("X-Header-{i:02}: value-{i:02}-padding\r\n").as_bytes());
    }
    raw.extend_from_slice(b"Connection: keep-alive\r\n\r\n");

    let mut req = SpanRequest::default();
    assert_eq!(parse_request_secure_default(&raw, &mut req), Err(SecureError::UnderscoreInHeaderName));

    let allow_us = SecureConfig::new().with_strict_no_underscores(false);
    let SecureStatus::Complete(out) = parse_request_secure(&raw, &mut req, &allow_us).unwrap() else {
        panic!("expected complete with reject_underscores=false");
    };
    assert_eq!((out.consumed, req.count), (raw.len(), 19));
    assert_eq!(req.get_header(&raw, b"X_Custom_1"), Some(b"first".as_slice()));
    assert!(out.connection.has_keep_alive());

    // Bare LF after underscore header must still be caught by strict_crlf
    let mut bare_lf = raw.clone();
    let idx = bare_lf.windows(2).rposition(|w| w == b"\r\n").unwrap();
    bare_lf.remove(idx);
    assert_eq!(parse_request_secure(&bare_lf, &mut req, &allow_us), Err(SecureError::BareLineEnding));
}

#[test]
fn short_32_63_byte_responses_and_digit_headers() {
    let cases: &[&[u8]] = &[b"HTTP/1.1 200 OK\r\nX-HTTP2: 1\r\nContent-Length: 0\r\n\r\n", b"HTTP/1.1 204 No Content\r\nX-1: a\r\nX-2: b\r\n\r\n", b"HTTP/1.1 200 OK\r\nX_U: 1\r\nX-2: 2\r\n\r\n"];
    for &raw in cases {
        let mut resp = SpanResponse::default();
        assert_eq!(parse_response(raw, &mut resp), Ok(raw.len()));
        let allow_us = SecureConfig::new().with_strict_no_underscores(false);
        let SecureResponseStatus::Complete(out) = parse_response_secure(raw, &mut resp, &allow_us).unwrap() else {
            panic!("expected complete response");
        };
        assert_eq!(out.consumed, raw.len());
    }
    let mut resp = SpanResponse::default();
    assert_eq!(parse_response_secure_default(cases[2], &mut resp), Err(SecureError::UnderscoreInHeaderName));
}
