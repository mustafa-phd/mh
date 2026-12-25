use marbhttp_header::{
    cond::{parse_vary, Vary},
    format_allow_into,
    lazy::{build_header_index, index_headers, parse_head},
    media::{
        format_content_encoding_into, parse_content_encoding, parse_media_type, ContentCoding, ContentEncoding, MediaError, MediaType, APPLICATION_FORM_URLENCODED, APPLICATION_JAVASCRIPT, APPLICATION_JSON,
        APPLICATION_OCTET_STREAM, IMAGE_PNG, IMAGE_SVG, MULTIPART_FORM_DATA, TEXT_CSS, TEXT_EVENT_STREAM, TEXT_HTML, TEXT_PLAIN,
    },
    parse_allow, parse_hsts,
    span::{self, Header, ParseCursor, Request, Response, SecureConfig, SecureStatus},
    Allow, Error, KnownHeader, Method, StrictTransportSecurity,
};

#[test]
fn resumable_avx2_mid_header_and_underscore_parity() {
    let req = concat!(
        "GET /api/v2/users/12345/profile?include=roles&active=true HTTP/1.1\r\n",
        "Host: api.example.com\r\n",
        "User-Agent: marbhttp-test-client/1.0 (Linux x86_64)\r\n",
        "Accept: application/json, text/plain;q=0.8\r\n",
        "X_Custom_Underscore_Header: alpha-beta-gamma-delta-0123456789\r\n",
        "X-Request-Id: 550e8400-e29b-41d4-a716-446655440000\r\n",
        "Cache-Control: no-cache, max-age=0\r\n",
        "Content-Length: 0\r\n",
        "\r\n"
    )
    .as_bytes();

    // Reference one-shot parse
    let mut ref_req = Request::default();
    assert_eq!(span::parse_request(req, &mut ref_req), Ok(req.len()));

    // 4-chunk split (including mid-path and mid-header)
    for splits in [[12, 48, 120, req.len()], [25, 95, 190, req.len()], [70, 140, 210, req.len()]] {
        let mut out = Request::default();
        let mut cur = ParseCursor::new();
        let mut completed = None;
        for &end in &splits {
            match span::parse_request_resume(&req[..end], &mut out, &mut cur) {
                Ok(n) => {
                    completed = Some(n);
                    break;
                }
                Err(span::Error::Incomplete) => {}
                Err(e) => panic!("unexpected error: {e:?}"),
            }
        }
        assert_eq!(completed, Some(req.len()));
        assert_eq!(out.method, ref_req.method);
        assert_eq!(out.path, ref_req.path);
        assert_eq!(out.headers_slice(), ref_req.headers_slice());
    }

    // Secure fused resume with underscore allowed vs rejected
    let cfg_allow = SecureConfig::new().with_strict_no_underscores(false);
    let cfg_reject = SecureConfig::new().with_strict_no_underscores(true);

    let mut s_ref_req = Request::default();
    let s_ref = match span::parse_request_secure(req, &mut s_ref_req, &cfg_allow).unwrap() {
        SecureStatus::Complete(o) => o,
        SecureStatus::Partial => panic!("expected complete"),
    };

    let mut s_req = Request::default();
    let mut cur = ParseCursor::new();
    let mut got = None;
    for end in (16..=req.len()).step_by(17).chain(core::iter::once(req.len())) {
        match span::parse_request_secure_resume(&req[..end], &mut s_req, &mut cur, &cfg_allow).unwrap() {
            SecureStatus::Complete(o) => {
                got = Some(o);
                break;
            }
            SecureStatus::Partial => {}
        }
    }
    let got = got.expect("secure resume should complete");
    assert_eq!(got.consumed, s_ref.consumed);
    assert_eq!(got.content_length, s_ref.content_length);
    assert_eq!(s_req.headers_slice(), s_ref_req.headers_slice());

    // Reject underscore in secure fused mode
    let mut r_req = Request::default();
    let mut r_cur = ParseCursor::new();
    let mut err = None;
    for end in [40, 140, req.len()] {
        if let Err(e) = span::parse_request_secure_resume(&req[..end], &mut r_req, &mut r_cur, &cfg_reject) {
            err = Some(e);
            break;
        }
    }
    assert!(err.is_some());
}

#[test]
fn lazy_index_headers_and_build_header_index_parity() {
    let raw = concat!("GET /items HTTP/1.1\r\n", "Host: example.com\r\n", "Accept: application/json\r\n", "Set-Cookie: a=1\r\n", "Set-Cookie: b=2\r\n", "X-Custom: val\r\n", "Content-Length: 12\r\n", "\r\n").as_bytes();
    let (head, consumed) = parse_head(raw).unwrap();
    assert_eq!(consumed, raw.len());

    let mut spans = [Header::default(); 16];
    let (idx, active) = index_headers(raw, &head, &mut spans).unwrap();
    assert_eq!(active.len(), 6);
    assert_eq!(idx.get(KnownHeader::Host, raw, active), Some(b"example.com".as_slice()));
    assert_eq!(idx.get(KnownHeader::ContentLength, raw, active), Some(b"12".as_slice()));
    let cookies: Vec<&[u8]> = idx.get_all(KnownHeader::SetCookie, raw, active).collect();
    assert_eq!(cookies, vec![b"a=1".as_slice(), b"b=2".as_slice()]);

    let idx2 = build_header_index(raw, &head);
    assert_eq!(idx.get(KnownHeader::Host, raw, active), idx2.get(KnownHeader::Host, raw, active));
    assert_eq!(idx.get(KnownHeader::ContentLength, raw, active), idx2.get(KnownHeader::ContentLength, raw, active));
    assert_eq!(idx, idx2);
}

#[test]
fn non_200_responses_and_long_reason_phrases() {
    let cases: &[(u16, &[u8])] = &[
        (100, b"Continue"),
        (200, b"OK"),
        (201, b"Created"),
        (204, b""),
        (304, b"Not Modified"),
        (404, b"Not Found"),
        (422, b"Unprocessable Entity"),
        (431, b"Request Header Fields Too Large"),
        (500, b"Internal Server Error"),
        (503, b"Service Unavailable"),
        (599, b"A Very Long Custom Reason Phrase Exceeding Thirty Two Bytes Easily"),
    ];
    for &(code, reason) in cases {
        let mut raw = Vec::new();
        raw.extend_from_slice(format!("HTTP/1.1 {code} ").as_bytes());
        raw.extend_from_slice(reason);
        raw.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");

        let mut resp = Response::default();
        let n = span::parse_response(&raw, &mut resp).unwrap();
        assert_eq!(n, raw.len());
        assert_eq!(resp.version, 1);
        assert_eq!(resp.code, code);
        assert_eq!(resp.reason.as_slice(&raw), reason);
        assert_eq!(resp.headers_slice().len(), 1);

        // Resumable parity
        let mut rresp = Response::default();
        let mut cur = ParseCursor::new();
        assert_eq!(span::parse_response_resume(&raw[..10], &mut rresp, &mut cur), Err(span::Error::Incomplete));
        assert_eq!(span::parse_response_resume(&raw, &mut rresp, &mut cur), Ok(raw.len()));
        assert_eq!((rresp.code, rresp.reason), (resp.code, resp.reason));
    }

    // No space before CRLF (empty reason)
    let raw_no_sp = b"HTTP/1.1 204\r\n\r\n";
    let mut resp = Response::default();
    assert_eq!(span::parse_response(raw_no_sp, &mut resp), Ok(raw_no_sp.len()));
    assert_eq!((resp.code, resp.reason.as_slice(raw_no_sp)), (204, b"".as_slice()));

    // Reject control byte inside long reason phrase (>32B)
    let bad = b"HTTP/1.1 500 012345678901234567890123456789012345\x07bad\r\n\r\n";
    assert_eq!(span::parse_response(bad, &mut resp), Err(span::Error::Invalid));
}

#[test]
fn allow_content_encoding_vary_media_type_and_reexports() {
    // Allow
    let allow = parse_allow(b"GET, HEAD, POST, OPTIONS").unwrap();
    assert!(!allow.is_empty());
    assert!(allow.contains_method(Method::Get));
    assert!(allow.contains(b"POST"));
    assert!(!allow.contains(b"get")); // case-sensitive per RFC 9110
    let mut buf = [0u8; 64];
    let n = allow.format_into(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"GET, HEAD, POST, OPTIONS");
    assert_eq!(allow.to_string(), "GET, HEAD, POST, OPTIONS");

    let n2 = format_allow_into(&[Method::Get, Method::Delete], &mut buf).unwrap();
    assert_eq!(&buf[..n2], b"GET, DELETE");

    let empty_allow = Allow::parse(b"").unwrap();
    assert!(empty_allow.is_empty());
    assert_eq!(empty_allow.format_into(&mut buf), Some(0));
    assert_eq!(Allow::parse(b"GET POST"), Err(Error::Token));

    // ContentEncoding
    let ce = parse_content_encoding(b"x-gzip, br").unwrap();
    assert!(ce.contains(b"BR"));
    assert!(ce.contains_coding(ContentCoding::Gzip));
    assert!(ce.contains_coding(ContentCoding::Br));
    assert!(!ce.contains_coding(ContentCoding::Zstd));
    let n = ce.format_into(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"x-gzip, br");
    assert_eq!(ce.to_string(), "x-gzip, br");
    let n2 = format_content_encoding_into(&[ContentCoding::Zstd, ContentCoding::Gzip], &mut buf).unwrap();
    assert_eq!(&buf[..n2], b"zstd, gzip");
    assert_eq!(ContentEncoding::parse(b"  "), Err(MediaError::InvalidContentEncoding));

    // Vary::format_into & Display
    let v_any = parse_vary(b" * ").unwrap();
    assert_eq!(v_any.format_into(&mut buf[..1]), Some(1));
    assert_eq!(&buf[..1], b"*");
    assert_eq!(v_any.to_string(), "*");
    assert!(v_any.format_into(&mut []).is_none());

    let v_fields = Vary::parse(b"Accept-Encoding,  Origin").unwrap();
    let vn = v_fields.format_into(&mut buf).unwrap();
    assert_eq!(&buf[..vn], b"Accept-Encoding, Origin");
    assert_eq!(v_fields.to_string(), "Accept-Encoding, Origin");

    // MediaType::format_into, Display, and all 11 MIME constants
    let mt = parse_media_type(b"multipart/form-data; boundary=\"----abc;123\"; charset=utf-8").unwrap();
    let mn = mt.format_into(&mut buf).unwrap();
    assert_eq!(&buf[..mn], b"multipart/form-data; boundary=\"----abc;123\"; charset=utf-8");
    assert_eq!(mt.to_string(), "multipart/form-data; boundary=\"----abc;123\"; charset=utf-8");
    assert!(mt.format_into(&mut buf[..5]).is_none());

    let consts: &[(MediaType<'static>, MediaType<'static>, &str)] = &[
        (TEXT_PLAIN, MediaType::TEXT_PLAIN, "text/plain"),
        (TEXT_HTML, MediaType::TEXT_HTML, "text/html"),
        (TEXT_CSS, MediaType::TEXT_CSS, "text/css"),
        (TEXT_EVENT_STREAM, MediaType::TEXT_EVENT_STREAM, "text/event-stream"),
        (APPLICATION_JSON, MediaType::APPLICATION_JSON, "application/json"),
        (APPLICATION_OCTET_STREAM, MediaType::APPLICATION_OCTET_STREAM, "application/octet-stream"),
        (APPLICATION_FORM_URLENCODED, MediaType::APPLICATION_FORM_URLENCODED, "application/x-www-form-urlencoded"),
        (MULTIPART_FORM_DATA, MediaType::MULTIPART_FORM_DATA, "multipart/form-data"),
        (APPLICATION_JAVASCRIPT, MediaType::APPLICATION_JAVASCRIPT, "application/javascript"),
        (IMAGE_PNG, MediaType::IMAGE_PNG, "image/png"),
        (IMAGE_SVG, MediaType::IMAGE_SVG, "image/svg+xml"),
    ];
    for &(c_mod, c_assoc, expected) in consts {
        assert_eq!(c_mod, c_assoc);
        assert_eq!(c_mod.to_string(), expected);
        let n = c_mod.format_into(&mut buf).unwrap();
        assert_eq!(&buf[..n], expected.as_bytes());
    }

    // Re-exported HSTS works from marbhttp_header root
    let hsts = parse_hsts(b"max-age=60; preload").unwrap();
    assert_eq!(hsts, StrictTransportSecurity::new(60).with_preload(true));
}
