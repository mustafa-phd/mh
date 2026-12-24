use marbhttp_header::lazy::{build_header_index, get_all, get_header, get_header_checked, has_folded_line, index_headers, parse_head};
use marbhttp_header::media::{parse_media_type, unescape_quoted_param};
use marbhttp_header::span::{parse_request, parse_request_secure_default, parse_response, parse_response_secure_default, Error, Header, RequestN, ResponseN, SecureError, SecureResponseStatus, SecureStatus};
use marbhttp_header::uri::{is_clean_path, normalize_path, percent_decode, NormalizedPath, PathNormError};
use marbhttp_header::{Request as CompatRequest, Response as CompatResponse, Status, EMPTY_HEADER};

fn assert_req_span_compat_parity(raw: &[u8]) {
    let mut sreq = RequestN::<64>::default();
    let sres = parse_request(raw, &mut sreq);

    let mut chdrs = [EMPTY_HEADER; 64];
    let mut creq = CompatRequest::new(&mut chdrs);
    let cres = creq.parse(raw);

    match (sres, cres) {
        (Ok(sn), Ok(Status::Complete(cn))) => {
            assert_eq!(sn, cn);
            assert_eq!(sreq.method.as_slice(raw), creq.method.unwrap().as_bytes());
            assert_eq!(sreq.path.as_slice(raw), creq.path.unwrap().as_bytes());
            assert_eq!(sreq.version, creq.version.unwrap());
            assert_eq!(sreq.count, creq.headers.len());
            for (sh, ch) in sreq.headers[..sreq.count].iter().zip(creq.headers.iter()) {
                assert_eq!(sh.name.as_slice(raw), ch.name.as_bytes());
                assert_eq!(sh.value.as_slice(raw), ch.value);
            }
        }
        (Err(Error::Incomplete), Ok(Status::Partial)) => {}
        (Err(Error::TooManyHeaders), Err(marbhttp_header::Error::TooManyHeaders)) => {}
        (Err(Error::Invalid), Err(_)) => {}
        other => panic!("span vs compat mismatch: {other:?}"),
    }
}

fn assert_resp_span_compat_parity(raw: &[u8]) {
    let mut sresp = ResponseN::<64>::default();
    let sres = parse_response(raw, &mut sresp);

    let mut chdrs = [EMPTY_HEADER; 64];
    let mut cresp = CompatResponse::new(&mut chdrs);
    let cres = cresp.parse(raw);

    match (sres, cres) {
        (Ok(sn), Ok(Status::Complete(cn))) => {
            assert_eq!(sn, cn);
            assert_eq!(sresp.version, cresp.version.unwrap());
            assert_eq!(sresp.code, cresp.code.unwrap());
            assert_eq!(sresp.reason.as_slice(raw), cresp.reason.unwrap().as_bytes());
            assert_eq!(sresp.count, cresp.headers.len());
            for (sh, ch) in sresp.headers[..sresp.count].iter().zip(cresp.headers.iter()) {
                assert_eq!(sh.name.as_slice(raw), ch.name.as_bytes());
                assert_eq!(sh.value.as_slice(raw), ch.value);
            }
        }
        (Err(Error::Incomplete), Ok(Status::Partial)) => {}
        (Err(Error::TooManyHeaders), Err(marbhttp_header::Error::TooManyHeaders)) => {}
        (Err(Error::Invalid), Err(_)) => {}
        other => panic!("resp span vs compat mismatch: {other:?}"),
    }
}

#[test]
fn avx2_64b_boundary_crossings_request_and_response() {
    // Sweep padding lengths 0..68 so colon, name, value, OWS, and CRLF cross 64B boundaries at every offset.
    for pad in 0..68usize {
        let path = format!("/{}", "p".repeat(pad));
        let mut req = format!("GET {path} HTTP/1.1\r\nHost: example.com\r\nX-Boundary-Name: \t value-{pad} \t\r\n");
        for i in 0..6 {
            req.push_str(&format!("X-H{i}: v{i}-{}\r\n", "a".repeat(12 + i)));
        }
        req.push_str("\r\n");
        assert_req_span_compat_parity(req.as_bytes());

        let reason = "R".repeat(pad);
        let mut resp = format!("HTTP/1.1 200 {reason}\r\nServer: marb\r\nX-Boundary:  val-{pad}  \r\n");
        for i in 0..6 {
            resp.push_str(&format!("X-R{i}: w{i}-{}\r\n", "b".repeat(14 + i)));
        }
        resp.push_str("\r\n");
        assert_resp_span_compat_parity(resp.as_bytes());
    }
}

#[test]
fn avx2_long_names_values_and_45_headers() {
    let long_name = format!("X-{}", "N".repeat(140));
    let long_val = "V".repeat(190);
    let mut raw = format!("GET /long HTTP/1.1\r\nHost: example.com\r\n{long_name}: {long_val}\r\n");
    for i in 0..42 {
        raw.push_str(&format!("X-Hdr-{i:02}: val-{i:02}-payload\r\n"));
    }
    raw.push_str("\r\n");
    let bytes = raw.as_bytes();
    assert_req_span_compat_parity(bytes);

    let mut req = RequestN::<64>::default();
    let n = parse_request(bytes, &mut req).unwrap();
    assert_eq!(n, bytes.len());
    assert_eq!(req.count, 44);
    assert_eq!(req.headers[1].name.as_slice(bytes), long_name.as_bytes());
    assert_eq!(req.headers[1].value.as_slice(bytes), long_val.as_bytes());

    // TooManyHeaders when capacity is smaller than header count
    let mut small = RequestN::<16>::default();
    assert_eq!(parse_request(bytes, &mut small), Err(Error::TooManyHeaders));
}

#[test]
fn avx2_error_and_incomplete_paths() {
    let valid = b"GET /ok HTTP/1.1\r\nHost: example.com\r\nX-A: 123456789012345678901234567890\r\nX-B: 123456789012345678901234567890\r\n\r\n";
    // Every prefix shorter than full head must be Incomplete
    for cut in 0..valid.len() {
        let mut req = RequestN::<16>::default();
        assert_eq!(parse_request(&valid[..cut], &mut req), Err(Error::Incomplete), "cut={cut}");
    }

    // Invalid name byte, invalid value byte (NUL / DEL), bare CR, empty name
    let invalids: &[&[u8]] = &[
        b"GET / HTTP/1.1\r\nHost: example.com\r\nBad Name: 12345678901234567890123456789012345678901234567890\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Val: abc\x00def1234567890123456789012345678901234567890\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Val: abc\x7fdef1234567890123456789012345678901234567890\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Val: abc\rdef1234567890123456789012345678901234567890\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com\r\n: empty-name-1234567890123456789012345678901234567890\r\n\r\n",
    ];
    for &bad in invalids {
        assert_req_span_compat_parity(bad);
        let mut req = RequestN::<16>::default();
        assert_eq!(parse_request(bad, &mut req), Err(Error::Invalid));
    }
}

#[test]
fn avx2_fused_underscore_detection_across_64b_blocks() {
    // Underscore in header name after >64 bytes must still be caught by secure parser
    let mut raw = String::from("GET /sec HTTP/1.1\r\nHost: example.com\r\n");
    for i in 0..8 {
        raw.push_str(&format!("X-Clean-{i}: value-{i}-padding-bytes\r\n"));
    }
    raw.push_str("X_Bad_Name: 1\r\n\r\n");
    let mut req = RequestN::<32>::default();
    let res = parse_request_secure_default(raw.as_bytes(), &mut req);
    assert!(matches!(res, Err(SecureError::UnderscoreInHeaderName)));

    // Clean response with >64B headers succeeds under secure parser
    let mut rraw = String::from("HTTP/1.1 200 OK\r\nContent-Length: 42\r\n");
    for i in 0..8 {
        rraw.push_str(&format!("X-Resp-{i}: value-{i}-padding-bytes\r\n"));
    }
    rraw.push_str("\r\n");
    let mut resp = ResponseN::<32>::default();
    let rres = parse_response_secure_default(rraw.as_bytes(), &mut resp).unwrap();
    let SecureResponseStatus::Complete(out) = rres else { panic!("expected complete") };
    assert_eq!(out.content_length, Some(42));

    // Clean request with >64B headers succeeds under secure parser
    let mut clean_req = String::from("GET /sec HTTP/1.1\r\nHost: example.com\r\nContent-Length: 7\r\n");
    for i in 0..8 {
        clean_req.push_str(&format!("X-Clean-{i}: value-{i}-padding-bytes\r\n"));
    }
    clean_req.push_str("\r\n");
    let mut req2 = RequestN::<32>::default();
    let res2 = parse_request_secure_default(clean_req.as_bytes(), &mut req2).unwrap();
    let SecureStatus::Complete(out2) = res2 else { panic!("expected complete") };
    assert_eq!(out2.content_length, Some(7));
}

#[test]
fn lazy_get_header_and_get_all_across_sizes() {
    let cases: &[&[u8]] = &[
        // <32B total
        b"GET / HTTP/1.1\r\nA: 1\r\n\r\n",
        // ~40B total (32..64B)
        b"GET / HTTP/1.1\r\nHost: a.co\r\nX-End: yes\r\n\r\n",
        // >128B with repeated headers and tail match
        b"GET /items HTTP/1.1\r\nHost: example.com\r\nX-Pad-1: 0123456789abcdef0123456789abcdef\r\nSet-Cookie: a=1\r\nX-Pad-2: 0123456789abcdef0123456789abcdef\r\nSet-Cookie: b=2\r\nX-Tail: ok\r\n\r\n",
    ];
    for &raw in cases {
        let (head, consumed) = parse_head(raw).unwrap();
        assert_eq!(consumed, raw.len());
        assert!(!has_folded_line(raw, &head));

        // Forbidden characters in lookup name must never match
        assert_eq!(get_header(raw, &head, b"Host: a"), None);
        assert_eq!(get_header(raw, &head, b"Host\r"), None);
        assert_eq!(get_header(raw, &head, b"Host\n"), None);
        assert_eq!(get_header(raw, &head, b"X-Missing"), None);

        // Index parity
        let idx_fast = build_header_index(raw, &head);
        let mut hdr_buf = [Header::default(); 16];
        let (idx_checked, hdrs) = index_headers(raw, &head, &mut hdr_buf).unwrap();
        assert_eq!(idx_fast, idx_checked);
        assert!(!hdrs.is_empty());
    }

    let big = cases[2];
    let (head, _) = parse_head(big).unwrap();
    assert_eq!(get_header(big, &head, b"host").unwrap().as_slice(big), b"example.com");
    assert_eq!(get_header(big, &head, b"x-tail").unwrap().as_slice(big), b"ok");
    assert_eq!(get_header_checked(big, &head, b"X-TAIL").unwrap().unwrap().as_slice(big), b"ok");
    let cookies: Vec<&[u8]> = get_all(big, &head, b"set-cookie").map(|s| s.as_slice(big)).collect();
    assert_eq!(cookies, vec![b"a=1".as_slice(), b"b=2".as_slice()]);
}

#[test]
fn uri_path_helpers_short_and_simd_lengths() {
    let mut buf = [0u8; 128];

    // Clean paths across <16B, 16B, and >32B
    for len in [1, 8, 15, 16, 17, 31, 32, 48] {
        let p = format!("/{}", "a".repeat(len));
        let b = p.as_bytes();
        assert!(is_clean_path(b), "len={len}");
        assert_eq!(percent_decode(b, &mut buf).unwrap(), NormalizedPath::Borrowed(b));
        assert_eq!(normalize_path(b, &mut buf).unwrap(), NormalizedPath::Borrowed(b));
    }

    // NUL byte rejected at short and >=16B offsets
    let nul_short = b"/abc\x00def";
    let nul_long = b"/0123456789abcdef0123456789\x00end";
    for &p in &[nul_short.as_slice(), nul_long.as_slice()] {
        assert!(!is_clean_path(p));
        assert_eq!(percent_decode(p, &mut buf), Err(PathNormError::EmbeddedNul));
        assert_eq!(normalize_path(p, &mut buf), Err(PathNormError::EmbeddedNul));
    }

    // Percent decoding and dot-segment normalization
    assert_eq!(percent_decode(b"/a%20b/0123456789abcdef%2Fc", &mut buf).unwrap(), NormalizedPath::Normalized(b"/a b/0123456789abcdef/c"));
    assert_eq!(normalize_path(b"/a//b/./c/../0123456789abcdef/d", &mut buf).unwrap(), NormalizedPath::Normalized(b"/a/b/0123456789abcdef/d"));
    assert_eq!(normalize_path(b"/a/../../etc/passwd", &mut buf), Err(PathNormError::PathTraversal));

    // Buffer too small
    let mut tiny = [0u8; 4];
    assert_eq!(percent_decode(b"/a%20bcdef", &mut tiny), Err(PathNormError::BufferTooSmall));
    assert_eq!(normalize_path(b"/a//bcdef", &mut tiny), Err(PathNormError::BufferTooSmall));
}

#[test]
fn media_type_and_unescape_guards() {
    let mt = parse_media_type(b"text/plain; charset=\"utf-8\"; x-esc=\"a\\\"b\\\\c\"").unwrap();
    assert!(mt.is_type(b"TEXT", b"PLAIN"));
    assert_eq!(mt.charset(), Some(b"utf-8".as_slice()));
    let mut out = [0u8; 16];
    assert_eq!(mt.param_unescaped(b"X-ESC", &mut out), Some(b"a\"b\\c".as_slice()));
    // Trailing unpaired backslash and too-small output buffer return None
    assert_eq!(unescape_quoted_param(b"abc\\", &mut out), None);
    let mut tiny = [0u8; 2];
    assert_eq!(unescape_quoted_param(b"a\\bc", &mut tiny), None);
}
