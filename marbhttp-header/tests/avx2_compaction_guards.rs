macro_rules! def_items { ($($it:item)*) => { $($it)* }; }
def_items! {
    use marbhttp_header::lazy::{build_header_index, get_all, get_header, get_header_checked, has_folded_line, index_headers, parse_head};
    use marbhttp_header::media::{parse_media_type, unescape_quoted_param};
    use marbhttp_header::span::{parse_request, parse_request_secure_default, parse_response, parse_response_secure_default, Error, Header, RequestN, ResponseN, SecureError, SecureResponseStatus, SecureStatus};
    use marbhttp_header::uri::{is_clean_path, normalize_path, percent_decode, NormalizedPath, PathNormError};
    use marbhttp_header::{Request as CompatRequest, Response as CompatResponse, Status, EMPTY_HEADER};

    fn assert_req_span_compat_parity(raw: &[u8]) {
        let (mut sreq, mut chdrs) = (RequestN::<64>::default(), [EMPTY_HEADER; 64]);
        let (sres, mut creq) = (parse_request(raw, &mut sreq), CompatRequest::new(&mut chdrs));
        match (sres, creq.parse(raw)) {
            (Ok(sn), Ok(Status::Complete(cn))) => {
                assert_eq!((sn, sreq.method.as_slice(raw), sreq.path.as_slice(raw), sreq.version, sreq.count), (cn, creq.method.unwrap().as_bytes(), creq.path.unwrap().as_bytes(), creq.version.unwrap(), creq.headers.len()));
                for (sh, ch) in sreq.headers[..sreq.count].iter().zip(creq.headers.iter()) { assert_eq!((sh.name.as_slice(raw), sh.value.as_slice(raw)), (ch.name.as_bytes(), ch.value)); }
            }
            (Err(Error::Incomplete), Ok(Status::Partial)) | (Err(Error::TooManyHeaders), Err(marbhttp_header::Error::TooManyHeaders)) | (Err(Error::Invalid), Err(_)) => {}
            other => panic!("span vs compat mismatch: {other:?}"),
        }
    }

    fn assert_resp_span_compat_parity(raw: &[u8]) {
        let (mut sresp, mut chdrs) = (ResponseN::<64>::default(), [EMPTY_HEADER; 64]);
        let (sres, mut cresp) = (parse_response(raw, &mut sresp), CompatResponse::new(&mut chdrs));
        match (sres, cresp.parse(raw)) {
            (Ok(sn), Ok(Status::Complete(cn))) => {
                assert_eq!((sn, sresp.version, sresp.code, sresp.reason.as_slice(raw), sresp.count), (cn, cresp.version.unwrap(), cresp.code.unwrap(), cresp.reason.unwrap().as_bytes(), cresp.headers.len()));
                for (sh, ch) in sresp.headers[..sresp.count].iter().zip(cresp.headers.iter()) { assert_eq!((sh.name.as_slice(raw), sh.value.as_slice(raw)), (ch.name.as_bytes(), ch.value)); }
            }
            (Err(Error::Incomplete), Ok(Status::Partial)) | (Err(Error::TooManyHeaders), Err(marbhttp_header::Error::TooManyHeaders)) | (Err(Error::Invalid), Err(_)) => {}
            other => panic!("resp span vs compat mismatch: {other:?}"),
        }
    }

    #[test] fn avx2_64b_boundary_crossings_request_and_response() {
        for pad in 0..68usize {
            let mut req = format!("GET /{} HTTP/1.1\r\nHost: example.com\r\nX-Boundary-Name: \t value-{pad} \t\r\n", "p".repeat(pad));
            for i in 0..6 { req.push_str(&format!("X-H{i}: v{i}-{}\r\n", "a".repeat(12 + i))); }
            req.push_str("\r\n"); assert_req_span_compat_parity(req.as_bytes());
            let mut resp = format!("HTTP/1.1 200 {}\r\nServer: marb\r\nX-Boundary:  val-{pad}  \r\n", "R".repeat(pad));
            for i in 0..6 { resp.push_str(&format!("X-R{i}: w{i}-{}\r\n", "b".repeat(14 + i))); }
            resp.push_str("\r\n"); assert_resp_span_compat_parity(resp.as_bytes());
        }
    }

    #[test] fn avx2_long_names_values_and_45_headers() {
        let (long_name, long_val) = (format!("X-{}", "N".repeat(140)), "V".repeat(190));
        let mut raw = format!("GET /long HTTP/1.1\r\nHost: example.com\r\n{long_name}: {long_val}\r\n");
        for i in 0..42 { raw.push_str(&format!("X-Hdr-{i:02}: val-{i:02}-payload\r\n")); }
        raw.push_str("\r\n"); let bytes = raw.as_bytes();
        assert_req_span_compat_parity(bytes);
        let (mut req, mut small) = (RequestN::<64>::default(), RequestN::<16>::default());
        assert_eq!(parse_request(bytes, &mut req).unwrap(), bytes.len());
        assert_eq!((req.count, req.headers[1].name.as_slice(bytes), req.headers[1].value.as_slice(bytes)), (44, long_name.as_bytes(), long_val.as_bytes()));
        assert_eq!(parse_request(bytes, &mut small), Err(Error::TooManyHeaders));
    }

    #[test] fn avx2_error_and_incomplete_paths() {
        let valid = b"GET /ok HTTP/1.1\r\nHost: example.com\r\nX-A: 123456789012345678901234567890\r\nX-B: 123456789012345678901234567890\r\n\r\n";
        for cut in 0..valid.len() { let mut req = RequestN::<16>::default(); assert_eq!(parse_request(&valid[..cut], &mut req), Err(Error::Incomplete), "cut={cut}"); }
        for bad in [
            b"GET / HTTP/1.1\r\nHost: example.com\r\nBad Name: 12345678901234567890123456789012345678901234567890\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Val: abc\x00def1234567890123456789012345678901234567890\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Val: abc\x7fdef1234567890123456789012345678901234567890\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Val: abc\rdef1234567890123456789012345678901234567890\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: example.com\r\n: empty-name-1234567890123456789012345678901234567890\r\n\r\n",
        ] { assert_req_span_compat_parity(bad); let mut req = RequestN::<16>::default(); assert_eq!(parse_request(bad, &mut req), Err(Error::Invalid)); }
    }

    #[test] fn avx2_fused_underscore_detection_across_64b_blocks() {
        let pad_hdrs = |pfx: &str, name: &str, tail: &str| { let mut s = String::from(pfx); for i in 0..8 { s.push_str(&format!("{name}-{i}: value-{i}-padding-bytes\r\n")); } s.push_str(tail); s };
        let raw = pad_hdrs("GET /sec HTTP/1.1\r\nHost: example.com\r\n", "X-Clean", "X_Bad_Name: 1\r\n\r\n");
        let (mut req, mut resp, mut req2) = (RequestN::<32>::default(), ResponseN::<32>::default(), RequestN::<32>::default());
        assert!(matches!(parse_request_secure_default(raw.as_bytes(), &mut req), Err(SecureError::UnderscoreInHeaderName)));
        let rraw = pad_hdrs("HTTP/1.1 200 OK\r\nContent-Length: 42\r\n", "X-Resp", "\r\n");
        let SecureResponseStatus::Complete(out) = parse_response_secure_default(rraw.as_bytes(), &mut resp).unwrap() else { panic!("expected complete") };
        assert_eq!(out.content_length, Some(42));
        let clean_req = pad_hdrs("GET /sec HTTP/1.1\r\nHost: example.com\r\nContent-Length: 7\r\n", "X-Clean", "\r\n");
        let SecureStatus::Complete(out2) = parse_request_secure_default(clean_req.as_bytes(), &mut req2).unwrap() else { panic!("expected complete") };
        assert_eq!(out2.content_length, Some(7));
    }

    #[test] fn lazy_get_header_and_get_all_across_sizes() {
        let cases: &[&[u8]] = &[
            b"GET / HTTP/1.1\r\nA: 1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.co\r\nX-End: yes\r\n\r\n",
            b"GET /items HTTP/1.1\r\nHost: example.com\r\nX-Pad-1: 0123456789abcdef0123456789abcdef\r\nSet-Cookie: a=1\r\nX-Pad-2: 0123456789abcdef0123456789abcdef\r\nSet-Cookie: b=2\r\nX-Tail: ok\r\n\r\n",
        ];
        for &raw in cases {
            let (head, consumed) = parse_head(raw).unwrap();
            assert_eq!(consumed, raw.len()); assert!(!has_folded_line(raw, &head));
            for bad in [b"Host: a".as_slice(), b"Host\r", b"Host\n", b"X-Missing"] { assert_eq!(get_header(raw, &head, bad), None); }
            let (idx_fast, mut hdr_buf) = (build_header_index(raw, &head), [Header::default(); 16]);
            let (idx_checked, hdrs) = index_headers(raw, &head, &mut hdr_buf).unwrap();
            assert_eq!(idx_fast, idx_checked); assert!(!hdrs.is_empty());
        }
        let big = cases[2]; let (head, _) = parse_head(big).unwrap();
        assert_eq!((get_header(big, &head, b"host").unwrap().as_slice(big), get_header(big, &head, b"x-tail").unwrap().as_slice(big), get_header_checked(big, &head, b"X-TAIL").unwrap().unwrap().as_slice(big)), (b"example.com".as_slice(), b"ok".as_slice(), b"ok".as_slice()));
        assert_eq!(get_all(big, &head, b"set-cookie").map(|s| s.as_slice(big)).collect::<Vec<_>>(), vec![b"a=1".as_slice(), b"b=2".as_slice()]);
    }

    #[test] fn uri_path_helpers_short_and_simd_lengths() {
        let (mut buf, mut tiny) = ([0u8; 128], [0u8; 4]);
        for len in [1, 8, 15, 16, 17, 31, 32, 48] {
            let p = format!("/{}", "a".repeat(len)); let b = p.as_bytes();
            assert!(is_clean_path(b), "len={len}");
            assert_eq!(percent_decode(b, &mut buf).unwrap(), NormalizedPath::Borrowed(b));
            assert_eq!(normalize_path(b, &mut buf).unwrap(), NormalizedPath::Borrowed(b));
        }
        for p in [b"/abc\x00def".as_slice(), b"/0123456789abcdef0123456789\x00end"] { assert!(!is_clean_path(p) && percent_decode(p, &mut buf) == Err(PathNormError::EmbeddedNul) && normalize_path(p, &mut buf) == Err(PathNormError::EmbeddedNul)); }
        assert_eq!(percent_decode(b"/a%20b/0123456789abcdef%2Fc", &mut buf).unwrap(), NormalizedPath::Normalized(b"/a b/0123456789abcdef/c"));
        assert_eq!(normalize_path(b"/a//b/./c/../0123456789abcdef/d", &mut buf).unwrap(), NormalizedPath::Normalized(b"/a/b/0123456789abcdef/d"));
        assert_eq!((normalize_path(b"/a/../../etc/passwd", &mut buf), percent_decode(b"/a%20bcdef", &mut tiny)), (Err(PathNormError::PathTraversal), Err(PathNormError::BufferTooSmall)));
        assert_eq!(normalize_path(b"/a//bcdef", &mut tiny), Err(PathNormError::BufferTooSmall));
    }

    #[test] fn media_type_and_unescape_guards() {
        let (mt, mut out, mut tiny) = (parse_media_type(b"text/plain; charset=\"utf-8\"; x-esc=\"a\\\"b\\\\c\"").unwrap(), [0u8; 16], [0u8; 2]);
        assert!(mt.is_type(b"TEXT", b"PLAIN"));
        assert_eq!((mt.charset(), mt.param_unescaped(b"X-ESC", &mut out), unescape_quoted_param(b"a\\bc", &mut tiny)), (Some(b"utf-8".as_slice()), Some(b"a\"b\\c".as_slice()), None));
        assert_eq!(unescape_quoted_param(b"abc\\", &mut out), None);
    }
}
