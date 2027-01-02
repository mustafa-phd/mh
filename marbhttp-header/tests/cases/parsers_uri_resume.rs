use marbhttp_header::{
    auth::{parse_authorization, parse_challenges, AuthScheme, Credentials},
    classify_known_header,
    cors::{parse_allow_origin, parse_origin, parse_request_method, AccessControlAllowOrigin, CorsMethod, Origin},
    forwarded::{parse_forwarded, resolve_x_forwarded_for_client, NodeId},
    is_connection_option, is_protected_forwarding_header,
    lazy::{build_header_index, get_header, parse_head},
    media::{parse_accept_encoding, parse_media_type, unescape_quoted_param, AcceptEncoding, MediaError, MediaType},
    span::{self, Error as SpanError, Header as SpanHeader, ParseCursor, Request as SpanRequest, Response as SpanResponse, SecureConfig, SecureError, SecureStatus},
    uri::{is_clean_path, normalize_path, parse_authority_bytes, parse_target_bytes, percent_decode, HostKind, NormalizedPath, PathNormError},
    KnownHeader, Method,
};
use marbhttp_header_secure::RequestMethod;
#[test]
fn reexports_method_conversions_and_protected_forwarding() {
    assert_eq!(
        (
            parse_origin(b"null").unwrap(),
            parse_allow_origin(b"*").unwrap(),
            parse_forwarded(b"for=192.0.2.1;proto=https").next().unwrap().unwrap().for_node.unwrap().id,
            resolve_x_forwarded_for_client(b"192.0.2.1, 198.51.100.1", 1).unwrap()
        ),
        (Origin::Null, AccessControlAllowOrigin::Any, NodeId::Ipv4(b"192.0.2.1"), Some(b"192.0.2.1".as_slice()))
    );
    assert!(matches!(parse_authorization(b"Bearer tok123").unwrap(), Credentials::Bearer(b"tok123")));
    assert_eq!(
        (parse_challenges(b"Basic realm=\"r\"").next().unwrap().unwrap().scheme, classify_known_header(b"X-Forwarded-Host"), RequestMethod::from(Method::Head), RequestMethod::from(Method::Connect)),
        (AuthScheme::Basic, Some(KnownHeader::XForwardedHost), RequestMethod::Head, RequestMethod::Connect)
    );
    for m in [Method::Get, Method::Post, Method::Put, Method::Delete, Method::Options, Method::Trace, Method::Patch] {
        assert_eq!(RequestMethod::from(m), RequestMethod::Other);
    }
    for m in [Method::Get, Method::Head, Method::Post, Method::Put, Method::Delete, Method::Connect, Method::Options, Method::Trace, Method::Patch] {
        let cm = CorsMethod::from(m);
        assert_eq!((parse_request_method(m.as_bytes()).unwrap(), Method::try_from(cm).unwrap()), (cm, m));
    }
    assert_eq!(Method::try_from(CorsMethod::Other(b"PROPFIND")), Err(marbhttp_header::cors::CorsError::InvalidMethod));
    assert!(is_connection_option(b"keep-alive, x-forwarded-for", b"X-Forwarded-For") && is_protected_forwarding_header(b"X-Forwarded-For"));
    for h in [b"Forwarded".as_slice(), b"forwarded", b"X-Forwarded-For", b"x-forwarded-for", b"X-Forwarded-Host", b"X-FORWARDED-HOST", b"X-Forwarded-Proto", b"x-forwarded-proto"] {
        assert!(is_protected_forwarding_header(h), "expected protected: {:?}", core::str::from_utf8(h));
    }
    for h in [b"".as_slice(), b"Host", b"Via", b"X-Forwarded-By", b"Connection", b"X-Custom"] {
        assert!(!is_protected_forwarding_header(h), "unexpected protected: {:?}", core::str::from_utf8(h));
    }
}
#[test]
fn accept_encoding_bitmask_weights_and_rejections() {
    let (empty, ae, xg, rej) = (
        parse_accept_encoding(b"").unwrap(),
        AcceptEncoding::parse(b"GZIP, Br;q=0.9, ZStd;Q=0.800, deflate; q=0.5, identity;q=1.000").unwrap(),
        parse_accept_encoding(b"compress, X-GZip;q=1., lz4;q=0.2").unwrap(),
        parse_accept_encoding(b"*, gzip;q=0, br;q=0.000, deflate;q=0.").unwrap(),
    );
    assert_eq!((empty.bits(), empty.rejected_bits(), empty.accepts_identity(), parse_accept_encoding(b"  \t , , ").unwrap()), (0, 0, true, empty));
    assert!(
        ae.gzip()
            && ae.br()
            && ae.zstd()
            && ae.deflate()
            && ae.identity()
            && !ae.wildcard()
            && ae.accepts(AcceptEncoding::GZIP | AcceptEncoding::BR | AcceptEncoding::ZSTD | AcceptEncoding::DEFLATE)
            && ae.accepts_identity()
    );
    assert!(
        xg.gzip()
            && !xg.br()
            && !xg.zstd()
            && !xg.deflate()
            && rej.wildcard()
            && !rej.gzip()
            && !rej.br()
            && !rej.deflate()
            && rej.is_rejected(AcceptEncoding::GZIP)
            && rej.is_rejected(AcceptEncoding::BR)
            && rej.is_rejected(AcceptEncoding::DEFLATE)
    );
    assert!(!rej.accepts(AcceptEncoding::GZIP) && !rej.accepts(AcceptEncoding::BR) && !rej.accepts(AcceptEncoding::DEFLATE) && rej.accepts(AcceptEncoding::ZSTD) && rej.accepts_identity());
    for raw in [b"gzip, gzip;q=0".as_slice(), b"gzip;q=0, gzip"] {
        let d = parse_accept_encoding(raw).unwrap();
        assert!(!d.gzip() && d.is_rejected(AcceptEncoding::GZIP));
    }
    for (raw, exp) in [(b"identity;q=0".as_slice(), false), (b"*;q=0", false), (b"gzip, *;q=0", false), (b"identity;q=0.001, *;q=0", true)] {
        assert_eq!(parse_accept_encoding(raw).unwrap().accepts_identity(), exp);
    }
    let mut merged = parse_accept_encoding(b"gzip, br").unwrap();
    merged.merge(parse_accept_encoding(b"zstd, gzip;q=0").unwrap());
    assert!(!merged.gzip() && merged.is_rejected(AcceptEncoding::GZIP) && merged.br() && merged.zstd());
    for (err, cases) in [(MediaError::InvalidWeight, "gzip;q=2|gzip;q=1.001|gzip;q=1.0000|gzip;q=0.0000|gzip;q=|gzip;q=abc|gzip;level=5|gzip;q = 0.5"), (MediaError::InvalidAcceptEncoding, "gzip br|;q=0.5|gzip/br")] {
        for bad in cases.split('|') {
            assert_eq!(parse_accept_encoding(bad.as_bytes()), Err(err), "expected error for {bad:?}");
        }
    }
    assert_eq!((parse_accept_encoding(b"gzip;q=1.5"), parse_accept_encoding(b"gzip br")), (Err(MediaError::InvalidWeight), Err(MediaError::InvalidAcceptEncoding)));
}
#[test]
fn content_type_media_type_and_params_iter() {
    let (plain, html, mp, mut unesc) = (
        MediaType::parse(b"  text/plain  ").unwrap(),
        parse_media_type(b"text/html; charset=UTF-8").unwrap(),
        parse_media_type(br#"multipart/form-data; ; boundary="----WebKit;Form=123"; note="a\"b\\c"; CHARSET="utf-8" ; "#).unwrap(),
        [0u8; 32],
    );
    assert_eq!(
        (plain.ty, plain.subtype, plain.is_type(b"TEXT", b"Plain"), plain.is_type(b"text", b"html"), plain.charset(), plain.boundary(), plain.params().next()),
        (b"text".as_slice(), b"plain".as_slice(), true, false, None, None, None)
    );
    assert_eq!((html.ty, html.subtype, html.charset(), html.boundary(), mp.is_type(b"multipart", b"form-data")), (b"text".as_slice(), b"html".as_slice(), Some(b"UTF-8".as_slice()), None, true));
    assert_eq!((mp.boundary(), mp.charset(), mp.param(b"NOTE"), mp.param(b"missing")), (Some(b"----WebKit;Form=123".as_slice()), Some(b"utf-8".as_slice()), Some(br#"a\"b\\c"#.as_slice()), None));
    let mut it = mp.params();
    assert_eq!(
        (it.next(), it.next(), it.next(), it.next(), it.next(), parse_media_type(b"application/octet-stream; name=\"\"").unwrap().param(b"name")),
        (Some((b"boundary".as_slice(), b"----WebKit;Form=123".as_slice())), Some((b"note".as_slice(), br#"a\"b\\c"#.as_slice())), Some((b"CHARSET".as_slice(), b"utf-8".as_slice())), None, None, Some(b"".as_slice()))
    );
    assert_eq!(mp.param_unescaped(b"NOTE", &mut unesc), Some(b"a\"b\\c".as_slice()));
    assert_eq!(mp.param_unescaped(b"CHARSET", &mut unesc[..0]), Some(b"utf-8".as_slice()));
    assert_eq!(unescape_quoted_param(br#"a\"b"#, &mut unesc[..2]), None);
    assert_eq!(unescape_quoted_param(br#"a\"#, &mut unesc), None);
    for (err, cases) in [
        (MediaError::InvalidMediaType, "|text|text/|/html|text / html|text/html extra"),
        (
            MediaError::InvalidParameter,
            concat!(
                "text/html; charset=|text/html; charset = utf-8|text/html; charset=\"unterminated|",
                "text/html; charset=\"bad\x00nul\"|text/html; charset=\"bad\x7fdel\"|",
                "text/html; charset=\"bad\\\x00\"|text/html; charset=\"trailing\\|text/html; a=1 b=2|text/html; =val"
            ),
        ),
    ] {
        for bad in cases.split('|') {
            assert_eq!(parse_media_type(bad.as_bytes()), Err(err), "expected error for {bad:?}");
        }
    }
    assert_eq!((parse_media_type(b"text"), parse_media_type(b"text/html; charset=\"unterminated")), (Err(MediaError::InvalidMediaType), Err(MediaError::InvalidParameter)));
}
#[test]
fn uri_path_normalization_and_percent_decoding() {
    let mut out = [0u8; 256];
    for clean in [b"/".as_slice(), b"/a", b"/api/v1", b"/api/v1/items/42", b"/.well-known/acme-challenge/token-12345", b"/a..b/c.d/..hidden/.env", b"/0123456789abcdef/0123456789abcdef/end"] {
        assert!(is_clean_path(clean), "expected clean: {:?}", core::str::from_utf8(clean));
        let norm = normalize_path(clean, &mut out[..0]).unwrap();
        assert!(norm.is_borrowed() && norm.as_bytes() == clean && norm.as_bytes().as_ptr() == clean.as_ptr());
        let dec = percent_decode(clean, &mut out[..0]).unwrap();
        assert!(dec.is_borrowed() && dec.as_bytes().as_ptr() == clean.as_ptr());
    }
    assert_eq!((percent_decode(b"", &mut out[..0]).unwrap(), is_clean_path(b""), is_clean_path(b"relative/path")), (NormalizedPath::Borrowed(b""), false, false));
    for dirty in [b"/012345//789".as_slice(), b"/0123456//89", b"/0123456789abcd//ef", b"/0123456789abcde//f", b"/0123456789abcde/.", b"/0123456789abcde/..", b"/0123456789abcde/../x", b"/0123456789abcde/./x"] {
        assert!(!is_clean_path(dirty) && !normalize_path(dirty, &mut out).unwrap().is_borrowed());
    }
    for &(inp, exp) in &[
        ("//a///b", "/a/b"),
        ("///", "/"),
        ("/a///", "/a/"),
        ("/a/./b", "/a/b"),
        ("/a/b/.", "/a/b/"),
        ("/a/b/..", "/a/"),
        ("/a/..", "/"),
        ("/.", "/"),
        ("/a/b/c/../../d", "/a/d"),
        ("/a%20b/c%2Dd", "/a b/c-d"),
        ("/a/%2e%2e/b", "/b"),
        ("/a/%2E/b", "/a/b"),
        ("/a%2fb", "/a/b"),
        ("/a%2Fb%2f..%2Fc", "/a/c"),
        ("/a/..hidden/./file", "/a/..hidden/file"),
        ("/a/b//c/../", "/a/b/"),
        ("/0123456789abcdef/0123456789abcdef/seg/../end", "/0123456789abcdef/0123456789abcdef/end"),
        ("/0123456789abcdef/0123456789abcdef/foo%20bar", "/0123456789abcdef/0123456789abcdef/foo bar"),
    ] {
        let norm = normalize_path(inp.as_bytes(), &mut out).unwrap();
        assert!(!norm.is_borrowed() && norm.as_bytes() == exp.as_bytes(), "input={inp:?}");
    }
    assert_eq!(normalize_path(b"/a/..", &mut out[..2]).unwrap().as_bytes(), b"/");
    assert_eq!(normalize_path(b"/aaaaaaaaaa/..", &mut out[..2]), Err(PathNormError::BufferTooSmall));
    assert_eq!(normalize_path(b"/aaaaaaaaaa/..", &mut out[..16]).unwrap().as_bytes(), b"/");
    for trav in [b"/..".as_slice(), b"/../../../etc/passwd", b"/a/b/../../..", b"/%2e%2e/secret", b"/a/b/%2e%2e/%2e%2e/%2e%2e"] {
        assert_eq!(normalize_path(trav, &mut out), Err(PathNormError::PathTraversal), "expected PathTraversal for {:?}", core::str::from_utf8(trav));
    }
    let (deep_clean, deep_norm, ok_256, mut big) = (b"/a".repeat(257), [b"/a".repeat(257).as_slice(), b"/."].concat(), b"/a".repeat(256), vec![0u8; 1024]);
    assert!(
        normalize_path(&deep_clean, &mut big) == Err(PathNormError::PathTooDeep) && normalize_path(&deep_norm, &mut big) == Err(PathNormError::PathTooDeep) && normalize_path(&ok_256, &mut big).unwrap().is_borrowed()
    );
    assert_eq!(percent_decode(b"/0123456789abcdef/0123456789abcdef/hello%20world", &mut out).unwrap().as_bytes(), b"/0123456789abcdef/0123456789abcdef/hello world");
    let dec = percent_decode(b"hello%20world%21%c3%a9", &mut out).unwrap();
    assert!(!dec.is_borrowed() && dec.as_bytes() == b"hello world!\xc3\xa9");
    for nul_case in [b"/\0".as_slice(), b"/a\0b", b"/0123456789abcdef\0tail", b"/a//b\0c", b"/a%00b", b"/0123456789abcdef%00"] {
        assert!(!is_clean_path(nul_case) && normalize_path(nul_case, &mut out) == Err(PathNormError::EmbeddedNul) && percent_decode(nul_case, &mut out) == Err(PathNormError::EmbeddedNul));
    }
    for bad_hex in [b"/%".as_slice(), b"/%2", b"/%ZZ", b"/%2g", b"/%g2", b"/a%20%"] {
        assert!(normalize_path(bad_hex, &mut out) == Err(PathNormError::InvalidPercentEncoding) && percent_decode(bad_hex, &mut out) == Err(PathNormError::InvalidPercentEncoding));
    }
    assert!(
        normalize_path(b"", &mut out) == Err(PathNormError::Empty)
            && normalize_path(b"no/leading/slash", &mut out) == Err(PathNormError::InvalidPath)
            && normalize_path(b"/a//b/c", &mut out[..3]) == Err(PathNormError::BufferTooSmall)
            && percent_decode(b"abc%20def", &mut out[..4]) == Err(PathNormError::BufferTooSmall)
    );
}
#[test]
fn resumable_parsers_preserve_progress_without_rescanning_byte_zero() {
    fn poison_prefix(raw: &[u8], committed: usize) -> Vec<u8> {
        let mut p = raw.to_vec();
        p[..committed].fill(0);
        p
    }
    let (raw_req, mut req, mut cur) = (b"GET /api/v1/orders HTTP/1.1\r\nHost: api.example.com\r\nX-One: alpha\r\nX-Two: beta\r\n\r\n", SpanRequest::default(), ParseCursor::new());
    assert!(cur.is_fresh() && span::parse_request_resume(&raw_req[..b"GET /api/v1/orders HTTP/1.1\r\nHost: api.example.com\r\nX-One: alpha\r\nX-Tw".len()], &mut req, &mut cur) == Err(SpanError::Incomplete));
    let committed = cur.offset();
    assert!(!cur.is_fresh() && cur.header_count() == 2 && req.count == 2 && committed == b"GET /api/v1/orders HTTP/1.1\r\nHost: api.example.com\r\nX-One: alpha\r\n".len());
    let exp_prefix = (b"GET".as_slice(), b"/api/v1/orders".as_slice(), (b"Host".as_slice(), b"api.example.com".as_slice()), (b"X-One".as_slice(), b"alpha".as_slice()));
    assert_eq!((req.method_slice(raw_req), req.path_slice(raw_req), req.header_slice(raw_req, 0), req.header_slice(raw_req, 1)), exp_prefix);
    let poisoned = poison_prefix(raw_req, committed);
    assert_eq!(span::parse_request_resume(&poisoned, &mut req, &mut cur), Ok(raw_req.len()));
    assert!(cur.is_fresh() && req.count == 3 && req.header_slice(&poisoned, 2) == (b"X-Two".as_slice(), b"beta".as_slice()));
    assert_eq!((req.method_slice(raw_req), req.path_slice(raw_req), req.header_slice(raw_req, 0), req.header_slice(raw_req, 1)), exp_prefix);
    let (raw_hdrs, mut hs, mut hcur) = (b"Host: api.example.com\r\nX-One: alpha\r\nX-Two: beta\r\n\r\n", [SpanHeader::default(); 8], ParseCursor::new());
    assert_eq!(span::parse_headers_resume(&raw_hdrs[..b"Host: api.example.com\r\nX-One: alpha\r\nX-Two: be".len()], &mut hs, &mut hcur), Err(SpanError::Incomplete));
    let hc = hcur.offset();
    assert_eq!((hcur.header_count(), hc), (2, b"Host: api.example.com\r\nX-One: alpha\r\n".len()));
    let ph = poison_prefix(raw_hdrs, hc);
    assert_eq!(span::parse_headers_resume(&ph, &mut hs, &mut hcur), Ok((raw_hdrs.len(), 3)));
    assert!(hcur.is_fresh() && (hs[2].name.as_slice(&ph), hs[2].value.as_slice(&ph)) == (b"X-Two".as_slice(), b"beta".as_slice()));
    let (raw_resp, mut resp, mut rcur) = (b"HTTP/1.1 200 OK\r\nServer: marb\r\nContent-Length: 0\r\n\r\n", SpanResponse::default(), ParseCursor::new());
    assert_eq!(span::parse_response_resume(&raw_resp[..b"HTTP/1.1 200 OK\r\nServer: marb\r\nContent-Len".len()], &mut resp, &mut rcur), Err(SpanError::Incomplete));
    let rc = rcur.offset();
    assert_eq!((resp.code, rcur.header_count(), rc), (200, 1, b"HTTP/1.1 200 OK\r\nServer: marb\r\n".len()));
    let pr = poison_prefix(raw_resp, rc);
    assert_eq!(span::parse_response_resume(&pr, &mut resp, &mut rcur), Ok(raw_resp.len()));
    assert!(rcur.is_fresh() && (resp.code, resp.count) == (200, 2) && resp.header_slice(&pr, 1) == (b"Content-Length".as_slice(), b"0".as_slice()));
    let (mut sreq, mut scur, cfg) = (SpanRequest::default(), ParseCursor::new(), SecureConfig::default());
    assert_eq!(span::parse_request_secure_resume(&raw_req[..b"GET /api/v1".len()], &mut sreq, &mut scur, &cfg), Ok(SecureStatus::Partial));
    let off_a = scur.offset();
    assert!(
        !scur.is_fresh()
            && off_a > 0
            && span::parse_request_secure_resume(&raw_req[..b"GET /api/v1/orders HTTP/1.1\r\nHost: api.example.com\r\n".len()], &mut sreq, &mut scur, &cfg) == Ok(SecureStatus::Partial)
            && scur.offset() > off_a
            && scur.header_count() == 1
    );
    let Ok(SecureStatus::Complete(out)) = span::parse_request_secure_resume(raw_req, &mut sreq, &mut scur, &cfg) else {
        panic!("expected Complete");
    };
    assert!(scur.is_fresh() && (out.consumed, out.header_count) == (raw_req.len(), 3));
}
#[test]
fn resumable_leading_bare_lf_rejected_under_strict_crlf() {
    let cfg = SecureConfig::default().with_max_leading_empty_lines(2);
    for raw in [b"\nGET / HTTP/1.1\r\nHost: a\r\n\r\n".as_slice(), b"\r\n\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", b"\n\nGET / HTTP/1.1\r\nHost: a\r\n\r\n"] {
        for split in 1..raw.len() {
            let (mut req, mut cur) = (SpanRequest::default(), ParseCursor::new());
            assert_eq!(
                (span::parse_request_secure_resume(&raw[..split], &mut req, &mut cur, &cfg), span::parse_request_secure_resume(raw, &mut req, &mut cur, &cfg)),
                (Ok(SecureStatus::Partial), Err(SecureError::BareLineEnding)),
                "split={split} raw={raw:?}"
            );
        }
    }
}
#[test]
fn uri_long_regname_and_full_ipv6_and_lazy_avx2_paths() {
    let (long_host, abs, full_v6, raw) = (
        b"very-long-subdomain-label-one.api-gateway-cluster-two.example.com",
        b"https://very-long-subdomain-label-one.api-gateway-cluster-two.example.com:8443/v1/items?k=v",
        b"[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:8080",
        b"GET /items HTTP/1.1\r\nHost: very-long-first-line-hostname.example.com\r\nUser-Agent: marbhttp-test-agent/1.0\r\nContent-Length: 42\r\nConnection: keep-alive\r\nX-Custom: abc\r\n\r\n",
    );
    let (auth, av6, (head, consumed), mut hs) = (parse_authority_bytes(long_host).unwrap(), parse_authority_bytes(full_v6).unwrap(), parse_head(raw).unwrap(), [SpanHeader::default(); 8]);
    assert_eq!(
        (auth.kind, auth.port, auth.host.as_slice(long_host), parse_target_bytes(abs).unwrap().authority.unwrap().port, av6.kind, av6.port),
        (HostKind::RegName, None, long_host.as_slice(), Some(8443), HostKind::Ipv6, Some(8080))
    );
    assert_eq!(
        (consumed, get_header(raw, &head, b"host").unwrap().as_slice(raw), get_header(raw, &head, b"x-custom").unwrap().as_slice(raw), get_header(raw, &head, b"host:bad")),
        (raw.len(), b"very-long-first-line-hostname.example.com".as_slice(), b"abc".as_slice(), None)
    );
    let (idx, (vidx, active)) = (build_header_index(raw, &head), head.index_headers(raw, &mut hs).unwrap());
    assert_eq!(
        (idx, head.get_indexed(raw, &idx, active, KnownHeader::Host), head.get_indexed(raw, &idx, active, KnownHeader::ContentLength), head.get_indexed(raw, &idx, active, KnownHeader::Connection)),
        (vidx, Some(b"very-long-first-line-hostname.example.com".as_slice()), Some(b"42".as_slice()), Some(b"keep-alive".as_slice()))
    );
}
#[test]
fn lazy_and_span_incomplete_request_framing_boundaries() {
    use marbhttp_header::{Request, Status, EMPTY_HEADER};
    let cfg = SecureConfig::default();
    for path_len in 16usize..64 {
        let mut req = b"GET /".to_vec();
        req.resize(req.len() + path_len, b'a');
        req.extend_from_slice(b" HTTP/1.1\r\n");
        assert_eq!(parse_head(&req), Err(SpanError::Incomplete), "path_len={path_len}");
        let mut hdrs = [EMPTY_HEADER; 8];
        let mut hreq = Request::new(&mut hdrs);
        assert_eq!(hreq.parse(&req), Ok(Status::Partial), "path_len={path_len}");
        let (mut sreq, mut cur) = (SpanRequest::default(), ParseCursor::new());
        assert_eq!(span::parse_request(&req, &mut sreq), Err(SpanError::Incomplete));
        assert_eq!(span::parse_request_secure(&req, &mut sreq, &cfg), Ok(SecureStatus::Partial));
        assert_eq!(span::parse_request_resume(&req, &mut sreq, &mut cur), Err(SpanError::Incomplete));
        assert_eq!(parse_head(&req[..req.len() - 1]), Err(SpanError::Incomplete));
        let mut plus_cr = req.clone();
        plus_cr.push(b'\r');
        assert_eq!(parse_head(&plus_cr), Err(SpanError::Incomplete));
        let mut complete = req;
        complete.extend_from_slice(b"\r\n");
        let (head, consumed) = parse_head(&complete).unwrap();
        assert_eq!((head.headers_start, consumed), (head.headers_end, complete.len()));
    }
}
#[test]
fn non_200_response_status_lines_and_headers() {
    use marbhttp_header::{span::SecureResponseStatus, Response, Status, EMPTY_HEADER};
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
        assert_eq!((resp.code, resp.reason, resp.headers.len()), (Some(code), Some(reason), nhdr));
        let mut sresp = SpanResponse::default();
        let scons = span::parse_response(raw, &mut sresp).unwrap();
        assert_eq!((sresp.code, sresp.reason_slice(raw), sresp.count, scons), (code, reason.as_bytes(), nhdr, consumed));
        let mut sec_resp = SpanResponse::default();
        if raw.get(12) == Some(&b' ') {
            let Ok(SecureResponseStatus::Complete(sec)) = span::parse_response_secure(raw, &mut sec_resp, &cfg) else {
                panic!("expected Complete");
            };
            assert_eq!((sec_resp.code, sec.consumed), (code, consumed));
        } else {
            assert_eq!(span::parse_response_secure(raw, &mut sec_resp, &cfg), Err(SecureError::Parse(marbhttp_header::span::ParseError::Invalid)));
            let opt_cfg = cfg.with_allow_missing_reason_sp(true);
            let Ok(SecureResponseStatus::Complete(sec)) = span::parse_response_secure(raw, &mut sec_resp, &opt_cfg) else {
                panic!("expected Complete with allow_missing_reason_sp");
            };
            assert_eq!((sec_resp.code, sec.consumed), (code, consumed));
        }
    }
    for bad in [b"HTTP/1.1 99 Too Short\r\n\r\n".as_slice(), b"HTTP/1.1 abc Bad\r\n\r\n", b"HTTP/1.1 2000 Too Long\r\n\r\n"] {
        let mut hdrs = [EMPTY_HEADER; 8];
        let mut resp = Response::new(&mut hdrs);
        assert_eq!(resp.parse(bad), Err(marbhttp_header::Error::Status));
    }
}
#[test]
fn uri_short_paths_long_hosts_ipv6_and_ports() {
    use marbhttp_header::uri::TargetForm;
    for &(raw, path, query) in &[
        (b"/".as_slice(), b"/".as_slice(), None),
        (b"/a", b"/a", None),
        (b"/health", b"/health", None),
        (b"/a?b=1", b"/a", Some(b"b=1".as_slice())),
        (b"/a?", b"/a", Some(b"".as_slice())),
        (b"/?x", b"/", Some(b"x".as_slice())),
    ] {
        let t = parse_target_bytes(raw).unwrap();
        assert_eq!((t.form, t.path_slice(raw), t.query_slice(raw)), (TargetForm::Origin, Some(path), query));
    }
    for bad in [b"/a\x01b".as_slice(), b"/a?b\x7fc", b"/v1/items?a\xe61&b=2&empty=&flag", b"/evil.com\\@good.com"] {
        assert_eq!(parse_target_bytes(bad), Err(SecureError::MalformedRequestTarget));
    }
    let t = parse_target_bytes(b"/v1/items?a=1&b=2&e@mpty=&flag").unwrap();
    assert_eq!((t.path_slice(b"/v1/items?a=1&b=2&e@mpty=&flag"), t.query_slice(b"/v1/items?a=1&b=2&e@mpty=&flag")), (Some(b"/v1/items".as_slice()), Some(b"a=1&b=2&e@mpty=&flag".as_slice())));
    for &(raw, scheme, host, port, path, query) in &[
        (b"https://api.production.example.com:8443/v1/items?k=v".as_slice(), b"https".as_slice(), b"api.production.example.com".as_slice(), Some(8443u16), b"/v1/items".as_slice(), Some(b"k=v".as_slice())),
        (b"http://very-long-service-name.internal.cluster.local/status", b"http", b"very-long-service-name.internal.cluster.local", None, b"/status", None),
        (b"http://[2001:db8::1]:8080/health?check=full", b"http", b"[2001:db8::1]", Some(8080), b"/health", Some(b"check=full")),
        (b"http://[::1]/", b"http", b"[::1]", None, b"/", None),
    ] {
        let t = parse_target_bytes(raw).unwrap();
        assert_eq!((t.form, t.scheme_slice(raw), t.host_slice(raw), t.port(), t.path_slice(raw), t.query_slice(raw)), (TargetForm::Absolute, Some(scheme), Some(host), port, Some(path), query));
    }
    for &(raw, exp) in &[
        (b"http://example.com:80/a".as_slice(), Some(80u16)),
        (b"http://example.com:65535/a", Some(65535)),
        (b"http://example.com:0080/a", Some(80)),
        (b"http://example.com:/a", None),
        (b"https://example.com:8443/api/v1?x=1", Some(8443)),
    ] {
        assert_eq!(span::uri::parse_target(raw, span::Span { off: 0, len: raw.len() as u32 }).unwrap().authority.unwrap().port, exp);
    }
    for bad in [b"http://api.production.example.com\x01/v1".as_slice(), b"http://example.com:65536/a", b"http://example.com:80a0/a", b"http://[2001:db8::1/a"] {
        assert_eq!(parse_target_bytes(bad), Err(SecureError::MalformedRequestTarget), "expected err for {:?}", core::str::from_utf8(bad));
    }
}
#[test]
fn resumable_two_chunk_path_ok_connect_and_underscore_headers() {
    let cfg = SecureConfig::default();
    let two_chunk = |raw: &[u8], split: usize| {
        let (mut sreq, mut cur) = (SpanRequest::default(), ParseCursor::new());
        assert_eq!(span::parse_request_secure_resume(&raw[..split], &mut sreq, &mut cur, &cfg), Ok(SecureStatus::Partial));
        (span::parse_request_secure_resume(raw, &mut sreq, &mut cur, &cfg), sreq)
    };
    for &(raw, split, m, p, cnt) in &[
        (b"GET /api/v1/items?page=2 HTTP/1.1\r\nHost: example.com\r\nX-Trace-Id: abcdef123456\r\n\r\n".as_slice(), 48usize, b"GET".as_slice(), b"/api/v1/items?page=2".as_slice(), 2usize),
        (b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", 40, b"CONNECT", b"example.com:443", 1),
    ] {
        let (Ok(SecureStatus::Complete(out)), sreq) = two_chunk(raw, split) else { panic!("expected Complete") };
        assert_eq!((sreq.method_slice(raw), sreq.path_slice(raw), out.header_count), (m, p, cnt));
    }
    assert_eq!(two_chunk(b"GET /ok HTTP/1.1\r\nHost: example.com\r\nX_Bad: 1\r\n\r\n", 30).0, Err(SecureError::UnderscoreInHeaderName));
}
#[test]
fn uri_host_dns_label_and_length_parity() {
    let (l63, l64) = ([b'a'; 63], [b'a'; 64]);
    let make_uri = |host: &[u8], tail: &[u8]| [b"https://".as_slice(), host, tail].concat();
    let h253 = [l63.as_slice(), b".", &l63, b".", &l63, b".", &[b'b'; 61]].concat();
    assert_eq!(h253.len(), 253);
    let (h254, h255, h256) = ([h253.as_slice(), b"c"].concat(), [h253.as_slice(), b"cd"].concat(), [h253.as_slice(), b"cde"].concat());
    let (l63_dot_l63, l64_com, sub_l64_com, trail_dot_16) = ([l63.as_slice(), b".", &l63].concat(), [l64.as_slice(), b".com"].concat(), [b"sub.".as_slice(), &l64, b".com"].concat(), [&[b'a'; 15][..], b"."].concat());
    let host_cases: &[(&[u8], &[u8])] = &[
        (&l63, b"/ok"),
        (&l64, b"/bad"),
        (&l64_com, b"/bad"),
        (&sub_l64_com, b":443/bad"),
        (&l63_dot_l63, b":8443/ok?x=1"),
        (&h253, b""),
        (&h253, b"/tail"),
        (&h253, b":443/tail"),
        (&h254, b""),
        (&h254, b"/tail"),
        (&h255, b""),
        (&h255, b"/tail"),
        (&h256, b""),
        (&h256, b"/tail"),
        (&trail_dot_16, b":80/a"),
        (b"aaaaaaaaaaaaaaaa..com", b"/a"),
        (b"[2001:db8::1]", b":8443/v6?q=1"),
    ];
    for raw in host_cases.iter().map(|&(h, t)| make_uri(h, t)).chain([b"/origin/path?a=1&b=2".as_slice(), b"//double-slash", b"*", b"example.com:443"].into_iter().map(Vec::from)) {
        assert_eq!(parse_target_bytes(&raw), marbhttp_header_secure::uri::parse_target_bytes(&raw), "URI parity mismatch on {:?}", core::str::from_utf8(&raw));
    }
    assert_eq!(parse_target_bytes(&make_uri(&l64_com, b"/bad")), Err(SecureError::MalformedRequestTarget));
    assert_eq!(parse_target_bytes(&make_uri(&h256, b"/tail")), Err(SecureError::MalformedRequestTarget));
    assert_eq!(parse_target_bytes(&make_uri(&h256, b"")), Err(SecureError::MalformedRequestTarget));
    assert!(parse_target_bytes(&make_uri(&l63, b"/ok")).is_ok());
}
mod avx2_compaction_guards {
    use marbhttp_header::lazy::{build_header_index, get_all, get_header, get_header_checked, has_folded_line, index_headers, parse_head};
    use marbhttp_header::media::{parse_media_type, unescape_quoted_param};
    use marbhttp_header::span::{parse_request, parse_request_secure_default, parse_response, parse_response_secure_default, Error, Header, RequestN, ResponseN, SecureError, SecureResponseStatus, SecureStatus};
    use marbhttp_header::uri::{is_clean_path, normalize_path, percent_decode, NormalizedPath, PathNormError};
    use marbhttp_header::{Request as CompatRequest, Response as CompatResponse, Status, EMPTY_HEADER};
    fn assert_headers_parity(raw: &[u8], shs: &[Header], chs: &[marbhttp_header::Header<'_>]) {
        for (sh, ch) in shs.iter().zip(chs.iter()) {
            assert_eq!((sh.name.as_slice(raw), sh.value.as_slice(raw)), (ch.name.as_bytes(), ch.value));
        }
    }
    fn assert_req_span_compat_parity(raw: &[u8]) {
        let (mut sreq, mut chdrs) = (RequestN::<64>::default(), [EMPTY_HEADER; 64]);
        let (sres, mut creq) = (parse_request(raw, &mut sreq), CompatRequest::new(&mut chdrs));
        match (sres, creq.parse(raw)) {
            (Ok(sn), Ok(Status::Complete(cn))) => {
                assert_eq!(
                    (sn, sreq.method.as_slice(raw), sreq.path.as_slice(raw), sreq.version, sreq.count),
                    (cn, creq.method.unwrap().as_bytes(), creq.path.unwrap().as_bytes(), creq.version.unwrap(), creq.headers.len())
                );
                assert_headers_parity(raw, &sreq.headers[..sreq.count], creq.headers);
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
                assert_headers_parity(raw, &sresp.headers[..sresp.count], cresp.headers);
            }
            (Err(Error::Incomplete), Ok(Status::Partial)) | (Err(Error::TooManyHeaders), Err(marbhttp_header::Error::TooManyHeaders)) | (Err(Error::Invalid), Err(_)) => {}
            other => panic!("resp span vs compat mismatch: {other:?}"),
        }
    }
    #[test]
    fn avx2_64b_boundary_crossings_request_and_response() {
        for pad in 0..68usize {
            let mut req = format!("GET /{} HTTP/1.1\r\nHost: example.com\r\nX-Boundary-Name: \t value-{pad} \t\r\n", "p".repeat(pad));
            for i in 0..6 {
                req.push_str(&format!("X-H{i}: v{i}-{}\r\n", "a".repeat(12 + i)));
            }
            req.push_str("\r\n");
            assert_req_span_compat_parity(req.as_bytes());
            let mut resp = format!("HTTP/1.1 200 {}\r\nServer: marb\r\nX-Boundary:  val-{pad}  \r\n", "R".repeat(pad));
            for i in 0..6 {
                resp.push_str(&format!("X-R{i}: w{i}-{}\r\n", "b".repeat(14 + i)));
            }
            resp.push_str("\r\n");
            assert_resp_span_compat_parity(resp.as_bytes());
        }
    }
    #[test]
    fn avx2_long_names_values_and_45_headers() {
        let (long_name, long_val) = (format!("X-{}", "N".repeat(140)), "V".repeat(190));
        let mut raw = format!("GET /long HTTP/1.1\r\nHost: example.com\r\n{long_name}: {long_val}\r\n");
        for i in 0..42 {
            raw.push_str(&format!("X-Hdr-{i:02}: val-{i:02}-payload\r\n"));
        }
        raw.push_str("\r\n");
        let bytes = raw.as_bytes();
        assert_req_span_compat_parity(bytes);
        let (mut req, mut small) = (RequestN::<64>::default(), RequestN::<16>::default());
        assert_eq!(parse_request(bytes, &mut req).unwrap(), bytes.len());
        assert_eq!((req.count, req.headers[1].name.as_slice(bytes), req.headers[1].value.as_slice(bytes)), (44, long_name.as_bytes(), long_val.as_bytes()));
        assert_eq!(parse_request(bytes, &mut small), Err(Error::TooManyHeaders));
    }
    #[test]
    fn avx2_error_and_incomplete_paths() {
        let valid = b"GET /ok HTTP/1.1\r\nHost: example.com\r\nX-A: 123456789012345678901234567890\r\nX-B: 123456789012345678901234567890\r\n\r\n";
        for cut in 0..valid.len() {
            let mut req = RequestN::<16>::default();
            assert_eq!(parse_request(&valid[..cut], &mut req), Err(Error::Incomplete), "cut={cut}");
        }
        for bad in [
            b"GET / HTTP/1.1\r\nHost: example.com\r\nBad Name: 12345678901234567890123456789012345678901234567890\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Val: abc\x00def1234567890123456789012345678901234567890\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Val: abc\x7fdef1234567890123456789012345678901234567890\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Val: abc\rdef1234567890123456789012345678901234567890\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: example.com\r\n: empty-name-1234567890123456789012345678901234567890\r\n\r\n",
        ] {
            assert_req_span_compat_parity(bad);
            let mut req = RequestN::<16>::default();
            assert_eq!(parse_request(bad, &mut req), Err(Error::Invalid));
        }
    }
    #[test]
    fn avx2_fused_underscore_detection_across_64b_blocks() {
        let pad_hdrs = |pfx: &str, name: &str, tail: &str| {
            let mut s = String::from(pfx);
            for i in 0..8 {
                s.push_str(&format!("{name}-{i}: value-{i}-padding-bytes\r\n"));
            }
            s.push_str(tail);
            s
        };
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
    #[test]
    fn lazy_get_header_and_get_all_across_sizes() {
        let cases: &[&[u8]] = &[
            b"GET / HTTP/1.1\r\nA: 1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.co\r\nX-End: yes\r\n\r\n",
            b"GET /items HTTP/1.1\r\nHost: example.com\r\nX-Pad-1: 0123456789abcdef0123456789abcdef\r\nSet-Cookie: a=1\r\nX-Pad-2: 0123456789abcdef0123456789abcdef\r\nSet-Cookie: b=2\r\nX-Tail: ok\r\n\r\n",
        ];
        for &raw in cases {
            let (head, consumed) = parse_head(raw).unwrap();
            assert_eq!(consumed, raw.len());
            assert!(!has_folded_line(raw, &head));
            for bad in [b"Host: a".as_slice(), b"Host\r", b"Host\n", b"X-Missing"] {
                assert_eq!(get_header(raw, &head, bad), None);
            }
            let (idx_fast, mut hdr_buf) = (build_header_index(raw, &head), [Header::default(); 16]);
            let (idx_checked, hdrs) = index_headers(raw, &head, &mut hdr_buf).unwrap();
            assert_eq!(idx_fast, idx_checked);
            assert!(!hdrs.is_empty());
        }
        let big = cases[2];
        let (head, _) = parse_head(big).unwrap();
        assert_eq!(
            (get_header(big, &head, b"host").unwrap().as_slice(big), get_header(big, &head, b"x-tail").unwrap().as_slice(big), get_header_checked(big, &head, b"X-TAIL").unwrap().unwrap().as_slice(big)),
            (b"example.com".as_slice(), b"ok".as_slice(), b"ok".as_slice())
        );
        assert_eq!(get_all(big, &head, b"set-cookie").map(|s| s.as_slice(big)).collect::<Vec<_>>(), vec![b"a=1".as_slice(), b"b=2".as_slice()]);
        let a_raw = cases[0];
        let (ah, _) = parse_head(a_raw).unwrap();
        assert_eq!(get_header(a_raw, &ah, b"a").unwrap().as_slice(a_raw), b"1");
        assert_eq!(get_all(a_raw, &ah, b"A").map(|s| s.as_slice(a_raw)).collect::<Vec<_>>(), vec![b"1".as_slice()]);
        let mut hdr40 = Vec::from(b"GET /api/v1/users HTTP/1.1\r\nHost: api.example.com\r\nX: single\r\n".as_slice());
        for i in 0..40 {
            hdr40.extend_from_slice(format!("X-Header-{i:02}: value-{i:02}-padding-padding-padding-padding\r\n").as_bytes());
        }
        hdr40.extend_from_slice(b"Cookie: session=end\r\n\r\n");
        let (h40, n40) = parse_head(&hdr40).unwrap();
        assert_eq!((n40, get_header(&hdr40, &h40, b"X-Missing")), (hdr40.len(), None));
        for (name, exp) in
            [(b"x".as_slice(), b"single".as_slice()), (b"x-header-00", b"value-00-padding-padding-padding-padding"), (b"x-header-39", b"value-39-padding-padding-padding-padding"), (b"cookie", b"session=end")]
        {
            assert_eq!(get_header(&hdr40, &h40, name).unwrap().as_slice(&hdr40), exp);
        }
        for eol in [b"\r\n".as_slice(), b"\n".as_slice()] {
            let (mut long_cookies, mut exp) = (Vec::from(b"GET /cookies HTTP/1.1\r\nHost: ex.com\r\n".as_slice()), Vec::new());
            for i in 0..8 {
                let val = format!("c{i}={}", "0123456789abcdef".repeat(22));
                assert!(val.len() >= 355);
                for part in [b"Cookie: ".as_slice(), val.as_bytes(), eol] {
                    long_cookies.extend_from_slice(part);
                }
                exp.push(val.into_bytes());
            }
            for part in [b"X-Last: z".as_slice(), eol, eol] {
                long_cookies.extend_from_slice(part);
            }
            let (hc, nc) = parse_head(&long_cookies).unwrap();
            let got: Vec<Vec<u8>> = get_all(&long_cookies, &hc, b"cookie").map(|s| s.as_slice(&long_cookies).to_vec()).collect();
            assert_eq!((nc, got, get_header(&long_cookies, &hc, b"x-last").unwrap().as_slice(&long_cookies)), (long_cookies.len(), exp, b"z".as_slice()));
        }
    }
    #[test]
    fn uri_path_helpers_short_and_simd_lengths() {
        let (mut buf, mut tiny) = ([0u8; 128], [0u8; 4]);
        for len in [1, 8, 15, 16, 17, 31, 32, 48] {
            let p = format!("/{}", "a".repeat(len));
            let b = p.as_bytes();
            assert!(is_clean_path(b), "len={len}");
            assert_eq!(percent_decode(b, &mut buf).unwrap(), NormalizedPath::Borrowed(b));
            assert_eq!(normalize_path(b, &mut buf).unwrap(), NormalizedPath::Borrowed(b));
        }
        for p in [b"/abc\x00def".as_slice(), b"/0123456789abcdef0123456789\x00end"] {
            assert!(!is_clean_path(p) && percent_decode(p, &mut buf) == Err(PathNormError::EmbeddedNul) && normalize_path(p, &mut buf) == Err(PathNormError::EmbeddedNul));
        }
        assert_eq!(percent_decode(b"/a%20b/0123456789abcdef%2Fc", &mut buf).unwrap(), NormalizedPath::Normalized(b"/a b/0123456789abcdef/c"));
        assert_eq!(normalize_path(b"/a//b/./c/../0123456789abcdef/d", &mut buf).unwrap(), NormalizedPath::Normalized(b"/a/b/0123456789abcdef/d"));
        assert_eq!((normalize_path(b"/a/../../etc/passwd", &mut buf), percent_decode(b"/a%20bcdef", &mut tiny)), (Err(PathNormError::PathTraversal), Err(PathNormError::BufferTooSmall)));
        assert_eq!(normalize_path(b"/a//bcdef", &mut tiny), Err(PathNormError::BufferTooSmall));
    }
    #[test]
    fn media_type_and_unescape_guards() {
        let (mt, mut out, mut tiny) = (parse_media_type(b"text/plain; charset=\"utf-8\"; x-esc=\"a\\\"b\\\\c\"").unwrap(), [0u8; 16], [0u8; 2]);
        assert!(mt.is_type(b"TEXT", b"PLAIN"));
        assert_eq!((mt.charset(), mt.param_unescaped(b"X-ESC", &mut out), unescape_quoted_param(b"a\\bc", &mut tiny)), (Some(b"utf-8".as_slice()), Some(b"a\"b\\c".as_slice()), None));
        assert_eq!(unescape_quoted_param(b"abc\\", &mut out), None);
    }
    #[test]
    fn uri_single_pass_origin_pct_subdelims_and_browser_parity() {
        use marbhttp_header::span::Span;
        use marbhttp_header::uri::{parse_target_bytes, parse_target_with_browser};
        let cases: &[&[u8]] = &[
            b"/a%20b",
            b"/a%2Fb%7E?k=v%26x=1",
            b"/0123456789abcdef/!$&'()*+,;=:@~?q=a+b%3Dc",
            b"/0123456789abcdef/0123456789abcdef/path%20with%20pct/end?foo=bar%2Fbaz&n=1",
            b"/0123456789abcdef/0123456789abcdef/a[0]={x}|<y>^`\"\\",
            b"/short?a=[1]&b={2}",
            b"/bad%",
            b"/bad%2",
            b"/bad%2G",
            b"/0123456789abcdef/bad%GG/tail",
            b"/0123456789abcdef/has space",
            b"/0123456789abcdef/has\x7fdel",
            b"/0123456789abcdef/has\x80hi",
        ];
        for &raw in cases {
            let span = Span { off: 0, len: raw.len() as u32 };
            assert_eq!(parse_target_bytes(raw), marbhttp_header_secure::uri::parse_target_bytes(raw), "strict mismatch on {raw:?}");
            assert_eq!(parse_target_with_browser(raw, span, true), marbhttp_header_secure::uri::parse_target_with_browser(raw, span, true), "browser mismatch on {raw:?}");
        }
    }
    #[test]
    fn resume_eager_avx2_long_names_over_64_headers_and_uri_sse2_boundaries() {
        use marbhttp_header::span::{parse_request_secure, parse_request_secure_resume, parse_response_secure, parse_response_secure_resume, ParseCursor, SecureConfig};
        use marbhttp_header::uri::parse_target_bytes;
        let cfg = SecureConfig::default().with_max_headers(80);
        // >80B request with 64B+ header name (CUR_LONG_NAME) and >64 headers (overflowing sec_mask u64)
        let mut req_raw = b"POST /api/v2/items?limit=50 HTTP/1.1\r\nHost: api.example.com\r\n".to_vec();
        req_raw.extend(core::iter::repeat_n(b'x', 70));
        req_raw.extend_from_slice(b": long-name-val\r\n");
        for i in 0..66u32 {
            req_raw.extend_from_slice(format!("X-H-{i:02}: val-{i:02}\r\n").as_bytes());
        }
        req_raw.extend_from_slice(b"Content-Length: 42\r\n\r\n");
        assert!(req_raw.len() > 80);
        let mut single_req = RequestN::<80>::default();
        let exp_req = parse_request_secure(&req_raw, &mut single_req, &cfg);
        let Ok(SecureStatus::Complete(exp_out)) = exp_req else { panic!("expected complete: {exp_req:?}") };
        assert_eq!((exp_out.content_length, exp_out.header_count), (Some(42), 69));
        fn assert_splits<T: Default, R: PartialEq + core::fmt::Debug>(raw: &[u8], splits: &[usize], exp: &R, is_partial: fn(&R) -> bool, mut f: impl FnMut(&[u8], &mut T, &mut ParseCursor) -> R) {
            assert_eq!(&f(raw, &mut T::default(), &mut ParseCursor::new()), exp);
            for &split in splits {
                let (mut dst, mut cur) = (T::default(), ParseCursor::new());
                let first = f(&raw[..split], &mut dst, &mut cur);
                let res = if is_partial(&first) { f(raw, &mut dst, &mut cur) } else { first };
                assert_eq!(&res, exp, "split={split}");
            }
        }
        assert_splits::<RequestN<80>, _>(&req_raw, &[10, 32, 64, 96, 150, req_raw.len() - 10], &exp_req, |r| matches!(r, Ok(SecureStatus::Partial)), |b, r, c| parse_request_secure_resume(b, r, c, &cfg));
        // >76B response with >64 headers
        let mut resp_raw = b"HTTP/1.1 200 OK\r\nServer: marb/1.0\r\n".to_vec();
        for i in 0..66u32 {
            resp_raw.extend_from_slice(format!("X-R-{i:02}: v-{i:02}\r\n").as_bytes());
        }
        resp_raw.extend_from_slice(b"Content-Length: 99\r\n\r\n");
        assert!(resp_raw.len() > 76);
        let exp_resp = parse_response_secure(&resp_raw, &mut ResponseN::<80>::default(), &cfg);
        assert_splits::<ResponseN<80>, _>(&resp_raw, &[12, 32, 76, 128, resp_raw.len() - 8], &exp_resp, |r| matches!(r, Ok(SecureResponseStatus::Partial)), |b, r, c| parse_response_secure_resume(b, r, c, &cfg));
        // URI origin SSE2 boundaries: 16, 31, 32, 48, 64, 65B
        for len in [16usize, 31, 32, 48, 64, 65] {
            let mut p = vec![b'/'];
            p.extend(core::iter::repeat_n(b'a', len - 1));
            assert_eq!(parse_target_bytes(&p), marbhttp_header_secure::uri::parse_target_bytes(&p), "len={len}");
            for qpos in [1usize, len / 2, len - 1] {
                let mut pq = p.clone();
                pq[qpos] = b'?';
                assert_eq!(parse_target_bytes(&pq), marbhttp_header_secure::uri::parse_target_bytes(&pq), "len={len} qpos={qpos}");
                let mut bad = p.clone();
                bad[qpos] = b' ';
                assert_eq!(parse_target_bytes(&bad), Err(SecureError::MalformedRequestTarget), "len={len} bad={qpos}");
            }
        }
    }
    #[test]
    fn resume_mid_value_and_mid_name_with_full_header_slice_never_writes_oob() {
        use marbhttp_header::span::{
            parse_headers_resume, parse_request_resume_with_headers, parse_request_secure_resume_with_headers, parse_response_resume_with_headers, parse_response_secure_resume_with_headers, Error as SpanErr,
            Header as SpanHdr, ParseCursor, RequestHead, ResponseHead, SecureConfig, SecureError, SecureResponseStatus, SecureStatus, Span,
        };
        const SENTINEL: SpanHdr = SpanHdr { name: Span { off: 0xDEAD_BEEF, len: 0xCAFE_BABE }, value: Span { off: 0x1234_5678, len: 0x9ABC_DEF0 } };
        fn check_oob<R: PartialEq + core::fmt::Debug>(parts: (&[u8], &[u8]), full_cap: usize, expected: (R, R), check_fresh: bool, mut f: impl FnMut(&[u8], &mut [SpanHdr], &mut ParseCursor) -> R) {
            let (mut hs, mut cur) = ([SENTINEL; 3], ParseCursor::new());
            assert_eq!(f(parts.0, &mut hs[..full_cap + 1], &mut cur), expected.0);
            assert_eq!(cur.header_count(), full_cap);
            hs[full_cap] = SENTINEL;
            assert_eq!(f(parts.1, &mut hs[..full_cap], &mut cur), expected.1);
            assert_eq!(hs[full_cap], SENTINEL);
            assert!(!check_fresh || cur.is_fresh());
        }
        // >= 32 bytes to exercise AVX2 resume path on AVX2 CPUs, plus < 32 bytes for SWAR fallback.
        for &(raw, split, full_cap) in &[
            (b"Host: example.com\r\nX-Long-Header-Name: partial_value_0123456789\r\n\r\n".as_slice(), b"Host: example.com\r\nX-Long-Header-Name: partial".len(), 1),
            (b"Host: example.com\r\nX-Long-Header-Name: partial_value_0123456789\r\n\r\n", b"Host: example.com\r\nX-Long-Hea".len(), 1),
            (b"X-Very-Long-Header-Name-0123456789: val_0123456789abcdef\r\n\r\n", b"X-Very-Long-Header-Name-0123456789: val".len(), 0),
            (b"A: 1\r\nB: 234\r\n\r\n", b"A: 1\r\nB: 2".len(), 1),
        ] {
            for part2 in [raw, &raw[..split + 2]] {
                check_oob((&raw[..split], part2), full_cap, (Err(SpanErr::Incomplete), Err(SpanErr::TooManyHeaders)), true, parse_headers_resume);
            }
        }
        let cfg = SecureConfig::default();
        // Request & response resume with headers (raw + secure)
        let req_raw = b"GET /api/v1/items HTTP/1.1\r\nHost: api.example.com\r\nX-Second-Header: some_long_value_0123456789\r\n\r\n";
        let req_split = b"GET /api/v1/items HTTP/1.1\r\nHost: api.example.com\r\nX-Second-Header: some_lo".len();
        let mut rhead = RequestHead::default();
        check_oob((&req_raw[..req_split], req_raw), 1, (Err(SpanErr::Incomplete), Err(SpanErr::TooManyHeaders)), false, |b, h, c| parse_request_resume_with_headers(b, &mut rhead, h, c));
        check_oob((&req_raw[..req_split], req_raw), 1, (Ok(SecureStatus::Partial), Err(SecureError::TooLarge)), false, |b, h, c| parse_request_secure_resume_with_headers(b, &mut rhead, h, c, &cfg));
        let resp_raw = b"HTTP/1.1 200 OK\r\nServer: marbhttp/1.0\r\nX-Second-Header: some_long_value_0123456789\r\n\r\n";
        let resp_split = b"HTTP/1.1 200 OK\r\nServer: marbhttp/1.0\r\nX-Second-Header: some_lo".len();
        let mut phead = ResponseHead::default();
        check_oob((&resp_raw[..resp_split], resp_raw), 1, (Err(SpanErr::Incomplete), Err(SpanErr::TooManyHeaders)), false, |b, h, c| parse_response_resume_with_headers(b, &mut phead, h, c));
        check_oob((&resp_raw[..resp_split], resp_raw), 1, (Ok(SecureResponseStatus::Partial), Err(SecureError::TooLarge)), false, |b, h, c| parse_response_secure_resume_with_headers(b, &mut phead, h, c, &cfg));
    }
    #[test]
    fn fresh_resume_with_trailing_body_matches_one_shot() {
        use marbhttp_header::span::{
            parse_headers, parse_headers_resume, parse_headers_resume_with_config, parse_headers_with_config, parse_request, parse_request_resume, parse_request_resume_with_config, parse_request_resume_with_headers,
            parse_request_secure, parse_request_secure_resume, parse_request_with_config, parse_request_with_headers, parse_response, parse_response_resume, parse_response_resume_with_config, parse_response_secure,
            parse_response_secure_resume, parse_response_with_config, Header as SpanHdr, ParseCursor, Request, RequestHead, Response, SecureConfig, SpanConfig,
        };
        fn assert_resume_eq<R: Default + PartialEq + core::fmt::Debug, O: PartialEq + core::fmt::Debug>(raw: &[u8], one: impl FnOnce(&[u8], &mut R) -> O, res: impl FnOnce(&[u8], &mut R, &mut ParseCursor) -> O) {
            let (mut r1, mut r2, mut c) = (R::default(), R::default(), ParseCursor::new());
            assert_eq!(res(raw, &mut r2, &mut c), one(raw, &mut r1));
            assert_eq!((r2, c.is_fresh()), (r1, true));
        }
        let (cfg, scfg) = (SecureConfig::default(), SpanConfig::new());
        for req_raw in [
            b"POST /v1 HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\n\r\nhello".as_slice(),
            b"POST /api/v1/items/1234567890 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 11\r\nX-Trace-Id: abcdef0123456789\r\n\r\nhello world",
        ] {
            assert_resume_eq::<Request, _>(req_raw, parse_request, parse_request_resume);
            assert_resume_eq::<Request, _>(req_raw, |b, r| parse_request_with_config(b, r, &scfg), |b, r, c| parse_request_resume_with_config(b, r, c, &scfg));
            assert_resume_eq::<Request, _>(req_raw, |b, r| parse_request_secure(b, r, &cfg), |b, r, c| parse_request_secure_resume(b, r, c, &cfg));
            let (mut h1, mut h2, mut hs1, mut hs2, mut ch) = (RequestHead::default(), RequestHead::default(), [SpanHdr::default(); 8], [SpanHdr::default(); 8], ParseCursor::new());
            assert_eq!(parse_request_resume_with_headers(req_raw, &mut h2, &mut hs2, &mut ch), parse_request_with_headers(req_raw, &mut h1, &mut hs1));
            assert_eq!((h2, ch.is_fresh()), (h1, true));
        }
        for resp_raw in [b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".as_slice(), b"HTTP/1.1 200 OK\r\nServer: marbhttp/1.0\r\nContent-Length: 11\r\nX-Request-Id: 0123456789abcdef\r\n\r\nhello world"] {
            assert_resume_eq::<Response, _>(resp_raw, parse_response, parse_response_resume);
            assert_resume_eq::<Response, _>(resp_raw, |b, r| parse_response_with_config(b, r, &scfg), |b, r, c| parse_response_resume_with_config(b, r, c, &scfg));
            assert_resume_eq::<Response, _>(resp_raw, |b, r| parse_response_secure(b, r, &cfg), |b, r, c| parse_response_secure_resume(b, r, c, &cfg));
        }
        let hdr_raw = b"Host: example.com\r\nContent-Length: 4\r\n\r\nbody";
        let (mut o1, mut o2, mut c) = ([SpanHdr::default(); 8], [SpanHdr::default(); 8], ParseCursor::new());
        assert_eq!(parse_headers_resume(hdr_raw, &mut o2, &mut c), parse_headers(hdr_raw, &mut o1));
        assert!(c.is_fresh());
        assert_eq!(parse_headers_resume_with_config(hdr_raw, &mut o2, &mut c, &scfg), parse_headers_with_config(hdr_raw, &mut o1, &scfg));
        assert!(c.is_fresh());
    }
    #[test]
    fn media_accept_many_params_randomized_seed_table_and_tail() {
        use marbhttp_header::media::parse_accept;
        let mut cand = b"application/vnd.test".to_vec();
        for i in 0..40usize {
            cand.extend_from_slice(format!("; p{i}=v{i}").as_bytes());
        }
        cand.extend_from_slice(b"; p0=shadowed");
        let acc_match = parse_accept(b"application/vnd.test; P0=v0; p15=v15; P31=v31; p39=v39; q=0.9").unwrap();
        assert_eq!(acc_match.negotiate(&[&cand]), Some(cand.as_slice()));
        let acc_miss = parse_accept(b"application/vnd.test; p0=shadowed; p15=v15; q=0.9").unwrap();
        assert_eq!(acc_miss.negotiate(&[&cand]), None);
        let acc_tail_miss = parse_accept(b"application/vnd.test; p39=wrong; q=0.9").unwrap();
        assert_eq!(acc_tail_miss.negotiate(&[&cand]), None);
    }
    #[test]
    fn secure_opt_in_leading_empty_crlf_and_missing_reason_sp() {
        use marbhttp_header::span::{
            parse_request_secure, parse_request_secure_default, parse_request_secure_default_resume, parse_request_secure_resume, parse_response_secure, parse_response_secure_default,
            parse_response_secure_default_resume, parse_response_secure_resume, ParseCursor, ParseError, Request, Response, SecureConfig, SecureError, SecureResponseStatus, SecureStatus,
        };
        let (def, opt_crlf, opt_sp) = (SecureConfig::default(), SecureConfig::default().with_allow_leading_empty_crlf(true), SecureConfig::default().with_allow_missing_reason_sp(true));
        // 1. Leading empty CRLF before request-line (RFC 9112 §2.2): rejected by default, opt-in via allow_leading_empty_crlf.
        let req_1 = b"\r\nGET /index HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let req_2 = b"\r\n\r\nGET /index HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let req_lf = b"\nGET /index HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(parse_request_secure_default(req_1, &mut Request::default()), Err(SecureError::TooManyLeadingEmptyLines));
        assert_eq!(parse_request_secure(req_1, &mut Request::default(), &def), Err(SecureError::TooManyLeadingEmptyLines));
        assert_eq!(parse_request_secure_default_resume(req_1, &mut Request::default(), &mut ParseCursor::new()), Err(SecureError::TooManyLeadingEmptyLines));
        assert_eq!(parse_request_secure(req_2, &mut Request::default(), &opt_crlf), Err(SecureError::TooManyLeadingEmptyLines));
        assert_eq!(parse_request_secure(req_lf, &mut Request::default(), &def), Err(SecureError::BareLineEnding));
        assert_eq!(parse_request_secure(req_lf, &mut Request::default(), &opt_crlf), Err(SecureError::BareLineEnding));
        let mut r = Request::default();
        let Ok(SecureStatus::Complete(o)) = parse_request_secure(req_1, &mut r, &opt_crlf) else {
            panic!("expected Complete with allow_leading_empty_crlf");
        };
        assert_eq!((o.consumed, r.method_slice(req_1), r.path_slice(req_1)), (req_1.len(), b"GET".as_slice(), b"/index".as_slice()));
        let (mut rr, mut rcur) = (Request::default(), ParseCursor::new());
        for split in 1..req_1.len() {
            assert_eq!(parse_request_secure_resume(&req_1[..split], &mut rr, &mut rcur, &opt_crlf), Ok(SecureStatus::Partial));
            assert!(matches!(parse_request_secure_resume(req_1, &mut rr, &mut rcur, &opt_crlf), Ok(SecureStatus::Complete(out)) if out.consumed == req_1.len()));
            (rr, rcur) = (Request::default(), ParseCursor::new());
        }
        // 2. Response status-line without SP after status code (RFC 9112 §4): rejected by default, opt-in via allow_missing_reason_sp.
        let resp_short = b"HTTP/1.1 200\r\nX-A: 1\r\n\r\n";
        let resp_long = b"HTTP/1.1 200\r\nServer: marbhttp/1.0\r\nContent-Length: 0\r\nX-Long-Padding: 0123456789abcdef0123456789abcdef\r\n\r\n";
        let resp_sp_empty = b"HTTP/1.1 200 \r\nX-A: 1\r\n\r\n";
        let resp_ok = b"HTTP/1.1 200 OK\r\nX-A: 1\r\n\r\n";
        assert!(matches!(parse_response_secure_default(resp_sp_empty, &mut Response::default()), Ok(SecureResponseStatus::Complete(o)) if o.code == 200 && o.reason.is_empty()));
        assert!(matches!(parse_response_secure_default(resp_ok, &mut Response::default()), Ok(SecureResponseStatus::Complete(o)) if o.code == 200));
        for raw in [resp_short.as_slice(), resp_long.as_slice()] {
            assert_eq!(parse_response_secure_default(raw, &mut Response::default()), Err(SecureError::Parse(ParseError::Invalid)));
            assert_eq!(parse_response_secure(raw, &mut Response::default(), &def), Err(SecureError::Parse(ParseError::Invalid)));
            assert_eq!(parse_response_secure_default_resume(raw, &mut Response::default(), &mut ParseCursor::new()), Err(SecureError::Parse(ParseError::Invalid)));
            // Also rejected when other response leniency flags are enabled without allow_missing_reason_sp.
            let other_lenient = def.with_allow_multiple_spaces_in_response_status_delimiters(true);
            assert_eq!(parse_response_secure(raw, &mut Response::default(), &other_lenient), Err(SecureError::Parse(ParseError::Invalid)));
            // Accepted when allow_missing_reason_sp is explicitly enabled (one-shot and byte-by-byte resume).
            let mut resp = Response::default();
            let Ok(SecureResponseStatus::Complete(out)) = parse_response_secure(raw, &mut resp, &opt_sp) else {
                panic!("expected Complete with allow_missing_reason_sp");
            };
            assert_eq!((out.consumed, out.code, resp.reason_slice(raw)), (raw.len(), 200, b"".as_slice()));
            let (mut rres, mut cur) = (Response::default(), ParseCursor::new());
            for split in [1usize, 12, 13, 14, raw.len() - 1] {
                assert_eq!(parse_response_secure_resume(&raw[..split], &mut rres, &mut cur, &opt_sp), Ok(SecureResponseStatus::Partial));
                assert!(matches!(parse_response_secure_resume(raw, &mut rres, &mut cur, &opt_sp), Ok(SecureResponseStatus::Complete(o)) if o.consumed == raw.len() && o.code == 200));
                (rres, cur) = (Response::default(), ParseCursor::new());
            }
        }
        // Combined opt-in: leading CRLF + missing reason SP.
        let resp_both = b"\r\nHTTP/1.1 204\r\n\r\n";
        assert_eq!(parse_response_secure_default(resp_both, &mut Response::default()), Err(SecureError::TooManyLeadingEmptyLines));
        assert_eq!(parse_response_secure(resp_both, &mut Response::default(), &opt_crlf), Err(SecureError::Parse(ParseError::Invalid)));
        assert_eq!(parse_response_secure(resp_both, &mut Response::default(), &opt_sp), Err(SecureError::TooManyLeadingEmptyLines));
        let opt_both = opt_crlf.with_allow_missing_reason_sp(true);
        assert!(matches!(parse_response_secure(resp_both, &mut Response::default(), &opt_both), Ok(SecureResponseStatus::Complete(o)) if o.consumed == resp_both.len() && o.code == 204));
    }
}
