macro_rules! def_items { ($($it:item)*) => { $($it)* }; }
def_items! {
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

    #[test] fn reexports_method_conversions_and_protected_forwarding() {
        assert_eq!((parse_origin(b"null").unwrap(), parse_allow_origin(b"*").unwrap(), parse_forwarded(b"for=192.0.2.1;proto=https").next().unwrap().unwrap().for_node.unwrap().id, resolve_x_forwarded_for_client(b"192.0.2.1, 198.51.100.1", 1).unwrap()), (Origin::Null, AccessControlAllowOrigin::Any, NodeId::Ipv4(b"192.0.2.1"), Some(b"192.0.2.1".as_slice())));
        assert!(matches!(parse_authorization(b"Bearer tok123").unwrap(), Credentials::Bearer(b"tok123")));
        assert_eq!((parse_challenges(b"Basic realm=\"r\"").next().unwrap().unwrap().scheme, classify_known_header(b"X-Forwarded-Host"), RequestMethod::from(Method::Head), RequestMethod::from(Method::Connect)), (AuthScheme::Basic, Some(KnownHeader::XForwardedHost), RequestMethod::Head, RequestMethod::Connect));
        for m in [Method::Get, Method::Post, Method::Put, Method::Delete, Method::Options, Method::Trace, Method::Patch] { assert_eq!(RequestMethod::from(m), RequestMethod::Other); }
        for m in [Method::Get, Method::Head, Method::Post, Method::Put, Method::Delete, Method::Connect, Method::Options, Method::Trace, Method::Patch] { let cm = CorsMethod::from(m); assert_eq!((parse_request_method(m.as_bytes()).unwrap(), Method::try_from(cm).unwrap()), (cm, m)); }
        assert!(Method::try_from(CorsMethod::Other(b"PROPFIND")).is_err() && is_connection_option(b"keep-alive, x-forwarded-for", b"X-Forwarded-For") && is_protected_forwarding_header(b"X-Forwarded-For"));
        for h in [b"Forwarded".as_slice(), b"forwarded", b"X-Forwarded-For", b"x-forwarded-for", b"X-Forwarded-Host", b"X-FORWARDED-HOST", b"X-Forwarded-Proto", b"x-forwarded-proto"] { assert!(is_protected_forwarding_header(h), "expected protected: {:?}", core::str::from_utf8(h)); }
        for h in [b"".as_slice(), b"Host", b"Via", b"X-Forwarded-By", b"Connection", b"X-Custom"] { assert!(!is_protected_forwarding_header(h), "unexpected protected: {:?}", core::str::from_utf8(h)); }
    }

    #[test] fn accept_encoding_bitmask_weights_and_rejections() {
        let (empty, ae, xg, rej) = (parse_accept_encoding(b"").unwrap(), AcceptEncoding::parse(b"GZIP, Br;q=0.9, ZStd;Q=0.800, deflate; q=0.5, identity;q=1.000").unwrap(), parse_accept_encoding(b"compress, X-GZip;q=1., lz4;q=0.2").unwrap(), parse_accept_encoding(b"*, gzip;q=0, br;q=0.000, deflate;q=0.").unwrap());
        assert_eq!((empty.bits(), empty.rejected_bits(), empty.accepts_identity(), parse_accept_encoding(b"  \t , , ").unwrap()), (0, 0, true, empty));
        assert!(ae.gzip() && ae.br() && ae.zstd() && ae.deflate() && ae.identity() && !ae.wildcard() && ae.accepts(AcceptEncoding::GZIP | AcceptEncoding::BR | AcceptEncoding::ZSTD | AcceptEncoding::DEFLATE) && ae.accepts_identity());
        assert!(xg.gzip() && !xg.br() && !xg.zstd() && !xg.deflate() && rej.wildcard() && !rej.gzip() && !rej.br() && !rej.deflate() && rej.is_rejected(AcceptEncoding::GZIP) && rej.is_rejected(AcceptEncoding::BR) && rej.is_rejected(AcceptEncoding::DEFLATE));
        assert!(!rej.accepts(AcceptEncoding::GZIP) && !rej.accepts(AcceptEncoding::BR) && !rej.accepts(AcceptEncoding::DEFLATE) && rej.accepts(AcceptEncoding::ZSTD) && rej.accepts_identity());
        for raw in [b"gzip, gzip;q=0".as_slice(), b"gzip;q=0, gzip"] { let d = parse_accept_encoding(raw).unwrap(); assert!(!d.gzip() && d.is_rejected(AcceptEncoding::GZIP)); }
        for (raw, exp) in [(b"identity;q=0".as_slice(), false), (b"*;q=0", false), (b"gzip, *;q=0", false), (b"identity;q=0.001, *;q=0", true)] { assert_eq!(parse_accept_encoding(raw).unwrap().accepts_identity(), exp); }
        let mut merged = parse_accept_encoding(b"gzip, br").unwrap(); merged.merge(parse_accept_encoding(b"zstd, gzip;q=0").unwrap());
        assert!(!merged.gzip() && merged.is_rejected(AcceptEncoding::GZIP) && merged.br() && merged.zstd());
        for bad in [b"gzip;q=2".as_slice(), b"gzip;q=1.001", b"gzip;q=1.0000", b"gzip;q=0.0000", b"gzip;q=", b"gzip;q=abc", b"gzip;level=5", b"gzip;q = 0.5", b"gzip br", b";q=0.5", b"gzip/br"] { assert!(parse_accept_encoding(bad).is_err(), "expected error for {:?}", core::str::from_utf8(bad)); }
        assert_eq!((parse_accept_encoding(b"gzip;q=1.5"), parse_accept_encoding(b"gzip br")), (Err(MediaError::InvalidWeight), Err(MediaError::InvalidAcceptEncoding)));
    }

    #[test] fn content_type_media_type_and_params_iter() {
        let (plain, html, mp, mut unesc) = (MediaType::parse(b"  text/plain  ").unwrap(), parse_media_type(b"text/html; charset=UTF-8").unwrap(), parse_media_type(br#"multipart/form-data; ; boundary="----WebKit;Form=123"; note="a\"b\\c"; CHARSET="utf-8" ; "#).unwrap(), [0u8; 32]);
        assert_eq!((plain.ty, plain.subtype, plain.is_type(b"TEXT", b"Plain"), plain.is_type(b"text", b"html"), plain.charset(), plain.boundary(), plain.params().next()), (b"text".as_slice(), b"plain".as_slice(), true, false, None, None, None));
        assert_eq!((html.ty, html.subtype, html.charset(), html.boundary(), mp.is_type(b"multipart", b"form-data")), (b"text".as_slice(), b"html".as_slice(), Some(b"UTF-8".as_slice()), None, true));
        assert_eq!((mp.boundary(), mp.charset(), mp.param(b"NOTE"), mp.param(b"missing")), (Some(b"----WebKit;Form=123".as_slice()), Some(b"utf-8".as_slice()), Some(br#"a\"b\\c"#.as_slice()), None));
        let mut it = mp.params();
        assert_eq!((it.next(), it.next(), it.next(), it.next(), it.next(), parse_media_type(b"application/octet-stream; name=\"\"").unwrap().param(b"name")), (Some((b"boundary".as_slice(), b"----WebKit;Form=123".as_slice())), Some((b"note".as_slice(), br#"a\"b\\c"#.as_slice())), Some((b"CHARSET".as_slice(), b"utf-8".as_slice())), None, None, Some(b"".as_slice())));
        assert_eq!(mp.param_unescaped(b"NOTE", &mut unesc), Some(b"a\"b\\c".as_slice()));
        assert_eq!(mp.param_unescaped(b"CHARSET", &mut unesc[..0]), Some(b"utf-8".as_slice()));
        assert_eq!(unescape_quoted_param(br#"a\"b"#, &mut unesc[..2]), None);
        assert_eq!(unescape_quoted_param(br#"a\"#, &mut unesc), None);
        for bad in [b"".as_slice(), b"text", b"text/", b"/html", b"text / html", b"text/html; charset=", b"text/html; charset = utf-8", b"text/html; charset=\"unterminated", b"text/html; charset=\"bad\x00nul\"", b"text/html; charset=\"bad\x7fdel\"", b"text/html; charset=\"bad\\\x00\"", b"text/html; charset=\"trailing\\", b"text/html; a=1 b=2", b"text/html extra", b"text/html; =val"] { assert!(parse_media_type(bad).is_err(), "expected error for {:?}", bad); }
        assert_eq!((parse_media_type(b"text"), parse_media_type(b"text/html; charset=\"unterminated")), (Err(MediaError::InvalidMediaType), Err(MediaError::InvalidParameter)));
    }

    #[test] fn uri_path_normalization_and_percent_decoding() {
        let mut out = [0u8; 256];
        for clean in [b"/".as_slice(), b"/a", b"/api/v1", b"/api/v1/items/42", b"/.well-known/acme-challenge/token-12345", b"/a..b/c.d/..hidden/.env", b"/0123456789abcdef/0123456789abcdef/end"] {
            assert!(is_clean_path(clean), "expected clean: {:?}", core::str::from_utf8(clean));
            let norm = normalize_path(clean, &mut out[..0]).unwrap();
            assert!(norm.is_borrowed() && norm.as_bytes() == clean && norm.as_bytes().as_ptr() == clean.as_ptr());
            let dec = percent_decode(clean, &mut out[..0]).unwrap();
            assert!(dec.is_borrowed() && dec.as_bytes().as_ptr() == clean.as_ptr());
        }
        assert_eq!((percent_decode(b"", &mut out[..0]).unwrap(), is_clean_path(b""), is_clean_path(b"relative/path")), (NormalizedPath::Borrowed(b""), false, false));
        for dirty in [b"/012345//789".as_slice(), b"/0123456//89", b"/0123456789abcd//ef", b"/0123456789abcde//f", b"/0123456789abcde/.", b"/0123456789abcde/..", b"/0123456789abcde/../x", b"/0123456789abcde/./x"] { assert!(!is_clean_path(dirty) && !normalize_path(dirty, &mut out).unwrap().is_borrowed()); }
        for &(inp, exp) in &[(b"//a///b".as_slice(), b"/a/b".as_slice()), (b"///", b"/"), (b"/a///", b"/a/"), (b"/a/./b", b"/a/b"), (b"/a/b/.", b"/a/b/"), (b"/a/b/..", b"/a/"), (b"/a/..", b"/"), (b"/.", b"/"), (b"/a/b/c/../../d", b"/a/d"), (b"/a%20b/c%2Dd", b"/a b/c-d"), (b"/a/%2e%2e/b", b"/b"), (b"/a/%2E/b", b"/a/b"), (b"/a%2fb", b"/a/b"), (b"/a%2Fb%2f..%2Fc", b"/a/c"), (b"/a/..hidden/./file", b"/a/..hidden/file"), (b"/a/b//c/../", b"/a/b/"), (b"/0123456789abcdef/0123456789abcdef/seg/../end", b"/0123456789abcdef/0123456789abcdef/end"), (b"/0123456789abcdef/0123456789abcdef/foo%20bar", b"/0123456789abcdef/0123456789abcdef/foo bar")] {
            let norm = normalize_path(inp, &mut out).unwrap(); assert!(!norm.is_borrowed() && norm.as_bytes() == exp, "input={:?}", core::str::from_utf8(inp));
        }
        assert_eq!(normalize_path(b"/a/..", &mut out[..2]).unwrap().as_bytes(), b"/");
        assert_eq!(normalize_path(b"/aaaaaaaaaa/..", &mut out[..2]), Err(PathNormError::BufferTooSmall));
        assert_eq!(normalize_path(b"/aaaaaaaaaa/..", &mut out[..16]).unwrap().as_bytes(), b"/");
        for trav in [b"/..".as_slice(), b"/../../../etc/passwd", b"/a/b/../../..", b"/%2e%2e/secret", b"/a/b/%2e%2e/%2e%2e/%2e%2e"] { assert_eq!(normalize_path(trav, &mut out), Err(PathNormError::PathTraversal), "expected PathTraversal for {:?}", core::str::from_utf8(trav)); }
        let (deep_clean, deep_norm, ok_256, mut big) = (b"/a".repeat(257), [b"/a".repeat(257).as_slice(), b"/."].concat(), b"/a".repeat(256), vec![0u8; 1024]);
        assert!(normalize_path(&deep_clean, &mut big) == Err(PathNormError::PathTooDeep) && normalize_path(&deep_norm, &mut big) == Err(PathNormError::PathTooDeep) && normalize_path(&ok_256, &mut big).unwrap().is_borrowed());
        assert_eq!(percent_decode(b"/0123456789abcdef/0123456789abcdef/hello%20world", &mut out).unwrap().as_bytes(), b"/0123456789abcdef/0123456789abcdef/hello world");
        let dec = percent_decode(b"hello%20world%21%c3%a9", &mut out).unwrap(); assert!(!dec.is_borrowed() && dec.as_bytes() == b"hello world!\xc3\xa9");
        for nul_case in [b"/\0".as_slice(), b"/a\0b", b"/0123456789abcdef\0tail", b"/a//b\0c", b"/a%00b", b"/0123456789abcdef%00"] { assert!(!is_clean_path(nul_case) && normalize_path(nul_case, &mut out) == Err(PathNormError::EmbeddedNul) && percent_decode(nul_case, &mut out) == Err(PathNormError::EmbeddedNul)); }
        for bad_hex in [b"/%".as_slice(), b"/%2", b"/%ZZ", b"/%2g", b"/%g2", b"/a%20%"] { assert!(normalize_path(bad_hex, &mut out) == Err(PathNormError::InvalidPercentEncoding) && percent_decode(bad_hex, &mut out) == Err(PathNormError::InvalidPercentEncoding)); }
        assert!(normalize_path(b"", &mut out) == Err(PathNormError::Empty) && normalize_path(b"no/leading/slash", &mut out) == Err(PathNormError::InvalidPath) && normalize_path(b"/a//b/c", &mut out[..3]) == Err(PathNormError::BufferTooSmall) && percent_decode(b"abc%20def", &mut out[..4]) == Err(PathNormError::BufferTooSmall));
    }

    #[test] fn resumable_parsers_preserve_progress_without_rescanning_byte_zero() {
        let (raw_req, mut req, mut cur) = (b"GET /api/v1/orders HTTP/1.1\r\nHost: api.example.com\r\nX-One: alpha\r\nX-Two: beta\r\n\r\n", SpanRequest::default(), ParseCursor::new());
        assert!(cur.is_fresh() && span::parse_request_resume(&raw_req[..b"GET /api/v1/orders HTTP/1.1\r\nHost: api.example.com\r\nX-One: alpha\r\nX-Tw".len()], &mut req, &mut cur) == Err(SpanError::Incomplete));
        let committed = cur.offset();
        assert!(!cur.is_fresh() && cur.header_count() == 2 && req.count == 2 && committed == b"GET /api/v1/orders HTTP/1.1\r\nHost: api.example.com\r\nX-One: alpha\r\n".len());
        assert_eq!((req.method_slice(raw_req), req.path_slice(raw_req), req.header_slice(raw_req, 0), req.header_slice(raw_req, 1)), (b"GET".as_slice(), b"/api/v1/orders".as_slice(), (b"Host".as_slice(), b"api.example.com".as_slice()), (b"X-One".as_slice(), b"alpha".as_slice())));
        let mut poisoned = raw_req.to_vec(); poisoned[..committed].fill(0);
        assert_eq!(span::parse_request_resume(&poisoned, &mut req, &mut cur), Ok(raw_req.len()));
        assert!(cur.is_fresh() && req.count == 3 && req.header_slice(&poisoned, 2) == (b"X-Two".as_slice(), b"beta".as_slice()));
        assert_eq!((req.method_slice(raw_req), req.path_slice(raw_req), req.header_slice(raw_req, 0), req.header_slice(raw_req, 1)), (b"GET".as_slice(), b"/api/v1/orders".as_slice(), (b"Host".as_slice(), b"api.example.com".as_slice()), (b"X-One".as_slice(), b"alpha".as_slice())));
        let (raw_hdrs, mut hs, mut hcur) = (b"Host: api.example.com\r\nX-One: alpha\r\nX-Two: beta\r\n\r\n", [SpanHeader::default(); 8], ParseCursor::new());
        assert_eq!(span::parse_headers_resume(&raw_hdrs[..b"Host: api.example.com\r\nX-One: alpha\r\nX-Two: be".len()], &mut hs, &mut hcur), Err(SpanError::Incomplete));
        let hc = hcur.offset(); assert_eq!((hcur.header_count(), hc), (2, b"Host: api.example.com\r\nX-One: alpha\r\n".len()));
        let mut ph = raw_hdrs.to_vec(); ph[..hc].fill(0);
        assert_eq!(span::parse_headers_resume(&ph, &mut hs, &mut hcur), Ok((raw_hdrs.len(), 3)));
        assert!(hcur.is_fresh() && (hs[2].name.as_slice(&ph), hs[2].value.as_slice(&ph)) == (b"X-Two".as_slice(), b"beta".as_slice()));
        let (raw_resp, mut resp, mut rcur) = (b"HTTP/1.1 200 OK\r\nServer: marb\r\nContent-Length: 0\r\n\r\n", SpanResponse::default(), ParseCursor::new());
        assert_eq!(span::parse_response_resume(&raw_resp[..b"HTTP/1.1 200 OK\r\nServer: marb\r\nContent-Len".len()], &mut resp, &mut rcur), Err(SpanError::Incomplete));
        let rc = rcur.offset(); assert_eq!((resp.code, rcur.header_count(), rc), (200, 1, b"HTTP/1.1 200 OK\r\nServer: marb\r\n".len()));
        let mut pr = raw_resp.to_vec(); pr[..rc].fill(0);
        assert_eq!(span::parse_response_resume(&pr, &mut resp, &mut rcur), Ok(raw_resp.len()));
        assert!(rcur.is_fresh() && (resp.code, resp.count) == (200, 2) && resp.header_slice(&pr, 1) == (b"Content-Length".as_slice(), b"0".as_slice()));
        let (mut sreq, mut scur, cfg) = (SpanRequest::default(), ParseCursor::new(), SecureConfig::default());
        assert_eq!(span::parse_request_secure_resume(&raw_req[..b"GET /api/v1".len()], &mut sreq, &mut scur, &cfg), Ok(SecureStatus::Partial));
        let off_a = scur.offset(); assert!(!scur.is_fresh() && off_a > 0 && span::parse_request_secure_resume(&raw_req[..b"GET /api/v1/orders HTTP/1.1\r\nHost: api.example.com\r\n".len()], &mut sreq, &mut scur, &cfg) == Ok(SecureStatus::Partial) && scur.offset() > off_a && scur.header_count() == 1);
        let Ok(SecureStatus::Complete(out)) = span::parse_request_secure_resume(raw_req, &mut sreq, &mut scur, &cfg) else { panic!("expected Complete"); };
        assert!(scur.is_fresh() && (out.consumed, out.header_count) == (raw_req.len(), 3));
    }

    #[test] fn resumable_leading_bare_lf_rejected_under_strict_crlf() {
        let cfg = SecureConfig::default().with_max_leading_empty_lines(2);
        for raw in [b"\nGET / HTTP/1.1\r\nHost: a\r\n\r\n".as_slice(), b"\r\n\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", b"\n\nGET / HTTP/1.1\r\nHost: a\r\n\r\n"] {
            for split in 1..raw.len() { let (mut req, mut cur) = (SpanRequest::default(), ParseCursor::new()); assert_eq!((span::parse_request_secure_resume(&raw[..split], &mut req, &mut cur, &cfg), span::parse_request_secure_resume(raw, &mut req, &mut cur, &cfg)), (Ok(SecureStatus::Partial), Err(SecureError::BareLineEnding)), "split={split} raw={raw:?}"); }
        }
    }

    #[test] fn uri_long_regname_and_full_ipv6_and_lazy_avx2_paths() {
        let (long_host, abs, full_v6, raw) = (b"very-long-subdomain-label-one.api-gateway-cluster-two.example.com", b"https://very-long-subdomain-label-one.api-gateway-cluster-two.example.com:8443/v1/items?k=v", b"[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:8080", b"GET /items HTTP/1.1\r\nHost: very-long-first-line-hostname.example.com\r\nUser-Agent: marbhttp-test-agent/1.0\r\nContent-Length: 42\r\nConnection: keep-alive\r\nX-Custom: abc\r\n\r\n");
        let (auth, av6, (head, consumed), mut hs) = (parse_authority_bytes(long_host).unwrap(), parse_authority_bytes(full_v6).unwrap(), parse_head(raw).unwrap(), [SpanHeader::default(); 8]);
        assert_eq!((auth.kind, auth.port, auth.host.as_slice(long_host), parse_target_bytes(abs).unwrap().authority.unwrap().port, av6.kind, av6.port), (HostKind::RegName, None, long_host.as_slice(), Some(8443), HostKind::Ipv6, Some(8080)));
        assert_eq!((consumed, get_header(raw, &head, b"host").unwrap().as_slice(raw), get_header(raw, &head, b"x-custom").unwrap().as_slice(raw), get_header(raw, &head, b"host:bad")), (raw.len(), b"very-long-first-line-hostname.example.com".as_slice(), b"abc".as_slice(), None));
        let (idx, (vidx, active)) = (build_header_index(raw, &head), head.index_headers(raw, &mut hs).unwrap());
        assert_eq!((idx, head.get_indexed(raw, &idx, active, KnownHeader::Host), head.get_indexed(raw, &idx, active, KnownHeader::ContentLength), head.get_indexed(raw, &idx, active, KnownHeader::Connection)), (vidx, Some(b"very-long-first-line-hostname.example.com".as_slice()), Some(b"42".as_slice()), Some(b"keep-alive".as_slice())));
    }
}
