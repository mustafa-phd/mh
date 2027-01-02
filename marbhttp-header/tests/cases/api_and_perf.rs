//! API symmetry, cross-crate parity, and performance/regression guard integration tests.

use crate::common;
use common::with_sink;
use marbhttp_header::span::{SecureError, SecureOutcome, SecureResponseOutcome, SecureResponseStatus, SecureStatus};

fn expect_req_ok(res: Result<SecureStatus, SecureError>) -> SecureOutcome {
    match res.unwrap() {
        SecureStatus::Complete(o) => o,
        SecureStatus::Partial => panic!("expected Complete"),
    }
}

fn expect_resp_ok(res: Result<SecureResponseStatus, SecureError>) -> SecureResponseOutcome {
    match res.unwrap() {
        SecureResponseStatus::Complete(o) => o,
        SecureResponseStatus::Partial => panic!("expected Complete"),
    }
}

fn assert_byte_ranges(cases: &[(&[u8], &[marbhttp_header::range::ByteRangeSpec])]) {
    let mut out = [marbhttp_header::range::ByteRangeSpec::From(0); 8];
    for &(inp, exp) in cases {
        let n = marbhttp_header::range::parse_byte_ranges_into(inp, &mut out).unwrap();
        assert_eq!(&out[..n], exp);
        let iter_res: Vec<_> = marbhttp_header::range::parse_range_header(inp).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(iter_res.as_slice(), exp);
    }
}

mod api_symmetry {
    use marbhttp_header::{
        canonical_reason, cookie, encode_http1_request_head, encode_http1_response_head, host_valid, is_forbidden_trailer_name, parse_content_length, sfv, te_chunked, uri, value_control_free, ByteSink,
        ExtensiblePriority, Http1EncodeError, RequestMethod, ResponseFraming, SinkOverflow, SliceSink,
    };
    #[test]
    fn header_secure_root_and_span_reexports_work() {
        let cfg = marbhttp_header::span::SecureConfig::new();
        assert_eq!((canonical_reason(200), parse_content_length(b"42")), ("OK", Some(42)));
        assert!(host_valid(b"example.com:8080") && is_forbidden_trailer_name(b"Content-Length") && te_chunked(b"chunked", false) && value_control_free(b"hello"));
        assert_eq!(super::with_sink::<256, _>(|s| encode_http1_request_head(b"GET", b"/ping", &[(b"Host", b"example.com")], &cfg, s)).1, b"GET /ping HTTP/1.1\r\nHost: example.com\r\n\r\n");
        assert_eq!(super::with_sink::<256, _>(|s| encode_http1_response_head(200, &[(b"Content-Length", b"0")], &cfg, s)).1, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let mut tiny = [0u8; 2];
        let mut tsink = SliceSink::new(&mut tiny);
        let _: Result<(), SinkOverflow> = tsink.try_extend_from_slice(b"abc");
        let _: Result<usize, Http1EncodeError> = encode_http1_request_head(b"GET", b"/", &[], &cfg, &mut tsink);
        let (_m, _f, _p, _c, _i): (RequestMethod, ResponseFraming, _, _, _) =
            (marbhttp_header::span::RequestMethod::Head, marbhttp_header::span::ResponseFraming::NoBody, ExtensiblePriority::default(), cookie::parse_cookies(b"a=1").next(), sfv::parse_item(b"42").unwrap());
    }
    #[test]
    fn uri_module_reexports_match_header_secure() {
        let mut out = [0u8; 64];
        assert_eq!(uri::percent_decode_slice(b"hello%20world", &mut out).unwrap(), b"hello world");
        assert_eq!(uri::normalize_path_slice(b"/a/b/../c", &mut out).unwrap(), b"/a/c");
        let _dec: uri::Decoded<'_> = uri::Decoded::Borrowed(b"/ok");
        assert_eq!(super::with_sink::<64, _>(|s| uri::percent_decode_to_sink(b"hi%21", s).unwrap()), (uri::Decoded::Written(3), b"hi!".to_vec()));
        assert_eq!(super::with_sink::<64, _>(|s| uri::normalize_path_to_sink(b"/a/b/../c", s).unwrap()), (uri::Decoded::Written(4), b"/a/c".to_vec()));
        assert_eq!(uri::normalize_path_slice(b"/../secret", &mut out).unwrap_err(), uri::UriNormalizeError::PathTraversal);
        #[cfg(feature = "alloc")]
        {
            assert_eq!((uri::percent_decode_cow(b"a%2Fb").unwrap().as_ref(), uri::normalize_path_cow(b"/x/./y").unwrap().as_ref()), (b"a/b".as_slice(), b"/x/y".as_slice()));
            let mut hm = marbhttp_header::HeaderMap::new();
            hm.insert("Host", "example.com").unwrap();
            assert_eq!(hm.get("host"), Some(b"example.com".as_slice()));
            assert_eq!(
                super::with_sink::<128, _>(|s| marbhttp_header::encode_http1_request_head_map(b"GET", b"/", &hm, &marbhttp_header::span::SecureConfig::new(), s).unwrap()).1,
                b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
            );
        }
    }
    #[test]
    fn method_and_status_code_ergonomics() {
        use core::str::FromStr;
        use marbhttp_header::{Method, StatusCode};
        assert_eq!((Method::Get.as_ref() as &str, <Method as AsRef<[u8]>>::as_ref(&Method::Post)), ("GET", b"POST".as_slice()));
        assert_eq!(
            (Method::try_from(b"DELETE".as_slice()), Method::try_from("PATCH"), Method::from_str("OPTIONS"), Method::try_from("UNKNOWN"), Method::try_from(b"".as_slice())),
            (Ok(Method::Delete), Ok(Method::Patch), Ok(Method::Options), Err(marbhttp_header::Error::Token), Err(marbhttp_header::Error::Token))
        );
        assert!(Method::Get == "GET" && Method::Get == *"GET" && Method::Head == b"HEAD".as_slice() && Method::Put == *b"PUT".as_slice() && Method::Get != "POST");
        assert_eq!((StatusCode::default(), u16::from(StatusCode::OK), 200u16), (StatusCode::OK, 200, StatusCode::OK.as_u16()));
        assert_eq!(200u16, StatusCode::OK);
        for (sc, code) in [
            (StatusCode::CONTINUE, 100u16),
            (StatusCode::SWITCHING_PROTOCOLS, 101),
            (StatusCode::CREATED, 201),
            (StatusCode::NO_CONTENT, 204),
            (StatusCode::PARTIAL_CONTENT, 206),
            (StatusCode::MOVED_PERMANENTLY, 301),
            (StatusCode::FOUND, 302),
            (StatusCode::NOT_MODIFIED, 304),
            (StatusCode::TEMPORARY_REDIRECT, 307),
            (StatusCode::PERMANENT_REDIRECT, 308),
            (StatusCode::BAD_REQUEST, 400),
            (StatusCode::UNAUTHORIZED, 401),
            (StatusCode::FORBIDDEN, 403),
            (StatusCode::NOT_FOUND, 404),
            (StatusCode::METHOD_NOT_ALLOWED, 405),
            (StatusCode::CONFLICT, 409),
            (StatusCode::PRECONDITION_FAILED, 412),
            (StatusCode::TOO_MANY_REQUESTS, 429),
            (StatusCode::INTERNAL_SERVER_ERROR, 500),
            (StatusCode::BAD_GATEWAY, 502),
            (StatusCode::SERVICE_UNAVAILABLE, 503),
            (StatusCode::GATEWAY_TIMEOUT, 504),
        ] {
            assert_eq!(sc, code);
        }
        assert_eq!(
            (StatusCode::from_bytes(b"404"), StatusCode::try_from(404u16), StatusCode::try_from(b"503".as_slice()), StatusCode::try_from("201"), StatusCode::from_str("304")),
            (Some(StatusCode::NOT_FOUND), Ok(StatusCode::NOT_FOUND), Ok(StatusCode::SERVICE_UNAVAILABLE), Ok(StatusCode::CREATED), Ok(StatusCode::NOT_MODIFIED))
        );
        assert_eq!(
            (StatusCode::try_from(99u16), StatusCode::try_from(1000u16), StatusCode::from_bytes(b"20"), StatusCode::from_bytes(b"099"), StatusCode::from_str("abc")),
            (Err(marbhttp_header::Error::Status), Err(marbhttp_header::Error::Status), None, None, Err(marbhttp_header::Error::Status))
        );
    }
    #[test]
    fn etag_and_cache_control_format_into_short_and_long() {
        use marbhttp_header::cond::{parse_cache_control, parse_etag, CacheControl, EntityTag};
        let mut buf = [0u8; 128];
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
        let mut cc = CacheControl::default().with_public(true).with_must_revalidate(true).with_immutable(true);
        (cc.max_age, cc.s_maxage, cc.stale_while_revalidate, cc.stale_if_error) = (Some(3600), Some(600), Some(60), Some(120));
        let n = cc.format_into(&mut buf).unwrap();
        let parsed = parse_cache_control(&buf[..n]).unwrap();
        assert_eq!((parsed.max_age, parsed.s_maxage, parsed.stale_while_revalidate, parsed.stale_if_error), (Some(3600), Some(600), Some(60), Some(120)));
        assert!(parsed.public() && parsed.must_revalidate() && parsed.immutable());
        assert_eq!(cc.format_into(&mut [0u8; 8]), None);
    }
    #[test]
    fn method_safe_idempotent_and_status_code_predicates() {
        use marbhttp_header::{Method, StatusCode};
        for (m, safe, idem) in [
            (Method::Get, true, true),
            (Method::Head, true, true),
            (Method::Options, true, true),
            (Method::Trace, true, true),
            (Method::Put, false, true),
            (Method::Delete, false, true),
            (Method::Post, false, false),
            (Method::Connect, false, false),
            (Method::Patch, false, false),
        ] {
            assert_eq!((m.is_safe(), m.is_idempotent()), (safe, idem), "{m:?}");
        }
        assert_eq!((StatusCode::from_u16(99), StatusCode::from_u16(600)), (None, None));
        let sc = |c| StatusCode::from_u16(c).unwrap();
        assert_eq!((sc(100).as_u16(), sc(200).as_u16(), sc(304).as_u16(), sc(500).as_u16(), sc(599).as_u16()), (100, 200, 304, 500, 599));
        assert!(sc(100).is_informational() && sc(199).is_informational() && !sc(200).is_informational());
        assert!(!sc(299).is_redirection() && sc(300).is_redirection() && sc(304).is_redirection() && sc(399).is_redirection() && !sc(400).is_redirection());
        assert!(!sc(499).is_server_error() && sc(500).is_server_error() && sc(599).is_server_error());
    }
    #[test]
    fn content_range_and_http_date_format_without_lut() {
        use marbhttp_header::{
            cond::HttpDate,
            range::{ContentRange, ResolvedByteRange},
        };
        let mut buf = [0u8; 64];
        let cr = ContentRange::bytes(ResolvedByteRange { start: 0, end: 12345 }, Some(987654321));
        assert_eq!((cr.format_into(&mut buf), ContentRange::unsatisfied(42).format_into(&mut [0u8; 64]), cr.format_into(&mut [0u8; 5])), (Some("bytes 0-12345/987654321"), Some("bytes */42"), None));
        assert_eq!(HttpDate { year: 2025, month: 12, day: 31, hour: 23, minute: 59, second: 58 }.format_into(&mut buf), Some("Wed, 31 Dec 2025 23:59:58 GMT"));
    }
    #[test]
    fn content_disposition_round_trip_and_crlf_injection_guards() {
        use marbhttp_header_secure::content_disposition::{parse_content_disposition, ContentDisposition, DispositionError, DispositionType, ExtValue};
        let raw = b"attachment; filename=\"a \\\"quoted\\\" \\\\file.txt\"";
        let parsed = parse_content_disposition(raw).unwrap();
        let (_, enc_raw) = super::with_sink::<256, _>(|s| parsed.encode(s).unwrap());
        assert_eq!(enc_raw, raw);
        let reparsed = parse_content_disposition(&enc_raw).unwrap();
        assert_eq!((reparsed, super::with_sink::<64, _>(|s| reparsed.unescape_filename(s).unwrap()).1.as_slice()), (parsed, b"a \"quoted\" \\file.txt".as_slice()));
        let manual = ContentDisposition { kind: DispositionType::Attachment, name: Some(b"up\"load"), name_quoted: false, filename: Some(b"a \"b\" \\c.txt"), filename_quoted: false, filename_ext: None };
        let (_, enc_manual) = super::with_sink::<256, _>(|s| manual.encode(s).unwrap());
        assert_eq!(super::with_sink::<64, _>(|s| parse_content_disposition(&enc_manual).unwrap().unescape_filename(s).unwrap()).1, b"a \"b\" \\c.txt");
        let mut buf = [0u8; 128];
        let base = ContentDisposition { kind: DispositionType::Attachment, name: None, name_quoted: false, filename: None, filename_quoted: false, filename_ext: None };
        for (cd, expected) in [
            (ContentDisposition { kind: DispositionType::Other(b"att\r\nX: 1"), ..base }, DispositionError::ControlChar),
            (ContentDisposition { kind: DispositionType::Other(b"bad type"), ..base }, DispositionError::InvalidType),
            (ContentDisposition { name: Some(b"a\r\nX: 1"), ..base }, DispositionError::ControlChar),
            (ContentDisposition { filename: Some(b"a.txt\r\nSet-Cookie: x=1"), ..base }, DispositionError::ControlChar),
            (ContentDisposition { filename: Some(b"a\x00.txt"), ..base }, DispositionError::ControlChar),
            (ContentDisposition { filename: Some(b"a\n.txt"), filename_quoted: true, ..base }, DispositionError::ControlChar),
            (ContentDisposition { filename: Some(b"unescaped\"quote"), filename_quoted: true, ..base }, DispositionError::InvalidQuotedString),
            (ContentDisposition { filename_ext: Some(ExtValue { charset: b"UTF-8\r\n", language: None, value: b"a.txt" }), ..base }, DispositionError::ControlChar),
            (ContentDisposition { filename_ext: Some(ExtValue { charset: b"UTF-8", language: Some(b"en\n"), value: b"a.txt" }), ..base }, DispositionError::ControlChar),
            (ContentDisposition { filename_ext: Some(ExtValue { charset: b"UTF-8", language: None, value: b"a%0D%0Ab.txt" }), ..base }, DispositionError::ControlChar),
            (ContentDisposition { filename_ext: Some(ExtValue { charset: b"UTF-8", language: None, value: b"a%00b.txt" }), ..base }, DispositionError::ControlChar),
        ] {
            let mut out = SliceSink::new(&mut buf);
            out.try_extend_from_slice(b"KEEP:").unwrap();
            assert_eq!((cd.encode(&mut out), out.as_slice()), (Err(expected), b"KEEP:".as_slice()), "encode must roll back sink atomically on error");
        }
    }
    #[test]
    fn public_error_enums_implement_hash() {
        use marbhttp_header as mh;
        use marbhttp_header_secure as ms;
        fn assert_hash<T: core::hash::Hash>() {}
        assert_hash::<(
            mh::Error,
            mh::InvalidChunkSize,
            mh::range::RangeError,
            mh::cond::CondError,
            mh::uri::PathNormError,
            mh::span::Error,
            mh::span::diagnostic::SyntaxErrorKind,
            mh::span::diagnostic::SyntaxDiagnostic,
            mh::media::MediaError,
        )>();
        assert_hash::<(
            ms::SecureError,
            ms::ParseError,
            ms::SinkOverflow,
            ms::auth::AuthError,
            ms::binary_http::BinaryHttpError,
            ms::binary_http::BodyTrackerError,
            ms::binary_http::prefixed_int::PrefixedIntError,
            ms::binary_http::StringCodecError,
        )>();
        assert_hash::<(
            ms::content_disposition::DispositionError,
            ms::cookie::CookieError,
            ms::cors::CorsError,
            ms::forwarded::ForwardedError,
            ms::Http1EncodeError,
            ms::huffman::HuffmanError,
            ms::sfv::SfvError,
            ms::uri::UriNormalizeError,
        )>();
    }
}
mod perf_guards {
    use marbhttp_header::cond::parse_cache_control;
    use marbhttp_header::lazy::{self, parse_head};
    use marbhttp_header::media::parse_media_type;
    use marbhttp_header::range::{ByteRangeSpec, ContentRange, ResolvedByteRange};
    use marbhttp_header::span::{
        parse_request, parse_request_secure, parse_request_secure_default, parse_response, parse_response_secure, parse_response_secure_default, Error, Header, KnownHeader, Request, Response, SecureConfig, SecureError,
        SecureResponseStatus, SecureStatus,
    };
    use marbhttp_header::uri::{is_clean_path, normalize_path, NormalizedPath, PathNormError};
    use marbhttp_header::{Status, EMPTY_HEADER};
    #[test]
    fn incomplete_response_70_to_82b_no_shift_overflow() {
        for total in 70..=82 {
            let mk = |pfx: &[u8], fill: u8, sfx: &[u8]| {
                let mut v = Vec::from(pfx);
                v.resize(total - sfx.len(), fill);
                v.extend_from_slice(sfx);
                assert_eq!(v.len(), total);
                v
            };
            let (raw, raw_cr, raw_hdr, mut resp) = (mk(b"HTTP/1.1 200 ", b'A', b"\r\n"), mk(b"HTTP/1.1 200 ", b'B', b"\r\n\r"), mk(b"HTTP/1.1 200 OK\r\nX-Pad: ", b'z', b"\r\n"), Response::default());
            for (b, tag) in [(&raw, "r"), (&raw_cr, "cr"), (&raw_hdr, "hdr")] {
                assert_eq!((parse_response(b, &mut resp), parse_response_secure_default(b, &mut resp)), (Err(Error::Incomplete), Ok(SecureResponseStatus::Partial)), "{tag} total={total}");
            }
            let mut ch = [EMPTY_HEADER; 16];
            assert_eq!(marbhttp_header::Response::new(&mut ch).parse(&raw), Ok(Status::Partial), "compat total={total}");
        }
    }
    #[test]
    fn incomplete_request_70_to_82b_no_shift_overflow() {
        for total in 70..=82 {
            let mut raw = Vec::from(&b"GET /p HTTP/1.1\r\nHost: a.com\r\nX-Pad: "[..]);
            raw.resize(total - 2, b'x');
            raw.extend_from_slice(b"\r\n");
            assert_eq!(raw.len(), total);
            let mut req = Request::default();
            assert_eq!((parse_request(&raw, &mut req), parse_request_secure_default(&raw, &mut req)), (Err(Error::Incomplete), Ok(SecureStatus::Partial)), "req total={total}");
        }
    }
    #[test]
    fn cloud_hostname_over_63b_and_label_limits() {
        let host_72 = b"svc-prod-us-east-1-blue-green.internal.elb.us-east-1.cloud.amazonaws.com";
        assert_eq!(host_72.len(), 72);
        let mk = |h: &[u8], tail: &[u8]| [b"GET /health HTTP/1.1\r\nHost: ".as_slice(), h, tail].concat();
        let (raw, raw63, raw64, mut req) =
            (mk(host_72, b"\r\nUser-Agent: probe/1.0\r\n\r\n"), mk(&[b'a'; 63], b".example.com\r\nAccept: */*\r\n\r\n"), mk(&[b'a'; 64], b".example.com\r\nAccept: */*\r\n\r\n"), Request::default());
        let out = super::expect_req_ok(parse_request_secure_default(&raw, &mut req));
        assert_eq!(out.host.unwrap().as_slice(&raw), host_72.as_slice());
        assert!(matches!(parse_request_secure_default(&raw63, &mut req), Ok(SecureStatus::Complete(_))));
        assert_eq!(parse_request_secure_default(&raw64, &mut req), Err(SecureError::MalformedHost));
    }
    #[test]
    fn secure_fast_path_combined_headers() {
        let mut req = Request::default();
        let mut parse_ok = |raw: &[u8]| super::expect_req_ok(parse_request_secure_default(raw, &mut req));
        let o1 = parse_ok(b"POST /upload HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 1024\r\nExpect: 100-continue\r\nUser-Agent: test/1\r\n\r\n");
        assert_eq!((o1.content_length, o1.expect_100_continue, o1.is_chunked), (Some(1024), true, false));
        let raw_cu = b"GET /ws HTTP/1.1\r\nHost: ws.example.com\r\nConnection: keep-alive\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUser-Agent: test/1\r\n\r\n";
        let o2 = parse_ok(raw_cu);
        assert!(o2.connection.has_keep_alive() && o2.connection.has_upgrade() && o2.upgrade.unwrap().as_slice(raw_cu) == b"websocket");
        let o3 = parse_ok(b"POST /stream HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\nUser-Agent: test/1\r\n\r\n");
        assert!(o3.is_chunked && o3.expect_100_continue);
        assert_eq!(
            parse_request_secure_default(b"POST /x HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\nConnection: Host\r\nUser-Agent: test/1\r\n\r\n", &mut req),
            Err(SecureError::ConnectionListsFramingHeader)
        );
    }
    #[test]
    fn short_messages_methods_and_secure_conn_cl() {
        let (mut req, mut resp) = (Request::default(), Response::default());
        for (raw, m) in [
            (b"POST /v1 HTTP/1.1\r\nHost: a.com\r\nContent-Length: 4\r\n\r\n".as_slice(), b"POST".as_slice()),
            (b"PUT /v1 HTTP/1.1\r\nHost: a.com\r\nContent-Length: 8\r\n\r\n", b"PUT"),
            (b"HEAD /v1 HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\n\r\n", b"HEAD"),
        ] {
            assert!((32..=80).contains(&raw.len()) && parse_request(raw, &mut req) == Ok(raw.len()) && req.method_slice(raw) == m);
            let out = super::expect_req_ok(parse_request_secure_default(raw, &mut req));
            assert_eq!(out.consumed, raw.len());
        }
        let short_get = b"GET /ok HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        assert!((32..=80).contains(&short_get.len()));
        let out = super::expect_req_ok(parse_request_secure_default(short_get, &mut req));
        assert!(out.content_length == Some(0) && out.connection.has_close() && !out.should_keep_alive());
        let short_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: keep-alive\r\n\r\n";
        assert!((32..=76).contains(&short_resp.len()));
        let rout = super::expect_resp_ok(parse_response_secure_default(short_resp, &mut resp));
        assert!(rout.content_length == Some(12) && rout.connection.has_keep_alive());
        let cfg = SecureConfig::new().with_max_content_length(10);
        assert_eq!(
            (
                parse_response_secure_default(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", &mut resp),
                parse_request_secure(b"GET /ok HTTP/1.1\r\nHost: a.com\r\nContent-Length: 99\r\n\r\n", &mut req, &cfg),
                parse_response_secure(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n", &mut resp, &cfg)
            ),
            (Err(SecureError::UnexpectedBody), Err(SecureError::ContentLengthTooLarge), Err(SecureError::ContentLengthTooLarge))
        );
    }
    #[test]
    fn lazy_index_and_get_all_multi_header() {
        let raw = b"GET /items HTTP/1.1\r\nHost: example.com\r\nSet-Cookie: a=1\r\nX-Trace: 42\r\nSet-Cookie: b=2\r\nConnection: keep-alive\r\nSet-Cookie: c=3\r\n\r\n";
        let ((head, consumed), mut hdrs) = (parse_head(raw).unwrap(), [Header::default(); 16]);
        let cookies: Vec<_> = lazy::get_all(raw, &head, b"set-cookie").map(|sp| sp.as_slice(raw)).collect();
        let ((idx, active), bidx) = (lazy::index_headers(raw, &head, &mut hdrs).unwrap(), lazy::build_header_index(raw, &head));
        assert_eq!(
            (consumed, active.len(), &cookies, idx.get(KnownHeader::Host, raw, active), bidx.get(KnownHeader::Host, raw, active)),
            (raw.len(), 6, &vec![b"a=1".as_slice(), b"b=2", b"c=3"], Some(b"example.com".as_slice()), Some(b"example.com".as_slice()))
        );
        assert_eq!((idx.get_all(KnownHeader::SetCookie, raw, active).collect::<Vec<_>>(), bidx.get_all(KnownHeader::SetCookie, raw, active).collect::<Vec<_>>()), (cookies.clone(), cookies));
    }
    #[test]
    fn normalize_path_over_512b_and_dirty_prefix() {
        let mut clean_200 = Vec::new();
        for i in 0..200 {
            clean_200.extend_from_slice(format!("/s{i:02}").as_bytes());
        }
        let (deep_257, mut out, mut dotdot) = (b"/a".repeat(257), [0u8; 2048], [0u8; 64]);
        assert!(clean_200.len() > 512 && is_clean_path(&clean_200) && deep_257.len() > 512);
        assert_eq!(normalize_path(&clean_200, &mut out), Ok(NormalizedPath::Borrowed(&clean_200)));
        assert_eq!(normalize_path(&deep_257, &mut out), Err(PathNormError::PathTooDeep));
        let mut dirty = clean_200.clone();
        dirty.extend_from_slice(b"/hello%20world");
        let res = normalize_path(&dirty, &mut out).unwrap();
        assert!(!res.is_borrowed() && res.as_bytes().ends_with(b"/hello world") && res.as_bytes().len() == clean_200.len() + b"/hello world".len());
        let hidden = b"/assets/.well-known/acme-challenge/token123";
        assert_eq!(normalize_path(b"/a/b/c/../d", &mut dotdot).unwrap().as_bytes(), b"/a/b/d");
        assert_eq!(normalize_path(b"/a/b/../../..", &mut dotdot), Err(PathNormError::PathTraversal));
        assert_eq!(normalize_path(hidden, &mut dotdot), Ok(NormalizedPath::Borrowed(hidden)));
    }
    #[test]
    fn content_range_format_and_multi_digit_ranges() {
        let (mut buf, cr) = ([0u8; 64], ContentRange::bytes(ResolvedByteRange { start: 0, end: 99 }, Some(1000)));
        assert_eq!(cr.format_into(&mut buf), Some("bytes 0-99/1000"));
        assert_eq!(cr.format_into(&mut buf[..15]), Some("bytes 0-99/1000"));
        assert_eq!(cr.format_into(&mut buf[..14]), None);
        assert_eq!(ContentRange::bytes(ResolvedByteRange { start: 0, end: u64::MAX - 1 }, Some(u64::MAX)).format_into(&mut buf).unwrap(), format!("bytes 0-{}/{}", u64::MAX - 1, u64::MAX));
        assert_eq!(ContentRange::bytes(ResolvedByteRange { start: 10, end: 20 }, None).format_into(&mut buf), Some("bytes 10-20/*"));
        assert_eq!(ContentRange::unsatisfied(9876543210).format_into(&mut buf), Some("bytes */9876543210"));
        use ByteRangeSpec::*;
        super::assert_byte_ranges(&[
            (b"bytes=10000-19999, 20000-29999", &[FromTo(10000, 19999), FromTo(20000, 29999)]),
            (b"bytes=1000000-1999999, 2000000-2999999", &[FromTo(1000000, 1999999), FromTo(2000000, 2999999)]),
            (b"bytes=100000-199999, 200000-299999, 300000-399999", &[FromTo(100000, 199999), FromTo(200000, 299999), FromTo(300000, 399999)]),
        ]);
    }
    #[test]
    fn token_quoted_media_and_cache_control() {
        let cc = parse_cache_control(b"public, max-age=3600, s-maxage=600, stale-while-revalidate=60, stale-if-error=120, must-revalidate, no-transform").unwrap();
        assert!(cc.public() && cc.must_revalidate() && cc.no_transform() && (cc.max_age, cc.s_maxage, cc.stale_while_revalidate, cc.stale_if_error) == (Some(3600), Some(600), Some(60), Some(120)));
        let (mt, mut unesc) = (parse_media_type(br#"multipart/form-data; boundary="----abc\"def;123"; charset=utf-8; ;"#).unwrap(), [0u8; 32]);
        assert_eq!((mt.ty, mt.subtype, mt.charset(), mt.param_unescaped(b"boundary", &mut unesc)), (b"multipart".as_slice(), b"form-data".as_slice(), Some(b"utf-8".as_slice()), Some(b"----abc\"def;123".as_slice())));
    }
}
mod perf_and_api_parity {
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
        for splits in [[12, 48, 120, req.len()], [25, 95, 190, req.len()], [70, 140, 210, req.len()]] {
            let (mut out, mut cur) = (Request::default(), ParseCursor::new());
            let completed = splits.iter().find_map(|&end| match span::parse_request_resume(&req[..end], &mut out, &mut cur) {
                Ok(n) => Some(n),
                Err(span::Error::Incomplete) => None,
                Err(e) => panic!("unexpected error: {e:?}"),
            });
            assert_eq!((completed, out.method, out.path, out.headers_slice()), (Some(req.len()), ref_req.method, ref_req.path, ref_req.headers_slice()));
        }
        let (cfg_allow, cfg_reject) = (SecureConfig::new().with_strict_no_underscores(false), SecureConfig::new().with_strict_no_underscores(true));
        let mut s_ref_req = Request::default();
        let SecureStatus::Complete(s_ref) = span::parse_request_secure(req, &mut s_ref_req, &cfg_allow).unwrap() else { panic!("expected complete") };
        let (mut s_req, mut cur) = (Request::default(), ParseCursor::new());
        let got = (16..=req.len())
            .step_by(17)
            .chain(core::iter::once(req.len()))
            .find_map(|end| match span::parse_request_secure_resume(&req[..end], &mut s_req, &mut cur, &cfg_allow).unwrap() {
                SecureStatus::Complete(o) => Some(o),
                SecureStatus::Partial => None,
            })
            .expect("secure resume should complete");
        assert_eq!((got.consumed, got.content_length, s_req.headers_slice()), (s_ref.consumed, s_ref.content_length, s_ref_req.headers_slice()));
        let (mut r_req, mut r_cur) = (Request::default(), ParseCursor::new());
        assert!([40, 140, req.len()].iter().any(|&end| span::parse_request_secure_resume(&req[..end], &mut r_req, &mut r_cur, &cfg_reject) == Err(span::SecureError::UnderscoreInHeaderName)));
    }
    #[test]
    fn lazy_index_headers_and_build_header_index_parity() {
        let raw =
            concat!("GET /items HTTP/1.1\r\n", "Host: example.com\r\n", "Accept: application/json\r\n", "Set-Cookie: a=1\r\n", "Set-Cookie: b=2\r\n", "X-Custom: val\r\n", "Content-Length: 12\r\n", "\r\n").as_bytes();
        let ((head, consumed), mut spans) = (parse_head(raw).unwrap(), [Header::default(); 16]);
        let (idx, active) = index_headers(raw, &head, &mut spans).unwrap();
        let idx2 = build_header_index(raw, &head);
        assert_eq!(
            (consumed, active.len(), idx.get(KnownHeader::Host, raw, active), idx.get(KnownHeader::ContentLength, raw, active), idx.get_all(KnownHeader::SetCookie, raw, active).collect::<Vec<_>>(), idx),
            (raw.len(), 6, Some(b"example.com".as_slice()), Some(b"12".as_slice()), vec![b"a=1".as_slice(), b"b=2"], idx2)
        );
        assert_eq!((idx.get(KnownHeader::Host, raw, active), idx.get(KnownHeader::ContentLength, raw, active)), (idx2.get(KnownHeader::Host, raw, active), idx2.get(KnownHeader::ContentLength, raw, active)));
    }
    #[test]
    fn non_200_responses_and_long_reason_phrases() {
        for &(code, reason) in &[
            (100u16, b"Continue".as_slice()),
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
        ] {
            let raw = [format!("HTTP/1.1 {code} ").as_bytes(), reason, b"\r\nContent-Length: 0\r\n\r\n"].concat();
            let (mut resp, mut rresp, mut cur) = (Response::default(), Response::default(), ParseCursor::new());
            assert_eq!(span::parse_response(&raw, &mut resp), Ok(raw.len()));
            assert_eq!((resp.version, resp.code, resp.reason.as_slice(&raw), resp.headers_slice().len()), (1, code, reason, 1));
            assert_eq!((span::parse_response_resume(&raw[..10], &mut rresp, &mut cur), span::parse_response_resume(&raw, &mut rresp, &mut cur)), (Err(span::Error::Incomplete), Ok(raw.len())));
            assert_eq!((rresp.code, rresp.reason), (resp.code, resp.reason));
        }
        let (raw_no_sp, mut resp) = (b"HTTP/1.1 204\r\n\r\n", Response::default());
        assert_eq!(span::parse_response(raw_no_sp, &mut resp), Ok(raw_no_sp.len()));
        assert_eq!((resp.code, resp.reason.as_slice(raw_no_sp)), (204, b"".as_slice()));
        assert_eq!(span::parse_response(b"HTTP/1.1 500 012345678901234567890123456789012345\x07bad\r\n\r\n", &mut resp), Err(span::Error::Invalid));
    }
    #[test]
    fn allow_content_encoding_vary_media_type_and_reexports() {
        let mut buf = [0u8; 64];
        let allow = parse_allow(b"GET, HEAD, POST, OPTIONS").unwrap();
        assert!(!allow.is_empty() && allow.contains_method(Method::Get) && allow.contains(b"POST") && !allow.contains(b"get"));
        let n = allow.format_into(&mut buf).unwrap();
        assert_eq!((&buf[..n], allow.to_string().as_str()), (b"GET, HEAD, POST, OPTIONS".as_slice(), "GET, HEAD, POST, OPTIONS"));
        let n2 = format_allow_into(&[Method::Get, Method::Delete], &mut buf).unwrap();
        assert_eq!(&buf[..n2], b"GET, DELETE");
        let empty_allow = Allow::parse(b"").unwrap();
        assert!(empty_allow.is_empty() && empty_allow.format_into(&mut buf) == Some(0) && Allow::parse(b"GET POST") == Err(Error::Token));
        let ce = parse_content_encoding(b"x-gzip, br").unwrap();
        assert!(ce.contains(b"BR") && ce.contains_coding(ContentCoding::Gzip) && ce.contains_coding(ContentCoding::Br) && !ce.contains_coding(ContentCoding::Zstd));
        let n = ce.format_into(&mut buf).unwrap();
        assert_eq!((&buf[..n], ce.to_string().as_str()), (b"x-gzip, br".as_slice(), "x-gzip, br"));
        let n2 = format_content_encoding_into(&[ContentCoding::Zstd, ContentCoding::Gzip], &mut buf).unwrap();
        assert_eq!((&buf[..n2], ContentEncoding::parse(b"  ")), (b"zstd, gzip".as_slice(), Err(MediaError::InvalidContentEncoding)));
        let (v_any, v_fields) = (parse_vary(b" * ").unwrap(), Vary::parse(b"Accept-Encoding,  Origin").unwrap());
        assert_eq!((v_any.format_into(&mut buf[..1]), &buf[..1], v_any.to_string().as_str(), v_any.format_into(&mut [])), (Some(1), b"*".as_slice(), "*", None));
        let vn = v_fields.format_into(&mut buf).unwrap();
        assert_eq!((&buf[..vn], v_fields.to_string().as_str()), (b"Accept-Encoding, Origin".as_slice(), "Accept-Encoding, Origin"));
        let mt = parse_media_type(b"multipart/form-data; boundary=\"----abc;123\"; charset=utf-8").unwrap();
        let mn = mt.format_into(&mut buf).unwrap();
        assert_eq!((&buf[..mn], mt.to_string().as_str()), (b"multipart/form-data; boundary=\"----abc;123\"; charset=utf-8".as_slice(), "multipart/form-data; boundary=\"----abc;123\"; charset=utf-8"));
        assert_eq!(mt.format_into(&mut buf[..5]), None);
        for &(c_mod, c_assoc, expected) in &[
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
        ] {
            let n = c_mod.format_into(&mut buf).unwrap();
            assert_eq!((c_mod, c_mod.to_string().as_str(), &buf[..n]), (c_assoc, expected, expected.as_bytes()));
        }
        assert_eq!(parse_hsts(b"max-age=60; preload").unwrap(), StrictTransportSecurity::new(60).with_preload(true));
    }
}
mod perf_cliffs {
    use marbhttp_header::lazy::{build_header_index, get_all, get_header_checked, has_folded_line, index_headers, parse_head};
    use marbhttp_header::media::{parse_media_type, unescape_quoted_param};
    use marbhttp_header::range::{parse_byte_ranges_into, parse_content_range, parse_range_header, ByteRangeSpec, ContentRange};
    use marbhttp_header::span::{
        parse_headers as span_parse_headers, parse_headers_resume, parse_request, parse_request_resume, parse_request_secure_default, parse_request_secure_default_resume, Error, Header, KnownHeader, ParseCursor,
        RequestN,
    };
    use marbhttp_header::uri::{normalize_path, parse_target_bytes, HostKind, PathNormError, TargetForm};
    #[test]
    fn byte_ranges_bitwise_and_length_parity() {
        for inp in concat!(
            "bytes=0-0|bytes=0-9|bytes=-5|bytes=5-|bytes=0-1234|bytes=0-12345678|bytes=1-99999999|bytes=12345-12345678|bytes=0-1, 2-3|bytes=0-1,2-3,4-5|",
            "bytes=0-10, 20-30, 40-50, 60-70, 80-90, 100-110|bytes=0-99,100-199,200-299,300-399,400-499,500-599,600-699,700-799,800-899|",
            "bytes=0-10, 20-30, 40-50, 60-70, 80-90, 100-110, 120-130, -500, 999-|bytes=0-12345678, 12345679-23456789, 30000000-40000000, -12345678, 50000000-|",
            "bytes=10-5|bytes=0-10, 20-15|bytes=-|bytes=0-1,|bytes=0-1,  2-3|bytes=abc-def|bytes="
        )
        .split('|')
        {
            let inp = inp.as_bytes();
            let (stream, mut out) = (parse_range_header(inp).and_then(|it| it.collect::<Result<Vec<_>, _>>()), [ByteRangeSpec::From(0); 16]);
            let fast = parse_byte_ranges_into(inp, &mut out).map(|n| out[..n].to_vec());
            assert_eq!(fast.is_ok(), stream.is_ok(), "ok mismatch for {:?}", core::str::from_utf8(inp));
            if let (Ok(f), Ok(s)) = (fast, stream) {
                assert_eq!(f, s, "spec mismatch for {:?}", core::str::from_utf8(inp));
            }
        }
        assert_eq!(parse_byte_ranges_into(b"bytes=0-10, 20-30, 40-50, 60-70, 80-90, 100-110, 120-130", &mut [ByteRangeSpec::From(0); 3]), Err(marbhttp_header::range::RangeError::TooManyRanges));
    }
    #[test]
    fn normalize_path_dotdot_prefix_and_guards() {
        let prefix = "/".to_string() + &"segment/".repeat(16);
        let prefixed = ["a/../b", "a/b/../../c", "./a//b/../c/", "a/..", "a/%2e%2e/z"].into_iter().map(|s| format!("{prefix}{s}"));
        let bare = ["/a/b/..", "/a/b/../..", "/a/..", "/a/../../b", "/..", "/a/b/c/../../../.."].into_iter().map(String::from);
        for path in prefixed.chain(bare) {
            let (mut out1, mut out2) = ([0u8; 512], [0u8; 512]);
            let (r1, r2) = (normalize_path(path.as_bytes(), &mut out1).map(|p| p.as_bytes().to_vec()), marbhttp_header_secure::uri::normalize_path_slice(path.as_bytes(), &mut out2).map(|p| p.to_vec()));
            assert_eq!(r1.is_ok(), r2.is_ok(), "mismatch on {path}");
            if let (Ok(a), Ok(b)) = (r1, r2) {
                assert_eq!(a, b, "value mismatch on {path}");
            }
        }
        let deep = "/a".repeat(260) + "/..";
        assert_eq!((normalize_path(deep.as_bytes(), &mut [0u8; 1024]), normalize_path(b"/longsegment/..", &mut [0u8; 4])), (Err(PathNormError::PathTooDeep), Err(PathNormError::BufferTooSmall)));
    }
    #[test]
    fn short_headers_fast_path_parity() {
        for buf in [
            b"\r\n".as_slice(),
            b"\n",
            b"Host: a\r\n\r\n",
            b"Host: example.com\r\n\r\n",
            b"Host: example.com\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n",
            b"Host: example.com\nAccept: */*\nX-Test: val  \n\n",
            b"A: \r\nB: 1\r\nC: 2\r\nD: 3\r\nE: 4\r\nF: 5\r\nG: 6\r\nH: 7\r\n\r\n",
        ] {
            assert!(buf.len() <= 80);
            let (mut sh, mut ch) = ([Header::default(); 16], [marbhttp_header::EMPTY_HEADER; 16]);
            let (end_s, cnt_s) = span_parse_headers(buf, &mut sh).expect("span parse ok");
            let marbhttp_header::Status::Complete((end_c, slice_c)) = marbhttp_header::parse_headers(buf, &mut ch).expect("compat parse ok") else {
                panic!("expected Complete");
            };
            assert_eq!((end_s, cnt_s), (end_c, slice_c.len()));
            for i in 0..cnt_s {
                assert_eq!((sh[i].name.get(buf).unwrap(), sh[i].value.get(buf).unwrap()), (slice_c[i].name.as_bytes(), slice_c[i].value));
            }
        }
        let mut sh = [Header::default(); 2];
        for &(raw, err) in &[
            (b"Host: example.com\r\nAccept: */*\r\nX: 1\r\n\r\n".as_slice(), Error::TooManyHeaders),
            (b"Bad Name: example.com\r\n\r\n", Error::Invalid),
            (b"Host: bad\x01val\r\n\r\n", Error::Invalid),
            (b"Host: example.com\r\n", Error::Incomplete),
        ] {
            assert_eq!(span_parse_headers(raw, &mut sh), Err(err));
        }
    }
    fn assert_headers_resume_parity<const N: usize>(block: &[u8], steps: impl Iterator<Item = usize>) {
        let (mut h_one, mut cur_one, mut h_inc, mut cur_inc, mut inc) = ([Header::default(); N], ParseCursor::default(), [Header::default(); N], ParseCursor::default(), None);
        let one = parse_headers_resume(block, &mut h_one, &mut cur_one).expect("one-shot ok");
        for end in steps {
            match parse_headers_resume(&block[..end], &mut h_inc, &mut cur_inc) {
                Ok(v) => {
                    inc = Some(v);
                    break;
                }
                Err(Error::Incomplete) => {}
                Err(e) => panic!("unexpected err at {end}: {e:?}"),
            }
        }
        assert_eq!((Some(one), &h_one[..one.1]), (inc, &h_inc[..one.1]));
    }
    #[test]
    fn resumable_one_shot_vs_incremental_parity() {
        let hdr_block = b"Host: example.com\r\nUser-Agent: marb-test/1.0\r\nAccept: text/html,application/xhtml+xml\r\nConnection: keep-alive\r\n\r\n";
        assert_headers_resume_parity::<16>(hdr_block, 1..=hdr_block.len());
        for req in [
            b"GET /hello/world HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nUser-Agent: curl/8.0\r\n\r\n".as_slice(),
            b"GET /lf HTTP/1.1\nHost: example.com\nAccept: */*\n\n",
            b"GET /us HTTP/1.1\r\nHost: example.com\r\nX_Custom: 1\r\n\r\n",
        ] {
            let (mut o1, mut o2, mut c2) = (RequestN::<16>::default(), RequestN::<16>::default(), ParseCursor::default());
            assert_eq!(parse_request(req, &mut o1), parse_request_resume(req, &mut o2, &mut c2));
            assert_eq!((o1.method, o1.path, o1.version, o1.count, &o1.headers[..o1.count]), (o2.method, o2.path, o2.version, o2.count, &o2.headers[..o2.count]));
            let (mut s1, mut s2, mut sc2) = (RequestN::<16>::default(), RequestN::<16>::default(), ParseCursor::default());
            let (sr1, sr2) = (parse_request_secure_default(req, &mut s1), parse_request_secure_default_resume(req, &mut s2, &mut sc2));
            assert_eq!(sr1.is_ok(), sr2.is_ok());
            if let (Ok(a), Ok(b)) = (sr1, sr2) {
                assert_eq!((a, &s1.headers[..s1.count]), (b, &s2.headers[..s2.count]));
            }
        }
    }
    #[test]
    fn lazy_get_all_fold_and_next_parity() {
        let mut raw = Vec::from(&b"GET /items HTTP/1.1\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n"[..]);
        for i in 0..10 {
            raw.extend_from_slice(format!("X-Pad-{i}: value-padding-for-avx2-span-{i:04}\r\n").as_bytes());
            if i % 3 == 0 {
                raw.extend_from_slice(format!("set-cookie: c{i}=v{i}\r\n").as_bytes());
            }
        }
        raw.extend_from_slice(b"SET-COOKIE: last=99\r\n\r\n");
        let (lazy, mut via_next) = (parse_head(&raw).expect("lazy parse ok").0, Vec::new());
        for v in get_all(&raw, &lazy, b"Set-Cookie") {
            via_next.push(v.as_slice(&raw));
        }
        let via_collect: Vec<_> = get_all(&raw, &lazy, b"Set-Cookie").map(|s| s.as_slice(&raw)).collect();
        let via_fold = get_all(&raw, &lazy, b"Set-Cookie").fold(Vec::new(), |mut acc, v| {
            acc.push(v.as_slice(&raw));
            acc
        });
        assert_eq!((via_next.len(), &via_next, &via_next, via_next.len()), (7, &via_collect, &via_fold, get_all(&raw, &lazy, b"Set-Cookie").count()));
    }
    #[test]
    fn media_unescape_and_cached_params() {
        let (mut out, clean) = ([0u8; 128], b"no-backslashes-at-all-here");
        assert_eq!(unescape_quoted_param(clean, &mut out).unwrap().as_ptr(), clean.as_ptr());
        let (escaped, expected) = (b"prefix-0123456789abcdef\\\"mid-0123456789abcdef\\\\tail\\!", b"prefix-0123456789abcdef\"mid-0123456789abcdef\\tail!");
        assert_eq!(
            (unescape_quoted_param(escaped, &mut out).unwrap(), unescape_quoted_param(escaped, &mut vec![0u8; expected.len()]).unwrap(), unescape_quoted_param(escaped, &mut vec![0u8; expected.len() - 1])),
            (expected.as_slice(), expected.as_slice(), None)
        );
        assert_eq!(unescape_quoted_param(b"trailing\\", &mut out), None);
        let mt = parse_media_type(b"multipart/form-data; ; CHARSET=utf-8; boundary=\"----a\\\"b\\\\c\"; charset=latin1; foo=\"bar\\\"baz\"").unwrap();
        assert_eq!(
            (mt.charset(), mt.boundary(), mt.param(b"charset"), mt.param(b"BOUNDARY"), mt.param_unescaped(b"foo", &mut out)),
            (Some(b"utf-8".as_slice()), Some(b"----a\\\"b\\\\c".as_slice()), mt.charset(), mt.boundary(), Some(b"bar\"baz".as_slice()))
        );
    }
    #[test]
    fn range_short_and_large_offsets() {
        use ByteRangeSpec::*;
        super::assert_byte_ranges(&[
            (b"bytes=0-1023", &[FromTo(0, 1023)]),
            (b"bytes=-500", &[Suffix(500)]),
            (b"bytes=100-", &[From(100)]),
            (b"bytes=100000000-200000000", &[FromTo(100_000_000, 200_000_000)]),
            (b"bytes=100000000000000000-200000000000000000", &[FromTo(100_000_000_000_000_000, 200_000_000_000_000_000)]),
            (b"bytes=1234567890123456789-1234567890123456790", &[FromTo(1_234_567_890_123_456_789, 1_234_567_890_123_456_790)]),
            (b"bytes=0-9, 100000000-200000000, -1000000000", &[FromTo(0, 9), FromTo(100_000_000, 200_000_000), Suffix(1_000_000_000)]),
        ]);
        assert_eq!(parse_byte_ranges_into(b"bytes=99999999999999999999-99999999999999999999", &mut [From(0); 4]), Err(marbhttp_header::range::RangeError::Overflow));
        assert_eq!(parse_content_range(b"bytes 100000000-200000000/300000000"), Ok(ContentRange::Bytes { start: 100_000_000, end: 200_000_000, complete_len: Some(300_000_000) }));
    }
    #[test]
    fn short_headers_65_to_80b_and_lazy_guards() {
        for pad in 48..=63 {
            let mut raw = Vec::from(&b"Host: a\r\nX-P: "[..]);
            raw.resize(14 + pad, b'z');
            raw.extend_from_slice(b"\r\n\r\n");
            assert!((65..=81).contains(&raw.len()));
            let mut sh = [Header::default(); 8];
            let (end, cnt) = span_parse_headers(&raw, &mut sh).unwrap();
            assert_eq!((end, cnt, sh[1].value.as_slice(&raw).len()), (raw.len(), 2, pad));
        }
        let (raw, bad) = (b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Alpha: one\r\nX-Beta: two\r\nUser-Agent: marb/1.0\r\n\r\n", b"GET / HTTP/1.1\r\nHost: example.com\r\nBad Name: oops\r\nUser-Agent: marb/1.0\r\n\r\n");
        let ((h, _), (hb, _)) = (parse_head(raw).unwrap(), parse_head(bad).unwrap());
        assert_eq!(
            (get_header_checked(raw, &h, b"user-agent").unwrap().unwrap().as_slice(raw), get_header_checked(raw, &h, b"X-Missing").unwrap(), get_header_checked(bad, &hb, b"host")),
            (b"marb/1.0".as_slice(), None, Err(Error::Invalid))
        );
        for folded in
            [b"GET / HTTP/1.1\r\nA: 1\r\n B\r\n\r\n".as_slice(), b"GET / HTTP/1.1\r\nHost: example.com\r\n\tcont\r\n\r\n", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Long-Header: 0123456789abcdef\r\n folded\r\n\r\n"]
        {
            assert!(has_folded_line(folded, &parse_head(folded).unwrap().0));
        }
        assert!(!has_folded_line(raw, &h));
        let mut big = Vec::from(&b"GET / HTTP/1.1\r\nHost: big.example.com\r\n"[..]);
        for i in 0..70 {
            big.extend_from_slice(format!("X-H-{i:02}: val-{i:02}\r\n").as_bytes());
        }
        big.extend_from_slice(b"User-Agent: tail-ua\r\n\r\n");
        let ((hbig, _), mut hdrs) = (parse_head(&big).unwrap(), [Header::default(); 80]);
        let (idx, active) = index_headers(&big, &hbig, &mut hdrs).unwrap();
        assert_eq!(
            (active.len(), idx.get(KnownHeader::Host, &big, active), idx.get(KnownHeader::UserAgent, &big, active), build_header_index(&big, &hbig).get(KnownHeader::UserAgent, &big, active)),
            (72, Some(b"big.example.com".as_slice()), Some(b"tail-ua".as_slice()), Some(b"tail-ua".as_slice()))
        );
    }
    #[test]
    fn uri_empty_ipv4_connect_and_normalize_bounds() {
        assert_eq!(parse_target_bytes(b""), Err(marbhttp_header::span::SecureError::MalformedRequestTarget));
        assert!(parse_target_bytes(b"/ok/%2Fpath").is_ok());
        assert_eq!(parse_target_bytes(b"/bad/%ZZpath"), Err(marbhttp_header::span::SecureError::MalformedRequestTarget));
        let (ipv4, conn) = (parse_target_bytes(b"http://192.168.1.1:8080/v1/items?a=1").unwrap(), parse_target_bytes(b"example.com:443").unwrap());
        assert_eq!(
            (ipv4.form, ipv4.authority.unwrap().kind, ipv4.authority.unwrap().port, conn.form, conn.authority.unwrap().port, parse_target_bytes(b"*").unwrap().form),
            (TargetForm::Absolute, HostKind::Ipv4, Some(8080), TargetForm::Authority, Some(443), TargetForm::Asterisk)
        );
        let (mut out, long_clean) = ([0u8; 1024], "/".to_string() + &"seg12345/".repeat(64));
        assert!(long_clean.len() > 512);
        for clean in [b"/api/v1/ok".as_slice(), b"/short/1234567", long_clean.as_bytes()] {
            assert_eq!(normalize_path(clean, &mut out).unwrap().as_bytes(), clean);
        }
        let mt = parse_media_type(b"application/vnd.api+json; x_key=\"a\\\"b\"").unwrap();
        assert_eq!((mt.subtype, mt.param_unescaped(b"x_key", &mut out)), (b"vnd.api+json".as_slice(), Some(b"a\"b".as_slice())));
    }
    #[test]
    fn range_shift_64_overflow_wide_digits_and_short_fast_path() {
        use ByteRangeSpec::*;
        super::assert_byte_ranges(&[
            (b"bytes=0-9", &[FromTo(0, 9)]),
            (b"bytes=0-0", &[FromTo(0, 0)]),
            (b"bytes=-5", &[Suffix(5)]),
            (b"bytes=10-", &[From(10)]),
            (b"bytes=0-1, 2-3", &[FromTo(0, 1), FromTo(2, 3)]),
            (b"bytes=-0", &[Suffix(0)]),
            (b"bytes=0-999999999999999999", &[FromTo(0, 999_999_999_999_999_999)]),
            (b"bytes=1000000000-200000000000, -123456789012, 999999999999999999-", &[FromTo(1_000_000_000, 200_000_000_000), Suffix(123_456_789_012), From(999_999_999_999_999_999)]),
        ]);
        let mut out = [From(0); 8];
        assert_eq!(parse_byte_ranges_into(b"bytes=5-2", &mut out), Err(marbhttp_header::range::RangeError::InvalidBounds));
        assert_eq!(parse_byte_ranges_into(b"bytes=", &mut out), Err(marbhttp_header::range::RangeError::Empty));
        for pad in 0usize..12 {
            let mut hdr = b"bytes=0-1, 2-3, 4-5, 6-7, 8-9, 10-11, 12-13, 14-15, 16-17".to_vec();
            hdr.extend_from_slice(b", ");
            hdr.resize(hdr.len() + pad, b' ');
            hdr.extend_from_slice(b"18-19");
            let mut specs = [From(0); 16];
            assert_eq!(parse_byte_ranges_into(&hdr, &mut specs).unwrap(), 10, "len={}", hdr.len());
            assert_eq!(specs[9], FromTo(18, 19));
        }
        let exact69 = b"bytes=0-1, 2-3, 4-5, 6-7, 8-9, 10-11, 12-13, 14-15, 16-17, 18-19, 20-";
        assert_eq!(exact69.len(), 69);
        let mut specs = [From(0); 16];
        assert_eq!(parse_byte_ranges_into(exact69, &mut specs).unwrap(), 11);
        assert_eq!(specs[10], From(20));
        let trailing_comma = b"bytes=0-1, 2-3, 4-5, 6-7, 8-9, 10-11, 12-13, 14-15, 16-17, 18-19, 20-,";
        assert_eq!(trailing_comma.len(), 70);
        assert_eq!(parse_byte_ranges_into(trailing_comma, &mut specs), Err(marbhttp_header::range::RangeError::InvalidSyntax));
    }
    #[test]
    fn short_non_get_methods_and_digit_headers() {
        use marbhttp_header::{span::Request as SpanRequest, Request, Status, EMPTY_HEADER};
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
            let out = super::expect_req_ok(parse_request_secure_default(raw, &mut sec_req));
            assert_eq!((out.consumed, sec_req.method_slice(raw), sec_req.path_slice(raw), sec_req.count), (raw.len(), method.as_bytes(), path.as_bytes(), cnt));
            let mut hdrs = [EMPTY_HEADER; 16];
            let mut creq = Request::new(&mut hdrs);
            assert_eq!(creq.parse(raw), Ok(Status::Complete(raw.len())));
            assert_eq!((creq.method, creq.path, creq.headers.len()), (Some(method), Some(path), cnt));
        }
    }
    #[test]
    fn underscore_headers_avx2_tail_and_secure_parity() {
        use marbhttp_header::span::{parse_request_secure, Request as SpanRequest, SecureConfig, SecureError};
        let mut raw = b"GET /api/v2/items HTTP/1.1\r\nHost: api.example.com\r\nX_Custom_1: first\r\n".to_vec();
        for i in 0..16 {
            raw.extend_from_slice(format!("X-Header-{i:02}: value-{i:02}-padding\r\n").as_bytes());
        }
        raw.extend_from_slice(b"Connection: keep-alive\r\n\r\n");
        let mut req = SpanRequest::default();
        assert_eq!(parse_request_secure_default(&raw, &mut req), Err(SecureError::UnderscoreInHeaderName));
        let allow_us = SecureConfig::new().with_strict_no_underscores(false);
        let out = super::expect_req_ok(parse_request_secure(&raw, &mut req, &allow_us));
        assert_eq!((out.consumed, req.count), (raw.len(), 19));
        assert_eq!(req.get_header(&raw, b"X_Custom_1"), Some(b"first".as_slice()));
        assert!(out.connection.has_keep_alive());
        let mut bare_lf = raw.clone();
        let idx = bare_lf.windows(2).rposition(|w| w == b"\r\n").unwrap();
        bare_lf.remove(idx);
        assert_eq!(parse_request_secure(&bare_lf, &mut req, &allow_us), Err(SecureError::BareLineEnding));
    }
    #[test]
    fn short_32_63_byte_responses_and_digit_headers() {
        use marbhttp_header::span::{parse_response, parse_response_secure, parse_response_secure_default, Response as SpanResponse, SecureConfig, SecureError};
        let cases: &[&[u8]] = &[b"HTTP/1.1 200 OK\r\nX-HTTP2: 1\r\nContent-Length: 0\r\n\r\n", b"HTTP/1.1 204 No Content\r\nX-1: a\r\nX-2: b\r\n\r\n", b"HTTP/1.1 200 OK\r\nX_U: 1\r\nX-2: 2\r\n\r\n"];
        for &raw in cases {
            let mut resp = SpanResponse::default();
            assert_eq!(parse_response(raw, &mut resp), Ok(raw.len()));
            let allow_us = SecureConfig::new().with_strict_no_underscores(false);
            let out = super::expect_resp_ok(parse_response_secure(raw, &mut resp, &allow_us));
            assert_eq!(out.consumed, raw.len());
        }
        let mut resp = SpanResponse::default();
        assert_eq!(parse_response_secure_default(cases[2], &mut resp), Err(SecureError::UnderscoreInHeaderName));
    }
    #[test]
    fn short_custom_method_differential_parity() {
        use marbhttp_header::span::{parse_request_secure, verify_http1_request_head, SecureStatus};
        use marbhttp_header_secure::SecureConfig;
        let mut cfg_any = SecureConfig::default();
        cfg_any.allow_any_method = true;
        let cfg_strict = SecureConfig::default();
        let mut req = RequestN::<16>::default();
        for raw in concat!(
            "A / HTTP/1.1\r\nHost: example.com\r\n\r\n|",
            "A /a HTTP/1.1\r\nHost: example.com\r\n\r\n|",
            "AB / HTTP/1.1\r\nHost: example.com\r\n\r\n|",
            "AB /x?k=1 HTTP/1.1\r\nHost: example.com\r\n\r\n|",
            "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n|",
            "POST /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n|",
            "PURGE /cache HTTP/1.1\r\nHost: example.com\r\n\r\n|",
            " / HTTP/1.1\r\nHost: example.com\r\n\r\n|",
            "   / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        )
        .split('|')
        {
            let raw = raw.as_bytes();
            let (r_sec, r_hdr) = (verify_http1_request_head(raw, &cfg_any), parse_request_secure(raw, &mut req, &cfg_any));
            assert_eq!(r_sec.is_ok(), r_hdr.is_ok(), "parity mismatch (allow_any_method=true) on {:?}", core::str::from_utf8(raw));
            if let (Ok(os), Ok(SecureStatus::Complete(oh))) = (r_sec, r_hdr) {
                assert_eq!((os.method.as_slice(raw), os.path.as_slice(raw), os.consumed), (oh.method.as_slice(raw), oh.path.as_slice(raw), oh.consumed));
            }
            assert_eq!(verify_http1_request_head(raw, &cfg_strict).is_ok(), parse_request_secure(raw, &mut req, &cfg_strict).is_ok(), "parity mismatch (allow_any_method=false) on {:?}", core::str::from_utf8(raw));
        }
        for (raw, m) in [(b"A / HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(), b"A".as_slice()), (b"AB / HTTP/1.1\r\nHost: example.com\r\n\r\n", b"AB")] {
            let o = verify_http1_request_head(raw, &cfg_any).unwrap();
            assert_eq!((o.method.as_slice(raw), o.path.as_slice(raw)), (m, b"/".as_slice()));
        }
    }
    #[test]
    fn verify_http1_request_head_comprehensive_suite() {
        use marbhttp_header::span::verify_http1_request_head;
        use marbhttp_header_secure::{binary_http::write_verified_http1_request, Header, ParseError, SecureConfig, SecureError, Span};
        let cfg = SecureConfig::new();
        for (raw, ok) in [
            (b"GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(), true),
            (b"GET /bad HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", false),
            (b"GET /smug HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", false),
            (b"GET /ctl HTTP/1.1\r\nHost: a\r\nX-Test: a\x00b\r\n\r\n", false),
        ] {
            assert_eq!(verify_http1_request_head(raw, &cfg).is_ok(), ok);
        }
        let verified = verify_http1_request_head(b"GET /api/v1/items HTTP/1.1\r\nHost: api.example.com\r\nConnection: keep-alive\r\nContent-Length: 42\r\nX-Custom-1: alpha\r\nX-Custom-2: beta\r\n\r\n", &cfg).unwrap();
        assert_eq!((verified.header_count, verified.content_length, verified.should_keep_alive()), (5, Some(42), true));
        assert!(verify_http1_request_head(b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Obs: caf\xc3\xa9\r\n\r\n", &cfg).is_ok());
        assert!(matches!(verify_http1_request_head(b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Bad: a\x01b\r\n\r\n", &cfg), Err(SecureError::Parse(marbhttp_header::span::ParseError::Invalid))));
        assert_eq!(verify_http1_request_head(b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Bare: a\n\r\n", &cfg), Err(SecureError::BareLineEnding));
        assert!(matches!(verify_http1_request_head(b"GET / HTTP/1.1\r\nHost: a.com\r\nNoColon\r\n\r\n", &cfg), Err(SecureError::Parse(marbhttp_header::span::ParseError::Invalid))));

        // Strict no-underscores
        let strict_cfg = SecureConfig::new().with_strict_no_underscores(true);
        assert!(matches!(verify_http1_request_head(b"GET / HTTP/1.1\r\nHost: example.com\r\nX_Bad: 1\r\n\r\n", &strict_cfg), Err(SecureError::UnderscoreInHeaderName)));

        // Head size cap vs body bytes and bare LF handling
        let (small_cfg, lax_cfg, head, too_big) =
            (cfg.with_max_head(64), cfg.with_strict_crlf(false), b"GET / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 100\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\n\r\n");
        let with_body = [head.as_slice(), &[b'x'; 100]].concat();
        let vo = verify_http1_request_head(&with_body, &small_cfg).unwrap();
        assert_eq!((vo.consumed, vo.content_length, verify_http1_request_head(too_big, &small_cfg)), (head.len(), Some(100), Err(SecureError::TooLarge)));
        for bare_lf in [b"GET / HTTP/1.1\nHost: a.com\r\n\r\n".as_slice(), b"GET / HTTP/1.1\r\nHost: a.com\n\r\n", b"GET / HTTP/1.1\r\nHost: a.com\r\n\n", b"GET / HTTP/1.1\nHost: a.com\n\n"] {
            let v_lax = verify_http1_request_head(bare_lf, &lax_cfg).unwrap();
            assert_eq!((verify_http1_request_head(bare_lf, &cfg), v_lax.consumed, v_lax.version), (Err(SecureError::BareLineEnding), bare_lf.len(), 1));
        }

        // Leading empty lines & strict CRLF parity
        let (raw_1, raw_2, raw_lf) = (b"\r\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n", b"\r\n\r\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n", b"\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let (cfg_def, cfg_opt, cfg_2, cfg_lax) = (
            SecureConfig::default(),
            SecureConfig::default().with_allow_leading_empty_crlf(true),
            SecureConfig::default().with_max_leading_empty_lines(2),
            SecureConfig::default().with_strict_crlf(false).with_max_leading_empty_lines(1),
        );
        for (raw, c, exp_err) in [
            (raw_1.as_slice(), &cfg_def, Some(SecureError::TooManyLeadingEmptyLines)),
            (raw_1.as_slice(), &cfg_opt, None),
            (raw_2.as_slice(), &cfg_def, Some(SecureError::TooManyLeadingEmptyLines)),
            (raw_2.as_slice(), &cfg_opt, Some(SecureError::TooManyLeadingEmptyLines)),
            (raw_lf.as_slice(), &cfg_def, Some(SecureError::BareLineEnding)),
            (raw_lf.as_slice(), &cfg_opt, Some(SecureError::BareLineEnding)),
            (raw_2.as_slice(), &cfg_2, None),
            (raw_lf.as_slice(), &cfg_lax, None),
        ] {
            assert_eq!(verify_http1_request_head(raw, c).err(), exp_err);
        }

        // Chunked TE & smuggling guards
        let req_ok = b"POST /upload HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
        let out = verify_http1_request_head(req_ok, &cfg).unwrap();
        assert_eq!((out.is_chunked, out.header_count), (true, 2));
        assert_eq!(verify_http1_request_head(b"POST /up HTTP/1.0\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n", &cfg), Err(SecureError::MalformedTransferEncoding));
        assert_eq!(verify_http1_request_head(b"POST /up HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", &cfg), Err(SecureError::ContentLengthAndTransferEncoding));
        assert_eq!(verify_http1_request_head(b"POST /up HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n", &cfg), Err(SecureError::ContentLengthAndTransferEncoding));
        assert_eq!(verify_http1_request_head(b"POST /up HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", &cfg), Err(SecureError::DuplicateTransferEncoding));

        // Value EOL & CTL boundaries
        for len in [0usize, 1, 7, 8, 9, 15, 16, 17, 23, 24, 25, 31, 32, 33, 64] {
            let val = vec![b'v'; len];
            let mut req = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Test: ".to_vec();
            req.extend_from_slice(&val);
            req.extend_from_slice(b"\r\n\r\n");
            let out = verify_http1_request_head(&req, &cfg).unwrap();
            assert_eq!((out.consumed, out.header_count), (req.len(), 2), "len={len}");
            if len > 0 {
                for bad_b in [0x01u8, 0x7Fu8, b'\r', b'\n'] {
                    for pos in [0, len / 2, len - 1] {
                        let mut bad = req.clone();
                        bad[43 + pos] = bad_b;
                        let res = verify_http1_request_head(&bad, &cfg);
                        if matches!(bad_b, b'\r' | b'\n') {
                            assert!(matches!(res, Err(SecureError::Parse(ParseError::Invalid) | SecureError::BareLineEnding)), "len={len} pos={pos} bad_b={bad_b:#x} got={res:?}");
                        } else {
                            assert_eq!(res, Err(SecureError::Parse(ParseError::Invalid)), "len={len} pos={pos} bad_b={bad_b:#x}");
                        }
                    }
                }
            }
        }

        // Exact parity between write_verified_http1_request and verify_http1_request_head
        let mut buf = Vec::new();
        let mut push = |s: &[u8]| {
            let off = buf.len() as u32;
            buf.extend_from_slice(s);
            Span { off, len: s.len() as u32 }
        };
        let m = push(b"POST");
        let a = Some(push(b"api.example"));
        let p = Some(push(b"/items"));
        let h_name = push(b"host");
        let h_val = push(b"API.EXAMPLE");
        let cl_name = push(b"content-length");
        let cl_val = push(b"42");
        let hdrs = [Header { name: h_name, value: h_val }, Header { name: cl_name, value: cl_val }];
        let (direct, wire) = super::with_sink::<256, _>(|s| write_verified_http1_request((m, a, p, Some(h_val)), &hdrs, &buf, &cfg, s).unwrap());
        let re_verified = verify_http1_request_head(&wire, &cfg).unwrap();
        assert_eq!(direct, re_verified);
        assert_eq!(direct.host.map(|s| s.as_slice(&wire)), re_verified.host.map(|s| s.as_slice(&wire)));
    }
    #[test]
    fn range_5_to_8_digit_fast_path() {
        use marbhttp_header::range::RangeError;
        use ByteRangeSpec::*;
        super::assert_byte_ranges(&[
            (b"bytes=0-0", &[FromTo(0, 0)]),
            (b"bytes=1-9", &[FromTo(1, 9)]),
            (b"bytes=10000-99999", &[FromTo(10_000, 99_999)]),
            (b"bytes=123456-789012", &[FromTo(123_456, 789_012)]),
            (b"bytes=10000000-99999999", &[FromTo(10_000_000, 99_999_999)]),
            (b"bytes=123456789-987654321", &[FromTo(123_456_789, 987_654_321)]),
            (b"bytes=1000000000000-9999999999999", &[FromTo(1_000_000_000_000, 9_999_999_999_999)]),
            (b"bytes=123456789012345678-999999999999999999", &[FromTo(123_456_789_012_345_678, 999_999_999_999_999_999)]),
            (b"bytes=18446744073709551614-18446744073709551615", &[FromTo(u64::MAX - 1, u64::MAX)]),
            (b"bytes=-12345678", &[Suffix(12_345_678)]),
            (b"bytes=-123456789012345678", &[Suffix(123_456_789_012_345_678)]),
            (b"bytes=99999999-", &[From(99_999_999)]),
            (b"bytes=123456789012345678-", &[From(123_456_789_012_345_678)]),
            (
                b"bytes=10000-20000, 100000-200000, 10000000-99999999, 100000000000-200000000000",
                &[FromTo(10_000, 20_000), FromTo(100_000, 200_000), FromTo(10_000_000, 99_999_999), FromTo(100_000_000_000, 200_000_000_000)],
            ),
        ]);
        let mut out = [From(0); 8];
        for (bad, exp_err) in [
            (b"bytes=99999-10000".as_slice(), RangeError::InvalidBounds),
            (b"bytes=18446744073709551616-18446744073709551617", RangeError::Overflow),
            (b"bytes=-18446744073709551616", RangeError::Overflow),
            (b"bytes=123456789012345678901-", RangeError::Overflow),
        ] {
            assert_eq!((parse_byte_ranges_into(bad, &mut out), parse_range_header(bad).and_then(|it| it.collect::<Result<Vec<_>, _>>())), (Err(exp_err), Err(exp_err)));
        }
    }
    #[test]
    fn avx2_64_resumable_and_lazy_header_parity() {
        // > 64B header block exercises 64-byte AVX2 kernels for resumable, checked lookup, and build_header_index
        let mut req = Vec::from(b"GET /api/v2/items HTTP/1.1\r\nHost: api.example.com\r\n".as_slice());
        for i in 0..12 {
            req.extend_from_slice(format!("X-Custom-Header-{i:02}: value-payload-{i:02}-abcdefgh\r\n").as_bytes());
        }
        req.extend_from_slice(b"User-Agent: marbhttp-avx2-64/1.0\r\nConnection: keep-alive\r\n\r\n");
        let (head, consumed) = parse_head(&req).unwrap();
        assert_eq!(consumed, req.len());
        assert_eq!(get_header_checked(&req, &head, b"user-agent").unwrap().unwrap().as_slice(&req), b"marbhttp-avx2-64/1.0");
        assert_eq!(get_header_checked(&req, &head, b"x-missing").unwrap(), None);
        let hdr_start = head.headers_start as usize;
        let hdr_len = req[hdr_start..].len();
        assert_headers_resume_parity::<24>(&req[hdr_start..], (1..=hdr_len).step_by(17).chain(core::iter::once(hdr_len)));
        let mut hs_one = [Header::default(); 24];
        let (idx, active) = index_headers(&req, &head, &mut hs_one).unwrap();
        assert_eq!(idx, build_header_index(&req, &head));
        assert_eq!(idx.get(KnownHeader::UserAgent, &req, active), Some(b"marbhttp-avx2-64/1.0".as_slice()));
    }
    #[test]
    fn secure_leading_empty_lines_and_formatter_edge_cases() {
        use marbhttp_header::cond::{CacheControl, EntityTag, HttpDate, RetryAfter, Vary};
        use marbhttp_header::media::parse_content_encoding;
        use marbhttp_header::span::{parse_request_secure, SecureConfig, SecureError, SecureStatus};
        use marbhttp_header::Allow;
        // Leading empty lines: exact span offsets & strict_crlf handling
        let raw_crlf = b"\r\n\r\nGET /lead HTTP/1.1\r\nHost: example.com\r\nContent-Length: 7\r\n\r\n";
        let (mut req, cfg) = (RequestN::<16>::default(), SecureConfig::default().with_max_leading_empty_lines(2));
        let SecureStatus::Complete(out) = parse_request_secure(raw_crlf, &mut req, &cfg).unwrap() else { panic!("expected Complete") };
        assert_eq!((out.consumed, out.content_length, out.header_count, req.method.as_slice(raw_crlf), req.path.as_slice(raw_crlf)), (raw_crlf.len(), Some(7), 2, b"GET".as_slice(), b"/lead".as_slice()));
        let hs = req.headers_slice();
        assert_eq!(
            (hs[0].name.as_slice(raw_crlf), hs[0].value.as_slice(raw_crlf), hs[1].name.as_slice(raw_crlf), hs[1].value.as_slice(raw_crlf)),
            (b"Host".as_slice(), b"example.com".as_slice(), b"Content-Length".as_slice(), b"7".as_slice())
        );
        let raw_lf = b"\nGET /lf HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let (mut strict_cfg, mut lax_cfg) = (cfg, cfg);
        (strict_cfg.strict_crlf, lax_cfg.strict_crlf) = (true, false);
        assert_eq!(parse_request_secure(raw_lf, &mut RequestN::<16>::default(), &strict_cfg), Err(SecureError::BareLineEnding));
        let mut lax_req = RequestN::<16>::default();
        let SecureStatus::Complete(lax_out) = parse_request_secure(raw_lf, &mut lax_req, &lax_cfg).unwrap() else { panic!("expected Complete for lax bare LF") };
        assert_eq!((lax_out.consumed, lax_req.path.as_slice(raw_lf)), (raw_lf.len(), b"/lf".as_slice()));
        // Formatter edge cases (u64 boundaries, leap day, buffer-too-small, token lists)
        let mut buf = [0u8; 128];
        let dt = HttpDate { year: 2024, month: 2, day: 29, hour: 23, minute: 59, second: 59 };
        assert_eq!((dt.format_into(&mut buf), dt.format_into(&mut [0u8; 28]), format!("{dt}").as_str()), (Some("Thu, 29 Feb 2024 23:59:59 GMT"), None, "Thu, 29 Feb 2024 23:59:59 GMT"));
        for (s, e, len, exp) in [
            (0u64, 0u64, Some(1u64), "bytes 0-0/1"),
            (0, 9, Some(10), "bytes 0-9/10"),
            (10, 99, Some(100), "bytes 10-99/100"),
            (100, u64::MAX - 1, Some(u64::MAX), "bytes 100-18446744073709551614/18446744073709551615"),
            (1, 2, None, "bytes 1-2/*"),
        ] {
            let cr = ContentRange::Bytes { start: s, end: e, complete_len: len };
            let mut small = [0u8; 64];
            assert_eq!((cr.format_into(&mut buf), format!("{cr}").as_str(), cr.format_into(&mut small[..exp.len() - 1])), (Some(exp), exp, None));
        }
        assert_eq!(
            (RetryAfter::DelaySeconds(u64::MAX).format_into(&mut buf), RetryAfter::DelaySeconds(0).format_into(&mut [0u8; 8]), format!("{}", EntityTag { weak: true, tag: b"abc" }).as_str()),
            (Some("18446744073709551615"), Some("0"), "W/\"abc\"")
        );
        let mut cc = CacheControl::default().with_private(true).with_no_store(true);
        cc.max_age = Some(u32::MAX);
        let (allow, vary, ce) = (Allow::parse(b"GET, , POST , HEAD").unwrap(), Vary::parse(b"Accept-Encoding, , User-Agent").unwrap(), parse_content_encoding(b"gzip, , br").unwrap());
        let check_fmt = |got: &[u8], disp: String, exp: &str| assert_eq!((got, disp.as_str()), (exp.as_bytes(), exp));
        let n = cc.format_into(&mut buf).unwrap();
        check_fmt(&buf[..n], format!("{cc}"), "private, no-store, max-age=4294967295");
        let n = allow.format_into(&mut buf).unwrap();
        check_fmt(&buf[..n], format!("{allow}"), "GET, POST, HEAD");
        let n = vary.format_into(&mut buf).unwrap();
        check_fmt(&buf[..n], format!("{vary}"), "Accept-Encoding, User-Agent");
        let n = ce.format_into(&mut buf).unwrap();
        check_fmt(&buf[..n], format!("{ce}"), "gzip, br");
    }
    #[test]
    fn api_harmonization_and_header_dedup_parity() {
        use crate::common::hash_of;
        use marbhttp_header::span::diagnostic::SyntaxErrorKind;
        use marbhttp_header::span::SpanConfig;
        use marbhttp_header::uri::{PathNormError, UriNormalizeError};
        use marbhttp_header::ParserConfig;
        // SyntaxErrorKind implements core::error::Error
        let err_ref: &dyn core::error::Error = &SyntaxErrorKind::Method;
        assert!(!err_ref.to_string().is_empty());
        // ParserConfig and SpanConfig implement Hash
        let mut pc_mod = ParserConfig::new();
        pc_mod.allow_spaces_after_header_name_in_responses(true);
        let mut sc_mod = SpanConfig::new();
        sc_mod.allow_relaxed_header_values = true;
        assert!(hash_of(&ParserConfig::new()) == hash_of(&ParserConfig::new()) && hash_of(&ParserConfig::new()) != hash_of(&pc_mod));
        assert!(hash_of(&SpanConfig::new()) == hash_of(&SpanConfig::new()) && hash_of(&SpanConfig::new()) != hash_of(&sc_mod));
        // Re-exports: content_disposition and alloc HeaderMap / BoundedVecSink types
        assert_eq!(marbhttp_header::content_disposition::parse_content_disposition(b"attachment; filename=\"report.pdf\"").unwrap().filename, Some(b"report.pdf".as_slice()));
        #[cfg(feature = "alloc")]
        {
            use marbhttp_header::{
                BoundedVecSink, ByteSink, Entry, Extensions, HeaderMap, HeaderMapAllValues, HeaderMapDrain, HeaderMapFlagsIter, HeaderMapIndexingIter, HeaderMapKeys, IndexingMode, OccupiedEntry, VacantEntry,
            };
            let mut buf = Vec::new();
            let mut sink = BoundedVecSink::new(&mut buf, 16);
            sink.try_extend_from_slice(b"ok").unwrap();
            assert_eq!(sink.as_slice(), b"ok");
            let mut map = HeaderMap::new();
            let Entry::Vacant(v) = map.entry(b"x-test".as_slice()) else { panic!("expected vacant") };
            let v: VacantEntry<'_, &[u8]> = v;
            v.insert_sensitive(b"1").unwrap();
            let Entry::Occupied(mut o) = map.entry(b"x-test".as_slice()) else { panic!("expected occupied") };
            let o_ref: &mut OccupiedEntry<'_> = &mut o;
            o_ref.append(b"2").unwrap();
            let (keys, vals, flags_it, idx_it): (HeaderMapKeys<'_>, HeaderMapAllValues<'_>, HeaderMapFlagsIter<'_>, HeaderMapIndexingIter<'_>) =
                (map.keys(), map.values(), map.iter_with_flags(), map.iter_with_indexing_modes());
            let mut ext = Extensions::new();
            ext.insert(7u32);
            assert_eq!((keys.count(), vals.count(), flags_it.count(), idx_it.collect::<Vec<_>>()[0].2, ext.get::<u32>()), (1, 2, 2, IndexingMode::NeverIndexed, Some(&7u32)));
            let dr: HeaderMapDrain<'_> = map.drain();
            assert_eq!(dr.count(), 2);
        }
        // Re-exports: websocket and URI builder/resolver
        {
            use marbhttp_header::uri::{resolve_reference_slice, UriBuilder};
            use marbhttp_header::websocket::{SecWebSocketAccept, SecWebSocketKey};
            let key = SecWebSocketKey::parse(b"dGhlIHNhbXBsZSBub25jZQ==").unwrap();
            let (_, uri_out) = super::with_sink::<64, _>(|s| UriBuilder::new().path(b"/reexport").write_into(s).unwrap());
            let mut out = [0u8; 64];
            assert_eq!((SecWebSocketAccept::from(key).as_bytes(), uri_out.as_slice()), (b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", b"/reexport".as_slice()));
            assert_eq!(resolve_reference_slice(b"http://a/b/c/d;p?q", b"../g", &mut out).unwrap(), b"http://a/b/g");
        }
        // From<UriNormalizeError> for PathNormError
        for (src, dst) in [
            (UriNormalizeError::InvalidPercentEncoding, PathNormError::InvalidPercentEncoding),
            (UriNormalizeError::EmbeddedNul, PathNormError::EmbeddedNul),
            (UriNormalizeError::BufferTooSmall, PathNormError::BufferTooSmall),
            (UriNormalizeError::PathTraversal, PathNormError::PathTraversal),
            (UriNormalizeError::PathTooDeep, PathNormError::PathTooDeep),
        ] {
            assert_eq!(PathNormError::from(src), dst);
        }
        // Delegation parity with marbhttp-header-secure
        for name in concat!(
            "connection|Keep-Alive|Proxy-Authenticate|Proxy-Authorization|Proxy-Connection|TE|Trailer|",
            "Transfer-Encoding|Upgrade|Forwarded|X-Forwarded-For|X-Forwarded-Host|X-Forwarded-Proto|",
            "X-Real-IP|True-Client-IP|CF-Connecting-IP|Content-Type|Host|X-Custom"
        )
        .split('|')
        {
            let name = name.as_bytes();
            assert_eq!(marbhttp_header::is_hop_by_hop_header(name), marbhttp_header_secure::is_hop_by_hop_header(name), "hop-by-hop mismatch for {name:?}");
            assert_eq!(marbhttp_header::is_protected_forwarding_header(name), marbhttp_header_secure::is_protected_forwarding_header(name), "protected-forwarding mismatch for {name:?}");
        }
    }
}

mod header_codec_and_lenient_tests {
    use marbhttp_header::cond::{CacheControl, EntityTag};
    use marbhttp_header::media::{Accept, AcceptLanguage, ContentEncoding, MediaType};
    use marbhttp_header::range::{parse_byte_ranges_into, parse_range_header, ByteRangeSpec};
    use marbhttp_header::span::{parse_request_with_config, Request, SpanConfig};
    use marbhttp_header::uri::parse_target_bytes;
    use marbhttp_header::{parse_headers, ParserConfig, SliceSink, Status, EMPTY_HEADER};

    #[test]
    fn accept_sizes_chunked_negotiation_and_codec_format_parity() {
        // Shrunk Accept and AcceptLanguage stack sizes + >8 ranges negotiate via fallback / chunked paths
        assert!(core::mem::size_of::<Accept<'_>>() <= 128 && core::mem::size_of::<AcceptLanguage<'_>>() <= 80);
        let many_accept = Accept::parse(b"a/1;q=0.1, a/2;q=0.2, a/3;q=0.3, a/4;q=0.4, a/5;q=0.5, a/6;q=0.6, a/7;q=0.7, a/8;q=0.8, a/9;q=0.9, application/json;q=1.0").unwrap();
        let offered: Vec<&[u8]> = (0..40).map(|i| if i == 37 { b"application/json".as_slice() } else { b"text/plain".as_slice() }).collect();
        let many_lang = AcceptLanguage::parse(b"aa;q=0.1, bb;q=0.2, cc;q=0.3, dd;q=0.4, ee;q=0.5, ff;q=0.6, gg;q=0.7, hh;q=0.8, en-US;q=0.95").unwrap();
        assert_eq!(
            (many_accept.iter().count(), many_accept.negotiate(&offered), many_lang.iter().count(), many_lang.negotiate(&[b"fr", b"en-US", b"de"])),
            (10, Some(b"application/json".as_slice()), 9, Some(b"en-US".as_slice()))
        );

        // Direct encoding / Display parity for MediaType, EntityTag, CacheControl, ContentEncoding
        fn check_fmt<T: core::fmt::Display>(v: T, enc: impl FnOnce(&T, &mut SliceSink<'_>) -> usize, expected: &str) {
            let (n, out) = crate::common::with_sink::<128, _>(|s| enc(&v, s));
            assert_eq!((&out[..n], v.to_string().as_str()), (expected.as_bytes(), expected));
        }
        check_fmt(MediaType::APPLICATION_JSON, |v, s| v.encode(s).unwrap(), "application/json");
        check_fmt(EntityTag::parse(br#"W/"v42-etag""#).unwrap(), |v, s| v.encode(s).unwrap(), r#"W/"v42-etag""#);
        check_fmt(CacheControl::parse(b"public, max-age=300, stale-while-revalidate=60").unwrap(), |v, s| v.encode(s).unwrap(), "public, max-age=300, stale-while-revalidate=60");
        check_fmt(ContentEncoding::parse(b"gzip, br").unwrap(), |v, s| v.encode(s).unwrap(), "gzip, br");
    }

    #[test]
    fn lenient_single_pass_compat_error_non_clobber_and_uri_percent_prefix() {
        // Lenient SpanConfig & ParserConfig
        let (raw_space, mut sreq, mut hdrs) = (b"GET  /hello  HTTP/1.1\r\nHost: example.com\r\n\r\n", Request::default(), [EMPTY_HEADER; 8]);
        let (scfg, pcfg) = (SpanConfig::new().with_allow_multiple_spaces_in_request_line_delimiters(true), ParserConfig::default().with_allow_multiple_spaces_in_request_line_delimiters(true));
        let mut creq = marbhttp_header::Request::new(&mut hdrs);
        assert_eq!(
            (parse_request_with_config(raw_space, &mut sreq, &scfg), sreq.path.as_slice(raw_space), pcfg.parse_request(&mut creq, raw_space), creq.path),
            (Ok(raw_space.len()), b"/hello".as_slice(), Ok(Status::Complete(raw_space.len())), Some("/hello"))
        );

        // Compat parse_headers error does not clobber untouched tail slots
        let mut ch = [marbhttp_header::Header { name: "SENTINEL", value: b"KEEP" }; 8];
        assert_eq!(parse_headers(b"Host: example.com\r\nX-Good: ok\r\nBad Name: oops\r\n\r\n", &mut ch), Err(marbhttp_header::Error::HeaderName));
        assert_eq!((ch[7].name, ch[7].value), ("SENTINEL", b"KEEP".as_slice()));

        // IfRange::encode rejects CWE-113 CRLF/CTL injection and empty values
        for bad_ir in [
            marbhttp_header::range::IfRange::EntityTag(b"\"abc\"\r\nX-Evil: 1"),
            marbhttp_header::range::IfRange::HttpDate(b"Wed, 21 Oct 2015 07:28:00 GMT\nSet-Cookie: a=1"),
            marbhttp_header::range::IfRange::EntityTag(b"\"a\0b\""),
            marbhttp_header::range::IfRange::EntityTag(b"\"a\x7fb\""),
            marbhttp_header::range::IfRange::EntityTag(b""),
        ] {
            assert_eq!(super::with_sink::<64, _>(|s| bad_ir.encode(s)), (Err(marbhttp_header::SinkOverflow), Vec::new()));
        }
        assert_eq!(super::with_sink::<64, _>(|s| marbhttp_header::range::IfRange::EntityTag(b"\"v1\"").encode(s)), (Ok(4), b"\"v1\"".to_vec()));

        // Percent-encoded origin URIs across 8..=64B (both with '?' before and after '%20')
        for raw in "/a%20b?x=1|/hello?q=a%20b|/0123456789abcdef/path%2Fseg?k=v|/0123456789abcdef?k=val%20encoded|/0123456789abcdef/0123456789abcdef/seg%201?q=2|/0123456789abcdef/0123456789abcdef?q=val%2012345".split('|')
        {
            assert!(parse_target_bytes(raw.as_bytes()).expect("valid percent-encoded origin URI").path_and_query.unwrap().query.is_some());
        }

        // ByteRangeIter fast path parity with parse_byte_ranges_into
        let hdr = b"bytes=0-10, 20-30, -50, 100-";
        let iter_res: Vec<_> = parse_range_header(hdr).unwrap().collect::<Result<_, _>>().unwrap();
        let mut arr = [ByteRangeSpec::From(0); 8];
        let n = parse_byte_ranges_into(hdr, &mut arr).unwrap();
        assert_eq!(iter_res, arr[..n]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn if_range_typed_header_and_link_reexport() {
        use marbhttp_header::range::IfRange;
        use marbhttp_header::{HeaderMap, HeaderMapStrValues, KnownHeader};

        let mut map = HeaderMap::new();
        for raw in [br#""abc123""#.as_slice(), b"Wed, 21 Oct 2015 07:28:00 GMT"] {
            let ir = IfRange::parse(raw).unwrap();
            map.typed_insert(&ir).unwrap();
            assert_eq!(map.typed_get::<IfRange<'_>>().unwrap().unwrap(), ir);
        }
        let link = marbhttp_header::link::parse_link(b"</p2>; rel=next").unwrap();
        map.typed_insert(&link).unwrap();
        let vals: HeaderMapStrValues<'_> = map.get_all_str(KnownHeader::Link);
        assert_eq!(vals.collect::<Vec<_>>(), vec![Ok("</p2>; rel=next")]);
    }
}

mod header_simd_and_lazy_tests {
    use marbhttp_header::lazy::{build_header_index, index_headers, parse_head};
    use marbhttp_header::span::{
        parse_headers_resume, parse_request, parse_request_resume, parse_request_resume_with_headers, parse_request_secure, parse_request_secure_default, parse_request_secure_default_resume, parse_request_secure_resume,
        parse_request_with_config, parse_response, parse_response_resume, parse_response_resume_with_headers, parse_response_secure_default, parse_response_secure_default_resume, parse_response_with_config, Error,
        Header, ParseCursor, Request, RequestN, Response, ResponseN, SecureConfig, SecureError, SecureResponseStatus, SecureStatus, SpanConfig,
    };
    use marbhttp_header::{ParserConfig, Status};

    #[test]
    fn fused_secure_single_pass_sec_mask_edge_cases() {
        let (mut req, mut resp) = (Request::default(), Response::default());
        assert!(matches!(parse_request_secure_default(b"GET / HTTP/1.0\r\n\r\n", &mut req), Ok(SecureStatus::Complete(o)) if o.header_count == 0));
        assert!(matches!(parse_response_secure_default(b"HTTP/1.1 204 No Content\r\n\r\n", &mut resp), Ok(SecureResponseStatus::Complete(o)) if o.header_count == 0));

        // Transfer-Encoding: chunked on response (200 OK ok, 304 / HTTP/1.0 rejected)
        let te_ok = b"HTTP/1.1 200 OK\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n";
        assert!(matches!(parse_response_secure_default(te_ok, &mut resp), Ok(SecureResponseStatus::Complete(o)) if o.is_chunked && o.connection.has_keep_alive()));
        for &(bad_resp, expected_err) in &[
            (b"HTTP/1.1 304 Not Modified\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(), SecureError::UnexpectedBody),
            (b"HTTP/1.0 200 OK\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(), SecureError::MalformedTransferEncoding),
        ] {
            assert_eq!(parse_response_secure_default(bad_resp, &mut resp), Err(expected_err));
        }

        // CL + TE conflict and duplicate TE/CL/Host rejected
        assert_eq!(
            (
                parse_request_secure_default(b"POST /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nUser-Agent: ua/1\r\n\r\n", &mut req),
                parse_request_secure_default(b"POST /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\nUser-Agent: ua/1\r\n\r\n", &mut req),
                parse_request_secure_default(b"GET /x HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\nUser-Agent: ua/1\r\nAccept: */*\r\n\r\n", &mut req)
            ),
            (Err(SecureError::ContentLengthAndTransferEncoding), Err(SecureError::DuplicateTransferEncoding), Err(SecureError::DuplicateHost))
        );

        // HTTP2-Settings header (len 14, 'h') must be detected by sec_mask
        let h2c = b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n";
        let cfg = SecureConfig::default();
        assert!(matches!(parse_request_secure(h2c, &mut req, &cfg), Ok(SecureStatus::Complete(o)) if o.upgrade.is_some()));

        // Exactly 64 headers (uses sec_mask) and 65 headers (falls back to cold scan)
        let mk_many = |n_extra: usize, conn: &str| {
            let mut raw = b"GET /many HTTP/1.1\r\nHost: example.com\r\n".to_vec();
            for i in 0..n_extra {
                raw.extend_from_slice(format!("X-H-{i:02}: val-{i:02}\r\n").as_bytes());
            }
            raw.extend_from_slice(format!("Connection: {conn}\r\n\r\n").as_bytes());
            raw
        };
        let (mut req68, cfg68) = (RequestN::<68>::default(), SecureConfig::new().with_max_headers(68));
        assert!(matches!(parse_request_secure(&mk_many(62, "close"), &mut req68, &cfg68), Ok(SecureStatus::Complete(o)) if o.header_count == 64 && o.connection.has_close()));
        assert!(matches!(parse_request_secure(&mk_many(63, "keep-alive"), &mut req68, &cfg68), Ok(SecureStatus::Complete(o)) if o.header_count == 65 && o.connection.has_keep_alive()));

        // Header name >= 64B must trigger sec_ok = false fallback and respect max_name
        let long_name = "X-".to_string() + &"a".repeat(66);
        let raw_ln = format!("GET /ln HTTP/1.1\r\nHost: example.com\r\n{long_name}: ok\r\n\r\n");
        assert!(matches!(parse_request_secure(raw_ln.as_bytes(), &mut req, &SecureConfig::default()), Ok(SecureStatus::Complete(_))));
        assert_eq!(parse_request_secure(raw_ln.as_bytes(), &mut req, &SecureConfig::new().with_max_name(64)), Err(SecureError::TooLarge));
    }

    #[test]
    fn lazy_header_indexers_64b_and_long_value_parity() {
        let mut big = b"GET /big HTTP/1.1\r\nHost: big.example.com\r\nConnection: keep-alive\r\nContent-Length: 42\r\n".to_vec();
        for i in 0..20 {
            big.extend_from_slice(format!("X-Long-{i:02}: {}\r\n", "v".repeat(160)).as_bytes());
        }
        big.extend_from_slice(b"User-Agent: marbhttp/test\r\n\r\n");

        for raw in [b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".as_slice(), b"GET /m HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nAccept: */*\r\n\r\n".as_slice(), big.as_slice()] {
            let (head, consumed) = parse_head(raw).unwrap();
            let mut full = Request::default();
            let n = parse_request(raw, &mut full).unwrap();
            assert_eq!(consumed, n);

            let idx1 = build_header_index(raw, &head);
            let mut out = [Header::default(); 48];
            let (idx2, parsed) = index_headers(raw, &head, &mut out).unwrap();
            assert_eq!(parsed.len(), full.count);
            assert_eq!(idx1, idx2);
            for (i, hdr) in parsed.iter().enumerate() {
                assert_eq!(hdr.name.as_slice(raw), full.headers[i].name.as_slice(raw));
                assert_eq!(hdr.value.as_slice(raw), full.headers[i].value.as_slice(raw));
            }
        }
    }

    #[test]
    fn lenient_span_config_simd_fast_path_and_scalar_fallback() {
        let strict_req = b"GET /api/v1/items?limit=20 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: bench/1.0\r\nAccept: application/json\r\nConnection: keep-alive\r\n\r\n";
        let strict_resp = b"HTTP/1.1 200 OK\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\nContent-Type: application/json\r\nContent-Length: 12\r\nConnection: keep-alive\r\n\r\n";
        let lenient_req = b"GET  /api/v1/items  HTTP/1.1\r\nHost: api.example.com\r\nBad Header: x\r\nX-Ok: v\x7f1\r\n\r\n";
        let lenient_resp = b"HTTP/1.1  200  OK\r\nHost : example.com\r\nX-Fold: a\r\n b\r\n\r\n";

        let cfg = SpanConfig::new()
            .with_allow_multiple_spaces_in_request_line_delimiters(true)
            .with_allow_multiple_spaces_in_response_status_delimiters(true)
            .with_allow_spaces_after_header_name_in_responses(true)
            .with_allow_obsolete_multiline_headers_in_responses(true)
            .with_ignore_invalid_headers_in_requests(true)
            .with_ignore_invalid_headers_in_responses(true)
            .with_allow_relaxed_header_values(true);

        let (mut r_strict, mut r_cfg, mut s_strict, mut s_cfg) = (Request::default(), Request::default(), Response::default(), Response::default());
        assert_eq!(
            (parse_request(strict_req, &mut r_strict), r_strict.count, parse_request_with_config(lenient_req, &mut r_cfg, &cfg)),
            (parse_request_with_config(strict_req, &mut r_cfg, &cfg), r_cfg.count, Ok(lenient_req.len()))
        );
        assert_eq!(
            (parse_response(strict_resp, &mut s_strict), s_strict.count, parse_response_with_config(lenient_resp, &mut s_cfg, &cfg)),
            (parse_response_with_config(strict_resp, &mut s_cfg, &cfg), s_cfg.count, Ok(lenient_resp.len()))
        );

        let mut pcfg = ParserConfig::default();
        pcfg.allow_multiple_spaces_in_request_line_delimiters(true).ignore_invalid_headers_in_requests(true);
        let mut ch = [marbhttp_header::EMPTY_HEADER; 16];
        let mut creq = marbhttp_header::Request::new(&mut ch);
        assert_eq!((pcfg.parse_request(&mut creq, strict_req), creq.headers.len()), (Ok(Status::Complete(strict_req.len())), 4));
    }

    #[test]
    fn resumable_parsers_eager_simd_with_trailing_body() {
        let head_req = b"POST /submit HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: 128\r\nUser-Agent: marb/1.0\r\nConnection: keep-alive\r\n\r\n";
        let mut req_with_body = head_req.to_vec();
        req_with_body.extend_from_slice(&[b'x'; 128]);

        let head_resp = b"HTTP/1.1 200 OK\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\nContent-Type: application/json\r\nContent-Length: 96\r\nConnection: keep-alive\r\n\r\n";
        let mut resp_with_body = head_resp.to_vec();
        resp_with_body.extend_from_slice(&[b'y'; 96]);

        // Request resume (inline, with_headers, secure, secure_default)
        let (mut r1, mut r2, mut r3, mut hs) = (Request::default(), Request::default(), Request::default(), [Header::default(); 16]);
        assert_eq!((parse_request_resume(&req_with_body, &mut r1, &mut ParseCursor::new()), parse_request(&req_with_body, &mut r2), r1.count), (Ok(head_req.len()), Ok(head_req.len()), r2.count));
        assert_eq!(parse_request_resume_with_headers(&req_with_body, &mut marbhttp_header::span::RequestHead::default(), &mut hs, &mut ParseCursor::new()), Ok(head_req.len()));
        assert!(matches!(parse_request_secure_default_resume(&req_with_body, &mut r3, &mut ParseCursor::new()), Ok(SecureStatus::Complete(o)) if o.consumed == head_req.len() && o.content_length == Some(128)));
        assert!(matches!(
            parse_request_secure_resume(&req_with_body, &mut r3, &mut ParseCursor::new(), &SecureConfig::default()),
            Ok(SecureStatus::Complete(o)) if o.consumed == head_req.len() && o.content_length == Some(128)
        ));

        // Response resume (inline, with_headers, secure_default)
        assert_eq!(parse_response_resume(&resp_with_body, &mut Response::default(), &mut ParseCursor::new()), Ok(head_resp.len()));
        assert_eq!(parse_response_resume_with_headers(&resp_with_body, &mut marbhttp_header::span::ResponseHead::default(), &mut hs, &mut ParseCursor::new()), Ok(head_resp.len()));
        assert!(matches!(
            parse_response_secure_default_resume(&resp_with_body, &mut ResponseN::<16>::default(), &mut ParseCursor::new()),
            Ok(SecureResponseStatus::Complete(o)) if o.consumed == head_resp.len() && o.content_length == Some(96)
        ));

        // Headers-only resume with trailing body
        let hdr_block = b"Host: example.com\r\nX-One: 1\r\nX-Two: 2\r\nX-Three: 3\r\n\r\nTRAILING_BODY_BYTES";
        assert_eq!(parse_headers_resume(hdr_block, &mut hs, &mut ParseCursor::new()), Ok((hdr_block.len() - 19, 4)));

        // Incomplete head (no terminator) still returns Incomplete and preserves cursor progress
        let (mut cp, mut rp) = (ParseCursor::new(), Request::default());
        assert_eq!(parse_request_resume(&head_req[..head_req.len() - 4], &mut rp, &mut cp), Err(Error::Incomplete));
        assert!(!cp.is_fresh());
        assert_eq!(parse_request_resume(&req_with_body, &mut rp, &mut cp), Ok(head_req.len()));
    }

    #[test]
    fn syntax_diagnostic_all_variants_and_secure_error_variants() {
        use marbhttp_header::span::diagnostic::{diagnose_headers_with_cap, diagnose_request, diagnose_request_with_cap, diagnose_response, SyntaxErrorKind};
        use marbhttp_header::span::{Header, SecureConfig, SecureError, Span};

        let cases: &[(&str, Option<marbhttp_header::span::diagnostic::SyntaxDiagnostic>, SyntaxErrorKind)] = &[
            ("Method", diagnose_request(b"G@T / HTTP/1.1\r\n\r\n"), SyntaxErrorKind::Method),
            ("Path", diagnose_request(b"GET /bad\x01path HTTP/1.1\r\n\r\n"), SyntaxErrorKind::Path),
            ("Version", diagnose_request(b"GET / HTTP/2.0\r\n\r\n"), SyntaxErrorKind::Version),
            ("Status", diagnose_response(b"HTTP/1.1 20X OK\r\n\r\n"), SyntaxErrorKind::Status),
            ("Reason", diagnose_response(b"HTTP/1.1 200 OK\x00\r\n\r\n"), SyntaxErrorKind::Reason),
            ("HeaderName", diagnose_request(b"GET / HTTP/1.1\r\nBad Name: 1\r\n\r\n"), SyntaxErrorKind::HeaderName),
            ("HeaderValue", diagnose_request(b"GET / HTTP/1.1\r\nHost: a\x00b\r\n\r\n"), SyntaxErrorKind::HeaderValue),
            ("NewLine", diagnose_request(b"GET / HTTP/1.1\rX-A: 1\r\n\r\n"), SyntaxErrorKind::NewLine),
            ("TooManyHeaders", diagnose_request_with_cap(b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\n\r\n", 1), SyntaxErrorKind::TooManyHeaders),
            ("TooManyHeaders(headers)", diagnose_headers_with_cap(b"A: 1\r\nB: 2\r\n\r\n", 1), SyntaxErrorKind::TooManyHeaders),
        ];
        for &(label, got, expected_kind) in cases {
            let diag = got.unwrap_or_else(|| panic!("{label}: expected SyntaxDiagnostic"));
            assert_eq!(diag.kind, expected_kind, "{label}: kind mismatch");
            assert!(!format!("{diag}").is_empty(), "{label}: empty Display");
            let err_ref: &dyn core::error::Error = &diag;
            assert!(err_ref.source().is_none());
        }

        // HeadTooLarge: >1 MiB incomplete request head
        let mut huge = b"GET / HTTP/1.1\r\nX-Big: ".to_vec();
        huge.resize(1_048_577, b'a');
        let diag = diagnose_request(&huge).expect("expected HeadTooLarge diagnostic");
        assert_eq!(diag.kind, SyntaxErrorKind::HeadTooLarge);
        assert_eq!(diag.offset, 1_048_576);
        assert!(format!("{diag}").contains("too large"));

        // SecureError::MalformedMethod, MalformedHeaderName, MalformedHeaderValue via preparsed validator
        let cfg = SecureConfig::default();
        let bad_method = b"G@T / HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let host_hdr = [Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 5 } }];
        assert_eq!(
            marbhttp_header_secure::validate_request_headers_strict(bad_method, &host_hdr, &cfg.with_allow_any_method(true), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })),
            Err(SecureError::MalformedMethod)
        );
        let bad_name = b"Host: a.com\r\nBad Name: 1\r\n\r\n";
        let bad_name_hdrs = [Header { name: Span { off: 0, len: 4 }, value: Span { off: 6, len: 5 } }, Header { name: Span { off: 13, len: 8 }, value: Span { off: 23, len: 1 } }];
        assert_eq!(marbhttp_header_secure::validate_request_headers_strict(bad_name, &bad_name_hdrs, &cfg, None, 1, None), Err(SecureError::MalformedHeaderName));
        let bad_val = b"Host: a.com\r\nX-A: bad\x01val\r\n\r\n";
        let bad_val_hdrs = [Header { name: Span { off: 0, len: 4 }, value: Span { off: 6, len: 5 } }, Header { name: Span { off: 13, len: 3 }, value: Span { off: 18, len: 7 } }];
        assert_eq!(marbhttp_header_secure::validate_request_headers_strict(bad_val, &bad_val_hdrs, &cfg, None, 1, None), Err(SecureError::MalformedHeaderValue));
    }
}
