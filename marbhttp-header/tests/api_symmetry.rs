use marbhttp_header::{
    canonical_reason, cookie, encode_http1_request_head, encode_http1_response_head, host_valid, is_forbidden_trailer_name, parse_content_length, sfv, te_chunked, uri, value_control_free, ByteSink, ExtensiblePriority,
    Http1EncodeError, RequestMethod, ResponseFraming, SinkOverflow, SliceSink,
};

#[test]
fn header_secure_root_and_span_reexports_work() {
    let cfg = marbhttp_header::span::SecureConfig::new();
    assert_eq!(canonical_reason(200), "OK");
    assert!(host_valid(b"example.com:8080"));
    assert!(is_forbidden_trailer_name(b"Content-Length"));
    assert_eq!(parse_content_length(b"42"), Some(42));
    assert!(te_chunked(b"chunked", false));
    assert!(value_control_free(b"hello"));

    let mut buf = [0u8; 256];
    let mut sink = SliceSink::new(&mut buf);
    let n = encode_http1_request_head(b"GET", b"/ping", &[(b"Host", b"example.com")], &cfg, &mut sink).unwrap();
    assert_eq!(&sink.as_slice()[..n], b"GET /ping HTTP/1.1\r\nHost: example.com\r\n\r\n");

    let mut rbuf = [0u8; 256];
    let mut rsink = SliceSink::new(&mut rbuf);
    let rn = encode_http1_response_head(200, &[(b"Content-Length", b"0")], &cfg, &mut rsink).unwrap();
    assert_eq!(&rsink.as_slice()[..rn], b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");

    let mut tiny = [0u8; 2];
    let mut tsink = SliceSink::new(&mut tiny);
    let _: Result<(), SinkOverflow> = tsink.try_extend_from_slice(b"abc");
    let _: Result<usize, Http1EncodeError> = encode_http1_request_head(b"GET", b"/", &[], &cfg, &mut tsink);

    let _m: RequestMethod = marbhttp_header::span::RequestMethod::Head;
    let _f: ResponseFraming = marbhttp_header::span::ResponseFraming::NoBody;
    let _p = ExtensiblePriority::default();
    let _c = cookie::parse_cookies(b"a=1").next();
    let _i = sfv::parse_item(b"42").unwrap();
}

#[test]
fn uri_module_reexports_match_header_secure() {
    let mut out = [0u8; 64];
    let d: &[u8] = uri::percent_decode_slice(b"hello%20world", &mut out).unwrap();
    assert_eq!(d, b"hello world");

    let mut out2 = [0u8; 64];
    let n: &[u8] = uri::normalize_path_slice(b"/a/b/../c", &mut out2).unwrap();
    assert_eq!(n, b"/a/c");

    let _dec: uri::Decoded<'_> = uri::Decoded::Borrowed(b"/ok");
    let mut sbuf = [0u8; 64];
    let mut ssink = SliceSink::new(&mut sbuf);
    assert_eq!(uri::percent_decode_to_sink(b"hi%21", &mut ssink).unwrap(), uri::Decoded::Written(3));
    assert_eq!(ssink.as_slice(), b"hi!");
    let mut nbuf = [0u8; 64];
    let mut nsink = SliceSink::new(&mut nbuf);
    assert_eq!(uri::normalize_path_to_sink(b"/a/b/../c", &mut nsink).unwrap(), uri::Decoded::Written(4));
    assert_eq!(nsink.as_slice(), b"/a/c");
    let err: uri::UriNormalizeError = uri::normalize_path_slice(b"/../secret", &mut out2).unwrap_err();
    assert_eq!(err, uri::UriNormalizeError::PathTraversal);

    #[cfg(feature = "alloc")]
    {
        assert_eq!(uri::percent_decode_cow(b"a%2Fb").unwrap().as_ref(), b"a/b");
        assert_eq!(uri::normalize_path_cow(b"/x/./y").unwrap().as_ref(), b"/x/y");
        let mut hm = marbhttp_header::HeaderMap::new();
        hm.insert("Host", "example.com").unwrap();
        assert_eq!(hm.get("host"), Some(b"example.com".as_slice()));
        let cfg = marbhttp_header::span::SecureConfig::new();
        let mut rbuf = [0u8; 128];
        let mut rsink = SliceSink::new(&mut rbuf);
        let n = marbhttp_header::encode_http1_request_head_map(b"GET", b"/", &hm, &cfg, &mut rsink).unwrap();
        assert_eq!(&rsink.as_slice()[..n], b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    }
}

#[test]
fn method_and_status_code_ergonomics() {
    use core::str::FromStr;
    use marbhttp_header::{Method, StatusCode};
    assert_eq!(Method::Get.as_ref() as &str, "GET");
    assert_eq!(<Method as AsRef<[u8]>>::as_ref(&Method::Post), b"POST");
    assert_eq!(Method::try_from(b"DELETE".as_slice()), Ok(Method::Delete));
    assert_eq!(Method::try_from("PATCH"), Ok(Method::Patch));
    assert_eq!(Method::from_str("OPTIONS"), Ok(Method::Options));
    assert!(Method::try_from("UNKNOWN").is_err() && Method::try_from(b"".as_slice()).is_err());
    assert!(Method::Get == "GET" && Method::Get == *"GET" && Method::Head == b"HEAD".as_slice() && Method::Put == *b"PUT".as_slice() && Method::Get != "POST");
    assert_eq!(StatusCode::default(), StatusCode::OK);
    assert_eq!(u16::from(StatusCode::OK), 200);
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
    assert_eq!(200u16, StatusCode::OK);
    assert_eq!(StatusCode::from_bytes(b"404"), Some(StatusCode::NOT_FOUND));
    assert_eq!(StatusCode::try_from(404u16), Ok(StatusCode::NOT_FOUND));
    assert_eq!(StatusCode::try_from(b"503".as_slice()), Ok(StatusCode::SERVICE_UNAVAILABLE));
    assert_eq!(StatusCode::try_from("201"), Ok(StatusCode::CREATED));
    assert_eq!(StatusCode::from_str("304"), Ok(StatusCode::NOT_MODIFIED));
    assert!(StatusCode::try_from(99u16).is_err() && StatusCode::try_from(1000u16).is_err() && StatusCode::from_bytes(b"20").is_none() && StatusCode::from_bytes(b"099").is_none() && StatusCode::from_str("abc").is_err());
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
fn wave24a_content_range_and_http_date_format_without_lut() {
    use marbhttp_header::{
        cond::HttpDate,
        range::{ContentRange, ResolvedByteRange},
    };
    let mut buf = [0u8; 64];
    let cr = ContentRange::bytes(ResolvedByteRange { start: 0, end: 12345 }, Some(987654321));
    assert_eq!(cr.format_into(&mut buf), Some("bytes 0-12345/987654321"));
    assert_eq!(ContentRange::unsatisfied(42).format_into(&mut buf), Some("bytes */42"));
    assert_eq!(cr.format_into(&mut [0u8; 5]), None);
    let dt = HttpDate { year: 2025, month: 12, day: 31, hour: 23, minute: 59, second: 58 };
    assert_eq!(dt.format_into(&mut buf), Some("Wed, 31 Dec 2025 23:59:58 GMT"));
}

#[test]
fn content_disposition_round_trip_and_crlf_injection_guards() {
    use marbhttp_header_secure::content_disposition::{parse_content_disposition, ContentDisposition, DispositionError, DispositionType, ExtValue};
    let raw = b"attachment; filename=\"a \\\"quoted\\\" \\\\file.txt\"";
    let parsed = parse_content_disposition(raw).unwrap();
    let mut buf = [0u8; 256];
    let mut sink = SliceSink::new(&mut buf);
    parsed.encode(&mut sink).unwrap();
    assert_eq!(sink.as_slice(), raw);
    let reparsed = parse_content_disposition(sink.as_slice()).unwrap();
    assert_eq!(reparsed, parsed);
    let mut unesc_buf = [0u8; 64];
    let mut unesc = SliceSink::new(&mut unesc_buf);
    reparsed.unescape_filename(&mut unesc).unwrap();
    assert_eq!(unesc.as_slice(), b"a \"quoted\" \\file.txt");

    let manual = ContentDisposition { kind: DispositionType::Attachment, name: Some(b"up\"load"), filename: Some(b"a \"b\" \\c.txt"), filename_quoted: false, filename_ext: None };
    let mut enc_buf = [0u8; 256];
    let mut enc = SliceSink::new(&mut enc_buf);
    manual.encode(&mut enc).unwrap();
    let p2 = parse_content_disposition(enc.as_slice()).unwrap();
    let mut u2_buf = [0u8; 64];
    let mut u2 = SliceSink::new(&mut u2_buf);
    p2.unescape_filename(&mut u2).unwrap();
    assert_eq!(u2.as_slice(), b"a \"b\" \\c.txt");

    let bad_cases: &[(ContentDisposition<'_>, DispositionError)] = &[
        (ContentDisposition { kind: DispositionType::Other(b"att\r\nX: 1"), name: None, filename: None, filename_quoted: false, filename_ext: None }, DispositionError::ControlChar),
        (ContentDisposition { kind: DispositionType::Other(b"bad type"), name: None, filename: None, filename_quoted: false, filename_ext: None }, DispositionError::InvalidType),
        (ContentDisposition { kind: DispositionType::Attachment, name: Some(b"a\r\nX: 1"), filename: None, filename_quoted: false, filename_ext: None }, DispositionError::ControlChar),
        (ContentDisposition { kind: DispositionType::Attachment, name: None, filename: Some(b"a.txt\r\nSet-Cookie: x=1"), filename_quoted: false, filename_ext: None }, DispositionError::ControlChar),
        (ContentDisposition { kind: DispositionType::Attachment, name: None, filename: Some(b"a\x00.txt"), filename_quoted: false, filename_ext: None }, DispositionError::ControlChar),
        (ContentDisposition { kind: DispositionType::Attachment, name: None, filename: Some(b"a\n.txt"), filename_quoted: true, filename_ext: None }, DispositionError::ControlChar),
        (ContentDisposition { kind: DispositionType::Attachment, name: None, filename: Some(b"unescaped\"quote"), filename_quoted: true, filename_ext: None }, DispositionError::InvalidQuotedString),
        (
            ContentDisposition { kind: DispositionType::Attachment, name: None, filename: None, filename_quoted: false, filename_ext: Some(ExtValue { charset: b"UTF-8\r\n", language: None, value: b"a.txt" }) },
            DispositionError::ControlChar,
        ),
        (
            ContentDisposition { kind: DispositionType::Attachment, name: None, filename: None, filename_quoted: false, filename_ext: Some(ExtValue { charset: b"UTF-8", language: Some(b"en\n"), value: b"a.txt" }) },
            DispositionError::ControlChar,
        ),
        (
            ContentDisposition { kind: DispositionType::Attachment, name: None, filename: None, filename_quoted: false, filename_ext: Some(ExtValue { charset: b"UTF-8", language: None, value: b"a%0D%0Ab.txt" }) },
            DispositionError::ControlChar,
        ),
        (
            ContentDisposition { kind: DispositionType::Attachment, name: None, filename: None, filename_quoted: false, filename_ext: Some(ExtValue { charset: b"UTF-8", language: None, value: b"a%00b.txt" }) },
            DispositionError::ControlChar,
        ),
    ];
    for (cd, expected) in bad_cases {
        let mut out_arr = [0u8; 128];
        let mut out = SliceSink::new(&mut out_arr);
        out.try_extend_from_slice(b"KEEP:").unwrap();
        assert_eq!(cd.encode(&mut out), Err(*expected));
        assert_eq!(out.as_slice(), b"KEEP:", "encode must roll back sink atomically on error");
    }
}

#[test]
fn wave26a1_public_error_enums_implement_hash() {
    fn assert_hash<T: core::hash::Hash>() {}
    assert_hash::<marbhttp_header::Error>();
    assert_hash::<marbhttp_header::InvalidChunkSize>();
    assert_hash::<marbhttp_header::range::RangeError>();
    assert_hash::<marbhttp_header::cond::CondError>();
    assert_hash::<marbhttp_header::uri::PathNormError>();
    assert_hash::<marbhttp_header::span::Error>();
    assert_hash::<marbhttp_header::span::diagnostic::SyntaxErrorKind>();
    assert_hash::<marbhttp_header::span::diagnostic::SyntaxDiagnostic>();
    assert_hash::<marbhttp_header::media::MediaError>();
    assert_hash::<marbhttp_header_secure::SecureError>();
    assert_hash::<marbhttp_header_secure::ParseError>();
    assert_hash::<marbhttp_header_secure::SinkOverflow>();
    assert_hash::<marbhttp_header_secure::auth::AuthError>();
    assert_hash::<marbhttp_header_secure::binary_http::BinaryHttpError>();
    assert_hash::<marbhttp_header_secure::binary_http::BodyTrackerError>();
    assert_hash::<marbhttp_header_secure::binary_http::prefixed_int::PrefixedIntError>();
    assert_hash::<marbhttp_header_secure::binary_http::StringCodecError>();
    assert_hash::<marbhttp_header_secure::content_disposition::DispositionError>();
    assert_hash::<marbhttp_header_secure::cookie::CookieError>();
    assert_hash::<marbhttp_header_secure::cors::CorsError>();
    assert_hash::<marbhttp_header_secure::forwarded::ForwardedError>();
    assert_hash::<marbhttp_header_secure::Http1EncodeError>();
    assert_hash::<marbhttp_header_secure::huffman::HuffmanError>();
    assert_hash::<marbhttp_header_secure::sfv::SfvError>();
    assert_hash::<marbhttp_header_secure::uri::UriNormalizeError>();
}
