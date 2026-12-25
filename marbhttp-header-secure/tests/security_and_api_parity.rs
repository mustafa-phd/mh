use marbhttp_header_secure::{
    content_disposition::{ContentDisposition, DispositionError, DispositionType, ExtValue},
    encode_http1_request_head, encode_http1_request_head_map, encode_http1_response_head, encode_http1_response_head_map, parse_hsts, sanitize_hop_by_hop, ByteSink, HeaderMap, HstsError, Http1EncodeError, KnownHeader,
    ParseError, RequestHead, ResponseHead, SecureConfig, SecureError, SliceSink, StrictTransportSecurity,
};

#[test]
fn content_disposition_encode_rejects_all_control_bytes() {
    let mut ctl_bytes: Vec<u8> = (0x00u8..=0x1Fu8).collect();
    ctl_bytes.push(0x7F);

    for &b in &ctl_bytes {
        let mut out = b"PREFIX:".to_vec();
        let start = out.len();

        // 1. DispositionType::Other
        let dt_bytes = [b'x', b, b'y'];
        let cd_dt = ContentDisposition { kind: DispositionType::Other(&dt_bytes), name: None, filename: None, filename_quoted: false, filename_ext: None };
        assert_eq!(cd_dt.encode(&mut out), Err(DispositionError::ControlChar), "dt byte 0x{b:02x}");
        assert_eq!(out.len(), start);

        // 2. name
        let name_bytes = [b'f', b, b'1'];
        let cd_name = ContentDisposition { kind: DispositionType::FormData, name: Some(&name_bytes), filename: None, filename_quoted: false, filename_ext: None };
        assert_eq!(cd_name.encode(&mut out), Err(DispositionError::ControlChar), "name byte 0x{b:02x}");
        assert_eq!(out.len(), start);

        // 3. filename (raw, quoted with space, and escaped backslash)
        let fn_raw = [b'a', b, b'z'];
        let cd_fn = ContentDisposition { kind: DispositionType::Attachment, name: None, filename: Some(&fn_raw), filename_quoted: false, filename_ext: None };
        assert_eq!(cd_fn.encode(&mut out), Err(DispositionError::ControlChar), "filename byte 0x{b:02x}");
        assert_eq!(out.len(), start);

        let fn_esc = [b'a', b'\\', b, b'z'];
        let cd_fn_esc = ContentDisposition { kind: DispositionType::Attachment, name: None, filename: Some(&fn_esc), filename_quoted: true, filename_ext: None };
        assert_eq!(cd_fn_esc.encode(&mut out), Err(DispositionError::ControlChar), "filename escaped byte 0x{b:02x}");
        assert_eq!(out.len(), start);

        // 4. filename* charset, language, raw value, and percent-encoded value
        let cs_bad = [b'U', b, b'8'];
        let cd_cs = ContentDisposition { kind: DispositionType::Attachment, name: None, filename: None, filename_quoted: false, filename_ext: Some(ExtValue { charset: &cs_bad, language: None, value: b"ok.txt" }) };
        assert_eq!(cd_cs.encode(&mut out), Err(DispositionError::ControlChar), "ext charset byte 0x{b:02x}");
        assert_eq!(out.len(), start);

        let lang_bad = [b'e', b, b'n'];
        let cd_lang =
            ContentDisposition { kind: DispositionType::Attachment, name: None, filename: None, filename_quoted: false, filename_ext: Some(ExtValue { charset: b"UTF-8", language: Some(&lang_bad), value: b"ok.txt" }) };
        assert_eq!(cd_lang.encode(&mut out), Err(DispositionError::ControlChar), "ext lang byte 0x{b:02x}");
        assert_eq!(out.len(), start);

        let val_raw = [b'a', b, b'b'];
        let cd_val =
            ContentDisposition { kind: DispositionType::Attachment, name: None, filename: None, filename_quoted: false, filename_ext: Some(ExtValue { charset: b"UTF-8", language: Some(b"en"), value: &val_raw }) };
        assert_eq!(cd_val.encode(&mut out), Err(DispositionError::ControlChar), "ext raw val byte 0x{b:02x}");
        assert_eq!(out.len(), start);

        let pct_str = format!("file%{b:02X}.txt");
        let cd_pct =
            ContentDisposition { kind: DispositionType::Attachment, name: None, filename: None, filename_quoted: false, filename_ext: Some(ExtValue { charset: b"UTF-8", language: None, value: pct_str.as_bytes() }) };
        assert_eq!(cd_pct.encode(&mut out), Err(DispositionError::ControlChar), "ext pct val byte 0x{b:02x}");
        assert_eq!(out.len(), start);
    }

    // Valid round-trip still works cleanly.
    let valid = ContentDisposition {
        kind: DispositionType::Attachment,
        name: Some(b"upload"),
        filename: Some(b"report 2026.pdf"),
        filename_quoted: true,
        filename_ext: Some(ExtValue { charset: b"UTF-8", language: Some(b"en"), value: b"report%202026.pdf" }),
    };
    let mut out = Vec::new();
    let n = valid.encode(&mut out).unwrap();
    assert_eq!(&out[..n], b"attachment; name=\"upload\"; filename=\"report 2026.pdf\"; filename*=UTF-8'en'report%202026.pdf");
}

#[test]
fn single_pass_http1_slice_encode_parity_and_rollback() {
    let cfg = SecureConfig::new();
    let long_val = vec![b'x'; 512];
    let hdrs: Vec<(&[u8], &[u8])> = vec![(b"Host", b"api.example.com"), (b"User-Agent", b"marbhttp/0.1"), (b"Accept", b"application/json"), (b"X-Long-Header", &long_val), (b"Content-Length", b"42")];
    let mut map = HeaderMap::new();
    for &(n, v) in &hdrs {
        map.append(n, v).unwrap();
    }

    // Request parity (Vec + SliceSink)
    let (mut v_slice, mut v_map) = (Vec::new(), Vec::new());
    let n_s = encode_http1_request_head(b"POST", b"/v1/items?limit=10", &hdrs, &cfg, &mut v_slice).unwrap();
    let n_m = encode_http1_request_head_map(b"POST", b"/v1/items?limit=10", &map, &cfg, &mut v_map).unwrap();
    assert_eq!(n_s, n_m);
    assert_eq!(v_slice, v_map);

    // SliceSink exact capacity + every underflow boundary rolls back cleanly
    let mut exact = vec![0u8; n_s];
    let mut sink = SliceSink::new(&mut exact);
    assert_eq!(encode_http1_request_head(b"POST", b"/v1/items?limit=10", &hdrs, &cfg, &mut sink), Ok(n_s));
    assert_eq!(sink.as_slice(), v_slice.as_slice());

    for cap in 0..n_s {
        let mut buf = vec![0xAAu8; cap + 4];
        let mut s = SliceSink::new(&mut buf[..cap]);
        assert_eq!(encode_http1_request_head(b"POST", b"/v1/items?limit=10", &hdrs, &cfg, &mut s), Err(Http1EncodeError::BufferTooSmall));
        assert_eq!(s.len(), 0);
    }

    // Validation error mid-header rolls back Vec prefix
    let mut bad_hdrs = hdrs.clone();
    bad_hdrs.push((b"X-Bad", b"ok\r\nInjected: 1"));
    let mut pre = b"KEEP".to_vec();
    assert_eq!(encode_http1_request_head(b"GET", b"/", &bad_hdrs, &cfg, &mut pre), Err(Http1EncodeError::Security(SecureError::MalformedHeaderValue)));
    assert_eq!(pre, b"KEEP");

    // Response parity + rollback
    let (mut r_slice, mut r_map) = (Vec::new(), Vec::new());
    let rn_s = encode_http1_response_head(201, &hdrs, &cfg, &mut r_slice).unwrap();
    let rn_m = encode_http1_response_head_map(201, &map, &cfg, &mut r_map).unwrap();
    assert_eq!(rn_s, rn_m);
    assert_eq!(r_slice, r_map);

    let mut pre_r = b"KEEP".to_vec();
    assert_eq!(encode_http1_response_head(200, &bad_hdrs, &cfg, &mut pre_r), Err(Http1EncodeError::Security(SecureError::MalformedHeaderValue)));
    assert_eq!(pre_r, b"KEEP");
}

#[test]
fn request_response_head_builders_and_hop_by_hop_sanitization() {
    let cfg = SecureConfig::new();
    assert_eq!(RequestHead::new(b"", b"/").unwrap_err(), SecureError::UnknownMethod);
    assert_eq!(RequestHead::new(b"GET", b"/bad target").unwrap_err(), SecureError::MalformedRequestTarget);
    assert_eq!(ResponseHead::new(99).unwrap_err(), SecureError::Parse(ParseError::Invalid));
    assert_eq!(ResponseHead::new(600).unwrap_err(), SecureError::Parse(ParseError::Invalid));

    let mut req = RequestHead::new(b"GET", b"/proxy")
        .unwrap()
        .header(KnownHeader::Host, b"origin.example")
        .unwrap()
        .header(KnownHeader::Connection, b"keep-alive, te, X-Custom-Hop, Content-Language")
        .unwrap()
        .header(b"Keep-Alive", b"timeout=5")
        .unwrap()
        .header(b"Proxy-Connection", b"keep-alive")
        .unwrap()
        .header(KnownHeader::Te, b"gzip, trailers")
        .unwrap()
        .header(KnownHeader::Trailer, b"X-Checksum")
        .unwrap()
        .header(KnownHeader::TransferEncoding, b"chunked")
        .unwrap()
        .header(KnownHeader::Upgrade, b"h2c")
        .unwrap()
        .header(b"X-Custom-Hop", b"secret")
        .unwrap()
        .header(KnownHeader::ContentLanguage, b"en")
        .unwrap()
        .header(b"X-End-To-End", b"keep")
        .unwrap();

    // Keep TE: trailers
    let mut req_keep = req.clone();
    req_keep.sanitize_hop_by_hop(true);
    assert_eq!(req_keep.headers().get(KnownHeader::Host), Some(b"origin.example".as_slice()));
    assert_eq!(req_keep.headers().get(b"x-end-to-end"), Some(b"keep".as_slice()));
    assert_eq!(req_keep.headers().get(KnownHeader::Te), Some(b"trailers".as_slice()));
    for dropped in [b"connection".as_slice(), b"keep-alive", b"proxy-connection", b"trailer", b"transfer-encoding", b"upgrade", b"x-custom-hop", b"content-language"] {
        assert!(!req_keep.headers().contains_key(dropped), "should drop {}", core::str::from_utf8(dropped).unwrap());
    }

    // Drop TE when keep_te_trailers is false
    req.sanitize_hop_by_hop(false);
    assert!(!req.headers().contains_key(KnownHeader::Te));

    // Also test TE without trailers is dropped even when keep_te_trailers == true
    let mut map = HeaderMap::new();
    map.insert(KnownHeader::Te, b"gzip, deflate").unwrap();
    sanitize_hop_by_hop(&mut map, true);
    assert!(!map.contains_key(KnownHeader::Te));

    // ResponseHead encoding with canonical reason
    let resp = ResponseHead::new(404).unwrap().header(KnownHeader::ContentLength, b"0").unwrap();
    assert_eq!(resp.reason(), "Not Found");
    let mut out = Vec::new();
    resp.encode_http1(&cfg, &mut out).unwrap();
    assert_eq!(out, b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n");
}

#[test]
fn strict_transport_security_rfc6797_parse_and_encode() {
    let h = parse_hsts(b"max-age=31536000; includeSubDomains; preload").unwrap();
    assert_eq!(h, StrictTransportSecurity::new(31_536_000).with_include_sub_domains(true).with_preload(true));

    // Case-insensitive, quoted max-age, extension directive, trailing semicolon
    let h2 = StrictTransportSecurity::parse(b"MAX-AGE=\"604800\" ; INCLUDESUBDOMAINS ; custom=foo ; ").unwrap();
    assert_eq!(h2, StrictTransportSecurity::new(604_800).with_include_sub_domains(true));

    // Quoted with escaped digit and u64::MAX
    let h3 = parse_hsts(b"max-age=\"1\\23\"").unwrap();
    assert_eq!(h3.max_age, 123);
    let h_max = parse_hsts(b"max-age=18446744073709551615").unwrap();
    assert_eq!(h_max.max_age, u64::MAX);

    // Format / Display / encode round-trip
    let mut buf = [0u8; 64];
    let n = h.format_into(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"max-age=31536000; includeSubDomains; preload");
    assert_eq!(h.to_string(), "max-age=31536000; includeSubDomains; preload");
    assert!(h.format_into(&mut buf[..10]).is_none());

    let mut small = [0u8; 10];
    let mut sink = SliceSink::new(&mut small);
    assert!(h.encode(&mut sink).is_err());
    assert_eq!(sink.len(), 0);

    // Error cases
    assert_eq!(parse_hsts(b""), Err(HstsError::MissingMaxAge));
    assert_eq!(parse_hsts(b"includeSubDomains; preload"), Err(HstsError::MissingMaxAge));
    assert_eq!(parse_hsts(b"max-age=10; max-age=20"), Err(HstsError::DuplicateDirective));
    assert_eq!(parse_hsts(b"max-age=10; includeSubDomains; includeSubDomains"), Err(HstsError::DuplicateDirective));
    assert_eq!(parse_hsts(b"max-age=10; preload; preload"), Err(HstsError::DuplicateDirective));
    assert_eq!(parse_hsts(b"max-age=10; includeSubDomains=true"), Err(HstsError::InvalidSyntax));
    assert_eq!(parse_hsts(b"max-age=10; preload=1"), Err(HstsError::InvalidSyntax));
    assert_eq!(parse_hsts(b"max-age"), Err(HstsError::InvalidMaxAge));
    assert_eq!(parse_hsts(b"max-age=-1"), Err(HstsError::InvalidMaxAge));
    assert_eq!(parse_hsts(b"max-age=99999999999999999999999"), Err(HstsError::InvalidMaxAge));
    assert_eq!(parse_hsts(b"max-age=\"123"), Err(HstsError::InvalidSyntax));
}
