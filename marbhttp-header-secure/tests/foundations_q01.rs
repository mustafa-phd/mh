use marbhttp_header_secure::{
    _swar,
    binary_http::{
        find_h1_line_crlf, format_status_bytes, response_head_prefix, scan_h1_header_value_swar, should_skip_head_entry, validate_response, validate_response_ex, validate_trailer_allowlist, BinaryHttpError,
        ValidationProvenance,
    },
    cors::{CompiledCorsPolicy, CorsAllowedOrigins, CorsMethodMask, CorsPolicy},
    sfv,
    uri::{normalize_path, resolve_reference, Decoded, UriNormalizeError, UriResolveError},
    validate_preparsed_request_headers, validate_request_headers_strict, ExtensiblePriority, Header, HeaderIndex, KnownHeader, SecureConfig, SecureError, SliceSink, Span,
};

#[test]
fn core_size_and_count_invariants() {
    assert_eq!(KnownHeader::COUNT, 70);
    assert_eq!(core::mem::size_of::<HeaderIndex>(), 80);
    // CompiledCorsPolicy was >600 B when carrying both inline arrays and Option<Box<[u32]>> simultaneously.
    assert!(core::mem::size_of::<CompiledCorsPolicy<'_>>() < 600, "CompiledCorsPolicy size regressed: {}", core::mem::size_of::<CompiledCorsPolicy<'_>>());
}

#[test]
fn rodata_dedup_const_and_runtime_parity() {
    const D0: u64 = _swar::u64_dec_len(0);
    const D9: u64 = _swar::u64_dec_len(9);
    const D10: u64 = _swar::u64_dec_len(10);
    const DMAX: u64 = _swar::u64_dec_len(u64::MAX);
    assert_eq!((D0, D9, D10, DMAX), (1, 1, 2, 20));
    let mut p = 1u64;
    for digits in 1u64..=19 {
        assert_eq!(_swar::u64_dec_len(p), digits);
        if p > 1 {
            assert_eq!(_swar::u64_dec_len(p - 1), digits - 1);
        }
        p = p.saturating_mul(10);
    }
    const SEC_HOST: bool = _swar::maybe_security_header_first(4, b'H');
    const SEC_TE: bool = _swar::maybe_security_header_first(17, b'T');
    const SEC_NO: bool = _swar::maybe_security_header_first(5, b'X');
    const { assert!(SEC_HOST && SEC_TE && !SEC_NO) };
    let dt = marbhttp_header_secure::cookie::HttpDate::from_unix_secs(0).unwrap();
    const EPOCH_FIXED: Option<[u8; 29]> = match marbhttp_header_secure::cookie::HttpDate::from_unix_secs(0) {
        Some(d) => d.to_imf_fixdate(),
        None => None,
    };
    assert_eq!(EPOCH_FIXED.as_ref().map(|b| &b[..]), Some(&b"Thu, 01 Jan 1970 00:00:00 GMT"[..]));
    assert_eq!(dt.to_imf_fixdate(), EPOCH_FIXED);
}

#[test]
fn compiled_cors_policy_inline_and_none_modes() {
    static ORIGINS: [&[u8]; 3] = [b"https://a.example", b"https://b.example", b"https://c.example"];
    static HEADERS: [&[u8]; 2] = [b"x-custom-one", b"x-custom-two"];
    const POLICY: CorsPolicy<'static> = CorsPolicy::new_with_seed(CorsAllowedOrigins::List(&ORIGINS), 42).with_methods(CorsMethodMask::ALL_STANDARD).with_headers(&HEADERS);
    const COMPILED: CompiledCorsPolicy<'static> = POLICY.compile_const();
    assert!(COMPILED.evaluate_actual(Some(b"https://b.example")).is_ok());
    assert!(COMPILED.evaluate_actual(Some(b"https://evil.example")).is_err());
    assert!(COMPILED.evaluate_preflight(Some(b"https://a.example"), Some(b"POST"), Some(b"X-Custom-Two")).is_ok());
    assert!(COMPILED.evaluate_preflight(Some(b"https://a.example"), Some(b"POST"), Some(b"X-Denied")).is_err());

    let any_compiled = CorsPolicy::new(CorsAllowedOrigins::Any).compile();
    assert!(any_compiled.evaluate_actual(Some(b"https://anything.example")).is_ok());
}

#[cfg(feature = "alloc")]
#[test]
fn compiled_cors_policy_dynamic_alloc_mode() {
    let origin_strings: Vec<String> = (0..220).map(|i| format!("https://o{i}.example")).collect();
    let origin_slices: Vec<&[u8]> = origin_strings.iter().map(|s| s.as_bytes()).collect();
    let header_strings: Vec<String> = (0..110).map(|i| format!("x-hdr-{i}")).collect();
    let header_slices: Vec<&[u8]> = header_strings.iter().map(|s| s.as_bytes()).collect();
    let policy = CorsPolicy::new(CorsAllowedOrigins::List(&origin_slices)).with_methods(CorsMethodMask::ALL_STANDARD).with_headers(&header_slices);
    let compiled = policy.compile();
    assert!(compiled.evaluate_actual(Some(b"https://o0.example")).is_ok());
    assert!(compiled.evaluate_actual(Some(b"https://o219.example")).is_ok());
    assert!(compiled.evaluate_actual(Some(b"https://o220.example")).is_err());
    assert!(compiled.evaluate_preflight(Some(b"https://o150.example"), Some(b"POST"), Some(b"X-Hdr-109")).is_ok());
    assert!(compiled.evaluate_preflight(Some(b"https://o150.example"), Some(b"POST"), Some(b"X-Hdr-110")).is_err());
}

#[test]
fn priority_sfv_dedup_stack_tiers_nostd_safe() {
    // Exercise 40 unique keys (>32 tier, hits <64, 128> u8 tier under no_std)
    let mut keys_buf = [0u8; 40 * 4];
    let mut entries = [(b"".as_slice(), sfv::BareItem::Integer(0)); 40];
    for (i, entry) in entries.iter_mut().enumerate() {
        let off = i * 4;
        keys_buf[off] = b'k';
        keys_buf[off + 1] = b'0' + ((i / 10) as u8);
        keys_buf[off + 2] = b'0' + ((i % 10) as u8);
        entry.1 = sfv::BareItem::Integer(i as i64);
    }
    for (i, entry) in entries.iter_mut().enumerate() {
        entry.0 = &keys_buf[i * 4..i * 4 + 3];
    }
    let mut out_buf = [0u8; 1024];
    let mut sink = SliceSink::new(&mut out_buf);
    let n = sfv::encode_params(&entries, &mut sink).unwrap();
    assert!(n > 0);
    let written = core::str::from_utf8(sink.as_slice()).unwrap();
    assert!(written.contains(";k00=0") && written.contains(";k39=39"));
}

#[test]
fn seeded_trailer_allowlist_small_medium_large() {
    // 12 allowed names (seeded stack table <= 16)
    let allowed12: [&[u8]; 12] = [b"x-t0", b"x-t1", b"x-t2", b"x-t3", b"x-t4", b"x-t5", b"x-t6", b"x-t7", b"x-t8", b"x-t9", b"x-t10", b"x-t11"];
    assert_eq!(validate_trailer_allowlist([b"X-T0".as_slice(), b"x-t11".as_slice()], &allowed12), Ok(()));
    assert_eq!(validate_trailer_allowlist([b"x-t0".as_slice(), b"x-nope".as_slice()], &allowed12), Err(BinaryHttpError::ForbiddenHeader));

    // 40 allowed names (> 16: hits seeded no_std stack table or alloc heap table)
    let mut names_buf = [0u8; 40 * 6];
    let mut allowed40 = [b"".as_slice(); 40];
    for i in 0..40usize {
        let o = i * 6;
        names_buf[o..o + 4].copy_from_slice(b"x-tr");
        names_buf[o + 4] = b'0' + (i / 10) as u8;
        names_buf[o + 5] = b'0' + (i % 10) as u8;
    }
    for (i, slot) in allowed40.iter_mut().enumerate() {
        *slot = &names_buf[i * 6..i * 6 + 6];
    }
    assert_eq!(validate_trailer_allowlist([b"X-TR00".as_slice(), b"x-tr39".as_slice(), b"X-Tr25".as_slice()], &allowed40), Ok(()));
    assert_eq!(validate_trailer_allowlist([b"x-tr39".as_slice(), b"x-tr40".as_slice()], &allowed40), Err(BinaryHttpError::ForbiddenHeader));
}

#[test]
fn unified_uri_pchar_and_dot_segment_normalizers() {
    // Dot-segment normalization: clean fast path, dirty path, traversal error, deep (>64) path
    let mut buf = [0u8; 1024];
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!(normalize_path(b"/clean/path/here", &mut sink).unwrap(), Decoded::Borrowed(b"/clean/path/here"));

    let mut sink = SliceSink::new(&mut buf);
    let Decoded::Written(n) = normalize_path(b"/a/b/../c/%7euser/./d", &mut sink).unwrap() else {
        panic!("expected written");
    };
    assert_eq!(&sink.as_slice()[..n], b"/a/c/~user/d");

    let mut sink = SliceSink::new(&mut buf);
    assert_eq!(normalize_path(b"/a/../../b", &mut sink), Err(UriNormalizeError::PathTraversal));

    // Relative resolution with dot segments, empty segments, and deep (>64) path
    let mut deep_rel = [0u8; 300];
    let mut pos = 0usize;
    for _ in 0..70 {
        deep_rel[pos..pos + 2].copy_from_slice(b"a/");
        pos += 2;
    }
    deep_rel[pos..pos + 3].copy_from_slice(b"../");
    pos += 3;
    deep_rel[pos] = b'z';
    pos += 1;
    let mut out = [0u8; 512];
    let mut out_sink = SliceSink::new(&mut out);
    let rn = resolve_reference(b"http://example.com/", &deep_rel[..pos], &mut out_sink).unwrap();
    let resolved = core::str::from_utf8(&out_sink.as_slice()[..rn]).unwrap();
    assert!(resolved.starts_with("http://example.com/a/a/") && resolved.ends_with("/z"));

    // > MAX_NORMALIZE_DEPTH (256) returns PathTooDeep
    let mut too_deep = [0u8; 530];
    for i in 0..260 {
        too_deep[i * 2] = b'a';
        too_deep[i * 2 + 1] = b'/';
    }
    too_deep[520..522].copy_from_slice(b"./");
    let mut out2 = [0u8; 1024];
    let mut out_sink2 = SliceSink::new(&mut out2);
    assert_eq!(resolve_reference(b"http://example.com/", &too_deep[..522], &mut out_sink2), Err(UriResolveError::PathTooDeep));
}

#[test]
fn validate_collapsed_bailout_resume_preserves_semantics() {
    let cfg = SecureConfig::new();
    // Valid prefix headers followed by a duplicate Host header (triggers bailout at idx 2)
    let raw = b"GET /ok HTTP/1.1\r\nHost: a.example\r\nUser-Agent: test\r\nHost: b.example\r\n\r\n";
    let hs = [
        Header { name: Span { off: 18, len: 4 }, value: Span { off: 24, len: 9 } },
        Header { name: Span { off: 35, len: 10 }, value: Span { off: 47, len: 4 } },
        Header { name: Span { off: 53, len: 4 }, value: Span { off: 59, len: 9 } },
    ];
    let m = Span { off: 0, len: 3 };
    let p = Span { off: 4, len: 3 };
    assert_eq!(validate_request_headers_strict(raw, &hs, &cfg, Some(p), 1, Some(m)), Err(SecureError::DuplicateHost));
    assert_eq!(validate_preparsed_request_headers(raw, &hs, &cfg, Some(p), 1, Some(m)), Err(SecureError::DuplicateHost));

    // Valid prefix followed by bare LF on header 1
    let raw_lf = b"GET /ok HTTP/1.1\r\nHost: a.example\r\nX-Foo: bar\n\r\n";
    let hs_lf = [Header { name: Span { off: 18, len: 4 }, value: Span { off: 24, len: 9 } }, Header { name: Span { off: 35, len: 5 }, value: Span { off: 42, len: 3 } }];
    assert_eq!(validate_request_headers_strict(raw_lf, &hs_lf, &cfg, Some(p), 1, Some(m)), Err(SecureError::BareLineEnding));
    assert_eq!(validate_preparsed_request_headers(raw_lf, &hs_lf, &cfg, Some(p), 1, Some(m)), Err(SecureError::BareLineEnding));

    // Valid prefix followed by underscore header when strict_no_underscores is enabled
    let strict_cfg = SecureConfig::new().with_strict_no_underscores(true);
    let raw_us = b"GET /ok HTTP/1.1\r\nHost: a.example\r\nX_Foo: bar\r\n\r\n";
    assert_eq!(validate_request_headers_strict(raw_us, &hs_lf, &strict_cfg, Some(p), 1, Some(m)), Err(SecureError::UnderscoreInHeaderName));
    assert_eq!(validate_preparsed_request_headers(raw_us, &hs_lf, &strict_cfg, Some(p), 1, Some(m)), Err(SecureError::UnderscoreInHeaderName));
}

#[test]
fn validate_response_ex_single_pass_priority_and_delegation() {
    let cfg = SecureConfig::new();
    let buf = b":status200content-length12priorityu=1, ipriorityu=5";
    let hs = [
        Header { name: Span { off: 0, len: 7 }, value: Span { off: 7, len: 3 } },
        Header { name: Span { off: 10, len: 14 }, value: Span { off: 24, len: 2 } },
        Header { name: Span { off: 26, len: 8 }, value: Span { off: 34, len: 6 } },
        Header { name: Span { off: 40, len: 8 }, value: Span { off: 48, len: 3 } },
    ];
    let all_clean = ValidationProvenance { valid_name: 0b1111, valid_value: 0b1111, non_forbidden: 0b1111, valid_pchar: 0 };
    let (head_ex, prio) = validate_response_ex::<true, true>(&hs, buf, all_clean, &cfg).unwrap();
    assert_eq!(head_ex.status, 200);
    assert_eq!(head_ex.content_length, Some(12));
    assert_eq!(prio, Some(ExtensiblePriority::new(5, true)));

    // Slow-path provenance (default = 0) produces identical result
    let (head_slow, prio_slow) = validate_response_ex::<false, true>(&hs, buf, ValidationProvenance::default(), &cfg).unwrap();
    assert_eq!(head_slow, head_ex);
    assert_eq!(prio_slow, prio);

    // validate_response delegates cleanly
    let head = validate_response::<true>(&hs, buf, all_clean, &cfg).unwrap();
    assert_eq!(head, head_ex);

    // Out-of-range urgency in valid SFV yields default priority (RFC 9218); malformed SFV yields None
    let buf_oor = b":status200priorityu=99";
    let hs_oor = [Header { name: Span { off: 0, len: 7 }, value: Span { off: 7, len: 3 } }, Header { name: Span { off: 10, len: 8 }, value: Span { off: 18, len: 4 } }];
    let clean2 = ValidationProvenance { valid_name: 0b11, valid_value: 0b11, non_forbidden: 0b11, valid_pchar: 0 };
    let (head_oor, prio_oor) = validate_response_ex::<true, true>(&hs_oor, buf_oor, clean2, &cfg).unwrap();
    assert_eq!(head_oor.status, 200);
    assert_eq!(prio_oor, Some(ExtensiblePriority::DEFAULT));

    let buf_bad = b":status200priority==bad==";
    let hs_bad = [Header { name: Span { off: 0, len: 7 }, value: Span { off: 7, len: 3 } }, Header { name: Span { off: 10, len: 8 }, value: Span { off: 18, len: 7 } }];
    let (head_bad, prio_bad) = validate_response_ex::<true, true>(&hs_bad, buf_bad, clean2, &cfg).unwrap();
    assert_eq!(head_bad.status, 200);
    assert_eq!(prio_bad, None);
}

#[test]
fn shared_h2_h3_status_skip_and_swar_h1_scanners() {
    let sb = format_status_bytes(204);
    assert_eq!(&sb, b"204");
    assert_eq!(response_head_prefix(&sb), [(b":status".as_slice(), b"204".as_slice())]);

    assert!(should_skip_head_entry(true, false, b"host", Some(KnownHeader::Host)));
    assert!(!should_skip_head_entry(false, false, b"host", Some(KnownHeader::Host)));
    assert!(should_skip_head_entry(false, true, b":PROTOCOL", None));
    assert!(!should_skip_head_entry(false, false, b":protocol", None));

    assert_eq!(find_h1_line_crlf(b"GET / HTTP/1.1\r\nHost: a\r\n"), Ok(Some(14)));
    assert_eq!(find_h1_line_crlf(b"GET / HTTP/1.1\r"), Ok(None));
    assert_eq!(find_h1_line_crlf(b"GET / HTTP/1.1\n"), Err(SecureError::BareLineEnding));
    assert_eq!(find_h1_line_crlf(b"GET / HTTP/1.1\rX"), Err(SecureError::BareLineEnding));

    let line = b"X-Long:   abcdefghijklmnop \t\r\n";
    let (vs, ve, eol, ctrl_free) = scan_h1_header_value_swar(line, 6).unwrap().unwrap();
    assert_eq!(&line[vs..ve], b"abcdefghijklmnop");
    assert_eq!(eol, 28);
    assert!(ctrl_free);

    let ctrl_line = b"X-Ctrl: abc\x01def\r\n";
    let (vs2, ve2, _, ctrl_free2) = scan_h1_header_value_swar(ctrl_line, 6).unwrap().unwrap();
    assert_eq!(&ctrl_line[vs2..ve2], b"abc\x01def");
    assert!(!ctrl_free2);
    assert_eq!(scan_h1_header_value_swar(b"X-Bare: val\n", 6), Err(SecureError::BareLineEnding));
    assert_eq!(scan_h1_header_value_swar(b"X-Eof: val", 6), Ok(None));

    // Empty and OWS-only values
    let empty_line = b"X-Empty:\r\n";
    let (vs, ve, eol, cf) = scan_h1_header_value_swar(empty_line, 7).unwrap().unwrap();
    assert_eq!((vs, ve, eol, cf), (8, 8, 8, true));
    let ows_line = b"X-Ows:  \t \t\r\n";
    let (vs, ve, eol, cf) = scan_h1_header_value_swar(ows_line, 5).unwrap().unwrap();
    assert_eq!(&ows_line[vs..ve], b"");
    assert_eq!((eol, cf), (11, true));

    // HTAB allowed inside value (both inside 8-byte SWAR chunk and tail), obs-text 0x80..=0xFF allowed
    let htab_line = b"X-Tab: 12345678\t90abcdef\tval\r\n";
    let (vs, ve, eol, cf) = scan_h1_header_value_swar(htab_line, 5).unwrap().unwrap();
    assert_eq!(&htab_line[vs..ve], b"12345678\t90abcdef\tval");
    assert_eq!((eol, cf), (28, true));
    let obs_line = b"X-Obs: abcdef\x80\xff~ghijkl\xfe\r\n";
    let (vs, ve, eol, cf) = scan_h1_header_value_swar(obs_line, 5).unwrap().unwrap();
    assert_eq!(&obs_line[vs..ve], b"abcdef\x80\xff~ghijkl\xfe");
    assert_eq!((eol, cf), (23, true));

    // NUL (0x00), CTL (0x01..=0x08, 0x0B..=0x1F), and DEL (0x7F) rejected across 8-byte chunk boundaries
    for bad in [0x00u8, 0x01, 0x08, 0x0B, 0x0C, 0x1F, 0x7F] {
        for pad in [0usize, 1, 7, 8, 9, 15, 16] {
            let mut buf = [b'a'; 32];
            buf[0] = b'X';
            buf[1] = b':';
            buf[2] = b' ';
            buf[3 + pad] = bad;
            buf[4 + pad] = b'z';
            buf[5 + pad] = b'\r';
            buf[6 + pad] = b'\n';
            let line = &buf[..7 + pad];
            let (vs, ve, eol, cf) = scan_h1_header_value_swar(line, 1).unwrap().unwrap();
            assert_eq!((vs, ve, eol, cf), (3, 5 + pad, 5 + pad, false));
        }
    }

    // Control byte followed by bare LF, bare CR, or EOF
    assert_eq!(scan_h1_header_value_swar(b"X: a\x00b\n", 1), Err(SecureError::BareLineEnding));
    assert_eq!(scan_h1_header_value_swar(b"X: a\x7fb\rX", 1), Err(SecureError::BareLineEnding));
    assert_eq!(scan_h1_header_value_swar(b"X: a\x00b\r", 1), Ok(None));
    assert_eq!(scan_h1_header_value_swar(b"X: a\x00b", 1), Ok(None));
    assert_eq!(scan_h1_header_value_swar(b"X: val\r", 1), Ok(None));
    assert_eq!(scan_h1_header_value_swar(b"X: val\rX", 1), Err(SecureError::BareLineEnding));
}

#[cfg(feature = "alloc")]
#[test]
fn shared_request_head_prefix_and_prevalidated_header_map() {
    use marbhttp_header_secure::{binary_http, HeaderMap, ParseError, RequestHead};

    // Regular GET with Host header
    let req = RequestHead::new(b"GET", b"/v1/items").unwrap().header(KnownHeader::Host, b"api.example").unwrap();
    let pre = binary_http::build_request_head_prefix(&req, b"https", None, true);
    assert_eq!(pre.as_slice(), &[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"api.example"), (b":path", b"/v1/items")]);
    assert!(!pre.skip_host && !pre.skip_protocol);

    // Explicit authority sets skip_host = true
    let pre2 = binary_http::build_request_head_prefix(&req, b"https", Some(b"override.example"), false);
    assert_eq!(pre2.as_slice(), &[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"override.example"), (b":path", b"/v1/items")]);
    assert!(pre2.skip_host);

    // Plain CONNECT vs Extended CONNECT (:protocol)
    let conn = RequestHead::new(b"CONNECT", b"tunnel.example:443").unwrap();
    let pre3 = binary_http::build_request_head_prefix(&conn, b"https", None, true);
    assert_eq!(pre3.as_slice(), &[(b":method".as_slice(), b"CONNECT".as_slice()), (b":authority", b"tunnel.example:443")]);
    assert!(!pre3.skip_protocol);

    let mut ext = RequestHead::new(b"CONNECT", b"ws.example:443").unwrap().header(KnownHeader::Host, b"ws.example").unwrap();
    ext.headers_mut()._push_prevalidated(b":protocol", b"websocket", None, false, false).unwrap();
    let pre4 = binary_http::build_request_head_prefix(&ext, b"https", None, true);
    assert_eq!(pre4.as_slice(), &[(b":method".as_slice(), b"CONNECT".as_slice()), (b":scheme", b"https"), (b":authority", b"ws.example"), (b":path", b"ws.example:443"), (b":protocol", b"websocket")]);
    assert!(pre4.skip_protocol);

    // Pre-validated HeaderMap insertion (empty + non-empty + spans)
    let mut map = HeaderMap::new();
    map._push_prevalidated(b"host", b"example.com", Some(KnownHeader::Host), false, false).unwrap();
    map._push_prevalidated(b"Authorization", b"Bearer secret", Some(KnownHeader::Authorization), false, true).unwrap();
    map._push_prevalidated(b"X_Custom_Hdr", b"val1", None, true, false).unwrap();
    map._extend_prevalidated([(b"x_custom_hdr".as_slice(), b"val2".as_slice(), None, true, false)]).unwrap();
    assert_eq!(map.len(), 4);
    assert_eq!(map.get(KnownHeader::Host), Some(b"example.com".as_slice()));
    assert_eq!(map.get(KnownHeader::Authorization), Some(b"Bearer secret".as_slice()));
    assert!(map.is_sensitive(KnownHeader::Authorization));
    let vals: Vec<&[u8]> = map.get_all(b"x_custom_hdr").collect();
    assert_eq!(vals, vec![b"val1".as_slice(), b"val2".as_slice()]);

    // Pre-validated spans on empty map matches extend_from_headers_with_flags
    let buf = b"hostexample.comauthorizationBearer tox-foobaz";
    let spans = [
        Header { name: Span { off: 0, len: 4 }, value: Span { off: 4, len: 11 } },
        Header { name: Span { off: 15, len: 13 }, value: Span { off: 28, len: 9 } },
        Header { name: Span { off: 37, len: 5 }, value: Span { off: 42, len: 3 } },
    ];
    let mut m_pre = HeaderMap::new();
    m_pre
        ._extend_from_prevalidated_spans(buf, &spans, |i| match i {
            0 => (Some(KnownHeader::Host), false, false),
            1 => (Some(KnownHeader::Authorization), false, true),
            _ => (None, false, false),
        })
        .unwrap();
    let mut m_ref = HeaderMap::new();
    m_ref.extend_from_headers_with_flags(buf, &spans, |i| i == 1).unwrap();
    assert_eq!(m_pre, m_ref);
    assert!(m_pre.is_sensitive(KnownHeader::Authorization));
    assert_eq!(m_pre.get(b"x-foo"), Some(b"baz".as_slice()));
    assert_eq!(m_pre._extend_from_prevalidated_spans(buf, &[Header { name: Span { off: 0, len: 999 }, value: Span { off: 0, len: 1 } }], |_| (None, false, false)), Err(SecureError::Parse(ParseError::Invalid)));
}

#[cfg(feature = "alloc")]
#[test]
fn header_map_populate_from_decoded_spans() {
    use marbhttp_header_secure::{HeaderMap, ParseError};
    let buf = b":methodGET:path/hostexample.comauthorizationBearer tox-foobaz";
    let spans = [
        Header { name: Span { off: 0, len: 7 }, value: Span { off: 7, len: 3 } },
        Header { name: Span { off: 10, len: 5 }, value: Span { off: 15, len: 1 } },
        Header { name: Span { off: 16, len: 4 }, value: Span { off: 20, len: 11 } },
        Header { name: Span { off: 31, len: 13 }, value: Span { off: 44, len: 9 } },
        Header { name: Span { off: 53, len: 5 }, value: Span { off: 58, len: 3 } },
    ];
    // Fast path: all regular headers (indices 2, 3, 4) prevalidated
    let mut m_fast = HeaderMap::new();
    m_fast._populate_from_decoded_spans(buf, &spans, (1 << 2) | (1 << 3) | (1 << 4), |idx| idx == 3).unwrap();
    assert_eq!(m_fast.len(), 3);
    assert_eq!(m_fast.get(KnownHeader::Host), Some(b"example.com".as_slice()));
    assert!(m_fast.is_sensitive(KnownHeader::Authorization));
    assert_eq!(m_fast.get(b"x-foo"), Some(b"baz".as_slice()));

    // Fallback path: partial prevalidated mask produces identical map
    let mut m_mixed = HeaderMap::new();
    m_mixed._populate_from_decoded_spans(buf, &spans, 1 << 2, |idx| idx == 3).unwrap();
    assert_eq!(m_mixed, m_fast);

    // Pseudo-only input is a no-op
    let mut m_empty = HeaderMap::new();
    m_empty._populate_from_decoded_spans(buf, &spans[..2], 0, |_| false).unwrap();
    assert!(m_empty.is_empty());

    // Out-of-bounds span rejected cleanly
    assert_eq!(m_empty._populate_from_decoded_spans(buf, &[Header { name: Span { off: 0, len: 999 }, value: Span { off: 0, len: 1 } }], 0, |_| false), Err(SecureError::Parse(ParseError::Invalid)));
}
