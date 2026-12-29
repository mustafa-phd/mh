use marbhttp_header_secure::{
    _swar, as_dyn_sink,
    binary_http::{
        self, capsule, decode_string_prefixed_into, encode_string_prefixed, validate_trailer_allowlist, validate_trailers_allowlist, BinaryHttpError, OriginPayloadError, OriginPayloadIter, OutboundHeaderValidator,
        OutboundMode, OutboundStepInfo, StringCodecError,
    },
    cors::{CorsAllowedOrigins, CorsMethod, CorsMethodMask, CorsPolicy, CorsRejectReason, Origin},
    huffman::{huffman_decode_into, huffman_encode_shorter, HuffmanError},
    ByteSink, DynSinkRef, Header, SecureConfig, SinkOverflow, SliceSink, Span, HEX_LUT_STATIC, TE_TOKEN_CHARS, TE_TOKEN_CHARS_STATIC,
};

fn with_sink<const N: usize, R>(f: impl FnOnce(&mut SliceSink<'_>) -> R) -> (R, Vec<u8>) {
    let mut buf = [0u8; N];
    let mut sink = SliceSink::new(&mut buf);
    let r = f(&mut sink);
    (r, sink.as_slice().to_vec())
}

#[test]
fn swar_eq_ascii_ci_no_delim_all_lengths() {
    // 0..=3 bytes (scalar tail), 4..=7 bytes (u32), 8..=16 bytes (u64), >16 bytes (loop)
    let pairs: &[(&[u8], &[u8], bool)] = &[
        (b"", b"", true),
        (b"a", b"A", true),
        (b"ab", b"AB", true),
        (b"abc", b"AbC", true),
        (b"host", b"HOST", true),
        (b"accept", b"Accept", true),
        (b"x-custom", b"X-Custom", true),
        (b"content-length", b"Content-Length", true),
        (b"x-very-long-custom-header-name-0123456789", b"X-Very-Long-Custom-Header-Name-0123456789", true),
        (b"x-very-long-custom-header-name-0123456789", b"X-Very-Long-Custom-Header-Name-0123456780", false),
        (b"a:b", b"a:b", false),
        (b"a\rb", b"a\rb", false),
        (b"a\nb", b"a\nb", false),
        (b"ho:t", b"HO:T", false),
        (b"ho\rt", b"HO\rT", false),
        (b"ho\nt", b"HO\nT", false),
        (b"1234567:", b"1234567:", false),
        (b"1234567\r", b"1234567\r", false),
        (b"1234567\n", b"1234567\n", false),
        (b"content-length:1234", b"Content-Length:1234", false),
        (b"0123456789abcdef\r\n", b"0123456789ABCDEF\r\n", false),
        (b"0123456789abcdef:z", b"0123456789abcdef:z", false),
    ];
    for &(a, b, expect_no_delim) in pairs {
        assert_eq!(_swar::eq_ascii_ci_no_delim(a, b), expect_no_delim, "a={:?} b={:?}", a, b);
        assert_eq!(_swar::eq_ascii_ci(a, b), a.eq_ignore_ascii_case(b));
    }
}

#[test]
fn swar_scan_token_end_and_has_ascii_upper() {
    for &(inp, start, exp) in &[
        (b"".as_slice(), 0usize, 0usize),
        (b"abc", 5, 5),
        (b"Content-Type: text/plain", 0, 12),
        (b"x_custom.token!#$%&'*+^_`|~0123456789=val", 0, 37),
        (b"  token;param", 2, 7),
        (b"abcdefghijklmno\x00rest", 0, 15),
        (b"0123456789abcdef_ghijklmnop ", 0, 27),
    ] {
        assert_eq!(_swar::scan_token_end(inp, start), exp);
    }
    for &(inp, exp) in &[(b"".as_slice(), false), (b"content-type-0123456789_!@#", false), (b"A", true), (b"abcdefgH", true), (b"0123456789abcdefZ", true)] {
        assert_eq!(_swar::has_ascii_upper(inp), exp);
    }
    assert!(binary_http::has_ascii_upper(b"x-Test-Header") && !binary_http::has_ascii_upper(b"x-test-header"));
}

#[test]
fn static_luts_match_const_definitions() {
    for b in 0..=255u8 {
        assert_eq!((TE_TOKEN_CHARS_STATIC[b as usize], _swar::CHAR_FLAGS[b as usize]), (TE_TOKEN_CHARS[b as usize], _swar::CHAR_FLAGS_CONST[b as usize]));
    }
    for (ch, exp) in [(b'0', 0), (b'a', 10), (b'F', 15), (b'g', 0xFF)] {
        assert_eq!(HEX_LUT_STATIC[ch as usize], exp);
    }
}

#[test]
fn dyn_sink_ref_forwards_all_operations() {
    fn write_via_dyn(s: &mut dyn ByteSink) -> Result<(), SinkOverflow> {
        s.reserve(16);
        assert!(s.is_empty());
        assert!(!s.is_unbounded());
        assert!(!s.claim_is_zero_fill());
        s.try_push(b'A')?;
        s.try_extend_from_slice(b"BC")?;
        s.try_extend_zeros(2)?;
        let claimed = s.try_claim_slice(3).expect("slice claim");
        claimed.copy_from_slice(b"XYZ");
        assert_eq!(s.len(), 8);
        s.truncate(6);
        assert_eq!(s.len(), 6);
        Ok(())
    }

    assert_eq!(with_sink::<10, _>(|s| write_via_dyn(&mut as_dyn_sink(s)).unwrap()).1, b"ABC\0\0X");
    assert_eq!(with_sink::<10, _>(|s| write_via_dyn(&mut DynSinkRef::new(s)).unwrap()).1, b"ABC\0\0X");
}

#[test]
fn trailer_allowlist_stack_and_large_paths() {
    // Empty allowlist
    assert_eq!(validate_trailer_allowlist(core::iter::empty::<&[u8]>(), &[]), Ok(()));
    assert_eq!(validate_trailer_allowlist([b"x-sig".as_slice()], &[]), Err(BinaryHttpError::ForbiddenHeader));

    // Stack path (<= 16 entries, case-insensitive + duplicates in allowlist)
    let small: [&[u8]; 4] = [b"X-Checksum", b"Server-Timing", b"x-checksum", b"Digest"];
    assert_eq!(validate_trailer_allowlist([b"x-checksum".as_slice(), b"server-timing".as_slice(), b"DIGEST".as_slice()], &small), Ok(()));
    assert_eq!(validate_trailer_allowlist([b"x-checksum".as_slice(), b"x-evil".as_slice()], &small), Err(BinaryHttpError::ForbiddenHeader));

    // Large path (> 16 entries: seeded heap table under alloc, linear fallback under no_std)
    let large: [&[u8]; 18] = [b"x-t00", b"x-t01", b"x-t02", b"x-t03", b"x-t04", b"x-t05", b"x-t06", b"x-t07", b"x-t08", b"x-t09", b"x-t10", b"x-t11", b"x-t12", b"x-t13", b"x-t14", b"x-t15", b"x-t16", b"x-t17"];
    assert_eq!(validate_trailer_allowlist([b"X-T00".as_slice(), b"X-T17".as_slice()], &large), Ok(()));
    assert_eq!(validate_trailer_allowlist([b"x-t18".as_slice()], &large), Err(BinaryHttpError::ForbiddenHeader));

    // Span-based helper
    let raw = b"x-checksum1234server-timingok";
    let hdrs = [Header { name: Span { off: 0, len: 10 }, value: Span { off: 10, len: 4 } }, Header { name: Span { off: 14, len: 13 }, value: Span { off: 27, len: 2 } }];
    assert_eq!(validate_trailers_allowlist(&hdrs, raw, &small), Ok(()));
}

#[test]
fn outbound_header_validator_step_and_cache_meta() {
    let cfg = SecureConfig::default();
    let mut v = OutboundHeaderValidator::new(OutboundMode::Request);
    for &(n, val, reg, exp) in &[
        (b":method".as_slice(), b"GET".as_slice(), false, OutboundStepInfo { is_pseudo: true, is_priority: false, is_capsule_protocol: false }),
        (b":scheme", b"https", false, OutboundStepInfo { is_pseudo: true, is_priority: false, is_capsule_protocol: false }),
        (b":authority", b"example.com", false, OutboundStepInfo { is_pseudo: true, is_priority: false, is_capsule_protocol: false }),
        (b":path", b"/v1/items?a=1", false, OutboundStepInfo { is_pseudo: true, is_priority: false, is_capsule_protocol: false }),
        (b"priority", b"u=1, i", true, OutboundStepInfo { is_pseudo: false, is_priority: true, is_capsule_protocol: false }),
        (b"capsule-protocol", b"?1", true, OutboundStepInfo { is_pseudo: false, is_priority: false, is_capsule_protocol: true }),
    ] {
        assert_eq!(v.step(n, val, reg, false, &cfg).unwrap(), exp);
    }
    let meta = v.cache_meta();
    assert_eq!((meta.header_count, meta.max_name_len, meta.max_val_len, meta.path_len), (6, 16, 13, 13));
    assert!(meta.has_auth_or_host && meta.is_get_or_head && meta.has_priority && meta.has_capsule_protocol);
    let summary = v.finish(&cfg).unwrap();
    assert!(summary.has_priority && summary.has_capsule_protocol && summary.header_count == 6);
}

#[test]
fn origin_payload_iter_valid_and_truncated() {
    let mut it = OriginPayloadIter::new(b"\x00\x13https://example.com\x00\x00\x00\x12http://a.test:8080");
    assert_eq!((it.next(), it.next(), it.next(), it.next(), it.remaining()), (Some(Ok(b"https://example.com".as_slice())), Some(Ok(b"".as_slice())), Some(Ok(b"http://a.test:8080".as_slice())), None, b"".as_slice()));
    for raw in [b"\x00".as_slice(), b"\x00\x05abc"] {
        let mut trunc = OriginPayloadIter::new(raw);
        assert_eq!((trunc.next(), trunc.next()), (Some(Err(OriginPayloadError::Truncated)), None));
    }
}

#[test]
fn huffman_and_prefixed_string_into_slice_sink() {
    // Small & large (> 512 bytes) Huffman round-trip through ByteSink (no_std)
    let large: [u8; 600] = core::array::from_fn(|i| b'a' + (i % 26) as u8);
    let (hlen, enc) = with_sink::<700, _>(|s| huffman_encode_shorter(&large, s).expect("ascii compresses"));
    assert!(hlen == enc.len() && hlen < large.len());
    assert_eq!(with_sink::<700, _>(|s| huffman_decode_into(&enc, s, 700).unwrap()), (large.len(), large.to_vec()));

    // Overflow rolls back transactionally
    let mut small_dec = [0u8; 10];
    let mut small_sink = SliceSink::new(&mut small_dec);
    small_sink.try_extend_from_slice(b"OK").unwrap();
    assert_eq!((huffman_decode_into(&enc, &mut small_sink, 10), small_sink.as_slice()), (Err(HuffmanError::OutputTooLarge), b"OK".as_slice()));

    // Prefixed string decode into SliceSink (both Huffman and literal)
    let (_, w_wire) = with_sink::<64, _>(|s| encode_string_prefixed(b"www.example.com", 7, 0x80, 0x00, true, s).unwrap());
    assert_eq!(with_sink::<32, _>(|s| decode_string_prefixed_into(&w_wire, 7, 0x80, s, 32).unwrap()), (w_wire.len(), b"www.example.com".to_vec()));
    assert_eq!(with_sink::<4, _>(|s| decode_string_prefixed_into(&w_wire, 7, 0x80, s, 4)).0, Err(StringCodecError::TooLarge));

    // Capsule parts encode into SliceSink
    let (cn, cap) = with_sink::<32, _>(|s| capsule::encode_raw_capsule_parts(0x00, b"pre:", b"data", s).unwrap());
    assert_eq!((cn, capsule::decode_raw_capsule(&cap, 32).unwrap()), (cap.len(), (0x00, b"pre:data".as_slice(), cn)));
}

#[test]
fn cors_preflight_single_pass_precedence_and_origin_encode() {
    let mut methods = CorsMethodMask::EMPTY;
    methods.insert(CorsMethod::Post);
    let policy = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://app.example")).with_methods(methods).with_headers(&[b"Content-Type", b"X-Custom-Ok"]);

    assert!(policy.evaluate_preflight(Some(b"https://app.example"), Some(b"POST"), Some(b"content-type, x-custom-ok")).is_ok());
    assert_eq!(policy.evaluate_preflight(Some(b"https://app.example"), Some(b"POST"), Some(b"x-denied, content-type")), Err(CorsRejectReason::HeaderNotAllowed));
    // Invalid syntax later in the list MUST take precedence over an earlier disallowed custom header.
    assert_eq!(policy.evaluate_preflight(Some(b"https://app.example"), Some(b"POST"), Some(b"x-denied, bad\x00header")), Err(CorsRejectReason::InvalidRequestHeaders));

    let orig = Origin::parse(b"https://app.example:8443").unwrap();
    assert_eq!(with_sink::<32, _>(|s| orig.encode(s).unwrap()).1, b"https://app.example:8443");
}

#[cfg(feature = "alloc")]
#[test]
fn slab_priority_scheduler_h2_and_h3_flows() {
    use marbhttp_header_secure::binary_http::{PendingRecheckAction, SlabPriorityScheduler, StreamSelectAction};
    use marbhttp_header_secure::ExtensiblePriority;

    // H3 u64 round-robin incremental + non-incremental
    let mut h3: SlabPriorityScheduler<u64> = SlabPriorityScheduler::with_seed(0x1234_5678);
    for (id, urgency, incremental) in [(0, 3, true), (4, 3, true), (8, 1, false)] {
        h3.push(id, ExtensiblePriority { urgency, incremental });
    }
    assert_eq!((h3.len(), h3.peek_next(), h3.next_stream(), h3.next_stream()), (3, Some(8), Some(8), Some(8)));
    assert!(h3.reprioritize(8, ExtensiblePriority { urgency: 5, incremental: false }));
    assert_eq!((h3.next_stream(), h3.next_stream(), h3.next_stream()), (Some(0), Some(4), Some(0)));

    // H2 u32 blocked + pending_recheck + select_next
    let mut h2: SlabPriorityScheduler<u32> = SlabPriorityScheduler::new();
    for (id, urgency, incremental) in [(1, 0, false), (3, 0, true), (5, 2, false)] {
        h2.push(id, ExtensiblePriority { urgency, incremental });
    }
    let picked = h2.select_next(|id| match id {
        1 => StreamSelectAction::Block,
        3 => StreamSelectAction::Remove,
        _ => StreamSelectAction::Select,
    });
    assert_eq!((picked, h2.active_len(), h2.blocked_len(), h2.len(), h2.contains(3)), (Some(5), 1, 1, 2, false));

    h2.move_blocked_to_pending_recheck();
    h2.drain_pending_recheck(|id| if id == 1 { PendingRecheckAction::Unblock } else { PendingRecheckAction::KeepBlocked });
    assert_eq!((h2.active_len(), h2.blocked_len(), h2.peek_next(), h2.remove(1), h2.peek_next()), (2, 0, Some(1), true, Some(5)));
    h2.clear();
    assert!(h2.is_empty());
}

#[cfg(feature = "alloc")]
#[test]
fn header_map_with_capacity_and_seed_and_capsule_reader_helpers() {
    extern crate alloc;
    use alloc::vec::Vec;
    use marbhttp_header_secure::binary_http::capsule::{encode_raw_capsule_parts, CapsuleCodecError, RawCapsuleReader};
    use marbhttp_header_secure::HeaderMap;

    let mut map = HeaderMap::with_capacity_and_seed(8, 0xCAFE_BABE_1234_5678);
    map.insert(b"X-Custom-A", b"1").unwrap();
    map.insert(b"X-Custom-B", b"2").unwrap();
    assert_eq!(map.get(b"x-custom-a"), Some(b"1".as_slice()));
    assert_eq!(map.get(b"x-custom-b"), Some(b"2".as_slice()));

    let mut wire = Vec::new();
    encode_raw_capsule_parts(7, b"p:", b"body", &mut wire).unwrap();
    let mut reader = RawCapsuleReader::new(64);
    let mut parsed = Vec::new();
    let count = reader
        .feed_parsed(
            &wire,
            |e: CapsuleCodecError| e,
            |ty, p| Ok((ty, p.to_vec())),
            |item| {
                parsed.push(item);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(parsed, alloc::vec![(7, b"p:body".to_vec())]);
    assert_eq!(reader.finish_or(|e| e), Ok(()));

    // Partial capsule triggers finish_or error
    let _ = reader.feed_parsed(&wire[..1], |e| e, |ty, p| Ok((ty, p.to_vec())), |_| Ok(())).unwrap();
    assert_eq!(reader.finish_or(|e| e), Err(CapsuleCodecError::Incomplete));
}

#[test]
fn base64_shared_primitives_standard_and_url() {
    use marbhttp_header_secure::base64;

    // Base64URL no-pad round-trips across all length mod 3 classes (0, 1, 2)
    for raw in [b"".as_slice(), b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar", &[0x00, 0xFF, 0xFE, 0xFB, 0xEF, 0xBE]] {
        let mut enc = [0u8; 32];
        let enc_len = base64::encode_url_nopad_into(raw, &mut enc).unwrap();
        let mut dec = [0u8; 32];
        let dec_len = base64::decode_url_nopad_into(&enc[..enc_len], &mut dec).unwrap();
        assert_eq!(&dec[..dec_len], raw);
        // Buffer too small checks
        if enc_len > 0 {
            assert_eq!(base64::encode_url_nopad_into(raw, &mut enc[..enc_len - 1]), None);
        }
        if dec_len > 0 {
            assert_eq!(base64::decode_url_nopad_into(&enc[..enc_len], &mut dec[..dec_len - 1]), None);
        }
    }
    // Reject invalid Base64URL inputs: len%4==1, padding '=', standard '+'/'/', non-canonical trailing bits
    let mut out = [0u8; 16];
    for bad in [b"A".as_slice(), b"AAAA=", b"AB+C", b"AB/C", b"AB", b"AAB"] {
        assert_eq!(base64::decode_url_nopad_into(bad, &mut out), None, "expected None for {:?}", bad);
    }

    // Standard Base64 validation & constant-time decode
    assert!(base64::is_valid_standard(b"", true));
    assert!(!base64::is_valid_standard(b"", false));
    assert!(base64::is_valid_standard(b"Zm9vYmFy", false));
    assert!(base64::is_valid_standard(b"Zm9vYg==", false));
    assert!(base64::is_valid_standard(b"Zm9vYmE=", false));
    assert!(!base64::is_valid_standard(b"Zm9vY===", false));
    assert!(!base64::is_valid_standard(b"Zm9vYg", false));
    assert!(!base64::is_valid_standard(b"Zm9v-g==", false));

    let mut decoded = [0u8; 16];
    let (dec_len, bad) = base64::decode_standard_ct(b"dGhlIHNhbXBsZSBub25jZQ==", &mut decoded).unwrap();
    assert_eq!((dec_len, bad, &decoded[..dec_len]), (16, 0, b"the sample nonce".as_slice()));
    assert!(base64::is_valid_standard_fixed(b"dGhlIHNhbXBsZSBub25jZQ==", 24, 2));
    assert!(!base64::is_valid_standard_fixed(b"dGhlIHNhbXBsZSBub25jZQ==", 24, 1));
    assert!(!base64::is_valid_standard_fixed(b"dGhlIHNhbXBsZSBub25jZQ==", 20, 2));

    // CSP token allows both standard and base64url chars with valid padding
    assert!(base64::is_valid_csp_token(b"abc-_+/="));
    assert!(!base64::is_valid_csp_token(b"abc=def="));
    assert!(!base64::is_valid_csp_token(b"abc def"));
}

#[test]
fn validate_fast_bailout_resumes_and_preserves_errors() {
    use marbhttp_header_secure::{validate_preparsed_request_headers, validate_request_headers_strict, validate_response_headers, Header, SecureConfig, SecureError, Span};

    fn parse_hdrs(raw: &[u8]) -> Vec<Header> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < raw.len() {
            let line_end = raw[i..].iter().position(|&b| b == b'\n').map_or(raw.len(), |p| i + p);
            let content_end = if line_end > i && raw[line_end - 1] == b'\r' { line_end - 1 } else { line_end };
            if content_end == i {
                break;
            }
            let colon = raw[i..content_end].iter().position(|&b| b == b':').unwrap() + i;
            let mut vstart = colon + 1;
            while vstart < content_end && (raw[vstart] == b' ' || raw[vstart] == b'\t') {
                vstart += 1;
            }
            out.push(Header { name: Span { off: i as u32, len: (colon - i) as u32 }, value: Span { off: vstart as u32, len: (content_end - vstart) as u32 } });
            i = (line_end + 1).min(raw.len());
        }
        out
    }

    let cfg = SecureConfig::default();

    // 1. Mid-list bailout on Connection: keep-alive, upgrade + Upgrade after ordinary headers
    let raw_upgrade = b"Host: example.com\r\nUser-Agent: test/1.0\r\nAccept: */*\r\nConnection: keep-alive, upgrade\r\nUpgrade: websocket\r\n\r\n";
    let hdrs_up = parse_hdrs(raw_upgrade);
    let ok = validate_request_headers_strict(raw_upgrade, &hdrs_up, &cfg, None, 1, None).unwrap();
    assert!(ok.upgrade.is_some() && ok.connection.has_upgrade() && ok.host.is_some());
    let ok_pre = validate_preparsed_request_headers(raw_upgrade, &hdrs_up, &cfg, None, 1, None).unwrap();
    assert_eq!(ok_pre, ok);

    // 2. Mid-list bailout on Expect: 100-continue after Host + ordinary headers + Content-Length
    let raw_expect = b"Host: example.com\r\nX-A: 1\r\nX-B: 2\r\nContent-Length: 42\r\nExpect: 100-continue\r\n\r\n";
    let hdrs_exp = parse_hdrs(raw_expect);
    let ok_exp = validate_request_headers_strict(raw_expect, &hdrs_exp, &cfg, None, 1, None).unwrap();
    assert!(ok_exp.expect_100_continue && ok_exp.content_length == Some(42));

    // 3. Duplicate Host after bailout trigger (Connection) must still be caught
    let raw_dup_host = b"Host: a.example\r\nConnection: keep-alive\r\nHost: b.example\r\n\r\n";
    let hdrs_dup = parse_hdrs(raw_dup_host);
    assert_eq!(validate_request_headers_strict(raw_dup_host, &hdrs_dup, &cfg, None, 1, None).unwrap_err(), SecureError::DuplicateHost);

    // 4. Bare LF BEFORE a bailout header must still be rejected (forces full fallback from 0)
    let raw_bare_before = b"Host: a.example\nX-A: 1\r\nExpect: 100-continue\r\n\r\n";
    let hdrs_bb = parse_hdrs(raw_bare_before);
    assert_eq!(validate_request_headers_strict(raw_bare_before, &hdrs_bb, &cfg, None, 1, None).unwrap_err(), SecureError::BareLineEnding);

    // 5. Bare LF AFTER a bailout header must also be rejected
    let raw_bare_after = b"Host: a.example\r\nExpect: 100-continue\r\nX-A: 1\n\r\n";
    let hdrs_ba = parse_hdrs(raw_bare_after);
    assert_eq!(validate_request_headers_strict(raw_bare_after, &hdrs_ba, &cfg, None, 1, None).unwrap_err(), SecureError::BareLineEnding);

    // 6. Tab in header value triggers bailout and succeeds via slow-path resume
    let raw_tab = b"Host: example.com\r\nX-One: alpha\r\nX-Tab: a\tb\r\nX-Two: beta\r\n\r\n";
    let hdrs_tab = parse_hdrs(raw_tab);
    let ok_tab = validate_request_headers_strict(raw_tab, &hdrs_tab, &cfg, None, 1, None).unwrap();
    assert!(ok_tab.host.is_some());

    // 7. Response bailout on Connection: close + Content-Length after normal headers
    let raw_resp = b"Server: mh\r\nX-A: 1\r\nConnection: close\r\nContent-Length: 10\r\n\r\n";
    let hdrs_resp = parse_hdrs(raw_resp);
    let ok_resp = validate_response_headers(raw_resp, &hdrs_resp, &cfg, 1, Some(200)).unwrap();
    assert!(ok_resp.connection.has_close() && ok_resp.content_length == Some(10));
}

#[test]
fn traceparent_fused_swar_hex_decode() {
    use marbhttp_header_secure::trace_context::{TraceContextError, Traceparent};

    // Valid with all hex nibbles 0-9 and a-f
    let tp = Traceparent::parse(b"00-0123456789abcdef0123456789abcdef-fedcba9876543210-01").unwrap();
    assert_eq!(tp.version, 0x00);
    assert_eq!(tp.trace_id, [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
    assert_eq!(tp.parent_id, [0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10]);
    assert_eq!(tp.trace_flags, 0x01);

    // Version 01 with trailing extension is allowed per W3C Trace Context
    let tp_ext = Traceparent::parse(b"01-0123456789abcdef0123456789abcdef-fedcba9876543210-00-ext").unwrap();
    assert_eq!(tp_ext.version, 0x01);

    // Uppercase hex must be rejected
    assert_eq!(Traceparent::parse(b"00-0123456789ABCDEF0123456789abcdef-fedcba9876543210-01"), Err(TraceContextError::InvalidHex));
    // Non-hex chars in every 8-byte lane
    assert_eq!(Traceparent::parse(b"00-g123456789abcdef0123456789abcdef-fedcba9876543210-01"), Err(TraceContextError::InvalidHex));
    assert_eq!(Traceparent::parse(b"00-0123456789abcdef0123456789abcdeg-fedcba9876543210-01"), Err(TraceContextError::InvalidHex));
    assert_eq!(Traceparent::parse(b"00-0123456789abcdef0123456789abcdef-fedcba987654321g-01"), Err(TraceContextError::InvalidHex));
    // Zero trace-id / zero parent-id / unsupported version ff
    assert_eq!(Traceparent::parse(b"00-00000000000000000000000000000000-fedcba9876543210-01"), Err(TraceContextError::ZeroTraceId));
    assert_eq!(Traceparent::parse(b"00-0123456789abcdef0123456789abcdef-0000000000000000-01"), Err(TraceContextError::ZeroParentId));
    assert_eq!(Traceparent::parse(b"ff-0123456789abcdef0123456789abcdef-fedcba9876543210-01"), Err(TraceContextError::UnsupportedVersion));
}

#[test]
fn swar_eq_and_copy_lower_ascii_lane_mask() {
    use marbhttp_header_secure::_swar::copy_lower_ascii_swar;
    use marbhttp_header_secure::binary_http::{eq_bytes_eqlen, eq_bytes_gt32, eq_bytes_swar, eq_diff_eqlen};

    // Exhaustive length sweep 0..=260 for SWAR equality helpers
    for len in 0..=260 {
        let a: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();
        let mut b = a.clone();
        assert!(eq_bytes_swar(&a, &b));
        assert!(eq_bytes_eqlen(&a, &b));
        assert_eq!(eq_diff_eqlen::<true>(&a, &b), 0);
        assert_eq!(eq_diff_eqlen::<false>(&a, &b), 0);
        if len > 32 {
            assert!(eq_bytes_gt32(&a, &b));
        }
        if len > 0 {
            for pos in [0, len / 2, len - 1] {
                b[pos] ^= 0x01;
                assert!(!eq_bytes_swar(&a, &b));
                assert!(!eq_bytes_eqlen(&a, &b));
                assert_ne!(eq_diff_eqlen::<true>(&a, &b), 0);
                assert_ne!(eq_diff_eqlen::<false>(&a, &b), 0);
                if len > 32 {
                    assert!(!eq_bytes_gt32(&a, &b));
                }
                b[pos] ^= 0x01;
            }
        }
    }
    assert!(!eq_bytes_swar(b"abc", b"abcd"));
    assert!(!eq_bytes_gt32(&[0u8; 40], &[0u8; 41]));

    // Verify 0x7F lane mask prevents carry propagation from high bytes (>= 0x80) into adjacent lanes
    let cases: &[&[u8]] = &[
        b"X-Custom-Header-Name-0123456789",
        &[0xff, b'A', 0x80, b'Z', 0xfe, b'@', 0xc1, b'['],
        &[0x80, 0x81, 0x82, 0x83, 0xff, 0xfe, 0xdf, 0xc0, b'A', b'Z', b'a', b'z', 0x99, b'M'],
        &[0xc1, 0xc2, 0xda, 0xdb, 0xff, 0xff, 0xff, 0xff, b'X', b'Y'],
    ];
    for &src in cases {
        let mut dst = vec![0u8; src.len()];
        copy_lower_ascii_swar(&mut dst, src);
        let expected: Vec<u8> = src.iter().map(u8::to_ascii_lowercase).collect();
        assert_eq!(dst, expected);
    }
}

#[cfg(feature = "alloc")]
#[test]
fn direct_vec_huffman_stage_buf_and_generic_capsule() {
    use marbhttp_header_secure::binary_http::{decode_string_prefixed, encode_string_prefixed, encode_string_prefixed_vec, StageBuf};
    use marbhttp_header_secure::capsule::{decode_capsule, encode_capsule, Capsule, CAPSULE_TYPE_DATAGRAM};
    use marbhttp_header_secure::ByteSink;

    // Direct Vec<u8> prefixed string encoding parity with ByteSink path across prefix_bits & boundaries
    let mut inputs: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"a".to_vec(),
        b"ab".to_vec(),
        b"abc".to_vec(),
        b"www.example.com".to_vec(),
        b"/api/v1/items/1234567890?filter=active".to_vec(),
        vec![0xff; 16],
        vec![b'a'; 126],
        vec![b'a'; 127],
        vec![b'a'; 128],
        vec![0xff; 126],
        vec![0xff; 127],
        vec![0xff; 128],
        vec![b'e'; 300],
        vec![0xff; 300],
    ];
    inputs.push((0u8..=255).collect());
    for pb in [3u8, 5, 7, 8] {
        let h_bit = if pb < 8 { 1u8 << pb } else { 0 };
        for use_huff in [false, true] {
            for inp in &inputs {
                let (mut v1, mut v2) = (Vec::new(), Vec::new());
                encode_string_prefixed(inp, pb, h_bit, 0x00, use_huff, &mut v1).unwrap();
                encode_string_prefixed_vec(inp, pb, h_bit, 0x00, use_huff, &mut v2);
                assert_eq!(v1, v2, "mismatch for pb={pb} huff={use_huff} len={}", inp.len());
                if pb < 8 {
                    let mut dec = Vec::new();
                    let consumed = decode_string_prefixed(&v2, pb, h_bit, &mut dec, 1024).unwrap();
                    assert_eq!((consumed, dec.as_slice()), (v2.len(), inp.as_slice()));
                }
            }
        }
    }

    // StageBuf inline -> spill -> truncate behavior
    let mut sb = StageBuf::new(4);
    assert!(sb.is_inline());
    sb.push_byte(0xAA);
    sb.push_prefixed_int(1337, 5, 0x20);
    sb.push_str_prefixed(b"www.example.com", (7, 0x80, 0x00), true);
    assert!(sb.is_inline());
    assert!(sb.inline_slice_mut().is_some());
    let before_spill = sb.payload_from(4).to_vec();
    sb.try_extend_from_slice(&[0x55; 300]).unwrap();
    assert!(!sb.is_inline());
    assert!(sb.inline_slice_mut().is_none());
    assert_eq!(&sb.payload_from(4)[..before_spill.len()], before_spill.as_slice());
    sb.truncate(4 + before_spill.len());
    assert_eq!(sb.payload_from(4), before_spill.as_slice());

    // Generic RFC 9297 Capsule encode/decode round-trip
    let mut wire = Vec::new();
    let dgram = Capsule::Datagram { payload: b"hello" };
    let n = encode_capsule(&dgram, &mut wire).unwrap();
    assert_eq!((dgram.capsule_type(), dgram.payload(), dgram.is_unknown()), (CAPSULE_TYPE_DATAGRAM, b"hello".as_slice(), false));
    assert_eq!(decode_capsule(&wire, 64).unwrap(), (dgram, n));

    wire.clear();
    let unk = Capsule::Unknown { capsule_type: 0x42, value: b"ext" };
    let n2 = encode_capsule(&unk, &mut wire).unwrap();
    assert_eq!((unk.capsule_type(), unk.payload(), unk.is_unknown()), (0x42, b"ext".as_slice(), true));
    assert_eq!(decode_capsule(&wire, 64).unwrap(), (unk, n2));
}
