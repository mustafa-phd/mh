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
        assert_eq!(TE_TOKEN_CHARS_STATIC[b as usize], TE_TOKEN_CHARS[b as usize]);
        assert_eq!(_swar::CHAR_FLAGS[b as usize], _swar::CHAR_FLAGS_CONST[b as usize]);
    }
    assert_eq!(HEX_LUT_STATIC[b'0' as usize], 0);
    assert_eq!(HEX_LUT_STATIC[b'a' as usize], 10);
    assert_eq!(HEX_LUT_STATIC[b'F' as usize], 15);
    assert_eq!(HEX_LUT_STATIC[b'g' as usize], 0xFF);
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
    let payload = b"\x00\x13https://example.com\x00\x00\x00\x12http://a.test:8080";
    let mut it = OriginPayloadIter::new(payload);
    assert_eq!(it.next(), Some(Ok(b"https://example.com".as_slice())));
    assert_eq!(it.next(), Some(Ok(b"".as_slice())));
    assert_eq!(it.next(), Some(Ok(b"http://a.test:8080".as_slice())));
    assert_eq!(it.next(), None);
    assert_eq!(it.remaining(), b"");

    let mut trunc_len = OriginPayloadIter::new(b"\x00");
    assert_eq!(trunc_len.next(), Some(Err(OriginPayloadError::Truncated)));
    assert_eq!(trunc_len.next(), None);

    let mut trunc_body = OriginPayloadIter::new(b"\x00\x05abc");
    assert_eq!(trunc_body.next(), Some(Err(OriginPayloadError::Truncated)));
    assert_eq!(trunc_body.next(), None);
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
    h3.push(0, ExtensiblePriority { urgency: 3, incremental: true });
    h3.push(4, ExtensiblePriority { urgency: 3, incremental: true });
    h3.push(8, ExtensiblePriority { urgency: 1, incremental: false });
    assert_eq!(h3.len(), 3);
    assert_eq!(h3.peek_next(), Some(8));
    assert_eq!(h3.next_stream(), Some(8));
    assert_eq!(h3.next_stream(), Some(8)); // non-incremental stays head
    assert!(h3.reprioritize(8, ExtensiblePriority { urgency: 5, incremental: false }));
    assert_eq!(h3.next_stream(), Some(0)); // incremental rotates 0 -> 4
    assert_eq!(h3.next_stream(), Some(4));
    assert_eq!(h3.next_stream(), Some(0));

    // H2 u32 blocked + pending_recheck + select_next
    let mut h2: SlabPriorityScheduler<u32> = SlabPriorityScheduler::new();
    h2.push(1, ExtensiblePriority { urgency: 0, incremental: false });
    h2.push(3, ExtensiblePriority { urgency: 0, incremental: true });
    h2.push(5, ExtensiblePriority { urgency: 2, incremental: false });
    let picked = h2.select_next(|id| match id {
        1 => StreamSelectAction::Block,
        3 => StreamSelectAction::Remove,
        _ => StreamSelectAction::Select,
    });
    assert_eq!(picked, Some(5));
    assert_eq!((h2.active_len(), h2.blocked_len(), h2.len()), (1, 1, 2));
    assert!(!h2.contains(3));

    h2.move_blocked_to_pending_recheck();
    h2.drain_pending_recheck(|id| if id == 1 { PendingRecheckAction::Unblock } else { PendingRecheckAction::KeepBlocked });
    assert_eq!((h2.active_len(), h2.blocked_len()), (2, 0));
    assert_eq!(h2.peek_next(), Some(1));
    assert!(h2.remove(1));
    assert_eq!(h2.peek_next(), Some(5));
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
