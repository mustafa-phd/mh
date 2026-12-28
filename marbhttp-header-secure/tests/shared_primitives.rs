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
    assert_eq!(_swar::scan_token_end(b"", 0), 0);
    assert_eq!(_swar::scan_token_end(b"abc", 5), 5);
    assert_eq!(_swar::scan_token_end(b"Content-Type: text/plain", 0), 12);
    assert_eq!(_swar::scan_token_end(b"x_custom.token!#$%&'*+^_`|~0123456789=val", 0), 37);
    assert_eq!(_swar::scan_token_end(b"  token;param", 2), 7);
    assert_eq!(_swar::scan_token_end(b"abcdefghijklmno\x00rest", 0), 15);
    assert_eq!(_swar::scan_token_end(b"0123456789abcdef_ghijklmnop ", 0), 27);

    assert!(!_swar::has_ascii_upper(b""));
    assert!(!_swar::has_ascii_upper(b"content-type-0123456789_!@#"));
    assert!(_swar::has_ascii_upper(b"A"));
    assert!(_swar::has_ascii_upper(b"abcdefgH"));
    assert!(_swar::has_ascii_upper(b"0123456789abcdefZ"));
    assert!(binary_http::has_ascii_upper(b"x-Test-Header"));
    assert!(!binary_http::has_ascii_upper(b"x-test-header"));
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

    let mut buf = [0u8; 10];
    let mut sink = SliceSink::new(&mut buf);
    write_via_dyn(&mut as_dyn_sink(&mut sink)).unwrap();
    assert_eq!(sink.as_slice(), b"ABC\0\0X");

    let mut buf2 = [0u8; 10];
    let mut sink2 = SliceSink::new(&mut buf2);
    write_via_dyn(&mut DynSinkRef::new(&mut sink2)).unwrap();
    assert_eq!(sink2.as_slice(), b"ABC\0\0X");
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
    assert_eq!(v.step(b":method", b"GET", false, false, &cfg).unwrap(), OutboundStepInfo { is_pseudo: true, is_priority: false, is_capsule_protocol: false });
    assert_eq!(v.step(b":scheme", b"https", false, false, &cfg).unwrap(), OutboundStepInfo { is_pseudo: true, is_priority: false, is_capsule_protocol: false });
    assert_eq!(v.step(b":authority", b"example.com", false, false, &cfg).unwrap(), OutboundStepInfo { is_pseudo: true, is_priority: false, is_capsule_protocol: false });
    assert_eq!(v.step(b":path", b"/v1/items?a=1", false, false, &cfg).unwrap(), OutboundStepInfo { is_pseudo: true, is_priority: false, is_capsule_protocol: false });
    assert_eq!(v.step(b"priority", b"u=1, i", true, false, &cfg).unwrap(), OutboundStepInfo { is_pseudo: false, is_priority: true, is_capsule_protocol: false });
    assert_eq!(v.step(b"capsule-protocol", b"?1", true, false, &cfg).unwrap(), OutboundStepInfo { is_pseudo: false, is_priority: false, is_capsule_protocol: true });

    let meta = v.cache_meta();
    assert_eq!(meta.header_count, 6);
    assert_eq!(meta.max_name_len, 16);
    assert_eq!(meta.max_val_len, 13);
    assert_eq!(meta.path_len, 13);
    assert!(meta.has_auth_or_host);
    assert!(meta.is_get_or_head);
    assert!(meta.has_priority);
    assert!(meta.has_capsule_protocol);

    let summary = v.finish(&cfg).unwrap();
    assert!(summary.has_priority);
    assert!(summary.has_capsule_protocol);
    assert_eq!(summary.header_count, 6);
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
    let mut large = [0u8; 600];
    for (i, b) in large.iter_mut().enumerate() {
        *b = b'a' + (i % 26) as u8;
    }
    let mut enc_buf = [0u8; 700];
    let mut enc_sink = SliceSink::new(&mut enc_buf);
    let hlen = huffman_encode_shorter(&large, &mut enc_sink).expect("ascii compresses");
    assert_eq!(hlen, enc_sink.len());
    assert!(hlen < large.len());

    let mut dec_buf = [0u8; 700];
    let mut dec_sink = SliceSink::new(&mut dec_buf);
    let written = huffman_decode_into(enc_sink.as_slice(), &mut dec_sink, 700).unwrap();
    assert_eq!(written, large.len());
    assert_eq!(dec_sink.as_slice(), &large[..]);

    // Overflow rolls back transactionally
    let mut small_dec = [0u8; 10];
    let mut small_sink = SliceSink::new(&mut small_dec);
    small_sink.try_extend_from_slice(b"OK").unwrap();
    assert_eq!(huffman_decode_into(enc_sink.as_slice(), &mut small_sink, 10), Err(HuffmanError::OutputTooLarge));
    assert_eq!(small_sink.as_slice(), b"OK");

    // Prefixed string decode into SliceSink (both Huffman and literal)
    let mut wire = [0u8; 64];
    let mut w_sink = SliceSink::new(&mut wire);
    encode_string_prefixed(b"www.example.com", 7, 0x80, 0x00, true, &mut w_sink).unwrap();
    let mut out_buf = [0u8; 32];
    let mut out_sink = SliceSink::new(&mut out_buf);
    let consumed = decode_string_prefixed_into(w_sink.as_slice(), 7, 0x80, &mut out_sink, 32).unwrap();
    assert_eq!(consumed, w_sink.len());
    assert_eq!(out_sink.as_slice(), b"www.example.com");

    let mut tiny = [0u8; 4];
    let mut tiny_sink = SliceSink::new(&mut tiny);
    assert_eq!(decode_string_prefixed_into(w_sink.as_slice(), 7, 0x80, &mut tiny_sink, 4), Err(StringCodecError::TooLarge));

    // Capsule parts encode into SliceSink
    let mut cap_buf = [0u8; 32];
    let mut cap_sink = SliceSink::new(&mut cap_buf);
    let cn = capsule::encode_raw_capsule_parts(0x00, b"pre:", b"data", &mut cap_sink).unwrap();
    assert_eq!(cn, cap_sink.len());
    let (ty, payload, used) = capsule::decode_raw_capsule(cap_sink.as_slice(), 32).unwrap();
    assert_eq!((ty, payload, used), (0x00, b"pre:data".as_slice(), cn));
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
    let mut obuf = [0u8; 32];
    let mut osink = SliceSink::new(&mut obuf);
    let n = orig.encode(&mut osink).unwrap();
    assert_eq!(&osink.as_slice()[..n], b"https://app.example:8443");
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
