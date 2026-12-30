use marbhttp_header_secure::{
    _swar, as_dyn_sink,
    binary_http::{
        self, capsule, decode_string_prefixed_into, encode_string_prefixed, validate_trailer_allowlist, validate_trailers_allowlist, BinaryHttpError, OriginPayloadError, OriginPayloadIter, OutboundHeaderValidator,
        OutboundMode, OutboundStepInfo, StringCodecError,
    },
    content_disposition::{parse_content_disposition, DispositionError},
    cors::{CorsAllowedOrigins, CorsMethod, CorsMethodMask, CorsPolicy, CorsRejectReason, Origin},
    huffman::{huffman_decode_into, huffman_encode_shorter, HuffmanError},
    sfv::{self, SfvError},
    uri::{_swar_bad_pchar8, parse_target_bytes, percent_encode, EncodeSet},
    ByteSink, DynSinkRef, Header, SecureConfig, SecureError, SinkOverflow, SliceSink, Span, HEX_LUT_STATIC, TE_TOKEN_CHARS, TE_TOKEN_CHARS_STATIC,
};
#[cfg(feature = "alloc")]
use marbhttp_header_secure::{uri::percent_encode_cow, HeaderMap};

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
    for &(n, val, reg, is_pseudo, is_priority, is_capsule_protocol) in &[
        (b":method".as_slice(), b"GET".as_slice(), false, true, false, false),
        (b":scheme", b"https", false, true, false, false),
        (b":authority", b"example.com", false, true, false, false),
        (b":path", b"/v1/items?a=1", false, true, false, false),
        (b"priority", b"u=1, i", true, false, true, false),
        (b"capsule-protocol", b"?1", true, false, false, true),
    ] {
        assert_eq!(v.step(n, val, reg, false, &cfg).unwrap(), OutboundStepInfo { is_pseudo, is_priority, is_capsule_protocol });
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
    for &(raw, allow_empty, ok) in &[
        (b"".as_slice(), true, true),
        (b"", false, false),
        (b"Zm9vYmFy", false, true),
        (b"Zm9vYg==", false, true),
        (b"Zm9vYmE=", false, true),
        (b"Zm9vY===", false, false),
        (b"Zm9vYg", false, false),
        (b"Zm9v-g==", false, false),
    ] {
        assert_eq!(base64::is_valid_standard(raw, allow_empty), ok);
    }

    let mut decoded = [0u8; 16];
    let (dec_len, bad) = base64::decode_standard_ct(b"dGhlIHNhbXBsZSBub25jZQ==", &mut decoded).unwrap();
    assert_eq!((dec_len, bad, &decoded[..dec_len]), (16, 0, b"the sample nonce".as_slice()));
    for (len, pad, ok) in [(24, 2, true), (24, 1, false), (20, 2, false)] {
        assert_eq!(base64::is_valid_standard_fixed(b"dGhlIHNhbXBsZSBub25jZQ==", len, pad), ok);
    }
    for &(tok, ok) in &[(b"abc-_+/=".as_slice(), true), (b"abc=def=", false), (b"abc def", false)] {
        assert_eq!(base64::is_valid_csp_token(tok), ok);
    }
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
    let check_req = |raw: &[u8]| validate_request_headers_strict(raw, &parse_hdrs(raw), &cfg, None, 1, None);

    // 1. Mid-list bailout on Connection: keep-alive, upgrade + Upgrade after ordinary headers
    let raw_upgrade = b"Host: example.com\r\nUser-Agent: test/1.0\r\nAccept: */*\r\nConnection: keep-alive, upgrade\r\nUpgrade: websocket\r\n\r\n";
    let hdrs_up = parse_hdrs(raw_upgrade);
    let ok = validate_request_headers_strict(raw_upgrade, &hdrs_up, &cfg, None, 1, None).unwrap();
    assert!(ok.upgrade.is_some() && ok.connection.has_upgrade() && ok.host.is_some());
    assert_eq!(validate_preparsed_request_headers(raw_upgrade, &hdrs_up, &cfg, None, 1, None).unwrap(), ok);

    // 2. Mid-list bailout on Expect: 100-continue after Host + ordinary headers + Content-Length
    let ok_exp = check_req(b"Host: example.com\r\nX-A: 1\r\nX-B: 2\r\nContent-Length: 42\r\nExpect: 100-continue\r\n\r\n").unwrap();
    assert!(ok_exp.expect_100_continue && ok_exp.content_length == Some(42));

    // 3-5. Duplicate Host and bare LF before/after bailout header must be rejected
    for &(raw, exp) in &[
        (b"Host: a.example\r\nConnection: keep-alive\r\nHost: b.example\r\n\r\n".as_slice(), SecureError::DuplicateHost),
        (b"Host: a.example\nX-A: 1\r\nExpect: 100-continue\r\n\r\n", SecureError::BareLineEnding),
        (b"Host: a.example\r\nExpect: 100-continue\r\nX-A: 1\n\r\n", SecureError::BareLineEnding),
    ] {
        assert_eq!(check_req(raw), Err(exp));
    }

    // 6. Tab in header value triggers bailout and succeeds via slow-path resume
    assert!(check_req(b"Host: example.com\r\nX-One: alpha\r\nX-Tab: a\tb\r\nX-Two: beta\r\n\r\n").unwrap().host.is_some());

    // 7. Response bailout on Connection: close + Content-Length after normal headers
    let raw_resp = b"Server: mh\r\nX-A: 1\r\nConnection: close\r\nContent-Length: 10\r\n\r\n";
    let ok_resp = validate_response_headers(raw_resp, &parse_hdrs(raw_resp), &cfg, 1, Some(200)).unwrap();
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

    // Uppercase, non-hex in every 8-byte lane, zero IDs, and unsupported version ff
    for &(raw, err) in &[
        (b"00-0123456789ABCDEF0123456789abcdef-fedcba9876543210-01".as_slice(), TraceContextError::InvalidHex),
        (b"00-g123456789abcdef0123456789abcdef-fedcba9876543210-01", TraceContextError::InvalidHex),
        (b"00-0123456789abcdef0123456789abcdeg-fedcba9876543210-01", TraceContextError::InvalidHex),
        (b"00-0123456789abcdef0123456789abcdef-fedcba987654321g-01", TraceContextError::InvalidHex),
        (b"00-00000000000000000000000000000000-fedcba9876543210-01", TraceContextError::ZeroTraceId),
        (b"00-0123456789abcdef0123456789abcdef-0000000000000000-01", TraceContextError::ZeroParentId),
        (b"ff-0123456789abcdef0123456789abcdef-fedcba9876543210-01", TraceContextError::UnsupportedVersion),
    ] {
        assert_eq!(Traceparent::parse(raw), Err(err));
    }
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
    let mut inputs: Vec<Vec<u8>> = [b"".as_slice(), b"a", b"ab", b"abc", b"www.example.com", b"/api/v1/items/1234567890?filter=active"].into_iter().map(<[u8]>::to_vec).collect();
    inputs.extend([16, 126, 127, 128, 300].into_iter().flat_map(|n| [vec![b'a'; n], vec![0xff; n]]));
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
    sb.push_byte(0xAA);
    sb.push_prefixed_int(1337, 5, 0x20);
    sb.push_str_prefixed(b"www.example.com", (7, 0x80, 0x00), true);
    assert!(sb.is_inline() && sb.inline_slice_mut().is_some());
    let before_spill = sb.payload_from(4).to_vec();
    sb.try_extend_from_slice(&[0x55; 300]).unwrap();
    assert!(!sb.is_inline() && sb.inline_slice_mut().is_none() && &sb.payload_from(4)[..before_spill.len()] == before_spill.as_slice());
    sb.truncate(4 + before_spill.len());
    assert_eq!(sb.payload_from(4), before_spill.as_slice());

    // Generic RFC 9297 Capsule encode/decode round-trip
    let mut wire = Vec::new();
    for (cap, ty, payload, is_unk) in [(Capsule::Datagram { payload: b"hello" }, CAPSULE_TYPE_DATAGRAM, b"hello".as_slice(), false), (Capsule::Unknown { capsule_type: 0x42, value: b"ext" }, 0x42, b"ext", true)] {
        wire.clear();
        let n = encode_capsule(&cap, &mut wire).unwrap();
        assert_eq!((cap.capsule_type(), cap.payload(), cap.is_unknown(), decode_capsule(&wire, 64).unwrap()), (ty, payload, is_unk, (cap, n)));
    }
}

fn expected_mask(bytes: &[u8], target: u8) -> u64 {
    bytes.iter().enumerate().fold(0u64, |acc, (i, &b)| if b == target { acc | (0x80u64 << (i * 8)) } else { acc })
}

#[test]
fn word_has_mask_is_borrow_free_for_all_adjacent_xor1_pairs() {
    for c in 0u8..=255 {
        let (xor1, fill) = (c ^ 1, c ^ 0x5a);
        for pos in 0..7 {
            let mut bytes = [fill; 8];
            (bytes[pos], bytes[pos + 1]) = (c, xor1);
            assert_eq!(_swar::word_has_mask(u64::from_le_bytes(bytes), c), expected_mask(&bytes, c), "c=0x{c:02x} pos={pos}");

            let mut chain = [fill; 8];
            chain[..=pos].fill(c);
            chain[pos + 1] = xor1;
            assert_eq!(_swar::word_has_mask(u64::from_le_bytes(chain), c), expected_mask(&chain, c), "chain c=0x{c:02x} pos={pos}");
        }
    }
    for &(pair, target) in &[(*b"a../cdef", b'.'), (*b"abcdef~\x7f", b'~'), (*b"X-,-Test", b'-'), (*b"/abc_^ef", b'_'), (*b"HTTP/1\n\x0b", b'\n'), (*b"etag\"#ab", b'"'), (*b"esc\\]xyz", b'\\')] {
        assert_eq!(_swar::word_has_mask(u64::from_le_bytes(pair), target), expected_mask(&pair, target));
    }
}

#[test]
fn word_has_mask4_is_borrow_free_for_all_adjacent_xor1_pairs() {
    for c in 0u8..=255 {
        let (xor1, fill) = (c ^ 1, c ^ 0x5a);
        for pos in 0..3 {
            let mut bytes = [fill; 4];
            (bytes[pos], bytes[pos + 1]) = (c, xor1);
            assert_eq!(_swar::word_has_mask4(u32::from_le_bytes(bytes), c), expected_mask(&bytes, c) as u32, "c=0x{c:02x} pos={pos}");
        }
    }
    for &(pair, target) in &[(*b"X-,-", b'-'), (*b"a../", b'.'), (*b"ab_^", b'_'), (*b"ab~\x7f", b'~'), (*b"a\n\x0bb", b'\n'), (*b"\"#ab", b'"')] {
        assert_eq!(_swar::word_has_mask4(u32::from_le_bytes(pair), target), expected_mask(&pair, target) as u32);
    }
}

#[test]
fn swar_bad_alnum_and_token_name_reject_comma_after_hyphen() {
    assert!(_swar::swar_bad_alnum8(u64::from_le_bytes(*b"X-,-Test")) != 0 && _swar::swar_bad_alnum8(u64::from_le_bytes(*b"a-,bcdef")) != 0 && _swar::swar_bad_alnum8(u64::from_le_bytes(*b"X-Ok-123")) == 0);
    for bad in [b"X-,-".as_slice(), b"a-,b", b"X-,-T", b"X-,-Test", b"X-Header-,-Name", b"a--,-bcdefgh"] {
        assert_eq!(_swar::validate_token_name(bad), None, "expected rejection for {bad:?}");
    }
    for good in [b"X-Ok".as_slice(), b"X-Test-Header", b"Content-Type", b"x_valid-123"] {
        assert!(_swar::validate_token_name(good).is_some(), "expected valid token for {good:?}");
    }
}

#[cfg(feature = "alloc")]
#[test]
fn header_map_insert_rejects_comma_after_hyphen() {
    for bad in [b"X-,-Test".as_slice(), b"X-,-", b"a-,b", b"X-Long-,-Header"] {
        assert_eq!(HeaderMap::new().insert(bad, b"v"), Err(SecureError::MalformedHeaderName));
    }
}

#[test]
fn percent_encode_encodes_borrow_bypass_inputs() {
    for (inp, set, exp, forbidden) in [
        (b" a../cdefg".as_slice(), EncodeSet::PathSegment, b"%20a..%2Fcdefg".as_slice(), b'/'),
        (b"abcdef~\x7f", EncodeSet::Unreserved, b"abcdef~%7F", 0x7f),
        (b"abcdef_^", EncodeSet::Unreserved, b"abcdef_%5E", b'^'),
        (b" a_^bcdefg", EncodeSet::PathSegment, b"%20a_%5Ebcdefg", b'^'),
    ] {
        let (_, encoded) = with_sink::<64, _>(|s| percent_encode(inp, set, s).expect("slice sink"));
        assert_eq!((encoded.as_slice(), encoded.contains(&forbidden)), (exp, false));
        #[cfg(feature = "alloc")]
        {
            let cow = percent_encode_cow(inp, set);
            assert_eq!((cow.as_ref(), cow.contains(&forbidden)), (exp, false));
        }
    }
}

#[test]
fn uri_parse_target_bytes_rejects_caret_after_underscore_and_del_after_tilde() {
    assert!(_swar_bad_pchar8(u64::from_le_bytes(*b"/abc_^ef")) != 0 && _swar_bad_pchar8(u64::from_le_bytes(*b"abcdef~\x7f")) != 0);
    for bad in [b"/abc_^ef".as_slice(), b"/ab_^", b"/a_^bcdefgh", b"/abc~\x7fef", b"/path?q=abc_^ef"] {
        assert_eq!(parse_target_bytes(bad), Err(SecureError::MalformedRequestTarget), "expected target rejection for {bad:?}");
    }
    assert!(parse_target_bytes(b"/abc_def?k=v~1").is_ok());
}

#[test]
fn content_disposition_rejects_raw_slash_after_dot_and_xor1_ext_values() {
    for bad in [b"attachment; filename*=UTF-8''abc../de".as_slice(), b"attachment; filename*=UTF-8''a../bcdef", b"attachment; filename*=UTF-8''abc-,-de"] {
        assert_eq!(parse_content_disposition(bad), Err(DispositionError::InvalidExtValue), "expected disposition rejection for {bad:?}");
    }
    assert!(parse_content_disposition(b"attachment; filename*=UTF-8''abc..%2Fde").is_ok() && parse_content_disposition(b"attachment; filename*=UTF-8''abc_^def").is_ok());
}

#[test]
fn sfv_key_validation_rejects_comma_after_hyphen_and_caret_after_underscore() {
    for (bad, expected) in [(b"a-,-bcdef=1".as_slice(), SfvError::InvalidKey), (b"a_^bcdefg=1", SfvError::InvalidSyntax)] {
        assert!(sfv::parse_dict(bad).any(|r| r == Err(expected)));
    }
    assert_eq!(sfv::parse_item(b"1;a-,-bcdef=1"), Err(SfvError::InvalidSyntax));
    assert_eq!(sfv::parse_item(b"1;a_^bcdefg=1"), Err(SfvError::InvalidSyntax));
    assert!(sfv::parse_dict(b"a-b_cdefg=1").all(|r| r.is_ok()));
}

#[test]
fn framing_and_etag_quote_borrow_edge_cases() {
    let lf_mask = _swar::word_has_mask(u64::from_le_bytes(*b"1.1\n\x0ba\r\n"), b'\n');
    assert_eq!((lf_mask, lf_mask & (0x80u64 << (4 * 8))), ((0x80u64 << (3 * 8)) | (0x80u64 << (7 * 8)), 0));
    assert_eq!((_swar::word_has_mask(u64::from_le_bytes(*b"W/\"#etag"), b'"'), _swar::find_byte_swar(b"W/\"#etag\"", b'"'), _swar::find_byte_swar(b"W/#etag\"", b'"')), (0x80u64 << (2 * 8), Some(2), Some(7)));
}
