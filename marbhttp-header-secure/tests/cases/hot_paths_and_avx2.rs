use crate::common::{assert_enc_err, enc_with, with_sink};
use marbhttp_header_secure::{
    binary_http::{validate_trailer_allowlist, BinaryHttpError},
    capsule::{decode_raw_capsule, encode_raw_capsule_parts, CapsuleCodecError},
    content_disposition::{encode_ext_value, parse_content_disposition, ContentDisposition, DispositionError, DispositionType},
    cookie::domain_matches,
    csp::{ContentSecurityPolicy, CspBuilder, CspDirective, CspError, CspKeyword, CspSource},
    digest::{encode_digests, encode_want_digests, ContentDigest, DigestEntry, DigestError, DigestPreference, WantContentDigest},
    encode_http1_request_head, encode_http1_response_head,
    huffman::{huffman_decode_into, huffman_decode_into_slice, huffman_encode_into_slice, HuffmanError},
    link::{parse_link, LinkValue},
    trace_context::{TraceContextError, Traceparent, Tracestate},
    uri::{encode_query_component, encode_query_pairs, percent_encode, resolve_reference_slice, Decoded, EncodeSet, QueryEncoder, UriBuildError, UriBuilder, UriResolveError},
    validate_response_headers,
    websocket::{SecWebSocketExtensions, SecWebSocketProtocol, Upgrade},
    ByteSink, Header, Http1EncodeError, Location, Referer, SecureConfig, SecureError, SinkOverflow, SliceSink, Span,
};

#[test]
fn avx2_header_value_boundaries_all_positions() {
    let (cfg, valid) = (SecureConfig::default(), [b'a'; 256]);
    for len in [31usize, 32, 33, 47, 48, 63, 64, 65, 95, 96, 127, 128, 129, 256] {
        assert!(with_sink::<512, _>(|s| encode_http1_response_head(200, &[(b"x-test", &valid[..len])], &cfg, s)).0.is_ok(), "valid len={len}");
        for &pos in &[0, 1, 15, 16, 31, len.saturating_sub(32), len.saturating_sub(16), len - 1] {
            if pos >= len {
                continue;
            }
            for &bad in &[0x00u8, 0x0a, 0x0d, 0x1f, 0x7f] {
                let mut buf = [b'x'; 256];
                buf[pos] = bad;
                assert_eq!(
                    with_sink::<512, _>(|s| encode_http1_response_head(200, &[(b"x-test", &buf[..len])], &cfg, s)).0,
                    Err(Http1EncodeError::Security(SecureError::MalformedHeaderValue)),
                    "bad=0x{bad:02x} pos={pos} len={len}"
                );
            }
            if pos > 0 && pos + 1 < len {
                let mut buf = [b'x'; 256];
                buf[pos] = b'\t';
                assert!(with_sink::<512, _>(|s| encode_http1_response_head(200, &[(b"x-test", &buf[..len])], &cfg, s)).0.is_ok(), "HTAB pos={pos} len={len}");
            }
        }
    }
}

#[test]
fn huffman_short_and_long_sink_decode_boundaries() {
    let inputs: &[&[u8]] = &[b"", b"a", b"www.example.com", b"application/json; charset=utf-8", b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-._~", &[b'e'; 200]];
    for &plain in inputs {
        let (mut enc, mut slice_out) = ([0u8; 512], [0u8; 512]);
        let elen = huffman_encode_into_slice(plain, &mut enc).unwrap();
        let n = huffman_decode_into_slice(&enc[..elen], &mut slice_out).unwrap();
        assert_eq!((&slice_out[..n], enc_with(512, |s| huffman_decode_into(&enc[..elen], s, 512)).as_slice()), (plain, plain));
        if !plain.is_empty() {
            assert_eq!(with_sink::<512, _>(|s| huffman_decode_into(&enc[..elen], s, plain.len() - 1)).0, Err(HuffmanError::OutputTooLarge));
        }
    }
}

#[test]
fn trailer_allowlist_empty_small_and_large() {
    let empty: [&[u8]; 0] = [];
    for (allow, ok_hdrs, bad_hdr) in [
        (&[b"ETag".as_slice(), b"Server-Timing", b"x-checksum"][..], &[b"etag".as_slice(), b"SERVER-TIMING"][..], b"x-other".as_slice()),
        (&[b"h0", b"h1", b"h2", b"h3", b"h4", b"h5", b"h6", b"h7", b"h8", b"h9", b"h10"], &[b"H0", b"h10"], b"h11"),
    ] {
        assert!(validate_trailer_allowlist(empty, allow).is_ok() && validate_trailer_allowlist(ok_hdrs.iter().copied(), allow).is_ok());
        assert_eq!(validate_trailer_allowlist([bad_hdr], allow), Err(BinaryHttpError::ForbiddenHeader));
    }
}

#[test]
fn uri_relative_ref_simd_and_query_encoding() {
    let (base, mut buf) = (b"https://example.com/a/b/c", [0u8; 256]);
    for (rel, exp) in [
        (b"/very/long/segment/path/without/dots?alpha=1&beta=2#frag".as_slice(), Ok(b"https://example.com/very/long/segment/path/without/dots?alpha=1&beta=2#frag".as_slice())),
        (b"/very/long/segment/../normalized/path?dot=a.b/../c", Ok(b"https://example.com/very/long/normalized/path?dot=a.b/../c")),
        (b"/aaaaaaaaaaaaaaaa\0b", Err(UriResolveError::EmbeddedNul)),
    ] {
        assert_eq!(resolve_reference_slice(base, rel, &mut buf), exp);
    }

    assert_eq!(enc_with(128, |s| encode_query_component(b"simple_key-1.2~", s)), b"simple_key-1.2~");
    assert_eq!(enc_with(128, |s| encode_query_pairs(&[(b"page", b"42"), (b"long_unreserved_key_1234", b"hello world!")], s)), b"page=42&long_unreserved_key_1234=hello%20world%21");

    let mut ebuf = [0u8; 8];
    let mut esink = SliceSink::new(&mut ebuf);
    {
        let mut qe = QueryEncoder::new(&mut esink);
        qe.pair(b"a", b"1").unwrap();
        assert_eq!((qe.pair(b"overflow_key", b"val").err(), qe.pair(b"bad\r\n", b"x").err()), (Some(UriBuildError::BufferTooSmall), Some(UriBuildError::InvalidControlByte)));
    }
    assert_eq!(esink.as_slice(), b"a=1");
}

#[test]
fn cookie_domain_matching_fast_paths() {
    for (host, dom, exp) in [
        (b"Example.COM".as_slice(), b"example.com".as_slice(), true),
        (b"sub.example.com", b"example.com", true),
        (b"notexample.com", b"example.com", false),
        (b"127.0.0.1", b"0.0.1", false),
        (b"127.0.0.1", b"127.0.0.1", true),
        (b"[::1]", b"1]", false),
    ] {
        assert_eq!(domain_matches(host, dom), exp);
    }
}

#[test]
fn capsule_link_cd_http1_and_websocket_fast_paths() {
    let cap = enc_with(128, |s| encode_raw_capsule_parts(0x00, b"", b"ping", s));
    assert_eq!((decode_raw_capsule(&cap, 64).unwrap(), decode_raw_capsule(&cap, 3)), ((0x00, b"ping".as_slice(), 6), Err(CapsuleCodecError::TooLarge)));

    let link = parse_link(b"<https://example.com/p/2>; rel=\"next\", </a.css>; rel=preload; title=\"a, b; c\"").unwrap();
    let mut it = link.iter();
    let (l0, l1) = (it.next().unwrap(), it.next().unwrap());
    let l1_wire = enc_with(128, |s| l1.encode(s));
    assert_eq!((l0.rel(), l1.title(), LinkValue::parse(&l1_wire).unwrap().title()), (Some(b"next".as_slice()), Some(b"a, b; c".as_slice()), Some(b"a, b; c".as_slice())));

    let cd = ContentDisposition::attachment().with_filename(b"report.txt");
    assert_eq!(
        (cd.kind, enc_with(128, |s| cd.encode_with_filename_utf8(Some(b"en"), "report 2026 (final).txt", s)).as_slice()),
        (DispositionType::Attachment, b"attachment; filename=\"report.txt\"; filename*=UTF-8'en'report%202026%20%28final%29.txt".as_slice())
    );

    let cfg = SecureConfig::default();
    assert_eq!(
        (
            enc_with(256, |s| encode_http1_request_head(b"GET", b"/items", &[(b"host".as_slice(), b"example.com".as_slice()), (b"accept".as_slice(), b"*/*".as_slice())], &cfg, s)).as_slice(),
            enc_with(256, |s| encode_http1_response_head(200, &[(b"content-length".as_slice(), b"0".as_slice())], &cfg, s)).as_slice(),
        ),
        (b"GET /items HTTP/1.1\r\nhost: example.com\r\naccept: */*\r\n\r\n".as_slice(), b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n".as_slice())
    );

    let ws_raw = b"permessage-deflate; client_max_window_bits; server_no_context_takeover, x-custom; opt=\"a, b; c\"";
    assert_eq!(enc_with(256, |s| SecWebSocketExtensions::parse(ws_raw).unwrap().encode(s)), ws_raw);
}

#[cfg(feature = "alloc")]
#[test]
fn slab_priority_scheduler_pop_or_rotate_next_and_extensions_contains() {
    use marbhttp_header_secure::{
        binary_http::{SlabPriorityScheduler, StreamSelectAction},
        capsule::RawCapsuleReader,
        uri::QueryBuilder,
        ExtensiblePriority, Extensions,
    };

    let mut sched = SlabPriorityScheduler::<u32>::new();
    let (p_inc, p_seq, p_low) = (ExtensiblePriority { urgency: 1, incremental: true }, ExtensiblePriority { urgency: 1, incremental: false }, ExtensiblePriority { urgency: 5, incremental: false });
    for (id, p) in [(10, p_inc), (20, p_seq), (30, p_low)] {
        sched.push(id, p);
    }

    let mut seen_10 = false;
    let first = sched.pop_or_rotate_next(true, |k, pr| {
        if k == 10 {
            assert_eq!(pr, p_inc);
            seen_10 = true;
            StreamSelectAction::Block
        } else {
            assert_eq!((k, pr), (20, p_seq));
            StreamSelectAction::Select
        }
    });
    assert!(seen_10 && first == Some((20, p_seq)) && sched.blocked_len() == 1 && sched.remove(20) && sched.mark_unblocked(10));

    let second = sched.pop_or_rotate_next(true, |k, pr| {
        assert_eq!((k, pr), (10, p_inc));
        StreamSelectAction::Select
    });
    assert_eq!((second, sched.active_len()), (Some((10, p_inc)), 2));

    let third = sched.pop_or_rotate_next(false, |k, _| {
        assert_eq!(k, 10);
        StreamSelectAction::Select
    });
    assert_eq!((third, sched.contains(10)), (Some((10, p_inc)), false));
    assert!(sched.pop_or_rotate_next(true, |_, _| StreamSelectAction::Select) == Some((30, p_low)) && sched.remove(30) && sched.is_empty());

    // Extensions::contains across Small and Map tiers
    #[derive(Clone)]
    struct T<const N: usize>;
    let mut ext = Extensions::new();
    ext.insert(T::<1>);
    assert!(ext.contains::<T<1>>() && !ext.contains::<T<9>>());
    let _ = (ext.insert(T::<2>), ext.insert(T::<3>), ext.insert(T::<4>), ext.insert(T::<5>), ext.insert(T::<6>), ext.insert(T::<7>), ext.insert(T::<8>), ext.insert(T::<9>));
    assert!(ext.contains::<T<1>>() && ext.contains::<T<9>>() && !ext.contains::<u64>());

    // RawCapsuleReader 2-byte fast path + QueryBuilder
    let (mut reader, mut got) = (RawCapsuleReader::new(64), Vec::new());
    reader
        .feed(
            &[0x00, 0x04, b'p', b'i', b'n', b'g', 0x01, 0x02, b'o', b'k'],
            |e| e,
            |ty, p| {
                got.push((ty, p.to_vec()));
                Ok(())
            },
        )
        .unwrap();
    let mut qb = QueryBuilder::new();
    qb.pair(b"alpha_12345678", b"beta_12345678").unwrap();
    assert_eq!((got, qb.as_str()), (vec![(0, b"ping".to_vec()), (1, b"ok".to_vec())], "alpha_12345678=beta_12345678"));
}

#[test]
fn websocket_encoders_slice_overflow_and_round_trip() {
    let upg = Upgrade::parse(b"h2c, websocket, HTTP/2.0").unwrap();
    assert_enc_err(4, SinkOverflow, |s| upg.encode(s));
    assert_eq!(enc_with(128, |s| upg.encode(s)), b"h2c, websocket, HTTP/2.0");
    assert_eq!(enc_with(64, |s| SecWebSocketProtocol::parse(b"chat, superchat, graphql-ws").unwrap().encode(s)), b"chat, superchat, graphql-ws");
    let exts = SecWebSocketExtensions::parse(b"permessage-deflate; client_max_window_bits=15; server_no_context_takeover, x-custom; foo=\"bar\\\"baz\"").unwrap();
    let wire = enc_with(256, |s| exts.encode(s));
    assert_eq!(exts.iter().count(), SecWebSocketExtensions::parse(&wire).unwrap().iter().count());
}

#[test]
fn uri_ref_location_referer_simd_boundaries_and_obstext() {
    for len in [1usize, 7, 8, 15, 16, 17, 31, 32, 33, 64, 172] {
        let mut buf = [b'a'; 172];
        assert_eq!((Location::parse(&buf[..len]).unwrap().as_bytes(), Referer::parse(&buf[..len]).unwrap().as_bytes()), (&buf[..len], &buf[..len]));
        for pos in [0, len / 2, len - 1] {
            for bad in [0x00u8, 0x09, 0x0a, 0x0d, 0x1f, b' ', 0x7f] {
                if matches!(bad, b' ' | b'\t') && (pos == 0 || pos == len - 1) {
                    continue;
                }
                buf[pos] = bad;
                assert_eq!(Location::parse(&buf[..len]), Err(SecureError::MalformedHeaderValue));
                assert_eq!(Referer::parse(&buf[..len]), Err(SecureError::MalformedHeaderValue));
            }
            buf[pos] = 0x80;
            assert_eq!((Location::parse(&buf[..len]).unwrap().as_bytes()[pos], Referer::parse(&buf[..len]).unwrap().as_bytes()[pos]), (0x80, 0x80));
            buf[pos] = b'a';
        }
    }
}

#[test]
fn uri_builder_prevalidation_atomicity_and_long_paths() {
    let mut dst = [0xAAu8; 128];
    let mut sink = SliceSink::new(&mut dst);
    let bad = UriBuilder::new().scheme(b"https").host(b"example.com").path(b"/v1/items").query(b"a=1\r\nb=2");
    assert_eq!((bad.write_into(&mut sink), sink.len()), (Err(UriBuildError::InvalidControlByte), 0));
    assert!(dst.iter().all(|&b| b == 0xAA));

    let mut path_buf = [b'p'; 301];
    path_buf[0] = b'/';
    let mut big = [0u8; 512];
    let written = UriBuilder::new().scheme(b"https").host(b"::1").port(8443).path(&path_buf).query(b"k=v").write_slice(&mut big).unwrap();
    assert!(written.starts_with(b"https://[::1]:8443/ppp") && written.ends_with(b"?k=v"));
}

#[test]
fn trace_context_parse_boundaries_and_error_precedence() {
    let tp = Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap();
    assert_eq!((tp.version, tp.trace_flags), (0, 1));
    for (bad, err) in [
        (b"00-4BF92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".as_slice(), TraceContextError::InvalidHex),
        (b"00-00000000000000000000000000000000-00f067aa0ba902b7-01", TraceContextError::ZeroTraceId),
        (b"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01", TraceContextError::ZeroParentId),
    ] {
        assert_eq!(Traceparent::parse(bad), Err(err));
    }
    assert_eq!((Tracestate::parse(b"vendor1=val1, tenant@vendor2=val_2 , empty_ok , a=1"), Tracestate::parse(b"BadKey=val")), (Err(TraceContextError::InvalidValue), Err(TraceContextError::InvalidKey)));
    assert_eq!(Tracestate::parse(b"k=v\r\n"), Err(TraceContextError::InvalidValue));
    let valid = Tracestate::parse(b"congo=t61rcWkgMzE, rojo@tenant1=1234567890abcdef, vend_3=a b c").unwrap();
    assert_eq!((valid.get(b"congo"), valid.get(b"rojo@tenant1"), valid.get(b"vend_3")), (Some(b"t61rcWkgMzE".as_slice()), Some(b"1234567890abcdef".as_slice()), Some(b"a b c".as_slice())));
}

#[test]
fn scan_clean_quoted_and_relaxed_response_validation_boundaries() {
    let cfg = SecureConfig::default().with_allow_relaxed_header_values(true);
    let prefix = b"HTTP/1.1 200 OK\r\nx-relaxed: ";
    for len in [1usize, 7, 8, 15, 16, 17, 31, 32, 33, 64, 128] {
        let mut raw = [b'v'; 200];
        raw[..prefix.len()].copy_from_slice(prefix);
        let (v_start, v_end) = (prefix.len(), prefix.len() + len);
        raw[v_end..v_end + 4].copy_from_slice(b"\r\n\r\n");
        let hdr = [Header { name: Span { off: 17, len: 9 }, value: Span { off: v_start as u32, len: len as u32 } }];
        assert!(validate_response_headers(&raw[..v_end + 4], &hdr, &cfg, 1, Some(200)).is_ok());
        for pos in [0, len / 2, len - 1] {
            raw[v_start + pos] = 0x01;
            assert!(validate_response_headers(&raw[..v_end + 4], &hdr, &cfg, 1, Some(200)).is_ok());
            for bad in [0x00u8, 0x0a, 0x0d] {
                raw[v_start + pos] = bad;
                assert_eq!(validate_response_headers(&raw[..v_end + 4], &hdr, &cfg, 1, Some(200)), Err(SecureError::MalformedHeaderValue));
            }
            raw[v_start + pos] = b'v';
        }
    }
}

#[test]
fn percent_encode_and_query_helpers_coalescing_boundaries() {
    for &inp in &[b"".as_slice(), b"clean_ascii_1234567890", b"a b c d e f g h i j k l m n o p q r s t u v w x y z 0 1 2 3 4 5 6 7 8 9", b"hello world/foo?bar=1&baz=a+b%20c~d-e_f.g", "héllo wörld ✓ 2026".as_bytes()]
    {
        let mut a = [0u8; 512];
        let mut sa = SliceSink::new(&mut a);
        let encoded_a = match percent_encode(inp, EncodeSet::Unreserved, &mut sa).unwrap() {
            Decoded::Borrowed(s) => s,
            Decoded::Written(n) => &sa.as_slice()[..n],
        };
        assert_eq!(encoded_a, enc_with(512, |s| encode_query_component(inp, s)).as_slice());
    }
    assert_eq!(enc_with(256, |s| encode_query_pairs(&[(b"page", b"1"), (b"q", b"hello world/100%"), (b"sort", b"desc")], s)), b"page=1&q=hello%20world%2F100%25&sort=desc");
    assert_eq!(
        enc_with(256, |s| {
            QueryEncoder::new(s).pair(b"page", b"1")?.pair(b"q", b"hello world/100%")?.flag(b"raw")?;
            Ok::<_, UriBuildError>(())
        }),
        b"page=1&q=hello%20world%2F100%25&raw"
    );
    assert_eq!(enc_with(256, |s| encode_ext_value(b"UTF-8", Some(b"en"), "report 2026 ✓.pdf".as_bytes(), s)), b"UTF-8'en'report%202026%20%E2%9C%93.pdf");
}

#[test]
fn huffman_long_decode_4way_boundaries() {
    let plain: [u8; 300] = core::array::from_fn(|i| b'a' + (i % 26) as u8);
    let (mut enc, mut dec) = ([0u8; 512], [0u8; 512]);
    for len in [1usize, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 255, 256, 300] {
        let enc_len = huffman_encode_into_slice(&plain[..len], &mut enc).unwrap();
        let dec_len = huffman_decode_into_slice(&enc[..enc_len], &mut dec).unwrap();
        assert_eq!(&dec[..dec_len], &plain[..len]);
    }
}

#[test]
fn digest_trusted_iter_and_flattened_encoders() {
    let cd = ContentDigest::parse(b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:, sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:").unwrap();
    assert_eq!(
        (cd.get(b"sha-256"), cd.get(b"sha-512"), cd.get(b"missing")),
        (Some(b"X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=".as_slice()), Some(b"WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==".as_slice()), None)
    );
    assert_eq!(
        enc_with(256, |s| encode_digests(&[DigestEntry { algorithm: b"sha-256", value: b"X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=" }, DigestEntry { algorithm: b"blake2b-256", value: b"AAAA" }], s)),
        b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:, blake2b-256=:AAAA:"
    );

    let wd = WantContentDigest::parse(b"sha-512=10, sha-256=5, custom-alg=0").unwrap();
    assert_eq!((wd.get(b"sha-512"), wd.get(b"sha-256"), wd.get(b"custom-alg"), wd.get(b"missing")), (Some(10), Some(5), Some(0), None));
    assert_eq!(enc_with(128, |s| encode_want_digests(&[DigestPreference { algorithm: b"sha-512", weight: 10 }, DigestPreference { algorithm: b"sha-256", weight: 5 }], s)), b"sha-512=10, sha-256=5");
    assert_enc_err(64, DigestError::InvalidPreference, |s| encode_want_digests(&[DigestPreference { algorithm: b"sha-256", weight: 11 }], s));
}

#[test]
fn ext_value_decode_pure_ascii_and_utf8_percent_coalescing() {
    let cd_ascii = parse_content_disposition(b"attachment; filename*=UTF-8''quarterly_report_2026_final_v2.pdf").unwrap();
    assert_eq!(enc_with(128, |s| cd_ascii.filename_ext.unwrap().decode(s)), b"quarterly_report_2026_final_v2.pdf");
    let cd_utf8 = parse_content_disposition(b"attachment; filename*=UTF-8'en'report%202026%20%E2%9C%93%20%C3%A9t%C3%A9%20final.pdf").unwrap();
    assert_eq!(enc_with(128, |s| cd_utf8.filename_ext.unwrap().decode(s)), "report 2026 ✓ été final.pdf".as_bytes());
    let cd_bad = parse_content_disposition(b"attachment; filename*=UTF-8''ok%FFbad").unwrap();
    assert_enc_err(64, DispositionError::InvalidUtf8, |s| cd_bad.filename_ext.unwrap().decode(s));
}

#[test]
fn csp_vectorized_parse_get_b64_precedence_and_builder() {
    let csp = ContentSecurityPolicy::parse(
        b"default-src 'none'; script-src 'self' 'nonce-YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4' 'strict-dynamic'; img-src 'self' data: https://cdn.example.com; frame-ancestors 'none'; upgrade-insecure-requests",
    )
    .unwrap();
    let policy = csp.first_policy();
    assert_eq!(
        (
            policy.get(CspDirective::FrameAncestors).map(|d| d.value),
            policy.get(CspDirective::UpgradeInsecureRequests).map(|d| d.value),
            policy.get_name(b"FRAME-ANCESTORS").map(|d| d.value),
            policy.get_name(b"missing-dir")
        ),
        (Some(b"'none'".as_slice()), Some(b"".as_slice()), Some(b"'none'".as_slice()), None)
    );
    assert_eq!(
        enc_with(256, |s| {
            CspBuilder::new(s)
                .directive(CspDirective::DefaultSrc, &[CspSource::Keyword(CspKeyword::None)])?
                .directive(CspDirective::ScriptSrc, &[CspSource::Keyword(CspKeyword::Self_), CspSource::Nonce(b"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4")])?
                .flag(CspDirective::UpgradeInsecureRequests)?;
            Ok::<_, CspError>(())
        }),
        b"default-src 'none'; script-src 'self' 'nonce-YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4'; upgrade-insecure-requests"
    );

    let mut bad_buf = [0u8; 64];
    let mut bad_sink = SliceSink::new(&mut bad_buf);
    let mut b2 = CspBuilder::new(&mut bad_sink);
    assert_eq!(b2.directive(CspDirective::ScriptSrc, &[CspSource::Nonce(b"bad!\r\n")]).err(), Some(CspError::InvalidControlByte));
    assert_eq!(b2.directive(CspDirective::ScriptSrc, &[CspSource::Nonce(b"not valid b64!")]).err(), Some(CspError::InvalidSource));
}

#[cfg(feature = "alloc")]
#[test]
fn request_head_with_uri_builder_inline_and_heap_targets() {
    use marbhttp_header_secure::RequestHead;
    let cfg = SecureConfig::default();
    let inline_req = RequestHead::with_uri_builder(b"GET", &UriBuilder::new().path(b"/v2/orders/12345").query(b"limit=50"), &cfg).unwrap();
    let heap_req = RequestHead::with_uri_builder(b"GET", &UriBuilder::new().scheme(b"https").host(b"api.example.com").port(8443).path(b"/v2/orders/12345/items").query(b"limit=50&cursor=abc_123"), &cfg).unwrap();
    assert_eq!((inline_req.target(), heap_req.target()), (b"/v2/orders/12345?limit=50".as_slice(), b"https://api.example.com:8443/v2/orders/12345/items?limit=50&cursor=abc_123".as_slice()));
}

#[test]
fn hot_path_validation_underscore_17_32_connection_and_ge32_values() {
    use marbhttp_header_secure::{
        altsvc::{encode_entries, AltSvc, AltSvcEntry},
        redirect::{classify_redirect, format_host_for_uri, parse_uri_origin, RedirectError, RedirectRelation},
        server_timing::{encode_server_timing, parse_server_timing, ServerTimingMetric},
        validate_preparsed_request_headers, validate_request_headers_strict, Header, SecureError, Span,
    };

    // 1. Single-token custom Connection header stays valid; framing header in Connection rejected
    let raw_custom_conn = b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: x-custom-hop\r\n\r\n";
    let hs_custom = [Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 11 } }, Header { name: Span { off: 35, len: 10 }, value: Span { off: 47, len: 12 } }];
    let cfg = SecureConfig::default();
    let m1 = validate_request_headers_strict(raw_custom_conn, &hs_custom, &cfg, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).unwrap();
    let m2 = validate_preparsed_request_headers(raw_custom_conn, &hs_custom, &cfg, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).unwrap();
    assert_eq!(m1, m2);
    assert!(!m1.connection.has_close() && !m1.connection.has_keep_alive() && !m1.connection.has_upgrade());

    let raw_bad_conn = b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: Content-Length\r\n\r\n";
    let hs_bad = [Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 11 } }, Header { name: Span { off: 35, len: 10 }, value: Span { off: 47, len: 14 } }];
    assert_eq!(validate_request_headers_strict(raw_bad_conn, &hs_bad, &cfg, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })), Err(SecureError::ConnectionListsFramingHeader));
    assert_eq!(validate_preparsed_request_headers(raw_bad_conn, &hs_bad, &cfg, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })), Err(SecureError::ConnectionListsFramingHeader));

    // 2. 17..=32B header name with underscore on trusted path with strict_no_underscores
    let raw_us = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Custom-Long_Header: ok\r\n\r\n";
    let hs_us = [Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 11 } }, Header { name: Span { off: 35, len: 20 }, value: Span { off: 57, len: 2 } }];
    let strict_us = SecureConfig::default().with_strict_no_underscores(true);
    assert_eq!(validate_preparsed_request_headers(raw_us, &hs_us, &strict_us, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })), Err(SecureError::UnderscoreInHeaderName));

    // 3. >= 32B and > 64B header value validation (exercises is_all_ascii_range_32_64 and _gt64)
    let mut raw_long = [0u8; 256];
    let prefix = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Long: ";
    raw_long[..prefix.len()].copy_from_slice(prefix);
    for len in [32usize, 48, 64, 65, 128] {
        let voff = prefix.len();
        raw_long[voff..voff + len].fill(b'a');
        raw_long[voff + len..voff + len + 4].copy_from_slice(b"\r\n\r\n");
        let total = voff + len + 4;
        let hs = [Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 11 } }, Header { name: Span { off: 35, len: 6 }, value: Span { off: voff as u32, len: len as u32 } }];
        assert!(validate_request_headers_strict(&raw_long[..total], &hs, &cfg, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).is_ok());

        // Inject CTL byte at last position -> must fail
        raw_long[voff + len - 1] = 0x07;
        assert_eq!(validate_request_headers_strict(&raw_long[..total], &hs, &cfg, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })), Err(SecureError::MalformedHeaderValue));
    }

    // 4. Alt-Svc merged :port" encoding, Server-Timing SWAR scan, Redirect single-pass scan
    let awire = enc_with(128, |s| encode_entries(&[AltSvcEntry::new(b"h3", Some(b"cdn.example.com"), 443).with_max_age(3600).with_persist(true), AltSvcEntry::new(b"h2", None, 8443)], s));
    assert_eq!(awire.as_slice(), b"h3=\"cdn.example.com:443\"; ma=3600; persist=1, h2=\":8443\"");
    assert_eq!(AltSvc::parse(&awire).unwrap().iter().count(), 2);

    let stwire = enc_with(128, |s| encode_server_timing(&[ServerTimingMetric::new(b"database-query-primary").with_dur(b"12.34").with_desc(b"hit")], s));
    let parsed_m = parse_server_timing(&stwire).next().unwrap().unwrap();
    assert_eq!((parsed_m.name, parsed_m.dur, parsed_m.desc), (b"database-query-primary".as_slice(), Some(b"12.34".as_slice()), Some(b"hit".as_slice())));

    assert_eq!(parse_uri_origin(b"https://user:pass@example.com/a"), Err(RedirectError::InvalidUri));
    assert_eq!(parse_uri_origin(b"https://example.com/a\r\nb"), Err(RedirectError::InvalidUri));
    assert_eq!(classify_redirect(b"https://example.com:443/a", b"https://example.com/b").unwrap(), RedirectRelation::SameOrigin);
    assert_eq!(classify_redirect(b"https://example.com/a", b"http://example.com/b").unwrap(), RedirectRelation::SchemeDowngrade);
    assert_eq!(enc_with(64, |s| format_host_for_uri(b"https://example.com:8443/path", s)), b"example.com:8443");
}

#[test]
fn static_lookup_tables_are_64b_cache_line_aligned() {
    use marbhttp_header_secure::{_swar, HEX_LUT_STATIC, TE_TOKEN_CHARS_STATIC};

    let check = |ptr: *const (), name: &str| {
        assert_eq!(ptr.addr() % 64, 0, "{name} must be 64-byte aligned");
    };
    check(core::ptr::from_ref(&HEX_LUT_STATIC).cast(), "HEX_LUT_STATIC");
    check(core::ptr::from_ref(&TE_TOKEN_CHARS_STATIC).cast(), "TE_TOKEN_CHARS_STATIC");
    check(core::ptr::from_ref(&_swar::CHAR_FLAGS).cast(), "_swar::CHAR_FLAGS");
    check(core::ptr::from_ref(&_swar::DEC_PAIRS_STATIC).cast(), "_swar::DEC_PAIRS_STATIC");
    check(core::ptr::from_ref(&_swar::HEX_LOWER_STATIC).cast(), "_swar::HEX_LOWER_STATIC");
    check(core::ptr::from_ref(&_swar::HEX_UPPER_STATIC).cast(), "_swar::HEX_UPPER_STATIC");
    check(core::ptr::from_ref(&_swar::SHA256_K).cast(), "_swar::SHA256_K");
    check(core::ptr::from_ref(&_swar::SHA512_K).cast(), "_swar::SHA512_K");
}

#[test]
fn value_control_free_avx2_chunk_boundaries() {
    use marbhttp_header_secure::value_control_free;

    for &len in &[0usize, 1, 3, 4, 7, 8, 15, 16, 31, 32, 33, 63, 64, 65, 95, 96, 127, 128, 129, 255, 256, 512, 1024, 2048, 4096] {
        let mut buf = vec![b'a'; len];
        assert!(value_control_free(&buf), "clean len={len}");
        if len > 0 {
            for &pos in &[0, len / 2, len - 1, 31.min(len - 1), 32.min(len - 1), 63.min(len - 1), 64.min(len - 1)] {
                for &bad in &[0x00u8, 0x01, 0x0a, 0x0d, 0x1f, 0x7f] {
                    buf[pos] = bad;
                    assert!(!value_control_free(&buf), "expected false for len={len} pos={pos} bad={bad:#x}");
                }
                buf[pos] = b'\t';
                assert!(value_control_free(&buf), "HTAB allowed at len={len} pos={pos}");
                buf[pos] = 0x80;
                assert!(value_control_free(&buf), "obs-text allowed at len={len} pos={pos}");
                buf[pos] = b'a';
            }
        }
    }
}

#[test]
fn value_control_free_and_relaxed_accumulated_simd_boundaries() {
    use marbhttp_header_secure::{validate_response_headers, value_control_free, Header, Span};

    let lengths = [0usize, 1, 3, 4, 7, 8, 15, 16, 31, 32, 33, 63, 64, 65, 95, 96, 97, 127, 128, 129, 217, 231, 256, 300];
    let mut buf = [b'a'; 300];

    for &len in &lengths {
        let slice = &mut buf[..len];
        slice.fill(b'x');
        assert!(value_control_free(slice), "clean len={len}");

        // Tab is permitted in strict control-free values (via slow-path fallback)
        if len > 0 {
            for pos in [0, len / 2, len - 1] {
                slice[pos] = b'\t';
                assert!(value_control_free(slice), "tab allowed len={len} pos={pos}");
                slice[pos] = b'x';
            }
        }

        // Forbidden control bytes at every critical boundary position
        for bad in [0x00u8, 0x01, 0x08, 0x0a, 0x0d, 0x1f, 0x7f] {
            for pos in [0, 1, 31, 32, 63, 64, 95, 96, 127, 128, len.saturating_sub(33), len.saturating_sub(32), len.saturating_sub(1)] {
                if pos < len {
                    slice[pos] = bad;
                    assert!(!value_control_free(slice), "bad=0x{bad:02x} len={len} pos={pos}");
                    slice[pos] = b'x';
                }
            }
        }
    }

    // Exercise relaxed response value validation path (`value_relaxed_free_ge32`)
    // across lengths >= 32 (32, 63, 64, 65, 96, 128, 217, 231)
    let cfg_relaxed = SecureConfig::new().with_allow_relaxed_header_values(true);
    let mut resp = [0u8; 320];
    let prefix = b"HTTP/1.1 200 OK\r\nX-Cookie: ";
    for &vlen in &[32usize, 63, 64, 65, 96, 128, 217, 231] {
        let total = prefix.len() + vlen + 4;
        resp[..prefix.len()].copy_from_slice(prefix);
        resp[prefix.len()..prefix.len() + vlen].fill(b'v');
        resp[prefix.len() + vlen..total].copy_from_slice(b"\r\n\r\n");
        let hdrs = [Header { name: Span { off: 17, len: 8 }, value: Span { off: 27, len: vlen as u32 } }];
        // Clean relaxed value with non-NUL/CR/LF control byte 0x01 passes under relaxed response values
        resp[prefix.len() + vlen - 1] = 0x01;
        assert!(validate_response_headers(&resp[..total], &hdrs, &cfg_relaxed, 1, Some(200)).is_ok(), "relaxed 0x01 vlen={vlen}");

        // NUL, CR, LF must be rejected even under relaxed response values at start, middle, and end
        for bad in [0x00u8, b'\r', b'\n'] {
            for pos in [0, 31, 32, 63, 64, vlen / 2, vlen - 1] {
                if pos < vlen {
                    resp[prefix.len() + pos] = bad;
                    assert_eq!(validate_response_headers(&resp[..total], &hdrs, &cfg_relaxed, 1, Some(200)), Err(SecureError::MalformedHeaderValue), "relaxed bad=0x{bad:02x} vlen={vlen} pos={pos}");
                    resp[prefix.len() + pos] = b'v';
                }
            }
        }
    }
}

#[cfg(feature = "alloc")]
#[test]
fn header_map_contiguous_vs_linked_iter_fold_and_custom_hop_tracking() {
    use marbhttp_header_secure::{HeaderMap, KnownHeader, RequestHead};

    let mut map = HeaderMap::new();
    map.insert(KnownHeader::Host, b"example.com").unwrap();
    map.insert(b"x-alpha".as_slice(), b"1").unwrap();
    map.insert(KnownHeader::Accept, b"*/*").unwrap();
    map.insert(b"x-beta".as_slice(), b"2").unwrap();

    let check_iter_fold_parity = |m: &HeaderMap| {
        let next_iter: Vec<_> = m.iter().collect();
        let fold_iter = m.iter().fold(Vec::new(), |mut acc, x| {
            acc.push(x);
            acc
        });
        assert_eq!(next_iter, fold_iter);

        let next_flags: Vec<_> = m.iter_with_flags().collect();
        let fold_flags = m.iter_with_flags().fold(Vec::new(), |mut acc, x| {
            acc.push(x);
            acc
        });
        assert_eq!(next_flags, fold_flags);

        let next_idx: Vec<_> = m.iter_with_indexing_modes().collect();
        let fold_idx = m.iter_with_indexing_modes().fold(Vec::new(), |mut acc, x| {
            acc.push(x);
            acc
        });
        assert_eq!(next_idx, fold_idx);

        let next_out: Vec<_> = m._iter_outbound().collect();
        let fold_out = m._iter_outbound().fold(Vec::new(), |mut acc, x| {
            acc.push(x);
            acc
        });
        assert_eq!(next_out, fold_out);

        let next_vals: Vec<_> = m.values().collect();
        let fold_vals = m.values().fold(Vec::new(), |mut acc, x| {
            acc.push(x);
            acc
        });
        assert_eq!(next_vals, fold_vals);
    };

    // Contiguous fast path (no removals yet).
    check_iter_fold_parity(&map);

    // Linked slow path (after middle removal + subsequent append).
    assert!(map.remove(b"x-alpha".as_slice()));
    map.insert(b"x-gamma".as_slice(), b"3").unwrap();
    check_iter_fold_parity(&map);

    // Custom hop-by-hop tracking via insert, entry().or_insert(), sanitize_hop_by_hop, and H2/H3 lowering.
    let mut hop = HeaderMap::new();
    hop.insert(KnownHeader::Host, b"example.com").unwrap();
    hop.entry(b"Keep-Alive".as_slice()).or_insert(b"timeout=5").unwrap();
    hop.insert(b"Proxy-Connection".as_slice(), b"keep-alive").unwrap();
    hop.insert(b"X-Custom-Header".as_slice(), b"ok").unwrap();

    let mut req = RequestHead::new(b"GET", b"/test").unwrap();
    *req.headers_mut() = hop.clone();
    let mut lowered = Vec::new();
    req.visit_h2_h3_headers(b"https", Some(b"example.com"), |n, v, _| -> Result<(), ()> {
        lowered.push((n.to_vec(), v.to_vec()));
        Ok(())
    })
    .unwrap();
    assert!(!lowered.iter().any(|(n, _)| n == b"keep-alive" || n == b"proxy-connection"));
    assert!(lowered.iter().any(|(n, v)| n == b"x-custom-header" && v == b"ok"));

    hop.sanitize_hop_by_hop(true);
    assert!(hop.get(b"keep-alive".as_slice()).is_none());
    assert!(hop.get(b"proxy-connection".as_slice()).is_none());
    assert_eq!(hop.get(b"x-custom-header".as_slice()), Some(b"ok".as_slice()));

    // Retain + shrink_to_fit preserves custom hop-by-hop tracking.
    let mut hop2 = HeaderMap::new();
    hop2.insert(b"keep-alive".as_slice(), b"timeout=10").unwrap();
    hop2.insert(b"x-drop".as_slice(), b"1").unwrap();
    hop2.retain(|n, _| !n.eq_ignore_ascii_case(b"x-drop"));
    hop2.shrink_to_fit();
    hop2.sanitize_hop_by_hop(true);
    assert!(hop2.get(b"keep-alive".as_slice()).is_none());
}

#[cfg(feature = "alloc")]
#[test]
fn cors_single_token_vary_and_extensions_clear_reuse() {
    use marbhttp_header_secure::{
        cors::{AccessControlAllowOrigin, CorsDecision, CorsMethod, CorsMethodMask},
        Extensions, HeaderMap, KnownHeader,
    };

    let mut allow_methods = CorsMethodMask::EMPTY;
    allow_methods.insert(CorsMethod::Get);
    allow_methods.insert(CorsMethod::Post);

    let decision = CorsDecision {
        allow_origin: AccessControlAllowOrigin::Any,
        allow_credentials: false,
        allow_methods,
        allow_headers: &[],
        allow_any_header: false,
        expose_headers: &[],
        max_age: Some(600),
        vary_origin: true,
        vary_request_method: true,
        vary_request_headers: false,
        allow_private_network: false,
        vary_request_private_network: false,
    };

    // Single-token Vary fast paths: existing Origin, existing non-CORS token, existing *, and OWS-padded *.
    for (initial, expected_vary) in
        [(b"Origin".as_slice(), b"Origin, Access-Control-Request-Method".as_slice()), (b"Accept-Encoding", b"Accept-Encoding, Origin, Access-Control-Request-Method"), (b"*", b"*"), (b" * ", b"*")]
    {
        let mut h = HeaderMap::new();
        h.insert(KnownHeader::Vary, initial).unwrap();
        decision.apply_to_headers(&mut h).unwrap();
        assert_eq!(h.get(KnownHeader::Vary), Some(expected_vary));
        assert_eq!(h.get(KnownHeader::AccessControlAllowMethods), Some(b"GET, POST".as_slice()));
        assert_eq!(h.get(KnownHeader::AccessControlMaxAge), Some(b"600".as_slice()));
    }

    // Single-token Origin-only decision with OWS-padded existing Origin.
    let origin_only = CorsDecision {
        allow_origin: AccessControlAllowOrigin::Any,
        allow_credentials: false,
        allow_methods: CorsMethodMask::EMPTY,
        allow_headers: &[],
        allow_any_header: false,
        expose_headers: &[],
        max_age: None,
        vary_origin: true,
        vary_request_method: false,
        vary_request_headers: false,
        allow_private_network: false,
        vary_request_private_network: false,
    };
    let mut h_ows = HeaderMap::new();
    h_ows.insert(KnownHeader::Vary, b" Origin ").unwrap();
    origin_only.apply_to_headers(&mut h_ows).unwrap();
    assert_eq!(h_ows.get(KnownHeader::Vary), Some(b"Origin".as_slice()));

    // Extensions get_or_insert_with hit, promotion, clear, and reuse.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Tag<const N: usize>(u32);
    let mut ext = Extensions::new();
    assert_eq!(*ext.get_or_insert_with(|| Tag::<1>(1)), Tag::<1>(1));
    *ext.get_or_insert_with(|| Tag::<1>(99)) = Tag::<1>(2);
    assert_eq!(ext.get::<Tag<1>>(), Some(&Tag::<1>(2)));
    ext.clear();
    assert!(ext.is_empty());
    ext.get_or_insert_with(|| Tag::<1>(10));
    ext.get_or_insert_with(|| Tag::<2>(20));
    ext.get_or_insert_with(|| Tag::<3>(30));
    ext.get_or_insert_with(|| Tag::<4>(40));
    ext.get_or_insert_with(|| Tag::<5>(50));
    assert_eq!((ext.len(), ext.get::<Tag<5>>()), (5, Some(&Tag::<5>(50))));
    ext.clear();
    assert!(ext.is_empty());
    assert_eq!(*ext.get_or_insert_with(|| Tag::<2>(77)), Tag::<2>(77));
    assert_eq!(ext.len(), 1);
}

#[cfg(feature = "alloc")]
#[test]
fn cache_policy_no_vary_search_single_pass_and_revalidation() {
    use marbhttp_header_secure::cache::{CachePolicy, CacheRequest, CacheResponse};

    let t0 = 1_700_000_000u64;
    let req_hdrs = [(b"host".as_slice(), b"example.com".as_slice())];
    let req1 = CacheRequest::new(b"GET", b"/items?a=1&b=2", &req_hdrs);
    let req_reordered = CacheRequest::new(b"GET", b"/items?b=2&a=1", &req_hdrs);
    let req_diff_a = CacheRequest::new(b"GET", b"/items?a=9&b=2", &req_hdrs);
    let req_diff_b = CacheRequest::new(b"GET", b"/items?a=1&b=9", &req_hdrs);

    // 1. params=("a"), key-order
    let resp_list_hdrs = [(b"cache-control".as_slice(), b"max-age=60".as_slice()), (b"etag", b"\"v1\""), (b"no-vary-search", b"params=(\"a\"), key-order")];
    let resp_list = CacheResponse::new(200, &resp_list_hdrs);
    let pol = CachePolicy::new(&req1, &resp_list, t0);
    assert_eq!(pol.no_vary_search(), Some(b"params=(\"a\"), key-order".as_slice()));
    assert!(pol.satisfies_without_revalidation(&req_reordered, t0 + 10));
    assert!(pol.satisfies_without_revalidation(&req_diff_a, t0 + 10));
    assert!(!pol.satisfies_without_revalidation(&req_diff_b, t0 + 10));

    // 2. 304 revalidation updating No-Vary-Search to params, except=("a")
    let resp_304_hdrs = [(b"cache-control".as_slice(), b"max-age=120".as_slice()), (b"etag", b"\"v1\""), (b"no-vary-search", b"params, except=(\"a\")")];
    let resp_304 = CacheResponse::new(304, &resp_304_hdrs);
    let reval = pol.revalidated_policy_at(&req1, &resp_304, t0 + 70, t0 + 70);
    assert!(!reval.modified);
    assert_eq!(reval.policy.no_vary_search(), Some(b"params, except=(\"a\")".as_slice()));
    assert!(!reval.policy.satisfies_without_revalidation(&req_diff_a, t0 + 80));
    assert!(reval.policy.satisfies_without_revalidation(&req_diff_b, t0 + 80));
}
