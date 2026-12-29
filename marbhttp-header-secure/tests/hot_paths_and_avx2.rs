use marbhttp_header_secure::{
    binary_http::{validate_trailer_allowlist, BinaryHttpError},
    capsule::{decode_raw_capsule, encode_raw_capsule_parts, CapsuleCodecError},
    content_disposition::{ContentDisposition, DispositionType},
    cookie::domain_matches,
    encode_http1_request_head, encode_http1_response_head,
    huffman::{huffman_decode_into, huffman_decode_into_slice, huffman_encode_into_slice, HuffmanError},
    link::{parse_link, LinkValue},
    uri::{encode_query_component, encode_query_pairs, resolve_reference_slice, QueryEncoder, UriBuildError, UriResolveError},
    websocket::SecWebSocketExtensions,
    Http1EncodeError, SecureConfig, SecureError, SliceSink,
};

#[test]
fn avx2_header_value_boundaries_all_positions() {
    let cfg = SecureConfig::default();
    let mut out = [0u8; 512];
    for len in [31usize, 32, 33, 47, 48, 63, 64, 65, 95, 96, 127, 128, 129, 256] {
        let valid = [b'a'; 256];
        let mut sink = SliceSink::new(&mut out);
        assert!(encode_http1_response_head(200, &[(b"x-test", &valid[..len])], &cfg, &mut sink).is_ok(), "valid len={len}");

        let positions = [0, 1, 15, 16, 31, len.saturating_sub(32), len.saturating_sub(16), len - 1];
        for &pos in &positions {
            if pos >= len {
                continue;
            }
            for &bad in &[0x00u8, 0x0a, 0x0d, 0x1f, 0x7f] {
                let mut buf = [b'x'; 256];
                buf[pos] = bad;
                let mut s = SliceSink::new(&mut out);
                assert_eq!(
                    encode_http1_response_head(200, &[(b"x-test", &buf[..len])], &cfg, &mut s),
                    Err(Http1EncodeError::Security(SecureError::MalformedHeaderValue)),
                    "expected MalformedHeaderValue for bad=0x{bad:02x} at pos={pos}, len={len}"
                );
            }
            if pos > 0 && pos + 1 < len {
                let mut buf = [b'x'; 256];
                buf[pos] = b'\t';
                let mut s = SliceSink::new(&mut out);
                assert!(encode_http1_response_head(200, &[(b"x-test", &buf[..len])], &cfg, &mut s).is_ok(), "HTAB at pos={pos}, len={len}");
            }
        }
    }
}

#[test]
fn huffman_short_and_long_sink_decode_boundaries() {
    let inputs: &[&[u8]] = &[b"", b"a", b"www.example.com", b"application/json; charset=utf-8", b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-._~", &[b'e'; 200]];
    for &plain in inputs {
        let mut enc = [0u8; 512];
        let elen = huffman_encode_into_slice(plain, &mut enc).unwrap();
        let mut slice_out = [0u8; 512];
        let n = huffman_decode_into_slice(&enc[..elen], &mut slice_out).unwrap();
        assert_eq!(&slice_out[..n], plain);

        let mut sink_buf = [0u8; 512];
        let mut sink = SliceSink::new(&mut sink_buf);
        let m = huffman_decode_into(&enc[..elen], &mut sink, 512).unwrap();
        assert_eq!(m, plain.len());
        assert_eq!(sink.as_slice(), plain);

        if !plain.is_empty() {
            let mut small = [0u8; 512];
            let mut small_sink = SliceSink::new(&mut small);
            assert_eq!(huffman_decode_into(&enc[..elen], &mut small_sink, plain.len() - 1), Err(HuffmanError::OutputTooLarge));
        }
    }
}

#[test]
fn trailer_allowlist_empty_small_and_large() {
    let empty: [&[u8]; 0] = [];
    let small: &[&[u8]] = &[b"ETag", b"Server-Timing", b"x-checksum"];
    assert!(validate_trailer_allowlist(empty, small).is_ok());
    assert!(validate_trailer_allowlist([b"etag".as_slice(), b"SERVER-TIMING".as_slice()], small).is_ok());
    assert_eq!(validate_trailer_allowlist([b"x-other".as_slice()], small), Err(BinaryHttpError::ForbiddenHeader));

    let large: &[&[u8]] = &[b"h0", b"h1", b"h2", b"h3", b"h4", b"h5", b"h6", b"h7", b"h8", b"h9", b"h10"];
    assert!(validate_trailer_allowlist(empty, large).is_ok());
    assert!(validate_trailer_allowlist([b"H0".as_slice(), b"h10".as_slice()], large).is_ok());
    assert_eq!(validate_trailer_allowlist([b"h11".as_slice()], large), Err(BinaryHttpError::ForbiddenHeader));
}

#[test]
fn uri_relative_ref_simd_and_query_encoding() {
    let base = b"https://example.com/a/b/c";
    let mut buf = [0u8; 256];
    let r1 = resolve_reference_slice(base, b"/very/long/segment/path/without/dots?alpha=1&beta=2#frag", &mut buf).unwrap();
    assert_eq!(r1, b"https://example.com/very/long/segment/path/without/dots?alpha=1&beta=2");

    let r2 = resolve_reference_slice(base, b"/very/long/segment/../normalized/path?dot=a.b/../c", &mut buf).unwrap();
    assert_eq!(r2, b"https://example.com/very/long/normalized/path?dot=a.b/../c");

    assert_eq!(resolve_reference_slice(base, b"/aaaaaaaaaaaaaaaa\0b", &mut buf), Err(UriResolveError::EmbeddedNul));

    let mut qbuf = [0u8; 128];
    let mut sink = SliceSink::new(&mut qbuf);
    assert_eq!(encode_query_component(b"simple_key-1.2~", &mut sink).unwrap(), 15);
    assert_eq!(sink.as_slice(), b"simple_key-1.2~");

    let mut pbuf = [0u8; 128];
    let mut psink = SliceSink::new(&mut pbuf);
    encode_query_pairs(&[(b"page", b"42"), (b"long_unreserved_key_1234", b"hello world!")], &mut psink).unwrap();
    assert_eq!(psink.as_slice(), b"page=42&long_unreserved_key_1234=hello%20world%21");

    let mut ebuf = [0u8; 8];
    let mut esink = SliceSink::new(&mut ebuf);
    {
        let mut qe = QueryEncoder::new(&mut esink);
        qe.pair(b"a", b"1").unwrap();
        assert_eq!(qe.pair(b"overflow_key", b"val").err(), Some(UriBuildError::BufferTooSmall));
        assert_eq!(qe.pair(b"bad\r\n", b"x").err(), Some(UriBuildError::InvalidControlByte));
    }
    assert_eq!(esink.as_slice(), b"a=1");
}

#[test]
fn cookie_domain_matching_fast_paths() {
    assert!(domain_matches(b"Example.COM", b"example.com"));
    assert!(domain_matches(b"sub.example.com", b"example.com"));
    assert!(!domain_matches(b"notexample.com", b"example.com"));
    assert!(!domain_matches(b"127.0.0.1", b"0.0.1"));
    assert!(domain_matches(b"127.0.0.1", b"127.0.0.1"));
    assert!(!domain_matches(b"[::1]", b"1]"));
}

#[test]
fn capsule_link_cd_http1_and_websocket_fast_paths() {
    // Capsule 1-byte varint fast path + multi-byte path
    let mut cbuf = [0u8; 128];
    let mut csink = SliceSink::new(&mut cbuf);
    encode_raw_capsule_parts(0x00, b"", b"ping", &mut csink).unwrap();
    let (ty, payload, used) = decode_raw_capsule(csink.as_slice(), 64).unwrap();
    assert_eq!((ty, payload, used), (0x00, b"ping".as_slice(), 6));
    assert_eq!(decode_raw_capsule(csink.as_slice(), 3), Err(CapsuleCodecError::TooLarge));

    // Link params iteration & encode
    let link = parse_link(b"<https://example.com/p/2>; rel=\"next\", </a.css>; rel=preload; title=\"a, b; c\"").unwrap();
    let mut it = link.iter();
    let l0 = it.next().unwrap();
    let l1 = it.next().unwrap();
    assert_eq!(l0.rel(), Some(b"next".as_slice()));
    assert_eq!(l1.title(), Some(b"a, b; c".as_slice()));
    let mut lbuf = [0u8; 128];
    let mut lsink = SliceSink::new(&mut lbuf);
    l1.encode(&mut lsink).unwrap();
    assert_eq!(LinkValue::parse(lsink.as_slice()).unwrap().title(), Some(b"a, b; c".as_slice()));

    // Content-Disposition RFC 8187 encoding
    let mut cdbuf = [0u8; 128];
    let mut cdsink = SliceSink::new(&mut cdbuf);
    let cd = ContentDisposition::attachment().with_filename(b"report.txt");
    cd.encode_with_filename_utf8(Some(b"en"), "report 2026 (final).txt", &mut cdsink).unwrap();
    assert_eq!(cdsink.as_slice(), b"attachment; filename=\"report.txt\"; filename*=UTF-8'en'report%202026%20%28final%29.txt");
    assert_eq!(cd.kind, DispositionType::Attachment);

    // HTTP/1 slice head encoders
    let cfg = SecureConfig::default();
    let mut h1buf = [0u8; 256];
    let mut h1sink = SliceSink::new(&mut h1buf);
    encode_http1_request_head(b"GET", b"/items", &[(b"host".as_slice(), b"example.com".as_slice()), (b"accept".as_slice(), b"*/*".as_slice())], &cfg, &mut h1sink).unwrap();
    assert_eq!(h1sink.as_slice(), b"GET /items HTTP/1.1\r\nhost: example.com\r\naccept: */*\r\n\r\n");
    let mut rbuf = [0u8; 256];
    let mut rsink = SliceSink::new(&mut rbuf);
    encode_http1_response_head(200, &[(b"content-length".as_slice(), b"0".as_slice())], &cfg, &mut rsink).unwrap();
    assert_eq!(rsink.as_slice(), b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");

    // WebSocket extensions iteration & encode
    let ws = SecWebSocketExtensions::parse(b"permessage-deflate; client_max_window_bits; server_no_context_takeover, x-custom; opt=\"a, b; c\"").unwrap();
    let mut wsbuf = [0u8; 256];
    let mut wssink = SliceSink::new(&mut wsbuf);
    ws.encode(&mut wssink).unwrap();
    assert_eq!(wssink.as_slice(), b"permessage-deflate; client_max_window_bits; server_no_context_takeover, x-custom; opt=\"a, b; c\"");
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

    // SlabPriorityScheduler::pop_or_rotate_next
    let mut sched = SlabPriorityScheduler::<u32>::new();
    let p_inc = ExtensiblePriority { urgency: 1, incremental: true };
    let p_seq = ExtensiblePriority { urgency: 1, incremental: false };
    let p_low = ExtensiblePriority { urgency: 5, incremental: false };
    sched.push(10, p_inc);
    sched.push(20, p_seq);
    sched.push(30, p_low);

    // Block 10, select 20 (non-incremental, stays active at head of bucket)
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
    assert!(seen_10);
    assert_eq!(first, Some((20, p_seq)));
    assert_eq!(sched.blocked_len(), 1);
    assert!(sched.remove(20));
    assert!(sched.mark_unblocked(10));

    // Select 10 with requeue_if_incremental = true -> rotates to back of urgency 1
    let second = sched.pop_or_rotate_next(true, |k, pr| {
        assert_eq!((k, pr), (10, p_inc));
        StreamSelectAction::Select
    });
    assert_eq!(second, Some((10, p_inc)));
    assert_eq!(sched.active_len(), 2);

    // Select 10 with requeue_if_incremental = false -> removes directly from slab
    let third = sched.pop_or_rotate_next(false, |k, _| {
        assert_eq!(k, 10);
        StreamSelectAction::Select
    });
    assert_eq!(third, Some((10, p_inc)));
    assert!(!sched.contains(10));

    // Select remaining 30
    assert_eq!(sched.pop_or_rotate_next(true, |_, _| StreamSelectAction::Select), Some((30, p_low)));
    assert!(sched.remove(30));
    assert!(sched.is_empty());

    // Extensions::contains across Small and Map tiers
    #[derive(Clone)]
    struct T1;
    #[derive(Clone)]
    struct T2;
    #[derive(Clone)]
    struct T3;
    #[derive(Clone)]
    struct T4;
    #[derive(Clone)]
    struct T5;
    #[derive(Clone)]
    struct T6;
    #[derive(Clone)]
    struct T7;
    #[derive(Clone)]
    struct T8;
    #[derive(Clone)]
    struct T9;
    let mut ext = Extensions::new();
    ext.insert(T1);
    assert!(ext.contains::<T1>());
    assert!(!ext.contains::<T9>());
    ext.insert(T2);
    ext.insert(T3);
    ext.insert(T4);
    ext.insert(T5);
    ext.insert(T6);
    ext.insert(T7);
    ext.insert(T8);
    ext.insert(T9); // spills to Map
    assert!(ext.contains::<T1>());
    assert!(ext.contains::<T9>());
    assert!(!ext.contains::<u64>());

    // RawCapsuleReader 2-byte fast path + QueryBuilder
    let mut reader = RawCapsuleReader::new(64);
    let mut got = Vec::new();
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
    assert_eq!(got, vec![(0, b"ping".to_vec()), (1, b"ok".to_vec())]);

    let mut qb = QueryBuilder::new();
    qb.pair(b"alpha_12345678", b"beta_12345678").unwrap();
    assert_eq!(qb.as_str(), "alpha_12345678=beta_12345678");
}
