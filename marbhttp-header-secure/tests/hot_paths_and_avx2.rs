#[path = "common/enc.rs"]
mod enc;

use enc::enc_with;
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
    let (cfg, mut out, valid) = (SecureConfig::default(), [0u8; 512], [b'a'; 256]);
    for len in [31usize, 32, 33, 47, 48, 63, 64, 65, 95, 96, 127, 128, 129, 256] {
        assert!(encode_http1_response_head(200, &[(b"x-test", &valid[..len])], &cfg, &mut SliceSink::new(&mut out)).is_ok(), "valid len={len}");
        for &pos in &[0, 1, 15, 16, 31, len.saturating_sub(32), len.saturating_sub(16), len - 1] {
            if pos >= len {
                continue;
            }
            for &bad in &[0x00u8, 0x0a, 0x0d, 0x1f, 0x7f] {
                let mut buf = [b'x'; 256];
                buf[pos] = bad;
                assert_eq!(
                    encode_http1_response_head(200, &[(b"x-test", &buf[..len])], &cfg, &mut SliceSink::new(&mut out)),
                    Err(Http1EncodeError::Security(SecureError::MalformedHeaderValue)),
                    "bad=0x{bad:02x} pos={pos} len={len}"
                );
            }
            if pos > 0 && pos + 1 < len {
                let mut buf = [b'x'; 256];
                buf[pos] = b'\t';
                assert!(encode_http1_response_head(200, &[(b"x-test", &buf[..len])], &cfg, &mut SliceSink::new(&mut out)).is_ok(), "HTAB pos={pos} len={len}");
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
            assert_eq!(huffman_decode_into(&enc[..elen], &mut SliceSink::new(&mut [0u8; 512]), plain.len() - 1), Err(HuffmanError::OutputTooLarge));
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
        (b"/very/long/segment/path/without/dots?alpha=1&beta=2#frag".as_slice(), Ok(b"https://example.com/very/long/segment/path/without/dots?alpha=1&beta=2".as_slice())),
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
