#[cfg(feature = "alloc")]
use marbhttp_header_secure::{
    binary_http::FieldBlock,
    encode_http1_request_head, encode_http1_request_head_map, encode_http1_response_head, encode_http1_response_head_map,
    huffman::{huffman_decode, HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_HAS_OWS, HUFF_FLAG_HAS_UNDERSCORE, HUFF_FLAG_LOWER_TCHAR},
    HeaderMap, Http1EncodeError, KnownHeader,
};
use marbhttp_header_secure::{
    host_valid,
    huffman::{huffman_decode_into_slice_checked, huffman_encode_into_slice, HuffmanError, HUFF_FLAG_CLEAN_VALUE},
    uri::{parse_target_bytes, HostKind, TargetForm},
    validate_request_headers_strict, Header, SecureConfig, SecureError, Span,
};

#[test]
fn host_valid_15_16_17_31_32_boundaries() {
    assert!(host_valid(b"a.b.c.d.e.f.com")); // 15B
    assert!(host_valid(b"ab.b.c.d.e.f.com")); // 16B
    assert!(!host_valid(b"abcdefg..ijklmno")); // 16B double-dot at 7..8
    assert!(!host_valid(b"abcdef..hijklmno")); // 16B double-dot at 6..7
    assert!(host_valid(b"abc.def.ghi.jkl.m")); // 17B
    assert!(host_valid(b"sub.domain.example.com.org.net1")); // 31B
    assert!(host_valid(b"sub.domain.example.com.org.net12")); // 32B
    for len in 17usize..=32 {
        let mut h = vec![b'a'; len];
        assert!(host_valid(&h), "all-alpha len={len}");
        for pos in 1..len - 2 {
            h.fill(b'a');
            h[pos] = b'.';
            h[pos + 1] = b'.';
            assert!(!host_valid(&h), "double-dot len={len} pos={pos}");
        }
        h.fill(b'a');
        h[len - 2] = b'.';
        h[len - 1] = b'9';
        assert!(!host_valid(&h), "digit-leading last label len={len}");
    }
}

#[test]
fn short_1_3_byte_header_names_and_vary_origin_validation() {
    let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nTe: trailers\r\nAge: 10\r\nVia: 1.1 p\r\nX: 1\r\nVary: Accept-Encoding\r\nOrigin: https://example.com\r\n\r\n";
    let hdrs = [
        Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 11 } },
        Header { name: Span { off: 35, len: 2 }, value: Span { off: 39, len: 8 } },
        Header { name: Span { off: 49, len: 3 }, value: Span { off: 54, len: 2 } },
        Header { name: Span { off: 58, len: 3 }, value: Span { off: 63, len: 5 } },
        Header { name: Span { off: 70, len: 1 }, value: Span { off: 73, len: 1 } },
        Header { name: Span { off: 76, len: 4 }, value: Span { off: 82, len: 15 } },
        Header { name: Span { off: 99, len: 6 }, value: Span { off: 107, len: 19 } },
    ];
    let cfg = SecureConfig::new();
    let meta = validate_request_headers_strict(raw, &hdrs, &cfg, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).expect("valid short/vary/origin headers");
    assert_eq!(meta.host.unwrap().as_slice(raw), b"example.com");

    let bad = b"GET / HTTP/1.1\r\nHost: example.com\r\nX_1: 1\r\n\r\n";
    let bad_hdrs = [Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 11 } }, Header { name: Span { off: 35, len: 3 }, value: Span { off: 40, len: 1 } }];
    assert_eq!(validate_request_headers_strict(bad, &bad_hdrs, &cfg, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })), Err(SecureError::UnderscoreInHeaderName));
}

#[test]
fn abs_uri_ipv4_port_and_long_path_single_pass() {
    type UriCase<'a> = (&'a [u8], HostKind, Option<u16>, &'a [u8], Option<&'a [u8]>);
    let cases: &[UriCase<'_>] = &[
        (b"http://127.0.0.1:8080/api/v1", HostKind::Ipv4, Some(8080), b"/api/v1", None),
        (b"https://10.0.0.1/x", HostKind::Ipv4, None, b"/x", None),
        (b"http://192.168.1.1:443/very/long/path/exceeding/thirty-two/bytes/easily?a=1&b=2", HostKind::Ipv4, Some(443), b"/very/long/path/exceeding/thirty-two/bytes/easily", Some(b"a=1&b=2")),
        (b"http://127.0.0.1.example.com/ok", HostKind::RegName, None, b"/ok", None),
        (b"http://example.com:8080/very/long/path/with/%20percent/encoding/over/32/bytes?q=1", HostKind::RegName, Some(8080), b"/very/long/path/with/%20percent/encoding/over/32/bytes", Some(b"q=1")),
    ];
    for &(raw, kind, port, path, query) in cases {
        let t = parse_target_bytes(raw).expect("valid abs URI");
        assert_eq!(t.form(), TargetForm::Absolute);
        let auth = t.authority().unwrap();
        assert_eq!((auth.kind(), auth.port()), (kind, port));
        assert_eq!(t.path_slice(raw), Some(path));
        assert_eq!(t.query_slice(raw), query);
    }
    for bad in [b"http://01.02.03.04/bad".as_slice(), b"http://127.0.0.1./bad", b"http://256.0.0.1/bad", b"http://127.0.0.1:99999/bad"] {
        assert_eq!(parse_target_bytes(bad), Err(SecureError::MalformedRequestTarget), "must reject {:?}", core::str::from_utf8(bad));
    }
}

#[test]
fn huffman_late_slow_symbol_resume_slice() {
    for prefix_len in [0usize, 1, 7, 16, 64, 180] {
        let mut plain = vec![b'a'; prefix_len];
        plain.extend_from_slice(b"~{tail}\\end");
        let mut enc = vec![0u8; plain.len() * 4 + 16];
        let elen = huffman_encode_into_slice(&plain, &mut enc).unwrap();
        let mut out = vec![0u8; plain.len()];
        let (n, fl) = huffman_decode_into_slice_checked(&enc[..elen], &mut out).unwrap();
        assert_eq!((n, &out[..n]), (plain.len(), plain.as_slice()));
        assert_eq!(fl & HUFF_FLAG_CLEAN_VALUE, 0);
        let mut tiny = vec![0u8; plain.len() - 1];
        assert_eq!(huffman_decode_into_slice_checked(&enc[..elen], &mut tiny), Err(HuffmanError::OutputTooLarge));
    }
}

#[cfg(feature = "alloc")]
#[test]
fn huffman_heap_spill_provenance_and_late_slow_resume() {
    let mut fb = FieldBlock::new();
    let long_val = vec![b'v'; 600];
    let mut enc = vec![0u8; 1024];
    let elen = huffman_encode_into_slice(&long_val, &mut enc).unwrap();
    let mut wire = Vec::new();
    wire.push(0x80 | 0x7f);
    let mut rem = elen - 0x7f;
    while rem >= 128 {
        wire.push(((rem & 0x7f) as u8) | 0x80);
        rem >>= 7;
    }
    wire.push(rem as u8);
    wire.extend_from_slice(&enc[..elen]);

    let (sp, consumed, fl) = fb.decode_string_with_flags::<7, 0x80>(&wire, 2048).unwrap();
    assert_eq!(consumed, wire.len());
    assert_eq!(sp.as_slice(fb.buffer()), long_val.as_slice());
    assert_ne!(fl & HUFF_FLAG_CLEAN_VALUE, 0, "spilled value must retain CLEAN_VALUE");
    assert_ne!(fl & HUFF_FLAG_CLEAN_NAME, 0, "spilled lowercase tchar must retain CLEAN_NAME");
    assert_ne!(fl & HUFF_FLAG_CLEAN_PCHAR, 0, "spilled pchar must retain CLEAN_PCHAR");
    assert_ne!(fl & HUFF_FLAG_LOWER_TCHAR, 0, "spilled lowercase tchar must retain LOWER_TCHAR");
    assert_eq!(fl & (HUFF_FLAG_HAS_OWS | HUFF_FLAG_HAS_UNDERSCORE), 0);

    // Late >=13-bit symbol after >600B fast prefix in chunked Vec decode
    let mut late = vec![b'x'; 620];
    late.extend_from_slice(b"~end");
    let mut enc2 = vec![0u8; 2048];
    let elen2 = huffman_encode_into_slice(&late, &mut enc2).unwrap();
    let mut out = Vec::new();
    huffman_decode(&enc2[..elen2], &mut out, 1024).unwrap();
    assert_eq!(out, late);
}

#[cfg(feature = "alloc")]
#[test]
fn header_map_contiguous_and_non_contiguous_encode_parity() {
    let cfg = SecureConfig::new();
    let mut map = HeaderMap::new();
    map.insert(b"Host", b"api.example.com").unwrap();
    map.insert(b"Te", b"trailers").unwrap();
    map.insert(b"Vary", b"Accept-Encoding").unwrap();
    map.insert(b"Origin", b"https://example.com").unwrap();
    map.insert(b"Content-Length", b"42").unwrap();
    map.insert(b"X-Custom-1", b"val").unwrap();

    let (mut out_map, mut out_slice) = (Vec::new(), Vec::new());
    encode_http1_request_head_map(b"POST", b"/v1/items", &map, &cfg, &mut out_map).unwrap();
    let pairs: Vec<(&[u8], &[u8])> = map.iter().collect();
    encode_http1_request_head(b"POST", b"/v1/items", &pairs, &cfg, &mut out_slice).unwrap();
    assert_eq!(out_map, out_slice);

    // Mutate to break contiguity and re-verify parity
    map.remove(KnownHeader::Vary);
    map.insert(b"X-Added", b"after-remove").unwrap();
    out_map.clear();
    out_slice.clear();
    encode_http1_request_head_map(b"POST", b"/v1/items", &map, &cfg, &mut out_map).unwrap();
    let pairs2: Vec<(&[u8], &[u8])> = map.iter().collect();
    encode_http1_request_head(b"POST", b"/v1/items", &pairs2, &cfg, &mut out_slice).unwrap();
    assert_eq!(out_map, out_slice);

    // Security rejection parity on map fast path (CL + TE)
    map.append(b"Transfer-Encoding", b"chunked").unwrap();
    out_map.clear();
    assert_eq!(encode_http1_request_head_map(b"POST", b"/v1/items", &map, &cfg, &mut out_map), Err(Http1EncodeError::Security(SecureError::ContentLengthAndTransferEncoding)));
    assert!(out_map.is_empty());

    // Response 204 with Content-Length rejected
    let mut rmap = HeaderMap::new();
    rmap.insert(b"Content-Length", b"5").unwrap();
    let mut rout = Vec::new();
    assert_eq!(encode_http1_response_head_map(204, &rmap, &cfg, &mut rout), Err(Http1EncodeError::Security(SecureError::UnexpectedBody)));
    rmap.remove(KnownHeader::ContentLength);
    rmap.insert(b"Vary", b"Accept").unwrap();
    let mut rout_slice = Vec::new();
    encode_http1_response_head_map(204, &rmap, &cfg, &mut rout).unwrap();
    let rpairs: Vec<(&[u8], &[u8])> = rmap.iter().collect();
    encode_http1_response_head(204, &rpairs, &cfg, &mut rout_slice).unwrap();
    assert_eq!(rout, rout_slice);
}
