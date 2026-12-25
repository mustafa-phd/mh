//! Wave 16b regression, API, and security guard tests for `marbhttp-header-secure`.

use marbhttp_header_secure::{
    binary_http::verify_http1_request_head,
    content_disposition::{parse_content_disposition, ContentDisposition, DispositionError, DispositionType, ExtValue},
    forwarded::{parse_forwarded, NodeId},
    sfv::{encode_item, BareItem, ParamEntry},
    uri::{normalize_path, parse_target_bytes, Decoded, TargetForm, UriNormalizeError},
    validate_preparsed_request_headers, validate_request_headers_strict, ByteSink, Header, SecureConfig, SecureError, SliceSink, Span,
};
#[cfg(feature = "alloc")]
use marbhttp_header_secure::{
    encode_http1_request_head_map, encode_http1_response_head_map,
    huffman::{huffman_decode, huffman_encode, huffman_encoded_len},
    Entry, HeaderMap, Http1EncodeError, KnownHeader,
};

#[cfg(feature = "alloc")]
#[test]
fn header_map_entry_keys_values_and_into_iter() {
    let mut map = HeaderMap::new();

    // VacantEntry insert and key()
    match map.entry(KnownHeader::Host) {
        Entry::Vacant(v) => {
            assert_eq!(*v.key(), KnownHeader::Host);
            v.insert(b"example.com").unwrap();
        }
        Entry::Occupied(_) => panic!("expected vacant Host"),
    }

    // Entry::or_insert on vacant custom key and occupied key
    let v1 = map.entry("X-Trace-Id").or_insert(b"abc-123").unwrap().to_vec();
    assert_eq!(v1, b"abc-123");
    let v2 = map.entry("x-trace-id").or_insert(b"ignored").unwrap().to_vec();
    assert_eq!(v2, b"abc-123");

    // OccupiedEntry get/append/get_all/insert/key/remove
    match map.entry("X-TRACE-ID") {
        Entry::Occupied(mut o) => {
            assert_eq!(o.key(), b"X-Trace-Id");
            assert_eq!(o.get(), b"abc-123");
            o.append(b"def-456").unwrap();
            let all: Vec<&[u8]> = o.get_all().collect();
            assert_eq!(all, vec![b"abc-123".as_slice(), b"def-456".as_slice()]);
            assert_eq!(o.append(b"bad\r\nval"), Err(SecureError::MalformedHeaderValue));
            assert_eq!(o.get_all().count(), 2);
        }
        Entry::Vacant(_) => panic!("expected occupied X-Trace-Id"),
    }

    map.append(KnownHeader::SetCookie, b"a=1").unwrap();
    map.append(KnownHeader::SetCookie, b"b=2").unwrap();

    // keys() yields distinct names in first-insertion order
    let keys: Vec<&[u8]> = map.keys().collect();
    assert_eq!(keys, vec![b"host".as_slice(), b"X-Trace-Id".as_slice(), b"set-cookie".as_slice()]);

    // values() yields all values in insertion order and implements ExactSizeIterator
    let vals_iter = map.values();
    assert_eq!(vals_iter.len(), 5);
    let vals: Vec<&[u8]> = vals_iter.collect();
    assert_eq!(vals, vec![b"example.com".as_slice(), b"abc-123", b"def-456", b"a=1", b"b=2"]);

    // IntoIterator for &HeaderMap
    let pairs: Vec<(&[u8], &[u8])> = (&map).into_iter().collect();
    assert_eq!(pairs.len(), 5);
    assert_eq!(pairs[0], (b"host".as_slice(), b"example.com".as_slice()));
    assert_eq!(pairs[2], (b"X-Trace-Id".as_slice(), b"def-456".as_slice()));

    // Replace via OccupiedEntry::insert then remove
    if let Entry::Occupied(mut o) = map.entry("x-trace-id") {
        o.insert(b"only-one").unwrap();
        assert_eq!(o.get_all().collect::<Vec<_>>(), vec![b"only-one".as_slice()]);
        assert!(o.remove());
    } else {
        panic!("expected occupied");
    }
    assert!(!map.contains_key("x-trace-id"));
    assert_eq!(map.len(), 3);
}

#[cfg(feature = "alloc")]
#[test]
fn header_map_underscore_enforcement_on_prevalidated_encode() {
    let mut cfg = SecureConfig::default();
    cfg.strict_no_underscores = true;

    let mut map = HeaderMap::new();
    map.insert(KnownHeader::Host, b"example.com").unwrap();
    map.insert("X_Custom", b"val").unwrap();

    let mut out = Vec::new();
    assert_eq!(encode_http1_request_head_map(b"GET", b"/", &map, &cfg, &mut out), Err(Http1EncodeError::Security(SecureError::UnderscoreInHeaderName)));
    assert!(out.is_empty());

    // Obfuscated framing header must be rejected even when strict_no_underscores is false
    let mut lax = SecureConfig::default();
    lax.strict_no_underscores = false;
    let mut obf_map = HeaderMap::new();
    obf_map.insert(KnownHeader::Host, b"example.com").unwrap();
    obf_map.insert("Content_Length", b"5").unwrap();
    assert_eq!(encode_http1_request_head_map(b"POST", b"/", &obf_map, &lax, &mut out), Err(Http1EncodeError::Security(SecureError::UnderscoreInHeaderName)));
    assert_eq!(encode_http1_response_head_map(200, &obf_map, &lax, &mut out), Err(Http1EncodeError::Security(SecureError::UnderscoreInHeaderName)));

    // After clear(), may_have_underscore resets so clean maps succeed
    map.clear();
    map.insert(KnownHeader::Host, b"example.com").unwrap();
    assert!(encode_http1_request_head_map(b"GET", b"/", &map, &cfg, &mut out).is_ok());
    assert!(out.starts_with(b"GET / HTTP/1.1\r\nhost: example.com\r\n\r\n"));
}

#[cfg(feature = "alloc")]
#[test]
fn header_map_custom_key_stress_all_lengths() {
    let mut map = HeaderMap::with_capacity(4096);
    for i in 0..4096usize {
        let name = match i % 5 {
            0 => format!("X{i}"),
            1 => format!("X-K-{i}"),
            2 => format!("X-Mid-Key-{i:04}"),
            3 => format!("X-Long-Custom-Header-{i:04}"),
            _ => format!("X-Very-Long-Custom-Header-Name-Entry-{i:04}"),
        };
        let val = format!("v-{i}");
        map.insert(name.as_str(), val.as_bytes()).unwrap();
    }
    assert_eq!(map.len(), 4096);
    for i in 0..4096usize {
        let upper = match i % 5 {
            0 => format!("x{i}"),
            1 => format!("x-k-{i}"),
            2 => format!("X-MID-KEY-{i:04}"),
            3 => format!("x-long-custom-header-{i:04}"),
            _ => format!("X-VERY-LONG-CUSTOM-HEADER-NAME-ENTRY-{i:04}"),
        };
        assert_eq!(map.get(upper.as_str()), Some(format!("v-{i}").as_bytes()));
    }
}

#[test]
fn content_disposition_rfc6266_and_rfc8187() {
    let cd = parse_content_disposition(b"attachment; filename=\"a \\\"quoted\\\" \\\\file.txt\"; filename*=UTF-8'en'hello%20%E2%82%AC%F0%9F%9A%80.txt").unwrap();
    assert_eq!(cd.kind, DispositionType::Attachment);
    assert!(cd.filename_quoted);
    assert_eq!(cd.filename, Some(b"a \\\"quoted\\\" \\\\file.txt".as_slice()));

    let mut unesc_buf = [0u8; 64];
    let mut unesc = SliceSink::new(&mut unesc_buf);
    let n = cd.unescape_filename(&mut unesc).unwrap().unwrap();
    assert_eq!(n, unesc.as_slice().len());
    assert_eq!(unesc.as_slice(), b"a \"quoted\" \\file.txt");

    let ext = cd.filename_ext.unwrap();
    assert_eq!(ext.charset, b"UTF-8");
    assert_eq!(ext.language, Some(b"en".as_slice()));
    let mut dec_buf = [0u8; 64];
    let mut decoded = SliceSink::new(&mut dec_buf);
    ext.decode(&mut decoded).unwrap();
    assert_eq!(decoded.as_slice(), "hello €🚀.txt".as_bytes());

    // form-data + unquoted token + custom disposition type
    let fd = parse_content_disposition(b"form-data; name=avatar; filename=pic.png").unwrap();
    assert_eq!(fd.kind, DispositionType::FormData);
    assert_eq!(fd.name, Some(b"avatar".as_slice()));
    assert_eq!(fd.filename, Some(b"pic.png".as_slice()));
    assert!(!fd.filename_quoted);

    let custom = parse_content_disposition(b"signal; custom=1").unwrap();
    assert_eq!(custom.kind, DispositionType::Other(b"signal"));

    // Atomic encode round-trip and overflow rollback
    let mut enc_buf = [0u8; 128];
    let mut enc = SliceSink::new(&mut enc_buf);
    fd.encode(&mut enc).unwrap();
    assert_eq!(enc.as_slice(), b"form-data; name=\"avatar\"; filename=\"pic.png\"");
    let reparsed = ContentDisposition::parse(enc.as_slice()).unwrap();
    assert_eq!(reparsed.name, Some(b"avatar".as_slice()));
    assert_eq!(reparsed.filename, Some(b"pic.png".as_slice()));

    let mut small = [0u8; 10];
    let mut sink = SliceSink::new(&mut small);
    sink.try_extend_from_slice(b"PRE:").unwrap();
    assert_eq!(fd.encode(&mut sink), Err(DispositionError::BufferTooSmall));
    assert_eq!(sink.as_slice(), b"PRE:");

    // Rejections: duplicate params, quoted filename*, invalid UTF-8, CTLs, bad percent
    assert_eq!(parse_content_disposition(b""), Err(DispositionError::Empty));
    assert_eq!(parse_content_disposition(b"attachment; filename=a; filename=b"), Err(DispositionError::DuplicateParameter));
    assert_eq!(parse_content_disposition(b"attachment; filename*=\"UTF-8''a\""), Err(DispositionError::InvalidExtValue));
    assert_eq!(parse_content_disposition(b"attachment; filename*=UTF-8''%GG"), Err(DispositionError::InvalidPercentEncoding));

    let bad_utf8 = parse_content_disposition(b"attachment; filename*=UTF-8''%C0%AF").unwrap();
    let mut sink_arr = [0u8; 64];
    let mut sink_buf = SliceSink::new(&mut sink_arr);
    assert_eq!(bad_utf8.filename_ext.unwrap().decode(&mut sink_buf), Err(DispositionError::InvalidUtf8));
    assert!(sink_buf.as_slice().is_empty());

    assert_eq!(parse_content_disposition(b"attachment; filename*=UTF-8''a%0Db"), Err(DispositionError::ControlChar));
    let raw_ctl_ext = ExtValue { charset: b"UTF-8", language: None, value: b"a%0Db" };
    assert_eq!(raw_ctl_ext.decode(&mut sink_buf), Err(DispositionError::ControlChar));
    assert!(sink_buf.as_slice().is_empty());
}

fn parse_raw_http1_spans(raw: &[u8]) -> (Span, Span, Vec<Header>) {
    let line_end = raw.windows(2).position(|w| w == b"\r\n").unwrap();
    let sp1 = raw[..line_end].iter().position(|&b| b == b' ').unwrap();
    let sp2 = sp1 + 1 + raw[sp1 + 1..line_end].iter().position(|&b| b == b' ').unwrap();
    let method = Span { off: 0, len: sp1 as u32 };
    let path = Span { off: (sp1 + 1) as u32, len: (sp2 - sp1 - 1) as u32 };
    let mut pos = line_end + 2;
    let mut hdrs = Vec::new();
    while pos < raw.len() {
        if &raw[pos..pos + 2] == b"\r\n" {
            break;
        }
        let eol = pos + raw[pos..].windows(2).position(|w| w == b"\r\n").unwrap();
        let colon = pos + raw[pos..eol].iter().position(|&b| b == b':').unwrap();
        let mut vs = colon + 1;
        while vs < eol && raw[vs] == b' ' {
            vs += 1;
        }
        hdrs.push(Header { name: Span { off: pos as u32, len: (colon - pos) as u32 }, value: Span { off: vs as u32, len: (eol - vs) as u32 } });
        pos = eol + 2;
    }
    (method, path, hdrs)
}

#[test]
fn validate_fast_long_names_hosts_queries_and_bulk_ctl_guards() {
    let cfg = SecureConfig::default();

    // 17..=32B header names + IPv6 Host + short query target
    let raw = b"GET /a?b=1 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\nUpgrade-Insecure-Requests: 1\r\nAccess-Control-Request-Headers: content-type\r\n\r\n";
    let (m, p, hs) = parse_raw_http1_spans(raw);
    let meta1 = validate_request_headers_strict(raw, &hs, &cfg, Some(p), 1, Some(m)).unwrap();
    let meta2 = validate_preparsed_request_headers(raw, &hs, &cfg, Some(p), 1, Some(m)).unwrap();
    assert_eq!(meta1, meta2);
    assert_eq!(meta1.host.unwrap().as_slice(raw), b"[2001:db8::1]:8443");

    // 17-byte Transfer-Encoding must NOT be skipped by long-name deferral
    let te_raw = b"POST /upload HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: chunked\r\n\r\n";
    let (m, p, hs) = parse_raw_http1_spans(te_raw);
    let meta_te = validate_request_headers_strict(te_raw, &hs, &cfg, Some(p), 1, Some(m)).unwrap();
    assert!(meta_te.is_chunked);

    // CL + TE conflict must still be rejected
    let cl_te_raw = b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n";
    let (m, p, hs) = parse_raw_http1_spans(cl_te_raw);
    assert_eq!(validate_request_headers_strict(cl_te_raw, &hs, &cfg, Some(p), 1, Some(m)), Err(SecureError::ContentLengthAndTransferEncoding));

    // Untrusted bulk scan must reject bare CR/LF/NUL/CTL inside values
    for bad_byte in [0x00u8, 0x07, b'\r', b'\n', 0x7F] {
        let mut bad = b"GET /ok HTTP/1.1\r\nHost: example.com\r\nX-Test: abcdXefgh\r\n\r\n".to_vec();
        let x_pos = bad.windows(9).position(|w| w == b"abcdXefgh").unwrap() + 4;
        bad[x_pos] = bad_byte;
        let hs = [Header { name: Span { off: 18, len: 4 }, value: Span { off: 24, len: 11 } }, Header { name: Span { off: 37, len: 6 }, value: Span { off: 45, len: 9 } }];
        let res = validate_request_headers_strict(&bad, &hs, &cfg, Some(Span { off: 4, len: 3 }), 1, Some(Span { off: 0, len: 3 }));
        assert!(res.is_err(), "expected rejection for control byte 0x{bad_byte:02x}");
    }
}

#[cfg(feature = "alloc")]
#[test]
fn huffman_bf64_round_trip_all_bytes_and_sizes() {
    let all_bytes: Vec<u8> = (0u8..=255).collect();
    let mut enc = Vec::new();
    huffman_encode(&all_bytes, &mut enc);
    assert_eq!(enc.len(), huffman_encoded_len(&all_bytes));
    let mut dec = Vec::new();
    huffman_decode(&enc, &mut dec, 1024).unwrap();
    assert_eq!(dec, all_bytes);

    for len in [0usize, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 127, 255, 512] {
        let input: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
        enc.clear();
        dec.clear();
        huffman_encode(&input, &mut enc);
        assert_eq!(enc.len(), huffman_encoded_len(&input));
        huffman_decode(&enc, &mut dec, len + 16).unwrap();
        assert_eq!(dec, input);
    }
}

#[test]
fn uri_long_query_and_deep_normalize_paths() {
    let long_target = b"/api/v2/organizations/acme-corp/projects/42/deployments?env=production&limit=100&cursor=abc123";
    let t = parse_target_bytes(long_target).unwrap();
    assert_eq!(t.form(), TargetForm::Origin);
    assert_eq!(t.path_slice(long_target), Some(b"/api/v2/organizations/acme-corp/projects/42/deployments".as_slice()));
    assert_eq!(t.query_slice(long_target), Some(b"env=production&limit=100&cursor=abc123".as_slice()));

    // >511B clean path returns Borrowed zero-copy
    let mut clean_long = Vec::from(b"/seg".as_slice());
    while clean_long.len() < 600 {
        clean_long.extend_from_slice(b"/abcdefgh");
    }
    let mut scratch_buf = [0u8; 2048];
    let mut scratch = SliceSink::new(&mut scratch_buf);
    assert_eq!(normalize_path(&clean_long, &mut scratch).unwrap(), Decoded::Borrowed(&clean_long));
    assert!(scratch.as_slice().is_empty());

    // 20, 64, 255 segments + /./x/.. (peak 256) succeed; 257 fails with PathTooDeep
    for depth in [20usize, 64, 255] {
        let mut p = Vec::new();
        for i in 0..depth {
            p.extend_from_slice(format!("/s{i}").as_bytes());
        }
        p.extend_from_slice(b"/./x/..");
        let mut s = SliceSink::new(&mut scratch_buf);
        let res = normalize_path(&p, &mut s).unwrap();
        assert!(matches!(res, Decoded::Written(_)));
        assert!(s.as_slice().starts_with(b"/s0/s1/"));
    }

    let mut too_deep = Vec::new();
    for i in 0..257 {
        too_deep.extend_from_slice(format!("/d{i}").as_bytes());
    }
    let mut s = SliceSink::new(&mut scratch_buf);
    assert_eq!(normalize_path(&too_deep, &mut s), Err(UriNormalizeError::PathTooDeep));
}

#[test]
fn forwarded_and_verify_http1_and_sfv_many_params() {
    let elems: Vec<_> = parse_forwarded(b"for=192.0.2.60;proto=https;by=\"_gazonk\";ext=\"quoted\\\"val\";host=example.com").collect::<Result<_, _>>().unwrap();
    assert_eq!(elems.len(), 1);
    assert_eq!(elems[0].for_node.unwrap().id, NodeId::Ipv4(b"192.0.2.60"));

    let req = b"GET /items?a=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: marbhttp/1.0\r\nAccept: */*\r\n\r\n";
    let outcome = verify_http1_request_head(req, &SecureConfig::default()).unwrap();
    assert_eq!(outcome.consumed, req.len());
    assert_eq!(outcome.header_count, 3);

    // SFV >32 params deduplication (last wins)
    let mut owned_keys: Vec<String> = (0..40).map(|i| format!("k{i:02}")).collect();
    owned_keys.push("k05".to_string());
    let params: Vec<ParamEntry<'_>> = owned_keys.iter().enumerate().map(|(i, k)| (k.as_bytes(), BareItem::Integer(i as i64))).collect();
    let mut out_buf = [0u8; 512];
    let mut out = SliceSink::new(&mut out_buf);
    encode_item(BareItem::Token(b"tok"), &params, &mut out).unwrap();
    let s = core::str::from_utf8(out.as_slice()).unwrap();
    assert!(s.contains(";k05=40"), "expected last-wins dedup for k05, got: {s}");
    assert!(!s.contains(";k05=5;"));
}

#[test]
fn insight_ad60d4d4_robustness_guards() {
    use marbhttp_header_secure::{
        cookie::{parse_set_cookie, parse_set_cookie_strict, CookieError, SetCookie},
        forwarded::{parse_x_forwarded_host, ForwardedError},
        FramingState,
    };

    // 1. parse_x_forwarded_host must anchor Authority span offsets to `input`, not trimmed subslice
    for &(raw, exp_host, exp_port) in
        &[(b" example.com".as_slice(), b"example.com".as_slice(), None), (b" \t edge.example.com:8443 \t", b"edge.example.com", Some(8443)), (b"\t[2001:db8::1]:443 ", b"[2001:db8::1]", Some(443))]
    {
        let auth = parse_x_forwarded_host(raw).unwrap();
        assert_eq!(auth.host_slice(raw), exp_host, "raw={raw:?}");
        assert_eq!(auth.port(), exp_port, "raw={raw:?}");
    }
    assert_eq!(parse_x_forwarded_host(b"   "), Err(ForwardedError::Empty));
    assert_eq!(parse_x_forwarded_host(b" example.com: "), Err(ForwardedError::InvalidHost));

    // 2. _scan_fused_fast must return None when init.len() > 64 instead of shift-overflowing 1u64 << idx
    let mut raw = Vec::from(b"GET / HTTP/1.1\r\nHost: example.com\r\n".as_slice());
    let mut hdrs = vec![Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 11 } }];
    for i in 0..64 {
        let ns = raw.len() as u32;
        if i == 63 {
            raw.extend_from_slice(b"Connection: custom\r\n");
            hdrs.push(Header { name: Span { off: ns, len: 10 }, value: Span { off: ns + 12, len: 6 } });
        } else {
            let line = format!("X-H-{i:02}: ok\r\n");
            raw.extend_from_slice(line.as_bytes());
            hdrs.push(Header { name: Span { off: ns, len: 6 }, value: Span { off: ns + 8, len: 2 } });
        }
    }
    raw.extend_from_slice(b"\r\n");
    assert_eq!(hdrs.len(), 65);
    let cfg = SecureConfig::default();
    assert_eq!(FramingState::_scan_fused_fast::<false>(&raw, &hdrs, 1, 0, &cfg), None);
    assert_eq!(FramingState::_scan_fused_fast::<true>(&raw, &hdrs, 1, 200, &cfg), None);
    // 64 headers still succeeds
    assert!(FramingState::_scan_fused_fast::<false>(&raw, &hdrs[..64], 1, 0, &cfg).is_some());

    // 3. SetCookie::parse remains syntactic-only while parse_strict / parse_set_cookie_strict enforce validate_security()
    assert!(parse_set_cookie_strict(b"__Host-sid=abc; Path=/; Secure; HttpOnly").is_ok());
    assert!(SetCookie::parse_strict(b"__Secure-tok=1; Secure; SameSite=None").is_ok());
    assert!(parse_set_cookie(b"__Host-sid=abc; Path=/").is_ok());
    assert_eq!(parse_set_cookie_strict(b"__Host-sid=abc; Path=/"), Err(CookieError::InsecurePrefix));
    assert_eq!(SetCookie::parse_strict(b"__Secure-tok=1"), Err(CookieError::InsecurePrefix));
    assert_eq!(parse_set_cookie_strict(b"sid=1; SameSite=None"), Err(CookieError::SameSiteNoneWithoutSecure));
}
