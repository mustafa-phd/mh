//! Consolidated HPACK, Huffman, dynamic-table, and header validation regression tests.

mod common;

use common::{enc_headers, hdr_f};
use marbhttp_h2::{
    encode_int, encode_settings, huffman_encode_into, validate_h2_request, validate_h2_trailers, ByteSink, DynamicTable, H2Config, H2Connection, H2Error, H2Event, HeaderBlockScratch, HpackDecoder, HpackEncoder,
    IndexingMode, RequestHead, RequestMethod, ResponseHead, Setting, SettingId, SliceSink, StreamPriority,
};
use marbhttp_header_secure::{HeaderMap, SecureConfig, SecureError, SinkOverflow};

fn decode_req(block: &[u8]) -> HeaderBlockScratch {
    let (mut dec, mut sc) = (HpackDecoder::default(), HeaderBlockScratch::new());
    dec.decode_into(block, &mut sc, 65_536).unwrap();
    sc
}

fn enc_dec_sc(table_size: usize) -> (HpackEncoder, HpackDecoder, HeaderBlockScratch) {
    (HpackEncoder::new(table_size), HpackDecoder::new(table_size), HeaderBlockScratch::new())
}

fn rt_decode(enc: &mut HpackEncoder, dec: &mut HpackDecoder, sc: &mut HeaderBlockScratch, hdrs: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut wire = Vec::new();
    enc.encode_into(hdrs, &mut wire);
    dec.decode_into(&wire, sc, 65_536).unwrap();
    wire
}

fn get4<'a>(auth: &'a [u8], path: &'a [u8]) -> [(&'a [u8], &'a [u8]); 4] {
    [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", auth), (b":path", path)]
}

fn get5<'a>(auth: &'a [u8], path: &'a [u8], k: &'a [u8], v: &'a [u8]) -> [(&'a [u8], &'a [u8]); 5] {
    [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", auth), (b":path", path), (k, v)]
}

fn assert_scratch_eq(sc: &HeaderBlockScratch, expected: &[(&[u8], &[u8])]) {
    assert_eq!(sc.len(), expected.len());
    for (i, &(k, v)) in expected.iter().enumerate() {
        assert_eq!(sc.get(i), Some((k, v)));
    }
}

fn build_huffman_authority_block(authority: &[u8], indexed: bool) -> Vec<u8> {
    let (mut block, mut huff) = (vec![0x82, 0x87, 0x84, if indexed { 0x41 } else { 0x01 }], Vec::new());
    huffman_encode_into(authority, &mut huff).unwrap();
    encode_int(huff.len(), 7, 0x80, &mut block);
    block.extend_from_slice(&huff);
    block
}

const STD_POST_HDRS: &[(&[u8], &[u8])] =
    &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items?a=1"), (b"content-type", b"application/json"), (b"content-length", b"128"), (b"x-trace-id", b"abc123")];

#[test]
fn hpack_encode_never_indexed_flushes_pending_dynamic_table_size_updates() {
    let (mut enc, mut dec, mut scratch) = enc_dec_sc(4096);
    rt_decode(&mut enc, &mut dec, &mut scratch, &[(b"x-custom-name", b"alpha-value"), (b"x-another", b"beta-value")]);

    enc.set_max_table_size(256);
    dec.set_protocol_max_table_size(256);
    let mut blk1 = Vec::new();
    enc.encode_never_indexed(b"authorization", b"Bearer secret-1", &mut blk1);
    dec.decode_into(&blk1, &mut scratch, 65_536).unwrap();
    assert_eq!((scratch.len(), scratch.get(0), scratch.is_never_indexed(0), dec.dynamic_table().max_size()), (1, Some((b"authorization".as_slice(), b"Bearer secret-1".as_slice())), true, 256));

    enc.set_max_table_size(128);
    dec.set_protocol_max_table_size(128);
    let mut blk2 = Vec::new();
    enc.encode_never_indexed(b"cookie", b"sid=abc", &mut blk2);
    enc.encode_into(&[(b":method", b"GET"), (b":path", b"/v1")], &mut blk2);
    dec.decode_into(&blk2, &mut scratch, 65_536).unwrap();
    assert_eq!(
        (scratch.len(), scratch.get(0), scratch.is_never_indexed(0), scratch.get(1), dec.dynamic_table().max_size()),
        (3, Some((b"cookie".as_slice(), b"sid=abc".as_slice())), true, Some((b":method".as_slice(), b"GET".as_slice())), 128)
    );

    enc.set_max_table_size(0);
    dec.set_protocol_max_table_size(0);
    let mut blk3 = Vec::new();
    enc.encode_into(&[(b":method", b"POST")], &mut blk3);
    enc.encode_never_indexed(b"authorization", b"Bearer secret-2", &mut blk3);
    dec.decode_into(&blk3, &mut scratch, 65_536).unwrap();
    assert_eq!((scratch.len(), scratch.get(1), scratch.is_never_indexed(1), dec.dynamic_table().max_size()), (2, Some((b"authorization".as_slice(), b"Bearer secret-2".as_slice())), true, 0));
}

#[test]
fn fast_req_cache_fast_path_and_dynamic_parity() {
    let cfg = SecureConfig::new();
    let head = validate_h2_request(&decode_req(&enc_headers(STD_POST_HDRS, 0)), &cfg).unwrap();
    assert_eq!((head.header_count, head.regular_start, head.content_length), (7, 4, Some(128)));
    let head_p =
        validate_h2_request(&decode_req(&enc_headers(&[(b":path", b"/v1/perm"), (b":authority", b"api.example.com"), (b":scheme", b"https"), (b":method", b"GET"), (b"accept", b"application/json")], 0)), &cfg).unwrap();
    assert_eq!((head_p.header_count, head_p.regular_start, head_p.content_length), (5, 4, None));

    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    rt_decode(&mut enc, &mut dec, &mut sc, STD_POST_HDRS);
    rt_decode(&mut enc, &mut dec, &mut sc, STD_POST_HDRS);
    let head_dyn = validate_h2_request(&sc, &cfg).unwrap();
    assert_eq!((head_dyn.header_count, head_dyn.content_length), (7, Some(128)));

    let mut many = get4(b"a.com", b"/many").to_vec();
    many.resize(20, (b"x-h", b"v"));
    assert_eq!(validate_h2_request(&decode_req(&enc_headers(&many, 0)), &cfg).unwrap().header_count, 20);

    let mut conn = H2Connection::new(H2Config::new().with_require_preface(false));
    let (H2Event::RequestHeaders { head, .. }, _) = conn.feed_frame(&hdr_f(1, true, true, &enc_headers(&[(b":method", b"HEAD"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/")], 0))).unwrap() else {
        panic!("expected RequestHeaders")
    };
    assert_eq!(head.request_method(conn.header_scratch()), RequestMethod::Head);
}

#[test]
fn fast_req_cache_rejects_malformed_and_limit_violations() {
    let cfg = SecureConfig::new();
    let bad_auth = get4(b"bad_host:99999", b"/ok");
    let (mut enc_b, mut dec_b, mut sc) = enc_dec_sc(4096);
    for _ in 0..2 {
        rt_decode(&mut enc_b, &mut dec_b, &mut sc, &bad_auth);
        assert_eq!(validate_h2_request(&sc, &cfg), Err(H2Error::HeaderSecurity(SecureError::MalformedHost)));
    }
    type HdrList<'a> = &'a [(&'a [u8], &'a [u8])];
    let invalid_cases: &[(HdrList<'_>, H2Error)] = &[
        (&[(b":method", b"GET"), (b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/")], H2Error::InvalidPseudoHeader),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b"x-a", b"1"), (b":path", b"/")], H2Error::InvalidPseudoHeader),
        (&get4(b"a.com", b"//evil"), H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)),
        (&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"content-length", b"1"), (b"content-length", b"1")], H2Error::HeaderSecurity(SecureError::DuplicateContentLength)),
        (&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"content-length", b"abc")], H2Error::HeaderSecurity(SecureError::MalformedContentLength)),
        (&get5(b"a.com", b"/", b"host", b"b.com"), H2Error::HeaderSecurity(SecureError::HostAuthorityMismatch)),
    ];
    for &(case, exp) in invalid_cases {
        assert_eq!(validate_h2_request(&decode_req(&enc_headers(case, 0)), &cfg), Err(exp));
    }
    let sc_std = decode_req(&enc_headers(STD_POST_HDRS, 0));
    for (tight, exp) in [
        (SecureConfig::new().with_max_headers(5), H2Error::HeaderSecurity(SecureError::TooLarge)),
        (SecureConfig::new().with_max_name(8), H2Error::HeaderSecurity(SecureError::TooLarge)),
        (SecureConfig::new().with_max_target(4), H2Error::HeaderSecurity(SecureError::TargetTooLarge)),
        (SecureConfig::new().with_max_content_length(64), H2Error::HeaderSecurity(SecureError::ContentLengthTooLarge)),
    ] {
        assert_eq!(validate_h2_request(&sc_std, &tight), Err(exp));
    }
}

#[test]
fn single_pass_trailer_validation_enforces_all_rfc_and_config_rules() {
    let (cfg, ok_tr) = (SecureConfig::new(), decode_req(&enc_headers(&[(b"grpc-status", b"0"), (b"x-checksum", b"sha256=deadbeef")], 0)));
    assert!(validate_h2_trailers(&ok_tr, &cfg).is_ok());
    for name in [&b"content-length"[..], b"transfer-encoding", b"host", b"authorization", b"cookie", b"set-cookie", b"connection", b"te", b"cache-control", b"content-type", b"range", b"location", b"www-authenticate"] {
        assert_eq!(validate_h2_trailers(&decode_req(&enc_headers(&[(name, b"val")], 0)), &cfg), Err(H2Error::ForbiddenHeader));
    }
    assert_eq!(validate_h2_trailers(&decode_req(&enc_headers(&[(b":status", b"200")], 0)), &cfg), Err(H2Error::InvalidPseudoHeader));
    let mut sc_bad = HeaderBlockScratch::new();
    sc_bad.push_raw(b"X-Upper", b"1").unwrap();
    assert_eq!(validate_h2_trailers(&sc_bad, &cfg), Err(H2Error::InvalidHeaderName));
    sc_bad.clear();
    sc_bad.push_raw(b"x_under", b"1").unwrap();
    assert!(matches!(validate_h2_trailers(&sc_bad, &cfg), Err(H2Error::HeaderSecurity(_))) && validate_h2_trailers(&sc_bad, &SecureConfig::new().with_strict_no_underscores(false)).is_ok());
    sc_bad.clear();
    sc_bad.push_raw(b"x-ok", b"bad\r\nval").unwrap();
    assert_eq!(validate_h2_trailers(&sc_bad, &cfg), Err(H2Error::InvalidHeaderValue));
    for tight in [SecureConfig::new().with_max_headers(1), SecureConfig::new().with_max_name(4), SecureConfig::new().with_max_value(4)] {
        assert_eq!(validate_h2_trailers(&ok_tr, &tight), Err(H2Error::HeaderSecurity(SecureError::TooLarge)));
    }
}

#[test]
fn hpack_encoder_auto_upgrades_sensitive_headers_directly_to_never_indexed() {
    for &(name, val) in &[
        (b"authorization".as_slice(), b"Bearer secret-token".as_slice()),
        (b"proxy-authorization", b"Basic dXNlcjpwYXNz"),
        (b"cookie", b"sid=1234567890"),
        (b"set-cookie", b"sid=1234567890; HttpOnly"),
        (b"x-api-key", b"sk_live_0123456789"),
        (b"Authorization", b"Bearer mixed-case"),
        (b"X-API-Key", b"sk_mixed"),
    ] {
        for mode in [IndexingMode::Indexed, IndexingMode::WithoutIndexing, IndexingMode::NeverIndexed] {
            let ((mut enc, mut dec, mut sc), mut buf) = (enc_dec_sc(4096), Vec::new());
            enc.encode_header_with_mode(name, val, mode, &mut buf);
            dec.decode_into(&buf, &mut sc, 65_536).unwrap();
            assert_eq!((buf[0] & 0xF0, enc.dynamic_table().is_empty(), sc.get(0), sc.is_never_indexed(0)), (0x10, true, Some((name, val)), true));
        }
    }
    let ((mut enc, mut dec, mut sc), mut buf) = (enc_dec_sc(4096), Vec::new());
    enc.encode_headers_with_modes(
        &[
            (b"x-normal-idx", b"v1", IndexingMode::Indexed),
            (b"x-normal-no-idx", b"v2", IndexingMode::WithoutIndexing),
            (b"x-api-key", b"secret", IndexingMode::WithoutIndexing),
            (b"authorization", b"Bearer tok", IndexingMode::Indexed),
        ],
        &mut buf,
    );
    dec.decode_into(&buf, &mut sc, 65_536).unwrap();
    assert_eq!((enc.dynamic_table().len(), sc.is_never_indexed(0), sc.is_never_indexed(1), sc.is_never_indexed(2), sc.is_never_indexed(3)), (1, false, false, true, true));
}

#[test]
fn huffman_authority_underscore_with_injection_is_rejected() {
    let cfg = SecureConfig::new();
    for &(auth, exp) in
        &[(b"evil_host\r\nX-Injected: 1".as_slice(), H2Error::InvalidHeaderValue), (b"evil_host\0.example.com", H2Error::InvalidHeaderValue), (b"user@evil_host", H2Error::HeaderSecurity(SecureError::MalformedHost))]
    {
        for indexed in [false, true] {
            let (block, mut dec, mut sc, mut conn) = (build_huffman_authority_block(auth, indexed), HpackDecoder::default(), HeaderBlockScratch::new(), H2Connection::new(H2Config::new().with_require_preface(false)));
            for _ in 0..2 {
                dec.decode_into(&block, &mut sc, 65_536).unwrap();
                assert_eq!(validate_h2_request(&sc, &cfg), Err(exp));
            }
            for sid in [1u32, 3u32] {
                assert_eq!(conn.feed_frame(&hdr_f(sid, true, true, &block)), Err(exp));
            }
        }
    }
    let (mut enc, mut dec, mut sc) = (HpackEncoder::new(0), HpackDecoder::default(), HeaderBlockScratch::new());
    rt_decode(&mut enc, &mut dec, &mut sc, &get5(b"first.example.com", b"/", b"x-fwd", b"shared.example.com"));
    assert!(validate_h2_request(&sc, &cfg).is_ok());
    dec.decode_into(&build_huffman_authority_block(b"shared.example.com", false), &mut sc, 65_536).unwrap();
    assert!(validate_h2_request(&sc, &cfg).is_ok());
}

#[test]
fn inbound_and_outbound_reject_same_underscore_obfuscated_framing_headers() {
    let (relaxed, strict) = (SecureConfig::new().with_strict_no_underscores(false), SecureConfig::new());
    for &hdr in &[b"content_length".as_slice(), b"transfer_encoding", b"proxy_connection", b"keep_alive", b"content__length", b"transfer__encoding", b"connection_", b"upgrade_"] {
        let req = get5(b"example.com", b"/", hdr, b"1");
        for cfg in [&relaxed, &strict] {
            let sc_in = decode_req(&enc_headers(&req, 0));
            let (mut cli, mut out) = (H2Connection::new_client(H2Config::new().with_require_preface(false).with_header_security(*cfg)), Vec::new());
            assert_eq!(
                (validate_h2_request(&sc_in, cfg).unwrap_err(), cli.send_request(&req, true, &mut out).unwrap_err(), out.is_empty()),
                (H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName), H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName), true)
            );
        }
    }
    let ok_req = get5(b"example.com", b"/", b"x_custom", b"1");
    assert!(validate_h2_request(&decode_req(&enc_headers(&ok_req, 0)), &relaxed).is_ok());
    let (mut cli_ok, mut out_ok) = (H2Connection::new_client(H2Config::new().with_require_preface(false).with_header_security(relaxed)), Vec::new());
    assert!(cli_ok.send_request(&ok_req, true, &mut out_ok).is_ok());
}

#[test]
fn hpack_huffman_cache_hits_collisions_never_indexed_and_fast_host() {
    let (mut dec, mut scratch, cfg, mut enc, mut blk) = (HpackDecoder::default(), HeaderBlockScratch::new(), SecureConfig::new(), HpackEncoder::new(0), Vec::new());
    enc.encode_headers_with_modes(
        &[
            (b":method".as_slice(), b"GET".as_slice(), IndexingMode::Indexed),
            (b":scheme", b"https", IndexingMode::Indexed),
            (b":authority", b"cache.example.com:8443", IndexingMode::WithoutIndexing),
            (b":path", b"/v1/items?page=2", IndexingMode::WithoutIndexing),
            (b"authorization", b"Bearer secret-token-0123456789", IndexingMode::NeverIndexed),
            (b"x-trace-id", b"trace-998877665544332211", IndexingMode::WithoutIndexing),
        ],
        &mut blk,
    );
    for _ in 0..3 {
        dec.decode_into(&blk, &mut scratch, 65_536).unwrap();
        assert!(scratch.is_never_indexed(4) && !scratch.is_never_indexed(5) && validate_h2_request(&scratch, &cfg).unwrap().authority(&scratch) == Some(&b"cache.example.com:8443"[..]));
    }
    for i in 0..160u32 {
        let val = format!("val-{i:04}-abcdef012345");
        rt_decode(&mut enc, &mut dec, &mut scratch, &get5(b"ex.com", b"/", b"x-k", val.as_bytes()));
        assert_eq!(scratch.get(4), Some((&b"x-k"[..], val.as_bytes())));
    }
    let bad_blk = enc_headers(&get4(b"bad host!", b"/"), 0);
    for _ in 0..2 {
        dec.decode_into(&bad_blk, &mut scratch, 65_536).unwrap();
        assert_eq!(validate_h2_request(&scratch, &cfg), Err(H2Error::HeaderSecurity(SecureError::MalformedHost)));
    }
}

#[test]
fn hpack_warm_encoder_static_non_pseudo_exact_and_direct_string_encoding() {
    let (mut enc, mut dec, mut scratch) = enc_dec_sc(4096);
    let warm: &[(&[u8], &[u8])] =
        &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cdn.example.com"), (b":path", b"/assets/app.js"), (b"accept-encoding", b"gzip, deflate"), (b"etag", b""), (b"x-custom", b"warm-value-12345")];
    rt_decode(&mut enc, &mut dec, &mut scratch, warm);
    let b2 = rt_decode(&mut enc, &mut dec, &mut scratch, warm);
    assert_eq!((b2.len(), b2[4], b2[5]), (warm.len(), 0x80 | 16, 0x80 | 34));
    assert_scratch_eq(&scratch, warm);

    let (exp_val, comp_val, long_comp, long_exp): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) =
        ((0..40).map(|i| b'!' + (i % 15)).collect(), b"application/json; charset=utf-8".to_vec(), vec![b'a'; 200], (0..180).map(|i| b'!' + (i % 15)).collect());
    let edge_hdrs: &[(&[u8], &[u8])] = &[(b"x-exp", &exp_val), (b"x-comp", &comp_val), (b"x-long-comp", &long_comp), (b"x-long-exp", &long_exp)];
    rt_decode(&mut enc, &mut dec, &mut scratch, edge_hdrs);
    assert_scratch_eq(&scratch, edge_hdrs);

    let (mut enc_small, mut dec_small, _) = enc_dec_sc(512);
    for round in 0..32u32 {
        let v = format!("round-value-{round:04}-padding-bytes");
        rt_decode(&mut enc_small, &mut dec_small, &mut scratch, &[(b"x-round", v.as_bytes()), (b"x-fixed", b"stays-or-rebuilds")]);
        assert_eq!((scratch.get(0), scratch.get(1)), (Some((&b"x-round"[..], v.as_bytes())), Some((&b"x-fixed"[..], &b"stays-or-rebuilds"[..]))));
    }
}

#[test]
fn compact_huff_cache_and_dyn_decode_eviction_preserve_validation_provenance() {
    let (sec, (mut enc, mut dec, mut sc)) = (SecureConfig::new(), enc_dec_sc(256));
    for i in 0..80u32 {
        let (auth, path, custom) = (format!("svc-{i:03}.example.com:8443"), format!("/api/v1/items/{i}?filter=active&page={}", i % 7), format!("val-{i:03}"));
        rt_decode(&mut enc, &mut dec, &mut sc, &get5(auth.as_bytes(), path.as_bytes(), b"x-item", custom.as_bytes()));
        assert_eq!((validate_h2_request(&sc, &sec).unwrap().header_count, sc.get(2), sc.get(3)), (5, Some((&b":authority"[..], auth.as_bytes())), Some((&b":path"[..], path.as_bytes()))));
    }
    let (mut raw_enc, mut raw_dec, _) = enc_dec_sc(4096);
    raw_enc.set_use_huffman(false);
    let bad = get4(b"bad host:80", b"/ok?x=1");
    for _ in 0..2 {
        rt_decode(&mut raw_enc, &mut raw_dec, &mut sc, &bad);
        assert_eq!(validate_h2_request(&sc, &sec), Err(H2Error::HeaderSecurity(SecureError::MalformedHost)));
    }
}

#[test]
fn hpack_inline_provenance_poisoning_blocked_across_static_and_large_blocks() {
    let (mut dec, mut scratch, cfg) = (HpackDecoder::new(0), HeaderBlockScratch::new(), SecureConfig::new());
    let mut benign_owned: Vec<(Vec<u8>, Vec<u8>)> =
        vec![(b":method".to_vec(), b"GET".to_vec()), (b":scheme".to_vec(), b"https".to_vec()), (b":authority".to_vec(), b"example.com".to_vec()), (b":path".to_vec(), b"/ok".to_vec())];
    for i in 0..16u8 {
        benign_owned.push((format!("x-hdr-{i:02}").into_bytes(), format!("val-{i:02}").into_bytes()));
    }
    let to_wire = |v: &[(Vec<u8>, Vec<u8>)]| {
        let pairs: Vec<(&[u8], &[u8])> = v.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
        enc_headers(&pairs, 0)
    };
    let (benign_wire, static_wire) = (to_wire(&benign_owned), [0x82u8, 0x87, 0x84]);
    dec.decode_into(&benign_wire, &mut scratch, 65_536).unwrap();
    assert!(validate_h2_request(&scratch, &cfg).is_ok());

    for (idx, k, v, exp) in [(17, b"connection".as_slice(), b"keep-alive".as_slice(), H2Error::ForbiddenHeader), (18, b"x-inject", b"foo\r\nX-Evil: 1", H2Error::InvalidHeaderValue)] {
        dec.decode_into(&benign_wire, &mut scratch, 65_536).unwrap();
        dec.decode_into(&static_wire, &mut scratch, 65_536).unwrap();
        assert_eq!(scratch.len(), 3);
        let mut bad = benign_owned.clone();
        bad[idx] = (k.to_vec(), v.to_vec());
        dec.decode_into(&to_wire(&bad), &mut scratch, 65_536).unwrap();
        assert_eq!(validate_h2_request(&scratch, &cfg), Err(exp));
    }
}

#[test]
fn lit_cache_boundary_total_33_to_64_never_panics() {
    let (mut enc, mut dec, mut scratch) = enc_dec_sc(0);
    enc.set_use_huffman(false);
    let (long_name, long_val) = (b"x-cached".as_slice(), b"0123456789abcdef0123456789abcdef0123".as_slice());
    rt_decode(&mut enc, &mut dec, &mut scratch, &[(long_name, long_val)]);
    assert_eq!(scratch.get(0), Some((long_name, long_val)));

    let mut filler: Vec<(Vec<u8>, Vec<u8>)> = (0..10u8).map(|i| (format!("x-pad-{i:02}").into_bytes(), vec![b'a' + i; 40])).collect();
    filler.push((long_name.to_vec(), long_val.to_vec()));
    let pairs: Vec<(&[u8], &[u8])> = filler.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    let mut boundary_wire = Vec::new();
    enc.encode_into(&pairs, &mut boundary_wire);
    for _ in 0..3 {
        dec.decode_into(&boundary_wire, &mut scratch, 65_536).unwrap();
        assert_eq!((scratch.len(), scratch.get(pairs.len() - 1)), (pairs.len(), Some((long_name, long_val))));
    }
}

#[test]
fn hashdos_encoder_and_stream_table_stay_bounded_and_correct() {
    let (mut enc, mut dec, mut scratch) = enc_dec_sc(65_536);
    let owned: Vec<(Vec<u8>, Vec<u8>)> = (0..300u16).map(|i| (format!("x-aaaa-{i:04}-zzzz").into_bytes(), format!("v-aaaa-{i:04}-zzzz").into_bytes())).collect();
    let pairs: Vec<(&[u8], &[u8])> = owned.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    let (mut wire1, mut wire2) = (Vec::new(), Vec::new());
    enc.encode_into(&pairs, &mut wire1);
    dec.decode_into(&wire1, &mut scratch, 131_072).unwrap();
    assert_eq!(scratch.len(), 300);
    enc.encode_into(&pairs, &mut wire2);
    assert!(wire2.len() < wire1.len() / 2);
    dec.decode_into(&wire2, &mut scratch, 131_072).unwrap();
    assert_eq!(scratch.iter().collect::<Vec<_>>(), pairs);
}

#[test]
fn hpack_encoder_compaction_repeated_names_and_wide_dyn_index_roundtrip() {
    let ((mut enc, mut dec, mut scratch), mut buf) = (enc_dec_sc(1024), Vec::new());
    for i in 0..1_500u32 {
        let (path, req_id, trace) = (format!("/v1/items/{i}?page={}", i % 17), format!("req-{i:08x}"), format!("trace-{:016x}", (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)));
        let headers: [(&[u8], &[u8]); 7] = [
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"api.example.com"),
            (b":path", path.as_bytes()),
            (b"x-request-id", req_id.as_bytes()),
            (b"x-trace-id", trace.as_bytes()),
            (b"x-tenant", b"acme-corp"),
        ];
        buf.clear();
        enc.encode_into(&headers, &mut buf);
        dec.decode_into(&buf, &mut scratch, 65_536).unwrap();
        assert_scratch_eq(&scratch, &headers);
    }

    let (mut big_enc, mut big_dec, _) = enc_dec_sc(16_384);
    let pairs: Vec<(String, String)> = (0..90u32).map(|i| (format!("x-hdr-{i:02}"), format!("val-{i:04}"))).collect();
    let refs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
    let cold_wire = rt_decode(&mut big_enc, &mut big_dec, &mut scratch, &refs);
    assert_eq!(scratch.len(), refs.len());
    let warm_wire = rt_decode(&mut big_enc, &mut big_dec, &mut scratch, &refs);
    assert!(warm_wire.len() < cold_wire.len() / 2);
    assert_scratch_eq(&scratch, &refs);
}

#[test]
fn hpack_decode_mixed_literal_before_dynamic_indexed() {
    let ((mut enc, mut dec, mut scratch), sec_cfg) = (enc_dec_sc(4096), SecureConfig::new());
    rt_decode(&mut enc, &mut dec, &mut scratch, &[(b":authority", b"svc.example.com"), (b"user-agent", b"ua/1.0"), (b"accept", b"application/json"), (b"x-region", b"us-west-2")]);
    let mut mixed = Vec::new();
    enc.encode_headers_with_modes(
        &[
            (b":method", b"POST", IndexingMode::Indexed),
            (b":scheme", b"https", IndexingMode::Indexed),
            (b":authority", b"svc.example.com", IndexingMode::Indexed),
            (b":path", b"/v2/orders/98765", IndexingMode::WithoutIndexing),
            (b"user-agent", b"ua/1.0", IndexingMode::Indexed),
            (b"accept", b"application/json", IndexingMode::Indexed),
            (b"x-region", b"us-west-2", IndexingMode::Indexed),
            (b"content-length", b"42", IndexingMode::WithoutIndexing),
        ],
        &mut mixed,
    );
    dec.decode_into(&mixed, &mut scratch, 65_536).unwrap();
    let head = validate_h2_request(&scratch, &sec_cfg).unwrap();
    assert_eq!((head.header_count, head.content_length, head.path(&scratch)), (8, Some(42), Some(b"/v2/orders/98765".as_slice())));
}

#[test]
fn hpack_decode_wide_24_headers_never_indexed_and_forbidden_rejection() {
    let ((mut enc, mut dec, mut scratch), sec_cfg) = (enc_dec_sc(4096), SecureConfig::new());
    let mut wide_hdrs: Vec<(String, String, IndexingMode)> = vec![
        (":method".into(), "POST".into(), IndexingMode::Indexed),
        (":scheme".into(), "https".into(), IndexingMode::Indexed),
        (":authority".into(), "svc.example.com".into(), IndexingMode::Indexed),
        (":path".into(), "/v2/wide".into(), IndexingMode::WithoutIndexing),
    ];
    for i in 0..16 {
        wide_hdrs.push((format!("x-f-{i:02}"), format!("v-{i:02}"), IndexingMode::WithoutIndexing));
    }
    wide_hdrs.extend([
        ("content-length".into(), "128".into(), IndexingMode::WithoutIndexing),
        ("x-extra-1".into(), "ok".into(), IndexingMode::WithoutIndexing),
        ("x-secret".into(), "top-secret".into(), IndexingMode::NeverIndexed),
        ("x-extra-2".into(), "done".into(), IndexingMode::WithoutIndexing),
    ]);
    let wide_refs: Vec<(&[u8], &[u8], IndexingMode)> = wide_hdrs.iter().map(|(k, v, m)| (k.as_bytes(), v.as_bytes(), *m)).collect();
    let mut wide_wire = Vec::new();
    enc.encode_headers_with_modes(&wide_refs, &mut wide_wire);
    dec.decode_into(&wide_wire, &mut scratch, 65_536).unwrap();
    let head = validate_h2_request(&scratch, &sec_cfg).unwrap();
    assert_eq!((scratch.len(), scratch.is_never_indexed(22), scratch.is_never_indexed(21), head.header_count, head.content_length), (24, true, false, 24, Some(128)));

    let mut bad_wide = wide_refs[..18].to_vec();
    bad_wide.extend([(b"connection".as_slice(), b"keep-alive".as_slice(), IndexingMode::WithoutIndexing), (b"x-tail", b"1", IndexingMode::WithoutIndexing)]);
    let mut bad_wire = Vec::new();
    enc.encode_headers_with_modes(&bad_wide, &mut bad_wire);
    dec.decode_into(&bad_wire, &mut scratch, 65_536).unwrap();
    assert_eq!(validate_h2_request(&scratch, &sec_cfg), Err(H2Error::ForbiddenHeader));
}

#[test]
fn hpack_varied_64_field_cache_and_2hit_admission_roundtrip() {
    let sec_cfg = SecureConfig::new();
    let paths: Vec<String> = (0..64).map(|i| format!("/v1/users/{i:04}/profile?include=roles&lang=en")).collect();
    let req_ids: Vec<String> = (0..64).map(|i| format!("req-0192837465abcd{i:02x}")).collect();
    for use_huff in [true, false] {
        let (mut enc_nod, mut dec, mut scratch) = (HpackEncoder::new(0), HpackDecoder::default(), HeaderBlockScratch::new());
        enc_nod.set_use_huffman(use_huff);
        for pass in 0..2 {
            for i in 0..64 {
                let hdrs = [
                    (b":method".as_slice(), b"POST".as_slice()),
                    (b":scheme", b"https"),
                    (b":authority", b"api.example.com"),
                    (b":path", paths[i].as_bytes()),
                    (b"content-type", b"application/json"),
                    (b"content-length", b"64"),
                    (b"user-agent", b"marbhttp-h2-test/0.1"),
                    (b"accept", b"application/json"),
                    (b"x-request-id", req_ids[i].as_bytes()),
                ];
                rt_decode(&mut enc_nod, &mut dec, &mut scratch, &hdrs);
                let head = validate_h2_request(&scratch, &sec_cfg).unwrap();
                assert_eq!((pass, head.header_count, head.content_length, head.path(&scratch), scratch.get(8)), (pass, 9, Some(64), Some(paths[i].as_bytes()), Some((b"x-request-id".as_slice(), req_ids[i].as_bytes()))));
            }
        }
        let mut rep = Vec::new();
        enc_nod.encode_into(&get5(b"api.example.com", b"/healthz", b"accept", b"application/json"), &mut rep);
        for _ in 0..4 {
            dec.decode_into(&rep, &mut scratch, 65_536).unwrap();
            let head = validate_h2_request(&scratch, &sec_cfg).unwrap();
            assert_eq!((head.header_count, head.path(&scratch)), (5, Some(b"/healthz".as_slice())));
        }
    }
}

#[test]
fn single_pass_outbound_framing_atomicity_varied_and_slicesink() {
    let cfg = H2Config::new().with_require_preface(false).with_max_concurrent_streams(256).with_max_local_concurrent_streams(256);
    let (mut cli, mut srv, mut wire) = (H2Connection::new_client(cfg), H2Connection::new(cfg), Vec::new());
    for i in 0..64u32 {
        let (path, rid) = (format!("/v1/orders/{i:04}?region=us"), format!("rid-{i:08x}"));
        let hdrs = [
            (b":method".as_slice(), b"POST".as_slice()),
            (b":scheme", b"https"),
            (b":authority", b"api.example.com"),
            (b":path", path.as_bytes()),
            (b"content-type", b"application/json"),
            (b"content-length", b"0"),
            (b"x-request-id", rid.as_bytes()),
        ];
        wire.clear();
        let sid = cli.send_request(&hdrs, true, &mut wire).unwrap();
        let (H2Event::RequestHeaders { stream_id, head, end_stream }, consumed) = srv.feed_frame(&wire).unwrap() else { panic!("expected RequestHeaders") };
        assert_eq!((consumed, stream_id, end_stream, head.content_length, head.path(srv.header_scratch())), (wire.len(), sid, true, Some(0), Some(path.as_bytes())));
        wire.clear();
        srv.send_informational_response(sid, &[(b":status", b"100")], &mut wire).unwrap();
        srv.send_response(sid, &[(b":status", b"200"), (b"content-type", b"application/json"), (b"content-length", b"0")], true, &mut wire).unwrap();
        cli.close_local(sid);
        srv.close_local(sid);
    }
    let mut bad_out = b"prefix".to_vec();
    assert_eq!(cli.send_request(&get5(b"api.example.com", b"/ok", b"connection", b"keep-alive"), true, &mut bad_out), Err(H2Error::ForbiddenHeader));
    assert_eq!(bad_out, b"prefix");

    let mut tiny = [0u8; 8];
    let mut sink = SliceSink::new(&mut tiny);
    assert_eq!(cli.send_request(&get5(b"api.example.com", b"/after-err", b"x-unique", b"abc123"), true, &mut sink), Err(H2Error::BufferTooSmall));
    assert!(sink.as_slice().is_empty());

    wire.clear();
    let sid = cli.send_request(&get5(b"api.example.com", b"/sync-check", b"x-unique", b"abc123"), true, &mut wire).unwrap();
    let (H2Event::RequestHeaders { stream_id, head, .. }, _) = srv.feed_frame(&wire).unwrap() else { panic!("expected RequestHeaders") };
    assert_eq!((stream_id, head.path(srv.header_scratch())), (sid, Some(b"/sync-check".as_slice())));
}

#[test]
fn encode_into_slice_overflow_is_strictly_transactional() {
    let (mut enc, mut dec, mut scratch) = enc_dec_sc(4096);
    let headers: &[(&[u8], &[u8])] = &[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"tx.example.com"),
        (b":path", b"/v1/items?page=2"),
        (b"x-custom-alpha", b"first-indexable-value"),
        (b"x-custom-beta", b"second-indexable-value-that-overflows-slice"),
    ];
    rt_decode(&mut enc, &mut dec, &mut scratch, headers);
    assert_eq!(scratch.len(), headers.len());

    let next_headers: &[(&[u8], &[u8])] = &[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"tx.example.com"),
        (b":path", b"/v2/overflow-check"),
        (b"x-new-indexable-1", b"should-not-commit-on-overflow"),
        (b"x-new-indexable-2", b"second-header-triggers-mid-block-overflow"),
    ];
    let (len_before, size_before) = (enc.dynamic_table().len(), enc.dynamic_table().size());
    assert_eq!(enc.encode_into_slice(next_headers, &mut [0u8; 24]), None);
    assert_eq!((enc.dynamic_table().len(), enc.dynamic_table().size()), (len_before, size_before));

    rt_decode(&mut enc, &mut dec, &mut scratch, next_headers);
    assert_scratch_eq(&scratch, next_headers);

    let tight_headers = get5(b"tx.example.com", b"/exact-fit", b"x-tight-fit", b"value-commits");
    let mut expected_wire = Vec::new();
    enc.clone().encode_into(&tight_headers, &mut expected_wire);
    let mut exact = vec![0u8; expected_wire.len()];
    assert_eq!((enc.encode_into_slice(&tight_headers, &mut exact), exact.as_slice()), (Some(expected_wire.len()), expected_wire.as_slice()));
    dec.decode_into(&exact, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.get(4), Some((b"x-tight-fit".as_slice(), b"value-commits".as_slice())));
}

#[test]
fn encode_into_slice_and_encode_into_huffman_parity_for_len_ge_127() {
    let (long_name_127, long_val_127) = (vec![b'a'; 127], vec![b'e'; 127]);
    let long_name_200: Vec<u8> = b"x-huffman-long-header-name-".iter().copied().cycle().take(200).collect();
    let long_val_300: Vec<u8> = b"https://example.com/assets/static/chunk-0123456789/".iter().copied().cycle().take(300).collect();
    let headers: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cdn.example.com"), (b":path", b"/long-huffman"), (&long_name_127, &long_val_127), (&long_name_200, &long_val_300)];

    for table_size in [0usize, 4096] {
        let (mut enc_vec, mut enc_slice, mut vec_out) = (HpackEncoder::new(table_size), HpackEncoder::new(table_size), Vec::new());
        enc_vec.encode_into(headers, &mut vec_out);
        let mut slice_buf = vec![0u8; vec_out.len() + 64];
        let written = enc_slice.encode_into_slice(headers, &mut slice_buf).unwrap();
        assert_eq!(&slice_buf[..written], vec_out.as_slice());
        assert!(written < long_name_127.len() + long_val_127.len() + long_name_200.len() + long_val_300.len());
        let scratch = decode_req(&slice_buf[..written]);
        assert_eq!((scratch.len(), scratch.get(4), scratch.get(5)), (headers.len(), Some((long_name_127.as_slice(), long_val_127.as_slice())), Some((long_name_200.as_slice(), long_val_300.as_slice()))));
    }
}

#[test]
fn dynamic_table_set_max_size_and_decoder_protocol_max_table_size() {
    let mut table = DynamicTable::new(256);
    assert_eq!((table.max_size(), table.len(), table.size()), (256, 0, 0));
    for (k, v) in [(b"k-1", b"v-1"), (b"k-2", b"v-2"), (b"k-3", b"v-3")] {
        table.insert(k, v);
    }
    assert_eq!((table.len(), table.size()), (3, 114));
    table.set_max_size(80);
    assert_eq!((table.max_size(), table.len(), table.size(), table.get(0), table.get(1), table.get(2)), (80, 2, 76, Some((b"k-3".as_slice(), b"v-3".as_slice())), Some((b"k-2".as_slice(), b"v-2".as_slice())), None));
    table.set_max_size(0);
    assert!(table.is_empty() && table.max_size() == 0 && table.size() == 0);
    table.set_max_size(128);
    table.insert(b"k-4", b"v-4");
    assert_eq!((table.max_size(), table.len(), table.get(0)), (128, 1, Some((b"k-4".as_slice(), b"v-4".as_slice()))));

    let mut dec = HpackDecoder::new(4096);
    assert_eq!(dec.protocol_max_table_size(), 4096);
    dec.set_protocol_max_table_size(1024);
    assert_eq!((dec.protocol_max_table_size(), dec.dynamic_table().max_size()), (1024, 1024));
    dec.set_protocol_max_table_size(8192);
    assert_eq!(dec.protocol_max_table_size(), 8192);
}

#[test]
fn hpack_multi_seed_hash_dispersion_and_growth_beyond_init_cap() {
    let owned: Vec<(Vec<u8>, Vec<u8>)> = (0..320u16).map(|i| (format!("x-aaaa-{i:04}-zzzz").into_bytes(), format!("v-aaaa-{i:04}-zzzz").into_bytes())).collect();
    let pairs: Vec<(&[u8], &[u8])> = owned.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    for _ in 0..(if cfg!(debug_assertions) { 8 } else { 64 }) {
        let ((mut enc, mut dec, mut scratch), mut wire1, mut wire2) = (enc_dec_sc(65_536), Vec::new(), Vec::new());
        enc.encode_into(&pairs, &mut wire1);
        dec.decode_into(&wire1, &mut scratch, 131_072).unwrap();
        assert_eq!(scratch.len(), 320);
        enc.encode_into(&pairs, &mut wire2);
        assert!(wire2.len() < wire1.len() / 2);
        dec.decode_into(&wire2, &mut scratch, 131_072).unwrap();
        assert_eq!(scratch.iter().collect::<Vec<_>>(), pairs);
    }
}

#[test]
fn dynamic_priority_header_insert_decode_and_eviction_restores_fast_path() {
    let (mut srv, mut enc, mut blk) = (H2Connection::new(H2Config::new().with_require_preface(false)), HpackEncoder::new(512), Vec::new());
    for (sid, path, prio, exp) in [(1u32, b"/p1".as_slice(), b"u=1, i".as_slice(), StreamPriority::new(1, true)), (3, b"/p2", b"u=1, i", StreamPriority::new(1, true))] {
        blk.clear();
        enc.encode_into(&get5(b"prio.example", path, b"priority", prio), &mut blk);
        srv.feed_frame(&hdr_f(sid, true, true, &blk)).unwrap();
        assert_eq!(srv.stream_priority(sid), exp);
    }
    for i in 0..12u32 {
        blk.clear();
        let val = format!("eviction-padding-value-{i:04}-0123456789abcdef0123456789abcdef");
        enc.encode_into(&get5(b"prio.example", b"/evict", b"x-evict", val.as_bytes()), &mut blk);
        let sid = 5 + i * 2;
        srv.feed_frame(&hdr_f(sid, true, true, &blk)).unwrap();
        assert_eq!(srv.stream_priority(sid), StreamPriority::DEFAULT);
    }
    blk.clear();
    enc.encode_into(&get5(b"prio.example", b"/p3", b"priority", b"u=5"), &mut blk);
    srv.feed_frame(&hdr_f(29, true, true, &blk)).unwrap();
    assert_eq!(srv.stream_priority(29), StreamPriority::new(5, false));
}

#[test]
fn hpack_stale_lazy_flags_reset_across_all_decode_paths() {
    let (sec_cfg, (mut enc, mut dec, mut scratch)) = (SecureConfig::new(), enc_dec_sc(4096));
    let mut wide_owned: Vec<(String, String)> = vec![(":method".into(), "POST".into()), (":scheme".into(), "https".into()), (":authority".into(), "stale.example".into()), (":path".into(), "/wide".into())];
    for i in 0..14 {
        wide_owned.push((format!("x-pad-{i:02}"), format!("v-{i:02}")));
    }
    wide_owned.extend([("content-length".into(), "42".into()), ("x-tail-a".into(), "1".into()), ("x-tail-b".into(), "2".into()), ("x-tail-c".into(), "3".into())]);
    let wide_refs: Vec<(&[u8], &[u8])> = wide_owned.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
    let wide_wire = rt_decode(&mut enc, &mut dec, &mut scratch, &wide_refs);
    assert_eq!(validate_h2_request(&scratch, &sec_cfg).unwrap().content_length, Some(42));

    let (static_forbidden, static_valid) = ([0x82u8, 0x87, 0x84, 0xb9], [0x82u8, 0x87, 0x84]);
    dec.decode_into(&static_forbidden, &mut scratch, 65_536).unwrap();
    assert_eq!(validate_h2_request(&scratch, &sec_cfg), Err(H2Error::ForbiddenHeader));

    dec.decode_into(&wide_wire, &mut scratch, 65_536).unwrap();
    dec.decode_into(&static_valid, &mut scratch, 65_536).unwrap();
    let head_static = validate_h2_request(&scratch, &sec_cfg).unwrap();
    assert_eq!((head_static.header_count, head_static.content_length), (3, None));

    let (mut enc_nod, mut cached_forbidden_wire, mut cached_valid_wire) = (HpackEncoder::new(0), Vec::new(), Vec::new());
    enc_nod.encode_into(&get5(b"cache.example", b"/bad", b"connection", b"keep-alive"), &mut cached_forbidden_wire);
    enc_nod.encode_into(&get4(b"cache.example", b"/ok"), &mut cached_valid_wire);
    for _ in 0..3 {
        dec.decode_into(&cached_forbidden_wire, &mut scratch, 65_536).unwrap();
        assert_eq!(validate_h2_request(&scratch, &sec_cfg), Err(H2Error::ForbiddenHeader));
        dec.decode_into(&cached_valid_wire, &mut scratch, 65_536).unwrap();
        assert_eq!(validate_h2_request(&scratch, &sec_cfg).unwrap().content_length, None);
    }
    dec.decode_into(&wide_wire, &mut scratch, 65_536).unwrap();
    dec.decode_into(&cached_forbidden_wire, &mut scratch, 65_536).unwrap();
    assert_eq!(validate_h2_request(&scratch, &sec_cfg), Err(H2Error::ForbiddenHeader));
    dec.decode_into(&wide_wire, &mut scratch, 65_536).unwrap();
    dec.decode_into(&cached_valid_wire, &mut scratch, 65_536).unwrap();
    assert_eq!(validate_h2_request(&scratch, &sec_cfg).unwrap().content_length, None);

    let mut slow_owned: Vec<(String, String)> = vec![(":method".into(), "GET".into()), (":scheme".into(), "https".into()), (":authority".into(), "slow.example".into()), (":path".into(), "/many".into())];
    for i in 0..64 {
        slow_owned.push((format!("x-h-{i:02}"), format!("v-{i:02}")));
    }
    slow_owned.push(("transfer-encoding".into(), "chunked".into()));
    let slow_refs: Vec<(&[u8], &[u8])> = slow_owned.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
    let mut slow_wire = Vec::new();
    enc_nod.encode_into(&slow_refs, &mut slow_wire);
    dec.decode_into(&wide_wire, &mut scratch, 65_536).unwrap();
    dec.decode_into(&slow_wire, &mut scratch, 65_536).unwrap();
    assert_eq!(validate_h2_request(&scratch, &SecureConfig::new().with_max_headers(128)), Err(H2Error::ForbiddenHeader));

    let (mut srv, mut wire_conn) = (H2Connection::new(H2Config::new().with_require_preface(false)), Vec::new());
    HpackEncoder::new(4096).encode_into(&wide_refs, &mut wire_conn);
    srv.feed_frame(&hdr_f(1, false, true, &wire_conn)).unwrap();
    assert_eq!(srv.feed_frame(&hdr_f(3, true, true, &static_forbidden)), Err(H2Error::ForbiddenHeader));
}

#[test]
fn hpack_churn_filter_admits_repeated_custom_header_on_second_hit() {
    let (mut enc, mut dec, mut scratch) = enc_dec_sc(4096);
    let mut wires = Vec::new();
    for (val, exp_dyn_len) in [(b"id-0001".as_slice(), 1usize), (b"id-0002", 1), (b"id-0003", 1), (b"id-0003", 2), (b"id-0003", 2)] {
        let mut w = Vec::new();
        enc.encode_into(&[(b"x-req-id", val)], &mut w);
        assert_eq!(enc.dynamic_table().len(), exp_dyn_len);
        wires.push((w, val));
    }
    assert_eq!(wires[4].0.len(), 1);
    for (wire, expected) in &wires {
        dec.decode_into(wire, &mut scratch, 16_384).unwrap();
        assert_eq!(scratch.get(0), Some((b"x-req-id".as_slice(), *expected)));
    }
}

#[test]
fn hpack_tx_pending_wraparound_clears_real_table_and_rolls_back_atomically() {
    let cfg = H2Config::new().with_require_preface(false).with_header_table_size(256).with_encoder_header_table_size(Some(256));
    let (mut cli, mut srv, mut settings, mut wire) = (H2Connection::new_client(cfg), H2Connection::new(cfg), Vec::new(), Vec::new());
    encode_settings(&[Setting { id: SettingId::HeaderTableSize, value: 256 }], &mut settings).unwrap();
    cli.feed_frame(&settings).unwrap();

    let send_req = |cli: &mut H2Connection, srv: &mut H2Connection, wire: &mut Vec<u8>, hdrs: &[(&[u8], &[u8])]| {
        wire.clear();
        let sid = cli.send_request(hdrs, true, wire).unwrap();
        assert!(matches!(srv.feed_frame(wire).unwrap().0, H2Event::RequestHeaders { stream_id, .. } if stream_id == sid));
    };

    let (real1, pend3) = (b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".as_slice(), b"33333333333333333333333333333333333333333333333333333333333333333333333333333333".as_slice());
    let seed_hdrs =
        [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"tx-sync.example"), (b":path", b"/seed"), (b"x-real-one", real1), (b"x-real-two", b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")];
    let wrap_hdrs = [
        (b":method".as_slice(), b"GET".as_slice()),
        (b":scheme", b"https"),
        (b":authority", b"tx-sync.example"),
        (b":path", b"/wrap"),
        (b"x-pend-1", b"11111111111111111111111111111111111111111111111111111111111111111111111111111111"),
        (b"x-pend-2", b"22222222222222222222222222222222222222222222222222222222222222222222222222222222"),
        (b"x-pend-3", pend3),
    ];
    let follow_hdrs = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"tx-sync.example"), (b":path", b"/follow"), (b"x-real-one", real1), (b"x-pend-3", pend3)];

    send_req(&mut cli, &mut srv, &mut wire, &seed_hdrs);
    assert_eq!(cli.send_request(&wrap_hdrs, true, &mut SliceSink::new(&mut [0u8; 16])), Err(H2Error::BufferTooSmall));
    send_req(&mut cli, &mut srv, &mut wire, &seed_hdrs);
    assert_eq!(srv.header_scratch().get(4), Some((b"x-real-one".as_slice(), real1)));
    send_req(&mut cli, &mut srv, &mut wire, &wrap_hdrs);
    assert_eq!(srv.header_scratch().get(6), Some((b"x-pend-3".as_slice(), pend3)));
    send_req(&mut cli, &mut srv, &mut wire, &follow_hdrs);
    assert_eq!((srv.header_scratch().get(4), srv.header_scratch().get(5)), (Some((b"x-real-one".as_slice(), real1)), Some((b"x-pend-3".as_slice(), pend3))));
}

#[test]
fn hpack_encoder_set_use_huffman_invalidates_warm_cache() {
    let (mut enc, mut dec, mut scratch) = enc_dec_sc(4096);
    let tok = b"Bearer secret-token-value-1234567890".as_slice();
    let hdrs = get5(b"huff-toggle.example", b"/items", b"authorization", tok);
    let roundtrip = |enc: &mut HpackEncoder, dec: &mut HpackDecoder, sc: &mut HeaderBlockScratch| {
        let w = rt_decode(enc, dec, sc, &hdrs);
        assert_eq!(sc.get(4), Some((b"authorization".as_slice(), tok)));
        w
    };
    let mut w_huff = Vec::new();
    for _ in 0..4 {
        w_huff = roundtrip(&mut enc, &mut dec, &mut scratch);
    }
    enc.set_use_huffman(false);
    let w_raw = roundtrip(&mut enc, &mut dec, &mut scratch);
    assert!(w_raw != w_huff && w_raw.windows(tok.len()).any(|w| w == tok));
    for _ in 0..3 {
        roundtrip(&mut enc, &mut dec, &mut scratch);
    }
    enc.set_use_huffman(true);
    assert_eq!(roundtrip(&mut enc, &mut dec, &mut scratch), w_huff);
}

#[test]
fn hpack_tx_pending_log_spill_index_exact_name_eviction_and_rollback() {
    let mut cli = H2Connection::new_client_with_seed(H2Config::new().with_require_preface(false), 0x1357_9BDF_2468_ACE0);
    let mut srv = H2Connection::with_seed(H2Config::new().with_require_preface(false), 0x1357_9BDF_2468_ACE0);
    let mut owned: Vec<(String, String)> = vec![(":method".into(), "GET".into()), (":scheme".into(), "https".into()), (":authority".into(), "spill.example".into()), (":path".into(), "/tx-spill".into())];
    for i in 0..24 {
        owned.push((format!("x-spill-{i:02}"), format!("val-{i:02}-payload-data")));
    }
    for i in 0..6 {
        owned.push((format!("x-spill-{i:02}"), format!("val-{i:02}-payload-data")));
        owned.push((format!("x-spill-{i:02}"), format!("val-{i:02}-second-val")));
    }
    let refs: Vec<(&[u8], &[u8])> = owned.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();

    let mut tiny = [0u8; 32];
    let mut tiny_sink = SliceSink::new(&mut tiny);
    assert_eq!((cli.send_request(&refs, true, &mut tiny_sink), tiny_sink.len()), (Err(H2Error::BufferTooSmall), 0));

    for _ in 0..2 {
        let mut wire = Vec::new();
        let sid = cli.send_request(&refs, true, &mut wire).unwrap();
        let (H2Event::RequestHeaders { stream_id, head, end_stream }, _) = srv.feed_frame(&wire).unwrap() else { panic!("expected RequestHeaders") };
        assert_eq!((stream_id, end_stream, head.header_count), (sid, true, refs.len()));
        assert_scratch_eq(srv.header_scratch(), &refs);
    }
}

#[test]
fn hpack_dynamic_table_hashes_middle_bytes_and_respects_seed() {
    let (mut enc, mut dec, mut sc) = (HpackEncoder::with_seed(8192, 0x1111_2222_3333_4444), HpackDecoder::with_seed(8192, 0x9999_AAAA_BBBB_CCCC), HeaderBlockScratch::new());
    let pairs: Vec<(String, String)> = (0..32u8).map(|i| (format!("x-prefix-0123456-mid-{i:02}-suffix-abcdef0123456789"), format!("v-prefix-0123456-mid-{i:02}-suffix-abcdef0123456789"))).collect();
    for _ in 0..2 {
        for (name, val) in &pairs {
            rt_decode(&mut enc, &mut dec, &mut sc, &get5(b"mid.example", b"/", name.as_bytes(), val.as_bytes()));
            assert_eq!(sc.get(4), Some((name.as_bytes(), val.as_bytes())));
        }
    }
}

#[test]
fn hpack_multi_slot_alternating_routes_mid_block_variation_and_long_values() {
    let (sec, (mut enc, mut dec, mut sc)) = (SecureConfig::new(), enc_dec_sc(4096));
    let routes: Vec<String> = (0..8).map(|i| format!("/api/v2/service-{i}/items?limit=20")).collect();
    for _ in 0..4 {
        for (i, r) in routes.iter().enumerate() {
            let auth = format!("svc-{i}.example.com");
            let hdrs: &[(&[u8], &[u8])] =
                &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", auth.as_bytes()), (b":path", r.as_bytes()), (b"accept", b"application/json"), (b"user-agent", b"marbhttp-h2-test/1.0")];
            rt_decode(&mut enc, &mut dec, &mut sc, hdrs);
            let head = validate_h2_request(&sc, &sec).unwrap();
            assert_eq!((head.header_count, head.path(&sc), head.authority(&sc)), (hdrs.len(), Some(r.as_bytes()), Some(auth.as_bytes())));
        }
    }

    let (mut enc_p, mut dec_p, _) = enc_dec_sc(4096);
    fn make_p(p: &[u8]) -> [(&[u8], &[u8]); 6] {
        [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", p), (b"accept", b"application/json"), (b"x-tenant", b"acme")]
    }
    for _ in 0..2 {
        rt_decode(&mut enc_p, &mut dec_p, &mut sc, &make_p(b"/v1/seed"));
    }
    let dyn_len_before = enc_p.dynamic_table().len();
    for i in 0..48u32 {
        let p = format!("/v1/orders/{i:06}/details?view=compact");
        rt_decode(&mut enc_p, &mut dec_p, &mut sc, &make_p(p.as_bytes()));
        let head = validate_h2_request(&sc, &sec).unwrap();
        assert_eq!((head.path(&sc), sc.get(4), sc.get(5)), (Some(p.as_bytes()), Some((b"accept".as_slice(), b"application/json".as_slice())), Some((b"x-tenant".as_slice(), b"acme".as_slice()))));
    }
    assert_eq!(enc_p.dynamic_table().len(), dyn_len_before);

    let hot_path = b"/v1/hot-endpoint/status";
    let lens: Vec<usize> = (0..3)
        .map(|_| {
            let w = rt_decode(&mut enc_p, &mut dec_p, &mut sc, &make_p(hot_path));
            assert_eq!(validate_h2_request(&sc, &sec).unwrap().path(&sc), Some(&hot_path[..]));
            w.len()
        })
        .collect();
    assert!(lens[2] < lens[0]);

    let ((mut enc_l, mut dec_l, _), long_x) = (enc_dec_sc(4096), "x".repeat(96));
    for i in 0..8u32 {
        let jwt = format!("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{:0>80}.sig{i:02}", i);
        let hdrs: &[(&[u8], &[u8])] =
            &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"auth.example.com"), (b":path", b"/v1/token/verify"), (b"authorization", jwt.as_bytes()), (b"x-long-fixed", long_x.as_bytes())];
        rt_decode(&mut enc_l, &mut dec_l, &mut sc, hdrs);
        assert_eq!((sc.get(4), sc.get(5), sc.is_never_indexed(4)), (Some((b"authorization".as_slice(), jwt.as_bytes())), Some((b"x-long-fixed".as_slice(), long_x.as_bytes())), true));
    }
}

#[test]
fn hpack_headermap_title_case_indexes_and_send_response_varied_fast_path() {
    let mut cli = H2Connection::new_client(H2Config::new().with_require_preface(false));
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false));
    let req_head = RequestHead::new(b"GET", b"/v1/data")
        .unwrap()
        .header(b"Accept".as_slice(), b"application/json")
        .unwrap()
        .header(b"User-Agent".as_slice(), b"marbhttp-titlecase-client/1.0")
        .unwrap()
        .header(b"X-Custom-Tenant".as_slice(), b"tenant-alpha-001")
        .unwrap()
        .header(b"X-Correlation-Group".as_slice(), b"group-99887766")
        .unwrap();

    assert_eq!(cli.send_request_head(&req_head, b"https", Some(b"tc.example"), true, &mut SliceSink::new(&mut [0u8; 8])), Err(H2Error::BufferTooSmall));

    let (mut w1, mut w2) = (Vec::new(), Vec::new());
    let sid1 = cli.send_request_head(&req_head, b"https", Some(b"tc.example"), true, &mut w1).unwrap();
    let (H2Event::RequestHeaders { stream_id, head, .. }, _) = srv.feed_frame(&w1).unwrap() else { panic!("expected RequestHeaders 1") };
    assert_eq!(
        (stream_id, head.header_count, srv.header_scratch().get(4), srv.header_scratch().get(6)),
        (sid1, 8, Some((b"accept".as_slice(), b"application/json".as_slice())), Some((b"x-custom-tenant".as_slice(), b"tenant-alpha-001".as_slice())))
    );
    let sid2 = cli.send_request_head(&req_head, b"https", Some(b"tc.example"), true, &mut w2).unwrap();
    let (H2Event::RequestHeaders { stream_id: s2, head: h2, .. }, _) = srv.feed_frame(&w2).unwrap() else { panic!("expected RequestHeaders 2") };
    assert!(s2 == sid2 && h2.header_count == 8 && w2.len() < w1.len() / 2);

    let resp_head = ResponseHead::new(200)
        .unwrap()
        .header(b"Content-Type".as_slice(), b"application/json; charset=utf-8")
        .unwrap()
        .header(b"Cache-Control".as_slice(), b"public, max-age=3600")
        .unwrap()
        .header(b"X-Service-Region".as_slice(), b"us-west-2-az1")
        .unwrap();
    let (mut r1, mut r2) = (Vec::new(), Vec::new());
    for (sid, r) in [(sid1, &mut r1), (sid2, &mut r2)] {
        srv.send_response_head(sid, &resp_head, true, r).unwrap();
        let (H2Event::Response { stream_id: rs, .. }, _) = cli.feed_frame(r).unwrap() else { panic!("expected Response") };
        assert_eq!(rs, sid);
    }
    assert!(r2.len() < r1.len() / 2);

    for i in 0..8u32 {
        let mut req_w = Vec::new();
        let sid = cli.send_request(&get4(b"tc.example", b"/v1/etag"), true, &mut req_w).unwrap();
        srv.feed_frame(&req_w).unwrap();
        let etag = format!("\"v1-etag-{i:08x}\"");
        let resp_hdrs: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"content-type", b"application/json; charset=utf-8"), (b"etag", etag.as_bytes())];
        assert_eq!(srv.send_response(sid, resp_hdrs, true, &mut SliceSink::new(&mut [0u8; 8])), Err(H2Error::BufferTooSmall));
        let mut buf = [0u8; 256];
        let n = srv.send_response(sid, resp_hdrs, true, &mut SliceSink::new(&mut buf)).unwrap();
        let (H2Event::Response { stream_id: rsid, end_stream: true, .. }, consumed) = cli.feed_frame(&buf[..n]).unwrap() else { panic!("expected Response") };
        assert_eq!((rsid, consumed, cli.header_scratch().get(2)), (sid, n, Some((b"etag".as_slice(), etag.as_bytes()))));
    }
}

#[test]
fn hpack_p0_four_header_literal_path_and_authority_tail_fast_req_spans() {
    let sec = SecureConfig::new();
    let (mut enc, mut dec, mut sc) = enc_dec_sc(0);
    let paths: &[&[u8]] = &[b"/v1/items/medium-length-path", b"/v1/items/medium-length-path", b"/a", b"/v1/items/much-longer-path-than-initial-cached-value/details?x=1", b"/xy"];
    for &p in paths {
        rt_decode(&mut enc, &mut dec, &mut sc, &get4(b"api.example.com", p));
        let head = validate_h2_request(&sc, &sec).unwrap();
        assert_eq!((head.path(&sc), head.authority(&sc)), (Some(p), Some(b"api.example.com".as_slice())));
    }
    // Invalid :path tail -> valid :path tail transition must reload fast_req cleanly
    rt_decode(&mut enc, &mut dec, &mut sc, &get4(b"api.example.com", b"//double-slash-invalid"));
    assert_eq!(validate_h2_request(&sc, &sec), Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)));
    rt_decode(&mut enc, &mut dec, &mut sc, &get4(b"api.example.com", b"/ok"));
    assert_eq!(validate_h2_request(&sc, &sec).unwrap().path(&sc), Some(b"/ok".as_slice()));

    // cfg.max_target enforcement on longer same-prefix :path tail
    let strict_sec = SecureConfig::new().with_max_target(24);
    let (mut enc_mt, mut dec_mt, mut sc_mt) = enc_dec_sc(0);
    for _ in 0..2 {
        rt_decode(&mut enc_mt, &mut dec_mt, &mut sc_mt, &get4(b"api.example.com", b"/short-path-1234"));
        assert_eq!(validate_h2_request(&sc_mt, &strict_sec).unwrap().path(&sc_mt), Some(b"/short-path-1234".as_slice()));
    }
    let too_long_path = b"/this-path-exceeds-twenty-four-bytes";
    rt_decode(&mut enc_mt, &mut dec_mt, &mut sc_mt, &get4(b"api.example.com", too_long_path));
    assert_eq!(validate_h2_request(&sc_mt, &strict_sec), Err(H2Error::HeaderSecurity(SecureError::TargetTooLarge)));
    rt_decode(&mut enc_mt, &mut dec_mt, &mut sc_mt, &get4(b"api.example.com", b"/short"));
    assert_eq!(validate_h2_request(&sc_mt, &strict_sec).unwrap().path(&sc_mt), Some(b"/short".as_slice()));

    // Reused H2Connection::feed_frame across consecutive 4-header literal-:path-tail requests
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_header_security(strict_sec));
    for (idx, &p) in [b"/v1/initial-path".as_slice(), b"/v1/initial-path", b"/z", b"/v1/longer-valid-path", b"/q"].iter().enumerate() {
        let sid = (idx as u32) * 2 + 1;
        let frame = hdr_f(sid, true, true, &enc_headers(&get4(b"conn.example", p), 0));
        let (H2Event::RequestHeaders { stream_id, head, end_stream: true }, _) = srv.feed_frame(&frame).unwrap() else { panic!("expected RequestHeaders") };
        assert_eq!((stream_id, head.path(srv.header_scratch()), head.authority(srv.header_scratch())), (sid, Some(p), Some(b"conn.example".as_slice())));
    }
    let over_frame = hdr_f(11, true, true, &enc_headers(&get4(b"conn.example", too_long_path), 0));
    assert_eq!(srv.feed_frame(&over_frame), Err(H2Error::HeaderSecurity(SecureError::TargetTooLarge)));

    // 4-header requests with literal :authority tail (shorter, longer, invalid->valid, reused H2Connection)
    fn auth_tail<'a>(path: &'a [u8], auth: &'a [u8]) -> [(&'a [u8], &'a [u8]); 4] {
        [(b":method", b"GET"), (b":scheme", b"https"), (b":path", path), (b":authority", auth)]
    }
    let (mut enc_a, mut dec_a, mut sc_a) = enc_dec_sc(0);
    let auths: &[&[u8]] = &[b"medium-host.example.com", b"medium-host.example.com", b"a.io", b"very-long-authority-subdomain.service.example.com:8443", b"b.co"];
    for &a in auths {
        rt_decode(&mut enc_a, &mut dec_a, &mut sc_a, &auth_tail(b"/v1/auth-tail", a));
        let head = validate_h2_request(&sc_a, &sec).unwrap();
        assert_eq!((head.authority(&sc_a), head.path(&sc_a)), (Some(a), Some(b"/v1/auth-tail".as_slice())));
    }
    rt_decode(&mut enc_a, &mut dec_a, &mut sc_a, &auth_tail(b"/v1/auth-tail", b"bad host name"));
    assert_eq!(validate_h2_request(&sc_a, &sec), Err(H2Error::HeaderSecurity(SecureError::MalformedHost)));
    rt_decode(&mut enc_a, &mut dec_a, &mut sc_a, &auth_tail(b"/v1/auth-tail", b"ok.example.com"));
    assert_eq!(validate_h2_request(&sc_a, &sec).unwrap().authority(&sc_a), Some(b"ok.example.com".as_slice()));

    let mut srv_a = H2Connection::new(H2Config::new().with_require_preface(false));
    for (idx, &a) in auths.iter().enumerate() {
        let sid = (idx as u32) * 2 + 1;
        let frame = hdr_f(sid, true, true, &enc_headers(&auth_tail(b"/v1/auth-tail", a), 0));
        let (H2Event::RequestHeaders { stream_id, head, end_stream: true }, _) = srv_a.feed_frame(&frame).unwrap() else { panic!("expected RequestHeaders") };
        assert_eq!((stream_id, head.authority(srv_a.header_scratch()), head.path(srv_a.header_scratch())), (sid, Some(a), Some(b"/v1/auth-tail".as_slice())));
    }
}

#[test]
fn hpack_mru_slot_cache_eviction_wraparound_mid_variation_and_nonzero_replay() {
    let sec = SecureConfig::new();
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    // 12 distinct templates (> CACHE_SLOTS = 8) to exercise MRU promotion and eviction wraparound
    for round in 0..3u32 {
        for tpl in 0..12u32 {
            let auth = format!("tpl-{tpl:02}.example.com");
            let path = format!("/v1/tpl-{tpl:02}/item-{round}");
            let hdrs: &[(&[u8], &[u8])] =
                &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", auth.as_bytes()), (b":path", path.as_bytes()), (b"x-template", auth.as_bytes()), (b"accept", b"application/json")];
            rt_decode(&mut enc, &mut dec, &mut sc, hdrs);
            let head = validate_h2_request(&sc, &sec).unwrap();
            assert_eq!((head.authority(&sc), head.path(&sc), sc.get(4)), (Some(auth.as_bytes()), Some(path.as_bytes()), Some((b"x-template".as_slice(), auth.as_bytes()))));
        }
    }

    // Exercise replay_block_slot on non-zero MRU indices with two distinct inserting blocks (ins_mask != 0)
    let mut dec_r = HpackDecoder::new(256);
    let mut dec_ref = HpackDecoder::new(256);
    let (mut sc_r, mut sc_ref) = (HeaderBlockScratch::new(), HeaderBlockScratch::new());
    let mut blk_a = Vec::new();
    let mut blk_b = Vec::new();
    HpackEncoder::new(256).encode_into(&get5(b"alpha.example", b"/a", b"x-alpha", b"val-alpha-0001"), &mut blk_a);
    HpackEncoder::new(256).encode_into(&get5(b"beta.example", b"/b", b"x-beta", b"val-beta-0002"), &mut blk_b);
    for blk in [&blk_a, &blk_a, &blk_b, &blk_b, &blk_a, &blk_b, &blk_a] {
        dec_r.decode_into(blk, &mut sc_r, 65_536).unwrap();
        dec_ref.decode_into(blk, &mut sc_ref, 65_536).unwrap();
        assert_eq!(sc_r.iter().collect::<Vec<_>>(), sc_ref.iter().collect::<Vec<_>>());
        assert_eq!(dec_r.dynamic_table().len(), dec_ref.dynamic_table().len());
        for i in 0..dec_ref.dynamic_table().len() {
            assert_eq!(dec_r.dynamic_table().get(i), dec_ref.dynamic_table().get(i));
        }
    }
}

#[test]
fn hpack_varied_path_tail_mid_prefix_huffman_fallback_and_sink_overflow_parity() {
    let sec = SecureConfig::new();
    // 1. :path varied-tail with dynamic table warmed (EHF_PATH_NON_INS)
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    for _ in 0..2 {
        rt_decode(&mut enc, &mut dec, &mut sc, &get4(b"path-tail.example", b"/v1/seed-path"));
    }
    for path in [b"/v1/users/1001".as_slice(), b"/v1/users/1002", b"/", b"/index.html", b"/v1/seed-path", b"/v1/users/1003?a=1&b=2", b"/ZZZ"] {
        let hdrs = get4(b"path-tail.example", path);
        let wire = rt_decode(&mut enc, &mut dec, &mut sc, &hdrs);
        let head = validate_h2_request(&sc, &sec).unwrap();
        assert_eq!((head.path(&sc), head.authority(&sc)), (Some(path), Some(b"path-tail.example".as_slice())));
        assert!(!wire.is_empty());
    }

    // 2. Mid-block varied prefix continuation on both 6-header and 9-header blocks
    let (mut enc_m, mut dec_m, mut sc_m) = enc_dec_sc(4096);
    fn make9<'a>(mid: &'a [u8], tail: &'a [u8]) -> [(&'a [u8], &'a [u8]); 9] {
        [
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"mid9.example"),
            (b":path", mid),
            (b"content-type", b"application/json"),
            (b"content-length", b"64"),
            (b"user-agent", b"marbhttp-test/1.0"),
            (b"accept", b"application/json"),
            (b"x-request-id", tail),
        ]
    }
    for _ in 0..2 {
        rt_decode(&mut enc_m, &mut dec_m, &mut sc_m, &make9(b"/v1/mid-seed-000", b"req-seed-0001"));
    }
    for (mid, tail) in
        [(b"/v1/mid-seed-001".as_slice(), b"req-seed-0001".as_slice()), (b"/v1/mid-longer-path-002", b"req-seed-0001"), (b"/v1/mid-seed-000", b"req-tail-0002"), (b"/v1/mid-seed-000", b"req-tail-longer-0003")]
    {
        let h = make9(mid, tail);
        rt_decode(&mut enc_m, &mut dec_m, &mut sc_m, &h);
        assert_scratch_eq(&sc_m, &h);
    }

    // 3. Short literal Huffman fallback writes across Vec<u8> and SliceSink (both use_huffman true & false)
    for use_huff in [true, false] {
        let mut enc_v = HpackEncoder::new(0);
        let mut enc_s = HpackEncoder::new(0);
        enc_v.set_use_huffman(use_huff);
        enc_s.set_use_huffman(use_huff);
        let (mut dec_v, mut sc_v) = (HpackDecoder::new(0), HeaderBlockScratch::new());
        for val in [b"".as_slice(), b"a", b"ab", b"ZZZ", b"~~~~", b"0123456789ABCDEF", b"application/json", b"req-0192837465abcdef0123456789ab"] {
            let hdrs: &[(&[u8], &[u8])] = &[(b"x-short-test", val)];
            let mut vec_out = Vec::new();
            enc_v.encode_into(hdrs, &mut vec_out);
            let mut slice_buf = [0u8; 128];
            let n = enc_s.encode_into_sink(hdrs, &mut SliceSink::new(&mut slice_buf)).unwrap();
            assert_eq!(vec_out.as_slice(), &slice_buf[..n]);
            dec_v.decode_into(&vec_out, &mut sc_v, 65_536).unwrap();
            assert_eq!(sc_v.get(0), Some((b"x-short-test".as_slice(), val)));
        }
    }

    // 4. Transactional SinkOverflow rollback across encode_into_slice, encode_into_sink, encode_headers_with_modes_into_sink, encode_never_indexed_into_sink
    let mut enc_tx = HpackEncoder::new(4096);
    let mut dec_tx = HpackDecoder::new(4096);
    let mut sc_tx = HeaderBlockScratch::new();
    let hdrs = get5(b"tx.example", b"/v1/tx", b"x-tx-hdr", b"tx-value-1234567890");
    let mut tiny = [0u8; 4];
    assert_eq!(enc_tx.encode_into_slice(&hdrs, &mut tiny), None);
    assert_eq!(enc_tx.dynamic_table().len(), 0);
    let mut tiny_sink = SliceSink::new(&mut tiny);
    assert_eq!(enc_tx.encode_into_sink(&hdrs, &mut tiny_sink), Err(SinkOverflow));
    assert_eq!((tiny_sink.len(), enc_tx.dynamic_table().len()), (0, 0));
    let mode_hdrs = [(b"x-mode-hdr".as_slice(), b"mode-value-123456".as_slice(), IndexingMode::Indexed)];
    assert_eq!(enc_tx.encode_headers_with_modes_into_sink(&mode_hdrs, &mut tiny_sink), Err(SinkOverflow));
    assert_eq!((tiny_sink.len(), enc_tx.dynamic_table().len()), (0, 0));
    assert_eq!(enc_tx.encode_never_indexed_into_sink(b"authorization", b"Bearer secret-token-value", &mut tiny_sink), Err(SinkOverflow));
    assert_eq!(tiny_sink.len(), 0);
    // Full buffer succeeds and decodes identically
    let mut full = [0u8; 256];
    let n = enc_tx.encode_into_slice(&hdrs, &mut full).unwrap();
    dec_tx.decode_into(&full[..n], &mut sc_tx, 65_536).unwrap();
    assert_scratch_eq(&sc_tx, &hdrs);
}

#[test]
fn hpack_p1_aborted_varied_match_clears_scratch_no_corruption() {
    let (mut enc, mut dec, mut sc) = enc_dec_sc(0);
    let slot_a = get5(b"alpha.example.com", b"/v1/alpha", b"x-req-id", b"aaa-001");
    let slot_b = get5(b"beta.example.com", b"/v1/beta", b"x-req-id", b"bbb-001");
    // Admit both slot_a and slot_b into the decoder block cache.
    for _ in 0..3 {
        rt_decode(&mut enc, &mut dec, &mut sc, &slot_a);
        assert_scratch_eq(&sc, &slot_a);
    }
    for _ in 0..3 {
        rt_decode(&mut enc, &mut dec, &mut sc, &slot_b);
        assert_scratch_eq(&sc, &slot_b);
    }
    // Re-decode slot_a so scratch.block_stamp == slot_a.stamp.
    rt_decode(&mut enc, &mut dec, &mut sc, &slot_a);
    assert_scratch_eq(&sc, &slot_a);

    // Now decode a varied-tail variant of slot_b whose value exceeds FIELD_BLOCK_INLINE_BUF (384B),
    // forcing try_decode_varied_at to overwrite parts.buf/parts.headers from slot_b and then abort (Ok(false)).
    let huge_val = vec![b'z'; 420];
    let slot_b_overflow = get5(b"beta.example.com", b"/v1/beta", b"x-req-id", &huge_val);
    rt_decode(&mut enc, &mut dec, &mut sc, &slot_b_overflow);
    assert_scratch_eq(&sc, &slot_b_overflow);

    // Immediately decode a varied-tail variant of slot_a AND exact slot_a: must never observe slot_b data.
    let slot_a_varied = get5(b"alpha.example.com", b"/v1/alpha", b"x-req-id", b"aaa-002");
    rt_decode(&mut enc, &mut dec, &mut sc, &slot_a_varied);
    assert_scratch_eq(&sc, &slot_a_varied);
    rt_decode(&mut enc, &mut dec, &mut sc, &slot_a);
    assert_scratch_eq(&sc, &slot_a);

    // Also test abort when max_header_list_size is exceeded inside try_decode_varied_at / try_decode_tail_fast:
    // scratch must be cleared so subsequent slot_a decode does not skip copying.
    let slot_b_med = get5(b"beta.example.com", b"/v1/beta", b"x-req-id", b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let wire_b_med = enc_headers(&slot_b_med, 0);
    assert_eq!(dec.decode_into(&wire_b_med, &mut sc, 210), Err(H2Error::HeaderListTooLarge));
    rt_decode(&mut enc, &mut dec, &mut sc, &slot_a_varied);
    assert_scratch_eq(&sc, &slot_a_varied);
    rt_decode(&mut enc, &mut dec, &mut sc, &slot_a);
    assert_scratch_eq(&sc, &slot_a);
}

#[test]
fn hpack_p1_alternating_8_blocks_lifted_browser_caps_and_outbound_headermap() {
    let sec = SecureConfig::new();
    // 1. 8 alternating blocks through HpackEncoder, HpackDecoder, and H2Connection::feed_frame
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false));
    let mut cli = H2Connection::new(H2Config::new().with_role(marbhttp_h2::H2Role::Client).with_require_preface(false));
    let mut wire = Vec::new();
    for round in 0..4u32 {
        for idx in 0..8u32 {
            let auth = format!("svc-{idx}.example.com");
            let path = format!("/v1/resource/{idx}/items");
            let route = format!("route-{idx}");
            let hdrs = get5(auth.as_bytes(), path.as_bytes(), b"x-route", route.as_bytes());
            rt_decode(&mut enc, &mut dec, &mut sc, &hdrs);
            assert_scratch_eq(&sc, &hdrs);
            wire.clear();
            let sid = cli.send_request(&hdrs, true, &mut wire).unwrap();
            let (H2Event::RequestHeaders { stream_id, head, end_stream: true }, _) = srv.feed_frame(&wire).unwrap() else {
                panic!("expected RequestHeaders at round={round} idx={idx}");
            };
            assert_eq!((stream_id, head.authority(srv.header_scratch()), head.path(srv.header_scratch())), (sid, Some(auth.as_bytes()), Some(path.as_bytes())));
        }
    }

    // 2. Realistic browser/API headers (>12 headers, >384B decoded, >16B names, >48B values)
    let ua = b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36";
    let cookie = b"session_id=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U; theme=dark";
    let authz = b"Bearer eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleS0xIn0.eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5jb20iLCJzdWIiOiJ1c2VyLTQyIn0.sig";
    let browser_hdrs: &[(&[u8], &[u8])] = &[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"app.example.com"),
        (b":path", b"/api/v2/dashboard/summary?org=acme&include=metrics,alerts,billing"),
        (b"user-agent", ua),
        (b"accept", b"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"),
        (b"accept-language", b"en-US,en;q=0.9,de;q=0.8"),
        (b"accept-encoding", b"gzip, deflate, br, zstd"),
        (b"cookie", cookie),
        (b"authorization", authz),
        (b"if-modified-since", b"Wed, 21 Oct 2015 07:28:00 GMT"),
        (b"cache-control", b"max-age=0"),
        (b"sec-fetch-dest", b"document"),
        (b"sec-fetch-mode", b"navigate"),
        (b"sec-fetch-site", b"same-origin"),
        (b"x-forwarded-proto-custom", b"https"),
    ];
    let (mut benc, mut bdec, mut bsc) = enc_dec_sc(4096);
    for _ in 0..4 {
        let w = rt_decode(&mut benc, &mut bdec, &mut bsc, browser_hdrs);
        assert!(!w.is_empty());
        assert_scratch_eq(&bsc, browser_hdrs);
        let head = validate_h2_request(&bsc, &sec).unwrap();
        assert_eq!(head.authority(&bsc), Some(b"app.example.com".as_slice()));
    }

    // 3. Outbound H2Connection::send_request_head & send_response_head (HeaderMap warm direct + block cache)
    let mut hm_req = HeaderMap::new();
    for &(k, v) in &browser_hdrs[4..] {
        hm_req.append(k, v).unwrap();
    }
    let req_head = RequestHead::new(b"GET", b"/api/v2/dashboard/summary?org=acme&include=metrics,alerts,billing").unwrap().with_headers(hm_req);
    let mut hm_resp = HeaderMap::new();
    hm_resp.append(b"content-type", b"application/json; charset=utf-8").unwrap();
    hm_resp.append(b"cache-control", b"private, max-age=60, must-revalidate").unwrap();
    hm_resp.append(b"etag", b"\"v2-9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\"").unwrap();
    hm_resp.append(b"x-request-trace-id", b"trace-0192837465abcdef-9988776655443322").unwrap();
    let resp_head = ResponseHead::new(200).unwrap().with_headers(hm_resp);

    let mut c2 = H2Connection::new(H2Config::new().with_role(marbhttp_h2::H2Role::Client).with_require_preface(false));
    let mut s2 = H2Connection::new(H2Config::new().with_require_preface(false));
    for _ in 0..4 {
        wire.clear();
        let sid = c2.send_request_head(&req_head, b"https", Some(b"app.example.com"), true, &mut wire).unwrap();
        let (H2Event::RequestHeaders { stream_id, head, end_stream: true }, _) = s2.feed_frame(&wire).unwrap() else {
            panic!("expected RequestHeaders");
        };
        assert_eq!((stream_id, head.authority(s2.header_scratch()), head.header_count), (sid, Some(b"app.example.com".as_slice()), browser_hdrs.len()));

        wire.clear();
        s2.send_response_head(sid, &resp_head, true, &mut wire).unwrap();
        let (H2Event::Response { stream_id: rsid, head: rhead, end_stream: true }, _) = c2.feed_frame(&wire).unwrap() else {
            panic!("expected Response");
        };
        assert_eq!((rsid, rhead.status, rhead.header_count), (sid, 200, 5));
    }

    // 4. Cached outbound block still enforces peer SETTINGS_MAX_HEADER_LIST_SIZE if peer lowers it
    let mut settings_wire = Vec::new();
    encode_settings(&[Setting { id: SettingId::MaxHeaderListSize, value: 128 }], &mut settings_wire).unwrap();
    c2.feed_frame(&settings_wire).unwrap();
    wire.clear();
    assert_eq!(c2.send_request_head(&req_head, b"https", Some(b"app.example.com"), true, &mut wire), Err(H2Error::HeaderListTooLarge));
    assert!(wire.is_empty());
}

#[test]
fn hpack_header_map_sensitive_never_indexed_direct_and_inbound_redaction() {
    let mut map = HeaderMap::new();
    map.append(b"accept", b"application/json").unwrap();
    map.append_sensitive(b"x-api-secret", b"sk-live-secret-987654").unwrap();
    map.append_sensitive(b"X-Session-Secret", b"sess-secret-abcdef").unwrap();
    map.append(b"x-public-tag", b"public-value-123").unwrap();

    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);

    // SliceSink overflow rolls back cleanly without mutating dynamic table.
    let mut tiny = [0u8; 8];
    let mut tiny_sink = SliceSink::new(&mut tiny);
    assert_eq!(enc.encode_header_map_into_sink(&map, &mut tiny_sink), Err(SinkOverflow));
    assert!(tiny_sink.as_slice().is_empty());
    assert_eq!(enc.dynamic_table().len(), 0);

    for _ in 0..3 {
        let mut wire = Vec::new();
        enc.encode_header_map(&map, &mut wire);

        // Dynamic table must never store sensitive headers.
        for i in 0..enc.dynamic_table().len() {
            let (k, _) = enc.dynamic_table().get(i).unwrap();
            assert_ne!(k, b"x-api-secret");
            assert_ne!(k, b"x-session-secret");
        }

        dec.decode_into(&wire, &mut sc, 65_536).unwrap();
        assert_eq!(sc.len(), 4);
        assert_eq!(sc.get(0), Some((b"accept".as_slice(), b"application/json".as_slice())));
        assert!(!sc.is_never_indexed(0));
        assert_eq!(sc.get(1), Some((b"x-api-secret".as_slice(), b"sk-live-secret-987654".as_slice())));
        assert!(sc.is_never_indexed(1));
        assert_eq!(sc.get(2), Some((b"x-session-secret".as_slice(), b"sess-secret-abcdef".as_slice())));
        assert!(sc.is_never_indexed(2));
        assert_eq!(sc.get(3), Some((b"x-public-tag".as_slice(), b"public-value-123".as_slice())));
        assert!(!sc.is_never_indexed(3));

        for decoded_map in [sc.to_header_map().unwrap(), sc.to_header_map_with_seed(0xCAFE_BABE_1234_5678).unwrap()] {
            assert!(decoded_map.is_sensitive(b"x-api-secret"));
            assert!(decoded_map.is_sensitive(b"x-session-secret"));
            assert!(!decoded_map.is_sensitive(b"x-public-tag"));
            assert!(!decoded_map.is_sensitive(b"accept"));
            assert_eq!(decoded_map.get(b"x-api-secret"), Some(b"sk-live-secret-987654".as_slice()));
            let dbg = format!("{decoded_map:?}");
            assert!(!dbg.contains("sk-live-secret-987654"), "Debug leaked x-api-secret: {dbg}");
            assert!(!dbg.contains("sess-secret-abcdef"), "Debug leaked x-session-secret: {dbg}");
            assert!(dbg.contains("public-value-123"), "Debug should show non-sensitive value: {dbg}");
        }
    }
}

#[test]
fn hpack_outbound_send_head_preserves_custom_sensitive_across_cache_and_isolation() {
    let mut cli = H2Connection::new_client(H2Config::new().with_require_preface(false));
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false));

    let mut sens_req_hm = HeaderMap::new();
    sens_req_hm.append_sensitive(b"x-api-secret", b"super-secret-key-999").unwrap();
    sens_req_hm.append_sensitive(b"X-Custom-Token", b"tok-secret-777").unwrap();
    sens_req_hm.append(b"x-tenant", b"acme").unwrap();
    let sens_req_head = RequestHead::new(b"GET", b"/v1/secrets").unwrap().with_headers(sens_req_hm);

    let mut sens_resp_hm = HeaderMap::new();
    sens_resp_hm.append_sensitive(b"x-response-secret", b"resp-secret-555").unwrap();
    sens_resp_hm.append(b"content-type", b"application/json").unwrap();
    let sens_resp_head = ResponseHead::new(200).unwrap().with_headers(sens_resp_hm);

    let mut wire = Vec::new();

    // Exercise cold, warm-direct, and EncCache block-cache hit paths (5 rounds).
    for round in 0..5 {
        wire.clear();
        let sid = cli.send_request_head(&sens_req_head, b"https", Some(b"sec.example"), true, &mut wire).unwrap();
        let (H2Event::RequestHeaders { stream_id, end_stream: true, .. }, _) = srv.feed_frame(&wire).unwrap() else {
            panic!("expected RequestHeaders at round {round}");
        };
        assert_eq!(stream_id, sid);

        let sc = srv.header_scratch();
        let mut saw_api_secret = false;
        let mut saw_custom_tok = false;
        for (i, (k, v)) in sc.iter().enumerate() {
            if k == b"x-api-secret" {
                assert_eq!(v, b"super-secret-key-999");
                assert!(sc.is_never_indexed(i), "x-api-secret lost Never-Indexed at round {round}");
                saw_api_secret = true;
            } else if k == b"x-custom-token" {
                assert_eq!(v, b"tok-secret-777");
                assert!(sc.is_never_indexed(i), "x-custom-token lost Never-Indexed at round {round}");
                saw_custom_tok = true;
            } else if k == b"x-tenant" {
                assert!(!sc.is_never_indexed(i));
            }
        }
        assert!(saw_api_secret && saw_custom_tok);
        let req_map = sc.to_header_map().unwrap();
        assert!(req_map.is_sensitive(b"x-api-secret"));
        assert!(req_map.is_sensitive(b"x-custom-token"));
        assert!(!req_map.is_sensitive(b"x-tenant"));
        let req_dbg = format!("{req_map:?}");
        assert!(!req_dbg.contains("super-secret-key-999") && !req_dbg.contains("tok-secret-777"));

        wire.clear();
        srv.send_response_head(sid, &sens_resp_head, true, &mut wire).unwrap();
        let (H2Event::Response { stream_id: rsid, head, end_stream: true }, _) = cli.feed_frame(&wire).unwrap() else {
            panic!("expected Response at round {round}");
        };
        assert_eq!((rsid, head.status), (sid, 200));
        let rsc = cli.header_scratch();
        let idx = rsc.iter().position(|(k, _)| k == b"x-response-secret").unwrap();
        assert!(rsc.is_never_indexed(idx), "x-response-secret lost Never-Indexed at round {round}");
        let resp_map = rsc.to_header_map().unwrap();
        assert!(resp_map.is_sensitive(b"x-response-secret"));
        assert!(!format!("{resp_map:?}").contains("resp-secret-555"));
    }

    // Cache isolation: send a non-sensitive HeaderMap with the exact same name/value,
    // plus raw Pairs via send_request, then re-send the sensitive RequestHead.
    let mut plain_req_hm = HeaderMap::new();
    plain_req_hm.append(b"x-api-secret", b"super-secret-key-999").unwrap();
    plain_req_hm.append(b"x-custom-token", b"tok-secret-777").unwrap();
    plain_req_hm.append(b"x-tenant", b"acme").unwrap();
    let plain_req_head = RequestHead::new(b"GET", b"/v1/secrets").unwrap().with_headers(plain_req_hm);

    for _ in 0..3 {
        wire.clear();
        cli.send_request_head(&plain_req_head, b"https", Some(b"sec.example"), true, &mut wire).unwrap();
        srv.feed_frame(&wire).unwrap();
        let idx = srv.header_scratch().iter().position(|(k, _)| k == b"x-api-secret").unwrap();
        assert!(!srv.header_scratch().is_never_indexed(idx), "non-sensitive Head collided with sensitive cache slot");
    }

    // Raw Pairs with the exact same fields must also not collide with the sensitive cache slot.
    let raw_pairs: &[(&[u8], &[u8])] = &[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"sec.example"),
        (b":path", b"/v1/secrets"),
        (b"x-api-secret", b"super-secret-key-999"),
        (b"x-custom-token", b"tok-secret-777"),
        (b"x-tenant", b"acme"),
    ];
    wire.clear();
    cli.send_request(raw_pairs, true, &mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();
    let idx = srv.header_scratch().iter().position(|(k, _)| k == b"x-api-secret").unwrap();
    assert!(!srv.header_scratch().is_never_indexed(idx), "raw Pairs collided with sensitive cache slot");

    // Re-send sensitive RequestHead AFTER (x-api-secret, super-secret-key-999) is in the dynamic table:
    // it MUST still encode as Never-Indexed (0x10) and never reference the dynamic table entry.
    for _ in 0..3 {
        wire.clear();
        cli.send_request_head(&sens_req_head, b"https", Some(b"sec.example"), true, &mut wire).unwrap();
        srv.feed_frame(&wire).unwrap();
        let sc = srv.header_scratch();
        let idx_api = sc.iter().position(|(k, _)| k == b"x-api-secret").unwrap();
        let idx_tok = sc.iter().position(|(k, _)| k == b"x-custom-token").unwrap();
        assert!(sc.is_never_indexed(idx_api), "sensitive header reused dynamic table entry");
        assert!(sc.is_never_indexed(idx_tok), "sensitive token reused dynamic table entry");
        let map = sc.to_header_map().unwrap();
        assert!(map.is_sensitive(b"x-api-secret") && map.is_sensitive(b"x-custom-token"));
    }
}
