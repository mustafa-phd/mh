//! Consolidated HPACK, Huffman, dynamic-table, and header validation regression tests.

mod common;

use common::{enc_headers, hdr_f};
use marbhttp_h2::{
    encode_int, huffman_encode_into, validate_h2_request, validate_h2_trailers, DynamicTable, H2Config, H2Connection, H2Error, H2Event, HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, RequestMethod,
};
use marbhttp_header_secure::{SecureConfig, SecureError};

fn decode_req(block: &[u8]) -> HeaderBlockScratch {
    let (mut dec, mut sc) = (HpackDecoder::default(), HeaderBlockScratch::new());
    dec.decode_into(block, &mut sc, 65_536).unwrap();
    sc
}

fn build_huffman_authority_block(authority: &[u8], indexed: bool) -> Vec<u8> {
    let (mut block, mut huff) = (vec![0x82, 0x87, 0x84, if indexed { 0x41 } else { 0x01 }], Vec::new());
    huffman_encode_into(authority, &mut huff).unwrap();
    encode_int(huff.len(), 7, 0x80, &mut block);
    block.extend_from_slice(&huff);
    block
}

#[test]
fn hpack_encode_never_indexed_flushes_pending_dynamic_table_size_updates() {
    let (mut enc, mut dec, mut scratch, mut warm) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new());
    enc.encode_into(&[(b"x-custom-name", b"alpha-value"), (b"x-another", b"beta-value")], &mut warm);
    dec.decode_into(&warm, &mut scratch, 65_536).unwrap();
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
    let std_hdrs: &[(&[u8], &[u8])] = &[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"api.example.com"),
        (b":path", b"/v1/items?a=1"),
        (b"content-type", b"application/json"),
        (b"content-length", b"128"),
        (b"x-trace-id", b"abc123"),
    ];
    let head = validate_h2_request(&decode_req(&enc_headers(std_hdrs, 0)), &cfg).unwrap();
    assert_eq!((head.header_count, head.regular_start, head.content_length), (7, 4, Some(128)));
    let head_p =
        validate_h2_request(&decode_req(&enc_headers(&[(b":path", b"/v1/perm"), (b":authority", b"api.example.com"), (b":scheme", b"https"), (b":method", b"GET"), (b"accept", b"application/json")], 0)), &cfg).unwrap();
    assert_eq!((head_p.header_count, head_p.regular_start, head_p.content_length), (5, 4, None));
    let (mut enc, mut dec, mut sc, mut b1, mut b2) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new(), Vec::new());
    enc.encode_into(std_hdrs, &mut b1);
    enc.encode_into(std_hdrs, &mut b2);
    dec.decode_into(&b1, &mut sc, 65_536).unwrap();
    dec.decode_into(&b2, &mut sc, 65_536).unwrap();
    let head_dyn = validate_h2_request(&sc, &cfg).unwrap();
    assert_eq!((head_dyn.header_count, head_dyn.content_length), (7, Some(128)));
    let mut many: Vec<(&[u8], &[u8])> = vec![(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/many")];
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
    let bad_auth: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"bad_host:99999"), (b":path", b"/ok")];
    let (mut enc_b, mut dec_b, mut sc, mut bb1, mut bb2) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new(), Vec::new());
    enc_b.encode_into(bad_auth, &mut bb1);
    enc_b.encode_into(bad_auth, &mut bb2);
    for b in [&bb1, &bb2] {
        dec_b.decode_into(b, &mut sc, 65_536).unwrap();
        assert_eq!(validate_h2_request(&sc, &cfg), Err(H2Error::HeaderSecurity(SecureError::MalformedHost)));
    }
    type HdrList<'a> = &'a [(&'a [u8], &'a [u8])];
    let invalid_cases: &[(HdrList<'_>, H2Error)] = &[
        (&[(b":method", b"GET"), (b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/")], H2Error::InvalidPseudoHeader),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b"x-a", b"1"), (b":path", b"/")], H2Error::InvalidPseudoHeader),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"//evil")], H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)),
        (&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"content-length", b"1"), (b"content-length", b"1")], H2Error::HeaderSecurity(SecureError::DuplicateContentLength)),
        (&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"content-length", b"abc")], H2Error::HeaderSecurity(SecureError::MalformedContentLength)),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"host", b"b.com")], H2Error::HeaderSecurity(SecureError::HostAuthorityMismatch)),
    ];
    for &(case, exp) in invalid_cases {
        assert_eq!(validate_h2_request(&decode_req(&enc_headers(case, 0)), &cfg), Err(exp));
    }
    let std_hdrs: &[(&[u8], &[u8])] = &[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"api.example.com"),
        (b":path", b"/v1/items?a=1"),
        (b"content-type", b"application/json"),
        (b"content-length", b"128"),
        (b"x-trace-id", b"abc123"),
    ];
    let sc_std = decode_req(&enc_headers(std_hdrs, 0));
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
            let (mut enc, mut dec, mut sc, mut buf) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new());
            enc.encode_header_with_mode(name, val, mode, &mut buf);
            dec.decode_into(&buf, &mut sc, 65_536).unwrap();
            assert_eq!((buf[0] & 0xF0, enc.dynamic_table().is_empty(), sc.get(0), sc.is_never_indexed(0)), (0x10, true, Some((name, val)), true));
        }
    }
    let (mut enc, mut dec, mut sc, mut buf) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new());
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
    let (mut dec, mut sc, mut enc, mut b1) = (HpackDecoder::default(), HeaderBlockScratch::new(), HpackEncoder::new(0), Vec::new());
    enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"first.example.com"), (b":path", b"/"), (b"x-fwd", b"shared.example.com")], &mut b1);
    dec.decode_into(&b1, &mut sc, 65_536).unwrap();
    assert!(validate_h2_request(&sc, &cfg).is_ok());
    dec.decode_into(&build_huffman_authority_block(b"shared.example.com", false), &mut sc, 65_536).unwrap();
    assert!(validate_h2_request(&sc, &cfg).is_ok());
}

#[test]
fn inbound_and_outbound_reject_same_underscore_obfuscated_framing_headers() {
    let (relaxed, strict) = (SecureConfig::new().with_strict_no_underscores(false), SecureConfig::new());
    for &hdr in &[b"content_length".as_slice(), b"transfer_encoding", b"proxy_connection", b"keep_alive", b"content__length", b"transfer__encoding", b"connection_", b"upgrade_"] {
        for cfg in [&relaxed, &strict] {
            let sc_in = decode_req(&enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (hdr, b"1")], 0));
            let (mut cli, mut out) = (H2Connection::new_client(H2Config::new().with_require_preface(false).with_header_security(*cfg)), Vec::new());
            let out_res = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (hdr, b"1")], true, &mut out);
            assert_eq!(
                (validate_h2_request(&sc_in, cfg).unwrap_err(), out_res.unwrap_err(), out.is_empty()),
                (H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName), H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName), true)
            );
        }
    }
    assert!(validate_h2_request(&decode_req(&enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (b"x_custom", b"1")], 0)), &relaxed).is_ok());
    let (mut cli_ok, mut out_ok) = (H2Connection::new_client(H2Config::new().with_require_preface(false).with_header_security(relaxed)), Vec::new());
    assert!(cli_ok.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (b"x_custom", b"1")], true, &mut out_ok).is_ok());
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
        let (mut b, val) = (Vec::new(), format!("val-{i:04}-abcdef012345"));
        enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/"), (b"x-k", val.as_bytes())], &mut b);
        dec.decode_into(&b, &mut scratch, 65_536).unwrap();
        assert_eq!(scratch.get(4), Some((&b"x-k"[..], val.as_bytes())));
    }
    let bad_blk = enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"bad host!"), (b":path", b"/")], 0);
    for _ in 0..2 {
        dec.decode_into(&bad_blk, &mut scratch, 65_536).unwrap();
        assert_eq!(validate_h2_request(&scratch, &cfg), Err(H2Error::HeaderSecurity(SecureError::MalformedHost)));
    }
}

#[test]
fn hpack_warm_encoder_static_non_pseudo_exact_and_direct_string_encoding() {
    let (mut enc, mut dec, mut scratch, mut b1, mut b2) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new(), Vec::new());
    let warm: &[(&[u8], &[u8])] =
        &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cdn.example.com"), (b":path", b"/assets/app.js"), (b"accept-encoding", b"gzip, deflate"), (b"etag", b""), (b"x-custom", b"warm-value-12345")];
    enc.encode_into(warm, &mut b1);
    dec.decode_into(&b1, &mut scratch, 65_536).unwrap();
    enc.encode_into(warm, &mut b2);
    assert_eq!((b2.len(), b2[4], b2[5]), (warm.len(), 0x80 | 16, 0x80 | 34));
    dec.decode_into(&b2, &mut scratch, 65_536).unwrap();
    for (i, &(n, v)) in warm.iter().enumerate() {
        assert_eq!(scratch.get(i), Some((n, v)));
    }
    let (exp_val, comp_val, long_comp, long_exp): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) =
        ((0..40).map(|i| b'!' + (i % 15)).collect(), b"application/json; charset=utf-8".to_vec(), vec![b'a'; 200], (0..180).map(|i| b'!' + (i % 15)).collect());
    let edge_hdrs: &[(&[u8], &[u8])] = &[(b"x-exp", &exp_val), (b"x-comp", &comp_val), (b"x-long-comp", &long_comp), (b"x-long-exp", &long_exp)];
    let mut b3 = Vec::new();
    enc.encode_into(edge_hdrs, &mut b3);
    dec.decode_into(&b3, &mut scratch, 65_536).unwrap();
    for (i, &(n, v)) in edge_hdrs.iter().enumerate() {
        assert_eq!(scratch.get(i), Some((n, v)));
    }
    let (mut enc_small, mut dec_small) = (HpackEncoder::new(512), HpackDecoder::new(512));
    for round in 0..32u32 {
        let (v, mut blk) = (format!("round-value-{round:04}-padding-bytes"), Vec::new());
        enc_small.encode_into(&[(b"x-round", v.as_bytes()), (b"x-fixed", b"stays-or-rebuilds")], &mut blk);
        dec_small.decode_into(&blk, &mut scratch, 65_536).unwrap();
        assert_eq!((scratch.get(0), scratch.get(1)), (Some((&b"x-round"[..], v.as_bytes())), Some((&b"x-fixed"[..], &b"stays-or-rebuilds"[..]))));
    }
}

#[test]
fn compact_huff_cache_and_dyn_decode_eviction_preserve_validation_provenance() {
    let (sec, mut enc, mut dec, mut sc) = (SecureConfig::new(), HpackEncoder::new(256), HpackDecoder::new(256), HeaderBlockScratch::new());
    for i in 0..80u32 {
        let (auth, path, custom, mut blk) = (format!("svc-{i:03}.example.com:8443"), format!("/api/v1/items/{i}?filter=active&page={}", i % 7), format!("val-{i:03}"), Vec::new());
        enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", auth.as_bytes()), (b":path", path.as_bytes()), (b"x-item", custom.as_bytes())], &mut blk);
        dec.decode_into(&blk, &mut sc, 65_536).unwrap();
        assert_eq!((validate_h2_request(&sc, &sec).unwrap().header_count, sc.get(2), sc.get(3)), (5, Some((&b":authority"[..], auth.as_bytes())), Some((&b":path"[..], path.as_bytes()))));
    }
    let (mut raw_enc, mut raw_dec, mut b1, mut b2) = (HpackEncoder::new(4096), HpackDecoder::new(4096), Vec::new(), Vec::new());
    raw_enc.set_use_huffman(false);
    let bad: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"bad host:80"), (b":path", b"/ok?x=1")];
    raw_enc.encode_into(bad, &mut b1);
    raw_enc.encode_into(bad, &mut b2);
    for b in [&b1, &b2] {
        raw_dec.decode_into(b, &mut sc, 65_536).unwrap();
        assert_eq!(validate_h2_request(&sc, &sec), Err(H2Error::HeaderSecurity(SecureError::MalformedHost)));
    }
}

#[test]
fn hpack_inline_provenance_poisoning_blocked_across_static_and_large_blocks() {
    let mut dec = HpackDecoder::new(0);
    let mut scratch = HeaderBlockScratch::new();
    let cfg = SecureConfig::new();

    // 1. Decode a >16-header benign block to set high provenance bits (indices 16..20).
    let mut benign_owned: Vec<(Vec<u8>, Vec<u8>)> =
        vec![(b":method".to_vec(), b"GET".to_vec()), (b":scheme".to_vec(), b"https".to_vec()), (b":authority".to_vec(), b"example.com".to_vec()), (b":path".to_vec(), b"/ok".to_vec())];
    for i in 0..16u8 {
        benign_owned.push((format!("x-hdr-{i:02}").into_bytes(), format!("val-{i:02}").into_bytes()));
    }
    let benign_pairs: Vec<(&[u8], &[u8])> = benign_owned.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    let benign_wire = enc_headers(&benign_pairs, 0);
    dec.decode_into(&benign_wire, &mut scratch, 65_536).unwrap();
    assert!(validate_h2_request(&scratch, &cfg).is_ok());

    // 2. Decode a short static-only block (exercises static fast path in decode_into).
    let static_wire = [0x82u8, 0x87, 0x84];
    dec.decode_into(&static_wire, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), 3);

    // 3. Decode an adversarial >16-header block with forbidden `connection` header at index 17.
    let mut smuggle_owned = benign_owned.clone();
    smuggle_owned[17] = (b"connection".to_vec(), b"keep-alive".to_vec());
    let smuggle_pairs: Vec<(&[u8], &[u8])> = smuggle_owned.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    let smuggle_wire = enc_headers(&smuggle_pairs, 0);
    dec.decode_into(&smuggle_wire, &mut scratch, 65_536).unwrap();
    assert_eq!(validate_h2_request(&scratch, &cfg), Err(H2Error::ForbiddenHeader), "forbidden header at index 17 must be rejected even after >16 -> static fast path");

    // 4. Repeat with CRLF injection in header value at index 18.
    dec.decode_into(&benign_wire, &mut scratch, 65_536).unwrap();
    dec.decode_into(&static_wire, &mut scratch, 65_536).unwrap();
    let mut crlf_owned = benign_owned;
    crlf_owned[18] = (b"x-inject".to_vec(), b"foo\r\nX-Evil: 1".to_vec());
    let crlf_pairs: Vec<(&[u8], &[u8])> = crlf_owned.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    let crlf_wire = enc_headers(&crlf_pairs, 0);
    dec.decode_into(&crlf_wire, &mut scratch, 65_536).unwrap();
    assert_eq!(validate_h2_request(&scratch, &cfg), Err(H2Error::InvalidHeaderValue), "CRLF header value at index 18 must be rejected");
}

#[test]
fn lit_cache_boundary_total_33_to_64_never_panics() {
    let mut enc = HpackEncoder::new(0);
    enc.set_use_huffman(false);
    let mut dec = HpackDecoder::new(0);
    let mut scratch = HeaderBlockScratch::new();

    // First prime LitCache with a 44-byte literal (name 8B + value 36B = 44B, wire <= 48B).
    let long_name = b"x-cached";
    let long_val = b"0123456789abcdef0123456789abcdef0123";
    let mut prime_wire = Vec::new();
    enc.encode_into(&[(long_name.as_slice(), long_val.as_slice())], &mut prime_wire);
    dec.decode_into(&prime_wire, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.get(0), Some((long_name.as_slice(), long_val.as_slice())));

    // Now build a block whose preceding headers put bpos at ~480 bytes, then append the cached 44B literal.
    let mut filler: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for i in 0..10u8 {
        filler.push((format!("x-pad-{i:02}").into_bytes(), vec![b'a' + i; 40]));
    }
    filler.push((long_name.to_vec(), long_val.to_vec()));
    let pairs: Vec<(&[u8], &[u8])> = filler.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    let mut boundary_wire = Vec::new();
    enc.encode_into(&pairs, &mut boundary_wire);

    // Must decode cleanly across repeated calls without OOB panic in LitCache hit path.
    for _ in 0..3 {
        dec.decode_into(&boundary_wire, &mut scratch, 65_536).unwrap();
        assert_eq!(scratch.len(), pairs.len());
        assert_eq!(scratch.get(pairs.len() - 1), Some((long_name.as_slice(), long_val.as_slice())));
    }
}

#[test]
fn hashdos_encoder_and_stream_table_stay_bounded_and_correct() {
    let mut enc = HpackEncoder::new(65_536);
    let mut dec = HpackDecoder::new(65_536);
    let mut scratch = HeaderBlockScratch::new();

    // Many adversarial headers sharing prefix/suffix bytes to stress interior-byte seeded hashing.
    let owned: Vec<(Vec<u8>, Vec<u8>)> = (0..300u16).map(|i| (format!("x-aaaa-{i:04}-zzzz").into_bytes(), format!("v-aaaa-{i:04}-zzzz").into_bytes())).collect();
    let pairs: Vec<(&[u8], &[u8])> = owned.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();

    let mut wire1 = Vec::new();
    enc.encode_into(&pairs, &mut wire1);
    dec.decode_into(&wire1, &mut scratch, 131_072).unwrap();
    assert_eq!(scratch.len(), 300);

    let mut wire2 = Vec::new();
    enc.encode_into(&pairs, &mut wire2);
    assert!(wire2.len() < wire1.len() / 2, "warm dynamic lookup should compress repeated block");
    dec.decode_into(&wire2, &mut scratch, 131_072).unwrap();
    assert_eq!(scratch.iter().collect::<Vec<_>>(), pairs);
}

#[test]
fn hpack_encoder_compaction_repeated_names_and_wide_dyn_index_roundtrip() {
    // Small table (1024 B) forces frequent arena compactions and evictions with repeated names.
    let mut enc = HpackEncoder::new(1024);
    let mut dec = HpackDecoder::new(1024);
    let mut scratch = HeaderBlockScratch::new();
    let mut buf = Vec::new();

    for i in 0..1_500u32 {
        let path = format!("/v1/items/{i}?page={}", i % 17);
        let req_id = format!("req-{i:08x}");
        let trace = format!("trace-{:016x}", (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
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
        assert_eq!(scratch.len(), headers.len());
        for (idx, &(k, v)) in headers.iter().enumerate() {
            assert_eq!(scratch.get(idx), Some((k, v)));
        }
    }

    // Large table (16 KiB) with > 70 resident dynamic entries exercises multi-byte indexed hits
    // (didx >= 127) inside encode_warm_dyn_miss.
    let mut big_enc = HpackEncoder::new(16_384);
    let mut big_dec = HpackDecoder::new(16_384);
    let mut pairs: Vec<(String, String)> = Vec::new();
    for i in 0..90u32 {
        pairs.push((format!("x-hdr-{i:02}"), format!("val-{i:04}")));
    }
    let refs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
    // Cold pass inserts all 90 entries (so oldest entries have dynamic index >= 62 + 65 = 127).
    buf.clear();
    big_enc.encode_into(&refs, &mut buf);
    big_dec.decode_into(&buf, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), refs.len());
    // Warm pass hits both single-byte (<127) and multi-byte (>=127) dynamic indices.
    let mut warm_buf = Vec::new();
    big_enc.encode_into(&refs, &mut warm_buf);
    assert!(warm_buf.len() < buf.len() / 2);
    big_dec.decode_into(&warm_buf, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), refs.len());
    for (idx, &(k, v)) in refs.iter().enumerate() {
        assert_eq!(scratch.get(idx), Some((k, v)));
    }
}

#[test]
fn hpack_decode_mixed_literal_before_dynamic_indexed() {
    let (mut enc, mut dec, mut scratch, sec_cfg) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), SecureConfig::new());
    let mut warm = Vec::new();
    enc.encode_into(&[(b":authority", b"svc.example.com"), (b"user-agent", b"ua/1.0"), (b"accept", b"application/json"), (b"x-region", b"us-west-2")], &mut warm);
    dec.decode_into(&warm, &mut scratch, 65_536).unwrap();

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
    let (mut enc, mut dec, mut scratch, sec_cfg) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), SecureConfig::new());
    let mut wide_hdrs: Vec<(String, String, IndexingMode)> = vec![
        (":method".into(), "POST".into(), IndexingMode::Indexed),
        (":scheme".into(), "https".into(), IndexingMode::Indexed),
        (":authority".into(), "svc.example.com".into(), IndexingMode::Indexed),
        (":path".into(), "/v2/wide".into(), IndexingMode::WithoutIndexing),
    ];
    for i in 0..16 {
        wide_hdrs.push((format!("x-f-{i:02}"), format!("v-{i:02}"), IndexingMode::WithoutIndexing));
    }
    wide_hdrs.push(("content-length".into(), "128".into(), IndexingMode::WithoutIndexing));
    wide_hdrs.push(("x-extra-1".into(), "ok".into(), IndexingMode::WithoutIndexing));
    wide_hdrs.push(("x-secret".into(), "top-secret".into(), IndexingMode::NeverIndexed));
    wide_hdrs.push(("x-extra-2".into(), "done".into(), IndexingMode::WithoutIndexing));

    let wide_refs: Vec<(&[u8], &[u8], IndexingMode)> = wide_hdrs.iter().map(|(k, v, m)| (k.as_bytes(), v.as_bytes(), *m)).collect();
    let mut wide_wire = Vec::new();
    enc.encode_headers_with_modes(&wide_refs, &mut wide_wire);
    dec.decode_into(&wide_wire, &mut scratch, 65_536).unwrap();
    assert_eq!((scratch.len(), scratch.is_never_indexed(22), scratch.is_never_indexed(21)), (24, true, false));
    let head = validate_h2_request(&scratch, &sec_cfg).unwrap();
    assert_eq!((head.header_count, head.content_length), (24, Some(128)));

    let mut bad_wide = wide_refs[..18].to_vec();
    bad_wide.push((b"connection", b"keep-alive", IndexingMode::WithoutIndexing));
    bad_wide.push((b"x-tail", b"1", IndexingMode::WithoutIndexing));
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
        let mut enc_nod = HpackEncoder::new(0);
        enc_nod.set_use_huffman(use_huff);
        let mut dec = HpackDecoder::default();
        let mut scratch = HeaderBlockScratch::new();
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
                let mut wire = Vec::new();
                enc_nod.encode_into(&hdrs, &mut wire);
                dec.decode_into(&wire, &mut scratch, 65_536).unwrap();
                let head = validate_h2_request(&scratch, &sec_cfg).unwrap();
                assert_eq!((pass, head.header_count, head.content_length), (pass, 9, Some(64)));
                assert_eq!(head.path(&scratch), Some(paths[i].as_bytes()));
                assert_eq!(scratch.get(8), Some((b"x-request-id".as_slice(), req_ids[i].as_bytes())));
            }
        }
        // Repeated block triggers 2-hit DecCache admission and preserves exact headers.
        let mut rep = Vec::new();
        let rep_hdrs = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/healthz"), (b"accept", b"application/json")];
        enc_nod.encode_into(&rep_hdrs, &mut rep);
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
    let (mut cli, mut srv) = (H2Connection::new_client(cfg), H2Connection::new(cfg));
    let mut wire = Vec::new();
    for i in 0..64u32 {
        let path = format!("/v1/orders/{i:04}?region=us");
        let rid = format!("rid-{i:08x}");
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
        let (ev, consumed) = srv.feed_frame(&wire).unwrap();
        assert_eq!(consumed, wire.len());
        match ev {
            H2Event::RequestHeaders { stream_id, head, end_stream } => {
                assert_eq!((stream_id, end_stream, head.content_length), (sid, true, Some(0)));
                assert_eq!(head.path(srv.header_scratch()), Some(path.as_bytes()));
            }
            other => panic!("unexpected event: {other:?}"),
        }
        // Server 100-continue + 200 OK via fast path.
        wire.clear();
        srv.send_informational_response(sid, &[(b":status", b"100")], &mut wire).unwrap();
        srv.send_response(sid, &[(b":status", b"200"), (b"content-type", b"application/json"), (b"content-length", b"0")], true, &mut wire).unwrap();
        cli.close_local(sid);
        srv.close_local(sid);
    }
    // Validation failure must leave `out` untouched and keep HPACK encoder/decoder in sync.
    let mut bad_out = b"prefix".to_vec();
    assert_eq!(
        cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/ok"), (b"connection", b"keep-alive")], true, &mut bad_out),
        Err(H2Error::ForbiddenHeader)
    );
    assert_eq!(bad_out, b"prefix");
    // Tiny SliceSink overflow must roll back cleanly without corrupting HPACK state.
    let mut tiny = [0u8; 8];
    let mut sink = marbhttp_header_secure::SliceSink::new(&mut tiny);
    assert_eq!(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/after-err"), (b"x-unique", b"abc123")], true, &mut sink), Err(H2Error::BufferTooSmall));
    assert!(sink.as_slice().is_empty());
    // Subsequent valid request decodes cleanly on server, proving zero HPACK desync.
    wire.clear();
    let sid = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/sync-check"), (b"x-unique", b"abc123")], true, &mut wire).unwrap();
    let (ev, _) = srv.feed_frame(&wire).unwrap();
    match ev {
        H2Event::RequestHeaders { stream_id, head, .. } => {
            assert_eq!(stream_id, sid);
            assert_eq!(head.path(srv.header_scratch()), Some(b"/sync-check".as_slice()));
        }
        other => panic!("unexpected event after rollback: {other:?}"),
    }
}

#[test]
fn encode_into_slice_overflow_is_strictly_transactional() {
    let mut enc = HpackEncoder::default();
    let mut dec = HpackDecoder::default();
    let mut scratch = HeaderBlockScratch::new();
    let headers: &[(&[u8], &[u8])] = &[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"tx.example.com"),
        (b":path", b"/v1/items?page=2"),
        (b"x-custom-alpha", b"first-indexable-value"),
        (b"x-custom-beta", b"second-indexable-value-that-overflows-slice"),
    ];
    let mut full = Vec::new();
    enc.encode_into(headers, &mut full);
    dec.decode_into(&full, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), headers.len());

    // Now encode a fresh block with new indexable headers into a slice that overflows mid-block.
    let next_headers: &[(&[u8], &[u8])] = &[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"tx.example.com"),
        (b":path", b"/v2/overflow-check"),
        (b"x-new-indexable-1", b"should-not-commit-on-overflow"),
        (b"x-new-indexable-2", b"second-header-triggers-mid-block-overflow"),
    ];
    let (len_before, size_before) = (enc.dynamic_table().len(), enc.dynamic_table().size());
    let mut small = [0u8; 24];
    assert_eq!(enc.encode_into_slice(next_headers, &mut small), None);
    // Dynamic table must be completely unchanged after overflow.
    assert_eq!((enc.dynamic_table().len(), enc.dynamic_table().size()), (len_before, size_before));

    // A subsequent encode_into must emit wire bytes that decode cleanly with the peer decoder.
    let mut retry_wire = Vec::new();
    enc.encode_into(next_headers, &mut retry_wire);
    dec.decode_into(&retry_wire, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), next_headers.len());
    for (i, &(k, v)) in next_headers.iter().enumerate() {
        assert_eq!(scratch.get(i), Some((k, v)));
    }

    // Exact-fit tight buffer on encode_into_slice must succeed and commit dynamic table state.
    let tight_headers: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"tx.example.com"), (b":path", b"/exact-fit"), (b"x-tight-fit", b"value-commits")];
    let mut probe_enc = enc.clone();
    let mut expected_wire = Vec::new();
    probe_enc.encode_into(tight_headers, &mut expected_wire);
    let mut exact = vec![0u8; expected_wire.len()];
    assert_eq!(enc.encode_into_slice(tight_headers, &mut exact), Some(expected_wire.len()));
    assert_eq!(exact, expected_wire);
    dec.decode_into(&exact, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.get(4), Some((b"x-tight-fit".as_slice(), b"value-commits".as_slice())));
}

#[test]
fn encode_into_slice_and_encode_into_huffman_parity_for_len_ge_127() {
    let long_name_127 = vec![b'a'; 127];
    let long_val_127 = vec![b'e'; 127];
    let long_name_200: Vec<u8> = b"x-huffman-long-header-name-".iter().copied().cycle().take(200).collect();
    let long_val_300: Vec<u8> = b"https://example.com/assets/static/chunk-0123456789/".iter().copied().cycle().take(300).collect();
    let headers: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cdn.example.com"), (b":path", b"/long-huffman"), (&long_name_127, &long_val_127), (&long_name_200, &long_val_300)];

    for table_size in [0usize, 4096] {
        let (mut enc_vec, mut enc_slice) = (HpackEncoder::new(table_size), HpackEncoder::new(table_size));
        let mut vec_out = Vec::new();
        enc_vec.encode_into(headers, &mut vec_out);

        let mut slice_buf = vec![0u8; vec_out.len() + 64];
        let written = enc_slice.encode_into_slice(headers, &mut slice_buf).expect("buffer large enough");
        assert_eq!(&slice_buf[..written], vec_out.as_slice(), "Huffman parity mismatch for table_size={table_size}");
        // Verify Huffman compression actually engaged (wire output is strictly smaller than raw name+value bytes).
        assert!(written < long_name_127.len() + long_val_127.len() + long_name_200.len() + long_val_300.len());

        // Round-trip decode to confirm validity.
        let (mut dec, mut scratch) = (HpackDecoder::default(), HeaderBlockScratch::new());
        dec.decode_into(&slice_buf[..written], &mut scratch, 65_536).unwrap();
        assert_eq!(scratch.len(), headers.len());
        assert_eq!(scratch.get(4), Some((long_name_127.as_slice(), long_val_127.as_slice())));
        assert_eq!(scratch.get(5), Some((long_name_200.as_slice(), long_val_300.as_slice())));
    }
}

#[test]
fn dynamic_table_set_max_size_and_decoder_protocol_max_table_size() {
    let mut table = DynamicTable::new(256);
    assert_eq!((table.max_size(), table.len(), table.size()), (256, 0, 0));
    // Each entry: 32 + 3 + 3 = 38 bytes; 3 entries = 114 bytes.
    table.insert(b"k-1", b"v-1");
    table.insert(b"k-2", b"v-2");
    table.insert(b"k-3", b"v-3");
    assert_eq!((table.len(), table.size()), (3, 114));

    // Shrink max_size to fit only the 2 newest entries (76 <= 80 < 114).
    table.set_max_size(80);
    assert_eq!((table.max_size(), table.len(), table.size()), (80, 2, 76));
    assert_eq!(table.get(0), Some((b"k-3".as_slice(), b"v-3".as_slice())));
    assert_eq!(table.get(1), Some((b"k-2".as_slice(), b"v-2".as_slice())));
    assert_eq!(table.get(2), None);

    // Shrink to 0 evicts everything.
    table.set_max_size(0);
    assert!(table.is_empty());
    assert_eq!((table.max_size(), table.size()), (0, 0));

    // Grow back and insert a new entry.
    table.set_max_size(128);
    table.insert(b"k-4", b"v-4");
    assert_eq!((table.max_size(), table.len(), table.get(0)), (128, 1, Some((b"k-4".as_slice(), b"v-4".as_slice()))));

    // HpackDecoder::protocol_max_table_size tracks initial, reduced, and raised limits.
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

    let trials = if cfg!(debug_assertions) { 8 } else { 64 };
    for trial in 0..trials {
        let mut enc = HpackEncoder::new(65_536);
        let mut dec = HpackDecoder::new(65_536);
        let mut scratch = HeaderBlockScratch::new();

        let mut wire1 = Vec::new();
        enc.encode_into(&pairs, &mut wire1);
        dec.decode_into(&wire1, &mut scratch, 131_072).unwrap();
        assert_eq!(scratch.len(), 320, "trial {trial} cold decode length mismatch");

        let mut wire2 = Vec::new();
        enc.encode_into(&pairs, &mut wire2);
        assert!(wire2.len() < wire1.len() / 2, "trial {trial}: warm lookup failed to compress ({} vs {})", wire2.len(), wire1.len());
        dec.decode_into(&wire2, &mut scratch, 131_072).unwrap();
        assert_eq!(scratch.iter().collect::<Vec<_>>(), pairs, "trial {trial} warm decode mismatch");
    }
}

#[test]
fn dynamic_priority_header_insert_decode_and_eviction_restores_fast_path() {
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false));
    let mut enc = HpackEncoder::new(512);
    let mut blk = Vec::new();

    // 1. Insert `priority: u=1, i` into the dynamic table and decode on stream 1.
    let req_prio: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"prio.example"), (b":path", b"/p1"), (b"priority", b"u=1, i")];
    enc.encode_into(req_prio, &mut blk);
    srv.feed_frame(&hdr_f(1, true, true, &blk)).unwrap();
    assert_eq!(srv.stream_priority(1), marbhttp_h2::StreamPriority::new(1, true));

    // 2. Second request references `priority: u=1, i` via dynamic index (inline fast decode path).
    blk.clear();
    let req_prio2: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"prio.example"), (b":path", b"/p2"), (b"priority", b"u=1, i")];
    enc.encode_into(req_prio2, &mut blk);
    srv.feed_frame(&hdr_f(3, true, true, &blk)).unwrap();
    assert_eq!(srv.stream_priority(3), marbhttp_h2::StreamPriority::new(1, true));

    // 3. Evict `priority` from the dynamic table by churning larger entries, then verify subsequent requests use default priority cleanly.
    for i in 0..12u32 {
        blk.clear();
        let val = format!("eviction-padding-value-{i:04}-0123456789abcdef0123456789abcdef");
        let req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"prio.example"), (b":path", b"/evict"), (b"x-evict", val.as_bytes())];
        enc.encode_into(&req, &mut blk);
        let sid = 5 + i * 2;
        srv.feed_frame(&hdr_f(sid, true, true, &blk)).unwrap();
        assert_eq!(srv.stream_priority(sid), marbhttp_h2::StreamPriority::DEFAULT);
    }

    // 4. Re-insert a different `priority: u=5` and verify accurate tracking after eviction cycle.
    blk.clear();
    enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"prio.example"), (b":path", b"/p3"), (b"priority", b"u=5")], &mut blk);
    srv.feed_frame(&hdr_f(29, true, true, &blk)).unwrap();
    assert_eq!(srv.stream_priority(29), marbhttp_h2::StreamPriority::new(5, false));
}

#[test]
fn hpack_stale_lazy_flags_reset_across_all_decode_paths() {
    let sec_cfg = SecureConfig::new();
    let mut enc = HpackEncoder::new(4096);
    let mut dec = HpackDecoder::new(4096);
    let mut scratch = HeaderBlockScratch::new();

    // Build a 22-header request with `content-length` at index 18 (>= 16) to populate `lazy_flags` and `lazy_hi_cl`.
    let mut wide_owned: Vec<(String, String)> = vec![(":method".into(), "POST".into()), (":scheme".into(), "https".into()), (":authority".into(), "stale.example".into()), (":path".into(), "/wide".into())];
    for i in 0..14 {
        wide_owned.push((format!("x-pad-{i:02}"), format!("v-{i:02}")));
    }
    wide_owned.push(("content-length".into(), "42".into()));
    wide_owned.push(("x-tail-a".into(), "1".into()));
    wide_owned.push(("x-tail-b".into(), "2".into()));
    wide_owned.push(("x-tail-c".into(), "3".into()));
    let wide_refs: Vec<(&[u8], &[u8])> = wide_owned.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
    let mut wide_wire = Vec::new();
    enc.encode_into(&wide_refs, &mut wide_wire);
    dec.decode_into(&wide_wire, &mut scratch, 65_536).unwrap();
    assert_eq!(validate_h2_request(&scratch, &sec_cfg).unwrap().content_length, Some(42));

    // Path 1: Static-only fast path with a forbidden header (`transfer-encoding`, static index 57 = 0xb9).
    // Must reject ForbiddenHeader and must NOT panic from stale `lazy_hi_cl = 18`.
    let static_forbidden = [0x82u8, 0x87, 0x84, 0xb9]; // :method GET, :scheme https, :path /, transfer-encoding ""
    dec.decode_into(&static_forbidden, &mut scratch, 65_536).unwrap();
    assert_eq!(validate_h2_request(&scratch, &sec_cfg), Err(H2Error::ForbiddenHeader));

    // Re-dirty `lazy_flags`/`lazy_hi_cl`, then decode a valid static-only short block.
    dec.decode_into(&wide_wire, &mut scratch, 65_536).unwrap();
    assert_eq!(validate_h2_request(&scratch, &sec_cfg).unwrap().content_length, Some(42));
    let static_valid = [0x82u8, 0x87, 0x84]; // :method GET, :scheme https, :path /
    dec.decode_into(&static_valid, &mut scratch, 65_536).unwrap();
    let head_static = validate_h2_request(&scratch, &sec_cfg).unwrap();
    assert_eq!((head_static.header_count, head_static.content_length), (3, None));

    // Path 2: Cached block hit (`copy_block_slot`) with forbidden header and with valid short block.
    let mut enc_nod = HpackEncoder::new(0);
    let mut cached_forbidden_wire = Vec::new();
    enc_nod.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cache.example"), (b":path", b"/bad"), (b"connection", b"keep-alive")], &mut cached_forbidden_wire);
    let mut cached_valid_wire = Vec::new();
    enc_nod.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cache.example"), (b":path", b"/ok")], &mut cached_valid_wire);
    // Warm both blocks into the decoder block cache (2-hit admission).
    for _ in 0..3 {
        dec.decode_into(&cached_forbidden_wire, &mut scratch, 65_536).unwrap();
        assert_eq!(validate_h2_request(&scratch, &sec_cfg), Err(H2Error::ForbiddenHeader));
        dec.decode_into(&cached_valid_wire, &mut scratch, 65_536).unwrap();
        assert_eq!(validate_h2_request(&scratch, &sec_cfg).unwrap().content_length, None);
    }
    // Re-dirty `lazy_flags`/`lazy_hi_cl`, then hit cached forbidden block.
    dec.decode_into(&wide_wire, &mut scratch, 65_536).unwrap();
    dec.decode_into(&cached_forbidden_wire, &mut scratch, 65_536).unwrap();
    assert_eq!(validate_h2_request(&scratch, &sec_cfg), Err(H2Error::ForbiddenHeader));
    // Re-dirty again, then hit cached valid short block.
    dec.decode_into(&wide_wire, &mut scratch, 65_536).unwrap();
    dec.decode_into(&cached_valid_wire, &mut scratch, 65_536).unwrap();
    assert_eq!(validate_h2_request(&scratch, &sec_cfg).unwrap().content_length, None);

    // Path 3: `decode_loop_slow` (>64 headers) with forbidden header and with valid headers.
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
    let slow_cfg = SecureConfig::new().with_max_headers(128);
    assert_eq!(validate_h2_request(&scratch, &slow_cfg), Err(H2Error::ForbiddenHeader));

    // Also verify end-to-end on a reused H2Connection across streams.
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false));
    let mut wire_conn = Vec::new();
    let mut enc_conn = HpackEncoder::new(4096);
    enc_conn.encode_into(&wide_refs, &mut wire_conn);
    srv.feed_frame(&hdr_f(1, false, true, &wire_conn)).unwrap();
    assert_eq!(srv.feed_frame(&hdr_f(3, true, true, &static_forbidden)), Err(H2Error::ForbiddenHeader));
}

#[test]
fn hpack_churn_filter_admits_repeated_custom_header_on_second_hit() {
    let mut enc = HpackEncoder::new(4096);
    let mut dec = HpackDecoder::new(4096);
    let mut scratch = HeaderBlockScratch::new();

    // Seed custom header name `x-req-id` into dynamic table (1st occurrence inserts name+value).
    let mut w0 = Vec::new();
    enc.encode_into(&[(b"x-req-id", b"id-0001")], &mut w0);
    assert_eq!(enc.dynamic_table().len(), 1);

    // Varied 1-hit values for the same dynamic name must be suppressed by the churn filter (no table bloat).
    let mut w1 = Vec::new();
    let mut w2 = Vec::new();
    enc.encode_into(&[(b"x-req-id", b"id-0002")], &mut w1);
    assert_eq!(enc.dynamic_table().len(), 1);
    enc.encode_into(&[(b"x-req-id", b"id-0003")], &mut w2);
    assert_eq!(enc.dynamic_table().len(), 1);

    // Repeating `id-0003` a 2nd time matches `last_dyn_name_miss_fp` -> admitted into dynamic table.
    let mut w3 = Vec::new();
    enc.encode_into(&[(b"x-req-id", b"id-0003")], &mut w3);
    assert_eq!(enc.dynamic_table().len(), 2);

    // 3rd hit emits a 1-byte dynamic indexed representation.
    let mut w4 = Vec::new();
    enc.encode_into(&[(b"x-req-id", b"id-0003")], &mut w4);
    assert_eq!(w4.len(), 1, "3rd hit should emit 1-byte dynamic indexed representation");

    for (wire, expected) in [(&w0, b"id-0001".as_slice()), (&w1, b"id-0002"), (&w2, b"id-0003"), (&w3, b"id-0003"), (&w4, b"id-0003")] {
        dec.decode_into(wire, &mut scratch, 16_384).unwrap();
        assert_eq!(scratch.get(0), Some((b"x-req-id".as_slice(), expected)));
    }
}

#[test]
fn hpack_tx_pending_wraparound_clears_real_table_and_rolls_back_atomically() {
    use marbhttp_h2::{encode_settings, Setting, SettingId};
    use marbhttp_header_secure::SliceSink;

    // Regression test for P0 TxPendingLog desync: when a single transactional header block
    // evicts all pre-existing real dynamic entries (virt_dropped == dynamic.len()) AND then
    // evicts one or more pending entries (live_start > 0), commit_tx_log MUST clear the real
    // table before inserting the surviving pending entries.
    let cfg = H2Config::new().with_require_preface(false).with_header_table_size(256).with_encoder_header_table_size(Some(256));
    let mut cli = H2Connection::new_client(cfg);
    let mut srv = H2Connection::new(cfg);

    // Peer advertises 256-byte HPACK dynamic table.
    let mut settings = Vec::new();
    encode_settings(&[Setting { id: SettingId::HeaderTableSize, value: 256 }], &mut settings).unwrap();
    cli.feed_frame(&settings).unwrap();

    // 1. Seed real dynamic table on both client encoder and server decoder with 2 entries (~100B each).
    let mut wire = Vec::new();
    let seed_hdrs = [
        (b":method".as_slice(), b"GET".as_slice()),
        (b":scheme", b"https"),
        (b":authority", b"tx-sync.example"),
        (b":path", b"/seed"),
        (b"x-real-one", b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        (b"x-real-two", b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
    ];
    let s1 = cli.send_request(&seed_hdrs, true, &mut wire).unwrap();
    let (ev, _) = srv.feed_frame(&wire).unwrap();
    assert!(matches!(ev, H2Event::RequestHeaders { stream_id, .. } if stream_id == s1));

    // 2. Build a single request whose inserted entries exceed 256B total, evicting BOTH real entries
    //    AND the first pending entry (`x-pend-1`), leaving only `x-pend-2` and `x-pend-3` live.
    let wrap_hdrs = [
        (b":method".as_slice(), b"GET".as_slice()),
        (b":scheme", b"https"),
        (b":authority", b"tx-sync.example"),
        (b":path", b"/wrap"),
        (b"x-pend-1", b"11111111111111111111111111111111111111111111111111111111111111111111111111111111"),
        (b"x-pend-2", b"22222222222222222222222222222222222222222222222222222222222222222222222222222222"),
        (b"x-pend-3", b"33333333333333333333333333333333333333333333333333333333333333333333333333333333"),
    ];

    // 2a. First attempt with a too-small SliceSink must roll back cleanly without mutating real table.
    let mut tiny = [0u8; 16];
    assert_eq!(cli.send_request(&wrap_hdrs, true, &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));

    // 2b. Verify real entries are still synchronized after rollback by re-sending seed_hdrs.
    wire.clear();
    let s3 = cli.send_request(&seed_hdrs, true, &mut wire).unwrap();
    let (ev, _) = srv.feed_frame(&wire).unwrap();
    assert!(matches!(ev, H2Event::RequestHeaders { stream_id, .. } if stream_id == s3));
    assert_eq!(srv.header_scratch().get(4), Some((b"x-real-one".as_slice(), b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".as_slice())));

    // 2c. Now commit the wraparound block into an ample sink and feed it to the server.
    wire.clear();
    let s5 = cli.send_request(&wrap_hdrs, true, &mut wire).unwrap();
    let (ev, _) = srv.feed_frame(&wire).unwrap();
    assert!(matches!(ev, H2Event::RequestHeaders { stream_id, .. } if stream_id == s5));
    assert_eq!(srv.header_scratch().get(6), Some((b"x-pend-3".as_slice(), b"33333333333333333333333333333333333333333333333333333333333333333333333333333333".as_slice())));

    // 3. Subsequent request reusing `x-real-one` and `x-pend-3` MUST decode identically on the server
    //    (if the encoder failed to clear real entries, it would emit stale indices and desync/fail).
    wire.clear();
    let follow_hdrs = [
        (b":method".as_slice(), b"GET".as_slice()),
        (b":scheme", b"https"),
        (b":authority", b"tx-sync.example"),
        (b":path", b"/follow"),
        (b"x-real-one", b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        (b"x-pend-3", b"33333333333333333333333333333333333333333333333333333333333333333333333333333333"),
    ];
    let s7 = cli.send_request(&follow_hdrs, true, &mut wire).unwrap();
    let (ev, _) = srv.feed_frame(&wire).unwrap();
    assert!(matches!(ev, H2Event::RequestHeaders { stream_id, .. } if stream_id == s7));
    assert_eq!(srv.header_scratch().get(4), Some((b"x-real-one".as_slice(), b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".as_slice())));
    assert_eq!(srv.header_scratch().get(5), Some((b"x-pend-3".as_slice(), b"33333333333333333333333333333333333333333333333333333333333333333333333333333333".as_slice())));
}

#[test]
fn hpack_encoder_set_use_huffman_invalidates_warm_cache() {
    let mut enc = HpackEncoder::new(4096);
    let mut dec = HpackDecoder::new(4096);
    let mut scratch = HeaderBlockScratch::new();

    // Include a sensitive header (`authorization`) which is never indexed, so its literal value
    // wire representation directly reflects `use_huffman` even after the dynamic table is warm.
    let hdrs = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"huff-toggle.example"), (b":path", b"/items"), (b"authorization", b"Bearer secret-token-value-1234567890")];

    // Warm up the dynamic table AND `enc_sec` cache with `use_huffman = true`.
    let mut w_huff = Vec::new();
    for _ in 0..4 {
        w_huff.clear();
        enc.encode_into(&hdrs, &mut w_huff);
        dec.decode_into(&w_huff, &mut scratch, 16_384).unwrap();
        assert_eq!(scratch.get(4), Some((b"authorization".as_slice(), b"Bearer secret-token-value-1234567890".as_slice())));
    }

    // Toggle Huffman OFF on the warm dynamic table: output MUST NOT serve stale Huffman wire bytes.
    enc.set_use_huffman(false);
    let mut w_raw = Vec::new();
    enc.encode_into(&hdrs, &mut w_raw);
    assert_ne!(w_raw, w_huff, "set_use_huffman(false) must not return stale cached Huffman bytes");
    assert!(w_raw.windows(b"Bearer secret-token-value-1234567890".len()).any(|w| w == b"Bearer secret-token-value-1234567890"));
    dec.decode_into(&w_raw, &mut scratch, 16_384).unwrap();
    assert_eq!(scratch.get(4), Some((b"authorization".as_slice(), b"Bearer secret-token-value-1234567890".as_slice())));

    // Warm up `enc_sec` with `use_huffman = false`, then toggle Huffman back ON.
    for _ in 0..3 {
        w_raw.clear();
        enc.encode_into(&hdrs, &mut w_raw);
        dec.decode_into(&w_raw, &mut scratch, 16_384).unwrap();
    }
    enc.set_use_huffman(true);
    let mut w_huff2 = Vec::new();
    enc.encode_into(&hdrs, &mut w_huff2);
    assert_eq!(w_huff2, w_huff, "set_use_huffman(true) must re-enable Huffman encoding");
    dec.decode_into(&w_huff2, &mut scratch, 16_384).unwrap();
    assert_eq!(scratch.get(4), Some((b"authorization".as_slice(), b"Bearer secret-token-value-1234567890".as_slice())));
}

#[test]
fn hpack_tx_pending_log_spill_index_exact_name_eviction_and_rollback() {
    use marbhttp_h2::{ByteSink, SliceSink};

    let mut cli = H2Connection::new_client_with_seed(H2Config::new().with_require_preface(false), 0x1357_9BDF_2468_ACE0);
    let mut srv = H2Connection::with_seed(H2Config::new().with_require_preface(false), 0x1357_9BDF_2468_ACE0);

    // Build a 40-header request that spills TxPendingLog well past TX_STACK_CAP (16),
    // with repeated custom names and repeated exact (name, value) pairs within the same block.
    let mut owned: Vec<(String, String)> = vec![(":method".into(), "GET".into()), (":scheme".into(), "https".into()), (":authority".into(), "spill.example".into()), (":path".into(), "/tx-spill".into())];
    for i in 0..24 {
        owned.push((format!("x-spill-{i:02}"), format!("val-{i:02}-payload-data")));
    }
    // Repeat exact pairs and name-only matches from earlier in the same spilled TxPendingLog.
    for i in 0..6 {
        owned.push((format!("x-spill-{i:02}"), format!("val-{i:02}-payload-data")));
        owned.push((format!("x-spill-{i:02}"), format!("val-{i:02}-second-val")));
    }
    let refs: Vec<(&[u8], &[u8])> = owned.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();

    // 1. Transactional rollback on tiny SliceSink must leave encoder dynamic table untouched.
    let mut tiny = [0u8; 32];
    let mut tiny_sink = SliceSink::new(&mut tiny);
    assert_eq!(cli.send_request(&refs, true, &mut tiny_sink), Err(H2Error::BufferTooSmall));
    assert_eq!(tiny_sink.len(), 0);

    // 2. Full encode & decode roundtrip across 2 requests verifies spilled TxPendingLog indices match decoder.
    for _ in 0..2 {
        let mut wire = Vec::new();
        let sid = cli.send_request(&refs, true, &mut wire).unwrap();
        let (H2Event::RequestHeaders { stream_id, head, end_stream }, _) = srv.feed_frame(&wire).unwrap() else {
            panic!("expected RequestHeaders");
        };
        assert_eq!((stream_id, end_stream, head.header_count), (sid, true, refs.len()));
        for (i, &(ek, ev)) in refs.iter().enumerate() {
            assert_eq!(srv.header_scratch().get(i), Some((ek, ev)));
        }
    }
}

#[test]
fn hpack_dynamic_table_hashes_middle_bytes_and_respects_seed() {
    // Names and values share identical 16-byte prefixes and 16-byte suffixes and differ ONLY in the middle.
    // Seeded full-slice hashing must differentiate them cleanly across both encoder and decoder caches.
    let mut enc = HpackEncoder::with_seed(8192, 0x1111_2222_3333_4444);
    let mut dec = HpackDecoder::with_seed(8192, 0x9999_AAAA_BBBB_CCCC);
    let mut sc = HeaderBlockScratch::new();

    let mut pairs = Vec::new();
    for i in 0..32u8 {
        let name = format!("x-prefix-0123456-mid-{i:02}-suffix-abcdef0123456789");
        let val = format!("v-prefix-0123456-mid-{i:02}-suffix-abcdef0123456789");
        pairs.push((name, val));
    }

    // Encode each distinct header twice (first inserts into dynamic table / warms caches, second hits indexed / DecCache).
    for pass in 0..2 {
        for (name, val) in &pairs {
            let mut blk = Vec::new();
            enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"mid.example"), (b":path", b"/"), (name.as_bytes(), val.as_bytes())], &mut blk);
            dec.decode_into(&blk, &mut sc, 16_384).unwrap();
            assert_eq!(sc.get(4), Some((name.as_bytes(), val.as_bytes())), "mismatch on pass {pass} for {name}");
        }
    }
}

#[test]
fn hpack_multi_slot_alternating_routes_mid_block_variation_and_long_values() {
    let sec = SecureConfig::new();
    let mut enc = HpackEncoder::default();
    let mut dec = HpackDecoder::default();
    let mut sc = HeaderBlockScratch::new();

    // 1. Alternating 8 distinct routes through both encoder and decoder caches.
    let routes: Vec<String> = (0..8).map(|i| format!("/api/v2/service-{i}/items?limit=20")).collect();
    for pass in 0..4 {
        for (i, r) in routes.iter().enumerate() {
            let auth = format!("svc-{i}.example.com");
            let hdrs: &[(&[u8], &[u8])] =
                &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", auth.as_bytes()), (b":path", r.as_bytes()), (b"accept", b"application/json"), (b"user-agent", b"marbhttp-h2-test/1.0")];
            let mut blk = Vec::new();
            enc.encode_into(hdrs, &mut blk);
            dec.decode_into(&blk, &mut sc, 16_384).unwrap();
            let head = validate_h2_request(&sc, &sec).unwrap();
            assert_eq!((head.header_count, head.path(&sc), head.authority(&sc)), (hdrs.len(), Some(r.as_bytes()), Some(auth.as_bytes())), "pass={pass} route={i}");
        }
    }

    // 2. Mid-block :path variation with 48 unique paths must NOT churn dynamic table, while repeated :path IS indexed.
    let mut enc_p = HpackEncoder::default();
    let mut dec_p = HpackDecoder::default();
    let warm: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/seed"), (b"accept", b"application/json"), (b"x-tenant", b"acme")];
    let mut tmp = Vec::new();
    for _ in 0..2 {
        tmp.clear();
        enc_p.encode_into(warm, &mut tmp);
        dec_p.decode_into(&tmp, &mut sc, 16_384).unwrap();
    }
    let dyn_len_before = enc_p.dynamic_table().len();
    for i in 0..48u32 {
        let p = format!("/v1/orders/{i:06}/details?view=compact");
        let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", p.as_bytes()), (b"accept", b"application/json"), (b"x-tenant", b"acme")];
        tmp.clear();
        enc_p.encode_into(hdrs, &mut tmp);
        dec_p.decode_into(&tmp, &mut sc, 16_384).unwrap();
        let head = validate_h2_request(&sc, &sec).unwrap();
        assert_eq!((head.path(&sc), sc.get(4), sc.get(5)), (Some(p.as_bytes()), Some((b"accept".as_slice(), b"application/json".as_slice())), Some((b"x-tenant".as_slice(), b"acme".as_slice()))));
    }
    assert_eq!(enc_p.dynamic_table().len(), dyn_len_before, "volatile :path must not churn dynamic table");

    // Repeated :path should be admitted on 2nd hit and indexed on 3rd hit.
    let hot_path = b"/v1/hot-endpoint/status";
    let hot_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", hot_path), (b"accept", b"application/json"), (b"x-tenant", b"acme")];
    let mut lens = [0usize; 3];
    for slot in &mut lens {
        tmp.clear();
        enc_p.encode_into(hot_hdrs, &mut tmp);
        dec_p.decode_into(&tmp, &mut sc, 16_384).unwrap();
        assert_eq!(validate_h2_request(&sc, &sec).unwrap().path(&sc), Some(&hot_path[..]));
        *slot = tmp.len();
    }
    assert!(lens[2] < lens[0], "repeated :path must become indexed (wire {} -> {})", lens[0], lens[2]);

    // 3. Long header values (> 44B, e.g. 140B Bearer token + 96B custom header) round-trip cleanly with cache hits & variation.
    let mut enc_l = HpackEncoder::default();
    let mut dec_l = HpackDecoder::default();
    let long_x = "x".repeat(96);
    for i in 0..8u32 {
        let jwt = format!("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{:0>80}.sig{i:02}", i);
        let hdrs: &[(&[u8], &[u8])] =
            &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"auth.example.com"), (b":path", b"/v1/token/verify"), (b"authorization", jwt.as_bytes()), (b"x-long-fixed", long_x.as_bytes())];
        tmp.clear();
        enc_l.encode_into(hdrs, &mut tmp);
        dec_l.decode_into(&tmp, &mut sc, 16_384).unwrap();
        assert_eq!(sc.get(4), Some((b"authorization".as_slice(), jwt.as_bytes())));
        assert_eq!(sc.get(5), Some((b"x-long-fixed".as_slice(), long_x.as_bytes())));
        assert!(sc.is_never_indexed(4));
    }
}

#[test]
fn hpack_headermap_title_case_indexes_and_send_response_varied_fast_path() {
    use marbhttp_header_secure::{RequestHead, ResponseHead, SliceSink};

    let mut cli = H2Connection::new_client(H2Config::new().with_require_preface(false));
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false));

    // Build a Title-Case RequestHead with both static and custom header names.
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

    // Transactional rollback on tiny SliceSink with Title-Case HeaderMap must not corrupt encoder state.
    let mut tiny = [0u8; 8];
    assert_eq!(cli.send_request_head(&req_head, b"https", Some(b"tc.example"), true, &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));

    // Send 2 requests with Title-Case HeaderMap: 2nd wire size must shrink due to dynamic table indexing.
    let (mut w1, mut w2) = (Vec::new(), Vec::new());
    let sid1 = cli.send_request_head(&req_head, b"https", Some(b"tc.example"), true, &mut w1).unwrap();
    let (H2Event::RequestHeaders { stream_id, head, .. }, _) = srv.feed_frame(&w1).unwrap() else { panic!("expected RequestHeaders 1") };
    assert_eq!((stream_id, head.header_count), (sid1, 8));
    assert_eq!(srv.header_scratch().get(4), Some((b"accept".as_slice(), b"application/json".as_slice())));
    assert_eq!(srv.header_scratch().get(6), Some((b"x-custom-tenant".as_slice(), b"tenant-alpha-001".as_slice())));

    let sid2 = cli.send_request_head(&req_head, b"https", Some(b"tc.example"), true, &mut w2).unwrap();
    let (H2Event::RequestHeaders { stream_id: s2, head: h2, .. }, _) = srv.feed_frame(&w2).unwrap() else { panic!("expected RequestHeaders 2") };
    assert_eq!((s2, h2.header_count), (sid2, 8));
    assert!(w2.len() < w1.len() / 2, "Title-Case HeaderMap must use dynamic table indexing ({} -> {})", w1.len(), w2.len());

    // Server responses with Title-Case HeaderMap also index dynamically.
    let resp_head = ResponseHead::new(200)
        .unwrap()
        .header(b"Content-Type".as_slice(), b"application/json; charset=utf-8")
        .unwrap()
        .header(b"Cache-Control".as_slice(), b"public, max-age=3600")
        .unwrap()
        .header(b"X-Service-Region".as_slice(), b"us-west-2-az1")
        .unwrap();

    let (mut r1, mut r2) = (Vec::new(), Vec::new());
    srv.send_response_head(sid1, &resp_head, true, &mut r1).unwrap();
    let (H2Event::Response { stream_id: rs1, .. }, _) = cli.feed_frame(&r1).unwrap() else { panic!("expected Response 1") };
    assert_eq!(rs1, sid1);

    srv.send_response_head(sid2, &resp_head, true, &mut r2).unwrap();
    let (H2Event::Response { stream_id: rs2, .. }, _) = cli.feed_frame(&r2).unwrap() else { panic!("expected Response 2") };
    assert_eq!(rs2, sid2);
    assert!(r2.len() < r1.len() / 2, "Title-Case response HeaderMap must index dynamically ({} -> {})", r1.len(), r2.len());

    // send_response with varied etag on warm connection (single-buffer stack-staged path + SliceSink rollback).
    for i in 0..8u32 {
        let mut req_w = Vec::new();
        let sid = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"tc.example"), (b":path", b"/v1/etag")], true, &mut req_w).unwrap();
        let _ = srv.feed_frame(&req_w).unwrap();
        let etag = format!("\"v1-etag-{i:08x}\"");
        let resp_hdrs: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"content-type", b"application/json; charset=utf-8"), (b"etag", etag.as_bytes())];
        let mut small = [0u8; 8];
        assert_eq!(srv.send_response(sid, resp_hdrs, true, &mut SliceSink::new(&mut small)), Err(H2Error::BufferTooSmall));
        let mut buf = [0u8; 256];
        let mut sink = SliceSink::new(&mut buf);
        let n = srv.send_response(sid, resp_hdrs, true, &mut sink).unwrap();
        let (H2Event::Response { stream_id: rsid, end_stream: true, .. }, consumed) = cli.feed_frame(&buf[..n]).unwrap() else { panic!("expected Response") };
        assert_eq!((rsid, consumed, cli.header_scratch().get(2)), (sid, n, Some((b"etag".as_slice(), etag.as_bytes()))));
    }
}
