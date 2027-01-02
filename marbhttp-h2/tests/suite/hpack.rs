//! Consolidated HPACK, Huffman, dynamic-table, and header validation regression tests.

use super::common::{
    as_mode_pairs, as_pairs, assert_scratch_eq, assert_sink_too_small, cli_srv, dec_into, enc_dec_sc, enc_headers, enc_lit_hdr, feed_req, get4, get5, has_no_hdr, hdr_f, hdr_val, hm_from, owned_req, post5, req_head,
    rt_decode, send_req_feed, send_req_head_feed, send_resp_head_feed, set_f, srv,
};
use marbhttp_h2::{
    encode_int, huffman_encode_into, validate_h2_request, validate_h2_trailers, ByteSink, DynamicTable, H2Connection, H2Error, H2Event, HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, RequestHead,
    RequestMethod, ResponseHead, Setting, SettingId, SliceSink, StreamPriority,
};
use marbhttp_header_secure::{HeaderMap, SecureConfig, SecureError, SinkOverflow};

fn assert_ni(sc: &HeaderBlockScratch, key: &[u8], val: Option<&[u8]>, want_ni: bool) {
    let idx = sc.iter().position(|(k, _)| k == key).unwrap();
    if let Some(v) = val {
        assert_eq!(sc.get(idx), Some((key, v)));
    }
    assert_eq!(sc.is_never_indexed(idx), want_ni);
}

fn decode_req(block: &[u8]) -> HeaderBlockScratch {
    let (mut dec, mut sc) = (HpackDecoder::default(), HeaderBlockScratch::new());
    dec_into(&mut dec, block, &mut sc);
    sc
}

fn dec_check(dec: &mut HpackDecoder, sc: &mut HeaderBlockScratch, wire: &[u8], expected: &[(&[u8], &[u8])]) {
    dec_into(dec, wire, sc);
    assert_scratch_eq(sc, expected);
}

fn rt_valid_req(enc: &mut HpackEncoder, dec: &mut HpackDecoder, sc: &mut HeaderBlockScratch, sec: &SecureConfig, hdrs: &[(&[u8], &[u8])]) -> Result<marbhttp_h2::H2RequestHead, H2Error> {
    rt_decode(enc, dec, sc, hdrs);
    validate_h2_request(sc, sec)
}

fn check_large_hpack_roundtrip(n: u16, rounds: usize) {
    let owned: Vec<(Vec<u8>, Vec<u8>)> = (0..n).map(|i| (format!("x-aaaa-{i:04}-zzzz").into_bytes(), format!("v-aaaa-{i:04}-zzzz").into_bytes())).collect();
    let pairs: Vec<(&[u8], &[u8])> = owned.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    for _ in 0..rounds {
        let ((mut enc, mut dec, mut scratch), mut wire1, mut wire2) = (enc_dec_sc(65_536), Vec::new(), Vec::new());
        enc.encode_into(&pairs, &mut wire1);
        dec.decode_into(&wire1, &mut scratch, 131_072).unwrap();
        assert_eq!(scratch.len(), n as usize);
        enc.encode_into(&pairs, &mut wire2);
        assert!(wire2.len() < wire1.len() / 2);
        dec.decode_into(&wire2, &mut scratch, 131_072).unwrap();
        assert_eq!(scratch.iter().collect::<Vec<_>>(), pairs);
    }
}

fn rt_slice_check(enc: &mut HpackEncoder, dec: &mut HpackDecoder, sc: &mut HeaderBlockScratch, hdrs: &[(&[u8], &[u8])], buf: &mut [u8]) -> usize {
    let n = enc.encode_into_slice(hdrs, buf).unwrap();
    dec_check(dec, sc, &buf[..n], hdrs);
    n
}

fn rt_check(enc: &mut HpackEncoder, dec: &mut HpackDecoder, sc: &mut HeaderBlockScratch, hdrs: &[(&[u8], &[u8])]) -> Vec<u8> {
    let w = rt_decode(enc, dec, sc, hdrs);
    assert_scratch_eq(sc, hdrs);
    w
}

fn rt_modes(enc: &mut HpackEncoder, dec: &mut HpackDecoder, sc: &mut HeaderBlockScratch, hdrs: &[(&[u8], &[u8], IndexingMode)]) -> Vec<u8> {
    let mut w = Vec::new();
    enc.encode_headers_with_modes(hdrs, &mut w);
    dec.decode_into(&w, sc, 65_536).unwrap();
    w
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

fn make9_post<'a>(auth: &'a [u8], path: &'a [u8], ua: &'a [u8], req_id: &'a [u8]) -> [(&'a [u8], &'a [u8]); 9] {
    [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", auth),
        (b":path", path),
        (b"content-type", b"application/json"),
        (b"content-length", b"64"),
        (b"user-agent", ua),
        (b"accept", b"application/json"),
        (b"x-request-id", req_id),
    ]
}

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

    let mut conn = srv();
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
        (&post5(b"a.com", b"/", b"content-length", b"abc"), H2Error::HeaderSecurity(SecureError::MalformedContentLength)),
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
    assert_eq!(validate_h2_trailers(&sc_bad, &cfg), Err(H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName)));
    assert_eq!(validate_h2_trailers(&sc_bad, &SecureConfig::new().with_strict_no_underscores(false)), Ok(()));
    sc_bad.clear();
    sc_bad.push_raw(b"x-ok", b"bad\r\nval").unwrap();
    assert_eq!(validate_h2_trailers(&sc_bad, &cfg), Err(H2Error::InvalidHeaderValue));
    for tight in [SecureConfig::new().with_max_headers(1), SecureConfig::new().with_max_name(4), SecureConfig::new().with_max_value(4)] {
        assert_eq!(validate_h2_trailers(&ok_tr, &tight), Err(H2Error::HeaderSecurity(SecureError::TooLarge)));
    }
}

#[test]
fn hpack_encoder_auto_upgrades_sensitive_headers_directly_to_never_indexed() {
    use IndexingMode::*;
    for &(name, val) in &[
        (b"authorization".as_slice(), b"Bearer secret-token".as_slice()),
        (b"proxy-authorization", b"Basic dXNlcjpwYXNz"),
        (b"cookie", b"sid=1234567890"),
        (b"set-cookie", b"sid=1234567890; HttpOnly"),
        (b"x-api-key", b"sk_live_0123456789"),
        (b"Authorization", b"Bearer mixed-case"),
        (b"X-API-Key", b"sk_mixed"),
    ] {
        for mode in [Indexed, WithoutIndexing, NeverIndexed] {
            let ((mut enc, mut dec, mut sc), mut buf) = (enc_dec_sc(4096), Vec::new());
            enc.encode_header_with_mode(name, val, mode, &mut buf);
            dec.decode_into(&buf, &mut sc, 65_536).unwrap();
            assert_eq!((buf[0] & 0xF0, enc.dynamic_table().is_empty(), sc.get(0), sc.is_never_indexed(0)), (0x10, true, Some((name, val)), true));
        }
    }
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    rt_modes(&mut enc, &mut dec, &mut sc, &[(b"x-normal-idx", b"v1", Indexed), (b"x-normal-no-idx", b"v2", WithoutIndexing), (b"x-api-key", b"secret", WithoutIndexing), (b"authorization", b"Bearer tok", Indexed)]);
    assert_eq!((enc.dynamic_table().len(), sc.is_never_indexed(0), sc.is_never_indexed(1), sc.is_never_indexed(2), sc.is_never_indexed(3)), (1, false, false, true, true));
}

#[test]
fn huffman_authority_underscore_with_injection_is_rejected() {
    let cfg = SecureConfig::new();
    for &(auth, exp) in
        &[(b"evil_host\r\nX-Injected: 1".as_slice(), H2Error::InvalidHeaderValue), (b"evil_host\0.example.com", H2Error::InvalidHeaderValue), (b"user@evil_host", H2Error::HeaderSecurity(SecureError::MalformedHost))]
    {
        for indexed in [false, true] {
            let (block, mut dec, mut sc, mut conn) = (build_huffman_authority_block(auth, indexed), HpackDecoder::default(), HeaderBlockScratch::new(), srv());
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
            let (mut cli, mut out) = (super::common::cli_cfg(super::common::h2_cfg().with_header_security(*cfg)), Vec::new());
            assert_eq!(
                (validate_h2_request(&sc_in, cfg).unwrap_err(), cli.send_request(&req, true, &mut out).unwrap_err(), out.is_empty()),
                (H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName), H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName), true)
            );
        }
    }
    let ok_req = get5(b"example.com", b"/", b"x_custom", b"1");
    assert!(validate_h2_request(&decode_req(&enc_headers(&ok_req, 0)), &relaxed).is_ok());
    let (mut cli_ok, mut out_ok) = (super::common::cli_cfg(super::common::h2_cfg().with_header_security(relaxed)), Vec::new());
    assert!(cli_ok.send_request(&ok_req, true, &mut out_ok).is_ok());
}

#[test]
fn hpack_huffman_cache_hits_collisions_never_indexed_and_fast_host() {
    use IndexingMode::*;
    let (mut dec, mut scratch, cfg, mut enc, mut blk) = (HpackDecoder::default(), HeaderBlockScratch::new(), SecureConfig::new(), HpackEncoder::new(0), Vec::new());
    enc.encode_headers_with_modes(
        &[
            (b":method".as_slice(), b"GET".as_slice(), Indexed),
            (b":scheme", b"https", Indexed),
            (b":authority", b"cache.example.com:8443", WithoutIndexing),
            (b":path", b"/v1/items?page=2", WithoutIndexing),
            (b"authorization", b"Bearer secret-token-0123456789", NeverIndexed),
            (b"x-trace-id", b"trace-998877665544332211", WithoutIndexing),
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
    check_large_hpack_roundtrip(300, 1);
}

#[test]
fn hpack_encoder_compaction_repeated_names_and_wide_dyn_index_roundtrip() {
    let (mut enc, mut dec, mut scratch) = enc_dec_sc(1024);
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
        rt_check(&mut enc, &mut dec, &mut scratch, &headers);
    }

    let (mut big_enc, mut big_dec, _) = enc_dec_sc(16_384);
    let pairs: Vec<(String, String)> = (0..90u32).map(|i| (format!("x-hdr-{i:02}"), format!("val-{i:04}"))).collect();
    let refs = as_pairs(&pairs);
    let cold_wire = rt_decode(&mut big_enc, &mut big_dec, &mut scratch, &refs);
    assert_eq!(scratch.len(), refs.len());
    let warm_wire = rt_check(&mut big_enc, &mut big_dec, &mut scratch, &refs);
    assert!(warm_wire.len() < cold_wire.len() / 2);
}

#[test]
fn hpack_decode_mixed_literal_before_dynamic_indexed() {
    use IndexingMode::*;
    let ((mut enc, mut dec, mut scratch), sec_cfg) = (enc_dec_sc(4096), SecureConfig::new());
    rt_decode(&mut enc, &mut dec, &mut scratch, &[(b":authority", b"svc.example.com"), (b"user-agent", b"ua/1.0"), (b"accept", b"application/json"), (b"x-region", b"us-west-2")]);
    rt_modes(
        &mut enc,
        &mut dec,
        &mut scratch,
        &[
            (b":method", b"POST", Indexed),
            (b":scheme", b"https", Indexed),
            (b":authority", b"svc.example.com", Indexed),
            (b":path", b"/v2/orders/98765", WithoutIndexing),
            (b"user-agent", b"ua/1.0", Indexed),
            (b"accept", b"application/json", Indexed),
            (b"x-region", b"us-west-2", Indexed),
            (b"content-length", b"42", WithoutIndexing),
        ],
    );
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
    let wide_refs = as_mode_pairs(&wide_hdrs);
    rt_modes(&mut enc, &mut dec, &mut scratch, &wide_refs);
    let head = validate_h2_request(&scratch, &sec_cfg).unwrap();
    assert_eq!((scratch.len(), scratch.is_never_indexed(22), scratch.is_never_indexed(21), head.header_count, head.content_length), (24, true, false, 24, Some(128)));

    let mut bad_wide = wide_refs[..18].to_vec();
    bad_wide.extend([(b"connection".as_slice(), b"keep-alive".as_slice(), IndexingMode::WithoutIndexing), (b"x-tail", b"1", IndexingMode::WithoutIndexing)]);
    rt_modes(&mut enc, &mut dec, &mut scratch, &bad_wide);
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
                let hdrs = make9_post(b"api.example.com", paths[i].as_bytes(), b"marbhttp-h2-test/0.1", req_ids[i].as_bytes());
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
    let cfg = super::common::h2_cfg().with_max_concurrent_streams(256).with_max_local_concurrent_streams(256);
    let (mut cli, mut srv, mut wire) = (super::common::cli_cfg(cfg), super::common::srv_cfg(cfg), Vec::new());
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
        let (sid, head, _) = send_req_feed(&mut cli, &mut srv, &hdrs, true);
        assert_eq!((head.content_length, head.path(srv.header_scratch())), (Some(0), Some(path.as_bytes())));
        wire.clear();
        srv.send_informational_response(sid, &[(b":status", b"100")], &mut wire).unwrap();
        srv.send_response(sid, &[(b":status", b"200"), (b"content-type", b"application/json"), (b"content-length", b"0")], true, &mut wire).unwrap();
        cli.close_local(sid);
        srv.close_local(sid);
    }
    let mut bad_out = b"prefix".to_vec();
    assert_eq!(cli.send_request(&get5(b"api.example.com", b"/ok", b"connection", b"keep-alive"), true, &mut bad_out), Err(H2Error::ForbiddenHeader));
    assert_eq!(bad_out, b"prefix");

    assert_sink_too_small(8, |s| cli.send_request(&get5(b"api.example.com", b"/after-err", b"x-unique", b"abc123"), true, s).map(|_| 0));

    let (_, head, _) = send_req_feed(&mut cli, &mut srv, &get5(b"api.example.com", b"/sync-check", b"x-unique", b"abc123"), true);
    assert_eq!(head.path(srv.header_scratch()), Some(b"/sync-check".as_slice()));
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

    rt_check(&mut enc, &mut dec, &mut scratch, next_headers);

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
    check_large_hpack_roundtrip(320, if cfg!(debug_assertions) { 8 } else { 64 });
}

#[test]
fn dynamic_priority_header_insert_decode_and_eviction_restores_fast_path() {
    let (mut srv, mut enc, mut blk) = (srv(), HpackEncoder::new(512), Vec::new());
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
    let mut wide_owned = owned_req("POST", "stale.example", "/wide", (0..14).map(|i| (format!("x-pad-{i:02}"), format!("v-{i:02}"))));
    wide_owned.extend([("content-length".into(), "42".into()), ("x-tail-a".into(), "1".into()), ("x-tail-b".into(), "2".into()), ("x-tail-c".into(), "3".into())]);
    let wide_refs = as_pairs(&wide_owned);
    let wide_wire = rt_decode(&mut enc, &mut dec, &mut scratch, &wide_refs);
    assert_eq!(validate_h2_request(&scratch, &sec_cfg).unwrap().content_length, Some(42));

    let (static_forbidden, static_valid) = ([0x82u8, 0x87, 0x84, 0xb9], [0x82u8, 0x87, 0x84]);
    let dec_val = |dec: &mut HpackDecoder, sc: &mut HeaderBlockScratch, wire: &[u8], cfg: &SecureConfig| {
        dec_into(dec, wire, sc);
        validate_h2_request(sc, cfg)
    };
    assert_eq!(dec_val(&mut dec, &mut scratch, &static_forbidden, &sec_cfg), Err(H2Error::ForbiddenHeader));
    dec_into(&mut dec, &wide_wire, &mut scratch);
    let head_static = dec_val(&mut dec, &mut scratch, &static_valid, &sec_cfg).unwrap();
    assert_eq!((head_static.header_count, head_static.content_length), (3, None));

    let (cached_forbidden_wire, cached_valid_wire) = (enc_headers(&get5(b"cache.example", b"/bad", b"connection", b"keep-alive"), 0), enc_headers(&get4(b"cache.example", b"/ok"), 0));
    for _ in 0..3 {
        assert_eq!(dec_val(&mut dec, &mut scratch, &cached_forbidden_wire, &sec_cfg), Err(H2Error::ForbiddenHeader));
        assert_eq!(dec_val(&mut dec, &mut scratch, &cached_valid_wire, &sec_cfg).unwrap().content_length, None);
    }
    dec_into(&mut dec, &wide_wire, &mut scratch);
    assert_eq!(dec_val(&mut dec, &mut scratch, &cached_forbidden_wire, &sec_cfg), Err(H2Error::ForbiddenHeader));
    dec_into(&mut dec, &wide_wire, &mut scratch);
    assert_eq!(dec_val(&mut dec, &mut scratch, &cached_valid_wire, &sec_cfg).unwrap().content_length, None);

    let mut slow_owned = owned_req("GET", "slow.example", "/many", (0..64).map(|i| (format!("x-h-{i:02}"), format!("v-{i:02}"))));
    slow_owned.push(("transfer-encoding".into(), "chunked".into()));
    let slow_wire = enc_headers(&as_pairs(&slow_owned), 0);
    dec_into(&mut dec, &wide_wire, &mut scratch);
    assert_eq!(dec_val(&mut dec, &mut scratch, &slow_wire, &SecureConfig::new().with_max_headers(128)), Err(H2Error::ForbiddenHeader));

    let mut srv = srv();
    srv.feed_frame(&hdr_f(1, false, true, &enc_headers(&wide_refs, 4096))).unwrap();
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
    let cfg = super::common::h2_cfg().with_header_table_size(256).with_encoder_header_table_size(Some(256));
    let (mut cli, mut srv) = super::common::cli_srv_cfg(cfg, cfg);
    cli.feed_frame(&set_f(&[Setting { id: SettingId::HeaderTableSize, value: 256 }])).unwrap();

    let (real1, pend3) = (b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".as_slice(), b"33333333333333333333333333333333333333333333333333333333333333333333333333333333".as_slice());
    let seed_hdrs =
        [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"tx-sync.example"), (b":path", b"/seed"), (b"x-real-one", real1), (b"x-real-two", b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")];
    let (p1, p2) = (b"11111111111111111111111111111111111111111111111111111111111111111111111111111111".as_slice(), b"22222222222222222222222222222222222222222222222222222222222222222222222222222222".as_slice());
    let wrap_hdrs = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"tx-sync.example"), (b":path", b"/wrap"), (b"x-pend-1", p1), (b"x-pend-2", p2), (b"x-pend-3", pend3)];
    let follow_hdrs = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"tx-sync.example"), (b":path", b"/follow"), (b"x-real-one", real1), (b"x-pend-3", pend3)];

    send_req_feed(&mut cli, &mut srv, &seed_hdrs, true);
    assert_eq!(cli.send_request(&wrap_hdrs, true, &mut SliceSink::new(&mut [0u8; 16])), Err(H2Error::BufferTooSmall));
    send_req_feed(&mut cli, &mut srv, &seed_hdrs, true);
    assert_eq!(srv.header_scratch().get(4), Some((b"x-real-one".as_slice(), real1)));
    send_req_feed(&mut cli, &mut srv, &wrap_hdrs, true);
    assert_eq!(srv.header_scratch().get(6), Some((b"x-pend-3".as_slice(), pend3)));
    send_req_feed(&mut cli, &mut srv, &follow_hdrs, true);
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
    let (mut cli, mut srv) = (H2Connection::new_client_with_seed(super::common::h2_cfg(), 0x1357_9BDF_2468_ACE0), H2Connection::with_seed(super::common::h2_cfg(), 0x1357_9BDF_2468_ACE0));
    let mut owned = owned_req("GET", "spill.example", "/tx-spill", (0..24).map(|i| (format!("x-spill-{i:02}"), format!("val-{i:02}-payload-data"))));
    for i in 0..6 {
        owned.push((format!("x-spill-{i:02}"), format!("val-{i:02}-payload-data")));
        owned.push((format!("x-spill-{i:02}"), format!("val-{i:02}-second-val")));
    }
    let refs = as_pairs(&owned);

    assert_sink_too_small(32, |s| cli.send_request(&refs, true, s).map(|_| 0));

    for _ in 0..2 {
        let (_, head, _) = send_req_feed(&mut cli, &mut srv, &refs, true);
        assert_eq!(head.header_count, refs.len());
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
    let (mut cli, mut srv) = cli_srv();
    let req_head = RequestHead::new(b"GET", b"/v1/data").unwrap().with_headers(hm_from(&[
        (b"Accept", b"application/json", false),
        (b"User-Agent", b"marbhttp-titlecase-client/1.0", false),
        (b"X-Custom-Tenant", b"tenant-alpha-001", false),
        (b"X-Correlation-Group", b"group-99887766", false),
    ]));
    assert_eq!(cli.send_request_head(&req_head, b"https", Some(b"tc.example"), true, &mut SliceSink::new(&mut [0u8; 8])), Err(H2Error::BufferTooSmall));

    let (sid1, h1, w1_len) = send_req_head_feed(&mut cli, &mut srv, &req_head, b"https", Some(b"tc.example"), true);
    assert_eq!(
        (h1.header_count, srv.header_scratch().get(4), srv.header_scratch().get(6)),
        (8, Some((b"accept".as_slice(), b"application/json".as_slice())), Some((b"x-custom-tenant".as_slice(), b"tenant-alpha-001".as_slice())))
    );
    let (sid2, h2, w2_len) = send_req_head_feed(&mut cli, &mut srv, &req_head, b"https", Some(b"tc.example"), true);
    assert!(h2.header_count == 8 && w2_len < w1_len / 2);

    let resp_head = ResponseHead::new(200).unwrap().with_headers(hm_from(&[
        (b"Content-Type", b"application/json; charset=utf-8", false),
        (b"Cache-Control", b"public, max-age=3600", false),
        (b"X-Service-Region", b"us-west-2-az1", false),
    ]));
    let (mut r1, mut r2) = (Vec::new(), Vec::new());
    for (sid, r) in [(sid1, &mut r1), (sid2, &mut r2)] {
        srv.send_response_head(sid, &resp_head, true, r).unwrap();
        assert!(matches!(cli.feed_frame(r).unwrap().0, H2Event::Response { stream_id: rs, .. } if rs == sid));
    }
    assert!(r2.len() < r1.len() / 2);

    for i in 0..8u32 {
        let (sid, _, _) = send_req_feed(&mut cli, &mut srv, &get4(b"tc.example", b"/v1/etag"), true);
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
        let head = rt_valid_req(&mut enc, &mut dec, &mut sc, &sec, &get4(b"api.example.com", p)).unwrap();
        assert_eq!((head.path(&sc), head.authority(&sc)), (Some(p), Some(b"api.example.com".as_slice())));
    }
    assert_eq!(rt_valid_req(&mut enc, &mut dec, &mut sc, &sec, &get4(b"api.example.com", b"//double-slash-invalid")), Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)));
    assert_eq!(rt_valid_req(&mut enc, &mut dec, &mut sc, &sec, &get4(b"api.example.com", b"/ok")).unwrap().path(&sc), Some(b"/ok".as_slice()));

    let strict_sec = SecureConfig::new().with_max_target(24);
    let (mut enc_mt, mut dec_mt, mut sc_mt) = enc_dec_sc(0);
    for _ in 0..2 {
        assert_eq!(rt_valid_req(&mut enc_mt, &mut dec_mt, &mut sc_mt, &strict_sec, &get4(b"api.example.com", b"/short-path-1234")).unwrap().path(&sc_mt), Some(b"/short-path-1234".as_slice()));
    }
    let too_long_path = b"/this-path-exceeds-twenty-four-bytes";
    assert_eq!(rt_valid_req(&mut enc_mt, &mut dec_mt, &mut sc_mt, &strict_sec, &get4(b"api.example.com", too_long_path)), Err(H2Error::HeaderSecurity(SecureError::TargetTooLarge)));
    assert_eq!(rt_valid_req(&mut enc_mt, &mut dec_mt, &mut sc_mt, &strict_sec, &get4(b"api.example.com", b"/short")).unwrap().path(&sc_mt), Some(b"/short".as_slice()));

    let mut srv_s = super::common::srv_cfg(super::common::h2_cfg().with_header_security(strict_sec));
    for (idx, &p) in [b"/v1/initial-path".as_slice(), b"/v1/initial-path", b"/z", b"/v1/longer-valid-path", b"/q"].iter().enumerate() {
        let sid = (idx as u32) * 2 + 1;
        let (stream_id, head, end_stream) = feed_req(&mut srv_s, &hdr_f(sid, true, true, &enc_headers(&get4(b"conn.example", p), 0)));
        assert_eq!((stream_id, end_stream, head.path(srv_s.header_scratch()), head.authority(srv_s.header_scratch())), (sid, true, Some(p), Some(b"conn.example".as_slice())));
    }
    assert_eq!(srv_s.feed_frame(&hdr_f(11, true, true, &enc_headers(&get4(b"conn.example", too_long_path), 0))), Err(H2Error::HeaderSecurity(SecureError::TargetTooLarge)));

    fn auth_tail<'a>(path: &'a [u8], auth: &'a [u8]) -> [(&'a [u8], &'a [u8]); 4] {
        [(b":method", b"GET"), (b":scheme", b"https"), (b":path", path), (b":authority", auth)]
    }
    let (mut enc_a, mut dec_a, mut sc_a) = enc_dec_sc(0);
    let auths: &[&[u8]] = &[b"medium-host.example.com", b"medium-host.example.com", b"a.io", b"very-long-authority-subdomain.service.example.com:8443", b"b.co"];
    for &a in auths {
        let head = rt_valid_req(&mut enc_a, &mut dec_a, &mut sc_a, &sec, &auth_tail(b"/v1/auth-tail", a)).unwrap();
        assert_eq!((head.authority(&sc_a), head.path(&sc_a)), (Some(a), Some(b"/v1/auth-tail".as_slice())));
    }
    assert_eq!(rt_valid_req(&mut enc_a, &mut dec_a, &mut sc_a, &sec, &auth_tail(b"/v1/auth-tail", b"bad host name")), Err(H2Error::HeaderSecurity(SecureError::MalformedHost)));
    assert_eq!(rt_valid_req(&mut enc_a, &mut dec_a, &mut sc_a, &sec, &auth_tail(b"/v1/auth-tail", b"ok.example.com")).unwrap().authority(&sc_a), Some(b"ok.example.com".as_slice()));

    let mut srv_a = srv();
    for (idx, &a) in auths.iter().enumerate() {
        let sid = (idx as u32) * 2 + 1;
        let (stream_id, head, end_stream) = feed_req(&mut srv_a, &hdr_f(sid, true, true, &enc_headers(&auth_tail(b"/v1/auth-tail", a), 0)));
        assert_eq!((stream_id, end_stream, head.authority(srv_a.header_scratch()), head.path(srv_a.header_scratch())), (sid, true, Some(a), Some(b"/v1/auth-tail".as_slice())));
    }
}

#[test]
fn hpack_mru_slot_cache_eviction_wraparound_mid_variation_and_nonzero_replay() {
    let sec = SecureConfig::new();
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    // 12 distinct templates (> CACHE_SLOTS = 8) to exercise MRU promotion and eviction wraparound
    for round in 0..3u32 {
        for tpl in 0..12u32 {
            let (auth, path) = (format!("tpl-{tpl:02}.example.com"), format!("/v1/tpl-{tpl:02}/item-{round}"));
            let hdrs: &[(&[u8], &[u8])] =
                &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", auth.as_bytes()), (b":path", path.as_bytes()), (b"x-template", auth.as_bytes()), (b"accept", b"application/json")];
            let head = rt_valid_req(&mut enc, &mut dec, &mut sc, &sec, hdrs).unwrap();
            assert_eq!((head.authority(&sc), head.path(&sc), sc.get(4)), (Some(auth.as_bytes()), Some(path.as_bytes()), Some((b"x-template".as_slice(), auth.as_bytes()))));
        }
    }

    // Exercise replay_block_slot on non-zero MRU indices with two distinct inserting blocks (ins_mask != 0)
    let ((mut dec_r, mut dec_ref), (mut sc_r, mut sc_ref)) = ((HpackDecoder::new(256), HpackDecoder::new(256)), (HeaderBlockScratch::new(), HeaderBlockScratch::new()));
    let (blk_a, blk_b) = (enc_headers(&get5(b"alpha.example", b"/a", b"x-alpha", b"val-alpha-0001"), 256), enc_headers(&get5(b"beta.example", b"/b", b"x-beta", b"val-beta-0002"), 256));
    for blk in [&blk_a, &blk_a, &blk_b, &blk_b, &blk_a, &blk_b, &blk_a] {
        dec_into(&mut dec_r, blk, &mut sc_r);
        dec_into(&mut dec_ref, blk, &mut sc_ref);
        assert_eq!((sc_r.iter().collect::<Vec<_>>(), dec_r.dynamic_table().len()), (sc_ref.iter().collect::<Vec<_>>(), dec_ref.dynamic_table().len()));
        assert!((0..dec_ref.dynamic_table().len()).all(|i| dec_r.dynamic_table().get(i) == dec_ref.dynamic_table().get(i)));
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
    for _ in 0..2 {
        rt_decode(&mut enc_m, &mut dec_m, &mut sc_m, &make9_post(b"mid9.example", b"/v1/mid-seed-000", b"marbhttp-test/1.0", b"req-seed-0001"));
    }
    for (mid, tail) in
        [(b"/v1/mid-seed-001".as_slice(), b"req-seed-0001".as_slice()), (b"/v1/mid-longer-path-002", b"req-seed-0001"), (b"/v1/mid-seed-000", b"req-tail-0002"), (b"/v1/mid-seed-000", b"req-tail-longer-0003")]
    {
        let h = make9_post(b"mid9.example", mid, b"marbhttp-test/1.0", tail);
        rt_check(&mut enc_m, &mut dec_m, &mut sc_m, &h);
    }

    // 3. Short literal Huffman fallback writes across Vec<u8> and SliceSink (both use_huffman true & false)
    for use_huff in [true, false] {
        let ((mut enc_v, mut dec_v, mut sc_v), mut enc_s) = (enc_dec_sc(0), HpackEncoder::new(0));
        enc_v.set_use_huffman(use_huff);
        enc_s.set_use_huffman(use_huff);
        for val in [b"".as_slice(), b"a", b"ab", b"ZZZ", b"~~~~", b"0123456789ABCDEF", b"application/json", b"req-0192837465abcdef0123456789ab"] {
            let hdrs: &[(&[u8], &[u8])] = &[(b"x-short-test", val)];
            let (mut vec_out, mut slice_buf) = (Vec::new(), [0u8; 128]);
            enc_v.encode_into(hdrs, &mut vec_out);
            let n = enc_s.encode_into_sink(hdrs, &mut SliceSink::new(&mut slice_buf)).unwrap();
            assert_eq!(vec_out.as_slice(), &slice_buf[..n]);
            dec_v.decode_into(&vec_out, &mut sc_v, 65_536).unwrap();
            assert_eq!(sc_v.get(0), Some((b"x-short-test".as_slice(), val)));
        }
    }

    // 4. Transactional SinkOverflow rollback across encode_into_slice, encode_into_sink, encode_headers_with_modes_into_sink, encode_never_indexed_into_sink
    let (mut enc_tx, mut dec_tx, mut sc_tx) = enc_dec_sc(4096);
    let hdrs = get5(b"tx.example", b"/v1/tx", b"x-tx-hdr", b"tx-value-1234567890");
    let mut tiny = [0u8; 4];
    assert_eq!((enc_tx.encode_into_slice(&hdrs, &mut tiny), enc_tx.dynamic_table().len()), (None, 0));
    let mut tiny_sink = SliceSink::new(&mut tiny);
    assert_eq!((enc_tx.encode_into_sink(&hdrs, &mut tiny_sink), tiny_sink.len(), enc_tx.dynamic_table().len()), (Err(SinkOverflow), 0, 0));
    let mode_hdrs = [(b"x-mode-hdr".as_slice(), b"mode-value-123456".as_slice(), IndexingMode::Indexed)];
    assert_eq!((enc_tx.encode_headers_with_modes_into_sink(&mode_hdrs, &mut tiny_sink), tiny_sink.len(), enc_tx.dynamic_table().len()), (Err(SinkOverflow), 0, 0));
    assert_eq!((enc_tx.encode_never_indexed_into_sink(b"authorization", b"Bearer secret-token-value", &mut tiny_sink), tiny_sink.len()), (Err(SinkOverflow), 0));
    // Full buffer succeeds and decodes identically
    let mut full = [0u8; 256];
    rt_slice_check(&mut enc_tx, &mut dec_tx, &mut sc_tx, &hdrs, &mut full);
}

#[test]
fn hpack_p1_aborted_varied_match_clears_scratch_no_corruption() {
    let (mut enc, mut dec, mut sc) = enc_dec_sc(0);
    let slot_a = get5(b"alpha.example.com", b"/v1/alpha", b"x-req-id", b"aaa-001");
    let slot_b = get5(b"beta.example.com", b"/v1/beta", b"x-req-id", b"bbb-001");
    for slot in [&slot_a, &slot_b] {
        for _ in 0..3 {
            rt_check(&mut enc, &mut dec, &mut sc, slot);
        }
    }
    rt_check(&mut enc, &mut dec, &mut sc, &slot_a);

    let huge_val = vec![b'z'; 420];
    rt_check(&mut enc, &mut dec, &mut sc, &get5(b"beta.example.com", b"/v1/beta", b"x-req-id", &huge_val));

    let slot_a_varied = get5(b"alpha.example.com", b"/v1/alpha", b"x-req-id", b"aaa-002");
    rt_check(&mut enc, &mut dec, &mut sc, &slot_a_varied);
    rt_check(&mut enc, &mut dec, &mut sc, &slot_a);

    let wire_b_med = enc_headers(&get5(b"beta.example.com", b"/v1/beta", b"x-req-id", b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"), 0);
    assert_eq!(dec.decode_into(&wire_b_med, &mut sc, 210), Err(H2Error::HeaderListTooLarge));
    rt_check(&mut enc, &mut dec, &mut sc, &slot_a_varied);
    rt_check(&mut enc, &mut dec, &mut sc, &slot_a);
}

#[test]
fn hpack_p1_alternating_8_blocks_lifted_browser_caps_and_outbound_headermap() {
    let (sec, (mut enc, mut dec, mut sc), (mut cli, mut srv), mut wire) = (SecureConfig::new(), enc_dec_sc(4096), cli_srv(), Vec::new());
    for _ in 0..4u32 {
        for idx in 0..8u32 {
            let (auth, path, route) = (format!("svc-{idx}.example.com"), format!("/v1/resource/{idx}/items"), format!("route-{idx}"));
            let hdrs = get5(auth.as_bytes(), path.as_bytes(), b"x-route", route.as_bytes());
            rt_check(&mut enc, &mut dec, &mut sc, &hdrs);
            let (_, head, _) = send_req_feed(&mut cli, &mut srv, &hdrs, true);
            assert_eq!((head.authority(srv.header_scratch()), head.path(srv.header_scratch())), (Some(auth.as_bytes()), Some(path.as_bytes())));
        }
    }

    let browser_hdrs: &[(&[u8], &[u8])] = &[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"app.example.com"),
        (b":path", b"/api/v2/dashboard/summary?org=acme&include=metrics,alerts,billing"),
        (b"user-agent", b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"),
        (b"accept", b"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"),
        (b"accept-language", b"en-US,en;q=0.9,de;q=0.8"),
        (b"accept-encoding", b"gzip, deflate, br, zstd"),
        (b"cookie", b"session_id=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U; theme=dark"),
        (b"authorization", b"Bearer eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleS0xIn0.eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5jb20iLCJzdWIiOiJ1c2VyLTQyIn0.sig"),
        (b"if-modified-since", b"Wed, 21 Oct 2015 07:28:00 GMT"),
        (b"cache-control", b"max-age=0"),
        (b"sec-fetch-dest", b"document"),
        (b"sec-fetch-mode", b"navigate"),
        (b"sec-fetch-site", b"same-origin"),
        (b"x-forwarded-proto-custom", b"https"),
    ];
    let (mut benc, mut bdec, mut bsc) = enc_dec_sc(4096);
    for _ in 0..4 {
        assert!(!rt_check(&mut benc, &mut bdec, &mut bsc, browser_hdrs).is_empty());
        assert_eq!(validate_h2_request(&bsc, &sec).unwrap().authority(&bsc), Some(b"app.example.com".as_slice()));
    }

    let mut hm_req = HeaderMap::new();
    for &(k, v) in &browser_hdrs[4..] {
        hm_req.append(k, v).unwrap();
    }
    let req_head = RequestHead::new(b"GET", b"/api/v2/dashboard/summary?org=acme&include=metrics,alerts,billing").unwrap().with_headers(hm_req);
    let resp_head = ResponseHead::new(200).unwrap().with_headers(hm_from(&[
        (b"content-type", b"application/json; charset=utf-8", false),
        (b"cache-control", b"private, max-age=60, must-revalidate", false),
        (b"etag", b"\"v2-9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\"", false),
        (b"x-request-trace-id", b"trace-0192837465abcdef-9988776655443322", false),
    ]));
    let (mut c2, mut s2) = cli_srv();
    for _ in 0..4 {
        let (sid, head, _) = send_req_head_feed(&mut c2, &mut s2, &req_head, b"https", Some(b"app.example.com"), true);
        assert_eq!((head.authority(s2.header_scratch()), head.header_count), (Some(b"app.example.com".as_slice()), browser_hdrs.len()));
        let (rsid, rh, res) = send_resp_head_feed(&mut s2, &mut c2, sid, &resp_head, true);
        assert_eq!((rsid, rh.status, rh.header_count, res), (sid, 200, 5, true));
    }

    c2.feed_frame(&set_f(&[Setting { id: SettingId::MaxHeaderListSize, value: 128 }])).unwrap();
    wire.clear();
    assert_eq!((c2.send_request_head(&req_head, b"https", Some(b"app.example.com"), true, &mut wire), wire.is_empty()), (Err(H2Error::HeaderListTooLarge), true));
}

#[test]
fn hpack_header_map_sensitive_never_indexed_direct_and_inbound_redaction() {
    let expected = [
        (b"accept".as_slice(), b"application/json".as_slice(), false),
        (b"x-api-secret", b"sk-live-secret-987654", true),
        (b"x-session-secret", b"sess-secret-abcdef", true),
        (b"x-public-tag", b"public-value-123", false),
    ];
    let map = hm_from(&[(b"accept", b"application/json", false), (b"x-api-secret", b"sk-live-secret-987654", true), (b"X-Session-Secret", b"sess-secret-abcdef", true), (b"x-public-tag", b"public-value-123", false)]);
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    let mut tiny = [0u8; 8];
    let mut tiny_sink = SliceSink::new(&mut tiny);
    assert_eq!((enc.encode_header_map_into_sink(&map, &mut tiny_sink), tiny_sink.len(), enc.dynamic_table().len()), (Err(SinkOverflow), 0, 0));

    for _ in 0..3 {
        let mut wire = Vec::new();
        enc.encode_header_map(&map, &mut wire);
        assert!((0..enc.dynamic_table().len()).all(|i| !matches!(enc.dynamic_table().get(i).unwrap().0, b"x-api-secret" | b"x-session-secret")));
        dec.decode_into(&wire, &mut sc, 65_536).unwrap();
        assert_eq!(sc.len(), 4);
        for (i, &(k, v, ni)) in expected.iter().enumerate() {
            assert_eq!((sc.get(i), sc.is_never_indexed(i)), (Some((k, v)), ni));
        }
        for decoded_map in [sc.to_header_map().unwrap(), sc.to_header_map_with_seed(0xCAFE_BABE_1234_5678).unwrap()] {
            assert!(decoded_map.is_sensitive(b"x-api-secret") && decoded_map.is_sensitive(b"x-session-secret") && !decoded_map.is_sensitive(b"x-public-tag") && !decoded_map.is_sensitive(b"accept"));
            assert_eq!(decoded_map.get(b"x-api-secret"), Some(b"sk-live-secret-987654".as_slice()));
            let dbg = format!("{decoded_map:?}");
            assert!(!dbg.contains("sk-live-secret-987654") && !dbg.contains("sess-secret-abcdef") && dbg.contains("public-value-123"));
        }
    }
}

#[test]
fn hpack_outbound_send_head_preserves_custom_sensitive_across_cache_and_isolation() {
    let (mut cli, mut srv) = cli_srv();
    let sens_req_head =
        RequestHead::new(b"GET", b"/v1/secrets").unwrap().with_headers(hm_from(&[(b"x-api-secret", b"super-secret-key-999", true), (b"X-Custom-Token", b"tok-secret-777", true), (b"x-tenant", b"acme", false)]));
    let sens_resp_head = ResponseHead::new(200).unwrap().with_headers(hm_from(&[(b"x-response-secret", b"resp-secret-555", true), (b"content-type", b"application/json", false)]));

    for _ in 0..5 {
        let (sid, _, _) = send_req_head_feed(&mut cli, &mut srv, &sens_req_head, b"https", Some(b"sec.example"), true);
        let sc = srv.header_scratch();
        assert_ni(sc, b"x-api-secret", Some(b"super-secret-key-999"), true);
        assert_ni(sc, b"x-custom-token", Some(b"tok-secret-777"), true);
        assert_ni(sc, b"x-tenant", None, false);
        let req_map = sc.to_header_map().unwrap();
        assert!(req_map.is_sensitive(b"x-api-secret") && req_map.is_sensitive(b"x-custom-token") && !req_map.is_sensitive(b"x-tenant"));
        let req_dbg = format!("{req_map:?}");
        assert!(!req_dbg.contains("super-secret-key-999") && !req_dbg.contains("tok-secret-777"));

        let (rsid, rh, res) = send_resp_head_feed(&mut srv, &mut cli, sid, &sens_resp_head, true);
        assert_eq!((rsid, rh.status, res), (sid, 200, true));
        let rsc = cli.header_scratch();
        assert_ni(rsc, b"x-response-secret", None, true);
        let resp_map = rsc.to_header_map().unwrap();
        assert!(resp_map.is_sensitive(b"x-response-secret") && !format!("{resp_map:?}").contains("resp-secret-555"));
    }

    let plain_req_head =
        RequestHead::new(b"GET", b"/v1/secrets").unwrap().with_headers(hm_from(&[(b"x-api-secret", b"super-secret-key-999", false), (b"x-custom-token", b"tok-secret-777", false), (b"x-tenant", b"acme", false)]));
    for _ in 0..3 {
        send_req_head_feed(&mut cli, &mut srv, &plain_req_head, b"https", Some(b"sec.example"), true);
        assert_ni(srv.header_scratch(), b"x-api-secret", None, false);
    }

    send_req_feed(
        &mut cli,
        &mut srv,
        &[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"sec.example"),
            (b":path", b"/v1/secrets"),
            (b"x-api-secret", b"super-secret-key-999"),
            (b"x-custom-token", b"tok-secret-777"),
            (b"x-tenant", b"acme"),
        ],
        true,
    );
    assert_ni(srv.header_scratch(), b"x-api-secret", None, false);

    for _ in 0..3 {
        send_req_head_feed(&mut cli, &mut srv, &sens_req_head, b"https", Some(b"sec.example"), true);
        let sc = srv.header_scratch();
        assert_ni(sc, b"x-api-secret", None, true);
        assert_ni(sc, b"x-custom-token", None, true);
        let map = sc.to_header_map().unwrap();
        assert!(map.is_sensitive(b"x-api-secret") && map.is_sensitive(b"x-custom-token"));
    }
}

#[test]
fn hpack_decode_cache_preserves_insertions_after_16_headers() {
    for (total_hdrs, insert_idx, val_len) in [(17, 16, 4), (24, 23, 4), (25, 16, 4), (25, 23, 4), (20, 16, 600)] {
        let mut blk = Vec::new();
        for i in 0..total_hdrs {
            if i == insert_idx {
                enc_lit_hdr(0x40, b"x-late", &vec![b'a'; val_len], &mut blk);
            } else {
                blk.push(0x82); // :method: GET (static index 2, no dynamic insert)
            }
        }
        let (mut dec, mut sc) = (HpackDecoder::default(), HeaderBlockScratch::new());
        for round in 1..=4 {
            dec_into(&mut dec, &blk, &mut sc);
            assert_eq!((sc.len(), dec.dynamic_table().len()), (total_hdrs, round), "failed for total={total_hdrs} insert_idx={insert_idx} val_len={val_len} round={round}");
        }
        // Index the 4th dynamic table entry (static 61 + 4 = 65 -> 0x80 | 65 = 0xC1)
        dec_into(&mut dec, &[0x80u8 | 65], &mut sc);
        assert_eq!((sc.len(), sc.get(0).map(|(k, v)| (k, v.len()))), (1, Some((b"x-late".as_slice(), val_len))));
    }
}

#[test]
fn hpack_opt1_wide_32_headers_large_blocks_ni_and_varied_replay() {
    use IndexingMode::*;
    let sec = SecureConfig::new();

    for use_huff in [true, false] {
        for total in [17usize, 25, 32] {
            let ((mut enc, mut dec, mut sc), mut srv) = (enc_dec_sc(4096), srv());
            enc.set_use_huffman(use_huff);

            let build_wide = |path: &str, tail_val: &str| -> Vec<(String, String, IndexingMode)> {
                let mut v = vec![
                    (":method".into(), "POST".into(), Indexed),
                    (":scheme".into(), "https".into(), Indexed),
                    (":authority".into(), "wide32.example.com".into(), Indexed),
                    (":path".into(), path.into(), WithoutIndexing),
                ];
                v.extend((4..total - 1).map(|i| (format!("x-wide-header-{i:02}"), format!("wide-payload-value-{i:02}-0123456789abcdef"), if matches!(i, 24 | 27 | 31) { NeverIndexed } else { WithoutIndexing })));
                v.push(("x-tail-id".into(), tail_val.into(), if matches!(total - 1, 24 | 31) { NeverIndexed } else { WithoutIndexing }));
                v
            };
            let check_ni = |sc: &HeaderBlockScratch| assert!((0..total).all(|i| sc.is_never_indexed(i) == matches!(i, 24 | 27 | 31)));
            let mut verify_wide = |path: &str, tail_val: &str, sid: u32| {
                let owned = build_wide(path, tail_val);
                let w = rt_modes(&mut enc, &mut dec, &mut sc, &as_mode_pairs(&owned));
                let head = validate_h2_request(&sc, &sec).unwrap();
                assert_eq!((head.header_count, head.path(&sc), sc.get(total - 1)), (total, Some(path.as_bytes()), Some((b"x-tail-id".as_slice(), tail_val.as_bytes()))));
                check_ni(&sc);
                let (stream_id, ch, end_stream) = feed_req(&mut srv, &hdr_f(sid, true, true, &w));
                assert_eq!(
                    (stream_id, end_stream, ch.header_count, ch.path(srv.header_scratch()), srv.header_scratch().get(total - 1)),
                    (sid, true, total, Some(path.as_bytes()), Some((b"x-tail-id".as_slice(), tail_val.as_bytes())))
                );
                check_ni(srv.header_scratch());
            };

            for round in 0..4u32 {
                verify_wide("/v1/wide/base-0000", "tail-seed-0000", round * 2 + 1);
            }
            for j in 0..6u32 {
                verify_wide(&format!("/v1/wide/item-{j:04}?page={j}&expanded=true"), "tail-seed-0000", 21 + j * 4);
                verify_wide("/v1/wide/base-0000", &format!("tail-varied-{j:06}-abcdef"), 23 + j * 4);
            }

            let bad_path = build_wide("//invalid-double-slash", "tail-seed-0000");
            rt_modes(&mut enc, &mut dec, &mut sc, &as_mode_pairs(&bad_path));
            assert_eq!(validate_h2_request(&sc, &sec), Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)));
        }
    }

    let (mut enc, mut dec, mut sc) = enc_dec_sc(0);
    for _ in 0..3 {
        rt_check(&mut enc, &mut dec, &mut sc, &get5(b"grow.example.com", b"/v1/short", b"x-data", b"small"));
    }
    let big_val = "g".repeat(600);
    rt_check(&mut enc, &mut dec, &mut sc, &get5(b"grow.example.com", b"/v1/short", b"x-data", big_val.as_bytes()));
    assert_eq!((validate_h2_request(&sc, &sec).unwrap().header_count, sc.get(4)), (5, Some((b"x-data".as_slice(), big_val.as_bytes()))));
}

#[test]
fn hpack_opt2_enc_cache_header_map_outbound_varied_and_1024b_stack() {
    // 1. encode_header_map & encode_header_map_into_sink exact cache hits, NeverIndexed preservation, and SinkOverflow rollback
    for title_case in [false, true] {
        let map = if title_case {
            hm_from(&[(b"Accept", b"application/json", false), (b"User-Agent", b"marbhttp-opt2/1.0", false), (b"X-Secret-Key", b"sk-opt2-secret-999", true), (b"X-Tenant-Id", b"tenant-opt2-001", false)])
        } else {
            hm_from(&[(b"accept", b"application/json", false), (b"user-agent", b"marbhttp-opt2/1.0", false), (b"x-secret-key", b"sk-opt2-secret-999", true), (b"x-tenant-id", b"tenant-opt2-001", false)])
        };
        let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
        let mut wires = Vec::new();
        for _ in 0..5 {
            let mut w = Vec::new();
            enc.encode_header_map(&map, &mut w);
            dec.decode_into(&w, &mut sc, 65_536).unwrap();
            assert_eq!((sc.len(), sc.is_never_indexed(2), sc.is_never_indexed(3)), (4, true, false));
            assert_eq!(sc.get(2), Some((b"x-secret-key".as_slice(), b"sk-opt2-secret-999".as_slice())));
            wires.push(w);
        }
        // Warm cached repeats emit identical compact wire bytes
        assert_eq!(wires[3], wires[4]);
        assert!(wires[4].len() < wires[0].len());

        // Bounded SliceSink exact hit + overflow rollback
        let mut tiny = [0u8; 4];
        let mut tiny_sink = SliceSink::new(&mut tiny);
        let dyn_before = enc.dynamic_table().len();
        assert_eq!(enc.encode_header_map_into_sink(&map, &mut tiny_sink), Err(SinkOverflow));
        assert_eq!((tiny_sink.len(), enc.dynamic_table().len()), (0, dyn_before));

        let mut exact_buf = [0u8; 256];
        let mut exact_sink = SliceSink::new(&mut exact_buf);
        let n = enc.encode_header_map_into_sink(&map, &mut exact_sink).unwrap();
        assert_eq!(&exact_buf[..n], wires[4].as_slice());
        dec.decode_into(&exact_buf[..n], &mut sc, 65_536).unwrap();
        assert_eq!((sc.len(), sc.is_never_indexed(2)), (4, true));
    }

    // 2. Outbound send_request & send_request_head varied :path across 8, 16, and 24 headers (including >503B wire blocks)
    let cfg = super::common::h2_cfg().with_max_concurrent_streams(256).with_max_local_concurrent_streams(256);
    for hdr_count in [8usize, 16, 24] {
        let (mut cli, mut srv) = super::common::cli_srv_cfg(cfg, cfg);
        let extra: Vec<(String, String)> = (4..hdr_count).map(|i| (format!("x-out-hdr-{i:02}"), format!("outbound-val-{i:02}-0123456789abcdef0123456789"))).collect();
        let build_slice = |path: &str| owned_req("GET", "out.example.com", path, extra.iter().cloned());
        for round in 0..8u32 {
            let p = if round < 3 { "/v1/seed/path".to_string() } else { format!("/v1/orders/{round:04}/items?limit=50") };
            let owned = build_slice(&p);
            let (_, head, _) = send_req_feed(&mut cli, &mut srv, &as_pairs(&owned), true);
            assert_eq!((head.header_count, head.path(srv.header_scratch())), (hdr_count, Some(p.as_bytes())));
        }

        // Invalid varied :path must be rejected without corrupting connection state
        let bad_owned = build_slice("//bad-double-slash");
        let mut out = Vec::new();
        assert_eq!(cli.send_request(&as_pairs(&bad_owned), true, &mut out), Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)));
        assert!(out.is_empty());

        // Subsequent valid varied :path still succeeds cleanly
        let ok_owned = build_slice("/v1/orders/after-err");
        let (_, head, _) = send_req_feed(&mut cli, &mut srv, &as_pairs(&ok_owned), true);
        assert_eq!((head.header_count, head.path(srv.header_scratch())), (hdr_count, Some(b"/v1/orders/after-err".as_slice())));

        // send_request_head with lowercase and title-case HeaderMaps + varied :path
        let build_hm = |upper: bool| {
            let mut hm = HeaderMap::new();
            for (i, (k, v)) in extra.iter().enumerate() {
                let name = if upper { k.to_ascii_uppercase() } else { k.clone() };
                if i == 0 {
                    hm.append_sensitive(name.as_bytes(), v.as_bytes()).unwrap()
                } else {
                    hm.append(name.as_bytes(), v.as_bytes()).unwrap()
                }
            }
            hm
        };
        let (hm_lower, hm_upper) = (build_hm(false), build_hm(true));
        for round in 0..6u32 {
            let p = if round < 3 { "/v1/head/seed".to_string() } else { format!("/v1/head/item-{round:04}") };
            for hm in [&hm_lower, &hm_upper] {
                let rh = RequestHead::new(b"GET", p.as_bytes()).unwrap().with_headers(hm.clone());
                let (_, h, _) = send_req_head_feed(&mut cli, &mut srv, &rh, b"https", Some(b"out.example.com"), true);
                assert_eq!((h.header_count, h.path(srv.header_scratch()), srv.header_scratch().is_never_indexed(4)), (hdr_count, Some(p.as_bytes()), true));
            }
        }
    }
}

#[test]
fn hpack_opt3_16_alternating_endpoints_and_one_hit_scan_resistance() {
    let sec = SecureConfig::new();
    for n_endpoints in [5usize, 8, 16] {
        let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
        for round in 0..4usize {
            for ep in 0..n_endpoints {
                let auth = format!("ep-{ep:02}.example.com");
                let path = format!("/v1/ep-{ep:02}/items?r={round}");
                let hdr_name = format!("x-ep-hdr-{ep:02}");
                let hdr_val = format!("ep-val-{ep:02}");
                let hdrs = get5(auth.as_bytes(), path.as_bytes(), hdr_name.as_bytes(), hdr_val.as_bytes());
                rt_decode(&mut enc, &mut dec, &mut sc, &hdrs);
                let head = validate_h2_request(&sc, &sec).unwrap();
                assert_eq!((head.authority(&sc), head.path(&sc), sc.get(4)), (Some(auth.as_bytes()), Some(path.as_bytes()), Some((hdr_name.as_bytes(), hdr_val.as_bytes()))));
            }
        }
    }

    // One-hit scan resistance: warm a hot template, flood 32 unique one-hit blocks, confirm hot template stays intact
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    let hot = get5(b"hot.example.com", b"/v1/hot/status", b"x-service", b"core-api");
    for _ in 0..4 {
        rt_check(&mut enc, &mut dec, &mut sc, &hot);
    }
    for i in 0..32u32 {
        let auth = format!("scan-{i:03}.example.com");
        let path = format!("/v1/scan/unique-{i:04}");
        let val = format!("one-hit-{i:08x}");
        rt_check(&mut enc, &mut dec, &mut sc, &get5(auth.as_bytes(), path.as_bytes(), b"x-scan", val.as_bytes()));
    }
    rt_check(&mut enc, &mut dec, &mut sc, &hot);
    assert_eq!(validate_h2_request(&sc, &sec).unwrap().path(&sc), Some(b"/v1/hot/status".as_slice()));
}

#[test]
fn hpack_opt4_connection_size_and_heap_direct_cache_invariants() {
    assert!(core::mem::size_of::<H2Connection>() <= 896, "H2Connection size {} exceeds 896 B budget", core::mem::size_of::<H2Connection>());

    // Exercise cold allocation of DecCache::rest and EncCache SlotCache across full 8-slot MRU fill + eviction
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    for round in 0..3usize {
        for slot in 0..10usize {
            let auth = format!("heap-slot-{slot:02}.example.com");
            let path = format!("/v1/slot-{slot:02}/req");
            let hdrs = get5(auth.as_bytes(), path.as_bytes(), b"x-slot", auth.as_bytes());
            rt_check(&mut enc, &mut dec, &mut sc, &hdrs);
            assert_eq!((round < 3, sc.get(2), sc.get(3)), (true, Some((b":authority".as_slice(), auth.as_bytes())), Some((b":path".as_slice(), path.as_bytes()))));
        }
    }
}

#[test]
fn decode_loop_slow_clears_scratch_on_error() {
    let mut enc = HpackEncoder::new(0);
    let prefix_hdrs = owned_req("GET", "slow-err.example", "/slow", (0..18u8).map(|i| (format!("x-h-{i:02}"), format!("val-{i:02}"))));
    let mut base_wire = Vec::new();
    enc.encode_into(&as_pairs(&prefix_hdrs), &mut base_wire);

    let (mut dec, mut sc) = (HpackDecoder::default(), HeaderBlockScratch::new());
    dec.decode_into(&base_wire, &mut sc, 65_536).unwrap();
    assert_eq!(sc.len(), 22);

    // 1. InvalidTableIndex after >16 headers (inside decode_loop_slow)
    let mut bad_idx = base_wire.clone();
    bad_idx.push(0x80);
    assert_eq!(dec.decode_into(&bad_idx, &mut sc, 65_536), Err(H2Error::InvalidTableIndex));
    assert!(sc.is_empty());

    // 2. InvalidHuffman after >16 headers (inside decode_loop_slow)
    let mut bad_huff = base_wire.clone();
    bad_huff.extend_from_slice(&[0x00, 0x03, b'x', b'-', b'z', 0x81, 0x00]);
    assert_eq!(dec.decode_into(&bad_huff, &mut sc, 65_536), Err(H2Error::InvalidHuffman));
    assert!(sc.is_empty());

    // 3. HeaderListTooLarge after >16 headers (inside decode_loop_slow)
    assert_eq!(dec.decode_into(&base_wire, &mut sc, 700), Err(H2Error::HeaderListTooLarge));
    assert!(sc.is_empty());

    // Subsequent valid decode succeeds cleanly
    dec.decode_into(&base_wire, &mut sc, 65_536).unwrap();
    assert_eq!(sc.len(), 22);
}

#[test]
fn enc_cache_oversized_block_never_evicts_valid_entries() {
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    let hot = get5(b"hot-keep.example", b"/v1/hot", b"x-service", b"core");
    for _ in 0..3 {
        rt_check(&mut enc, &mut dec, &mut sc, &hot);
    }

    // Oversized block (> ENC_SEC_KV_MAX = 256 bytes) must not evict cached entries
    let big_val = vec![b'z'; 320];
    let big_pairs = get5(b"hot-keep.example", b"/v1/big", b"x-big-payload", &big_val);
    rt_check(&mut enc, &mut dec, &mut sc, &big_pairs);
    rt_check(&mut enc, &mut dec, &mut sc, &big_pairs);

    // Hot block still encodes identically and decodes cleanly
    let w1 = rt_decode(&mut enc, &mut dec, &mut sc, &hot);
    assert_scratch_eq(&sc, &hot);
    let w2 = rt_decode(&mut enc, &mut dec, &mut sc, &hot);
    assert_eq!(w1, w2);

    // Same check through H2Connection::send_request_head (store_enc_sec_head)
    let (mut cli, mut srv) = cli_srv();
    let hot_head = RequestHead::new(b"GET", b"/v1/hot-head").unwrap().with_headers(hm_from(&[(b"x-tenant", b"acme", false)]));
    for _ in 0..3 {
        let (_, head, _) = send_req_head_feed(&mut cli, &mut srv, &hot_head, b"https", Some(b"hot-head.example"), true);
        assert_eq!(head.path(srv.header_scratch()), Some(b"/v1/hot-head".as_slice()));
    }
    let big_head = RequestHead::new(b"GET", b"/v1/big-head").unwrap().with_headers(hm_from(&[(b"x-big", &big_val, false)]));
    for _ in 0..2 {
        let (_, head, _) = send_req_head_feed(&mut cli, &mut srv, &big_head, b"https", Some(b"hot-head.example"), true);
        assert_eq!(head.path(srv.header_scratch()), Some(b"/v1/big-head".as_slice()));
    }
    let (_, head, _) = send_req_head_feed(&mut cli, &mut srv, &hot_head, b"https", Some(b"hot-head.example"), true);
    assert_eq!(head.path(srv.header_scratch()), Some(b"/v1/hot-head".as_slice()));
}

#[test]
fn dec_cache_slot_ring_and_single_pass_mid_diff_roundtrip() {
    let sec = SecureConfig::new();
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    // Warm 10 distinct templates (> 1 inline mru + 7 SlotRing = 8 total slots)
    for round in 0..3usize {
        for tpl in 0..10usize {
            let auth = format!("ring-{tpl:02}.example.com");
            let path = format!("/v1/ring-{tpl:02}/r{round}");
            let mid = format!("mid-val-{tpl:02}-r{round}");
            let hdrs: &[(&[u8], &[u8])] =
                &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", auth.as_bytes()), (b":path", path.as_bytes()), (b"x-mid-var", mid.as_bytes()), (b"x-fixed-tail", b"constant-tail-value")];
            rt_check(&mut enc, &mut dec, &mut sc, hdrs);
            let head = validate_h2_request(&sc, &sec).unwrap();
            assert_eq!(
                (head.authority(&sc), head.path(&sc), sc.get(4), sc.get(5)),
                (Some(auth.as_bytes()), Some(path.as_bytes()), Some((b"x-mid-var".as_slice(), mid.as_bytes())), Some((b"x-fixed-tail".as_slice(), b"constant-tail-value".as_slice())))
            );
        }
    }

    // Exercise enc_sec_check_mid and try_decode_prefix_mid_suffix with variation at index 0, middle, and tail
    let (mut enc2, mut dec2, mut sc2) = enc_dec_sc(4096);
    let base: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"mid-diff.example"), (b":path", b"/v1/base"), (b"x-a", b"alpha"), (b"x-b", b"beta")];
    for _ in 0..3 {
        rt_check(&mut enc2, &mut dec2, &mut sc2, base);
    }
    let variants: &[&[(&[u8], &[u8])]] = &[
        &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"mid-diff.example"), (b":path", b"/v1/base"), (b"x-a", b"alpha"), (b"x-b", b"beta")],
        &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"mid-diff.example"), (b":path", b"/v1/varied-mid-path"), (b"x-a", b"alpha"), (b"x-b", b"beta")],
        &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"mid-diff.example"), (b":path", b"/v1/base"), (b"x-a", b"alpha"), (b"x-b", b"gamma-tail")],
    ];
    for &v in variants {
        rt_check(&mut enc2, &mut dec2, &mut sc2, v);
        assert!(validate_h2_request(&sc2, &sec).is_ok());
    }
}

#[test]
fn hpack_flat_arena_compaction_wraparound_eviction_and_reset_hygiene() {
    let sec = SecureConfig::new();
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);

    // Phase 1: Drive > 36 distinct repeated templates (both small inline-wire <= 192 B and overflow-wire > 192 B)
    // to force repeated flat byte-arena compaction, LRU wraparound, and eviction across both DecCache & EncCache.
    for tpl in 0..36usize {
        let auth = format!("arena-{tpl:02}.example.com");
        let path = format!("/v2/arena/template-{tpl:02}/items?page={tpl}");
        let mut owned = owned_req("POST", &auth, &path, [(format!("x-tpl-{tpl:02}"), format!("value-{tpl:02}-payload-0123456789abcdef"))]);
        if tpl % 3 == 0 {
            for j in 0..5usize {
                owned.push((format!("x-extra-{tpl:02}-{j}"), format!("long-arena-value-{tpl:02}-{j}-abcdefghijklmnopqrstuvwxyz0123456789")));
            }
        }
        let refs = as_pairs(&owned);
        for _ in 0..3 {
            rt_decode(&mut enc, &mut dec, &mut sc, &refs);
            assert_scratch_eq(&sc, &refs);
            assert!(validate_h2_request(&sc, &sec).is_ok());
        }
    }

    // Phase 2: Direct DecCache flat-arena replay across 16 static-wire templates (no dynamic-table epoch drift)
    // so saved wire blocks replay directly out of the compacted flat arena.
    let mut enc_nod = HpackEncoder::new(0);
    let mut cached_wires = Vec::new();
    for tpl in 0..16usize {
        let auth = format!("replay-{tpl:02}.example.com");
        let path = format!("/v2/replay/{tpl:02}");
        let mut owned = owned_req("GET", &auth, &path, [(format!("x-r-{tpl:02}"), format!("val-{tpl:02}-0123456789abcdef"))]);
        if tpl % 2 == 0 {
            owned.extend((0..5usize).map(|j| (format!("x-pad-{tpl:02}-{j}"), format!("pad-arena-wire-{tpl:02}-{j}-abcdefghijklmnopqrstuvwxyz"))));
        }
        let refs = as_pairs(&owned);
        let mut wire = Vec::new();
        enc_nod.encode_into(&refs, &mut wire);
        for _ in 0..2 {
            dec.decode_into(&wire, &mut sc, 65_536).unwrap();
            assert_scratch_eq(&sc, &refs);
        }
        if tpl >= 8 {
            cached_wires.push((wire, owned));
        }
    }

    let check_cached = |dec: &mut HpackDecoder, sc: &mut HeaderBlockScratch, validate: bool| {
        for (wire, owned) in &cached_wires {
            let refs = as_pairs(owned);
            dec.decode_into(wire, sc, 65_536).unwrap();
            assert_scratch_eq(sc, &refs);
            if validate {
                assert!(validate_h2_request(sc, &sec).is_ok());
            }
        }
    };
    // Re-decode the most recent 8 cached templates directly after arena compaction.
    check_cached(&mut dec, &mut sc, true);

    // Error-path hygiene: invalid Huffman and HeaderListTooLarge must clear scratch and preserve warm flat-arena slots.
    let mut bad_huff = cached_wires[0].0.clone();
    bad_huff.extend_from_slice(&[0x00, 0x03, b'x', b'-', b'z', 0x81, 0x00]);
    assert_eq!(dec.decode_into(&bad_huff, &mut sc, 65_536), Err(H2Error::InvalidHuffman));
    assert!(sc.is_empty());
    assert_eq!(dec.decode_into(&cached_wires[0].0, &mut sc, 64), Err(H2Error::HeaderListTooLarge));
    assert!(sc.is_empty());

    // Previously cached flat-arena slots remain valid and decodable after errors.
    check_cached(&mut dec, &mut sc, false);

    // Phase 3: Reset hygiene: protocol max table size change & Huffman toggle must reset arenas cleanly.
    dec.set_protocol_max_table_size(1024);
    enc.set_max_table_size(1024);
    enc.set_use_huffman(false);
    for tpl in 0..12usize {
        let auth = format!("post-reset-{tpl:02}.example.com");
        let path = format!("/v2/reset/{tpl:02}");
        let hdrs = get5(auth.as_bytes(), path.as_bytes(), b"x-reset", auth.as_bytes());
        for _ in 0..2 {
            rt_check(&mut enc, &mut dec, &mut sc, &hdrs);
            assert_eq!(validate_h2_request(&sc, &sec).unwrap().path(&sc), Some(path.as_bytes()));
        }
    }
}

#[test]
fn hpack_tx_name_bit_seeds_lazy_encoder_and_rolls_back_cleanly() {
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"tx-seed.example"), (b":path", b"/tx"), (b"x-custom-dup", b"first-value"), (b"x-custom-dup", b"second-value")];

    // Overflow on a tiny slice must roll back dynamic table cleanly without panicking or corrupting state.
    assert!(enc.encode_into_slice(hdrs, &mut [0u8; 8]).is_none() && enc.dynamic_table().is_empty());

    // Now encode into a sufficient slice; lazy seed must be initialized before TxPendingLog.
    let mut buf = [0u8; 256];
    let n = rt_slice_check(&mut enc, &mut dec, &mut sc, hdrs, &mut buf);
    assert!(!enc.dynamic_table().is_empty());

    // Second transactional encode reuses dynamic entries and round-trips identically.
    assert!(rt_slice_check(&mut enc, &mut dec, &mut sc, hdrs, &mut buf) < n);
}

#[test]
fn hpack_encode_into_slice_empty_dynamic_table_does_not_poison_cache() {
    let (mut enc, mut dec, mut sc) = (HpackEncoder::new(0), HpackDecoder::new(4096), HeaderBlockScratch::new());
    let hdrs = get5(b"empty-dyn.example", b"/cache", b"x-tenant", b"alpha");
    let mut buf = [0u8; 256];
    for _ in 0..4 {
        rt_slice_check(&mut enc, &mut dec, &mut sc, &hdrs, &mut buf);
        assert!(enc.dynamic_table().is_empty());
    }

    // Enabling dynamic table afterward must transition cleanly to dynamic indexing once DTSU is emitted.
    enc.set_max_table_size(4096);
    assert!(enc.encode_into_slice(&hdrs, &mut buf).is_none());
    let wire = rt_check(&mut enc, &mut dec, &mut sc, &hdrs);
    assert!(rt_slice_check(&mut enc, &mut dec, &mut sc, &hdrs, &mut buf) < wire.len());
}

#[test]
fn hpack_dynamic_priority_header_across_evictions_and_resizes() {
    let mut enc = HpackEncoder::new(512);
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_require_preface(false).with_header_table_size(512));
    let prio_hdrs = get5(b"prio.example", b"/p", b"priority", b"u=1, i");
    let expected_prio = StreamPriority { urgency: 1, incremental: true };

    let mut sid = 1u32;
    let feed_hdrs = |enc: &mut HpackEncoder, srv: &mut H2Connection, sid: &mut u32, hdrs: &[(&[u8], &[u8])]| -> StreamPriority {
        let mut blk = Vec::new();
        enc.encode_into(hdrs, &mut blk);
        assert_eq!(feed_req(srv, &hdr_f(*sid, false, true, &blk)).0, *sid);
        let p = srv.stream_priority(*sid);
        *sid += 2;
        p
    };

    // Insert priority into dynamic table, then hit it via dynamic index.
    for _ in 0..3 {
        assert_eq!(feed_hdrs(&mut enc, &mut srv, &mut sid, &prio_hdrs), expected_prio);
    }

    // Evict everything via large custom headers.
    let big_val = vec![b'x'; 200];
    let evict_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"prio.example"), (b":path", b"/evict"), (b"x-fill-1", &big_val), (b"x-fill-2", &big_val)];
    assert_eq!(feed_hdrs(&mut enc, &mut srv, &mut sid, evict_hdrs), StreamPriority::DEFAULT);

    // Shrink dynamic table via DTSU, re-insert priority, and re-hit via dynamic index.
    enc.set_max_table_size(128);
    assert_eq!(feed_hdrs(&mut enc, &mut srv, &mut sid, &prio_hdrs), expected_prio);
    assert_eq!(feed_hdrs(&mut enc, &mut srv, &mut sid, &prio_hdrs), expected_prio);
}

#[test]
fn hpack_wire_tail4_varied_blocks_and_inline_overflow_spill() {
    let (mut enc, mut dec, mut sc) = (HpackEncoder::new(0), HpackDecoder::new(4096), HeaderBlockScratch::new());
    enc.set_use_huffman(false);

    // Same length and identical last byte ('Z'), differing only in the 3rd-to-last byte -> exercises wire_tail4.
    let base_hdrs = get5(b"tail4.example", b"/t", b"x-id", b"req-AAA-Z");
    let alt_hdrs = get5(b"tail4.example", b"/t", b"x-id", b"req-BBB-Z");
    let (mut w_base, mut w_alt) = (Vec::new(), Vec::new());
    enc.encode_into(&base_hdrs, &mut w_base);
    enc.encode_into(&alt_hdrs, &mut w_alt);
    assert_eq!((w_base.len(), w_base.last()), (w_alt.len(), w_alt.last()));
    for (w, h, reps) in [(&w_base, &base_hdrs[..], 3), (&w_alt, &alt_hdrs[..], 1)] {
        for _ in 0..reps {
            dec_check(&mut dec, &mut sc, w, h);
        }
    }

    // Varied middle header whose expanded value pushes total decoded bytes across the 512B inline slab boundary.
    let (pad, big_mid_val) = ("p".repeat(420), "m".repeat(120));
    let small_mid: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"spill.example"), (b":path", b"/s"), (b"x-mid", b"short"), (b"x-pad", pad.as_bytes())];
    let big_mid: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"spill.example"), (b":path", b"/s"), (b"x-mid", big_mid_val.as_bytes()), (b"x-pad", pad.as_bytes())];
    for _ in 0..3 {
        rt_check(&mut enc, &mut dec, &mut sc, small_mid);
    }
    rt_check(&mut enc, &mut dec, &mut sc, big_mid);
}

#[test]
fn hpack_scaled_64_slot_multiplexed_decode_and_encode() {
    for table_size in [0usize, 4096usize] {
        let (mut enc, mut dec, mut sc) = enc_dec_sc(table_size);
        let shapes: Vec<Vec<(String, String)>> = (0..40usize)
            .map(|i| owned_req("GET", &format!("svc-{i:02}.example.com"), &format!("/api/v1/endpoint/{i:02}"), [("x-tenant".into(), format!("tenant-{i:02}")), ("x-request-id".into(), format!("req-{i:02}-base"))]))
            .collect();
        // Warm all 40 shapes (well above the old 8-slot limit) across 3 passes.
        let mut wires = Vec::with_capacity(shapes.len());
        for pass in 0..3 {
            wires.clear();
            for shape in &shapes {
                let wire = rt_check(&mut enc, &mut dec, &mut sc, &as_pairs(shape));
                if pass == 2 {
                    wires.push(wire);
                }
            }
        }
        // Re-decode all 40 cached wire blocks in reverse order (non-MRU O(1) lookups).
        for (shape, wire) in shapes.iter().zip(&wires).rev() {
            dec_check(&mut dec, &mut sc, wire, &as_pairs(shape));
        }
        // Varied tail values across all 40 multiplexed shapes.
        for (i, shape) in shapes.iter().enumerate() {
            let mut varied = shape.clone();
            varied[5].1 = format!("req-{i:02}-varied-999");
            rt_check(&mut enc, &mut dec, &mut sc, &as_pairs(&varied));
        }
    }
}

#[test]
fn hpack_17_to_64_headers_inline_and_cache_fast_paths() {
    for &count in &[17usize, 24, 33, 48, 64] {
        for &table_size in &[0usize, 4096] {
            let (mut enc, mut dec, mut sc) = enc_dec_sc(table_size);
            let owned = owned_req("POST", "wide.example.com", "/v2/wide", (4..count).map(|i| (format!("x-h-{i:02}"), format!("val-{i:02}"))));
            let pairs = as_pairs(&owned);
            // Run 4 rounds to trigger cache admission, replay, and steady-state cache hits.
            for _ in 0..4 {
                rt_check(&mut enc, &mut dec, &mut sc, &pairs);
            }
            // Varied middle and tail values on wide blocks.
            let mut varied_tail = owned.clone();
            varied_tail[count - 1].1 = "varied-tail-value".into();
            rt_check(&mut enc, &mut dec, &mut sc, &as_pairs(&varied_tail));
        }
    }

    // Verify 64-bit never_indexed_mask tracks never-indexed headers at indices >= 32 (up to 63).
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    let owned: Vec<(String, String, IndexingMode)> =
        (0..64usize).map(|i| (format!("x-ni-{i:02}"), format!("secret-{i:02}"), if matches!(i, 0 | 17 | 32 | 47 | 63) { IndexingMode::NeverIndexed } else { IndexingMode::Indexed })).collect();
    let modes = as_mode_pairs(&owned);
    for _ in 0..4 {
        assert!(!rt_modes(&mut enc, &mut dec, &mut sc, &modes).is_empty());
        assert_eq!(sc.len(), 64);
        for (i, (k, v, m)) in owned.iter().enumerate() {
            assert_eq!((sc.get(i), sc.is_never_indexed(i)), (Some((k.as_bytes(), v.as_bytes())), *m == IndexingMode::NeverIndexed), "idx {i}");
        }
    }
}

#[test]
fn hpack_varied_sensitive_mixed_case_headermap_and_modes() {
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    let make_hm = |tok: &[u8], trace: &[u8]| hm_from(&[(b"accept", b"application/json", false), (b"X-Trace-Id", trace, false), (b"authorization", tok, true), (b"X-Custom-Secret", tok, true)]);
    let rt_hm = |enc: &mut HpackEncoder, dec: &mut HpackDecoder, sc: &mut HeaderBlockScratch, hm: &HeaderMap, use_sink: bool| {
        if use_sink {
            let mut buf = [0u8; 512];
            let n = enc.encode_header_map_into_sink(hm, &mut SliceSink::new(&mut buf)).unwrap();
            dec.decode_into(&buf[..n], sc, 65_536).unwrap();
        } else {
            let mut wire = Vec::new();
            enc.encode_header_map(hm, &mut wire);
            dec.decode_into(&wire, sc, 65_536).unwrap();
        }
    };
    let base = make_hm(b"Bearer tok-0", b"trace-0");
    for _ in 0..3 {
        rt_hm(&mut enc, &mut dec, &mut sc, &base, false);
        assert_ni(&sc, b"authorization", Some(b"Bearer tok-0"), true);
        assert_ni(&sc, b"x-custom-secret", Some(b"Bearer tok-0"), true);
        assert_ni(&sc, b"x-trace-id", Some(b"trace-0"), false);
    }
    let dyn_before = dec.dynamic_table().len();
    for i in 1..=5 {
        let tok = format!("Bearer secret-token-{i:04}");
        let hm = make_hm(tok.as_bytes(), b"trace-0");
        for use_sink in [false, true] {
            rt_hm(&mut enc, &mut dec, &mut sc, &hm, use_sink);
            assert_ni(&sc, b"authorization", Some(tok.as_bytes()), true);
            assert_ni(&sc, b"x-custom-secret", Some(tok.as_bytes()), true);
            assert_eq!(dec.dynamic_table().len(), dyn_before);
        }
    }
    for i in 1..=4 {
        let tr = format!("trace-varied-{i}");
        rt_hm(&mut enc, &mut dec, &mut sc, &make_hm(b"Bearer tok-0", tr.as_bytes()), false);
        assert_ni(&sc, b"x-trace-id", Some(tr.as_bytes()), false);
        assert_ni(&sc, b"authorization", Some(b"Bearer tok-0"), true);
    }

    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    fn mk_modes(k: &[u8]) -> [(&[u8], &[u8], IndexingMode); 6] {
        use IndexingMode::*;
        [(b":method", b"GET", Indexed), (b":scheme", b"https", Indexed), (b":authority", b"modes.example", Indexed), (b":path", b"/m", Indexed), (b"x-api-key", k, NeverIndexed), (b"x-nonce", b"nonce-0", WithoutIndexing)]
    }
    for _ in 0..3 {
        assert!(!rt_modes(&mut enc, &mut dec, &mut sc, &mk_modes(b"key-0")).is_empty());
    }
    let dyn_before = dec.dynamic_table().len();
    for i in 1..=4 {
        let k = format!("key-varied-{i}");
        let varied = mk_modes(k.as_bytes());
        assert!(!rt_modes(&mut enc, &mut dec, &mut sc, &varied).is_empty());
        assert_ni(&sc, b"x-api-key", Some(k.as_bytes()), true);
        assert_ni(&sc, b"x-nonce", Some(b"nonce-0"), false);
        assert_eq!(dec.dynamic_table().len(), dyn_before);
        let mut sink_buf = [0u8; 512];
        let n = enc.encode_headers_with_modes_into_sink(&varied, &mut SliceSink::new(&mut sink_buf)).unwrap();
        dec.decode_into(&sink_buf[..n], &mut sc, 65_536).unwrap();
        assert_ni(&sc, b"x-api-key", Some(k.as_bytes()), true);
        assert_eq!(dec.dynamic_table().len(), dyn_before);
    }

    let (mut cli, mut srv) = cli_srv();
    let make_req = |tok: &[u8]| req_head(b"GET", b"/secure", &[(b"X-Client-Ver", b"2.0", false), (b"authorization", tok, true)]);
    for _ in 0..3 {
        assert_eq!(send_req_head_feed(&mut cli, &mut srv, &make_req(b"Bearer init"), b"https", Some(b"sec.example"), true).1.header_count, 6);
    }
    for i in 1..=4 {
        let tok = format!("Bearer conn-secret-{i}");
        assert_eq!(send_req_head_feed(&mut cli, &mut srv, &make_req(tok.as_bytes()), b"https", Some(b"sec.example"), true).1.header_count, 6);
    }
    fn mk_sec<'a>(path: &'a [u8], name: &'a [u8], val: &'a [u8]) -> [(&'a [u8], &'a [u8], IndexingMode); 5] {
        use IndexingMode::*;
        [(b":method", b"GET", Indexed), (b":scheme", b"https", Indexed), (b":authority", b"sec.example", Indexed), (b":path", path, Indexed), (name, val, NeverIndexed)]
    }
    for i in 0..5 {
        let key = format!("mode-secret-{i}");
        let mut wire = Vec::new();
        let sid = cli.send_request_with_modes(&mk_sec(b"/modes", b"x-secret", key.as_bytes()), true, &mut wire).unwrap();
        let (stream_id, head, end_stream) = feed_req(&mut srv, &wire);
        assert_eq!((stream_id, head.header_count, end_stream), (sid, 5, true));
    }
    let mut bad_wire = Vec::new();
    assert_eq!((cli.send_request_with_modes(&mk_sec(b"/bad", b"X-Upper-Bad", b"v"), true, &mut bad_wire), bad_wire.is_empty()), (Err(H2Error::InvalidHeaderName), true));
}

#[test]
fn hpack_large_varied_outbound_block_vec_fallback() {
    let (mut cli, mut srv) = cli_srv();
    let owned = owned_req("POST", "large.example.com", "/v1/large", (4..40).map(|i| (format!("x-large-hdr-{i:02}"), format!("payload-value-{i:02}-0123456789abcdef0123456789"))));
    let pairs = as_pairs(&owned);
    for _ in 0..3 {
        assert_eq!(send_req_feed(&mut cli, &mut srv, &pairs, true).1.header_count, 40);
    }
    for i in 1..=3 {
        let mut varied = owned.clone();
        varied[39].1 = format!("varied-large-tail-{i:04}-abcdefghijklmnopqrstuvwxyz");
        assert_eq!(send_req_feed(&mut cli, &mut srv, &as_pairs(&varied), true).1.header_count, 40);
    }
}

#[test]
fn hpack_cache_init_small_stack_thread() {
    std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(|| {
            let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
            for _ in 0..4 {
                rt_check(&mut enc, &mut dec, &mut sc, STD_POST_HDRS);
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn outbound_head_single_pass_varied_value_capture_and_skip_host() {
    let (mut cli, mut srv) = cli_srv();
    let make_head = |path: &[u8], mid: &[u8], tail: &[u8], extra_large: bool| {
        let mut hm = hm_from(&[(b"Host", b"ignored.example", false), (b"X-Mid-Header", mid, false), (b"Authorization", b"Bearer secret-tok", true)]);
        if extra_large {
            for i in 0..28usize {
                hm.append(format!("x-pad-{i:02}").as_bytes(), format!("pad-value-{i:02}-0123456789abcdefghijklmnopqrstuvwxyz").as_bytes()).unwrap();
            }
        }
        hm.append(b"x-request-id", tail).unwrap();
        RequestHead::new(b"GET", path).unwrap().with_headers(hm)
    };
    // Warm the OutboundHeaders::Head cache entry (skip_host = true, mixed-case custom name, sensitive auth)
    let base = make_head(b"/v1/base", b"mid-0", b"req-0000", false);
    for _ in 0..3 {
        let (_, head, _) = send_req_head_feed(&mut cli, &mut srv, &base, b"https", Some(b"api.example.com"), true);
        assert_eq!(head.path(srv.header_scratch()), Some(b"/v1/base".as_slice()));
    }
    for (p, m, t) in [(b"/v1/varied-path".as_slice(), b"mid-0".as_slice(), b"req-0000".as_slice()), (b"/v1/base", b"mid-varied-99", b"req-0000"), (b"/v1/base", b"mid-0", b"req-9999")] {
        let (_, head, _) = send_req_head_feed(&mut cli, &mut srv, &make_head(p, m, t, false), b"https", Some(b"api.example.com"), true);
        let sc = srv.header_scratch();
        assert_eq!((head.path(sc), hdr_val(sc, b"x-mid-header"), hdr_val(sc, b"x-request-id")), (Some(p), Some(m), Some(t)));
        assert!(has_no_hdr(sc, b"host") && sc.iter_with_never_indexed().any(|(k, _, ni)| k == b"authorization" && ni));
    }
    let big_base = make_head(b"/v1/big", b"mid-0", b"big-req-0", true);
    for _ in 0..3 {
        assert_eq!(send_req_head_feed(&mut cli, &mut srv, &big_base, b"https", Some(b"api.example.com"), true).1.path(srv.header_scratch()), Some(b"/v1/big".as_slice()));
    }
    let (_, head, _) = send_req_head_feed(&mut cli, &mut srv, &make_head(b"/v1/big", b"mid-0", b"big-req-varied-vec", true), b"https", Some(b"api.example.com"), true);
    assert_eq!((head.path(srv.header_scratch()), hdr_val(srv.header_scratch(), b"x-request-id")), (Some(b"/v1/big".as_slice()), Some(b"big-req-varied-vec".as_slice())));
}

#[test]
fn compact_hpack_cache_ceiling_and_shared_fast_req_parity() {
    assert!(core::mem::size_of::<H2Connection>() <= 896);
    assert!(core::mem::size_of::<HeaderBlockScratch>() <= 2048);

    // Drive 72 distinct 18-header blocks (exceeding both 64 slots and 1024 aux / 48 KiB pool bounds)
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    let sec = SecureConfig::new();
    for tpl in 0..72usize {
        let auth = format!("compact-{tpl:02}.example.com");
        let path = format!("/v1/compact/{tpl:02}");
        let owned = owned_req("POST", &auth, &path, (0..14usize).map(|j| (format!("x-c-{j:02}"), format!("v-{tpl:02}-{j:02}-0123456789abcdef"))));
        let refs = as_pairs(&owned);
        for _ in 0..2 {
            rt_decode(&mut enc, &mut dec, &mut sc, &refs);
            assert_scratch_eq(&sc, &refs);
            let head = validate_h2_request(&sc, &sec).unwrap();
            assert_eq!((head.authority(&sc), head.path(&sc), head.header_count), (Some(auth.as_bytes()), Some(path.as_bytes()), 18));
        }
    }

    // Shared FastReqCache parity: content-length, priority, varied path/authority/tail, and strict limit rejections
    let (mut enc2, mut dec2, mut sc2) = enc_dec_sc(4096);
    let base: &[(&[u8], &[u8])] =
        &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"fastreq.example.com"), (b":path", b"/v1/items"), (b"content-length", b"42"), (b"priority", b"u=1, i"), (b"x-trace", b"trace-0001")];
    for _ in 0..3 {
        rt_decode(&mut enc2, &mut dec2, &mut sc2, base);
        let head = validate_h2_request(&sc2, &sec).unwrap();
        assert_eq!((head.content_length, head.authority(&sc2), head.path(&sc2), head.scheme(&sc2)), (Some(42), Some(b"fastreq.example.com".as_slice()), Some(b"/v1/items".as_slice()), Some(b"https".as_slice())),);
    }
    // Enforce tight SecureConfig limits on cached FastReqCache (must fall back / reject cleanly)
    let mut tight_cl = sec;
    tight_cl.max_content_length = 10;
    assert_eq!(validate_h2_request(&sc2, &tight_cl), Err(H2Error::HeaderSecurity(SecureError::ContentLengthTooLarge)));
    let mut tight_val = sec;
    tight_val.max_value = 5;
    assert_eq!(validate_h2_request(&sc2, &tight_val), Err(H2Error::HeaderSecurity(SecureError::TooLarge)));
    // Reject double-slash path even on varied-path hit
    let bad_path: &[(&[u8], &[u8])] =
        &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"fastreq.example.com"), (b":path", b"//evil"), (b"content-length", b"42"), (b"priority", b"u=1, i"), (b"x-trace", b"trace-0001")];
    rt_decode(&mut enc2, &mut dec2, &mut sc2, bad_path);
    assert_eq!(validate_h2_request(&sc2, &sec), Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)));
}

#[test]
fn populate_header_map_prevalidated_fast_path_and_strict_rejection() {
    use IndexingMode::*;
    // 1. All-prevalidated HPACK block (fast bulk path) into empty and pre-populated HeaderMap
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    rt_modes(
        &mut enc,
        &mut dec,
        &mut sc,
        &[
            (b":method", b"GET", Indexed),
            (b":scheme", b"https", Indexed),
            (b":authority", b"map.example", Indexed),
            (b":path", b"/items", Indexed),
            (b"accept", b"application/json", Indexed),
            (b"authorization", b"Bearer secret-tok", NeverIndexed),
            (b"x-custom", b"hello-world", WithoutIndexing),
            (b"x-secret", b"top-secret", NeverIndexed),
        ],
    );

    for map in [sc.to_header_map().unwrap(), sc.to_header_map_with_seed(0x1234_5678_9ABC_DEF0).unwrap()] {
        assert_eq!(
            (map.len(), map.get(b"accept"), map.get(b"authorization"), map.get(b"x-custom"), map.get(b"x-secret")),
            (4, Some(b"application/json".as_slice()), Some(b"Bearer secret-tok".as_slice()), Some(b"hello-world".as_slice()), Some(b"top-secret".as_slice()))
        );
        assert!(map.is_sensitive(b"authorization") && map.is_sensitive(b"x-secret") && !map.is_sensitive(b"accept") && !map.is_sensitive(b"x-custom"));
    }

    let mut existing = hm_from(&[(b"x-pre", b"keep", false)]);
    sc.populate_header_map(&mut existing).unwrap();
    assert_eq!((existing.len(), existing.get(b"x-pre"), existing.get(b"x-custom"), existing.is_sensitive(b"x-secret")), (5, Some(b"keep".as_slice()), Some(b"hello-world".as_slice()), true));

    // 2. Static-only block (static_len != 0) and pseudo-only block
    let mut sc_static = HeaderBlockScratch::new();
    dec.decode_into(&[0x82, 0x84, 0x90], &mut sc_static, 65_536).unwrap(); // :method GET, :path /, accept-encoding: gzip, deflate
    let m_static = sc_static.to_header_map().unwrap();
    assert_eq!((m_static.len(), m_static.get(b"accept-encoding")), (1, Some(b"gzip, deflate".as_slice())));

    dec.decode_into(&[0x82, 0x84], &mut sc_static, 65_536).unwrap();
    assert!(sc_static.to_header_map().unwrap().is_empty());

    // 3. Mixed provenance fallback (pre-validated + push_raw underscore/uppercase/HTAB) and >64 headers
    sc.push_raw(b"X_Mixed_Hdr", b"a\tb").unwrap();
    let m_mixed = sc.to_header_map().unwrap();
    assert_eq!((m_mixed.len(), m_mixed.get(b"x_mixed_hdr"), m_mixed.is_sensitive(b"x-secret")), (5, Some(b"a\tb".as_slice()), true));

    let many_owned: Vec<(String, String)> = (0..70usize).map(|i| (format!("x-h-{i:02}"), format!("v-{i:02}"))).collect();
    rt_decode(&mut enc, &mut dec, &mut sc_static, &as_pairs(&many_owned));
    let m_many = sc_static.to_header_map().unwrap();
    assert_eq!((m_many.len(), m_many.get(b"x-h-00"), m_many.get(b"x-h-69")), (70, Some(b"v-00".as_slice()), Some(b"v-69".as_slice())));

    // 4. Strict rejection of invalid headers via push_raw and raw HPACK wire literals
    for (bad_k, bad_v, expected) in [
        (b"".as_slice(), b"ok".as_slice(), SecureError::MalformedHeaderName),
        (b"bad name", b"ok", SecureError::MalformedHeaderName),
        (b"bad\x00name", b"ok", SecureError::MalformedHeaderName),
        (b"x-ok", b"bad\r\nval", SecureError::MalformedHeaderValue),
        (b"x-ok", b"bad\x00val", SecureError::MalformedHeaderValue),
    ] {
        let mut sc_bad = HeaderBlockScratch::new();
        sc_bad.push_raw(b"x-valid", b"1").unwrap();
        sc_bad.push_raw(bad_k, bad_v).unwrap();
        assert_eq!(sc_bad.to_header_map().unwrap_err(), H2Error::HeaderSecurity(expected));

        // Also decode via raw HPACK literal-without-indexing wire bytes
        let mut wire = Vec::new();
        enc_lit_hdr(0x00, bad_k, bad_v, &mut wire);
        let mut sc_wire = HeaderBlockScratch::new();
        dec_into(&mut dec, &wire, &mut sc_wire);
        assert_eq!(sc_wire.to_header_map().unwrap_err(), H2Error::HeaderSecurity(expected));
    }
}

#[test]
fn hpack_mru_oversized_block_does_not_corrupt_tail_fast_path() {
    let (mut enc, mut dec, mut sc, sec) = (HpackEncoder::new(0), HpackDecoder::new(4096), HeaderBlockScratch::new(), SecureConfig::new());
    enc.set_use_huffman(false);
    let big_val = vec![b'b'; 220];
    let (req_a, req_b, req_c, req_d) = (
        get5(b"tenant-a.example.com", b"/tenant-a/item", b"x-tail-hdr", b"val-a-01"),
        get5(b"tenant-b.example.com", b"/tenant-b/item", b"x-tail-hdr", &big_val),
        get5(b"tenant-a.example.com", b"/tenant-a/item", b"x-tail-hdr", b"val-c-99"),
        get5(b"tenant-b.example.com", b"/tenant-b/item", b"x-tail-hdr", b"short-b1"),
    );
    let [wire_a, wire_b, wire_c, wire_d] = [&req_a, &req_b, &req_c, &req_d].map(|r| {
        let mut w = Vec::new();
        enc.encode_into(r, &mut w);
        w
    });
    assert!(wire_a.len() <= 192 && wire_b.len() > 192 && wire_c.len() <= 192 && wire_d.len() <= 192);

    for (w, r, reps) in [(&wire_a, &req_a, 3), (&wire_b, &req_b, 3), (&wire_c, &req_c, 1)] {
        for _ in 0..reps {
            dec_check(&mut dec, &mut sc, w, r);
        }
    }
    let head_c = validate_h2_request(&sc, &sec).unwrap();
    assert_eq!((head_c.authority(&sc), head_c.path(&sc)), (Some(b"tenant-a.example.com".as_slice()), Some(b"/tenant-a/item".as_slice())));

    for (w, r) in [(&wire_b, &req_b), (&wire_d, &req_d)] {
        dec_check(&mut dec, &mut sc, w, r);
    }
    let head_d = validate_h2_request(&sc, &sec).unwrap();
    assert_eq!((head_d.authority(&sc), head_d.path(&sc)), (Some(b"tenant-b.example.com".as_slice()), Some(b"/tenant-b/item".as_slice())));

    let (mut srv, mut sid) = (srv(), 1u32);
    for wire in [&wire_a, &wire_a, &wire_a, &wire_b, &wire_b, &wire_b] {
        assert_eq!(feed_req(&mut srv, &hdr_f(sid, true, true, wire)).0, sid);
        sid += 2;
    }
    let (stream_id, head, end_stream) = feed_req(&mut srv, &hdr_f(sid, true, true, &wire_c));
    assert_eq!(
        (stream_id, end_stream, head.authority(srv.header_scratch()), head.path(srv.header_scratch()), hdr_val(srv.header_scratch(), b"x-tail-hdr")),
        (sid, true, Some(b"tenant-a.example.com".as_slice()), Some(b"/tenant-a/item".as_slice()), Some(b"val-c-99".as_slice()))
    );
}

#[test]
fn sensitive_headers_never_cached_and_tail_provenance_and_dyn_bloom() {
    // 1. Sensitive / NeverIndexed headers must NEVER be admitted into EncCache or dynamic table.
    let (mut enc, mut dec, mut sc) = (HpackEncoder::new(4096), HpackDecoder::new(4096), HeaderBlockScratch::new());
    for secret in [b"Bearer secret-token-alpha".as_slice(), b"Bearer secret-token-beta", b"Bearer secret-token-alpha"] {
        let req = get5(b"auth.example.com", b"/private", b"authorization", secret);
        let mut wire = Vec::new();
        enc.encode_into(&req, &mut wire);
        dec.decode_into(&wire, &mut sc, 8192).unwrap();
        let idx = sc.iter().position(|(k, _)| k == b"authorization").expect("authorization header");
        assert!(sc.is_never_indexed(idx), "authorization must remain never-indexed on wire");
        assert_eq!(sc.get(idx), Some((b"authorization".as_slice(), secret)));
        assert!((0..enc.dynamic_table().len()).all(|i| enc.dynamic_table().get(i).unwrap().0 != b"authorization"), "authorization must never enter dynamic table");
    }
    let mut hm = marbhttp_header_secure::HeaderMap::new();
    hm.insert_sensitive(b"x-api-secret", b"top-secret-1").unwrap();
    hm.insert(b"x-public", b"visible").unwrap();
    for _ in 0..4 {
        let mut wire = Vec::new();
        enc.encode_header_map(&hm, &mut wire);
        dec.decode_into(&wire, &mut sc, 8192).unwrap();
        let idx = sc.iter().position(|(k, _)| k == b"x-api-secret").expect("x-api-secret");
        assert!(sc.is_never_indexed(idx));
        assert!((0..enc.dynamic_table().len()).all(|i| enc.dynamic_table().get(i).unwrap().0 != b"x-api-secret"));
    }

    // 2. HPACK tail decoder provenance bit must be restored after an invalid varied tail value.
    let (mut enc_t, mut dec_t, mut sc_t, sec) = (HpackEncoder::new(0), HpackDecoder::new(0), HeaderBlockScratch::new(), SecureConfig::new());
    let (mut w_ok1, mut w_bad, mut w_ok2) = (Vec::new(), Vec::new(), Vec::new());
    let ok1 = get5(b"prov.example.com", b"/items", b"x-req-id", b"valid-0001");
    let bad = get5(b"prov.example.com", b"/items", b"x-req-id", b"bad\x00value!");
    let ok2 = get5(b"prov.example.com", b"/items", b"x-req-id", b"valid-0002");
    enc_t.encode_into(&ok1, &mut w_ok1);
    enc_t.encode_into(&bad, &mut w_bad);
    enc_t.encode_into(&ok2, &mut w_ok2);
    for _ in 0..3 {
        dec_t.decode_into(&w_ok1, &mut sc_t, 8192).unwrap();
    }
    assert!(validate_h2_request(&sc_t, &sec).is_ok());
    dec_t.decode_into(&w_bad, &mut sc_t, 8192).unwrap();
    assert!(validate_h2_request(&sc_t, &sec).is_err());
    dec_t.decode_into(&w_ok2, &mut sc_t, 8192).unwrap();
    let head = validate_h2_request(&sc_t, &sec).expect("valid tail after invalid tail must restore PROV_VALID_VALUE");
    assert_eq!((head.path(&sc_t), hdr_val(&sc_t, b"x-req-id")), (Some(b"/items".as_slice()), Some(b"valid-0002".as_slice())));

    // 3. O(1) dynamic-table bloom admission handles varied tail hits & misses accurately.
    let (mut enc_b, mut dec_b, mut sc_b) = (HpackEncoder::new(4096), HpackDecoder::new(4096), HeaderBlockScratch::new());
    for i in 0..40usize {
        let val = format!("val-{i:04}");
        let req = get5(b"bloom.example.com", b"/api", b"x-custom-tail", val.as_bytes());
        let mut wire = Vec::new();
        enc_b.encode_into(&req, &mut wire);
        dec_b.decode_into(&wire, &mut sc_b, 8192).unwrap();
        assert_eq!(hdr_val(&sc_b, b"x-custom-tail"), Some(val.as_bytes()));
    }
}

#[test]
fn outbound_hpack_gt64_headers_and_oversized_warm_block_roundtrip() {
    let cfg = super::common::h2_cfg().with_max_header_list_size(65_536).with_header_security(SecureConfig::new().with_max_headers(128));
    let mut cli = super::common::cli_cfg(cfg);
    let mut srv = super::common::srv_cfg(cfg);
    // Warm up outbound encoder first with a small request.
    let mut wire = Vec::new();
    let _ = cli.send_request(&get5(b"warm.example.com", b"/warmup", b"x-init", b"1"), true, &mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();

    // Now send 72 headers (> ENC_SEC_HDR_MAX = 64) and >1024 bytes total wire length on the warm path.
    let owned = owned_req("GET", "warm.example.com", "/many-headers", (0..68u8).map(|i| (format!("x-hdr-{i:02}"), format!("value-padding-{i:02}-abcdefghij"))));
    let pairs = as_pairs(&owned);
    assert_eq!(pairs.len(), 72);
    for _round in 0..3 {
        wire.clear();
        let sid = cli.send_request(&pairs, true, &mut wire).unwrap();
        let mut got = false;
        crate::common::feed_all(&mut srv, &wire, |ev| {
            if matches!(ev, H2Event::RequestHeaders { stream_id, .. } if stream_id == sid) {
                got = true;
            }
        });
        assert!(got);
        assert_eq!(srv.header_scratch().len(), 72);
        assert_eq!(srv.header_scratch().get(71), Some((b"x-hdr-67".as_slice(), b"value-padding-67-abcdefghij".as_slice())));
    }
}

#[test]
fn dec_cache_multiplexed_64_routes_exact_and_varied_roundtrip() {
    let sec = SecureConfig::new();
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    // Pre-encode 48 distinct routes (testing DecCache 64-slot capacity without thrashing).
    let routes: Vec<_> = (0..48usize)
        .map(|i| {
            let owned =
                owned_req("GET", &format!("svc-{i:02}.example.com"), &format!("/v1/routes/{i:02}/items"), [("x-route-id".to_string(), format!("route-{i:02}")), ("x-trace".to_string(), format!("trace-base-{i:02}"))]);
            let mut wire = Vec::new();
            enc.encode_into(&as_pairs(&owned), &mut wire);
            (owned, wire)
        })
        .collect();

    // Decode all 48 routes across 4 multiplexed rounds (exact hits after admission).
    for _round in 0..4 {
        for (i, (owned, wire)) in routes.iter().enumerate() {
            dec.decode_into(wire, &mut sc, 16_384).unwrap();
            let head = validate_h2_request(&sc, &sec).unwrap();
            assert_eq!(head.path(&sc), Some(owned[3].1.as_bytes()));
            assert_eq!(hdr_val(&sc, b"x-route-id"), Some(format!("route-{i:02}").as_bytes()));
        }
    }

    // Varied tail values on routes 0..16 with static-only encoder (no dyn inserts) exercise varied-candidate matching.
    let mut lit_enc = HpackEncoder::new(0);
    for round in 0..4u32 {
        for i in 0..16usize {
            let owned = owned_req("GET", &format!("var-{i:02}.example.com"), &format!("/v2/var/{i:02}"), [("x-req-seq".to_string(), format!("seq-{i:02}-{round:04}"))]);
            let mut wire = Vec::new();
            lit_enc.encode_into(&as_pairs(&owned), &mut wire);
            dec.decode_into(&wire, &mut sc, 16_384).unwrap();
            let head = validate_h2_request(&sc, &sec).unwrap();
            assert_eq!(head.path(&sc), Some(owned[3].1.as_bytes()));
            assert_eq!(hdr_val(&sc, b"x-req-seq"), Some(format!("seq-{i:02}-{round:04}").as_bytes()));
        }
    }
}

#[test]
fn hpack_warm_huffman_disabled_and_cache_clear_generation_safety() {
    let mut enc = HpackEncoder::new(4096);
    enc.set_use_huffman(false);
    let mut dec = HpackDecoder::new(4096);
    let mut sc = HeaderBlockScratch::new();
    let req_a: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"nohuff.example.com"), (b":path", b"/v1/items/alpha"), (b"x-trace-id", b"trace-0001")];
    let req_b: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"nohuff.example.com"), (b":path", b"/v1/items/alpha"), (b"x-trace-id", b"trace-0002")];

    // Warm exact and varied dynamic paths with Huffman disabled.
    let mut wire = Vec::new();
    for round in 0..4 {
        let hdrs = if round % 2 == 0 { req_a } else { req_b };
        wire.clear();
        enc.encode_into(hdrs, &mut wire);
        dec.decode_into(&wire, &mut sc, 16_384).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs);
    }

    // Toggle Huffman on and back off to ensure EncCache::clear resets live_gen_count/live_gen and bumps dyn_gen.
    enc.set_use_huffman(true);
    let mut wire_huff = Vec::new();
    enc.encode_into(req_a, &mut wire_huff);
    dec.decode_into(&wire_huff, &mut sc, 16_384).unwrap();
    assert_eq!(sc.iter().collect::<Vec<_>>(), req_a);

    enc.set_use_huffman(false);
    let mut wire_plain = Vec::new();
    enc.encode_into(req_b, &mut wire_plain);
    dec.decode_into(&wire_plain, &mut sc, 16_384).unwrap();
    assert_eq!(sc.iter().collect::<Vec<_>>(), req_b);
}

#[test]
fn hpack_varied_pair_early_exit_and_error_preserve_prefix_hygiene() {
    let mut enc = HpackEncoder::new(0);
    enc.set_use_huffman(false);
    let mut dec = HpackDecoder::new(4096);
    let mut sc_a = HeaderBlockScratch::new();
    let mut sc_b = HeaderBlockScratch::new();

    let mid_pad = "m".repeat(140);
    let slot_a_hdrs: [(&[u8], &[u8]); 6] =
        [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"same-pfx.example.com"), (b":path", b"/route-alpha-01"), (b"x-marker", mid_pad.as_bytes()), (b"x-tail", b"tail-a")];
    let slot_b_hdrs: [(&[u8], &[u8]); 6] =
        [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"same-pfx.example.com"), (b":path", b"/route-beta-02"), (b"x-marker", mid_pad.as_bytes()), (b"x-tail", b"tail-b")];

    let mut wire_a = Vec::new();
    let mut wire_b = Vec::new();
    enc.encode_into(&slot_a_hdrs, &mut wire_a);
    enc.encode_into(&slot_b_hdrs, &mut wire_b);

    // Admit both slot_B and slot_A into DecCache.
    for _ in 0..2 {
        dec.decode_into(&wire_b, &mut sc_b, 16_384).unwrap();
    }
    for _ in 0..2 {
        dec.decode_into(&wire_a, &mut sc_a, 16_384).unwrap();
    }

    let prime_a_with_b_mru = |dec: &mut HpackDecoder, sc_a: &mut HeaderBlockScratch, sc_b: &mut HeaderBlockScratch| {
        dec.decode_into(&wire_a, sc_a, 16_384).unwrap();
        assert_scratch_eq(sc_a, &slot_a_hdrs);
        dec.decode_into(&wire_b, sc_b, 16_384).unwrap();
        assert_scratch_eq(sc_b, &slot_b_hdrs);
    };

    let mut wire_a_tail = Vec::new();
    let slot_a_tail_hdrs: [(&[u8], &[u8]); 6] =
        [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"same-pfx.example.com"), (b":path", b"/route-alpha-01"), (b"x-marker", mid_pad.as_bytes()), (b"x-tail", b"tail-a-varied")];
    enc.encode_into(&slot_a_tail_hdrs, &mut wire_a_tail);

    // Case 1: try_decode_varied_pair hits v1 inline-overflow early Ok(false), new_vstart2 > 512 early Ok(false),
    // and v2 inline-overflow early Ok(false) on slot_B while sc_a carries slot_A's block_stamp.
    for (v1_len, v2_len) in [(500usize, 10usize), (360usize, 10usize), (200usize, 200usize)] {
        prime_a_with_b_mru(&mut dec, &mut sc_a, &mut sc_b);
        let p1 = format!("/{}", "p".repeat(v1_len));
        let t2 = "t".repeat(v2_len);
        let big_hdrs: [(&[u8], &[u8]); 6] =
            [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"same-pfx.example.com"), (b":path", p1.as_bytes()), (b"x-marker", mid_pad.as_bytes()), (b"x-tail", t2.as_bytes())];
        let mut wire_big = Vec::new();
        enc.encode_into(&big_hdrs, &mut wire_big);
        dec.decode_into(&wire_big, &mut sc_a, 16_384).unwrap();
        assert_scratch_eq(&sc_a, &big_hdrs);

        // Now decode a tail-varied slot_A block and verify zero prefix corruption.
        dec.decode_into(&wire_a_tail, &mut sc_a, 16_384).unwrap();
        assert_scratch_eq(&sc_a, &slot_a_tail_hdrs);
    }

    // Case 2: try_decode_varied_pair hits ? error (InvalidHuffman) on v1 and on v2 after mutating inline scratch,
    // then a tail-varied slot_A block is decoded via try_decode_varied_at.
    let build_bad_huff_pair = |bad_v1: bool| -> Vec<u8> {
        let mut w = vec![0x82, 0x87];
        // :authority literal without indexing (static idx 1)
        w.push(0x01);
        let auth = b"same-pfx.example.com";
        encode_int(auth.len(), 7, 0x00, &mut w);
        w.extend_from_slice(auth);
        // :path literal without indexing (static idx 4)
        w.push(0x04);
        if bad_v1 {
            // Invalid Huffman padding (0x00 is not all-1s EOS padding).
            w.extend_from_slice(&[0x81, 0x00]);
        } else {
            let p = b"/route-gamma-03";
            encode_int(p.len(), 7, 0x00, &mut w);
            w.extend_from_slice(p);
        }
        // x-marker literal without indexing (exact match with slot_B)
        enc_lit_hdr(0x00, b"x-marker", mid_pad.as_bytes(), &mut w);
        // x-tail literal without indexing
        w.push(0x00);
        let tn = b"x-tail";
        encode_int(tn.len(), 7, 0x00, &mut w);
        w.extend_from_slice(tn);
        if bad_v1 {
            let tv = b"tail-c";
            encode_int(tv.len(), 7, 0x00, &mut w);
            w.extend_from_slice(tv);
        } else {
            w.extend_from_slice(&[0x81, 0x00]);
        }
        w
    };

    for bad_v1 in [true, false] {
        prime_a_with_b_mru(&mut dec, &mut sc_a, &mut sc_b);
        let bad_wire = build_bad_huff_pair(bad_v1);
        assert_eq!(dec.decode_into(&bad_wire, &mut sc_a, 16_384), Err(H2Error::InvalidHuffman));
        assert!(sc_a.is_empty());

        dec.decode_into(&wire_a_tail, &mut sc_a, 16_384).unwrap();
        assert_scratch_eq(&sc_a, &slot_a_tail_hdrs);
    }

    // Case 3: try_decode_varied_at spills to try_decode_varied_heap_verified and rejects via max_list,
    // followed by a valid tail-varied slot_A block.
    prime_a_with_b_mru(&mut dec, &mut sc_a, &mut sc_b);
    let long_tail = "z".repeat(450);
    let over_hdrs: [(&[u8], &[u8]); 6] =
        [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"same-pfx.example.com"), (b":path", b"/route-beta-02"), (b"x-marker", mid_pad.as_bytes()), (b"x-tail", long_tail.as_bytes())];
    let mut wire_over = Vec::new();
    enc.encode_into(&over_hdrs, &mut wire_over);
    assert_eq!(dec.decode_into(&wire_over, &mut sc_a, 600), Err(H2Error::HeaderListTooLarge));
    assert!(sc_a.is_empty());

    dec.decode_into(&wire_a_tail, &mut sc_a, 16_384).unwrap();
    assert_scratch_eq(&sc_a, &slot_a_tail_hdrs);
}

#[test]
fn hpack_encoder_mru4_multishape_exact_and_varied_splice_roundtrip() {
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    let shapes: [(&[u8], &[u8]); 4] = [(b"application/json", b"no-store"), (b"text/html; charset=utf-8", b"public, max-age=60"), (b"text/plain", b"private"), (b"application/octet-stream", b"max-age=3600")];
    let mut wire = Vec::new();
    // Warm 4 alternating shapes and verify both exact hits and varied tail splices across 4 rounds.
    for round in 0..4u32 {
        for (i, &(ct, cc)) in shapes.iter().enumerate() {
            let rid = format!("req-mru4-{i}-{round:02}");
            let hdrs: [(&[u8], &[u8]); 4] = [(b":status", b"200"), (b"content-type", ct), (b"cache-control", cc), (b"x-request-id", rid.as_bytes())];
            wire.clear();
            enc.encode_into(&hdrs, &mut wire);
            dec.decode_into(&wire, &mut sc, 16_384).unwrap();
            assert_scratch_eq(&sc, &hdrs);
        }
    }

    // Exercise H2Connection direct-claim varied outbound frame splice across 4 alternating response shapes + bounded SliceSink rollback.
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_require_preface(false));
    let mut out = Vec::new();
    let mut sid = 1u32;
    for round in 0..4u32 {
        for (i, &(ct, cc)) in shapes.iter().enumerate() {
            srv.feed_frame(&crate::req_f(sid, b"GET", b"/mru4", true)).unwrap();
            let rid = format!("resp-mru4-{i}-{round:02}");
            let resp: [(&[u8], &[u8]); 4] = [(b":status", b"200"), (b"content-type", ct), (b"cache-control", cc), (b"x-request-id", rid.as_bytes())];
            out.clear();
            let n = srv.send_response(sid, &resp, true, &mut out).unwrap();
            assert_eq!(n, out.len());
            // Also verify bounded SliceSink rollback on a tiny buffer when varied splice is hot.
            if round == 3 && i == 0 {
                let next_sid = sid + 2;
                srv.feed_frame(&crate::req_f(next_sid, b"GET", b"/mru4", true)).unwrap();
                let mut tiny = [0u8; 8];
                let mut sink = SliceSink::new(&mut tiny);
                assert_eq!(srv.send_response(next_sid, &resp, true, &mut sink), Err(H2Error::BufferTooSmall));
                assert_eq!(sink.len(), 0);
                let mut exact = vec![0u8; n];
                let mut ok_sink = SliceSink::new(&mut exact);
                assert_eq!(srv.send_response(next_sid, &resp, true, &mut ok_sink), Ok(n));
                sid = next_sid;
            }
            sid += 2;
        }
    }
}

#[test]
fn hpack_encoder_dynamic_table_reset_clears_miss_and_cache_state() {
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    // Warm up dynamic table + varied miss fingerprint + encoder cache.
    let base = get5(b"reset.example", b"/v1", b"x-req", b"val-001");
    for _ in 0..3 {
        rt_check(&mut enc, &mut dec, &mut sc, &base);
    }
    let varied = get5(b"reset.example", b"/v1", b"x-req", b"val-002");
    rt_check(&mut enc, &mut dec, &mut sc, &varied);

    // Reset dynamic table to 0 then restore to 4096: stale miss fingerprint & cache must be cleared.
    enc.set_max_table_size(0);
    enc.set_max_table_size(4096);
    let mut wire = Vec::new();
    enc.encode_into(&varied, &mut wire);
    dec.decode_into(&wire, &mut sc, 16_384).unwrap();
    assert_scratch_eq(&sc, &varied);

    // Subsequent identical block must encode cleanly without stale dynamic table indices or cache corruption.
    rt_check(&mut enc, &mut dec, &mut sc, &base);
    rt_check(&mut enc, &mut dec, &mut sc, &varied);
}

#[test]
fn hpack_fragmented_non_huffman_oversized_header_fails_fast() {
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_require_preface(false).with_max_header_list_size(128));
    // Literal without indexing, new name (0x00), non-Huffman name length 100 (> remaining budget 128 - 32 = 96),
    // fragmented across CONTINUATION so only the length prefix + 4 bytes arrive in HEADERS.
    let frag = [0x00u8, 100, b'x', b'-', b'a', b'b'];
    let err = srv.feed_frame(&hdr_f(1, false, false, &frag)).unwrap_err();
    assert_eq!(err, H2Error::HeaderListTooLarge);

    // Non-Huffman name (len 60) + non-Huffman value (len 40) = 100 + 32 = 132 > 128 must also fail on length prefix.
    let mut srv2 = super::common::srv_cfg(super::common::h2_cfg().with_require_preface(false).with_max_header_list_size(128));
    let mut frag2 = vec![0x00u8, 60];
    frag2.extend_from_slice(&[b'a'; 60]);
    frag2.push(40); // non-Huffman value length 40 > remaining 96 - 60 = 36
    frag2.extend_from_slice(b"val");
    let err2 = srv2.feed_frame(&hdr_f(1, false, false, &frag2)).unwrap_err();
    assert_eq!(err2, H2Error::HeaderListTooLarge);
}

#[test]
fn hpack_encoder_partial_table_shrink_clears_miss_fingerprints() {
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    let h1 = get5(b"shrink.example", b"/p1", b"x-trace", b"trace-value-0001");
    let h2 = get5(b"shrink.example", b"/p1", b"x-trace", b"trace-value-0002");
    for _ in 0..3 {
        rt_check(&mut enc, &mut dec, &mut sc, &h1);
    }
    rt_check(&mut enc, &mut dec, &mut sc, &h2);
    assert!(!enc.dynamic_table().is_empty());

    // Shrink to a smaller non-zero size so dynamic table remains non-empty; stale miss fingerprints must clear.
    enc.set_max_table_size(256);
    assert!(!enc.dynamic_table().is_empty());
    rt_check(&mut enc, &mut dec, &mut sc, &h2);
    rt_check(&mut enc, &mut dec, &mut sc, &h1);
    rt_check(&mut enc, &mut dec, &mut sc, &h2);
}

#[test]
fn hpack_fragmented_huffman_tight_bound_and_cursor_drain_across_continuations() {
    // 1. Tightened 30/8 Huffman bound: max_list = 128 => rem_kv = 96, max huffman encoded len = 96 * 30 / 8 = 360.
    // Encode a Huffman name length of 361 (0x80 | 0x7F, followed by varint 234 = 361 - 127 = 0xEA 0x01).
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_require_preface(false).with_max_header_list_size(128));
    let frag_huff_name = [0x00u8, 0xFF, 0xEA, 0x01, 0xAA, 0xBB];
    assert_eq!(srv.feed_frame(&hdr_f(1, false, false, &frag_huff_name)), Err(H2Error::HeaderListTooLarge));

    // 2. Multi-CONTINUATION cursor drain: send a full request split into 5-byte chunks across HEADERS + CONTINUATIONs.
    let mut srv2 = super::common::srv_cfg(super::common::h2_cfg().with_require_preface(false).with_max_continuation_frames(32));
    let hdrs = [
        (b":method".as_slice(), b"GET".as_slice()),
        (b":scheme", b"https"),
        (b":authority", b"cursor.example"),
        (b":path", b"/multi/chunk/path"),
        (b"x-one", b"alpha-1111"),
        (b"x-two", b"beta-2222"),
        (b"x-three", b"gamma-3333"),
    ];
    let block = enc_headers(&hdrs, 4096);
    let mut wire = Vec::new();
    let chunks: Vec<&[u8]> = block.chunks(5).collect();
    for (i, ch) in chunks.iter().enumerate() {
        let is_last = i + 1 == chunks.len();
        if i == 0 {
            wire.extend_from_slice(&hdr_f(1, true, is_last, ch));
        } else {
            marbhttp_h2::encode_frame(&marbhttp_h2::Frame::Continuation { stream_id: 1, end_headers: is_last, header_block: ch }, &mut wire).unwrap();
        }
    }
    let mut pos = 0usize;
    let mut seen = false;
    while pos < wire.len() {
        let (ev, used) = srv2.feed_frame(&wire[pos..]).unwrap();
        pos += used;
        if let H2Event::RequestHeaders { stream_id, .. } = ev {
            assert_eq!(stream_id, 1);
            seen = true;
        }
    }
    assert!(seen);
    assert_scratch_eq(srv2.header_scratch(), &hdrs);
}

#[test]
fn hpack_cookie_recombination_single_pass_edge_cases() {
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    // 0 cookies
    rt_decode(&mut enc, &mut dec, &mut sc, &get4(b"c.example", b"/0"));
    let mut out = Vec::new();
    assert_eq!(sc.write_recombined_cookie(&mut out), Ok(None));
    assert!(out.is_empty());
    assert!(!sc.recombine_cookies());

    // 1 cookie
    rt_decode(&mut enc, &mut dec, &mut sc, &get5(b"c.example", b"/1", b"cookie", b"a=1"));
    out.clear();
    assert_eq!(sc.write_recombined_cookie(&mut out), Ok(Some(3)));
    assert_eq!(out, b"a=1");
    assert!(!sc.recombine_cookies());
    assert_eq!(sc.get(4), Some((b"cookie".as_slice(), b"a=1".as_slice())));

    // 2 cookies including an empty value
    let h2 = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"c.example"), (b":path", b"/2"), (b"cookie", b""), (b"cookie", b"b=2")];
    rt_decode(&mut enc, &mut dec, &mut sc, &h2);
    out.clear();
    assert_eq!(sc.write_recombined_cookie(&mut out), Ok(Some(5)));
    assert_eq!(out, b"; b=2");
    assert!(sc.recombine_cookies());
    assert_eq!(sc.len(), 5);
    assert_eq!(sc.get(4), Some((b"cookie".as_slice(), b"; b=2".as_slice())));

    // 3 cookies
    let h3 = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"c.example"), (b":path", b"/3"), (b"cookie", b"a=1"), (b"cookie", b"b=2"), (b"cookie", b"c=3")];
    rt_decode(&mut enc, &mut dec, &mut sc, &h3);
    out.clear();
    assert_eq!(sc.write_recombined_cookie(&mut out), Ok(Some(13)));
    assert_eq!(out, b"a=1; b=2; c=3");
    assert!(sc.recombine_cookies());
    assert_eq!(sc.len(), 5);
    assert_eq!(sc.get(4), Some((b"cookie".as_slice(), b"a=1; b=2; c=3".as_slice())));
}

#[test]
fn hpack_streaming_many_small_continuation_fragments_tail_compaction() {
    use marbhttp_h2::{encode_frame, Frame, H2Config};
    let mut enc = HpackEncoder::new(4096);
    let mut owned: Vec<(Vec<u8>, Vec<u8>)> =
        vec![(b":method".to_vec(), b"GET".to_vec()), (b":scheme".to_vec(), b"https".to_vec()), (b":authority".to_vec(), b"stream.example".to_vec()), (b":path".to_vec(), b"/tail-compaction".to_vec())];
    for i in 0..40u32 {
        owned.push((format!("x-frag-{i:02}").into_bytes(), format!("value-fragment-{i:04}-payload").into_bytes()));
    }
    let refs: Vec<(&[u8], &[u8])> = owned.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    let mut block = Vec::new();
    enc.encode_into(&refs, &mut block);

    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_max_continuation_frames(1000));
    let chunks: Vec<&[u8]> = block.chunks(3).collect();
    assert!(chunks.len() > 64);
    let mut wire = Vec::new();
    encode_frame(&Frame::Headers { stream_id: 1, end_stream: true, end_headers: false, priority: None, header_block: chunks[0], pad_len: 0 }, &mut wire).unwrap();
    for (idx, chunk) in chunks[1..].iter().enumerate() {
        let is_last = idx + 2 == chunks.len();
        encode_frame(&Frame::Continuation { stream_id: 1, end_headers: is_last, header_block: chunk }, &mut wire).unwrap();
    }

    let mut pos = 0;
    let mut got_req = false;
    while pos < wire.len() {
        let (ev, n) = srv.feed_frame(&wire[pos..]).unwrap();
        pos += n;
        if let H2Event::RequestHeaders { stream_id: 1, end_stream: true, .. } = ev {
            got_req = true;
        }
    }
    assert!(got_req);
    assert_scratch_eq(srv.header_scratch(), &refs);
}

#[test]
fn hpack_varied_tail_bloom_cache_and_huffman_boundaries() {
    for use_huffman in [true, false] {
        let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
        enc.set_use_huffman(use_huffman);
        // Exercise short (<8B), medium (8..=28B), long (29..=126B), and >126B tail values across 160 varied requests,
        // plus repeated values to verify 2-hit dynamic table admission and bloom/tail-cache exactness.
        let mut vals: Vec<Vec<u8>> = (0..160u32)
            .map(|i| match i % 5 {
                0 => format!("r{i}").into_bytes(),
                1 => format!("req-{i:04}-abcdef01").into_bytes(),
                2 => format!("req-{i:04}-0123456789abcdef0123").into_bytes(),
                3 => format!("req-{i:04}-{}", "a".repeat(60)).into_bytes(),
                _ => format!("req-{i:04}-{}", "z".repeat(140)).into_bytes(),
            })
            .collect();
        // Repeat a subset of values so dynamic table bloom hits & 2-hit admission trigger.
        for i in [1usize, 6, 11, 16, 21] {
            vals.push(vals[i].clone());
            vals.push(vals[i].clone());
        }
        for v in &vals {
            let hdrs = make9_post(b"api.example.com", b"/v1/orders", b"marbhttp-test/1.0", v);
            rt_check(&mut enc, &mut dec, &mut sc, &hdrs);
        }
        assert!(!enc.dynamic_table().is_empty() && enc.dynamic_table().len() == dec.dynamic_table().len());
    }
}

type OwnedHeaders = Vec<(Vec<u8>, Vec<u8>)>;
type StaticCase<'a> = (&'a [u8], &'a [(&'a [u8], &'a [u8])]);

fn assert_spans_in_bounds_and_eq(scratch: &HeaderBlockScratch, expected: &[(&[u8], &[u8])]) {
    let buf = scratch.buffer();
    for h in scratch.headers() {
        let name_end = (h.name.off as usize).saturating_add(h.name.len as usize);
        let val_end = (h.value.off as usize).saturating_add(h.value.len as usize);
        assert!(name_end <= buf.len(), "stale name span {:?} out of bounds for buffer len {}", h.name, buf.len());
        assert!(val_end <= buf.len(), "stale value span {:?} out of bounds for buffer len {}", h.value, buf.len());
    }
    let got: Vec<(&[u8], &[u8])> = scratch.iter().collect();
    assert_eq!(got, expected);
}

fn encode_lit_without_indexing(enc: &mut HpackEncoder, headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut wire = Vec::new();
    let entries: Vec<(&[u8], &[u8], IndexingMode)> = headers.iter().map(|&(k, v)| (k, v, IndexingMode::WithoutIndexing)).collect();
    enc.encode_headers_with_modes(&entries, &mut wire);
    wire
}

/// Deterministic reproduction of stale `dc.tail` after `DecArena::ensure_space` fails
/// (e.g. when `DEC_AUX_MAX` = 256 is exhausted across live slots) followed by a shorter
/// varied-tail block sharing the previous MRU prefix on a reused `HeaderBlockScratch`.
#[test]
fn hpack_ensure_space_failure_does_not_leave_stale_tail_spans() {
    let mut scratch = HeaderBlockScratch::new();
    let mut enc = HpackEncoder::new(0);

    // Build a 6-header block with a regular literal tail header (eligible for BF_TAIL_REG).
    let tail_block_a =
        encode_lit_without_indexing(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/index.html"), (b"accept", b"*/*"), (b"x-req-id", b"aaa-short")]);
    let tail_block_b = encode_lit_without_indexing(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/index.html"), (b"accept", b"*/*"), (b"x-req-id", b"bbb-tail")]);
    let expected_b: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/index.html"), (b"accept", b"*/*"), (b"x-req-id", b"bbb-tail")];

    // Build 20 distinct 20-header blocks (20 * 20 = 400 > DEC_AUX_MAX = 256) so that
    // caching them across slots forces `ensure_space` to return `false` while `scratch`
    // holds a much larger decoded buffer (~300+ bytes) than `tail_block_b` (~80 bytes).
    let mut big_blocks: Vec<(Vec<u8>, OwnedHeaders)> = Vec::new();
    for i in 0..20usize {
        let mut hdrs: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (b":method".to_vec(), b"GET".to_vec()),
            (b":scheme".to_vec(), b"https".to_vec()),
            (b":authority".to_vec(), format!("s{i}.example.com").into_bytes()),
            (b":path".to_vec(), format!("/v{i}/resource").into_bytes()),
        ];
        for j in 0..16usize {
            hdrs.push((format!("x-h{j}").into_bytes(), format!("val-{i:02}-{j:02}-pad").into_bytes()));
        }
        let refs: Vec<(&[u8], &[u8])> = hdrs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
        let wire = encode_lit_without_indexing(&mut enc, &refs);
        big_blocks.push((wire, hdrs));
    }

    // Try multiple deterministic seeds so every cache set distribution is exercised.
    for seed in [1u64, 7, 42, 0x1234_5678_9abc_def1, 0xdead_beef_cafe_bab1] {
        let mut dec = HpackDecoder::with_seed(4096, seed);
        // Step 1: decode tail_block_a to populate MRU + tail metadata (BF_TAIL_REG).
        dec.decode_into(&tail_block_a, &mut scratch, 65_536).unwrap();

        // Step 2: decode big 20-header blocks until `ensure_space` fails; after each big
        // block, decode `tail_block_b` reusing `scratch`.
        for (wire, hdrs) in &big_blocks {
            let refs: Vec<(&[u8], &[u8])> = hdrs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
            dec.decode_into(wire, &mut scratch, 65_536).unwrap();
            assert_spans_in_bounds_and_eq(&scratch, &refs);

            // Immediately decode the shorter varied-tail block on the SAME scratch.
            dec.decode_into(&tail_block_b, &mut scratch, 65_536).unwrap();
            assert_spans_in_bounds_and_eq(&scratch, expected_b);

            // Re-establish `tail_block_a` as MRU before the next big block.
            dec.decode_into(&tail_block_a, &mut scratch, 65_536).unwrap();
        }
    }
}

/// Multi-iteration stress test reusing a single `HeaderBlockScratch` across many
/// `HpackDecoder` instances (randomized default seeds), varying block lengths,
/// static-only blocks, dynamic table inserts/evictions, table size updates,
/// varied-tail sequences, and heap-spilled (>24 header / >512 byte) blocks.
#[test]
fn hpack_reused_scratch_multi_seed_stress_never_panics() {
    let mut scratch = HeaderBlockScratch::new();

    // Static-only 1..=6 byte blocks (exercises `static_key` fast path).
    let static_blocks: &[StaticCase<'_>] = &[
        (&[0x82, 0x86, 0x84], &[(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/")]),
        (&[0x82, 0x87, 0x85, 0x88, 0x90, 0x82], &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/index.html"), (b":status", b"200"), (b"accept-encoding", b"gzip, deflate"), (b":method", b"GET")]),
    ];

    for iter in 0..24usize {
        let mut enc = HpackEncoder::new(4096);
        let mut dec = HpackDecoder::default(); // fresh randomized seed per iteration

        // Interleave static-only blocks across fresh decoders on the same reused scratch.
        for &(wire, exp) in static_blocks {
            dec.decode_into(wire, &mut scratch, 65_536).unwrap();
            assert_spans_in_bounds_and_eq(&scratch, exp);
        }

        // Dynamic + literal + varied-tail sequence of varying lengths (short -> long -> short).
        for step in 0..48usize {
            let hdr_count = match step % 6 {
                0 => 6,
                1 => 22, // near inline header cap, large buffer
                2 => 6,  // back to short varied-tail
                3 => 30, // heap spill (>24 headers)
                4 => 8,  // back to inline
                _ => 18,
            };
            let mut hdrs: Vec<(Vec<u8>, Vec<u8>)> = vec![
                (b":method".to_vec(), b"GET".to_vec()),
                (b":scheme".to_vec(), b"https".to_vec()),
                (b":authority".to_vec(), b"cdn.example.org".to_vec()),
                (b":path".to_vec(), format!("/a/{}", step % 5).into_bytes()),
                (b"accept".to_vec(), b"application/json".to_vec()),
            ];
            for j in 5..hdr_count {
                let k = format!("x-k{j}").into_bytes();
                let v = if j + 1 == hdr_count { format!("tail-{iter}-{step}").into_bytes() } else { format!("v-{}-{j}-{}", step % 7, "x".repeat((step + j) % 19)).into_bytes() };
                hdrs.push((k, v));
            }
            let refs: Vec<(&[u8], &[u8])> = hdrs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();

            if step == 20 {
                dec.set_protocol_max_table_size(256);
                enc.set_max_table_size(256);
            } else if step == 30 {
                dec.set_protocol_max_table_size(4096);
                enc.set_max_table_size(4096);
            }

            let mut wire = Vec::new();
            if step % 3 == 0 {
                let modes: Vec<(&[u8], &[u8], IndexingMode)> = refs.iter().map(|&(k, v)| (k, v, IndexingMode::WithoutIndexing)).collect();
                enc.encode_headers_with_modes(&modes, &mut wire);
            } else {
                enc.encode_into(&refs, &mut wire);
            }

            dec.decode_into(&wire, &mut scratch, 65_536).unwrap();
            assert_spans_in_bounds_and_eq(&scratch, &refs);

            // Repeat decode immediately to exercise MRU exact hit + dynamic replay paths.
            if step % 4 == 1 {
                // Only repeat when block had no dynamic table size update that already took effect.
                let mut enc2 = HpackEncoder::new(0);
                let w2 = encode_lit_without_indexing(&mut enc2, &refs);
                dec.decode_into(&w2, &mut scratch, 65_536).unwrap();
                assert_spans_in_bounds_and_eq(&scratch, &refs);
                dec.decode_into(&w2, &mut scratch, 65_536).unwrap();
                assert_spans_in_bounds_and_eq(&scratch, &refs);
            }
        }
    }
}

#[test]
fn hpack_encoder_rehash_preserves_newest_duplicate_entries_and_frame_limits() {
    // 1. Insert two entries with the same name ("x-dup-key": "old-val" and "x-dup-key": "new-val") separated by filler
    //    entries so the encoder index grows and triggers rehash_index. After shrinking the table to evict "old-val"
    //    while keeping "new-val", encoding ("x-dup-key", "third-val") must still hit the surviving dynamic name index
    //    (byte 0x41..=0x7f) instead of falling back to a literal name (0x40).
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    let mut w = Vec::new();
    enc.encode_headers_with_modes(&[(b"x-dup-key", b"old-val", IndexingMode::Indexed)], &mut w);
    dec.decode_into(&w, &mut sc, 65_536).unwrap();
    for i in 0..20u32 {
        w.clear();
        let k = format!("x-fill-{i:02}");
        let v = format!("val-{i:02}-padding");
        enc.encode_headers_with_modes(&[(k.as_bytes(), v.as_bytes(), IndexingMode::Indexed)], &mut w);
        dec.decode_into(&w, &mut sc, 65_536).unwrap();
    }
    for _ in 0..2 {
        w.clear();
        enc.encode_headers_with_modes(&[(b"x-dup-key", b"new-val", IndexingMode::Indexed)], &mut w);
        dec.decode_into(&w, &mut sc, 65_536).unwrap();
    }
    // Insert enough distinct headers to trigger encoder index growth & rehash while both entries are live.
    for i in 20..50u32 {
        w.clear();
        let k = format!("x-fill-{i:02}");
        let v = format!("val-{i:02}-padding");
        enc.encode_headers_with_modes(&[(k.as_bytes(), v.as_bytes(), IndexingMode::Indexed)], &mut w);
        dec.decode_into(&w, &mut sc, 65_536).unwrap();
    }
    // Shrink table to 2000 bytes: "old-val" (at tail) is evicted, "new-val" (~31 entries from head, ~1700 bytes) survives.
    enc.set_max_table_size(2000);
    dec.set_protocol_max_table_size(2000);
    w.clear();
    enc.encode_headers_with_modes(&[(b"x-dup-key", b"third-val", IndexingMode::WithoutIndexing)], &mut w);
    // Skip dynamic table size update prefix (0x20..=0x3f with 5-bit HPACK integer).
    let mut pos = 0usize;
    while pos < w.len() && (w[pos] & 0xe0) == 0x20 {
        let prefix = w[pos] & 0x1f;
        pos += 1;
        if prefix == 0x1f {
            while pos < w.len() {
                let b = w[pos];
                pos += 1;
                if (b & 0x80) == 0 {
                    break;
                }
            }
        }
    }
    // WithoutIndexing with indexed name has first byte in 0x01..=0x0f (0x00 means literal new name).
    assert!(pos < w.len() && (w[pos] & 0x0f) != 0, "rehash must retain newest duplicate name entry, got {:02x?}", &w[pos..]);
    dec.decode_into(&w, &mut sc, 65_536).unwrap();
    assert_eq!(sc.get(0), Some((b"x-dup-key".as_slice(), b"third-val".as_slice())));

    // 2. FrameHeader::encode_into direct-claim fast path + SliceSink parity, and parse_frame max_frame_size enforcement.
    let hdr = marbhttp_h2::FrameHeader { length: 4, frame_type: marbhttp_h2::FrameType::WindowUpdate, flags: 0, stream_id: 7 };
    let mut vec_out = Vec::new();
    let mut slice_buf = [0u8; 9];
    hdr.encode_into(&mut vec_out).unwrap();
    let mut slice_sink = SliceSink::new(&mut slice_buf);
    hdr.encode_into(&mut slice_sink).unwrap();
    assert_eq!((vec_out.len(), slice_sink.len()), (9, 9));
    assert_eq!(vec_out.as_slice(), &slice_buf);
    // Valid WINDOW_UPDATE frame parses cleanly.
    let mut wu_wire = Vec::new();
    marbhttp_h2::encode_frame(&marbhttp_h2::Frame::WindowUpdate { stream_id: 7, increment: 1024 }, &mut wu_wire).unwrap();
    let (parsed, consumed) = marbhttp_h2::parse_frame(&wu_wire, 16_384).unwrap();
    assert_eq!((parsed, consumed), (marbhttp_h2::Frame::WindowUpdate { stream_id: 7, increment: 1024 }, 13));
    // Oversized control frame (> max_frame_size) must return FrameSizeError even for control frame types.
    assert_eq!(marbhttp_h2::parse_frame(&wu_wire, 3), Err(H2Error::FrameSizeError));
}
