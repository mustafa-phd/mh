//! Consolidated HPACK, Huffman, dynamic-table, and header validation regression tests.

use super::common::{as_mode_pairs, as_pairs, assert_sink_too_small, cli_srv, enc_dec_sc, enc_headers, get4, get5, hdr_f, owned_req, post5, rt_decode, send_req_feed, set_f, srv};
use marbhttp_h2::{
    encode_int, huffman_encode_into, validate_h2_request, validate_h2_trailers, ByteSink, DynamicTable, H2Config, H2Connection, H2Error, H2Event, HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode,
    RequestHead, RequestMethod, ResponseHead, Setting, SettingId, SliceSink, StreamPriority,
};
use marbhttp_header_secure::{HeaderMap, SecureConfig, SecureError, SinkOverflow};

fn hm_from(entries: &[(&[u8], &[u8], bool)]) -> HeaderMap {
    let mut hm = HeaderMap::new();
    for &(k, v, sens) in entries {
        if sens {
            hm.append_sensitive(k, v).unwrap()
        } else {
            hm.append(k, v).unwrap()
        }
    }
    hm
}

fn assert_ni(sc: &HeaderBlockScratch, key: &[u8], val: Option<&[u8]>, want_ni: bool) {
    let idx = sc.iter().position(|(k, _)| k == key).unwrap();
    if let Some(v) = val {
        assert_eq!(sc.get(idx), Some((key, v)));
    }
    assert_eq!(sc.is_never_indexed(idx), want_ni);
}

fn decode_req(block: &[u8]) -> HeaderBlockScratch {
    let (mut dec, mut sc) = (HpackDecoder::default(), HeaderBlockScratch::new());
    dec.decode_into(block, &mut sc, 65_536).unwrap();
    sc
}

fn rt_valid_req(enc: &mut HpackEncoder, dec: &mut HpackDecoder, sc: &mut HeaderBlockScratch, sec: &SecureConfig, hdrs: &[(&[u8], &[u8])]) -> Result<marbhttp_h2::H2RequestHead, H2Error> {
    rt_decode(enc, dec, sc, hdrs);
    validate_h2_request(sc, sec)
}

fn send_req_head_feed(cli: &mut H2Connection, srv: &mut H2Connection, head: &RequestHead, auth: &[u8]) -> (u32, marbhttp_h2::H2RequestHead, usize) {
    let mut wire = Vec::new();
    let sid = cli.send_request_head(head, b"https", Some(auth), true, &mut wire).unwrap();
    let (H2Event::RequestHeaders { stream_id, head: rh, end_stream: true }, _) = srv.feed_frame(&wire).unwrap() else { panic!("expected RequestHeaders") };
    assert_eq!(stream_id, sid);
    (sid, rh, wire.len())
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

fn assert_scratch_eq(sc: &HeaderBlockScratch, expected: &[(&[u8], &[u8])]) {
    assert_eq!(sc.len(), expected.len());
    for (i, &(k, v)) in expected.iter().enumerate() {
        assert_eq!(sc.get(i), Some((k, v)));
    }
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
            let (mut cli, mut out) = (H2Connection::new_client(H2Config::new().with_header_security(*cfg)), Vec::new());
            assert_eq!(
                (validate_h2_request(&sc_in, cfg).unwrap_err(), cli.send_request(&req, true, &mut out).unwrap_err(), out.is_empty()),
                (H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName), H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName), true)
            );
        }
    }
    let ok_req = get5(b"example.com", b"/", b"x_custom", b"1");
    assert!(validate_h2_request(&decode_req(&enc_headers(&ok_req, 0)), &relaxed).is_ok());
    let (mut cli_ok, mut out_ok) = (H2Connection::new_client(H2Config::new().with_header_security(relaxed)), Vec::new());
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
    let refs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
    let cold_wire = rt_decode(&mut big_enc, &mut big_dec, &mut scratch, &refs);
    assert_eq!(scratch.len(), refs.len());
    let warm_wire = rt_decode(&mut big_enc, &mut big_dec, &mut scratch, &refs);
    assert!(warm_wire.len() < cold_wire.len() / 2);
    assert_scratch_eq(&scratch, &refs);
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
    let wide_refs: Vec<(&[u8], &[u8], IndexingMode)> = wide_hdrs.iter().map(|(k, v, m)| (k.as_bytes(), v.as_bytes(), *m)).collect();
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
    let cfg = H2Config::new().with_max_concurrent_streams(256).with_max_local_concurrent_streams(256);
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
    let wide_refs: Vec<(&[u8], &[u8])> = wide_owned.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
    let wide_wire = rt_decode(&mut enc, &mut dec, &mut scratch, &wide_refs);
    assert_eq!(validate_h2_request(&scratch, &sec_cfg).unwrap().content_length, Some(42));

    let (static_forbidden, static_valid) = ([0x82u8, 0x87, 0x84, 0xb9], [0x82u8, 0x87, 0x84]);
    let dec_val = |dec: &mut HpackDecoder, sc: &mut HeaderBlockScratch, wire: &[u8], cfg: &SecureConfig| {
        dec.decode_into(wire, sc, 65_536).unwrap();
        validate_h2_request(sc, cfg)
    };
    assert_eq!(dec_val(&mut dec, &mut scratch, &static_forbidden, &sec_cfg), Err(H2Error::ForbiddenHeader));
    dec.decode_into(&wide_wire, &mut scratch, 65_536).unwrap();
    let head_static = dec_val(&mut dec, &mut scratch, &static_valid, &sec_cfg).unwrap();
    assert_eq!((head_static.header_count, head_static.content_length), (3, None));

    let (cached_forbidden_wire, cached_valid_wire) = (enc_headers(&get5(b"cache.example", b"/bad", b"connection", b"keep-alive"), 0), enc_headers(&get4(b"cache.example", b"/ok"), 0));
    for _ in 0..3 {
        assert_eq!(dec_val(&mut dec, &mut scratch, &cached_forbidden_wire, &sec_cfg), Err(H2Error::ForbiddenHeader));
        assert_eq!(dec_val(&mut dec, &mut scratch, &cached_valid_wire, &sec_cfg).unwrap().content_length, None);
    }
    dec.decode_into(&wide_wire, &mut scratch, 65_536).unwrap();
    assert_eq!(dec_val(&mut dec, &mut scratch, &cached_forbidden_wire, &sec_cfg), Err(H2Error::ForbiddenHeader));
    dec.decode_into(&wide_wire, &mut scratch, 65_536).unwrap();
    assert_eq!(dec_val(&mut dec, &mut scratch, &cached_valid_wire, &sec_cfg).unwrap().content_length, None);

    let mut slow_owned = owned_req("GET", "slow.example", "/many", (0..64).map(|i| (format!("x-h-{i:02}"), format!("v-{i:02}"))));
    slow_owned.push(("transfer-encoding".into(), "chunked".into()));
    let slow_refs: Vec<(&[u8], &[u8])> = slow_owned.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
    let slow_wire = enc_headers(&slow_refs, 0);
    dec.decode_into(&wide_wire, &mut scratch, 65_536).unwrap();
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
    let cfg = H2Config::new().with_header_table_size(256).with_encoder_header_table_size(Some(256));
    let (mut cli, mut srv) = (H2Connection::new_client(cfg), H2Connection::new(cfg));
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
    let (mut cli, mut srv) = (H2Connection::new_client_with_seed(H2Config::new(), 0x1357_9BDF_2468_ACE0), H2Connection::with_seed(H2Config::new(), 0x1357_9BDF_2468_ACE0));
    let mut owned = owned_req("GET", "spill.example", "/tx-spill", (0..24).map(|i| (format!("x-spill-{i:02}"), format!("val-{i:02}-payload-data"))));
    for i in 0..6 {
        owned.push((format!("x-spill-{i:02}"), format!("val-{i:02}-payload-data")));
        owned.push((format!("x-spill-{i:02}"), format!("val-{i:02}-second-val")));
    }
    let refs: Vec<(&[u8], &[u8])> = owned.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();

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

    let (sid1, h1, w1_len) = send_req_head_feed(&mut cli, &mut srv, &req_head, b"tc.example");
    assert_eq!(
        (h1.header_count, srv.header_scratch().get(4), srv.header_scratch().get(6)),
        (8, Some((b"accept".as_slice(), b"application/json".as_slice())), Some((b"x-custom-tenant".as_slice(), b"tenant-alpha-001".as_slice())))
    );
    let (sid2, h2, w2_len) = send_req_head_feed(&mut cli, &mut srv, &req_head, b"tc.example");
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

    let mut srv_s = H2Connection::new(H2Config::new().with_header_security(strict_sec));
    for (idx, &p) in [b"/v1/initial-path".as_slice(), b"/v1/initial-path", b"/z", b"/v1/longer-valid-path", b"/q"].iter().enumerate() {
        let sid = (idx as u32) * 2 + 1;
        let (H2Event::RequestHeaders { stream_id, head, end_stream: true }, _) = srv_s.feed_frame(&hdr_f(sid, true, true, &enc_headers(&get4(b"conn.example", p), 0))).unwrap() else { panic!("expected RequestHeaders") };
        assert_eq!((stream_id, head.path(srv_s.header_scratch()), head.authority(srv_s.header_scratch())), (sid, Some(p), Some(b"conn.example".as_slice())));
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
        let (H2Event::RequestHeaders { stream_id, head, end_stream: true }, _) = srv_a.feed_frame(&hdr_f(sid, true, true, &enc_headers(&auth_tail(b"/v1/auth-tail", a), 0))).unwrap() else { panic!() };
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
    let ((mut dec_r, mut dec_ref), (mut sc_r, mut sc_ref)) = ((HpackDecoder::new(256), HpackDecoder::new(256)), (HeaderBlockScratch::new(), HeaderBlockScratch::new()));
    let (blk_a, blk_b) = (enc_headers(&get5(b"alpha.example", b"/a", b"x-alpha", b"val-alpha-0001"), 256), enc_headers(&get5(b"beta.example", b"/b", b"x-beta", b"val-beta-0002"), 256));
    for blk in [&blk_a, &blk_a, &blk_b, &blk_b, &blk_a, &blk_b, &blk_a] {
        dec_r.decode_into(blk, &mut sc_r, 65_536).unwrap();
        dec_ref.decode_into(blk, &mut sc_ref, 65_536).unwrap();
        assert_eq!((sc_r.iter().collect::<Vec<_>>(), dec_r.dynamic_table().len()), (sc_ref.iter().collect::<Vec<_>>(), dec_ref.dynamic_table().len()));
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
        let (sid, head, _) = send_req_head_feed(&mut c2, &mut s2, &req_head, b"app.example.com");
        assert_eq!((head.authority(s2.header_scratch()), head.header_count), (Some(b"app.example.com".as_slice()), browser_hdrs.len()));
        assert_eq!(send_resp_head_feed(&mut s2, &mut c2, sid, &resp_head), (200, 5));
    }

    c2.feed_frame(&set_f(&[Setting { id: SettingId::MaxHeaderListSize, value: 128 }])).unwrap();
    wire.clear();
    assert_eq!((c2.send_request_head(&req_head, b"https", Some(b"app.example.com"), true, &mut wire), wire.is_empty()), (Err(H2Error::HeaderListTooLarge), true));
}

fn send_resp_head_feed(srv: &mut H2Connection, cli: &mut H2Connection, sid: u32, head: &ResponseHead) -> (u16, usize) {
    let mut wire = Vec::new();
    srv.send_response_head(sid, head, true, &mut wire).unwrap();
    let (H2Event::Response { stream_id, head, end_stream: true }, _) = cli.feed_frame(&wire).unwrap() else { panic!("expected Response") };
    assert_eq!(stream_id, sid);
    (head.status, head.header_count)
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
        let (sid, _, _) = send_req_head_feed(&mut cli, &mut srv, &sens_req_head, b"sec.example");
        let sc = srv.header_scratch();
        assert_ni(sc, b"x-api-secret", Some(b"super-secret-key-999"), true);
        assert_ni(sc, b"x-custom-token", Some(b"tok-secret-777"), true);
        assert_ni(sc, b"x-tenant", None, false);
        let req_map = sc.to_header_map().unwrap();
        assert!(req_map.is_sensitive(b"x-api-secret") && req_map.is_sensitive(b"x-custom-token") && !req_map.is_sensitive(b"x-tenant"));
        let req_dbg = format!("{req_map:?}");
        assert!(!req_dbg.contains("super-secret-key-999") && !req_dbg.contains("tok-secret-777"));

        assert_eq!(send_resp_head_feed(&mut srv, &mut cli, sid, &sens_resp_head).0, 200);
        let rsc = cli.header_scratch();
        assert_ni(rsc, b"x-response-secret", None, true);
        let resp_map = rsc.to_header_map().unwrap();
        assert!(resp_map.is_sensitive(b"x-response-secret") && !format!("{resp_map:?}").contains("resp-secret-555"));
    }

    let plain_req_head =
        RequestHead::new(b"GET", b"/v1/secrets").unwrap().with_headers(hm_from(&[(b"x-api-secret", b"super-secret-key-999", false), (b"x-custom-token", b"tok-secret-777", false), (b"x-tenant", b"acme", false)]));
    for _ in 0..3 {
        send_req_head_feed(&mut cli, &mut srv, &plain_req_head, b"sec.example");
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
        send_req_head_feed(&mut cli, &mut srv, &sens_req_head, b"sec.example");
        let sc = srv.header_scratch();
        assert_ni(sc, b"x-api-secret", None, true);
        assert_ni(sc, b"x-custom-token", None, true);
        let map = sc.to_header_map().unwrap();
        assert!(map.is_sensitive(b"x-api-secret") && map.is_sensitive(b"x-custom-token"));
    }
}

#[test]
fn hpack_decode_cache_preserves_insertions_after_16_headers() {
    fn build_late_insert_block(total_hdrs: usize, insert_idx: usize, val_len: usize) -> Vec<u8> {
        let mut blk = Vec::new();
        for i in 0..total_hdrs {
            if i == insert_idx {
                let name = b"x-late";
                let val = vec![b'a'; val_len];
                blk.push(0x40);
                encode_int(name.len(), 7, 0x00, &mut blk);
                blk.extend_from_slice(name);
                encode_int(val.len(), 7, 0x00, &mut blk);
                blk.extend_from_slice(&val);
            } else {
                blk.push(0x82); // :method: GET (static index 2, no dynamic insert)
            }
        }
        blk
    }

    for (total_hdrs, insert_idx, val_len) in [(17, 16, 4), (24, 23, 4), (25, 16, 4), (25, 23, 4), (20, 16, 600)] {
        let blk = build_late_insert_block(total_hdrs, insert_idx, val_len);
        let (mut dec, mut sc) = (HpackDecoder::default(), HeaderBlockScratch::new());
        for round in 1..=4 {
            dec.decode_into(&blk, &mut sc, 65_536).unwrap();
            assert_eq!(sc.len(), total_hdrs);
            assert_eq!(dec.dynamic_table().len(), round, "failed for total={total_hdrs} insert_idx={insert_idx} val_len={val_len} round={round}");
        }
        // Index the 4th dynamic table entry (static 61 + 4 = 65 -> 0x80 | 65 = 0xC1)
        let ref_blk = [0x80u8 | 65];
        dec.decode_into(&ref_blk, &mut sc, 65_536).unwrap();
        assert_eq!(sc.len(), 1);
        assert_eq!(sc.get(0).map(|(k, v)| (k, v.len())), Some((b"x-late".as_slice(), val_len)));
    }
}

#[test]
fn hpack_opt1_wide_32_headers_large_blocks_ni_and_varied_replay() {
    use IndexingMode::*;
    let sec = SecureConfig::new();

    for use_huff in [true, false] {
        for total in [17usize, 25, 32] {
            let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
            enc.set_use_huffman(use_huff);
            let mut srv = srv();

            let build_wide = |path: &str, tail_val: &str| -> Vec<(String, String, IndexingMode)> {
                let mut v = vec![
                    (":method".into(), "POST".into(), Indexed),
                    (":scheme".into(), "https".into(), Indexed),
                    (":authority".into(), "wide32.example.com".into(), Indexed),
                    (":path".into(), path.into(), WithoutIndexing),
                ];
                for i in 4..total - 1 {
                    let mode = if i == 24 || i == 27 || i == 31 { NeverIndexed } else { WithoutIndexing };
                    v.push((format!("x-wide-header-{i:02}"), format!("wide-payload-value-{i:02}-0123456789abcdef"), mode));
                }
                let tail_mode = if total - 1 == 24 || total - 1 == 31 { NeverIndexed } else { WithoutIndexing };
                v.push(("x-tail-id".into(), tail_val.into(), tail_mode));
                v
            };

            let check_ni = |sc: &HeaderBlockScratch| {
                for i in 0..total {
                    assert_eq!(sc.is_never_indexed(i), i == 24 || i == 27 || i == 31, "total={total} idx={i} huff={use_huff}");
                }
            };
            let mut verify_wide = |path: &str, tail_val: &str, sid: u32| {
                let owned = build_wide(path, tail_val);
                let refs = as_mode_pairs(&owned);
                let mut w = Vec::new();
                enc.encode_headers_with_modes(&refs, &mut w);
                dec.decode_into(&w, &mut sc, 65_536).unwrap();
                let head = validate_h2_request(&sc, &sec).unwrap();
                assert_eq!((head.header_count, head.path(&sc), sc.get(total - 1)), (total, Some(path.as_bytes()), Some((b"x-tail-id".as_slice(), tail_val.as_bytes()))));
                check_ni(&sc);
                let (H2Event::RequestHeaders { stream_id, head: ch, end_stream: true }, _) = srv.feed_frame(&hdr_f(sid, true, true, &w)).unwrap() else {
                    panic!("expected RequestHeaders");
                };
                assert_eq!((stream_id, ch.header_count, ch.path(srv.header_scratch()), srv.header_scratch().get(total - 1)), (sid, total, Some(path.as_bytes()), Some((b"x-tail-id".as_slice(), tail_val.as_bytes()))));
                check_ni(srv.header_scratch());
            };

            // Warm exact template (total headers, >512 decoded bytes)
            for round in 0..4u32 {
                verify_wide("/v1/wide/base-0000", "tail-seed-0000", round * 2 + 1);
            }

            // Mid-block varied :path and varied tail on >512B 17/25/32-header blocks
            for j in 0..6u32 {
                verify_wide(&format!("/v1/wide/item-{j:04}?page={j}&expanded=true"), "tail-seed-0000", 21 + j * 4);
                verify_wide("/v1/wide/base-0000", &format!("tail-varied-{j:06}-abcdef"), 23 + j * 4);
            }

            // Invalid varied :path must still be rejected on 17/25/32-header blocks
            let bad_path = build_wide("//invalid-double-slash", "tail-seed-0000");
            let mut bad_w = Vec::new();
            enc.encode_headers_with_modes(&as_mode_pairs(&bad_path), &mut bad_w);
            dec.decode_into(&bad_w, &mut sc, 65_536).unwrap();
            assert_eq!(validate_h2_request(&sc, &sec), Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)));
        }
    }

    // Inline-sized slot whose varied value pushes decoded size > 512B upgrades cleanly to heap varied decode
    let (mut enc, mut dec, mut sc) = enc_dec_sc(0);
    for _ in 0..3 {
        rt_check(&mut enc, &mut dec, &mut sc, &get5(b"grow.example.com", b"/v1/short", b"x-data", b"small"));
    }
    let big_val = "g".repeat(600);
    rt_check(&mut enc, &mut dec, &mut sc, &get5(b"grow.example.com", b"/v1/short", b"x-data", big_val.as_bytes()));
    assert_eq!(validate_h2_request(&sc, &sec).unwrap().header_count, 5);
    assert_eq!(sc.get(4), Some((b"x-data".as_slice(), big_val.as_bytes())));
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
    let cfg = H2Config::new().with_max_concurrent_streams(256).with_max_local_concurrent_streams(256);
    for hdr_count in [8usize, 16, 24] {
        let (mut cli, mut srv) = (H2Connection::new_client(cfg), H2Connection::new(cfg));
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
        let mut hm_lower = HeaderMap::new();
        let mut hm_upper = HeaderMap::new();
        for (i, (k, v)) in extra.iter().enumerate() {
            let sens = i == 0;
            if sens {
                hm_lower.append_sensitive(k.as_bytes(), v.as_bytes()).unwrap();
                hm_upper.append_sensitive(k.to_ascii_uppercase().as_bytes(), v.as_bytes()).unwrap();
            } else {
                hm_lower.append(k.as_bytes(), v.as_bytes()).unwrap();
                hm_upper.append(k.to_ascii_uppercase().as_bytes(), v.as_bytes()).unwrap();
            }
        }
        for round in 0..6u32 {
            let p = if round < 3 { "/v1/head/seed".to_string() } else { format!("/v1/head/item-{round:04}") };
            let rh_l = RequestHead::new(b"GET", p.as_bytes()).unwrap().with_headers(hm_lower.clone());
            let (_, hl, _) = send_req_head_feed(&mut cli, &mut srv, &rh_l, b"out.example.com");
            assert_eq!((hl.header_count, hl.path(srv.header_scratch()), srv.header_scratch().is_never_indexed(4)), (hdr_count, Some(p.as_bytes()), true));
            let rh_u = RequestHead::new(b"GET", p.as_bytes()).unwrap().with_headers(hm_upper.clone());
            let (_, hu, _) = send_req_head_feed(&mut cli, &mut srv, &rh_u, b"out.example.com");
            assert_eq!((hu.header_count, hu.path(srv.header_scratch()), srv.header_scratch().is_never_indexed(4)), (hdr_count, Some(p.as_bytes()), true));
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
        let (_, head, _) = send_req_head_feed(&mut cli, &mut srv, &hot_head, b"hot-head.example");
        assert_eq!(head.path(srv.header_scratch()), Some(b"/v1/hot-head".as_slice()));
    }
    let big_head = RequestHead::new(b"GET", b"/v1/big-head").unwrap().with_headers(hm_from(&[(b"x-big", &big_val, false)]));
    for _ in 0..2 {
        let (_, head, _) = send_req_head_feed(&mut cli, &mut srv, &big_head, b"hot-head.example");
        assert_eq!(head.path(srv.header_scratch()), Some(b"/v1/big-head".as_slice()));
    }
    let (_, head, _) = send_req_head_feed(&mut cli, &mut srv, &hot_head, b"hot-head.example");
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
    let mut enc = HpackEncoder::new(4096);
    let mut dec = HpackDecoder::new(4096);
    let mut sc = HeaderBlockScratch::new();
    let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"tx-seed.example"), (b":path", b"/tx"), (b"x-custom-dup", b"first-value"), (b"x-custom-dup", b"second-value")];

    // Overflow on a tiny slice must roll back dynamic table cleanly without panicking or corrupting state.
    let mut tiny = [0u8; 8];
    assert!(enc.encode_into_slice(hdrs, &mut tiny).is_none());
    assert!(enc.dynamic_table().is_empty());

    // Now encode into a sufficient slice; lazy seed must be initialized before TxPendingLog.
    let mut buf = [0u8; 256];
    let n = enc.encode_into_slice(hdrs, &mut buf).unwrap();
    dec.decode_into(&buf[..n], &mut sc, 65_536).unwrap();
    assert_scratch_eq(&sc, hdrs);
    assert!(!enc.dynamic_table().is_empty());

    // Second transactional encode reuses dynamic entries and round-trips identically.
    let n2 = enc.encode_into_slice(hdrs, &mut buf).unwrap();
    assert!(n2 < n);
    dec.decode_into(&buf[..n2], &mut sc, 65_536).unwrap();
    assert_scratch_eq(&sc, hdrs);
}

#[test]
fn hpack_encode_into_slice_empty_dynamic_table_does_not_poison_cache() {
    let mut enc = HpackEncoder::new(0);
    let mut dec = HpackDecoder::new(4096);
    let mut sc = HeaderBlockScratch::new();
    let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"empty-dyn.example"), (b":path", b"/cache"), (b"x-tenant", b"alpha")];
    let mut buf = [0u8; 256];
    for _ in 0..4 {
        let n = enc.encode_into_slice(hdrs, &mut buf).unwrap();
        assert!(enc.dynamic_table().is_empty());
        dec.decode_into(&buf[..n], &mut sc, 65_536).unwrap();
        assert_scratch_eq(&sc, hdrs);
    }

    // Enabling dynamic table afterward must transition cleanly to dynamic indexing once DTSU is emitted.
    enc.set_max_table_size(4096);
    assert!(enc.encode_into_slice(hdrs, &mut buf).is_none());
    let mut wire = Vec::new();
    enc.encode_into(hdrs, &mut wire);
    dec.decode_into(&wire, &mut sc, 65_536).unwrap();
    assert_scratch_eq(&sc, hdrs);
    let n2 = enc.encode_into_slice(hdrs, &mut buf).unwrap();
    assert!(n2 < wire.len());
    dec.decode_into(&buf[..n2], &mut sc, 65_536).unwrap();
    assert_scratch_eq(&sc, hdrs);
}

#[test]
fn hpack_dynamic_priority_header_across_evictions_and_resizes() {
    let mut enc = HpackEncoder::new(512);
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_header_table_size(512));
    let prio_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"prio.example"), (b":path", b"/p"), (b"priority", b"u=1, i")];
    let expected_prio = StreamPriority { urgency: 1, incremental: true };

    let mut sid = 1u32;
    let feed_hdrs = |enc: &mut HpackEncoder, srv: &mut H2Connection, sid: &mut u32, hdrs: &[(&[u8], &[u8])]| -> StreamPriority {
        let mut blk = Vec::new();
        enc.encode_into(hdrs, &mut blk);
        let mut frame = Vec::new();
        marbhttp_h2::encode_frame(&marbhttp_h2::Frame::Headers { stream_id: *sid, end_stream: false, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut frame).unwrap();
        let (ev, _) = srv.feed_frame(&frame).unwrap();
        assert!(matches!(ev, H2Event::RequestHeaders { .. }));
        let p = srv.stream_priority(*sid);
        *sid += 2;
        p
    };

    // Insert priority into dynamic table, then hit it via dynamic index.
    for _ in 0..3 {
        assert_eq!(feed_hdrs(&mut enc, &mut srv, &mut sid, prio_hdrs), expected_prio);
    }

    // Evict everything via large custom headers.
    let big_val = vec![b'x'; 200];
    let evict_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"prio.example"), (b":path", b"/evict"), (b"x-fill-1", &big_val), (b"x-fill-2", &big_val)];
    assert_eq!(feed_hdrs(&mut enc, &mut srv, &mut sid, evict_hdrs), StreamPriority::DEFAULT);

    // Shrink dynamic table via DTSU, re-insert priority, and re-hit via dynamic index.
    enc.set_max_table_size(128);
    assert_eq!(feed_hdrs(&mut enc, &mut srv, &mut sid, prio_hdrs), expected_prio);
    assert_eq!(feed_hdrs(&mut enc, &mut srv, &mut sid, prio_hdrs), expected_prio);
}

#[test]
fn hpack_wire_tail4_varied_blocks_and_inline_overflow_spill() {
    let mut enc = HpackEncoder::new(0);
    enc.set_use_huffman(false);
    let mut dec = HpackDecoder::new(4096);
    let mut sc = HeaderBlockScratch::new();

    // Same length and identical last byte ('Z'), differing only in the 3rd-to-last byte -> exercises wire_tail4.
    let base_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"tail4.example"), (b":path", b"/t"), (b"x-id", b"req-AAA-Z")];
    let alt_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"tail4.example"), (b":path", b"/t"), (b"x-id", b"req-BBB-Z")];
    let (mut w_base, mut w_alt) = (Vec::new(), Vec::new());
    enc.encode_into(base_hdrs, &mut w_base);
    enc.encode_into(alt_hdrs, &mut w_alt);
    assert_eq!(w_base.len(), w_alt.len());
    assert_eq!(w_base.last(), w_alt.last());
    for _ in 0..3 {
        dec.decode_into(&w_base, &mut sc, 65_536).unwrap();
        assert_scratch_eq(&sc, base_hdrs);
    }
    dec.decode_into(&w_alt, &mut sc, 65_536).unwrap();
    assert_scratch_eq(&sc, alt_hdrs);

    // Varied middle header whose expanded value pushes total decoded bytes across the 512B inline slab boundary.
    let pad = "p".repeat(420);
    let small_mid: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"spill.example"), (b":path", b"/s"), (b"x-mid", b"short"), (b"x-pad", pad.as_bytes())];
    let big_mid_val = "m".repeat(120);
    let big_mid: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"spill.example"), (b":path", b"/s"), (b"x-mid", big_mid_val.as_bytes()), (b"x-pad", pad.as_bytes())];
    let (mut w_small, mut w_big) = (Vec::new(), Vec::new());
    enc.encode_into(small_mid, &mut w_small);
    enc.encode_into(big_mid, &mut w_big);
    for _ in 0..3 {
        dec.decode_into(&w_small, &mut sc, 65_536).unwrap();
        assert_scratch_eq(&sc, small_mid);
    }
    dec.decode_into(&w_big, &mut sc, 65_536).unwrap();
    assert_scratch_eq(&sc, big_mid);
}

#[test]
fn hpack_scaled_64_slot_multiplexed_decode_and_encode() {
    for table_size in [0usize, 4096usize] {
        let (mut enc, mut dec, mut sc) = enc_dec_sc(table_size);
        let shapes: Vec<Vec<(Vec<u8>, Vec<u8>)>> = (0..40usize)
            .map(|i| {
                vec![
                    (b":method".to_vec(), b"GET".to_vec()),
                    (b":scheme".to_vec(), b"https".to_vec()),
                    (b":authority".to_vec(), format!("svc-{i:02}.example.com").into_bytes()),
                    (b":path".to_vec(), format!("/api/v1/endpoint/{i:02}").into_bytes()),
                    (b"x-tenant".to_vec(), format!("tenant-{i:02}").into_bytes()),
                    (b"x-request-id".to_vec(), format!("req-{i:02}-base").into_bytes()),
                ]
            })
            .collect();
        // Warm all 40 shapes (well above the old 8-slot limit) across 3 passes.
        let mut wires = Vec::with_capacity(shapes.len());
        for pass in 0..3 {
            wires.clear();
            for shape in &shapes {
                let pairs: Vec<(&[u8], &[u8])> = shape.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
                let mut wire = Vec::new();
                enc.encode_into(&pairs, &mut wire);
                dec.decode_into(&wire, &mut sc, 65_536).unwrap();
                assert_scratch_eq(&sc, &pairs);
                if pass == 2 {
                    wires.push(wire);
                }
            }
        }
        // Re-decode all 40 cached wire blocks in reverse order (non-MRU O(1) lookups).
        for (shape, wire) in shapes.iter().zip(&wires).rev() {
            let pairs: Vec<(&[u8], &[u8])> = shape.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
            dec.decode_into(wire, &mut sc, 65_536).unwrap();
            assert_scratch_eq(&sc, &pairs);
        }
        // Varied tail values across all 40 multiplexed shapes.
        for (i, shape) in shapes.iter().enumerate() {
            let mut varied = shape.clone();
            varied[5].1 = format!("req-{i:02}-varied-999").into_bytes();
            let pairs: Vec<(&[u8], &[u8])> = varied.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
            let mut wire = Vec::new();
            enc.encode_into(&pairs, &mut wire);
            dec.decode_into(&wire, &mut sc, 65_536).unwrap();
            assert_scratch_eq(&sc, &pairs);
        }
    }
}

#[test]
fn hpack_17_to_64_headers_inline_and_cache_fast_paths() {
    for &count in &[17usize, 24, 33, 48, 64] {
        for &table_size in &[0usize, 4096] {
            let (mut enc, mut dec, mut sc) = enc_dec_sc(table_size);
            let mut owned: Vec<(Vec<u8>, Vec<u8>)> =
                vec![(b":method".to_vec(), b"POST".to_vec()), (b":scheme".to_vec(), b"https".to_vec()), (b":authority".to_vec(), b"wide.example.com".to_vec()), (b":path".to_vec(), b"/v2/wide".to_vec())];
            for i in 4..count {
                owned.push((format!("x-h-{i:02}").into_bytes(), format!("val-{i:02}").into_bytes()));
            }
            let pairs: Vec<(&[u8], &[u8])> = owned.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
            // Run 4 rounds to trigger cache admission, replay, and steady-state cache hits.
            for _ in 0..4 {
                let mut wire = Vec::new();
                enc.encode_into(&pairs, &mut wire);
                dec.decode_into(&wire, &mut sc, 131_072).unwrap();
                assert_scratch_eq(&sc, &pairs);
            }
            // Varied middle and tail values on wide blocks.
            let mut varied_tail = owned.clone();
            varied_tail[count - 1].1 = b"varied-tail-value".to_vec();
            let vtail_pairs: Vec<(&[u8], &[u8])> = varied_tail.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
            let mut wire = Vec::new();
            enc.encode_into(&vtail_pairs, &mut wire);
            dec.decode_into(&wire, &mut sc, 131_072).unwrap();
            assert_scratch_eq(&sc, &vtail_pairs);
        }
    }

    // Verify 64-bit never_indexed_mask tracks never-indexed headers at indices >= 32 (up to 63).
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    let owned: Vec<(Vec<u8>, Vec<u8>, IndexingMode)> = (0..64usize)
        .map(|i| {
            let mode = if i == 0 || i == 17 || i == 32 || i == 47 || i == 63 { IndexingMode::NeverIndexed } else { IndexingMode::Indexed };
            (format!("x-ni-{i:02}").into_bytes(), format!("secret-{i:02}").into_bytes(), mode)
        })
        .collect();
    let modes: Vec<(&[u8], &[u8], IndexingMode)> = owned.iter().map(|(k, v, m)| (k.as_slice(), v.as_slice(), *m)).collect();
    for _ in 0..4 {
        assert!(!rt_modes(&mut enc, &mut dec, &mut sc, &modes).is_empty());
        assert_eq!(sc.len(), 64);
        for (i, (k, v, m)) in owned.iter().enumerate() {
            assert_eq!(sc.get(i), Some((k.as_slice(), v.as_slice())));
            assert_eq!(sc.is_never_indexed(i), *m == IndexingMode::NeverIndexed, "idx {i}");
        }
    }
}

#[test]
fn hpack_varied_sensitive_mixed_case_headermap_and_modes() {
    // 1. encode_header_map + encode_header_map_into_sink with varying sensitive & mixed-case headers.
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    let make_hm = |tok: &[u8], trace: &[u8]| hm_from(&[(b"accept", b"application/json", false), (b"X-Trace-Id", trace, false), (b"authorization", tok, true), (b"X-Custom-Secret", tok, true)]);
    let base = make_hm(b"Bearer tok-0", b"trace-0");
    // Admit into cache.
    for _ in 0..3 {
        let mut wire = Vec::new();
        enc.encode_header_map(&base, &mut wire);
        dec.decode_into(&wire, &mut sc, 65_536).unwrap();
        assert_ni(&sc, b"authorization", Some(b"Bearer tok-0"), true);
        assert_ni(&sc, b"x-custom-secret", Some(b"Bearer tok-0"), true);
        assert_ni(&sc, b"x-trace-id", Some(b"trace-0"), false);
    }
    let dyn_before = dec.dynamic_table().len();
    // Vary sensitive header value via encode_header_map AND encode_header_map_into_sink.
    for i in 1..=5 {
        let tok = format!("Bearer secret-token-{i:04}");
        let hm = make_hm(tok.as_bytes(), b"trace-0");
        let mut wire = Vec::new();
        enc.encode_header_map(&hm, &mut wire);
        dec.decode_into(&wire, &mut sc, 65_536).unwrap();
        assert_ni(&sc, b"authorization", Some(tok.as_bytes()), true);
        assert_ni(&sc, b"x-custom-secret", Some(tok.as_bytes()), true);
        assert_eq!(dec.dynamic_table().len(), dyn_before, "sensitive varied header must never be indexed");

        let mut sink_buf = [0u8; 512];
        let mut sink = SliceSink::new(&mut sink_buf);
        let n = enc.encode_header_map_into_sink(&hm, &mut sink).unwrap();
        dec.decode_into(&sink_buf[..n], &mut sc, 65_536).unwrap();
        assert_ni(&sc, b"authorization", Some(tok.as_bytes()), true);
        assert_ni(&sc, b"x-custom-secret", Some(tok.as_bytes()), true);
        assert_eq!(dec.dynamic_table().len(), dyn_before);
    }
    // Vary mixed-case non-sensitive header value.
    for i in 1..=4 {
        let tr = format!("trace-varied-{i}");
        let hm = make_hm(b"Bearer tok-0", tr.as_bytes());
        let mut wire = Vec::new();
        enc.encode_header_map(&hm, &mut wire);
        dec.decode_into(&wire, &mut sc, 65_536).unwrap();
        assert_ni(&sc, b"x-trace-id", Some(tr.as_bytes()), false);
        assert_ni(&sc, b"authorization", Some(b"Bearer tok-0"), true);
    }

    // 2. encode_headers_with_modes + encode_headers_with_modes_into_sink with varying NeverIndexed/WithoutIndexing.
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    let base_modes: &[(&[u8], &[u8], IndexingMode)] = &[
        (b":method", b"GET", IndexingMode::Indexed),
        (b":scheme", b"https", IndexingMode::Indexed),
        (b":authority", b"modes.example", IndexingMode::Indexed),
        (b":path", b"/m", IndexingMode::Indexed),
        (b"x-api-key", b"key-0", IndexingMode::NeverIndexed),
        (b"x-nonce", b"nonce-0", IndexingMode::WithoutIndexing),
    ];
    for _ in 0..3 {
        assert!(!rt_modes(&mut enc, &mut dec, &mut sc, base_modes).is_empty());
    }
    let dyn_before = dec.dynamic_table().len();
    for i in 1..=4 {
        let k = format!("key-varied-{i}");
        let varied: &[(&[u8], &[u8], IndexingMode)] = &[
            (b":method", b"GET", IndexingMode::Indexed),
            (b":scheme", b"https", IndexingMode::Indexed),
            (b":authority", b"modes.example", IndexingMode::Indexed),
            (b":path", b"/m", IndexingMode::Indexed),
            (b"x-api-key", k.as_bytes(), IndexingMode::NeverIndexed),
            (b"x-nonce", b"nonce-0", IndexingMode::WithoutIndexing),
        ];
        assert!(!rt_modes(&mut enc, &mut dec, &mut sc, varied).is_empty());
        assert_ni(&sc, b"x-api-key", Some(k.as_bytes()), true);
        assert_ni(&sc, b"x-nonce", Some(b"nonce-0"), false);
        assert_eq!(dec.dynamic_table().len(), dyn_before);

        let mut sink_buf = [0u8; 512];
        let mut sink = SliceSink::new(&mut sink_buf);
        let n = enc.encode_headers_with_modes_into_sink(varied, &mut sink).unwrap();
        dec.decode_into(&sink_buf[..n], &mut sc, 65_536).unwrap();
        assert_ni(&sc, b"x-api-key", Some(k.as_bytes()), true);
        assert_eq!(dec.dynamic_table().len(), dyn_before);
    }

    // 3. Outbound H2Connection: send_request_head & send_request_with_modes with varying sensitive & mixed-case headers.
    let (mut cli, mut srv) = cli_srv();
    let make_req = |tok: &[u8]| {
        let mut req = RequestHead::new(b"GET", b"/secure").unwrap();
        req.headers_mut().append(b"X-Client-Ver", b"2.0").unwrap();
        req.headers_mut().append_sensitive(b"authorization", tok).unwrap();
        req
    };
    for _ in 0..3 {
        let (_, rh, _) = send_req_head_feed(&mut cli, &mut srv, &make_req(b"Bearer init"), b"sec.example");
        assert_eq!(rh.header_count, 6);
    }
    for i in 1..=4 {
        let tok = format!("Bearer conn-secret-{i}");
        let (_, rh, _) = send_req_head_feed(&mut cli, &mut srv, &make_req(tok.as_bytes()), b"sec.example");
        assert_eq!(rh.header_count, 6);
    }
    // Modes on H2Connection with varying NeverIndexed header + uppercase rejection invariant.
    for i in 0..5 {
        let key = format!("mode-secret-{i}");
        let hdrs: &[(&[u8], &[u8], IndexingMode)] = &[
            (b":method", b"GET", IndexingMode::Indexed),
            (b":scheme", b"https", IndexingMode::Indexed),
            (b":authority", b"sec.example", IndexingMode::Indexed),
            (b":path", b"/modes", IndexingMode::Indexed),
            (b"x-secret", key.as_bytes(), IndexingMode::NeverIndexed),
        ];
        let mut wire = Vec::new();
        let sid = cli.send_request_with_modes(hdrs, true, &mut wire).unwrap();
        let (H2Event::RequestHeaders { stream_id, head, end_stream: true }, _) = srv.feed_frame(&wire).unwrap() else { panic!("expected RequestHeaders") };
        assert_eq!((stream_id, head.header_count), (sid, 5));
    }
    // Security invariant: uppercase header names in Pairs and Modes must still be rejected by H2Connection.
    let mut bad_wire = Vec::new();
    let bad_modes: &[(&[u8], &[u8], IndexingMode)] = &[
        (b":method", b"GET", IndexingMode::Indexed),
        (b":scheme", b"https", IndexingMode::Indexed),
        (b":authority", b"sec.example", IndexingMode::Indexed),
        (b":path", b"/bad", IndexingMode::Indexed),
        (b"X-Upper-Bad", b"v", IndexingMode::NeverIndexed),
    ];
    assert_eq!(cli.send_request_with_modes(bad_modes, true, &mut bad_wire), Err(H2Error::InvalidHeaderName));
    assert!(bad_wire.is_empty());
}

#[test]
fn hpack_large_varied_outbound_block_vec_fallback() {
    let (mut cli, mut srv) = cli_srv();
    let mut owned: Vec<(Vec<u8>, Vec<u8>)> =
        vec![(b":method".to_vec(), b"POST".to_vec()), (b":scheme".to_vec(), b"https".to_vec()), (b":authority".to_vec(), b"large.example.com".to_vec()), (b":path".to_vec(), b"/v1/large".to_vec())];
    // 40 headers totaling >1200 bytes on wire (exceeding the 1024B stack buffer in validate_and_write_headers).
    for i in 4..40 {
        owned.push((format!("x-large-hdr-{i:02}").into_bytes(), format!("payload-value-{i:02}-0123456789abcdef0123456789").into_bytes()));
    }
    let pairs: Vec<(&[u8], &[u8])> = owned.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    for _ in 0..3 {
        let mut wire = Vec::new();
        let sid = cli.send_request(&pairs, true, &mut wire).unwrap();
        let (H2Event::RequestHeaders { stream_id, head, end_stream: true }, _) = srv.feed_frame(&wire).unwrap() else { panic!("expected RequestHeaders") };
        assert_eq!((stream_id, head.header_count), (sid, 40));
    }
    // Vary the tail header value -> exercises try_splice_varied_outbound_vec fallback!
    for i in 1..=3 {
        let mut varied = owned.clone();
        varied[39].1 = format!("varied-large-tail-{i:04}-abcdefghijklmnopqrstuvwxyz").into_bytes();
        let vpairs: Vec<(&[u8], &[u8])> = varied.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
        let mut wire = Vec::new();
        let sid = cli.send_request(&vpairs, true, &mut wire).unwrap();
        let (H2Event::RequestHeaders { stream_id, head, end_stream: true }, _) = srv.feed_frame(&wire).unwrap() else { panic!("expected RequestHeaders") };
        assert_eq!((stream_id, head.header_count), (sid, 40));
    }
}

#[test]
fn hpack_cache_init_small_stack_thread() {
    let handle = std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(|| {
            let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
            let hdrs = STD_POST_HDRS;
            for _ in 0..4 {
                let mut wire = Vec::new();
                enc.encode_into(hdrs, &mut wire);
                dec.decode_into(&wire, &mut sc, 65_536).unwrap();
                assert_scratch_eq(&sc, hdrs);
            }
        })
        .unwrap();
    handle.join().unwrap();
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
        let (_, head, _) = send_req_head_feed(&mut cli, &mut srv, &base, b"api.example.com");
        assert_eq!(head.path(srv.header_scratch()), Some(b"/v1/base".as_slice()));
    }
    // 1. Vary prefix :path, 2. Vary middle custom header, 3. Vary tail header
    for (p, m, t) in [(b"/v1/varied-path".as_slice(), b"mid-0".as_slice(), b"req-0000".as_slice()), (b"/v1/base", b"mid-varied-99", b"req-0000"), (b"/v1/base", b"mid-0", b"req-9999")] {
        let req = make_head(p, m, t, false);
        let (_, head, _) = send_req_head_feed(&mut cli, &mut srv, &req, b"api.example.com");
        let sc = srv.header_scratch();
        assert_eq!(head.path(sc), Some(p));
        assert_eq!(sc.iter().find(|&(k, _)| k == b"x-mid-header").map(|(_, v)| v), Some(m));
        assert_eq!(sc.iter().find(|&(k, _)| k == b"x-request-id").map(|(_, v)| v), Some(t));
        assert!(sc.iter().all(|(k, _)| k != b"host"));
        assert!(sc.iter_with_never_indexed().any(|(k, _, ni)| k == b"authorization" && ni));
    }
    // Large >1024B OutboundHeaders::Head vec-fallback with varied tail value
    let big_base = make_head(b"/v1/big", b"mid-0", b"big-req-0", true);
    for _ in 0..3 {
        let (_, head, _) = send_req_head_feed(&mut cli, &mut srv, &big_base, b"api.example.com");
        assert_eq!(head.path(srv.header_scratch()), Some(b"/v1/big".as_slice()));
    }
    let big_var = make_head(b"/v1/big", b"mid-0", b"big-req-varied-vec", true);
    let (_, head, _) = send_req_head_feed(&mut cli, &mut srv, &big_var, b"api.example.com");
    assert_eq!(head.path(srv.header_scratch()), Some(b"/v1/big".as_slice()));
    assert_eq!(srv.header_scratch().iter().find(|&(k, _)| k == b"x-request-id").map(|(_, v)| v), Some(b"big-req-varied-vec".as_slice()));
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
    // 1. All-prevalidated HPACK block (fast bulk path) into empty and pre-populated HeaderMap
    let (mut enc, mut dec, mut sc) = enc_dec_sc(4096);
    let mut blk = Vec::new();
    enc.encode_headers_with_modes(
        &[
            (b":method", b"GET", IndexingMode::Indexed),
            (b":scheme", b"https", IndexingMode::Indexed),
            (b":authority", b"map.example", IndexingMode::Indexed),
            (b":path", b"/items", IndexingMode::Indexed),
            (b"accept", b"application/json", IndexingMode::Indexed),
            (b"authorization", b"Bearer secret-tok", IndexingMode::NeverIndexed),
            (b"x-custom", b"hello-world", IndexingMode::WithoutIndexing),
            (b"x-secret", b"top-secret", IndexingMode::NeverIndexed),
        ],
        &mut blk,
    );
    dec.decode_into(&blk, &mut sc, 65_536).unwrap();

    for map in [sc.to_header_map().unwrap(), sc.to_header_map_with_seed(0x1234_5678_9ABC_DEF0).unwrap()] {
        assert_eq!(map.len(), 4);
        assert_eq!(map.get(b"accept"), Some(b"application/json".as_slice()));
        assert_eq!(map.get(b"authorization"), Some(b"Bearer secret-tok".as_slice()));
        assert_eq!(map.get(b"x-custom"), Some(b"hello-world".as_slice()));
        assert_eq!(map.get(b"x-secret"), Some(b"top-secret".as_slice()));
        assert!(map.is_sensitive(b"authorization") && map.is_sensitive(b"x-secret"));
        assert!(!map.is_sensitive(b"accept") && !map.is_sensitive(b"x-custom"));
    }

    let mut existing = HeaderMap::new();
    existing.append(b"x-pre", b"keep").unwrap();
    sc.populate_header_map(&mut existing).unwrap();
    assert_eq!((existing.len(), existing.get(b"x-pre"), existing.get(b"x-custom"), existing.is_sensitive(b"x-secret")), (5, Some(b"keep".as_slice()), Some(b"hello-world".as_slice()), true));

    // 2. Static-only block (static_len != 0) and pseudo-only block
    let mut sc_static = HeaderBlockScratch::new();
    dec.decode_into(&[0x82, 0x84, 0x90], &mut sc_static, 65_536).unwrap(); // :method GET, :path /, accept-encoding: gzip, deflate
    let m_static = sc_static.to_header_map().unwrap();
    assert_eq!((m_static.len(), m_static.get(b"accept-encoding")), (1, Some(b"gzip, deflate".as_slice())));

    let mut sc_pseudo = HeaderBlockScratch::new();
    dec.decode_into(&[0x82, 0x84], &mut sc_pseudo, 65_536).unwrap();
    assert!(sc_pseudo.to_header_map().unwrap().is_empty());

    // 3. Mixed provenance fallback (pre-validated + push_raw underscore/uppercase/HTAB) and >64 headers
    sc.push_raw(b"X_Mixed_Hdr", b"a\tb").unwrap();
    let m_mixed = sc.to_header_map().unwrap();
    assert_eq!((m_mixed.len(), m_mixed.get(b"x_mixed_hdr"), m_mixed.is_sensitive(b"x-secret")), (5, Some(b"a\tb".as_slice()), true));

    let mut sc_many = HeaderBlockScratch::new();
    let many_owned: Vec<(String, String)> = (0..70usize).map(|i| (format!("x-h-{i:02}"), format!("v-{i:02}"))).collect();
    let many_pairs: Vec<(&[u8], &[u8])> = many_owned.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
    rt_decode(&mut enc, &mut dec, &mut sc_many, &many_pairs);
    let m_many = sc_many.to_header_map().unwrap();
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
        wire.push(0x00);
        encode_int(bad_k.len(), 7, 0x00, &mut wire);
        wire.extend_from_slice(bad_k);
        encode_int(bad_v.len(), 7, 0x00, &mut wire);
        wire.extend_from_slice(bad_v);
        let mut sc_wire = HeaderBlockScratch::new();
        dec.decode_into(&wire, &mut sc_wire, 65_536).unwrap();
        assert_eq!(sc_wire.to_header_map().unwrap_err(), H2Error::HeaderSecurity(expected));
    }
}

#[test]
fn hpack_mru_oversized_block_does_not_corrupt_tail_fast_path() {
    let mut enc = HpackEncoder::new(0);
    enc.set_use_huffman(false);
    let mut dec = HpackDecoder::new(4096);
    let mut sc = HeaderBlockScratch::new();
    let sec = SecureConfig::new();

    let big_val = vec![b'b'; 220];
    let req_a: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"tenant-a.example.com"), (b":path", b"/tenant-a/item"), (b"x-tail-hdr", b"val-a-01")];
    let req_b: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"tenant-b.example.com"), (b":path", b"/tenant-b/item"), (b"x-tail-hdr", big_val.as_slice())];
    let req_c: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"tenant-a.example.com"), (b":path", b"/tenant-a/item"), (b"x-tail-hdr", b"val-c-99")];
    let req_d: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"tenant-b.example.com"), (b":path", b"/tenant-b/item"), (b"x-tail-hdr", b"short-b1")];

    let (mut wire_a, mut wire_b, mut wire_c, mut wire_d) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    enc.encode_into(req_a, &mut wire_a);
    enc.encode_into(req_b, &mut wire_b);
    enc.encode_into(req_c, &mut wire_c);
    enc.encode_into(req_d, &mut wire_d);
    assert!(wire_a.len() <= 192 && wire_b.len() > 192 && wire_c.len() <= 192 && wire_d.len() <= 192);

    // 1. Admit small request A into DecCache MRU (populates mru_wire).
    for _ in 0..3 {
        dec.decode_into(&wire_a, &mut sc, 65_536).unwrap();
        assert_scratch_eq(&sc, req_a);
    }
    // 2. Admit oversized request B (>192B wire, tail_vpos <= 192) into DecCache MRU.
    for _ in 0..3 {
        dec.decode_into(&wire_b, &mut sc, 65_536).unwrap();
        assert_scratch_eq(&sc, req_b);
    }
    // 3. Decode small request C sharing A's prefix/tail_vpos: must NOT inherit B's :authority/:path.
    dec.decode_into(&wire_c, &mut sc, 65_536).unwrap();
    assert_scratch_eq(&sc, req_c);
    let head_c = validate_h2_request(&sc, &sec).unwrap();
    assert_eq!((head_c.authority(&sc), head_c.path(&sc)), (Some(b"tenant-a.example.com".as_slice()), Some(b"/tenant-a/item".as_slice())));

    // 4. Re-promote oversized B to MRU, then decode small request D legitimately sharing B's prefix.
    dec.decode_into(&wire_b, &mut sc, 65_536).unwrap();
    assert_scratch_eq(&sc, req_b);
    dec.decode_into(&wire_d, &mut sc, 65_536).unwrap();
    assert_scratch_eq(&sc, req_d);
    let head_d = validate_h2_request(&sc, &sec).unwrap();
    assert_eq!((head_d.authority(&sc), head_d.path(&sc)), (Some(b"tenant-b.example.com".as_slice()), Some(b"/tenant-b/item".as_slice())));

    // 5. Full H2Connection end-to-end verification across the exact same transition.
    let mut srv = H2Connection::new(H2Config::new());
    let mut sid = 1u32;
    for wire in [&wire_a, &wire_a, &wire_a, &wire_b, &wire_b, &wire_b] {
        let (H2Event::RequestHeaders { stream_id, .. }, _) = srv.feed_frame(&hdr_f(sid, true, true, wire)).unwrap() else { panic!("expected RequestHeaders") };
        assert_eq!(stream_id, sid);
        sid += 2;
    }
    let (H2Event::RequestHeaders { stream_id, head, end_stream: true }, _) = srv.feed_frame(&hdr_f(sid, true, true, &wire_c)).unwrap() else { panic!("expected RequestHeaders") };
    assert_eq!(stream_id, sid);
    assert_eq!((head.authority(srv.header_scratch()), head.path(srv.header_scratch())), (Some(b"tenant-a.example.com".as_slice()), Some(b"/tenant-a/item".as_slice())));
    assert_eq!(srv.header_scratch().iter().find(|&(k, _)| k == b"x-tail-hdr").map(|(_, v)| v), Some(b"val-c-99".as_slice()));
}
