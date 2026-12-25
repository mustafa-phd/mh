marbhttp_header_secure::compact_items! {
use crate::{bidi, common, frame, settings, uni, uni_bytes};
use common::MockTransport as SecTransport; use marbhttp_h3::*; use settings::mk_settings; use uni::mk_uni;
trait SecTrExt { fn uni_bytes(&self, id: u64) -> Vec<u8>; fn bidi_bytes(&self, id: u64) -> Vec<u8>; }
impl SecTrExt for SecTransport { fn uni_bytes(&self, id: u64) -> Vec<u8> { uni_bytes::uni_bytes(&self.uni, id) } fn bidi_bytes(&self, id: u64) -> Vec<u8> { bidi::bidi_stream(&self.bidi, id).0 } }
fn mk_frame(f: H3Frame<'_>) -> Vec<u8> { frame::mk_frame(&f) }
fn push_prefixed_int(out: &mut Vec<u8>, bits: u8, mask: u8, val: usize) { encode_prefixed_int(val as u64, bits, mask, out); }
fn push_dyn_name_ref_literal(out: &mut Vec<u8>, post_base: bool, idx: usize, val: &[u8]) { push_prefixed_int(out, if post_base { 3 } else { 4 }, if post_base { 0x00 } else { 0x40 }, idx); push_prefixed_int(out, 7, 0x00, val.len()); out.extend_from_slice(val); }
fn encode_dyn_inserts(cap: usize, entries: &[(&[u8], &[u8])]) -> Vec<u8> { let mut e = Vec::new(); push_prefixed_int(&mut e, 5, 0x20, cap); for (n, v) in entries { push_prefixed_int(&mut e, 5, 0x40, n.len()); e.extend_from_slice(n); push_prefixed_int(&mut e, 7, 0x00, v.len()); e.extend_from_slice(v); } e }
fn build_dyn_req_block(post_base: bool, path_val: &[u8], header_val: &[u8]) -> Vec<u8> { let mut b = vec![3, if post_base { 0x81 } else { 0x00 }, 0xc0 | 17, 0xc0 | 23]; push_prefixed_int(&mut b, 4, 0x50, 0); push_prefixed_int(&mut b, 7, 0x00, 11); b.extend_from_slice(b"sec.example"); push_dyn_name_ref_literal(&mut b, post_base, usize::from(post_base), path_val); push_dyn_name_ref_literal(&mut b, post_base, usize::from(!post_base), header_val); b }
fn build_dyn_resp_block(post_base: bool, header_val: &[u8]) -> Vec<u8> { let mut b = vec![2, if post_base { 0x80 } else { 0x00 }, 0xc0 | 25]; push_dyn_name_ref_literal(&mut b, post_base, 0, header_val); b }
fn build_dyn_trailer_block(post_base: bool, header_val: &[u8]) -> Vec<u8> { let mut b = vec![2, if post_base { 0x80 } else { 0x00 }]; push_dyn_name_ref_literal(&mut b, post_base, 0, header_val); b }

#[test] fn p0_dyn_name_ref_literal_rejects_smuggled_values_and_path() {
    let (cfg, dyn_inserts) = (H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4), encode_dyn_inserts(4096, &[(b"x-safe", b"ok"), (b":path", b"/safe")]));
    let bad_values: &[&[u8]] = &[b"ok\r\nX-Injected: evil", b"ok\nevil", b"ok\revil", b"ok\0evil", b" leading-sp", b"trailing-sp ", b"\tleading-tab", b"trailing-tab\t"];
    let bad_paths: &[&[u8]] = &[b"/ok HTTP/1.1", b"/ok\r\nHost: evil", b"/ok\0smuggle"];
    for post_base in [false, true] {
        let ok_req = mk_frame(H3Frame::Headers { encoded_field_section: &build_dyn_req_block(post_base, b"/clean", b"clean") });
        for &bad_val in bad_values {
            let (mut srv, mut cli, mut tsrv) = (H3Connection::new_established(cfg), H3Connection::new_client_established(cfg), H3Connection::new_established(cfg));
            for c in [&mut srv, &mut cli, &mut tsrv] { c.feed_qpack_encoder_stream(&dyn_inserts).unwrap(); }
            assert!(srv.feed_request_frame(0, &mk_frame(H3Frame::Headers { encoded_field_section: &build_dyn_req_block(post_base, b"/clean", bad_val) }), true).is_err());
            assert!(cli.feed_response_frame(0, &mk_frame(H3Frame::Headers { encoded_field_section: &build_dyn_resp_block(post_base, bad_val) }), true).is_err());
            assert!(tsrv.feed_request_frame(0, &ok_req, false).is_ok());
            assert!(tsrv.feed_request_frame(0, &mk_frame(H3Frame::Headers { encoded_field_section: &build_dyn_trailer_block(post_base, bad_val) }), true).is_err());
        }
        for &bad_path in bad_paths {
            let mut srv = H3Connection::new_established(cfg); srv.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
            assert!(srv.feed_request_frame(0, &mk_frame(H3Frame::Headers { encoded_field_section: &build_dyn_req_block(post_base, bad_path, b"clean") }), true).is_err());
        }
        let (mut srv, mut cli) = (H3Connection::new_established(cfg), H3Connection::new_client_established(cfg));
        srv.feed_qpack_encoder_stream(&dyn_inserts).unwrap(); cli.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
        let (r_blk, t_blk, resp_blk) = (build_dyn_req_block(post_base, b"/clean/path", b"clean-val"), build_dyn_trailer_block(post_base, b"clean-trailer"), build_dyn_resp_block(post_base, b"clean-resp-val"));
        assert!(matches!(srv.feed_request_frame(0, &mk_frame(H3Frame::Headers { encoded_field_section: &r_blk }), false).unwrap().0, H3Event::RequestHeaders { .. }));
        assert!(matches!(srv.feed_request_frame(0, &mk_frame(H3Frame::Headers { encoded_field_section: &t_blk }), true).unwrap().0, H3Event::Trailers { .. }));
        assert!(matches!(cli.feed_response_frame(0, &mk_frame(H3Frame::Headers { encoded_field_section: &resp_blk }), true).unwrap().0, H3Event::Response { .. }));
    }
}

#[test] fn p1a_decoder_stream_out_capped_when_no_local_decoder_stream() {
    let cap = 64usize;
    let mut srv = H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4).with_max_total_buffered_bytes(cap));
    srv.feed_qpack_encoder_stream(&encode_dyn_inserts(4096, &[(b"x-safe", b"ok"), (b":path", b"/safe")])).unwrap();
    let frame = mk_frame(H3Frame::Headers { encoded_field_section: &build_dyn_req_block(false, b"/ok", b"v") });
    assert!((0..200u64).any(|i| match srv.feed_request_frame(i * 4, &frame, true) { Ok(_) => false, Err(H3Error::FrameTooLarge) => true, Err(e) => panic!("unexpected error: {e:?}") }));
    let drained = srv.take_decoder_stream_bytes();
    assert!(!drained.is_empty() && drained.len() <= cap && srv.feed_request_frame(1000, &frame, true).is_ok());
}

#[test] fn p1a_transport_driver_decoder_stall_bounded_and_resumable() {
    let mut srv = H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4).with_max_total_buffered_bytes(64));
    srv.feed_qpack_encoder_stream(&encode_dyn_inserts(4096, &[(b"x-safe", b"ok"), (b":path", b"/safe")])).unwrap();
    let (mut drv, mut tr) = (H3TransportDriver::new(srv), SecTransport { stall_uni_id: Some(11), ..SecTransport::default() });
    drv.set_local_qpack_decoder_stream(11);
    let frame = mk_frame(H3Frame::Headers { encoded_field_section: &build_dyn_req_block(false, b"/ok", b"v") });
    let hit_cap = (0..200u64).any(|i| match drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: i * 4, data: &frame, fin: true }, |_, _| {}) { Ok(_) => { assert!(drv.has_pending_writes()); false } Err(H3Error::FrameTooLarge) => true, Err(e) => panic!("unexpected error: {e:?}") });
    assert!(hit_cap && tr.uni_bytes(11).is_empty());
    tr.stall_uni_id = None;
    assert!(drv.flush_pending(&mut tr).unwrap() > 0 && !drv.has_pending_writes() && !tr.uni_bytes(11).is_empty());
}

#[test] fn p1b_stream_stopped_queues_tx_enc_buf_and_flush_pending_preserves_qpack_sync() {
    let mut cli = H3Connection::new_client_established(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4));
    cli.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 4 }])).unwrap();
    let (mut drv, mut tr) = (H3TransportDriver::new(cli), SecTransport { fail_bidi_stream_id: Some(0), ..SecTransport::default() });
    drv.set_local_qpack_encoder_stream(6);
    let hdrs: [(&[u8], &[u8]); 5] = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"sync.example"), (b":path", b"/first"), (b"x-commit-test", b"alpha-1")];
    assert_eq!(drv.send_request(&mut tr, 0, &hdrs, None, true), Err(H3Error::StreamStopped));
    assert!(drv.has_pending_writes() && tr.uni_bytes(6).is_empty());
    assert!(drv.flush_pending(&mut tr).unwrap() > 0 && !drv.has_pending_writes() && drv.send_request(&mut tr, 4, &hdrs, None, true).unwrap() > 0);
    let enc_stream = tr.uni_bytes(6); assert_eq!(enc_stream[0], 0x02);
    let mut peer = QpackDecoder::new(4096, 4);
    assert_eq!((peer.feed_encoder_stream(&enc_stream[1..]).unwrap(), peer.dynamic_table().insert_count()), (enc_stream.len() - 1, drv.connection().encoder().dynamic_table().insert_count()));
    let bidi4 = tr.bidi_bytes(4); let (H3Frame::Headers { encoded_field_section }, _) = parse_h3_frame(&bidi4, 65536).unwrap() else { panic!("expected HEADERS") };
    let mut scratch = QpackScratch::new();
    assert!(peer.decode_field_section(encoded_field_section, &mut scratch, 65536).unwrap() > 0 && scratch.iter().any(|(n, v)| n == b"x-commit-test" && v == b"alpha-1"));
}

#[test] fn p1b_encoder_backpressure_prevents_unflushed_dynamic_references() {
    let mut cli = H3Connection::new_client_established(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(64));
    cli.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 64 }])).unwrap();
    let (mut drv, mut tr) = (H3TransportDriver::new(cli), SecTransport { stall_uni_id: Some(6), ..SecTransport::default() });
    drv.set_local_qpack_encoder_stream(6);
    for i in 0..40u64 {
        let val = format!("saturate-val-{i:04}-{}", "a".repeat(300));
        assert!(drv.send_request(&mut tr, i * 4, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"bp.example"), (b":path", b"/fill"), (b"x-fill-header", val.as_bytes())], None, true).unwrap() > 0);
    }
    assert!(tr.uni_bytes(6).is_empty());
    let prev_val = format!("saturate-val-0039-{}", "a".repeat(300));
    assert!(drv.send_request(&mut tr, 40 * 4, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"bp.example"), (b":path", b"/fill"), (b"x-fill-header", prev_val.as_bytes())], None, true).unwrap() > 0);
    let bidi_final = tr.bidi_bytes(40 * 4); let (H3Frame::Headers { encoded_field_section }, _) = parse_h3_frame(&bidi_final, 65536).unwrap() else { panic!("expected HEADERS") };
    let (mut fresh_peer, mut scratch) = (QpackDecoder::new(4096, 64), QpackScratch::new());
    assert_eq!(fresh_peer.decode_field_section(encoded_field_section, &mut scratch, 65536).unwrap(), 0);
    assert!(scratch.iter().any(|(n, v)| n == b"x-fill-header" && v == prev_val.as_bytes()));
}

#[test] fn p1c_uni_and_control_entrypoints_enforce_app_data_level() {
    let mut cfg = H3Config::new().with_qpack_max_table_capacity(4096); cfg.enable_h3_datagram = true;
    let (settings_bytes, goaway_bytes, mut tmp) = (mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }]), mk_frame(H3Frame::GoAway { id: 0 }), Vec::new());
    let assert_conn_rejects = |c: &mut H3Connection, uni_id: u64, ctrl: &[u8], tmp: &mut Vec<u8>| {
        assert_eq!((c.open_uni_stream(uni_id, &[0x00]), c.feed_control_frame(ctrl), c.feed_qpack_encoder_stream(&[0x20]), c.feed_qpack_decoder_stream(&[0x01])), (Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState)));
        assert_eq!((c.encode_local_control_stream(tmp), c.encode_goaway(0, tmp), c.encode_priority_update(false, 0, b"u=3", tmp), c.feed_datagram(&[0x00, 0xaa])), (Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState)));
    };
    let mut srv = H3Connection::new(cfg);
    for step in 0..2 { assert_conn_rejects(&mut srv, 2, &settings_bytes, &mut tmp); if step == 0 { srv.lifecycle_mut().on_handshake_alpn(ALPN_H3).unwrap(); } }
    let mut cli = H3Connection::new_client(cfg);
    assert_conn_rejects(&mut cli, 3, &goaway_bytes, &mut tmp); cli.lifecycle_mut().on_handshake_alpn(ALPN_H3).unwrap();
    assert_eq!(cli.feed_control_frame(&settings_bytes), Err(H3Error::InvalidEncryptionState));
    let (mut drv, mut tr, uni_ctrl) = (H3TransportDriver::new(H3Connection::new(cfg)), SecTransport::default(), mk_uni(UniStreamType::Control, &settings_bytes));
    drv.set_local_control_stream(3);
    for step in 0..2 {
        assert_eq!((drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &uni_ctrl, fin: false }, |_, _| {}), drv.open_local_control_stream(&mut tr, 3), drv.send_goaway(&mut tr, 0), drv.send_priority_update(&mut tr, false, 0, b"u=3")), (Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState)));
        assert!(tr.uni.is_empty()); if step == 0 { drv.connection_mut().lifecycle_mut().on_handshake_alpn(ALPN_H3).unwrap(); }
    }
    let mut zrtt = H3Connection::new(cfg);
    zrtt.lifecycle_mut().on_zero_rtt_packet(&QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: &[], scid: &[], payload_len: 0, pn_len: 1 }).unwrap();
    assert!(zrtt.open_uni_stream(2, &[0x00]).is_ok() && zrtt.feed_control_frame(&settings_bytes).is_ok() && zrtt.encode_local_control_stream(&mut tmp).is_ok());
    drv.connection_mut().lifecycle_mut().confirm_handshake().unwrap();
    assert!(drv.open_local_control_stream(&mut tr, 3).unwrap() > 0 && drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &uni_ctrl, fin: false }, |_, _| {}).is_ok() && drv.send_goaway(&mut tr, 0).unwrap() > 0);
}

#[test] fn p2_qpack_sensitive_headers_including_x_api_key_never_indexed() {
    const SENSITIVE: &[(&[u8], &[u8])] = &[(b"authorization", b"Bearer secret-token-123"), (b"proxy-authorization", b"Basic c2VjcmV0OnBhc3M="), (b"cookie", b"sid=super-secret-cookie"), (b"set-cookie", b"sid=new-secret; HttpOnly; Secure"), (b"x-api-key", b"sk-live-0123456789abcdef"), (b"X-API-Key", b"sk-live-mixed-case-key")];
    for cap in [0usize, 4096] {
        let (mut enc, mut dec, mut sc, mut fs, mut enc_stream) = (QpackEncoder::new(cap, true), QpackDecoder::new(cap, 16), QpackScratch::new(), Vec::new(), Vec::new());
        enc.encode_field_section(SENSITIVE, &mut fs, (cap > 0).then_some(&mut enc_stream)); assert_eq!(enc.dynamic_table().len(), 0);
        if cap > 0 && !enc_stream.is_empty() { dec.feed_encoder_stream(&enc_stream).unwrap(); }
        assert_eq!((dec.dynamic_table().len(), dec.decode_field_section(&fs, &mut sc, 65_536).unwrap(), sc.len()), (0, 0, SENSITIVE.len()));
        for (i, &(n, v)) in SENSITIVE.iter().enumerate() { assert_eq!((sc.get(i), sc.is_never_indexed(i)), (Some((n, v)), true)); }
    }
    for mode in [IndexingMode::Indexed, IndexingMode::WithoutIndexing, IndexingMode::NeverIndexed] {
        let (mut enc, mut dec, mut sc, mut fs, mut enc_stream) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 16), QpackScratch::new(), Vec::new(), Vec::new());
        enc.encode_field_section_with_modes(&[(b"x-api-key", b"sk-mode-test", mode), (b"X-API-Key", b"sk-mode-upper", mode), (b"x-safe", b"indexable-val", IndexingMode::Indexed)], &mut fs, Some(&mut enc_stream));
        assert_eq!(enc.dynamic_table().len(), 1); dec.feed_encoder_stream(&enc_stream).unwrap(); dec.decode_field_section(&fs, &mut sc, 65_536).unwrap();
        assert_eq!((sc.is_never_indexed(0), sc.is_never_indexed(1), sc.is_never_indexed(2)), (true, true, false));
    }
}

#[test] fn wave26d3_p0_qpack_decoder_cache_confusion_and_65535_oob() {
    let (mut enc, mut dec, mut sc) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 16), QpackScratch::new());
    let mut enc_stream = Vec::new();
    let d1_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.example"), (b":path", b"/one"), (b"x-tenant", b"tenant-alpha")];
    let mut d1_wire = Vec::new();
    enc.encode_field_section(d1_hdrs, &mut d1_wire, Some(&mut enc_stream));
    let long_val = vec![b'b'; 160];
    let d2_hdrs: Vec<(&[u8], &[u8])> = vec![(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"b.example"), (b":path", b"/two"), (b"x-tenant", b"tenant-beta"), (b"authorization", long_val.as_slice())];
    let mut d2_wire = Vec::new();
    enc.encode_field_section(&d2_hdrs, &mut d2_wire, Some(&mut enc_stream));
    assert!(d2_wire.len() > 128, "d2 must exceed DYN_CACHE_WIRE_MAX (128)");
    dec.feed_encoder_stream(&enc_stream).unwrap();

    // 1. D1 -> D2 (>128B) -> D1 must return D1's headers, never D2's!
    dec.decode_field_section(&d1_wire, &mut sc, 65_536).unwrap();
    assert_eq!(sc.iter().collect::<Vec<_>>(), d1_hdrs);
    dec.decode_field_section(&d2_wire, &mut sc, 65_536).unwrap();
    assert_eq!(sc.iter().collect::<Vec<_>>(), d2_hdrs);
    dec.decode_field_section(&d1_wire, &mut sc, 65_536).unwrap();
    assert_eq!(sc.iter().collect::<Vec<_>>(), d1_hdrs);

    // 2. D1 -> short static -> D1 must return D1's headers!
    let short_static = [0x00u8, 0x00, 0xd1, 0xd7, 0xc1];
    dec.decode_field_section(&short_static, &mut sc, 65_536).unwrap();
    assert_eq!(sc.len(), 3);
    dec.decode_field_section(&d1_wire, &mut sc, 65_536).unwrap();
    assert_eq!(sc.iter().collect::<Vec<_>>(), d1_hdrs);

    // 3. Oversize static-literal (>256B, setting INVALID_WIRE_LEN = 65535) followed by a 65535-byte body must not panic!
    let mut big_val = vec![b'x'; 300];
    let mut enc0 = QpackEncoder::new(0, false);
    let mut over_wire = Vec::new();
    enc0.encode_field_section(&[(b"x-big", big_val.as_slice())], &mut over_wire, None);
    assert!(over_wire.len() > 260);
    dec.decode_field_section(&over_wire, &mut sc, 65_536).unwrap();
    let mut bomb = vec![0x00u8, 0x00];
    bomb.resize(2 + usize::from(u16::MAX), 0xd1);
    let res = dec.decode_field_section(&bomb, &mut sc, 65_536);
    assert_eq!(res, Err(H3Error::FieldSectionTooLarge));
    big_val.clear();
}

#[test] fn wave26d3_qpack_encoder_mutated_buffer_partial_miss_and_dyn_max_val() {
    // 1. Mutated-in-place header slice never gets a false cache hit (static-only and warm dynamic).
    for cap in [0usize, 4096] {
        let (mut enc, mut dec, mut sc) = (QpackEncoder::new(cap, true), QpackDecoder::new(cap, 16), QpackScratch::new());
        let mut val_buf = *b"req-0192837465abcdef";
        let (mut fs1, mut fs2, mut enc_s) = (Vec::new(), Vec::new(), Vec::new());
        let h1: [(&[u8], &[u8]); 4] = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b"x-id", &val_buf)];
        enc.encode_field_section(&h1, &mut fs1, (cap > 0).then_some(&mut enc_s));
        if cap > 0 { dec.feed_encoder_stream(&enc_s).unwrap(); enc_s.clear(); }
        // Warm cache once more, then mutate val_buf in place!
        fs1.clear();
        enc.encode_field_section(&h1, &mut fs1, (cap > 0).then_some(&mut enc_s));
        val_buf[19] = b'Z';
        let h2: [(&[u8], &[u8]); 4] = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b"x-id", &val_buf)];
        enc.encode_field_section(&h2, &mut fs2, (cap > 0).then_some(&mut enc_s));
        if cap > 0 && !enc_s.is_empty() { dec.feed_encoder_stream(&enc_s).unwrap(); }
        dec.decode_field_section(&fs2, &mut sc, 65_536).unwrap();
        assert_eq!(sc.get(3), Some((b"x-id".as_slice(), val_buf.as_slice())));
    }

    // 2. Resumable partial-miss warm dynamic encode (warm prefix + new trailing header).
    let (mut enc, mut dec, mut sc, mut enc_s, mut fs) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 16), QpackScratch::new(), Vec::new(), Vec::new());
    let base_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"warm.example"), (b":path", b"/api"), (b"x-warm", b"yes")];
    enc.encode_field_section(base_hdrs, &mut fs, Some(&mut enc_s));
    dec.feed_encoder_stream(&enc_s).unwrap(); enc_s.clear(); fs.clear();
    let mixed: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"warm.example"), (b":path", b"/api"), (b"x-warm", b"yes"), (b"x-fresh", b"brand-new")];
    enc.encode_field_section(mixed, &mut fs, Some(&mut enc_s));
    dec.feed_encoder_stream(&enc_s).unwrap();
    dec.decode_field_section(&fs, &mut sc, 65_536).unwrap();
    assert_eq!(sc.iter().collect::<Vec<_>>(), mixed);

    // 3. Dynamic :method / :scheme must respect SecureConfig::max_value via unified FastReqAcc.
    let (mut dec2, mut enc2, mut enc_s2, mut fs2, mut sc2) = (QpackDecoder::new(4096, 16), QpackEncoder::new(4096, true), Vec::new(), Vec::new(), QpackScratch::new());
    let req: &[(&[u8], &[u8])] = &[(b":method", b"OPTIONS"), (b":scheme", b"https"), (b":authority", b"a.b"), (b":path", b"/")];
    enc2.encode_field_section(req, &mut fs2, Some(&mut enc_s2));
    dec2.feed_encoder_stream(&enc_s2).unwrap();
    dec2.decode_field_section(&fs2, &mut sc2, 65_536).unwrap();
    let mut cfg = marbhttp_header_secure::SecureConfig::new();
    cfg.max_value = 6; // "OPTIONS" is 7 bytes -> must be rejected!
    assert!(validate_h3_request(&sc2, &cfg).is_err());
}
}
