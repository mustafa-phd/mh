use marbhttp_h3::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MockErr {
    Stream,
}

#[derive(Default)]
struct SecTransport {
    uni: Vec<(u64, Vec<u8>)>,
    bidi: Vec<(u64, Vec<u8>, bool)>,
    closed: Vec<H3ErrorCode>,
    resets: Vec<(u64, H3ErrorCode)>,
    stopped: Vec<(u64, H3ErrorCode)>,
    stall_uni_id: Option<u64>,
    fail_bidi_stream_id: Option<u64>,
}
impl SecTransport {
    fn uni_bytes(&self, id: u64) -> Vec<u8> {
        self.uni.iter().filter(|(sid, _)| *sid == id).flat_map(|(_, b)| b.iter().copied()).collect()
    }
    fn bidi_bytes(&self, id: u64) -> Vec<u8> {
        self.bidi.iter().filter(|(sid, _, _)| *sid == id).flat_map(|(_, b, _)| b.iter().copied()).collect()
    }
}
impl QuicTransport for SecTransport {
    type Error = MockErr;
    fn is_stream_error(&self, err: &MockErr) -> bool {
        *err == MockErr::Stream
    }
    fn send_uni_stream(&mut self, sid: u64, data: &[u8]) -> Result<usize, MockErr> {
        if self.stall_uni_id == Some(sid) {
            return Ok(0);
        }
        if !data.is_empty() {
            self.uni.push((sid, data.to_vec()));
        }
        Ok(data.len())
    }
    fn send_bidi_stream(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, MockErr> {
        if self.fail_bidi_stream_id == Some(sid) {
            return Err(MockErr::Stream);
        }
        if !data.is_empty() || fin {
            self.bidi.push((sid, data.to_vec(), fin));
        }
        Ok(data.len())
    }
    fn close_connection(&mut self, code: H3ErrorCode, _: &[u8]) -> Result<(), MockErr> {
        self.closed.push(code);
        Ok(())
    }
    fn reset_stream(&mut self, sid: u64, code: H3ErrorCode) -> Result<(), MockErr> {
        self.resets.push((sid, code));
        Ok(())
    }
    fn stop_sending(&mut self, sid: u64, code: H3ErrorCode) -> Result<(), MockErr> {
        self.stopped.push((sid, code));
        Ok(())
    }
}

fn mk_settings(s: &[H3Setting]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_h3_settings(s, &mut out).unwrap();
    out
}
fn mk_frame(f: H3Frame<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_h3_frame(&f, &mut out).unwrap();
    out
}
fn mk_uni(ty: UniStreamType, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    ty.encode(&mut out).unwrap();
    out.extend_from_slice(payload);
    out
}
fn push_prefixed_int(out: &mut Vec<u8>, bits: u8, mask: u8, val: usize) {
    let max_pfx = (1usize << bits) - 1;
    if val < max_pfx {
        out.push(mask | (val as u8));
    } else {
        out.push(mask | (max_pfx as u8));
        let mut rem = val - max_pfx;
        while rem >= 128 {
            out.push(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
}
fn push_dyn_name_ref_literal(out: &mut Vec<u8>, post_base: bool, idx: usize, val: &[u8]) {
    push_prefixed_int(out, if post_base { 3 } else { 4 }, if post_base { 0x00 } else { 0x40 }, idx);
    push_prefixed_int(out, 7, 0x00, val.len());
    out.extend_from_slice(val);
}
fn encode_dyn_inserts(cap: usize, entries: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut enc = Vec::new();
    push_prefixed_int(&mut enc, 5, 0x20, cap);
    for (name, val) in entries {
        push_prefixed_int(&mut enc, 5, 0x40, name.len());
        enc.extend_from_slice(name);
        push_prefixed_int(&mut enc, 7, 0x00, val.len());
        enc.extend_from_slice(val);
    }
    enc
}
fn build_dyn_req_block(post_base: bool, path_val: &[u8], header_val: &[u8]) -> Vec<u8> {
    let mut blk = vec![3, if post_base { 0x81 } else { 0x00 }, 0xc0 | 17, 0xc0 | 23];
    push_prefixed_int(&mut blk, 4, 0x50, 0);
    push_prefixed_int(&mut blk, 7, 0x00, 11);
    blk.extend_from_slice(b"sec.example");
    push_dyn_name_ref_literal(&mut blk, post_base, usize::from(post_base), path_val);
    push_dyn_name_ref_literal(&mut blk, post_base, usize::from(!post_base), header_val);
    blk
}
fn build_dyn_resp_block(post_base: bool, header_val: &[u8]) -> Vec<u8> {
    let mut blk = vec![2, if post_base { 0x80 } else { 0x00 }, 0xc0 | 25];
    push_dyn_name_ref_literal(&mut blk, post_base, 0, header_val);
    blk
}
fn build_dyn_trailer_block(post_base: bool, header_val: &[u8]) -> Vec<u8> {
    let mut blk = vec![2, if post_base { 0x80 } else { 0x00 }];
    push_dyn_name_ref_literal(&mut blk, post_base, 0, header_val);
    blk
}

#[test]
fn p0_dyn_name_ref_literal_rejects_smuggled_values_and_path() {
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4);
    let dyn_inserts = encode_dyn_inserts(4096, &[(b"x-safe", b"ok"), (b":path", b"/safe")]);
    let bad_values: &[&[u8]] = &[b"ok\r\nX-Injected: evil", b"ok\nevil", b"ok\revil", b"ok\0evil", b" leading-sp", b"trailing-sp ", b"\tleading-tab", b"trailing-tab\t"];
    let bad_paths: &[&[u8]] = &[b"/ok HTTP/1.1", b"/ok\r\nHost: evil", b"/ok\0smuggle"];

    for post_base in [false, true] {
        let ok_req = mk_frame(H3Frame::Headers { encoded_field_section: &build_dyn_req_block(post_base, b"/clean", b"clean") });
        for &bad_val in bad_values {
            let (mut srv, mut cli, mut tsrv) = (H3Connection::new_established(cfg), H3Connection::new_client_established(cfg), H3Connection::new_established(cfg));
            for c in [&mut srv, &mut cli, &mut tsrv] {
                c.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
            }
            let r_blk = build_dyn_req_block(post_base, b"/clean", bad_val);
            assert!(srv.feed_request_frame(0, &mk_frame(H3Frame::Headers { encoded_field_section: &r_blk }), true).is_err());
            let resp_blk = build_dyn_resp_block(post_base, bad_val);
            assert!(cli.feed_response_frame(0, &mk_frame(H3Frame::Headers { encoded_field_section: &resp_blk }), true).is_err());
            assert!(tsrv.feed_request_frame(0, &ok_req, false).is_ok());
            let trl_blk = build_dyn_trailer_block(post_base, bad_val);
            assert!(tsrv.feed_request_frame(0, &mk_frame(H3Frame::Headers { encoded_field_section: &trl_blk }), true).is_err());
        }
        for &bad_path in bad_paths {
            let mut srv = H3Connection::new_established(cfg);
            srv.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
            let blk = build_dyn_req_block(post_base, bad_path, b"clean");
            assert!(srv.feed_request_frame(0, &mk_frame(H3Frame::Headers { encoded_field_section: &blk }), true).is_err());
        }
        // Positive control for req, trailers, and resp
        let (mut srv, mut cli) = (H3Connection::new_established(cfg), H3Connection::new_client_established(cfg));
        srv.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
        cli.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
        let (r_blk, t_blk, resp_blk) = (build_dyn_req_block(post_base, b"/clean/path", b"clean-val"), build_dyn_trailer_block(post_base, b"clean-trailer"), build_dyn_resp_block(post_base, b"clean-resp-val"));
        assert!(matches!(srv.feed_request_frame(0, &mk_frame(H3Frame::Headers { encoded_field_section: &r_blk }), false).unwrap().0, H3Event::RequestHeaders { .. }));
        assert!(matches!(srv.feed_request_frame(0, &mk_frame(H3Frame::Headers { encoded_field_section: &t_blk }), true).unwrap().0, H3Event::Trailers { .. }));
        assert!(matches!(cli.feed_response_frame(0, &mk_frame(H3Frame::Headers { encoded_field_section: &resp_blk }), true).unwrap().0, H3Event::Response { .. }));
    }
}

#[test]
fn p1a_decoder_stream_out_capped_when_no_local_decoder_stream() {
    let cap = 64usize;
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4).with_max_total_buffered_bytes(cap);
    let mut srv = H3Connection::new_established(cfg);
    srv.feed_qpack_encoder_stream(&encode_dyn_inserts(4096, &[(b"x-safe", b"ok"), (b":path", b"/safe")])).unwrap();
    let frame = mk_frame(H3Frame::Headers { encoded_field_section: &build_dyn_req_block(false, b"/ok", b"v") });
    let hit_cap = (0..200u64).any(|i| match srv.feed_request_frame(i * 4, &frame, true) {
        Ok(_) => false,
        Err(H3Error::FrameTooLarge) => true,
        Err(e) => panic!("unexpected error: {e:?}"),
    });
    assert!(hit_cap);
    let drained = srv.take_decoder_stream_bytes();
    assert!(!drained.is_empty() && drained.len() <= cap && srv.feed_request_frame(1000, &frame, true).is_ok());
}

#[test]
fn p1a_transport_driver_decoder_stall_bounded_and_resumable() {
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4).with_max_total_buffered_bytes(64);
    let mut srv = H3Connection::new_established(cfg);
    srv.feed_qpack_encoder_stream(&encode_dyn_inserts(4096, &[(b"x-safe", b"ok"), (b":path", b"/safe")])).unwrap();
    let (mut drv, mut tr) = (H3TransportDriver::new(srv), SecTransport { stall_uni_id: Some(11), ..SecTransport::default() });
    drv.set_local_qpack_decoder_stream(11);
    let frame = mk_frame(H3Frame::Headers { encoded_field_section: &build_dyn_req_block(false, b"/ok", b"v") });
    let hit_cap = (0..200u64).any(|i| match drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: i * 4, data: &frame, fin: true }, |_, _| {}) {
        Ok(_) => {
            assert!(drv.has_pending_writes());
            false
        }
        Err(H3Error::FrameTooLarge) => true,
        Err(e) => panic!("unexpected error: {e:?}"),
    });
    assert!(hit_cap && tr.uni_bytes(11).is_empty());
    tr.stall_uni_id = None;
    assert!(drv.flush_pending(&mut tr).unwrap() > 0 && !drv.has_pending_writes() && !tr.uni_bytes(11).is_empty());
}

#[test]
fn p1b_stream_stopped_queues_tx_enc_buf_and_flush_pending_preserves_qpack_sync() {
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4);
    let mut cli = H3Connection::new_client_established(cfg);
    cli.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 4 }])).unwrap();
    let (mut drv, mut tr) = (H3TransportDriver::new(cli), SecTransport { fail_bidi_stream_id: Some(0), ..SecTransport::default() });
    drv.set_local_qpack_encoder_stream(6);

    let hdrs: [(&[u8], &[u8]); 5] = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"sync.example"), (b":path", b"/first"), (b"x-commit-test", b"alpha-1")];
    assert_eq!(drv.send_request(&mut tr, 0, &hdrs, None, true), Err(H3Error::StreamStopped));
    assert!(drv.has_pending_writes() && tr.uni_bytes(6).is_empty());
    assert!(drv.flush_pending(&mut tr).unwrap() > 0 && !drv.has_pending_writes());
    assert!(drv.send_request(&mut tr, 4, &hdrs, None, true).unwrap() > 0);

    let enc_stream = tr.uni_bytes(6);
    assert_eq!(enc_stream[0], 0x02);
    let mut peer = QpackDecoder::new(4096, 4);
    assert_eq!(peer.feed_encoder_stream(&enc_stream[1..]).unwrap(), enc_stream.len() - 1);
    assert_eq!(peer.dynamic_table().insert_count(), drv.connection().encoder().dynamic_table().insert_count());

    let bidi4 = tr.bidi_bytes(4);
    let (H3Frame::Headers { encoded_field_section }, _) = parse_h3_frame(&bidi4, 65536).unwrap() else { panic!("expected HEADERS") };
    let mut scratch = QpackScratch::new();
    assert!(peer.decode_field_section(encoded_field_section, &mut scratch, 65536).unwrap() > 0);
    assert!(scratch.iter().any(|(n, v)| n == b"x-commit-test" && v == b"alpha-1"));
}

#[test]
fn p1b_encoder_backpressure_prevents_unflushed_dynamic_references() {
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(64);
    let mut cli = H3Connection::new_client_established(cfg);
    cli.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 64 }])).unwrap();
    let (mut drv, mut tr) = (H3TransportDriver::new(cli), SecTransport { stall_uni_id: Some(6), ..SecTransport::default() });
    drv.set_local_qpack_encoder_stream(6);

    for i in 0..40u64 {
        let val = format!("saturate-val-{i:04}-{}", "a".repeat(300));
        let hdrs = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"bp.example"), (b":path", b"/fill"), (b"x-fill-header", val.as_bytes())];
        assert!(drv.send_request(&mut tr, i * 4, &hdrs, None, true).unwrap() > 0);
    }
    assert!(tr.uni_bytes(6).is_empty());

    let prev_val = format!("saturate-val-0039-{}", "a".repeat(300));
    let hdrs_next = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"bp.example"), (b":path", b"/fill"), (b"x-fill-header", prev_val.as_bytes())];
    assert!(drv.send_request(&mut tr, 40 * 4, &hdrs_next, None, true).unwrap() > 0);

    let bidi_final = tr.bidi_bytes(40 * 4);
    let (H3Frame::Headers { encoded_field_section }, _) = parse_h3_frame(&bidi_final, 65536).unwrap() else { panic!("expected HEADERS") };
    let (mut fresh_peer, mut scratch) = (QpackDecoder::new(4096, 64), QpackScratch::new());
    assert_eq!(fresh_peer.decode_field_section(encoded_field_section, &mut scratch, 65536).unwrap(), 0);
    assert!(scratch.iter().any(|(n, v)| n == b"x-fill-header" && v == prev_val.as_bytes()));
}

#[test]
fn p1c_uni_and_control_entrypoints_enforce_app_data_level() {
    let mut cfg = H3Config::new().with_qpack_max_table_capacity(4096);
    cfg.enable_h3_datagram = true;
    let (settings_bytes, goaway_bytes, mut tmp) = (mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }]), mk_frame(H3Frame::GoAway { id: 0 }), Vec::new());
    let assert_conn_rejects = |c: &mut H3Connection, uni_id: u64, ctrl: &[u8], tmp: &mut Vec<u8>| {
        assert_eq!(c.open_uni_stream(uni_id, &[0x00]), Err(H3Error::InvalidEncryptionState));
        assert_eq!(c.feed_control_frame(ctrl), Err(H3Error::InvalidEncryptionState));
        assert_eq!(c.feed_qpack_encoder_stream(&[0x20]), Err(H3Error::InvalidEncryptionState));
        assert_eq!(c.feed_qpack_decoder_stream(&[0x01]), Err(H3Error::InvalidEncryptionState));
        assert_eq!(c.encode_local_control_stream(tmp), Err(H3Error::InvalidEncryptionState));
        assert_eq!(c.encode_goaway(0, tmp), Err(H3Error::InvalidEncryptionState));
        assert_eq!(c.encode_priority_update(false, 0, b"u=3", tmp), Err(H3Error::InvalidEncryptionState));
        assert_eq!(c.feed_datagram(&[0x00, 0xaa]), Err(H3Error::InvalidEncryptionState));
    };

    let mut srv = H3Connection::new(cfg);
    for step in 0..2 {
        assert_conn_rejects(&mut srv, 2, &settings_bytes, &mut tmp);
        if step == 0 {
            srv.lifecycle_mut().on_handshake_alpn(ALPN_H3).unwrap();
        }
    }
    let mut cli = H3Connection::new_client(cfg);
    assert_conn_rejects(&mut cli, 3, &goaway_bytes, &mut tmp);
    cli.lifecycle_mut().on_handshake_alpn(ALPN_H3).unwrap();
    assert_eq!(cli.feed_control_frame(&settings_bytes), Err(H3Error::InvalidEncryptionState));

    let (mut drv, mut tr, uni_ctrl) = (H3TransportDriver::new(H3Connection::new(cfg)), SecTransport::default(), mk_uni(UniStreamType::Control, &settings_bytes));
    drv.set_local_control_stream(3);
    for step in 0..2 {
        assert_eq!(drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &uni_ctrl, fin: false }, |_, _| {}), Err(H3Error::InvalidEncryptionState));
        assert_eq!(drv.open_local_control_stream(&mut tr, 3), Err(H3Error::InvalidEncryptionState));
        assert_eq!(drv.send_goaway(&mut tr, 0), Err(H3Error::InvalidEncryptionState));
        assert_eq!(drv.send_priority_update(&mut tr, false, 0, b"u=3"), Err(H3Error::InvalidEncryptionState));
        assert!(tr.uni.is_empty());
        if step == 0 {
            drv.connection_mut().lifecycle_mut().on_handshake_alpn(ALPN_H3).unwrap();
        }
    }

    let mut zrtt = H3Connection::new(cfg);
    zrtt.lifecycle_mut().on_zero_rtt_packet(&QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: &[], scid: &[], payload_len: 0, pn_len: 1 }).unwrap();
    assert!(zrtt.open_uni_stream(2, &[0x00]).is_ok() && zrtt.feed_control_frame(&settings_bytes).is_ok() && zrtt.encode_local_control_stream(&mut tmp).is_ok());

    drv.connection_mut().lifecycle_mut().confirm_handshake().unwrap();
    assert!(
        drv.open_local_control_stream(&mut tr, 3).unwrap() > 0
            && drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &uni_ctrl, fin: false }, |_, _| {}).is_ok()
            && drv.send_goaway(&mut tr, 0).unwrap() > 0
    );
}

#[test]
fn p2_qpack_sensitive_headers_including_x_api_key_never_indexed() {
    const SENSITIVE: &[(&[u8], &[u8])] = &[
        (b"authorization", b"Bearer secret-token-123"),
        (b"proxy-authorization", b"Basic c2VjcmV0OnBhc3M="),
        (b"cookie", b"sid=super-secret-cookie"),
        (b"set-cookie", b"sid=new-secret; HttpOnly; Secure"),
        (b"x-api-key", b"sk-live-0123456789abcdef"),
        (b"X-API-Key", b"sk-live-mixed-case-key"),
    ];
    for cap in [0usize, 4096] {
        let (mut enc, mut dec, mut sc, mut fs, mut enc_stream) = (QpackEncoder::new(cap, true), QpackDecoder::new(cap, 16), QpackScratch::new(), Vec::new(), Vec::new());
        enc.encode_field_section(SENSITIVE, &mut fs, (cap > 0).then_some(&mut enc_stream));
        assert_eq!(enc.dynamic_table().len(), 0);
        if cap > 0 && !enc_stream.is_empty() {
            dec.feed_encoder_stream(&enc_stream).unwrap();
        }
        assert_eq!((dec.dynamic_table().len(), dec.decode_field_section(&fs, &mut sc, 65_536).unwrap(), sc.len()), (0, 0, SENSITIVE.len()));
        for (i, &(n, v)) in SENSITIVE.iter().enumerate() {
            assert_eq!((sc.get(i), sc.is_never_indexed(i)), (Some((n, v)), true));
        }
    }
    for mode in [IndexingMode::Indexed, IndexingMode::WithoutIndexing, IndexingMode::NeverIndexed] {
        let (mut enc, mut dec, mut sc, mut fs, mut enc_stream) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 16), QpackScratch::new(), Vec::new(), Vec::new());
        let hdrs = [(b"x-api-key".as_slice(), b"sk-mode-test".as_slice(), mode), (b"X-API-Key".as_slice(), b"sk-mode-upper".as_slice(), mode), (b"x-safe".as_slice(), b"indexable-val".as_slice(), IndexingMode::Indexed)];
        enc.encode_field_section_with_modes(&hdrs, &mut fs, Some(&mut enc_stream));
        assert_eq!(enc.dynamic_table().len(), 1);
        dec.feed_encoder_stream(&enc_stream).unwrap();
        dec.decode_field_section(&fs, &mut sc, 65_536).unwrap();
        assert_eq!((sc.is_never_indexed(0), sc.is_never_indexed(1), sc.is_never_indexed(2)), (true, true, false));
    }
}
