use marbhttp_h3::*;
use marbhttp_header_secure::SecureConfig;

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
    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, MockErr> {
        if self.stall_uni_id == Some(stream_id) {
            return Ok(0);
        }
        if !data.is_empty() {
            self.uni.push((stream_id, data.to_vec()));
        }
        Ok(data.len())
    }
    fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, MockErr> {
        if self.fail_bidi_stream_id == Some(stream_id) {
            return Err(MockErr::Stream);
        }
        if !data.is_empty() || fin {
            self.bidi.push((stream_id, data.to_vec(), fin));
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

fn mk_settings(settings: &[H3Setting]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_h3_settings(settings, &mut out).unwrap();
    out
}

fn mk_frame(frame: H3Frame<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_h3_frame(&frame, &mut out).unwrap();
    out
}

fn mk_uni(ty: UniStreamType, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    ty.encode(&mut out).unwrap();
    out.extend_from_slice(payload);
    out
}

fn push_prefixed_int(out: &mut Vec<u8>, prefix_bits: u8, first_mask: u8, val: usize) {
    let max_pfx = (1usize << prefix_bits) - 1;
    if val < max_pfx {
        out.push(first_mask | (val as u8));
    } else {
        out.push(first_mask | (max_pfx as u8));
        let mut rem = val - max_pfx;
        while rem >= 128 {
            out.push(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
}

fn push_dyn_name_ref_literal(out: &mut Vec<u8>, post_base: bool, idx: usize, val: &[u8]) {
    if post_base {
        // RFC 9204 §4.5.5: Literal Field Line With Post-Base Name Reference (0000 N idx(3))
        push_prefixed_int(out, 3, 0x00, idx);
    } else {
        // RFC 9204 §4.5.4: Literal Field Line With Name Reference, dynamic (01 N T=0 idx(4))
        push_prefixed_int(out, 4, 0x40, idx);
    }
    // Value string literal (H=0, 7-bit prefix)
    push_prefixed_int(out, 7, 0x00, val.len());
    out.extend_from_slice(val);
}

fn encode_dyn_inserts(cap: usize, entries: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut enc = Vec::new();
    // Set Dynamic Table Capacity (001 cap(5))
    push_prefixed_int(&mut enc, 5, 0x20, cap);
    for (name, val) in entries {
        // Insert With Literal Name (01 H=0 name_len(5))
        push_prefixed_int(&mut enc, 5, 0x40, name.len());
        enc.extend_from_slice(name);
        push_prefixed_int(&mut enc, 7, 0x00, val.len());
        enc.extend_from_slice(val);
    }
    enc
}

/// Builds a QPACK field section with RIC=2 (encoded=3 for max_cap=4096):
/// - `post_base == false`: Base=2 (`delta_base = 0`), rel_idx 0 = `:path`, rel_idx 1 = `x-safe`.
/// - `post_base == true`:  Base=0 (`S=1, delta_base = 1`), pb_idx 0 = `x-safe`, pb_idx 1 = `:path`.
fn build_dyn_req_block(post_base: bool, path_val: &[u8], header_val: &[u8]) -> Vec<u8> {
    let mut blk = Vec::new();
    // RIC = 2 -> encoded_ric = (2 % (2 * (4096/32))) + 1 = 3
    blk.push(3);
    if post_base {
        // S=1 (0x80), delta_base=1 -> Base = RIC - delta_base - 1 = 2 - 1 - 1 = 0
        blk.push(0x81);
    } else {
        // S=0, delta_base=0 -> Base = RIC = 2
        blk.push(0x00);
    }
    // Static indexed: :method GET (17), :scheme https (23), :authority literal via static name ref (0)
    blk.push(0xc0 | 17);
    blk.push(0xc0 | 23);
    push_prefixed_int(&mut blk, 4, 0x50, 0);
    push_prefixed_int(&mut blk, 7, 0x00, 11);
    blk.extend_from_slice(b"sec.example");
    // Dynamic name-ref :path (abs=1 -> rel=0 or pb=1)
    push_dyn_name_ref_literal(&mut blk, post_base, if post_base { 1 } else { 0 }, path_val);
    // Dynamic name-ref x-safe (abs=0 -> rel=1 or pb=0)
    push_dyn_name_ref_literal(&mut blk, post_base, if post_base { 0 } else { 1 }, header_val);
    blk
}

fn build_dyn_resp_block(post_base: bool, header_val: &[u8]) -> Vec<u8> {
    let mut blk = Vec::new();
    // Only abs=0 (`x-safe`) is referenced, so RFC 9204 §4.5.1 requires RIC = 1 (encoded = 2).
    // post_base=false: S=0, delta_base=0 -> Base=1, rel_idx=0 -> abs=0.
    // post_base=true:  S=1, delta_base=0 -> Base=0, pb_idx=0  -> abs=0.
    blk.push(2);
    blk.push(if post_base { 0x80 } else { 0x00 });
    // Static indexed: :status 200 (25)
    blk.push(0xc0 | 25);
    push_dyn_name_ref_literal(&mut blk, post_base, 0, header_val);
    blk
}

fn build_dyn_trailer_block(post_base: bool, header_val: &[u8]) -> Vec<u8> {
    let mut blk = Vec::new();
    // Only abs=0 (`x-safe`) is referenced, so RIC = 1 (encoded = 2).
    blk.push(2);
    blk.push(if post_base { 0x80 } else { 0x00 });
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
        // 1. Request headers: malicious header values
        for &bad_val in bad_values {
            let mut srv = H3Connection::new_established(cfg);
            srv.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
            let blk = build_dyn_req_block(post_base, b"/clean", bad_val);
            let frame = mk_frame(H3Frame::Headers { encoded_field_section: &blk });
            assert!(srv.feed_request_frame(0, &frame, true).is_err(), "expected malicious dyn name-ref request value {bad_val:?} (post_base={post_base}) to be rejected");
        }

        // 2. Request headers: malicious :path values
        for &bad_path in bad_paths {
            let mut srv = H3Connection::new_established(cfg);
            srv.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
            let blk = build_dyn_req_block(post_base, bad_path, b"clean");
            let frame = mk_frame(H3Frame::Headers { encoded_field_section: &blk });
            assert!(srv.feed_request_frame(0, &frame, true).is_err(), "expected malicious dyn name-ref :path {bad_path:?} (post_base={post_base}) to be rejected");
        }

        // 3. Response headers: malicious header values
        for &bad_val in bad_values {
            let mut cli = H3Connection::new_client_established(cfg);
            cli.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
            let blk = build_dyn_resp_block(post_base, bad_val);
            let frame = mk_frame(H3Frame::Headers { encoded_field_section: &blk });
            assert!(cli.feed_response_frame(0, &frame, true).is_err(), "expected malicious dyn name-ref response value {bad_val:?} (post_base={post_base}) to be rejected");
        }

        // 4. Trailers: malicious header values
        for &bad_val in bad_values {
            let mut srv = H3Connection::new_established(cfg);
            srv.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
            let ok_req = build_dyn_req_block(post_base, b"/clean", b"clean");
            let req_frame = mk_frame(H3Frame::Headers { encoded_field_section: &ok_req });
            assert!(srv.feed_request_frame(0, &req_frame, false).is_ok());

            let bad_trl = build_dyn_trailer_block(post_base, bad_val);
            let trl_frame = mk_frame(H3Frame::Headers { encoded_field_section: &bad_trl });
            assert!(srv.feed_request_frame(0, &trl_frame, true).is_err(), "expected malicious dyn name-ref trailer value {bad_val:?} (post_base={post_base}) to be rejected");
        }

        // 5. Positive control: valid literal values via dynamic name-ref succeed for req/resp/trailers
        let mut srv = H3Connection::new_established(cfg);
        srv.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
        let ok_req = build_dyn_req_block(post_base, b"/clean/path", b"clean-val");
        let ok_req_frame = mk_frame(H3Frame::Headers { encoded_field_section: &ok_req });
        let (ev, _) = srv.feed_request_frame(0, &ok_req_frame, false).unwrap();
        assert!(matches!(ev, H3Event::RequestHeaders { .. }));
        let ok_trl = build_dyn_trailer_block(post_base, b"clean-trailer");
        let ok_trl_frame = mk_frame(H3Frame::Headers { encoded_field_section: &ok_trl });
        let (ev, _) = srv.feed_request_frame(0, &ok_trl_frame, true).unwrap();
        assert!(matches!(ev, H3Event::Trailers { .. }));

        let mut cli = H3Connection::new_client_established(cfg);
        cli.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
        let ok_resp = build_dyn_resp_block(post_base, b"clean-resp-val");
        let ok_resp_frame = mk_frame(H3Frame::Headers { encoded_field_section: &ok_resp });
        let (ev, _) = cli.feed_response_frame(0, &ok_resp_frame, true).unwrap();
        assert!(matches!(ev, H3Event::Response { .. }));
    }
}

#[test]
fn p1a_decoder_stream_out_capped_when_no_local_decoder_stream() {
    let cap = 64usize;
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4).with_max_total_buffered_bytes(cap);
    let mut srv = H3Connection::new_established(cfg);
    let dyn_inserts = encode_dyn_inserts(4096, &[(b"x-safe", b"ok"), (b":path", b"/safe")]);
    srv.feed_qpack_encoder_stream(&dyn_inserts).unwrap();

    let ok_req = build_dyn_req_block(false, b"/ok", b"v");
    let frame = mk_frame(H3Frame::Headers { encoded_field_section: &ok_req });

    let mut hit_cap = false;
    for i in 0..200u64 {
        match srv.feed_request_frame(i * 4, &frame, true) {
            Ok(_) => {}
            Err(H3Error::FrameTooLarge) => {
                hit_cap = true;
                break;
            }
            Err(e) => panic!("unexpected error: {e:?}"),
        }
    }
    assert!(hit_cap, "decoder_stream_out must enforce max_decoder_buf cap");

    // Draining decoder_stream_out unblocks further dynamic-table requests.
    let drained = srv.take_decoder_stream_bytes();
    assert!(!drained.is_empty() && drained.len() <= cap);
    assert!(srv.feed_request_frame(1000, &frame, true).is_ok());
}

#[test]
fn p1a_transport_driver_decoder_stall_bounded_and_resumable() {
    let cap = 64usize;
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4).with_max_total_buffered_bytes(cap);
    let mut srv = H3Connection::new_established(cfg);
    let dyn_inserts = encode_dyn_inserts(4096, &[(b"x-safe", b"ok"), (b":path", b"/safe")]);
    srv.feed_qpack_encoder_stream(&dyn_inserts).unwrap();

    let mut drv = H3TransportDriver::new(srv);
    drv.set_local_qpack_decoder_stream(11);
    let mut tr = SecTransport { stall_uni_id: Some(11), ..SecTransport::default() };

    let ok_req = build_dyn_req_block(false, b"/ok", b"v");
    let frame = mk_frame(H3Frame::Headers { encoded_field_section: &ok_req });

    let mut hit_cap = false;
    for i in 0..200u64 {
        let ev = TransportEvent::BidiStreamData { stream_id: i * 4, data: &frame, fin: true };
        match drv.process_event(&mut tr, ev, |_, _| {}) {
            Ok(_) => assert!(drv.has_pending_writes()),
            Err(H3Error::FrameTooLarge) => {
                hit_cap = true;
                break;
            }
            Err(e) => panic!("unexpected error under decoder stall: {e:?}"),
        }
    }
    assert!(hit_cap, "stalled local QPACK decoder stream must hit FrameTooLarge bound");
    assert!(tr.uni_bytes(11).is_empty());

    // Once flow control opens, flush_pending drains queued decoder bytes cleanly.
    tr.stall_uni_id = None;
    let drained = drv.flush_pending(&mut tr).unwrap();
    assert!(drained > 0);
    assert!(!drv.has_pending_writes());
    assert!(!tr.uni_bytes(11).is_empty());
}

#[test]
fn p1b_stream_stopped_queues_tx_enc_buf_and_flush_pending_preserves_qpack_sync() {
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4);
    let mut cli = H3Connection::new_client_established(cfg);
    cli.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 4 }])).unwrap();

    let mut drv = H3TransportDriver::new(cli);
    drv.set_local_qpack_encoder_stream(6);
    let mut tr = SecTransport { fail_bidi_stream_id: Some(0), ..SecTransport::default() };

    let hdrs0: [(&[u8], &[u8]); 5] = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"sync.example"), (b":path", b"/first"), (b"x-commit-test", b"alpha-1")];
    assert_eq!(drv.send_request(&mut tr, 0, &hdrs0, None, true), Err(H3Error::StreamStopped));
    // Committed encoder instructions must be queued (not lost) and visible in has_pending_writes().
    assert!(drv.has_pending_writes());
    assert!(tr.uni_bytes(6).is_empty());

    // flush_pending drains the queued encoder instructions to the encoder uni stream.
    let flushed = drv.flush_pending(&mut tr).unwrap();
    assert!(flushed > 0);
    assert!(!drv.has_pending_writes());

    // Subsequent request on stream 4 succeeds and references the synchronized dynamic table.
    let hdrs4: [(&[u8], &[u8]); 5] = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"sync.example"), (b":path", b"/first"), (b"x-commit-test", b"alpha-1")];
    assert!(drv.send_request(&mut tr, 4, &hdrs4, None, true).unwrap() > 0);

    // Feed peer decoder with the emitted encoder stream (skipping 0x02 uni stream type byte).
    let enc_stream = tr.uni_bytes(6);
    assert_eq!(enc_stream[0], 0x02);
    let mut peer = QpackDecoder::new(4096, 4);
    let consumed = peer.feed_encoder_stream(&enc_stream[1..]).unwrap();
    assert_eq!(consumed, enc_stream.len() - 1);
    assert_eq!(peer.dynamic_table().insert_count(), drv.connection().encoder().dynamic_table().insert_count());

    // Decode stream 4's HEADERS frame with peer decoder to prove zero desync.
    let bidi4 = tr.bidi_bytes(4);
    let (frame, _) = parse_h3_frame(&bidi4, 65536).unwrap();
    let H3Frame::Headers { encoded_field_section } = frame else { panic!("expected HEADERS frame") };
    let mut scratch = QpackScratch::new();
    let ric = peer.decode_field_section(encoded_field_section, &mut scratch, 65536).unwrap();
    assert!(ric > 0);
    assert!(scratch.iter().any(|(n, v)| n == b"x-commit-test" && v == b"alpha-1"));
}

#[test]
fn p1b_encoder_backpressure_prevents_unflushed_dynamic_references() {
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(64);
    let mut cli = H3Connection::new_client_established(cfg);
    cli.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 64 }])).unwrap();

    let mut drv = H3TransportDriver::new(cli);
    drv.set_local_qpack_encoder_stream(6);
    // Stall the local QPACK encoder stream so pending_encoder_out saturates max_qpack_buf() (8208B).
    let mut tr = SecTransport { stall_uni_id: Some(6), ..SecTransport::default() };

    let mut last_sid = 0u64;
    for i in 0..40u64 {
        let sid = i * 4;
        last_sid = sid;
        let val = format!("saturate-val-{i:04}-{}", "a".repeat(300));
        let hdrs_fill: [(&[u8], &[u8]); 5] = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"bp.example"), (b":path", b"/fill"), (b"x-fill-header", val.as_bytes())];
        assert!(drv.send_request(&mut tr, sid, &hdrs_fill, None, true).unwrap() > 0);
    }
    assert!(tr.uni_bytes(6).is_empty());

    // Now pending_encoder_out is saturated (>= max_qpack_buf); send another request referencing a
    // previously committed header. Under full encoder backpressure, it MUST NOT reference unflushed
    // dynamic entries (RIC == 0).
    let final_sid = last_sid + 4;
    let prev_val = format!("saturate-val-0039-{}", "a".repeat(300));
    let hdrs_next: [(&[u8], &[u8]); 5] = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"bp.example"), (b":path", b"/fill"), (b"x-fill-header", prev_val.as_bytes())];
    assert!(drv.send_request(&mut tr, final_sid, &hdrs_next, None, true).unwrap() > 0);

    let bidi_final = tr.bidi_bytes(final_sid);
    let (frame, _) = parse_h3_frame(&bidi_final, 65536).unwrap();
    let H3Frame::Headers { encoded_field_section } = frame else { panic!("expected HEADERS frame") };

    // A peer decoder that has received ZERO encoder stream bytes MUST decode immediately without blocking!
    let mut fresh_peer = QpackDecoder::new(4096, 64);
    let mut scratch = QpackScratch::new();
    let ric = fresh_peer.decode_field_section(encoded_field_section, &mut scratch, 65536).unwrap();
    assert_eq!(ric, 0, "under full encoder backpressure, HEADERS must not reference unflushed dynamic entries");
    assert!(scratch.iter().any(|(n, v)| n == b"x-fill-header" && v == prev_val.as_bytes()));
}

#[test]
fn p1c_uni_and_control_entrypoints_enforce_app_data_level() {
    let mut cfg = H3Config::new().with_qpack_max_table_capacity(4096);
    cfg.enable_h3_datagram = true;
    let settings_bytes = mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }]);
    let goaway_bytes = mk_frame(H3Frame::GoAway { id: 0 });
    let mut tmp = Vec::new();

    // 1. Server at Initial and Handshake must reject all uni/control/datagram entrypoints.
    let mut srv = H3Connection::new(cfg);
    for _step in 0..2 {
        assert_eq!(srv.open_uni_stream(2, &[0x00]), Err(H3Error::InvalidEncryptionState));
        assert_eq!(srv.feed_control_frame(&settings_bytes), Err(H3Error::InvalidEncryptionState));
        assert_eq!(srv.feed_qpack_encoder_stream(&[0x20]), Err(H3Error::InvalidEncryptionState));
        assert_eq!(srv.feed_qpack_decoder_stream(&[0x01]), Err(H3Error::InvalidEncryptionState));
        assert_eq!(srv.encode_local_control_stream(&mut tmp), Err(H3Error::InvalidEncryptionState));
        assert_eq!(srv.encode_goaway(0, &mut tmp), Err(H3Error::InvalidEncryptionState));
        assert_eq!(srv.encode_priority_update(false, 0, b"u=3", &mut tmp), Err(H3Error::InvalidEncryptionState));
        assert_eq!(srv.feed_datagram(&[0x00, 0xaa]), Err(H3Error::InvalidEncryptionState));
        if _step == 0 {
            srv.lifecycle_mut().on_handshake_alpn(ALPN_H3).unwrap();
        }
    }

    // 2. Client at Initial rejects uni/qpack/outbound-control/non-SETTINGS control; Handshake rejects SETTINGS too.
    let mut cli = H3Connection::new_client(cfg);
    assert_eq!(cli.open_uni_stream(3, &[0x00]), Err(H3Error::InvalidEncryptionState));
    assert_eq!(cli.feed_control_frame(&goaway_bytes), Err(H3Error::InvalidEncryptionState));
    assert_eq!(cli.feed_qpack_encoder_stream(&[0x20]), Err(H3Error::InvalidEncryptionState));
    assert_eq!(cli.feed_qpack_decoder_stream(&[0x01]), Err(H3Error::InvalidEncryptionState));
    assert_eq!(cli.encode_local_control_stream(&mut tmp), Err(H3Error::InvalidEncryptionState));
    assert_eq!(cli.encode_goaway(0, &mut tmp), Err(H3Error::InvalidEncryptionState));
    assert_eq!(cli.encode_priority_update(false, 0, b"u=3", &mut tmp), Err(H3Error::InvalidEncryptionState));
    assert_eq!(cli.feed_datagram(&[0x00, 0xaa]), Err(H3Error::InvalidEncryptionState));

    cli.lifecycle_mut().on_handshake_alpn(ALPN_H3).unwrap();
    assert_eq!(cli.feed_control_frame(&settings_bytes), Err(H3Error::InvalidEncryptionState));

    // 3. H3TransportDriver at Initial & Handshake rejects UniStreamData and outbound control methods.
    let mut drv = H3TransportDriver::new(H3Connection::new(cfg));
    drv.set_local_control_stream(3);
    let mut tr = SecTransport::default();
    let uni_ctrl = mk_uni(UniStreamType::Control, &settings_bytes);
    for _step in 0..2 {
        assert_eq!(drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &uni_ctrl, fin: false }, |_, _| {}), Err(H3Error::InvalidEncryptionState));
        assert_eq!(drv.open_local_control_stream(&mut tr, 3), Err(H3Error::InvalidEncryptionState));
        assert_eq!(drv.send_goaway(&mut tr, 0), Err(H3Error::InvalidEncryptionState));
        assert_eq!(drv.send_priority_update(&mut tr, false, 0, b"u=3"), Err(H3Error::InvalidEncryptionState));
        assert!(tr.uni.is_empty());
        if _step == 0 {
            drv.connection_mut().lifecycle_mut().on_handshake_alpn(ALPN_H3).unwrap();
        }
    }

    // 4. At ZeroRtt, uni/control operations succeed.
    let mut zrtt = H3Connection::new(cfg);
    zrtt.lifecycle_mut().on_zero_rtt_packet(&QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: &[], scid: &[], payload_len: 0, pn_len: 1 }).unwrap();
    assert!(zrtt.open_uni_stream(2, &[0x00]).is_ok());
    assert!(zrtt.feed_control_frame(&settings_bytes).is_ok());
    assert!(zrtt.encode_local_control_stream(&mut tmp).is_ok());

    // 5. At OneRtt, driver uni/control operations succeed.
    drv.connection_mut().lifecycle_mut().confirm_handshake().unwrap();
    assert!(drv.open_local_control_stream(&mut tr, 3).unwrap() > 0);
    assert!(drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &uni_ctrl, fin: false }, |_, _| {}).is_ok());
    assert!(drv.send_goaway(&mut tr, 0).unwrap() > 0);
}

fn build_huffman_authority_req_block(authority: &[u8]) -> Vec<u8> {
    let mut blk = vec![0x00, 0x00, 0xc0 | 17, 0xc0 | 23, 0xc0 | 1];
    // Static name-ref :authority (index 0): 01 N=0 T=1 idx=0 -> 0x50
    push_prefixed_int(&mut blk, 4, 0x50, 0);
    // Forced Huffman value (H=1, 7-bit prefix)
    let mut huff = Vec::new();
    huffman_encode(authority, &mut huff);
    push_prefixed_int(&mut blk, 7, 0x80, huff.len());
    blk.extend_from_slice(&huff);
    blk
}

#[test]
fn p1_huffman_authority_underscore_smuggling_rejected_cold_and_warm() {
    let sec_cfg = SecureConfig::new();
    let h3_cfg = H3Config::new();
    let bad_authorities: &[&[u8]] = &[b"evil_host\r\nX-Injected: 1", b"evil_host\0smuggle", b"user@evil_host"];

    for &bad_auth in bad_authorities {
        let blk = build_huffman_authority_req_block(bad_auth);
        let frame = mk_frame(H3Frame::Headers { encoded_field_section: &blk });

        // 1. QpackDecoder + validate_h3_request: cold miss (iter 0) and warm FieldCache hit (iter 1)
        let mut dec = QpackDecoder::new(0, 0);
        let mut scratch = QpackScratch::new();
        for pass in ["cold", "warm"] {
            assert_eq!(dec.decode_field_section(&blk, &mut scratch, 65_536), Ok(0));
            assert!(validate_h3_request(&scratch, &sec_cfg).is_err(), "expected forced-Huffman :authority {bad_auth:?} to be rejected on {pass} pass");
        }

        // 2. H3Connection::feed_request_frame: cold miss (stream 0) and warm FieldCache hit (stream 4)
        let mut srv = H3Connection::new_established(h3_cfg);
        for (pass, sid) in [("cold", 0u64), ("warm", 4u64)] {
            assert!(srv.feed_request_frame(sid, &frame, true).is_err(), "expected feed_request_frame to reject forced-Huffman :authority {bad_auth:?} on {pass} pass");
        }
    }

    // Positive control: valid forced-Huffman :authority succeeds on both cold miss and warm hit.
    let ok_blk = build_huffman_authority_req_block(b"ok.example");
    let ok_frame = mk_frame(H3Frame::Headers { encoded_field_section: &ok_blk });
    let mut dec = QpackDecoder::new(0, 0);
    let mut scratch = QpackScratch::new();
    for _ in 0..2 {
        assert_eq!(dec.decode_field_section(&ok_blk, &mut scratch, 65_536), Ok(0));
        assert!(validate_h3_request(&scratch, &sec_cfg).is_ok());
    }
    let mut srv = H3Connection::new_established(h3_cfg);
    for sid in [0u64, 4u64] {
        let (ev, _) = srv.feed_request_frame(sid, &ok_frame, true).unwrap();
        assert!(matches!(ev, H3Event::RequestHeaders { .. }));
    }
}
