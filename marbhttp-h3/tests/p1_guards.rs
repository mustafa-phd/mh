use marbhttp_h3::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MockErr {
    Stream,
    Conn,
}

#[derive(Default)]
struct GuardTransport {
    uni: Vec<(u64, Vec<u8>)>,
    bidi: Vec<(u64, Vec<u8>, bool)>,
    closed: Vec<H3ErrorCode>,
    resets: Vec<(u64, H3ErrorCode)>,
    stopped: Vec<(u64, H3ErrorCode)>,
    stall_bidi: bool,
    fail_bidi_conn: bool,
    fail_bidi_stream_id: Option<u64>,
    bidi_chunk_limit: Option<usize>,
}

impl GuardTransport {
    fn uni_bytes(&self, id: u64) -> Vec<u8> {
        self.uni.iter().filter(|(sid, _)| *sid == id).flat_map(|(_, b)| b.iter().copied()).collect()
    }
    fn bidi_bytes(&self, id: u64) -> (Vec<u8>, bool) {
        let (mut out, mut fin) = (Vec::new(), false);
        for (sid, b, f) in &self.bidi {
            if *sid == id {
                out.extend_from_slice(b);
                fin |= *f;
            }
        }
        (out, fin)
    }
}

impl QuicTransport for GuardTransport {
    type Error = MockErr;
    fn is_stream_error(&self, err: &MockErr) -> bool {
        *err == MockErr::Stream
    }
    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, MockErr> {
        if !data.is_empty() {
            self.uni.push((stream_id, data.to_vec()));
        }
        Ok(data.len())
    }
    fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, MockErr> {
        if self.fail_bidi_conn {
            return Err(MockErr::Conn);
        }
        if self.fail_bidi_stream_id == Some(stream_id) {
            return Err(MockErr::Stream);
        }
        if self.stall_bidi {
            return Ok(0);
        }
        let n = self.bidi_chunk_limit.map_or(data.len(), |lim| data.len().min(lim));
        let sent_fin = fin && n == data.len();
        if n > 0 || sent_fin {
            self.bidi.push((stream_id, data[..n].to_vec(), sent_fin));
        }
        Ok(n)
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

fn mk_uni(ty: UniStreamType, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    ty.encode(&mut out).unwrap();
    out.extend_from_slice(payload);
    out
}

fn mk_frame(frame: H3Frame<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_h3_frame(&frame, &mut out).unwrap();
    out
}

fn req_hdrs(val: &[u8]) -> [(&[u8], &[u8]); 5] {
    [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"guard.example"), (b":path", b"/item"), (b"x-custom-guard", val)]
}

#[test]
fn send_headers_enforces_app_data_encryption_level() {
    let mut conn = H3Connection::new_client(H3Config::new().with_qpack_max_table_capacity(4096));
    conn.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }])).unwrap();
    let (mut drv, mut tr) = (H3TransportDriver::new(conn), GuardTransport::default());
    drv.set_local_qpack_encoder_stream(6);

    // Initial level must reject send_request before mutating encoder or transport.
    assert_eq!(drv.send_request(&mut tr, 0, &req_hdrs(b"alpha-value"), None, true), Err(H3Error::InvalidEncryptionState));
    assert_eq!(drv.connection().encoder().dynamic_table().insert_count(), 0);
    assert!(tr.uni.is_empty() && tr.bidi.is_empty());

    // Handshake without 0-RTT must also reject.
    drv.connection_mut().lifecycle_mut().on_handshake_alpn(ALPN_H3).unwrap();
    assert_eq!(drv.send_request(&mut tr, 0, &req_hdrs(b"alpha-value"), None, true), Err(H3Error::InvalidEncryptionState));
    assert_eq!(drv.connection().encoder().dynamic_table().insert_count(), 0);
    assert!(tr.uni.is_empty() && tr.bidi.is_empty());

    // Once 1-RTT is confirmed, sending succeeds.
    drv.connection_mut().lifecycle_mut().confirm_handshake().unwrap();
    assert!(drv.send_request(&mut tr, 0, &req_hdrs(b"alpha-value"), None, true).unwrap() > 0);
}

#[test]
fn send_headers_frame_too_large_rolls_back_encoder_transactional() {
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_max_total_buffered_bytes(48);
    let mut conn = H3Connection::new_client_established(cfg);
    conn.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 4 }])).unwrap();
    let (mut drv, mut tr) = (H3TransportDriver::new(conn), GuardTransport::default());
    drv.set_local_qpack_encoder_stream(6);

    // Body (42B) + DATA hdr (2B) = 44B fits in 48B, leaving 4B for HEADERS, which overflows on this block.
    let err = drv.send_request(&mut tr, 0, &req_hdrs(b"this-header-value-exceeds-remaining-cap"), Some(&[b'a'; 42]), true);
    assert_eq!(err, Err(H3Error::FrameTooLarge));
    assert_eq!(drv.connection().encoder().dynamic_table().insert_count(), 0);
    assert!(!drv.connection().encoder().has_tracked_sections());
    assert!(tr.uni.is_empty() && tr.bidi.is_empty());

    // Subsequent small request succeeds and decodes cleanly on peer QpackDecoder.
    let small: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.test"), (b":path", b"/")];
    drv.send_request(&mut tr, 4, small, None, true).unwrap();
    let enc_bytes = tr.uni_bytes(6);
    let (bidi_bytes, fin) = tr.bidi_bytes(4);
    assert!(fin && !enc_bytes.is_empty() && enc_bytes[0] == 0x02);
    let mut dec = QpackDecoder::new(4096, 4);
    dec.feed_encoder_stream(&enc_bytes[1..]).unwrap();
    let (H3Frame::Headers { encoded_field_section }, _) = parse_h3_frame(&bidi_bytes, 1024).unwrap() else { panic!("expected HEADERS") };
    let mut sc = QpackScratch::new();
    dec.decode_field_section(encoded_field_section, &mut sc, 4096).unwrap();
    assert_eq!(sc.iter().collect::<Vec<_>>(), small);
}

#[test]
fn send_headers_preserves_qpack_sync_and_cleans_refs_on_stream_stopped() {
    let mut conn = H3Connection::new_client_established(H3Config::new().with_qpack_max_table_capacity(4096));
    conn.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 4 }])).unwrap();
    let (mut drv, mut tr) = (H3TransportDriver::new(conn), GuardTransport { fail_bidi_stream_id: Some(0), ..Default::default() });
    drv.set_local_qpack_encoder_stream(6);

    // Stream 0 fails with StreamStopped: encoder stream must NOT be flushed yet and stream_refs must be released.
    assert_eq!(drv.send_request(&mut tr, 0, &req_hdrs(b"first-dynamic-entry"), None, true), Err(H3Error::StreamStopped));
    assert!(tr.uni_bytes(6).is_empty());
    assert!(!drv.connection().encoder().has_tracked_sections());

    // Stream 4 succeeds: un-flushed QPACK encoder instructions from stream 0 are preserved and flushed, keeping peer in sync.
    tr.fail_bidi_stream_id = None;
    drv.send_request(&mut tr, 4, &req_hdrs(b"first-dynamic-entry"), None, true).unwrap();
    let enc_bytes = tr.uni_bytes(6);
    assert!(!enc_bytes.is_empty() && enc_bytes[0] == 0x02);
    let (bidi4, fin4) = tr.bidi_bytes(4);
    assert!(fin4);
    let mut dec = QpackDecoder::new(4096, 4);
    dec.feed_encoder_stream(&enc_bytes[1..]).unwrap();
    let (H3Frame::Headers { encoded_field_section }, _) = parse_h3_frame(&bidi4, 4096).unwrap() else { panic!("expected HEADERS") };
    let mut sc = QpackScratch::new();
    dec.decode_field_section(encoded_field_section, &mut sc, 4096).unwrap();
    assert_eq!(sc.iter().collect::<Vec<_>>(), req_hdrs(b"first-dynamic-entry"));

    // ConnectionClosed on bidi must also avoid flushing encoder stream.
    let uni_before = tr.uni_bytes(6).len();
    tr.fail_bidi_conn = true;
    assert_eq!(drv.send_request(&mut tr, 8, &req_hdrs(b"second-dynamic-entry"), None, true), Err(H3Error::ConnectionClosed));
    assert_eq!(tr.uni_bytes(6).len(), uni_before);
}

#[test]
fn has_pending_writes_includes_unflushed_qpack_decoder_bytes() {
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096)));
    let mut tr = GuardTransport::default();
    drv.set_local_qpack_decoder_stream(11);
    assert!(!drv.has_pending_writes());

    let mut enc_inst = Vec::new();
    encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(256), false, &mut enc_inst);
    encode_encoder_instruction(&QpackEncoderInstruction::InsertWithLiteralName { name: b"x-k".to_vec(), value: b"v".to_vec() }, false, &mut enc_inst);
    drv.connection_mut().feed_qpack_encoder_stream(&enc_inst).unwrap();
    assert_eq!(drv.connection_mut().emit_qpack_insert_count_increment(), 1);

    // Bytes live in conn.decoder_stream_out (pending_decoder_out is still empty).
    assert!(drv.has_pending_writes());
    assert!(drv.flush_pending(&mut tr).unwrap() > 0);
    assert!(!drv.has_pending_writes());
    let dec_bytes = tr.uni_bytes(11);
    assert!(dec_bytes.len() >= 2 && dec_bytes[0] == 0x03);
}

#[test]
fn bidi_out_queue_preserves_entries_on_connection_closed_and_resets_on_stream_stopped() {
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut tr = GuardTransport { stall_bidi: true, ..Default::default() };

    // Feed active requests on streams 0 and 4 with custom priorities.
    let mut enc = QpackEncoder::new(0, true);
    let mut fs = Vec::new();
    enc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"t.example"), (b":path", b"/a"), (b"priority", b"u=1")], &mut fs, None);
    let req_wire = mk_frame(H3Frame::Headers { encoded_field_section: &fs });
    drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req_wire, fin: false }, |_, _| {}).unwrap();
    drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 4, data: &req_wire, fin: false }, |_, _| {}).unwrap();

    drv.send_response(&mut tr, 0, &[(b":status", b"200")], Some(b"resp-zero"), true).unwrap();
    drv.send_response(&mut tr, 4, &[(b":status", b"200")], Some(b"resp-four"), true).unwrap();
    let queued_bytes = drv.buffered_stream_bytes();
    assert!(queued_bytes > 0 && drv.has_pending_writes());

    // ConnectionClosed must stop popping and preserve all queued entries.
    tr.stall_bidi = false;
    tr.fail_bidi_conn = true;
    assert_eq!(drv.flush_pending(&mut tr), Err(H3Error::ConnectionClosed));
    assert_eq!(drv.buffered_stream_bytes(), queued_bytes);
    assert!(drv.has_pending_writes());

    // StreamStopped on stream 0 must drop stream 0, reset its H3Connection state, and still flush stream 4.
    tr.fail_bidi_conn = false;
    tr.fail_bidi_stream_id = Some(0);
    assert_eq!(drv.flush_pending(&mut tr), Err(H3Error::StreamStopped));
    assert!(!drv.has_pending_writes());
    assert!(!drv.connection().has_active_stream(0));
    assert_eq!(drv.connection().stream_priority(0), H3Priority::DEFAULT);
    let (b4, fin4) = tr.bidi_bytes(4);
    assert!(fin4 && b4.windows(9).any(|w| w == b"resp-four"));
}

#[test]
fn non_fin_bidi_out_phase_is_bounded() {
    // metadata_cap() = max(max_concurrent_streams * 2, 64) = 64.
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_max_concurrent_streams(4)));
    let mut tr = GuardTransport::default();

    for i in 0..80u64 {
        let sid = i * 4;
        drv.send_response(&mut tr, sid, &[(b":status", b"200")], None, false).unwrap();
    }
    // Stream 0 was evicted from bidi_out_phase once > 64 non-FIN entries were recorded,
    // so sending headers on stream 0 again is not rejected as duplicate OUT_PHASE_HEADERS.
    assert!(drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, true).is_ok());
}

#[test]
fn priority_update_promotes_queued_stream_in_bidi_out_queue() {
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut tr = GuardTransport { stall_bidi: true, ..Default::default() };

    let ctrl_init = mk_uni(UniStreamType::Control, &[mk_settings(&[]), mk_frame(H3Frame::PriorityUpdateRequest { element_id: 4, priority_field_value: b"u=6" })].concat());
    drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &ctrl_init, fin: false }, |_, _| {}).unwrap();

    // Queue stream 0 (default urgency 3) and stream 4 (urgency 6).
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], Some(b"stream-0-body"), true).unwrap();
    drv.send_response(&mut tr, 4, &[(b":status", b"200")], Some(b"stream-4-body"), true).unwrap();

    // Promote stream 4 to urgency 0 while queued.
    let promote = mk_frame(H3Frame::PriorityUpdateRequest { element_id: 4, priority_field_value: b"u=0" });
    drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &promote, fin: false }, |_, _| {}).unwrap();

    tr.stall_bidi = false;
    drv.flush_pending(&mut tr).unwrap();
    assert!(!tr.bidi.is_empty());
    assert_eq!(tr.bidi[0].0, 4, "promoted stream 4 (u=0) must flush before stream 0 (u=3)");
}

#[test]
fn process_event_does_not_flush_decoder_after_fatal_uni_error() {
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096)));
    let mut tr = GuardTransport::default();
    drv.set_local_qpack_decoder_stream(11);

    // Seed pending decoder bytes in conn.decoder_stream_out.
    let mut enc_inst = Vec::new();
    encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(256), false, &mut enc_inst);
    encode_encoder_instruction(&QpackEncoderInstruction::InsertWithLiteralName { name: b"x-a".to_vec(), value: b"b".to_vec() }, false, &mut enc_inst);
    drv.connection_mut().feed_qpack_encoder_stream(&enc_inst).unwrap();
    assert_eq!(drv.connection_mut().emit_qpack_insert_count_increment(), 1);

    // Deliver a fatal uni-stream error (duplicate Control stream).
    drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &mk_uni(UniStreamType::Control, &mk_settings(&[])), fin: false }, |_, _| {}).unwrap();
    tr.uni.clear();
    // Re-seed decoder output.
    drv.connection_mut().reset_request_stream(0);
    let err = drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 6, data: &mk_uni(UniStreamType::Control, &[]), fin: false }, |_, _| {});
    assert_eq!(err, Err(H3Error::DuplicateCriticalStream));
    assert!(tr.uni_bytes(11).is_empty(), "must not flush QPACK decoder bytes after fatal uni error");
}

#[test]
fn peer_max_table_capacity_prevents_ric_wrap_divergence() {
    // Peer advertises 4096 (MaxEntries=128, FullRange=256), local config caps usable table at 256 (MaxEntries=8, FullRange=16).
    let mut cli = H3Connection::new_client_established(H3Config::new().with_qpack_max_table_capacity(256));
    cli.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 4 }])).unwrap();
    assert_eq!(cli.encoder().dynamic_table().max_capacity(), 256);
    assert_eq!(cli.encoder().peer_max_table_capacity(), 4096);

    let mut dec = QpackDecoder::new(4096, 4);
    let (mut es, mut fs, mut sc) = (Vec::new(), Vec::new(), QpackScratch::new());
    // Insert 20 distinct entries (> 2 * floor(256 / 32) = 16) so RIC wraps under 256 but NOT under 4096.
    for i in 0..20u64 {
        es.clear();
        fs.clear();
        let val = format!("v{i:02}");
        let hdrs: &[(&[u8], &[u8])] = &[(b"x-r", val.as_bytes())];
        cli.encoder_mut().encode_field_section_for_stream_into(i * 4, hdrs, &mut fs, Some(&mut es)).unwrap();
        dec.feed_encoder_stream(&es).unwrap();
        let ric = dec.decode_field_section(&fs, &mut sc, 4096).unwrap();
        assert_eq!(ric, i + 1);
        assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs);
        // Acknowledge so encoder can evict old entries under the 256B usable cap.
        cli.encoder_mut().apply_decoder_instruction(QpackDecoderInstruction::SectionAck(i * 4)).unwrap();
    }
}

#[test]
fn zero_rtt_qpack_max_table_capacity_requires_exact_equality_when_nonzero() {
    let saved = PeerSettings::new().with_qpack_max_table_capacity(1024);

    // Increasing 1024 -> 2048 must fail with H3_SETTINGS_ERROR per RFC 9204 §3.2.3.
    let mut c_up = H3Connection::new_client_established(H3Config::new());
    c_up.restore_zero_rtt_settings(saved).unwrap();
    let e = c_up.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 2048 }])).unwrap_err();
    assert_eq!((e, e.h3_error_code()), (H3Error::SettingsError, H3ErrorCode::SettingsError));

    // Decreasing 1024 -> 512 must also fail.
    let mut c_down = H3Connection::new_client_established(H3Config::new());
    c_down.restore_zero_rtt_settings(saved).unwrap();
    assert_eq!(c_down.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 512 }])), Err(H3Error::SettingsError));

    // Exact match 1024 == 1024 succeeds.
    let mut c_eq = H3Connection::new_client_established(H3Config::new());
    c_eq.restore_zero_rtt_settings(saved).unwrap();
    assert!(c_eq.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 1024 }])).is_ok());

    // Remembered 0 -> 4096 is allowed.
    let mut c_zero = H3Connection::new_client_established(H3Config::new());
    c_zero.restore_zero_rtt_settings(PeerSettings::new().with_qpack_max_table_capacity(0)).unwrap();
    assert!(c_zero.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }])).is_ok());
}

#[test]
fn server_cancel_push_validates_against_peer_max_push_id() {
    let mut srv = H3Connection::new_established(H3Config::new());
    srv.feed_control_frame(&mk_settings(&[])).unwrap();

    // Without MAX_PUSH_ID, CANCEL_PUSH must fail with H3_ID_ERROR.
    let e1 = srv.feed_control_frame(&mk_frame(H3Frame::CancelPush { push_id: 0 })).unwrap_err();
    assert_eq!((e1, e1.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));

    // After MAX_PUSH_ID = 3, push_id > 3 fails with H3_ID_ERROR and push_id <= 3 succeeds.
    assert_eq!(srv.feed_control_frame(&mk_frame(H3Frame::MaxPushId { push_id: 3 })).unwrap().0, H3Event::MaxPushId { push_id: 3 });
    let e2 = srv.feed_control_frame(&mk_frame(H3Frame::CancelPush { push_id: 4 })).unwrap_err();
    assert_eq!((e2, e2.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));
    assert_eq!(srv.feed_control_frame(&mk_frame(H3Frame::CancelPush { push_id: 3 })).unwrap().0, H3Event::CancelPush { push_id: 3 });
    assert_eq!(srv.feed_control_frame(&mk_frame(H3Frame::CancelPush { push_id: 0 })).unwrap().0, H3Event::CancelPush { push_id: 0 });
}

#[test]
fn quic_lifecycle_rejects_migration_before_one_rtt() {
    let mut lc = QuicLifecycle::new(ZeroRttPolicy::AllowAll);
    assert_eq!(lc.on_path_challenge(), Err(H3Error::InvalidEncryptionState));
    assert_eq!(lc.on_path_response_migrated(), Err(H3Error::InvalidEncryptionState));

    let zrtt = QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"1234", scid: b"5678", payload_len: 64, pn_len: 1 };
    lc.on_zero_rtt_packet(&zrtt).unwrap();
    assert_eq!(lc.level(), EncryptionLevel::ZeroRtt);
    assert_eq!(lc.on_path_challenge(), Err(H3Error::InvalidEncryptionState));
    assert_eq!(lc.on_path_response_migrated(), Err(H3Error::InvalidEncryptionState));

    lc.on_handshake_alpn(ALPN_H3).unwrap();
    assert_eq!(lc.level(), EncryptionLevel::Handshake);
    assert_eq!(lc.on_path_challenge(), Err(H3Error::InvalidEncryptionState));
    assert_eq!(lc.on_path_response_migrated(), Err(H3Error::InvalidEncryptionState));

    lc.confirm_handshake().unwrap();
    assert_eq!(lc.level(), EncryptionLevel::OneRtt);
    lc.on_path_challenge().unwrap();
    lc.on_path_response_migrated().unwrap();
    assert_eq!(lc.migrations_completed(), 1);
}
