marbhttp_header_secure::compact_items! {
use crate::{bidi, common, frame, settings, uni, uni_bytes};
use common::MockTransport as GuardTransport; use marbhttp_h3::*; use settings::mk_settings; use uni::mk_uni;
trait GuardTrExt { fn uni_bytes(&self, id: u64) -> Vec<u8>; fn bidi_bytes(&self, id: u64) -> (Vec<u8>, bool); }
impl GuardTrExt for GuardTransport { fn uni_bytes(&self, id: u64) -> Vec<u8> { uni_bytes::uni_bytes(&self.uni, id) } fn bidi_bytes(&self, id: u64) -> (Vec<u8>, bool) { bidi::bidi_stream(&self.bidi, id) } }
fn mk_frame(f: H3Frame<'_>) -> Vec<u8> { frame::mk_frame(&f) }
fn req_hdrs(val: &[u8]) -> [(&[u8], &[u8]); 5] { [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"guard.example"), (b":path", b"/item"), (b"x-custom-guard", val)] }
fn seed_decoder_out(drv: &mut H3TransportDriver, name: &[u8], val: &[u8]) { let mut e = Vec::new(); encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(256), false, &mut e); encode_encoder_instruction(&QpackEncoderInstruction::InsertWithLiteralName { name: name.to_vec(), value: val.to_vec() }, false, &mut e); drv.connection_mut().feed_qpack_encoder_stream(&e).unwrap(); assert_eq!(drv.connection_mut().emit_qpack_insert_count_increment(), 1); }
fn decode_enc_and_bidi(enc_bytes: &[u8], bidi_bytes: &[u8], max_cap: usize) -> Vec<(Vec<u8>, Vec<u8>)> { assert!(!enc_bytes.is_empty() && enc_bytes[0] == 0x02); let (mut dec, mut sc) = (QpackDecoder::new(max_cap, 4), QpackScratch::new()); dec.feed_encoder_stream(&enc_bytes[1..]).unwrap(); let (H3Frame::Headers { encoded_field_section }, _) = parse_h3_frame(bidi_bytes, 4096).unwrap() else { panic!("expected HEADERS") }; dec.decode_field_section(encoded_field_section, &mut sc, 4096).unwrap(); sc.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect() }

#[test] fn send_headers_enforces_app_data_encryption_level() {
    let mut conn = H3Connection::new_client(H3Config::new().with_qpack_max_table_capacity(4096));
    conn.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }])).unwrap();
    let (mut drv, mut tr) = (H3TransportDriver::new(conn), GuardTransport::default()); drv.set_local_qpack_encoder_stream(6);
    for step in 0..2 {
        assert_eq!(drv.send_request(&mut tr, 0, &req_hdrs(b"alpha-value"), None, true), Err(H3Error::InvalidEncryptionState));
        assert_eq!((drv.connection().encoder().dynamic_table().insert_count(), tr.uni.is_empty(), tr.bidi.is_empty()), (0, true, true));
        if step == 0 { drv.connection_mut().lifecycle_mut().on_handshake_alpn(ALPN_H3).unwrap(); }
    }
    drv.connection_mut().lifecycle_mut().confirm_handshake().unwrap();
    assert!(drv.send_request(&mut tr, 0, &req_hdrs(b"alpha-value"), None, true).unwrap() > 0);
}

#[test] fn send_headers_frame_too_large_rolls_back_encoder_transactional() {
    let mut conn = H3Connection::new_client_established(H3Config::new().with_qpack_max_table_capacity(4096).with_max_total_buffered_bytes(48));
    conn.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 4 }])).unwrap();
    let (mut drv, mut tr) = (H3TransportDriver::new(conn), GuardTransport::default()); drv.set_local_qpack_encoder_stream(6);
    assert_eq!(drv.send_request(&mut tr, 0, &req_hdrs(b"this-header-value-exceeds-remaining-cap"), Some(&[b'a'; 42]), true), Err(H3Error::FrameTooLarge));
    assert_eq!((drv.connection().encoder().dynamic_table().insert_count(), drv.connection().encoder().has_tracked_sections(), tr.uni.is_empty(), tr.bidi.is_empty()), (0, false, true, true));
    let small: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.test"), (b":path", b"/")];
    drv.send_request(&mut tr, 4, small, None, true).unwrap();
    let (bidi_bytes, fin) = tr.bidi_bytes(4); assert!(fin);
    assert_eq!(decode_enc_and_bidi(&tr.uni_bytes(6), &bidi_bytes, 4096), small.iter().map(|&(k, v)| (k.to_vec(), v.to_vec())).collect::<Vec<_>>());
}

#[test] fn send_headers_preserves_qpack_sync_and_cleans_refs_on_stream_stopped() {
    let mut conn = H3Connection::new_client_established(H3Config::new().with_qpack_max_table_capacity(4096));
    conn.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 4 }])).unwrap();
    let (mut drv, mut tr) = (H3TransportDriver::new(conn), GuardTransport { fail_bidi_stream_id: Some(0), ..Default::default() }); drv.set_local_qpack_encoder_stream(6);
    assert_eq!(drv.send_request(&mut tr, 0, &req_hdrs(b"first-dynamic-entry"), None, true), Err(H3Error::StreamStopped));
    assert!(tr.uni_bytes(6).is_empty() && !drv.connection().encoder().has_tracked_sections());
    tr.fail_bidi_stream_id = None; drv.send_request(&mut tr, 4, &req_hdrs(b"first-dynamic-entry"), None, true).unwrap();
    let (bidi4, fin4) = tr.bidi_bytes(4); assert!(fin4);
    assert_eq!(decode_enc_and_bidi(&tr.uni_bytes(6), &bidi4, 4096), req_hdrs(b"first-dynamic-entry").iter().map(|&(k, v)| (k.to_vec(), v.to_vec())).collect::<Vec<_>>());
    let uni_before = tr.uni_bytes(6).len(); tr.fail_bidi = true;
    assert_eq!(drv.send_request(&mut tr, 8, &req_hdrs(b"second-dynamic-entry"), None, true), Err(H3Error::ConnectionClosed));
    assert_eq!(tr.uni_bytes(6).len(), uni_before);
}

#[test] fn has_pending_writes_includes_unflushed_qpack_decoder_bytes() {
    let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096))), GuardTransport::default());
    drv.set_local_qpack_decoder_stream(11); assert!(!drv.has_pending_writes());
    seed_decoder_out(&mut drv, b"x-k", b"v");
    assert!(drv.has_pending_writes() && drv.flush_pending(&mut tr).unwrap() > 0 && !drv.has_pending_writes());
    let dec_bytes = tr.uni_bytes(11); assert!(dec_bytes.len() >= 2 && dec_bytes[0] == 0x03);
}

#[test] fn bidi_out_queue_preserves_entries_on_connection_closed_and_resets_on_stream_stopped() {
    let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), GuardTransport { stall_bidi: true, ..Default::default() });
    let (mut enc, mut fs) = (QpackEncoder::new(0, true), Vec::new());
    enc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"t.example"), (b":path", b"/a"), (b"priority", b"u=1")], &mut fs, None);
    let req_wire = mk_frame(H3Frame::Headers { encoded_field_section: &fs });
    for (sid, body) in [(0u64, b"resp-zero".as_slice()), (4, b"resp-four")] { drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: sid, data: &req_wire, fin: false }, |_, _| {}).unwrap(); drv.send_response(&mut tr, sid, &[(b":status", b"200")], Some(body), true).unwrap(); }
    let queued = drv.buffered_stream_bytes(); assert!(queued > 0 && drv.has_pending_writes());
    tr.stall_bidi = false; tr.fail_bidi = true;
    assert_eq!(drv.flush_pending(&mut tr), Err(H3Error::ConnectionClosed)); assert_eq!((drv.buffered_stream_bytes(), drv.has_pending_writes()), (queued, true));
    tr.fail_bidi = false; tr.fail_bidi_stream_id = Some(0);
    assert_eq!(drv.flush_pending(&mut tr), Err(H3Error::StreamStopped));
    assert_eq!((drv.has_pending_writes(), drv.connection().has_active_stream(0), drv.connection().stream_priority(0)), (false, true, H3Priority::DEFAULT));
    let (b4, fin4) = tr.bidi_bytes(4); assert!(fin4 && b4.windows(9).any(|w| w == b"resp-four"));
}

#[test] fn non_fin_bidi_out_phase_is_bounded() {
    let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_max_concurrent_streams(4))), GuardTransport::default());
    for i in 0..80u64 { drv.send_response(&mut tr, i * 4, &[(b":status", b"200")], None, false).unwrap(); }
    assert!(drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, true).is_ok());
}

#[test] fn priority_update_promotes_queued_stream_in_bidi_out_queue() {
    let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), GuardTransport { stall_bidi: true, ..Default::default() });
    let ctrl_init = mk_uni(UniStreamType::Control, &[mk_settings(&[]), mk_frame(H3Frame::PriorityUpdateRequest { element_id: 4, priority_field_value: b"u=6" })].concat());
    drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &ctrl_init, fin: false }, |_, _| {}).unwrap();
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], Some(b"stream-0-body"), true).unwrap();
    drv.send_response(&mut tr, 4, &[(b":status", b"200")], Some(b"stream-4-body"), true).unwrap();
    drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &mk_frame(H3Frame::PriorityUpdateRequest { element_id: 4, priority_field_value: b"u=0" }), fin: false }, |_, _| {}).unwrap();
    tr.stall_bidi = false; drv.flush_pending(&mut tr).unwrap(); assert!(!tr.bidi.is_empty() && tr.bidi[0].0 == 4);
}

#[test] fn process_event_does_not_flush_decoder_after_fatal_uni_error() {
    let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096))), GuardTransport::default());
    drv.set_local_qpack_decoder_stream(11); seed_decoder_out(&mut drv, b"x-a", b"b");
    drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &mk_uni(UniStreamType::Control, &mk_settings(&[])), fin: false }, |_, _| {}).unwrap();
    tr.uni.clear(); drv.connection_mut().reset_request_stream(0);
    assert_eq!(drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 6, data: &mk_uni(UniStreamType::Control, &[]), fin: false }, |_, _| {}), Err(H3Error::DuplicateCriticalStream));
    assert!(tr.uni_bytes(11).is_empty());
}

#[test] fn peer_max_table_capacity_prevents_ric_wrap_divergence() {
    let mut cli = H3Connection::new_client_established(H3Config::new().with_qpack_max_table_capacity(256));
    cli.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 4 }])).unwrap();
    assert_eq!((cli.encoder().dynamic_table().max_capacity(), cli.encoder().peer_max_table_capacity()), (256, 4096));
    let (mut dec, mut es, mut fs, mut sc) = (QpackDecoder::new(4096, 4), Vec::new(), Vec::new(), QpackScratch::new());
    for i in 0..20u64 {
        es.clear(); fs.clear(); let val = format!("v{i:02}"); let hdrs: &[(&[u8], &[u8])] = &[(b"x-r", val.as_bytes())];
        cli.encoder_mut().encode_field_section_for_stream_into(i * 4, hdrs, &mut fs, Some(&mut es)).unwrap();
        dec.feed_encoder_stream(&es).unwrap(); assert_eq!((dec.decode_field_section(&fs, &mut sc, 4096).unwrap(), sc.iter().collect::<Vec<_>>()), (i + 1, hdrs.to_vec()));
        cli.encoder_mut().apply_decoder_instruction(QpackDecoderInstruction::SectionAck(i * 4)).unwrap();
    }
}

#[test] fn zero_rtt_qpack_max_table_capacity_requires_exact_equality_when_nonzero() {
    for (remembered, peer, expect_ok) in [(1024u64, 2048u64, false), (1024, 512, false), (1024, 1024, true), (0, 4096, true)] {
        let mut c = H3Connection::new_client_established(H3Config::new());
        c.restore_zero_rtt_settings(PeerSettings::new().with_qpack_max_table_capacity(remembered)).unwrap();
        let wire = mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: peer }]); let res = c.feed_control_frame(&wire);
        if expect_ok { assert!(res.is_ok()); } else { let e = res.unwrap_err(); assert_eq!((e, e.h3_error_code()), (H3Error::SettingsError, H3ErrorCode::SettingsError)); }
    }
}

#[test] fn server_cancel_push_validates_against_peer_max_push_id() {
    let mut srv = H3Connection::new_established(H3Config::new()); srv.feed_control_frame(&mk_settings(&[])).unwrap();
    let e1 = srv.feed_control_frame(&mk_frame(H3Frame::CancelPush { push_id: 0 })).unwrap_err();
    assert_eq!((e1, e1.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));
    assert_eq!(srv.feed_control_frame(&mk_frame(H3Frame::MaxPushId { push_id: 3 })).unwrap().0, H3Event::MaxPushId { push_id: 3 });
    let e2 = srv.feed_control_frame(&mk_frame(H3Frame::CancelPush { push_id: 4 })).unwrap_err();
    assert_eq!((e2, e2.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));
    for pid in [3u64, 0] { assert_eq!(srv.feed_control_frame(&mk_frame(H3Frame::CancelPush { push_id: pid })).unwrap().0, H3Event::CancelPush { push_id: pid }); }
}

#[test] fn quic_lifecycle_rejects_migration_before_one_rtt() {
    let (mut lc, zrtt) = (QuicLifecycle::new(ZeroRttPolicy::AllowAll), QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"1234", scid: b"5678", payload_len: 64, pn_len: 1 });
    for step in 0..3 {
        assert_eq!((lc.on_path_challenge(), lc.on_path_response_migrated()), (Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState)));
        match step {
            0 => { lc.on_zero_rtt_packet(&zrtt).unwrap(); assert_eq!(lc.level(), EncryptionLevel::ZeroRtt); }
            1 => { lc.on_handshake_alpn(ALPN_H3).unwrap(); assert_eq!(lc.level(), EncryptionLevel::Handshake); }
            _ => { lc.confirm_handshake().unwrap(); assert_eq!(lc.level(), EncryptionLevel::OneRtt); }
        }
    }
    lc.on_path_challenge().unwrap(); lc.on_path_response_migrated().unwrap(); assert_eq!(lc.migrations_completed(), 1);
}

#[test] fn wave26d3_server_stop_sending_half_close_and_decoder_flush() {
    let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096))), GuardTransport { stall_bidi: true, ..Default::default() });
    drv.set_local_qpack_decoder_stream(11);
    let (mut enc, mut fs, mut enc_stream) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
    enc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"t.example"), (b":path", b"/half"), (b"x-custom", b"dyn-val")], &mut fs, Some(&mut enc_stream));
    let mut uni_enc = vec![0x02]; uni_enc.extend_from_slice(&enc_stream);
    drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 6, data: &uni_enc, fin: false }, |_, _| {}).unwrap();
    let req_wire = mk_frame(H3Frame::Headers { encoded_field_section: &fs });
    drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req_wire, fin: false }, |_, _| {}).unwrap();
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], Some(b"queued-body"), true).unwrap();
    assert!(drv.has_pending_writes());
    // BidiStreamStopSending half-closes outbound only, keeping inbound readable half active.
    drv.process_event(&mut tr, TransportEvent::BidiStreamStopSending { stream_id: 0, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}).unwrap();
    assert!(drv.connection().has_active_stream(0));
    assert_eq!(drv.connection().stream_priority(0), H3Priority::DEFAULT);
    // Subsequent inbound DATA on stream 0 still succeeds!
    let data_wire = mk_frame(H3Frame::Data { payload: b"client-body" });
    let mut got_data = false;
    drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &data_wire, fin: true }, |ev, _| {
        if let H3Event::Data { stream_id: 0, data, .. } = ev { assert_eq!(data, b"client-body"); got_data = true; }
    }).unwrap();
    assert!(got_data);
    // QPACK decoder bytes were flushed to stream 11.
    tr.stall_bidi = false;
    let _ = drv.flush_pending(&mut tr);
    assert!(tr.uni_bytes(11).len() >= 2);
}

#[test] fn wave26d3_push_cancellation_and_out_uni_stalled_dedup() {
    let (mut cli, mut ctr) = (H3TransportDriver::new(H3Connection::new_client_established(H3Config::new())), GuardTransport::default());
    cli.open_local_control_stream(&mut ctr, 2).unwrap();
    cli.send_max_push_id(&mut ctr, 1200).unwrap();
    // Server opens push stream 15 for push_id 5 (header only), then client cancels push_id 5.
    let mut push_hdr = vec![0x01]; encode_varint_vec(5, &mut push_hdr).unwrap();
    cli.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 15, data: &push_hdr, fin: false }, |_, _| {}).unwrap();
    cli.send_cancel_push(&mut ctr, 5).unwrap();
    assert!(ctr.stopped.iter().any(|&(sid, code)| sid == 15 && code == H3ErrorCode::RequestCancelled));
    // Late frames on cancelled push stream 15 are ignored cleanly without error.
    let late = mk_frame(H3Frame::Data { payload: b"late-bytes" });
    cli.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 15, data: &late, fin: true }, |_, _| {}).unwrap();
    // Late incoming push stream for already-cancelled push_id 7 immediately triggers stop_sending.
    cli.send_cancel_push(&mut ctr, 7).unwrap();
    let mut late_push = vec![0x01]; encode_varint_vec(7, &mut late_push).unwrap();
    cli.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 19, data: &late_push, fin: false }, |_, _| {}).unwrap();
    assert!(ctr.stopped.iter().any(|&(sid, code)| sid == 19 && code == H3ErrorCode::RequestCancelled));
    // Repeated stalled outbound uni flushes deduplicate cleanly without leaking.
    let (mut srv, mut str_tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), GuardTransport::default());
    srv.open_local_control_stream(&mut str_tr, 3).unwrap();
    let mut cli_ctrl = vec![0x00]; cli_ctrl.extend_from_slice(&mk_settings(&[])); cli_ctrl.extend_from_slice(&mk_frame(H3Frame::MaxPushId { push_id: 20 }));
    srv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 2, data: &cli_ctrl, fin: false }, |_, _| {}).unwrap();
    let (mut enc, mut fs) = (QpackEncoder::new(0, true), Vec::new());
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"t.example"), (b":path", b"/p")], &mut fs, None);
    let req_wire = mk_frame(H3Frame::Headers { encoded_field_section: &fs });
    srv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req_wire, fin: true }, |_, _| {}).unwrap();
    srv.send_push_promise(&mut str_tr, 0, 1, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"t.example"), (b":path", b"/asset")]).unwrap();
    str_tr.stall_uni_id = Some(15);
    srv.open_push_stream(&mut str_tr, 15, 1).unwrap();
    for _ in 0..5 { assert_eq!(srv.flush_pending(&mut str_tr), Ok(0)); }
    str_tr.stall_uni_id = None;
    assert!(srv.flush_pending(&mut str_tr).unwrap() > 0);
    assert!(!srv.has_pending_writes());
}
}
