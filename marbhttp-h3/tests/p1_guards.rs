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
        self.bidi.iter().filter(|(sid, _, _)| *sid == id).fold((Vec::new(), false), |(mut o, f), (_, b, df)| {
            o.extend_from_slice(b);
            (o, f || *df)
        })
    }
}
impl QuicTransport for GuardTransport {
    type Error = MockErr;
    fn is_stream_error(&self, err: &MockErr) -> bool {
        *err == MockErr::Stream
    }
    fn send_uni_stream(&mut self, sid: u64, data: &[u8]) -> Result<usize, MockErr> {
        if !data.is_empty() {
            self.uni.push((sid, data.to_vec()));
        }
        Ok(data.len())
    }
    fn send_bidi_stream(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, MockErr> {
        if self.fail_bidi_conn {
            return Err(MockErr::Conn);
        }
        if self.fail_bidi_stream_id == Some(sid) {
            return Err(MockErr::Stream);
        }
        if self.stall_bidi {
            return Ok(0);
        }
        let n = self.bidi_chunk_limit.map_or(data.len(), |lim| data.len().min(lim));
        let sent_fin = fin && n == data.len();
        if n > 0 || sent_fin {
            self.bidi.push((sid, data[..n].to_vec(), sent_fin));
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

fn mk_settings(s: &[H3Setting]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_h3_settings(s, &mut out).unwrap();
    out
}
fn mk_uni(ty: UniStreamType, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    ty.encode(&mut out).unwrap();
    out.extend_from_slice(payload);
    out
}
fn mk_frame(f: H3Frame<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_h3_frame(&f, &mut out).unwrap();
    out
}
fn req_hdrs(val: &[u8]) -> [(&[u8], &[u8]); 5] {
    [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"guard.example"), (b":path", b"/item"), (b"x-custom-guard", val)]
}
fn seed_decoder_out(drv: &mut H3TransportDriver, name: &[u8], val: &[u8]) {
    let mut enc_inst = Vec::new();
    encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(256), false, &mut enc_inst);
    encode_encoder_instruction(&QpackEncoderInstruction::InsertWithLiteralName { name: name.to_vec(), value: val.to_vec() }, false, &mut enc_inst);
    drv.connection_mut().feed_qpack_encoder_stream(&enc_inst).unwrap();
    assert_eq!(drv.connection_mut().emit_qpack_insert_count_increment(), 1);
}
fn decode_enc_and_bidi(enc_bytes: &[u8], bidi_bytes: &[u8], max_cap: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
    assert!(!enc_bytes.is_empty() && enc_bytes[0] == 0x02);
    let (mut dec, mut sc) = (QpackDecoder::new(max_cap, 4), QpackScratch::new());
    dec.feed_encoder_stream(&enc_bytes[1..]).unwrap();
    let (H3Frame::Headers { encoded_field_section }, _) = parse_h3_frame(bidi_bytes, 4096).unwrap() else { panic!("expected HEADERS") };
    dec.decode_field_section(encoded_field_section, &mut sc, 4096).unwrap();
    sc.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect()
}

#[test]
fn send_headers_enforces_app_data_encryption_level() {
    let mut conn = H3Connection::new_client(H3Config::new().with_qpack_max_table_capacity(4096));
    conn.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }])).unwrap();
    let (mut drv, mut tr) = (H3TransportDriver::new(conn), GuardTransport::default());
    drv.set_local_qpack_encoder_stream(6);

    for step in 0..2 {
        assert_eq!(drv.send_request(&mut tr, 0, &req_hdrs(b"alpha-value"), None, true), Err(H3Error::InvalidEncryptionState));
        assert_eq!((drv.connection().encoder().dynamic_table().insert_count(), tr.uni.is_empty(), tr.bidi.is_empty()), (0, true, true));
        if step == 0 {
            drv.connection_mut().lifecycle_mut().on_handshake_alpn(ALPN_H3).unwrap();
        }
    }
    drv.connection_mut().lifecycle_mut().confirm_handshake().unwrap();
    assert!(drv.send_request(&mut tr, 0, &req_hdrs(b"alpha-value"), None, true).unwrap() > 0);
}

#[test]
fn send_headers_frame_too_large_rolls_back_encoder_transactional() {
    let mut conn = H3Connection::new_client_established(H3Config::new().with_qpack_max_table_capacity(4096).with_max_total_buffered_bytes(48));
    conn.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 4 }])).unwrap();
    let (mut drv, mut tr) = (H3TransportDriver::new(conn), GuardTransport::default());
    drv.set_local_qpack_encoder_stream(6);

    assert_eq!(drv.send_request(&mut tr, 0, &req_hdrs(b"this-header-value-exceeds-remaining-cap"), Some(&[b'a'; 42]), true), Err(H3Error::FrameTooLarge));
    assert_eq!((drv.connection().encoder().dynamic_table().insert_count(), drv.connection().encoder().has_tracked_sections(), tr.uni.is_empty(), tr.bidi.is_empty()), (0, false, true, true));

    let small: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.test"), (b":path", b"/")];
    drv.send_request(&mut tr, 4, small, None, true).unwrap();
    let (bidi_bytes, fin) = tr.bidi_bytes(4);
    assert!(fin);
    assert_eq!(decode_enc_and_bidi(&tr.uni_bytes(6), &bidi_bytes, 4096), small.iter().map(|&(k, v)| (k.to_vec(), v.to_vec())).collect::<Vec<_>>());
}

#[test]
fn send_headers_preserves_qpack_sync_and_cleans_refs_on_stream_stopped() {
    let mut conn = H3Connection::new_client_established(H3Config::new().with_qpack_max_table_capacity(4096));
    conn.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 4 }])).unwrap();
    let (mut drv, mut tr) = (H3TransportDriver::new(conn), GuardTransport { fail_bidi_stream_id: Some(0), ..Default::default() });
    drv.set_local_qpack_encoder_stream(6);

    assert_eq!(drv.send_request(&mut tr, 0, &req_hdrs(b"first-dynamic-entry"), None, true), Err(H3Error::StreamStopped));
    assert!(tr.uni_bytes(6).is_empty() && !drv.connection().encoder().has_tracked_sections());

    tr.fail_bidi_stream_id = None;
    drv.send_request(&mut tr, 4, &req_hdrs(b"first-dynamic-entry"), None, true).unwrap();
    let (bidi4, fin4) = tr.bidi_bytes(4);
    assert!(fin4);
    assert_eq!(decode_enc_and_bidi(&tr.uni_bytes(6), &bidi4, 4096), req_hdrs(b"first-dynamic-entry").iter().map(|&(k, v)| (k.to_vec(), v.to_vec())).collect::<Vec<_>>());

    let uni_before = tr.uni_bytes(6).len();
    tr.fail_bidi_conn = true;
    assert_eq!(drv.send_request(&mut tr, 8, &req_hdrs(b"second-dynamic-entry"), None, true), Err(H3Error::ConnectionClosed));
    assert_eq!(tr.uni_bytes(6).len(), uni_before);
}

#[test]
fn has_pending_writes_includes_unflushed_qpack_decoder_bytes() {
    let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096))), GuardTransport::default());
    drv.set_local_qpack_decoder_stream(11);
    assert!(!drv.has_pending_writes());
    seed_decoder_out(&mut drv, b"x-k", b"v");
    assert!(drv.has_pending_writes() && drv.flush_pending(&mut tr).unwrap() > 0 && !drv.has_pending_writes());
    let dec_bytes = tr.uni_bytes(11);
    assert!(dec_bytes.len() >= 2 && dec_bytes[0] == 0x03);
}

#[test]
fn bidi_out_queue_preserves_entries_on_connection_closed_and_resets_on_stream_stopped() {
    let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), GuardTransport { stall_bidi: true, ..Default::default() });
    let (mut enc, mut fs) = (QpackEncoder::new(0, true), Vec::new());
    enc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"t.example"), (b":path", b"/a"), (b"priority", b"u=1")], &mut fs, None);
    let req_wire = mk_frame(H3Frame::Headers { encoded_field_section: &fs });
    for (sid, body) in [(0u64, b"resp-zero".as_slice()), (4, b"resp-four")] {
        drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: sid, data: &req_wire, fin: false }, |_, _| {}).unwrap();
        drv.send_response(&mut tr, sid, &[(b":status", b"200")], Some(body), true).unwrap();
    }
    let queued = drv.buffered_stream_bytes();
    assert!(queued > 0 && drv.has_pending_writes());

    tr.stall_bidi = false;
    tr.fail_bidi_conn = true;
    assert_eq!(drv.flush_pending(&mut tr), Err(H3Error::ConnectionClosed));
    assert_eq!((drv.buffered_stream_bytes(), drv.has_pending_writes()), (queued, true));

    tr.fail_bidi_conn = false;
    tr.fail_bidi_stream_id = Some(0);
    assert_eq!(drv.flush_pending(&mut tr), Err(H3Error::StreamStopped));
    assert_eq!((drv.has_pending_writes(), drv.connection().has_active_stream(0), drv.connection().stream_priority(0)), (false, false, H3Priority::DEFAULT));
    let (b4, fin4) = tr.bidi_bytes(4);
    assert!(fin4 && b4.windows(9).any(|w| w == b"resp-four"));
}

#[test]
fn non_fin_bidi_out_phase_is_bounded() {
    let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_max_concurrent_streams(4))), GuardTransport::default());
    for i in 0..80u64 {
        drv.send_response(&mut tr, i * 4, &[(b":status", b"200")], None, false).unwrap();
    }
    assert!(drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, true).is_ok());
}

#[test]
fn priority_update_promotes_queued_stream_in_bidi_out_queue() {
    let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), GuardTransport { stall_bidi: true, ..Default::default() });
    let ctrl_init = mk_uni(UniStreamType::Control, &[mk_settings(&[]), mk_frame(H3Frame::PriorityUpdateRequest { element_id: 4, priority_field_value: b"u=6" })].concat());
    drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &ctrl_init, fin: false }, |_, _| {}).unwrap();
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], Some(b"stream-0-body"), true).unwrap();
    drv.send_response(&mut tr, 4, &[(b":status", b"200")], Some(b"stream-4-body"), true).unwrap();
    drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &mk_frame(H3Frame::PriorityUpdateRequest { element_id: 4, priority_field_value: b"u=0" }), fin: false }, |_, _| {}).unwrap();
    tr.stall_bidi = false;
    drv.flush_pending(&mut tr).unwrap();
    assert!(!tr.bidi.is_empty() && tr.bidi[0].0 == 4);
}

#[test]
fn process_event_does_not_flush_decoder_after_fatal_uni_error() {
    let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096))), GuardTransport::default());
    drv.set_local_qpack_decoder_stream(11);
    seed_decoder_out(&mut drv, b"x-a", b"b");
    drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &mk_uni(UniStreamType::Control, &mk_settings(&[])), fin: false }, |_, _| {}).unwrap();
    tr.uni.clear();
    drv.connection_mut().reset_request_stream(0);
    assert_eq!(drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 6, data: &mk_uni(UniStreamType::Control, &[]), fin: false }, |_, _| {}), Err(H3Error::DuplicateCriticalStream));
    assert!(tr.uni_bytes(11).is_empty());
}

#[test]
fn peer_max_table_capacity_prevents_ric_wrap_divergence() {
    let mut cli = H3Connection::new_client_established(H3Config::new().with_qpack_max_table_capacity(256));
    cli.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 4 }])).unwrap();
    assert_eq!((cli.encoder().dynamic_table().max_capacity(), cli.encoder().peer_max_table_capacity()), (256, 4096));

    let (mut dec, mut es, mut fs, mut sc) = (QpackDecoder::new(4096, 4), Vec::new(), Vec::new(), QpackScratch::new());
    for i in 0..20u64 {
        es.clear();
        fs.clear();
        let val = format!("v{i:02}");
        let hdrs: &[(&[u8], &[u8])] = &[(b"x-r", val.as_bytes())];
        cli.encoder_mut().encode_field_section_for_stream_into(i * 4, hdrs, &mut fs, Some(&mut es)).unwrap();
        dec.feed_encoder_stream(&es).unwrap();
        assert_eq!(dec.decode_field_section(&fs, &mut sc, 4096).unwrap(), i + 1);
        assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs);
        cli.encoder_mut().apply_decoder_instruction(QpackDecoderInstruction::SectionAck(i * 4)).unwrap();
    }
}

#[test]
fn zero_rtt_qpack_max_table_capacity_requires_exact_equality_when_nonzero() {
    for (remembered, peer, expect_ok) in [(1024u64, 2048u64, false), (1024, 512, false), (1024, 1024, true), (0, 4096, true)] {
        let mut c = H3Connection::new_client_established(H3Config::new());
        c.restore_zero_rtt_settings(PeerSettings::new().with_qpack_max_table_capacity(remembered)).unwrap();
        let wire = mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: peer }]);
        let res = c.feed_control_frame(&wire);
        if expect_ok {
            assert!(res.is_ok());
        } else {
            let e = res.unwrap_err();
            assert_eq!((e, e.h3_error_code()), (H3Error::SettingsError, H3ErrorCode::SettingsError));
        }
    }
}

#[test]
fn server_cancel_push_validates_against_peer_max_push_id() {
    let mut srv = H3Connection::new_established(H3Config::new());
    srv.feed_control_frame(&mk_settings(&[])).unwrap();
    let e1 = srv.feed_control_frame(&mk_frame(H3Frame::CancelPush { push_id: 0 })).unwrap_err();
    assert_eq!((e1, e1.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));
    assert_eq!(srv.feed_control_frame(&mk_frame(H3Frame::MaxPushId { push_id: 3 })).unwrap().0, H3Event::MaxPushId { push_id: 3 });
    let e2 = srv.feed_control_frame(&mk_frame(H3Frame::CancelPush { push_id: 4 })).unwrap_err();
    assert_eq!((e2, e2.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));
    for pid in [3u64, 0] {
        assert_eq!(srv.feed_control_frame(&mk_frame(H3Frame::CancelPush { push_id: pid })).unwrap().0, H3Event::CancelPush { push_id: pid });
    }
}

#[test]
fn quic_lifecycle_rejects_migration_before_one_rtt() {
    let mut lc = QuicLifecycle::new(ZeroRttPolicy::AllowAll);
    let zrtt = QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"1234", scid: b"5678", payload_len: 64, pn_len: 1 };
    for step in 0..3 {
        assert_eq!((lc.on_path_challenge(), lc.on_path_response_migrated()), (Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState)));
        match step {
            0 => {
                lc.on_zero_rtt_packet(&zrtt).unwrap();
                assert_eq!(lc.level(), EncryptionLevel::ZeroRtt);
            }
            1 => {
                lc.on_handshake_alpn(ALPN_H3).unwrap();
                assert_eq!(lc.level(), EncryptionLevel::Handshake);
            }
            _ => {
                lc.confirm_handshake().unwrap();
                assert_eq!(lc.level(), EncryptionLevel::OneRtt);
            }
        }
    }
    lc.on_path_challenge().unwrap();
    lc.on_path_response_migrated().unwrap();
    assert_eq!(lc.migrations_completed(), 1);
}
