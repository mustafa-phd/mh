mod common;
#[cfg(feature = "tokio-quiche")]
#[path = "common/quiche_loopback.rs"]
mod quiche_loopback;

use common::{bidi_stream, mk_hdrs, mk_settings, mk_uni, uni_bytes, MockTransport};
use marbhttp_h3::*;

fn mk_frame(f: H3Frame<'_>) -> Vec<u8> {
    common::mk_frame(&f)
}

#[test]
fn p0_empty_qpack_sections_do_not_leak_stale_headers() {
    // 1. Static + literal encoder/decoder cache: non-empty followed by empty.
    let mut enc = QpackEncoder::new(4096, true);
    let mut dec = QpackDecoder::new(4096, 4);
    let mut scratch = QpackScratch::new();
    let mut wire = Vec::new();

    let req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"secret.example"), (b":path", b"/private"), (b"authorization", b"Bearer top-secret-token")];
    enc.encode_field_section(req, &mut wire, None);
    dec.decode_field_section(&wire, &mut scratch, 4096).unwrap();
    assert_eq!(scratch.len(), 5);

    // Encode empty section: must produce [0x00, 0x00], never stale cached bytes.
    wire.clear();
    enc.encode_field_section(&[], &mut wire, None);
    assert_eq!(wire, &[0x00, 0x00]);

    // Decode empty section into populated scratch: must clear scratch and yield 0 headers.
    dec.decode_field_section(&wire, &mut scratch, 4096).unwrap();
    assert!(scratch.is_empty());

    // 2. Dynamic table path: non-empty dynamic section followed by empty section.
    let mut enc_inst = Vec::new();
    enc.set_max_blocked_streams(4);
    enc.set_max_table_capacity(4096, Some(&mut enc_inst));
    wire.clear();
    enc.encode_field_section_for_stream(0, req, &mut wire, Some(&mut enc_inst));
    dec.feed_encoder_stream(&enc_inst).unwrap();
    dec.decode_field_section(&wire, &mut scratch, 4096).unwrap();
    assert_eq!(scratch.len(), 5);

    enc_inst.clear();
    wire.clear();
    enc.encode_field_section_for_stream(4, &[], &mut wire, Some(&mut enc_inst));
    assert_eq!(wire, &[0x00, 0x00]);
    dec.decode_field_section(&wire, &mut scratch, 4096).unwrap();
    assert!(scratch.is_empty());

    // 3. Large (>256B) section followed by empty section.
    let big_val = [b'x'; 300];
    let big_req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"big.example"), (b":path", b"/"), (b"x-big", &big_val)];
    wire.clear();
    enc.encode_field_section(big_req, &mut wire, None);
    dec.decode_field_section(&wire, &mut scratch, 4096).unwrap();
    assert_eq!(scratch.len(), 5);
    dec.decode_field_section(&[0x00, 0x00], &mut scratch, 4096).unwrap();
    assert!(scratch.is_empty());

    // 4. Immediate empty trailers AND queued empty trailers via poll_unblocked must clear prior scratch.
    let mut srv = H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4));
    let mut cli_enc = QpackEncoder::new(4096, true);
    let mut ei = Vec::new();
    cli_enc.set_max_blocked_streams(4);
    cli_enc.set_max_table_capacity(4096, Some(&mut ei));
    srv.feed_qpack_encoder_stream(&ei).unwrap();
    ei.clear();

    // Non-empty request on stream 0 populates conn.header_scratch().
    let mut req_wire = Vec::new();
    cli_enc.encode_field_section(req, &mut req_wire, None);
    let req_frame = mk_frame(H3Frame::Headers { encoded_field_section: &req_wire });
    let (ev, _) = srv.feed_request_frame(0, &req_frame, false).unwrap();
    assert!(matches!(ev, H3Event::RequestHeaders { stream_id: 0, .. }));
    assert_eq!(srv.header_scratch().len(), 5);

    // Immediate empty trailers on stream 0 must clear header_scratch().
    let empty_trl_frame = mk_frame(H3Frame::Headers { encoded_field_section: &[0x00, 0x00] });
    let (ev_trl, _) = srv.feed_request_frame(0, &empty_trl_frame, true).unwrap();
    assert_eq!(ev_trl, H3Event::Trailers { stream_id: 0 });
    assert!(srv.header_scratch().is_empty());

    // Stream 4: blocked dynamic headers (RIC=1) followed by queued empty trailers [0x00, 0x00].
    let mut blocked_hdrs = Vec::new();
    cli_enc.encode_field_section_for_stream(4, req, &mut blocked_hdrs, Some(&mut ei));
    let blocked_hdr_frame = mk_frame(H3Frame::Headers { encoded_field_section: &blocked_hdrs });
    let (ev_b1, _) = srv.feed_request_frame(4, &blocked_hdr_frame, false).unwrap();
    assert_eq!(ev_b1, H3Event::HeadersBlocked { stream_id: 4 });
    let (ev_b2, _) = srv.feed_request_frame(4, &empty_trl_frame, true).unwrap();
    assert_eq!(ev_b2, H3Event::HeadersBlocked { stream_id: 4 });
    assert_eq!(srv.qpack().blocked_stream_count(), 1);

    // Feed dynamic encoder instructions and drain poll_unblocked.
    srv.feed_qpack_encoder_stream(&ei).unwrap();
    let ev1 = srv.poll_unblocked().unwrap().unwrap();
    assert!(matches!(ev1, H3Event::RequestHeaders { stream_id: 4, .. }));
    assert_eq!(srv.header_scratch().len(), 5);
    let ev2 = srv.poll_unblocked().unwrap().unwrap();
    assert_eq!(ev2, H3Event::Trailers { stream_id: 4 });
    assert!(srv.header_scratch().is_empty());
}

#[test]
fn p1_server_head_and_connect_methods_do_not_leak_past_200_cap() {
    let mut srv = H3Connection::new_established(H3Config::new());
    let mut enc = QpackEncoder::new(0, true);

    // >250 sequential HEAD requests + 200 responses with content-length and no body.
    let mut head_fs = Vec::new();
    enc.encode_field_section(&[(b":method", b"HEAD"), (b":scheme", b"https"), (b":authority", b"head.example"), (b":path", b"/resource")], &mut head_fs, None);
    let head_frame = mk_frame(H3Frame::Headers { encoded_field_section: &head_fs });
    let mut out = Vec::new();
    for i in 0..250u64 {
        let sid = i * 4;
        srv.feed_request_frame(sid, &head_frame, true).unwrap();
        out.clear();
        srv.encode_headers(sid, &[(b":status", b"200"), (b"content-length", b"12345")], &mut out, None).unwrap();
    }

    // >250 sequential CONNECT requests + 200 responses + stream FIN.
    let mut conn_fs = Vec::new();
    enc.encode_field_section(&[(b":method", b"CONNECT"), (b":authority", b"tunnel.example:443")], &mut conn_fs, None);
    let conn_frame = mk_frame(H3Frame::Headers { encoded_field_section: &conn_fs });
    let data_fin = mk_frame(H3Frame::Data { payload: b"" });
    for i in 250..500u64 {
        let sid = i * 4;
        srv.feed_request_frame(sid, &conn_frame, false).unwrap();
        out.clear();
        srv.encode_headers(sid, &[(b":status", b"200")], &mut out, None).unwrap();
        srv.feed_request_frame(sid, &data_fin, true).unwrap();
    }
}

#[test]
fn p1_quic_lifecycle_rejects_replayed_initial_during_path_migration_and_1rtt() {
    let init_hdr = QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: b"12345678", scid: b"87654321", token: b"retry-token", payload_len: 1200, pn_len: 2 };
    let mut lc = QuicLifecycle::new(ZeroRttPolicy::Disabled);
    lc.on_client_initial(1200, &init_hdr).unwrap();
    lc.on_handshake_alpn(ALPN_H3).unwrap();
    lc.confirm_handshake().unwrap();

    // At 1-RTT / confirmed handshake, replayed Initial must be rejected.
    assert_eq!(lc.on_client_initial(1200, &init_hdr), Err(H3Error::InvalidEncryptionState));
    assert_eq!(lc.on_client_initial_with_verified_token(1200, &init_hdr, true), Err(H3Error::InvalidEncryptionState));

    // During active path migration, replayed Initial must NOT bypass anti-amplification.
    lc.on_path_challenge().unwrap();
    lc.record_received_bytes(100);
    assert_eq!(lc.on_client_initial_with_verified_token(1200, &init_hdr, true), Err(H3Error::InvalidEncryptionState));
    // 3x amplification budget (300 bytes) still enforced.
    assert!(lc.record_sent_bytes(300).is_ok());
    assert_eq!(lc.record_sent_bytes(1), Err(H3Error::AntiAmplificationLimit));
    lc.on_path_response_migrated().unwrap();
    assert!(lc.record_sent_bytes(10_000).is_ok());
}

#[test]
fn p1_connect_2xx_rejects_content_length_inbound_and_outbound() {
    let mut enc = QpackEncoder::new(0, true);

    // Outbound server 200 OK with content-length on CONNECT stream must be rejected.
    let mut srv = H3Connection::new_established(H3Config::new());
    let mut conn_fs = Vec::new();
    enc.encode_field_section(&[(b":method", b"CONNECT"), (b":authority", b"proxy.example:443")], &mut conn_fs, None);
    let conn_frame = mk_frame(H3Frame::Headers { encoded_field_section: &conn_fs });
    srv.feed_request_frame(0, &conn_frame, false).unwrap();
    let mut out = Vec::new();
    assert_eq!(srv.encode_headers(0, &[(b":status", b"200"), (b"content-length", b"5")], &mut out, None), Err(H3Error::HeaderSecurity(SecureError::UnexpectedBody)));
    // Non-2xx (403) with content-length on CONNECT is allowed.
    assert!(srv.encode_headers(0, &[(b":status", b"403"), (b"content-length", b"5")], &mut out, None).is_ok());

    // Inbound client 200 OK with content-length on CONNECT stream must be rejected.
    let mut cli = H3Connection::new_client_established(H3Config::new());
    cli.register_request_method(0, RequestMethod::Connect);
    let mut resp_fs = Vec::new();
    enc.encode_field_section(&[(b":status", b"200"), (b"content-length", b"5")], &mut resp_fs, None);
    let resp_frame = mk_frame(H3Frame::Headers { encoded_field_section: &resp_fs });
    assert_eq!(cli.feed_request_frame(0, &resp_frame, false), Err(H3Error::HeaderSecurity(SecureError::UnexpectedBody)));
}

#[test]
fn p1_push_promise_enforces_safe_cacheable_and_no_body_inbound_and_outbound() {
    let mut enc = QpackEncoder::new(0, true);

    // Outbound server push promise validation.
    let mut srv = H3Connection::new_established(H3Config::new());
    srv.feed_control_frame(&mk_settings(&[])).unwrap();
    srv.feed_control_frame(&mk_frame(H3Frame::MaxPushId { push_id: 10 })).unwrap();
    let mut req_fs = Vec::new();
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"push.example"), (b":path", b"/")], &mut req_fs, None);
    srv.feed_request_frame(0, &mk_frame(H3Frame::Headers { encoded_field_section: &req_fs }), false).unwrap();

    let mut out = Vec::new();
    for bad_method in [b"POST".as_slice(), b"PUT", b"DELETE", b"OPTIONS", b"CONNECT"] {
        out.clear();
        let headers: &[(&[u8], &[u8])] = &[(b":method", bad_method), (b":scheme", b"https"), (b":authority", b"push.example"), (b":path", b"/pushed")];
        assert!(srv.encode_push_promise(0, 0, headers, &mut out, None).is_err());
    }
    // GET with content-length must be rejected.
    out.clear();
    assert_eq!(
        srv.encode_push_promise(0, 0, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"push.example"), (b":path", b"/pushed"), (b"content-length", b"42"),], &mut out, None,),
        Err(H3Error::HeaderSecurity(SecureError::UnexpectedBody))
    );
    // GET without content-length must succeed.
    out.clear();
    assert!(srv.encode_push_promise(0, 0, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"push.example"), (b":path", b"/pushed"),], &mut out, None,).is_ok());

    // Inbound client push promise validation.
    let mut cli = H3Connection::new_client_established(H3Config::new());
    let mut tmp = Vec::new();
    cli.encode_max_push_id(10, &mut tmp).unwrap();
    let mut bad_pp_fs = Vec::new();
    enc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"push.example"), (b":path", b"/bad")], &mut bad_pp_fs, None);
    let bad_pp_frame = mk_frame(H3Frame::PushPromise { push_id: 0, encoded_field_section: &bad_pp_fs });
    assert_eq!(cli.feed_request_frame(0, &bad_pp_frame, false), Err(H3Error::InvalidPseudoHeader));

    let mut cl_pp_fs = Vec::new();
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"push.example"), (b":path", b"/cl"), (b"content-length", b"10")], &mut cl_pp_fs, None);
    let cl_pp_frame = mk_frame(H3Frame::PushPromise { push_id: 1, encoded_field_section: &cl_pp_fs });
    assert_eq!(cli.feed_request_frame(0, &cl_pp_frame, false), Err(H3Error::HeaderSecurity(SecureError::UnexpectedBody)));
}

#[test]
fn p1_graceful_goaway_accounts_for_blocked_streams() {
    let mut srv = H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4));
    let mut enc = QpackEncoder::new(4096, true);
    let mut ei = Vec::new();
    enc.set_max_blocked_streams(4);
    enc.set_max_table_capacity(4096, Some(&mut ei));
    srv.feed_qpack_encoder_stream(&ei).unwrap();
    ei.clear();

    let mut fs = Vec::new();
    enc.encode_field_section_for_stream(4, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"goaway.example"), (b":path", b"/blocked"), (b"x-dyn", b"val")], &mut fs, Some(&mut ei));
    let f = mk_frame(H3Frame::Headers { encoded_field_section: &fs });
    srv.feed_request_frame(4, &f, true).unwrap();
    assert_eq!(srv.qpack().blocked_stream_count(), 1);

    // Must NOT report drained while stream 4 is blocked.
    let mut ga = Vec::new();
    srv.encode_goaway(8, &mut ga).unwrap();
    assert!(!srv.is_drained());

    // Explicit GOAWAY with lower ID (4) while stream 8 is blocked: unblocking stream 8
    // must be rejected with IdError.
    let mut srv2 = H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4));
    let mut enc2 = QpackEncoder::new(4096, true);
    let mut ei2 = Vec::new();
    enc2.set_max_blocked_streams(4);
    enc2.set_max_table_capacity(4096, Some(&mut ei2));
    srv2.feed_qpack_encoder_stream(&ei2).unwrap();
    ei2.clear();

    let mut fs8 = Vec::new();
    enc2.encode_field_section_for_stream(8, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"goaway.example"), (b":path", b"/eight"), (b"x-dyn2", b"val2")], &mut fs8, Some(&mut ei2));
    srv2.feed_request_frame(8, &mk_frame(H3Frame::Headers { encoded_field_section: &fs8 }), true).unwrap();
    let mut ga2 = Vec::new();
    srv2.encode_goaway(4, &mut ga2).unwrap();
    srv2.feed_qpack_encoder_stream(&ei2).unwrap();
    assert_eq!(srv2.poll_unblocked().unwrap(), Err(H3Error::RequestRejected));
}

#[test]
fn p1_transport_qpack_in_flight_section_ack_after_stream_stop_keeps_conn_alive() {
    let mut cli_conn = H3Connection::new_client_established(H3Config::new().with_qpack_max_table_capacity(4096));
    cli_conn.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 4 }])).unwrap();
    let mut drv = H3TransportDriver::new(cli_conn);
    let mut tr = MockTransport::default();
    drv.set_local_qpack_encoder_stream(6);

    let req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ack.example"), (b":path", b"/test"), (b"x-dyn-ack", b"some-value")];
    drv.send_request(&mut tr, 0, req, None, false).unwrap();
    assert!(drv.connection().encoder().has_tracked_sections());

    // Peer sends reset on stream 0 while its SectionAck(0) is already in flight.
    drv.process_event(&mut tr, TransportEvent::BidiStreamReset { stream_id: 0, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}).unwrap();

    // Now the peer's in-flight SectionAck(0) arrives on QPACK decoder stream (uni stream 11).
    let mut dec_inst = Vec::new();
    encode_decoder_instruction(QpackDecoderInstruction::SectionAck(0), &mut dec_inst);
    let uni_dec = mk_uni(UniStreamType::QpackDecoder, &dec_inst);
    drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 11, data: &uni_dec, fin: false }, |_, _| {}).unwrap();
    assert!(tr.closed.is_empty());
    assert!(!drv.connection().encoder().has_tracked_sections());
}

#[test]
fn p1_transport_aggregate_buffer_caps_and_partial_data_and_cancel_push() {
    // 1. Large send_data respects max_total_buffered_bytes when transport is stalled.
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_max_total_buffered_bytes(128)));
    let mut tr = MockTransport { stall_bidi: true, ..Default::default() };
    let mut enc = QpackEncoder::new(0, true);
    let mut fs = Vec::new();
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"buf.example"), (b":path", b"/")], &mut fs, None);
    drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &mk_frame(H3Frame::Headers { encoded_field_section: &fs }), fin: true }, |_, _| {}).unwrap();
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();
    assert_eq!(drv.send_data(&mut tr, 0, &[b'a'; 256], true), Err(H3Error::FrameTooLarge));

    // 2. send_data_partial must NOT re-queue stopped stream.
    let mut drv2 = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut tr2 = MockTransport::default();
    drv2.process_event(&mut tr2, TransportEvent::BidiStreamData { stream_id: 0, data: &mk_frame(H3Frame::Headers { encoded_field_section: &fs }), fin: true }, |_, _| {}).unwrap();
    drv2.send_response(&mut tr2, 0, &[(b":status", b"200")], None, false).unwrap();
    tr2.fail_bidi_stream_id = Some(0);
    assert_eq!(drv2.send_data_partial(&mut tr2, 0, b"hello", true), Err(H3Error::StreamStopped));
    assert!(!drv2.has_pending_writes());

    // 3. Inbound push stream buffering respects max_total_buffered_bytes, and CANCEL_PUSH cleans it.
    let mut cli_conn = H3Connection::new_client_established(H3Config::new().with_max_total_buffered_bytes(64));
    let mut tmp = Vec::new();
    cli_conn.encode_max_push_id(10, &mut tmp).unwrap();
    let mut drv3 = H3TransportDriver::new(cli_conn);
    let mut tr3 = MockTransport::default();
    let mut push_chunk = Vec::new();
    encode_varint_vec(0x01, &mut push_chunk).unwrap(); // Push stream type
    encode_varint_vec(0, &mut push_chunk).unwrap(); // push_id = 0
                                                    // Incomplete DATA frame header promising 100 bytes, with 30 bytes payload.
    encode_varint_vec(0x00, &mut push_chunk).unwrap();
    encode_varint_vec(100, &mut push_chunk).unwrap();
    push_chunk.extend_from_slice(&[b'p'; 30]);
    drv3.process_event(&mut tr3, TransportEvent::UniStreamData { stream_id: 3, data: &push_chunk, fin: false }, |_, _| {}).unwrap();
    // Adding 50 more bytes exceeds the 64-byte aggregate cap.
    assert_eq!(drv3.process_event(&mut tr3, TransportEvent::UniStreamData { stream_id: 3, data: &[b'q'; 50], fin: false }, |_, _| {},), Err(H3Error::FrameTooLarge));
    // Outbound CANCEL_PUSH cleans up buffered push stream state.
    drv3.set_local_control_stream(2);
    drv3.send_cancel_push(&mut tr3, 0).unwrap();
    assert_eq!(drv3.buffered_stream_bytes(), 0);
}

#[test]
fn p1_webtransport_bidi_local_open_inbound_reply_and_fin_defer() {
    let mut cli_conn = H3Connection::new_client_established(H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(true).with_enable_h3_datagram(true));
    cli_conn
        .feed_control_frame(&mk_settings(&[
            H3Setting { id: H3SettingId::EnableConnectProtocol, value: 1 },
            H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 4 },
            H3Setting { id: H3SettingId::H3Datagram, value: 1 },
        ]))
        .unwrap();
    cli_conn.register_webtransport_session(0).unwrap();
    let mut drv = H3TransportDriver::new(cli_conn);
    let mut tr = MockTransport { stall_bidi: true, ..Default::default() };

    // Open locally initiated WT bidi stream 4 with fin=true while stalled:
    // FIN must NOT be prematurely marked delivered before flush_pending.
    drv.open_webtransport_bidi_stream(&mut tr, 4, 0).unwrap();
    drv.send_webtransport_bidi_data(&mut tr, 4, b"ping", true).unwrap();
    assert!(drv.has_pending_writes());
    assert!(!tr.fin_delivered);

    // Unstall and flush: FIN is now delivered.
    tr.stall_bidi = false;
    drv.flush_pending(&mut tr).unwrap();
    assert!(tr.fin_delivered);

    // Peer replies on locally opened WT bidi stream 4: must dispatch WebTransportBidiData!
    let mut got_reply = None;
    drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 4, data: b"pong", fin: true }, |ev, _| {
        if let H3Event::WebTransportBidiData { stream_id, session_id, data, fin } = ev {
            got_reply = Some((stream_id, session_id, data.to_vec(), fin));
        }
    })
    .unwrap();
    assert_eq!(got_reply, Some((4, 0, b"pong".to_vec(), true)));
}

#[test]
fn p1_webtransport_zero_max_sessions_pending_cap_and_large_capsule() {
    // 1. webtransport_max_sessions == 0 enforces zero allowed active sessions.
    let mut conn = H3Connection::new_established(H3Config::new().with_enable_connect_protocol(true).with_webtransport_max_sessions(0));
    assert_eq!(conn.register_webtransport_session(0), Err(H3Error::MaxConcurrentStreamsExceeded));

    // 2. Client pending WebTransport CONNECT sessions are capped.
    let mut cli = H3Connection::new_client_established(H3Config::new().with_enable_connect_protocol(true).with_webtransport_max_sessions(2));
    cli.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 2 }])).unwrap();
    let wt_req: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/session")];
    let mut out = Vec::new();
    for i in 0..2u64 {
        out.clear();
        cli.encode_headers(i * 4, wt_req, &mut out, None).unwrap();
    }
    out.clear();
    assert_eq!(cli.encode_headers(8, wt_req, &mut out, None), Err(H3Error::MaxConcurrentStreamsExceeded));

    // 3. Large (>256B) send_capsule roundtrips cleanly (reusing transport buffer).
    let mut cli2 = H3Connection::new_client_established(H3Config::new().with_enable_connect_protocol(true).with_webtransport_max_sessions(4));
    cli2.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 4 }])).unwrap();
    let mut drv = H3TransportDriver::new(cli2);
    let mut tr = MockTransport::default();
    drv.send_request(&mut tr, 0, wt_req, None, false).unwrap();
    let mut enc = QpackEncoder::new(0, true);
    let mut resp_fs = Vec::new();
    enc.encode_field_section(&[(b":status", b"200")], &mut resp_fs, None);
    let resp_frame = mk_frame(H3Frame::Headers { encoded_field_section: &resp_fs });
    drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &resp_frame, fin: false }, |_, _| {}).unwrap();
    tr.bidi.clear();
    let payload = vec![b'A'; 512];
    let cap = Capsule::CloseWebTransportSession { error_code: 7, message: &payload };
    drv.send_capsule(&mut tr, 0, &cap, false).unwrap();
    drv.send_capsule(&mut tr, 0, &cap, true).unwrap();
    let (wire, fin) = bidi_stream(&tr.bidi, 0);
    assert!(fin);
    let (f1, n1) = parse_h3_frame(&wire, 4096).unwrap();
    let H3Frame::Data { payload: p1 } = f1 else { panic!("expected DATA frame") };
    let (c1, _) = decode_capsule(p1, 4096).unwrap();
    assert_eq!(c1, cap);
    assert!(n1 < wire.len());
}

#[test]
fn p1_extended_connect_wt_settings_gating_and_options_star() {
    // Peer advertises ONLY WebTransport settings (not ENABLE_CONNECT_PROTOCOL):
    // outbound :protocol=webtransport is allowed, :protocol=websocket is rejected.
    let mut cli = H3Connection::new_client_established(H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(true));
    cli.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 4 }])).unwrap();
    let wt_req: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt")];
    let ws_req: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example"), (b":path", b"/ws")];
    let mut out = Vec::new();
    assert!(cli.encode_headers(0, wt_req, &mut out, None).is_ok());
    out.clear();
    assert_eq!(cli.encode_headers(4, ws_req, &mut out, None), Err(H3Error::InvalidPseudoHeader));

    // OPTIONS * single-pass validation on server.
    let mut srv = H3Connection::new_established(H3Config::new());
    let mut enc = QpackEncoder::new(0, true);
    let mut fs = Vec::new();
    enc.encode_field_section(&[(b":method", b"OPTIONS"), (b":scheme", b"https"), (b":authority", b"opt.example"), (b":path", b"*")], &mut fs, None);
    let opt_frame = mk_frame(H3Frame::Headers { encoded_field_section: &fs });
    let (ev, _) = srv.feed_request_frame(0, &opt_frame, true).unwrap();
    assert!(matches!(ev, H3Event::RequestHeaders { stream_id: 0, .. }));
    assert_eq!(srv.header_scratch().len(), 4);
}

#[test]
fn p1_qpack_encoder_framed_stream_cache_and_mru_order() {
    // 1. Dynamic encoder framed + stream_id cache hits track refs and decode identically.
    let mut enc = QpackEncoder::new(4096, true);
    let mut dec = QpackDecoder::new(4096, 0);
    let mut scratch = QpackScratch::new();
    let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"content-type", b"application/json"), (b"x-req", b"abc12345")];
    let (mut fs, mut enc_stream) = (Vec::new(), Vec::new());
    enc.encode_field_section_for_stream(0, hdrs, &mut fs, Some(&mut enc_stream));
    dec.feed_encoder_stream(&enc_stream).unwrap();
    let ric0 = dec.decode_field_section(&fs, &mut scratch, 65_536).unwrap();
    assert!(ric0 > 0);
    enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(0)).unwrap();
    assert_eq!(enc.unacked_section_count(), 0);
    assert_eq!(enc.known_received_count(), ric0);

    // Repeat on streams 4, 8, 12 — should hit DynSecSlot and still track section refs!
    for sid in [4u64, 8, 12] {
        fs.clear();
        enc_stream.clear();
        enc.encode_field_section_for_stream(sid, hdrs, &mut fs, Some(&mut enc_stream));
        assert!(enc_stream.is_empty());
        let ric = dec.decode_field_section(&fs, &mut scratch, 65_536).unwrap();
        assert_eq!(ric, ric0);
        assert_eq!(scratch.len(), hdrs.len());
    }
    assert_eq!(enc.unacked_section_count(), 3);
    for sid in [4u64, 8, 12] {
        enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(sid)).unwrap();
    }
    assert_eq!(enc.unacked_section_count(), 0);

    // 2. Multi-template static-only encoder rotates 3 templates cleanly via MRU index array.
    let mut senc = QpackEncoder::new(0, true);
    let t1: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.example"), (b":path", b"/one")];
    let t2: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"b.example"), (b":path", b"/two"), (b"x-k", b"v2")];
    let t3: &[(&[u8], &[u8])] = &[(b":method", b"PUT"), (b":scheme", b"https"), (b":authority", b"c.example"), (b":path", b"/three"), (b"x-k", b"v3"), (b"x-m", b"m3")];
    for _ in 0..4 {
        for tmpl in [t1, t2, t3] {
            fs.clear();
            senc.encode_field_section(tmpl, &mut fs, None);
            dec.decode_field_section(&fs, &mut scratch, 65_536).unwrap();
            assert_eq!(scratch.len(), tmpl.len());
            for (i, &(k, v)) in tmpl.iter().enumerate() {
                assert_eq!(scratch.get(i), Some((k, v)));
            }
        }
    }
}

#[test]
fn p1_qpack_decoder_warm_dyn_single_pass_wide_and_mixed_resume() {
    let sec_cfg = SecureConfig::new().with_require_authority_or_host(true);
    let mut enc = QpackEncoder::new(4096, true);
    let mut dec = QpackDecoder::new(4096, 0);
    let mut scratch = QpackScratch::new();

    // 1. Warm dynamic request with >16 headers (24 headers) + 24B+ repeated block cache.
    let mut wide_owned: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (b":method".to_vec(), b"POST".to_vec()),
        (b":scheme".to_vec(), b"https".to_vec()),
        (b":authority".to_vec(), b"wide.example.com".to_vec()),
        (b":path".to_vec(), b"/v1/wide/resource".to_vec()),
        (b"content-length".to_vec(), b"128".to_vec()),
    ];
    for i in 0..19 {
        wide_owned.push((format!("x-hdr-{i:02}").into_bytes(), format!("val-{i:02}-payload").into_bytes()));
    }
    let wide_refs: Vec<(&[u8], &[u8])> = wide_owned.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    let (mut fs, mut enc_stream) = (Vec::new(), Vec::new());
    enc.encode_field_section(&wide_refs, &mut fs, Some(&mut enc_stream));
    dec.feed_encoder_stream(&enc_stream).unwrap();
    assert!(fs.len() >= 24, "expected 24B+ dynamic block, got {}B", fs.len());
    for _ in 0..3 {
        let ric = dec.decode_field_section(&fs, &mut scratch, 65_536).unwrap();
        assert!(ric > 0);
        assert_eq!(scratch.len(), 24);
        let head = validate_h3_request(&scratch, &sec_cfg).unwrap();
        assert_eq!(head.header_count, 24);
        assert_eq!(head.content_length, Some(128));
    }

    // 2. Mixed dynamic-indexed + literal headers resume cleanly without restarting from byte 0.
    let mut mixed_enc = QpackEncoder::new(4096, true);
    let mut mixed_dec = QpackDecoder::new(4096, 0);
    let seed: &[(&[u8], &[u8])] = &[(b":authority", b"mix.example.com"), (b"x-dyn-a", b"dyn-val-a")];
    let (mut mfs, mut mes) = (Vec::new(), Vec::new());
    mixed_enc.encode_field_section(seed, &mut mfs, Some(&mut mes));
    mixed_dec.feed_encoder_stream(&mes).unwrap();
    let mixed: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"mix.example.com"), (b":path", b"/mixed/path"), (b"x-dyn-a", b"dyn-val-a"), (b"x-lit-only", b"not-in-dynamic-table")];
    mfs.clear();
    mixed_enc.encode_field_section(mixed, &mut mfs, None);
    let ric = mixed_dec.decode_field_section(&mfs, &mut scratch, 65_536).unwrap();
    assert!(ric > 0);
    assert_eq!(scratch.len(), mixed.len());
    for (i, &(k, v)) in mixed.iter().enumerate() {
        assert_eq!(scratch.get(i), Some((k, v)));
    }
    let head = validate_h3_request(&scratch, &sec_cfg).unwrap();
    assert_eq!(head.header_count, mixed.len());

    // 3. Static-literal >16 headers (22 headers) resumes cleanly.
    let mut s_enc = QpackEncoder::new(0, true);
    let mut s_fs = Vec::new();
    s_enc.encode_field_section(&wide_refs[..22], &mut s_fs, None);
    dec.decode_field_section(&s_fs, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), 22);
    assert_eq!(validate_h3_request(&scratch, &sec_cfg).unwrap().header_count, 22);
}

#[test]
fn p1_h3_concurrent_streams_direct_registry_and_inplace_streaming() {
    // 1. Concurrent streams >8 (including direct-mapped slot collisions: 0 vs 32, 4 vs 36, etc.).
    let mut srv = H3Connection::new_established(H3Config::new());
    let mut enc = QpackEncoder::new(0, true);
    let mut fs = Vec::new();
    enc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"c.example"), (b":path", b"/up"), (b"content-length", b"16")], &mut fs, None);
    let hdr_frame = mk_frame(H3Frame::Headers { encoded_field_section: &fs });
    let data_frame = mk_frame(H3Frame::Data { payload: &[b'z'; 16] });

    for i in 0..12u64 {
        let sid = i * 4;
        let (ev, _) = srv.feed_request_frame(sid, &hdr_frame, false).unwrap();
        assert!(matches!(ev, H3Event::RequestHeaders { stream_id, fin: false, .. } if stream_id == sid));
        assert!(srv.has_active_stream(sid));
    }
    assert_eq!(srv.active_stream_count(), 12);

    // Close in reverse order (overflow slots first, then direct-mapped slots).
    for i in (0..12u64).rev() {
        let sid = i * 4;
        let (ev, _) = srv.feed_request_frame(sid, &data_frame, true).unwrap();
        assert!(matches!(ev, H3Event::Data { stream_id, data, fin: true } if stream_id == sid && data.len() == 16));
        assert!(!srv.has_active_stream(sid));
    }
    assert_eq!(srv.active_stream_count(), 0);

    // 2. Streaming 16 KiB DATA frame in 1 KiB chunks through H3TransportDriver (in-place mutation).
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut tr = MockTransport::default();
    let mut big_fs = Vec::new();
    enc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"s.example"), (b":path", b"/stream"), (b"content-length", b"16384")], &mut big_fs, None);
    let mut wire = mk_frame(H3Frame::Headers { encoded_field_section: &big_fs });
    let payload = vec![b'x'; 16_384];
    wire.extend_from_slice(&mk_frame(H3Frame::Data { payload: &payload }));

    let (mut got_bytes, mut got_fin) = (0usize, false);
    for (idx, chunk) in wire.chunks(1024).enumerate() {
        let is_last = (idx + 1) * 1024 >= wire.len();
        drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: chunk, fin: is_last }, |ev, _| {
            if let H3Event::Data { data, fin, .. } = ev {
                got_bytes += data.len();
                got_fin |= fin;
            }
        })
        .unwrap();
    }
    assert_eq!(got_bytes, 16_384);
    assert!(got_fin);
    assert_eq!(drv.buffered_stream_bytes(), 0);
    assert_eq!(drv.connection().active_stream_count(), 0);
}

#[test]
fn p2_webtransport_inbound_and_outbound_control_capsules() {
    let wt_cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(true).with_enable_h3_datagram(true);
    let mut srv = H3TransportDriver::new(H3Connection::new_established(wt_cfg));
    let mut tr = MockTransport::default();
    let mut enc = QpackEncoder::new(0, true);
    let mut req_fs = Vec::new();
    enc.encode_field_section(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt")], &mut req_fs, None);
    let req_frame = mk_frame(H3Frame::Headers { encoded_field_section: &req_fs });
    srv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req_frame, fin: false }, |_, _| {}).unwrap();
    srv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();
    assert!(srv.connection().is_webtransport_session(0));
    assert!(!srv.connection().is_webtransport_session_draining(0));

    // Feed DRAIN_WEBTRANSPORT_SESSION split across two chunks.
    let mut drain_cap = Vec::new();
    encode_capsule(&Capsule::DrainWebTransportSession, &mut drain_cap).unwrap();
    let drain_frame = mk_frame(H3Frame::Data { payload: &drain_cap });
    let mut saw_drain = false;
    let mid = drain_frame.len() - 1;
    srv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &drain_frame[..mid], fin: false }, |ev, _| {
        if matches!(ev, H3Event::WebTransportSessionDrain { session_id: 0 }) {
            saw_drain = true;
        }
    })
    .unwrap();
    assert!(!saw_drain);
    srv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &drain_frame[mid..], fin: false }, |ev, c| {
        if matches!(ev, H3Event::WebTransportSessionDrain { session_id: 0 }) {
            saw_drain = true;
            assert!(c.is_webtransport_session_draining(0));
        }
    })
    .unwrap();
    assert!(saw_drain);
    assert!(srv.connection().is_webtransport_session_draining(0));

    // Feed CLOSE_WEBTRANSPORT_SESSION and verify structured event + session state removal.
    let mut close_cap = Vec::new();
    encode_capsule(&Capsule::CloseWebTransportSession { error_code: 42, message: b"bye" }, &mut close_cap).unwrap();
    let close_frame = mk_frame(H3Frame::Data { payload: &close_cap });
    let mut saw_close = None;
    srv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &close_frame, fin: false }, |ev, c| {
        if let H3Event::WebTransportSessionClose { session_id, error_code, message } = ev {
            saw_close = Some((session_id, error_code, message.to_vec()));
            assert!(!c.is_webtransport_session(0));
        }
    })
    .unwrap();
    assert_eq!(saw_close, Some((0, 42, b"bye".to_vec())));
    assert!(!srv.connection().is_webtransport_session(0));
    assert!(!srv.connection().is_webtransport_session_draining(0));

    // Outbound send_capsule updates session draining and closed states.
    let mut srv2 = H3TransportDriver::new(H3Connection::new_established(wt_cfg));
    srv2.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req_frame, fin: false }, |_, _| {}).unwrap();
    srv2.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();
    srv2.send_capsule(&mut tr, 0, &Capsule::DrainWebTransportSession, false).unwrap();
    assert!(srv2.connection().is_webtransport_session(0));
    assert!(srv2.connection().is_webtransport_session_draining(0));
    srv2.send_capsule(&mut tr, 0, &Capsule::CloseWebTransportSession { error_code: 9, message: b"done" }, true).unwrap();
    assert!(!srv2.connection().is_webtransport_session(0));
    assert!(!srv2.connection().is_webtransport_session_draining(0));
}

#[test]
fn p2_client_goaway_push_id_and_is_drained_push_and_webtransport() {
    // 1. Client GOAWAY final uses highest received push ID + 1 and waits for active push streams.
    let mut cli = H3Connection::new_client_established(H3Config::new());
    let mut out = Vec::new();
    cli.encode_max_push_id(10, &mut out).unwrap();

    // Receive PUSH_PROMISE(push_id = 3) on stream 0.
    let mut enc = QpackEncoder::new(0, true);
    let mut pp_fs = Vec::new();
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"p.example"), (b":path", b"/asset")], &mut pp_fs, None);
    let pp_frame = mk_frame(H3Frame::PushPromise { push_id: 3, encoded_field_section: &pp_fs });
    let (ev, _) = cli.feed_request_frame(0, &pp_frame, false).unwrap();
    assert!(matches!(ev, H3Event::PushPromise { push_id: 3, .. }));
    assert_eq!(cli.max_received_push_id(), Some(3));
    assert_eq!(cli.next_goaway_push_id(), 4);

    // Bind push uni stream 7 with push_id = 5.
    let mut pid_buf = [0u8; 8];
    let n = encode_varint(5, &mut pid_buf).unwrap();
    assert_eq!(cli.bind_push_stream(7, &pid_buf[..n]).unwrap(), (5, n));
    assert_eq!(cli.max_received_push_id(), Some(5));
    assert_eq!(cli.next_goaway_push_id(), 6);

    // Send Phase-2 graceful GOAWAY on client: must encode push ID 6 (NOT 0).
    out.clear();
    cli.encode_graceful_goaway_final(&mut out).unwrap();
    let (goaway_frame, _) = parse_h3_frame(&out, 1024).unwrap();
    assert_eq!(goaway_frame, H3Frame::GoAway { id: 6 });

    // Not drained while push stream 7 is still open!
    assert!(!cli.is_drained());
    let mut resp_fs = Vec::new();
    enc.encode_field_section(&[(b":status", b"200")], &mut resp_fs, None);
    let resp_frame = mk_frame(H3Frame::Headers { encoded_field_section: &resp_fs });
    cli.feed_push_frame(7, &resp_frame, true).unwrap();
    assert!(cli.is_drained());

    // 2. is_drained() waits for active WebTransport sessions to close.
    let mut srv = H3Connection::new_established(H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(true));
    srv.register_webtransport_session(0).unwrap();
    out.clear();
    srv.encode_graceful_goaway_final(&mut out).unwrap();
    assert!(!srv.is_drained());
    srv.close_webtransport_session(0);
    assert!(srv.is_drained());
}

#[test]
fn p2_stop_sending_preserves_readable_half_for_early_error_response() {
    let mut cli = H3TransportDriver::new(H3Connection::new_client_established(H3Config::new()));
    let mut tr = MockTransport::default();
    let req: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"up.example"), (b":path", b"/upload"), (b"content-length", b"1024")];
    cli.send_request(&mut tr, 0, req, Some(&[b'a'; 64]), false).unwrap();

    // Server sends STOP_SENDING because payload is rejected early (e.g. 413).
    let mut saw_stop = None;
    cli.process_event(&mut tr, TransportEvent::BidiStreamStopSending { stream_id: 0, error_code: H3ErrorCode::NoError }, |ev, _| {
        if let H3Event::StreamStopSending { stream_id, error_code } = ev {
            saw_stop = Some((stream_id, error_code));
        }
    })
    .unwrap();
    assert_eq!(saw_stop, Some((0, H3ErrorCode::NoError)));

    // Client's readable half MUST remain intact so it receives the 413 response + body.
    let mut enc = QpackEncoder::new(0, true);
    let mut resp_fs = Vec::new();
    enc.encode_field_section(&[(b":status", b"413"), (b"content-length", b"9")], &mut resp_fs, None);
    let mut resp_wire = mk_frame(H3Frame::Headers { encoded_field_section: &resp_fs });
    resp_wire.extend_from_slice(&mk_frame(H3Frame::Data { payload: b"too large" }));
    let (mut got_status, mut got_body, mut got_fin) = (0u16, Vec::new(), false);
    cli.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &resp_wire, fin: true }, |ev, _| match ev {
        H3Event::Response { head, .. } => got_status = head.status,
        H3Event::Data { data, fin, .. } => {
            got_body.extend_from_slice(data);
            got_fin = fin;
        }
        _ => {}
    })
    .unwrap();
    assert_eq!(got_status, 413);
    assert_eq!(got_body, b"too large");
    assert!(got_fin);
}

#[cfg(feature = "tokio-quiche")]
#[test]
fn tokio_quiche_loopback_handshake_streams_datagrams_and_close() {
    use marbhttp_h3::{QuicTransport, TokioQuicheTransport};
    use quiche_loopback::QuicheLoopback;

    let mut pair = QuicheLoopback::new(false);
    let h3_cfg = H3Config::new().with_enable_h3_datagram(true).with_enable_connect_protocol(true).with_enable_webtransport(true).with_webtransport_max_sessions(4);
    let mut cdrv = H3TransportDriver::new(H3Connection::new_client(h3_cfg));
    let mut sdrv = H3TransportDriver::new(H3Connection::new(h3_cfg));
    let mut scratch = [0u8; 4096];

    // Pre-handshake checks: Debug, accessors, stream error classification, empty scratch rejection
    {
        let mut ctr = TokioQuicheTransport::new(&mut pair.client);
        let dbg = format!("{ctr:?}");
        assert!(dbg.contains("TokioQuicheTransport") && dbg.contains("is_established"));
        assert!(!ctr.connection().is_established());
        assert!(!ctr.connection_mut().is_closed());
        assert!(ctr.is_stream_error(&tokio_quiche::quiche::Error::StreamStopped(0)));
        assert!(ctr.is_stream_error(&tokio_quiche::quiche::Error::StreamReset(0)));
        assert!(ctr.is_stream_error(&tokio_quiche::quiche::Error::InvalidStreamState(0)));
        assert!(!ctr.is_stream_error(&tokio_quiche::quiche::Error::Done));
        assert_eq!(ctr.poll_datagrams(&mut cdrv, &mut [], |_, _| {}), Err(H3Error::BufferTooSmall));
        assert_eq!(ctr.poll_readable(&mut cdrv, &mut [], |_, _| {}), Err(H3Error::BufferTooSmall));
    }

    // Complete real TLS 1.3 handshake in memory & sync_lifecycle on both peers
    pair.handshake();
    {
        let mut ctr = TokioQuicheTransport::new(&mut pair.client);
        ctr.sync_lifecycle(&mut cdrv).unwrap();
        assert!(cdrv.connection().lifecycle().alpn_h3_negotiated());
        assert!(cdrv.connection().lifecycle().handshake_confirmed());
        assert!(ctr.max_datagram_size().is_some());
    }
    {
        let mut str_tr = TokioQuicheTransport::new(&mut pair.server);
        str_tr.sync_lifecycle(&mut sdrv).unwrap();
        assert!(sdrv.connection().lifecycle().alpn_h3_negotiated());
        assert!(sdrv.connection().lifecycle().handshake_confirmed());
    }

    // 1. Non-empty send_uni_stream (Control + SETTINGS) and poll_readable delivery
    {
        let mut ctr = TokioQuicheTransport::new(&mut pair.client);
        assert!(cdrv.open_local_control_stream(&mut ctr, 2).unwrap() > 0);
    }
    {
        let mut str_tr = TokioQuicheTransport::new(&mut pair.server);
        assert!(sdrv.open_local_control_stream(&mut str_tr, 3).unwrap() > 0);
    }
    pair.exchange();
    {
        let mut str_tr = TokioQuicheTransport::new(&mut pair.server);
        str_tr.poll_readable(&mut sdrv, &mut scratch, |_, _| {}).unwrap();
        assert!(sdrv.connection().h3_datagram_enabled());
    }
    {
        let mut ctr = TokioQuicheTransport::new(&mut pair.client);
        ctr.poll_readable(&mut cdrv, &mut scratch, |_, _| {}).unwrap();
        assert!(cdrv.connection().h3_datagram_enabled());
    }

    // 2. Non-empty send_bidi_stream + send_bidi_fin + poll_readable roundtrip
    {
        let mut ctr = TokioQuicheTransport::new(&mut pair.client);
        let req = [(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"loop.example"), (b":path", b"/echo")];
        assert!(cdrv.send_request(&mut ctr, 0, &req, Some(b"hello-quiche"), false).unwrap() > 0);
        assert!(ctr.stream_capacity(0).is_some());
        assert_eq!(ctr.send_bidi_fin(0), Ok(true));
    }
    pair.exchange();
    let (mut got_req_path, mut got_req_body, mut got_req_fin) = (Vec::new(), Vec::new(), false);
    {
        let mut str_tr = TokioQuicheTransport::new(&mut pair.server);
        str_tr
            .poll_readable(&mut sdrv, &mut scratch, |ev, c| match ev {
                H3Event::RequestHeaders { stream_id: 0, head, fin, .. } => {
                    got_req_path = head.path(c.header_scratch()).unwrap().to_vec();
                    got_req_fin |= fin;
                }
                H3Event::Data { stream_id: 0, data, fin } => {
                    got_req_body.extend_from_slice(data);
                    got_req_fin |= fin;
                }
                _ => {}
            })
            .unwrap();
        assert_eq!((got_req_path.as_slice(), got_req_body.as_slice(), got_req_fin), (b"/echo".as_slice(), b"hello-quiche".as_slice(), true));
        assert!(sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200")], Some(b"pong"), true).unwrap() > 0);
    }
    pair.exchange();
    let (mut got_status, mut got_resp_body) = (0u16, Vec::new());
    {
        let mut ctr = TokioQuicheTransport::new(&mut pair.client);
        ctr.poll_readable(&mut cdrv, &mut scratch, |ev, _| match ev {
            H3Event::Response { stream_id: 0, head, .. } => got_status = head.status,
            H3Event::Data { stream_id: 0, data, .. } => got_resp_body.extend_from_slice(data),
            _ => {}
        })
        .unwrap();
        assert_eq!((got_status, got_resp_body.as_slice()), (200, b"pong".as_slice()));
    }

    // 3. Non-empty send_uni_stream_fin & send_uni_fin on unknown uni streams (GREASE 0x21)
    {
        let mut ctr = TokioQuicheTransport::new(&mut pair.client);
        assert!(ctr.send_uni_stream_fin(6, &[0x21, 0xaa, 0xbb], true).unwrap() == 3);
        assert!(ctr.send_uni_stream(10, &[0x21, 0xcc]).unwrap() == 2);
        assert_eq!(ctr.send_uni_fin(10), Ok(true));
    }
    pair.exchange();
    {
        let mut str_tr = TokioQuicheTransport::new(&mut pair.server);
        str_tr.poll_readable(&mut sdrv, &mut scratch, |_, _| {}).unwrap();
        assert_eq!(sdrv.tracked_uni_stream_count(), 0);
    }

    // 4. send_datagram + poll_datagrams (BufferTooShort then Ok(len))
    {
        let mut ctr = TokioQuicheTransport::new(&mut pair.client);
        assert!(cdrv.send_datagram(&mut ctr, 0, b"too-big-for-1b").unwrap() > 0);
    }
    pair.exchange();
    {
        let mut str_tr = TokioQuicheTransport::new(&mut pair.server);
        let mut tiny = [0u8; 1];
        assert_eq!(str_tr.poll_datagrams(&mut sdrv, &mut tiny, |_, _| {}), Err(H3Error::BufferTooSmall));
    }
    {
        let mut ctr = TokioQuicheTransport::new(&mut pair.client);
        assert!(cdrv.send_datagram(&mut ctr, 0, b"dgram-payload").unwrap() > 0);
    }
    pair.exchange();
    {
        let mut str_tr = TokioQuicheTransport::new(&mut pair.server);
        let mut got_dg = Vec::new();
        str_tr
            .poll_datagrams(&mut sdrv, &mut scratch, |ev, _| {
                if let H3Event::Datagram { stream_id: 0, payload } = ev {
                    got_dg = payload.to_vec();
                }
            })
            .unwrap();
        assert_eq!(got_dg, b"dgram-payload");
    }

    // 5. poll_readable: StreamReset, StreamStopped, and single-stream error isolation
    {
        let mut ctr = TokioQuicheTransport::new(&mut pair.client);
        let req = [(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"loop.example"), (b":path", b"/rst")];
        // Stream 4: server will stop_sending -> client sees StreamStopped
        cdrv.send_request(&mut ctr, 4, &req, None, false).unwrap();
        // Stream 16: client will reset_stream -> server sees StreamReset via poll_readable
        cdrv.send_request(&mut ctr, 16, &req, None, false).unwrap();
        // Stream 8: malformed request (missing :scheme) -> server isolates stream error without failing sibling stream 12
        let bad_hdr = mk_hdrs(&[(b":method", b"GET"), (b":authority", b"loop.example"), (b":path", b"/bad")]);
        ctr.send_bidi_stream(8, &bad_hdr, true).unwrap();
        // Stream 12: healthy sibling request
        cdrv.send_request(&mut ctr, 12, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"loop.example"), (b":path", b"/ok")], None, true).unwrap();
    }
    pair.exchange();
    {
        let mut str_tr = TokioQuicheTransport::new(&mut pair.server);
        let mut saw_12 = false;
        str_tr
            .poll_readable(&mut sdrv, &mut scratch, |ev, _| {
                if matches!(ev, H3Event::RequestHeaders { stream_id: 12, .. }) {
                    saw_12 = true;
                }
            })
            .unwrap();
        assert!(saw_12, "healthy sibling stream 12 must succeed despite malformed stream 8");
        // Server stops reading on stream 4 -> client observes StreamStopped on write
        str_tr.stop_sending(4, H3ErrorCode::RequestCancelled).unwrap();
    }
    pair.exchange();
    {
        let mut ctr = TokioQuicheTransport::new(&mut pair.client);
        assert_eq!(cdrv.send_data(&mut ctr, 4, b"after-stop", false), Err(H3Error::StreamStopped));
        // Client resets stream 16 -> server observes StreamReset via poll_readable
        ctr.reset_stream(16, H3ErrorCode::RequestCancelled).unwrap();
    }
    pair.exchange();
    {
        let mut str_tr = TokioQuicheTransport::new(&mut pair.server);
        let mut saw_reset = false;
        str_tr
            .poll_readable(&mut sdrv, &mut scratch, |ev, _| {
                if matches!(ev, H3Event::StreamReset { stream_id: 16, .. }) {
                    saw_reset = true;
                }
            })
            .unwrap();
        assert!(saw_reset, "server must observe StreamReset on stream 16");
    }

    // 6. close_connection -> peer_error close propagation via sync_lifecycle
    {
        let mut ctr = TokioQuicheTransport::new(&mut pair.client);
        ctr.close_connection(H3ErrorCode::NoError, b"bye").unwrap();
    }
    pair.exchange();
    {
        let mut str_tr = TokioQuicheTransport::new(&mut pair.server);
        str_tr.sync_lifecycle(&mut sdrv).unwrap();
        assert!(sdrv.connection().lifecycle().is_closed());
    }
}

#[cfg(feature = "tokio-quiche")]
#[test]
fn tokio_quiche_loopback_zero_rtt_early_data_and_disabled_rejection() {
    use marbhttp_h3::{QuicTransport, TokioQuicheTransport};
    use quiche_loopback::{make_client_config, make_server_config, QuicheLoopback};

    // Initial connection with early data enabled to obtain a TLS 1.3 session ticket.
    let mut ccfg = make_client_config(true);
    let mut scfg = make_server_config(true);
    let mut seed = QuicheLoopback::with_configs(&mut ccfg, &mut scfg, None);
    seed.handshake();
    let ticket = seed.client.session().expect("session ticket must be issued").to_vec();

    let get_req_wire = mk_hdrs(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"0rtt.example"), (b":path", b"/early")]);

    // Case A: Server enables ZeroRttPolicy::RejectNonIdempotent -> sync_lifecycle accepts 0-RTT and delivers safe GET.
    {
        let mut pair = QuicheLoopback::with_configs(&mut ccfg, &mut scfg, Some(&ticket));
        assert!(pair.pump_c2s() > 0, "client must emit Initial ClientHello");
        assert!(pair.client.is_in_early_data(), "client must enter 0-RTT early data with session ticket");
        {
            let mut ctr = TokioQuicheTransport::new(&mut pair.client);
            assert_eq!(ctr.send_bidi_stream(0, &get_req_wire, true), Ok(get_req_wire.len()));
        }
        // Pump 0-RTT packet from client->server (handshake NOT yet complete on server).
        assert!(pair.pump_c2s() > 0);
        let mut sdrv = H3TransportDriver::new(H3Connection::new(H3Config::new().with_zero_rtt_policy(ZeroRttPolicy::RejectNonIdempotent)));
        let mut scratch = [0u8; 2048];
        let mut saw_0rtt_get = false;
        {
            let mut str_tr = TokioQuicheTransport::new(&mut pair.server);
            str_tr
                .poll_readable(&mut sdrv, &mut scratch, |ev, _| {
                    if matches!(ev, H3Event::RequestHeaders { stream_id: 0, level: EncryptionLevel::ZeroRtt, .. }) {
                        saw_0rtt_get = true;
                    }
                })
                .unwrap();
        }
        assert!(sdrv.connection().lifecycle().zero_rtt_accepted());
        assert!(saw_0rtt_get, "safe GET on 0-RTT must be delivered under RejectNonIdempotent");
    }

    // Case B: Server configures ZeroRttPolicy::Disabled -> poll_readable rejects early-data bidi stream without closing connection.
    {
        let mut pair = QuicheLoopback::with_configs(&mut ccfg, &mut scfg, Some(&ticket));
        assert!(pair.pump_c2s() > 0);
        assert!(pair.client.is_in_early_data());
        {
            let mut ctr = TokioQuicheTransport::new(&mut pair.client);
            assert_eq!(ctr.send_bidi_stream(0, &get_req_wire, true), Ok(get_req_wire.len()));
        }
        assert!(pair.pump_c2s() > 0);
        let mut sdrv = H3TransportDriver::new(H3Connection::new(H3Config::new().with_zero_rtt_policy(ZeroRttPolicy::Disabled)));
        let mut scratch = [0u8; 2048];
        let mut delivered = 0usize;
        {
            let mut str_tr = TokioQuicheTransport::new(&mut pair.server);
            str_tr.poll_readable(&mut sdrv, &mut scratch, |_, _| delivered += 1).unwrap();
        }
        assert_eq!(delivered, 0, "0-RTT request must be rejected when ZeroRttPolicy::Disabled");
        assert!(!sdrv.connection().lifecycle().is_closed());
    }
}

#[test]
fn flush_pending_drains_healthy_bidi_and_uni_streams_past_dead_streams() {
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(4);
    let mut drv = H3TransportDriver::new(H3Connection::new_established(cfg));
    let mut tr = MockTransport::default();

    // Establish WT session on stream 0 so we can also open outbound uni streams (3, 7).
    let mut enc = QpackEncoder::new(0, true);
    let mut wt_fs = Vec::new();
    enc.encode_field_section(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/live")], &mut wt_fs, None);
    let wt_req = mk_frame(H3Frame::Headers { encoded_field_section: &wt_fs });
    drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &wt_req, fin: false }, |_, _| {}).unwrap();
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();

    // Queue pending outbound writes on 2 bidi streams (4 = dead, 8 = healthy) and 2 uni streams (3 = dead, 7 = healthy).
    let mut get_fs = Vec::new();
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"live.example"), (b":path", b"/")], &mut get_fs, None);
    let get_req = mk_frame(H3Frame::Headers { encoded_field_section: &get_fs });
    drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 4, data: &get_req, fin: true }, |_, _| {}).unwrap();
    drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 8, data: &get_req, fin: true }, |_, _| {}).unwrap();

    tr.stall_bidi = true;
    tr.stall_uni = true;
    drv.send_response(&mut tr, 4, &[(b":status", b"200")], Some(b"dead-bidi"), true).unwrap();
    drv.send_response(&mut tr, 8, &[(b":status", b"200")], Some(b"healthy-bidi"), true).unwrap();
    drv.open_webtransport_uni_stream(&mut tr, 3, 0).unwrap();
    drv.send_webtransport_uni_data(&mut tr, 3, b"dead-uni", true).unwrap();
    drv.open_webtransport_uni_stream(&mut tr, 7, 0).unwrap();
    drv.send_webtransport_uni_data(&mut tr, 7, b"healthy-uni", true).unwrap();
    assert!(drv.has_pending_writes());

    // Unstall, inject persistent Conn errors on bidi 4 and uni 3.
    tr.stall_bidi = false;
    tr.stall_uni = false;
    tr.fail_bidi_err = Some((4, common::MockErr::Conn));
    tr.fail_uni_err = Some((3, common::MockErr::Conn));

    // First flush_pending returns the transport error from dead streams, YET healthy bidi 8 and uni 7 MUST drain!
    assert_eq!(drv.flush_pending(&mut tr), Err(H3Error::ConnectionClosed));
    assert!(tr.bidi.iter().any(|(id, _, fin)| *id == 8 && *fin), "healthy bidi stream 8 must drain despite dead bidi 4");
    assert!(tr.uni.iter().any(|(id, data)| *id == 7 && data.windows(11).any(|w| w == b"healthy-uni")), "healthy uni stream 7 must drain despite dead uni 3");

    // Second flush_pending hits the bounded retry cap (MAX_OUT_ERR_RETRIES = 2) and evicts dead streams 4 and 3.
    assert_eq!(drv.flush_pending(&mut tr), Err(H3Error::ConnectionClosed));
    assert!(!drv.has_pending_writes(), "dead bidi and uni streams must be evicted after bounded retries");
    assert_eq!(drv.flush_pending(&mut tr), Ok(0));
}

#[test]
fn p1_partial_fresh_write_followed_by_non_stream_error_queues_unsent_tail() {
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut tr = MockTransport { bidi_chunk_limit: Some(4), fail_bidi_after_calls: Some((1, common::MockErr::Conn)), ..Default::default() };

    // First send_bidi_stream call writes 4 bytes; second call fails with non-stream Conn error.
    let payload = b"hello-partial-write-tail-preservation";
    assert_eq!(drv.send_response(&mut tr, 0, &[(b":status", b"200")], Some(payload), true), Err(H3Error::ConnectionClosed));
    assert!(drv.has_pending_writes(), "unsent tail after partial fresh write must be queued for retry");
    assert!(drv.buffered_stream_bytes() > 0);

    // Recover transport and flush pending writes; stream 0 must deliver the complete, uncorrupted response.
    tr.fail_bidi_after_calls = None;
    tr.bidi_chunk_limit = None;
    drv.flush_pending(&mut tr).unwrap();
    assert!(!drv.has_pending_writes());

    let (wire, fin) = tr.bidi.iter().filter(|(id, _, _)| *id == 0).fold((Vec::new(), false), |(mut buf, f), (_, d, df)| {
        buf.extend_from_slice(d);
        (buf, f || *df)
    });
    assert!(fin, "fin must be delivered after flushing queued tail");

    // Feed reassembled wire into a client H3Connection to prove framing integrity.
    let mut cli = H3Connection::new_client_established(H3Config::new());
    cli.encode_headers(0, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"t.example"), (b":path", b"/")], &mut Vec::new(), None).unwrap();
    let (mut pos, mut got_status, mut got_body, mut got_fin) = (0usize, 0u16, Vec::new(), false);
    while pos < wire.len() {
        let (_, flen) = parse_h3_frame(&wire[pos..], 65_536).unwrap();
        let (ev, n) = cli.feed_request_frame(0, &wire[pos..pos + flen], fin && pos + flen == wire.len()).unwrap();
        pos += n;
        match ev {
            H3Event::Response { head, fin: ef, .. } => {
                got_status = head.status;
                got_fin |= ef;
            }
            H3Event::Data { data, fin: ef, .. } => {
                got_body.extend_from_slice(data);
                got_fin |= ef;
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }
    assert_eq!((got_status, got_body.as_slice(), got_fin), (200, payload.as_slice(), true));
}

#[test]
fn invalid_response_headers_with_priority_do_not_mutate_stream_priority() {
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut tr = MockTransport::default();
    let initial = H3Priority { urgency: 5, incremental: false };
    drv.set_stream_priority(0, initial);

    let bad_resp: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"priority", b"u=1, i"), (b"connection", b"keep-alive")];
    assert!(drv.send_response(&mut tr, 0, bad_resp, None, true).is_err());
    assert_eq!(drv.connection().stream_priority(0), initial);

    let bad_resp_modes: &[(&[u8], &[u8], IndexingMode)] =
        &[(b":status", b"200", IndexingMode::Indexed), (b"priority", b"u=0, i", IndexingMode::WithoutIndexing), (b"transfer-encoding", b"chunked", IndexingMode::Indexed)];
    assert!(drv.send_response_with_modes(&mut tr, 0, bad_resp_modes, None, true).is_err());
    assert_eq!(drv.connection().stream_priority(0), initial);

    let good_resp: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"priority", b"u=1, i")];
    drv.send_response(&mut tr, 0, good_resp, None, false).unwrap();
    assert_eq!(drv.connection().stream_priority(0), H3Priority { urgency: 1, incremental: true });
}

#[test]
fn stream_registry_slow_displaced_and_method_table_lru_and_out_stream_bounded_id_set() {
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_max_concurrent_streams(128)));
    let mut tr = MockTransport::default();
    let req_wire = mk_hdrs(&[(b":method", b"HEAD"), (b":scheme", b"https"), (b":authority", b"lru.example"), (b":path", b"/check")]);
    let resp: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"content-length", b"1024")];

    for i in 0..220u64 {
        let sid = i * 4;
        drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: sid, data: &req_wire, fin: true }, |_, _| {}).unwrap();
        drv.send_response(&mut tr, sid, resp, None, true).unwrap();
        assert_eq!(drv.send_response(&mut tr, sid, resp, None, true), Err(H3Error::FrameUnexpected));
    }
    assert_eq!(drv.connection().active_stream_count(), 0);
}

#[test]
fn out_stream_table_server_wt_bidi_no_collision_after_client_finish() {
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(4);
    let mut drv = H3TransportDriver::new(H3Connection::new_established(cfg));
    let mut tr = MockTransport::default();

    // Establish WebTransport session on client stream 12.
    let wt_req = mk_hdrs(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/s")]);
    drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 12, data: &wt_req, fin: false }, |_, _| {}).unwrap();
    drv.send_response(&mut tr, 12, &[(b":status", b"200")], None, false).unwrap();

    // Finish client bidi streams 0, 4, 8 (4*k).
    let get_req = mk_hdrs(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/")]);
    for k in 0..3u64 {
        let csid = k * 4;
        drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: csid, data: &get_req, fin: true }, |_, _| {}).unwrap();
        drv.send_response(&mut tr, csid, &[(b":status", b"200")], Some(b"ok"), true).unwrap();
    }

    // Open server-initiated WebTransport bidi streams 1, 5, 9 (4*k + 1) -> must NOT collide with finished 4*k!
    for k in 0..3u64 {
        let ssid = k * 4 + 1;
        drv.open_webtransport_bidi_stream(&mut tr, ssid, 12).unwrap();
        drv.send_webtransport_bidi_data(&mut tr, ssid, b"wt-srv", true).unwrap();
    }

    // Resetting server WT stream 1 must NOT evict finished client stream 0 from OutStreamTable.
    drv.reset_stream(&mut tr, 1, H3ErrorCode::RequestCancelled).unwrap();
    assert_eq!(drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, true), Err(H3Error::FrameUnexpected));
}

#[test]
fn driver_goaway_modes_and_local_stream_getters() {
    let mut sdrv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut cdrv = H3TransportDriver::new(H3Connection::new_client_established(H3Config::new()));
    let (mut str_tr, mut ctr) = (MockTransport::default(), MockTransport::default());

    assert_eq!((sdrv.local_control_stream_id(), sdrv.local_qpack_encoder_stream_id(), sdrv.local_qpack_decoder_stream_id()), (None, None, None));
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    sdrv.set_local_qpack_encoder_stream(7);
    sdrv.set_local_qpack_decoder_stream(11);
    assert_eq!((sdrv.local_control_stream_id(), sdrv.local_qpack_encoder_stream_id(), sdrv.local_qpack_decoder_stream_id()), (Some(3), Some(7), Some(11)));

    // send_graceful_goaway_initial + send_graceful_goaway_final
    let req = mk_hdrs(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"goaway.example"), (b":path", b"/")]);
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req, fin: true }, |_, _| {}).unwrap();
    sdrv.send_graceful_goaway_initial(&mut str_tr).unwrap();
    sdrv.send_graceful_goaway_final(&mut str_tr).unwrap();

    let ctrl_wire = uni_bytes(&str_tr.uni, 3);
    let mut goaway_ids = Vec::new();
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 3, data: &ctrl_wire, fin: false }, |ev, _| {
        if let H3Event::GoAway { id } = ev {
            goaway_ids.push(id);
        }
    })
    .unwrap();
    assert_eq!(goaway_ids, vec![MAX_CLIENT_BIDI_STREAM_ID, 4]);

    // send_headers_with_modes + send_trailers_with_modes roundtrip
    let hdr_modes: &[(&[u8], &[u8], IndexingMode)] = &[(b":status", b"200", IndexingMode::Indexed), (b"x-secret", b"v", IndexingMode::NeverIndexed)];
    let trl_modes: &[(&[u8], &[u8], IndexingMode)] = &[(b"x-trl", b"done", IndexingMode::WithoutIndexing)];
    sdrv.send_headers_with_modes(&mut str_tr, 0, hdr_modes, false).unwrap();
    sdrv.send_trailers_with_modes(&mut str_tr, 0, trl_modes).unwrap();
    let (resp_wire, resp_fin) = bidi_stream(&str_tr.bidi, 0);
    assert!(resp_fin);
    let (mut saw_resp, mut saw_trl) = (false, false);
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &resp_wire, fin: resp_fin }, |ev, _| match ev {
        H3Event::Response { stream_id: 0, head, .. } if head.status == 200 => saw_resp = true,
        H3Event::Trailers { stream_id: 0 } => saw_trl = true,
        _ => {}
    })
    .unwrap();
    assert!(saw_resp && saw_trl);
}
