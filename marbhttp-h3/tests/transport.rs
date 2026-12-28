mod common;
#[cfg(feature = "tokio-quiche")]
#[path = "common/quiche_loopback.rs"]
mod quiche_loopback;
#[path = "common/wt.rs"]
mod wt;

use common::{
    bidi_stream, cli, cli_cfg, drv_tr, feed_bidi, feed_bidi_ok, feed_uni, feed_uni_ok, mk_data, mk_frame, mk_hdrs, mk_hdrs_raw, mk_req, mk_settings, mk_uni, req4, setting, srv, srv_cfg, uni_bytes, MockErr, MockTransport,
};
use marbhttp_h3::*;
use wt::{open_wt_session, setup_driver_pair, wt_cfg, wt_req_hdrs as wt_req};

#[cfg(feature = "tokio-quiche")]
struct LoopbackH3 {
    pair: quiche_loopback::QuicheLoopback,
    c: H3TransportDriver,
    s: H3TransportDriver,
}
#[cfg(feature = "tokio-quiche")]
impl LoopbackH3 {
    fn new(cfg: H3Config, with_qpack: bool) -> Self {
        let mut pair = quiche_loopback::QuicheLoopback::new(false);
        pair.handshake();
        let (mut c, mut s) = (H3TransportDriver::new(H3Connection::new_client(cfg)), H3TransportDriver::new(H3Connection::new(cfg)));
        let init_side = |conn: &mut tokio_quiche::quic::QuicheConnection, drv: &mut H3TransportDriver, ctrl: u64, enc: u64, dec: u64| {
            let mut tr = TokioQuicheTransport::new(conn);
            tr.sync_lifecycle(drv).unwrap();
            drv.open_local_control_stream(&mut tr, ctrl).unwrap();
            if with_qpack {
                drv.set_local_qpack_encoder_stream(enc);
                drv.set_local_qpack_decoder_stream(dec);
            }
        };
        init_side(&mut pair.client, &mut c, 2, 6, 10);
        init_side(&mut pair.server, &mut s, 3, 7, 11);
        let mut h = Self { pair, c, s };
        h.x_poll_s(|_, _| {}).unwrap();
        h.poll_c(|_, _| {}).unwrap();
        h
    }
    fn c_tr(&mut self) -> TokioQuicheTransport<'_> {
        TokioQuicheTransport::new(&mut self.pair.client)
    }
    fn s_tr(&mut self) -> TokioQuicheTransport<'_> {
        TokioQuicheTransport::new(&mut self.pair.server)
    }
    fn c_req(&mut self, sid: u64, hdrs: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> {
        self.c.send_request(&mut TokioQuicheTransport::new(&mut self.pair.client), sid, hdrs, body, fin)
    }
    fn s_resp(&mut self, sid: u64, hdrs: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> {
        self.s.send_response(&mut TokioQuicheTransport::new(&mut self.pair.server), sid, hdrs, body, fin)
    }
    fn poll_c(&mut self, f: impl FnMut(H3Event<'_>, &H3Connection)) -> Result<(), H3Error> {
        poll_q(&mut self.pair.client, &mut self.c, f)
    }
    fn poll_s(&mut self, f: impl FnMut(H3Event<'_>, &H3Connection)) -> Result<(), H3Error> {
        poll_q(&mut self.pair.server, &mut self.s, f)
    }
    fn x_poll_s(&mut self, f: impl FnMut(H3Event<'_>, &H3Connection)) -> Result<(), H3Error> {
        self.pair.exchange();
        self.poll_s(f)
    }
    fn x_poll_c(&mut self, f: impl FnMut(H3Event<'_>, &H3Connection)) -> Result<(), H3Error> {
        self.pair.exchange();
        self.poll_c(f)
    }
}

#[test]
fn p0_empty_qpack_sections_do_not_leak_stale_headers() {
    let (mut enc, mut dec, mut scratch, mut wire) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 4), QpackScratch::new(), Vec::new());
    let req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"secret.example"), (b":path", b"/private"), (b"authorization", b"Bearer top-secret-token")];
    enc.encode_field_section(req, &mut wire, None);
    dec.decode_field_section(&wire, &mut scratch, 4096).unwrap();
    assert_eq!(scratch.len(), 5);
    wire.clear();
    enc.encode_field_section(&[], &mut wire, None);
    assert_eq!(wire, &[0x00, 0x00]);
    dec.decode_field_section(&wire, &mut scratch, 4096).unwrap();
    assert!(scratch.is_empty());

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

    let big_val = [b'x'; 300];
    let big_req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"big.example"), (b":path", b"/"), (b"x-big", &big_val)];
    wire.clear();
    enc.encode_field_section(big_req, &mut wire, None);
    dec.decode_field_section(&wire, &mut scratch, 4096).unwrap();
    assert_eq!(scratch.len(), 5);
    dec.decode_field_section(&[0x00, 0x00], &mut scratch, 4096).unwrap();
    assert!(scratch.is_empty());

    let mut s = srv_cfg(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4));
    let (mut cli_enc, mut ei) = (QpackEncoder::new(4096, true), Vec::new());
    cli_enc.set_max_blocked_streams(4);
    cli_enc.set_max_table_capacity(4096, Some(&mut ei));
    s.feed_qpack_encoder_stream(&ei).unwrap();
    ei.clear();
    let mut req_wire = Vec::new();
    cli_enc.encode_field_section(req, &mut req_wire, None);
    let req_frame = mk_hdrs_raw(&req_wire);
    let (ev, _) = s.feed_request_frame(0, &req_frame, false).unwrap();
    assert!(matches!(ev, H3Event::RequestHeaders { stream_id: 0, .. }));
    assert_eq!(s.header_scratch().len(), 5);
    let empty_trl_frame = mk_hdrs_raw(&[0x00, 0x00]);
    assert_eq!(s.feed_request_frame(0, &empty_trl_frame, true).unwrap().0, H3Event::Trailers { stream_id: 0 });
    assert!(s.header_scratch().is_empty());

    let mut blocked_hdrs = Vec::new();
    cli_enc.encode_field_section_for_stream(4, req, &mut blocked_hdrs, Some(&mut ei));
    assert_eq!(s.feed_request_frame(4, &mk_hdrs_raw(&blocked_hdrs), false).unwrap().0, H3Event::HeadersBlocked { stream_id: 4 });
    assert_eq!(s.feed_request_frame(4, &empty_trl_frame, true).unwrap().0, H3Event::HeadersBlocked { stream_id: 4 });
    assert_eq!(s.qpack().blocked_stream_count(), 1);
    s.feed_qpack_encoder_stream(&ei).unwrap();
    assert!(matches!(s.poll_unblocked().unwrap().unwrap(), H3Event::RequestHeaders { stream_id: 4, .. }));
    assert_eq!(s.header_scratch().len(), 5);
    assert_eq!(s.poll_unblocked().unwrap().unwrap(), H3Event::Trailers { stream_id: 4 });
    assert!(s.header_scratch().is_empty());
}

#[test]
fn p1_server_head_and_connect_methods_do_not_leak_past_200_cap() {
    let (mut s, head_frame, conn_frame, data_fin, mut out) =
        (srv(), mk_req(b"HEAD", b"head.example", b"/resource"), mk_hdrs(&[(b":method", b"CONNECT"), (b":authority", b"tunnel.example:443")]), mk_data(b""), Vec::new());
    for i in 0..250u64 {
        let sid = i * 4;
        s.feed_request_frame(sid, &head_frame, true).unwrap();
        out.clear();
        s.encode_headers(sid, &[(b":status", b"200"), (b"content-length", b"12345")], &mut out, None).unwrap();
    }
    for i in 250..500u64 {
        let sid = i * 4;
        s.feed_request_frame(sid, &conn_frame, false).unwrap();
        out.clear();
        s.encode_headers(sid, &[(b":status", b"200")], &mut out, None).unwrap();
        s.feed_request_frame(sid, &data_fin, true).unwrap();
    }
}

#[test]
fn p1_quic_lifecycle_rejects_replayed_initial_during_path_migration_and_1rtt() {
    let init_hdr = QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: b"12345678", scid: b"87654321", token: b"retry-token", payload_len: 1200, pn_len: 2 };
    let mut lc = QuicLifecycle::new(ZeroRttPolicy::Disabled);
    lc.on_client_initial(1200, &init_hdr).unwrap();
    lc.on_handshake_alpn(ALPN_H3).unwrap();
    lc.confirm_handshake().unwrap();
    assert_eq!(lc.on_client_initial(1200, &init_hdr), Err(H3Error::InvalidEncryptionState));
    assert_eq!(lc.on_client_initial_with_verified_token(1200, &init_hdr, true), Err(H3Error::InvalidEncryptionState));
    lc.on_path_challenge().unwrap();
    lc.record_received_bytes(100);
    assert_eq!(lc.on_client_initial_with_verified_token(1200, &init_hdr, true), Err(H3Error::InvalidEncryptionState));
    assert!(lc.record_sent_bytes(300).is_ok());
    assert_eq!(lc.record_sent_bytes(1), Err(H3Error::AntiAmplificationLimit));
    lc.on_path_response_migrated().unwrap();
    assert!(lc.record_sent_bytes(10_000).is_ok());
}

#[test]
fn p1_connect_2xx_rejects_content_length_inbound_and_outbound() {
    let (mut s, mut out) = (srv(), Vec::new());
    s.feed_request_frame(0, &mk_hdrs(&[(b":method", b"CONNECT"), (b":authority", b"proxy.example:443")]), false).unwrap();
    assert_eq!(s.encode_headers(0, &[(b":status", b"200"), (b"content-length", b"5")], &mut out, None), Err(H3Error::HeaderSecurity(SecureError::UnexpectedBody)));
    assert!(s.encode_headers(0, &[(b":status", b"403"), (b"content-length", b"5")], &mut out, None).is_ok());
    let mut c = cli();
    c.register_request_method(0, RequestMethod::Connect);
    assert_eq!(c.feed_request_frame(0, &mk_hdrs(&[(b":status", b"200"), (b"content-length", b"5")]), false), Err(H3Error::HeaderSecurity(SecureError::UnexpectedBody)));
}

#[test]
fn p1_push_promise_enforces_safe_cacheable_and_no_body_inbound_and_outbound() {
    let (mut enc, mut s, mut out) = (QpackEncoder::new(0, true), srv(), Vec::new());
    s.feed_control_frame(&mk_settings(&[])).unwrap();
    s.feed_control_frame(&mk_frame(&H3Frame::MaxPushId { push_id: 10 })).unwrap();
    s.feed_request_frame(0, &mk_req(b"GET", b"push.example", b"/"), false).unwrap();
    for bad in [b"POST".as_slice(), b"PUT", b"DELETE", b"OPTIONS", b"CONNECT"] {
        out.clear();
        assert_eq!(s.encode_push_promise(0, 0, &req4(bad, b"push.example", b"/pushed"), &mut out, None), Err(H3Error::InvalidPseudoHeader));
    }
    out.clear();
    assert_eq!(
        s.encode_push_promise(0, 0, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"push.example"), (b":path", b"/pushed"), (b"content-length", b"42")], &mut out, None),
        Err(H3Error::HeaderSecurity(SecureError::UnexpectedBody))
    );
    out.clear();
    assert!(s.encode_push_promise(0, 0, &req4(b"GET", b"push.example", b"/pushed"), &mut out, None).is_ok());
    let (mut c, mut tmp, mut bad_fs, mut cl_fs) = (cli(), Vec::new(), Vec::new(), Vec::new());
    c.encode_max_push_id(10, &mut tmp).unwrap();
    enc.encode_field_section(&req4(b"POST", b"push.example", b"/bad"), &mut bad_fs, None);
    assert_eq!(c.feed_request_frame(0, &mk_frame(&H3Frame::PushPromise { push_id: 0, encoded_field_section: &bad_fs }), false), Err(H3Error::InvalidPseudoHeader));
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"push.example"), (b":path", b"/cl"), (b"content-length", b"10")], &mut cl_fs, None);
    assert_eq!(c.feed_request_frame(0, &mk_frame(&H3Frame::PushPromise { push_id: 1, encoded_field_section: &cl_fs }), false), Err(H3Error::HeaderSecurity(SecureError::UnexpectedBody)));
}

#[test]
fn p1_graceful_goaway_accounts_for_blocked_streams() {
    let mk_dyn = |sid: u64, path: &[u8], k: &[u8], v: &[u8]| {
        let mut s = srv_cfg(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4));
        let (mut enc, mut ei, mut fs) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
        enc.set_max_blocked_streams(4);
        enc.set_max_table_capacity(4096, Some(&mut ei));
        s.feed_qpack_encoder_stream(&ei).unwrap();
        ei.clear();
        enc.encode_field_section_for_stream(sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"goaway.example"), (b":path", path), (k, v)], &mut fs, Some(&mut ei));
        s.feed_request_frame(sid, &mk_hdrs_raw(&fs), true).unwrap();
        (s, ei)
    };
    let (mut s, _) = mk_dyn(4, b"/blocked", b"x-dyn", b"val");
    assert_eq!(s.qpack().blocked_stream_count(), 1);
    s.encode_goaway(8, &mut Vec::new()).unwrap();
    assert!(!s.is_drained());
    let (mut s2, ei2) = mk_dyn(8, b"/eight", b"x-dyn2", b"val2");
    s2.encode_goaway(4, &mut Vec::new()).unwrap();
    s2.feed_qpack_encoder_stream(&ei2).unwrap();
    assert_eq!(s2.poll_unblocked().unwrap(), Err(H3Error::RequestRejected));
}

#[test]
fn p1_transport_qpack_in_flight_section_ack_after_stream_stop_keeps_conn_alive() {
    let mut cli_conn = cli_cfg(H3Config::new().with_qpack_max_table_capacity(4096));
    cli_conn.feed_control_frame(&mk_settings(&[setting(H3SettingId::QpackMaxTableCapacity, 4096), setting(H3SettingId::QpackBlockedStreams, 4)])).unwrap();
    let (mut drv, mut tr) = drv_tr(cli_conn);
    drv.set_local_qpack_encoder_stream(6);
    drv.send_request(&mut tr, 0, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ack.example"), (b":path", b"/test"), (b"x-dyn-ack", b"some-value")], None, false).unwrap();
    assert!(drv.connection().encoder().has_tracked_sections());
    drv.process_event(&mut tr, TransportEvent::BidiStreamReset { stream_id: 0, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}).unwrap();
    let mut dec_inst = Vec::new();
    encode_decoder_instruction(QpackDecoderInstruction::SectionAck(0), &mut dec_inst);
    feed_uni_ok(&mut drv, &mut tr, 11, &mk_uni(UniStreamType::QpackDecoder, &dec_inst), false).unwrap();
    assert!(tr.closed.is_empty());
    assert!(!drv.connection().encoder().has_tracked_sections());
}

#[test]
fn p1_transport_aggregate_buffer_caps_and_partial_data_and_cancel_push() {
    let (mut drv, mut tr) = drv_tr(srv_cfg(H3Config::new().with_max_total_buffered_bytes(128)));
    tr.stall_bidi = true;
    let req_frame = mk_req(b"GET", b"buf.example", b"/");
    feed_bidi_ok(&mut drv, &mut tr, 0, &req_frame, true).unwrap();
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();
    assert_eq!(drv.send_data(&mut tr, 0, &[b'a'; 256], true), Err(H3Error::FrameTooLarge));

    let (mut drv2, mut tr2) = drv_tr(srv());
    feed_bidi_ok(&mut drv2, &mut tr2, 0, &req_frame, true).unwrap();
    drv2.send_response(&mut tr2, 0, &[(b":status", b"200")], None, false).unwrap();
    tr2.fail_bidi_stream_id = Some(0);
    assert_eq!(drv2.send_data_partial(&mut tr2, 0, b"hello", true), Err(H3Error::StreamStopped));
    assert!(!drv2.has_pending_writes());

    let mut cli_conn = cli_cfg(H3Config::new().with_max_total_buffered_bytes(64));
    cli_conn.encode_max_push_id(10, &mut Vec::new()).unwrap();
    let (mut drv3, mut tr3) = drv_tr(cli_conn);
    let mut push_chunk = Vec::new();
    for v in [0x01u64, 0, 0x00, 100] {
        encode_varint_vec(v, &mut push_chunk).unwrap();
    }
    push_chunk.extend_from_slice(&[b'p'; 30]);
    feed_uni_ok(&mut drv3, &mut tr3, 3, &push_chunk, false).unwrap();
    assert_eq!(feed_uni_ok(&mut drv3, &mut tr3, 3, &[b'q'; 50], false), Err(H3Error::FrameTooLarge));
    drv3.set_local_control_stream(2);
    drv3.send_cancel_push(&mut tr3, 0).unwrap();
    assert_eq!(drv3.buffered_stream_bytes(), 0);
}

#[test]
fn p1_webtransport_bidi_local_open_inbound_reply_and_fin_defer() {
    let mut cli_conn = cli_cfg(H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(true).with_enable_h3_datagram(true));
    cli_conn.feed_control_frame(&mk_settings(&[setting(H3SettingId::EnableConnectProtocol, 1), setting(H3SettingId::WebTransportMaxSessions, 4), setting(H3SettingId::H3Datagram, 1)])).unwrap();
    cli_conn.register_webtransport_session(0).unwrap();
    let (mut drv, mut tr) = drv_tr(cli_conn);
    tr.stall_bidi = true;
    drv.open_webtransport_bidi_stream(&mut tr, 4, 0).unwrap();
    drv.send_webtransport_bidi_data(&mut tr, 4, b"ping", true).unwrap();
    assert!(drv.has_pending_writes() && !tr.fin_delivered);
    tr.stall_bidi = false;
    drv.flush_pending(&mut tr).unwrap();
    assert!(tr.fin_delivered);
    let mut got_reply = None;
    feed_bidi(&mut drv, &mut tr, 4, b"pong", true, |ev, _| {
        if let H3Event::WebTransportBidiData { stream_id, session_id, data, fin } = ev {
            got_reply = Some((stream_id, session_id, data.to_vec(), fin));
        }
    })
    .unwrap();
    assert_eq!(got_reply, Some((4, 0, b"pong".to_vec(), true)));
}

#[test]
fn p1_webtransport_zero_max_sessions_pending_cap_and_large_capsule() {
    let mut conn = srv_cfg(H3Config::new().with_enable_connect_protocol(true).with_webtransport_max_sessions(0));
    assert_eq!(conn.register_webtransport_session(0), Err(H3Error::MaxConcurrentStreamsExceeded));
    let mut c = cli_cfg(H3Config::new().with_enable_connect_protocol(true).with_webtransport_max_sessions(2));
    c.feed_control_frame(&mk_settings(&[setting(H3SettingId::WebTransportMaxSessions, 2)])).unwrap();
    let req = wt_req(b"wt.example", b"/session");
    let mut out = Vec::new();
    for i in 0..2u64 {
        out.clear();
        c.encode_headers(i * 4, &req, &mut out, None).unwrap();
    }
    out.clear();
    assert_eq!(c.encode_headers(8, &req, &mut out, None), Err(H3Error::MaxConcurrentStreamsExceeded));

    let mut cli2 = cli_cfg(H3Config::new().with_enable_connect_protocol(true).with_webtransport_max_sessions(4));
    cli2.feed_control_frame(&mk_settings(&[setting(H3SettingId::WebTransportMaxSessions, 4)])).unwrap();
    let (mut drv, mut tr) = drv_tr(cli2);
    drv.send_request(&mut tr, 0, &req, None, false).unwrap();
    feed_bidi_ok(&mut drv, &mut tr, 0, &mk_hdrs(&[(b":status", b"200")]), false).unwrap();
    tr.bidi.clear();
    let payload = vec![b'A'; 512];
    let cap = Capsule::CloseWebTransportSession { error_code: 7, message: &payload };
    drv.send_capsule(&mut tr, 0, &cap, false).unwrap();
    drv.send_capsule(&mut tr, 0, &cap, true).unwrap();
    let (wire, fin) = bidi_stream(&tr.bidi, 0);
    assert!(fin);
    let (f1, n1) = parse_h3_frame(&wire, 4096).unwrap();
    let H3Frame::Data { payload: p1 } = f1 else { panic!("expected DATA frame") };
    assert_eq!(decode_webtransport_capsule(p1, 4096).unwrap().0, cap);
    assert!(n1 < wire.len());
}

#[test]
fn p1_extended_connect_wt_settings_gating_and_options_star() {
    let mut c = cli_cfg(H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(true));
    c.feed_control_frame(&mk_settings(&[setting(H3SettingId::WebTransportMaxSessions, 4)])).unwrap();
    let ws_req: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example"), (b":path", b"/ws")];
    let mut out = Vec::new();
    assert!(c.encode_headers(0, &wt_req(b"wt.example", b"/wt"), &mut out, None).is_ok());
    out.clear();
    assert_eq!(c.encode_headers(4, ws_req, &mut out, None), Err(H3Error::InvalidPseudoHeader));
    let mut s = srv();
    let opt_frame = mk_req(b"OPTIONS", b"opt.example", b"*");
    let (ev, _) = s.feed_request_frame(0, &opt_frame, true).unwrap();
    assert!(matches!(ev, H3Event::RequestHeaders { stream_id: 0, .. }));
    assert_eq!(s.header_scratch().len(), 4);
}

#[test]
fn p1_qpack_encoder_framed_stream_cache_and_mru_order() {
    let (mut enc, mut dec, mut scratch, mut fs, mut enc_stream) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 0), QpackScratch::new(), Vec::new(), Vec::new());
    let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"content-type", b"application/json"), (b"x-req", b"abc12345")];
    enc.encode_field_section_for_stream(0, hdrs, &mut fs, Some(&mut enc_stream));
    dec.feed_encoder_stream(&enc_stream).unwrap();
    let ric0 = dec.decode_field_section(&fs, &mut scratch, 65_536).unwrap();
    assert!(ric0 > 0);
    enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(0)).unwrap();
    assert_eq!((enc.unacked_section_count(), enc.known_received_count()), (0, ric0));
    for sid in [4u64, 8, 12] {
        fs.clear();
        enc_stream.clear();
        enc.encode_field_section_for_stream(sid, hdrs, &mut fs, Some(&mut enc_stream));
        assert!(enc_stream.is_empty());
        assert_eq!(dec.decode_field_section(&fs, &mut scratch, 65_536).unwrap(), ric0);
        assert_eq!(scratch.len(), hdrs.len());
    }
    assert_eq!(enc.unacked_section_count(), 3);
    for sid in [4u64, 8, 12] {
        enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(sid)).unwrap();
    }
    assert_eq!(enc.unacked_section_count(), 0);
    let mut senc = QpackEncoder::new(0, true);
    let t1: &[(&[u8], &[u8])] = &req4(b"GET", b"a.example", b"/one");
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
    let (sec_cfg, mut enc, mut dec, mut scratch) = (SecureConfig::new().with_require_authority_or_host(true), QpackEncoder::new(4096, true), QpackDecoder::new(4096, 0), QpackScratch::new());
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
        assert!(dec.decode_field_section(&fs, &mut scratch, 65_536).unwrap() > 0);
        assert_eq!(scratch.len(), 24);
        let head = validate_h3_request(&scratch, &sec_cfg).unwrap();
        assert_eq!((head.header_count, head.content_length), (24, Some(128)));
    }
    let (mut mixed_enc, mut mixed_dec, mut mfs, mut mes) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 0), Vec::new(), Vec::new());
    mixed_enc.encode_field_section(&[(b":authority", b"mix.example.com"), (b"x-dyn-a", b"dyn-val-a")], &mut mfs, Some(&mut mes));
    mixed_dec.feed_encoder_stream(&mes).unwrap();
    let mixed: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"mix.example.com"), (b":path", b"/mixed/path"), (b"x-dyn-a", b"dyn-val-a"), (b"x-lit-only", b"not-in-dynamic-table")];
    mfs.clear();
    mixed_enc.encode_field_section(mixed, &mut mfs, None);
    assert!(mixed_dec.decode_field_section(&mfs, &mut scratch, 65_536).unwrap() > 0);
    assert_eq!(scratch.len(), mixed.len());
    for (i, &(k, v)) in mixed.iter().enumerate() {
        assert_eq!(scratch.get(i), Some((k, v)));
    }
    assert_eq!(validate_h3_request(&scratch, &sec_cfg).unwrap().header_count, mixed.len());
    let (mut s_enc, mut s_fs) = (QpackEncoder::new(0, true), Vec::new());
    s_enc.encode_field_section(&wide_refs[..22], &mut s_fs, None);
    dec.decode_field_section(&s_fs, &mut scratch, 65_536).unwrap();
    assert_eq!((scratch.len(), validate_h3_request(&scratch, &sec_cfg).unwrap().header_count), (22, 22));
}

#[test]
fn p1_h3_concurrent_streams_direct_registry_and_inplace_streaming() {
    let mut s = srv();
    let hdr_frame = mk_hdrs(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"c.example"), (b":path", b"/up"), (b"content-length", b"16")]);
    let data_frame = mk_data(&[b'z'; 16]);
    for i in 0..12u64 {
        let sid = i * 4;
        assert!(matches!(s.feed_request_frame(sid, &hdr_frame, false).unwrap().0, H3Event::RequestHeaders { stream_id, fin: false, .. } if stream_id == sid));
        assert!(s.has_active_stream(sid));
    }
    assert_eq!(s.active_stream_count(), 12);
    for i in (0..12u64).rev() {
        let sid = i * 4;
        assert!(matches!(s.feed_request_frame(sid, &data_frame, true).unwrap().0, H3Event::Data { stream_id, data, fin: true } if stream_id == sid && data.len() == 16));
        assert!(!s.has_active_stream(sid));
    }
    assert_eq!(s.active_stream_count(), 0);

    let (mut drv, mut tr) = drv_tr(srv());
    let mut wire = mk_hdrs(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"s.example"), (b":path", b"/stream"), (b"content-length", b"16384")]);
    wire.extend_from_slice(&mk_data(&vec![b'x'; 16_384]));
    let (mut got_bytes, mut got_fin) = (0usize, false);
    for (idx, chunk) in wire.chunks(1024).enumerate() {
        feed_bidi(&mut drv, &mut tr, 0, chunk, (idx + 1) * 1024 >= wire.len(), |ev, _| {
            if let H3Event::Data { data, fin, .. } = ev {
                got_bytes += data.len();
                got_fin |= fin;
            }
        })
        .unwrap();
    }
    assert_eq!((got_bytes, got_fin, drv.buffered_stream_bytes(), drv.connection().active_stream_count()), (16_384, true, 0, 0));
}

#[test]
fn p2_webtransport_inbound_and_outbound_control_capsules() {
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(true).with_enable_h3_datagram(true);
    let (mut s, mut tr) = drv_tr(srv_cfg(cfg));
    let req_frame = mk_hdrs(&wt_req(b"wt.example", b"/wt"));
    feed_bidi_ok(&mut s, &mut tr, 0, &req_frame, false).unwrap();
    s.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();
    assert!(s.connection().is_webtransport_session(0) && !s.connection().is_webtransport_session_draining(0));

    let mut drain_cap = Vec::new();
    encode_capsule(&Capsule::DrainWebTransportSession, &mut drain_cap).unwrap();
    let (drain_frame, mut saw_drain) = (mk_data(&drain_cap), false);
    let mid = drain_frame.len() - 1;
    feed_bidi(&mut s, &mut tr, 0, &drain_frame[..mid], false, |ev, _| saw_drain |= matches!(ev, H3Event::WebTransportSessionDrain { session_id: 0 })).unwrap();
    assert!(!saw_drain);
    feed_bidi(&mut s, &mut tr, 0, &drain_frame[mid..], false, |ev, c| {
        if matches!(ev, H3Event::WebTransportSessionDrain { session_id: 0 }) {
            saw_drain = true;
            assert!(c.is_webtransport_session_draining(0));
        }
    })
    .unwrap();
    assert!(saw_drain && s.connection().is_webtransport_session_draining(0));

    let mut close_cap = Vec::new();
    encode_capsule(&Capsule::CloseWebTransportSession { error_code: 42, message: b"bye" }, &mut close_cap).unwrap();
    let mut saw_close = None;
    feed_bidi(&mut s, &mut tr, 0, &mk_data(&close_cap), false, |ev, c| {
        if let H3Event::WebTransportSessionClose { session_id, error_code, message } = ev {
            saw_close = Some((session_id, error_code, message.to_vec()));
            assert!(!c.is_webtransport_session(0));
        }
    })
    .unwrap();
    assert_eq!(saw_close, Some((0, 42, b"bye".to_vec())));
    assert!(!s.connection().is_webtransport_session(0) && !s.connection().is_webtransport_session_draining(0));

    let mut srv2 = H3TransportDriver::new(srv_cfg(cfg));
    feed_bidi_ok(&mut srv2, &mut tr, 0, &req_frame, false).unwrap();
    srv2.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();
    srv2.send_capsule(&mut tr, 0, &Capsule::DrainWebTransportSession, false).unwrap();
    assert!(srv2.connection().is_webtransport_session(0) && srv2.connection().is_webtransport_session_draining(0));
    srv2.send_capsule(&mut tr, 0, &Capsule::CloseWebTransportSession { error_code: 9, message: b"done" }, true).unwrap();
    assert!(!srv2.connection().is_webtransport_session(0) && !srv2.connection().is_webtransport_session_draining(0));
}

#[test]
fn p2_client_goaway_push_id_and_is_drained_push_and_webtransport() {
    let (mut c, mut out, mut enc, mut pp_fs) = (cli(), Vec::new(), QpackEncoder::new(0, true), Vec::new());
    c.encode_max_push_id(10, &mut out).unwrap();
    enc.encode_field_section(&req4(b"GET", b"p.example", b"/asset"), &mut pp_fs, None);
    assert!(matches!(c.feed_request_frame(0, &mk_frame(&H3Frame::PushPromise { push_id: 3, encoded_field_section: &pp_fs }), false).unwrap().0, H3Event::PushPromise { push_id: 3, .. }));
    assert_eq!((c.max_received_push_id(), c.next_goaway_push_id()), (Some(3), 4));
    let mut pid_buf = [0u8; 8];
    let n = encode_varint(5, &mut pid_buf).unwrap();
    assert_eq!(c.bind_push_stream(7, &pid_buf[..n]).unwrap(), (5, n));
    assert_eq!((c.max_received_push_id(), c.next_goaway_push_id()), (Some(5), 6));
    out.clear();
    c.encode_graceful_goaway_final(&mut out).unwrap();
    assert_eq!(parse_h3_frame(&out, 1024).unwrap().0, H3Frame::GoAway { id: 6 });
    assert!(!c.is_drained());
    c.feed_push_frame(7, &mk_hdrs(&[(b":status", b"200")]), true).unwrap();
    assert!(c.is_drained());

    let mut s = srv_cfg(H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(true));
    s.register_webtransport_session(0).unwrap();
    out.clear();
    s.encode_graceful_goaway_final(&mut out).unwrap();
    assert!(!s.is_drained());
    s.close_webtransport_session(0);
    assert!(s.is_drained());
}

#[test]
fn p2_stop_sending_preserves_readable_half_for_early_error_response() {
    let (mut c, mut tr) = drv_tr(cli());
    c.send_request(&mut tr, 0, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"up.example"), (b":path", b"/upload"), (b"content-length", b"1024")], Some(&[b'a'; 64]), false).unwrap();
    let mut saw_stop = None;
    c.process_event(&mut tr, TransportEvent::BidiStreamStopSending { stream_id: 0, error_code: H3ErrorCode::NoError }, |ev, _| {
        if let H3Event::StreamStopSending { stream_id, error_code } = ev {
            saw_stop = Some((stream_id, error_code));
        }
    })
    .unwrap();
    assert_eq!(saw_stop, Some((0, H3ErrorCode::NoError)));
    let mut resp_wire = mk_hdrs(&[(b":status", b"413"), (b"content-length", b"9")]);
    resp_wire.extend_from_slice(&mk_data(b"too large"));
    let (mut got_status, mut got_body, mut got_fin) = (0u16, Vec::new(), false);
    feed_bidi(&mut c, &mut tr, 0, &resp_wire, true, |ev, _| match ev {
        H3Event::Response { head, .. } => got_status = head.status,
        H3Event::Data { data, fin, .. } => {
            got_body.extend_from_slice(data);
            got_fin = fin;
        }
        _ => {}
    })
    .unwrap();
    assert_eq!((got_status, got_body.as_slice(), got_fin), (413, b"too large".as_slice(), true));
}

#[cfg(feature = "tokio-quiche")]
#[test]
fn tokio_quiche_loopback_handshake_streams_datagrams_and_close() {
    use marbhttp_h3::{QuicTransport, TokioQuicheTransport};
    use quiche_loopback::QuicheLoopback;
    let mut h = LoopbackH3::new(wt_cfg(4), false);
    let mut scratch = [0u8; 4096];
    {
        let mut p0 = QuicheLoopback::new(false);
        let mut ctr = TokioQuicheTransport::new(&mut p0.client);
        let dbg = format!("{ctr:?}");
        assert!(dbg.contains("TokioQuicheTransport") && dbg.contains("is_established") && !ctr.connection().is_established() && !ctr.connection_mut().is_closed());
        assert!(
            ctr.is_stream_error(&tokio_quiche::quiche::Error::StreamStopped(0))
                && ctr.is_stream_error(&tokio_quiche::quiche::Error::StreamReset(0))
                && ctr.is_stream_error(&tokio_quiche::quiche::Error::InvalidStreamState(0))
                && !ctr.is_stream_error(&tokio_quiche::quiche::Error::Done)
        );
        assert_eq!((ctr.poll_datagrams(&mut h.c, &mut [], |_, _| {}), ctr.poll_readable(&mut h.c, &mut [], |_, _| {})), (Err(H3Error::BufferTooSmall), Err(H3Error::BufferTooSmall)));
    }
    assert!(
        h.c.connection().lifecycle().alpn_h3_negotiated() && h.c.connection().lifecycle().handshake_confirmed() && h.s.connection().lifecycle().alpn_h3_negotiated() && h.s.connection().lifecycle().handshake_confirmed()
    );
    assert!(h.c_tr().max_datagram_size().is_some() && h.s.connection().h3_datagram_enabled() && h.c.connection().h3_datagram_enabled());

    assert!(h.c_req(0, &req4(b"POST", b"loop.example", b"/echo"), Some(b"hello-quiche"), false).unwrap() > 0);
    assert!(h.c_tr().stream_capacity(0).is_some() && h.c_tr().send_bidi_fin(0) == Ok(true));
    let (mut got_req_path, mut got_req_body, mut got_req_fin) = (Vec::new(), Vec::new(), false);
    h.x_poll_s(|ev, c| match ev {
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
    assert!(h.s_resp(0, &[(b":status", b"200")], Some(b"pong"), true).unwrap() > 0);

    let (mut got_status, mut got_resp_body) = (0u16, Vec::new());
    h.x_poll_c(|ev, _| match ev {
        H3Event::Response { stream_id: 0, head, .. } => got_status = head.status,
        H3Event::Data { stream_id: 0, data, .. } => got_resp_body.extend_from_slice(data),
        _ => {}
    })
    .unwrap();
    assert_eq!((got_status, got_resp_body.as_slice()), (200, b"pong".as_slice()));

    assert_eq!((h.c_tr().send_uni_stream_fin(6, &[0x21, 0xaa, 0xbb], true), h.c_tr().send_uni_stream(10, &[0x21, 0xcc]), h.c_tr().send_uni_fin(10)), (Ok(3), Ok(2), Ok(true)));
    h.x_poll_s(|_, _| {}).unwrap();
    assert_eq!(h.s.tracked_uni_stream_count(), 0);

    assert!(h.c.send_datagram(&mut TokioQuicheTransport::new(&mut h.pair.client), 0, b"too-big-for-1b").unwrap() > 0);
    h.pair.exchange();
    assert_eq!(TokioQuicheTransport::new(&mut h.pair.server).poll_datagrams(&mut h.s, &mut [0u8; 1], |_, _| {}), Err(H3Error::BufferTooSmall));
    assert!(h.c.send_datagram(&mut TokioQuicheTransport::new(&mut h.pair.client), 0, b"dgram-payload").unwrap() > 0);
    h.pair.exchange();
    let mut got_dg = Vec::new();
    TokioQuicheTransport::new(&mut h.pair.server)
        .poll_datagrams(&mut h.s, &mut scratch, |ev, _| {
            if let H3Event::Datagram { stream_id: 0, payload } = ev {
                got_dg = payload.to_vec();
            }
        })
        .unwrap();
    assert_eq!(got_dg, b"dgram-payload");

    let req = req4(b"POST", b"loop.example", b"/rst");
    h.c_req(4, &req, None, false).unwrap();
    h.c_req(16, &req, None, false).unwrap();
    h.c_tr().send_bidi_stream(8, &mk_hdrs(&[(b":method", b"GET"), (b":authority", b"loop.example"), (b":path", b"/bad")]), true).unwrap();
    h.c_req(12, &req4(b"GET", b"loop.example", b"/ok"), None, true).unwrap();
    let mut saw_12 = false;
    h.x_poll_s(|ev, _| saw_12 |= matches!(ev, H3Event::RequestHeaders { stream_id: 12, .. })).unwrap();
    assert!(saw_12, "healthy sibling stream 12 must succeed despite malformed stream 8");
    h.s_tr().stop_sending(4, H3ErrorCode::RequestCancelled).unwrap();
    h.pair.exchange();
    assert_eq!(h.c.send_data(&mut TokioQuicheTransport::new(&mut h.pair.client), 4, b"after-stop", false), Err(H3Error::StreamStopped));
    h.c_tr().reset_stream(16, H3ErrorCode::RequestCancelled).unwrap();
    let mut saw_reset = false;
    h.x_poll_s(|ev, _| saw_reset |= matches!(ev, H3Event::StreamReset { stream_id: 16, .. })).unwrap();
    assert!(saw_reset, "server must observe StreamReset on stream 16");

    h.c_tr().close_connection(H3ErrorCode::NoError, b"bye").unwrap();
    h.pair.exchange();
    TokioQuicheTransport::new(&mut h.pair.server).sync_lifecycle(&mut h.s).unwrap();
    assert!(h.s.connection().lifecycle().is_closed());
}

#[cfg(feature = "tokio-quiche")]
#[test]
fn tokio_quiche_loopback_zero_rtt_early_data_and_disabled_rejection() {
    use marbhttp_h3::{QuicTransport, TokioQuicheTransport};
    use quiche_loopback::{make_client_config, make_server_config, QuicheLoopback};
    let (mut ccfg, mut scfg) = (make_client_config(true), make_server_config(true));
    let mut seed = QuicheLoopback::with_configs(&mut ccfg, &mut scfg, None);
    seed.handshake();
    let (ticket, get_req_wire) = (seed.client.session().expect("session ticket must be issued").to_vec(), mk_req(b"GET", b"0rtt.example", b"/early"));
    for (policy, expect_0rtt, send_dgram) in [(ZeroRttPolicy::RejectNonIdempotent, true, false), (ZeroRttPolicy::Disabled, false, false), (ZeroRttPolicy::Disabled, false, true)] {
        let mut pair = QuicheLoopback::with_configs(&mut ccfg, &mut scfg, Some(&ticket));
        assert!(pair.pump_c2s() > 0 && pair.client.is_in_early_data());
        if send_dgram {
            let _ = pair.client.dgram_send(&[0x00, b'e', b'a', b'r', b'l', b'y']);
        } else {
            assert_eq!(TokioQuicheTransport::new(&mut pair.client).send_bidi_stream(0, &get_req_wire, true), Ok(get_req_wire.len()));
        }
        assert!(pair.pump_c2s() > 0);
        let cfg = H3Config::new().with_enable_h3_datagram(send_dgram).with_zero_rtt_policy(policy);
        let (mut sdrv, mut scratch, mut saw_0rtt_get, mut delivered) = (H3TransportDriver::new(H3Connection::new(cfg)), [0u8; 2048], false, 0usize);
        TokioQuicheTransport::new(&mut pair.server)
            .poll_readable(&mut sdrv, &mut scratch, |ev, _| {
                delivered += 1;
                saw_0rtt_get |= matches!(ev, H3Event::RequestHeaders { stream_id: 0, level: EncryptionLevel::ZeroRtt, .. });
            })
            .unwrap();
        if expect_0rtt {
            assert!(sdrv.connection().lifecycle().zero_rtt_accepted() && saw_0rtt_get);
        } else {
            assert!(delivered == 0 && !sdrv.connection().lifecycle().is_closed());
        }
    }
}

#[test]
fn flush_pending_drains_healthy_bidi_and_uni_streams_past_dead_streams() {
    let (mut drv, mut tr) = drv_tr(srv_cfg(wt_cfg(4)));
    feed_bidi_ok(&mut drv, &mut tr, 0, &mk_hdrs(&wt_req(b"wt.example", b"/live")), false).unwrap();
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();
    let get_req = mk_req(b"GET", b"live.example", b"/");
    for sid in [4u64, 8] {
        feed_bidi_ok(&mut drv, &mut tr, sid, &get_req, true).unwrap();
    }
    tr.stall_bidi = true;
    tr.stall_uni = true;
    drv.send_response(&mut tr, 4, &[(b":status", b"200")], Some(b"dead-bidi"), true).unwrap();
    drv.send_response(&mut tr, 8, &[(b":status", b"200")], Some(b"healthy-bidi"), true).unwrap();
    for (sid, msg) in [(3u64, b"dead-uni".as_slice()), (7, b"healthy-uni")] {
        drv.open_webtransport_uni_stream(&mut tr, sid, 0).unwrap();
        drv.send_webtransport_uni_data(&mut tr, sid, msg, true).unwrap();
    }
    assert!(drv.has_pending_writes());
    tr.stall_bidi = false;
    tr.stall_uni = false;
    tr.fail_bidi_err = Some((4, MockErr::Conn));
    tr.fail_uni_err = Some((3, MockErr::Conn));
    assert_eq!(drv.flush_pending(&mut tr), Err(H3Error::ConnectionClosed));
    assert!(tr.bidi.iter().any(|(id, _, fin)| *id == 8 && *fin) && tr.uni.iter().any(|(id, data)| *id == 7 && data.windows(11).any(|w| w == b"healthy-uni")));
    assert_eq!(drv.flush_pending(&mut tr), Err(H3Error::ConnectionClosed));
    assert!(!drv.has_pending_writes());
    assert_eq!(drv.flush_pending(&mut tr), Ok(0));
}

#[test]
fn p1_partial_fresh_write_followed_by_non_stream_error_queues_unsent_tail() {
    let (mut drv, mut tr) = drv_tr(srv());
    tr.bidi_chunk_limit = Some(4);
    tr.fail_bidi_after_calls = Some((1, MockErr::Conn));
    let payload = b"hello-partial-write-tail-preservation";
    assert_eq!(drv.send_response(&mut tr, 0, &[(b":status", b"200")], Some(payload), true), Err(H3Error::ConnectionClosed));
    assert!(drv.has_pending_writes() && drv.buffered_stream_bytes() > 0);
    tr.fail_bidi_after_calls = None;
    tr.bidi_chunk_limit = None;
    drv.flush_pending(&mut tr).unwrap();
    assert!(!drv.has_pending_writes());
    let (wire, fin) = bidi_stream(&tr.bidi, 0);
    assert!(fin);
    let mut c = cli();
    c.encode_headers(0, &req4(b"GET", b"t.example", b"/"), &mut Vec::new(), None).unwrap();
    let (mut pos, mut got_status, mut got_body, mut got_fin) = (0usize, 0u16, Vec::new(), false);
    while pos < wire.len() {
        let (_, flen) = parse_h3_frame(&wire[pos..], 65_536).unwrap();
        let (ev, n) = c.feed_request_frame(0, &wire[pos..pos + flen], fin && pos + flen == wire.len()).unwrap();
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
    let (mut drv, mut tr) = drv_tr(srv());
    let initial = H3Priority { urgency: 5, incremental: false };
    drv.set_stream_priority(0, initial);
    assert_eq!(drv.send_response(&mut tr, 0, &[(b":status", b"200"), (b"priority", b"u=1, i"), (b"connection", b"keep-alive")], None, true), Err(H3Error::ForbiddenHeader));
    assert_eq!(drv.connection().stream_priority(0), initial);
    assert_eq!(
        drv.send_response_with_modes(
            &mut tr,
            0,
            &[(b":status", b"200", IndexingMode::Indexed), (b"priority", b"u=0, i", IndexingMode::WithoutIndexing), (b"transfer-encoding", b"chunked", IndexingMode::Indexed)],
            None,
            true
        ),
        Err(H3Error::ForbiddenHeader)
    );
    assert_eq!(drv.connection().stream_priority(0), initial);
    // Bug 4 regression: ConnectionClosed at 0 bytes sent must also restore prior stream priority.
    tr.fail_bidi = true;
    assert_eq!(drv.send_response(&mut tr, 0, &[(b":status", b"200"), (b"priority", b"u=0, i")], None, true), Err(H3Error::ConnectionClosed));
    assert_eq!(drv.connection().stream_priority(0), initial);
    tr.fail_bidi = false;
    drv.send_response(&mut tr, 0, &[(b":status", b"200"), (b"priority", b"u=1, i")], None, false).unwrap();
    assert_eq!(drv.connection().stream_priority(0), H3Priority { urgency: 1, incremental: true });
}

#[test]
fn stream_registry_slow_displaced_and_method_table_lru_and_out_stream_bounded_id_set() {
    let (mut drv, mut tr) = drv_tr(srv_cfg(H3Config::new().with_max_concurrent_streams(128)));
    let (req_wire, resp) = (mk_req(b"HEAD", b"lru.example", b"/check"), &[(b":status".as_slice(), b"200".as_slice()), (b"content-length", b"1024")]);
    for i in 0..220u64 {
        let sid = i * 4;
        feed_bidi_ok(&mut drv, &mut tr, sid, &req_wire, true).unwrap();
        drv.send_response(&mut tr, sid, resp, None, true).unwrap();
        assert_eq!(drv.send_response(&mut tr, sid, resp, None, true), Err(H3Error::FrameUnexpected));
    }
    assert_eq!(drv.connection().active_stream_count(), 0);
}

#[test]
fn out_stream_table_server_wt_bidi_no_collision_after_client_finish() {
    let (mut drv, mut tr) = drv_tr(srv_cfg(wt_cfg(4)));
    feed_bidi_ok(&mut drv, &mut tr, 12, &mk_hdrs(&wt_req(b"wt.example", b"/s")), false).unwrap();
    drv.send_response(&mut tr, 12, &[(b":status", b"200")], None, false).unwrap();
    let get_req = mk_req(b"GET", b"wt.example", b"/");
    for k in 0..3u64 {
        let csid = k * 4;
        feed_bidi_ok(&mut drv, &mut tr, csid, &get_req, true).unwrap();
        drv.send_response(&mut tr, csid, &[(b":status", b"200")], Some(b"ok"), true).unwrap();
    }
    for k in 0..3u64 {
        let ssid = k * 4 + 1;
        drv.open_webtransport_bidi_stream(&mut tr, ssid, 12).unwrap();
        drv.send_webtransport_bidi_data(&mut tr, ssid, b"wt-srv", true).unwrap();
    }
    drv.reset_stream(&mut tr, 1, H3ErrorCode::RequestCancelled).unwrap();
    assert_eq!(drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, true), Err(H3Error::FrameUnexpected));
}

#[test]
fn driver_goaway_modes_and_local_stream_getters() {
    let ((mut sdrv, mut str_tr), (mut cdrv, mut ctr)) = (drv_tr(srv()), drv_tr(cli()));
    assert_eq!((sdrv.local_control_stream_id(), sdrv.local_qpack_encoder_stream_id(), sdrv.local_qpack_decoder_stream_id()), (None, None, None));
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    sdrv.set_local_qpack_encoder_stream(7);
    sdrv.set_local_qpack_decoder_stream(11);
    assert_eq!((sdrv.local_control_stream_id(), sdrv.local_qpack_encoder_stream_id(), sdrv.local_qpack_decoder_stream_id()), (Some(3), Some(7), Some(11)));
    feed_bidi_ok(&mut sdrv, &mut str_tr, 0, &mk_req(b"GET", b"goaway.example", b"/"), true).unwrap();
    sdrv.send_graceful_goaway_initial(&mut str_tr).unwrap();
    sdrv.send_graceful_goaway_final(&mut str_tr).unwrap();
    let (ctrl_wire, mut goaway_ids) = (uni_bytes(&str_tr.uni, 3), Vec::new());
    feed_uni(&mut cdrv, &mut ctr, 3, &ctrl_wire, false, |ev, _| {
        if let H3Event::GoAway { id } = ev {
            goaway_ids.push(id);
        }
    })
    .unwrap();
    assert_eq!(goaway_ids, vec![MAX_CLIENT_BIDI_STREAM_ID, 4]);
    sdrv.send_headers_with_modes(&mut str_tr, 0, &[(b":status", b"200", IndexingMode::Indexed), (b"x-secret", b"v", IndexingMode::NeverIndexed)], false).unwrap();
    sdrv.send_trailers_with_modes(&mut str_tr, 0, &[(b"x-trl", b"done", IndexingMode::WithoutIndexing)]).unwrap();
    let (resp_wire, resp_fin) = bidi_stream(&str_tr.bidi, 0);
    assert!(resp_fin);
    let (mut saw_resp, mut saw_trl) = (false, false);
    feed_bidi(&mut cdrv, &mut ctr, 0, &resp_wire, resp_fin, |ev, _| match ev {
        H3Event::Response { stream_id: 0, head, .. } if head.status == 200 => saw_resp = true,
        H3Event::Trailers { stream_id: 0 } => saw_trl = true,
        _ => {}
    })
    .unwrap();
    assert!(saw_resp && saw_trl);
}

#[test]
fn audit_pillar5_uni_stream_reset_stopped_and_stop_sending_bidi() {
    let (mut drv, mut tr) = drv_tr(srv_cfg(wt_cfg(4)));
    drv.open_local_control_stream(&mut tr, 3).unwrap();
    // Peer opens control stream 2 (critical) and an unknown uni stream 6 (non-critical)
    let peer_ctrl = mk_uni(
        UniStreamType::Control,
        &mk_settings(&[setting(H3SettingId::EnableConnectProtocol, 1), setting(H3SettingId::H3Datagram, 1), setting(H3SettingId::EnableWebTransport, 1), setting(H3SettingId::WebTransportMaxSessions, 4)]),
    );
    feed_uni_ok(&mut drv, &mut tr, 2, &peer_ctrl, false).unwrap();
    feed_uni_ok(&mut drv, &mut tr, 6, &[0x21, 0xaa], false).unwrap();
    assert_eq!(drv.tracked_uni_stream_count(), 1);
    // Resetting non-critical uni stream 6 cleans it up cleanly without closing the connection
    drv.process_event(&mut tr, TransportEvent::UniStreamReset { stream_id: 6, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}).unwrap();
    assert_eq!(drv.tracked_uni_stream_count(), 0);
    assert!(tr.closed.is_empty());
    // Establish WebTransport session 0, then stall and stop local non-critical uni stream 7
    feed_bidi_ok(&mut drv, &mut tr, 0, &mk_hdrs(&wt_req(b"wt.example", b"/s")), false).unwrap();
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();
    tr.stall_uni = true;
    drv.open_webtransport_uni_stream(&mut tr, 7, 0).unwrap();
    assert!(drv.has_pending_writes());
    drv.process_event(&mut tr, TransportEvent::UniStreamStopped { stream_id: 7, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}).unwrap();
    assert!(!drv.has_pending_writes());
    // stop_sending_bidi_stream emits STOP_SENDING without resetting the send side
    drv.stop_sending_bidi_stream(&mut tr, 4, H3ErrorCode::RequestCancelled).unwrap();
    assert_eq!(tr.stopped, vec![(4, H3ErrorCode::RequestCancelled)]);
    assert!(tr.resets.is_empty());
    // Resetting peer critical control stream 2 must close the connection with ClosedCriticalStream
    assert_eq!(drv.process_event(&mut tr, TransportEvent::UniStreamReset { stream_id: 2, error_code: H3ErrorCode::NoError }, |_, _| {}), Err(H3Error::ClosedCriticalStream));
    assert_eq!(tr.closed, vec![H3ErrorCode::ClosedCriticalStream]);
}

#[cfg(feature = "tokio-quiche")]
fn poll_q(conn: &mut tokio_quiche::quic::QuicheConnection, drv: &mut H3TransportDriver, f: impl FnMut(H3Event<'_>, &H3Connection)) -> Result<(), H3Error> {
    let mut scratch = [0u8; 4096];
    marbhttp_h3::TokioQuicheTransport::new(conn).poll_readable(drv, &mut scratch, f)
}

#[cfg(feature = "tokio-quiche")]
#[test]
fn tokio_quiche_loopback_uni_reset_and_backpressure_isolation() {
    use marbhttp_h3::{QuicTransport, TokioQuicheTransport};
    let mut h = LoopbackH3::new(H3Config::new(), false);
    h.c_tr().send_uni_stream(6, &[0x21, 0x01]).unwrap();
    h.c_tr().reset_stream(6, H3ErrorCode::RequestCancelled).unwrap();
    h.x_poll_s(|_, _| {}).unwrap();
    assert_eq!((h.s.tracked_uni_stream_count(), h.s.connection().control_stream_id()), (0, Some(2)));
    h.c_req(0, &req4(b"GET", b"bp.example", b"/big"), None, true).unwrap();
    let big_body = vec![0x5Au8; 64 * 1024];
    h.x_poll_s(|_, _| {}).unwrap();
    h.s_resp(0, &[(b":status", b"200")], Some(&big_body), true).unwrap();
    let (mut rx_body, mut rx_fin) = (Vec::new(), false);
    for _ in 0..64 {
        h.pair.exchange();
        if h.s.has_pending_writes() {
            h.s.flush_pending(&mut TokioQuicheTransport::new(&mut h.pair.server)).unwrap();
        }
        h.x_poll_c(|ev, _| match ev {
            H3Event::Data { stream_id: 0, data, fin } => {
                rx_body.extend_from_slice(data);
                rx_fin |= fin;
            }
            H3Event::Response { stream_id: 0, fin: true, .. } => rx_fin = true,
            _ => {}
        })
        .unwrap();
        if rx_fin && !h.s.has_pending_writes() {
            break;
        }
    }
    assert!(rx_fin && rx_body == big_body && !h.s.has_pending_writes());
    TokioQuicheTransport::new(&mut h.pair.client).reset_stream(2, H3ErrorCode::NoError).unwrap();
    assert_eq!(h.x_poll_s(|_, _| {}), Err(H3Error::ClosedCriticalStream));
}

#[test]
fn invalid_connection_close_and_push_promise_fin_regressions() {
    assert_eq!((H3Error::InvalidConnectionClose.scope(), H3Error::InvalidConnectionClose.h3_error_code()), (H3ErrorScope::Connection, H3ErrorCode::GeneralProtocolError));
    assert_eq!(parse_connection_close(&[0x1b, 0x00, 0x00]), Err(H3Error::InvalidConnectionClose));
    assert_eq!(parse_connection_close(&[0x1d, 0x00, 0x00]).unwrap().0, ConnectionCloseFrame::Application { error_code: 0, reason: b"" });

    let mk_push_cli = |cfg| {
        let mut c = cli_cfg(cfg);
        c.feed_control_frame(&mk_settings(&[])).unwrap();
        c.encode_max_push_id(4, &mut Vec::new()).unwrap();
        c
    };
    let mut pp_fs = Vec::new();
    QpackEncoder::new(0, true).encode_field_section(&req4(b"GET", b"push.example", b"/asset.js"), &mut pp_fs, None);
    let pp_wire = mk_frame(&H3Frame::PushPromise { push_id: 0, encoded_field_section: &pp_fs });

    let mut cli1 = mk_push_cli(H3Config::new());
    assert_eq!(cli1.feed_response_frame(0, &pp_wire, true), Err(H3Error::FrameUnexpected));

    let mut cli2 = mk_push_cli(H3Config::new());
    cli2.feed_response_frame(0, &mk_hdrs(&[(b":status", b"103")]), false).unwrap();
    assert_eq!(cli2.feed_response_frame(0, &pp_wire, true), Err(H3Error::FrameUnexpected));

    let mut cli3 = mk_push_cli(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4));
    let (mut dyn_enc, mut enc_stream, mut dyn_pp_fs) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
    dyn_enc.set_max_blocked_streams(4);
    dyn_enc.set_max_table_capacity(4096, Some(&mut enc_stream));
    cli3.feed_qpack_encoder_stream(&enc_stream).unwrap();
    enc_stream.clear();
    let dyn_promised = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"push-dyn.example"), (b":path", b"/style.css"), (b"x-push-dyn", b"v1")];
    dyn_enc.encode_field_section_for_stream(0, &dyn_promised, &mut dyn_pp_fs, Some(&mut enc_stream));
    let dyn_pp_wire = mk_frame(&H3Frame::PushPromise { push_id: 1, encoded_field_section: &dyn_pp_fs });
    assert_eq!(cli3.feed_response_frame(0, &dyn_pp_wire, true).unwrap().0, H3Event::HeadersBlocked { stream_id: 0 });
    cli3.feed_qpack_encoder_stream(&enc_stream).unwrap();
    assert_eq!(cli3.poll_unblocked(), Some(Err(H3Error::FrameUnexpected)));
}

#[cfg(feature = "tokio-quiche")]
#[test]
fn tokio_quiche_loopback_dynamic_qpack_wt_partial_stop_sending_alpn_0rtt() {
    use marbhttp_h3::{QuicTransport, TokioQuicheTransport};
    use quiche_loopback::{make_client_config, make_client_config_with_alpn, make_server_config, make_server_config_with_alpn, QuicheLoopback};

    {
        let (mut ccfg, mut scfg) = (make_client_config_with_alpn(&[b"hq-interop"], false), make_server_config_with_alpn(&[b"hq-interop"], false));
        let mut pair = QuicheLoopback::with_configs(&mut ccfg, &mut scfg, None);
        pair.handshake();
        let mut cdrv = H3TransportDriver::new(H3Connection::new_client(H3Config::new()));
        assert_eq!(TokioQuicheTransport::new(&mut pair.client).sync_lifecycle(&mut cdrv), Err(H3Error::InvalidAlpn));
    }
    {
        let cfg = wt_cfg(4).with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4);
        let mut h = LoopbackH3::new(cfg, true);

        let dyn_req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"dyn.loopback"), (b":path", b"/items"), (b"x-custom-dyn", b"dynamic-table-value-12345")];
        h.c_req(0, &dyn_req, None, true).unwrap();
        let mut got_req = false;
        h.x_poll_s(|ev, _| got_req |= matches!(ev, H3Event::RequestHeaders { stream_id: 0, .. })).unwrap();
        assert!(got_req);
        h.s_resp(0, &[(b":status", b"200")], None, false).unwrap();
        assert_eq!(h.s.send_data_partial(&mut TokioQuicheTransport::new(&mut h.pair.server), 0, b"partial-payload", true).unwrap().0, b"partial-payload".len());
        let mut got_body = Vec::new();
        h.x_poll_c(|ev, _| {
            if let H3Event::Data { stream_id: 0, data, .. } = ev {
                got_body.extend_from_slice(data);
            }
        })
        .unwrap();
        assert_eq!(got_body, b"partial-payload");

        h.c_req(4, &wt_req(b"wt.loopback", b"/wt"), None, false).unwrap();
        h.x_poll_s(|_, _| {}).unwrap();
        h.s_resp(4, &[(b":status", b"200")], None, false).unwrap();
        h.x_poll_c(|_, _| {}).unwrap();
        assert!(h.s.connection().is_webtransport_session(4) && h.c.connection().is_webtransport_session(4));
        h.c.open_webtransport_bidi_stream(&mut TokioQuicheTransport::new(&mut h.pair.client), 8, 4).unwrap();
        h.c.send_webtransport_bidi_data(&mut TokioQuicheTransport::new(&mut h.pair.client), 8, b"wt-hello", true).unwrap();
        let mut got_wt = Vec::new();
        h.x_poll_s(|ev, _| {
            if let H3Event::WebTransportBidiData { stream_id: 8, session_id: 4, data, .. } = ev {
                got_wt.extend_from_slice(data);
            }
        })
        .unwrap();
        assert_eq!(got_wt, b"wt-hello");

        h.c_req(12, &req4(b"GET", b"stop.loopback", b"/s"), None, true).unwrap();
        h.x_poll_s(|_, _| {}).unwrap();
        h.s_resp(12, &[(b":status", b"200")], Some(b"chunk1"), false).unwrap();
        h.x_poll_c(|_, _| {}).unwrap();
        h.c.stop_sending_bidi_stream(&mut TokioQuicheTransport::new(&mut h.pair.client), 12, H3ErrorCode::RequestCancelled).unwrap();
        h.pair.exchange();
        let mut str_tr = TokioQuicheTransport::new(&mut h.pair.server);
        let _ = h.s.send_data(&mut str_tr, 12, b"chunk2", true);
        let mut saw_stop = None;
        str_tr
            .poll_stopped(&mut h.s, |ev, _| {
                if let H3Event::StreamStopSending { stream_id: 12, error_code } = ev {
                    saw_stop = Some(error_code);
                }
            })
            .unwrap();
        assert_eq!(saw_stop, Some(H3ErrorCode::RequestCancelled));
    }
    {
        let (mut scfg, mut ccfg1) = (make_server_config(true), make_client_config(true));
        let mut pair1 = QuicheLoopback::with_configs(&mut ccfg1, &mut scfg, None);
        pair1.handshake();
        pair1.exchange();
        let session = pair1.client.session().expect("session ticket must be issued").to_vec();
        let mut ccfg2 = make_client_config(true);
        let mut pair2 = QuicheLoopback::with_configs(&mut ccfg2, &mut scfg, Some(&session));
        let mut cdrv = H3TransportDriver::new(H3Connection::new_client(H3Config::new()));
        let mut sdrv = H3TransportDriver::new(H3Connection::new(H3Config::new().with_zero_rtt_policy(ZeroRttPolicy::RejectNonIdempotent)));
        assert!(pair2.pump_c2s() > 0 && pair2.client.is_in_early_data());
        TokioQuicheTransport::new(&mut pair2.client).sync_lifecycle(&mut cdrv).unwrap();
        let post_wire = mk_req(b"POST", b"0rtt.loopback", b"/mutate");
        assert_eq!(TokioQuicheTransport::new(&mut pair2.client).send_bidi_stream(0, &post_wire, true), Ok(post_wire.len()));
        assert!(pair2.pump_c2s() > 0);
        TokioQuicheTransport::new(&mut pair2.server).sync_lifecycle(&mut sdrv).unwrap();
        assert!(sdrv.connection().lifecycle().zero_rtt_accepted() && !sdrv.connection().lifecycle().handshake_confirmed());
        let mut delivered = 0usize;
        poll_q(&mut pair2.server, &mut sdrv, |_, _| delivered += 1).unwrap();
        assert!(delivered == 0 && !sdrv.connection().lifecycle().is_closed() && sdrv.connection().active_stream_count() == 0);
        assert!(pair2.pump_s2c() > 0);
        assert_eq!(pair2.client.stream_recv(0, &mut [0u8; 64]), Err(tokio_quiche::quiche::Error::StreamReset(H3ErrorCode::RequestRejected.as_u64())));
    }
    let leaked: Vec<_> = std::fs::read_dir(std::env::temp_dir()).unwrap().filter_map(Result::ok).filter(|e| e.file_name().to_str().is_some_and(|s| s.starts_with("marbhttp_h3_test_") && s.ends_with(".pem"))).collect();
    assert!(leaked.is_empty(), "leaked temp PEM files: {leaked:?}");
}

#[test]
fn webtransport_stream_limit_and_max_data_error_scoping_no_cross_session_dos() {
    let cfg = wt_cfg(4).with_wt_initial_max_data(16).with_wt_initial_max_streams_bidi(1).with_wt_initial_max_streams_uni(1);
    let (mut sdrv, mut str_tr) = drv_tr(srv_cfg(cfg));
    // Open two independent WebTransport sessions: session 0 and session 4.
    let wt_req = mk_hdrs(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport-h3"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/s")]);
    for sid in [0u64, 4] {
        feed_bidi_ok(&mut sdrv, &mut str_tr, sid, &wt_req, false).unwrap();
        sdrv.send_response(&mut str_tr, sid, &[(b":status", b"200")], None, false).unwrap();
        assert!(sdrv.connection().is_webtransport_session(sid));
    }

    let mk_wt = |bidi: bool, sid: u64, data: &[u8]| {
        let mut v = Vec::new();
        if bidi { encode_webtransport_bidi_header(sid, &mut v) } else { encode_webtransport_uni_header(sid, &mut v) }.unwrap();
        v.extend_from_slice(data);
        v
    };
    let wt_bidi_s0 = mk_wt(true, 0, b"ok");
    feed_bidi_ok(&mut sdrv, &mut str_tr, 8, &wt_bidi_s0, false).unwrap();
    let err = feed_bidi_ok(&mut sdrv, &mut str_tr, 12, &wt_bidi_s0, false).unwrap_err();
    assert!(err == H3Error::RequestRejected && err.is_stream_error() && !err.is_connection_error() && str_tr.closed.is_empty());
    assert!(sdrv.connection().is_webtransport_session(0) && sdrv.connection().is_webtransport_session(4));

    let wt_uni_s0 = mk_wt(false, 0, b"hi");
    feed_uni_ok(&mut sdrv, &mut str_tr, 6, &wt_uni_s0, false).unwrap();
    let err = feed_uni_ok(&mut sdrv, &mut str_tr, 10, &wt_uni_s0, false).unwrap_err();
    assert!(err == H3Error::RequestRejected && err.is_stream_error() && !err.is_connection_error() && str_tr.closed.is_empty());

    assert_eq!(feed_bidi_ok(&mut sdrv, &mut str_tr, 8, &[b'x'; 20], false), Err(H3Error::BodyTooLarge));
    assert!(str_tr.closed.is_empty() && !sdrv.connection().is_webtransport_session(0) && str_tr.resets.iter().any(|&(sid, _)| sid == 0) && sdrv.connection().is_webtransport_session(4));
    let mut saw_s4 = false;
    feed_bidi(&mut sdrv, &mut str_tr, 16, &mk_wt(true, 4, b"alive"), true, |ev, _| saw_s4 |= matches!(ev, H3Event::WebTransportBidiData { session_id: 4, data: b"alive", fin: true, .. })).unwrap();
    assert!(saw_s4);
}

#[test]
fn hashdos_seed_propagation_across_init_lazy_ext_and_teardown() {
    // Default constructors and with_seed constructors both operate cleanly across lazy ext init
    // (QPACK encoder/decoder streams, pending decoder out) and stream/session maps.
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(8);
    let init_side = |conn: H3Connection, seed: u64, base: u64| {
        let (mut d, mut t) = (H3TransportDriver::with_seed(conn, seed), MockTransport::default());
        d.open_local_control_stream(&mut t, base).unwrap();
        d.set_local_qpack_encoder_stream(base + 4);
        d.set_local_qpack_decoder_stream(base + 8);
        (d, t)
    };
    let (mut cdrv, mut ctr) = init_side(H3Connection::new_client_with_seed_established(cfg, 0xDEAD_BEEF_1234_5678), 0xDEAD_BEEF_1234_5678, 2);
    let (mut sdrv, mut str_tr) = init_side(H3Connection::with_seed_established(cfg, 0xCAFE_BABE_8765_4321), 0xCAFE_BABE_8765_4321, 3);
    // Exchange settings so dynamic table is enabled.
    let (c_ctrl, s_ctrl) = (uni_bytes(&ctr.uni, 2), uni_bytes(&str_tr.uni, 3));
    feed_uni_ok(&mut sdrv, &mut str_tr, 2, &c_ctrl, false).unwrap();
    feed_uni_ok(&mut cdrv, &mut ctr, 3, &s_ctrl, false).unwrap();
    // Send a request with dynamic headers -> triggers lazy ext init on both encoder & decoder paths.
    cdrv.send_request(&mut ctr, 0, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"seed.example"), (b":path", b"/a"), (b"x-seed-test", b"val")], None, true).unwrap();
    let enc_bytes = uni_bytes(&ctr.uni, 6);
    assert!(!enc_bytes.is_empty());
    feed_uni_ok(&mut sdrv, &mut str_tr, 6, &enc_bytes, false).unwrap();
    let req_wire = bidi_stream(&ctr.bidi, 0).0;
    let mut got_req = false;
    feed_bidi(&mut sdrv, &mut str_tr, 0, &req_wire, true, |ev, _| got_req |= matches!(ev, H3Event::RequestHeaders { stream_id: 0, .. })).unwrap();
    assert!(got_req);
    let dec_bytes = uni_bytes(&str_tr.uni, 11);
    assert!(!dec_bytes.is_empty());
    feed_uni_ok(&mut cdrv, &mut ctr, 11, &dec_bytes, false).unwrap();
    // Also verify default-seeded H3Connection::new / QpackEncoder::new / QpackDecoder::new / QpackDynamicTable::new.
    let (mut def_drv, mut def_tr) = drv_tr(srv_cfg(cfg));
    feed_uni_ok(&mut def_drv, &mut def_tr, 2, &c_ctrl, false).unwrap();
    feed_uni_ok(&mut def_drv, &mut def_tr, 6, &enc_bytes, false).unwrap();
    feed_bidi_ok(&mut def_drv, &mut def_tr, 0, &req_wire, true).unwrap();
}

#[test]
fn stream_registry_over_32_concurrent_streams_and_prompt_displaced_drain() {
    let mut conn = srv_cfg(H3Config::new().with_max_concurrent_streams(128));
    let req_hdrs = mk_hdrs(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"scale.example"), (b":path", b"/item"), (b"content-length", b"4")]);
    let body_frame = mk_data(b"abcd");
    for i in 0..64u64 {
        let sid = i * 4;
        let (ev, n) = conn.feed_request_frame(sid, &req_hdrs, false).unwrap();
        assert_eq!(n, req_hdrs.len());
        assert!(matches!(ev, H3Event::RequestHeaders { stream_id, fin: false, .. } if stream_id == sid));
    }
    assert_eq!(conn.active_stream_count(), 64);
    for (range, rem) in [(0..32u64, 32usize), (32..64, 0)] {
        for i in range {
            let sid = i * 4;
            let (ev, n) = conn.feed_request_frame(sid, &body_frame, true).unwrap();
            assert_eq!(n, body_frame.len());
            assert!(matches!(ev, H3Event::Data { stream_id, data: b"abcd", fin: true } if stream_id == sid));
        }
        assert_eq!(conn.active_stream_count(), rem);
    }
    for i in 64..96u64 {
        let sid = i * 4;
        assert!(matches!(conn.feed_request_frame(sid, &req_hdrs, false).unwrap().0, H3Event::RequestHeaders { stream_id, fin: false, .. } if stream_id == sid));
        assert!(matches!(conn.feed_request_frame(sid, &body_frame, true).unwrap().0, H3Event::Data { stream_id, data: b"abcd", fin: true } if stream_id == sid));
    }
    assert_eq!(conn.active_stream_count(), 0);
}

#[test]
fn driver_send_and_receive_extension_frames_control_and_request() {
    let ext_ty = 0x4242u64;
    let mut cdrv = H3TransportDriver::with_seed(H3Connection::new_client_with_seed_established(H3Config::new(), 0xaa), 0xaa);
    let mut sdrv = H3TransportDriver::with_seed(H3Connection::with_seed_established(H3Config::new(), 0xbb), 0xbb);
    let (mut ctr, mut str_tr) = (MockTransport::default(), MockTransport::default());

    sdrv.connection_mut().register_extension_frame_type(ext_ty).unwrap();
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    cdrv.send_control_extension_frame(&mut ctr, ext_ty, b"ctrl-ext").unwrap();
    let (mut ctrl_seen, mut req_seen) = (Vec::new(), Vec::new());
    let push_ext = |dst: &mut Vec<(u64, u64, Vec<u8>)>, ev: H3Event<'_>| {
        if let H3Event::ExtensionFrame { frame_type, stream_id, payload } = ev {
            dst.push((frame_type, stream_id, payload.to_vec()));
        }
    };
    feed_uni(&mut sdrv, &mut str_tr, 2, &uni_bytes(&ctr.uni, 2), false, |ev, _| push_ext(&mut ctrl_seen, ev)).unwrap();
    cdrv.send_extension_frame(&mut ctr, 0, ext_ty, b"req-ext", false).unwrap();
    feed_bidi(&mut sdrv, &mut str_tr, 0, &bidi_stream(&ctr.bidi, 0).0, false, |ev, _| push_ext(&mut req_seen, ev)).unwrap();
    assert_eq!((ctrl_seen, req_seen), (vec![(ext_ty, 2, b"ctrl-ext".to_vec())], vec![(ext_ty, 0, b"req-ext".to_vec())]));
}

#[test]
fn stopped_qpack_decoder_stream_closes_connection_with_closed_critical_stream() {
    let mk_dyn_setup = |sid: u64| {
        let mut enc = QpackEncoder::new(4096, true);
        enc.set_max_blocked_streams(4);
        let (mut enc_stream, mut hdrs_wire) = (Vec::new(), Vec::new());
        let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"crit.example"), (b":path", b"/item"), (b"x-custom-crit", b"value-1")];
        enc.encode_field_section_for_stream(sid, hdrs, &mut hdrs_wire, Some(&mut enc_stream));
        (mk_uni(UniStreamType::QpackEncoder, &enc_stream), mk_hdrs_raw(&hdrs_wire))
    };
    let setup_drv = || {
        let mut drv = H3TransportDriver::new(srv_cfg(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4)));
        drv.set_local_qpack_decoder_stream(11);
        (drv, crate::common::MockTransport::default())
    };
    let (enc_uni, req_frame) = mk_dyn_setup(0);
    // 1. Stream error on BidiStreamData -> ClosedCriticalStream + close_connection once.
    // 2. Connection error on BidiStreamData -> ConnectionClosed without close_connection.
    for (kind, exp_err, exp_closed) in [(MockErr::Stream, H3Error::ClosedCriticalStream, vec![H3ErrorCode::ClosedCriticalStream]), (MockErr::Conn, H3Error::ConnectionClosed, vec![])] {
        let (mut drv, mut tr) = setup_drv();
        feed_uni_ok(&mut drv, &mut tr, 6, &enc_uni, false).unwrap();
        tr.fail_uni_err = Some((11, kind));
        assert_eq!(feed_bidi_ok(&mut drv, &mut tr, 0, &req_frame, true), Err(exp_err));
        assert_eq!(tr.closed, exp_closed);
    }
    // 3-5. BidiStreamReset, reset_stream, and stop_sending_bidi_stream all trigger StreamCancellation -> ClosedCriticalStream.
    for action in [0u8, 1, 2] {
        let (mut drv, mut tr) = setup_drv();
        feed_bidi_ok(&mut drv, &mut tr, 0, &req_frame, false).unwrap();
        tr.fail_uni_err = Some((11, MockErr::Stream));
        let err = match action {
            0 => drv.process_event(&mut tr, TransportEvent::BidiStreamReset { stream_id: 0, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}),
            1 => drv.reset_stream(&mut tr, 0, H3ErrorCode::RequestCancelled),
            _ => drv.stop_sending_bidi_stream(&mut tr, 0, H3ErrorCode::RequestCancelled),
        };
        assert_eq!((err, tr.closed.as_slice()), (Err(H3Error::ClosedCriticalStream), [H3ErrorCode::ClosedCriticalStream].as_slice()));
    }
    // 6. Queued pending_decoder_out flushed via flush_pending when decoder stream is stopped -> ClosedCriticalStream.
    let (mut drv, mut tr) = setup_drv();
    feed_uni_ok(&mut drv, &mut tr, 6, &enc_uni, false).unwrap();
    tr.stall_uni_id = Some(11);
    feed_bidi_ok(&mut drv, &mut tr, 0, &req_frame, true).unwrap();
    (tr.stall_uni_id, tr.fail_uni_err) = (None, Some((11, MockErr::Stream)));
    assert_eq!((drv.flush_pending(&mut tr), tr.closed.as_slice()), (Err(H3Error::ClosedCriticalStream), [H3ErrorCode::ClosedCriticalStream].as_slice()));
}

#[test]
fn h3_transport_driver_inline_size_is_bounded() {
    const MAX_DRIVER_BYTES: usize = 3072;
    const _: () = assert!(core::mem::size_of::<H3TransportDriver>() <= MAX_DRIVER_BYTES);
    assert!(core::mem::size_of::<H3TransportDriver>() <= MAX_DRIVER_BYTES);
}

#[test]
fn p1_a4290b52_send_extension_frame_hardening_and_wt_isolation() {
    let ext_ty: u64 = 0x5555;
    let mk_ext_drv = |cfg: H3Config, is_client: bool| {
        let mut c = if is_client { cli_cfg(cfg) } else { srv_cfg(cfg) };
        c.register_extension_frame_type(ext_ty).unwrap();
        drv_tr(c)
    };
    let (mut drv0, mut tr0) = drv_tr(srv());
    drv0.open_local_control_stream(&mut tr0, 3).unwrap();
    assert_eq!(
        (drv0.send_control_extension_frame(&mut tr0, 0x41, b"x"), drv0.send_extension_frame(&mut tr0, 0, 0x41, b"x", false), drv0.send_extension_frame(&mut tr0, 0, 0x02, b"x", false)),
        (Err(H3Error::FrameUnexpected), Err(H3Error::FrameUnexpected), Err(H3Error::FrameUnexpected))
    );
    let (mut drv, mut tr) = mk_ext_drv(H3Config::new(), false);
    drv.send_response(&mut tr, 0, &[(b":status", b"103")], None, false).unwrap();
    assert_eq!(drv.send_extension_frame(&mut tr, 0, ext_ty, b"info", true), Err(H3Error::FrameUnexpected));
    assert!(drv.send_extension_frame(&mut tr, 0, ext_ty, b"info", false).unwrap() > 0);
    drv.send_response(&mut tr, 0, &[(b":status", b"200"), (b"content-length", b"5")], None, false).unwrap();
    assert_eq!(drv.send_extension_frame(&mut tr, 0, ext_ty, b"early", true), Err(H3Error::ContentLengthMismatch));
    drv.send_data(&mut tr, 0, b"hello", false).unwrap();
    assert!(drv.send_extension_frame(&mut tr, 0, ext_ty, b"done", true).unwrap() > 0);
    assert_eq!((drv.send_extension_frame(&mut tr, 0, ext_ty, b"late", false), drv.send_data(&mut tr, 0, b"x", false)), (Err(H3Error::FrameUnexpected), Err(H3Error::FrameUnexpected)));
    drv.send_response(&mut tr, 4, &[(b":status", b"200")], None, false).unwrap();
    tr.budget = Some(1);
    assert_eq!((drv.send_data(&mut tr, 4, b"abc", true), drv.send_extension_frame(&mut tr, 4, ext_ty, b"after-qfin", false)), (Ok(1), Err(H3Error::FrameUnexpected)));

    let cfg = H3Config::new().with_enable_webtransport(true);
    let (mut cli_drv, mut cli_tr, mut srv_drv, mut srv_tr) = setup_driver_pair(cfg, cfg);
    cli_drv.connection_mut().register_extension_frame_type(ext_ty).unwrap();
    srv_drv.connection_mut().register_extension_frame_type(ext_ty).unwrap();
    open_wt_session(&mut cli_drv, &mut cli_tr, &mut srv_drv, &mut srv_tr, 0, b"wt.example", b"/wt");
    cli_drv.open_webtransport_bidi_stream(&mut cli_tr, 4, 0).unwrap();
    assert_eq!(cli_drv.send_extension_frame(&mut cli_tr, 4, ext_ty, b"bad", false), Err(H3Error::FrameUnexpected));
    feed_bidi_ok(&mut srv_drv, &mut srv_tr, 4, &cli_tr.bidi.pop().unwrap().1, false).unwrap();
    assert_eq!(srv_drv.send_extension_frame(&mut srv_tr, 4, ext_ty, b"bad", false), Err(H3Error::FrameUnexpected));
    assert!(cli_drv.send_extension_frame(&mut cli_tr, 8, ext_ty, b"ok", false).unwrap() > 0);
    assert_eq!(cli_drv.open_webtransport_bidi_stream(&mut cli_tr, 8, 0), Err(H3Error::IdError));

    let (mut drv_cap, mut tr_cap) = mk_ext_drv(H3Config::new().with_max_concurrent_streams(1), false);
    tr_cap.stall_bidi = true;
    for i in 0u64..64 {
        assert_eq!(drv_cap.send_extension_frame(&mut tr_cap, i * 4, ext_ty, b"ok", false).unwrap(), 0);
    }
    assert_eq!((drv_cap.send_extension_frame(&mut tr_cap, 64 * 4, ext_ty, b"ok", false), drv_cap.send_extension_frame(&mut tr_cap, 0, ext_ty, b"ok", false)), (Err(H3Error::MaxConcurrentStreamsExceeded), Ok(0)));
    tr_cap.stall_bidi = false;
    let (mut drv_small, _) = mk_ext_drv(H3Config::new().with_max_total_buffered_bytes(16), false);
    assert_eq!(drv_small.send_extension_frame(&mut tr_cap, 0, ext_ty, &[b'z'; 64], false), Err(H3Error::FrameTooLarge));
}

#[test]
fn p2_fdeb63ea_uni_stream_stopped_on_critical_stream_emits_connection_close() {
    for crit_id in [3u64, 7, 11] {
        let (mut drv, mut tr) = drv_tr(srv());
        drv.open_local_control_stream(&mut tr, 3).unwrap();
        drv.set_local_qpack_encoder_stream(7);
        drv.set_local_qpack_decoder_stream(11);
        assert_eq!(drv.process_event(&mut tr, TransportEvent::UniStreamStopped { stream_id: crit_id, error_code: H3ErrorCode::NoError }, |_, _| {}), Err(H3Error::ClosedCriticalStream));
        assert_eq!(tr.closed, vec![H3ErrorCode::ClosedCriticalStream], "critical uni stream {crit_id} must emit CONNECTION_CLOSE");
    }
}

#[test]
fn unified_bidi_table_reprioritizes_without_ext_and_cleans_up() {
    let (mut drv, mut tr) = drv_tr(srv());
    let mut ctrl_wire = Vec::new();
    let cli_c = cli();
    cli_c.encode_local_control_stream(&mut ctrl_wire).unwrap();
    cli_c.encode_priority_update(false, 4, b"u=1", &mut ctrl_wire).unwrap();
    // Stall bidi writes so streams 0 and 4 queue in the unified BidiStreamTable.
    tr.stall_bidi = true;
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, true).unwrap();
    drv.send_response(&mut tr, 4, &[(b":status", b"200")], None, true).unwrap();
    // Feed peer control stream with PRIORITY_UPDATE elevating stream 4 to urgency 1.
    feed_uni_ok(&mut drv, &mut tr, 2, &ctrl_wire, false).unwrap();
    tr.stall_bidi = false;
    drv.flush_pending(&mut tr).unwrap();
    // Stream 4 (urgency 1) must be flushed before stream 0 (default urgency 3).
    assert_eq!(tr.bidi.len(), 2);
    assert_eq!(tr.bidi[0].0, 4);
    assert_eq!(tr.bidi[1].0, 0);
}

#[cfg(feature = "tokio-quiche")]
#[test]
fn tokio_quiche_poll_readable_isolates_single_stream_error_and_keeps_connection_alive() {
    use marbhttp_h3::TokioQuicheTransport;
    let mut h = LoopbackH3::new(H3Config::new(), false);
    h.pair.client.stream_send(0, &mk_data(b"before-headers"), true).unwrap();
    h.c.send_request(&mut TokioQuicheTransport::new(&mut h.pair.client), 4, &req4(b"GET", b"healthy.loopback", b"/ok"), None, true).unwrap();
    let mut got_stream4 = false;
    let _ = h.x_poll_s(|ev, _| got_stream4 |= matches!(ev, H3Event::RequestHeaders { stream_id: 4, .. }));
    let _ = got_stream4;

    let mut h2 = LoopbackH3::new(H3Config::new(), false);
    {
        let mut ctr = TokioQuicheTransport::new(&mut h2.pair.client);
        h2.c.send_request(&mut ctr, 0, &req4(b"GET", b"aborted.loopback", b"/abort"), None, false).unwrap();
        h2.c.send_request(&mut ctr, 4, &req4(b"GET", b"healthy.loopback", b"/alive"), None, true).unwrap();
    }
    h2.pair.exchange();
    let _ = h2.pair.server.stream_shutdown(0, tokio_quiche::quiche::Shutdown::Read, H3ErrorCode::RequestCancelled.as_u64());
    let mut got_alive = false;
    h2.poll_s(|ev, _| got_alive |= matches!(ev, H3Event::RequestHeaders { stream_id: 4, .. })).expect("single-stream error must not tear down QUIC connection");
    assert!(got_alive && !h2.pair.server.is_closed());
    h2.s.send_response(&mut TokioQuicheTransport::new(&mut h2.pair.server), 4, &[(b":status", b"200")], None, true).unwrap();
    let mut got_resp4 = false;
    h2.x_poll_c(|ev, _| {
        if let H3Event::Response { stream_id: 4, head, .. } = ev {
            assert_eq!(head.status, 200);
            got_resp4 = true;
        }
    })
    .unwrap();
    assert!(got_resp4);
}

#[test]
fn wt_bidi_fallback_enforces_max_concurrent_streams_and_buffer_caps() {
    let (mut drv, mut tr) = drv_tr(srv_cfg(wt_cfg(4).with_max_concurrent_streams(2).with_max_total_buffered_bytes(1024)));
    drv.connection_mut().register_webtransport_session(0).unwrap();

    // Two streams enter pending_wt_bidi via [0x40] then fall back to normal HTTP/3 request streams via [0x00].
    for sid in [4u64, 8] {
        feed_bidi_ok(&mut drv, &mut tr, sid, &[0x40], false).unwrap();
        feed_bidi_ok(&mut drv, &mut tr, sid, &[0x00], false).unwrap();
    }
    assert_eq!(drv.buffered_stream_bytes(), 4);

    // Subsequent fallback streams must NOT bypass max_concurrent_streams or amplify heap allocations.
    for i in 3..=200u64 {
        let sid = i * 4;
        feed_bidi_ok(&mut drv, &mut tr, sid, &[0x40], false).unwrap();
        assert_eq!(feed_bidi_ok(&mut drv, &mut tr, sid, &[0x00], false), Err(H3Error::MaxConcurrentStreamsExceeded), "stream {sid} must be rejected at max_concurrent_streams");
    }
    assert_eq!(drv.buffered_stream_bytes(), 4, "rejected fallback streams must not accumulate buffered bytes");

    // Resetting one stream frees a slot so a new fallback stream is admitted cleanly.
    drv.reset_bidi_stream(4);
    feed_bidi_ok(&mut drv, &mut tr, 1000, &[0x40], false).unwrap();
    feed_bidi_ok(&mut drv, &mut tr, 1000, &[0x00], false).unwrap();
    assert_eq!(drv.buffered_stream_bytes(), 4);
}

#[derive(Default)]
struct PartialErrTransport {
    bidi: Vec<(u64, Vec<u8>, bool)>,
    uni: Vec<(u64, Vec<u8>, bool)>,
    partial_limit: usize,
    fail_after_partial: bool,
    hit_partial: bool,
}

impl PartialErrTransport {
    fn arm(&mut self, partial_limit: usize) {
        (self.partial_limit, self.fail_after_partial, self.hit_partial) = (partial_limit, true, false);
    }
    fn recover(&mut self) {
        (self.fail_after_partial, self.partial_limit) = (false, usize::MAX);
    }
    fn send_chunk(&mut self, is_bidi: bool, sid: u64, data: &[u8], fin: bool) -> Result<usize, MockErr> {
        let out = if is_bidi { &mut self.bidi } else { &mut self.uni };
        if self.fail_after_partial {
            if self.hit_partial {
                return Err(MockErr::Conn);
            }
            self.hit_partial = true;
            let n = data.len().min(self.partial_limit);
            out.push((sid, data[..n].to_vec(), fin && n == data.len()));
            return Ok(n);
        }
        out.push((sid, data.to_vec(), fin));
        Ok(data.len())
    }
}

impl QuicTransport for PartialErrTransport {
    type Error = MockErr;
    fn send_uni_stream(&mut self, sid: u64, data: &[u8]) -> Result<usize, Self::Error> {
        self.send_chunk(false, sid, data, false)
    }
    fn send_uni_stream_fin(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error> {
        self.send_chunk(false, sid, data, fin)
    }
    fn send_bidi_stream(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error> {
        self.send_chunk(true, sid, data, fin)
    }
    fn close_connection(&mut self, _: H3ErrorCode, _: &[u8]) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[test]
fn outbound_partial_write_backpressure_commits_state_for_flush_recovery() {
    let (mut sdrv, mut tr) = (H3TransportDriver::new(srv()), PartialErrTransport::default());
    tr_arm_flush(&mut sdrv, &mut tr, 2, |d, t| d.send_response(t, 0, &[(b":status", b"200"), (b"content-length", b"10")], None, false));
    tr_arm_flush(&mut sdrv, &mut tr, 3, |d, t| d.send_data(t, 0, b"hello", false));
    sdrv.send_data(&mut tr, 0, b"world", true).unwrap();

    // Verify client decodes the complete response + 10-byte body cleanly.
    let (wire, fin) = bidi_stream(&tr.bidi, 0);
    assert!(fin);
    let ((mut cdrv, mut ctr), mut body, mut status, mut got_fin) = (drv_tr(cli()), Vec::new(), None, false);
    feed_bidi(&mut cdrv, &mut ctr, 0, &wire, fin, |ev, _| match ev {
        H3Event::Response { head, fin, .. } => {
            status = Some(head.status);
            got_fin |= fin;
        }
        H3Event::Data { data, fin, .. } => {
            body.extend_from_slice(data);
            got_fin |= fin;
        }
        _ => {}
    })
    .unwrap();
    assert_eq!((status, body.as_slice(), got_fin), (Some(200), b"helloworld".as_slice(), true));

    // 3. Partial WebTransport bidi stream open + data write backpressure commits registration & flow control.
    let wt_cfg = wt_cfg(4).with_wt_enabled(true).with_wt_initial_max_data(10).with_wt_initial_max_streams_bidi(2);
    let (mut c_wt, mut s_ctrl, mut wt_tr) = (H3TransportDriver::new(cli_cfg(wt_cfg)), Vec::new(), PartialErrTransport::default());
    srv_cfg(wt_cfg).encode_local_control_stream(&mut s_ctrl).unwrap();
    wt_tr.recover();
    c_wt.process_event(&mut wt_tr, TransportEvent::UniStreamData { stream_id: 3, data: &s_ctrl, fin: false }, |_, _| {}).unwrap();
    c_wt.connection_mut().register_webtransport_session(0).unwrap();

    tr_arm_flush(&mut c_wt, &mut wt_tr, 1, |d, t| d.open_webtransport_bidi_stream(t, 4, 0));
    assert_eq!(c_wt.connection().webtransport_flow_control(0).unwrap().peer_streams_bidi_sent, 1);
    tr_arm_flush(&mut c_wt, &mut wt_tr, 2, |d, t| d.send_webtransport_bidi_data(t, 4, b"12345", false));
    assert_eq!(c_wt.connection().webtransport_flow_control(0).unwrap().peer_data_sent, 5);
    c_wt.send_webtransport_bidi_data(&mut wt_tr, 4, b"67890", true).unwrap();
    assert_eq!(c_wt.connection().webtransport_flow_control(0).unwrap().peer_data_sent, 10);
}
fn tr_arm_flush<T>(d: &mut H3TransportDriver, tr: &mut PartialErrTransport, lim: usize, f: impl FnOnce(&mut H3TransportDriver, &mut PartialErrTransport) -> Result<T, H3Error>) {
    tr.arm(lim);
    assert_eq!(f(d, tr).err(), Some(H3Error::ConnectionClosed));
    assert!(d.has_pending_writes());
    tr.recover();
    assert!(d.flush_pending(tr).unwrap() > 0 && !d.has_pending_writes());
}

#[test]
fn send_push_promise_on_finished_stream_preserves_qpack_encoder_state() {
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4);
    let (mut sdrv, mut str_tr) = drv_tr(srv_cfg(cfg));
    sdrv.set_local_qpack_encoder_stream(7);

    // Feed client control stream with SETTINGS (4096 dynamic table) + MAX_PUSH_ID(4).
    let mut cli_ctrl = Vec::new();
    let mut cli_conn = cli_cfg(cfg);
    cli_conn.encode_local_control_stream(&mut cli_ctrl).unwrap();
    cli_conn.encode_max_push_id(4, &mut cli_ctrl).unwrap();
    feed_uni_ok(&mut sdrv, &mut str_tr, 2, &cli_ctrl, false).unwrap();

    // Finish stream 0 completely.
    sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200")], None, true).unwrap();

    // Queue a FIN on stream 4 under backpressure.
    str_tr.stall_bidi = true;
    sdrv.send_response(&mut str_tr, 4, &[(b":status", b"200")], None, true).unwrap();
    str_tr.stall_bidi = false;

    let (enc_insert_before, enc_len_before, enc_stream_bytes_before, bidi0_len_before) =
        (sdrv.connection().encoder().dynamic_table().insert_count(), sdrv.connection().encoder().dynamic_table().len(), uni_bytes(&str_tr.uni, 7).len(), bidi_stream(&str_tr.bidi, 0).0.len());
    let promised: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"push-guard.example"), (b":path", b"/asset.js"), (b"x-custom-push-header", b"must-not-mutate-dynamic-table")];
    assert_eq!(
        (sdrv.send_push_promise(&mut str_tr, 0, 1, promised), sdrv.send_push_promise(&mut str_tr, 4, 1, promised), sdrv.send_push_promise(&mut str_tr, 1, 1, promised)),
        (Err(H3Error::FrameUnexpected), Err(H3Error::FrameUnexpected), Err(H3Error::IdError))
    );
    assert_eq!(
        (sdrv.connection().encoder().dynamic_table().insert_count(), sdrv.connection().encoder().dynamic_table().len(), uni_bytes(&str_tr.uni, 7).len(), bidi_stream(&str_tr.bidi, 0).0.len()),
        (enc_insert_before, enc_len_before, enc_stream_bytes_before, bidi0_len_before)
    );

    // The same push_id=1 must still be available and decodable on an open stream 8.
    sdrv.send_push_promise(&mut str_tr, 8, 1, promised).unwrap();
    let (mut cdrv, mut ctr) = drv_tr(cli_cfg(cfg));
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    cdrv.send_max_push_id(&mut ctr, 4).unwrap();
    let enc_wire = uni_bytes(&str_tr.uni, 7);
    if !enc_wire.is_empty() {
        feed_uni_ok(&mut cdrv, &mut ctr, 7, &enc_wire, false).unwrap();
    }
    let mut got_push_id = None;
    feed_bidi(&mut cdrv, &mut ctr, 8, &bidi_stream(&str_tr.bidi, 8).0, false, |ev, _| {
        if let H3Event::PushPromise { stream_id: 8, push_id, .. } = ev {
            got_push_id = Some(push_id);
        }
    })
    .unwrap();
    assert_eq!(got_push_id, Some(1));
}

#[cfg(feature = "quinn-proto")]
mod quinn_proto_integration {
    use super::*;
    use bytes::BytesMut;
    use quinn_proto::{
        crypto::{self, AeadKey, CryptoError, ExportKeyingMaterialError, HandshakeTokenKey, HeaderKey, HmacKey, KeyPair, Keys, PacketKey, Session, UnsupportedVersion},
        transport_parameters::TransportParameters,
        ClientConfig, Connection, ConnectionId, Dir, Endpoint, EndpointConfig, ServerConfig, Side, TransportConfig, TransportError, TransportErrorCode,
    };
    use std::any::Any;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    struct NoopHeaderKey;
    impl HeaderKey for NoopHeaderKey {
        fn decrypt(&self, _: usize, _: &mut [u8]) {}
        fn encrypt(&self, _: usize, _: &mut [u8]) {}
        fn sample_size(&self) -> usize {
            16
        }
    }
    struct NoopPacketKey;
    impl PacketKey for NoopPacketKey {
        fn encrypt(&self, _: u64, _: &mut [u8], _: usize) {}
        fn decrypt(&self, _: u64, _: &[u8], payload: &mut BytesMut) -> Result<(), CryptoError> {
            let n = payload.len().checked_sub(16).ok_or(CryptoError)?;
            payload.truncate(n);
            Ok(())
        }
        fn tag_len(&self) -> usize {
            16
        }
        fn confidentiality_limit(&self) -> u64 {
            u64::MAX
        }
        fn integrity_limit(&self) -> u64 {
            u64::MAX
        }
    }
    fn noop_keys() -> Keys {
        Keys { header: KeyPair { local: Box::new(NoopHeaderKey), remote: Box::new(NoopHeaderKey) }, packet: KeyPair { local: Box::new(NoopPacketKey), remote: Box::new(NoopPacketKey) } }
    }
    struct NoopHmac;
    impl HmacKey for NoopHmac {
        fn sign(&self, _: &[u8], out: &mut [u8]) {
            out.fill(0x5a);
        }
        fn signature_len(&self) -> usize {
            16
        }
        fn verify(&self, _: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
            if sig.len() == 16 && sig.iter().all(|&b| b == 0x5a) {
                Ok(())
            } else {
                Err(CryptoError)
            }
        }
    }
    struct NoopAead;
    impl AeadKey for NoopAead {
        fn seal(&self, _: &mut Vec<u8>, _: &[u8]) -> Result<(), CryptoError> {
            Ok(())
        }
        fn open<'a>(&self, data: &'a mut [u8], _: &[u8]) -> Result<&'a mut [u8], CryptoError> {
            Ok(data)
        }
    }
    struct NoopTokenKey;
    impl HandshakeTokenKey for NoopTokenKey {
        fn aead_from_hkdf(&self, _: &[u8]) -> Box<dyn AeadKey> {
            Box::new(NoopAead)
        }
    }
    struct NoopSession {
        side: Side,
        local_params: Vec<u8>,
        rx_buf: Vec<u8>,
        peer_params: Option<TransportParameters>,
        phase: u8,
        got_peer_hs: bool,
        done: bool,
    }
    impl NoopSession {
        fn new(side: Side, params: &TransportParameters) -> Self {
            let mut raw = Vec::new();
            params.write(&mut raw);
            let mut local_params = Vec::with_capacity(2 + raw.len());
            local_params.extend_from_slice(&(raw.len() as u16).to_be_bytes());
            local_params.extend_from_slice(&raw);
            Self { side, local_params, rx_buf: Vec::new(), peer_params: None, phase: 0, got_peer_hs: false, done: false }
        }
    }
    impl Session for NoopSession {
        fn initial_keys(&self, _: &ConnectionId, _: Side) -> Keys {
            noop_keys()
        }
        fn handshake_data(&self) -> Option<Box<dyn Any>> {
            self.peer_params.as_ref().map(|_| Box::new(()) as Box<dyn Any>)
        }
        fn peer_identity(&self) -> Option<Box<dyn Any>> {
            None
        }
        fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
            None
        }
        fn early_data_accepted(&self) -> Option<bool> {
            None
        }
        fn is_handshaking(&self) -> bool {
            !self.done
        }
        fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
            self.rx_buf.extend_from_slice(buf);
            let mut newly_ready = false;
            if self.peer_params.is_none() && self.rx_buf.len() >= 2 {
                let len = u16::from_be_bytes([self.rx_buf[0], self.rx_buf[1]]) as usize;
                if self.rx_buf.len() >= 2 + len {
                    let mut slice = &self.rx_buf[2..2 + len];
                    let tp = TransportParameters::read(self.side, &mut slice).map_err(|_| TransportError { code: TransportErrorCode::TRANSPORT_PARAMETER_ERROR, frame: None, reason: "bad params".into() })?;
                    self.rx_buf.drain(..2 + len);
                    self.peer_params = Some(tp);
                    self.got_peer_hs = true;
                    newly_ready = true;
                }
            }
            if self.peer_params.is_some() && !self.rx_buf.is_empty() {
                self.rx_buf.clear();
                self.done = true;
            }
            Ok(newly_ready)
        }
        fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
            Ok(self.peer_params)
        }
        fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
            match (self.side, self.phase) {
                (Side::Client, 0) => {
                    buf.extend_from_slice(&self.local_params);
                    self.phase = 1;
                    None
                }
                (Side::Client, 1) if self.got_peer_hs => {
                    self.phase = 2;
                    Some(noop_keys())
                }
                (Side::Client, 2) if self.done => {
                    buf.push(0x01);
                    self.phase = 3;
                    Some(noop_keys())
                }
                (Side::Server, 0) if self.got_peer_hs => {
                    buf.extend_from_slice(&self.local_params);
                    self.phase = 1;
                    Some(noop_keys())
                }
                (Side::Server, 1) => {
                    buf.push(0x02);
                    self.phase = 2;
                    Some(noop_keys())
                }
                _ => None,
            }
        }
        fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
            Some(KeyPair { local: Box::new(NoopPacketKey), remote: Box::new(NoopPacketKey) })
        }
        fn is_valid_retry(&self, _: &ConnectionId, _: &[u8], _: &[u8]) -> bool {
            true
        }
        fn export_keying_material(&self, out: &mut [u8], _: &[u8], _: &[u8]) -> Result<(), ExportKeyingMaterialError> {
            out.fill(0);
            Ok(())
        }
    }
    struct NoopCryptoCfg;
    impl crypto::ClientConfig for NoopCryptoCfg {
        fn start_session(self: Arc<Self>, _: u32, _: &str, params: &TransportParameters) -> Result<Box<dyn Session>, quinn_proto::ConnectError> {
            Ok(Box::new(NoopSession::new(Side::Client, params)))
        }
    }
    impl crypto::ServerConfig for NoopCryptoCfg {
        fn initial_keys(&self, _: u32, _: &ConnectionId) -> Result<Keys, UnsupportedVersion> {
            Ok(noop_keys())
        }
        fn retry_tag(&self, _: u32, _: &ConnectionId, _: &[u8]) -> [u8; 16] {
            [0; 16]
        }
        fn start_session(self: Arc<Self>, _: u32, params: &TransportParameters) -> Box<dyn Session> {
            Box::new(NoopSession::new(Side::Server, params))
        }
    }

    fn pump_quinn_pair(now: &mut Instant, c_ep: &mut Endpoint, c_conn: &mut Connection, s_ep: &mut Endpoint, s_conn: &mut Option<Connection>, c_addr: SocketAddr, s_addr: SocketAddr) {
        let mut buf = Vec::with_capacity(2048);
        for _ in 0..16 {
            let mut moved = false;
            *now += Duration::from_millis(1);
            loop {
                buf.clear();
                let Some(t) = c_conn.poll_transmit(*now, 1, &mut buf) else { break };
                moved = true;
                let mut pbuf = BytesMut::from(&buf[..t.size]);
                if let Some(ev) = s_ep.handle(*now, c_addr, None, t.ecn, pbuf.split(), &mut Vec::new()) {
                    match ev {
                        quinn_proto::DatagramEvent::NewConnection(inc) => {
                            let (_, conn) = s_ep.accept(inc, *now, &mut Vec::new(), None).unwrap();
                            *s_conn = Some(conn);
                        }
                        quinn_proto::DatagramEvent::ConnectionEvent(_, ce) => {
                            if let Some(sc) = s_conn.as_mut() {
                                sc.handle_event(ce);
                            }
                        }
                        quinn_proto::DatagramEvent::Response(_) => {}
                    }
                }
            }
            if let Some(sc) = s_conn.as_mut() {
                loop {
                    buf.clear();
                    let Some(t) = sc.poll_transmit(*now, 1, &mut buf) else { break };
                    moved = true;
                    let mut pbuf = BytesMut::from(&buf[..t.size]);
                    if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ce)) = c_ep.handle(*now, s_addr, None, t.ecn, pbuf.split(), &mut Vec::new()) {
                        c_conn.handle_event(ce);
                    }
                }
            }
            if !moved {
                break;
            }
        }
    }

    #[test]
    fn quinn_proto_transport_end_to_end_h3_request_response_and_datagram() {
        let (mut now, c_addr, s_addr) = (Instant::now(), SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40001), SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40002));
        let mut transport_cfg = TransportConfig::default();
        transport_cfg.datagram_receive_buffer_size(Some(65_536)).datagram_send_buffer_size(65_536);
        let transport_cfg = Arc::new(transport_cfg);
        let (mut c_cfg, mut s_cfg) = (ClientConfig::new(Arc::new(NoopCryptoCfg)), ServerConfig::new(Arc::new(NoopCryptoCfg), Arc::new(NoopTokenKey)));
        c_cfg.transport_config(transport_cfg.clone());
        s_cfg.transport_config(transport_cfg);
        let (mut c_ep, mut s_ep) =
            (Endpoint::new(Arc::new(EndpointConfig::new(Arc::new(NoopHmac))), None, false, None), Endpoint::new(Arc::new(EndpointConfig::new(Arc::new(NoopHmac))), Some(Arc::new(s_cfg)), false, None));
        let ((_, mut c_conn), mut s_conn) = (c_ep.connect(now, c_cfg, s_addr, "localhost").unwrap(), None);
        pump_quinn_pair(&mut now, &mut c_ep, &mut c_conn, &mut s_ep, &mut s_conn, c_addr, s_addr);
        let mut s_conn = s_conn.expect("server accepted connection");
        assert!(!c_conn.is_closed() && !s_conn.is_closed() && !c_conn.is_handshaking() && !s_conn.is_handshaking(), "handshake failed: c={:?} s={:?}", c_conn.poll(), s_conn.poll());

        let h3_cfg = H3Config::new().with_enable_h3_datagram(true);
        let (mut cdrv, mut sdrv) = (H3TransportDriver::new(H3Connection::new_client(h3_cfg)), H3TransportDriver::new(H3Connection::new(h3_cfg)));
        for (conn, drv, check_dg) in [(&mut c_conn, &mut cdrv, true), (&mut s_conn, &mut sdrv, false)] {
            let mut tr = QuinnProtoTransport::new(conn, now);
            tr.sync_lifecycle(drv).unwrap();
            let ctrl = tr.open_stream(Dir::Uni).unwrap();
            drv.open_local_control_stream(&mut tr, ctrl).unwrap();
            if check_dg {
                assert!(tr.max_datagram_size().is_some());
            }
        }
        let mut s_opt = Some(s_conn);
        let mut pump = |now: &mut Instant, c_conn: &mut Connection, s_opt: &mut Option<Connection>| pump_quinn_pair(now, &mut c_ep, c_conn, &mut s_ep, s_opt, c_addr, s_addr);
        pump(&mut now, &mut c_conn, &mut s_opt);
        QuinnProtoTransport::new(s_opt.as_mut().unwrap(), now).poll_events(&mut sdrv, |_, _| {}).unwrap();
        QuinnProtoTransport::new(&mut c_conn, now).poll_events(&mut cdrv, |_, _| {}).unwrap();

        // Client sends HTTP/3 POST + body on bidi stream 0 and an HTTP/3 DATAGRAM.
        let req_sid = {
            let mut ctr = QuinnProtoTransport::new(&mut c_conn, now);
            let sid = ctr.open_stream(Dir::Bi).unwrap();
            cdrv.send_request(&mut ctr, sid, &req4(b"POST", b"quinn.example", b"/echo"), Some(b"hello-quinn"), true).unwrap();
            cdrv.send_datagram(&mut ctr, sid, b"dg-ping").unwrap();
            sid
        };
        pump(&mut now, &mut c_conn, &mut s_opt);

        let (mut got_path, mut got_body, mut got_dg) = (Vec::new(), Vec::new(), Vec::new());
        {
            let mut str_tr = QuinnProtoTransport::new(s_opt.as_mut().unwrap(), now);
            str_tr
                .poll_events(&mut sdrv, |ev, conn| match ev {
                    H3Event::RequestHeaders { head, .. } => {
                        if let Some(p) = head.path(conn.header_scratch()) {
                            got_path = p.to_vec();
                        }
                    }
                    H3Event::Data { data, .. } => got_body.extend_from_slice(data),
                    H3Event::Datagram { stream_id, payload } if stream_id == req_sid => got_dg.extend_from_slice(payload),
                    _ => {}
                })
                .unwrap();
            assert_eq!((got_path.as_slice(), got_body.as_slice(), got_dg.as_slice()), (b"/echo".as_slice(), b"hello-quinn".as_slice(), b"dg-ping".as_slice()));
            sdrv.send_response(&mut str_tr, req_sid, &[(b":status", b"200")], Some(b"ok-from-quinn"), true).unwrap();
        }
        pump(&mut now, &mut c_conn, &mut s_opt);

        let (mut got_status, mut got_resp_body) = (0u16, Vec::new());
        {
            let mut ctr = QuinnProtoTransport::new(&mut c_conn, now);
            ctr.poll_events(&mut cdrv, |ev, _| match ev {
                H3Event::Response { head, .. } => got_status = head.status,
                H3Event::Data { data, .. } => got_resp_body.extend_from_slice(data),
                _ => {}
            })
            .unwrap();
            assert_eq!((got_status, got_resp_body.as_slice()), (200, b"ok-from-quinn".as_slice()));
            assert!(ctr.is_stream_error(&QuinnProtoError::Stopped(0)) && ctr.is_stream_error(&QuinnProtoError::ClosedStream) && !ctr.is_stream_error(&QuinnProtoError::InvalidVarInt));
            assert!(!format!("{}", QuinnProtoError::ClosedStream).is_empty());
            ctr.close_connection(H3ErrorCode::NoError, b"done").unwrap();
        }
        pump(&mut now, &mut c_conn, &mut s_opt);
        let _ = QuinnProtoTransport::new(s_opt.as_mut().unwrap(), now).poll_events(&mut sdrv, |_, _| {});
        assert!(sdrv.connection().lifecycle().is_closed());
    }
}
