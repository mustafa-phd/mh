use crate::common;
use crate::qpack_pair;
#[cfg(feature = "tokio-quiche")]
use crate::quiche_loopback;
use crate::wt;

use common::{
    bidi_stream, cli, cli_cfg, drv_tr, feed_bidi, feed_bidi_ok, feed_uni, feed_uni_ok, flush_all, mk_data, mk_frame, mk_hdrs, mk_hdrs_raw, mk_req, mk_settings, mk_st, mk_uni, req4, req5, setting, srv, srv_cfg,
    uni_bytes, MockErr, MockTransport,
};
use marbhttp_h3::*;
use qpack_pair::{exchange_ctrl, hdrs_eq, QpackPair};
use wt::{wt_cfg, wt_req_hdrs as wt_req, wt_settings, DriverPair};

#[cfg(feature = "tokio-quiche")]
struct LoopbackH3 {
    pair: quiche_loopback::QuicheLoopback,
    c: H3TransportDriver,
    s: H3TransportDriver,
}
#[cfg(feature = "tokio-quiche")]
impl LoopbackH3 {
    fn new_with_pem_paths(cfg: H3Config, with_qpack: bool) -> (Self, [std::path::PathBuf; 2]) {
        let (mut pair, pem_paths) = quiche_loopback::QuicheLoopback::new_with_pem_paths(false);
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
        (h, pem_paths)
    }
    fn new(cfg: H3Config, with_qpack: bool) -> Self {
        Self::new_with_pem_paths(cfg, with_qpack).0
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
    let (mut qp, mut wire) = (QpackPair::new(4096, true, 4), Vec::new());
    let req = req5(b"GET", b"secret.example", b"/private", b"authorization", b"Bearer top-secret-token");
    qp.rt(&req, false);
    assert_eq!(qp.sc.len(), 5);
    assert_eq!(qp.rt(&[], false).0, &[0x00, 0x00]);
    assert!(qp.sc.is_empty());

    qp.enc.set_max_blocked_streams(4);
    qp.enc.set_max_table_capacity(4096, Some(&mut qp.es));
    qp.enc.encode_field_section_for_stream(0, &req, &mut wire, Some(&mut qp.es));
    qp.sync_es();
    qp.dec.decode_field_section(&wire, &mut qp.sc, 4096).unwrap();
    assert_eq!(qp.sc.len(), 5);
    wire.clear();
    qp.enc.encode_field_section_for_stream(4, &[], &mut wire, Some(&mut qp.es));
    assert_eq!(wire, &[0x00, 0x00]);
    qp.dec.decode_field_section(&wire, &mut qp.sc, 4096).unwrap();
    assert!(qp.sc.is_empty());

    let big_val = [b'x'; 300];
    qp.rt(&req5(b"GET", b"big.example", b"/", b"x-big", &big_val), false);
    assert_eq!(qp.sc.len(), 5);
    qp.dec.decode_field_section(&[0x00, 0x00], &mut qp.sc, 4096).unwrap();
    assert!(qp.sc.is_empty());

    let mut s = srv_cfg(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4));
    let (mut cli_enc, mut ei, mut req_wire) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
    cli_enc.set_max_blocked_streams(4);
    cli_enc.set_max_table_capacity(4096, Some(&mut ei));
    s.feed_qpack_encoder_stream(&ei).unwrap();
    ei.clear();
    cli_enc.encode_field_section(&req, &mut req_wire, None);
    assert!(matches!(s.feed_request_frame(0, &mk_hdrs_raw(&req_wire), false).unwrap().0, H3Event::RequestHeaders { stream_id: 0, .. }) && s.header_scratch().len() == 5);
    let empty_trl_frame = mk_hdrs_raw(&[0x00, 0x00]);
    assert_eq!(s.feed_request_frame(0, &empty_trl_frame, true).unwrap().0, H3Event::Trailers { stream_id: 0 });
    assert!(s.header_scratch().is_empty());

    let mut blocked_hdrs = Vec::new();
    cli_enc.encode_field_section_for_stream(4, &req, &mut blocked_hdrs, Some(&mut ei));
    assert_eq!(s.feed_request_frame(4, &mk_hdrs_raw(&blocked_hdrs), false).unwrap().0, H3Event::HeadersBlocked { stream_id: 4 });
    assert_eq!(s.feed_request_frame(4, &empty_trl_frame, true).unwrap().0, H3Event::HeadersBlocked { stream_id: 4 });
    assert_eq!(s.qpack().blocked_stream_count(), 1);
    s.feed_qpack_encoder_stream(&ei).unwrap();
    assert!(matches!(s.poll_unblocked().unwrap().unwrap(), H3Event::RequestHeaders { stream_id: 4, .. }) && s.header_scratch().len() == 5);
    assert_eq!(s.poll_unblocked().unwrap().unwrap(), H3Event::Trailers { stream_id: 4 });
    assert!(s.header_scratch().is_empty());
    let (c2, s2) = exchange_ctrl(H3Config::new());
    assert!(c2.peer_settings_received() && s2.peer_settings_received());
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
    assert_eq!(s.encode_push_promise(0, 0, &req5(b"GET", b"push.example", b"/pushed", b"content-length", b"42"), &mut out, None), Err(H3Error::HeaderSecurity(SecureError::UnexpectedBody)));
    out.clear();
    assert!(s.encode_push_promise(0, 0, &req4(b"GET", b"push.example", b"/pushed"), &mut out, None).is_ok());
    let (mut c, mut tmp, mut bad_fs, mut cl_fs) = (cli(), Vec::new(), Vec::new(), Vec::new());
    c.encode_max_push_id(10, &mut tmp).unwrap();
    enc.encode_field_section(&req4(b"POST", b"push.example", b"/bad"), &mut bad_fs, None);
    assert_eq!(c.feed_request_frame(0, &mk_frame(&H3Frame::PushPromise { push_id: 0, encoded_field_section: &bad_fs }), false), Err(H3Error::InvalidPseudoHeader));
    enc.encode_field_section(&req5(b"GET", b"push.example", b"/cl", b"content-length", b"10"), &mut cl_fs, None);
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
        enc.encode_field_section_for_stream(sid, &req5(b"GET", b"goaway.example", path, k, v), &mut fs, Some(&mut ei));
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
    drv.send_request(&mut tr, 0, &req5(b"GET", b"ack.example", b"/test", b"x-dyn-ack", b"some-value"), None, false).unwrap();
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
    let mut cli_conn = cli_cfg(wt_cfg(4));
    cli_conn.feed_control_frame(&wt_settings(4)).unwrap();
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
    c.feed_control_frame(&mk_settings(&[setting(H3SettingId::EnableConnectProtocol, 1), setting(H3SettingId::WebTransportMaxSessions, 2)])).unwrap();
    let req = wt_req(b"wt.example", b"/session");
    let mut out = Vec::new();
    for i in 0..2u64 {
        out.clear();
        c.encode_headers(i * 4, &req, &mut out, None).unwrap();
    }
    out.clear();
    assert_eq!(c.encode_headers(8, &req, &mut out, None), Err(H3Error::MaxConcurrentStreamsExceeded));

    let mut cli2 = cli_cfg(H3Config::new().with_enable_connect_protocol(true).with_webtransport_max_sessions(4));
    cli2.feed_control_frame(&mk_settings(&[setting(H3SettingId::EnableConnectProtocol, 1), setting(H3SettingId::WebTransportMaxSessions, 4)])).unwrap();
    let (mut drv, mut tr) = drv_tr(cli2);
    drv.send_request(&mut tr, 0, &req, None, false).unwrap();
    feed_bidi_ok(&mut drv, &mut tr, 0, &mk_st(b"200"), false).unwrap();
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
    assert_eq!(c.encode_headers(0, &wt_req(b"wt.example", b"/wt"), &mut out, None), Err(H3Error::InvalidPseudoHeader));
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
    let (mut qp, mut fs) = (QpackPair::new(4096, true, 0), Vec::new());
    let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"content-type", b"application/json"), (b"x-req", b"abc12345")];
    qp.enc.encode_field_section_for_stream(0, hdrs, &mut fs, Some(&mut qp.es));
    qp.sync_es();
    let ric0 = qp.dec.decode_field_section(&fs, &mut qp.sc, 65_536).unwrap();
    assert!(ric0 > 0);
    qp.enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(0)).unwrap();
    assert_eq!((qp.enc.unacked_section_count(), qp.enc.known_received_count()), (0, ric0));
    for sid in [4u64, 8, 12] {
        fs.clear();
        qp.enc.encode_field_section_for_stream(sid, hdrs, &mut fs, Some(&mut qp.es));
        assert!(qp.es.is_empty());
        assert_eq!((qp.dec.decode_field_section(&fs, &mut qp.sc, 65_536).unwrap(), qp.sc.len()), (ric0, hdrs.len()));
    }
    assert_eq!(qp.enc.unacked_section_count(), 3);
    for sid in [4u64, 8, 12] {
        qp.enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(sid)).unwrap();
    }
    assert_eq!(qp.enc.unacked_section_count(), 0);
    let mut sp = QpackPair::new(0, true, 0);
    let t1: &[(&[u8], &[u8])] = &req4(b"GET", b"a.example", b"/one");
    let t2: &[(&[u8], &[u8])] = &req5(b"POST", b"b.example", b"/two", b"x-k", b"v2");
    let t3: &[(&[u8], &[u8])] = &[(b":method", b"PUT"), (b":scheme", b"https"), (b":authority", b"c.example"), (b":path", b"/three"), (b"x-k", b"v3"), (b"x-m", b"m3")];
    for _ in 0..4 {
        for tmpl in [t1, t2, t3] {
            sp.rt_eq(tmpl, false);
        }
    }
}

#[test]
fn p1_qpack_decoder_warm_dyn_single_pass_wide_and_mixed_resume() {
    let (sec_cfg, mut qp) = (SecureConfig::new().with_require_authority_or_host(true), QpackPair::new(4096, true, 0));
    let mut wide_owned: Vec<(Vec<u8>, Vec<u8>)> = req5(b"POST", b"wide.example.com", b"/v1/wide/resource", b"content-length", b"128").into_iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
    wide_owned.extend((0..19).map(|i| (format!("x-hdr-{i:02}").into_bytes(), format!("val-{i:02}-payload").into_bytes())));
    let wide_refs: Vec<(&[u8], &[u8])> = wide_owned.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    let (fs, _) = qp.rt(&wide_refs, true);
    assert!(fs.len() >= 24, "expected 24B+ dynamic block, got {}B", fs.len());
    for _ in 0..3 {
        assert!(qp.dec.decode_field_section(&fs, &mut qp.sc, 65_536).unwrap() > 0 && qp.sc.len() == 24);
        let head = validate_h3_request(&qp.sc, &sec_cfg).unwrap();
        assert_eq!((head.header_count, head.content_length), (24, Some(128)));
    }
    let mut mixed_qp = QpackPair::new(4096, true, 0);
    mixed_qp.rt(&[(b":authority", b"mix.example.com"), (b"x-dyn-a", b"dyn-val-a")], true);
    let mixed: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"mix.example.com"), (b":path", b"/mixed/path"), (b"x-dyn-a", b"dyn-val-a"), (b"x-lit-only", b"not-in-dynamic-table")];
    assert!(mixed_qp.rt_eq(mixed, false).1 > 0);
    assert_eq!(validate_h3_request(&mixed_qp.sc, &sec_cfg).unwrap().header_count, mixed.len());
    let (mut s_enc, mut s_fs) = (QpackEncoder::new(0, true), Vec::new());
    s_enc.encode_field_section(&wide_refs[..22], &mut s_fs, None);
    qp.dec.decode_field_section(&s_fs, &mut qp.sc, 65_536).unwrap();
    hdrs_eq(&qp.sc, &wide_refs[..22]);
    assert_eq!(validate_h3_request(&qp.sc, &sec_cfg).unwrap().header_count, 22);
}

#[test]
fn p1_h3_concurrent_streams_direct_registry_and_inplace_streaming() {
    let mut s = srv();
    let hdr_frame = mk_hdrs(&req5(b"POST", b"c.example", b"/up", b"content-length", b"16"));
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
    let mut wire = mk_hdrs(&req5(b"POST", b"s.example", b"/stream", b"content-length", b"16384"));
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
    c.feed_push_frame(7, &mk_st(b"200"), true).unwrap();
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
    c.send_request(&mut tr, 0, &req5(b"POST", b"up.example", b"/upload", b"content-length", b"1024"), Some(&[b'a'; 64]), false).unwrap();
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

    assert!(h.s_resp(0, &[(b":status", b"200")], Some(b"pong"), true).unwrap() > 0);

    let (mut got_status, mut got_resp_body) = (0u16, Vec::new());
    h.x_poll_c(|ev, _| match ev {
        H3Event::Response { stream_id: 0, head, .. } => got_status = head.status,
        H3Event::Data { stream_id: 0, data, .. } => got_resp_body.extend_from_slice(data),
        _ => {}
    })
    .unwrap();
    assert_eq!((got_status, got_resp_body.as_slice()), (200, b"pong".as_slice()));
    assert_eq!(h.c.send_datagram(&mut TokioQuicheTransport::new(&mut h.pair.client), 0, b"after-close"), Err(H3Error::RequestRejected));

    assert_eq!((h.c_tr().send_uni_stream_fin(6, &[0x21, 0xaa, 0xbb], true), h.c_tr().send_uni_stream(10, &[0x21, 0xcc]), h.c_tr().send_uni_fin(10)), (Ok(3), Ok(2), Ok(true)));
    h.x_poll_s(|_, _| {}).unwrap();
    assert_eq!(h.s.tracked_uni_stream_count(), 0);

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
            pair.client.dgram_send(&[0x00, b'e', b'a', b'r', b'l', b'y']).unwrap();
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
    let peer_ctrl = mk_uni(UniStreamType::Control, &wt_settings(4));
    feed_uni_ok(&mut drv, &mut tr, 2, &peer_ctrl, false).unwrap();
    feed_uni_ok(&mut drv, &mut tr, 6, &[0x21, 0xaa], false).unwrap();
    assert_eq!(drv.tracked_uni_stream_count(), 1);
    drv.process_event(&mut tr, TransportEvent::UniStreamReset { stream_id: 6, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}).unwrap();
    assert!(drv.tracked_uni_stream_count() == 0 && tr.closed.is_empty());
    feed_bidi_ok(&mut drv, &mut tr, 0, &mk_hdrs(&wt_req(b"wt.example", b"/s")), false).unwrap();
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();
    tr.stall_uni = true;
    drv.open_webtransport_uni_stream(&mut tr, 7, 0).unwrap();
    assert!(drv.has_pending_writes());
    drv.process_event(&mut tr, TransportEvent::UniStreamStopped { stream_id: 7, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}).unwrap();
    assert!(!drv.has_pending_writes());
    drv.stop_sending_bidi_stream(&mut tr, 4, H3ErrorCode::RequestCancelled).unwrap();
    assert!(tr.stopped == vec![(4, H3ErrorCode::RequestCancelled)] && tr.resets.is_empty());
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
    cli2.feed_response_frame(0, &mk_st(b"103"), false).unwrap();
    assert_eq!(cli2.feed_response_frame(0, &pp_wire, true), Err(H3Error::FrameUnexpected));

    let mut cli3 = mk_push_cli(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4));
    let (mut dyn_enc, mut enc_stream, mut dyn_pp_fs) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
    dyn_enc.set_max_blocked_streams(4);
    dyn_enc.set_max_table_capacity(4096, Some(&mut enc_stream));
    cli3.feed_qpack_encoder_stream(&enc_stream).unwrap();
    enc_stream.clear();
    let dyn_promised = req5(b"GET", b"push-dyn.example", b"/style.css", b"x-push-dyn", b"v1");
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
    use quiche_loopback::{make_client_config, make_client_config_with_alpn, make_server_config_with_alpn_and_pem_paths, QuicheLoopback};

    let mut pem_paths = Vec::new();
    {
        let mut ccfg = make_client_config_with_alpn(&[b"hq-interop"], false);
        let (mut scfg, p) = make_server_config_with_alpn_and_pem_paths(&[b"hq-interop"], false);
        pem_paths.extend(p);
        let mut pair = QuicheLoopback::with_configs(&mut ccfg, &mut scfg, None);
        pair.handshake();
        let mut cdrv = H3TransportDriver::new(H3Connection::new_client(H3Config::new()));
        assert_eq!(TokioQuicheTransport::new(&mut pair.client).sync_lifecycle(&mut cdrv), Err(H3Error::InvalidAlpn));
        let mut lc = marbhttp_h3::quic::QuicLifecycle::new(marbhttp_h3::quic::ZeroRttPolicy::Disabled);
        let mut gro = Vec::new();
        assert_eq!(TokioQuicheTransport::handle_gro_datagrams(b"1111222233", 4, Some(&mut lc), |d| gro.push(d.len())), 3);
        assert_eq!(gro, vec![4, 4, 2]);
        assert_eq!(lc.remaining_amplification_budget(), 30);
    }
    {
        let cfg = wt_cfg(4).with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4);
        let (mut h, p) = LoopbackH3::new_with_pem_paths(cfg, true);
        pem_paths.extend(p);
        {
            let mut ctr = TokioQuicheTransport::new(&mut h.pair.client);
            let pkt = vec![0x77u8; 1200];
            assert_eq!(h.c.queue_gso_packet(&mut ctr, &pkt, marbhttp_h3::quic::EncryptionLevel::OneRtt, false).unwrap(), 0);
            assert_eq!(h.c.flush_gso_batch(&mut ctr).unwrap(), 1200);
            let batches = ctr.take_gso_batches();
            assert_eq!(batches.len(), 1);
            assert_eq!(batches[0].1, 1200);
        }

        h.c_req(0, &req5(b"GET", b"dyn.loopback", b"/items", b"x-custom-dyn", b"dynamic-table-value-12345"), None, true).unwrap();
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
        let (mut scfg, p) = make_server_config_with_alpn_and_pem_paths(&[b"h3"], true);
        pem_paths.extend(p);
        let mut ccfg1 = make_client_config(true);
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
    assert_eq!(pem_paths.len(), 6);
    for path in &pem_paths {
        assert!(!path.exists(), "leaked temp PEM file: {}", path.display());
    }
}

#[cfg(feature = "tokio-quiche")]
#[test]
fn tokio_quiche_temp_pem_guard_cleans_up_on_drop_and_unwind() {
    use quiche_loopback::TempPemGuard;

    let (cert, key) = {
        let guard = TempPemGuard::new();
        let paths = (guard.cert.clone(), guard.key.clone());
        assert!(paths.0.exists() && paths.1.exists());
        paths
    };
    assert!(!cert.exists() && !key.exists(), "TempPemGuard leaked files on drop: {cert:?}, {key:?}");

    let mut unwind_paths = None;
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let guard = TempPemGuard::new();
        let paths = (guard.cert.clone(), guard.key.clone());
        assert!(paths.0.exists() && paths.1.exists());
        unwind_paths = Some(paths);
        panic!("simulated setup panic");
    }));
    assert!(res.is_err());
    let (cert, key) = unwind_paths.unwrap();
    assert!(!cert.exists() && !key.exists(), "TempPemGuard leaked files on unwind: {cert:?}, {key:?}");
}

#[test]
fn webtransport_stream_limit_and_max_data_error_scoping_no_cross_session_dos() {
    let cfg = wt_cfg(4).with_wt_initial_max_data(16).with_wt_initial_max_streams_bidi(1).with_wt_initial_max_streams_uni(1);
    let (mut sdrv, mut str_tr) = drv_tr(srv_cfg(cfg));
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
    let (c_ctrl, s_ctrl) = (uni_bytes(&ctr.uni, 2), uni_bytes(&str_tr.uni, 3));
    feed_uni_ok(&mut sdrv, &mut str_tr, 2, &c_ctrl, false).unwrap();
    feed_uni_ok(&mut cdrv, &mut ctr, 3, &s_ctrl, false).unwrap();
    cdrv.send_request(&mut ctr, 0, &req5(b"GET", b"seed.example", b"/a", b"x-seed-test", b"val"), None, true).unwrap();
    let enc_bytes = uni_bytes(&ctr.uni, 6);
    assert!(!enc_bytes.is_empty());
    feed_uni_ok(&mut sdrv, &mut str_tr, 6, &enc_bytes, false).unwrap();
    let (req_wire, mut got_req) = (bidi_stream(&ctr.bidi, 0).0, false);
    feed_bidi(&mut sdrv, &mut str_tr, 0, &req_wire, true, |ev, _| got_req |= matches!(ev, H3Event::RequestHeaders { stream_id: 0, .. })).unwrap();
    let dec_bytes = uni_bytes(&str_tr.uni, 11);
    assert!(got_req && !dec_bytes.is_empty());
    feed_uni_ok(&mut cdrv, &mut ctr, 11, &dec_bytes, false).unwrap();
    let (mut def_drv, mut def_tr) = drv_tr(srv_cfg(cfg));
    feed_uni_ok(&mut def_drv, &mut def_tr, 2, &c_ctrl, false).unwrap();
    feed_uni_ok(&mut def_drv, &mut def_tr, 6, &enc_bytes, false).unwrap();
    feed_bidi_ok(&mut def_drv, &mut def_tr, 0, &req_wire, true).unwrap();
}

#[test]
fn stream_registry_over_32_concurrent_streams_and_prompt_displaced_drain() {
    let mut conn = srv_cfg(H3Config::new().with_max_concurrent_streams(128));
    let req_hdrs = mk_hdrs(&req5(b"POST", b"scale.example", b"/item", b"content-length", b"4"));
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
        let hdrs = req5(b"GET", b"crit.example", b"/item", b"x-custom-crit", b"value-1");
        enc.encode_field_section_for_stream(sid, &hdrs, &mut hdrs_wire, Some(&mut enc_stream));
        (mk_uni(UniStreamType::QpackEncoder, &enc_stream), mk_hdrs_raw(&hdrs_wire))
    };
    let setup_drv = || {
        let mut drv = H3TransportDriver::new(srv_cfg(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4)));
        drv.set_local_qpack_decoder_stream(11);
        (drv, crate::common::MockTransport::default())
    };
    let (enc_uni, req_frame) = mk_dyn_setup(0);
    for (kind, exp_err, exp_closed) in [(MockErr::Stream, H3Error::ClosedCriticalStream, vec![H3ErrorCode::ClosedCriticalStream]), (MockErr::Conn, H3Error::ConnectionClosed, vec![])] {
        let (mut drv, mut tr) = setup_drv();
        feed_uni_ok(&mut drv, &mut tr, 6, &enc_uni, false).unwrap();
        tr.fail_uni_err = Some((11, kind));
        assert_eq!((feed_bidi_ok(&mut drv, &mut tr, 0, &req_frame, true), tr.closed), (Err(exp_err), exp_closed));
    }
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
    let (mut drv, mut tr) = setup_drv();
    feed_uni_ok(&mut drv, &mut tr, 6, &enc_uni, false).unwrap();
    tr.stall_uni_id = Some(11);
    feed_bidi_ok(&mut drv, &mut tr, 0, &req_frame, true).unwrap();
    (tr.stall_uni_id, tr.fail_uni_err) = (None, Some((11, MockErr::Stream)));
    assert_eq!((drv.flush_pending(&mut tr), tr.closed.as_slice()), (Err(H3Error::ClosedCriticalStream), [H3ErrorCode::ClosedCriticalStream].as_slice()));
}

#[test]
fn h3_transport_driver_inline_size_is_bounded() {
    const MAX_DRIVER_BYTES: usize = 1536;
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

    let mut p = DriverPair::wt(4);
    p.c.connection_mut().register_extension_frame_type(ext_ty).unwrap();
    p.s.connection_mut().register_extension_frame_type(ext_ty).unwrap();
    p.c.open_webtransport_bidi_stream(&mut p.ct, 4, 0).unwrap();
    assert_eq!(p.c.send_extension_frame(&mut p.ct, 4, ext_ty, b"bad", false), Err(H3Error::FrameUnexpected));
    p.c2s_bidi(4, false);
    assert_eq!(p.s.send_extension_frame(&mut p.st, 4, ext_ty, b"bad", false), Err(H3Error::FrameUnexpected));
    assert!(p.c.send_extension_frame(&mut p.ct, 8, ext_ty, b"ok", false).unwrap() > 0);
    assert_eq!(p.c.open_webtransport_bidi_stream(&mut p.ct, 8, 0), Err(H3Error::IdError));
    p.s.send_response(&mut p.st, 8, &[(b":status", b"200")], None, true).unwrap();
    p.s2c_bidi(8, true);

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
    tr.stall_bidi = true;
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, true).unwrap();
    drv.send_response(&mut tr, 4, &[(b":status", b"200")], None, true).unwrap();
    feed_uni_ok(&mut drv, &mut tr, 2, &ctrl_wire, false).unwrap();
    tr.stall_bidi = false;
    drv.flush_pending(&mut tr).unwrap();
    assert_eq!((tr.bidi.len(), tr.bidi[0].0, tr.bidi[1].0), (2, 4, 0));
}

#[cfg(feature = "tokio-quiche")]
#[test]
fn tokio_quiche_poll_readable_isolates_single_stream_error_and_keeps_connection_alive() {
    use marbhttp_h3::TokioQuicheTransport;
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
    for sid in [4u64, 8] {
        feed_bidi_ok(&mut drv, &mut tr, sid, &[0x40], false).unwrap();
        feed_bidi_ok(&mut drv, &mut tr, sid, &[0x00], false).unwrap();
    }
    assert_eq!(drv.buffered_stream_bytes(), 4);
    for i in 3..=200u64 {
        let sid = i * 4;
        feed_bidi_ok(&mut drv, &mut tr, sid, &[0x40], false).unwrap();
        assert_eq!(feed_bidi_ok(&mut drv, &mut tr, sid, &[0x00], false), Err(H3Error::MaxConcurrentStreamsExceeded), "stream {sid} must be rejected at max_concurrent_streams");
    }
    assert_eq!(drv.buffered_stream_bytes(), 4, "rejected fallback streams must not accumulate buffered bytes");
    drv.reset_bidi_stream(4);
    feed_bidi_ok(&mut drv, &mut tr, 1000, &[0x40], false).unwrap();
    feed_bidi_ok(&mut drv, &mut tr, 1000, &[0x00], false).unwrap();
    assert_eq!(drv.buffered_stream_bytes(), 4);
}

#[test]
fn outbound_partial_write_backpressure_commits_state_for_flush_recovery() {
    let (mut sdrv, mut tr) = drv_tr(srv());
    tr_arm_flush(&mut sdrv, &mut tr, 2, |d, t| d.send_response(t, 0, &[(b":status", b"200"), (b"content-length", b"10")], None, false));
    tr_arm_flush(&mut sdrv, &mut tr, 3, |d, t| d.send_data(t, 0, b"hello", false));
    sdrv.send_data(&mut tr, 0, b"world", true).unwrap();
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
    let wt_cfg = wt_cfg(4).with_wt_enabled(true).with_wt_initial_max_data(10).with_wt_initial_max_streams_bidi(2);
    let ((mut c_wt, mut wt_tr), mut s_ctrl) = (drv_tr(cli_cfg(wt_cfg)), Vec::new());
    srv_cfg(wt_cfg).encode_local_control_stream(&mut s_ctrl).unwrap();
    c_wt.process_event(&mut wt_tr, TransportEvent::UniStreamData { stream_id: 3, data: &s_ctrl, fin: false }, |_, _| {}).unwrap();
    c_wt.connection_mut().register_webtransport_session(0).unwrap();
    tr_arm_flush(&mut c_wt, &mut wt_tr, 1, |d, t| d.open_webtransport_bidi_stream(t, 4, 0));
    assert_eq!(c_wt.connection().webtransport_flow_control(0).unwrap().peer_streams_bidi_sent, 1);
    tr_arm_flush(&mut c_wt, &mut wt_tr, 2, |d, t| d.send_webtransport_bidi_data(t, 4, b"12345", false));
    assert_eq!(c_wt.connection().webtransport_flow_control(0).unwrap().peer_data_sent, 5);
    c_wt.send_webtransport_bidi_data(&mut wt_tr, 4, b"67890", true).unwrap();
    assert_eq!(c_wt.connection().webtransport_flow_control(0).unwrap().peer_data_sent, 10);
}
fn tr_arm_flush<T>(d: &mut H3TransportDriver, tr: &mut MockTransport, lim: usize, f: impl FnOnce(&mut H3TransportDriver, &mut MockTransport) -> Result<T, H3Error>) {
    tr.partial_fail_limit = Some(lim);
    tr.hit_partial_fail = false;
    assert_eq!(f(d, tr).err(), Some(H3Error::ConnectionClosed));
    assert!(d.has_pending_writes());
    tr.partial_fail_limit = None;
    tr.hit_partial_fail = false;
    assert!(d.flush_pending(tr).unwrap() > 0 && !d.has_pending_writes());
}

fn setup_push_server(cfg: H3Config, max_push: u64, enc_sid: Option<u64>) -> (H3TransportDriver, MockTransport, H3Connection) {
    let (mut sdrv, mut tr) = drv_tr(srv_cfg(cfg));
    if let Some(sid) = enc_sid {
        sdrv.set_local_qpack_encoder_stream(sid);
    }
    let (mut cli_ctrl, mut cli_conn) = (Vec::new(), cli_cfg(cfg));
    cli_conn.encode_local_control_stream(&mut cli_ctrl).unwrap();
    cli_conn.encode_max_push_id(max_push, &mut cli_ctrl).unwrap();
    feed_uni_ok(&mut sdrv, &mut tr, 2, &cli_ctrl, false).unwrap();
    (sdrv, tr, cli_conn)
}

#[test]
fn send_push_promise_on_finished_stream_preserves_qpack_encoder_state() {
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4);
    let (mut sdrv, mut str_tr, _) = setup_push_server(cfg, 4, Some(7));
    sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200")], None, true).unwrap();
    str_tr.stall_bidi = true;
    sdrv.send_response(&mut str_tr, 4, &[(b":status", b"200")], None, true).unwrap();
    str_tr.stall_bidi = false;

    let snap =
        |d: &H3TransportDriver, t: &MockTransport| (d.connection().encoder().dynamic_table().insert_count(), d.connection().encoder().dynamic_table().len(), uni_bytes(&t.uni, 7).len(), bidi_stream(&t.bidi, 0).0.len());
    let before = snap(&sdrv, &str_tr);
    let promised = req5(b"GET", b"push-guard.example", b"/asset.js", b"x-custom-push-header", b"must-not-mutate-dynamic-table");
    assert_eq!(
        (sdrv.send_push_promise(&mut str_tr, 0, 1, &promised), sdrv.send_push_promise(&mut str_tr, 4, 1, &promised), sdrv.send_push_promise(&mut str_tr, 1, 1, &promised)),
        (Err(H3Error::FrameUnexpected), Err(H3Error::FrameUnexpected), Err(H3Error::IdError))
    );
    assert_eq!(snap(&sdrv, &str_tr), before);

    sdrv.send_push_promise(&mut str_tr, 8, 1, &promised).unwrap();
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

#[test]
fn send_push_promise_stream_stopped_cancels_dynamic_qpack_section() {
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4);
    let (mut sdrv, mut str_tr, _) = setup_push_server(cfg, 4, Some(7));

    str_tr.fail_bidi_stream_id = Some(8);
    let promised = req5(b"GET", b"push-cancel.example", b"/asset.js", b"x-push-cancel", b"dynamic-entry-value");
    assert_eq!(sdrv.send_push_promise(&mut str_tr, 8, 0, &promised), Err(H3Error::StreamStopped));
    assert_eq!(sdrv.connection().encoder().unacked_section_count(), 0);
    sdrv.flush_pending(&mut str_tr).unwrap();
    assert!(!sdrv.has_pending_writes());
}

#[test]
fn push_priority_scheduling_interleaving_and_reprioritization() {
    let (mut sdrv, mut tr, cli_conn) = setup_push_server(H3Config::new(), 8, None);

    let promised = req4(b"GET", b"push-prio.example", b"/p");
    for pid in 0..6u64 {
        sdrv.send_push_promise(&mut tr, 0, pid, &promised).unwrap();
    }

    // 1. Urgent push flushes before low-urgency push.
    sdrv.set_push_priority(0, H3Priority::new(6, false));
    sdrv.set_push_priority(1, H3Priority::new(1, false));
    tr.stall_uni = true;
    sdrv.open_push_stream(&mut tr, 7, 0).unwrap();
    sdrv.open_push_stream(&mut tr, 11, 1).unwrap();
    sdrv.send_push_response(&mut tr, 7, &[(b":status", b"200")], Some(b"low-prio-body"), true).unwrap();
    sdrv.send_push_response(&mut tr, 11, &[(b":status", b"200")], Some(b"high-prio-body"), true).unwrap();
    tr.stall_uni = false;
    tr.uni.clear();
    sdrv.flush_pending(&mut tr).unwrap();
    let order: Vec<u64> = tr.uni.iter().map(|(sid, _)| *sid).collect();
    assert!(order.iter().position(|&s| s == 11) < order.iter().position(|&s| s == 7), "expected urgent push stream 11 before 7, got {order:?}");

    // 2. Incremental pushes at equal urgency interleave chunks.
    sdrv.set_push_priority(2, H3Priority::new(2, true));
    sdrv.set_push_priority(3, H3Priority::new(2, true));
    tr.stall_uni = true;
    sdrv.open_push_stream(&mut tr, 15, 2).unwrap();
    sdrv.open_push_stream(&mut tr, 19, 3).unwrap();
    sdrv.send_push_response(&mut tr, 15, &[(b":status", b"200")], Some(&[b'a'; 32]), true).unwrap();
    sdrv.send_push_response(&mut tr, 19, &[(b":status", b"200")], Some(&[b'b'; 32]), true).unwrap();
    tr.stall_uni = false;
    tr.uni.clear();
    tr.max_chunk = Some(8);
    flush_all(&mut sdrv, &mut tr);
    let inc_ids: Vec<u64> = tr.uni.iter().map(|(sid, _)| *sid).collect();
    let first_19 = inc_ids.iter().position(|&s| s == 19).unwrap();
    let last_15 = inc_ids.iter().rposition(|&s| s == 15).unwrap();
    assert!(first_19 < last_15, "expected incremental push streams 15 and 19 to interleave, got {inc_ids:?}");

    // 3. Mid-flight PRIORITY_UPDATE (is_push: true) reprioritizes queued push stream.
    tr.max_chunk = None;
    sdrv.set_push_priority(4, H3Priority::new(5, false));
    sdrv.set_push_priority(5, H3Priority::new(6, false));
    tr.stall_uni = true;
    sdrv.open_push_stream(&mut tr, 23, 4).unwrap();
    sdrv.open_push_stream(&mut tr, 27, 5).unwrap();
    sdrv.send_push_response(&mut tr, 23, &[(b":status", b"200")], Some(b"push-4"), true).unwrap();
    sdrv.send_push_response(&mut tr, 27, &[(b":status", b"200")], Some(b"push-5"), true).unwrap();

    let mut prio_wire = Vec::new();
    cli_conn.encode_priority_update(true, 5, b"u=0", &mut prio_wire).unwrap();
    feed_uni_ok(&mut sdrv, &mut tr, 2, &prio_wire, false).unwrap();
    assert_eq!(sdrv.connection().push_priority(5), H3Priority::new(0, false));

    tr.stall_uni = false;
    tr.uni.clear();
    sdrv.flush_pending(&mut tr).unwrap();
    let reprio_order: Vec<u64> = tr.uni.iter().map(|(sid, _)| *sid).collect();
    assert!(reprio_order.iter().position(|&s| s == 27) < reprio_order.iter().position(|&s| s == 23), "expected reprioritized push stream 27 before 23, got {reprio_order:?}");
}

#[test]
fn seeded_stream_registry_hashdos_and_stride_128_resilience() {
    for seed in [0u64, 0x1111_2222_3333_4444, 0xDEAD_BEEF_CAFE_BABE] {
        let mut srv = H3Connection::with_seed_established(H3Config::new().with_max_concurrent_streams(128), seed);
        let mut cli = H3Connection::new_client_with_seed_established(H3Config::new(), seed ^ 0x5555);
        // Stride-128 stream IDs all collided on ((id >> 2) & 31) == 0 before seeded slot_idx.
        let mut wire = Vec::new();
        for k in 0..64u64 {
            let sid = k * 128;
            wire.clear();
            cli.encode_headers(sid, &req4(b"POST", b"dos.example", b"/collide"), &mut wire, None).unwrap();
            let (ev, _) = srv.feed_request_frame(sid, &wire, false).unwrap();
            assert!(matches!(ev, H3Event::RequestHeaders { stream_id, fin: false, .. } if stream_id == sid));
        }
        assert_eq!(srv.active_stream_count(), 64);
        for k in 0..64u64 {
            let sid = k * 128;
            assert!(srv.has_active_stream(sid));
            let ev = srv.feed_request_data_chunk(sid, b"ok", true).unwrap();
            assert!(matches!(ev, H3Event::Data { stream_id, data: b"ok", fin: true } if stream_id == sid));
        }
        assert_eq!(srv.active_stream_count(), 0);
    }
    // Verify 32 consecutive streams on a default randomly-seeded connection.
    let mut srv = srv_cfg(H3Config::new().with_max_concurrent_streams(64));
    let mut cli = cli();
    let mut wire = Vec::new();
    for k in 0..32u64 {
        let sid = k * 4;
        wire.clear();
        cli.encode_headers(sid, &req4(b"GET", b"fast.example", b"/"), &mut wire, None).unwrap();
        let (ev, _) = srv.feed_request_frame(sid, &wire, false).unwrap();
        assert!(matches!(ev, H3Event::RequestHeaders { stream_id, .. } if stream_id == sid));
    }
    assert_eq!(srv.active_stream_count(), 32);
    for k in 0..32u64 {
        srv.finish_request_stream(k * 4).unwrap();
    }
    assert_eq!(srv.active_stream_count(), 0);
}

#[test]
fn unified_transport_driver_state_priority_update_and_lazy_boxed_encoder() {
    assert!(core::mem::size_of::<H3Connection>() <= 960);
    assert!(core::mem::size_of::<H3TransportDriver>() <= 1024);

    // Lazy boxed QpackEncoder: encoder() works before any encode or peer settings.
    let fresh = H3Connection::with_seed_established(H3Config::new(), 0x1234);
    assert_eq!(fresh.encoder().dynamic_table().capacity(), 0);
    assert_eq!(fresh.encoder().max_blocked_streams(), 0);

    // Unified priority state: mutating H3Connection priority directly automatically reprioritizes
    // queued outbound bidi streams in H3TransportDriver without duplicate BidiStreamTable sync.
    let mut sdrv = H3TransportDriver::new(H3Connection::with_seed_established(H3Config::new(), 0x42));
    let mut tr = MockTransport::default();
    sdrv.open_local_control_stream(&mut tr, 3).unwrap();
    let cli_ctrl = mk_uni(UniStreamType::Control, &mk_settings(&[]));
    feed_uni_ok(&mut sdrv, &mut tr, 2, &cli_ctrl, false).unwrap();
    feed_bidi_ok(&mut sdrv, &mut tr, 0, &mk_req(b"GET", b"prio.example", b"/a"), true).unwrap();
    feed_bidi_ok(&mut sdrv, &mut tr, 4, &mk_req(b"GET", b"prio.example", b"/b"), true).unwrap();

    tr.stall_bidi = true;
    sdrv.send_response(&mut tr, 0, &[(b":status", b"200")], Some(b"resp-0"), true).unwrap();
    sdrv.send_response(&mut tr, 4, &[(b":status", b"200")], Some(b"resp-4"), true).unwrap();
    assert!(sdrv.has_pending_writes());

    // Direct connection_mut().set_stream_priority reprioritizes stream 4 ahead of stream 0.
    sdrv.connection_mut().set_stream_priority(4, H3Priority::new(0, false));
    assert_eq!(sdrv.connection().stream_priority(4), H3Priority::new(0, false));
    tr.stall_bidi = false;
    tr.bidi.clear();
    sdrv.flush_pending(&mut tr).unwrap();
    let order: Vec<u64> = tr.bidi.iter().map(|(sid, _, _)| *sid).collect();
    assert!(order.iter().position(|&s| s == 4) < order.iter().position(|&s| s == 0), "expected stream 4 before 0, got {order:?}");

    // STOP_SENDING clears inbound buffered state while keeping outbound queued response intact.
    feed_bidi_ok(&mut sdrv, &mut tr, 8, &mk_req(b"POST", b"prio.example", b"/early"), false).unwrap();
    tr.stall_bidi = true;
    sdrv.send_response(&mut tr, 8, &[(b":status", b"413")], Some(b"too-large"), true).unwrap();
    sdrv.stop_sending_bidi_stream(&mut tr, 8, H3ErrorCode::NoError).unwrap();
    assert!(sdrv.has_pending_writes(), "STOP_SENDING must preserve outbound response queue");
    tr.stall_bidi = false;
    tr.bidi.clear();
    assert!(sdrv.flush_pending(&mut tr).unwrap() > 0);
    assert!(!sdrv.has_pending_writes());
}

#[test]
fn encode_header_map_slow_over_32_headers_static_and_dynamic_roundtrip() {
    use marbhttp_header_secure::RequestHead;
    let long_upper = format!("X-Long-Custom-{}", "A".repeat(260));
    let long_lower = long_upper.to_ascii_lowercase();
    let mut head = RequestHead::new(b"GET", b"/wide-map").unwrap();
    head.headers_mut().append_sensitive(b"Authorization", b"Bearer secret-token").unwrap();
    head.headers_mut().append(long_upper.as_bytes(), b"long-val").unwrap();
    for i in 0..36usize {
        head.headers_mut().append(format!("X-Custom-Hdr-{i:02}").as_bytes(), format!("val-{i:02}").as_bytes()).unwrap();
    }
    let wide_sec = marbhttp_header_secure::SecureConfig::new().with_require_authority_or_host(true).with_max_name(512);
    let (mut cli_s, mut srv_s, mut wire) =
        (H3Connection::new_client_with_seed_established(H3Config::new().with_header_security(wide_sec), 0x10), H3Connection::with_seed_established(H3Config::new().with_header_security(wide_sec), 0x20), Vec::new());
    cli_s.encode_request_head(0, &head, b"https", Some(b"wide.example"), &mut wire, None).unwrap();
    assert!(matches!(srv_s.feed_request_frame(0, &wire, true).unwrap().0, H3Event::RequestHeaders { stream_id: 0, fin: true, .. }));
    let decoded: Vec<(Vec<u8>, Vec<u8>)> = srv_s.header_scratch().iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
    assert_eq!(decoded.len(), 4 + 38);
    for (k, v) in [(b"authorization".as_slice(), b"Bearer secret-token".as_slice()), (long_lower.as_bytes(), b"long-val"), (b"x-custom-hdr-35", b"val-35")] {
        assert!(decoded.iter().any(|(dk, dv)| dk == k && dv == v));
    }
    let (mut cli_d, mut srv_d) = (
        H3Connection::new_client_with_seed_established(H3Config::new().with_header_security(wide_sec).with_qpack_max_table_capacity(4096), 0x30),
        H3Connection::with_seed_established(H3Config::new().with_header_security(wide_sec).with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16), 0x40),
    );
    cli_d.feed_control_frame(&mk_settings(&[setting(H3SettingId::QpackMaxTableCapacity, 4096), setting(H3SettingId::QpackBlockedStreams, 16)])).unwrap();
    let (mut wire_d, mut enc_s) = (Vec::new(), Vec::new());
    cli_d.encode_request_head(0, &head, b"https", Some(b"wide.example"), &mut wire_d, Some(&mut enc_s)).unwrap();
    if !enc_s.is_empty() {
        srv_d.feed_qpack_encoder_stream(&enc_s).unwrap();
    }
    assert!(matches!(srv_d.feed_request_frame(0, &wire_d, true).unwrap().0, H3Event::RequestHeaders { stream_id: 0, fin: true, .. }));
    assert_eq!(srv_d.header_scratch().iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect::<Vec<_>>(), decoded);
    let dt = cli_d.encoder().dynamic_table();
    assert!((dt.dropped_count()..dt.insert_count()).all(|abs| dt.get_absolute(abs).map(|(n, _)| n) != Some(b"authorization".as_slice())));
}

#[test]
fn fused_validate_h3_response_with_priority_edge_cases() {
    use marbhttp_h3::{validate_h3_response_with_priority, QpackDecoder, QpackEncoder, QpackScratch};
    use marbhttp_header_secure::{SecureConfig, SecureError};
    let (cfg, decode_into) = (SecureConfig::new(), |hdrs: &[(&[u8], &[u8])]| {
        let (mut enc, mut dec, mut wire, mut sc) = (QpackEncoder::new(0, true), QpackDecoder::new(0, 0), Vec::new(), QpackScratch::new());
        enc.encode_field_section(hdrs, &mut wire, None);
        dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
        sc
    });
    for (hdrs, exp_cl, exp_prio) in [
        (&[(b":status".as_slice(), b"200".as_slice()), (b"priority", b"u=1, i"), (b"content-length", b"42")][..], Some(42), Some(H3Priority::new(1, true))),
        (&[(b":status", b"200"), (b"priority", b"u=99, ???")], None, None),
        (&[(b":status", b"200"), (b"x-ok", b"1")], None, None),
        (&[(b":status", b"200"), (b"priority", b"u=2"), (b"priority", b"u=6, i")], None, Some(H3Priority::new(6, true))),
    ] {
        let (head, prio) = validate_h3_response_with_priority(&decode_into(hdrs), &cfg).unwrap();
        assert_eq!((head.status, head.content_length, prio), (200, exp_cl, exp_prio));
    }
    for (hdrs, exp_err) in [
        (&[(b":status".as_slice(), b"204".as_slice()), (b"content-length", b"0")][..], H3Error::HeaderSecurity(SecureError::UnexpectedBody)),
        (&[(b":status", b"100"), (b"content-length", b"5")], H3Error::HeaderSecurity(SecureError::UnexpectedBody)),
        (&[(b":status", b"200"), (b"connection", b"keep-alive")], H3Error::ForbiddenHeader),
        (&[(b":status", b"101")], H3Error::InvalidPseudoHeader),
        (&[(b":status", b"abc")], H3Error::InvalidPseudoHeader),
        (&[(b"x-no-status", b"1")], H3Error::InvalidPseudoHeader),
    ] {
        assert_eq!(validate_h3_response_with_priority(&decode_into(hdrs), &cfg), Err(exp_err));
    }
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

    #[derive(Clone)]
    struct NoopCrypto {
        alpn: Option<Vec<u8>>,
        enable_0rtt: bool,
        fail_server_hs_transport: bool,
        use_rustls_handshake_data: bool,
    }
    impl Default for NoopCrypto {
        fn default() -> Self {
            Self { alpn: Some(b"h3".to_vec()), enable_0rtt: false, fail_server_hs_transport: false, use_rustls_handshake_data: false }
        }
    }
    impl HeaderKey for NoopCrypto {
        fn decrypt(&self, _: usize, _: &mut [u8]) {}
        fn encrypt(&self, _: usize, _: &mut [u8]) {}
        fn sample_size(&self) -> usize {
            16
        }
    }
    impl PacketKey for NoopCrypto {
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
        Keys { header: KeyPair { local: Box::new(NoopCrypto::default()), remote: Box::new(NoopCrypto::default()) }, packet: KeyPair { local: Box::new(NoopCrypto::default()), remote: Box::new(NoopCrypto::default()) } }
    }
    impl HmacKey for NoopCrypto {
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
    impl AeadKey for NoopCrypto {
        fn seal(&self, _: &mut Vec<u8>, _: &[u8]) -> Result<(), CryptoError> {
            Ok(())
        }
        fn open<'a>(&self, data: &'a mut [u8], _: &[u8]) -> Result<&'a mut [u8], CryptoError> {
            Ok(data)
        }
    }
    impl HandshakeTokenKey for NoopCrypto {
        fn aead_from_hkdf(&self, _: &[u8]) -> Box<dyn AeadKey> {
            Box::new(NoopCrypto::default())
        }
    }
    struct NoopSession {
        side: Side,
        local_params: Vec<u8>,
        rx_buf: Vec<u8>,
        peer_params: Option<TransportParameters>,
        early_params: Option<TransportParameters>,
        phase: u8,
        got_peer_hs: bool,
        done: bool,
        alpn: Option<Vec<u8>>,
        enable_0rtt: bool,
        fail_server_hs_transport: bool,
        use_rustls_handshake_data: bool,
    }
    impl NoopSession {
        fn new(side: Side, params: &TransportParameters, cfg: &NoopCrypto) -> Self {
            let mut raw = Vec::new();
            params.write(&mut raw);
            let mut local_params = Vec::with_capacity(2 + raw.len());
            local_params.extend_from_slice(&(raw.len() as u16).to_be_bytes());
            local_params.extend_from_slice(&raw);
            let early_params = (cfg.enable_0rtt && side == Side::Client).then_some(*params);
            Self {
                side,
                local_params,
                rx_buf: Vec::new(),
                peer_params: None,
                early_params,
                phase: 0,
                got_peer_hs: false,
                done: false,
                alpn: cfg.alpn.clone(),
                enable_0rtt: cfg.enable_0rtt,
                fail_server_hs_transport: cfg.fail_server_hs_transport,
                use_rustls_handshake_data: cfg.use_rustls_handshake_data,
            }
        }
    }
    impl Session for NoopSession {
        fn initial_keys(&self, _: &ConnectionId, _: Side) -> Keys {
            noop_keys()
        }
        fn handshake_data(&self) -> Option<Box<dyn Any>> {
            self.peer_params.as_ref().map(|_| {
                #[cfg(feature = "quinn-proto-ring")]
                if self.use_rustls_handshake_data {
                    return Box::new(quinn_proto::crypto::rustls::HandshakeData { protocol: self.alpn.clone(), server_name: None }) as Box<dyn Any>;
                }
                let _ = self.use_rustls_handshake_data;
                Box::new(self.alpn.clone()) as Box<dyn Any>
            })
        }
        fn peer_identity(&self) -> Option<Box<dyn Any>> {
            None
        }
        fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
            self.enable_0rtt.then(|| (Box::new(NoopCrypto::default()) as Box<dyn HeaderKey>, Box::new(NoopCrypto::default()) as Box<dyn PacketKey>))
        }
        fn early_data_accepted(&self) -> Option<bool> {
            self.enable_0rtt.then_some(true)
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
                    if self.side == Side::Server && self.fail_server_hs_transport {
                        return Err(TransportError { code: TransportErrorCode::PROTOCOL_VIOLATION, frame: None, reason: "injected transport error".into() });
                    }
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
            Ok(self.peer_params.or(self.early_params))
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
            Some(KeyPair { local: Box::new(NoopCrypto::default()), remote: Box::new(NoopCrypto::default()) })
        }
        fn is_valid_retry(&self, _: &ConnectionId, _: &[u8], _: &[u8]) -> bool {
            true
        }
        fn export_keying_material(&self, out: &mut [u8], _: &[u8], _: &[u8]) -> Result<(), ExportKeyingMaterialError> {
            out.fill(0);
            Ok(())
        }
    }
    impl crypto::ClientConfig for NoopCrypto {
        fn start_session(self: Arc<Self>, _: u32, _: &str, params: &TransportParameters) -> Result<Box<dyn Session>, quinn_proto::ConnectError> {
            Ok(Box::new(NoopSession::new(Side::Client, params, &self)))
        }
    }
    impl crypto::ServerConfig for NoopCrypto {
        fn initial_keys(&self, _: u32, _: &ConnectionId) -> Result<Keys, UnsupportedVersion> {
            Ok(noop_keys())
        }
        fn retry_tag(&self, _: u32, _: &ConnectionId, _: &[u8]) -> [u8; 16] {
            [0; 16]
        }
        fn start_session(self: Arc<Self>, _: u32, params: &TransportParameters) -> Box<dyn Session> {
            Box::new(NoopSession::new(Side::Server, params, &self))
        }
    }

    fn pump_dir(now: Instant, src: &mut Connection, src_addr: SocketAddr, dst_ep: &mut Endpoint, buf: &mut Vec<u8>, mut on_ev: impl FnMut(&mut Endpoint, quinn_proto::DatagramEvent)) -> bool {
        let mut moved = false;
        loop {
            buf.clear();
            let Some(t) = src.poll_transmit(now, 1, buf) else { break };
            moved = true;
            if let Some(ev) = dst_ep.handle(now, src_addr, None, t.ecn, BytesMut::from(&buf[..t.size]).split(), &mut Vec::new()) {
                on_ev(dst_ep, ev);
            }
        }
        moved
    }

    fn pump_quinn_pair(now: &mut Instant, c_ep: &mut Endpoint, c_conn: &mut Connection, s_ep: &mut Endpoint, s_conn: &mut Option<Connection>, c_addr: SocketAddr, s_addr: SocketAddr) {
        let (mut buf, mut resp_buf) = (Vec::with_capacity(2048), Vec::with_capacity(2048));
        for _ in 0..16 {
            *now += Duration::from_millis(1);
            let mut accept_resps = Vec::new();
            let mut moved = pump_dir(*now, c_conn, c_addr, s_ep, &mut buf, |ep, ev| match ev {
                quinn_proto::DatagramEvent::NewConnection(inc) => {
                    resp_buf.clear();
                    match ep.accept(inc, *now, &mut resp_buf, None) {
                        Ok((_, conn)) => *s_conn = Some(conn),
                        Err(ae) => {
                            if let Some(t) = ae.response {
                                accept_resps.push((t.ecn, BytesMut::from(&resp_buf[..t.size])));
                            }
                        }
                    }
                }
                quinn_proto::DatagramEvent::ConnectionEvent(_, ce) => {
                    if let Some(sc) = s_conn.as_mut() {
                        sc.handle_event(ce);
                    }
                }
                quinn_proto::DatagramEvent::Response(_) => {}
            });
            for (ecn, pkt) in accept_resps {
                moved = true;
                if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ce)) = c_ep.handle(*now, s_addr, None, ecn, pkt, &mut Vec::new()) {
                    c_conn.handle_event(ce);
                }
            }
            if let Some(sc) = s_conn.as_mut() {
                moved |= pump_dir(*now, sc, s_addr, c_ep, &mut buf, |_, ev| {
                    if let quinn_proto::DatagramEvent::ConnectionEvent(_, ce) = ev {
                        c_conn.handle_event(ce);
                    }
                });
            }
            if !moved {
                break;
            }
        }
    }

    struct QuinnPair {
        now: Instant,
        c_ep: Endpoint,
        c_conn: Connection,
        s_ep: Endpoint,
        s_conn: Option<Connection>,
        c_addr: SocketAddr,
        s_addr: SocketAddr,
    }

    impl QuinnPair {
        fn new(c_crypto: NoopCrypto, s_crypto: NoopCrypto) -> Self {
            let (now, c_addr, s_addr) = (Instant::now(), SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41001), SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41002));
            let mut transport_cfg = TransportConfig::default();
            transport_cfg.datagram_receive_buffer_size(Some(65_536)).datagram_send_buffer_size(65_536);
            let transport_cfg = Arc::new(transport_cfg);
            let (mut c_cfg, mut s_cfg) = (ClientConfig::new(Arc::new(c_crypto)), ServerConfig::new(Arc::new(s_crypto), Arc::new(NoopCrypto::default())));
            c_cfg.transport_config(transport_cfg.clone());
            s_cfg.transport_config(transport_cfg);
            let (mut c_ep, s_ep) = (
                Endpoint::new(Arc::new(EndpointConfig::new(Arc::new(NoopCrypto::default()))), None, false, None),
                Endpoint::new(Arc::new(EndpointConfig::new(Arc::new(NoopCrypto::default()))), Some(Arc::new(s_cfg)), false, None),
            );
            let (_, c_conn) = c_ep.connect(now, c_cfg, s_addr, "localhost").unwrap();
            Self { now, c_ep, c_conn, s_ep, s_conn: None, c_addr, s_addr }
        }

        fn pump(&mut self) {
            pump_quinn_pair(&mut self.now, &mut self.c_ep, &mut self.c_conn, &mut self.s_ep, &mut self.s_conn, self.c_addr, self.s_addr);
        }

        fn c_tr(&mut self) -> QuinnProtoTransport<'_> {
            QuinnProtoTransport::new(&mut self.c_conn, self.now)
        }
        fn s_tr(&mut self) -> QuinnProtoTransport<'_> {
            QuinnProtoTransport::new(self.s_conn.as_mut().expect("server accepted"), self.now)
        }
        fn established(cfg: H3Config) -> (Self, H3TransportDriver, H3TransportDriver) {
            let mut p = Self::new(NoopCrypto::default(), NoopCrypto::default());
            p.pump();
            let (mut cdrv, mut sdrv) = (H3TransportDriver::new(H3Connection::new_client(cfg)), H3TransportDriver::new(H3Connection::new(cfg)));
            p.s_tr().sync_lifecycle(&mut sdrv).unwrap();
            p.c_tr().sync_lifecycle(&mut cdrv).unwrap();
            (p, cdrv, sdrv)
        }
        fn send_req(&mut self, cdrv: &mut H3TransportDriver, hdrs: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) -> u64 {
            let mut ctr = self.c_tr();
            let sid = ctr.open_stream(Dir::Bi).unwrap();
            cdrv.send_request(&mut ctr, sid, hdrs, body, fin).unwrap();
            sid
        }
        fn poll_s(&mut self, sdrv: &mut H3TransportDriver, f: impl FnMut(H3Event<'_>, &H3Connection)) {
            self.s_tr().poll_events(sdrv, f).unwrap();
        }
        fn poll_c(&mut self, cdrv: &mut H3TransportDriver, f: impl FnMut(H3Event<'_>, &H3Connection)) {
            self.c_tr().poll_events(cdrv, f).unwrap();
        }
        fn pump_client_flight(&mut self) {
            let mut buf = Vec::with_capacity(2048);
            pump_dir(self.now, &mut self.c_conn, self.c_addr, &mut self.s_ep, &mut buf, |ep, ev| match ev {
                quinn_proto::DatagramEvent::NewConnection(inc) => self.s_conn = Some(ep.accept(inc, self.now, &mut Vec::new(), None).unwrap().1),
                quinn_proto::DatagramEvent::ConnectionEvent(_, ce) => {
                    if let Some(sc) = self.s_conn.as_mut() {
                        sc.handle_event(ce);
                    }
                }
                quinn_proto::DatagramEvent::Response(_) => {}
            });
        }
        fn assert_closed(drv: &H3TransportDriver, code: u64, is_app: bool) {
            let lc = drv.connection().lifecycle();
            assert_eq!((lc.is_closed(), lc.close_error_code(), lc.close_is_application()), (true, Some(code), Some(is_app)));
        }
        fn assert_bad_alpn(use_rustls_handshake_data: bool) {
            for bad_alpn in [Some(b"h2".to_vec()), None] {
                let crypto = NoopCrypto { alpn: bad_alpn, use_rustls_handshake_data, ..NoopCrypto::default() };
                let mut p = Self::new(crypto.clone(), crypto);
                p.pump();
                let (mut sdrv, mut cdrv) = (H3TransportDriver::new(H3Connection::new(H3Config::new())), H3TransportDriver::new(H3Connection::new_client(H3Config::new())));
                assert_eq!(p.s_tr().sync_lifecycle(&mut sdrv), Err(H3Error::InvalidAlpn));
                if !use_rustls_handshake_data {
                    assert_eq!(p.c_tr().sync_lifecycle(&mut cdrv), Err(H3Error::InvalidAlpn));
                }
            }
        }
    }

    #[test]
    fn quinn_proto_transport_end_to_end_h3_request_response_and_datagram() {
        let (mut p, mut cdrv, mut sdrv) = QuinnPair::established(H3Config::new().with_enable_h3_datagram(true));
        let sc = p.s_conn.as_ref().expect("server accepted connection");
        assert!(!p.c_conn.is_closed() && !sc.is_closed() && !p.c_conn.is_handshaking() && !sc.is_handshaking());
        for is_cli in [true, false] {
            let (mut tr, drv) = if is_cli { (p.c_tr(), &mut cdrv) } else { (p.s_tr(), &mut sdrv) };
            let ctrl = tr.open_stream(Dir::Uni).unwrap();
            drv.open_local_control_stream(&mut tr, ctrl).unwrap();
            assert!(!is_cli || tr.max_datagram_size().is_some());
        }
        p.pump();
        p.poll_s(&mut sdrv, |_, _| {});
        p.poll_c(&mut cdrv, |_, _| {});
        let req_sid = p.send_req(&mut cdrv, &req4(b"POST", b"quinn.example", b"/echo"), Some(b"hello-quinn"), true);
        cdrv.send_datagram(&mut p.c_tr(), req_sid, b"dg-ping").unwrap();
        p.pump();
        let (mut got_path, mut got_body, mut got_dg) = (Vec::new(), Vec::new(), Vec::new());
        p.poll_s(&mut sdrv, |ev, conn| match ev {
            H3Event::RequestHeaders { head, .. } => got_path = head.path(conn.header_scratch()).unwrap_or(&[]).to_vec(),
            H3Event::Data { data, .. } => got_body.extend_from_slice(data),
            H3Event::Datagram { stream_id, payload } if stream_id == req_sid => got_dg.extend_from_slice(payload),
            _ => {}
        });
        assert_eq!((got_path.as_slice(), got_body.as_slice(), got_dg.as_slice()), (b"/echo".as_slice(), b"hello-quinn".as_slice(), b"dg-ping".as_slice()));
        sdrv.send_response(&mut p.s_tr(), req_sid, &[(b":status", b"200")], Some(b"ok-from-quinn"), true).unwrap();
        p.pump();
        let (mut got_status, mut got_resp_body) = (0u16, Vec::new());
        {
            let mut ctr = QuinnProtoTransport::with_seed(&mut p.c_conn, p.now, 0x1234_5678_9abc_def0);
            ctr.poll_events(&mut cdrv, |ev, _| match ev {
                H3Event::Response { head, .. } => got_status = head.status,
                H3Event::Data { data, .. } => got_resp_body.extend_from_slice(data),
                _ => {}
            })
            .unwrap();
            assert_eq!((got_status, got_resp_body.as_slice()), (200, b"ok-from-quinn".as_slice()));
            assert!(ctr.is_stream_error(&QuinnProtoError::Stopped(0)) && ctr.is_stream_error(&QuinnProtoError::ClosedStream) && !ctr.is_stream_error(&QuinnProtoError::InvalidVarInt));
            assert!(QuinnProtoError::ClosedStream == QuinnProtoError::ClosedStream && !format!("{}", QuinnProtoError::ClosedStream).is_empty());
            p.now += Duration::from_millis(5);
            ctr.set_now(p.now);
            ctr.close_connection(H3ErrorCode::NoError, b"done").unwrap();
        }
        p.pump();
        p.poll_s(&mut sdrv, |_, _| {});
        QuinnPair::assert_closed(&sdrv, H3ErrorCode::NoError.as_u64(), true);
    }

    #[test]
    fn quinn_proto_alpn_validation_rejects_non_h3_and_missing_alpn() {
        QuinnPair::assert_bad_alpn(false);
    }

    #[test]
    fn quinn_proto_propagates_peer_application_and_transport_close_codes() {
        let (mut p, _, mut sdrv) = QuinnPair::established(H3Config::new());
        p.c_tr().close_connection(H3ErrorCode::ExcessiveLoad, b"busy").unwrap();
        p.pump();
        p.poll_s(&mut sdrv, |_, _| {});
        QuinnPair::assert_closed(&sdrv, H3ErrorCode::ExcessiveLoad.as_u64(), true);

        let mut p2 = QuinnPair::new(NoopCrypto::default(), NoopCrypto { fail_server_hs_transport: true, ..NoopCrypto::default() });
        p2.pump();
        let mut cdrv2 = H3TransportDriver::new(H3Connection::new_client(H3Config::new()));
        p2.poll_c(&mut cdrv2, |_, _| {});
        QuinnPair::assert_closed(&cdrv2, u64::from(TransportErrorCode::PROTOCOL_VIOLATION), false);
    }

    #[test]
    fn quinn_proto_drain_stream_readable_and_zero_rtt_disabled_guards() {
        let (mut p, mut cdrv, mut sdrv) = QuinnPair::established(H3Config::new());
        let req_sid = p.send_req(&mut cdrv, &req4(b"GET", b"drain.example", b"/direct"), None, true);
        p.pump();
        let mut got_direct = false;
        let sc = p.s_conn.as_mut().unwrap();
        while let Some(ev) = sc.poll() {
            if let quinn_proto::Event::Stream(quinn_proto::StreamEvent::Opened { dir: Dir::Bi }) = ev {
                while let Some(id) = sc.streams().accept(Dir::Bi) {
                    assert_eq!(u64::from(id), req_sid);
                }
            }
        }
        p.s_tr()
            .drain_stream_readable(&mut sdrv, req_sid, &mut |ev, conn| {
                if let H3Event::RequestHeaders { head, .. } = ev {
                    got_direct = head.path(conn.header_scratch()) == Some(b"/direct".as_slice());
                }
            })
            .unwrap();
        assert!(got_direct);

        let z_crypto = NoopCrypto { enable_0rtt: true, ..NoopCrypto::default() };
        let mut pz = QuinnPair::new(z_crypto.clone(), z_crypto);
        assert!(pz.c_conn.has_0rtt(), "client must support 0-RTT");
        let early_sid = pz.c_conn.streams().open(Dir::Bi).expect("0-RTT bidi stream");
        pz.c_conn.send_stream(early_sid).write(&mk_hdrs(&req4(b"GET", b"0rtt.example", b"/early"))).unwrap();
        pz.c_conn.send_stream(early_sid).finish().unwrap();
        let mut dg_wire = Vec::new();
        encode_h3_datagram(u64::from(early_sid), b"early-dg", &mut dg_wire).unwrap();
        pz.c_conn.datagrams().send(bytes::Bytes::from(dg_wire), true).unwrap();

        pz.pump_client_flight();
        assert!(pz.s_conn.as_ref().unwrap().is_handshaking() && pz.s_conn.as_ref().unwrap().has_0rtt(), "server must be in 0-RTT handshaking state");

        let mut sdrv_z = H3TransportDriver::new(H3Connection::new(H3Config::new().with_enable_h3_datagram(true).with_zero_rtt_policy(ZeroRttPolicy::Disabled)));
        let (mut saw_early_req, mut saw_early_dg) = (false, false);
        pz.poll_s(&mut sdrv_z, |ev, _| match ev {
            H3Event::RequestHeaders { .. } => saw_early_req = true,
            H3Event::Datagram { .. } => saw_early_dg = true,
            _ => {}
        });
        assert!(!saw_early_req && !saw_early_dg, "0-RTT request and datagram must be rejected/dropped when ZeroRttPolicy::Disabled");
        assert!(!pz.s_conn.as_ref().unwrap().is_closed(), "0-RTT rejection must keep connection alive for 1-RTT");

        pz.pump();
        let mut cdrv_z = H3TransportDriver::new(H3Connection::new_client(H3Config::new().with_enable_h3_datagram(true)));
        pz.poll_c(&mut cdrv_z, |_, _| {});
        let live_sid = pz.send_req(&mut cdrv_z, &req4(b"GET", b"1rtt.example", b"/alive"), None, true);
        pz.pump();
        let mut saw_1rtt_req = false;
        pz.poll_s(&mut sdrv_z, |ev, _| saw_1rtt_req |= matches!(ev, H3Event::RequestHeaders { stream_id, .. } if stream_id == live_sid));
        assert!(saw_1rtt_req, "1-RTT request must succeed after 0-RTT stream isolation");
    }

    #[test]
    fn quinn_proto_rustls_handshake_data_alpn_0rtt_uni_deferral_stream_stopped_and_send_datagram() {
        let ok_crypto = NoopCrypto { alpn: Some(b"h3".to_vec()), use_rustls_handshake_data: true, ..NoopCrypto::default() };
        let mut p_ok = QuinnPair::new(ok_crypto.clone(), ok_crypto);
        p_ok.pump();
        let (mut s_ok, mut c_ok) = (H3TransportDriver::new(H3Connection::new(H3Config::new())), H3TransportDriver::new(H3Connection::new_client(H3Config::new())));
        p_ok.s_tr().sync_lifecycle(&mut s_ok).unwrap();
        p_ok.c_tr().sync_lifecycle(&mut c_ok).unwrap();
        assert!(s_ok.connection().lifecycle().alpn_h3_negotiated() && c_ok.connection().lifecycle().alpn_h3_negotiated());

        QuinnPair::assert_bad_alpn(true);

        {
            let mut ctr = p_ok.c_tr();
            let err = ctr.send_datagram(&vec![0u8; 65_536]).unwrap_err();
            assert!(matches!(err, QuinnProtoError::SendDatagram(quinn_proto::SendDatagramError::TooLarge)) && !ctr.is_stream_error(&err) && !format!("{err}").is_empty());
        }

        let z_crypto = NoopCrypto { enable_0rtt: true, use_rustls_handshake_data: true, ..NoopCrypto::default() };
        let mut pz = QuinnPair::new(z_crypto.clone(), z_crypto);
        assert!(pz.c_conn.has_0rtt());
        let ctrl_sid = pz.c_conn.streams().open(Dir::Uni).expect("0-RTT uni control stream");
        let mut ctrl_wire = Vec::new();
        cli().encode_local_control_stream(&mut ctrl_wire).unwrap();
        pz.c_conn.send_stream(ctrl_sid).write(&ctrl_wire).unwrap();

        pz.pump_client_flight();
        assert!(pz.s_conn.as_ref().unwrap().is_handshaking() && pz.s_conn.as_ref().unwrap().has_0rtt());

        let mut sdrv_z = H3TransportDriver::new(H3Connection::new(H3Config::new().with_zero_rtt_policy(ZeroRttPolicy::Disabled)));
        pz.poll_s(&mut sdrv_z, |_, _| {});
        assert!(!sdrv_z.connection().peer_settings_received(), "0-RTT uni control stream must be deferred while handshaking");

        pz.pump();
        let mut saw_settings = false;
        pz.poll_s(&mut sdrv_z, |ev, _| saw_settings |= matches!(ev, H3Event::Settings(_)));
        assert!(saw_settings && sdrv_z.connection().peer_settings_received(), "deferred 0-RTT Control stream SETTINGS must be delivered after 1-RTT");

        let (mut p_st, mut cdrv_st, mut sdrv_st) = QuinnPair::established(H3Config::new());
        let s1 = p_st.send_req(&mut cdrv_st, &req4(b"GET", b"stop.example", b"/s1"), None, true);
        let s2 = p_st.send_req(&mut cdrv_st, &req4(b"GET", b"stop.example", b"/s2"), None, true);
        p_st.pump();
        p_st.poll_s(&mut sdrv_st, |_, _| {});

        let big_body = vec![b'x'; 256 * 1024];
        for sid in [s1, s2] {
            sdrv_st.send_response(&mut p_st.s_tr(), sid, &[(b":status", b"200")], Some(&big_body), true).unwrap();
        }
        p_st.c_tr().stop_sending(s1, H3ErrorCode::RequestCancelled).unwrap();
        let (mut s2_bytes, mut s2_fin, mut s1_stopped_seen) = (0usize, false, false);
        for _ in 0..32 {
            p_st.pump();
            p_st.poll_s(&mut sdrv_st, |ev, _| s1_stopped_seen |= matches!(ev, H3Event::StreamStopSending { stream_id, .. } if stream_id == s1));
            p_st.poll_c(&mut cdrv_st, |ev, _| {
                if let H3Event::Data { stream_id, data, fin } = ev
                    && stream_id == s2
                {
                    s2_bytes += data.len();
                    s2_fin |= fin;
                }
            });
            if s2_fin {
                break;
            }
        }
        assert!(s1_stopped_seen, "server must observe StreamStopped on s1");
        assert!(s2_fin && s2_bytes == big_body.len(), "healthy stream s2 must complete despite s1 stop");
    }

    #[test]
    fn p1_0f139efa_quinn_proto_set_stream_priority_maps_urgency() {
        let (mut pair, mut cdrv, _sdrv) = QuinnPair::established(H3Config::new());
        let mut ctr = pair.c_tr();
        let sid = ctr.open_stream(Dir::Bi).unwrap();
        let id = quinn_proto::StreamId::from(quinn_proto::VarInt::try_from(sid).unwrap());
        cdrv.set_stream_priority_with_transport(&mut ctr, sid, H3Priority { urgency: 0, incremental: true });
        assert_eq!(ctr.connection_mut().send_stream(id).priority().unwrap(), 7);
        cdrv.set_stream_priority_with_transport(&mut ctr, sid, H3Priority { urgency: 7, incremental: false });
        assert_eq!(ctr.connection_mut().send_stream(id).priority().unwrap(), 0);

        let dbg = format!("{ctr:?}");
        assert!(dbg.contains("QuinnProtoTransport") && dbg.contains("is_closed"));
        let large_payload = vec![0x42u8; 700];
        let sent = ctr.send_datagram_parts(&[0x00, 0x00], &large_payload).unwrap();
        assert_eq!(sent, 702);
    }

    #[test]
    fn wave99_quinn_proto_gso_and_gro_helpers() {
        let mut lc = marbhttp_h3::quic::QuicLifecycle::new(marbhttp_h3::quic::ZeroRttPolicy::Disabled);
        let mut gro_out = Vec::new();
        let count = QuinnProtoTransport::handle_gro_datagrams(b"AAAABBBBCC", 4, Some(&mut lc), |d| gro_out.push(d.to_vec()));
        assert_eq!(count, 3);
        assert_eq!(gro_out, vec![b"AAAA".to_vec(), b"BBBB".to_vec(), b"CC".to_vec()]);
        assert_eq!(lc.remaining_amplification_budget(), 30);

        let (mut pair, mut cdrv, _sdrv) = QuinnPair::established(H3Config::new());
        let mut ctr = pair.c_tr();
        let sid = ctr.open_stream(Dir::Bi).unwrap();
        let big = vec![0x5au8; 8192];
        cdrv.send_request(&mut ctr, sid, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/gso")], Some(&big), true).unwrap();
        let mut tx_buf = Vec::new();
        let tx = ctr.poll_transmit_gso(1024, &mut tx_buf).expect("transmit expected after 8KB stream write");
        assert!(tx.size > 0 && tx.size <= marbhttp_h3::quic::MAX_GSO_PAYLOAD_BYTES);
        assert_eq!(tx_buf.len(), tx.size);
        if let Some(seg) = tx.segment_size {
            assert!(seg > 0 && seg <= tx.size);
            let mut segs = 0usize;
            QuinnProtoTransport::handle_gro_datagrams(&tx_buf, seg, None, |_| segs += 1);
            assert!((1..=marbhttp_h3::quic::DEFAULT_GSO_MAX_SEGMENTS).contains(&segs));
        }

        // Verify send_packet_batch + flush_gso_batch work seamlessly on QuinnProtoTransport.
        let pkt = vec![0x33u8; 1200];
        assert_eq!(cdrv.queue_gso_packet(&mut ctr, &pkt, marbhttp_h3::quic::EncryptionLevel::OneRtt, false).unwrap(), 0);
        assert_eq!(cdrv.queue_gso_packet(&mut ctr, &pkt, marbhttp_h3::quic::EncryptionLevel::OneRtt, false).unwrap(), 0);
        let flushed = cdrv.flush_gso_batch(&mut ctr).unwrap();
        assert_eq!(flushed, 2400);
        let batches = ctr.take_gso_batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].0.len(), 2400);
        assert_eq!(batches[0].1, 1200);
    }
}

#[test]
fn webtransport_driver_typed_helpers_reject_non_session_and_critical_streams() {
    let mut p = DriverPair::new(wt_cfg(4));
    // Calling drain/close on a non-WebTransport stream fails with FrameUnexpected.
    assert_eq!(p.s.drain_webtransport_session(&mut p.st, 0), Err(H3Error::FrameUnexpected));
    assert_eq!(p.s.close_webtransport_session_with_error(&mut p.st, 0, 1, b"err"), Err(H3Error::FrameUnexpected));

    // Critical uni stream (control stream 2 on client, 3 on server) cannot be stopped via stop_sending_webtransport_stream.
    assert_eq!(p.s.stop_sending_webtransport_stream(&mut p.st, 2, 0), Err(H3Error::ClosedCriticalStream));
    assert_eq!(p.c.reset_webtransport_stream(&mut p.ct, 2, 0), Err(H3Error::ClosedCriticalStream));

    // Open session and verify GREASE-skipping u32 codes roundtrip via h3_error_to_wt.
    p.open_wt(0, b"wt.example", b"/typed-err");
    p.c.open_webtransport_bidi_stream(&mut p.ct, 4, 0).unwrap();
    for code in [0u32, 0x1d, 0x1e, 0x1f, u32::MAX] {
        let mapped = wt_error_to_h3(code);
        assert_eq!(h3_error_to_wt(mapped), Some(code));
    }
    p.c.reset_webtransport_stream(&mut p.ct, 4, u32::MAX).unwrap();
    assert!(p.ct.resets.contains(&(4, wt_error_to_h3(u32::MAX))));
}

#[test]
fn wave91e_p1_stalled_streams_not_rescanned_when_new_stream_or_writable_flushed() {
    let (mut drv, mut tr) = drv_tr(cli());
    tr.writable_bidi = Some(std::collections::BTreeSet::new());
    drv.open_local_control_stream(&mut tr, 2).unwrap();

    // Queue 64 bidi streams that are all flow-control stalled (send returns Ok(0)).
    let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")];
    for i in 0..64u64 {
        drv.send_headers(&mut tr, i * 4, hdrs, true).unwrap();
    }
    // Flush once so all 64 streams are marked stalled.
    assert_eq!(drv.flush_pending(&mut tr).unwrap(), 0);
    tr.bidi_send_calls.clear();

    // Wake ONLY stream 12 and call flush_pending: MUST NOT rescan the other 63 stalled streams!
    tr.writable_bidi.as_mut().unwrap().insert(12);
    drv.on_stream_writable(12);
    assert!(drv.flush_pending(&mut tr).unwrap() > 0);
    assert_eq!(tr.bidi_send_calls.len(), 1, "only the newly writable stream should be touched");
    assert_eq!(tr.bidi_send_calls.get(&12).copied(), Some(1));

    // Enqueue a brand-new writable stream 20 while 63 streams remain stalled:
    // subsequent flush_pending must NOT touch the 62 other stalled streams.
    tr.bidi_send_calls.clear();
    tr.writable_bidi.as_mut().unwrap().insert(20);
    drv.on_stream_writable(20);
    assert!(drv.flush_pending(&mut tr).unwrap() > 0);
    assert_eq!(tr.bidi_send_calls.len(), 1);
    assert_eq!(tr.bidi_send_calls.get(&20).copied(), Some(1));
}

#[test]
fn send_capsule_dyn_large_capsule_unwind_safety_restores_tx_wire_buf() {
    // Use a 17 KiB capsule payload (> default 16 KiB max_frame_payload_size) so send_capsule_dyn enters the large-capsule tx_wire_buf branch.
    let mut p = DriverPair::wt(4);
    let big_payload = vec![0xABu8; 17 * 1024];
    let big_capsule = Capsule::Unknown { capsule_type: 0x33, value: &big_payload };
    p.ct.panic_on_bidi = true;
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = p.c.send_capsule(&mut p.ct, 0, &big_capsule, false);
    }));
    assert!(panicked.is_err());

    // After unwind, RestoreGuard restored tx_wire_buf; subsequent large capsule sends succeed cleanly and decode intact.
    p.ct.panic_on_bidi = false;
    p.ct.bidi.clear();
    let sent = p.c.send_capsule(&mut p.ct, 0, &big_capsule, false).unwrap();
    assert!(sent > big_payload.len());
    let (cap_wire, _) = bidi_stream(&p.ct.bidi, 0);
    let mut reader = CapsuleReader::new(32 * 1024);
    let mut decoded = Vec::new();
    p.s.process_event(&mut p.st, TransportEvent::BidiStreamData { stream_id: 0, data: &cap_wire, fin: false }, |ev, _| {
        if let H3Event::Data { data, .. } = ev {
            reader
                .feed(data, |c| {
                    if let Capsule::Unknown { capsule_type, value } = c {
                        decoded.push((capsule_type, value.to_vec()));
                    }
                })
                .unwrap();
        }
    })
    .unwrap();
    assert_eq!(decoded, vec![(0x33, big_payload)]);
}

#[test]
fn wave91e_p2_driver_unwind_safety_restores_buffers_on_callback_panic() {
    let mut p = DriverPair::new(H3Config::new());
    let mut goaway_wire = Vec::new();
    p.c.connection_mut().encode_goaway(0, &mut goaway_wire).unwrap();
    // Pre-buffer partial frame into control_buf, then complete it + append another partial GOAWAY(0) header.
    p.s.process_event(&mut p.st, TransportEvent::UniStreamData { stream_id: 2, data: &goaway_wire[..1], fin: false }, |_, _| {}).unwrap();
    let mut second = goaway_wire[1..].to_vec();
    second.extend_from_slice(&[0x07, 0x01]);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = p.s.process_event(&mut p.st, TransportEvent::UniStreamData { stream_id: 2, data: &second, fin: false }, |ev, _| {
            if matches!(ev, H3Event::GoAway { .. }) {
                panic!("simulated user callback panic");
            }
        });
    }));
    assert!(panicked.is_err());
    // RestoreGuard restored control_buf across the unwind; completing the trailing byte parses cleanly!
    let mut saw_goaway = false;
    p.s.process_event(&mut p.st, TransportEvent::UniStreamData { stream_id: 2, data: &[0x00], fin: false }, |ev, _| {
        if matches!(ev, H3Event::GoAway { id: 0 }) {
            saw_goaway = true;
        }
    })
    .unwrap();
    assert!(saw_goaway && p.s.connection().peer_goaway_id() == Some(0));
}

#[test]
fn p1_04844f0a_6b47c0c1_event_driven_stalled_streams_no_requeue_storm_or_leak() {
    let (mut drv, mut tr) = drv_tr(H3Connection::new_established(H3Config::new().with_max_concurrent_streams(256)));
    tr.writable_bidi = Some(std::collections::BTreeSet::new());
    // Mark driver as event-driven by calling on_stream_writable once.
    drv.on_stream_writable(0);
    // Queue 64 stalled streams (all blocked on QUIC flow control -> return Ok(0)).
    for i in 0..64u64 {
        let sid = i * 4;
        drv.send_response(&mut tr, sid, &[(b":status", b"200")], Some(b"hello"), true).unwrap();
    }
    // One initial flush moves all 64 queued streams to stalled; subsequent flush_pending calls with NO newly writable stream must NOT rescan/requeue them!
    assert_eq!(drv.flush_pending(&mut tr).unwrap(), 0);
    tr.bidi_send_calls.clear();
    for _ in 0..10 {
        assert_eq!(drv.flush_pending(&mut tr).unwrap(), 0);
    }
    assert!(tr.bidi_send_calls.is_empty(), "event-driven flush_pending must not rescan stalled streams: {:?}", tr.bidi_send_calls);

    // Repeated stall -> writable -> re-stall cycles on the SAME stream (stream 8) must not duplicate entries or touch other stalled streams.
    for _ in 0..64 {
        tr.bidi_send_calls.clear();
        drv.on_stream_writable(8);
        assert_eq!(drv.flush_pending(&mut tr).unwrap(), 0);
        assert_eq!(tr.bidi_send_calls.len(), 1);
        assert_eq!(tr.bidi_send_calls.get(&8).copied(), Some(1));
    }

    // Remove a mid-set stalled stream (stream 12) so swap_remove moves the tail stalled stream (stream 252), then verify stream 252 still wakes cleanly in O(1).
    drv.process_event(&mut tr, TransportEvent::BidiStreamStopSending { stream_id: 12, error_code: H3ErrorCode::NoError }, |_, _| {}).unwrap();
    tr.bidi_send_calls.clear();
    tr.writable_bidi.as_mut().unwrap().insert(252);
    drv.on_stream_writable(252);
    assert!(drv.flush_pending(&mut tr).unwrap() > 0);
    assert_eq!(tr.bidi_send_calls.len(), 1);
    assert_eq!(tr.bidi_send_calls.get(&252).copied(), Some(1));

    // Repeated stall -> writable -> re-stall -> reset cycles on new streams must not leak or duplicate entries.
    for cycle in 0..128u64 {
        let sid = 1000 + cycle * 4;
        drv.send_response(&mut tr, sid, &[(b":status", b"200")], Some(b"payload"), true).unwrap();
        drv.on_stream_writable(sid);
        assert_eq!(drv.flush_pending(&mut tr).unwrap(), 0);
        drv.process_event(&mut tr, TransportEvent::BidiStreamStopSending { stream_id: sid, error_code: H3ErrorCode::NoError }, |_, _| {}).unwrap();
    }
    // Wake one original stalled stream and verify ONLY that stream is written.
    tr.bidi_send_calls.clear();
    tr.writable_bidi.as_mut().unwrap().insert(16);
    drv.on_stream_writable(16);
    assert!(drv.flush_pending(&mut tr).unwrap() > 0);
    assert_eq!(tr.bidi_send_calls.len(), 1);
    assert_eq!(tr.bidi_send_calls.get(&16).copied(), Some(1));
}

#[test]
fn p1_0f139efa_priority_propagates_to_quic_transport() {
    let (mut srv, mut tr) = drv_tr(srv());
    let hi = H3Priority { urgency: 1, incremental: true };
    let lo = H3Priority { urgency: 6, incremental: false };

    // 1. Explicit set_stream_priority_with_transport propagates immediately.
    srv.set_stream_priority_with_transport(&mut tr, 4, hi);
    assert_eq!(tr.priorities.last(), Some(&(4, hi)));

    // 2. Inbound RequestHeaders with RFC 9218 Priority header propagates to transport.
    tr.priorities.clear();
    let mut cli_c = H3Connection::new_established(H3Config::new().with_role(H3Role::Client));
    let mut req_wire = Vec::new();
    let req_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (b"priority", b"u=1, i")];
    cli_c.send_headers(0, req_hdrs, &mut req_wire, None).unwrap();
    srv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req_wire, fin: true }, |_, _| {}).unwrap();
    assert_eq!(tr.priorities.last(), Some(&(0, hi)));

    // 3. Inbound PRIORITY_UPDATE frame on control stream propagates to transport.
    tr.priorities.clear();
    let mut ctrl = vec![0x00, 0x04, 0x00]; // Control stream type + empty SETTINGS frame
    cli_c.encode_priority_update(false, 0, b"u=6", &mut ctrl).unwrap();
    srv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &ctrl, fin: false }, |_, _| {}).unwrap();
    assert_eq!(tr.priorities.last(), Some(&(0, lo)));

    // 4. Outbound send_response_with_priority propagates override priority.
    tr.priorities.clear();
    srv.send_response_with_priority(&mut tr, 0, &[(b":status", b"200")], Some(b"ok"), true, hi).unwrap();
    assert_eq!(tr.priorities.last(), Some(&(0, hi)));

    // 5. Push priority propagates on open_push_stream and set_push_priority_with_transport.
    tr.priorities.clear();
    let mut max_push = Vec::new();
    cli_c.encode_max_push_id(4, &mut max_push).unwrap();
    srv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &max_push, fin: false }, |_, _| {}).unwrap();
    srv.set_push_priority(0, hi);
    srv.open_push_stream(&mut tr, 7, 0).unwrap();
    assert_eq!(tr.priorities.last(), Some(&(7, hi)));
    srv.set_push_priority_with_transport(&mut tr, 0, lo);
    assert_eq!(tr.priorities.last(), Some(&(7, lo)));
}

#[test]
fn p1_27ccb203_streaming_large_data_frames_exceeding_max_frame_payload_size() {
    // Configure small max_frame_payload_size (128) and larger max_body (4096).
    let cfg = H3Config::new().with_max_frame_payload_size(128).with_max_body(4096);
    let mut p = DriverPair::new(cfg);

    // 1. Bidi stream: single DATA frame of 1024 bytes (> 128 max_frame_payload_size) delivered in 64-byte chunks succeeds!
    let mut cli_c = H3Connection::new_established(H3Config::new().with_role(H3Role::Client));
    let mut wire = Vec::new();
    let post1: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/stream")];
    cli_c.send_headers(0, post1, &mut wire, None).unwrap();
    H3FrameHeader { frame_type: H3FrameType::Data, length: 1024 }.encode(&mut wire).unwrap();
    let body = vec![0x5au8; 1024];
    wire.extend_from_slice(&body);
    let mut received = Vec::new();
    let mut saw_fin = false;
    for (idx, chunk) in wire.chunks(64).enumerate() {
        let fin = (idx + 1) * 64 >= wire.len();
        p.s.process_event(&mut p.st, TransportEvent::BidiStreamData { stream_id: 0, data: chunk, fin }, |ev, _| {
            if let H3Event::Data { data, fin: dfin, .. } = ev {
                received.extend_from_slice(data);
                saw_fin |= dfin;
            }
        })
        .unwrap();
    }
    assert_eq!(received.len(), 1024);
    assert!(saw_fin && received == body);

    // 2. Bidi stream: single DATA frame of 1024 bytes delivered all at once (fast path -> fallback) also succeeds!
    let mut wire2 = Vec::new();
    let post2: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/stream2")];
    cli_c.send_headers(4, post2, &mut wire2, None).unwrap();
    H3FrameHeader { frame_type: H3FrameType::Data, length: 1024 }.encode(&mut wire2).unwrap();
    wire2.extend_from_slice(&body);
    received.clear();
    saw_fin = false;
    p.s.process_event(&mut p.st, TransportEvent::BidiStreamData { stream_id: 4, data: &wire2, fin: true }, |ev, _| {
        if let H3Event::Data { data, fin: dfin, .. } = ev {
            received.extend_from_slice(data);
            saw_fin |= dfin;
        }
    })
    .unwrap();
    assert_eq!(received.len(), 1024);
    assert!(saw_fin);

    // 3. Strict max_body (4096) is still enforced on large streaming DATA frames.
    let mut big = Vec::new();
    let post3: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/too-big")];
    cli_c.send_headers(8, post3, &mut big, None).unwrap();
    H3FrameHeader { frame_type: H3FrameType::Data, length: 5000 }.encode(&mut big).unwrap();
    big.resize(big.len() + 5000, 0x33);
    let err = p.s.process_event(&mut p.st, TransportEvent::BidiStreamData { stream_id: 8, data: &big, fin: true }, |_, _| {});
    assert_eq!(err, Err(H3Error::BodyTooLarge));

    // 4. Non-DATA frames (HEADERS) exceeding max_frame_payload_size (128) still fail with FrameTooLarge.
    let mut big_hdr = Vec::new();
    H3FrameHeader { frame_type: H3FrameType::Headers, length: 200 }.encode(&mut big_hdr).unwrap();
    big_hdr.resize(big_hdr.len() + 200, 0x00);
    let err_hdr = p.s.process_event(&mut p.st, TransportEvent::BidiStreamData { stream_id: 12, data: &big_hdr, fin: true }, |_, _| {});
    assert_eq!(err_hdr, Err(H3Error::FrameTooLarge));

    // 5. Push stream: single DATA frame > max_frame_payload_size (128) streams cleanly on client!
    let mut cli_drv = H3TransportDriver::new(H3Connection::new_established(cfg.with_role(H3Role::Client)));
    let mut cli_tr = MockTransport::default();
    cli_drv.open_local_control_stream(&mut cli_tr, 2).unwrap();
    cli_drv.send_max_push_id(&mut cli_tr, 4).unwrap();
    let get_root: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")];
    cli_drv.send_request(&mut cli_tr, 0, get_root, None, true).unwrap();
    let mut srv_c = H3Connection::new_established(H3Config::new());
    let mut srv_ctrl = vec![0x04, 0x00];
    cli_c.encode_max_push_id(4, &mut srv_ctrl).unwrap();
    let (_, n_set) = srv_c.feed_control_frame(&srv_ctrl).unwrap();
    let _ = srv_c.feed_control_frame(&srv_ctrl[n_set..]).unwrap();
    let mut pp = Vec::new();
    let pp_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/pushed")];
    srv_c.encode_push_promise(0, 0, pp_hdrs, &mut pp, None).unwrap();
    cli_drv.process_event(&mut cli_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &pp, fin: false }, |_, _| {}).unwrap();
    let mut push_wire = Vec::new();
    srv_c.encode_push_stream_header(0, &mut push_wire).unwrap();
    let mut push_hdr_blk = Vec::new();
    QpackEncoder::new(0, true).encode_field_section(&[(b":status", b"200")], &mut push_hdr_blk, None);
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &push_hdr_blk }, &mut push_wire).unwrap();
    H3FrameHeader { frame_type: H3FrameType::Data, length: 512 }.encode(&mut push_wire).unwrap();
    let push_body = vec![0x77u8; 512];
    push_wire.extend_from_slice(&push_body);
    let mut push_recv = Vec::new();
    let mut push_fin = false;
    for (idx, chunk) in push_wire.chunks(64).enumerate() {
        let fin = (idx + 1) * 64 >= push_wire.len();
        cli_drv
            .process_event(&mut cli_tr, TransportEvent::UniStreamData { stream_id: 7, data: chunk, fin }, |ev, _| {
                if let H3Event::PushData { data, fin: dfin, .. } = ev {
                    push_recv.extend_from_slice(data);
                    push_fin |= dfin;
                }
            })
            .unwrap();
    }
    assert_eq!(push_recv, push_body);
    assert!(push_fin);
}

#[test]
fn p1_split_data_header_and_non_minimal_varint_data_stream_without_frame_too_large() {
    let cfg = H3Config::new().with_max_frame_payload_size(128).with_max_body(4096);
    let mut srv = H3TransportDriver::new(H3Connection::new_established(cfg));
    let mut tr = MockTransport::default();
    let mut cli_c = H3Connection::new_client_established(H3Config::new());

    // 1. Split DATA frame header across chunks: 1 byte [0x00], then varint length (1024) + 1024B payload.
    let mut req_hdr = Vec::new();
    cli_c.send_headers(0, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/split")], &mut req_hdr, None).unwrap();
    srv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req_hdr, fin: false }, |_, _| {}).unwrap();
    let mut data_wire = Vec::new();
    H3FrameHeader { frame_type: H3FrameType::Data, length: 1024 }.encode(&mut data_wire).unwrap();
    let payload = vec![0xab; 1024];
    data_wire.extend_from_slice(&payload);
    let mut got = Vec::new();
    let mut got_fin = false;
    srv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &data_wire[..1], fin: false }, |_, _| {}).unwrap();
    srv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &data_wire[1..], fin: true }, |ev, _| {
        if let H3Event::Data { data, fin, .. } = ev {
            got.extend_from_slice(data);
            got_fin |= fin;
        }
    })
    .unwrap();
    assert_eq!(got, payload);
    assert!(got_fin);

    // 2. Non-minimal 2-byte varint DATA frame type (0x40, 0x00) with 1024B payload (> max_frame_payload_size=128).
    let mut wire2 = Vec::new();
    cli_c.send_headers(4, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/nonmin")], &mut wire2, None).unwrap();
    wire2.extend_from_slice(&[0x40, 0x00, 0x44, 0x00]); // 2-byte varint type=0, 2-byte varint len=1024
    wire2.extend_from_slice(&payload);
    let mut got2 = Vec::new();
    let mut got2_fin = false;
    srv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 4, data: &wire2, fin: true }, |ev, _| {
        if let H3Event::Data { data, fin, .. } = ev {
            got2.extend_from_slice(data);
            got2_fin |= fin;
        }
    })
    .unwrap();
    assert_eq!(got2, payload);
    assert!(got2_fin);
}

#[test]
fn p1_qpack_unblocked_priority_sync_and_stalled_high_prio_not_starved() {
    // 1. QPACK-unblocked request stream syncs non-default priority to QuicTransport.
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(8);
    let mut sdrv = H3TransportDriver::new(H3Connection::new_established(cfg));
    let mut cconn = H3Connection::new_client_established(cfg);
    let mut str_tr = MockTransport::default();
    let mut ctrl = Vec::new();
    sdrv.connection().encode_local_control_stream(&mut ctrl).unwrap();
    let (_, n0) = cconn.open_uni_stream(3, &ctrl).unwrap();
    cconn.feed_control_frame(&ctrl[n0..]).unwrap();

    let (mut req_wire, mut enc_stream) = (Vec::new(), Vec::new());
    let req_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"prio.example"), (b":path", b"/urgent"), (b"priority", b"u=1, i"), (b"x-custom-dyn", b"force-dyn-insert")];
    cconn.send_headers(0, req_hdrs, &mut req_wire, Some(&mut enc_stream)).unwrap();
    assert!(!enc_stream.is_empty());

    // Deliver request BEFORE QPACK encoder stream -> blocked!
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req_wire, fin: true }, |_, _| {}).unwrap();
    assert!(!str_tr.priorities.iter().any(|&(sid, _)| sid == 0));

    // Now deliver QPACK encoder stream -> unblocks stream 0 and syncs priority (u=1, i=true).
    let mut uni_enc = vec![0x02];
    uni_enc.extend_from_slice(&enc_stream);
    sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 6, data: &uni_enc, fin: false }, |_, _| {}).unwrap();
    assert!(str_tr.priorities.contains(&(0, H3Priority { urgency: 1, incremental: true })), "unblocked stream must sync priority to transport");

    // 2. Stalled high-priority stream is retried in flush_pending once capacity opens instead of starving.
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut tr = MockTransport { stall_bidi: true, ..Default::default() }; // stall both streams initially
    drv.set_stream_priority(0, H3Priority { urgency: 0, incremental: false });
    drv.set_stream_priority(4, H3Priority { urgency: 6, incremental: false });
    let resp: &[(&[u8], &[u8])] = &[(b":status", b"200")];
    let body = vec![b'x'; 64];
    drv.send_response(&mut tr, 0, resp, Some(&body), true).unwrap();
    drv.send_response(&mut tr, 4, resp, Some(&body), true).unwrap();
    // Flush once while blocked -> marks stream 0 stalled.
    assert_eq!(drv.flush_pending(&mut tr).unwrap(), 0);
    // Open capacity and call flush_pending (without on_stream_writable): stream 0 (u=0) must flush BEFORE stream 4 (u=6)!
    tr.stall_bidi = false;
    tr.max_chunk = Some(16);
    tr.bidi.clear();
    let flushed = drv.flush_pending(&mut tr).unwrap();
    assert!(flushed > 0);
    assert_eq!(tr.bidi[0].0, 0, "high-priority stalled stream 0 must be retried ahead of low-priority stream 4");
}

#[test]
fn p1_stop_sending_on_local_uni_stream_rejected() {
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut tr = MockTransport::default();
    // Server local uni streams have (sid & 0x03) == 0x03 (e.g. 3, 7, 11).
    assert_eq!(drv.stop_sending_uni_stream(&mut tr, 11, H3ErrorCode::NoError), Err(H3Error::IdError));
    assert!(tr.stopped.is_empty());
    // Peer (client-initiated) uni stream 10 is valid for STOP_SENDING.
    drv.stop_sending_uni_stream(&mut tr, 10, H3ErrorCode::NoError).unwrap();
    assert_eq!(tr.stopped, vec![(10, H3ErrorCode::NoError)]);
}

#[test]
fn p2_rfc8470_early_data_and_425_too_early_flow() {
    assert_eq!(EARLY_DATA_HEADER, (b"early-data".as_slice(), b"1".as_slice()));
    assert_eq!(STATUS_TOO_EARLY, 425);
    assert!(has_early_data_header([(b"Early-Data".as_slice(), b" 1 ".as_slice())]));
    assert!(!has_early_data_header([(b"early-data".as_slice(), b"0".as_slice())]));

    let mut srv = H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_zero_rtt_policy(ZeroRttPolicy::RejectNonIdempotent)));
    let mut tr = MockTransport::default();
    let mut cli_c = H3Connection::new_client_established(H3Config::new());

    // 1-RTT POST carrying Early-Data: 1 (e.g. forwarded by reverse proxy per RFC 8470 §5.1).
    let mut req_wire = Vec::new();
    cli_c.send_headers(0, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example"), (b":path", b"/pay"), EARLY_DATA_HEADER], &mut req_wire, None).unwrap();
    let mut should_reject = false;
    let mut is_early = false;
    srv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req_wire, fin: true }, |ev, c| {
        if let H3Event::RequestHeaders { head, level, .. } = ev {
            is_early = c.is_early_data_request(level);
            should_reject = c.should_reject_too_early(level, &head);
        }
    })
    .unwrap();
    assert!(is_early && should_reject);

    // Driver sends 425 Too Early response with fin=true.
    srv.send_too_early_response(&mut tr, 0).unwrap();
    let (sid, resp_bytes, fin) = tr.bidi.pop().unwrap();
    assert_eq!((sid, fin), (0, true));
    let (H3Event::Response { head, .. }, _) = cli_c.feed_response_frame(0, &resp_bytes, true).unwrap() else {
        panic!("expected 425 Response");
    };
    assert_eq!(head.status, STATUS_TOO_EARLY);

    // Direct H3Connection::encode_too_early_response also encodes 425.
    let mut direct = Vec::new();
    srv.connection_mut().encode_too_early_response(4, &mut direct).unwrap();
    let (H3Event::Response { head: h2, .. }, _) = cli_c.feed_response_frame(4, &direct, true).unwrap() else {
        panic!("expected 425 Response");
    };
    assert_eq!(h2.status, 425);
}

#[test]
fn p2_cached_response_fast_path_streaming_and_large_body() {
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut tr = MockTransport::default();
    drv.set_local_qpack_encoder_stream(7);
    let resp: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"content-type", b"application/octet-stream")];

    // Warm static encoder section cache on stream 0.
    drv.send_response(&mut tr, 0, resp, Some(b"ok"), true).unwrap();

    // Streaming response (fin = false) followed by send_data on stream 4.
    drv.send_response(&mut tr, 4, resp, Some(b"chunk1"), false).unwrap();
    drv.send_data(&mut tr, 4, b"chunk2", true).unwrap();

    // Large body (4096B > old 96B limit) on stream 8 hits cached heap fast path cleanly.
    let big = vec![0x5au8; 4096];
    drv.send_response(&mut tr, 8, resp, Some(&big), true).unwrap();

    let mut cli_c = H3Connection::new_client_established(H3Config::new());
    let s8_wire: Vec<u8> = tr.bidi.iter().filter(|(id, _, _)| *id == 8).flat_map(|(_, b, _)| b.iter().copied()).collect();
    let (H3Event::Response { head, .. }, n0) = cli_c.feed_response_frame(8, &s8_wire, true).unwrap() else {
        panic!("expected Response");
    };
    assert_eq!(head.status, 200);
    let (H3Event::Data { data, fin, .. }, _) = cli_c.feed_response_frame(8, &s8_wire[n0..], true).unwrap() else {
        panic!("expected Data");
    };
    assert_eq!((data, fin), (big.as_slice(), true));
}

#[test]
fn reset_stream_enforces_rfc9000_local_uni_ownership() {
    let (mut cli, mut ct) = drv_tr(H3Connection::new_client_established(H3Config::new()));
    let (mut srv, mut st) = drv_tr(H3Connection::new_established(H3Config::new()));
    cli.open_local_control_stream(&mut ct, 2).unwrap();
    cli.set_local_qpack_encoder_stream(6);
    cli.set_local_qpack_decoder_stream(10);
    srv.open_local_control_stream(&mut st, 3).unwrap();
    srv.set_local_qpack_encoder_stream(7);
    srv.set_local_qpack_decoder_stream(11);

    // Client rejects RESET_STREAM on server-initiated unidirectional streams (odd uni IDs).
    for peer_uni in [3u64, 7, 11, 15] {
        assert_eq!(cli.reset_stream(&mut ct, peer_uni, H3ErrorCode::RequestCancelled), Err(H3Error::IdError));
    }
    assert!(ct.resets.is_empty());

    // Server rejects RESET_STREAM on client-initiated unidirectional streams (even uni IDs).
    for peer_uni in [2u64, 6, 10, 14] {
        assert_eq!(srv.reset_stream(&mut st, peer_uni, H3ErrorCode::RequestCancelled), Err(H3Error::IdError));
    }
    assert!(st.resets.is_empty());

    // Local critical unidirectional streams (control + QPACK encoder/decoder) fail with ClosedCriticalStream.
    for local_crit in [2u64, 6, 10] {
        assert_eq!(cli.reset_stream(&mut ct, local_crit, H3ErrorCode::NoError), Err(H3Error::ClosedCriticalStream));
    }
    for local_crit in [3u64, 7, 11] {
        assert_eq!(srv.reset_stream(&mut st, local_crit, H3ErrorCode::NoError), Err(H3Error::ClosedCriticalStream));
    }
    assert!(ct.resets.is_empty() && st.resets.is_empty());

    // Valid local non-critical unidirectional streams and both client-/server-initiated bidi streams succeed.
    cli.reset_stream(&mut ct, 14, H3ErrorCode::RequestCancelled).unwrap();
    cli.reset_stream(&mut ct, 0, H3ErrorCode::RequestCancelled).unwrap();
    cli.reset_stream(&mut ct, 1, H3ErrorCode::RequestCancelled).unwrap();
    assert_eq!(ct.resets, vec![(14, H3ErrorCode::RequestCancelled), (0, H3ErrorCode::RequestCancelled), (1, H3ErrorCode::RequestCancelled)]);

    srv.reset_stream(&mut st, 15, H3ErrorCode::RequestCancelled).unwrap();
    srv.reset_stream(&mut st, 0, H3ErrorCode::RequestCancelled).unwrap();
    srv.reset_stream(&mut st, 1, H3ErrorCode::RequestCancelled).unwrap();
    assert_eq!(st.resets, vec![(15, H3ErrorCode::RequestCancelled), (0, H3ErrorCode::RequestCancelled), (1, H3ErrorCode::RequestCancelled)]);
}

#[test]
fn drain_bidi_state_split_header_preserves_trailing_buffered_data() {
    let cfg = || H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16).with_max_frame_payload_size(256);

    // Helper: creates a QPACK-blocked request HEADERS frame + its encoder instructions.
    let make_blocked_req = |sid: u64| -> (Vec<u8>, Vec<u8>) {
        let mut cli = H3Connection::new_client_established(cfg());
        let peer_settings = mk_settings(&[setting(H3SettingId::QpackMaxTableCapacity, 4096), setting(H3SettingId::QpackBlockedStreams, 16)]);
        cli.feed_control_frame(&peer_settings).unwrap();
        let mut hdr_wire = Vec::new();
        let mut enc_wire = Vec::new();
        cli.send_headers(sid, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/upload"), (b"x-custom-dyn", b"dynamic-entry-value")], &mut hdr_wire, Some(&mut enc_wire))
            .unwrap();
        assert!(!enc_wire.is_empty());
        (hdr_wire, enc_wire)
    };
    let push_data_hdr = |buf: &mut Vec<u8>, len: u64| {
        H3FrameHeader { frame_type: H3FrameType::Data, length: len }.encode(buf).unwrap();
    };

    // Case 1: hdr_len < prev_len across multiple buffered prefix lengths (prev_len = 3..=15)
    // where st.buf holds a 2-byte DATA header plus 1..=13 trailing payload bytes.
    let payload_full = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut data_frame = Vec::new();
    push_data_hdr(&mut data_frame, payload_full.len() as u64);
    data_frame.extend_from_slice(payload_full);

    for (idx, prev_len) in (3usize..=15).enumerate() {
        let sid = (idx as u64) * 4;
        let (hdr_wire, enc_wire) = make_blocked_req(sid);
        let (mut srv, mut st) = drv_tr(H3Connection::new_established(cfg()));

        // Feed blocked HEADERS + prev_len bytes of the DATA frame (header + trailing payload).
        let mut first_chunk = hdr_wire;
        first_chunk.extend_from_slice(&data_frame[..prev_len]);
        let mut blocked = false;
        srv.process_event(&mut st, TransportEvent::BidiStreamData { stream_id: sid, data: &first_chunk, fin: false }, |ev, _| {
            if matches!(ev, H3Event::HeadersBlocked { .. }) {
                blocked = true;
            }
        })
        .unwrap();
        assert!(blocked);

        // Unblock the stream directly in H3Connection so st.buf still retains prev_len bytes when the next chunk arrives.
        srv.connection_mut().feed_qpack_encoder_stream(&enc_wire).unwrap();
        assert!(matches!(srv.connection_mut().poll_unblocked(), Some(Ok(H3Event::RequestHeaders { .. }))));
        assert!(!srv.connection().is_stream_blocked(sid));

        // Feed the remaining DATA bytes with fin=true; drain_bidi_state fast path must NOT drop prev_len - hdr_len bytes.
        let mut got = Vec::new();
        let mut saw_fin = false;
        srv.process_event(&mut st, TransportEvent::BidiStreamData { stream_id: sid, data: &data_frame[prev_len..], fin: true }, |ev, _| {
            if let H3Event::Data { data, fin, .. } = ev {
                got.extend_from_slice(data);
                saw_fin |= fin;
            }
        })
        .unwrap();
        assert_eq!(got, payload_full, "mismatch for prev_len={prev_len}");
        assert!(saw_fin, "missing fin for prev_len={prev_len}");
    }

    // Case 2: hdr_len < prev_len where st.buf holds a complete small DATA frame PLUS the start of a second DATA frame.
    {
        let sid = 0;
        let (hdr_wire, enc_wire) = make_blocked_req(sid);
        let (mut srv, mut st) = drv_tr(H3Connection::new_established(cfg()));
        let mut two_frames = Vec::new();
        push_data_hdr(&mut two_frames, 3);
        two_frames.extend_from_slice(b"ABC");
        push_data_hdr(&mut two_frames, 6);
        two_frames.extend_from_slice(b"defghi");

        // Buffer 8 bytes: [0x00, 0x03, 'A', 'B', 'C', 0x00, 0x06, 'd'] (prev_len = 8 < 16, hdr_len = 2).
        let mut first_chunk = hdr_wire;
        first_chunk.extend_from_slice(&two_frames[..8]);
        srv.process_event(&mut st, TransportEvent::BidiStreamData { stream_id: sid, data: &first_chunk, fin: false }, |_, _| {}).unwrap();
        srv.connection_mut().feed_qpack_encoder_stream(&enc_wire).unwrap();
        assert!(matches!(srv.connection_mut().poll_unblocked(), Some(Ok(H3Event::RequestHeaders { .. }))));

        let mut got = Vec::new();
        let mut saw_fin = false;
        srv.process_event(&mut st, TransportEvent::BidiStreamData { stream_id: sid, data: &two_frames[8..], fin: true }, |ev, _| {
            if let H3Event::Data { data, fin, .. } = ev {
                got.extend_from_slice(data);
                saw_fin |= fin;
            }
        })
        .unwrap();
        assert_eq!(got, b"ABCdefghi");
        assert!(saw_fin);
    }

    // Case 3: hdr_len < prev_len with hdr.length == 0 (empty DATA frame followed by a second DATA frame in st.buf + data).
    {
        let sid = 0;
        let (hdr_wire, enc_wire) = make_blocked_req(sid);
        let (mut srv, mut st) = drv_tr(H3Connection::new_established(cfg()));
        let mut frames = Vec::new();
        push_data_hdr(&mut frames, 0);
        push_data_hdr(&mut frames, 5);
        frames.extend_from_slice(b"hello");

        // Buffer 5 bytes: [0x00, 0x00, 0x00, 0x05, 'h'] (prev_len = 5 < 16, hdr_len = 2, hdr.length = 0).
        let mut first_chunk = hdr_wire;
        first_chunk.extend_from_slice(&frames[..5]);
        srv.process_event(&mut st, TransportEvent::BidiStreamData { stream_id: sid, data: &first_chunk, fin: false }, |_, _| {}).unwrap();
        srv.connection_mut().feed_qpack_encoder_stream(&enc_wire).unwrap();
        assert!(matches!(srv.connection_mut().poll_unblocked(), Some(Ok(H3Event::RequestHeaders { .. }))));

        let mut got = Vec::new();
        let mut fin_count = 0usize;
        srv.process_event(&mut st, TransportEvent::BidiStreamData { stream_id: sid, data: &frames[5..], fin: true }, |ev, _| {
            if let H3Event::Data { data, fin, .. } = ev {
                got.extend_from_slice(data);
                if fin {
                    fin_count += 1;
                }
            }
        })
        .unwrap();
        assert_eq!(got, b"hello");
        assert_eq!(fin_count, 1);
    }

    // Case 4: hdr_len < prev_len with large trailing DATA chunk (> max_frame_payload_size = 256) streams without FrameTooLarge.
    {
        let sid = 0;
        let (hdr_wire, enc_wire) = make_blocked_req(sid);
        let (mut srv, mut st) = drv_tr(H3Connection::new_established(cfg()));
        let big_payload: Vec<u8> = (0..1024usize).map(|i| (i & 0xff) as u8).collect();
        let mut big_frame = Vec::new();
        push_data_hdr(&mut big_frame, big_payload.len() as u64);
        big_frame.extend_from_slice(&big_payload);

        // 3-byte DATA header (1B type + 2B length) + 5 buffered payload bytes => prev_len = 8, hdr_len = 3.
        let mut first_chunk = hdr_wire;
        first_chunk.extend_from_slice(&big_frame[..8]);
        srv.process_event(&mut st, TransportEvent::BidiStreamData { stream_id: sid, data: &first_chunk, fin: false }, |_, _| {}).unwrap();
        srv.connection_mut().feed_qpack_encoder_stream(&enc_wire).unwrap();
        assert!(matches!(srv.connection_mut().poll_unblocked(), Some(Ok(H3Event::RequestHeaders { .. }))));

        let mut got = Vec::new();
        let mut saw_fin = false;
        srv.process_event(&mut st, TransportEvent::BidiStreamData { stream_id: sid, data: &big_frame[8..], fin: true }, |ev, _| {
            if let H3Event::Data { data, fin, .. } = ev {
                got.extend_from_slice(data);
                saw_fin |= fin;
            }
        })
        .unwrap();
        assert_eq!(got, big_payload);
        assert!(saw_fin);
    }

    // Case 5: Split DATA frame header (hdr_len > prev_len and hdr_len == prev_len) across 2-byte and 4-byte varint encodings.
    let split_headers: &[&[u8]] = &[
        &[0x00, 0x08],                         // 2B header: 1B type (0) + 1B len (8)
        &[0x40, 0x00, 0x40, 0x08],             // 4B header: 2B type (0) + 2B len (8)
        &[0x80, 0x00, 0x00, 0x00, 0x40, 0x08], // 6B header: 4B type (0) + 2B len (8)
    ];
    let payload8 = b"split-ok";
    for raw_hdr in split_headers {
        let mut frame = Vec::from(*raw_hdr);
        frame.extend_from_slice(payload8);
        for split in 1..=raw_hdr.len() {
            let (mut srv, mut st) = drv_tr(H3Connection::new_established(H3Config::new()));
            let mut cli = H3Connection::new_client_established(H3Config::new());
            let mut req_hdr = Vec::new();
            cli.send_headers(0, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/split")], &mut req_hdr, None).unwrap();
            srv.process_event(&mut st, TransportEvent::BidiStreamData { stream_id: 0, data: &req_hdr, fin: false }, |_, _| {}).unwrap();
            srv.process_event(&mut st, TransportEvent::BidiStreamData { stream_id: 0, data: &frame[..split], fin: false }, |_, _| {}).unwrap();
            let mut got = Vec::new();
            let mut saw_fin = false;
            srv.process_event(&mut st, TransportEvent::BidiStreamData { stream_id: 0, data: &frame[split..], fin: true }, |ev, _| {
                if let H3Event::Data { data, fin, .. } = ev {
                    got.extend_from_slice(data);
                    saw_fin |= fin;
                }
            })
            .unwrap();
            assert_eq!(got, payload8, "mismatch for hdr_len={} split={split}", raw_hdr.len());
            assert!(saw_fin);
        }
    }
}

#[test]
fn wave99_quic_gso_gro_and_coalesced_packets() {
    // 1. GSO batching: equal-sized 1-RTT segments + trailing short segment, then FlushRequired.
    let mut batcher = QuicGsoBatcher::with_capacity(4, 1200);
    let p1 = vec![0x41u8; 1200];
    let p2 = vec![0x42u8; 1200];
    let p3_short = vec![0x43u8; 500];
    let p4 = vec![0x44u8; 1200];

    assert_eq!(batcher.try_push(&p1, EncryptionLevel::OneRtt, false, None).unwrap(), QuicGsoPushOutcome::Queued);
    assert_eq!(batcher.try_push(&p2, EncryptionLevel::OneRtt, false, None).unwrap(), QuicGsoPushOutcome::Queued);
    assert_eq!(batcher.try_push(&p3_short, EncryptionLevel::OneRtt, false, None).unwrap(), QuicGsoPushOutcome::Queued);
    // After a short tail segment, UDP GSO forbids appending any further segment.
    assert_eq!(batcher.try_push(&p4, EncryptionLevel::OneRtt, false, None).unwrap(), QuicGsoPushOutcome::FlushRequired);

    let flushed = batcher
        .drain_with(None, |seg| {
            assert_eq!(seg.segment_size, 1200);
            assert_eq!(seg.packet_count, 3);
            assert_eq!(seg.level, EncryptionLevel::OneRtt);
            assert!(!seg.key_phase);
            assert_eq!(seg.data.len(), 1200 + 1200 + 500);
            // Verify GRO round-trip splitting of the GSO buffer.
            let gro: Vec<&[u8]> = split_gro_datagrams(seg.data, seg.segment_size).collect();
            assert_eq!(gro.len(), 3);
            assert_eq!(gro[0], p1.as_slice());
            assert_eq!(gro[1], p2.as_slice());
            assert_eq!(gro[2], p3_short.as_slice());
            Ok(seg.packet_count)
        })
        .unwrap();
    assert_eq!(flushed, Some(3));
    assert!(batcher.is_empty());

    // 2. Encryption-level boundary (0-RTT -> 1-RTT) and 1-RTT key-phase flip force batch split.
    assert_eq!(batcher.try_push(&p1, EncryptionLevel::ZeroRtt, false, None).unwrap(), QuicGsoPushOutcome::Queued);
    assert_eq!(batcher.try_push(&p2, EncryptionLevel::OneRtt, false, None).unwrap(), QuicGsoPushOutcome::FlushRequired);
    batcher.clear();

    assert_eq!(batcher.try_push(&p1, EncryptionLevel::OneRtt, false, None).unwrap(), QuicGsoPushOutcome::Queued);
    assert_eq!(batcher.try_push(&p2, EncryptionLevel::OneRtt, true, None).unwrap(), QuicGsoPushOutcome::FlushRequired);
    batcher.clear();

    // 3. Anti-amplification budget capping (RFC 9000 §8.1 3x limit before address validation).
    let mut lc = QuicLifecycle::new(ZeroRttPolicy::RejectNonIdempotent);
    lc.record_received_bytes(1200); // 3x budget = 3600 bytes.
    assert_eq!(lc.cap_gso_batch_bytes(4800), 3600);
    assert!(lc.can_coalesce_in_gso_batch(EncryptionLevel::OneRtt, false, EncryptionLevel::OneRtt, false));
    assert!(!lc.can_coalesce_in_gso_batch(EncryptionLevel::OneRtt, false, EncryptionLevel::OneRtt, true));
    assert!(!lc.can_coalesce_in_gso_batch(EncryptionLevel::ZeroRtt, false, EncryptionLevel::OneRtt, false));

    assert_eq!(batcher.try_push(&p1, EncryptionLevel::ZeroRtt, false, Some(&lc)).unwrap(), QuicGsoPushOutcome::Queued);
    assert_eq!(batcher.try_push(&p2, EncryptionLevel::ZeroRtt, false, Some(&lc)).unwrap(), QuicGsoPushOutcome::Queued);
    assert_eq!(batcher.try_push(&p4, EncryptionLevel::ZeroRtt, false, Some(&lc)).unwrap(), QuicGsoPushOutcome::Queued);
    // 4th 1200B packet would exceed 3600B anti-amplification budget.
    assert_eq!(batcher.try_push(&p1, EncryptionLevel::ZeroRtt, false, Some(&lc)).unwrap(), QuicGsoPushOutcome::FlushRequired);
    batcher.drain_with(Some(&mut lc), |seg| Ok(seg.data.len())).unwrap();
    assert_eq!(lc.remaining_amplification_budget(), 0);
    assert_eq!(batcher.try_push(&p1, EncryptionLevel::ZeroRtt, false, Some(&lc)), Err(H3Error::AntiAmplificationLimit));
    lc.validate_address();
    assert_eq!(lc.cap_gso_batch_bytes(65536), 65536);

    // 4. Coalesced QUIC datagram iteration (Initial + 0-RTT + trailing Short 1-RTT per RFC 9000 §12.2).
    let mut coalesced = Vec::new();
    let init_hdr = QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: b"\x01\x02\x03\x04", scid: b"\x05\x06", token: b"", payload_len: 4, pn_len: 1 };
    encode_quic_packet_header(&init_hdr, &mut coalesced).unwrap();
    coalesced.extend_from_slice(b"INIT");
    let zrtt_hdr = QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"\x01\x02\x03\x04", scid: b"\x05\x06", payload_len: 4, pn_len: 1 };
    encode_quic_packet_header(&zrtt_hdr, &mut coalesced).unwrap();
    coalesced.extend_from_slice(b"0RTT");
    let short_hdr = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: true, pn_len: 1, dcid: b"\x01\x02\x03\x04" };
    encode_quic_packet_header(&short_hdr, &mut coalesced).unwrap();
    coalesced.extend_from_slice(b"1RTT-TAIL");

    let pkts: Vec<CoalescedQuicPacket<'_>> = iter_coalesced_quic_packets(&coalesced, 4).map(Result::unwrap).collect();
    assert_eq!(pkts.len(), 3);
    assert_eq!(pkts[0].header, init_hdr);
    assert_eq!(pkts[1].header, zrtt_hdr);
    assert_eq!(pkts[2].header, short_hdr);
    assert!(pkts[2].raw.ends_with(b"1RTT-TAIL"));

    // GRO with segment_size == 0 yields the full buffer as a single datagram.
    let single: Vec<&[u8]> = split_gro_datagrams(b"single-dgram", 0).collect();
    assert_eq!(single, vec![b"single-dgram".as_slice()]);
}

#[test]
fn p1_gso_lifecycle_and_coalesced_hardening() {
    use marbhttp_h3::quic::{encode_quic_packet_header, iter_coalesced_quic_packets, EncryptionLevel, QuicGsoBatcher, QuicGsoPushOutcome, QuicLifecycle, QuicPacketHeader, ZeroRttPolicy, QUIC_VERSION_1};

    // 1. GSO rejects Initial/Handshake and caps total payload at 64 KiB (u16::MAX).
    let mut batcher = QuicGsoBatcher::new(64);
    let pkt = vec![0x42u8; 1200];
    assert_eq!(batcher.try_push(&pkt, EncryptionLevel::Initial, false, None), Err(H3Error::InvalidEncryptionState));
    assert_eq!(batcher.try_push(&pkt, EncryptionLevel::Handshake, false, None), Err(H3Error::InvalidEncryptionState));
    let mut pushed = 0usize;
    while batcher.try_push(&pkt, EncryptionLevel::OneRtt, false, None).unwrap() == QuicGsoPushOutcome::Queued {
        pushed += 1;
    }
    assert_eq!(pushed, 54); // 54 * 1200 = 64800 <= 65535; 55th would be 66000 > 65535.
    assert!(batcher.buffered_bytes() <= u16::MAX as usize);

    // 2. drain_bytes_with: zero send keeps packets & charges 0 budget; partial send advances prefix; error propagates without dropping.
    let mut lc = QuicLifecycle::new(ZeroRttPolicy::RejectNonIdempotent);
    lc.record_received_bytes(1000); // 3000B budget
    let mut b2 = QuicGsoBatcher::new(4);
    let p_small = vec![0x11u8; 500];
    assert_eq!(b2.try_push(&p_small, EncryptionLevel::ZeroRtt, false, Some(&lc)).unwrap(), QuicGsoPushOutcome::Queued);
    assert_eq!(b2.try_push(&p_small, EncryptionLevel::ZeroRtt, false, Some(&lc)).unwrap(), QuicGsoPushOutcome::Queued);
    assert_eq!(b2.drain_bytes_with(Some(&mut lc), |_| Ok(0)).unwrap(), 0);
    assert_eq!(b2.buffered_bytes(), 1000);
    assert_eq!(lc.remaining_amplification_budget(), 3000);
    assert_eq!(b2.drain_bytes_with(Some(&mut lc), |seg| Ok(seg.segment_size)).unwrap(), 500);
    assert_eq!(b2.buffered_bytes(), 500);
    assert_eq!(lc.remaining_amplification_budget(), 2500);
    assert_eq!(b2.drain_bytes_with(Some(&mut lc), |_| Err(H3Error::ConnectionClosed)), Err(H3Error::ConnectionClosed));
    assert_eq!(b2.buffered_bytes(), 500);
    assert_eq!(lc.remaining_amplification_budget(), 2500);

    // 2b. Unaligned partial sends must NEVER splice adjacent packet boundaries.
    let mut b_unaligned = QuicGsoBatcher::new(8);
    let pa = vec![0xAAu8; 100];
    let pb = vec![0xBBu8; 100];
    let pc = vec![0xCCu8; 60]; // short tail
    assert_eq!(b_unaligned.try_push(&pa, EncryptionLevel::OneRtt, false, None).unwrap(), QuicGsoPushOutcome::Queued);
    assert_eq!(b_unaligned.try_push(&pb, EncryptionLevel::OneRtt, false, None).unwrap(), QuicGsoPushOutcome::Queued);
    assert_eq!(b_unaligned.try_push(&pc, EncryptionLevel::OneRtt, false, None).unwrap(), QuicGsoPushOutcome::Queued);
    // Unaligned send of 30 bytes from packet A leaves 70B leading remainder + intact 100B B + intact 60B C.
    assert_eq!(b_unaligned.drain_bytes_with(None, |_| Ok(30)).unwrap(), 30);
    assert_eq!(b_unaligned.buffered_bytes(), 230);
    assert_eq!(b_unaligned.segment_size(), 70);
    assert_eq!(b_unaligned.try_push(&pa, EncryptionLevel::OneRtt, false, None).unwrap(), QuicGsoPushOutcome::FlushRequired);
    // Next peek/drain sees ONLY the 70B remainder of packet A (never spliced with packet B).
    assert_eq!(
        b_unaligned
            .drain_bytes_with(None, |seg| {
                assert_eq!(seg.packet_count, 1);
                assert_eq!(seg.segment_size, 70);
                assert_eq!(seg.data, &vec![0xAAu8; 70][..]);
                Ok(20)
            })
            .unwrap(),
        20
    );
    assert_eq!(b_unaligned.segment_size(), 50);
    // Finish the remaining 50B of packet A via drain_with; packets B and C must remain intact.
    b_unaligned
        .drain_with(None, |seg| {
            assert_eq!(seg.packet_count, 1);
            assert_eq!(seg.segment_size, 50);
            assert_eq!(seg.data, &vec![0xAAu8; 50][..]);
            Ok(())
        })
        .unwrap();
    // Now intact packets B (100B) and C (60B) resume with segment_size == 100.
    assert_eq!(b_unaligned.segment_size(), 100);
    assert_eq!(b_unaligned.packet_count(), 2);
    // Unaligned send spanning across packet B into packet C (125B = 100B B + 25B of C) leaves 35B of C.
    assert_eq!(b_unaligned.drain_bytes_with(None, |_| Ok(125)).unwrap(), 125);
    assert_eq!(b_unaligned.packet_count(), 1);
    assert_eq!(b_unaligned.segment_size(), 35);
    assert_eq!(
        b_unaligned
            .drain_bytes_with(None, |seg| {
                assert_eq!(seg.data, &vec![0xCCu8; 35][..]);
                Ok(seg.data.len())
            })
            .unwrap(),
        35
    );
    assert!(b_unaligned.is_empty());

    // 3. QuicLifecycle rejects initial 1-RTT key_phase=true and invalid 0-RTT headers.
    let mut lc_kp = QuicLifecycle::new(ZeroRttPolicy::Disabled);
    lc_kp.on_handshake_alpn(b"h3").unwrap();
    lc_kp.confirm_handshake().unwrap();
    let bad_short = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: true, pn_len: 1, dcid: b"\x01\x02\x03\x04" };
    assert_eq!(lc_kp.on_short_header_with_pn(&bad_short, 0), Err(H3Error::InvalidEncryptionState));
    let mut lc_0 = QuicLifecycle::new(ZeroRttPolicy::AllowAll);
    assert_eq!(lc_0.on_zero_rtt_packet(&bad_short), Err(H3Error::InvalidEncryptionState));

    // 4. CoalescedQuicPacketIter rejects payload_len < pn_len, truncated short header, coalesced Retry, and mismatched DCID.
    let mut bad_pn = Vec::new();
    encode_quic_packet_header(&QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: b"\x01\x02\x03\x04", scid: b"\x05", token: b"", payload_len: 1, pn_len: 4 }, &mut bad_pn).unwrap();
    bad_pn.push(0xaa);
    assert!(iter_coalesced_quic_packets(&bad_pn, 4).next().unwrap().is_err());

    let mut bad_dcid = Vec::new();
    encode_quic_packet_header(&QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: b"\x01\x02\x03\x04", scid: b"\x05", token: b"", payload_len: 2, pn_len: 1 }, &mut bad_dcid).unwrap();
    bad_dcid.extend_from_slice(b"OK");
    encode_quic_packet_header(&QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"\x09\x09\x09\x09", scid: b"\x05", payload_len: 2, pn_len: 1 }, &mut bad_dcid).unwrap();
    bad_dcid.extend_from_slice(b"NO");
    let mut it = iter_coalesced_quic_packets(&bad_dcid, 4);
    assert!(it.next().unwrap().is_ok());
    assert!(it.next().unwrap().is_err());
}

#[test]
fn wave112b_vectored_zero_copy_sends_large_datagram_and_masque_driver() {
    use marbhttp_h3::masque::{AssignedAddress, IpAddressRange, IpCapsule, RequestedAddress};
    use std::net::{IpAddr, Ipv4Addr};

    struct VectoredMock {
        inner: MockTransport,
        vectored_calls: usize,
        vectored_slice_counts: Vec<usize>,
        max_chunk: Option<usize>,
    }
    impl VectoredMock {
        fn new() -> Self {
            Self { inner: MockTransport::default(), vectored_calls: 0, vectored_slice_counts: Vec::new(), max_chunk: None }
        }
    }
    impl QuicTransport for VectoredMock {
        type Error = MockErr;
        fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error> {
            self.inner.send_bidi_stream(stream_id, data, fin)
        }
        fn send_stream_vectored(&mut self, stream_id: u64, is_uni: bool, slices: &[&[u8]], fin: bool) -> Result<usize, Self::Error> {
            self.vectored_calls += 1;
            self.vectored_slice_counts.push(slices.iter().filter(|s| !s.is_empty()).count());
            let total: usize = slices.iter().map(|s| s.len()).sum();
            let limit = self.max_chunk.map_or(total, |m| m.min(total));
            let mut flat = Vec::with_capacity(limit);
            let mut rem = limit;
            for s in slices {
                if rem == 0 {
                    break;
                }
                let take = s.len().min(rem);
                flat.extend_from_slice(&s[..take]);
                rem -= take;
            }
            let send_fin = fin && limit == total;
            if is_uni {
                self.inner.send_uni_stream_fin(stream_id, &flat, send_fin)
            } else {
                self.inner.send_bidi_stream(stream_id, &flat, send_fin)
            }
        }
        fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, Self::Error> {
            self.inner.send_uni_stream(stream_id, data)
        }
        fn reset_stream(&mut self, stream_id: u64, error_code: H3ErrorCode) -> Result<(), Self::Error> {
            self.inner.reset_stream(stream_id, error_code)
        }
        fn stop_sending(&mut self, stream_id: u64, error_code: H3ErrorCode) -> Result<(), Self::Error> {
            self.inner.stop_sending(stream_id, error_code)
        }
        fn close_connection(&mut self, error_code: H3ErrorCode, reason: &[u8]) -> Result<(), Self::Error> {
            self.inner.close_connection(error_code, reason)
        }
        fn max_datagram_size(&self) -> Option<usize> {
            Some(1200)
        }
        fn send_datagram(&mut self, data: &[u8]) -> Result<usize, Self::Error> {
            self.inner.send_datagram(data)
        }
        fn is_stream_error(&self, err: &Self::Error) -> bool {
            self.inner.is_stream_error(err)
        }
    }

    // 1. Cached headers + body uses send_stream_vectored with 3 non-empty slices (cached headers + DATA frame hdr + body) without copying body.
    let cfg = H3Config::new().with_max_frame_payload_size(64).with_enable_connect_protocol(true).with_enable_h3_datagram(true);
    let mut sdrv = H3TransportDriver::new(H3Connection::new_established(cfg));
    let mut vm = VectoredMock::new();
    let resp_hdrs: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"content-type", b"text/plain")];
    sdrv.send_response(&mut vm, 0, resp_hdrs, Some(b"first-body"), true).unwrap();
    vm.vectored_calls = 0;
    vm.vectored_slice_counts.clear();
    // Second identical response hits inline tx_hdr_cache -> vectored send!
    sdrv.send_response(&mut vm, 4, resp_hdrs, Some(b"cached-body"), true).unwrap();
    assert!(vm.vectored_calls >= 1);
    assert!(vm.vectored_slice_counts.contains(&3), "expected 3 vectored slices (hdrs + DATA hdr + body), got {:?}", vm.vectored_slice_counts);

    // 2. Multi-frame body (> max_frame_payload_size = 64) streams via send_stream_vectored with partial write recovery.
    sdrv.send_response(&mut vm, 8, resp_hdrs, None, false).unwrap();
    vm.vectored_calls = 0;
    vm.max_chunk = Some(19);
    let big_body = vec![0x5Au8; 160]; // 3 DATA frames: 64 + 64 + 32
    sdrv.send_data(&mut vm, 8, &big_body, true).unwrap();
    assert!(vm.vectored_calls >= 1);
    vm.max_chunk = None;
    flush_all(&mut sdrv, &mut vm.inner);
    let (wire8, fin8) = bidi_stream(&vm.inner.bidi, 8);
    assert!(fin8);
    let (hdr0, hlen0) = H3FrameHeader::decode(&wire8).unwrap();
    assert_eq!(hdr0.frame_type, H3FrameType::Headers);
    let mut decoded_body = Vec::new();
    let mut pos = hlen0 + hdr0.length as usize;
    while pos < wire8.len() {
        let (hdr, hlen) = H3FrameHeader::decode(&wire8[pos..]).unwrap();
        assert_eq!(hdr.frame_type, H3FrameType::Data);
        pos += hlen;
        let end = pos + hdr.length as usize;
        decoded_body.extend_from_slice(&wire8[pos..end]);
        pos = end;
    }
    assert_eq!(decoded_body, big_body);

    // 3. Large datagram (> 512 bytes) reuses scratch buffer and round-trips cleanly; RFC 9297 §2.1 unknown stream datagram silently drops.
    let dg_cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true);
    let mut p = DriverPair::new(dg_cfg);
    let mut unknown_dg = Vec::new();
    encode_h3_datagram(80, b"unknown-stream-dgram", &mut unknown_dg).unwrap();
    let mut saw_dropped = false;
    p.s.process_event(&mut p.st, TransportEvent::Datagram { data: &unknown_dg }, |ev, _| {
        saw_dropped |= matches!(ev, H3Event::DatagramDropped { stream_id: 80 });
    })
    .unwrap();
    assert!(saw_dropped, "RFC 9297 §2.1 datagram for unknown stream must emit DatagramDropped and not error");

    // 4. MASQUE connect-udp & connect-ip helpers on H3TransportDriver.
    p.c.open_connect_udp(&mut p.ct, 0, b"proxy.example", b"/.well-known/masque/udp/192.0.2.1/443/").unwrap();
    let (udp_wire, _) = bidi_stream(&p.ct.bidi, 0);
    let mut saw_udp = false;
    p.s.process_event(&mut p.st, TransportEvent::BidiStreamData { stream_id: 0, data: &udp_wire, fin: false }, |ev, conn| {
        if let H3Event::RequestHeaders { head, .. } = ev {
            saw_udp = head.protocol(conn.header_scratch()) == Some(b"connect-udp".as_slice());
        }
    })
    .unwrap();
    assert!(saw_udp);
    p.s.accept_masque_stream(&mut p.st, 0).unwrap();

    // Large MASQUE datagram (> 512 bytes) exercises tx_dgram_buf scratch reuse.
    let large_udp = vec![0x77u8; 700];
    p.ct.max_dgram = Some(1200);
    assert!(p.c.max_masque_datagram_payload_size(&p.ct, 0, 0).unwrap() >= 700);
    p.c.send_masque_datagram(&mut p.ct, 0, 0, &large_udp).unwrap();
    let sent_dg = p.ct.datagrams.pop().unwrap();
    let mut got_masque = Vec::new();
    p.s.process_event(&mut p.st, TransportEvent::Datagram { data: &sent_dg }, |ev, _| {
        if let H3Event::Datagram { stream_id: 0, payload } = ev {
            let (ctx, body) = marbhttp_h3::masque::decode_masque_datagram(payload).unwrap();
            assert_eq!(ctx, 0);
            got_masque.extend_from_slice(body);
        }
    })
    .unwrap();
    assert_eq!(got_masque, large_udp);

    // MASQUE connect-ip capsules.
    p.c.open_connect_ip(&mut p.ct, 4, b"proxy.example", b"/.well-known/masque/ip/*/*/").unwrap();
    let (ip_wire, _) = bidi_stream(&p.ct.bidi, 4);
    p.s.process_event(&mut p.st, TransportEvent::BidiStreamData { stream_id: 4, data: &ip_wire, fin: false }, |_, _| {}).unwrap();
    p.s.accept_masque_stream(&mut p.st, 4).unwrap();
    let (resp4_wire, _) = bidi_stream(&p.st.bidi, 4);
    p.st.bidi.clear();
    p.c.process_event(&mut p.ct, TransportEvent::BidiStreamData { stream_id: 4, data: &resp4_wire, fin: false }, |_, _| {}).unwrap();
    p.c.send_masque_address_request(&mut p.ct, 4, &[RequestedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED), prefix_len: 0 }], false).unwrap();
    p.s.send_masque_address_assign(&mut p.st, 4, &[AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), prefix_len: 32 }], false).unwrap();
    p.s.send_masque_route_advertisement(&mut p.st, 4, &[IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), end: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 255)), ip_protocol: 0 }], true).unwrap();

    let (srv_ip_wire, srv_fin) = bidi_stream(&p.st.bidi, 4);
    assert!(srv_fin);
    let mut cap_reader = CapsuleReader::new(4096);
    let (mut got_assign, mut got_route) = (false, false);
    p.c.process_event(&mut p.ct, TransportEvent::BidiStreamData { stream_id: 4, data: &srv_ip_wire, fin: true }, |ev, _| {
        if let H3Event::Data { data, .. } = ev {
            cap_reader
                .feed(data, |cap| match marbhttp_h3::masque::decode_ip_capsule(cap).unwrap() {
                    IpCapsule::AddressAssign(_) => got_assign = true,
                    IpCapsule::RouteAdvertisement(_) => got_route = true,
                    _ => {}
                })
                .unwrap();
        }
    })
    .unwrap();
    assert!(got_assign && got_route);
}
