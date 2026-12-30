//! Integration tests for custom extension unidirectional streams, connection stats snapshots,
//! and opt-in IETF `http3-16` qlog observer hooks on `H3Connection` and `H3TransportDriver`.

#[path = "common/core.rs"]
mod common;

use common::{bidi_stream, cli, cli_cfg, drv_tr, feed_bidi_ok, feed_uni, feed_uni_ok, mk_req, req4, srv, srv_cfg};
use marbhttp_h3::{
    encode_h3_frame, encode_varint_vec, H3Config, H3Error, H3ErrorCode, H3Event, H3Frame, H3FrameHeader, H3QlogEvent, H3QlogObserver, H3QlogOwner, HeaderMap, QuicTransport, SliceSink, UniStreamType, MAX_VARINT,
};
use std::sync::{Arc, Mutex};

fn uni_fin_bytes(uni_fin: &[(u64, Vec<u8>, bool)], id: u64) -> (Vec<u8>, bool) {
    bidi_stream(uni_fin, id)
}

#[derive(Default)]
struct RecordingQlog {
    events: Mutex<Vec<H3QlogEvent>>,
}

impl RecordingQlog {
    fn snapshot(&self) -> Vec<H3QlogEvent> {
        self.events.lock().unwrap().clone()
    }
    fn clear(&self) {
        self.events.lock().unwrap().clear();
    }
}

impl H3QlogObserver for RecordingQlog {
    fn on_event(&self, event: H3QlogEvent) {
        self.events.lock().unwrap().push(event);
    }
}

#[test]
fn extension_uni_stream_registration_validation_and_conn_delivery() {
    let mut conn = srv();

    // Standard HTTP/3 uni types, WebTransport (0x54), GREASE (0x1f * N + 0x21), and > MAX_VARINT must be rejected.
    for reserved in [0x00, 0x01, 0x02, 0x03, 0x54, 0x21, 0x40, 0x5f, 0x1f * 100 + 0x21] {
        assert_eq!(conn.register_extension_uni_stream_type(reserved), Err(H3Error::StreamCreationError));
        assert!(!conn.is_extension_uni_stream_type_registered(reserved));
    }
    assert_eq!(conn.register_extension_uni_stream_type(MAX_VARINT + 1), Err(H3Error::VarIntOverflow));
    assert!(UniStreamType::is_grease(0x21) && UniStreamType::is_grease(0x1f * 42 + 0x21));
    assert!(!UniStreamType::is_grease(0x20) && !UniStreamType::is_grease(0x42));

    // Register a custom stream type (0x42), verify idempotency and unregister.
    const CUSTOM_TYPE: u64 = 0x42;
    conn.register_extension_uni_stream_type(CUSTOM_TYPE).unwrap();
    conn.register_extension_uni_stream_type(CUSTOM_TYPE).unwrap();
    assert!(conn.is_extension_uni_stream_type_registered(CUSTOM_TYPE));

    let mut hdr = Vec::new();
    assert_eq!(conn.encode_extension_uni_stream_header(CUSTOM_TYPE, &mut hdr).unwrap(), hdr.len());
    assert_eq!(conn.open_uni_stream(6, &hdr).unwrap(), (UniStreamType::Unknown(CUSTOM_TYPE), hdr.len()));
    assert_eq!(conn.extension_uni_stream_type(6), Some(CUSTOM_TYPE));
    conn.encode_goaway(0, &mut Vec::new()).unwrap();
    assert!(!conn.is_drained());

    let ev1 = conn.feed_extension_uni_stream(6, b"chunk-1", false).unwrap();
    assert_eq!(ev1, H3Event::ExtensionUniStreamData { stream_id: 6, stream_type: CUSTOM_TYPE, data: b"chunk-1", fin: false });
    assert_eq!((ev1.stream_id(), ev1.is_fin()), (Some(6), false));

    let ev2 = conn.feed_extension_uni_stream(6, b"chunk-2", true).unwrap();
    assert_eq!(ev2, H3Event::ExtensionUniStreamData { stream_id: 6, stream_type: CUSTOM_TYPE, data: b"chunk-2", fin: true });
    assert!(ev2.is_fin());
    assert_eq!(conn.extension_uni_stream_type(6), None);
    assert!(conn.is_drained());

    assert!(conn.unregister_extension_uni_stream_type(CUSTOM_TYPE));
    assert!(!conn.unregister_extension_uni_stream_type(CUSTOM_TYPE));
    assert!(!conn.is_extension_uni_stream_type_registered(CUSTOM_TYPE));
}

#[test]
fn driver_extension_uni_streams_inbound_outbound_grease_and_unknown_stop_sending() {
    const CUSTOM_TYPE: u64 = 0x1234;
    let ((mut srv_d, mut srv_tr), (mut cli_d, mut cli_tr)) = (drv_tr(srv()), drv_tr(cli()));

    srv_d.register_extension_uni_stream_type(CUSTOM_TYPE).unwrap();
    assert!(srv_d.is_extension_uni_stream_type_registered(CUSTOM_TYPE));

    // Reject wrong direction bit (server uni ID 3) and reserved/GREASE types on outbound open.
    assert_eq!(cli_d.open_extension_uni_stream(&mut cli_tr, 3, CUSTOM_TYPE), Err(H3Error::IdError));
    assert_eq!(cli_d.open_extension_uni_stream(&mut cli_tr, 6, 0x00), Err(H3Error::StreamCreationError));
    assert_eq!(cli_d.open_extension_uni_stream(&mut cli_tr, 6, 0x21), Err(H3Error::StreamCreationError));

    // Test backpressure on outbound custom uni stream.
    cli_tr.budget = Some(1);
    assert_eq!(cli_d.open_extension_uni_stream(&mut cli_tr, 6, CUSTOM_TYPE).unwrap(), 1);
    assert_eq!(cli_d.open_extension_uni_stream(&mut cli_tr, 6, CUSTOM_TYPE), Err(H3Error::IdError));
    assert_eq!(cli_d.send_extension_uni_data(&mut cli_tr, 6, b"hello-ext", false).unwrap(), 0);
    assert_eq!(cli_d.finish_extension_uni_stream(&mut cli_tr, 6).unwrap(), 0);
    assert!(cli_d.has_pending_writes());

    cli_tr.budget = None;
    assert!(cli_d.flush_pending(&mut cli_tr).unwrap() > 0);
    assert!(!cli_d.has_pending_writes());

    // Reassemble client wire bytes for stream 6 and deliver them 1 byte at a time to server.
    let (wire, saw_fin) = uni_fin_bytes(&cli_tr.uni_fin, 6);
    assert!(saw_fin && wire.len() > 2);

    let (mut opened, mut received, mut got_fin) = (Vec::new(), Vec::new(), false);
    for (idx, chunk) in wire.chunks(1).enumerate() {
        feed_uni(&mut srv_d, &mut srv_tr, 6, chunk, idx + 1 == wire.len(), |ev, _| match ev {
            H3Event::ExtensionUniStreamOpen { stream_id, stream_type } => opened.push((stream_id, stream_type)),
            H3Event::ExtensionUniStreamData { stream_id, stream_type, data, fin } => {
                assert_eq!((stream_id, stream_type), (6, CUSTOM_TYPE));
                received.extend_from_slice(data);
                got_fin |= fin;
            }
            other => panic!("unexpected event: {other:?}"),
        })
        .unwrap();
    }
    assert_eq!((opened, received.as_slice(), got_fin, srv_tr.stopped.is_empty(), srv_tr.closed.is_empty()), (vec![(6, CUSTOM_TYPE)], b"hello-ext".as_slice(), true, true, true));

    // GREASE unidirectional stream type (0x1f * 7 + 0x21 = 0xf8): silently ignored, NO STOP_SENDING.
    let mut grease_wire = Vec::new();
    encode_varint_vec(0x1f * 7 + 0x21, &mut grease_wire).unwrap();
    grease_wire.extend_from_slice(b"grease-payload");
    feed_uni(&mut srv_d, &mut srv_tr, 10, &grease_wire, true, |ev, _| panic!("GREASE stream must not emit event: {ev:?}")).unwrap();
    assert!(srv_tr.stopped.is_empty() && srv_tr.closed.is_empty());

    // Unrecognized non-GREASE unidirectional stream type (0x9999): STOP_SENDING(StreamCreationError), no close.
    let mut unknown_wire = Vec::new();
    encode_varint_vec(0x9999, &mut unknown_wire).unwrap();
    unknown_wire.extend_from_slice(b"unknown-payload");
    feed_uni(&mut srv_d, &mut srv_tr, 14, &unknown_wire, false, |ev, _| panic!("unrecognized uni stream must not emit event: {ev:?}")).unwrap();
    assert_eq!(srv_tr.stopped, vec![(14, H3ErrorCode::StreamCreationError)]);
    assert!(srv_tr.closed.is_empty() && !srv_d.connection().is_closed());

    // Subsequent chunks on already-stopped unknown stream 14 are silently discarded.
    feed_uni(&mut srv_d, &mut srv_tr, 14, b"trailing", true, |ev, _| panic!("trailing bytes must be ignored: {ev:?}")).unwrap();
    assert_eq!(srv_tr.stopped.len(), 1);
    assert!(srv_tr.closed.is_empty());
}

#[test]
fn connection_stats_and_qlog_observer_end_to_end() {
    let (cli_qlog, srv_qlog) = (Arc::new(RecordingQlog::default()), Arc::new(RecordingQlog::default()));
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096);
    let ((mut cli_d, mut cli_tr), (mut srv_d, mut srv_tr)) = (drv_tr(cli_cfg(cfg)), drv_tr(srv_cfg(cfg)));
    cli_d.set_qlog_observer(Some(cli_qlog.clone()));
    srv_d.set_qlog_observer(Some(srv_qlog.clone()));
    assert!(cli_d.has_qlog_observer() && srv_d.has_qlog_observer());

    // Open local Control streams on both sides and exchange SETTINGS.
    cli_d.open_local_control_stream(&mut cli_tr, 2).unwrap();
    srv_d.open_local_control_stream(&mut srv_tr, 3).unwrap();
    cli_d.set_local_qpack_encoder_stream(6);
    cli_d.set_local_qpack_decoder_stream(10);
    srv_d.set_local_qpack_encoder_stream(7);
    srv_d.set_local_qpack_decoder_stream(11);

    let (cli_ctrl, _) = uni_fin_bytes(&cli_tr.uni_fin, 2);
    let (srv_ctrl, _) = uni_fin_bytes(&srv_tr.uni_fin, 3);
    let (cli_settings_hdr, _) = H3FrameHeader::decode(&cli_ctrl[1..]).unwrap();
    let (srv_settings_hdr, _) = H3FrameHeader::decode(&srv_ctrl[1..]).unwrap();
    assert!(cli_settings_hdr.length > 0 && srv_settings_hdr.length > 0);
    feed_uni_ok(&mut srv_d, &mut srv_tr, 2, &cli_ctrl, false).unwrap();
    feed_uni_ok(&mut cli_d, &mut cli_tr, 3, &srv_ctrl, false).unwrap();

    // Register & open a custom extension uni stream + send an extension frame on control stream.
    const EXT_UNI: u64 = 0x55;
    const EXT_FRAME: u64 = 0x2f00;
    srv_d.register_extension_uni_stream_type(EXT_UNI).unwrap();
    srv_d.connection_mut().register_extension_frame_type(EXT_FRAME).unwrap();

    cli_tr.uni_fin.clear();
    cli_d.open_extension_uni_stream(&mut cli_tr, 14, EXT_UNI).unwrap();
    cli_d.send_extension_uni_data(&mut cli_tr, 14, b"ext", true).unwrap();
    feed_uni_ok(&mut srv_d, &mut srv_tr, 14, &uni_fin_bytes(&cli_tr.uni_fin, 14).0, true).unwrap();

    cli_tr.uni_fin.clear();
    cli_d.send_control_extension_frame(&mut cli_tr, EXT_FRAME, b"ext-payload").unwrap();
    feed_uni_ok(&mut srv_d, &mut srv_tr, 2, &uni_fin_bytes(&cli_tr.uni_fin, 2).0, false).unwrap();

    // Send a request with dynamic QPACK header + body from client to server, and response back.
    cli_tr.uni_fin.clear();
    cli_tr.bidi.clear();
    let req_hdrs = [(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/telemetry"), (b"x-custom-trace", b"qlog-dynamic-entry")];
    cli_d.send_request(&mut cli_tr, 0, &req_hdrs, Some(b"request-body"), true).unwrap();

    let (enc_wire, _) = uni_fin_bytes(&cli_tr.uni_fin, 6);
    if !enc_wire.is_empty() {
        feed_uni_ok(&mut srv_d, &mut srv_tr, 6, &enc_wire, false).unwrap();
    }
    feed_bidi_ok(&mut srv_d, &mut srv_tr, 0, &bidi_stream(&cli_tr.bidi, 0).0, true).unwrap();

    let (dec_wire, _) = uni_fin_bytes(&srv_tr.uni_fin, 11);
    if !dec_wire.is_empty() {
        feed_uni_ok(&mut cli_d, &mut cli_tr, 11, &dec_wire, false).unwrap();
    }

    // Server sends 200 OK + response body.
    srv_tr.bidi.clear();
    srv_d.send_response(&mut srv_tr, 0, &[(b":status", b"200"), (b"content-type", b"text/plain")], Some(b"ok-resp"), true).unwrap();
    feed_bidi_ok(&mut cli_d, &mut cli_tr, 0, &bidi_stream(&srv_tr.bidi, 0).0, true).unwrap();

    // Trigger a protocol error on server (duplicate SETTINGS on control stream).
    assert_eq!(feed_uni_ok(&mut srv_d, &mut srv_tr, 2, &[0x04u8, 0x00], false), Err(H3Error::FrameUnexpected));

    // Verify stats snapshots on both client and server.
    let (cs, ss) = (cli_d.stats(), srv_d.stats());
    assert!(cs.frames_sent >= 4 && cs.frames_recv >= 3 && cs.headers_bytes_sent > 0 && cs.headers_bytes_recv > 0);
    assert_eq!((cs.data_bytes_sent, cs.data_bytes_recv, cs.extension_frames_sent, cs.extension_uni_streams_opened), (b"request-body".len() as u64, b"ok-resp".len() as u64, 1, 1));
    assert!(ss.frames_sent >= 3 && ss.frames_recv >= 4 && ss.headers_bytes_sent > 0 && ss.headers_bytes_recv > 0 && ss.errors >= 1);
    assert_eq!(
        (ss.data_bytes_recv, ss.data_bytes_sent, ss.active_streams, ss.streams_opened, ss.streams_closed, ss.extension_frames_recv, ss.extension_uni_streams_opened),
        (b"request-body".len() as u64, b"ok-resp".len() as u64, 0, 1, 1, 1, 1)
    );
    assert!(!enc_wire.is_empty() && cs.qpack_encoder_bytes_sent > 0 && ss.qpack_encoder_bytes_recv > 0);
    assert!(!dec_wire.is_empty() && ss.qpack_decoder_bytes_sent > 0 && cs.qpack_decoder_bytes_recv > 0);

    // Verify qlog events on server and client cover all expected IETF http3-16 categories.
    let (sev, cev) = (srv_qlog.snapshot(), cli_qlog.snapshot());
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::ParametersSet { owner: H3QlogOwner::Local, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::ParametersSet { owner: H3QlogOwner::Remote, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::StreamTypeSet { owner: H3QlogOwner::Local, stream_type: 0x00, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::StreamTypeSet { owner: H3QlogOwner::Remote, stream_type: EXT_UNI, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::FrameCreated { stream_id: 3, frame_type: 0x04, length } if *length == srv_settings_hdr.length)));
    assert!(cev.iter().any(|e| matches!(e, H3QlogEvent::FrameCreated { stream_id: 2, frame_type: 0x04, length } if *length == cli_settings_hdr.length)));
    for ft in [0x01, 0x00, EXT_FRAME] {
        assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::FrameParsed { frame_type, .. } if *frame_type == ft)));
    }
    for ft in [0x01, 0x00] {
        assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::FrameCreated { frame_type, .. } if *frame_type == ft)));
    }
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::Error { code: H3ErrorCode::FrameUnexpected, .. })));
    assert!(cev.iter().any(|e| matches!(e, H3QlogEvent::QpackStreamStateUpdated { owner: H3QlogOwner::Local, is_encoder: true, bytes, insert_count, .. } if *bytes > 0 && *insert_count > 0)));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::QpackStreamStateUpdated { owner: H3QlogOwner::Remote, is_encoder: true, bytes, insert_count, .. } if *bytes > 0 && *insert_count > 0)));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::QpackStreamStateUpdated { owner: H3QlogOwner::Local, is_encoder: false, bytes, .. } if *bytes > 0)));
    assert!(cev.iter().any(|e| matches!(e, H3QlogEvent::QpackStreamStateUpdated { owner: H3QlogOwner::Remote, is_encoder: false, bytes, .. } if *bytes > 0)));
    assert!(cev.iter().any(|e| matches!(e, H3QlogEvent::StreamTypeSet { owner: H3QlogOwner::Local, stream_type: EXT_UNI, .. })));
    assert!(cev.iter().any(|e| matches!(e, H3QlogEvent::FrameCreated { frame_type: EXT_FRAME, .. })));

    // Detaching qlog observer must stop all further event emission.
    cli_d.set_qlog_observer(None);
    assert!(!cli_d.has_qlog_observer());
    cli_qlog.clear();
    cli_d.send_goaway(&mut cli_tr, 0).unwrap();
    assert!(cli_qlog.snapshot().is_empty());
}

#[test]
fn extension_uni_stream_max_uni_streams_no_leak_no_bypass_and_zero_limit() {
    const EXT_TYPE: u64 = 0x42;
    let qlog = Arc::new(RecordingQlog::default());
    let mut cfg = H3Config::new();
    cfg.max_uni_streams = 2;
    let (mut drv, mut tr) = drv_tr(srv_cfg(cfg));
    drv.set_qlog_observer(Some(qlog.clone()));
    drv.register_extension_uni_stream_type(EXT_TYPE).unwrap();

    let (mut ext_hdr, mut unk_hdr) = (Vec::new(), Vec::new());
    encode_varint_vec(EXT_TYPE, &mut ext_hdr).unwrap();
    encode_varint_vec(0x9999, &mut unk_hdr).unwrap();

    // Open 1 unknown uni stream (sid=2) + 1 extension uni stream (sid=6): fills max_uni_streams=2.
    feed_uni_ok(&mut drv, &mut tr, 2, &unk_hdr, false).unwrap();
    feed_uni_ok(&mut drv, &mut tr, 6, &ext_hdr, false).unwrap();
    assert_eq!((drv.tracked_uni_stream_count(), drv.stats().extension_uni_streams_opened), (2, 1));

    // A 3rd stream (extension sid=10) must be rejected BEFORE mutating H3Connection state (no 2x bypass, no leak).
    qlog.clear();
    assert_eq!(feed_uni(&mut drv, &mut tr, 10, &ext_hdr, false, |ev, _| panic!("rejected stream must not emit event: {ev:?}")), Err(H3Error::MaxConcurrentStreamsExceeded));
    assert_eq!((drv.connection().extension_uni_stream_type(10), drv.stats().extension_uni_streams_opened, drv.tracked_uni_stream_count()), (None, 1, 2));
    assert!(!qlog.snapshot().iter().any(|e| matches!(e, H3QlogEvent::StreamTypeSet { stream_id: 10, .. })));

    // Subsequent payload on rejected stream 10 must NOT be delivered as ExtensionUniStreamData.
    assert_eq!(feed_uni(&mut drv, &mut tr, 10, b"leaked", false, |ev, _| panic!("leaked stream data delivered: {ev:?}")), Err(H3Error::MaxConcurrentStreamsExceeded));

    // max_uni_streams == 0 must reject even the very first inbound/outbound extension/push uni stream.
    let mut cfg0 = H3Config::new();
    cfg0.max_uni_streams = 0;
    let (mut drv0, mut tr0) = drv_tr(srv_cfg(cfg0));
    drv0.register_extension_uni_stream_type(EXT_TYPE).unwrap();
    assert_eq!(feed_uni_ok(&mut drv0, &mut tr0, 2, &ext_hdr, true), Err(H3Error::MaxConcurrentStreamsExceeded));
    assert_eq!((drv0.connection().extension_uni_stream_type(2), drv0.stats().extension_uni_streams_opened), (None, 0));
    assert_eq!(drv0.open_extension_uni_stream(&mut tr0, 3, EXT_TYPE), Err(H3Error::MaxConcurrentStreamsExceeded));
    assert_eq!(drv0.open_push_stream(&mut tr0, 7, 0), Err(H3Error::MaxConcurrentStreamsExceeded));
}

#[test]
fn outbound_uni_stream_rejects_local_critical_stream_overwrite() {
    let (mut drv, mut tr) = drv_tr(srv_cfg(H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(true)));
    drv.open_local_control_stream(&mut tr, 3).unwrap();
    drv.set_local_qpack_encoder_stream(7);
    drv.set_local_qpack_decoder_stream(11);

    for crit_sid in [3u64, 7, 11] {
        assert_eq!(drv.open_extension_uni_stream(&mut tr, crit_sid, 0x42), Err(H3Error::IdError));
        assert_eq!(drv.open_push_stream(&mut tr, crit_sid, 0), Err(H3Error::IdError));
        assert_eq!(drv.open_webtransport_uni_stream(&mut tr, crit_sid, 0), Err(H3Error::IdError));
    }
}

#[test]
fn stats_64bit_counters_accumulate_past_4gib_without_wraparound() {
    struct NoopTransport;
    impl QuicTransport for NoopTransport {
        type Error = ();
        fn send_uni_stream(&mut self, _: u64, data: &[u8]) -> Result<usize, ()> {
            Ok(data.len())
        }
        fn send_bidi_stream(&mut self, _: u64, data: &[u8], _: bool) -> Result<usize, ()> {
            Ok(data.len())
        }
        fn close_connection(&mut self, _: H3ErrorCode, _: &[u8]) -> Result<(), ()> {
            Ok(())
        }
    }

    const CHUNK_LEN: usize = 16 * 1024 * 1024; // 16 MiB
    const ITERS: u64 = 260; // 260 * 16 MiB = 4,362,076,160 > u32::MAX (4,294,967,295)
    let expected_bytes = (CHUNK_LEN as u64) * ITERS;
    assert!(expected_bytes > u64::from(u32::MAX));

    let mut cfg = H3Config::new();
    cfg.max_frame_payload_size = CHUNK_LEN;
    cfg.max_total_buffered_bytes = CHUNK_LEN + 64;
    cfg.max_body = u64::MAX;

    // 1. Inbound data_bytes_recv > 4 GiB via zero-copy DATA frame parsing.
    let mut srv_c = srv_cfg(cfg);
    srv_c.feed_request_frame(0, &mk_req(b"POST", b"big.example", b"/upload"), false).unwrap();

    let mut data_frame = Vec::with_capacity(5 + CHUNK_LEN);
    data_frame.push(0x00);
    encode_varint_vec(CHUNK_LEN as u64, &mut data_frame).unwrap();
    data_frame.resize(data_frame.len() + CHUNK_LEN, 0xab);

    for i in 0..ITERS {
        let is_fin = i + 1 == ITERS;
        let (ev, consumed) = srv_c.feed_request_frame(0, &data_frame, is_fin).unwrap();
        assert_eq!(consumed, data_frame.len());
        assert!(matches!(ev, H3Event::Data { data, fin, .. } if data.len() == CHUNK_LEN && fin == is_fin));
    }
    let ss = srv_c.stats();
    assert_eq!((ss.data_bytes_recv, ss.frames_recv), (expected_bytes, 1 + ITERS));

    // 2. Outbound data_bytes_sent > 4 GiB via H3TransportDriver::send_data.
    let (mut cli_d, mut tr) = (marbhttp_h3::H3TransportDriver::new(cli_cfg(cfg)), NoopTransport);
    cli_d.send_request(&mut tr, 0, &req4(b"POST", b"big.example", b"/upload"), None, false).unwrap();
    let payload = &data_frame[data_frame.len() - CHUNK_LEN..];
    for i in 0..ITERS {
        cli_d.send_data(&mut tr, 0, payload, i + 1 == ITERS).unwrap();
    }
    let cs = cli_d.stats();
    assert_eq!((cs.data_bytes_sent, cs.frames_sent), (expected_bytes, 1 + ITERS));
}

#[test]
fn send_trailers_map_normalizes_preserves_sensitive_and_rejects_forbidden() {
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096);
    let (mut cli_c, mut srv_c) = (cli_cfg(cfg), srv_cfg(cfg));

    // Send initial POST request on stream 0.
    let mut req_wire = Vec::new();
    cli_c.send_headers(0, &req4(b"POST", b"api.example", b"/trailers"), &mut req_wire, None).unwrap();
    srv_c.feed_request_frame(0, &req_wire, false).unwrap();

    // Forbidden trailer names in HeaderMap must be rejected.
    let mut bad = HeaderMap::new();
    bad.insert(b"Content-Length", b"10").unwrap();
    assert_eq!(cli_c.send_trailers_map(0, &bad, &mut Vec::new(), None), Err(H3Error::ForbiddenHeader));

    // Valid mixed-case + sensitive trailer HeaderMap must normalize names and preserve sensitive (never-indexed).
    let mut trailers = HeaderMap::new();
    trailers.insert(b"X-Checksum", b"sha256=deadbeef").unwrap();
    trailers.insert_sensitive(b"X-Trailer-Secret", b"top-secret-token").unwrap();

    // Transactional rollback on too-small SliceSink.
    let mut tiny = [0u8; 4];
    let mut sink = SliceSink::new(&mut tiny);
    assert_eq!(cli_c.send_trailers_map_into_sinks::<_, Vec<u8>>(0, &trailers, &mut sink, None), Err(H3Error::BufferTooSmall));
    assert!(sink.as_slice().is_empty());

    let (mut trailer_wire, mut enc_stream) = (Vec::new(), Vec::new());
    assert_eq!(cli_c.send_trailers_map(0, &trailers, &mut trailer_wire, Some(&mut enc_stream)).unwrap(), trailer_wire.len());
    if !enc_stream.is_empty() {
        srv_c.feed_qpack_encoder_stream(&enc_stream).unwrap();
    }

    let (ev, consumed) = srv_c.feed_request_frame(0, &trailer_wire, true).unwrap();
    assert_eq!(consumed, trailer_wire.len());
    assert!(matches!(ev, H3Event::Trailers { stream_id: 0, .. }));
    let decoded_map = srv_c.header_scratch().to_header_map().unwrap();
    assert_eq!((decoded_map.len(), decoded_map.get(b"x-checksum"), decoded_map.get(b"x-trailer-secret")), (2, Some(b"sha256=deadbeef".as_slice()), Some(b"top-secret-token".as_slice())));
    assert!(decoded_map.is_sensitive(b"x-trailer-secret") && !decoded_map.is_sensitive(b"x-checksum"));
    assert!(!enc_stream.windows(b"top-secret-token".len()).any(|w| w == b"top-secret-token"));
    let _ = encode_h3_frame(&H3Frame::Data { payload: b"" }, &mut Vec::new()).unwrap();
}

#[test]
fn p2_b8cc8c86_qlog_json_seq_header_events_escaping_and_collector() {
    use marbhttp_h3::{qlog_json_seq_header, write_qlog_json_seq_header};

    // 1. Header record with RFC 8259 JSON escaping (quotes, backslashes, newline, control char).
    let hdr = qlog_json_seq_header("h3 \"trace\" \\ line1\n\x01", "server");
    assert!(hdr.starts_with('\x1e') && hdr.ends_with('\n'));
    assert!(hdr.contains("\"qlog_format\":\"JSON-SEQ\""));
    assert!(hdr.contains("\"qlog_version\":\"0.4\""));
    assert!(hdr.contains("\"title\":\"h3 \\\"trace\\\" \\\\ line1\\n\\u0001\""));
    assert!(hdr.contains("\"type\":\"server\""));
    assert!(hdr.contains("urn:ietf:params:qlog:events:http3-16"));
    let mut hdr2 = String::new();
    write_qlog_json_seq_header("h3 \"trace\" \\ line1\n\x01", "server", &mut hdr2).unwrap();
    assert_eq!(hdr, hdr2);

    // 2. All 6 H3QlogEvent variants serialize to valid JSON-SEQ records.
    let events = [
        H3QlogEvent::ParametersSet { owner: H3QlogOwner::Local, max_field_section_size: Some(16_384), qpack_max_table_capacity: 4096, qpack_blocked_streams: 16, enable_connect_protocol: true, h3_datagram: false },
        H3QlogEvent::StreamTypeSet { owner: H3QlogOwner::Remote, stream_id: 2, stream_type: 0 },
        H3QlogEvent::FrameCreated { stream_id: 0, frame_type: 1, length: 42 },
        H3QlogEvent::FrameParsed { stream_id: 0, frame_type: 0, length: 128 },
        H3QlogEvent::QpackStreamStateUpdated { owner: H3QlogOwner::Local, is_encoder: true, bytes: 19, insert_count: 3, known_received_count: 2 },
        H3QlogEvent::Error { code: H3ErrorCode::FrameUnexpected, stream_id: Some(4) },
        H3QlogEvent::Error { code: H3ErrorCode::GeneralProtocolError, stream_id: None },
    ];
    let expected_names = ["http3:parameters_set", "http3:stream_type_set", "http3:frame_created", "http3:frame_parsed", "qpack:state_updated", "http3:error", "http3:error"];
    for (idx, (ev, name)) in events.iter().zip(expected_names).enumerate() {
        assert_eq!(ev.event_name(), name);
        let rec = ev.to_json_seq(idx as u64 * 10);
        assert!(rec.starts_with('\x1e') && rec.ends_with("}}\n"), "bad JSON-SEQ framing: {rec}");
        assert!(rec.contains(&format!("\"time\":{},\"name\":\"{name}\",\"data\":{{", idx * 10)));
    }
    assert!(events[5].to_json_seq(50).contains("\"stream_id\":4"));
    assert!(!events[6].to_json_seq(60).contains("\"stream_id\""));

    // 3. H3QlogJsonSeqCollector end-to-end with H3Connection (std feature).
    #[cfg(feature = "std")]
    {
        let collector = Arc::new(marbhttp_h3::H3QlogJsonSeqCollector::new("conn-test", "server"));
        let mut conn = marbhttp_h3::H3Connection::new_established(H3Config::new());
        conn.set_qlog_observer(Some(collector.clone()));
        let _ = conn.open_uni_stream(2, &[0x00]).unwrap();
        assert!(collector.event_count() >= 1);
        let snap = collector.snapshot();
        let records: Vec<&str> = snap.split('\x1e').filter(|s| !s.is_empty()).collect();
        assert_eq!(records.len(), 1 + collector.event_count());
        assert!(records[0].contains("\"qlog_format\":\"JSON-SEQ\""));
        assert!(records[1].contains("\"name\":\"http3:stream_type_set\""));
        let drained = collector.take();
        assert_eq!(drained, snap);
        assert!(collector.snapshot().is_empty());
    }
}

#[test]
fn p1_encode_header_map_slow_records_stats_and_qlog() {
    let mut cli = cli_cfg(H3Config::new());
    #[cfg(feature = "std")]
    let collector = Arc::new(marbhttp_h3::H3QlogJsonSeqCollector::new("slow-map", "client"));
    #[cfg(feature = "std")]
    cli.set_qlog_observer(Some(collector.clone()));

    let mut head = marbhttp_header_secure::RequestHead::new(b"GET", b"/slow-stats").unwrap();
    for i in 0..36u32 {
        head.headers_mut().append(format!("X-Slow-Hdr-{i:02}").as_bytes(), format!("val-{i:02}").as_bytes()).unwrap();
    }
    let mut wire = Vec::new();
    let n = cli.encode_request_head(0, &head, b"https", Some(b"api.example.com"), &mut wire, None).unwrap();
    assert_eq!(n, wire.len());
    let st = cli.stats();
    assert_eq!(st.frames_sent, 1, "encode_header_map_slow must record frames_sent");
    #[cfg(feature = "std")]
    {
        let snap = collector.snapshot();
        assert!(snap.contains("\"name\":\"http3:frame_created\""), "encode_header_map_slow must emit QLOG FrameCreated: {snap}");
    }
}
