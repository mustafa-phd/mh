//! Integration tests for custom extension unidirectional streams, connection stats snapshots,
//! and opt-in IETF `http3-16` qlog observer hooks on `H3Connection` and `H3TransportDriver`.

#[path = "common/mock_transport.rs"]
mod mock_transport;

use marbhttp_h3::{
    encode_h3_frame, encode_varint_vec, H3Config, H3Connection, H3Error, H3ErrorCode, H3Event, H3Frame, H3FrameHeader, H3QlogEvent, H3QlogObserver, H3QlogOwner, H3TransportDriver, HeaderMap, QpackEncoder, QuicTransport,
    SliceSink, TransportEvent, UniStreamType, MAX_VARINT,
};
use mock_transport::MockTransport;
use std::sync::{Arc, Mutex};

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
    let mut conn = H3Connection::new_established(H3Config::new());

    // Standard HTTP/3 uni types, WebTransport (0x54), GREASE (0x1f * N + 0x21), and > MAX_VARINT must be rejected.
    for reserved in [0x00, 0x01, 0x02, 0x03, 0x54, 0x21, 0x40, 0x5f, 0x1f * 100 + 0x21] {
        assert_eq!(conn.register_extension_uni_stream_type(reserved), Err(H3Error::StreamCreationError));
        assert!(!conn.is_extension_uni_stream_type_registered(reserved));
    }
    assert_eq!(conn.register_extension_uni_stream_type(MAX_VARINT + 1), Err(H3Error::VarIntOverflow));
    assert!(UniStreamType::is_grease(0x21));
    assert!(UniStreamType::is_grease(0x1f * 42 + 0x21));
    assert!(!UniStreamType::is_grease(0x20));
    assert!(!UniStreamType::is_grease(0x42));

    // Register a custom stream type (0x42), verify idempotency and unregister.
    const CUSTOM_TYPE: u64 = 0x42;
    conn.register_extension_uni_stream_type(CUSTOM_TYPE).unwrap();
    conn.register_extension_uni_stream_type(CUSTOM_TYPE).unwrap();
    assert!(conn.is_extension_uni_stream_type_registered(CUSTOM_TYPE));

    let mut hdr = Vec::new();
    let hlen = conn.encode_extension_uni_stream_header(CUSTOM_TYPE, &mut hdr).unwrap();
    assert_eq!(hlen, hdr.len());

    let (ty, consumed) = conn.open_uni_stream(6, &hdr).unwrap();
    assert_eq!(ty, UniStreamType::Unknown(CUSTOM_TYPE));
    assert_eq!(consumed, hdr.len());
    assert_eq!(conn.extension_uni_stream_type(6), Some(CUSTOM_TYPE));
    conn.encode_goaway(0, &mut Vec::new()).unwrap();
    assert!(!conn.is_drained());

    let ev1 = conn.feed_extension_uni_stream(6, b"chunk-1", false).unwrap();
    assert_eq!(ev1, H3Event::ExtensionUniStreamData { stream_id: 6, stream_type: CUSTOM_TYPE, data: b"chunk-1", fin: false });
    assert_eq!(ev1.stream_id(), Some(6));
    assert!(!ev1.is_fin());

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
    let mut srv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut cli = H3TransportDriver::new(H3Connection::new_client_established(H3Config::new()));
    let mut srv_tr = MockTransport::default();
    let mut cli_tr = MockTransport::default();

    srv.register_extension_uni_stream_type(CUSTOM_TYPE).unwrap();
    assert!(srv.is_extension_uni_stream_type_registered(CUSTOM_TYPE));

    // Client opens outbound custom uni stream (client uni IDs have low bits 0b10: 2, 6, 10).
    // Reject wrong direction bit (server uni ID 3).
    assert_eq!(cli.open_extension_uni_stream(&mut cli_tr, 3, CUSTOM_TYPE), Err(H3Error::IdError));
    // Reject reserved/GREASE types on outbound open.
    assert_eq!(cli.open_extension_uni_stream(&mut cli_tr, 6, 0x00), Err(H3Error::StreamCreationError));
    assert_eq!(cli.open_extension_uni_stream(&mut cli_tr, 6, 0x21), Err(H3Error::StreamCreationError));

    // Test backpressure on outbound custom uni stream.
    cli_tr.budget = Some(1);
    let sent_hdr = cli.open_extension_uni_stream(&mut cli_tr, 6, CUSTOM_TYPE).unwrap();
    assert_eq!(sent_hdr, 1);
    // Duplicate open on same stream ID must fail.
    assert_eq!(cli.open_extension_uni_stream(&mut cli_tr, 6, CUSTOM_TYPE), Err(H3Error::IdError));
    assert_eq!(cli.send_extension_uni_data(&mut cli_tr, 6, b"hello-ext", false).unwrap(), 0);
    assert_eq!(cli.finish_extension_uni_stream(&mut cli_tr, 6).unwrap(), 0);
    assert!(cli.has_pending_writes());

    cli_tr.budget = None;
    let flushed = cli.flush_pending(&mut cli_tr).unwrap();
    assert!(flushed > 0);
    assert!(!cli.has_pending_writes());

    // Reassemble client wire bytes for stream 6 and deliver them 1 byte at a time to server
    // to exercise split varint stream-type header parsing + chunked payload + FIN.
    let mut wire = Vec::new();
    let mut saw_fin = false;
    for (sid, bytes, fin) in &cli_tr.uni_fin {
        if *sid == 6 {
            wire.extend_from_slice(bytes);
            saw_fin |= *fin;
        }
    }
    assert!(saw_fin);
    assert!(wire.len() > 2);

    let mut opened = Vec::new();
    let mut received = Vec::new();
    let mut got_fin = false;
    for (idx, chunk) in wire.chunks(1).enumerate() {
        let is_fin = idx + 1 == wire.len();
        srv.process_event(&mut srv_tr, TransportEvent::UniStreamData { stream_id: 6, data: chunk, fin: is_fin }, |ev, _| match ev {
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
    assert_eq!(opened, vec![(6, CUSTOM_TYPE)]);
    assert_eq!(received, b"hello-ext");
    assert!(got_fin);
    assert!(srv_tr.stopped.is_empty());
    assert!(srv_tr.closed.is_empty());

    // GREASE unidirectional stream type (0x1f * 7 + 0x21 = 0xf8): silently ignored, NO STOP_SENDING.
    let mut grease_wire = Vec::new();
    encode_varint_vec(0x1f * 7 + 0x21, &mut grease_wire).unwrap();
    grease_wire.extend_from_slice(b"grease-payload");
    srv.process_event(&mut srv_tr, TransportEvent::UniStreamData { stream_id: 10, data: &grease_wire, fin: true }, |ev, _| panic!("GREASE stream must not emit event: {ev:?}")).unwrap();
    assert!(srv_tr.stopped.is_empty());
    assert!(srv_tr.closed.is_empty());

    // Unrecognized non-GREASE unidirectional stream type (0x9999): emit STOP_SENDING(StreamCreationError)
    // WITHOUT closing the connection.
    let mut unknown_wire = Vec::new();
    encode_varint_vec(0x9999, &mut unknown_wire).unwrap();
    unknown_wire.extend_from_slice(b"unknown-payload");
    srv.process_event(&mut srv_tr, TransportEvent::UniStreamData { stream_id: 14, data: &unknown_wire, fin: false }, |ev, _| panic!("unrecognized uni stream must not emit event: {ev:?}")).unwrap();
    assert_eq!(srv_tr.stopped, vec![(14, H3ErrorCode::StreamCreationError)]);
    assert!(srv_tr.closed.is_empty());
    assert!(!srv.connection().is_closed());

    // Subsequent chunks on already-stopped unknown stream 14 are silently discarded.
    srv.process_event(&mut srv_tr, TransportEvent::UniStreamData { stream_id: 14, data: b"trailing", fin: true }, |ev, _| panic!("trailing bytes must be ignored: {ev:?}")).unwrap();
    assert_eq!(srv_tr.stopped.len(), 1);
    assert!(srv_tr.closed.is_empty());
}

#[test]
fn connection_stats_and_qlog_observer_end_to_end() {
    let cli_qlog = Arc::new(RecordingQlog::default());
    let srv_qlog = Arc::new(RecordingQlog::default());

    let mut cli_cfg = H3Config::new();
    cli_cfg.qpack_max_table_capacity = 4096;
    let mut srv_cfg = H3Config::new();
    srv_cfg.qpack_max_table_capacity = 4096;

    let mut cli = H3TransportDriver::new(H3Connection::new_client_established(cli_cfg));
    let mut srv = H3TransportDriver::new(H3Connection::new_established(srv_cfg));
    cli.set_qlog_observer(Some(cli_qlog.clone()));
    srv.set_qlog_observer(Some(srv_qlog.clone()));
    assert!(cli.has_qlog_observer());
    assert!(srv.has_qlog_observer());

    let mut cli_tr = MockTransport::default();
    let mut srv_tr = MockTransport::default();

    // Open local Control streams on both sides and exchange SETTINGS.
    cli.open_local_control_stream(&mut cli_tr, 2).unwrap();
    srv.open_local_control_stream(&mut srv_tr, 3).unwrap();
    cli.set_local_qpack_encoder_stream(6);
    cli.set_local_qpack_decoder_stream(10);
    srv.set_local_qpack_encoder_stream(7);
    srv.set_local_qpack_decoder_stream(11);

    let cli_ctrl = cli_tr.uni_fin.iter().find(|(id, _, _)| *id == 2).unwrap().1.clone();
    let srv_ctrl = srv_tr.uni_fin.iter().find(|(id, _, _)| *id == 3).unwrap().1.clone();
    let (cli_settings_hdr, _) = H3FrameHeader::decode(&cli_ctrl[1..]).unwrap();
    let (srv_settings_hdr, _) = H3FrameHeader::decode(&srv_ctrl[1..]).unwrap();
    assert!(cli_settings_hdr.length > 0 && srv_settings_hdr.length > 0);
    srv.process_event(&mut srv_tr, TransportEvent::UniStreamData { stream_id: 2, data: &cli_ctrl, fin: false }, |_, _| {}).unwrap();
    cli.process_event(&mut cli_tr, TransportEvent::UniStreamData { stream_id: 3, data: &srv_ctrl, fin: false }, |_, _| {}).unwrap();

    // Register & open a custom extension uni stream + send an extension frame on control stream.
    const EXT_UNI: u64 = 0x55;
    const EXT_FRAME: u64 = 0x2f00;
    srv.register_extension_uni_stream_type(EXT_UNI).unwrap();
    srv.connection_mut().register_extension_frame_type(EXT_FRAME).unwrap();

    cli_tr.uni_fin.clear();
    cli.open_extension_uni_stream(&mut cli_tr, 14, EXT_UNI).unwrap();
    cli.send_extension_uni_data(&mut cli_tr, 14, b"ext", true).unwrap();
    let ext_uni_wire: Vec<u8> = cli_tr.uni_fin.iter().filter(|(id, _, _)| *id == 14).flat_map(|(_, b, _)| b.iter().copied()).collect();
    srv.process_event(&mut srv_tr, TransportEvent::UniStreamData { stream_id: 14, data: &ext_uni_wire, fin: true }, |_, _| {}).unwrap();

    cli_tr.uni_fin.clear();
    cli.send_control_extension_frame(&mut cli_tr, EXT_FRAME, b"ext-payload").unwrap();
    let ext_frame_wire: Vec<u8> = cli_tr.uni_fin.iter().filter(|(id, _, _)| *id == 2).flat_map(|(_, b, _)| b.iter().copied()).collect();
    srv.process_event(&mut srv_tr, TransportEvent::UniStreamData { stream_id: 2, data: &ext_frame_wire, fin: false }, |_, _| {}).unwrap();

    // Send a request with dynamic QPACK header + body from client to server, and response back.
    cli_tr.uni_fin.clear();
    cli_tr.bidi.clear();
    let req_hdrs = [(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/telemetry"), (b"x-custom-trace", b"qlog-dynamic-entry")];
    cli.send_request(&mut cli_tr, 0, &req_hdrs, Some(b"request-body"), true).unwrap();

    // Deliver QPACK encoder stream bytes (if any) then request stream 0 to server.
    let enc_wire: Vec<u8> = cli_tr.uni_fin.iter().filter(|(id, _, _)| *id == 6).flat_map(|(_, b, _)| b.iter().copied()).collect();
    if !enc_wire.is_empty() {
        srv.process_event(&mut srv_tr, TransportEvent::UniStreamData { stream_id: 6, data: &enc_wire, fin: false }, |_, _| {}).unwrap();
    }
    let req_wire: Vec<u8> = cli_tr.bidi.iter().filter(|(id, _, _)| *id == 0).flat_map(|(_, b, _)| b.iter().copied()).collect();
    srv.process_event(&mut srv_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req_wire, fin: true }, |_, _| {}).unwrap();

    // Deliver QPACK decoder stream acks (if any) from server back to client.
    let dec_wire: Vec<u8> = srv_tr.uni_fin.iter().filter(|(id, _, _)| *id == 11).flat_map(|(_, b, _)| b.iter().copied()).collect();
    if !dec_wire.is_empty() {
        cli.process_event(&mut cli_tr, TransportEvent::UniStreamData { stream_id: 11, data: &dec_wire, fin: false }, |_, _| {}).unwrap();
    }

    // Server sends 200 OK + response body.
    srv_tr.bidi.clear();
    let resp_hdrs = [(b":status".as_slice(), b"200".as_slice()), (b"content-type", b"text/plain")];
    srv.send_response(&mut srv_tr, 0, &resp_hdrs, Some(b"ok-resp"), true).unwrap();
    let resp_wire: Vec<u8> = srv_tr.bidi.iter().filter(|(id, _, _)| *id == 0).flat_map(|(_, b, _)| b.iter().copied()).collect();
    cli.process_event(&mut cli_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &resp_wire, fin: true }, |_, _| {}).unwrap();

    // Trigger a protocol error on server (duplicate SETTINGS on control stream) to verify Error counter + qlog Error event.
    let dup_settings = [0x04u8, 0x00];
    let err = srv.process_event(&mut srv_tr, TransportEvent::UniStreamData { stream_id: 2, data: &dup_settings, fin: false }, |_, _| {});
    assert_eq!(err, Err(H3Error::FrameUnexpected));

    // Verify stats snapshots on both client and server.
    let cs = cli.stats();
    let ss = srv.stats();
    assert!(cs.frames_sent >= 4, "client frames_sent={}", cs.frames_sent);
    assert!(cs.frames_recv >= 3, "client frames_recv={}", cs.frames_recv);
    assert!(cs.headers_bytes_sent > 0);
    assert!(cs.headers_bytes_recv > 0);
    assert_eq!(cs.data_bytes_sent, b"request-body".len() as u64);
    assert_eq!(cs.data_bytes_recv, b"ok-resp".len() as u64);
    assert_eq!(cs.extension_frames_sent, 1);
    assert_eq!(cs.extension_uni_streams_opened, 1);

    assert!(ss.frames_sent >= 3, "server frames_sent={}", ss.frames_sent);
    assert!(ss.frames_recv >= 4, "server frames_recv={}", ss.frames_recv);
    assert!(ss.headers_bytes_sent > 0);
    assert!(ss.headers_bytes_recv > 0);
    assert_eq!(ss.data_bytes_recv, b"request-body".len() as u64);
    assert_eq!(ss.data_bytes_sent, b"ok-resp".len() as u64);
    assert_eq!(ss.active_streams, 0);
    assert_eq!(ss.streams_opened, 1);
    assert_eq!(ss.streams_closed, 1);
    assert_eq!(ss.extension_frames_recv, 1);
    assert_eq!(ss.extension_uni_streams_opened, 1);
    assert!(ss.errors >= 1);
    assert!(!enc_wire.is_empty(), "dynamic QPACK header must emit encoder stream instructions");
    assert!(cs.qpack_encoder_bytes_sent > 0);
    assert!(ss.qpack_encoder_bytes_recv > 0);
    assert!(!dec_wire.is_empty(), "server must emit QPACK decoder stream acks");
    assert!(ss.qpack_decoder_bytes_sent > 0);
    assert!(cs.qpack_decoder_bytes_recv > 0);

    // Verify qlog events on server and client cover all expected IETF http3-16 categories,
    // including accurate non-zero local SETTINGS FrameCreated length and QpackStreamStateUpdated.
    let sev = srv_qlog.snapshot();
    let cev = cli_qlog.snapshot();
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::ParametersSet { owner: H3QlogOwner::Local, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::ParametersSet { owner: H3QlogOwner::Remote, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::StreamTypeSet { owner: H3QlogOwner::Local, stream_type: 0x00, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::StreamTypeSet { owner: H3QlogOwner::Remote, stream_type: EXT_UNI, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::FrameCreated { stream_id: 3, frame_type: 0x04, length } if *length == srv_settings_hdr.length)));
    assert!(cev.iter().any(|e| matches!(e, H3QlogEvent::FrameCreated { stream_id: 2, frame_type: 0x04, length } if *length == cli_settings_hdr.length)));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::FrameParsed { frame_type: 0x01, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::FrameParsed { frame_type: 0x00, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::FrameParsed { frame_type: EXT_FRAME, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::FrameCreated { frame_type: 0x01, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::FrameCreated { frame_type: 0x00, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::Error { code: H3ErrorCode::FrameUnexpected, .. })));
    assert!(cev.iter().any(|e| matches!(e, H3QlogEvent::QpackStreamStateUpdated { owner: H3QlogOwner::Local, is_encoder: true, bytes, insert_count, .. } if *bytes > 0 && *insert_count > 0)));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::QpackStreamStateUpdated { owner: H3QlogOwner::Remote, is_encoder: true, bytes, insert_count, .. } if *bytes > 0 && *insert_count > 0)));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::QpackStreamStateUpdated { owner: H3QlogOwner::Local, is_encoder: false, bytes, .. } if *bytes > 0)));
    assert!(cev.iter().any(|e| matches!(e, H3QlogEvent::QpackStreamStateUpdated { owner: H3QlogOwner::Remote, is_encoder: false, bytes, .. } if *bytes > 0)));
    assert!(cev.iter().any(|e| matches!(e, H3QlogEvent::StreamTypeSet { owner: H3QlogOwner::Local, stream_type: EXT_UNI, .. })));
    assert!(cev.iter().any(|e| matches!(e, H3QlogEvent::FrameCreated { frame_type: EXT_FRAME, .. })));

    // Detaching qlog observer must stop all further event emission.
    cli.set_qlog_observer(None);
    assert!(!cli.has_qlog_observer());
    cli_qlog.clear();
    cli.send_goaway(&mut cli_tr, 0).unwrap();
    assert!(cli_qlog.snapshot().is_empty());
}

#[test]
fn extension_uni_stream_max_uni_streams_no_leak_no_bypass_and_zero_limit() {
    const EXT_TYPE: u64 = 0x42;
    let qlog = Arc::new(RecordingQlog::default());
    let mut cfg = H3Config::new();
    cfg.max_uni_streams = 2;
    let mut drv = H3TransportDriver::new(H3Connection::new_established(cfg));
    drv.set_qlog_observer(Some(qlog.clone()));
    drv.register_extension_uni_stream_type(EXT_TYPE).unwrap();
    let mut tr = MockTransport::default();

    let mut ext_hdr = Vec::new();
    encode_varint_vec(EXT_TYPE, &mut ext_hdr).unwrap();
    let mut unk_hdr = Vec::new();
    encode_varint_vec(0x9999, &mut unk_hdr).unwrap();

    // Open 1 unknown uni stream (sid=2) + 1 extension uni stream (sid=6): fills max_uni_streams=2.
    drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &unk_hdr, fin: false }, |_, _| {}).unwrap();
    drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 6, data: &ext_hdr, fin: false }, |_, _| {}).unwrap();
    assert_eq!(drv.tracked_uni_stream_count(), 2);
    assert_eq!(drv.stats().extension_uni_streams_opened, 1);

    // A 3rd stream (extension sid=10) must be rejected BEFORE mutating H3Connection state (no 2x bypass, no leak).
    qlog.clear();
    let err = drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 10, data: &ext_hdr, fin: false }, |ev, _| panic!("rejected stream must not emit event: {ev:?}"));
    assert_eq!(err, Err(H3Error::MaxConcurrentStreamsExceeded));
    assert_eq!(drv.connection().extension_uni_stream_type(10), None);
    assert_eq!(drv.stats().extension_uni_streams_opened, 1);
    assert_eq!(drv.tracked_uni_stream_count(), 2);
    assert!(!qlog.snapshot().iter().any(|e| matches!(e, H3QlogEvent::StreamTypeSet { stream_id: 10, .. })));

    // Subsequent payload on rejected stream 10 must NOT be delivered as ExtensionUniStreamData.
    let err2 = drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 10, data: b"leaked", fin: false }, |ev, _| panic!("leaked stream data delivered: {ev:?}"));
    assert_eq!(err2, Err(H3Error::MaxConcurrentStreamsExceeded));

    // max_uni_streams == 0 must reject even the very first inbound extension uni stream (including fin=true)
    // and the very first outbound extension/push/WT uni stream when self.ext is None.
    let mut cfg0 = H3Config::new();
    cfg0.max_uni_streams = 0;
    let mut drv0 = H3TransportDriver::new(H3Connection::new_established(cfg0));
    drv0.register_extension_uni_stream_type(EXT_TYPE).unwrap();
    let mut tr0 = MockTransport::default();
    assert_eq!(drv0.process_event(&mut tr0, TransportEvent::UniStreamData { stream_id: 2, data: &ext_hdr, fin: true }, |_, _| {}), Err(H3Error::MaxConcurrentStreamsExceeded));
    assert_eq!(drv0.connection().extension_uni_stream_type(2), None);
    assert_eq!(drv0.stats().extension_uni_streams_opened, 0);
    assert_eq!(drv0.open_extension_uni_stream(&mut tr0, 3, EXT_TYPE), Err(H3Error::MaxConcurrentStreamsExceeded));
    assert_eq!(drv0.open_push_stream(&mut tr0, 7, 0), Err(H3Error::MaxConcurrentStreamsExceeded));
}

#[test]
fn outbound_uni_stream_rejects_local_critical_stream_overwrite() {
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(true)));
    let mut tr = MockTransport::default();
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
    let mut srv = H3Connection::new_established(cfg);
    let (mut qenc, mut fs, mut req_wire) = (QpackEncoder::new(0, true), Vec::new(), Vec::new());
    qenc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"big.example"), (b":path", b"/upload")], &mut fs, None);
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fs }, &mut req_wire).unwrap();
    let _ = srv.feed_request_frame(0, &req_wire, false).unwrap();

    let mut data_frame = Vec::with_capacity(5 + CHUNK_LEN);
    data_frame.push(0x00); // DATA frame type
    encode_varint_vec(CHUNK_LEN as u64, &mut data_frame).unwrap();
    data_frame.resize(data_frame.len() + CHUNK_LEN, 0xab);

    for i in 0..ITERS {
        let is_fin = i + 1 == ITERS;
        let (ev, consumed) = srv.feed_request_frame(0, &data_frame, is_fin).unwrap();
        assert_eq!(consumed, data_frame.len());
        assert!(matches!(ev, H3Event::Data { data, fin, .. } if data.len() == CHUNK_LEN && fin == is_fin));
    }
    let ss = srv.stats();
    assert_eq!(ss.data_bytes_recv, expected_bytes);
    assert_eq!(ss.frames_recv, 1 + ITERS);

    // 2. Outbound data_bytes_sent > 4 GiB via H3TransportDriver::send_data.
    let mut cli = H3TransportDriver::new(H3Connection::new_client_established(cfg));
    let mut tr = NoopTransport;
    cli.send_request(&mut tr, 0, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"big.example"), (b":path", b"/upload")], None, false).unwrap();
    let payload = &data_frame[data_frame.len() - CHUNK_LEN..];
    for i in 0..ITERS {
        let is_fin = i + 1 == ITERS;
        cli.send_data(&mut tr, 0, payload, is_fin).unwrap();
    }
    let cs = cli.stats();
    assert_eq!(cs.data_bytes_sent, expected_bytes);
    assert_eq!(cs.frames_sent, 1 + ITERS);
}

#[test]
fn send_trailers_map_normalizes_preserves_sensitive_and_rejects_forbidden() {
    let mut cli = H3Connection::new_client_established(H3Config::new().with_qpack_max_table_capacity(4096));
    let mut srv = H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096));

    // Send initial POST request on stream 0.
    let mut req_wire = Vec::new();
    cli.send_headers(0, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example"), (b":path", b"/trailers")], &mut req_wire, None).unwrap();
    let _ = srv.feed_request_frame(0, &req_wire, false).unwrap();

    // Forbidden trailer names in HeaderMap must be rejected.
    let mut bad = HeaderMap::new();
    bad.insert(b"Content-Length", b"10").unwrap();
    assert_eq!(cli.send_trailers_map(0, &bad, &mut Vec::new(), None), Err(H3Error::ForbiddenHeader));

    // Valid mixed-case + sensitive trailer HeaderMap must normalize names and preserve sensitive (never-indexed).
    let mut trailers = HeaderMap::new();
    trailers.insert(b"X-Checksum", b"sha256=deadbeef").unwrap();
    trailers.insert_sensitive(b"X-Trailer-Secret", b"top-secret-token").unwrap();

    // Transactional rollback on too-small SliceSink.
    let mut tiny = [0u8; 4];
    let mut sink = SliceSink::new(&mut tiny);
    assert_eq!(cli.send_trailers_map_into_sinks::<_, Vec<u8>>(0, &trailers, &mut sink, None), Err(H3Error::BufferTooSmall));
    assert!(sink.as_slice().is_empty());

    let mut trailer_wire = Vec::new();
    let mut enc_stream = Vec::new();
    let written = cli.send_trailers_map(0, &trailers, &mut trailer_wire, Some(&mut enc_stream)).unwrap();
    assert_eq!(written, trailer_wire.len());
    if !enc_stream.is_empty() {
        srv.feed_qpack_encoder_stream(&enc_stream).unwrap();
    }

    let (ev, consumed) = srv.feed_request_frame(0, &trailer_wire, true).unwrap();
    assert_eq!(consumed, trailer_wire.len());
    assert!(matches!(ev, H3Event::Trailers { stream_id: 0, .. }));
    let decoded_map = srv.header_scratch().to_header_map().unwrap();
    assert_eq!(decoded_map.len(), 2);
    assert_eq!(decoded_map.get(b"x-checksum"), Some(b"sha256=deadbeef".as_slice()));
    assert_eq!(decoded_map.get(b"x-trailer-secret"), Some(b"top-secret-token".as_slice()));
    assert!(decoded_map.is_sensitive(b"x-trailer-secret"));
    assert!(!decoded_map.is_sensitive(b"x-checksum"));
    // Sensitive trailer must never be inserted into the QPACK encoder stream.
    assert!(!enc_stream.windows(b"top-secret-token".len()).any(|w| w == b"top-secret-token"));
    let _ = encode_h3_frame(&H3Frame::Data { payload: b"" }, &mut Vec::new()).unwrap();
}
