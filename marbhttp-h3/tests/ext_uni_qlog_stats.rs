//! Integration tests for custom extension unidirectional streams, connection stats snapshots,
//! and opt-in IETF `http3-16` qlog observer hooks on `H3Connection` and `H3TransportDriver`.

use marbhttp_h3::{encode_varint_vec, H3Config, H3Connection, H3Error, H3ErrorCode, H3Event, H3QlogEvent, H3QlogObserver, H3QlogOwner, H3TransportDriver, QuicTransport, TransportEvent, UniStreamType, MAX_VARINT};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct RecordingTransport {
    uni_writes: Vec<(u64, Vec<u8>, bool)>,
    bidi_writes: Vec<(u64, Vec<u8>, bool)>,
    stop_sendings: Vec<(u64, H3ErrorCode)>,
    resets: Vec<(u64, H3ErrorCode)>,
    closes: Vec<(H3ErrorCode, Vec<u8>)>,
    uni_budget: Option<usize>,
}

impl QuicTransport for RecordingTransport {
    type Error = ();

    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, ()> {
        self.send_uni_stream_fin(stream_id, data, false)
    }

    fn send_uni_stream_fin(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
        let take = match self.uni_budget {
            Some(0) => return Ok(0),
            Some(b) => {
                let n = data.len().min(b);
                self.uni_budget = Some(b - n);
                n
            }
            None => data.len(),
        };
        let send_fin = fin && take == data.len();
        self.uni_writes.push((stream_id, data[..take].to_vec(), send_fin));
        Ok(take)
    }

    fn send_uni_fin(&mut self, stream_id: u64) -> Result<bool, ()> {
        if self.uni_budget == Some(0) {
            return Ok(false);
        }
        self.uni_writes.push((stream_id, Vec::new(), true));
        Ok(true)
    }

    fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
        self.bidi_writes.push((stream_id, data.to_vec(), fin));
        Ok(data.len())
    }

    fn close_connection(&mut self, error_code: H3ErrorCode, reason: &[u8]) -> Result<(), ()> {
        self.closes.push((error_code, reason.to_vec()));
        Ok(())
    }

    fn reset_stream(&mut self, stream_id: u64, error_code: H3ErrorCode) -> Result<(), ()> {
        self.resets.push((stream_id, error_code));
        Ok(())
    }

    fn stop_sending(&mut self, stream_id: u64, error_code: H3ErrorCode) -> Result<(), ()> {
        self.stop_sendings.push((stream_id, error_code));
        Ok(())
    }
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
    let mut srv_tr = RecordingTransport::default();
    let mut cli_tr = RecordingTransport::default();

    srv.register_extension_uni_stream_type(CUSTOM_TYPE).unwrap();
    assert!(srv.is_extension_uni_stream_type_registered(CUSTOM_TYPE));

    // Client opens outbound custom uni stream (client uni IDs have low bits 0b10: 2, 6, 10).
    // Reject wrong direction bit (server uni ID 3).
    assert_eq!(cli.open_extension_uni_stream(&mut cli_tr, 3, CUSTOM_TYPE), Err(H3Error::IdError));
    // Reject reserved/GREASE types on outbound open.
    assert_eq!(cli.open_extension_uni_stream(&mut cli_tr, 6, 0x00), Err(H3Error::StreamCreationError));
    assert_eq!(cli.open_extension_uni_stream(&mut cli_tr, 6, 0x21), Err(H3Error::StreamCreationError));

    // Test backpressure on outbound custom uni stream.
    cli_tr.uni_budget = Some(1);
    let sent_hdr = cli.open_extension_uni_stream(&mut cli_tr, 6, CUSTOM_TYPE).unwrap();
    assert_eq!(sent_hdr, 1);
    // Duplicate open on same stream ID must fail.
    assert_eq!(cli.open_extension_uni_stream(&mut cli_tr, 6, CUSTOM_TYPE), Err(H3Error::IdError));
    assert_eq!(cli.send_extension_uni_data(&mut cli_tr, 6, b"hello-ext", false).unwrap(), 0);
    assert_eq!(cli.finish_extension_uni_stream(&mut cli_tr, 6).unwrap(), 0);
    assert!(cli.has_pending_writes());

    cli_tr.uni_budget = None;
    let flushed = cli.flush_pending(&mut cli_tr).unwrap();
    assert!(flushed > 0);
    assert!(!cli.has_pending_writes());

    // Reassemble client wire bytes for stream 6 and deliver them 1 byte at a time to server
    // to exercise split varint stream-type header parsing + chunked payload + FIN.
    let mut wire = Vec::new();
    let mut saw_fin = false;
    for (sid, bytes, fin) in &cli_tr.uni_writes {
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
    assert!(srv_tr.stop_sendings.is_empty());
    assert!(srv_tr.closes.is_empty());

    // GREASE unidirectional stream type (0x1f * 7 + 0x21 = 0xf8): silently ignored, NO STOP_SENDING.
    let mut grease_wire = Vec::new();
    encode_varint_vec(0x1f * 7 + 0x21, &mut grease_wire).unwrap();
    grease_wire.extend_from_slice(b"grease-payload");
    srv.process_event(&mut srv_tr, TransportEvent::UniStreamData { stream_id: 10, data: &grease_wire, fin: true }, |ev, _| panic!("GREASE stream must not emit event: {ev:?}")).unwrap();
    assert!(srv_tr.stop_sendings.is_empty());
    assert!(srv_tr.closes.is_empty());

    // Unrecognized non-GREASE unidirectional stream type (0x9999): emit STOP_SENDING(StreamCreationError)
    // WITHOUT closing the connection.
    let mut unknown_wire = Vec::new();
    encode_varint_vec(0x9999, &mut unknown_wire).unwrap();
    unknown_wire.extend_from_slice(b"unknown-payload");
    srv.process_event(&mut srv_tr, TransportEvent::UniStreamData { stream_id: 14, data: &unknown_wire, fin: false }, |ev, _| panic!("unrecognized uni stream must not emit event: {ev:?}")).unwrap();
    assert_eq!(srv_tr.stop_sendings, vec![(14, H3ErrorCode::StreamCreationError)]);
    assert!(srv_tr.closes.is_empty());
    assert!(!srv.connection().is_closed());

    // Subsequent chunks on already-stopped unknown stream 14 are silently discarded.
    srv.process_event(&mut srv_tr, TransportEvent::UniStreamData { stream_id: 14, data: b"trailing", fin: true }, |ev, _| panic!("trailing bytes must be ignored: {ev:?}")).unwrap();
    assert_eq!(srv_tr.stop_sendings.len(), 1);
    assert!(srv_tr.closes.is_empty());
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

    let mut cli_tr = RecordingTransport::default();
    let mut srv_tr = RecordingTransport::default();

    // Open local Control streams on both sides and exchange SETTINGS.
    cli.open_local_control_stream(&mut cli_tr, 2).unwrap();
    srv.open_local_control_stream(&mut srv_tr, 3).unwrap();
    cli.set_local_qpack_encoder_stream(6);
    cli.set_local_qpack_decoder_stream(10);
    srv.set_local_qpack_encoder_stream(7);
    srv.set_local_qpack_decoder_stream(11);

    let cli_ctrl = cli_tr.uni_writes.iter().find(|(id, _, _)| *id == 2).unwrap().1.clone();
    let srv_ctrl = srv_tr.uni_writes.iter().find(|(id, _, _)| *id == 3).unwrap().1.clone();
    srv.process_event(&mut srv_tr, TransportEvent::UniStreamData { stream_id: 2, data: &cli_ctrl, fin: false }, |_, _| {}).unwrap();
    cli.process_event(&mut cli_tr, TransportEvent::UniStreamData { stream_id: 3, data: &srv_ctrl, fin: false }, |_, _| {}).unwrap();

    // Register & open a custom extension uni stream + send an extension frame on control stream.
    const EXT_UNI: u64 = 0x55;
    const EXT_FRAME: u64 = 0x2f00;
    srv.register_extension_uni_stream_type(EXT_UNI).unwrap();
    srv.connection_mut().register_extension_frame_type(EXT_FRAME).unwrap();

    cli_tr.uni_writes.clear();
    cli.open_extension_uni_stream(&mut cli_tr, 14, EXT_UNI).unwrap();
    cli.send_extension_uni_data(&mut cli_tr, 14, b"ext", true).unwrap();
    let ext_uni_wire: Vec<u8> = cli_tr.uni_writes.iter().filter(|(id, _, _)| *id == 14).flat_map(|(_, b, _)| b.iter().copied()).collect();
    srv.process_event(&mut srv_tr, TransportEvent::UniStreamData { stream_id: 14, data: &ext_uni_wire, fin: true }, |_, _| {}).unwrap();

    cli_tr.uni_writes.clear();
    cli.send_control_extension_frame(&mut cli_tr, EXT_FRAME, b"ext-payload").unwrap();
    let ext_frame_wire: Vec<u8> = cli_tr.uni_writes.iter().filter(|(id, _, _)| *id == 2).flat_map(|(_, b, _)| b.iter().copied()).collect();
    srv.process_event(&mut srv_tr, TransportEvent::UniStreamData { stream_id: 2, data: &ext_frame_wire, fin: false }, |_, _| {}).unwrap();

    // Send a request with dynamic QPACK header + body from client to server, and response back.
    cli_tr.uni_writes.clear();
    cli_tr.bidi_writes.clear();
    let req_hdrs = [(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/telemetry"), (b"x-custom-trace", b"qlog-dynamic-entry")];
    cli.send_request(&mut cli_tr, 0, &req_hdrs, Some(b"request-body"), true).unwrap();

    // Deliver QPACK encoder stream bytes (if any) then request stream 0 to server.
    let enc_wire: Vec<u8> = cli_tr.uni_writes.iter().filter(|(id, _, _)| *id == 6).flat_map(|(_, b, _)| b.iter().copied()).collect();
    if !enc_wire.is_empty() {
        srv.process_event(&mut srv_tr, TransportEvent::UniStreamData { stream_id: 6, data: &enc_wire, fin: false }, |_, _| {}).unwrap();
    }
    let req_wire: Vec<u8> = cli_tr.bidi_writes.iter().filter(|(id, _, _)| *id == 0).flat_map(|(_, b, _)| b.iter().copied()).collect();
    srv.process_event(&mut srv_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req_wire, fin: true }, |_, _| {}).unwrap();

    // Deliver QPACK decoder stream acks (if any) from server back to client.
    let dec_wire: Vec<u8> = srv_tr.uni_writes.iter().filter(|(id, _, _)| *id == 11).flat_map(|(_, b, _)| b.iter().copied()).collect();
    if !dec_wire.is_empty() {
        cli.process_event(&mut cli_tr, TransportEvent::UniStreamData { stream_id: 11, data: &dec_wire, fin: false }, |_, _| {}).unwrap();
    }

    // Server sends 200 OK + response body.
    srv_tr.bidi_writes.clear();
    let resp_hdrs = [(b":status".as_slice(), b"200".as_slice()), (b"content-type", b"text/plain")];
    srv.send_response(&mut srv_tr, 0, &resp_hdrs, Some(b"ok-resp"), true).unwrap();
    let resp_wire: Vec<u8> = srv_tr.bidi_writes.iter().filter(|(id, _, _)| *id == 0).flat_map(|(_, b, _)| b.iter().copied()).collect();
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
    if !enc_wire.is_empty() {
        assert!(cs.qpack_encoder_bytes_sent > 0);
        assert!(ss.qpack_encoder_bytes_recv > 0);
    }

    // Verify qlog events on server and client cover all expected IETF http3-16 categories.
    let sev = srv_qlog.snapshot();
    let cev = cli_qlog.snapshot();
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::ParametersSet { owner: H3QlogOwner::Local, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::ParametersSet { owner: H3QlogOwner::Remote, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::StreamTypeSet { owner: H3QlogOwner::Local, stream_type: 0x00, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::StreamTypeSet { owner: H3QlogOwner::Remote, stream_type: EXT_UNI, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::FrameParsed { frame_type: 0x01, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::FrameParsed { frame_type: 0x00, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::FrameParsed { frame_type: EXT_FRAME, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::FrameCreated { frame_type: 0x01, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::FrameCreated { frame_type: 0x00, .. })));
    assert!(sev.iter().any(|e| matches!(e, H3QlogEvent::Error { code: H3ErrorCode::FrameUnexpected, .. })));
    assert!(cev.iter().any(|e| matches!(e, H3QlogEvent::StreamTypeSet { owner: H3QlogOwner::Local, stream_type: EXT_UNI, .. })));
    assert!(cev.iter().any(|e| matches!(e, H3QlogEvent::FrameCreated { frame_type: EXT_FRAME, .. })));

    // Detaching qlog observer must stop all further event emission.
    cli.set_qlog_observer(None);
    assert!(!cli.has_qlog_observer());
    cli_qlog.clear();
    cli.send_goaway(&mut cli_tr, 0).unwrap();
    assert!(cli_qlog.snapshot().is_empty());
}
