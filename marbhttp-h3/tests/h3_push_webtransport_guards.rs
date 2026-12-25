use marbhttp_h3::*;

#[derive(Default)]
struct MockTransport {
    uni: Vec<(u64, Vec<u8>)>,
    bidi: Vec<(u64, Vec<u8>, bool)>,
    closed: Option<H3ErrorCode>,
    stopped: Vec<(u64, H3ErrorCode)>,
    reset: Vec<(u64, H3ErrorCode)>,
}

impl MockTransport {
    fn uni_bytes(&self, sid: u64) -> Vec<u8> {
        let mut out = Vec::new();
        for (id, data) in &self.uni {
            if *id == sid {
                out.extend_from_slice(data);
            }
        }
        out
    }

    fn bidi_bytes(&self, sid: u64) -> Vec<u8> {
        let mut out = Vec::new();
        for (id, data, _) in &self.bidi {
            if *id == sid {
                out.extend_from_slice(data);
            }
        }
        out
    }
}

impl QuicTransport for MockTransport {
    type Error = ();

    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, Self::Error> {
        self.uni.push((stream_id, data.to_vec()));
        Ok(data.len())
    }

    fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error> {
        self.bidi.push((stream_id, data.to_vec(), fin));
        Ok(data.len())
    }

    fn close_connection(&mut self, error_code: H3ErrorCode, _reason: &[u8]) -> Result<(), ()> {
        self.closed = Some(error_code);
        Ok(())
    }

    fn reset_stream(&mut self, stream_id: u64, error_code: H3ErrorCode) -> Result<(), ()> {
        self.reset.push((stream_id, error_code));
        Ok(())
    }

    fn stop_sending(&mut self, stream_id: u64, error_code: H3ErrorCode) -> Result<(), ()> {
        self.stopped.push((stream_id, error_code));
        Ok(())
    }
}

fn encode_qpack(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut enc = QpackEncoder::new(0, true);
    let mut out = Vec::new();
    enc.encode_field_section(headers, &mut out, None);
    out
}

fn mk_headers_frame(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let fs = encode_qpack(headers);
    let mut wire = Vec::new();
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fs }, &mut wire).unwrap();
    wire
}

fn mk_data_frame(payload: &[u8]) -> Vec<u8> {
    let mut wire = Vec::new();
    encode_h3_frame(&H3Frame::Data { payload }, &mut wire).unwrap();
    wire
}

fn mk_push_promise_frame(push_id: u64, headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let fs = encode_qpack(headers);
    let mut wire = Vec::new();
    encode_h3_frame(&H3Frame::PushPromise { push_id, encoded_field_section: &fs }, &mut wire).unwrap();
    wire
}

fn mk_settings_frame(settings: &[H3Setting]) -> Vec<u8> {
    let mut wire = Vec::new();
    encode_h3_settings(settings, &mut wire).unwrap();
    wire
}

#[test]
fn push_promise_lifecycle_validation_and_error_guards() {
    let mut client = H3Connection::new_client_established(H3Config::new());
    let mut server = H3Connection::new_established(H3Config::new());

    // Initial SETTINGS exchange
    let settings = mk_settings_frame(&[]);
    client.feed_control_frame(&settings).unwrap();
    server.feed_control_frame(&settings).unwrap();

    let promised_req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"cdn.example.com"), (b":path", b"/assets/app.js")];

    // Before MAX_PUSH_ID: server cannot send PUSH_PROMISE, client rejects incoming PUSH_PROMISE
    assert_eq!(server.encode_push_promise(0, 0, &promised_req, &mut Vec::new(), None), Err(H3Error::IdError));
    let raw_pp0 = mk_push_promise_frame(0, &promised_req);
    let err = client.feed_request_frame(0, &raw_pp0, false).unwrap_err();
    assert_eq!((err, err.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));

    // Client sends MAX_PUSH_ID = 2 (monotonicity & role guard)
    assert_eq!(server.encode_max_push_id(2, &mut Vec::new()), Err(H3Error::FrameUnexpected));
    let mut max_push_wire = Vec::new();
    client.encode_max_push_id(2, &mut max_push_wire).unwrap();
    assert_eq!(client.local_max_push_id(), Some(2));
    assert_eq!(client.encode_max_push_id(1, &mut Vec::new()), Err(H3Error::IdError));
    assert_eq!(server.feed_control_frame(&max_push_wire).unwrap().0, H3Event::MaxPushId { push_id: 2 });
    assert_eq!(server.peer_max_push_id(), Some(2));

    // Server sends valid PUSH_PROMISE(push_id = 1) on stream 0
    let mut pp_wire = Vec::new();
    server.encode_push_promise(0, 1, &promised_req, &mut pp_wire, None).unwrap();

    // Duplicate push_id on server outbound is rejected
    assert_eq!(server.encode_push_promise(0, 1, &promised_req, &mut Vec::new(), None), Err(H3Error::IdError));
    // Exceeding peer MAX_PUSH_ID on server outbound is rejected
    assert_eq!(server.encode_push_promise(0, 3, &promised_req, &mut Vec::new(), None), Err(H3Error::IdError));

    // Client validates incoming PUSH_PROMISE(push_id = 1)
    let (ev, consumed) = client.feed_request_frame(0, &pp_wire, false).unwrap();
    assert_eq!(consumed, pp_wire.len());
    let H3Event::PushPromise { stream_id, push_id, head } = ev else {
        panic!("expected PushPromise, got {ev:?}");
    };
    assert_eq!((stream_id, push_id), (0, 1));
    assert_eq!(head.method(client.header_scratch()), b"GET");
    assert_eq!(head.path(client.header_scratch()), Some(b"/assets/app.js".as_slice()));
    assert_eq!(head.authority(client.header_scratch()), Some(b"cdn.example.com".as_slice()));

    // Client rejects duplicate PUSH_PROMISE(push_id = 1)
    let dup = client.feed_request_frame(0, &pp_wire, false).unwrap_err();
    assert_eq!((dup, dup.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));

    // Client rejects out-of-range PUSH_PROMISE(push_id = 3)
    let raw_pp3 = mk_push_promise_frame(3, &promised_req);
    let oor = client.feed_request_frame(0, &raw_pp3, false).unwrap_err();
    assert_eq!((oor, oor.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));

    // Client rejects PUSH_PROMISE with invalid/forbidden headers
    let bad_req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"cdn.example.com"), (b":path", b"/bad"), (b"connection", b"keep-alive")];
    let bad_pp = mk_push_promise_frame(2, &bad_req);
    let bad_err = client.feed_request_frame(0, &bad_pp, false).unwrap_err();
    assert_eq!(bad_err.h3_error_code(), H3ErrorCode::MessageError);

    // Server rejects incoming PUSH_PROMISE with H3_FRAME_UNEXPECTED
    let srv_err = server.feed_request_frame(0, &pp_wire, false).unwrap_err();
    assert_eq!((srv_err, srv_err.h3_error_code()), (H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected));
}

#[test]
fn incoming_push_uni_stream_headers_data_trailers_and_guards() {
    let mut client = H3Connection::new_client_established(H3Config::new());
    let mut server = H3Connection::new_established(H3Config::new());
    let settings = mk_settings_frame(&[]);
    client.feed_control_frame(&settings).unwrap();
    server.feed_control_frame(&settings).unwrap();

    // Negotiate MAX_PUSH_ID = 4
    let mut max_wire = Vec::new();
    client.encode_max_push_id(4, &mut max_wire).unwrap();
    server.feed_control_frame(&max_wire).unwrap();

    // Server encodes push stream header (0x01 + push_id = 2)
    let mut push_stream_wire = Vec::new();
    server.encode_push_stream_header(2, &mut push_stream_wire).unwrap();
    // Duplicate push stream header for push_id = 2 rejected
    assert_eq!(server.encode_push_stream_header(2, &mut Vec::new()), Err(H3Error::IdError));
    // Out-of-range push_id = 5 rejected
    assert_eq!(server.encode_push_stream_header(5, &mut Vec::new()), Err(H3Error::IdError));

    // Server rejects incoming push uni stream
    assert_eq!(server.open_uni_stream(2, &push_stream_wire), Err(H3Error::StreamCreationError));

    // Append 103 Early Hints, 200 OK with content-length=5, DATA("hello"), and trailers
    push_stream_wire.extend_from_slice(&mk_headers_frame(&[(b":status", b"103")]));
    push_stream_wire.extend_from_slice(&mk_headers_frame(&[(b":status", b"200"), (b"content-length", b"5"), (b"content-type", b"text/plain")]));
    push_stream_wire.extend_from_slice(&mk_data_frame(b"hello"));
    push_stream_wire.extend_from_slice(&mk_headers_frame(&[(b"x-digest", b"sha256=ok")]));

    // Drive through H3TransportDriver byte-by-byte to verify fragmented varint & frame reassembly
    let mut cdrv = H3TransportDriver::new(client);
    let mut ctr = MockTransport::default();
    let mut events = Vec::new();
    let total_len = push_stream_wire.len();
    for (idx, chunk) in push_stream_wire.chunks(1).enumerate() {
        let fin = idx + 1 == total_len;
        cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 7, data: chunk, fin }, |ev, _| match ev {
            H3Event::PushHeaders { stream_id, push_id, head, fin } => {
                events.push((stream_id, push_id, "headers", head.status, Vec::new(), fin));
            }
            H3Event::PushData { stream_id, push_id, data, fin } => {
                events.push((stream_id, push_id, "data", 0, data.to_vec(), fin));
            }
            H3Event::PushTrailers { stream_id, push_id } => {
                events.push((stream_id, push_id, "trailers", 0, Vec::new(), false));
            }
            other => panic!("unexpected event on push stream: {other:?}"),
        })
        .unwrap();
    }

    assert_eq!(events.len(), 4);
    assert_eq!((events[0].0, events[0].1, events[0].2, events[0].3), (7, 2, "headers", 103));
    assert_eq!((events[1].0, events[1].1, events[1].2, events[1].3), (7, 2, "headers", 200));
    assert_eq!((events[2].0, events[2].1, events[2].2, events[2].4.as_slice()), (7, 2, "data", b"hello".as_slice()));
    assert_eq!((events[3].0, events[3].1, events[3].2), (7, 2, "trailers"));

    // Duplicate push_id = 2 on another uni stream (stream 11) MUST fail with H3_ID_ERROR
    let mut dup_push = Vec::new();
    UniStreamType::Push.encode(&mut dup_push).unwrap();
    encode_varint_vec(2, &mut dup_push).unwrap();
    let err = cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 11, data: &dup_push, fin: false }, |_, _| {}).unwrap_err();
    assert_eq!((err, err.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));

    // Out-of-range push_id = 5 on uni stream 15 MUST fail with H3_ID_ERROR
    let mut oor_push = Vec::new();
    UniStreamType::Push.encode(&mut oor_push).unwrap();
    encode_varint_vec(5, &mut oor_push).unwrap();
    let err = cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 15, data: &oor_push, fin: false }, |_, _| {}).unwrap_err();
    assert_eq!((err, err.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));
}

#[test]
fn transport_driver_outbound_push_apis_and_cancel_push_guards() {
    let mut cdrv = H3TransportDriver::new(H3Connection::new_client_established(H3Config::new()));
    let mut sdrv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let (mut ctr, mut str_tr) = (MockTransport::default(), MockTransport::default());

    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 2, data: &ctr.uni_bytes(2), fin: false }, |_, _| {}).unwrap();
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 3, data: &str_tr.uni_bytes(3), fin: false }, |_, _| {}).unwrap();

    // Client sends MAX_PUSH_ID = 3 and CANCEL_PUSH = 2
    let ctrl_before = ctr.uni_bytes(2).len();
    cdrv.send_max_push_id(&mut ctr, 3).unwrap();
    cdrv.send_cancel_push(&mut ctr, 2).unwrap();
    // Out-of-range CANCEL_PUSH = 4 rejected
    assert_eq!(cdrv.send_cancel_push(&mut ctr, 4), Err(H3Error::IdError));

    let ctrl_delta = &ctr.uni_bytes(2)[ctrl_before..];
    let mut ctrl_evs = Vec::new();
    sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 2, data: ctrl_delta, fin: false }, |ev, _| match ev {
        H3Event::MaxPushId { push_id } => ctrl_evs.push(("max", push_id)),
        H3Event::CancelPush { push_id } => ctrl_evs.push(("cancel", push_id)),
        other => panic!("unexpected control event: {other:?}"),
    })
    .unwrap();
    assert_eq!(ctrl_evs, vec![("max", 3), ("cancel", 2)]);

    // Server cannot promise or open cancelled push_id = 2
    let promised_req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"push.example.com"), (b":path", b"/style.css")];
    assert_eq!(sdrv.send_push_promise(&mut str_tr, 0, 2, &promised_req), Err(H3Error::IdError));
    assert_eq!(sdrv.open_push_stream(&mut str_tr, 7, 2), Err(H3Error::IdError));

    // Server sends PUSH_PROMISE(push_id = 1) and opens push stream 7 for push_id = 1
    sdrv.send_push_promise(&mut str_tr, 0, 1, &promised_req).unwrap();
    sdrv.open_push_stream(&mut str_tr, 7, 1).unwrap();
    // Invalid uni stream ID (client uni stream 6 instead of server uni 7) rejected
    assert_eq!(sdrv.open_push_stream(&mut str_tr, 6, 0), Err(H3Error::IdError));

    // Client receives PUSH_PROMISE(push_id = 1) via transport driver
    let mut got_pp = None;
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &str_tr.bidi_bytes(0), fin: false }, |ev, _| {
        if let H3Event::PushPromise { stream_id, push_id, .. } = ev {
            got_pp = Some((stream_id, push_id));
        }
    })
    .unwrap();
    assert_eq!(got_pp, Some((0, 1)));

    // Encryption-level guard: Initial connection rejects outbound push APIs
    let mut init_cli = H3Connection::new_client(H3Config::new());
    let mut init_srv = H3Connection::new(H3Config::new());
    assert_eq!(init_cli.encode_max_push_id(1, &mut Vec::new()), Err(H3Error::InvalidEncryptionState));
    assert_eq!(init_srv.encode_push_stream_header(0, &mut Vec::new()), Err(H3Error::InvalidEncryptionState));
}

#[test]
fn webtransport_settings_negotiation_and_zero_rtt_guards() {
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(4);
    let srv = H3Connection::new_established(cfg);
    let mut cli = H3Connection::new_client_established(cfg);

    assert!(srv.local_enable_webtransport() && srv.local_webtransport_max_sessions() == 4);
    assert!(!srv.webtransport_enabled());

    let mut srv_ctrl = Vec::new();
    srv.encode_local_control_stream(&mut srv_ctrl).unwrap();
    let (ty, n0) = cli.open_uni_stream(3, &srv_ctrl).unwrap();
    assert_eq!(ty, UniStreamType::Control);
    let (ev, _) = cli.feed_control_frame(&srv_ctrl[n0..]).unwrap();
    let H3Event::Settings(ps) = ev else { panic!("expected Settings") };
    assert!(ps.enable_connect_protocol && ps.h3_datagram && ps.enable_webtransport);
    assert_eq!(ps.webtransport_max_sessions, 4);
    assert!(cli.peer_enable_webtransport() && cli.webtransport_enabled());
    assert_eq!(cli.peer_webtransport_max_sessions(), 4);

    // Invalid SETTINGS_ENABLE_WEBTRANSPORT = 2 rejected on encode and decode
    assert_eq!(encode_h3_settings(&[H3Setting { id: H3SettingId::EnableWebTransport, value: 2 }], &mut Vec::new()), Err(H3Error::SettingsError));
    let mut bad_wire = Vec::new();
    encode_varint_vec(H3FrameType::Settings.as_u64(), &mut bad_wire).unwrap();
    let mut bad_payload = Vec::new();
    encode_varint_vec(H3SettingId::EnableWebTransport.as_u64(), &mut bad_payload).unwrap();
    encode_varint_vec(2, &mut bad_payload).unwrap();
    encode_varint_vec(bad_payload.len() as u64, &mut bad_wire).unwrap();
    bad_wire.extend_from_slice(&bad_payload);
    let mut c2 = H3Connection::new_client_established(cfg);
    assert_eq!(c2.feed_control_frame(&bad_wire), Err(H3Error::SettingsError));

    // Duplicate SETTINGS_WEBTRANSPORT_MAX_SESSIONS rejected
    let dup_wt = mk_settings_frame(&[H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 2 }, H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 4 }]);
    assert_eq!(c2.feed_control_frame(&dup_wt), Err(H3Error::SettingsError));

    // 0-RTT WebTransport downgrade rejected
    let remembered = PeerSettings::new().with_enable_webtransport(true).with_webtransport_max_sessions(4);
    let mut zcli = H3Connection::new_client_established(cfg);
    zcli.restore_zero_rtt_settings(remembered).unwrap();
    let downgrade_sessions = mk_settings_frame(&[H3Setting { id: H3SettingId::EnableWebTransport, value: 1 }, H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 2 }]);
    assert_eq!(zcli.feed_control_frame(&downgrade_sessions), Err(H3Error::SettingsError));
}

#[test]
fn webtransport_uni_and_bidi_stream_framing_and_session_routing() {
    // Low-level header codec roundtrips & error guards
    assert_eq!(UNI_STREAM_WEBTRANSPORT, 0x54);
    assert_eq!(BIDI_STREAM_WEBTRANSPORT, 0x41);
    let mut uni_hdr = Vec::new();
    encode_webtransport_uni_header(0, &mut uni_hdr).unwrap();
    assert_eq!(decode_webtransport_uni_header(&uni_hdr).unwrap(), (0, uni_hdr.len()));
    let mut bidi_hdr = Vec::new();
    encode_webtransport_bidi_header(12, &mut bidi_hdr).unwrap();
    assert_eq!(decode_webtransport_bidi_header(&bidi_hdr).unwrap(), (12, bidi_hdr.len()));

    // Non-client-bidi session IDs rejected
    assert_eq!(encode_webtransport_uni_header(1, &mut Vec::new()), Err(H3Error::IdError));
    assert_eq!(encode_webtransport_bidi_header(2, &mut Vec::new()), Err(H3Error::IdError));
    // Mismatched prefix rejected
    assert_eq!(decode_webtransport_uni_header(&bidi_hdr), Err(H3Error::StreamCreationError));
    assert_eq!(decode_webtransport_bidi_header(&uni_hdr), Err(H3Error::FrameUnexpected));

    // End-to-end Extended CONNECT (:protocol = webtransport) + uni (0x54) & bidi (0x41) routing
    let wt_cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_webtransport_max_sessions(1);
    let mut sdrv = H3TransportDriver::new(H3Connection::new_established(wt_cfg));
    let mut str_tr = MockTransport::default();

    // Open WebTransport session on stream 0 via Extended CONNECT
    let wt_connect = mk_headers_frame(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example.com"), (b":path", b"/echo")]);
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &wt_connect, fin: false }, |_, _| {}).unwrap();
    assert!(sdrv.connection().is_webtransport_session(0));
    assert_eq!(sdrv.connection().active_webtransport_session_count(), 1);

    // Second concurrent WebTransport session exceeds webtransport_max_sessions = 1
    let err = sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 4, data: &wt_connect, fin: false }, |_, _| {}).unwrap_err();
    assert_eq!(err, H3Error::MaxConcurrentStreamsExceeded);

    // Valid WebTransport uni stream (0x54 + session_id=0 + payload) delivered incrementally
    let mut wt_uni = Vec::new();
    encode_webtransport_uni_header(0, &mut wt_uni).unwrap();
    wt_uni.extend_from_slice(b"wt-uni-msg");
    let mut rx_uni = Vec::new();
    for (i, b) in wt_uni.chunks(1).enumerate() {
        sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 6, data: b, fin: i + 1 == wt_uni.len() }, |ev, _| {
            if let H3Event::WebTransportUniData { stream_id, session_id, data, fin } = ev {
                rx_uni.push((stream_id, session_id, data.to_vec(), fin));
            }
        })
        .unwrap();
    }
    let combined_uni: Vec<u8> = rx_uni.iter().flat_map(|e| e.2.iter().copied()).collect();
    assert_eq!(combined_uni, b"wt-uni-msg");
    assert!(rx_uni.iter().all(|e| e.0 == 6 && e.1 == 0));
    assert!(rx_uni.last().unwrap().3);

    // Valid WebTransport bidi stream (0x41 + session_id=0 + payload) on client bidi stream 8
    let mut wt_bidi = Vec::new();
    encode_webtransport_bidi_header(0, &mut wt_bidi).unwrap();
    wt_bidi.extend_from_slice(b"wt-bidi-msg");
    let mut rx_bidi = Vec::new();
    for (i, b) in wt_bidi.chunks(2).enumerate() {
        let fin = (i + 1) * 2 >= wt_bidi.len();
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 8, data: b, fin }, |ev, _| {
            if let H3Event::WebTransportBidiData { stream_id, session_id, data, fin } = ev {
                rx_bidi.push((stream_id, session_id, data.to_vec(), fin));
            }
        })
        .unwrap();
    }
    let combined_bidi: Vec<u8> = rx_bidi.iter().flat_map(|e| e.2.iter().copied()).collect();
    assert_eq!(combined_bidi, b"wt-bidi-msg");
    assert!(rx_bidi.iter().all(|e| e.0 == 8 && e.1 == 0));
    assert!(rx_bidi.last().unwrap().3);

    // WebTransport uni & bidi streams referencing unknown session_id = 4 are rejected with IdError
    let mut bad_uni = Vec::new();
    encode_webtransport_uni_header(4, &mut bad_uni).unwrap();
    assert_eq!(sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 10, data: &bad_uni, fin: false }, |_, _| {},), Err(H3Error::IdError));
    let mut bad_bidi = Vec::new();
    encode_webtransport_bidi_header(4, &mut bad_bidi).unwrap();
    assert_eq!(sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 12, data: &bad_bidi, fin: false }, |_, _| {},), Err(H3Error::IdError));

    // Closing the CONNECT stream (stream 0) terminates the WebTransport session
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &[], fin: true }, |_, _| {}).unwrap();
    assert!(!sdrv.connection().is_webtransport_session(0));
    assert_eq!(sdrv.connection().active_webtransport_session_count(), 0);
}

#[test]
fn webtransport_session_capsules_codec_streaming_and_bounds() {
    assert_eq!(CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION, 0x2843);
    assert_eq!(CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION, 0x78ae);

    // Roundtrip CLOSE_WEBTRANSPORT_SESSION and DRAIN_WEBTRANSPORT_SESSION
    let mut wire = Vec::new();
    encode_drain_webtransport_session(&mut wire).unwrap();
    encode_close_webtransport_session(42, b"graceful shutdown", &mut wire).unwrap();
    encode_capsule(&Capsule::Datagram { payload: b"dg" }, &mut wire).unwrap();

    // Direct decode
    let (c0, n0) = decode_capsule(&wire, 2048).unwrap();
    assert_eq!(c0, Capsule::DrainWebTransportSession);
    let (c1, n1) = decode_capsule(&wire[n0..], 2048).unwrap();
    assert_eq!(c1, Capsule::CloseWebTransportSession { error_code: 42, message: b"graceful shutdown" });
    let (c2, n2) = decode_capsule(&wire[n0 + n1..], 2048).unwrap();
    assert_eq!(c2, Capsule::Datagram { payload: b"dg" });
    assert_eq!(n0 + n1 + n2, wire.len());

    // Streaming byte-by-byte through CapsuleReader
    let mut reader = CapsuleReader::new(2048);
    let mut decoded = Vec::new();
    for b in wire.chunks(1) {
        reader
            .feed(b, |cap| match cap {
                Capsule::DrainWebTransportSession => decoded.push((0x78ae, 0u32, Vec::new())),
                Capsule::CloseWebTransportSession { error_code, message } => {
                    decoded.push((0x2843, error_code, message.to_vec()));
                }
                Capsule::Datagram { payload } => decoded.push((0x00, 0, payload.to_vec())),
                Capsule::Unknown { capsule_type, value } => {
                    decoded.push((capsule_type, 0, value.to_vec()));
                }
            })
            .unwrap();
    }
    reader.finish().unwrap();
    assert_eq!(decoded, vec![(0x78ae, 0, Vec::new()), (0x2843, 42, b"graceful shutdown".to_vec()), (0x00, 0, b"dg".to_vec()),]);

    // Malformed CLOSE_WEBTRANSPORT_SESSION (< 4 bytes, invalid UTF-8, > 1024-byte message)
    assert_eq!(decode_close_webtransport_session(&[0, 1, 2]), Err(H3Error::FrameError));
    assert_eq!(decode_close_webtransport_session(&[0, 0, 0, 1, 0xff, 0xfe]), Err(H3Error::FrameError));
    assert_eq!(encode_close_webtransport_session(1, &[0xff, 0xfe], &mut Vec::new()), Err(H3Error::FrameError));
    let too_long = [b'a'; MAX_WEBTRANSPORT_CLOSE_MSG_LEN + 1];
    assert_eq!(encode_close_webtransport_session(1, &too_long, &mut Vec::new()), Err(H3Error::FrameError));

    // Malformed DRAIN_WEBTRANSPORT_SESSION (non-empty payload) rejected on decode & CapsuleReader
    let mut bad_drain = Vec::new();
    encode_varint_vec(CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION, &mut bad_drain).unwrap();
    encode_varint_vec(1, &mut bad_drain).unwrap();
    bad_drain.push(0x00);
    assert_eq!(decode_capsule(&bad_drain, 64), Err(H3Error::FrameError));
    assert_eq!(CapsuleReader::new(64).feed(&bad_drain, |_| {}), Err(H3Error::FrameError));
}
