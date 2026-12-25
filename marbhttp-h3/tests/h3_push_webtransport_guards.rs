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
        self.uni.iter().filter(|(id, _)| *id == sid).flat_map(|(_, d)| d.iter().copied()).collect()
    }
    fn bidi_bytes(&self, sid: u64) -> Vec<u8> {
        self.bidi.iter().filter(|(id, _, _)| *id == sid).flat_map(|(_, d, _)| d.iter().copied()).collect()
    }
}
impl QuicTransport for MockTransport {
    type Error = ();
    fn send_uni_stream(&mut self, sid: u64, data: &[u8]) -> Result<usize, ()> {
        self.uni.push((sid, data.to_vec()));
        Ok(data.len())
    }
    fn send_bidi_stream(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
        self.bidi.push((sid, data.to_vec(), fin));
        Ok(data.len())
    }
    fn close_connection(&mut self, code: H3ErrorCode, _: &[u8]) -> Result<(), ()> {
        self.closed = Some(code);
        Ok(())
    }
    fn reset_stream(&mut self, sid: u64, code: H3ErrorCode) -> Result<(), ()> {
        self.reset.push((sid, code));
        Ok(())
    }
    fn stop_sending(&mut self, sid: u64, code: H3ErrorCode) -> Result<(), ()> {
        self.stopped.push((sid, code));
        Ok(())
    }
}

fn encode_qpack(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let (mut enc, mut out) = (QpackEncoder::new(0, true), Vec::new());
    enc.encode_field_section(headers, &mut out, None);
    out
}
fn mk_frame(f: &H3Frame<'_>) -> Vec<u8> {
    let mut wire = Vec::new();
    encode_h3_frame(f, &mut wire).unwrap();
    wire
}
fn mk_headers_frame(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    mk_frame(&H3Frame::Headers { encoded_field_section: &encode_qpack(headers) })
}
fn mk_push_promise_frame(push_id: u64, headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    mk_frame(&H3Frame::PushPromise { push_id, encoded_field_section: &encode_qpack(headers) })
}
fn mk_settings_frame(settings: &[H3Setting]) -> Vec<u8> {
    let mut wire = Vec::new();
    encode_h3_settings(settings, &mut wire).unwrap();
    wire
}

#[test]
fn push_promise_lifecycle_validation_and_error_guards() {
    let (mut client, mut server, settings) = (H3Connection::new_client_established(H3Config::new()), H3Connection::new_established(H3Config::new()), mk_settings_frame(&[]));
    client.feed_control_frame(&settings).unwrap();
    server.feed_control_frame(&settings).unwrap();
    let promised_req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"cdn.example.com"), (b":path", b"/assets/app.js")];

    assert_eq!(server.encode_push_promise(0, 0, &promised_req, &mut Vec::new(), None), Err(H3Error::IdError));
    let err = client.feed_request_frame(0, &mk_push_promise_frame(0, &promised_req), false).unwrap_err();
    assert_eq!((err, err.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));

    assert_eq!(server.encode_max_push_id(2, &mut Vec::new()), Err(H3Error::FrameUnexpected));
    let mut max_push_wire = Vec::new();
    client.encode_max_push_id(2, &mut max_push_wire).unwrap();
    assert_eq!((client.local_max_push_id(), client.encode_max_push_id(1, &mut Vec::new())), (Some(2), Err(H3Error::IdError)));
    assert_eq!((server.feed_control_frame(&max_push_wire).unwrap().0, server.peer_max_push_id()), (H3Event::MaxPushId { push_id: 2 }, Some(2)));

    let mut pp_wire = Vec::new();
    server.encode_push_promise(0, 1, &promised_req, &mut pp_wire, None).unwrap();
    for bad_pid in [1u64, 3] {
        assert_eq!(server.encode_push_promise(0, bad_pid, &promised_req, &mut Vec::new(), None), Err(H3Error::IdError));
    }

    let (ev, consumed) = client.feed_request_frame(0, &pp_wire, false).unwrap();
    let H3Event::PushPromise { stream_id, push_id, head } = ev else { panic!("expected PushPromise, got {ev:?}") };
    assert_eq!(
        (consumed, stream_id, push_id, head.method(client.header_scratch()), head.path(client.header_scratch()), head.authority(client.header_scratch())),
        (pp_wire.len(), 0, 1, b"GET".as_slice(), Some(b"/assets/app.js".as_slice()), Some(b"cdn.example.com".as_slice()))
    );

    for bad_wire in [&pp_wire[..], &mk_push_promise_frame(3, &promised_req)] {
        let e = client.feed_request_frame(0, bad_wire, false).unwrap_err();
        assert_eq!((e, e.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));
    }
    let bad_req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"cdn.example.com"), (b":path", b"/bad"), (b"connection", b"keep-alive")];
    assert_eq!(client.feed_request_frame(0, &mk_push_promise_frame(2, &bad_req), false).unwrap_err().h3_error_code(), H3ErrorCode::MessageError);
    let srv_err = server.feed_request_frame(0, &pp_wire, false).unwrap_err();
    assert_eq!((srv_err, srv_err.h3_error_code()), (H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected));
}

#[test]
fn incoming_push_uni_stream_headers_data_trailers_and_guards() {
    let (mut client, mut server, settings, mut max_wire, mut push_wire) =
        (H3Connection::new_client_established(H3Config::new()), H3Connection::new_established(H3Config::new()), mk_settings_frame(&[]), Vec::new(), Vec::new());
    client.feed_control_frame(&settings).unwrap();
    server.feed_control_frame(&settings).unwrap();
    client.encode_max_push_id(4, &mut max_wire).unwrap();
    server.feed_control_frame(&max_wire).unwrap();

    server.encode_push_stream_header(2, &mut push_wire).unwrap();
    assert_eq!(
        (server.encode_push_stream_header(2, &mut Vec::new()), server.encode_push_stream_header(5, &mut Vec::new()), server.open_uni_stream(2, &push_wire)),
        (Err(H3Error::IdError), Err(H3Error::IdError), Err(H3Error::StreamCreationError))
    );

    push_wire.extend_from_slice(&mk_headers_frame(&[(b":status", b"103")]));
    push_wire.extend_from_slice(&mk_headers_frame(&[(b":status", b"200"), (b"content-length", b"5"), (b"content-type", b"text/plain")]));
    push_wire.extend_from_slice(&mk_frame(&H3Frame::Data { payload: b"hello" }));
    push_wire.extend_from_slice(&mk_headers_frame(&[(b"x-digest", b"sha256=ok")]));

    let (mut cdrv, mut ctr, mut events) = (H3TransportDriver::new(client), MockTransport::default(), Vec::new());
    for (idx, chunk) in push_wire.chunks(1).enumerate() {
        cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 7, data: chunk, fin: idx + 1 == push_wire.len() }, |ev, _| match ev {
            H3Event::PushHeaders { stream_id, push_id, head, fin } => events.push((stream_id, push_id, "headers", head.status, Vec::new(), fin)),
            H3Event::PushData { stream_id, push_id, data, fin } => events.push((stream_id, push_id, "data", 0, data.to_vec(), fin)),
            H3Event::PushTrailers { stream_id, push_id } => events.push((stream_id, push_id, "trailers", 0, Vec::new(), false)),
            other => panic!("unexpected event on push stream: {other:?}"),
        })
        .unwrap();
    }
    assert_eq!(events.len(), 4);
    assert_eq!((events[0].0, events[0].1, events[0].2, events[0].3, events[1].3), (7, 2, "headers", 103, 200));
    assert_eq!((events[2].2, events[2].4.as_slice(), events[3].2), ("data", b"hello".as_slice(), "trailers"));

    for (sid, pid) in [(11u64, 2u64), (15, 5)] {
        let mut w = Vec::new();
        UniStreamType::Push.encode(&mut w).unwrap();
        encode_varint_vec(pid, &mut w).unwrap();
        let err = cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: sid, data: &w, fin: false }, |_, _| {}).unwrap_err();
        assert_eq!((err, err.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));
    }
}

#[test]
fn transport_driver_outbound_push_apis_and_cancel_push_guards() {
    let (mut cdrv, mut sdrv, mut ctr, mut str_tr) =
        (H3TransportDriver::new(H3Connection::new_client_established(H3Config::new())), H3TransportDriver::new(H3Connection::new_established(H3Config::new())), MockTransport::default(), MockTransport::default());
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 2, data: &ctr.uni_bytes(2), fin: false }, |_, _| {}).unwrap();
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 3, data: &str_tr.uni_bytes(3), fin: false }, |_, _| {}).unwrap();

    let ctrl_before = ctr.uni_bytes(2).len();
    cdrv.send_max_push_id(&mut ctr, 3).unwrap();
    cdrv.send_cancel_push(&mut ctr, 2).unwrap();
    assert_eq!(cdrv.send_cancel_push(&mut ctr, 4), Err(H3Error::IdError));

    let mut ctrl_evs = Vec::new();
    sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 2, data: &ctr.uni_bytes(2)[ctrl_before..], fin: false }, |ev, _| match ev {
        H3Event::MaxPushId { push_id } => ctrl_evs.push(("max", push_id)),
        H3Event::CancelPush { push_id } => ctrl_evs.push(("cancel", push_id)),
        other => panic!("unexpected control event: {other:?}"),
    })
    .unwrap();
    assert_eq!(ctrl_evs, vec![("max", 3), ("cancel", 2)]);

    let promised_req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"push.example.com"), (b":path", b"/style.css")];
    assert_eq!((sdrv.send_push_promise(&mut str_tr, 0, 2, &promised_req), sdrv.open_push_stream(&mut str_tr, 7, 2)), (Err(H3Error::IdError), Err(H3Error::IdError)));
    sdrv.send_push_promise(&mut str_tr, 0, 1, &promised_req).unwrap();
    sdrv.open_push_stream(&mut str_tr, 7, 1).unwrap();
    assert_eq!(sdrv.open_push_stream(&mut str_tr, 6, 0), Err(H3Error::IdError));

    let mut got_pp = None;
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &str_tr.bidi_bytes(0), fin: false }, |ev, _| {
        if let H3Event::PushPromise { stream_id, push_id, .. } = ev {
            got_pp = Some((stream_id, push_id));
        }
    })
    .unwrap();
    assert_eq!(got_pp, Some((0, 1)));

    let (mut init_cli, mut init_srv) = (H3Connection::new_client(H3Config::new()), H3Connection::new(H3Config::new()));
    assert_eq!((init_cli.encode_max_push_id(1, &mut Vec::new()), init_srv.encode_push_stream_header(0, &mut Vec::new())), (Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState)));
}

#[test]
fn webtransport_settings_negotiation_and_zero_rtt_guards() {
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(4);
    let (srv, mut cli, mut srv_ctrl) = (H3Connection::new_established(cfg), H3Connection::new_client_established(cfg), Vec::new());
    assert!(srv.local_enable_webtransport() && srv.local_webtransport_max_sessions() == 4 && !srv.webtransport_enabled());

    srv.encode_local_control_stream(&mut srv_ctrl).unwrap();
    let (ty, n0) = cli.open_uni_stream(3, &srv_ctrl).unwrap();
    let (H3Event::Settings(ps), _) = cli.feed_control_frame(&srv_ctrl[n0..]).unwrap() else { panic!("expected Settings") };
    assert_eq!((ty, ps.enable_connect_protocol, ps.h3_datagram, ps.enable_webtransport, ps.webtransport_max_sessions), (UniStreamType::Control, true, true, true, 4));
    assert_eq!((cli.peer_enable_webtransport(), cli.webtransport_enabled(), cli.peer_webtransport_max_sessions()), (true, true, 4));

    assert_eq!(encode_h3_settings(&[H3Setting { id: H3SettingId::EnableWebTransport, value: 2 }], &mut Vec::new()), Err(H3Error::SettingsError));
    let (mut bad_wire, mut bad_payload) = (Vec::new(), Vec::new());
    encode_varint_vec(H3SettingId::EnableWebTransport.as_u64(), &mut bad_payload).unwrap();
    encode_varint_vec(2, &mut bad_payload).unwrap();
    encode_varint_vec(H3FrameType::Settings.as_u64(), &mut bad_wire).unwrap();
    encode_varint_vec(bad_payload.len() as u64, &mut bad_wire).unwrap();
    bad_wire.extend_from_slice(&bad_payload);
    let mut c2 = H3Connection::new_client_established(cfg);
    assert_eq!(c2.feed_control_frame(&bad_wire), Err(H3Error::SettingsError));
    assert_eq!(
        c2.feed_control_frame(&mk_settings_frame(&[H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 2 }, H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 4 }])),
        Err(H3Error::SettingsError)
    );

    let mut zcli = H3Connection::new_client_established(cfg);
    zcli.restore_zero_rtt_settings(PeerSettings::new().with_enable_webtransport(true).with_webtransport_max_sessions(4)).unwrap();
    assert_eq!(zcli.feed_control_frame(&mk_settings_frame(&[H3Setting { id: H3SettingId::EnableWebTransport, value: 1 }, H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 2 }])), Err(H3Error::SettingsError));
}

#[test]
fn webtransport_uni_and_bidi_stream_framing_and_session_routing() {
    assert_eq!((UNI_STREAM_WEBTRANSPORT, BIDI_STREAM_WEBTRANSPORT), (0x54, 0x41));
    let (mut uni_hdr, mut bidi_hdr) = (Vec::new(), Vec::new());
    encode_webtransport_uni_header(0, &mut uni_hdr).unwrap();
    encode_webtransport_bidi_header(12, &mut bidi_hdr).unwrap();
    assert_eq!((decode_webtransport_uni_header(&uni_hdr).unwrap(), decode_webtransport_bidi_header(&bidi_hdr).unwrap()), ((0, uni_hdr.len()), (12, bidi_hdr.len())));
    assert_eq!((encode_webtransport_uni_header(1, &mut Vec::new()), encode_webtransport_bidi_header(2, &mut Vec::new())), (Err(H3Error::IdError), Err(H3Error::IdError)));
    assert_eq!((decode_webtransport_uni_header(&bidi_hdr), decode_webtransport_bidi_header(&uni_hdr)), (Err(H3Error::StreamCreationError), Err(H3Error::FrameUnexpected)));

    let wt_cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_webtransport_max_sessions(1);
    let (mut sdrv, mut str_tr) = (H3TransportDriver::new(H3Connection::new_established(wt_cfg)), MockTransport::default());
    let wt_connect = mk_headers_frame(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example.com"), (b":path", b"/echo")]);
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &wt_connect, fin: false }, |_, _| {}).unwrap();
    assert_eq!((sdrv.connection().is_webtransport_session(0), sdrv.connection().active_webtransport_session_count()), (true, 1));
    assert_eq!(sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 4, data: &wt_connect, fin: false }, |_, _| {}), Err(H3Error::MaxConcurrentStreamsExceeded));

    let (mut wt_uni, mut rx_uni) = (Vec::new(), Vec::new());
    encode_webtransport_uni_header(0, &mut wt_uni).unwrap();
    wt_uni.extend_from_slice(b"wt-uni-msg");
    for (i, b) in wt_uni.chunks(1).enumerate() {
        sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 6, data: b, fin: i + 1 == wt_uni.len() }, |ev, _| {
            if let H3Event::WebTransportUniData { stream_id, session_id, data, fin } = ev {
                rx_uni.push((stream_id, session_id, data.to_vec(), fin));
            }
        })
        .unwrap();
    }
    assert_eq!(rx_uni.iter().flat_map(|e| e.2.iter().copied()).collect::<Vec<_>>(), b"wt-uni-msg");
    assert!(rx_uni.iter().all(|e| e.0 == 6 && e.1 == 0) && rx_uni.last().unwrap().3);

    let (mut wt_bidi, mut rx_bidi) = (Vec::new(), Vec::new());
    encode_webtransport_bidi_header(0, &mut wt_bidi).unwrap();
    wt_bidi.extend_from_slice(b"wt-bidi-msg");
    for (i, b) in wt_bidi.chunks(2).enumerate() {
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 8, data: b, fin: (i + 1) * 2 >= wt_bidi.len() }, |ev, _| {
            if let H3Event::WebTransportBidiData { stream_id, session_id, data, fin } = ev {
                rx_bidi.push((stream_id, session_id, data.to_vec(), fin));
            }
        })
        .unwrap();
    }
    assert_eq!(rx_bidi.iter().flat_map(|e| e.2.iter().copied()).collect::<Vec<_>>(), b"wt-bidi-msg");
    assert!(rx_bidi.iter().all(|e| e.0 == 8 && e.1 == 0) && rx_bidi.last().unwrap().3);

    let (mut bad_uni, mut bad_bidi) = (Vec::new(), Vec::new());
    encode_webtransport_uni_header(4, &mut bad_uni).unwrap();
    encode_webtransport_bidi_header(4, &mut bad_bidi).unwrap();
    assert_eq!(sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 10, data: &bad_uni, fin: false }, |_, _| {}), Err(H3Error::IdError));
    assert_eq!(sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 12, data: &bad_bidi, fin: false }, |_, _| {}), Err(H3Error::IdError));

    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &[], fin: true }, |_, _| {}).unwrap();
    assert_eq!((sdrv.connection().is_webtransport_session(0), sdrv.connection().active_webtransport_session_count()), (false, 0));
}

#[test]
fn webtransport_session_capsules_codec_streaming_and_bounds() {
    assert_eq!((CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION, CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION), (0x2843, 0x78ae));
    let mut wire = Vec::new();
    encode_drain_webtransport_session(&mut wire).unwrap();
    encode_close_webtransport_session(42, b"graceful shutdown", &mut wire).unwrap();
    encode_capsule(&Capsule::Datagram { payload: b"dg" }, &mut wire).unwrap();

    let (c0, n0) = decode_capsule(&wire, 2048).unwrap();
    let (c1, n1) = decode_capsule(&wire[n0..], 2048).unwrap();
    let (c2, n2) = decode_capsule(&wire[n0 + n1..], 2048).unwrap();
    assert_eq!((c0, c1, c2, n0 + n1 + n2), (Capsule::DrainWebTransportSession, Capsule::CloseWebTransportSession { error_code: 42, message: b"graceful shutdown" }, Capsule::Datagram { payload: b"dg" }, wire.len()));

    let (mut reader, mut decoded) = (CapsuleReader::new(2048), Vec::new());
    for b in wire.chunks(1) {
        reader
            .feed(b, |cap| match cap {
                Capsule::DrainWebTransportSession => decoded.push((0x78ae, 0u32, Vec::new())),
                Capsule::CloseWebTransportSession { error_code, message } => decoded.push((0x2843, error_code, message.to_vec())),
                Capsule::Datagram { payload } => decoded.push((0x00, 0, payload.to_vec())),
                Capsule::Unknown { capsule_type, value } => decoded.push((capsule_type, 0, value.to_vec())),
            })
            .unwrap();
    }
    reader.finish().unwrap();
    assert_eq!(decoded, vec![(0x78ae, 0, Vec::new()), (0x2843, 42, b"graceful shutdown".to_vec()), (0x00, 0, b"dg".to_vec())]);

    assert_eq!((decode_close_webtransport_session(&[0, 1, 2]), decode_close_webtransport_session(&[0, 0, 0, 1, 0xff, 0xfe])), (Err(H3Error::FrameError), Err(H3Error::FrameError)));
    assert_eq!(
        (encode_close_webtransport_session(1, &[0xff, 0xfe], &mut Vec::new()), encode_close_webtransport_session(1, &[b'a'; MAX_WEBTRANSPORT_CLOSE_MSG_LEN + 1], &mut Vec::new())),
        (Err(H3Error::FrameError), Err(H3Error::FrameError))
    );

    let mut bad_drain = Vec::new();
    encode_varint_vec(CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION, &mut bad_drain).unwrap();
    encode_varint_vec(1, &mut bad_drain).unwrap();
    bad_drain.push(0x00);
    assert_eq!((decode_capsule(&bad_drain, 64), CapsuleReader::new(64).feed(&bad_drain, |_| {})), (Err(H3Error::FrameError), Err(H3Error::FrameError)));
}
