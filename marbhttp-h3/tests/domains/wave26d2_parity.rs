use crate::{bidi, common::MockTransport, frame::mk_frame, settings::mk_settings, uni::mk_uni};
use marbhttp_h3::*;

fn setup_wt_pair(max_sessions: u64) -> (H3TransportDriver, MockTransport, H3TransportDriver, MockTransport) {
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(max_sessions);
    let (mut cdrv, mut ctr) = (H3TransportDriver::new(H3Connection::new_client_established(cfg)), MockTransport::default());
    let (mut sdrv, mut str_tr) = (H3TransportDriver::new(H3Connection::new_established(cfg)), MockTransport::default());
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 2, data: &ctr.uni[0].1, fin: false }, |_, _| {}).unwrap();
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 3, data: &str_tr.uni[0].1, fin: false }, |_, _| {}).unwrap();
    let wt_req: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example.com"), (b":path", b"/wt")];
    cdrv.send_request(&mut ctr, 0, wt_req, None, false).unwrap();
    let (req_wire, _) = bidi::bidi_stream(&ctr.bidi, 0);
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req_wire, fin: false }, |_, _| {}).unwrap();
    sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200")], None, false).unwrap();
    let (resp_wire, _) = bidi::bidi_stream(&str_tr.bidi, 0);
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &resp_wire, fin: false }, |_, _| {}).unwrap();
    assert!(sdrv.connection().is_webtransport_session(0));
    assert!(cdrv.connection().is_webtransport_session(0));
    ctr.bidi.clear();
    ctr.uni.clear();
    str_tr.bidi.clear();
    str_tr.uni.clear();
    (cdrv, ctr, sdrv, str_tr)
}

fn attach_wt_children(cdrv: &mut H3TransportDriver, ctr: &mut MockTransport, sdrv: &mut H3TransportDriver, str_tr: &mut MockTransport, session_id: u64) {
    // 1. Client-opened WT uni stream (id 6) -> server inbound WT uni
    cdrv.open_webtransport_uni_stream(ctr, 6, session_id).unwrap();
    cdrv.send_webtransport_uni_data(ctr, 6, b"c-uni", false).unwrap();
    let c_uni: Vec<u8> = ctr.uni.iter().filter(|(id, _)| *id == 6).flat_map(|(_, d)| d.iter().copied()).collect();
    sdrv.process_event(str_tr, TransportEvent::UniStreamData { stream_id: 6, data: &c_uni, fin: false }, |_, _| {}).unwrap();

    // 2. Server-opened WT uni stream (id 7) -> client inbound WT uni
    sdrv.open_webtransport_uni_stream(str_tr, 7, session_id).unwrap();
    sdrv.send_webtransport_uni_data(str_tr, 7, b"s-uni", false).unwrap();
    let s_uni: Vec<u8> = str_tr.uni.iter().filter(|(id, _)| *id == 7).flat_map(|(_, d)| d.iter().copied()).collect();
    cdrv.process_event(ctr, TransportEvent::UniStreamData { stream_id: 7, data: &s_uni, fin: false }, |_, _| {}).unwrap();

    // 3. Client-opened WT bidi stream (id 4) -> server inbound WT bidi
    cdrv.open_webtransport_bidi_stream(ctr, 4, session_id).unwrap();
    cdrv.send_webtransport_bidi_data(ctr, 4, b"c-bidi", false).unwrap();
    let (c_bidi, _) = bidi::bidi_stream(&ctr.bidi, 4);
    sdrv.process_event(str_tr, TransportEvent::BidiStreamData { stream_id: 4, data: &c_bidi, fin: false }, |_, _| {}).unwrap();

    // 4. Server-opened WT bidi stream (id 1) -> client inbound WT bidi
    sdrv.open_webtransport_bidi_stream(str_tr, 1, session_id).unwrap();
    sdrv.send_webtransport_bidi_data(str_tr, 1, b"s-bidi", false).unwrap();
    let (s_bidi, _) = bidi::bidi_stream(&str_tr.bidi, 1);
    cdrv.process_event(ctr, TransportEvent::BidiStreamData { stream_id: 1, data: &s_bidi, fin: false }, |_, _| {}).unwrap();

    ctr.resets.clear();
    ctr.stopped.clear();
    str_tr.resets.clear();
    str_tr.stopped.clear();
}

#[test]
fn qpack_blocked_push_promise_conn_and_driver() {
    // 1. Direct H3Connection: blocked PUSH_PROMISE followed by blocked Response HEADERS on stream 0 (FIFO).
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4);
    let mut client = H3Connection::new_client_established(cfg);
    client.feed_control_frame(&mk_settings(&[])).unwrap();
    client.encode_max_push_id(8, &mut Vec::new()).unwrap();

    let mut enc = QpackEncoder::new(4096, true);
    let (mut es, mut pp_fs, mut resp_fs) = (Vec::new(), Vec::new(), Vec::new());
    let promised: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cdn.blocked.test"), (b":path", b"/style.css"), (b"x-push-tag", b"v42")];
    let resp_hdrs: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"x-resp-tag", b"ok99")];
    enc.encode_field_section(promised, &mut pp_fs, Some(&mut es));
    enc.encode_field_section(resp_hdrs, &mut resp_fs, Some(&mut es));

    let pp_wire = mk_frame(&H3Frame::PushPromise { push_id: 0, encoded_field_section: &pp_fs });
    let resp_wire = mk_frame(&H3Frame::Headers { encoded_field_section: &resp_fs });

    let (ev1, _) = client.feed_response_frame(0, &pp_wire, false).unwrap();
    assert!(matches!(ev1, H3Event::HeadersBlocked { stream_id: 0 }));
    assert!(client.is_stream_blocked(0));

    let (ev2, _) = client.feed_response_frame(0, &resp_wire, true).unwrap();
    assert!(matches!(ev2, H3Event::HeadersBlocked { stream_id: 0 }));

    // Deliver encoder stream -> PushPromise unblocks first, then Response.
    client.feed_qpack_encoder_stream(&es).unwrap();
    let u1 = client.poll_unblocked().unwrap().unwrap();
    match u1 {
        H3Event::PushPromise { stream_id: 0, push_id: 0, head } => {
            assert_eq!(head.path(client.header_scratch()), Some(b"/style.css".as_slice()));
            assert!(client.header_scratch().iter().any(|(k, v)| k == b"x-push-tag" && v == b"v42"));
        }
        other => panic!("expected PushPromise, got {other:?}"),
    }
    let u2 = client.poll_unblocked().unwrap().unwrap();
    assert!(matches!(u2, H3Event::Response { stream_id: 0, head, fin: true } if head.status == 200));
    assert!(client.poll_unblocked().is_none());
    assert!(!client.is_stream_blocked(0));
    assert!(!client.take_decoder_stream_bytes().is_empty());

    // 2. max_blocked_streams = 0 rejects dynamic PUSH_PROMISE.
    let mut no_blk = H3Connection::new_client_established(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(0));
    no_blk.feed_control_frame(&mk_settings(&[])).unwrap();
    no_blk.encode_max_push_id(4, &mut Vec::new()).unwrap();
    assert_eq!(no_blk.feed_response_frame(0, &pp_wire, false), Err(H3Error::QpackBlockedStreamLimit));

    // 3. H3TransportDriver end-to-end: blocked PUSH_PROMISE + Response + DATA unblocked by encoder uni stream.
    let (mut cdrv, mut ctr) = (H3TransportDriver::new(H3Connection::new_client_established(cfg)), MockTransport::default());
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    cdrv.set_local_qpack_decoder_stream(10);
    cdrv.send_max_push_id(&mut ctr, 8).unwrap();
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 3, data: &mk_uni(UniStreamType::Control, &mk_settings(&[])), fin: false }, |_, _| {}).unwrap();

    let mut combined = Vec::new();
    combined.extend_from_slice(&pp_wire);
    combined.extend_from_slice(&resp_wire);
    combined.extend_from_slice(&mk_frame(&H3Frame::Data { payload: b"body-ok" }));

    let mut order = Vec::new();
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &combined, fin: true }, |ev, _| match ev {
        H3Event::HeadersBlocked { stream_id: 0 } => order.push("blocked"),
        other => panic!("unexpected event before encoder stream: {other:?}"),
    })
    .unwrap();
    assert_eq!(order, vec!["blocked"]);

    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 7, data: &mk_uni(UniStreamType::QpackEncoder, &es), fin: false }, |ev, _| match ev {
        H3Event::PushPromise { stream_id: 0, push_id: 0, .. } => order.push("pp"),
        H3Event::Response { stream_id: 0, head, fin: false } if head.status == 200 => order.push("resp"),
        H3Event::Data { stream_id: 0, data: b"body-ok", fin: true } => order.push("data"),
        other => panic!("unexpected event on unblock: {other:?}"),
    })
    .unwrap();
    assert_eq!(order, vec!["blocked", "pp", "resp", "data"]);
    assert!(ctr.uni.iter().any(|(id, _)| *id == 10), "expected QPACK SectionAck on local decoder stream");
}

#[test]
fn qpack_blocked_push_stream_conn_and_driver() {
    let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4);

    // 1. Direct H3Connection: blocked push headers, then DATA, then blocked push trailers.
    let mut client = H3Connection::new_client_established(cfg);
    client.feed_control_frame(&mk_settings(&[])).unwrap();
    client.encode_max_push_id(8, &mut Vec::new()).unwrap();
    let (_, pp_static) = {
        let mut e = QpackEncoder::new(0, true);
        let mut fs = Vec::new();
        e.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cdn.test"), (b":path", b"/a.js")], &mut fs, None);
        (Vec::<u8>::new(), fs)
    };
    client.feed_response_frame(0, &mk_frame(&H3Frame::PushPromise { push_id: 0, encoded_field_section: &pp_static }), false).unwrap();

    let mut push_preamble = Vec::new();
    encode_varint_vec(0, &mut push_preamble).unwrap();
    assert_eq!(client.bind_push_stream(15, &push_preamble).unwrap(), (0, push_preamble.len()));

    let mut enc = QpackEncoder::new(4096, true);
    let (mut es1, mut hdr_fs) = (Vec::new(), Vec::new());
    enc.encode_field_section(&[(b":status", b"200"), (b"x-push-hdr", b"dyn-val")], &mut hdr_fs, Some(&mut es1));
    let (mut es2, mut trl_fs) = (Vec::new(), Vec::new());
    enc.encode_field_section(&[(b"x-push-trailer", b"done")], &mut trl_fs, Some(&mut es2));

    let hdr_wire = mk_frame(&H3Frame::Headers { encoded_field_section: &hdr_fs });
    let (ev, _) = client.feed_push_frame(15, &hdr_wire, false).unwrap();
    assert!(matches!(ev, H3Event::HeadersBlocked { stream_id: 15 }));
    assert!(client.is_stream_blocked(15));

    client.feed_qpack_encoder_stream(&es1).unwrap();
    match client.poll_unblocked().unwrap().unwrap() {
        H3Event::PushHeaders { stream_id: 15, push_id: 0, head, fin: false } => {
            assert_eq!(head.status, 200);
            assert!(client.header_scratch().iter().any(|(k, v)| k == b"x-push-hdr" && v == b"dyn-val"));
        }
        other => panic!("expected PushHeaders, got {other:?}"),
    }

    let data_wire = mk_frame(&H3Frame::Data { payload: b"js-body" });
    let (ev_d, _) = client.feed_push_frame(15, &data_wire, false).unwrap();
    assert!(matches!(ev_d, H3Event::PushData { stream_id: 15, push_id: 0, data: b"js-body", fin: false }));

    let trl_wire = mk_frame(&H3Frame::Headers { encoded_field_section: &trl_fs });
    let (ev_t, _) = client.feed_push_frame(15, &trl_wire, true).unwrap();
    assert!(matches!(ev_t, H3Event::HeadersBlocked { stream_id: 15 }));
    client.feed_qpack_encoder_stream(&es2).unwrap();
    assert!(matches!(client.poll_unblocked().unwrap().unwrap(), H3Event::PushTrailers { stream_id: 15, push_id: 0 }));
    client.encode_goaway(1, &mut Vec::new()).unwrap();
    assert!(client.is_drained());

    // 2. H3TransportDriver: blocked push stream with 103 + 200 + DATA + trailers all buffered until encoder stream arrives.
    let (mut cdrv, mut ctr) = (H3TransportDriver::new(H3Connection::new_client_established(cfg)), MockTransport::default());
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    cdrv.set_local_qpack_decoder_stream(10);
    cdrv.send_max_push_id(&mut ctr, 8).unwrap();
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 3, data: &mk_uni(UniStreamType::Control, &mk_settings(&[])), fin: false }, |_, _| {}).unwrap();
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &mk_frame(&H3Frame::PushPromise { push_id: 1, encoded_field_section: &pp_static }), fin: false }, |_, _| {}).unwrap();

    let mut enc_drv = QpackEncoder::new(4096, true);
    let (mut es_all, mut h103, mut h200, mut trl) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    enc_drv.encode_field_section(&[(b":status", b"103"), (b"link", b"</x.css>; rel=preload")], &mut h103, Some(&mut es_all));
    enc_drv.encode_field_section(&[(b":status", b"200"), (b"x-cdn", b"edge-1")], &mut h200, Some(&mut es_all));
    enc_drv.encode_field_section(&[(b"x-digest", b"sha256")], &mut trl, Some(&mut es_all));

    let mut push_wire = Vec::new();
    UniStreamType::Push.encode(&mut push_wire).unwrap();
    encode_varint_vec(1, &mut push_wire).unwrap();
    push_wire.extend_from_slice(&mk_frame(&H3Frame::Headers { encoded_field_section: &h103 }));
    push_wire.extend_from_slice(&mk_frame(&H3Frame::Headers { encoded_field_section: &h200 }));
    push_wire.extend_from_slice(&mk_frame(&H3Frame::Data { payload: b"hello push" }));
    push_wire.extend_from_slice(&mk_frame(&H3Frame::Headers { encoded_field_section: &trl }));

    let mut events = Vec::new();
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 19, data: &push_wire, fin: true }, |ev, _| match ev {
        H3Event::HeadersBlocked { stream_id: 19 } => events.push("blocked"),
        other => panic!("unexpected event while push stream blocked: {other:?}"),
    })
    .unwrap();
    assert_eq!(events, vec!["blocked"]);

    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 7, data: &mk_uni(UniStreamType::QpackEncoder, &es_all), fin: false }, |ev, _| match ev {
        H3Event::PushHeaders { stream_id: 19, push_id: 1, head, fin: false } if head.status == 103 => events.push("103"),
        H3Event::PushHeaders { stream_id: 19, push_id: 1, head, fin: false } if head.status == 200 => events.push("200"),
        H3Event::PushData { stream_id: 19, push_id: 1, data: b"hello push", fin: false } => events.push("data"),
        H3Event::PushTrailers { stream_id: 19, push_id: 1 } => events.push("trailers"),
        other => panic!("unexpected push resume event: {other:?}"),
    })
    .unwrap();
    assert_eq!(events, vec!["blocked", "103", "200", "data", "trailers"]);

    // 3. Cancellation (UniStreamClosed) on a blocked push stream cleans up state and drains cleanly.
    let (mut es_c, mut fs_c) = (Vec::new(), Vec::new());
    enc_drv.encode_field_section(&[(b":status", b"200"), (b"x-cancel", b"yes")], &mut fs_c, Some(&mut es_c));
    assert!(!es_c.is_empty());
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &mk_frame(&H3Frame::PushPromise { push_id: 2, encoded_field_section: &pp_static }), fin: false }, |_, _| {}).unwrap();
    let mut push2 = Vec::new();
    UniStreamType::Push.encode(&mut push2).unwrap();
    encode_varint_vec(2, &mut push2).unwrap();
    push2.extend_from_slice(&mk_frame(&H3Frame::Headers { encoded_field_section: &fs_c }));
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 23, data: &push2, fin: false }, |_, _| {}).unwrap();
    assert!(cdrv.connection().is_stream_blocked(23));
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamClosed { stream_id: 23 }, |_, _| {}).unwrap();
    assert!(!cdrv.connection().is_stream_blocked(23));
    cdrv.send_goaway(&mut ctr, 3).unwrap();
    assert!(cdrv.connection().is_drained());
}

#[test]
fn wt_session_close_cleanup_all_four_paths() {
    let gone = H3ErrorCode::Unknown(WT_SESSION_GONE);

    // Path 1a: Local close via driver.close_webtransport_session
    {
        let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_wt_pair(4);
        attach_wt_children(&mut cdrv, &mut ctr, &mut sdrv, &mut str_tr, 0);
        sdrv.close_webtransport_session(&mut str_tr, 0);
        // Server had: inbound uni 6 (stop_sending), outbound uni 7 (reset), inbound bidi 4 (reset+stop), outbound bidi 1 (reset+stop).
        assert!(str_tr.stopped.contains(&(6, gone)));
        assert!(str_tr.resets.contains(&(7, gone)));
        assert!(str_tr.resets.contains(&(4, gone)) && str_tr.stopped.contains(&(4, gone)));
        assert!(str_tr.resets.contains(&(1, gone)) && str_tr.stopped.contains(&(1, gone)));
        assert!(!sdrv.connection().is_webtransport_session(0));
        // Orphaned child data on uni 6 and bidi 4 is ignored without killing connection.
        let mut saw_orphan_ev = false;
        sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 6, data: b"orphan-uni", fin: true }, |_, _| saw_orphan_ev = true).unwrap();
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 4, data: b"orphan-bidi", fin: true }, |_, _| saw_orphan_ev = true).unwrap();
        assert!(!saw_orphan_ev);
        // Close session stream & GOAWAY -> is_drained() == true.
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &[], fin: true }, |_, _| {}).unwrap();
        sdrv.send_goaway(&mut str_tr, 4).unwrap();
        assert!(sdrv.connection().is_drained());
    }

    // Path 1b: Local close via send_capsule(CloseWebTransportSession)
    {
        let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_wt_pair(4);
        attach_wt_children(&mut cdrv, &mut ctr, &mut sdrv, &mut str_tr, 0);
        cdrv.send_capsule(&mut ctr, 0, &Capsule::CloseWebTransportSession { error_code: 7, message: b"bye" }, true).unwrap();
        assert!(ctr.resets.contains(&(6, gone)));
        assert!(ctr.stopped.contains(&(7, gone)));
        assert!(ctr.resets.contains(&(4, gone)) && ctr.stopped.contains(&(4, gone)));
        assert!(ctr.resets.contains(&(1, gone)) && ctr.stopped.contains(&(1, gone)));
        assert!(!cdrv.connection().is_webtransport_session(0));

        // Path 2: Remote CLOSE_WEBTRANSPORT_SESSION capsule delivered to server
        let (close_wire, close_fin) = bidi::bidi_stream(&ctr.bidi, 0);
        let mut saw_close = None;
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &close_wire, fin: close_fin }, |ev, _| {
            if let H3Event::WebTransportSessionClose { session_id, error_code, message } = ev {
                saw_close = Some((session_id, error_code, message.to_vec()));
            }
        })
        .unwrap();
        assert_eq!(saw_close, Some((0, 7, b"bye".to_vec())));
        assert!(str_tr.stopped.contains(&(6, gone)));
        assert!(str_tr.resets.contains(&(7, gone)));
        assert!(str_tr.resets.contains(&(4, gone)) && str_tr.stopped.contains(&(4, gone)));
        assert!(str_tr.resets.contains(&(1, gone)) && str_tr.stopped.contains(&(1, gone)));
        sdrv.send_goaway(&mut str_tr, 4).unwrap();
        assert!(sdrv.connection().is_drained());
    }

    // Path 3: Session stream FIN
    {
        let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_wt_pair(4);
        attach_wt_children(&mut cdrv, &mut ctr, &mut sdrv, &mut str_tr, 0);
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &[], fin: true }, |_, _| {}).unwrap();
        assert!(!sdrv.connection().is_webtransport_session(0));
        assert!(str_tr.stopped.contains(&(6, gone)));
        assert!(str_tr.resets.contains(&(7, gone)));
        assert!(str_tr.resets.contains(&(4, gone)) && str_tr.stopped.contains(&(4, gone)));
        assert!(str_tr.resets.contains(&(1, gone)) && str_tr.stopped.contains(&(1, gone)));
        sdrv.send_goaway(&mut str_tr, 4).unwrap();
        assert!(sdrv.connection().is_drained());
    }

    // Path 4a: Session stream BidiStreamReset
    {
        let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_wt_pair(4);
        attach_wt_children(&mut cdrv, &mut ctr, &mut sdrv, &mut str_tr, 0);
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamReset { stream_id: 0, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}).unwrap();
        assert!(!sdrv.connection().is_webtransport_session(0));
        assert!(str_tr.stopped.contains(&(6, gone)));
        assert!(str_tr.resets.contains(&(7, gone)));
        assert!(str_tr.resets.contains(&(4, gone)) && str_tr.stopped.contains(&(4, gone)));
        assert!(str_tr.resets.contains(&(1, gone)) && str_tr.stopped.contains(&(1, gone)));
        sdrv.send_goaway(&mut str_tr, 4).unwrap();
        assert!(sdrv.connection().is_drained());
    }

    // Path 4b: Session stream BidiStreamStopSending
    {
        let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_wt_pair(4);
        attach_wt_children(&mut cdrv, &mut ctr, &mut sdrv, &mut str_tr, 0);
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamStopSending { stream_id: 0, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}).unwrap();
        assert!(!sdrv.connection().is_webtransport_session(0));
        assert!(str_tr.stopped.contains(&(6, gone)));
        assert!(str_tr.resets.contains(&(7, gone)));
        assert!(str_tr.resets.contains(&(4, gone)) && str_tr.stopped.contains(&(4, gone)));
        assert!(str_tr.resets.contains(&(1, gone)) && str_tr.stopped.contains(&(1, gone)));
    }
}

#[test]
fn wt_locally_opened_bidi_replies_and_child_resets() {
    let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_wt_pair(4);

    // 1. Client opens WT bidi stream 4, sends initial bytes without FIN, server replies, both half-close cleanly.
    cdrv.open_webtransport_bidi_stream(&mut ctr, 4, 0).unwrap();
    cdrv.send_webtransport_bidi_data(&mut ctr, 4, b"ping", false).unwrap();
    let (wire_c, _) = bidi::bidi_stream(&ctr.bidi, 4);
    let mut got_s = Vec::new();
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 4, data: &wire_c, fin: false }, |ev, _| {
        if let H3Event::WebTransportBidiData { session_id: 0, stream_id: 4, data, fin: false } = ev {
            got_s.extend_from_slice(data);
        }
    })
    .unwrap();
    assert_eq!(got_s, b"ping");

    sdrv.send_webtransport_bidi_data(&mut str_tr, 4, b"pong", true).unwrap();
    let (wire_s, fin_s) = bidi::bidi_stream(&str_tr.bidi, 4);
    assert!(fin_s);
    let mut got_c = (Vec::new(), false);
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 4, data: &wire_s, fin: true }, |ev, _| {
        if let H3Event::WebTransportBidiData { session_id: 0, stream_id: 4, data, fin } = ev {
            got_c.0.extend_from_slice(data);
            got_c.1 |= fin;
        }
    })
    .unwrap();
    assert_eq!(got_c, (b"pong".to_vec(), true));
    // Client finishes its outbound half -> stream 4 is fully closed and no longer tracked.
    cdrv.send_webtransport_bidi_data(&mut ctr, 4, b"", true).unwrap();
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 4, data: &[], fin: true }, |_, _| {}).unwrap();

    // 2. Server opens WT bidi stream 1, client replies, then child is reset -> session close does not double-reset it.
    sdrv.open_webtransport_bidi_stream(&mut str_tr, 1, 0).unwrap();
    sdrv.send_webtransport_bidi_data(&mut str_tr, 1, b"hello-cli", false).unwrap();
    let (wire_s1, _) = bidi::bidi_stream(&str_tr.bidi, 1);
    let mut got_c1 = Vec::new();
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 1, data: &wire_s1, fin: false }, |ev, _| {
        if let H3Event::WebTransportBidiData { session_id: 0, stream_id: 1, data, fin: false } = ev {
            got_c1.extend_from_slice(data);
        }
    })
    .unwrap();
    assert_eq!(got_c1, b"hello-cli");

    cdrv.send_webtransport_bidi_data(&mut ctr, 1, b"ack-srv", false).unwrap();
    let (wire_c1, _) = bidi::bidi_stream(&ctr.bidi, 1);
    let mut got_s1 = Vec::new();
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 1, data: &wire_c1, fin: false }, |ev, _| {
        if let H3Event::WebTransportBidiData { session_id: 0, stream_id: 1, data, fin: false } = ev {
            got_s1.extend_from_slice(data);
        }
    })
    .unwrap();
    assert_eq!(got_s1, b"ack-srv");

    // Reset stream 1 on server -> removed from session children, so closing session emits NO resets for stream 1 or 4.
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamReset { stream_id: 1, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}).unwrap();
    str_tr.resets.clear();
    str_tr.stopped.clear();
    sdrv.close_webtransport_session(&mut str_tr, 0);
    assert!(str_tr.resets.is_empty() && str_tr.stopped.is_empty());
}

#[test]
fn inbound_extended_connect_capsules_conn_and_driver() {
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true);
    let (mut cdrv, mut ctr) = (H3TransportDriver::new(H3Connection::new_client_established(cfg)), MockTransport::default());
    let (mut sdrv, mut str_tr) = (H3TransportDriver::new(H3Connection::new_established(cfg)), MockTransport::default());
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 2, data: &ctr.uni[0].1, fin: false }, |_, _| {}).unwrap();
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 3, data: &str_tr.uni[0].1, fin: false }, |_, _| {}).unwrap();

    // 1. RFC 9298 connect-udp Extended CONNECT stream: client -> server and server -> client capsules (fragmented!).
    let udp_req: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":protocol", b"connect-udp"), (b":scheme", b"https"), (b":authority", b"masque.example.com"), (b":path", b"/.well-known/masque/udp/192.0.2.6/443/")];
    cdrv.send_request(&mut ctr, 0, udp_req, None, false).unwrap();
    let (req_wire, _) = bidi::bidi_stream(&ctr.bidi, 0);
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req_wire, fin: false }, |_, _| {}).unwrap();
    assert!(sdrv.connection().is_extended_connect_stream(0));
    sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200"), (b"capsule-protocol", b"?1")], None, false).unwrap();
    let (resp_wire, _) = bidi::bidi_stream(&str_tr.bidi, 0);
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &resp_wire, fin: false }, |_, _| {}).unwrap();
    assert!(cdrv.connection().is_extended_connect_stream(0));
    ctr.bidi.clear();
    str_tr.bidi.clear();

    // Client sends DATAGRAM capsule + Unknown extension capsule.
    cdrv.send_capsule(&mut ctr, 0, &Capsule::Datagram { payload: b"udp-payload-1" }, false).unwrap();
    cdrv.send_capsule(&mut ctr, 0, &Capsule::Unknown { capsule_type: 0x1234, value: b"ext-data" }, false).unwrap();
    let (caps_wire, _) = bidi::bidi_stream(&ctr.bidi, 0);

    // Feed byte-by-byte to verify incremental CapsuleReader reassembly on non-WT Extended CONNECT.
    let mut got_caps = Vec::new();
    for b in caps_wire.chunks(1) {
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: b, fin: false }, |ev, _| {
            if let H3Event::Capsule { stream_id: 0, capsule } = ev {
                match capsule {
                    Capsule::Datagram { payload } => got_caps.push((0u64, payload.to_vec())),
                    Capsule::Unknown { capsule_type, value } => got_caps.push((capsule_type, value.to_vec())),
                    other => panic!("unexpected capsule: {other:?}"),
                }
            }
        })
        .unwrap();
    }
    assert_eq!(got_caps, vec![(0, b"udp-payload-1".to_vec()), (0x1234, b"ext-data".to_vec())]);

    // Server sends DATAGRAM capsule back to client with FIN.
    sdrv.send_capsule(&mut str_tr, 0, &Capsule::Datagram { payload: b"udp-reply" }, true).unwrap();
    let (reply_wire, reply_fin) = bidi::bidi_stream(&str_tr.bidi, 0);
    let mut cli_caps = Vec::new();
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &reply_wire, fin: reply_fin }, |ev, _| {
        if let H3Event::Capsule { stream_id: 0, capsule: Capsule::Datagram { payload } } = ev {
            cli_caps.push(payload.to_vec());
        }
    })
    .unwrap();
    assert_eq!(cli_caps, vec![b"udp-reply".to_vec()]);

    // 2. Custom :protocol with RFC 9297 §3.4 `capsule-protocol: ?1` header enables automatic capsule parsing.
    let custom_req: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":protocol", b"x-custom-tunnel"), (b":scheme", b"https"), (b":authority", b"custom.example.com"), (b":path", b"/tun"), (b"capsule-protocol", b"?1")];
    ctr.bidi.clear();
    cdrv.send_request(&mut ctr, 4, custom_req, None, false).unwrap();
    let (creq_wire, _) = bidi::bidi_stream(&ctr.bidi, 4);
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 4, data: &creq_wire, fin: false }, |_, _| {}).unwrap();
    assert!(sdrv.connection().is_extended_connect_stream(4));

    // 3. Direct H3Connection::feed_capsule_data: roundtrip, truncated FIN error, and non-ext-connect rejection.
    let mut raw_cap = Vec::new();
    encode_capsule(&Capsule::Datagram { payload: b"direct-dgram" }, &mut raw_cap).unwrap();
    let mut direct_seen = Vec::new();
    sdrv.connection_mut().feed_capsule_data(4, &raw_cap[..4], false, |_, _| {}).unwrap();
    sdrv.connection_mut()
        .feed_capsule_data(4, &raw_cap[4..], false, |ev, _| {
            if let H3Event::Capsule { stream_id: 4, capsule: Capsule::Datagram { payload } } = ev {
                direct_seen.push(payload.to_vec());
            }
        })
        .unwrap();
    assert_eq!(direct_seen, vec![b"direct-dgram".to_vec()]);
    // Truncated capsule at FIN returns stream-scoped CapsuleError.
    assert_eq!(sdrv.connection_mut().feed_capsule_data(4, &raw_cap[..3], true, |_, _| {}), Err(H3Error::CapsuleError));
    // Non-Extended-CONNECT stream rejects feed_capsule_data with FrameUnexpected.
    assert_eq!(sdrv.connection_mut().feed_capsule_data(8, &raw_cap, false, |_, _| {}), Err(H3Error::FrameUnexpected));

    // 4. WebTransport session emits H3Event::Capsule for DATAGRAM/Unknown alongside Drain/Close control events.
    let (mut wt_cdrv, mut wt_ctr, mut wt_sdrv, mut wt_str) = setup_wt_pair(4);
    wt_cdrv.send_capsule(&mut wt_ctr, 0, &Capsule::Datagram { payload: b"wt-cap-dgram" }, false).unwrap();
    wt_cdrv.send_capsule(&mut wt_ctr, 0, &Capsule::DrainWebTransportSession, false).unwrap();
    let (wt_wire, _) = bidi::bidi_stream(&wt_ctr.bidi, 0);
    let (mut saw_dgram, mut saw_drain) = (false, false);
    wt_sdrv
        .process_event(&mut wt_str, TransportEvent::BidiStreamData { stream_id: 0, data: &wt_wire, fin: false }, |ev, _| match ev {
            H3Event::Capsule { stream_id: 0, capsule: Capsule::Datagram { payload: b"wt-cap-dgram" } } => saw_dgram = true,
            H3Event::WebTransportSessionDrain { session_id: 0 } => saw_drain = true,
            _ => {}
        })
        .unwrap();
    assert!(saw_dgram && saw_drain);
}
