use marbhttp_h3::*;

#[derive(Default)]
struct LegacyMockTransport {
    uni: Vec<(u64, Vec<u8>)>,
    bidi: Vec<(u64, Vec<u8>, bool)>,
}
impl QuicTransport for LegacyMockTransport {
    type Error = ();
    fn send_uni_stream(&mut self, sid: u64, data: &[u8]) -> Result<usize, ()> {
        self.uni.push((sid, data.to_vec()));
        Ok(data.len())
    }
    fn send_bidi_stream(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
        self.bidi.push((sid, data.to_vec(), fin));
        Ok(data.len())
    }
    fn close_connection(&mut self, _: H3ErrorCode, _: &[u8]) -> Result<(), ()> {
        Ok(())
    }
}

#[derive(Default)]
struct FinMockTransport {
    uni: Vec<(u64, Vec<u8>, bool)>,
    bidi: Vec<(u64, Vec<u8>, bool)>,
    write_budget: Option<usize>,
    closed: Option<H3ErrorCode>,
}
impl FinMockTransport {
    fn collect_stream(entries: &[(u64, Vec<u8>, bool)], sid: u64) -> (Vec<u8>, bool) {
        entries.iter().filter(|(id, _, _)| *id == sid).fold((Vec::new(), false), |(mut out, f), (_, d, df)| {
            out.extend_from_slice(d);
            (out, f || *df)
        })
    }
    fn uni_stream(&self, sid: u64) -> (Vec<u8>, bool) {
        Self::collect_stream(&self.uni, sid)
    }
    fn bidi_stream(&self, sid: u64) -> (Vec<u8>, bool) {
        Self::collect_stream(&self.bidi, sid)
    }
    fn bidi_write_order(&self) -> Vec<u64> {
        self.bidi.iter().map(|(id, _, _)| *id).collect()
    }
    fn push_budgeted(budget: &mut Option<usize>, dest: &mut Vec<(u64, Vec<u8>, bool)>, sid: u64, data: &[u8], fin: bool) -> usize {
        let limit = budget.unwrap_or(usize::MAX);
        if limit == 0 {
            return 0;
        }
        let n = data.len().min(limit);
        if let Some(b) = budget.as_mut() {
            *b -= n;
        }
        let done_fin = fin && n == data.len();
        if n > 0 || done_fin {
            dest.push((sid, data[..n].to_vec(), done_fin));
        }
        n
    }
    fn push_fin(budget: Option<usize>, dest: &mut Vec<(u64, Vec<u8>, bool)>, sid: u64) -> bool {
        if budget == Some(0) {
            return false;
        }
        dest.push((sid, Vec::new(), true));
        true
    }
}
impl QuicTransport for FinMockTransport {
    type Error = ();
    fn send_uni_stream(&mut self, sid: u64, data: &[u8]) -> Result<usize, ()> {
        self.send_uni_stream_fin(sid, data, false)
    }
    fn send_uni_stream_fin(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
        Ok(Self::push_budgeted(&mut self.write_budget, &mut self.uni, sid, data, fin))
    }
    fn send_uni_fin(&mut self, sid: u64) -> Result<bool, ()> {
        Ok(Self::push_fin(self.write_budget, &mut self.uni, sid))
    }
    fn send_bidi_stream(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
        Ok(Self::push_budgeted(&mut self.write_budget, &mut self.bidi, sid, data, fin))
    }
    fn send_bidi_fin(&mut self, sid: u64) -> Result<bool, ()> {
        Ok(Self::push_fin(self.write_budget, &mut self.bidi, sid))
    }
    fn close_connection(&mut self, code: H3ErrorCode, _: &[u8]) -> Result<(), ()> {
        self.closed = Some(code);
        Ok(())
    }
}

fn setup_driver_pair(cfg: H3Config) -> (H3TransportDriver, FinMockTransport, H3TransportDriver, FinMockTransport) {
    let (mut cdrv, mut sdrv) = (H3TransportDriver::new(H3Connection::new_client_established(cfg)), H3TransportDriver::new(H3Connection::new_established(cfg)));
    let (mut ctr, mut str_tr) = (FinMockTransport::default(), FinMockTransport::default());
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 2, data: &ctr.uni_stream(2).0, fin: false }, |_, _| {}).unwrap();
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 3, data: &str_tr.uni_stream(3).0, fin: false }, |_, _| {}).unwrap();
    (cdrv, ctr, sdrv, str_tr)
}

#[test]
fn server_priority_override_reprioritization_and_rfc9218_response_merging() {
    let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_driver_pair(H3Config::new());
    for (sid, path, pri) in [(0u64, b"/a".as_slice(), b"u=5, i".as_slice()), (4, b"/b", b"u=2")] {
        let req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"prio.example.com"), (b":path", path), (b"priority", pri)];
        cdrv.send_request(&mut ctr, sid, &req, None, true).unwrap();
        let (r, f) = ctr.bidi_stream(sid);
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: sid, data: &r, fin: f }, |_, _| {}).unwrap();
    }
    assert_eq!((sdrv.connection().stream_priority(0), sdrv.connection().stream_priority(4)), (H3Priority::new(5, true), H3Priority::new(2, false)));

    str_tr.write_budget = Some(0);
    sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200"), (b"priority", b"u=1"), (b"priority", b"u=9"), (b"priority", b"!!!invalid")], Some(b"resp0"), true).unwrap();
    assert_eq!(sdrv.connection().stream_priority(0), H3Priority::new(1, true));

    sdrv.send_response_with_priority(&mut str_tr, 4, &[(b":status", b"200"), (b"priority", b"u=0, i")], Some(b"resp4"), true, H3Priority::new(6, false)).unwrap();
    assert_eq!(sdrv.connection().stream_priority(4), H3Priority::new(6, false));

    sdrv.set_stream_priority(4, H3Priority::new(0, false));
    assert_eq!(sdrv.connection().stream_priority(4), H3Priority::new(0, false));

    str_tr.write_budget = None;
    sdrv.flush_pending(&mut str_tr).unwrap();
    let order = str_tr.bidi_write_order();
    assert!(!order.is_empty() && order[0] == 4 && order.contains(&0));

    sdrv.connection_mut().set_stream_priority(8, H3Priority::new(1, true));
    sdrv.send_response_with_modes(&mut str_tr, 8, &[(b":status", b"200", IndexingMode::Indexed), (b"priority", b"i=?0", IndexingMode::NeverIndexed)], None, false).unwrap();
    assert_eq!(sdrv.connection().stream_priority(8), H3Priority::new(1, false));

    sdrv.send_response_with_modes_and_priority(&mut str_tr, 12, &[(b":status", b"200", IndexingMode::Indexed), (b"priority", b"u=7", IndexingMode::NeverIndexed)], None, false, H3Priority::new(2, true)).unwrap();
    assert_eq!(sdrv.connection().stream_priority(12), H3Priority::new(2, true));
}

#[test]
fn push_priority_storage_cancel_push_clearing_and_bounded_eviction() {
    let (mut srv, mut cli, mut s_wire, mut max_wire, mut pu_wire, mut cancel_wire) =
        (H3Connection::new_established(H3Config::new().with_max_concurrent_streams(4)), H3Connection::new_client_established(H3Config::new()), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    encode_h3_settings(&[], &mut s_wire).unwrap();
    srv.feed_control_frame(&s_wire).unwrap();
    cli.feed_control_frame(&s_wire).unwrap();
    cli.encode_max_push_id(200, &mut max_wire).unwrap();
    srv.feed_control_frame(&max_wire).unwrap();
    assert_eq!(srv.push_priority(1), H3Priority::DEFAULT);

    cli.encode_priority_update(true, 1, b"u=1, i", &mut pu_wire).unwrap();
    assert_eq!(srv.feed_control_frame(&pu_wire).unwrap().0, H3Event::PriorityUpdate { is_push: true, element_id: 1, priority_field_value: b"u=1, i" });
    assert_eq!(srv.push_priority(1), H3Priority::new(1, true));

    srv.set_push_priority(2, H3Priority::new(0, false));
    assert_eq!(srv.push_priority(2), H3Priority::new(0, false));
    srv.clear_push_priority(2);
    assert_eq!(srv.push_priority(2), H3Priority::DEFAULT);

    cli.encode_cancel_push(1, &mut cancel_wire).unwrap();
    srv.feed_control_frame(&cancel_wire).unwrap();
    assert_eq!(srv.push_priority(1), H3Priority::DEFAULT);

    for pid in 10..90u64 {
        let mut w = Vec::new();
        cli.encode_priority_update(true, pid, b"u=2", &mut w).unwrap();
        srv.feed_control_frame(&w).unwrap();
    }
    assert_eq!((srv.push_priority(10), srv.push_priority(89)), (H3Priority::DEFAULT, H3Priority::new(2, false)));
}

#[test]
fn outbound_push_end_to_end_fin_backpressure_and_legacy_transport_compat() {
    let (mut legacy_srv, mut legacy_tr, mut c_ctrl) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), LegacyMockTransport::default(), Vec::new());
    UniStreamType::Control.encode(&mut c_ctrl).unwrap();
    encode_h3_settings(&[], &mut c_ctrl).unwrap();
    encode_h3_frame(&H3Frame::MaxPushId { push_id: 4 }, &mut c_ctrl).unwrap();
    legacy_srv.process_event(&mut legacy_tr, TransportEvent::UniStreamData { stream_id: 2, data: &c_ctrl, fin: false }, |_, _| {}).unwrap();
    legacy_srv.open_push_stream(&mut legacy_tr, 7, 0).unwrap();
    assert!(!legacy_tr.uni.is_empty());

    let (mut srv_conn, mut cli_conn) = (H3Connection::new_established(H3Config::new()), H3Connection::new_client_established(H3Config::new()));
    let ok_resp = [(b":status".as_slice(), b"200".as_slice())];
    assert_eq!(srv_conn.encode_headers(7, &ok_resp, &mut Vec::new(), None), Err(H3Error::IdError));
    assert_eq!(srv_conn.encode_push_headers(0, &ok_resp, &mut Vec::new(), None), Err(H3Error::IdError));
    assert_eq!(cli_conn.encode_push_headers(7, &ok_resp, &mut Vec::new(), None), Err(H3Error::FrameUnexpected));
    assert!(srv_conn.encode_push_headers(7, &ok_resp, &mut Vec::new(), None).unwrap() > 0);
    assert!(srv_conn.encode_push_trailers(7, &[(b"x-sum", b"ok")], &mut Vec::new(), None).unwrap() > 0);

    let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_driver_pair(H3Config::new().with_max_uni_streams(2));
    let c_ctrl_before = ctr.uni_stream(2).0.len();
    cdrv.send_max_push_id(&mut ctr, 4).unwrap();
    sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 2, data: &ctr.uni_stream(2).0[c_ctrl_before..], fin: false }, |_, _| {}).unwrap();

    str_tr.write_budget = Some(4);
    sdrv.open_push_stream(&mut str_tr, 7, 1).unwrap();
    sdrv.send_push_response(&mut str_tr, 7, &[(b":status", b"103"), (b"link", b"</a.css>; rel=preload")], None, false).unwrap();
    sdrv.send_push_response_with_modes(
        &mut str_tr,
        7,
        &[(b":status", b"200", IndexingMode::Indexed), (b"content-length", b"11", IndexingMode::NeverIndexed), (b"content-type", b"text/plain", IndexingMode::Indexed)],
        Some(b"hello "),
        false,
    )
    .unwrap();
    assert_eq!(sdrv.send_push_data(&mut str_tr, 7, b"world!!", true), Err(H3Error::ContentLengthMismatch));
    sdrv.send_push_data(&mut str_tr, 7, b"world", false).unwrap();
    sdrv.send_push_trailers(&mut str_tr, 7, &[(b"x-digest", b"sha256")]).unwrap();
    assert!(sdrv.has_pending_writes() && sdrv.buffered_stream_bytes() > 0);

    str_tr.write_budget = None;
    sdrv.flush_pending(&mut str_tr).unwrap();
    assert_eq!((sdrv.has_pending_writes(), sdrv.buffered_stream_bytes()), (false, 0));

    let (push_wire, push_fin) = str_tr.uni_stream(7);
    assert!(push_fin);
    let mut events = Vec::new();
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 7, data: &push_wire, fin: push_fin }, |ev, _| match ev {
        H3Event::PushHeaders { stream_id, push_id, head, fin } => events.push((stream_id, push_id, "hdr", head.status, Vec::new(), fin)),
        H3Event::PushData { stream_id, push_id, data, fin } => events.push((stream_id, push_id, "data", 0, data.to_vec(), fin)),
        H3Event::PushTrailers { stream_id, push_id } => events.push((stream_id, push_id, "trl", 0, Vec::new(), false)),
        other => panic!("unexpected event: {other:?}"),
    })
    .unwrap();
    assert_eq!(events.len(), 5);
    assert_eq!((events[0].0, events[0].1, events[0].2, events[0].3, events[0].5), (7, 1, "hdr", 103, false));
    assert_eq!((events[1].0, events[1].1, events[1].2, events[1].3, events[1].5), (7, 1, "hdr", 200, false));
    assert_eq!((events[2].2, events[2].4.as_slice(), events[3].2, events[3].4.as_slice()), ("data", b"hello ".as_slice(), "data", b"world".as_slice()));
    assert_eq!((events[4].0, events[4].1, events[4].2), (7, 1, "trl"));
}

#[test]
fn outbound_webtransport_uni_bidi_streams_and_capsules_roundtrip() {
    let wt_cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(4);
    let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_driver_pair(wt_cfg);

    let wt_req = [(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example.com"), (b":path", b"/session")];
    cdrv.send_request(&mut ctr, 0, &wt_req, None, false).unwrap();
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &ctr.bidi_stream(0).0, fin: false }, |_, _| {}).unwrap();
    sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200")], None, false).unwrap();
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &str_tr.bidi_stream(0).0, fin: false }, |_, _| {}).unwrap();
    assert!(sdrv.connection().is_webtransport_session(0) && cdrv.connection().is_webtransport_session(0));

    assert_eq!(cdrv.open_webtransport_uni_stream(&mut ctr, 7, 0), Err(H3Error::IdError));
    assert_eq!(cdrv.open_webtransport_uni_stream(&mut ctr, 6, 4), Err(H3Error::IdError));
    assert_eq!(cdrv.open_webtransport_bidi_stream(&mut ctr, 5, 0), Err(H3Error::IdError));
    assert_eq!(sdrv.open_webtransport_bidi_stream(&mut str_tr, 4, 0), Err(H3Error::IdError));

    ctr.write_budget = Some(3);
    cdrv.open_webtransport_uni_stream(&mut ctr, 6, 0).unwrap();
    cdrv.send_webtransport_uni_data(&mut ctr, 6, b"hello-wt-uni", true).unwrap();
    assert!(cdrv.has_pending_writes());
    ctr.write_budget = None;
    cdrv.flush_pending(&mut ctr).unwrap();
    assert!(!cdrv.has_pending_writes());

    let (wt_uni_wire, wt_uni_fin) = ctr.uni_stream(6);
    assert!(wt_uni_fin);
    let mut rx_uni = Vec::new();
    sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 6, data: &wt_uni_wire, fin: wt_uni_fin }, |ev, _| {
        if let H3Event::WebTransportUniData { stream_id, session_id, data, fin } = ev {
            rx_uni.push((stream_id, session_id, data.to_vec(), fin));
        }
    })
    .unwrap();
    assert_eq!(rx_uni, vec![(6, 0, b"hello-wt-uni".to_vec(), true)]);

    // Client bidi 4 and server bidi 1
    cdrv.open_webtransport_bidi_stream(&mut ctr, 4, 0).unwrap();
    cdrv.send_webtransport_bidi_data(&mut ctr, 4, b"ping-bidi", false).unwrap();
    let (w4, f4) = ctr.bidi_stream(4);
    assert!(!f4);
    let mut rx_bidi = Vec::new();
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 4, data: &w4, fin: false }, |ev, _| {
        if let H3Event::WebTransportBidiData { stream_id, session_id, data, fin } = ev {
            rx_bidi.push((stream_id, session_id, data.to_vec(), fin));
        }
    })
    .unwrap();
    assert_eq!(rx_bidi, vec![(4, 0, b"ping-bidi".to_vec(), false)]);

    sdrv.open_webtransport_bidi_stream(&mut str_tr, 1, 0).unwrap();
    sdrv.send_webtransport_bidi_data(&mut str_tr, 1, b"srv-bidi", true).unwrap();
    let (w1, f1) = str_tr.bidi_stream(1);
    assert!(f1);
    let mut cli_rx_bidi = Vec::new();
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 1, data: &w1, fin: f1 }, |ev, _| {
        if let H3Event::WebTransportBidiData { stream_id, session_id, data, fin } = ev {
            cli_rx_bidi.push((stream_id, session_id, data.to_vec(), fin));
        }
    })
    .unwrap();
    assert_eq!(cli_rx_bidi, vec![(1, 0, b"srv-bidi".to_vec(), true)]);

    let (large_dg, c_bidi0_before) = ([0xab; 300], ctr.bidi_stream(0).0.len());
    cdrv.send_capsule(&mut ctr, 0, &Capsule::Datagram { payload: b"dgram-1" }, false).unwrap();
    cdrv.send_capsule(&mut ctr, 0, &Capsule::Datagram { payload: &large_dg }, false).unwrap();
    cdrv.send_capsule(&mut ctr, 0, &Capsule::DrainWebTransportSession, false).unwrap();
    cdrv.send_capsule(&mut ctr, 0, &Capsule::CloseWebTransportSession { error_code: 7, message: b"bye" }, true).unwrap();
    assert_eq!(cdrv.send_capsule(&mut ctr, 8, &Capsule::DrainWebTransportSession, false), Err(H3Error::FrameUnexpected));

    let (c_bidi0_all, c_bidi0_fin) = ctr.bidi_stream(0);
    assert!(c_bidi0_fin);
    let (mut reader, mut decoded_caps) = (CapsuleReader::new(1024), Vec::new());
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &c_bidi0_all[c_bidi0_before..], fin: true }, |ev, _| {
        if let H3Event::Data { data, .. } = ev {
            reader
                .feed(data, |cap| match cap {
                    Capsule::Datagram { payload } => decoded_caps.push((0u64, 0u32, payload.to_vec())),
                    Capsule::DrainWebTransportSession => decoded_caps.push((CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION, 0, Vec::new())),
                    Capsule::CloseWebTransportSession { error_code, message } => decoded_caps.push((CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION, error_code, message.to_vec())),
                    Capsule::Unknown { capsule_type, value } => decoded_caps.push((capsule_type, 0, value.to_vec())),
                })
                .unwrap();
        }
    })
    .unwrap();
    reader.finish().unwrap();
    assert_eq!(decoded_caps, vec![(0, 0, b"dgram-1".to_vec()), (0, 0, large_dg.to_vec()), (CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION, 0, Vec::new()), (CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION, 7, b"bye".to_vec())]);
}

#[test]
fn rfc9412_origin_frame_codec_iterator_driver_and_error_guards() {
    let mut empty_wire = Vec::new();
    encode_h3_origin(&[], &mut empty_wire).unwrap();
    assert_eq!((parse_h3_frame(&empty_wire, 1024).unwrap(), H3OriginIter::new(&[]).count()), ((H3Frame::Origin { payload: &[] }, empty_wire.len()), 0));

    let (origins, mut origin_wire, mut reencoded): ([&[u8]; 2], Vec<u8>, Vec<u8>) = ([b"https://example.com", b"https://cdn.example.com:8443"], Vec::new(), Vec::new());
    encode_h3_origin(&origins, &mut origin_wire).unwrap();
    let (H3Frame::Origin { payload }, n) = parse_h3_frame(&origin_wire, 1024).unwrap() else { panic!("expected Origin") };
    assert_eq!((n, H3OriginIter::new(payload).collect::<Result<Vec<_>, _>>().unwrap()), (origin_wire.len(), origins.to_vec()));
    encode_h3_frame(&H3Frame::Origin { payload }, &mut reencoded).unwrap();
    assert_eq!(reencoded, origin_wire);

    assert_eq!(encode_h3_origin(&[&vec![b'a'; (u16::MAX as usize) + 1]], &mut Vec::new()), Err(H3Error::FrameError));
    for bad in [&[0x00u8][..], &[0x00, 0x05, b'a', b'b']] {
        assert_eq!(H3OriginIter::new(bad).next(), Some(Err(H3Error::FrameError)));
    }

    let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_driver_pair(H3Config::new());
    assert_eq!((cdrv.connection().encode_origin(&origins, &mut Vec::new()), cdrv.send_origin(&mut ctr, &origins)), (Err(H3Error::FrameUnexpected), Err(H3Error::FrameUnexpected)));

    let s_ctrl_before = str_tr.uni_stream(3).0.len();
    sdrv.send_origin(&mut str_tr, &origins).unwrap();
    let mut received_origins = Vec::new();
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 3, data: &str_tr.uni_stream(3).0[s_ctrl_before..], fin: false }, |ev, _| {
        assert_eq!(ev.stream_id(), None);
        let H3Event::Origin { payload } = ev else { panic!("expected Origin, got {ev:?}") };
        received_origins.extend(H3OriginIter::new(payload).map(|o| o.unwrap().to_vec()));
    })
    .unwrap();
    assert_eq!(received_origins, origins.iter().map(|o| o.to_vec()).collect::<Vec<_>>());

    for err in [
        sdrv.connection_mut().feed_control_frame(&origin_wire).unwrap_err(),
        sdrv.connection_mut().feed_request_frame(0, &origin_wire, false).unwrap_err(),
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &origin_wire, fin: false }, |_, _| {}).unwrap_err(),
    ] {
        assert_eq!((err, err.h3_error_code()), (H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected));
    }
    let mut bad_origin = Vec::new();
    encode_h3_frame(&H3Frame::Origin { payload: &[0x00, 0x05, b'h', b'i'] }, &mut bad_origin).unwrap();
    assert_eq!(cdrv.connection_mut().feed_control_frame(&bad_origin), Err(H3Error::FrameError));

    let (mut cli_push, mut sw, mut p_hdr) = (H3Connection::new_client_established(H3Config::new()), Vec::new(), Vec::new());
    encode_h3_settings(&[], &mut sw).unwrap();
    cli_push.feed_control_frame(&sw).unwrap();
    cli_push.encode_max_push_id(2, &mut Vec::new()).unwrap();
    UniStreamType::Push.encode(&mut p_hdr).unwrap();
    encode_varint_vec(0, &mut p_hdr).unwrap();
    let (_, n0) = cli_push.open_uni_stream(7, &p_hdr).unwrap();
    cli_push.bind_push_stream(7, &p_hdr[n0..]).unwrap();
    let push_err = cli_push.feed_push_frame(7, &origin_wire, false).unwrap_err();
    assert_eq!((push_err, push_err.h3_error_code()), (H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected));
}
