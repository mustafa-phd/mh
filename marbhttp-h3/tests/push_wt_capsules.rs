mod common;

fn collect_stream(e: &[(u64, Vec<u8>, bool)], sid: u64) -> (Vec<u8>, bool) {
    e.iter().filter(|(id, _, _)| *id == sid).fold((Vec::new(), false), |(mut o, f), (_, d, df)| {
        o.extend_from_slice(d);
        (o, f || *df)
    })
}
fn uni_stream(tr: &common::MockTransport, sid: u64) -> (Vec<u8>, bool) {
    collect_stream(&tr.uni_fin, sid)
}
fn bidi_stream_tr(tr: &common::MockTransport, sid: u64) -> (Vec<u8>, bool) {
    collect_stream(&tr.bidi, sid)
}
fn bidi_write_order(tr: &common::MockTransport) -> Vec<u64> {
    tr.bidi.iter().map(|(id, _, _)| *id).collect()
}
fn setup_driver_pair(cfg: marbhttp_h3::H3Config) -> (marbhttp_h3::H3TransportDriver, common::MockTransport, marbhttp_h3::H3TransportDriver, common::MockTransport) {
    use marbhttp_h3::{H3Connection, H3TransportDriver, TransportEvent};
    let (mut cdrv, mut sdrv, mut ctr, mut str_tr) =
        (H3TransportDriver::new(H3Connection::new_client_established(cfg)), H3TransportDriver::new(H3Connection::new_established(cfg)), common::MockTransport::default(), common::MockTransport::default());
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 2, data: &uni_stream(&ctr, 2).0, fin: false }, |_, _| {}).unwrap();
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 3, data: &uni_stream(&str_tr, 3).0, fin: false }, |_, _| {}).unwrap();
    (cdrv, ctr, sdrv, str_tr)
}

mod priority_origin {
    use crate::common::MockTransport;
    use crate::{bidi_stream_tr as bidi_stream, bidi_write_order, setup_driver_pair, uni_stream};
    use marbhttp_h3::*;

    marbhttp_header_secure::compact_items! {

    #[test] fn server_priority_override_reprioritization_and_rfc9218_response_merging() {
        let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_driver_pair(H3Config::new());
        for (sid, path, pri) in [(0u64, b"/a".as_slice(), b"u=5, i".as_slice()), (4, b"/b", b"u=2")] {
            let req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"prio.example.com"), (b":path", path), (b"priority", pri)];
            cdrv.send_request(&mut ctr, sid, &req, None, true).unwrap();
            let (r, f) = bidi_stream(&ctr, sid); sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: sid, data: &r, fin: f }, |_, _| {}).unwrap();
        }
        assert_eq!((sdrv.connection().stream_priority(0), sdrv.connection().stream_priority(4)), (H3Priority::new(5, true), H3Priority::new(2, false)));
        str_tr.budget = Some(0);
        sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200"), (b"priority", b"u=1"), (b"priority", b"u=9"), (b"priority", b"!!!invalid")], Some(b"resp0"), true).unwrap();
        assert_eq!(sdrv.connection().stream_priority(0), H3Priority::new(1, true));
        sdrv.send_response_with_priority(&mut str_tr, 4, &[(b":status", b"200"), (b"priority", b"u=0, i")], Some(b"resp4"), true, H3Priority::new(6, false)).unwrap();
        assert_eq!(sdrv.connection().stream_priority(4), H3Priority::new(6, false));
        sdrv.set_stream_priority(4, H3Priority::new(0, false)); assert_eq!(sdrv.connection().stream_priority(4), H3Priority::new(0, false));
        str_tr.budget = None; sdrv.flush_pending(&mut str_tr).unwrap();
        let order = bidi_write_order(&str_tr); assert!(!order.is_empty() && order[0] == 4 && order.contains(&0));
        sdrv.connection_mut().set_stream_priority(8, H3Priority::new(1, true));
        sdrv.send_response_with_modes(&mut str_tr, 8, &[(b":status", b"200", IndexingMode::Indexed), (b"priority", b"i=?0", IndexingMode::NeverIndexed)], None, false).unwrap();
        assert_eq!(sdrv.connection().stream_priority(8), H3Priority::new(1, false));
        sdrv.send_response_with_modes_and_priority(&mut str_tr, 12, &[(b":status", b"200", IndexingMode::Indexed), (b"priority", b"u=7", IndexingMode::NeverIndexed)], None, false, H3Priority::new(2, true)).unwrap();
        assert_eq!(sdrv.connection().stream_priority(12), H3Priority::new(2, true));
    }

    #[test] fn push_priority_storage_cancel_push_clearing_and_bounded_eviction() {
        let (mut srv, mut cli, mut s_wire, mut max_wire, mut pu_wire, mut cancel_wire) = (H3Connection::new_established(H3Config::new().with_max_concurrent_streams(4)), H3Connection::new_client_established(H3Config::new()), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        encode_h3_settings(&[], &mut s_wire).unwrap(); srv.feed_control_frame(&s_wire).unwrap(); cli.feed_control_frame(&s_wire).unwrap();
        cli.encode_max_push_id(200, &mut max_wire).unwrap(); srv.feed_control_frame(&max_wire).unwrap(); assert_eq!(srv.push_priority(1), H3Priority::DEFAULT);
        cli.encode_priority_update(true, 1, b"u=1, i", &mut pu_wire).unwrap();
        assert_eq!(srv.feed_control_frame(&pu_wire).unwrap().0, H3Event::PriorityUpdate { is_push: true, element_id: 1, priority_field_value: b"u=1, i" });
        assert_eq!(srv.push_priority(1), H3Priority::new(1, true));
        srv.set_push_priority(2, H3Priority::new(0, false)); assert_eq!(srv.push_priority(2), H3Priority::new(0, false));
        srv.clear_push_priority(2); assert_eq!(srv.push_priority(2), H3Priority::DEFAULT);
        cli.encode_cancel_push(1, &mut cancel_wire).unwrap(); srv.feed_control_frame(&cancel_wire).unwrap(); assert_eq!(srv.push_priority(1), H3Priority::DEFAULT);
        for pid in 10..90u64 { let mut w = Vec::new(); cli.encode_priority_update(true, pid, b"u=2", &mut w).unwrap(); srv.feed_control_frame(&w).unwrap(); }
        assert_eq!((srv.push_priority(10), srv.push_priority(89)), (H3Priority::DEFAULT, H3Priority::new(2, false)));
    }

    #[test] fn outbound_push_end_to_end_fin_backpressure_and_legacy_transport_compat() {
        let (mut legacy_srv, mut legacy_tr, mut c_ctrl) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), MockTransport { legacy_uni_fallback: true, ..Default::default() }, Vec::new());
        UniStreamType::Control.encode(&mut c_ctrl).unwrap(); encode_h3_settings(&[], &mut c_ctrl).unwrap(); encode_h3_frame(&H3Frame::MaxPushId { push_id: 4 }, &mut c_ctrl).unwrap();
        legacy_srv.process_event(&mut legacy_tr, TransportEvent::UniStreamData { stream_id: 2, data: &c_ctrl, fin: false }, |_, _| {}).unwrap();
        legacy_srv.open_push_stream(&mut legacy_tr, 7, 0).unwrap(); assert!(!legacy_tr.uni.is_empty());
        let (mut srv_conn, mut cli_conn, ok_resp) = (H3Connection::new_established(H3Config::new()), H3Connection::new_client_established(H3Config::new()), [(b":status".as_slice(), b"200".as_slice())]);
        assert_eq!((srv_conn.encode_headers(7, &ok_resp, &mut Vec::new(), None), srv_conn.encode_push_headers(0, &ok_resp, &mut Vec::new(), None), cli_conn.encode_push_headers(7, &ok_resp, &mut Vec::new(), None)), (Err(H3Error::IdError), Err(H3Error::IdError), Err(H3Error::FrameUnexpected)));
        assert!(srv_conn.encode_push_headers(7, &ok_resp, &mut Vec::new(), None).unwrap() > 0 && srv_conn.encode_push_trailers(7, &[(b"x-sum", b"ok")], &mut Vec::new(), None).unwrap() > 0);
        let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_driver_pair(H3Config::new().with_max_uni_streams(2));
        let c_ctrl_before = uni_stream(&ctr, 2).0.len(); cdrv.send_max_push_id(&mut ctr, 4).unwrap();
        sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 2, data: &uni_stream(&ctr, 2).0[c_ctrl_before..], fin: false }, |_, _| {}).unwrap();
        str_tr.budget = Some(4);
        sdrv.open_push_stream(&mut str_tr, 7, 1).unwrap();
        sdrv.send_push_response(&mut str_tr, 7, &[(b":status", b"103"), (b"link", b"</a.css>; rel=preload")], None, false).unwrap();
        sdrv.send_push_response_with_modes(&mut str_tr, 7, &[(b":status", b"200", IndexingMode::Indexed), (b"content-length", b"11", IndexingMode::NeverIndexed), (b"content-type", b"text/plain", IndexingMode::Indexed)], Some(b"hello "), false).unwrap();
        assert_eq!(sdrv.send_push_data(&mut str_tr, 7, b"world!!", true), Err(H3Error::ContentLengthMismatch));
        sdrv.send_push_data(&mut str_tr, 7, b"world", false).unwrap(); sdrv.send_push_trailers(&mut str_tr, 7, &[(b"x-digest", b"sha256")]).unwrap();
        assert!(sdrv.has_pending_writes() && sdrv.buffered_stream_bytes() > 0);
        str_tr.budget = None; sdrv.flush_pending(&mut str_tr).unwrap(); assert_eq!((sdrv.has_pending_writes(), sdrv.buffered_stream_bytes()), (false, 0));
        let (push_wire, push_fin) = uni_stream(&str_tr, 7); assert!(push_fin);
        let mut events = Vec::new();
        cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 7, data: &push_wire, fin: push_fin }, |ev, _| match ev {
            H3Event::PushHeaders { stream_id, push_id, head, fin } => events.push((stream_id, push_id, "hdr", head.status, Vec::new(), fin)),
            H3Event::PushData { stream_id, push_id, data, fin } => events.push((stream_id, push_id, "data", 0, data.to_vec(), fin)),
            H3Event::PushTrailers { stream_id, push_id } => events.push((stream_id, push_id, "trl", 0, Vec::new(), false)),
            other => panic!("unexpected event: {other:?}"),
        }).unwrap();
        assert_eq!((events.len(), (events[0].0, events[0].1, events[0].2, events[0].3, events[0].5), (events[1].0, events[1].1, events[1].2, events[1].3, events[1].5)), (5, (7, 1, "hdr", 103, false), (7, 1, "hdr", 200, false)));
        assert_eq!((events[2].2, events[2].4.as_slice(), events[3].2, events[3].4.as_slice(), events[4].0, events[4].1, events[4].2), ("data", b"hello ".as_slice(), "data", b"world".as_slice(), 7, 1, "trl"));
    }

    #[test] fn outbound_webtransport_uni_bidi_streams_and_capsules_roundtrip() {
        let wt_cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(4);
        let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_driver_pair(wt_cfg);
        let wt_req = [(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example.com"), (b":path", b"/session")];
        cdrv.send_request(&mut ctr, 0, &wt_req, None, false).unwrap();
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &bidi_stream(&ctr, 0).0, fin: false }, |_, _| {}).unwrap();
        sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200")], None, false).unwrap();
        cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &bidi_stream(&str_tr, 0).0, fin: false }, |_, _| {}).unwrap();
        assert!(sdrv.connection().is_webtransport_session(0) && cdrv.connection().is_webtransport_session(0));
        assert_eq!((cdrv.open_webtransport_uni_stream(&mut ctr, 7, 0), cdrv.open_webtransport_uni_stream(&mut ctr, 6, 4), cdrv.open_webtransport_bidi_stream(&mut ctr, 5, 0), sdrv.open_webtransport_bidi_stream(&mut str_tr, 4, 0)), (Err(H3Error::IdError), Err(H3Error::IdError), Err(H3Error::IdError), Err(H3Error::IdError)));
        ctr.budget = Some(3); cdrv.open_webtransport_uni_stream(&mut ctr, 6, 0).unwrap(); cdrv.send_webtransport_uni_data(&mut ctr, 6, b"hello-wt-uni", true).unwrap();
        assert!(cdrv.has_pending_writes()); ctr.budget = None; cdrv.flush_pending(&mut ctr).unwrap(); assert!(!cdrv.has_pending_writes());
        let (wt_uni_wire, wt_uni_fin) = uni_stream(&ctr, 6); assert!(wt_uni_fin); let mut rx_uni = Vec::new();
        sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 6, data: &wt_uni_wire, fin: wt_uni_fin }, |ev, _| if let H3Event::WebTransportUniData { stream_id, session_id, data, fin } = ev { rx_uni.push((stream_id, session_id, data.to_vec(), fin)); }).unwrap();
        assert_eq!(rx_uni, vec![(6, 0, b"hello-wt-uni".to_vec(), true)]);
        cdrv.open_webtransport_bidi_stream(&mut ctr, 4, 0).unwrap(); cdrv.send_webtransport_bidi_data(&mut ctr, 4, b"ping-bidi", false).unwrap();
        let (w4, f4) = bidi_stream(&ctr, 4); assert!(!f4); let mut rx_bidi = Vec::new();
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 4, data: &w4, fin: false }, |ev, _| if let H3Event::WebTransportBidiData { stream_id, session_id, data, fin } = ev { rx_bidi.push((stream_id, session_id, data.to_vec(), fin)); }).unwrap();
        assert_eq!(rx_bidi, vec![(4, 0, b"ping-bidi".to_vec(), false)]);
        sdrv.open_webtransport_bidi_stream(&mut str_tr, 1, 0).unwrap(); sdrv.send_webtransport_bidi_data(&mut str_tr, 1, b"srv-bidi", true).unwrap();
        let (w1, f1) = bidi_stream(&str_tr, 1); assert!(f1); let mut cli_rx_bidi = Vec::new();
        cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 1, data: &w1, fin: f1 }, |ev, _| if let H3Event::WebTransportBidiData { stream_id, session_id, data, fin } = ev { cli_rx_bidi.push((stream_id, session_id, data.to_vec(), fin)); }).unwrap();
        assert_eq!(cli_rx_bidi, vec![(1, 0, b"srv-bidi".to_vec(), true)]);
        let (large_dg, c_bidi0_before) = ([0xab; 300], bidi_stream(&ctr, 0).0.len());
        cdrv.send_capsule(&mut ctr, 0, &Capsule::Datagram { payload: b"dgram-1" }, false).unwrap();
        cdrv.send_capsule(&mut ctr, 0, &Capsule::Datagram { payload: &large_dg }, false).unwrap();
        cdrv.send_capsule(&mut ctr, 0, &Capsule::DrainWebTransportSession, false).unwrap();
        cdrv.send_capsule(&mut ctr, 0, &Capsule::CloseWebTransportSession { error_code: 7, message: b"bye" }, true).unwrap();
        assert_eq!(cdrv.send_capsule(&mut ctr, 8, &Capsule::DrainWebTransportSession, false), Err(H3Error::FrameUnexpected));
        let (c_bidi0_all, c_bidi0_fin) = bidi_stream(&ctr, 0); assert!(c_bidi0_fin);
        let (mut reader, mut decoded_caps) = (CapsuleReader::new(1024), Vec::new());
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &c_bidi0_all[c_bidi0_before..], fin: true }, |ev, _| if let H3Event::Data { data, .. } = ev {
            reader.feed(data, |cap| match cap {
                Capsule::Datagram { payload } => decoded_caps.push((0u64, 0u32, payload.to_vec())),
                Capsule::DrainWebTransportSession => decoded_caps.push((CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION, 0, Vec::new())),
                Capsule::CloseWebTransportSession { error_code, message } => decoded_caps.push((CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION, error_code, message.to_vec())),
                Capsule::Unknown { capsule_type, value } => decoded_caps.push((capsule_type, 0, value.to_vec())),
            }).unwrap();
        }).unwrap();
        reader.finish().unwrap();
        assert_eq!(decoded_caps, vec![(0, 0, b"dgram-1".to_vec()), (0, 0, large_dg.to_vec()), (CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION, 0, Vec::new()), (CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION, 7, b"bye".to_vec())]);
    }

    #[test] fn rfc9412_origin_frame_codec_iterator_driver_and_error_guards() {
        let mut empty_wire = Vec::new(); encode_h3_origin(&[], &mut empty_wire).unwrap();
        assert_eq!((parse_h3_frame(&empty_wire, 1024).unwrap(), H3OriginIter::new(&[]).count()), ((H3Frame::Origin { payload: &[] }, empty_wire.len()), 0));
        let (origins, mut origin_wire, mut reencoded): ([&[u8]; 2], Vec<u8>, Vec<u8>) = ([b"https://example.com", b"https://cdn.example.com:8443"], Vec::new(), Vec::new());
        encode_h3_origin(&origins, &mut origin_wire).unwrap();
        let (H3Frame::Origin { payload }, n) = parse_h3_frame(&origin_wire, 1024).unwrap() else { panic!("expected Origin") };
        assert_eq!((n, H3OriginIter::new(payload).collect::<Result<Vec<_>, _>>().unwrap()), (origin_wire.len(), origins.to_vec()));
        encode_h3_frame(&H3Frame::Origin { payload }, &mut reencoded).unwrap(); assert_eq!(reencoded, origin_wire);
        assert_eq!(encode_h3_origin(&[&vec![b'a'; (u16::MAX as usize) + 1]], &mut Vec::new()), Err(H3Error::FrameError));
        for bad in [&[0x00u8][..], &[0x00, 0x05, b'a', b'b']] { assert_eq!(H3OriginIter::new(bad).next(), Some(Err(H3Error::FrameError))); }
        let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_driver_pair(H3Config::new());
        assert_eq!((cdrv.connection().encode_origin(&origins, &mut Vec::new()), cdrv.send_origin(&mut ctr, &origins)), (Err(H3Error::FrameUnexpected), Err(H3Error::FrameUnexpected)));
        let s_ctrl_before = uni_stream(&str_tr, 3).0.len(); sdrv.send_origin(&mut str_tr, &origins).unwrap();
        let mut received_origins = Vec::new();
        cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 3, data: &uni_stream(&str_tr, 3).0[s_ctrl_before..], fin: false }, |ev, _| {
            assert_eq!(ev.stream_id(), None); let H3Event::Origin { payload } = ev else { panic!("expected Origin, got {ev:?}") };
            received_origins.extend(H3OriginIter::new(payload).map(|o| o.unwrap().to_vec()));
        }).unwrap();
        assert_eq!(received_origins, origins.iter().map(|o| o.to_vec()).collect::<Vec<_>>());
        for err in [sdrv.connection_mut().feed_control_frame(&origin_wire).unwrap_err(), sdrv.connection_mut().feed_request_frame(0, &origin_wire, false).unwrap_err(), sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &origin_wire, fin: false }, |_, _| {}).unwrap_err()] {
            assert_eq!((err, err.h3_error_code()), (H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected));
        }
        let mut bad_origin = Vec::new(); encode_h3_frame(&H3Frame::Origin { payload: &[0x00, 0x05, b'h', b'i'] }, &mut bad_origin).unwrap();
        assert_eq!(cdrv.connection_mut().feed_control_frame(&bad_origin), Err(H3Error::FrameError));
        let (mut cli_push, mut sw, mut p_hdr) = (H3Connection::new_client_established(H3Config::new()), Vec::new(), Vec::new());
        encode_h3_settings(&[], &mut sw).unwrap(); cli_push.feed_control_frame(&sw).unwrap(); cli_push.encode_max_push_id(2, &mut Vec::new()).unwrap();
        UniStreamType::Push.encode(&mut p_hdr).unwrap(); encode_varint_vec(0, &mut p_hdr).unwrap();
        let (_, n0) = cli_push.open_uni_stream(7, &p_hdr).unwrap(); cli_push.bind_push_stream(7, &p_hdr[n0..]).unwrap();
        let push_err = cli_push.feed_push_frame(7, &origin_wire, false).unwrap_err();
        assert_eq!((push_err, push_err.h3_error_code()), (H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected));
    }
    }
}

mod push_wt {
    marbhttp_header_secure::compact_items! {
    use crate::common::{bidi_stream, mk_frame, mk_hdrs as mk_headers_frame, mk_settings as mk_settings_frame, uni_bytes, MockTransport};
    use marbhttp_h3::*;
    fn mk_push_promise_frame(push_id: u64, h: &[(&[u8], &[u8])]) -> Vec<u8> { let (mut e, mut o) = (QpackEncoder::new(0, true), Vec::new()); e.encode_field_section(h, &mut o, None); mk_frame(&H3Frame::PushPromise { push_id, encoded_field_section: &o }) }

    #[test] fn push_promise_lifecycle_validation_and_error_guards() {
        let (mut client, mut server, settings) = (H3Connection::new_client_established(H3Config::new()), H3Connection::new_established(H3Config::new()), mk_settings_frame(&[]));
        client.feed_control_frame(&settings).unwrap(); server.feed_control_frame(&settings).unwrap();
        let promised_req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"cdn.example.com"), (b":path", b"/assets/app.js")];
        assert_eq!(server.encode_push_promise(0, 0, &promised_req, &mut Vec::new(), None), Err(H3Error::IdError));
        let err = client.feed_request_frame(0, &mk_push_promise_frame(0, &promised_req), false).unwrap_err();
        assert_eq!((err, err.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));
        assert_eq!(server.encode_max_push_id(2, &mut Vec::new()), Err(H3Error::FrameUnexpected));
        let mut max_push_wire = Vec::new(); client.encode_max_push_id(2, &mut max_push_wire).unwrap();
        assert_eq!((client.local_max_push_id(), client.encode_max_push_id(1, &mut Vec::new())), (Some(2), Err(H3Error::IdError)));
        assert_eq!((server.feed_control_frame(&max_push_wire).unwrap().0, server.peer_max_push_id()), (H3Event::MaxPushId { push_id: 2 }, Some(2)));
        let mut pp_wire = Vec::new(); server.encode_push_promise(0, 1, &promised_req, &mut pp_wire, None).unwrap();
        for bad_pid in [1u64, 3] { assert_eq!(server.encode_push_promise(0, bad_pid, &promised_req, &mut Vec::new(), None), Err(H3Error::IdError)); }
        let (ev, consumed) = client.feed_request_frame(0, &pp_wire, false).unwrap();
        let H3Event::PushPromise { stream_id, push_id, head } = ev else { panic!("expected PushPromise, got {ev:?}") };
        assert_eq!((consumed, stream_id, push_id, head.method(client.header_scratch()), head.path(client.header_scratch()), head.authority(client.header_scratch())), (pp_wire.len(), 0, 1, b"GET".as_slice(), Some(b"/assets/app.js".as_slice()), Some(b"cdn.example.com".as_slice())));
        for bad_wire in [&pp_wire[..], &mk_push_promise_frame(3, &promised_req)] { let e = client.feed_request_frame(0, bad_wire, false).unwrap_err(); assert_eq!((e, e.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError)); }
        let bad_req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"cdn.example.com"), (b":path", b"/bad"), (b"connection", b"keep-alive")];
        assert_eq!(client.feed_request_frame(0, &mk_push_promise_frame(2, &bad_req), false).unwrap_err().h3_error_code(), H3ErrorCode::MessageError);
        let srv_err = server.feed_request_frame(0, &pp_wire, false).unwrap_err();
        assert_eq!((srv_err, srv_err.h3_error_code()), (H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected));
    }

    #[test] fn incoming_push_uni_stream_headers_data_trailers_and_guards() {
        let (mut client, mut server, settings, mut max_wire, mut push_wire) = (H3Connection::new_client_established(H3Config::new()), H3Connection::new_established(H3Config::new()), mk_settings_frame(&[]), Vec::new(), Vec::new());
        client.feed_control_frame(&settings).unwrap(); server.feed_control_frame(&settings).unwrap();
        client.encode_max_push_id(4, &mut max_wire).unwrap(); server.feed_control_frame(&max_wire).unwrap();
        server.encode_push_stream_header(2, &mut push_wire).unwrap();
        assert_eq!((server.encode_push_stream_header(2, &mut Vec::new()), server.encode_push_stream_header(5, &mut Vec::new()), server.open_uni_stream(2, &push_wire)), (Err(H3Error::IdError), Err(H3Error::IdError), Err(H3Error::StreamCreationError)));
        for f in [mk_headers_frame(&[(b":status", b"103")]), mk_headers_frame(&[(b":status", b"200"), (b"content-length", b"5"), (b"content-type", b"text/plain")]), mk_frame(&H3Frame::Data { payload: b"hello" }), mk_headers_frame(&[(b"x-digest", b"sha256=ok")])] { push_wire.extend_from_slice(&f); }
        let (mut cdrv, mut ctr, mut events) = (H3TransportDriver::new(client), MockTransport::default(), Vec::new());
        for (idx, chunk) in push_wire.chunks(1).enumerate() {
            cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 7, data: chunk, fin: idx + 1 == push_wire.len() }, |ev, _| match ev {
                H3Event::PushHeaders { stream_id, push_id, head, fin } => events.push((stream_id, push_id, "headers", head.status, Vec::new(), fin)),
                H3Event::PushData { stream_id, push_id, data, fin } => events.push((stream_id, push_id, "data", 0, data.to_vec(), fin)),
                H3Event::PushTrailers { stream_id, push_id } => events.push((stream_id, push_id, "trailers", 0, Vec::new(), false)),
                other => panic!("unexpected event on push stream: {other:?}"),
            }).unwrap();
        }
        assert_eq!((events.len(), events[0].0, events[0].1, events[0].2, events[0].3, events[1].3, events[2].2, events[2].4.as_slice(), events[3].2), (4, 7, 2, "headers", 103, 200, "data", b"hello".as_slice(), "trailers"));
        for (sid, pid) in [(11u64, 2u64), (15, 5)] {
            let mut w = Vec::new(); UniStreamType::Push.encode(&mut w).unwrap(); encode_varint_vec(pid, &mut w).unwrap();
            let err = cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: sid, data: &w, fin: false }, |_, _| {}).unwrap_err();
            assert_eq!((err, err.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));
        }
    }

    #[test] fn transport_driver_outbound_push_apis_and_cancel_push_guards() {
        let (mut cdrv, mut sdrv, mut ctr, mut str_tr) = (H3TransportDriver::new(H3Connection::new_client_established(H3Config::new())), H3TransportDriver::new(H3Connection::new_established(H3Config::new())), MockTransport::default(), MockTransport::default());
        cdrv.open_local_control_stream(&mut ctr, 2).unwrap(); sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
        sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 2, data: &uni_bytes(&ctr.uni, 2), fin: false }, |_, _| {}).unwrap();
        cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 3, data: &uni_bytes(&str_tr.uni, 3), fin: false }, |_, _| {}).unwrap();
        let ctrl_before = uni_bytes(&ctr.uni, 2).len();
        cdrv.send_max_push_id(&mut ctr, 3).unwrap(); cdrv.send_cancel_push(&mut ctr, 2).unwrap(); assert_eq!(cdrv.send_cancel_push(&mut ctr, 4), Err(H3Error::IdError));
        let mut ctrl_evs = Vec::new();
        sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 2, data: &uni_bytes(&ctr.uni, 2)[ctrl_before..], fin: false }, |ev, _| match ev {
            H3Event::MaxPushId { push_id } => ctrl_evs.push(("max", push_id)),
            H3Event::CancelPush { push_id } => ctrl_evs.push(("cancel", push_id)),
            other => panic!("unexpected control event: {other:?}"),
        }).unwrap();
        assert_eq!(ctrl_evs, vec![("max", 3), ("cancel", 2)]);
        let promised_req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"push.example.com"), (b":path", b"/style.css")];
        assert_eq!((sdrv.send_push_promise(&mut str_tr, 0, 2, &promised_req), sdrv.open_push_stream(&mut str_tr, 7, 2)), (Err(H3Error::IdError), Err(H3Error::IdError)));
        sdrv.send_push_promise(&mut str_tr, 0, 1, &promised_req).unwrap(); sdrv.open_push_stream(&mut str_tr, 7, 1).unwrap();
        assert_eq!(sdrv.open_push_stream(&mut str_tr, 6, 0), Err(H3Error::IdError));
        let mut got_pp = None;
        cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &bidi_stream(&str_tr.bidi, 0).0, fin: false }, |ev, _| if let H3Event::PushPromise { stream_id, push_id, .. } = ev { got_pp = Some((stream_id, push_id)); }).unwrap();
        assert_eq!(got_pp, Some((0, 1)));
        let (mut init_cli, mut init_srv) = (H3Connection::new_client(H3Config::new()), H3Connection::new(H3Config::new()));
        assert_eq!((init_cli.encode_max_push_id(1, &mut Vec::new()), init_srv.encode_push_stream_header(0, &mut Vec::new())), (Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState)));
    }

    #[test] fn webtransport_settings_negotiation_and_zero_rtt_guards() {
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
        encode_varint_vec(H3SettingId::EnableWebTransport.as_u64(), &mut bad_payload).unwrap(); encode_varint_vec(2, &mut bad_payload).unwrap();
        encode_varint_vec(H3FrameType::Settings.as_u64(), &mut bad_wire).unwrap(); encode_varint_vec(bad_payload.len() as u64, &mut bad_wire).unwrap(); bad_wire.extend_from_slice(&bad_payload);
        let mut c2 = H3Connection::new_client_established(cfg);
        assert_eq!(c2.feed_control_frame(&bad_wire), Err(H3Error::SettingsError));
        assert_eq!(c2.feed_control_frame(&mk_settings_frame(&[H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 2 }, H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 4 }])), Err(H3Error::SettingsError));
        let mut zcli = H3Connection::new_client_established(cfg);
        zcli.restore_zero_rtt_settings(PeerSettings::new().with_enable_webtransport(true).with_webtransport_max_sessions(4)).unwrap();
        assert_eq!(zcli.feed_control_frame(&mk_settings_frame(&[H3Setting { id: H3SettingId::EnableWebTransport, value: 1 }, H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 2 }])), Err(H3Error::SettingsError));
    }

    #[test] fn webtransport_uni_and_bidi_stream_framing_and_session_routing() {
        assert_eq!((UNI_STREAM_WEBTRANSPORT, BIDI_STREAM_WEBTRANSPORT), (0x54, 0x41));
        let (mut uni_hdr, mut bidi_hdr) = (Vec::new(), Vec::new());
        encode_webtransport_uni_header(0, &mut uni_hdr).unwrap(); encode_webtransport_bidi_header(12, &mut bidi_hdr).unwrap();
        assert_eq!((decode_webtransport_uni_header(&uni_hdr).unwrap(), decode_webtransport_bidi_header(&bidi_hdr).unwrap()), ((0, uni_hdr.len()), (12, bidi_hdr.len())));
        assert_eq!((encode_webtransport_uni_header(1, &mut Vec::new()), encode_webtransport_bidi_header(2, &mut Vec::new())), (Err(H3Error::IdError), Err(H3Error::IdError)));
        assert_eq!((decode_webtransport_uni_header(&bidi_hdr), decode_webtransport_bidi_header(&uni_hdr)), (Err(H3Error::StreamCreationError), Err(H3Error::FrameUnexpected)));
        let wt_cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_webtransport_max_sessions(1);
        let (mut sdrv, mut str_tr) = (H3TransportDriver::new(H3Connection::new_established(wt_cfg)), MockTransport::default());
        let wt_connect = mk_headers_frame(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example.com"), (b":path", b"/echo")]);
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &wt_connect, fin: false }, |_, _| {}).unwrap();
        assert_eq!((sdrv.connection().is_webtransport_session(0), sdrv.connection().active_webtransport_session_count()), (false, 0));
        sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200")], None, false).unwrap();
        assert_eq!((sdrv.connection().is_webtransport_session(0), sdrv.connection().active_webtransport_session_count()), (true, 1));
        assert_eq!(sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 4, data: &wt_connect, fin: false }, |_, _| {}), Err(H3Error::MaxConcurrentStreamsExceeded));
        let (mut wt_uni, mut rx_uni) = (Vec::new(), Vec::new()); encode_webtransport_uni_header(0, &mut wt_uni).unwrap(); wt_uni.extend_from_slice(b"wt-uni-msg");
        for (i, b) in wt_uni.chunks(1).enumerate() { sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 6, data: b, fin: i + 1 == wt_uni.len() }, |ev, _| if let H3Event::WebTransportUniData { stream_id, session_id, data, fin } = ev { rx_uni.push((stream_id, session_id, data.to_vec(), fin)); }).unwrap(); }
        assert_eq!(rx_uni.iter().flat_map(|e| e.2.iter().copied()).collect::<Vec<_>>(), b"wt-uni-msg"); assert!(rx_uni.iter().all(|e| e.0 == 6 && e.1 == 0) && rx_uni.last().unwrap().3);
        let (mut wt_bidi, mut rx_bidi) = (Vec::new(), Vec::new()); encode_webtransport_bidi_header(0, &mut wt_bidi).unwrap(); wt_bidi.extend_from_slice(b"wt-bidi-msg");
        for (i, b) in wt_bidi.chunks(2).enumerate() { sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 8, data: b, fin: (i + 1) * 2 >= wt_bidi.len() }, |ev, _| if let H3Event::WebTransportBidiData { stream_id, session_id, data, fin } = ev { rx_bidi.push((stream_id, session_id, data.to_vec(), fin)); }).unwrap(); }
        assert_eq!(rx_bidi.iter().flat_map(|e| e.2.iter().copied()).collect::<Vec<_>>(), b"wt-bidi-msg"); assert!(rx_bidi.iter().all(|e| e.0 == 8 && e.1 == 0) && rx_bidi.last().unwrap().3);
        let (mut bad_uni, mut bad_bidi) = (Vec::new(), Vec::new()); encode_webtransport_uni_header(4, &mut bad_uni).unwrap(); encode_webtransport_bidi_header(4, &mut bad_bidi).unwrap();
        assert_eq!(sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 10, data: &bad_uni, fin: false }, |_, _| {}), Err(H3Error::IdError));
        assert_eq!(sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 12, data: &bad_bidi, fin: false }, |_, _| {}), Err(H3Error::IdError));
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &[], fin: true }, |_, _| {}).unwrap();
        assert_eq!((sdrv.connection().is_webtransport_session(0), sdrv.connection().active_webtransport_session_count()), (false, 0));
    }

    #[test] fn webtransport_session_capsules_codec_streaming_and_bounds() {
        assert_eq!((CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION, CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION), (0x2843, 0x78ae));
        let mut wire = Vec::new();
        encode_drain_webtransport_session(&mut wire).unwrap(); encode_close_webtransport_session(42, b"graceful shutdown", &mut wire).unwrap(); encode_capsule(&Capsule::Datagram { payload: b"dg" }, &mut wire).unwrap();
        let (c0, n0) = decode_capsule(&wire, 2048).unwrap(); let (c1, n1) = decode_capsule(&wire[n0..], 2048).unwrap(); let (c2, n2) = decode_capsule(&wire[n0 + n1..], 2048).unwrap();
        assert_eq!((c0, c1, c2, n0 + n1 + n2), (Capsule::DrainWebTransportSession, Capsule::CloseWebTransportSession { error_code: 42, message: b"graceful shutdown" }, Capsule::Datagram { payload: b"dg" }, wire.len()));
        let (mut reader, mut decoded) = (CapsuleReader::new(2048), Vec::new());
        for b in wire.chunks(1) {
            reader.feed(b, |cap| match cap {
                Capsule::DrainWebTransportSession => decoded.push((0x78ae, 0u32, Vec::new())),
                Capsule::CloseWebTransportSession { error_code, message } => decoded.push((0x2843, error_code, message.to_vec())),
                Capsule::Datagram { payload } => decoded.push((0x00, 0, payload.to_vec())),
                Capsule::Unknown { capsule_type, value } => decoded.push((capsule_type, 0, value.to_vec())),
            }).unwrap();
        }
        reader.finish().unwrap();
        assert_eq!(decoded, vec![(0x78ae, 0, Vec::new()), (0x2843, 42, b"graceful shutdown".to_vec()), (0x00, 0, b"dg".to_vec())]);
        assert_eq!((decode_close_webtransport_session(&[0, 1, 2]), decode_close_webtransport_session(&[0, 0, 0, 1, 0xff, 0xfe])), (Err(H3Error::FrameError), Err(H3Error::FrameError)));
        assert_eq!((encode_close_webtransport_session(1, &[0xff, 0xfe], &mut Vec::new()), encode_close_webtransport_session(1, &[b'a'; MAX_WEBTRANSPORT_CLOSE_MSG_LEN + 1], &mut Vec::new())), (Err(H3Error::FrameError), Err(H3Error::FrameError)));
        let mut bad_drain = Vec::new(); encode_varint_vec(CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION, &mut bad_drain).unwrap(); encode_varint_vec(1, &mut bad_drain).unwrap(); bad_drain.push(0x00);
        assert_eq!((decode_capsule(&bad_drain, 64), CapsuleReader::new(64).feed(&bad_drain, |_| {})), (Err(H3Error::FrameError), Err(H3Error::FrameError)));
    }

    #[test] fn wave26d3_wt_capsule_error_scoping_post_close_and_child_purge() {
        assert_eq!((H3Error::CapsuleError.h3_error_code(), H3Error::CapsuleError.scope()), (H3ErrorCode::MessageError, H3ErrorScope::Stream));
        let mut cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(true).with_webtransport_max_sessions(4).with_enable_h3_datagram(true);
        let mut srv = H3Connection::new_established(cfg);
        srv.feed_control_frame(&mk_settings_frame(&[H3Setting { id: H3SettingId::EnableConnectProtocol, value: 1 }, H3Setting { id: H3SettingId::EnableWebTransport, value: 1 }, H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 4 }, H3Setting { id: H3SettingId::H3Datagram, value: 1 }])).unwrap();
        let (mut enc, mut fs) = (QpackEncoder::new(0, true), Vec::new());
        enc.encode_field_section(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt")], &mut fs, None);
        let req = mk_frame(&H3Frame::Headers { encoded_field_section: &fs });
        srv.feed_request_frame(0, &req, false).unwrap();
        let mut resp = Vec::new();
        srv.encode_headers(0, &[(b":status".as_slice(), b"200".as_slice())], &mut resp, None).unwrap();
        assert!(srv.is_webtransport_session(0));
        // Malformed capsule inside DATA returns stream-scoped CapsuleError.
        let mut bad_drain = Vec::new(); encode_varint_vec(CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION, &mut bad_drain).unwrap(); encode_varint_vec(1, &mut bad_drain).unwrap(); bad_drain.push(0);
        assert_eq!(srv.feed_capsule_data(0, &bad_drain, false, |_, _| {}), Err(H3Error::CapsuleError));
        // Valid CLOSE_WEBTRANSPORT_SESSION + trailing bytes in same frame returns CapsuleError.
        let mut close_plus_trail = Vec::new();
        encode_close_webtransport_session(0, b"bye", &mut close_plus_trail).unwrap();
        encode_drain_webtransport_session(&mut close_plus_trail).unwrap();
        assert_eq!(srv.feed_capsule_data(0, &close_plus_trail, false, |_, _| {}), Err(H3Error::CapsuleError));
        // Open a second WT session (sid=4), close it cleanly, then verify non-empty DATA is rejected while clean 0-byte FIN succeeds.
        srv.feed_request_frame(4, &req, false).unwrap();
        resp.clear(); srv.encode_headers(4, &[(b":status".as_slice(), b"200".as_slice())], &mut resp, None).unwrap();
        let mut close_only = Vec::new(); encode_close_webtransport_session(7, b"ok", &mut close_only).unwrap();
        let mut saw_close = false;
        srv.feed_capsule_data(4, &close_only, false, |ev, _| {
            if let H3Event::WebTransportSessionClose { session_id: 4, error_code: 7, .. } = ev { saw_close = true; }
        }).unwrap();
        assert!(saw_close);
        assert_eq!(srv.feed_capsule_data(4, b"nope", false, |_, _| {}), Err(H3Error::CapsuleError));
        assert!(srv.feed_capsule_data(4, b"", true, |_, _| {}).is_ok());
        // Outbound uni stream purged when session closes via driver.
        cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(true).with_webtransport_max_sessions(4).with_enable_h3_datagram(true);
        let (mut sdrv, mut str_tr) = (H3TransportDriver::new(H3Connection::new_established(cfg)), MockTransport::default());
        sdrv.connection_mut().feed_control_frame(&mk_settings_frame(&[H3Setting { id: H3SettingId::EnableConnectProtocol, value: 1 }, H3Setting { id: H3SettingId::EnableWebTransport, value: 1 }, H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 4 }, H3Setting { id: H3SettingId::H3Datagram, value: 1 }])).unwrap();
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req, fin: false }, |_, _| {}).unwrap();
        sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200")], None, false).unwrap();
        sdrv.open_webtransport_uni_stream(&mut str_tr, 15, 0).unwrap();
        sdrv.reset_bidi_stream(0);
        assert_eq!(sdrv.connection().webtransport_uni_session(15), None);
    }

    #[test] fn wave26d3_push_goaway_bounds_and_extended_connect_protocol_gating() {
        // 1. Server with !enable_connect_protocol must reject :protocol != "webtransport" with InvalidPseudoHeader.
        let mut srv_no_ext = H3Connection::new_established(H3Config::new());
        let (mut enc, mut fs) = (QpackEncoder::new(0, true), Vec::new());
        enc.encode_field_section(&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example"), (b":path", b"/chat")], &mut fs, None);
        let ws_req = mk_frame(&H3Frame::Headers { encoded_field_section: &fs });
        assert_eq!(srv_no_ext.feed_request_frame(0, &ws_req, false), Err(H3Error::InvalidPseudoHeader));

        // 2. Server push stream header rejects push_id >= peer_goaway_id with RequestRejected.
        let mut srv = H3Connection::new_established(H3Config::new());
        srv.feed_control_frame(&mk_settings_frame(&[])).unwrap();
        srv.feed_control_frame(&mk_frame(&H3Frame::MaxPushId { push_id: 10 })).unwrap();
        srv.feed_control_frame(&mk_frame(&H3Frame::GoAway { id: 3 })).unwrap();
        assert_eq!(srv.encode_push_stream_header(3, &mut Vec::new()), Err(H3Error::RequestRejected));
        assert!(srv.encode_push_stream_header(2, &mut Vec::new()).is_ok());

        // 3. Client rejects PUSH_PROMISE and bind_push_stream with push_id >= local_goaway_id.
        let mut cli = H3Connection::new_client_established(H3Config::new());
        cli.feed_control_frame(&mk_settings_frame(&[])).unwrap();
        cli.encode_max_push_id(10, &mut Vec::new()).unwrap();
        cli.encode_goaway(4, &mut Vec::new()).unwrap();
        let mut p_hdr = vec![0x01]; encode_varint_vec(4, &mut p_hdr).unwrap();
        assert_eq!(cli.open_uni_stream(15, &p_hdr).unwrap().0, UniStreamType::Push);
        assert_eq!(cli.bind_push_stream(15, &p_hdr[1..]), Err(H3Error::RequestRejected));
        let mut pp_fs = Vec::new();
        enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/p")], &mut pp_fs, None);
        let pp_wire = mk_frame(&H3Frame::PushPromise { push_id: 4, encoded_field_section: &pp_fs });
        let mut req_out = Vec::new();
        let req_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")];
        cli.encode_headers(0, req_hdrs, &mut req_out, None).unwrap();
        assert_eq!(cli.feed_response_frame(0, &pp_wire, false), Err(H3Error::RequestRejected));
    }
    }
}

mod wt_robustness {
    marbhttp_header_secure::compact_items! { use crate::common::{bidi_stream, mk_hdrs as mk_headers_frame, MockTransport}; use marbhttp_h3::*; }

    #[test]
    fn a0016f45_server_head_responses_allow_content_length_without_body() {
        let mut sdrv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
        let mut tr = MockTransport::default();
        let head_req = mk_headers_frame(&[(b":method", b"HEAD"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/asset.bin")]);
        // 1. HEAD with FIN on HEADERS (fast path) -> 200 + content-length: 1234 + empty body + FIN succeeds.
        sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &head_req, fin: true }, |_, _| {}).unwrap();
        let resp_200 = [(b":status".as_slice(), b"200".as_slice()), (b"content-length", b"1234")];
        assert!(sdrv.send_response(&mut tr, 0, &resp_200, None, true).unwrap() > 0);
        assert!(bidi_stream(&tr.bidi, 0).1);

        // 2. HEAD with fin=false on HEADERS followed by empty DATA with fin=true + 100 Continue -> 200 succeeds.
        sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 4, data: &head_req, fin: false }, |_, _| {}).unwrap();
        let mut empty_data = Vec::new();
        encode_h3_frame(&H3Frame::Data { payload: b"" }, &mut empty_data).unwrap();
        sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 4, data: &empty_data, fin: true }, |_, _| {}).unwrap();
        sdrv.send_response(&mut tr, 4, &[(b":status", b"100")], None, false).unwrap();
        assert!(sdrv.send_response(&mut tr, 4, &[(b":status", b"200"), (b"content-length", b"4096")], None, true).unwrap() > 0);

        // 3. HEAD response with non-empty body must still be rejected with ContentLengthMismatch.
        sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 8, data: &head_req, fin: true }, |_, _| {}).unwrap();
        assert_eq!(sdrv.send_response(&mut tr, 8, &[(b":status", b"200"), (b"content-length", b"5")], Some(b"hello"), true), Err(H3Error::ContentLengthMismatch));

        // 4. GET response with content-length > 0 and empty body + FIN must still fail with ContentLengthMismatch.
        let get_req = mk_headers_frame(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/asset.bin")]);
        sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 12, data: &get_req, fin: true }, |_, _| {}).unwrap();
        assert_eq!(sdrv.send_response(&mut tr, 12, &resp_200, None, true), Err(H3Error::ContentLengthMismatch));
    }

    #[test]
    fn a0016f45_peer_opened_wt_bidi_preserves_mapping_on_inbound_fin() {
        let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true);
        let mut sdrv = H3TransportDriver::new(H3Connection::new_established(cfg));
        let mut tr = MockTransport::default();
        let wt_connect = mk_headers_frame(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example.com"), (b":path", b"/echo")]);
        sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &wt_connect, fin: false }, |_, _| {}).unwrap();
        sdrv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();
        assert!(sdrv.connection().is_webtransport_session(0));

        // Case A: peer opens WT bidi stream 4 with header + payload + fin=true in a single event (handle_wt_bidi_open_cold).
        let mut wt_open = Vec::new();
        encode_webtransport_bidi_header(0, &mut wt_open).unwrap();
        wt_open.extend_from_slice(b"ping");
        let mut got = Vec::new();
        sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 4, data: &wt_open, fin: true }, |ev, _| {
            if let H3Event::WebTransportBidiData { stream_id, session_id, data, fin } = ev {
                got.push((stream_id, session_id, data.to_vec(), fin));
            }
        })
        .unwrap();
        assert_eq!(got, vec![(4, 0, b"ping".to_vec(), true)]);
        assert_eq!(sdrv.connection().webtransport_bidi_session(4), Some(0));
        assert_eq!(sdrv.send_webtransport_bidi_data(&mut tr, 4, b"pong", true).unwrap(), 4);
        assert_eq!(bidi_stream(&tr.bidi, 4).0, b"pong");
        assert!(bidi_stream(&tr.bidi, 4).1);
        assert_eq!(sdrv.connection().webtransport_bidi_session(4), None);
        assert_eq!(sdrv.send_webtransport_bidi_data(&mut tr, 4, b"extra", true), Err(H3Error::IdError));

        // Case B: peer opens WT bidi stream 8 with fin=false, then sends data + fin=true (handle_bidi_data).
        let mut wt_hdr = Vec::new();
        encode_webtransport_bidi_header(0, &mut wt_hdr).unwrap();
        sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 8, data: &wt_hdr, fin: false }, |_, _| {}).unwrap();
        sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 8, data: b"req", fin: true }, |_, _| {}).unwrap();
        assert_eq!(sdrv.connection().webtransport_bidi_session(8), Some(0));
        assert_eq!(sdrv.send_webtransport_bidi_data(&mut tr, 8, b"res-", false).unwrap(), 4);
        assert_eq!(sdrv.send_webtransport_bidi_data(&mut tr, 8, b"ok", true).unwrap(), 2);
        assert_eq!(bidi_stream(&tr.bidi, 8).0, b"res-ok");
        assert_eq!(sdrv.connection().webtransport_bidi_session(8), None);

        // Case C: server sends outbound FIN first while peer inbound is still open, then peer sends data + FIN.
        sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 12, data: &wt_hdr, fin: false }, |_, _| {}).unwrap();
        assert_eq!(sdrv.send_webtransport_bidi_data(&mut tr, 12, b"early-fin", true).unwrap(), 9);
        assert_eq!(sdrv.send_webtransport_bidi_data(&mut tr, 12, b"dup", false), Err(H3Error::IdError));
        assert_eq!(sdrv.connection().webtransport_bidi_session(12), Some(0));
        let mut got_c = Vec::new();
        sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 12, data: b"tail", fin: true }, |ev, _| {
            if let H3Event::WebTransportBidiData { stream_id, session_id, data, fin } = ev {
                got_c.push((stream_id, session_id, data.to_vec(), fin));
            }
        })
        .unwrap();
        assert_eq!(got_c, vec![(12, 0, b"tail".to_vec(), true)]);
        assert_eq!(sdrv.connection().webtransport_bidi_session(12), None);

        // Case D: closing the WT session rejects subsequent replies on half-closed peer-opened bidi streams.
        sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 16, data: &wt_open, fin: true }, |_, _| {}).unwrap();
        sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &[], fin: true }, |_, _| {}).unwrap();
        assert!(!sdrv.connection().is_webtransport_session(0));
        assert_eq!(sdrv.send_webtransport_bidi_data(&mut tr, 16, b"late", true), Err(H3Error::IdError));
    }

    #[test]
    fn a0016f45_webtransport_enable_sets_nonzero_default_session_cap() {
        let default_wt = H3Config::new().with_enable_webtransport(true);
        assert!(default_wt.enable_webtransport);
        assert!(default_wt.webtransport_max_sessions > 0);
        assert_eq!(default_wt.webtransport_max_sessions, 64);

        // Explicit override after or before with_enable_webtransport(true) is preserved.
        let cap_after = H3Config::new().with_enable_webtransport(true).with_webtransport_max_sessions(2);
        assert_eq!(cap_after.webtransport_max_sessions, 2);
        let cap_before = H3Config::new().with_webtransport_max_sessions(3).with_enable_webtransport(true);
        assert_eq!(cap_before.webtransport_max_sessions, 3);
        let explicit_zero = H3Config::new().with_enable_webtransport(true).with_webtransport_max_sessions(0);
        assert_eq!(explicit_zero.webtransport_max_sessions, 0);
        let disabled = H3Config::new().with_enable_webtransport(false);
        assert_eq!(disabled.webtransport_max_sessions, 0);

        // Enforce default cap of 64 concurrent sessions.
        let mut conn = H3Connection::new_established(default_wt);
        for i in 0..64u64 {
            conn.register_webtransport_session(i * 4).unwrap();
        }
        assert_eq!(conn.active_webtransport_session_count(), 64);
        assert_eq!(conn.register_webtransport_session(64 * 4), Err(H3Error::MaxConcurrentStreamsExceeded));
    }
}

mod wt_capsules_parity {
    use crate::common::{self as bidi, mk_frame, mk_settings, mk_uni, uni_bytes, MockTransport};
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
        let custom_req: &[(&[u8], &[u8])] =
            &[(b":method", b"CONNECT"), (b":protocol", b"x-custom-tunnel"), (b":scheme", b"https"), (b":authority", b"custom.example.com"), (b":path", b"/tun"), (b"capsule-protocol", b"?1")];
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

    #[test]
    fn wt_locally_opened_bidi_replies_resets_and_limit_enforcement() {
        // 1. Outbound FIN on locally-opened WT bidi stream keeps inbound half open for multi-chunk peer replies.
        let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_wt_pair(4);
        assert_eq!(cdrv.open_webtransport_bidi_stream(&mut ctr, 5, 0), Err(H3Error::IdError));
        assert_eq!(sdrv.open_webtransport_bidi_stream(&mut str_tr, 4, 0), Err(H3Error::IdError));
        cdrv.open_webtransport_bidi_stream(&mut ctr, 4, 0).unwrap();
        assert_eq!(cdrv.open_webtransport_bidi_stream(&mut ctr, 4, 0), Err(H3Error::IdError));
        cdrv.send_webtransport_bidi_data(&mut ctr, 4, b"req", true).unwrap();
        // Further outbound writes after FIN are rejected, while inbound replies still succeed.
        assert_eq!(cdrv.send_webtransport_bidi_data(&mut ctr, 4, b"late", false), Err(H3Error::IdError));

        let (wire_c, fin_c) = bidi::bidi_stream(&ctr.bidi, 4);
        assert!(fin_c);
        let mut s_rx = Vec::new();
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 4, data: &wire_c, fin: true }, |ev, _| {
            if let H3Event::WebTransportBidiData { session_id: 0, stream_id: 4, data, .. } = ev {
                s_rx.extend_from_slice(data);
            }
        })
        .unwrap();
        assert_eq!(s_rx, b"req");

        sdrv.send_webtransport_bidi_data(&mut str_tr, 4, b"rep-1-", false).unwrap();
        sdrv.send_webtransport_bidi_data(&mut str_tr, 4, b"rep-2", true).unwrap();
        let mut c_rx = (Vec::new(), false);
        for (_, chunk, fin) in str_tr.bidi.drain(..).filter(|(id, _, _)| *id == 4) {
            cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 4, data: &chunk, fin }, |ev, _| {
                if let H3Event::WebTransportBidiData { session_id: 0, stream_id: 4, data, fin } = ev {
                    c_rx.0.extend_from_slice(data);
                    c_rx.1 |= fin;
                }
            })
            .unwrap();
        }
        assert_eq!(c_rx, (b"rep-1-rep-2".to_vec(), true));
        assert_eq!(cdrv.connection().webtransport_bidi_session(4), None);

        // 2. Peer STOP_SENDING on a locally-opened WT bidi stream aborts outbound writes while keeping inbound replies intact.
        cdrv.open_webtransport_bidi_stream(&mut ctr, 8, 0).unwrap();
        cdrv.send_webtransport_bidi_data(&mut ctr, 8, b"half", false).unwrap();
        let mut saw_stop = false;
        cdrv.process_event(&mut ctr, TransportEvent::BidiStreamStopSending { stream_id: 8, error_code: H3ErrorCode::RequestCancelled }, |ev, _| {
            saw_stop |= matches!(ev, H3Event::StreamStopSending { stream_id: 8, error_code: H3ErrorCode::RequestCancelled });
        })
        .unwrap();
        assert!(saw_stop);
        assert_eq!(cdrv.send_webtransport_bidi_data(&mut ctr, 8, b"blocked", false), Err(H3Error::IdError));
        let mut got_after_stop = Vec::new();
        cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 8, data: b"server-reply", fin: true }, |ev, _| {
            if let H3Event::WebTransportBidiData { session_id: 0, stream_id: 8, data, fin: true } = ev {
                got_after_stop.extend_from_slice(data);
            }
        })
        .unwrap();
        assert_eq!(got_after_stop, b"server-reply");
        assert_eq!(cdrv.connection().webtransport_bidi_session(8), None);

        // 3. Limit enforcement: opening WT bidi streams up to metadata_cap (64) succeeds, 65th fails with MaxConcurrentStreamsExceeded,
        //    and resetting a stream reclaims capacity immediately.
        let cfg = H3Config::new().with_enable_webtransport(true).with_webtransport_max_sessions(4).with_max_concurrent_streams(8);
        let (mut c2, mut ct2, mut s2, mut st2) =
            (H3TransportDriver::new(H3Connection::new_client_established(cfg)), MockTransport::default(), H3TransportDriver::new(H3Connection::new_established(cfg)), MockTransport::default());
        c2.open_local_control_stream(&mut ct2, 2).unwrap();
        s2.open_local_control_stream(&mut st2, 3).unwrap();
        s2.process_event(&mut st2, TransportEvent::UniStreamData { stream_id: 2, data: &uni_bytes(&ct2.uni, 2), fin: false }, |_, _| {}).unwrap();
        c2.process_event(&mut ct2, TransportEvent::UniStreamData { stream_id: 3, data: &uni_bytes(&st2.uni, 3), fin: false }, |_, _| {}).unwrap();
        c2.send_request(&mut ct2, 0, &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/lim")], None, false).unwrap();
        let (req_wire, _) = bidi::bidi_stream(&ct2.bidi, 0);
        s2.process_event(&mut st2, TransportEvent::BidiStreamData { stream_id: 0, data: &req_wire, fin: false }, |_, _| {}).unwrap();
        s2.send_response(&mut st2, 0, &[(b":status", b"200")], None, false).unwrap();
        let (resp_wire, _) = bidi::bidi_stream(&st2.bidi, 0);
        c2.process_event(&mut ct2, TransportEvent::BidiStreamData { stream_id: 0, data: &resp_wire, fin: false }, |_, _| {}).unwrap();

        for i in 1..=64u64 {
            c2.open_webtransport_bidi_stream(&mut ct2, i * 4, 0).unwrap();
        }
        assert_eq!(c2.open_webtransport_bidi_stream(&mut ct2, 65 * 4, 0), Err(H3Error::MaxConcurrentStreamsExceeded));
        c2.reset_stream(&mut ct2, 4, H3ErrorCode::RequestCancelled).unwrap();
        assert_eq!(c2.connection().webtransport_bidi_session(4), None);
        c2.open_webtransport_bidi_stream(&mut ct2, 65 * 4, 0).unwrap();
        assert_eq!(c2.connection().webtransport_bidi_session(65 * 4), Some(0));
    }
}

mod security_dos_and_uni_isolation {
    use crate::common::{mk_frame, MockTransport};
    use marbhttp_h3::*;

    fn mk_headers_frame(hdrs: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut blk = Vec::new();
        QpackEncoder::new(0, false).encode_field_section(hdrs, &mut blk, None);
        mk_frame(&H3Frame::Headers { encoded_field_section: &blk })
    }

    #[test]
    fn aggregate_capsule_buffered_bytes_enforced_tracked_and_drained() {
        let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(4).with_max_total_buffered_bytes(1024);
        let mut drv = H3TransportDriver::new(H3Connection::new_established(cfg));
        let mut tr = MockTransport::default();

        let wt_req = mk_headers_frame(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"cap.example"), (b":path", b"/wt")]);

        // Open 3 concurrent WebTransport sessions on streams 0, 4, 8.
        for sid in [0u64, 4, 8] {
            drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: sid, data: &wt_req, fin: false }, |_, _| {}).unwrap();
            drv.send_response(&mut tr, sid, &[(b":status", b"200")], None, false).unwrap();
        }
        assert_eq!(drv.connection().capsule_buffered_bytes(), 0);
        assert_eq!(drv.buffered_stream_bytes(), 0);

        // Build a partial capsule: capsule type = 0x00 (Datagram), length = 500 (2-byte varint), plus 400 payload bytes.
        let mut partial_cap = Vec::new();
        encode_varint_vec(0x00, &mut partial_cap).unwrap();
        encode_varint_vec(500, &mut partial_cap).unwrap();
        partial_cap.extend_from_slice(&[0xaa; 400]);
        let partial_data_frame = mk_frame(&H3Frame::Data { payload: &partial_cap });

        // Stream 0 buffers 400 capsule bytes (< 1024).
        drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &partial_data_frame, fin: false }, |_, _| {}).unwrap();
        assert_eq!(drv.connection().capsule_buffered_bytes(), 400);
        assert_eq!(drv.buffered_stream_bytes(), 400);

        // Stream 4 buffers another 400 capsule bytes (aggregate = 800 <= 1024).
        drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 4, data: &partial_data_frame, fin: false }, |_, _| {}).unwrap();
        assert_eq!(drv.connection().capsule_buffered_bytes(), 800);
        assert_eq!(drv.buffered_stream_bytes(), 800);

        // Stream 8 tries to buffer another 400 capsule bytes (would exceed 1024) -> FrameTooLarge!
        // Note: FrameTooLarge on a bidi stream is connection-fatal (not stream-scoped) OR returned directly.
        let res = drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 8, data: &partial_data_frame, fin: false }, |_, _| {});
        assert_eq!(res, Err(H3Error::FrameTooLarge));
        assert!(drv.connection().capsule_buffered_bytes() <= 1024);

        // Complete stream 0's capsule (remaining 100 bytes) -> stream 0 capsule drains (-400).
        let rest_frame = mk_frame(&H3Frame::Data { payload: &[0xbb; 100] });
        let mut saw_cap = false;
        drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &rest_frame, fin: false }, |ev, _| {
            if let H3Event::Capsule { stream_id: 0, capsule: Capsule::Datagram { payload } } = ev {
                assert_eq!(payload.len(), 500);
                saw_cap = true;
            }
        })
        .unwrap();
        assert!(saw_cap);
        assert_eq!(drv.connection().capsule_buffered_bytes(), 400);
        assert_eq!(drv.buffered_stream_bytes(), 400);

        // Reset stream 4 -> its partial capsule reader is removed and capsule_buffered_bytes drops to 0.
        drv.process_event(&mut tr, TransportEvent::BidiStreamReset { stream_id: 4, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}).unwrap();
        assert_eq!(drv.connection().capsule_buffered_bytes(), 0);
        assert_eq!(drv.buffered_stream_bytes(), 0);
    }

    #[test]
    fn server_wt_session_promotion_on_2xx_and_rejection_cleanup_both_encoders() {
        let wt_req = mk_headers_frame(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/sess")]);

        // Test both static-only (encode_headers_fused_static) and dynamic QPACK (encode_headers) paths.
        for dyn_cap in [0usize, 4096usize] {
            let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(1).with_qpack_max_table_capacity(dyn_cap);
            let mut srv = H3Connection::new_established(cfg);
            let mut out = Vec::new();
            let mut enc_inst = Vec::new();

            // 1. Incoming CONNECT is pending (NOT yet active), and counts against max_sessions=1.
            srv.feed_request_frame(0, &wt_req, false).unwrap();
            assert!(!srv.is_webtransport_session(0));
            assert_eq!(srv.active_webtransport_session_count(), 0);
            assert!(srv.is_extended_connect_stream(0));
            assert_eq!(srv.feed_request_frame(4, &wt_req, false), Err(H3Error::MaxConcurrentStreamsExceeded));

            // 2. Interim 103 does NOT prematurely promote or clear pending state.
            srv.encode_headers(0, &[(b":status", b"103")], &mut out, Some(&mut enc_inst)).unwrap();
            assert!(!srv.is_webtransport_session(0));
            assert!(srv.is_extended_connect_stream(0));

            // 3. Reject with 403 -> clears pending session, clears extended CONNECT flag, removes capsule reader, frees slot.
            out.clear();
            srv.encode_headers(0, &[(b":status", b"403")], &mut out, Some(&mut enc_inst)).unwrap();
            assert!(!srv.is_webtransport_session(0));
            assert_eq!(srv.active_webtransport_session_count(), 0);
            assert!(!srv.is_extended_connect_stream(0));
            assert_eq!(srv.capsule_buffered_bytes(), 0);

            // 4. Subsequent session on stream 8 now fits in the freed slot and promotes on 200 OK.
            srv.feed_request_frame(8, &wt_req, false).unwrap();
            assert!(!srv.is_webtransport_session(8));
            out.clear();
            srv.encode_headers(8, &[(b":status", b"200")], &mut out, Some(&mut enc_inst)).unwrap();
            assert!(srv.is_webtransport_session(8));
            assert_eq!(srv.active_webtransport_session_count(), 1);
            assert!(srv.is_extended_connect_stream(8));
        }
    }

    #[test]
    fn webtransport_id_varint_single_bind_initiator_and_collision_guards() {
        let cfg = H3Config::new()
            .with_enable_connect_protocol(true)
            .with_enable_h3_datagram(true)
            .with_enable_webtransport(true)
            .with_webtransport_max_sessions(4)
            .with_qpack_max_table_capacity(4096)
            .with_qpack_blocked_streams(4);
        let mut srv = H3Connection::new_established(cfg);

        // 1. register_webtransport_session rejects session_id > MAX_VARINT.
        let over_varint = 1u64 << 62;
        assert_eq!(srv.register_webtransport_session(over_varint), Err(H3Error::IdError));
        srv.register_webtransport_session(0).unwrap();

        // 2. bind_webtransport_uni_stream rejects > MAX_VARINT, wrong initiator, and duplicate bind.
        assert_eq!(srv.bind_webtransport_uni_stream(over_varint | 2, &[0x00]), Err(H3Error::IdError));
        assert_eq!(srv.bind_webtransport_uni_stream(3, &[0x00]), Err(H3Error::IdError)); // server-initiated uni on server
        srv.bind_webtransport_uni_stream(6, &[0x00]).unwrap();
        assert_eq!(srv.bind_webtransport_uni_stream(6, &[0x00]), Err(H3Error::IdError)); // duplicate bind!

        // 3. feed_webtransport_bidi_header rejects > MAX_VARINT, wrong initiator, duplicate bind,
        //    and collisions with active request, blocked stream, active WT session, and pending WT session.
        let wt_bidi_hdr = [0x40, 0x41, 0x00];
        assert_eq!(srv.feed_webtransport_bidi_header(over_varint, &wt_bidi_hdr), Err(H3Error::IdError));
        assert_eq!(srv.feed_webtransport_bidi_header(1, &wt_bidi_hdr), Err(H3Error::IdError)); // server-initiated bidi on server
        assert_eq!(srv.feed_webtransport_bidi_header(0, &wt_bidi_hdr), Err(H3Error::IdError)); // collides with active WT session 0

        // Active HTTP request stream 4 -> collision rejected.
        let req = mk_headers_frame(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.example"), (b":path", b"/")]);
        srv.feed_request_frame(4, &req, false).unwrap();
        assert_eq!(srv.feed_webtransport_bidi_header(4, &wt_bidi_hdr), Err(H3Error::IdError));

        // Pending server WT session on stream 8 -> collision rejected.
        let wt_req = mk_headers_frame(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"a.example"), (b":path", b"/wt")]);
        srv.feed_request_frame(8, &wt_req, false).unwrap();
        assert_eq!(srv.feed_webtransport_bidi_header(8, &wt_bidi_hdr), Err(H3Error::IdError));

        // Blocked QPACK stream 12 -> collision rejected.
        let blocked_hdr = mk_frame(&H3Frame::Headers { encoded_field_section: &[0x02, 0x00, 0x80] });
        assert_eq!(srv.feed_request_frame(12, &blocked_hdr, false).unwrap().0, H3Event::HeadersBlocked { stream_id: 12 });
        assert_eq!(srv.feed_webtransport_bidi_header(12, &wt_bidi_hdr), Err(H3Error::IdError));

        // Valid WT bidi stream 16 binds once, then duplicate bind fails with IdError.
        assert_eq!(srv.feed_webtransport_bidi_header(16, &wt_bidi_hdr).unwrap(), (0, 3));
        assert_eq!(srv.feed_webtransport_bidi_header(16, &wt_bidi_hdr), Err(H3Error::IdError));

        // Client role rejects client-initiated bidi stream (4) as peer-opened WT bidi.
        let mut cli = H3Connection::new_client_established(cfg);
        cli.register_webtransport_session(0).unwrap();
        assert_eq!(cli.feed_webtransport_bidi_header(4, &wt_bidi_hdr), Err(H3Error::IdError));
        assert_eq!(cli.feed_webtransport_bidi_header(1, &wt_bidi_hdr).unwrap(), (0, 3));
    }

    #[test]
    fn wt_session_stream_stopped_closes_session_and_aborts_all_children() {
        let wt_cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(4);

        // Case A: StreamStopped on direct send (send_capsule) on session stream 0.
        {
            let mut sdrv = H3TransportDriver::new(H3Connection::new_established(wt_cfg));
            let mut tr = MockTransport::default();
            let wt_req = mk_headers_frame(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/a")]);
            sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &wt_req, fin: false }, |_, _| {}).unwrap();
            sdrv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();

            // Bind peer uni (6), local uni (7, with queued outbound bytes), peer bidi (4), local bidi (1).
            let mut uni_hdr = Vec::new();
            encode_webtransport_uni_header(0, &mut uni_hdr).unwrap();
            sdrv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 6, data: &uni_hdr, fin: false }, |_, _| {}).unwrap();
            let mut bidi_hdr = Vec::new();
            encode_webtransport_bidi_header(0, &mut bidi_hdr).unwrap();
            sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 4, data: &bidi_hdr, fin: false }, |_, _| {}).unwrap();
            sdrv.open_webtransport_bidi_stream(&mut tr, 1, 0).unwrap();
            tr.stall_uni_id = Some(7);
            sdrv.open_webtransport_uni_stream(&mut tr, 7, 0).unwrap();
            sdrv.send_webtransport_uni_data(&mut tr, 7, b"queued-uni-payload", false).unwrap();
            assert!(sdrv.has_pending_writes());

            // Inject StreamStopped on session stream 0 during direct send_capsule.
            tr.fail_bidi_stream_id = Some(0);
            assert_eq!(sdrv.send_capsule(&mut tr, 0, &Capsule::DrainWebTransportSession, false), Err(H3Error::StreamStopped));
            assert!(!sdrv.connection().is_webtransport_session(0));
            assert_eq!(sdrv.connection().active_webtransport_session_count(), 0);
            assert!(!sdrv.has_pending_writes(), "queued outbound uni child data must be purged");

            let wt_gone = H3ErrorCode::from_u64(0x170d7b68);
            assert!(tr.stopped.contains(&(6, wt_gone)), "peer uni child 6 must receive STOP_SENDING(WT_SESSION_GONE)");
            assert!(tr.resets.contains(&(7, wt_gone)), "local uni child 7 must receive RESET_STREAM(WT_SESSION_GONE)");
            assert!(tr.resets.contains(&(4, wt_gone)) && tr.stopped.contains(&(4, wt_gone)), "peer bidi child 4 must be reset+stopped");
            assert!(tr.resets.contains(&(1, wt_gone)) && tr.stopped.contains(&(1, wt_gone)), "local bidi child 1 must be reset+stopped");
        }

        // Case B: StreamStopped during flush_pending on session stream 0.
        {
            let mut sdrv = H3TransportDriver::new(H3Connection::new_established(wt_cfg));
            let mut tr = MockTransport::default();
            let wt_req = mk_headers_frame(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/b")]);
            sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &wt_req, fin: false }, |_, _| {}).unwrap();
            sdrv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();

            // Queue outbound data on session 0 and on local uni child 7.
            let mut bidi_hdr = Vec::new();
            encode_webtransport_bidi_header(0, &mut bidi_hdr).unwrap();
            sdrv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 4, data: &bidi_hdr, fin: false }, |_, _| {}).unwrap();
            tr.stall_uni_id = Some(7);
            sdrv.open_webtransport_uni_stream(&mut tr, 7, 0).unwrap();
            sdrv.send_webtransport_uni_data(&mut tr, 7, b"pending-uni", false).unwrap();
            tr.budget = Some(1);
            sdrv.send_capsule(&mut tr, 0, &Capsule::DrainWebTransportSession, false).unwrap();
            assert!(sdrv.has_pending_writes());

            // Unstall bidi and inject StreamStopped on session 0 during flush_pending.
            tr.budget = None;
            tr.fail_bidi_stream_id = Some(0);
            assert_eq!(sdrv.flush_pending(&mut tr), Err(H3Error::StreamStopped));
            assert!(!sdrv.connection().is_webtransport_session(0));
            assert!(!sdrv.has_pending_writes());

            let wt_gone = H3ErrorCode::from_u64(0x170d7b68);
            assert!(tr.resets.contains(&(7, wt_gone)));
            assert!(tr.resets.contains(&(4, wt_gone)) && tr.stopped.contains(&(4, wt_gone)));
        }
    }

    #[test]
    fn push_stream_errors_isolated_and_trailing_critical_bytes_ignored() {
        let cfg = H3Config::new().with_max_uni_streams(4).with_max_body(8).with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4);
        let mut cdrv = H3TransportDriver::new(H3Connection::new_client_established(cfg));
        let mut tr = MockTransport::default();
        cdrv.open_local_control_stream(&mut tr, 2).unwrap();
        cdrv.set_local_qpack_encoder_stream(6);
        cdrv.set_local_qpack_decoder_stream(10);
        cdrv.send_max_push_id(&mut tr, 10).unwrap();

        // Seed a dynamic table entry on the peer QPACK encoder stream (3) so push stream 7
        // references dynamic state (RIC=1) and emits a QPACK StreamCancellation on failure.
        let mut srv_enc = QpackEncoder::new(4096, false);
        let mut enc_inst = Vec::new();
        srv_enc.set_max_table_capacity(4096, Some(&mut enc_inst));
        srv_enc.set_max_blocked_streams(4);
        let mut dyn_bad_fs = Vec::new();
        srv_enc.encode_field_section_for_stream(7, &[(b"x-no-status", b"dyn-val")], &mut dyn_bad_fs, Some(&mut enc_inst));
        let mut enc_uni = Vec::new();
        UniStreamType::QpackEncoder.encode(&mut enc_uni).unwrap();
        enc_uni.extend_from_slice(&enc_inst);
        cdrv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 3, data: &enc_uni, fin: false }, |_, _| {}).unwrap();

        // 1. Push stream 7 fails H3Frame::Headers validation (missing :status) -> isolated, STOP_SENDING sent,
        //    QPACK StreamCancellation flushed, push_streams cleared, trailing 0x00/0x02/0x03 chunks ignored!
        let mut bad_push_hdr = Vec::new();
        UniStreamType::Push.encode(&mut bad_push_hdr).unwrap();
        encode_varint_vec(0, &mut bad_push_hdr).unwrap();
        bad_push_hdr.extend_from_slice(&mk_frame(&H3Frame::Headers { encoded_field_section: &dyn_bad_fs }));
        assert_eq!(cdrv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 7, data: &bad_push_hdr, fin: false }, |_, _| {}), Err(H3Error::InvalidPseudoHeader));
        assert!(tr.closed.is_empty(), "stream-scoped push error must NOT close connection");
        assert!(tr.stopped.iter().any(|&(sid, _)| sid == 7), "failed push stream 7 must send STOP_SENDING");
        assert!(tr.uni.iter().any(|(sid, bytes)| *sid == 10 && !bytes.is_empty()), "QPACK decoder stream must flush StreamCancellation");
        // Trailing chunks starting with 0x00 (Control), 0x02 (QpackEncoder), 0x03 (QpackDecoder) must be ignored safely!
        for b in [0x00u8, 0x02, 0x03] {
            cdrv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 7, data: &[b, 0x01, 0x02], fin: false }, |_, _| {}).unwrap();
        }
        cdrv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 7, data: &[0x00], fin: true }, |_, _| {}).unwrap();

        // 2. Push stream 11 fails H3Frame::Data (BodyTooLarge > 8) -> isolated, STOP_SENDING sent, trailing 0x00 ignored.
        let mut push11 = Vec::new();
        UniStreamType::Push.encode(&mut push11).unwrap();
        encode_varint_vec(1, &mut push11).unwrap();
        push11.extend_from_slice(&mk_headers_frame(&[(b":status", b"200")]));
        push11.extend_from_slice(&mk_frame(&H3Frame::Data { payload: b"0123456789" })); // 10 > max_body(8)
        assert_eq!(cdrv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 11, data: &push11, fin: false }, |_, _| {}), Err(H3Error::BodyTooLarge));
        assert!(tr.closed.is_empty());
        assert!(tr.stopped.iter().any(|&(sid, _)| sid == 11));
        cdrv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 11, data: &[0x00, 0x02, 0x03], fin: true }, |_, _| {}).unwrap();

        // 3. QPACK-unblocked push stream 15 fails validation -> isolated, STOP_SENDING sent, trailing 0x00 ignored.
        enc_inst.clear();
        let mut blocked_bad_fs = Vec::new();
        // Missing :status, references a new dynamic table entry (RIC=2) not yet delivered on stream 3.
        srv_enc.encode_field_section_for_stream(15, &[(b"x-dyn-bad", b"no-status-blocked")], &mut blocked_bad_fs, Some(&mut enc_inst));
        let mut push15 = Vec::new();
        UniStreamType::Push.encode(&mut push15).unwrap();
        encode_varint_vec(2, &mut push15).unwrap();
        push15.extend_from_slice(&mk_frame(&H3Frame::Headers { encoded_field_section: &blocked_bad_fs }));
        cdrv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 15, data: &push15, fin: false }, |_, _| {}).unwrap();
        assert_eq!(cdrv.connection().qpack().blocked_stream_count(), 1);

        cdrv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 3, data: &enc_inst, fin: false }, |_, _| {}).unwrap();
        assert!(tr.stopped.iter().any(|&(sid, _)| sid == 15), "QPACK-unblocked push error must send STOP_SENDING");
        cdrv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 15, data: &[0x00, 0x02, 0x03], fin: true }, |_, _| {}).unwrap();
    }

    #[test]
    fn direct_feed_push_frame_aborts_push_stream_on_data_errors() {
        let cfg = H3Config::new().with_max_body(4);
        let mut cli = H3Connection::new_client_established(cfg);
        cli.encode_max_push_id(10, &mut Vec::new()).unwrap();

        // Case 1: BodyTooLarge removes push stream 7 from push_streams.
        cli.bind_push_stream(7, &[0x00]).unwrap();
        cli.feed_push_frame(7, &mk_headers_frame(&[(b":status", b"200")]), false).unwrap();
        let too_big = mk_frame(&H3Frame::Data { payload: b"12345" });
        assert_eq!(cli.feed_push_frame(7, &too_big, false), Err(H3Error::BodyTooLarge));
        // Subsequent frame on stream 7 fails with IdError because stream 7 was removed from push_streams.
        assert_eq!(cli.feed_push_frame(7, &mk_frame(&H3Frame::Data { payload: b"a" }), true), Err(H3Error::IdError));

        // Case 2: ContentLengthMismatch removes push stream 11 from push_streams.
        cli.bind_push_stream(11, &[0x01]).unwrap();
        cli.feed_push_frame(11, &mk_headers_frame(&[(b":status", b"200"), (b"content-length", b"3")]), false).unwrap();
        let short_fin = mk_frame(&H3Frame::Data { payload: b"ab" });
        assert_eq!(cli.feed_push_frame(11, &short_fin, true), Err(H3Error::ContentLengthMismatch));
        assert_eq!(cli.feed_push_frame(11, &mk_frame(&H3Frame::Data { payload: b"c" }), true), Err(H3Error::IdError));
    }

    #[test]
    fn p1_push_id_set_monotonic_compaction_and_high_id_retention() {
        let cfg = H3Config::new().with_max_concurrent_streams(2); // cap = max(2*4, 64) = 64
        let mut cli = H3Connection::new_client_established(cfg);
        cli.encode_max_push_id(500, &mut Vec::new()).unwrap();
        // Bind out-of-order push IDs 2, 1, then 0 -> contiguous prefix compacts tracked_push_id_count() to 0.
        cli.bind_push_stream(7, &[0x02]).unwrap();
        cli.bind_push_stream(11, &[0x01]).unwrap();
        assert_eq!(cli.tracked_push_id_count(), 2);
        cli.bind_push_stream(15, &[0x00]).unwrap();
        assert_eq!(cli.tracked_push_id_count(), 0);
        // Duplicate of already-compacted push ID 0, 1, 2 must still be rejected.
        assert_eq!(cli.bind_push_stream(19, &[0x00]), Err(H3Error::IdError));
        assert_eq!(cli.bind_push_stream(23, &[0x02]), Err(H3Error::IdError));
        // Insert a high push ID (100) and then >64 lower IDs (3..=75) starting right after the
        // compacted prefix (2, 1, 0). Monotonic compaction advances the watermark past 3..=75,
        // keeping tracked_push_id_count() == 1 and NEVER evicting active high push ID 100.
        let mut p100 = Vec::new();
        encode_varint_vec(100, &mut p100).unwrap();
        cli.bind_push_stream(27, &p100).unwrap();
        cli.release_uni_stream_state(27);
        for (idx, pid) in (3u64..=75).enumerate() {
            let mut v = Vec::new();
            encode_varint_vec(pid, &mut v).unwrap();
            let sid = 31 + (idx as u64) * 4;
            cli.bind_push_stream(sid, &v).unwrap();
            cli.release_uni_stream_state(sid);
        }
        assert_eq!(cli.tracked_push_id_count(), 1);
        // High push ID 100 must still be recognized as duplicate (not evicted early).
        assert_eq!(cli.bind_push_stream(403, &p100), Err(H3Error::IdError));
    }

    #[test]
    fn p1_server_wt_200_with_fin_does_not_promote_session() {
        let wt_cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(1);
        let wt_req: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt-fin.example"), (b":path", b"/session")];
        // 1. H3TransportDriver::send_response with fin=true (fused static encoder path).
        let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = crate::setup_driver_pair(wt_cfg);
        cdrv.send_request(&mut ctr, 0, wt_req, None, false).unwrap();
        let (req_wire, _) = crate::bidi_stream_tr(&ctr, 0);
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req_wire, fin: false }, |_, _| {}).unwrap();
        sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200")], None, true).unwrap();
        assert!(!sdrv.connection().is_webtransport_session(0));
        assert_eq!(sdrv.connection().active_webtransport_session_count(), 0);
        // Deliver 200+fin to client too, then verify server max_sessions=1 still admits stream 4.
        let (resp0_wire, resp0_fin) = crate::bidi_stream_tr(&str_tr, 0);
        assert!(resp0_fin);
        cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &resp0_wire, fin: resp0_fin }, |_, _| {}).unwrap();
        cdrv.send_request(&mut ctr, 4, wt_req, None, false).unwrap();
        let (req4_wire, _) = crate::bidi_stream_tr(&ctr, 4);
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 4, data: &req4_wire, fin: false }, |_, _| {}).unwrap();
        sdrv.send_response(&mut str_tr, 4, &[(b":status", b"200")], None, false).unwrap();
        assert!(sdrv.connection().is_webtransport_session(4));
        assert_eq!(sdrv.connection().active_webtransport_session_count(), 1);

        // 2. H3TransportDriver::send_response_with_modes with fin=true (non-fused modes path).
        let (mut cdrv2, mut ctr2, mut sdrv2, mut str_tr2) = crate::setup_driver_pair(wt_cfg);
        cdrv2.send_request(&mut ctr2, 0, wt_req, None, false).unwrap();
        let (req_wire2, _) = crate::bidi_stream_tr(&ctr2, 0);
        sdrv2.process_event(&mut str_tr2, TransportEvent::BidiStreamData { stream_id: 0, data: &req_wire2, fin: false }, |_, _| {}).unwrap();
        sdrv2.send_response_with_modes(&mut str_tr2, 0, &[(b":status", b"200", IndexingMode::Indexed)], None, true).unwrap();
        assert!(!sdrv2.connection().is_webtransport_session(0));
        assert_eq!(sdrv2.connection().active_webtransport_session_count(), 0);
    }

    #[test]
    fn p1_client_is_drained_waits_for_pending_wt_and_ext_connect() {
        let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(4);
        let mut sw = Vec::new();
        encode_h3_settings(
            &[
                H3Setting { id: H3SettingId::EnableConnectProtocol, value: 1 },
                H3Setting { id: H3SettingId::H3Datagram, value: 1 },
                H3Setting { id: H3SettingId::EnableWebTransport, value: 1 },
                H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 4 },
            ],
            &mut sw,
        )
        .unwrap();

        // 1. Pending client WebTransport CONNECT blocks is_drained() until resolved/reset.
        let mut cli_wt = H3Connection::new_client_established(cfg);
        cli_wt.feed_control_frame(&sw).unwrap();
        cli_wt.encode_headers(0, &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt")], &mut Vec::new(), None).unwrap();
        cli_wt.encode_goaway(0, &mut Vec::new()).unwrap();
        assert!(!cli_wt.is_drained(), "pending client WT CONNECT must prevent is_drained()");
        // Receiving 403 clears pending state -> drained.
        cli_wt.feed_request_frame(0, &mk_headers_frame(&[(b":status", b"403")]), true).unwrap();
        assert!(cli_wt.is_drained());

        // 2. Pending client Extended CONNECT (:protocol=connect-udp) blocks is_drained() until resolved/reset.
        let mut cli_ext = H3Connection::new_client_established(cfg);
        cli_ext.feed_control_frame(&sw).unwrap();
        cli_ext
            .encode_headers(
                0,
                &[(b":method", b"CONNECT"), (b":protocol", b"connect-udp"), (b":scheme", b"https"), (b":authority", b"udp.example"), (b":path", b"/.well-known/masque/udp/192.0.2.6/443/")],
                &mut Vec::new(),
                None,
            )
            .unwrap();
        cli_ext.encode_goaway(0, &mut Vec::new()).unwrap();
        assert!(!cli_ext.is_drained(), "pending client Extended CONNECT must prevent is_drained()");
        cli_ext.reset_request_stream(0);
        assert!(cli_ext.is_drained());
    }

    #[test]
    fn server_wt_bidi_stream_1_succeeds_after_client_stream_0_finishes() {
        let wt_cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(4);
        let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = crate::setup_driver_pair(wt_cfg);

        // 1. Finish client bidi stream 0 (records 0 >> 2 = 0 in server's OutStreamTable::finished).
        let get_req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"wt-collide.example"), (b":path", b"/")];
        cdrv.send_request(&mut ctr, 0, get_req, None, true).unwrap();
        let (req0, fin0) = crate::bidi_stream_tr(&ctr, 0);
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req0, fin: fin0 }, |_, _| {}).unwrap();
        sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200")], Some(b"ok"), true).unwrap();
        let (resp0, rfin0) = crate::bidi_stream_tr(&str_tr, 0);
        cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &resp0, fin: rfin0 }, |_, _| {}).unwrap();

        // 2. Establish WebTransport session on client bidi stream 4.
        let wt_req: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt-collide.example"), (b":path", b"/wt")];
        cdrv.send_request(&mut ctr, 4, wt_req, None, false).unwrap();
        let (req4, _) = crate::bidi_stream_tr(&ctr, 4);
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 4, data: &req4, fin: false }, |_, _| {}).unwrap();
        sdrv.send_response(&mut str_tr, 4, &[(b":status", b"200")], None, false).unwrap();
        let (resp4, _) = crate::bidi_stream_tr(&str_tr, 4);
        cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 4, data: &resp4, fin: false }, |_, _| {}).unwrap();

        // 3. Server opens server-initiated WebTransport bidi stream 1 (1 >> 2 == 0) -> MUST NOT collide with finished client stream 0!
        sdrv.open_webtransport_bidi_stream(&mut str_tr, 1, 4).unwrap();
        sdrv.send_webtransport_bidi_data(&mut str_tr, 1, b"server-wt-hello", true).unwrap();
        let (s1_wire, s1_fin) = crate::bidi_stream_tr(&str_tr, 1);
        let mut got_wt = Vec::new();
        cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 1, data: &s1_wire, fin: s1_fin }, |ev, _| {
            if let H3Event::WebTransportBidiData { stream_id: 1, session_id: 4, data, fin } = ev {
                got_wt.push((data.to_vec(), fin));
            }
        })
        .unwrap();
        assert_eq!(got_wt, vec![(b"server-wt-hello".to_vec(), true)]);

        // 4. Reusing finished client stream 0 on client for WT bidi MUST still return H3Error::IdError.
        assert_eq!(cdrv.open_webtransport_bidi_stream(&mut ctr, 0, 4), Err(H3Error::IdError));
    }

    #[test]
    fn push_and_wt_public_api_coverage() {
        // 1. drain_webtransport_session
        let wt_cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(4);
        let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = crate::setup_driver_pair(wt_cfg);
        let wt_req: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"drain.example"), (b":path", b"/s")];
        cdrv.send_request(&mut ctr, 0, wt_req, None, false).unwrap();
        let (req0, _) = crate::bidi_stream_tr(&ctr, 0);
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req0, fin: false }, |_, _| {}).unwrap();
        sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200")], None, false).unwrap();
        assert!(!sdrv.connection().is_webtransport_session_draining(0));
        sdrv.connection_mut().drain_webtransport_session(0);
        assert!(sdrv.connection().is_webtransport_session_draining(0));

        // 2. encode_push_headers_with_modes, encode_push_trailers_with_modes, push_stream_id, finish_push_stream
        let mut srv = H3Connection::new_established(H3Config::new());
        let mut cli = H3Connection::new_client_established(H3Config::new());
        srv.feed_control_frame(&crate::common::mk_settings(&[])).unwrap();
        let mut max_push_wire = Vec::new();
        cli.encode_max_push_id(8, &mut max_push_wire).unwrap();
        srv.feed_control_frame(&max_push_wire).unwrap();

        let push_hdrs: &[(&[u8], &[u8], IndexingMode)] = &[(b":status", b"200", IndexingMode::Indexed), (b"content-length", b"4", IndexingMode::WithoutIndexing), (b"x-secret", b"tok", IndexingMode::NeverIndexed)];
        let push_trls: &[(&[u8], &[u8], IndexingMode)] = &[(b"x-checksum", b"abc", IndexingMode::NeverIndexed)];

        // Client role rejected
        assert_eq!(cli.encode_push_headers_with_modes(7, push_hdrs, &mut Vec::new(), None), Err(H3Error::FrameUnexpected));
        assert_eq!(cli.encode_push_trailers_with_modes(7, push_trls, &mut Vec::new(), None), Err(H3Error::FrameUnexpected));

        // Server encodes push headers + data + trailers
        let mut hdr_wire = Vec::new();
        let mut data_wire = Vec::new();
        let mut trl_wire = Vec::new();
        assert!(srv.encode_push_headers_with_modes(7, push_hdrs, &mut hdr_wire, None).unwrap() > 0);
        srv.encode_data(b"body", &mut data_wire).unwrap();
        assert!(srv.encode_push_trailers_with_modes(7, push_trls, &mut trl_wire, None).unwrap() > 0);

        // Client binds push stream, inspects push_stream_id, feeds headers/data/trailers, and calls finish_push_stream
        assert_eq!(cli.push_stream_id(7), None);
        cli.open_uni_stream(7, &[0x01]).unwrap();
        cli.bind_push_stream(7, &[0x00]).unwrap();
        assert_eq!(cli.push_stream_id(7), Some(0));
        let (ev_h, _) = cli.feed_push_frame(7, &hdr_wire, false).unwrap();
        assert!(matches!(ev_h, H3Event::PushHeaders { stream_id: 7, push_id: 0, .. }));
        // Finishing before body bytes arrive fails with ContentLengthMismatch
        let mut cli_short = cli.clone();
        assert_eq!(cli_short.finish_push_stream(7), Err(H3Error::ContentLengthMismatch));
        let (ev_d, _) = cli.feed_push_frame(7, &data_wire, false).unwrap();
        assert!(matches!(ev_d, H3Event::PushData { stream_id: 7, push_id: 0, data: b"body", fin: false }));
        let (ev_t, _) = cli.feed_push_frame(7, &trl_wire, false).unwrap();
        assert!(matches!(ev_t, H3Event::PushTrailers { stream_id: 7, push_id: 0 }));
        cli.finish_push_stream(7).unwrap();
        assert_eq!(cli.push_stream_id(7), None);
    }
}
