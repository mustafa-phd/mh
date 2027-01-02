use crate::common;
use crate::qpack_pair;
use crate::wt;

use common::{bidi_stream, cli, drv_tr, feed_bidi, feed_bidi_ok, feed_uni, feed_uni_ok, mk_data, mk_hdrs, mk_req, mk_uni, req4, req5, srv, srv_cfg, uni_bytes, MockErr, MockTransport};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use marbhttp_h3::{
    decode_capsule, decode_ip_capsule, decode_ip_capsule_raw, decode_webtransport_capsule, encode_address_request, encode_capsule, encode_decoder_instruction, encode_route_advertisement, encode_varint_vec,
    expand_connect_udp_template, h3_error_to_wt, h3_max_datagram_payload_size, masque_max_datagram_payload_size, wt_error_to_h3, Capsule, CapsuleReader, H3Connection, H3Error, H3ErrorCode, H3Event, H3Priority,
    HeaderMap, IpAddressRange, IpCapsule, QpackDecoder, QpackDecoderInstruction, QpackDynamicTable, QpackEncoder, QpackScratch, QuicTransportErrorCode, RequestHead, RequestMethod, RequestedAddress, ResponseHead,
    TransportEvent, UniStreamType, CAPSULE_TYPE_ADDRESS_REQUEST, MAX_VARINT, WT_ERROR_FIRST, WT_ERROR_LAST, WT_SESSION_GONE,
};
use qpack_pair::{exchange_ctrl, hdrs_eq, QpackPair};
use wt::{open_wt_session, setup_driver_pair, wt_cfg, wt_req_hdrs, wt_settings, DriverPair};

#[test]
fn qpack_two_hit_admission_prevents_rotating_header_thrashing() {
    let (mut qp, mut block) = (QpackPair::new(4096, true, 16), Vec::new());
    for i in 0..128usize {
        let req_id = format!("req-{:016x}-trace-{:04}", i % 64, i % 64);
        let headers: [(&[u8], &[u8]); 6] =
            [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"x-tenant-id", b"tenant-alpha-42"), (b"x-request-id", req_id.as_bytes())];
        block.clear();
        qp.enc.encode_field_section_for_stream_into((i as u64) * 4, &headers, &mut block, Some(&mut qp.es)).unwrap();
        qp.sync_es();
        if qp.dec.decode_field_section(&block, &mut qp.sc, 8192).unwrap() > 0 {
            let mut dec_stream = Vec::new();
            encode_decoder_instruction(QpackDecoderInstruction::SectionAck((i as u64) * 4), &mut dec_stream);
            qp.enc.feed_decoder_stream(&dec_stream).unwrap();
        }
        hdrs_eq(&qp.sc, &headers);
    }
    assert!(qp.enc.dynamic_table().dropped_count() < 16, "unexpected thrashing: dropped={}", qp.enc.dynamic_table().dropped_count());
}

#[test]
fn seeded_qpack_and_h3_connection_roundtrip_and_header_map() {
    let seed = 0x1234_5678_9abc_def0;
    let mut tbl = QpackDynamicTable::with_seed(1024, seed);
    let abs = tbl.insert(b"x-custom", b"value-1").unwrap();
    assert_eq!(tbl.get_absolute(abs), Some((&b"x-custom"[..], &b"value-1"[..])));
    let mut qp = QpackPair { enc: QpackEncoder::with_seed(4096, true, seed), dec: QpackDecoder::with_seed(4096, 8, seed), es: Vec::new(), sc: QpackScratch::new() };
    let headers = req5(b"GET", b"seed.example", b"/a", b"x-multi", b"v1");
    qp.rt_eq(&headers, true);
    let hm = qp.sc.to_header_map().unwrap();
    assert_eq!((hm.get(b":authority"), hm.get(b"x-multi")), (None, Some(&b"v1"[..])));
    assert_eq!(qp.sc.to_header_map_with_seed(seed).unwrap().get(b"x-multi"), Some(&b"v1"[..]));
    let mut reused = HeaderMap::new();
    reused.append(b"x-existing", b"kept").unwrap();
    qp.sc.populate_header_map(&mut reused).unwrap();
    assert_eq!((reused.get(b"x-existing"), reused.get(b"x-multi")), (Some(&b"kept"[..]), Some(&b"v1"[..])));
    let _ = (H3Connection::new_client_with_seed(crate::common::h3_cfg(), seed), H3Connection::with_seed(crate::common::h3_cfg(), seed));
    let (mut client, mut server) = (H3Connection::new_client_with_seed_established(crate::common::h3_cfg(), seed), H3Connection::with_seed_established(crate::common::h3_cfg(), seed));
    let mut wire = Vec::new();
    client.encode_headers(0, &headers, &mut wire, None).unwrap();
    assert!(matches!(server.feed_request_frame(0, &wire, true).unwrap().0, H3Event::RequestHeaders { stream_id: 0, fin: true, .. }));
    let (c2, s2) = exchange_ctrl(crate::common::h3_cfg());
    assert!(c2.peer_settings_received() && s2.peer_settings_received());
}

#[test]
fn masque_rfc9484_address_request_zero_and_route_overlap_and_dot_segments() {
    let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
    let v6 = |h| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, h));
    let zero_req = [RequestedAddress { request_id: 0, addr: v4(10, 0, 0, 1), prefix_len: 32 }];
    let mut out = Vec::new();
    assert_eq!(encode_address_request(&zero_req, &mut out), Err(H3Error::CapsuleError));
    assert!(matches!(decode_ip_capsule_raw(CAPSULE_TYPE_ADDRESS_REQUEST, &[0x00, 0x04, 10, 0, 0, 1, 32]), Err(H3Error::CapsuleError)));
    let ranges = [
        IpAddressRange { start: v4(10, 0, 0, 20), end: v4(10, 0, 0, 30), ip_protocol: 6 },
        IpAddressRange { start: v4(10, 0, 0, 1), end: v4(10, 0, 0, 25), ip_protocol: 17 },
        IpAddressRange { start: v4(10, 0, 0, 5), end: v4(10, 0, 0, 15), ip_protocol: 0 },
        IpAddressRange { start: v6(0x10), end: v6(0x40), ip_protocol: 58 },
        IpAddressRange { start: v6(0x01), end: v6(0x20), ip_protocol: 6 },
    ];
    out.clear();
    encode_route_advertisement(&ranges, &mut out).unwrap();
    let (cap, _) = decode_capsule(&out, 1024).unwrap();
    let IpCapsule::RouteAdvertisement(iter) = decode_ip_capsule(cap).unwrap() else { panic!("expected RouteAdvertisement") };
    assert_eq!(iter.collect::<Vec<_>>(), ranges);
    for bad in [
        "https://proxy.example/.well-known/masque/udp/./{target_host}/{target_port}/",
        "https://proxy.example/.well-known/masque/udp/../{target_host}/{target_port}/",
        "https://proxy.example/.well-known/masque/udp/%2e/{target_host}/{target_port}/",
        "https://proxy.example/.well-known/masque/udp/%2E%2e/{target_host}/{target_port}/",
    ] {
        assert_eq!(expand_connect_udp_template(bad, "192.0.2.1", 443), Err(H3Error::InvalidPseudoHeader), "template should be rejected: {bad}");
    }
}

#[test]
fn generic_rfc9297_capsule_vs_webtransport_capsule_separation() {
    let (mut drain_wire, mut h2_wt_wire) = (Vec::new(), Vec::new());
    encode_capsule(&Capsule::DrainWebTransportSession, &mut drain_wire).unwrap();
    assert!(matches!(decode_capsule(&drain_wire, 256).unwrap().0, Capsule::Unknown { capsule_type: 0x78ae, value: &[] }));
    assert_eq!(decode_webtransport_capsule(&drain_wire, 256).unwrap().0, Capsule::DrainWebTransportSession);
    encode_varint_vec(0x190b4d3f, &mut h2_wt_wire).unwrap();
    encode_varint_vec(0, &mut h2_wt_wire).unwrap();
    assert!(matches!(decode_capsule(&h2_wt_wire, 256).unwrap().0, Capsule::Unknown { capsule_type: 0x190b4d3f, .. }));
    assert_eq!(decode_webtransport_capsule(&h2_wt_wire, 256), Err(H3Error::CapsuleError));
    let (mut r1, mut r2, mut seen_unknown, mut seen_drain) = (CapsuleReader::new(256), CapsuleReader::new(256), false, false);
    r1.feed(&drain_wire, |c| seen_unknown |= matches!(c, Capsule::Unknown { capsule_type: 0x78ae, .. })).unwrap();
    r2.feed_webtransport(&drain_wire, |c| seen_drain |= c == Capsule::DrainWebTransportSession).unwrap();
    assert!(seen_unknown && seen_drain);
}

#[test]
fn wt_independent_flow_control_and_stream_scoped_overrun_and_closed_session_preservation() {
    let cfg = crate::common::h3_cfg().with_enable_connect_protocol(true).with_wt_enabled(true).with_wt_initial_max_data(10);
    let mut server = srv_cfg(cfg);
    let (mut drv, mut tr) = drv_tr(server.clone());
    let wt_req = mk_hdrs(&wt_req_hdrs(b"wt.example", b"/s"));
    feed_bidi_ok(&mut drv, &mut tr, 0, &wt_req, false).unwrap();
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();

    let fc = drv.connection().webtransport_flow_control(0).unwrap();
    assert!(fc.is_local_data_enforced() && fc.is_local_streams_bidi_enforced() && fc.is_local_streams_uni_enforced());

    let mut bidi_open = vec![0x80, 0x00, 0x00, 0x41, 0x00];
    bidi_open.extend_from_slice(b"hello");
    feed_bidi_ok(&mut drv, &mut tr, 4, &bidi_open, false).unwrap();
    let err = feed_bidi_ok(&mut drv, &mut tr, 4, b"123456", false).unwrap_err();
    assert!(err == H3Error::BodyTooLarge && err.is_stream_error() && tr.closed.is_empty());

    let mut close_and_trailing = Vec::new();
    encode_capsule(&Capsule::CloseWebTransportSession { error_code: 0, message: b"bye" }, &mut close_and_trailing).unwrap();
    close_and_trailing.extend_from_slice(&[0x00, 0x01, 0xaa]);
    server.feed_request_frame(0, &wt_req, false).unwrap();
    server.encode_headers(0, &[(b":status", b"200")], &mut Vec::new(), None).unwrap();
    let mut got_close = false;
    let err = server.feed_capsule_data(0, &close_and_trailing, false, |ev, _| got_close |= matches!(ev, H3Event::WebTransportSessionClose { .. }));
    assert!(got_close && err == Err(H3Error::CapsuleError));
    assert_eq!(server.feed_capsule_data(0, &[0x00, 0x00], false, |_, _| {}), Err(H3Error::CapsuleError));

    let too_big = 1u64 << 62;
    assert_eq!(server.feed_capsule_data(too_big, &[], false, |_, _| {}), Err(H3Error::FrameUnexpected));
    for r in [
        drv.open_webtransport_uni_stream(&mut tr, too_big | 3, 0).map(|_| ()),
        drv.open_webtransport_bidi_stream(&mut tr, too_big | 1, 0).map(|_| ()),
        drv.send_capsule(&mut tr, too_big, &Capsule::Datagram { payload: b"x" }, false).map(|_| ()),
    ] {
        assert_eq!(r, Err(H3Error::IdError));
    }
    assert_eq!(drv.send_datagram(&mut tr, too_big, b"x"), Err(H3Error::SettingsError));
}

#[test]
fn flush_pending_critical_uni_error_closes_connection() {
    let (mut drv, mut tr) = drv_tr(srv());
    tr.stall_uni_id = Some(3);
    drv.open_local_control_stream(&mut tr, 3).unwrap();
    assert!(drv.has_pending_writes());
    (tr.stall_uni_id, tr.fail_uni_err) = (None, Some((3, MockErr::Stream)));
    assert_eq!((drv.flush_pending(&mut tr), tr.closed.as_slice()), (Err(H3Error::ClosedCriticalStream), [H3ErrorCode::ClosedCriticalStream].as_slice()));
}

#[test]
fn request_response_head_parity_and_datagram_mtu_helpers() {
    assert_eq!(
        (h3_max_datagram_payload_size(1200, 0), h3_max_datagram_payload_size(1200, 64 * 4), h3_max_datagram_payload_size(1200, 1), masque_max_datagram_payload_size(1200, 0, 0), masque_max_datagram_payload_size(1, 0, 0)),
        (Some(1199), Some(1198), None, Some(1198), None)
    );
    let mut p = DriverPair::new(crate::common::h3_cfg().with_enable_h3_datagram(true));
    p.ct.max_dgram = Some(1200);
    assert_eq!(p.c.max_datagram_payload_size(&p.ct, 0), Some(1199));
    let (c_no_s, mut ct_no_s) = drv_tr(H3Connection::new_client_established(crate::common::h3_cfg().with_enable_h3_datagram(true)));
    ct_no_s.max_dgram = Some(1200);
    assert_eq!(c_no_s.max_datagram_payload_size(&ct_no_s, 0), None);
    let mut req_head = RequestHead::new(b"POST", b"/submit").unwrap();
    req_head.headers_mut().append(b"Host", b"head.example").unwrap();
    req_head.headers_mut().append(b"X-Custom-Header", b"hello-world").unwrap();
    p.c.send_request_head(&mut p.ct, 0, &req_head, b"https", None, false).unwrap();
    p.c.send_data(&mut p.ct, 0, b"body", true).unwrap();
    let ((req_wire, req_fin), mut got_req) = (bidi_stream(&p.ct.bidi, 0), false);
    assert!(req_fin);
    feed_bidi(&mut p.s, &mut p.st, 0, &req_wire, true, |ev, conn| {
        if let H3Event::RequestHeaders { stream_id: 0, head, .. } = ev {
            let buf = conn.header_scratch().buffer();
            assert_eq!((head.method.as_slice(buf), head.authority.unwrap().as_slice(buf)), (b"POST".as_slice(), b"head.example".as_slice()));
            assert_eq!(conn.header_scratch().to_header_map().unwrap().get(b"x-custom-header"), Some(&b"hello-world"[..]));
            got_req = true;
        }
    })
    .unwrap();
    let mut resp_head = ResponseHead::new(201).unwrap();
    resp_head.headers_mut().append(b"Content-Type", b"text/plain").unwrap();
    p.s.send_response_head(&mut p.st, 0, &resp_head, Some(b"ok"), true).unwrap();
    let ((resp_wire, resp_fin), mut got_resp) = (bidi_stream(&p.st.bidi, 0), false);
    assert!(resp_fin);
    feed_bidi(&mut p.c, &mut p.ct, 0, &resp_wire, true, |ev, conn| {
        if let H3Event::Response { stream_id: 0, head, .. } = ev {
            assert_eq!((head.status, conn.header_scratch().to_header_map().unwrap().get(b"content-type")), (201, Some(&b"text/plain"[..])));
            got_resp = true;
        }
    })
    .unwrap();
    assert!(got_req && got_resp);
}

#[test]
fn stream_registry_o1_scaling_past_32_concurrent_streams() {
    let mut server = srv_cfg(crate::common::h3_cfg().with_max_concurrent_streams(256));
    let req = mk_req(b"POST", b"scale.example", b"/upload");
    let data = mk_data(b"chunk");

    for i in 0..128u64 {
        let sid = i * 4;
        let (ev, _) = server.feed_request_frame(sid, &req, false).unwrap();
        assert!(matches!(ev, H3Event::RequestHeaders { stream_id, fin: false, .. } if stream_id == sid));
    }
    assert_eq!(server.active_stream_count(), 128);

    for i in 0..128u64 {
        let sid = i * 4;
        let (ev, _) = server.feed_request_frame(sid, &data, true).unwrap();
        assert!(matches!(ev, H3Event::Data { stream_id, data: b"chunk", fin: true } if stream_id == sid));
    }
    assert_eq!(server.active_stream_count(), 0);
}

#[test]
fn max_varint_stream_id_guards_all_driver_and_conn_entry_points() {
    let ((mut drv, mut tr), mut cli_conn) = (drv_tr(srv_cfg(crate::common::h3_cfg().with_enable_connect_protocol(true).with_wt_enabled(true))), cli());
    for bad in [MAX_VARINT + 1, u64::MAX - 3] {
        for r in [
            feed_bidi_ok(&mut drv, &mut tr, bad, &[0x01], false),
            feed_bidi_ok(&mut drv, &mut tr, bad, &[], false),
            drv.process_event(&mut tr, TransportEvent::BidiStreamReset { stream_id: bad, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}),
            drv.process_event(&mut tr, TransportEvent::BidiStreamStopSending { stream_id: bad, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}),
            drv.send_data_partial(&mut tr, bad, b"abc", true).map(|_| ()),
            drv.reset_stream(&mut tr, bad, H3ErrorCode::RequestCancelled),
            drv.stop_sending_bidi_stream(&mut tr, bad, H3ErrorCode::RequestCancelled),
            drv.send_webtransport_bidi_data(&mut tr, bad, b"x", true).map(|_| ()),
        ] {
            assert_eq!(r, Err(H3Error::IdError));
        }
        drv.set_stream_priority(bad, H3Priority::new(1, true));
        assert_eq!(drv.connection().stream_priority(bad), H3Priority::DEFAULT);
        drv.connection_mut().register_request_method(bad, RequestMethod::Head);
    }
    for bad in [MAX_VARINT + 2, MAX_VARINT + 3, u64::MAX - 1, u64::MAX] {
        for r in [
            feed_uni_ok(&mut drv, &mut tr, bad, &[], false),
            feed_uni_ok(&mut drv, &mut tr, bad, &mk_uni(UniStreamType::Control, &[]), false),
            drv.process_event(&mut tr, TransportEvent::UniStreamClosed { stream_id: bad }, |_, _| {}),
            drv.process_event(&mut tr, TransportEvent::UniStreamReset { stream_id: bad, error_code: H3ErrorCode::NoError }, |_, _| {}),
            drv.process_event(&mut tr, TransportEvent::UniStreamStopped { stream_id: bad, error_code: H3ErrorCode::NoError }, |_, _| {}),
            drv.stop_sending_uni_stream(&mut tr, bad, H3ErrorCode::NoError),
            drv.open_local_control_stream(&mut tr, bad).map(|_| ()),
            drv.reset_stream(&mut tr, bad, H3ErrorCode::NoError),
            drv.send_webtransport_uni_data(&mut tr, bad, b"x", true).map(|_| ()),
            cli_conn.close_uni_stream(bad),
            cli_conn.finish_push_stream(bad),
        ] {
            assert_eq!(r, Err(H3Error::IdError));
        }
        cli_conn.set_push_priority(bad, H3Priority::new(2, true));
        assert_eq!(cli_conn.push_priority(bad), H3Priority::DEFAULT);
    }
    assert_eq!((drv.buffered_stream_bytes(), drv.tracked_uni_stream_count(), drv.connection().active_stream_count(), drv.local_control_stream_id()), (0, 0, 0, None));
}

#[test]
fn webtransport_getters_events_and_draft15_flow_control_end_to_end() {
    let mk_wt_cfg = |leg_max, wt_max, max_data, max_s| {
        wt_cfg(leg_max).with_wt_enabled(true).with_wt_max_sessions(wt_max).with_wt_initial_max_data(max_data).with_wt_initial_max_streams_uni(max_s).with_wt_initial_max_streams_bidi(max_s)
    };
    let (mut cdrv, mut ctr, mut sdrv, mut str_tr) = setup_driver_pair(mk_wt_cfg(3, 5, 32, 2), mk_wt_cfg(4, 6, 16, 1));
    let wt_limits = |c: &H3Connection| {
        (
            c.local_wt_max_sessions(),
            c.peer_wt_max_sessions(),
            c.local_wt_initial_max_data(),
            c.peer_wt_initial_max_data(),
            c.local_wt_initial_max_streams_uni(),
            c.peer_wt_initial_max_streams_uni(),
            c.local_wt_initial_max_streams_bidi(),
            c.peer_wt_initial_max_streams_bidi(),
        )
    };
    let (cc, sc) = (cdrv.connection(), sdrv.connection());
    assert!(cc.local_enable_webtransport() && cc.peer_enable_webtransport() && cc.remote_enable_webtransport() && cc.webtransport_enabled());
    assert_eq!((cc.local_webtransport_max_sessions(), cc.peer_webtransport_max_sessions(), cc.remote_webtransport_max_sessions()), (3, 4, 4));
    assert_eq!((wt_limits(cc), wt_limits(sc)), ((5, 6, 32, 16, 2, 1, 2, 1), (6, 5, 16, 32, 1, 2, 1, 2)));
    open_wt_session(&mut cdrv, &mut ctr, &mut sdrv, &mut str_tr, 0, b"wt.example", b"/fc");
    assert_eq!((cdrv.connection().active_webtransport_session_count(), sdrv.connection().active_webtransport_session_count(), cdrv.connection().is_webtransport_session_draining(0)), (1, 1, false));
    let cfc = cdrv.connection().webtransport_flow_control(0).unwrap();
    assert!(
        cfc.is_local_data_enforced()
            && cfc.is_local_streams_bidi_enforced()
            && cfc.is_local_streams_uni_enforced()
            && cfc.is_peer_data_enforced()
            && cfc.is_peer_streams_bidi_enforced()
            && cfc.is_peer_streams_uni_enforced()
    );
    assert_eq!((cfc.peer_max_data, cfc.peer_max_streams_bidi, cfc.peer_max_streams_uni), (16, 1, 1));
    cdrv.open_webtransport_uni_stream(&mut ctr, 6, 0).unwrap();
    assert_eq!(cdrv.open_webtransport_uni_stream(&mut ctr, 10, 0), Err(H3Error::MaxConcurrentStreamsExceeded));
    cdrv.send_webtransport_uni_data(&mut ctr, 6, b"uni-ok", true).unwrap();
    let ((u6, u6_fin), mut got_uni) = (bidi_stream(&ctr.uni_fin, 6), false);
    feed_uni(&mut sdrv, &mut str_tr, 6, &u6, u6_fin, |ev, conn| {
        if let H3Event::WebTransportUniData { stream_id: 6, session_id: 0, data: b"uni-ok", fin: true } = ev {
            assert!(ev.stream_id() == Some(6) && ev.is_fin() && ev.is_end_stream() && conn.webtransport_uni_session(6) == Some(0));
            got_uni = true;
        }
    })
    .unwrap();
    cdrv.open_webtransport_bidi_stream(&mut ctr, 4, 0).unwrap();
    assert_eq!(cdrv.open_webtransport_bidi_stream(&mut ctr, 8, 0), Err(H3Error::MaxConcurrentStreamsExceeded));
    cdrv.send_webtransport_bidi_data(&mut ctr, 4, b"bidi-ok", false).unwrap();
    let ((b4, b4_fin), mut got_bidi) = (bidi_stream(&ctr.bidi, 4), false);
    feed_bidi(&mut sdrv, &mut str_tr, 4, &b4, b4_fin, |ev, conn| {
        if let H3Event::WebTransportBidiData { stream_id: 4, session_id: 0, data: b"bidi-ok", fin: false } = ev {
            assert!(ev.stream_id() == Some(4) && !ev.is_fin() && !ev.is_end_stream() && conn.webtransport_bidi_session(4) == Some(0));
            got_bidi = true;
        }
    })
    .unwrap();
    assert!(got_uni && got_bidi);
    let s_off = bidi_stream(&str_tr.bidi, 0).0.len();
    for cap in [
        Capsule::WtMaxData { max_data: 64 },
        Capsule::WtMaxStreamsBidi { max_streams: 3 },
        Capsule::WtMaxStreamsUni { max_streams: 4 },
        Capsule::WtDataBlocked { limit: 32 },
        Capsule::WtStreamsBlockedBidi { limit: 2 },
        Capsule::WtStreamsBlockedUni { limit: 2 },
        Capsule::DrainWebTransportSession,
    ] {
        sdrv.send_capsule(&mut str_tr, 0, &cap, false).unwrap();
    }
    let cap_bytes = bidi_stream(&str_tr.bidi, 0).0[s_off..].to_vec();
    let mut seen = Vec::new();
    feed_bidi(&mut cdrv, &mut ctr, 0, &cap_bytes, false, |ev, conn| {
        let tag = match ev {
            H3Event::WebTransportMaxData { session_id: 0, max_data: 64 } => "max_data",
            H3Event::WebTransportMaxStreamsBidi { session_id: 0, max_streams: 3 } => "max_streams_bidi",
            H3Event::WebTransportMaxStreamsUni { session_id: 0, max_streams: 4 } => "max_streams_uni",
            H3Event::WebTransportDataBlocked { session_id: 0, limit: 32 } => "data_blocked",
            H3Event::WebTransportStreamsBlockedBidi { session_id: 0, limit: 2 } => "streams_blocked_bidi",
            H3Event::WebTransportStreamsBlockedUni { session_id: 0, limit: 2 } => "streams_blocked_uni",
            H3Event::WebTransportSessionDrain { session_id: 0 } => {
                assert!(conn.is_webtransport_session_draining(0));
                "drain"
            }
            H3Event::Data { .. } => return,
            other => panic!("unexpected event: {other:?}"),
        };
        assert_eq!(ev.stream_id(), Some(0));
        seen.push(tag);
    })
    .unwrap();
    assert_eq!(seen, vec!["max_data", "max_streams_bidi", "max_streams_uni", "data_blocked", "streams_blocked_bidi", "streams_blocked_uni", "drain"]);
    let updated_fc = cdrv.connection().webtransport_flow_control(0).unwrap();
    assert_eq!((updated_fc.peer_max_data, updated_fc.peer_max_streams_bidi, updated_fc.peer_max_streams_uni), (64, 3, 4));
    cdrv.open_webtransport_bidi_stream(&mut ctr, 8, 0).unwrap();
    cdrv.open_webtransport_uni_stream(&mut ctr, 10, 0).unwrap();
    let s_off2 = bidi_stream(&str_tr.bidi, 0).0.len();
    sdrv.send_capsule(&mut str_tr, 0, &Capsule::CloseWebTransportSession { error_code: 42, message: b"done" }, true).unwrap();
    let close_bytes = bidi_stream(&str_tr.bidi, 0).0[s_off2..].to_vec();
    let mut got_close = false;
    feed_bidi(&mut cdrv, &mut ctr, 0, &close_bytes, true, |ev, _| {
        if let H3Event::WebTransportSessionClose { session_id: 0, error_code: 42, message: b"done" } = ev {
            assert_eq!(ev.stream_id(), Some(0));
            got_close = true;
        }
    })
    .unwrap();
    assert!(got_close && !cdrv.connection().is_webtransport_session(0));
}

#[test]
fn error_code_variants_and_webtransport_error_mapping() {
    let h3_codes = [
        (H3ErrorCode::NoError, 0x0100, "H3_NO_ERROR"),
        (H3ErrorCode::GeneralProtocolError, 0x0101, "H3_GENERAL_PROTOCOL_ERROR"),
        (H3ErrorCode::InternalError, 0x0102, "H3_INTERNAL_ERROR"),
        (H3ErrorCode::StreamCreationError, 0x0103, "H3_STREAM_CREATION_ERROR"),
        (H3ErrorCode::ClosedCriticalStream, 0x0104, "H3_CLOSED_CRITICAL_STREAM"),
        (H3ErrorCode::FrameUnexpected, 0x0105, "H3_FRAME_UNEXPECTED"),
        (H3ErrorCode::FrameError, 0x0106, "H3_FRAME_ERROR"),
        (H3ErrorCode::ExcessiveLoad, 0x0107, "H3_EXCESSIVE_LOAD"),
        (H3ErrorCode::IdError, 0x0108, "H3_ID_ERROR"),
        (H3ErrorCode::SettingsError, 0x0109, "H3_SETTINGS_ERROR"),
        (H3ErrorCode::MissingSettings, 0x010a, "H3_MISSING_SETTINGS"),
        (H3ErrorCode::RequestRejected, 0x010b, "H3_REQUEST_REJECTED"),
        (H3ErrorCode::RequestCancelled, 0x010c, "H3_REQUEST_CANCELLED"),
        (H3ErrorCode::RequestIncomplete, 0x010d, "H3_REQUEST_INCOMPLETE"),
        (H3ErrorCode::MessageError, 0x010e, "H3_MESSAGE_ERROR"),
        (H3ErrorCode::ConnectError, 0x010f, "H3_CONNECT_ERROR"),
        (H3ErrorCode::VersionFallback, 0x0110, "H3_VERSION_FALLBACK"),
        (H3ErrorCode::QpackDecompressionFailed, 0x0200, "QPACK_DECOMPRESSION_FAILED"),
        (H3ErrorCode::QpackEncoderStreamError, 0x0201, "QPACK_ENCODER_STREAM_ERROR"),
        (H3ErrorCode::QpackDecoderStreamError, 0x0202, "QPACK_DECODER_STREAM_ERROR"),
        (H3ErrorCode::Unknown(WT_SESSION_GONE), WT_SESSION_GONE, "UNKNOWN(0x170d7b68)"),
    ];
    for (code, raw, name) in h3_codes {
        assert_eq!((code.as_u64(), H3ErrorCode::from_u64(raw), format!("{code}")), (raw, code, name.to_string()));
    }

    let quic_codes = [
        (QuicTransportErrorCode::NoError, 0x00, "NO_ERROR"),
        (QuicTransportErrorCode::InternalError, 0x01, "INTERNAL_ERROR"),
        (QuicTransportErrorCode::ConnectionRefused, 0x02, "CONNECTION_REFUSED"),
        (QuicTransportErrorCode::FlowControlError, 0x03, "FLOW_CONTROL_ERROR"),
        (QuicTransportErrorCode::StreamLimitError, 0x04, "STREAM_LIMIT_ERROR"),
        (QuicTransportErrorCode::StreamStateError, 0x05, "STREAM_STATE_ERROR"),
        (QuicTransportErrorCode::FinalSizeError, 0x06, "FINAL_SIZE_ERROR"),
        (QuicTransportErrorCode::FrameEncodingError, 0x07, "FRAME_ENCODING_ERROR"),
        (QuicTransportErrorCode::TransportParameterError, 0x08, "TRANSPORT_PARAMETER_ERROR"),
        (QuicTransportErrorCode::ConnectionIdLimitError, 0x09, "CONNECTION_ID_LIMIT_ERROR"),
        (QuicTransportErrorCode::ProtocolViolation, 0x0a, "PROTOCOL_VIOLATION"),
        (QuicTransportErrorCode::InvalidToken, 0x0b, "INVALID_TOKEN"),
        (QuicTransportErrorCode::ApplicationError, 0x0c, "APPLICATION_ERROR"),
        (QuicTransportErrorCode::CryptoBufferExceeded, 0x0d, "CRYPTO_BUFFER_EXCEEDED"),
        (QuicTransportErrorCode::KeyUpdateError, 0x0e, "KEY_UPDATE_ERROR"),
        (QuicTransportErrorCode::AeadLimitReached, 0x0f, "AEAD_LIMIT_REACHED"),
        (QuicTransportErrorCode::NoViablePath, 0x10, "NO_VIABLE_PATH"),
        (QuicTransportErrorCode::CryptoError(0x2a), 0x012a, "CRYPTO_ERROR(0x2a)"),
        (QuicTransportErrorCode::Unknown(0x1234), 0x1234, "UNKNOWN(0x1234)"),
    ];
    for (code, raw, name) in quic_codes {
        assert_eq!((code.as_u64(), QuicTransportErrorCode::from_u64(raw), format!("{code}")), (raw, code, name.to_string()));
    }

    for wt in [0u32, 1, 0x1d, 0x1e, 0x1f, 0x1234_5678, u32::MAX] {
        let h3 = wt_error_to_h3(wt);
        assert!(h3.as_u64() >= WT_ERROR_FIRST && h3.as_u64() <= WT_ERROR_LAST && h3_error_to_wt(h3) == Some(wt));
    }
    assert_eq!((h3_error_to_wt(H3ErrorCode::Unknown(WT_ERROR_FIRST - 1)), h3_error_to_wt(H3ErrorCode::Unknown(WT_ERROR_LAST + 1))), (None, None));
}

#[test]
fn h3_with_seed_propagation_aliases_reexports_and_trailers_allowlist() {
    use marbhttp_h3::{is_forbidden_trailer_name, qpack::QpackDecodeStatus, validate_h3_trailers_allowlist, H3Capsule, H3CapsuleReader, H3TransportDriver, SecureConfig};
    assert!(is_forbidden_trailer_name(b"content-length") && !is_forbidden_trailer_name(b"x-checksum"));
    let (mut hm, mut req, mut resp) = (HeaderMap::with_seed(0x4242), RequestHead::new(b"GET", b"/").unwrap(), ResponseHead::new(200).unwrap());
    hm.insert(b"x-test", b"ok").unwrap();
    req.headers_mut().insert(b"x-test", b"ok").unwrap();
    resp.headers_mut().insert(b"x-test", b"ok").unwrap();
    let (cap, mut cwire, mut cr, mut got_caps) = (H3Capsule::Datagram { payload: b"h3-cap" }, Vec::new(), H3CapsuleReader::new(64), Vec::new());
    encode_capsule(&cap, &mut cwire).unwrap();
    cr.feed(&cwire, |c| got_caps.push(c.payload().to_vec())).unwrap();
    assert_eq!(got_caps, vec![b"h3-cap".to_vec()]);
    let mut p = DriverPair::wt(2);
    p.c.send_request(&mut p.ct, 4, &req4(b"GET", b"wt.example", b"/ok"), None, true).unwrap();
    p.c2s_bidi(4, true);
    p.s.send_response(&mut p.st, 4, &[(b":status", b"200")], None, true).unwrap();
    p.s2c_bidi(4, true);
    let mut qp = QpackPair { enc: QpackEncoder::with_seed(0, true, 0x1010), dec: QpackDecoder::with_seed(0, 0, 0x2020), es: Vec::new(), sc: QpackScratch::new() };
    qp.rt(&[(b"x-checksum", b"sha256=abc"), (b"grpc-status", b"0")], false);
    validate_h3_trailers_allowlist(&qp.sc, &SecureConfig::default(), &[b"X-Checksum", b"grpc-status"]).unwrap();
    assert_eq!(validate_h3_trailers_allowlist(&qp.sc, &SecureConfig::default(), &[b"x-checksum"]), Err(H3Error::ForbiddenHeader));
    qp.rt(&[(b"content-length", b"0")], false);
    assert_eq!(validate_h3_trailers_allowlist(&qp.sc, &SecureConfig::default(), &[b"content-length"]), Err(H3Error::ForbiddenHeader));
    let mk_seed_cfg = |ms, md, uni, bidi| {
        crate::common::h3_cfg().with_enable_connect_protocol(true).with_wt_enabled(true).with_wt_max_sessions(ms).with_wt_initial_max_data(md).with_wt_initial_max_streams_uni(uni).with_wt_initial_max_streams_bidi(bidi)
    };
    let (scfg, ccfg) = (mk_seed_cfg(4, 1024, 3, 5).with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(8), mk_seed_cfg(2, 512, 2, 2));
    let (mut sdrv, mut cdrv) =
        (H3TransportDriver::with_seed(H3Connection::with_seed_established(scfg, 0xAAAA_BBBB), 0xAAAA_BBBB), H3TransportDriver::with_seed(H3Connection::new_client_with_seed_established(ccfg, 0xCCCC_DDDD), 0xCCCC_DDDD));
    let (mut str_tr, mut ctr) = (MockTransport::default(), MockTransport::default());
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    feed_uni_ok(&mut cdrv, &mut ctr, 3, &uni_bytes(&str_tr.uni, 3), false).unwrap();
    let cc = cdrv.connection();
    assert_eq!((cc.remote_wt_max_sessions(), cc.peer_wt_max_sessions(), cc.remote_wt_initial_max_data(), cc.peer_wt_initial_max_data()), (4, 4, 1024, 1024));
    assert_eq!((cc.remote_wt_initial_max_streams_uni(), cc.peer_wt_initial_max_streams_uni(), cc.remote_wt_initial_max_streams_bidi(), cc.peer_wt_initial_max_streams_bidi()), (3, 3, 5, 5));
    let req_hdrs = req5(b"POST", b"seed.test", b"/item", b"content-length", b"1");
    assert!(!wt_settings(2).is_empty());
    for i in 0..36u64 {
        let sid = i * 4;
        cdrv.send_request(&mut ctr, sid, &req_hdrs, None, false).unwrap();
        let (bytes, fin) = bidi_stream(&ctr.bidi, sid);
        feed_bidi_ok(&mut sdrv, &mut str_tr, sid, &bytes, fin).unwrap();
    }
    assert_eq!(sdrv.connection().active_stream_count(), 36);
    let (mut dyn_enc, mut dyn_dec, mut fs_blk, mut enc_inst) = (QpackEncoder::with_seed(4096, true, 0x9999), QpackDecoder::with_seed(4096, 4, 0x8888), Vec::new(), Vec::new());
    dyn_enc.encode_field_section_for_stream(0, &[(b"x-seeded-key", b"seeded-value")], &mut fs_blk, Some(&mut enc_inst));
    if !enc_inst.is_empty() {
        assert!(matches!(dyn_dec.decode_field_section_or_block(0, &fs_blk, &mut qp.sc, 4096).unwrap(), QpackDecodeStatus::Blocked { .. }) && dyn_dec.is_stream_blocked(0));
        dyn_dec.feed_encoder_stream(&enc_inst).unwrap();
        assert!(dyn_dec.has_unblocked() && dyn_dec.pop_unblocked(&mut qp.sc).unwrap().unwrap().0 == 0);
        hdrs_eq(&qp.sc, &[(b"x-seeded-key", b"seeded-value")]);
    }
}

#[test]
fn frame_header_encode_into_slice_parity_and_bounds() {
    use marbhttp_h3::{H3FrameHeader, H3FrameType};
    let cases = [
        H3FrameHeader { frame_type: H3FrameType::Data, length: 0 },
        H3FrameHeader { frame_type: H3FrameType::Headers, length: 63 },
        H3FrameHeader { frame_type: H3FrameType::Settings, length: 64 },
        H3FrameHeader { frame_type: H3FrameType::GoAway, length: 16_384 },
        H3FrameHeader { frame_type: H3FrameType::Unknown(0x21), length: 1_073_741_824 },
        H3FrameHeader { frame_type: H3FrameType::Unknown(0x1f_0000_0000), length: 4096 },
    ];
    for hdr in cases {
        let mut vec_out = Vec::new();
        let n_vec = hdr.encode(&mut vec_out).unwrap();
        assert_eq!(n_vec, vec_out.len());

        let mut buf = [0u8; 32];
        let n_slice = hdr.encode_into_slice(&mut buf).unwrap();
        assert_eq!(n_slice, n_vec);
        assert_eq!(&buf[..n_slice], vec_out.as_slice());

        // Short slice must return BufferTooSmall without panicking.
        for short_len in 0..n_vec {
            let mut short_buf = vec![0u8; short_len];
            assert_eq!(hdr.encode_into_slice(&mut short_buf), Err(H3Error::BufferTooSmall));
        }
    }
}

#[test]
fn quic_packet_header_encode_into_slice_parity_and_bounds() {
    use marbhttp_h3::quic::{encode_quic_packet_header, encode_quic_packet_header_into_slice, QuicPacketHeader};
    let dcid8 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let scid4 = [0xaa, 0xbb, 0xcc, 0xdd];
    let cases = [
        QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: false, pn_len: 1, dcid: &dcid8 },
        QuicPacketHeader::ShortOneRtt { spin_bit: true, key_phase: true, pn_len: 4, dcid: &dcid8 },
        QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: true, pn_len: 2, dcid: &[1, 2, 3] },
        QuicPacketHeader::Initial { version: 1, dcid: &dcid8, scid: &scid4, token: &[], payload_len: 1200, pn_len: 2 },
        QuicPacketHeader::Initial { version: 1, dcid: &dcid8, scid: &scid4, token: b"tok", payload_len: 500, pn_len: 4 },
        QuicPacketHeader::Handshake { version: 1, dcid: &dcid8, scid: &scid4, payload_len: 256, pn_len: 2 },
        QuicPacketHeader::ZeroRtt { version: 1, dcid: &dcid8, scid: &scid4, payload_len: 64, pn_len: 1 },
    ];
    for hdr in cases {
        let mut vec_out = Vec::new();
        let n_vec = encode_quic_packet_header(&hdr, &mut vec_out).unwrap();
        assert_eq!(n_vec, vec_out.len());

        let mut buf = [0u8; 128];
        let n_slice = encode_quic_packet_header_into_slice(&hdr, &mut buf).unwrap();
        assert_eq!(n_slice, n_vec);
        assert_eq!(&buf[..n_slice], vec_out.as_slice());

        for short_len in 0..n_vec {
            let mut short_buf = vec![0u8; short_len];
            assert_eq!(encode_quic_packet_header_into_slice(&hdr, &mut short_buf), Err(H3Error::BufferTooSmall));
        }
    }
}

#[test]
fn stream_registry_64_concurrent_streams_parity() {
    use marbhttp_h3::{encode_h3_frame, H3Frame, H3Role};
    let mut client = H3Connection::new_client_established(crate::common::h3_cfg());
    let mut server = H3Connection::with_role_established(crate::common::h3_cfg(), H3Role::Server);
    let req_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/upload"), (b"content-length", b"4")];

    // Open 64 concurrent bidirectional request streams (IDs 0, 4, 8, ..., 252).
    for i in 0..64u64 {
        let sid = i * 4;
        let mut wire = Vec::new();
        client.send_headers(sid, req_hdrs, &mut wire, None).unwrap();
        let (ev, n) = server.feed_request_frame(sid, &wire, false).unwrap();
        assert_eq!(n, wire.len());
        assert!(matches!(ev, H3Event::RequestHeaders { stream_id, .. } if stream_id == sid));
    }

    // Update priorities on a subset, reset one, and finish the rest with DATA + FIN.
    for i in 0..64u64 {
        let sid = i * 4;
        if i == 17 {
            let _ = server.on_stream_reset(sid, H3ErrorCode::RequestCancelled);
            continue;
        }
        let prio = H3Priority { urgency: (i % 8) as u8, incremental: (i & 1) != 0 };
        let mut pu = Vec::new();
        client.encode_priority_update(false, sid, format!("u={}, i", prio.urgency).as_bytes(), &mut pu).unwrap();
        let mut data_wire = Vec::new();
        encode_h3_frame(&H3Frame::Data { payload: b"ping" }, &mut data_wire).unwrap();
        let (ev, n) = server.feed_request_frame(sid, &data_wire, true).unwrap();
        assert_eq!(n, data_wire.len());
        assert!(matches!(ev, H3Event::Data { stream_id, data, fin: true } if stream_id == sid && data == b"ping"));
    }
}

#[test]
fn qpack_lazy_inline_refs_materialize_before_eviction_and_second_stream() {
    let mut enc = crate::common::qenc(256, true);
    enc.set_max_blocked_streams(16);
    let mut dec = crate::common::qdec(256, 16);
    let mut scratch = QpackScratch::new();

    let hdrs_a: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"x-tenant", b"alpha-tenant-0001")];
    let hdrs_b: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"x-tenant", b"beta-tenant-0002")];

    // Warm dynamic table on stream 0 and acknowledge it.
    let (mut fs, mut es) = (Vec::new(), Vec::new());
    enc.encode_field_section_for_stream(0, hdrs_a, &mut fs, Some(&mut es));
    dec.feed_encoder_stream(&es).unwrap();
    let ric0 = dec.decode_field_section(&fs, &mut scratch, 65_536).unwrap();
    if ric0 > 0 {
        enc.feed_decoder_stream(&[0x80]).unwrap();
    }

    // Stream 4 hits MRU cache with lazy inline ref (unacked!).
    fs.clear();
    es.clear();
    enc.encode_field_section_for_stream(4, hdrs_a, &mut fs, Some(&mut es));
    assert!(enc.unacked_section_count() >= 1);
    dec.feed_encoder_stream(&es).unwrap();
    dec.decode_field_section(&fs, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), hdrs_a.len());

    // Stream 8 arrives while stream 4 is still unacked: lazy inline ref MUST materialize
    // so both streams are tracked and referenced entries cannot be evicted prematurely.
    fs.clear();
    es.clear();
    enc.encode_field_section_for_stream(8, hdrs_b, &mut fs, Some(&mut es));
    assert!(enc.unacked_section_count() >= 2);
    dec.feed_encoder_stream(&es).unwrap();
    dec.decode_field_section(&fs, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), hdrs_b.len());

    // Attempt to shrink capacity to 0 while streams 4 and 8 still reference entries:
    // RFC 9204 §2.1.1 / §3.2.2 forbids evicting referenced entries and leaves capacity unchanged.
    enc.set_max_table_capacity(0, None);
    assert_eq!(enc.dynamic_table().max_capacity(), 256);

    // Acknowledge stream 4 (0x84) and stream 8 (0x88); now unacked count drops to 0.
    enc.feed_decoder_stream(&[0x84, 0x88]).unwrap();
    assert_eq!(enc.unacked_section_count(), 0);
}
