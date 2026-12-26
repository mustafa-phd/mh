mod common;

use common::{cli, cli_cfg, drv_tr, feed_bidi_ok, feed_uni_ok, mk_data, mk_hdrs, mk_req, mk_settings, mk_uni, srv, srv_cfg, uni_bytes, MockErr};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use marbhttp_h3::{
    decode_capsule, decode_ip_capsule, decode_ip_capsule_raw, decode_webtransport_capsule, encode_address_request, encode_capsule, encode_decoder_instruction, encode_route_advertisement, encode_varint_vec,
    expand_connect_udp_template, h3_error_to_wt, h3_max_datagram_payload_size, masque_max_datagram_payload_size, wt_error_to_h3, Capsule, CapsuleReader, H3Config, H3Connection, H3Error, H3ErrorCode, H3Event, H3Priority,
    H3Setting, H3SettingId, HeaderMap, IpAddressRange, IpCapsule, QpackDecoder, QpackDecoderInstruction, QpackDynamicTable, QpackEncoder, QpackScratch, QuicTransportErrorCode, RequestHead, RequestMethod,
    RequestedAddress, ResponseHead, TransportEvent, UniStreamType, CAPSULE_TYPE_ADDRESS_REQUEST, MAX_VARINT, WT_ERROR_FIRST, WT_ERROR_LAST, WT_SESSION_GONE,
};

#[test]
fn qpack_two_hit_admission_prevents_rotating_header_thrashing() {
    let mut enc = QpackEncoder::new(4096, true);
    let mut dec = QpackDecoder::new(4096, 16);
    let mut scratch = QpackScratch::new();
    let mut enc_stream = Vec::new();
    let mut block = Vec::new();

    // Warm up stable headers first, then rotate 64 unique x-request-id values.
    for i in 0..128usize {
        let req_id = format!("req-{:016x}-trace-{:04}", i % 64, i % 64);
        let headers: [(&[u8], &[u8]); 6] =
            [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"x-tenant-id", b"tenant-alpha-42"), (b"x-request-id", req_id.as_bytes())];
        block.clear();
        enc_stream.clear();
        enc.encode_field_section_for_stream_into((i as u64) * 4, &headers, &mut block, Some(&mut enc_stream)).unwrap();
        if !enc_stream.is_empty() {
            dec.feed_encoder_stream(&enc_stream).unwrap();
        }
        let ric = dec.decode_field_section(&block, &mut scratch, 8192).unwrap();
        if ric > 0 {
            let mut dec_stream = Vec::new();
            encode_decoder_instruction(QpackDecoderInstruction::SectionAck((i as u64) * 4), &mut dec_stream);
            enc.feed_decoder_stream(&dec_stream).unwrap();
        }
        assert_eq!(scratch.len(), headers.len());
        let buf = scratch.buffer();
        for (idx, &(n, v)) in headers.iter().enumerate() {
            let h = scratch.headers()[idx];
            assert_eq!((h.name.as_slice(buf), h.value.as_slice(buf)), (n, v));
        }
    }
    // 2-hit admission should prevent unbounded thrashing/eviction of the dynamic table.
    assert!(enc.dynamic_table().dropped_count() < 16, "unexpected thrashing: dropped={}", enc.dynamic_table().dropped_count());
}

#[test]
fn seeded_qpack_and_h3_connection_roundtrip_and_header_map() {
    let seed = 0x1234_5678_9abc_def0;
    let mut tbl = QpackDynamicTable::with_seed(1024, seed);
    let abs = tbl.insert(b"x-custom", b"value-1").unwrap();
    assert_eq!(tbl.get_absolute(abs), Some((&b"x-custom"[..], &b"value-1"[..])));

    let mut enc = QpackEncoder::with_seed(4096, true, seed);
    let mut dec = QpackDecoder::with_seed(4096, 8, seed);
    let mut scratch = QpackScratch::new();
    let mut enc_stream = Vec::new();
    let mut block = Vec::new();
    let headers: [(&[u8], &[u8]); 5] = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"seed.example"), (b":path", b"/a"), (b"x-multi", b"v1")];
    enc.encode_field_section_into(&headers, &mut block, Some(&mut enc_stream)).unwrap();
    dec.feed_encoder_stream(&enc_stream).unwrap();
    dec.decode_field_section(&block, &mut scratch, 4096).unwrap();

    let hm = scratch.to_header_map().unwrap();
    assert_eq!(hm.get(b":authority"), None);
    assert_eq!(hm.get(b"x-multi"), Some(&b"v1"[..]));

    let hm_seeded = scratch.to_header_map_with_seed(seed).unwrap();
    assert_eq!(hm_seeded.get(b"x-multi"), Some(&b"v1"[..]));

    let mut reused = HeaderMap::new();
    reused.append(b"x-existing", b"kept").unwrap();
    scratch.populate_header_map(&mut reused).unwrap();
    assert_eq!(reused.get(b"x-existing"), Some(&b"kept"[..]));
    assert_eq!(reused.get(b"x-multi"), Some(&b"v1"[..]));

    let mut client = H3Connection::new_client_with_seed_established(H3Config::new(), seed);
    let mut server = H3Connection::with_seed_established(H3Config::new(), seed);
    let _init_c = H3Connection::new_client_with_seed(H3Config::new(), seed);
    let _init_s = H3Connection::with_seed(H3Config::new(), seed);
    let mut wire = Vec::new();
    client.encode_headers(0, &headers, &mut wire, None).unwrap();
    let (ev, _) = server.feed_request_frame(0, &wire, true).unwrap();
    assert!(matches!(ev, H3Event::RequestHeaders { stream_id: 0, fin: true, .. }));
}

#[test]
fn masque_rfc9484_address_request_zero_and_route_overlap_and_dot_segments() {
    // RFC 9484 §4.7.2: request_id == 0 is forbidden in ADDRESS_REQUEST (encode and decode).
    let zero_req = [RequestedAddress { request_id: 0, addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), prefix_len: 32 }];
    let mut out = Vec::new();
    assert_eq!(encode_address_request(&zero_req, &mut out), Err(H3Error::CapsuleError));

    // Wire encoding with request_id = 0, version = 4, addr = 10.0.0.1, prefix = 32
    let raw_zero = [0x00, 0x04, 10, 0, 0, 1, 32];
    assert!(matches!(decode_ip_capsule_raw(CAPSULE_TYPE_ADDRESS_REQUEST, &raw_zero), Err(H3Error::CapsuleError)));

    // RFC 9484 §4.7.3: ROUTE_ADVERTISEMENT allows overlapping, unsorted, and per-protocol ranges (IPv4 & IPv6).
    let ranges = [
        IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 20)), end: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 30)), ip_protocol: 6 },
        IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), end: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 25)), ip_protocol: 17 },
        IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), end: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 15)), ip_protocol: 0 },
        IpAddressRange { start: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10)), end: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x40)), ip_protocol: 58 },
        IpAddressRange { start: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x01)), end: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20)), ip_protocol: 6 },
    ];
    out.clear();
    encode_route_advertisement(&ranges, &mut out).unwrap();
    let (cap, _) = decode_capsule(&out, 1024).unwrap();
    let IpCapsule::RouteAdvertisement(iter) = decode_ip_capsule(cap).unwrap() else { panic!("expected RouteAdvertisement") };
    let got_ranges: Vec<_> = iter.collect();
    assert_eq!(got_ranges, ranges);

    // Dot-segment path traversal in connect-udp URI template must be rejected.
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
    // WebTransport capsule IDs (e.g. 0x78ae DRAIN_WEBTRANSPORT_SESSION, 0x190b4d3f H2-only WT)
    // must remain Capsule::Unknown on generic RFC 9297 decode_capsule / CapsuleReader::feed.
    let mut drain_wire = Vec::new();
    encode_capsule(&Capsule::DrainWebTransportSession, &mut drain_wire).unwrap();
    let (gen_cap, _) = decode_capsule(&drain_wire, 256).unwrap();
    assert!(matches!(gen_cap, Capsule::Unknown { capsule_type: 0x78ae, value: &[] }));
    let (wt_cap, _) = decode_webtransport_capsule(&drain_wire, 256).unwrap();
    assert_eq!(wt_cap, Capsule::DrainWebTransportSession);

    let mut h2_wt_wire = Vec::new();
    encode_varint_vec(0x190b4d3f, &mut h2_wt_wire).unwrap();
    encode_varint_vec(0, &mut h2_wt_wire).unwrap();
    assert!(matches!(decode_capsule(&h2_wt_wire, 256).unwrap().0, Capsule::Unknown { capsule_type: 0x190b4d3f, .. }));
    assert_eq!(decode_webtransport_capsule(&h2_wt_wire, 256), Err(H3Error::CapsuleError));

    // CapsuleReader::feed vs feed_webtransport
    let mut r1 = CapsuleReader::new(256);
    let mut seen_unknown = false;
    r1.feed(&drain_wire, |c| {
        if matches!(c, Capsule::Unknown { capsule_type: 0x78ae, .. }) {
            seen_unknown = true;
        }
    })
    .unwrap();
    assert!(seen_unknown);

    let mut r2 = CapsuleReader::new(256);
    let mut seen_drain = false;
    r2.feed_webtransport(&drain_wire, |c| {
        if c == Capsule::DrainWebTransportSession {
            seen_drain = true;
        }
    })
    .unwrap();
    assert!(seen_drain);
}

#[test]
fn wt_independent_flow_control_and_stream_scoped_overrun_and_closed_session_preservation() {
    // Configure ONLY wt_initial_max_data = 10 (uni/bidi stream limits = 0 => unenforced, no deadlock).
    let cfg = H3Config::new().with_enable_connect_protocol(true).with_wt_enabled(true).with_wt_initial_max_data(10);
    let mut server = srv_cfg(cfg);
    let mut tr = common::MockTransport::default();
    let mut drv = marbhttp_h3::H3TransportDriver::new(server.clone());

    // Open WebTransport session on stream 0 via Extended CONNECT + 200 OK.
    let wt_req = mk_hdrs(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/s")]);
    feed_bidi_ok(&mut drv, &mut tr, 0, &wt_req, false).unwrap();
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();

    let fc = drv.connection().webtransport_flow_control(0).unwrap();
    assert!(fc.is_local_data_enforced());
    assert!(!fc.is_local_streams_bidi_enforced());
    assert!(!fc.is_local_streams_uni_enforced());

    // Non-minimal 4-byte varint encoding of 0x41 WT bidi signal: [0x80, 0x00, 0x00, 0x41] + session 0 + 5 bytes payload.
    let mut bidi_open = vec![0x80, 0x00, 0x00, 0x41, 0x00];
    bidi_open.extend_from_slice(b"hello");
    feed_bidi_ok(&mut drv, &mut tr, 4, &bidi_open, false).unwrap();

    // Exceeding wt_initial_max_data (5 + 6 > 10) must return stream-scoped BodyTooLarge, NOT close the connection.
    let err = feed_bidi_ok(&mut drv, &mut tr, 4, b"123456", false).unwrap_err();
    assert_eq!(err, H3Error::BodyTooLarge);
    assert!(err.is_stream_error());
    assert!(tr.closed.is_empty());

    // Closed WT session must record ST_WT_CLOSED even when trailing data after CLOSE_WEBTRANSPORT_SESSION causes CapsuleError.
    let mut close_and_trailing = Vec::new();
    encode_capsule(&Capsule::CloseWebTransportSession { error_code: 0, message: b"bye" }, &mut close_and_trailing).unwrap();
    close_and_trailing.extend_from_slice(&[0x00, 0x01, 0xaa]); // trailing capsule after close
    server.feed_request_frame(0, &wt_req, false).unwrap();
    let mut resp = Vec::new();
    server.encode_headers(0, &[(b":status", b"200")], &mut resp, None).unwrap();
    let mut got_close = false;
    let err = server.feed_capsule_data(0, &close_and_trailing, false, |ev, _| {
        if matches!(ev, H3Event::WebTransportSessionClose { .. }) {
            got_close = true;
        }
    });
    assert!(got_close);
    assert_eq!(err, Err(H3Error::CapsuleError));
    // Subsequent capsule data on the closed session must STILL fail with CapsuleError!
    assert_eq!(server.feed_capsule_data(0, &[0x00, 0x00], false, |_, _| {}), Err(H3Error::CapsuleError));

    // Stream IDs > MAX_VARINT must be rejected in feed_capsule_data and driver WT/capsule/datagram APIs.
    let too_big = 1u64 << 62;
    assert_eq!(server.feed_capsule_data(too_big, &[], false, |_, _| {}), Err(H3Error::FrameUnexpected));
    assert_eq!(drv.open_webtransport_uni_stream(&mut tr, too_big | 3, 0), Err(H3Error::IdError));
    assert_eq!(drv.open_webtransport_bidi_stream(&mut tr, too_big | 1, 0), Err(H3Error::IdError));
    assert_eq!(drv.send_capsule(&mut tr, too_big, &Capsule::Datagram { payload: b"x" }, false), Err(H3Error::IdError));
    assert_eq!(drv.send_datagram(&mut tr, too_big, b"x"), Err(H3Error::SettingsError));
}

#[test]
fn flush_pending_critical_uni_error_closes_connection() {
    let (mut drv, mut tr) = drv_tr(srv());
    tr.stall_uni_id = Some(3);
    drv.open_local_control_stream(&mut tr, 3).unwrap();
    assert!(drv.has_pending_writes());

    // Now simulate a stream-level error on the critical control stream during flush_pending.
    tr.stall_uni_id = None;
    tr.fail_uni_err = Some((3, MockErr::Stream));
    let err = drv.flush_pending(&mut tr).unwrap_err();
    assert_eq!(err, H3Error::ClosedCriticalStream);
    assert_eq!(tr.closed, vec![H3ErrorCode::ClosedCriticalStream]);
}

#[test]
fn request_response_head_parity_and_datagram_mtu_helpers() {
    // Datagram MTU helpers
    assert_eq!(h3_max_datagram_payload_size(1200, 0), Some(1199)); // qid=0 -> 1 byte varint
    assert_eq!(h3_max_datagram_payload_size(1200, 64 * 4), Some(1198)); // qid=64 -> 2 byte varint
    assert_eq!(h3_max_datagram_payload_size(1200, 1), None); // not client bidi
    assert_eq!(masque_max_datagram_payload_size(1200, 0, 0), Some(1198)); // qid=1B + context_id=0 (1B)
    assert_eq!(masque_max_datagram_payload_size(1, 0, 0), None);

    let cfg = H3Config::new().with_enable_h3_datagram(true);
    let (mut cli_drv, mut cli_tr) = drv_tr(H3Connection::new_client_established(cfg));
    let (mut srv_drv, mut srv_tr) = drv_tr(srv_cfg(cfg));
    cli_tr.max_dgram = Some(1200);
    // Before peer SETTINGS enabling H3 datagrams, MTU query returns None.
    assert_eq!(cli_drv.max_datagram_payload_size(&cli_tr, 0), None);
    let peer_s = mk_uni(UniStreamType::Control, &mk_settings(&[H3Setting { id: H3SettingId::H3Datagram, value: 1 }]));
    cli_drv.process_event(&mut cli_tr, TransportEvent::UniStreamData { stream_id: 3, data: &peer_s, fin: false }, |_, _| {}).unwrap();
    assert_eq!(cli_drv.max_datagram_payload_size(&cli_tr, 0), Some(1199));

    // RequestHead / ResponseHead end-to-end round-trip via driver
    let mut req_head = RequestHead::new(b"POST", b"/submit").unwrap();
    req_head.headers_mut().append(b"Host", b"head.example").unwrap();
    req_head.headers_mut().append(b"X-Custom-Header", b"hello-world").unwrap();
    cli_drv.send_request_head(&mut cli_tr, 0, &req_head, b"https", None, false).unwrap();
    cli_drv.send_data(&mut cli_tr, 0, b"body", true).unwrap();
    let (req_wire, req_fin) = common::bidi_stream(&cli_tr.bidi, 0);
    assert!(req_fin);

    let mut got_req = false;
    srv_drv
        .process_event(&mut srv_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req_wire, fin: true }, |ev, conn| {
            if let H3Event::RequestHeaders { stream_id: 0, head, .. } = ev {
                let buf = conn.header_scratch().buffer();
                assert_eq!(head.method.as_slice(buf), b"POST");
                assert_eq!(head.authority.unwrap().as_slice(buf), b"head.example");
                let hm = conn.header_scratch().to_header_map().unwrap();
                assert_eq!(hm.get(b"x-custom-header"), Some(&b"hello-world"[..]));
                got_req = true;
            }
        })
        .unwrap();
    assert!(got_req);

    let mut resp_head = ResponseHead::new(201).unwrap();
    resp_head.headers_mut().append(b"Content-Type", b"text/plain").unwrap();
    srv_drv.send_response_head(&mut srv_tr, 0, &resp_head, Some(b"ok"), true).unwrap();
    let (resp_wire, resp_fin) = common::bidi_stream(&srv_tr.bidi, 0);
    assert!(resp_fin);

    let mut got_resp = false;
    cli_drv
        .process_event(&mut cli_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &resp_wire, fin: true }, |ev, conn| {
            if let H3Event::Response { stream_id: 0, head, .. } = ev {
                assert_eq!(head.status, 201);
                let hm = conn.header_scratch().to_header_map().unwrap();
                assert_eq!(hm.get(b"content-type"), Some(&b"text/plain"[..]));
                got_resp = true;
            }
        })
        .unwrap();
    assert!(got_resp);
}

#[test]
fn stream_registry_o1_scaling_past_32_concurrent_streams() {
    let mut server = srv_cfg(H3Config::new().with_max_concurrent_streams(256));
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
    let (mut drv, mut tr) = drv_tr(srv_cfg(H3Config::new().with_enable_connect_protocol(true).with_wt_enabled(true)));
    let mut cli_conn = cli();

    let bad_bidi_ids = [MAX_VARINT + 1, u64::MAX - 3];
    let bad_uni_ids = [MAX_VARINT + 2, MAX_VARINT + 3, u64::MAX - 1, u64::MAX];

    for bad in bad_bidi_ids {
        // Incomplete/empty bidi frames must be rejected before touching BidiInTable / StreamRegistry.
        assert_eq!(drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: bad, data: &[0x01], fin: false }, |_, _| {}), Err(H3Error::IdError));
        assert_eq!(drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: bad, data: &[], fin: false }, |_, _| {}), Err(H3Error::IdError));
        assert_eq!(drv.process_event(&mut tr, TransportEvent::BidiStreamReset { stream_id: bad, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}), Err(H3Error::IdError));
        assert_eq!(drv.process_event(&mut tr, TransportEvent::BidiStreamStopSending { stream_id: bad, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}), Err(H3Error::IdError));
        assert_eq!(drv.send_data_partial(&mut tr, bad, b"abc", true), Err(H3Error::IdError));
        assert_eq!(drv.reset_stream(&mut tr, bad, H3ErrorCode::RequestCancelled), Err(H3Error::IdError));
        assert_eq!(drv.stop_sending_bidi_stream(&mut tr, bad, H3ErrorCode::RequestCancelled), Err(H3Error::IdError));
        assert_eq!(drv.send_webtransport_bidi_data(&mut tr, bad, b"x", true), Err(H3Error::IdError));
        drv.set_stream_priority(bad, H3Priority::new(1, true));
        assert_eq!(drv.connection().stream_priority(bad), H3Priority::DEFAULT);
        drv.connection_mut().register_request_method(bad, RequestMethod::Head);
    }

    for bad in bad_uni_ids {
        assert_eq!(drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: bad, data: &[], fin: false }, |_, _| {}), Err(H3Error::IdError));
        assert_eq!(drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: bad, data: &[0x00], fin: false }, |_, _| {}), Err(H3Error::IdError));
        assert_eq!(drv.process_event(&mut tr, TransportEvent::UniStreamClosed { stream_id: bad }, |_, _| {}), Err(H3Error::IdError));
        assert_eq!(drv.process_event(&mut tr, TransportEvent::UniStreamReset { stream_id: bad, error_code: H3ErrorCode::NoError }, |_, _| {}), Err(H3Error::IdError));
        assert_eq!(drv.process_event(&mut tr, TransportEvent::UniStreamStopped { stream_id: bad, error_code: H3ErrorCode::NoError }, |_, _| {}), Err(H3Error::IdError));
        assert_eq!(drv.stop_sending_uni_stream(&mut tr, bad, H3ErrorCode::NoError), Err(H3Error::IdError));
        assert_eq!(drv.open_local_control_stream(&mut tr, bad), Err(H3Error::IdError));
        assert_eq!(drv.reset_stream(&mut tr, bad, H3ErrorCode::NoError), Err(H3Error::IdError));
        assert_eq!(drv.send_webtransport_uni_data(&mut tr, bad, b"x", true), Err(H3Error::IdError));
        assert_eq!(cli_conn.close_uni_stream(bad), Err(H3Error::IdError));
        assert_eq!(cli_conn.finish_push_stream(bad), Err(H3Error::IdError));
        cli_conn.set_push_priority(bad, H3Priority::new(2, true));
        assert_eq!(cli_conn.push_priority(bad), H3Priority::DEFAULT);
    }

    assert_eq!(drv.buffered_stream_bytes(), 0);
    assert_eq!(drv.tracked_uni_stream_count(), 0);
    assert_eq!(drv.connection().active_stream_count(), 0);
    assert_eq!(drv.local_control_stream_id(), None);
}

#[test]
fn webtransport_getters_events_and_draft15_flow_control_end_to_end() {
    let cli_h3_cfg = H3Config::new()
        .with_enable_connect_protocol(true)
        .with_enable_h3_datagram(true)
        .with_enable_webtransport(true)
        .with_webtransport_max_sessions(3)
        .with_wt_enabled(true)
        .with_wt_max_sessions(5)
        .with_wt_initial_max_data(32)
        .with_wt_initial_max_streams_uni(2)
        .with_wt_initial_max_streams_bidi(2);
    let srv_h3_cfg = H3Config::new()
        .with_enable_connect_protocol(true)
        .with_enable_h3_datagram(true)
        .with_enable_webtransport(true)
        .with_webtransport_max_sessions(4)
        .with_wt_enabled(true)
        .with_wt_max_sessions(6)
        .with_wt_initial_max_data(16)
        .with_wt_initial_max_streams_uni(1)
        .with_wt_initial_max_streams_bidi(1);

    let (mut cdrv, mut ctr) = drv_tr(cli_cfg(cli_h3_cfg));
    let (mut sdrv, mut str_tr) = drv_tr(srv_cfg(srv_h3_cfg));

    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    feed_uni_ok(&mut sdrv, &mut str_tr, 2, &uni_bytes(&ctr.uni, 2), false).unwrap();
    feed_uni_ok(&mut cdrv, &mut ctr, 3, &uni_bytes(&str_tr.uni, 3), false).unwrap();

    // Verify all legacy and draft-15 WebTransport getters on both client and server.
    let cc = cdrv.connection();
    assert!(cc.local_enable_webtransport() && cc.peer_enable_webtransport() && cc.remote_enable_webtransport() && cc.webtransport_enabled());
    assert_eq!((cc.local_webtransport_max_sessions(), cc.peer_webtransport_max_sessions(), cc.remote_webtransport_max_sessions()), (3, 4, 4));
    assert_eq!((cc.local_wt_max_sessions(), cc.peer_wt_max_sessions()), (5, 6));
    assert_eq!((cc.local_wt_initial_max_data(), cc.peer_wt_initial_max_data()), (32, 16));
    assert_eq!((cc.local_wt_initial_max_streams_uni(), cc.peer_wt_initial_max_streams_uni()), (2, 1));
    assert_eq!((cc.local_wt_initial_max_streams_bidi(), cc.peer_wt_initial_max_streams_bidi()), (2, 1));

    let sc = sdrv.connection();
    assert_eq!((sc.local_wt_max_sessions(), sc.peer_wt_max_sessions()), (6, 5));
    assert_eq!((sc.local_wt_initial_max_data(), sc.peer_wt_initial_max_data()), (16, 32));
    assert_eq!((sc.local_wt_initial_max_streams_uni(), sc.peer_wt_initial_max_streams_uni()), (1, 2));
    assert_eq!((sc.local_wt_initial_max_streams_bidi(), sc.peer_wt_initial_max_streams_bidi()), (1, 2));

    // Establish WebTransport session on stream 0.
    let wt_req = [(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/fc")];
    cdrv.send_request(&mut ctr, 0, &wt_req, None, false).unwrap();
    feed_bidi_ok(&mut sdrv, &mut str_tr, 0, &common::bidi_stream(&ctr.bidi, 0).0, false).unwrap();
    sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200")], None, false).unwrap();
    feed_bidi_ok(&mut cdrv, &mut ctr, 0, &common::bidi_stream(&str_tr.bidi, 0).0, false).unwrap();

    assert_eq!(cdrv.connection().active_webtransport_session_count(), 1);
    assert_eq!(sdrv.connection().active_webtransport_session_count(), 1);
    assert!(!cdrv.connection().is_webtransport_session_draining(0));

    let cfc = cdrv.connection().webtransport_flow_control(0).unwrap();
    assert!(cfc.is_local_data_enforced() && cfc.is_local_streams_bidi_enforced() && cfc.is_local_streams_uni_enforced());
    assert!(cfc.is_peer_data_enforced() && cfc.is_peer_streams_bidi_enforced() && cfc.is_peer_streams_uni_enforced());
    assert_eq!((cfc.peer_max_data, cfc.peer_max_streams_bidi, cfc.peer_max_streams_uni), (16, 1, 1));

    // Client opens 1 uni stream (6) and 1 bidi stream (4) hitting peer limits, then 2nd attempts fail until capsules raise credits.
    cdrv.open_webtransport_uni_stream(&mut ctr, 6, 0).unwrap();
    assert_eq!(cdrv.open_webtransport_uni_stream(&mut ctr, 10, 0), Err(H3Error::MaxConcurrentStreamsExceeded));
    cdrv.send_webtransport_uni_data(&mut ctr, 6, b"uni-ok", true).unwrap();
    let (u6, u6_fin) = common::bidi_stream(&ctr.uni_fin, 6);
    let mut got_uni = false;
    sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 6, data: &u6, fin: u6_fin }, |ev, conn| {
        if let H3Event::WebTransportUniData { stream_id: 6, session_id: 0, data: b"uni-ok", fin: true } = ev {
            assert_eq!(ev.stream_id(), Some(6));
            assert!(ev.is_fin() && ev.is_end_stream());
            assert_eq!(conn.webtransport_uni_session(6), Some(0));
            got_uni = true;
        }
    })
    .unwrap();
    assert!(got_uni);

    cdrv.open_webtransport_bidi_stream(&mut ctr, 4, 0).unwrap();
    assert_eq!(cdrv.open_webtransport_bidi_stream(&mut ctr, 8, 0), Err(H3Error::MaxConcurrentStreamsExceeded));
    cdrv.send_webtransport_bidi_data(&mut ctr, 4, b"bidi-ok", false).unwrap();
    let (b4, b4_fin) = common::bidi_stream(&ctr.bidi, 4);
    let mut got_bidi = false;
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 4, data: &b4, fin: b4_fin }, |ev, conn| {
        if let H3Event::WebTransportBidiData { stream_id: 4, session_id: 0, data: b"bidi-ok", fin: false } = ev {
            assert_eq!(ev.stream_id(), Some(4));
            assert!(!ev.is_fin() && !ev.is_end_stream());
            assert_eq!(conn.webtransport_bidi_session(4), Some(0));
            got_bidi = true;
        }
    })
    .unwrap();
    assert!(got_bidi);

    // Server sends all draft-15 flow-control capsules + Drain + Close to client; verify every H3Event variant.
    let s_off = common::bidi_stream(&str_tr.bidi, 0).0.len();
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
    let cap_bytes = common::bidi_stream(&str_tr.bidi, 0).0[s_off..].to_vec();
    let mut seen = Vec::new();
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &cap_bytes, fin: false }, |ev, conn| match ev {
        H3Event::WebTransportMaxData { session_id: 0, max_data: 64 } => {
            assert_eq!(ev.stream_id(), Some(0));
            seen.push("max_data");
        }
        H3Event::WebTransportMaxStreamsBidi { session_id: 0, max_streams: 3 } => {
            assert_eq!(ev.stream_id(), Some(0));
            seen.push("max_streams_bidi");
        }
        H3Event::WebTransportMaxStreamsUni { session_id: 0, max_streams: 4 } => {
            assert_eq!(ev.stream_id(), Some(0));
            seen.push("max_streams_uni");
        }
        H3Event::WebTransportDataBlocked { session_id: 0, limit: 32 } => {
            assert_eq!(ev.stream_id(), Some(0));
            seen.push("data_blocked");
        }
        H3Event::WebTransportStreamsBlockedBidi { session_id: 0, limit: 2 } => {
            assert_eq!(ev.stream_id(), Some(0));
            seen.push("streams_blocked_bidi");
        }
        H3Event::WebTransportStreamsBlockedUni { session_id: 0, limit: 2 } => {
            assert_eq!(ev.stream_id(), Some(0));
            seen.push("streams_blocked_uni");
        }
        H3Event::WebTransportSessionDrain { session_id: 0 } => {
            assert_eq!(ev.stream_id(), Some(0));
            assert!(conn.is_webtransport_session_draining(0));
            seen.push("drain");
        }
        H3Event::Data { .. } => {}
        other => panic!("unexpected event: {other:?}"),
    })
    .unwrap();
    assert_eq!(seen, vec!["max_data", "max_streams_bidi", "max_streams_uni", "data_blocked", "streams_blocked_bidi", "streams_blocked_uni", "drain"]);

    // Raised credits now allow opening a 2nd bidi stream (8) and 2nd uni stream (10).
    let updated_fc = cdrv.connection().webtransport_flow_control(0).unwrap();
    assert_eq!((updated_fc.peer_max_data, updated_fc.peer_max_streams_bidi, updated_fc.peer_max_streams_uni), (64, 3, 4));
    cdrv.open_webtransport_bidi_stream(&mut ctr, 8, 0).unwrap();
    cdrv.open_webtransport_uni_stream(&mut ctr, 10, 0).unwrap();

    // Server sends CLOSE_WEBTRANSPORT_SESSION and client observes WebTransportSessionClose.
    let s_off2 = common::bidi_stream(&str_tr.bidi, 0).0.len();
    sdrv.send_capsule(&mut str_tr, 0, &Capsule::CloseWebTransportSession { error_code: 42, message: b"done" }, true).unwrap();
    let close_bytes = common::bidi_stream(&str_tr.bidi, 0).0[s_off2..].to_vec();
    let mut got_close = false;
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &close_bytes, fin: true }, |ev, _| {
        if let H3Event::WebTransportSessionClose { session_id: 0, error_code: 42, message: b"done" } = ev {
            assert_eq!(ev.stream_id(), Some(0));
            got_close = true;
        }
    })
    .unwrap();
    assert!(got_close);
    assert!(!cdrv.connection().is_webtransport_session(0));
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
        assert_eq!(code.as_u64(), raw);
        assert_eq!(H3ErrorCode::from_u64(raw), code);
        assert_eq!(format!("{code}"), name);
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
        assert_eq!(code.as_u64(), raw);
        assert_eq!(QuicTransportErrorCode::from_u64(raw), code);
        assert_eq!(format!("{code}"), name);
    }

    // WebTransport 32-bit <-> H3 error code mapping
    for wt in [0u32, 1, 0x1d, 0x1e, 0x1f, 0x1234_5678, u32::MAX] {
        let h3 = wt_error_to_h3(wt);
        assert!(h3.as_u64() >= WT_ERROR_FIRST && h3.as_u64() <= WT_ERROR_LAST);
        assert_eq!(h3_error_to_wt(h3), Some(wt));
    }
    assert_eq!(h3_error_to_wt(H3ErrorCode::Unknown(WT_ERROR_FIRST - 1)), None);
    assert_eq!(h3_error_to_wt(H3ErrorCode::Unknown(WT_ERROR_LAST + 1)), None);
}

#[test]
fn h3_with_seed_propagation_aliases_reexports_and_trailers_allowlist() {
    use marbhttp_h3::{is_forbidden_trailer_name, qpack::QpackDecodeStatus, validate_h3_trailers_allowlist, H3Capsule, H3CapsuleReader, H3TransportDriver, HeaderMap, RequestHead, ResponseHead, SecureConfig};

    // 1. Root re-exports & dual-stack H3Capsule / H3CapsuleReader aliases
    assert!(is_forbidden_trailer_name(b"content-length"));
    assert!(!is_forbidden_trailer_name(b"x-checksum"));
    let mut hm = HeaderMap::with_seed(0x4242);
    hm.insert(b"x-test", b"ok").unwrap();
    let mut req = RequestHead::new(b"GET", b"/").unwrap();
    req.headers_mut().insert(b"x-test", b"ok").unwrap();
    let mut resp = ResponseHead::new(200).unwrap();
    resp.headers_mut().insert(b"x-test", b"ok").unwrap();

    let cap: H3Capsule<'_> = H3Capsule::Datagram { payload: b"h3-cap" };
    let mut cwire = Vec::new();
    encode_capsule(&cap, &mut cwire).unwrap();
    let mut cr = H3CapsuleReader::new(64);
    let mut got_caps = Vec::new();
    cr.feed(&cwire, |c| got_caps.push(c.payload().to_vec())).unwrap();
    assert_eq!(got_caps, vec![b"h3-cap".to_vec()]);

    // 2. validate_h3_trailers_allowlist parity with validate_h2_trailers_allowlist
    let mut enc = QpackEncoder::with_seed(0, true, 0x1010);
    let mut dec = QpackDecoder::with_seed(0, 0, 0x2020);
    let mut sc = QpackScratch::new();
    let mut fs = Vec::new();
    enc.encode_field_section(&[(b"x-checksum", b"sha256=abc"), (b"grpc-status", b"0")], &mut fs, None);
    assert_eq!(dec.decode_field_section(&fs, &mut sc, 4096).unwrap(), 0);
    validate_h3_trailers_allowlist(&sc, &SecureConfig::default(), &[b"X-Checksum", b"grpc-status"]).unwrap();
    assert_eq!(validate_h3_trailers_allowlist(&sc, &SecureConfig::default(), &[b"x-checksum"]), Err(H3Error::ForbiddenHeader));
    fs.clear();
    enc.encode_field_section(&[(b"content-length", b"0")], &mut fs, None);
    assert_eq!(dec.decode_field_section(&fs, &mut sc, 4096).unwrap(), 0);
    assert_eq!(validate_h3_trailers_allowlist(&sc, &SecureConfig::default(), &[b"content-length"]), Err(H3Error::ForbiddenHeader));

    // 3. Seeded H3Connection + H3TransportDriver + remote_wt_* aliases + lazy table propagation (>32 streams, blocked QPACK, WT)
    let scfg = H3Config::new()
        .with_enable_connect_protocol(true)
        .with_wt_enabled(true)
        .with_wt_max_sessions(4)
        .with_wt_initial_max_data(1024)
        .with_wt_initial_max_streams_uni(3)
        .with_wt_initial_max_streams_bidi(5)
        .with_qpack_max_table_capacity(4096)
        .with_qpack_blocked_streams(8);
    let ccfg = H3Config::new().with_enable_connect_protocol(true).with_wt_enabled(true).with_wt_max_sessions(2).with_wt_initial_max_data(512).with_wt_initial_max_streams_uni(2).with_wt_initial_max_streams_bidi(2);
    let mut sdrv = H3TransportDriver::with_seed(H3Connection::with_seed_established(scfg, 0xAAAA_BBBB), 0xAAAA_BBBB);
    let mut cdrv = H3TransportDriver::with_seed(H3Connection::new_client_with_seed_established(ccfg, 0xCCCC_DDDD), 0xCCCC_DDDD);
    let (mut str_tr, mut ctr) = (common::MockTransport::default(), common::MockTransport::default());

    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    let ctrl_bytes: Vec<u8> = str_tr.uni.iter().filter(|(s, _)| *s == 3).flat_map(|(_, b)| b.iter().copied()).collect();
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 3, data: &ctrl_bytes, fin: false }, |_, _| {}).unwrap();
    let cconn = cdrv.connection();
    assert_eq!((cconn.remote_wt_max_sessions(), cconn.peer_wt_max_sessions()), (4, 4));
    assert_eq!((cconn.remote_wt_initial_max_data(), cconn.peer_wt_initial_max_data()), (1024, 1024));
    assert_eq!((cconn.remote_wt_initial_max_streams_uni(), cconn.peer_wt_initial_max_streams_uni()), (3, 3));
    assert_eq!((cconn.remote_wt_initial_max_streams_bidi(), cconn.peer_wt_initial_max_streams_bidi()), (5, 5));

    // Exercise >32 concurrent streams to force seeded SlowStreamMaps allocation in StreamRegistry
    let req_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"seed.test"), (b":path", b"/item"), (b"content-length", b"1")];
    for i in 0..36u64 {
        let sid = i * 4;
        cdrv.send_request(&mut ctr, sid, req_hdrs, None, false).unwrap();
        let (bytes, fin) = common::bidi_stream(&ctr.bidi, sid);
        sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: sid, data: &bytes, fin }, |_, _| {}).unwrap();
    }
    assert_eq!(sdrv.connection().active_stream_count(), 36);

    // Exercise seeded QpackEncoder::with_seed + QpackDecoder::with_seed blocked stream wakeup
    let mut dyn_enc = QpackEncoder::with_seed(4096, true, 0x9999);
    let mut dyn_dec = QpackDecoder::with_seed(4096, 4, 0x8888);
    let (mut fs_blk, mut enc_inst) = (Vec::new(), Vec::new());
    dyn_enc.encode_field_section_for_stream(0, &[(b"x-seeded-key", b"seeded-value")], &mut fs_blk, Some(&mut enc_inst));
    if !enc_inst.is_empty() {
        let st = dyn_dec.decode_field_section_or_block(0, &fs_blk, &mut sc, 4096).unwrap();
        assert!(matches!(st, QpackDecodeStatus::Blocked { .. }));
        assert!(dyn_dec.is_stream_blocked(0));
        dyn_dec.feed_encoder_stream(&enc_inst).unwrap();
        assert!(dyn_dec.has_unblocked());
        let (sid, _ric) = dyn_dec.pop_unblocked(&mut sc).unwrap().unwrap();
        assert_eq!(sid, 0);
        assert_eq!(sc.iter().collect::<Vec<_>>(), vec![(b"x-seeded-key".as_slice(), b"seeded-value".as_slice())]);
    }
}
