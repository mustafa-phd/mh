#[allow(dead_code)]
mod common;

use common::{drv_tr, feed_bidi_ok, mk_data, mk_hdrs, mk_req, mk_settings, mk_uni, srv, srv_cfg, MockErr};
use core::net::{IpAddr, Ipv4Addr};
use marbhttp_h3::{
    decode_capsule, decode_ip_capsule, decode_ip_capsule_raw, decode_webtransport_capsule, encode_address_request, encode_capsule, encode_decoder_instruction, encode_route_advertisement, encode_varint_vec,
    expand_connect_udp_template, h3_max_datagram_payload_size, masque_max_datagram_payload_size, Capsule, CapsuleReader, H3Config, H3Connection, H3Error, H3ErrorCode, H3Event, H3Setting, H3SettingId, HeaderMap,
    IpAddressRange, IpCapsule, QpackDecoder, QpackDecoderInstruction, QpackDynamicTable, QpackEncoder, QpackScratch, RequestHead, RequestedAddress, ResponseHead, TransportEvent, UniStreamType,
    CAPSULE_TYPE_ADDRESS_REQUEST,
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

    // RFC 9484 §4.7.3: ROUTE_ADVERTISEMENT allows overlapping, unsorted, and per-protocol ranges.
    let ranges = [
        IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 20)), end: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 30)), ip_protocol: 6 },
        IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), end: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 25)), ip_protocol: 17 },
        IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), end: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 15)), ip_protocol: 6 },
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
