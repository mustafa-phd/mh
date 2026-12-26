use marbhttp_h2::{decode_capsule, encode_capsule, encode_frame, ByteSink, Capsule, CapsuleReader, ErrorCode, Frame, H2Config, H2Connection, H2Error, H2Event, SliceSink, StreamState, CAPSULE_TYPE_DATAGRAM};

fn enc_frame(frame: &Frame<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_frame(frame, &mut out).unwrap();
    out
}

fn setup_ext_connect_pair(srv_cfg: H2Config) -> (H2Connection, H2Connection) {
    let mut srv = H2Connection::new(srv_cfg.with_require_preface(false).with_enable_connect_protocol(true));
    let mut cli = H2Connection::new_client(H2Config::new().with_require_preface(false));
    let mut wire = Vec::new();
    srv.send_local_settings(&mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();
    (srv, cli)
}

fn open_ext_stream(cli: &mut H2Connection, srv: &mut H2Connection, path: &[u8]) -> u32 {
    let mut wire = Vec::new();
    let sid = cli.send_request(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"cap.test"), (b":path", path)], false, &mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();
    wire.clear();
    srv.send_response(sid, &[(b":status", b"200")], false, &mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();
    sid
}

#[test]
fn capsule_half_closed_local_eof_complete_and_split() {
    let (mut srv, mut cli) = setup_ext_connect_pair(H2Config::new());
    let sid = open_ext_stream(&mut cli, &mut srv, b"/eof");
    let mut wire = Vec::new();
    // Server closes its local write side first -> HalfClosedLocal on server.
    srv.send_data(sid, b"", true, &mut wire).unwrap();
    assert_eq!(srv.stream_state(sid), StreamState::HalfClosedLocal);

    // Client sends first half of a capsule without END_STREAM, then final half with END_STREAM.
    let mut cap_bytes = Vec::new();
    encode_capsule(&Capsule::Datagram { payload: b"split-eof-capsule" }, &mut cap_bytes).unwrap();
    let (part1, part2) = cap_bytes.split_at(5);
    wire.clear();
    cli.send_data(sid, part1, false, &mut wire).unwrap();
    let (H2Event::Data { data: d1, end_stream: false, .. }, _) = srv.feed_frame(&wire).unwrap() else { panic!("expected part1 Data") };
    let d1_owned = d1.to_vec();
    srv.feed_capsule_data(sid, &d1_owned, false, |_, _| panic!("unexpected early capsule")).unwrap();
    assert!(srv.capsule_buffered_bytes() > 0);

    wire.clear();
    cli.send_data(sid, part2, true, &mut wire).unwrap();
    let (H2Event::Data { data: d2, end_stream: true, .. }, _) = srv.feed_frame(&wire).unwrap() else { panic!("expected part2 Data") };
    let d2_owned = d2.to_vec();
    // Stream slot is removed immediately for concurrency tracking, yet pending-EOF capsule state is preserved.
    assert_eq!((srv.stream_state(sid), srv.active_stream_count()), (StreamState::Closed, 0));

    let mut got = Vec::new();
    srv.feed_capsule_data(sid, &d2_owned, true, |ev, _| {
        if let H2Event::Capsule { stream_id, capsule } = ev {
            got.push((stream_id, capsule.capsule_type(), capsule.payload().to_vec()));
        }
    })
    .unwrap();
    assert_eq!(got, vec![(sid, CAPSULE_TYPE_DATAGRAM, b"split-eof-capsule".to_vec())]);
    assert_eq!(srv.capsule_buffered_bytes(), 0);
    // Second feed_capsule_data call on that closed stream is rejected.
    assert_eq!(srv.feed_capsule_data(sid, b"", true, |_, _| {}), Err(H2Error::CapsuleError));
}

#[test]
fn capsule_half_closed_local_truncated_eof_returns_error_and_zeroes_buffer() {
    let (mut srv, mut cli) = setup_ext_connect_pair(H2Config::new());
    let sid = open_ext_stream(&mut cli, &mut srv, b"/trunc-eof");
    let mut wire = Vec::new();
    srv.send_data(sid, b"", true, &mut wire).unwrap();

    let mut cap_bytes = Vec::new();
    encode_capsule(&Capsule::Datagram { payload: b"truncated-body" }, &mut cap_bytes).unwrap();
    wire.clear();
    cli.send_data(sid, &cap_bytes[..cap_bytes.len() - 2], true, &mut wire).unwrap();
    let (H2Event::Data { data, end_stream: true, .. }, _) = srv.feed_frame(&wire).unwrap() else { panic!("expected EOF Data") };
    let owned = data.to_vec();
    assert_eq!(srv.feed_capsule_data(sid, &owned, true, |_, _| {}), Err(H2Error::CapsuleError));
    assert_eq!(srv.capsule_buffered_bytes(), 0);
    assert_eq!(srv.feed_capsule_data(sid, b"", true, |_, _| {}), Err(H2Error::CapsuleError));
}

#[test]
fn capsule_rst_stream_clears_pending_eof_state_immediately() {
    let (mut srv, mut cli) = setup_ext_connect_pair(H2Config::new());
    let sid = open_ext_stream(&mut cli, &mut srv, b"/rst-eof");
    let mut wire = Vec::new();
    srv.send_data(sid, b"", true, &mut wire).unwrap();

    let mut cap_bytes = Vec::new();
    encode_capsule(&Capsule::Datagram { payload: b"pending-rst" }, &mut cap_bytes).unwrap();
    wire.clear();
    cli.send_data(sid, &cap_bytes[..4], false, &mut wire).unwrap();
    let (H2Event::Data { data: d1, .. }, _) = srv.feed_frame(&wire).unwrap() else { panic!("expected Data") };
    let d1_owned = d1.to_vec();
    srv.feed_capsule_data(sid, &d1_owned, false, |_, _| {}).unwrap();
    assert!(srv.capsule_buffered_bytes() > 0);

    wire.clear();
    cli.send_data(sid, &cap_bytes[4..], true, &mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();
    let rst = enc_frame(&Frame::RstStream { stream_id: sid, error_code: ErrorCode::Cancel });
    srv.feed_frame(&rst).unwrap();
    assert_eq!(srv.capsule_buffered_bytes(), 0);
    assert_eq!(srv.feed_capsule_data(sid, b"", true, |_, _| {}), Err(H2Error::CapsuleError));
}

#[test]
fn capsule_varints_4byte_8byte_is_unknown_and_slicesink_rollback() {
    let cap4 = Capsule::Unknown { capsule_type: 0x0012_3456, value: b"four" };
    let cap8 = Capsule::Unknown { capsule_type: 0x0001_0000_1234_5678, value: b"eight" };
    let dgram = Capsule::Datagram { payload: b"dg" };
    assert!(!dgram.is_unknown() && cap4.is_unknown() && cap8.is_unknown());

    for cap in [cap4, cap8] {
        let mut wire = Vec::new();
        encode_capsule(&cap, &mut wire).unwrap();
        let (dec, n) = decode_capsule(&wire, 1024).unwrap();
        assert_eq!((dec, n), (cap, wire.len()));

        let mut tiny = [0u8; 3];
        let mut sink = SliceSink::new(&mut tiny);
        assert_eq!(encode_capsule(&cap, &mut sink), Err(H2Error::BufferTooSmall));
        assert_eq!(sink.len(), 0);
    }
    assert_eq!(decode_capsule(&[], 1024), Err(H2Error::Incomplete));
    assert_eq!(decode_capsule(&[0x00, 0x05, 1, 2], 1024), Err(H2Error::Incomplete));
    assert_eq!(decode_capsule(&[0x00, 0x05, 1, 2, 3, 4, 5], 4), Err(H2Error::CapsuleError));
    let invalid_ty = Capsule::Unknown { capsule_type: 1u64 << 62, value: b"" };
    assert_eq!(encode_capsule(&invalid_ty, &mut Vec::new()), Err(H2Error::CapsuleError));
}

#[test]
fn capsule_reader_helpers_and_cross_stream_buffer_cap() {
    let mut reader = CapsuleReader::new(32);
    assert_eq!((reader.max_capsule_len(), reader.buffered_len(), reader.is_empty()), (32, 0, true));
    let mut cap_wire = Vec::new();
    encode_capsule(&Capsule::Datagram { payload: b"abcdef" }, &mut cap_wire).unwrap();
    reader.feed(&cap_wire[..3], |_| {}).unwrap();
    assert_eq!((reader.buffered_len(), reader.is_empty()), (1, false));
    reader.clear();
    assert_eq!((reader.buffered_len(), reader.is_empty()), (0, true));

    // Cross-stream buffer cap: max_body = 16 caps total buffered capsule bytes across streams.
    let (mut srv, mut cli) = setup_ext_connect_pair(H2Config::new().with_max_body(16));
    let s1 = open_ext_stream(&mut cli, &mut srv, b"/c1");
    let s3 = open_ext_stream(&mut cli, &mut srv, b"/c3");
    let mut big = Vec::new();
    encode_capsule(&Capsule::Datagram { payload: &[0x55; 12] }, &mut big).unwrap();
    srv.feed_capsule_data(s1, &big[..12], false, |_, _| {}).unwrap();
    assert_eq!(srv.capsule_buffered_bytes(), 10);
    // Remaining cross-stream budget is 6 bytes, so a 12-byte capsule on stream 3 fails with CapsuleError.
    assert_eq!(srv.feed_capsule_data(s3, &big[..8], false, |_, _| {}), Err(H2Error::CapsuleError));
    assert_eq!(srv.capsule_buffered_bytes(), 10);
}

#[test]
fn send_capsule_enforces_flow_control_window() {
    let (mut srv, mut cli) = setup_ext_connect_pair(H2Config::new().with_initial_window_size(8));
    let sid = open_ext_stream(&mut cli, &mut srv, b"/fc");
    let mut out = Vec::new();
    let big = Capsule::Datagram { payload: b"0123456789" };
    assert_eq!(cli.send_capsule(sid, &big, false, &mut out), Err(H2Error::FlowControlError));
    assert!(out.is_empty());

    let small = Capsule::Datagram { payload: b"ok" };
    cli.send_capsule(sid, &small, true, &mut out).unwrap();
    assert_eq!(cli.stream_state(sid), StreamState::HalfClosedLocal);
}
