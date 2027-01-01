use super::common::{assert_sink_too_small, ext_connect_pair as setup_ext_connect_pair, feed_capsule_collect, open_ext_connect as open_ext_stream, rst_f};
use marbhttp_h2::{decode_capsule, encode_capsule, Capsule, CapsuleReader, H2Connection, H2Error, H2Event, StreamState, CAPSULE_TYPE_DATAGRAM};

fn enc_dgram(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_capsule(&Capsule::Datagram { payload }, &mut out).unwrap();
    out
}

fn send_recv_data(cli: &mut H2Connection, srv: &mut H2Connection, sid: u32, payload: &[u8], end_stream: bool) -> Vec<u8> {
    let mut wire = Vec::new();
    cli.send_data(sid, payload, end_stream, &mut wire).unwrap();
    let (H2Event::Data { data, end_stream: es, .. }, _) = srv.feed_frame(&wire).unwrap() else { panic!("expected Data") };
    assert_eq!(es, end_stream);
    data.to_vec()
}

#[test]
fn capsule_half_closed_local_eof_complete_and_split() {
    let (mut srv, mut cli) = setup_ext_connect_pair(super::common::h2_cfg());
    let sid = open_ext_stream(&mut cli, &mut srv, b"/eof");
    srv.send_data(sid, b"", true, &mut Vec::new()).unwrap();
    assert_eq!(srv.stream_state(sid), StreamState::HalfClosedLocal);

    let cap_bytes = enc_dgram(b"split-eof-capsule");
    let (part1, part2) = cap_bytes.split_at(5);
    let d1 = send_recv_data(&mut cli, &mut srv, sid, part1, false);
    srv.feed_capsule_data(sid, &d1, false, |_, _| panic!("unexpected early capsule")).unwrap();
    assert!(srv.capsule_buffered_bytes() > 0);

    let d2 = send_recv_data(&mut cli, &mut srv, sid, part2, true);
    assert_eq!((srv.stream_state(sid), srv.active_stream_count()), (StreamState::Closed, 0));

    let got = feed_capsule_collect(&mut srv, sid, &d2, true);
    assert_eq!((got, srv.capsule_buffered_bytes()), (vec![(sid, CAPSULE_TYPE_DATAGRAM, b"split-eof-capsule".to_vec())], 0));
    assert_eq!(srv.feed_capsule_data(sid, b"", true, |_, _| {}), Err(H2Error::CapsuleError));
}

#[test]
fn capsule_half_closed_local_truncated_eof_returns_error_and_zeroes_buffer() {
    let (mut srv, mut cli) = setup_ext_connect_pair(super::common::h2_cfg());
    let sid = open_ext_stream(&mut cli, &mut srv, b"/trunc-eof");
    srv.send_data(sid, b"", true, &mut Vec::new()).unwrap();

    let cap_bytes = enc_dgram(b"truncated-body");
    let owned = send_recv_data(&mut cli, &mut srv, sid, &cap_bytes[..cap_bytes.len() - 2], true);
    assert_eq!(srv.feed_capsule_data(sid, &owned, true, |_, _| {}), Err(H2Error::CapsuleError));
    assert_eq!((srv.capsule_buffered_bytes(), srv.feed_capsule_data(sid, b"", true, |_, _| {})), (0, Err(H2Error::CapsuleError)));
}

#[test]
fn capsule_rst_stream_clears_pending_eof_state_immediately() {
    let (mut srv, mut cli) = setup_ext_connect_pair(super::common::h2_cfg());
    let sid = open_ext_stream(&mut cli, &mut srv, b"/rst-eof");
    srv.send_data(sid, b"", true, &mut Vec::new()).unwrap();

    let cap_bytes = enc_dgram(b"pending-rst");
    let d1 = send_recv_data(&mut cli, &mut srv, sid, &cap_bytes[..4], false);
    srv.feed_capsule_data(sid, &d1, false, |_, _| {}).unwrap();
    assert!(srv.capsule_buffered_bytes() > 0);

    assert_eq!(send_recv_data(&mut cli, &mut srv, sid, &cap_bytes[4..], true), &cap_bytes[4..]);
    srv.feed_frame(&rst_f(sid)).unwrap();
    assert_eq!((srv.capsule_buffered_bytes(), srv.feed_capsule_data(sid, b"", true, |_, _| {})), (0, Err(H2Error::CapsuleError)));
}

#[test]
fn capsule_varints_4byte_8byte_is_unknown_and_slicesink_rollback() {
    let (cap4, cap8, dgram) = (Capsule::Unknown { capsule_type: 0x0012_3456, value: b"four" }, Capsule::Unknown { capsule_type: 0x0001_0000_1234_5678, value: b"eight" }, Capsule::Datagram { payload: b"dg" });
    assert!(!dgram.is_unknown() && cap4.is_unknown() && cap8.is_unknown());

    for cap in [cap4, cap8] {
        let mut wire = Vec::new();
        encode_capsule(&cap, &mut wire).unwrap();
        assert_eq!(decode_capsule(&wire, 1024).unwrap(), (cap, wire.len()));
        assert_sink_too_small(3, |s| encode_capsule(&cap, s));
    }
    assert_eq!(decode_capsule(&[], 1024), Err(H2Error::Incomplete));
    assert_eq!(decode_capsule(&[0x00, 0x05, 1, 2], 1024), Err(H2Error::Incomplete));
    assert_eq!(decode_capsule(&[0x00, 0x05, 1, 2, 3, 4, 5], 4), Err(H2Error::CapsuleError));
    assert_eq!(encode_capsule(&Capsule::Unknown { capsule_type: 1u64 << 62, value: b"" }, &mut Vec::new()), Err(H2Error::CapsuleError));
}

#[test]
fn capsule_reader_helpers_and_cross_stream_buffer_cap() {
    let mut reader = CapsuleReader::new(32);
    assert_eq!((reader.max_capsule_len(), reader.buffered_len(), reader.is_empty()), (32, 0, true));
    let cap_wire = enc_dgram(b"abcdef");
    reader.feed(&cap_wire[..3], |_| {}).unwrap();
    assert_eq!((reader.buffered_len(), reader.is_empty()), (1, false));
    reader.clear();
    assert_eq!((reader.buffered_len(), reader.is_empty()), (0, true));

    let (mut srv, mut cli) = setup_ext_connect_pair(super::common::h2_cfg().with_max_body(16));
    let (s1, s3, big) = (open_ext_stream(&mut cli, &mut srv, b"/c1"), open_ext_stream(&mut cli, &mut srv, b"/c3"), enc_dgram(&[0x55; 12]));
    srv.feed_capsule_data(s1, &big[..12], false, |_, _| {}).unwrap();
    assert_eq!(srv.capsule_buffered_bytes(), 10);
    assert_eq!(srv.feed_capsule_data(s3, &big[..8], false, |_, _| {}), Err(H2Error::CapsuleError));
    assert_eq!(srv.capsule_buffered_bytes(), 10);
}

#[test]
fn send_capsule_enforces_flow_control_window() {
    let (mut srv, mut cli) = setup_ext_connect_pair(super::common::h2_cfg().with_initial_window_size(8));
    let (sid, mut out) = (open_ext_stream(&mut cli, &mut srv, b"/fc"), Vec::new());
    assert_eq!(cli.send_capsule(sid, &Capsule::Datagram { payload: b"0123456789" }, false, &mut out), Err(H2Error::FlowControlError));
    assert!(out.is_empty());
    cli.send_capsule(sid, &Capsule::Datagram { payload: b"ok" }, true, &mut out).unwrap();
    assert_eq!(cli.stream_state(sid), StreamState::HalfClosedLocal);
}

#[test]
fn capsule_delegates_to_shared_header_secure_type() {
    let shared_dg: marbhttp_header_secure::capsule::Capsule<'_> = Capsule::from_raw(CAPSULE_TYPE_DATAGRAM, b"shared-dg");
    let shared_ext: marbhttp_header_secure::capsule::Capsule<'_> = Capsule::from_raw(0x1337, b"shared-ext");
    assert_eq!((shared_dg.capsule_type(), shared_dg.payload(), shared_dg.is_unknown()), (CAPSULE_TYPE_DATAGRAM, b"shared-dg".as_slice(), false));
    assert_eq!((shared_ext.capsule_type(), shared_ext.payload(), shared_ext.is_unknown()), (0x1337, b"shared-ext".as_slice(), true));
    let mut wire = Vec::new();
    encode_capsule(&shared_dg, &mut wire).unwrap();
    encode_capsule(&shared_ext, &mut wire).unwrap();
    let (mut reader, mut decoded) = (CapsuleReader::new(64), Vec::new());
    let n = reader.feed(&wire, |c| decoded.push((c.capsule_type(), c.payload().to_vec(), c.is_unknown()))).unwrap();
    assert_eq!(n, 2);
    assert_eq!(decoded, vec![(CAPSULE_TYPE_DATAGRAM, b"shared-dg".to_vec(), false), (0x1337, b"shared-ext".to_vec(), true)]);
}
