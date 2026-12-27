//! Consolidated connection, framing, flow-control, timer, security, and API-symmetry regression tests.

mod common;
#[path = "common/ext_connect.rs"]
mod ext_connect;
#[path = "common/frames.rs"]
mod frames;
#[path = "common/streams.rs"]
mod streams;

use common::{enc_frame, enc_headers, hdr_f};
use ext_connect::open_ext_connect;
use frames::{data_f, rst_f};
use marbhttp_h2::*;
use marbhttp_header_secure::{SecureConfig, SecureError};
use std::collections::HashSet;
use std::fmt::Debug;
use std::hash::Hash;
use streams::open_stream;

fn req_frame(stream_id: u32, method: &[u8], path: &[u8], end_stream: bool) -> Vec<u8> {
    let block = enc_headers(&[(b":method", method), (b":scheme", b"https"), (b":authority", b"example.test"), (b":path", path)], 4096);
    hdr_f(stream_id, end_stream, true, &block)
}

fn collect_frames(mut wire: &[u8]) -> Vec<Frame<'_>> {
    let mut out = Vec::new();
    while !wire.is_empty() {
        let (f, n) = parse_frame(wire, 16_384).unwrap();
        out.push(f);
        wire = &wire[n..];
    }
    out
}

fn enc_raw_settings(pairs: &[(u16, u32)]) -> Vec<u8> {
    let len = pairs.len() * 6;
    let mut out = Vec::with_capacity(9 + len);
    out.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8, FrameType::Settings.as_u8(), 0, 0, 0, 0, 0]);
    for &(id, val) in pairs {
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&val.to_be_bytes());
    }
    out
}

fn make_server() -> H2Connection {
    H2Connection::new(H2Config::new().with_require_preface(false))
}

fn make_client() -> H2Connection {
    H2Connection::new(H2Config::new().with_role(H2Role::Client).with_require_preface(false))
}

#[test]
fn malformed_priority_on_idle_stream_escalates_and_never_leaves_unresettable_context() {
    let (mut s, req, pt) = (H2Connection::new(H2Config::new()), enc_headers(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], 0), FrameType::Priority.as_u8());
    s.feed_frame(&hdr_f(1, false, true, &req)).unwrap();
    s.feed_frame(&hdr_f(3, true, true, &req)).unwrap();
    assert_eq!((s.feed_frame_with_consumed(&[0, 0, 3, pt, 0, 0, 0, 0, 5, 0, 0, 0]), s.last_stream_error(), s.last_consumed_frame_len()), (Err((H2Error::ProtocolError, 0)), None, 0));
    assert_eq!(s.send_rst_stream(5, ErrorCode::FrameSizeError, &mut Vec::new()), Err(H2Error::ProtocolError));
    assert_eq!((s.feed_frame_with_consumed(&[0, 0, 5, pt, 0, 0, 0, 0, 7, 0, 0, 0, 7, 16]), s.last_stream_error(), s.last_consumed_frame_len()), (Err((H2Error::ProtocolError, 0)), None, 0));
    let prio = PrioritySpec { exclusive: false, dependency: 0, weight: 15 };
    assert_eq!(s.feed_frame(&enc_frame(&Frame::Priority { stream_id: 9, priority: prio })).unwrap(), (H2Event::Priority { stream_id: 9, priority: prio }, 14));
    let mut rst = Vec::new();
    for (raw, err, len, sid, code) in [
        (&[0, 0, 3, pt, 0, 0, 0, 0, 1, 0, 0, 0][..], H2Error::StreamFrameSizeError, 12, 1, ErrorCode::FrameSizeError),
        (&[0, 0, 5, pt, 0, 0, 0, 0, 3, 0, 0, 0, 3, 16][..], H2Error::StreamProtocolError, 14, 3, ErrorCode::ProtocolError),
    ] {
        assert_eq!(s.feed_frame_with_consumed(raw), Err((err, len)));
        let ctx = s.take_last_stream_error().unwrap();
        assert_eq!(ctx, StreamErrorContext { stream_id: sid, error_code: code, error: err });
        s.send_rst_stream(ctx.stream_id, ctx.error_code, &mut rst).unwrap();
        assert!(!rst.is_empty());
    }
    let mut c = H2Connection::new_client(H2Config::new());
    assert_eq!((c.feed_frame_with_consumed(&[0, 0, 2, pt, 0, 0, 0, 0, 99, 0, 0]), c.last_stream_error()), (Err((H2Error::ProtocolError, 0)), None));
}

#[test]
fn rejected_connect_responses_enforce_max_body_while_2xx_tunnels_stay_exempt() {
    let (mut c, mut peer_settings, mut out) = (H2Connection::new_client(H2Config::new().with_max_body(32)), Vec::new(), Vec::new());
    encode_settings(&[Setting { id: SettingId::EnableConnectProtocol, value: 1 }], &mut peer_settings).unwrap();
    c.feed_frame(&peer_settings).unwrap();
    let connect_req = &[(b":method".as_slice(), b"CONNECT".as_slice()), (b":authority", b"tunnel.example:443")];
    let ext_connect_req = &[(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example"), (b":path", b"/chat")];
    let (r403_cl, r407, r502, r403, r200) = (
        enc_headers(&[(b":status", b"403"), (b"content-length", b"100")], 0),
        enc_headers(&[(b":status", b"407")], 0),
        enc_headers(&[(b":status", b"502")], 0),
        enc_headers(&[(b":status", b"403")], 0),
        enc_headers(&[(b":status", b"200")], 0),
    );
    let s1 = c.send_request(connect_req, false, &mut out).unwrap();
    assert_eq!(c.feed_frame(&hdr_f(s1, false, true, &r403_cl)), Err(H2Error::BodyTooLarge));
    let s3 = c.send_request(connect_req, false, &mut out).unwrap();
    assert!(matches!(c.feed_frame(&hdr_f(s3, false, true, &r407)).unwrap().0, H2Event::Response { stream_id, .. } if stream_id == s3));
    assert_eq!(c.feed_frame(&data_f(s3, false, &[b'x'; 40])), Err(H2Error::BodyTooLarge));
    let s5 = c.send_request(connect_req, false, &mut out).unwrap();
    c.feed_frame(&hdr_f(s5, false, true, &r502)).unwrap();
    c.feed_frame(&data_f(s5, false, &[b'a'; 20])).unwrap();
    assert_eq!(c.feed_frame(&data_f(s5, false, &[b'b'; 20])), Err(H2Error::BodyTooLarge));
    let s7 = c.send_request(connect_req, false, &mut out).unwrap();
    c.feed_frame(&hdr_f(s7, false, true, &r403)).unwrap();
    assert!(matches!(c.feed_frame(&data_f(s7, true, &[b'z'; 16])).unwrap().0, H2Event::Data { stream_id, end_stream: true, .. } if stream_id == s7));
    let s9 = c.send_request(connect_req, false, &mut out).unwrap();
    c.feed_frame(&hdr_f(s9, false, true, &r200)).unwrap();
    assert!(matches!(c.feed_frame(&data_f(s9, false, &[b't'; 100])).unwrap().0, H2Event::Data { stream_id, .. } if stream_id == s9));
    let s11 = c.send_request(ext_connect_req, false, &mut out).unwrap();
    c.feed_frame(&hdr_f(s11, false, true, &r403)).unwrap();
    assert_eq!(c.feed_frame(&data_f(s11, false, &[b'e'; 40])), Err(H2Error::BodyTooLarge));
    let s13 = c.send_request(ext_connect_req, false, &mut out).unwrap();
    c.feed_frame(&hdr_f(s13, false, true, &r200)).unwrap();
    assert!(matches!(c.feed_frame(&data_f(s13, false, &[b'w'; 100])).unwrap().0, H2Event::Data { stream_id, .. } if stream_id == s13));
    assert!(format!("{}", H2Error::BodyTooLarge).contains("message body"));
}

#[test]
fn frame_unknown_validates_stream_id_before_reserving_buffer() {
    let (payload, mut out) = (vec![0xAAu8; 1024 * 1024], Vec::new());
    let bad = Frame::Unknown { header: FrameHeader { length: payload.len() as u32, frame_type: FrameType::Unknown(0xFE), flags: 0, stream_id: 0x8000_0001 }, payload: &payload };
    assert_eq!((encode_frame(&bad, &mut out), out.len(), out.capacity()), (Err(H2Error::InvalidStreamId), 0, 0));
    let good = Frame::Unknown { header: FrameHeader { length: 4, frame_type: FrameType::Unknown(0xFE), flags: 0x05, stream_id: 1 }, payload: b"test" };
    assert_eq!((encode_frame(&good, &mut out), out.len()), (Ok(13), 13));
}

#[test]
fn pipelined_settings_ack_before_clock_init_and_rapid_reset_anchor() {
    let (mut conn, mut out) = (H2Connection::new(H2Config::new().with_settings_ack_timeout_us(5_000)), Vec::new());
    conn.send_local_settings(&mut out).unwrap();
    conn.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 64 }], &mut out).unwrap();
    assert_eq!((conn.pending_settings_acks(), conn.next_timeout_us()), (2, None));
    conn.feed_frame(&enc_frame(&Frame::Settings { ack: true, payload: &[] })).unwrap();
    assert_eq!((conn.pending_settings_acks(), conn.next_timeout_us()), (1, None));
    out.clear();
    assert_eq!(
        (conn.poll_timers(1_000_000, &mut out).unwrap(), conn.next_timeout_us(), conn.poll_timers(1_004_999, &mut out).unwrap(), conn.poll_timers(1_005_000, &mut out)),
        (0, Some(1_005_000), 0, Err(H2Error::SettingsTimeout))
    );
    let req_blk = enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"rst.example"), (b":path", b"/")], 0);
    for use_poll_timers in [false, true] {
        let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_max_rst_stream_per_conn(3).with_rst_stream_window_us(3_000_000));
        for i in 0..3u32 {
            let sid = 2 * i + 1;
            srv.feed_frame(&hdr_f(sid, false, true, &req_blk)).unwrap();
            srv.feed_frame(&rst_f(sid)).unwrap();
        }
        assert_eq!(srv.rst_stream_count(), 3);
        if use_poll_timers {
            out.clear();
            srv.poll_timers(100_000_000, &mut out).unwrap();
        } else {
            srv.record_activity(100_000_000);
        }
        assert_eq!(srv.rst_stream_count(), 3);
        srv.feed_frame(&hdr_f(7, false, true, &req_blk)).unwrap();
        assert_eq!(srv.feed_frame(&rst_f(7)), Err(H2Error::RapidResetLimitExceeded));
    }
    let mut err_srv = H2Connection::new(H2Config::new().with_require_preface(false).with_max_concurrent_streams(1).with_max_rst_stream_per_conn(2).with_rst_stream_window_us(2_000_000));
    err_srv.feed_frame(&hdr_f(1, false, true, &req_blk)).unwrap();
    for sid in [3u32, 5u32] {
        assert_eq!(err_srv.feed_frame(&hdr_f(sid, false, true, &req_blk)), Err(H2Error::MaxConcurrentStreamsExceeded));
    }
    assert_eq!(err_srv.rst_stream_count(), 2);
    err_srv.record_activity(50_000_000);
    assert_eq!(err_srv.rst_stream_count(), 2);
    err_srv.record_activity(51_000_000);
    assert_eq!(err_srv.rst_stream_count(), 1);
}

#[test]
fn outbound_validators_enforce_secure_config_caps() {
    let cap_cfg = SecureConfig::new().with_max_headers(5).with_max_name(8).with_max_value(16);
    let (mut cli, mut out, tl) = (H2Connection::new_client(H2Config::new().with_header_security(cap_cfg)), Vec::new(), H2Error::HeaderSecurity(SecureError::TooLarge));
    let bad_reqs: &[&[(&[u8], &[u8])]] = &[
        &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"x-a", b"1"), (b"x-b", b"2")],
        &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"x-long-name", b"1")],
        &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"x-a", b"0123456789abcdefg")],
        &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"too-long-authority.example.com"), (b":path", b"/")],
    ];
    for r in bad_reqs {
        assert_eq!(cli.send_request(r, true, &mut out), Err(tl));
    }
    assert!(out.is_empty());
    let sid = cli.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/")], false, &mut out).unwrap();
    let bad_tr: &[&[(&[u8], &[u8])]] = &[&[(b"x-a", b"1"), (b"x-b", b"2"), (b"x-c", b"3"), (b"x-d", b"4"), (b"x-e", b"5"), (b"x-f", b"6")], &[(b"x-long-name", b"1")], &[(b"x-a", b"0123456789abcdefg")]];
    for t in bad_tr {
        assert_eq!(cli.send_trailers(sid, t, &mut out), Err(tl));
    }
    assert!(cli.send_trailers(sid, &[(b"x-ok", b"val")], &mut out).is_ok());
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_header_security(cap_cfg));
    srv.feed_frame(&hdr_f(1, true, true, &enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/")], 0))).unwrap();
    out.clear();
    assert_eq!(srv.send_informational_response(1, &[(b":status", b"103"), (b"x-long-name", b"1")], &mut out), Err(tl));
    let bad_resp: &[&[(&[u8], &[u8])]] = &[
        &[(b":status", b"200"), (b"x-a", b"1"), (b"x-b", b"2"), (b"x-c", b"3"), (b"x-d", b"4"), (b"x-e", b"5")],
        &[(b":status", b"200"), (b"x-long-name", b"1")],
        &[(b":status", b"200"), (b"x-a", b"0123456789abcdefg")],
    ];
    for r in bad_resp {
        assert_eq!(srv.send_response(1, r, true, &mut out), Err(tl));
    }
    assert!(out.is_empty() && srv.send_response(1, &[(b":status", b"200"), (b"x-ok", b"short")], true, &mut out).is_ok());
}

#[test]
fn next_timeout_us_stays_armed_for_pipelined_settings_and_keepalive() {
    let cfg = H2Config::new().with_settings_ack_timeout_us(5_000).with_keep_alive_interval_us(10_000).with_keep_alive_timeout_us(3_000).with_keep_alive_while_idle(true);
    let (mut c, mut out, ack) = (H2Connection::new(cfg), Vec::new(), enc_frame(&Frame::Settings { ack: true, payload: &[] }));
    c.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 64 }], &mut out).unwrap();
    c.send_settings(&[Setting { id: SettingId::MaxFrameSize, value: 32_768 }], &mut out).unwrap();
    assert_eq!(c.pending_settings_acks(), 2);
    c.poll_timers(1_000, &mut out).unwrap();
    assert_eq!(c.next_timeout_us(), Some(6_000));
    c.record_activity(2_000);
    assert_eq!((c.feed_frame(&ack).unwrap(), c.pending_settings_acks(), c.next_timeout_us()), ((H2Event::Settings { ack: true }, 9), 1, Some(7_000)));
    assert_eq!((c.feed_frame(&ack).unwrap(), c.pending_settings_acks(), c.next_timeout_us()), ((H2Event::Settings { ack: true }, 9), 0, Some(12_000)));
    out.clear();
    assert_eq!((c.poll_timers(12_000, &mut out).unwrap(), c.next_timeout_us()), (17, Some(15_000)));
    let (Frame::Ping { ack: false, opaque_data }, _) = parse_frame(&out, 16_384).unwrap() else { panic!("expected keep-alive PING") };
    assert_eq!((c.feed_frame(&enc_frame(&Frame::Ping { ack: true, opaque_data })).unwrap(), c.next_timeout_us()), ((H2Event::Ping { ack: true, opaque_data }, 17), Some(22_000)));
    let mut c0 = H2Connection::new(H2Config::new().with_keep_alive_interval_us(8_000).with_keep_alive_timeout_us(0).with_keep_alive_while_idle(true));
    c0.record_activity(1_000);
    out.clear();
    assert_eq!((c0.next_timeout_us(), c0.poll_timers(9_000, &mut out).unwrap(), c0.next_timeout_us()), (Some(9_000), 17, Some(17_000)));
}

#[test]
fn bad_settings_leave_zero_dirty_state_or_outbound_bytes() {
    let (mut cli, mut out) = (H2Connection::new_client(H2Config::new()), Vec::new());
    cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], false, &mut out).unwrap();
    assert_eq!(cli.feed_frame(&enc_raw_settings(&[(0x1, 1024), (0x3, 42), (0x5, 32_768), (0x2, 1)])), Err(H2Error::ProtocolError));
    assert_eq!((cli.remote_max_concurrent_streams(), cli.remote_max_frame_size(), cli.remote_header_table_size()), (None, 16_384, 4096));
    let mut srv = H2Connection::new(H2Config::new());
    srv.feed_frame(&enc_raw_settings(&[(0x8, 1), (0x9, 1)])).unwrap();
    assert_eq!(srv.feed_frame(&enc_raw_settings(&[(0x3, 77), (0x5, 24_576), (0x8, 0)])), Err(H2Error::ProtocolError));
    assert_eq!((srv.remote_max_concurrent_streams(), srv.remote_max_frame_size()), (None, 16_384));
    assert_eq!((srv.feed_frame(&enc_raw_settings(&[(0x3, 88), (0x9, 0)])), srv.remote_max_concurrent_streams()), (Err(H2Error::ProtocolError), None));
    let mut cli2 = H2Connection::new_client(H2Config::new());
    cli2.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], false, &mut out).unwrap();
    cli2.feed_frame(&enc_frame(&Frame::WindowUpdate { stream_id: 1, increment: (1 << 31) - 1 - 65_535 })).unwrap();
    assert_eq!(cli2.feed_frame(&enc_raw_settings(&[(0x3, 99), (0x5, 32_768), (0x4, 70_000)])), Err(H2Error::WindowOverflow));
    assert_eq!((cli2.remote_max_concurrent_streams(), cli2.remote_max_frame_size(), cli2.remote_initial_window_size()), (None, 16_384, 65_535));
    let mut buf = [0u8; 8];
    let mut small = SliceSink::new(&mut buf);
    assert_eq!((srv.send_settings(&[Setting { id: SettingId::MaxFrameSize, value: 32_768 }], &mut small), small.len(), srv.pending_settings_acks()), (Err(H2Error::BufferTooSmall), 0, 0));
    let mut out2 = Vec::new();
    assert_eq!(
        (srv.send_settings(&[Setting { id: SettingId::MaxFrameSize, value: 32_768 }, Setting { id: SettingId::EnablePush, value: 1 }], &mut out2), out2.is_empty(), srv.pending_settings_acks()),
        (Err(H2Error::ProtocolError), true, 0)
    );
    let mut dec = vec![0xAA, 0xBB];
    assert_eq!((decode_http2_settings(b"AAIAAAAC", 16_384, &mut dec), dec.is_empty()), (Err(H2Error::ProtocolError), true));
}

#[test]
fn peer_settings_is_atomic_on_invalid_param_and_window_overflow() {
    let mut server = make_server();
    open_stream(&mut server, 1, b"POST", b"/a", false);
    open_stream(&mut server, 3, b"POST", b"/b", false);
    assert!(matches!(server.feed_frame(&enc_frame(&Frame::WindowUpdate { stream_id: 3, increment: i32::MAX as u32 - 65_535 })).unwrap().0, H2Event::WindowUpdate { stream_id: 3, .. }));
    let (s1_b, s3_b, mcs_b, mfs_b, iws_b) =
        (server.stream_send_window(1).unwrap(), server.stream_send_window(3).unwrap(), server.remote_max_concurrent_streams(), server.remote_max_frame_size(), server.remote_initial_window_size());
    let bad_push = [0, 0, 18, 0x04, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 42, 0, 5, 0, 0, 0x80, 0, 0, 2, 0, 0, 0, 2];
    assert_eq!((server.feed_frame(&bad_push).unwrap_err(), server.remote_max_concurrent_streams(), server.remote_max_frame_size(), server.remote_initial_window_size()), (H2Error::ProtocolError, mcs_b, mfs_b, iws_b));
    let mut ovf = Vec::new();
    encode_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 77 }, Setting { id: SettingId::InitialWindowSize, value: 65_536 }], &mut ovf).unwrap();
    assert_eq!(
        (server.feed_frame(&ovf).unwrap_err(), server.remote_max_concurrent_streams(), server.remote_initial_window_size(), server.stream_send_window(1), server.stream_send_window(3)),
        (H2Error::WindowOverflow, mcs_b, iws_b, Some(s1_b), Some(s3_b))
    );
}

#[test]
fn local_settings_ack_is_atomic_on_recv_window_overflow() {
    let (mut server, mut out) = (make_server(), Vec::new());
    open_stream(&mut server, 1, b"POST", b"/one", false);
    open_stream(&mut server, 3, b"POST", b"/two", false);
    server.send_window_update(3, (i32::MAX - 65_535) as u32, &mut out).unwrap();
    let (s1_b, s3_b) = (server.stream_recv_window(1).unwrap(), server.stream_recv_window(3).unwrap());
    out.clear();
    server.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 65_545 }, Setting { id: SettingId::InitialWindowSize, value: 65_535 }], &mut out).unwrap();
    assert_eq!((server.pending_settings_acks(), server.feed_frame(&enc_frame(&Frame::Settings { ack: true, payload: &[] })).unwrap_err()), (1, H2Error::WindowOverflow));
    assert_eq!((server.stream_recv_window(1), server.stream_recv_window(3), server.pending_settings_acks()), (Some(s1_b), Some(s3_b), 1));
}

#[test]
fn connect_rejects_trailing_headers_and_2xx_content_length_but_allows_non_2xx_body() {
    let (mut server, mut resp_out) = (make_server(), Vec::new());
    let wire = hdr_f(1, false, true, &enc_headers(&[(b":method", b"CONNECT"), (b":authority", b"tunnel.example.com:443")], 0));
    assert!(matches!(server.feed_frame(&wire).unwrap().0, H2Event::RequestHeaders { stream_id: 1, .. }));
    assert_eq!(server.send_response(1, &[(b":status", b"200"), (b"content-length", b"0")], false, &mut resp_out), Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody)));
    server.send_response(1, &[(b":status", b"200")], false, &mut resp_out).unwrap();
    assert_eq!(server.send_trailers(1, &[(b"x-trailer", b"1")], &mut resp_out), Err(H2Error::ProtocolError));
    let trailer_wire = hdr_f(1, true, true, &enc_headers(&[(b"x-client-trailer", b"nope")], 0));
    assert_eq!(server.feed_frame(&trailer_wire).unwrap_err(), H2Error::ProtocolError);
    let (mut server2, mut out2) = (make_server(), Vec::new());
    server2.feed_frame(&wire).unwrap();
    server2.send_response(1, &[(b":status", b"403"), (b"content-length", b"6")], false, &mut out2).unwrap();
    server2.send_data(1, b"denied", true, &mut out2).unwrap();
    let (mut client, mut req_out) = (make_client(), Vec::new());
    assert_eq!(client.send_request(&[(b":method", b"CONNECT"), (b":authority", b"tunnel.example.com:443")], false, &mut req_out).unwrap(), 1);
    assert!(matches!(client.feed_frame(&hdr_f(1, false, true, &enc_headers(&[(b":status", b"200")], 0))).unwrap().0, H2Event::Response { stream_id: 1, .. }));
    assert_eq!(client.feed_frame(&trailer_wire).unwrap_err(), H2Error::ProtocolError);
}

#[test]
fn raw_header_fast_path_and_zero_copy_outbound_validation_parity() {
    let (mut s_fast, mut s_pad, mut w_fast, mut w_pad) = (make_server(), make_server(), Vec::new(), Vec::new());
    let block = enc_headers(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1"), (b"content-length", b"5")], 0);
    for (w, ph, pd) in [(&mut w_fast, 0u8, 0u8), (&mut w_pad, 4, 3)] {
        encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &block, pad_len: ph }, w).unwrap();
        encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"hello", pad_len: pd }, w).unwrap();
    }
    let (mut off_f, mut off_p) = (0, 0);
    while off_f < w_fast.len() {
        let ((ef, cf), (ep, cp)) = (s_fast.feed_frame(&w_fast[off_f..]).unwrap(), s_pad.feed_frame(&w_pad[off_p..]).unwrap());
        off_f += cf;
        off_p += cp;
        match (ef, ep) {
            (H2Event::RequestHeaders { stream_id: a, end_stream: ea, .. }, H2Event::RequestHeaders { stream_id: b, end_stream: eb, .. }) => assert_eq!((a, ea), (b, eb)),
            (H2Event::Data { stream_id: a, end_stream: ea, data: da, .. }, H2Event::Data { stream_id: b, end_stream: eb, data: db, .. }) => assert_eq!((a, ea, da), (b, eb, db)),
            other => panic!("unexpected event mismatch: {other:?}"),
        }
    }
    let (mut client, mut out) = (make_client(), Vec::new());
    assert_eq!(client.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"connection", b"keep-alive")], true, &mut out), Err(H2Error::ForbiddenHeader));
    assert!(out.is_empty());
    assert_eq!(
        client.send_request_with_modes(
            &[
                (b":method", b"GET", IndexingMode::Indexed),
                (b":scheme", b"https", IndexingMode::Indexed),
                (b":authority", b"a.com", IndexingMode::Indexed),
                (b":path", b"/", IndexingMode::Indexed),
                (b"X-Upper", b"1", IndexingMode::WithoutIndexing),
            ],
            true,
            &mut out,
        ),
        Err(H2Error::InvalidHeaderName)
    );
    assert!(out.is_empty());
}

#[test]
fn rapid_reset_token_bucket_long_lived_burst_evasion_and_zero_timestamp() {
    let blk = enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"parity.test"), (b":path", b"/grpc")], 0);
    let mut long_conn = H2Connection::new(H2Config::new().with_max_rst_stream_per_conn(4).with_rst_stream_window_us(4_000_000));
    for i in 0..20u32 {
        let sid = 2 * i + 1;
        long_conn.record_activity((i as u64 + 1) * 1_000_000);
        long_conn.feed_frame(&hdr_f(sid, false, true, &blk)).unwrap();
        long_conn.feed_frame(&rst_f(sid)).unwrap();
    }
    assert!(long_conn.rst_stream_count() <= 1);
    long_conn.record_activity(30_000_000);
    assert_eq!(long_conn.rst_stream_count(), 0);
    for (max_rst, win, t0, t1, extra_sid) in [(4, 4_000_000, Some(3_999_999u64), Some(4_000_001u64), 9u32), (2, 1_000_000, Some(60_000_000), Some(60_000_001), 5), (2, 1_000_000, Some(0), None, 5)] {
        let mut c = H2Connection::new(H2Config::new().with_max_rst_stream_per_conn(max_rst).with_rst_stream_window_us(win));
        if let Some(t) = t0 {
            c.record_activity(t);
        }
        for i in 0..max_rst {
            let sid = 2 * i + 1;
            c.feed_frame(&hdr_f(sid, false, true, &blk)).unwrap();
            c.feed_frame(&rst_f(sid)).unwrap();
        }
        assert_eq!(c.rst_stream_count(), max_rst);
        if let Some(t) = t1 {
            c.record_activity(t);
        }
        c.feed_frame(&hdr_f(extra_sid, false, true, &blk)).unwrap();
        assert_eq!(c.feed_frame(&rst_f(extra_sid)), Err(H2Error::RapidResetLimitExceeded));
    }
    let (mut no_refill, mut tout) = (H2Connection::new(H2Config::new().with_max_rst_stream_per_conn(1).with_rst_stream_window_us(0)), Vec::new());
    no_refill.poll_timers(1_000_000, &mut tout).unwrap();
    no_refill.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    no_refill.feed_frame(&rst_f(1)).unwrap();
    no_refill.poll_timers(999_000_000, &mut tout).unwrap();
    assert_eq!(no_refill.rst_stream_count(), 1);
    no_refill.feed_frame(&hdr_f(3, false, true, &blk)).unwrap();
    assert_eq!(no_refill.feed_frame(&rst_f(3)), Err(H2Error::RapidResetLimitExceeded));
}

#[test]
fn goaway_aborted_streams_and_active_streams_iterator() {
    let (mut client, mut wire) = (H2Connection::new_client(H2Config::new()), Vec::new());
    let req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"retry.test"), (b":path", b"/item")];
    assert_eq!((client.active_streams().len(), client.active_streams().next(), client.goaway_aborted_streams().is_empty()), (0, None, true));
    for i in 0..12u32 {
        assert_eq!(client.send_request(req, i.is_multiple_of(2), &mut wire).unwrap(), 2 * i + 1);
    }
    let mut active: Vec<(u32, StreamState)> = client.active_streams().collect();
    assert_eq!((active.len(), client.active_streams().len()), (12, 12));
    active.sort_unstable_by_key(|&(sid, _)| sid);
    for (i, &(sid, state)) in active.iter().enumerate() {
        assert_eq!((sid, state), (2 * (i as u32) + 1, if i.is_multiple_of(2) { StreamState::HalfClosedLocal } else { StreamState::Open }));
    }
    client.feed_frame(&enc_frame(&Frame::GoAway { last_stream_id: 15, error_code: ErrorCode::NoError, debug_data: b"drain1" })).unwrap();
    assert_eq!((client.goaway_aborted_streams(), client.active_stream_count(), client.active_streams().len()), (&[17, 19, 21, 23][..], 8, 8));
    assert_eq!((client.take_goaway_aborted_streams(), client.goaway_aborted_streams().is_empty()), (vec![17, 19, 21, 23], true));
    client.feed_frame(&enc_frame(&Frame::GoAway { last_stream_id: 5, error_code: ErrorCode::NoError, debug_data: b"drain2" })).unwrap();
    assert_eq!(client.goaway_aborted_streams(), &[7, 9, 11, 13, 15]);
    client.clear_goaway_aborted_streams();
    assert!(client.goaway_aborted_streams().is_empty());
    let mut remaining: Vec<u32> = client.active_streams().map(|(sid, _)| sid).collect();
    remaining.sort_unstable();
    assert_eq!(remaining, vec![1, 3, 5]);
}

#[test]
fn pre_ack_push_promise_syncs_hpack_and_cancels_until_settings_acked() {
    let (mut client, mut c2s, mut srv_hpack, mut pp_blk, mut pp2_blk, mut resp_blk) = (H2Connection::new_client(H2Config::new()), Vec::new(), HpackEncoder::default(), Vec::new(), Vec::new(), Vec::new());
    let req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"push.test"), (b":path", b"/")];
    client.send_local_settings(&mut c2s).unwrap();
    assert_eq!(client.send_request(req, true, &mut c2s).unwrap(), 1);
    srv_hpack.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"push.test"), (b":path", b"/pushed.js"), (b"x-push-dyn", b"sync-alpha")], &mut pp_blk);
    assert_eq!(
        client.feed_frame(&enc_frame(&Frame::PushPromise { stream_id: 1, end_headers: true, promised_stream_id: 2, header_block: &pp_blk, pad_len: 0 })).unwrap().0,
        H2Event::PushPromiseCancelled { stream_id: 1, promised_stream_id: 2 }
    );
    c2s.clear();
    client.send_rst_stream(2, ErrorCode::Cancel, &mut c2s).unwrap();
    assert!(matches!(parse_frame(&c2s, MIN_MAX_FRAME_SIZE).unwrap().0, Frame::RstStream { stream_id: 2, error_code: ErrorCode::Cancel }));
    srv_hpack.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"push.test"), (b":path", b"/pushed.css"), (b"x-push-cont", b"sync-beta")], &mut pp2_blk);
    let mid = pp2_blk.len() / 2;
    assert_eq!(
        client.feed_frame(&enc_frame(&Frame::PushPromise { stream_id: 1, end_headers: false, promised_stream_id: 4, header_block: &pp2_blk[..mid], pad_len: 0 })).unwrap().0,
        H2Event::ContinuationPending { stream_id: 1 }
    );
    assert_eq!(client.feed_frame(&enc_frame(&Frame::Continuation { stream_id: 1, end_headers: true, header_block: &pp2_blk[mid..] })).unwrap().0, H2Event::PushPromiseCancelled { stream_id: 1, promised_stream_id: 4 });
    assert_eq!(client.feed_frame(&data_f(2, true, b"ignored-push-body")).unwrap().0, H2Event::Ignored { frame_type: FrameType::Data, stream_id: 2 });
    srv_hpack.encode_into(&[(b":status", b"200"), (b"x-push-dyn", b"sync-alpha"), (b"x-push-cont", b"sync-beta")], &mut resp_blk);
    let (H2Event::Response { stream_id: 1, head, end_stream: true }, _) = client.feed_frame(&hdr_f(1, true, true, &resp_blk)).unwrap() else { panic!("expected Response on stream 1") };
    assert!(head.status == 200 && client.header_scratch().iter().any(|(k, v)| k == b"x-push-dyn" && v == b"sync-alpha") && client.header_scratch().iter().any(|(k, v)| k == b"x-push-cont" && v == b"sync-beta"));
    assert_eq!(client.send_request(req, false, &mut c2s).unwrap(), 3);
    assert_eq!(client.feed_frame(&enc_frame(&Frame::PushPromise { stream_id: 3, end_headers: true, promised_stream_id: 4, header_block: &pp_blk, pad_len: 0 })), Err(H2Error::ProtocolError));
    client.feed_frame(&enc_frame(&Frame::Settings { ack: true, payload: &[] })).unwrap();
    assert_eq!(client.feed_frame(&enc_frame(&Frame::PushPromise { stream_id: 3, end_headers: true, promised_stream_id: 6, header_block: &pp_blk, pad_len: 0 })), Err(H2Error::ProtocolError));
    let mut server = H2Connection::new(H2Config::new());
    server.feed_frame(&hdr_f(1, false, true, &enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"parity.test"), (b":path", b"/")], 0))).unwrap();
    assert_eq!(server.feed_frame(&enc_frame(&Frame::PushPromise { stream_id: 1, end_headers: true, promised_stream_id: 2, header_block: &pp_blk, pad_len: 0 })), Err(H2Error::ProtocolError));
}

#[test]
fn sensitive_headers_upgraded_to_never_indexed() {
    let (mut client, mut server, mut c2s, mut s2c) = (H2Connection::new_client(H2Config::new()), H2Connection::new(H2Config::new()), Vec::new(), Vec::new());
    let req_modes: &[(&[u8], &[u8], IndexingMode)] = &[
        (b":method", b"GET", IndexingMode::Indexed),
        (b":scheme", b"https", IndexingMode::Indexed),
        (b":authority", b"sec.test", IndexingMode::Indexed),
        (b":path", b"/secret", IndexingMode::Indexed),
        (b"authorization", b"Bearer super-secret", IndexingMode::WithoutIndexing),
        (b"cookie", b"sid=topsecret", IndexingMode::WithoutIndexing),
        (b"proxy-authorization", b"Basic dXNlcjpwYXNz", IndexingMode::WithoutIndexing),
        (b"x-normal", b"not-secret", IndexingMode::WithoutIndexing),
    ];
    let check_req = |sc: &HeaderBlockScratch| {
        for (name, _, ni) in sc.iter_with_never_indexed() {
            match name {
                b"authorization" | b"cookie" | b"proxy-authorization" => assert!(ni),
                b"x-normal" => assert!(!ni),
                _ => {}
            }
        }
    };
    let s1 = client.send_request_with_modes(req_modes, true, &mut c2s).unwrap();
    server.feed_frame(&c2s).unwrap();
    check_req(server.header_scratch());
    let mut tight = [0u8; 160];
    let mut sink = SliceSink::new(&mut tight);
    assert_eq!(client.send_request_with_modes(req_modes, true, &mut sink).unwrap(), 3);
    server.feed_frame(sink.as_slice()).unwrap();
    check_req(server.header_scratch());
    server
        .send_response_with_modes(
            s1,
            &[(b":status", b"200", IndexingMode::Indexed), (b"set-cookie", b"session=xyz; HttpOnly", IndexingMode::WithoutIndexing), (b"x-trace", b"abc", IndexingMode::WithoutIndexing)],
            true,
            &mut s2c,
        )
        .unwrap();
    client.feed_frame(&s2c).unwrap();
    for (name, _, ni) in client.header_scratch().iter_with_never_indexed() {
        match name {
            b"set-cookie" => assert!(ni),
            b"x-trace" => assert!(!ni),
            _ => {}
        }
    }
}

#[test]
fn pending_settings_acks_and_local_concurrent_stream_caps() {
    let (mut sc, mut out) = (H2Connection::new(H2Config::new()), Vec::new());
    for _ in 0..64 {
        sc.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 100 }], &mut out).unwrap();
    }
    let len_before = out.len();
    assert_eq!(sc.pending_settings_acks(), 64);
    assert_eq!(
        (sc.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 100 }], &mut out), sc.send_local_settings(&mut out), out.len()),
        (Err(H2Error::ControlFrameLimitExceeded), Err(H2Error::ControlFrameLimitExceeded), len_before)
    );
    sc.feed_frame(&enc_frame(&Frame::Settings { ack: true, payload: &[] })).unwrap();
    assert_eq!(sc.pending_settings_acks(), 63);
    sc.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 100 }], &mut out).unwrap();
    assert_eq!(sc.pending_settings_acks(), 64);
    let (mut bcli, mut w, mut pset) = (H2Connection::new_client(H2Config::new().with_max_local_concurrent_streams(4)), Vec::new(), Vec::new());
    let simple_req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cap.test"), (b":path", b"/")];
    for _ in 0..4 {
        bcli.send_request(simple_req, true, &mut w).unwrap();
    }
    assert_eq!(bcli.send_request(simple_req, true, &mut w), Err(H2Error::MaxConcurrentStreamsExceeded));
    encode_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: u32::MAX }], &mut pset).unwrap();
    bcli.feed_frame(&pset).unwrap();
    assert_eq!(bcli.send_request(simple_req, true, &mut w), Err(H2Error::MaxConcurrentStreamsExceeded));
}

#[test]
fn cross_crate_h3_api_symmetry_aliases() {
    assert_eq!(
        (H2Error::ProtocolError.h2_error_code(), H2FrameHeader { length: 0, frame_type: FrameType::Settings, flags: FrameFlags::ACK, stream_id: 0 }.is_ack(), H2SettingsIter::new(&[]).count()),
        (H2Error::ProtocolError.error_code(), true, 0)
    );
    let (mut cli, mut set_wire, mut out) = (H2Connection::new_client(H2Config::new().with_enable_connect_protocol(true).with_no_rfc7540_priorities(true)), Vec::new(), Vec::new());
    assert!(!cli.peer_settings_received());
    encode_settings(
        &[
            Setting { id: SettingId::HeaderTableSize, value: 2048 },
            Setting { id: SettingId::MaxConcurrentStreams, value: 64 },
            Setting { id: SettingId::InitialWindowSize, value: 131_072 },
            Setting { id: SettingId::MaxFrameSize, value: 32_768 },
            Setting { id: SettingId::MaxHeaderListSize, value: 16_384 },
            Setting { id: SettingId::EnableConnectProtocol, value: 1 },
            Setting { id: SettingId::NoRfc7540Priorities, value: 1 },
        ],
        &mut set_wire,
    )
    .unwrap();
    cli.feed_frame(&set_wire).unwrap();
    assert_eq!(
        (
            cli.peer_settings_received(),
            cli.peer_initial_window_size(),
            cli.peer_max_frame_size(),
            cli.peer_max_header_list_size(),
            cli.peer_max_concurrent_streams(),
            cli.peer_header_table_size(),
            cli.remote_enable_connect_protocol(),
            cli.remote_no_rfc7540_priorities(),
        ),
        (
            cli.remote_settings_received(),
            cli.remote_initial_window_size(),
            cli.remote_max_frame_size(),
            cli.remote_max_header_list_size(),
            cli.remote_max_concurrent_streams(),
            cli.remote_header_table_size(),
            cli.peer_enable_connect_protocol(),
            cli.peer_no_rfc7540_priorities(),
        )
    );
    assert!(cli.peer_settings_received() && cli.remote_enable_connect_protocol() && cli.remote_no_rfc7540_priorities());
    let sid = cli.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"sym.test"), (b":path", b"/")], false, &mut out).unwrap();
    assert!(
        cli.has_active_stream(sid)
            && cli.encode_priority_update(sid, b"u=1, i", &mut out).unwrap() > 0
            && cli.encode_data(sid, b"hi", false, &mut out).unwrap() > 0
            && cli.encode_trailers(sid, &[(b"x-checksum", b"ok")], &mut out).unwrap() > 0
            && cli.encode_goaway(0, ErrorCode::NoError, b"", &mut out).unwrap() > 0
    );
    cli.feed_frame(&enc_frame(&Frame::GoAway { last_stream_id: sid, error_code: ErrorCode::NoError, debug_data: b"" })).unwrap();
    assert_eq!((cli.local_goaway_id(), cli.remote_goaway_id(), cli.peer_goaway_last_stream_id(), cli.peer_goaway_id()), (Some(0), Some(sid), Some(sid), Some(sid)));
    assert_eq!(cli.hpack().dynamic_table().max_size(), DEFAULT_HEADER_TABLE_SIZE);
    let mut srv = H2Connection::new(H2Config::new());
    let mut orig_out = Vec::new();
    assert!(srv.encode_origin(&[b"https://sym.test"], &mut orig_out).unwrap() > 0);
}

#[test]
fn public_types_implement_debug_and_hash() {
    fn assert_debug<T: Debug>() {}
    fn assert_hash<T: Hash>() {}
    assert_debug::<ErrorScope>();
    assert_debug::<StreamErrorContext>();
    assert_debug::<ErrorCode>();
    assert_debug::<H2Error>();
    assert_debug::<FrameType>();
    assert_debug::<FrameFlags>();
    assert_debug::<FrameHeader>();
    assert_debug::<PrioritySpec>();
    assert_debug::<SettingId>();
    assert_debug::<Setting>();
    assert_debug::<SettingsIter<'_>>();
    assert_debug::<OriginIter<'_>>();
    assert_debug::<Frame<'_>>();
    assert_debug::<DynamicTable>();
    assert_debug::<HeaderBlockScratch>();
    assert_debug::<HpackDecoder>();
    assert_debug::<HpackEncoder>();
    assert_debug::<IndexingMode>();
    assert_debug::<PriorityScheduler>();
    assert_debug::<CleartextProtocol>();
    assert_debug::<H2Role>();
    assert_debug::<H2Config>();
    assert_debug::<StreamState>();
    assert_debug::<ActiveStreams<'_>>();
    assert_debug::<H2Event<'_>>();
    assert_debug::<FeedError>();
    assert_debug::<FeedOutcome<'_>>();
    assert_debug::<H2Connection>();
    assert_hash::<ErrorScope>();
    assert_hash::<StreamErrorContext>();
    assert_hash::<ErrorCode>();
    assert_hash::<H2Error>();
    assert_hash::<FrameType>();
    assert_hash::<FrameFlags>();
    assert_hash::<FrameHeader>();
    assert_hash::<PrioritySpec>();
    assert_hash::<SettingId>();
    assert_hash::<Setting>();
    assert_hash::<Frame<'_>>();
    assert_hash::<CleartextProtocol>();
    assert_hash::<H2Role>();
    assert_hash::<StreamState>();
    assert_hash::<FeedError>();
    assert_eq!(format!("{FrameFlags:?}"), "FrameFlags");
}

#[test]
fn feed_error_and_frame_hash_distinctness() {
    let mut feed_errs = HashSet::new();
    let mut bad_conn = H2Connection::new(H2Config::new());
    let mut out = Vec::new();
    let bad_ping = [0, 0, 8, 6, 0, 0, 0, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8];
    let e1 = bad_conn.feed_frame_into(&bad_ping, &mut out).unwrap_err();
    assert_eq!(e1.error, H2Error::InvalidStreamId);
    let mut ok_conn = H2Connection::new(H2Config::new());
    let mut ping_wire = Vec::new();
    encode_frame(&Frame::Ping { ack: false, opaque_data: *b"12345678" }, &mut ping_wire).unwrap();
    let mut tiny = [0u8; 1];
    let mut tiny_sink = marbhttp_h2::SliceSink::new(&mut tiny);
    let e2 = ok_conn.feed_frame_into(&ping_wire, &mut tiny_sink).unwrap_err();
    assert_eq!(e2.error, H2Error::BufferTooSmall);
    feed_errs.insert(e1);
    feed_errs.insert(e2);
    assert_eq!(feed_errs.len(), 2);

    let mut frames = HashSet::new();
    frames.insert(Frame::Ping { ack: false, opaque_data: *b"12345678" });
    frames.insert(Frame::Settings { ack: true, payload: &[] });
    assert_eq!(frames.len(), 2);
}

#[test]
fn inbound_2xx_connect_cl_outbound_secure_config_and_bdp_clamp() {
    // 1. Inbound 2xx CONNECT response with content-length must be rejected.
    let mut client = H2Connection::new_client(H2Config::new());
    let mut out = Vec::new();
    let sid = client.send_request(&[(b":method", b"CONNECT"), (b":authority", b"proxy.example:443")], false, &mut out).unwrap();
    let mut resp_enc = HpackEncoder::new(0);
    let mut resp_blk = Vec::new();
    resp_enc.encode_into(&[(b":status", b"200"), (b"content-length", b"0")], &mut resp_blk);
    let err = client.feed_frame(&hdr_f(sid, false, true, &resp_blk)).unwrap_err();
    assert_eq!(err, H2Error::HeaderSecurity(SecureError::UnexpectedBody));

    // 2. Outbound validate_method & require_authority_or_host enforcement.
    let strict_sec = SecureConfig::new().with_allow_any_method(false).with_require_authority_or_host(true);
    let mut c2 = H2Connection::new_client(H2Config::new().with_header_security(strict_sec));
    out.clear();
    assert_eq!(c2.send_request(&[(b":method", b"CUSTOMM"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")], true, &mut out), Err(H2Error::HeaderSecurity(SecureError::UnknownMethod)));
    assert_eq!(c2.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")], true, &mut out), Err(H2Error::HeaderSecurity(SecureError::MissingHost)));
    assert!(c2.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")], true, &mut out).is_ok());

    // 3. Unannounced conn window clamp does not overflow MAX_WINDOW_SIZE.
    let mut s = H2Connection::new(H2Config::new().with_initial_connection_window_size(128 * 1024));
    s.replenish_recv_window(0, MAX_WINDOW_SIZE - 128 * 1024 - 16).unwrap();
    out.clear();
    s.set_conn_recv_window_target(MAX_WINDOW_SIZE, &mut out).unwrap();
    assert!(s.conn_recv_window() <= MAX_WINDOW_SIZE as i64);
}

#[test]
fn decoupled_encoder_header_table_size_and_ignored_data_conn_window_replenish() {
    // 1. Decoupled encoder vs decoder dynamic table limits.
    let cfg = H2Config::new().with_header_table_size(16_384).with_encoder_header_table_size(Some(512));
    let mut conn = H2Connection::new(cfg);
    assert_eq!(conn.remote_header_table_size(), 512);
    let mut peer_set = Vec::new();
    encode_settings(&[Setting { id: SettingId::HeaderTableSize, value: 8_192 }], &mut peer_set).unwrap();
    conn.feed_frame(&peer_set).unwrap();
    assert_eq!(conn.remote_header_table_size(), 512);

    // 2. Ignored DATA on locally-reset stream automatically replenishes connection window in feed_frame_into.
    let mut server = H2Connection::new(H2Config::new());
    let req_blk = enc_headers(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/up")], 0);
    let mut out = Vec::new();
    server.feed_frame_into(&hdr_f(1, false, true, &req_blk), &mut out).unwrap();
    out.clear();
    server.send_rst_stream(1, ErrorCode::Cancel, &mut out).unwrap();
    out.clear();

    let payload = [0xABu8; 1024];
    let data_wire = data_f(1, false, &payload);
    let outcome = server.feed_frame_into(&data_wire, &mut out).unwrap();
    assert!(matches!(outcome.event, H2Event::Ignored { frame_type: FrameType::Data, stream_id: 1 }));
    assert_eq!(outcome.written, 13);
    assert_eq!(server.conn_recv_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64);
    let (frame, _) = parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap();
    assert_eq!(frame, Frame::WindowUpdate { stream_id: 0, increment: 1024 });
}

#[test]
fn automatic_bdp_window_scaling_in_feed_frame_into() {
    let mut server = H2Connection::new(H2Config::new().with_initial_connection_window_size(65_535).with_bdp_max_window_size(1_048_576));
    server.record_activity(1_000);

    let req_blk = enc_headers(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/bdp")], 0);
    let mut out = Vec::new();
    server.feed_frame_into(&hdr_f(1, false, true, &req_blk), &mut out).unwrap();

    // Feed DATA -> triggers automatic BDP PING probe in out.
    out.clear();
    let chunk = vec![b'd'; 15_000];
    let data_wire = data_f(1, false, &chunk);
    let o1 = server.feed_frame_into(&data_wire, &mut out).unwrap();
    assert!(matches!(o1.event, H2Event::Data { stream_id: 1, .. }));
    assert_eq!(o1.written, 17, "expected automatic 17-byte BDP PING probe");
    let (Frame::Ping { ack: false, opaque_data }, _) = parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap() else {
        panic!("expected BDP PING probe");
    };

    // Feed more DATA so bytes received during probe exceed 2/3 of target (43,690 B), then feed matching PING ACK.
    for _ in 0..3 {
        out.clear();
        let o = server.feed_frame_into(&data_wire, &mut out).unwrap();
        assert_eq!(o.written, 0, "no second BDP PING while probe is in flight");
    }

    server.record_activity(21_000);
    out.clear();
    let ack_wire = enc_frame(&Frame::Ping { ack: true, opaque_data });
    let o_ack = server.feed_frame_into(&ack_wire, &mut out).unwrap();
    assert!(matches!(o_ack.event, H2Event::Ping { ack: true, .. }));
    assert!(o_ack.written >= 13, "expected automatic connection WINDOW_UPDATE on BDP PING ACK");
    assert!(server.config().initial_connection_window_size > 65_535);
    assert_eq!(server.last_rtt_us(), Some(20_000));
}

#[test]
fn feed_frame_into_preserves_errors_and_queues_replies_on_bounded_sink() {
    let ok_hdr = hdr_f(1, true, true, &enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/ok")], 0));
    let bad_hdr = hdr_f(3, true, true, &enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/bad"), (b"connection", b"keep-alive")], 0));
    let bad_wu = [0u8, 0, 4, 0x8, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    type SinkErrCase<'a> = (bool, &'a [u8], H2Error, ErrorScope, usize, Frame<'a>);
    let cases: &[SinkErrCase<'_>] = &[
        (false, &bad_hdr, H2Error::ForbiddenHeader, ErrorScope::Stream, 13, Frame::RstStream { stream_id: 3, error_code: ErrorCode::ProtocolError }),
        (true, &bad_hdr, H2Error::ForbiddenHeader, ErrorScope::Stream, 13, Frame::RstStream { stream_id: 3, error_code: ErrorCode::ProtocolError }),
        (false, &bad_wu, H2Error::ProtocolError, ErrorScope::Connection, 17, Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::ProtocolError, debug_data: &[] }),
        (true, &bad_wu, H2Error::ProtocolError, ErrorScope::Connection, 17, Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::ProtocolError, debug_data: &[] }),
    ];

    for &(use_drain, wire, want_err, want_scope, want_len, want_frame) in cases {
        let mut server = H2Connection::new(H2Config::new());
        let mut out = Vec::new();
        server.feed_frame_into(&ok_hdr, &mut out).unwrap();

        let mut small = [0u8; 8];
        let mut small_sink = SliceSink::new(&mut small);
        let fe = server.feed_frame_into(wire, &mut small_sink).unwrap_err();
        assert_eq!((fe.error, fe.error.scope(), fe.written, small_sink.len()), (want_err, want_scope, 0, 0));
        assert_eq!(fe.error.is_stream_error(), want_scope == ErrorScope::Stream);
        assert_eq!(fe.error.is_connection_error(), want_scope == ErrorScope::Connection);

        if use_drain {
            let mut tiny = [0u8; 4];
            assert_eq!(server.drain_pending_into(&mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));
            out.clear();
            assert_eq!(server.drain_pending_into(&mut out), Ok(want_len));
            assert_eq!(parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap().0, want_frame);
            assert_eq!(server.drain_pending_into(&mut out), Ok(0));
        } else {
            let mut exact = vec![0u8; want_len];
            let mut flush = SliceSink::new(&mut exact);
            let flushed = server.feed_frame_into(&[], &mut flush).unwrap_err();
            assert_eq!((flushed.error, flushed.consumed, flushed.written), (H2Error::Incomplete, 0, want_len));
            assert_eq!(parse_frame(flush.as_slice(), MIN_MAX_FRAME_SIZE).unwrap().0, want_frame);
        }
    }
}

#[test]
fn h2_error_hash_and_event_helpers() {
    let (mut errs, mut ctxs, mut conn) = (HashSet::new(), HashSet::new(), H2Connection::new(H2Config::new()));
    errs.insert(H2Error::ProtocolError);
    errs.insert(H2Error::HeaderSecurity(SecureError::UnexpectedBody));
    ctxs.insert(StreamErrorContext { stream_id: 1, error_code: ErrorCode::Cancel, error: H2Error::StreamClosed });
    let req = hdr_f(1, true, true, &enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], 0));
    let (ev, _) = conn.feed_frame(&req).unwrap();
    let ping = H2Event::Ping { ack: false, opaque_data: [0; 8] };
    assert_eq!((errs.len(), ctxs.len(), ev.stream_id(), ev.is_end_stream(), ping.stream_id(), ping.is_end_stream()), (2, 1, Some(1), true, None, false));
}

#[test]
fn per_stream_recv_window_grow_and_shrink_absorption() {
    let cfg = H2Config::new().with_initial_connection_window_size(2 * 1024 * 1024).with_initial_window_size(DEFAULT_INITIAL_WINDOW_SIZE).with_window_update_threshold(32_768);
    let mut srv = H2Connection::new(cfg);
    let mut out = Vec::new();
    srv.feed_frame(&req_frame(1, b"POST", b"/bulk", false)).unwrap();
    srv.feed_frame(&req_frame(3, b"POST", b"/rpc", false)).unwrap();
    assert_eq!((srv.stream_recv_window_target(1), srv.stream_recv_window_target(3), srv.stream_recv_window_target(5)), (Some(DEFAULT_INITIAL_WINDOW_SIZE), Some(DEFAULT_INITIAL_WINDOW_SIZE), None));
    assert_eq!(srv.set_stream_recv_window_size(0, 100_000, &mut out), Err(H2Error::ProtocolError));
    assert_eq!(srv.set_stream_recv_window_size(5, 100_000, &mut out), Err(H2Error::ProtocolError));

    let mut tiny = [0u8; 8];
    assert_eq!(srv.set_stream_recv_window_size(1, 512 * 1024, &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));
    assert_eq!((srv.stream_recv_window(1), srv.stream_recv_window_target(1)), (Some(DEFAULT_INITIAL_WINDOW_SIZE as i64), Some(DEFAULT_INITIAL_WINDOW_SIZE)));

    out.clear();
    assert_eq!(srv.set_stream_recv_window_size(1, 512 * 1024, &mut out).unwrap(), 13);
    assert_eq!(collect_frames(&out), vec![Frame::WindowUpdate { stream_id: 1, increment: 512 * 1024 - DEFAULT_INITIAL_WINDOW_SIZE }]);
    assert_eq!((srv.stream_recv_window(1), srv.stream_recv_window(3), srv.config().initial_window_size), (Some(512 * 1024), Some(DEFAULT_INITIAL_WINDOW_SIZE as i64), DEFAULT_INITIAL_WINDOW_SIZE));

    out.clear();
    assert_eq!(srv.set_stream_recv_window_size(3, 4_096, &mut out).unwrap(), 0);
    assert!(out.is_empty());
    assert_eq!(srv.stream_recv_window_target(3), Some(4_096));

    for _ in 0..3 {
        srv.feed_frame(&data_f(3, false, &[b'a'; 16_384])).unwrap();
        out.clear();
        srv.release_capacity(3, 16_384, &mut out).unwrap();
        assert!(!collect_frames(&out).iter().any(|f| matches!(f, Frame::WindowUpdate { stream_id: 3, .. })));
    }
    let rem_absorb = (DEFAULT_INITIAL_WINDOW_SIZE - 4_096) - 3 * 16_384;
    srv.feed_frame(&data_f(3, false, &vec![b'b'; rem_absorb as usize])).unwrap();
    out.clear();
    srv.release_capacity(3, rem_absorb, &mut out).unwrap();
    assert!(!collect_frames(&out).iter().any(|f| matches!(f, Frame::WindowUpdate { stream_id: 3, .. })));
    assert_eq!(srv.stream_recv_window(3), Some(4_096));
}

#[test]
fn per_stream_recv_window_coalescing_settings_and_cleanup() {
    let cfg = H2Config::new().with_initial_connection_window_size(2 * 1024 * 1024).with_initial_window_size(DEFAULT_INITIAL_WINDOW_SIZE).with_window_update_threshold(32_768);
    let mut srv = H2Connection::new(cfg);
    let mut out = Vec::new();
    srv.feed_frame(&req_frame(1, b"POST", b"/bulk", false)).unwrap();
    srv.feed_frame(&req_frame(3, b"POST", b"/rpc", false)).unwrap();
    srv.set_stream_recv_window_size(1, 512 * 1024, &mut out).unwrap();
    srv.set_stream_recv_window_size(3, 4_096, &mut out).unwrap();
    for _ in 0..3 {
        srv.feed_frame(&data_f(3, false, &[b'a'; 16_384])).unwrap();
        srv.release_capacity(3, 16_384, &mut out).unwrap();
    }
    let rem = (DEFAULT_INITIAL_WINDOW_SIZE - 4_096) - 3 * 16_384;
    srv.feed_frame(&data_f(3, false, &vec![b'b'; rem as usize])).unwrap();
    srv.release_capacity(3, rem, &mut out).unwrap();

    srv.feed_frame(&data_f(3, false, &[b'c'; 2_000])).unwrap();
    out.clear();
    srv.release_capacity(3, 2_000, &mut out).unwrap();
    assert!(!collect_frames(&out).iter().any(|f| matches!(f, Frame::WindowUpdate { stream_id: 3, .. })));
    srv.feed_frame(&data_f(3, false, &[b'd'; 48])).unwrap();
    out.clear();
    srv.release_capacity(3, 48, &mut out).unwrap();
    assert!(collect_frames(&out).contains(&Frame::WindowUpdate { stream_id: 3, increment: 2_048 }));
    assert_eq!(srv.stream_recv_window(3), Some(4_096));

    srv.feed_frame(&data_f(1, false, &[b'x'; 16_384])).unwrap();
    out.clear();
    srv.release_capacity(1, 16_384, &mut out).unwrap();
    assert!(!collect_frames(&out).iter().any(|f| matches!(f, Frame::WindowUpdate { stream_id: 1, .. })));
    srv.feed_frame(&data_f(1, false, &[b'y'; 16_384])).unwrap();
    out.clear();
    srv.release_capacity(1, 16_384, &mut out).unwrap();
    assert!(collect_frames(&out).contains(&Frame::WindowUpdate { stream_id: 1, increment: 32_768 }));
    assert_eq!(srv.stream_recv_window(1), Some(512 * 1024));

    out.clear();
    srv.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: DEFAULT_INITIAL_WINDOW_SIZE + 1_000 }], &mut out).unwrap();
    srv.feed_frame(&enc_frame(&Frame::Settings { ack: true, payload: &[] })).unwrap();
    assert_eq!((srv.stream_recv_window_target(3), srv.stream_recv_window(3)), (Some(4_096), Some(5_096)));

    srv.feed_frame(&data_f(3, true, &[])).unwrap();
    srv.send_response(3, &[(b":status", b"200")], true, &mut out).unwrap();
    assert_eq!(srv.stream_recv_window_target(3), None);
    assert_eq!(srv.set_stream_recv_window_size(3, 8_192, &mut out), Err(H2Error::StreamClosed));

    out.clear();
    srv.set_stream_recv_window_size(1, u32::MAX, &mut out).unwrap();
    assert_eq!((srv.stream_recv_window_target(1), srv.stream_recv_window(1)), (Some(MAX_WINDOW_SIZE), Some(MAX_WINDOW_SIZE as i64)));
}

#[test]
fn keep_alive_while_idle_gates_probing_and_decouples_settings_timeout() {
    let cfg = H2Config::new().with_settings_ack_timeout_us(5_000).with_keep_alive_interval_us(10_000).with_keep_alive_timeout_us(3_000);
    assert!(!cfg.keep_alive_while_idle);

    let mut srv = H2Connection::new(cfg);
    let mut out = Vec::new();

    // SETTINGS ACK timeout works even while idle (0 active streams).
    srv.send_local_settings(&mut out).unwrap();
    srv.record_activity(1_000);
    assert_eq!(srv.next_timeout_us(), Some(6_000));
    assert_eq!(srv.poll_timers(5_999, &mut out).unwrap(), 0);
    assert_eq!(srv.poll_timers(6_000, &mut out), Err(H2Error::SettingsTimeout));

    // Acknowledge SETTINGS: now idle with keep_alive_while_idle = false => no probe, next_timeout_us == None.
    srv.feed_frame(&enc_frame(&Frame::Settings { ack: true, payload: &[] })).unwrap();
    out.clear();
    assert_eq!(srv.next_timeout_us(), None);
    assert_eq!(srv.poll_timers(50_000, &mut out).unwrap(), 0);
    assert!(out.is_empty());
    assert_eq!(srv.next_timeout_us(), None);

    // Open an active stream at t = 50_000: keep-alive probe arms at 50_000 + 10_000 = 60_000.
    srv.feed_frame(&req_frame(1, b"GET", b"/active", false)).unwrap();
    assert_eq!(srv.active_stream_count(), 1);
    assert_eq!(srv.next_timeout_us(), Some(60_000));
    assert_eq!(srv.poll_timers(59_999, &mut out).unwrap(), 0);
    assert_eq!(srv.poll_timers(60_000, &mut out).unwrap(), 17);
    let (Frame::Ping { ack: false, opaque_data }, _) = parse_frame(&out, 16_384).unwrap() else {
        panic!("expected keep-alive PING");
    };
    assert_eq!(srv.next_timeout_us(), Some(63_000));

    // Even if stream 1 closes while PING is in flight, the in-flight PING ACK deadline stays enforced.
    srv.feed_frame(&rst_f(1)).unwrap();
    assert_eq!(srv.active_stream_count(), 0);
    assert_eq!(srv.next_timeout_us(), Some(63_000));
    assert_eq!(srv.poll_timers(62_999, &mut out).unwrap(), 0);

    // ACK the in-flight PING: since connection is now idle again, no further probes are scheduled.
    srv.feed_frame(&enc_frame(&Frame::Ping { ack: true, opaque_data })).unwrap();
    out.clear();
    assert_eq!(srv.next_timeout_us(), None);
    assert_eq!(srv.poll_timers(120_000, &mut out).unwrap(), 0);
    assert!(out.is_empty());
}

#[test]
fn automated_phase2_goaway_via_ping_ack() {
    let mut srv = H2Connection::new(H2Config::new().with_graceful_shutdown_timeout_us(50_000));
    let mut out = Vec::new();
    srv.record_activity(1_000);
    srv.feed_frame(&req_frame(1, b"GET", b"/1", false)).unwrap();
    srv.begin_graceful_shutdown(*b"shut0001", &mut out).unwrap();
    assert_eq!(srv.next_timeout_us(), Some(51_000));
    assert!(!srv.is_drained());
    srv.feed_frame(&req_frame(3, b"GET", b"/3", true)).unwrap();

    out.clear();
    let other_ack = enc_frame(&Frame::Ping { ack: true, opaque_data: *b"other999" });
    let o1 = srv.feed_frame_into(&other_ack, &mut out).unwrap();
    assert_eq!((o1.event, o1.written), (H2Event::Ping { ack: true, opaque_data: *b"other999" }, 0));
    assert_eq!(srv.local_goaway_last_stream_id(), Some(0x7FFF_FFFF));

    let match_ack = enc_frame(&Frame::Ping { ack: true, opaque_data: *b"shut0001" });
    let mut tiny = [0u8; 8];
    let fe = srv.feed_frame_into(&match_ack, &mut SliceSink::new(&mut tiny)).unwrap_err();
    assert_eq!((fe.error, fe.consumed, fe.written), (H2Error::BufferTooSmall, 0, 0));

    out.clear();
    let o2 = srv.feed_frame_into(&match_ack, &mut out).unwrap();
    assert_eq!(o2.written, 17);
    assert_eq!(collect_frames(&out), vec![Frame::GoAway { last_stream_id: 3, error_code: ErrorCode::NoError, debug_data: &[] }]);
    assert_eq!((srv.local_goaway_last_stream_id(), srv.next_timeout_us(), srv.is_drained()), (Some(3), None, false));

    assert_eq!(srv.feed_frame(&req_frame(5, b"GET", b"/5", true)), Err(H2Error::RefusedStream));
    srv.feed_frame(&rst_f(1)).unwrap();
    srv.send_response(3, &[(b":status", b"200")], true, &mut out).unwrap();
    assert!(srv.is_drained());
}

#[test]
fn automated_phase2_goaway_via_fallback_timeout() {
    let mut srv = H2Connection::new(H2Config::new().with_graceful_shutdown_timeout_us(20_000));
    let mut out = Vec::new();
    srv.feed_frame(&req_frame(1, b"GET", b"/a", true)).unwrap();
    srv.send_response(1, &[(b":status", b"200")], true, &mut out).unwrap();
    assert_eq!(srv.active_stream_count(), 0);

    out.clear();
    srv.begin_graceful_shutdown(*b"shut0002", &mut out).unwrap();
    assert!(!srv.is_drained());
    out.clear();
    assert_eq!(srv.poll_timers(10_000, &mut out).unwrap(), 0);
    assert_eq!(srv.next_timeout_us(), Some(30_000));
    assert_eq!(srv.poll_timers(29_999, &mut out).unwrap(), 0);
    assert!(!srv.is_drained());

    let mut tiny = [0u8; 8];
    assert_eq!(srv.poll_timers(30_000, &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));
    assert_eq!(srv.next_timeout_us(), Some(30_000));

    out.clear();
    assert_eq!(srv.poll_timers(30_000, &mut out).unwrap(), 17);
    assert_eq!(collect_frames(&out), vec![Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::NoError, debug_data: &[] }]);
    assert_eq!(srv.next_timeout_us(), None);
    assert!(srv.is_drained());
}

#[test]
fn outbound_validation_delegation_parity_edge_cases() {
    // Extended CONNECT (:protocol) + require_authority_or_host + CONNECT 2xx CL + max_header_list_size.
    let mut cli = H2Connection::new_client(H2Config::new().with_header_security(SecureConfig::new().with_require_authority_or_host(true)));
    let mut srv = H2Connection::new(H2Config::new().with_enable_connect_protocol(true));
    let mut wire = Vec::new();

    // Server advertises ENABLE_CONNECT_PROTOCOL = 1 to client.
    srv.send_local_settings(&mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();
    wire.clear();

    // Missing :authority and host on https request rejected when require_authority_or_host = true.
    assert_eq!(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/no-host")], true, &mut wire), Err(H2Error::HeaderSecurity(SecureError::MissingHost)));
    assert!(wire.is_empty());

    // Host header satisfies require_authority_or_host.
    let s1 = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/with-host"), (b"host", b"api.example.test")], true, &mut wire).unwrap();
    assert_eq!(s1, 1);
    srv.feed_frame(&wire).unwrap();
    wire.clear();

    // Extended CONNECT with :protocol succeeds (no port required) and rejects content-length.
    assert_eq!(
        cli.send_request(&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example.test"), (b":path", b"/chat"), (b"content-length", b"0")], false, &mut wire),
        Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody))
    );
    let s3 = cli
        .send_request_with_modes(
            &[
                (b":method", b"CONNECT", IndexingMode::Indexed),
                (b":protocol", b"websocket", IndexingMode::Indexed),
                (b":scheme", b"https", IndexingMode::Indexed),
                (b":authority", b"ws.example.test", IndexingMode::Indexed),
                (b":path", b"/chat", IndexingMode::Indexed),
            ],
            false,
            &mut wire,
        )
        .unwrap();
    assert_eq!(s3, 3);
    srv.feed_frame(&wire).unwrap();
    wire.clear();

    // 2xx response to CONNECT rejects content-length, accepts clean 200.
    assert_eq!(srv.send_response(3, &[(b":status", b"200"), (b"content-length", b"10")], false, &mut wire), Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody)));
    assert!(srv.send_response(3, &[(b":status", b"200")], false, &mut wire).is_ok());

    // Trailers reject forbidden headers and accept valid trailers.
    wire.clear();
    assert_eq!(srv.send_trailers(1, &[(b"host", b"api.example.test")], &mut wire), Err(H2Error::ForbiddenHeader));
    srv.send_response(1, &[(b":status", b"200")], false, &mut wire).unwrap();
    wire.clear();
    assert!(srv.send_trailers(1, &[(b"grpc-status", b"0")], &mut wire).is_ok());
}

#[test]
fn set_stream_recv_window_size_handles_negative_windows() {
    let mut srv = H2Connection::new(H2Config::new().with_initial_window_size(65_535));
    let mut out = Vec::new();
    srv.feed_frame(&req_frame(1, b"POST", b"/neg", false)).unwrap();
    srv.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 10_000 }], &mut out).unwrap();
    srv.feed_frame(&data_f(1, false, &[b'a'; 16_384])).unwrap();
    srv.feed_frame(&data_f(1, false, &[b'b'; 3_616])).unwrap();
    assert_eq!(srv.stream_recv_window(1), Some(45_535));
    srv.feed_frame(&enc_frame(&Frame::Settings { ack: true, payload: &[] })).unwrap();
    assert_eq!(srv.stream_recv_window(1), Some(-10_000));

    out.clear();
    assert!(srv.set_stream_recv_window_size(1, 32_768, &mut out).unwrap() > 0);
    assert_eq!(collect_frames(&out), vec![Frame::WindowUpdate { stream_id: 1, increment: 22_768 }]);
    assert_eq!(srv.stream_recv_window(1), Some(12_768));

    srv.feed_frame(&req_frame(3, b"POST", b"/neg-max", false)).unwrap();
    out.clear();
    srv.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 0 }], &mut out).unwrap();
    srv.feed_frame(&data_f(3, false, &[b'c'; 5_000])).unwrap();
    srv.feed_frame(&enc_frame(&Frame::Settings { ack: true, payload: &[] })).unwrap();
    assert_eq!(srv.stream_recv_window(3), Some(-5_000));
    out.clear();
    assert!(srv.set_stream_recv_window_size(3, MAX_WINDOW_SIZE, &mut out).unwrap() > 0);
    assert_eq!(collect_frames(&out), vec![Frame::WindowUpdate { stream_id: 3, increment: MAX_WINDOW_SIZE }]);
    assert_eq!(srv.stream_recv_window(3), Some((MAX_WINDOW_SIZE as i64) - 5_000));
}

#[test]
fn set_stream_recv_window_size_reserves_pending_settings_headroom() {
    let mut out = Vec::new();
    let mut srv2 = H2Connection::new(H2Config::new().with_initial_window_size(65_535));
    srv2.feed_frame(&req_frame(1, b"POST", b"/pending", false)).unwrap();
    srv2.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 1_000_000 }], &mut out).unwrap();
    out.clear();
    assert!(srv2.set_stream_recv_window_size(1, MAX_WINDOW_SIZE, &mut out).unwrap() > 0);
    let expected_inc = MAX_WINDOW_SIZE - 1_000_000;
    assert_eq!(collect_frames(&out), vec![Frame::WindowUpdate { stream_id: 1, increment: expected_inc }]);
    assert_eq!(srv2.stream_recv_window(1), Some((65_535 + expected_inc) as i64));
    assert_eq!(srv2.feed_frame(&enc_frame(&Frame::Settings { ack: true, payload: &[] })).unwrap().0, H2Event::Settings { ack: true });
    assert_eq!(srv2.stream_recv_window(1), Some(MAX_WINDOW_SIZE as i64));

    let mut srv3 = H2Connection::new(H2Config::new().with_initial_window_size(65_535));
    srv3.feed_frame(&req_frame(1, b"POST", b"/multi-pending", false)).unwrap();
    out.clear();
    srv3.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 2_000_000 }], &mut out).unwrap();
    srv3.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 500_000 }], &mut out).unwrap();
    out.clear();
    srv3.set_stream_recv_window_size(1, MAX_WINDOW_SIZE, &mut out).unwrap();
    assert_eq!(collect_frames(&out), vec![Frame::WindowUpdate { stream_id: 1, increment: MAX_WINDOW_SIZE - 2_000_000 }]);
    srv3.feed_frame(&enc_frame(&Frame::Settings { ack: true, payload: &[] })).unwrap();
    assert_eq!(srv3.stream_recv_window(1), Some(MAX_WINDOW_SIZE as i64));
    srv3.feed_frame(&enc_frame(&Frame::Settings { ack: true, payload: &[] })).unwrap();
    assert_eq!(srv3.stream_recv_window(1), Some((MAX_WINDOW_SIZE - 1_500_000) as i64));

    let mut srv4 = H2Connection::new(H2Config::new().with_initial_window_size(MAX_WINDOW_SIZE));
    srv4.feed_frame(&req_frame(1, b"POST", b"/max", false)).unwrap();
    out.clear();
    assert_eq!(srv4.set_stream_recv_window_size(1, MAX_WINDOW_SIZE, &mut out).unwrap(), 0);
    assert!(out.is_empty());
    assert_eq!(srv4.stream_recv_window(1), Some(MAX_WINDOW_SIZE as i64));
}

#[test]
fn single_pass_outbound_validation_edge_cases() {
    let mut cli = H2Connection::new_client(H2Config::new().with_require_preface(false));
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_enable_connect_protocol(true));
    let mut wire = Vec::new();
    // Digits in header names, `host`, `te: trailers`, and query strings all validate in one pass.
    let sid1 = cli
        .send_request(
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b":path", b"/v2/search?q=hello&page=1"),
                (b"host", b"api.example.com"),
                (b"te", b"trailers"),
                (b"x-req-id-2", b"req-98765"),
            ],
            true,
            &mut wire,
        )
        .unwrap();
    let (ev, _) = srv.feed_frame(&wire).unwrap();
    assert!(matches!(ev, H2Event::RequestHeaders { stream_id, .. } if stream_id == sid1));

    // Standard CONNECT request.
    wire.clear();
    let sid2 = cli.send_request(&[(b":method", b"CONNECT"), (b":authority", b"tunnel.example.com:443")], false, &mut wire).unwrap();
    assert!(matches!(srv.feed_frame(&wire).unwrap().0, H2Event::RequestHeaders { stream_id, .. } if stream_id == sid2));

    // Reject invalid te value and uppercase header name without writing to `wire`.
    wire.clear();
    assert_eq!(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/"), (b"te", b"gzip")], true, &mut wire), Err(H2Error::ForbiddenHeader));
    assert!(wire.is_empty());
    assert_eq!(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/"), (b"X-Bad", b"1")], true, &mut wire), Err(H2Error::InvalidHeaderName));
    assert!(wire.is_empty());

    // Response with digits in header names and valid status.
    wire.clear();
    srv.send_response(sid1, &[(b":status", b"200"), (b"x-trace-2", b"ok"), (b"content-length", b"0")], true, &mut wire).unwrap();
    assert!(matches!(cli.feed_frame(&wire).unwrap().0, H2Event::Response { stream_id, .. } if stream_id == sid1));
}

#[test]
fn outbound_max_value_enforced_on_path_and_status_pseudos() {
    // 1. send_request with cfg.max_value < cfg.max_target rejects :path > cfg.max_value with HeaderSecurity(TooLarge).
    let req_sec = SecureConfig::new().with_max_target(64).with_max_value(12);
    let mut cli = H2Connection::new_client(H2Config::new().with_require_preface(false).with_header_security(req_sec));
    let mut wire = b"pre".to_vec();
    let long_path = b"/0123456789abcdef";
    assert!(long_path.len() > 12 && long_path.len() <= 64);
    assert_eq!(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", long_path.as_slice())], true, &mut wire), Err(H2Error::HeaderSecurity(SecureError::TooLarge)));
    assert_eq!(wire, b"pre");
    assert_eq!(cli.active_stream_count(), 0);
    // Boundary: :path of length == cfg.max_value succeeds.
    wire.clear();
    let ok_path = b"/0123456789a";
    assert_eq!(ok_path.len(), 12);
    let sid = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", ok_path.as_slice())], true, &mut wire).unwrap();
    assert_eq!(sid, 1);
    assert!(!wire.is_empty());

    // 2. send_response with cfg.max_value < 3 rejects :status with HeaderSecurity(TooLarge).
    let resp_sec = SecureConfig::new().with_max_value(2).with_allow_any_method(true);
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_header_security(resp_sec));
    let req = hdr_f(1, true, true, &enc_headers(&[(b":method", b"GO"), (b":scheme", b"ws"), (b":authority", b"a"), (b":path", b"/")], 0));
    assert!(matches!(srv.feed_frame(&req).unwrap().0, H2Event::RequestHeaders { stream_id: 1, .. }));
    let mut resp_wire = b"keep".to_vec();
    assert_eq!(srv.send_response(1, &[(b":status", b"200")], true, &mut resp_wire), Err(H2Error::HeaderSecurity(SecureError::TooLarge)));
    assert_eq!(resp_wire, b"keep");
    assert_eq!(srv.stream_state(1), StreamState::HalfClosedRemote);
}

#[test]
fn h2_config_hash_and_strict_authority_enforcement() {
    use core::hash::{Hash, Hasher};
    use std::collections::hash_map::DefaultHasher;
    fn hash_of<T: Hash>(v: &T) -> u64 {
        let mut h = DefaultHasher::new();
        v.hash(&mut h);
        h.finish()
    }
    assert_eq!(hash_of(&H2Config::new()), hash_of(&H2Config::new()));
    assert_ne!(hash_of(&H2Config::new()), hash_of(&H2Config::strict()));
    assert!(!H2Config::new().header_security.require_authority_or_host);
    assert!(H2Config::strict().header_security.require_authority_or_host);

    let mut strict_srv = H2Connection::new(H2Config::strict().with_require_preface(false));
    let no_auth = hdr_f(1, true, true, &enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")], 0));
    assert_eq!(strict_srv.feed_frame(&no_auth), Err(H2Error::HeaderSecurity(SecureError::MissingHost)));
}

#[test]
fn hpack_encoder_into_sink_and_transactional_rollback() {
    use marbhttp_h2::{BoundedVecSink, ByteSink, HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, SinkOverflow, SliceSink};

    let mut bvs_buf = Vec::new();
    let mut bvs = BoundedVecSink::new(&mut bvs_buf, 16);
    bvs.try_extend_from_slice(b"h2").unwrap();
    assert_eq!(bvs.as_slice(), b"h2");

    let mut enc_vec = HpackEncoder::new(4096);
    let mut enc_sink = HpackEncoder::new(4096);
    let headers: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":path", b"/items"), (b"x-custom", b"alpha-beta-gamma")];
    let (mut out_vec, mut out_sink) = (Vec::new(), Vec::new());
    enc_vec.encode_into(headers, &mut out_vec);
    enc_sink.encode_into_sink(headers, &mut out_sink).unwrap();
    assert_eq!(out_vec, out_sink);

    let mut buf = [0u8; 256];
    let mut slice_sink = SliceSink::new(&mut buf);
    enc_sink.encode_header_with_mode_into_sink(b"x-mode", b"val", IndexingMode::WithoutIndexing, &mut slice_sink).unwrap();
    enc_sink.encode_never_indexed_into_sink(b"authorization", b"Bearer secret", &mut slice_sink).unwrap();
    let (mut dec, mut scratch) = (HpackDecoder::new(4096), HeaderBlockScratch::new());
    dec.decode_into(slice_sink.as_slice(), &mut scratch, 65536).unwrap();
    assert_eq!(scratch.iter().collect::<Vec<_>>(), vec![(b"x-mode".as_slice(), b"val".as_slice()), (b"authorization".as_slice(), b"Bearer secret".as_slice())]);

    let mut tx_enc = HpackEncoder::new(4096);
    tx_enc.set_max_table_size(2048);
    let mut tiny_buf = Vec::new();
    let mut tiny = BoundedVecSink::new(&mut tiny_buf, 6);
    tiny.try_extend_from_slice(b"PRE").unwrap();
    let err = tx_enc.encode_headers_with_modes_into_sink(&[(b"x-tx-1", b"value-one", IndexingMode::Indexed), (b"x-tx-2", b"value-two", IndexingMode::Indexed)], &mut tiny).unwrap_err();
    assert_eq!((err, tiny.as_slice(), tx_enc.dynamic_table().len(), tx_enc.dynamic_table().size()), (SinkOverflow, b"PRE".as_slice(), 0, 0));

    let mut full_buf = Vec::new();
    let mut full = BoundedVecSink::new(&mut full_buf, 256);
    tx_enc.encode_headers_with_modes_into_sink(&[(b"x-tx-1", b"value-one", IndexingMode::Indexed), (b"x-tx-2", b"value-two", IndexingMode::Indexed)], &mut full).unwrap();
    assert_eq!(tx_enc.dynamic_table().len(), 2);
    let (mut dec2, mut scratch2) = (HpackDecoder::new(4096), HeaderBlockScratch::new());
    dec2.decode_into(full.as_slice(), &mut scratch2, 65536).unwrap();
    assert_eq!(scratch2.iter().collect::<Vec<_>>(), vec![(b"x-tx-1".as_slice(), b"value-one".as_slice()), (b"x-tx-2".as_slice(), b"value-two".as_slice())]);
}

#[test]
fn frame_header_encode_to_vec_and_flag_predicates() {
    let hdr = FrameHeader { length: 42, frame_type: FrameType::Headers, flags: FrameFlags::END_HEADERS | FrameFlags::PADDED | FrameFlags::PRIORITY, stream_id: 7 };
    assert!(hdr.is_end_headers());
    assert!(hdr.is_padded());
    assert!(hdr.is_priority());
    assert!(!hdr.is_end_stream());
    assert!(!hdr.is_ack());

    let mut via_vec = Vec::new();
    hdr.encode_to_vec(&mut via_vec).unwrap();
    let mut fixed = [0u8; FRAME_HEADER_LEN];
    hdr.encode(&mut fixed).unwrap();
    assert_eq!(via_vec.as_slice(), &fixed);
    assert_eq!(FrameHeader::decode(&via_vec).unwrap(), hdr);

    let clear = FrameHeader { length: 0, frame_type: FrameType::Headers, flags: 0, stream_id: 1 };
    assert!(!clear.is_end_headers() && !clear.is_padded() && !clear.is_priority());

    let bad = FrameHeader { length: 0, frame_type: FrameType::Data, flags: 0, stream_id: 0x8000_0001 };
    let mut out = b"keep".to_vec();
    assert_eq!(bad.encode_to_vec(&mut out), Err(H2Error::InvalidStreamId));
    assert_eq!(out, b"keep");
}

#[test]
fn poll_timers_is_transactional_on_concurrent_shutdown_and_keepalive_errors() {
    // Case 1: graceful-shutdown deadline and keep-alive ACK timeout expire on the same tick.
    let cfg = H2Config::new().with_require_preface(false).with_graceful_shutdown_timeout_us(100).with_keep_alive_interval_us(50).with_keep_alive_timeout_us(50).with_keep_alive_while_idle(true);
    let mut srv = H2Connection::new(cfg);
    let mut out = Vec::new();
    assert_eq!(srv.poll_timers(0, &mut out).unwrap(), 0);
    // Arm Phase-1 graceful shutdown at t=0 -> deadline at t=100.
    srv.begin_graceful_shutdown(*b"shutping", &mut out).unwrap();
    out.clear();
    // At t=50, keep-alive PING fires -> ACK deadline at t=100.
    assert_eq!(srv.poll_timers(50, &mut out).unwrap(), 17);
    out.clear();
    // At t=100, both graceful-shutdown deadline (100) and keep-alive ACK timeout (100) expire.
    // poll_timers must return KeepAliveTimeout without writing orphaned GOAWAY bytes or clearing shutdown state.
    assert_eq!(srv.poll_timers(100, &mut out), Err(H2Error::KeepAliveTimeout));
    assert!(out.is_empty());
    assert!(!srv.is_drained());

    // Case 2: graceful-shutdown deadline and keep-alive PING probe fire on the same tick into a too-small SliceSink.
    let cfg2 = H2Config::new().with_require_preface(false).with_graceful_shutdown_timeout_us(100).with_keep_alive_interval_us(100).with_keep_alive_timeout_us(50).with_keep_alive_while_idle(true);
    let mut srv2 = H2Connection::new(cfg2);
    let mut scratch = Vec::new();
    assert_eq!(srv2.poll_timers(0, &mut scratch).unwrap(), 0);
    srv2.begin_graceful_shutdown(*b"shutping", &mut scratch).unwrap();
    // Buffer of 20 bytes fits the 17-byte GOAWAY but overflows the 17-byte keep-alive PING (34 bytes total).
    let mut tiny_buf = [0u8; 20];
    let mut tiny = SliceSink::new(&mut tiny_buf);
    assert_eq!(srv2.poll_timers(100, &mut tiny), Err(H2Error::BufferTooSmall));
    assert!(tiny.as_slice().is_empty());
    assert!(!srv2.is_drained());

    // Retry with a large enough buffer succeeds and emits both GOAWAY and PING atomically.
    let mut full = Vec::new();
    assert_eq!(srv2.poll_timers(100, &mut full).unwrap(), 34);
    let frames = collect_frames(&full);
    assert_eq!(frames.len(), 2);
    assert!(matches!(frames[0], Frame::GoAway { last_stream_id: 0, error_code: ErrorCode::NoError, .. }));
    assert!(matches!(frames[1], Frame::Ping { ack: false, .. }));
    assert!(srv2.is_drained());
}

#[test]
fn zero_alloc_transactional_outbound_rollback_and_prefix_miss_parity() {
    let mut cli = make_client();
    let mut srv = make_server();
    let mut wire = Vec::new();

    // 1. Warm the encoder dynamic table with request 1.
    let req1: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"tx.example.com"), (b":path", b"/warm"), (b"x-shared", b"alpha")];
    let s1 = cli.send_request(req1, true, &mut wire).unwrap();
    assert_eq!(s1, 1);
    let (ev, _) = srv.feed_frame(&wire).unwrap();
    assert!(matches!(ev, H2Event::RequestHeaders { stream_id: 1, end_stream: true, .. }));

    // 2. Request 2 has a warm indexed prefix (first 4 headers hit) followed by literal headers, including duplicate intra-block entry.
    //    First attempt with a tiny SliceSink must fail with BufferTooSmall WITHOUT mutating HPACK dynamic table or stream ID!
    let req2: &[(&[u8], &[u8])] = &[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"tx.example.com"),
        (b":path", b"/warm"),
        (b"x-fresh-a", b"value-a-1234567890"),
        (b"x-fresh-a", b"value-a-1234567890"),
        (b"x-fresh-b", b"value-b-0987654321"),
    ];
    let mut tiny = [0u8; 16];
    assert_eq!(cli.send_request(req2, true, &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));
    assert_eq!(cli.last_local_stream_id(), 1);

    // 3. Invalid request with warm prefix + forbidden header at the end must fail BEFORE mutating HPACK state.
    let bad_req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"tx.example.com"), (b":path", b"/warm"), (b"x-ok", b"1"), (b"connection", b"keep-alive")];
    wire.clear();
    assert_eq!(cli.send_request(bad_req, true, &mut wire), Err(H2Error::ForbiddenHeader));
    assert!(wire.is_empty());

    // 4. Retry request 2 into a real Vec sink: server decoder must stay 100% in sync and decode exact headers!
    let s2 = cli.send_request(req2, true, &mut wire).unwrap();
    assert_eq!(s2, 3);
    let (ev2, _) = srv.feed_frame(&wire).unwrap();
    assert!(matches!(ev2, H2Event::RequestHeaders { stream_id: 3, end_stream: true, .. }));
    assert_eq!(srv.header_scratch().iter().collect::<Vec<_>>(), req2);

    // 5. Request 3 re-uses the newly inserted dynamic entries via bounded SliceSink (succeeding) and stays in sync.
    let mut exact = [0u8; 64];
    let mut sink = SliceSink::new(&mut exact);
    let s3 = cli.send_request(req2, true, &mut sink).unwrap();
    assert_eq!(s3, 5);
    let (ev3, _) = srv.feed_frame(sink.as_slice()).unwrap();
    assert!(matches!(ev3, H2Event::RequestHeaders { stream_id: 5, end_stream: true, .. }));
    assert_eq!(srv.header_scratch().iter().collect::<Vec<_>>(), req2);
}

#[test]
fn rfc9113_auto_reset_ignores_pipelined_data_and_preserves_rst_budget() {
    // Server with max_concurrent_streams = 1 and tight max_rst_stream_per_conn = 3 (exact budget for 3 auto-resets).
    let cfg = H2Config::new().with_require_preface(false).with_max_concurrent_streams(1).with_max_rst_stream_per_conn(3);
    let mut srv = H2Connection::new(cfg);
    let mut out = Vec::new();

    // Open stream 1 (fills concurrency limit).
    let req_ok = enc_headers(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.test"), (b":path", b"/ok"), (b"content-length", b"4")], 0);
    let h1 = hdr_f(1, false, true, &req_ok);
    let r1 = srv.feed_frame_into(&h1, &mut out).unwrap();
    assert!(matches!(r1.event, H2Event::RequestHeaders { stream_id: 1, .. }));

    // Case A: Stream 3 exceeds max_concurrent_streams -> feed_frame_into emits RST_STREAM(REFUSED_STREAM) and records local reset.
    out.clear();
    let fe3 = srv.feed_frame_into(&hdr_f(3, false, true, &req_ok), &mut out).unwrap_err();
    assert_eq!(fe3.error, H2Error::MaxConcurrentStreamsExceeded);
    assert_eq!(fe3.written, 13);
    assert!(matches!(collect_frames(&out)[0], Frame::RstStream { stream_id: 3, error_code: ErrorCode::RefusedStream }));

    // Pipelined DATA frames on stream 3 must be IGNORED (not GOAWAY / StreamClosed), releasing conn recv window and NOT burning RST budget!
    let data3 = enc_frame(&Frame::Data { stream_id: 3, end_stream: true, data: b"abcd", pad_len: 0 });
    out.clear();
    let d3 = srv.feed_frame_into(&data3, &mut out).unwrap();
    assert_eq!(d3.event, H2Event::Ignored { frame_type: FrameType::Data, stream_id: 3 });
    assert!(matches!(collect_frames(&out)[0], Frame::WindowUpdate { stream_id: 0, increment: 4 }));

    // Case B: Stream 1 receives ContentLengthMismatch -> auto RST_STREAM(PROTOCOL_ERROR); trailing pipelined DATA is ignored.
    let bad_data1 = enc_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"toolong", pad_len: 0 });
    out.clear();
    let fe1 = srv.feed_frame_into(&bad_data1, &mut out).unwrap_err();
    assert_eq!(fe1.error, H2Error::ContentLengthMismatch);
    assert_eq!(fe1.written, 13);
    let tail1 = enc_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"z", pad_len: 0 });
    out.clear();
    let d1 = srv.feed_frame_into(&tail1, &mut out).unwrap();
    assert_eq!(d1.event, H2Event::Ignored { frame_type: FrameType::Data, stream_id: 1 });

    // Case C: Stream 5 (now within max_concurrent_streams=1) has InvalidPseudoHeader -> auto RST_STREAM(PROTOCOL_ERROR); pipelined DATA is ignored.
    let bad_pseudo = enc_headers(&[(b":method", b"POST"), (b":path", b"/no-scheme")], 0);
    out.clear();
    let fe5 = srv.feed_frame_into(&hdr_f(5, false, true, &bad_pseudo), &mut out).unwrap_err();
    assert_eq!(fe5.error, H2Error::InvalidPseudoHeader);
    assert_eq!(fe5.written, 13);
    let data5 = enc_frame(&Frame::Data { stream_id: 5, end_stream: true, data: b"xy", pad_len: 0 });
    out.clear();
    let d5 = srv.feed_frame_into(&data5, &mut out).unwrap();
    assert_eq!(d5.event, H2Event::Ignored { frame_type: FrameType::Data, stream_id: 5 });
}

#[test]
fn untested_error_codes_and_frame_types_roundtrip() {
    // 1. All 6 previously untested RFC 9113 ErrorCodes round-trip cleanly via RST_STREAM & GOAWAY.
    let codes =
        [(ErrorCode::InternalError, 0x2u32), (ErrorCode::SettingsTimeout, 0x4), (ErrorCode::CompressionError, 0x9), (ErrorCode::ConnectError, 0xa), (ErrorCode::InadequateSecurity, 0xc), (ErrorCode::Http11Required, 0xd)];
    for (code, raw) in codes {
        assert_eq!(ErrorCode::from_u32(raw), code);
        assert_eq!(code.as_u32(), raw);
        let wire = enc_frame(&Frame::RstStream { stream_id: 1, error_code: code });
        let (parsed, n) = parse_frame(&wire, 16_384).unwrap();
        assert_eq!((parsed, n), (Frame::RstStream { stream_id: 1, error_code: code }, 13));
    }

    // 2. PushPromise, AltSvc, and Origin Frame round-trips + branchless FrameHeader::encode.
    let pp = Frame::PushPromise { stream_id: 1, promised_stream_id: 2, end_headers: true, header_block: b"\x82\x87", pad_len: 0 };
    let pp_wire = enc_frame(&pp);
    assert_eq!(parse_frame(&pp_wire, 16_384).unwrap().0, pp);

    let altsvc = Frame::AltSvc { stream_id: 0, origin: b"https://example.com", field_value: b"h3=\":443\"; ma=3600" };
    let altsvc_wire = enc_frame(&altsvc);
    assert_eq!(parse_frame(&altsvc_wire, 16_384).unwrap().0, altsvc);

    let origin = Frame::Origin { payload: b"\x00\x13https://example.com" };
    let origin_wire = enc_frame(&origin);
    assert_eq!(parse_frame(&origin_wire, 16_384).unwrap().0, origin);

    // Exhaustive FrameHeader::encode/decode for every known & unknown FrameType.
    for b in 0u8..=255 {
        let fh = marbhttp_h2::FrameHeader { length: 0x0012_3456, frame_type: FrameType::from_u8(b), flags: 0x05, stream_id: 7 };
        let mut raw = [0u8; 9];
        fh.encode(&mut raw).unwrap();
        assert_eq!(marbhttp_h2::FrameHeader::decode(&raw).unwrap(), fh);
    }
}

#[test]
fn capsule_codec_and_streaming_reader_limits() {
    use marbhttp_h2::{decode_capsule, encode_capsule, Capsule, CapsuleReader, CAPSULE_TYPE_DATAGRAM};

    for cap in [Capsule::Datagram { payload: b"hello-h2-dgram" }, Capsule::Datagram { payload: b"" }, Capsule::Unknown { capsule_type: 0x1234, value: b"ext-payload" }] {
        let mut wire = Vec::new();
        let n = encode_capsule(&cap, &mut wire).unwrap();
        assert_eq!(n, wire.len());
        assert_eq!(decode_capsule(&wire, 1024).unwrap(), (cap, wire.len()));
    }
    assert_eq!(CAPSULE_TYPE_DATAGRAM, 0x00);

    let mut stream_wire = Vec::new();
    encode_capsule(&Capsule::Datagram { payload: b"chunk1" }, &mut stream_wire).unwrap();
    encode_capsule(&Capsule::Unknown { capsule_type: 0x42, value: b"ext" }, &mut stream_wire).unwrap();
    let mut reader = CapsuleReader::new(64);
    let mut got = Vec::new();
    for &b in &stream_wire {
        reader.feed(&[b], |c| got.push((c.capsule_type(), c.payload().to_vec()))).unwrap();
    }
    reader.finish().unwrap();
    assert_eq!(got, vec![(CAPSULE_TYPE_DATAGRAM, b"chunk1".to_vec()), (0x42, b"ext".to_vec())]);

    let mut small_reader = CapsuleReader::new(4);
    let mut big_wire = Vec::new();
    encode_capsule(&Capsule::Datagram { payload: b"12345" }, &mut big_wire).unwrap();
    assert_eq!(small_reader.feed(&big_wire, |_| {}), Err(H2Error::CapsuleError));

    let mut trunc_reader = CapsuleReader::new(64);
    trunc_reader.feed(&big_wire[..big_wire.len() - 1], |_| {}).unwrap();
    assert!(!trunc_reader.is_empty());
    assert_eq!(trunc_reader.finish(), Err(H2Error::CapsuleError));
}

#[test]
fn extended_connect_capsule_send_feed_and_reset_cleanup() {
    use marbhttp_h2::{Capsule, CAPSULE_TYPE_DATAGRAM};

    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_enable_connect_protocol(true));
    let mut cli = H2Connection::new_client(H2Config::new().with_require_preface(false));
    let mut wire = Vec::new();
    srv.send_local_settings(&mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();
    assert!(cli.remote_enable_connect_protocol());

    wire.clear();
    let get_sid = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cap.test"), (b":path", b"/")], false, &mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();
    assert!(!cli.is_extended_connect_stream(get_sid) && !srv.is_extended_connect_stream(get_sid));
    assert_eq!(cli.send_capsule(get_sid, &Capsule::Datagram { payload: b"nope" }, false, &mut wire), Err(H2Error::CapsuleError));
    assert_eq!(srv.feed_capsule_data(get_sid, b"\x00\x00", false, |_, _| {}), Err(H2Error::CapsuleError));

    wire.clear();
    let ext_sid = cli.send_request(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"cap.test"), (b":path", b"/wt")], false, &mut wire).unwrap();
    assert_eq!(ext_sid, 3);
    srv.feed_frame(&wire).unwrap();
    assert!(cli.is_extended_connect_stream(ext_sid) && srv.is_extended_connect_stream(ext_sid));

    wire.clear();
    srv.send_response(ext_sid, &[(b":status", b"200")], false, &mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();

    wire.clear();
    cli.send_capsule(ext_sid, &Capsule::Datagram { payload: b"masque-pkt" }, false, &mut wire).unwrap();
    let H2Event::Data { stream_id: 3, data, end_stream: false } = srv.feed_frame(&wire).unwrap().0 else {
        panic!("expected Data event on Extended CONNECT stream");
    };
    let mut events = Vec::new();
    srv.feed_capsule_data(ext_sid, &data[..4], false, |e, _| events.push(e.stream_id())).unwrap();
    assert!(events.is_empty() && srv.capsule_buffered_bytes() > 0);
    let mut cap_payloads = Vec::new();
    srv.feed_capsule_data(ext_sid, &data[4..], false, |e, _| {
        if let H2Event::Capsule { stream_id, capsule } = e {
            cap_payloads.push((stream_id, capsule.capsule_type(), capsule.payload().to_vec()));
        }
    })
    .unwrap();
    assert_eq!((cap_payloads, srv.capsule_buffered_bytes()), (vec![(3, CAPSULE_TYPE_DATAGRAM, b"masque-pkt".to_vec())], 0));

    srv.feed_capsule_data(ext_sid, &data[..3], false, |_, _| {}).unwrap();
    assert!(srv.capsule_buffered_bytes() > 0);
    srv.feed_frame(&enc_frame(&Frame::RstStream { stream_id: ext_sid, error_code: ErrorCode::Cancel })).unwrap();
    assert_eq!((srv.capsule_buffered_bytes(), srv.is_extended_connect_stream(ext_sid)), (0, false));
}

#[test]
fn capsule_multi_frame_send_splits_and_reassembles() {
    use marbhttp_h2::{Capsule, CAPSULE_TYPE_DATAGRAM};

    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_enable_connect_protocol(true));
    let mut cli = H2Connection::new_client(H2Config::new().with_require_preface(false));
    let mut wire = Vec::new();
    srv.send_local_settings(&mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();
    let s1 = open_ext_connect(&mut cli, &mut srv, b"/s1");

    let big_payload = vec![0xABu8; 20_000];
    wire.clear();
    cli.send_capsule(s1, &Capsule::Datagram { payload: &big_payload }, false, &mut wire).unwrap();
    let (mut pos, mut frame_count, mut decoded_caps) = (0, 0usize, Vec::new());
    while pos < wire.len() {
        let (ev, consumed) = srv.feed_frame(&wire[pos..]).unwrap();
        pos += consumed;
        let H2Event::Data { stream_id, data, end_stream } = ev else {
            panic!("expected Data frame");
        };
        assert_eq!(stream_id, s1);
        frame_count += 1;
        let chunk = data.to_vec();
        srv.feed_capsule_data(stream_id, &chunk, end_stream, |e, _| {
            if let H2Event::Capsule { stream_id: csid, capsule } = e {
                decoded_caps.push((csid, capsule.capsule_type(), capsule.payload().to_vec()));
            }
        })
        .unwrap();
    }
    assert!(frame_count >= 2, "expected multi-frame DATA split, got {frame_count}");
    assert_eq!(decoded_caps, vec![(s1, CAPSULE_TYPE_DATAGRAM, big_payload)]);
}

#[test]
fn capsule_stream_error_isolation_on_oversized_and_truncated() {
    use marbhttp_h2::{encode_capsule, Capsule, CAPSULE_TYPE_DATAGRAM};

    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_enable_connect_protocol(true));
    let mut cli = H2Connection::new_client(H2Config::new().with_require_preface(false));
    let mut wire = Vec::new();
    srv.send_local_settings(&mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();
    let s1 = open_ext_connect(&mut cli, &mut srv, b"/s1");
    let s3 = open_ext_connect(&mut cli, &mut srv, b"/s3");
    assert_eq!((s1, s3), (1, 3));

    let mut oversized_hdr = [0u8; 16];
    let ohlen = marbhttp_header_secure::capsule::encode_raw_capsule_header(CAPSULE_TYPE_DATAGRAM, 2 * 1024 * 1024, &mut oversized_hdr).unwrap();
    assert_eq!(srv.feed_capsule_data(s1, &oversized_hdr[..ohlen], false, |_, _| {}), Err(H2Error::CapsuleError));
    assert_eq!((srv.last_stream_error().map(|ctx| ctx.stream_id), srv.is_extended_connect_stream(s1), srv.capsule_buffered_bytes(), srv.is_extended_connect_stream(s3)), (Some(s1), false, 0, true));

    let mut ok_cap = Vec::new();
    encode_capsule(&Capsule::Datagram { payload: b"still-alive" }, &mut ok_cap).unwrap();
    let mut got_s3 = Vec::new();
    srv.feed_capsule_data(s3, &ok_cap, false, |e, _| {
        if let H2Event::Capsule { stream_id, capsule } = e {
            got_s3.push((stream_id, capsule.payload().to_vec()));
        }
    })
    .unwrap();
    assert_eq!(got_s3, vec![(s3, b"still-alive".to_vec())]);

    assert_eq!(srv.feed_capsule_data(s3, &ok_cap[..ok_cap.len() - 1], true, |_, _| {}), Err(H2Error::CapsuleError));
    assert_eq!((srv.last_stream_error().map(|ctx| ctx.stream_id), srv.is_extended_connect_stream(s3)), (Some(s3), false));
    let s5 = open_ext_connect(&mut cli, &mut srv, b"/s5");
    assert_eq!((s5, srv.is_extended_connect_stream(s5)), (5, true));
}

#[test]
fn stream_table_idle_overflow_reclamation_zero_delta_iws_and_conn_footprint() {
    use marbhttp_h2::encode_settings;

    // 1. Compact inline H2Connection footprint.
    assert!(core::mem::size_of::<H2Connection>() <= 8192, "H2Connection size {} exceeded 8192-byte budget", core::mem::size_of::<H2Connection>());

    // 2. StreamTable overflow allocation on >16 concurrent streams and automatic reclamation when idle.
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_max_concurrent_streams(64));
    let mut cli = H2Connection::new_client(H2Config::new().with_require_preface(false).with_max_concurrent_streams(64));
    assert!(!srv.has_stream_overflow());
    assert!(!cli.has_stream_overflow());

    let mut wire = Vec::new();
    let mut sids = Vec::new();
    for i in 0..24u32 {
        wire.clear();
        let path = format!("/item/{i}");
        let sid = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"pool.test"), (b":path", path.as_bytes())], true, &mut wire).unwrap();
        srv.feed_frame(&wire).unwrap();
        sids.push(sid);
    }
    assert!(srv.has_stream_overflow(), "expected server overflow after 24 concurrent streams");
    assert!(cli.has_stream_overflow(), "expected client overflow after 24 concurrent streams");

    // 3. Zero-delta SETTINGS_INITIAL_WINDOW_SIZE (65535 -> 65535) succeeds with active streams and preserves windows.
    let before_win = cli.stream_send_window(sids[0]).unwrap();
    let mut zero_delta_settings = Vec::new();
    encode_settings(&[Setting { id: SettingId::InitialWindowSize, value: 65_535 }], &mut zero_delta_settings).unwrap();
    let (ev, _) = cli.feed_frame(&zero_delta_settings).unwrap();
    assert!(matches!(ev, H2Event::Settings { .. }));
    assert_eq!(cli.stream_send_window(sids[0]).unwrap(), before_win);

    // Close all 24 streams -> both sides retain bounded overflow capacity within max_concurrent_streams (64)
    // so subsequent >16-stream bursts avoid reallocation.
    for sid in sids {
        wire.clear();
        srv.send_response(sid, &[(b":status", b"200")], true, &mut wire).unwrap();
        cli.feed_frame(&wire).unwrap();
    }
    assert_eq!(srv.active_stream_count(), 0);
    assert_eq!(cli.active_stream_count(), 0);
    assert!(srv.has_stream_overflow(), "server should retain bounded overflow capacity within max_concurrent_streams");
    assert!(cli.has_stream_overflow(), "client should retain bounded overflow capacity within max_concurrent_streams");

    // Lowering max_concurrent_streams via SETTINGS + ACK below the overflow capacity reclaims idle overflow.
    wire.clear();
    srv.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 16 }], &mut wire).unwrap();
    let mut ack = Vec::new();
    cli.send_settings_ack(&mut ack).unwrap();
    srv.feed_frame(&ack).unwrap();
    assert!(!srv.has_stream_overflow(), "server overflow should be reclaimed when max_concurrent_streams drops below capacity");
}

#[test]
fn outbound_options_asterisk_accepted_under_strict_config() {
    let mut cli = H2Connection::new_client(H2Config::strict());
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(true));
    let mut c2s = Vec::new();
    let mut s2c = Vec::new();
    cli.write_client_preface(&mut c2s).unwrap();
    cli.send_local_settings(&mut c2s).unwrap();
    srv.send_local_settings(&mut s2c).unwrap();
    let pos = srv.feed_preface(&c2s).unwrap();
    srv.feed_frame(&c2s[pos..]).unwrap();
    cli.feed_frame(&s2c).unwrap();

    // `OPTIONS *` without `:authority` or `host` is valid per RFC 9110 §7.1 / RFC 9113 §8.3.1.
    let mut wire = Vec::new();
    let sid = cli.send_request(&[(b":method", b"OPTIONS"), (b":scheme", b"https"), (b":path", b"*")], true, &mut wire).unwrap();
    let (H2Event::RequestHeaders { stream_id, head, end_stream }, _) = srv.feed_frame(&wire).unwrap() else {
        panic!("expected RequestHeaders for OPTIONS *");
    };
    assert_eq!((stream_id, end_stream, head.method(srv.header_scratch()), head.path(srv.header_scratch())), (sid, true, b"OPTIONS".as_slice(), Some(b"*".as_slice())));

    // Non-`OPTIONS *` request without `:authority` or `host` is still rejected under `H2Config::strict()`.
    wire.clear();
    assert_eq!(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")], true, &mut wire), Err(H2Error::HeaderSecurity(SecureError::MissingHost)));
    assert!(wire.is_empty());
}

#[test]
fn seeded_hpack_and_connection_request_response_head_roundtrip() {
    use marbhttp_h2::{HeaderBlockScratch, HpackDecoder, HpackEncoder, RequestHead, ResponseHead};
    use marbhttp_header_secure::KnownHeader;

    let mut enc = HpackEncoder::with_seed(4096, 0x1234_5678_9ABC_DEF0);
    let mut dec = HpackDecoder::with_seed(4096, 0xFEDC_BA98_7654_3210);
    let mut block = Vec::new();
    let req_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"seed.test"), (b":path", b"/v1"), (b"x-custom", b"seeded-val")];
    enc.encode_into(req_hdrs, &mut block);
    let mut scratch = HeaderBlockScratch::new();
    dec.decode_into(&block, &mut scratch, 16 * 1024).unwrap();
    let hmap = scratch.to_header_map().unwrap();
    assert_eq!((hmap.get(b":method"), hmap.get(b"x-custom")), (None, Some(b"seeded-val".as_slice())));
    assert_eq!(scratch.to_header_map_with_seed(0xCAFE_BABE_1234_5678).unwrap().get(b"x-custom"), Some(b"seeded-val".as_slice()));

    let mut srv = H2Connection::with_seed(H2Config::new().with_require_preface(false), 0x1111_2222_3333_4444);
    let mut cli = H2Connection::new_client_with_seed(H2Config::new().with_require_preface(false), 0x5555_6666_7777_8888);
    let req_head = RequestHead::new(b"POST", b"/submit").unwrap().header(KnownHeader::Host, b"api.seed.test").unwrap().header(b"x-trace-id".as_slice(), b"trace-42").unwrap();
    let mut wire = Vec::new();
    let sid = cli.send_request_head(&req_head, b"https", None, true, &mut wire).unwrap();
    let H2Event::RequestHeaders { stream_id, head, end_stream: true } = srv.feed_frame(&wire).unwrap().0 else {
        panic!("expected RequestHeaders event");
    };
    assert_eq!(
        (stream_id, head.method(srv.header_scratch()), head.authority(srv.header_scratch()), head.path(srv.header_scratch())),
        (sid, b"POST".as_slice(), Some(b"api.seed.test".as_slice()), Some(b"/submit".as_slice()))
    );
    let mut srv_map = marbhttp_h2::HeaderMap::new();
    srv.header_scratch().populate_header_map(&mut srv_map).unwrap();
    assert_eq!(srv_map.get(b"x-trace-id"), Some(b"trace-42".as_slice()));

    let hints = ResponseHead::new(103).unwrap().header(b"link".as_slice(), b"</app.css>; rel=preload").unwrap();
    wire.clear();
    srv.send_response_head(sid, &hints, false, &mut wire).unwrap();
    assert!(matches!(cli.feed_frame(&wire).unwrap().0, H2Event::InformationalResponse { stream_id, head } if stream_id == sid && head.status == 103));

    let resp = ResponseHead::new(200).unwrap().header(KnownHeader::ContentType, b"application/json").unwrap();
    wire.clear();
    srv.send_response_head(sid, &resp, true, &mut wire).unwrap();
    assert!(matches!(cli.feed_frame(&wire).unwrap().0, H2Event::Response { stream_id, head, end_stream: true } if stream_id == sid && head.status == 200));
}

#[test]
fn trailer_allowlist_accepts_declared_and_rejects_forbidden_or_pseudo() {
    use marbhttp_h2::{validate_h2_trailers_allowlist, HeaderBlockScratch, HpackDecoder, HpackEncoder, SecureConfig};

    let mut enc = HpackEncoder::with_seed(4096, 0x1234_5678_9ABC_DEF0);
    let mut dec = HpackDecoder::with_seed(4096, 0xFEDC_BA98_7654_3210);
    let cfg = SecureConfig::new();
    let allow: &[&[u8]] = &[b"grpc-status", b"x-checksum"];
    let decode_block = |enc: &mut HpackEncoder, dec: &mut HpackDecoder, hdrs: &[(&[u8], &[u8])]| {
        let mut b = Vec::new();
        enc.encode_into(hdrs, &mut b);
        let mut sc = HeaderBlockScratch::new();
        dec.decode_into(&b, &mut sc, 16 * 1024).unwrap();
        sc
    };
    let sc_ok = decode_block(&mut enc, &mut dec, &[(b"grpc-status", b"0"), (b"x-checksum", b"abc")]);
    assert_eq!(validate_h2_trailers_allowlist(&sc_ok, &cfg, allow), Ok(()));
    let sc_undeclared = decode_block(&mut enc, &mut dec, &[(b"x-undeclared", b"1")]);
    assert_eq!(validate_h2_trailers_allowlist(&sc_undeclared, &cfg, allow), Err(H2Error::ForbiddenHeader));
    let sc_forbidden = decode_block(&mut enc, &mut dec, &[(b"content-length", b"5")]);
    assert_eq!(validate_h2_trailers_allowlist(&sc_forbidden, &cfg, &[b"content-length"]), Err(H2Error::ForbiddenHeader));
    let sc_pseudo = decode_block(&mut enc, &mut dec, &[(b":status", b"200")]);
    assert_eq!(validate_h2_trailers_allowlist(&sc_pseudo, &cfg, &[b":status"]), Err(H2Error::InvalidPseudoHeader));
}

#[test]
fn stream_table_retains_small_burst_overflow_and_lowers_mixed_case_and_spill_heads() {
    use marbhttp_h2::{PriorityScheduler, RequestHead, ResponseHead, StreamPriority};

    // 1. StreamTable retains overflow capacity across <=16 stream bursts, then reclaims after >16 spikes.
    let mut srv = H2Connection::with_seed(H2Config::new().with_require_preface(false).with_max_concurrent_streams(64), 0xA1B2_C3D4_E5F6_0708);
    let mut cli = H2Connection::new_client_with_seed(H2Config::new().with_require_preface(false).with_max_concurrent_streams(64), 0x1020_3040_5060_7080);
    let mut wire = Vec::new();
    let mut burst_sids = Vec::new();
    for i in 0..8u32 {
        wire.clear();
        let path = format!("/burst/{i}");
        let sid = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"burst.test"), (b":path", path.as_bytes())], true, &mut wire).unwrap();
        srv.feed_frame(&wire).unwrap();
        burst_sids.push(sid);
    }
    assert!(srv.has_stream_overflow() && cli.has_stream_overflow());
    for sid in burst_sids {
        wire.clear();
        srv.send_response(sid, &[(b":status", b"200")], true, &mut wire).unwrap();
        cli.feed_frame(&wire).unwrap();
    }
    assert_eq!((srv.active_stream_count(), cli.active_stream_count()), (0, 0));
    assert!(srv.has_stream_overflow() && cli.has_stream_overflow(), "small <=16 burst overflow should be retained for reuse");

    // 2. Zero-alloc stack path (mixed-case <=32 headers) and cold spill path (>32 mixed-case headers).
    let mut req = RequestHead::new(b"POST", b"/spill").unwrap().header(b"Host".as_slice(), b"spill.test").unwrap();
    for i in 0..36u8 {
        let name = format!("X-Custom-Header-{i:02}");
        let val = format!("value-{i:02}");
        req = req.header(name.as_bytes(), val.as_bytes()).unwrap();
    }
    wire.clear();
    let sid = cli.send_request_head(&req, b"https", None, true, &mut wire).unwrap();
    let H2Event::RequestHeaders { stream_id, head, end_stream: true } = srv.feed_frame(&wire).unwrap().0 else {
        panic!("expected RequestHeaders");
    };
    assert_eq!((stream_id, head.authority(srv.header_scratch()), head.header_count), (sid, Some(b"spill.test".as_slice()), 41));
    assert_eq!(srv.header_scratch().get(40), Some((b"x-custom-header-35".as_slice(), b"value-35".as_slice())));

    let mut resp = ResponseHead::new(200).unwrap();
    for i in 0..36u8 {
        let name = format!("X-Resp-Hdr-{i:02}");
        let val = format!("rv-{i:02}");
        resp = resp.header(name.as_bytes(), val.as_bytes()).unwrap();
    }
    wire.clear();
    srv.send_response_head(sid, &resp, true, &mut wire).unwrap();
    let H2Event::Response { stream_id: rsid, head: rhead, end_stream: true } = cli.feed_frame(&wire).unwrap().0 else {
        panic!("expected Response");
    };
    assert_eq!((rsid, rhead.status, rhead.header_count), (sid, 200, 37));
    assert_eq!(cli.header_scratch().get(36), Some((b"x-resp-hdr-35".as_slice(), b"rv-35".as_slice())));

    // 3. PriorityScheduler::with_seed schedules streams deterministically.
    wire.clear();
    let p1 = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"prio.test"), (b":path", b"/low"), (b"priority", b"u=5")], true, &mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();
    wire.clear();
    let p2 = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"prio.test"), (b":path", b"/high"), (b"priority", b"u=1, i")], true, &mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();
    let mut sched = PriorityScheduler::with_seed(0xDEAD_BEEF_CAFE_BABE);
    sched.push(p1, StreamPriority::new(5, false));
    sched.push(p2, StreamPriority::new(1, true));
    assert_eq!(sched.next_stream(&srv, false), Some(p2));
}

#[test]
fn pre_settings_flow_control_large_conn_resize_and_small_stream_iws() {
    use marbhttp_h2::{parse_frame, DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE};

    // 1. Large initial_connection_window_size (MAX_WINDOW_SIZE) resized before send_local_settings
    //    must emit WINDOW_UPDATE(0, MAX_WINDOW_SIZE - 65_535) so the peer does not deadlock at 65_535.
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_initial_connection_window_size(MAX_WINDOW_SIZE));
    let mut out = Vec::new();
    let written = srv.set_conn_recv_window_target(MAX_WINDOW_SIZE, &mut out).unwrap();
    assert_eq!(written, 13, "must emit 13-byte WINDOW_UPDATE before send_local_settings");
    let (frame, _) = parse_frame(&out, 16_384).unwrap();
    assert_eq!(frame, Frame::WindowUpdate { stream_id: 0, increment: MAX_WINDOW_SIZE - DEFAULT_INITIAL_WINDOW_SIZE });
    assert_eq!(srv.conn_recv_window(), MAX_WINDOW_SIZE as i64);

    // Also verify pre-SETTINGS resize after partial DATA arrival preserves exact peer credit.
    let mut srv2 = H2Connection::new(H2Config::new().with_require_preface(false).with_initial_connection_window_size(1_000_000));
    let mut cli2 = H2Connection::new_client(H2Config::new().with_require_preface(false));
    let mut wire = Vec::new();
    let sid = cli2.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"win.test"), (b":path", b"/up")], false, &mut wire).unwrap();
    srv2.feed_frame(&wire).unwrap();
    wire.clear();
    let chunk = vec![b'x'; 10_000];
    encode_frame(&Frame::Data { stream_id: sid, end_stream: false, data: &chunk, pad_len: 0 }, &mut wire).unwrap();
    srv2.feed_frame(&wire).unwrap();
    out.clear();
    let w2 = srv2.set_conn_recv_window_target(2_000_000, &mut out).unwrap();
    assert_eq!(w2, 13);
    let (frame2, _) = parse_frame(&out, 16_384).unwrap();
    assert_eq!(frame2, Frame::WindowUpdate { stream_id: 0, increment: 2_000_000 - DEFAULT_INITIAL_WINDOW_SIZE });
    assert_eq!(srv2.conn_recv_window(), (2_000_000 - 10_000) as i64);

    // 2. Small initial_window_size (1024) with stream opened BEFORE send_local_settings:
    //    send_local_settings must raise active stream recv_window by +(65535 - 1024) so valid
    //    pipelined DATA is accepted before SETTINGS ACK and SETTINGS ACK does not double-deduct.
    let mut srv3 = H2Connection::new(H2Config::new().with_require_preface(false).with_initial_window_size(1024));
    let mut cli3 = H2Connection::new_client(H2Config::new().with_require_preface(false));
    wire.clear();
    let s1 = cli3.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"small.test"), (b":path", b"/pipe")], false, &mut wire).unwrap();
    srv3.feed_frame(&wire).unwrap();
    assert_eq!(srv3.stream_recv_window(s1), Some(1024));

    out.clear();
    srv3.send_local_settings(&mut out).unwrap();
    assert_eq!(srv3.stream_recv_window(s1), Some(DEFAULT_INITIAL_WINDOW_SIZE as i64));

    // Peer pipelines 2000 bytes of DATA before receiving/ACKing local SETTINGS.
    wire.clear();
    let body = vec![b'd'; 2000];
    encode_frame(&Frame::Data { stream_id: s1, end_stream: false, data: &body, pad_len: 0 }, &mut wire).unwrap();
    let (ev, _) = srv3.feed_frame(&wire).unwrap();
    assert!(matches!(ev, H2Event::Data { stream_id, data, end_stream: false } if stream_id == s1 && data.len() == 2000));
    assert_eq!(srv3.stream_recv_window(s1), Some((DEFAULT_INITIAL_WINDOW_SIZE - 2000) as i64));

    // Peer ACKs local SETTINGS(INITIAL_WINDOW_SIZE=1024) -> exact RFC 9113 §6.9.2 window: 1024 - 2000 = -976.
    wire.clear();
    encode_frame(&Frame::Settings { ack: true, payload: &[] }, &mut wire).unwrap();
    srv3.feed_frame(&wire).unwrap();
    assert_eq!(srv3.stream_recv_window(s1), Some(1024 - 2000));
}

#[test]
fn fast_request_path_preserves_rfc9218_priority_across_cache_modes() {
    let cfg = H2Config::new().with_require_preface(false).with_max_concurrent_streams(64);
    let mut srv = H2Connection::new(cfg);
    let mut enc = HpackEncoder::new(4096);

    // 1. Cold inline, 2-hit DecCache exact hit, and dynamic-indexed priority header.
    let hdrs_u1 = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"prio-fast.example"), (b":path", b"/a"), (b"priority", b"u=1, i")];
    let mut blk = Vec::new();
    let mut frame = Vec::new();
    for (idx, sid) in [1u32, 3, 5, 7].into_iter().enumerate() {
        blk.clear();
        frame.clear();
        enc.encode_into(&hdrs_u1, &mut blk);
        encode_frame(&Frame::Headers { stream_id: sid, end_stream: true, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut frame).unwrap();
        let (ev, _) = srv.feed_frame(&frame).unwrap();
        assert!(matches!(ev, H2Event::RequestHeaders { stream_id, .. } if stream_id == sid));
        assert_eq!(srv.stream_priority(sid), StreamPriority::new(1, true), "failed on iter {idx}");
    }

    // 2. Prefix-tail cached request where only the trailing `priority` literal value changes.
    let mut enc_lit = HpackEncoder::new(0);
    let base_hdrs = |prio: &'static [u8]| [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"prio-tail.example"), (b":path", b"/tail"), (b"priority", prio)];
    for (sid, prio_val, expected) in
        [(9u32, b"u=2".as_slice(), StreamPriority::new(2, false)), (11, b"u=2", StreamPriority::new(2, false)), (13, b"u=0, i", StreamPriority::new(0, true)), (15, b"u=6", StreamPriority::new(6, false))]
    {
        blk.clear();
        frame.clear();
        enc_lit.encode_into(&base_hdrs(prio_val), &mut blk);
        encode_frame(&Frame::Headers { stream_id: sid, end_stream: true, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut frame).unwrap();
        srv.feed_frame(&frame).unwrap();
        assert_eq!(srv.stream_priority(sid), expected, "prefix-tail priority mismatch on stream {sid}");
    }
}

#[test]
fn trailers_allowlist_large_o1_case_insensitive_accept_and_reject() {
    let cfg = SecureConfig::new();
    let allowed: [&[u8]; 18] = [
        b"X-Digest",
        b"X-Signature",
        b"X-Trace-00",
        b"X-Trace-01",
        b"X-Trace-02",
        b"X-Trace-03",
        b"X-Trace-04",
        b"X-Trace-05",
        b"X-Trace-06",
        b"X-Trace-07",
        b"X-Trace-08",
        b"X-Trace-09",
        b"X-Trace-10",
        b"X-Trace-11",
        b"X-Trace-12",
        b"X-Trace-13",
        b"X-Trace-14",
        b"X-Trace-15",
    ];
    let mut enc = HpackEncoder::new(0);
    let mut dec = HpackDecoder::new(0);
    let mut sc = HeaderBlockScratch::new();
    let mut blk = Vec::new();

    // Accepted trailers (> 2 trailers against > 8 allowed names, exercising the seeded O(1) lookup table).
    enc.encode_into(&[(b"x-digest", b"sha256=ok"), (b"x-trace-07", b"t7"), (b"x-trace-15", b"t15"), (b"x-signature", b"sig")], &mut blk);
    dec.decode_into(&blk, &mut sc, 16_384).unwrap();
    validate_h2_trailers_allowlist(&sc, &cfg, &allowed).unwrap();

    // Forbidden trailer not in the allowlist must be rejected with H2Error::ForbiddenHeader.
    blk.clear();
    enc.encode_into(&[(b"x-digest", b"sha256=ok"), (b"x-trace-07", b"t7"), (b"x-not-allowed", b"nope")], &mut blk);
    dec.decode_into(&blk, &mut sc, 16_384).unwrap();
    assert_eq!(validate_h2_trailers_allowlist(&sc, &cfg, &allowed), Err(H2Error::ForbiddenHeader));

    // Empty allowlist rejects any non-empty trailer block, accepts empty block.
    assert_eq!(validate_h2_trailers_allowlist(&sc, &cfg, &[]), Err(H2Error::ForbiddenHeader));
    sc.clear();
    validate_h2_trailers_allowlist(&sc, &cfg, &[]).unwrap();
}
