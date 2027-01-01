//! Consolidated connection, framing, flow-control, timer, security, and API-symmetry regression tests.

use super::common::{
    assert_scratch_eq, assert_sink_too_small, cli, cli_srv, collect_frames, cont_f, data_f, dec_into, enc_dec_sc, enc_frame, enc_headers, enc_raw_settings, ext_connect_pair, feed_all, feed_capsule_collect, feed_err_out,
    feed_n, feed_req, get4, get5, goaway_f, has_hdr, has_no_hdr, hdr_f, hdr_val, iws_f, open_ext_connect, open_stream, pf, ping_f, post4, post5, pp_f, req_f as req_frame, req_head, resp_head, rst_f, rt_decode,
    send_info_head_feed, send_req_head_feed, send_req_sid as send_req_feed, send_resp_feed, send_resp_head_feed, send_set1, set1, set_ack_f, set_f, srv, wu_f, STATUS_200,
};
use marbhttp_h2::*;
use marbhttp_header_secure::{SecureConfig, SecureError};
use std::collections::HashSet;
use std::fmt::Debug;
use std::hash::Hash;

fn send_iws(conn: &mut H2Connection, value: u32, out: &mut Vec<u8>) {
    send_set1(conn, SettingId::InitialWindowSize, value, out).unwrap();
}

fn close_streams(srv: &mut H2Connection, cli: &mut H2Connection, sids: &[u32]) {
    for &sid in sids {
        send_resp_feed(srv, cli, sid, STATUS_200, true);
    }
}

fn setup_recv_window_srv() -> (H2Connection, Vec<u8>) {
    let cfg = super::common::h2_cfg().with_initial_connection_window_size(2 * 1024 * 1024).with_initial_window_size(DEFAULT_INITIAL_WINDOW_SIZE).with_window_update_threshold(32_768);
    let mut srv = super::common::srv_cfg(cfg);
    srv.feed_frame(&req_frame(1, b"POST", b"/bulk", false)).unwrap();
    srv.feed_frame(&req_frame(3, b"POST", b"/rpc", false)).unwrap();
    (srv, Vec::new())
}

fn feed_and_release(srv: &mut H2Connection, sid: u32, byte: u8, len: usize, out: &mut Vec<u8>) {
    srv.feed_frame(&data_f(sid, false, &vec![byte; len])).unwrap();
    out.clear();
    srv.release_capacity(sid, len as u32, out).unwrap();
}

fn open_and_rst(conn: &mut H2Connection, sid: u32, blk: &[u8]) {
    conn.feed_frame(&hdr_f(sid, false, true, blk)).unwrap();
    conn.feed_frame(&rst_f(sid)).unwrap();
}

#[test]
fn malformed_priority_on_idle_stream_escalates_and_never_leaves_unresettable_context() {
    let (mut s, req, pt) = (srv(), enc_headers(&post4(b"ex.com", b"/"), 0), FrameType::Priority.as_u8());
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
    let mut c = cli();
    assert_eq!((c.feed_frame_with_consumed(&[0, 0, 2, pt, 0, 0, 0, 0, 99, 0, 0]), c.last_stream_error()), (Err((H2Error::ProtocolError, 0)), None));
}

#[test]
fn rejected_connect_responses_enforce_max_body_while_2xx_tunnels_stay_exempt() {
    let (mut c, mut out) = (super::common::cli_cfg(super::common::h2_cfg().with_max_body(32)), Vec::new());
    c.feed_frame(&set1(SettingId::EnableConnectProtocol, 1)).unwrap();
    let connect_req = &[(b":method".as_slice(), b"CONNECT".as_slice()), (b":authority", b"tunnel.example:443")];
    let ext_connect_req = &[(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example"), (b":path", b"/chat")];
    let (r403_cl, r407, r502, r403, r200) = (
        enc_headers(&[(b":status", b"403"), (b"content-length", b"100")], 0),
        enc_headers(&[(b":status", b"407")], 0),
        enc_headers(&[(b":status", b"502")], 0),
        enc_headers(&[(b":status", b"403")], 0),
        enc_headers(STATUS_200, 0),
    );
    let open_resp = |c: &mut H2Connection, out: &mut Vec<u8>, req: &[(&[u8], &[u8])], resp: &[u8]| -> Result<u32, H2Error> {
        let sid = c.send_request(req, false, out).unwrap();
        let hf = hdr_f(sid, false, true, resp);
        assert!(matches!(c.feed_frame(&hf)?.0, H2Event::Response { stream_id, .. } if stream_id == sid));
        Ok(sid)
    };
    assert_eq!(open_resp(&mut c, &mut out, connect_req, &r403_cl), Err(H2Error::BodyTooLarge));
    let s3 = open_resp(&mut c, &mut out, connect_req, &r407).unwrap();
    assert_eq!(c.feed_frame(&data_f(s3, false, &[b'x'; 40])), Err(H2Error::BodyTooLarge));
    let s5 = open_resp(&mut c, &mut out, connect_req, &r502).unwrap();
    c.feed_frame(&data_f(s5, false, &[b'a'; 20])).unwrap();
    assert_eq!(c.feed_frame(&data_f(s5, false, &[b'b'; 20])), Err(H2Error::BodyTooLarge));
    for (req, resp, body, end, want_err) in [
        (connect_req.as_slice(), r403.as_slice(), &[b'z'; 16][..], true, false),
        (connect_req, &r200, &[b't'; 100], false, false),
        (ext_connect_req, &r403, &[b'e'; 40], false, true),
        (ext_connect_req, &r200, &[b'w'; 100], false, false),
    ] {
        let sid = open_resp(&mut c, &mut out, req, resp).unwrap();
        let df = data_f(sid, end, body);
        if want_err {
            assert_eq!(c.feed_frame(&df), Err(H2Error::BodyTooLarge));
        } else {
            assert!(matches!(c.feed_frame(&df).unwrap().0, H2Event::Data { stream_id, end_stream, .. } if stream_id == sid && end_stream == end));
        }
    }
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
    let (mut conn, mut out) = (super::common::srv_cfg(super::common::h2_cfg().with_settings_ack_timeout_us(5_000)), Vec::new());
    conn.send_local_settings(&mut out).unwrap();
    conn.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 64 }], &mut out).unwrap();
    assert_eq!((conn.pending_settings_acks(), conn.next_timeout_us()), (2, None));
    conn.feed_frame(&set_ack_f()).unwrap();
    assert_eq!((conn.pending_settings_acks(), conn.next_timeout_us()), (1, None));
    out.clear();
    assert_eq!(
        (conn.poll_timers(1_000_000, &mut out).unwrap(), conn.next_timeout_us(), conn.poll_timers(1_004_999, &mut out).unwrap(), conn.poll_timers(1_005_000, &mut out)),
        (0, Some(1_005_000), 0, Err(H2Error::SettingsTimeout))
    );
    let req_blk = enc_headers(&get4(b"rst.example", b"/"), 0);
    for use_poll_timers in [false, true] {
        let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_max_rst_stream_per_conn(3).with_rst_stream_window_us(3_000_000));
        for i in 0..3u32 {
            open_and_rst(&mut srv, 2 * i + 1, &req_blk);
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
    let mut err_srv = super::common::srv_cfg(super::common::h2_cfg().with_max_concurrent_streams(1).with_max_rst_stream_per_conn(2).with_rst_stream_window_us(2_000_000));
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
    let (mut cli, mut out, tl) = (super::common::cli_cfg(super::common::h2_cfg().with_header_security(cap_cfg)), Vec::new(), H2Error::HeaderSecurity(SecureError::TooLarge));
    let bad_reqs: &[&[(&[u8], &[u8])]] = &[
        &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"x-a", b"1"), (b"x-b", b"2")],
        &get5(b"a.com", b"/", b"x-long-name", b"1"),
        &get5(b"a.com", b"/", b"x-a", b"0123456789abcdefg"),
        &get4(b"too-long-authority.example.com", b"/"),
    ];
    for r in bad_reqs {
        assert_eq!(cli.send_request(r, true, &mut out), Err(tl));
    }
    assert!(out.is_empty());
    let sid = cli.send_request(&post4(b"a.com", b"/"), false, &mut out).unwrap();
    let bad_tr: &[&[(&[u8], &[u8])]] = &[&[(b"x-a", b"1"), (b"x-b", b"2"), (b"x-c", b"3"), (b"x-d", b"4"), (b"x-e", b"5"), (b"x-f", b"6")], &[(b"x-long-name", b"1")], &[(b"x-a", b"0123456789abcdefg")]];
    for t in bad_tr {
        assert_eq!(cli.send_trailers(sid, t, &mut out), Err(tl));
    }
    assert!(cli.send_trailers(sid, &[(b"x-ok", b"val")], &mut out).is_ok());
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_header_security(cap_cfg));
    srv.feed_frame(&hdr_f(1, true, true, &enc_headers(&get4(b"a.com", b"/"), 0))).unwrap();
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
    let cfg = super::common::h2_cfg().with_settings_ack_timeout_us(5_000).with_keep_alive_interval_us(10_000).with_keep_alive_timeout_us(3_000).with_keep_alive_while_idle(true);
    let (mut c, mut out, ack) = (super::common::srv_cfg(cfg), Vec::new(), set_ack_f());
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
    let (Frame::Ping { ack: false, opaque_data }, _) = pf(&out) else { panic!("expected keep-alive PING") };
    assert_eq!((c.feed_frame(&ping_f(true, opaque_data)).unwrap(), c.next_timeout_us()), ((H2Event::Ping { ack: true, opaque_data }, 17), Some(22_000)));
    let mut c0 = super::common::srv_cfg(super::common::h2_cfg().with_keep_alive_interval_us(8_000).with_keep_alive_timeout_us(0).with_keep_alive_while_idle(true));
    c0.record_activity(1_000);
    out.clear();
    assert_eq!((c0.next_timeout_us(), c0.poll_timers(9_000, &mut out).unwrap(), c0.next_timeout_us()), (Some(9_000), 17, Some(17_000)));
}

#[test]
fn bad_settings_leave_zero_dirty_state_or_outbound_bytes() {
    let (mut cli, mut out) = (cli(), Vec::new());
    cli.send_request(&get4(b"ex.com", b"/"), false, &mut out).unwrap();
    assert_eq!(cli.feed_frame(&enc_raw_settings(&[(0x1, 1024), (0x3, 42), (0x5, 32_768), (0x2, 1)])), Err(H2Error::ProtocolError));
    assert_eq!((cli.remote_max_concurrent_streams(), cli.remote_max_frame_size(), cli.remote_header_table_size()), (None, 16_384, 4096));
    let mut srv = srv();
    srv.feed_frame(&enc_raw_settings(&[(0x8, 1), (0x9, 1)])).unwrap();
    assert_eq!(srv.feed_frame(&enc_raw_settings(&[(0x3, 77), (0x5, 24_576), (0x8, 0)])), Err(H2Error::ProtocolError));
    assert_eq!((srv.remote_max_concurrent_streams(), srv.remote_max_frame_size()), (None, 16_384));
    assert_eq!((srv.feed_frame(&enc_raw_settings(&[(0x3, 88), (0x9, 0)])), srv.remote_max_concurrent_streams()), (Err(H2Error::ProtocolError), None));
    let mut cli2 = self::cli();
    cli2.send_request(&post4(b"ex.com", b"/"), false, &mut out).unwrap();
    cli2.feed_frame(&wu_f(1, (1 << 31) - 1 - 65_535)).unwrap();
    assert_eq!(cli2.feed_frame(&enc_raw_settings(&[(0x3, 99), (0x5, 32_768), (0x4, 70_000)])), Err(H2Error::WindowOverflow));
    assert_eq!((cli2.remote_max_concurrent_streams(), cli2.remote_max_frame_size(), cli2.remote_initial_window_size()), (None, 16_384, 65_535));
    assert_sink_too_small(8, |s| srv.send_settings(&[Setting { id: SettingId::MaxFrameSize, value: 32_768 }], s));
    assert_eq!(srv.pending_settings_acks(), 0);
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
    let mut server = srv();
    open_stream(&mut server, 1, b"POST", b"/a", false);
    open_stream(&mut server, 3, b"POST", b"/b", false);
    assert!(matches!(server.feed_frame(&wu_f(3, i32::MAX as u32 - 65_535)).unwrap().0, H2Event::WindowUpdate { stream_id: 3, .. }));
    let (s1_b, s3_b, mcs_b, mfs_b, iws_b) =
        (server.stream_send_window(1).unwrap(), server.stream_send_window(3).unwrap(), server.remote_max_concurrent_streams(), server.remote_max_frame_size(), server.remote_initial_window_size());
    let bad_push = [0, 0, 18, 0x04, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 42, 0, 5, 0, 0, 0x80, 0, 0, 2, 0, 0, 0, 2];
    assert_eq!((server.feed_frame(&bad_push).unwrap_err(), server.remote_max_concurrent_streams(), server.remote_max_frame_size(), server.remote_initial_window_size()), (H2Error::ProtocolError, mcs_b, mfs_b, iws_b));
    let ovf = set_f(&[Setting { id: SettingId::MaxConcurrentStreams, value: 77 }, Setting { id: SettingId::InitialWindowSize, value: 65_536 }]);
    assert_eq!(
        (server.feed_frame(&ovf).unwrap_err(), server.remote_max_concurrent_streams(), server.remote_initial_window_size(), server.stream_send_window(1), server.stream_send_window(3)),
        (H2Error::WindowOverflow, mcs_b, iws_b, Some(s1_b), Some(s3_b))
    );
}

#[test]
fn local_settings_ack_is_atomic_on_recv_window_overflow() {
    let (mut server, mut out) = (srv(), Vec::new());
    open_stream(&mut server, 1, b"POST", b"/one", false);
    open_stream(&mut server, 3, b"POST", b"/two", false);
    server.send_window_update(3, (i32::MAX - 65_535) as u32, &mut out).unwrap();
    let (s1_b, s3_b) = (server.stream_recv_window(1).unwrap(), server.stream_recv_window(3).unwrap());
    out.clear();
    server.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 65_545 }, Setting { id: SettingId::InitialWindowSize, value: 65_535 }], &mut out).unwrap();
    assert_eq!((server.pending_settings_acks(), server.feed_frame(&set_ack_f()).unwrap_err()), (1, H2Error::WindowOverflow));
    assert_eq!((server.stream_recv_window(1), server.stream_recv_window(3), server.pending_settings_acks()), (Some(s1_b), Some(s3_b), 1));
}

#[test]
fn connect_rejects_trailing_headers_and_2xx_content_length_but_allows_non_2xx_body() {
    let (mut server, mut resp_out) = (srv(), Vec::new());
    let wire = hdr_f(1, false, true, &enc_headers(&[(b":method", b"CONNECT"), (b":authority", b"tunnel.example.com:443")], 0));
    assert!(matches!(server.feed_frame(&wire).unwrap().0, H2Event::RequestHeaders { stream_id: 1, .. }));
    assert_eq!(server.send_response(1, &[(b":status", b"200"), (b"content-length", b"0")], false, &mut resp_out), Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody)));
    server.send_response(1, STATUS_200, false, &mut resp_out).unwrap();
    assert_eq!(server.send_trailers(1, &[(b"x-trailer", b"1")], &mut resp_out), Err(H2Error::ProtocolError));
    let trailer_wire = hdr_f(1, true, true, &enc_headers(&[(b"x-client-trailer", b"nope")], 0));
    assert_eq!(server.feed_frame(&trailer_wire).unwrap_err(), H2Error::ProtocolError);
    let (mut server2, mut out2) = (srv(), Vec::new());
    server2.feed_frame(&wire).unwrap();
    server2.send_response(1, &[(b":status", b"403"), (b"content-length", b"6")], false, &mut out2).unwrap();
    server2.send_data(1, b"denied", true, &mut out2).unwrap();
    let (mut client, mut req_out) = (cli(), Vec::new());
    assert_eq!(client.send_request(&[(b":method", b"CONNECT"), (b":authority", b"tunnel.example.com:443")], false, &mut req_out).unwrap(), 1);
    assert!(matches!(client.feed_frame(&hdr_f(1, false, true, &enc_headers(STATUS_200, 0))).unwrap().0, H2Event::Response { stream_id: 1, .. }));
    assert_eq!(client.feed_frame(&trailer_wire).unwrap_err(), H2Error::ProtocolError);
}

#[test]
fn raw_header_fast_path_and_zero_copy_outbound_validation_parity() {
    use IndexingMode::*;
    let (mut s_fast, mut s_pad, mut w_fast, mut w_pad) = (srv(), srv(), Vec::new(), Vec::new());
    let block = enc_headers(&post5(b"api.example.com", b"/v1", b"content-length", b"5"), 0);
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
    let (mut client, mut out) = (cli(), Vec::new());
    assert_eq!(client.send_request(&get5(b"a.com", b"/", b"connection", b"keep-alive"), true, &mut out), Err(H2Error::ForbiddenHeader));
    assert!(out.is_empty());
    let bad_modes = [(b":method".as_slice(), b"GET".as_slice(), Indexed), (b":scheme", b"https", Indexed), (b":authority", b"a.com", Indexed), (b":path", b"/", Indexed), (b"X-Upper", b"1", WithoutIndexing)];
    assert_eq!((client.send_request_with_modes(&bad_modes, true, &mut out), out.is_empty()), (Err(H2Error::InvalidHeaderName), true));
}

#[test]
fn rapid_reset_token_bucket_long_lived_burst_evasion_and_zero_timestamp() {
    let blk = enc_headers(&get4(b"parity.test", b"/grpc"), 0);
    let mut long_conn = super::common::srv_cfg(super::common::h2_cfg().with_max_rst_stream_per_conn(4).with_rst_stream_window_us(4_000_000));
    for i in 0..20u32 {
        long_conn.record_activity((i as u64 + 1) * 1_000_000);
        open_and_rst(&mut long_conn, 2 * i + 1, &blk);
    }
    assert!(long_conn.rst_stream_count() <= 1);
    long_conn.record_activity(30_000_000);
    assert_eq!(long_conn.rst_stream_count(), 0);
    for (max_rst, win, t0, t1, extra_sid) in [(4, 4_000_000, Some(3_999_999u64), Some(4_000_001u64), 9u32), (2, 1_000_000, Some(60_000_000), Some(60_000_001), 5), (2, 1_000_000, Some(0), None, 5)] {
        let mut c = super::common::srv_cfg(super::common::h2_cfg().with_max_rst_stream_per_conn(max_rst).with_rst_stream_window_us(win));
        if let Some(t) = t0 {
            c.record_activity(t);
        }
        for i in 0..max_rst {
            open_and_rst(&mut c, 2 * i + 1, &blk);
        }
        assert_eq!(c.rst_stream_count(), max_rst);
        if let Some(t) = t1 {
            c.record_activity(t);
        }
        c.feed_frame(&hdr_f(extra_sid, false, true, &blk)).unwrap();
        assert_eq!(c.feed_frame(&rst_f(extra_sid)), Err(H2Error::RapidResetLimitExceeded));
    }
    let (mut no_refill, mut tout) = (super::common::srv_cfg(super::common::h2_cfg().with_max_rst_stream_per_conn(1).with_rst_stream_window_us(0)), Vec::new());
    no_refill.poll_timers(1_000_000, &mut tout).unwrap();
    open_and_rst(&mut no_refill, 1, &blk);
    no_refill.poll_timers(999_000_000, &mut tout).unwrap();
    assert_eq!(no_refill.rst_stream_count(), 1);
    no_refill.feed_frame(&hdr_f(3, false, true, &blk)).unwrap();
    assert_eq!(no_refill.feed_frame(&rst_f(3)), Err(H2Error::RapidResetLimitExceeded));
}

#[test]
fn goaway_aborted_streams_and_active_streams_iterator() {
    let (mut client, mut wire) = (super::common::cli(), Vec::new());
    let req = get4(b"retry.test", b"/item");
    assert_eq!((client.active_streams().len(), client.active_streams().next(), client.goaway_aborted_streams().is_empty()), (0, None, true));
    for i in 0..12u32 {
        assert_eq!(client.send_request(&req, i.is_multiple_of(2), &mut wire).unwrap(), 2 * i + 1);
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
    let (mut client, mut c2s, mut srv_hpack, mut pp_blk, mut pp2_blk, mut resp_blk) = (cli(), Vec::new(), HpackEncoder::default(), Vec::new(), Vec::new(), Vec::new());
    let req = get4(b"push.test", b"/");
    client.send_local_settings(&mut c2s).unwrap();
    assert_eq!(client.send_request(&req, true, &mut c2s).unwrap(), 1);
    srv_hpack.encode_into(&get5(b"push.test", b"/pushed.js", b"x-push-dyn", b"sync-alpha"), &mut pp_blk);
    assert_eq!(client.feed_frame(&pp_f(1, true, 2, &pp_blk)).unwrap().0, H2Event::PushPromiseCancelled { stream_id: 1, promised_stream_id: 2 });
    c2s.clear();
    client.send_rst_stream(2, ErrorCode::Cancel, &mut c2s).unwrap();
    assert!(matches!(pf(&c2s).0, Frame::RstStream { stream_id: 2, error_code: ErrorCode::Cancel }));
    srv_hpack.encode_into(&get5(b"push.test", b"/pushed.css", b"x-push-cont", b"sync-beta"), &mut pp2_blk);
    let mid = pp2_blk.len() / 2;
    assert_eq!(client.feed_frame(&pp_f(1, false, 4, &pp2_blk[..mid])).unwrap().0, H2Event::ContinuationPending { stream_id: 1 });
    assert_eq!(client.feed_frame(&cont_f(1, true, &pp2_blk[mid..])).unwrap().0, H2Event::PushPromiseCancelled { stream_id: 1, promised_stream_id: 4 });
    assert_eq!(client.feed_frame(&data_f(2, true, b"ignored-push-body")).unwrap().0, H2Event::Ignored { frame_type: FrameType::Data, stream_id: 2 });
    srv_hpack.encode_into(&[(b":status", b"200"), (b"x-push-dyn", b"sync-alpha"), (b"x-push-cont", b"sync-beta")], &mut resp_blk);
    let (H2Event::Response { stream_id: 1, head, end_stream: true }, _) = client.feed_frame(&hdr_f(1, true, true, &resp_blk)).unwrap() else { panic!("expected Response on stream 1") };
    assert!(head.status == 200 && has_hdr(client.header_scratch(), b"x-push-dyn", b"sync-alpha") && has_hdr(client.header_scratch(), b"x-push-cont", b"sync-beta"));
    assert_eq!(client.send_request(&req, false, &mut c2s).unwrap(), 3);
    assert_eq!(client.feed_frame(&pp_f(3, true, 4, &pp_blk)), Err(H2Error::ProtocolError));
    client.feed_frame(&set_ack_f()).unwrap();
    assert_eq!(client.feed_frame(&pp_f(3, true, 6, &pp_blk)), Err(H2Error::ProtocolError));
    let mut server = super::common::srv();
    server.feed_frame(&hdr_f(1, false, true, &enc_headers(&get4(b"parity.test", b"/"), 0))).unwrap();
    assert_eq!(server.feed_frame(&pp_f(1, true, 2, &pp_blk)), Err(H2Error::ProtocolError));
}

#[test]
fn sensitive_headers_upgraded_to_never_indexed() {
    use IndexingMode::*;
    let (mut client, mut server, mut c2s, mut s2c) = (cli(), srv(), Vec::new(), Vec::new());
    let req_modes: &[(&[u8], &[u8], IndexingMode)] = &[
        (b":method", b"GET", Indexed),
        (b":scheme", b"https", Indexed),
        (b":authority", b"sec.test", Indexed),
        (b":path", b"/secret", Indexed),
        (b"authorization", b"Bearer super-secret", WithoutIndexing),
        (b"cookie", b"sid=topsecret", WithoutIndexing),
        (b"proxy-authorization", b"Basic dXNlcjpwYXNz", WithoutIndexing),
        (b"x-normal", b"not-secret", WithoutIndexing),
    ];
    let check_ni = |sc: &HeaderBlockScratch, yes: &[&[u8]], no: &[&[u8]]| {
        for (name, _, ni) in sc.iter_with_never_indexed() {
            assert!(!yes.contains(&name) || ni);
            assert!(!no.contains(&name) || !ni);
        }
    };
    let s1 = client.send_request_with_modes(req_modes, true, &mut c2s).unwrap();
    server.feed_frame(&c2s).unwrap();
    check_ni(server.header_scratch(), &[b"authorization", b"cookie", b"proxy-authorization"], &[b"x-normal"]);
    let mut tight = [0u8; 160];
    let mut sink = SliceSink::new(&mut tight);
    assert_eq!(client.send_request_with_modes(req_modes, true, &mut sink).unwrap(), 3);
    server.feed_frame(sink.as_slice()).unwrap();
    check_ni(server.header_scratch(), &[b"authorization", b"cookie", b"proxy-authorization"], &[b"x-normal"]);
    server.send_response_with_modes(s1, &[(b":status", b"200", Indexed), (b"set-cookie", b"session=xyz; HttpOnly", WithoutIndexing), (b"x-trace", b"abc", WithoutIndexing)], true, &mut s2c).unwrap();
    client.feed_frame(&s2c).unwrap();
    check_ni(client.header_scratch(), &[b"set-cookie"], &[b"x-trace"]);
}

#[test]
fn pending_settings_acks_and_local_concurrent_stream_caps() {
    let (mut sc, mut out) = (srv(), Vec::new());
    for _ in 0..64 {
        sc.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 100 }], &mut out).unwrap();
    }
    let len_before = out.len();
    assert_eq!(sc.pending_settings_acks(), 64);
    assert_eq!(
        (sc.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 100 }], &mut out), sc.send_local_settings(&mut out), out.len()),
        (Err(H2Error::ControlFrameLimitExceeded), Err(H2Error::ControlFrameLimitExceeded), len_before)
    );
    sc.feed_frame(&set_ack_f()).unwrap();
    assert_eq!(sc.pending_settings_acks(), 63);
    sc.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 100 }], &mut out).unwrap();
    assert_eq!(sc.pending_settings_acks(), 64);
    let (mut bcli, mut w) = (super::common::cli_cfg(super::common::h2_cfg().with_max_local_concurrent_streams(4)), Vec::new());
    let simple_req = get4(b"cap.test", b"/");
    for _ in 0..4 {
        bcli.send_request(&simple_req, true, &mut w).unwrap();
    }
    assert_eq!(bcli.send_request(&simple_req, true, &mut w), Err(H2Error::MaxConcurrentStreamsExceeded));
    bcli.feed_frame(&set_f(&[Setting { id: SettingId::MaxConcurrentStreams, value: u32::MAX }])).unwrap();
    assert_eq!(bcli.send_request(&simple_req, true, &mut w), Err(H2Error::MaxConcurrentStreamsExceeded));
}

#[test]
fn cross_crate_h3_api_symmetry_aliases() {
    assert_eq!(
        (H2Error::ProtocolError.h2_error_code(), H2FrameHeader { length: 0, frame_type: FrameType::Settings, flags: FrameFlags::ACK, stream_id: 0 }.is_ack(), H2SettingsIter::new(&[]).count()),
        (H2Error::ProtocolError.error_code(), true, 0)
    );
    let (mut cli, mut out) = (super::common::cli_cfg(super::common::h2_cfg().with_enable_connect_protocol(true).with_no_rfc7540_priorities(true)), Vec::new());
    assert!(!cli.peer_settings_received());
    use SettingId::*;
    let settings = [(HeaderTableSize, 2048), (MaxConcurrentStreams, 64), (InitialWindowSize, 131_072), (MaxFrameSize, 32_768), (MaxHeaderListSize, 16_384), (EnableConnectProtocol, 1), (NoRfc7540Priorities, 1)]
        .map(|(id, value)| Setting { id, value });
    cli.feed_frame(&set_f(&settings)).unwrap();
    assert_eq!(
        (cli.peer_settings_received(), cli.peer_initial_window_size(), cli.peer_max_frame_size(), cli.peer_max_header_list_size(), cli.peer_max_concurrent_streams(), cli.peer_header_table_size()),
        (cli.remote_settings_received(), cli.remote_initial_window_size(), cli.remote_max_frame_size(), cli.remote_max_header_list_size(), cli.remote_max_concurrent_streams(), cli.remote_header_table_size())
    );
    assert_eq!((cli.remote_enable_connect_protocol(), cli.remote_no_rfc7540_priorities()), (cli.peer_enable_connect_protocol(), cli.peer_no_rfc7540_priorities()));
    assert!(cli.peer_settings_received() && cli.remote_enable_connect_protocol() && cli.remote_no_rfc7540_priorities());
    let sid = cli.send_request(&post4(b"sym.test", b"/"), false, &mut out).unwrap();
    assert!(
        cli.has_active_stream(sid)
            && cli.encode_priority_update(sid, b"u=1, i", &mut out).unwrap() > 0
            && cli.encode_data(sid, b"hi", false, &mut out).unwrap() > 0
            && cli.encode_trailers(sid, &[(b"x-checksum", b"ok")], &mut out).unwrap() > 0
            && cli.encode_goaway(0, ErrorCode::NoError, b"", &mut out).unwrap() > 0
    );
    cli.feed_frame(&goaway_f(sid)).unwrap();
    assert_eq!((cli.local_goaway_id(), cli.remote_goaway_id(), cli.peer_goaway_last_stream_id(), cli.peer_goaway_id()), (Some(0), Some(sid), Some(sid), Some(sid)));
    assert_eq!(cli.hpack().dynamic_table().max_size(), DEFAULT_HEADER_TABLE_SIZE);
    assert!(srv().encode_origin(&[b"https://sym.test"], &mut Vec::new()).unwrap() > 0);
}

#[test]
fn public_types_implement_debug_and_hash() {
    fn assert_debug<T: Debug>() {}
    fn assert_hash<T: Hash>() {}
    assert_debug::<(ErrorScope, StreamErrorContext, ErrorCode, H2Error, FrameType, FrameFlags, FrameHeader, PrioritySpec, SettingId, Setting)>();
    assert_debug::<(SettingsIter<'_>, OriginIter<'_>, Frame<'_>, DynamicTable, HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, PriorityScheduler, CleartextProtocol)>();
    assert_debug::<(H2Role, H2Config, StreamState, ActiveStreams<'_>, H2Event<'_>, FeedError, FeedOutcome<'_>, H2Connection)>();
    assert_hash::<(ErrorScope, StreamErrorContext, ErrorCode, H2Error, FrameType, FrameFlags, FrameHeader, PrioritySpec, SettingId, Setting)>();
    assert_hash::<(Frame<'_>, CleartextProtocol, H2Role, StreamState, FeedError)>();
    assert_eq!(format!("{FrameFlags:?}"), "FrameFlags");
}

#[test]
fn feed_error_and_frame_hash_distinctness() {
    let (mut feed_errs, mut bad_conn, mut out) = (HashSet::new(), srv(), Vec::new());
    let e1 = bad_conn.feed_frame_into(&[0, 0, 8, 6, 0, 0, 0, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8], &mut out).unwrap_err();
    assert_eq!(e1.error, H2Error::InvalidStreamId);
    let (mut ok_conn, ping_wire, mut tiny) = (srv(), ping_f(false, *b"12345678"), [0u8; 1]);
    let e2 = ok_conn.feed_frame_into(&ping_wire, &mut SliceSink::new(&mut tiny)).unwrap_err();
    assert_eq!(e2.error, H2Error::BufferTooSmall);
    feed_errs.extend([e1, e2]);
    let frames: HashSet<_> = [Frame::Ping { ack: false, opaque_data: *b"12345678" }, Frame::Settings { ack: true, payload: &[] }].into_iter().collect();
    assert_eq!((feed_errs.len(), frames.len()), (2, 2));
}

#[test]
fn inbound_2xx_connect_cl_outbound_secure_config_and_bdp_clamp() {
    let (mut client, mut out) = (cli(), Vec::new());
    let sid = client.send_request(&[(b":method", b"CONNECT"), (b":authority", b"proxy.example:443")], false, &mut out).unwrap();
    let resp_blk = enc_headers(&[(b":status", b"200"), (b"content-length", b"0")], 0);
    assert_eq!(client.feed_frame(&hdr_f(sid, false, true, &resp_blk)), Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody)));

    let strict_sec = SecureConfig::new().with_allow_any_method(false).with_require_authority_or_host(true);
    let mut c2 = super::common::cli_cfg(super::common::h2_cfg().with_header_security(strict_sec));
    out.clear();
    assert_eq!(c2.send_request(&[(b":method", b"CUSTOMM"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")], true, &mut out), Err(H2Error::HeaderSecurity(SecureError::UnknownMethod)));
    assert_eq!(c2.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")], true, &mut out), Err(H2Error::HeaderSecurity(SecureError::MissingHost)));
    assert!(c2.send_request(&get4(b"example.com", b"/"), true, &mut out).is_ok());

    let mut s = super::common::srv_cfg(super::common::h2_cfg().with_initial_connection_window_size(128 * 1024));
    s.replenish_recv_window(0, MAX_WINDOW_SIZE - 128 * 1024 - 16).unwrap();
    out.clear();
    s.set_conn_recv_window_target(MAX_WINDOW_SIZE, &mut out).unwrap();
    assert!(s.conn_recv_window() <= MAX_WINDOW_SIZE as i64);
}

#[test]
fn decoupled_encoder_header_table_size_and_ignored_data_conn_window_replenish() {
    let mut conn = super::common::srv_cfg(super::common::h2_cfg().with_header_table_size(16_384).with_encoder_header_table_size(Some(512)));
    assert_eq!(conn.remote_header_table_size(), 512);
    conn.feed_frame(&set_f(&[Setting { id: SettingId::HeaderTableSize, value: 8_192 }])).unwrap();
    assert_eq!(conn.remote_header_table_size(), 512);

    let (mut server, mut out) = (srv(), Vec::new());
    server.feed_frame_into(&req_frame(1, b"POST", b"/up", false), &mut out).unwrap();
    server.send_rst_stream(1, ErrorCode::Cancel, &mut out).unwrap();
    out.clear();
    let data_wire = data_f(1, false, &[0xABu8; 1024]);
    let outcome = server.feed_frame_into(&data_wire, &mut out).unwrap();
    assert_eq!(
        (outcome.event, outcome.written, server.conn_recv_window(), pf(&out).0),
        (H2Event::Ignored { frame_type: FrameType::Data, stream_id: 1 }, 13, DEFAULT_INITIAL_WINDOW_SIZE as i64, Frame::WindowUpdate { stream_id: 0, increment: 1024 })
    );
}

#[test]
fn automatic_bdp_window_scaling_in_feed_frame_into() {
    let (mut server, mut out) = (super::common::srv_cfg(super::common::h2_cfg().with_initial_connection_window_size(65_535).with_bdp_max_window_size(1_048_576)), Vec::new());
    server.record_activity(1_000);
    server.feed_frame_into(&req_frame(1, b"POST", b"/bdp", false), &mut out).unwrap();

    out.clear();
    let data_wire = data_f(1, false, &vec![b'd'; 15_000]);
    let o1 = server.feed_frame_into(&data_wire, &mut out).unwrap();
    assert!(matches!(o1.event, H2Event::Data { stream_id: 1, .. }) && o1.written == 17);
    let Frame::Ping { ack: false, opaque_data } = pf(&out).0 else { panic!("expected BDP PING probe") };
    for _ in 0..3 {
        out.clear();
        assert_eq!(server.feed_frame_into(&data_wire, &mut out).unwrap().written, 0);
    }
    server.record_activity(21_000);
    out.clear();
    let ack_wire = ping_f(true, opaque_data);
    let o_ack = server.feed_frame_into(&ack_wire, &mut out).unwrap();
    assert!(matches!(o_ack.event, H2Event::Ping { ack: true, .. }) && o_ack.written >= 13 && server.config().initial_connection_window_size > 65_535);
    assert_eq!(server.last_rtt_us(), Some(20_000));
}

#[test]
fn feed_frame_into_preserves_errors_and_queues_replies_on_bounded_sink() {
    let ok_hdr = hdr_f(1, true, true, &enc_headers(&get4(b"example.com", b"/ok"), 0));
    let bad_hdr = hdr_f(3, true, true, &enc_headers(&get5(b"example.com", b"/bad", b"connection", b"keep-alive"), 0));
    let bad_wu = [0u8, 0, 4, 0x8, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    type SinkErrCase<'a> = (&'a [u8], H2Error, ErrorScope, usize, Frame<'a>);
    let cases: &[SinkErrCase<'_>] = &[
        (&bad_hdr, H2Error::ForbiddenHeader, ErrorScope::Stream, 13, Frame::RstStream { stream_id: 3, error_code: ErrorCode::ProtocolError }),
        (&bad_wu, H2Error::ProtocolError, ErrorScope::Connection, 17, Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::ProtocolError, debug_data: &[] }),
    ];

    for use_drain in [false, true] {
        for &(wire, want_err, want_scope, want_len, want_frame) in cases {
            let (mut server, mut out) = (srv(), Vec::new());
            server.feed_frame_into(&ok_hdr, &mut out).unwrap();

            let mut small = [0u8; 8];
            let mut small_sink = SliceSink::new(&mut small);
            let fe = server.feed_frame_into(wire, &mut small_sink).unwrap_err();
            assert_eq!(
                (fe.error, fe.error.scope(), fe.written, small_sink.len(), fe.error.is_stream_error(), fe.error.is_connection_error()),
                (want_err, want_scope, 0, 0, want_scope == ErrorScope::Stream, want_scope == ErrorScope::Connection)
            );

            if use_drain {
                assert_sink_too_small(4, |s| server.drain_pending_into(s));
                out.clear();
                assert_eq!((server.drain_pending_into(&mut out), pf(&out).0), (Ok(want_len), want_frame));
                assert_eq!(server.drain_pending_into(&mut out), Ok(0));
            } else {
                let mut exact = vec![0u8; want_len];
                let mut flush = SliceSink::new(&mut exact);
                let flushed = server.feed_frame_into(&[], &mut flush).unwrap_err();
                assert_eq!((flushed.error, flushed.consumed, flushed.written, pf(flush.as_slice()).0), (H2Error::Incomplete, 0, want_len, want_frame));
            }
        }
    }
}

#[test]
fn h2_error_hash_and_event_helpers() {
    let (mut errs, mut ctxs, mut conn) = (HashSet::new(), HashSet::new(), srv());
    errs.insert(H2Error::ProtocolError);
    errs.insert(H2Error::HeaderSecurity(SecureError::UnexpectedBody));
    ctxs.insert(StreamErrorContext { stream_id: 1, error_code: ErrorCode::Cancel, error: H2Error::StreamClosed });
    let req = hdr_f(1, true, true, &enc_headers(&get4(b"ex.com", b"/"), 0));
    let (ev, _) = conn.feed_frame(&req).unwrap();
    let ping = H2Event::Ping { ack: false, opaque_data: [0; 8] };
    assert_eq!((errs.len(), ctxs.len(), ev.stream_id(), ev.is_end_stream(), ping.stream_id(), ping.is_end_stream()), (2, 1, Some(1), true, None, false));
}

#[test]
fn per_stream_recv_window_grow_and_shrink_absorption() {
    let (mut srv, mut out) = setup_recv_window_srv();
    assert_eq!((srv.stream_recv_window_target(1), srv.stream_recv_window_target(3), srv.stream_recv_window_target(5)), (Some(DEFAULT_INITIAL_WINDOW_SIZE), Some(DEFAULT_INITIAL_WINDOW_SIZE), None));
    assert_eq!((srv.set_stream_recv_window_size(0, 100_000, &mut out), srv.set_stream_recv_window_size(5, 100_000, &mut out)), (Err(H2Error::ProtocolError), Err(H2Error::ProtocolError)));

    assert_sink_too_small(8, |s| srv.set_stream_recv_window_size(1, 512 * 1024, s));
    assert_eq!((srv.stream_recv_window(1), srv.stream_recv_window_target(1)), (Some(DEFAULT_INITIAL_WINDOW_SIZE as i64), Some(DEFAULT_INITIAL_WINDOW_SIZE)));

    out.clear();
    assert_eq!(srv.set_stream_recv_window_size(1, 512 * 1024, &mut out).unwrap(), 13);
    assert_eq!(collect_frames(&out), vec![Frame::WindowUpdate { stream_id: 1, increment: 512 * 1024 - DEFAULT_INITIAL_WINDOW_SIZE }]);
    assert_eq!((srv.stream_recv_window(1), srv.stream_recv_window(3), srv.config().initial_window_size), (Some(512 * 1024), Some(DEFAULT_INITIAL_WINDOW_SIZE as i64), DEFAULT_INITIAL_WINDOW_SIZE));

    out.clear();
    assert_eq!((srv.set_stream_recv_window_size(3, 4_096, &mut out).unwrap(), out.is_empty(), srv.stream_recv_window_target(3)), (0, true, Some(4_096)));

    drain_stream3_shrink(&mut srv, &mut out, true);
    assert_eq!(srv.stream_recv_window(3), Some(4_096));
}

fn drain_stream3_shrink(srv: &mut H2Connection, out: &mut Vec<u8>, check_no_wu: bool) {
    for (b, n) in [(b'a', 16_384), (b'a', 16_384), (b'a', 16_384), (b'b', (DEFAULT_INITIAL_WINDOW_SIZE - 4_096 - 3 * 16_384) as usize)] {
        feed_and_release(srv, 3, b, n, out);
        assert!(!check_no_wu || !collect_frames(out).iter().any(|f| matches!(f, Frame::WindowUpdate { stream_id: 3, .. })));
    }
}

#[test]
fn per_stream_recv_window_coalescing_settings_and_cleanup() {
    let (mut srv, mut out) = setup_recv_window_srv();
    srv.set_stream_recv_window_size(1, 512 * 1024, &mut out).unwrap();
    srv.set_stream_recv_window_size(3, 4_096, &mut out).unwrap();
    drain_stream3_shrink(&mut srv, &mut out, false);

    feed_and_release(&mut srv, 3, b'c', 2_000, &mut out);
    assert!(!collect_frames(&out).iter().any(|f| matches!(f, Frame::WindowUpdate { stream_id: 3, .. })));
    feed_and_release(&mut srv, 3, b'd', 48, &mut out);
    assert!(collect_frames(&out).contains(&Frame::WindowUpdate { stream_id: 3, increment: 2_048 }) && srv.stream_recv_window(3) == Some(4_096));

    feed_and_release(&mut srv, 1, b'x', 16_384, &mut out);
    assert!(!collect_frames(&out).iter().any(|f| matches!(f, Frame::WindowUpdate { stream_id: 1, .. })));
    feed_and_release(&mut srv, 1, b'y', 16_384, &mut out);
    assert!(collect_frames(&out).contains(&Frame::WindowUpdate { stream_id: 1, increment: 32_768 }) && srv.stream_recv_window(1) == Some(512 * 1024));

    out.clear();
    srv.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: DEFAULT_INITIAL_WINDOW_SIZE + 1_000 }], &mut out).unwrap();
    srv.feed_frame(&set_ack_f()).unwrap();
    assert_eq!((srv.stream_recv_window_target(3), srv.stream_recv_window(3)), (Some(4_096), Some(5_096)));

    srv.feed_frame(&data_f(3, true, &[])).unwrap();
    srv.send_response(3, STATUS_200, true, &mut out).unwrap();
    assert_eq!((srv.stream_recv_window_target(3), srv.set_stream_recv_window_size(3, 8_192, &mut out)), (None, Err(H2Error::StreamClosed)));

    out.clear();
    srv.set_stream_recv_window_size(1, u32::MAX, &mut out).unwrap();
    assert_eq!((srv.stream_recv_window_target(1), srv.stream_recv_window(1)), (Some(MAX_WINDOW_SIZE), Some(MAX_WINDOW_SIZE as i64)));
}

#[test]
fn keep_alive_while_idle_gates_probing_and_decouples_settings_timeout() {
    let cfg = super::common::h2_cfg().with_settings_ack_timeout_us(5_000).with_keep_alive_interval_us(10_000).with_keep_alive_timeout_us(3_000);
    assert!(!cfg.keep_alive_while_idle);
    let (mut srv, mut out) = (super::common::srv_cfg(cfg), Vec::new());

    srv.send_local_settings(&mut out).unwrap();
    srv.record_activity(1_000);
    assert_eq!((srv.next_timeout_us(), srv.poll_timers(5_999, &mut out), srv.poll_timers(6_000, &mut out)), (Some(6_000), Ok(0), Err(H2Error::SettingsTimeout)));

    srv.feed_frame(&set_ack_f()).unwrap();
    out.clear();
    assert_eq!((srv.next_timeout_us(), srv.poll_timers(50_000, &mut out), out.is_empty(), srv.next_timeout_us()), (None, Ok(0), true, None));

    srv.feed_frame(&req_frame(1, b"GET", b"/active", false)).unwrap();
    assert_eq!((srv.active_stream_count(), srv.next_timeout_us(), srv.poll_timers(59_999, &mut out), srv.poll_timers(60_000, &mut out)), (1, Some(60_000), Ok(0), Ok(17)));
    let Frame::Ping { ack: false, opaque_data } = pf(&out).0 else { panic!("expected keep-alive PING") };
    assert_eq!(srv.next_timeout_us(), Some(63_000));

    srv.feed_frame(&rst_f(1)).unwrap();
    assert_eq!((srv.active_stream_count(), srv.next_timeout_us(), srv.poll_timers(62_999, &mut out)), (0, Some(63_000), Ok(0)));

    srv.feed_frame(&ping_f(true, opaque_data)).unwrap();
    out.clear();
    assert_eq!((srv.next_timeout_us(), srv.poll_timers(120_000, &mut out), out.is_empty()), (None, Ok(0), true));
}

#[test]
fn automated_phase2_goaway_via_ping_ack() {
    let (mut srv, mut out) = (super::common::srv_cfg(super::common::h2_cfg().with_graceful_shutdown_timeout_us(50_000)), Vec::new());
    srv.record_activity(1_000);
    srv.feed_frame(&req_frame(1, b"GET", b"/1", false)).unwrap();
    srv.begin_graceful_shutdown(*b"shut0001", &mut out).unwrap();
    assert_eq!((srv.next_timeout_us(), srv.is_drained()), (Some(51_000), false));
    srv.feed_frame(&req_frame(3, b"GET", b"/3", true)).unwrap();

    out.clear();
    let other_ack = ping_f(true, *b"other999");
    let o1 = srv.feed_frame_into(&other_ack, &mut out).unwrap();
    assert_eq!((o1.event, o1.written, srv.local_goaway_last_stream_id()), (H2Event::Ping { ack: true, opaque_data: *b"other999" }, 0, Some(0x7FFF_FFFF)));

    let match_ack = ping_f(true, *b"shut0001");
    let fe = srv.feed_frame_into(&match_ack, &mut SliceSink::new(&mut [0u8; 8])).unwrap_err();
    assert_eq!((fe.error, fe.consumed, fe.written), (H2Error::BufferTooSmall, 0, 0));

    out.clear();
    assert_eq!(srv.feed_frame_into(&match_ack, &mut out).unwrap().written, 17);
    assert_eq!(collect_frames(&out), vec![Frame::GoAway { last_stream_id: 3, error_code: ErrorCode::NoError, debug_data: &[] }]);
    assert_eq!((srv.local_goaway_last_stream_id(), srv.next_timeout_us(), srv.is_drained()), (Some(3), None, false));
    assert_eq!(srv.feed_frame(&req_frame(5, b"GET", b"/5", true)), Err(H2Error::RefusedStream));
    srv.feed_frame(&rst_f(1)).unwrap();
    srv.send_response(3, STATUS_200, true, &mut out).unwrap();
    assert!(srv.is_drained());
}

#[test]
fn automated_phase2_goaway_via_fallback_timeout() {
    let (mut srv, mut out) = (super::common::srv_cfg(super::common::h2_cfg().with_graceful_shutdown_timeout_us(20_000)), Vec::new());
    srv.feed_frame(&req_frame(1, b"GET", b"/a", true)).unwrap();
    srv.send_response(1, STATUS_200, true, &mut out).unwrap();
    assert_eq!(srv.active_stream_count(), 0);

    out.clear();
    srv.begin_graceful_shutdown(*b"shut0002", &mut out).unwrap();
    out.clear();
    assert_eq!((srv.is_drained(), srv.poll_timers(10_000, &mut out), srv.next_timeout_us(), srv.poll_timers(29_999, &mut out)), (false, Ok(0), Some(30_000), Ok(0)));

    assert_sink_too_small(8, |s| srv.poll_timers(30_000, s));
    assert_eq!(srv.next_timeout_us(), Some(30_000));
    out.clear();
    assert_eq!(srv.poll_timers(30_000, &mut out), Ok(17));
    assert_eq!((collect_frames(&out), srv.next_timeout_us(), srv.is_drained()), (vec![Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::NoError, debug_data: &[] }], None, true));
}

#[test]
fn outbound_validation_delegation_parity_edge_cases() {
    let mut cli = super::common::cli_cfg(super::common::h2_cfg().with_header_security(SecureConfig::new().with_require_authority_or_host(true)));
    let (mut srv, mut wire) = (super::common::srv_cfg(super::common::h2_cfg().with_enable_connect_protocol(true)), Vec::new());
    srv.send_local_settings(&mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();
    wire.clear();

    assert_eq!(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/no-host")], true, &mut wire), Err(H2Error::HeaderSecurity(SecureError::MissingHost)));
    assert!(wire.is_empty());

    assert_eq!(send_req_feed(&mut cli, &mut srv, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/with-host"), (b"host", b"api.example.test")], true), 1);

    assert_eq!(
        cli.send_request(&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example.test"), (b":path", b"/chat"), (b"content-length", b"0")], false, &mut wire),
        Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody))
    );
    let ext_modes =
        [(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example.test"), (b":path", b"/chat")].map(|(k, v)| (k, v, IndexingMode::Indexed));
    assert_eq!(cli.send_request_with_modes(&ext_modes, false, &mut wire).unwrap(), 3);
    srv.feed_frame(&wire).unwrap();
    wire.clear();

    assert_eq!(srv.send_response(3, &[(b":status", b"200"), (b"content-length", b"10")], false, &mut wire), Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody)));
    assert!(srv.send_response(3, STATUS_200, false, &mut wire).is_ok());

    wire.clear();
    assert_eq!(srv.send_trailers(1, &[(b"host", b"api.example.test")], &mut wire), Err(H2Error::ForbiddenHeader));
    srv.send_response(1, STATUS_200, false, &mut wire).unwrap();
    wire.clear();
    assert!(srv.send_trailers(1, &[(b"grpc-status", b"0")], &mut wire).is_ok());
}

#[test]
fn set_stream_recv_window_size_handles_negative_windows() {
    let (mut srv, mut out) = (super::common::srv_cfg(super::common::h2_cfg().with_initial_window_size(65_535)), Vec::new());
    srv.feed_frame(&req_frame(1, b"POST", b"/neg", false)).unwrap();
    send_iws(&mut srv, 10_000, &mut out);
    srv.feed_frame(&data_f(1, false, &[b'a'; 16_384])).unwrap();
    srv.feed_frame(&data_f(1, false, &[b'b'; 3_616])).unwrap();
    assert_eq!(srv.stream_recv_window(1), Some(45_535));
    srv.feed_frame(&set_ack_f()).unwrap();
    assert_eq!(srv.stream_recv_window(1), Some(-10_000));

    out.clear();
    assert!(srv.set_stream_recv_window_size(1, 32_768, &mut out).unwrap() > 0);
    assert_eq!((collect_frames(&out), srv.stream_recv_window(1)), (vec![Frame::WindowUpdate { stream_id: 1, increment: 22_768 }], Some(12_768)));

    srv.feed_frame(&req_frame(3, b"POST", b"/neg-max", false)).unwrap();
    out.clear();
    send_iws(&mut srv, 0, &mut out);
    srv.feed_frame(&data_f(3, false, &[b'c'; 5_000])).unwrap();
    srv.feed_frame(&set_ack_f()).unwrap();
    assert_eq!(srv.stream_recv_window(3), Some(-5_000));
    out.clear();
    assert!(srv.set_stream_recv_window_size(3, MAX_WINDOW_SIZE, &mut out).unwrap() > 0);
    assert_eq!((collect_frames(&out), srv.stream_recv_window(3)), (vec![Frame::WindowUpdate { stream_id: 3, increment: MAX_WINDOW_SIZE }], Some((MAX_WINDOW_SIZE as i64) - 5_000)));
}

#[test]
fn set_stream_recv_window_size_reserves_pending_settings_headroom() {
    let open_srv = |iws, path| {
        let mut s = super::common::srv_cfg(super::common::h2_cfg().with_initial_window_size(iws));
        s.feed_frame(&req_frame(1, b"POST", path, false)).unwrap();
        s
    };
    let (mut out, mut srv2) = (Vec::new(), open_srv(65_535, b"/pending"));
    send_iws(&mut srv2, 1_000_000, &mut out);
    out.clear();
    assert!(srv2.set_stream_recv_window_size(1, MAX_WINDOW_SIZE, &mut out).unwrap() > 0);
    let expected_inc = MAX_WINDOW_SIZE - 1_000_000;
    assert_eq!((collect_frames(&out), srv2.stream_recv_window(1)), (vec![Frame::WindowUpdate { stream_id: 1, increment: expected_inc }], Some((65_535 + expected_inc) as i64)));
    assert_eq!((srv2.feed_frame(&set_ack_f()).unwrap().0, srv2.stream_recv_window(1)), (H2Event::Settings { ack: true }, Some(MAX_WINDOW_SIZE as i64)));

    let mut srv3 = open_srv(65_535, b"/multi-pending");
    send_iws(&mut srv3, 2_000_000, &mut out);
    send_iws(&mut srv3, 500_000, &mut out);
    out.clear();
    srv3.set_stream_recv_window_size(1, MAX_WINDOW_SIZE, &mut out).unwrap();
    assert_eq!(collect_frames(&out), vec![Frame::WindowUpdate { stream_id: 1, increment: MAX_WINDOW_SIZE - 2_000_000 }]);
    srv3.feed_frame(&set_ack_f()).unwrap();
    assert_eq!(srv3.stream_recv_window(1), Some(MAX_WINDOW_SIZE as i64));
    srv3.feed_frame(&set_ack_f()).unwrap();
    assert_eq!(srv3.stream_recv_window(1), Some((MAX_WINDOW_SIZE - 1_500_000) as i64));

    let mut srv4 = open_srv(MAX_WINDOW_SIZE, b"/max");
    out.clear();
    assert_eq!((srv4.set_stream_recv_window_size(1, MAX_WINDOW_SIZE, &mut out).unwrap(), out.is_empty(), srv4.stream_recv_window(1)), (0, true, Some(MAX_WINDOW_SIZE as i64)));
}

#[test]
fn single_pass_outbound_validation_edge_cases() {
    let (mut cli, mut srv, mut wire) = (cli(), super::common::srv_cfg(super::common::h2_cfg().with_enable_connect_protocol(true)), Vec::new());
    let req1: &[(&[u8], &[u8])] =
        &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v2/search?q=hello&page=1"), (b"host", b"api.example.com"), (b"te", b"trailers"), (b"x-req-id-2", b"req-98765")];
    let sid1 = send_req_feed(&mut cli, &mut srv, req1, true);
    let sid2 = send_req_feed(&mut cli, &mut srv, &[(b":method", b"CONNECT"), (b":authority", b"tunnel.example.com:443")], false);
    assert_eq!((sid1, sid2), (1, 3));
    assert_eq!(cli.send_request(&get5(b"api.example.com", b"/", b"te", b"gzip"), true, &mut wire), Err(H2Error::ForbiddenHeader));
    assert_eq!(cli.send_request(&get5(b"api.example.com", b"/", b"X-Bad", b"1"), true, &mut wire), Err(H2Error::InvalidHeaderName));
    assert!(wire.is_empty());

    srv.send_response(sid1, &[(b":status", b"200"), (b"x-trace-2", b"ok"), (b"content-length", b"0")], true, &mut wire).unwrap();
    assert!(matches!(cli.feed_frame(&wire).unwrap().0, H2Event::Response { stream_id, .. } if stream_id == sid1));
}

#[test]
fn outbound_max_value_enforced_on_path_and_status_pseudos() {
    let mut cli = super::common::cli_cfg(super::common::h2_cfg().with_header_security(SecureConfig::new().with_max_target(64).with_max_value(12)));
    let mut wire = b"pre".to_vec();
    assert_eq!(cli.send_request(&get4(b"ex.com", b"/0123456789abcdef"), true, &mut wire), Err(H2Error::HeaderSecurity(SecureError::TooLarge)));
    assert_eq!((wire.as_slice(), cli.active_stream_count()), (b"pre".as_slice(), 0));
    wire.clear();
    assert_eq!(cli.send_request(&get4(b"ex.com", b"/0123456789a"), true, &mut wire).unwrap(), 1);
    assert!(!wire.is_empty());

    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_header_security(SecureConfig::new().with_max_value(2).with_allow_any_method(true)));
    let req = hdr_f(1, true, true, &enc_headers(&[(b":method", b"GO"), (b":scheme", b"ws"), (b":authority", b"a"), (b":path", b"/")], 0));
    assert!(matches!(srv.feed_frame(&req).unwrap().0, H2Event::RequestHeaders { stream_id: 1, .. }));
    let mut resp_wire = b"keep".to_vec();
    assert_eq!(srv.send_response(1, STATUS_200, true, &mut resp_wire), Err(H2Error::HeaderSecurity(SecureError::TooLarge)));
    assert_eq!((resp_wire.as_slice(), srv.stream_state(1)), (b"keep".as_slice(), StreamState::HalfClosedRemote));
}

#[test]
fn h2_config_hash_and_strict_authority_enforcement() {
    assert_eq!(super::common::hash_of(&super::common::h2_cfg()), super::common::hash_of(&super::common::h2_cfg()));
    assert_ne!(super::common::hash_of(&super::common::h2_cfg()), super::common::hash_of(&H2Config::strict()));
    assert!(!super::common::h2_cfg().header_security.require_authority_or_host);
    assert!(H2Config::strict().header_security.require_authority_or_host);

    let mut strict_srv = super::common::srv_cfg(H2Config::strict().with_require_preface(false));
    let no_auth = hdr_f(1, true, true, &enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")], 0));
    assert_eq!(strict_srv.feed_frame(&no_auth), Err(H2Error::HeaderSecurity(SecureError::MissingHost)));
}

#[test]
fn hpack_encoder_into_sink_and_transactional_rollback() {
    let mut bvs_buf = Vec::new();
    let mut bvs = BoundedVecSink::new(&mut bvs_buf, 16);
    bvs.try_extend_from_slice(b"h2").unwrap();
    assert_eq!(bvs.as_slice(), b"h2");

    let (mut enc_vec, mut enc_sink, mut out_vec, mut out_sink) = (HpackEncoder::new(4096), HpackEncoder::new(4096), Vec::new(), Vec::new());
    let headers: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":path", b"/items"), (b"x-custom", b"alpha-beta-gamma")];
    enc_vec.encode_into(headers, &mut out_vec);
    enc_sink.encode_into_sink(headers, &mut out_sink).unwrap();
    assert_eq!(out_vec, out_sink);

    let mut buf = [0u8; 256];
    let mut slice_sink = SliceSink::new(&mut buf);
    enc_sink.encode_header_with_mode_into_sink(b"x-mode", b"val", IndexingMode::WithoutIndexing, &mut slice_sink).unwrap();
    enc_sink.encode_never_indexed_into_sink(b"authorization", b"Bearer secret", &mut slice_sink).unwrap();
    let (mut dec, mut scratch) = (HpackDecoder::new(4096), HeaderBlockScratch::new());
    dec_into(&mut dec, slice_sink.as_slice(), &mut scratch);
    assert_scratch_eq(&scratch, &[(b"x-mode", b"val"), (b"authorization", b"Bearer secret")]);

    let mut tx_enc = HpackEncoder::new(4096);
    tx_enc.set_max_table_size(2048);
    let tx_hdrs = [(b"x-tx-1".as_slice(), b"value-one".as_slice(), IndexingMode::Indexed), (b"x-tx-2", b"value-two", IndexingMode::Indexed)];
    let (mut tiny_buf, mut full_buf) = (Vec::new(), Vec::new());
    let mut tiny = BoundedVecSink::new(&mut tiny_buf, 6);
    tiny.try_extend_from_slice(b"PRE").unwrap();
    let err = tx_enc.encode_headers_with_modes_into_sink(&tx_hdrs, &mut tiny).unwrap_err();
    assert_eq!((err, tiny.as_slice(), tx_enc.dynamic_table().len(), tx_enc.dynamic_table().size()), (SinkOverflow, b"PRE".as_slice(), 0, 0));

    let mut full = BoundedVecSink::new(&mut full_buf, 256);
    tx_enc.encode_headers_with_modes_into_sink(&tx_hdrs, &mut full).unwrap();
    assert_eq!(tx_enc.dynamic_table().len(), 2);
    let (mut dec2, mut scratch2) = (HpackDecoder::new(4096), HeaderBlockScratch::new());
    dec_into(&mut dec2, full.as_slice(), &mut scratch2);
    assert_scratch_eq(&scratch2, &[(b"x-tx-1", b"value-one"), (b"x-tx-2", b"value-two")]);
}

#[test]
fn frame_header_encode_to_vec_and_flag_predicates() {
    let hdr = FrameHeader { length: 42, frame_type: FrameType::Headers, flags: FrameFlags::END_HEADERS | FrameFlags::PADDED | FrameFlags::PRIORITY, stream_id: 7 };
    assert!(hdr.is_end_headers() && hdr.is_padded() && hdr.is_priority() && !hdr.is_end_stream() && !hdr.is_ack());
    let (mut via_vec, mut fixed) = (Vec::new(), [0u8; FRAME_HEADER_LEN]);
    hdr.encode_to_vec(&mut via_vec).unwrap();
    hdr.encode(&mut fixed).unwrap();
    assert_eq!((via_vec.as_slice(), FrameHeader::decode(&via_vec).unwrap()), (fixed.as_slice(), hdr));

    let clear = FrameHeader { length: 0, frame_type: FrameType::Headers, flags: 0, stream_id: 1 };
    assert!(!clear.is_end_headers() && !clear.is_padded() && !clear.is_priority());

    let bad = FrameHeader { length: 0, frame_type: FrameType::Data, flags: 0, stream_id: 0x8000_0001 };
    let mut out = b"keep".to_vec();
    assert_eq!((bad.encode_to_vec(&mut out), out.as_slice()), (Err(H2Error::InvalidStreamId), b"keep".as_slice()));
}

#[test]
fn poll_timers_is_transactional_on_concurrent_shutdown_and_keepalive_errors() {
    let cfg = super::common::h2_cfg().with_graceful_shutdown_timeout_us(100).with_keep_alive_interval_us(50).with_keep_alive_timeout_us(50).with_keep_alive_while_idle(true);
    let (mut srv, mut out) = (super::common::srv_cfg(cfg), Vec::new());
    assert_eq!(srv.poll_timers(0, &mut out), Ok(0));
    srv.begin_graceful_shutdown(*b"shutping", &mut out).unwrap();
    out.clear();
    assert_eq!(srv.poll_timers(50, &mut out), Ok(17));
    out.clear();
    assert_eq!((srv.poll_timers(100, &mut out), out.is_empty(), srv.is_drained()), (Err(H2Error::KeepAliveTimeout), true, false));

    let cfg2 = super::common::h2_cfg().with_graceful_shutdown_timeout_us(100).with_keep_alive_interval_us(100).with_keep_alive_timeout_us(50).with_keep_alive_while_idle(true);
    let (mut srv2, mut scratch) = (super::common::srv_cfg(cfg2), Vec::new());
    assert_eq!(srv2.poll_timers(0, &mut scratch), Ok(0));
    srv2.begin_graceful_shutdown(*b"shutping", &mut scratch).unwrap();
    assert_sink_too_small(20, |s| srv2.poll_timers(100, s));
    assert!(!srv2.is_drained());

    let mut full = Vec::new();
    assert_eq!(srv2.poll_timers(100, &mut full), Ok(34));
    let frames = collect_frames(&full);
    assert!(frames.len() == 2 && matches!(frames[0], Frame::GoAway { last_stream_id: 0, error_code: ErrorCode::NoError, .. }) && matches!(frames[1], Frame::Ping { ack: false, .. }) && srv2.is_drained());
}

#[test]
fn zero_alloc_transactional_outbound_rollback_and_prefix_miss_parity() {
    let (mut cli, mut srv) = cli_srv();
    let mut wire = Vec::new();
    assert_eq!(send_req_feed(&mut cli, &mut srv, &get5(b"tx.example.com", b"/warm", b"x-shared", b"alpha"), true), 1);
    let mut req2 = get4(b"tx.example.com", b"/warm").to_vec();
    req2.extend_from_slice(&[(b"x-fresh-a", b"value-a-1234567890"), (b"x-fresh-a", b"value-a-1234567890"), (b"x-fresh-b", b"value-b-0987654321")]);
    assert_sink_too_small(16, |s| cli.send_request(&req2, true, s).map(|_| 0));
    assert_eq!(cli.last_local_stream_id(), 1);
    let bad_req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"tx.example.com"), (b":path", b"/warm"), (b"x-ok", b"1"), (b"connection", b"keep-alive")];
    assert_eq!((cli.send_request(bad_req, true, &mut wire), wire.is_empty()), (Err(H2Error::ForbiddenHeader), true));
    assert_eq!(send_req_feed(&mut cli, &mut srv, &req2, true), 3);
    assert_scratch_eq(srv.header_scratch(), &req2);
    let mut exact = [0u8; 64];
    let mut sink = SliceSink::new(&mut exact);
    assert_eq!(cli.send_request(&req2, true, &mut sink).unwrap(), 5);
    assert_eq!(feed_req(&mut srv, sink.as_slice()).0, 5);
    assert_scratch_eq(srv.header_scratch(), &req2);
}

#[test]
fn rfc9113_auto_reset_ignores_pipelined_data_and_preserves_rst_budget() {
    let (mut srv, mut out) = (super::common::srv_cfg(super::common::h2_cfg().with_max_concurrent_streams(1).with_max_rst_stream_per_conn(3)), Vec::new());
    let req_ok = enc_headers(&post5(b"ex.test", b"/ok", b"content-length", b"4"), 0);
    assert!(matches!(srv.feed_frame_into(&hdr_f(1, false, true, &req_ok), &mut out).unwrap().event, H2Event::RequestHeaders { stream_id: 1, .. }));

    out.clear();
    let fe3 = srv.feed_frame_into(&hdr_f(3, false, true, &req_ok), &mut out).unwrap_err();
    assert_eq!((fe3.error, fe3.written, collect_frames(&out)[0]), (H2Error::MaxConcurrentStreamsExceeded, 13, Frame::RstStream { stream_id: 3, error_code: ErrorCode::RefusedStream }));

    out.clear();
    assert_eq!(srv.feed_frame_into(&data_f(3, true, b"abcd"), &mut out).unwrap().event, H2Event::Ignored { frame_type: FrameType::Data, stream_id: 3 });
    assert_eq!(collect_frames(&out)[0], Frame::WindowUpdate { stream_id: 0, increment: 4 });

    for (bad_wire, want_err, want_written, sid, tail) in [
        (data_f(1, true, b"toolong"), H2Error::ContentLengthMismatch, 26usize, 1u32, b"z".as_slice()),
        (hdr_f(5, false, true, &enc_headers(&[(b":method", b"POST"), (b":path", b"/no-scheme")], 0)), H2Error::InvalidPseudoHeader, 13, 5, b"xy"),
    ] {
        out.clear();
        let fe = srv.feed_frame_into(&bad_wire, &mut out).unwrap_err();
        assert_eq!((fe.error, fe.written), (want_err, want_written));
        if want_written == 26 {
            let frames = collect_frames(&out);
            assert_eq!(frames.len(), 2);
            assert!(matches!(frames[0], Frame::RstStream { stream_id, .. } if stream_id == sid));
            assert_eq!(frames[1], Frame::WindowUpdate { stream_id: 0, increment: 7 });
        }
        out.clear();
        assert_eq!(srv.feed_frame_into(&data_f(sid, true, tail), &mut out).unwrap().event, H2Event::Ignored { frame_type: FrameType::Data, stream_id: sid });
    }
}

#[test]
fn untested_error_codes_and_frame_types_roundtrip() {
    let codes =
        [(ErrorCode::InternalError, 0x2u32), (ErrorCode::SettingsTimeout, 0x4), (ErrorCode::CompressionError, 0x9), (ErrorCode::ConnectError, 0xa), (ErrorCode::InadequateSecurity, 0xc), (ErrorCode::Http11Required, 0xd)];
    for (code, raw) in codes {
        assert_eq!((ErrorCode::from_u32(raw), code.as_u32()), (code, raw));
        let wire = enc_frame(&Frame::RstStream { stream_id: 1, error_code: code });
        assert_eq!(pf(&wire), (Frame::RstStream { stream_id: 1, error_code: code }, 13));
    }
    for f in [
        Frame::PushPromise { stream_id: 1, promised_stream_id: 2, end_headers: true, header_block: b"\x82\x87", pad_len: 0 },
        Frame::AltSvc { stream_id: 0, origin: b"https://example.com", field_value: b"h3=\":443\"; ma=3600" },
        Frame::Origin { payload: b"\x00\x13https://example.com" },
    ] {
        let wire = enc_frame(&f);
        assert_eq!(pf(&wire).0, f);
    }
    for b in 0u8..=255 {
        let fh = FrameHeader { length: 0x0012_3456, frame_type: FrameType::from_u8(b), flags: 0x05, stream_id: 7 };
        let mut raw = [0u8; 9];
        fh.encode(&mut raw).unwrap();
        assert_eq!(FrameHeader::decode(&raw).unwrap(), fh);
    }
}

#[test]
fn capsule_codec_and_streaming_reader_limits() {
    for cap in [Capsule::Datagram { payload: b"hello-h2-dgram" }, Capsule::Datagram { payload: b"" }, Capsule::Unknown { capsule_type: 0x1234, value: b"ext-payload" }] {
        let mut wire = Vec::new();
        let n = encode_capsule(&cap, &mut wire).unwrap();
        assert_eq!((n, decode_capsule(&wire, 1024).unwrap()), (wire.len(), (cap, wire.len())));
    }
    assert_eq!(CAPSULE_TYPE_DATAGRAM, 0x00);

    let mut stream_wire = Vec::new();
    encode_capsule(&Capsule::Datagram { payload: b"chunk1" }, &mut stream_wire).unwrap();
    encode_capsule(&Capsule::Unknown { capsule_type: 0x42, value: b"ext" }, &mut stream_wire).unwrap();
    let (mut reader, mut got) = (CapsuleReader::new(64), Vec::new());
    for &b in &stream_wire {
        reader.feed(&[b], |c| got.push((c.capsule_type(), c.payload().to_vec()))).unwrap();
    }
    reader.finish().unwrap();
    assert_eq!(got, vec![(CAPSULE_TYPE_DATAGRAM, b"chunk1".to_vec()), (0x42, b"ext".to_vec())]);

    let (mut small_reader, mut big_wire) = (CapsuleReader::new(4), Vec::new());
    encode_capsule(&Capsule::Datagram { payload: b"12345" }, &mut big_wire).unwrap();
    assert_eq!(small_reader.feed(&big_wire, |_| {}), Err(H2Error::CapsuleError));

    let mut trunc_reader = CapsuleReader::new(64);
    trunc_reader.feed(&big_wire[..big_wire.len() - 1], |_| {}).unwrap();
    assert!(!trunc_reader.is_empty() && trunc_reader.finish() == Err(H2Error::CapsuleError));
}

#[test]
fn extended_connect_capsule_send_feed_and_reset_cleanup() {
    let ((mut srv, mut cli), mut wire) = (ext_connect_pair(super::common::h2_cfg()), Vec::new());
    assert!(cli.remote_enable_connect_protocol());

    let get_sid = send_req_feed(&mut cli, &mut srv, &get4(b"cap.test", b"/"), false);
    assert!(!cli.is_extended_connect_stream(get_sid) && !srv.is_extended_connect_stream(get_sid));
    assert_eq!(cli.send_capsule(get_sid, &Capsule::Datagram { payload: b"nope" }, false, &mut wire), Err(H2Error::CapsuleError));
    assert_eq!(srv.feed_capsule_data(get_sid, b"\x00\x00", false, |_, _| {}), Err(H2Error::CapsuleError));

    let ext_sid = open_ext_connect(&mut cli, &mut srv, b"/wt");
    assert_eq!((ext_sid, cli.is_extended_connect_stream(ext_sid), srv.is_extended_connect_stream(ext_sid)), (3, true, true));

    cli.send_capsule(ext_sid, &Capsule::Datagram { payload: b"masque-pkt" }, false, &mut wire).unwrap();
    let H2Event::Data { stream_id: 3, data, end_stream: false } = srv.feed_frame(&wire).unwrap().0 else { panic!("expected Data") };
    assert!(feed_capsule_collect(&mut srv, ext_sid, &data[..4], false).is_empty() && srv.capsule_buffered_bytes() > 0);
    let cap_payloads = feed_capsule_collect(&mut srv, ext_sid, &data[4..], false);
    assert_eq!((cap_payloads, srv.capsule_buffered_bytes()), (vec![(3, CAPSULE_TYPE_DATAGRAM, b"masque-pkt".to_vec())], 0));

    srv.feed_capsule_data(ext_sid, &data[..3], false, |_, _| {}).unwrap();
    assert!(srv.capsule_buffered_bytes() > 0);
    srv.feed_frame(&rst_f(ext_sid)).unwrap();
    assert_eq!((srv.capsule_buffered_bytes(), srv.is_extended_connect_stream(ext_sid)), (0, false));
}

#[test]
fn capsule_multi_frame_send_splits_and_reassembles() {
    let (mut srv, mut cli) = ext_connect_pair(super::common::h2_cfg());
    let s1 = open_ext_connect(&mut cli, &mut srv, b"/s1");
    let (big_payload, mut wire) = (vec![0xABu8; 20_000], Vec::new());
    cli.send_capsule(s1, &Capsule::Datagram { payload: &big_payload }, false, &mut wire).unwrap();
    let (mut pos, mut frame_count, mut decoded_caps) = (0, 0usize, Vec::new());
    while pos < wire.len() {
        let (ev, consumed) = srv.feed_frame(&wire[pos..]).unwrap();
        pos += consumed;
        let H2Event::Data { stream_id, data, end_stream } = ev else { panic!("expected Data frame") };
        assert_eq!(stream_id, s1);
        frame_count += 1;
        let chunk = data.to_vec();
        decoded_caps.extend(feed_capsule_collect(&mut srv, stream_id, &chunk, end_stream));
    }
    assert!(frame_count >= 2 && decoded_caps == vec![(s1, CAPSULE_TYPE_DATAGRAM, big_payload)]);
}

#[test]
fn capsule_stream_error_isolation_on_oversized_and_truncated() {
    let (mut srv, mut cli) = ext_connect_pair(super::common::h2_cfg());
    let (s1, s3) = (open_ext_connect(&mut cli, &mut srv, b"/s1"), open_ext_connect(&mut cli, &mut srv, b"/s3"));
    assert_eq!((s1, s3), (1, 3));

    let mut oversized_hdr = [0u8; 16];
    let ohlen = marbhttp_header_secure::capsule::encode_raw_capsule_header(CAPSULE_TYPE_DATAGRAM, 2 * 1024 * 1024, &mut oversized_hdr).unwrap();
    assert_eq!(srv.feed_capsule_data(s1, &oversized_hdr[..ohlen], false, |_, _| {}), Err(H2Error::CapsuleError));
    assert_eq!((srv.last_stream_error().map(|ctx| ctx.stream_id), srv.is_extended_connect_stream(s1), srv.capsule_buffered_bytes(), srv.is_extended_connect_stream(s3)), (Some(s1), false, 0, true));

    let mut ok_cap = Vec::new();
    encode_capsule(&Capsule::Datagram { payload: b"still-alive" }, &mut ok_cap).unwrap();
    assert_eq!(feed_capsule_collect(&mut srv, s3, &ok_cap, false), vec![(s3, CAPSULE_TYPE_DATAGRAM, b"still-alive".to_vec())]);
    assert_eq!(srv.feed_capsule_data(s3, &ok_cap[..ok_cap.len() - 1], true, |_, _| {}), Err(H2Error::CapsuleError));
    assert_eq!((srv.last_stream_error().map(|ctx| ctx.stream_id), srv.is_extended_connect_stream(s3)), (Some(s3), false));
    let s5 = open_ext_connect(&mut cli, &mut srv, b"/s5");
    assert_eq!((s5, srv.is_extended_connect_stream(s5)), (5, true));
}

#[test]
fn stream_table_idle_overflow_reclamation_zero_delta_iws_and_conn_footprint() {
    assert!(core::mem::size_of::<H2Connection>() <= 8192);
    let (mut srv, mut cli) = (super::common::srv_cfg(super::common::h2_cfg().with_max_concurrent_streams(64)), super::common::cli_cfg(super::common::h2_cfg().with_max_concurrent_streams(64)));
    assert!(!srv.has_stream_overflow() && !cli.has_stream_overflow());
    let sids: Vec<u32> = (0..24u32).map(|i| send_req_feed(&mut cli, &mut srv, &get4(b"pool.test", format!("/item/{i}").as_bytes()), true)).collect();
    assert!(srv.has_stream_overflow() && cli.has_stream_overflow());
    let before_win = cli.stream_send_window(sids[0]).unwrap();
    assert!(matches!(cli.feed_frame(&set1(SettingId::InitialWindowSize, 65_535)).unwrap().0, H2Event::Settings { .. }));
    assert_eq!(cli.stream_send_window(sids[0]).unwrap(), before_win);
    close_streams(&mut srv, &mut cli, &sids);
    assert_eq!((srv.active_stream_count(), cli.active_stream_count(), srv.has_stream_overflow(), cli.has_stream_overflow()), (0, 0, true, true));
    send_set1(&mut srv, SettingId::MaxConcurrentStreams, 16, &mut Vec::new()).unwrap();
    srv.feed_frame(&set_ack_f()).unwrap();
    assert!(!srv.has_stream_overflow());
}

#[test]
fn outbound_options_asterisk_accepted_under_strict_config() {
    let (mut cli, mut srv, mut c2s, mut s2c, mut wire) = (super::common::cli_cfg(H2Config::strict()), super::common::srv_cfg(super::common::h2_cfg().with_require_preface(true)), Vec::new(), Vec::new(), Vec::new());
    cli.write_client_preface(&mut c2s).unwrap();
    cli.send_local_settings(&mut c2s).unwrap();
    srv.send_local_settings(&mut s2c).unwrap();
    let pos = srv.feed_preface(&c2s).unwrap();
    srv.feed_frame(&c2s[pos..]).unwrap();
    cli.feed_frame(&s2c).unwrap();

    let sid = cli.send_request(&[(b":method", b"OPTIONS"), (b":scheme", b"https"), (b":path", b"*")], true, &mut wire).unwrap();
    let (stream_id, head, end_stream) = feed_req(&mut srv, &wire);
    assert_eq!((stream_id, end_stream, head.method(srv.header_scratch()), head.path(srv.header_scratch())), (sid, true, b"OPTIONS".as_slice(), Some(b"*".as_slice())));

    wire.clear();
    assert_eq!((cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")], true, &mut wire), wire.is_empty()), (Err(H2Error::HeaderSecurity(SecureError::MissingHost)), true));
}

#[test]
fn seeded_hpack_and_connection_request_response_head_roundtrip() {
    use marbhttp_header_secure::KnownHeader;

    let (mut enc, mut dec, mut block, mut scratch) = (HpackEncoder::with_seed(4096, 0x1234_5678_9ABC_DEF0), HpackDecoder::with_seed(4096, 0xFEDC_BA98_7654_3210), Vec::new(), HeaderBlockScratch::new());
    enc.encode_into(&get5(b"seed.test", b"/v1", b"x-custom", b"seeded-val"), &mut block);
    dec.decode_into(&block, &mut scratch, 16 * 1024).unwrap();
    let hmap = scratch.to_header_map().unwrap();
    assert_eq!((hmap.get(b":method"), hmap.get(b"x-custom")), (None, Some(b"seeded-val".as_slice())));
    assert_eq!(scratch.to_header_map_with_seed(0xCAFE_BABE_1234_5678).unwrap().get(b"x-custom"), Some(b"seeded-val".as_slice()));

    let (mut srv, mut cli) = (H2Connection::with_seed(super::common::h2_cfg(), 0x1111_2222_3333_4444), H2Connection::new_client_with_seed(super::common::h2_cfg(), 0x5555_6666_7777_8888));
    let req_head = RequestHead::new(b"POST", b"/submit").unwrap().header(KnownHeader::Host, b"api.seed.test").unwrap().header(b"x-trace-id".as_slice(), b"trace-42").unwrap();
    let (sid, head, _) = send_req_head_feed(&mut cli, &mut srv, &req_head, b"https", None, true);
    assert_eq!((head.method(srv.header_scratch()), head.authority(srv.header_scratch()), head.path(srv.header_scratch())), (b"POST".as_slice(), Some(b"api.seed.test".as_slice()), Some(b"/submit".as_slice())));
    let mut srv_map = HeaderMap::new();
    srv.header_scratch().populate_header_map(&mut srv_map).unwrap();
    assert_eq!(srv_map.get(b"x-trace-id"), Some(b"trace-42".as_slice()));

    let hints = ResponseHead::new(103).unwrap().header(b"link".as_slice(), b"</app.css>; rel=preload").unwrap();
    assert_eq!(send_info_head_feed(&mut srv, &mut cli, sid, &hints).1.status, 103);

    let resp = ResponseHead::new(200).unwrap().header(KnownHeader::ContentType, b"application/json").unwrap();
    assert_eq!(send_resp_head_feed(&mut srv, &mut cli, sid, &resp, true).1.status, 200);
}

#[test]
fn trailer_allowlist_accepts_declared_and_rejects_forbidden_or_pseudo() {
    let (mut enc, mut dec, mut sc, cfg) = (HpackEncoder::with_seed(4096, 0x1234_5678_9ABC_DEF0), HpackDecoder::with_seed(4096, 0xFEDC_BA98_7654_3210), HeaderBlockScratch::new(), SecureConfig::new());
    let allow: &[&[u8]] = &[b"grpc-status", b"x-checksum"];
    type Case<'a> = (&'a [(&'a [u8], &'a [u8])], &'a [&'a [u8]], Result<(), H2Error>);
    for &(hdrs, al, exp) in &[
        (&[(b"grpc-status".as_slice(), b"0".as_slice()), (b"x-checksum", b"abc")][..], allow, Ok(())),
        (&[(b"x-undeclared", b"1")], allow, Err(H2Error::ForbiddenHeader)),
        (&[(b"content-length", b"5")], &[b"content-length".as_slice()][..], Err(H2Error::ForbiddenHeader)),
        (&[(b":status", b"200")], &[b":status".as_slice()][..], Err(H2Error::InvalidPseudoHeader)),
    ] as &[Case<'_>]
    {
        rt_decode(&mut enc, &mut dec, &mut sc, hdrs);
        assert_eq!(validate_h2_trailers_allowlist(&sc, &cfg, al), exp);
    }
}

#[test]
fn stream_table_retains_small_burst_overflow_and_lowers_mixed_case_and_spill_heads() {
    let (mut srv, mut cli) = (
        H2Connection::with_seed(super::common::h2_cfg().with_max_concurrent_streams(64), 0xA1B2_C3D4_E5F6_0708),
        H2Connection::new_client_with_seed(super::common::h2_cfg().with_max_concurrent_streams(64), 0x1020_3040_5060_7080),
    );
    let burst_sids: Vec<u32> = (0..8u32).map(|i| send_req_feed(&mut cli, &mut srv, &get4(b"burst.test", format!("/burst/{i}").as_bytes()), true)).collect();
    assert!(srv.has_stream_overflow() && cli.has_stream_overflow());
    close_streams(&mut srv, &mut cli, &burst_sids);
    assert_eq!((srv.active_stream_count(), cli.active_stream_count(), srv.has_stream_overflow(), cli.has_stream_overflow()), (0, 0, true, true));

    let mut req = RequestHead::new(b"POST", b"/spill").unwrap().header(b"Host".as_slice(), b"spill.test").unwrap();
    let mut resp = ResponseHead::new(200).unwrap();
    for i in 0..36u8 {
        req = req.header(format!("X-Custom-Header-{i:02}").as_bytes(), format!("value-{i:02}").as_bytes()).unwrap();
        resp = resp.header(format!("X-Resp-Hdr-{i:02}").as_bytes(), format!("rv-{i:02}").as_bytes()).unwrap();
    }
    let (sid, head, _) = send_req_head_feed(&mut cli, &mut srv, &req, b"https", None, true);
    assert_eq!((head.authority(srv.header_scratch()), head.header_count, srv.header_scratch().get(40)), (Some(b"spill.test".as_slice()), 41, Some((b"x-custom-header-35".as_slice(), b"value-35".as_slice()))));

    let (rsid, rhead, res) = send_resp_head_feed(&mut srv, &mut cli, sid, &resp, true);
    assert_eq!((rsid, rhead.status, rhead.header_count, res, cli.header_scratch().get(36)), (sid, 200, 37, true, Some((b"x-resp-hdr-35".as_slice(), b"rv-35".as_slice()))));

    let p1 = send_req_feed(&mut cli, &mut srv, &get5(b"prio.test", b"/low", b"priority", b"u=5"), true);
    let p2 = send_req_feed(&mut cli, &mut srv, &get5(b"prio.test", b"/high", b"priority", b"u=1, i"), true);
    let mut sched = PriorityScheduler::with_seed(0xDEAD_BEEF_CAFE_BABE);
    sched.push(p1, StreamPriority::new(5, false));
    sched.push(p2, StreamPriority::new(1, true));
    assert_eq!(sched.next_stream(&srv, false), Some(p2));
}

#[test]
fn pre_settings_flow_control_large_conn_resize_and_small_stream_iws() {
    let (mut srv, mut out) = (super::common::srv_cfg(super::common::h2_cfg().with_initial_connection_window_size(MAX_WINDOW_SIZE)), Vec::new());
    assert_eq!(srv.set_conn_recv_window_target(MAX_WINDOW_SIZE, &mut out), Ok(13));
    assert_eq!((pf(&out).0, srv.conn_recv_window()), (Frame::WindowUpdate { stream_id: 0, increment: MAX_WINDOW_SIZE - DEFAULT_INITIAL_WINDOW_SIZE }, MAX_WINDOW_SIZE as i64));

    let (mut srv2, mut cli2) = (super::common::srv_cfg(super::common::h2_cfg().with_initial_connection_window_size(1_000_000)), cli());
    let sid = send_req_feed(&mut cli2, &mut srv2, &post4(b"win.test", b"/up"), false);
    srv2.feed_frame(&data_f(sid, false, &vec![b'x'; 10_000])).unwrap();
    out.clear();
    assert_eq!(srv2.set_conn_recv_window_target(2_000_000, &mut out), Ok(13));
    assert_eq!((pf(&out).0, srv2.conn_recv_window()), (Frame::WindowUpdate { stream_id: 0, increment: 2_000_000 - DEFAULT_INITIAL_WINDOW_SIZE }, (2_000_000 - 10_000) as i64));

    let (mut srv3, mut cli3) = (super::common::srv_cfg(super::common::h2_cfg().with_initial_window_size(1024)), cli());
    let s1 = send_req_feed(&mut cli3, &mut srv3, &post4(b"small.test", b"/pipe"), false);
    assert_eq!(srv3.stream_recv_window(s1), Some(1024));
    out.clear();
    srv3.send_local_settings(&mut out).unwrap();
    assert_eq!(srv3.stream_recv_window(s1), Some(DEFAULT_INITIAL_WINDOW_SIZE as i64));

    let df = data_f(s1, false, &vec![b'd'; 2000]);
    assert!(matches!(srv3.feed_frame(&df).unwrap().0, H2Event::Data { stream_id, data, end_stream: false } if stream_id == s1 && data.len() == 2000));
    assert_eq!(srv3.stream_recv_window(s1), Some((DEFAULT_INITIAL_WINDOW_SIZE - 2000) as i64));

    srv3.feed_frame(&set_ack_f()).unwrap();
    assert_eq!(srv3.stream_recv_window(s1), Some(1024 - 2000));
}

#[test]
fn fast_request_path_preserves_rfc9218_priority_across_cache_modes() {
    let (mut srv, mut enc, mut enc_lit, mut blk) = (super::common::srv_cfg(super::common::h2_cfg().with_max_concurrent_streams(64)), HpackEncoder::new(4096), HpackEncoder::new(0), Vec::new());
    let hdrs_u1 = get5(b"prio-fast.example", b"/a", b"priority", b"u=1, i");
    for (idx, sid) in [1u32, 3, 5, 7].into_iter().enumerate() {
        blk.clear();
        enc.encode_into(&hdrs_u1, &mut blk);
        assert!(matches!(srv.feed_frame(&hdr_f(sid, true, true, &blk)).unwrap().0, H2Event::RequestHeaders { stream_id, .. } if stream_id == sid));
        assert_eq!(srv.stream_priority(sid), StreamPriority::new(1, true), "failed on iter {idx}");
    }
    for (sid, prio_val, expected) in
        [(9u32, b"u=2".as_slice(), StreamPriority::new(2, false)), (11, b"u=2", StreamPriority::new(2, false)), (13, b"u=0, i", StreamPriority::new(0, true)), (15, b"u=6", StreamPriority::new(6, false))]
    {
        blk.clear();
        enc_lit.encode_into(&get5(b"prio-tail.example", b"/tail", b"priority", prio_val), &mut blk);
        srv.feed_frame(&hdr_f(sid, true, true, &blk)).unwrap();
        assert_eq!(srv.stream_priority(sid), expected, "prefix-tail priority mismatch on stream {sid}");
    }
}

#[test]
fn trailers_allowlist_large_o1_case_insensitive_accept_and_reject() {
    let cfg = SecureConfig::new();
    let mut owned: Vec<String> = vec!["X-Digest".into(), "X-Signature".into()];
    owned.extend((0..16).map(|i| format!("X-Trace-{i:02}")));
    let allowed: Vec<&[u8]> = owned.iter().map(String::as_bytes).collect();
    let (mut enc, mut dec, mut sc) = enc_dec_sc(0);
    rt_decode(&mut enc, &mut dec, &mut sc, &[(b"x-digest", b"sha256=ok"), (b"x-trace-07", b"t7"), (b"x-trace-15", b"t15"), (b"x-signature", b"sig")]);
    validate_h2_trailers_allowlist(&sc, &cfg, &allowed).unwrap();
    rt_decode(&mut enc, &mut dec, &mut sc, &[(b"x-digest", b"sha256=ok"), (b"x-trace-07", b"t7"), (b"x-not-allowed", b"nope")]);
    assert_eq!(validate_h2_trailers_allowlist(&sc, &cfg, &allowed), Err(H2Error::ForbiddenHeader));
    assert_eq!(validate_h2_trailers_allowlist(&sc, &cfg, &[]), Err(H2Error::ForbiddenHeader));
    sc.clear();
    validate_h2_trailers_allowlist(&sc, &cfg, &[]).unwrap();
}

#[test]
fn rejected_data_replenishes_conn_window_and_handles_bounded_sink_atomically() {
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_initial_window_size(64));
    let (start_win, get_blk, post_blk, post_cl2, mut out, over_stream) =
        (srv.conn_recv_window(), enc_headers(&get4(b"win.test", b"/"), 0), enc_headers(&post4(b"win.test", b"/up"), 0), enc_headers(&post5(b"win.test", b"/cl", b"content-length", b"2"), 0), Vec::new(), vec![b'x'; 100]);

    srv.feed_frame_into(&hdr_f(1, true, true, &get_blk), &mut out).unwrap();
    srv.feed_frame_into(&hdr_f(3, false, true, &post_blk), &mut out).unwrap();
    srv.feed_frame_into(&hdr_f(5, false, true, &post_blk), &mut out).unwrap();
    srv.feed_frame_into(&rst_f(5), &mut out).unwrap();
    for (sid, body, err, code) in [
        (1u32, b"abcdefghij".as_slice(), H2Error::StreamClosed, ErrorCode::StreamClosed),
        (3, &over_stream, H2Error::StreamFlowControlError, ErrorCode::FlowControlError),
        (5, b"12345", H2Error::StreamClosed, ErrorCode::StreamClosed),
    ] {
        out.clear();
        let fe = srv.feed_frame_into(&data_f(sid, false, body), &mut out).unwrap_err();
        assert_eq!((fe.error, fe.written, srv.conn_recv_window()), (err, 26, start_win));
        assert_eq!(collect_frames(&out), vec![Frame::RstStream { stream_id: sid, error_code: code }, Frame::WindowUpdate { stream_id: 0, increment: body.len() as u32 }]);
    }

    srv.feed_frame_into(&hdr_f(7, true, true, &get_blk), &mut out).unwrap();
    let mut tiny_buf = [0u8; 20];
    let (fe4, fe4_ok) = (srv.feed_frame_into(&data_f(7, false, b"123456"), &mut SliceSink::new(&mut tiny_buf)).unwrap_err(), {
        out.clear();
        srv.feed_frame_into(&data_f(7, false, b"123456"), &mut out).unwrap_err()
    });
    assert_eq!((fe4.error, fe4.consumed, fe4.written, fe4_ok.error, fe4_ok.written, srv.conn_recv_window()), (H2Error::BufferTooSmall, 0, 0, H2Error::StreamClosed, 26, start_win));

    srv.feed_frame_into(&hdr_f(9, false, true, &post_cl2), &mut out).unwrap();
    let fe5 = srv.feed_frame_into(&data_f(9, true, b"toolong"), &mut SliceSink::new(&mut tiny_buf)).unwrap_err();
    assert_eq!((fe5.error, fe5.written), (H2Error::ContentLengthMismatch, 0));
    out.clear();
    assert_eq!((srv.drain_pending_into(&mut out).unwrap(), srv.conn_recv_window()), (26, start_win));
    assert_eq!(collect_frames(&out), vec![Frame::RstStream { stream_id: 9, error_code: ErrorCode::ProtocolError }, Frame::WindowUpdate { stream_id: 0, increment: 7 }]);
    out.clear();
    assert_eq!(srv.drain_pending_into(&mut out).unwrap(), 0);
}

#[test]
fn settings_initial_window_size_filters_by_active_stream_state() {
    let (mut cli, mut out, req) = (cli(), Vec::new(), post4(b"iws.test", b"/"));
    let (s_open, s_hcl) = (cli.send_request(&req, false, &mut out).unwrap(), cli.send_request(&req, true, &mut out).unwrap());
    assert_eq!((cli.stream_state(s_open), cli.stream_state(s_hcl)), (StreamState::Open, StreamState::HalfClosedLocal));

    let big_inc = MAX_WINDOW_SIZE - DEFAULT_INITIAL_WINDOW_SIZE - 10;
    cli.feed_frame(&wu_f(s_hcl, big_inc)).unwrap();
    let hcl_win_before = cli.stream_send_window(s_hcl).unwrap();
    let new_iws = DEFAULT_INITIAL_WINDOW_SIZE + 1000;
    cli.feed_frame(&enc_raw_settings(&[(SettingId::InitialWindowSize.as_u16(), new_iws)])).unwrap();
    assert_eq!((cli.stream_send_window(s_open), cli.stream_send_window(s_hcl)), (Some(new_iws as i64), Some(hcl_win_before)));

    let mut srv = srv();
    srv.feed_frame(&hdr_f(1, false, true, &enc_headers(&post4(b"iws.test", b"/rx"), 0))).unwrap();
    srv.feed_frame(&hdr_f(3, true, true, &enc_headers(&get4(b"iws.test", b"/hcr"), 0))).unwrap();
    assert_eq!((srv.stream_state(1), srv.stream_state(3)), (StreamState::Open, StreamState::HalfClosedRemote));
    srv.replenish_recv_window(3, big_inc).unwrap();
    let hcr_win_before = srv.stream_recv_window(3).unwrap();
    out.clear();
    send_iws(&mut srv, new_iws, &mut out);
    srv.feed_frame(&set_ack_f()).unwrap();
    assert_eq!((srv.stream_recv_window(1), srv.stream_recv_window(3)), (Some(new_iws as i64), Some(hcr_win_before)));
}

#[test]
fn data_frame_budget_default_custom_disabled_replenish_and_bdp() {
    assert_eq!(super::common::h2_cfg().data_frame_budget, None);
    assert_eq!(
        (H2Error::DataFrameBudgetExceeded.error_code(), H2Error::DataFrameBudgetExceeded.scope(), !format!("{}", H2Error::DataFrameBudgetExceeded).is_empty()),
        (ErrorCode::EnhanceYourCalm, ErrorScope::Connection, true)
    );

    let open_post = |budget: Option<u32>, path: &[u8]| {
        let mut s = super::common::srv_cfg(super::common::h2_cfg().with_data_frame_budget(budget));
        s.feed_frame(&req_frame(1, b"POST", path, false)).unwrap();
        s
    };

    // 1. Default ceiling: (65_535 / 2).max(25_600) = 32_767; 1-byte non-final DATA charges 63 each (520 * 63 <= 32_767; 521st -> exceeded)
    let (mut srv_def, mut out, one_byte) = (open_post(None, b"/flood"), Vec::new(), data_f(1, false, b"a"));
    feed_n(&mut srv_def, &one_byte, 520);
    let fe = srv_def.feed_frame_into(&one_byte, &mut out).unwrap_err();
    assert_eq!((fe.error, collect_frames(&out)), (H2Error::DataFrameBudgetExceeded, vec![Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::EnhanceYourCalm, debug_data: b"too_many_data_frames" }]));

    // 2. Padded 1-byte non-final DATA still charges 64 - 1 = 63 (unpadded payload length)
    let mut srv_pad = open_post(Some(200), b"/pad-flood");
    let padded_1b = enc_frame(&Frame::Data { stream_id: 1, end_stream: false, data: b"x", pad_len: 100 });
    feed_n(&mut srv_pad, &padded_1b, 3);
    assert_eq!(srv_pad.feed_frame(&padded_1b), Err(H2Error::DataFrameBudgetExceeded));

    // 3. Final 1-byte DATA (end_stream = true) is exempt
    assert!(open_post(Some(10), b"/end").feed_frame(&data_f(1, true, b"x")).is_ok());

    // 4. 1-byte non-final DATA flood is STILL rejected even when calling release_capacity(1, 1) after each frame
    let (mut srv_rel, mut wu_out) = (open_post(None, b"/stream"), Vec::new());
    for _ in 0..520 {
        srv_rel.feed_frame(&one_byte).unwrap();
        wu_out.clear();
        srv_rel.release_capacity(1, 1, &mut wu_out).unwrap();
    }
    assert_eq!(srv_rel.feed_frame(&one_byte), Err(H2Error::DataFrameBudgetExceeded));

    // 4b. Sub-64B DATA frames batched into 64B release_capacity still cannot cancel their own overhead
    let mut srv_batch = open_post(Some(200), b"/batch");
    let small_32 = data_f(1, false, &[b'z'; 32]);
    for _ in 0..3 {
        feed_n(&mut srv_batch, &small_32, 2);
        wu_out.clear();
        srv_batch.release_capacity(1, 64, &mut wu_out).unwrap();
    }
    assert_eq!(srv_batch.feed_frame(&small_32), Err(H2Error::DataFrameBudgetExceeded));

    // 5. Replenishment via large DATA (>= 64 B), replenish_recv_window(0, ...), and send_window_update(0, ...)
    let mut srv_rep = open_post(Some(200), b"/rep");
    feed_n(&mut srv_rep, &one_byte, 3);
    srv_rep.feed_frame(&data_f(1, false, &[b'b'; 128])).unwrap();
    feed_n(&mut srv_rep, &one_byte, 2);
    srv_rep.replenish_recv_window(0, 64).unwrap();
    srv_rep.feed_frame(&one_byte).unwrap();
    wu_out.clear();
    srv_rep.send_window_update(0, 64, &mut wu_out).unwrap();
    srv_rep.feed_frame(&one_byte).unwrap();

    // 6. Disabled via Some(0)
    feed_n(&mut open_post(Some(0), b"/dis"), &one_byte, 2_000);

    // 7. Dynamic recomputation after set_conn_recv_window_target
    let mut srv_dyn = srv();
    wu_out.clear();
    srv_dyn.set_conn_recv_window_target(256 * 1024, &mut wu_out).unwrap();
    srv_dyn.feed_frame(&req_frame(1, b"POST", b"/dyn", false)).unwrap();
    feed_n(&mut srv_dyn, &one_byte, 600);
}

#[test]
fn outbound_padding_policy_normalization_flow_control_and_roundtrip() {
    assert_eq!(H2PaddingPolicy::default(), H2PaddingPolicy::Disabled);
    for (policy, expected) in [
        (H2PaddingPolicy::Fixed(0), H2PaddingPolicy::Disabled),
        (H2PaddingPolicy::Fixed(17), H2PaddingPolicy::Fixed(17)),
        (H2PaddingPolicy::BlockAlign(0), H2PaddingPolicy::Disabled),
        (H2PaddingPolicy::BlockAlign(1), H2PaddingPolicy::Disabled),
        (H2PaddingPolicy::BlockAlign(200), H2PaddingPolicy::BlockAlign(128)),
        (H2PaddingPolicy::RandomRange { min: 0, max: 0 }, H2PaddingPolicy::Disabled),
        (H2PaddingPolicy::RandomRange { min: 10, max: 10 }, H2PaddingPolicy::Fixed(10)),
        (H2PaddingPolicy::RandomRange { min: 20, max: 5 }, H2PaddingPolicy::RandomRange { min: 5, max: 20 }),
    ] {
        assert_eq!(policy.normalize(), expected);
    }

    // Round-trip Fixed, BlockAlign, and RandomRange across HEADERS (request/1xx/response/trailers/CONTINUATION), PUSH_PROMISE, and DATA
    for policy in [H2PaddingPolicy::Fixed(13), H2PaddingPolicy::BlockAlign(32), H2PaddingPolicy::RandomRange { min: 4, max: 28 }] {
        let cli_cfg = super::common::h2_cfg().with_outbound_padding(policy).with_max_header_list_size(128_000);
        let srv_cfg = super::common::h2_cfg().with_outbound_padding(policy).with_max_header_list_size(128_000).with_max_body(10);
        let (mut cli, mut srv, mut c2s, mut s2c) = (H2Connection::new_client_with_seed(cli_cfg, 0x1234_5678), H2Connection::with_seed(srv_cfg, 0x8765_4321), Vec::new(), Vec::new());

        // Request with content-length: 10 (exact max_body = 10) — padding must NOT trip content-length or max_body
        let req = post5(b"pad.example", b"/upload", b"content-length", b"10");
        let sid = cli.send_request(&req, false, &mut c2s).unwrap();
        let req_frames = collect_frames(&c2s);
        assert!(matches!(req_frames[0], Frame::Headers { pad_len, .. } if pad_len > 0 || matches!(policy, H2PaddingPolicy::BlockAlign(_))));
        srv.feed_frame(&c2s).unwrap();

        // Send 10-byte body in two padded DATA frames (6 + 4) and verify RFC 9113 §6.9.1 window accounting
        c2s.clear();
        cli.send_data(sid, b"012345", false, &mut c2s).unwrap();
        cli.send_data(sid, b"6789", true, &mut c2s).unwrap();
        let data_frames = collect_frames(&c2s);
        let wire_fc_bytes: i64 = data_frames
            .iter()
            .map(|f| match *f {
                Frame::Data { data, pad_len, .. } => (data.len() + if pad_len > 0 { 1 + pad_len as usize } else { 0 }) as i64,
                _ => panic!("expected Data"),
            })
            .sum();
        assert_eq!(cli.conn_send_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64 - wire_fc_bytes);
        assert_eq!(cli.stream_send_window(sid), Some(DEFAULT_INITIAL_WINDOW_SIZE as i64 - wire_fc_bytes));
        let mut got_body = Vec::new();
        feed_all(&mut srv, &c2s, |ev| {
            if let H2Event::Data { data, .. } = ev {
                got_body.extend_from_slice(data);
            }
        });
        assert_eq!(got_body, b"0123456789");
        assert_eq!(srv.conn_recv_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64 - wire_fc_bytes);
        assert_eq!(srv.stream_recv_window(sid), Some(DEFAULT_INITIAL_WINDOW_SIZE as i64 - wire_fc_bytes));

        // 1xx, 200, DATA, and trailers with padding
        s2c.clear();
        srv.send_informational_response(sid, &[(b":status", b"103"), (b"link", b"</a.js>; rel=preload")], &mut s2c).unwrap();
        srv.send_response(sid, &[(b":status", b"200"), (b"content-type", b"text/plain")], false, &mut s2c).unwrap();
        srv.send_data(sid, b"ok", false, &mut s2c).unwrap();
        srv.send_trailers(sid, &[(b"x-digest", b"abc")], &mut s2c).unwrap();
        let mut saw_trailers = false;
        feed_all(&mut cli, &s2c, |ev| {
            if matches!(ev, H2Event::Trailers { stream_id } if stream_id == sid) {
                saw_trailers = true;
            }
        });
        assert!(saw_trailers && cli.stream_state(sid) == StreamState::Closed);

        // Oversized HEADERS -> padded first HEADERS + unpadded CONTINUATION, never exceeding remote_max_frame_size
        c2s.clear();
        let big_v = vec![b'~'; 4_000];
        let big_req: &[(&[u8], &[u8])] =
            &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"pad.example"), (b":path", b"/big"), (b"x-a", &big_v), (b"x-b", &big_v), (b"x-c", &big_v), (b"x-d", &big_v), (b"x-e", &big_v)];
        cli.send_request(big_req, true, &mut c2s).unwrap();
        let cont_frames = collect_frames(&c2s);
        assert!(cont_frames.len() >= 2 && matches!(cont_frames[0], Frame::Headers { end_headers: false, .. }) && matches!(cont_frames[1], Frame::Continuation { .. }));
        let mut saw_big = false;
        feed_all(&mut srv, &c2s, |ev| {
            if matches!(ev, H2Event::RequestHeaders { .. }) {
                saw_big = true;
            }
        });
        assert!(saw_big);
    }

    // Empty END_STREAM DATA with Fixed padding deducts 1 + pad_len and clamps to 1-byte send window without deadlock
    let (mut cli_w, mut srv_w, mut wire) = (super::common::cli_cfg(super::common::h2_cfg().with_outbound_padding(H2PaddingPolicy::Fixed(20))), srv(), Vec::new());
    cli_w.feed_frame(&iws_f(1)).unwrap();
    let sid = cli_w.send_request(&post4(b"win.example", b"/tight"), false, &mut wire).unwrap();
    srv_w.feed_frame(&wire).unwrap();
    wire.clear();
    // With 1-byte stream send window, send_data_partial sends 1 unpadded payload byte (no deadlock)
    let (sent, _written) = cli_w.send_data_partial(sid, b"hello", false, &mut wire).unwrap();
    assert_eq!((sent, cli_w.stream_send_window(sid)), (1, Some(0)));
    srv_w.feed_frame(&wire).unwrap();
    // Empty END_STREAM DATA with 0 send window falls back to unpadded empty frame (0 flow-control bytes)
    wire.clear();
    cli_w.send_data(sid, b"", true, &mut wire).unwrap();
    assert_eq!(pf(&wire).0, Frame::Data { stream_id: sid, end_stream: true, data: b"", pad_len: 0 });
    srv_w.feed_frame(&wire).unwrap();

    // Padded PUSH_PROMISE roundtrip
    let (mut cli_p, mut srv_p, mut pwire) =
        (super::common::cli_cfg(super::common::h2_cfg().with_enable_push(true)), super::common::srv_cfg(super::common::h2_cfg().with_enable_push(true).with_outbound_padding(H2PaddingPolicy::Fixed(9))), Vec::new());
    cli_p.send_local_settings(&mut pwire).unwrap();
    srv_p.feed_frame(&pwire).unwrap();
    pwire.clear();
    let psid = cli_p.send_request(&get4(b"push.example", b"/"), true, &mut pwire).unwrap();
    srv_p.feed_frame(&pwire).unwrap();
    pwire.clear();
    let promised = srv_p.send_push_promise(psid, &get4(b"push.example", b"/pushed.js"), &mut pwire).unwrap();
    assert!(matches!(pf(&pwire).0, Frame::PushPromise { promised_stream_id, pad_len: 9, .. } if promised_stream_id == promised));
    assert!(matches!(cli_p.feed_frame(&pwire).unwrap().0, H2Event::PushPromise { promised_stream_id, .. } if promised_stream_id == promised));

    // Deterministic RandomRange output for identical seeds + transactional SliceSink rollback
    let rand_cfg = super::common::h2_cfg().with_outbound_padding(H2PaddingPolicy::RandomRange { min: 1, max: 31 });
    let (mut c_a, mut c_b, mut wa, mut wb) = (H2Connection::new_client_with_seed(rand_cfg, 0xDEAD_BEEF), H2Connection::new_client_with_seed(rand_cfg, 0xDEAD_BEEF), Vec::new(), Vec::new());
    let s_a = c_a.send_request(&post4(b"det.example", b"/r"), false, &mut wa).unwrap();
    let s_b = c_b.send_request(&post4(b"det.example", b"/r"), false, &mut wb).unwrap();
    assert_eq!((s_a, wa.as_slice()), (s_b, wb.as_slice()));
    // SliceSink overflow on c_a must roll back RNG so subsequent write still matches c_b
    assert_sink_too_small(8, |s| c_a.send_data(s_a, b"payload", true, s));
    wa.clear();
    wb.clear();
    c_a.send_data(s_a, b"payload", true, &mut wa).unwrap();
    c_b.send_data(s_b, b"payload", true, &mut wb).unwrap();
    assert_eq!(wa, wb);
}

#[test]
fn outbound_request_and_response_head_prefix_parity() {
    let (mut cli, mut srv) = cli_srv();
    let (s1, h1, _) = send_req_head_feed(&mut cli, &mut srv, &req_head(b"GET", b"/v1/items", &[(b"host", b"ignored.example", false), (b"x-trace", b"t-1", false)]), b"https", Some(b"explicit.example"), true);
    let sc = srv.header_scratch();
    assert_eq!((h1.method(sc), h1.scheme(sc), h1.authority(sc), h1.path(sc)), (b"GET".as_slice(), Some(b"https".as_slice()), Some(b"explicit.example".as_slice()), Some(b"/v1/items".as_slice())));
    assert!(has_no_hdr(sc, b"host") && hdr_val(sc, b"x-trace") == Some(b"t-1".as_slice()));

    let (s3, h3, _) = send_req_head_feed(&mut cli, &mut srv, &req_head(b"POST", b"/submit", &[(b"host", b"from-host.example", false), (b"content-length", b"0", false)]), b"http", None, true);
    let sc = srv.header_scratch();
    assert_eq!((h3.method(sc), h3.scheme(sc), h3.authority(sc), h3.path(sc)), (b"POST".as_slice(), Some(b"http".as_slice()), Some(b"from-host.example".as_slice()), Some(b"/submit".as_slice())));

    let (_, h5, _) = send_req_head_feed(&mut cli, &mut srv, &req_head(b"CONNECT", b"tunnel.example:443", &[]), b"https", None, false);
    let sc = srv.header_scratch();
    assert_eq!((h5.method(sc), h5.scheme(sc), h5.authority(sc), h5.path(sc)), (b"CONNECT".as_slice(), None, Some(b"tunnel.example:443".as_slice()), None));

    let (isid, ih) = send_info_head_feed(&mut srv, &mut cli, s1, &resp_head(103, &[(b"link", b"</style.css>; rel=preload", false)]));
    assert_eq!((isid, ih.status, hdr_val(cli.header_scratch(), b"link")), (s1, 103, Some(b"</style.css>; rel=preload".as_slice())));

    let (rsid, rh, es) = send_resp_head_feed(&mut srv, &mut cli, s1, &resp_head(200, &[(b"set-cookie", b"sid=secret", true)]), true);
    assert_eq!((rsid, rh.status, es), (s1, 200, true));
    assert!(cli.header_scratch().iter_with_never_indexed().any(|(k, v, ni)| k == b"set-cookie" && v == b"sid=secret" && ni));

    let (nf_sid, nf_h, nf_es) = send_resp_head_feed(&mut srv, &mut cli, s3, &resp_head(404, &[]), true);
    assert_eq!((nf_sid, nf_h.status, nf_es), (s3, 404, true));
}

#[test]
fn send_response_head_rejects_1xx_with_end_stream() {
    let (mut cli, mut srv, mut wire) = (cli(), srv(), Vec::new());
    let sid = send_req_feed(&mut cli, &mut srv, &get4(b"info.example", b"/"), true);
    for status in [100u16, 102, 103] {
        assert_eq!((srv.send_response_head(sid, &resp_head(status, &[]), true, &mut wire), wire.is_empty(), srv.stream_state(sid)), (Err(H2Error::ProtocolError), true, StreamState::HalfClosedRemote));
    }
    assert_eq!(send_info_head_feed(&mut srv, &mut cli, sid, &resp_head(103, &[])).1.status, 103);
    let (rsid, rh, es) = send_resp_head_feed(&mut srv, &mut cli, sid, &resp_head(200, &[]), true);
    assert_eq!((rsid, rh.status, es), (sid, 200, true));
}

#[test]
fn fatal_settings_and_goaway_errors_do_not_emit_duplicate_goaway() {
    let bad_settings = enc_raw_settings(&[(0x05, 1000)]);
    let check_single_goaway = |conn: &mut H2Connection, wire: &[u8], exp_sid: u32| {
        let (fe1, out1) = feed_err_out(conn, wire);
        assert_eq!((fe1.error, fe1.written, conn.local_goaway_last_stream_id()), (H2Error::ProtocolError, 17, Some(exp_sid)));
        assert_eq!(collect_frames(&out1), vec![Frame::GoAway { last_stream_id: exp_sid, error_code: ErrorCode::ProtocolError, debug_data: &[] }]);
        let (fe2, out2) = feed_err_out(conn, wire);
        assert_eq!((fe2.error, fe2.written, out2.is_empty()), (H2Error::ProtocolError, 0, true));
    };

    check_single_goaway(&mut srv(), &bad_settings, 0);

    let (mut c, ga5) = (cli(), goaway_f(5));
    let o0 = c.feed_frame_into(&ga5, &mut Vec::new()).unwrap();
    assert_eq!((o0.event, o0.written, c.remote_goaway_last_stream_id()), (H2Event::GoAway { last_stream_id: 5, error_code: ErrorCode::NoError, debug_data: &[] }, 0, Some(5)));
    check_single_goaway(&mut c, &goaway_f(7), 0);

    let mut s_retry = srv();
    let fe_tiny = s_retry.feed_frame_into(&bad_settings, &mut marbhttp_header_secure::SliceSink::new(&mut [0u8; 10])).unwrap_err();
    assert_eq!((fe_tiny.error, fe_tiny.written, s_retry.local_goaway_last_stream_id()), (H2Error::ProtocolError, 0, None));
    let (fe_retry, out) = feed_err_out(&mut s_retry, &bad_settings);
    assert_eq!((fe_retry.error, fe_retry.written, s_retry.local_goaway_last_stream_id()), (H2Error::ProtocolError, 17, Some(0)));
    assert_eq!(collect_frames(&out), vec![Frame::GoAway { last_stream_id: 0, error_code: ErrorCode::ProtocolError, debug_data: &[] }]);

    let (mut c_gs, mut s_gs) = cli_srv();
    let sid = send_req_feed(&mut c_gs, &mut s_gs, &get4(b"gs.example", b"/"), true);
    s_gs.begin_graceful_shutdown(*b"gs000001", &mut Vec::new()).unwrap();
    assert_eq!(s_gs.local_goaway_last_stream_id(), Some(0x7FFF_FFFF));
    check_single_goaway(&mut s_gs, &bad_settings, sid);
}

#[test]
fn priority_update_field_cap_and_self_dependency_scopes() {
    let mut s = srv();
    let oversized = vec![b'a'; 2048];
    let frame = crate::prio_upd_f(false, 1, &oversized);
    let (ev, _) = s.feed_frame(&frame).unwrap();
    assert!(matches!(ev, H2Event::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value } if priority_field_value.len() == 2048));
    assert_eq!(s.stream_priority(1), StreamPriority::DEFAULT);
    s.feed_frame(&crate::prio_upd_f(false, 1, b"u=1, i")).unwrap();
    assert_eq!(s.stream_priority(1), StreamPriority::new(1, true));

    // HEADERS self-dependency is connection-scoped (emits GOAWAY(PROTOCOL_ERROR)).
    let mut hdr_self = Vec::new();
    let blk = enc_headers(&get4(b"self.example", b"/"), 0);
    FrameHeader { length: (5 + blk.len()) as u32, frame_type: FrameType::Headers, flags: 0x24, stream_id: 3 }.encode_into(&mut hdr_self).unwrap();
    hdr_self.extend_from_slice(&3u32.to_be_bytes());
    hdr_self.push(15);
    hdr_self.extend_from_slice(&blk);
    let (fe_hdr, out_hdr) = feed_err_out(&mut srv(), &hdr_self);
    assert_eq!(fe_hdr.error, H2Error::ProtocolError);
    assert_eq!(collect_frames(&out_hdr), vec![Frame::GoAway { last_stream_id: 0, error_code: ErrorCode::ProtocolError, debug_data: &[] }]);

    // PRIORITY self-dependency on an active stream is stream-scoped (emits RST_STREAM(PROTOCOL_ERROR)).
    let (mut c_p, mut s_p) = cli_srv();
    let sid = send_req_feed(&mut c_p, &mut s_p, &get4(b"self.example", b"/"), false);
    let mut prio_self = Vec::new();
    FrameHeader { length: 5, frame_type: FrameType::Priority, flags: 0, stream_id: sid }.encode_into(&mut prio_self).unwrap();
    prio_self.extend_from_slice(&sid.to_be_bytes());
    prio_self.push(15);
    let (fe_prio, out_prio) = feed_err_out(&mut s_p, &prio_self);
    assert_eq!(fe_prio.error, H2Error::StreamProtocolError);
    assert_eq!(collect_frames(&out_prio), vec![Frame::RstStream { stream_id: sid, error_code: ErrorCode::ProtocolError }]);
}

use super::common::NoClaimSink as NonContiguousBoundedSink;

#[test]
fn queued_goaway_under_backpressure_deduplicates_and_never_wedges() {
    let bad_settings = enc_raw_settings(&[(0x05, 1000)]);
    let mut s = super::common::srv_cfg(super::common::h2_cfg().with_require_preface(false).with_max_outbound_control_frames(1));
    let mut tiny = NonContiguousBoundedSink::new(10);
    let fe1 = s.feed_frame_into(&bad_settings, &mut tiny).unwrap_err();
    assert_eq!((fe1.error, fe1.written, s.local_goaway_last_stream_id()), (H2Error::ProtocolError, 0, None));

    // Second connection error while GOAWAY(0) is queued must NOT enqueue a duplicate GOAWAY
    // (otherwise max_outbound_control_frames=1 would fail with OutboundControlFrameLimitExceeded).
    let fe2 = s.feed_frame_into(&bad_settings, &mut tiny).unwrap_err();
    assert_eq!((fe2.error, fe2.written), (H2Error::ProtocolError, 0));

    // Direct send_goaway(0) while GOAWAY(0) is queued must not wedge subsequent queue flush.
    let mut direct_out = NonContiguousBoundedSink::new(64);
    let w_direct = s.send_goaway(0, ErrorCode::NoError, b"manual", &mut direct_out).unwrap();
    assert_eq!(w_direct, 23);
    assert_eq!(s.local_goaway_last_stream_id(), Some(0));

    // Flushing pending replies with a valid frame drains cleanly without ProtocolError wedge.
    let mut drain_out = NonContiguousBoundedSink::new(64);
    let ping_wire = ping_f(false, *b"12345678");
    let o = s.feed_frame_into(&ping_wire, &mut drain_out).unwrap();
    assert!(matches!(o.event, H2Event::Ping { ack: false, .. }));
    assert!(collect_frames(&drain_out.buf).contains(&Frame::Ping { ack: true, opaque_data: *b"12345678" }));
}

#[test]
fn non_contiguous_bounded_sink_data_padding_cl_and_zero_control_cap() {
    // 1. DATA padding + Content-Length accounting on a non-contiguous bounded sink.
    let (mut c, mut s) = (super::common::cli_cfg(super::common::h2_cfg().with_require_preface(false).with_outbound_padding(marbhttp_h2::H2PaddingPolicy::Fixed(7))), srv());
    let mut hdr_out = NonContiguousBoundedSink::new(256);
    let sid = c.send_request(&post5(b"pad.example", b"/upload", b"content-length", b"10"), false, &mut hdr_out).unwrap();
    s.feed_frame(&hdr_out.buf).unwrap();

    // Sink too small for padded frame rolls back cleanly without mutating windows or body count.
    let mut too_small = NonContiguousBoundedSink::new(12);
    assert_eq!(c.send_data_vectored(sid, &[b"hello", b"world"], true, &mut too_small).unwrap_err(), H2Error::BufferTooSmall);
    assert!(too_small.buf.is_empty());
    assert_eq!(c.stream_send_window(sid), Some(65_535));

    // Sufficient non-contiguous sink emits padded DATA (10 payload + 1 pad_len + 7 pad = 18 flow bytes, 10 CL bytes).
    let mut ok_sink = NonContiguousBoundedSink::new(64);
    let w = c.send_data_vectored(sid, &[b"hello", b"world"], true, &mut ok_sink).unwrap();
    assert_eq!(w, 9 + 18);
    assert_eq!(c.stream_send_window(sid), Some(65_535 - 18));
    assert_eq!(c.stream_state(sid), StreamState::HalfClosedLocal);
    let (ev, _) = s.feed_frame(&ok_sink.buf).unwrap();
    assert!(matches!(ev, H2Event::Data { stream_id, end_stream: true, data } if stream_id == sid && data == b"helloworld"));

    // 2. Zero control frame cap: precheck rejects undersized sink for PING cleanly, and queued GOAWAY hits OutboundControlFrameLimitExceeded.
    let mut s_zero = super::common::srv_cfg(super::common::h2_cfg().with_require_preface(false).with_max_outbound_control_frames(0));
    let fe_pre = s_zero.feed_frame_into(&ping_f(false, *b"00000000"), &mut NonContiguousBoundedSink::new(4)).unwrap_err();
    assert_eq!((fe_pre.error, fe_pre.consumed), (H2Error::BufferTooSmall, 0));
    let fe_cap = s_zero.feed_frame_into(&enc_raw_settings(&[(0x05, 1000)]), &mut NonContiguousBoundedSink::new(10)).unwrap_err();
    assert_eq!(fe_cap.error, H2Error::OutboundControlFrameLimitExceeded);
}

#[test]
fn refused_stream_records_local_reset_immediately_under_backpressure() {
    let mut s = super::common::srv_cfg(super::common::h2_cfg().with_require_preface(false).with_max_concurrent_streams(1));
    let req1 = enc_headers(&get4(b"refuse.example", b"/1"), 0);
    let req3 = enc_headers(&post5(b"refuse.example", b"/3", b"content-length", b"4"), 0);
    s.feed_frame(&hdr_f(1, false, true, &req1)).unwrap();

    // Stream 3 exceeds max_concurrent_streams=1 while output sink is full -> RST_STREAM queued.
    let mut tiny = NonContiguousBoundedSink::new(4);
    let fe = s.feed_frame_into(&hdr_f(3, false, true, &req3), &mut tiny).unwrap_err();
    assert_eq!((fe.error, fe.written), (H2Error::MaxConcurrentStreamsExceeded, 0));

    // Before pending_replies drains, peer sends DATA on refused stream 3 -> must NOT tear down connection!
    let mut drain = NonContiguousBoundedSink::new(128);
    let data_wire = data_f(3, true, b"body");
    let o = s.feed_frame_into(&data_wire, &mut drain).unwrap();
    assert_eq!(o.event, H2Event::Ignored { frame_type: FrameType::Data, stream_id: 3 });
    let frames = collect_frames(&drain.buf);
    assert!(frames.contains(&Frame::RstStream { stream_id: 3, error_code: ErrorCode::RefusedStream }));
}

#[test]
fn outbound_options_varied_path_never_bypasses_host_validation() {
    let mut c = super::common::cli_cfg(H2Config::strict().with_require_preface(false));
    let mut out = Vec::new();
    // 1. OPTIONS * without :authority or host is allowed and populates outbound encoder cache.
    let opts_star = [(b":method".as_slice(), b"OPTIONS".as_slice()), (b":scheme", b"http"), (b":path", b"*")];
    let sid1 = c.send_request(&opts_star, true, &mut out).unwrap();
    assert_eq!(sid1, 1);
    // Repeat once to ensure cache admission.
    out.clear();
    let sid3 = c.send_request(&opts_star, true, &mut out).unwrap();
    assert_eq!(sid3, 3);

    // 2. Varied OPTIONS /secret still without :authority or host MUST be rejected with MissingHost!
    out.clear();
    let opts_path = [(b":method".as_slice(), b"OPTIONS".as_slice()), (b":scheme", b"http"), (b":path", b"/secret")];
    let err = c.send_request(&opts_path, true, &mut out).unwrap_err();
    assert_eq!(err, H2Error::HeaderSecurity(SecureError::MissingHost));
    assert!(out.is_empty());
}

#[test]
fn extended_connect_finish_data_remove_cleans_stream_pending_release_no_leak() {
    let cfg = super::common::h2_cfg().with_require_preface(false).with_enable_connect_protocol(true).with_wt_max_sessions(4).with_window_update_threshold(32_768);
    let mut s = super::common::srv_cfg(cfg);
    let mut c = super::common::cli_cfg(cfg);
    let mut wire = Vec::new();
    s.send_settings(&[Setting { id: SettingId::EnableConnectProtocol, value: 1 }], &mut wire).unwrap();
    c.feed_frame(&wire).unwrap();
    let ext_req = [(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/session")];
    let mut out = Vec::new();
    for _ in 0..1_200u32 {
        wire.clear();
        let sid = c.send_request(&ext_req, false, &mut wire).unwrap();
        let (ev, _) = s.feed_frame(&wire).unwrap();
        assert!(matches!(ev, H2Event::RequestHeaders { stream_id, .. } if stream_id == sid));
        assert!(s.is_extended_connect_stream(sid));

        // Server responds 200 with END_STREAM -> stream transitions to HalfClosedLocal.
        out.clear();
        s.send_response(sid, &[(b":status", b"200")], true, &mut out).unwrap();
        assert_eq!(s.stream_state(sid), StreamState::HalfClosedLocal);
        c.feed_frame(&out).unwrap();
        c.close_local(sid);

        // Client sends first DATA chunk; server releases capacity below threshold (populates stream_pending_release).
        let d1 = data_f(sid, false, &[0xAB; 64]);
        let (ev, _) = s.feed_frame(&d1).unwrap();
        assert!(matches!(ev, H2Event::Data { stream_id, end_stream: false, .. } if stream_id == sid));
        out.clear();
        let _ = s.release_capacity(sid, 64, &mut out).unwrap();

        // Client closes stream with padded DATA + END_STREAM -> triggers finish_data_remove.
        wire.clear();
        encode_frame(&Frame::Data { stream_id: sid, end_stream: true, data: b"bye", pad_len: 4 }, &mut wire).unwrap();
        let (ev, _) = s.feed_frame(&wire).unwrap();
        assert!(matches!(ev, H2Event::Data { stream_id, end_stream: true, data } if stream_id == sid && data == b"bye"));
        assert_eq!(s.stream_state(sid), StreamState::Closed);
        assert_eq!(s.active_stream_count(), 0);

        // Flushing window updates for the closed stream MUST NOT emit a stream-level WINDOW_UPDATE.
        out.clear();
        let _ = s.flush_window_updates(Some(sid), &mut out).unwrap();
        for f in collect_frames(&out) {
            if let Frame::WindowUpdate { stream_id, .. } = f {
                assert_eq!(stream_id, 0, "stale stream WINDOW_UPDATE emitted for closed Extended CONNECT stream {sid}");
            }
        }
    }
}

#[test]
fn send_data_batch_segments_zero_copy_vectored_equivalence_and_partial_io() {
    let cfg = super::common::h2_cfg().with_require_preface(false).with_max_send_frame_size(64).with_outbound_padding(H2PaddingPolicy::Fixed(5));
    let mut c_flat = super::common::cli_cfg(cfg);
    let mut c_seg = super::common::cli_cfg(cfg);
    let mut tmp = Vec::new();
    let req = post5(b"batch.example", b"/upload", b"x-mode", b"batch");
    let (s1, s3, s5) = (c_flat.send_request(&req, false, &mut tmp).unwrap(), c_flat.send_request(&req, false, &mut tmp).unwrap(), c_flat.send_request(&req, false, &mut tmp).unwrap());
    tmp.clear();
    assert_eq!(c_seg.send_request(&req, false, &mut tmp).unwrap(), s1);
    assert_eq!(c_seg.send_request(&req, false, &mut tmp).unwrap(), s3);
    assert_eq!(c_seg.send_request(&req, false, &mut tmp).unwrap(), s5);

    let p1 = [0x11u8; 150]; // Splits across 3 DATA frames with max_send_frame_size = 64.
    let p3 = b"short-payload";
    let p5: &[u8] = &[];
    let items = [(s1, p1.as_slice(), false), (s3, p3.as_slice(), true), (s5, p5, true)];

    let mut flat_wire = Vec::new();
    let flat_n = c_flat.send_data_batch(&items, &mut flat_wire).unwrap();

    let mut segs = Vec::new();
    let seg_n = c_seg.send_data_batch_segments(&items, &mut segs).unwrap();
    assert_eq!(seg_n, flat_n);
    assert_eq!(FrameSegments::batch_wire_len(&segs), flat_wire.len());
    assert_eq!(segs.len(), 5); // 3 chunks for p1 + 1 for p3 + 1 empty FIN for p5.
    assert_eq!(segs[0].payload_segment().as_ptr(), p1.as_ptr());
    assert_eq!(segs[1].payload_segment().as_ptr(), p1[64..].as_ptr());
    assert_eq!(segs[2].payload_segment().as_ptr(), p1[128..].as_ptr());
    assert_eq!(segs[3].payload_segment().as_ptr(), p3.as_ptr());

    let mut gathered = Vec::new();
    FrameSegments::for_each_batch_slice(&segs, |s| gathered.extend_from_slice(s));
    assert_eq!(gathered, flat_wire);
    assert_eq!(c_seg.conn_send_window(), c_flat.conn_send_window());
    assert_eq!(c_seg.stream_state(s1), StreamState::Open);
    assert_eq!(c_seg.stream_state(s3), StreamState::HalfClosedLocal);
    assert_eq!(c_seg.stream_state(s5), StreamState::HalfClosedLocal);

    #[cfg(feature = "std")]
    {
        let mut tw = crate::common::ShortWriter::new(7);
        tw.interrupt_every = 3;
        let written = FrameSegments::write_batch_vectored_all(&segs, &mut tw).unwrap();
        assert_eq!(written, flat_wire.len());
        assert_eq!(tw.out, flat_wire);
    }
}

#[test]
fn frame_segments_control_and_header_encoders_match_encode_frame() {
    use marbhttp_h2::{encode_frame, ErrorCode, Frame, FrameSegments, PrioritySpec};
    let check = |frame: Frame<'_>, segs: FrameSegments<'_>| {
        let mut expected = Vec::new();
        let n = encode_frame(&frame, &mut expected).unwrap();
        assert_eq!(n, expected.len());
        assert_eq!(segs.wire_len(), expected.len());
        let mut got = Vec::new();
        segs.for_each_slice(|s| got.extend_from_slice(s));
        assert_eq!(got, expected);
        let segs_via_frame = FrameSegments::encode_frame(&frame).unwrap();
        let mut got2 = Vec::new();
        segs_via_frame.for_each_slice(|s| got2.extend_from_slice(s));
        assert_eq!(got2, expected);
    };

    let prio = PrioritySpec { exclusive: true, dependency: 3, weight: 42 };
    check(Frame::Priority { stream_id: 5, priority: prio }, FrameSegments::encode_priority(5, prio).unwrap());
    check(Frame::GoAway { last_stream_id: 7, error_code: ErrorCode::NoError, debug_data: b"bye" }, FrameSegments::encode_goaway(7, ErrorCode::NoError, b"bye").unwrap());
    check(Frame::PushPromise { stream_id: 1, end_headers: true, promised_stream_id: 2, header_block: b"\x82\x86", pad_len: 3 }, FrameSegments::encode_push_promise(1, true, 2, b"\x82\x86", 3).unwrap());
    check(Frame::Settings { ack: false, payload: &[0, 3, 0, 0, 0, 100] }, FrameSegments::encode_settings(false, &[0, 3, 0, 0, 0, 100]).unwrap());
    check(Frame::Settings { ack: true, payload: &[] }, FrameSegments::encode_settings(true, &[]).unwrap());
    check(Frame::PriorityUpdate { push: false, prioritized_element_id: 9, priority_field_value: b"u=1, i" }, FrameSegments::encode_priority_update(false, 9, b"u=1, i").unwrap());
    check(Frame::PriorityUpdate { push: true, prioritized_element_id: 2, priority_field_value: b"u=4" }, FrameSegments::encode_priority_update(true, 2, b"u=4").unwrap());
    check(
        Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: Some(prio), header_block: b"\x82\x84", pad_len: 2 },
        FrameSegments::encode_headers(1, false, true, Some(prio), b"\x82\x84", 2).unwrap(),
    );
    check(Frame::Continuation { stream_id: 1, end_headers: true, header_block: b"\x86" }, FrameSegments::encode_continuation(1, true, b"\x86").unwrap());
}
