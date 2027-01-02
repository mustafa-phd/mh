//! Integration tests for opt-in RFC 9113 §8.4 HTTP/2 Server Push (`ENABLE_PUSH`, `send_push_promise`, and `H2Event::PushPromise`).

use super::common::{
    as_pairs, assert_sink_too_small, cli, data_f, enc_headers, exchange_iws, exchange_settings, feed_all, get4, get5, hdr_f, owned_req, pf, ping_f, post4, pp_f, prio_upd_f, send_req_sid, send_resp_feed, srv, wu_f,
    STATUS_200,
};
use marbhttp_h2::{encode_frame, ErrorCode, Frame, H2Config, H2Connection, H2Error, H2Event, HpackEncoder, IndexingMode, Setting, SettingId, SliceSink, StreamPriority, StreamState};

fn pp_frame(enc: &mut HpackEncoder, stream_id: u32, promised_stream_id: u32, hdrs: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut blk = Vec::new();
    enc.encode_into(hdrs, &mut blk);
    pp_f(stream_id, true, promised_stream_id, &blk)
}

fn push_and_feed(srv: &mut H2Connection, cli: &mut H2Connection, sid: u32, auth: &[u8], path: &[u8]) -> u32 {
    let mut wire = Vec::new();
    let pid = srv.send_push_promise(sid, &get4(auth, path), &mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();
    pid
}

fn send_wu_feed(from: &mut H2Connection, to: &mut H2Connection, sid: u32, inc: u32) {
    let mut wire = Vec::new();
    from.send_window_update(sid, inc, &mut wire).unwrap();
    to.feed_frame(&wire).unwrap();
}

fn send_big_push(srv: &mut H2Connection, sid: u32, authority: &str, path: &str, out: &mut Vec<u8>) -> (u32, usize) {
    let h = owned_req("GET", authority, path, (0..40).map(|i| (format!("x-push-pad-{i:02}"), "v".repeat(500))));
    let refs = as_pairs(&h);
    (srv.send_push_promise(sid, &refs, out).unwrap(), refs.len())
}

fn handshake_push_enabled_with(cli_cfg: H2Config, srv_cfg: H2Config) -> (H2Connection, H2Connection) {
    let mut cli = super::common::cli_cfg(cli_cfg.with_require_preface(true).with_enable_push(true));
    let mut srv = super::common::srv_cfg(srv_cfg.with_require_preface(true).with_enable_push(true));
    let (mut c2s, mut s2c, mut srv_ack, mut cli_ack) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    cli.write_client_preface(&mut c2s).unwrap();
    cli.send_local_settings(&mut c2s).unwrap();
    srv.send_local_settings(&mut s2c).unwrap();
    let pos = srv.feed_preface(&c2s).unwrap();
    assert_eq!(srv.feed_frame_into(&c2s[pos..], &mut srv_ack).unwrap().event, H2Event::Settings { ack: false });
    assert!(srv.peer_enable_push() && srv.local_enable_push());
    assert_eq!(cli.feed_frame_into(&s2c, &mut cli_ack).unwrap().event, H2Event::Settings { ack: false });
    assert_eq!(cli.feed_frame(&srv_ack).unwrap().0, H2Event::Settings { ack: true });
    assert!(cli.local_enable_push() && !cli.peer_enable_push());
    assert_eq!(srv.feed_frame(&cli_ack).unwrap().0, H2Event::Settings { ack: true });
    (cli, srv)
}

fn handshake_push_enabled() -> (H2Connection, H2Connection) {
    handshake_push_enabled_with(super::common::h2_cfg(), super::common::h2_cfg())
}

fn open_get_request(cli: &mut H2Connection, srv: &mut H2Connection, authority: &[u8], path: &[u8]) -> u32 {
    send_req_sid(cli, srv, &get4(authority, path), true)
}

fn assert_cancelled_push_cap(cli: &mut H2Connection, wire: &[u8], sid: u32, pid: u32) -> usize {
    let (mut tiny12, mut exact13) = ([0u8; 12], [0u8; 13]);
    let fe = cli.feed_frame_into(wire, &mut SliceSink::new(&mut tiny12)).unwrap_err();
    assert_eq!((fe.error, fe.consumed, fe.written), (H2Error::BufferTooSmall, 0, 0));
    let out = cli.feed_frame_into(wire, &mut SliceSink::new(&mut exact13)).unwrap();
    assert_eq!((out.event, out.written), (H2Event::PushPromiseCancelled { stream_id: sid, promised_stream_id: pid }, 13));
    assert_eq!(pf(&exact13).0, Frame::RstStream { stream_id: pid, error_code: ErrorCode::Cancel });
    out.consumed
}

#[test]
fn server_push_disabled_by_default_for_security() {
    let (mut cli, mut srv, mut wire) = (cli(), srv(), Vec::new());
    assert!(!cli.local_enable_push() && !srv.local_enable_push());
    cli.send_local_settings(&mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();
    assert!(!srv.peer_enable_push());
    let sid = open_get_request(&mut cli, &mut srv, b"example.com", b"/");
    wire.clear();
    assert_eq!(srv.send_push_promise(sid, &get4(b"example.com", b"/style.css"), &mut wire), Err(H2Error::ProtocolError));
    assert!(wire.is_empty());
}

#[test]
fn server_push_full_e2e_get_head_info_data_trailers() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid = open_get_request(&mut cli, &mut srv, b"cdn.example", b"/");
    let mut s2c = Vec::new();
    let pid_get = srv.send_push_promise(sid, &get4(b"cdn.example", b"/app.css"), &mut s2c).unwrap();
    let head_modes = [
        (b":method".as_slice(), b"HEAD".as_slice(), IndexingMode::Indexed),
        (b":scheme", b"https", IndexingMode::Indexed),
        (b":authority", b"cdn.example", IndexingMode::Indexed),
        (b":path", b"/meta", IndexingMode::WithoutIndexing),
        (b"x-token", b"secret", IndexingMode::NeverIndexed),
    ];
    let pid_head = srv.send_push_promise_with_modes(sid, &head_modes, &mut s2c).unwrap();
    assert_eq!((pid_get, pid_head, srv.stream_state(pid_get)), (2, 4, StreamState::ReservedLocal));
    assert!(srv.is_pushed_stream(pid_get) && srv.is_pushed_stream(pid_head) && !srv.is_pushed_stream(sid));

    let (mut cli_out, mut off) = (Vec::new(), 0);
    for (exp_pid, exp_m, exp_p) in [(2u32, b"GET".as_slice(), b"/app.css".as_slice()), (4, b"HEAD", b"/meta")] {
        let out = cli.feed_frame_into(&s2c[off..], &mut cli_out).unwrap();
        assert_eq!(out.written, 0);
        let H2Event::PushPromise { stream_id, promised_stream_id, head } = out.event else { panic!("expected PushPromise") };
        assert_eq!((stream_id, promised_stream_id, head.method(cli.header_scratch()), head.path(cli.header_scratch())), (sid, exp_pid, exp_m, Some(exp_p)));
        assert!(cli.is_pushed_stream(exp_pid) && cli.stream_state(exp_pid) == StreamState::ReservedRemote);
        off += out.consumed;
    }
    assert_eq!(cli.send_data(pid_get, b"nope", true, &mut Vec::new()), Err(H2Error::StreamClosed));

    s2c.clear();
    srv.send_informational_response(pid_get, &[(b":status", b"103"), (b"link", b"</font.woff2>; rel=preload")], &mut s2c).unwrap();
    srv.send_response(pid_get, &[(b":status", b"200"), (b"content-type", b"text/css"), (b"content-length", b"11")], false, &mut s2c).unwrap();
    srv.send_data(pid_get, b"body{margin", false, &mut s2c).unwrap();
    srv.send_trailers(pid_get, &[(b"x-digest", b"sha256=ok")], &mut s2c).unwrap();
    srv.send_response(pid_head, &[(b":status", b"200"), (b"content-length", b"100")], true, &mut s2c).unwrap();
    assert_eq!((srv.stream_state(pid_get), srv.stream_state(pid_head)), (StreamState::Closed, StreamState::Closed));

    let (mut pos, mut step) = (0, 0u8);
    while pos < s2c.len() {
        let (ev, n) = cli.feed_frame(&s2c[pos..]).unwrap();
        pos += n;
        match (step, ev) {
            (0, H2Event::InformationalResponse { stream_id: 2, head }) => assert_eq!((head.status, cli.stream_state(2)), (103, StreamState::HalfClosedLocal)),
            (1, H2Event::Response { stream_id: 2, head, end_stream: false }) => assert_eq!(head.status, 200),
            (2, H2Event::Data { stream_id: 2, data: b"body{margin", end_stream: false }) => {}
            (3, H2Event::Trailers { stream_id: 2 }) => assert_eq!(cli.stream_state(2), StreamState::Closed),
            (4, H2Event::Response { stream_id: 4, head, end_stream: true }) => assert_eq!((head.status, cli.stream_state(4)), (200, StreamState::Closed)),
            other => panic!("unexpected step/event: {other:?}"),
        }
        step += 1;
    }
    assert_eq!(step, 5);

    send_resp_feed(&mut srv, &mut cli, sid, STATUS_200, true);
    assert_eq!((srv.active_stream_count(), cli.active_stream_count()), (0, 0));
}

#[test]
fn server_push_continuation_splitting_and_client_cancel() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid = open_get_request(&mut cli, &mut srv, b"big.example", b"/");
    let mut s2c = Vec::new();
    let (pid, hdr_count) = send_big_push(&mut srv, sid, "big.example", "/large.js", &mut s2c);
    assert_eq!(pid, 2);

    let (mut saw_cont, mut saw_push) = (false, false);
    feed_all(&mut cli, &s2c, |ev| match ev {
        H2Event::ContinuationPending { stream_id } => {
            assert_eq!(stream_id, sid);
            saw_cont = true;
        }
        H2Event::PushPromise { stream_id, promised_stream_id, head } => {
            assert_eq!((stream_id, promised_stream_id, head.header_count), (sid, pid, hdr_count));
            saw_push = true;
        }
        other => panic!("unexpected event: {other:?}"),
    });
    assert!(saw_cont && saw_push);

    let mut c2s = Vec::new();
    cli.send_rst_stream(pid, ErrorCode::Cancel, &mut c2s).unwrap();
    assert_eq!(srv.feed_frame(&c2s).unwrap().0, H2Event::RstStream { stream_id: pid, error_code: ErrorCode::Cancel });
    assert_eq!((cli.stream_state(pid), srv.stream_state(pid)), (StreamState::Closed, StreamState::Closed));
}

#[test]
fn server_push_validation_errors_and_dynamic_disable() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid = open_get_request(&mut cli, &mut srv, b"val.example", b"/");
    let mut wire = Vec::new();
    assert_eq!(cli.send_push_promise(sid, &get4(b"val.example", b"/a"), &mut wire), Err(H2Error::ProtocolError));
    for (target_sid, hdrs) in [(sid, post4(b"val.example", b"/a").as_slice()), (sid, &get5(b"val.example", b"/a", b"content-length", b"0")), (99, &get4(b"val.example", b"/a"))] {
        assert_eq!(srv.send_push_promise(target_sid, hdrs, &mut wire), Err(H2Error::ProtocolError));
    }
    assert!(wire.is_empty());

    assert_sink_too_small(8, |s| srv.send_push_promise(sid, &get4(b"val.example", b"/rollback"), s).map(|_| 0));
    assert_eq!(srv.last_local_stream_id(), 0);

    let mut enc = HpackEncoder::new(4096);
    let bad_pp = pp_frame(&mut enc, sid, 2, &post4(b"val.example", b"/bad"));
    let fe = cli.feed_frame_into(&bad_pp, &mut Vec::new()).unwrap_err();
    assert!(fe.error == H2Error::StreamProtocolError && fe.written > 0);
    assert_eq!((cli.stream_state(sid), cli.stream_state(2)), (StreamState::HalfClosedLocal, StreamState::Closed));

    exchange_settings(&mut cli, &mut srv, &[Setting { id: SettingId::EnablePush, value: 0 }]);
    assert!(!srv.peer_enable_push() && !cli.local_enable_push());
    assert_eq!(srv.send_push_promise(sid, &get4(b"val.example", b"/late"), &mut wire), Err(H2Error::ProtocolError));
    assert_eq!(cli.feed_frame(&pp_frame(&mut enc, sid, 4, &get4(b"val.example", b"/after-disable"))), Err(H2Error::ProtocolError));
}

#[test]
fn server_push_directional_and_reserved_stream_concurrency() {
    let (mut cli, mut srv) = handshake_push_enabled_with(super::common::h2_cfg().with_max_concurrent_streams(1), super::common::h2_cfg().with_max_concurrent_streams(1));
    let sid = open_get_request(&mut cli, &mut srv, b"conc.example", b"/");
    let mut s2c = Vec::new();
    let pids = [b"/a.js".as_slice(), b"/b.js", b"/c.js"].map(|p| srv.send_push_promise(sid, &get4(b"conc.example", p), &mut s2c).unwrap());
    assert_eq!(pids, [2, 4, 6]);
    assert!(pids.iter().all(|&p| srv.stream_state(p) == StreamState::ReservedLocal));

    let mut pos = 0;
    for expected in pids {
        let (ev, n) = cli.feed_frame(&s2c[pos..]).unwrap();
        assert!(matches!(ev, H2Event::PushPromise { promised_stream_id, .. } if promised_stream_id == expected));
        assert_eq!(cli.stream_state(expected), StreamState::ReservedRemote);
        pos += n;
    }

    s2c.clear();
    srv.send_response(2, STATUS_200, false, &mut s2c).unwrap();
    assert_eq!(srv.stream_state(2), StreamState::HalfClosedRemote);

    let mut blocked = Vec::new();
    assert_eq!((srv.send_response(4, STATUS_200, false, &mut blocked), blocked.is_empty()), (Err(H2Error::MaxConcurrentStreamsExceeded), true));

    assert!(matches!(cli.feed_frame(&s2c).unwrap().0, H2Event::Response { stream_id: 2, end_stream: false, .. }));
    assert_eq!(cli.stream_state(2), StreamState::HalfClosedLocal);
    assert_eq!(cli.feed_frame(&hdr_f(6, false, true, &enc_headers(STATUS_200, 4096))), Err(H2Error::MaxConcurrentStreamsExceeded));

    s2c.clear();
    srv.send_data(2, b"ok", true, &mut s2c).unwrap();
    cli.feed_frame(&s2c).unwrap();
    assert_eq!((srv.stream_state(2), cli.stream_state(2)), (StreamState::Closed, StreamState::Closed));

    send_resp_feed(&mut srv, &mut cli, 4, STATUS_200, true);
    assert_eq!(cli.stream_state(4), StreamState::Closed);
}

#[test]
fn server_push_reserved_state_frame_restrictions() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid = open_get_request(&mut cli, &mut srv, b"res.example", b"/");
    let pid = push_and_feed(&mut srv, &mut cli, sid, b"res.example", b"/r.css");
    assert_eq!((srv.stream_state(pid), cli.stream_state(pid)), (StreamState::ReservedLocal, StreamState::ReservedRemote));

    let wu = wu_f(pid, 1024);
    assert_eq!(srv.feed_frame(&wu).unwrap().0, H2Event::WindowUpdate { stream_id: pid, increment: 1024 });
    assert_eq!(srv.feed_frame(&data_f(pid, false, b"x")), Err(H2Error::ProtocolError));
    assert_eq!(srv.feed_frame(&hdr_f(pid, true, true, &enc_headers(&get4(b"res.example", b"/x"), 4096))), Err(H2Error::ProtocolError));
    assert_eq!(cli.feed_frame(&wu), Err(H2Error::ProtocolError));
}

#[test]
fn server_push_goaway_monotonicity_on_refused_push_promise() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid = open_get_request(&mut cli, &mut srv, b"go.example", b"/");
    let mut s2c = Vec::new();
    assert_eq!(srv.send_push_promise(sid, &get4(b"go.example", b"/1.js"), &mut s2c).unwrap(), 2);
    assert!(matches!(cli.feed_frame(&s2c).unwrap().0, H2Event::PushPromise { promised_stream_id: 2, .. }));
    assert_eq!(cli.last_remote_stream_id(), 2);

    let mut goaway_wire = Vec::new();
    cli.send_goaway(2, ErrorCode::NoError, b"", &mut goaway_wire).unwrap();
    s2c.clear();
    assert_eq!(srv.send_push_promise(sid, &get4(b"go.example", b"/2.js"), &mut s2c).unwrap(), 4);
    assert_eq!(cli.feed_frame(&s2c).unwrap().0, H2Event::PushPromiseCancelled { stream_id: sid, promised_stream_id: 4 });
    assert_eq!(cli.last_remote_stream_id(), 2);

    goaway_wire.clear();
    cli.send_goaway(cli.last_remote_stream_id(), ErrorCode::NoError, b"bye", &mut goaway_wire).unwrap();
    assert!(!goaway_wire.is_empty());
}

#[test]
fn server_settings_enable_push_zero_does_not_disable_outbound_push() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid = open_get_request(&mut cli, &mut srv, b"ep.example", b"/");
    exchange_settings(&mut srv, &mut cli, &[Setting { id: SettingId::EnablePush, value: 0 }]);
    assert!(srv.local_enable_push() && srv.peer_enable_push());

    let mut s2c = Vec::new();
    assert_eq!(srv.send_push_promise(sid, &get4(b"ep.example", b"/still-works.css"), &mut s2c).unwrap(), 2);
    assert!(matches!(cli.feed_frame(&s2c).unwrap().0, H2Event::PushPromise { promised_stream_id: 2, .. }));
}

#[test]
fn server_push_priority_update_reorders_active_pushed_streams() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid = open_get_request(&mut cli, &mut srv, b"prio.example", b"/");
    let mut s2c = Vec::new();
    let p2 = srv.send_push_promise(sid, &get4(b"prio.example", b"/slow.js"), &mut s2c).unwrap();
    let p4 = srv.send_push_promise(sid, &get4(b"prio.example", b"/critical.css"), &mut s2c).unwrap();
    assert_eq!((p2, p4), (2, 4));

    for (pid, val, exp) in [(p4, b"u=0, i".as_slice(), StreamPriority::new(0, true)), (p2, b"u=6".as_slice(), StreamPriority::new(6, false))] {
        assert_eq!(srv.feed_frame(&prio_upd_f(true, pid, val)).unwrap().0, H2Event::PriorityUpdate { push: true, prioritized_element_id: pid, priority_field_value: val });
        assert_eq!(srv.stream_priority(pid), exp);
    }

    s2c.clear();
    srv.send_response(p2, STATUS_200, false, &mut s2c).unwrap();
    srv.send_response(p4, STATUS_200, false, &mut s2c).unwrap();
    assert!(srv.set_stream_data_ready(p2, true) && srv.set_stream_data_ready(p4, true));
    assert_eq!(srv.next_writable_stream(), Some(p4));

    srv.feed_frame(&prio_upd_f(true, p2, b"u=1, i")).unwrap();
    assert_eq!(srv.stream_priority(p2), StreamPriority::new(1, true));

    let orig_s1 = srv.stream_priority(sid);
    assert_eq!(srv.feed_frame(&prio_upd_f(true, 98, b"u=0")).unwrap().0, H2Event::PriorityUpdate { push: true, prioritized_element_id: 98, priority_field_value: b"u=0" });
    assert_eq!(encode_frame(&Frame::PriorityUpdate { push: true, prioritized_element_id: sid, priority_field_value: b"u=0" }, &mut Vec::new()), Err(H2Error::InvalidStreamId));
    assert_eq!(srv.stream_priority(sid), orig_s1);
}

#[test]
fn server_push_reply_capacity_precheck_on_cancelled_push_promise() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let (sid1, sid3) = (open_get_request(&mut cli, &mut srv, b"cap.example", b"/1"), open_get_request(&mut cli, &mut srv, b"cap.example", b"/3"));
    let p2 = push_and_feed(&mut srv, &mut cli, sid1, b"cap.example", b"/a");
    cli.send_goaway(p2, ErrorCode::NoError, b"", &mut Vec::new()).unwrap();

    let mut s2c = Vec::new();
    let p4 = srv.send_push_promise(sid1, &get4(b"cap.example", b"/b"), &mut s2c).unwrap();
    assert_eq!((p4, assert_cancelled_push_cap(&mut cli, &s2c, sid1, p4)), (4, s2c.len()));

    cli.send_rst_stream(sid3, ErrorCode::Cancel, &mut Vec::new()).unwrap();
    s2c.clear();
    let (p6, _) = send_big_push(&mut srv, sid3, "cap.example", "/big-cancel", &mut s2c);
    assert_eq!(p6, 6);

    let mut pos = 0;
    while pos < s2c.len() {
        if matches!(pf(&s2c[pos..]).0, Frame::Continuation { end_headers: true, .. }) {
            pos += assert_cancelled_push_cap(&mut cli, &s2c[pos..], sid3, p6);
        } else {
            let out_m = cli.feed_frame_into(&s2c[pos..], &mut SliceSink::new(&mut [])).unwrap();
            assert_eq!((out_m.event, out_m.written), (H2Event::ContinuationPending { stream_id: sid3 }, 0));
            pos += out_m.consumed;
        }
    }
    assert_eq!(pos, s2c.len());
}

#[test]
fn server_push_reserved_remote_cap_prevents_client_oom_and_reclaims_capacity() {
    let (mut cli, mut srv) = handshake_push_enabled_with(super::common::h2_cfg().with_max_concurrent_streams(12).with_max_rst_stream_per_conn(64), super::common::h2_cfg());
    let sid = open_get_request(&mut cli, &mut srv, b"oom.example", b"/");
    assert_eq!(cli.active_stream_count(), 1);

    let (mut enc, mut next_pid) = (HpackEncoder::new(4096), 2u32);
    for i in 0..12u32 {
        let raw = pp_frame(&mut enc, sid, next_pid, &get4(b"oom.example", format!("/asset-{i:03}.js").as_bytes()));
        let (ev, n) = cli.feed_frame(&raw).unwrap();
        assert!(n == raw.len() && matches!(ev, H2Event::PushPromise { promised_stream_id, .. } if promised_stream_id == next_pid));
        next_pid += 2;
    }
    assert_eq!(cli.active_stream_count(), 13);

    for i in 12..20u32 {
        let raw = pp_frame(&mut enc, sid, next_pid, &get4(b"oom.example", format!("/asset-{i:03}.js").as_bytes()));
        let mut reply = Vec::new();
        let fe = cli.feed_frame_into(&raw, &mut reply).unwrap_err();
        assert_eq!((fe.error, fe.consumed, cli.active_stream_count()), (H2Error::MaxConcurrentStreamsExceeded, raw.len(), 13));
        assert_eq!(pf(&reply).0, Frame::RstStream { stream_id: next_pid, error_code: ErrorCode::RefusedStream });
        next_pid += 2;
    }

    cli.send_rst_stream(2, ErrorCode::Cancel, &mut Vec::new()).unwrap();
    assert_eq!(cli.active_stream_count(), 12);

    assert!(matches!(cli.feed_frame(&hdr_f(4, true, true, &enc_headers(STATUS_200, 4096))).unwrap().0, H2Event::Response { stream_id: 4, end_stream: true, .. }));
    assert_eq!(cli.active_stream_count(), 11);

    for _ in 0..2 {
        assert!(matches!(cli.feed_frame(&pp_frame(&mut enc, sid, next_pid, &get4(b"oom.example", b"/reclaimed.js"))).unwrap().0, H2Event::PushPromise { promised_stream_id, .. } if promised_stream_id == next_pid));
        next_pid += 2;
    }
    assert_eq!(cli.active_stream_count(), 13);

    assert!((0..80).any(|_| {
        let raw = pp_frame(&mut enc, sid, next_pid, &get4(b"oom.example", b"/flood.js"));
        next_pid += 2;
        match cli.feed_frame(&raw).unwrap_err() {
            H2Error::RapidResetLimitExceeded => true,
            err => {
                assert_eq!(err, H2Error::MaxConcurrentStreamsExceeded);
                false
            }
        }
    }));
}

#[test]
fn server_push_interleaved_with_ping_does_not_bypass_control_frame_flood_guard() {
    let (mut cli, mut srv) = handshake_push_enabled_with(super::common::h2_cfg().with_max_concurrent_streams(32).with_max_control_frames(6), super::common::h2_cfg());
    let sid = open_get_request(&mut cli, &mut srv, b"flood.example", b"/");
    let (mut enc, mut next_pid, mut hit_limit) = (HpackEncoder::new(4096), 2u32, false);
    for i in 0..12u8 {
        cli.feed_frame(&pp_frame(&mut enc, sid, next_pid, &get4(b"flood.example", b"/p"))).unwrap();
        next_pid += 2;
        match cli.feed_frame(&ping_f(false, [i; 8])) {
            Ok((H2Event::Ping { ack: false, .. }, _)) => {}
            Err(H2Error::ControlFrameLimitExceeded) => {
                hit_limit = true;
                break;
            }
            other => panic!("unexpected ping result: {other:?}"),
        }
    }
    assert!(hit_limit);
}

#[test]
fn server_push_uses_reserved_local_cap_under_high_client_concurrency() {
    let (mut cli, mut srv) = handshake_push_enabled_with(super::common::h2_cfg().with_max_concurrent_streams(2), super::common::h2_cfg().with_max_concurrent_streams(16).with_max_local_concurrent_streams(3));
    let client_sids: Vec<u32> = (0..6u32).map(|i| open_get_request(&mut cli, &mut srv, b"conc.example", format!("/req-{i}").as_bytes())).collect();
    assert_eq!(srv.active_stream_count(), 6);

    let mut out = Vec::new();
    let [p2, p4, p6] = [b"/p2".as_slice(), b"/p4", b"/p6"].map(|p| srv.send_push_promise(client_sids[0], &get4(b"conc.example", p), &mut out).unwrap());
    assert_eq!((p2, p4, p6), (2, 4, 6));
    assert_eq!(srv.send_push_promise(client_sids[0], &get4(b"conc.example", b"/p8"), &mut out), Err(H2Error::MaxConcurrentStreamsExceeded));

    out.clear();
    srv.send_response(p2, STATUS_200, false, &mut out).unwrap();
    srv.send_response(p4, STATUS_200, false, &mut out).unwrap();
    assert_eq!(srv.send_response(p6, STATUS_200, false, &mut out), Err(H2Error::MaxConcurrentStreamsExceeded));

    assert_eq!(srv.send_push_promise(client_sids[0], &get4(b"conc.example", b"/p8"), &mut out).unwrap(), 8);
    srv.send_rst_stream(p6, ErrorCode::Cancel, &mut out).unwrap();
    assert_eq!(srv.send_push_promise(client_sids[0], &get4(b"conc.example", b"/p10"), &mut out).unwrap(), 10);
}

#[test]
fn server_push_reserved_stream_windows_sync_on_activation() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid = open_get_request(&mut cli, &mut srv, b"sync.example", b"/");
    let (p2, p4) = (push_and_feed(&mut srv, &mut cli, sid, b"sync.example", b"/a.js"), push_and_feed(&mut srv, &mut cli, sid, b"sync.example", b"/b.js"));
    assert_eq!((srv.stream_state(p2), cli.stream_state(p2)), (StreamState::ReservedLocal, StreamState::ReservedRemote));

    send_wu_feed(&mut cli, &mut srv, p4, 500);
    exchange_iws(&mut cli, &mut srv, 100_000);

    let mut wire = Vec::new();
    srv.send_response(p2, STATUS_200, false, &mut wire).unwrap();
    srv.send_response(p4, STATUS_200, false, &mut wire).unwrap();
    assert_eq!((srv.stream_send_window(p2), srv.stream_send_window(p4)), (Some(100_000), Some(100_500)));
    feed_all(&mut cli, &wire, |_| {});
    assert_eq!((cli.stream_recv_window(p2), cli.stream_recv_window(p4)), (Some(100_000), Some(100_500)));
}

#[test]
fn server_push_reserved_local_rejects_window_update_and_detects_activation_overflow() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid = open_get_request(&mut cli, &mut srv, b"win.example", b"/");
    let (p2, p4) = (push_and_feed(&mut srv, &mut cli, sid, b"win.example", b"/p2"), push_and_feed(&mut srv, &mut cli, sid, b"win.example", b"/p4"));
    assert_eq!((srv.stream_state(p2), cli.stream_state(p2)), (StreamState::ReservedLocal, StreamState::ReservedRemote));

    let mut wire = Vec::new();
    assert_eq!(srv.send_window_update(p2, 4096, &mut wire), Err(H2Error::ProtocolError));
    assert!(wire.is_empty());
    assert_eq!(srv.replenish_recv_window(p2, 4096), Err(H2Error::ProtocolError));

    exchange_iws(&mut cli, &mut srv, 80_000);
    send_resp_feed(&mut srv, &mut cli, p2, STATUS_200, false);
    assert_eq!((srv.stream_send_window(p2), cli.stream_recv_window(p2)), (Some(80_000), Some(80_000)));

    let max_win: u32 = (1u32 << 31) - 1;
    send_wu_feed(&mut cli, &mut srv, p4, max_win - 80_000);
    wire.clear();
    assert_eq!(cli.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 90_000 }], &mut wire), Err(H2Error::WindowOverflow));
    assert!(wire.is_empty() && cli.pending_settings_acks() == 0);
    srv.feed_frame(&crate::set_f(&[Setting { id: SettingId::InitialWindowSize, value: 90_000 }])).unwrap();

    wire.clear();
    assert_eq!(srv.send_response(p4, STATUS_200, false, &mut wire), Err(H2Error::WindowOverflow));
    assert!(wire.is_empty() && srv.stream_state(p4) == StreamState::ReservedLocal);

    let (mut cli2, mut srv2) = (super::common::cli_cfg(super::common::h2_cfg().with_enable_push(true)), super::common::srv_cfg(super::common::h2_cfg().with_enable_push(true)));
    exchange_settings(&mut cli2, &mut srv2, &[Setting { id: SettingId::EnablePush, value: 1 }]);
    let s1 = open_get_request(&mut cli2, &mut srv2, b"win2.example", b"/");
    let p6 = push_and_feed(&mut srv2, &mut cli2, s1, b"win2.example", b"/p6");
    cli2.send_window_update(p6, max_win - 65_535 - 10, &mut Vec::new()).unwrap();
    wire.clear();
    assert_eq!(cli2.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 66_535 }], &mut wire), Err(H2Error::WindowOverflow));
    assert!(wire.is_empty() && cli2.pending_settings_acks() == 0);
}

#[test]
fn server_push_interleaved_window_update_preserves_overflow_lookup() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let [s1, s3, s5, s7] = [b"/1".as_slice(), b"/3", b"/5", b"/7"].map(|p| open_get_request(&mut cli, &mut srv, b"push.example", p));
    assert_eq!((s1, s3, s5, s7), (1, 3, 5, 7));

    // Look up earlier stream 3 via WINDOW_UPDATE before inserting pushed even stream IDs.
    send_wu_feed(&mut cli, &mut srv, s3, 1024);
    let p2 = push_and_feed(&mut srv, &mut cli, s1, b"push.example", b"/p2");
    send_wu_feed(&mut cli, &mut srv, s3, 1024);
    let p4 = push_and_feed(&mut srv, &mut cli, s1, b"push.example", b"/p4");
    assert_eq!((p2, p4), (2, 4));

    // Mutate lookup cache to stream 5 on both client and server.
    send_wu_feed(&mut cli, &mut srv, s5, 1024);
    assert_eq!((cli.stream_state(p4), srv.stream_state(p4)), (StreamState::ReservedRemote, StreamState::ReservedLocal));

    // HEADERS and DATA on pushed stream 4 must succeed without ConnectionStreamClosed.
    let mut wire = Vec::new();
    srv.send_response(p4, STATUS_200, false, &mut wire).unwrap();
    srv.send_data(p4, b"pushed-ok", true, &mut wire).unwrap();
    let (ev1, c1) = cli.feed_frame(&wire).unwrap();
    let (ev2, c2) = cli.feed_frame(&wire[c1..]).unwrap();
    assert!(matches!(ev1, H2Event::Response { stream_id: 4, head, end_stream: false } if head.status == 200));
    assert!(matches!(ev2, H2Event::Data { stream_id: 4, data: b"pushed-ok", end_stream: true }));
    assert_eq!((c1 + c2, cli.stream_state(p4)), (wire.len(), StreamState::Closed));

    // All remaining client and pushed streams remain addressable on both sides.
    for sid in [s1, s3, s5, s7] {
        assert_eq!((cli.stream_state(sid), srv.stream_state(sid)), (StreamState::HalfClosedLocal, StreamState::HalfClosedRemote));
    }
    assert_eq!((cli.stream_state(p2), srv.stream_state(p2)), (StreamState::ReservedRemote, StreamState::ReservedLocal));
    send_resp_feed(&mut srv, &mut cli, p2, STATUS_200, true);
    assert_eq!((cli.stream_state(p2), srv.stream_state(p2)), (StreamState::Closed, StreamState::Closed));
}

#[test]
fn server_push_reserved_window_update_reconciles_positive_and_negative_iws_deltas() {
    let max_win: u32 = (1u32 << 31) - 1;
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid = open_get_request(&mut cli, &mut srv, b"reconcile.example", b"/");
    let p2 = push_and_feed(&mut srv, &mut cli, sid, b"reconcile.example", b"/pos");
    let p4 = push_and_feed(&mut srv, &mut cli, sid, b"reconcile.example", b"/neg");
    assert_eq!((srv.stream_state(p2), cli.stream_state(p2)), (StreamState::ReservedLocal, StreamState::ReservedRemote));

    // Positive SETTINGS_INITIAL_WINDOW_SIZE delta before WINDOW_UPDATE.
    exchange_iws(&mut cli, &mut srv, 80_000);
    assert_eq!((srv.stream_send_window(p2), cli.stream_recv_window(p2)), (Some(80_000), Some(80_000)));
    assert_eq!((srv.stream_recv_window(p2), cli.stream_send_window(p2)), (Some(65_535), Some(65_535)));
    assert_eq!(srv.available_send_window(p2), Some(65_535)); // min(conn_send=65_535, stream_send=80_000)

    // Outbound client WINDOW_UPDATE overflowing effective 80_000 window must fail without emitting wire bytes.
    let overflow_inc = max_win - 70_000;
    let mut wire = Vec::new();
    assert_eq!(cli.send_window_update(p2, overflow_inc, &mut wire), Err(H2Error::WindowOverflow));
    assert!(wire.is_empty());
    // Inbound server WINDOW_UPDATE overflowing effective 80_000 window must fail with StreamFlowControlError.
    assert_eq!(srv.feed_frame(&wu_f(p2, overflow_inc)), Err(H2Error::StreamFlowControlError));
    assert_eq!(srv.stream_state(p2), StreamState::Closed);

    // Negative SETTINGS_INITIAL_WINDOW_SIZE delta before WINDOW_UPDATE on p4.
    exchange_iws(&mut cli, &mut srv, 10_000);
    assert_eq!((srv.stream_send_window(p4), cli.stream_recv_window(p4)), (Some(10_000), Some(10_000)));
    assert_eq!(srv.available_send_window(p4), Some(10_000));

    // Incrementing up to MAX_WINDOW_SIZE relative to reduced 10_000 window must succeed on both sides.
    let valid_inc = max_win - 10_000;
    send_wu_feed(&mut cli, &mut srv, p4, valid_inc);
    assert_eq!((srv.stream_send_window(p4), cli.stream_recv_window(p4)), (Some(max_win as i64), Some(max_win as i64)));

    // Subsequent negative delta after WINDOW_UPDATE must apply cleanly without double-counting prior deltas.
    exchange_iws(&mut cli, &mut srv, 5_000);
    let expected = (max_win - 5_000) as i64;
    assert_eq!((srv.stream_send_window(p4), cli.stream_recv_window(p4)), (Some(expected), Some(expected)));
    send_resp_feed(&mut srv, &mut cli, p4, STATUS_200, false);
    assert_eq!((srv.stream_send_window(p4), cli.stream_recv_window(p4)), (Some(expected), Some(expected)));
}
