//! Integration tests for opt-in RFC 9113 §8.4 HTTP/2 Server Push (`ENABLE_PUSH`, `send_push_promise`, and `H2Event::PushPromise`).

mod common;

use common::{enc_frame, enc_headers, hdr_f};
use marbhttp_h2::{encode_frame, parse_frame, ErrorCode, Frame, H2Config, H2Connection, H2Error, H2Event, HpackEncoder, IndexingMode, Setting, SettingId, SliceSink, StreamPriority, StreamState};

const STATUS_200: &[(&[u8], &[u8])] = &[(b":status", b"200")];

fn get_hdrs<'a>(authority: &'a [u8], path: &'a [u8]) -> [(&'a [u8], &'a [u8]); 4] {
    [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", authority), (b":path", path)]
}

fn pp_frame(enc: &mut HpackEncoder, stream_id: u32, promised_stream_id: u32, hdrs: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut blk = Vec::new();
    enc.encode_into(hdrs, &mut blk);
    enc_frame(&Frame::PushPromise { stream_id, end_headers: true, promised_stream_id, header_block: &blk, pad_len: 0 })
}

fn big_push_hdrs(authority: &str, path: &str) -> Vec<(String, String)> {
    let mut h = vec![(":method".into(), "GET".into()), (":scheme".into(), "https".into()), (":authority".into(), authority.into()), (":path".into(), path.into())];
    for i in 0..40 {
        h.push((format!("x-push-pad-{i:02}"), "v".repeat(500)));
    }
    h
}

fn handshake_push_enabled_with(cli_cfg: H2Config, srv_cfg: H2Config) -> (H2Connection, H2Connection) {
    let mut cli = H2Connection::new_client(cli_cfg.with_require_preface(true).with_enable_push(true));
    let mut srv = H2Connection::new(srv_cfg.with_require_preface(true).with_enable_push(true));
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
    handshake_push_enabled_with(H2Config::new(), H2Config::new())
}

fn open_get_request(cli: &mut H2Connection, srv: &mut H2Connection, authority: &[u8], path: &[u8]) -> u32 {
    let mut wire = Vec::new();
    let sid = cli.send_request(&get_hdrs(authority, path), true, &mut wire).unwrap();
    let (H2Event::RequestHeaders { stream_id, .. }, consumed) = srv.feed_frame(&wire).unwrap() else { panic!("expected RequestHeaders") };
    assert_eq!((stream_id, consumed), (sid, wire.len()));
    sid
}

fn assert_cancelled_push_cap(cli: &mut H2Connection, wire: &[u8], sid: u32, pid: u32) -> usize {
    let (mut tiny12, mut exact13) = ([0u8; 12], [0u8; 13]);
    let fe = cli.feed_frame_into(wire, &mut SliceSink::new(&mut tiny12)).unwrap_err();
    assert_eq!((fe.error, fe.consumed, fe.written), (H2Error::BufferTooSmall, 0, 0));
    let out = cli.feed_frame_into(wire, &mut SliceSink::new(&mut exact13)).unwrap();
    assert_eq!((out.event, out.written), (H2Event::PushPromiseCancelled { stream_id: sid, promised_stream_id: pid }, 13));
    assert_eq!(parse_frame(&exact13, 16_384).unwrap().0, Frame::RstStream { stream_id: pid, error_code: ErrorCode::Cancel });
    out.consumed
}

#[test]
fn server_push_disabled_by_default_for_security() {
    let (mut cli, mut srv, mut wire) = (H2Connection::new_client(H2Config::new()), H2Connection::new(H2Config::new()), Vec::new());
    assert!(!cli.local_enable_push() && !srv.local_enable_push());
    cli.send_local_settings(&mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();
    assert!(!srv.peer_enable_push());
    wire.clear();
    let sid = cli.send_request(&get_hdrs(b"example.com", b"/"), true, &mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();
    wire.clear();
    assert_eq!(srv.send_push_promise(sid, &get_hdrs(b"example.com", b"/style.css"), &mut wire), Err(H2Error::ProtocolError));
    assert!(wire.is_empty());
}

#[test]
fn server_push_full_e2e_get_head_info_data_trailers() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid = open_get_request(&mut cli, &mut srv, b"cdn.example", b"/");
    let mut s2c = Vec::new();
    let pid_get = srv.send_push_promise(sid, &get_hdrs(b"cdn.example", b"/app.css"), &mut s2c).unwrap();
    let pid_head = srv
        .send_push_promise_with_modes(
            sid,
            &[
                (b":method", b"HEAD", IndexingMode::Indexed),
                (b":scheme", b"https", IndexingMode::Indexed),
                (b":authority", b"cdn.example", IndexingMode::Indexed),
                (b":path", b"/meta", IndexingMode::WithoutIndexing),
                (b"x-token", b"secret", IndexingMode::NeverIndexed),
            ],
            &mut s2c,
        )
        .unwrap();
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

    let mut pos = 0;
    let (H2Event::InformationalResponse { stream_id: s, head: h }, n) = cli.feed_frame(&s2c[pos..]).unwrap() else { panic!("expected 103") };
    assert_eq!((s, h.status, cli.stream_state(2)), (2, 103, StreamState::HalfClosedLocal));
    pos += n;
    let (H2Event::Response { stream_id: s, head: h, end_stream }, n) = cli.feed_frame(&s2c[pos..]).unwrap() else { panic!("expected 200") };
    assert_eq!((s, h.status, end_stream), (2, 200, false));
    pos += n;
    let (H2Event::Data { stream_id: s, data, end_stream }, n) = cli.feed_frame(&s2c[pos..]).unwrap() else { panic!("expected DATA") };
    assert_eq!((s, data, end_stream), (2, b"body{margin".as_slice(), false));
    pos += n;
    let (H2Event::Trailers { stream_id: s }, n) = cli.feed_frame(&s2c[pos..]).unwrap() else { panic!("expected Trailers") };
    assert_eq!((s, cli.stream_state(2)), (2, StreamState::Closed));
    pos += n;
    let (H2Event::Response { stream_id: s, head: h, end_stream }, n) = cli.feed_frame(&s2c[pos..]).unwrap() else { panic!("expected HEAD 200") };
    assert_eq!((s, h.status, end_stream, cli.stream_state(4), pos + n), (4, 200, true, StreamState::Closed, s2c.len()));

    s2c.clear();
    srv.send_response(sid, STATUS_200, true, &mut s2c).unwrap();
    let (H2Event::Response { stream_id: s, end_stream: true, .. }, _) = cli.feed_frame(&s2c).unwrap() else { panic!("expected main response") };
    assert_eq!((s, srv.active_stream_count(), cli.active_stream_count()), (sid, 0, 0));
}

#[test]
fn server_push_continuation_splitting_and_client_cancel() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid = open_get_request(&mut cli, &mut srv, b"big.example", b"/");
    let big_hdrs = big_push_hdrs("big.example", "/large.js");
    let refs: Vec<(&[u8], &[u8])> = big_hdrs.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
    let mut s2c = Vec::new();
    let pid = srv.send_push_promise(sid, &refs, &mut s2c).unwrap();
    assert_eq!(pid, 2);

    let (mut pos, mut saw_cont, mut saw_push) = (0, false, false);
    while pos < s2c.len() {
        let (ev, n) = cli.feed_frame(&s2c[pos..]).unwrap();
        pos += n;
        match ev {
            H2Event::ContinuationPending { stream_id } => {
                assert_eq!(stream_id, sid);
                saw_cont = true;
            }
            H2Event::PushPromise { stream_id, promised_stream_id, head } => {
                assert_eq!((stream_id, promised_stream_id, head.header_count), (sid, pid, refs.len()));
                saw_push = true;
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }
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
    assert_eq!(cli.send_push_promise(sid, &get_hdrs(b"val.example", b"/a"), &mut wire), Err(H2Error::ProtocolError));
    for (target_sid, hdrs) in [
        (sid, &[(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"val.example"), (b":path", b"/a")][..]),
        (sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"val.example"), (b":path", b"/a"), (b"content-length", b"0")]),
        (99, &get_hdrs(b"val.example", b"/a")),
    ] {
        assert_eq!(srv.send_push_promise(target_sid, hdrs, &mut wire), Err(H2Error::ProtocolError));
    }
    assert!(wire.is_empty());

    let mut tiny = [0u8; 8];
    assert_eq!(srv.send_push_promise(sid, &get_hdrs(b"val.example", b"/rollback"), &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));
    assert_eq!(srv.last_local_stream_id(), 0);

    let mut enc = HpackEncoder::new(4096);
    let bad_pp = pp_frame(&mut enc, sid, 2, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"val.example"), (b":path", b"/bad")]);
    let fe = cli.feed_frame_into(&bad_pp, &mut Vec::new()).unwrap_err();
    assert!(fe.error == H2Error::StreamProtocolError && fe.written > 0);
    assert_eq!((cli.stream_state(sid), cli.stream_state(2)), (StreamState::HalfClosedLocal, StreamState::Closed));

    let (mut c2s, mut srv_ack) = (Vec::new(), Vec::new());
    cli.send_settings(&[Setting { id: SettingId::EnablePush, value: 0 }], &mut c2s).unwrap();
    srv.feed_frame_into(&c2s, &mut srv_ack).unwrap();
    assert!(!srv.peer_enable_push());
    assert_eq!(srv.send_push_promise(sid, &get_hdrs(b"val.example", b"/late"), &mut wire), Err(H2Error::ProtocolError));

    cli.feed_frame(&srv_ack).unwrap();
    assert!(!cli.local_enable_push());
    assert_eq!(cli.feed_frame(&pp_frame(&mut enc, sid, 4, &get_hdrs(b"val.example", b"/after-disable"))), Err(H2Error::ProtocolError));
}

#[test]
fn server_push_directional_and_reserved_stream_concurrency() {
    let (mut cli, mut srv) = handshake_push_enabled_with(H2Config::new().with_max_concurrent_streams(1), H2Config::new().with_max_concurrent_streams(1));
    let sid = open_get_request(&mut cli, &mut srv, b"conc.example", b"/");
    let mut s2c = Vec::new();
    let pids = [
        srv.send_push_promise(sid, &get_hdrs(b"conc.example", b"/a.js"), &mut s2c).unwrap(),
        srv.send_push_promise(sid, &get_hdrs(b"conc.example", b"/b.js"), &mut s2c).unwrap(),
        srv.send_push_promise(sid, &get_hdrs(b"conc.example", b"/c.js"), &mut s2c).unwrap(),
    ];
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
    assert_eq!(srv.send_response(4, STATUS_200, false, &mut blocked), Err(H2Error::MaxConcurrentStreamsExceeded));
    assert!(blocked.is_empty());

    assert!(matches!(cli.feed_frame(&s2c).unwrap().0, H2Event::Response { stream_id: 2, end_stream: false, .. }));
    assert_eq!(cli.stream_state(2), StreamState::HalfClosedLocal);
    assert_eq!(cli.feed_frame(&hdr_f(6, false, true, &enc_headers(STATUS_200, 4096))), Err(H2Error::MaxConcurrentStreamsExceeded));

    s2c.clear();
    srv.send_data(2, b"ok", true, &mut s2c).unwrap();
    cli.feed_frame(&s2c).unwrap();
    assert_eq!((srv.stream_state(2), cli.stream_state(2)), (StreamState::Closed, StreamState::Closed));

    s2c.clear();
    srv.send_response(4, STATUS_200, true, &mut s2c).unwrap();
    assert!(matches!(cli.feed_frame(&s2c).unwrap().0, H2Event::Response { stream_id: 4, end_stream: true, .. }));
    assert_eq!(cli.stream_state(4), StreamState::Closed);
}

#[test]
fn server_push_reserved_state_frame_restrictions() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid = open_get_request(&mut cli, &mut srv, b"res.example", b"/");
    let mut s2c = Vec::new();
    let pid = srv.send_push_promise(sid, &get_hdrs(b"res.example", b"/r.css"), &mut s2c).unwrap();
    cli.feed_frame(&s2c).unwrap();
    assert_eq!((srv.stream_state(pid), cli.stream_state(pid)), (StreamState::ReservedLocal, StreamState::ReservedRemote));

    let wu = enc_frame(&Frame::WindowUpdate { stream_id: pid, increment: 1024 });
    assert_eq!(srv.feed_frame(&wu).unwrap().0, H2Event::WindowUpdate { stream_id: pid, increment: 1024 });
    assert_eq!(srv.feed_frame(&enc_frame(&Frame::Data { stream_id: pid, end_stream: false, data: b"x", pad_len: 0 })), Err(H2Error::ProtocolError));
    assert_eq!(srv.feed_frame(&hdr_f(pid, true, true, &enc_headers(&get_hdrs(b"res.example", b"/x"), 4096))), Err(H2Error::ProtocolError));
    assert_eq!(cli.feed_frame(&wu), Err(H2Error::ProtocolError));
}

#[test]
fn server_push_goaway_monotonicity_on_refused_push_promise() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid = open_get_request(&mut cli, &mut srv, b"go.example", b"/");
    let mut s2c = Vec::new();
    assert_eq!(srv.send_push_promise(sid, &get_hdrs(b"go.example", b"/1.js"), &mut s2c).unwrap(), 2);
    assert!(matches!(cli.feed_frame(&s2c).unwrap().0, H2Event::PushPromise { promised_stream_id: 2, .. }));
    assert_eq!(cli.last_remote_stream_id(), 2);

    let mut goaway_wire = Vec::new();
    cli.send_goaway(2, ErrorCode::NoError, b"", &mut goaway_wire).unwrap();
    s2c.clear();
    assert_eq!(srv.send_push_promise(sid, &get_hdrs(b"go.example", b"/2.js"), &mut s2c).unwrap(), 4);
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
    let (mut s2c, mut cli_ack) = (Vec::new(), Vec::new());
    srv.send_settings(&[Setting { id: SettingId::EnablePush, value: 0 }], &mut s2c).unwrap();
    cli.feed_frame_into(&s2c, &mut cli_ack).unwrap();
    assert_eq!(srv.feed_frame(&cli_ack).unwrap().0, H2Event::Settings { ack: true });
    assert!(srv.local_enable_push() && srv.peer_enable_push());

    s2c.clear();
    assert_eq!(srv.send_push_promise(sid, &get_hdrs(b"ep.example", b"/still-works.css"), &mut s2c).unwrap(), 2);
    assert!(matches!(cli.feed_frame(&s2c).unwrap().0, H2Event::PushPromise { promised_stream_id: 2, .. }));
}

#[test]
fn server_push_priority_update_reorders_active_pushed_streams() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid = open_get_request(&mut cli, &mut srv, b"prio.example", b"/");
    let mut s2c = Vec::new();
    let p2 = srv.send_push_promise(sid, &get_hdrs(b"prio.example", b"/slow.js"), &mut s2c).unwrap();
    let p4 = srv.send_push_promise(sid, &get_hdrs(b"prio.example", b"/critical.css"), &mut s2c).unwrap();
    assert_eq!((p2, p4), (2, 4));

    for (pid, val, exp) in [(p4, b"u=0, i".as_slice(), StreamPriority::new(0, true)), (p2, b"u=6".as_slice(), StreamPriority::new(6, false))] {
        let f = enc_frame(&Frame::PriorityUpdate { push: true, prioritized_element_id: pid, priority_field_value: val });
        assert_eq!(srv.feed_frame(&f).unwrap().0, H2Event::PriorityUpdate { push: true, prioritized_element_id: pid, priority_field_value: val });
        assert_eq!(srv.stream_priority(pid), exp);
    }

    s2c.clear();
    srv.send_response(p2, STATUS_200, false, &mut s2c).unwrap();
    srv.send_response(p4, STATUS_200, false, &mut s2c).unwrap();
    assert!(srv.set_stream_data_ready(p2, true) && srv.set_stream_data_ready(p4, true));
    assert_eq!(srv.next_writable_stream(), Some(p4));

    srv.feed_frame(&enc_frame(&Frame::PriorityUpdate { push: true, prioritized_element_id: p2, priority_field_value: b"u=1, i" })).unwrap();
    assert_eq!(srv.stream_priority(p2), StreamPriority::new(1, true));

    let orig_s1 = srv.stream_priority(sid);
    let f98 = enc_frame(&Frame::PriorityUpdate { push: true, prioritized_element_id: 98, priority_field_value: b"u=0" });
    assert_eq!(srv.feed_frame(&f98).unwrap().0, H2Event::PriorityUpdate { push: true, prioritized_element_id: 98, priority_field_value: b"u=0" });
    assert_eq!(encode_frame(&Frame::PriorityUpdate { push: true, prioritized_element_id: sid, priority_field_value: b"u=0" }, &mut Vec::new()), Err(H2Error::InvalidStreamId));
    assert_eq!(srv.stream_priority(sid), orig_s1);
}

#[test]
fn server_push_reply_capacity_precheck_on_cancelled_push_promise() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let (sid1, sid3) = (open_get_request(&mut cli, &mut srv, b"cap.example", b"/1"), open_get_request(&mut cli, &mut srv, b"cap.example", b"/3"));
    let mut s2c = Vec::new();
    let p2 = srv.send_push_promise(sid1, &get_hdrs(b"cap.example", b"/a"), &mut s2c).unwrap();
    cli.feed_frame(&s2c).unwrap();
    cli.send_goaway(p2, ErrorCode::NoError, b"", &mut Vec::new()).unwrap();

    s2c.clear();
    let p4 = srv.send_push_promise(sid1, &get_hdrs(b"cap.example", b"/b"), &mut s2c).unwrap();
    assert_eq!((p4, assert_cancelled_push_cap(&mut cli, &s2c, sid1, p4)), (4, s2c.len()));

    cli.send_rst_stream(sid3, ErrorCode::Cancel, &mut Vec::new()).unwrap();
    let big_hdrs = big_push_hdrs("cap.example", "/big-cancel");
    let refs: Vec<(&[u8], &[u8])> = big_hdrs.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
    s2c.clear();
    let p6 = srv.send_push_promise(sid3, &refs, &mut s2c).unwrap();
    assert_eq!(p6, 6);

    let mut pos = 0;
    while pos < s2c.len() {
        if matches!(parse_frame(&s2c[pos..], 16_384).unwrap().0, Frame::Continuation { end_headers: true, .. }) {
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
    let (mut cli, mut srv) = handshake_push_enabled_with(H2Config::new().with_max_concurrent_streams(12).with_max_rst_stream_per_conn(64), H2Config::new());
    let sid = open_get_request(&mut cli, &mut srv, b"oom.example", b"/");
    assert_eq!(cli.active_stream_count(), 1);

    let (mut enc, mut next_pid) = (HpackEncoder::new(4096), 2u32);
    for i in 0..12u32 {
        let raw = pp_frame(&mut enc, sid, next_pid, &get_hdrs(b"oom.example", format!("/asset-{i:03}.js").as_bytes()));
        let (ev, n) = cli.feed_frame(&raw).unwrap();
        assert!(n == raw.len() && matches!(ev, H2Event::PushPromise { promised_stream_id, .. } if promised_stream_id == next_pid));
        next_pid += 2;
    }
    assert_eq!(cli.active_stream_count(), 13);

    for i in 12..20u32 {
        let raw = pp_frame(&mut enc, sid, next_pid, &get_hdrs(b"oom.example", format!("/asset-{i:03}.js").as_bytes()));
        let mut reply = Vec::new();
        let fe = cli.feed_frame_into(&raw, &mut reply).unwrap_err();
        assert_eq!((fe.error, fe.consumed, cli.active_stream_count()), (H2Error::MaxConcurrentStreamsExceeded, raw.len(), 13));
        assert_eq!(parse_frame(&reply, 16_384).unwrap().0, Frame::RstStream { stream_id: next_pid, error_code: ErrorCode::RefusedStream });
        next_pid += 2;
    }

    cli.send_rst_stream(2, ErrorCode::Cancel, &mut Vec::new()).unwrap();
    assert_eq!(cli.active_stream_count(), 12);

    let mut resp_blk = Vec::new();
    enc.encode_into(STATUS_200, &mut resp_blk);
    assert!(matches!(cli.feed_frame(&hdr_f(4, true, true, &resp_blk)).unwrap().0, H2Event::Response { stream_id: 4, end_stream: true, .. }));
    assert_eq!(cli.active_stream_count(), 11);

    for _ in 0..2 {
        let raw = pp_frame(&mut enc, sid, next_pid, &get_hdrs(b"oom.example", b"/reclaimed.js"));
        assert!(matches!(cli.feed_frame(&raw).unwrap().0, H2Event::PushPromise { promised_stream_id, .. } if promised_stream_id == next_pid));
        next_pid += 2;
    }
    assert_eq!(cli.active_stream_count(), 13);

    let mut escalated = false;
    for _ in 0..80 {
        let raw = pp_frame(&mut enc, sid, next_pid, &get_hdrs(b"oom.example", b"/flood.js"));
        next_pid += 2;
        match cli.feed_frame(&raw).unwrap_err() {
            H2Error::RapidResetLimitExceeded => {
                escalated = true;
                break;
            }
            err => assert_eq!(err, H2Error::MaxConcurrentStreamsExceeded),
        }
    }
    assert!(escalated);
}

#[test]
fn server_push_interleaved_with_ping_does_not_bypass_control_frame_flood_guard() {
    let (mut cli, mut srv) = handshake_push_enabled_with(H2Config::new().with_max_concurrent_streams(32).with_max_control_frames(6), H2Config::new());
    let sid = open_get_request(&mut cli, &mut srv, b"flood.example", b"/");
    let (mut enc, mut next_pid, mut hit_limit) = (HpackEncoder::new(4096), 2u32, false);
    for i in 0..12u8 {
        cli.feed_frame(&pp_frame(&mut enc, sid, next_pid, &get_hdrs(b"flood.example", b"/p"))).unwrap();
        next_pid += 2;
        match cli.feed_frame(&enc_frame(&Frame::Ping { ack: false, opaque_data: [i; 8] })) {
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
    let (mut cli, mut srv) = handshake_push_enabled_with(H2Config::new().with_max_concurrent_streams(2), H2Config::new().with_max_concurrent_streams(16).with_max_local_concurrent_streams(3));
    // Open 6 client-initiated streams (> server's max_local_concurrent_streams = 3).
    let mut client_sids = Vec::new();
    for i in 0..6u32 {
        client_sids.push(open_get_request(&mut cli, &mut srv, b"conc.example", format!("/req-{i}").as_bytes()));
    }
    assert_eq!(srv.active_stream_count(), 6);

    // Server can still send up to max_local_concurrent_streams (3) PUSH_PROMISEs despite 6 open client streams.
    let mut out = Vec::new();
    let p2 = srv.send_push_promise(client_sids[0], &get_hdrs(b"conc.example", b"/p2"), &mut out).unwrap();
    let p4 = srv.send_push_promise(client_sids[0], &get_hdrs(b"conc.example", b"/p4"), &mut out).unwrap();
    let p6 = srv.send_push_promise(client_sids[0], &get_hdrs(b"conc.example", b"/p6"), &mut out).unwrap();
    assert_eq!((p2, p4, p6), (2, 4, 6));

    // 4th reserved local stream exceeds reserved_local_streams bound (3).
    assert_eq!(srv.send_push_promise(client_sids[0], &get_hdrs(b"conc.example", b"/p8"), &mut out), Err(H2Error::MaxConcurrentStreamsExceeded));

    // Opening p2 and p4 hits peer's max_concurrent_streams (2) on local_open_streams, while reclaiming reserved_local_streams.
    out.clear();
    srv.send_response(p2, STATUS_200, false, &mut out).unwrap();
    srv.send_response(p4, STATUS_200, false, &mut out).unwrap();
    assert_eq!(srv.send_response(p6, STATUS_200, false, &mut out), Err(H2Error::MaxConcurrentStreamsExceeded));

    // Because p2 and p4 moved out of ReservedLocal, server can reserve new streams again.
    let p8 = srv.send_push_promise(client_sids[0], &get_hdrs(b"conc.example", b"/p8"), &mut out).unwrap();
    assert_eq!(p8, 8);
    // Resetting a reserved stream also reclaims reserved_local_streams capacity.
    srv.send_rst_stream(p6, ErrorCode::Cancel, &mut out).unwrap();
    let p10 = srv.send_push_promise(client_sids[0], &get_hdrs(b"conc.example", b"/p10"), &mut out).unwrap();
    assert_eq!(p10, 10);
}

#[test]
fn server_push_reserved_stream_windows_sync_on_activation() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid = open_get_request(&mut cli, &mut srv, b"sync.example", b"/");
    let mut wire = Vec::new();
    let p2 = srv.send_push_promise(sid, &get_hdrs(b"sync.example", b"/a.js"), &mut wire).unwrap();
    let p4 = srv.send_push_promise(sid, &get_hdrs(b"sync.example", b"/b.js"), &mut wire).unwrap();
    let mut pos = 0;
    while pos < wire.len() {
        let (_, n) = cli.feed_frame(&wire[pos..]).unwrap();
        pos += n;
    }
    assert_eq!((srv.stream_state(p2), cli.stream_state(p2)), (StreamState::ReservedLocal, StreamState::ReservedRemote));

    // Client sends WINDOW_UPDATE(+500) on p4 while p4 is ReservedLocal on server.
    wire.clear();
    cli.send_window_update(p4, 500, &mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();

    // Client changes SETTINGS_INITIAL_WINDOW_SIZE to 100_000 (delta = +34_465) and server ACKs it.
    wire.clear();
    cli.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 100_000 }], &mut wire).unwrap();
    let mut srv_ack = Vec::new();
    srv.feed_frame_into(&wire, &mut srv_ack).unwrap();
    cli.feed_frame(&srv_ack).unwrap();

    // Open p2 and p4 from server -> client: windows must reflect new IWS (100_000), preserving +500 on p4.
    wire.clear();
    srv.send_response(p2, STATUS_200, false, &mut wire).unwrap();
    srv.send_response(p4, STATUS_200, false, &mut wire).unwrap();
    assert_eq!((srv.stream_send_window(p2), srv.stream_send_window(p4)), (Some(100_000), Some(100_500)));

    pos = 0;
    while pos < wire.len() {
        let (_, n) = cli.feed_frame(&wire[pos..]).unwrap();
        pos += n;
    }
    assert_eq!((cli.stream_recv_window(p2), cli.stream_recv_window(p4)), (Some(100_000), Some(100_500)));
}

#[test]
fn server_push_reserved_local_rejects_window_update_and_detects_activation_overflow() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid = open_get_request(&mut cli, &mut srv, b"win.example", b"/");
    let mut wire = Vec::new();
    let p2 = srv.send_push_promise(sid, &get_hdrs(b"win.example", b"/p2"), &mut wire).unwrap();
    let p4 = srv.send_push_promise(sid, &get_hdrs(b"win.example", b"/p4"), &mut wire).unwrap();
    let mut pos = 0;
    while pos < wire.len() {
        let (_, n) = cli.feed_frame(&wire[pos..]).unwrap();
        pos += n;
    }
    assert_eq!((srv.stream_state(p2), cli.stream_state(p2)), (StreamState::ReservedLocal, StreamState::ReservedRemote));

    // RFC 9113 §5.1: server MUST NOT send WINDOW_UPDATE on a ReservedLocal stream, and doing so
    // must not corrupt the stashed base_remote_iws.
    wire.clear();
    assert_eq!(srv.send_window_update(p2, 4096, &mut wire), Err(H2Error::ProtocolError));
    assert!(wire.is_empty());
    assert_eq!(srv.replenish_recv_window(p2, 4096), Err(H2Error::ProtocolError));
    assert!(wire.is_empty());

    // Client raises SETTINGS_INITIAL_WINDOW_SIZE to 80_000 and server ACKs it.
    wire.clear();
    cli.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 80_000 }], &mut wire).unwrap();
    let mut ack = Vec::new();
    srv.feed_frame_into(&wire, &mut ack).unwrap();
    cli.feed_frame(&ack).unwrap();

    // Opening p2 must produce exact send_window = 80_000 (not corrupted by the rejected WINDOW_UPDATE).
    wire.clear();
    srv.send_response(p2, STATUS_200, false, &mut wire).unwrap();
    assert_eq!(srv.stream_send_window(p2), Some(80_000));
    cli.feed_frame(&wire).unwrap();
    assert_eq!(cli.stream_recv_window(p2), Some(80_000));

    // Overflow check on ReservedLocal activation: client sends huge WINDOW_UPDATE on p4 while reserved,
    // then raises SETTINGS_INITIAL_WINDOW_SIZE so activation delta overflows MAX_WINDOW_SIZE (2^31 - 1).
    let max_win: u32 = (1u32 << 31) - 1;
    let inc = max_win - 80_000;
    wire.clear();
    cli.send_window_update(p4, inc, &mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();

    wire.clear();
    cli.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 90_000 }], &mut wire).unwrap();
    ack.clear();
    srv.feed_frame_into(&wire, &mut ack).unwrap();
    cli.feed_frame(&ack).unwrap();

    // Server activating p4 (end_stream=false) must fail transactionally with WindowOverflow instead of clamping.
    wire.clear();
    assert_eq!(srv.send_response(p4, STATUS_200, false, &mut wire), Err(H2Error::WindowOverflow));
    assert!(wire.is_empty());
    assert_eq!(srv.stream_state(p4), StreamState::ReservedLocal);

    // Overflow check on ReservedRemote activation: push p6, client sends WINDOW_UPDATE to max_win - 90_000,
    // then client raises its local IWS to 100_000, and server sends HEADERS on p6 -> client must return WindowOverflow.
    let mut cli2 = H2Connection::new(H2Config::new().with_role(marbhttp_h2::H2Role::Client).with_enable_push(true).with_require_preface(false));
    let mut srv2 = H2Connection::new(H2Config::new().with_enable_push(true).with_require_preface(false));
    let mut w2 = Vec::new();
    cli2.send_settings(&[Setting { id: SettingId::EnablePush, value: 1 }], &mut w2).unwrap();
    let mut a2 = Vec::new();
    srv2.feed_frame_into(&w2, &mut a2).unwrap();
    cli2.feed_frame(&a2).unwrap();
    let s1 = open_get_request(&mut cli2, &mut srv2, b"win2.example", b"/");
    w2.clear();
    let p6 = srv2.send_push_promise(s1, &get_hdrs(b"win2.example", b"/p6"), &mut w2).unwrap();
    cli2.feed_frame(&w2).unwrap();
    // Client sends WINDOW_UPDATE on p6 (ReservedRemote) bringing recv_window to max_win - 10,
    // without forwarding it to server (or forwarding to server with smaller delta), then raises local IWS by +1000.
    w2.clear();
    cli2.send_window_update(p6, max_win - 65_535 - 10, &mut w2).unwrap();
    w2.clear();
    cli2.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 66_535 }], &mut w2).unwrap();
    a2.clear();
    srv2.feed_frame_into(&w2, &mut a2).unwrap();
    cli2.feed_frame(&a2).unwrap();
    w2.clear();
    srv2.send_response(p6, STATUS_200, false, &mut w2).unwrap();
    assert_eq!(cli2.feed_frame(&w2), Err(H2Error::WindowOverflow));
}
