//! Integration tests for opt-in RFC 9113 §8.4 HTTP/2 Server Push (`ENABLE_PUSH`, `send_push_promise`, and `H2Event::PushPromise`).

use marbhttp_h2::{encode_frame, parse_frame, ErrorCode, Frame, H2Config, H2Connection, H2Error, H2Event, HpackEncoder, IndexingMode, Setting, SettingId, SliceSink, StreamPriority, StreamState};

fn handshake_push_enabled_with(cli_cfg: H2Config, srv_cfg: H2Config) -> (H2Connection, H2Connection) {
    let mut cli = H2Connection::new_client(cli_cfg.with_require_preface(true).with_enable_push(true));
    let mut srv = H2Connection::new(srv_cfg.with_require_preface(true).with_enable_push(true));

    let (mut c2s, mut s2c) = (Vec::new(), Vec::new());
    cli.write_client_preface(&mut c2s).unwrap();
    cli.send_local_settings(&mut c2s).unwrap();
    srv.send_local_settings(&mut s2c).unwrap();

    // Server reads client preface + SETTINGS, replies with SETTINGS ACK.
    let pos = srv.feed_preface(&c2s).unwrap();
    let mut srv_ack = Vec::new();
    let out = srv.feed_frame_into(&c2s[pos..], &mut srv_ack).unwrap();
    assert_eq!(out.event, H2Event::Settings { ack: false });
    assert!(srv.peer_enable_push());
    assert!(srv.local_enable_push());

    // Client reads server SETTINGS + server SETTINGS ACK.
    let mut cli_ack = Vec::new();
    let out = cli.feed_frame_into(&s2c, &mut cli_ack).unwrap();
    assert_eq!(out.event, H2Event::Settings { ack: false });
    let (ev, _) = cli.feed_frame(&srv_ack).unwrap();
    assert_eq!(ev, H2Event::Settings { ack: true });
    assert!(cli.local_enable_push());
    assert!(!cli.peer_enable_push());

    // Server reads client SETTINGS ACK.
    let (ev, _) = srv.feed_frame(&cli_ack).unwrap();
    assert_eq!(ev, H2Event::Settings { ack: true });

    (cli, srv)
}

fn handshake_push_enabled() -> (H2Connection, H2Connection) {
    handshake_push_enabled_with(H2Config::new(), H2Config::new())
}

fn open_get_request(cli: &mut H2Connection, srv: &mut H2Connection, authority: &[u8], path: &[u8]) -> u32 {
    let mut wire = Vec::new();
    let sid = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", authority), (b":path", path)], true, &mut wire).unwrap();
    let (H2Event::RequestHeaders { stream_id, .. }, consumed) = srv.feed_frame(&wire).unwrap() else {
        panic!("expected RequestHeaders");
    };
    assert_eq!((stream_id, consumed), (sid, wire.len()));
    sid
}

#[test]
fn server_push_disabled_by_default_for_security() {
    let mut cli = H2Connection::new_client(H2Config::new());
    let mut srv = H2Connection::new(H2Config::new());
    assert!(!cli.local_enable_push());
    assert!(!srv.local_enable_push());

    // Client sends default SETTINGS (ENABLE_PUSH = 0); server records peer_enable_push == false.
    let mut wire = Vec::new();
    cli.send_local_settings(&mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();
    assert!(!srv.peer_enable_push());

    // Open client request stream 1.
    wire.clear();
    let sid = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")], true, &mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();

    // Server refuses send_push_promise when push is disabled.
    wire.clear();
    assert_eq!(srv.send_push_promise(sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/style.css")], &mut wire), Err(H2Error::ProtocolError));
    assert!(wire.is_empty());
}

#[test]
fn server_push_full_e2e_get_head_info_data_trailers() {
    let (mut cli, mut srv) = handshake_push_enabled();

    // Client sends GET /
    let sid = open_get_request(&mut cli, &mut srv, b"cdn.example", b"/");

    // Server pushes GET /app.css (promised stream 2) and HEAD /meta (promised stream 4).
    let mut s2c = Vec::new();
    let pid_get = srv.send_push_promise(sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cdn.example"), (b":path", b"/app.css")], &mut s2c).unwrap();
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
    assert_eq!((pid_get, pid_head), (2, 4));
    assert!(srv.is_pushed_stream(pid_get));
    assert!(srv.is_pushed_stream(pid_head));
    assert!(!srv.is_pushed_stream(sid));
    assert_eq!(srv.stream_state(pid_get), StreamState::ReservedLocal);

    // Client receives both PUSH_PROMISE events via feed_frame_into (no auto RST_STREAM!).
    let mut cli_out = Vec::new();
    let out1 = cli.feed_frame_into(&s2c, &mut cli_out).unwrap();
    assert_eq!(out1.written, 0);
    let H2Event::PushPromise { stream_id: a1, promised_stream_id: p1, head: h1 } = out1.event else {
        panic!("expected PushPromise 1, got {:?}", out1.event);
    };
    assert_eq!((a1, p1, h1.method(cli.header_scratch()), h1.path(cli.header_scratch())), (sid, 2, b"GET".as_slice(), Some(b"/app.css".as_slice())));
    assert!(cli.is_pushed_stream(2));
    assert_eq!(cli.stream_state(2), StreamState::ReservedRemote);

    let out2 = cli.feed_frame_into(&s2c[out1.consumed..], &mut cli_out).unwrap();
    assert_eq!(out2.written, 0);
    let H2Event::PushPromise { stream_id: a2, promised_stream_id: p2, head: h2 } = out2.event else {
        panic!("expected PushPromise 2, got {:?}", out2.event);
    };
    assert_eq!((a2, p2, h2.method(cli.header_scratch()), h2.path(cli.header_scratch())), (sid, 4, b"HEAD".as_slice(), Some(b"/meta".as_slice())));
    assert!(cli.is_pushed_stream(4));

    // Client cannot send DATA on a pushed stream (half-closed local).
    let mut dummy = Vec::new();
    assert_eq!(cli.send_data(pid_get, b"nope", true, &mut dummy), Err(H2Error::StreamClosed));

    // Server sends 103 + 200 + DATA + Trailers on pushed stream 2, and 200 (HEAD, content-length: 100, end_stream: true) on pushed stream 4.
    s2c.clear();
    srv.send_informational_response(pid_get, &[(b":status", b"103"), (b"link", b"</font.woff2>; rel=preload")], &mut s2c).unwrap();
    srv.send_response(pid_get, &[(b":status", b"200"), (b"content-type", b"text/css"), (b"content-length", b"11")], false, &mut s2c).unwrap();
    srv.send_data(pid_get, b"body{margin", false, &mut s2c).unwrap();
    srv.send_trailers(pid_get, &[(b"x-digest", b"sha256=ok")], &mut s2c).unwrap();
    srv.send_response(pid_head, &[(b":status", b"200"), (b"content-length", b"100")], true, &mut s2c).unwrap();
    assert_eq!(srv.stream_state(pid_get), StreamState::Closed);
    assert_eq!(srv.stream_state(pid_head), StreamState::Closed);

    let mut pos = 0;
    let (H2Event::InformationalResponse { stream_id: s, head: h }, n) = cli.feed_frame(&s2c[pos..]).unwrap() else {
        panic!("expected 103");
    };
    assert_eq!((s, h.status), (2, 103));
    assert_eq!(cli.stream_state(2), StreamState::HalfClosedLocal);
    pos += n;

    let (H2Event::Response { stream_id: s, head: h, end_stream }, n) = cli.feed_frame(&s2c[pos..]).unwrap() else {
        panic!("expected 200");
    };
    assert_eq!((s, h.status, end_stream), (2, 200, false));
    pos += n;

    let (H2Event::Data { stream_id: s, data, end_stream }, n) = cli.feed_frame(&s2c[pos..]).unwrap() else {
        panic!("expected DATA");
    };
    assert_eq!((s, data, end_stream), (2, b"body{margin".as_slice(), false));
    pos += n;

    let (H2Event::Trailers { stream_id: s }, n) = cli.feed_frame(&s2c[pos..]).unwrap() else {
        panic!("expected Trailers");
    };
    assert_eq!(s, 2);
    assert_eq!(cli.stream_state(2), StreamState::Closed);
    pos += n;

    let (H2Event::Response { stream_id: s, head: h, end_stream }, n) = cli.feed_frame(&s2c[pos..]).unwrap() else {
        panic!("expected HEAD 200");
    };
    assert_eq!((s, h.status, end_stream), (4, 200, true));
    assert_eq!(cli.stream_state(4), StreamState::Closed);
    assert_eq!(pos + n, s2c.len());

    // Finally, server completes original stream 1.
    s2c.clear();
    srv.send_response(sid, &[(b":status", b"200")], true, &mut s2c).unwrap();
    let (H2Event::Response { stream_id: s, end_stream: true, .. }, _) = cli.feed_frame(&s2c).unwrap() else {
        panic!("expected main response");
    };
    assert_eq!(s, sid);
    assert_eq!((srv.active_stream_count(), cli.active_stream_count()), (0, 0));
}

#[test]
fn server_push_continuation_splitting_and_client_cancel() {
    let (mut cli, mut srv) = handshake_push_enabled();

    let sid = open_get_request(&mut cli, &mut srv, b"big.example", b"/");
    let mut c2s = Vec::new();

    // Build a large PUSH_PROMISE (> 16 KiB) to force PUSH_PROMISE + CONTINUATION splitting.
    let mut big_hdrs: Vec<(String, String)> = vec![(":method".into(), "GET".into()), (":scheme".into(), "https".into()), (":authority".into(), "big.example".into()), (":path".into(), "/large.js".into())];
    for i in 0..40 {
        big_hdrs.push((format!("x-push-pad-{i:02}"), "v".repeat(500)));
    }
    let refs: Vec<(&[u8], &[u8])> = big_hdrs.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
    let mut s2c = Vec::new();
    let pid = srv.send_push_promise(sid, &refs, &mut s2c).unwrap();
    assert_eq!(pid, 2);

    // Client receives ContinuationPending followed by PushPromise.
    let mut pos = 0;
    let mut saw_cont = false;
    let mut saw_push = false;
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

    // Client cancels pushed stream 2 with RST_STREAM(CANCEL).
    c2s.clear();
    cli.send_rst_stream(pid, ErrorCode::Cancel, &mut c2s).unwrap();
    assert_eq!(cli.stream_state(pid), StreamState::Closed);
    let (H2Event::RstStream { stream_id, error_code }, _) = srv.feed_frame(&c2s).unwrap() else {
        panic!("expected RstStream");
    };
    assert_eq!((stream_id, error_code), (pid, ErrorCode::Cancel));
    assert_eq!(srv.stream_state(pid), StreamState::Closed);
}

#[test]
fn server_push_validation_errors_and_dynamic_disable() {
    let (mut cli, mut srv) = handshake_push_enabled();

    let sid = open_get_request(&mut cli, &mut srv, b"val.example", b"/");
    let mut c2s = Vec::new();

    // 1. Outbound validation: client role rejected, non-GET/HEAD rejected, content-length rejected, idle/pushed assoc stream rejected.
    let mut wire = Vec::new();
    assert_eq!(cli.send_push_promise(sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"val.example"), (b":path", b"/a")], &mut wire), Err(H2Error::ProtocolError));
    assert_eq!(srv.send_push_promise(sid, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"val.example"), (b":path", b"/a")], &mut wire), Err(H2Error::ProtocolError));
    assert_eq!(srv.send_push_promise(sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"val.example"), (b":path", b"/a"), (b"content-length", b"0")], &mut wire), Err(H2Error::ProtocolError));
    assert_eq!(srv.send_push_promise(99, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"val.example"), (b":path", b"/a")], &mut wire), Err(H2Error::ProtocolError));
    assert!(wire.is_empty());

    // Transactional rollback on tiny SliceSink.
    let mut tiny = [0u8; 8];
    let mut tiny_sink = SliceSink::new(&mut tiny);
    assert_eq!(srv.send_push_promise(sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"val.example"), (b":path", b"/rollback")], &mut tiny_sink), Err(H2Error::BufferTooSmall));
    assert_eq!(srv.last_local_stream_id(), 0);

    // 2. Inbound invalid promised request (POST) -> stream-scoped error on promised_stream_id (2), NOT associated stream (1).
    let mut enc = HpackEncoder::new(4096);
    let mut blk = Vec::new();
    enc.encode_into(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"val.example"), (b":path", b"/bad")], &mut blk);
    let mut bad_pp = Vec::new();
    encode_frame(&Frame::PushPromise { stream_id: sid, end_headers: true, promised_stream_id: 2, header_block: &blk, pad_len: 0 }, &mut bad_pp).unwrap();

    let mut cli_reply = Vec::new();
    let fe = cli.feed_frame_into(&bad_pp, &mut cli_reply).unwrap_err();
    assert_eq!(fe.error, H2Error::StreamProtocolError);
    assert!(fe.written > 0, "expected automatic RST_STREAM for invalid promised stream 2");
    assert_eq!(cli.stream_state(sid), StreamState::HalfClosedLocal, "associated stream 1 must remain active");
    assert_eq!(cli.stream_state(2), StreamState::Closed);

    // 3. Client dynamically disables ENABLE_PUSH via SETTINGS(ENABLE_PUSH = 0) + ACK.
    c2s.clear();
    cli.send_settings(&[Setting { id: SettingId::EnablePush, value: 0 }], &mut c2s).unwrap();
    let mut srv_ack = Vec::new();
    srv.feed_frame_into(&c2s, &mut srv_ack).unwrap();
    assert!(!srv.peer_enable_push());
    assert_eq!(srv.send_push_promise(sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"val.example"), (b":path", b"/late")], &mut wire), Err(H2Error::ProtocolError));

    // After client receives SETTINGS ACK, inbound PUSH_PROMISE is a connection PROTOCOL_ERROR.
    cli.feed_frame(&srv_ack).unwrap();
    assert!(!cli.local_enable_push());
    blk.clear();
    enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"val.example"), (b":path", b"/after-disable")], &mut blk);
    bad_pp.clear();
    encode_frame(&Frame::PushPromise { stream_id: sid, end_headers: true, promised_stream_id: 4, header_block: &blk, pad_len: 0 }, &mut bad_pp).unwrap();
    assert_eq!(cli.feed_frame(&bad_pp), Err(H2Error::ProtocolError));
}

#[test]
fn server_push_directional_and_reserved_stream_concurrency() {
    // Client advertises max_concurrent_streams = 1 (applies only to server-initiated streams).
    // Server advertises max_concurrent_streams = 1 (applies only to client-initiated streams).
    let (mut cli, mut srv) = handshake_push_enabled_with(H2Config::new().with_max_concurrent_streams(1), H2Config::new().with_max_concurrent_streams(1));

    // Client opens 1 request stream (stream 1). Now client has 1 local-open stream, server has 1 remote-open stream.
    let sid = open_get_request(&mut cli, &mut srv, b"conc.example", b"/");
    let mut s2c = Vec::new();

    // Server sends THREE PUSH_PROMISEs (streams 2, 4, and 6). Reserved streams do NOT count against MAX_CONCURRENT_STREAMS.
    s2c.clear();
    let p2 = srv.send_push_promise(sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"conc.example"), (b":path", b"/a.js")], &mut s2c).unwrap();
    let p4 = srv.send_push_promise(sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"conc.example"), (b":path", b"/b.js")], &mut s2c).unwrap();
    let p6 = srv.send_push_promise(sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"conc.example"), (b":path", b"/c.js")], &mut s2c).unwrap();
    assert_eq!((p2, p4, p6), (2, 4, 6));
    assert_eq!(srv.stream_state(p2), StreamState::ReservedLocal);
    assert_eq!(srv.stream_state(p4), StreamState::ReservedLocal);
    assert_eq!(srv.stream_state(p6), StreamState::ReservedLocal);

    // Client accepts all three PUSH_PROMISEs despite having 1 local-open stream and max_concurrent_streams=1.
    let (ev1, n1) = cli.feed_frame(&s2c).unwrap();
    assert!(matches!(ev1, H2Event::PushPromise { promised_stream_id: 2, .. }));
    let (ev2, n2) = cli.feed_frame(&s2c[n1..]).unwrap();
    assert!(matches!(ev2, H2Event::PushPromise { promised_stream_id: 4, .. }));
    let (ev3, _) = cli.feed_frame(&s2c[n1 + n2..]).unwrap();
    assert!(matches!(ev3, H2Event::PushPromise { promised_stream_id: 6, .. }));
    assert_eq!(cli.stream_state(p2), StreamState::ReservedRemote);
    assert_eq!(cli.stream_state(p4), StreamState::ReservedRemote);
    assert_eq!(cli.stream_state(p6), StreamState::ReservedRemote);

    // Server opens push stream 2 (transitions ReservedLocal -> HalfClosedRemote, local_open_streams = 1).
    s2c.clear();
    srv.send_response(p2, &[(b":status", b"200")], false, &mut s2c).unwrap();
    assert_eq!(srv.stream_state(p2), StreamState::HalfClosedRemote);

    // Server cannot open push stream 4 while push stream 2 is still open (remote_max_concurrent_streams == 1).
    let mut blocked = Vec::new();
    assert_eq!(srv.send_response(p4, &[(b":status", b"200")], false, &mut blocked), Err(H2Error::MaxConcurrentStreamsExceeded));
    assert!(blocked.is_empty());

    // Client receives response HEADERS on stream 2 (ReservedRemote -> HalfClosedLocal, remote_open_streams = 1).
    let (ev, _) = cli.feed_frame(&s2c).unwrap();
    assert!(matches!(ev, H2Event::Response { stream_id: 2, end_stream: false, .. }));
    assert_eq!(cli.stream_state(p2), StreamState::HalfClosedLocal);

    // If a peer illegally sends HEADERS on stream 6 while stream 2 is still open, client refuses stream 6 with MaxConcurrentStreamsExceeded.
    let mut enc = HpackEncoder::new(4096);
    let mut blk = Vec::new();
    enc.encode_into(&[(b":status", b"200")], &mut blk);
    let mut raw_hdrs = Vec::new();
    encode_frame(&Frame::Headers { stream_id: p6, end_stream: false, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut raw_hdrs).unwrap();
    assert_eq!(cli.feed_frame(&raw_hdrs), Err(H2Error::MaxConcurrentStreamsExceeded));

    // Once server closes push stream 2, it can open and complete push stream 4.
    s2c.clear();
    srv.send_data(p2, b"ok", true, &mut s2c).unwrap();
    assert_eq!(srv.stream_state(p2), StreamState::Closed);
    cli.feed_frame(&s2c).unwrap();
    assert_eq!(cli.stream_state(p2), StreamState::Closed);

    s2c.clear();
    srv.send_response(p4, &[(b":status", b"200")], true, &mut s2c).unwrap();
    let (ev, _) = cli.feed_frame(&s2c).unwrap();
    assert!(matches!(ev, H2Event::Response { stream_id: 4, end_stream: true, .. }));
    assert_eq!(cli.stream_state(p4), StreamState::Closed);
}

#[test]
fn server_push_reserved_state_frame_restrictions() {
    let (mut cli, mut srv) = handshake_push_enabled();

    let sid = open_get_request(&mut cli, &mut srv, b"res.example", b"/");

    let mut s2c = Vec::new();
    let pid = srv.send_push_promise(sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"res.example"), (b":path", b"/r.css")], &mut s2c).unwrap();
    cli.feed_frame(&s2c).unwrap();
    assert_eq!(srv.stream_state(pid), StreamState::ReservedLocal);
    assert_eq!(cli.stream_state(pid), StreamState::ReservedRemote);

    // RFC 9113 §5.1: WINDOW_UPDATE from client on ReservedLocal IS allowed on server.
    let mut wu_c2s = Vec::new();
    encode_frame(&Frame::WindowUpdate { stream_id: pid, increment: 1024 }, &mut wu_c2s).unwrap();
    let (ev, _) = srv.feed_frame(&wu_c2s).unwrap();
    assert_eq!(ev, H2Event::WindowUpdate { stream_id: pid, increment: 1024 });

    // RFC 9113 §5.1: DATA from client on ReservedLocal MUST be a connection-level PROTOCOL_ERROR.
    let mut bad_data = Vec::new();
    encode_frame(&Frame::Data { stream_id: pid, end_stream: false, data: b"x", pad_len: 0 }, &mut bad_data).unwrap();
    assert_eq!(srv.feed_frame(&bad_data), Err(H2Error::ProtocolError));

    // RFC 9113 §5.1: HEADERS from client on ReservedLocal MUST be a connection-level PROTOCOL_ERROR.
    let mut enc = HpackEncoder::new(4096);
    let mut blk = Vec::new();
    enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"res.example"), (b":path", b"/x")], &mut blk);
    let mut bad_hdrs = Vec::new();
    encode_frame(&Frame::Headers { stream_id: pid, end_stream: true, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut bad_hdrs).unwrap();
    assert_eq!(srv.feed_frame(&bad_hdrs), Err(H2Error::ProtocolError));

    // RFC 9113 §5.1: WINDOW_UPDATE from server on ReservedRemote MUST be a connection-level PROTOCOL_ERROR on client.
    let mut wu_s2c = Vec::new();
    encode_frame(&Frame::WindowUpdate { stream_id: pid, increment: 1024 }, &mut wu_s2c).unwrap();
    assert_eq!(cli.feed_frame(&wu_s2c), Err(H2Error::ProtocolError));
}

#[test]
fn server_push_goaway_monotonicity_on_refused_push_promise() {
    let (mut cli, mut srv) = handshake_push_enabled();

    let sid = open_get_request(&mut cli, &mut srv, b"go.example", b"/");

    // Server sends PUSH_PROMISE(2); client accepts it (last_remote_stream_id == 2).
    let mut s2c = Vec::new();
    let p2 = srv.send_push_promise(sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"go.example"), (b":path", b"/1.js")], &mut s2c).unwrap();
    assert_eq!(p2, 2);
    let (ev, _) = cli.feed_frame(&s2c).unwrap();
    assert!(matches!(ev, H2Event::PushPromise { promised_stream_id: 2, .. }));
    assert_eq!(cli.last_remote_stream_id(), 2);

    // Client sends GOAWAY(last_stream_id = 2).
    let mut goaway_wire = Vec::new();
    cli.send_goaway(2, ErrorCode::NoError, b"", &mut goaway_wire).unwrap();

    // Before server sees GOAWAY, server sends PUSH_PROMISE(4).
    s2c.clear();
    let p4 = srv.send_push_promise(sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"go.example"), (b":path", b"/2.js")], &mut s2c).unwrap();
    assert_eq!(p4, 4);

    // Client refuses PUSH_PROMISE(4) via PushPromiseCancelled AND keeps last_remote_stream_id() == 2 (monotonic).
    let (ev, _) = cli.feed_frame(&s2c).unwrap();
    assert_eq!(ev, H2Event::PushPromiseCancelled { stream_id: sid, promised_stream_id: 4 });
    assert_eq!(cli.last_remote_stream_id(), 2);

    // A subsequent GOAWAY using last_remote_stream_id() must succeed (not fail monotonicity).
    goaway_wire.clear();
    cli.send_goaway(cli.last_remote_stream_id(), ErrorCode::NoError, b"bye", &mut goaway_wire).unwrap();
    assert!(!goaway_wire.is_empty());
}

#[test]
fn server_settings_enable_push_zero_does_not_disable_outbound_push() {
    let (mut cli, mut srv) = handshake_push_enabled();

    let sid = open_get_request(&mut cli, &mut srv, b"ep.example", b"/");

    // RFC 9113 §6.5.2: Server sends SETTINGS(ENABLE_PUSH = 0) and receives client's ACK.
    let mut s2c = Vec::new();
    srv.send_settings(&[Setting { id: SettingId::EnablePush, value: 0 }], &mut s2c).unwrap();
    let mut cli_ack = Vec::new();
    cli.feed_frame_into(&s2c, &mut cli_ack).unwrap();
    let (ev, _) = srv.feed_frame(&cli_ack).unwrap();
    assert_eq!(ev, H2Event::Settings { ack: true });

    // Server's outbound push capability must remain enabled (only client SETTINGS_ENABLE_PUSH controls server push).
    assert!(srv.local_enable_push());
    assert!(srv.peer_enable_push());
    s2c.clear();
    let pid = srv.send_push_promise(sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ep.example"), (b":path", b"/still-works.css")], &mut s2c).unwrap();
    assert_eq!(pid, 2);
    let (ev, _) = cli.feed_frame(&s2c).unwrap();
    assert!(matches!(ev, H2Event::PushPromise { promised_stream_id: 2, .. }));
}

#[test]
fn server_push_priority_update_reorders_active_pushed_streams() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid = open_get_request(&mut cli, &mut srv, b"prio.example", b"/");

    // Server promises pushed streams 2 (/slow.js) and 4 (/critical.css).
    let mut s2c = Vec::new();
    let p2 = srv.send_push_promise(sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"prio.example"), (b":path", b"/slow.js")], &mut s2c).unwrap();
    let p4 = srv.send_push_promise(sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"prio.example"), (b":path", b"/critical.css")], &mut s2c).unwrap();
    assert_eq!((p2, p4), (2, 4));

    // Client sends push-targeted PRIORITY_UPDATE (frame type 0x11, push: true) for streams 4 (u=0, i) and 2 (u=6).
    let mut c2s = Vec::new();
    encode_frame(&Frame::PriorityUpdate { push: true, prioritized_element_id: p4, priority_field_value: b"u=0, i" }, &mut c2s).unwrap();
    let (ev, _) = srv.feed_frame(&c2s).unwrap();
    assert_eq!(ev, H2Event::PriorityUpdate { push: true, prioritized_element_id: p4, priority_field_value: b"u=0, i" });
    assert_eq!(srv.stream_priority(p4), StreamPriority::new(0, true));

    c2s.clear();
    encode_frame(&Frame::PriorityUpdate { push: true, prioritized_element_id: p2, priority_field_value: b"u=6" }, &mut c2s).unwrap();
    let (ev, _) = srv.feed_frame(&c2s).unwrap();
    assert_eq!(ev, H2Event::PriorityUpdate { push: true, prioritized_element_id: p2, priority_field_value: b"u=6" });
    assert_eq!(srv.stream_priority(p2), StreamPriority::new(6, false));

    // Open both pushed streams and mark data-ready: stream 4 (u=0) must be scheduled ahead of stream 2 (u=6).
    s2c.clear();
    srv.send_response(p2, &[(b":status", b"200")], false, &mut s2c).unwrap();
    srv.send_response(p4, &[(b":status", b"200")], false, &mut s2c).unwrap();
    assert!(srv.set_stream_data_ready(p2, true));
    assert!(srv.set_stream_data_ready(p4, true));
    assert_eq!(srv.next_writable_stream(), Some(p4));

    // Push-targeted PRIORITY_UPDATE also updates an already-open pushed stream (HalfClosedRemote).
    c2s.clear();
    encode_frame(&Frame::PriorityUpdate { push: true, prioritized_element_id: p2, priority_field_value: b"u=1, i" }, &mut c2s).unwrap();
    srv.feed_frame(&c2s).unwrap();
    assert_eq!(srv.stream_priority(p2), StreamPriority::new(1, true));

    // Push-targeted PRIORITY_UPDATE for an inactive push ID or non-push client stream ID must not alter stream 1.
    let orig_s1 = srv.stream_priority(sid);
    c2s.clear();
    encode_frame(&Frame::PriorityUpdate { push: true, prioritized_element_id: 98, priority_field_value: b"u=0" }, &mut c2s).unwrap();
    let (ev, _) = srv.feed_frame(&c2s).unwrap();
    assert_eq!(ev, H2Event::PriorityUpdate { push: true, prioritized_element_id: 98, priority_field_value: b"u=0" });

    // Encoding a push-targeted PRIORITY_UPDATE for an odd client stream ID is rejected per RFC 9218 §7.1.
    c2s.clear();
    assert_eq!(encode_frame(&Frame::PriorityUpdate { push: true, prioritized_element_id: sid, priority_field_value: b"u=0" }, &mut c2s), Err(H2Error::InvalidStreamId));
    assert_eq!(srv.stream_priority(sid), orig_s1);
}

#[test]
fn server_push_reply_capacity_precheck_on_cancelled_push_promise() {
    let (mut cli, mut srv) = handshake_push_enabled();
    let sid1 = open_get_request(&mut cli, &mut srv, b"cap.example", b"/1");
    let sid3 = open_get_request(&mut cli, &mut srv, b"cap.example", b"/3");

    // 1. GOAWAY-refused PUSH_PROMISE with enable_push == true requires 13-byte reply space for RST_STREAM(CANCEL).
    let mut s2c = Vec::new();
    let p2 = srv.send_push_promise(sid1, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cap.example"), (b":path", b"/a")], &mut s2c).unwrap();
    cli.feed_frame(&s2c).unwrap();
    let mut goaway = Vec::new();
    cli.send_goaway(p2, ErrorCode::NoError, b"", &mut goaway).unwrap();

    // Server (unaware of GOAWAY) sends PUSH_PROMISE(4).
    s2c.clear();
    let p4 = srv.send_push_promise(sid1, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cap.example"), (b":path", b"/b")], &mut s2c).unwrap();
    assert_eq!(p4, 4);

    // 12-byte SliceSink must fail precheck cleanly with BufferTooSmall and zero state mutation.
    let mut tiny12 = [0u8; 12];
    let fe = cli.feed_frame_into(&s2c, &mut SliceSink::new(&mut tiny12)).unwrap_err();
    assert_eq!((fe.error, fe.consumed, fe.written), (H2Error::BufferTooSmall, 0, 0));

    // Exact 13-byte SliceSink succeeds and emits RST_STREAM(4, CANCEL).
    let mut exact13 = [0u8; 13];
    let out = cli.feed_frame_into(&s2c, &mut SliceSink::new(&mut exact13)).unwrap();
    assert_eq!((out.event, out.consumed, out.written), (H2Event::PushPromiseCancelled { stream_id: sid1, promised_stream_id: p4 }, s2c.len(), 13));
    let (reply_frame, _) = parse_frame(&exact13, 16_384).unwrap();
    assert_eq!(reply_frame, Frame::RstStream { stream_id: p4, error_code: ErrorCode::Cancel });

    // 2. Locally-reset associated stream with split PUSH_PROMISE + CONTINUATION also prechecks 13-byte space on final CONTINUATION.
    let mut rst = Vec::new();
    cli.send_rst_stream(sid3, ErrorCode::Cancel, &mut rst).unwrap();

    let mut big_hdrs: Vec<(String, String)> = vec![(":method".into(), "GET".into()), (":scheme".into(), "https".into()), (":authority".into(), "cap.example".into()), (":path".into(), "/big-cancel".into())];
    for i in 0..40 {
        big_hdrs.push((format!("x-pad-{i:02}"), "v".repeat(500)));
    }
    let refs: Vec<(&[u8], &[u8])> = big_hdrs.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
    s2c.clear();
    let p6 = srv.send_push_promise(sid3, &refs, &mut s2c).unwrap();
    assert_eq!(p6, 6);

    // First frame (PUSH_PROMISE without END_HEADERS) succeeds even with 0-byte reply sink.
    let mut zero = [0u8; 0];
    let out1 = cli.feed_frame_into(&s2c, &mut SliceSink::new(&mut zero)).unwrap();
    assert_eq!((out1.event, out1.written), (H2Event::ContinuationPending { stream_id: sid3 }, 0));

    // Remaining CONTINUATION frame(s): feed any intermediate ones, then test 12-byte vs 13-byte sink on the final CONTINUATION.
    let mut pos = out1.consumed;
    loop {
        let is_final = {
            let (f, _) = parse_frame(&s2c[pos..], 16_384).unwrap();
            matches!(f, Frame::Continuation { end_headers: true, .. })
        };
        if is_final {
            let mut small12 = [0u8; 12];
            let fe = cli.feed_frame_into(&s2c[pos..], &mut SliceSink::new(&mut small12)).unwrap_err();
            assert_eq!((fe.error, fe.consumed, fe.written), (H2Error::BufferTooSmall, 0, 0));

            let mut exact_cont = [0u8; 13];
            let out_f = cli.feed_frame_into(&s2c[pos..], &mut SliceSink::new(&mut exact_cont)).unwrap();
            assert_eq!((out_f.event, out_f.written), (H2Event::PushPromiseCancelled { stream_id: sid3, promised_stream_id: p6 }, 13));
            let (rf, _) = parse_frame(&exact_cont, 16_384).unwrap();
            assert_eq!(rf, Frame::RstStream { stream_id: p6, error_code: ErrorCode::Cancel });
            pos += out_f.consumed;
            break;
        }
        let mut zero_mid = [0u8; 0];
        let out_m = cli.feed_frame_into(&s2c[pos..], &mut SliceSink::new(&mut zero_mid)).unwrap();
        assert_eq!((out_m.event, out_m.written), (H2Event::ContinuationPending { stream_id: sid3 }, 0));
        pos += out_m.consumed;
    }
    assert_eq!(pos, s2c.len());
}

#[test]
fn server_push_reserved_remote_cap_prevents_client_oom_and_reclaims_capacity() {
    let (mut cli, mut srv) = handshake_push_enabled_with(H2Config::new().with_max_concurrent_streams(12).with_max_rst_stream_per_conn(64), H2Config::new());

    // Open a single client stream (stream 1).
    let sid = open_get_request(&mut cli, &mut srv, b"oom.example", b"/");
    assert_eq!(cli.active_stream_count(), 1);

    // Flood PUSH_PROMISE frames on stream 1 using raw frames (simulating a malicious server).
    let mut enc = HpackEncoder::new(4096);
    let mut next_pid = 2u32;
    for i in 0..12u32 {
        let path = format!("/asset-{i:03}.js");
        let mut blk = Vec::new();
        enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"oom.example"), (b":path", path.as_bytes())], &mut blk);
        let mut raw = Vec::new();
        encode_frame(&Frame::PushPromise { stream_id: sid, end_headers: true, promised_stream_id: next_pid, header_block: &blk, pad_len: 0 }, &mut raw).unwrap();
        let (ev, n) = cli.feed_frame(&raw).unwrap();
        assert_eq!(n, raw.len());
        assert!(matches!(ev, H2Event::PushPromise { promised_stream_id, .. } if promised_stream_id == next_pid));
        next_pid += 2;
    }
    assert_eq!(cli.active_stream_count(), 13);

    // 13th..20th PUSH_PROMISE frames must be rejected with stream-scoped MaxConcurrentStreamsExceeded
    // (emitting RST_STREAM(REFUSED_STREAM)), keeping active_stream_count strictly bounded at 13.
    for i in 12..20u32 {
        let path = format!("/asset-{i:03}.js");
        let mut blk = Vec::new();
        enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"oom.example"), (b":path", path.as_bytes())], &mut blk);
        let mut raw = Vec::new();
        encode_frame(&Frame::PushPromise { stream_id: sid, end_headers: true, promised_stream_id: next_pid, header_block: &blk, pad_len: 0 }, &mut raw).unwrap();
        let mut reply = Vec::new();
        let fe = cli.feed_frame_into(&raw, &mut reply).unwrap_err();
        assert_eq!(fe.error, H2Error::MaxConcurrentStreamsExceeded);
        assert_eq!(fe.consumed, raw.len());
        let (rf, _) = parse_frame(&reply, 16_384).unwrap();
        assert_eq!(rf, Frame::RstStream { stream_id: next_pid, error_code: ErrorCode::RefusedStream });
        assert_eq!(cli.active_stream_count(), 13);
        next_pid += 2;
    }

    // Reclaiming capacity: cancel stream 2 via RST_STREAM and complete stream 4 via final response.
    let mut rst = Vec::new();
    cli.send_rst_stream(2, ErrorCode::Cancel, &mut rst).unwrap();
    assert_eq!(cli.active_stream_count(), 12);

    let mut resp_blk = Vec::new();
    enc.encode_into(&[(b":status", b"200")], &mut resp_blk);
    let mut resp_frame = Vec::new();
    encode_frame(&Frame::Headers { stream_id: 4, end_stream: true, end_headers: true, priority: None, header_block: &resp_blk, pad_len: 0 }, &mut resp_frame).unwrap();
    let (ev, _) = cli.feed_frame(&resp_frame).unwrap();
    assert!(matches!(ev, H2Event::Response { stream_id: 4, end_stream: true, .. }));
    assert_eq!(cli.active_stream_count(), 11);

    // Now 2 more PUSH_PROMISE frames must be accepted again, and the 3rd rejected.
    for _ in 0..2 {
        let mut blk = Vec::new();
        enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"oom.example"), (b":path", b"/reclaimed.js")], &mut blk);
        let mut raw = Vec::new();
        encode_frame(&Frame::PushPromise { stream_id: sid, end_headers: true, promised_stream_id: next_pid, header_block: &blk, pad_len: 0 }, &mut raw).unwrap();
        let (ev, _) = cli.feed_frame(&raw).unwrap();
        assert!(matches!(ev, H2Event::PushPromise { promised_stream_id, .. } if promised_stream_id == next_pid));
        next_pid += 2;
    }
    assert_eq!(cli.active_stream_count(), 13);

    // Sustained push-promise flood beyond max_rapid_resets escalates to connection-level RapidResetLimitExceeded.
    let mut escalated = false;
    for _ in 0..80 {
        let mut blk = Vec::new();
        enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"oom.example"), (b":path", b"/flood.js")], &mut blk);
        let mut raw = Vec::new();
        encode_frame(&Frame::PushPromise { stream_id: sid, end_headers: true, promised_stream_id: next_pid, header_block: &blk, pad_len: 0 }, &mut raw).unwrap();
        next_pid += 2;
        let err = cli.feed_frame(&raw).unwrap_err();
        if err == H2Error::RapidResetLimitExceeded {
            escalated = true;
            break;
        }
        assert_eq!(err, H2Error::MaxConcurrentStreamsExceeded);
    }
    assert!(escalated, "sustained PUSH_PROMISE flood must escalate to RapidResetLimitExceeded");
}

#[test]
fn server_push_interleaved_with_ping_does_not_bypass_control_frame_flood_guard() {
    let (mut cli, mut srv) = handshake_push_enabled_with(H2Config::new().with_max_concurrent_streams(32).with_max_control_frames(6), H2Config::new());

    let sid = open_get_request(&mut cli, &mut srv, b"flood.example", b"/");
    let mut enc = HpackEncoder::new(4096);
    let mut next_pid = 2u32;
    let mut hit_limit = false;

    // Interleave PUSH_PROMISE and PING frames; PUSH_PROMISE must NOT decrement control_frame_streak.
    for i in 0..12u8 {
        let mut blk = Vec::new();
        enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"flood.example"), (b":path", b"/p")], &mut blk);
        let mut pp = Vec::new();
        encode_frame(&Frame::PushPromise { stream_id: sid, end_headers: true, promised_stream_id: next_pid, header_block: &blk, pad_len: 0 }, &mut pp).unwrap();
        next_pid += 2;
        cli.feed_frame(&pp).unwrap();

        let mut ping = Vec::new();
        encode_frame(&Frame::Ping { ack: false, opaque_data: [i; 8] }, &mut ping).unwrap();
        match cli.feed_frame(&ping) {
            Ok((H2Event::Ping { ack: false, .. }, _)) => {}
            Err(H2Error::ControlFrameLimitExceeded) => {
                hit_limit = true;
                break;
            }
            other => panic!("unexpected ping result: {other:?}"),
        }
    }
    assert!(hit_limit, "interleaving PUSH_PROMISE with PING must not bypass ControlFrameLimitExceeded");
}
