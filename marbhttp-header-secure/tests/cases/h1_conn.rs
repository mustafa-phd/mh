use marbhttp_header_secure::{
    h1_conn::{
        validate_expect_header, ExpectState, H1BodyFraming, H1Conn, H1ConnConfig, H1ConnError, H1Deadline, H1DrainAction, H1RequestAction, H1RequestSpec, H1ResponseAction, H1ResponseSpec, H1Role, H1State, H1TimerKind,
    },
    ConnectionSignals, FramingState, RequestMethod, SecureConfig, SecureError, SecureMetadata, SecureOutcome, SecureResponseOutcome, Span,
};

const CONN_NONE: ConnectionSignals = ConnectionSignals::_from_bits(0);
const CONN_KA: ConnectionSignals = ConnectionSignals::_from_bits(1);
const CONN_CLOSE: ConnectionSignals = ConnectionSignals::_from_bits(2);
const CONN_UPGRADE: ConnectionSignals = ConnectionSignals::_from_bits(4);

fn make_req_outcome(ver: u8, cl: Option<u64>, chunked: bool, conn: ConnectionSignals, upgrade: Option<Span>, expect: bool) -> SecureOutcome {
    let mut meta = SecureMetadata::_new(cl, chunked, Some(Span { off: 0, len: 4 }), upgrade, false, conn);
    meta.expect_100_continue = expect;
    SecureOutcome::_from_meta(64, Span { off: 0, len: 3 }, Span { off: 4, len: 1 }, ver, 1, meta)
}

fn make_resp_outcome(code: u16, ver: u8, cl: Option<u64>, chunked: bool, conn: ConnectionSignals, upgrade: Option<Span>) -> SecureResponseOutcome {
    let meta = SecureMetadata::_new(cl, chunked, None, upgrade, false, conn);
    SecureResponseOutcome::_from_meta(32, ver, code, Span { off: 13, len: 2 }, 1, meta)
}

#[test]
fn server_keep_alive_reuse_and_body_tracking() {
    let mut conn = H1Conn::server();
    assert_eq!(conn.role(), H1Role::Server);
    assert!(conn.can_reuse());

    // Exchange 1: POST with Content-Length: 5 -> 200 OK with Content-Length: 2
    let req1 = make_req_outcome(1, Some(5), false, CONN_NONE, None, false);
    let act1 = conn.on_request_head(&req1, RequestMethod::Other).unwrap();
    assert_eq!(act1, H1RequestAction { body_framing: H1BodyFraming::ContentLength(5), expect_100_continue: false, protocol_upgrade: false, keep_alive: true });
    assert!(conn.is_reading_request_body());
    conn.on_request_body_bytes(3).unwrap();
    conn.on_request_body_bytes(2).unwrap();
    assert!(!conn.is_reading_request_body());

    let r1 = conn.on_send_response_head(H1ResponseSpec::new(200).with_content_length(2)).unwrap();
    assert_eq!(r1, H1ResponseAction::Final { status: 200, body_framing: H1BodyFraming::ContentLength(2), keep_alive: true });
    assert!(conn.on_response_body_bytes(2).unwrap());
    assert!(conn.can_reuse());
    assert_eq!(conn.exchanges_completed(), 1);

    // Exchange 2: HEAD -> 200 OK with Content-Length: 100 (NoBody!)
    let req2 = make_req_outcome(1, None, false, CONN_NONE, None, false);
    conn.on_request_head(&req2, RequestMethod::Head).unwrap();
    let r2 = conn.on_send_response_head(H1ResponseSpec::new(200).with_content_length(100)).unwrap();
    assert_eq!(r2, H1ResponseAction::Final { status: 200, body_framing: H1BodyFraming::NoBody, keep_alive: true });
    assert!(conn.can_reuse());
    assert_eq!(conn.exchanges_completed(), 2);

    // Exchange 3: HTTP/1.0 without keep-alive closes after response
    let req3 = make_req_outcome(0, None, false, CONN_NONE, None, false);
    let act3 = conn.on_request_head(&req3, RequestMethod::Other).unwrap();
    assert!(!act3.keep_alive);
    assert_eq!(conn.state(), H1State::Closing);
    let r3 = conn.on_send_response_head(H1ResponseSpec::new(204).with_version(0)).unwrap();
    assert_eq!(r3, H1ResponseAction::Final { status: 204, body_framing: H1BodyFraming::NoBody, keep_alive: false });
    assert_eq!(conn.state(), H1State::Closed);
    assert!(!conn.can_reuse());
}

#[test]
fn pipelining_ordering_bounds_and_close_guard() {
    // Disabled by default
    let mut strict = H1Conn::server();
    let get = make_req_outcome(1, None, false, CONN_NONE, None, false);
    strict.on_request_head(&get, RequestMethod::Other).unwrap();
    assert_eq!(strict.on_request_head(&get, RequestMethod::Other), Err(H1ConnError::PipeliningDisabled));

    // Enabled with max_pipeline = 3
    let mut srv = H1Conn::with_config(H1Role::Server, H1ConnConfig::new().with_max_pipeline(3));
    srv.on_request_head(&get, RequestMethod::Other).unwrap();
    srv.on_request_head(&get, RequestMethod::Head).unwrap();
    let close_req = make_req_outcome(1, None, false, CONN_CLOSE, None, false);
    srv.on_request_head(&close_req, RequestMethod::Other).unwrap();
    assert_eq!(srv.in_flight(), 3);
    assert_eq!(srv.state(), H1State::Closing);
    // Rejects 4th request because closing
    assert_eq!(srv.on_request_head(&get, RequestMethod::Other), Err(H1ConnError::ConnectionClosing));

    // Drain FIFO: 1st GET (chunked), 2nd HEAD (no body), 3rd GET (close)
    let r1 = srv.on_send_response_head(H1ResponseSpec::new(200).with_chunked(true)).unwrap();
    assert_eq!(r1, H1ResponseAction::Final { status: 200, body_framing: H1BodyFraming::Chunked, keep_alive: false });
    srv.on_response_body_complete().unwrap();
    assert_eq!(srv.in_flight(), 2);

    let r2 = srv.on_send_response_head(H1ResponseSpec::new(200).with_content_length(50)).unwrap();
    assert_eq!(r2, H1ResponseAction::Final { status: 200, body_framing: H1BodyFraming::NoBody, keep_alive: false });
    assert_eq!(srv.in_flight(), 1);

    let r3 = srv.on_send_response_head(H1ResponseSpec::new(200).with_content_length(4)).unwrap();
    assert_eq!(r3, H1ResponseAction::Final { status: 200, body_framing: H1BodyFraming::ContentLength(4), keep_alive: false });
    assert!(srv.on_response_body_bytes(4).unwrap());
    assert_eq!(srv.state(), H1State::Closed);
    assert_eq!(srv.exchanges_completed(), 3);
}

#[test]
fn expect_100_continue_reuses_framing_and_guards_early_rejection() {
    assert_eq!(validate_expect_header(b"100-continue"), Ok(true));
    assert_eq!(validate_expect_header(b"100-Continue, 100-CONTINUE"), Ok(true));
    assert_eq!(validate_expect_header(b"100-continue, unknown"), Err(SecureError::ExpectationFailed));
    assert_eq!(validate_expect_header(b""), Err(SecureError::ExpectationFailed));

    // Feed through FramingState directly (zero duplication with PR #1039)
    let cfg = SecureConfig::new();
    let raw = b"POST /upload HTTP/1.1\r\nHost: ex.com\r\nExpect: 100-continue\r\nContent-Length: 10\r\n\r\n";
    let mut fs = FramingState::new(&cfg);
    fs.header(raw, Span { off: 23, len: 4 }, Span { off: 29, len: 6 }, 1, true);
    fs.header(raw, Span { off: 37, len: 6 }, Span { off: 45, len: 12 }, 1, true);
    fs.header(raw, Span { off: 59, len: 14 }, Span { off: 75, len: 2 }, 1, true);

    let mut srv = H1Conn::server();
    let (meta, act) = srv.on_request_from_framing(&fs, raw, Some(Span { off: 0, len: 4 }), Some(Span { off: 5, len: 7 }), 1, RequestMethod::Other).unwrap();
    assert!(meta.has_expect_100_continue());
    assert!(act.expect_100_continue);
    assert_eq!(srv.expect_state(), ExpectState::PendingContinue);

    // Send 103 Early Hints, then 100 Continue
    assert_eq!(srv.on_send_informational(103), Ok(H1ResponseAction::Informational { status: 103, expect_100_satisfied: false }));
    assert_eq!(srv.expect_state(), ExpectState::PendingContinue);
    assert_eq!(srv.on_send_informational(100), Ok(H1ResponseAction::Informational { status: 100, expect_100_satisfied: true }));
    assert_eq!(srv.expect_state(), ExpectState::ContinueSent);

    // Receive body then 200 OK -> stays keep-alive
    srv.on_request_body_bytes(10).unwrap();
    let fin = srv.on_send_response_head(H1ResponseSpec::new(200).with_content_length(0)).unwrap();
    assert_eq!(fin, H1ResponseAction::Final { status: 200, body_framing: H1BodyFraming::NoBody, keep_alive: true });
    assert!(srv.can_reuse());

    // Early rejection before reading body forces connection close (smuggling guard)
    let mut srv2 = H1Conn::server();
    srv2.on_request_from_framing(&fs, raw, Some(Span { off: 0, len: 4 }), Some(Span { off: 5, len: 7 }), 1, RequestMethod::Other).unwrap();
    let rej = srv2.on_send_response_head(H1ResponseSpec::new(413).with_content_length(0)).unwrap();
    assert_eq!(rej, H1ResponseAction::Final { status: 413, body_framing: H1BodyFraming::NoBody, keep_alive: false });
    assert!(srv2.must_close());
    assert_eq!(srv2.state(), H1State::Closed);
}

#[test]
fn interim_1xx_limit_101_upgrade_and_connect_tunnel() {
    // Client interim 1xx loop + limit
    let mut cli = H1Conn::with_config(H1Role::Client, H1ConnConfig::new().with_max_interim_responses(2));
    cli.on_send_request_head(H1RequestSpec::new(RequestMethod::Other)).unwrap();
    let r102 = make_resp_outcome(102, 1, None, false, CONN_NONE, None);
    let r103 = make_resp_outcome(103, 1, None, false, CONN_NONE, None);
    assert_eq!(cli.on_response_head(&r102), Ok(H1ResponseAction::Informational { status: 102, expect_100_satisfied: false }));
    assert_eq!(cli.on_response_head(&r103), Ok(H1ResponseAction::Informational { status: 103, expect_100_satisfied: false }));
    assert_eq!(cli.on_response_head(&r103), Err(H1ConnError::TooManyInterimResponses));
    assert_eq!(cli.state(), H1State::Closed);

    // 101 Switching Protocols upgrade handoff (client + server)
    let mut ws_cli = H1Conn::client();
    let upg_act = ws_cli.on_send_request_head(H1RequestSpec::new(RequestMethod::Other).with_connection(CONN_UPGRADE).with_upgrade(true)).unwrap();
    assert!(upg_act.protocol_upgrade);
    let r101 = make_resp_outcome(101, 1, None, false, CONN_UPGRADE, Some(Span { off: 0, len: 9 }));
    assert_eq!(ws_cli.on_response_head(&r101), Ok(H1ResponseAction::Upgraded));
    assert_eq!(ws_cli.state(), H1State::Upgraded);
    assert_eq!(ws_cli.on_send_request_head(H1RequestSpec::new(RequestMethod::Other)), Err(H1ConnError::ConnectionUpgraded));

    // Reject 101 if request did not ask for upgrade
    let mut bad_upg = H1Conn::client();
    bad_upg.on_send_request_head(H1RequestSpec::new(RequestMethod::Other)).unwrap();
    assert_eq!(bad_upg.on_response_head(&r101), Err(H1ConnError::UpgradeNotRequested));
    assert_eq!(bad_upg.state(), H1State::Closed);

    // 200 OK to CONNECT establishes tunnel
    let mut tun = H1Conn::client();
    tun.on_send_request_head(H1RequestSpec::new(RequestMethod::Connect)).unwrap();
    let r200 = make_resp_outcome(200, 1, None, false, CONN_NONE, None);
    assert_eq!(tun.on_response_head(&r200), Ok(H1ResponseAction::TunnelEstablished));
    assert_eq!(tun.state(), H1State::Tunnel);
    assert_eq!(tun.on_send_request_head(H1RequestSpec::new(RequestMethod::Other)), Err(H1ConnError::ConnectionTunneled));
}

#[test]
fn close_delimited_eof_and_smuggling_overflow_guards() {
    // Close-delimited HTTP/1.0 response completes cleanly on EOF
    let mut cli = H1Conn::client();
    cli.on_send_request_head(H1RequestSpec::new(RequestMethod::Other).with_version(0).with_connection(CONN_KA)).unwrap();
    let resp = make_resp_outcome(200, 0, None, false, CONN_NONE, None);
    let act = cli.on_response_head(&resp).unwrap();
    assert_eq!(act, H1ResponseAction::Final { status: 200, body_framing: H1BodyFraming::CloseDelimited, keep_alive: false });
    assert_eq!(cli.on_response_body_bytes(128), Ok(false));
    cli.on_eof().unwrap();
    assert_eq!(cli.state(), H1State::Closed);
    assert_eq!(cli.exchanges_completed(), 1);

    // Truncated Content-Length fails on EOF
    let mut trunc = H1Conn::client();
    trunc.on_send_request_head(H1RequestSpec::new(RequestMethod::Other)).unwrap();
    let resp_cl = make_resp_outcome(200, 1, Some(10), false, CONN_NONE, None);
    trunc.on_response_head(&resp_cl).unwrap();
    trunc.on_response_body_bytes(4).unwrap();
    assert_eq!(trunc.on_eof(), Err(H1ConnError::IncompleteBody));
    assert_eq!(trunc.state(), H1State::Closed);

    // Body overflow poisons connection
    let mut ovf = H1Conn::client();
    ovf.on_send_request_head(H1RequestSpec::new(RequestMethod::Other)).unwrap();
    ovf.on_response_head(&resp_cl).unwrap();
    assert_eq!(ovf.on_response_body_bytes(11), Err(H1ConnError::BodyOverflow));
    assert_eq!(ovf.state(), H1State::Closed);
}

#[test]
fn wave126b_expect_100_continue_fallback_and_outbound_rfc_framing_guards() {
    // 1. Expect: 100-continue fallback when client sends body after timeout without 100 Continue
    let mut srv = H1Conn::server();
    let req = make_req_outcome(1, Some(5), false, CONN_NONE, None, true);
    let act = srv.on_request_head(&req, RequestMethod::Other).unwrap();
    assert!(act.expect_100_continue);
    assert_eq!(srv.expect_state(), ExpectState::PendingContinue);
    // Client starts sending request body without receiving 100 Continue
    srv.on_request_body_bytes(3).unwrap();
    assert_eq!(srv.expect_state(), ExpectState::ContinueSent);
    srv.on_request_body_bytes(2).unwrap();
    let fin = srv.on_send_response_head(H1ResponseSpec::new(200).with_content_length(4)).unwrap();
    assert_eq!(fin, H1ResponseAction::Final { status: 200, body_framing: H1BodyFraming::ContentLength(4), keep_alive: true });
    assert_eq!(srv.expect_state(), ExpectState::ContinueSent);
    assert!(srv.on_response_body_bytes(4).unwrap());
    assert!(srv.can_reuse());

    // Chunked body completion also clears PendingContinue
    let mut srv_chunk = H1Conn::server();
    let req_chunk = make_req_outcome(1, None, true, CONN_NONE, None, true);
    srv_chunk.on_request_head(&req_chunk, RequestMethod::Other).unwrap();
    assert_eq!(srv_chunk.expect_state(), ExpectState::PendingContinue);
    srv_chunk.on_request_body_complete().unwrap();
    assert_eq!(srv_chunk.expect_state(), ExpectState::ContinueSent);

    // 0-byte body with Expect: 100-continue followed by 200 OK with body transitions PendingContinue -> ContinueSent
    let mut srv_empty = H1Conn::server();
    let req_empty = make_req_outcome(1, Some(0), false, CONN_NONE, None, true);
    srv_empty.on_request_head(&req_empty, RequestMethod::Other).unwrap();
    assert_eq!(srv_empty.expect_state(), ExpectState::PendingContinue);
    srv_empty.on_send_response_head(H1ResponseSpec::new(200).with_content_length(2)).unwrap();
    assert_eq!(srv_empty.expect_state(), ExpectState::ContinueSent);

    // 2. Mandatory RFC 9110/9112 outbound framing checks on on_send_response_head
    let get = make_req_outcome(1, None, false, CONN_NONE, None, false);

    // version > 1 rejected
    let mut c1 = H1Conn::server();
    c1.on_request_head(&get, RequestMethod::Other).unwrap();
    assert_eq!(c1.on_send_response_head(H1ResponseSpec::new(200).with_version(2)), Err(H1ConnError::InvalidFraming));
    assert_eq!(c1.state(), H1State::Closed);

    // HTTP/1.0 chunked rejected
    let mut c2 = H1Conn::server();
    c2.on_request_head(&get, RequestMethod::Other).unwrap();
    assert_eq!(c2.on_send_response_head(H1ResponseSpec::new(200).with_version(0).with_chunked(true)), Err(H1ConnError::InvalidFraming));

    // 1xx with Content-Length or chunked rejected
    let mut c3 = H1Conn::server();
    c3.on_request_head(&get, RequestMethod::Other).unwrap();
    assert_eq!(c3.on_send_response_head(H1ResponseSpec::new(100).with_content_length(0)), Err(H1ConnError::InvalidFraming));

    // 204 No Content with Content-Length or chunked rejected
    let mut c4 = H1Conn::server();
    c4.on_request_head(&get, RequestMethod::Other).unwrap();
    assert_eq!(c4.on_send_response_head(H1ResponseSpec::new(204).with_content_length(0)), Err(H1ConnError::InvalidFraming));
    let mut c5 = H1Conn::server();
    c5.on_request_head(&get, RequestMethod::Other).unwrap();
    assert_eq!(c5.on_send_response_head(H1ResponseSpec::new(204).with_chunked(true)), Err(H1ConnError::InvalidFraming));

    // CONNECT 2xx with Content-Length or chunked rejected
    let mut c6 = H1Conn::server();
    c6.on_request_head(&get, RequestMethod::Connect).unwrap();
    assert_eq!(c6.on_send_response_head(H1ResponseSpec::new(200).with_content_length(0)), Err(H1ConnError::InvalidFraming));
    let mut c7 = H1Conn::server();
    c7.on_request_head(&get, RequestMethod::Connect).unwrap();
    assert_eq!(c7.on_send_response_head(H1ResponseSpec::new(200).with_chunked(true)), Err(H1ConnError::InvalidFraming));

    // Client on_send_request_head rejects version > 1 and HTTP/1.0 chunked
    let mut cli1 = H1Conn::client();
    assert_eq!(cli1.on_send_request_head(H1RequestSpec::new(RequestMethod::Other).with_version(2)), Err(H1ConnError::InvalidFraming));
    let mut cli2 = H1Conn::client();
    assert_eq!(cli2.on_send_request_head(H1RequestSpec::new(RequestMethod::Other).with_version(0).with_chunked(true)), Err(H1ConnError::InvalidFraming));
}

#[test]
fn wave128c_pipelined_expect_fallback_max_exchanges_trailers_and_timers() {
    use marbhttp_header_secure::h1_conn::{H1Deadline, H1TimerKind};

    // 1. Pipelined (q_len == 2) Expect: 100-continue body fallback must transition the active (tail) request
    //    out of PendingContinue instead of leaving it stuck when q_len > 1.
    let mut srv = H1Conn::with_config(H1Role::Server, H1ConnConfig::new().with_max_pipeline(4));
    let get = make_req_outcome(1, None, false, CONN_NONE, None, false);
    srv.on_request_head(&get, RequestMethod::Other).unwrap();
    // Second pipelined request carries Expect: 100-continue + 10-byte body.
    let post_expect = make_req_outcome(1, Some(10), false, CONN_NONE, None, true);
    srv.on_request_head(&post_expect, RequestMethod::Other).unwrap();
    assert_eq!(srv.in_flight(), 2);
    assert_eq!(srv.expect_state(), ExpectState::None); // head is the GET
    assert_eq!(srv.active_request_expect_state(), ExpectState::PendingContinue); // tail is the POST
                                                                                 // Client falls back to sending body bytes without waiting for 100 Continue.
    srv.on_request_body_bytes(4).unwrap();
    assert_eq!(srv.active_request_expect_state(), ExpectState::ContinueSent);
    srv.on_request_body_bytes(6).unwrap();
    assert!(!srv.is_reading_request_body());

    // 2. max_exchanges cap: allows 2 exchanges, forces keep_alive = false on the 2nd, rejects a 3rd.
    let mut capped = H1Conn::with_config(H1Role::Server, H1ConnConfig::new().with_max_exchanges(2));
    let a1 = capped.on_request_head(&get, RequestMethod::Other).unwrap();
    assert!(a1.keep_alive);
    capped.on_send_response_head(H1ResponseSpec::new(200).with_content_length(0)).unwrap();
    assert_eq!(capped.state(), H1State::Idle);

    let a2 = capped.on_request_head(&get, RequestMethod::Other).unwrap();
    assert!(!a2.keep_alive, "final allowed exchange must disable keep-alive");
    capped.on_send_response_head(H1ResponseSpec::new(200).with_content_length(0)).unwrap();
    assert_eq!(capped.state(), H1State::Closed);
    assert_eq!(capped.on_request_head(&get, RequestMethod::Other), Err(H1ConnError::ConnectionClosed));

    // 3. Chunked trailer phase (request & response): on_*_chunk_end enters ChunkedTrailers
    //    and completes cleanly on on_*_trailers_complete.
    let mut tr = H1Conn::server();
    let chunked_post = make_req_outcome(1, None, true, CONN_NONE, None, true);
    tr.on_request_head(&chunked_post, RequestMethod::Other).unwrap();
    assert_eq!(tr.expect_state(), ExpectState::PendingContinue);
    tr.on_request_body_bytes(5).unwrap();
    assert_eq!(tr.expect_state(), ExpectState::ContinueSent);
    assert!(!tr.is_reading_request_trailers());
    tr.on_request_chunk_end().unwrap();
    assert!(tr.is_reading_request_trailers());
    tr.on_request_trailers_complete().unwrap();
    assert!(!tr.is_reading_request_trailers());

    tr.on_send_response_head(H1ResponseSpec::new(200).with_chunked(true)).unwrap();
    tr.on_response_body_bytes(3).unwrap();
    assert!(!tr.is_reading_response_trailers());
    tr.on_response_chunk_end().unwrap();
    assert!(tr.is_reading_response_trailers());
    tr.on_response_trailers_complete().unwrap();
    assert!(!tr.is_reading_response_trailers());
    assert_eq!(tr.state(), H1State::Idle);

    // Body bytes received during ChunkedTrailers fail closed with InvalidFraming.
    let mut tr_bad = H1Conn::server();
    tr_bad.on_request_head(&chunked_post, RequestMethod::Other).unwrap();
    tr_bad.on_request_chunk_end().unwrap();
    assert_eq!(tr_bad.on_request_body_bytes(1), Err(H1ConnError::InvalidFraming));
    assert_eq!(tr_bad.state(), H1State::Closed);

    // 4. Sans-IO deadline hooks: arm_header_timer, arm_idle_timer, arm_continue_timer, next_deadline, on_timeout.
    let tcfg = H1ConnConfig::new().with_header_timeout_ms(5_000).with_idle_timeout_ms(30_000).with_continue_timeout_ms(1_000);
    let mut tc = H1Conn::with_config(H1Role::Server, tcfg);
    assert_eq!(tc.next_deadline(), None);
    tc.arm_idle_timer(100);
    assert_eq!(tc.next_deadline(), Some(H1Deadline { kind: H1TimerKind::Idle, deadline_ms: 30_100 }));
    tc.arm_header_timer(200);
    assert_eq!(tc.next_deadline(), Some(H1Deadline { kind: H1TimerKind::Header, deadline_ms: 5_200 }));

    // Expect: 100-continue timeout transitions PendingContinue -> ContinueSent without closing.
    tc.on_request_head(&post_expect, RequestMethod::Other).unwrap();
    tc.arm_continue_timer(300);
    assert_eq!(tc.next_deadline(), Some(H1Deadline { kind: H1TimerKind::Continue, deadline_ms: 1_300 }));
    assert_eq!(tc.on_timeout(1_299), None);
    assert_eq!(tc.on_timeout(1_300), Some(H1TimerKind::Continue));
    assert_eq!(tc.active_request_expect_state(), ExpectState::ContinueSent);
    assert_ne!(tc.state(), H1State::Closing);

    // Header timer was disarmed when on_request_head completed; arming a new header timer and expiring it transitions into Closing.
    assert_eq!(tc.on_timeout(5_200), None);
    tc.arm_header_timer(2_000);
    assert_eq!(tc.on_timeout(7_000), Some(H1TimerKind::Header));
    assert_eq!(tc.state(), H1State::Closing);
}

#[test]
fn h1_body_read_write_timers_and_bounded_drain() {
    let cfg = H1ConnConfig::new().with_body_read_timeout_ms(2_000).with_body_write_timeout_ms(3_000).with_max_drain_bytes(10);

    // 1. BodyRead timeout transitions idle connection into Closed (and in-flight into Closing).
    let mut c_read = H1Conn::with_config(H1Role::Server, cfg);
    c_read.arm_body_read_timer(100);
    assert_eq!(c_read.next_deadline(), Some(H1Deadline { kind: H1TimerKind::BodyRead, deadline_ms: 2_100 }));
    assert_eq!(c_read.on_timeout(2_099), None);
    assert_eq!(c_read.on_timeout(2_100), Some(H1TimerKind::BodyRead));
    assert_eq!(c_read.state(), H1State::Closed);

    // 2. BodyWrite timeout transitions in-flight connection into Closing.
    let mut c_write = H1Conn::with_config(H1Role::Server, cfg);
    let post4 = make_req_outcome(1, Some(4), false, CONN_NONE, None, false);
    c_write.on_request_head(&post4, RequestMethod::Other).unwrap();
    c_write.arm_body_write_timer(500);
    assert_eq!(c_write.next_deadline(), Some(H1Deadline { kind: H1TimerKind::BodyWrite, deadline_ms: 3_500 }));
    assert_eq!(c_write.on_timeout(3_500), Some(H1TimerKind::BodyWrite));
    assert_eq!(c_write.state(), H1State::Closing);

    // 3. Bounded Content-Length body drain within max_drain_bytes keeps connection reusable.
    let mut c_ok = H1Conn::with_config(H1Role::Server, cfg);
    let post8 = make_req_outcome(1, Some(8), false, CONN_NONE, None, false);
    c_ok.on_request_head(&post8, RequestMethod::Other).unwrap();
    assert_eq!(c_ok.begin_drain_request_body(), H1DrainAction::Continue);
    assert!(c_ok.is_draining_request_body());
    assert_eq!(c_ok.on_drain_request_body_bytes(4), Ok(H1DrainAction::Continue));
    assert_eq!(c_ok.drained_bytes(), 4);
    assert_eq!(c_ok.on_drain_request_body_bytes(4), Ok(H1DrainAction::Complete));
    assert!(!c_ok.is_draining_request_body());
    assert_eq!(c_ok.drained_bytes(), 8);
    c_ok.on_send_response_head(H1ResponseSpec::new(200).with_content_length(0)).unwrap();
    assert_eq!(c_ok.state(), H1State::Idle);

    // 4. Content-Length body exceeding max_drain_bytes fails closed cleanly with LimitExceeded.
    let mut c_over = H1Conn::with_config(H1Role::Server, cfg);
    let post20 = make_req_outcome(1, Some(20), false, CONN_NONE, None, false);
    c_over.on_request_head(&post20, RequestMethod::Other).unwrap();
    assert_eq!(c_over.begin_drain_request_body(), H1DrainAction::LimitExceeded);
    assert_eq!(c_over.state(), H1State::Closing);

    // 5. Chunked body bounded drain: within limit succeeds; exceeding limit closes cleanly.
    let mut c_chunk = H1Conn::with_config(H1Role::Server, cfg);
    let post_chunk = make_req_outcome(1, None, true, CONN_NONE, None, false);
    c_chunk.on_request_head(&post_chunk, RequestMethod::Other).unwrap();
    assert_eq!(c_chunk.begin_drain_request_body(), H1DrainAction::Continue);
    assert_eq!(c_chunk.on_drain_request_body_bytes(6), Ok(H1DrainAction::Continue));
    assert_eq!(c_chunk.on_drain_request_body_complete(), Ok(H1DrainAction::Complete));
    assert!(!c_chunk.is_draining_request_body());

    let mut c_chunk_over = H1Conn::with_config(H1Role::Server, cfg);
    c_chunk_over.on_request_head(&post_chunk, RequestMethod::Other).unwrap();
    assert_eq!(c_chunk_over.begin_drain_request_body(), H1DrainAction::Continue);
    assert_eq!(c_chunk_over.on_drain_request_body_bytes(6), Ok(H1DrainAction::Continue));
    assert_eq!(c_chunk_over.on_drain_request_body_bytes(5), Ok(H1DrainAction::LimitExceeded));
    assert_eq!(c_chunk_over.state(), H1State::Closing);
}
