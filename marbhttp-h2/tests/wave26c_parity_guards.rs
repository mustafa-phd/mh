mod common;

use common::{enc_frame, enc_headers};
use marbhttp_h2::{parse_frame, ErrorCode, Frame, H2Config, H2Connection, H2Error, H2Event, IndexingMode, Setting, SettingId, SliceSink, DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE};
use marbhttp_header_secure::{SecureConfig, SecureError};

fn req_frame(stream_id: u32, method: &[u8], path: &[u8], end_stream: bool) -> Vec<u8> {
    let block = enc_headers(&[(b":method", method), (b":scheme", b"https"), (b":authority", b"example.test"), (b":path", path)], 4096);
    enc_frame(&Frame::Headers { stream_id, end_stream, end_headers: true, priority: None, header_block: &block, pad_len: 0 })
}

fn data_frame(stream_id: u32, data: &[u8], end_stream: bool) -> Vec<u8> {
    enc_frame(&Frame::Data { stream_id, end_stream, data, pad_len: 0 })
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

#[test]
fn per_stream_recv_window_grow_shrink_coalescing_and_cleanup() {
    let cfg = H2Config::new().with_initial_connection_window_size(2 * 1024 * 1024).with_initial_window_size(DEFAULT_INITIAL_WINDOW_SIZE).with_window_update_threshold(32_768);
    let mut srv = H2Connection::new(cfg);
    let mut out = Vec::new();

    // Open two streams: stream 1 (bulk upload) and stream 3 (small RPC).
    srv.feed_frame(&req_frame(1, b"POST", b"/bulk", false)).unwrap();
    srv.feed_frame(&req_frame(3, b"POST", b"/rpc", false)).unwrap();
    assert_eq!(srv.stream_recv_window_target(1), Some(DEFAULT_INITIAL_WINDOW_SIZE));
    assert_eq!(srv.stream_recv_window_target(3), Some(DEFAULT_INITIAL_WINDOW_SIZE));
    assert_eq!(srv.stream_recv_window_target(5), None);

    // Invalid stream IDs fail closed.
    assert_eq!(srv.set_stream_recv_window_size(0, 100_000, &mut out), Err(H2Error::ProtocolError));
    assert_eq!(srv.set_stream_recv_window_size(5, 100_000, &mut out), Err(H2Error::ProtocolError));

    // Transactional rollback on BufferTooSmall when growing stream 1.
    let mut tiny = [0u8; 8];
    assert_eq!(srv.set_stream_recv_window_size(1, 512 * 1024, &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));
    assert_eq!((srv.stream_recv_window(1), srv.stream_recv_window_target(1)), (Some(DEFAULT_INITIAL_WINDOW_SIZE as i64), Some(DEFAULT_INITIAL_WINDOW_SIZE)));

    // Grow stream 1 to 512 KiB independently without touching SETTINGS_INITIAL_WINDOW_SIZE or stream 3.
    out.clear();
    let w = srv.set_stream_recv_window_size(1, 512 * 1024, &mut out).unwrap();
    assert_eq!(w, 13);
    assert_eq!(collect_frames(&out), vec![Frame::WindowUpdate { stream_id: 1, increment: 512 * 1024 - DEFAULT_INITIAL_WINDOW_SIZE }]);
    assert_eq!(srv.stream_recv_window(1), Some(512 * 1024));
    assert_eq!(srv.stream_recv_window(3), Some(DEFAULT_INITIAL_WINDOW_SIZE as i64));
    assert_eq!(srv.config().initial_window_size, DEFAULT_INITIAL_WINDOW_SIZE);

    // Shrink stream 3 to 4 KiB: no WINDOW_UPDATE emitted immediately; shrinkage absorbed during release_capacity.
    out.clear();
    assert_eq!(srv.set_stream_recv_window_size(3, 4_096, &mut out).unwrap(), 0);
    assert!(out.is_empty());
    assert_eq!(srv.stream_recv_window_target(3), Some(4_096));

    // Receive and release 61_439 bytes on stream 3 (65_535 - 4_096): all absorbed into shrinkage, no stream WINDOW_UPDATE.
    for _ in 0..3 {
        srv.feed_frame(&data_frame(3, &[b'a'; 16_384], false)).unwrap();
        out.clear();
        srv.release_capacity(3, 16_384, &mut out).unwrap();
        assert!(!collect_frames(&out).iter().any(|f| matches!(f, Frame::WindowUpdate { stream_id: 3, .. })));
    }
    let rem_absorb = (DEFAULT_INITIAL_WINDOW_SIZE - 4_096) - 3 * 16_384; // 12_287
    srv.feed_frame(&data_frame(3, &vec![b'b'; rem_absorb as usize], false)).unwrap();
    out.clear();
    srv.release_capacity(3, rem_absorb, &mut out).unwrap();
    assert!(!collect_frames(&out).iter().any(|f| matches!(f, Frame::WindowUpdate { stream_id: 3, .. })));
    assert_eq!(srv.stream_recv_window(3), Some(4_096));

    // Dynamic coalescing threshold for shrunk stream 3 is min(32_768, 4_096 / 2) = 2_048.
    srv.feed_frame(&data_frame(3, &[b'c'; 2_000], false)).unwrap();
    out.clear();
    srv.release_capacity(3, 2_000, &mut out).unwrap();
    assert!(!collect_frames(&out).iter().any(|f| matches!(f, Frame::WindowUpdate { stream_id: 3, .. })));

    srv.feed_frame(&data_frame(3, &[b'd'; 48], false)).unwrap();
    out.clear();
    srv.release_capacity(3, 48, &mut out).unwrap();
    assert!(collect_frames(&out).contains(&Frame::WindowUpdate { stream_id: 3, increment: 2_048 }));
    assert_eq!(srv.stream_recv_window(3), Some(4_096));

    // Bulk stream 1 uses its larger 512 KiB window (threshold = min(32_768, 256 KiB) = 32_768).
    srv.feed_frame(&data_frame(1, &[b'x'; 16_384], false)).unwrap();
    out.clear();
    srv.release_capacity(1, 16_384, &mut out).unwrap();
    assert!(!collect_frames(&out).iter().any(|f| matches!(f, Frame::WindowUpdate { stream_id: 1, .. })));

    srv.feed_frame(&data_frame(1, &[b'y'; 16_384], false)).unwrap();
    out.clear();
    srv.release_capacity(1, 16_384, &mut out).unwrap();
    assert!(collect_frames(&out).contains(&Frame::WindowUpdate { stream_id: 1, increment: 32_768 }));
    assert_eq!(srv.stream_recv_window(1), Some(512 * 1024));

    // SETTINGS_INITIAL_WINDOW_SIZE delta adjusts active window while keeping per-stream target.
    out.clear();
    srv.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: DEFAULT_INITIAL_WINDOW_SIZE + 1_000 }], &mut out).unwrap();
    srv.feed_frame(&enc_frame(&Frame::Settings { ack: true, payload: &[] })).unwrap();
    assert_eq!(srv.stream_recv_window_target(3), Some(4_096));
    assert_eq!(srv.stream_recv_window(3), Some(5_096));

    // Closing stream 3 cleans up its per-stream target and rejects further resizing with StreamClosed.
    srv.feed_frame(&data_frame(3, &[], true)).unwrap();
    srv.send_response(3, &[(b":status", b"200")], true, &mut out).unwrap();
    assert_eq!(srv.stream_recv_window_target(3), None);
    assert_eq!(srv.set_stream_recv_window_size(3, 8_192, &mut out), Err(H2Error::StreamClosed));

    // Target clamping at MAX_WINDOW_SIZE.
    out.clear();
    srv.set_stream_recv_window_size(1, u32::MAX, &mut out).unwrap();
    assert_eq!(srv.stream_recv_window_target(1), Some(MAX_WINDOW_SIZE));
    assert_eq!(srv.stream_recv_window(1), Some(MAX_WINDOW_SIZE as i64));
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
    srv.feed_frame(&enc_frame(&Frame::RstStream { stream_id: 1, error_code: ErrorCode::Cancel })).unwrap();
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
fn automated_phase2_goaway_via_ping_ack_and_fallback_timeout() {
    // Path 1: Automated Phase-2 GOAWAY via matching Phase-1 PING ACK in feed_frame_into.
    let mut srv = H2Connection::new(H2Config::new().with_graceful_shutdown_timeout_us(50_000));
    let mut out = Vec::new();
    srv.record_activity(1_000);
    srv.feed_frame(&req_frame(1, b"GET", b"/1", false)).unwrap();

    srv.begin_graceful_shutdown(*b"shut0001", &mut out).unwrap();
    assert_eq!(srv.next_timeout_us(), Some(51_000));
    assert!(!srv.is_drained());

    // Stream 3 arrives in flight before Phase-1 PING ACK.
    srv.feed_frame(&req_frame(3, b"GET", b"/3", true)).unwrap();

    // Non-matching PING ACK must not emit Phase-2 GOAWAY.
    out.clear();
    let other_ack = enc_frame(&Frame::Ping { ack: true, opaque_data: *b"other999" });
    let o1 = srv.feed_frame_into(&other_ack, &mut out).unwrap();
    assert_eq!((o1.event, o1.written), (H2Event::Ping { ack: true, opaque_data: *b"other999" }, 0));
    assert_eq!(srv.local_goaway_last_stream_id(), Some(0x7FFF_FFFF));

    // Bounded sink too small for Phase-2 GOAWAY fails transactionally without consuming PING ACK.
    let match_ack = enc_frame(&Frame::Ping { ack: true, opaque_data: *b"shut0001" });
    let mut tiny = [0u8; 8];
    let fe = srv.feed_frame_into(&match_ack, &mut SliceSink::new(&mut tiny)).unwrap_err();
    assert_eq!((fe.error, fe.consumed, fe.written), (H2Error::BufferTooSmall, 0, 0));

    // Matching PING ACK automatically emits Phase-2 GOAWAY(last_remote_stream_id = 3, NO_ERROR) and clears deadline.
    out.clear();
    let o2 = srv.feed_frame_into(&match_ack, &mut out).unwrap();
    assert_eq!(o2.written, 17);
    assert_eq!(collect_frames(&out), vec![Frame::GoAway { last_stream_id: 3, error_code: ErrorCode::NoError, debug_data: &[] }]);
    assert_eq!(srv.local_goaway_last_stream_id(), Some(3));
    assert_eq!(srv.next_timeout_us(), None);
    assert!(!srv.is_drained());

    // Streams > 3 are refused; once active streams finish, is_drained() is true.
    assert_eq!(srv.feed_frame(&req_frame(5, b"GET", b"/5", true)), Err(H2Error::RefusedStream));
    srv.feed_frame(&enc_frame(&Frame::RstStream { stream_id: 1, error_code: ErrorCode::Cancel })).unwrap();
    srv.send_response(3, &[(b":status", b"200")], true, &mut out).unwrap();
    assert!(srv.is_drained());

    // Path 2: Unresponsive peer never ACKs Phase-1 PING => fallback timer emits Phase-2 GOAWAY in poll_timers.
    let mut srv2 = H2Connection::new(H2Config::new().with_graceful_shutdown_timeout_us(20_000));
    let mut out2 = Vec::new();
    srv2.feed_frame(&req_frame(1, b"GET", b"/a", true)).unwrap();
    srv2.send_response(1, &[(b":status", b"200")], true, &mut out2).unwrap();
    assert_eq!(srv2.active_stream_count(), 0);

    out2.clear();
    srv2.begin_graceful_shutdown(*b"shut0002", &mut out2).unwrap();
    assert!(!srv2.is_drained());
    out2.clear();
    assert_eq!(srv2.poll_timers(10_000, &mut out2).unwrap(), 0);
    assert_eq!(srv2.next_timeout_us(), Some(30_000));
    assert_eq!(srv2.poll_timers(29_999, &mut out2).unwrap(), 0);
    assert!(!srv2.is_drained());

    // BufferTooSmall in poll_timers preserves deadline for retry.
    let mut tiny2 = [0u8; 8];
    assert_eq!(srv2.poll_timers(30_000, &mut SliceSink::new(&mut tiny2)), Err(H2Error::BufferTooSmall));
    assert_eq!(srv2.next_timeout_us(), Some(30_000));

    // Sufficient buffer emits Phase-2 GOAWAY(1, NO_ERROR) and transitions to drained.
    out2.clear();
    assert_eq!(srv2.poll_timers(30_000, &mut out2).unwrap(), 17);
    assert_eq!(collect_frames(&out2), vec![Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::NoError, debug_data: &[] }]);
    assert_eq!(srv2.next_timeout_us(), None);
    assert!(srv2.is_drained());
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
        cli.send_request(&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example.test"), (b":path", b"/chat"), (b"content-length", b"0"),], false, &mut wire,),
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
