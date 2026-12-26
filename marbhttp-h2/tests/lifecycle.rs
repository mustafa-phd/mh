mod common;

use common::{enc_frame, enc_headers, hdr_f};
use marbhttp_h2::{parse_frame, ErrorCode, ErrorScope, Frame, H2Config, H2Connection, H2Error, H2Event, SliceSink, MIN_MAX_FRAME_SIZE};

fn ping_frame(opaque: u8) -> Vec<u8> {
    enc_frame(&Frame::Ping { ack: false, opaque_data: [opaque; 8] })
}

fn req_headers(sid: u32, end_stream: bool) -> Vec<u8> {
    let blk = enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"srv.test"), (b":path", b"/")], 0);
    hdr_f(sid, end_stream, true, &blk)
}

#[test]
fn ping_strike_enforcement_active_stream_and_goaway_debug_data() {
    let cfg = H2Config::new().with_keep_alive_min_ping_interval_us(300_000_000).with_keep_alive_max_ping_strikes(2);
    let mut srv = H2Connection::new(cfg);
    srv.feed_frame(&req_headers(1, false)).unwrap();
    srv.record_activity(1_000_000_000);

    // First ping sets baseline; spaced ping (>= 5m) succeeds with 0 strikes.
    let mut out = Vec::new();
    srv.feed_frame_into(&ping_frame(1), &mut out).unwrap();
    srv.record_activity(1_300_000_000);
    srv.feed_frame_into(&ping_frame(2), &mut out).unwrap();

    // Two early pings accumulate strikes 1 and 2 (allowed).
    srv.record_activity(1_310_000_000);
    srv.feed_frame_into(&ping_frame(3), &mut out).unwrap();
    srv.record_activity(1_320_000_000);
    srv.feed_frame_into(&ping_frame(4), &mut out).unwrap();

    // Third early ping exceeds max strikes -> PingStrikeLimitExceeded + GOAWAY(EnhanceYourCalm, "too_many_pings") without PING ACK.
    out.clear();
    srv.record_activity(1_330_000_000);
    let fe = srv.feed_frame_into(&ping_frame(5), &mut out).unwrap_err();
    assert_eq!((fe.error, fe.error.error_code(), fe.error.scope()), (H2Error::PingStrikeLimitExceeded, ErrorCode::EnhanceYourCalm, ErrorScope::Connection));
    assert_eq!(parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap().0, Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::EnhanceYourCalm, debug_data: b"too_many_pings" });
}

#[test]
fn ping_strike_idle_2h_minimum_and_permit_without_stream() {
    let mut srv = H2Connection::new(H2Config::new().with_keep_alive_min_ping_interval_us(60_000_000).with_keep_alive_max_ping_strikes(1));
    srv.record_activity(10_000_000);
    srv.feed_frame(&ping_frame(1)).unwrap();

    // No active streams & permit_without_stream = false -> 2h (7_200_000_000 us) idle minimum applies.
    srv.record_activity(10_000_000 + 3_600_000_000); // 1h < 2h -> strike 1
    srv.feed_frame(&ping_frame(2)).unwrap();
    srv.record_activity(10_000_000 + 7_200_000_000); // 1h since last < 2h -> strike 2 -> exceeded
    assert_eq!(srv.feed_frame(&ping_frame(3)), Err(H2Error::PingStrikeLimitExceeded));

    // With keep_alive_permit_without_stream = true, configured 60s minimum applies even when idle.
    let mut srv2 = H2Connection::new(H2Config::new().with_keep_alive_min_ping_interval_us(60_000_000).with_keep_alive_permit_without_stream(true).with_keep_alive_max_ping_strikes(0));
    srv2.record_activity(10_000_000);
    srv2.feed_frame(&ping_frame(1)).unwrap();
    srv2.record_activity(70_000_000);
    assert_eq!(srv2.feed_frame(&ping_frame(2)).unwrap().0, H2Event::Ping { ack: false, opaque_data: [2; 8] });
}

#[test]
fn ping_strike_outbound_headers_data_reset_and_bounded_sink_and_bypass() {
    let mut srv = H2Connection::new(H2Config::new().with_keep_alive_min_ping_interval_us(300_000_000).with_keep_alive_max_ping_strikes(1));
    srv.feed_frame(&req_headers(1, false)).unwrap();
    srv.record_activity(1_000_000);
    srv.feed_frame(&ping_frame(1)).unwrap();
    srv.record_activity(2_000_000);
    srv.feed_frame(&ping_frame(2)).unwrap(); // strike 1

    // Outbound HEADERS resets strikes on next incoming PING.
    let mut out = Vec::new();
    srv.send_response(1, &[(b":status", b"200")], false, &mut out).unwrap();
    srv.record_activity(3_000_000);
    srv.feed_frame(&ping_frame(3)).unwrap(); // strikes cleared to 0, then strike 1

    // Outbound DATA also resets strikes on next incoming PING.
    srv.send_data(1, b"ok", false, &mut out).unwrap();
    srv.record_activity(4_000_000);
    srv.feed_frame(&ping_frame(4)).unwrap(); // strikes cleared to 0, then strike 1

    // Next early PING triggers strike 2 > 1; bounded sink (20B < 31B GOAWAY) queues GOAWAY in pending_reply.
    srv.record_activity(5_000_000);
    let mut small = [0u8; 20];
    let fe = srv.feed_frame_into(&ping_frame(5), &mut SliceSink::new(&mut small)).unwrap_err();
    assert_eq!((fe.error, fe.written), (H2Error::PingStrikeLimitExceeded, 0));
    out.clear();
    assert_eq!(srv.drain_pending_into(&mut out), Ok(31));
    assert_eq!(parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap().0, Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::EnhanceYourCalm, debug_data: b"too_many_pings" });

    // Client role and disabled interval ignore enforcement.
    let mut cli = H2Connection::new_client(H2Config::new().with_keep_alive_min_ping_interval_us(300_000_000).with_keep_alive_max_ping_strikes(0));
    cli.record_activity(1_000);
    cli.feed_frame(&ping_frame(1)).unwrap();
    cli.record_activity(2_000);
    cli.feed_frame(&ping_frame(2)).unwrap();
}

#[test]
fn connection_idle_rotation_cancels_on_stream_and_rearms_on_close() {
    let mut srv = H2Connection::new(H2Config::new().with_max_connection_idle_us(5_000_000));
    let mut out = Vec::new();
    assert_eq!(srv.poll_timers(1_000_000, &mut out), Ok(0));
    assert_eq!(srv.next_timeout_us(), Some(6_000_000));

    // Opening a stream cancels the idle timer.
    srv.feed_frame(&req_headers(1, true)).unwrap();
    assert_eq!(srv.next_timeout_us(), None);
    assert_eq!(srv.poll_timers(10_000_000, &mut out), Ok(0));
    assert!(out.is_empty());

    // Closing the last active stream re-arms the idle timer from last_now_us (10_000_000 + 5_000_000).
    srv.send_response(1, &[(b":status", b"200")], true, &mut out).unwrap();
    assert_eq!(srv.active_stream_count(), 0);
    assert_eq!(srv.next_timeout_us(), Some(15_000_000));

    out.clear();
    let w = srv.poll_timers(15_000_000, &mut out).unwrap();
    assert_eq!(w, 17);
    assert_eq!(parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap().0, Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::NoError, debug_data: &[] });
    assert!(srv.is_drained());
}

#[test]
fn connection_max_age_two_phase_rotation_jitter_and_grace_expiry() {
    // Clamp jitter_pct > 50 to 50 and verify +/- jitter stays within bounds.
    let clamped = H2Config::new().with_max_connection_age_jitter_pct(90);
    assert_eq!(clamped.max_connection_age_jitter_pct, 50);
    for _ in 0..8 {
        let mut s = H2Connection::new(H2Config::new().with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(10));
        s.record_activity(1_000_000);
        let dl = s.next_timeout_us().unwrap();
        assert!((10_000_000..=12_000_000).contains(&dl), "jittered deadline {dl} out of 10s..=12s");
    }

    // Zero jitter for deterministic two-phase GOAWAY + grace expiration.
    let cfg = H2Config::new().with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(0).with_max_connection_age_grace_us(3_000_000).with_graceful_shutdown_timeout_us(1_000_000);
    let mut srv = H2Connection::new(cfg);
    srv.feed_frame(&req_headers(1, false)).unwrap();
    let mut out = Vec::new();
    assert_eq!(srv.poll_timers(1_000_000, &mut out), Ok(0));
    assert_eq!(srv.next_timeout_us(), Some(11_000_000));

    // At max-age deadline: emits Phase-1 GOAWAY(2^31 - 1) + PING.
    let w = srv.poll_timers(11_000_000, &mut out).unwrap();
    assert_eq!(w, 34);
    let (f1, n1) = parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap();
    assert_eq!(f1, Frame::GoAway { last_stream_id: 0x7FFF_FFFF, error_code: ErrorCode::NoError, debug_data: &[] });
    let (Frame::Ping { ack: false, .. }, _) = parse_frame(&out[n1..], MIN_MAX_FRAME_SIZE).unwrap() else { panic!("expected Phase-1 PING") };

    // Fallback timeout emits Phase-2 GOAWAY(1), while stream 1 stays active.
    out.clear();
    assert_eq!(srv.poll_timers(12_000_000, &mut out), Ok(17));
    assert_eq!(parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap().0, Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::NoError, debug_data: &[] });

    // Grace deadline expires while stream 1 is still active -> ConnectionAgeGraceExpired.
    assert_eq!(srv.poll_timers(14_000_000, &mut out), Err(H2Error::ConnectionAgeGraceExpired));
    assert_eq!(H2Error::ConnectionAgeGraceExpired.error_code(), ErrorCode::NoError);
}

#[test]
fn connection_rotation_grace_clears_on_drain_rollback_and_manual_override() {
    let cfg = H2Config::new().with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(0).with_max_connection_age_grace_us(5_000_000);
    let mut srv = H2Connection::new(cfg);
    srv.feed_frame(&req_headers(1, true)).unwrap();
    let mut out = Vec::new();
    srv.poll_timers(1_000_000, &mut out).unwrap();

    // Transactional rollback on BufferTooSmall preserves deadlines and local_goaway_last_stream_id.
    let mut tiny = [0u8; 10];
    assert_eq!(srv.poll_timers(11_000_000, &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));
    assert_eq!((srv.local_goaway_last_stream_id(), srv.next_timeout_us()), (None, Some(11_000_000)));

    // Retry succeeds, peer acks Phase-1 PING, stream 1 finishes -> is_drained() clears grace deadline.
    srv.poll_timers(11_000_000, &mut out).unwrap();
    let (Frame::Ping { opaque_data, .. }, _) = parse_frame(&out[17..], MIN_MAX_FRAME_SIZE).unwrap() else { panic!("expected PING") };
    out.clear();
    srv.feed_frame_into(&enc_frame(&Frame::Ping { ack: true, opaque_data }), &mut out).unwrap();
    srv.send_response(1, &[(b":status", b"200")], true, &mut out).unwrap();
    assert!(srv.is_drained());
    assert_eq!(srv.next_timeout_us(), None);
    assert_eq!(srv.poll_timers(20_000_000, &mut out), Ok(0));

    // Manual begin_graceful_shutdown overrides automatic idle/max-age without duplicate GOAWAY.
    let mut srv2 = H2Connection::new(H2Config::new().with_max_connection_idle_us(5_000_000).with_max_connection_age_us(5_000_000).with_max_connection_age_jitter_pct(0));
    srv2.record_activity(1_000_000);
    out.clear();
    srv2.begin_graceful_shutdown(*b"manual01", &mut out).unwrap();
    assert_eq!(srv2.poll_timers(10_000_000, &mut out), Ok(0));
}

#[test]
fn idle_refresh_monotonic_clock_ping_strike_reset_and_shutdown_rollback() {
    // 1. record_activity refreshes idle deadline and rejects backwards timestamps.
    let mut srv = H2Connection::new(H2Config::new().with_max_connection_idle_us(5_000_000));
    srv.record_activity(1_000_000);
    assert_eq!(srv.next_timeout_us(), Some(6_000_000));
    srv.record_activity(4_000_000);
    assert_eq!(srv.next_timeout_us(), Some(9_000_000));
    // Backwards timestamp must not rewind deadline or cause premature idle expiry.
    srv.record_activity(2_000_000);
    assert_eq!(srv.next_timeout_us(), Some(9_000_000));
    assert_eq!(srv.poll_timers(8_000_000, &mut Vec::new()), Ok(0));

    // 2. Valid spaced PING resets ping_strikes so later early PINGs do not falsely trigger PingStrikeLimitExceeded.
    let mut ping_srv = H2Connection::new(H2Config::new().with_require_preface(false).with_keep_alive_min_ping_interval_us(1_000_000).with_keep_alive_permit_without_stream(true).with_keep_alive_max_ping_strikes(1));
    let ping = enc_frame(&Frame::Ping { ack: false, opaque_data: *b"pingtest" });
    let mut out = Vec::new();
    // Establish initial PING at t=1s, then 1 early PING at t=1.1s (strikes = 1).
    ping_srv.record_activity(1_000_000);
    ping_srv.feed_frame_into(&ping, &mut out).unwrap();
    ping_srv.record_activity(1_100_000);
    ping_srv.feed_frame_into(&ping, &mut out).unwrap();
    // Valid spaced PING at t=3.0s (>= 1s later) resets strikes back to 0.
    ping_srv.record_activity(3_000_000);
    ping_srv.feed_frame_into(&ping, &mut out).unwrap();
    // Now 1 early PING at t=3.1s (strikes = 1) must still succeed; 2nd early PING at t=3.2s triggers PingStrikeLimitExceeded.
    ping_srv.record_activity(3_100_000);
    ping_srv.feed_frame_into(&ping, &mut out).unwrap();
    ping_srv.record_activity(3_200_000);
    assert_eq!(ping_srv.feed_frame_into(&ping, &mut out).unwrap_err().error, H2Error::PingStrikeLimitExceeded);

    // 3. begin_graceful_shutdown rollback on short SliceSink (20B: fits 17B GOAWAY, fails 17B PING)
    //    restores both local_goaway_last_stream_id AND idle/max-age deadlines.
    let mut sd_srv = H2Connection::new(H2Config::new().with_max_connection_idle_us(5_000_000).with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(0));
    sd_srv.record_activity(1_000_000);
    assert_eq!(sd_srv.next_timeout_us(), Some(6_000_000));
    let mut short = [0u8; 20];
    assert_eq!(sd_srv.begin_graceful_shutdown(*b"rollbk01", &mut SliceSink::new(&mut short)), Err(H2Error::BufferTooSmall));
    assert_eq!(sd_srv.local_goaway_last_stream_id(), None);
    assert_eq!(sd_srv.next_timeout_us(), Some(6_000_000));
    // Retry with adequate buffer succeeds cleanly.
    out.clear();
    assert_eq!(sd_srv.begin_graceful_shutdown(*b"rollbk01", &mut out), Ok(34));
    assert_eq!(sd_srv.local_goaway_last_stream_id(), Some(0x7FFF_FFFF));
}

#[test]
fn deterministic_connection_age_jitter_with_seed() {
    let cfg = H2Config::new().with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(25);
    let mut s1 = H2Connection::with_seed(cfg, 0xCAFE_BABE_1234_5678);
    let mut s2 = H2Connection::with_seed(cfg, 0xCAFE_BABE_1234_5678);
    s1.record_activity(1_000_000);
    s2.record_activity(1_000_000);
    let t1 = s1.next_timeout_us().unwrap();
    let t2 = s2.next_timeout_us().unwrap();
    assert_eq!(t1, t2, "identical explicit seeds must produce deterministic connection-age jitter");
    assert!((8_500_000..=13_500_000).contains(&t1), "jittered deadline {t1} out of +/-25% bounds");

    let mut distinct = std::collections::BTreeSet::new();
    for seed in [1u64, 2, 3, 4, 5, 0xDEAD_BEEF, 0xCAFE_BABE_1234_5678] {
        let mut s = H2Connection::with_seed(cfg, seed);
        s.record_activity(1_000_000);
        distinct.insert(s.next_timeout_us().unwrap());
    }
    assert!(distinct.len() >= 4, "distinct explicit seeds should spread connection-age jitter");
}

#[test]
fn auto_bdp_does_not_poison_epoch0_timers_or_wedge_on_bounded_sink() {
    use marbhttp_h2::{parse_frame, HpackEncoder};

    let cfg = H2Config::new().with_require_preface(false).with_bdp_max_window_size(1_048_576).with_max_connection_idle_us(5_000_000).with_max_connection_age_us(20_000_000).with_max_connection_age_jitter_pct(0);
    let mut srv = H2Connection::new(cfg);

    // Open stream 1 without ever calling record_activity() / poll_timers().
    let mut enc = HpackEncoder::new(0);
    let mut blk = Vec::new();
    enc.encode_into(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"bdp.test"), (b":path", b"/stream")], &mut blk);
    let hdr_frame = enc_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &blk, pad_len: 0 });
    let mut out = Vec::new();
    srv.feed_frame_into(&hdr_frame, &mut out).unwrap();
    assert_eq!(srv.next_timeout_us(), None);

    // 1. Auto-BDP PING triggered by DATA before any clock sample MUST NOT poison timers at epoch 0.
    let data_small = enc_frame(&Frame::Data { stream_id: 1, end_stream: false, data: b"hello", pad_len: 0 });
    out.clear();
    srv.feed_frame_into(&data_small, &mut out).unwrap();
    assert_eq!(out.len(), 17, "auto-BDP should emit 17-byte PING probe");
    let (Frame::Ping { ack: false, opaque_data: opaque1 }, _) = parse_frame(&out, 16_384).unwrap() else {
        panic!("expected auto-BDP PING");
    };
    assert_eq!(srv.next_timeout_us(), None, "auto-BDP PING must not poison timers at epoch 0");

    // 2. Feed > 32 KiB DATA so BDP wants to grow the window, then feed PING ACK into a tiny bounded
    //    SliceSink (too small for the 13-byte WINDOW_UPDATE). Auto-BDP must NOT wedge ping_in_flight.
    let big_chunk = vec![b'z'; 16_384];
    let big_data = enc_frame(&Frame::Data { stream_id: 1, end_stream: false, data: &big_chunk, pad_len: 0 });
    for _ in 0..3 {
        out.clear();
        srv.feed_frame_into(&big_data, &mut out).unwrap();
    }
    let ping_ack1 = enc_frame(&Frame::Ping { ack: true, opaque_data: opaque1 });
    let mut tiny = [0u8; 4];
    srv.feed_frame_into(&ping_ack1, &mut SliceSink::new(&mut tiny)).unwrap();
    assert_eq!(srv.next_timeout_us(), None, "auto-BDP PING ACK must not poison timers at epoch 0");

    // 3. Subsequent DATA with an ample sink MUST emit a fresh auto-BDP PING (proving it is not wedged).
    out.clear();
    srv.feed_frame_into(&data_small, &mut out).unwrap();
    assert_eq!(out.len(), 17, "auto-BDP must recover after bounded-sink PING ACK failure");
    let (Frame::Ping { ack: false, opaque_data: opaque2 }, _) = parse_frame(&out, 16_384).unwrap() else {
        panic!("expected second auto-BDP PING");
    };
    assert_ne!(opaque2, opaque1);

    // 4. First real clock sample at t=10s arms idle/max-age relative to 10s (not 0).
    srv.record_activity(10_000_000);
    assert_eq!(srv.next_timeout_us(), Some(30_000_000));
}
