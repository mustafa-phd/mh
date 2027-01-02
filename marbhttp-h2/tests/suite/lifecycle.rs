use super::common::{assert_sink_too_small, data_f, pf, ping_f, req_f, STATUS_200};
use marbhttp_h2::{ErrorCode, ErrorScope, Frame, H2Connection, H2Error, H2Event, SliceSink};

fn ping_at(conn: &mut H2Connection, t: u64, opaque: u8, out: &mut Vec<u8>) {
    conn.record_activity(t);
    conn.feed_frame_into(&ping_f(false, [opaque; 8]), out).unwrap();
}

#[test]
fn ping_strike_enforcement_active_stream_and_goaway_debug_data() {
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_keep_alive_min_ping_interval_us(300_000_000).with_keep_alive_max_ping_strikes(2));
    srv.feed_frame(&req_f(1, b"GET", b"/", false)).unwrap();
    let mut out = Vec::new();
    for (t, id) in [(1_000_000_000, 1), (1_300_000_000, 2), (1_310_000_000, 3), (1_320_000_000, 4)] {
        ping_at(&mut srv, t, id, &mut out);
    }
    out.clear();
    srv.record_activity(1_330_000_000);
    let fe = srv.feed_frame_into(&ping_f(false, [5; 8]), &mut out).unwrap_err();
    assert_eq!((fe.error, fe.error.error_code(), fe.error.scope()), (H2Error::PingStrikeLimitExceeded, ErrorCode::EnhanceYourCalm, ErrorScope::Connection));
    assert_eq!(pf(&out).0, Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::EnhanceYourCalm, debug_data: b"too_many_pings" });
}

#[test]
fn ping_strike_idle_2h_minimum_and_permit_without_stream() {
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_keep_alive_min_ping_interval_us(60_000_000).with_keep_alive_max_ping_strikes(1));
    for (t, id) in [(10_000_000, 1), (10_000_000 + 3_600_000_000, 2)] {
        srv.record_activity(t);
        srv.feed_frame(&ping_f(false, [id; 8])).unwrap();
    }
    srv.record_activity(10_000_000 + 7_200_000_000);
    assert_eq!(srv.feed_frame(&ping_f(false, [3; 8])), Err(H2Error::PingStrikeLimitExceeded));

    let mut srv2 = super::common::srv_cfg(super::common::h2_cfg().with_keep_alive_min_ping_interval_us(60_000_000).with_keep_alive_permit_without_stream(true).with_keep_alive_max_ping_strikes(0));
    srv2.record_activity(10_000_000);
    srv2.feed_frame(&ping_f(false, [1; 8])).unwrap();
    srv2.record_activity(70_000_000);
    assert_eq!(srv2.feed_frame(&ping_f(false, [2; 8])).unwrap().0, H2Event::Ping { ack: false, opaque_data: [2; 8] });
}

#[test]
fn ping_strike_outbound_headers_data_reset_and_bounded_sink_and_bypass() {
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_keep_alive_min_ping_interval_us(300_000_000).with_keep_alive_max_ping_strikes(1));
    srv.feed_frame(&req_f(1, b"GET", b"/", false)).unwrap();
    let mut out = Vec::new();
    ping_at(&mut srv, 1_000_000, 1, &mut out);
    ping_at(&mut srv, 2_000_000, 2, &mut out);
    srv.send_response(1, STATUS_200, false, &mut out).unwrap();
    ping_at(&mut srv, 3_000_000, 3, &mut out);
    srv.send_data(1, b"ok", false, &mut out).unwrap();
    ping_at(&mut srv, 4_000_000, 4, &mut out);
    ping_at(&mut srv, 5_000_000, 5, &mut out);

    srv.record_activity(6_000_000);
    let fe = srv.feed_frame_into(&ping_f(false, [6; 8]), &mut SliceSink::new(&mut [0u8; 20])).unwrap_err();
    assert_eq!((fe.error, fe.written), (H2Error::PingStrikeLimitExceeded, 0));
    out.clear();
    assert_eq!(srv.drain_pending_into(&mut out), Ok(31));
    assert_eq!(pf(&out).0, Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::EnhanceYourCalm, debug_data: b"too_many_pings" });

    let mut cli = super::common::cli_cfg(super::common::h2_cfg().with_keep_alive_min_ping_interval_us(300_000_000).with_keep_alive_max_ping_strikes(0));
    ping_at(&mut cli, 1_000, 1, &mut out);
    ping_at(&mut cli, 2_000, 2, &mut out);
}

#[test]
fn connection_idle_rotation_cancels_on_stream_and_rearms_on_close() {
    let (mut srv, mut out) = (super::common::srv_cfg(super::common::h2_cfg().with_max_connection_idle_us(5_000_000)), Vec::new());
    assert_eq!((srv.poll_timers(1_000_000, &mut out), srv.next_timeout_us()), (Ok(0), Some(6_000_000)));
    srv.feed_frame(&req_f(1, b"GET", b"/", true)).unwrap();
    assert_eq!((srv.next_timeout_us(), srv.poll_timers(10_000_000, &mut out), out.is_empty()), (None, Ok(0), true));
    srv.send_response(1, STATUS_200, true, &mut out).unwrap();
    assert_eq!((srv.active_stream_count(), srv.next_timeout_us()), (0, Some(15_000_000)));
    out.clear();
    assert_eq!(srv.poll_timers(15_000_000, &mut out), Ok(17));
    assert_eq!(pf(&out).0, Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::NoError, debug_data: &[] });
    assert!(srv.is_drained());
}

#[test]
fn connection_max_age_two_phase_rotation_jitter_and_grace_expiry() {
    assert_eq!(super::common::h2_cfg().with_max_connection_age_jitter_pct(90).max_connection_age_jitter_pct, 50);
    for _ in 0..8 {
        let mut s = super::common::srv_cfg(super::common::h2_cfg().with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(10));
        s.record_activity(1_000_000);
        assert!((10_000_000..=12_000_000).contains(&s.next_timeout_us().unwrap()));
    }
    let cfg = super::common::h2_cfg().with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(0).with_max_connection_age_grace_us(3_000_000).with_graceful_shutdown_timeout_us(1_000_000);
    let (mut srv, mut out) = (super::common::srv_cfg(cfg), Vec::new());
    srv.feed_frame(&req_f(1, b"GET", b"/", false)).unwrap();
    assert_eq!((srv.poll_timers(1_000_000, &mut out), srv.next_timeout_us()), (Ok(0), Some(11_000_000)));
    assert_eq!(srv.poll_timers(11_000_000, &mut out), Ok(34));
    let (f1, n1) = pf(&out);
    assert_eq!(f1, Frame::GoAway { last_stream_id: 0x7FFF_FFFF, error_code: ErrorCode::NoError, debug_data: &[] });
    assert!(matches!(pf(&out[n1..]).0, Frame::Ping { ack: false, .. }));

    out.clear();
    assert_eq!(srv.poll_timers(12_000_000, &mut out), Ok(17));
    assert_eq!(pf(&out).0, Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::NoError, debug_data: &[] });
    assert_eq!((srv.poll_timers(14_000_000, &mut out), H2Error::ConnectionAgeGraceExpired.error_code()), (Err(H2Error::ConnectionAgeGraceExpired), ErrorCode::NoError));
}

#[test]
fn connection_rotation_grace_clears_on_drain_rollback_and_manual_override() {
    let cfg = super::common::h2_cfg().with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(0).with_max_connection_age_grace_us(5_000_000);
    let (mut srv, mut out) = (super::common::srv_cfg(cfg), Vec::new());
    srv.feed_frame(&req_f(1, b"GET", b"/", true)).unwrap();
    srv.poll_timers(1_000_000, &mut out).unwrap();
    assert_sink_too_small(10, |sk| srv.poll_timers(11_000_000, sk));
    assert_eq!((srv.local_goaway_last_stream_id(), srv.next_timeout_us()), (None, Some(11_000_000)));

    srv.poll_timers(11_000_000, &mut out).unwrap();
    let (Frame::Ping { opaque_data, .. }, _) = pf(&out[17..]) else { panic!("expected PING") };
    out.clear();
    srv.feed_frame_into(&ping_f(true, opaque_data), &mut out).unwrap();
    srv.send_response(1, STATUS_200, true, &mut out).unwrap();
    assert!(srv.is_drained());
    assert_eq!((srv.next_timeout_us(), srv.poll_timers(20_000_000, &mut out)), (None, Ok(0)));

    let mut srv2 = super::common::srv_cfg(super::common::h2_cfg().with_max_connection_idle_us(5_000_000).with_max_connection_age_us(5_000_000).with_max_connection_age_jitter_pct(0));
    srv2.record_activity(1_000_000);
    out.clear();
    srv2.begin_graceful_shutdown(*b"manual01", &mut out).unwrap();
    assert_eq!(srv2.poll_timers(10_000_000, &mut out), Ok(0));
}

#[test]
fn idle_refresh_monotonic_clock_ping_strike_reset_and_shutdown_rollback() {
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_max_connection_idle_us(5_000_000));
    srv.record_activity(1_000_000);
    assert_eq!(srv.next_timeout_us(), Some(6_000_000));
    srv.record_activity(4_000_000);
    assert_eq!(srv.next_timeout_us(), Some(9_000_000));
    srv.record_activity(2_000_000);
    assert_eq!((srv.next_timeout_us(), srv.poll_timers(8_000_000, &mut Vec::new())), (Some(9_000_000), Ok(0)));

    let mut ping_srv = super::common::srv_cfg(super::common::h2_cfg().with_keep_alive_min_ping_interval_us(1_000_000).with_keep_alive_permit_without_stream(true).with_keep_alive_max_ping_strikes(1));
    let mut out = Vec::new();
    for t in [1_000_000, 1_100_000, 3_000_000, 3_100_000] {
        ping_at(&mut ping_srv, t, 1, &mut out);
    }
    ping_srv.record_activity(3_200_000);
    assert_eq!(ping_srv.feed_frame_into(&ping_f(false, [1; 8]), &mut out).unwrap_err().error, H2Error::PingStrikeLimitExceeded);

    let mut sd_srv = super::common::srv_cfg(super::common::h2_cfg().with_max_connection_idle_us(5_000_000).with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(0));
    sd_srv.record_activity(1_000_000);
    assert_sink_too_small(20, |sk| sd_srv.begin_graceful_shutdown(*b"rollbk01", sk));
    assert_eq!((sd_srv.local_goaway_last_stream_id(), sd_srv.next_timeout_us()), (None, Some(6_000_000)));
    out.clear();
    assert_eq!(sd_srv.begin_graceful_shutdown(*b"rollbk01", &mut out), Ok(34));
    assert_eq!(sd_srv.local_goaway_last_stream_id(), Some(0x7FFF_FFFF));
}

#[test]
fn deterministic_connection_age_jitter_with_seed() {
    let cfg = super::common::h2_cfg().with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(25);
    let (mut s1, mut s2) = (H2Connection::with_seed(cfg, 0xCAFE_BABE_1234_5678), H2Connection::with_seed(cfg, 0xCAFE_BABE_1234_5678));
    s1.record_activity(1_000_000);
    s2.record_activity(1_000_000);
    let t1 = s1.next_timeout_us().unwrap();
    assert!(t1 == s2.next_timeout_us().unwrap() && (8_500_000..=13_500_000).contains(&t1));
    let distinct: std::collections::BTreeSet<u64> = [1u64, 2, 3, 4, 5, 0xDEAD_BEEF, 0xCAFE_BABE_1234_5678]
        .into_iter()
        .map(|seed| {
            let mut s = H2Connection::with_seed(cfg, seed);
            s.record_activity(1_000_000);
            s.next_timeout_us().unwrap()
        })
        .collect();
    assert!(distinct.len() >= 4);
}

#[test]
fn auto_bdp_does_not_poison_epoch0_timers_or_wedge_on_bounded_sink() {
    let cfg = super::common::h2_cfg().with_bdp_max_window_size(1_048_576).with_max_connection_idle_us(5_000_000).with_max_connection_age_us(20_000_000).with_max_connection_age_jitter_pct(0);
    let (mut srv, mut out) = (super::common::srv_cfg(cfg), Vec::new());
    srv.feed_frame_into(&req_f(1, b"POST", b"/stream", false), &mut out).unwrap();
    assert_eq!(srv.next_timeout_us(), None);

    let data_small = data_f(1, false, b"hello");
    out.clear();
    srv.feed_frame_into(&data_small, &mut out).unwrap();
    assert_eq!((out.len(), srv.next_timeout_us()), (17, None));
    let (Frame::Ping { ack: false, opaque_data: opaque1 }, _) = pf(&out) else { panic!("expected auto-BDP PING") };

    let big_data = data_f(1, false, &vec![b'z'; 16_384]);
    for _ in 0..3 {
        out.clear();
        srv.feed_frame_into(&big_data, &mut out).unwrap();
    }
    srv.feed_frame_into(&ping_f(true, opaque1), &mut SliceSink::new(&mut [0u8; 4])).unwrap();
    assert_eq!(srv.next_timeout_us(), None);

    out.clear();
    srv.feed_frame_into(&data_small, &mut out).unwrap();
    let (Frame::Ping { ack: false, opaque_data: opaque2 }, _) = pf(&out) else { panic!("expected second auto-BDP PING") };
    assert!(out.len() == 17 && opaque2 != opaque1);

    srv.record_activity(10_000_000);
    assert_eq!(srv.next_timeout_us(), Some(30_000_000));
}

#[test]
fn custom_window_update_threshold_is_preserved_across_resize() {
    use marbhttp_h2::{H2Config, H2Connection};
    let mut conn = H2Connection::new(H2Config::new().with_window_update_threshold(4096));
    let mut wire = Vec::new();
    conn.set_conn_recv_window_target(262_144, &mut wire).unwrap();
    assert_eq!(conn.config().window_update_threshold, 4096);
    conn.set_conn_recv_window_target(65_535, &mut wire).unwrap();
    assert_eq!(conn.config().window_update_threshold, 4096);
}

#[test]
fn ping_strike_reset_clears_last_peer_ping_timestamp() {
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_keep_alive_min_ping_interval_us(300_000_000).with_keep_alive_max_ping_strikes(0));
    srv.feed_frame(&req_f(1, b"GET", b"/", false)).unwrap();
    let mut out = Vec::new();
    ping_at(&mut srv, 1_000_000, 1, &mut out);
    srv.send_response(1, STATUS_200, false, &mut out).unwrap();
    // Immediately after outbound activity resets strikes, the next PING must establish a fresh baseline with 0 strikes.
    ping_at(&mut srv, 1_000_001, 2, &mut out);
    srv.record_activity(1_000_002);
    let err = srv.feed_frame_into(&ping_f(false, [3; 8]), &mut out).unwrap_err();
    assert_eq!(err.error, H2Error::PingStrikeLimitExceeded);
}

#[test]
fn queued_rst_and_conn_window_update_does_not_double_count_local_reset() {
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_max_local_reset_streams(2));
    let mut out = Vec::new();
    srv.feed_frame_into(&req_f(1, b"POST", b"/a", false), &mut out).unwrap();
    let mut enc = marbhttp_h2::HpackEncoder::default();
    let mut blk = Vec::new();
    enc.encode_into(&[(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/b"), (b"content-length", b"1")], &mut blk);
    srv.feed_frame_into(&crate::hdr_f(3, false, true, &blk), &mut out).unwrap();
    // First local reset on stream 1 (occupies slot 1 of 2 in local_reset_streams).
    srv.send_rst_stream(1, ErrorCode::Cancel, &mut out).unwrap();
    // Trigger ContentLengthMismatch on stream 3 with DATA(len=4) into an 8-byte sink so RstStreamAndConnWindowUpdate is queued.
    let bad = data_f(3, false, b"1234");
    let mut small = [0u8; 8];
    let fe = srv.feed_frame_into(&bad, &mut SliceSink::new(&mut small)).unwrap_err();
    assert_eq!(fe.error, H2Error::ContentLengthMismatch);
    assert_eq!(fe.written, 0);
    out.clear();
    let drained = srv.drain_pending_into(&mut out).unwrap();
    assert!(drained >= 26);
    // Stream 1 must STILL be in the local_reset_streams grace window (would have been evicted if stream 3 was recorded twice).
    let grace_f = data_f(1, false, b"grace");
    let res = srv.feed_frame_into(&grace_f, &mut out);
    assert!(matches!(res, Ok(o) if matches!(o.event, H2Event::Ignored { stream_id: 1, .. })));
}

#[test]
fn queued_goaway_disarms_timers_immediately() {
    let cfg = super::common::h2_cfg().with_max_connection_idle_us(5_000_000).with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(0).with_graceful_shutdown_timeout_us(2_000_000);
    let (mut srv, mut out) = (super::common::srv_cfg(cfg), Vec::new());
    srv.record_activity(1_000_000);
    srv.begin_graceful_shutdown(*b"shutping", &mut out).unwrap();
    assert!(srv.next_timeout_us().is_some());
    // Trigger a connection-level GOAWAY with a tiny sink so GOAWAY is queued instead of written immediately.
    let mut bad = Vec::new();
    marbhttp_h2::encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: 1 }, &mut bad).unwrap();
    bad[9..13].copy_from_slice(&0u32.to_be_bytes());
    let mut tiny = [0u8; 4];
    let fe = srv.feed_frame_into(&bad, &mut SliceSink::new(&mut tiny)).unwrap_err();
    assert!(fe.error.is_connection_error());
    assert_eq!(fe.written, 0);
    // Timers must already be disarmed even before drain_pending_into is called.
    assert_eq!(srv.next_timeout_us(), None);
    out.clear();
    assert!(srv.drain_pending_into(&mut out).unwrap() > 0);
}
