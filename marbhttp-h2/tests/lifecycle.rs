mod common;

use common::{enc_frame, enc_headers, hdr_f};
use marbhttp_h2::{parse_frame, ErrorCode, ErrorScope, Frame, H2Config, H2Connection, H2Error, H2Event, SliceSink, MIN_MAX_FRAME_SIZE};

fn ping_frame(opaque: u8) -> Vec<u8> {
    enc_frame(&Frame::Ping { ack: false, opaque_data: [opaque; 8] })
}

fn req_headers(sid: u32, end_stream: bool) -> Vec<u8> {
    hdr_f(sid, end_stream, true, &enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"srv.test"), (b":path", b"/")], 0))
}

fn ping_at(conn: &mut H2Connection, t: u64, opaque: u8, out: &mut Vec<u8>) {
    conn.record_activity(t);
    conn.feed_frame_into(&ping_frame(opaque), out).unwrap();
}

#[test]
fn ping_strike_enforcement_active_stream_and_goaway_debug_data() {
    let mut srv = H2Connection::new(H2Config::new().with_keep_alive_min_ping_interval_us(300_000_000).with_keep_alive_max_ping_strikes(2));
    srv.feed_frame(&req_headers(1, false)).unwrap();

    let mut out = Vec::new();
    for (t, id) in [(1_000_000_000, 1), (1_300_000_000, 2), (1_310_000_000, 3), (1_320_000_000, 4)] {
        ping_at(&mut srv, t, id, &mut out);
    }

    out.clear();
    srv.record_activity(1_330_000_000);
    let fe = srv.feed_frame_into(&ping_frame(5), &mut out).unwrap_err();
    assert_eq!((fe.error, fe.error.error_code(), fe.error.scope()), (H2Error::PingStrikeLimitExceeded, ErrorCode::EnhanceYourCalm, ErrorScope::Connection));
    assert_eq!(parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap().0, Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::EnhanceYourCalm, debug_data: b"too_many_pings" });
}

#[test]
fn ping_strike_idle_2h_minimum_and_permit_without_stream() {
    let mut srv = H2Connection::new(H2Config::new().with_keep_alive_min_ping_interval_us(60_000_000).with_keep_alive_max_ping_strikes(1));
    for (t, id) in [(10_000_000, 1), (10_000_000 + 3_600_000_000, 2)] {
        srv.record_activity(t);
        srv.feed_frame(&ping_frame(id)).unwrap();
    }
    srv.record_activity(10_000_000 + 7_200_000_000);
    assert_eq!(srv.feed_frame(&ping_frame(3)), Err(H2Error::PingStrikeLimitExceeded));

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
    let mut out = Vec::new();
    ping_at(&mut srv, 1_000_000, 1, &mut out);
    ping_at(&mut srv, 2_000_000, 2, &mut out);

    srv.send_response(1, &[(b":status", b"200")], false, &mut out).unwrap();
    ping_at(&mut srv, 3_000_000, 3, &mut out);
    srv.send_data(1, b"ok", false, &mut out).unwrap();
    ping_at(&mut srv, 4_000_000, 4, &mut out);

    srv.record_activity(5_000_000);
    let mut small = [0u8; 20];
    let fe = srv.feed_frame_into(&ping_frame(5), &mut SliceSink::new(&mut small)).unwrap_err();
    assert_eq!((fe.error, fe.written), (H2Error::PingStrikeLimitExceeded, 0));
    out.clear();
    assert_eq!(srv.drain_pending_into(&mut out), Ok(31));
    assert_eq!(parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap().0, Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::EnhanceYourCalm, debug_data: b"too_many_pings" });

    let mut cli = H2Connection::new_client(H2Config::new().with_keep_alive_min_ping_interval_us(300_000_000).with_keep_alive_max_ping_strikes(0));
    ping_at(&mut cli, 1_000, 1, &mut out);
    ping_at(&mut cli, 2_000, 2, &mut out);
}

#[test]
fn connection_idle_rotation_cancels_on_stream_and_rearms_on_close() {
    let (mut srv, mut out) = (H2Connection::new(H2Config::new().with_max_connection_idle_us(5_000_000)), Vec::new());
    assert_eq!((srv.poll_timers(1_000_000, &mut out), srv.next_timeout_us()), (Ok(0), Some(6_000_000)));

    srv.feed_frame(&req_headers(1, true)).unwrap();
    assert_eq!((srv.next_timeout_us(), srv.poll_timers(10_000_000, &mut out), out.is_empty()), (None, Ok(0), true));

    srv.send_response(1, &[(b":status", b"200")], true, &mut out).unwrap();
    assert_eq!((srv.active_stream_count(), srv.next_timeout_us()), (0, Some(15_000_000)));

    out.clear();
    assert_eq!(srv.poll_timers(15_000_000, &mut out), Ok(17));
    assert_eq!(parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap().0, Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::NoError, debug_data: &[] });
    assert!(srv.is_drained());
}

#[test]
fn connection_max_age_two_phase_rotation_jitter_and_grace_expiry() {
    assert_eq!(H2Config::new().with_max_connection_age_jitter_pct(90).max_connection_age_jitter_pct, 50);
    for _ in 0..8 {
        let mut s = H2Connection::new(H2Config::new().with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(10));
        s.record_activity(1_000_000);
        let dl = s.next_timeout_us().unwrap();
        assert!((10_000_000..=12_000_000).contains(&dl), "jittered deadline {dl} out of 10s..=12s");
    }

    let cfg = H2Config::new().with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(0).with_max_connection_age_grace_us(3_000_000).with_graceful_shutdown_timeout_us(1_000_000);
    let (mut srv, mut out) = (H2Connection::new(cfg), Vec::new());
    srv.feed_frame(&req_headers(1, false)).unwrap();
    assert_eq!((srv.poll_timers(1_000_000, &mut out), srv.next_timeout_us()), (Ok(0), Some(11_000_000)));

    assert_eq!(srv.poll_timers(11_000_000, &mut out), Ok(34));
    let (f1, n1) = parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap();
    assert_eq!(f1, Frame::GoAway { last_stream_id: 0x7FFF_FFFF, error_code: ErrorCode::NoError, debug_data: &[] });
    assert!(matches!(parse_frame(&out[n1..], MIN_MAX_FRAME_SIZE).unwrap().0, Frame::Ping { ack: false, .. }));

    out.clear();
    assert_eq!(srv.poll_timers(12_000_000, &mut out), Ok(17));
    assert_eq!(parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap().0, Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::NoError, debug_data: &[] });
    assert_eq!((srv.poll_timers(14_000_000, &mut out), H2Error::ConnectionAgeGraceExpired.error_code()), (Err(H2Error::ConnectionAgeGraceExpired), ErrorCode::NoError));
}

#[test]
fn connection_rotation_grace_clears_on_drain_rollback_and_manual_override() {
    let cfg = H2Config::new().with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(0).with_max_connection_age_grace_us(5_000_000);
    let (mut srv, mut out) = (H2Connection::new(cfg), Vec::new());
    srv.feed_frame(&req_headers(1, true)).unwrap();
    srv.poll_timers(1_000_000, &mut out).unwrap();

    let mut tiny = [0u8; 10];
    assert_eq!(srv.poll_timers(11_000_000, &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));
    assert_eq!((srv.local_goaway_last_stream_id(), srv.next_timeout_us()), (None, Some(11_000_000)));

    srv.poll_timers(11_000_000, &mut out).unwrap();
    let (Frame::Ping { opaque_data, .. }, _) = parse_frame(&out[17..], MIN_MAX_FRAME_SIZE).unwrap() else { panic!("expected PING") };
    out.clear();
    srv.feed_frame_into(&enc_frame(&Frame::Ping { ack: true, opaque_data }), &mut out).unwrap();
    srv.send_response(1, &[(b":status", b"200")], true, &mut out).unwrap();
    assert!(srv.is_drained());
    assert_eq!((srv.next_timeout_us(), srv.poll_timers(20_000_000, &mut out)), (None, Ok(0)));

    let mut srv2 = H2Connection::new(H2Config::new().with_max_connection_idle_us(5_000_000).with_max_connection_age_us(5_000_000).with_max_connection_age_jitter_pct(0));
    srv2.record_activity(1_000_000);
    out.clear();
    srv2.begin_graceful_shutdown(*b"manual01", &mut out).unwrap();
    assert_eq!(srv2.poll_timers(10_000_000, &mut out), Ok(0));
}

#[test]
fn idle_refresh_monotonic_clock_ping_strike_reset_and_shutdown_rollback() {
    let mut srv = H2Connection::new(H2Config::new().with_max_connection_idle_us(5_000_000));
    srv.record_activity(1_000_000);
    assert_eq!(srv.next_timeout_us(), Some(6_000_000));
    srv.record_activity(4_000_000);
    assert_eq!(srv.next_timeout_us(), Some(9_000_000));
    srv.record_activity(2_000_000);
    assert_eq!((srv.next_timeout_us(), srv.poll_timers(8_000_000, &mut Vec::new())), (Some(9_000_000), Ok(0)));

    let mut ping_srv = H2Connection::new(H2Config::new().with_require_preface(false).with_keep_alive_min_ping_interval_us(1_000_000).with_keep_alive_permit_without_stream(true).with_keep_alive_max_ping_strikes(1));
    let mut out = Vec::new();
    for t in [1_000_000, 1_100_000, 3_000_000, 3_100_000] {
        ping_at(&mut ping_srv, t, 1, &mut out);
    }
    ping_srv.record_activity(3_200_000);
    assert_eq!(ping_srv.feed_frame_into(&ping_frame(1), &mut out).unwrap_err().error, H2Error::PingStrikeLimitExceeded);

    let mut sd_srv = H2Connection::new(H2Config::new().with_max_connection_idle_us(5_000_000).with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(0));
    sd_srv.record_activity(1_000_000);
    let mut short = [0u8; 20];
    assert_eq!(sd_srv.begin_graceful_shutdown(*b"rollbk01", &mut SliceSink::new(&mut short)), Err(H2Error::BufferTooSmall));
    assert_eq!((sd_srv.local_goaway_last_stream_id(), sd_srv.next_timeout_us()), (None, Some(6_000_000)));
    out.clear();
    assert_eq!(sd_srv.begin_graceful_shutdown(*b"rollbk01", &mut out), Ok(34));
    assert_eq!(sd_srv.local_goaway_last_stream_id(), Some(0x7FFF_FFFF));
}

#[test]
fn deterministic_connection_age_jitter_with_seed() {
    let cfg = H2Config::new().with_max_connection_age_us(10_000_000).with_max_connection_age_jitter_pct(25);
    let (mut s1, mut s2) = (H2Connection::with_seed(cfg, 0xCAFE_BABE_1234_5678), H2Connection::with_seed(cfg, 0xCAFE_BABE_1234_5678));
    s1.record_activity(1_000_000);
    s2.record_activity(1_000_000);
    let t1 = s1.next_timeout_us().unwrap();
    assert_eq!(t1, s2.next_timeout_us().unwrap());
    assert!((8_500_000..=13_500_000).contains(&t1));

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
    let cfg = H2Config::new().with_require_preface(false).with_bdp_max_window_size(1_048_576).with_max_connection_idle_us(5_000_000).with_max_connection_age_us(20_000_000).with_max_connection_age_jitter_pct(0);
    let (mut srv, mut out) = (H2Connection::new(cfg), Vec::new());

    let hdr_frame = hdr_f(1, false, true, &enc_headers(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"bdp.test"), (b":path", b"/stream")], 0));
    srv.feed_frame_into(&hdr_frame, &mut out).unwrap();
    assert_eq!(srv.next_timeout_us(), None);

    let data_small = enc_frame(&Frame::Data { stream_id: 1, end_stream: false, data: b"hello", pad_len: 0 });
    out.clear();
    srv.feed_frame_into(&data_small, &mut out).unwrap();
    assert_eq!(out.len(), 17);
    let (Frame::Ping { ack: false, opaque_data: opaque1 }, _) = parse_frame(&out, 16_384).unwrap() else { panic!("expected auto-BDP PING") };
    assert_eq!(srv.next_timeout_us(), None);

    let big_data = enc_frame(&Frame::Data { stream_id: 1, end_stream: false, data: &vec![b'z'; 16_384], pad_len: 0 });
    for _ in 0..3 {
        out.clear();
        srv.feed_frame_into(&big_data, &mut out).unwrap();
    }
    let mut tiny = [0u8; 4];
    srv.feed_frame_into(&enc_frame(&Frame::Ping { ack: true, opaque_data: opaque1 }), &mut SliceSink::new(&mut tiny)).unwrap();
    assert_eq!(srv.next_timeout_us(), None);

    out.clear();
    srv.feed_frame_into(&data_small, &mut out).unwrap();
    assert_eq!(out.len(), 17);
    let (Frame::Ping { ack: false, opaque_data: opaque2 }, _) = parse_frame(&out, 16_384).unwrap() else { panic!("expected second auto-BDP PING") };
    assert_ne!(opaque2, opaque1);

    srv.record_activity(10_000_000);
    assert_eq!(srv.next_timeout_us(), Some(30_000_000));
}
