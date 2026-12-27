//! Consolidated O(1) priority scheduler, stream-table compaction, and urgency-bucket queue tests.

mod common;
#[path = "common/settings.rs"]
mod settings;
#[path = "common/streams.rs"]
mod streams;

use common::{enc_frame, enc_headers, hdr_f};
use marbhttp_h2::{ErrorCode, Frame, H2Config, H2Connection, H2Event, H2Role, PriorityScheduler, Setting, SettingId, StreamPriority, StreamState};
use settings::set_f;
use streams::open_stream;

fn srv(max_streams: u32) -> H2Connection {
    H2Connection::new(H2Config::new().with_require_preface(false).with_max_concurrent_streams(max_streams))
}

fn iws_f(value: u32) -> Vec<u8> {
    set_f(&[Setting { id: SettingId::InitialWindowSize, value }])
}

fn wu_f(stream_id: u32, increment: u32) -> Vec<u8> {
    enc_frame(&Frame::WindowUpdate { stream_id, increment })
}

fn rst_f(stream_id: u32) -> Vec<u8> {
    enc_frame(&Frame::RstStream { stream_id, error_code: ErrorCode::Cancel })
}

fn drain_urgency_ordered(sched: &mut PriorityScheduler, conn: &H2Connection) -> Vec<u32> {
    let (mut popped, mut last_u) = (Vec::new(), 0u8);
    while let Some(sid) = sched.next_stream(conn, false) {
        let u = conn.stream_priority(sid).urgency;
        assert!(u >= last_u, "urgency decreased: {u} < {last_u}");
        last_u = u;
        popped.push(sid);
    }
    popped
}

#[test]
fn stream_table_swap_remove_compaction_and_lazy_queue_parity() {
    let (mut conn, mut out) = (srv(256), Vec::new());
    let req = enc_headers(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/x"), (b"content-length", b"4")], 0);
    for i in 0..40u32 {
        let sid = i * 2 + 1;
        assert!(matches!(conn.feed_frame(&hdr_f(sid, false, true, &req)).unwrap().0, H2Event::RequestHeaders { stream_id, .. } if stream_id == sid));
        assert!(matches!(conn.feed_frame(&enc_frame(&Frame::Data { stream_id: sid, end_stream: true, data: b"body", pad_len: 0 })).unwrap().0, H2Event::Data { stream_id, end_stream: true, .. } if stream_id == sid));
    }
    assert_eq!((conn.active_stream_count(), conn.next_writable_stream()), (40, Some(1)));
    assert!(conn.set_stream_priority(31, StreamPriority::new(1, true)) && conn.set_stream_priority(51, StreamPriority::new(1, true)) && conn.set_stream_data_ready(31, true) && conn.set_stream_data_ready(51, true));
    assert_eq!((conn.next_writable_stream(), conn.next_ready_writable_stream()), (Some(31), Some(31)));
    conn.send_response(31, &[(b":status", b"200")], false, &mut out).unwrap();
    conn.send_data(31, b"chunk", false, &mut out).unwrap();
    assert_eq!((conn.next_writable_stream(), conn.next_ready_writable_stream()), (Some(51), Some(51)));
    for sid in [3u32, 19, 31, 79, 77, 25, 41, 63] {
        conn.feed_frame(&rst_f(sid)).unwrap();
    }
    assert_eq!(
        (conn.active_stream_count(), conn.active_streams().count(), conn.next_writable_stream(), conn.next_ready_writable_stream(), conn.stream_state(51)),
        (32, 32, Some(51), Some(51), StreamState::HalfClosedRemote)
    );
    conn.feed_frame(&iws_f(32_768)).unwrap();
    assert_eq!(conn.stream_send_window(51), Some(32_768));

    let mut client = H2Connection::new(H2Config::new().with_role(H2Role::Client).with_require_preface(false));
    let client_req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/")];
    for _ in 0..24 {
        out.clear();
        client.send_request(client_req, true, &mut out).unwrap();
    }
    for sid in [19u32, 23, 35] {
        client.feed_frame(&rst_f(sid)).unwrap();
    }
    client.feed_frame(&enc_frame(&Frame::GoAway { last_stream_id: 21, error_code: ErrorCode::NoError, debug_data: b"" })).unwrap();
    assert_eq!((client.take_goaway_aborted_streams(), client.active_stream_count()), (vec![25, 27, 29, 31, 33, 37, 39, 41, 43, 45, 47], 10));
}

#[test]
fn o1_stream_table_sparse_inline_and_overflow_sweeps() {
    let (mut cli, mut out, mut sids) = (H2Connection::new_client(H2Config::new().with_max_local_concurrent_streams(64)), Vec::new(), Vec::new());
    let req: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"o1.test"), (b":path", b"/")];
    for i in 0..12u32 {
        let sid = cli.send_request(req, false, &mut out).unwrap();
        assert!(cli.has_active_stream(sid));
        cli.set_stream_priority(sid, StreamPriority::new((i % 8) as u8, i.is_multiple_of(2)));
        sids.push(sid);
    }
    assert_eq!(cli.active_stream_count(), 12);
    for &sid in &[sids[1], sids[3], sids[5]] {
        cli.send_rst_stream(sid, ErrorCode::Cancel, &mut out).unwrap();
        assert!(!cli.has_active_stream(sid));
    }
    assert_eq!((cli.active_stream_count(), cli.active_streams().len()), (9, 9));
    let mut active: Vec<u32> = cli.active_streams().map(|(id, _)| id).collect();
    active.sort_unstable();
    let mut expected: Vec<u32> = sids.iter().copied().filter(|id| ![sids[1], sids[3], sids[5]].contains(id)).collect();
    expected.sort_unstable();
    assert_eq!(active, expected);
    cli.feed_frame(&iws_f(32_768)).unwrap();
    assert!(expected.iter().all(|&sid| cli.stream_send_window(sid) == Some(32_768)) && cli.next_writable_stream().is_some());
    cli.feed_frame(&enc_frame(&Frame::GoAway { last_stream_id: sids[4], error_code: ErrorCode::NoError, debug_data: b"" })).unwrap();
    let expected_aborted: Vec<u32> = expected.iter().copied().filter(|&id| id > sids[4]).collect();
    assert_eq!((cli.take_goaway_aborted_streams(), cli.active_stream_count()), (expected_aborted.clone(), expected.len() - expected_aborted.len()));
}

#[test]
fn priority_scheduler_o1_unlinks_blocked_streams_and_wakes_on_window_update() {
    let mut client = H2Connection::new(H2Config::new().with_role(H2Role::Client).with_max_local_concurrent_streams(2048));
    client.feed_frame(&set_f(&[Setting { id: SettingId::MaxConcurrentStreams, value: 2048 }, Setting { id: SettingId::InitialWindowSize, value: 1 }])).unwrap();
    let (mut sched, mut out, mut sids) = (PriorityScheduler::new(), Vec::new(), Vec::with_capacity(128));
    let req: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/stream")];
    let prio = StreamPriority::new(3, true);
    for i in 0..128 {
        out.clear();
        let sid = client.send_request(req, false, &mut out).unwrap();
        client.set_stream_priority(sid, prio);
        sched.push(sid, prio);
        if i < 127 {
            out.clear();
            client.send_data(sid, b"x", false, &mut out).unwrap();
            assert_eq!(client.stream_send_window(sid), Some(0));
        }
        sids.push(sid);
    }
    let writable_sid = sids[127];
    client.feed_frame(&wu_f(0, 65_536)).unwrap();
    for _ in 0..11 {
        assert_eq!(sched.next_stream(&client, true), Some(writable_sid));
    }
    client.feed_frame(&wu_f(sids[0], 16)).unwrap();
    let seen: Vec<u32> = (0..4).filter_map(|_| sched.next_stream(&client, true)).collect();
    assert!(seen.contains(&sids[0]) && seen.contains(&writable_sid));
}

#[test]
fn urgency_buckets_stream_queues_overflow_compaction_and_priority_order() {
    let mut conn = H2Connection::new(H2Config::new().with_max_concurrent_streams(64));
    for i in 0..16u32 {
        let sid = i * 2 + 1;
        open_stream(&mut conn, sid, b"GET", b"/", true);
        assert!(conn.set_stream_priority(sid, StreamPriority::new((7 - (i % 8)) as u8, (i & 1) != 0)));
        assert!(conn.set_stream_data_ready(sid, true));
    }
    assert_eq!((conn.next_writable_stream(), conn.next_ready_writable_stream()), (Some(15), Some(15)));
    for sid in [19u32, 23, 17, 31, 29, 25] {
        conn.close_local(sid);
    }
    assert_eq!((conn.active_stream_count(), conn.next_writable_stream(), conn.next_ready_writable_stream()), (10, Some(15), Some(15)));
    let mut drained = Vec::new();
    while let Some(sid) = conn.next_writable_stream() {
        drained.push(sid);
        conn.close_local(sid);
    }
    assert_eq!((drained.len(), conn.active_stream_count(), conn.next_ready_writable_stream()), (10, 0, None));
}

#[test]
fn o1_scheduler_head_close_remap_4000_streams_preserves_fifo() {
    const N: u32 = 4_000;
    let mut conn = srv(N + 16);
    for i in 0..N {
        let sid = i * 2 + 1;
        open_stream(&mut conn, sid, b"GET", b"/", true);
        assert!(conn.set_stream_data_ready(sid, true));
    }
    assert!(conn.set_stream_priority(1, StreamPriority::new(2, false)) && conn.set_stream_priority(1, StreamPriority::new(3, false)));
    assert_eq!((conn.next_writable_stream(), conn.next_ready_writable_stream()), (Some(3), Some(3)));
    for i in 1..501u32 {
        let head_sid = i * 2 + 1;
        assert_eq!((conn.next_writable_stream(), conn.next_ready_writable_stream()), (Some(head_sid), Some(head_sid)));
        conn.close_local(head_sid);
    }
    assert_eq!((conn.next_writable_stream(), conn.next_ready_writable_stream(), conn.active_stream_count()), (Some(501 * 2 + 1), Some(501 * 2 + 1), (N - 500) as usize));
}

#[test]
fn o1_lazy_next_writable_stream_at_1024_streams_and_window_updates() {
    const N: u32 = 1_024;
    let mut conn = srv(N + 16);
    for i in 0..N {
        open_stream(&mut conn, i * 2 + 1, b"GET", b"/", true);
    }
    for _ in 0..10_000 {
        assert_eq!(conn.next_writable_stream(), Some(1));
    }
    conn.close_local(1);
    assert_eq!(conn.next_writable_stream(), Some(3));
    conn.feed_frame(&iws_f(0)).unwrap();
    assert_eq!(conn.next_writable_stream(), None);
    conn.feed_frame(&iws_f(65_535)).unwrap();
    assert_eq!(conn.next_writable_stream(), Some(3));
}

#[test]
fn priority_scheduler_unblocked_burst_gt16_and_freelist_slot_reuse() {
    let (mut conn, mut sched) = (srv(256), PriorityScheduler::new());
    for i in 0..80u32 {
        let sid = i * 2 + 1;
        open_stream(&mut conn, sid, b"GET", b"/", true);
        let prio = StreamPriority::new((i % 8) as u8, false);
        conn.set_stream_priority(sid, prio);
        sched.push(sid, prio);
    }
    conn.feed_frame(&iws_f(0)).unwrap();
    assert_eq!(sched.next_stream(&conn, false), None);

    let expected_unblocked: Vec<u32> = (0..40u32)
        .map(|i| {
            let sid = i * 4 + 1;
            conn.feed_frame(&wu_f(sid, 1024)).unwrap();
            sid
        })
        .collect();
    let mut popped = drain_urgency_ordered(&mut sched, &conn);
    popped.sort_unstable();
    assert_eq!(popped, expected_unblocked);

    for i in (0..40u32).rev() {
        let sid = i * 4 + 1;
        conn.close_local(sid);
        assert_eq!(conn.stream_state(sid), StreamState::Closed);
    }
    assert_eq!(conn.active_stream_count(), 40);
    for i in 0..32u32 {
        let sid = 161 + i * 2;
        open_stream(&mut conn, sid, b"GET", b"/", true);
        assert_eq!(conn.stream_state(sid), StreamState::HalfClosedRemote);
    }
    assert_eq!((conn.active_stream_count(), conn.active_streams().count()), (72, 72));
}

#[test]
fn priority_scheduler_direct_block_unblock_and_clamped_urgency_gt7() {
    let mut conn = H2Connection::new(H2Config::new().with_require_preface(false));
    conn.feed_frame(&iws_f(1)).unwrap();
    let (u1, u6, u8p, u255) = (StreamPriority::new(1, false), StreamPriority::new(6, false), StreamPriority { urgency: 8, incremental: false }, StreamPriority { urgency: 255, incremental: true });
    for (sid, path, p) in [(1, b"/u1".as_slice(), u1), (3, b"/u6", u6), (5, b"/u8", u8p), (7, b"/u255", u255)] {
        open_stream(&mut conn, sid, b"GET", path, true);
        assert!(conn.set_stream_priority(sid, p));
    }
    assert_eq!((conn.stream_priority(5).urgency, conn.stream_priority(7).urgency), (7, 7));

    let mut sched = PriorityScheduler::new();
    for (sid, p) in [(5, u8p), (7, u255), (3, u6), (1, u1)] {
        sched.push(sid, p);
    }
    let mut out = Vec::new();
    conn.send_response(1, &[(b":status", b"200")], false, &mut out).unwrap();
    conn.send_data(1, b"x", false, &mut out).unwrap();
    assert_eq!(conn.stream_send_window(1), Some(0));

    sched.on_stream_blocked(999);
    sched.on_window_update(999);
    sched.on_stream_blocked(1);
    sched.on_stream_blocked(1);
    assert_eq!(sched.next_stream(&conn, true), Some(3));

    conn.feed_frame(&wu_f(1, 64)).unwrap();
    sched.on_window_update(1);
    sched.on_window_update(1);
    assert_eq!(
        [sched.next_stream(&conn, false), sched.next_stream(&conn, false), sched.next_stream(&conn, false), sched.next_stream(&conn, false), sched.next_stream(&conn, false)],
        [Some(1), Some(3), Some(5), Some(7), None]
    );
    for expected in [1, 3, 5, 7] {
        assert_eq!(conn.next_writable_stream(), Some(expected));
        conn.close_local(expected);
    }
    assert_eq!(conn.next_writable_stream(), None);
}

#[test]
fn o_active_iteration_after_10k_open_close_cycles() {
    let mut client = H2Connection::new(H2Config::new().with_role(H2Role::Client).with_require_preface(false).with_max_local_concurrent_streams(2048));
    client.feed_frame(&set_f(&[Setting { id: SettingId::MaxConcurrentStreams, value: 2048 }])).unwrap();
    let req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"o-active.test"), (b":path", b"/")];
    let (resp_200, mut out, mut survivors) = (enc_headers(&[(b":status", b"200")], 0), Vec::new(), Vec::new());
    for wave in 0..100u32 {
        let mut batch = Vec::with_capacity(100);
        for idx in 0..100 {
            out.clear();
            let is_survivor = wave % 20 == 0 && idx == 50;
            batch.push(client.send_request(req, !is_survivor, &mut out).unwrap());
        }
        for (idx, &sid) in batch.iter().enumerate() {
            if wave % 20 == 0 && idx == 50 {
                survivors.push(sid);
            } else {
                client.feed_frame(&hdr_f(sid, true, true, &resp_200)).unwrap();
            }
        }
    }
    assert_eq!((survivors.len(), client.active_stream_count(), client.active_streams().len()), (5, 5, 5));
    let mut active: Vec<u32> = client.active_streams().map(|(id, _)| id).collect();
    active.sort_unstable();
    assert_eq!(active, survivors);
    client.feed_frame(&iws_f(12_345)).unwrap();
    assert!(survivors.iter().all(|&sid| client.stream_send_window(sid) == Some(12_345)));
    let cutoff = survivors[1];
    client.feed_frame(&enc_frame(&Frame::GoAway { last_stream_id: cutoff, error_code: ErrorCode::NoError, debug_data: b"" })).unwrap();
    let expected_aborted: Vec<u32> = survivors.iter().copied().filter(|&id| id > cutoff).collect();
    let mut aborted = client.take_goaway_aborted_streams();
    aborted.sort_unstable();
    assert_eq!((aborted, client.active_stream_count()), (expected_aborted, 2));
}

#[test]
fn priority_scheduler_recheck_after_unblocked_ring_overflow_and_iws_bursts() {
    let (mut conn, mut sched) = (srv(256), PriorityScheduler::new());
    let sids: Vec<u32> = (0..64u32).map(|i| i * 2 + 1).collect();
    for (i, &sid) in sids.iter().enumerate() {
        open_stream(&mut conn, sid, b"POST", b"/recheck", false);
        let prio = StreamPriority::new((i % 8) as u8, (i & 1) != 0);
        conn.set_stream_priority(sid, prio);
        sched.push(sid, prio);
    }
    conn.feed_frame(&iws_f(0)).unwrap();
    assert_eq!(sched.next_stream(&conn, false), None);

    for &sid in &sids[0..8] {
        conn.feed_frame(&rst_f(sid)).unwrap();
    }
    for &sid in &sids[8..48] {
        conn.feed_frame(&wu_f(sid, 512)).unwrap();
    }
    for val in [4_096u32, 0] {
        conn.feed_frame(&iws_f(val)).unwrap();
    }
    let mut popped = drain_urgency_ordered(&mut sched, &conn);
    popped.sort_unstable();
    assert_eq!(popped, sids[8..48]);

    conn.feed_frame(&iws_f(1_024)).unwrap();
    let mut tail = drain_urgency_ordered(&mut sched, &conn);
    tail.sort_unstable();
    assert_eq!(tail, sids[48..64]);
}

#[test]
fn stream_table_direct_mapped_sustained_o1_and_collision_cleanup() {
    let mut conn = srv(2048);
    for i in 0..128u32 {
        open_stream(&mut conn, i * 2 + 1, b"GET", b"/init", true);
    }
    assert_eq!(conn.active_stream_count(), 128);
    for i in 0..64u32 {
        conn.close_local(i * 2 + 1);
    }
    assert_eq!(conn.active_stream_count(), 64);

    let mut next_sid = 257u32;
    for round in 0..512u32 {
        open_stream(&mut conn, next_sid, b"GET", b"/cycle", true);
        assert_eq!(conn.stream_state(next_sid), StreamState::HalfClosedRemote);
        let old_sid = 129 + round * 2;
        if conn.stream_state(old_sid) != StreamState::Closed {
            conn.close_local(old_sid);
        }
        next_sid += 2;
    }
    assert_eq!((conn.active_stream_count(), conn.active_streams().count()), (64, 64));

    let rem: Vec<u32> = conn.active_streams().map(|(sid, _)| sid).collect();
    for sid in rem {
        conn.close_local(sid);
    }
    assert_eq!((conn.active_stream_count(), conn.active_streams().count()), (0, 0));
}

#[test]
fn stream_table_seeded_dir_hash_strided_bursts_and_fused_scheduler() {
    let mut conn = H2Connection::with_seed(H2Config::new().with_require_preface(false).with_max_concurrent_streams(256), 0xA5A5_5A5A_1234_5678);
    let mut sched = PriorityScheduler::with_seed(0xA5A5_5A5A_1234_5678);
    let sids: Vec<u32> = (0..48u32)
        .map(|i| {
            let sid = i * 64 + 1;
            open_stream(&mut conn, sid, b"GET", b"/strided", true);
            let prio = StreamPriority::new((i % 8) as u8, (i & 1) == 0);
            assert!(conn.set_stream_priority(sid, prio));
            sched.push(sid, prio);
            sid
        })
        .collect();
    assert!(conn.active_stream_count() == 48 && conn.has_stream_overflow());
    assert_eq!(drain_urgency_ordered(&mut sched, &conn).len(), 48);

    for sid in sids {
        conn.close_local(sid);
    }
    assert!(conn.active_stream_count() == 0 && conn.has_stream_overflow());

    for i in 0..32u32 {
        let sid = 4097 + i * 2;
        open_stream(&mut conn, sid, b"GET", b"/reuse", true);
        assert_eq!(conn.stream_state(sid), StreamState::HalfClosedRemote);
    }
    assert_eq!(conn.active_stream_count(), 32);
    for i in 0..32u32 {
        conn.close_local(4097 + i * 2);
    }
    assert!(conn.active_stream_count() == 0 && conn.has_stream_overflow());
}
