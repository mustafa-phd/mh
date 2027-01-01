//! Consolidated O(1) priority scheduler, stream-table compaction, and urgency-bucket queue tests.

use super::common::{data_f, enc_headers, get4, goaway_f, hdr_f, iws_f, open_stream, post4, post5, rst_f, set1, set_f, srv as default_srv, srv_max_streams as srv, wu_f, STATUS_200};
use marbhttp_h2::{ErrorCode, H2Connection, H2Event, PriorityScheduler, Setting, SettingId, StreamPriority, StreamState};

fn open_odd(conn: &mut H2Connection, start: u32, count: u32, path: &[u8]) {
    for i in 0..count {
        open_stream(conn, start + i * 2, b"GET", path, true);
    }
}

fn close_all(conn: &mut H2Connection, sids: impl IntoIterator<Item = u32>) {
    for sid in sids {
        conn.close_local(sid);
    }
}

fn open_prio(conn: &mut H2Connection, sched: &mut PriorityScheduler, sid: u32, method: &[u8], path: &[u8], end: bool, prio: StreamPriority) {
    open_stream(conn, sid, method, path, end);
    assert!(conn.set_stream_priority(sid, prio));
    sched.push(sid, prio);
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

fn drain_sorted(sched: &mut PriorityScheduler, conn: &H2Connection) -> Vec<u32> {
    let mut popped = drain_urgency_ordered(sched, conn);
    popped.sort_unstable();
    popped
}

#[test]
fn stream_table_swap_remove_compaction_and_lazy_queue_parity() {
    let (mut conn, mut out) = (srv(256), Vec::new());
    let req = enc_headers(&post5(b"api.example.com", b"/x", b"content-length", b"4"), 0);
    for i in 0..40u32 {
        let sid = i * 2 + 1;
        assert!(matches!(conn.feed_frame(&hdr_f(sid, false, true, &req)).unwrap().0, H2Event::RequestHeaders { stream_id, .. } if stream_id == sid));
        assert!(matches!(conn.feed_frame(&data_f(sid, true, b"body")).unwrap().0, H2Event::Data { stream_id, end_stream: true, .. } if stream_id == sid));
    }
    assert_eq!((conn.active_stream_count(), conn.next_writable_stream()), (40, Some(1)));
    assert!(conn.set_stream_priority(31, StreamPriority::new(1, true)) && conn.set_stream_priority(51, StreamPriority::new(1, true)) && conn.set_stream_data_ready(31, true) && conn.set_stream_data_ready(51, true));
    assert_eq!((conn.next_writable_stream(), conn.next_ready_writable_stream()), (Some(31), Some(31)));
    conn.send_response(31, STATUS_200, false, &mut out).unwrap();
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

    let mut client = super::common::cli();
    let client_req = get4(b"api.example.com", b"/");
    for _ in 0..24 {
        out.clear();
        client.send_request(&client_req, true, &mut out).unwrap();
    }
    for sid in [19u32, 23, 35] {
        client.feed_frame(&rst_f(sid)).unwrap();
    }
    client.feed_frame(&goaway_f(21)).unwrap();
    assert_eq!((client.take_goaway_aborted_streams(), client.active_stream_count()), (vec![25, 27, 29, 31, 33, 37, 39, 41, 43, 45, 47], 10));
}

#[test]
fn o1_stream_table_sparse_inline_and_overflow_sweeps() {
    let (mut cli, mut out, mut sids) = (super::common::cli_cfg(super::common::h2_cfg().with_max_local_concurrent_streams(64)), Vec::new(), Vec::new());
    let req = post4(b"o1.test", b"/");
    for i in 0..12u32 {
        let sid = cli.send_request(&req, false, &mut out).unwrap();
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
    let expected: Vec<u32> = sids.iter().copied().filter(|id| ![sids[1], sids[3], sids[5]].contains(id)).collect();
    assert_eq!(active, expected);
    cli.feed_frame(&iws_f(32_768)).unwrap();
    assert!(expected.iter().all(|&sid| cli.stream_send_window(sid) == Some(32_768)) && cli.next_writable_stream().is_some());
    cli.feed_frame(&goaway_f(sids[4])).unwrap();
    let expected_aborted: Vec<u32> = expected.iter().copied().filter(|&id| id > sids[4]).collect();
    assert_eq!((cli.take_goaway_aborted_streams(), cli.active_stream_count()), (expected_aborted.clone(), expected.len() - expected_aborted.len()));
}

#[test]
fn priority_scheduler_o1_unlinks_blocked_streams_and_wakes_on_window_update() {
    let mut client = super::common::cli_cfg(super::common::h2_cfg().with_max_local_concurrent_streams(2048));
    client.feed_frame(&set_f(&[Setting { id: SettingId::MaxConcurrentStreams, value: 2048 }, Setting { id: SettingId::InitialWindowSize, value: 1 }])).unwrap();
    let (mut sched, mut out, mut sids) = (PriorityScheduler::new(), Vec::new(), Vec::with_capacity(128));
    let req = post4(b"example.com", b"/stream");
    let prio = StreamPriority::new(3, true);
    for i in 0..128 {
        out.clear();
        let sid = client.send_request(&req, false, &mut out).unwrap();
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
    let mut conn = srv(64);
    for i in 0..16u32 {
        let sid = i * 2 + 1;
        open_stream(&mut conn, sid, b"GET", b"/", true);
        assert!(conn.set_stream_priority(sid, StreamPriority::new((7 - (i % 8)) as u8, (i & 1) != 0)) && conn.set_stream_data_ready(sid, true));
    }
    assert_eq!((conn.next_writable_stream(), conn.next_ready_writable_stream()), (Some(15), Some(15)));
    close_all(&mut conn, [19, 23, 17, 31, 29, 25]);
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
    open_odd(&mut conn, 1, N, b"/");
    assert!((0..10_000).all(|_| conn.next_writable_stream() == Some(1)));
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
        open_prio(&mut conn, &mut sched, i * 2 + 1, b"GET", b"/", true, StreamPriority::new((i % 8) as u8, false));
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
    assert_eq!(drain_sorted(&mut sched, &conn), expected_unblocked);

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
    let mut conn = default_srv();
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
    conn.send_response(1, STATUS_200, false, &mut out).unwrap();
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
    let mut client = super::common::cli_cfg(super::common::h2_cfg().with_max_local_concurrent_streams(2048));
    client.feed_frame(&set1(SettingId::MaxConcurrentStreams, 2048)).unwrap();
    let req = get4(b"o-active.test", b"/");
    let (resp_200, mut out, mut survivors) = (enc_headers(STATUS_200, 0), Vec::new(), Vec::new());
    for wave in 0..100u32 {
        let mut batch = Vec::with_capacity(100);
        for idx in 0..100 {
            out.clear();
            let is_survivor = wave % 20 == 0 && idx == 50;
            batch.push(client.send_request(&req, !is_survivor, &mut out).unwrap());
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
    client.feed_frame(&goaway_f(cutoff)).unwrap();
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
        open_prio(&mut conn, &mut sched, sid, b"POST", b"/recheck", false, StreamPriority::new((i % 8) as u8, (i & 1) != 0));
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
    assert_eq!(drain_sorted(&mut sched, &conn), sids[8..48]);

    conn.feed_frame(&iws_f(1_024)).unwrap();
    assert_eq!(drain_sorted(&mut sched, &conn), sids[48..64]);
}

#[test]
fn stream_table_direct_mapped_sustained_o1_and_collision_cleanup() {
    let mut conn = srv(2048);
    open_odd(&mut conn, 1, 128, b"/init");
    assert_eq!(conn.active_stream_count(), 128);
    close_all(&mut conn, (0..64u32).map(|i| i * 2 + 1));
    assert_eq!(conn.active_stream_count(), 64);

    for round in 0..512u32 {
        let next_sid = 257 + round * 2;
        open_stream(&mut conn, next_sid, b"GET", b"/cycle", true);
        assert_eq!(conn.stream_state(next_sid), StreamState::HalfClosedRemote);
        let old_sid = 129 + round * 2;
        if conn.stream_state(old_sid) != StreamState::Closed {
            conn.close_local(old_sid);
        }
    }
    assert_eq!((conn.active_stream_count(), conn.active_streams().count()), (64, 64));
    let rem: Vec<u32> = conn.active_streams().map(|(sid, _)| sid).collect();
    close_all(&mut conn, rem);
    assert_eq!((conn.active_stream_count(), conn.active_streams().count()), (0, 0));
}

#[test]
fn stream_table_seeded_dir_hash_strided_bursts_and_fused_scheduler() {
    let mut conn = H2Connection::with_seed(super::common::h2_cfg().with_max_concurrent_streams(256), 0xA5A5_5A5A_1234_5678);
    let mut sched = PriorityScheduler::with_seed(0xA5A5_5A5A_1234_5678);
    let sids: Vec<u32> = (0..48u32)
        .map(|i| {
            let sid = i * 64 + 1;
            open_prio(&mut conn, &mut sched, sid, b"GET", b"/strided", true, StreamPriority::new((i % 8) as u8, (i & 1) == 0));
            sid
        })
        .collect();
    assert!(conn.active_stream_count() == 48 && conn.has_stream_overflow());
    assert_eq!(drain_urgency_ordered(&mut sched, &conn).len(), 48);
    close_all(&mut conn, sids);
    assert!(conn.active_stream_count() == 0 && conn.has_stream_overflow());
    open_odd(&mut conn, 4097, 32, b"/reuse");
    assert!((0..32u32).all(|i| conn.stream_state(4097 + i * 2) == StreamState::HalfClosedRemote) && conn.active_stream_count() == 32);
    close_all(&mut conn, (0..32u32).map(|i| 4097 + i * 2));
    assert!(conn.active_stream_count() == 0 && conn.has_stream_overflow());
}

#[test]
fn priority_scheduler_incremental_flag_transitions_preserve_ordering() {
    // 1. incremental: true -> false must keep stream at head instead of rotating it behind peers
    let (mut conn, mut sched) = (srv(16), PriorityScheduler::new());
    open_prio(&mut conn, &mut sched, 1, b"GET", b"/a", true, StreamPriority::new(3, true));
    open_prio(&mut conn, &mut sched, 3, b"GET", b"/b", true, StreamPriority::new(3, true));
    assert_eq!((sched.next_stream(&conn, true), sched.next_stream(&conn, true)), (Some(1), Some(3)));

    assert!(conn.set_stream_priority(1, StreamPriority::new(3, false)));
    assert_eq!([sched.next_stream(&conn, true), sched.next_stream(&conn, true), sched.next_stream(&conn, true)], [Some(1), Some(1), Some(1)]);

    // 2. incremental: false -> true must defer behind remaining non-incremental peer at same urgency
    let (mut conn2, mut sched2) = (srv(16), PriorityScheduler::new());
    open_prio(&mut conn2, &mut sched2, 1, b"GET", b"/a", true, StreamPriority::new(3, false));
    open_prio(&mut conn2, &mut sched2, 3, b"GET", b"/b", true, StreamPriority::new(3, false));
    assert_eq!((sched2.next_stream(&conn2, true), sched2.next_stream(&conn2, true)), (Some(1), Some(1)));

    assert!(conn2.set_stream_priority(1, StreamPriority::new(3, true)));
    assert_eq!((sched2.next_stream(&conn2, true), sched2.next_stream(&conn2, true)), (Some(3), Some(3)));

    // 3. Urgency demotion + incremental flip must pick higher-urgency peer before demoted stream
    assert!(conn2.set_stream_priority(3, StreamPriority::new(5, true)));
    assert!(conn2.set_stream_priority(1, StreamPriority::new(1, false)));
    assert_eq!((sched2.next_stream(&conn2, true), sched2.next_stream(&conn2, true)), (Some(1), Some(1)));
    assert_eq!((sched2.next_stream(&conn2, false), sched2.next_stream(&conn2, false), sched2.next_stream(&conn2, false)), (Some(1), Some(3), None));
}

#[test]
fn stream_table_default_randomized_seed_and_zero_seed_collision_resistance() {
    // Adversarial power-of-two strides that collapse to a single bucket under unseeded `sid % cap`.
    for (conn_idx, mut conn) in [
        super::common::srv_cfg(super::common::h2_cfg().with_max_concurrent_streams(512)),
        H2Connection::with_seed(super::common::h2_cfg().with_max_concurrent_streams(512), 0),
        H2Connection::with_seed(super::common::h2_cfg().with_max_concurrent_streams(512), 0xCAFE_BABE_DEAD_BEEF),
    ]
    .into_iter()
    .enumerate()
    {
        let mut sids = Vec::with_capacity(192);
        let mut next_base = 1u32;
        for stride in [256u32, 512, 1024] {
            for i in 0..64u32 {
                let sid = next_base + i * stride;
                open_stream(&mut conn, sid, b"GET", b"/stride-dos", true);
                sids.push(sid);
            }
            next_base = sids.last().copied().unwrap_or(1) + 2;
        }
        assert!(conn.has_stream_overflow(), "conn {conn_idx} should spill to seeded overflow");
        assert_eq!((conn.active_stream_count(), conn.active_streams().len()), (192, 192));
        for &sid in &sids {
            assert_eq!(conn.stream_state(sid), StreamState::HalfClosedRemote);
        }

        // Close every other stream to exercise overflow removal & swap-remove compaction, then verify survivors.
        let mut survivors = Vec::with_capacity(96);
        for (idx, &sid) in sids.iter().enumerate() {
            if idx % 2 == 0 {
                conn.close_local(sid);
                assert_eq!(conn.stream_state(sid), StreamState::Closed);
            } else {
                survivors.push(sid);
            }
        }
        assert_eq!(conn.active_stream_count(), 96);
        let mut active: Vec<u32> = conn.active_streams().map(|(id, _)| id).collect();
        active.sort_unstable();
        assert_eq!(active, survivors);

        // Open a fresh adversarial stride wave after compaction.
        let wave2_base = sids.last().copied().unwrap_or(1) + 256;
        let wave2: Vec<u32> = (0..64u32).map(|i| wave2_base + i * 512).collect();
        for &sid in &wave2 {
            open_stream(&mut conn, sid, b"GET", b"/stride-wave2", true);
        }
        assert_eq!(conn.active_stream_count(), 160);
        for &sid in survivors.iter().chain(wave2.iter()) {
            assert_eq!(conn.stream_state(sid), StreamState::HalfClosedRemote);
        }
        close_all(&mut conn, survivors.into_iter().chain(wave2));
        assert_eq!((conn.active_stream_count(), conn.active_streams().count()), (0, 0));
    }
}

#[test]
fn contiguous_o1_stream_closes_fifo_lifo_and_middle() {
    let mut conn = super::common::srv_cfg(super::common::h2_cfg().with_require_preface(false).with_max_concurrent_streams(2048));
    // 1. FIFO closes across 256 contiguous streams.
    for i in 0..256u32 {
        open_stream(&mut conn, 1 + i * 2, b"GET", b"/fifo", true);
    }
    assert_eq!(conn.active_stream_count(), 256);
    for i in 0..256u32 {
        let sid = 1 + i * 2;
        assert_eq!(conn.next_writable_stream(), Some(sid));
        conn.close_local(sid);
        assert_eq!(conn.stream_state(sid), StreamState::Closed);
    }
    assert_eq!((conn.active_stream_count(), conn.next_writable_stream()), (0, None));

    // 2. Middle-first then endpoint closes across 256 contiguous streams.
    let base = 513u32;
    for i in 0..256u32 {
        open_stream(&mut conn, base + i * 2, b"GET", b"/mid", true);
    }
    for i in (1..255u32).step_by(2) {
        conn.close_local(base + i * 2);
    }
    assert_eq!(conn.active_stream_count(), 129);
    assert_eq!(conn.stream_state(base), StreamState::HalfClosedRemote);
    assert_eq!(conn.stream_state(base + 255 * 2), StreamState::HalfClosedRemote);
    assert_eq!(conn.stream_state(base + 2), StreamState::Closed);
    // Close head and tail to verify tombstone trimming.
    conn.close_local(base);
    conn.close_local(base + 255 * 2);
    assert_eq!(conn.next_writable_stream(), Some(base + 4));
    for i in (2..255u32).step_by(2) {
        conn.close_local(base + i * 2);
    }
    assert_eq!((conn.active_stream_count(), conn.active_streams().count()), (0, 0));
}

#[test]
fn stream_table_pinned_open_stream_with_10k_churn_stays_bounded_and_o_active() {
    // 1. Pinned inline[0] stream (sid 1) + 10,000+ short-lived overflow streams churned in batches.
    let mut conn = super::common::srv_cfg(super::common::h2_cfg().with_require_preface(false).with_max_concurrent_streams(256));
    open_stream(&mut conn, 1, b"POST", b"/pinned", false);
    let mut next_sid = 3u32;
    let batches = if cfg!(debug_assertions) { 32u32 } else { 400u32 };
    for _batch in 0..batches {
        let start = next_sid;
        for _ in 0..32u32 {
            open_stream(&mut conn, next_sid, b"GET", b"/short", true);
            next_sid += 2;
        }
        assert_eq!(conn.active_stream_count(), 33);
        for i in 0..32u32 {
            conn.close_local(start + i * 2);
        }
        assert_eq!(conn.active_stream_count(), 1);
    }
    let active: Vec<_> = conn.active_streams().collect();
    assert_eq!(active, vec![(1, StreamState::Open)]);
    assert_eq!(conn.stream_state(1), StreamState::Open);
    assert_eq!(conn.next_writable_stream(), Some(1));

    // 2. Pinned inline[0] stream (sid 1) + pinned overflow stream (sid 35) + 10,000+ middle-churned streams.
    let mut conn2 = super::common::srv_cfg(super::common::h2_cfg().with_require_preface(false).with_max_concurrent_streams(256));
    open_stream(&mut conn2, 1, b"POST", b"/pinned-inline", false);
    for i in 0..16u32 {
        open_stream(&mut conn2, 3 + i * 2, b"GET", b"/fill", true);
    }
    let pinned_ov = 35u32;
    open_stream(&mut conn2, pinned_ov, b"POST", b"/pinned-ov", false);
    for i in 0..16u32 {
        conn2.close_local(3 + i * 2);
    }
    assert_eq!(conn2.active_stream_count(), 2);

    let mut sid = 37u32;
    let churn = if cfg!(debug_assertions) { 512u32 } else { 10_000u32 };
    for _ in 0..churn {
        open_stream(&mut conn2, sid, b"GET", b"/churn", true);
        assert_eq!(conn2.stream_state(sid), StreamState::HalfClosedRemote);
        conn2.close_local(sid);
        assert_eq!(conn2.stream_state(sid), StreamState::Closed);
        sid += 2;
    }
    assert_eq!(conn2.active_stream_count(), 2);
    let mut remaining: Vec<u32> = conn2.active_streams().map(|(id, _)| id).collect();
    remaining.sort_unstable();
    assert_eq!(remaining, vec![1, pinned_ov]);
    assert_eq!(conn2.stream_state(1), StreamState::Open);
    assert_eq!(conn2.stream_state(pinned_ov), StreamState::Open);
}

#[test]
fn stream_table_four_concurrent_middle_close_churn_stays_bounded() {
    let mut conn = super::common::srv_cfg(super::common::h2_cfg().with_require_preface(false).with_max_concurrent_streams(16));
    let mut active_sids = [1u32, 3, 5, 7];
    for &sid in &active_sids {
        open_stream(&mut conn, sid, b"GET", b"/mid-churn", true);
    }
    assert_eq!(conn.active_stream_count(), 4);

    let mut next_sid = 9u32;
    let churn = if cfg!(debug_assertions) { 512u32 } else { 10_000u32 };
    for step in 0..churn {
        // Repeatedly close a middle slot (index 1 or 2) and open a fresh stream while holding 4 concurrent streams.
        let victim_idx = 1 + ((step as usize) & 1);
        let victim = active_sids[victim_idx];
        conn.close_local(victim);
        assert_eq!(conn.stream_state(victim), StreamState::Closed);
        assert_eq!(conn.active_stream_count(), 3);

        open_stream(&mut conn, next_sid, b"GET", b"/mid-churn", true);
        assert_eq!(conn.stream_state(next_sid), StreamState::HalfClosedRemote);
        active_sids[victim_idx] = next_sid;
        next_sid += 2;
        assert_eq!(conn.active_stream_count(), 4);
    }

    let mut observed: Vec<u32> = conn.active_streams().map(|(id, _)| id).collect();
    observed.sort_unstable();
    let mut expected = active_sids.to_vec();
    expected.sort_unstable();
    assert_eq!(observed, expected);
    close_all(&mut conn, expected);
    assert_eq!((conn.active_stream_count(), conn.active_streams().count()), (0, 0));
}

#[test]
fn stream_table_four_inline_streams_no_overflow_and_fifth_overflows() {
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_require_preface(false));
    for sid in [1u32, 3, 5, 7] {
        srv.feed_frame(&crate::req_f(sid, b"POST", b"/inline", false)).unwrap();
    }
    assert_eq!(srv.active_stream_count(), 4);
    assert!(!srv.has_stream_overflow());
    // Close middle inline stream and open a replacement: still no overflow.
    srv.feed_frame(&rst_f(3)).unwrap();
    srv.feed_frame(&crate::req_f(9, b"POST", b"/inline-replace", false)).unwrap();
    assert_eq!(srv.active_stream_count(), 4);
    assert!(!srv.has_stream_overflow());
    // Opening a 5th concurrent stream triggers overflow cleanly and preserves lookup for all 5 streams.
    srv.feed_frame(&crate::req_f(11, b"POST", b"/overflow", false)).unwrap();
    assert_eq!(srv.active_stream_count(), 5);
    assert!(srv.has_stream_overflow());
    for sid in [1u32, 5, 7, 9, 11] {
        let df = data_f(sid, true, b"ok");
        let (ev, _) = srv.feed_frame(&df).unwrap();
        assert!(matches!(ev, H2Event::Data { stream_id, data: b"ok", end_stream: true } if stream_id == sid));
    }
}

#[test]
fn priority_scheduler_settings_iws_unblocks_over_64_streams_and_respects_reprioritization() {
    let mut client = super::common::cli_cfg(super::common::h2_cfg().with_max_local_concurrent_streams(256));
    client.feed_frame(&set_f(&[Setting { id: SettingId::MaxConcurrentStreams, value: 256 }, Setting { id: SettingId::InitialWindowSize, value: 0 }])).unwrap();
    let (mut sched, mut out, mut sids) = (PriorityScheduler::new(), Vec::new(), Vec::with_capacity(96));
    let req = post4(b"example.com", b"/bulk-unblock");
    for i in 0..96u32 {
        out.clear();
        let sid = client.send_request(&req, false, &mut out).unwrap();
        let prio = StreamPriority::new((i % 8) as u8, (i & 1) != 0);
        assert!(client.set_stream_priority(sid, prio));
        sched.push(sid, prio);
        sids.push(sid);
    }
    // All 96 streams have send_window == 0 and are marked blocked on first poll.
    assert_eq!(sched.next_stream(&client, false), None);

    // Reprioritize one stream directly on the connection while blocked, then unblock all 96 via SETTINGS_INITIAL_WINDOW_SIZE (>64).
    let boosted = sids[95];
    assert!(client.set_stream_priority(boosted, StreamPriority::new(0, false)));
    client.feed_frame(&iws_f(16_384)).unwrap();

    let drained = drain_urgency_ordered(&mut sched, &client);
    assert_eq!(drained.len(), 96);
    assert!(drained.contains(&boosted));
    let mut sorted = drained;
    sorted.sort_unstable();
    assert_eq!(sorted, sids);
}

#[test]
fn batch_frame_encode_decode_and_connection_feed_send_128_streams() {
    use marbhttp_h2::{decode_frames_batch, encode_frames_batch, Frame, H2Error, SliceSink};

    // 1. encode_frames_batch + decode_frames_batch with trailing partial frame.
    let frames = [Frame::Ping { ack: false, opaque_data: [1, 2, 3, 4, 5, 6, 7, 8] }, Frame::WindowUpdate { stream_id: 0, increment: 1024 }, Frame::Data { stream_id: 1, end_stream: true, pad_len: 0, data: b"hello" }];
    let mut wire = Vec::new();
    let written = encode_frames_batch(&frames, &mut wire).unwrap();
    assert_eq!(written, wire.len());
    wire.extend_from_slice(&[0u8, 0, 5, 0, 0]); // trailing partial 5-byte header

    let mut decoded = Vec::new();
    let (count, consumed) = decode_frames_batch(&wire, 16_384, |f| {
        decoded.push(f);
        Ok(())
    })
    .unwrap();
    assert_eq!((count, consumed), (3, written));
    assert_eq!(decoded.len(), 3);
    assert_eq!(decoded[0], frames[0]);
    assert_eq!(decoded[1], frames[1]);
    assert_eq!(decoded[2], frames[2]);

    // 2. H2Connection::feed_frames_batch + send_data_batch across 128 concurrent streams.
    let (mut cli, mut srv) =
        (super::common::cli_cfg(super::common::h2_cfg().with_max_local_concurrent_streams(256)), super::common::srv_cfg(super::common::h2_cfg().with_max_concurrent_streams(256).with_require_preface(false)));
    cli.feed_frame(&set_f(&[Setting { id: SettingId::MaxConcurrentStreams, value: 256 }])).unwrap();
    let req = post4(b"batch.example", b"/upload");
    let mut req_wire = Vec::new();
    let mut sids = Vec::with_capacity(128);
    for _ in 0..128 {
        let sid = cli.send_request(&req, false, &mut req_wire).unwrap();
        sids.push(sid);
    }
    let data_items: Vec<(u32, &[u8], bool)> = sids.iter().map(|&sid| (sid, b"payload".as_slice(), true)).collect();
    // Transactional rollback check on small SliceSink before real send (first frame needs 16B > 8B).
    let mut tiny = [0u8; 8];
    assert_eq!(cli.send_data_batch(&data_items, &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));
    assert_eq!(cli.stream_state(sids[0]), StreamState::Open);

    let data_written = cli.send_data_batch(&data_items, &mut req_wire).unwrap();
    assert!(data_written > 0);
    // Append partial trailing frame bytes to ensure feed_frames_batch stops cleanly before them.
    let full_len = req_wire.len();
    req_wire.extend_from_slice(&[0u8, 0, 10, 0]);

    let (mut hdr_count, mut data_count) = (0usize, 0usize);
    let (frame_count, fed) = srv
        .feed_frames_batch(&req_wire, |ev, _scratch| {
            match ev {
                H2Event::RequestHeaders { .. } => hdr_count += 1,
                H2Event::Data { data, end_stream: true, .. } => {
                    assert_eq!(data, b"payload");
                    data_count += 1;
                }
                _ => {}
            }
            Ok(())
        })
        .unwrap();
    assert_eq!((frame_count, fed, hdr_count, data_count, srv.active_stream_count()), (256, full_len, 128, 128, 128));
}

#[test]
fn priority_scheduler_next_streams_batch_128_streams_and_bulk_unblock() {
    let mut client = super::common::cli_cfg(super::common::h2_cfg().with_max_local_concurrent_streams(256));
    client.feed_frame(&set_f(&[Setting { id: SettingId::MaxConcurrentStreams, value: 256 }, Setting { id: SettingId::InitialWindowSize, value: 0 }])).unwrap();
    let (mut sched, mut out, mut sids) = (PriorityScheduler::new(), Vec::new(), Vec::with_capacity(128));
    let req = post4(b"batch-sched.example", b"/s");
    for i in 0..128u32 {
        out.clear();
        let sid = client.send_request(&req, false, &mut out).unwrap();
        let prio = StreamPriority::new((i % 8) as u8, (i & 1) != 0);
        assert!(client.set_stream_priority(sid, prio));
        sched.push(sid, prio);
        sids.push(sid);
    }

    // All 128 streams blocked -> batch returns 0.
    let mut batch = [0u32; 32];
    assert_eq!(sched.next_streams_batch(&client, false, &mut batch), 0);

    // Unblock >64 streams via SETTINGS_INITIAL_WINDOW_SIZE and drain in urgency-ordered batches of 32.
    client.feed_frame(&iws_f(32_768)).unwrap();
    let (mut all, mut last_u) = (Vec::with_capacity(128), 0u8);
    loop {
        let n = sched.next_streams_batch(&client, false, &mut batch);
        if n == 0 {
            break;
        }
        for &sid in &batch[..n] {
            let u = client.stream_priority(sid).urgency;
            assert!(u >= last_u, "urgency decreased in batch: {u} < {last_u}");
            last_u = u;
            all.push(sid);
        }
    }
    assert_eq!(all.len(), 128);
    all.sort_unstable();
    assert_eq!(all, sids);
}

#[test]
fn priority_scheduler_separates_non_incremental_and_incremental_and_sends_vectored_segments() {
    let mut conn = srv(256);
    let mut sched = PriorityScheduler::new();
    // Mix 128 streams at urgency 3: odd indices incremental, even indices non-incremental.
    for i in 0..128u32 {
        let sid = i * 2 + 1;
        let prio = StreamPriority::new(3, (i & 1) != 0);
        open_prio(&mut conn, &mut sched, sid, b"GET", b"/", true, prio);
    }
    // Non-incremental streams at urgency 3 are served sequentially before incremental streams.
    for i in 0..64u32 {
        let expected = (i * 2) * 2 + 1;
        assert_eq!(sched.next_stream(&conn, false), Some(expected));
    }
    // Incremental streams at urgency 3 then round-robin fairly without starvation.
    let mut seen_inc = Vec::new();
    for _ in 0..64 {
        seen_inc.push(sched.next_stream(&conn, true).unwrap());
    }
    assert_eq!(seen_inc.len(), 64);
    assert!(seen_inc.iter().all(|&sid| conn.stream_priority(sid).incremental));

    // Verify H2Connection::send_data_segments & send_data_segments_partial zero-copy vectored emission.
    let mut out = Vec::new();
    conn.send_response(1, STATUS_200, false, &mut out).unwrap();
    let payload = b"zero-copy-vectored-payload";
    let segs = conn.send_data_segments(1, payload, false).unwrap();
    assert_eq!(segs.payload_segment().as_ptr(), payload.as_ptr());
    let mut wire = Vec::new();
    segs.write_to_sink(&mut wire).unwrap();
    let (frame, consumed) = marbhttp_h2::parse_frame(&wire, 16_384).unwrap();
    assert_eq!(consumed, wire.len());
    assert_eq!(frame, marbhttp_h2::Frame::Data { stream_id: 1, end_stream: false, data: payload, pad_len: 0 });

    let (segs2, sent) = conn.send_data_segments_partial(1, b"fin", true).unwrap();
    assert_eq!(sent, 3);
    assert_eq!(conn.stream_state(1), StreamState::Closed);
    wire.clear();
    segs2.write_to_sink(&mut wire).unwrap();
    let (frame2, _) = marbhttp_h2::parse_frame(&wire, 16_384).unwrap();
    assert_eq!(frame2, marbhttp_h2::Frame::Data { stream_id: 1, end_stream: true, data: b"fin", pad_len: 0 });
}

#[test]
fn stream_queues_rfc9218_non_incremental_before_incremental_and_out_of_order_stream_table() {
    let mut conn = srv(256);
    // 1. Open an incremental urgency-3 stream BEFORE a default (u=3, i=false) stream.
    let mut h_inc = Vec::new();
    let mut enc = marbhttp_h2::HpackEncoder::new(0);
    enc.encode_into(&[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/inc"), (b"priority", b"u=3, i")], &mut h_inc);
    conn.feed_frame(&hdr_f(1, true, true, &h_inc)).unwrap();

    let mut h_def = Vec::new();
    enc.encode_into(&[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/def")], &mut h_def);
    conn.feed_frame(&hdr_f(3, true, true, &h_def)).unwrap();

    // Non-incremental stream 3 MUST precede incremental stream 1 at the same urgency (u=3).
    assert_eq!(conn.next_writable_stream(), Some(3));
    assert!(conn.set_stream_data_ready(1, true));
    assert!(conn.set_stream_data_ready(3, true));
    assert_eq!(conn.next_ready_writable_stream(), Some(3));

    // Flip stream 3 to incremental=true and stream 1 to incremental=false at the same urgency (u=3).
    assert!(conn.set_stream_priority(3, StreamPriority::new(3, true)));
    assert!(conn.set_stream_priority(1, StreamPriority::new(3, false)));
    assert_eq!(conn.next_writable_stream(), Some(1));
    assert_eq!(conn.next_ready_writable_stream(), Some(1));

    // Close both streams cleanly.
    let mut out = Vec::new();
    conn.send_response(1, STATUS_200, true, &mut out).unwrap();
    conn.send_response(3, STATUS_200, true, &mut out).unwrap();
    assert_eq!(conn.active_stream_count(), 0);

    // 2. Open 128 concurrent streams and close half out of order (even indices, middle, tail).
    let mut sids = Vec::with_capacity(128);
    for i in 0..128u32 {
        let sid = 5 + i * 2;
        conn.feed_frame(&hdr_f(sid, true, true, &h_def)).unwrap();
        sids.push(sid);
    }
    assert_eq!(conn.active_stream_count(), 128);

    // Close out-of-order: reverse even indices first.
    for &sid in sids.iter().step_by(2).rev() {
        out.clear();
        conn.send_response(sid, STATUS_200, true, &mut out).unwrap();
        assert_eq!(conn.stream_state(sid), StreamState::Closed);
    }
    assert_eq!(conn.active_stream_count(), 64);

    // All remaining 64 odd-indexed streams must remain open, lookup-accessible, and cleanly closable.
    for &sid in sids.iter().skip(1).step_by(2) {
        assert_eq!(conn.stream_state(sid), StreamState::HalfClosedRemote);
        out.clear();
        conn.send_response(sid, STATUS_200, true, &mut out).unwrap();
        assert_eq!(conn.stream_state(sid), StreamState::Closed);
    }
    assert_eq!(conn.active_stream_count(), 0);
}

#[test]
fn stream_table_overflow_close_and_gap_insert_never_corrupts_lookup() {
    use marbhttp_h2::{encode_frame, ErrorCode, Frame, H2Config, H2Connection, HpackEncoder, StreamState};
    let mut conn = H2Connection::new(H2Config::new().with_require_preface(false));
    let mut enc = HpackEncoder::default();
    let mut blk = Vec::new();
    enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/a")], &mut blk);
    let mut wire = Vec::new();
    for i in 0..24u32 {
        let sid = i * 2 + 1;
        wire.clear();
        encode_frame(&Frame::Headers { stream_id: sid, end_stream: false, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut wire).unwrap();
        conn.feed_frame(&wire).unwrap();
    }
    // Remove a middle overflow stream (leaves a tombstone in contiguous mode) and tail stream.
    for sid in [25u32, 47u32] {
        wire.clear();
        encode_frame(&Frame::RstStream { stream_id: sid, error_code: ErrorCode::Cancel }, &mut wire).unwrap();
        conn.feed_frame(&wire).unwrap();
    }
    // Insert a stream with a gap (sid 55 != max_sid + 2) so contiguous transitions to false.
    wire.clear();
    encode_frame(&Frame::Headers { stream_id: 55, end_stream: false, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut wire).unwrap();
    conn.feed_frame(&wire).unwrap();
    for i in 0..24u32 {
        let sid = i * 2 + 1;
        let expected = if sid == 25 || sid == 47 { StreamState::Closed } else { StreamState::Open };
        assert_eq!(conn.stream_state(sid), expected, "sid {sid}");
    }
    assert_eq!(conn.stream_state(55), StreamState::Open);
}

#[test]
fn priority_scheduler_incremental_flip_never_inverts_non_incremental_order() {
    use marbhttp_h2::{encode_frame, Frame, H2Config, H2Connection, HpackEncoder, PriorityScheduler, StreamPriority};
    let mut conn = H2Connection::new(H2Config::new().with_require_preface(false));
    let mut enc = HpackEncoder::default();
    let mut blk = Vec::new();
    enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/a")], &mut blk);
    let mut f1 = Vec::new();
    encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut f1).unwrap();
    let mut f3 = Vec::new();
    encode_frame(&Frame::Headers { stream_id: 3, end_stream: false, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut f3).unwrap();
    conn.feed_frame(&f1).unwrap();
    conn.feed_frame(&f3).unwrap();

    let mut sched = PriorityScheduler::new();
    let non_inc = StreamPriority { urgency: 3, incremental: false };
    sched.push(1, non_inc);
    sched.push(3, non_inc);
    // Flip stream 1 to incremental on the connection; stream 3 (still non-incremental at urgency 3) MUST be served first.
    let mut pu = Vec::new();
    encode_frame(&Frame::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=3, i" }, &mut pu).unwrap();
    conn.feed_frame(&pu).unwrap();
    assert_eq!(sched.next_stream(&conn, false), Some(3));
}

#[test]
fn wt_session_flag_never_collides_with_priority_urgency() {
    use marbhttp_h2::{encode_frame, ErrorCode, Frame, H2Config, H2Connection, HpackEncoder, StreamPriority};
    let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_enable_connect_protocol(true).with_wt_max_sessions(4));
    let mut enc = HpackEncoder::default();
    let mut blk = Vec::new();
    enc.encode_into(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/wt"), (b"priority", b"u=0")], &mut blk);
    let mut wire = Vec::new();
    encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();
    assert!(srv.is_wt_session_stream(1));
    assert!(srv.is_extended_connect_stream(1));
    assert_eq!(srv.stream_priority(1), StreamPriority::new(0, false));
    assert_eq!(srv.active_wt_sessions(), 1);
    for u in [1u8, 2, 5, 7, 0] {
        let prio = StreamPriority::new(u, u % 2 == 1);
        srv.set_stream_priority(1, prio);
        assert_eq!(srv.stream_priority(1), prio);
        assert!(srv.is_wt_session_stream(1));
        assert!(srv.is_extended_connect_stream(1));
    }
    wire.clear();
    encode_frame(&Frame::RstStream { stream_id: 1, error_code: ErrorCode::Cancel }, &mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();
    assert_eq!(srv.active_wt_sessions(), 0);
}

#[test]
fn priority_scheduler_next_streams_batch_never_repeats_non_incremental_stream() {
    use marbhttp_h2::{encode_frame, Frame, H2Config, H2Connection, HpackEncoder, PriorityScheduler, StreamPriority};
    let mut conn = H2Connection::new(H2Config::new().with_require_preface(false));
    let mut enc = HpackEncoder::default();
    let mut blk = Vec::new();
    enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/a")], &mut blk);
    let mut wire = Vec::new();
    for sid in [1u32, 3] {
        wire.clear();
        encode_frame(&Frame::Headers { stream_id: sid, end_stream: false, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut wire).unwrap();
        conn.feed_frame(&wire).unwrap();
    }
    let mut sched = PriorityScheduler::new();
    conn.set_stream_priority(1, StreamPriority::new(2, false));
    sched.push(1, StreamPriority::new(2, false));
    sched.push(3, StreamPriority::new(3, false));
    let mut out = [0u32; 4];
    let n = sched.next_streams_batch(&conn, true, &mut out);
    assert_eq!(n, 1);
    assert_eq!(out[0], 1);
}

#[test]
fn priority_scheduler_fallback_unblock_preserves_urgency_change() {
    use marbhttp_h2::{encode_frame, Frame, H2Config, H2Connection, HpackEncoder, PriorityScheduler, SettingId, StreamPriority};
    let mut conn = H2Connection::new(H2Config::new().with_require_preface(false).with_max_concurrent_streams(256));
    let mut enc = HpackEncoder::default();
    let mut blk = Vec::new();
    enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex"), (b":path", b"/b")], &mut blk);
    let mut wire = Vec::new();
    // Set remote IWS = 0 so all streams start flow-control-blocked.
    let mut s0 = Vec::new();
    marbhttp_h2::encode_settings(&[marbhttp_h2::Setting { id: SettingId::InitialWindowSize, value: 0 }], &mut s0).unwrap();
    conn.feed_frame(&s0).unwrap();

    let mut sched = PriorityScheduler::new();
    let target_sid = 1 + 70 * 2;
    for i in 0..80u32 {
        let sid = 1 + i * 2;
        wire.clear();
        encode_frame(&Frame::Headers { stream_id: sid, end_stream: false, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut wire).unwrap();
        conn.feed_frame(&wire).unwrap();
        conn.set_stream_priority(sid, StreamPriority::new(5, false));
        sched.push(sid, StreamPriority::new(5, false));
    }
    // Drain to mark all 80 streams blocked in the scheduler.
    assert_eq!(sched.next_stream(&conn, false), None);
    // Reprioritize target_sid to urgency 0 while blocked (keeping incremental=false).
    conn.set_stream_priority(target_sid, StreamPriority::new(0, false));
    // Unblock all 80 streams at once via IWS increase (overflows 64-entry unblocked ring -> fallback sync_unblocked).
    let mut s1 = Vec::new();
    marbhttp_h2::encode_settings(&[marbhttp_h2::Setting { id: SettingId::InitialWindowSize, value: 1024 }], &mut s1).unwrap();
    conn.feed_frame(&s1).unwrap();
    assert_eq!(sched.next_stream(&conn, false), Some(target_sid));
}

#[test]
fn stream_table_contiguous_middle_tombstones_compact_into_hash_mode() {
    let mut conn = super::common::srv_cfg(super::common::h2_cfg().with_require_preface(false).with_max_concurrent_streams(256));
    for i in 0..64u32 {
        open_stream(&mut conn, 1 + i * 2, b"GET", b"/tomb", true);
    }
    for i in 1..63u32 {
        conn.close_local(1 + i * 2);
    }
    assert_eq!(conn.active_stream_count(), 2);
    let mut active: Vec<u32> = conn.active_streams().map(|(id, _)| id).collect();
    active.sort_unstable();
    assert_eq!(active, vec![1, 127]);
}
