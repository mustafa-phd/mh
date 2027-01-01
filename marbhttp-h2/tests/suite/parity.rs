use crate::common::{cli, collect_frames, data_f, enc_headers, feed_all, get4, get5, hdr_f, pf, ping_f, post4, rst_f, send_req_sid, set1, set_ack_f, set_f, srv, wu_f};
use marbhttp_h2::conn::H2ConnectionStats as ConnStats;
use marbhttp_h2::*;

#[test]
fn outbound_control_reply_queue_fifo_partial_drain_and_limit() {
    let cfg = super::common::h2_cfg();
    assert_eq!((cfg.max_outbound_control_frames, cfg.max_peer_reset_streams), (1_000, 64));

    let post_cl2 = enc_headers(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"q.test"), (b":path", b"/cl"), (b"content-length", b"2")], 0);
    let bad_hdr = enc_headers(&get5(b"q.test", b"/bad", b"connection", b"keep-alive"), 0);

    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_max_outbound_control_frames(3));
    let mut out = Vec::new();
    srv.feed_frame_into(&hdr_f(1, false, true, &post_cl2), &mut out).unwrap();

    // Queue #1: RstStreamAndConnWindowUpdate (26 bytes) fails to fit in a 17-byte SliceSink.
    let mut buf17 = [0u8; 17];
    let fe1 = srv.feed_frame_into(&data_f(1, true, b"toolong"), &mut SliceSink::new(&mut buf17)).unwrap_err();
    assert_eq!((fe1.error, fe1.written), (H2Error::ContentLengthMismatch, 0));

    // Queue #2: PING (needs 17 bytes -> passes precheck, queued behind #1 to preserve FIFO).
    let ping_wire = ping_f(false, *b"fifo1234");
    let o_ping = srv.feed_frame_into(&ping_wire, &mut SliceSink::new(&mut buf17)).unwrap();
    assert_eq!((o_ping.event, o_ping.consumed, o_ping.written), (H2Event::Ping { ack: false, opaque_data: *b"fifo1234" }, ping_wire.len(), 0));

    // Queue #3: SETTINGS (needs 9 bytes -> passes precheck, queued behind #2).
    let set_wire = set1(SettingId::MaxConcurrentStreams, 64);
    let o_set = srv.feed_frame_into(&set_wire, &mut SliceSink::new(&mut buf17)).unwrap();
    assert_eq!((o_set.event, o_set.consumed, o_set.written), (H2Event::Settings { ack: false }, set_wire.len(), 0));

    // Queue #4 exceeds max_outbound_control_frames (3) -> connection-level EnhanceYourCalm.
    let fe_over = srv.feed_frame_into(&hdr_f(3, true, true, &bad_hdr), &mut SliceSink::new(&mut buf17)).unwrap_err();
    assert_eq!(
        (fe_over.error, fe_over.error.error_code(), fe_over.error.scope(), fe_over.error.is_connection_error(), fe_over.written),
        (H2Error::OutboundControlFrameLimitExceeded, ErrorCode::EnhanceYourCalm, ErrorScope::Connection, true, 0)
    );
    assert!(!format!("{}", H2Error::OutboundControlFrameLimitExceeded).is_empty());

    // Too small for front reply (26B) returns BufferTooSmall with atomic rollback.
    let mut small10 = [0u8; 10];
    let mut ss10 = SliceSink::new(&mut small10);
    assert_eq!(srv.drain_pending_into(&mut ss10), Err(H2Error::BufferTooSmall));
    assert_eq!(ss10.len(), 0);

    // Partial drain: 30 bytes fits reply #1 (26B) but not reply #2 (17B); returns Ok(26) and rolls back #2.
    let mut partial30 = [0u8; 30];
    let mut ss30 = SliceSink::new(&mut partial30);
    assert_eq!(srv.drain_pending_into(&mut ss30), Ok(26));
    assert_eq!(collect_frames(ss30.as_slice()), vec![Frame::RstStream { stream_id: 1, error_code: ErrorCode::ProtocolError }, Frame::WindowUpdate { stream_id: 0, increment: 7 }]);

    // Partial drain #2: 20 bytes fits reply #2 (17B) but not reply #3 (9B); returns Ok(17).
    let mut partial20 = [0u8; 20];
    let mut ss20 = SliceSink::new(&mut partial20);
    assert_eq!(srv.drain_pending_into(&mut ss20), Ok(17));
    assert_eq!(collect_frames(ss20.as_slice()), vec![Frame::Ping { ack: true, opaque_data: *b"fifo1234" }]);

    // Final drain: reply #3 (9B) drains cleanly, then Ok(0).
    out.clear();
    assert_eq!(srv.drain_pending_into(&mut out), Ok(9));
    assert_eq!(collect_frames(&out), vec![Frame::Settings { ack: true, payload: &[] }]);
    assert_eq!(srv.drain_pending_into(&mut out), Ok(0));
}

#[test]
fn outbound_control_reply_queue_coalesces_conn_window_updates() {
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_max_outbound_control_frames(2));
    let mut out = Vec::new();
    let req_blk = enc_headers(&post4(b"coal.test", b"/up"), 0);
    srv.feed_frame_into(&hdr_f(1, false, true, &req_blk), &mut out).unwrap();
    srv.send_rst_stream(1, ErrorCode::Cancel, &mut out).unwrap();

    // Queue #1: GoAway (17 bytes) does not fit in a 13-byte SliceSink.
    let mut buf13 = [0u8; 13];
    let bad_wu = [0u8, 0, 4, 0x8, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let fe = srv.feed_frame_into(&bad_wu, &mut SliceSink::new(&mut buf13)).unwrap_err();
    assert_eq!((fe.error, fe.written), (H2Error::ProtocolError, 0));

    // Send 8 ignored DATA frames on locally-reset stream 1 (each needs 13B ConnWindowUpdate).
    // All 8 must coalesce into a single queued PendingReply::ConnWindowUpdate without hitting cap=2.
    let start_win = srv.conn_recv_window();
    let df = data_f(1, false, b"12345");
    for _ in 0..8 {
        let o = srv.feed_frame_into(&df, &mut SliceSink::new(&mut buf13)).unwrap();
        assert_eq!((o.event, o.written), (H2Event::Ignored { frame_type: FrameType::Data, stream_id: 1 }, 0));
    }

    // Drain everything: 1 GOAWAY (17B) + 1 coalesced WINDOW_UPDATE(0, 40) (13B) = 30 bytes.
    out.clear();
    assert_eq!(srv.drain_pending_into(&mut out), Ok(30));
    assert_eq!(srv.conn_recv_window(), start_win);
    assert_eq!(collect_frames(&out), vec![Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::ProtocolError, debug_data: &[] }, Frame::WindowUpdate { stream_id: 0, increment: 40 }]);
    assert_eq!(srv.drain_pending_into(&mut out), Ok(0));
}

#[test]
fn configurable_max_peer_reset_streams_retention_eviction_and_zero() {
    let req_blk = enc_headers(&post4(b"rst.test", b"/s"), 0);

    // 1. Retaining > 64 peer-reset streams (128).
    let mut srv_large = super::common::srv_cfg(super::common::h2_cfg().with_max_concurrent_streams(256).with_max_rst_stream_per_conn(256).with_max_control_frames(1_000).with_max_peer_reset_streams(128));
    for i in 0u32..128 {
        let sid = 2 * i + 1;
        srv_large.feed_frame(&hdr_f(sid, false, true, &req_blk)).unwrap();
        srv_large.feed_frame(&rst_f(sid)).unwrap();
    }
    // Stream 1 (oldest) and stream 255 (newest) are both retained -> StreamClosed.
    assert_eq!(srv_large.feed_frame(&data_f(1, true, b"late")), Err(H2Error::StreamClosed));
    assert_eq!(srv_large.feed_frame(&data_f(255, true, b"late")), Err(H2Error::StreamClosed));

    // 2. Small cap (4) evicts oldest peer-reset stream IDs FIFO -> ConnectionStreamClosed.
    let mut srv_small = super::common::srv_cfg(super::common::h2_cfg().with_max_rst_stream_per_conn(32).with_max_control_frames(100).with_max_peer_reset_streams(4));
    for i in 0u32..6 {
        let sid = 2 * i + 1;
        srv_small.feed_frame(&hdr_f(sid, false, true, &req_blk)).unwrap();
        srv_small.feed_frame(&rst_f(sid)).unwrap();
    }
    // Streams 1 and 3 were evicted; streams 5, 7, 9, 11 remain retained.
    assert_eq!(srv_small.feed_frame(&data_f(1, true, b"x")), Err(H2Error::ConnectionStreamClosed));
    assert_eq!(srv_small.feed_frame(&data_f(3, true, b"x")), Err(H2Error::ConnectionStreamClosed));
    assert_eq!(srv_small.feed_frame(&data_f(5, true, b"x")), Err(H2Error::StreamClosed));
    assert_eq!(srv_small.feed_frame(&data_f(11, true, b"x")), Err(H2Error::StreamClosed));

    // 3. Zero cap retains none -> ConnectionStreamClosed immediately.
    let mut srv_zero = super::common::srv_cfg(super::common::h2_cfg().with_max_peer_reset_streams(0));
    srv_zero.feed_frame(&hdr_f(1, false, true, &req_blk)).unwrap();
    srv_zero.feed_frame(&rst_f(1)).unwrap();
    assert_eq!(srv_zero.feed_frame(&data_f(1, true, b"x")), Err(H2Error::ConnectionStreamClosed));
}

#[test]
fn connection_stats_snapshot_and_hpack_encoder_getter() {
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_enable_push(true));
    let mut cli = super::common::cli_cfg(super::common::h2_cfg().with_enable_push(true));

    // Before any ColdQueues or OutboundEncoder allocation: O(1) read-only inspection.
    let s0: H2ConnectionStats = srv.stats();
    let s0_alias: ConnStats = s0; // Copy + exported from marbhttp_h2::conn
    assert_eq!(s0, s0_alias);
    assert_eq!(s0, H2ConnectionStats::default());
    assert!(srv.hpack_encoder().is_none());
    assert!(cli.hpack_encoder().is_none());

    // Exchange SETTINGS (client enables push; server has 1 pending settings ACK until acked).
    let (mut c2s, mut s2c) = (Vec::new(), Vec::new());
    cli.send_local_settings(&mut c2s).unwrap();
    srv.send_local_settings(&mut s2c).unwrap();
    assert_eq!(srv.stats().pending_settings_acks, 1);
    srv.feed_frame(&c2s).unwrap();
    cli.feed_frame(&s2c).unwrap();
    srv.feed_frame(&set_ack_f()).unwrap();
    assert_eq!(srv.stats().pending_settings_acks, 0);
    assert!(srv.stats().control_frame_streak >= 1);

    // Client sends request -> initializes client outbound encoder and server decoder table.
    let sid = send_req_sid(&mut cli, &mut srv, &post4(b"stats.example", b"/api"), false);
    assert!(cli.hpack_encoder().is_some());
    assert!(cli.hpack_encoder().unwrap().use_huffman());
    assert!(cli.stats().hpack_encoder_table_size > 0);
    assert_eq!(cli.stats().hpack_encoder_table_size, cli.hpack_encoder().unwrap().dynamic_table().size());
    assert_eq!(srv.stats().hpack_decoder_table_size, srv.hpack().dynamic_table().size());
    assert!(srv.stats().hpack_decoder_table_size > 0);
    assert!(srv.hpack_encoder().is_none());
    assert_eq!(srv.stats().hpack_encoder_table_size, 0);

    // Verify open stream counts.
    assert_eq!((cli.stats().active_streams, cli.stats().local_open_streams, cli.stats().remote_open_streams), (1, 1, 0));
    assert_eq!((srv.stats().active_streams, srv.stats().local_open_streams, srv.stats().remote_open_streams), (1, 0, 1));

    // Small DATA frame increments data_frame_overhead on server.
    c2s.clear();
    cli.send_data(sid, b"x", false, &mut c2s).unwrap();
    srv.feed_frame(&c2s).unwrap();
    assert!(srv.stats().data_frame_overhead > 0);

    // Server sends PUSH_PROMISE -> increments reserved_local_streams on server and reserved_remote_streams on client.
    s2c.clear();
    let pid = srv.send_push_promise(sid, &get4(b"stats.example", b"/pushed.js"), &mut s2c).unwrap();
    assert!(srv.hpack_encoder().is_some());
    assert_eq!(srv.stats().hpack_encoder_table_size, srv.hpack_encoder().unwrap().dynamic_table().size());
    cli.feed_frame(&s2c).unwrap();
    assert_eq!((srv.stats().active_streams, srv.stats().reserved_local_streams, srv.stats().reserved_remote_streams), (2, 1, 0));
    assert_eq!((cli.stats().active_streams, cli.stats().reserved_local_streams, cli.stats().reserved_remote_streams), (2, 0, 1));

    // Peer RST_STREAM increments rst_stream_count and decrements reserved stream count.
    c2s.clear();
    cli.send_rst_stream(pid, ErrorCode::Cancel, &mut c2s).unwrap();
    srv.feed_frame(&c2s).unwrap();
    assert_eq!((srv.stats().rst_stream_count, srv.stats().reserved_local_streams, srv.stats().active_streams), (1, 0, 1));
    assert_eq!((cli.stats().reserved_remote_streams, cli.stats().active_streams), (0, 1));
}

#[test]
fn config_use_huffman_toggle_controls_outbound_encoder() {
    assert!(super::common::h2_cfg().use_huffman);
    assert!(!super::common::h2_cfg().with_use_huffman(false).use_huffman);

    let hdrs = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"huffman.example.com"), (b":path", b"/v1/diagnostic/resource/path"), (b"x-custom-trace", b"aaaaaaaaaaaaaaaaaaaaaaaa")];

    let (mut cli_huff, mut cli_plain) = (super::common::cli_cfg(super::common::h2_cfg().with_use_huffman(true)), super::common::cli_cfg(super::common::h2_cfg().with_use_huffman(false)));
    let (mut srv_huff, mut srv_plain) = (srv(), srv());
    let (mut w_huff, mut w_plain) = (Vec::new(), Vec::new());

    cli_huff.send_request(&hdrs, true, &mut w_huff).unwrap();
    cli_plain.send_request(&hdrs, true, &mut w_plain).unwrap();

    assert!(cli_huff.hpack_encoder().unwrap().use_huffman());
    assert!(!cli_plain.hpack_encoder().unwrap().use_huffman());
    // Plain literal wire bytes contain raw ASCII value bytes and are longer than Huffman-compressed bytes.
    assert!(w_plain.len() > w_huff.len());
    assert!(w_plain.windows(b"aaaaaaaaaaaaaaaaaaaaaaaa".len()).any(|w| w == b"aaaaaaaaaaaaaaaaaaaaaaaa"));

    // Both decode cleanly on server to identical headers.
    srv_huff.feed_frame(&w_huff).unwrap();
    srv_plain.feed_frame(&w_plain).unwrap();
    let got_huff: Vec<_> = srv_huff.header_scratch().iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
    let got_plain: Vec<_> = srv_plain.header_scratch().iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
    assert_eq!(got_huff, got_plain);
    assert_eq!(got_plain.len(), hdrs.len());
}

#[test]
fn send_data_vectored_ring_buffer_multiframe_empty_and_rollback() {
    let (mut cli, mut srv) = (cli(), srv());
    let sid = send_req_sid(&mut cli, &mut srv, &post4(b"vec.test", b"/ring"), false);

    // 1. Ring-buffer two-slice send with interspersed empty slices.
    let mut wire = Vec::new();
    let w = cli.send_data_vectored(sid, &[b"", b"hello ", b"", b"world", b""], false, &mut wire).unwrap();
    assert_eq!(w, 9 + 11);
    let (Frame::Data { stream_id, end_stream, data, pad_len }, _) = pf(&wire) else { panic!("expected DATA") };
    assert_eq!((stream_id, end_stream, data, pad_len), (sid, false, b"hello world".as_slice(), 0));
    assert_eq!(srv.feed_frame(&wire).unwrap().0, H2Event::Data { stream_id: sid, data: b"hello world", end_stream: false });

    // 2. Multi-chunk send spanning remote_max_frame_size (16_384) packs into minimal full frames.
    let c1 = vec![b'A'; 10_000];
    let c2 = vec![b'B'; 10_000];
    let c3 = vec![b'C'; 5_000];
    wire.clear();
    let w2 = cli.send_data_vectored(sid, &[&c1, &[], &c2, &c3], false, &mut wire).unwrap();
    assert_eq!(w2, 2 * 9 + 25_000);
    let frames = collect_frames(&wire);
    assert_eq!(frames.len(), 2);
    let Frame::Data { data: d0, end_stream: es0, .. } = frames[0] else { panic!("expected DATA 0") };
    let Frame::Data { data: d1, end_stream: es1, .. } = frames[1] else { panic!("expected DATA 1") };
    assert_eq!((d0.len(), es0, d1.len(), es1), (16_384, false, 25_000 - 16_384, false));
    let mut reassembled = Vec::new();
    feed_all(&mut srv, &wire, |ev| {
        if let H2Event::Data { data, .. } = ev {
            reassembled.extend_from_slice(data);
        }
    });
    assert_eq!(&reassembled[..10_000], c1.as_slice());
    assert_eq!(&reassembled[10_000..20_000], c2.as_slice());
    assert_eq!(&reassembled[20_000..], c3.as_slice());

    // 3. BufferTooSmall rollback leaves sink, send windows, and stream state untouched.
    let win_before = (cli.conn_send_window(), cli.stream_send_window(sid));
    let mut tiny = [0u8; 10];
    let mut sink = SliceSink::new(&mut tiny);
    assert_eq!(cli.send_data_vectored(sid, &[b"1234", b"5678"], true, &mut sink), Err(H2Error::BufferTooSmall));
    assert_eq!((sink.len(), cli.conn_send_window(), cli.stream_send_window(sid), cli.stream_state(sid)), (0, win_before.0, win_before.1, StreamState::Open));

    // 4. Empty chunks and all-empty inner slices behave identically to send_data(..., &[], ...).
    wire.clear();
    assert_eq!(cli.send_data_vectored(sid, &[], false, &mut wire), Ok(9));
    assert_eq!(pf(&wire).0, Frame::Data { stream_id: sid, end_stream: false, data: b"", pad_len: 0 });
    wire.clear();
    assert_eq!(cli.send_data_vectored(sid, &[b"", b""], true, &mut wire), Ok(9));
    assert_eq!(pf(&wire).0, Frame::Data { stream_id: sid, end_stream: true, data: b"", pad_len: 0 });
    assert_eq!(cli.stream_state(sid), StreamState::HalfClosedLocal);
}

#[test]
fn send_data_vectored_partial_window_truncation_and_padding_rollback() {
    // 1. Partial window truncation sets END_STREAM only when all payload bytes are sent.
    let (mut cli, mut srv) = (cli(), srv());
    // Shrink peer initial window size to 10 bytes.
    cli.feed_frame(&set_f(&[Setting { id: SettingId::InitialWindowSize, value: 10 }])).unwrap();
    let sid = send_req_sid(&mut cli, &mut srv, &post4(b"part.test", b"/p"), false);
    let mut wire = Vec::new();
    let (sent, written) = cli.send_data_vectored_partial(sid, &[b"abcd", b"efgh", b"ijkl"], true, &mut wire).unwrap();
    assert_eq!((sent, written, cli.stream_state(sid)), (10, 19, StreamState::Open));
    assert_eq!(pf(&wire).0, Frame::Data { stream_id: sid, end_stream: false, data: b"abcdefghij", pad_len: 0 });

    // Window exhausted -> Ok((0, 0)), stream remains Open.
    wire.clear();
    assert_eq!(cli.send_data_vectored_partial(sid, &[b"kl"], true, &mut wire), Ok((0, 0)));
    assert_eq!(cli.stream_state(sid), StreamState::Open);

    // Replenish window -> remaining 2 bytes sent with END_STREAM.
    cli.feed_frame(&wu_f(sid, 10)).unwrap();
    let (sent2, written2) = cli.send_data_vectored_partial(sid, &[b"", b"k", b"l"], true, &mut wire).unwrap();
    assert_eq!((sent2, written2, cli.stream_state(sid)), (2, 11, StreamState::HalfClosedLocal));
    assert_eq!(pf(&wire).0, Frame::Data { stream_id: sid, end_stream: true, data: b"kl", pad_len: 0 });

    // Empty slices on send_data_vectored_partial emit empty DATA with END_STREAM.
    let sid2 = send_req_sid(&mut cli, &mut srv, &post4(b"part.test", b"/empty"), false);
    wire.clear();
    assert_eq!(cli.send_data_vectored_partial(sid2, &[b"", b""], true, &mut wire), Ok((0, 9)));
    assert_eq!((pf(&wire).0, cli.stream_state(sid2)), (Frame::Data { stream_id: sid2, end_stream: true, data: b"", pad_len: 0 }, StreamState::HalfClosedLocal));

    // 2. Padded vectored DATA with RandomRange + BufferTooSmall restores padding_rng_state deterministically.
    let pad_cfg = super::common::h2_cfg().with_outbound_padding(H2PaddingPolicy::RandomRange { min: 2, max: 14 });
    let mut c_a = H2Connection::new_client_with_seed(pad_cfg, 0xCAFE_BABE);
    let mut c_b = H2Connection::new_client_with_seed(pad_cfg, 0xCAFE_BABE);
    let mut dummy = Vec::new();
    let sa = c_a.send_request(&post4(b"pad.test", b"/v"), false, &mut dummy).unwrap();
    let sb = c_b.send_request(&post4(b"pad.test", b"/v"), false, &mut dummy).unwrap();

    // Force BufferTooSmall on c_a -> must roll back sink and restore padding_rng_state.
    let mut tiny = [0u8; 10];
    assert_eq!(c_a.send_data_vectored(sa, &[b"hello", b" world"], true, &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));

    // Now send identically on both c_a and c_b -> wire bytes must match bit-for-bit!
    let (mut wa, mut wb) = (Vec::new(), Vec::new());
    c_a.send_data_vectored(sa, &[b"hello", b" world"], true, &mut wa).unwrap();
    c_b.send_data_vectored(sb, &[b"hello", b" world"], true, &mut wb).unwrap();
    assert_eq!(wa, wb);
    let (Frame::Data { data, end_stream, pad_len, .. }, _) = pf(&wa) else { panic!("expected padded DATA") };
    assert!(data == b"hello world" && end_stream && (2..=14).contains(&pad_len));

    // BoundedVecSink path works without panics or partial writes.
    let mut c_c = super::common::cli_cfg(super::common::h2_cfg().with_outbound_padding(H2PaddingPolicy::Fixed(4)));
    dummy.clear();
    let sc = c_c.send_request(&post4(b"pad.test", b"/bvs"), false, &mut dummy).unwrap();
    let mut bvs_buf = Vec::new();
    let mut bvs = BoundedVecSink::new(&mut bvs_buf, 64);
    let wbvs = c_c.send_data_vectored(sc, &[b"ab", b"cd"], true, &mut bvs).unwrap();
    assert_eq!(wbvs, 9 + 1 + 4 + 4);
    let (Frame::Data { data, end_stream, pad_len, .. }, _) = pf(&bvs_buf) else { panic!("expected padded DATA") };
    assert_eq!((data, end_stream, pad_len), (b"abcd".as_slice(), true, 4));
}

#[test]
fn streaming_continuation_decoding_arbitrary_splits_and_early_guards() {
    // 1. Arbitrary 1-byte and multi-byte splits across HEADERS + CONTINUATION (mid-int, mid-string, mid-Huffman, empty CONTINUATION).
    let mut enc = HpackEncoder::new(4096);
    enc.set_max_table_size(2048);
    let mut wire_block = Vec::new();
    enc.encode_headers_with_modes(
        &[
            (b":method", b"GET", IndexingMode::Indexed),
            (b":scheme", b"https", IndexingMode::Indexed),
            (b":authority", b"stream-cont.example", IndexingMode::Indexed),
            (b":path", b"/streaming/continuation/boundary/test?k=value", IndexingMode::Indexed),
            (b"authorization", b"Bearer secret-token-12345", IndexingMode::NeverIndexed),
            (b"x-custom-alpha", b"alpha-value-with-huffman-compression", IndexingMode::Indexed),
            (b"x-custom-beta", b"beta-value-1234567890", IndexingMode::WithoutIndexing),
        ],
        &mut wire_block,
    );
    assert!(wire_block.len() > 20);

    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_max_continuation_frames(256).with_max_control_frames(1_000));
    // Split every single byte across HEADERS + N CONTINUATION frames, plus an empty CONTINUATION in the middle.
    let mut frags: Vec<&[u8]> = wire_block.chunks(1).collect();
    frags.insert(frags.len() / 2, b"");
    let first = frags[0];
    let first_f = hdr_f(1, true, false, first);
    let (ev0, _) = srv.feed_frame(&first_f).unwrap();
    assert_eq!(ev0, H2Event::ContinuationPending { stream_id: 1 });
    for (i, frag) in frags[1..].iter().enumerate() {
        let is_last = i + 1 == frags.len() - 1;
        let mut cf = Vec::new();
        encode_frame(&Frame::Continuation { stream_id: 1, end_headers: is_last, header_block: frag }, &mut cf).unwrap();
        let (ev, _) = srv.feed_frame(&cf).unwrap();
        if is_last {
            assert!(matches!(ev, H2Event::RequestHeaders { stream_id: 1, end_stream: true, .. }));
        } else {
            assert_eq!(ev, H2Event::ContinuationPending { stream_id: 1 });
        }
    }
    let decoded: Vec<(&[u8], &[u8], bool)> = srv.header_scratch().iter_with_never_indexed().collect();
    assert_eq!(decoded.len(), 7);
    assert_eq!(decoded[3], (b":path".as_slice(), b"/streaming/continuation/boundary/test?k=value".as_slice(), false));
    assert_eq!(decoded[4], (b"authorization".as_slice(), b"Bearer secret-token-12345".as_slice(), true));
    assert_eq!(decoded[6], (b"x-custom-beta".as_slice(), b"beta-value-1234567890".as_slice(), false));

    // 2. Early HPACK bomb rejection on the very first HEADERS fragment before END_HEADERS arrives.
    let mut bomb_srv = super::common::srv_cfg(super::common::h2_cfg().with_max_header_list_size(256));
    let mut bomb_enc = HpackEncoder::new(4096);
    let mut bomb_frag = Vec::new();
    let big_val = vec![b'a'; 128];
    bomb_enc.encode_into(&[(b"x-a", &big_val), (b"x-b", &big_val)], &mut bomb_frag);
    assert!(bomb_frag.len() <= 256); // Wire size fits, but decoded size (2*(3+128+32) = 326 > 256) exceeds limit immediately.
    assert_eq!(bomb_srv.feed_frame(&hdr_f(1, true, false, &bomb_frag)), Err(H2Error::HeaderListTooLarge));

    // 3. Truncated HPACK representation at END_HEADERS returns CompressionError.
    let mut trunc_srv = super::common::srv();
    let trunc_h = hdr_f(1, true, false, &wire_block[..wire_block.len() - 3]);
    let (ev, _) = trunc_srv.feed_frame(&trunc_h).unwrap();
    assert_eq!(ev, H2Event::ContinuationPending { stream_id: 1 });
    let mut end_cf = Vec::new();
    encode_frame(&Frame::Continuation { stream_id: 1, end_headers: true, header_block: &wire_block[wire_block.len() - 3..wire_block.len() - 1] }, &mut end_cf).unwrap();
    assert_eq!(trunc_srv.feed_frame(&end_cf), Err(H2Error::CompressionError));

    // 4. Interleaved non-CONTINUATION frame during streaming CONTINUATION returns ContinuationRequired.
    let mut ord_srv = super::common::srv();
    ord_srv.feed_frame(&hdr_f(1, true, false, &wire_block[..4])).unwrap();
    assert_eq!(ord_srv.feed_frame(&ping_f(false, *b"12345678")), Err(H2Error::ContinuationRequired));
}

#[test]
fn max_send_frame_size_caps_and_splits_all_outbound_frames() {
    // Clamping checks.
    assert_eq!(super::common::h2_cfg().with_max_send_frame_size(0).max_send_frame_size, 0);
    assert_eq!(super::common::h2_cfg().with_max_send_frame_size(10).max_send_frame_size, 64);
    assert_eq!(super::common::h2_cfg().with_max_send_frame_size(20_000_000).max_send_frame_size, MAX_MAX_FRAME_SIZE);

    let mut cli = super::common::cli_cfg(super::common::h2_cfg().with_max_send_frame_size(128));
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_max_continuation_frames(32));
    assert_eq!(cli.effective_max_send_frame_size(), 128);
    // Peer advertises 32 KiB, but local cap of 128 must still win.
    cli.feed_frame(&set1(SettingId::MaxFrameSize, 32_768)).unwrap();
    assert_eq!(cli.effective_max_send_frame_size(), 128);

    // 1. Oversized HEADERS automatically splits into HEADERS + CONTINUATION frames <= 128B each.
    let long_val = vec![b'v'; 300];
    let mut req_wire = Vec::new();
    let sid = cli.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"cap.test"), (b":path", b"/split"), (b"x-long", &long_val)], false, &mut req_wire).unwrap();
    let req_frames = collect_frames(&req_wire);
    assert!(req_frames.len() >= 2);
    for f in &req_frames {
        match f {
            Frame::Headers { header_block, .. } | Frame::Continuation { header_block, .. } => assert!(header_block.len() <= 128),
            other => panic!("unexpected frame: {other:?}"),
        }
    }
    let mut got_req = false;
    feed_all(&mut srv, &req_wire, |ev| {
        if matches!(ev, H2Event::RequestHeaders { stream_id, .. } if stream_id == sid) {
            got_req = true;
        }
    });
    assert!(got_req);

    // 2. DATA and vectored DATA split into frames <= 128B each and reassemble identically.
    let payload: Vec<u8> = (0..500u32).map(|i| (i % 251) as u8).collect();
    let mut data_wire = Vec::new();
    cli.send_data(sid, &payload[..250], false, &mut data_wire).unwrap();
    cli.send_data_vectored(sid, &[&payload[250..375], &payload[375..]], true, &mut data_wire).unwrap();
    let data_frames = collect_frames(&data_wire);
    assert!(data_frames.len() >= 4);
    let mut reassembled = Vec::new();
    for f in &data_frames {
        match f {
            Frame::Data { data, .. } => assert!(data.len() <= 128),
            other => panic!("unexpected frame: {other:?}"),
        }
    }
    feed_all(&mut srv, &data_wire, |ev| {
        if let H2Event::Data { data, .. } = ev {
            reassembled.extend_from_slice(data);
        }
    });
    assert_eq!(reassembled, payload);

    // 3. Non-splittable control/extension frames enforce the 128B cap.
    let mut out = Vec::new();
    assert_eq!(cli.send_goaway(0, ErrorCode::NoError, &[b'd'; 121], &mut out), Err(H2Error::FrameSizeError));
    assert_eq!(cli.send_extension_frame(0xF0, 0, 0, &[0u8; 129], &mut out), Err(H2Error::FrameSizeError));
    assert!(cli.send_extension_frame(0xF0, 0, 0, &[0u8; 128], &mut out).is_ok());
}

#[test]
fn rfc9113_cookie_crumbling_and_recombination_e2e_and_helpers() {
    // 1. Client with crumble_cookies splits `cookie` on `;` (trimming SP/HTAB, skipping empty crumbs) on the wire.
    let mut cli = super::common::cli_cfg(super::common::h2_cfg().with_crumble_cookies(true));
    let mut srv_raw = super::common::srv();
    let mut srv_comb = super::common::srv_cfg(super::common::h2_cfg().with_recombine_cookies(true));

    let mut wire = Vec::new();
    cli.send_request_with_modes(
        &[
            (b":method", b"GET", IndexingMode::Indexed),
            (b":scheme", b"https", IndexingMode::Indexed),
            (b":authority", b"cookie.test", IndexingMode::Indexed),
            (b":path", b"/items", IndexingMode::Indexed),
            (b"cookie", b"a=1; b=2; \tc=3\t; ; d=4", IndexingMode::NeverIndexed),
            (b"x-after", b"ok", IndexingMode::Indexed),
        ],
        true,
        &mut wire,
    )
    .unwrap();

    // Server without recombine_cookies sees 4 crumbled `cookie` headers, all NeverIndexed.
    srv_raw.feed_frame(&wire).unwrap();
    let raw_cookies: Vec<(&[u8], bool)> = srv_raw.header_scratch().iter_with_never_indexed().filter(|(n, _, _)| *n == b"cookie").map(|(_, v, ni)| (v, ni)).collect();
    assert_eq!(raw_cookies, vec![(b"a=1".as_slice(), true), (b"b=2".as_slice(), true), (b"c=3".as_slice(), true), (b"d=4".as_slice(), true)]);

    // Explicit write_recombined_cookie helper joins with "; ".
    let mut joined = Vec::new();
    assert_eq!(srv_raw.header_scratch().write_recombined_cookie(&mut joined), Ok(Some(18)));
    assert_eq!(joined, b"a=1; b=2; c=3; d=4");

    // Server with recombine_cookies automatically recombines into a single `cookie` header preserving position & NeverIndexed.
    srv_comb.feed_frame(&wire).unwrap();
    let comb_hdrs: Vec<(&[u8], &[u8], bool)> = srv_comb.header_scratch().iter_with_never_indexed().collect();
    assert_eq!(
        comb_hdrs,
        vec![
            (b":method".as_slice(), b"GET".as_slice(), false),
            (b":scheme", b"https", false),
            (b":authority", b"cookie.test", false),
            (b":path", b"/items", false),
            (b"cookie", b"a=1; b=2; c=3; d=4", true),
            (b"x-after", b"ok", false),
        ]
    );

    // 2. RequestHead / HeaderMap path also crumbles sensitive `Cookie` and recombines cleanly.
    let mut hm = HeaderMap::new();
    hm.append_sensitive(b"Cookie", b"sid=xyz; theme=dark").unwrap();
    hm.append(b"X-Trace", b"42").unwrap();
    let head = RequestHead::new(b"GET", b"/hm").unwrap().with_headers(hm);
    wire.clear();
    cli.send_request_head(&head, b"https", Some(b"cookie.test"), true, &mut wire).unwrap();
    srv_raw.feed_frame(&wire).unwrap();
    let raw_hm_cookies: Vec<&[u8]> = srv_raw.header_scratch().iter().filter(|(n, _)| *n == b"cookie").map(|(_, v)| v).collect();
    assert_eq!(raw_hm_cookies, vec![b"sid=xyz".as_slice(), b"theme=dark".as_slice()]);
    srv_comb.feed_frame(&wire).unwrap();
    let comb_hm_cookies: Vec<(&[u8], bool)> = srv_comb.header_scratch().iter_with_never_indexed().filter(|(n, _, _)| *n == b"cookie").map(|(_, v, ni)| (v, ni)).collect();
    assert_eq!(comb_hm_cookies, vec![(b"sid=xyz; theme=dark".as_slice(), true)]);
}

#[test]
fn send_data_vectored_segments_zero_copy_multiframe_and_partial() {
    let mut cli = super::common::cli_cfg(super::common::h2_cfg().with_max_send_frame_size(64));
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_initial_window_size(100));
    let mut s_wire = Vec::new();
    srv.send_local_settings(&mut s_wire).unwrap();
    cli.feed_frame(&s_wire).unwrap();

    // 1. Full zero-copy vectored emission across disjoint chunks + empty chunks + multi-frame split.
    let sid = send_req_sid(&mut cli, &mut srv, &post4(b"zc.test", b"/vec"), false);
    let c0 = b"first-chunk-0123456789";
    let c1 = [b'B'; 70]; // exceeds max_send_frame_size (64) -> splits into 64 + 6
    let c2 = b"tail";
    let chunks: [&[u8]; 4] = [c0.as_slice(), b"", &c1, c2.as_slice()];

    let mut segs = Vec::new();
    let wire_len = cli.send_data_vectored_segments(sid, &chunks, true, &mut segs).unwrap();
    assert_eq!(segs.len(), 4);
    assert_eq!(segs.iter().map(|s| s.wire_len()).sum::<usize>(), wire_len);
    // Verify true zero-copy: payload segments point directly into caller slices.
    assert_eq!(segs[0].payload_segment().as_ptr(), c0.as_ptr());
    assert_eq!(segs[1].payload_segment().as_ptr(), c1.as_ptr());
    assert_eq!(segs[2].payload_segment().as_ptr(), c1[64..].as_ptr());
    assert_eq!(segs[3].payload_segment().as_ptr(), c2.as_ptr());
    assert_eq!(cli.stream_state(sid), StreamState::HalfClosedLocal);

    let mut wire = Vec::new();
    marbhttp_h2::FrameSegments::for_each_batch_slice(&segs, |s| wire.extend_from_slice(s));
    assert_eq!(wire.len(), wire_len);
    let mut reassembled = Vec::new();
    let mut saw_end = false;
    feed_all(&mut srv, &wire, |ev| {
        if let H2Event::Data { stream_id, data, end_stream } = ev {
            assert_eq!(stream_id, sid);
            reassembled.extend_from_slice(data);
            saw_end |= end_stream;
        }
    });
    assert!(saw_end);
    let mut expected = Vec::new();
    expected.extend_from_slice(c0);
    expected.extend_from_slice(&c1);
    expected.extend_from_slice(c2);
    assert_eq!(reassembled, expected);

    // 2. Partial zero-copy vectored emission truncates cleanly at send window and defers END_STREAM.
    let mut cli2 = super::common::cli();
    let mut srv2 = super::common::srv_cfg(super::common::h2_cfg().with_initial_window_size(10));
    s_wire.clear();
    srv2.send_local_settings(&mut s_wire).unwrap();
    cli2.feed_frame(&s_wire).unwrap();
    let sid2 = send_req_sid(&mut cli2, &mut srv2, &post4(b"zc.test", b"/part"), false);
    let p0 = b"abcd";
    let p1 = b"efgh";
    let p2 = b"ijkl";
    segs.clear();
    let (sent, wlen) = cli2.send_data_vectored_segments_partial(sid2, &[p0, p1, p2], true, &mut segs).unwrap();
    assert_eq!((sent, cli2.stream_state(sid2)), (10, StreamState::Open));
    assert_eq!(segs.len(), 3);
    assert_eq!(segs[0].payload_segment(), b"abcd");
    assert_eq!(segs[1].payload_segment(), b"efgh");
    assert_eq!(segs[2].payload_segment(), b"ij");
    assert_eq!(segs[2].payload_segment().as_ptr(), p2.as_ptr());
    assert_eq!(wlen, 3 * 9 + 10);

    // Window exhausted -> (0, 0) without pushing segments.
    segs.clear();
    assert_eq!(cli2.send_data_vectored_segments_partial(sid2, &[b"kl"], true, &mut segs), Ok((0, 0)));
    assert!(segs.is_empty());

    // Replenish window -> final 2 bytes sent with END_STREAM.
    cli2.feed_frame(&wu_f(sid2, 10)).unwrap();
    let (sent2, wlen2) = cli2.send_data_vectored_segments_partial(sid2, &[b"", &p2[2..]], true, &mut segs).unwrap();
    assert_eq!((sent2, wlen2, cli2.stream_state(sid2)), (2, 11, StreamState::HalfClosedLocal));
    assert_eq!(segs.len(), 1);
    assert_eq!(segs[0].payload_segment().as_ptr(), p2[2..].as_ptr());
}

#[test]
fn feed_frames_batch_progress_preserves_consumed_offset_on_mid_batch_error() {
    let mut cli = super::common::cli();
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_require_preface(false));
    let req = get4(b"batch.test", b"/ok");

    // Build 3 consecutive complete HEADERS frames in one buffer.
    let mut wire = Vec::new();
    let s1 = cli.send_request(&req, true, &mut wire).unwrap();
    let len1 = wire.len();
    let s2 = cli.send_request(&req, true, &mut wire).unwrap();
    let len12 = wire.len();
    let s3 = cli.send_request(&req, true, &mut wire).unwrap();
    let len123 = wire.len();

    // 1. on_event returns an error on frame #2 after feed_frame already committed frame #2.
    let mut seen = Vec::new();
    let err = srv
        .feed_frames_batch_progress(&wire, |ev, _| {
            if let H2Event::RequestHeaders { stream_id, .. } = ev {
                seen.push(stream_id);
                if stream_id == s2 {
                    return Err(H2Error::RefusedStream);
                }
            }
            Ok(())
        })
        .unwrap_err();
    assert_eq!((err.error, err.frames_consumed, err.bytes_consumed), (H2Error::RefusedStream, 2, len12));
    assert_eq!(seen, vec![s1, s2]);

    // Caller advances buffer by err.bytes_consumed and resumes safely on frame #3.
    let (rem_frames, rem_bytes) = srv
        .feed_frames_batch_progress(&wire[err.bytes_consumed..], |ev, _| {
            if let H2Event::RequestHeaders { stream_id, .. } = ev {
                seen.push(stream_id);
            }
            Ok(())
        })
        .unwrap();
    assert_eq!((rem_frames, rem_bytes), (1, len123 - len12));
    assert_eq!(seen, vec![s1, s2, s3]);
    assert_eq!(srv.active_stream_count(), 3);

    // 2. feed_frame returns a stream-scoped error mid-batch (DATA on half-closed-remote s1) followed by a valid PING frame.
    let mut wire2 = Vec::new();
    let ping1 = ping_f(false, *b"11111111");
    let bad_data = data_f(s1, false, b"late");
    let ping2 = ping_f(false, *b"22222222");
    wire2.extend_from_slice(&ping1);
    wire2.extend_from_slice(&bad_data);
    wire2.extend_from_slice(&ping2);

    let mut pings = Vec::new();
    let err2 = srv
        .feed_frames_batch_progress(&wire2, |ev, _| {
            if let H2Event::Ping { opaque_data, .. } = ev {
                pings.push(opaque_data);
            }
            Ok(())
        })
        .unwrap_err();
    assert_eq!((err2.error, err2.frames_consumed, err2.bytes_consumed), (H2Error::StreamClosed, 1, ping1.len() + bad_data.len()));
    assert_eq!(pings, vec![*b"11111111"]);

    // Advance past consumed bytes (including the skipped bad DATA frame) and process trailing PING cleanly.
    let (rem_frames2, rem_bytes2) = srv
        .feed_frames_batch_progress(&wire2[err2.bytes_consumed..], |ev, _| {
            if let H2Event::Ping { opaque_data, .. } = ev {
                pings.push(opaque_data);
            }
            Ok(())
        })
        .unwrap();
    assert_eq!((rem_frames2, rem_bytes2), (1, ping2.len()));
    assert_eq!(pings, vec![*b"11111111", *b"22222222"]);

    // 3. Connection-level frame size error mid-batch reports exact bytes consumed prior to the rejected header.
    let mut wire3 = Vec::new();
    wire3.extend_from_slice(&ping1);
    let mut bad_hdr = [0u8; 9];
    // 24-bit length 0x005000 (20_480 > 16_384 max_frame_size) for DATA frame on stream 3.
    bad_hdr[0..3].copy_from_slice(&[0x00, 0x50, 0x00]);
    bad_hdr[8] = 3;
    wire3.extend_from_slice(&bad_hdr);
    let err3 = srv.feed_frames_batch_progress(&wire3, |_, _| Ok(())).unwrap_err();
    assert_eq!((err3.error, err3.frames_consumed, err3.bytes_consumed), (H2Error::FrameSizeError, 1, ping1.len()));
    assert!(len1 > 0);
}

#[test]
fn send_data_segments_partial_zero_window_backpressure_parity() {
    // 1. Zero peer stream window -> Ok((FrameSegments::empty(), 0)) and Ok((0, 0)) without FlowControlError.
    let mut cli = super::common::cli();
    let mut srv = super::common::srv_cfg(super::common::h2_cfg().with_initial_window_size(0));
    let mut s_wire = Vec::new();
    srv.send_local_settings(&mut s_wire).unwrap();
    cli.feed_frame(&s_wire).unwrap();

    let sid = send_req_sid(&mut cli, &mut srv, &post4(b"zwin.test", b"/up"), false);
    let (empty_seg, sent0) = cli.send_data_segments_partial(sid, b"hello", true).unwrap();
    assert_eq!((empty_seg, sent0), (marbhttp_h2::FrameSegments::empty(), 0));
    assert!(empty_seg.is_empty());
    assert_eq!(empty_seg.wire_len(), 0);
    assert_eq!(empty_seg.as_slices().1, 0);
    let mut sink = Vec::new();
    assert_eq!(empty_seg.write_to_sink(&mut sink).unwrap(), 0);
    assert!(sink.is_empty());
    assert_eq!(cli.stream_state(sid), StreamState::Open);

    let mut vec_segs = Vec::new();
    assert_eq!(cli.send_data_vectored_segments_partial(sid, &[b"he", b"llo"], true, &mut vec_segs), Ok((0, 0)));
    assert!(vec_segs.is_empty());
    assert_eq!(cli.stream_state(sid), StreamState::Open);

    // Empty payload (0 bytes) with end_stream=false emits a 0-length DATA frame (matching send_data_partial).
    let (zero_frame, zero_sent) = cli.send_data_segments_partial(sid, b"", false).unwrap();
    assert_eq!((zero_sent, zero_frame.wire_len(), zero_frame.is_empty()), (0, 9, false));
    assert_eq!(cli.stream_state(sid), StreamState::Open);

    // Grant 3 bytes of stream window -> partial send of 3 bytes, then zero-window backpressure again, then finish.
    cli.feed_frame(&wu_f(sid, 3)).unwrap();
    let (seg1, sent1) = cli.send_data_segments_partial(sid, b"hello", true).unwrap();
    assert_eq!((sent1, seg1.payload_segment(), cli.stream_state(sid)), (3, b"hel".as_slice(), StreamState::Open));
    let (seg_bp, sent_bp) = cli.send_data_segments_partial(sid, b"lo", true).unwrap();
    assert_eq!((seg_bp, sent_bp, cli.stream_state(sid)), (marbhttp_h2::FrameSegments::empty(), 0, StreamState::Open));

    cli.feed_frame(&wu_f(sid, 2)).unwrap();
    let (seg2, sent2) = cli.send_data_segments_partial(sid, b"lo", true).unwrap();
    assert_eq!((sent2, seg2.payload_segment(), cli.stream_state(sid)), (2, b"lo".as_slice(), StreamState::HalfClosedLocal));

    // 2. Zero connection send window (stream window > 0) -> zero progress on both partial segment encoders.
    let mut cli_c = super::common::cli();
    let mut srv_c = super::common::srv();
    let sid_a = send_req_sid(&mut cli_c, &mut srv_c, &post4(b"cwin.test", b"/a"), false);
    let sid_b = send_req_sid(&mut cli_c, &mut srv_c, &post4(b"cwin.test", b"/b"), false);
    let drain = vec![b'x'; 65_535];
    let mut scratch = Vec::new();
    cli_c.send_data(sid_a, &drain, true, &mut scratch).unwrap();
    assert_eq!(cli_c.conn_send_window(), 0);

    let (c_empty, c_sent) = cli_c.send_data_segments_partial(sid_b, b"blocked", true).unwrap();
    assert_eq!((c_empty, c_sent, cli_c.stream_state(sid_b)), (marbhttp_h2::FrameSegments::empty(), 0, StreamState::Open));
    vec_segs.clear();
    assert_eq!(cli_c.send_data_vectored_segments_partial(sid_b, &[b"blo", b"cked"], true, &mut vec_segs), Ok((0, 0)));
    assert!(vec_segs.is_empty());
    assert_eq!(cli_c.stream_state(sid_b), StreamState::Open);
}

#[test]
fn frame_segments_control_constructors_match_encode_frame() {
    use marbhttp_h2::{encode_frame, ErrorCode, Frame, FrameSegments};
    let mut flat = Vec::new();
    let mut segs = Vec::new();
    encode_frame(&Frame::WindowUpdate { stream_id: 1, increment: 4096 }, &mut flat).unwrap();
    FrameSegments::encode_window_update(1, 4096).unwrap().for_each_slice(|s| segs.extend_from_slice(s));
    assert_eq!(segs, flat);

    flat.clear();
    segs.clear();
    encode_frame(&Frame::Ping { opaque_data: *b"12345678", ack: true }, &mut flat).unwrap();
    FrameSegments::encode_ping(*b"12345678", true).for_each_slice(|s| segs.extend_from_slice(s));
    assert_eq!(segs, flat);

    flat.clear();
    segs.clear();
    encode_frame(&Frame::RstStream { stream_id: 3, error_code: ErrorCode::Cancel }, &mut flat).unwrap();
    FrameSegments::encode_rst_stream(3, ErrorCode::Cancel).unwrap().for_each_slice(|s| segs.extend_from_slice(s));
    assert_eq!(segs, flat);

    flat.clear();
    segs.clear();
    encode_frame(&Frame::Settings { ack: true, payload: &[] }, &mut flat).unwrap();
    FrameSegments::encode_settings_ack().for_each_slice(|s| segs.extend_from_slice(s));
    assert_eq!(segs, flat);
}

#[cfg(feature = "std")]
#[test]
fn write_batch_vectored_all_coalesces_120_streams() {
    use marbhttp_h2::{FrameSegments, FRAME_HEADER_LEN};
    let payload = b"abc";
    let batch: Vec<_> = (0..120u32).map(|i| FrameSegments::encode_data(i * 2 + 1, false, payload, 0).unwrap()).collect();
    let mut out = Vec::new();
    let written = FrameSegments::write_batch_vectored_all(&batch, &mut out).unwrap();
    assert_eq!(written, 120 * (FRAME_HEADER_LEN + payload.len()));
    assert_eq!(out.len(), written);
}

#[test]
fn frame_segments_altsvc_long_origin_and_window_update_error_parity() {
    use marbhttp_h2::{encode_frame, parse_frame, Frame, FrameSegments, H2Error, MAX_WINDOW_SIZE, MIN_MAX_FRAME_SIZE};

    // 1. ALTSVC with origin > 7 bytes must be accepted by FrameSegments and match encode_frame byte-for-byte.
    let origin = b"https://long-origin.example.com:8443";
    let field_value = b"h3=\":443\"; ma=3600";
    let frame = Frame::AltSvc { stream_id: 0, origin, field_value };
    let segs = FrameSegments::encode_frame(&frame).unwrap();
    let mut flat = Vec::new();
    encode_frame(&frame, &mut flat).unwrap();
    let mut gathered = Vec::new();
    segs.for_each_slice(|s| gathered.extend_from_slice(s));
    assert_eq!(gathered, flat);
    assert_eq!(segs.wire_len(), flat.len());
    let mut via_sink = Vec::new();
    assert_eq!(segs.write_to_sink(&mut via_sink).unwrap(), flat.len());
    assert_eq!(via_sink, flat);
    #[cfg(feature = "std")]
    {
        let mut via_vec = Vec::new();
        assert_eq!(segs.write_vectored_all(&mut via_vec).unwrap(), flat.len());
        assert_eq!(via_vec, flat);
    }
    let (decoded, consumed) = parse_frame(&gathered, MIN_MAX_FRAME_SIZE).unwrap();
    assert_eq!((decoded, consumed), (frame, flat.len()));

    // 2. WINDOW_UPDATE error code parity between FrameSegments::encode_window_update,
    //    FrameSegments::encode_frame, and encode_frame.
    let cases = [(0x8000_0001u32, 1u32, H2Error::InvalidStreamId), (0u32, 0u32, H2Error::WindowOverflow), (1u32, 0u32, H2Error::WindowOverflow), (1u32, MAX_WINDOW_SIZE + 1, H2Error::WindowOverflow)];
    for (stream_id, increment, expected) in cases {
        let mut buf = Vec::new();
        assert_eq!(FrameSegments::encode_window_update(stream_id, increment), Err(expected));
        assert_eq!(FrameSegments::encode_frame(&Frame::WindowUpdate { stream_id, increment }), Err(expected));
        assert_eq!(encode_frame(&Frame::WindowUpdate { stream_id, increment }, &mut buf), Err(expected));
        assert!(buf.is_empty());
    }
}
