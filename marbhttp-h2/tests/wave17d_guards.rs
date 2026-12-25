marbhttp_header_secure::compact_items! { mod common; #[path = "common/hdr.rs"] mod hdr; use common::enc_headers; use marbhttp_h2::{parse_frame, ByteSink, ErrorCode, Frame, H2Config, H2Connection, H2Error, StreamPriority, MIN_MAX_FRAME_SIZE}; use marbhttp_header_secure::SliceSink; }

fn encode_headers_frame(stream_id: u32, headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    hdr::hdr_f(stream_id, true, true, &enc_headers(headers, 0))
}

#[test]
fn feed_frame_into_preserves_stream_error_and_queues_rst_on_tiny_sink() {
    let mut conn = H2Connection::new(H2Config::new());
    let bad_hdrs = encode_headers_frame(1, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/bad"), (b"connection", b"keep-alive")]);

    let mut tiny = [0u8; 4];
    let mut sink = SliceSink::new(&mut tiny);
    let err = conn.feed_frame_into(&bad_hdrs, &mut sink).unwrap_err();
    assert_eq!(err.error, H2Error::ForbiddenHeader);
    assert_eq!(err.consumed, bad_hdrs.len());
    assert_eq!(err.written, 0);
    assert_eq!(sink.len(), 0);

    // Still too small: drain_pending_into fails atomically without dropping the queued reply.
    let mut tiny2 = [0u8; 4];
    assert_eq!(conn.drain_pending_into(&mut SliceSink::new(&mut tiny2)), Err(H2Error::BufferTooSmall));

    // Sufficient sink drains the queued RST_STREAM frame.
    let mut out = Vec::new();
    assert_eq!(conn.drain_pending_into(&mut out), Ok(13));
    assert_eq!(parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap().0, Frame::RstStream { stream_id: 1, error_code: ErrorCode::ProtocolError });
    assert_eq!(conn.drain_pending_into(&mut out), Ok(0));
}

#[test]
fn feed_frame_into_preserves_conn_error_and_queues_goaway_on_tiny_sink() {
    let mut conn = H2Connection::new(H2Config::new());
    // Open stream 1 so GOAWAY records last_remote_stream_id = 1.
    let ok_hdrs = encode_headers_frame(1, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/ok")]);
    let mut sink_ok = Vec::new();
    conn.feed_frame_into(&ok_hdrs, &mut sink_ok).unwrap();

    // WINDOW_UPDATE with increment 0 on stream 0 triggers connection-level ProtocolError -> GOAWAY.
    let bad_wu = [0, 0, 4, 0x8, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut tiny = [0u8; 4];
    let mut sink = SliceSink::new(&mut tiny);
    let err = conn.feed_frame_into(&bad_wu, &mut sink).unwrap_err();
    assert_eq!(err.error, H2Error::ProtocolError);
    assert_eq!(err.written, 0);
    assert_eq!(sink.len(), 0);

    let mut out = Vec::new();
    assert_eq!(conn.drain_pending_into(&mut out), Ok(17));
    assert_eq!(parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap().0, Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::ProtocolError, debug_data: &[] });
    assert_eq!(conn.drain_pending_into(&mut out), Ok(0));
}

#[test]
fn urgency_buckets_stream_queues_overflow_compaction_and_priority_order() {
    let mut conn = H2Connection::new(H2Config::new().with_max_concurrent_streams(64));
    // Open 16 streams (8 inline + 8 overflow) with varying urgencies.
    for i in 0..16u32 {
        let sid = i * 2 + 1;
        let wire = encode_headers_frame(sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")]);
        conn.feed_frame(&wire).unwrap();
        let u = (7 - (i % 8)) as u8;
        assert!(conn.set_stream_priority(sid, StreamPriority::new(u, (i & 1) != 0)));
        assert!(conn.set_stream_data_ready(sid, true));
    }

    // Highest urgency (u = 0) streams are i = 7 (sid 15) and i = 15 (sid 31).
    assert_eq!(conn.next_writable_stream(), Some(15));
    assert_eq!(conn.next_ready_writable_stream(), Some(15));

    // Close overflow middle/head/tail streams to exercise swap-remove compaction & remap_slot.
    for sid in [19u32, 23, 17, 31, 29, 25] {
        conn.close_local(sid);
    }
    assert_eq!(conn.active_stream_count(), 10);
    // Stream 15 (u=0) is still alive and highest priority.
    assert_eq!(conn.next_writable_stream(), Some(15));
    assert_eq!(conn.next_ready_writable_stream(), Some(15));

    // Close remaining streams in priority order and verify every single one is returned cleanly.
    let mut drained = Vec::new();
    while let Some(sid) = conn.next_writable_stream() {
        drained.push(sid);
        conn.close_local(sid);
    }
    assert_eq!(drained.len(), 10);
    assert_eq!(conn.active_stream_count(), 0);
    assert_eq!(conn.next_ready_writable_stream(), None);
}

marbhttp_header_secure::compact_items! {
#[test] fn wave21a_h2_error_hash_and_event_helpers() {
    use marbhttp_h2::{H2Event, StreamErrorContext}; use std::collections::HashSet;
    let (mut errs, mut ctxs, mut conn) = (HashSet::new(), HashSet::new(), H2Connection::new(H2Config::new()));
    errs.insert(H2Error::ProtocolError); errs.insert(H2Error::HeaderSecurity(marbhttp_header_secure::SecureError::UnexpectedBody));
    ctxs.insert(StreamErrorContext { stream_id: 1, error_code: ErrorCode::Cancel, error: H2Error::StreamClosed });
    let req = encode_headers_frame(1, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")]);
    let (ev, _) = conn.feed_frame(&req).unwrap();
    let ping = H2Event::Ping { ack: false, opaque_data: [0; 8] };
    assert_eq!((errs.len(), ctxs.len(), ev.stream_id(), ev.is_end_stream(), ping.stream_id(), ping.is_end_stream()), (2, 1, Some(1), true, None, false));
}
}
