//! Regression and performance guard tests for Wave 25c (`marbhttp-h2` scheduler, HPACK, framing, and `h2c` upgrade).

use marbhttp_h2::{
    encode_frame, encode_settings, validate_h2_request, Frame, FrameType, H2Config, H2Connection, H2Error, H2Event, HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, Setting, SettingId, StreamPriority,
};
use marbhttp_header_secure::{SecureConfig, SliceSink};

fn open_get_stream(conn: &mut H2Connection, enc: &mut HpackEncoder, sid: u32, end_stream: bool) {
    let mut block = Vec::new();
    enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")], &mut block);
    let mut wire = Vec::new();
    encode_frame(&Frame::Headers { stream_id: sid, end_stream, end_headers: true, priority: None, header_block: &block, pad_len: 0 }, &mut wire).unwrap();
    let (ev, n) = conn.feed_frame(&wire).unwrap();
    assert_eq!(n, wire.len());
    assert!(matches!(ev, H2Event::RequestHeaders { stream_id, .. } if stream_id == sid));
}

#[test]
fn o1_scheduler_head_close_remap_4000_streams_preserves_fifo() {
    const N: u32 = 4_000;
    let cfg = H2Config::new().with_require_preface(false).with_max_concurrent_streams(N + 16);
    let mut conn = H2Connection::new(cfg);
    let mut enc = HpackEncoder::default();

    for i in 0..N {
        let sid = i * 2 + 1;
        open_get_stream(&mut conn, &mut enc, sid, true);
        assert!(conn.set_stream_data_ready(sid, true));
    }
    // Materialize writable queue explicitly via a same-urgency/changed-urgency priority update.
    assert!(conn.set_stream_priority(1, StreamPriority::new(2, false)));
    assert!(conn.set_stream_priority(1, StreamPriority::new(3, false)));
    // Stream 1 moved to tail of urgency 3; head is now stream 3.
    assert_eq!(conn.next_writable_stream(), Some(3));
    assert_eq!(conn.next_ready_writable_stream(), Some(3));

    // Closing the bucket head repeatedly forces swap-remove compaction of the tail slot (which can
    // itself be a bucket head or tail). Verify O(1) remap preserves FIFO order across 500 closes.
    for i in 1..501u32 {
        let head_sid = i * 2 + 1;
        assert_eq!(conn.next_writable_stream(), Some(head_sid));
        assert_eq!(conn.next_ready_writable_stream(), Some(head_sid));
        conn.close_local(head_sid);
    }
    assert_eq!(conn.next_writable_stream(), Some(501 * 2 + 1));
    assert_eq!(conn.next_ready_writable_stream(), Some(501 * 2 + 1));
    assert_eq!(conn.active_stream_count(), (N - 500) as usize);
}

#[test]
fn o1_lazy_next_writable_stream_at_1024_streams_and_window_updates() {
    const N: u32 = 1_024;
    let cfg = H2Config::new().with_require_preface(false).with_max_concurrent_streams(N + 16);
    let mut conn = H2Connection::new(cfg);
    let mut enc = HpackEncoder::default();

    for i in 0..N {
        open_get_stream(&mut conn, &mut enc, i * 2 + 1, true);
    }
    // Pure lazy mode: repeated next_writable_stream() queries must be O(1) and return stream 1.
    for _ in 0..10_000 {
        assert_eq!(conn.next_writable_stream(), Some(1));
    }
    // Closing stream 1 transitions cleanly to stream 3.
    conn.close_local(1);
    assert_eq!(conn.next_writable_stream(), Some(3));

    // Peer shrinks SETTINGS_INITIAL_WINDOW_SIZE to 0 -> all streams become blocked.
    let mut wire = Vec::new();
    encode_settings(&[Setting { id: SettingId::InitialWindowSize, value: 0 }], &mut wire).unwrap();
    conn.feed_frame(&wire).unwrap();
    assert_eq!(conn.next_writable_stream(), None);

    // Peer restores SETTINGS_INITIAL_WINDOW_SIZE > 0 -> stream 3 becomes writable again.
    wire.clear();
    encode_settings(&[Setting { id: SettingId::InitialWindowSize, value: 65_535 }], &mut wire).unwrap();
    conn.feed_frame(&wire).unwrap();
    assert_eq!(conn.next_writable_stream(), Some(3));
}

#[test]
fn hpack_encoder_compaction_repeated_names_and_wide_dyn_index_roundtrip() {
    // Small table (1024 B) forces frequent arena compactions and evictions with repeated names.
    let mut enc = HpackEncoder::new(1024);
    let mut dec = HpackDecoder::new(1024);
    let mut scratch = HeaderBlockScratch::new();
    let mut buf = Vec::new();

    for i in 0..1_500u32 {
        let path = format!("/v1/items/{i}?page={}", i % 17);
        let req_id = format!("req-{i:08x}");
        let trace = format!("trace-{:016x}", (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let headers: [(&[u8], &[u8]); 7] = [
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"api.example.com"),
            (b":path", path.as_bytes()),
            (b"x-request-id", req_id.as_bytes()),
            (b"x-trace-id", trace.as_bytes()),
            (b"x-tenant", b"acme-corp"),
        ];
        buf.clear();
        enc.encode_into(&headers, &mut buf);
        dec.decode_into(&buf, &mut scratch, 65_536).unwrap();
        assert_eq!(scratch.len(), headers.len());
        for (idx, &(k, v)) in headers.iter().enumerate() {
            assert_eq!(scratch.get(idx), Some((k, v)));
        }
    }

    // Large table (16 KiB) with > 70 resident dynamic entries exercises multi-byte indexed hits
    // (didx >= 127) inside encode_warm_dyn_miss.
    let mut big_enc = HpackEncoder::new(16_384);
    let mut big_dec = HpackDecoder::new(16_384);
    let mut pairs: Vec<(String, String)> = Vec::new();
    for i in 0..90u32 {
        pairs.push((format!("x-hdr-{i:02}"), format!("val-{i:04}")));
    }
    let refs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
    // Cold pass inserts all 90 entries (so oldest entries have dynamic index >= 62 + 65 = 127).
    buf.clear();
    big_enc.encode_into(&refs, &mut buf);
    big_dec.decode_into(&buf, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), refs.len());
    // Warm pass hits both single-byte (<127) and multi-byte (>=127) dynamic indices.
    let mut warm_buf = Vec::new();
    big_enc.encode_into(&refs, &mut warm_buf);
    assert!(warm_buf.len() < buf.len() / 2);
    big_dec.decode_into(&warm_buf, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), refs.len());
    for (idx, &(k, v)) in refs.iter().enumerate() {
        assert_eq!(scratch.get(idx), Some((k, v)));
    }
}

#[test]
fn hpack_decode_mixed_wide_24_headers_and_never_indexed_parity() {
    let mut enc = HpackEncoder::default();
    let mut dec = HpackDecoder::default();
    let mut scratch = HeaderBlockScratch::new();
    let sec_cfg = SecureConfig::new();

    // Warm dynamic table with common headers.
    let mut warm = Vec::new();
    enc.encode_into(&[(b":authority", b"svc.example.com"), (b"user-agent", b"wave25c/1.0"), (b"accept", b"application/json"), (b"x-region", b"us-west-2")], &mut warm);
    dec.decode_into(&warm, &mut scratch, 65_536).unwrap();

    // Mixed block: literal :path BEFORE dynamic indexed headers.
    let mut mixed = Vec::new();
    enc.encode_headers_with_modes(
        &[
            (b":method", b"POST", IndexingMode::Indexed),
            (b":scheme", b"https", IndexingMode::Indexed),
            (b":authority", b"svc.example.com", IndexingMode::Indexed),
            (b":path", b"/v2/orders/98765", IndexingMode::WithoutIndexing),
            (b"user-agent", b"wave25c/1.0", IndexingMode::Indexed),
            (b"accept", b"application/json", IndexingMode::Indexed),
            (b"x-region", b"us-west-2", IndexingMode::Indexed),
            (b"content-length", b"42", IndexingMode::WithoutIndexing),
        ],
        &mut mixed,
    );
    dec.decode_into(&mixed, &mut scratch, 65_536).unwrap();
    let head = validate_h2_request(&scratch, &sec_cfg).unwrap();
    assert_eq!(head.header_count, 8);
    assert_eq!(head.content_length, Some(42));
    assert_eq!(head.path(&scratch), Some(b"/v2/orders/98765".as_slice()));

    // Wide 24-header request with content-length at index 20 and never-indexed at index 22.
    let mut wide_hdrs: Vec<(String, String, IndexingMode)> = vec![
        (":method".into(), "POST".into(), IndexingMode::Indexed),
        (":scheme".into(), "https".into(), IndexingMode::Indexed),
        (":authority".into(), "svc.example.com".into(), IndexingMode::Indexed),
        (":path".into(), "/v2/wide".into(), IndexingMode::WithoutIndexing),
    ];
    for i in 0..16 {
        wide_hdrs.push((format!("x-f-{i:02}"), format!("v-{i:02}"), IndexingMode::WithoutIndexing));
    }
    wide_hdrs.push(("content-length".into(), "128".into(), IndexingMode::WithoutIndexing));
    wide_hdrs.push(("x-extra-1".into(), "ok".into(), IndexingMode::WithoutIndexing));
    wide_hdrs.push(("x-secret".into(), "top-secret".into(), IndexingMode::NeverIndexed));
    wide_hdrs.push(("x-extra-2".into(), "done".into(), IndexingMode::WithoutIndexing));
    assert_eq!(wide_hdrs.len(), 24);

    let wide_refs: Vec<(&[u8], &[u8], IndexingMode)> = wide_hdrs.iter().map(|(k, v, m)| (k.as_bytes(), v.as_bytes(), *m)).collect();
    let mut wide_wire = Vec::new();
    enc.encode_headers_with_modes(&wide_refs, &mut wide_wire);
    dec.decode_into(&wide_wire, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), 24);
    assert!(scratch.is_never_indexed(22));
    assert!(!scratch.is_never_indexed(21));
    let head = validate_h2_request(&scratch, &sec_cfg).unwrap();
    assert_eq!(head.header_count, 24);
    assert_eq!(head.content_length, Some(128));

    // Wide 20-header request with a forbidden header (`connection`) at index 18 must be rejected.
    let mut bad_wide = wide_refs[..18].to_vec();
    bad_wide.push((b"connection", b"keep-alive", IndexingMode::WithoutIndexing));
    bad_wide.push((b"x-tail", b"1", IndexingMode::WithoutIndexing));
    let mut bad_wire = Vec::new();
    enc.encode_headers_with_modes(&bad_wide, &mut bad_wire);
    dec.decode_into(&bad_wire, &mut scratch, 65_536).unwrap();
    assert!(validate_h2_request(&scratch, &sec_cfg).is_err());
}

#[test]
fn frame_type_lut_single_parse_feed_into_and_h2c_max_target_zero_parity() {
    // Exhaustive FrameType u8 LUT roundtrip.
    for b in 0u8..=255 {
        assert_eq!(FrameType::from_u8(b).as_u8(), b);
    }
    assert_eq!(FrameType::from_u8(0x0), FrameType::Data);
    assert_eq!(FrameType::from_u8(0x11), FrameType::PriorityUpdatePush);
    assert_eq!(FrameType::from_u8(0xfe), FrameType::Unknown(0xfe));

    // feed_frame_into bounded SliceSink precheck parity.
    let mut conn = H2Connection::new(H2Config::new().with_require_preface(false));
    let mut settings = Vec::new();
    encode_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 64 }], &mut settings).unwrap();
    let mut tiny = [0u8; 4];
    let err = conn.feed_frame_into(&settings, &mut SliceSink::new(&mut tiny)).unwrap_err();
    assert_eq!((err.error, err.consumed, err.written), (H2Error::BufferTooSmall, 0, 0));
    let mut ok_buf = [0u8; 16];
    let out = conn.feed_frame_into(&settings, &mut SliceSink::new(&mut ok_buf)).unwrap();
    assert_eq!((out.consumed, out.written), (settings.len(), 9));

    // from_h2c_upgrade with max_target == 0 must reject root path "/" on both fast & slow paths.
    let cfg = H2Config::new().with_header_security(SecureConfig::new().with_max_target(0));
    let fast_req = b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    let slow_req = b"OPTIONS / HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    assert!(H2Connection::from_h2c_upgrade(cfg, fast_req).is_err());
    assert!(H2Connection::from_h2c_upgrade(cfg, slow_req).is_err());

    // Valid h2c upgrade must make stream 1 immediately visible to next_writable_stream() in O(1).
    let (h2c_conn, _, _) = H2Connection::from_h2c_upgrade(H2Config::new(), fast_req).unwrap();
    assert_eq!(h2c_conn.next_writable_stream(), Some(1));
}
