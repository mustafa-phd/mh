use marbhttp_h2::{
    decode_http2_settings, encode_frame, parse_frame, validate_h2_request, ByteSink, Frame, FrameType, H2Config, H2Connection, H2Error, H2Event, HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, Setting,
    SettingId, SliceSink, StreamPriority,
};
use marbhttp_header_secure::SecureConfig;

fn enc_frame(frame: &Frame<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_frame(frame, &mut out).unwrap();
    out
}

fn enc_raw_settings(pairs: &[(u16, u32)]) -> Vec<u8> {
    let payload_len = pairs.len() * 6;
    let mut out = Vec::with_capacity(9 + payload_len);
    out.extend_from_slice(&[(payload_len >> 16) as u8, (payload_len >> 8) as u8, payload_len as u8, FrameType::Settings.as_u8(), 0, 0, 0, 0, 0]);
    for &(id, val) in pairs {
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&val.to_be_bytes());
    }
    out
}

#[test]
fn next_timeout_us_stays_armed_for_pipelined_settings_and_keepalive() {
    let cfg = H2Config::new().with_settings_ack_timeout_us(5_000).with_keep_alive_interval_us(10_000).with_keep_alive_timeout_us(3_000);
    let mut c = H2Connection::new(cfg);
    let mut out = Vec::new();

    // Pipelined SETTINGS: first ACK must NOT disarm timeout while a second SETTINGS remains unacked.
    c.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 64 }], &mut out).unwrap();
    c.send_settings(&[Setting { id: SettingId::MaxFrameSize, value: 32_768 }], &mut out).unwrap();
    assert_eq!(c.pending_settings_acks(), 2);
    c.poll_timers(1_000, &mut out).unwrap();
    assert_eq!(c.next_timeout_us(), Some(6_000));

    c.record_activity(2_000);
    let ack = enc_frame(&Frame::Settings { ack: true, payload: &[] });
    assert_eq!(c.feed_frame(&ack).unwrap(), (H2Event::Settings { ack: true }, 9));
    assert_eq!(c.pending_settings_acks(), 1);
    assert_eq!(c.next_timeout_us(), Some(7_000));

    // Second ACK clears SETTINGS deadline, leaving keep-alive probe armed at 2_000 + 10_000 = 12_000.
    assert_eq!(c.feed_frame(&ack).unwrap(), (H2Event::Settings { ack: true }, 9));
    assert_eq!(c.pending_settings_acks(), 0);
    assert_eq!(c.next_timeout_us(), Some(12_000));

    // Trigger keep-alive PING at t = 12_000 -> ACK deadline at 15_000.
    out.clear();
    assert_eq!(c.poll_timers(12_000, &mut out).unwrap(), 17);
    assert_eq!(c.next_timeout_us(), Some(15_000));
    let (Frame::Ping { ack: false, opaque_data }, _) = parse_frame(&out, 16_384).unwrap() else { panic!("expected keep-alive PING") };

    // Matching PING ACK must re-arm keep_alive_next_probe_us rather than disarming to None.
    let ping_ack = enc_frame(&Frame::Ping { ack: true, opaque_data });
    assert_eq!(c.feed_frame(&ping_ack).unwrap(), (H2Event::Ping { ack: true, opaque_data }, 17));
    assert_eq!(c.next_timeout_us(), Some(22_000));

    // keep_alive_timeout_us == 0: emitting PING must still keep next probe armed.
    let mut c0 = H2Connection::new(H2Config::new().with_keep_alive_interval_us(8_000).with_keep_alive_timeout_us(0));
    c0.record_activity(1_000);
    assert_eq!(c0.next_timeout_us(), Some(9_000));
    out.clear();
    assert_eq!(c0.poll_timers(9_000, &mut out).unwrap(), 17);
    assert_eq!(c0.next_timeout_us(), Some(17_000));
}

#[test]
fn bad_settings_leave_zero_dirty_state_or_outbound_bytes() {
    // 1. Client rejects peer SETTINGS with EnablePush=1 after valid leading entries; zero partial state.
    let mut cli = H2Connection::new_client(H2Config::new());
    let mut out = Vec::new();
    cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], false, &mut out).unwrap();
    let bad_push = enc_raw_settings(&[(0x1, 1024), (0x3, 42), (0x5, 32_768), (0x2, 1)]);
    assert_eq!(cli.feed_frame(&bad_push), Err(H2Error::ProtocolError));
    assert_eq!(cli.remote_max_concurrent_streams(), None);
    assert_eq!(cli.remote_max_frame_size(), 16_384);
    assert_eq!(cli.remote_header_table_size(), 4096);

    // 2. EnableConnectProtocol downgrade (1 -> 0) and NoRfc7540Priorities flip leave preceding entries unapplied.
    let mut srv = H2Connection::new(H2Config::new());
    srv.feed_frame(&enc_raw_settings(&[(0x8, 1), (0x9, 1)])).unwrap();
    let bad_downgrade = enc_raw_settings(&[(0x3, 77), (0x5, 24_576), (0x8, 0)]);
    assert_eq!(srv.feed_frame(&bad_downgrade), Err(H2Error::ProtocolError));
    assert_eq!(srv.remote_max_concurrent_streams(), None);
    assert_eq!(srv.remote_max_frame_size(), 16_384);
    let bad_prio_flip = enc_raw_settings(&[(0x3, 88), (0x9, 0)]);
    assert_eq!(srv.feed_frame(&bad_prio_flip), Err(H2Error::ProtocolError));
    assert_eq!(srv.remote_max_concurrent_streams(), None);

    // 3. InitialWindowSize stream send_window overflow rolls back preceding settings too.
    let mut cli2 = H2Connection::new_client(H2Config::new());
    cli2.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], false, &mut out).unwrap();
    cli2.feed_frame(&enc_frame(&Frame::WindowUpdate { stream_id: 1, increment: (1 << 31) - 1 - 65_535 })).unwrap();
    let bad_iws = enc_raw_settings(&[(0x3, 99), (0x5, 32_768), (0x4, 70_000)]);
    assert_eq!(cli2.feed_frame(&bad_iws), Err(H2Error::WindowOverflow));
    assert_eq!(cli2.remote_max_concurrent_streams(), None);
    assert_eq!(cli2.remote_max_frame_size(), 16_384);
    assert_eq!(cli2.remote_initial_window_size(), 65_535);

    // 4. Outbound send_settings on invalid param or undersized SliceSink writes zero bytes and mutates no state.
    let mut buf = [0u8; 8];
    let mut small = SliceSink::new(&mut buf);
    assert_eq!(srv.send_settings(&[Setting { id: SettingId::MaxFrameSize, value: 32_768 }], &mut small), Err(H2Error::BufferTooSmall));
    assert_eq!(small.len(), 0);
    assert_eq!(srv.pending_settings_acks(), 0);

    let mut out2 = Vec::new();
    assert_eq!(srv.send_settings(&[Setting { id: SettingId::MaxFrameSize, value: 32_768 }, Setting { id: SettingId::EnablePush, value: 1 }], &mut out2), Err(H2Error::ProtocolError));
    assert!(out2.is_empty());
    assert_eq!(srv.pending_settings_acks(), 0);

    // 5. decode_http2_settings clears out on invalid setting value (EnablePush=2).
    let mut dec = vec![0xAA, 0xBB];
    assert_eq!(decode_http2_settings(b"AAIAAAAC", 16_384, &mut dec), Err(H2Error::ProtocolError));
    assert!(dec.is_empty());
}

#[test]
fn h2c_upgrade_accepts_and_strips_custom_hop_by_hop_headers() {
    let raw = b"GET /items?a=1 HTTP/1.1\r\n\
Host: api.example.com\r\n\
X-Before-Conn: drop-me\r\n\
Connection: Upgrade, X-Before-Conn, X-After-Conn, Priority, X-Absent\r\n\
Connection: HTTP2-Settings\r\n\
Upgrade: h2c\r\n\
HTTP2-Settings: AAMAAABkAAQAAgAA\r\n\
X-After-Conn: drop-me-too\r\n\
Priority: u=1, i\r\n\
TE: trailers\r\n\
X-Keep: yes\r\n\r\n";

    let (conn, head, consumed) = H2Connection::from_h2c_upgrade(H2Config::new(), raw).unwrap();
    assert_eq!(consumed, raw.len());
    assert_eq!(head.method(conn.header_scratch()), b"GET");
    assert_eq!(head.authority(conn.header_scratch()), Some(&b"api.example.com"[..]));
    let names: Vec<&[u8]> = conn.header_scratch().iter().map(|(n, _)| n).collect();
    assert!(names.contains(&&b"te"[..]));
    assert!(names.contains(&&b"x-keep"[..]));
    assert!(!names.contains(&&b"x-before-conn"[..]));
    assert!(!names.contains(&&b"x-after-conn"[..]));
    assert!(!names.contains(&&b"priority"[..]));
    assert_eq!(conn.stream_priority(1), StreamPriority::DEFAULT);

    // Framing headers listed in Connection must still be rejected.
    for bad_token in [b"Host".as_slice(), b"Content-Length", b"Transfer-Encoding"] {
        let mut req = b"GET / HTTP/1.1\r\nHost: api.example.com\r\nConnection: Upgrade, HTTP2-Settings, ".to_vec();
        req.extend_from_slice(bad_token);
        req.extend_from_slice(b"\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n");
        assert!(H2Connection::from_h2c_upgrade(H2Config::new(), &req).is_err(), "expected rejection for Connection: {}", String::from_utf8_lossy(bad_token));
    }
}

#[test]
fn hpack_huffman_cache_hits_collisions_never_indexed_and_fast_host() {
    let mut dec = HpackDecoder::default();
    let mut scratch = HeaderBlockScratch::new();
    let cfg = SecureConfig::new();

    // Build a block with Huffman literals + NeverIndexed + valid :authority.
    let mut enc = HpackEncoder::new(0);
    let mut blk = Vec::new();
    enc.encode_headers_with_modes(
        &[
            (b":method".as_slice(), b"GET".as_slice(), IndexingMode::Indexed),
            (b":scheme", b"https", IndexingMode::Indexed),
            (b":authority", b"cache.example.com:8443", IndexingMode::WithoutIndexing),
            (b":path", b"/v1/items?page=2", IndexingMode::WithoutIndexing),
            (b"authorization", b"Bearer secret-token-0123456789", IndexingMode::NeverIndexed),
            (b"x-trace-id", b"trace-998877665544332211", IndexingMode::WithoutIndexing),
        ],
        &mut blk,
    );
    // Decode twice: first populates HuffCache, second hits HuffCache.
    for _ in 0..3 {
        dec.decode_into(&blk, &mut scratch, 65_536).unwrap();
        assert!(scratch.is_never_indexed(4));
        assert!(!scratch.is_never_indexed(5));
        let head = validate_h2_request(&scratch, &cfg).unwrap();
        assert_eq!(head.authority(&scratch), Some(&b"cache.example.com:8443"[..]));
    }

    // Exercise 2-way set-associative cache eviction with >160 distinct Huffman values.
    for i in 0..160u32 {
        let mut b = Vec::new();
        let val = format!("val-{i:04}-abcdef012345");
        enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/"), (b"x-k", val.as_bytes())], &mut b);
        dec.decode_into(&b, &mut scratch, 65_536).unwrap();
        assert_eq!(scratch.get(4), Some((&b"x-k"[..], val.as_bytes())));
    }

    // Invalid :authority must STILL be rejected on both cache miss and cache hit!
    let mut bad_blk = Vec::new();
    enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"bad host!"), (b":path", b"/")], &mut bad_blk);
    for _ in 0..2 {
        dec.decode_into(&bad_blk, &mut scratch, 65_536).unwrap();
        assert!(validate_h2_request(&scratch, &cfg).is_err());
    }
}
