mod common;
marbhttp_header_secure::compact_items! {
    use common::{enc_frame, enc_headers};
    use marbhttp_h2::{decode_http2_settings, parse_frame, validate_h2_request, ByteSink, Frame, FrameType, H2Config, H2Connection, H2Error, H2Event, HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, Setting, SettingId, SliceSink, StreamPriority};
    use marbhttp_header_secure::SecureConfig;

    fn enc_raw_settings(pairs: &[(u16, u32)]) -> Vec<u8> {
        let payload_len = pairs.len() * 6;
        let mut out = Vec::with_capacity(9 + payload_len);
        out.extend_from_slice(&[(payload_len >> 16) as u8, (payload_len >> 8) as u8, payload_len as u8, FrameType::Settings.as_u8(), 0, 0, 0, 0, 0]);
        for &(id, val) in pairs { out.extend_from_slice(&id.to_be_bytes()); out.extend_from_slice(&val.to_be_bytes()); }
        out
    }

    #[test] fn next_timeout_us_stays_armed_for_pipelined_settings_and_keepalive() {
        let cfg = H2Config::new().with_settings_ack_timeout_us(5_000).with_keep_alive_interval_us(10_000).with_keep_alive_timeout_us(3_000);
        let (mut c, mut out) = (H2Connection::new(cfg), Vec::new());

        c.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 64 }], &mut out).unwrap();
        c.send_settings(&[Setting { id: SettingId::MaxFrameSize, value: 32_768 }], &mut out).unwrap();
        assert_eq!(c.pending_settings_acks(), 2); c.poll_timers(1_000, &mut out).unwrap(); assert_eq!(c.next_timeout_us(), Some(6_000));

        c.record_activity(2_000);
        let ack = enc_frame(&Frame::Settings { ack: true, payload: &[] });
        assert_eq!(c.feed_frame(&ack).unwrap(), (H2Event::Settings { ack: true }, 9));
        assert_eq!((c.pending_settings_acks(), c.next_timeout_us()), (1, Some(7_000)));
        assert_eq!(c.feed_frame(&ack).unwrap(), (H2Event::Settings { ack: true }, 9));
        assert_eq!((c.pending_settings_acks(), c.next_timeout_us()), (0, Some(12_000)));

        out.clear(); assert_eq!(c.poll_timers(12_000, &mut out).unwrap(), 17); assert_eq!(c.next_timeout_us(), Some(15_000));
        let (Frame::Ping { ack: false, opaque_data }, _) = parse_frame(&out, 16_384).unwrap() else { panic!("expected keep-alive PING") };
        let ping_ack = enc_frame(&Frame::Ping { ack: true, opaque_data });
        assert_eq!(c.feed_frame(&ping_ack).unwrap(), (H2Event::Ping { ack: true, opaque_data }, 17));
        assert_eq!(c.next_timeout_us(), Some(22_000));

        let mut c0 = H2Connection::new(H2Config::new().with_keep_alive_interval_us(8_000).with_keep_alive_timeout_us(0));
        c0.record_activity(1_000); assert_eq!(c0.next_timeout_us(), Some(9_000));
        out.clear(); assert_eq!(c0.poll_timers(9_000, &mut out).unwrap(), 17); assert_eq!(c0.next_timeout_us(), Some(17_000));
    }

    #[test] fn bad_settings_leave_zero_dirty_state_or_outbound_bytes() {
        let (mut cli, mut out) = (H2Connection::new_client(H2Config::new()), Vec::new());
        cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], false, &mut out).unwrap();
        assert_eq!(cli.feed_frame(&enc_raw_settings(&[(0x1, 1024), (0x3, 42), (0x5, 32_768), (0x2, 1)])), Err(H2Error::ProtocolError));
        assert_eq!((cli.remote_max_concurrent_streams(), cli.remote_max_frame_size(), cli.remote_header_table_size()), (None, 16_384, 4096));

        let mut srv = H2Connection::new(H2Config::new());
        srv.feed_frame(&enc_raw_settings(&[(0x8, 1), (0x9, 1)])).unwrap();
        assert_eq!(srv.feed_frame(&enc_raw_settings(&[(0x3, 77), (0x5, 24_576), (0x8, 0)])), Err(H2Error::ProtocolError));
        assert_eq!((srv.remote_max_concurrent_streams(), srv.remote_max_frame_size()), (None, 16_384));
        assert_eq!(srv.feed_frame(&enc_raw_settings(&[(0x3, 88), (0x9, 0)])), Err(H2Error::ProtocolError));
        assert_eq!(srv.remote_max_concurrent_streams(), None);

        let mut cli2 = H2Connection::new_client(H2Config::new());
        cli2.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], false, &mut out).unwrap();
        cli2.feed_frame(&enc_frame(&Frame::WindowUpdate { stream_id: 1, increment: (1 << 31) - 1 - 65_535 })).unwrap();
        assert_eq!(cli2.feed_frame(&enc_raw_settings(&[(0x3, 99), (0x5, 32_768), (0x4, 70_000)])), Err(H2Error::WindowOverflow));
        assert_eq!((cli2.remote_max_concurrent_streams(), cli2.remote_max_frame_size(), cli2.remote_initial_window_size()), (None, 16_384, 65_535));

        let mut buf = [0u8; 8]; let mut small = SliceSink::new(&mut buf);
        assert_eq!(srv.send_settings(&[Setting { id: SettingId::MaxFrameSize, value: 32_768 }], &mut small), Err(H2Error::BufferTooSmall));
        assert_eq!((small.len(), srv.pending_settings_acks()), (0, 0));

        let mut out2 = Vec::new();
        assert_eq!(srv.send_settings(&[Setting { id: SettingId::MaxFrameSize, value: 32_768 }, Setting { id: SettingId::EnablePush, value: 1 }], &mut out2), Err(H2Error::ProtocolError));
        assert!(out2.is_empty()); assert_eq!(srv.pending_settings_acks(), 0);

        let mut dec = vec![0xAA, 0xBB];
        assert_eq!(decode_http2_settings(b"AAIAAAAC", 16_384, &mut dec), Err(H2Error::ProtocolError)); assert!(dec.is_empty());
    }

    #[test] fn h2c_upgrade_accepts_and_strips_custom_hop_by_hop_headers() {
        let raw = b"GET /items?a=1 HTTP/1.1\r\nHost: api.example.com\r\nX-Before-Conn: drop-me\r\nConnection: Upgrade, X-Before-Conn, X-After-Conn, Priority, X-Absent\r\nConnection: HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAgAA\r\nX-After-Conn: drop-me-too\r\nPriority: u=1, i\r\nTE: trailers\r\nX-Keep: yes\r\n\r\n";
        let (conn, head, consumed) = H2Connection::from_h2c_upgrade(H2Config::new(), raw).unwrap();
        assert_eq!((consumed, head.method(conn.header_scratch()), head.authority(conn.header_scratch())), (raw.len(), b"GET".as_slice(), Some(&b"api.example.com"[..])));
        let names: Vec<&[u8]> = conn.header_scratch().iter().map(|(n, _)| n).collect();
        assert!(names.contains(&&b"te"[..]) && names.contains(&&b"x-keep"[..]));
        assert!(!names.contains(&&b"x-before-conn"[..]) && !names.contains(&&b"x-after-conn"[..]) && !names.contains(&&b"priority"[..]));
        assert_eq!(conn.stream_priority(1), StreamPriority::DEFAULT);

        for bad_token in [b"Host".as_slice(), b"Content-Length", b"Transfer-Encoding"] {
            let mut req = b"GET / HTTP/1.1\r\nHost: api.example.com\r\nConnection: Upgrade, HTTP2-Settings, ".to_vec();
            req.extend_from_slice(bad_token); req.extend_from_slice(b"\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n");
            assert!(H2Connection::from_h2c_upgrade(H2Config::new(), &req).is_err(), "expected rejection for Connection: {}", String::from_utf8_lossy(bad_token));
        }
    }

    #[test] fn hpack_huffman_cache_hits_collisions_never_indexed_and_fast_host() {
        let (mut dec, mut scratch, cfg, mut enc, mut blk) = (HpackDecoder::default(), HeaderBlockScratch::new(), SecureConfig::new(), HpackEncoder::new(0), Vec::new());
        enc.encode_headers_with_modes(&[(b":method".as_slice(), b"GET".as_slice(), IndexingMode::Indexed), (b":scheme", b"https", IndexingMode::Indexed), (b":authority", b"cache.example.com:8443", IndexingMode::WithoutIndexing), (b":path", b"/v1/items?page=2", IndexingMode::WithoutIndexing), (b"authorization", b"Bearer secret-token-0123456789", IndexingMode::NeverIndexed), (b"x-trace-id", b"trace-998877665544332211", IndexingMode::WithoutIndexing)], &mut blk);
        for _ in 0..3 {
            dec.decode_into(&blk, &mut scratch, 65_536).unwrap();
            assert!(scratch.is_never_indexed(4) && !scratch.is_never_indexed(5));
            assert_eq!(validate_h2_request(&scratch, &cfg).unwrap().authority(&scratch), Some(&b"cache.example.com:8443"[..]));
        }
        for i in 0..160u32 {
            let (mut b, val) = (Vec::new(), format!("val-{i:04}-abcdef012345"));
            enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/"), (b"x-k", val.as_bytes())], &mut b);
            dec.decode_into(&b, &mut scratch, 65_536).unwrap();
            assert_eq!(scratch.get(4), Some((&b"x-k"[..], val.as_bytes())));
        }
        let bad_blk = enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"bad host!"), (b":path", b"/")], 0);
        for _ in 0..2 { dec.decode_into(&bad_blk, &mut scratch, 65_536).unwrap(); assert!(validate_h2_request(&scratch, &cfg).is_err()); }
    }
}
