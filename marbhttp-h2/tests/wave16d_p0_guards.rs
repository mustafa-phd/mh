use marbhttp_h2::{
    encode_frame, encode_settings, parse_frame, validate_h2_request, ByteSink, ErrorCode, ErrorScope, Frame, FrameType, H2Config, H2Connection, H2Error, H2Event, H2Role, HeaderBlockScratch, HpackDecoder, HpackEncoder,
    PriorityScheduler, Setting, SettingId, SliceSink, StreamPriority, DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE, MIN_MAX_FRAME_SIZE,
};
use marbhttp_header_secure::{SecureConfig, SecureError};

fn enc_f(frame: &Frame<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_frame(frame, &mut out).unwrap();
    out
}

#[test]
fn p0_hpack_inline_provenance_poisoning_blocked_across_static_and_large_blocks() {
    let mut enc = HpackEncoder::new(0);
    let mut dec = HpackDecoder::new(0);
    let mut scratch = HeaderBlockScratch::new();
    let cfg = SecureConfig::new();

    // 1. Decode a >16-header benign block to set high provenance bits (indices 16..20).
    let mut benign_owned: Vec<(Vec<u8>, Vec<u8>)> =
        vec![(b":method".to_vec(), b"GET".to_vec()), (b":scheme".to_vec(), b"https".to_vec()), (b":authority".to_vec(), b"example.com".to_vec()), (b":path".to_vec(), b"/ok".to_vec())];
    for i in 0..16u8 {
        benign_owned.push((format!("x-hdr-{i:02}").into_bytes(), format!("val-{i:02}").into_bytes()));
    }
    let benign_pairs: Vec<(&[u8], &[u8])> = benign_owned.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    let mut benign_wire = Vec::new();
    enc.encode_into(&benign_pairs, &mut benign_wire);
    dec.decode_into(&benign_wire, &mut scratch, 65_536).unwrap();
    assert!(validate_h2_request(&scratch, &cfg).is_ok());

    // 2. Decode a short static-only block (exercises static fast path in decode_into).
    let static_wire = [0x82u8, 0x87, 0x84];
    dec.decode_into(&static_wire, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), 3);

    // 3. Decode an adversarial >16-header block with forbidden `connection` header at index 17.
    let mut smuggle_owned = benign_owned.clone();
    smuggle_owned[17] = (b"connection".to_vec(), b"keep-alive".to_vec());
    let smuggle_pairs: Vec<(&[u8], &[u8])> = smuggle_owned.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    let mut smuggle_wire = Vec::new();
    enc.encode_into(&smuggle_pairs, &mut smuggle_wire);
    dec.decode_into(&smuggle_wire, &mut scratch, 65_536).unwrap();
    assert!(validate_h2_request(&scratch, &cfg).is_err(), "forbidden header at index 17 must be rejected even after >16 -> static fast path");

    // 4. Repeat with CRLF injection in header value at index 18.
    dec.decode_into(&benign_wire, &mut scratch, 65_536).unwrap();
    dec.decode_into(&static_wire, &mut scratch, 65_536).unwrap();
    let mut crlf_owned = benign_owned;
    crlf_owned[18] = (b"x-inject".to_vec(), b"foo\r\nX-Evil: 1".to_vec());
    let crlf_pairs: Vec<(&[u8], &[u8])> = crlf_owned.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    let mut crlf_wire = Vec::new();
    enc.encode_into(&crlf_pairs, &mut crlf_wire);
    dec.decode_into(&crlf_wire, &mut scratch, 65_536).unwrap();
    assert!(validate_h2_request(&scratch, &cfg).is_err(), "CRLF header value at index 18 must be rejected");
}

#[test]
fn p0_lit_cache_boundary_total_33_to_64_never_panics() {
    let mut enc = HpackEncoder::new(0);
    enc.set_use_huffman(false);
    let mut dec = HpackDecoder::new(0);
    let mut scratch = HeaderBlockScratch::new();

    // First prime LitCache with a 44-byte literal (name 8B + value 36B = 44B, wire <= 48B).
    let long_name = b"x-cached";
    let long_val = b"0123456789abcdef0123456789abcdef0123";
    let mut prime_wire = Vec::new();
    enc.encode_into(&[(long_name.as_slice(), long_val.as_slice())], &mut prime_wire);
    dec.decode_into(&prime_wire, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.get(0), Some((long_name.as_slice(), long_val.as_slice())));

    // Now build a block whose preceding headers put bpos at ~480 bytes, then append the cached 44B literal.
    let mut filler: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for i in 0..10u8 {
        filler.push((format!("x-pad-{i:02}").into_bytes(), vec![b'a' + i; 40]));
    }
    filler.push((long_name.to_vec(), long_val.to_vec()));
    let pairs: Vec<(&[u8], &[u8])> = filler.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    let mut boundary_wire = Vec::new();
    enc.encode_into(&pairs, &mut boundary_wire);

    // Must decode cleanly across repeated calls without OOB panic in LitCache hit path.
    for _ in 0..3 {
        dec.decode_into(&boundary_wire, &mut scratch, 65_536).unwrap();
        assert_eq!(scratch.len(), pairs.len());
        assert_eq!(scratch.get(pairs.len() - 1), Some((long_name.as_slice(), long_val.as_slice())));
    }
}

#[test]
fn p0_priority_scheduler_o1_unlinks_blocked_streams_and_wakes_on_window_update() {
    let mut client = H2Connection::new(H2Config::new().with_role(H2Role::Client).with_max_local_concurrent_streams(2048));
    // Start with remote initial window size = 1 so we can exhaust streams with 1-byte DATA.
    let mut peer_set = Vec::new();
    encode_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 2048 }, Setting { id: SettingId::InitialWindowSize, value: 1 }], &mut peer_set).unwrap();
    client.feed_frame(&peer_set).unwrap();

    let mut sched = PriorityScheduler::new();
    let mut out = Vec::new();
    let req: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/stream")];

    // Open 128 streams and exhaust send_window on the first 127 of them.
    let mut sids = Vec::with_capacity(128);
    for i in 0..128 {
        out.clear();
        let sid = client.send_request(req, false, &mut out).unwrap();
        let prio = StreamPriority { urgency: 3, incremental: true };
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
    // Replenish connection window so only stream-level windows are blocked.
    client.feed_frame(&enc_f(&Frame::WindowUpdate { stream_id: 0, increment: 65_536 })).unwrap();

    // First next_stream moves all 127 blocked streams to the blocked list and returns writable_sid.
    assert_eq!(sched.next_stream(&client, true), Some(writable_sid));
    // Subsequent calls return writable_sid immediately in O(1) without rescanning the 127 blocked streams.
    for _ in 0..10 {
        assert_eq!(sched.next_stream(&client, true), Some(writable_sid));
    }

    // Send WINDOW_UPDATE for blocked stream sids[0] -> automatically wakes up on next_stream!
    client.feed_frame(&enc_f(&Frame::WindowUpdate { stream_id: sids[0], increment: 16 })).unwrap();
    let mut seen = Vec::new();
    for _ in 0..4 {
        if let Some(s) = sched.next_stream(&client, true) {
            seen.push(s);
        }
    }
    assert!(seen.contains(&sids[0]), "WINDOW_UPDATE must wake blocked stream in PriorityScheduler");
    assert!(seen.contains(&writable_sid));
}

#[test]
fn p1_hashdos_encoder_and_stream_table_stay_bounded_and_correct() {
    let mut enc = HpackEncoder::new(65_536);
    let mut dec = HpackDecoder::new(65_536);
    let mut scratch = HeaderBlockScratch::new();

    // Many adversarial headers sharing prefix/suffix bytes to stress interior-byte seeded hashing.
    let owned: Vec<(Vec<u8>, Vec<u8>)> = (0..300u16).map(|i| (format!("x-aaaa-{i:04}-zzzz").into_bytes(), format!("v-aaaa-{i:04}-zzzz").into_bytes())).collect();
    let pairs: Vec<(&[u8], &[u8])> = owned.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();

    let mut wire1 = Vec::new();
    enc.encode_into(&pairs, &mut wire1);
    dec.decode_into(&wire1, &mut scratch, 131_072).unwrap();
    assert_eq!(scratch.len(), 300);

    let mut wire2 = Vec::new();
    enc.encode_into(&pairs, &mut wire2);
    assert!(wire2.len() < wire1.len() / 2, "warm dynamic lookup should compress repeated block");
    dec.decode_into(&wire2, &mut scratch, 131_072).unwrap();
    assert_eq!(scratch.iter().collect::<Vec<_>>(), pairs);
}

#[test]
fn p1_inbound_2xx_connect_cl_outbound_secure_config_and_bdp_clamp() {
    // 1. Inbound 2xx CONNECT response with content-length must be rejected.
    let mut client = H2Connection::new_client(H2Config::new());
    let mut out = Vec::new();
    let sid = client.send_request(&[(b":method", b"CONNECT"), (b":authority", b"proxy.example:443")], false, &mut out).unwrap();
    let mut resp_enc = HpackEncoder::new(0);
    let mut resp_blk = Vec::new();
    resp_enc.encode_into(&[(b":status", b"200"), (b"content-length", b"0")], &mut resp_blk);
    let err = client.feed_frame(&enc_f(&Frame::Headers { stream_id: sid, end_stream: false, end_headers: true, priority: None, header_block: &resp_blk, pad_len: 0 })).unwrap_err();
    assert_eq!(err, H2Error::HeaderSecurity(SecureError::UnexpectedBody));

    // 2. Outbound validate_method & require_authority_or_host enforcement.
    let strict_sec = SecureConfig::new().with_allow_any_method(false).with_require_authority_or_host(true);
    let mut c2 = H2Connection::new_client(H2Config::new().with_header_security(strict_sec));
    out.clear();
    assert!(c2.send_request(&[(b":method", b"CUSTOMM"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")], true, &mut out).is_err());
    assert!(c2.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")], true, &mut out).is_err());
    assert!(c2.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")], true, &mut out).is_ok());

    // 3. Unannounced conn window clamp does not overflow MAX_WINDOW_SIZE.
    let mut s = H2Connection::new(H2Config::new().with_initial_connection_window_size(128 * 1024));
    s.replenish_recv_window(0, MAX_WINDOW_SIZE - 128 * 1024 - 16).unwrap();
    out.clear();
    s.set_conn_recv_window_target(MAX_WINDOW_SIZE, &mut out).unwrap();
    assert!(s.conn_recv_window() <= MAX_WINDOW_SIZE as i64);
}

#[test]
fn p2_decoupled_encoder_header_table_size_and_ignored_data_conn_window_replenish() {
    // 1. Decoupled encoder vs decoder dynamic table limits.
    let cfg = H2Config::new().with_header_table_size(16_384).with_encoder_header_table_size(Some(512));
    let mut conn = H2Connection::new(cfg);
    assert_eq!(conn.remote_header_table_size(), 512);
    let mut peer_set = Vec::new();
    encode_settings(&[Setting { id: SettingId::HeaderTableSize, value: 8_192 }], &mut peer_set).unwrap();
    conn.feed_frame(&peer_set).unwrap();
    assert_eq!(conn.remote_header_table_size(), 512);

    // 2. Ignored DATA on locally-reset stream automatically replenishes connection window in feed_frame_into.
    let mut server = H2Connection::new(H2Config::new());
    let mut req_enc = HpackEncoder::new(0);
    let mut req_blk = Vec::new();
    req_enc.encode_into(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/up")], &mut req_blk);
    let mut out = Vec::new();
    server.feed_frame_into(&enc_f(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &req_blk, pad_len: 0 }), &mut out).unwrap();
    out.clear();
    server.send_rst_stream(1, ErrorCode::Cancel, &mut out).unwrap();
    out.clear();

    let payload = [0xABu8; 1024];
    let data_wire = enc_f(&Frame::Data { stream_id: 1, end_stream: false, data: &payload, pad_len: 0 });
    let outcome = server.feed_frame_into(&data_wire, &mut out).unwrap();
    assert!(matches!(outcome.event, H2Event::Ignored { frame_type: FrameType::Data, stream_id: 1 }));
    assert_eq!(outcome.written, 13);
    assert_eq!(server.conn_recv_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64);
    let (frame, _) = parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap();
    assert_eq!(frame, Frame::WindowUpdate { stream_id: 0, increment: 1024 });
}

#[test]
fn p2_automatic_bdp_window_scaling_in_feed_frame_into() {
    let mut server = H2Connection::new(H2Config::new().with_initial_connection_window_size(65_535).with_bdp_max_window_size(1_048_576));
    server.record_activity(1_000);

    let mut req_enc = HpackEncoder::new(0);
    let mut req_blk = Vec::new();
    req_enc.encode_into(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/bdp")], &mut req_blk);
    let mut out = Vec::new();
    server.feed_frame_into(&enc_f(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &req_blk, pad_len: 0 }), &mut out).unwrap();

    // Feed DATA -> triggers automatic BDP PING probe in out.
    out.clear();
    let chunk = vec![b'd'; 15_000];
    let data_wire = enc_f(&Frame::Data { stream_id: 1, end_stream: false, data: &chunk, pad_len: 0 });
    let o1 = server.feed_frame_into(&data_wire, &mut out).unwrap();
    assert!(matches!(o1.event, H2Event::Data { stream_id: 1, .. }));
    assert_eq!(o1.written, 17, "expected automatic 17-byte BDP PING probe");
    let (Frame::Ping { ack: false, opaque_data }, _) = parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap() else {
        panic!("expected BDP PING probe");
    };

    // Feed more DATA so bytes received during probe exceed 2/3 of target (43,690 B), then feed matching PING ACK.
    for _ in 0..3 {
        out.clear();
        let o = server.feed_frame_into(&data_wire, &mut out).unwrap();
        assert_eq!(o.written, 0, "no second BDP PING while probe is in flight");
    }

    server.record_activity(21_000);
    out.clear();
    let ack_wire = enc_f(&Frame::Ping { ack: true, opaque_data });
    let o_ack = server.feed_frame_into(&ack_wire, &mut out).unwrap();
    assert!(matches!(o_ack.event, H2Event::Ping { ack: true, .. }));
    assert!(o_ack.written >= 13, "expected automatic connection WINDOW_UPDATE on BDP PING ACK");
    assert!(server.config().initial_connection_window_size > 65_535);
    assert_eq!(server.last_rtt_us(), Some(20_000));
}

#[test]
fn p1_finish_feed_into_err_preserves_conn_and_stream_errors_on_bounded_sink() {
    let mut server = H2Connection::new(H2Config::new());
    let mut enc = HpackEncoder::new(0);
    let mut ok_blk = Vec::new();
    enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/ok")], &mut ok_blk);
    let mut out = Vec::new();
    server.feed_frame_into(&enc_f(&Frame::Headers { stream_id: 1, end_stream: true, end_headers: true, priority: None, header_block: &ok_blk, pad_len: 0 }), &mut out).unwrap();

    // 1. Stream error on bounded SliceSink too small for 13-byte RST_STREAM preserves ForbiddenHeader and queues reply.
    let mut bad_blk = Vec::new();
    enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/bad"), (b"connection", b"keep-alive")], &mut bad_blk);
    let bad_hdr = enc_f(&Frame::Headers { stream_id: 3, end_stream: true, end_headers: true, priority: None, header_block: &bad_blk, pad_len: 0 });
    let mut small = [0u8; 8];
    let mut small_sink = SliceSink::new(&mut small);
    let stream_fe = server.feed_frame_into(&bad_hdr, &mut small_sink).unwrap_err();
    assert_eq!(stream_fe.error, H2Error::ForbiddenHeader);
    assert!(stream_fe.error.is_stream_error());
    assert_eq!(stream_fe.error.scope(), ErrorScope::Stream);
    assert_eq!((stream_fe.consumed, stream_fe.written, small_sink.len()), (bad_hdr.len(), 0, 0));

    let mut exact13 = [0u8; 13];
    let mut flush13 = SliceSink::new(&mut exact13);
    let flushed_rst = server.feed_frame_into(&[], &mut flush13).unwrap_err();
    assert_eq!((flushed_rst.error, flushed_rst.consumed, flushed_rst.written), (H2Error::Incomplete, 0, 13));
    assert_eq!(parse_frame(flush13.as_slice(), MIN_MAX_FRAME_SIZE).unwrap().0, Frame::RstStream { stream_id: 3, error_code: ErrorCode::ProtocolError });

    // 2. Connection error (WINDOW_UPDATE increment == 0 on stream 0) on bounded SliceSink too small for 17-byte GOAWAY preserves ProtocolError and is_connection_error().
    let bad_wu = [0u8, 0, 4, 0x8, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut small_sink2 = SliceSink::new(&mut small);
    let conn_fe = server.feed_frame_into(&bad_wu, &mut small_sink2).unwrap_err();
    assert_eq!(conn_fe.error, H2Error::ProtocolError);
    assert!(conn_fe.error.is_connection_error());
    assert_eq!(conn_fe.error.scope(), ErrorScope::Connection);
    assert_eq!((conn_fe.written, small_sink2.len()), (0, 0));

    let mut exact17 = [0u8; 17];
    let mut flush17 = SliceSink::new(&mut exact17);
    let flushed_goaway = server.feed_frame_into(&[], &mut flush17).unwrap_err();
    assert_eq!((flushed_goaway.error, flushed_goaway.consumed, flushed_goaway.written), (H2Error::Incomplete, 0, 17));
    assert_eq!(parse_frame(flush17.as_slice(), MIN_MAX_FRAME_SIZE).unwrap().0, Frame::GoAway { last_stream_id: 3, error_code: ErrorCode::ProtocolError, debug_data: &[] });
}
