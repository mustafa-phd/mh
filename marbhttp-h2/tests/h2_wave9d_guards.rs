use marbhttp_h2::{encode_frame, encode_settings, validate_h2_request, Frame, H2Config, H2Connection, H2Error, H2Event, H2Role, HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, Setting, SettingId};
use marbhttp_header_secure::{SecureConfig, SecureError};

fn make_server() -> H2Connection {
    H2Connection::new(H2Config::new().with_require_preface(false))
}

fn make_client() -> H2Connection {
    H2Connection::new(H2Config::new().with_role(H2Role::Client).with_require_preface(false))
}

fn encode_block(headers: &[(&[u8], &[u8])], table_size: usize) -> Vec<u8> {
    let mut enc = HpackEncoder::new(table_size);
    let mut out = Vec::new();
    enc.encode_into(headers, &mut out);
    out
}

fn open_client_stream(conn: &mut H2Connection, stream_id: u32, path: &[u8]) {
    let block = encode_block(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", path)], 0);
    let mut wire = Vec::new();
    encode_frame(&Frame::Headers { stream_id, end_stream: false, end_headers: true, priority: None, header_block: &block, pad_len: 0 }, &mut wire).unwrap();
    let (ev, consumed) = conn.feed_frame(&wire).unwrap();
    assert_eq!(consumed, wire.len());
    assert!(matches!(ev, H2Event::RequestHeaders { stream_id: s, .. } if s == stream_id));
}

#[test]
fn peer_settings_is_atomic_on_invalid_param_and_window_overflow() {
    let mut server = make_server();
    open_client_stream(&mut server, 1, b"/a");
    open_client_stream(&mut server, 3, b"/b");

    // Bump stream 3's send_window near i32::MAX via peer WINDOW_UPDATE so a positive
    // InitialWindowSize delta fits on stream 1 but overflows on stream 3.
    let mut wu = Vec::new();
    encode_frame(&Frame::WindowUpdate { stream_id: 3, increment: i32::MAX as u32 - 65_535 }, &mut wu).unwrap();
    let (ev, _) = server.feed_frame(&wu).unwrap();
    assert!(matches!(ev, H2Event::WindowUpdate { stream_id: 3, .. }));
    let s1_before = server.stream_send_window(1).unwrap();
    let s3_before = server.stream_send_window(3).unwrap();
    let mcs_before = server.remote_max_concurrent_streams();
    let mfs_before = server.remote_max_frame_size();
    let iws_before = server.remote_initial_window_size();

    // Case 1: valid settings followed by invalid EnablePush=2 -> entire frame rolled back.
    let mut bad_push = vec![0, 0, 18, 0x04, 0, 0, 0, 0, 0];
    bad_push.extend_from_slice(&[0, 3, 0, 0, 0, 42]);
    bad_push.extend_from_slice(&[0, 5, 0, 0, 0x80, 0]);
    bad_push.extend_from_slice(&[0, 2, 0, 0, 0, 2]);
    assert_eq!(server.feed_frame(&bad_push).unwrap_err(), H2Error::ProtocolError);
    assert_eq!(server.remote_max_concurrent_streams(), mcs_before);
    assert_eq!(server.remote_max_frame_size(), mfs_before);
    assert_eq!(server.remote_initial_window_size(), iws_before);

    // Case 2: valid settings followed by InitialWindowSize causing WindowOverflow on stream 3.
    let mut overflow_settings = Vec::new();
    encode_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 77 }, Setting { id: SettingId::InitialWindowSize, value: 65_536 }], &mut overflow_settings).unwrap();
    assert_eq!(server.feed_frame(&overflow_settings).unwrap_err(), H2Error::WindowOverflow);
    assert_eq!(server.remote_max_concurrent_streams(), mcs_before);
    assert_eq!(server.remote_initial_window_size(), iws_before);
    assert_eq!(server.stream_send_window(1), Some(s1_before));
    assert_eq!(server.stream_send_window(3), Some(s3_before));
}

#[test]
fn local_settings_ack_is_atomic_on_recv_window_overflow() {
    let mut server = make_server();
    open_client_stream(&mut server, 1, b"/one");
    open_client_stream(&mut server, 3, b"/two");

    // Push stream 3's recv_window close to i32::MAX via local WINDOW_UPDATE.
    let mut out = Vec::new();
    server.send_window_update(3, (i32::MAX - 65_535) as u32, &mut out).unwrap();
    let s1_before = server.stream_recv_window(1).unwrap();
    let s3_before = server.stream_recv_window(3).unwrap();

    // Queue a local SETTINGS frame with two InitialWindowSize entries where the intermediate
    // value (+10) would overflow stream 3 even though the final value returns to 65_535.
    out.clear();
    server.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 65_545 }, Setting { id: SettingId::InitialWindowSize, value: 65_535 }], &mut out).unwrap();
    assert_eq!(server.pending_settings_acks(), 1);

    let mut ack = Vec::new();
    encode_frame(&Frame::Settings { ack: true, payload: &[] }, &mut ack).unwrap();
    assert_eq!(server.feed_frame(&ack).unwrap_err(), H2Error::WindowOverflow);
    // Atomic rollback: neither stream recv_window nor pending_settings_acks changed.
    assert_eq!(server.stream_recv_window(1), Some(s1_before));
    assert_eq!(server.stream_recv_window(3), Some(s3_before));
    assert_eq!(server.pending_settings_acks(), 1);
}

#[test]
fn connect_rejects_trailing_headers_and_2xx_content_length_but_allows_non_2xx_body() {
    // 1. Server receiving CONNECT request + 200 response with content-length must fail.
    let mut server = make_server();
    let connect_block = encode_block(&[(b":method", b"CONNECT"), (b":authority", b"tunnel.example.com:443")], 0);
    let mut wire = Vec::new();
    encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &connect_block, pad_len: 0 }, &mut wire).unwrap();
    let (ev, _) = server.feed_frame(&wire).unwrap();
    assert!(matches!(ev, H2Event::RequestHeaders { stream_id: 1, .. }));

    let mut resp_out = Vec::new();
    assert_eq!(server.send_response(1, &[(b":status", b"200"), (b"content-length", b"0")], false, &mut resp_out), Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody)));
    // Valid 200 CONNECT response without content-length succeeds.
    server.send_response(1, &[(b":status", b"200")], false, &mut resp_out).unwrap();
    // Outbound trailers on an active CONNECT tunnel must be rejected.
    assert_eq!(server.send_trailers(1, &[(b"x-trailer", b"1")], &mut resp_out), Err(H2Error::ProtocolError));

    // Inbound trailing HEADERS from client on an active CONNECT tunnel must be rejected.
    let trailer_block = encode_block(&[(b"x-client-trailer", b"nope")], 0);
    let mut trailer_wire = Vec::new();
    encode_frame(&Frame::Headers { stream_id: 1, end_stream: true, end_headers: true, priority: None, header_block: &trailer_block, pad_len: 0 }, &mut trailer_wire).unwrap();
    assert_eq!(server.feed_frame(&trailer_wire).unwrap_err(), H2Error::ProtocolError);

    // 2. Non-2xx CONNECT response (e.g. 403 Forbidden) MAY carry content-length and body.
    let mut server2 = make_server();
    server2.feed_frame(&wire).unwrap();
    let mut out2 = Vec::new();
    server2.send_response(1, &[(b":status", b"403"), (b"content-length", b"6")], false, &mut out2).unwrap();
    server2.send_data(1, b"denied", true, &mut out2).unwrap();

    // 3. Client receiving trailing HEADERS from server on established 200 CONNECT tunnel must fail.
    let mut client = make_client();
    let mut req_out = Vec::new();
    let sid = client.send_request(&[(b":method", b"CONNECT"), (b":authority", b"tunnel.example.com:443")], false, &mut req_out).unwrap();
    assert_eq!(sid, 1);
    let ok_block = encode_block(&[(b":status", b"200")], 0);
    let mut ok_wire = Vec::new();
    encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &ok_block, pad_len: 0 }, &mut ok_wire).unwrap();
    let (ev, _) = client.feed_frame(&ok_wire).unwrap();
    assert!(matches!(ev, H2Event::Response { stream_id: 1, .. }));
    assert_eq!(client.feed_frame(&trailer_wire).unwrap_err(), H2Error::ProtocolError);
}

#[test]
fn hpack_warm_encoder_static_non_pseudo_exact_and_direct_string_encoding() {
    let mut enc = HpackEncoder::default();
    let mut dec = HpackDecoder::default();
    let mut scratch = HeaderBlockScratch::new();

    // Warm up dynamic table.
    let warm: &[(&[u8], &[u8])] =
        &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cdn.example.com"), (b":path", b"/assets/app.js"), (b"accept-encoding", b"gzip, deflate"), (b"etag", b""), (b"x-custom", b"warm-value-12345")];
    let mut b1 = Vec::new();
    enc.encode_into(warm, &mut b1);
    dec.decode_into(&b1, &mut scratch, 65_536).unwrap();

    // Second encode must hit warm path for every single header including static non-pseudo
    // exact entries (`accept-encoding: gzip, deflate` = 0x90, `etag: ""` = 0xA2).
    let mut b2 = Vec::new();
    enc.encode_into(warm, &mut b2);
    assert_eq!(b2.len(), warm.len(), "every warm/static exact header should encode to 1 byte");
    assert_eq!(b2[4], 0x80 | 16);
    assert_eq!(b2[5], 0x80 | 34);
    dec.decode_into(&b2, &mut scratch, 65_536).unwrap();
    for (i, &(n, v)) in warm.iter().enumerate() {
        assert_eq!(scratch.get(i), Some((n, v)));
    }

    // Direct-into-out string encoding: non-compressible (<127), compressible (<127), and >=127 bytes.
    let exp_val: Vec<u8> = (0..40).map(|i| b'!' + (i % 15)).collect();
    let comp_val = b"application/json; charset=utf-8".to_vec();
    let long_comp = vec![b'a'; 200];
    let long_exp: Vec<u8> = (0..180).map(|i| b'!' + (i % 15)).collect();
    let edge_hdrs: &[(&[u8], &[u8])] = &[(b"x-exp", &exp_val), (b"x-comp", &comp_val), (b"x-long-comp", &long_comp), (b"x-long-exp", &long_exp)];
    let mut b3 = Vec::new();
    enc.encode_into(edge_hdrs, &mut b3);
    dec.decode_into(&b3, &mut scratch, 65_536).unwrap();
    for (i, &(n, v)) in edge_hdrs.iter().enumerate() {
        assert_eq!(scratch.get(i), Some((n, v)));
    }

    // Force arena compaction and verify ExactHashIndex rebuild preserves exact lookups.
    let mut enc_small = HpackEncoder::new(512);
    let mut dec_small = HpackDecoder::new(512);
    for round in 0..32u32 {
        let v = format!("round-value-{round:04}-padding-bytes");
        let hdrs: &[(&[u8], &[u8])] = &[(b"x-round", v.as_bytes()), (b"x-fixed", b"stays-or-rebuilds")];
        let mut blk = Vec::new();
        enc_small.encode_into(hdrs, &mut blk);
        dec_small.decode_into(&blk, &mut scratch, 65_536).unwrap();
        assert_eq!(scratch.get(0), Some((&b"x-round"[..], v.as_bytes())));
        assert_eq!(scratch.get(1), Some((&b"x-fixed"[..], &b"stays-or-rebuilds"[..])));
    }
}

#[test]
fn compact_huff_cache_and_dyn_decode_eviction_preserve_validation_provenance() {
    let sec = SecureConfig::new();
    let mut enc = HpackEncoder::new(256);
    let mut dec = HpackDecoder::new(256);
    let mut sc = HeaderBlockScratch::new();

    // Decode > 64 distinct Huffman-encoded authorities & paths to exercise 32-slot direct-mapped
    // HuffCache collisions/replacements and dynamic table eviction.
    for i in 0..80u32 {
        let auth = format!("svc-{i:03}.example.com:8443");
        let path = format!("/api/v1/items/{i}?filter=active&page={}", i % 7);
        let custom = format!("val-{i:03}");
        let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", auth.as_bytes()), (b":path", path.as_bytes()), (b"x-item", custom.as_bytes())];
        let mut blk = Vec::new();
        enc.encode_into(hdrs, &mut blk);
        dec.decode_into(&blk, &mut sc, 65_536).unwrap();
        let head = validate_h2_request(&sc, &sec).unwrap();
        assert_eq!(head.header_count, 5);
        assert_eq!(sc.get(2), Some((&b":authority"[..], auth.as_bytes())));
        assert_eq!(sc.get(3), Some((&b":path"[..], path.as_bytes())));
    }

    // Non-Huffman literal with invalid :authority must still be rejected after dynamic insertion.
    let mut raw_enc = HpackEncoder::new(4096);
    raw_enc.set_use_huffman(false);
    let mut raw_dec = HpackDecoder::new(4096);
    let bad: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"bad host:80"), (b":path", b"/ok?x=1")];
    let mut b1 = Vec::new();
    let mut b2 = Vec::new();
    raw_enc.encode_into(bad, &mut b1);
    raw_enc.encode_into(bad, &mut b2);
    raw_dec.decode_into(&b1, &mut sc, 65_536).unwrap();
    assert!(validate_h2_request(&sc, &sec).is_err());
    raw_dec.decode_into(&b2, &mut sc, 65_536).unwrap();
    assert!(validate_h2_request(&sc, &sec).is_err());
}

#[test]
fn raw_header_fast_path_and_zero_copy_outbound_validation_parity() {
    let mut s_fast = make_server();
    let mut s_pad = make_server();
    let block = encode_block(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1"), (b"content-length", b"5")], 0);
    let (mut w_fast, mut w_pad) = (Vec::new(), Vec::new());
    encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &block, pad_len: 0 }, &mut w_fast).unwrap();
    encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &block, pad_len: 4 }, &mut w_pad).unwrap();
    encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"hello", pad_len: 0 }, &mut w_fast).unwrap();
    encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"hello", pad_len: 3 }, &mut w_pad).unwrap();

    let mut off_f = 0;
    let mut off_p = 0;
    while off_f < w_fast.len() {
        let (ef, cf) = s_fast.feed_frame(&w_fast[off_f..]).unwrap();
        let (ep, cp) = s_pad.feed_frame(&w_pad[off_p..]).unwrap();
        off_f += cf;
        off_p += cp;
        match (ef, ep) {
            (H2Event::RequestHeaders { stream_id: a, end_stream: ea, .. }, H2Event::RequestHeaders { stream_id: b, end_stream: eb, .. }) => assert_eq!((a, ea), (b, eb)),
            (H2Event::Data { stream_id: a, end_stream: ea, data: da, .. }, H2Event::Data { stream_id: b, end_stream: eb, data: db, .. }) => assert_eq!((a, ea, da), (b, eb, db)),
            other => panic!("unexpected event mismatch: {other:?}"),
        }
    }

    // Zero-copy outbound validation rejects forbidden headers & uppercase names without mutating output.
    let mut client = make_client();
    let mut out = Vec::new();
    let bad_pairs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"connection", b"keep-alive")];
    assert!(client.send_request(bad_pairs, true, &mut out).is_err());
    assert!(out.is_empty());
    let bad_modes: &[(&[u8], &[u8], IndexingMode)] = &[
        (b":method", b"GET", IndexingMode::Indexed),
        (b":scheme", b"https", IndexingMode::Indexed),
        (b":authority", b"a.com", IndexingMode::Indexed),
        (b":path", b"/", IndexingMode::Indexed),
        (b"X-Upper", b"1", IndexingMode::WithoutIndexing),
    ];
    assert!(client.send_request_with_modes(bad_modes, true, &mut out).is_err());
    assert!(out.is_empty());
}
