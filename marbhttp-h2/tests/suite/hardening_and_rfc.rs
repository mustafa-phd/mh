use super::common::{cli, collect_frames, cont_f, data_f, enc_headers, hdr_f, iws_f, ping_f, req_f, srv};
use marbhttp_h2::*;
use marbhttp_header_secure::{HeaderMap, RequestHead, SecureConfig, SecureError};

#[test]
fn queued_goaway_enforces_admission_and_draining_before_flush() {
    let mut s = srv();
    let mut zero_buf = Vec::new();
    let mut full = BoundedVecSink::new(&mut zero_buf, 0);
    // Open stream 1 and finish it cleanly so active_stream_count() == 0.
    s.feed_frame(&req_f(1, b"GET", b"/one", false)).unwrap();
    let mut out_ok = Vec::new();
    s.send_response(1, &[(b":status", b"200")], true, &mut out_ok).unwrap();
    s.feed_frame(&data_f(1, true, b"")).unwrap();
    assert_eq!(s.active_stream_count(), 0);

    // Trigger InvalidStreamId (client-initiated even stream ID) into a 0-byte sink -> queues fatal GOAWAY(1, ProtocolError).
    let bad = hdr_f(2, true, true, &enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], 0));
    let err = s.feed_frame_into(&bad, &mut full).unwrap_err();
    assert_eq!(err.error, H2Error::InvalidStreamId);
    // Queued GOAWAY must immediately report drained (0 active streams, last_stream_id = 1 < 2^31 - 1).
    assert!(s.is_drained());

    // A new stream > last_stream_id (stream 3) must be refused BEFORE/DURING draining the queued GOAWAY.
    let mut drain = Vec::new();
    let r3 = req_f(3, b"GET", b"/three", true);
    let err3 = s.feed_frame_into(&r3, &mut drain).unwrap_err();
    assert_eq!(err3.error, H2Error::RefusedStream);

    // Draining emitted the queued fatal GOAWAY (plus RST_STREAM for refused stream 3).
    let frames = collect_frames(&drain);
    assert!(frames.iter().any(|f| matches!(f, Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::ProtocolError, .. })));
}

#[test]
fn fatal_goaway_after_no_error_at_same_last_stream_id_and_fifo_priority() {
    let mut s = super::common::srv_cfg(super::common::h2_cfg().with_max_outbound_control_frames(1));
    s.feed_frame(&req_f(1, b"GET", b"/a", true)).unwrap();

    // Emit NO_ERROR GOAWAY(1) first.
    let mut wire = Vec::new();
    s.send_goaway(1, ErrorCode::NoError, b"graceful", &mut wire).unwrap();

    // Trigger fatal InvalidStreamId at the SAME last_remote_stream_id == 1 into a 0-byte sink.
    // Fatal GOAWAY must NOT be suppressed by prior NO_ERROR GOAWAY(1) and must queue cleanly.
    let mut zero_buf = Vec::new();
    let mut zero = BoundedVecSink::new(&mut zero_buf, 0);
    let bad = hdr_f(2, true, true, &enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], 0));
    let err = s.feed_frame_into(&bad, &mut zero).unwrap_err();
    assert_eq!(err.error, H2Error::InvalidStreamId);

    let mut flushed = Vec::new();
    s.drain_pending_into(&mut flushed).unwrap();
    let frames = collect_frames(&flushed);
    assert!(matches!(frames.first(), Some(Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::ProtocolError, .. })));
}

#[test]
fn cookie_recombination_enforces_max_headers_validates_values_and_preserves_gt64_never_indexed() {
    // 1. max_headers must be enforced BEFORE cookie recombination collapses N crumbs into 1 header.
    let cfg = super::common::h2_cfg().with_header_security(SecureConfig::new().with_max_headers(6));
    let mut s = super::common::srv_cfg(cfg);
    let mut hdrs: Vec<(&[u8], &[u8])> = vec![(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (b"cookie", b"a=1"), (b"cookie", b"b=2"), (b"cookie", b"c=3")];
    let blk = enc_headers(&hdrs, 0);
    assert_eq!(s.feed_frame(&hdr_f(1, true, true, &blk)), Err(H2Error::HeaderSecurity(SecureError::TooLarge)));

    // 2. Leading/trailing SP in a cookie crumb must be rejected BEFORE recombination hides it.
    let mut s2 = srv();
    hdrs.truncate(4);
    hdrs.push((b"cookie", b"a=1 "));
    hdrs.push((b"cookie", b"b=2"));
    let blk_bad = enc_headers(&hdrs, 0);
    assert_eq!(s2.feed_frame(&hdr_f(1, true, true, &blk_bad)), Err(H2Error::InvalidHeaderValue));

    // 3. Outbound cookie crumbling rejects invalid raw cookie value BEFORE splitting/trimming.
    let mut c = cli();
    let mut out = Vec::new();
    let err = c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (b"cookie", b" a=1; b=2")], true, &mut out);
    assert_eq!(err, Err(H2Error::InvalidHeaderValue));

    // 4. Outbound RequestHead cookie crumbling works cleanly without HeaderMap re-hashing.
    let mut hm = HeaderMap::new();
    hm.append(b"Cookie", b"x=1; y=2; z=3").unwrap();
    hm.append(b"X-Test", b"ok").unwrap();
    let head = RequestHead::new(b"GET", b"/").unwrap().with_headers(hm);
    let mut req_wire = Vec::new();
    let sid = c.send_request_head(&head, b"https", Some(b"example.com"), true, &mut req_wire).unwrap();
    let mut s3 = srv();
    let (H2Event::RequestHeaders { stream_id, .. }, _) = s3.feed_frame(&req_wire).unwrap() else { panic!("expected RequestHeaders") };
    assert_eq!(stream_id, sid);
    assert_eq!(s3.header_scratch().iter().find(|&(k, _)| k == b"cookie").map(|(_, v)| v), Some(b"x=1; y=2; z=3".as_slice()));

    // 5. NeverIndexed flag preserved for header index >= 64 during cookie recombination.
    let mut enc = HpackEncoder::new(0);
    let mut dec = HpackDecoder::new(0);
    let mut modes: Vec<(&[u8], &[u8], IndexingMode)> = vec![(b"cookie", b"a=1", IndexingMode::WithoutIndexing), (b"cookie", b"b=2", IndexingMode::WithoutIndexing)];
    let pad_vals: Vec<String> = (0..64).map(|i| format!("v{i}")).collect();
    for v in &pad_vals {
        modes.push((b"x-pad", v.as_bytes(), IndexingMode::WithoutIndexing));
    }
    modes.push((b"x-secret", b"top-secret", IndexingMode::NeverIndexed));
    let mut wire = Vec::new();
    enc.encode_headers_with_modes(&modes, &mut wire);
    let mut sc = HeaderBlockScratch::new();
    dec.decode_into(&wire, &mut sc, 65_536).unwrap();
    assert!(sc.is_never_indexed(66));
    assert!(sc.recombine_cookies());
    // After recombining 2 cookies into 1, x-secret shifts from index 66 to index 65.
    let secret_idx = sc.iter().position(|(k, _)| k == b"x-secret").unwrap();
    assert_eq!(secret_idx, 65);
    assert!(sc.is_never_indexed(secret_idx));
}

#[test]
fn streaming_continuation_compressed_wire_budget_and_split_large_literal() {
    // Uncompressed header list <= max_header_list_size (1024), split across tiny 16-byte CONTINUATION chunks.
    let mut s = super::common::srv_cfg(super::common::h2_cfg().with_max_header_list_size(1024).with_max_continuation_frames(64));
    let long_val = vec![b'a'; 400];
    let mut enc = HpackEncoder::new(0);
    enc.set_use_huffman(false);
    let mut blk = Vec::new();
    enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/split"), (b"x-big", &long_val)], &mut blk);
    let chunks: Vec<&[u8]> = blk.chunks(16).collect();
    assert!(chunks.len() > 10);
    let first = hdr_f(1, true, false, chunks[0]);
    let (ev, _) = s.feed_frame(&first).unwrap();
    assert!(matches!(ev, H2Event::ContinuationPending { stream_id: 1 }));
    for (i, ch) in chunks[1..].iter().enumerate() {
        let end_h = i + 2 == chunks.len();
        let cf = cont_f(1, end_h, ch);
        let (ev, _) = s.feed_frame(&cf).unwrap();
        if end_h {
            assert!(matches!(ev, H2Event::RequestHeaders { stream_id: 1, .. }));
        } else {
            assert!(matches!(ev, H2Event::ContinuationPending { stream_id: 1 }));
        }
    }
    assert_eq!(s.header_scratch().iter().find(|&(k, _)| k == b"x-big").map(|(_, v)| v), Some(long_val.as_slice()));
}

#[test]
fn h2c_connection_close_method_max_value_and_client_101_validation_and_pooling() {
    let cfg = SecureConfig::new();
    let mut settings_buf = Vec::new();
    encode_config_http2_settings(&super::common::h2_cfg(), &mut settings_buf).unwrap();
    let settings = core::str::from_utf8(&settings_buf).unwrap();

    // 1. Reject Connection: close in h2c upgrade request.
    let req_close = format!("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade, HTTP2-Settings, close\r\nUpgrade: h2c\r\nHTTP2-Settings: {settings}\r\n\r\n");
    assert_eq!(H2Connection::from_h2c_upgrade(super::common::h2_cfg(), req_close.as_bytes()).unwrap_err(), H2Error::InvalidH2cUpgrade);

    // 2. Enforce cfg.max_value on GET/POST methods in precheck_h2c_upgrade.
    let tiny_cfg = super::common::h2_cfg().with_header_security(SecureConfig::new().with_max_value(2));
    let req_get = format!("GET / HTTP/1.1\r\nHost: ex\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: {settings}\r\n\r\n");
    assert_eq!(H2Connection::from_h2c_upgrade(tiny_cfg, req_get.as_bytes()).unwrap_err(), H2Error::HeaderSecurity(SecureError::TooLarge));

    // 3. Validate client 101 Switching Protocols response.
    let ok_101 = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\nEXTRA";
    let consumed = validate_h2c_upgrade_response(ok_101, &cfg).unwrap();
    assert_eq!(&ok_101[consumed..], b"EXTRA");

    assert_eq!(validate_h2c_upgrade_response(b"HTTP/1.1 200 OK\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n", &cfg), Err(H2Error::InvalidH2cUpgrade));
    assert_eq!(validate_h2c_upgrade_response(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", &cfg), Err(H2Error::InvalidH2cUpgrade));
    assert_eq!(validate_h2c_upgrade_response(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\n\r\n", &cfg), Err(H2Error::InvalidH2cUpgrade));
    assert_eq!(validate_h2c_upgrade_response(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n", &cfg), Err(H2Error::Incomplete));

    // 4. Pooled client h2c upgrade reuse via from_client_h2c_upgrade_into & from_client_h2c_upgrade_response_into.
    let mut pooled = cli();
    let mut out = Vec::new();
    let written = pooled.from_client_h2c_upgrade_into(super::common::h2_cfg(), RequestMethod::Other, &mut out).unwrap();
    assert_eq!(written, out.len());
    assert!(out.starts_with(CLIENT_PREFACE));
    assert_eq!(pooled.active_stream_count(), 1);

    out.clear();
    let (used, written2) = pooled.from_client_h2c_upgrade_response_into(super::common::h2_cfg(), RequestMethod::Head, ok_101, &mut out).unwrap();
    assert_eq!((used, written2), (consumed, out.len()));
    assert_eq!(pooled.active_stream_count(), 1);
}

#[test]
fn hpack_two_varying_headers_cache_roundtrip_and_path_two_hit_admission() {
    let mut enc = HpackEncoder::new(4096);
    let mut dec = HpackDecoder::new(4096);
    let mut wire = Vec::new();
    let mut sc = HeaderBlockScratch::new();

    // Prime cache with 2 varying headers (:path and x-request-id).
    for i in 0..32u32 {
        let p = format!("/v1/items/{i:04}");
        let rid = format!("req-{i:08}");
        let hdrs: [(&[u8], &[u8]); 6] = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", p.as_bytes()), (b"accept", b"application/json"), (b"x-request-id", rid.as_bytes())];
        wire.clear();
        enc.encode_into(&hdrs, &mut wire);
        dec.decode_into(&wire, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs);
    }

    // Verify 2-hit admission for repeated tail :path when it appears twice in a row.
    let mut enc2 = HpackEncoder::new(4096);
    let mut dec2 = HpackDecoder::new(4096);
    let mut w1 = Vec::new();
    let mut w2 = Vec::new();
    let base: [(&[u8], &[u8]); 4] = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/hot-route-12345")];
    enc2.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/seed")], &mut w1);
    dec2.decode_into(&w1, &mut sc, 65_536).unwrap();
    w1.clear();
    enc2.encode_into(&base, &mut w1);
    dec2.decode_into(&w1, &mut sc, 65_536).unwrap();
    assert_eq!(sc.iter().collect::<Vec<_>>(), base);
    enc2.encode_into(&base, &mut w2);
    dec2.decode_into(&w2, &mut sc, 65_536).unwrap();
    assert_eq!(sc.iter().collect::<Vec<_>>(), base);
}

#[test]
fn rfc9218_response_priority_merge_request_priority_and_push_priority_update() {
    // 1. Server merges outbound response `Priority` header with client priority BEFORE body scheduling.
    let mut s = srv();
    let mut c = cli();
    let mut c2s = Vec::new();
    // Stream 1: client requests u=5, stream 3: client requests u=4.
    let s1 = c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/1"), (b"priority", b"u=5")], true, &mut c2s).unwrap();
    let s3 = c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/3"), (b"priority", b"u=4")], true, &mut c2s).unwrap();
    // Client also recorded outbound request priority on its own streams.
    assert_eq!(c.stream_priority(s1), StreamPriority { urgency: 5, incremental: false });
    assert_eq!(c.stream_priority(s3), StreamPriority { urgency: 4, incremental: false });

    let mut pos = 0;
    while pos < c2s.len() {
        let (_, n) = s.feed_frame(&c2s[pos..]).unwrap();
        pos += n;
    }
    assert_eq!(s.next_writable_stream(), Some(s3));

    // Server sends response on stream 1 with `priority: u=1, i`, upgrading stream 1 above stream 3!
    let mut s2c = Vec::new();
    s.send_response(s1, &[(b":status", b"200"), (b"priority", b"u=1, i")], false, &mut s2c).unwrap();
    assert_eq!(s.stream_priority(s1), StreamPriority { urgency: 1, incremental: true });
    assert_eq!(s.next_writable_stream(), Some(s1));

    // 2. Client sends RFC 9218 push priority update (frame 0x11) for a server-pushed stream.
    let mut push_srv = super::common::srv_cfg(super::common::h2_cfg().with_enable_push(true));
    let mut push_cli = super::common::cli_cfg(super::common::h2_cfg().with_enable_push(true));
    let mut wire = Vec::new();
    push_cli.send_local_settings(&mut wire).unwrap();
    push_srv.feed_frame(&wire).unwrap();
    wire.clear();
    let req_sid = push_cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], true, &mut wire).unwrap();
    push_srv.feed_frame(&wire).unwrap();
    wire.clear();
    let pid = push_srv.send_push_promise(req_sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/asset.js")], &mut wire).unwrap();
    push_cli.feed_frame(&wire).unwrap();
    wire.clear();
    push_cli.send_push_priority_update(pid, b"u=0, i", &mut wire).unwrap();
    let (ev, _) = push_srv.feed_frame(&wire).unwrap();
    assert!(matches!(ev, H2Event::PriorityUpdate { push: true, prioritized_element_id, .. } if prioritized_element_id == pid));
    assert_eq!(push_srv.stream_priority(pid), StreamPriority { urgency: 0, incremental: true });
}

#[test]
fn cached_outbound_enc_sec_slot_preserves_merged_rfc9218_priority() {
    use marbhttp_header_secure::ResponseHead;

    let mut c = cli();
    let mut s = srv();
    let mut c2s = Vec::new();
    let mut s2c = Vec::new();

    // 1. Pairs: multiple priority headers + invalid/out-of-range values ignored, repeated to hit EncSecSlot exact cache.
    let pair_req = [
        (b":method".as_slice(), b"GET".as_slice()),
        (b":scheme", b"https"),
        (b":authority", b"cache.example"),
        (b":path", b"/item"),
        (b"priority", b"u=1"),
        (b"priority", b"@invalid"),
        (b"priority", b"u=9"),
        (b"priority", b"i"),
    ];
    for _ in 0..4 {
        let sid = c.send_request(&pair_req, true, &mut c2s).unwrap();
        assert_eq!(c.stream_priority(sid), StreamPriority::new(1, true));
    }

    // 2. Varied `:path` preserves cached `priority`, while varied `priority` never reuses stale cached priority.
    let base_req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"cache.example"), (b":path", b"/p1"), (b"priority", b"u=2, i")];
    for _ in 0..3 {
        let sid = c.send_request(&base_req, true, &mut c2s).unwrap();
        assert_eq!(c.stream_priority(sid), StreamPriority::new(2, true));
    }
    let varied_path_req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"cache.example"), (b":path", b"/p2"), (b"priority", b"u=2, i")];
    let sid_vp = c.send_request(&varied_path_req, true, &mut c2s).unwrap();
    assert_eq!(c.stream_priority(sid_vp), StreamPriority::new(2, true));
    let varied_prio_req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"cache.example"), (b":path", b"/p1"), (b"priority", b"u=6, i=?0")];
    let sid_vpr = c.send_request(&varied_prio_req, true, &mut c2s).unwrap();
    assert_eq!(c.stream_priority(sid_vpr), StreamPriority::new(6, false));

    // 3. Modes: repeated to hit EncSecSlot cache.
    let modes_req = [
        (b":method".as_slice(), b"GET".as_slice(), IndexingMode::Indexed),
        (b":scheme", b"https", IndexingMode::Indexed),
        (b":authority", b"cache.example", IndexingMode::Indexed),
        (b":path", b"/modes", IndexingMode::Indexed),
        (b"priority", b"u=0, i", IndexingMode::WithoutIndexing),
    ];
    for _ in 0..4 {
        let sid = c.send_request_with_modes(&modes_req, true, &mut c2s).unwrap();
        assert_eq!(c.stream_priority(sid), StreamPriority::new(0, true));
    }

    // 4. Head: mixed-case `Priority` in HeaderMap, repeated to hit EncSecSlot cache.
    let mut req_head = RequestHead::new(b"GET", b"/head").unwrap();
    req_head.headers_mut().append(b"Priority", b"u=1").unwrap();
    req_head.headers_mut().append(b"PRIORITY", b"i").unwrap();
    for _ in 0..4 {
        let sid = c.send_request_head(&req_head, b"https", Some(b"cache.example"), true, &mut c2s).unwrap();
        assert_eq!(c.stream_priority(sid), StreamPriority::new(1, true));
    }

    // 5. Cached EncSecSlot response with partial `priority: i` merges onto distinct per-stream client urgencies.
    let mut resp_sids = Vec::new();
    for u in [5u8, 2, 6, 4] {
        let pval = [b'u', b'=', b'0' + u];
        let sid = c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cache.example"), (b":path", b"/resp"), (b"priority", &pval)], true, &mut c2s).unwrap();
        resp_sids.push((sid, u));
    }
    let mut pos = 0;
    while pos < c2s.len() {
        let (_, n) = s.feed_frame(&c2s[pos..]).unwrap();
        pos += n;
    }
    let inc_only_resp = [(b":status".as_slice(), b"200".as_slice()), (b"priority", b"i")];
    for &(sid, expected_u) in &resp_sids {
        s.send_response(sid, &inc_only_resp, false, &mut s2c).unwrap();
        assert_eq!(s.stream_priority(sid), StreamPriority::new(expected_u, true));
    }

    // 6. ResponseHead with mixed-case `Priority` and partial `u=1` preserves existing `incremental = true` across cached hits.
    c2s.clear();
    let mut head_resp_sids = Vec::new();
    for inc in [true, false, true, false] {
        let pval: &[u8] = if inc { b"u=5, i" } else { b"u=5, i=?0" };
        let sid = c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cache.example"), (b":path", b"/rhead"), (b"priority", pval)], true, &mut c2s).unwrap();
        head_resp_sids.push((sid, inc));
    }
    pos = 0;
    while pos < c2s.len() {
        let (_, n) = s.feed_frame(&c2s[pos..]).unwrap();
        pos += n;
    }
    let mut resp_head = ResponseHead::new(200).unwrap();
    resp_head.headers_mut().append(b"Priority", b"u=1").unwrap();
    for &(sid, expected_inc) in &head_resp_sids {
        s.send_response_head(sid, &resp_head, false, &mut s2c).unwrap();
        assert_eq!(s.stream_priority(sid), StreamPriority::new(1, expected_inc));
    }

    // 7. PushPromise records outbound `priority` header on the promised stream.
    let mut push_srv = super::common::srv_cfg(super::common::h2_cfg().with_enable_push(true));
    let mut push_cli = super::common::cli_cfg(super::common::h2_cfg().with_enable_push(true));
    let mut wire = Vec::new();
    push_cli.send_local_settings(&mut wire).unwrap();
    push_srv.feed_frame(&wire).unwrap();
    wire.clear();
    let assoc = push_cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cache.example"), (b":path", b"/")], true, &mut wire).unwrap();
    push_srv.feed_frame(&wire).unwrap();
    wire.clear();
    let pid = push_srv.send_push_promise(assoc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cache.example"), (b":path", b"/push.js"), (b"priority", b"u=2, i")], &mut wire).unwrap();
    assert_eq!(push_srv.stream_priority(pid), StreamPriority::new(2, true));
}

#[test]
fn rtt_gated_bdp_ewma_srtt_backoff_and_congestion_gating() {
    let mut s = super::common::srv_cfg(super::common::h2_cfg().with_bdp_max_window_size(1_048_576));
    s.record_activity(10_000);
    s.feed_frame(&req_f(1, b"GET", b"/bdp", false)).unwrap();

    // First DATA triggers 1st BDP PING probe.
    let mut out1 = Vec::new();
    s.feed_frame_into(&data_f(1, false, &[b'x'; 16_384]), &mut out1).unwrap();
    let opaque1 = collect_frames(&out1)
        .into_iter()
        .find_map(|f| match f {
            Frame::Ping { ack: false, opaque_data } => Some(opaque_data),
            _ => None,
        })
        .expect("first DATA should emit BDP PING");

    // Acknowledge PING after 10ms (10_000 us): SRTT initialized to 10_000 us.
    // Not enough bytes (< 2/3 of 65535), so window does not grow -> stable_rounds = 1 -> next_probe_us = 20_000 + 20_000 = 40_000.
    s.record_activity(20_000);
    let mut out_ack1 = Vec::new();
    s.feed_frame_into(&ping_f(true, opaque1), &mut out_ack1).unwrap();
    assert_eq!(s.last_rtt_us(), Some(10_000));
    assert_eq!(s.smoothed_rtt_us(), Some(10_000));

    // Another DATA frame at t=25_000 (< 40_000) must NOT emit a BDP PING due to backoff!
    s.record_activity(25_000);
    let mut out_suppressed = Vec::new();
    s.feed_frame_into(&data_f(1, false, &[b'y'; 4_096]), &mut out_suppressed).unwrap();
    assert!(collect_frames(&out_suppressed).iter().all(|f| !matches!(f, Frame::Ping { ack: false, .. })));

    // After backoff expires (t=45_000 >= 40_000), DATA triggers next BDP PING.
    s.record_activity(45_000);
    let mut out2 = Vec::new();
    s.feed_frame_into(&data_f(1, false, &[b'z'; 4_096]), &mut out2).unwrap();
    let opaque2 = collect_frames(&out2)
        .into_iter()
        .find_map(|f| match f {
            Frame::Ping { ack: false, opaque_data } => Some(opaque_data),
            _ => None,
        })
        .expect("DATA after backoff should emit BDP PING");

    // Acknowledge after 18ms (18_000 us): EWMA SRTT = (10_000 * 7 + 18_000) / 8 = 11_000 us.
    s.record_activity(63_000);
    let mut out_ack2 = Vec::new();
    s.feed_frame_into(&ping_f(true, opaque2), &mut out_ack2).unwrap();
    assert_eq!(s.last_rtt_us(), Some(18_000));
    assert_eq!(s.smoothed_rtt_us(), Some(11_000));

    // Explicit congestion test: high peak BW followed by severe RTT spike suppresses growth.
    let mut s2 = super::common::srv();
    let mut w = Vec::new();
    s2.feed_frame(&req_f(1, b"GET", b"/cong", false)).unwrap();
    s2.set_stream_recv_window_size(1, 262_144, &mut w).unwrap();
    s2.send_bdp_ping(1_000, *b"bdp_hi01", &mut w).unwrap();
    // 50KB in 1ms = 50 MB/s -> grows window from 65535 -> 131070.
    for _ in 0..4 {
        s2.feed_frame(&data_f(1, false, &[b'a'; 12_500])).unwrap();
    }
    let grew = s2.on_bdp_ping_ack(*b"bdp_hi01", 2_000, 1_048_576, &mut w).unwrap();
    assert!(grew.is_some());
    s2.release_capacity(1, 50_000, &mut w).unwrap();

    // Next probe: 100KB in 100ms = 1 MB/s (<< 75% of 50 MB/s peak) -> congestion suppresses growth!
    s2.send_bdp_ping(10_000, *b"bdp_lo02", &mut w).unwrap();
    for _ in 0..8 {
        s2.feed_frame(&data_f(1, false, &[b'b'; 12_500])).unwrap();
    }
    let suppressed = s2.on_bdp_ping_ack(*b"bdp_lo02", 110_000, 1_048_576, &mut w).unwrap();
    assert_eq!(suppressed, None);
}

#[test]
fn settings_iws_rise_unblocks_only_newly_writable_streams() {
    let mut c = cli();
    let mut wire = Vec::new();
    // Lower remote IWS to 10 bytes.
    c.feed_frame(&iws_f(10)).unwrap();
    let s1 = c.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/1")], false, &mut wire).unwrap();
    let s3 = c.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/3")], false, &mut wire).unwrap();
    // Exhaust stream 1 window (10 bytes), leave stream 3 writable (10 bytes remaining).
    c.send_data(s1, &[0u8; 10], false, &mut wire).unwrap();
    assert_eq!(c.next_writable_stream(), Some(s3));

    // Raise IWS back to 20 -> stream 1 transitions blocked -> writable (+10).
    c.feed_frame(&iws_f(20)).unwrap();
    let mut seen = Vec::new();
    while let Some(sid) = c.next_writable_stream() {
        seen.push(sid);
        c.send_data(sid, b"x", true, &mut wire).unwrap();
    }
    assert!(seen.contains(&s1) && seen.contains(&s3));
}

#[test]
fn rfc8470_h2_early_data_policy_evaluation_matrix() {
    let parse_req = |headers: &[(&[u8], &[u8])]| -> (H2RequestHead, HeaderBlockScratch) {
        let mut s = srv();
        let blk = enc_headers(headers, 0);
        let (H2Event::RequestHeaders { head, .. }, _) = s.feed_frame(&hdr_f(1, true, true, &blk)).unwrap() else {
            panic!("expected RequestHeaders");
        };
        let mut sc = HeaderBlockScratch::new();
        let mut dec = HpackDecoder::new(DEFAULT_HEADER_TABLE_SIZE);
        dec.decode_into(&blk, &mut sc, 16384).unwrap();
        (head, sc)
    };

    // Re-exported RFC 8470 primitives.
    assert_eq!(TOO_EARLY_STATUS, 425);
    assert_eq!(EARLY_DATA_HEADER_NAME, b"early-data");
    assert_eq!(TOO_EARLY_H2_H3_HEADERS, [(b":status".as_slice(), b"425".as_slice()), (b"content-length".as_slice(), b"0".as_slice())]);
    assert!(is_safe_method(b"GET") && is_safe_method(b"HEAD") && is_safe_method(b"OPTIONS") && is_safe_method(b"TRACE"));
    assert!(!is_safe_method(b"PUT") && !is_safe_method(b"POST"));
    assert!(is_idempotent_method(b"PUT") && is_idempotent_method(b"DELETE") && !is_idempotent_method(b"POST") && !is_idempotent_method(b"PATCH"));
    assert!(can_retry_after_425(true) && !can_retry_after_425(false));
    assert_eq!(EarlyData::parse(b" 1 ").unwrap().as_bytes(), b"1");
    assert_eq!(EarlyData::parse(b""), Err(EarlyDataError::Empty));
    assert_eq!(EarlyData::parse(b"0"), Err(EarlyDataError::InvalidValue));
    assert!(has_early_data_header([(b"Early-Data".as_slice(), b"1".as_slice())]));
    assert!(!has_early_data_header([(b"Early-Data".as_slice(), b"0".as_slice())]));

    // 1. Non-early-data POST with query string and credentials is always allowed.
    let (head, sc) = parse_req(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/submit?x=1"), (b"authorization", b"Bearer tok"), (b"cookie", b"sid=abc")]);
    let d = evaluate_h2_early_data(&head, &sc, false, &EarlyDataPolicy::reject_all());
    assert_eq!(d, EarlyDataDecision::Allow);
    assert!(d.is_allowed() && !d.is_rejected() && d.status_code().is_none() && !d.should_add_early_data_header());

    // 2. Non-"1" Early-Data header values are ignored per RFC 8470 §5.1.
    for raw in [b"0".as_slice(), b"2", b"1, 1"] {
        let (h, s) = parse_req(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (b"early-data", raw)]);
        assert_eq!(evaluate_h2_early_data(&h, &s, false, &EarlyDataPolicy::new()), EarlyDataDecision::Allow);
    }

    // 3. Transport 0-RTT without Early-Data header requires forwarding Early-Data: 1 on safe methods.
    let (get_h, get_s) = parse_req(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/static/app.js")]);
    let fwd = evaluate_h2_early_data(&get_h, &get_s, true, &EarlyDataPolicy::new());
    assert_eq!(fwd, EarlyDataDecision::AllowAndForwardHeader);
    assert!(fwd.is_allowed() && fwd.should_add_early_data_header() && fwd.status_code().is_none());

    // 4. Both transport 0-RTT and Early-Data: 1 present -> Allow without duplicating header.
    let (get_ed_h, get_ed_s) = parse_req(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/static/app.js"), (b"early-data", b"1")]);
    assert_eq!(evaluate_h2_early_data(&get_ed_h, &get_ed_s, true, &EarlyDataPolicy::new()), EarlyDataDecision::Allow);

    // 5. Default policy rejects unsafe methods (POST, PUT, DELETE, PATCH) with UnsafeMethod -> 425.
    for m in [b"POST".as_slice(), b"PUT", b"DELETE", b"PATCH"] {
        let (h, s) = parse_req(&[(b":method", m), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/res"), (b"early-data", b"1")]);
        let dec = evaluate_h2_early_data(&h, &s, false, &EarlyDataPolicy::new());
        assert_eq!(dec, EarlyDataDecision::RejectTooEarly(TooEarlyReason::UnsafeMethod));
        assert!(dec.is_rejected() && !dec.is_allowed() && dec.status_code() == Some(TOO_EARLY_STATUS));
    }

    // 6. Policy allowing idempotent methods permits PUT/DELETE but rejects POST/PATCH with NonIdempotentMethod.
    let idem_policy = EarlyDataPolicy::new().with_allow_idempotent_methods(true);
    for m in [b"PUT".as_slice(), b"DELETE"] {
        let (h, s) = parse_req(&[(b":method", m), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/res"), (b"early-data", b"1")]);
        assert_eq!(evaluate_h2_early_data(&h, &s, false, &idem_policy), EarlyDataDecision::Allow);
    }
    for m in [b"POST".as_slice(), b"PATCH"] {
        let (h, s) = parse_req(&[(b":method", m), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/res"), (b"early-data", b"1")]);
        assert_eq!(evaluate_h2_early_data(&h, &s, false, &idem_policy), EarlyDataDecision::RejectTooEarly(TooEarlyReason::NonIdempotentMethod));
    }

    // 7. Strict policy rejects query strings and all 3 credential headers (authorization, proxy-authorization, cookie).
    assert_eq!(evaluate_h2_early_data(&get_ed_h, &get_ed_s, false, &EarlyDataPolicy::strict()), EarlyDataDecision::Allow);
    let (q_h, q_s) = parse_req(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/search?q=1"), (b"early-data", b"1")]);
    assert_eq!(evaluate_h2_early_data(&q_h, &q_s, false, &EarlyDataPolicy::strict()), EarlyDataDecision::RejectTooEarly(TooEarlyReason::QueryStringDisallowed));
    for (cname, cval) in [(b"authorization".as_slice(), b"Bearer x".as_slice()), (b"proxy-authorization", b"Basic y"), (b"cookie", b"sid=1")] {
        let (c_h, c_s) = parse_req(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/me"), (b"early-data", b"1"), (cname, cval)]);
        assert_eq!(evaluate_h2_early_data(&c_h, &c_s, false, &EarlyDataPolicy::strict()), EarlyDataDecision::RejectTooEarly(TooEarlyReason::AuthenticatedDisallowed));
    }

    // 8. reject_all rejects even unauthenticated safe GET.
    assert_eq!(evaluate_h2_early_data(&get_ed_h, &get_ed_s, false, &EarlyDataPolicy::reject_all()), EarlyDataDecision::RejectTooEarly(TooEarlyReason::PolicyRejectAll));
}

#[test]
fn rfc8470_h2_send_too_early_425_wire_roundtrip_and_retry() {
    let (mut c, mut s) = (cli(), srv());
    let mut wire = Vec::new();

    // 1. Client sends POST with Early-Data: 1 on stream 1 (with body pending: end_stream = false).
    let s1 = c.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example"), (b":path", b"/orders"), (b"early-data", b"1")], false, &mut wire).unwrap();
    let (H2Event::RequestHeaders { stream_id, head, end_stream }, _) = s.feed_frame(&wire).unwrap() else {
        panic!("expected RequestHeaders");
    };
    assert_eq!((stream_id, end_stream), (s1, false));
    assert_eq!(evaluate_h2_early_data(&head, s.header_scratch(), true, &EarlyDataPolicy::new()), EarlyDataDecision::RejectTooEarly(TooEarlyReason::UnsafeMethod));

    // 2. Role & buffer error checks on send_too_early.
    let mut small = [0u8; 4];
    let mut tiny_sink = SliceSink::new(&mut small);
    assert_eq!(c.send_too_early(s1, &mut Vec::new()), Err(H2Error::ProtocolError));
    assert_eq!(s.send_too_early(99, &mut Vec::new()), Err(H2Error::ProtocolError));
    assert_eq!(s.send_too_early(s1, &mut tiny_sink), Err(H2Error::BufferTooSmall));

    // 3. Server sends 425 Too Early on stream 1; client decodes status 425 + content-length: 0 + END_STREAM.
    let mut resp_wire = Vec::new();
    let written = s.send_too_early(s1, &mut resp_wire).unwrap();
    assert_eq!(written, resp_wire.len());
    assert_eq!(s.stream_state(s1), StreamState::HalfClosedLocal);

    let (H2Event::Response { stream_id: rsid, head: rhead, end_stream: rend }, _) = c.feed_frame(&resp_wire).unwrap() else {
        panic!("expected 425 Response");
    };
    assert_eq!((rsid, rhead.status, rend), (s1, TOO_EARLY_STATUS, true));
    assert_eq!(c.header_scratch().iter().find(|&(k, _)| k == b"content-length").map(|(_, v)| v), Some(b"0".as_slice()));

    // 4. Client retries POST on stream 3 after 1-RTT handshake (no Early-Data header) -> allowed -> 200 OK.
    assert!(can_retry_after_425(true));
    let mut retry_wire = Vec::new();
    let s3 = c.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example"), (b":path", b"/orders")], true, &mut retry_wire).unwrap();
    let (H2Event::RequestHeaders { stream_id: r3_id, head: r3_head, .. }, _) = s.feed_frame(&retry_wire).unwrap() else {
        panic!("expected retried RequestHeaders");
    };
    assert_eq!(r3_id, s3);
    assert_eq!(evaluate_h2_early_data(&r3_head, s.header_scratch(), false, &EarlyDataPolicy::new()), EarlyDataDecision::Allow);
    let mut ok_wire = Vec::new();
    s.send_response(s3, &[(b":status", b"200")], true, &mut ok_wire).unwrap();
    let (H2Event::Response { stream_id: ok_sid, head: ok_head, end_stream: ok_end }, _) = c.feed_frame(&ok_wire).unwrap() else {
        panic!("expected 200 Response");
    };
    assert_eq!((ok_sid, ok_head.status, ok_end), (s3, 200, true));

    // Sending 425 on an already-closed stream fails with StreamClosed.
    assert_eq!(s.send_too_early(s3, &mut Vec::new()), Err(H2Error::StreamClosed));
}

#[test]
fn wave124e_rfc9113_pending_peak_window_overflow_guards() {
    let (mut c, mut s) = (cli(), srv());
    let mut wire = Vec::new();
    let sid = c.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/upload")], false, &mut wire).unwrap();
    let (H2Event::RequestHeaders { stream_id, .. }, _) = s.feed_frame(&wire).unwrap() else {
        panic!("expected RequestHeaders");
    };
    assert_eq!(stream_id, sid);
    wire.clear();

    // Queue a pending local SETTINGS_INITIAL_WINDOW_SIZE increase close to MAX_WINDOW_SIZE (unacked).
    let near_max = MAX_WINDOW_SIZE - 1024;
    s.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: near_max }], &mut wire).unwrap();
    wire.clear();

    // validate_recv_window_inc (via send_window_update / replenish_recv_window) must reject increments that would overflow once SETTINGS is ACKed.
    assert_eq!(s.send_window_update(sid, 2048, &mut wire), Err(H2Error::WindowOverflow));
    assert_eq!(s.replenish_recv_window(sid, 2048), Err(H2Error::WindowOverflow));
    // Increment within remaining headroom (<= 1024) succeeds.
    assert!(s.send_window_update(sid, 512, &mut wire).is_ok());

    // release_capacity_inner must also enforce pending_peak.
    wire.clear();
    let mut s2 = srv();
    let mut req_w = Vec::new();
    let mut c2 = cli();
    let sid2 = c2.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/up2")], false, &mut req_w).unwrap();
    s2.feed_frame(&req_w).unwrap();
    let mut data_w = Vec::new();
    c2.send_data(sid2, &[b'a'; 2048], false, &mut data_w).unwrap();
    s2.feed_frame(&data_w).unwrap();
    s2.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: MAX_WINDOW_SIZE - 1024 }], &mut wire).unwrap();
    wire.clear();
    // Stream window is 65535 - 2048, pending_peak is MAX_WINDOW_SIZE - 1024 - 65535, so headroom is 3072 -> releasing 4096 overflows!
    assert_eq!(s2.release_capacity(sid2, 4096, &mut wire), Err(H2Error::WindowOverflow));
}

#[test]
fn wave124e_rfc7838_altsvc_encode_validation_and_padded_closing_data() {
    assert_eq!(FrameSegments::encode_frame(&Frame::AltSvc { stream_id: 0, origin: b"", field_value: b"h3=\":443\"" }), Err(H2Error::ProtocolError));
    assert_eq!(FrameSegments::encode_frame(&Frame::AltSvc { stream_id: 1, origin: b"https://a.test", field_value: b"h3=\":443\"" }), Err(H2Error::ProtocolError));
    assert!(FrameSegments::encode_frame(&Frame::AltSvc { stream_id: 0, origin: b"https://a.test", field_value: b"h3=\":443\"" }).is_ok());
    assert!(FrameSegments::encode_frame(&Frame::AltSvc { stream_id: 1, origin: b"", field_value: b"h3=\":443\"" }).is_ok());

    // Padded DATA with END_STREAM on closing / half-closed-remote stream cleans up without leaking stream_pending_release.
    let mut s = srv();
    let blk = enc_headers(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/pad")], 0);
    s.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    let mut padded = Vec::new();
    encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"hello", pad_len: 12 }, &mut padded).unwrap();
    let (ev, _) = s.feed_frame(&padded).unwrap();
    assert_eq!(ev, H2Event::Data { stream_id: 1, data: b"hello", end_stream: true });
    let mut wu = Vec::new();
    assert!(s.release_capacity(1, 5, &mut wu).is_ok());
}

#[test]
fn wave124e_hpack_last_miss_fp_livelock_fix() {
    let mut enc = HpackEncoder::with_seed(4096, 0x1234_5678_9abc_def1);
    let mut dec = HpackDecoder::new(4096);
    let mut scratch = HeaderBlockScratch::new();
    let mut wire = Vec::new();
    let base = |rid: &'static [u8]| [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/api"), (b"x-request-id", rid)];

    // Prime dynamic table and encoder MRU cache.
    for rid in [b"req-init-0001".as_slice(), b"req-init-0001", b"req-init-0002", b"req-init-0002"] {
        wire.clear();
        enc.encode_into(&base(rid), &mut wire);
        dec.decode_into(&wire, &mut scratch, 8192).unwrap();
    }
    let dyn_before = enc.dynamic_table().len();

    // Send a new varied value twice in a row via varied-tail fast path; second send must promote (no livelock).
    wire.clear();
    enc.encode_into(&base(b"req-repeat-9999"), &mut wire);
    dec.decode_into(&wire, &mut scratch, 8192).unwrap();
    assert_eq!(scratch.get(4), Some((b"x-request-id".as_slice(), b"req-repeat-9999".as_slice())));

    wire.clear();
    enc.encode_into(&base(b"req-repeat-9999"), &mut wire);
    dec.decode_into(&wire, &mut scratch, 8192).unwrap();
    assert_eq!(scratch.get(4), Some((b"x-request-id".as_slice(), b"req-repeat-9999".as_slice())));
    assert!(enc.dynamic_table().len() > dyn_before, "repeated varied value must promote instead of livelocking");
}

#[test]
fn wave124e_webtransport_clamping_grant_closed_late_reset_and_oneshot_cap() {
    // 1. Direct struct mutation beyond varint/stream caps is clamped in WebTransportSession::new.
    let mut cfg = WebTransportConfig::new();
    cfg.initial_max_data = u64::MAX;
    cfg.initial_max_streams_bidi = u64::MAX;
    cfg.max_tracked_streams = 1;
    let mut srv_wt = WebTransportSession::new(H2Role::Server, cfg);
    assert!(srv_wt.local_max_data() < u64::MAX);
    assert!(srv_wt.local_max_streams(WebTransportStreamDir::Bidi) < u64::MAX);

    // 2. Open 1 tracked remote bidi stream (filling max_tracked_streams = 1).
    let bidi_sid = 0u64;
    srv_wt.on_capsule(&WtCapsule::Stream { stream_id: bidi_sid, fin: false, data: b"hi" }).unwrap();
    assert_eq!(srv_wt.tracked_stream_count(), 1);

    // 3. One-shot remote uni WT_STREAM_FIN succeeds even when tracked_stream_count == max_tracked_streams.
    let uni_sid = 2u64;
    srv_wt.on_capsule(&WtCapsule::Stream { stream_id: uni_sid, fin: true, data: b"oneshot" }).unwrap();
    assert_eq!(srv_wt.tracked_stream_count(), 1);

    // 4. Close receive half of bidi_sid via FIN, then verify late WT_RESET_STREAM is tolerated and grant_max_stream_data returns StreamClosed.
    srv_wt.on_capsule(&WtCapsule::Stream { stream_id: bidi_sid, fin: true, data: b"" }).unwrap();
    srv_wt.on_capsule(&WtCapsule::ResetStream { stream_id: bidi_sid, error_code: 42 }).unwrap();
    let mut out = Vec::new();
    assert_eq!(srv_wt.grant_max_stream_data(bidi_sid, 1_000_000, &mut out), Err(H2Error::StreamClosed));
    // Already-closed one-shot uni stream also returns StreamClosed (not InvalidStreamId).
    assert_eq!(srv_wt.grant_max_stream_data(uni_sid, 1_000_000, &mut out), Err(H2Error::StreamClosed));
}
