mod common;
marbhttp_header_secure::compact_items! {
    use common::{enc_frame, enc_headers};
    use marbhttp_h2::{encode_int, encode_settings, huffman_encode_into, parse_frame, validate_h2_request, validate_h2_trailers, ErrorCode, Frame, H2Config, H2Connection, H2Error, H2Event, H2Role, HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, RequestMethod, Setting, SettingId, StreamPriority, StreamState};
    use marbhttp_header_secure::{SecureConfig, SecureError};

    fn encode_req(headers: &[(&[u8], &[u8])], use_dyn: bool) -> Vec<u8> { enc_headers(headers, if use_dyn { 4096 } else { 0 }) }
    fn decode_req(block: &[u8]) -> HeaderBlockScratch { let (mut dec, mut sc) = (HpackDecoder::default(), HeaderBlockScratch::new()); dec.decode_into(block, &mut sc, 65_536).unwrap(); sc }
    fn hdr_f(sid: u32, es: bool, blk: &[u8]) -> Vec<u8> { enc_frame(&Frame::Headers { stream_id: sid, end_stream: es, end_headers: true, priority: None, header_block: blk, pad_len: 0 }) }

    #[test] fn fast_req_cache_fast_path_and_fallback_parity() {
        let cfg = SecureConfig::new();
        let std_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items?a=1"), (b"content-type", b"application/json"), (b"content-length", b"128"), (b"x-trace-id", b"abc123")];
        let head = validate_h2_request(&decode_req(&encode_req(std_hdrs, false)), &cfg).unwrap();
        assert_eq!((head.header_count, head.regular_start, head.content_length), (7, 4, Some(128)));

        let perm_hdrs: &[(&[u8], &[u8])] = &[(b":path", b"/v1/perm"), (b":authority", b"api.example.com"), (b":scheme", b"https"), (b":method", b"GET"), (b"accept", b"application/json")];
        let head_p = validate_h2_request(&decode_req(&encode_req(perm_hdrs, false)), &cfg).unwrap();
        assert_eq!((head_p.header_count, head_p.regular_start, head_p.content_length), (5, 4, None));

        let (mut enc, mut dec, mut sc, mut b1, mut b2) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new(), Vec::new());
        enc.encode_into(std_hdrs, &mut b1); enc.encode_into(std_hdrs, &mut b2);
        dec.decode_into(&b1, &mut sc, 65_536).unwrap(); dec.decode_into(&b2, &mut sc, 65_536).unwrap();
        let head_dyn = validate_h2_request(&sc, &cfg).unwrap();
        assert_eq!((head_dyn.header_count, head_dyn.content_length), (7, Some(128)));

        let bad_auth_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"bad_host:99999"), (b":path", b"/ok")];
        let (mut enc_b, mut dec_b, mut bb1, mut bb2) = (HpackEncoder::default(), HpackDecoder::default(), Vec::new(), Vec::new());
        enc_b.encode_into(bad_auth_hdrs, &mut bb1); enc_b.encode_into(bad_auth_hdrs, &mut bb2);
        dec_b.decode_into(&bb1, &mut sc, 65_536).unwrap(); assert!(validate_h2_request(&sc, &cfg).is_err());
        dec_b.decode_into(&bb2, &mut sc, 65_536).unwrap(); assert!(validate_h2_request(&sc, &cfg).is_err());

        let invalid_cases: &[&[(&[u8], &[u8])]] = &[
            &[(b":method", b"GET"), (b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/")],
            &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b"x-a", b"1"), (b":path", b"/")],
            &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"//evil")],
            &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"content-length", b"1"), (b"content-length", b"1")],
            &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"content-length", b"abc")],
            &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"host", b"b.com")],
        ];
        for case in invalid_cases { assert!(validate_h2_request(&decode_req(&encode_req(case, false)), &cfg).is_err(), "expected error for {case:?}"); }

        let sc_std = decode_req(&encode_req(std_hdrs, false));
        assert!(validate_h2_request(&sc_std, &SecureConfig::new().with_max_headers(5)).is_err());
        assert!(validate_h2_request(&sc_std, &SecureConfig::new().with_max_name(8)).is_err());
        assert!(validate_h2_request(&sc_std, &SecureConfig::new().with_max_target(4)).is_err());
        assert!(validate_h2_request(&sc_std, &SecureConfig::new().with_max_content_length(64)).is_err());

        let mut many: Vec<(&[u8], &[u8])> = vec![(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/many")];
        for _ in 0..16 { many.push((b"x-h", b"v")); }
        assert_eq!(validate_h2_request(&decode_req(&encode_req(&many, false)), &cfg).unwrap().header_count, 20);

        let head_req = encode_req(&[(b":method", b"HEAD"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/")], false);
        let mut conn = H2Connection::new(H2Config::new().with_require_preface(false));
        let (H2Event::RequestHeaders { head, .. }, _) = conn.feed_frame(&hdr_f(1, true, &head_req)).unwrap() else { panic!("expected RequestHeaders") };
        assert_eq!(head.request_method(conn.header_scratch()), RequestMethod::Head);
    }

    #[test] fn stream_table_swap_remove_compaction_and_lazy_queue_parity() {
        let mut conn = H2Connection::new(H2Config::new().with_require_preface(false).with_max_concurrent_streams(256));
        let req = encode_req(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/x"), (b"content-length", b"4")], false);
        for i in 0..40u32 {
            let sid = i * 2 + 1;
            assert!(matches!(conn.feed_frame(&hdr_f(sid, false, &req)).unwrap().0, H2Event::RequestHeaders { stream_id, .. } if stream_id == sid));
            assert!(matches!(conn.feed_frame(&enc_frame(&Frame::Data { stream_id: sid, end_stream: true, data: b"body", pad_len: 0 })).unwrap().0, H2Event::Data { stream_id, end_stream: true, .. } if stream_id == sid));
        }
        assert_eq!((conn.active_stream_count(), conn.next_writable_stream()), (40, Some(1)));

        assert!(conn.set_stream_priority(31, StreamPriority::new(1, true)) && conn.set_stream_priority(51, StreamPriority::new(1, true)));
        assert!(conn.set_stream_data_ready(31, true) && conn.set_stream_data_ready(51, true));
        assert_eq!((conn.next_writable_stream(), conn.next_ready_writable_stream()), (Some(31), Some(31)));

        let mut out = Vec::new();
        conn.send_response(31, &[(b":status", b"200")], false, &mut out).unwrap();
        conn.send_data(31, b"chunk", false, &mut out).unwrap();
        assert_eq!((conn.next_writable_stream(), conn.next_ready_writable_stream()), (Some(51), Some(51)));

        for sid in [3u32, 19, 31, 79, 77, 25, 41, 63] { conn.feed_frame(&enc_frame(&Frame::RstStream { stream_id: sid, error_code: ErrorCode::Cancel })).unwrap(); }
        assert_eq!((conn.active_stream_count(), conn.active_streams().count(), conn.next_writable_stream(), conn.next_ready_writable_stream(), conn.stream_state(51)), (32, 32, Some(51), Some(51), StreamState::HalfClosedRemote));

        let mut set_frame = Vec::new(); encode_settings(&[Setting { id: SettingId::InitialWindowSize, value: 32_768 }], &mut set_frame).unwrap();
        conn.feed_frame(&set_frame).unwrap(); assert_eq!(conn.stream_send_window(51), Some(32_768));

        let mut client = H2Connection::new(H2Config::new().with_role(H2Role::Client).with_require_preface(false));
        let client_req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/")];
        for _ in 0..24 { out.clear(); client.send_request(client_req, true, &mut out).unwrap(); }
        for sid in [19u32, 23, 35] { client.feed_frame(&enc_frame(&Frame::RstStream { stream_id: sid, error_code: ErrorCode::Cancel })).unwrap(); }
        client.feed_frame(&enc_frame(&Frame::GoAway { last_stream_id: 21, error_code: ErrorCode::NoError, debug_data: b"" })).unwrap();
        assert_eq!(client.take_goaway_aborted_streams(), vec![25, 27, 29, 31, 33, 37, 39, 41, 43, 45, 47]);
        assert_eq!(client.active_stream_count(), 10);
    }

    #[test] fn single_pass_trailer_validation_enforces_all_rfc_and_config_rules() {
        let cfg = SecureConfig::new();
        let ok_trailers = decode_req(&encode_req(&[(b"grpc-status", b"0"), (b"x-checksum", b"sha256=deadbeef")], false));
        assert!(validate_h2_trailers(&ok_trailers, &cfg).is_ok());

        for name in [&b"content-length"[..], b"transfer-encoding", b"host", b"authorization", b"cookie", b"set-cookie", b"connection", b"te", b"cache-control", b"content-type", b"range", b"location", b"www-authenticate"] {
            assert_eq!(validate_h2_trailers(&decode_req(&encode_req(&[(name, b"val")], false)), &cfg), Err(H2Error::ForbiddenHeader), "expected ForbiddenHeader for {:?}", core::str::from_utf8(name));
        }
        assert_eq!(validate_h2_trailers(&decode_req(&encode_req(&[(b":status", b"200")], false)), &cfg), Err(H2Error::InvalidPseudoHeader));

        let mut sc_bad = HeaderBlockScratch::new();
        sc_bad.push_raw(b"X-Upper", b"1").unwrap(); assert_eq!(validate_h2_trailers(&sc_bad, &cfg), Err(H2Error::InvalidHeaderName));
        sc_bad.clear(); sc_bad.push_raw(b"x_under", b"1").unwrap();
        assert!(matches!(validate_h2_trailers(&sc_bad, &cfg), Err(H2Error::HeaderSecurity(_))));
        assert!(validate_h2_trailers(&sc_bad, &SecureConfig::new().with_strict_no_underscores(false)).is_ok());
        sc_bad.clear(); sc_bad.push_raw(b"x-ok", b"bad\r\nval").unwrap(); assert_eq!(validate_h2_trailers(&sc_bad, &cfg), Err(H2Error::InvalidHeaderValue));
        assert!(validate_h2_trailers(&ok_trailers, &SecureConfig::new().with_max_headers(1)).is_err());
        assert!(validate_h2_trailers(&ok_trailers, &SecureConfig::new().with_max_name(4)).is_err());
        assert!(validate_h2_trailers(&ok_trailers, &SecureConfig::new().with_max_value(4)).is_err());
    }

    #[test] fn hpack_encoder_auto_upgrades_sensitive_headers_directly_to_never_indexed() {
        let sensitive: &[(&[u8], &[u8])] = &[(b"authorization", b"Bearer secret-token"), (b"proxy-authorization", b"Basic dXNlcjpwYXNz"), (b"cookie", b"sid=1234567890"), (b"set-cookie", b"sid=1234567890; HttpOnly"), (b"x-api-key", b"sk_live_0123456789"), (b"Authorization", b"Bearer mixed-case"), (b"X-API-Key", b"sk_mixed")];
        for &(name, val) in sensitive {
            for mode in [IndexingMode::Indexed, IndexingMode::WithoutIndexing, IndexingMode::NeverIndexed] {
                let (mut enc, mut dec, mut sc, mut buf) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new());
                enc.encode_header_with_mode(name, val, mode, &mut buf);
                assert_eq!(buf[0] & 0xF0, 0x10, "expected NeverIndexed prefix 0x10 for {:?} with {:?}", core::str::from_utf8(name), mode);
                assert!(enc.dynamic_table().is_empty(), "sensitive header must never enter dynamic table");
                dec.decode_into(&buf, &mut sc, 65_536).unwrap();
                assert_eq!((sc.get(0), sc.is_never_indexed(0)), (Some((name, val)), true));
            }
        }
        let (mut enc, mut dec, mut sc, mut buf) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new());
        enc.encode_headers_with_modes(&[(b"x-normal-idx", b"v1", IndexingMode::Indexed), (b"x-normal-no-idx", b"v2", IndexingMode::WithoutIndexing), (b"x-api-key", b"secret", IndexingMode::WithoutIndexing), (b"authorization", b"Bearer tok", IndexingMode::Indexed)], &mut buf);
        assert_eq!(enc.dynamic_table().len(), 1);
        dec.decode_into(&buf, &mut sc, 65_536).unwrap();
        assert_eq!((sc.is_never_indexed(0), sc.is_never_indexed(1), sc.is_never_indexed(2), sc.is_never_indexed(3)), (false, false, true, true));
    }

    fn build_huffman_authority_block(authority: &[u8], indexed: bool) -> Vec<u8> {
        let (mut block, mut huff) = (vec![0x82, 0x87, 0x84, if indexed { 0x41 } else { 0x01 }], Vec::new());
        huffman_encode_into(authority, &mut huff).unwrap(); encode_int(huff.len(), 7, 0x80, &mut block); block.extend_from_slice(&huff); block
    }

    #[test] fn huffman_authority_underscore_with_injection_is_rejected() {
        let cfg = SecureConfig::new();
        for &auth in &[b"evil_host\r\nX-Injected: 1".as_slice(), b"evil_host\0.example.com", b"user@evil_host"] {
            for indexed in [false, true] {
                let block = build_huffman_authority_block(auth, indexed);
                let (mut dec, mut sc) = (HpackDecoder::default(), HeaderBlockScratch::new());
                for _ in 0..2 { dec.decode_into(&block, &mut sc, 65_536).unwrap(); assert!(validate_h2_request(&sc, &cfg).is_err()); }
                let mut conn = H2Connection::new(H2Config::new().with_require_preface(false));
                for sid in [1u32, 3u32] { assert!(conn.feed_frame(&hdr_f(sid, true, &block)).is_err()); }
            }
        }
        let (mut dec, mut sc, mut enc, mut b1) = (HpackDecoder::default(), HeaderBlockScratch::new(), HpackEncoder::new(0), Vec::new());
        enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"first.example.com"), (b":path", b"/"), (b"x-fwd", b"shared.example.com")], &mut b1);
        dec.decode_into(&b1, &mut sc, 65_536).unwrap(); assert!(validate_h2_request(&sc, &cfg).is_ok());
        dec.decode_into(&build_huffman_authority_block(b"shared.example.com", false), &mut sc, 65_536).unwrap(); assert!(validate_h2_request(&sc, &cfg).is_ok());
    }

    #[test] fn h2c_head_method_and_local_settings_ack_state() {
        let head_upg = b"HEAD /status HTTP/1.1\r\nHost: api.example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n";
        let (mut srv, head, consumed) = H2Connection::from_h2c_upgrade(H2Config::new(), head_upg).unwrap();
        assert_eq!((consumed, head.request_method(srv.header_scratch())), (head_upg.len(), RequestMethod::Head));
        let mut out = Vec::new(); srv.send_response(1, &[(b":status", b"200"), (b"content-length", b"4096")], true, &mut out).unwrap();
        assert_eq!(srv.stream_state(1), StreamState::Closed);

        let (mut sender, mut peer, mut f1, mut f2, mut f3) = (H2Connection::new(H2Config::new().with_initial_window_size(65_535)), H2Connection::new_client(H2Config::new()), Vec::new(), Vec::new(), Vec::new());
        sender.send_local_settings(&mut f1).unwrap();
        sender.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 131_072 }], &mut f2).unwrap();
        assert_eq!(sender.send_local_settings(&mut f3).unwrap(), 9);
        assert_eq!((parse_frame(&f3, 16_384).unwrap(), sender.pending_settings_acks()), ((Frame::Settings { ack: false, payload: &[] }, 9), 3));
        let ack = enc_frame(&Frame::Settings { ack: true, payload: &[] });
        for frame in [&f1, &f2, &f3] { assert_eq!((peer.feed_frame(frame).unwrap().0, sender.feed_frame(&ack).unwrap().0), (H2Event::Settings { ack: false }, H2Event::Settings { ack: true })); }
        assert_eq!((sender.pending_settings_acks(), peer.remote_initial_window_size(), sender.config().initial_window_size), (0, 131_072, 131_072));

        let mut timed = H2Connection::new(H2Config::new().with_settings_ack_timeout_us(5_000));
        timed.record_activity(2_000); assert_eq!(timed.next_timeout_us(), None);
        out.clear(); timed.send_local_settings(&mut out).unwrap(); assert_eq!(timed.next_timeout_us(), Some(7_000));
        timed.feed_frame(&ack).unwrap(); assert_eq!(timed.next_timeout_us(), None);
        out.clear(); timed.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 64 }], &mut out).unwrap();
        assert_eq!(timed.next_timeout_us(), Some(7_000)); assert_eq!(timed.poll_timers(7_000, &mut out), Err(H2Error::SettingsTimeout));

        let mut bdp = H2Connection::new(H2Config::new().with_require_preface(false).with_initial_connection_window_size(1_048_576).with_initial_window_size(65_535).with_bdp_auto_tune_stream_window(true).with_settings_ack_timeout_us(5_000));
        bdp.feed_frame(&hdr_f(1, false, &encode_req(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"bdp.example"), (b":path", b"/upload")], false))).unwrap();
        out.clear(); bdp.send_bdp_ping(10_000, *b"BDPPROBE", &mut out).unwrap();
        let chunk = vec![b'x'; 16_000];
        for _ in 0..4 { bdp.feed_frame(&enc_frame(&Frame::Data { stream_id: 1, end_stream: false, data: &chunk, pad_len: 0 })).unwrap(); }
        out.clear(); assert!(bdp.on_bdp_ping_ack(*b"BDPPROBE", 20_000, 1_048_576, &mut out).unwrap().is_some());
        assert_eq!((bdp.pending_settings_acks(), bdp.next_timeout_us()), (1, Some(25_000)));
    }

    #[test] fn pipelined_settings_ack_before_clock_init_and_rapid_reset_anchor() {
        let (mut conn, mut out) = (H2Connection::new(H2Config::new().with_settings_ack_timeout_us(5_000)), Vec::new());
        conn.send_local_settings(&mut out).unwrap(); conn.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 64 }], &mut out).unwrap();
        assert_eq!((conn.pending_settings_acks(), conn.next_timeout_us()), (2, None));
        conn.feed_frame(&enc_frame(&Frame::Settings { ack: true, payload: &[] })).unwrap();
        assert_eq!((conn.pending_settings_acks(), conn.next_timeout_us()), (1, None));
        out.clear(); assert_eq!((conn.poll_timers(1_000_000, &mut out).unwrap(), conn.next_timeout_us()), (0, Some(1_005_000)));
        assert_eq!(conn.poll_timers(1_004_999, &mut out).unwrap(), 0); assert_eq!(conn.poll_timers(1_005_000, &mut out), Err(H2Error::SettingsTimeout));

        let req_blk = encode_req(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"rst.example"), (b":path", b"/")], false);
        for use_poll_timers in [false, true] {
            let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_max_rst_stream_per_conn(3).with_rst_stream_window_us(3_000_000));
            for i in 0..3u32 { let sid = 2 * i + 1; srv.feed_frame(&hdr_f(sid, false, &req_blk)).unwrap(); srv.feed_frame(&enc_frame(&Frame::RstStream { stream_id: sid, error_code: ErrorCode::Cancel })).unwrap(); }
            assert_eq!(srv.rst_stream_count(), 3);
            if use_poll_timers { out.clear(); srv.poll_timers(100_000_000, &mut out).unwrap(); } else { srv.record_activity(100_000_000); }
            assert_eq!(srv.rst_stream_count(), 3);
            srv.feed_frame(&hdr_f(7, false, &req_blk)).unwrap();
            assert_eq!(srv.feed_frame(&enc_frame(&Frame::RstStream { stream_id: 7, error_code: ErrorCode::Cancel })), Err(H2Error::RapidResetLimitExceeded));
        }

        let mut err_srv = H2Connection::new(H2Config::new().with_require_preface(false).with_max_concurrent_streams(1).with_max_rst_stream_per_conn(2).with_rst_stream_window_us(2_000_000));
        err_srv.feed_frame(&hdr_f(1, false, &req_blk)).unwrap();
        for sid in [3u32, 5u32] { assert_eq!(err_srv.feed_frame(&hdr_f(sid, false, &req_blk)), Err(H2Error::MaxConcurrentStreamsExceeded)); }
        assert_eq!(err_srv.rst_stream_count(), 2);
        err_srv.record_activity(50_000_000); assert_eq!(err_srv.rst_stream_count(), 2);
        err_srv.record_activity(51_000_000); assert_eq!(err_srv.rst_stream_count(), 1);
    }

    #[test] fn outbound_validators_enforce_secure_config_caps() {
        let cap_cfg = SecureConfig::new().with_max_headers(5).with_max_name(8).with_max_value(16);
        let (mut cli, mut out) = (H2Connection::new_client(H2Config::new().with_header_security(cap_cfg)), Vec::new());
        let tl = H2Error::HeaderSecurity(SecureError::TooLarge);
        assert_eq!(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"x-a", b"1"), (b"x-b", b"2")], true, &mut out), Err(tl));
        assert_eq!(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"x-long-name", b"1")], true, &mut out), Err(tl));
        assert_eq!(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"x-a", b"0123456789abcdefg")], true, &mut out), Err(tl));
        assert_eq!(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"too-long-authority.example.com"), (b":path", b"/")], true, &mut out), Err(tl));
        assert!(out.is_empty());

        let sid = cli.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/")], false, &mut out).unwrap();
        assert_eq!(cli.send_trailers(sid, &[(b"x-a", b"1"), (b"x-b", b"2"), (b"x-c", b"3"), (b"x-d", b"4"), (b"x-e", b"5"), (b"x-f", b"6")], &mut out), Err(tl));
        assert_eq!(cli.send_trailers(sid, &[(b"x-long-name", b"1")], &mut out), Err(tl));
        assert_eq!(cli.send_trailers(sid, &[(b"x-a", b"0123456789abcdefg")], &mut out), Err(tl));
        assert!(cli.send_trailers(sid, &[(b"x-ok", b"val")], &mut out).is_ok());

        let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_header_security(cap_cfg));
        srv.feed_frame(&hdr_f(1, true, &encode_req(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/")], false))).unwrap();
        out.clear();
        assert_eq!(srv.send_informational_response(1, &[(b":status", b"103"), (b"x-long-name", b"1")], &mut out), Err(tl));
        assert_eq!(srv.send_response(1, &[(b":status", b"200"), (b"x-a", b"1"), (b"x-b", b"2"), (b"x-c", b"3"), (b"x-d", b"4"), (b"x-e", b"5")], true, &mut out), Err(tl));
        assert_eq!(srv.send_response(1, &[(b":status", b"200"), (b"x-long-name", b"1")], true, &mut out), Err(tl));
        assert_eq!(srv.send_response(1, &[(b":status", b"200"), (b"x-a", b"0123456789abcdefg")], true, &mut out), Err(tl));
        assert!(out.is_empty()); assert!(srv.send_response(1, &[(b":status", b"200"), (b"x-ok", b"short")], true, &mut out).is_ok());
    }

    #[test] fn inbound_and_outbound_reject_same_underscore_obfuscated_framing_headers() {
        let (relaxed, strict) = (SecureConfig::new().with_strict_no_underscores(false), SecureConfig::new());
        for &hdr in &[b"content_length".as_slice(), b"transfer_encoding", b"proxy_connection", b"keep_alive", b"content__length", b"transfer__encoding", b"connection_", b"upgrade_"] {
            for cfg in [&relaxed, &strict] {
                let sc_in = decode_req(&encode_req(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (hdr, b"1")], false));
                let (mut cli, mut out) = (H2Connection::new_client(H2Config::new().with_require_preface(false).with_header_security(*cfg)), Vec::new());
                let out_res = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (hdr, b"1")], true, &mut out);
                assert_eq!((validate_h2_request(&sc_in, cfg).unwrap_err(), out_res.unwrap_err(), out.is_empty()), (H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName), H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName), true));
            }
        }
        assert!(validate_h2_request(&decode_req(&encode_req(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (b"x_custom", b"1")], false)), &relaxed).is_ok());
        let (mut cli_ok, mut out_ok) = (H2Connection::new_client(H2Config::new().with_require_preface(false).with_header_security(relaxed)), Vec::new());
        assert!(cli_ok.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (b"x_custom", b"1")], true, &mut out_ok).is_ok());
    }
}
