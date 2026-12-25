mod common;
marbhttp_header_secure::compact_items! {
    use common::{enc_frame as enc_f, enc_headers};
    use marbhttp_h2::*;
    fn hdr_f(sid: u32, es: bool, eh: bool, blk: &[u8]) -> Vec<u8> { enc_f(&Frame::Headers { stream_id: sid, end_stream: es, end_headers: eh, priority: None, header_block: blk, pad_len: 0 }) }
    fn rst_f(sid: u32) -> Vec<u8> { enc_f(&Frame::RstStream { stream_id: sid, error_code: ErrorCode::Cancel }) }
    fn std_req(path: &[u8]) -> Vec<u8> { enc_headers(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"parity.test"), (b":path", path)], 0) }
    #[test] fn rapid_reset_token_bucket_long_lived_burst_evasion_and_zero_timestamp() {
        let blk = std_req(b"/grpc");
        let mut long_conn = H2Connection::new(H2Config::new().with_max_rst_stream_per_conn(4).with_rst_stream_window_us(4_000_000));
        for i in 0..20u32 { let sid = 2 * i + 1; long_conn.record_activity((i as u64 + 1) * 1_000_000); long_conn.feed_frame(&hdr_f(sid, false, true, &blk)).unwrap(); long_conn.feed_frame(&rst_f(sid)).unwrap(); }
        assert!(long_conn.rst_stream_count() <= 1); long_conn.record_activity(30_000_000); assert_eq!(long_conn.rst_stream_count(), 0);
        for (max_rst, win, t0, t1, extra_sid) in [(4, 4_000_000, Some(3_999_999u64), Some(4_000_001u64), 9u32), (2, 1_000_000, Some(60_000_000), Some(60_000_001), 5), (2, 1_000_000, Some(0), None, 5)] {
            let mut c = H2Connection::new(H2Config::new().with_max_rst_stream_per_conn(max_rst).with_rst_stream_window_us(win));
            if let Some(t) = t0 { c.record_activity(t); }
            for i in 0..max_rst { let sid = 2 * i + 1; c.feed_frame(&hdr_f(sid, false, true, &blk)).unwrap(); c.feed_frame(&rst_f(sid)).unwrap(); }
            assert_eq!(c.rst_stream_count(), max_rst);
            if let Some(t) = t1 { c.record_activity(t); }
            c.feed_frame(&hdr_f(extra_sid, false, true, &blk)).unwrap(); assert_eq!(c.feed_frame(&rst_f(extra_sid)), Err(H2Error::RapidResetLimitExceeded));
        }
        let (mut no_refill, mut tout) = (H2Connection::new(H2Config::new().with_max_rst_stream_per_conn(1).with_rst_stream_window_us(0)), Vec::new());
        no_refill.poll_timers(1_000_000, &mut tout).unwrap(); no_refill.feed_frame(&hdr_f(1, false, true, &blk)).unwrap(); no_refill.feed_frame(&rst_f(1)).unwrap();
        no_refill.poll_timers(999_000_000, &mut tout).unwrap(); assert_eq!(no_refill.rst_stream_count(), 1);
        no_refill.feed_frame(&hdr_f(3, false, true, &blk)).unwrap(); assert_eq!(no_refill.feed_frame(&rst_f(3)), Err(H2Error::RapidResetLimitExceeded));
    }
    #[test] fn goaway_aborted_streams_and_active_streams_iterator() {
        let (mut client, mut wire) = (H2Connection::new_client(H2Config::new()), Vec::new());
        let req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"retry.test"), (b":path", b"/item")];
        assert_eq!((client.active_streams().len(), client.active_streams().next(), client.goaway_aborted_streams().is_empty()), (0, None, true));
        for i in 0..12u32 { assert_eq!(client.send_request(req, i.is_multiple_of(2), &mut wire).unwrap(), 2 * i + 1); }
        let mut active: Vec<(u32, StreamState)> = client.active_streams().collect(); assert_eq!((active.len(), client.active_streams().len()), (12, 12));
        active.sort_unstable_by_key(|&(sid, _)| sid);
        for (i, &(sid, state)) in active.iter().enumerate() { assert_eq!((sid, state), (2 * (i as u32) + 1, if i.is_multiple_of(2) { StreamState::HalfClosedLocal } else { StreamState::Open })); }
        client.feed_frame(&enc_f(&Frame::GoAway { last_stream_id: 15, error_code: ErrorCode::NoError, debug_data: b"drain1" })).unwrap();
        assert_eq!((client.goaway_aborted_streams(), client.active_stream_count(), client.active_streams().len()), (&[17, 19, 21, 23][..], 8, 8));
        assert_eq!((client.take_goaway_aborted_streams(), client.goaway_aborted_streams().is_empty()), (vec![17, 19, 21, 23], true));
        client.feed_frame(&enc_f(&Frame::GoAway { last_stream_id: 5, error_code: ErrorCode::NoError, debug_data: b"drain2" })).unwrap();
        assert_eq!(client.goaway_aborted_streams(), &[7, 9, 11, 13, 15]); client.clear_goaway_aborted_streams(); assert!(client.goaway_aborted_streams().is_empty());
        let mut remaining: Vec<u32> = client.active_streams().map(|(sid, _)| sid).collect(); remaining.sort_unstable(); assert_eq!(remaining, vec![1, 3, 5]);
    }
    #[test] fn pre_ack_push_promise_syncs_hpack_and_cancels_until_settings_acked() {
        let (mut client, mut c2s, mut srv_hpack, mut pp_blk, mut pp2_blk, mut resp_blk) = (H2Connection::new_client(H2Config::new()), Vec::new(), HpackEncoder::default(), Vec::new(), Vec::new(), Vec::new());
        let req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"push.test"), (b":path", b"/")];
        client.send_local_settings(&mut c2s).unwrap(); assert_eq!(client.send_request(req, true, &mut c2s).unwrap(), 1);
        srv_hpack.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"push.test"), (b":path", b"/pushed.js"), (b"x-push-dyn", b"sync-alpha")], &mut pp_blk);
        assert_eq!(client.feed_frame(&enc_f(&Frame::PushPromise { stream_id: 1, end_headers: true, promised_stream_id: 2, header_block: &pp_blk, pad_len: 0 })).unwrap().0, H2Event::PushPromiseCancelled { stream_id: 1, promised_stream_id: 2 });
        c2s.clear(); client.send_rst_stream(2, ErrorCode::Cancel, &mut c2s).unwrap();
        assert!(matches!(parse_frame(&c2s, MIN_MAX_FRAME_SIZE).unwrap().0, Frame::RstStream { stream_id: 2, error_code: ErrorCode::Cancel }));
        srv_hpack.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"push.test"), (b":path", b"/pushed.css"), (b"x-push-cont", b"sync-beta")], &mut pp2_blk);
        let mid = pp2_blk.len() / 2;
        assert_eq!(client.feed_frame(&enc_f(&Frame::PushPromise { stream_id: 1, end_headers: false, promised_stream_id: 4, header_block: &pp2_blk[..mid], pad_len: 0 })).unwrap().0, H2Event::ContinuationPending { stream_id: 1 });
        assert_eq!(client.feed_frame(&enc_f(&Frame::Continuation { stream_id: 1, end_headers: true, header_block: &pp2_blk[mid..] })).unwrap().0, H2Event::PushPromiseCancelled { stream_id: 1, promised_stream_id: 4 });
        assert_eq!(client.feed_frame(&enc_f(&Frame::Data { stream_id: 2, end_stream: true, data: b"ignored-push-body", pad_len: 0 })).unwrap().0, H2Event::Ignored { frame_type: FrameType::Data, stream_id: 2 });
        srv_hpack.encode_into(&[(b":status", b"200"), (b"x-push-dyn", b"sync-alpha"), (b"x-push-cont", b"sync-beta")], &mut resp_blk);
        let (H2Event::Response { stream_id: 1, head, end_stream: true }, _) = client.feed_frame(&hdr_f(1, true, true, &resp_blk)).unwrap() else { panic!("expected Response on stream 1") };
        assert!(head.status == 200 && client.header_scratch().iter().any(|(k, v)| k == b"x-push-dyn" && v == b"sync-alpha") && client.header_scratch().iter().any(|(k, v)| k == b"x-push-cont" && v == b"sync-beta"));
        assert_eq!(client.send_request(req, false, &mut c2s).unwrap(), 3);
        assert_eq!(client.feed_frame(&enc_f(&Frame::PushPromise { stream_id: 3, end_headers: true, promised_stream_id: 4, header_block: &pp_blk, pad_len: 0 })), Err(H2Error::ProtocolError));
        client.feed_frame(&enc_f(&Frame::Settings { ack: true, payload: &[] })).unwrap();
        assert_eq!(client.feed_frame(&enc_f(&Frame::PushPromise { stream_id: 3, end_headers: true, promised_stream_id: 6, header_block: &pp_blk, pad_len: 0 })), Err(H2Error::ProtocolError));
        let mut server = H2Connection::new(H2Config::new()); server.feed_frame(&hdr_f(1, false, true, &std_req(b"/"))).unwrap();
        assert_eq!(server.feed_frame(&enc_f(&Frame::PushPromise { stream_id: 1, end_headers: true, promised_stream_id: 2, header_block: &pp_blk, pad_len: 0 })), Err(H2Error::ProtocolError));
    }
    #[test] fn security_hardening_sensitive_without_indexing_and_bounded_caps() {
        let (mut client, mut server, mut c2s, mut s2c) = (H2Connection::new_client(H2Config::new()), H2Connection::new(H2Config::new()), Vec::new(), Vec::new());
        let req_modes: &[(&[u8], &[u8], IndexingMode)] = &[(b":method", b"GET", IndexingMode::Indexed), (b":scheme", b"https", IndexingMode::Indexed), (b":authority", b"sec.test", IndexingMode::Indexed), (b":path", b"/secret", IndexingMode::Indexed), (b"authorization", b"Bearer super-secret", IndexingMode::WithoutIndexing), (b"cookie", b"sid=topsecret", IndexingMode::WithoutIndexing), (b"proxy-authorization", b"Basic dXNlcjpwYXNz", IndexingMode::WithoutIndexing), (b"x-normal", b"not-secret", IndexingMode::WithoutIndexing)];
        let check_req = |sc: &HeaderBlockScratch| { for (name, _, ni) in sc.iter_with_never_indexed() { match name { b"authorization" | b"cookie" | b"proxy-authorization" => assert!(ni), b"x-normal" => assert!(!ni), _ => {} } } };
        let s1 = client.send_request_with_modes(req_modes, true, &mut c2s).unwrap(); server.feed_frame(&c2s).unwrap(); check_req(server.header_scratch());
        let mut tight = [0u8; 160]; let mut sink = SliceSink::new(&mut tight);
        assert_eq!(client.send_request_with_modes(req_modes, true, &mut sink).unwrap(), 3); server.feed_frame(sink.as_slice()).unwrap(); check_req(server.header_scratch());
        server.send_response_with_modes(s1, &[(b":status", b"200", IndexingMode::Indexed), (b"set-cookie", b"session=xyz; HttpOnly", IndexingMode::WithoutIndexing), (b"x-trace", b"abc", IndexingMode::WithoutIndexing)], true, &mut s2c).unwrap();
        client.feed_frame(&s2c).unwrap();
        for (name, _, ni) in client.header_scratch().iter_with_never_indexed() { match name { b"set-cookie" => assert!(ni), b"x-trace" => assert!(!ni), _ => {} } }
        let (mut sc, mut out) = (H2Connection::new(H2Config::new()), Vec::new());
        for _ in 0..64 { sc.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 100 }], &mut out).unwrap(); }
        let len_before = out.len(); assert_eq!(sc.pending_settings_acks(), 64);
        assert_eq!((sc.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 100 }], &mut out), sc.send_local_settings(&mut out), out.len()), (Err(H2Error::ControlFrameLimitExceeded), Err(H2Error::ControlFrameLimitExceeded), len_before));
        sc.feed_frame(&enc_f(&Frame::Settings { ack: true, payload: &[] })).unwrap(); assert_eq!(sc.pending_settings_acks(), 63);
        sc.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 100 }], &mut out).unwrap(); assert_eq!(sc.pending_settings_acks(), 64);
        let (mut bcli, mut w, mut pset) = (H2Connection::new_client(H2Config::new().with_max_local_concurrent_streams(4)), Vec::new(), Vec::new());
        let simple_req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cap.test"), (b":path", b"/")];
        for _ in 0..4 { bcli.send_request(simple_req, true, &mut w).unwrap(); }
        assert_eq!(bcli.send_request(simple_req, true, &mut w), Err(H2Error::MaxConcurrentStreamsExceeded));
        encode_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: u32::MAX }], &mut pset).unwrap(); bcli.feed_frame(&pset).unwrap();
        assert_eq!(bcli.send_request(simple_req, true, &mut w), Err(H2Error::MaxConcurrentStreamsExceeded));
    }
    #[test] fn o1_stream_table_sparse_inline_and_overflow_sweeps() {
        let (mut cli, mut out, mut sids, mut set_wire) = (H2Connection::new_client(H2Config::new().with_max_local_concurrent_streams(64)), Vec::new(), Vec::new(), Vec::new());
        let req: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"o1.test"), (b":path", b"/")];
        for i in 0..12u32 { let sid = cli.send_request(req, false, &mut out).unwrap(); assert!(cli.has_active_stream(sid)); cli.set_stream_priority(sid, StreamPriority::new((i % 8) as u8, i.is_multiple_of(2))); sids.push(sid); }
        assert_eq!(cli.active_stream_count(), 12);
        for &sid in &[sids[1], sids[3], sids[5]] { cli.send_rst_stream(sid, ErrorCode::Cancel, &mut out).unwrap(); assert!(!cli.has_active_stream(sid)); }
        assert_eq!((cli.active_stream_count(), cli.active_streams().len()), (9, 9));
        let mut active: Vec<u32> = cli.active_streams().map(|(id, _)| id).collect(); active.sort_unstable();
        let mut expected: Vec<u32> = sids.iter().copied().filter(|id| ![sids[1], sids[3], sids[5]].contains(id)).collect(); expected.sort_unstable();
        assert_eq!(active, expected);
        encode_settings(&[Setting { id: SettingId::InitialWindowSize, value: 32_768 }], &mut set_wire).unwrap(); cli.feed_frame(&set_wire).unwrap();
        assert!(expected.iter().all(|&sid| cli.stream_send_window(sid) == Some(32_768)) && cli.next_writable_stream().is_some());
        cli.feed_frame(&enc_f(&Frame::GoAway { last_stream_id: sids[4], error_code: ErrorCode::NoError, debug_data: b"" })).unwrap();
        let expected_aborted: Vec<u32> = expected.iter().copied().filter(|&id| id > sids[4]).collect();
        assert_eq!((cli.take_goaway_aborted_streams(), cli.active_stream_count()), (expected_aborted.clone(), expected.len() - expected_aborted.len()));
    }
    #[test] fn cross_crate_h3_api_symmetry_aliases() {
        assert_eq!((H2Error::ProtocolError.h2_error_code(), H2FrameHeader { length: 0, frame_type: FrameType::Settings, flags: FrameFlags::ACK, stream_id: 0 }.is_ack(), H2SettingsIter::new(&[]).count()), (H2Error::ProtocolError.error_code(), true, 0));
        let (mut cli, mut set_wire, mut out) = (H2Connection::new_client(H2Config::new().with_enable_connect_protocol(true).with_no_rfc7540_priorities(true)), Vec::new(), Vec::new());
        assert!(!cli.peer_settings_received());
        encode_settings(&[Setting { id: SettingId::HeaderTableSize, value: 2048 }, Setting { id: SettingId::MaxConcurrentStreams, value: 64 }, Setting { id: SettingId::InitialWindowSize, value: 131_072 }, Setting { id: SettingId::MaxFrameSize, value: 32_768 }, Setting { id: SettingId::MaxHeaderListSize, value: 16_384 }, Setting { id: SettingId::EnableConnectProtocol, value: 1 }, Setting { id: SettingId::NoRfc7540Priorities, value: 1 }], &mut set_wire).unwrap();
        cli.feed_frame(&set_wire).unwrap();
        assert_eq!((cli.peer_settings_received(), cli.peer_initial_window_size(), cli.peer_max_frame_size(), cli.peer_max_header_list_size(), cli.peer_max_concurrent_streams(), cli.peer_header_table_size(), cli.remote_enable_connect_protocol(), cli.remote_no_rfc7540_priorities()), (cli.remote_settings_received(), cli.remote_initial_window_size(), cli.remote_max_frame_size(), cli.remote_max_header_list_size(), cli.remote_max_concurrent_streams(), cli.remote_header_table_size(), cli.peer_enable_connect_protocol(), cli.peer_no_rfc7540_priorities()));
        assert!(cli.peer_settings_received() && cli.remote_enable_connect_protocol() && cli.remote_no_rfc7540_priorities());
        let sid = cli.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"sym.test"), (b":path", b"/")], false, &mut out).unwrap();
        assert!(cli.has_active_stream(sid) && cli.encode_priority_update(sid, b"u=1, i", &mut out).unwrap() > 0 && cli.encode_data(sid, b"hi", false, &mut out).unwrap() > 0 && cli.encode_trailers(sid, &[(b"x-checksum", b"ok")], &mut out).unwrap() > 0 && cli.encode_goaway(0, ErrorCode::NoError, b"", &mut out).unwrap() > 0);
        cli.feed_frame(&enc_f(&Frame::GoAway { last_stream_id: sid, error_code: ErrorCode::NoError, debug_data: b"" })).unwrap();
        assert_eq!((cli.local_goaway_id(), cli.peer_goaway_last_stream_id(), cli.peer_goaway_id()), (Some(0), Some(sid), Some(sid)));
    }
}
