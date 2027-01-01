mod perf_guards {

    use crate::common::{bidi_stream, cli, cli_cfg, drv_tr, feed_bidi, mk_data, mk_hdrs as encode_headers_frame, mk_hdrs_raw, mk_req, req4, req5, setting, srv, srv_cfg, MockTransport as MemTransport};
    use crate::qpack_pair::{hdrs_eq, QpackPair};
    use marbhttp_h3::{
        decode_varint, encode_capsule, encode_prefixed_int, encode_quic_packet_header, encode_varint, encode_varint_vec, huffman_encode, parse_h3_frame, parse_quic_packet_header, validate_h3_request,
        validate_h3_trailers, varint_len, Capsule, CapsuleReader, H3Connection, H3Error, H3ErrorCode, H3Event, H3Frame, H3FrameHeader, H3FrameType, H3Role, H3SettingId, H3TransportDriver, IndexingMode,
        QpackDecoderInstruction, QpackDynamicTable, QpackScratch, QuicPacketHeader, RequestMethod, SliceSink, TransportEvent, MAX_VARINT, QPACK_STATIC_TABLE, QUIC_VERSION_1, QUIC_VERSION_2,
    };
    use marbhttp_header_secure::SecureConfig;
    const FORBIDDEN_TRAILERS_41: &str = "\
te age via date host vary range cookie expect pragma expires trailer upgrade warning if-match if-range location \
forwarded connection keep-alive set-cookie retry-after content-type max-forwards authorization cache-control \
content-range if-none-match content-length http2-settings content-encoding content-location proxy-connection \
www-authenticate if-modified-since transfer-encoding proxy-authenticate authentication-info if-unmodified-since \
proxy-authorization proxy-authentication-info";
    fn encode_forced_huffman_authority_section(authority: &[u8]) -> Vec<u8> {
        let mut huff = Vec::new();
        huffman_encode(authority, &mut huff);
        let mut block = vec![0x00, 0x00, 0xc0 | 17, 0xc0 | 23, 0x50];
        encode_prefixed_int(huff.len() as u64, 7, 0x80, &mut block);
        block.extend_from_slice(&huff);
        block.push(0xc0 | 1);
        block
    }

    #[test]
    fn forbidden_trailers_all_41_rejected_inbound_and_outbound() {
        assert_eq!(FORBIDDEN_TRAILERS_41.split(' ').count(), 41);
        let (sec, req_wire) = (SecureConfig::new(), mk_req(b"GET", b"trailers.example", b"/"));
        for name in FORBIDDEN_TRAILERS_41.split(' ').map(str::as_bytes) {
            let mut sc = QpackScratch::new();
            sc.push(name, b"1");
            assert_eq!(validate_h3_trailers(&sc, &sec), Err(H3Error::ForbiddenHeader), "inbound validate_h3_trailers {:?}", core::str::from_utf8(name));
            let mut s = srv();
            s.feed_request_frame(0, &req_wire, false).unwrap();
            assert_eq!(s.feed_request_frame(0, &encode_headers_frame(&[(name, b"1")]), true), Err(H3Error::ForbiddenHeader), "inbound feed_request_frame {:?}", core::str::from_utf8(name));
            let (mut out_conn, mut wire) = (srv(), Vec::new());
            assert_eq!(out_conn.encode_trailers(0, &[(name, b"1")], &mut wire, None), Err(H3Error::ForbiddenHeader), "outbound encode_trailers {:?}", core::str::from_utf8(name));
            assert!(wire.is_empty());
            let (mut drv, mut tr) = drv_tr(srv());
            drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();
            assert_eq!(drv.send_trailers(&mut tr, 0, &[(name, b"1")]), Err(H3Error::ForbiddenHeader), "outbound send_trailers {:?}", core::str::from_utf8(name));
        }
        let benign: &[(&[u8], &[u8])] = &[(b"x-checksum", b"sha256=deadbeef"), (b"grpc-status", b"0"), (b"server-timing", b"db;dur=12")];
        let (mut drv, mut tr) = drv_tr(srv());
        drv.send_response(&mut tr, 0, &[(b":status", b"200")], Some(b"ok"), false).unwrap();
        drv.send_trailers(&mut tr, 0, benign).unwrap();
        let (mut c, wire, mut pos, mut saw_trailers) = (cli(), bidi_stream(&tr.bidi, 0).0, 0, false);
        while pos < wire.len() {
            let (ev, n) = c.feed_response_frame(0, &wire[pos..], true).unwrap();
            saw_trailers |= matches!(ev, H3Event::Trailers { stream_id: 0 });
            pos += n;
        }
        assert!(saw_trailers);
    }

    #[test]
    fn outbound_body_framing_guards_and_transactional_rollback() {
        let (mut drv, mut tr) = drv_tr(srv());
        for (sid, status, body, fin, err) in [
            (0u64, b"100".as_slice(), None, true, H3Error::FrameUnexpected),
            (0, b"103", Some(b"x".as_slice()), false, H3Error::FrameUnexpected),
            (0, b"204", Some(b"x"), true, H3Error::ContentLengthMismatch),
            (4, b"304", Some(b"x"), true, H3Error::ContentLengthMismatch),
        ] {
            assert_eq!(drv.send_response(&mut tr, sid, &[(b":status", status)], body, fin), Err(err));
        }
        assert!(tr.bidi.is_empty());
        drv.send_response(&mut tr, 0, &[(b":status", b"204")], None, false).unwrap();
        assert_eq!(drv.send_data(&mut tr, 0, b"nope", true), Err(H3Error::ContentLengthMismatch));
        drv.send_data(&mut tr, 0, b"", true).unwrap();
        let cl5: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"content-length", b"5")];
        for bad in [b"123456".as_slice(), b"123"] {
            assert_eq!(drv.send_response(&mut tr, 8, cl5, Some(bad), true), Err(H3Error::ContentLengthMismatch));
        }
        drv.send_response(&mut tr, 8, cl5, Some(b"123"), false).unwrap();
        for bad in [b"456".as_slice(), b"4"] {
            assert_eq!(drv.send_data(&mut tr, 8, bad, true), Err(H3Error::ContentLengthMismatch));
        }
        assert_eq!(drv.send_trailers(&mut tr, 8, &[(b"x-digest", b"ok")]), Err(H3Error::ContentLengthMismatch));
        drv.send_data(&mut tr, 8, b"45", false).unwrap();
        drv.send_trailers(&mut tr, 8, &[(b"x-digest", b"ok")]).unwrap();
        drv.connection_mut().register_request_method(12, RequestMethod::Head);
        drv.send_response(&mut tr, 12, &[(b":status", b"200"), (b"content-length", b"100")], None, true).unwrap();
        let (mut cdrv, mut ctr) = drv_tr(cli());
        let post_hdrs = req5(b"POST", b"api.example", b"/upload", b"content-length", b"4");
        assert_eq!(cdrv.send_request(&mut ctr, 0, &post_hdrs, Some(b"12345"), true), Err(H3Error::ContentLengthMismatch));
        cdrv.send_request(&mut ctr, 0, &post_hdrs, Some(b"12"), false).unwrap();
        cdrv.send_data(&mut ctr, 0, b"34", true).unwrap();
        let mut sconn = srv_cfg(crate::common::h3_cfg().with_qpack_max_table_capacity(4096));
        sconn.feed_control_frame(&crate::common::mk_settings(&[setting(H3SettingId::QpackMaxTableCapacity, 4096)])).unwrap();
        let (mut tdrv, mut ttr) = drv_tr(sconn);
        tdrv.set_local_qpack_encoder_stream(7);
        assert_eq!(tdrv.send_response(&mut ttr, 0, &[(b":status", b"204"), (b"x-should-not-index", b"secret-value")], Some(b"bad"), true), Err(H3Error::ContentLengthMismatch));
        assert_eq!((tdrv.connection().encoder().dynamic_table().insert_count(), tdrv.connection().encoder().unacked_section_count(), ttr.uni.is_empty(), ttr.bidi.is_empty()), (0, 0, true, true));
    }

    #[test]
    fn outbound_auto_chunking_roundtrip_and_zero_limit_guard() {
        let (conn, payload, mut wire): (_, Vec<u8>, Vec<u8>) = (H3Connection::new_established(crate::common::h3_cfg().with_max_frame_payload_size(16)), (0u8..50).collect(), Vec::new());
        assert_eq!(conn.encode_data(&payload, &mut wire).unwrap(), wire.len());
        let (mut pos, mut chunk_lens, mut reassembled) = (0, Vec::new(), Vec::new());
        while pos < wire.len() {
            let (H3Frame::Data { payload: chunk }, n) = parse_h3_frame(&wire[pos..], 16).unwrap() else { panic!("expected DATA") };
            assert!(chunk.len() <= 16);
            chunk_lens.push(chunk.len());
            reassembled.extend_from_slice(chunk);
            pos += n;
        }
        assert_eq!((chunk_lens, reassembled), (vec![16, 16, 16, 2], payload.clone()));
        let mut small_buf = [0u8; 25];
        let mut sink = SliceSink::new(&mut small_buf);
        assert_eq!(conn.encode_data(&payload, &mut sink), Err(H3Error::BufferTooSmall));
        assert!(sink.as_slice().is_empty());
        let (zero_conn, mut zout) = (H3Connection::new_established(crate::common::h3_cfg().with_max_frame_payload_size(0)), Vec::new());
        assert_eq!(zero_conn.encode_data(b"a", &mut zout), Err(H3Error::FrameTooLarge));
        assert!(zero_conn.encode_data(b"", &mut zout).is_ok());
        let cfg = crate::common::h3_cfg().with_max_frame_payload_size(32);
        let (mut sdrv, mut str_tr, mut cdrv, mut ctr) = (H3TransportDriver::new(srv_cfg(cfg)), MemTransport::default(), H3TransportDriver::new(cli_cfg(cfg)), MemTransport::default());
        let (part1, part2): (Vec<u8>, Vec<u8>) = ((0u8..70).collect(), (70u8..135).collect());
        sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200")], Some(&part1), false).unwrap();
        sdrv.send_data(&mut str_tr, 0, &part2, true).unwrap();
        let (mut got_body, mut got_fin) = (Vec::new(), false);
        cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &bidi_stream(&str_tr.bidi, 0).0, fin: true }, |ev, _| {
            if let H3Event::Data { data, fin, .. } = ev {
                got_body.extend_from_slice(data);
                got_fin |= fin;
            }
        })
        .unwrap();
        assert_eq!((got_body, got_fin), ([part1, part2].concat(), true));
    }

    #[test]
    fn qpack_field_cache_exact_wire_verification_and_fallbacks() {
        let (mut qp, cfg) = (QpackPair::new(0, true, 0), SecureConfig::new());
        let hdrs: &[(&[u8], &[u8])] = &[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"api.example.com"),
            (b":path", b"/v1/items/1234567890?filter=active"),
            (b"x-custom-correlation-id", b"req-0123456789abcdef-9876543210"),
            (b"x-short", b"a"),
        ];
        let (block, _) = qp.rt_eq(hdrs, false);
        for _ in 0..2 {
            qp.dec.decode_field_section(&block, &mut qp.sc, 65_536).unwrap();
            assert!(validate_h3_request(&qp.sc, &cfg).is_ok());
        }
        let (mut raw_enc, mut raw_block) = (crate::common::qenc(0, false), Vec::new());
        let raw_hdrs = req5(b"GET", b"cache.example.com", b"/", b"x-long-header-name", b"0123456789abcdefghij0123456789");
        raw_enc.encode_field_section(&raw_hdrs, &mut raw_block, None);
        qp.dec.decode_field_section(&raw_block, &mut qp.sc, 65_536).unwrap();
        let mut mutated = raw_block.clone();
        let mid = mutated.len() - 12;
        mutated[mid] ^= 0x01;
        qp.dec.decode_field_section(&mutated, &mut qp.sc, 65_536).unwrap();
        assert_ne!(qp.sc.get(4).unwrap().1, b"0123456789abcdefghij0123456789");
        let mut ni_block = Vec::new();
        qp.enc.encode_field_section_with_modes(
            &[
                (b":method", b"GET", IndexingMode::Indexed),
                (b":scheme", b"https", IndexingMode::Indexed),
                (b":authority", b"sec.example", IndexingMode::Indexed),
                (b":path", b"/", IndexingMode::Indexed),
                (b"x-secret", b"top-secret-token", IndexingMode::NeverIndexed),
            ],
            &mut ni_block,
            None,
        );
        qp.dec.decode_field_section(&ni_block, &mut qp.sc, 65_536).unwrap();
        assert_eq!((qp.sc.is_never_indexed(4), qp.sc.get(4).unwrap()), (true, (b"x-secret".as_slice(), b"top-secret-token".as_slice())));
        let mut many: Vec<(&[u8], &[u8])> = req4(b"GET", b"many.example", b"/").to_vec();
        many.extend(core::iter::repeat_n((b"x-pad".as_slice(), b"val".as_slice()), 16));
        qp.rt(&many, false);
        assert_eq!((qp.sc.len(), validate_h3_request(&qp.sc, &cfg).is_ok()), (20, true));
    }

    #[test]
    fn quic_varint_and_initial_header_codec_roundtrip() {
        for v in [0u64, 1, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, (1u64 << 62) - 1] {
            let mut buf = [0u8; 8];
            let n = encode_varint(v, &mut buf).unwrap();
            assert_eq!(decode_varint(&buf[..n]).unwrap(), (v, n));
        }
        for version in [QUIC_VERSION_1, QUIC_VERSION_2] {
            let hdr = QuicPacketHeader::Initial { version, dcid: &[1, 2, 3, 4, 5, 6, 7, 8], scid: &[9, 10, 11, 12, 13, 14, 15, 16], token: &[], payload_len: 1200, pn_len: 2 };
            let mut buf = [0u8; 64];
            let mut sink = SliceSink::new(&mut buf);
            assert_eq!(encode_quic_packet_header(&hdr, &mut sink).unwrap(), 26);
            assert_eq!(parse_quic_packet_header(sink.as_slice(), 8).unwrap(), (hdr, 26));
        }
    }

    #[test]
    fn huffman_authority_with_underscore_and_crlf_nul_or_userinfo_is_rejected() {
        let cfg = SecureConfig::new();
        for (label, authority) in [
            ("underscore+crlf", b"evil_host\r\nX-Injected: 1".as_slice()),
            ("short underscore+crlf", b"a_b\r\nc"),
            ("underscore+nul", b"evil_host\0.example.com"),
            ("underscore+userinfo", b"user@evil_host"),
            ("underscore+userinfo+port", b"admin:pass@evil_host:443"),
        ] {
            let (block, mut dec, mut sc) = (encode_forced_huffman_authority_section(authority), crate::common::qdec(0, 0), QpackScratch::new());
            for pass in ["cold", "warm"] {
                dec.decode_field_section(&block, &mut sc, 65_536).unwrap();
                assert_eq!(sc.get(2).unwrap(), (b":authority".as_slice(), authority));
                assert!(matches!(validate_h3_request(&sc, &cfg), Err(H3Error::InvalidHeaderValue | H3Error::HeaderSecurity(_))), "{label} ({pass}) must be rejected");
            }
            let (frame, mut srv) = (mk_hdrs_raw(&block), srv());
            for (sid, pass) in [(0u64, "cold"), (4u64, "warm")] {
                assert!(matches!(srv.feed_request_frame(sid, &frame, true), Err(H3Error::InvalidHeaderValue | H3Error::HeaderSecurity(_))), "{label} ({pass}) must be rejected by server");
            }
        }
        let (ok_block, mut dec, mut sc, mut srv) = (encode_forced_huffman_authority_section(b"api.example.com"), crate::common::qdec(0, 0), QpackScratch::new(), srv());
        dec.decode_field_section(&ok_block, &mut sc, 65_536).unwrap();
        assert!(validate_h3_request(&sc, &cfg).is_ok() && srv.feed_request_frame(0, &mk_hdrs_raw(&ok_block), true).is_ok());
    }

    #[test]
    fn qpack_encoder_zero_clone_transactional_rollback_on_sink_overflow() {
        let mut qp = QpackPair::new(4096, true, 16);
        let hdrs: &[(&[u8], &[u8])] = &[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"tx-rollback.example.com"),
            (b":path", b"/items/alpha"),
            (b"x-custom-token", b"value-one-for-dynamic-table"),
            (b"x-another-header", b"value-two-for-dynamic-table"),
        ];
        let mut tiny = [0u8; 4];
        let mut sink = SliceSink::new(&mut tiny);
        assert_eq!(qp.enc.encode_field_section_into(hdrs, &mut sink, Some(&mut qp.es)), Err(H3Error::BufferTooSmall));
        assert_eq!((sink.as_slice().is_empty(), qp.es.is_empty(), qp.enc.dynamic_table().insert_count(), qp.enc.unacked_section_count()), (true, true, 0, 0));
        qp.rt_eq(hdrs, true);
        assert!(qp.enc.dynamic_table().insert_count() >= 2);
    }

    #[test]
    fn bounded_ext_and_pending_wt_bidi_stream_maps() {
        let cfg = crate::common::h3_cfg().with_max_uni_streams(2).with_max_concurrent_streams(2).with_enable_webtransport(true);
        let mut srv = srv_cfg(cfg);
        srv.register_webtransport_session(0).unwrap();
        for sid in [2u64, 6] {
            srv.bind_webtransport_uni_stream(sid, &[0x00]).unwrap();
        }
        assert_eq!(srv.bind_webtransport_uni_stream(10, &[0x00]), Err(H3Error::MaxConcurrentStreamsExceeded));
        let (mut cli, mut mpi) = (cli_cfg(cfg), Vec::new());
        cli.encode_max_push_id(10, &mut mpi).unwrap();
        for (sid, pid) in [(3u64, 0u8), (7, 1)] {
            cli.bind_push_stream(sid, &[pid]).unwrap();
        }
        assert_eq!(cli.bind_push_stream(11, &[0x02]), Err(H3Error::MaxConcurrentStreamsExceeded));
        for i in 1..=64u64 {
            srv.feed_webtransport_bidi_header(i * 4, &[0x40, 0x41, 0x00]).unwrap();
        }
        assert_eq!(srv.feed_webtransport_bidi_header(65 * 4, &[0x40, 0x41, 0x00]), Err(H3Error::MaxConcurrentStreamsExceeded));
        let (mut drv, mut tr) = drv_tr(srv_cfg(cfg));
        drv.connection_mut().register_webtransport_session(0).unwrap();
        for i in 1..=64u64 {
            feed_bidi(&mut drv, &mut tr, i * 4, &[0x40], false, |_, _| {}).unwrap();
        }
        assert_eq!(feed_bidi(&mut drv, &mut tr, 65 * 4, &[0x40], false, |_, _| {}), Err(H3Error::MaxConcurrentStreamsExceeded));
    }

    #[test]
    fn single_pass_validate_h3_trailers_edge_cases() {
        let (strict, relaxed, mut sc) =
            (SecureConfig::new().with_strict_no_underscores(true).with_max_name(8).with_max_value(10).with_max_headers(2), SecureConfig::new().with_strict_no_underscores(false), QpackScratch::new());
        sc.push(b"x_under", b"ok");
        assert_eq!((validate_h3_trailers(&sc, &strict), validate_h3_trailers(&sc, &relaxed)), (Err(H3Error::HeaderSecurity(marbhttp_header_secure::SecureError::UnderscoreInHeaderName)), Ok(())));
        for (name, val, exp) in [(b":status".as_slice(), b"200".as_slice(), H3Error::InvalidPseudoHeader), (b"X-Upper", b"ok", H3Error::InvalidHeaderName), (b"x-ctl", b"bad\r\nval", H3Error::InvalidHeaderValue)] {
            sc.clear();
            sc.push(name, val);
            assert_eq!(validate_h3_trailers(&sc, &relaxed), Err(exp));
        }
        for case in [&[(b"x-toolongname".as_slice(), b"ok".as_slice())][..], &[(b"x-ok", b"01234567890")], &[(b"x-a", b"1"), (b"x-b", b"2"), (b"x-c", b"3")]] {
            sc.clear();
            for &(k, v) in case {
                sc.push(k, v);
            }
            assert!(matches!(validate_h3_trailers(&sc, &strict), Err(H3Error::HeaderSecurity(_))));
        }
    }

    #[test]
    fn h2_h3_api_symmetry_aliases_and_helpers() {
        assert_eq!((H3Error::FrameUnexpected.error_code(), H3Error::ForbiddenHeader.error_code()), (H3Error::FrameUnexpected.h3_error_code(), H3ErrorCode::MessageError));
        let (ev_data, ev_trl) = (H3Event::Data { stream_id: 4, data: b"hi", fin: true }, H3Event::Trailers { stream_id: 12 });
        assert_eq!((ev_data.stream_id(), ev_data.is_fin(), ev_data.is_end_stream(), ev_trl.stream_id(), ev_trl.is_fin(), H3Event::GoAway { id: 0 }.stream_id()), (Some(4), true, true, Some(12), false, None));
        let (unest, mut cli, mut srv) = (
            H3Connection::with_role(crate::common::h3_cfg(), H3Role::Server),
            H3Connection::with_role_established(crate::common::h3_cfg(), H3Role::Client),
            H3Connection::with_role_established(crate::common::h3_cfg(), H3Role::Server),
        );
        assert_eq!((unest.is_closed(), unest.is_drained(), srv.is_closed(), srv.is_drained(), srv.remote_goaway_id()), (false, false, false, false, None));
        let (mut s_set, mut c_set, mut req_wire, mut pri_wire) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        srv.send_local_settings(&mut s_set).unwrap();
        cli.send_local_settings(&mut c_set).unwrap();
        assert_eq!((s_set[0], c_set[0]), (0x00, 0x00));
        cli.feed_control_frame(&s_set[1..]).unwrap();
        srv.feed_control_frame(&c_set[1..]).unwrap();
        cli.send_headers(0, &req4(b"GET", b"sym.example", b"/test"), &mut req_wire, None).unwrap();
        cli.send_data(b"body", &mut req_wire).unwrap();
        cli.send_trailers(0, &[(b"x-digest", b"ok")], &mut req_wire, None).unwrap();
        cli.send_priority_update(false, 0, b"u=1, i", &mut pri_wire).unwrap();
        assert!(!pri_wire.is_empty());
        let (mut ga_wire, mut final_ga) = (Vec::new(), Vec::new());
        srv.begin_graceful_shutdown(&mut ga_wire).unwrap();
        assert!(!srv.is_drained());
        cli.feed_control_frame(&ga_wire).unwrap();
        assert!(cli.remote_goaway_id().is_some());
        srv.finish_graceful_shutdown(&mut final_ga).unwrap();
        assert_eq!((srv.is_drained(), srv.is_closed()), (true, false));
        let (mut srv2, mut ga2) = (H3Connection::with_role_established(crate::common::h3_cfg(), H3Role::Server), Vec::new());
        srv2.send_goaway(8, &mut ga2).unwrap();
        assert_eq!(srv2.local_goaway_id(), Some(8));
    }

    #[test]
    fn p2_qpack_encoder_ric_buckets_high_concurrency_ack_cancel_and_increment() {
        let mut enc = crate::common::qenc(65_536, true);
        enc.set_max_tracked_sections(2048);
        enc.set_max_blocked_streams(1024);
        assert_eq!((enc.potentially_blocked_stream_count(), enc.known_received_count(), enc.unacked_section_count()), (0, 0, 0));
        let (mut fs, mut enc_stream) = (Vec::new(), Vec::new());
        for i in 0..128u64 {
            fs.clear();
            let val = format!("unique-val-{i:04}");
            enc.encode_field_section_for_stream(i * 4, &[(b"x-bucket-hdr", val.as_bytes())], &mut fs, Some(&mut enc_stream));
            if let Some(g) = [9u64, 39, 79, 119].iter().position(|&r| r == i) {
                for k in 0..4u64 {
                    fs.clear();
                    enc.encode_field_section_for_stream((200 + (g as u64) * 4 + k) * 4, &[(b"x-bucket-hdr", val.as_bytes())], &mut fs, None);
                }
            }
        }
        assert_eq!((enc.dynamic_table().insert_count(), enc.potentially_blocked_stream_count(), enc.unacked_section_count(), enc.known_received_count()), (128, 144, 144, 0));
        enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(39 * 4)).unwrap();
        assert_eq!((enc.known_received_count(), enc.potentially_blocked_stream_count(), enc.unacked_section_count()), (40, 96, 143));
        enc.apply_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(40)).unwrap();
        assert_eq!((enc.known_received_count(), enc.potentially_blocked_stream_count(), enc.unacked_section_count()), (80, 52, 143));
        for k in 0..2u64 {
            enc.apply_decoder_instruction(QpackDecoderInstruction::StreamCancellation((200 + 12 + k) * 4)).unwrap();
        }
        assert_eq!((enc.known_received_count(), enc.potentially_blocked_stream_count(), enc.unacked_section_count()), (80, 50, 141));
        for sid in (80..128u64).chain(214..216u64).map(|i| i * 4) {
            enc.apply_decoder_instruction(QpackDecoderInstruction::StreamCancellation(sid)).unwrap();
        }
        assert_eq!((enc.known_received_count(), enc.potentially_blocked_stream_count(), enc.unacked_section_count()), (80, 0, 91));
        for sid in (0..80u64).filter(|&i| i != 39).chain(200..212u64).map(|i| i * 4) {
            enc.apply_decoder_instruction(QpackDecoderInstruction::StreamCancellation(sid)).unwrap();
        }
        assert_eq!((enc.potentially_blocked_stream_count(), enc.unacked_section_count()), (0, 0));
    }

    #[test]
    fn inline_stream_table_8_slots_spill_reuse_and_out_of_order_fin() {
        let mut srv = srv_cfg(crate::common::h3_cfg().with_max_concurrent_streams(16));
        let hdr_wire = encode_headers_frame(&req5(b"POST", b"inline.example", b"/v1", b"content-length", b"4"));
        let (data_2, data_2_fin) = (mk_data(b"ab"), mk_data(b"cd"));
        for i in 0..12u64 {
            let sid = i * 4;
            assert!(matches!(srv.feed_request_frame(sid, &hdr_wire, false).unwrap().0, H3Event::RequestHeaders { stream_id, fin: false, .. } if stream_id == sid));
            assert_eq!(srv.active_stream_count(), (i + 1) as usize);
        }
        for sid in [12u64, 40, 0, 36, 20] {
            assert!(matches!(srv.feed_request_frame(sid, &data_2, false).unwrap().0, H3Event::Data { stream_id, data: b"ab", fin: false } if stream_id == sid));
            assert!(matches!(srv.feed_request_frame(sid, &data_2_fin, true).unwrap().0, H3Event::Data { stream_id, data: b"cd", fin: true } if stream_id == sid));
        }
        assert_eq!(srv.active_stream_count(), 7);
        srv.reset_request_stream(8);
        assert_eq!(srv.active_stream_count(), 6);
        for sid in [48u64, 52, 56] {
            assert!(matches!(srv.feed_request_frame(sid, &hdr_wire, false).unwrap().0, H3Event::RequestHeaders { stream_id, .. } if stream_id == sid));
        }
        assert_eq!(srv.active_stream_count(), 9);
        for sid in [4u64, 16, 24, 28, 32, 44, 48, 52, 56] {
            srv.feed_request_frame(sid, &data_2, false).unwrap();
            srv.feed_request_frame(sid, &data_2_fin, true).unwrap();
        }
        assert_eq!(srv.active_stream_count(), 0);
    }

    #[test]
    fn qpack_warm_dyn_pre_prefix_cache_invalidates_on_table_mutation_and_size_limit() {
        let mut qp = QpackPair::new(4096, true, 0);
        let hdrs1 = req5(b"GET", b"warm.example", b"/a", b"x-tag", b"v1");
        let (block1, ric1) = qp.rt_eq(&hdrs1, true);
        assert!(ric1 > 0);
        assert_eq!(qp.dec.decode_field_section(&block1, &mut qp.sc, 65_536).unwrap(), ric1);
        hdrs_eq(&qp.sc, &hdrs1);
        assert_eq!(qp.dec.decode_field_section(&block1, &mut qp.sc, 16), Err(H3Error::FieldSectionTooLarge));
        let hdrs2 = req5(b"GET", b"warm.example", b"/b", b"x-tag", b"v2");
        assert!(qp.rt_eq(&hdrs2, true).1 > ric1);
        assert_eq!(qp.dec.decode_field_section(&block1, &mut qp.sc, 65_536).unwrap(), ric1);
        hdrs_eq(&qp.sc, &hdrs1);
    }

    #[test]
    fn ric_buckets_many_distinct_blocked_streams_btreemap() {
        const N: u64 = 2048;
        let mut enc = crate::common::qenc(512 * 1024, true);
        enc.set_max_tracked_sections(4096);
        enc.set_max_blocked_streams(4096);
        let (mut fs, mut enc_stream) = (Vec::new(), Vec::new());
        for i in 0..N {
            fs.clear();
            let val = format!("distinct-ric-bucket-{i:04}");
            enc.encode_field_section_for_stream(i * 4, &[(b"x-ric-test", val.as_bytes())], &mut fs, Some(&mut enc_stream));
        }
        assert_eq!((enc.dynamic_table().insert_count(), enc.potentially_blocked_stream_count(), enc.unacked_section_count(), enc.known_received_count()), (N, N, N as usize, 0));
        for i in (0..N as usize).step_by(2).rev() {
            enc.apply_decoder_instruction(QpackDecoderInstruction::StreamCancellation((i as u64) * 4)).unwrap();
        }
        assert_eq!((enc.potentially_blocked_stream_count(), enc.unacked_section_count(), enc.known_received_count()), (N / 2, (N / 2) as usize, 0));
        enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(1023 * 4)).unwrap();
        assert_eq!((enc.known_received_count(), enc.potentially_blocked_stream_count(), enc.unacked_section_count()), (1024, N / 4, (N / 2 - 1) as usize));
        enc.apply_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(512)).unwrap();
        assert_eq!((enc.known_received_count(), enc.potentially_blocked_stream_count()), (1536, N / 8));
        for i in (1..N).step_by(2).filter(|&i| i != 1023) {
            enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(i * 4)).unwrap();
        }
        assert_eq!((enc.known_received_count(), enc.potentially_blocked_stream_count(), enc.unacked_section_count()), (N, 0, 0));
    }

    #[test]
    fn single_buffer_static_table_lazy_decoder_table_and_single_pass_capsule_reader() {
        const FIRST_NAME: &[u8] = QPACK_STATIC_TABLE[0].0;
        assert_eq!(FIRST_NAME, b":authority");
        let base = marbhttp_h3::qpack::static_entry(0).unwrap().0.as_ptr() as usize;
        let mut max_end = base;
        for (i, &expected) in QPACK_STATIC_TABLE.iter().enumerate() {
            let (n, v) = marbhttp_h3::qpack::static_entry(i as u64).unwrap();
            assert_eq!((n, v), expected);
            for s in [n, v] {
                if !s.is_empty() {
                    let p = s.as_ptr() as usize;
                    assert!(p >= base);
                    max_end = max_end.max(p + s.len());
                }
            }
        }
        assert!(max_end - base <= 2048, "static_entry must slice a single packed .rodata buffer (span={})", max_end - base);
        let mut tbl = QpackDynamicTable::new(4096);
        assert_eq!(tbl.find(b"x-lazy", b"v1"), None);
        assert_eq!(tbl.insert(b"x-lazy", b"v1").unwrap(), 0);
        assert_eq!(tbl.find(b"x-lazy", b"v1"), Some((0, true)));
        assert_eq!(tbl.find(b"x-lazy", b"v2"), Some((0, false)));
        let mut qp = QpackPair::new(4096, true, 4);
        qp.rt(&[(b"x-dec-only", b"val-1")], true);
        assert_eq!(qp.dec.dynamic_table().find(b"x-dec-only", b"val-1"), Some((0, true)));
        let mut wire = Vec::new();
        encode_capsule(&Capsule::Datagram { payload: b"hello-capsule" }, &mut wire).unwrap();
        encode_capsule(&Capsule::CloseWebTransportSession { error_code: 42, message: b"done" }, &mut wire).unwrap();
        encode_capsule(&Capsule::DrainWebTransportSession, &mut wire).unwrap();
        for parts in [wire.chunks(1).collect::<Vec<_>>(), vec![&wire[..5], &wire[5..17], &wire[17..]], vec![wire.as_slice()]] {
            let (mut reader, mut out) = (CapsuleReader::new(64), Vec::new());
            for part in parts {
                reader.feed_webtransport(part, |c| out.push((c.capsule_type(), c.payload().to_vec()))).unwrap();
            }
            reader.finish().unwrap();
            assert_eq!(out, vec![(0, b"hello-capsule".to_vec()), (0x2843, b"done".to_vec()), (0x78ae, Vec::new())]);
        }
        let mut big = Vec::new();
        encode_capsule(&Capsule::Datagram { payload: &[0xaa; 65] }, &mut big).unwrap();
        assert_eq!(CapsuleReader::new(64).feed(&big[..4], |_| {}), Err(H3Error::FrameTooLarge));
    }

    #[test]
    fn varint_boundaries_and_32_slot_stream_registry() {
        for (v, expected_len) in [(0u64, 1), (63, 1), (64, 2), (16_383, 2), (16_384, 4), (1_073_741_823, 4), (1_073_741_824, 8), (MAX_VARINT, 8)] {
            assert_eq!(varint_len(v), Some(expected_len));
            let mut buf = [0u8; 8];
            let n = encode_varint(v, &mut buf).unwrap();
            assert_eq!((n, decode_varint(&buf[..n]).unwrap(), decode_varint(&buf).unwrap()), (expected_len, (v, n), (v, n)));
            if n > 1 {
                assert_eq!(decode_varint(&buf[..n - 1]), Err(H3Error::Incomplete));
            }
            assert_eq!(encode_varint(v, &mut buf[..n - 1]), Err(H3Error::BufferTooSmall));
            let mut vbuf = Vec::new();
            assert_eq!((encode_varint_vec(v, &mut vbuf).unwrap(), &vbuf[..]), (n, &buf[..n]));
        }
        assert_eq!((varint_len(MAX_VARINT + 1), encode_varint(MAX_VARINT + 1, &mut [0u8; 8]), decode_varint(&[])), (None, Err(H3Error::VarIntOverflow), Err(H3Error::Incomplete)));
        let (mut conn, hdr_wire, data_wire) =
            (H3Connection::new_established(crate::common::h3_cfg().with_max_concurrent_streams(64)), encode_headers_frame(&req5(b"POST", b"reg.example", b"/s", b"content-length", b"4")), mk_data(b"1234"));
        for i in 0..32u64 {
            conn.feed_request_frame(i * 4, &hdr_wire, false).unwrap();
        }
        assert_eq!(conn.active_stream_count(), 32);
        for k in 1..=5u64 {
            conn.feed_request_frame(k * 128, &hdr_wire, false).unwrap();
        }
        assert_eq!(conn.active_stream_count(), 37);
        conn.reset_request_stream(4);
        conn.reset_request_stream(128);
        assert_eq!(conn.active_stream_count(), 35);
        for sid in (0..32u64).filter(|&i| i != 1).map(|i| i * 4).chain((2..=5u64).map(|k| k * 128)) {
            conn.feed_request_frame(sid, &data_wire, true).unwrap();
        }
        assert_eq!(conn.active_stream_count(), 0);
    }

    #[test]
    fn qpack_mixed_dynamic_and_literal_inline_decode_and_varied_requests() {
        let mut qp = QpackPair::new(4096, true, 0);
        qp.rt_eq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"mixed.example"), (b":path", b"/seed"), (b"user-agent", b"marbhttp-h3/0.1"), (b"x-tenant", b"acme-prod")], true);
        let paths: Vec<String> = (0..64usize).map(|i| format!("/v2/items/{i:04}/details?page={}", i % 7)).collect();
        let rids: Vec<String> = (0..64usize).map(|i| format!("req-mixed-{i:08x}-trace")).collect();
        let (mut blocks, mut stat_enc) = (Vec::with_capacity(64), crate::common::qenc(0, true));
        for i in 0..64usize {
            let hdrs: &[(&[u8], &[u8])] = &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"mixed.example"),
                (b":path", paths[i].as_bytes()),
                (b"user-agent", b"marbhttp-h3/0.1"),
                (b"x-tenant", b"acme-prod"),
                (b"x-frame-options", b"deny"),
                (b"x-request-id", rids[i].as_bytes()),
            ];
            let (blk, ric) = qp.rt_eq(hdrs, false);
            assert!(ric > 0);
            let head = validate_h3_request(&qp.sc, &SecureConfig::new()).unwrap();
            assert_eq!((head.header_count, head.path(&qp.sc)), (hdrs.len(), Some(paths[i].as_bytes())));
            blocks.push(blk);
            let mut sblk = Vec::new();
            stat_enc.encode_field_section(hdrs, &mut sblk, None);
            assert_eq!(qp.dec.decode_field_section(&sblk, &mut qp.sc, 65_536).unwrap(), 0);
            hdrs_eq(&qp.sc, hdrs);
        }
        for _ in 0..4 {
            assert!(qp.dec.decode_field_section(&blocks[0], &mut qp.sc, 65_536).unwrap() > 0 && qp.sc.len() == 8);
            assert_eq!(validate_h3_request(&qp.sc, &SecureConfig::new()).unwrap().path(&qp.sc), Some(paths[0].as_bytes()));
        }
    }

    #[test]
    fn qpack_varied_encode_two_hit_admission_and_cache_hits() {
        let (mut stat, mut dynp) = (QpackPair::new(0, true, 0), QpackPair::new(4096, true, 0));
        for i in 0..64usize {
            let (path, rid) = (format!("/api/v1/orders/{i:04}?fmt=json"), format!("corr-{i:06}-abcdef"));
            let hdrs: &[(&[u8], &[u8])] =
                &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"enc.example"), (b":path", path.as_bytes()), (b"content-type", b"application/json"), (b"x-request-id", rid.as_bytes())];
            stat.rt_eq(hdrs, false);
            dynp.rt_eq(hdrs, true);
        }
        let mut dyn_path = *b"/api/v1/orders/same?v=1";
        for iter in 0..5usize {
            if iter == 4 {
                dyn_path[22] = b'2';
            }
            stat.rt_eq(&req5(b"GET", b"enc.example", &dyn_path, b"accept", b"application/json"), false);
        }
    }

    #[test]
    fn h3_conn_fused_outbound_validation_roundtrip_and_rollback() {
        let (mut cli, mut srv, mut wire) = (cli(), srv(), Vec::new());
        let req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fused.example"), (b":path", b"/health"), (b"accept", b"application/json"), (b"x-trace", b"t-1")];
        for i in 0..4u64 {
            wire.clear();
            assert_eq!(cli.encode_headers(i * 4, req, &mut wire, None).unwrap(), wire.len());
            let (ev, consumed) = srv.feed_request_frame(i * 4, &wire, true).unwrap();
            assert!(consumed == wire.len() && matches!(ev, H3Event::RequestHeaders { head, .. } if head.header_count == req.len()));
        }
        for i in 4..12u64 {
            wire.clear();
            let p = format!("/items/{i}");
            let vreq: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fused.example"), (b":path", p.as_bytes()), (b"accept", b"application/json"), (b"x-trace", b"t-1")];
            cli.encode_headers(i * 4, vreq, &mut wire, None).unwrap();
            let (ev, _) = srv.feed_request_frame(i * 4, &wire, true).unwrap();
            assert!(matches!(ev, H3Event::RequestHeaders { head, .. } if head.path(srv.header_scratch()) == Some(p.as_bytes())));
        }
        let sentinel = b"SENTINEL";
        for (bad, exp) in [
            (&req5(b"GET", b"fused.example", b"/ok", b"connection", b"keep-alive")[..], H3Error::ForbiddenHeader),
            (&[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":path", b"/no-auth")][..], H3Error::HeaderSecurity(marbhttp_header_secure::SecureError::MissingHost)),
            (&[(b":status".as_slice(), b"200".as_slice())][..], H3Error::InvalidPseudoHeader),
        ] {
            let mut out = sentinel.to_vec();
            assert_eq!((cli.encode_headers(64, bad, &mut out, None), &out[..]), (Err(exp), sentinel.as_slice()));
        }
        let mut tiny = [0u8; 4];
        assert_eq!(cli.encode_headers(68, req, &mut SliceSink::new(&mut tiny), None), Err(H3Error::BufferTooSmall));
        let resp: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"content-type", b"application/json"), (b"x-srv", b"ok")];
        let trl: &[(&[u8], &[u8])] = &[(b"x-checksum", b"abc123")];
        for i in 0..3u64 {
            wire.clear();
            srv.encode_headers(i * 4, resp, &mut wire, None).unwrap();
            srv.encode_trailers(i * 4, trl, &mut wire, None).unwrap();
            let (ev1, n1) = cli.feed_response_frame(i * 4, &wire, false).unwrap();
            let (ev2, n2) = cli.feed_response_frame(i * 4, &wire[n1..], true).unwrap();
            assert!(matches!(ev1, H3Event::Response { head, .. } if head.status == 200) && matches!(ev2, H3Event::Trailers { .. }) && n1 + n2 == wire.len());
        }
        wire.clear();
        srv.encode_push_headers(3, resp, &mut wire, None).unwrap();
        srv.encode_push_trailers(3, trl, &mut wire, None).unwrap();
        assert!(!wire.is_empty());
        let mut bad_trl_out = sentinel.to_vec();
        assert_eq!((srv.encode_trailers(0, &[(b"content-length", b"5")], &mut bad_trl_out, None), &bad_trl_out[..]), (Err(H3Error::ForbiddenHeader), sentinel.as_slice()));
    }

    #[test]
    fn quic_varint_and_frame_header_short_slice_exhaustive() {
        for (v, n) in [(0u64, 1), (37, 1), (63, 1), (64, 2), (15_293, 2), (16_383, 2), (16_384, 4), (1_000_000, 4), (1_073_741_823, 4), (1_073_741_824, 8), (MAX_VARINT, 8)] {
            let mut raw = [0u8; 16];
            assert_eq!(encode_varint(v, &mut raw).unwrap(), n);
            for extra in 0..=8usize {
                assert_eq!(decode_varint(&raw[..n + extra]).unwrap(), (v, n));
            }
            if n > 1 {
                assert_eq!(decode_varint(&raw[..n - 1]), Err(H3Error::Incomplete));
            }
        }
        for (ty, len) in [
            (H3FrameType::Data, 0u64),
            (H3FrameType::Data, 63),
            (H3FrameType::Data, 64),
            (H3FrameType::Data, 16_383),
            (H3FrameType::Data, 16_384),
            (H3FrameType::Headers, 42),
            (H3FrameType::Headers, 200),
            (H3FrameType::Headers, 70_000),
            (H3FrameType::Settings, 12),
            (H3FrameType::GoAway, 4),
            (H3FrameType::Unknown(0x21), 8),
        ] {
            let hdr = H3FrameHeader { frame_type: ty, length: len };
            let mut wire = Vec::new();
            let n = hdr.encode(&mut wire).unwrap();
            assert_eq!(H3FrameHeader::decode(&wire).unwrap(), (hdr, n));
            let mut padded = wire.clone();
            padded.extend_from_slice(&[0xaa; 8]);
            assert_eq!(H3FrameHeader::decode(&padded).unwrap(), (hdr, n));
            if n > 1 {
                assert_eq!(H3FrameHeader::decode(&wire[..n - 1]), Err(H3Error::Incomplete));
            }
        }
    }
}

mod security {

    use crate::common::{cli_cfg, feed_uni_ok, mk_frame, mk_hdrs_raw, mk_settings, mk_uni, req4, req5, srv_cfg, MockTransport as SecTransport};
    use crate::qpack_pair::QpackPair;
    use marbhttp_h3::*;
    fn push_prefixed_int(out: &mut Vec<u8>, bits: u8, mask: u8, val: usize) {
        encode_prefixed_int(val as u64, bits, mask, out);
    }
    fn push_dyn_name_ref_literal(out: &mut Vec<u8>, post_base: bool, idx: usize, val: &[u8]) {
        push_prefixed_int(out, if post_base { 3 } else { 4 }, if post_base { 0x00 } else { 0x40 }, idx);
        push_prefixed_int(out, 7, 0x00, val.len());
        out.extend_from_slice(val);
    }
    fn encode_dyn_inserts(cap: usize, entries: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut e = Vec::new();
        push_prefixed_int(&mut e, 5, 0x20, cap);
        for (n, v) in entries {
            push_prefixed_int(&mut e, 5, 0x40, n.len());
            e.extend_from_slice(n);
            push_prefixed_int(&mut e, 7, 0x00, v.len());
            e.extend_from_slice(v);
        }
        e
    }
    fn build_dyn_req_block(post_base: bool, path_val: &[u8], header_val: &[u8]) -> Vec<u8> {
        let mut b = vec![3, if post_base { 0x81 } else { 0x00 }, 0xc0 | 17, 0xc0 | 23];
        push_prefixed_int(&mut b, 4, 0x50, 0);
        push_prefixed_int(&mut b, 7, 0x00, 11);
        b.extend_from_slice(b"sec.example");
        push_dyn_name_ref_literal(&mut b, post_base, usize::from(post_base), path_val);
        push_dyn_name_ref_literal(&mut b, post_base, usize::from(!post_base), header_val);
        b
    }
    fn build_dyn_resp_block(post_base: bool, header_val: &[u8]) -> Vec<u8> {
        let mut b = vec![2, if post_base { 0x80 } else { 0x00 }, 0xc0 | 25];
        push_dyn_name_ref_literal(&mut b, post_base, 0, header_val);
        b
    }
    fn build_dyn_trailer_block(post_base: bool, header_val: &[u8]) -> Vec<u8> {
        let mut b = vec![2, if post_base { 0x80 } else { 0x00 }];
        push_dyn_name_ref_literal(&mut b, post_base, 0, header_val);
        b
    }

    #[test]
    fn p0_dyn_name_ref_literal_rejects_smuggled_values_and_path() {
        let (cfg, dyn_inserts) = (crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4), encode_dyn_inserts(4096, &[(b"x-safe", b"ok"), (b":path", b"/safe")]));
        let bad_values: &[&[u8]] = &[b"ok\r\nX-Injected: evil", b"ok\nevil", b"ok\revil", b"ok\0evil", b" leading-sp", b"trailing-sp ", b"\tleading-tab", b"trailing-tab\t"];
        let bad_paths: &[&[u8]] = &[b"/ok HTTP/1.1", b"/ok\r\nHost: evil", b"/ok\0smuggle"];
        for post_base in [false, true] {
            let ok_req = mk_hdrs_raw(&build_dyn_req_block(post_base, b"/clean", b"clean"));
            for &bad_val in bad_values {
                let (mut srv, mut cli, mut tsrv) = (srv_cfg(cfg), cli_cfg(cfg), srv_cfg(cfg));
                for c in [&mut srv, &mut cli, &mut tsrv] {
                    c.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
                }
                assert_eq!(srv.feed_request_frame(0, &mk_hdrs_raw(&build_dyn_req_block(post_base, b"/clean", bad_val)), true), Err(H3Error::InvalidHeaderValue));
                assert_eq!(cli.feed_response_frame(0, &mk_hdrs_raw(&build_dyn_resp_block(post_base, bad_val)), true), Err(H3Error::InvalidHeaderValue));
                assert!(tsrv.feed_request_frame(0, &ok_req, false).is_ok());
                assert_eq!(tsrv.feed_request_frame(0, &mk_hdrs_raw(&build_dyn_trailer_block(post_base, bad_val)), true), Err(H3Error::InvalidHeaderValue));
            }
            for &bad_path in bad_paths {
                let mut srv = srv_cfg(cfg);
                srv.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
                assert!(matches!(srv.feed_request_frame(0, &mk_hdrs_raw(&build_dyn_req_block(post_base, bad_path, b"clean")), true), Err(H3Error::InvalidHeaderValue | H3Error::HeaderSecurity(_))));
            }
            let (mut srv, mut cli) = (srv_cfg(cfg), cli_cfg(cfg));
            srv.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
            cli.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
            let (r_blk, t_blk, resp_blk) = (build_dyn_req_block(post_base, b"/clean/path", b"clean-val"), build_dyn_trailer_block(post_base, b"clean-trailer"), build_dyn_resp_block(post_base, b"clean-resp-val"));
            assert!(matches!(srv.feed_request_frame(0, &mk_hdrs_raw(&r_blk), false).unwrap().0, H3Event::RequestHeaders { .. }));
            assert!(matches!(srv.feed_request_frame(0, &mk_hdrs_raw(&t_blk), true).unwrap().0, H3Event::Trailers { .. }));
            assert!(matches!(cli.feed_response_frame(0, &mk_hdrs_raw(&resp_blk), true).unwrap().0, H3Event::Response { .. }));
        }
    }

    #[test]
    fn p1a_decoder_stream_out_capped_when_no_local_decoder_stream() {
        let cap = 64usize;
        let mut srv = H3Connection::new_established(crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4).with_max_total_buffered_bytes(cap));
        srv.feed_qpack_encoder_stream(&encode_dyn_inserts(4096, &[(b"x-safe", b"ok"), (b":path", b"/safe")])).unwrap();
        let frame = mk_frame(&H3Frame::Headers { encoded_field_section: &build_dyn_req_block(false, b"/ok", b"v") });
        assert!((0..200u64).any(|i| match srv.feed_request_frame(i * 4, &frame, true) {
            Ok(_) => false,
            Err(H3Error::FrameTooLarge) => true,
            Err(e) => panic!("unexpected error: {e:?}"),
        }));
        let drained = srv.take_decoder_stream_bytes();
        assert!(!drained.is_empty() && drained.len() <= cap && srv.feed_request_frame(1000, &frame, true).is_ok());
    }

    #[test]
    fn p1a_transport_driver_decoder_stall_bounded_and_resumable() {
        let mut srv = H3Connection::new_established(crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4).with_max_total_buffered_bytes(64));
        srv.feed_qpack_encoder_stream(&encode_dyn_inserts(4096, &[(b"x-safe", b"ok"), (b":path", b"/safe")])).unwrap();
        let (mut drv, mut tr) = (H3TransportDriver::new(srv), SecTransport { stall_uni_id: Some(11), ..SecTransport::default() });
        drv.set_local_qpack_decoder_stream(11);
        let frame = mk_frame(&H3Frame::Headers { encoded_field_section: &build_dyn_req_block(false, b"/ok", b"v") });
        let hit_cap = (0..200u64).any(|i| match drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: i * 4, data: &frame, fin: true }, |_, _| {}) {
            Ok(_) => {
                assert!(drv.has_pending_writes());
                false
            }
            Err(H3Error::FrameTooLarge) => true,
            Err(e) => panic!("unexpected error: {e:?}"),
        });
        assert!(hit_cap && crate::common::uni_bytes(&tr.uni, 11).is_empty());
        tr.stall_uni_id = None;
        assert!(drv.flush_pending(&mut tr).unwrap() > 0 && !drv.has_pending_writes() && !crate::common::uni_bytes(&tr.uni, 11).is_empty());
    }

    #[test]
    fn p1b_stream_stopped_queues_tx_enc_buf_and_flush_pending_preserves_qpack_sync() {
        let mut cli = cli_cfg(crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4));
        cli.feed_control_frame(&mk_settings(&[crate::common::setting(H3SettingId::QpackMaxTableCapacity, 4096), crate::common::setting(H3SettingId::QpackBlockedStreams, 4)])).unwrap();
        let (mut drv, mut tr) = (H3TransportDriver::new(cli), SecTransport { fail_bidi_stream_id: Some(0), ..SecTransport::default() });
        drv.set_local_qpack_encoder_stream(6);
        let hdrs = crate::common::req5(b"GET", b"sync.example", b"/first", b"x-commit-test", b"alpha-1");
        assert_eq!(drv.send_request(&mut tr, 0, &hdrs, None, true), Err(H3Error::StreamStopped));
        assert!(drv.has_pending_writes() && crate::common::uni_bytes(&tr.uni, 6).is_empty());
        assert!(drv.flush_pending(&mut tr).unwrap() > 0 && !drv.has_pending_writes() && drv.send_request(&mut tr, 4, &hdrs, None, true).unwrap() > 0);
        let enc_stream = crate::common::uni_bytes(&tr.uni, 6);
        assert_eq!(enc_stream[0], 0x02);
        let mut peer = crate::common::qdec(4096, 4);
        assert_eq!((peer.feed_encoder_stream(&enc_stream[1..]).unwrap(), peer.dynamic_table().insert_count()), (enc_stream.len() - 1, drv.connection().encoder().dynamic_table().insert_count()));
        let bidi4 = crate::common::bidi_stream(&tr.bidi, 4).0;
        let (H3Frame::Headers { encoded_field_section }, _) = parse_h3_frame(&bidi4, 65536).unwrap() else { panic!("expected HEADERS") };
        let mut scratch = QpackScratch::new();
        assert!(peer.decode_field_section(encoded_field_section, &mut scratch, 65536).unwrap() > 0 && scratch.iter().any(|(n, v)| n == b"x-commit-test" && v == b"alpha-1"));
    }

    #[test]
    fn p1b_encoder_backpressure_prevents_unflushed_dynamic_references() {
        let mut cli = cli_cfg(crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(64));
        cli.feed_control_frame(&mk_settings(&[crate::common::setting(H3SettingId::QpackMaxTableCapacity, 4096), crate::common::setting(H3SettingId::QpackBlockedStreams, 64)])).unwrap();
        let (mut drv, mut tr) = (H3TransportDriver::new(cli), SecTransport { stall_uni_id: Some(6), ..SecTransport::default() });
        drv.set_local_qpack_encoder_stream(6);
        for i in 0..40u64 {
            let val = format!("saturate-val-{i:04}-{}", "a".repeat(300));
            assert!(drv.send_request(&mut tr, i * 4, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"bp.example"), (b":path", b"/fill"), (b"x-fill-header", val.as_bytes())], None, true).unwrap() > 0);
        }
        assert!(crate::common::uni_bytes(&tr.uni, 6).is_empty());
        let prev_val = format!("saturate-val-0039-{}", "a".repeat(300));
        assert!(drv.send_request(&mut tr, 40 * 4, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"bp.example"), (b":path", b"/fill"), (b"x-fill-header", prev_val.as_bytes())], None, true).unwrap() > 0);
        let bidi_final = crate::common::bidi_stream(&tr.bidi, 40 * 4).0;
        let (H3Frame::Headers { encoded_field_section }, _) = parse_h3_frame(&bidi_final, 65536).unwrap() else { panic!("expected HEADERS") };
        let (mut fresh_peer, mut scratch) = (crate::common::qdec(4096, 64), QpackScratch::new());
        assert_eq!(fresh_peer.decode_field_section(encoded_field_section, &mut scratch, 65536).unwrap(), 0);
        assert!(scratch.iter().any(|(n, v)| n == b"x-fill-header" && v == prev_val.as_bytes()));
    }

    #[test]
    fn p1c_uni_and_control_entrypoints_enforce_app_data_level() {
        let mut cfg = crate::common::h3_cfg().with_qpack_max_table_capacity(4096);
        cfg.enable_h3_datagram = true;
        let (settings_bytes, goaway_bytes, mut tmp) = (mk_settings(&[crate::common::setting(H3SettingId::QpackMaxTableCapacity, 4096)]), mk_frame(&H3Frame::GoAway { id: 0 }), Vec::new());
        let assert_conn_rejects = |c: &mut H3Connection, uni_id: u64, ctrl: &[u8], tmp: &mut Vec<u8>| {
            assert_eq!(
                (c.open_uni_stream(uni_id, &[0x00]), c.feed_control_frame(ctrl), c.feed_qpack_encoder_stream(&[0x20]), c.feed_qpack_decoder_stream(&[0x01])),
                (Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState))
            );
            assert_eq!(
                (c.encode_local_control_stream(tmp), c.encode_goaway(0, tmp), c.encode_priority_update(false, 0, b"u=3", tmp), c.feed_datagram(&[0x00, 0xaa])),
                (Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState))
            );
        };
        let mut srv = H3Connection::new(cfg);
        for step in 0..2 {
            assert_conn_rejects(&mut srv, 2, &settings_bytes, &mut tmp);
            if step == 0 {
                srv.lifecycle_mut().on_handshake_alpn(ALPN_H3).unwrap();
            }
        }
        let mut cli = H3Connection::new_client(cfg);
        assert_conn_rejects(&mut cli, 3, &goaway_bytes, &mut tmp);
        cli.lifecycle_mut().on_handshake_alpn(ALPN_H3).unwrap();
        assert_eq!(cli.feed_control_frame(&settings_bytes), Err(H3Error::InvalidEncryptionState));
        let (mut drv, mut tr, uni_ctrl) = (H3TransportDriver::new(H3Connection::new(cfg)), SecTransport::default(), mk_uni(UniStreamType::Control, &settings_bytes));
        drv.set_local_control_stream(3);
        for step in 0..2 {
            assert_eq!(
                (feed_uni_ok(&mut drv, &mut tr, 2, &uni_ctrl, false), drv.open_local_control_stream(&mut tr, 3), drv.send_goaway(&mut tr, 0), drv.send_priority_update(&mut tr, false, 0, b"u=3")),
                (Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState))
            );
            assert!(tr.uni.is_empty());
            if step == 0 {
                drv.connection_mut().lifecycle_mut().on_handshake_alpn(ALPN_H3).unwrap();
            }
        }
        let mut zrtt = H3Connection::new(cfg);
        zrtt.lifecycle_mut().on_zero_rtt_packet(&QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: &[], scid: &[], payload_len: 0, pn_len: 1 }).unwrap();
        assert!(zrtt.open_uni_stream(2, &[0x00]).is_ok() && zrtt.feed_control_frame(&settings_bytes).is_ok() && zrtt.encode_local_control_stream(&mut tmp).is_ok());
        drv.connection_mut().lifecycle_mut().confirm_handshake().unwrap();
        assert!(drv.open_local_control_stream(&mut tr, 3).unwrap() > 0 && feed_uni_ok(&mut drv, &mut tr, 2, &uni_ctrl, false).is_ok() && drv.send_goaway(&mut tr, 0).unwrap() > 0);
    }

    #[test]
    fn p2_qpack_sensitive_headers_including_x_api_key_never_indexed() {
        const SENSITIVE: &[(&[u8], &[u8])] = &[
            (b"authorization", b"Bearer secret-token-123"),
            (b"proxy-authorization", b"Basic c2VjcmV0OnBhc3M="),
            (b"cookie", b"sid=super-secret-cookie"),
            (b"set-cookie", b"sid=new-secret; HttpOnly; Secure"),
            (b"x-api-key", b"sk-live-0123456789abcdef"),
            (b"X-API-Key", b"sk-live-mixed-case-key"),
        ];
        for cap in [0usize, 4096] {
            let mut qp = QpackPair::new(cap, true, 16);
            let (_, ric) = qp.rt(SENSITIVE, cap > 0);
            assert_eq!((qp.enc.dynamic_table().len(), qp.dec.dynamic_table().len(), ric, qp.sc.len()), (0, 0, 0, SENSITIVE.len()));
            for (i, &(n, v)) in SENSITIVE.iter().enumerate() {
                assert_eq!((qp.sc.get(i), qp.sc.is_never_indexed(i)), (Some((n, v)), true));
            }
        }
        for mode in [IndexingMode::Indexed, IndexingMode::WithoutIndexing, IndexingMode::NeverIndexed] {
            let (mut qp, mut fs) = (QpackPair::new(4096, true, 16), Vec::new());
            qp.enc.encode_field_section_with_modes(&[(b"x-api-key", b"sk-mode-test", mode), (b"X-API-Key", b"sk-mode-upper", mode), (b"x-safe", b"indexable-val", IndexingMode::Indexed)], &mut fs, Some(&mut qp.es));
            assert_eq!(qp.enc.dynamic_table().len(), 1);
            qp.dec.feed_encoder_stream(&qp.es).unwrap();
            qp.dec.decode_field_section(&fs, &mut qp.sc, 65_536).unwrap();
            assert_eq!((qp.sc.is_never_indexed(0), qp.sc.is_never_indexed(1), qp.sc.is_never_indexed(2)), (true, true, false));
        }
    }

    #[test]
    fn qpack_decoder_cache_confusion_and_65535_oob() {
        let mut qp = QpackPair::new(4096, true, 16);
        let d1_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.example"), (b":path", b"/one"), (b"x-tenant", b"tenant-alpha")];
        let long_val = vec![b'b'; 160];
        let d2_hdrs: Vec<(&[u8], &[u8])> = vec![(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"b.example"), (b":path", b"/two"), (b"x-tenant", b"tenant-beta"), (b"authorization", long_val.as_slice())];
        let (mut d1_wire, mut d2_wire) = (Vec::new(), Vec::new());
        qp.enc.encode_field_section(d1_hdrs, &mut d1_wire, Some(&mut qp.es));
        qp.enc.encode_field_section(&d2_hdrs, &mut d2_wire, Some(&mut qp.es));
        assert!(d2_wire.len() > 128, "d2 must exceed DYN_CACHE_WIRE_MAX (128)");
        qp.dec.feed_encoder_stream(&qp.es).unwrap();
        let check_dec = |qp: &mut QpackPair, wire: &[u8], exp: &[(&[u8], &[u8])]| {
            qp.dec.decode_field_section(wire, &mut qp.sc, 65_536).unwrap();
            assert_eq!(qp.sc.iter().collect::<Vec<_>>(), exp);
        };
        check_dec(&mut qp, &d1_wire, d1_hdrs);
        check_dec(&mut qp, &d2_wire, &d2_hdrs);
        check_dec(&mut qp, &d1_wire, d1_hdrs);
        qp.dec.decode_field_section(&[0x00u8, 0x00, 0xd1, 0xd7, 0xc1], &mut qp.sc, 65_536).unwrap();
        assert_eq!(qp.sc.len(), 3);
        check_dec(&mut qp, &d1_wire, d1_hdrs);
        let mut over_wire = Vec::new();
        crate::common::qenc(0, false).encode_field_section(&[(b"x-big", &[b'x'; 300])], &mut over_wire, None);
        assert!(over_wire.len() > 260);
        qp.dec.decode_field_section(&over_wire, &mut qp.sc, 65_536).unwrap();
        let mut bomb = vec![0x00u8, 0x00];
        bomb.resize(2 + usize::from(u16::MAX), 0xd1);
        assert_eq!(qp.dec.decode_field_section(&bomb, &mut qp.sc, 65_536), Err(H3Error::FieldSectionTooLarge));
    }

    #[test]
    fn qpack_encoder_mutated_buffer_partial_miss_and_dyn_max_val() {
        for cap in [0usize, 4096] {
            let (mut qp, mut val_buf) = (QpackPair::new(cap, true, 16), *b"req-0192837465abcdef");
            let h1: [(&[u8], &[u8]); 4] = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b"x-id", &val_buf)];
            qp.rt(&h1, cap > 0);
            qp.rt(&h1, cap > 0);
            val_buf[19] = b'Z';
            qp.rt(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b"x-id", &val_buf)], cap > 0);
            assert_eq!(qp.sc.get(3), Some((b"x-id".as_slice(), val_buf.as_slice())));
        }
        let mut qp = QpackPair::new(4096, true, 16);
        qp.rt(&req5(b"GET", b"warm.example", b"/api", b"x-warm", b"yes"), true);
        qp.rt_eq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"warm.example"), (b":path", b"/api"), (b"x-warm", b"yes"), (b"x-fresh", b"brand-new")], true);
        let mut qp2 = QpackPair::new(4096, true, 16);
        qp2.rt(&req4(b"OPTIONS", b"a.b", b"/"), true);
        let mut cfg = marbhttp_header_secure::SecureConfig::new();
        cfg.max_value = 6;
        assert_eq!(validate_h3_request(&qp2.sc, &cfg), Err(H3Error::HeaderSecurity(marbhttp_header_secure::SecureError::TooLarge)));
    }
}

mod qpack_security {

    use crate::common::{cli_cfg, drv_tr, feed_bidi, feed_bidi_ok, mk_hdrs_raw, req5, setting, srv_cfg};
    use crate::qpack_pair::{exchange_ctrl, hdrs_eq, QpackPair};
    use marbhttp_h3::*;
    use marbhttp_header_secure::{SecureConfig, SliceSink};
    fn qp_seed(cap: usize, huff: bool, max_blocked: u64, seed: u64) -> QpackPair {
        QpackPair { enc: QpackEncoder::with_seed(cap, huff, seed), dec: QpackDecoder::with_seed(cap, max_blocked, seed), es: Vec::new(), sc: QpackScratch::new() }
    }
    fn qp_dyn(cap: usize, max_blocked: u64) -> QpackPair {
        let mut qp = QpackPair::new(cap, true, max_blocked);
        qp.enc.set_max_blocked_streams(max_blocked);
        qp.enc.set_max_table_capacity(cap, Some(&mut qp.es));
        qp.sync_es();
        qp
    }
    fn enc_einst(inst: QpackEncoderInstruction) -> Vec<u8> {
        let mut out = Vec::new();
        encode_encoder_instruction(&inst, false, &mut out);
        out
    }
    fn rt_header_map(qp: &mut QpackPair, hm: &marbhttp_header_secure::HeaderMap, use_es: bool, max_len: usize) {
        let mut fs = Vec::new();
        qp.enc.encode_header_map(hm, &mut fs, use_es.then_some(&mut qp.es));
        if use_es {
            qp.sync_es();
        }
        qp.dec.decode_field_section(&fs, &mut qp.sc, max_len).unwrap();
    }
    fn encode_lit_static_name(out: &mut Vec<u8>, static_idx: usize, val: &[u8]) {
        if static_idx < 15 {
            out.push(0x50 | (static_idx as u8));
        } else {
            out.push(0x5f);
            out.push((static_idx - 15) as u8);
        }
        assert!(val.len() < 127);
        out.push(val.len() as u8);
        out.extend_from_slice(val);
    }
    fn encode_lit_literal_name(out: &mut Vec<u8>, name: &[u8], val: &[u8]) {
        assert!(name.len() < 127 && val.len() < 127);
        if name.len() < 7 {
            out.push(0x20 | (name.len() as u8));
        } else {
            out.push(0x27);
            out.push((name.len() - 7) as u8);
        }
        out.extend_from_slice(name);
        out.push(val.len() as u8);
        out.extend_from_slice(val);
    }
    fn seed_dynamic_entry(enc_table_cap: usize, name: &[u8], val: &[u8]) -> Vec<u8> {
        let (mut enc, mut inst, mut dummy_fs) = (crate::common::qenc(enc_table_cap, false), Vec::new(), Vec::new());
        enc.set_max_table_capacity(enc_table_cap, Some(&mut inst));
        enc.set_max_blocked_streams(16);
        enc.encode_field_section_for_stream(0, &[(name, val)], &mut dummy_fs, Some(&mut inst));
        inst
    }
    fn ric2_req(method: Option<(bool, &[u8])>, scheme: Option<(bool, &[u8])>, auth: &[u8]) -> Vec<u8> {
        let mut fs = vec![0x02, 0x00];
        match method {
            Some((true, m)) => encode_lit_static_name(&mut fs, 15, m),
            Some((false, m)) => encode_lit_literal_name(&mut fs, b":method", m),
            None => fs.push(0xc0 | 17),
        }
        match scheme {
            Some((true, s)) => encode_lit_static_name(&mut fs, 22, s),
            Some((false, s)) => encode_lit_literal_name(&mut fs, b":scheme", s),
            None => fs.push(0xc0 | 23),
        }
        encode_lit_static_name(&mut fs, 0, auth);
        fs.push(0xc0 | 1);
        fs.push(0x80);
        fs
    }

    fn dyn_srv(inst: &[u8]) -> H3Connection {
        let mut s = srv_cfg(crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16));
        s.feed_qpack_encoder_stream(inst).unwrap();
        s
    }

    #[test]
    fn qpack_ric_nonzero_rejects_crlf_in_literal_method_and_scheme() {
        let inst = seed_dynamic_entry(4096, b"x-seed", b"1");
        for (i, fs) in [
            ric2_req(Some((true, b"GET\r\nX-Injected: 1")), None, b"sec.example"),
            ric2_req(None, Some((true, b"https\r\nX-Injected: 1")), b"sec.example"),
            ric2_req(Some((false, b"POST\r\nX-Bad: 1")), None, b"sec.example"),
            ric2_req(None, Some((false, b"http\r\nX-Bad: 1")), b"sec.example"),
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(dyn_srv(&inst).feed_request_frame((i as u64) * 4, &mk_hdrs_raw(fs), true), Err(H3Error::InvalidHeaderValue), "case {i}");
        }
    }

    #[test]
    fn qpack_ric_nonzero_rejects_literal_connect_with_scheme_and_path() {
        let inst = seed_dynamic_entry(4096, b"x-seed", b"1");
        for (i, fs) in [ric2_req(Some((true, b"CONNECT")), None, b"proxy.example:443"), ric2_req(Some((false, b"CONNECT")), None, b"proxy.example:443")].iter().enumerate() {
            assert_eq!(dyn_srv(&inst).feed_request_frame(0, &mk_hdrs_raw(fs), false), Err(H3Error::InvalidPseudoHeader), "case {i}");
        }
    }

    #[test]
    fn qpack_ric_nonzero_enforces_head_framing_for_literal_head() {
        let inst = seed_dynamic_entry(4096, b"x-seed", b"1");
        for (i, fs) in [ric2_req(Some((true, b"HEAD")), None, b"head.example"), ric2_req(Some((false, b"HEAD")), None, b"head.example")].iter().enumerate() {
            let ((mut drv, mut tr), frame) = (drv_tr(dyn_srv(&inst)), mk_hdrs_raw(fs));
            feed_bidi_ok(&mut drv, &mut tr, 0, &frame, true).unwrap();
            drv.send_response(&mut tr, 0, &[(b":status", b"200"), (b"content-length", b"4096")], None, true).unwrap();
            feed_bidi_ok(&mut drv, &mut tr, 4, &frame, true).unwrap();
            assert_eq!(drv.send_response(&mut tr, 4, &[(b":status", b"200"), (b"content-length", b"5")], Some(b"hello"), true), Err(H3Error::ContentLengthMismatch), "case {i}");
        }
    }

    #[test]
    fn qpack_indexed_dynamic_pseudo_headers_succeed_and_preserve_is_head() {
        let (mut enc, mut inst) = (crate::common::qenc(4096, false), Vec::new());
        enc.set_max_table_capacity(4096, Some(&mut inst));
        inst.extend_from_slice(&[0xc0 | 15, 4]);
        inst.extend_from_slice(b"HEAD");
        inst.extend_from_slice(&[0xc0 | 22, 5]);
        inst.extend_from_slice(b"https");
        let mut fs = vec![0x03, 0x00, 0x81, 0x80];
        encode_lit_static_name(&mut fs, 0, b"dyn-head.example");
        fs.push(0xc0 | 1);
        let (mut drv, mut tr) = drv_tr(srv_cfg(crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16)));
        drv.connection_mut().feed_qpack_encoder_stream(&inst).unwrap();
        let (frame, mut saw_head) = (mk_hdrs_raw(&fs), false);
        feed_bidi(&mut drv, &mut tr, 0, &frame, true, |ev, c| {
            if let H3Event::RequestHeaders { stream_id: 0, head, .. } = ev {
                let sc = c.header_scratch();
                assert_eq!((head.method(sc), head.scheme(sc)), (b"HEAD".as_slice(), Some(b"https".as_slice())));
                saw_head = true;
            }
        })
        .unwrap();
        assert!(saw_head);
        drv.send_response(&mut tr, 0, &[(b":status", b"200"), (b"content-length", b"2048")], None, true).unwrap();
        feed_bidi_ok(&mut drv, &mut tr, 4, &frame, true).unwrap();
        assert_eq!(drv.send_response(&mut tr, 4, &[(b":status", b"200"), (b"content-length", b"4")], Some(b"body"), true), Err(H3Error::ContentLengthMismatch));
    }

    #[test]
    fn qpack_cache_detects_single_byte_diff_beyond_byte_40() {
        let (val_a, val_b) = (b"0123456789abcdef0123456789abcdef01234567_A_middle_bytes_end_1234", b"0123456789abcdef0123456789abcdef01234567_B_middle_bytes_end_1234");
        assert_eq!((val_a.len(), val_b.len(), &val_a[..41], &val_a[42..]), (64, 64, &val_b[..41], &val_b[42..]));
        let hdrs_a = crate::common::req5(b"GET", b"longval.example", b"/long", b"x-long-value", val_a);
        let hdrs_b = crate::common::req5(b"GET", b"longval.example", b"/long", b"x-long-value", val_b);
        for cap in [0usize, 4096] {
            let mut qp = QpackPair::new(cap, true, 4);
            let mut out_a = Vec::new();
            for _ in 0..3 {
                out_a = qp.rt_eq(&hdrs_a, cap > 0).0;
            }
            let (out_b, _) = qp.rt_eq(&hdrs_b, cap > 0);
            assert_ne!(out_a, out_b);
        }
    }

    #[test]
    fn qpack_decode_inline_spill_preserves_validation_provenance() {
        let mut qp = QpackPair::new(0, true, 0);
        let vals: Vec<String> = (0..20usize).map(|i| format!("value-padding-to-exceed-512-byte-inline-buffer-{i:04}")).collect();
        let mut hdrs: Vec<(&[u8], &[u8])> = vec![(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"spill.example"), (b":path", b"/spill-test")];
        hdrs.extend(vals.iter().map(|v| (b"x-custom-spill".as_slice(), v.as_bytes())));
        qp.rt(&hdrs, false);
        assert_eq!((qp.sc.len(), validate_h3_request(&qp.sc, &SecureConfig::new()).unwrap().header_count), (hdrs.len(), hdrs.len()));
        for (extra, exp) in [((b"connection".as_slice(), b"keep-alive".as_slice()), H3Error::ForbiddenHeader), ((b"x-bad-val", b"ok\r\nevil: 1"), H3Error::InvalidHeaderValue)] {
            let mut bad = hdrs.clone();
            bad.push(extra);
            qp.rt(&bad, false);
            assert_eq!(validate_h3_request(&qp.sc, &SecureConfig::new()), Err(exp));
        }
        // Direct coverage for QpackDecoder::max_blocked_streams and QpackEncoder::max_blocked_streams.
        let mut enc_b = crate::common::qenc(4096, true);
        assert_eq!((crate::common::qdec(4096, 17).max_blocked_streams(), enc_b.max_blocked_streams()), (17, u64::MAX));
        enc_b.set_max_blocked_streams(23);
        assert_eq!(enc_b.max_blocked_streams(), 23);
    }

    #[test]
    fn qpack_single_pass_encoder_transactional_rollback_and_post_base_roundtrip() {
        let (mut qp, mut tiny, mut fs) = (QpackPair::new(4096, true, 8), [0u8; 4], Vec::new());
        let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"singlepass.example"), (b":path", b"/v1/items/42"), (b"x-alpha", b"first-value"), (b"x-beta", b"second-value")];
        assert_eq!(qp.enc.encode_field_section_for_stream_into(0, hdrs, &mut SliceSink::new(&mut tiny), Some(&mut qp.es)), Err(H3Error::BufferTooSmall));
        assert!(qp.es.is_empty() && qp.enc.dynamic_table().insert_count() == 0 && qp.enc.unacked_section_count() == 0);
        qp.enc.encode_field_section_for_stream_into(0, hdrs, &mut fs, Some(&mut qp.es)).unwrap();
        assert!(!qp.es.is_empty() && qp.enc.dynamic_table().insert_count() > 0 && qp.enc.unacked_section_count() == 1);
        qp.sync_es();
        assert_eq!(qp.dec.decode_field_section(&fs, &mut qp.sc, 65_536).unwrap(), qp.enc.dynamic_table().insert_count());
        hdrs_eq(&qp.sc, hdrs);
    }

    #[test]
    fn qpack_public_api_coverage_and_heap_muts_overflow() {
        let mut buf = Vec::new();
        encode_prefixed_int(10, 5, 0x00, &mut buf);
        assert_eq!(decode_prefixed_int(&buf, 5), Ok((10, 1)));
        buf.clear();
        encode_prefixed_int(1337, 5, 0x00, &mut buf);
        assert_eq!(decode_prefixed_int(&buf, 5), Ok((1337, 3)));
        assert_eq!((decode_prefixed_int(&[], 5), decode_prefixed_int(&[0x1f, 0x80], 5)), (Err(H3Error::Incomplete), Err(H3Error::Incomplete)));
        assert_eq!(decode_prefixed_int(&[0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f], 5), Err(H3Error::QpackIntegerOverflow));
        assert_eq!((decode_prefixed_int(&[0x00], 0), decode_prefixed_int(&[0x00], 9)), (Err(H3Error::QpackIntegerOverflow), Err(H3Error::QpackIntegerOverflow)));

        let mut tbl = QpackDynamicTable::new(4096);
        for (k, v) in [(b"x-one".as_slice(), b"1".as_slice()), (b"x-two", b"2"), (b"x-three", b"3")] {
            tbl.insert(k, v).unwrap();
        }
        assert_eq!(
            (tbl.get_encoder_relative(0), tbl.get_encoder_relative(1), tbl.get_encoder_relative(2), tbl.get_encoder_relative(3)),
            (Some((b"x-three".as_slice(), b"3".as_slice())), Some((b"x-two".as_slice(), b"2".as_slice())), Some((b"x-one".as_slice(), b"1".as_slice())), None)
        );
        assert_eq!((tbl.get_post_base(1, 0, 3), tbl.get_post_base(1, 1, 3), tbl.get_post_base(1, 2, 3)), (Some((b"x-two".as_slice(), b"2".as_slice())), Some((b"x-three".as_slice(), b"3".as_slice())), None));

        let (mut enc, mut dec, mut fs, mut es, mut sc) = (crate::common::qenc(1024, true), crate::common::qdec(4096, 8), Vec::new(), Vec::new(), QpackScratch::new());
        assert!(enc.max_tracked_sections() > 0 && dec.max_blocked_bytes() > 0 && dec.blocked_bytes() == 0);
        enc.set_max_tracked_sections(64);
        enc.set_peer_max_table_capacity(4096);
        assert_eq!((enc.max_tracked_sections(), enc.peer_max_table_capacity()), (64, 4096));
        let mode_hdrs: &[(&[u8], &[u8], IndexingMode)] = &[
            (b":method", b"GET", IndexingMode::Indexed),
            (b":scheme", b"https", IndexingMode::Indexed),
            (b":authority", b"modes.example", IndexingMode::Indexed),
            (b":path", b"/secret", IndexingMode::WithoutIndexing),
            (b"authorization", b"Bearer s3cr3t", IndexingMode::NeverIndexed),
            (b"x-dyn-mode", b"cached-value", IndexingMode::Indexed),
        ];
        enc.encode_field_section_for_stream_with_modes(0, mode_hdrs, &mut fs, Some(&mut es));
        assert!(!es.is_empty() && enc.unacked_section_count() == 1 && (0..enc.dynamic_table().insert_count()).all(|i| enc.dynamic_table().get_absolute(i).unwrap().0 != b"authorization"));
        assert!(matches!(dec.decode_field_section_or_block(0, &fs, &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { .. }));
        assert!(dec.blocked_bytes() > 0 && dec.blocked_bytes() <= fs.len());
        dec.feed_encoder_stream(&es).unwrap();
        let (sid, decoded_ric) = dec.pop_unblocked(&mut sc).unwrap().unwrap();
        assert!(sid == 0 && decoded_ric > 0 && dec.blocked_bytes() == 0 && sc.len() == mode_hdrs.len());
        let ((vn, vv), prov) = (sc.static_masks(), sc.validation_provenance());
        assert!(vn != 0 && (vn, vv) == (prov.valid_name, prov.valid_value));

        let mut static_fs = Vec::new();
        crate::common::qenc(0, false).encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"accept-encoding", b"gzip, deflate, br")], &mut static_fs, None);
        dec.decode_field_section(&static_fs, &mut sc, 65_536).unwrap();
        let ((svn, svv), sprov) = (sc.static_masks(), sc.validation_provenance());
        assert!(svn != 0 && (svn, svv) == (sprov.valid_name, sprov.valid_value) && sprov.non_forbidden == svn);

        let mut qp_big = QpackPair::new(16_384, true, 8);
        let (mut tiny, mut fs2) = ([0u8; 8], Vec::new());
        let owned: Vec<(String, String)> = (0..24usize).map(|i| (format!("x-overflow-hdr-{i:02}"), format!("overflow-val-{i:02}-payload"))).collect();
        let mut hdrs_24: Vec<(&[u8], &[u8])> = vec![(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"heapmuts.example"), (b":path", b"/24")];
        hdrs_24.extend(owned.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())));
        assert_eq!(qp_big.enc.encode_field_section_for_stream_into(0, &hdrs_24, &mut SliceSink::new(&mut tiny), Some(&mut qp_big.es)), Err(H3Error::BufferTooSmall));
        assert!(qp_big.enc.dynamic_table().insert_count() == 0 && qp_big.es.is_empty());
        qp_big.enc.encode_field_section_for_stream_into(0, &hdrs_24, &mut fs2, Some(&mut qp_big.es)).unwrap();
        assert!(qp_big.enc.dynamic_table().insert_count() > 16);
        qp_big.sync_es();
        qp_big.dec.decode_field_section(&fs2, &mut qp_big.sc, 65_536).unwrap();
        hdrs_eq(&qp_big.sc, &hdrs_24);
    }

    #[test]
    fn audit_over16_mixed_fast_decode_capsule_flag_and_cap_shrink() {
        let mut qp = QpackPair::new(8192, true, 8);
        let owned: Vec<(String, String)> = (0..28usize).map(|i| (format!("x-hdr-{i:02}"), format!("val-{i:02}"))).collect();
        let mut hdrs: Vec<(&[u8], &[u8])> = vec![(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"over16.example"), (b":path", b"/many")];
        hdrs.extend(owned.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())));
        qp.rt(&hdrs, true);
        assert_eq!((qp.sc.len(), validate_h3_request(&qp.sc, &SecureConfig::new()).unwrap().header_count), (32, 32));
        let mut cap_hdrs = hdrs[..20].to_vec();
        cap_hdrs.push((b"capsule-protocol", b"?1"));
        let mut fs0 = Vec::new();
        crate::common::qenc(0, true).encode_field_section(&cap_hdrs, &mut fs0, None);
        for _ in 0..3 {
            qp.dec.decode_field_section(&fs0, &mut qp.sc, 65_536).unwrap();
            assert!(qp.sc.iter().any(|(k, v)| k == b"capsule-protocol" && v == b"?1") && validate_h3_request(&qp.sc, &SecureConfig::new()).unwrap().header_count == 21);
        }
        let mut qp_sh = QpackPair::new(4096, true, 0);
        qp_sh.enc.encode_field_section(&[(b":method", b"GET"), (b"x-seed", b"1")], &mut Vec::new(), Some(&mut qp_sh.es));
        qp_sh.es.clear();
        qp_sh.enc.set_max_table_capacity(0, None);
        qp_sh.enc.encode_field_section(&[(b":method", b"GET")], &mut Vec::new(), Some(&mut qp_sh.es));
        assert!(!qp_sh.es.is_empty());
        qp_sh.sync_es();
        assert_eq!(qp_sh.dec.dynamic_table().capacity(), 0);
    }

    #[test]
    fn qpack_literal_name_caches_and_inline_section_ack_fast_path() {
        for use_huff in [true, false] {
            let mut qp = QpackPair::new(0, use_huff, 0);
            for i in 0..8u32 {
                let (v1, v2) = (format!("req-id-{i:04}"), format!("trace-{i:04}-xyz"));
                let hdrs = [
                    (b":method".as_slice(), b"GET".as_slice(), IndexingMode::default()),
                    (b":scheme", b"https", IndexingMode::default()),
                    (b":authority", b"cache.example", IndexingMode::default()),
                    (b":path", b"/items", IndexingMode::default()),
                    (b"x-request-id", v1.as_bytes(), IndexingMode::default()),
                    (b"x-trace-token", v2.as_bytes(), IndexingMode::NeverIndexed),
                    (b"capsule-protocol", b"?1", IndexingMode::default()),
                ];
                let mut wire = Vec::new();
                qp.enc.encode_field_section_with_modes(&hdrs, &mut wire, None);
                assert!(wire.iter().any(|&b| (b & 0xf0) == 0x30), "expected N=1 literal-name representation");
                qp.dec.decode_field_section(&wire, &mut qp.sc, 65_536).unwrap();
                let got: Vec<(&[u8], &[u8])> = qp.sc.iter().collect();
                assert_eq!(
                    (got.len(), got[4], got[5], got[6]),
                    (hdrs.len(), (b"x-request-id".as_slice(), v1.as_bytes()), (b"x-trace-token".as_slice(), v2.as_bytes()), (b"capsule-protocol".as_slice(), b"?1".as_slice()))
                );
            }
        }

        let (mut enc, mut fs, mut es) = (crate::common::qenc(4096, true), Vec::new(), Vec::new());
        enc.set_max_blocked_streams(16);
        let mut send = |enc: &mut QpackEncoder, sid, k: &[u8], v: &[u8]| {
            fs.clear();
            enc.encode_field_section_for_stream(sid, &[(k, v)], &mut fs, Some(&mut es));
        };
        send(&mut enc, 4, b"x-inline-a", b"val-a");
        assert_eq!((enc.unacked_section_count(), enc.known_received_count()), (1, 0));
        assert_eq!(enc.feed_decoder_stream(&[0x80 | 4]).unwrap(), 1);
        assert_eq!((enc.unacked_section_count(), enc.known_received_count(), enc.potentially_blocked_stream_count()), (0, 1, 0));
        send(&mut enc, 8, b"x-inline-b", b"val-b");
        send(&mut enc, 12, b"x-inline-c", b"val-c");
        assert_eq!(enc.unacked_section_count(), 2);
        assert_eq!(enc.feed_decoder_stream(&[0x80 | 8, 0x80 | 12]).unwrap(), 2);
        assert_eq!((enc.unacked_section_count(), enc.known_received_count(), enc.potentially_blocked_stream_count()), (0, 3, 0));
        assert_eq!(enc.feed_decoder_stream(&[0x80 | 4]), Err(H3Error::QpackDecoderStreamError));
    }

    #[test]
    fn sim_evict_accounts_for_uncommitted_same_batch_dynamic_entries() {
        let mut qp = QpackPair::new(128, false, 16);
        qp.rt(&[(b"x-seed-key", b"0123456789012345678901")], true);
        assert_eq!(qp.enc.dynamic_table().size(), 64);
        qp.rt_eq(&[(b"x-u1", b"val1"), (b"x-full", &[b'v'; 90])], true);
    }

    const API_POST_HDRS: [(&[u8], &[u8]); 8] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"api.example.com"),
        (b":path", b"/v1/users/profile?include=roles&lang=en"),
        (b"content-type", b"application/json"),
        (b"content-length", b"64"),
        (b"user-agent", b"marbhttp-h3-test/0.1"),
        (b"accept", b"application/json"),
    ];

    #[test]
    fn repeated_section_inline_ref_tracking_and_static_full_section_cache_admission() {
        let mut req = [(&[][..], &[][..]); 9];
        req[..8].copy_from_slice(&API_POST_HDRS);
        req[8] = (b"x-request-id", b"req-0192837465abcdef");
        let mut qp = QpackPair::new(0, true, 0);
        let (first_wire, _) = qp.rt_eq(&req, false);
        for _ in 0..6 {
            assert_eq!(qp.rt_eq(&req, false).0, first_wire);
        }

        let (mut enc, mut fs, mut es) = (crate::common::qenc(4096, true), Vec::new(), Vec::new());
        enc.set_max_blocked_streams(16);
        let mut enc_s = |enc: &mut QpackEncoder, sid| {
            fs.clear();
            es.clear();
            enc.encode_field_section_for_stream(sid, &req, &mut fs, Some(&mut es));
        };
        enc_s(&mut enc, 0);
        assert_eq!(enc.unacked_section_count(), 1);
        for _ in 0..3 {
            enc_s(&mut enc, 0);
            assert_eq!(enc.unacked_section_count(), 2);
            assert_eq!(enc.feed_decoder_stream(&[0x80]).unwrap(), 1);
            assert_eq!(enc.unacked_section_count(), 1);
        }
        for _ in 0..2 {
            enc_s(&mut enc, 0);
        }
        assert_eq!(enc.unacked_section_count(), 3);
        enc_s(&mut enc, 4);
        assert_eq!(enc.unacked_section_count(), 4);
        assert_eq!(enc.feed_decoder_stream(&[0x80, 0x80, 0x80, 0x84]).unwrap(), 4);
        assert_eq!((enc.unacked_section_count(), enc.potentially_blocked_stream_count()), (0, 0));

        for _ in 0..2 {
            enc_s(&mut enc, 8);
        }
        assert_eq!(enc.unacked_section_count(), 2);
        enc.apply_decoder_instruction(QpackDecoderInstruction::StreamCancellation(8)).unwrap();
        assert_eq!((enc.unacked_section_count(), enc.potentially_blocked_stream_count()), (0, 0));

        let mut qp2 = QpackPair::new(4096, true, 4);
        qp2.rt(&req, true);
        let mut emit_cap = |cap| {
            let mut b = Vec::new();
            qp2.dec.emit_insert_count_increment_into(&mut marbhttp_header_secure::BoundedVecSink::new(&mut b, cap)).map(|n| (n, b))
        };
        assert_eq!(emit_cap(0), Err(H3Error::BufferTooSmall));
        let (inc, out_buf) = emit_cap(16).unwrap();
        assert!(inc > 0 && !out_buf.is_empty());
        assert_eq!(emit_cap(16).unwrap().0, 0);
    }

    #[test]
    fn seeded_qpack_hash_middle_bytes_and_varied_steady_state() {
        for seed in [1u64, 0x1234_5678_9abc_def0, 0xfedc_ba98_7654_3210] {
            let mut tbl = QpackDynamicTable::with_seed(16_384, seed);
            let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            for i in 0u16..24 {
                let mut short_v = *b"prefix-0000-suffix";
                (short_v[7], short_v[8], short_v[9]) = (b'a' + (i % 26) as u8, b'0' + (i / 10) as u8, b'0' + (i % 10) as u8);
                entries.push((b"x-middle-short".to_vec(), short_v.to_vec()));
                let mut long_v = vec![b'A'; 96];
                (long_v[40], long_v[41], long_v[42], long_v[55]) = (b'a' + (i % 26) as u8, b'0' + (i / 10) as u8, b'0' + (i % 10) as u8, b'z' - (i % 26) as u8);
                entries.push((b"x-middle-long".to_vec(), long_v));
            }
            for (n, v) in &entries {
                tbl.insert(n, v).unwrap();
            }
            for (idx, (n, v)) in entries.iter().enumerate() {
                assert_eq!(tbl.find(n, v), Some((idx as u64, true)), "seed={seed:#x} idx={idx}");
            }
        }

        let rids: Vec<String> = (0..64).map(|i| format!("req-0192837465ab-{i:04x}")).collect();
        let (mut enc, mut out, mut es) = (crate::common::qenc(4096, true), Vec::new(), Vec::new());
        enc.encode_field_section_for_stream(0, &API_POST_HDRS, &mut out, Some(&mut es));
        if out.first().is_some_and(|&b| b != 0) {
            enc.feed_decoder_stream(&[0x80]).unwrap();
        }
        let mut hdrs = [(&[][..], &[][..]); 9];
        hdrs[..8].copy_from_slice(&API_POST_HDRS);
        let mut send_iter = |iter: usize| -> bool {
            hdrs[8] = (b"x-request-id", rids[iter & 63].as_bytes());
            out.clear();
            es.clear();
            enc.encode_field_section_for_stream(0, &hdrs, &mut out, Some(&mut es));
            if out.first().is_some_and(|&b| b != 0) {
                enc.feed_decoder_stream(&[0x80]).unwrap();
            }
            !es.is_empty()
        };
        for iter in 0..512usize {
            let _ = send_iter(iter);
        }
        assert_eq!((0..128usize).filter(|&i| send_iter(i)).count(), 0, "varied dynamic encoder must reach steady state without thrashing");
    }

    #[test]
    fn qpack_multi_slot_alternating_dyn_cache_and_invalidation() {
        let mut qp = qp_seed(4096, true, 0, 0x5151);
        let routes = [
            req5(b"GET", b"a.example.com", b"/r0", b"x-route", b"zero"),
            req5(b"POST", b"b.example.com", b"/r1", b"x-route", b"one"),
            req5(b"PUT", b"c.example.com", b"/r2", b"x-route", b"two"),
            req5(b"DELETE", b"d.example.com", b"/r3", b"x-route", b"three"),
        ];
        for _ in 0..3 {
            for hdrs in &routes {
                qp.rt(hdrs, true);
            }
        }
        for round in 0..16 {
            qp.rt_eq(&routes[round % 4], false);
        }
        qp.rt_eq(&req5(b"GET", b"e.example.com", b"/mut", b"x-mutated", b"yes-new-entry"), true);
    }

    #[test]
    fn qpack_mid_block_varied_path_template_lit_and_dyn_and_invalid_rejection() {
        let sec_cfg = SecureConfig::default();
        fn mk_mid(path: &[u8]) -> [(&[u8], &[u8]); 7] {
            [
                (b":method".as_slice(), b"GET".as_slice()),
                (b":scheme", b"https"),
                (b":authority", b"api.example.com"),
                (b":path", path),
                (b"user-agent", b"mid-block-test/1.0"),
                (b"accept", b"application/json"),
                (b"cache-control", b"no-cache"),
            ]
        }
        for cap in [0usize, 4096usize] {
            let mut qp = qp_seed(cap, true, 0, 0x7777);
            for i in 0..20usize {
                let path = format!("/v2/items/{i:04}/details");
                qp.rt_eq(&mk_mid(path.as_bytes()), cap > 0);
                assert_eq!(marbhttp_h3::validate_h3_request(&qp.sc, &sec_cfg).unwrap().path(&qp.sc), Some(path.as_bytes()));
            }
            qp.rt(&mk_mid(b"/bad\r\npath"), false);
            assert_eq!(marbhttp_h3::validate_h3_request(&qp.sc, &sec_cfg), Err(H3Error::HeaderSecurity(marbhttp_header_secure::SecureError::MalformedRequestTarget)));
        }
    }

    #[test]
    fn qpack_long_literal_values_cache_roundtrip() {
        let mut qp = qp_seed(0, true, 0, 0x9999);
        let (v100, v192, v240) = ("a".repeat(100), "b".repeat(192), "c".repeat(240));
        let hdrs: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"content-security-policy", v100.as_bytes()), (b"x-long-192", v192.as_bytes()), (b"x-long-240", v240.as_bytes())];
        for _ in 0..8 {
            qp.rt_eq(hdrs, false);
        }
    }

    #[test]
    fn qpack_val_wire_cache_and_deferred_inline_refcount_roundtrip() {
        for (cap, huff) in [(0usize, true), (0, false), (4096, true), (4096, false)] {
            let (mut qp, mut wire) = (qp_seed(cap, huff, 4, 0x51d0), Vec::new());
            if cap > 0 {
                qp.enc.set_max_blocked_streams(4);
            }
            for i in 0..140usize {
                let req_id = if i == 135 { "x".repeat(64) } else { format!("req-{:04x}", i % 64) };
                let hdrs = req5(b"GET", b"cache.example.com", b"/v1/items", b"x-request-id", req_id.as_bytes());
                wire.clear();
                qp.enc.encode_field_section_for_stream((i as u64) * 4, &hdrs, &mut wire, (cap > 0).then_some(&mut qp.es));
                qp.sync_es();
                qp.dec.decode_field_section(&wire, &mut qp.sc, 65_536).unwrap();
                hdrs_eq(&qp.sc, &hdrs);
                if wire.first().is_some_and(|&b| b != 0) {
                    qp.enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck((i as u64) * 4)).unwrap();
                }
            }
            assert_eq!(qp.enc.unacked_section_count(), 0);
        }
        let (mut enc, mut es, mut wire) = (QpackEncoder::with_seed(4096, true, 0x51d1), Vec::new(), Vec::new());
        enc.set_max_blocked_streams(8);
        let hdrs = req5(b"GET", b"ref.example.com", b"/a", b"x-ref", b"v1");
        enc.encode_field_section_for_stream(0, &hdrs, &mut wire, Some(&mut es));
        enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(0)).unwrap();
        assert_eq!(enc.unacked_section_count(), 0);
        for _ in 0..3 {
            wire.clear();
            enc.encode_field_section_for_stream(4, &hdrs, &mut wire, None);
        }
        assert_eq!(enc.unacked_section_count(), 3);
        enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(4)).unwrap();
        assert_eq!(enc.unacked_section_count(), 2);
        wire.clear();
        enc.encode_field_section_for_stream(8, &hdrs, &mut wire, None);
        assert_eq!(enc.unacked_section_count(), 3);
        enc.apply_decoder_instruction(QpackDecoderInstruction::StreamCancellation(4)).unwrap();
        assert_eq!(enc.unacked_section_count(), 1);
        enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(8)).unwrap();
        assert_eq!(enc.unacked_section_count(), 0);
    }

    #[test]
    fn p0_provenance_lane_overflow_17_to_24_headers_all_fast_paths() {
        let sec_cfg = SecureConfig::default();
        let mk_base = |total: usize, var_idx: usize, var_val: &str, bad_at: Option<(usize, &str, &str)>, path_val: &str| -> Vec<(String, String)> {
            let mut h: Vec<(String, String)> = vec![(":method".into(), "GET".into()), (":scheme".into(), "https".into()), (":authority".into(), "prov.example".into()), (":path".into(), path_val.into())];
            h.extend((4..total).map(|i| (format!("x-hdr-{i:02}"), format!("val-{i:02}"))));
            if var_idx < total {
                h[var_idx].1 = var_val.into();
            }
            if let Some((idx, n, v)) = bad_at {
                h[idx] = (n.into(), v.into());
            }
            h
        };
        let rt_owned = |qp: &mut QpackPair, is_dyn: bool, hdrs: &[(String, String)]| {
            let refs: Vec<(&[u8], &[u8])> = hdrs.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
            qp.rt(&refs, is_dyn);
        };
        for path_kind in 0..5usize {
            let (is_dyn, is_tpl) = (matches!(path_kind, 2 | 3), matches!(path_kind, 1 | 3));
            let cap = if is_dyn { 4096 } else { 0 };
            for total in [17usize, 18, 20, 24] {
                let mut qp = qp_seed(cap, true, 16, 0x7700 + path_kind as u64);
                if is_dyn {
                    qp.enc.set_max_blocked_streams(16);
                }
                for w in 0..if is_tpl { 3 } else { 2 } {
                    let var_val = if is_tpl { format!("v-{w}") } else { "val-16".into() };
                    rt_owned(&mut qp, is_dyn, &mk_base(total, 16, &var_val, None, "/ok"));
                    assert_eq!((qp.sc.len(), validate_h3_request(&qp.sc, &sec_cfg).expect("valid 17..=24 header block must validate").header_count), (total, total));
                }
                for &(fname, fval) in &[("transfer-encoding", "chunked"), ("connection", "keep-alive"), ("upgrade", "websocket"), ("te", "chunked")] {
                    let idx = if total > 18 { total - 1 } else { 16 };
                    rt_owned(&mut qp, is_dyn, &mk_base(total, 16, "v-bad", Some((idx, fname, fval)), "/ok"));
                    assert_eq!(qp.sc.len(), total);
                    assert_eq!(validate_h3_request(&qp.sc, &sec_cfg), Err(H3Error::ForbiddenHeader), "path={path_kind} total={total} idx={idx} forbidden header {fname} must be rejected");
                }
                for &bad_val in &["ok\r\nevil: 1", "ok\0evil"] {
                    let idx = total - 1;
                    rt_owned(&mut qp, is_dyn, &mk_base(total, 16, "v-bad", Some((idx, "x-evil", bad_val)), "/ok"));
                    assert_eq!(validate_h3_request(&qp.sc, &sec_cfg), Err(H3Error::InvalidHeaderValue), "path={path_kind} total={total} idx={idx} CRLF/NUL value must be rejected");
                }
                for &(bad_path, exp_err) in &[
                    ("//evil", H3Error::HeaderSecurity(marbhttp_header_secure::SecureError::MalformedRequestTarget)),
                    ("/bad\r\n", H3Error::HeaderSecurity(marbhttp_header_secure::SecureError::MalformedRequestTarget)),
                    ("", H3Error::InvalidPseudoHeader),
                ] {
                    rt_owned(&mut qp, is_dyn, &mk_base(total, 16, "v-badpath", None, bad_path));
                    assert_eq!(validate_h3_request(&qp.sc, &sec_cfg), Err(exp_err), "path={path_kind} total={total} malformed :path {bad_path:?} must be rejected");
                }
                let mut late_path = mk_base(total, 16, "v-late", None, "/ok");
                late_path.remove(3);
                late_path.push((":path".into(), "/late".into()));
                assert_eq!(late_path.len(), total);
                rt_owned(&mut qp, is_dyn, &late_path);
                assert_eq!(validate_h3_request(&qp.sc, &sec_cfg), Err(H3Error::InvalidPseudoHeader), "path={path_kind} total={total} :path at index 16+ must be rejected");
                if path_kind == 4 {
                    let big_val = "a".repeat(512);
                    rt_owned(&mut qp, false, &mk_base(total, 16, &big_val, Some((total - 1, "connection", "close")), "/ok"));
                    assert_eq!(validate_h3_request(&qp.sc, &sec_cfg), Err(H3Error::ForbiddenHeader));
                }
            }
        }
    }

    #[test]
    fn p1_eq_bytes_fast_cache_boundary_lengths_and_single_byte_diffs() {
        let (mut dec, mut sc) = (QpackDecoder::with_seed(0, 0, 0x8811), QpackScratch::new());
        for &target_len in &[2usize, 7, 8, 15, 16, 31, 32, 33, 63, 64, 65, 112, 128, 129, 168, 192, 193, 256, 258] {
            let mut wire = Vec::with_capacity(target_len);
            wire.extend_from_slice(&[0x00, 0x00]);
            if target_len > 2 {
                let val_len = if target_len <= 130 { target_len - 4 } else { target_len - 5 };
                wire.push(0x50);
                encode_prefixed_int(val_len as u64, 7, 0x00, &mut wire);
                let val_start = wire.len();
                wire.resize(val_start + val_len, b'a');
                assert_eq!(wire.len(), target_len);
                for _ in 0..2 {
                    dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
                    assert_eq!(sc.get(0), Some((b":authority".as_slice(), &wire[val_start..])));
                }
                for &pos in &[val_start, val_start + val_len / 2, target_len - 1] {
                    let mut mutated = wire.clone();
                    mutated[pos] = b'z';
                    dec.decode_field_section(&mutated, &mut sc, 65_536).unwrap();
                    assert_eq!(sc.get(0), Some((b":authority".as_slice(), &mutated[val_start..])), "len={target_len} pos={pos}");
                    dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
                    assert_eq!(sc.get(0), Some((b":authority".as_slice(), &wire[val_start..])));
                }
            } else {
                dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
                assert_eq!(sc.len(), 0);
            }
        }
    }

    #[test]
    fn non_spilled_max_field_section_size_enforced() {
        let (mut qp, mut wire) = (qp_seed(0, true, 0, 0x9922), Vec::new());
        let mut run = |id: &[u8], check_tight: bool| {
            let hdrs = req5(b"GET", b"size.example", b"/item/1", b"x-req-id", id);
            wire.clear();
            qp.enc.encode_field_section(&hdrs, &mut wire, None);
            if check_tight {
                let exact: usize = hdrs.iter().map(|(n, v)| n.len() + v.len() + 32).sum();
                assert_eq!(qp.dec.decode_field_section(&wire, &mut qp.sc, exact - 1), Err(H3Error::FieldSectionTooLarge));
                assert!(qp.dec.decode_field_section(&wire, &mut qp.sc, exact).is_ok());
            } else {
                assert!(qp.dec.decode_field_section(&wire, &mut qp.sc, 65_536).is_ok());
            }
        };
        run(b"req-0001", true);
        run(b"req-0002", false);
        run(b"req-0003-longer", true);
    }

    #[test]
    fn qpack_alternating_endpoints_and_over256b_authenticated_requests_preserve_never_indexed() {
        let mut qp = qp_seed(0, true, 0, 0x4242);
        let (jwt_a, cookie_a) = (format!("Bearer {}", "eyJhbGciOiJSUzI1NiJ9.".repeat(10)), format!("session_id={}; theme=dark; pref=compact", "a1b2c3d4e5f6".repeat(8)));
        let (jwt_b, cookie_b) = (format!("Bearer {}", "eyJhbGciOiJFUzI1NiJ9.".repeat(10)), format!("session_id={}; theme=light; pref=wide", "9f8e7d6c5b4a".repeat(8)));
        fn mk_auth<'a>(m: &'a [u8], p: &'a [u8], j: &'a str, c: &'a str, t: &'a [u8]) -> [(&'a [u8], &'a [u8]); 7] {
            [(b":method".as_slice(), m), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", p), (b"authorization", j.as_bytes()), (b"cookie", c.as_bytes()), (b"x-trace-id", t)]
        }
        let reqs = [mk_auth(b"GET", b"/v1/users/profile", &jwt_a, &cookie_a, b"trace-aaaa-0001"), mk_auth(b"POST", b"/v1/orders/submit", &jwt_b, &cookie_b, b"trace-bbbb-0002")];
        let mut ref_wires = [Vec::new(), Vec::new()];
        for round in 0..6 {
            let (req, ref_wire) = (&reqs[round % 2], &mut ref_wires[round % 2]);
            let (wire, _) = qp.rt_eq(req, false);
            assert!(wire.len() > 256, "test request must exceed 256B wire size (got {})", wire.len());
            if ref_wire.is_empty() {
                *ref_wire = wire;
            } else {
                assert_eq!(&wire, ref_wire, "cached encoded wire must match round 0");
            }
            for (i, &(exp_n, _)) in req.iter().enumerate() {
                assert_eq!(qp.sc.is_never_indexed(i), exp_n == b"authorization" || exp_n == b"cookie", "round {round} header {i} never_indexed mismatch");
            }
        }
    }

    #[test]
    fn qpack_encoder_intmap_ric_buckets_large_krc_jump() {
        let (mut enc, mut enc_stream, mut fs) = (QpackEncoder::with_seed(16_384, true, 0x7777), Vec::new(), Vec::new());
        enc.set_max_blocked_streams(200);
        for i in 0u64..80 {
            let val = format!("unique-dynamic-val-{i:04}");
            fs.clear();
            enc.encode_field_section_for_stream(i * 4, &[(b"x-dyn-key", val.as_bytes())], &mut fs, Some(&mut enc_stream));
        }
        let ic = enc.dynamic_table().insert_count();
        assert!(enc.potentially_blocked_stream_count() == 80 && ic >= 80);
        enc.apply_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(70)).unwrap();
        assert_eq!(enc.potentially_blocked_stream_count(), ic - 70);
        enc.apply_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(ic - 70)).unwrap();
        assert_eq!(enc.potentially_blocked_stream_count(), 0);
    }

    #[test]
    fn qpack_uncovered_error_paths_return_specific_errors() {
        let mut enc = QpackEncoder::with_seed(4096, true, 0x1111);
        for inst in [QpackDecoderInstruction::SectionAck(0), QpackDecoderInstruction::InsertCountIncrement(0), QpackDecoderInstruction::InsertCountIncrement(1)] {
            assert_eq!(enc.apply_decoder_instruction(inst), Err(H3Error::QpackDecoderStreamError));
        }
        let mut dec = QpackDecoder::with_seed(256, 4, 0x2222);
        assert_eq!(dec.feed_encoder_stream(&enc_einst(marbhttp_h3::QpackEncoderInstruction::SetDynamicTableCapacity(512))), Err(H3Error::QpackTableCapacityExceeded));
        assert_eq!(dec.feed_encoder_stream(&enc_einst(marbhttp_h3::QpackEncoderInstruction::Duplicate(0))), Err(H3Error::QpackEncoderStreamError));
        let (mut sc, mut dec0) = (QpackScratch::new(), QpackDecoder::with_seed(0, 0, 0x3333));
        assert_eq!(dec0.decode_field_section(&[0x01, 0x00], &mut sc, 4096), Err(H3Error::QpackDecompressionFailed));
        assert_eq!(dec0.decode_field_section(&[0x00, 0x00, 0xff, 36], &mut sc, 4096), Err(H3Error::QpackDecompressionFailed));
        assert_eq!(dec0.decode_field_section(&[0x00, 0x00, 0x50, 0x81, 0x00], &mut sc, 4096), Err(H3Error::InvalidHuffman));
    }

    #[test]
    fn qpack_header_map_sensitive_never_indexed_roundtrip_and_proxy_preservation() {
        use marbhttp_header_secure::{RequestHead, ResponseHead};
        let assert_no_dyn = |conn: &H3Connection, name: &[u8]| {
            let (dt, ic) = (conn.encoder().dynamic_table(), conn.encoder().dynamic_table().insert_count());
            assert!((0..dt.len() as u64).filter_map(|i| dt.get_relative(ic, i)).all(|(n, _)| n != name), "sensitive header leaked into dynamic table");
        };
        let is_ni = |sc: &QpackScratch, name: &[u8]| sc.iter_with_flags().find(|(n, _, _)| *n == name).expect("missing header").2;

        let cfg = crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16);
        let (mut cli, mut srv) = exchange_ctrl(cfg);
        let mut req_head = RequestHead::new(b"GET", b"/vault").unwrap();
        req_head.headers_mut().append(b"x-public-tag", b"cacheable-tag-v1").unwrap();
        req_head.headers_mut().append_sensitive(b"x-custom-secret", b"super-secret-value-999").unwrap();

        let send_req = |c: &mut H3Connection, s: &mut H3Connection, sid: u64, head: &RequestHead, auth: &[u8]| {
            let (mut wire, mut enc) = (Vec::new(), Vec::new());
            c.encode_request_head(sid, head, b"https", Some(auth), &mut wire, Some(&mut enc)).unwrap();
            if !enc.is_empty() {
                s.feed_qpack_encoder_stream(&enc).unwrap();
            }
            assert_no_dyn(c, b"x-custom-secret");
            let (H3Event::RequestHeaders { .. }, _) = s.feed_request_frame(sid, &wire, true).unwrap() else { panic!("expected RequestHeaders") };
        };

        for sid in [0u64, 4u64] {
            send_req(&mut cli, &mut srv, sid, &req_head, b"api.example");
            let sc = srv.header_scratch();
            assert!(is_ni(sc, b"x-custom-secret") && !is_ni(sc, b"x-public-tag"));
            let decoded_map = sc.to_header_map().unwrap();
            let dbg = format!("{decoded_map:?}");
            assert!(!dbg.contains("super-secret-value-999") && dbg.contains("cacheable-tag-v1"));

            let (mut proxy_cli, mut upstream) = exchange_ctrl(cfg);
            let mut fwd_head = RequestHead::new(b"GET", b"/vault").unwrap();
            *fwd_head.headers_mut() = decoded_map;
            send_req(&mut proxy_cli, &mut upstream, 0, &fwd_head, b"upstream.example");
            assert!(is_ni(upstream.header_scratch(), b"x-custom-secret"));
        }

        let mut resp_head = ResponseHead::new(200).unwrap();
        resp_head.headers_mut().append_sensitive(b"x-session-key", b"resp-secret-42").unwrap();
        let (mut resp_wire, mut resp_enc) = (Vec::new(), Vec::new());
        srv.encode_response_head(0, &resp_head, &mut resp_wire, Some(&mut resp_enc)).unwrap();
        if !resp_enc.is_empty() {
            cli.feed_qpack_encoder_stream(&resp_enc).unwrap();
        }
        let (H3Event::Response { .. }, _) = cli.feed_response_frame(0, &resp_wire, true).unwrap() else { panic!("expected Response") };
        assert!(is_ni(cli.header_scratch(), b"x-session-key"));
        assert!(!format!("{:?}", cli.header_scratch().to_header_map().unwrap()).contains("resp-secret-42"));
    }

    #[test]
    fn qpack_encoder_into_sinks_and_header_map_transactional_rollback() {
        let mut qp = qp_dyn(4096, 16);
        let rt_sink = |qp: &mut QpackPair, f: &mut dyn FnMut(&mut QpackEncoder, &mut SliceSink<'_>, &mut SliceSink<'_>) -> Result<usize, H3Error>| {
            let (mut fs_b, mut es_b) = ([0u8; 256], [0u8; 256]);
            let (mut fss, mut ess) = (SliceSink::new(&mut fs_b), SliceSink::new(&mut es_b));
            assert_eq!(f(&mut qp.enc, &mut fss, &mut ess).unwrap(), fss.as_slice().len());
            if !ess.as_slice().is_empty() {
                qp.dec.feed_encoder_stream(ess.as_slice()).unwrap();
            }
            qp.dec.decode_field_section(fss.as_slice(), &mut qp.sc, 4096).unwrap();
        };
        let (hdrs, ic0) = (&[(b":method".as_slice(), b"GET".as_slice()), (b":path", b"/sinks"), (b"x-dyn-a", b"alpha-1234567890")][..], qp.enc.dynamic_table().insert_count());
        for (fs_cap, es_cap) in [(2usize, 128usize), (128, 2)] {
            let (mut fb, mut eb) = (vec![0u8; fs_cap], vec![0u8; es_cap]);
            assert_eq!(qp.enc.encode_field_section_into_sinks(hdrs, &mut SliceSink::new(&mut fb), Some(&mut SliceSink::new(&mut eb))), Err(H3Error::BufferTooSmall));
            assert_eq!(qp.enc.dynamic_table().insert_count(), ic0);
        }
        rt_sink(&mut qp, &mut |e, f, es| e.encode_field_section_into_sinks(hdrs, f, Some(es)));
        assert!(qp.sc.iter().any(|(k, v)| k == b"x-dyn-a" && v == b"alpha-1234567890"));
        let modes: &[(&[u8], &[u8], IndexingMode)] = &[(b":status", b"200", IndexingMode::Indexed), (b"x-secret", b"never-idx", IndexingMode::NeverIndexed)];
        rt_sink(&mut qp, &mut |e, f, es| e.encode_field_section_for_stream_into_sinks(4, hdrs, f, Some(es)));
        for sid in [None, Some(12u64)] {
            rt_sink(&mut qp, &mut |e, f, es| match sid {
                None => e.encode_field_section_with_modes_into_sinks(modes, f, Some(es)),
                Some(s) => e.encode_field_section_for_stream_with_modes_into_sinks(s, modes, f, Some(es)),
            });
            assert!(qp.sc.iter_with_flags().find(|(k, _, _)| *k == b"x-secret").unwrap().2);
        }
        let (mut hmap, long_upper) = (HeaderMap::new(), b"X-".iter().chain(&[b'B'; 70]).copied().collect::<Vec<u8>>());
        let long_lower = long_upper.to_ascii_lowercase();
        hmap.append(b"X-Mixed-Case", b"hello-map").unwrap();
        hmap.append(long_upper.as_slice(), b"long-map-val").unwrap();
        hmap.append_sensitive(b"X-Map-Secret", b"shhh").unwrap();
        let mut vec_fs = Vec::new();
        qp.enc.encode_header_map(&hmap, &mut vec_fs, Some(&mut qp.es));
        qp.sync_es();
        qp.dec.decode_field_section(&vec_fs, &mut qp.sc, 4096).unwrap();
        assert!(qp.sc.iter().any(|(k, v)| k == b"x-mixed-case" && v == b"hello-map") && qp.sc.iter().any(|(k, v)| k == long_lower.as_slice() && v == b"long-map-val"));
        assert!(qp.sc.iter_with_flags().find(|(k, _, _)| *k == b"x-map-secret").unwrap().2);
        let (ic_map, mut tiny_fs, mut es_b) = (qp.enc.dynamic_table().insert_count(), [0u8; 4], [0u8; 256]);
        assert_eq!(qp.enc.encode_header_map_into_sinks(&hmap, &mut SliceSink::new(&mut tiny_fs), Some(&mut SliceSink::new(&mut es_b))), Err(H3Error::BufferTooSmall));
        assert_eq!(qp.enc.dynamic_table().insert_count(), ic_map);
        rt_sink(&mut qp, &mut |e, f, es| e.encode_header_map_into_sinks(&hmap, f, Some(es)));
        assert!(qp.sc.iter().any(|(k, v)| k == b"x-mixed-case" && v == b"hello-map"));
    }

    #[test]
    fn template_cache_validation_bypass_rejected() {
        // Test both static (RIC=0) and dynamic (RIC>0) 3-request sequences where the 3rd request
        // omits :method / :scheme and must be rejected rather than inheriting poisoned bounds[0].
        for use_dyn in [false, true] {
            let cap = if use_dyn { 4096 } else { 0 };
            let mut server = H3Connection::with_seed_established(crate::common::h3_cfg().with_qpack_max_table_capacity(cap), 0x1234);
            let mut enc = QpackEncoder::with_seed(cap, true, 0x5678);
            if use_dyn {
                let mut es = Vec::new();
                enc.set_max_table_capacity(4096, Some(&mut es));
                server.feed_qpack_encoder_stream(&es).unwrap();
            }
            let send = |server: &mut H3Connection, enc: &mut QpackEncoder, sid: u64, hdrs: &[(&[u8], &[u8])]| {
                let (mut sec, mut es) = (Vec::new(), Vec::new());
                enc.encode_field_section_for_stream(sid, hdrs, &mut sec, use_dyn.then_some(&mut es));
                if !es.is_empty() {
                    server.feed_qpack_encoder_stream(&es).unwrap();
                }
                server.feed_request_frame(sid, &mk_hdrs_raw(&sec), true).map(|(ev, _)| matches!(ev, H3Event::RequestHeaders { .. }))
            };
            // Req 1 & Req 2: valid requests with common suffix so template cache captures pfx_h = 0, sfx_h >= 2.
            assert_eq!(send(&mut server, &mut enc, 0, &req5(b"GET", b"example.com", b"/a", b"x-shared", b"v1")), Ok(true));
            assert_eq!(send(&mut server, &mut enc, 4, &req5(b"POST", b"example.com", b"/b", b"x-shared", b"v1")), Ok(true));
            // Req 3: omits :method and :scheme, sharing the cached suffix. MUST be rejected!
            let r3: &[(&[u8], &[u8])] = &[(b":authority", b"example.com"), (b":path", b"/c"), (b"x-shared", b"v1")];
            let res = send(&mut server, &mut enc, 8, r3);
            assert_eq!(res, Err(H3Error::InvalidPseudoHeader), "use_dyn={use_dyn}: request omitting :method/:scheme must be rejected");
        }
    }

    #[test]
    fn two_header_section_save_template_no_panic() {
        // 2-header sections where try_init_method_scheme fuses headers 0..2 leaving bounds[1].0 == u16::MAX.
        // Both static [0x00, 0x00, 0xd1, 0xd7] and dynamic-prefix [0x00, 0x01, 0xd1, 0xd7] must decode cleanly without panic.
        let mut qp = qp_dyn(4096, 16);
        qp.rt(&[(b"x-seed", b"1")], true);
        for wire in [&[0x00u8, 0x00, 0xd1, 0xd7][..], &[0x00u8, 0x01, 0xd1, 0xd7][..]] {
            for _ in 0..2 {
                assert_eq!(qp.dec.decode_field_section(wire, &mut qp.sc, 8192), Ok(0));
                hdrs_eq(&qp.sc, &[(b":method", b"GET"), (b":scheme", b"https")]);
            }
        }
    }

    #[test]
    fn qpack_32_header_map_mixed_case_and_sensitive_cache_isolation() {
        use marbhttp_header_secure::{HeaderMap, RequestHead};
        for use_dyn in [false, true] {
            let cap = if use_dyn { 4096 } else { 0 };
            let cfg = crate::common::h3_cfg().with_qpack_max_table_capacity(cap).with_qpack_blocked_streams(16);
            let (mut client, mut server) = exchange_ctrl(cfg);
            let make_req = |mark_sensitive: bool| -> RequestHead {
                let mut hmap = HeaderMap::new();
                for i in 0..14usize {
                    let name = format!("X-Custom-Mixed-{i:02}");
                    let val = format!("val-{i:02}-payload");
                    if mark_sensitive && (i == 0 || i == 13) {
                        hmap.append_sensitive(name.as_bytes(), val.as_bytes()).unwrap();
                    } else {
                        hmap.append(name.as_bytes(), val.as_bytes()).unwrap();
                    }
                }
                let mut head = RequestHead::new(b"GET", b"/api/v2/items").unwrap();
                *head.headers_mut() = hmap;
                head
            };
            // Encode 18-header request (4 pseudos + 14 mixed-case headers) with sensitive=false, then sensitive=true, then repeat to hit cache.
            for (pass, sens) in [(0u64, false), (4, true), (8, false), (12, true)] {
                let req = make_req(sens);
                let (mut frame, mut es) = (Vec::new(), Vec::new());
                client.encode_request_head(pass, &req, b"https", Some(b"api.example.com"), &mut frame, if use_dyn { Some(&mut es) } else { None }).unwrap();
                if !es.is_empty() {
                    server.feed_qpack_encoder_stream(&es).unwrap();
                }
                let (ev, _) = server.feed_request_frame(pass, &frame, true).unwrap();
                assert!(matches!(ev, H3Event::RequestHeaders { .. }), "use_dyn={use_dyn} pass={pass} sens={sens}: expected RequestHeaders");
            }
            // Also verify wire-level never-indexed preservation via QpackEncoder::encode_header_map + QpackDecoder.
            let (req_sens, req_plain) = (make_req(true), make_req(false));
            let mut qp = qp_seed(cap, true, 16, 0x4242);
            for (sens, hmap) in [(false, req_plain.headers()), (true, req_sens.headers()), (false, req_plain.headers()), (true, req_sens.headers())] {
                rt_header_map(&mut qp, hmap, use_dyn, 8192);
                assert_eq!(qp.sc.len(), 14);
                let ni0 = qp.sc.iter_with_flags().find(|(k, _, _)| *k == b"x-custom-mixed-00").unwrap().2;
                let ni13 = qp.sc.iter_with_flags().find(|(k, _, _)| *k == b"x-custom-mixed-13").unwrap().2;
                assert_eq!((ni0, ni13), (sens, sens), "use_dyn={use_dyn} sens={sens}: cache must isolate sensitive vs non-sensitive wire");
            }
        }
    }

    #[test]
    fn qpack_set_assoc_32_slot_caches_compaction_and_large_dyn_wire() {
        let sec_cfg = SecureConfig::default();
        // 1) Static + dynamic set-associative 32-slot caches across 16 alternating endpoints + compaction cycles (>40 distinct sections).
        for use_dyn in [false, true] {
            let cap = if use_dyn { 4096 } else { 0 };
            let mut qp = qp_seed(cap, true, 32, 0x5151);
            let endpoints: Vec<(String, String, String)> =
                (0..48usize).map(|i| (format!("/v1/resource/{i:03}/detail"), format!("bearer-tok-{i:03}-{}", "x".repeat(40 + (i % 5) * 32)), format!("trace-{i:03}-{}", "y".repeat(24)))).collect();
            for round in 0..3usize {
                for (i, (path, tok, trace)) in endpoints.iter().enumerate() {
                    let hdrs: [(&[u8], &[u8]); 6] =
                        [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cache.example"), (b":path", path.as_bytes()), (b"authorization", tok.as_bytes()), (b"x-trace-id", trace.as_bytes())];
                    qp.rt(&hdrs, use_dyn);
                    assert_eq!(qp.sc.len(), 6, "use_dyn={use_dyn} round={round} i={i}");
                    assert!(validate_h3_request(&qp.sc, &sec_cfg).is_ok());
                    // authorization is always never-indexed
                    assert!(qp.sc.is_never_indexed(4), "use_dyn={use_dyn} round={round} i={i}: authorization must stay never-indexed");
                }
            }
        }
        // 2) H3Connection::encode_headers dynamic cache hit (with ack) + tracking_full static fallback.
        let cfg = crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4);
        let (mut client, mut server) = exchange_ctrl(cfg);
        let long_ua = "Mozilla/5.0 (compatible; marbhttp-h3-test/1.0; +https://example.com/bench-agent-long-value)";
        let hdrs: [(&[u8], &[u8]); 6] =
            [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"dyn.example"), (b":path", b"/items/12345"), (b"user-agent", long_ua.as_bytes()), (b"x-tenant", b"tenant-alpha-999")];
        // Warm up & ack so DynSecCache serves subsequent requests, then flood unacked streams to exercise tracking_full static cached fallback.
        for i in 0..10u64 {
            let sid = i * 4;
            let (mut frame, mut es) = (Vec::new(), Vec::new());
            client.encode_headers(sid, &hdrs, &mut frame, Some(&mut es)).unwrap();
            if !es.is_empty() {
                server.feed_qpack_encoder_stream(&es).unwrap();
            }
            let (ev, _) = server.feed_request_frame(sid, &frame, true).unwrap();
            assert!(matches!(ev, H3Event::RequestHeaders { .. }));
            let dec_ack = server.take_decoder_stream_bytes();
            if i < 2 && !dec_ack.is_empty() {
                client.feed_qpack_decoder_stream(&dec_ack).unwrap();
            }
        }
    }

    #[test]
    fn qpack_general_decode_fast_req_cache_and_never_indexed_parity() {
        let sec_cfg = SecureConfig::default();
        for use_dyn in [false, true] {
            let cap = if use_dyn { 4096 } else { 0 };
            let mut qp = qp_seed(cap, true, 16, 0x6161);
            // 18-header valid request with never-indexed authorization & cookie (forces decode_general + FastReqCache + ni_mask).
            let mut valid_hdrs: Vec<(String, String)> = vec![
                (":method".into(), "POST".into()),
                (":scheme".into(), "https".into()),
                (":authority".into(), "jwt.example".into()),
                (":path".into(), "/v2/submit".into()),
                ("content-length".into(), "42".into()),
                ("authorization".into(), format!("Bearer {}", "A".repeat(120))),
                ("cookie".into(), format!("sid={}", "B".repeat(64))),
            ];
            for i in 7..18usize {
                valid_hdrs.push((format!("x-extra-{i:02}"), format!("val-{i:02}")));
            }
            let refs: Vec<(&[u8], &[u8])> = valid_hdrs.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
            for pass in 0..3 {
                qp.rt(&refs, use_dyn);
                let res = validate_h3_request(&qp.sc, &sec_cfg).expect("valid 18-header request must pass");
                assert_eq!((res.header_count, res.content_length), (18, Some(42)));
                assert!(qp.sc.is_never_indexed(5), "use_dyn={use_dyn} pass={pass}: authorization must be never-indexed");
                assert!(qp.sc.is_never_indexed(6), "use_dyn={use_dyn} pass={pass}: cookie must be never-indexed");
                assert!(!qp.sc.is_never_indexed(4), "use_dyn={use_dyn} pass={pass}: content-length must not be never-indexed");
            }
            // Valid `te: trailers` must pass on both cold and cached decode.
            let mut te_ok = valid_hdrs.clone();
            te_ok[17] = ("te".into(), "trailers".into());
            let te_ok_refs: Vec<(&[u8], &[u8])> = te_ok.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
            for _ in 0..2 {
                qp.rt(&te_ok_refs, use_dyn);
                assert!(validate_h3_request(&qp.sc, &sec_cfg).is_ok());
            }
            // Malformed 18-header requests must be rejected on BOTH cold and cached decode.
            let bad_cases: [(&str, &str, H3Error); 4] = [
                ("te", "chunked", H3Error::ForbiddenHeader),
                ("connection", "keep-alive", H3Error::ForbiddenHeader),
                ("transfer-encoding", "chunked", H3Error::ForbiddenHeader),
                (":status", "200", H3Error::InvalidPseudoHeader),
            ];
            for (bk, bv, expected_err) in bad_cases {
                let mut bad = valid_hdrs.clone();
                bad[17] = (bk.into(), bv.into());
                let bad_refs: Vec<(&[u8], &[u8])> = bad.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
                for pass in 0..2 {
                    qp.rt(&bad_refs, use_dyn);
                    assert_eq!(validate_h3_request(&qp.sc, &sec_cfg), Err(expected_err), "use_dyn={use_dyn} pass={pass} bad=({bk}, {bv}) must be rejected");
                }
            }
        }
    }

    #[test]
    fn qpack_header_map_swar_ascii_lowercasing_stack_and_heap_paths() {
        let test_names: Vec<String> = [1usize, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 72, 80]
            .into_iter()
            .map(|len| {
                let pattern = b"X-AZ09-aZ_!#$%&'*+-.^`|~";
                (0..len).map(|i| pattern[i % pattern.len()] as char).collect::<String>()
            })
            .collect();
        for cap in [0usize, 4096usize] {
            // 1. Unified stack path (small count, lengths <= 80) + static-stream/heap-cold (>32 headers with >64B names).
            for name in &test_names {
                let mut hm = marbhttp_header_secure::HeaderMap::new();
                hm.insert(name.as_bytes(), b"v1").unwrap();
                let mut qp = qp_seed(cap, true, 4, 0x11);
                rt_header_map(&mut qp, &hm, cap > 0, 16384);
                hdrs_eq(&qp.sc, &[(name.to_ascii_lowercase().as_bytes(), b"v1")]);
            }
            // 2. Overflow >32 headers to force encode_header_map_static_stream (cap == 0) and encode_header_map_heap_cold (cap > 0),
            //    mixing <=64B stack fast-path names and >64B heap fallback names.
            let mut hm = marbhttp_header_secure::HeaderMap::new();
            let mut expected: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            for i in 0..36usize {
                let (name, val) = (format!("{}-{i:02}", test_names[i % test_names.len()]), format!("val-{i:02}"));
                hm.insert(name.as_bytes(), val.as_bytes()).unwrap();
                expected.push((name.to_ascii_lowercase().into_bytes(), val.into_bytes()));
            }
            let mut qp = qp_seed(cap, true, 4, 0x22);
            rt_header_map(&mut qp, &hm, cap > 0, 65536);
            let got: Vec<(Vec<u8>, Vec<u8>)> = qp.sc.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
            assert_eq!(got, expected, "cap={cap} overflow 36 headers");
        }
    }

    fn conn_rt(sender: &mut H3Connection, receiver: &mut H3Connection, sid: u64, hdrs: &[(&[u8], &[u8])], use_es: bool, is_req: bool) -> (usize, usize) {
        let (mut wire, mut enc_stream) = (Vec::new(), Vec::new());
        sender.encode_headers(sid, hdrs, &mut wire, use_es.then_some(&mut enc_stream)).unwrap();
        let es_len = enc_stream.len();
        if !enc_stream.is_empty() {
            receiver.feed_qpack_encoder_stream(&enc_stream).unwrap();
        }
        let (ev, n) = if is_req { receiver.feed_request_frame(sid, &wire, true).unwrap() } else { receiver.feed_response_frame(sid, &wire, true).unwrap() };
        assert_eq!(n, wire.len());
        if is_req {
            assert!(matches!(ev, H3Event::RequestHeaders { stream_id, fin: true, .. } if stream_id == sid));
        } else {
            assert!(matches!(ev, H3Event::Response { stream_id, .. } if stream_id == sid));
        }
        hdrs_eq(receiver.header_scratch(), hdrs);
        let ack = receiver.take_decoder_stream_bytes();
        if !ack.is_empty() {
            sender.feed_qpack_decoder_stream(&ack).unwrap();
        }
        (wire.len(), es_len)
    }

    fn qp_stream_rt(qp: &mut QpackPair, sid: u64, hdrs: &[(&[u8], &[u8])], use_es: bool) -> (Vec<u8>, usize) {
        let (mut wire, mut enc_stream) = (Vec::new(), Vec::new());
        qp.enc.encode_field_section_for_stream(sid, hdrs, &mut wire, use_es.then_some(&mut enc_stream));
        let es_len = enc_stream.len();
        if !enc_stream.is_empty() {
            qp.dec.feed_encoder_stream(&enc_stream).unwrap();
        }
        let ric = qp.dec.decode_field_section(&wire, &mut qp.sc, 65_536).unwrap();
        hdrs_eq(&qp.sc, hdrs);
        if ric > 0 {
            let mut ack = Vec::new();
            encode_decoder_instruction_into(QpackDecoderInstruction::SectionAck(sid), &mut ack).unwrap();
            qp.enc.feed_decoder_stream(&ack).unwrap();
        }
        (wire, es_len)
    }

    fn assert_never_indexed_on_wire(section: &[u8], expected_sensitive_count: usize) {
        assert!(section.len() >= 2);
        let (mut pos, mut never_count) = (2usize, 0usize);
        while pos < section.len() {
            let b = section[pos];
            if (b & 0x80) != 0 {
                pos += decode_prefixed_int(&section[pos..], 6).unwrap().1;
            } else if (b & 0xc0) == 0x40 {
                never_count += usize::from((b & 0x20) != 0);
                pos += decode_prefixed_int(&section[pos..], 4).unwrap().1;
                let (vlen, vn) = decode_prefixed_int(&section[pos..], 7).unwrap();
                pos += vn + vlen as usize;
            } else if (b & 0xe0) == 0x20 {
                never_count += usize::from((b & 0x10) != 0);
                let (nlen, nn) = decode_prefixed_int(&section[pos..], 3).unwrap();
                pos += nn + nlen as usize;
                let (vlen, vn) = decode_prefixed_int(&section[pos..], 7).unwrap();
                pos += vn + vlen as usize;
            } else if (b & 0xf0) == 0x10 {
                pos += decode_prefixed_int(&section[pos..], 4).unwrap().1;
            } else {
                never_count += usize::from((b & 0x08) != 0);
                pos += decode_prefixed_int(&section[pos..], 3).unwrap().1;
                let (vlen, vn) = decode_prefixed_int(&section[pos..], 7).unwrap();
                pos += vn + vlen as usize;
            }
        }
        assert_eq!(pos, section.len());
        assert_eq!(never_count, expected_sensitive_count, "expected {expected_sensitive_count} N=1 representations on wire");
    }

    #[test]
    fn blocked_streams_unblocked_dynamic_decode_uses_caches_and_preserves_fifo() {
        let cfg = crate::common::h3_cfg().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16);
        let mut client = H3Connection::new_client_with_seed_established(cfg, 0xA1);
        let mut server = H3Connection::with_seed_established(cfg, 0xB2);
        let mut settings_wire = Vec::new();
        encode_h3_settings(&[setting(H3SettingId::QpackMaxTableCapacity, 4096), setting(H3SettingId::QpackBlockedStreams, 16)], &mut settings_wire).unwrap();
        client.feed_control_frame(&settings_wire).unwrap();
        server.feed_control_frame(&settings_wire).unwrap();

        let base_hdrs: [(&[u8], &[u8]); 6] =
            [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/orders"), (b"user-agent", b"marbhttp-test/1.0"), (b"x-tenant", b"acme-corp-prod")];
        let (_, es_len) = conn_rt(&mut client, &mut server, 0, &base_hdrs, true, true);
        assert!(es_len > 0);
        assert!(server.qpack().dynamic_table().insert_count() > 0);

        // Repeated unblocked dynamic decode on streams 4, 8, 12 (hits dyn_dec_cache / fast_hit).
        for sid in [4u64, 8, 12] {
            let (_, es_len) = conn_rt(&mut client, &mut server, sid, &base_hdrs, true, true);
            assert_eq!(es_len, 0);
        }

        // Varied unblocked dynamic decode (hits dyn_dec_tpl).
        for i in 0..8u64 {
            let rid = format!("req-id-{i:04}");
            let varied = [base_hdrs[0], base_hdrs[1], base_hdrs[2], base_hdrs[3], base_hdrs[4], base_hdrs[5], (b"x-request-id", rid.as_bytes())];
            conn_rt(&mut client, &mut server, 16 + i * 4, &varied, true, true);
        }

        // Genuinely blocked stream (HEADERS arrives before encoder stream) + FIFO trailers on same blocked stream.
        let blocked_hdrs =
            [(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/blocked-fifo"), (b"x-brand-new-blocked-hdr", b"brand-new-blocked-val-12345")];
        let (mut wire, mut enc_stream, mut trl_wire) = (Vec::new(), Vec::new(), Vec::new());
        client.encode_headers(100, &blocked_hdrs, &mut wire, Some(&mut enc_stream)).unwrap();
        assert!(!enc_stream.is_empty());
        assert!(matches!(server.feed_request_frame(100, &wire, false).unwrap().0, H3Event::HeadersBlocked { stream_id: 100 }));
        client.encode_trailers(100, &[(b"x-checksum", b"deadbeef")], &mut trl_wire, None).unwrap();
        assert!(matches!(server.feed_request_frame(100, &trl_wire, true).unwrap().0, H3Event::HeadersBlocked { stream_id: 100 }));
        server.feed_qpack_encoder_stream(&enc_stream).unwrap();
        let ev1 = server.poll_unblocked().expect("request headers unblocked first").unwrap();
        assert!(matches!(ev1, H3Event::RequestHeaders { stream_id: 100, fin: false, .. }));
        hdrs_eq(server.header_scratch(), &blocked_hdrs);
        let ev2 = server.poll_unblocked().expect("trailers unblocked second in FIFO order").unwrap();
        assert!(matches!(ev2, H3Event::Trailers { stream_id: 100, .. }));
        hdrs_eq(server.header_scratch(), &[(b"x-checksum", b"deadbeef")]);
        assert!(server.poll_unblocked().is_none());
    }

    #[test]
    fn h3_connection_encode_headers_varied_templates_static_and_dynamic() {
        for cap in [0usize, 4096usize] {
            let cfg = crate::common::h3_cfg().with_qpack_max_table_capacity(cap).with_qpack_blocked_streams(if cap > 0 { 16 } else { 0 });
            let mut client = H3Connection::new_client_with_seed_established(cfg, 0xC1);
            let mut server = H3Connection::with_seed_established(cfg, 0xD2);
            if cap > 0 {
                let mut settings_wire = Vec::new();
                encode_h3_settings(&[setting(H3SettingId::QpackMaxTableCapacity, cap as u64), setting(H3SettingId::QpackBlockedStreams, 16)], &mut settings_wire).unwrap();
                client.feed_control_frame(&settings_wire).unwrap();
                server.feed_control_frame(&settings_wire).unwrap();
            }

            // 1. Varying :path on client requests (including "/" and multi-segment paths).
            for (idx, p) in ["/", "/v1/items/1", "/v1/items/2", "/v1/items/3", "/v1/items/4", "/"].iter().enumerate() {
                let hdrs = [
                    (b":method".as_slice(), b"GET".as_slice()),
                    (b":scheme", b"https"),
                    (b":authority", b"shop.example.com"),
                    (b":path", p.as_bytes()),
                    (b"accept", b"application/json"),
                    (b"x-client-region", b"us-west-2"),
                ];
                conn_rt(&mut client, &mut server, (idx as u64) * 4, &hdrs, cap > 0, true);
            }

            // Invalid varying :path values must be rejected even with a warm :path template!
            let mut wire = Vec::new();
            for (bad_path, expected_err) in [
                (b"".as_slice(), H3Error::InvalidPseudoHeader),
                (b"//evil", H3Error::HeaderSecurity(marbhttp_header_secure::SecureError::MalformedRequestTarget)),
                (b"relative/path", H3Error::HeaderSecurity(marbhttp_header_secure::SecureError::MalformedRequestTarget)),
                (b"/bad\r\ninject", H3Error::HeaderSecurity(marbhttp_header_secure::SecureError::MalformedRequestTarget)),
            ] {
                wire.clear();
                let bad_hdrs =
                    [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"shop.example.com"), (b":path", bad_path), (b"accept", b"application/json"), (b"x-client-region", b"us-west-2")];
                assert_eq!(client.encode_headers(40, &bad_hdrs, &mut wire, None), Err(expected_err), "cap={cap} bad_path={bad_path:?} must fail");
            }

            // OPTIONS * must still succeed via fallback without breaking the :path template.
            conn_rt(&mut client, &mut server, 44, &[(b":method", b"OPTIONS"), (b":scheme", b"https"), (b":authority", b"shop.example.com"), (b":path", b"*")], false, true);

            // 2. Varying x-request-id on requests + invalid CRLF/OWS rejection.
            for i in 0..6u64 {
                let rid = format!("trace-abcdef-{i:04}");
                let hdrs = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"shop.example.com"), (b":path", b"/v1/search"), (b"x-request-id", rid.as_bytes())];
                conn_rt(&mut client, &mut server, 48 + i * 4, &hdrs, cap > 0, true);
            }
            for bad_val in [b" leading-space".as_slice(), b"bad\r\nval", b"bad\x00val"] {
                wire.clear();
                let bad_hdrs = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"shop.example.com"), (b":path", b"/v1/search"), (b"x-request-id", bad_val)];
                assert_eq!(client.encode_headers(80, &bad_hdrs, &mut wire, None), Err(H3Error::InvalidHeaderValue), "cap={cap} bad x-request-id={bad_val:?} must fail");
            }

            // 3. Varying etag on server responses.
            for i in 0..6u64 {
                let etag = format!("\"v1-{i:08x}\"");
                let resp = [(b":status".as_slice(), b"200".as_slice()), (b"content-type", b"application/json"), (b"cache-control", b"public, max-age=60"), (b"etag", etag.as_bytes())];
                conn_rt(&mut server, &mut client, 48 + i * 4, &resp, cap > 0, false);
            }
        }
    }

    #[test]
    fn selective_dyn_cache_invalidation_non_evicting_and_evicting() {
        // 1. Non-evicting inserts in a 4096B table preserve existing cached sections and templates.
        let mut qp = qp_seed(4096, true, 16, 0xE1);
        let route_a = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"svc-a.example.com"), (b":path", b"/v1/alpha"), (b"x-service", b"alpha-backend")];
        let route_b_1 =
            [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"svc-b.example.com"), (b":path", b"/v1/beta"), (b"x-service", b"beta-backend"), (b"x-request-id", b"rid-0001")];
        let route_c = [(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"svc-c.example.com"), (b":path", b"/v1/gamma"), (b"x-gamma-extra", b"brand-new-non-evicting-entry")];

        // Warm Route A (DynSecCache) and Route B (DynSecTemplate, warming past initial name-volatility threshold).
        qp.rt(&route_a, true);
        qp.rt(&route_a, true);
        for i in 0..4u32 {
            let rid = format!("rid-{i:04}");
            let rb = [route_b_1[0], route_b_1[1], route_b_1[2], route_b_1[3], route_b_1[4], (b"x-request-id", rid.as_bytes())];
            qp.rt(&rb, true);
        }
        let (dropped_before, ic_before) = (qp.enc.dynamic_table().dropped_count(), qp.enc.dynamic_table().insert_count());

        // Insert Route C (causes dynamic table insert, 0 evictions).
        qp.rt(&route_c, true);
        assert!(qp.enc.dynamic_table().insert_count() > ic_before);
        assert_eq!(qp.enc.dynamic_table().dropped_count(), dropped_before);

        // Re-encode Route A and Route B (new rid) — both must decode cleanly with zero new encoder stream inserts.
        assert_eq!(qp_stream_rt(&mut qp, 10, &route_a, true).1, 0, "Route A should hit preserved DynSecCache without re-inserting");
        let route_b_3 = [route_b_1[0], route_b_1[1], route_b_1[2], route_b_1[3], route_b_1[4], (b"x-request-id", b"rid-0003")];
        assert_eq!(qp_stream_rt(&mut qp, 14, &route_b_3, true).1, 0, "Route B should hit preserved DynSecTemplate without re-inserting");

        // 2. Evicting inserts in a tight 256B table must invalidate evicted slots and still decode cleanly.
        let mut qp_small = qp_seed(256, true, 16, 0xE2);
        qp_small.rt(&route_a, true);
        qp_small.rt(&route_a, true);
        for i in 0..8usize {
            let (name, val) = (format!("x-evict-{i:02}"), format!("eviction-payload-padding-{i:02}-abcdefghijkl"));
            let evict_hdrs = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"evict.example.com"), (b":path", b"/evict"), (name.as_bytes(), val.as_bytes())];
            qp_small.rt(&evict_hdrs, true);
        }
        assert!(qp_small.enc.dynamic_table().dropped_count() > 0, "small table must have evicted old entries");
        // Route A's evicted cache entry must be invalidated so re-encoding Route A decodes cleanly.
        qp_small.rt_eq(&route_a, true);
    }

    #[test]
    fn sensitive_headers_cached_and_multi_slot_templates_preserve_never_indexed() {
        for cap in [0usize, 4096usize] {
            let mut qp = qp_seed(cap, true, 16, 0xF1);
            // 4 distinct routes with sensitive headers, alternating to exercise 4-slot template sets + DynSecCache.
            let routes: [(&[u8], &[u8], &[u8]); 4] = [
                (b"auth-a.example.com", b"authorization", b"Bearer tok-a-"),
                (b"auth-b.example.com", b"cookie", b"sid=cookie-b-"),
                (b"auth-c.example.com", b"x-api-key", b"sk-live-key-c-"),
                (b"auth-d.example.com", b"authorization", b"Bearer tok-d-"),
            ];
            for round in 0..4usize {
                for (ri, &(auth, sens_name, sens_pfx)) in routes.iter().enumerate() {
                    let path = format!("/v1/r{ri}/item/{round}");
                    let secret = [sens_pfx, format!("{round:02}").as_bytes()].concat();
                    let hdrs = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", auth), (b":path", path.as_bytes()), (b"x-region", b"eu-central-1"), (sens_name, secret.as_slice())];
                    let (wire, _) = qp_stream_rt(&mut qp, ((round * 4 + ri) as u64) * 4, &hdrs, cap > 0);
                    assert_never_indexed_on_wire(&wire, 1);
                }
            }
            // Repeated exact sensitive request (exercises DynSecCache admission & hit with N=1).
            let exact_sens = [
                (b":method".as_slice(), b"GET".as_slice()),
                (b":scheme", b"https"),
                (b":authority", b"auth-a.example.com"),
                (b":path", b"/v1/exact"),
                (b"authorization", b"Bearer fixed-token-999"),
                (b"cookie", b"session=xyz789"),
            ];
            for rep in 0..4u64 {
                let (wire, _) = qp_stream_rt(&mut qp, 200 + rep * 4, &exact_sens, cap > 0);
                assert_never_indexed_on_wire(&wire, 2);
            }
            // Sensitive headers must NEVER appear in the dynamic table.
            let dt = qp.enc.dynamic_table();
            for abs in dt.dropped_count()..dt.insert_count() {
                let (n, _) = dt.get_absolute(abs).unwrap();
                assert!(!matches!(n, b"authorization" | b"cookie" | b"x-api-key"), "sensitive header {:?} leaked into dynamic table", core::str::from_utf8(n));
            }
        }
    }

    #[test]
    fn qpack_dynamic_table_const_new_lazy_nonzero_seed_and_collision_resistance() {
        const EMPTY_DT: QpackDynamicTable = QpackDynamicTable::new(16_384);
        assert_eq!(EMPTY_DT.find(b"x-missing", b"0"), None);

        let mut dt_a = QpackDynamicTable::new(16_384);
        let mut dt_b = QpackDynamicTable::new(16_384);
        let mut dt_zero_seed = QpackDynamicTable::with_seed(16_384, 0);

        for i in 0..96u32 {
            let name = format!("x-hdr-{i:03}");
            let val = format!("val-{i:03}");
            let a = dt_a.insert(name.as_bytes(), val.as_bytes()).unwrap();
            let b = dt_b.insert(name.as_bytes(), val.as_bytes()).unwrap();
            let z = dt_zero_seed.insert(name.as_bytes(), val.as_bytes()).unwrap();
            assert_eq!((a, b, z), (i as u64, i as u64, i as u64));
        }
        // Every inserted entry must be found in O(1) across const-new and with_seed(0) tables.
        for i in 0..96u32 {
            let name = format!("x-hdr-{i:03}");
            let val = format!("val-{i:03}");
            assert_eq!(dt_a.find(name.as_bytes(), val.as_bytes()), Some((i as u64, true)));
            assert_eq!(dt_b.find(name.as_bytes(), val.as_bytes()), Some((i as u64, true)));
            assert_eq!(dt_zero_seed.find(name.as_bytes(), val.as_bytes()), Some((i as u64, true)));
            assert_eq!(dt_a.find(name.as_bytes(), b"other-val"), Some((i as u64, false)));
        }
        assert_eq!(dt_a.find(b"x-nonexistent", b"none"), None);
    }

    #[test]
    fn qpack_large_header_block_over_32_with_sensitive_headers_no_truncation() {
        use marbhttp_h3::H3Event;
        use marbhttp_header_secure::{RequestHead, ResponseHead};

        for dyn_cap in [0usize, 8192usize] {
            let cfg = crate::common::h3_cfg().with_qpack_max_table_capacity(dyn_cap).with_qpack_blocked_streams(if dyn_cap > 0 { 16 } else { 0 });
            let (mut client, mut server) = if dyn_cap > 0 { crate::qpack_pair::exchange_ctrl(cfg) } else { (cli_cfg(cfg), srv_cfg(cfg)) };

            // Build >32 headers including sensitive headers (both early and after index 32) and mixed-case custom names.
            let mut req_head = RequestHead::new(b"GET", b"/large-sensitive").unwrap();
            let req_map = req_head.headers_mut();
            req_map.append_sensitive(b"authorization", b"Bearer secret-token-0").unwrap();
            req_map.append_sensitive(b"X-Custom-Secret", b"top-secret-1").unwrap();
            for i in 0..40u32 {
                let name = if i % 5 == 0 { format!("X-Mixed-{i:02}") } else { format!("x-extra-{i:02}") };
                let val = format!("value-{i:02}");
                if i == 35 {
                    req_map.append_sensitive(name.as_bytes(), val.as_bytes()).unwrap();
                } else {
                    req_map.append(name.as_bytes(), val.as_bytes()).unwrap();
                }
            }
            let (mut req_wire, mut req_enc) = (Vec::new(), Vec::new());
            client.encode_request_head(0, &req_head, b"https", Some(b"api.example.com"), &mut req_wire, (dyn_cap > 0).then_some(&mut req_enc)).unwrap();
            if !req_enc.is_empty() {
                server.feed_qpack_encoder_stream(&req_enc).unwrap();
            }
            assert!(matches!(server.feed_request_frame(0, &req_wire, true).unwrap().0, H3Event::RequestHeaders { .. }));
            let decoded_map = server.header_scratch().to_header_map().unwrap();
            assert_eq!(decoded_map.len(), 42, "all 42 regular headers must survive without 32-header truncation (dyn_cap={dyn_cap})");
            assert_eq!(
                (decoded_map.get(b"authorization"), decoded_map.get(b"x-custom-secret"), decoded_map.get(b"x-mixed-35"), decoded_map.get(b"x-extra-39")),
                (Some(b"Bearer secret-token-0".as_slice()), Some(b"top-secret-1".as_slice()), Some(b"value-35".as_slice()), Some(b"value-39".as_slice()))
            );
            let mut sensitive_names: Vec<Vec<u8>> = server.header_scratch().iter_with_flags().filter(|&(_, _, ni)| ni).map(|(n, _, _)| n.to_vec()).collect();
            sensitive_names.sort();
            assert_eq!(sensitive_names, vec![b"authorization".to_vec(), b"x-custom-secret".to_vec(), b"x-mixed-35".to_vec()]);

            // Also verify >32 response headers via ResponseHead.
            let mut resp_head = ResponseHead::new(200).unwrap();
            resp_head.headers_mut().append_sensitive(b"set-cookie", b"sid=abc123").unwrap();
            for i in 0..38u32 {
                resp_head.headers_mut().append(format!("x-resp-{i:02}").as_bytes(), format!("rv-{i:02}").as_bytes()).unwrap();
            }
            let (mut resp_wire, mut resp_enc) = (Vec::new(), Vec::new());
            server.encode_response_head(0, &resp_head, &mut resp_wire, (dyn_cap > 0).then_some(&mut resp_enc)).unwrap();
            if !resp_enc.is_empty() {
                client.feed_qpack_encoder_stream(&resp_enc).unwrap();
            }
            assert!(matches!(client.feed_request_frame(0, &resp_wire, true).unwrap().0, H3Event::Response { .. }));
            let decoded_resp = client.header_scratch().to_header_map().unwrap();
            assert_eq!((decoded_resp.len(), decoded_resp.get(b"set-cookie"), decoded_resp.get(b"x-resp-37")), (39, Some(b"sid=abc123".as_slice()), Some(b"rv-37".as_slice())));
        }
    }

    #[test]
    fn qpack_populate_header_map_prevalidated_fast_path_and_invalid_rejection() {
        let (mut qp, mut wire) = (QpackPair::new(0, true, 0), Vec::new());
        qp.enc.encode_field_section_with_modes(
            &[
                (b":method", b"POST", IndexingMode::Indexed),
                (b":scheme", b"https", IndexingMode::Indexed),
                (b":authority", b"example.com", IndexingMode::Indexed),
                (b":path", b"/items", IndexingMode::Indexed),
                (b"content-type", b"application/json", IndexingMode::Indexed),
                (b"x-secret", b"shh", IndexingMode::NeverIndexed),
                (b"x-custom", b"ok", IndexingMode::WithoutIndexing),
            ],
            &mut wire,
            None,
        );
        qp.dec.decode_field_section(&wire, &mut qp.sc, 65_536).unwrap();
        let map = qp.sc.to_header_map().unwrap();
        assert_eq!(
            (map.len(), map.get(b"content-type"), map.get(b"x-secret"), map.get(b"x-custom"), map.is_sensitive(b"x-secret"), map.is_sensitive(b"x-custom")),
            (3, Some(b"application/json".as_slice()), Some(b"shh".as_slice()), Some(b"ok".as_slice()), true, false)
        );
        // Manually pushed invalid header (control byte in value) must still be rejected.
        let mut bad_sc = QpackScratch::new();
        bad_sc.push(b"x-bad", b"line1\r\nline2");
        assert_eq!(bad_sc.to_header_map(), Err(H3Error::HeaderSecurity(marbhttp_header_secure::SecureError::MalformedHeaderValue)));
    }

    #[test]
    fn qpack_decode_error_does_not_poison_scratch_cache() {
        let (mut enc, mut dec, mut sc) = (crate::common::qenc(0, true), crate::common::qdec(0, 0), QpackScratch::new());
        let good_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/orders/12345"), (b"x-trace", b"good-trace-value")];
        let mut good_wire = Vec::new();
        enc.encode_field_section(good_hdrs, &mut good_wire, None);
        // Warm the scratch fast/template cache with two identical decodes.
        dec.decode_field_section(&good_wire, &mut sc, 65_536).unwrap();
        dec.decode_field_section(&good_wire, &mut sc, 65_536).unwrap();
        assert_eq!(sc.len(), good_hdrs.len());

        // Craft a malformed wire sharing the same prefix as good_wire but ending in an invalid Huffman EOS / truncated string.
        let mut bad_wire = good_wire[..good_wire.len() - 3].to_vec();
        bad_wire.extend_from_slice(&[0xff, 0xff]);
        assert_eq!(dec.decode_field_section(&bad_wire, &mut sc, 65_536), Err(H3Error::QpackDecompressionFailed));

        // Re-decoding the original good_wire MUST NOT return corrupted data from the failed decode!
        dec.decode_field_section(&good_wire, &mut sc, 65_536).unwrap();
        assert_eq!(sc.len(), good_hdrs.len());
        for (i, &(k, v)) in good_hdrs.iter().enumerate() {
            assert_eq!(sc.get(i), Some((k, v)));
        }

        // Also verify decode_field_section_or_block with a dynamic table does not poison scratch on error.
        let (mut denc, mut ddec, mut dsc) = (crate::common::qenc(4096, true), crate::common::qdec(4096, 16), QpackScratch::new());
        let (mut dyn_wire, mut enc_stream) = (Vec::new(), Vec::new());
        denc.encode_field_section_for_stream(0, good_hdrs, &mut dyn_wire, Some(&mut enc_stream));
        ddec.feed_encoder_stream(&enc_stream).unwrap();
        assert!(matches!(ddec.decode_field_section_or_block(0, &dyn_wire, &mut dsc, 65_536).unwrap(), QpackDecodeStatus::Decoded(_)));
        assert!(matches!(ddec.decode_field_section_or_block(4, &dyn_wire, &mut dsc, 65_536).unwrap(), QpackDecodeStatus::Decoded(_)));
        // Oversized field section triggers error mid-decode on dynamic path.
        assert_eq!(ddec.decode_field_section_or_block(8, &dyn_wire, &mut dsc, 16), Err(H3Error::FieldSectionTooLarge));
        // Subsequent decode of good dyn_wire must still yield exact headers.
        assert!(matches!(ddec.decode_field_section_or_block(12, &dyn_wire, &mut dsc, 65_536).unwrap(), QpackDecodeStatus::Decoded(_)));
        assert_eq!(dsc.len(), good_hdrs.len());
        for (i, &(k, v)) in good_hdrs.iter().enumerate() {
            assert_eq!(dsc.get(i), Some((k, v)));
        }
    }

    #[test]
    fn qpack_encoder_header_map_overflow_rolls_back_partial_writes() {
        let mut enc = crate::common::qenc(0, true);
        let mut map = marbhttp_header_secure::HeaderMap::new();
        for i in 0..40 {
            let name = format!("x-h-{i:02}");
            let val = format!("value-{i:02}-payload-padding-0123456789");
            map.append(name.as_bytes(), val.as_bytes()).unwrap();
        }
        let mut raw = [0xaau8; 640];
        let mut sink = marbhttp_h3::SliceSink::new(&mut raw);
        // Pre-populate 16 sentinel bytes in sink.
        marbhttp_header_secure::ByteSink::try_extend_from_slice(&mut sink, &[0x55u8; 16]).unwrap();
        assert_eq!(marbhttp_header_secure::ByteSink::len(&sink), 16);
        let res = enc.encode_header_map_into_sinks(&map, &mut sink, None::<&mut Vec<u8>>);
        assert_eq!(res, Err(H3Error::BufferTooSmall));
        // Partial writes must be rolled back to the pre-call length of 16!
        assert_eq!(marbhttp_header_secure::ByteSink::len(&sink), 16);
        assert_eq!(&raw[..16], &[0x55u8; 16]);
    }

    #[test]
    fn dynamic_table_o1_lookup_survives_heavy_eviction() {
        // Direct QpackDynamicTable test: 240 inserts into 512B table evict every bucket many times;
        // live entries remain findable in O(1) and evicted entries return None.
        let mut tbl = QpackDynamicTable::with_seed(512, 0x99);
        for i in 0..240u32 {
            let val = format!("val-{i:04}");
            tbl.insert(b"x-item", val.as_bytes()).unwrap();
        }
        assert!(tbl.dropped_count() > 200);
        assert_eq!(tbl.find(b"x-item", b"val-0239"), Some((tbl.insert_count() - 1, true)));
        assert!(tbl.find(b"x-item", b"val-0000").is_none_or(|(_, exact)| !exact));

        // End-to-end encoder/decoder roundtrip under heavy eviction + 2-hit admission.
        let (mut enc, mut dec, mut sc) = (crate::common::qenc(512, true), crate::common::qdec(512, 16), QpackScratch::new());
        let (mut fs, mut es) = (Vec::new(), Vec::new());
        for i in 0..240u32 {
            let val = format!("val-{i:04}");
            let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b"x-item", val.as_bytes())];
            fs.clear();
            es.clear();
            enc.encode_field_section(hdrs, &mut fs, Some(&mut es));
            dec.feed_encoder_stream(&es).unwrap();
            dec.decode_field_section(&fs, &mut sc, 65_536).unwrap();
            assert_eq!(sc.get(1), Some((b"x-item".as_slice(), val.as_bytes())));
        }
        // Second occurrence admits into dynamic table; third occurrence hits without re-insertion.
        for hit_check in [false, true] {
            fs.clear();
            es.clear();
            enc.encode_field_section(&[(b":method", b"GET"), (b"x-item", b"val-0239")], &mut fs, Some(&mut es));
            if hit_check {
                assert!(es.is_empty(), "live dynamic entry should be found without re-insertion");
            }
            dec.feed_encoder_stream(&es).unwrap();
            dec.decode_field_section(&fs, &mut sc, 65_536).unwrap();
            assert_eq!(sc.get(1), Some((b"x-item".as_slice(), b"val-0239".as_slice())));
        }
    }

    #[test]
    fn krc_advance_btreemap_large_gap_unblocks_only_eligible() {
        let mut enc = QpackEncoder::with_seed(16_384, false, 0x1234);
        enc.set_max_blocked_streams(4);
        let (mut fs, mut es) = (Vec::new(), Vec::new());
        // Create 4 blocked streams with large RIC gaps (> 64) by inserting many entries between streams.
        let mut target_rics = Vec::new();
        for batch in 0..4u64 {
            let sid = batch * 4;
            let mut hdrs_owned = Vec::new();
            for j in 0..25u64 {
                hdrs_owned.push((format!("x-b{batch}-{j:02}").into_bytes(), format!("v{batch}-{j:02}").into_bytes()));
            }
            let refs: Vec<(&[u8], &[u8])> = hdrs_owned.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
            fs.clear();
            es.clear();
            enc.encode_field_section_for_stream(sid, &refs, &mut fs, Some(&mut es));
            target_rics.push(enc.dynamic_table().insert_count());
        }
        // At cap (4 blocked streams), a 5th stream cannot reference unacknowledged entries (encoded RIC == 0).
        fs.clear();
        es.clear();
        enc.encode_field_section_for_stream(16, &[(b"x-b3-00", b"v3-00")], &mut fs, Some(&mut es));
        assert_eq!(fs[0], 0, "5th stream must not block when max_blocked_streams=4 is full");

        // Advance KRC past batch 0 and batch 1 in one jump (delta > 64) using InsertCountIncrement.
        let mut dec_stream = Vec::new();
        encode_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(target_rics[1]), &mut dec_stream);
        enc.feed_decoder_stream(&dec_stream).unwrap();
        assert_eq!(enc.known_received_count(), target_rics[1]);

        // Now 2 blocked slots are free, so a new stream CAN reference entries > KRC (encoded RIC != 0).
        fs.clear();
        es.clear();
        enc.encode_field_section_for_stream(20, &[(b"x-b3-00", b"v3-00")], &mut fs, Some(&mut es));
        assert_ne!(fs[0], 0, "unblocking batches 0..=1 via BTreeMap KRC advance must free blocked-stream slots");

        // Advance KRC past remaining batches.
        dec_stream.clear();
        encode_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(target_rics[3] - target_rics[1]), &mut dec_stream);
        enc.feed_decoder_stream(&dec_stream).unwrap();
        assert_eq!(enc.known_received_count(), target_rics[3]);
    }

    #[test]
    fn qpack_dyn_index_grows_past_512_entries_without_cliff() {
        let mut tbl = QpackDynamicTable::with_seed(256 * 1024, 0x1234_5678);
        let n = 1500usize;
        for i in 0..n {
            let name = format!("x-scale-{i:04}");
            let val = format!("value-{i:04}-payload");
            tbl.insert(name.as_bytes(), val.as_bytes()).unwrap();
        }
        assert_eq!(tbl.len(), n);
        for i in [0usize, 1, 511, 512, 513, 1023, 1024, 1499] {
            let name = format!("x-scale-{i:04}");
            let val = format!("value-{i:04}-payload");
            assert_eq!(tbl.find(name.as_bytes(), val.as_bytes()), Some((i as u64, true)));
            assert_eq!(tbl.find(name.as_bytes(), b"other"), Some((i as u64, false)));
        }
        // Full encoder -> decoder roundtrip with >512 dynamic entries.
        let mut enc = QpackEncoder::with_seed(256 * 1024, true, 0xabcd);
        let mut dec = QpackDecoder::with_seed(256 * 1024, 64, 0xabcd);
        let (mut fs, mut es, mut sc) = (Vec::new(), Vec::new(), QpackScratch::new());
        for i in 0..700u64 {
            let name = format!("x-hdr-{i:04}");
            let val = format!("val-{i:04}");
            fs.clear();
            es.clear();
            enc.encode_field_section_for_stream(i * 4, &[(name.as_bytes(), val.as_bytes())], &mut fs, Some(&mut es));
            if !es.is_empty() {
                dec.feed_encoder_stream(&es).unwrap();
            }
            dec.decode_field_section(&fs, &mut sc, 65_536).unwrap();
            assert_eq!(sc.get(0), Some((name.as_bytes(), val.as_bytes())));
            let mut ds = Vec::new();
            encode_decoder_instruction(QpackDecoderInstruction::SectionAck(i * 4), &mut ds);
            enc.feed_decoder_stream(&ds).unwrap();
        }
        assert!(enc.dynamic_table().len() >= 700);
        // Re-encoding an early entry must still hit the dynamic table (RIC != 0, no new insertions).
        fs.clear();
        es.clear();
        enc.encode_field_section_for_stream(9996, &[(b"x-hdr-0005", b"val-0005")], &mut fs, Some(&mut es));
        assert!(es.is_empty() && fs[0] != 0, "warm entry past 512 must hit dynamic index without re-inserting");
        dec.decode_field_section(&fs, &mut sc, 65_536).unwrap();
        assert_eq!(sc.get(0), Some((b"x-hdr-0005".as_slice(), b"val-0005".as_slice())));
    }

    #[test]
    fn concurrent_streams_and_lazy_inline_coalescing() {
        let mut enc = QpackEncoder::with_seed(8192, true, 0x55aa);
        assert!(enc.max_tracked_sections() >= 4096);
        let mut dec = QpackDecoder::with_seed(8192, 64, 0x55aa);
        let mut sc = QpackScratch::new();
        let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"x-tenant", b"acme-corp")];
        let (mut fs, mut es) = (Vec::new(), Vec::new());
        // Warm dynamic table and advance KRC.
        enc.encode_field_section_for_stream(0, hdrs, &mut fs, Some(&mut es));
        dec.feed_encoder_stream(&es).unwrap();
        dec.decode_field_section(&fs, &mut sc, 65_536).unwrap();
        let mut ds = Vec::new();
        encode_decoder_instruction(QpackDecoderInstruction::SectionAck(0), &mut ds);
        enc.feed_decoder_stream(&ds).unwrap();

        // Concurrently encode 512 streams (> old 256 cap, covering both 16 inline slots and spill map) with RIC != 0.
        for s in 0..512u64 {
            let sid = s * 4;
            fs.clear();
            es.clear();
            enc.encode_field_section_for_stream(sid, hdrs, &mut fs, Some(&mut es));
            assert!(es.is_empty() && fs[0] != 0, "stream {sid} must use warm dynamic encoding without falling back to RIC=0");
            dec.decode_field_section(&fs, &mut sc, 65_536).unwrap();
            assert_eq!(sc.len(), hdrs.len());
        }
        assert_eq!(enc.unacked_section_count(), 512);

        // Cancel odd-indexed streams and ack even-indexed streams out of order.
        for s in (0..512u64).rev() {
            let sid = s * 4;
            ds.clear();
            let inst = if (s & 1) == 1 { QpackDecoderInstruction::StreamCancellation(sid) } else { QpackDecoderInstruction::SectionAck(sid) };
            encode_decoder_instruction(inst, &mut ds);
            enc.feed_decoder_stream(&ds).unwrap();
        }
        assert_eq!(enc.unacked_section_count(), 0);

        // Pipelined / repeated warm sections on the same stream (committed_count lazy coalescing).
        for _ in 0..4 {
            fs.clear();
            es.clear();
            enc.encode_field_section_for_stream(0, hdrs, &mut fs, Some(&mut es));
            assert!(es.is_empty() && fs[0] != 0);
        }
        assert_eq!(enc.unacked_section_count(), 4);
        for _ in 0..4 {
            enc.feed_decoder_stream(&[0x80]).unwrap();
        }
        assert_eq!(enc.unacked_section_count(), 0);
    }

    #[test]
    fn p1_static_indexed_0xd0_0xf0_bitmask_regression() {
        let (mut enc, mut dec, mut sc) = (QpackEncoder::with_seed(0, true, 0x55), QpackDecoder::with_seed(0, 0, 0x55), QpackScratch::new());
        // Warm template cache with a varied :path followed by static indexed headers in 0xd0..=0xdf (idx 16..=31)
        // and 0xf0..=0xff (idx 48..=62).
        for i in 0..4u32 {
            let path = format!("/api/v2/resource/{i}");
            let hdrs: &[(&[u8], &[u8])] = &[
                (b":method", b"GET"),   // static idx 17 -> 0xd1
                (b":scheme", b"https"), // static idx 23 -> 0xd7
                (b":authority", b"api.example.com"),
                (b":path", path.as_bytes()),                // varied literal
                (b"accept", b"*/*"),                        // static idx 29 -> 0xdd
                (b"accept-encoding", b"gzip, deflate, br"), // static idx 31 -> 0xdf
                (b"content-type", b"text/plain"),           // static idx 53 -> 0xf5
                (b"range", b"bytes=0-"),                    // static idx 55 -> 0xf7
                (b"vary", b"accept-encoding"),              // static idx 59 -> 0xfb
                (b"x-content-type-options", b"nosniff"),    // static idx 61 -> 0xfd
                (b"x-xss-protection", b"1; mode=block"),    // static idx 62 -> 0xfe
            ];
            let mut wire = Vec::new();
            enc.encode_field_section(hdrs, &mut wire, None);
            dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
            assert_eq!(sc.len(), hdrs.len());
            for (idx, &(k, v)) in hdrs.iter().enumerate() {
                assert_eq!(sc.get(idx), Some((k, v)), "round {i} header {idx} mismatch");
            }
        }
    }

    #[test]
    fn p2_browser_20_header_request_static_and_dynamic_roundtrip() {
        for cap in [0usize, 4096usize] {
            let mut qp = qp_seed(cap, true, 16, 0x77);
            for i in 0..5u32 {
                let path = format!("/dashboard/page/{i}?tab=overview");
                let req_id = format!("req-browser-{i:04}");
                let hdrs: &[(&[u8], &[u8])] = &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"app.example.com"),
                    (b":path", path.as_bytes()),
                    (b"accept", b"*/*"),
                    (b"accept-encoding", b"gzip, deflate, br"),
                    (b"accept-language", b"en-US,en;q=0.9"),
                    (b"cache-control", b"no-cache"),
                    (b"dnt", b"1"),
                    (b"origin", b"https://app.example.com"),
                    (b"pragma", b"no-cache"),
                    (b"priority", b"u=1, i"),
                    (b"referer", b"https://app.example.com/"),
                    (b"sec-ch-ua", b"\"Chromium\";v=\"130\""),
                    (b"sec-ch-ua-mobile", b"?0"),
                    (b"sec-fetch-dest", b"document"),
                    (b"sec-fetch-mode", b"navigate"),
                    (b"sec-fetch-site", b"same-origin"),
                    (b"upgrade-insecure-requests", b"1"),
                    (b"x-request-id", req_id.as_bytes()),
                ];
                let (_, _) = qp_stream_rt(&mut qp, (i as u64) * 4, hdrs, cap > 0);
                assert_eq!(qp.sc.len(), 20);
                for (j, &(k, v)) in hdrs.iter().enumerate() {
                    assert_eq!(qp.sc.get(j), Some((k, v)), "cap={cap} round={i} hdr={j}");
                }
            }
        }
    }

    #[test]
    fn qpack_mixed_stream_exact_and_varied_template_roundtrip() {
        for cap in [0usize, 4096usize] {
            let mut qp = qp_seed(cap, true, 16, 0x98);
            let fixed_resp: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"content-type", b"application/json"), (b"cache-control", b"no-store"), (b"server", b"marbhttp")];
            for i in 0..16u64 {
                let rid = format!("req-mixed-{i:04}");
                let varied_req: &[(&[u8], &[u8])] =
                    &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"mixed.example.com"), (b":path", b"/v1/items"), (b"accept", b"application/json"), (b"x-request-id", rid.as_bytes())];
                let (_, _) = qp_stream_rt(&mut qp, i * 8, fixed_resp, cap > 0);
                let (_, _) = qp_stream_rt(&mut qp, i * 8 + 4, varied_req, cap > 0);
            }
        }
    }

    #[test]
    fn p1_qpack_empty_block_never_returns_stale_headers() {
        let mut qp = qp_seed(4096, true, 16, 0x31);
        let req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"stale.example"), (b":path", b"/first")];
        let (wire, _) = qp_stream_rt(&mut qp, 0, req, true);
        assert_eq!(qp.sc.len(), 4);
        // Second decode warms fast-hit cache.
        qp.dec.decode_field_section(&wire, &mut qp.sc, 8192).unwrap();
        assert_eq!(qp.sc.len(), 4);
        // Empty and 1-byte blocks must fail AND clear scratch (no stale headers).
        for bad in [&[][..], &[0x00][..]] {
            assert_eq!(qp.dec.decode_field_section(bad, &mut qp.sc, 8192), Err(H3Error::QpackDecompressionFailed));
            assert!(qp.sc.is_empty(), "stale headers leaked after bad block len={}", bad.len());
            qp.dec.decode_field_section(&wire, &mut qp.sc, 8192).unwrap();
            assert_eq!(qp.dec.decode_field_section_or_block(4, bad, &mut qp.sc, 8192), Err(H3Error::QpackDecompressionFailed));
            assert!(qp.sc.is_empty(), "stale headers leaked after or_block bad len={}", bad.len());
        }
    }

    #[test]
    fn p1_qpack_small_peer_capacity_never_emits_zeroed_ric() {
        let mut enc = QpackEncoder::with_seed(512, true, 0x44);
        enc.set_peer_max_table_capacity(16); // < QPACK_ENTRY_OVERHEAD (32)
        let mut dec = QpackDecoder::with_seed(16, 8, 0x44);
        let mut sc = QpackScratch::new();
        let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"small.example"), (b":path", b"/cap16"), (b"x-custom", b"val-1")];
        for round in 0..4u64 {
            let (mut fs, mut es) = (Vec::new(), Vec::new());
            enc.encode_field_section_for_stream(round * 4, hdrs, &mut fs, Some(&mut es));
            assert_eq!(enc.dynamic_table().insert_count(), 0, "peer_max_table_capacity < 32 must not insert dynamic entries");
            assert_eq!(dec.decode_field_section(&fs, &mut sc, 8192).unwrap(), 0);
            assert_eq!(sc.len(), hdrs.len());
        }
    }

    #[test]
    fn p1_qpack_never_indexed_bypasses_all_caches() {
        for cap in [0usize, 4096usize] {
            let mut enc = QpackEncoder::with_seed(cap, true, 0x77);
            let mut dec = QpackDecoder::with_seed(cap, 16, 0x77);
            let mut sc = QpackScratch::new();
            for i in 0..6u64 {
                let secret = format!("tok-{i:04}");
                let modes: &[(&[u8], &[u8], IndexingMode)] = &[
                    (b":method", b"GET", IndexingMode::Indexed),
                    (b":scheme", b"https", IndexingMode::Indexed),
                    (b":authority", b"sec.example", IndexingMode::Indexed),
                    (b":path", b"/api", IndexingMode::Indexed),
                    (b"x-secret", secret.as_bytes(), IndexingMode::NeverIndexed),
                ];
                let (mut fs, mut es) = (Vec::new(), Vec::new());
                enc.encode_field_section_for_stream_with_modes(i * 4, modes, &mut fs, Some(&mut es));
                if !es.is_empty() {
                    dec.feed_encoder_stream(&es).unwrap();
                }
                dec.decode_field_section(&fs, &mut sc, 8192).unwrap();
                assert_eq!(sc.len(), 5);
                let items: Vec<_> = sc.iter_with_flags().collect();
                assert_eq!(items[4], (&b"x-secret"[..], secret.as_bytes(), true), "cap={cap} round={i} lost NeverIndexed flag");
            }
            // Also verify dynamic table never stored x-secret.
            for abs in dec.dynamic_table().dropped_count()..dec.dynamic_table().insert_count() {
                if let Some((n, _)) = dec.dynamic_table().get_absolute(abs) {
                    assert_ne!(n, b"x-secret");
                }
            }
        }
    }

    #[test]
    fn p1_qpack_prefix_cache_preserves_capsule_protocol_and_scratch_on_miss() {
        let mut enc = QpackEncoder::with_seed(4096, true, 0x55);
        let mut dec = QpackDecoder::with_seed(4096, 16, 0x55);
        let mut sc = QpackScratch::new();
        // Warm up dynamic table + prefix template with a capsule-protocol trailing header.
        for (i, val) in [b"?1".as_slice(), b"?0".as_slice(), b"?1".as_slice(), b"?1".as_slice()].into_iter().enumerate() {
            let hdrs: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"x-session", b"alpha"), (b"capsule-protocol", val)];
            let (mut fs, mut es) = (Vec::new(), Vec::new());
            enc.encode_field_section_for_stream((i as u64) * 4, hdrs, &mut fs, Some(&mut es));
            if !es.is_empty() {
                dec.feed_encoder_stream(&es).unwrap();
            }
            dec.decode_field_section(&fs, &mut sc, 8192).unwrap();
            assert_eq!(sc.len(), 3);
            let got: Vec<_> = sc.iter().collect();
            assert_eq!(got[2], (b"capsule-protocol".as_slice(), val), "round {i} dropped or corrupted capsule-protocol");
        }
        // Now decode a section with a different dynamic/literal tail value (forcing prefix-cache miss)
        // and verify all decoded headers remain intact without scratch clobbering.
        let miss_hdrs: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"x-session", b"alpha"), (b"x-tail", b"brand-new-value-not-in-cache")];
        let (mut fs, mut es) = (Vec::new(), Vec::new());
        enc.encode_field_section_for_stream(16, miss_hdrs, &mut fs, Some(&mut es));
        if !es.is_empty() {
            dec.feed_encoder_stream(&es).unwrap();
        }
        dec.decode_field_section(&fs, &mut sc, 8192).unwrap();
        let got: Vec<_> = sc.iter().collect();
        assert_eq!(got, miss_hdrs);
    }

    #[test]
    fn qpack_tail_cache_rejects_spoofed_tail_name_and_slow_fallback_clears_stale_tail_vpos() {
        let mut enc = QpackEncoder::new(0, false);
        let mut dec = QpackDecoder::new(0, 0);
        let mut sc = QpackScratch::new();

        // Warm prefix + tail-value cache with static-only literal tail `x-request-id`.
        let base_prefix: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"accept", b"application/json")];
        for id in [b"req-00000001".as_slice(), b"req-00000002", b"req-00000001"] {
            let mut hdrs = base_prefix.to_vec();
            hdrs.push((b"x-request-id", id));
            let mut wire = Vec::new();
            enc.encode_field_section(&hdrs, &mut wire, None);
            dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
            assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs);
        }

        // 1. Same prefix + same tail value, but DIFFERENT tail header name of identical wire length (`x-spoofed-id`).
        let mut spoofed = base_prefix.to_vec();
        spoofed.push((b"x-spoofed-id", b"req-00000001"));
        let mut spoofed_wire = Vec::new();
        enc.encode_field_section(&spoofed, &mut spoofed_wire, None);
        dec.decode_field_section(&spoofed_wire, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), spoofed, "tail fast path must not reuse cached name when wire name differs");

        // 2. Same prefix + same tail name & value, but NeverIndexed (N=1) bit flipped on the wire.
        let mut orig = base_prefix.to_vec();
        orig.push((b"x-request-id", b"req-00000001"));
        let mut orig_wire = Vec::new();
        enc.encode_field_section(&orig, &mut orig_wire, None);
        dec.decode_field_section(&orig_wire, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), orig);
        // Flip the literal-with-literal-name N bit (0x10) on the final field line.
        let mut ni_wire = orig_wire.clone();
        let needle = b"x-request-id";
        let name_pos = ni_wire.windows(needle.len()).position(|w| w == needle).expect("uncompressed name in wire");
        let lit_byte_pos = name_pos - 2; // 0x20 + 7 (len=12 => 0x27, 0x05)
        ni_wire[lit_byte_pos] |= 0x10;
        dec.decode_field_section(&ni_wire, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), orig);
        assert!(sc.is_never_indexed(orig.len() - 1), "tail fast path must preserve NeverIndexed bit when N=1");

        // 3. Re-warm tail_vpos, then trigger decode_template_hit_slow (2 tail headers), then decode 1-tail-header again.
        for id in [b"req-00000001".as_slice(), b"req-00000002"] {
            let mut hdrs = base_prefix.to_vec();
            hdrs.push((b"x-request-id", id));
            let mut wire = Vec::new();
            enc.encode_field_section(&hdrs, &mut wire, None);
            dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
            assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs);
        }
        let mut multi_tail = base_prefix.to_vec();
        multi_tail.push((b"x-request-id", b"req-00000001"));
        multi_tail.push((b"x-extra", b"second-tail"));
        let mut multi_wire = Vec::new();
        enc.encode_field_section(&multi_tail, &mut multi_wire, None);
        dec.decode_field_section(&multi_wire, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), multi_tail);

        // Immediately follow with original 1-tail section: must decode cleanly with zero corruption.
        dec.decode_field_section(&orig_wire, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), orig);
    }
}
