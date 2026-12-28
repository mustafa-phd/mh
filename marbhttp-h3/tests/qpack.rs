mod common;

fn sync_enc_dec(enc: &mut marbhttp_h3::QpackEncoder, dec: &mut marbhttp_h3::QpackDecoder, es: &mut Vec<u8>) {
    if !es.is_empty() {
        let _ = dec.feed_encoder_stream(es).unwrap();
        es.clear();
        let mut inc = Vec::new();
        dec.emit_insert_count_increment(&mut inc);
        let _ = enc.feed_decoder_stream(&inc).unwrap();
    }
}

mod perf_guards {

    use crate::common::{bidi_stream, cli, cli_cfg, drv_tr, mk_data, mk_frame, mk_hdrs as encode_headers_frame, mk_req, req4, srv, MockTransport as MemTransport};
    use marbhttp_h3::{
        decode_varint, encode_capsule, encode_h3_frame, encode_prefixed_int, encode_quic_packet_header, encode_varint, encode_varint_vec, huffman_encode, parse_h3_frame, parse_quic_packet_header, validate_h3_request,
        validate_h3_trailers, varint_len, Capsule, CapsuleReader, H3Config, H3Connection, H3Error, H3ErrorCode, H3Event, H3Frame, H3FrameHeader, H3FrameType, H3Role, H3Setting, H3SettingId, H3TransportDriver,
        IndexingMode, QpackDecoder, QpackDecoderInstruction, QpackDynamicTable, QpackEncoder, QpackScratch, QuicPacketHeader, RequestMethod, SliceSink, TransportEvent, MAX_VARINT, QPACK_STATIC_TABLE, QUIC_VERSION_1,
        QUIC_VERSION_2,
    };
    use marbhttp_header_secure::SecureConfig;
    const FORBIDDEN_TRAILERS_41: &str = "te age via date host vary range cookie expect pragma expires trailer upgrade warning if-match if-range location forwarded connection keep-alive set-cookie retry-after content-type max-forwards authorization cache-control content-range if-none-match content-length http2-settings content-encoding content-location proxy-connection www-authenticate if-modified-since transfer-encoding proxy-authenticate authentication-info if-unmodified-since proxy-authorization proxy-authentication-info";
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
        let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), MemTransport::default());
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
        let (mut cdrv, mut ctr) = (H3TransportDriver::new(H3Connection::new_client_established(H3Config::new())), MemTransport::default());
        let post_hdrs = [(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"api.example"), (b":path", b"/upload"), (b"content-length", b"4")];
        assert_eq!(cdrv.send_request(&mut ctr, 0, &post_hdrs, Some(b"12345"), true), Err(H3Error::ContentLengthMismatch));
        cdrv.send_request(&mut ctr, 0, &post_hdrs, Some(b"12"), false).unwrap();
        cdrv.send_data(&mut ctr, 0, b"34", true).unwrap();
        let (mut sconn, mut settings_wire) = (H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096)), Vec::new());
        marbhttp_h3::encode_h3_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }], &mut settings_wire).unwrap();
        sconn.feed_control_frame(&settings_wire).unwrap();
        let (mut tdrv, mut ttr) = (H3TransportDriver::new(sconn), MemTransport::default());
        tdrv.set_local_qpack_encoder_stream(7);
        assert_eq!(tdrv.send_response(&mut ttr, 0, &[(b":status", b"204"), (b"x-should-not-index", b"secret-value")], Some(b"bad"), true), Err(H3Error::ContentLengthMismatch));
        assert_eq!((tdrv.connection().encoder().dynamic_table().insert_count(), tdrv.connection().encoder().unacked_section_count(), ttr.uni.is_empty(), ttr.bidi.is_empty()), (0, 0, true, true));
    }

    #[test]
    fn outbound_auto_chunking_roundtrip_and_zero_limit_guard() {
        let (conn, payload, mut wire): (_, Vec<u8>, Vec<u8>) = (H3Connection::new_established(H3Config::new().with_max_frame_payload_size(16)), (0u8..50).collect(), Vec::new());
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
        let (zero_conn, mut zout) = (H3Connection::new_established(H3Config::new().with_max_frame_payload_size(0)), Vec::new());
        assert_eq!(zero_conn.encode_data(b"a", &mut zout), Err(H3Error::FrameTooLarge));
        assert!(zero_conn.encode_data(b"", &mut zout).is_ok());
        let cfg = H3Config::new().with_max_frame_payload_size(32);
        let (mut sdrv, mut str_tr, mut cdrv, mut ctr) =
            (H3TransportDriver::new(H3Connection::new_established(cfg)), MemTransport::default(), H3TransportDriver::new(H3Connection::new_client_established(cfg)), MemTransport::default());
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
        let (mut enc, mut dec, mut sc, cfg) = (QpackEncoder::new(0, true), QpackDecoder::new(0, 0), QpackScratch::new(), SecureConfig::new());
        let hdrs: &[(&[u8], &[u8])] = &[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"api.example.com"),
            (b":path", b"/v1/items/1234567890?filter=active"),
            (b"x-custom-correlation-id", b"req-0123456789abcdef-9876543210"),
            (b"x-short", b"a"),
        ];
        let mut block = Vec::new();
        enc.encode_field_section(hdrs, &mut block, None);
        for _ in 0..2 {
            dec.decode_field_section(&block, &mut sc, 65_536).unwrap();
            assert!(validate_h3_request(&sc, &cfg).is_ok());
        }
        assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs.to_vec());
        let (mut raw_enc, mut raw_block) = (QpackEncoder::new(0, false), Vec::new());
        let raw_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cache.example.com"), (b":path", b"/"), (b"x-long-header-name", b"0123456789abcdefghij0123456789")];
        raw_enc.encode_field_section(raw_hdrs, &mut raw_block, None);
        dec.decode_field_section(&raw_block, &mut sc, 65_536).unwrap();
        let mut mutated = raw_block.clone();
        let mid = mutated.len() - 12;
        mutated[mid] ^= 0x01;
        dec.decode_field_section(&mutated, &mut sc, 65_536).unwrap();
        assert_ne!(sc.get(4).unwrap().1, b"0123456789abcdefghij0123456789");
        let mut ni_block = Vec::new();
        enc.encode_field_section_with_modes(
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
        dec.decode_field_section(&ni_block, &mut sc, 65_536).unwrap();
        assert_eq!((sc.is_never_indexed(4), sc.get(4).unwrap()), (true, (b"x-secret".as_slice(), b"top-secret-token".as_slice())));
        let mut many: Vec<(&[u8], &[u8])> = req4(b"GET", b"many.example", b"/").to_vec();
        many.extend(core::iter::repeat_n((b"x-pad".as_slice(), b"val".as_slice()), 16));
        let mut many_block = Vec::new();
        enc.encode_field_section(&many, &mut many_block, None);
        dec.decode_field_section(&many_block, &mut sc, 65_536).unwrap();
        assert_eq!((sc.len(), validate_h3_request(&sc, &cfg).is_ok()), (20, true));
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
            let (block, mut dec, mut sc) = (encode_forced_huffman_authority_section(authority), QpackDecoder::new(0, 0), QpackScratch::new());
            for pass in ["cold", "warm"] {
                dec.decode_field_section(&block, &mut sc, 65_536).unwrap();
                assert_eq!(sc.get(2).unwrap(), (b":authority".as_slice(), authority));
                assert!(matches!(validate_h3_request(&sc, &cfg), Err(H3Error::InvalidHeaderValue | H3Error::HeaderSecurity(_))), "{label} ({pass}) must be rejected");
            }
            let (mut frame, mut srv) = (Vec::new(), H3Connection::new_established(H3Config::new()));
            encode_h3_frame(&H3Frame::Headers { encoded_field_section: &block }, &mut frame).unwrap();
            for (sid, pass) in [(0u64, "cold"), (4u64, "warm")] {
                assert!(matches!(srv.feed_request_frame(sid, &frame, true), Err(H3Error::InvalidHeaderValue | H3Error::HeaderSecurity(_))), "{label} ({pass}) must be rejected by server");
            }
        }
        let (ok_block, mut dec, mut sc, mut ok_frame, mut srv) =
            (encode_forced_huffman_authority_section(b"api.example.com"), QpackDecoder::new(0, 0), QpackScratch::new(), Vec::new(), H3Connection::new_established(H3Config::new()));
        dec.decode_field_section(&ok_block, &mut sc, 65_536).unwrap();
        encode_h3_frame(&H3Frame::Headers { encoded_field_section: &ok_block }, &mut ok_frame).unwrap();
        assert!(validate_h3_request(&sc, &cfg).is_ok() && srv.feed_request_frame(0, &ok_frame, true).is_ok());
    }

    #[test]
    fn qpack_encoder_zero_clone_transactional_rollback_on_sink_overflow() {
        let mut enc = QpackEncoder::new(4096, true);
        let hdrs: &[(&[u8], &[u8])] = &[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"tx-rollback.example.com"),
            (b":path", b"/items/alpha"),
            (b"x-custom-token", b"value-one-for-dynamic-table"),
            (b"x-another-header", b"value-two-for-dynamic-table"),
        ];
        let (mut tiny, mut enc_inst) = ([0u8; 4], Vec::new());
        let mut sink = SliceSink::new(&mut tiny);
        assert_eq!(enc.encode_field_section_into(hdrs, &mut sink, Some(&mut enc_inst)), Err(H3Error::BufferTooSmall));
        assert_eq!((sink.as_slice().is_empty(), enc_inst.is_empty(), enc.dynamic_table().insert_count(), enc.unacked_section_count()), (true, true, 0, 0));
        let (mut out, mut inst, mut dec, mut sc) = (Vec::new(), Vec::new(), QpackDecoder::new(4096, 16), QpackScratch::new());
        enc.encode_field_section_into(hdrs, &mut out, Some(&mut inst)).unwrap();
        assert!(enc.dynamic_table().insert_count() >= 2);
        dec.feed_encoder_stream(&inst).unwrap();
        dec.decode_field_section(&out, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs.to_vec());
    }

    #[test]
    fn bounded_ext_and_pending_wt_bidi_stream_maps() {
        let cfg = H3Config::new().with_max_uni_streams(2).with_max_concurrent_streams(2).with_enable_webtransport(true);
        let mut srv = H3Connection::new_established(cfg);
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
        let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(cfg)), MemTransport::default());
        drv.connection_mut().register_webtransport_session(0).unwrap();
        for i in 1..=64u64 {
            drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: i * 4, data: &[0x40], fin: false }, |_, _| {}).unwrap();
        }
        assert_eq!(drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 65 * 4, data: &[0x40], fin: false }, |_, _| {}), Err(H3Error::MaxConcurrentStreamsExceeded));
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
        let (unest, mut cli, mut srv) =
            (H3Connection::with_role(H3Config::new(), H3Role::Server), H3Connection::with_role_established(H3Config::new(), H3Role::Client), H3Connection::with_role_established(H3Config::new(), H3Role::Server));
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
        let (mut srv2, mut ga2) = (H3Connection::with_role_established(H3Config::new(), H3Role::Server), Vec::new());
        srv2.send_goaway(8, &mut ga2).unwrap();
        assert_eq!(srv2.local_goaway_id(), Some(8));
    }

    #[test]
    fn p2_qpack_encoder_ric_buckets_high_concurrency_ack_cancel_and_increment() {
        let mut enc = QpackEncoder::new(65_536, true);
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
        let mut srv = H3Connection::new_established(H3Config::new().with_max_concurrent_streams(16));
        let hdr_wire = encode_headers_frame(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"inline.example"), (b":path", b"/v1"), (b"content-length", b"4")]);
        let mut data_2 = Vec::new();
        encode_h3_frame(&H3Frame::Data { payload: b"ab" }, &mut data_2).unwrap();
        let mut data_2_fin = Vec::new();
        encode_h3_frame(&H3Frame::Data { payload: b"cd" }, &mut data_2_fin).unwrap();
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
        let (mut enc, mut dec, mut sc) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 0), QpackScratch::new());
        let hdrs1: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"warm.example"), (b":path", b"/a"), (b"x-tag", b"v1")];
        let (mut enc_stream, mut block1) = (Vec::new(), Vec::new());
        enc.encode_field_section(hdrs1, &mut block1, Some(&mut enc_stream));
        dec.feed_encoder_stream(&enc_stream).unwrap();
        let ric1 = dec.decode_field_section(&block1, &mut sc, 65_536).unwrap();
        assert!(ric1 > 0 && sc.iter().collect::<Vec<_>>() == hdrs1);
        assert_eq!(dec.decode_field_section(&block1, &mut sc, 65_536).unwrap(), ric1);
        assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs1);
        assert_eq!(dec.decode_field_section(&block1, &mut sc, 16), Err(H3Error::FieldSectionTooLarge));
        let hdrs2: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"warm.example"), (b":path", b"/b"), (b"x-tag", b"v2")];
        let (mut enc_stream2, mut block2) = (Vec::new(), Vec::new());
        enc.encode_field_section(hdrs2, &mut block2, Some(&mut enc_stream2));
        dec.feed_encoder_stream(&enc_stream2).unwrap();
        let ric2 = dec.decode_field_section(&block2, &mut sc, 65_536).unwrap();
        assert!(ric2 > ric1 && sc.iter().collect::<Vec<_>>() == hdrs2);
        assert_eq!(dec.decode_field_section(&block1, &mut sc, 65_536).unwrap(), ric1);
        assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs1);
    }

    #[test]
    fn wave24d_ric_buckets_many_distinct_blocked_streams_btreemap() {
        const N: u64 = 2048;
        let mut enc = QpackEncoder::new(512 * 1024, true);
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
    fn wave24d_single_buffer_static_table_lazy_decoder_table_and_single_pass_capsule_reader() {
        let base = QPACK_STATIC_TABLE[0].0.as_ptr() as usize;
        let mut max_end = base;
        for &(n, v) in &QPACK_STATIC_TABLE {
            for s in [n, v] {
                if !s.is_empty() {
                    let p = s.as_ptr() as usize;
                    assert!(p >= base);
                    max_end = max_end.max(p + s.len());
                }
            }
        }
        assert!(max_end - base <= 2048, "QPACK_STATIC_TABLE must slice a single packed .rodata buffer (span={})", max_end - base);
        let mut tbl = QpackDynamicTable::new(4096);
        assert_eq!(tbl.find(b"x-lazy", b"v1"), None);
        assert_eq!(tbl.insert(b"x-lazy", b"v1").unwrap(), 0);
        assert_eq!(tbl.find(b"x-lazy", b"v1"), Some((0, true)));
        assert_eq!(tbl.find(b"x-lazy", b"v2"), Some((0, false)));
        let (mut dec, mut enc, mut enc_stream, mut fs) = (QpackDecoder::new(4096, 4), QpackEncoder::new(4096, true), Vec::new(), Vec::new());
        enc.encode_field_section(&[(b"x-dec-only", b"val-1")], &mut fs, Some(&mut enc_stream));
        dec.feed_encoder_stream(&enc_stream).unwrap();
        assert_eq!(dec.dynamic_table().find(b"x-dec-only", b"val-1"), Some((0, true)));
        let mut wire = Vec::new();
        encode_capsule(&Capsule::Datagram { payload: b"hello-capsule" }, &mut wire).unwrap();
        encode_capsule(&Capsule::CloseWebTransportSession { error_code: 42, message: b"done" }, &mut wire).unwrap();
        encode_capsule(&Capsule::DrainWebTransportSession, &mut wire).unwrap();
        for split_mode in 0..3 {
            let (mut reader, mut out) = (CapsuleReader::new(64), Vec::new());
            let mut feed_part = |part: &[u8]| reader.feed_webtransport(part, |c| out.push((c.capsule_type(), c.payload().to_vec()))).unwrap();
            match split_mode {
                0 => {
                    for b in wire.chunks(1) {
                        feed_part(b);
                    }
                }
                1 => {
                    feed_part(&wire[..5]);
                    feed_part(&wire[5..17]);
                    feed_part(&wire[17..]);
                }
                _ => {
                    feed_part(&wire);
                }
            }
            reader.finish().unwrap();
            assert_eq!(out, vec![(0, b"hello-capsule".to_vec()), (0x2843, b"done".to_vec()), (0x78ae, Vec::new())]);
        }
        let mut big = Vec::new();
        encode_capsule(&Capsule::Datagram { payload: &[0xaa; 65] }, &mut big).unwrap();
        assert_eq!(CapsuleReader::new(64).feed(&big[..4], |_| {}), Err(H3Error::FrameTooLarge));
    }

    #[test]
    fn wave26d3_varint_boundaries_and_32_slot_stream_registry() {
        // 1. Varint exact boundaries, overflow, BufferTooSmall, and short-slice truncation.
        for (v, expected_len) in [(0u64, 1), (63, 1), (64, 2), (16_383, 2), (16_384, 4), (1_073_741_823, 4), (1_073_741_824, 8), (MAX_VARINT, 8)] {
            assert_eq!(varint_len(v), Some(expected_len));
            let mut buf = [0u8; 8];
            let n = encode_varint(v, &mut buf).unwrap();
            assert_eq!(n, expected_len);
            assert_eq!(decode_varint(&buf[..n]).unwrap(), (v, n));
            assert_eq!(decode_varint(&buf).unwrap(), (v, n));
            if n > 1 {
                assert_eq!(decode_varint(&buf[..n - 1]), Err(H3Error::Incomplete));
            }
            assert_eq!(encode_varint(v, &mut buf[..n - 1]), Err(H3Error::BufferTooSmall));
            let mut vbuf = Vec::new();
            assert_eq!(encode_varint_vec(v, &mut vbuf).unwrap(), n);
            assert_eq!(&vbuf[..], &buf[..n]);
        }
        assert_eq!((varint_len(MAX_VARINT + 1), encode_varint(MAX_VARINT + 1, &mut [0u8; 8]), decode_varint(&[])), (None, Err(H3Error::VarIntOverflow), Err(H3Error::Incomplete)));

        // 2. 32-slot StreamRegistry: 32 concurrent streams, mod-32 collisions, mid-chain deletion, and overflow spill.
        let mut conn = H3Connection::new_established(H3Config::new().with_max_concurrent_streams(64));
        let (mut enc, mut fs) = (QpackEncoder::new(0, true), Vec::new());
        enc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"reg.example"), (b":path", b"/s"), (b"content-length", b"4")], &mut fs, None);
        let hdr_wire = mk_frame(&H3Frame::Headers { encoded_field_section: &fs });
        let data_wire = mk_data(b"1234");
        // Open 32 distinct streams (fills all 32 inline slots).
        for i in 0..32u64 {
            conn.feed_request_frame(i * 4, &hdr_wire, false).unwrap();
        }
        assert_eq!(conn.active_stream_count(), 32);
        // Open 5 more streams that collide on slot 0 (sid = 128, 256, 384, 512, 640 -> spills to overflow IntMap).
        for k in 1..=5u64 {
            conn.feed_request_frame(k * 128, &hdr_wire, false).unwrap();
        }
        assert_eq!(conn.active_stream_count(), 37);
        // Delete a mid-probe-chain stream (sid = 4, 128) and verify remaining collided streams still resolve and finish cleanly.
        conn.reset_request_stream(4);
        conn.reset_request_stream(128);
        assert_eq!(conn.active_stream_count(), 35);
        for i in 0..32u64 {
            if i != 1 {
                conn.feed_request_frame(i * 4, &data_wire, true).unwrap();
            }
        }
        for k in 2..=5u64 {
            conn.feed_request_frame(k * 128, &data_wire, true).unwrap();
        }
        assert_eq!(conn.active_stream_count(), 0);
    }

    #[test]
    fn qpack_mixed_dynamic_and_literal_inline_decode_and_varied_requests() {
        let (mut enc, mut dec, mut sc) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 0), QpackScratch::new());
        let (mut enc_stream, mut seed_blk) = (Vec::new(), Vec::new());
        let seed: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"mixed.example"), (b":path", b"/seed"), (b"user-agent", b"marbhttp-h3/0.1"), (b"x-tenant", b"acme-prod")];
        enc.encode_field_section(seed, &mut seed_blk, Some(&mut enc_stream));
        dec.feed_encoder_stream(&enc_stream).unwrap();
        dec.decode_field_section(&seed_blk, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), seed);

        // 64 distinct mixed dynamic + static (>=63 included) + literal Huffman requests.
        let (mut blocks, mut paths, mut rids) = (Vec::with_capacity(64), Vec::with_capacity(64), Vec::with_capacity(64));
        for i in 0..64usize {
            paths.push(format!("/v2/items/{i:04}/details?page={}", i % 7));
            rids.push(format!("req-mixed-{i:08x}-trace"));
        }
        let mut stat_enc = QpackEncoder::new(0, true);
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
            // Dynamic-indexed + literal-only (no new dynamic inserts) exercises mixed inline hot loop.
            let mut blk = Vec::new();
            enc.encode_field_section(hdrs, &mut blk, None);
            let ric = dec.decode_field_section(&blk, &mut sc, 65_536).unwrap();
            assert!(ric > 0);
            assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs);
            let head = validate_h3_request(&sc, &SecureConfig::new()).unwrap();
            assert_eq!((head.header_count, head.path(&sc)), (hdrs.len(), Some(paths[i].as_bytes())));
            blocks.push(blk);

            // Also exercise static+literal varied path (2-hit admission avoids thrashing).
            let mut sblk = Vec::new();
            stat_enc.encode_field_section(hdrs, &mut sblk, None);
            assert_eq!(dec.decode_field_section(&sblk, &mut sc, 65_536).unwrap(), 0);
            assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs);
        }
        // Repeating the same mixed block >= 3 times warms 2-hit admission and returns identical headers.
        for _ in 0..4 {
            let ric = dec.decode_field_section(&blocks[0], &mut sc, 65_536).unwrap();
            assert!(ric > 0);
            assert_eq!(sc.len(), 8);
            assert_eq!(validate_h3_request(&sc, &SecureConfig::new()).unwrap().path(&sc), Some(paths[0].as_bytes()));
        }
    }

    #[test]
    fn qpack_varied_encode_two_hit_admission_and_cache_hits() {
        let (mut stat_enc, mut dyn_enc, mut stat_dec, mut dyn_dec, mut sc) = (QpackEncoder::new(0, true), QpackEncoder::new(4096, true), QpackDecoder::new(0, 0), QpackDecoder::new(4096, 0), QpackScratch::new());
        let (mut out, mut enc_stream) = (Vec::new(), Vec::new());
        for i in 0..64usize {
            let path = format!("/api/v1/orders/{i:04}?fmt=json");
            let rid = format!("corr-{i:06}-abcdef");
            let hdrs: &[(&[u8], &[u8])] =
                &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"enc.example"), (b":path", path.as_bytes()), (b"content-type", b"application/json"), (b"x-request-id", rid.as_bytes())];
            out.clear();
            stat_enc.encode_field_section(hdrs, &mut out, None);
            stat_dec.decode_field_section(&out, &mut sc, 65_536).unwrap();
            assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs);

            out.clear();
            enc_stream.clear();
            dyn_enc.encode_field_section(hdrs, &mut out, Some(&mut enc_stream));
            if !enc_stream.is_empty() {
                dyn_dec.feed_encoder_stream(&enc_stream).unwrap();
            }
            dyn_dec.decode_field_section(&out, &mut sc, 65_536).unwrap();
            assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs);
        }
        // Repeated encode warms 2-hit section cache and stays exact even if caller mutates buffer contents.
        let mut dyn_path = *b"/api/v1/orders/same?v=1";
        for iter in 0..5usize {
            if iter == 4 {
                dyn_path[22] = b'2';
            }
            let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"enc.example"), (b":path", &dyn_path), (b"accept", b"application/json")];
            out.clear();
            stat_enc.encode_field_section(hdrs, &mut out, None);
            stat_dec.decode_field_section(&out, &mut sc, 65_536).unwrap();
            assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs);
        }
    }

    #[test]
    fn h3_conn_fused_outbound_validation_roundtrip_and_rollback() {
        let mut cli = H3Connection::new_client_established(H3Config::new());
        let mut srv = H3Connection::new_established(H3Config::new());
        let mut wire = Vec::new();
        let req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fused.example"), (b":path", b"/health"), (b"accept", b"application/json"), (b"x-trace", b"t-1")];
        // Repeated valid requests exercise miss -> 2-hit admission -> cached OutboundMeta hit.
        for i in 0..4u64 {
            wire.clear();
            let n = cli.encode_headers(i * 4, req, &mut wire, None).unwrap();
            assert_eq!(n, wire.len());
            let (ev, consumed) = srv.feed_request_frame(i * 4, &wire, true).unwrap();
            assert_eq!(consumed, wire.len());
            assert!(matches!(ev, H3Event::RequestHeaders { head, .. } if head.header_count == req.len()));
        }
        // Varied requests exercise single-pass fused validation + LitSlot provenance flags.
        for i in 4..12u64 {
            wire.clear();
            let p = format!("/items/{i}");
            let vreq: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fused.example"), (b":path", p.as_bytes()), (b"accept", b"application/json"), (b"x-trace", b"t-1")];
            cli.encode_headers(i * 4, vreq, &mut wire, None).unwrap();
            let (ev, _) = srv.feed_request_frame(i * 4, &wire, true).unwrap();
            assert!(matches!(ev, H3Event::RequestHeaders { head, .. } if head.path(srv.header_scratch()) == Some(p.as_bytes())));
        }
        // Error rollback: output buffer must remain completely untouched on validation or sink errors.
        let sentinel = b"SENTINEL";
        for (bad, exp) in [
            (&[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"fused.example"), (b":path", b"/ok"), (b"connection", b"keep-alive")][..], H3Error::ForbiddenHeader),
            (&[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":path", b"/no-auth")][..], H3Error::HeaderSecurity(marbhttp_header_secure::SecureError::MissingHost)),
            (&[(b":status".as_slice(), b"200".as_slice())][..], H3Error::InvalidPseudoHeader),
        ] {
            let mut out = sentinel.to_vec();
            assert_eq!(cli.encode_headers(64, bad, &mut out, None), Err(exp));
            assert_eq!(&out[..], sentinel);
        }
        let mut tiny = [0u8; 4];
        assert_eq!(cli.encode_headers(68, req, &mut SliceSink::new(&mut tiny), None), Err(H3Error::BufferTooSmall));
        // Server response + trailers + push headers/trailers through fused path.
        let resp: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"content-type", b"application/json"), (b"x-srv", b"ok")];
        let trl: &[(&[u8], &[u8])] = &[(b"x-checksum", b"abc123")];
        for i in 0..3u64 {
            wire.clear();
            srv.encode_headers(i * 4, resp, &mut wire, None).unwrap();
            srv.encode_trailers(i * 4, trl, &mut wire, None).unwrap();
            let (ev1, n1) = cli.feed_response_frame(i * 4, &wire, false).unwrap();
            assert!(matches!(ev1, H3Event::Response { head, .. } if head.status == 200));
            let (ev2, n2) = cli.feed_response_frame(i * 4, &wire[n1..], true).unwrap();
            assert!(matches!(ev2, H3Event::Trailers { .. }) && n1 + n2 == wire.len());
        }
        wire.clear();
        srv.encode_push_headers(3, resp, &mut wire, None).unwrap();
        srv.encode_push_trailers(3, trl, &mut wire, None).unwrap();
        assert!(!wire.is_empty());
        let mut bad_trl_out = sentinel.to_vec();
        assert_eq!(srv.encode_trailers(0, &[(b"content-length", b"5")], &mut bad_trl_out, None), Err(H3Error::ForbiddenHeader));
        assert_eq!(&bad_trl_out[..], sentinel);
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

    use crate::common::{feed_uni_ok, mk_frame, mk_settings, mk_uni, MockTransport as SecTransport};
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
        let (cfg, dyn_inserts) = (H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4), encode_dyn_inserts(4096, &[(b"x-safe", b"ok"), (b":path", b"/safe")]));
        let bad_values: &[&[u8]] = &[b"ok\r\nX-Injected: evil", b"ok\nevil", b"ok\revil", b"ok\0evil", b" leading-sp", b"trailing-sp ", b"\tleading-tab", b"trailing-tab\t"];
        let bad_paths: &[&[u8]] = &[b"/ok HTTP/1.1", b"/ok\r\nHost: evil", b"/ok\0smuggle"];
        for post_base in [false, true] {
            let ok_req = mk_frame(&H3Frame::Headers { encoded_field_section: &build_dyn_req_block(post_base, b"/clean", b"clean") });
            for &bad_val in bad_values {
                let (mut srv, mut cli, mut tsrv) = (H3Connection::new_established(cfg), H3Connection::new_client_established(cfg), H3Connection::new_established(cfg));
                for c in [&mut srv, &mut cli, &mut tsrv] {
                    c.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
                }
                assert_eq!(srv.feed_request_frame(0, &mk_frame(&H3Frame::Headers { encoded_field_section: &build_dyn_req_block(post_base, b"/clean", bad_val) }), true), Err(H3Error::InvalidHeaderValue));
                assert_eq!(cli.feed_response_frame(0, &mk_frame(&H3Frame::Headers { encoded_field_section: &build_dyn_resp_block(post_base, bad_val) }), true), Err(H3Error::InvalidHeaderValue));
                assert!(tsrv.feed_request_frame(0, &ok_req, false).is_ok());
                assert_eq!(tsrv.feed_request_frame(0, &mk_frame(&H3Frame::Headers { encoded_field_section: &build_dyn_trailer_block(post_base, bad_val) }), true), Err(H3Error::InvalidHeaderValue));
            }
            for &bad_path in bad_paths {
                let mut srv = H3Connection::new_established(cfg);
                srv.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
                assert!(matches!(
                    srv.feed_request_frame(0, &mk_frame(&H3Frame::Headers { encoded_field_section: &build_dyn_req_block(post_base, bad_path, b"clean") }), true),
                    Err(H3Error::InvalidHeaderValue | H3Error::HeaderSecurity(_))
                ));
            }
            let (mut srv, mut cli) = (H3Connection::new_established(cfg), H3Connection::new_client_established(cfg));
            srv.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
            cli.feed_qpack_encoder_stream(&dyn_inserts).unwrap();
            let (r_blk, t_blk, resp_blk) = (build_dyn_req_block(post_base, b"/clean/path", b"clean-val"), build_dyn_trailer_block(post_base, b"clean-trailer"), build_dyn_resp_block(post_base, b"clean-resp-val"));
            assert!(matches!(srv.feed_request_frame(0, &mk_frame(&H3Frame::Headers { encoded_field_section: &r_blk }), false).unwrap().0, H3Event::RequestHeaders { .. }));
            assert!(matches!(srv.feed_request_frame(0, &mk_frame(&H3Frame::Headers { encoded_field_section: &t_blk }), true).unwrap().0, H3Event::Trailers { .. }));
            assert!(matches!(cli.feed_response_frame(0, &mk_frame(&H3Frame::Headers { encoded_field_section: &resp_blk }), true).unwrap().0, H3Event::Response { .. }));
        }
    }

    #[test]
    fn p1a_decoder_stream_out_capped_when_no_local_decoder_stream() {
        let cap = 64usize;
        let mut srv = H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4).with_max_total_buffered_bytes(cap));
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
        let mut srv = H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4).with_max_total_buffered_bytes(64));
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
        let mut cli = H3Connection::new_client_established(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4));
        cli.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 4 }])).unwrap();
        let (mut drv, mut tr) = (H3TransportDriver::new(cli), SecTransport { fail_bidi_stream_id: Some(0), ..SecTransport::default() });
        drv.set_local_qpack_encoder_stream(6);
        let hdrs: [(&[u8], &[u8]); 5] = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"sync.example"), (b":path", b"/first"), (b"x-commit-test", b"alpha-1")];
        assert_eq!(drv.send_request(&mut tr, 0, &hdrs, None, true), Err(H3Error::StreamStopped));
        assert!(drv.has_pending_writes() && crate::common::uni_bytes(&tr.uni, 6).is_empty());
        assert!(drv.flush_pending(&mut tr).unwrap() > 0 && !drv.has_pending_writes() && drv.send_request(&mut tr, 4, &hdrs, None, true).unwrap() > 0);
        let enc_stream = crate::common::uni_bytes(&tr.uni, 6);
        assert_eq!(enc_stream[0], 0x02);
        let mut peer = QpackDecoder::new(4096, 4);
        assert_eq!((peer.feed_encoder_stream(&enc_stream[1..]).unwrap(), peer.dynamic_table().insert_count()), (enc_stream.len() - 1, drv.connection().encoder().dynamic_table().insert_count()));
        let bidi4 = crate::common::bidi_stream(&tr.bidi, 4).0;
        let (H3Frame::Headers { encoded_field_section }, _) = parse_h3_frame(&bidi4, 65536).unwrap() else { panic!("expected HEADERS") };
        let mut scratch = QpackScratch::new();
        assert!(peer.decode_field_section(encoded_field_section, &mut scratch, 65536).unwrap() > 0 && scratch.iter().any(|(n, v)| n == b"x-commit-test" && v == b"alpha-1"));
    }

    #[test]
    fn p1b_encoder_backpressure_prevents_unflushed_dynamic_references() {
        let mut cli = H3Connection::new_client_established(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(64));
        cli.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 64 }])).unwrap();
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
        let (mut fresh_peer, mut scratch) = (QpackDecoder::new(4096, 64), QpackScratch::new());
        assert_eq!(fresh_peer.decode_field_section(encoded_field_section, &mut scratch, 65536).unwrap(), 0);
        assert!(scratch.iter().any(|(n, v)| n == b"x-fill-header" && v == prev_val.as_bytes()));
    }

    #[test]
    fn p1c_uni_and_control_entrypoints_enforce_app_data_level() {
        let mut cfg = H3Config::new().with_qpack_max_table_capacity(4096);
        cfg.enable_h3_datagram = true;
        let (settings_bytes, goaway_bytes, mut tmp) = (mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }]), mk_frame(&H3Frame::GoAway { id: 0 }), Vec::new());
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
            let (mut enc, mut dec, mut sc, mut fs, mut enc_stream) = (QpackEncoder::new(cap, true), QpackDecoder::new(cap, 16), QpackScratch::new(), Vec::new(), Vec::new());
            enc.encode_field_section(SENSITIVE, &mut fs, (cap > 0).then_some(&mut enc_stream));
            assert_eq!(enc.dynamic_table().len(), 0);
            if cap > 0 && !enc_stream.is_empty() {
                dec.feed_encoder_stream(&enc_stream).unwrap();
            }
            assert_eq!((dec.dynamic_table().len(), dec.decode_field_section(&fs, &mut sc, 65_536).unwrap(), sc.len()), (0, 0, SENSITIVE.len()));
            for (i, &(n, v)) in SENSITIVE.iter().enumerate() {
                assert_eq!((sc.get(i), sc.is_never_indexed(i)), (Some((n, v)), true));
            }
        }
        for mode in [IndexingMode::Indexed, IndexingMode::WithoutIndexing, IndexingMode::NeverIndexed] {
            let (mut enc, mut dec, mut sc, mut fs, mut enc_stream) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 16), QpackScratch::new(), Vec::new(), Vec::new());
            enc.encode_field_section_with_modes(&[(b"x-api-key", b"sk-mode-test", mode), (b"X-API-Key", b"sk-mode-upper", mode), (b"x-safe", b"indexable-val", IndexingMode::Indexed)], &mut fs, Some(&mut enc_stream));
            assert_eq!(enc.dynamic_table().len(), 1);
            dec.feed_encoder_stream(&enc_stream).unwrap();
            dec.decode_field_section(&fs, &mut sc, 65_536).unwrap();
            assert_eq!((sc.is_never_indexed(0), sc.is_never_indexed(1), sc.is_never_indexed(2)), (true, true, false));
        }
    }

    #[test]
    fn wave26d3_p0_qpack_decoder_cache_confusion_and_65535_oob() {
        let (mut enc, mut dec, mut sc) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 16), QpackScratch::new());
        let mut enc_stream = Vec::new();
        let d1_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.example"), (b":path", b"/one"), (b"x-tenant", b"tenant-alpha")];
        let mut d1_wire = Vec::new();
        enc.encode_field_section(d1_hdrs, &mut d1_wire, Some(&mut enc_stream));
        let long_val = vec![b'b'; 160];
        let d2_hdrs: Vec<(&[u8], &[u8])> = vec![(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"b.example"), (b":path", b"/two"), (b"x-tenant", b"tenant-beta"), (b"authorization", long_val.as_slice())];
        let mut d2_wire = Vec::new();
        enc.encode_field_section(&d2_hdrs, &mut d2_wire, Some(&mut enc_stream));
        assert!(d2_wire.len() > 128, "d2 must exceed DYN_CACHE_WIRE_MAX (128)");
        dec.feed_encoder_stream(&enc_stream).unwrap();

        // 1. D1 -> D2 (>128B) -> D1 must return D1's headers, never D2's!
        dec.decode_field_section(&d1_wire, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), d1_hdrs);
        dec.decode_field_section(&d2_wire, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), d2_hdrs);
        dec.decode_field_section(&d1_wire, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), d1_hdrs);

        // 2. D1 -> short static -> D1 must return D1's headers!
        let short_static = [0x00u8, 0x00, 0xd1, 0xd7, 0xc1];
        dec.decode_field_section(&short_static, &mut sc, 65_536).unwrap();
        assert_eq!(sc.len(), 3);
        dec.decode_field_section(&d1_wire, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), d1_hdrs);

        // 3. Oversize static-literal (>256B, setting INVALID_WIRE_LEN = 65535) followed by a 65535-byte body must not panic!
        let mut big_val = vec![b'x'; 300];
        let mut enc0 = QpackEncoder::new(0, false);
        let mut over_wire = Vec::new();
        enc0.encode_field_section(&[(b"x-big", big_val.as_slice())], &mut over_wire, None);
        assert!(over_wire.len() > 260);
        dec.decode_field_section(&over_wire, &mut sc, 65_536).unwrap();
        let mut bomb = vec![0x00u8, 0x00];
        bomb.resize(2 + usize::from(u16::MAX), 0xd1);
        let res = dec.decode_field_section(&bomb, &mut sc, 65_536);
        assert_eq!(res, Err(H3Error::FieldSectionTooLarge));
        big_val.clear();
    }

    #[test]
    fn wave26d3_qpack_encoder_mutated_buffer_partial_miss_and_dyn_max_val() {
        // 1. Mutated-in-place header slice never gets a false cache hit (static-only and warm dynamic).
        for cap in [0usize, 4096] {
            let (mut enc, mut dec, mut sc) = (QpackEncoder::new(cap, true), QpackDecoder::new(cap, 16), QpackScratch::new());
            let mut val_buf = *b"req-0192837465abcdef";
            let (mut fs1, mut fs2, mut enc_s) = (Vec::new(), Vec::new(), Vec::new());
            let h1: [(&[u8], &[u8]); 4] = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b"x-id", &val_buf)];
            enc.encode_field_section(&h1, &mut fs1, (cap > 0).then_some(&mut enc_s));
            if cap > 0 {
                dec.feed_encoder_stream(&enc_s).unwrap();
                enc_s.clear();
            }
            // Warm cache once more, then mutate val_buf in place!
            fs1.clear();
            enc.encode_field_section(&h1, &mut fs1, (cap > 0).then_some(&mut enc_s));
            val_buf[19] = b'Z';
            let h2: [(&[u8], &[u8]); 4] = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b"x-id", &val_buf)];
            enc.encode_field_section(&h2, &mut fs2, (cap > 0).then_some(&mut enc_s));
            if cap > 0 && !enc_s.is_empty() {
                dec.feed_encoder_stream(&enc_s).unwrap();
            }
            dec.decode_field_section(&fs2, &mut sc, 65_536).unwrap();
            assert_eq!(sc.get(3), Some((b"x-id".as_slice(), val_buf.as_slice())));
        }

        // 2. Resumable partial-miss warm dynamic encode (warm prefix + new trailing header).
        let (mut enc, mut dec, mut sc, mut enc_s, mut fs) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 16), QpackScratch::new(), Vec::new(), Vec::new());
        let base_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"warm.example"), (b":path", b"/api"), (b"x-warm", b"yes")];
        enc.encode_field_section(base_hdrs, &mut fs, Some(&mut enc_s));
        dec.feed_encoder_stream(&enc_s).unwrap();
        enc_s.clear();
        fs.clear();
        let mixed: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"warm.example"), (b":path", b"/api"), (b"x-warm", b"yes"), (b"x-fresh", b"brand-new")];
        enc.encode_field_section(mixed, &mut fs, Some(&mut enc_s));
        dec.feed_encoder_stream(&enc_s).unwrap();
        dec.decode_field_section(&fs, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), mixed);

        // 3. Dynamic :method / :scheme must respect SecureConfig::max_value via unified FastReqAcc.
        let (mut dec2, mut enc2, mut enc_s2, mut fs2, mut sc2) = (QpackDecoder::new(4096, 16), QpackEncoder::new(4096, true), Vec::new(), Vec::new(), QpackScratch::new());
        let req: &[(&[u8], &[u8])] = &[(b":method", b"OPTIONS"), (b":scheme", b"https"), (b":authority", b"a.b"), (b":path", b"/")];
        enc2.encode_field_section(req, &mut fs2, Some(&mut enc_s2));
        dec2.feed_encoder_stream(&enc_s2).unwrap();
        dec2.decode_field_section(&fs2, &mut sc2, 65_536).unwrap();
        let mut cfg = marbhttp_header_secure::SecureConfig::new();
        cfg.max_value = 6; // "OPTIONS" is 7 bytes -> must be rejected!
        assert_eq!(validate_h3_request(&sc2, &cfg), Err(H3Error::HeaderSecurity(marbhttp_header_secure::SecureError::TooLarge)));
    }
}

mod qpack_security {

    use crate::common::{drv_tr, feed_bidi_ok, mk_hdrs_raw, srv_cfg};
    use marbhttp_h3::*;
    use marbhttp_header_secure::{SecureConfig, SliceSink};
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
        let (mut enc, mut inst, mut dummy_fs) = (QpackEncoder::new(enc_table_cap, false), Vec::new(), Vec::new());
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

    #[test]
    fn qpack_ric_nonzero_rejects_crlf_in_literal_method_and_scheme() {
        let inst = seed_dynamic_entry(4096, b"x-seed", b"1");
        let cases = [
            ric2_req(Some((true, b"GET\r\nX-Injected: 1")), None, b"sec.example"),
            ric2_req(None, Some((true, b"https\r\nX-Injected: 1")), b"sec.example"),
            ric2_req(Some((false, b"POST\r\nX-Bad: 1")), None, b"sec.example"),
            ric2_req(None, Some((false, b"http\r\nX-Bad: 1")), b"sec.example"),
        ];
        for (i, fs) in cases.iter().enumerate() {
            let mut s = srv_cfg(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16));
            s.feed_qpack_encoder_stream(&inst).unwrap();
            let frame = mk_hdrs_raw(fs);
            let res = s.feed_request_frame((i as u64) * 4, &frame, true);
            assert_eq!(res, Err(H3Error::InvalidHeaderValue), "case {i}: CRLF in literal pseudo-header with RIC>=1 must be rejected, got {res:?}");
        }
    }

    #[test]
    fn qpack_ric_nonzero_rejects_literal_connect_with_scheme_and_path() {
        let inst = seed_dynamic_entry(4096, b"x-seed", b"1");
        for (i, fs) in [ric2_req(Some((true, b"CONNECT")), None, b"proxy.example:443"), ric2_req(Some((false, b"CONNECT")), None, b"proxy.example:443")].iter().enumerate() {
            let mut s = srv_cfg(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16));
            s.feed_qpack_encoder_stream(&inst).unwrap();
            assert_eq!(s.feed_request_frame(0, &mk_hdrs_raw(fs), false), Err(H3Error::InvalidPseudoHeader), "case {i}: literal CONNECT with :scheme/:path must fail");
        }
    }

    #[test]
    fn qpack_ric_nonzero_enforces_head_framing_for_literal_head() {
        let inst = seed_dynamic_entry(4096, b"x-seed", b"1");
        for (i, fs) in [ric2_req(Some((true, b"HEAD")), None, b"head.example"), ric2_req(Some((false, b"HEAD")), None, b"head.example")].iter().enumerate() {
            let (mut drv, mut tr) = drv_tr(srv_cfg(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16)));
            drv.connection_mut().feed_qpack_encoder_stream(&inst).unwrap();
            let frame = mk_hdrs_raw(fs);
            feed_bidi_ok(&mut drv, &mut tr, 0, &frame, true).unwrap();
            drv.send_response(&mut tr, 0, &[(b":status", b"200"), (b"content-length", b"4096")], None, true).unwrap();
            feed_bidi_ok(&mut drv, &mut tr, 4, &frame, true).unwrap();
            assert_eq!(
                drv.send_response(&mut tr, 4, &[(b":status", b"200"), (b"content-length", b"5")], Some(b"hello"), true),
                Err(H3Error::ContentLengthMismatch),
                "case {i}: literal HEAD must reject non-empty response body"
            );
        }
    }

    #[test]
    fn qpack_indexed_dynamic_pseudo_headers_succeed_and_preserve_is_head() {
        let (mut enc, mut inst) = (QpackEncoder::new(4096, false), Vec::new());
        enc.set_max_table_capacity(4096, Some(&mut inst));
        inst.extend_from_slice(&[0xc0 | 15, 4]);
        inst.extend_from_slice(b"HEAD");
        inst.extend_from_slice(&[0xc0 | 22, 5]);
        inst.extend_from_slice(b"https");
        let mut fs = vec![0x03, 0x00, 0x81, 0x80];
        encode_lit_static_name(&mut fs, 0, b"dyn-head.example");
        fs.push(0xc0 | 1);
        let (mut drv, mut tr) = drv_tr(srv_cfg(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16)));
        drv.connection_mut().feed_qpack_encoder_stream(&inst).unwrap();
        let (frame, mut saw_head) = (mk_hdrs_raw(&fs), false);
        drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &frame, fin: true }, |ev, c| {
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
        let hdrs_a: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"longval.example"), (b":path", b"/long"), (b"x-long-value", val_a)];
        let hdrs_b: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"longval.example"), (b":path", b"/long"), (b"x-long-value", val_b)];
        for cap in [0usize, 4096] {
            let (mut enc, mut dec, mut sc, mut out_a, mut out_b, mut es) = (QpackEncoder::new(cap, true), QpackDecoder::new(cap, 4), QpackScratch::new(), Vec::new(), Vec::new(), Vec::new());
            for _ in 0..3 {
                out_a.clear();
                es.clear();
                enc.encode_field_section(hdrs_a, &mut out_a, (cap > 0).then_some(&mut es));
                if !es.is_empty() {
                    dec.feed_encoder_stream(&es).unwrap();
                }
                dec.decode_field_section(&out_a, &mut sc, 65_536).unwrap();
                assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs_a);
            }
            out_b.clear();
            es.clear();
            enc.encode_field_section(hdrs_b, &mut out_b, (cap > 0).then_some(&mut es));
            if !es.is_empty() {
                dec.feed_encoder_stream(&es).unwrap();
            }
            assert_ne!(out_a, out_b);
            dec.decode_field_section(&out_b, &mut sc, 65_536).unwrap();
            assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs_b);
        }
    }

    #[test]
    fn qpack_decode_inline_spill_preserves_validation_provenance() {
        let (mut enc, mut dec, mut sc, mut blk) = (QpackEncoder::new(0, true), QpackDecoder::new(0, 0), QpackScratch::new(), Vec::new());
        let vals: Vec<String> = (0..20usize).map(|i| format!("value-padding-to-exceed-512-byte-inline-buffer-{i:04}")).collect();
        let mut hdrs: Vec<(&[u8], &[u8])> = vec![(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"spill.example"), (b":path", b"/spill-test")];
        for v in &vals {
            hdrs.push((b"x-custom-spill", v.as_bytes()));
        }
        enc.encode_field_section(&hdrs, &mut blk, None);
        dec.decode_field_section(&blk, &mut sc, 65_536).unwrap();
        assert_eq!((sc.len(), validate_h3_request(&sc, &SecureConfig::new()).unwrap().header_count), (hdrs.len(), hdrs.len()));
        for (extra, exp) in [((b"connection".as_slice(), b"keep-alive".as_slice()), H3Error::ForbiddenHeader), ((b"x-bad-val", b"ok\r\nevil: 1"), H3Error::InvalidHeaderValue)] {
            let mut bad = hdrs.clone();
            bad.push(extra);
            blk.clear();
            enc.encode_field_section(&bad, &mut blk, None);
            dec.decode_field_section(&blk, &mut sc, 65_536).unwrap();
            assert_eq!(validate_h3_request(&sc, &SecureConfig::new()), Err(exp));
        }
        // Direct coverage for QpackDecoder::max_blocked_streams and QpackEncoder::max_blocked_streams.
        let dec_b = QpackDecoder::new(4096, 17);
        assert_eq!(dec_b.max_blocked_streams(), 17);
        let mut enc_b = QpackEncoder::new(4096, true);
        assert_eq!(enc_b.max_blocked_streams(), u64::MAX);
        enc_b.set_max_blocked_streams(23);
        assert_eq!(enc_b.max_blocked_streams(), 23);
    }

    #[test]
    fn qpack_single_pass_encoder_transactional_rollback_and_post_base_roundtrip() {
        let (mut enc, mut dec, mut sc, mut tiny, mut es, mut fs) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 8), QpackScratch::new(), [0u8; 4], Vec::new(), Vec::new());
        let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"singlepass.example"), (b":path", b"/v1/items/42"), (b"x-alpha", b"first-value"), (b"x-beta", b"second-value")];
        assert_eq!(enc.encode_field_section_for_stream_into(0, hdrs, &mut SliceSink::new(&mut tiny), Some(&mut es)), Err(H3Error::BufferTooSmall));
        assert!(es.is_empty() && enc.dynamic_table().insert_count() == 0 && enc.unacked_section_count() == 0);
        enc.encode_field_section_for_stream_into(0, hdrs, &mut fs, Some(&mut es)).unwrap();
        assert!(!es.is_empty() && enc.dynamic_table().insert_count() > 0 && enc.unacked_section_count() == 1);
        dec.feed_encoder_stream(&es).unwrap();
        assert_eq!(dec.decode_field_section(&fs, &mut sc, 65_536).unwrap(), enc.dynamic_table().insert_count());
        assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs);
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

        let (mut enc, mut dec, mut fs, mut es, mut sc) = (QpackEncoder::new(1024, true), QpackDecoder::new(4096, 8), Vec::new(), Vec::new(), QpackScratch::new());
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
        QpackEncoder::new(0, false).encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"accept-encoding", b"gzip, deflate, br")], &mut static_fs, None);
        dec.decode_field_section(&static_fs, &mut sc, 65_536).unwrap();
        let ((svn, svv), sprov) = (sc.static_masks(), sc.validation_provenance());
        assert!(svn != 0 && (svn, svv) == (sprov.valid_name, sprov.valid_value) && sprov.non_forbidden == svn);

        let (mut big_enc, mut big_dec, mut tiny, mut es2, mut fs2) = (QpackEncoder::new(16_384, true), QpackDecoder::new(16_384, 8), [0u8; 8], Vec::new(), Vec::new());
        let owned: Vec<(String, String)> = (0..24usize).map(|i| (format!("x-overflow-hdr-{i:02}"), format!("overflow-val-{i:02}-payload"))).collect();
        let mut hdrs_24: Vec<(&[u8], &[u8])> = vec![(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"heapmuts.example"), (b":path", b"/24")];
        for (k, v) in &owned {
            hdrs_24.push((k.as_bytes(), v.as_bytes()));
        }
        assert_eq!(big_enc.encode_field_section_for_stream_into(0, &hdrs_24, &mut SliceSink::new(&mut tiny), Some(&mut es2)), Err(H3Error::BufferTooSmall));
        assert!(big_enc.dynamic_table().insert_count() == 0 && es2.is_empty());
        big_enc.encode_field_section_for_stream_into(0, &hdrs_24, &mut fs2, Some(&mut es2)).unwrap();
        assert!(big_enc.dynamic_table().insert_count() > 16);
        big_dec.feed_encoder_stream(&es2).unwrap();
        big_dec.decode_field_section(&fs2, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs_24);
    }

    #[test]
    fn audit_over16_mixed_fast_decode_capsule_flag_and_cap_shrink() {
        let (mut enc, mut dec, mut sc, mut fs, mut es) = (QpackEncoder::new(8192, true), QpackDecoder::new(8192, 8), QpackScratch::new(), Vec::new(), Vec::new());
        let owned: Vec<(String, String)> = (0..28usize).map(|i| (format!("x-hdr-{i:02}"), format!("val-{i:02}"))).collect();
        let mut hdrs: Vec<(&[u8], &[u8])> = vec![(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"over16.example"), (b":path", b"/many")];
        for (k, v) in &owned {
            hdrs.push((k.as_bytes(), v.as_bytes()));
        }
        enc.encode_field_section(&hdrs, &mut fs, Some(&mut es));
        dec.feed_encoder_stream(&es).unwrap();
        dec.decode_field_section(&fs, &mut sc, 65_536).unwrap();
        assert_eq!((sc.len(), validate_h3_request(&sc, &SecureConfig::new()).unwrap().header_count), (32, 32));
        // Static-only >16 headers with capsule-protocol: ?1
        let mut cap_hdrs = hdrs[..20].to_vec();
        cap_hdrs.push((b"capsule-protocol", b"?1"));
        let (mut enc0, mut fs0) = (QpackEncoder::new(0, true), Vec::new());
        enc0.encode_field_section(&cap_hdrs, &mut fs0, None);
        for _ in 0..3 {
            dec.decode_field_section(&fs0, &mut sc, 65_536).unwrap();
            assert!(sc.iter().any(|(k, v)| k == b"capsule-protocol" && v == b"?1") && validate_h3_request(&sc, &SecureConfig::new()).unwrap().header_count == 21);
        }
        // Capacity shrink must emit SetDynamicTableCapacity even when 0 mutations occur
        let (mut enc_sh, mut fs_sh, mut es_sh) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
        enc_sh.encode_field_section(&[(b":method", b"GET"), (b"x-seed", b"1")], &mut fs_sh, Some(&mut es_sh));
        es_sh.clear();
        fs_sh.clear();
        enc_sh.set_max_table_capacity(0, None);
        enc_sh.encode_field_section(&[(b":method", b"GET")], &mut fs_sh, Some(&mut es_sh));
        assert!(!es_sh.is_empty(), "capacity shrink must be announced even with 0 mutations");
        let mut dec_sh = QpackDecoder::new(4096, 0);
        dec_sh.feed_encoder_stream(&es_sh).unwrap();
        assert_eq!(dec_sh.dynamic_table().capacity(), 0);
    }

    #[test]
    fn qpack_literal_name_caches_and_inline_section_ack_fast_path() {
        // 1. Literal-name cache hit/miss across Huffman & plain modes, preserving NeverIndexed (N=1) and capsule-protocol.
        for use_huff in [true, false] {
            let (mut enc, mut dec, mut sc) = (QpackEncoder::new(0, use_huff), QpackDecoder::new(0, 0), QpackScratch::new());
            for i in 0..8u32 {
                let v1 = format!("req-id-{i:04}");
                let v2 = format!("trace-{i:04}-xyz");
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
                enc.encode_field_section_with_modes(&hdrs, &mut wire, None);
                // Verify NeverIndexed bit (0x10 on literal-with-literal-name 0x20..0x3f) is present for x-trace-token.
                assert!(wire.iter().any(|&b| (b & 0xf0) == 0x30), "expected N=1 literal-name representation");
                dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
                let got: Vec<(&[u8], &[u8])> = sc.iter().collect();
                assert_eq!(got.len(), hdrs.len());
                assert_eq!(got[4], (b"x-request-id".as_slice(), v1.as_bytes()));
                assert_eq!(got[5], (b"x-trace-token".as_slice(), v2.as_bytes()));
                assert_eq!(got[6], (b"capsule-protocol".as_slice(), b"?1".as_slice()));
            }
        }

        // 2. Inline single-stream section ref slot + 1-byte SectionAck fast path, then multi-stream spill.
        let mut enc = QpackEncoder::new(4096, true);
        enc.set_max_blocked_streams(16);
        let (mut fs, mut es) = (Vec::new(), Vec::new());
        // Single-stream inline path (stream 4 -> 1-byte SectionAck = 0x84).
        enc.encode_field_section_for_stream(4, &[(b"x-inline-a", b"val-a")], &mut fs, Some(&mut es));
        assert_eq!((enc.unacked_section_count(), enc.known_received_count()), (1, 0));
        assert_eq!(enc.feed_decoder_stream(&[0x80 | 4]).unwrap(), 1);
        assert_eq!((enc.unacked_section_count(), enc.known_received_count(), enc.potentially_blocked_stream_count()), (0, 1, 0));
        // Multi-stream spill (streams 8 and 12 unacked simultaneously), then 1-byte SectionAck for both.
        fs.clear();
        enc.encode_field_section_for_stream(8, &[(b"x-inline-b", b"val-b")], &mut fs, Some(&mut es));
        fs.clear();
        enc.encode_field_section_for_stream(12, &[(b"x-inline-c", b"val-c")], &mut fs, Some(&mut es));
        assert_eq!(enc.unacked_section_count(), 2);
        assert_eq!(enc.feed_decoder_stream(&[0x80 | 8, 0x80 | 12]).unwrap(), 2);
        assert_eq!((enc.unacked_section_count(), enc.known_received_count(), enc.potentially_blocked_stream_count()), (0, 3, 0));
        // Spurious SectionAck on empty state must still fail with QpackDecoderStreamError.
        assert_eq!(enc.feed_decoder_stream(&[0x80 | 4]), Err(H3Error::QpackDecoderStreamError));
    }

    #[test]
    fn sim_evict_accounts_for_uncommitted_same_batch_dynamic_entries() {
        // Table capacity = 128 bytes. Seed with one committed entry (size 32 + 10 + 22 = 64 bytes), unreferenced.
        let mut enc = QpackEncoder::new(128, false);
        let mut dec = QpackDecoder::new(128, 16);
        let (mut fs, mut es, mut sc) = (Vec::new(), Vec::new(), QpackScratch::new());
        enc.encode_field_section(&[(b"x-seed-key", b"0123456789012345678901")], &mut fs, Some(&mut es));
        assert_eq!(dec.feed_encoder_stream(&es).unwrap(), es.len());
        dec.decode_field_section(&fs, &mut sc, 4096).unwrap();
        assert_eq!(enc.dynamic_table().size(), 64);

        // Now encode a single field section containing:
        // 1) An uncommitted 40-byte entry (32 + 4 + 4 = 40), which fits alongside the committed 64-byte entry.
        // 2) An entry whose size == capacity (128 bytes: 32 + 6 + 90 = 128).
        // Before the fix, sim_evict's fast path overwrote sim_size = 128 while ignoring the uncommitted 40-byte
        // entry, causing commit to evict entry #1 which is referenced by the same field section.
        let big_val = [b'v'; 90];
        let batch: &[(&[u8], &[u8])] = &[(b"x-u1", b"val1"), (b"x-full", &big_val)];
        fs.clear();
        es.clear();
        enc.encode_field_section(batch, &mut fs, Some(&mut es));
        assert_eq!(dec.feed_encoder_stream(&es).unwrap(), es.len());
        dec.decode_field_section(&fs, &mut sc, 4096).unwrap();
        let decoded: Vec<(&[u8], &[u8])> = sc.iter().collect();
        assert_eq!(decoded, batch);
    }

    #[test]
    fn repeated_section_inline_ref_tracking_and_static_full_section_cache_admission() {
        // 1. Repeated static-only headers admit into the full-section cache after 2-hit admission
        //    (previously starved by the pfx_valid early return).
        let req: &[(&[u8], &[u8])] = &[
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"api.example.com"),
            (b":path", b"/v1/users/profile?include=roles&lang=en"),
            (b"content-type", b"application/json"),
            (b"content-length", b"64"),
            (b"user-agent", b"marbhttp-h3-test/0.1"),
            (b"accept", b"application/json"),
            (b"x-request-id", b"req-0192837465abcdef"),
        ];
        let (mut enc_lit, mut dec, mut sc) = (QpackEncoder::new(0, true), QpackDecoder::new(4096, 4), QpackScratch::new());
        let mut first_wire = Vec::new();
        enc_lit.encode_field_section(req, &mut first_wire, None);
        for _ in 0..6 {
            let mut w = Vec::new();
            enc_lit.encode_field_section(req, &mut w, None);
            assert_eq!(w, first_wire);
            dec.decode_field_section(&w, &mut sc, 65_536).unwrap();
            let got: Vec<(&[u8], &[u8])> = sc.iter().collect();
            assert_eq!(got, req);
        }

        // 2. Repeated identical dynamic sections on the same stream stay on the inline fast path
        //    even when an earlier section remains unacked, and handle ack/cancel/spill cleanly.
        let mut enc = QpackEncoder::new(4096, true);
        enc.set_max_blocked_streams(16);
        let (mut fs, mut es) = (Vec::new(), Vec::new());
        enc.encode_field_section_for_stream(0, req, &mut fs, Some(&mut es));
        assert_eq!(enc.unacked_section_count(), 1);
        // Leave the first section unacked and encode+ack 3 more identical sections on stream 0.
        for _ in 0..3 {
            fs.clear();
            es.clear();
            enc.encode_field_section_for_stream(0, req, &mut fs, Some(&mut es));
            assert_eq!(enc.unacked_section_count(), 2);
            assert_eq!(enc.feed_decoder_stream(&[0x80]).unwrap(), 1);
            assert_eq!(enc.unacked_section_count(), 1);
        }
        // Encode two more unacked sections on stream 0 (total 3 in flight on inline slot), then spill
        // to slow path by encoding on stream 4, and verify all 4 sections ack cleanly.
        for _ in 0..2 {
            fs.clear();
            enc.encode_field_section_for_stream(0, req, &mut fs, Some(&mut es));
        }
        assert_eq!(enc.unacked_section_count(), 3);
        fs.clear();
        enc.encode_field_section_for_stream(4, req, &mut fs, Some(&mut es));
        assert_eq!(enc.unacked_section_count(), 4);
        assert_eq!(enc.feed_decoder_stream(&[0x80, 0x80, 0x80, 0x84]).unwrap(), 4);
        assert_eq!((enc.unacked_section_count(), enc.potentially_blocked_stream_count()), (0, 0));

        // StreamCancellation on multi-count inline slot clears all unacked sections and releases refs.
        for _ in 0..2 {
            fs.clear();
            enc.encode_field_section_for_stream(8, req, &mut fs, Some(&mut es));
        }
        assert_eq!(enc.unacked_section_count(), 2);
        enc.apply_decoder_instruction(QpackDecoderInstruction::StreamCancellation(8)).unwrap();
        assert_eq!((enc.unacked_section_count(), enc.potentially_blocked_stream_count()), (0, 0));

        // 3. QpackDecoder::emit_insert_count_increment_into writes into any ByteSink atomically.
        let (mut enc2, mut dec2, mut es2, mut fs2) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 4), Vec::new(), Vec::new());
        enc2.encode_field_section(req, &mut fs2, Some(&mut es2));
        dec2.feed_encoder_stream(&es2).unwrap();
        let mut tiny_buf = Vec::new();
        let mut tiny = marbhttp_header_secure::BoundedVecSink::new(&mut tiny_buf, 0);
        assert!(dec2.emit_insert_count_increment_into(&mut tiny).is_err());
        let mut out_buf = Vec::new();
        let mut sink = marbhttp_header_secure::BoundedVecSink::new(&mut out_buf, 16);
        let inc = dec2.emit_insert_count_increment_into(&mut sink).unwrap();
        assert!(inc > 0 && !out_buf.is_empty());
        let mut empty_buf = Vec::new();
        let mut sink_empty = marbhttp_header_secure::BoundedVecSink::new(&mut empty_buf, 16);
        assert_eq!(dec2.emit_insert_count_increment_into(&mut sink_empty).unwrap(), 0);
    }

    #[test]
    fn p1_7eebd682_seeded_qpack_hash_middle_bytes_and_varied_steady_state() {
        // 1. Headers sharing identical prefix/suffix bytes and differing only in middle bytes
        //    must not collapse into a single dynamic-table bucket across different lengths (short, medium, >64B).
        for seed in [1u64, 0x1234_5678_9abc_def0, 0xfedc_ba98_7654_3210] {
            let mut tbl = QpackDynamicTable::with_seed(16_384, seed);
            let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            for i in 0u16..24 {
                let mut short_v = *b"prefix-0000-suffix";
                short_v[7] = b'a' + (i % 26) as u8;
                short_v[8] = b'0' + (i / 10) as u8;
                short_v[9] = b'0' + (i % 10) as u8;
                entries.push((b"x-middle-short".to_vec(), short_v.to_vec()));

                let mut long_v = vec![b'A'; 96];
                long_v[40] = b'a' + (i % 26) as u8;
                long_v[41] = b'0' + (i / 10) as u8;
                long_v[42] = b'0' + (i % 10) as u8;
                long_v[55] = b'z' - (i % 26) as u8;
                entries.push((b"x-middle-long".to_vec(), long_v));
            }
            for (n, v) in &entries {
                tbl.insert(n, v).unwrap();
            }
            for (idx, (n, v)) in entries.iter().enumerate() {
                assert_eq!(tbl.find(n, v), Some((idx as u64, true)), "seed={seed:#x} idx={idx}");
            }
        }

        // 2. Varied high-cardinality x-request-id stream reaches steady state without thrashing the dynamic table.
        let base_hdrs: [(&[u8], &[u8]); 8] = [
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"api.example.com"),
            (b":path", b"/v1/users/profile?include=roles&lang=en"),
            (b"content-type", b"application/json"),
            (b"content-length", b"64"),
            (b"user-agent", b"marbhttp-h3-bench/0.1"),
            (b"accept", b"application/json"),
        ];
        let rids: Vec<String> = (0..64).map(|i| format!("req-0192837465ab-{i:04x}")).collect();
        let (mut enc, mut out, mut es) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
        enc.encode_field_section_for_stream(0, &base_hdrs, &mut out, Some(&mut es));
        if out.first().is_some_and(|&b| b != 0) {
            enc.feed_decoder_stream(&[0x80]).unwrap();
        }
        let mut hdrs = [(&[][..], &[][..]); 9];
        hdrs[..8].copy_from_slice(&base_hdrs);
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
        let non_empty = (0..128usize).filter(|&i| send_iter(i)).count();
        assert_eq!(non_empty, 0, "varied dynamic encoder must reach steady state without thrashing");
    }

    #[test]
    fn qpack_multi_slot_alternating_dyn_cache_and_invalidation() {
        let mut enc = QpackEncoder::with_seed(4096, true, 0x5151);
        let mut dec = QpackDecoder::with_seed(4096, 0, 0x5151);
        let routes: [&[(&[u8], &[u8])]; 4] = [
            &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.example.com"), (b":path", b"/r0"), (b"x-route", b"zero")],
            &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"b.example.com"), (b":path", b"/r1"), (b"x-route", b"one")],
            &[(b":method", b"PUT"), (b":scheme", b"https"), (b":authority", b"c.example.com"), (b":path", b"/r2"), (b"x-route", b"two")],
            &[(b":method", b"DELETE"), (b":scheme", b"https"), (b":authority", b"d.example.com"), (b":path", b"/r3"), (b"x-route", b"three")],
        ];
        let (mut enc_stream, mut blocks) = (Vec::new(), [Vec::new(), Vec::new(), Vec::new(), Vec::new()]);
        for _ in 0..3 {
            for (i, hdrs) in routes.iter().enumerate() {
                blocks[i].clear();
                enc.encode_field_section(hdrs, &mut blocks[i], Some(&mut enc_stream));
                crate::sync_enc_dec(&mut enc, &mut dec, &mut enc_stream);
            }
        }
        let (mut sc, mut out) = (QpackScratch::new(), Vec::new());
        for round in 0..16 {
            let idx = round % 4;
            out.clear();
            enc.encode_field_section(routes[idx], &mut out, None);
            dec.decode_field_section(&out, &mut sc, 65_536).unwrap();
            assert_eq!(sc.iter().collect::<Vec<_>>().as_slice(), routes[idx]);
        }
        // Mutate dynamic table and ensure decode cache invalidates cleanly.
        let extra: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"e.example.com"), (b":path", b"/mut"), (b"x-mutated", b"yes-new-entry")];
        out.clear();
        enc.encode_field_section(extra, &mut out, Some(&mut enc_stream));
        crate::sync_enc_dec(&mut enc, &mut dec, &mut enc_stream);
        dec.decode_field_section(&out, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>().as_slice(), extra);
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
            let (mut enc, mut dec, mut es, mut wire, mut sc) = (QpackEncoder::with_seed(cap, true, 0x7777), QpackDecoder::with_seed(cap, 0, 0x7777), Vec::new(), Vec::new(), QpackScratch::new());
            for i in 0..20usize {
                let path = format!("/v2/items/{i:04}/details");
                let hdrs = mk_mid(path.as_bytes());
                wire.clear();
                enc.encode_field_section(&hdrs, &mut wire, if cap > 0 { Some(&mut es) } else { None });
                crate::sync_enc_dec(&mut enc, &mut dec, &mut es);
                dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
                assert_eq!(sc.iter().collect::<Vec<_>>().as_slice(), hdrs.as_slice());
                let head = marbhttp_h3::validate_h3_request(&sc, &sec_cfg).unwrap();
                assert_eq!(head.path(&sc), Some(path.as_bytes()));
            }
            wire.clear();
            enc.encode_field_section(&mk_mid(b"/bad\r\npath"), &mut wire, None);
            dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
            assert!(marbhttp_h3::validate_h3_request(&sc, &sec_cfg).is_err());
        }
    }

    #[test]
    fn qpack_long_literal_values_cache_roundtrip() {
        let mut enc = QpackEncoder::with_seed(0, true, 0x9999);
        let mut dec = QpackDecoder::with_seed(0, 0, 0x9999);
        let v100 = "a".repeat(100);
        let v192 = "b".repeat(192);
        let v240 = "c".repeat(240);
        let hdrs: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"content-security-policy", v100.as_bytes()), (b"x-long-192", v192.as_bytes()), (b"x-long-240", v240.as_bytes())];
        let mut wire = Vec::new();
        let mut sc = QpackScratch::new();
        for _ in 0..8 {
            wire.clear();
            enc.encode_field_section(hdrs, &mut wire, None);
            dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
            let got: Vec<(&[u8], &[u8])> = sc.iter().collect();
            assert_eq!(got.as_slice(), hdrs);
        }
    }

    #[test]
    fn qpack_val_wire_cache_and_deferred_inline_refcount_roundtrip() {
        for (cap, huff) in [(0usize, true), (0, false), (4096, true), (4096, false)] {
            let (mut enc, mut dec, mut es, mut wire, mut sc) = (QpackEncoder::with_seed(cap, huff, 0x51d0), QpackDecoder::with_seed(cap, 4, 0x51d0), Vec::new(), Vec::new(), QpackScratch::new());
            if cap > 0 {
                enc.set_max_blocked_streams(4);
            }
            for i in 0..140usize {
                let req_id = if i == 135 { "x".repeat(64) } else { format!("req-{:04x}", i % 64) };
                let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cache.example.com"), (b":path", b"/v1/items"), (b"x-request-id", req_id.as_bytes())];
                wire.clear();
                enc.encode_field_section_for_stream((i as u64) * 4, hdrs, &mut wire, if cap > 0 { Some(&mut es) } else { None });
                crate::sync_enc_dec(&mut enc, &mut dec, &mut es);
                dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
                assert_eq!(sc.iter().collect::<Vec<_>>().as_slice(), hdrs);
                if wire.first().is_some_and(|&b| b != 0) {
                    enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck((i as u64) * 4)).unwrap();
                }
            }
            assert_eq!(enc.unacked_section_count(), 0);
        }
        // Deferred inline refcounting: 1 -> 2 -> 1 -> spill -> ack -> cancel.
        let (mut enc, mut es, mut wire) = (QpackEncoder::with_seed(4096, true, 0x51d1), Vec::new(), Vec::new());
        enc.set_max_blocked_streams(8);
        let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ref.example.com"), (b":path", b"/a"), (b"x-ref", b"v1")];
        enc.encode_field_section_for_stream(0, hdrs, &mut wire, Some(&mut es));
        enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(0)).unwrap();
        assert_eq!(enc.unacked_section_count(), 0);
        for _ in 0..3 {
            wire.clear();
            enc.encode_field_section_for_stream(4, hdrs, &mut wire, None);
        }
        assert_eq!(enc.unacked_section_count(), 3);
        enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(4)).unwrap();
        assert_eq!(enc.unacked_section_count(), 2);
        // Second stream triggers spill from inline slot to refs map.
        wire.clear();
        enc.encode_field_section_for_stream(8, hdrs, &mut wire, None);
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
            for i in 4..total {
                h.push((format!("x-hdr-{i:02}"), format!("val-{i:02}")));
            }
            if var_idx < total {
                h[var_idx].1 = var_val.into();
            }
            if let Some((idx, n, v)) = bad_at {
                h[idx] = (n.into(), v.into());
            }
            h
        };
        let encode_block = |enc: &mut QpackEncoder, hdrs: &[(String, String)], es: Option<&mut Vec<u8>>| -> Vec<u8> {
            let refs: Vec<(&[u8], &[u8])> = hdrs.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
            let mut wire = Vec::new();
            enc.encode_field_section(&refs, &mut wire, es);
            wire
        };

        // Test across 5 decoder fast paths:
        // 0: static literal fast (cached & fresh), 1: static template, 2: dynamic body,
        // 3: dynamic template, 4: static literal miss / spill-to-general.
        for path_kind in 0..5usize {
            let is_dyn = matches!(path_kind, 2 | 3);
            let is_tpl = matches!(path_kind, 1 | 3);
            let cap = if is_dyn { 4096 } else { 0 };

            for total in [17usize, 18, 20, 24] {
                let (mut enc, mut dec, mut es, mut sc) = (QpackEncoder::with_seed(cap, true, 0x7700 + path_kind as u64), QpackDecoder::with_seed(cap, 16, 0x7700 + path_kind as u64), Vec::new(), QpackScratch::new());
                if is_dyn {
                    enc.set_max_blocked_streams(16);
                }

                // Warm up template or dynamic table for valid 17..=24 header blocks.
                let warm_cnt = if is_tpl { 3 } else { 2 };
                for w in 0..warm_cnt {
                    let var_val = if is_tpl { format!("v-{w}") } else { "val-16".into() };
                    let hdrs = mk_base(total, 16, &var_val, None, "/ok");
                    let wire = encode_block(&mut enc, &hdrs, is_dyn.then_some(&mut es));
                    if is_dyn && !es.is_empty() {
                        dec.feed_encoder_stream(&es).unwrap();
                        es.clear();
                    }
                    dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
                    assert_eq!(sc.len(), total);
                    let req = validate_h3_request(&sc, &sec_cfg).expect("valid 17..=24 header block must validate");
                    assert_eq!(req.header_count, total);
                }

                // 1) Forbidden headers at indices 16..total must NEVER bypass validation via u64 lane wrap.
                for &(fname, fval) in &[("transfer-encoding", "chunked"), ("connection", "keep-alive"), ("upgrade", "websocket"), ("te", "chunked")] {
                    let idx = if total > 18 { total - 1 } else { 16 };
                    let hdrs = mk_base(total, 16, "v-bad", Some((idx, fname, fval)), "/ok");
                    let wire = encode_block(&mut enc, &hdrs, is_dyn.then_some(&mut es));
                    if is_dyn && !es.is_empty() {
                        dec.feed_encoder_stream(&es).unwrap();
                        es.clear();
                    }
                    dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
                    assert_eq!(sc.len(), total);
                    assert!(validate_h3_request(&sc, &sec_cfg).is_err(), "path={path_kind} total={total} idx={idx} forbidden header {fname} must be rejected");
                }

                // 2) CRLF / NUL values at index 16+ must be rejected.
                for &bad_val in &["ok\r\nevil: 1", "ok\0evil"] {
                    let idx = total - 1;
                    let hdrs = mk_base(total, 16, "v-bad", Some((idx, "x-evil", bad_val)), "/ok");
                    let wire = encode_block(&mut enc, &hdrs, is_dyn.then_some(&mut es));
                    if is_dyn && !es.is_empty() {
                        dec.feed_encoder_stream(&es).unwrap();
                        es.clear();
                    }
                    dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
                    assert!(validate_h3_request(&sc, &sec_cfg).is_err(), "path={path_kind} total={total} idx={idx} CRLF/NUL value must be rejected");
                }

                // 3) Malformed :path at index 3 (in 0..7) alongside 17..24 headers must be rejected.
                for &bad_path in &["//evil", "/bad\r\n", ""] {
                    let hdrs = mk_base(total, 16, "v-badpath", None, bad_path);
                    let wire = encode_block(&mut enc, &hdrs, is_dyn.then_some(&mut es));
                    if is_dyn && !es.is_empty() {
                        dec.feed_encoder_stream(&es).unwrap();
                        es.clear();
                    }
                    dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
                    assert!(validate_h3_request(&sc, &sec_cfg).is_err(), "path={path_kind} total={total} malformed :path {bad_path:?} must be rejected");
                }

                // 4) :path at index 16+ (pseudo-header after regular headers) must be rejected.
                let mut late_path = mk_base(total, 16, "v-late", None, "/ok");
                late_path.remove(3);
                late_path.push((":path".into(), "/late".into()));
                assert_eq!(late_path.len(), total);
                let wire = encode_block(&mut enc, &late_path, is_dyn.then_some(&mut es));
                if is_dyn && !es.is_empty() {
                    dec.feed_encoder_stream(&es).unwrap();
                    es.clear();
                }
                dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
                assert!(validate_h3_request(&sc, &sec_cfg).is_err(), "path={path_kind} total={total} :path at index 16+ must be rejected");

                // 5) Path 4 extra: long value forcing buffer spill (>16 headers + large payload).
                if path_kind == 4 {
                    let big_val = "a".repeat(512);
                    let hdrs = mk_base(total, 16, &big_val, Some((total - 1, "connection", "close")), "/ok");
                    let wire = encode_block(&mut enc, &hdrs, None);
                    dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
                    assert!(validate_h3_request(&sc, &sec_cfg).is_err());
                }
            }
        }
    }

    #[test]
    fn p1_eq_bytes_fast_cache_boundary_lengths_and_single_byte_diffs() {
        let mut dec = QpackDecoder::with_seed(0, 0, 0x8811);
        let mut sc = QpackScratch::new();
        // Test empty section (2-byte wire) and exact wire lengths covering all 1..258 byte boundaries.
        let target_wire_lens: &[usize] = &[2, 7, 8, 15, 16, 31, 32, 33, 63, 64, 65, 112, 128, 129, 168, 192, 193, 256, 258];
        for &target_len in target_wire_lens {
            let mut wire = Vec::with_capacity(target_len);
            wire.extend_from_slice(&[0x00, 0x00]); // QPACK prefix: RIC=0, DeltaBase=0
            if target_len > 2 {
                // Literal field line with static name ref idx 0 (:authority, 0x50) + non-Huffman value.
                // Overhead: 2 (prefix) + 1 (0x50) + val_len_bytes.
                // If val_len < 127 => 1 byte length => total = 4 + val_len.
                // If val_len >= 127 => 2 bytes length (0x7f, val_len - 127) => total = 5 + val_len.
                let val_len = if target_len <= 130 { target_len - 4 } else { target_len - 5 };
                wire.push(0x50);
                encode_prefixed_int(val_len as u64, 7, 0x00, &mut wire);
                let val_start = wire.len();
                wire.resize(val_start + val_len, b'a');
                assert_eq!(wire.len(), target_len);

                // Warm cache + verify cache hit.
                dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
                assert_eq!(sc.get(0), Some((b":authority".as_slice(), &wire[val_start..])));
                dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
                assert_eq!(sc.get(0), Some((b":authority".as_slice(), &wire[val_start..])));

                // Mutate first, middle, and last byte of value; cache MUST NOT return stale bytes.
                for &pos in &[val_start, val_start + val_len / 2, target_len - 1] {
                    let mut mutated = wire.clone();
                    mutated[pos] = b'z';
                    dec.decode_field_section(&mutated, &mut sc, 65_536).unwrap();
                    assert_eq!(sc.get(0), Some((b":authority".as_slice(), &mutated[val_start..])), "len={target_len} pos={pos}");
                    // Restore original and re-verify cache consistency.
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
    fn p2_fdeb63ea_non_spilled_max_field_section_size_enforced() {
        let mut enc = QpackEncoder::with_seed(0, true, 0x9922);
        let mut dec = QpackDecoder::with_seed(0, 0, 0x9922);
        let mut sc = QpackScratch::new();

        // 1) decode_static_literal_miss non-spilled return path (fits inline <= 16 hdrs).
        let hdrs1: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"size.example"), (b":path", b"/item/1"), (b"x-req-id", b"req-0001")];
        let exact_size1: usize = hdrs1.iter().map(|(n, v)| n.len() + v.len() + 32).sum();
        let mut wire1 = Vec::new();
        enc.encode_field_section(hdrs1, &mut wire1, None);
        assert_eq!(dec.decode_field_section(&wire1, &mut sc, exact_size1 - 1), Err(H3Error::FieldSectionTooLarge));
        assert!(dec.decode_field_section(&wire1, &mut sc, exact_size1).is_ok());

        // 2) decode_static_template_hit non-spilled return path:
        // Warm prefix template with 2 requests differing only in x-req-id, then feed 3rd with tight max_size.
        let hdrs2: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"size.example"), (b":path", b"/item/1"), (b"x-req-id", b"req-0002")];
        let mut wire2 = Vec::new();
        enc.encode_field_section(hdrs2, &mut wire2, None);
        assert!(dec.decode_field_section(&wire2, &mut sc, 65_536).is_ok());

        let hdrs3: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"size.example"), (b":path", b"/item/1"), (b"x-req-id", b"req-0003-longer")];
        let exact_size3: usize = hdrs3.iter().map(|(n, v)| n.len() + v.len() + 32).sum();
        let mut wire3 = Vec::new();
        enc.encode_field_section(hdrs3, &mut wire3, None);
        assert_eq!(dec.decode_field_section(&wire3, &mut sc, exact_size3 - 1), Err(H3Error::FieldSectionTooLarge));
        assert!(dec.decode_field_section(&wire3, &mut sc, exact_size3).is_ok());
    }

    #[test]
    fn qpack_alternating_endpoints_and_over256b_authenticated_requests_preserve_never_indexed() {
        let mut enc = QpackEncoder::with_seed(0, true, 0x4242);
        let mut dec = QpackDecoder::with_seed(0, 0, 0x4242);
        let mut sc = QpackScratch::new();

        // Build 2 distinct >300B authenticated requests with sensitive NeverIndexed Authorization + Cookie headers.
        let jwt_a = format!("Bearer {}", "eyJhbGciOiJSUzI1NiJ9.".repeat(10));
        let cookie_a = format!("session_id={}; theme=dark; pref=compact", "a1b2c3d4e5f6".repeat(8));
        let jwt_b = format!("Bearer {}", "eyJhbGciOiJFUzI1NiJ9.".repeat(10));
        let cookie_b = format!("session_id={}; theme=light; pref=wide", "9f8e7d6c5b4a".repeat(8));

        let req_a: Vec<(&[u8], &[u8])> = vec![
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"api.example.com"),
            (b":path", b"/v1/users/profile"),
            (b"authorization", jwt_a.as_bytes()),
            (b"cookie", cookie_a.as_bytes()),
            (b"x-trace-id", b"trace-aaaa-0001"),
        ];
        let req_b: Vec<(&[u8], &[u8])> = vec![
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"api.example.com"),
            (b":path", b"/v1/orders/submit"),
            (b"authorization", jwt_b.as_bytes()),
            (b"cookie", cookie_b.as_bytes()),
            (b"x-trace-id", b"trace-bbbb-0002"),
        ];

        // Alternate A, B, A, B, A, B — verifies immediate LRU admission, >256B wire caching,
        // and exact preservation of NeverIndexed flags across both cold decode and DecSecCache LRU hits.
        let mut wire_a0 = Vec::new();
        let mut wire_b0 = Vec::new();
        for round in 0..6 {
            let (req, ref_wire) = if round % 2 == 0 { (&req_a, &mut wire_a0) } else { (&req_b, &mut wire_b0) };
            let mut wire = Vec::new();
            enc.encode_field_section(req, &mut wire, None);
            assert!(wire.len() > 256, "test request must exceed 256B wire size (got {})", wire.len());
            if ref_wire.is_empty() {
                *ref_wire = wire.clone();
            } else {
                assert_eq!(&wire, ref_wire, "cached encoded wire must match round 0");
            }
            dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
            assert_eq!(sc.len(), req.len());
            for (i, &(exp_n, exp_v)) in req.iter().enumerate() {
                assert_eq!(sc.get(i), Some((exp_n, exp_v)), "round {round} header {i} mismatch");
                let expect_ni = exp_n == b"authorization" || exp_n == b"cookie";
                assert_eq!(sc.is_never_indexed(i), expect_ni, "round {round} header {i} never_indexed mismatch");
            }
        }
    }

    #[test]
    fn qpack_encoder_intmap_ric_buckets_large_krc_jump() {
        let mut enc = QpackEncoder::with_seed(16_384, true, 0x7777);
        enc.set_max_blocked_streams(200);
        let mut enc_stream = Vec::new();
        let mut fs = Vec::new();

        // Create 80 distinct blocked streams with RICs spanning > 64 so advance_krc_slow exercises the >64 jump path.
        for i in 0u64..80 {
            let val = format!("unique-dynamic-val-{i:04}");
            fs.clear();
            enc.encode_field_section_for_stream(i * 4, &[(b"x-dyn-key", val.as_bytes())], &mut fs, Some(&mut enc_stream));
        }
        assert_eq!(enc.potentially_blocked_stream_count(), 80);
        let ic = enc.dynamic_table().insert_count();
        assert!(ic >= 80);

        // Jump KRC by 70 (> 64 threshold) in one InsertCountIncrement.
        enc.apply_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(70)).unwrap();
        assert_eq!(enc.potentially_blocked_stream_count(), ic - 70);

        // Advance remaining KRC to clear all blocked streams.
        enc.apply_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(ic - 70)).unwrap();
        assert_eq!(enc.potentially_blocked_stream_count(), 0);
    }

    #[test]
    fn qpack_uncovered_error_paths_return_specific_errors() {
        // 1. Decoder stream errors on QpackEncoder.
        let mut enc = QpackEncoder::with_seed(4096, true, 0x1111);
        assert_eq!(enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(0)), Err(H3Error::QpackDecoderStreamError));
        assert_eq!(enc.apply_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(0)), Err(H3Error::QpackDecoderStreamError));
        assert_eq!(enc.apply_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(1)), Err(H3Error::QpackDecoderStreamError));

        // 2. Encoder stream errors on QpackDecoder.
        let mut dec = QpackDecoder::with_seed(256, 4, 0x2222);
        // SetDynamicTableCapacity > max_table_capacity (256) -> QpackTableCapacityExceeded.
        let mut bad_cap = Vec::new();
        marbhttp_h3::encode_encoder_instruction(&marbhttp_h3::QpackEncoderInstruction::SetDynamicTableCapacity(512), false, &mut bad_cap);
        assert_eq!(dec.feed_encoder_stream(&bad_cap), Err(H3Error::QpackTableCapacityExceeded));
        // Duplicate with empty table -> QpackEncoderStreamError.
        let mut bad_dup = Vec::new();
        marbhttp_h3::encode_encoder_instruction(&marbhttp_h3::QpackEncoderInstruction::Duplicate(0), false, &mut bad_dup);
        assert_eq!(dec.feed_encoder_stream(&bad_dup), Err(H3Error::QpackEncoderStreamError));

        // 3. Field section decompression failures on QpackDecoder.
        let mut sc = QpackScratch::new();
        // Non-zero RIC when max_table_capacity == 0 -> QpackDecompressionFailed.
        let mut dec0 = QpackDecoder::with_seed(0, 0, 0x3333);
        assert_eq!(dec0.decode_field_section(&[0x01, 0x00], &mut sc, 4096), Err(H3Error::QpackDecompressionFailed));
        // Invalid static index 99 (out of 0..99 range): 0xc0 | 63 = 0xff, followed by 99 - 63 = 36 -> QpackDecompressionFailed.
        assert_eq!(dec0.decode_field_section(&[0x00, 0x00, 0xff, 36], &mut sc, 4096), Err(H3Error::QpackDecompressionFailed));
        // Invalid Huffman padding (non-1s padding bits in literal value) -> InvalidHuffman.
        // Static name idx 0 (:authority), literal value with H=1, len=1, byte=0x00 (not valid Huffman EOS padding).
        assert_eq!(dec0.decode_field_section(&[0x00, 0x00, 0x50, 0x81, 0x00], &mut sc, 4096), Err(H3Error::InvalidHuffman));
    }

    #[test]
    fn qpack_header_map_sensitive_never_indexed_roundtrip_and_proxy_preservation() {
        use marbhttp_header_secure::{RequestHead, ResponseHead};

        let cfg = H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(16);
        let (mut cli, mut srv) = (H3Connection::new_client_established(cfg), H3Connection::new_established(cfg));
        let (mut c_ctrl, mut s_ctrl) = (Vec::new(), Vec::new());
        cli.encode_local_control_stream(&mut c_ctrl).unwrap();
        srv.encode_local_control_stream(&mut s_ctrl).unwrap();
        let (_, nc) = srv.open_uni_stream(2, &c_ctrl).unwrap();
        srv.feed_control_frame(&c_ctrl[nc..]).unwrap();
        let (_, ns) = cli.open_uni_stream(3, &s_ctrl).unwrap();
        cli.feed_control_frame(&s_ctrl[ns..]).unwrap();

        let mut req_head = RequestHead::new(b"GET", b"/vault").unwrap();
        req_head.headers_mut().append(b"x-public-tag", b"cacheable-tag-v1").unwrap();
        req_head.headers_mut().append_sensitive(b"x-custom-secret", b"super-secret-value-999").unwrap();

        // Encode twice to exercise both cold and warm/cached QPACK paths with dynamic table enabled.
        for sid in [0u64, 4u64] {
            let (mut req_wire, mut enc_wire) = (Vec::new(), Vec::new());
            cli.encode_request_head(sid, &req_head, b"https", Some(b"api.example"), &mut req_wire, Some(&mut enc_wire)).unwrap();
            if !enc_wire.is_empty() {
                srv.feed_qpack_encoder_stream(&enc_wire).unwrap();
            }
            // Sensitive custom header must NEVER be inserted into the dynamic table.
            let dt = cli.encoder().dynamic_table();
            let ic = dt.insert_count();
            let dyn_entries: Vec<(Vec<u8>, Vec<u8>)> = (0..dt.len() as u64).filter_map(|i| dt.get_relative(ic, i).map(|(n, v)| (n.to_vec(), v.to_vec()))).collect();
            assert!(!dyn_entries.iter().any(|(n, _)| n == b"x-custom-secret"), "sensitive header leaked into dynamic table: {dyn_entries:?}");

            let (H3Event::RequestHeaders { .. }, _) = srv.feed_request_frame(sid, &req_wire, true).unwrap() else { panic!("expected RequestHeaders") };
            let sc = srv.header_scratch();
            let secret_ni = sc.iter_with_flags().find(|(n, _, _)| *n == b"x-custom-secret").expect("missing x-custom-secret").2;
            let public_ni = sc.iter_with_flags().find(|(n, _, _)| *n == b"x-public-tag").expect("missing x-public-tag").2;
            assert!(secret_ni, "x-custom-secret must be decoded with Never-Indexed (N=1)");
            assert!(!public_ni, "x-public-tag must not be marked Never-Indexed");

            let decoded_map = sc.to_header_map().unwrap();
            let dbg = format!("{decoded_map:?}");
            assert!(!dbg.contains("super-secret-value-999"), "Debug output leaked sensitive value: {dbg}");
            assert!(dbg.contains("cacheable-tag-v1"), "Debug output should preserve non-sensitive value: {dbg}");

            // Proxy forwarding hop: re-encode decoded_map on a second connection and verify N=1 + no dynamic insertion.
            let (mut proxy_cli, mut upstream) = (H3Connection::new_client_established(cfg), H3Connection::new_established(cfg));
            let (mut pc, mut uc) = (Vec::new(), Vec::new());
            proxy_cli.encode_local_control_stream(&mut pc).unwrap();
            upstream.encode_local_control_stream(&mut uc).unwrap();
            let (_, npc) = upstream.open_uni_stream(2, &pc).unwrap();
            upstream.feed_control_frame(&pc[npc..]).unwrap();
            let (_, nuc) = proxy_cli.open_uni_stream(3, &uc).unwrap();
            proxy_cli.feed_control_frame(&uc[nuc..]).unwrap();

            let mut fwd_head = RequestHead::new(b"GET", b"/vault").unwrap();
            *fwd_head.headers_mut() = decoded_map;
            let (mut fwd_wire, mut fwd_enc) = (Vec::new(), Vec::new());
            proxy_cli.encode_request_head(0, &fwd_head, b"https", Some(b"upstream.example"), &mut fwd_wire, Some(&mut fwd_enc)).unwrap();
            if !fwd_enc.is_empty() {
                upstream.feed_qpack_encoder_stream(&fwd_enc).unwrap();
            }
            let udt = proxy_cli.encoder().dynamic_table();
            let uic = udt.insert_count();
            let up_dyn: Vec<Vec<u8>> = (0..udt.len() as u64).filter_map(|i| udt.get_relative(uic, i).map(|(n, _)| n.to_vec())).collect();
            assert!(!up_dyn.iter().any(|n| n == b"x-custom-secret"), "proxy leaked sensitive header into upstream dynamic table");
            let (H3Event::RequestHeaders { .. }, _) = upstream.feed_request_frame(0, &fwd_wire, true).unwrap() else { panic!("expected upstream RequestHeaders") };
            let usc = upstream.header_scratch();
            let up_secret_ni = usc.iter_with_flags().find(|(n, _, _)| *n == b"x-custom-secret").expect("missing forwarded secret").2;
            assert!(up_secret_ni, "proxy must preserve N=1 on forwarded sensitive header");
        }

        // Response path: encode_response_head with sensitive custom header preserves N=1 and Debug redaction.
        let mut resp_head = ResponseHead::new(200).unwrap();
        resp_head.headers_mut().append_sensitive(b"x-session-key", b"resp-secret-42").unwrap();
        let (mut resp_wire, mut resp_enc) = (Vec::new(), Vec::new());
        srv.encode_response_head(0, &resp_head, &mut resp_wire, Some(&mut resp_enc)).unwrap();
        if !resp_enc.is_empty() {
            cli.feed_qpack_encoder_stream(&resp_enc).unwrap();
        }
        let (H3Event::Response { .. }, _) = cli.feed_response_frame(0, &resp_wire, true).unwrap() else { panic!("expected Response") };
        let csc = cli.header_scratch();
        let r_ni = csc.iter_with_flags().find(|(n, _, _)| *n == b"x-session-key").expect("missing x-session-key").2;
        assert!(r_ni);
        let r_map = csc.to_header_map().unwrap();
        assert!(!format!("{r_map:?}").contains("resp-secret-42"));
    }
}
