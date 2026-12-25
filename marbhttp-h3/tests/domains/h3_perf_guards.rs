marbhttp_header_secure::compact_items! {
use crate::{bidi, common, frame, hdrs};
use bidi::bidi_stream; use common::MockTransport as MemTransport; use frame::mk_frame; use hdrs::mk_hdrs as encode_headers_frame;
use marbhttp_h3::{decode_varint, encode_capsule, encode_h3_frame, encode_prefixed_int, encode_quic_packet_header, encode_varint, encode_varint_vec, huffman_encode, parse_h3_frame, parse_quic_packet_header, validate_h3_request, validate_h3_trailers, varint_len, Capsule, CapsuleReader, H3Config, H3Connection, H3Error, H3ErrorCode, H3Event, H3Frame, H3FrameHeader, H3FrameType, H3Role, H3Setting, H3SettingId, H3TransportDriver, IndexingMode, QpackDecoder, QpackDecoderInstruction, QpackDynamicTable, QpackEncoder, QpackScratch, QuicPacketHeader, RequestMethod, SliceSink, TransportEvent, MAX_VARINT, QPACK_STATIC_TABLE, QUIC_VERSION_1, QUIC_VERSION_2};
use marbhttp_header_secure::SecureConfig;
const FORBIDDEN_TRAILERS_41: &str = "te age via date host vary range cookie expect pragma expires trailer upgrade warning if-match if-range location forwarded connection keep-alive set-cookie retry-after content-type max-forwards authorization cache-control content-range if-none-match content-length http2-settings content-encoding content-location proxy-connection www-authenticate if-modified-since transfer-encoding proxy-authenticate authentication-info if-unmodified-since proxy-authorization proxy-authentication-info";
fn req_get(host: &'static [u8], path: &'static [u8]) -> [(&'static [u8], &'static [u8]); 4] { [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", host), (b":path", path)] }
fn encode_forced_huffman_authority_section(authority: &[u8]) -> Vec<u8> { let mut huff = Vec::new(); huffman_encode(authority, &mut huff); let mut block = vec![0x00, 0x00, 0xc0 | 17, 0xc0 | 23, 0x50]; encode_prefixed_int(huff.len() as u64, 7, 0x80, &mut block); block.extend_from_slice(&huff); block.push(0xc0 | 1); block }

#[test] fn forbidden_trailers_all_41_rejected_inbound_and_outbound() {
    assert_eq!(FORBIDDEN_TRAILERS_41.split(' ').count(), 41);
    let (sec, req_wire) = (SecureConfig::new(), encode_headers_frame(&req_get(b"trailers.example", b"/")));
    for name in FORBIDDEN_TRAILERS_41.split(' ').map(str::as_bytes) {
        let mut sc = QpackScratch::new(); sc.push(name, b"1");
        assert_eq!(validate_h3_trailers(&sc, &sec), Err(H3Error::ForbiddenHeader), "inbound validate_h3_trailers {:?}", core::str::from_utf8(name));
        let mut srv = H3Connection::new_established(H3Config::new());
        srv.feed_request_frame(0, &req_wire, false).unwrap();
        assert_eq!(srv.feed_request_frame(0, &encode_headers_frame(&[(name, b"1")]), true), Err(H3Error::ForbiddenHeader), "inbound feed_request_frame {:?}", core::str::from_utf8(name));
        let (mut out_conn, mut wire) = (H3Connection::new_established(H3Config::new()), Vec::new());
        assert_eq!(out_conn.encode_trailers(0, &[(name, b"1")], &mut wire, None), Err(H3Error::ForbiddenHeader), "outbound encode_trailers {:?}", core::str::from_utf8(name));
        assert!(wire.is_empty());
        let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), MemTransport::default());
        drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();
        assert_eq!(drv.send_trailers(&mut tr, 0, &[(name, b"1")]), Err(H3Error::ForbiddenHeader), "outbound send_trailers {:?}", core::str::from_utf8(name));
    }
    let benign: &[(&[u8], &[u8])] = &[(b"x-checksum", b"sha256=deadbeef"), (b"grpc-status", b"0"), (b"server-timing", b"db;dur=12")];
    let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), MemTransport::default());
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], Some(b"ok"), false).unwrap(); drv.send_trailers(&mut tr, 0, benign).unwrap();
    let (mut cli, wire, mut pos, mut saw_trailers) = (H3Connection::new_client_established(H3Config::new()), bidi_stream(&tr.bidi, 0).0, 0, false);
    while pos < wire.len() { let (ev, n) = cli.feed_response_frame(0, &wire[pos..], true).unwrap(); saw_trailers |= matches!(ev, H3Event::Trailers { stream_id: 0 }); pos += n; }
    assert!(saw_trailers);
}

#[test] fn outbound_body_framing_guards_and_transactional_rollback() {
    let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), MemTransport::default());
    for (sid, status, body, fin, err) in [(0u64, b"100".as_slice(), None, true, H3Error::FrameUnexpected), (0, b"103", Some(b"x".as_slice()), false, H3Error::FrameUnexpected), (0, b"204", Some(b"x"), true, H3Error::ContentLengthMismatch), (4, b"304", Some(b"x"), true, H3Error::ContentLengthMismatch)] {
        assert_eq!(drv.send_response(&mut tr, sid, &[(b":status", status)], body, fin), Err(err));
    }
    assert!(tr.bidi.is_empty());
    drv.send_response(&mut tr, 0, &[(b":status", b"204")], None, false).unwrap();
    assert_eq!(drv.send_data(&mut tr, 0, b"nope", true), Err(H3Error::ContentLengthMismatch));
    drv.send_data(&mut tr, 0, b"", true).unwrap();
    let cl5: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"content-length", b"5")];
    for bad in [b"123456".as_slice(), b"123"] { assert_eq!(drv.send_response(&mut tr, 8, cl5, Some(bad), true), Err(H3Error::ContentLengthMismatch)); }
    drv.send_response(&mut tr, 8, cl5, Some(b"123"), false).unwrap();
    for bad in [b"456".as_slice(), b"4"] { assert_eq!(drv.send_data(&mut tr, 8, bad, true), Err(H3Error::ContentLengthMismatch)); }
    assert_eq!(drv.send_trailers(&mut tr, 8, &[(b"x-digest", b"ok")]), Err(H3Error::ContentLengthMismatch));
    drv.send_data(&mut tr, 8, b"45", false).unwrap(); drv.send_trailers(&mut tr, 8, &[(b"x-digest", b"ok")]).unwrap();
    drv.connection_mut().register_request_method(12, RequestMethod::Head);
    drv.send_response(&mut tr, 12, &[(b":status", b"200"), (b"content-length", b"100")], None, true).unwrap();
    let (mut cdrv, mut ctr) = (H3TransportDriver::new(H3Connection::new_client_established(H3Config::new())), MemTransport::default());
    let post_hdrs = [(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"api.example"), (b":path", b"/upload"), (b"content-length", b"4")];
    assert_eq!(cdrv.send_request(&mut ctr, 0, &post_hdrs, Some(b"12345"), true), Err(H3Error::ContentLengthMismatch));
    cdrv.send_request(&mut ctr, 0, &post_hdrs, Some(b"12"), false).unwrap(); cdrv.send_data(&mut ctr, 0, b"34", true).unwrap();
    let (mut sconn, mut settings_wire) = (H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096)), Vec::new());
    marbhttp_h3::encode_h3_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }], &mut settings_wire).unwrap();
    sconn.feed_control_frame(&settings_wire).unwrap();
    let (mut tdrv, mut ttr) = (H3TransportDriver::new(sconn), MemTransport::default());
    tdrv.set_local_qpack_encoder_stream(7);
    assert_eq!(tdrv.send_response(&mut ttr, 0, &[(b":status", b"204"), (b"x-should-not-index", b"secret-value")], Some(b"bad"), true), Err(H3Error::ContentLengthMismatch));
    assert_eq!((tdrv.connection().encoder().dynamic_table().insert_count(), tdrv.connection().encoder().unacked_section_count(), ttr.uni.is_empty(), ttr.bidi.is_empty()), (0, 0, true, true));
}

#[test] fn outbound_auto_chunking_roundtrip_and_zero_limit_guard() {
    let (conn, payload, mut wire): (_, Vec<u8>, Vec<u8>) = (H3Connection::new_established(H3Config::new().with_max_frame_payload_size(16)), (0u8..50).collect(), Vec::new());
    assert_eq!(conn.encode_data(&payload, &mut wire).unwrap(), wire.len());
    let (mut pos, mut chunk_lens, mut reassembled) = (0, Vec::new(), Vec::new());
    while pos < wire.len() { let (H3Frame::Data { payload: chunk }, n) = parse_h3_frame(&wire[pos..], 16).unwrap() else { panic!("expected DATA") }; assert!(chunk.len() <= 16); chunk_lens.push(chunk.len()); reassembled.extend_from_slice(chunk); pos += n; }
    assert_eq!((chunk_lens, reassembled), (vec![16, 16, 16, 2], payload.clone()));
    let mut small_buf = [0u8; 25]; let mut sink = SliceSink::new(&mut small_buf);
    assert_eq!(conn.encode_data(&payload, &mut sink), Err(H3Error::BufferTooSmall)); assert!(sink.as_slice().is_empty());
    let (zero_conn, mut zout) = (H3Connection::new_established(H3Config::new().with_max_frame_payload_size(0)), Vec::new());
    assert_eq!(zero_conn.encode_data(b"a", &mut zout), Err(H3Error::FrameTooLarge)); assert!(zero_conn.encode_data(b"", &mut zout).is_ok());
    let cfg = H3Config::new().with_max_frame_payload_size(32);
    let (mut sdrv, mut str_tr, mut cdrv, mut ctr) = (H3TransportDriver::new(H3Connection::new_established(cfg)), MemTransport::default(), H3TransportDriver::new(H3Connection::new_client_established(cfg)), MemTransport::default());
    let (part1, part2): (Vec<u8>, Vec<u8>) = ((0u8..70).collect(), (70u8..135).collect());
    sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200")], Some(&part1), false).unwrap(); sdrv.send_data(&mut str_tr, 0, &part2, true).unwrap();
    let (mut got_body, mut got_fin) = (Vec::new(), false);
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &bidi_stream(&str_tr.bidi, 0).0, fin: true }, |ev, _| if let H3Event::Data { data, fin, .. } = ev { got_body.extend_from_slice(data); got_fin |= fin; }).unwrap();
    assert_eq!((got_body, got_fin), ([part1, part2].concat(), true));
}

#[test] fn qpack_field_cache_exact_wire_verification_and_fallbacks() {
    let (mut enc, mut dec, mut sc, cfg) = (QpackEncoder::new(0, true), QpackDecoder::new(0, 0), QpackScratch::new(), SecureConfig::new());
    let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items/1234567890?filter=active"), (b"x-custom-correlation-id", b"req-0123456789abcdef-9876543210"), (b"x-short", b"a")];
    let mut block = Vec::new(); enc.encode_field_section(hdrs, &mut block, None);
    for _ in 0..2 { dec.decode_field_section(&block, &mut sc, 65_536).unwrap(); assert!(validate_h3_request(&sc, &cfg).is_ok()); }
    assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs.to_vec());
    let (mut raw_enc, mut raw_block) = (QpackEncoder::new(0, false), Vec::new());
    let raw_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cache.example.com"), (b":path", b"/"), (b"x-long-header-name", b"0123456789abcdefghij0123456789")];
    raw_enc.encode_field_section(raw_hdrs, &mut raw_block, None); dec.decode_field_section(&raw_block, &mut sc, 65_536).unwrap();
    let mut mutated = raw_block.clone(); let mid = mutated.len() - 12; mutated[mid] ^= 0x01;
    dec.decode_field_section(&mutated, &mut sc, 65_536).unwrap(); assert_ne!(sc.get(4).unwrap().1, b"0123456789abcdefghij0123456789");
    let mut ni_block = Vec::new();
    enc.encode_field_section_with_modes(&[(b":method", b"GET", IndexingMode::Indexed), (b":scheme", b"https", IndexingMode::Indexed), (b":authority", b"sec.example", IndexingMode::Indexed), (b":path", b"/", IndexingMode::Indexed), (b"x-secret", b"top-secret-token", IndexingMode::NeverIndexed)], &mut ni_block, None);
    dec.decode_field_section(&ni_block, &mut sc, 65_536).unwrap();
    assert_eq!((sc.is_never_indexed(4), sc.get(4).unwrap()), (true, (b"x-secret".as_slice(), b"top-secret-token".as_slice())));
    let mut many: Vec<(&[u8], &[u8])> = req_get(b"many.example", b"/").to_vec(); many.extend(core::iter::repeat_n((b"x-pad".as_slice(), b"val".as_slice()), 16));
    let mut many_block = Vec::new(); enc.encode_field_section(&many, &mut many_block, None); dec.decode_field_section(&many_block, &mut sc, 65_536).unwrap();
    assert_eq!((sc.len(), validate_h3_request(&sc, &cfg).is_ok()), (20, true));
}

#[test] fn quic_varint_and_initial_header_codec_roundtrip() {
    for v in [0u64, 1, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, (1u64 << 62) - 1] { let mut buf = [0u8; 8]; let n = encode_varint(v, &mut buf).unwrap(); assert_eq!(decode_varint(&buf[..n]).unwrap(), (v, n)); }
    for version in [QUIC_VERSION_1, QUIC_VERSION_2] {
        let hdr = QuicPacketHeader::Initial { version, dcid: &[1, 2, 3, 4, 5, 6, 7, 8], scid: &[9, 10, 11, 12, 13, 14, 15, 16], token: &[], payload_len: 1200, pn_len: 2 };
        let mut buf = [0u8; 64]; let mut sink = SliceSink::new(&mut buf);
        assert_eq!(encode_quic_packet_header(&hdr, &mut sink).unwrap(), 26); assert_eq!(parse_quic_packet_header(sink.as_slice(), 8).unwrap(), (hdr, 26));
    }
}

#[test] fn huffman_authority_with_underscore_and_crlf_nul_or_userinfo_is_rejected() {
    let cfg = SecureConfig::new();
    for (label, authority) in [("underscore+crlf", b"evil_host\r\nX-Injected: 1".as_slice()), ("short underscore+crlf", b"a_b\r\nc"), ("underscore+nul", b"evil_host\0.example.com"), ("underscore+userinfo", b"user@evil_host"), ("underscore+userinfo+port", b"admin:pass@evil_host:443")] {
        let (block, mut dec, mut sc) = (encode_forced_huffman_authority_section(authority), QpackDecoder::new(0, 0), QpackScratch::new());
        for pass in ["cold", "warm"] { dec.decode_field_section(&block, &mut sc, 65_536).unwrap(); assert_eq!(sc.get(2).unwrap(), (b":authority".as_slice(), authority)); assert!(validate_h3_request(&sc, &cfg).is_err(), "{label} ({pass}) must be rejected"); }
        let (mut frame, mut srv) = (Vec::new(), H3Connection::new_established(H3Config::new()));
        encode_h3_frame(&H3Frame::Headers { encoded_field_section: &block }, &mut frame).unwrap();
        for (sid, pass) in [(0u64, "cold"), (4u64, "warm")] { assert!(srv.feed_request_frame(sid, &frame, true).is_err(), "{label} ({pass}) must be rejected by server"); }
    }
    let (ok_block, mut dec, mut sc, mut ok_frame, mut srv) = (encode_forced_huffman_authority_section(b"api.example.com"), QpackDecoder::new(0, 0), QpackScratch::new(), Vec::new(), H3Connection::new_established(H3Config::new()));
    dec.decode_field_section(&ok_block, &mut sc, 65_536).unwrap(); encode_h3_frame(&H3Frame::Headers { encoded_field_section: &ok_block }, &mut ok_frame).unwrap();
    assert!(validate_h3_request(&sc, &cfg).is_ok() && srv.feed_request_frame(0, &ok_frame, true).is_ok());
}

#[test] fn qpack_encoder_zero_clone_transactional_rollback_on_sink_overflow() {
    let mut enc = QpackEncoder::new(4096, true);
    let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"tx-rollback.example.com"), (b":path", b"/items/alpha"), (b"x-custom-token", b"value-one-for-dynamic-table"), (b"x-another-header", b"value-two-for-dynamic-table")];
    let (mut tiny, mut enc_inst) = ([0u8; 4], Vec::new()); let mut sink = SliceSink::new(&mut tiny);
    assert_eq!(enc.encode_field_section_into(hdrs, &mut sink, Some(&mut enc_inst)), Err(H3Error::BufferTooSmall));
    assert_eq!((sink.as_slice().is_empty(), enc_inst.is_empty(), enc.dynamic_table().insert_count(), enc.unacked_section_count()), (true, true, 0, 0));
    let (mut out, mut inst, mut dec, mut sc) = (Vec::new(), Vec::new(), QpackDecoder::new(4096, 16), QpackScratch::new());
    enc.encode_field_section_into(hdrs, &mut out, Some(&mut inst)).unwrap(); assert!(enc.dynamic_table().insert_count() >= 2);
    dec.feed_encoder_stream(&inst).unwrap(); dec.decode_field_section(&out, &mut sc, 65_536).unwrap(); assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs.to_vec());
}

#[test] fn bounded_ext_and_pending_wt_bidi_stream_maps() {
    let cfg = H3Config::new().with_max_uni_streams(2).with_max_concurrent_streams(2).with_enable_webtransport(true);
    let mut srv = H3Connection::new_established(cfg); srv.register_webtransport_session(0).unwrap();
    for sid in [2u64, 6] { srv.bind_webtransport_uni_stream(sid, &[0x00]).unwrap(); }
    assert_eq!(srv.bind_webtransport_uni_stream(10, &[0x00]), Err(H3Error::MaxConcurrentStreamsExceeded));
    let (mut cli, mut mpi) = (H3Connection::new_client_established(cfg), Vec::new()); cli.encode_max_push_id(10, &mut mpi).unwrap();
    for (sid, pid) in [(3u64, 0u8), (7, 1)] { cli.bind_push_stream(sid, &[pid]).unwrap(); }
    assert_eq!(cli.bind_push_stream(11, &[0x02]), Err(H3Error::MaxConcurrentStreamsExceeded));
    for i in 0..64u64 { srv.feed_webtransport_bidi_header(i * 4, &[0x40, 0x41, 0x00]).unwrap(); }
    assert_eq!(srv.feed_webtransport_bidi_header(64 * 4, &[0x40, 0x41, 0x00]), Err(H3Error::MaxConcurrentStreamsExceeded));
    let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(cfg)), MemTransport::default());
    drv.connection_mut().register_webtransport_session(0).unwrap();
    for i in 0..64u64 { drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: i * 4, data: &[0x40], fin: false }, |_, _| {}).unwrap(); }
    assert_eq!(drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 64 * 4, data: &[0x40], fin: false }, |_, _| {}), Err(H3Error::MaxConcurrentStreamsExceeded));
}

#[test] fn single_pass_validate_h3_trailers_edge_cases() {
    let (strict, relaxed, mut sc) = (SecureConfig::new().with_strict_no_underscores(true).with_max_name(8).with_max_value(10).with_max_headers(2), SecureConfig::new().with_strict_no_underscores(false), QpackScratch::new());
    sc.push(b"x_under", b"ok");
    assert_eq!((validate_h3_trailers(&sc, &strict), validate_h3_trailers(&sc, &relaxed)), (Err(H3Error::HeaderSecurity(marbhttp_header_secure::SecureError::UnderscoreInHeaderName)), Ok(())));
    for (name, val, exp) in [(b":status".as_slice(), b"200".as_slice(), Some(H3Error::InvalidPseudoHeader)), (b"X-Upper", b"ok", None), (b"x-ctl", b"bad\r\nval", None)] {
        sc.clear(); sc.push(name, val); let res = validate_h3_trailers(&sc, &relaxed); assert!(exp.map_or(res.is_err(), |e| res == Err(e)));
    }
    for case in [&[(b"x-toolongname".as_slice(), b"ok".as_slice())][..], &[(b"x-ok", b"01234567890")], &[(b"x-a", b"1"), (b"x-b", b"2"), (b"x-c", b"3")]] {
        sc.clear(); for &(k, v) in case { sc.push(k, v); } assert!(matches!(validate_h3_trailers(&sc, &strict), Err(H3Error::HeaderSecurity(_))));
    }
}

#[test] fn h2_h3_api_symmetry_aliases_and_helpers() {
    assert_eq!((H3Error::FrameUnexpected.error_code(), H3Error::ForbiddenHeader.error_code()), (H3Error::FrameUnexpected.h3_error_code(), H3ErrorCode::MessageError));
    let (ev_data, ev_trl) = (H3Event::Data { stream_id: 4, data: b"hi", fin: true }, H3Event::Trailers { stream_id: 12 });
    assert_eq!((ev_data.stream_id(), ev_data.is_fin(), ev_data.is_end_stream(), ev_trl.stream_id(), ev_trl.is_fin(), H3Event::GoAway { id: 0 }.stream_id()), (Some(4), true, true, Some(12), false, None));
    let (unest, mut cli, mut srv) = (H3Connection::with_role(H3Config::new(), H3Role::Server), H3Connection::with_role_established(H3Config::new(), H3Role::Client), H3Connection::with_role_established(H3Config::new(), H3Role::Server));
    assert_eq!((unest.is_closed(), unest.is_drained(), srv.is_closed(), srv.is_drained(), srv.remote_goaway_id()), (false, false, false, false, None));
    let (mut s_set, mut c_set, mut req_wire, mut pri_wire) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    srv.send_local_settings(&mut s_set).unwrap(); cli.send_local_settings(&mut c_set).unwrap(); assert_eq!((s_set[0], c_set[0]), (0x00, 0x00));
    cli.feed_control_frame(&s_set[1..]).unwrap(); srv.feed_control_frame(&c_set[1..]).unwrap();
    cli.send_headers(0, &req_get(b"sym.example", b"/test"), &mut req_wire, None).unwrap(); cli.send_data(b"body", &mut req_wire).unwrap();
    cli.send_trailers(0, &[(b"x-digest", b"ok")], &mut req_wire, None).unwrap(); cli.send_priority_update(false, 0, b"u=1, i", &mut pri_wire).unwrap(); assert!(!pri_wire.is_empty());
    let (mut ga_wire, mut final_ga) = (Vec::new(), Vec::new());
    srv.begin_graceful_shutdown(&mut ga_wire).unwrap(); assert!(!srv.is_drained()); cli.feed_control_frame(&ga_wire).unwrap(); assert!(cli.remote_goaway_id().is_some());
    srv.finish_graceful_shutdown(&mut final_ga).unwrap(); assert_eq!((srv.is_drained(), srv.is_closed()), (true, false));
    let (mut srv2, mut ga2) = (H3Connection::with_role_established(H3Config::new(), H3Role::Server), Vec::new());
    srv2.send_goaway(8, &mut ga2).unwrap(); assert_eq!(srv2.local_goaway_id(), Some(8));
}

#[test] fn p2_qpack_encoder_ric_buckets_high_concurrency_ack_cancel_and_increment() {
    let mut enc = QpackEncoder::new(65_536, true); enc.set_max_tracked_sections(2048); enc.set_max_blocked_streams(1024);
    assert_eq!((enc.potentially_blocked_stream_count(), enc.known_received_count(), enc.unacked_section_count()), (0, 0, 0));
    let (mut fs, mut enc_stream) = (Vec::new(), Vec::new());
    for i in 0..128u64 {
        fs.clear(); let val = format!("unique-val-{i:04}");
        enc.encode_field_section_for_stream(i * 4, &[(b"x-bucket-hdr", val.as_bytes())], &mut fs, Some(&mut enc_stream));
        if let Some(g) = [9u64, 39, 79, 119].iter().position(|&r| r == i) { for k in 0..4u64 { fs.clear(); enc.encode_field_section_for_stream((200 + (g as u64) * 4 + k) * 4, &[(b"x-bucket-hdr", val.as_bytes())], &mut fs, None); } }
    }
    assert_eq!((enc.dynamic_table().insert_count(), enc.potentially_blocked_stream_count(), enc.unacked_section_count(), enc.known_received_count()), (128, 144, 144, 0));
    enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(39 * 4)).unwrap();
    assert_eq!((enc.known_received_count(), enc.potentially_blocked_stream_count(), enc.unacked_section_count()), (40, 96, 143));
    enc.apply_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(40)).unwrap();
    assert_eq!((enc.known_received_count(), enc.potentially_blocked_stream_count(), enc.unacked_section_count()), (80, 52, 143));
    for k in 0..2u64 { enc.apply_decoder_instruction(QpackDecoderInstruction::StreamCancellation((200 + 12 + k) * 4)).unwrap(); }
    assert_eq!((enc.known_received_count(), enc.potentially_blocked_stream_count(), enc.unacked_section_count()), (80, 50, 141));
    for sid in (80..128u64).chain(214..216u64).map(|i| i * 4) { enc.apply_decoder_instruction(QpackDecoderInstruction::StreamCancellation(sid)).unwrap(); }
    assert_eq!((enc.known_received_count(), enc.potentially_blocked_stream_count(), enc.unacked_section_count()), (80, 0, 91));
    for sid in (0..80u64).filter(|&i| i != 39).chain(200..212u64).map(|i| i * 4) { enc.apply_decoder_instruction(QpackDecoderInstruction::StreamCancellation(sid)).unwrap(); }
    assert_eq!((enc.potentially_blocked_stream_count(), enc.unacked_section_count()), (0, 0));
}

#[test] fn inline_stream_table_8_slots_spill_reuse_and_out_of_order_fin() {
    let mut srv = H3Connection::new_established(H3Config::new().with_max_concurrent_streams(16));
    let hdr_wire = encode_headers_frame(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"inline.example"), (b":path", b"/v1"), (b"content-length", b"4")]);
    let mut data_2 = Vec::new(); encode_h3_frame(&H3Frame::Data { payload: b"ab" }, &mut data_2).unwrap();
    let mut data_2_fin = Vec::new(); encode_h3_frame(&H3Frame::Data { payload: b"cd" }, &mut data_2_fin).unwrap();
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

#[test] fn qpack_warm_dyn_pre_prefix_cache_invalidates_on_table_mutation_and_size_limit() {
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

#[test] fn wave24d_ric_buckets_many_distinct_blocked_streams_btreemap() {
    const N: u64 = 2048;
    let mut enc = QpackEncoder::new(512 * 1024, true);
    enc.set_max_tracked_sections(4096); enc.set_max_blocked_streams(4096);
    let (mut fs, mut enc_stream) = (Vec::new(), Vec::new());
    for i in 0..N {
        fs.clear(); let val = format!("distinct-ric-bucket-{i:04}");
        enc.encode_field_section_for_stream(i * 4, &[(b"x-ric-test", val.as_bytes())], &mut fs, Some(&mut enc_stream));
    }
    assert_eq!((enc.dynamic_table().insert_count(), enc.potentially_blocked_stream_count(), enc.unacked_section_count(), enc.known_received_count()), (N, N, N as usize, 0));
    for i in (0..N as usize).step_by(2).rev() { enc.apply_decoder_instruction(QpackDecoderInstruction::StreamCancellation((i as u64) * 4)).unwrap(); }
    assert_eq!((enc.potentially_blocked_stream_count(), enc.unacked_section_count(), enc.known_received_count()), (N / 2, (N / 2) as usize, 0));
    enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(1023 * 4)).unwrap();
    assert_eq!((enc.known_received_count(), enc.potentially_blocked_stream_count(), enc.unacked_section_count()), (1024, N / 4, (N / 2 - 1) as usize));
    enc.apply_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(512)).unwrap();
    assert_eq!((enc.known_received_count(), enc.potentially_blocked_stream_count()), (1536, N / 8));
    for i in (1..N).step_by(2).filter(|&i| i != 1023) { enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(i * 4)).unwrap(); }
    assert_eq!((enc.known_received_count(), enc.potentially_blocked_stream_count(), enc.unacked_section_count()), (N, 0, 0));
}

#[test] fn wave24d_single_buffer_static_table_lazy_decoder_table_and_single_pass_capsule_reader() {
    let base = QPACK_STATIC_TABLE[0].0.as_ptr() as usize;
    let mut max_end = base;
    for &(n, v) in &QPACK_STATIC_TABLE {
        for s in [n, v] { if !s.is_empty() { let p = s.as_ptr() as usize; assert!(p >= base); max_end = max_end.max(p + s.len()); } }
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
        let mut feed_part = |part: &[u8]| reader.feed(part, |c| out.push((c.capsule_type(), c.payload().to_vec()))).unwrap();
        match split_mode {
            0 => { for b in wire.chunks(1) { feed_part(b); } }
            1 => { feed_part(&wire[..5]); feed_part(&wire[5..17]); feed_part(&wire[17..]); }
            _ => { feed_part(&wire); }
        }
        reader.finish().unwrap();
        assert_eq!(out, vec![(0, b"hello-capsule".to_vec()), (0x2843, b"done".to_vec()), (0x78ae, Vec::new())]);
    }
    let mut big = Vec::new(); encode_capsule(&Capsule::Datagram { payload: &[0xaa; 65] }, &mut big).unwrap();
    assert_eq!(CapsuleReader::new(64).feed(&big[..4], |_| {}), Err(H3Error::FrameTooLarge));
}

#[test] fn wave26d3_varint_boundaries_and_32_slot_stream_registry() {
    // 1. Varint exact boundaries, overflow, BufferTooSmall, and short-slice truncation.
    for (v, expected_len) in [(0u64, 1), (63, 1), (64, 2), (16_383, 2), (16_384, 4), (1_073_741_823, 4), (1_073_741_824, 8), (MAX_VARINT, 8)] {
        assert_eq!(varint_len(v), Some(expected_len));
        let mut buf = [0u8; 8];
        let n = encode_varint(v, &mut buf).unwrap();
        assert_eq!(n, expected_len);
        assert_eq!(decode_varint(&buf[..n]).unwrap(), (v, n));
        assert_eq!(decode_varint(&buf).unwrap(), (v, n));
        if n > 1 { assert_eq!(decode_varint(&buf[..n - 1]), Err(H3Error::Incomplete)); }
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
    let data_wire = mk_frame(&H3Frame::Data { payload: b"1234" });
    // Open 32 distinct streams (fills all 32 inline slots).
    for i in 0..32u64 { conn.feed_request_frame(i * 4, &hdr_wire, false).unwrap(); }
    assert_eq!(conn.active_stream_count(), 32);
    // Open 5 more streams that collide on slot 0 (sid = 128, 256, 384, 512, 640 -> spills to overflow IntMap).
    for k in 1..=5u64 { conn.feed_request_frame(k * 128, &hdr_wire, false).unwrap(); }
    assert_eq!(conn.active_stream_count(), 37);
    // Delete a mid-probe-chain stream (sid = 4, 128) and verify remaining collided streams still resolve and finish cleanly.
    conn.reset_request_stream(4);
    conn.reset_request_stream(128);
    assert_eq!(conn.active_stream_count(), 35);
    for i in 0..32u64 { if i != 1 { conn.feed_request_frame(i * 4, &data_wire, true).unwrap(); } }
    for k in 2..=5u64 { conn.feed_request_frame(k * 128, &data_wire, true).unwrap(); }
    assert_eq!(conn.active_stream_count(), 0);
}

#[test] fn qpack_mixed_dynamic_and_literal_inline_decode_and_varied_requests() {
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
            (b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"mixed.example"),
            (b":path", paths[i].as_bytes()), (b"user-agent", b"marbhttp-h3/0.1"),
            (b"x-tenant", b"acme-prod"), (b"x-frame-options", b"deny"), (b"x-request-id", rids[i].as_bytes()),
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

#[test] fn qpack_varied_encode_two_hit_admission_and_cache_hits() {
    let (mut stat_enc, mut dyn_enc, mut stat_dec, mut dyn_dec, mut sc) = (
        QpackEncoder::new(0, true), QpackEncoder::new(4096, true),
        QpackDecoder::new(0, 0), QpackDecoder::new(4096, 0), QpackScratch::new(),
    );
    let (mut out, mut enc_stream) = (Vec::new(), Vec::new());
    for i in 0..64usize {
        let path = format!("/api/v1/orders/{i:04}?fmt=json");
        let rid = format!("corr-{i:06}-abcdef");
        let hdrs: &[(&[u8], &[u8])] = &[
            (b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"enc.example"),
            (b":path", path.as_bytes()), (b"content-type", b"application/json"),
            (b"x-request-id", rid.as_bytes()),
        ];
        out.clear();
        stat_enc.encode_field_section(hdrs, &mut out, None);
        stat_dec.decode_field_section(&out, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs);

        out.clear(); enc_stream.clear();
        dyn_enc.encode_field_section(hdrs, &mut out, Some(&mut enc_stream));
        if !enc_stream.is_empty() { dyn_dec.feed_encoder_stream(&enc_stream).unwrap(); }
        dyn_dec.decode_field_section(&out, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs);
    }
    // Repeated encode warms 2-hit section cache and stays exact even if caller mutates buffer contents.
    let mut dyn_path = *b"/api/v1/orders/same?v=1";
    for iter in 0..5usize {
        if iter == 4 { dyn_path[22] = b'2'; }
        let hdrs: &[(&[u8], &[u8])] = &[
            (b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"enc.example"),
            (b":path", &dyn_path), (b"accept", b"application/json"),
        ];
        out.clear();
        stat_enc.encode_field_section(hdrs, &mut out, None);
        stat_dec.decode_field_section(&out, &mut sc, 65_536).unwrap();
        assert_eq!(sc.iter().collect::<Vec<_>>(), hdrs);
    }
}

#[test] fn h3_conn_fused_outbound_validation_roundtrip_and_rollback() {
    let mut cli = H3Connection::new_client_established(H3Config::new());
    let mut srv = H3Connection::new_established(H3Config::new());
    let mut wire = Vec::new();
    let req: &[(&[u8], &[u8])] = &[
        (b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fused.example"),
        (b":path", b"/health"), (b"accept", b"application/json"), (b"x-trace", b"t-1"),
    ];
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
        let vreq: &[(&[u8], &[u8])] = &[
            (b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fused.example"),
            (b":path", p.as_bytes()), (b"accept", b"application/json"), (b"x-trace", b"t-1"),
        ];
        cli.encode_headers(i * 4, vreq, &mut wire, None).unwrap();
        let (ev, _) = srv.feed_request_frame(i * 4, &wire, true).unwrap();
        assert!(matches!(ev, H3Event::RequestHeaders { head, .. } if head.path(srv.header_scratch()) == Some(p.as_bytes())));
    }
    // Error rollback: output buffer must remain completely untouched on validation or sink errors.
    let sentinel = b"SENTINEL";
    for bad in [
        &[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"fused.example"), (b":path", b"/ok"), (b"connection", b"keep-alive")][..],
        &[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":path", b"/no-auth")][..],
        &[(b":status".as_slice(), b"200".as_slice())][..],
    ] {
        let mut out = sentinel.to_vec();
        assert!(cli.encode_headers(64, bad, &mut out, None).is_err());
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
    assert!(srv.encode_trailers(0, &[(b"content-length", b"5")], &mut bad_trl_out, None).is_err());
    assert_eq!(&bad_trl_out[..], sentinel);
}

#[test] fn quic_varint_and_frame_header_short_slice_exhaustive() {
    for (v, n) in [(0u64, 1), (37, 1), (63, 1), (64, 2), (15_293, 2), (16_383, 2), (16_384, 4), (1_000_000, 4), (1_073_741_823, 4), (1_073_741_824, 8), (MAX_VARINT, 8)] {
        let mut raw = [0u8; 16];
        assert_eq!(encode_varint(v, &mut raw).unwrap(), n);
        for extra in 0..=8usize {
            assert_eq!(decode_varint(&raw[..n + extra]).unwrap(), (v, n));
        }
        if n > 1 { assert_eq!(decode_varint(&raw[..n - 1]), Err(H3Error::Incomplete)); }
    }
    for (ty, len) in [(H3FrameType::Data, 0u64), (H3FrameType::Data, 63), (H3FrameType::Data, 64), (H3FrameType::Data, 16_383), (H3FrameType::Data, 16_384), (H3FrameType::Headers, 42), (H3FrameType::Headers, 200), (H3FrameType::Headers, 70_000), (H3FrameType::Settings, 12), (H3FrameType::GoAway, 4), (H3FrameType::Unknown(0x21), 8)] {
        let hdr = H3FrameHeader { frame_type: ty, length: len };
        let mut wire = Vec::new();
        let n = hdr.encode(&mut wire).unwrap();
        assert_eq!(H3FrameHeader::decode(&wire).unwrap(), (hdr, n));
        let mut padded = wire.clone();
        padded.extend_from_slice(&[0xaa; 8]);
        assert_eq!(H3FrameHeader::decode(&padded).unwrap(), (hdr, n));
        if n > 1 { assert_eq!(H3FrameHeader::decode(&wire[..n - 1]), Err(H3Error::Incomplete)); }
    }
}
}
