use marbhttp_h3::{
    decode_varint, encode_h3_frame, encode_prefixed_int, encode_quic_packet_header, encode_varint, huffman_encode, parse_h3_frame, parse_quic_packet_header, validate_h3_request, validate_h3_trailers, H3Config,
    H3Connection, H3Error, H3ErrorCode, H3Event, H3Frame, H3Role, H3Setting, H3SettingId, H3TransportDriver, IndexingMode, QpackDecoder, QpackDecoderInstruction, QpackEncoder, QpackScratch, QuicPacketHeader,
    QuicTransport, RequestMethod, SliceSink, TransportEvent, QUIC_VERSION_1, QUIC_VERSION_2,
};
use marbhttp_header_secure::SecureConfig;

const FORBIDDEN_TRAILERS_41: &[&[u8]] = &[
    b"te",
    b"age",
    b"via",
    b"date",
    b"host",
    b"vary",
    b"range",
    b"cookie",
    b"expect",
    b"pragma",
    b"expires",
    b"trailer",
    b"upgrade",
    b"warning",
    b"if-match",
    b"if-range",
    b"location",
    b"forwarded",
    b"connection",
    b"keep-alive",
    b"set-cookie",
    b"retry-after",
    b"content-type",
    b"max-forwards",
    b"authorization",
    b"cache-control",
    b"content-range",
    b"if-none-match",
    b"content-length",
    b"http2-settings",
    b"content-encoding",
    b"content-location",
    b"proxy-connection",
    b"www-authenticate",
    b"if-modified-since",
    b"transfer-encoding",
    b"proxy-authenticate",
    b"authentication-info",
    b"if-unmodified-since",
    b"proxy-authorization",
    b"proxy-authentication-info",
];

#[derive(Default)]
struct MemTransport {
    uni: Vec<(u64, Vec<u8>)>,
    bidi: Vec<(u64, Vec<u8>, bool)>,
    closed: Option<H3ErrorCode>,
}
impl MemTransport {
    fn bidi_bytes(&self, sid: u64) -> Vec<u8> {
        self.bidi.iter().filter(|(id, _, _)| *id == sid).flat_map(|(_, d, _)| d.iter().copied()).collect()
    }
}
impl QuicTransport for MemTransport {
    type Error = ();
    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, ()> {
        self.uni.push((stream_id, data.to_vec()));
        Ok(data.len())
    }
    fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
        self.bidi.push((stream_id, data.to_vec(), fin));
        Ok(data.len())
    }
    fn close_connection(&mut self, error_code: H3ErrorCode, _: &[u8]) -> Result<(), ()> {
        self.closed = Some(error_code);
        Ok(())
    }
}

fn req_get(host: &'static [u8], path: &'static [u8]) -> [(&'static [u8], &'static [u8]); 4] {
    [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", host), (b":path", path)]
}
fn encode_headers_frame(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let (mut enc, mut fs, mut frame) = (QpackEncoder::new(0, true), Vec::new(), Vec::new());
    enc.encode_field_section(headers, &mut fs, None);
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fs }, &mut frame).unwrap();
    frame
}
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
    assert_eq!(FORBIDDEN_TRAILERS_41.len(), 41);
    let sec = SecureConfig::new();
    let req_wire = encode_headers_frame(&req_get(b"trailers.example", b"/"));
    for &name in FORBIDDEN_TRAILERS_41 {
        let mut sc = QpackScratch::new();
        sc.push(name, b"1");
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
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], Some(b"ok"), false).unwrap();
    drv.send_trailers(&mut tr, 0, benign).unwrap();

    let (mut cli, wire, mut pos, mut saw_trailers) = (H3Connection::new_client_established(H3Config::new()), tr.bidi_bytes(0), 0, false);
    while pos < wire.len() {
        let (ev, n) = cli.feed_response_frame(0, &wire[pos..], true).unwrap();
        saw_trailers |= matches!(ev, H3Event::Trailers { stream_id: 0 });
        pos += n;
    }
    assert!(saw_trailers);
}

#[test]
fn outbound_body_framing_guards_and_transactional_rollback() {
    let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), MemTransport::default());
    // 1xx, 204, 304 framing guards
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

    // Content-Length overflow / underflow on send_response, send_data, and send_trailers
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

    // Server HEAD response with Content-Length: 100 and empty body succeeds when registered
    drv.connection_mut().register_request_method(12, RequestMethod::Head);
    drv.send_response(&mut tr, 12, &[(b":status", b"200"), (b"content-length", b"100")], None, true).unwrap();

    // Client POST Content-Length enforcement
    let (mut cdrv, mut ctr) = (H3TransportDriver::new(H3Connection::new_client_established(H3Config::new())), MemTransport::default());
    let post_hdrs = [(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"api.example"), (b":path", b"/upload"), (b"content-length", b"4")];
    assert_eq!(cdrv.send_request(&mut ctr, 0, &post_hdrs, Some(b"12345"), true), Err(H3Error::ContentLengthMismatch));
    cdrv.send_request(&mut ctr, 0, &post_hdrs, Some(b"12"), false).unwrap();
    cdrv.send_data(&mut ctr, 0, b"34", true).unwrap();

    // Transactional QPACK rollback when framing check rejects outbound headers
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
    let conn = H3Connection::new_established(H3Config::new().with_max_frame_payload_size(16));
    let (payload, mut wire): (Vec<u8>, Vec<u8>) = ((0u8..50).collect(), Vec::new());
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
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &str_tr.bidi_bytes(0), fin: true }, |ev, _| {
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

    // Mutate a single bit in the middle of the raw literal value and ensure NO false hit
    let (mut raw_enc, mut raw_block) = (QpackEncoder::new(0, false), Vec::new());
    let raw_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cache.example.com"), (b":path", b"/"), (b"x-long-header-name", b"0123456789abcdefghij0123456789")];
    raw_enc.encode_field_section(raw_hdrs, &mut raw_block, None);
    dec.decode_field_section(&raw_block, &mut sc, 65_536).unwrap();
    let mut mutated = raw_block.clone();
    let mid = mutated.len() - 12;
    mutated[mid] ^= 0x01;
    dec.decode_field_section(&mutated, &mut sc, 65_536).unwrap();
    assert_ne!(sc.get(4).unwrap().1, b"0123456789abcdefghij0123456789");

    // NeverIndexed bypasses FieldCache and preserves never_indexed flag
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

    // >16 headers fallback
    let mut many: Vec<(&[u8], &[u8])> = req_get(b"many.example", b"/").to_vec();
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
        let block = encode_forced_huffman_authority_section(authority);
        let (mut dec, mut sc) = (QpackDecoder::new(0, 0), QpackScratch::new());
        for pass in ["cold", "warm"] {
            dec.decode_field_section(&block, &mut sc, 65_536).unwrap();
            assert_eq!(sc.get(2).unwrap(), (b":authority".as_slice(), authority));
            assert!(validate_h3_request(&sc, &cfg).is_err(), "{label} ({pass}) must be rejected");
        }
        let (mut frame, mut srv) = (Vec::new(), H3Connection::new_established(H3Config::new()));
        encode_h3_frame(&H3Frame::Headers { encoded_field_section: &block }, &mut frame).unwrap();
        for (sid, pass) in [(0u64, "cold"), (4u64, "warm")] {
            assert!(srv.feed_request_frame(sid, &frame, true).is_err(), "{label} ({pass}) must be rejected by server");
        }
    }
    let ok_block = encode_forced_huffman_authority_section(b"api.example.com");
    let (mut dec, mut sc, mut ok_frame, mut srv) = (QpackDecoder::new(0, 0), QpackScratch::new(), Vec::new(), H3Connection::new_established(H3Config::new()));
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
    let cfg = H3Config::new().with_max_uni_streams(2).with_max_concurrent_streams(2);
    let mut srv = H3Connection::new_established(cfg);
    srv.register_webtransport_session(0).unwrap();
    for sid in [2u64, 6] {
        srv.bind_webtransport_uni_stream(sid, &[0x00]).unwrap();
    }
    assert_eq!(srv.bind_webtransport_uni_stream(10, &[0x00]), Err(H3Error::MaxConcurrentStreamsExceeded));

    let (mut cli, mut mpi) = (H3Connection::new_client_established(cfg), Vec::new());
    cli.encode_max_push_id(10, &mut mpi).unwrap();
    for (sid, pid) in [(3u64, 0u8), (7, 1)] {
        cli.bind_push_stream(sid, &[pid]).unwrap();
    }
    assert_eq!(cli.bind_push_stream(11, &[0x02]), Err(H3Error::MaxConcurrentStreamsExceeded));

    for i in 0..64u64 {
        srv.feed_webtransport_bidi_header(i * 4, &[0x40, 0x41, 0x00]).unwrap();
    }
    assert_eq!(srv.feed_webtransport_bidi_header(64 * 4, &[0x40, 0x41, 0x00]), Err(H3Error::MaxConcurrentStreamsExceeded));

    let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(cfg)), MemTransport::default());
    drv.connection_mut().register_webtransport_session(0).unwrap();
    for i in 0..64u64 {
        drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: i * 4, data: &[0x40], fin: false }, |_, _| {}).unwrap();
    }
    assert_eq!(drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 64 * 4, data: &[0x40], fin: false }, |_, _| {}), Err(H3Error::MaxConcurrentStreamsExceeded));
}

#[test]
fn single_pass_validate_h3_trailers_edge_cases() {
    let strict = SecureConfig::new().with_strict_no_underscores(true).with_max_name(8).with_max_value(10).with_max_headers(2);
    let relaxed = SecureConfig::new().with_strict_no_underscores(false);
    let mut sc = QpackScratch::new();
    sc.push(b"x_under", b"ok");
    assert_eq!((validate_h3_trailers(&sc, &strict), validate_h3_trailers(&sc, &relaxed)), (Err(H3Error::HeaderSecurity(marbhttp_header_secure::SecureError::UnderscoreInHeaderName)), Ok(())));

    for (name, val, exp) in [(b":status".as_slice(), b"200".as_slice(), Some(H3Error::InvalidPseudoHeader)), (b"X-Upper", b"ok", None), (b"x-ctl", b"bad\r\nval", None)] {
        sc.clear();
        sc.push(name, val);
        let res = validate_h3_trailers(&sc, &relaxed);
        assert!(exp.map_or(res.is_err(), |e| res == Err(e)));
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
    let ev_data = H3Event::Data { stream_id: 4, data: b"hi", fin: true };
    assert_eq!((ev_data.stream_id(), ev_data.is_fin(), ev_data.is_end_stream()), (Some(4), true, true));
    let ev_trl = H3Event::Trailers { stream_id: 12 };
    assert_eq!((ev_trl.stream_id(), ev_trl.is_fin(), H3Event::GoAway { id: 0 }.stream_id()), (Some(12), false, None));

    let unest = H3Connection::with_role(H3Config::new(), H3Role::Server);
    let (mut cli, mut srv) = (H3Connection::with_role_established(H3Config::new(), H3Role::Client), H3Connection::with_role_established(H3Config::new(), H3Role::Server));
    assert_eq!((unest.is_closed(), unest.is_drained(), srv.is_closed(), srv.is_drained(), srv.remote_goaway_id()), (false, false, false, false, None));

    let (mut s_set, mut c_set, mut req_wire, mut pri_wire) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    srv.send_local_settings(&mut s_set).unwrap();
    cli.send_local_settings(&mut c_set).unwrap();
    assert_eq!((s_set[0], c_set[0]), (0x00, 0x00));
    cli.feed_control_frame(&s_set[1..]).unwrap();
    srv.feed_control_frame(&c_set[1..]).unwrap();

    cli.send_headers(0, &req_get(b"sym.example", b"/test"), &mut req_wire, None).unwrap();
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
