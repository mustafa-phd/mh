use marbhttp_h3::{
    decode_varint, encode_h3_frame, encode_prefixed_int, encode_quic_packet_header, encode_varint, huffman_encode, parse_h3_frame, parse_quic_packet_header, validate_h3_request, validate_h3_trailers, H3Config,
    H3Connection, H3Error, H3ErrorCode, H3Event, H3Frame, H3Setting, H3SettingId, H3TransportDriver, IndexingMode, QpackDecoder, QpackEncoder, QpackScratch, QuicPacketHeader, QuicTransport, RequestMethod, SliceSink,
    TransportEvent, QUIC_VERSION_1, QUIC_VERSION_2,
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
        let mut out = Vec::new();
        for (id, d, _) in &self.bidi {
            if *id == sid {
                out.extend_from_slice(d);
            }
        }
        out
    }
}

impl QuicTransport for MemTransport {
    type Error = ();
    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, Self::Error> {
        self.uni.push((stream_id, data.to_vec()));
        Ok(data.len())
    }
    fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error> {
        self.bidi.push((stream_id, data.to_vec(), fin));
        Ok(data.len())
    }
    fn close_connection(&mut self, error_code: H3ErrorCode, _reason: &[u8]) -> Result<(), ()> {
        self.closed = Some(error_code);
        Ok(())
    }
}

fn req_get(host: &'static [u8], path: &'static [u8]) -> [(&'static [u8], &'static [u8]); 4] {
    [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", host), (b":path", path)]
}

fn encode_headers_frame(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut enc = QpackEncoder::new(0, true);
    let mut fs = Vec::new();
    enc.encode_field_section(headers, &mut fs, None);
    let mut frame = Vec::new();
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fs }, &mut frame).unwrap();
    frame
}

#[test]
fn forbidden_trailers_all_41_rejected_inbound_and_outbound() {
    assert_eq!(FORBIDDEN_TRAILERS_41.len(), 41);
    let sec = SecureConfig::new();

    for &name in FORBIDDEN_TRAILERS_41 {
        // 1. Direct validate_h3_trailers (inbound)
        let mut sc = QpackScratch::new();
        sc.push(name, b"1");
        assert_eq!(validate_h3_trailers(&sc, &sec), Err(H3Error::ForbiddenHeader), "inbound validate_h3_trailers must reject {:?}", core::str::from_utf8(name));

        // 2. Inbound H3Connection::feed_request_frame trailers
        let mut srv = H3Connection::new_established(H3Config::new());
        let req_wire = encode_headers_frame(&req_get(b"trailers.example", b"/"));
        srv.feed_request_frame(0, &req_wire, false).unwrap();
        let trl_wire = encode_headers_frame(&[(name, b"1")]);
        assert_eq!(srv.feed_request_frame(0, &trl_wire, true), Err(H3Error::ForbiddenHeader), "inbound feed_request_frame must reject {:?}", core::str::from_utf8(name));

        // 3. Outbound H3Connection::encode_trailers
        let mut out_conn = H3Connection::new_established(H3Config::new());
        let mut wire = Vec::new();
        assert_eq!(out_conn.encode_trailers(0, &[(name, b"1")], &mut wire, None), Err(H3Error::ForbiddenHeader), "outbound encode_trailers must reject {:?}", core::str::from_utf8(name));
        assert!(wire.is_empty());

        // 4. Outbound H3TransportDriver::send_trailers
        let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
        let mut tr = MemTransport::default();
        drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();
        assert_eq!(drv.send_trailers(&mut tr, 0, &[(name, b"1")]), Err(H3Error::ForbiddenHeader), "outbound send_trailers must reject {:?}", core::str::from_utf8(name));
    }

    // Benign trailers must pass both inbound and outbound
    let benign: &[(&[u8], &[u8])] = &[(b"x-checksum", b"sha256=deadbeef"), (b"grpc-status", b"0"), (b"server-timing", b"db;dur=12")];
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut tr = MemTransport::default();
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], Some(b"ok"), false).unwrap();
    drv.send_trailers(&mut tr, 0, benign).unwrap();

    let mut cli = H3Connection::new_client_established(H3Config::new());
    let wire = tr.bidi_bytes(0);
    let mut pos = 0;
    let mut saw_trailers = false;
    while pos < wire.len() {
        let (ev, n) = cli.feed_response_frame(0, &wire[pos..], true).unwrap();
        if matches!(ev, H3Event::Trailers { stream_id: 0 }) {
            saw_trailers = true;
        }
        pos += n;
    }
    assert!(saw_trailers);
}

#[test]
fn outbound_body_framing_guards_and_transactional_rollback() {
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut tr = MemTransport::default();

    // 1xx with fin or non-empty body rejected with FrameUnexpected
    assert_eq!(drv.send_response(&mut tr, 0, &[(b":status", b"100")], None, true), Err(H3Error::FrameUnexpected));
    assert_eq!(drv.send_response(&mut tr, 0, &[(b":status", b"103")], Some(b"x"), false), Err(H3Error::FrameUnexpected));
    assert!(tr.bidi.is_empty());

    // 204 and 304 forbid non-empty body on send_response or subsequent send_data
    assert_eq!(drv.send_response(&mut tr, 0, &[(b":status", b"204")], Some(b"x"), true), Err(H3Error::ContentLengthMismatch));
    assert_eq!(drv.send_response(&mut tr, 4, &[(b":status", b"304")], Some(b"x"), true), Err(H3Error::ContentLengthMismatch));
    drv.send_response(&mut tr, 0, &[(b":status", b"204")], None, false).unwrap();
    assert_eq!(drv.send_data(&mut tr, 0, b"nope", true), Err(H3Error::ContentLengthMismatch));
    drv.send_data(&mut tr, 0, b"", true).unwrap();

    // Content-Length overflow / underflow on send_response, send_data, and send_trailers
    assert_eq!(drv.send_response(&mut tr, 8, &[(b":status", b"200"), (b"content-length", b"5")], Some(b"123456"), true,), Err(H3Error::ContentLengthMismatch));
    assert_eq!(drv.send_response(&mut tr, 8, &[(b":status", b"200"), (b"content-length", b"5")], Some(b"123"), true,), Err(H3Error::ContentLengthMismatch));
    drv.send_response(&mut tr, 8, &[(b":status", b"200"), (b"content-length", b"5")], Some(b"123"), false).unwrap();
    assert_eq!(drv.send_data(&mut tr, 8, b"456", true), Err(H3Error::ContentLengthMismatch));
    assert_eq!(drv.send_data(&mut tr, 8, b"4", true), Err(H3Error::ContentLengthMismatch));
    assert_eq!(drv.send_trailers(&mut tr, 8, &[(b"x-digest", b"ok")]), Err(H3Error::ContentLengthMismatch));
    drv.send_data(&mut tr, 8, b"45", false).unwrap();
    drv.send_trailers(&mut tr, 8, &[(b"x-digest", b"ok")]).unwrap();

    // Server HEAD response with Content-Length: 100 and empty body succeeds when registered
    drv.connection_mut().register_request_method(12, RequestMethod::Head);
    drv.send_response(&mut tr, 12, &[(b":status", b"200"), (b"content-length", b"100")], None, true).unwrap();

    // Client POST Content-Length enforcement
    let mut cdrv = H3TransportDriver::new(H3Connection::new_client_established(H3Config::new()));
    let mut ctr = MemTransport::default();
    let post_hdrs = [(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"api.example"), (b":path", b"/upload"), (b"content-length", b"4")];
    assert_eq!(cdrv.send_request(&mut ctr, 0, &post_hdrs, Some(b"12345"), true), Err(H3Error::ContentLengthMismatch));
    cdrv.send_request(&mut ctr, 0, &post_hdrs, Some(b"12"), false).unwrap();
    cdrv.send_data(&mut ctr, 0, b"34", true).unwrap();

    // Transactional QPACK rollback when framing check rejects outbound headers
    let mut sconn = H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096));
    let mut settings_wire = Vec::new();
    marbhttp_h3::encode_h3_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }], &mut settings_wire).unwrap();
    sconn.feed_control_frame(&settings_wire).unwrap();
    let mut tdrv = H3TransportDriver::new(sconn);
    let mut ttr = MemTransport::default();
    tdrv.set_local_qpack_encoder_stream(7);
    assert_eq!(tdrv.send_response(&mut ttr, 0, &[(b":status", b"204"), (b"x-should-not-index", b"secret-value"),], Some(b"bad"), true,), Err(H3Error::ContentLengthMismatch));
    assert_eq!(tdrv.connection().encoder().dynamic_table().insert_count(), 0);
    assert_eq!(tdrv.connection().encoder().unacked_section_count(), 0);
    assert!(ttr.uni.is_empty());
    assert!(ttr.bidi.is_empty());
}

#[test]
fn outbound_auto_chunking_roundtrip_and_zero_limit_guard() {
    // 1. H3Connection::encode_data auto-chunks 50 bytes into 16 + 16 + 16 + 2
    let conn = H3Connection::new_established(H3Config::new().with_max_frame_payload_size(16));
    let payload: Vec<u8> = (0u8..50).collect();
    let mut wire = Vec::new();
    let written = conn.encode_data(&payload, &mut wire).unwrap();
    assert_eq!(written, wire.len());

    let mut pos = 0;
    let mut chunk_lens = Vec::new();
    let mut reassembled = Vec::new();
    while pos < wire.len() {
        let (frame, n) = parse_h3_frame(&wire[pos..], 16).unwrap();
        let H3Frame::Data { payload: chunk } = frame else {
            panic!("expected DATA frame");
        };
        assert!(chunk.len() <= 16);
        chunk_lens.push(chunk.len());
        reassembled.extend_from_slice(chunk);
        pos += n;
    }
    assert_eq!(chunk_lens, vec![16, 16, 16, 2]);
    assert_eq!(reassembled, payload);

    // 2. Transactional rollback on SliceSink overflow mid-chunking
    let mut small_buf = [0u8; 25];
    let mut sink = SliceSink::new(&mut small_buf);
    assert_eq!(conn.encode_data(&payload, &mut sink), Err(H3Error::BufferTooSmall));
    assert_eq!(sink.as_slice().len(), 0);

    // 3. max_frame_payload_size == 0 rejects non-empty payload, allows empty payload
    let zero_conn = H3Connection::new_established(H3Config::new().with_max_frame_payload_size(0));
    let mut zout = Vec::new();
    assert_eq!(zero_conn.encode_data(b"a", &mut zout), Err(H3Error::FrameTooLarge));
    assert!(zero_conn.encode_data(b"", &mut zout).is_ok());

    // 4. H3TransportDriver send_response + send_data auto-chunking roundtrip through peer
    let cfg = H3Config::new().with_max_frame_payload_size(32);
    let mut sdrv = H3TransportDriver::new(H3Connection::new_established(cfg));
    let mut str_tr = MemTransport::default();
    let part1: Vec<u8> = (0u8..70).collect();
    let part2: Vec<u8> = (70u8..135).collect();
    sdrv.send_response(&mut str_tr, 0, &[(b":status", b"200")], Some(&part1), false).unwrap();
    sdrv.send_data(&mut str_tr, 0, &part2, true).unwrap();

    let mut cdrv = H3TransportDriver::new(H3Connection::new_client_established(cfg));
    let mut ctr = MemTransport::default();
    let mut got_body = Vec::new();
    let mut got_fin = false;
    cdrv.process_event(&mut ctr, TransportEvent::BidiStreamData { stream_id: 0, data: &str_tr.bidi_bytes(0), fin: true }, |ev, _| {
        if let H3Event::Data { data, fin, .. } = ev {
            got_body.extend_from_slice(data);
            got_fin |= fin;
        }
    })
    .unwrap();
    let mut expected = part1;
    expected.extend_from_slice(&part2);
    assert_eq!(got_body, expected);
    assert!(got_fin);
}

#[test]
fn qpack_field_cache_exact_wire_verification_and_fallbacks() {
    let mut enc = QpackEncoder::new(0, true);
    let mut dec = QpackDecoder::new(0, 0);
    let mut sc = QpackScratch::new();
    let cfg = SecureConfig::new();

    // Warm the FieldCache with a >32B wire literal header so mid[0..4] are exercised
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
    dec.decode_field_section(&block, &mut sc, 65_536).unwrap();
    assert!(validate_h3_request(&sc, &cfg).is_ok());

    // Decode again (cache hit) and verify exact match
    dec.decode_field_section(&block, &mut sc, 65_536).unwrap();
    let decoded: Vec<(Vec<u8>, Vec<u8>)> = sc.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
    assert_eq!(decoded.len(), hdrs.len());
    for ((dk, dv), &(ek, ev)) in decoded.iter().zip(hdrs) {
        assert_eq!((dk.as_slice(), dv.as_slice()), (ek, ev));
    }

    // Mutate a single bit in the middle of the raw literal value (uncompressed) and ensure NO false hit
    let mut raw_enc = QpackEncoder::new(0, false);
    let mut raw_block = Vec::new();
    let raw_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cache.example.com"), (b":path", b"/"), (b"x-long-header-name", b"0123456789abcdefghij0123456789")];
    raw_enc.encode_field_section(raw_hdrs, &mut raw_block, None);
    dec.decode_field_section(&raw_block, &mut sc, 65_536).unwrap();
    let mut mutated = raw_block.clone();
    let mid_pos = mutated.len() - 12;
    mutated[mid_pos] ^= 0x01;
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
    assert!(sc.is_never_indexed(4));
    assert_eq!(sc.get(4).unwrap(), (b"x-secret".as_slice(), b"top-secret-token".as_slice()));

    // >16 headers fallback works cleanly
    let mut many: Vec<(&[u8], &[u8])> = req_get(b"many.example", b"/").to_vec();
    for _ in 0..16 {
        many.push((b"x-pad", b"val"));
    }
    let mut many_block = Vec::new();
    enc.encode_field_section(&many, &mut many_block, None);
    dec.decode_field_section(&many_block, &mut sc, 65_536).unwrap();
    assert_eq!(sc.len(), 20);
    assert!(validate_h3_request(&sc, &cfg).is_ok());
}

#[test]
fn quic_varint_and_initial_header_codec_roundtrip() {
    for &v in &[0u64, 1, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, (1u64 << 62) - 1] {
        let mut buf = [0u8; 8];
        let n = encode_varint(v, &mut buf).unwrap();
        let (dec, m) = decode_varint(&buf[..n]).unwrap();
        assert_eq!((dec, m), (v, n));
    }

    for &ver in &[QUIC_VERSION_1, QUIC_VERSION_2] {
        let hdr = QuicPacketHeader::Initial { version: ver, dcid: &[1, 2, 3, 4, 5, 6, 7, 8], scid: &[9, 10, 11, 12, 13, 14, 15, 16], token: &[], payload_len: 1200, pn_len: 2 };
        let mut buf = [0u8; 64];
        let mut sink = SliceSink::new(&mut buf);
        let n = encode_quic_packet_header(&hdr, &mut sink).unwrap();
        assert_eq!(n, 26);
        let (parsed, m) = parse_quic_packet_header(sink.as_slice(), 8).unwrap();
        assert_eq!((parsed, m), (hdr, 26));
    }
}

fn encode_forced_huffman_authority_section(authority: &[u8]) -> Vec<u8> {
    let mut huff = Vec::new();
    huffman_encode(authority, &mut huff);
    // Prefix (RIC=0, DeltaBase=0), static :method=GET (17), static :scheme=https (23),
    // literal with static name :authority (0, N=0, T=1 -> 0x50) + Huffman value, static :path=/ (1).
    let mut block = vec![0x00, 0x00, 0xc0 | 17, 0xc0 | 23, 0x50];
    encode_prefixed_int(huff.len() as u64, 7, 0x80, &mut block);
    block.extend_from_slice(&huff);
    block.push(0xc0 | 1);
    block
}

#[test]
fn huffman_authority_with_underscore_and_crlf_nul_or_userinfo_is_rejected() {
    let cfg = SecureConfig::new();
    let payloads: &[(&str, &[u8])] = &[
        ("underscore+crlf", b"evil_host\r\nX-Injected: 1"),
        ("short underscore+crlf", b"a_b\r\nc"),
        ("underscore+nul", b"evil_host\0.example.com"),
        ("underscore+userinfo", b"user@evil_host"),
        ("underscore+userinfo+port", b"admin:pass@evil_host:443"),
    ];

    for &(label, authority) in payloads {
        let block = encode_forced_huffman_authority_section(authority);

        // 1. QPACK fast-path decoder + validate_h3_request (both cold miss and warm FieldCache hit)
        let mut dec = QpackDecoder::new(0, 0);
        let mut sc = QpackScratch::new();
        for pass in ["cold", "warm"] {
            dec.decode_field_section(&block, &mut sc, 65_536).unwrap();
            assert_eq!(sc.get(2).unwrap(), (b":authority".as_slice(), authority));
            assert!(validate_h3_request(&sc, &cfg).is_err(), "{label} ({pass}) must be rejected by validate_h3_request");
        }

        // 2. Default H3Connection server (both cold and warm stream)
        let mut frame = Vec::new();
        encode_h3_frame(&H3Frame::Headers { encoded_field_section: &block }, &mut frame).unwrap();
        let mut srv = H3Connection::new_established(H3Config::new());
        for (sid, pass) in [(0u64, "cold"), (4u64, "warm")] {
            assert!(srv.feed_request_frame(sid, &frame, true).is_err(), "{label} ({pass}) must be rejected by default H3 server");
        }
    }

    // Sanity: valid Huffman-encoded :authority still succeeds on both QPACK fast path and H3Connection
    let ok_block = encode_forced_huffman_authority_section(b"api.example.com");
    let mut dec = QpackDecoder::new(0, 0);
    let mut sc = QpackScratch::new();
    dec.decode_field_section(&ok_block, &mut sc, 65_536).unwrap();
    assert!(validate_h3_request(&sc, &cfg).is_ok());
    let mut ok_frame = Vec::new();
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &ok_block }, &mut ok_frame).unwrap();
    let mut srv = H3Connection::new_established(H3Config::new());
    assert!(srv.feed_request_frame(0, &ok_frame, true).is_ok());
}
