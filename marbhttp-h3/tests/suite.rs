use marbhttp_h3::*;
use marbhttp_header_secure::{SecureConfig, SecureError};

fn scratch(base: bool, hdrs: &[(&[u8], &[u8])]) -> QpackScratch {
    let mut s = QpackScratch::new();
    if base {
        [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")].iter().for_each(|&(k, v)| s.push(k, v));
    }
    hdrs.iter().for_each(|&(k, v)| s.push(k, v));
    s
}
fn mk_frame(f: H3Frame<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_h3_frame(&f, &mut out).unwrap();
    out
}
fn mk_hdr_frame(enc: &mut QpackEncoder, hdrs: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut blk = Vec::new();
    enc.encode_field_section(hdrs, &mut blk, None);
    mk_frame(H3Frame::Headers { encoded_field_section: &blk })
}
fn huf_rt(sample: &[u8], limit: usize) {
    let (mut e, mut d) = (Vec::new(), Vec::new());
    huffman_encode(sample, &mut e);
    huffman_decode(&e, &mut d, limit).unwrap();
    assert_eq!((e.len(), d.as_slice()), (huffman_encoded_len(sample), sample));
}
macro_rules! err_code {
    ($res:expr, $err:expr, $code:expr) => {{
        let e = $res.unwrap_err();
        assert_eq!((e, e.h3_error_code()), ($err, $code));
    }};
}
macro_rules! rt_wire {
    ($item:expr, $enc:expr, $dec:expr) => {{
        let mut w = Vec::new();
        ($enc)(&$item, &mut w);
        assert_eq!(($dec)(&w).unwrap(), ($item, w.len()));
    }};
}

#[test]
fn varint_and_quic_packet_codecs() {
    for (v, n) in [(0u64, 1), (1, 1), (MAX_VARINT_1B, 1), (MAX_VARINT_1B + 1, 2), (MAX_VARINT_2B, 2), (MAX_VARINT_2B + 1, 4), (MAX_VARINT_4B, 4), (MAX_VARINT_4B + 1, 8), (MAX_VARINT, 8)] {
        let mut buf = [0u8; 8];
        let w = encode_varint(v, &mut buf).unwrap();
        assert_eq!((varint_len(v), w, decode_varint(&buf[..w]).unwrap(), decode_varint_minimal(&buf[..w]).unwrap()), (Some(n), n, (v, n), (v, n)));
    }
    assert_eq!((varint_len(MAX_VARINT + 1), encode_varint(MAX_VARINT + 1, &mut [0u8; 8])), (None, Err(H3Error::VarIntOverflow)));
    assert_eq!((decode_varint(&[0x40, 0x25]), decode_varint_minimal(&[0x40, 0x25]), decode_varint(&[0x40])), (Ok((37, 2)), Err(H3Error::NonMinimalVarInt), Err(H3Error::Incomplete)));
    let (dcid, scid, vers) = (b"\x01\x02\x03\x04\x05\x06\x07\x08", b"\xaa\xbb\xcc\xdd", &[0x00, 0x00, 0x00, 0x01, 0x6b, 0x33, 0x43, 0xcf][..]);
    for hdr in [
        QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid, scid, token: b"retry-tok", payload_len: 1150, pn_len: 2 },
        QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid, scid, payload_len: 512, pn_len: 4 },
        QuicPacketHeader::Handshake { version: QUIC_VERSION_2, dcid, scid, payload_len: 256, pn_len: 1 },
        QuicPacketHeader::Retry { version: QUIC_VERSION_1, dcid, scid, retry_token: b"server-retry-token", integrity_tag: [0x5a; 16] },
        QuicPacketHeader::VersionNegotiation { dcid, scid, versions: vers },
        QuicPacketHeader::ShortOneRtt { spin_bit: true, key_phase: true, pn_len: 3, dcid },
    ] {
        rt_wire!(hdr, |h, w| assert!(encode_quic_packet_header(h, w).is_ok()), |w| parse_quic_packet_header(w, dcid.len()));
    }
    assert_eq!(QuicPacketHeader::VersionNegotiation { dcid, scid, versions: vers }.version_list().unwrap().collect::<Vec<_>>(), vec![QUIC_VERSION_1, QUIC_VERSION_2]);
    assert_eq!(parse_quic_packet_header(&[0x00, 1, 2, 3, 4], 4), Err(H3Error::InvalidQuicPacket));
    let (token, mut pkt) = ([0xdeu8; 16], vec![0x43, 0x11, 0x22, 0x33, 0x44]);
    pkt.extend_from_slice(&token);
    assert!(detect_stateless_reset(&pkt, &token));
    pkt[0] = 0x80;
    assert!(!detect_stateless_reset(&pkt, &token));
    for frame in [
        ConnectionCloseFrame::Transport { error_code: QuicTransportErrorCode::ProtocolViolation.as_u64(), frame_type: 0x06, reason: b"bad crypto frame" },
        ConnectionCloseFrame::Application { error_code: H3ErrorCode::MissingSettings.as_u64(), reason: b"missing settings" },
    ] {
        rt_wire!(frame, |f, w| assert!(encode_connection_close(f, w).is_ok()), parse_connection_close);
    }
}

#[test]
fn quic_lifecycle_and_zero_rtt_replay_safety() {
    let mut lc = QuicLifecycle::default();
    let init = QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: b"12345678", scid: b"abcd", token: b"", payload_len: 1180, pn_len: 2 };
    assert_eq!((lc.level(), lc.on_client_initial(MIN_INITIAL_DATAGRAM_LEN - 1, &init)), (EncryptionLevel::Initial, Err(H3Error::InitialDatagramTooSmall)));
    lc.on_client_initial(MIN_INITIAL_DATAGRAM_LEN, &init).unwrap();
    assert_eq!((lc.address_validated(), lc.remaining_amplification_budget(), lc.can_send_bytes(3600), lc.can_send_bytes(3601)), (false, 3600, true, false));
    assert_eq!((lc.record_sent_bytes(3000), lc.record_sent_bytes(601), lc.record_sent_bytes(600)), (Ok(()), Err(H3Error::AntiAmplificationLimit), Ok(())));
    assert_eq!((lc.remaining_amplification_budget(), lc.on_handshake_alpn(b"h2")), (0, Err(H3Error::InvalidAlpn)));
    lc.on_handshake_alpn(b"h3").unwrap();
    assert_eq!((lc.level(), lc.address_validated(), lc.remaining_amplification_budget()), (EncryptionLevel::Handshake, true, u64::MAX));
    lc.confirm_handshake().unwrap();
    let short = |kp| QuicPacketHeader::ShortOneRtt { spin_bit: kp, key_phase: kp, pn_len: 2, dcid: b"12345678" };
    assert_eq!((lc.level(), lc.handshake_confirmed(), lc.on_short_header(&short(false)), lc.on_short_header(&short(true))), (EncryptionLevel::OneRtt, true, Ok(false), Ok(true)));
    lc.on_path_challenge();
    lc.on_path_response_migrated().unwrap();
    assert_eq!((lc.key_updates(), lc.key_phase(), lc.migrations_completed()), (1, true, 1));
    let mut enc = QpackEncoder::new(0, true);
    let get_wire = mk_hdr_frame(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/status")]);
    let post_wire = mk_hdr_frame(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/pay")]);
    let zrtt = QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"1234", scid: b"5678", payload_len: 100, pn_len: 2 };
    let mut conn = H3Connection::new(H3Config::new());
    conn.lifecycle_mut().on_zero_rtt_packet(&zrtt).unwrap();
    assert!(matches!(conn.feed_request_frame(0, &get_wire, true).unwrap().0, H3Event::RequestHeaders { level: EncryptionLevel::ZeroRtt, .. }));
    err_code!(conn.feed_request_frame(4, &post_wire, true), H3Error::ZeroRttReplayRejected, H3ErrorCode::RequestRejected);
    let mut allow = H3Connection::new(H3Config::new().with_zero_rtt_policy(ZeroRttPolicy::AllowAll));
    allow.lifecycle_mut().on_zero_rtt_packet(&zrtt).unwrap();
    assert!(matches!(allow.feed_request_frame(0, &post_wire, true).unwrap().0, H3Event::RequestHeaders { level: EncryptionLevel::ZeroRtt, .. }));
}

#[test]
fn h3_reserved_h2_frames_and_critical_stream_guards() {
    for reserved in [0x02u8, 0x06, 0x08, 0x09] {
        err_code!(parse_h3_frame(&[reserved, 0x00], 1024), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
    }
    assert!(H3FrameType::is_grease(0x5f) && parse_h3_frame(&mk_frame(H3Frame::Unknown { frame_type: 0x5f, payload: b"grease" }), 1024).unwrap().0 == H3Frame::Unknown { frame_type: 0x5f, payload: b"grease" });
    let mut conn = H3Connection::new_established(H3Config::new());
    for (id1, id2, wire, ty) in [(2, 6, 0x00u8, UniStreamType::Control), (10, 14, 0x02, UniStreamType::QpackEncoder), (18, 22, 0x03, UniStreamType::QpackDecoder)] {
        assert_eq!((conn.open_uni_stream(id1, &[wire]).unwrap().0, conn.open_uni_stream(id2, &[wire]).unwrap_err()), (ty, H3Error::DuplicateCriticalStream));
    }
    err_code!(conn.close_uni_stream(2), H3Error::ClosedCriticalStream, H3ErrorCode::ClosedCriticalStream);
    let (goaway, mut settings) = (mk_frame(H3Frame::GoAway { id: 0 }), Vec::new());
    err_code!(conn.feed_control_frame(&goaway), H3Error::MissingSettings, H3ErrorCode::MissingSettings);
    encode_h3_settings(&[H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 32_768 }], &mut settings).unwrap();
    assert!(matches!(conn.feed_control_frame(&settings).unwrap().0, H3Event::Settings(s) if s.max_field_section_size == Some(32_768)));
    assert_eq!((conn.feed_control_frame(&settings).unwrap_err(), conn.feed_control_frame(&mk_frame(H3Frame::Data { payload: b"x" })).unwrap_err()), (H3Error::FrameUnexpected, H3Error::FrameUnexpected));
    assert_eq!((conn.feed_request_frame(0, &settings, false).unwrap_err(), conn.feed_request_frame(0, &goaway, false).unwrap_err()), (H3Error::FrameUnexpected, H3Error::FrameUnexpected));
    assert_eq!(H3SettingId::from_u64(0x02), Err(H3Error::SettingsError));
}

#[test]
fn qpack_static_dynamic_huffman_and_scratch() {
    assert_eq!(QPACK_STATIC_TABLE.len(), 99);
    for (idx, exp) in [(0, Some((b":authority".as_slice(), b"".as_slice()))), (17, Some((b":method", b"GET"))), (25, Some((b":status", b"200"))), (98, Some((b"x-frame-options", b"sameorigin"))), (99, None)] {
        assert_eq!(static_entry(idx), exp);
    }
    for (i, &(name, value)) in QPACK_STATIC_TABLE.iter().enumerate() {
        let (idx, exact) = static_lookup(name, b"__non_matching_val__").unwrap();
        assert!(static_lookup(name, value) == Some((i, true)) && !exact && QPACK_STATIC_TABLE[idx].0 == name);
    }
    assert_eq!(static_lookup(b"x-definitely-not-static", b"val"), None);
    for inst in [
        QpackEncoderInstruction::SetDynamicTableCapacity(4096),
        QpackEncoderInstruction::InsertWithNameRef { is_static: true, name_index: 0, value: b"api.example.com".to_vec() },
        QpackEncoderInstruction::InsertWithLiteralName { name: b"x-custom".to_vec(), value: b"val-123".to_vec() },
        QpackEncoderInstruction::Duplicate(0),
    ] {
        rt_wire!(inst, |i, w| encode_encoder_instruction(i, true, w), |w| decode_encoder_instruction(w, 4096));
    }
    for dinst in [QpackDecoderInstruction::SectionAck(0), QpackDecoderInstruction::StreamCancellation(4), QpackDecoderInstruction::InsertCountIncrement(2)] {
        rt_wire!(dinst, |i: &QpackDecoderInstruction, w| encode_decoder_instruction(*i, w), decode_decoder_instruction);
    }
    let headers: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cdn.example.com"), (b":path", b"/assets/app.js"), (b"x-trace-id", b"0123456789abcdef")];
    let (mut enc, mut enc_stream, mut fs, mut dec, mut sc) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new(), QpackDecoder::new(4096, 0), QpackScratch::new());
    enc.encode_field_section(headers, &mut fs, Some(&mut enc_stream));
    assert!(!enc_stream.is_empty() && dec.decode_field_section(&fs, &mut sc, 65_536) == Err(H3Error::QpackBlockedStreamLimit));
    assert_eq!(dec.feed_encoder_stream(&enc_stream).unwrap(), enc_stream.len());
    assert!(dec.decode_field_section(&fs, &mut sc, 65_536).unwrap() > 0 && sc.len() == headers.len());
    for (h, &(en, ev)) in sc.headers().iter().zip(headers.iter()) {
        assert_eq!((h.name.as_slice(sc.buffer()), h.value.as_slice(sc.buffer())), (en, ev));
    }
    assert_eq!(dec.decode_field_section(&fs, &mut sc, 32), Err(H3Error::FieldSectionTooLarge));
    sc.clear();
    (0..32u8).for_each(|i| sc.push(b"x-spill-header", &[b'a' + (i % 26); 24]));
    assert!(sc.len() == 32 && sc.buffer().len() > 512 && sc.headers()[31].value.as_slice(sc.buffer()) == [b'a' + (31 % 26); 24]);
    sc.clear();
    assert!(sc.is_empty());
    sc.push(b":method", b"GET");
    assert_eq!((sc.len(), sc.headers()[0].value.as_slice(sc.buffer())), (1, b"GET".as_slice()));
    let all_bytes: Vec<u8> = (0u8..=255).collect();
    huf_rt(b"https://api.example.com/v1/users?active=true", 256);
    huf_rt(&all_bytes, 1024);
    let sample = b"application/json; charset=utf-8!";
    (0..=sample.len()).for_each(|len| huf_rt(&sample[..len], 64));
    let (mut h_enc, mut h_dec) = (Vec::new(), Vec::new());
    huffman_encode(b"a", &mut h_enc);
    for bad in [&[0xff][..], &[0xff; 4][..], &[0xff, 0xff, 0xff, 0xfc][..], &[h_enc[0] & !1][..]] {
        assert_eq!(huffman_decode(bad, &mut h_dec, 64), Err(H3Error::InvalidHuffman));
    }
    assert_eq!(huffman_decode(&h_enc, &mut h_dec, 0), Err(H3Error::FieldSectionTooLarge));
    let mut dt = QpackDynamicTable::new(160);
    let (idx0, idx1) = (dt.insert(b"x-key", b"val-0").unwrap(), dt.insert(b"x-key", b"val-1").unwrap());
    assert_eq!((dt.find(b"x-key", b"val-0"), dt.find(b"x-key", b"val-1"), dt.find(b"x-key", b"other")), (Some((idx0, true)), Some((idx1, true)), Some((idx1, false))));
    let idx2 = dt.insert(b"x-key", b"val-0").unwrap();
    assert_eq!(dt.find(b"x-key", b"val-0"), Some((idx2, true)));
    dt.set_capacity(48).unwrap();
    assert!(dt.size() <= 48 && dt.set_capacity(256) == Err(H3Error::QpackTableCapacityExceeded));
    assert_eq!((dt.find(b"x-key", b"val-1"), dt.find(b"x-key", b"val-0")), (Some((idx2, false)), Some((idx2, true))));
    dt.set_capacity(0).unwrap();
    assert_eq!(dt.find(b"x-key", b"val-0"), None);
}

#[test]
fn header_secure_body_secure_swar_and_http1_bridge() {
    let mut cfg = SecureConfig::new();
    let sc = scratch(false, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/orders"), (b"content-length", b"11"), (b"te", b"trailers")]);
    let (head, mut h1) = (validate_h3_request(&sc, &cfg).unwrap(), Vec::new());
    head.to_verified_http1(&sc, &cfg, &mut h1).unwrap();
    assert!(head.content_length == Some(11) && h1.starts_with(b"POST /v1/orders HTTP/1.1\r\n"));
    for (extra, exp) in [
        ((b"transfer-encoding".as_slice(), b"chunked".as_slice()), H3Error::ForbiddenHeader),
        ((b"X-Bad", b"1"), H3Error::InvalidHeaderName),
        ((b"host", b"b.example.com"), H3Error::HeaderSecurity(SecureError::HostAuthorityMismatch)),
    ] {
        assert_eq!(validate_h3_request(&scratch(true, &[extra]), &cfg), Err(exp));
    }
    let long_req =
        scratch(false, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items/1234567890?a=1&b=2"), (b"x-long-val", b"0123456789abcdef\tmiddle-tab\x80obs")]);
    assert!(validate_h3_request(&long_req, &cfg).is_ok());
    for bad_val in [b" leading".as_slice(), b"trailing\t", b"01234567\x0089abcdef", b"01234567\x1f89abcdef", b"01234567\x7f89abcdef"] {
        assert_eq!(validate_h3_request(&scratch(true, &[(b"x-test", bad_val)]), &cfg), Err(H3Error::InvalidHeaderValue));
    }
    let under = scratch(true, &[(b"x_under", b"1")]);
    cfg.strict_no_underscores = true;
    assert_eq!(validate_h3_request(&under, &cfg), Err(H3Error::HeaderSecurity(SecureError::UnderscoreInHeaderName)));
    cfg.strict_no_underscores = false;
    assert!(validate_h3_request(&under, &cfg).is_ok());
    for bad_path in [b"/a b/cdefghij".as_slice(), b"/abcdefg\x7fhij", b"//double"] {
        assert_eq!(validate_h3_request(&scratch(false, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", bad_path)]), &cfg), Err(H3Error::HeaderSecurity(SecureError::MalformedRequestTarget)));
    }
    let resp = validate_h3_response(&scratch(false, &[(b":status", b"200"), (b"content-length", b"42")]), &cfg).unwrap();
    let r304 = validate_h3_response(&scratch(false, &[(b":status", b"304"), (b"content-length", b"42")]), &cfg).unwrap();
    assert_eq!((resp.status, resp.content_length, resp.framing(RequestMethod::Other)), (200, Some(42), Framing::ContentLength(42)));
    assert_eq!((resp.framing(RequestMethod::Head), resp.framing(RequestMethod::Connect), r304.framing(RequestMethod::Other)), (Framing::NoBody, Framing::NoBody, Framing::NoBody));
    let mut enc = QpackEncoder::new(0, true);
    let hdr_frame = mk_hdr_frame(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/upload"), (b"content-length", b"10")]);
    let (short_data, over_data) = (mk_frame(H3Frame::Data { payload: b"1234" }), mk_frame(H3Frame::Data { payload: b"0123456789EXTRA" }));
    let (mut c1, mut c2, mut c3) = (H3Connection::new_established(H3Config::new()), H3Connection::new_established(H3Config::new()), H3Connection::new_established(H3Config::new().with_max_body(4)));
    c1.feed_request_frame(0, &hdr_frame, false).unwrap();
    c2.feed_request_frame(0, &hdr_frame, false).unwrap();
    err_code!(c1.feed_request_frame(0, &short_data, true), H3Error::ContentLengthMismatch, H3ErrorCode::MessageError);
    assert_eq!((c2.feed_request_frame(0, &over_data, true).unwrap_err(), c3.feed_request_frame(0, &hdr_frame, false).unwrap_err()), (H3Error::ContentLengthMismatch, H3Error::BodyTooLarge));
    c3.feed_request_frame(4, &mk_hdr_frame(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/upload")]), false).unwrap();
    assert_eq!(c3.feed_request_frame(4, &over_data, true).unwrap_err(), H3Error::BodyTooLarge);
}

#[derive(Default)]
struct MockTransport(Vec<(u64, Vec<u8>)>);
impl QuicTransport for MockTransport {
    type Error = ();
    fn send_uni_stream(&mut self, id: u64, data: &[u8]) -> Result<usize, ()> {
        self.0.push((id, data.to_vec()));
        Ok(data.len())
    }
    fn send_bidi_stream(&mut self, _: u64, data: &[u8], _: bool) -> Result<usize, ()> {
        Ok(data.len())
    }
    fn close_connection(&mut self, _: H3ErrorCode, _: &[u8]) -> Result<(), ()> {
        Ok(())
    }
}

#[test]
fn transport_driver_routes_uni_and_bidi_streams() {
    let (mut driver, mut transport, mut ctrl, mut got_settings, mut got_req) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), MockTransport::default(), Vec::new(), false, false);
    driver.set_local_qpack_decoder_stream(11);
    UniStreamType::Control.encode(&mut ctrl).unwrap();
    encode_h3_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }], &mut ctrl).unwrap();
    driver.process_event(&mut transport, TransportEvent::UniStreamData { stream_id: 2, data: &ctrl, fin: false }, |ev, _| got_settings |= matches!(ev, H3Event::Settings(_))).unwrap();
    assert!(got_settings);
    let (mut enc, mut enc_inst, mut fs, mut qpack_uni) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new(), Vec::new());
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"h3.example.com"), (b":path", b"/hello")], &mut fs, Some(&mut enc_inst));
    UniStreamType::QpackEncoder.encode(&mut qpack_uni).unwrap();
    qpack_uni.extend_from_slice(&enc_inst);
    driver.process_event(&mut transport, TransportEvent::UniStreamData { stream_id: 6, data: &qpack_uni, fin: false }, |_, _| {}).unwrap();
    let req_wire = mk_frame(H3Frame::Headers { encoded_field_section: &fs });
    driver
        .process_event(&mut transport, TransportEvent::BidiStreamData { stream_id: 0, data: &req_wire, fin: true }, |ev, conn| {
            if let H3Event::RequestHeaders { head, .. } = ev {
                assert_eq!(head.authority(conn.header_scratch()), Some(b"h3.example.com".as_slice()));
                got_req = true;
            }
        })
        .unwrap();
    assert!(got_req && transport.0.len() == 1 && transport.0[0].0 == 11);
    let mut fh = Vec::new();
    H3FrameHeader { frame_type: H3FrameType::Data, length: 128 }.encode(&mut fh).unwrap();
    assert_eq!(H3FrameHeader::decode(&fh).unwrap(), (H3FrameHeader { frame_type: H3FrameType::Data, length: 128 }, fh.len()));
}
