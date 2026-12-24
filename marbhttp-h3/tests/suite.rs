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
fn mk_hdrs_raw(encoded_field_section: &[u8]) -> Vec<u8> {
    mk_frame(H3Frame::Headers { encoded_field_section })
}
fn mk_data(payload: &[u8]) -> Vec<u8> {
    mk_frame(H3Frame::Data { payload })
}
fn mk_prio_req(element_id: u64, priority_field_value: &[u8]) -> Vec<u8> {
    mk_frame(H3Frame::PriorityUpdateRequest { element_id, priority_field_value })
}
fn mk_hdr_frame(enc: &mut QpackEncoder, hdrs: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut blk = Vec::new();
    enc.encode_field_section(hdrs, &mut blk, None);
    mk_hdrs_raw(&blk)
}
fn setting(id: H3SettingId, value: u64) -> H3Setting {
    H3Setting { id, value }
}
fn mk_settings(s: &[H3Setting]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_h3_settings(s, &mut out).unwrap();
    out
}
fn mk_settings_5(cap: u64, mfs: u64, blk: u64, conn: u64, dg: u64) -> Vec<u8> {
    mk_settings(&[
        setting(H3SettingId::QpackMaxTableCapacity, cap),
        setting(H3SettingId::MaxFieldSectionSize, mfs),
        setting(H3SettingId::QpackBlockedStreams, blk),
        setting(H3SettingId::EnableConnectProtocol, conn),
        setting(H3SettingId::H3Datagram, dg),
    ])
}
fn mk_uni(ty: UniStreamType, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    ty.encode(&mut out).unwrap();
    out.extend_from_slice(payload);
    out
}
fn srv() -> H3Connection {
    H3Connection::new_established(H3Config::new())
}
fn srv_cfg(c: H3Config) -> H3Connection {
    H3Connection::new_established(c)
}
fn cli_cfg(c: H3Config) -> H3Connection {
    H3Connection::new_client_established(c)
}
fn drv_tr(c: H3Connection) -> (H3TransportDriver, MockTransport) {
    (H3TransportDriver::new(c), MockTransport::default())
}
fn enc_pair(cap: usize, hdrs: &[(&[u8], &[u8])]) -> (Vec<u8>, Vec<u8>) {
    let (mut e, mut es, mut fs) = (QpackEncoder::new(cap, true), Vec::new(), Vec::new());
    e.encode_field_section(hdrs, &mut fs, Some(&mut es));
    (es, fs)
}
fn enc_einsts(insts: &[QpackEncoderInstruction]) -> Vec<u8> {
    let mut out = Vec::new();
    for i in insts {
        encode_encoder_instruction(i, false, &mut out);
    }
    out
}
fn enc_dinst(inst: QpackDecoderInstruction) -> Vec<u8> {
    let mut out = Vec::new();
    encode_decoder_instruction(inst, &mut out);
    out
}
fn req4<'a>(m: &'a [u8], a: &'a [u8], p: &'a [u8]) -> [(&'a [u8], &'a [u8]); 4] {
    [(b":method", m), (b":scheme", b"https"), (b":authority", a), (b":path", p)]
}
fn mk_req(m: &[u8], a: &[u8], p: &[u8]) -> Vec<u8> {
    mk_hdr_frame(&mut QpackEncoder::new(0, true), &req4(m, a, p))
}
fn hdrs_eq(sc: &QpackScratch, exp: &[(&[u8], &[u8])]) {
    assert_eq!(sc.len(), exp.len());
    for (h, &(en, ev)) in sc.headers().iter().zip(exp) {
        assert_eq!((h.name.as_slice(sc.buffer()), h.value.as_slice(sc.buffer())), (en, ev));
    }
}
fn feed_uni<F: FnMut(H3Event<'_>, &H3Connection)>(d: &mut H3TransportDriver, t: &mut MockTransport, stream_id: u64, data: &[u8], fin: bool, cb: F) -> Result<(), H3Error> {
    d.process_event(t, TransportEvent::UniStreamData { stream_id, data, fin }, cb)
}
fn feed_uni_ok(d: &mut H3TransportDriver, t: &mut MockTransport, stream_id: u64, data: &[u8], fin: bool) -> Result<(), H3Error> {
    feed_uni(d, t, stream_id, data, fin, |_, _| {})
}
fn feed_bidi<F: FnMut(H3Event<'_>, &H3Connection)>(d: &mut H3TransportDriver, t: &mut MockTransport, stream_id: u64, data: &[u8], fin: bool, cb: F) -> Result<(), H3Error> {
    d.process_event(t, TransportEvent::BidiStreamData { stream_id, data, fin }, cb)
}
fn feed_bidi_ok(d: &mut H3TransportDriver, t: &mut MockTransport, stream_id: u64, data: &[u8], fin: bool) -> Result<(), H3Error> {
    feed_bidi(d, t, stream_id, data, fin, |_, _| {})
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
    assert_eq!(
        (varint_len(MAX_VARINT + 1), encode_varint(MAX_VARINT + 1, &mut [0u8; 8]), decode_varint(&[0x40, 0x25]), decode_varint_minimal(&[0x40, 0x25]), decode_varint(&[0x40])),
        (None, Err(H3Error::VarIntOverflow), Ok((37, 2)), Err(H3Error::NonMinimalVarInt), Err(H3Error::Incomplete))
    );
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
    let (token, mut pkt) = ([0xdeu8; 16], vec![0x43, 0x11, 0x22, 0x33, 0x44]);
    pkt.extend_from_slice(&token);
    assert!(
        QuicPacketHeader::VersionNegotiation { dcid, scid, versions: vers }.version_list().unwrap().collect::<Vec<_>>() == vec![QUIC_VERSION_1, QUIC_VERSION_2]
            && parse_quic_packet_header(&[0x00, 1, 2, 3, 4], 4) == Err(H3Error::InvalidQuicPacket)
            && detect_stateless_reset(&pkt, &token)
    );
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
    assert_eq!(
        (
            lc.address_validated(),
            lc.remaining_amplification_budget(),
            lc.can_send_bytes(3600),
            lc.can_send_bytes(3601),
            lc.record_sent_bytes(3000),
            lc.record_sent_bytes(601),
            lc.record_sent_bytes(600),
            lc.remaining_amplification_budget(),
            lc.on_handshake_alpn(b"h2")
        ),
        (false, 3600, true, false, Ok(()), Err(H3Error::AntiAmplificationLimit), Ok(()), 0, Err(H3Error::InvalidAlpn))
    );
    lc.on_handshake_alpn(b"h3").unwrap();
    assert_eq!((lc.level(), lc.address_validated(), lc.remaining_amplification_budget()), (EncryptionLevel::Handshake, false, 0));
    let hs = QuicPacketHeader::Handshake { version: QUIC_VERSION_1, dcid: b"12345678", scid: b"abcd", payload_len: 128, pn_len: 2 };
    lc.on_client_handshake(&hs).unwrap();
    assert_eq!((lc.address_validated(), lc.remaining_amplification_budget()), (true, u64::MAX));
    lc.confirm_handshake().unwrap();
    let short = |kp| QuicPacketHeader::ShortOneRtt { spin_bit: kp, key_phase: kp, pn_len: 2, dcid: b"12345678" };
    assert_eq!((lc.level(), lc.handshake_confirmed(), lc.on_short_header(&short(false)), lc.on_short_header(&short(true))), (EncryptionLevel::OneRtt, true, Ok(false), Ok(true)));
    lc.on_path_challenge();
    lc.on_path_response_migrated().unwrap();
    assert_eq!((lc.key_updates(), lc.key_phase(), lc.migrations_completed()), (1, true, 1));
    let (get_wire, post_wire) = (mk_req(b"GET", b"example.com", b"/status"), mk_req(b"POST", b"example.com", b"/pay"));
    let zrtt = QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"1234", scid: b"5678", payload_len: 100, pn_len: 2 };
    let (mut conn, mut allow) = (H3Connection::new(H3Config::new()), H3Connection::new(H3Config::new().with_zero_rtt_policy(ZeroRttPolicy::AllowAll)));
    conn.lifecycle_mut().on_zero_rtt_packet(&zrtt).unwrap();
    allow.lifecycle_mut().on_zero_rtt_packet(&zrtt).unwrap();
    assert!(matches!(conn.feed_request_frame(0, &get_wire, true).unwrap().0, H3Event::RequestHeaders { level: EncryptionLevel::ZeroRtt, .. }));
    err_code!(conn.feed_request_frame(4, &post_wire, true), H3Error::ZeroRttReplayRejected, H3ErrorCode::RequestRejected);
    assert!(matches!(allow.feed_request_frame(0, &post_wire, true).unwrap().0, H3Event::RequestHeaders { level: EncryptionLevel::ZeroRtt, .. }));
}

#[test]
fn h3_reserved_h2_frames_and_critical_stream_guards() {
    for reserved in [0x02u8, 0x06, 0x08, 0x09] {
        err_code!(parse_h3_frame(&[reserved, 0x00], 1024), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
    }
    assert!(H3FrameType::is_grease(0x5f) && parse_h3_frame(&mk_frame(H3Frame::Unknown { frame_type: 0x5f, payload: b"grease" }), 1024).unwrap().0 == H3Frame::Unknown { frame_type: 0x5f, payload: b"grease" });
    let mut conn = srv();
    for (id1, id2, wire, ty) in [(2, 6, 0x00u8, UniStreamType::Control), (10, 14, 0x02, UniStreamType::QpackEncoder), (18, 22, 0x03, UniStreamType::QpackDecoder)] {
        assert_eq!((conn.open_uni_stream(id1, &[wire]).unwrap().0, conn.open_uni_stream(id2, &[wire]).unwrap_err()), (ty, H3Error::DuplicateCriticalStream));
    }
    err_code!(conn.close_uni_stream(2), H3Error::ClosedCriticalStream, H3ErrorCode::ClosedCriticalStream);
    let (goaway, settings) = (mk_frame(H3Frame::GoAway { id: 0 }), mk_settings(&[H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 32_768 }]));
    err_code!(conn.feed_control_frame(&goaway), H3Error::MissingSettings, H3ErrorCode::MissingSettings);
    assert!(matches!(conn.feed_control_frame(&settings).unwrap().0, H3Event::Settings(s) if s.max_field_section_size == Some(32_768)));
    assert_eq!((conn.feed_control_frame(&settings).unwrap_err(), conn.feed_control_frame(&mk_data(b"x")).unwrap_err()), (H3Error::FrameUnexpected, H3Error::FrameUnexpected));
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
    let (mut enc, mut enc_stream, mut fs, mut dec) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new(), QpackDecoder::new(4096, 0));
    enc.encode_field_section(headers, &mut fs, Some(&mut enc_stream));
    let (mut sc, all_bytes, sample) = (QpackScratch::new(), (0u8..=255).collect::<Vec<_>>(), b"application/json; charset=utf-8!");
    assert!(!enc_stream.is_empty() && dec.decode_field_section(&fs, &mut sc, 65_536) == Err(H3Error::QpackBlockedStreamLimit));
    assert!(dec.feed_encoder_stream(&enc_stream).unwrap() == enc_stream.len() && dec.decode_field_section(&fs, &mut sc, 65_536).unwrap() > 0);
    hdrs_eq(&sc, headers);
    assert_eq!(dec.decode_field_section(&fs, &mut sc, 32), Err(H3Error::FieldSectionTooLarge));
    sc.clear();
    (0..32u8).for_each(|i| sc.push(b"x-spill-header", &[b'a' + (i % 26); 24]));
    assert!(sc.len() == 32 && sc.buffer().len() > 512 && sc.headers()[31].value.as_slice(sc.buffer()) == [b'a' + (31 % 26); 24]);
    sc.clear();
    assert!(sc.is_empty());
    sc.push(b":method", b"GET");
    assert_eq!((sc.len(), sc.headers()[0].value.as_slice(sc.buffer())), (1, b"GET".as_slice()));
    huf_rt(b"https://api.example.com/v1/users?active=true", 256);
    huf_rt(&all_bytes, 1024);
    (0..=sample.len()).for_each(|len| huf_rt(&sample[..len], 64));
    let (mut h_enc, mut h_dec) = (Vec::new(), Vec::new());
    huffman_encode(b"a", &mut h_enc);
    for bad in [&[0xff][..], &[0xff; 4][..], &[0xff, 0xff, 0xff, 0xfc][..], &[h_enc[0] & !1][..]] {
        assert_eq!(huffman_decode(bad, &mut h_dec, 64), Err(H3Error::InvalidHuffman));
    }
    assert_eq!(huffman_decode(&h_enc, &mut h_dec, 0), Err(H3Error::FieldSectionTooLarge));
    let mut dt = QpackDynamicTable::new(160);
    let (idx0, idx1) = (dt.insert(b"x-key", b"val-0").unwrap(), dt.insert(b"x-key", b"val-1").unwrap());
    let idx2 = dt.insert(b"x-key", b"val-0").unwrap();
    assert_eq!((dt.find(b"x-key", b"val-0"), dt.find(b"x-key", b"val-1"), dt.find(b"x-key", b"other"), idx0, idx1), (Some((idx2, true)), Some((idx1, true)), Some((idx2, false)), 0, 1));
    dt.set_capacity(48).unwrap();
    assert!(dt.size() <= 48 && dt.set_capacity(256) == Err(H3Error::QpackTableCapacityExceeded) && dt.find(b"x-key", b"val-1") == Some((idx2, false)) && dt.find(b"x-key", b"val-0") == Some((idx2, true)));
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
    let (short_data, over_data) = (mk_data(b"1234"), mk_data(b"0123456789EXTRA"));
    let (mut c1, mut c2, mut c3) = (srv(), srv(), H3Connection::new_established(H3Config::new().with_max_body(4)));
    c1.feed_request_frame(0, &hdr_frame, false).unwrap();
    c2.feed_request_frame(0, &hdr_frame, false).unwrap();
    err_code!(c1.feed_request_frame(0, &short_data, true), H3Error::ContentLengthMismatch, H3ErrorCode::MessageError);
    assert_eq!((c2.feed_request_frame(0, &over_data, true).unwrap_err(), c3.feed_request_frame(0, &hdr_frame, false).unwrap_err()), (H3Error::ContentLengthMismatch, H3Error::BodyTooLarge));
    c3.feed_request_frame(4, &mk_hdr_frame(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/upload")]), false).unwrap();
    assert_eq!(c3.feed_request_frame(4, &over_data, true).unwrap_err(), H3Error::BodyTooLarge);
}

#[derive(Default)]
struct MockTransport {
    uni: Vec<(u64, Vec<u8>)>,
    bidi: Vec<(u64, Vec<u8>, bool)>,
    datagrams: Vec<Vec<u8>>,
    resets: Vec<(u64, H3ErrorCode)>,
    stopped: Vec<(u64, H3ErrorCode)>,
    closed: Vec<H3ErrorCode>,
    fail_uni: bool,
    fail_bidi: bool,
    stall_bidi: bool,
    max_chunk: Option<usize>,
    bidi_chunk_limit: Option<usize>,
    budget: Option<usize>,
}
impl MockTransport {
    fn take_len(&mut self, len: usize, cap: Option<usize>) -> usize {
        let mut n = cap.map_or(len, |m| len.min(m));
        if let Some(b) = &mut self.budget {
            n = n.min(*b);
            *b -= n;
        }
        n
    }
    fn uni_bytes(&self, id: u64) -> Vec<u8> {
        self.uni.iter().filter(|(sid, _)| *sid == id).flat_map(|(_, b)| b.iter().copied()).collect()
    }
    fn bidi_bytes(&self, id: u64) -> (Vec<u8>, bool) {
        let (mut out, mut fin) = (Vec::new(), false);
        for (sid, b, f) in &self.bidi {
            if *sid == id {
                out.extend_from_slice(b);
                fin |= *f;
            }
        }
        (out, fin)
    }
}
impl QuicTransport for MockTransport {
    type Error = ();
    fn send_uni_stream(&mut self, id: u64, data: &[u8]) -> Result<usize, ()> {
        if self.fail_uni {
            return Err(());
        }
        let n = self.take_len(data.len(), self.max_chunk);
        if n > 0 {
            self.uni.push((id, data[..n].to_vec()));
        }
        Ok(n)
    }
    fn send_bidi_stream(&mut self, id: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
        if self.fail_bidi {
            return Err(());
        }
        if self.stall_bidi {
            return Ok(0);
        }
        let n = self.take_len(data.len(), self.bidi_chunk_limit.or(self.max_chunk));
        let send_fin = fin && n == data.len();
        if n > 0 || send_fin {
            self.bidi.push((id, data[..n].to_vec(), send_fin));
        }
        Ok(n)
    }
    fn send_datagram(&mut self, data: &[u8]) -> Result<usize, ()> {
        self.datagrams.push(data.to_vec());
        Ok(data.len())
    }
    fn close_connection(&mut self, code: H3ErrorCode, _: &[u8]) -> Result<(), ()> {
        self.closed.push(code);
        Ok(())
    }
    fn reset_stream(&mut self, id: u64, code: H3ErrorCode) -> Result<(), ()> {
        self.resets.push((id, code));
        Ok(())
    }
    fn stop_sending(&mut self, id: u64, code: H3ErrorCode) -> Result<(), ()> {
        self.stopped.push((id, code));
        Ok(())
    }
}

#[test]
fn transport_driver_routes_uni_and_bidi_streams() {
    let (mut driver, mut transport, mut got_settings, mut got_req) = (H3TransportDriver::new(srv()), MockTransport::default(), false, false);
    driver.set_local_qpack_decoder_stream(11);
    let ctrl = mk_uni(UniStreamType::Control, &mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }]));
    feed_uni(&mut driver, &mut transport, 2, &ctrl, false, |ev, _| got_settings |= matches!(ev, H3Event::Settings(_))).unwrap();
    assert!(got_settings);
    let (mut enc, mut enc_inst, mut fs) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"h3.example.com"), (b":path", b"/hello")], &mut fs, Some(&mut enc_inst));
    feed_uni_ok(&mut driver, &mut transport, 6, &mk_uni(UniStreamType::QpackEncoder, &enc_inst), false).unwrap();
    feed_bidi(&mut driver, &mut transport, 0, &mk_hdrs_raw(&fs), true, |ev, conn| {
        if let H3Event::RequestHeaders { head, .. } = ev {
            assert_eq!(head.authority(conn.header_scratch()), Some(b"h3.example.com".as_slice()));
            got_req = true;
        }
    })
    .unwrap();
    // Stream 11 receives automatic InsertCountIncrement after encoder inserts, then SectionAck after request decode.
    assert!(got_req && transport.uni.len() == 2 && transport.uni.iter().all(|(id, _)| *id == 11));
    let mut fh = Vec::new();
    H3FrameHeader { frame_type: H3FrameType::Data, length: 128 }.encode(&mut fh).unwrap();
    assert_eq!(H3FrameHeader::decode(&fh).unwrap(), (H3FrameHeader { frame_type: H3FrameType::Data, length: 128 }, fh.len()));
}

#[test]
fn quic_anti_amplification_and_lifecycle_error_paths() {
    let forged_init = QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: b"12345678", scid: b"abcd", token: b"forged-unverified-token", payload_len: 1150, pn_len: 2 };
    let empty_init = QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: b"12345678", scid: b"abcd", token: b"", payload_len: 1170, pn_len: 2 };
    // Unverified non-empty token MUST NOT bypass RFC 9000 §8.1 3x anti-amplification limit.
    let mut lc = QuicLifecycle::default();
    lc.on_client_initial(MIN_INITIAL_DATAGRAM_LEN, &forged_init).unwrap();
    assert_eq!((lc.address_validated(), lc.remaining_amplification_budget(), lc.record_sent_bytes(3601)), (false, 3600, Err(H3Error::AntiAmplificationLimit)));
    // Verified=false or empty token with verified=true also MUST NOT validate address.
    for (hdr, verified, exp_validated) in [(&forged_init, false, false), (&empty_init, true, false), (&forged_init, true, true)] {
        let mut s = QuicLifecycle::default();
        s.on_client_initial_with_verified_token(MIN_INITIAL_DATAGRAM_LEN, hdr, verified).unwrap();
        assert_eq!(s.address_validated(), exp_validated);
        assert_eq!(s.remaining_amplification_budget() == u64::MAX, exp_validated);
    }
    // Invalid encryption-level transitions & ZeroRttPolicy::Disabled & closed connection.
    let zrtt = QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"1234", scid: b"5678", payload_len: 64, pn_len: 2 };
    let short = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: false, pn_len: 2, dcid: b"1234" };
    let mut disabled = QuicLifecycle::new(ZeroRttPolicy::Disabled);
    assert_eq!(disabled.on_zero_rtt_packet(&zrtt), Err(H3Error::ZeroRttReplayRejected));
    assert_eq!(
        (disabled.confirm_handshake(), disabled.on_short_header(&short), disabled.on_path_response_migrated()),
        (Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState))
    );
    disabled.on_stateless_reset();
    assert!(disabled.is_closed());
    assert_eq!(
        (disabled.on_client_initial(1200, &empty_init), disabled.on_handshake_alpn(b"h3"), disabled.record_sent_bytes(1)),
        (Err(H3Error::ConnectionClosed), Err(H3Error::ConnectionClosed), Err(H3Error::ConnectionClosed))
    );
}

#[test]
fn qpack_index_bounds_arena_compaction_and_self_eviction() {
    // 1) Relative index with base > ric (abs >= ric) MUST be rejected, including ric == 0 with delta_base > 0.
    let (mut dec, mut sc) = (QpackDecoder::new(4096, 0), QpackScratch::new());
    let mut insts = vec![QpackEncoderInstruction::SetDynamicTableCapacity(4096)];
    insts.extend((0..3u8).map(|i| QpackEncoderInstruction::InsertWithLiteralName { name: format!("x-h{i}").into_bytes(), value: b"val".to_vec() }));
    let enc_stream = enc_einsts(&insts);
    assert_eq!(dec.feed_encoder_stream(&enc_stream).unwrap(), enc_stream.len());
    for bad_block in
        [&[0x00u8, 0x02, 0x80][..], &[0x02, 0x02, 0x80][..], &[0x02, 0x02, 0x40, 0x01, b'a'][..], &[0x02, 0x81, 0x80][..], &[0x02, 0x00, 0x10][..], &[0x00, 0x00, 0x27, 0x80][..], &[0x00, 0x00, 0x50, 0x05, b'a'][..]]
    {
        err_code!(dec.decode_field_section(bad_block, &mut sc, 65_536), H3Error::QpackDecompressionFailed, H3ErrorCode::QpackDecompressionFailed);
    }
    // 2) Encoder stream error mapping & zero-alloc Duplicate / InsertWithNameRef(dynamic).
    let dup_stream = enc_einsts(&[QpackEncoderInstruction::Duplicate(0), QpackEncoderInstruction::InsertWithNameRef { is_static: false, name_index: 1, value: b"v2".to_vec() }]);
    assert_eq!((dec.feed_encoder_stream(&dup_stream).unwrap(), dec.dynamic_table().insert_count(), dec.dynamic_table().get_absolute(4)), (dup_stream.len(), 5, Some((b"x-h2".as_slice(), b"v2".as_slice()))));
    for bad_enc in [&[0x1eu8][..], &[0xbf, 0x00, 0x00][..]] {
        err_code!(QpackDecoder::new(64, 0).feed_encoder_stream(bad_enc), H3Error::QpackEncoderStreamError, H3ErrorCode::QpackEncoderStreamError);
    }
    assert_eq!(decode_decoder_instruction(&[0x00]), Err(H3Error::QpackDecoderStreamError));
    // 3) Flat-arena compaction across many insert/evict cycles.
    let mut dt = QpackDynamicTable::new(128);
    for i in 0..80u32 {
        let (k, v) = (format!("x-k{i:02}").into_bytes(), format!("val-{i:04}").into_bytes());
        let abs = dt.insert(&k, &v).unwrap();
        assert!(abs == i as u64 && dt.get_absolute(abs) == Some((k.as_slice(), v.as_slice())) && dt.find(&k, &v) == Some((abs, true)) && dt.size() <= 128);
    }
    assert!(dt.dropped_count() > 50);
    // 4) QpackEncoder MUST NOT self-evict an entry already referenced in the same field section.
    let many: &[(&[u8], &[u8])] = &[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"a.example.com"),
        (b":path", b"/one"),
        (b"x-h1", b"value-number-one-12345"),
        (b"x-h2", b"value-number-two-12345"),
        (b"x-h3", b"value-number-three-12345"),
        (b"x-h4", b"value-number-four-12345"),
    ];
    let ((es, fs), mut small_dec) = (enc_pair(112, many), QpackDecoder::new(112, 0));
    assert_eq!(small_dec.feed_encoder_stream(&es).unwrap(), es.len());
    small_dec.decode_field_section(&fs, &mut sc, 65_536).unwrap();
    hdrs_eq(&sc, many);
}

#[test]
fn h3_post_trailer_framing_cl_enforcement_and_slot_leaks() {
    let mut enc = QpackEncoder::new(0, true);
    let req_cl5 = mk_hdr_frame(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/x"), (b"content-length", b"5")]);
    let (trl, data5, data2, grease) = (mk_hdr_frame(&mut enc, &[(b"x-checksum", b"deadbeef")]), mk_data(b"hello"), mk_data(b"hi"), mk_frame(H3Frame::Unknown { frame_type: 0x21, payload: b"g" }));
    // 1) DATA or second HEADERS after trailing HEADERS MUST fail with FrameUnexpected & free stream slot.
    for second in [&data2, &trl] {
        let mut c = srv_cfg(H3Config::new().with_max_concurrent_streams(1));
        c.feed_request_frame(0, &req_cl5, false).unwrap();
        c.feed_request_frame(0, &data5, false).unwrap();
        assert!(matches!(c.feed_request_frame(0, &trl, false).unwrap().0, H3Event::Trailers { stream_id: 0 }));
        err_code!(c.feed_request_frame(0, second, true), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
        assert_eq!(c.active_stream_count(), 0);
        c.feed_request_frame(4, &req_cl5, false).unwrap();
        c.reset_request_stream(4);
        assert_eq!(c.active_stream_count(), 0);
    }
    // 2) Trailing HEADERS (fin=false) followed by finish_request_stream succeeds and releases slot.
    let mut c = srv_cfg(H3Config::new().with_max_concurrent_streams(1));
    c.feed_request_frame(0, &req_cl5, false).unwrap();
    c.feed_request_frame(0, &data5, false).unwrap();
    c.feed_request_frame(0, &trl, false).unwrap();
    c.finish_request_stream(0).unwrap();
    assert_eq!(c.active_stream_count(), 0);
    // 3) Strict Content-Length on trailing HEADERS and Unknown+FIN, plus zero slot leaks on DATA/unexpected errors.
    for (tail, fin, exp) in [(&trl, false, H3Error::ContentLengthMismatch), (&grease, true, H3Error::ContentLengthMismatch), (&mk_frame(H3Frame::GoAway { id: 0 }), false, H3Error::FrameUnexpected)] {
        let mut conn = srv_cfg(H3Config::new().with_max_concurrent_streams(1));
        conn.feed_request_frame(0, &req_cl5, false).unwrap();
        conn.feed_request_frame(0, &data2, false).unwrap();
        assert_eq!((conn.feed_request_frame(0, tail, fin).unwrap_err(), conn.active_stream_count()), (exp, 0));
    }
    // 4) Monotonic GOAWAY and duplicate unknown SETTINGS rejection.
    let mut ctrl = srv();
    err_code!(ctrl.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::Unknown(0x21), value: 1 }, H3Setting { id: H3SettingId::Unknown(0x21), value: 2 }])), H3Error::SettingsError, H3ErrorCode::SettingsError);
    ctrl.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::Unknown(0x21), value: 1 }])).unwrap();
    ctrl.feed_control_frame(&mk_frame(H3Frame::GoAway { id: 8 })).unwrap();
    ctrl.feed_control_frame(&mk_frame(H3Frame::GoAway { id: 4 })).unwrap();
    err_code!(ctrl.feed_control_frame(&mk_frame(H3Frame::GoAway { id: 8 })), H3Error::IdError, H3ErrorCode::IdError);
}

#[test]
fn transport_uni_dos_bound_fragmented_reassembly_and_send_response() {
    // 1) Bounded unidirectional stream tracking: 1-byte unknown uni streams cannot exhaust memory.
    let (mut drv, mut tr) = drv_tr(srv_cfg(H3Config::new().with_max_uni_streams(4)));
    (0..4u64).for_each(|i| feed_uni_ok(&mut drv, &mut tr, 2 + i * 4, &[0x21], false).unwrap());
    assert_eq!(drv.tracked_uni_stream_count(), 4);
    err_code!(feed_uni_ok(&mut drv, &mut tr, 18, &[0x21], false), H3Error::MaxConcurrentStreamsExceeded, H3ErrorCode::ExcessiveLoad);
    (0..10u64).for_each(|i| feed_uni_ok(&mut drv, &mut tr, 102 + i * 4, &[0x21], true).unwrap());
    drv.process_event(&mut tr, TransportEvent::UniStreamClosed { stream_id: 2 }, |_, _| {}).unwrap();
    assert_eq!(drv.tracked_uni_stream_count(), 3);
    // 2) Byte-by-byte fragmented reassembly across Control, QPACK Encoder, QPACK Decoder, and Bidi request streams.
    let (mut fdrv, mut ftr) = drv_tr(srv());
    fdrv.set_local_qpack_decoder_stream(11);
    let mut ctrl = mk_uni(UniStreamType::Control, &mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }]));
    encode_h3_frame(&H3Frame::GoAway { id: 12 }, &mut ctrl).unwrap();
    let (mut got_settings, mut got_goaway) = (false, false);
    for b in &ctrl {
        feed_uni(&mut fdrv, &mut ftr, 2, core::slice::from_ref(b), false, |ev, _| {
            got_settings |= matches!(ev, H3Event::Settings(_));
            got_goaway |= matches!(ev, H3Event::GoAway { id: 12 });
        })
        .unwrap();
    }
    let two_byte_uni = mk_uni(UniStreamType::Unknown(0x5f), &[]);
    assert!(got_settings && got_goaway && two_byte_uni.len() == 2);
    feed_uni_ok(&mut fdrv, &mut ftr, 14, &two_byte_uni[..1], false).unwrap();
    feed_uni_ok(&mut fdrv, &mut ftr, 14, &two_byte_uni[1..], true).unwrap();
    let (enc_inst, fs) = enc_pair(4096, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"frag.example.com"), (b":path", b"/item"), (b"content-length", b"5")]);
    for (sid, wire) in [(6u64, mk_uni(UniStreamType::QpackEncoder, &enc_inst)), (10, mk_uni(UniStreamType::QpackDecoder, &enc_dinst(QpackDecoderInstruction::StreamCancellation(0))))] {
        wire.iter().for_each(|b| feed_uni_ok(&mut fdrv, &mut ftr, sid, core::slice::from_ref(b), false).unwrap());
    }
    let mut bidi_wire = mk_hdrs_raw(&fs);
    bidi_wire.extend_from_slice(&mk_data(b"world"));
    bidi_wire.extend_from_slice(&mk_hdr_frame(&mut QpackEncoder::new(0, true), &[(b"x-end", b"1")]));
    let (mut got_hdr, mut got_data, mut got_trl) = (false, Vec::new(), false);
    for (i, b) in bidi_wire.iter().enumerate() {
        feed_bidi(&mut fdrv, &mut ftr, 0, core::slice::from_ref(b), i + 1 == bidi_wire.len(), |ev, conn| match ev {
            H3Event::RequestHeaders { head, .. } => got_hdr = head.authority(conn.header_scratch()) == Some(b"frag.example.com".as_slice()),
            H3Event::Data { data, .. } => got_data.extend_from_slice(data),
            H3Event::Trailers { stream_id: 0 } => got_trl = true,
            _ => {}
        })
        .unwrap();
    }
    assert!(got_hdr && got_data == b"world" && got_trl && fdrv.connection().active_stream_count() == 0);
    // DATA before HEADERS fails fast; truncated HEADERS at FIN returns FrameError; reset_bidi_stream cleans partial buffers.
    assert_eq!(feed_bidi_ok(&mut fdrv, &mut ftr, 4, &[0x00, 0x05, b'a'], false), Err(H3Error::FrameUnexpected));
    feed_bidi_ok(&mut fdrv, &mut ftr, 4, &[0x01, 0x05, b'a'], false).unwrap();
    assert_eq!(feed_bidi_ok(&mut fdrv, &mut ftr, 4, b"b", true), Err(H3Error::FrameError));
    feed_bidi_ok(&mut fdrv, &mut ftr, 8, &[0x01, 0x05, b'a'], false).unwrap();
    fdrv.reset_bidi_stream(8);
    // 3) Response sending via H3TransportDriver::send_response.
    let sent = fdrv.send_response(&mut ftr, 0, &[(b":status", b"200"), (b"content-type", b"text/plain"), (b"content-length", b"2")], Some(b"ok"), true).unwrap();
    assert_eq!((ftr.bidi.len(), ftr.bidi[0].0, ftr.bidi[0].1.len(), ftr.bidi[0].2), (1, 0, sent, true));
    let (H3Frame::Headers { encoded_field_section }, n1) = parse_h3_frame(&ftr.bidi[0].1, 4096).unwrap() else { panic!("expected HEADERS") };
    let (H3Frame::Data { payload }, n2) = parse_h3_frame(&ftr.bidi[0].1[n1..], 4096).unwrap() else { panic!("expected DATA") };
    let (mut rdec, mut rsc) = (QpackDecoder::new(0, 0), QpackScratch::new());
    rdec.decode_field_section(encoded_field_section, &mut rsc, 4096).unwrap();
    let rhead = validate_h3_response(&rsc, &SecureConfig::new()).unwrap();
    assert_eq!((n1 + n2, payload, rhead.status, rhead.content_length), (sent, b"ok".as_slice(), 200, Some(2)));
    assert_eq!(fdrv.send_response(&mut ftr, 2, &[(b":status", b"200")], None, true), Err(H3Error::IdError));
    ftr.fail_bidi = true;
    assert_eq!(fdrv.send_response(&mut ftr, 0, &[(b":status", b"200")], None, true), Err(H3Error::ConnectionClosed));
}

#[test]
fn rfc_9114_validation_and_error_code_matrix() {
    let cfg = SecureConfig::new();
    // Valid CONNECT and OPTIONS * requests.
    assert!(validate_h3_request(&scratch(false, &[(b":method", b"CONNECT"), (b":authority", b"proxy.example.com:443")]), &cfg).is_ok());
    assert!(validate_h3_request(&scratch(false, &[(b":method", b"OPTIONS"), (b":scheme", b"https"), (b":authority", b"a.example.com"), (b":path", b"*")]), &cfg).is_ok());
    // Invalid request matrix.
    type HdrSlice = &'static [(&'static [u8], &'static [u8])];
    let invalid_reqs: &[(HdrSlice, H3Error)] = &[
        (&[(b":method", b"CONNECT"), (b":authority", b"a.com:443"), (b":path", b"/")], H3Error::InvalidPseudoHeader),
        (&[(b":method", b"CONNECT"), (b":authority", b"a.com:443"), (b"content-length", b"0")], H3Error::HeaderSecurity(SecureError::UnexpectedBody)),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-a", b"1"), (b":authority", b"a.com")], H3Error::InvalidPseudoHeader),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"te", b"gzip")], H3Error::ForbiddenHeader),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"connection", b"keep-alive")], H3Error::ForbiddenHeader),
    ];
    for &(hdrs, exp) in invalid_reqs {
        assert_eq!(validate_h3_request(&scratch(false, hdrs), &cfg), Err(exp));
    }
    // Invalid response & trailer matrix.
    assert_eq!(validate_h3_response(&scratch(false, &[(b":status", b"204"), (b"content-length", b"1")]), &cfg), Err(H3Error::HeaderSecurity(SecureError::UnexpectedBody)));
    assert_eq!(validate_h3_trailers(&scratch(false, &[(b":status", b"200")]), &cfg), Err(H3Error::InvalidPseudoHeader));
    assert_eq!(validate_h3_trailers(&scratch(false, &[(b"content-length", b"0")]), &cfg), Err(H3Error::ForbiddenHeader));
    assert!(validate_h3_trailers(&scratch(false, &[(b"x-digest", b"sha256=abc")]), &cfg).is_ok());
}

#[test]
fn contract_alignment_errors_display_source_config_and_scratch_iter() {
    use core::error::Error as _;
    let sec_err = H3Error::HeaderSecurity(SecureError::TooLarge);
    assert!(sec_err.source().is_some() && H3Error::FrameError.source().is_none());
    let body_msg = format!("{}", H3Error::BodyTooLarge);
    assert!(!body_msg.contains("max_body") && body_msg.contains("maximum size"));
    for (got, exp) in [
        (format!("{sec_err}"), format!("HTTP/3 header security error: {}", SecureError::TooLarge)),
        (format!("{}", H3ErrorCode::NoError), "H3_NO_ERROR".into()),
        (format!("{}", H3ErrorCode::Unknown(0xdead)), "UNKNOWN(0xdead)".into()),
        (format!("{}", QuicTransportErrorCode::NoError), "NO_ERROR".into()),
        (format!("{}", QuicTransportErrorCode::CryptoError(0x28)), "CRYPTO_ERROR(0x28)".into()),
        (format!("{}", QuicTransportErrorCode::Unknown(0x99)), "UNKNOWN(0x99)".into()),
    ] {
        assert_eq!(got, exp);
    }
    let _: u32 = H3Config::new().max_concurrent_streams;
    let sc = scratch(false, &[(b":method", b"GET"), (b":path", b"/hello"), (b"x-k", b"v")]);
    assert_eq!((sc.get(0), sc.get(2), sc.get(3)), (Some((b":method".as_slice(), b"GET".as_slice())), Some((b"x-k".as_slice(), b"v".as_slice())), None));
    assert_eq!(sc.iter().collect::<Vec<_>>(), vec![(b":method".as_slice(), b"GET".as_slice()), (b":path", b"/hello"), (b"x-k", b"v")]);
}

#[test]
fn qpack_blocked_streams_krc_refs_and_never_indexed() {
    // 1) Blocked-stream buffering, limit enforcement, cancellation, and automatic unblocking.
    let (mut enc, mut enc_stream, mut sections) = (QpackEncoder::new(4096, true), Vec::new(), [Vec::new(), Vec::new(), Vec::new()]);
    for (i, (sid, auth, path)) in [(0u64, b"s0.example.com".as_slice(), b"/0".as_slice()), (4, b"s4.example.com", b"/4"), (8, b"s8.example.com", b"/8")].into_iter().enumerate() {
        enc.encode_field_section_for_stream(sid, &req4(b"GET", auth, path), &mut sections[i], Some(&mut enc_stream));
    }
    let (mut dec, mut sc) = (QpackDecoder::new(4096, 2), QpackScratch::new());
    for (sid, fs) in [(0, &sections[0]), (4, &sections[1])] {
        assert!(matches!(dec.decode_field_section_or_block(sid, fs, &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { .. }));
    }
    assert_eq!((dec.blocked_stream_count(), dec.has_unblocked()), (2, false));
    err_code!(dec.decode_field_section_or_block(8, &sections[2], &mut sc, 65_536), H3Error::QpackBlockedStreamLimit, H3ErrorCode::QpackDecompressionFailed);
    assert!(dec.cancel_stream(4) && !dec.cancel_stream(4) && dec.blocked_stream_count() == 1);
    assert!(matches!(dec.decode_field_section_or_block(8, &sections[2], &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { .. }));
    assert_eq!(dec.feed_encoder_stream(&enc_stream).unwrap(), enc_stream.len());
    assert!(dec.has_unblocked());
    let mut unblocked = Vec::new();
    while let Some(res) = dec.pop_unblocked(&mut sc) {
        let (sid, ric) = res.unwrap();
        assert!(ric > 0);
        unblocked.push((sid, sc.get(2).unwrap().1.to_vec()));
    }
    assert_eq!((unblocked, dec.blocked_stream_count(), dec.has_unblocked()), (vec![(0, b"s0.example.com".to_vec()), (8, b"s8.example.com".to_vec())], 0, false));
    // 2) KRC tracking, decoder feedback instructions, and eviction prevention for referenced entries.
    let (mut ref_enc, mut ref_es, mut b0, mut b4, mut b8) = (QpackEncoder::new(112, true), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    ref_enc.encode_field_section_for_stream(0, &[(b"x-pin", b"pinned-value-1234567890")], &mut b0, Some(&mut ref_es));
    assert_eq!((ref_enc.dynamic_table().insert_count(), ref_enc.dynamic_table().dropped_count(), ref_enc.unacked_section_count(), ref_enc.known_received_count()), (1, 0, 1, 0));
    ref_enc.encode_field_section_for_stream(4, &[(b"x-big", b"large-value-0123456789abcdef0123456789")], &mut b4, Some(&mut ref_es));
    assert_eq!(ref_enc.dynamic_table().dropped_count(), 0);
    for bad in [QpackDecoderInstruction::SectionAck(999), QpackDecoderInstruction::InsertCountIncrement(0), QpackDecoderInstruction::InsertCountIncrement(99)] {
        err_code!(ref_enc.apply_decoder_instruction(bad), H3Error::QpackDecoderStreamError, H3ErrorCode::QpackDecoderStreamError);
    }
    let mut dec_wire = enc_dinst(QpackDecoderInstruction::InsertCountIncrement(1));
    dec_wire.extend_from_slice(&enc_dinst(QpackDecoderInstruction::SectionAck(0)));
    assert_eq!((ref_enc.feed_decoder_stream(&dec_wire).unwrap(), ref_enc.known_received_count(), ref_enc.unacked_section_count()), (dec_wire.len(), 1, 0));
    ref_enc.encode_field_section_for_stream(8, &[(b"x-big", b"large-value-0123456789abcdef0123456789")], &mut b8, Some(&mut ref_es));
    assert_eq!((ref_enc.dynamic_table().dropped_count(), ref_enc.unacked_section_count()), (1, 1));
    let krc_before = ref_enc.known_received_count();
    ref_enc.apply_decoder_instruction(QpackDecoderInstruction::StreamCancellation(8)).unwrap();
    assert_eq!((ref_enc.known_received_count(), ref_enc.unacked_section_count()), (krc_before, 0));
    // 3) Per-header IndexingMode (Indexed / WithoutIndexing / NeverIndexed) & never_indexed preservation.
    let (mut menc, mut mes, mut mfs, mut mdec, mut msc) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new(), QpackDecoder::new(4096, 0), QpackScratch::new());
    menc.encode_field_section(&[(b"x-dyn-name", b"seed")], &mut Vec::new(), Some(&mut mes));
    let mode_hdrs: &[(&[u8], &[u8], IndexingMode)] = &[
        (b":method", b"GET", IndexingMode::Indexed),
        (b"authorization", b"Bearer secret-1", IndexingMode::NeverIndexed),
        (b"x-dyn-name", b"ephemeral-val", IndexingMode::NeverIndexed),
        (b"x-custom-secret", b"top-secret", IndexingMode::NeverIndexed),
        (b"x-no-index", b"transient", IndexingMode::WithoutIndexing),
        (b"x-indexed", b"cached-val", IndexingMode::Indexed),
    ];
    let inserts_before = menc.dynamic_table().insert_count();
    menc.encode_field_section_with_modes(mode_hdrs, &mut mfs, Some(&mut mes));
    assert_eq!((menc.dynamic_table().insert_count(), mdec.feed_encoder_stream(&mes).unwrap()), (inserts_before + 1, mes.len()));
    mdec.decode_field_section(&mfs, &mut msc, 65_536).unwrap();
    assert_eq!(msc.iter_with_flags().collect::<Vec<_>>(), mode_hdrs.iter().map(|&(n, v, m)| (n, v, m == IndexingMode::NeverIndexed)).collect::<Vec<_>>());
    mdec.decode_field_section(&[0x02u8, 0x80, 0x08, 0x02, b'o', b'k'], &mut msc, 65_536).unwrap();
    assert_eq!((msc.get(0), msc.is_never_indexed(0)), (Some((b"x-dyn-name".as_slice(), b"ok".as_slice())), true));
}

#[test]
fn h3_client_role_1xx_responses_streaming_goaway_resets_and_rfc9220() {
    // 1) RFC 9220 SETTINGS_ENABLE_CONNECT_PROTOCOL (0x08) validation & local/peer tracking.
    for (val, expected) in [(0u64, Ok(false)), (1, Ok(true)), (2, Err(H3Error::SettingsError))] {
        let s_wire = if val <= 1 {
            mk_settings(&[H3Setting { id: H3SettingId::EnableConnectProtocol, value: val }])
        } else {
            assert_eq!(encode_h3_settings(&[H3Setting { id: H3SettingId::EnableConnectProtocol, value: val }], &mut Vec::new()), Err(H3Error::SettingsError));
            mk_frame(H3Frame::Settings { payload: &[0x08, val as u8] })
        };
        let mut c = srv_cfg(H3Config::new().with_enable_connect_protocol(true));
        assert!(c.local_enable_connect_protocol());
        match expected {
            Ok(flag) => assert!(matches!(c.feed_control_frame(&s_wire).unwrap().0, H3Event::Settings(ps) if ps.enable_connect_protocol == flag) && c.peer_enable_connect_protocol() == flag),
            Err(e) => err_code!(c.feed_control_frame(&s_wire), e, H3ErrorCode::SettingsError),
        }
    }
    err_code!(srv().feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::EnableConnectProtocol, value: 1 }; 2])), H3Error::SettingsError, H3ErrorCode::SettingsError);
    // 2) Local control stream encoding & Client role (uni stream parity, 1xx, Response, DATA, Trailers, 204/304).
    let mut server = srv_cfg(H3Config::new().with_enable_connect_protocol(true).with_qpack_blocked_streams(4));
    let mut client = cli_cfg(H3Config::new().with_enable_connect_protocol(true));
    assert_eq!((client.role(), server.role()), (H3Role::Client, H3Role::Server));
    let mut srv_ctrl = Vec::new();
    server.encode_local_control_stream(&mut srv_ctrl).unwrap();
    err_code!(client.open_uni_stream(2, &srv_ctrl), H3Error::IdError, H3ErrorCode::IdError);
    let (ty, n0) = client.open_uni_stream(3, &srv_ctrl).unwrap();
    assert!(
        ty == UniStreamType::Control
            && matches!(client.feed_control_frame(&srv_ctrl[n0..]).unwrap().0, H3Event::Settings(ps) if ps.enable_connect_protocol && ps.qpack_blocked_streams == 4)
            && client.peer_enable_connect_protocol()
    );

    let mut enc = QpackEncoder::new(0, true);
    let (h100, h103, h200, h304, trl) = (
        mk_hdr_frame(&mut enc, &[(b":status", b"100")]),
        mk_hdr_frame(&mut enc, &[(b":status", b"103"), (b"link", b"</a.css>; rel=preload")]),
        mk_hdr_frame(&mut enc, &[(b":status", b"200"), (b"content-length", b"5")]),
        mk_hdr_frame(&mut enc, &[(b":status", b"304"), (b"content-length", b"99")]),
        mk_hdr_frame(&mut enc, &[(b"x-digest", b"ok")]),
    );
    let (d1, d2) = (mk_data(b"he"), mk_data(b"llo"));
    assert!(matches!(client.feed_response_frame(0, &h100, false).unwrap().0, H3Event::InformationalResponse { stream_id: 0, head } if head.status == 100));
    assert!(matches!(client.feed_response_frame(0, &h103, false).unwrap().0, H3Event::InformationalResponse { stream_id: 0, head } if head.status == 103));
    err_code!(client.feed_response_frame(0, &d1, false), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
    err_code!(client.feed_response_frame(4, &h100, true), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
    assert!(matches!(client.feed_response_frame(4, &h103, false).unwrap().0, H3Event::InformationalResponse { stream_id: 4, .. }));
    assert!(matches!(client.feed_response_frame(4, &h200, false).unwrap().0, H3Event::Response { stream_id: 4, head, fin: false } if head.status == 200 && head.content_length == Some(5)));
    assert!(matches!(client.feed_response_frame(4, &d1, false).unwrap().0, H3Event::Data { stream_id: 4, data: b"he", fin: false }));
    assert!(matches!(client.feed_response_frame(4, &d2, false).unwrap().0, H3Event::Data { stream_id: 4, data: b"llo", fin: false }));
    assert!(matches!(client.feed_response_frame(4, &trl, true).unwrap().0, H3Event::Trailers { stream_id: 4 }) && client.active_stream_count() == 0);
    assert!(matches!(client.feed_response_frame(8, &h304, true).unwrap().0, H3Event::Response { stream_id: 8, head, fin: true } if head.status == 304));
    // 3) Graceful GOAWAY enforcement on both Server and Client.
    let mut ga_wire = Vec::new();
    server.encode_goaway(8, &mut ga_wire).unwrap();
    assert_eq!(server.local_goaway_id(), Some(8));
    err_code!(server.encode_goaway(12, &mut Vec::new()), H3Error::IdError, H3ErrorCode::IdError);
    let req_wire = mk_req(b"GET", b"a.com", b"/");
    err_code!(server.feed_request_frame(8, &req_wire, true), H3Error::RequestRejected, H3ErrorCode::RequestRejected);
    assert!(matches!(server.feed_request_frame(4, &req_wire, true).unwrap().0, H3Event::RequestHeaders { stream_id: 4, .. }));
    assert!(matches!(client.feed_control_frame(&ga_wire).unwrap().0, H3Event::GoAway { id: 8 }) && client.peer_goaway_id() == Some(8));
    err_code!(client.feed_control_frame(&mk_frame(H3Frame::GoAway { id: 5 })), H3Error::IdError, H3ErrorCode::IdError);
    err_code!(client.encode_headers(8, &[(b":method", b"GET")], &mut Vec::new(), None), H3Error::RequestRejected, H3ErrorCode::RequestRejected);
    assert!(client.encode_headers(4, &[(b":method", b"GET")], &mut Vec::new(), None).is_ok());
    // 4) H3TransportDriver end-to-end: control SETTINGS, GOAWAY, streaming request/DATA/trailers, resets & blocked-stream unblocking.
    let (mut cdrv, mut ctr) = drv_tr(cli_cfg(H3Config::new()));
    let (mut sdrv, mut str_tr) = drv_tr(srv_cfg(H3Config::new().with_qpack_blocked_streams(4)));
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    sdrv.set_local_qpack_decoder_stream(11);
    sdrv.send_goaway(&mut str_tr, 12).unwrap();
    assert_eq!(sdrv.connection().local_goaway_id(), Some(12));
    cdrv.send_request(&mut ctr, 0, &req4(b"POST", b"drv.test", b"/stream"), None, false).unwrap();
    cdrv.send_data(&mut ctr, 0, b"chunk1", false).unwrap();
    cdrv.send_trailers(&mut ctr, 0, &[(b"x-end", b"yes")]).unwrap();
    let mut events = Vec::new();
    for (sid, data, fin) in &ctr.bidi {
        feed_bidi(&mut sdrv, &mut str_tr, *sid, data, *fin, |ev, _| {
            events.push(match ev {
                H3Event::RequestHeaders { stream_id, .. } => ("req", stream_id),
                H3Event::Data { stream_id, .. } => ("data", stream_id),
                H3Event::Trailers { stream_id } => ("trl", stream_id),
                _ => ("other", 0),
            });
        })
        .unwrap();
    }
    assert_eq!(events, vec![("req", 0), ("data", 0), ("trl", 0)]);
    let (qes, qfs) = enc_pair(4096, &req4(b"GET", b"blk.test", b"/u"));
    let (mut saw_blocked, mut saw_unblocked, mut saw_reset) = (false, false, false);
    feed_bidi(&mut sdrv, &mut str_tr, 4, &mk_hdrs_raw(&qfs), true, |ev, _| saw_blocked |= matches!(ev, H3Event::HeadersBlocked { stream_id: 4 })).unwrap();
    feed_uni(&mut sdrv, &mut str_tr, 6, &mk_uni(UniStreamType::QpackEncoder, &qes), false, |ev, conn| {
        if let H3Event::RequestHeaders { stream_id: 4, head, .. } = ev {
            saw_unblocked = head.authority(conn.header_scratch()) == Some(b"blk.test".as_slice());
        }
    })
    .unwrap();
    cdrv.reset_stream(&mut ctr, 4, H3ErrorCode::RequestCancelled).unwrap();
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamReset { stream_id: 8, error_code: H3ErrorCode::RequestCancelled }, |ev, _| {
        saw_reset |= matches!(ev, H3Event::StreamReset { stream_id: 8, error_code: H3ErrorCode::RequestCancelled });
    })
    .unwrap();
    assert!(saw_blocked && saw_unblocked && saw_reset && str_tr.uni.iter().any(|(id, _)| *id == 11) && ctr.resets == vec![(4, H3ErrorCode::RequestCancelled)]);
}

#[test]
fn rfc_9220_extended_connect_end_to_end() {
    type HdrSlice = &'static [(&'static [u8], &'static [u8])];
    type Case = (bool, HdrSlice, Result<&'static [u8], H3Error>);
    let ws: HdrSlice = &[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example.com"), (b":path", b"/chat")];
    let wt: HdrSlice = &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example.com:443"), (b":path", b"/session")];
    let mut enc = QpackEncoder::new(0, true);
    let cases: &[Case] = &[
        (true, ws, Ok(b"websocket")),
        (true, wt, Ok(b"webtransport")),
        (false, ws, Err(H3Error::InvalidPseudoHeader)),
        (true, &[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":authority", b"ws.example.com"), (b":path", b"/chat")], Err(H3Error::InvalidPseudoHeader)),
        (true, &[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example.com")], Err(H3Error::InvalidPseudoHeader)),
        (true, &[(b":method", b"GET"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example.com"), (b":path", b"/")], Err(H3Error::InvalidPseudoHeader)),
        (
            true,
            &[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example.com"), (b":path", b"/"), (b"content-length", b"4")],
            Err(H3Error::HeaderSecurity(SecureError::UnexpectedBody)),
        ),
    ];
    for &(enabled, hdrs, exp) in cases {
        let (mut s, wire) = (srv_cfg(H3Config::new().with_enable_connect_protocol(enabled)), mk_hdr_frame(&mut enc, hdrs));
        match exp {
            Ok(proto) => {
                let (H3Event::RequestHeaders { head, .. }, _) = s.feed_request_frame(0, &wire, false).unwrap() else { panic!("expected RequestHeaders") };
                let sc = s.header_scratch();
                assert_eq!((head.method(sc), head.protocol(sc), head.scheme(sc), head.path(sc)), (b"CONNECT".as_slice(), Some(proto), Some(b"https".as_slice()), Some(hdrs[4].1)));
            }
            Err(e) => assert_eq!(s.feed_request_frame(0, &wire, false).unwrap_err(), e),
        }
    }
    let (mut cdrv, mut ctr) = drv_tr(cli_cfg(H3Config::new()));
    let (mut sdrv, mut str_tr) = drv_tr(srv_cfg(H3Config::new().with_enable_connect_protocol(true)));
    err_code!(cdrv.send_request(&mut ctr, 0, ws, None, false), H3Error::InvalidPseudoHeader, H3ErrorCode::MessageError);
    err_code!(cdrv.connection_mut().encode_headers(0, ws, &mut Vec::new(), None), H3Error::InvalidPseudoHeader, H3ErrorCode::MessageError);
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    feed_uni_ok(&mut cdrv, &mut ctr, 3, &str_tr.uni[0].1, false).unwrap();
    assert!(cdrv.connection().peer_enable_connect_protocol());
    cdrv.send_request(&mut ctr, 0, ws, Some(b"ws-frame"), true).unwrap();
    let (mut got_proto, mut got_data) = (None, Vec::new());
    for (sid, data, fin) in &ctr.bidi {
        feed_bidi(&mut sdrv, &mut str_tr, *sid, data, *fin, |ev, conn| match ev {
            H3Event::RequestHeaders { head, .. } => got_proto = head.protocol(conn.header_scratch()).map(<[u8]>::to_vec),
            H3Event::Data { data, .. } => got_data.extend_from_slice(data),
            _ => {}
        })
        .unwrap();
    }
    assert_eq!((got_proto.as_deref(), got_data.as_slice(), sdrv.connection().active_stream_count()), (Some(b"websocket".as_slice()), b"ws-frame".as_slice(), 0));
}

#[test]
fn p1_security_qpack_self_evict_blocked_caps_zero_rtt_and_settings_dos() {
    // 1) QPACK insert_from_self self-eviction (Duplicate & InsertWithNameRef on a full table) MUST NOT panic.
    let mut dec = QpackDecoder::new(64, 0);
    let enc_stream = enc_einsts(&[
        QpackEncoderInstruction::SetDynamicTableCapacity(64),
        QpackEncoderInstruction::InsertWithLiteralName { name: b"x-self-key".to_vec(), value: b"0123456789abcdef".to_vec() },
        QpackEncoderInstruction::Duplicate(0),
        QpackEncoderInstruction::InsertWithNameRef { is_static: false, name_index: 0, value: b"fedcba9876543210".to_vec() },
    ]);
    assert_eq!((dec.feed_encoder_stream(&enc_stream).unwrap(), dec.dynamic_table().get_absolute(2)), (enc_stream.len(), Some((b"x-self-key".as_slice(), b"fedcba9876543210".as_slice()))));
    // 2) Blocked-stream per-stream cap (max 2) and total byte cap.
    let (_, fs) = enc_pair(4096, &req4(b"GET", b"cap.example.com", b"/a"));
    let (mut bdec, mut sc) = (QpackDecoder::new(4096, 4).with_max_blocked_bytes(fs.len() * 2), QpackScratch::new());
    for _ in 0..2 {
        assert!(matches!(bdec.decode_field_section_or_block(0, &fs, &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { .. }));
    }
    err_code!(bdec.decode_field_section_or_block(0, &fs, &mut sc, 65_536), H3Error::QpackBlockedStreamLimit, H3ErrorCode::QpackDecompressionFailed);
    let mut bdec_bytes = QpackDecoder::new(4096, 4).with_max_blocked_bytes(fs.len());
    assert!(matches!(bdec_bytes.decode_field_section_or_block(0, &fs, &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { .. }));
    err_code!(bdec_bytes.decode_field_section_or_block(4, &fs, &mut sc, 65_536), H3Error::QpackBlockedStreamLimit, H3ErrorCode::QpackDecompressionFailed);
    // 3) 0-RTT anti-replay bypass via QPACK-blocked POST: rejected on unblock even after handshake reaches 1-RTT.
    let (zes, zfs) = enc_pair(4096, &req4(b"POST", b"pay.example.com", b"/charge"));
    let zrtt = QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"1234", scid: b"5678", payload_len: 100, pn_len: 2 };
    let hs = QuicPacketHeader::Handshake { version: QUIC_VERSION_1, dcid: b"1234", scid: b"5678", payload_len: 64, pn_len: 2 };
    let mut zconn = H3Connection::new(H3Config::new().with_qpack_blocked_streams(4));
    zconn.lifecycle_mut().on_zero_rtt_packet(&zrtt).unwrap();
    assert!(matches!(zconn.feed_request_frame(0, &mk_hdrs_raw(&zfs), true).unwrap().0, H3Event::HeadersBlocked { stream_id: 0 }));
    zconn.lifecycle_mut().on_handshake_alpn(b"h3").unwrap();
    zconn.lifecycle_mut().on_client_handshake(&hs).unwrap();
    zconn.lifecycle_mut().confirm_handshake().unwrap();
    zconn.feed_qpack_encoder_stream(&zes).unwrap();
    err_code!(zconn.poll_unblocked().unwrap(), H3Error::ZeroRttReplayRejected, H3ErrorCode::RequestRejected);
    // 4) SETTINGS unknown-ID DoS cap (>64 unique unknown IDs rejected with SettingsError; 64 accepted).
    let ok64: Vec<H3Setting> = (0..64u64).map(|i| H3Setting { id: H3SettingId::Unknown(0x21 + 0x1f * i), value: i }).collect();
    let mut bad65 = ok64.clone();
    bad65.push(H3Setting { id: H3SettingId::Unknown(0x21 + 0x1f * 64), value: 64 });
    assert!(srv().feed_control_frame(&mk_settings(&ok64)).is_ok());
    err_code!(srv().feed_control_frame(&mk_settings(&bad65)), H3Error::SettingsError, H3ErrorCode::SettingsError);
    // 5) HEAD response with non-zero Content-Length and 0 body bytes succeeds.
    let mut client = cli_cfg(H3Config::new());
    client.register_request_method(0, RequestMethod::Head);
    let head_resp = mk_hdr_frame(&mut QpackEncoder::new(0, true), &[(b":status", b"200"), (b"content-length", b"1000")]);
    assert!(matches!(client.feed_response_frame(0, &head_resp, true).unwrap().0, H3Event::Response { stream_id: 0, head, fin: true } if head.content_length == Some(1000)) && client.active_stream_count() == 0);
}

#[test]
fn p1_transport_partial_writes_concurrency_coalesced_blocked_and_streaming() {
    // 1) Partial writes (2 bytes/call) complete across uni/bidi; 0-byte stall returns BufferTooSmall; decoder stream prepends 0x03 once.
    let (mut cdrv, mut ctr) = (H3TransportDriver::new(cli_cfg(H3Config::new())), MockTransport { max_chunk: Some(2), ..Default::default() });
    let (mut sdrv, mut str_tr) = (H3TransportDriver::new(srv_cfg(H3Config::new().with_qpack_blocked_streams(4))), MockTransport { max_chunk: Some(2), ..Default::default() });
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    sdrv.set_local_qpack_decoder_stream(11);
    cdrv.send_request(&mut ctr, 0, &req4(b"POST", b"part.test", b"/p"), Some(b"hello"), false).unwrap();
    cdrv.send_trailers(&mut ctr, 0, &[(b"x-t", b"1")]).unwrap();
    assert_eq!(cdrv.send_data(&mut MockTransport { max_chunk: Some(0), ..Default::default() }, 4, b"x", false), Err(H3Error::BufferTooSmall));
    let mut got = (false, Vec::new(), false);
    for (sid, data, fin) in &ctr.bidi {
        feed_bidi(&mut sdrv, &mut str_tr, *sid, data, *fin, |ev, _| match ev {
            H3Event::RequestHeaders { .. } => got.0 = true,
            H3Event::Data { data, .. } => got.1.extend_from_slice(data),
            H3Event::Trailers { .. } => got.2 = true,
            _ => {}
        })
        .unwrap();
    }
    assert_eq!(got, (true, b"hello".to_vec(), true));
    // 2) Active stream non-double-counting under max_concurrent_streams == 1.
    let (mut lim_drv, mut lim_tr) = drv_tr(srv_cfg(H3Config::new().with_max_concurrent_streams(1)));
    let req_wire = mk_req(b"GET", b"a.test", b"/");
    feed_bidi_ok(&mut lim_drv, &mut lim_tr, 0, &req_wire[..2], false).unwrap();
    err_code!(feed_bidi_ok(&mut lim_drv, &mut lim_tr, 4, &req_wire, true), H3Error::MaxConcurrentStreamsExceeded, H3ErrorCode::ExcessiveLoad);
    feed_bidi_ok(&mut lim_drv, &mut lim_tr, 0, &req_wire[2..], true).unwrap();
    assert_eq!(lim_drv.connection().active_stream_count(), 0);
    feed_bidi_ok(&mut lim_drv, &mut lim_tr, 4, &req_wire, true).unwrap();
    // 3) Coalesced blocked HEADERS + DATA resumes after QPACK encoder stream arrives, and decoder stream prepends 0x03 once.
    let (qes, qfs) = enc_pair(4096, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"coal.test"), (b":path", b"/c"), (b"content-length", b"4")]);
    let mut coalesced = mk_hdrs_raw(&qfs);
    coalesced.extend_from_slice(&mk_data(b"body"));
    let mut evs = Vec::new();
    feed_bidi(&mut sdrv, &mut str_tr, 4, &coalesced, true, |ev, _| evs.push(matches!(ev, H3Event::HeadersBlocked { stream_id: 4 }))).unwrap();
    let (mut saw_hdr, mut saw_body) = (false, Vec::new());
    feed_uni(&mut sdrv, &mut str_tr, 6, &mk_uni(UniStreamType::QpackEncoder, &qes), false, |ev, _| match ev {
        H3Event::RequestHeaders { stream_id: 4, .. } => saw_hdr = true,
        H3Event::Data { stream_id: 4, data, .. } => saw_body.extend_from_slice(data),
        _ => {}
    })
    .unwrap();
    assert!(evs == vec![true] && saw_hdr && saw_body == b"body" && sdrv.connection().active_stream_count() == 0 && str_tr.uni_bytes(11).first() == Some(&0x03));
    // 4) Incremental DATA streaming delivers chunks without buffering the entire frame, and rejects truncated DATA at FIN.
    let (mut st_drv, mut st_tr) = drv_tr(srv());
    let post_wire = mk_hdr_frame(&mut QpackEncoder::new(0, true), &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"stream.test"), (b":path", b"/up"), (b"content-length", b"9")]);
    feed_bidi_ok(&mut st_drv, &mut st_tr, 0, &post_wire, false).unwrap();
    let data_wire = mk_data(b"abcdefghi");
    let mut chunks = Vec::new();
    for (slice, fin) in [(&data_wire[..5], false), (&data_wire[5..8], false), (&data_wire[8..], true)] {
        feed_bidi(&mut st_drv, &mut st_tr, 0, slice, fin, |ev, _| {
            if let H3Event::Data { data, fin, .. } = ev {
                chunks.push((data.to_vec(), fin));
            }
        })
        .unwrap();
    }
    assert_eq!(chunks, vec![(b"abc".to_vec(), false), (b"def".to_vec(), false), (b"ghi".to_vec(), true)]);
    feed_bidi_ok(&mut st_drv, &mut st_tr, 4, &post_wire, false).unwrap();
    assert_eq!(feed_bidi_ok(&mut st_drv, &mut st_tr, 4, &data_wire[..5], true), Err(H3Error::FrameError));
}

#[test]
fn p2_parity_dynamic_qpack_priority_update_datagrams_and_quic_events() {
    // 1) Dynamic QPACK encoding wiring + per-header IndexingMode over H3TransportDriver.
    let (mut cdrv, mut ctr) = drv_tr(cli_cfg(H3Config::new().with_qpack_max_table_capacity(4096).with_enable_h3_datagram(true)));
    let (mut sdrv, mut str_tr) = drv_tr(srv_cfg(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4).with_enable_h3_datagram(true)));
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    feed_uni_ok(&mut sdrv, &mut str_tr, 2, &ctr.uni[0].1, false).unwrap();
    feed_uni_ok(&mut cdrv, &mut ctr, 3, &str_tr.uni[0].1, false).unwrap();
    assert!(cdrv.connection().peer_h3_datagram() && sdrv.connection().peer_h3_datagram());
    cdrv.set_local_qpack_encoder_stream(6);
    sdrv.set_local_qpack_decoder_stream(11);
    let hdrs_modes: &[(&[u8], &[u8], IndexingMode)] = &[
        (b":method", b"GET", IndexingMode::Indexed),
        (b":scheme", b"https", IndexingMode::Indexed),
        (b":authority", b"dyn.example.com", IndexingMode::Indexed),
        (b":path", b"/secret", IndexingMode::Indexed),
        (b"authorization", b"Bearer tok", IndexingMode::NeverIndexed),
    ];
    cdrv.send_request_with_modes(&mut ctr, 0, hdrs_modes, None, true).unwrap();
    let enc_chunks: Vec<_> = ctr.uni.iter().filter(|(id, _)| *id == 6).cloned().collect();
    assert!(!enc_chunks.is_empty() && enc_chunks[0].1[0] == 0x02);
    enc_chunks.iter().for_each(|(id, data)| feed_uni_ok(&mut sdrv, &mut str_tr, *id, data, false).unwrap());
    let mut saw_never_indexed = false;
    for (sid, data, fin) in &ctr.bidi {
        feed_bidi(&mut sdrv, &mut str_tr, *sid, data, *fin, |ev, conn| {
            if let H3Event::RequestHeaders { .. } = ev {
                saw_never_indexed = conn.header_scratch().iter_with_flags().any(|(n, v, ni)| n == b"authorization" && v == b"Bearer tok" && ni);
            }
        })
        .unwrap();
    }
    assert!(saw_never_indexed);
    // 2) RFC 9218 PRIORITY_UPDATE (0x0f0700 / 0x0f0701) codec, control delivery, and error validation.
    for frame in [H3Frame::PriorityUpdateRequest { element_id: 0, priority_field_value: b"u=1, i" }, H3Frame::PriorityUpdatePush { element_id: 4, priority_field_value: b"u=5" }] {
        rt_wire!(frame, |f, w| assert!(encode_h3_frame(f, w).is_ok()), |w| parse_h3_frame(w, 1024));
    }
    let before_uni = ctr.uni.len();
    cdrv.send_priority_update(&mut ctr, false, 0, b"u=0, i").unwrap();
    let mut got_prio = None;
    for (_, data) in &ctr.uni[before_uni..] {
        feed_uni(&mut sdrv, &mut str_tr, 2, data, false, |ev, _| {
            if let H3Event::PriorityUpdate { is_push, element_id, priority_field_value } = ev {
                got_prio = Some((is_push, element_id, priority_field_value.to_vec()));
            }
        })
        .unwrap();
    }
    assert_eq!(got_prio, Some((false, 0, b"u=0, i".to_vec())));
    err_code!(sdrv.connection_mut().feed_control_frame(&mk_prio_req(1, b"u=1")), H3Error::IdError, H3ErrorCode::IdError);
    err_code!(sdrv.connection_mut().feed_request_frame(0, &mk_prio_req(0, b"u=1"), false), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
    // 3) RFC 9297 HTTP/3 Datagrams (SETTINGS_H3_DATAGRAM 0x33 + quarter-stream-id codec + driver).
    assert_eq!(encode_h3_settings(&[H3Setting { id: H3SettingId::H3Datagram, value: 2 }], &mut Vec::new()), Err(H3Error::SettingsError));
    err_code!(srv().feed_control_frame(&mk_frame(H3Frame::Settings { payload: &[0x33, 0x02] })), H3Error::SettingsError, H3ErrorCode::SettingsError);
    let mut dgram = Vec::new();
    encode_h3_datagram(8, b"ping", &mut dgram).unwrap();
    assert_eq!((decode_h3_datagram(&dgram).unwrap(), encode_h3_datagram(2, b"x", &mut Vec::new())), ((8, b"ping".as_slice()), Err(H3Error::IdError)));
    cdrv.send_datagram(&mut ctr, 0, b"hello-dg").unwrap();
    let mut got_dg = None;
    sdrv.process_event(&mut str_tr, TransportEvent::Datagram { data: &ctr.datagrams[0] }, |ev, _| {
        if let H3Event::Datagram { stream_id, payload } = ev {
            got_dg = Some((stream_id, payload.to_vec()));
        }
    })
    .unwrap();
    let (mut nodg_drv, mut nodg_tr) = drv_tr(srv());
    assert_eq!((got_dg, nodg_drv.send_datagram(&mut nodg_tr, 0, b"x")), (Some((0, b"hello-dg".to_vec())), Err(H3Error::SettingsError)));
    // 4) QUIC lifecycle events on TransportEvent.
    let (mut ldrv, mut ltr) = drv_tr(H3Connection::new(H3Config::new()));
    let zrtt = QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"1234", scid: b"5678", payload_len: 32, pn_len: 2 };
    for ev in [TransportEvent::ZeroRttPacket { header: zrtt }, TransportEvent::HandshakeAlpn { alpn: b"h3" }] {
        ldrv.process_event(&mut ltr, ev, |_, _| {}).unwrap();
    }
    assert!(!ldrv.connection().lifecycle().address_validated());
    for ev in [TransportEvent::AddressValidated, TransportEvent::HandshakeConfirmed, TransportEvent::ConnectionClose { frame: ConnectionCloseFrame::Application { error_code: 0x100, reason: b"bye" } }] {
        ldrv.process_event(&mut ltr, ev, |_, _| {}).unwrap();
    }
    assert!(ldrv.connection().lifecycle().address_validated() && ldrv.connection().lifecycle().handshake_confirmed() && ldrv.connection().lifecycle().is_closed());
    let mut ldrv2 = H3TransportDriver::new(srv());
    ldrv2.process_event(&mut ltr, TransportEvent::StatelessReset, |_, _| {}).unwrap();
    assert!(ldrv2.connection().lifecycle().is_closed());
}

#[test]
fn wave12b_bytesink_slicesink_zero_alloc_and_overflow() {
    fn check_sink<F: Fn(&mut dyn ByteSink) -> Result<usize, H3Error>>(cap: usize, tiny: usize, rollback: bool, f: F) {
        let (mut vec_out, mut buf) = (Vec::new(), vec![0u8; cap]);
        let n = f(&mut vec_out).unwrap();
        let mut sink = SliceSink::new(&mut buf);
        assert_eq!((f(&mut sink).unwrap(), sink.as_slice()), (n, vec_out.as_slice()));
        if tiny > 0 {
            let mut small = vec![0u8; tiny];
            let mut s = SliceSink::new(&mut small);
            assert!(f(&mut s) == Err(H3Error::BufferTooSmall) && (!rollback || s.as_slice().is_empty()));
        }
    }
    let settings = [setting(H3SettingId::QpackMaxTableCapacity, 4096), setting(H3SettingId::MaxFieldSectionSize, 16_384), setting(H3SettingId::QpackBlockedStreams, 8), setting(H3SettingId::EnableConnectProtocol, 1)];
    let (frame, hdr, cc, prio, conn) = (
        H3Frame::Data { payload: b"hello-h3" },
        QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: b"12345678", scid: b"abcd", token: b"tok", payload_len: 1200, pn_len: 2 },
        ConnectionCloseFrame::Application { error_code: 0x0100, reason: b"shutdown" },
        H3Priority::new(1, true),
        srv(),
    );
    check_sink(8, 2, false, |s| encode_varint_vec(1_000_000, s));
    check_sink(64, 4, true, |s| encode_h3_settings(&settings, s));
    check_sink(32, 3, false, |s| encode_h3_frame(&frame, s));
    check_sink(32, 2, false, |s| encode_h3_datagram(8, b"dg", s));
    check_sink(64, 8, false, |s| encode_quic_packet_header(&hdr, s));
    check_sink(32, 3, false, |s| encode_connection_close(&cc, s));
    check_sink(16, 2, false, |s| prio.encode(s).map_err(H3Error::from));
    check_sink(64, 0, false, |s| conn.encode_local_control_stream(s));
    // Cycle 17 ByteSink parity & atomic rollback across H3Connection & QPACK encoders.
    let req_hdrs = req4(b"GET", b"sink.example.com", b"/v1/items");
    let mode_hdrs = [(b":method".as_slice(), b"GET".as_slice(), IndexingMode::Indexed), (b"authorization", b"Bearer tok", IndexingMode::NeverIndexed)];
    let trl_hdrs = [(b"x-digest".as_slice(), b"sha256=abc".as_slice())];
    let trl_modes = [(b"x-sig".as_slice(), b"secret".as_slice(), IndexingMode::NeverIndexed)];
    check_sink(128, 3, true, |s| cli_cfg(H3Config::new()).encode_headers(0, &req_hdrs, s, None));
    check_sink(128, 3, true, |s| cli_cfg(H3Config::new()).encode_headers_with_modes(0, &mode_hdrs, s, None));
    check_sink(64, 3, true, |s| cli_cfg(H3Config::new()).encode_trailers(0, &trl_hdrs, s, None));
    check_sink(64, 3, true, |s| cli_cfg(H3Config::new()).encode_trailers_with_modes(0, &trl_modes, s, None));
    check_sink(128, 3, true, |s| QpackEncoder::new(0, true).encode_field_section_into(&req_hdrs, s, None));
    check_sink(128, 3, true, |s| QpackEncoder::new(0, true).encode_field_section_for_stream_into(0, &req_hdrs, s, None));
    check_sink(128, 3, true, |s| QpackEncoder::new(0, true).encode_field_section_with_modes_into(&mode_hdrs, s, None));
    check_sink(128, 3, true, |s| QpackEncoder::new(0, true).encode_field_section_for_stream_with_modes_into(0, &mode_hdrs, s, None));
    check_sink(8, 1, true, |s| encode_prefixed_int_into(1337, 5, 0x80, s).map(|()| s.len()));
    let einst = QpackEncoderInstruction::InsertWithLiteralName { name: b"x-sink".to_vec(), value: b"val".to_vec() };
    check_sink(32, 3, true, |s| encode_encoder_instruction_into(&einst, true, s));
    check_sink(8, 1, true, |s| encode_decoder_instruction_into(QpackDecoderInstruction::SectionAck(1024), s));
    let mut dup_enc = QpackEncoder::new(256, true);
    dup_enc.encode_field_section(&[(b"x-dup", b"v")], &mut Vec::new(), Some(&mut Vec::new()));
    let mut dup_buf = [0u8; 8];
    let mut dup_sink = SliceSink::new(&mut dup_buf);
    assert_eq!(dup_enc.duplicate(0, &mut dup_sink).unwrap(), 1);
    assert!(!dup_sink.as_slice().is_empty());
    let mut empty_buf = [];
    assert_eq!(dup_enc.duplicate(0, &mut SliceSink::new(&mut empty_buf)), Err(H3Error::BufferTooSmall));
}

#[test]
fn wave12b_cwe436_blocked_stream_no_duplicate_request_headers() {
    // 1) QpackDecoder strict per-stream FIFO: blocked RIC=1 followed by RIC=0 on same stream stays blocked in FIFO order.
    let (enc_stream, blk1) = enc_pair(4096, &req4(b"GET", b"cwe436.example", b"/a"));
    let mut blk2 = Vec::new();
    QpackEncoder::new(0, true).encode_field_section(&[(b"x-trailer", b"done")], &mut blk2, None);
    let (mut dec, mut sc) = (QpackDecoder::new(4096, 4), QpackScratch::new());
    assert!(matches!(dec.decode_field_section_or_block(0, &blk1, &mut sc, 16_384).unwrap(), QpackDecodeStatus::Blocked { required_insert_count } if required_insert_count > 0));
    assert!(matches!(dec.decode_field_section_or_block(0, &blk2, &mut sc, 16_384).unwrap(), QpackDecodeStatus::Blocked { .. }));
    assert_eq!((dec.blocked_stream_count(), dec.has_unblocked()), (1, false));
    dec.feed_encoder_stream(&enc_stream).unwrap();
    assert!(dec.has_unblocked());
    let (sid1, ric1) = dec.pop_unblocked(&mut sc).unwrap().unwrap();
    assert!(sid1 == 0 && ric1 > 0 && sc.get(0) == Some((b":method".as_slice(), b"GET".as_slice())));
    assert_eq!(dec.pop_unblocked(&mut sc).unwrap().unwrap(), (0, 0));
    assert_eq!((sc.get(0), dec.blocked_stream_count()), (Some((b"x-trailer".as_slice(), b"done".as_slice())), 0));
    // 2) H3Connection end-to-end CWE-436 guard: blocked initial HEADERS + second HEADERS -> trailers, third fails.
    let mut conn = srv_cfg(H3Config::new().with_qpack_blocked_streams(4));
    let (f1, f2) = (mk_hdrs_raw(&blk1), mk_hdrs_raw(&blk2));
    assert!(matches!(conn.feed_request_frame(0, &f1, false).unwrap().0, H3Event::HeadersBlocked { stream_id: 0 }));
    assert!(matches!(conn.feed_request_frame(0, &f2, true).unwrap().0, H3Event::HeadersBlocked { stream_id: 0 }));
    err_code!(conn.feed_request_frame(0, &f2, true), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
    conn.feed_qpack_encoder_stream(&enc_stream).unwrap();
    let (mut req_count, mut tr_count) = (0usize, 0usize);
    while let Some(res) = conn.poll_unblocked() {
        match res.unwrap() {
            H3Event::RequestHeaders { stream_id: 0, .. } => req_count += 1,
            H3Event::Trailers { stream_id: 0 } => tr_count += 1,
            other => panic!("unexpected unblocked event: {other:?}"),
        }
    }
    assert_eq!((req_count, tr_count, conn.active_stream_count()), (1, 1, 0));
}

#[test]
fn wave12b_qpack_bounded_stream_tracking_and_krc_gating() {
    let hdrs = req4(b"GET", b"bound.example", b"/resource");
    // 1) Bounded stream_refs tracking prevents unbounded memory growth when peer never sends SectionAck.
    let (mut enc, mut enc_out) = (QpackEncoder::new(4096, true), Vec::new());
    enc.set_max_tracked_sections(4);
    for i in 0..50u64 {
        let mut fs = Vec::new();
        enc.encode_field_section_for_stream(i * 4, &hdrs, &mut fs, Some(&mut enc_out));
        assert!(enc.unacked_section_count() <= 4 && (i < 4 || fs[..2] == [0x00, 0x00]));
    }
    assert_eq!(enc.unacked_section_count(), 4);
    enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(0)).unwrap();
    enc.apply_decoder_instruction(QpackDecoderInstruction::StreamCancellation(4)).unwrap();
    assert_eq!(enc.unacked_section_count(), 2);
    let mut fs_resumed = Vec::new();
    enc.encode_field_section_for_stream(400, &hdrs, &mut fs_resumed, None);
    assert!(fs_resumed[..2] != [0x00, 0x00] && enc.unacked_section_count() == 3);
    // 2) RFC 9204 §2.1.2 KRC gating when max_blocked_streams == 0.
    let (mut krc_enc, mut krc_inst, mut fs_before_krc, mut fs_after_krc) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new(), Vec::new());
    krc_enc.set_max_blocked_streams(0);
    krc_enc.encode_field_section_for_stream(0, &hdrs, &mut fs_before_krc, Some(&mut krc_inst));
    let (mut dec, mut sc) = (QpackDecoder::new(4096, 0), QpackScratch::new());
    assert!(!krc_inst.is_empty() && fs_before_krc[..2] == [0x00, 0x00] && krc_enc.potentially_blocked_stream_count() == 0 && dec.decode_field_section(&fs_before_krc, &mut sc, 16_384).unwrap() == 0);
    dec.feed_encoder_stream(&krc_inst).unwrap();
    let inserted = dec.dynamic_table().insert_count();
    krc_enc.apply_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(inserted)).unwrap();
    krc_enc.encode_field_section_for_stream(4, &hdrs, &mut fs_after_krc, None);
    let ric = dec.decode_field_section(&fs_after_krc, &mut sc, 16_384).unwrap();
    assert!(inserted > 0 && krc_enc.known_received_count() == inserted && fs_after_krc[..2] != [0x00, 0x00] && ric > 0 && ric <= inserted && krc_enc.potentially_blocked_stream_count() == 0);
    // 3) max_blocked_streams == 1: stream 0 may block, stream 4 stays RIC=0 until SectionAck(0).
    let (mut b1_enc, mut b1_inst, mut b1_s0, mut b1_s4, mut b1_s8) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    b1_enc.set_max_blocked_streams(1);
    b1_enc.encode_field_section_for_stream(0, &hdrs, &mut b1_s0, Some(&mut b1_inst));
    b1_enc.encode_field_section_for_stream(4, &hdrs, &mut b1_s4, None);
    assert!(b1_s0[..2] != [0x00, 0x00] && b1_enc.potentially_blocked_stream_count() == 1 && b1_s4[..2] == [0x00, 0x00]);
    b1_enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(0)).unwrap();
    b1_enc.encode_field_section_for_stream(8, &hdrs, &mut b1_s8, None);
    assert!(b1_enc.potentially_blocked_stream_count() == 0 && b1_s8[..2] != [0x00, 0x00]);
}

#[test]
fn wave12b_transport_backpressure_queues_and_flush_pending() {
    let mut cdrv = H3TransportDriver::new(cli_cfg(H3Config::new().with_qpack_max_table_capacity(4096)));
    cdrv.set_local_control_stream(2);
    cdrv.set_local_qpack_encoder_stream(6);
    cdrv.set_local_qpack_decoder_stream(10);
    let mut tr = MockTransport { budget: Some(3), ..Default::default() };
    cdrv.open_local_control_stream(&mut tr, 2).unwrap();
    cdrv.send_goaway(&mut tr, 0).unwrap();
    assert!(cdrv.has_pending_writes());
    tr.budget = Some(5);
    cdrv.send_request(&mut tr, 0, &req4(b"POST", b"bp.example", b"/upload"), Some(b"body-part-1"), false).unwrap();
    cdrv.send_data(&mut tr, 0, b"-part-2", true).unwrap();
    assert!(cdrv.has_pending_writes());
    while cdrv.has_pending_writes() {
        tr.budget = Some(7);
        cdrv.flush_pending(&mut tr).unwrap();
    }
    let (mut sdrv, mut str_tr) = drv_tr(srv());
    let (mut saw_settings, mut saw_goaway, mut got_req, mut got_body) = (false, false, false, Vec::new());
    feed_uni(&mut sdrv, &mut str_tr, 2, &tr.uni_bytes(2), false, |ev, _| match ev {
        H3Event::Settings(_) => saw_settings = true,
        H3Event::GoAway { id: 0 } => saw_goaway = true,
        _ => {}
    })
    .unwrap();
    let (bidi_bytes, bidi_fin) = tr.bidi_bytes(0);
    feed_bidi(&mut sdrv, &mut str_tr, 0, &bidi_bytes, true, |ev, _| match ev {
        H3Event::RequestHeaders { .. } => got_req = true,
        H3Event::Data { data, .. } => got_body.extend_from_slice(data),
        _ => {}
    })
    .unwrap();
    assert!(saw_settings && saw_goaway && bidi_fin && got_req && got_body == b"body-part-1-part-2");
}

#[test]
fn wave12b_connect_tunnels_zero_rtt_graceful_goaway_roles_stop_sending_and_rfc9218() {
    // 1) Plain CONNECT bidirectional DATA tunnels after 200 OK.
    let (mut cconn, mut sconn) = (cli_cfg(H3Config::new().with_enable_connect_protocol(true)), srv_cfg(H3Config::new().with_enable_connect_protocol(true)));
    let (mut c_ctrl, mut s_ctrl, mut req_wire, mut resp_wire, mut tun_c2s, mut tun_s2c) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    cconn.encode_local_control_stream(&mut c_ctrl).unwrap();
    sconn.encode_local_control_stream(&mut s_ctrl).unwrap();
    let ((_, n_c), (_, n_s)) = (sconn.open_uni_stream(2, &c_ctrl).unwrap(), cconn.open_uni_stream(3, &s_ctrl).unwrap());
    sconn.feed_control_frame(&c_ctrl[n_c..]).unwrap();
    cconn.feed_control_frame(&s_ctrl[n_s..]).unwrap();
    cconn.encode_headers(0, &[(b":method", b"CONNECT"), (b":authority", b"proxy.example:443")], &mut req_wire, None).unwrap();
    sconn.encode_headers(0, &[(b":status", b"200")], &mut resp_wire, None).unwrap();
    assert!(matches!(sconn.feed_request_frame(0, &req_wire, false).unwrap().0, H3Event::RequestHeaders { stream_id: 0, .. }));
    assert!(matches!(cconn.feed_response_frame(0, &resp_wire, false).unwrap().0, H3Event::Response { stream_id: 0, head, fin: false } if head.status == 200));
    cconn.encode_data(b"client-tunnel", &mut tun_c2s).unwrap();
    sconn.encode_data(b"server-tunnel", &mut tun_s2c).unwrap();
    assert!(matches!(sconn.feed_request_frame(0, &tun_c2s, true).unwrap().0, H3Event::Data { stream_id: 0, data: b"client-tunnel", fin: true }));
    assert!(matches!(cconn.feed_response_frame(0, &tun_s2c, true).unwrap().0, H3Event::Data { stream_id: 0, data: b"server-tunnel", fin: true }));
    // 2) 0-RTT reception during Handshake (safe GET accepted, unsafe POST rejected).
    let mut zconn = H3Connection::new(H3Config::new().with_zero_rtt_policy(ZeroRttPolicy::RejectNonIdempotent));
    let zrtt = QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"1234", scid: b"5678", payload_len: 32, pn_len: 2 };
    zconn.lifecycle_mut().on_zero_rtt_packet(&zrtt).unwrap();
    zconn.lifecycle_mut().on_handshake_alpn(b"h3").unwrap();
    let (get_wire, post_wire) = (mk_req(b"GET", b"z.example", b"/early"), mk_req(b"POST", b"z.example", b"/mutate"));
    assert!(
        zconn.lifecycle().app_data_level() == Some(EncryptionLevel::ZeroRtt)
            && matches!(zconn.feed_request_frame(0, &get_wire, true).unwrap().0, H3Event::RequestHeaders { stream_id: 0, .. })
            && zconn.feed_request_frame(4, &post_wire, true) == Err(H3Error::ZeroRttReplayRejected)
    );
    // 3) Two-phase graceful GOAWAY shutdown & max_received_stream_id tracking.
    let (mut gconn, mut g1, mut g2) = (srv(), Vec::new(), Vec::new());
    gconn.feed_request_frame(0, &get_wire, true).unwrap();
    gconn.feed_request_frame(8, &get_wire, true).unwrap();
    gconn.encode_graceful_goaway_initial(&mut g1).unwrap();
    gconn.encode_graceful_goaway_final(&mut g2).unwrap();
    assert_eq!(
        (gconn.max_received_stream_id(), gconn.next_goaway_stream_id(), parse_h3_frame(&g1, 1024).unwrap().0, parse_h3_frame(&g2, 1024).unwrap().0),
        (Some(8), 12, H3Frame::GoAway { id: MAX_CLIENT_BIDI_STREAM_ID }, H3Frame::GoAway { id: 12 })
    );
    err_code!(gconn.feed_request_frame(12, &get_wire, true), H3Error::RequestRejected, H3ErrorCode::RequestRejected);
    // 4) Role validation & STOP_SENDING uni stream cleanup.
    let mut c_role = cli_cfg(H3Config::new());
    c_role.feed_control_frame(&mk_settings(&[])).unwrap();
    for bad in [mk_frame(H3Frame::MaxPushId { push_id: 4 }), mk_prio_req(0, b"u=1")] {
        err_code!(c_role.feed_control_frame(&bad), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
    }
    err_code!(srv().open_uni_stream(10, &mk_uni(UniStreamType::Push, b"")), H3Error::StreamCreationError, H3ErrorCode::StreamCreationError);
    let ((mut sdrv, mut str_tr), (mut cdrv, mut ctr)) = (drv_tr(srv()), drv_tr(cli_cfg(H3Config::new())));
    assert_eq!(
        (sdrv.send_request(&mut str_tr, 0, &[(b":method", b"GET")], None, true), cdrv.send_response(&mut ctr, 0, &[(b":status", b"200")], None, true)),
        (Err(H3Error::FrameUnexpected), Err(H3Error::FrameUnexpected))
    );
    let (mut udrv, mut utr) = drv_tr(srv_cfg(H3Config::new().with_max_uni_streams(2)));
    for sid in [10u64, 14] {
        feed_uni_ok(&mut udrv, &mut utr, sid, &[0x21], false).unwrap();
    }
    assert_eq!((udrv.tracked_uni_stream_count(), feed_uni_ok(&mut udrv, &mut utr, 18, &[0x21], false)), (2, Err(H3Error::MaxConcurrentStreamsExceeded)));
    udrv.stop_sending_uni_stream(&mut utr, 10, H3ErrorCode::NoError).unwrap();
    assert_eq!((utr.stopped.as_slice(), udrv.tracked_uni_stream_count()), (&[(18, H3ErrorCode::NoError), (10, H3ErrorCode::NoError)][..], 1));
    feed_uni_ok(&mut udrv, &mut utr, 18, &[0x21], false).unwrap();
    assert_eq!(udrv.tracked_uni_stream_count(), 2);
    // 5) RFC 9218 H3Priority parsing, request header extraction, and PRIORITY_UPDATE override.
    for (raw, exp) in
        [(b"".as_slice(), H3Priority::DEFAULT), (b"u=1, i", H3Priority::new(1, true)), (b"u=6, i=?0, foo=bar", H3Priority::new(6, false)), (b"i=?1, u=0", H3Priority::new(0, true)), (b"u=9", H3Priority::DEFAULT)]
    {
        assert_eq!(H3Priority::parse(raw), Some(exp));
    }
    let mut pconn = srv();
    pconn.feed_control_frame(&mk_settings(&[])).unwrap();
    let prio_req = mk_hdr_frame(&mut QpackEncoder::new(0, true), &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"prio.example"), (b":path", b"/asset"), (b"priority", b"u=2, i")]);
    pconn.feed_request_frame(0, &prio_req, false).unwrap();
    assert_eq!((H3Priority::new(8, false).urgency, pconn.stream_priority(0)), (7, H3Priority::new(2, true)));
    pconn.feed_control_frame(&mk_prio_req(0, b"u=0, i=?0")).unwrap();
    pconn.finish_request_stream(0).unwrap();
    assert_eq!(pconn.stream_priority(0), H3Priority::new(0, false));
    pconn.clear_stream_priority(0);
    assert_eq!(pconn.stream_priority(0), H3Priority::DEFAULT);
}

#[test]
fn qpack_rfc9204_zero_init_capacity_post_base_duplicate_ici_and_empty_decoder_checks() {
    // 1) RFC 9204 §3.2.3: Decoder starts at active capacity 0 until SetDynamicTableCapacity.
    let (mut dec, mut sc) = (QpackDecoder::new(4096, 4), QpackScratch::new());
    assert_eq!((dec.dynamic_table().capacity(), dec.dynamic_table().max_capacity()), (0, 4096));
    let raw_insert = enc_einsts(&[QpackEncoderInstruction::InsertWithLiteralName { name: b"x-early".to_vec(), value: b"1".to_vec() }]);
    err_code!(dec.feed_encoder_stream(&raw_insert), H3Error::QpackEncoderStreamError, H3ErrorCode::QpackEncoderStreamError);
    dec.feed_encoder_stream(&enc_einsts(&[QpackEncoderInstruction::SetDynamicTableCapacity(4096)])).unwrap();
    dec.feed_encoder_stream(&raw_insert).unwrap();
    assert_eq!((dec.dynamic_table().capacity(), dec.dynamic_table().insert_count()), (4096, 1));
    // 2) QpackEncoder::duplicate & InsertCountIncrement.
    let (mut enc, mut enc_stream, mut fs, mut dec_stream) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new(), Vec::new());
    enc.encode_field_section_for_stream(0, &req4(b"GET", b"dup.example", b"/a"), &mut fs, Some(&mut enc_stream));
    assert_eq!(enc.duplicate(0, &mut enc_stream).unwrap(), enc.dynamic_table().insert_count() - 1);
    err_code!(enc.duplicate(999, &mut enc_stream), H3Error::QpackEncoderStreamError, H3ErrorCode::QpackEncoderStreamError);
    let mut dec2 = QpackDecoder::new(4096, 4);
    assert_eq!((dec2.feed_encoder_stream(&enc_stream).unwrap(), dec2.dynamic_table().insert_count()), (enc_stream.len(), enc.dynamic_table().insert_count()));
    let inc = dec2.emit_insert_count_increment(&mut dec_stream);
    enc.feed_decoder_stream(&dec_stream).unwrap();
    assert_eq!((inc, dec2.emit_insert_count_increment(&mut dec_stream), enc.known_received_count()), (dec2.dynamic_table().insert_count(), 0, inc));
    // 3) RFC 9204 §3.2.2: Shrinking capacity MUST NOT evict currently referenced entries until SectionAck.
    let orig_cap = enc.dynamic_table().capacity();
    enc.set_max_table_capacity(32, None);
    assert_eq!(enc.dynamic_table().capacity(), orig_cap);
    enc.feed_decoder_stream(&enc_dinst(QpackDecoderInstruction::SectionAck(0))).unwrap();
    enc.set_max_table_capacity(32, None);
    assert_eq!(enc.dynamic_table().capacity(), 32);
    // 4) Post-base indexed & post-base literal-with-name-ref decoding (ric=3, base=0; refs abs 2 & 1).
    assert_eq!(dec2.decode_field_section(&[0x04, 0x82, 0x12, 0x01, 0x05, b'/', b'p', b'o', b's', b't'], &mut sc, 65_536).unwrap(), 3);
    hdrs_eq(&sc, &[(b":authority", b"dup.example"), (b":path", b"/post")]);
    // 5) Empty-table decoder stream semantic checks & H3Connection::emit_qpack_insert_count_increment.
    let mut c = srv();
    for bad in [QpackDecoderInstruction::SectionAck(0), QpackDecoderInstruction::InsertCountIncrement(1)] {
        err_code!(c.feed_qpack_decoder_stream(&enc_dinst(bad)), H3Error::QpackDecoderStreamError, H3ErrorCode::QpackDecoderStreamError);
    }
    let ok_cancel = enc_dinst(QpackDecoderInstruction::StreamCancellation(0));
    assert_eq!(c.feed_qpack_decoder_stream(&ok_cancel).unwrap(), ok_cancel.len());
    c.feed_qpack_encoder_stream(&enc_stream).unwrap();
    assert!(c.emit_qpack_insert_count_increment() == dec2.dynamic_table().insert_count() && !c.take_decoder_stream_bytes().is_empty() && c.emit_qpack_insert_count_increment() == 0);
}

#[test]
fn quic_rfc9000_reserved_bits_retry_token_max_push_id_and_error_scope() {
    // 1) Zero-length Retry token rejected on both encode and decode.
    let empty_retry = QuicPacketHeader::Retry { version: QUIC_VERSION_1, dcid: b"\x01\x02", scid: b"\x03\x04", retry_token: b"", integrity_tag: [0xaa; 16] };
    let mut raw_empty_retry = [0xf0, 0, 0, 0, 1, 2, 1, 2, 2, 3, 4].to_vec();
    raw_empty_retry.extend_from_slice(&[0xaa; 16]);
    assert_eq!((encode_quic_packet_header(&empty_retry, &mut Vec::new()), parse_quic_packet_header(&raw_empty_retry, 2)), (Err(H3Error::InvalidQuicPacket), Err(H3Error::InvalidQuicPacket)));
    // 2) Non-zero reserved bits rejected on Long (0x0c) and Short (0x18) headers.
    for (hdr, bits) in [
        (QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: b"\x01\x02", scid: b"\x03\x04", token: b"", payload_len: 10, pn_len: 2 }, [0x04u8, 0x08, 0x0c]),
        (QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: false, pn_len: 2, dcid: b"\x01\x02" }, [0x08, 0x10, 0x18]),
    ] {
        let mut wire = Vec::new();
        encode_quic_packet_header(&hdr, &mut wire).unwrap();
        for b in bits {
            let mut m = wire.clone();
            m[0] |= b;
            assert_eq!(parse_quic_packet_header(&m, 2), Err(H3Error::InvalidQuicPacket));
        }
    }
    // 3) Monotonic MAX_PUSH_ID.
    let mut s = srv();
    s.feed_control_frame(&mk_settings(&[])).unwrap();
    for id in [10u64, 10, 12] {
        assert_eq!(s.feed_control_frame(&mk_frame(H3Frame::MaxPushId { push_id: id })).unwrap().0, H3Event::MaxPushId { push_id: id });
    }
    err_code!(s.feed_control_frame(&mk_frame(H3Frame::MaxPushId { push_id: 11 })), H3Error::IdError, H3ErrorCode::IdError);
    // 4) Outbound encode_h3_settings rejects reserved H2 IDs (0x02..=0x05) and invalid boolean values.
    for (id, value) in [(H3SettingId::Unknown(2), 0), (H3SettingId::Unknown(3), 0), (H3SettingId::Unknown(4), 0), (H3SettingId::Unknown(5), 0), (H3SettingId::EnableConnectProtocol, 2), (H3SettingId::H3Datagram, 3)] {
        assert_eq!(encode_h3_settings(&[H3Setting { id, value }], &mut Vec::new()), Err(H3Error::SettingsError));
    }
    // 5) H3ErrorScope classification.
    for (err, scope, is_conn, is_stream) in [
        (H3Error::FrameUnexpected, H3ErrorScope::Connection, true, false),
        (H3Error::SettingsError, H3ErrorScope::Connection, true, false),
        (H3Error::RequestRejected, H3ErrorScope::Stream, false, true),
        (H3Error::Incomplete, H3ErrorScope::Local, false, false),
    ] {
        assert_eq!((err.scope(), err.is_connection_error(), err.is_stream_error()), (scope, is_conn, is_stream));
    }
}

#[test]
fn blocked_stream_decode_failure_slot_leak_and_duplicate_blocked_trailer_regressions() {
    // 1) Blocked section failing QPACK decode on unblock cleans up blocked_meta & slot.
    let mut conn = srv_cfg(H3Config::new().with_qpack_blocked_streams(4).with_max_concurrent_streams(1));
    let bad_blocked = mk_hdrs_raw(&[0x02, 0x00, 0xff, 0x40]);
    assert_eq!((conn.feed_request_frame(0, &bad_blocked, true).unwrap().0, conn.qpack().blocked_stream_count()), (H3Event::HeadersBlocked { stream_id: 0 }, 1));
    let ok_req = mk_req(b"GET", b"ok.example", b"/");
    err_code!(conn.feed_request_frame(4, &ok_req, true), H3Error::MaxConcurrentStreamsExceeded, H3ErrorCode::ExcessiveLoad);
    conn.feed_qpack_encoder_stream(&enc_einsts(&[QpackEncoderInstruction::SetDynamicTableCapacity(4096), QpackEncoderInstruction::InsertWithLiteralName { name: b"x-k".to_vec(), value: b"v".to_vec() }])).unwrap();
    err_code!(conn.poll_unblocked().unwrap(), H3Error::QpackDecompressionFailed, H3ErrorCode::QpackDecompressionFailed);
    assert_eq!((conn.active_stream_count(), conn.qpack().blocked_stream_count()), (0, 0));
    assert!(matches!(conn.feed_request_frame(4, &ok_req, true).unwrap().0, H3Event::RequestHeaders { stream_id: 4, .. }));
    // 2) Client final response validation failure after 1xx releases active stream slot.
    let (mut client, mut enc0) = (cli_cfg(H3Config::new().with_max_concurrent_streams(1)), QpackEncoder::new(0, true));
    assert!(matches!(client.feed_response_frame(0, &mk_hdr_frame(&mut enc0, &[(b":status", b"100")]), false).unwrap().0, H3Event::InformationalResponse { stream_id: 0, .. }));
    assert!(client.active_stream_count() == 1 && client.feed_response_frame(0, &mk_hdr_frame(&mut enc0, &[(b":status", b"999")]), true).is_err() && client.active_stream_count() == 0);
    // 3) Duplicate blocked trailers on Server rejected with FrameUnexpected.
    let mut s = srv_cfg(H3Config::new().with_qpack_blocked_streams(4));
    assert!(matches!(s.feed_request_frame(0, &mk_req(b"POST", b"t.example", b"/"), false).unwrap().0, H3Event::RequestHeaders { stream_id: 0, .. }));
    let (_, trl_fs) = enc_pair(4096, &[(b"x-trl", b"1")]);
    let blocked_trl = mk_hdrs_raw(&trl_fs);
    assert_eq!(s.feed_request_frame(0, &blocked_trl, false).unwrap().0, H3Event::HeadersBlocked { stream_id: 0 });
    err_code!(s.feed_request_frame(0, &blocked_trl, true), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
}

#[test]
fn transport_backpressure_preservation_bounds_and_rfc9218_priority_scheduler() {
    // 1) CursorBuf overflow preserves previously queued bytes.
    let (mut drv, mut tr) = (H3TransportDriver::new(srv_cfg(H3Config::new().with_max_frame_payload_size(64))), MockTransport { stall_bidi: true, ..Default::default() });
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], Some(b"first-chunk"), false).unwrap();
    assert!(drv.has_pending_writes() && drv.send_data(&mut tr, 0, &[b'x'; 64], true) == Err(H3Error::FrameTooLarge) && drv.has_pending_writes());
    tr.stall_bidi = false;
    assert!(drv.flush_pending(&mut tr).unwrap() > 0 && !drv.has_pending_writes() && tr.bidi.iter().any(|(sid, b, _)| *sid == 0 && b.windows(11).any(|w| w == b"first-chunk")));
    // 2) QPACK decoder ACKs are NOT dropped when local_qpack_decoder_stream_id is unset.
    let (enc_stream, req_fs) = enc_pair(4096, &req4(b"GET", b"ack.example", b"/1"));
    let (mut sdrv, mut str_tr) = drv_tr(srv_cfg(H3Config::new().with_qpack_blocked_streams(4)));
    feed_uni_ok(&mut sdrv, &mut str_tr, 6, &mk_uni(UniStreamType::QpackEncoder, &enc_stream), false).unwrap();
    feed_bidi(&mut sdrv, &mut str_tr, 0, &mk_hdrs_raw(&req_fs), true, |_, _| {}).unwrap();
    sdrv.set_local_qpack_decoder_stream(11);
    assert!(sdrv.flush_pending(&mut str_tr).unwrap() > 1 && str_tr.uni.iter().any(|(sid, b)| *sid == 11 && b[0] == 0x03));
    // 3) RFC 9218 Priority Scheduling: urgency ordering + incremental round-robin.
    let (mut pdrv, mut ptr) = (H3TransportDriver::new(srv()), MockTransport { stall_bidi: true, ..Default::default() });
    let mut ctrl = mk_uni(UniStreamType::Control, &mk_settings(&[]));
    for (id, prio) in [(0u64, b"u=5, i=?0".as_slice()), (4, b"u=1, i=?0"), (8, b"u=3, i=?0")] {
        ctrl.extend_from_slice(&mk_prio_req(id, prio));
    }
    feed_uni_ok(&mut pdrv, &mut ptr, 2, &ctrl, false).unwrap();
    for (id, body) in [(0u64, b"low".as_slice()), (4, b"high"), (8, b"mid")] {
        pdrv.send_response(&mut ptr, id, &[(b":status", b"200")], Some(body), true).unwrap();
    }
    ptr.stall_bidi = false;
    pdrv.flush_pending(&mut ptr).unwrap();
    assert_eq!(ptr.bidi.iter().map(|(sid, _, _)| *sid).collect::<Vec<_>>(), vec![4, 8, 0]);
    (ptr.stall_bidi, ptr.bidi) = (true, Vec::new());
    let mut ctrl2 = mk_prio_req(12, b"u=2, i");
    ctrl2.extend_from_slice(&mk_prio_req(16, b"u=2, i"));
    feed_uni_ok(&mut pdrv, &mut ptr, 2, &ctrl2, false).unwrap();
    for (id, body) in [(12u64, b"aaaaaaaaaaaa".as_slice()), (16, b"bbbbbbbbbbbb")] {
        pdrv.send_response(&mut ptr, id, &[(b":status", b"200")], Some(body), true).unwrap();
    }
    (ptr.stall_bidi, ptr.bidi_chunk_limit) = (false, Some(4));
    pdrv.flush_pending(&mut ptr).unwrap();
    let rr_sids: Vec<u64> = ptr.bidi.iter().map(|(sid, _, _)| *sid).collect();
    assert!(!pdrv.has_pending_writes() && rr_sids.len() >= 4 && rr_sids[..4] == [12, 16, 12, 16]);
    // Wave 13B: H3Priority control-char rejection & huffman_encode_into re-export.
    let (mut hbuf, mut dec) = ([0u8; 32], Vec::new());
    let mut hsink = SliceSink::new(&mut hbuf);
    marbhttp_h3::huffman_encode_into(b"marbhttp-h3", &mut hsink).unwrap();
    marbhttp_h3::huffman_decode(hsink.as_slice(), &mut dec, 32).unwrap();
    assert_eq!((H3Priority::parse(b"u=1\r\n"), H3Priority::parse(b"u=2\x7f"), hsink.as_slice().len(), dec.as_slice()), (None, None, marbhttp_h3::huffman_encoded_len(b"marbhttp-h3"), b"marbhttp-h3".as_slice()));
}

#[test]
fn qpack_dynamic_cached_provenance_security_priority_and_static_tail_pad() {
    let decode_dyn_req = |extra: &[(&[u8], &[u8])], cfg: &SecureConfig| -> Result<marbhttp_h3::H3RequestHead, marbhttp_h3::H3Error> {
        let (mut enc, mut dec, mut sc) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 0), QpackScratch::new());
        let mut req: Vec<(&[u8], &[u8])> = req4(b"GET", b"dyn.example", b"/v1/items?a=1&b=2").to_vec();
        req.extend_from_slice(extra);
        let (mut enc_stream, mut block, mut warm_block) = (Vec::new(), Vec::new(), Vec::new());
        enc.encode_field_section(&req, &mut block, Some(&mut enc_stream));
        dec.feed_encoder_stream(&enc_stream).unwrap();
        enc.encode_field_section(&req, &mut warm_block, None);
        dec.decode_field_section(&warm_block, &mut sc, 65_536).unwrap();
        validate_h3_request(&sc, cfg)
    };
    let (cfg_def, cfg_us_ok, cfg_us_strict) = (SecureConfig::new(), SecureConfig::new().with_strict_no_underscores(false), SecureConfig::new().with_strict_no_underscores(true));
    assert_eq!(decode_dyn_req(&[(b"x-custom", b"ok-value"), (b"te", b"trailers")], &cfg_def).unwrap().header_count, 6);
    assert!(decode_dyn_req(&[(b"x_under", b"ok")], &cfg_us_ok).is_ok());
    for (hdr, cfg, exp_err) in [
        ((b"x_under".as_slice(), b"ok".as_slice()), &cfg_us_strict, None),
        ((b"content_length", b"5"), &cfg_us_ok, None),
        ((b"x-very-long-name", b"ok"), &SecureConfig::new().with_max_name(8), None),
        ((b"x-k", b"0123456789"), &SecureConfig::new().with_max_value(8), None),
        ((b"x-ows", b" leading"), &cfg_def, Some(H3Error::InvalidHeaderValue)),
        ((b"x-ows", b"trailing "), &cfg_def, Some(H3Error::InvalidHeaderValue)),
        ((b"x-ows", b"\tleadtab"), &cfg_def, Some(H3Error::InvalidHeaderValue)),
        ((b"connection", b"keep-alive"), &cfg_def, Some(H3Error::ForbiddenHeader)),
        ((b"upgrade", b"h2c"), &cfg_def, Some(H3Error::ForbiddenHeader)),
        ((b"te", b"gzip"), &cfg_def, Some(H3Error::ForbiddenHeader)),
    ] {
        let res = decode_dyn_req(&[hdr], cfg);
        assert!(exp_err.map_or(res.is_err(), |e| res == Err(e)));
    }
    // 2. Priority capture: absent, single, duplicate first-wins.
    let (mut enc, mut conn) = (QpackEncoder::new(0, true), srv());
    conn.feed_control_frame(&mk_settings(&[])).unwrap();
    let req_dup = mk_hdr_frame(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"p.example"), (b":path", b"/"), (b"priority", b"u=1, i"), (b"priority", b"u=6")]);
    conn.feed_request_frame(0, &req_dup, false).unwrap();
    conn.feed_request_frame(4, &mk_req(b"GET", b"p.example", b"/"), false).unwrap();
    assert_eq!((conn.stream_priority(0), conn.stream_priority(4)), (H3Priority::new(1, true), H3Priority::DEFAULT));
    // 3. PACKED_STATIC end-entry (index 98) & index 1 padded copy.
    let (mut dec_s, mut sc_s, mut blk) = (QpackDecoder::new(0, 0), QpackScratch::new(), Vec::new());
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"s.example"), (b":path", b"/"), (b"x-frame-options", b"sameorigin")], &mut blk, None);
    dec_s.decode_field_section(&blk, &mut sc_s, 65_536).unwrap();
    assert_eq!((sc_s.get(3), sc_s.get(4), validate_h3_request(&sc_s, &cfg_def).unwrap().header_count), (Some((b":path".as_slice(), b"/".as_slice())), Some((b"x-frame-options".as_slice(), b"sameorigin".as_slice())), 5));
}

#[test]
fn followup_security_krc_sensitive_headers_ici_size_limit_and_error_isolation() {
    // 1. Field-section size limit on static entry 58 (101B).
    let (mut dec0, mut sc, static58_block) = (QpackDecoder::new(0, 0), QpackScratch::new(), [0x00, 0x00, 0xc0 | 58]);
    assert_eq!((dec0.decode_field_section(&static58_block, &mut sc, 100), dec0.decode_field_section(&static58_block, &mut sc, 101)), (Err(H3Error::FieldSectionTooLarge), Ok(0)));
    let (es, _) = enc_pair(256, &[(b"x-a", b"1")]);
    let mut dec_d = QpackDecoder::new(256, 0);
    dec_d.feed_encoder_stream(&es).unwrap();
    assert_eq!(dec_d.decode_field_section(&static58_block, &mut sc, 100), Err(H3Error::FieldSectionTooLarge));
    // 2. O(1) advance_krc on large InsertCountIncrement jump.
    let (mut enc_krc, mut es_krc) = (QpackEncoder::new(4096, true), Vec::new());
    for i in 0..1024u32 {
        enc_krc.encode_field_section(&[(b"x-k", format!("v-{i}").as_bytes())], &mut Vec::new(), Some(&mut es_krc));
    }
    enc_krc.encode_field_section_for_stream(0, &[(b"x-k", b"v-last")], &mut Vec::new(), Some(&mut es_krc));
    let ic = enc_krc.dynamic_table().insert_count();
    assert!(ic >= 1025 && enc_krc.potentially_blocked_stream_count() == 1);
    enc_krc.apply_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(ic)).unwrap();
    assert_eq!((enc_krc.known_received_count(), enc_krc.potentially_blocked_stream_count()), (ic, 0));
    // 3. Default sensitive-header protection -> NeverIndexed.
    let (mut enc_sens, mut es_sens, mut fs_sens) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
    enc_sens.encode_field_section(
        &[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"auth.example"),
            (b":path", b"/"),
            (b"authorization", b"Bearer secret-token-123"),
            (b"cookie", b"sid=supersecret"),
            (b"proxy-authorization", b"Basic dXNlcjpwYXNz"),
            (b"set-cookie", b"sid=abc; Secure; HttpOnly"),
            (b"x-public", b"cacheable"),
        ],
        &mut fs_sens,
        Some(&mut es_sens),
    );
    let sens_ic = enc_sens.dynamic_table().insert_count();
    assert_eq!(enc_sens.dynamic_table().len(), 2);
    for i in 0..enc_sens.dynamic_table().len() {
        assert!(!matches!(enc_sens.dynamic_table().get_relative(sens_ic, i as u64).unwrap().0, b"authorization" | b"cookie" | b"proxy-authorization" | b"set-cookie"));
    }
    // 4. Outbound SETTINGS_MAX_FIELD_SECTION_SIZE enforcement + >63B 2-byte varint framing round-trip.
    let (mut cli, mut wire, mut wire2) = (cli_cfg(H3Config::new()), Vec::new(), Vec::new());
    cli.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 180 }])).unwrap();
    assert_eq!(cli.encode_headers(0, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"big.example"), (b":path", b"/"), (b"x-big", &[b'a'; 120])], &mut wire, None), Err(H3Error::FieldSectionTooLarge));
    assert_eq!(cli.encode_trailers(0, &[(b"x-tr", &[b'b'; 160])], &mut wire, None), Err(H3Error::FieldSectionTooLarge));
    let long_path = format!("/api/v1/resources/{}", "abcdefghij".repeat(12));
    cli_cfg(H3Config::new()).encode_headers(0, &req4(b"GET", b"long.example", long_path.as_bytes()), &mut wire2, None).unwrap();
    let (ev, n) = srv().feed_request_frame(0, &wire2, true).unwrap();
    assert!(wire2.len() > 70 && n == wire2.len() && matches!(ev, H3Event::RequestHeaders { stream_id: 0, fin: true, .. }));
    // 5. Automatic InsertCountIncrement when dynamic inserts arrive with no blocked streams.
    let (mut drv_ici, mut tr_ici) = drv_tr(srv());
    drv_ici.set_local_qpack_decoder_stream(11);
    let (mut enc_ici, mut es_ici) = (QpackEncoder::new(4096, true), Vec::new());
    enc_ici.encode_field_section(&[(b"x-preload", b"value-1"), (b"x-preload2", b"value-2")], &mut Vec::new(), Some(&mut es_ici));
    feed_uni_ok(&mut drv_ici, &mut tr_ici, 6, &mk_uni(UniStreamType::QpackEncoder, &es_ici), false).unwrap();
    let dec_bytes = tr_ici.uni_bytes(11);
    assert!(dec_bytes.len() >= 2 && dec_bytes[0] == 0x03);
    enc_ici.feed_decoder_stream(&dec_bytes[1..]).unwrap();
    assert_eq!(enc_ici.known_received_count(), 2);
    // 6. Error-scoped close_connection / reset_stream + stop_sending & unblock isolation.
    let (mut drv_err, mut tr_err) = drv_tr(srv_cfg(H3Config::new().with_qpack_blocked_streams(4)));
    let (mut enc_iso, mut es_iso, mut bad_blk, mut good_blk) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new(), Vec::new());
    enc_iso.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"iso.example"), (b":path", b"/bad"), (b"connection", b"keep-alive")], &mut bad_blk, Some(&mut es_iso));
    enc_iso.encode_field_section(&req4(b"GET", b"iso.example", b"/good"), &mut good_blk, Some(&mut es_iso));
    feed_bidi(&mut drv_err, &mut tr_err, 0, &mk_hdrs_raw(&bad_blk), true, |_, _| {}).unwrap();
    feed_bidi(&mut drv_err, &mut tr_err, 4, &mk_hdrs_raw(&good_blk), true, |_, _| {}).unwrap();
    let mut unblocked_good = false;
    feed_uni(&mut drv_err, &mut tr_err, 6, &mk_uni(UniStreamType::QpackEncoder, &es_iso), false, |ev, _| unblocked_good |= matches!(ev, H3Event::RequestHeaders { stream_id: 4, .. })).unwrap();
    assert!(unblocked_good && tr_err.resets == vec![(0, H3ErrorCode::MessageError)] && tr_err.stopped == vec![(0, H3ErrorCode::MessageError)] && tr_err.closed.is_empty());
    let bad_direct = mk_hdr_frame(&mut QpackEncoder::new(0, true), &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"x.example"), (b":path", b"/"), (b"connection", b"close")]);
    assert_eq!(feed_bidi_ok(&mut drv_err, &mut tr_err, 8, &bad_direct, true), Err(H3Error::ForbiddenHeader));
    assert!(tr_err.resets.contains(&(8, H3ErrorCode::MessageError)) && tr_err.stopped.contains(&(8, H3ErrorCode::MessageError)) && tr_err.closed.is_empty());
    assert_eq!(feed_bidi_ok(&mut drv_err, &mut tr_err, 12, &mk_settings(&[]), false), Err(H3Error::FrameUnexpected));
    assert_eq!(tr_err.closed, vec![H3ErrorCode::FrameUnexpected]);
}

#[test]
fn wave2_h3_state_leaks_priority_fin_ack_ic_and_stream_tracked_encoder() {
    // 1. QpackDecoder must NOT advance acknowledged_insert_count when decode fails.
    let (mut enc, mut dec, mut es, mut blk, mut sc) = (QpackEncoder::new(4096, false), QpackDecoder::new(4096, 4), Vec::new(), Vec::new(), QpackScratch::new());
    enc.encode_field_section(&[(b"x-custom", b"val-long-enough-to-exceed-limit")], &mut blk, Some(&mut es));
    dec.feed_encoder_stream(&es).unwrap();
    assert_eq!((dec.acknowledged_insert_count(), dec.decode_field_section(&blk, &mut sc, 16), dec.acknowledged_insert_count()), (0, Err(H3Error::FieldSectionTooLarge), 0));
    assert_eq!((dec.decode_field_section(&blk, &mut sc, 1024), dec.acknowledged_insert_count()), (Ok(1), 1));
    // 2. blocked_unstarted underflow must NOT allow bypassing max_concurrent_streams.
    let mut conn = srv_cfg(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4).with_max_concurrent_streams(2));
    conn.feed_control_frame(&mk_settings(&[])).unwrap();
    let (mut enc_b, mut es_b, mut blk_dyn, mut blk_trl) = (QpackEncoder::new(4096, false), Vec::new(), Vec::new(), Vec::new());
    enc_b.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"b.example"), (b":path", b"/u"), (b"x-blk", b"1")], &mut blk_dyn, Some(&mut es_b));
    enc_b.encode_field_section(&[(b"x-blk", b"1")], &mut blk_trl, None);
    let req0 = mk_req(b"POST", b"b.example", b"/a");
    conn.feed_request_frame(0, &req0, false).unwrap();
    assert!(matches!(conn.feed_request_frame(4, &mk_hdrs_raw(&blk_dyn), true).unwrap().0, H3Event::HeadersBlocked { stream_id: 4 }));
    assert!(matches!(conn.feed_request_frame(0, &mk_hdrs_raw(&blk_trl), true).unwrap().0, H3Event::HeadersBlocked { stream_id: 0 }));
    conn.reset_request_stream(0);
    conn.feed_request_frame(8, &req0, false).unwrap();
    assert_eq!(conn.feed_request_frame(12, &req0, false), Err(H3Error::MaxConcurrentStreamsExceeded));
    // 3 & 4. RFC 9218 Priority preserved on bodyless FIN until response, and cleaned on reset_bidi_stream.
    let (mut drv, mut tr) = drv_tr(srv());
    drv.open_local_control_stream(&mut tr, 3).unwrap();
    feed_uni_ok(&mut drv, &mut tr, 2, &mk_uni(UniStreamType::Control, &mk_settings(&[])), false).unwrap();
    let prio_fin_req = mk_hdr_frame(&mut QpackEncoder::new(0, false), &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"p.example"), (b":path", b"/fast"), (b"priority", b"u=1, i")]);
    feed_bidi_ok(&mut drv, &mut tr, 0, &prio_fin_req, true).unwrap();
    assert_eq!(drv.connection().stream_priority(0), H3Priority::new(1, true));
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, true).unwrap();
    let mut tr_stall = MockTransport { stall_bidi: true, ..Default::default() };
    feed_bidi_ok(&mut drv, &mut tr_stall, 4, &prio_fin_req, true).unwrap();
    drv.send_response(&mut tr_stall, 4, &[(b":status", b"200")], None, true).unwrap();
    assert!(drv.connection().stream_priority(0) == H3Priority::DEFAULT && drv.has_pending_writes() && drv.connection().stream_priority(4) == H3Priority::new(1, true));
    drv.reset_bidi_stream(4);
    tr_stall.stall_bidi = false;
    assert!(!drv.has_pending_writes() && drv.connection().stream_priority(4) == H3Priority::DEFAULT && drv.flush_pending(&mut tr_stall).unwrap() == 0 && tr_stall.bidi.is_empty());
    // 5. Stream-tracked QPACK encoder with >8 dynamic refs (overflowing inline array).
    let (mut enc_st, mut dec_st, mut es_st, mut blk_st, mut sc_st) = (QpackEncoder::new(8192, true), QpackDecoder::new(8192, 4), Vec::new(), Vec::new(), QpackScratch::new());
    let mut hdrs_many: Vec<(Vec<u8>, Vec<u8>)> = req4(b"GET", b"many.example", b"/").iter().map(|&(k, v)| (k.to_vec(), v.to_vec())).collect();
    (0..12).for_each(|i| hdrs_many.push((format!("x-hdr-{i}").into_bytes(), format!("value-{i}").into_bytes())));
    let refs_slice: Vec<(&[u8], &[u8])> = hdrs_many.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    enc_st.encode_field_section_for_stream(0, &refs_slice, &mut blk_st, Some(&mut es_st));
    dec_st.feed_encoder_stream(&es_st).unwrap();
    let ric = dec_st.decode_field_section(&blk_st, &mut sc_st, 65_536).unwrap();
    assert!(enc_st.unacked_section_count() == 1 && ric > 0 && sc_st.len() == refs_slice.len());
    enc_st.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(0)).unwrap();
    assert_eq!((enc_st.unacked_section_count(), enc_st.known_received_count()), (0, ric));
}

#[test]
fn transport_driver_hardened_error_propagation_and_decoder_flush_failures() {
    // (a) Connection-scoped errors call close_connection with exact H3ErrorCode.
    let (ok_ctrl, bad_ctrl) = (mk_uni(UniStreamType::Control, &mk_settings(&[])), mk_uni(UniStreamType::Control, &mk_data(b"x")));
    let (mut drv_conn, mut tr_conn) = drv_tr(srv());
    assert_eq!(drv_conn.process_event(&mut tr_conn, TransportEvent::HandshakeAlpn { alpn: b"h2" }, |_, _| {}), Err(H3Error::InvalidAlpn));
    assert!(tr_conn.closed == vec![H3ErrorCode::GeneralProtocolError] && tr_conn.resets.is_empty() && tr_conn.stopped.is_empty());
    let ((mut drv_ctrl, mut tr_ctrl), (mut drv_crit, mut tr_crit)) = (drv_tr(srv()), drv_tr(srv()));
    assert_eq!((feed_uni_ok(&mut drv_ctrl, &mut tr_ctrl, 2, &bad_ctrl, false), tr_ctrl.closed), (Err(H3Error::MissingSettings), vec![H3ErrorCode::MissingSettings]));
    feed_uni_ok(&mut drv_crit, &mut tr_crit, 2, &ok_ctrl, false).unwrap();
    assert_eq!((drv_crit.process_event(&mut tr_crit, TransportEvent::UniStreamClosed { stream_id: 2 }, |_, _| {}), tr_crit.closed), (Err(H3Error::ClosedCriticalStream), vec![H3ErrorCode::ClosedCriticalStream]));
    // (b) Stream-scoped errors call reset_stream + stop_sending, clean up pending outbound, never close connection.
    let (mut drv_stream, mut tr_stream) = (H3TransportDriver::new(srv()), MockTransport { stall_bidi: true, ..Default::default() });
    feed_uni_ok(&mut drv_stream, &mut tr_stream, 2, &ok_ctrl, false).unwrap();
    let bad_hdrs = mk_hdr_frame(&mut QpackEncoder::new(0, false), &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"err.example"), (b":path", b"/"), (b"connection", b"keep-alive")]);
    drv_stream.send_response(&mut tr_stream, 0, &[(b":status", b"200")], None, false).unwrap();
    assert!(drv_stream.has_pending_writes() && feed_bidi_ok(&mut drv_stream, &mut tr_stream, 0, &bad_hdrs, true) == Err(H3Error::ForbiddenHeader));
    assert!(tr_stream.resets == vec![(0, H3ErrorCode::MessageError)] && tr_stream.stopped == vec![(0, H3ErrorCode::MessageError)] && tr_stream.closed.is_empty() && !drv_stream.has_pending_writes());
    // (c) Transport write failures in flush_decoder_out_inner propagate Err(H3Error::ConnectionClosed).
    let (mut enc, mut enc_inst, mut fs0, mut fs4, mut fs8) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for (p, k, v, out) in [(b"/a".as_slice(), b"x-a".as_slice(), b"1".as_slice(), &mut fs0), (b"/b", b"x-b", b"2", &mut fs4), (b"/c", b"x-c", b"3", &mut fs8)] {
        enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"flush.example"), (b":path", p), (k, v)], out, Some(&mut enc_inst));
    }
    let (mut drv_f1, mut tr_f1) = (H3TransportDriver::new(srv()), MockTransport { fail_uni: true, ..Default::default() });
    drv_f1.set_local_qpack_decoder_stream(11);
    assert!(feed_uni_ok(&mut drv_f1, &mut tr_f1, 6, &mk_uni(UniStreamType::QpackEncoder, &enc_inst), false) == Err(H3Error::ConnectionClosed) && tr_f1.closed.is_empty());
    let (mut drv_f2, mut tr_f2) = drv_tr(srv());
    drv_f2.set_local_qpack_decoder_stream(11);
    feed_uni_ok(&mut drv_f2, &mut tr_f2, 6, &mk_uni(UniStreamType::QpackEncoder, &enc_inst), false).unwrap();
    tr_f2.fail_uni = true;
    assert!(feed_bidi(&mut drv_f2, &mut tr_f2, 0, &mk_hdrs_raw(&fs0), true, |_, _| {}) == Err(H3Error::ConnectionClosed) && tr_f2.resets.is_empty() && tr_f2.stopped.is_empty() && tr_f2.closed.is_empty());
    for (sid, fs, via_event) in [(4u64, &fs4, true), (8, &fs8, false)] {
        let (mut drv_f, mut tr_f) = drv_tr(srv_cfg(H3Config::new().with_qpack_blocked_streams(4)));
        drv_f.set_local_qpack_decoder_stream(11);
        feed_bidi(&mut drv_f, &mut tr_f, sid, &mk_hdrs_raw(fs), true, |_, _| {}).unwrap();
        tr_f.fail_uni = true;
        assert_eq!(
            if via_event {
                drv_f.process_event(&mut tr_f, TransportEvent::BidiStreamReset { stream_id: sid, error_code: H3ErrorCode::RequestCancelled }, |_, _| {})
            } else {
                drv_f.reset_stream(&mut tr_f, sid, H3ErrorCode::RequestCancelled)
            },
            Err(H3Error::ConnectionClosed)
        );
    }
}

#[test]
fn qpack_cancel_stream_unlinks_waiters_and_ready_list_in_o1() {
    let (mut dec, mut sc) = (QpackDecoder::new(4096, 8), QpackScratch::new());
    let (_, block) = enc_pair(4096, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"dos.example"), (b":path", b"/x"), (b"x-custom", b"v1")]);
    for i in 0..2000u64 {
        assert!(matches!(dec.decode_field_section_or_block(i * 4, &block, &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { .. }) && dec.cancel_stream(i * 4));
    }
    assert!(!dec.has_unblocked() && dec.blocked_stream_count() == 0 && dec.pop_unblocked(&mut sc).is_none());
    let (es2, b2) = enc_pair(4096, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"r.example"), (b":path", b"/r"), (b"x-r", b"1")]);
    assert!(matches!(dec.decode_field_section_or_block(0, &b2, &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { .. }));
    dec.feed_encoder_stream(&es2).unwrap();
    assert!(dec.has_unblocked() && dec.cancel_stream(0) && !dec.has_unblocked() && dec.blocked_stream_count() == 0 && dec.pop_unblocked(&mut sc).is_none());
}

#[test]
fn cycle16_qpack_unblocked_ric_wraparound_security() {
    // max_table_capacity = 128 => max_entries = 4, full_range = 8.
    // Encode a field section referencing abs=0 (ric=1, encoded_ric=2) with x-role: guest.
    let (mut enc, mut enc_stream, mut blocked_fs) = (QpackEncoder::new(128, false), Vec::new(), Vec::new());
    enc.encode_field_section(&[(b"x-r", b"g")], &mut blocked_fs, Some(&mut enc_stream));
    let mut dec = QpackDecoder::new(128, 4);
    let mut sc = QpackScratch::new();
    // Buffer while insert_count == 0; original ric == 1 is stored before any later inserts arrive.
    assert_eq!(dec.decode_field_section_or_block(0, &blocked_fs, &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { required_insert_count: 1 });
    // Now advance insert_count to 9 (wrapping full_range = 8 so encoded_ric = 2 would re-decode to ric = 9 -> abs = 8!).
    let mut batch = enc_einsts(&[QpackEncoderInstruction::SetDynamicTableCapacity(128), QpackEncoderInstruction::InsertWithLiteralName { name: b"x-r".to_vec(), value: b"g".to_vec() }]);
    for i in 1..8u8 {
        batch.extend_from_slice(&enc_einsts(&[QpackEncoderInstruction::InsertWithLiteralName { name: b"k".to_vec(), value: vec![b'0' + i] }]));
    }
    batch.extend_from_slice(&enc_einsts(&[QpackEncoderInstruction::InsertWithLiteralName { name: b"x-r".to_vec(), value: b"admin".to_vec() }]));
    dec.feed_encoder_stream(&batch).unwrap();
    assert_eq!(dec.dynamic_table().insert_count(), 9);
    // Must NEVER silently decode abs=8 ("x-r: admin"); abs=0 was evicted so unblock MUST fail with QpackDecompressionFailed.
    err_code!(dec.pop_unblocked(&mut sc).unwrap(), H3Error::QpackDecompressionFailed, H3ErrorCode::QpackDecompressionFailed);
    // Positive case: when abs=0 is still live on unblock (insert_count = 3), stored ric=1 decodes original value cleanly.
    let mut dec_ok = QpackDecoder::new(128, 4);
    assert_eq!(dec_ok.decode_field_section_or_block(4, &blocked_fs, &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { required_insert_count: 1 });
    let batch_ok = enc_einsts(&[
        QpackEncoderInstruction::SetDynamicTableCapacity(128),
        QpackEncoderInstruction::InsertWithLiteralName { name: b"x-r".to_vec(), value: b"g".to_vec() },
        QpackEncoderInstruction::InsertWithLiteralName { name: b"k".to_vec(), value: b"1".to_vec() },
        QpackEncoderInstruction::InsertWithLiteralName { name: b"k".to_vec(), value: b"2".to_vec() },
    ]);
    dec_ok.feed_encoder_stream(&batch_ok).unwrap();
    assert_eq!(dec_ok.pop_unblocked(&mut sc).unwrap().unwrap(), (4, 1));
    assert!(sc.iter().any(|(n, v)| n == b"x-r" && v == b"g"));
}

#[test]
fn cycle16_post_trailer_data_and_priority_exhaustion() {
    // 1) Post-trailer DATA rejected while trailers are QPACK-blocked (both feed_request_frame and feed_request_data_chunk).
    let (mut conn, mut enc_static) = (srv_cfg(H3Config::new().with_qpack_blocked_streams(4)), QpackEncoder::new(0, true));
    let req_hdrs = mk_hdr_frame(&mut enc_static, &req4(b"POST", b"tr.test", b"/"));
    let (_, tr_fs) = enc_pair(4096, &[(b"x-trailer-dyn", b"v1")]);
    let tr_frame = mk_hdrs_raw(&tr_fs);
    let data_frame = mk_data(b"after-trailer");
    conn.feed_request_frame(0, &req_hdrs, false).unwrap();
    assert!(matches!(conn.feed_request_frame(0, &tr_frame, false).unwrap().0, H3Event::HeadersBlocked { stream_id: 0 }));
    err_code!(conn.feed_request_frame(0, &data_frame, true), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
    assert_eq!(conn.active_stream_count(), 0);
    // Same via feed_request_data_chunk (streaming DATA path).
    conn.feed_request_frame(4, &req_hdrs, false).unwrap();
    assert!(matches!(conn.feed_request_frame(4, &tr_frame, false).unwrap().0, H3Event::HeadersBlocked { stream_id: 4 }));
    err_code!(conn.feed_request_data_chunk(4, b"after-trailer", true), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
    assert_eq!(conn.active_stream_count(), 0);
    // Also reject DATA after unblocked trailers.
    let static_tr = mk_hdr_frame(&mut enc_static, &[(b"x-t", b"1")]);
    conn.feed_request_frame(8, &req_hdrs, false).unwrap();
    conn.feed_request_frame(8, &static_tr, false).unwrap();
    err_code!(conn.feed_request_frame(8, &data_frame, true), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
    // 2) stream_priorities exhaustion defense: unused PRIORITY_UPDATE flood cannot evict active stream priorities or block new ones.
    let mut pconn = srv_cfg(H3Config::new().with_max_concurrent_streams(2));
    pconn.feed_control_frame(&mk_settings(&[])).unwrap();
    pconn.feed_request_frame(0, &req_hdrs, false).unwrap();
    pconn.feed_control_frame(&mk_prio_req(0, b"u=0, i")).unwrap();
    assert_eq!(pconn.stream_priority(0), H3Priority::new(0, true));
    for i in 1..=100u64 {
        pconn.feed_control_frame(&mk_prio_req(i * 4, b"u=7")).unwrap();
    }
    // Active stream 0 priority MUST still be preserved; new stream 4 priority MUST still be accepted.
    assert_eq!(pconn.stream_priority(0), H3Priority::new(0, true));
    pconn.feed_control_frame(&mk_prio_req(4, b"u=1, i")).unwrap();
    assert_eq!(pconn.stream_priority(4), H3Priority::new(1, true));
    // PRIORITY_UPDATE at/above local_goaway_id is ignored.
    pconn.encode_goaway(8, &mut Vec::new()).unwrap();
    pconn.feed_control_frame(&mk_prio_req(800, b"u=2")).unwrap();
    assert_eq!(pconn.stream_priority(800), H3Priority::DEFAULT);
}

#[test]
fn cycle16_transport_driver_o1_prio_qpack_backpressure_and_head() {
    // 1) Priority queue deduplication & O(1) removal across repeated stalls + partial flushes + reset.
    let (mut drv, mut tr) = (H3TransportDriver::new(srv()), MockTransport { stall_bidi: true, ..Default::default() });
    drv.connection_mut().feed_control_frame(&mk_settings(&[])).unwrap();
    drv.connection_mut().feed_control_frame(&mk_prio_req(0, b"u=5")).unwrap();
    drv.connection_mut().feed_control_frame(&mk_prio_req(4, b"u=0")).unwrap();
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], Some(b"low-1"), false).unwrap();
    drv.send_data(&mut tr, 0, b"low-2", true).unwrap();
    drv.send_response(&mut tr, 4, &[(b":status", b"200")], Some(b"high-1"), false).unwrap();
    drv.send_data(&mut tr, 4, b"high-2", true).unwrap();
    tr.stall_bidi = false;
    tr.max_chunk = Some(3);
    assert!(drv.flush_pending(&mut tr).unwrap() > 0);
    // Stream 4 (u=0) must be flushed first; now reset stream 4 mid-flight and flush remainder.
    assert_eq!(tr.bidi[0].0, 4);
    let before_s4 = tr.bidi.iter().filter(|(id, _, _)| *id == 4).count();
    drv.reset_bidi_stream(4);
    tr.max_chunk = None;
    drv.flush_pending(&mut tr).unwrap();
    assert!(!drv.has_pending_writes());
    assert_eq!(tr.bidi.iter().filter(|(id, _, _)| *id == 4).count(), before_s4);
    assert!(tr.bidi.iter().any(|(id, _, fin)| *id == 0 && *fin));

    // 2) QPACK encoder backpressure without encoder/decoder desync.
    let (mut cdrv, mut ctr) = (H3TransportDriver::new(cli_cfg(H3Config::new().with_qpack_max_table_capacity(4096))), MockTransport { max_chunk: Some(1), ..Default::default() });
    let (mut sdrv, mut str_tr) = drv_tr(srv_cfg(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(8)));
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    feed_uni_ok(&mut sdrv, &mut str_tr, 2, &ctr.uni_bytes(2), false).unwrap();
    feed_uni_ok(&mut cdrv, &mut ctr, 3, &str_tr.uni_bytes(3), false).unwrap();
    cdrv.set_local_qpack_encoder_stream(6);
    for i in 0..8u64 {
        let val = format!("dynamic-val-{i}-{}", "x".repeat(40));
        cdrv.send_request(&mut ctr, i * 4, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"bp.test"), (b":path", b"/"), (b"x-bp", val.as_bytes())], None, true).unwrap();
    }
    ctr.max_chunk = None;
    while cdrv.has_pending_writes() {
        cdrv.flush_pending(&mut ctr).unwrap();
    }
    let enc_bytes = ctr.uni_bytes(6);
    if !enc_bytes.is_empty() {
        feed_uni_ok(&mut sdrv, &mut str_tr, 6, &enc_bytes, false).unwrap();
    }
    let mut decoded_reqs = 0usize;
    for i in 0..8u64 {
        let sid = i * 4;
        let wire: Vec<u8> = ctr.bidi.iter().filter(|(id, _, _)| *id == sid).flat_map(|(_, d, _)| d.iter().copied()).collect();
        feed_bidi(&mut sdrv, &mut str_tr, sid, &wire, true, |ev, _| {
            if matches!(ev, H3Event::RequestHeaders { .. }) {
                decoded_reqs += 1;
            }
        })
        .unwrap();
    }
    assert_eq!(decoded_reqs, 8);

    // 3) QPACK decoder feedback flush when ack.len() > max_qpack_buf does not deadlock.
    let (mut ddrv, mut dtr) = (H3TransportDriver::new(srv_cfg(H3Config::new().with_max_field_section_size(512).with_qpack_max_table_capacity(128))), MockTransport { max_chunk: Some(4), ..Default::default() });
    ddrv.set_local_qpack_decoder_stream(11);
    let (des, dfs) = enc_pair(128, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.test"), (b":path", b"/"), (b"x-d", b"1")]);
    ddrv.connection_mut().feed_qpack_encoder_stream(&des).unwrap();
    let dfrm = mk_hdrs_raw(&dfs);
    for i in 0..350u64 {
        ddrv.connection_mut().feed_request_frame(i * 4, &dfrm, true).unwrap();
    }
    assert!(ddrv.flush_pending(&mut dtr).unwrap() > 0);
    while ddrv.has_pending_writes() {
        ddrv.flush_pending(&mut dtr).unwrap();
    }
    let sent_dec = dtr.uni_bytes(11);
    assert_eq!(sent_dec[0], 0x03);
    assert!(sent_dec.len() > 600);

    // 4) HEAD response handling via H3TransportDriver: fin=true, fin=false+empty FIN, and rejecting non-empty DATA.
    let (mut hcli, mut htr) = drv_tr(cli_cfg(H3Config::new()));
    let head_resp = mk_hdr_frame(&mut QpackEncoder::new(0, true), &[(b":status", b"200"), (b"content-length", b"4096")]);
    hcli.send_request(&mut htr, 0, &req4(b"HEAD", b"head.test", b"/1"), None, true).unwrap();
    let mut got_head_fin = false;
    feed_bidi(&mut hcli, &mut htr, 0, &head_resp, true, |ev, _| {
        got_head_fin = matches!(ev, H3Event::Response { stream_id: 0, head, fin: true } if head.content_length == Some(4096));
    })
    .unwrap();
    assert!(got_head_fin && hcli.connection().active_stream_count() == 0);
    hcli.send_request(&mut htr, 4, &req4(b"HEAD", b"head.test", b"/2"), None, true).unwrap();
    feed_bidi_ok(&mut hcli, &mut htr, 4, &head_resp, false).unwrap();
    feed_bidi_ok(&mut hcli, &mut htr, 4, &[], true).unwrap();
    assert_eq!(hcli.connection().active_stream_count(), 0);
    hcli.send_request(&mut htr, 8, &req4(b"HEAD", b"head.test", b"/3"), None, true).unwrap();
    feed_bidi_ok(&mut hcli, &mut htr, 8, &head_resp, false).unwrap();
    err_code!(feed_bidi(&mut hcli, &mut htr, 8, &mk_data(b"oops"), true, |_, _| {}), H3Error::ContentLengthMismatch, H3ErrorCode::MessageError);
}

#[test]
fn cycle16_request_control_frame_errors_zero_rtt_datagrams_and_qpack_dyn() {
    // 1) Malformed control frames on request streams return H3Error::FrameUnexpected (NOT FrameError).
    let mut raw_conn = srv();
    for frame_ty in [0x03u64, 0x04, 0x05, 0x07, 0x0d, 0x0f0700, 0x0f0701] {
        let mut wire = Vec::new();
        let mut vb = [0u8; 8];
        let n = encode_varint(frame_ty, &mut vb).unwrap();
        wire.extend_from_slice(&vb[..n]);
        wire.push(1); // payload len = 1
        wire.push(0xc0); // invalid truncated 8-byte varint inside control payload
        err_code!(raw_conn.feed_request_frame(0, &wire, false), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
        let (mut drv, mut tr) = drv_tr(srv());
        err_code!(feed_bidi_ok(&mut drv, &mut tr, 0, &wire, false), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
    }

    // 2) RFC 9114 0-RTT PeerSettings persistence/restoration & 1-RTT downgrade rejection.
    let mut zcli = cli_cfg(H3Config::new().with_enable_h3_datagram(true));
    let saved = PeerSettings::new().with_qpack_max_table_capacity(4096).with_max_field_section_size(Some(16_384)).with_qpack_blocked_streams(8).with_enable_connect_protocol(true).with_h3_datagram(true);
    zcli.restore_zero_rtt_settings(saved).unwrap();
    assert_eq!(zcli.zero_rtt_peer_settings(), Some(saved));
    assert!(!zcli.remote_settings_received() && zcli.peer_settings() == saved);
    // Reject illegal 1-RTT downgrades on each setting.
    for downgrade in [mk_settings_5(2048, 16_384, 8, 1, 1), mk_settings_5(4096, 8192, 8, 1, 1), mk_settings_5(4096, 16_384, 4, 1, 1), mk_settings_5(4096, 16_384, 8, 0, 1), mk_settings_5(4096, 16_384, 8, 1, 0)] {
        let mut c = cli_cfg(H3Config::new());
        c.restore_zero_rtt_settings(saved).unwrap();
        err_code!(c.feed_control_frame(&downgrade), H3Error::SettingsError, H3ErrorCode::SettingsError);
    }
    // Valid 1-RTT upgrade succeeds, and subsequent restore_zero_rtt_settings is rejected.
    zcli.feed_control_frame(&mk_settings_5(8192, 32_768, 16, 1, 1)).unwrap();
    assert!(zcli.remote_settings_received() && zcli.peer_settings().qpack_max_table_capacity == 8192);
    err_code!(zcli.restore_zero_rtt_settings(saved), H3Error::SettingsError, H3ErrorCode::SettingsError);

    // 3) RFC 9297 pre-SETTINGS inbound datagrams accepted when local enable_h3_datagram is true.
    let mut dg_wire = Vec::new();
    encode_h3_datagram(0, b"early-dg", &mut dg_wire).unwrap();
    let mut srv_dg = srv_cfg(H3Config::new().with_enable_h3_datagram(true));
    assert!(!srv_dg.remote_settings_received());
    assert_eq!(srv_dg.feed_datagram(&dg_wire).unwrap(), H3Event::Datagram { stream_id: 0, payload: b"early-dg" });
    // Once peer SETTINGS arrives without H3Datagram=1, further datagrams are rejected.
    srv_dg.feed_control_frame(&mk_settings(&[])).unwrap();
    err_code!(srv_dg.feed_datagram(&dg_wire), H3Error::SettingsError, H3ErrorCode::SettingsError);
    // When local enable_h3_datagram is false, pre-SETTINGS datagram is rejected.
    err_code!(srv().feed_datagram(&dg_wire), H3Error::SettingsError, H3ErrorCode::SettingsError);
    assert_eq!(MockTransport::default().max_datagram_size(), None);

    // 4) QPACK dynamic name reference insertion & auto-duplication of draining entries.
    let (mut qenc, mut qdec, mut es, mut fs, mut sc) = (QpackEncoder::new(256, true), QpackDecoder::new(256, 4), Vec::new(), Vec::new(), QpackScratch::new());
    qenc.encode_field_section(&[(b"x-custom-long-header-name", b"first-val")], &mut fs, Some(&mut es));
    let es_after_first = es.len();
    fs.clear();
    qenc.encode_field_section(&[(b"x-custom-long-header-name", b"second-val")], &mut fs, Some(&mut es));
    // Second insert should use InsertWithNameRef { is_static: false } rather than literal name.
    let (inst, _) = decode_encoder_instruction(&es[es_after_first..], 1024).unwrap();
    assert!(matches!(inst, QpackEncoderInstruction::InsertWithNameRef { is_static: false, name_index: 0, .. }));
    qdec.feed_encoder_stream(&es).unwrap();
    qdec.decode_field_section(&fs, &mut sc, 65_536).unwrap();
    assert_eq!(sc.iter().collect::<Vec<_>>(), vec![(b"x-custom-long-header-name".as_slice(), b"second-val".as_slice())]);
    // Fill a 256B table with 4 entries of 48B each (192B used = 75% capacity, 64B free >= 48B) so entry 0 is draining without self-eviction.
    let (mut denc, mut ddec, mut des, mut dfs) = (QpackEncoder::new(256, true), QpackDecoder::new(256, 4), Vec::new(), Vec::new());
    for i in 0..4u8 {
        dfs.clear();
        denc.encode_field_section(&[(b"x-a", &[b'0' + i; 13])], &mut dfs, Some(&mut des));
    }
    let des_before_dup = des.len();
    dfs.clear();
    denc.encode_field_section(&[(b"x-a", &[b'0'; 13])], &mut dfs, Some(&mut des));
    let (dup_inst, _) = decode_encoder_instruction(&des[des_before_dup..], 1024).unwrap();
    assert!(matches!(dup_inst, QpackEncoderInstruction::Duplicate(3)));
    ddec.feed_encoder_stream(&des).unwrap();
    ddec.decode_field_section(&dfs, &mut sc, 65_536).unwrap();
    assert_eq!(sc.iter().collect::<Vec<_>>(), vec![(b"x-a".as_slice(), &[b'0'; 13][..])]);
}

#[test]
fn cycle18_wave2b_priority_non_exhaustive_derives_and_slicesink_rollback() {
    // 1) Compile-time type equality: H3Priority == marbhttp_h3::frame::H3Priority == marbhttp_header_secure::ExtensiblePriority.
    let id_root: fn(H3Priority) -> marbhttp_header_secure::ExtensiblePriority = |p| p;
    let id_frame: fn(marbhttp_h3::frame::H3Priority) -> marbhttp_header_secure::ExtensiblePriority = |p| p;
    assert_eq!(core::any::TypeId::of::<H3Priority>(), core::any::TypeId::of::<marbhttp_header_secure::ExtensiblePriority>());
    let p = id_root(H3Priority::new(1, true));
    assert_eq!(id_frame(p), marbhttp_header_secure::ExtensiblePriority { urgency: 1, incremental: true });
    assert_eq!(H3Priority::default(), H3Priority::DEFAULT);
    assert_eq!(H3Priority::try_parse(b"u=2, i"), Some(H3Priority::new(2, true)));
    assert_eq!(H3Priority::parse_or_default(b"u=1\r\n"), H3Priority::DEFAULT);
    let mut pbuf = [0u8; 8];
    let mut psink = SliceSink::new(&mut pbuf[..5]);
    psink.try_extend_from_slice(b"pre").unwrap();
    assert_eq!(p.encode(&mut psink), Err(SinkOverflow));
    assert_eq!(psink.as_slice(), b"pre");

    // 2) H3Role: Hash.
    fn assert_hash<T: core::hash::Hash>(_: &T) {}
    assert_hash(&H3Role::Server);
    assert_hash(&H3Role::Client);
    let mut roles = std::collections::HashSet::new();
    roles.insert(H3Role::Server);
    roles.insert(H3Role::Client);
    assert_eq!(roles.len(), 2);

    // 3) #[non_exhaustive] API ergonomics on PeerSettings, H3Event, and TransportEvent.
    let ps = PeerSettings::default().with_qpack_max_table_capacity(4096).with_max_field_section_size(Some(8192)).with_qpack_blocked_streams(4).with_enable_connect_protocol(true).with_h3_datagram(true);
    let PeerSettings { qpack_max_table_capacity, max_field_section_size, qpack_blocked_streams, enable_connect_protocol, h3_datagram, .. } = ps;
    assert_eq!((qpack_max_table_capacity, max_field_section_size, qpack_blocked_streams, enable_connect_protocol, h3_datagram), (4096, Some(8192), 4, true, true));
    let ev = H3Event::Settings(ps);
    assert!(matches!(ev, H3Event::Settings(s) if s == ps));
    let ev_tag = match ev {
        H3Event::Settings(_) => 1u8,
        H3Event::GoAway { .. } => 2,
        _ => 0,
    };
    assert_eq!(ev_tag, 1);
    let tev = TransportEvent::HandshakeConfirmed;
    let tev_tag = match tev {
        TransportEvent::HandshakeConfirmed => 1u8,
        TransportEvent::StatelessReset => 2,
        _ => 0,
    };
    assert_eq!(tev_tag, 1);

    // 4) SliceSink atomic rollback with non-empty prefix on H3Connection::encode_headers* & encode_trailers*.
    let req_hdrs = req4(b"GET", b"rollback.example.com", b"/check");
    let mode_hdrs = [(b":method".as_slice(), b"GET".as_slice(), IndexingMode::Indexed), (b"authorization", b"Bearer secret", IndexingMode::NeverIndexed)];
    let trl_hdrs = [(b"x-checksum".as_slice(), b"sha256=deadbeef".as_slice())];
    let trl_modes = [(b"x-sig".as_slice(), b"sig-value".as_slice(), IndexingMode::NeverIndexed)];
    let check_prefix_rollback = |encode_fn: &dyn Fn(&mut H3Connection, &mut SliceSink<'_>) -> Result<usize, H3Error>| {
        let mut full_buf = [0u8; 256];
        let mut full_sink = SliceSink::new(&mut full_buf);
        full_sink.try_extend_from_slice(b"pre").unwrap();
        let written = encode_fn(&mut cli_cfg(H3Config::new()), &mut full_sink).unwrap();
        assert!(written > 2 && full_sink.as_slice().starts_with(b"pre"));
        for cap in 3..(3 + written) {
            let mut small_buf = [0u8; 256];
            let mut small_sink = SliceSink::new(&mut small_buf[..cap]);
            small_sink.try_extend_from_slice(b"pre").unwrap();
            assert_eq!(encode_fn(&mut cli_cfg(H3Config::new()), &mut small_sink), Err(H3Error::BufferTooSmall));
            assert_eq!(small_sink.as_slice(), b"pre");
        }
    };
    check_prefix_rollback(&|c, s| c.encode_headers(0, &req_hdrs, s, None));
    check_prefix_rollback(&|c, s| c.encode_headers_with_modes(0, &mode_hdrs, s, None));
    check_prefix_rollback(&|c, s| c.encode_trailers(0, &trl_hdrs, s, None));
    check_prefix_rollback(&|c, s| c.encode_trailers_with_modes(0, &trl_modes, s, None));
}

#[test]
fn qpack_fast_huffman_and_unindexed_decoder_table_regressions() {
    // 1) 13-bit fast Huffman parity across short, long, OWS, non-ASCII fallback, and invalid padding.
    let mut enc = QpackEncoder::new(0, true);
    let hdrs: &[(&[u8], &[u8])] = &[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"api.example.com"),
        (b":path", b"/v1/orders/2026/summary?limit=50&currency=USD"),
        (b"x-short", b"ok"),
        (b"x-long", b"abcdefghijklmnopqrstuvwxyz0123456789-._~:/?#[]@!$&'()*+,;="),
        (b"x-high-bit", b"latin1-\xe9-\xff"),
    ];
    let mut wire = Vec::new();
    enc.encode_field_section(hdrs, &mut wire, None);
    let (mut dec, mut sc) = (QpackDecoder::new(4096, 0), QpackScratch::new());
    assert_eq!(dec.decode_field_section(&wire, &mut sc, 65_536).unwrap(), 0);
    assert_eq!(sc.len(), hdrs.len());
    for (i, &(k, v)) in hdrs.iter().enumerate() {
        assert_eq!(sc.get(i), Some((k, v)));
    }
    // OWS value must still be rejected by RFC 9114 validation (never false-accepted by fast_req).
    let mut ows_wire = Vec::new();
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"x-ows", b" bad ")], &mut ows_wire, None);
    dec.decode_field_section(&ows_wire, &mut sc, 65_536).unwrap();
    assert!(validate_h3_request(&sc, &SecureConfig::new()).is_err());
    // Invalid Huffman padding (non-1 trailing bits) must fail with InvalidHuffman.
    let bad_huff = [0x00, 0x00, 0x5f, 0x00, 0x81, 0x00]; // static name 15, 1-byte Huffman 0x00 (all 0s -> invalid pad)
    assert_eq!(dec.decode_field_section(&bad_huff, &mut sc, 65_536), Err(H3Error::InvalidHuffman));

    // 2) QpackDecoder unindexed dynamic table + zero-Vec-alloc feed_encoder_stream (static, dyn, literal, duplicate, raw & Huffman).
    let mut enc_stream = Vec::new();
    encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(2048), true, &mut enc_stream);
    encode_encoder_instruction(&QpackEncoderInstruction::InsertWithNameRef { is_static: true, name_index: 0, value: b"dyn.example.com".to_vec() }, true, &mut enc_stream);
    encode_encoder_instruction(&QpackEncoderInstruction::InsertWithLiteralName { name: b"x-custom-huff".to_vec(), value: b"val-huff-123".to_vec() }, true, &mut enc_stream);
    encode_encoder_instruction(&QpackEncoderInstruction::InsertWithLiteralName { name: b"x-custom-raw".to_vec(), value: b"val-raw-456".to_vec() }, false, &mut enc_stream);
    encode_encoder_instruction(&QpackEncoderInstruction::InsertWithNameRef { is_static: false, name_index: 1, value: b"val-dyn-ref".to_vec() }, true, &mut enc_stream);
    encode_encoder_instruction(&QpackEncoderInstruction::Duplicate(0), true, &mut enc_stream);
    let mut dyn_dec = QpackDecoder::new(2048, 0);
    assert_eq!(dyn_dec.feed_encoder_stream(&enc_stream).unwrap(), enc_stream.len());
    assert_eq!(dyn_dec.dynamic_table().insert_count(), 5);
    assert_eq!(dyn_dec.dynamic_table().get_absolute(0), Some((b":authority".as_slice(), b"dyn.example.com".as_slice())));
    assert_eq!(dyn_dec.dynamic_table().get_absolute(1), Some((b"x-custom-huff".as_slice(), b"val-huff-123".as_slice())));
    assert_eq!(dyn_dec.dynamic_table().get_absolute(2), Some((b"x-custom-raw".as_slice(), b"val-raw-456".as_slice())));
    assert_eq!(dyn_dec.dynamic_table().get_absolute(3), Some((b"x-custom-huff".as_slice(), b"val-dyn-ref".as_slice())));
    assert_eq!(dyn_dec.dynamic_table().get_absolute(4), Some((b"x-custom-huff".as_slice(), b"val-dyn-ref".as_slice())));
    // Linear fallback on unindexed decoder dynamic table still finds exact & name matches accurately.
    assert_eq!(dyn_dec.dynamic_table().find(b"x-custom-raw", b"val-raw-456"), Some((2, true)));
    assert_eq!(dyn_dec.dynamic_table().find(b"x-custom-huff", b"other"), Some((4, false)));
    assert_eq!(dyn_dec.dynamic_table().find(b"x-missing", b"v"), None);
}

#[test]
fn h3_conn_dos_flood_limits_and_o1_priority_eviction() {
    // 1) Control stream flood (Unknown/GREASE & PRIORITY_UPDATE) hits ControlFrameLimitExceeded -> ExcessiveLoad.
    let mut s = srv_cfg(H3Config::new().with_max_control_frames(4));
    let mut settings_wire = Vec::new();
    encode_h3_settings(&[], &mut settings_wire).unwrap();
    assert!(matches!(s.feed_control_frame(&settings_wire).unwrap().0, H3Event::Settings(_)));
    let mut grease_ctrl = Vec::new();
    encode_h3_frame(&H3Frame::Unknown { frame_type: 0x21, payload: b"" }, &mut grease_ctrl).unwrap();
    for _ in 0..4 {
        assert!(matches!(s.feed_control_frame(&grease_ctrl).unwrap().0, H3Event::Ignored { frame_type: 0x21, .. }));
    }
    err_code!(s.feed_control_frame(&grease_ctrl), H3Error::ControlFrameLimitExceeded, H3ErrorCode::ExcessiveLoad);
    assert!(H3Error::ControlFrameLimitExceeded.is_connection_error());

    // 2) Request stream GREASE flood and empty non-FIN DATA flood + streak reset on productive headers/DATA.
    let mut s2 = srv_cfg(H3Config::new().with_max_control_frames(3));
    let hdr_frame = mk_req(b"POST", b"dos.example.com", b"/upload");
    assert!(matches!(s2.feed_request_frame(0, &hdr_frame, false).unwrap().0, H3Event::RequestHeaders { stream_id: 0, .. }));
    let mut empty_data = Vec::new();
    encode_h3_frame(&H3Frame::Data { payload: b"" }, &mut empty_data).unwrap();
    for _ in 0..3 {
        assert!(matches!(s2.feed_request_frame(0, &empty_data, false).unwrap().0, H3Event::Data { stream_id: 0, data: b"", fin: false }));
    }
    // Productive DATA (>= 64 B) decays the streak so subsequent empty DATA is allowed again.
    let mut real_data = Vec::new();
    encode_h3_frame(&H3Frame::Data { payload: &[b'x'; 128] }, &mut real_data).unwrap();
    assert!(matches!(s2.feed_request_frame(0, &real_data, false).unwrap().0, H3Event::Data { stream_id: 0, .. }));
    assert!(matches!(s2.feed_request_frame(0, &empty_data, false).unwrap().0, H3Event::Data { .. }));
    assert!(matches!(s2.feed_request_frame(0, &empty_data, false).unwrap().0, H3Event::Data { .. }));
    err_code!(s2.feed_request_frame(0, &empty_data, false), H3Error::ControlFrameLimitExceeded, H3ErrorCode::ExcessiveLoad);

    let mut s3 = srv_cfg(H3Config::new().with_max_control_frames(2));
    assert!(matches!(s3.feed_request_frame(0, &grease_ctrl, false).unwrap().0, H3Event::Ignored { .. }));
    assert!(matches!(s3.feed_request_frame(0, &grease_ctrl, false).unwrap().0, H3Event::Ignored { .. }));
    // Productive RequestHeaders resets streak to 0.
    assert!(matches!(s3.feed_request_frame(4, &hdr_frame, true).unwrap().0, H3Event::RequestHeaders { stream_id: 4, .. }));
    assert!(matches!(s3.feed_request_frame(0, &grease_ctrl, false).unwrap().0, H3Event::Ignored { .. }));
    assert!(matches!(s3.feed_request_frame(0, &grease_ctrl, false).unwrap().0, H3Event::Ignored { .. }));
    err_code!(s3.feed_request_frame(0, &grease_ctrl, false), H3Error::ControlFrameLimitExceeded, H3ErrorCode::ExcessiveLoad);

    // 3) Client 1xx informational response flood cap.
    let mut cli = cli_cfg(H3Config::new().with_max_informational_responses(2).with_max_control_frames(10));
    let info_frame = mk_hdr_frame(&mut QpackEncoder::new(0, true), &[(b":status".as_slice(), b"103".as_slice()), (b"link", b"</a.css>; rel=preload")]);
    assert!(matches!(cli.feed_response_frame(0, &info_frame, false).unwrap().0, H3Event::InformationalResponse { stream_id: 0, .. }));
    assert!(matches!(cli.feed_response_frame(0, &info_frame, false).unwrap().0, H3Event::InformationalResponse { stream_id: 0, .. }));
    err_code!(cli.feed_response_frame(0, &info_frame, false), H3Error::ControlFrameLimitExceeded, H3ErrorCode::ExcessiveLoad);

    // 4) O(1) intrusive inactive_prio_list eviction in record_stream_priority:
    // metadata_cap() = max(max_concurrent_streams * 2, 64) = 64.
    let mut pconn = srv_cfg(H3Config::new().with_max_concurrent_streams(16).with_max_control_frames(1_000));
    pconn.feed_control_frame(&settings_wire).unwrap();
    let send_pu = |c: &mut H3Connection, sid: u64, val: &[u8]| {
        let mut f = Vec::new();
        encode_h3_frame(&H3Frame::PriorityUpdateRequest { element_id: sid, priority_field_value: val }, &mut f).unwrap();
        c.feed_control_frame(&f).unwrap();
    };
    // Start active stream 0 and assign it priority u=0.
    pconn.feed_request_frame(0, &hdr_frame, false).unwrap();
    send_pu(&mut pconn, 0, b"u=0");
    // Fill remaining 63 slots (streams 4, 8, ..., 252) with inactive priorities u=1.
    for i in 1..64u64 {
        send_pu(&mut pconn, i * 4, b"u=1");
    }
    assert_eq!(pconn.stream_priority(0), H3Priority::new(0, false));
    assert_eq!(pconn.stream_priority(4), H3Priority::new(1, false));
    // Adding stream 256 must evict oldest inactive (stream 4), NOT active stream 0!
    send_pu(&mut pconn, 256, b"u=2");
    assert_eq!(pconn.stream_priority(0), H3Priority::new(0, false));
    assert_eq!(pconn.stream_priority(4), H3Priority::DEFAULT);
    assert_eq!(pconn.stream_priority(8), H3Priority::new(1, false));
    assert_eq!(pconn.stream_priority(256), H3Priority::new(2, false));
    // Closing stream 0 makes it inactive (at tail of inactive list), still retaining its priority until evicted or cleared.
    pconn.finish_request_stream(0).unwrap();
    assert_eq!(pconn.stream_priority(0), H3Priority::new(0, false));
    pconn.clear_stream_priority(0);
    assert_eq!(pconn.stream_priority(0), H3Priority::DEFAULT);
}

#[test]
fn h3_transport_driver_aggregate_stream_buffer_cap() {
    // Aggregate cap = 256 B across all bidi rx/tx streams while per-stream max_frame_payload_size = 4096 B.
    let cfg = H3Config::new().with_max_frame_payload_size(4096).with_max_total_buffered_bytes(256);
    let (mut drv, mut tr) = drv_tr(srv_cfg(cfg));
    assert_eq!(drv.buffered_stream_bytes(), 0);
    // Construct an incomplete HEADERS frame (frame header says length=200, only deliver 100 bytes per stream).
    let mut partial_hdr = Vec::new();
    encode_varint_vec(H3FrameType::Headers.as_u64(), &mut partial_hdr).unwrap();
    encode_varint_vec(200, &mut partial_hdr).unwrap();
    partial_hdr.resize(100, 0x00);

    // Stream 0 buffers 100 B, stream 4 buffers 100 B -> total 200 B <= 256 B.
    drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &partial_hdr, fin: false }, |_, _| {}).unwrap();
    drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 4, data: &partial_hdr, fin: false }, |_, _| {}).unwrap();
    assert_eq!(drv.buffered_stream_bytes(), 200);
    // Stream 8 trying to buffer 100 B -> 300 B > 256 B -> FrameTooLarge!
    assert_eq!(drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 8, data: &partial_hdr, fin: false }, |_, _| {}), Err(H3Error::FrameTooLarge));
    assert_eq!(drv.buffered_stream_bytes(), 200);
    // Resetting streams 0 and 4 returns aggregate buffered bytes to 0.
    drv.reset_bidi_stream(0);
    drv.reset_bidi_stream(4);
    assert_eq!(drv.buffered_stream_bytes(), 0);

    // Outbound backpressure across multiple streams also enforces max_total_buffered_bytes.
    let mut blocked_tr = MockTransport { stall_bidi: true, ..MockTransport::default() };
    let body_150 = [b'a'; 150];
    drv.send_response(&mut blocked_tr, 12, &[(b":status", b"200")], Some(&body_150), true).unwrap();
    assert!(drv.buffered_stream_bytes() > 150 && drv.buffered_stream_bytes() <= 256);
    // Second stream response would exceed 256 B aggregate cap.
    assert_eq!(drv.send_response(&mut blocked_tr, 16, &[(b":status", b"200")], Some(&body_150), true), Err(H3Error::FrameTooLarge));
    // Unblocking transport and flushing drains aggregate buffered bytes back to 0.
    blocked_tr.stall_bidi = false;
    drv.flush_pending(&mut blocked_tr).unwrap();
    assert_eq!(drv.buffered_stream_bytes(), 0);
}

#[test]
fn cycle19_qpack_rollback_sensitive_ric_and_capacity_sync() {
    // 1) Atomic QPACK rollback on SliceSink overflow (QpackEncoder & H3Connection).
    let (mut enc, mut enc_out) = (QpackEncoder::new(4096, true), Vec::new());
    let hdrs = req4(b"GET", b"rollback.example", b"/atomic");
    let mut tiny = [0u8; 3];
    assert_eq!(enc.encode_field_section_for_stream_into(0, &hdrs, &mut SliceSink::new(&mut tiny), Some(&mut enc_out)), Err(H3Error::BufferTooSmall));
    assert_eq!((enc.dynamic_table().insert_count(), enc.dynamic_table().size(), enc_out.len(), enc.unacked_section_count()), (0, 0, 0, 0));
    let mut c_client = cli_cfg(H3Config::new().with_qpack_max_table_capacity(4096));
    c_client.feed_control_frame(&mk_settings(&[setting(H3SettingId::QpackMaxTableCapacity, 4096)])).unwrap();
    assert_eq!(c_client.encode_headers(0, &hdrs, &mut SliceSink::new(&mut tiny), Some(&mut enc_out)), Err(H3Error::BufferTooSmall));
    assert_eq!((c_client.encoder().dynamic_table().insert_count(), enc_out.len(), c_client.encoder().unacked_section_count()), (0, 0, 0));

    // 2) Sensitive headers always NeverIndexed (N=1), never indexed or leaked on encoder stream, even with IndexingMode::Indexed.
    let mut enc_s = QpackEncoder::new(4096, true);
    let (mut fs_s, mut es_s) = (Vec::new(), Vec::new());
    let sens_modes = [
        (b"authorization".as_slice(), b"Bearer secret-token".as_slice(), IndexingMode::Indexed),
        (b"cookie".as_slice(), b"sid=1".as_slice(), IndexingMode::Indexed),
        (b"proxy-authorization".as_slice(), b"Basic abc".as_slice(), IndexingMode::Indexed),
        (b"set-cookie".as_slice(), b"a=1".as_slice(), IndexingMode::Indexed),
        (b"set-cookie".as_slice(), b"".as_slice(), IndexingMode::Indexed),
    ];
    enc_s.encode_field_section_with_modes_into(&sens_modes, &mut fs_s, Some(&mut es_s)).unwrap();
    assert_eq!((enc_s.dynamic_table().insert_count(), es_s.len()), (0, 0));
    // Verify NeverIndexed bit is set on every encoded sensitive field (all 5 are static-name-ref literals -> 0x70..=0x7f).
    let mut dec_s = QpackDecoder::new(4096, 4);
    let mut sc = QpackScratch::new();
    assert_eq!(dec_s.decode_field_section(&fs_s, &mut sc, 16_384).unwrap(), 0);
    assert_eq!(sc.len(), 5);
    assert_eq!(fs_s[2] & 0xf0, 0x70); // authorization: static name ref with N=1
                                      // Also verify default encode_field_section_into never indexes sensitive headers or uses static indexed 5/14/84.
    let (mut fs_s2, mut es_s2) = (Vec::new(), Vec::new());
    enc_s.encode_field_section_into(&[(b"authorization", b""), (b"cookie", b""), (b"set-cookie", b"")], &mut fs_s2, Some(&mut es_s2)).unwrap();
    assert_eq!((enc_s.dynamic_table().insert_count(), es_s2.len()), (0, 0));
    assert_eq!((fs_s2[2] & 0xf0, fs_s2[5] & 0xf0, fs_s2[7] & 0xf0), (0x70, 0x70, 0x70));

    // 3) Warm dynamic encode fast path with encoder_stream_out = Some emits 0 encoder bytes on warm hits.
    let (mut warm_fs1, mut warm_es1) = (Vec::new(), Vec::new());
    enc.encode_field_section_into(&hdrs, &mut warm_fs1, Some(&mut warm_es1)).unwrap();
    assert!(!warm_es1.is_empty());
    let (mut warm_fs2, mut warm_es2) = (Vec::new(), Vec::new());
    enc.encode_field_section_into(&hdrs, &mut warm_fs2, Some(&mut warm_es2)).unwrap();
    assert!(warm_es2.is_empty());
    let mut warm_dec = QpackDecoder::new(4096, 4);
    warm_dec.feed_encoder_stream(&warm_es1).unwrap();
    assert!(warm_dec.decode_field_section(&warm_fs2, &mut sc, 16_384).unwrap() > 0);
    hdrs_eq(&sc, &hdrs);

    // 4) RFC 9204 §4.5.1 Required Insert Count exactness check.
    // 4a) ric=1 with only static header (:method: GET = 0xd1) -> max_ref=0 != 1 -> QpackDecompressionFailed.
    err_code!(warm_dec.decode_field_section(&[0x02, 0x00, 0xd1], &mut sc, 16_384), H3Error::QpackDecompressionFailed, H3ErrorCode::QpackDecompressionFailed);
    // 4b) ric=2 referencing only abs index 0 (relative index 1 from base=2 -> 0x81) -> max_ref=1 != 2 -> QpackDecompressionFailed.
    err_code!(warm_dec.decode_field_section(&[0x03, 0x00, 0x81], &mut sc, 16_384), H3Error::QpackDecompressionFailed, H3ErrorCode::QpackDecompressionFailed);
    // 4c) Exact ric=2 referencing abs index 1 (relative index 0 from base=2 -> 0x80) succeeds.
    assert_eq!(warm_dec.decode_field_section(&[0x03, 0x00, 0x80], &mut sc, 16_384).unwrap(), 2);

    // 5) Automatic peer SETTINGS_QPACK_MAX_TABLE_CAPACITY sync (0-RTT -> 1-RTT upgrade & driver sync).
    let mut c0 = H3Connection::new(H3Config::new().with_role(H3Role::Client).with_qpack_max_table_capacity(4096));
    c0.lifecycle_mut().on_handshake_alpn(ALPN_H3).unwrap();
    c0.lifecycle_mut().on_zero_rtt_packet(&QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"\x01", scid: b"\x02", payload_len: 10, pn_len: 1 }).unwrap();
    let mut z_set = PeerSettings::default();
    z_set.qpack_max_table_capacity = 1024;
    c0.restore_zero_rtt_settings(z_set).unwrap();
    assert_eq!(c0.encoder().dynamic_table().capacity(), 1024);
    c0.lifecycle_mut().confirm_handshake().unwrap();
    let set_wire = mk_settings(&[setting(H3SettingId::QpackMaxTableCapacity, 4096)]);
    c0.feed_control_frame(&set_wire).unwrap();
    assert_eq!(c0.encoder().dynamic_table().capacity(), 4096);
    // Driver emits SetDynamicTableCapacity on QPACK encoder stream when upgrading from 1024 -> 4096.
    let mut drv = H3TransportDriver::new(c0);
    drv.set_local_qpack_encoder_stream(6);
    let mut tr = MockTransport::default();
    drv.send_request(&mut tr, 0, &hdrs, None, true).unwrap();
    let qenc_bytes: Vec<u8> = tr.uni.iter().filter(|(id, _)| *id == 6).flat_map(|(_, b)| b.iter().copied()).collect();
    assert!(!qenc_bytes.is_empty() && qenc_bytes[0] == 0x02); // QPACK encoder uni stream type
    let mut peer_dec = QpackDecoder::new(4096, 4);
    peer_dec.feed_encoder_stream(&qenc_bytes[1..]).unwrap();
    assert_eq!(peer_dec.dynamic_table().capacity(), 4096);
}

#[test]
fn cycle19_transport_fin_backpressure_send_data_and_error_flush() {
    #[derive(Default)]
    struct FinBackpressureTransport {
        base: MockTransport,
        block_fin: bool,
        bidi_calls: usize,
        fin_delivered: bool,
    }
    impl QuicTransport for FinBackpressureTransport {
        type Error = ();
        fn send_uni_stream(&mut self, sid: u64, data: &[u8]) -> Result<usize, ()> {
            self.base.send_uni_stream(sid, data)
        }
        fn send_bidi_stream(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, ()> {
            self.bidi_calls += 1;
            let n = self.base.send_bidi_stream(sid, data, fin)?;
            if fin && n == data.len() {
                self.fin_delivered = true;
            }
            Ok(n)
        }
        fn send_bidi_fin(&mut self, sid: u64) -> Result<bool, ()> {
            if self.block_fin {
                return Ok(false);
            }
            self.fin_delivered = true;
            self.base.send_bidi_stream(sid, &[], true)?;
            Ok(true)
        }
        fn close_connection(&mut self, code: H3ErrorCode, reason: &[u8]) -> Result<(), ()> {
            self.base.close_connection(code, reason)
        }
        fn reset_stream(&mut self, sid: u64, code: H3ErrorCode) -> Result<(), ()> {
            self.base.reset_stream(sid, code)
        }
        fn stop_sending(&mut self, sid: u64, code: H3ErrorCode) -> Result<(), ()> {
            self.base.stop_sending(sid, code)
        }
        fn send_datagram(&mut self, data: &[u8]) -> Result<usize, ()> {
            self.base.send_datagram(data)
        }
        fn max_datagram_size(&self) -> Option<usize> {
            Some(64)
        }
    }

    // 1) Empty FIN preserved under QUIC flow-control backpressure and flushed later.
    let mut drv = H3TransportDriver::new(srv_cfg(H3Config::new().with_max_total_buffered_bytes(160).with_qpack_blocked_streams(4)));
    drv.set_local_qpack_decoder_stream(11);
    let mut tr = FinBackpressureTransport { block_fin: true, ..Default::default() };
    assert_eq!(drv.send_data(&mut tr, 0, b"", true).unwrap(), 0);
    assert!(drv.has_pending_writes() && !tr.fin_delivered);
    // Writing after queued FIN is rejected without buffering or sending.
    let calls_before = tr.bidi_calls;
    assert_eq!(drv.send_data(&mut tr, 0, b"after-fin", false), Err(H3Error::FrameUnexpected));
    assert_eq!(tr.bidi_calls, calls_before);
    // Unblocking FIN delivers it on flush_pending.
    tr.block_fin = false;
    drv.flush_pending(&mut tr).unwrap();
    assert!(!drv.has_pending_writes() && tr.fin_delivered);

    // 2) send_data pre-checks aggregate buffer cap BEFORE calling transport (no partial commit / no double-send).
    tr.base.stall_bidi = true;
    drv.send_response(&mut tr, 4, &[(b":status", b"200")], Some(&[b'x'; 100]), false).unwrap();
    let calls_before_cap = tr.bidi_calls;
    assert_eq!(drv.send_data(&mut tr, 12, &[b'y'; 100], false), Err(H3Error::FrameTooLarge));
    assert_eq!(tr.bidi_calls, calls_before_cap);
    tr.base.stall_bidi = false;
    drv.flush_pending(&mut tr).unwrap();

    // 3) BidiStreamData stream error flushes QPACK decoder stream instructions AFTER isolate_bidi_stream_error.
    let (mut qenc, mut qes, mut blk) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
    let bad_req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"cancel.example"), (b":path", b"/"), (b"connection", b"keep-alive")];
    qenc.encode_field_section_for_stream(8, &bad_req, &mut blk, Some(&mut qes));
    drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &mk_uni(UniStreamType::QpackEncoder, &qes), fin: false }, |_, _| {}).unwrap();
    tr.base.uni.clear();
    let f_hdr = mk_hdrs_raw(&blk);
    let err = drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 8, data: &f_hdr, fin: true }, |_, _| {}).unwrap_err();
    assert!(err.is_stream_error());
    let dec_out: Vec<u8> = tr.base.uni.iter().filter(|(id, _)| *id == 11).flat_map(|(_, b)| b.iter().copied()).collect();
    let (inst, _) = decode_decoder_instruction(&dec_out).unwrap();
    assert_eq!(inst, QpackDecoderInstruction::SectionAck(8));

    // 4) send_datagram validates max_datagram_size from transport.
    let mut dg_conn = srv_cfg(H3Config::new().with_enable_h3_datagram(true));
    dg_conn.feed_control_frame(&mk_settings(&[setting(H3SettingId::H3Datagram, 1)])).unwrap();
    let mut dg_drv = H3TransportDriver::new(dg_conn);
    assert_eq!(dg_drv.send_datagram(&mut tr, 0, &[0u8; 80]), Err(H3Error::FrameTooLarge));
    assert!(dg_drv.send_datagram(&mut tr, 0, &[0u8; 16]).is_ok());
}

#[test]
fn cycle19_h3_rfc_validation_priority_push_blocked_fin_dgram_and_frame_len() {
    // 1) PRIORITY_UPDATE for push IDs >= MAX_PUSH_ID rejected (RFC 9218), < MAX_PUSH_ID accepted.
    let mut s = srv();
    s.feed_control_frame(&mk_settings(&[])).unwrap();
    let mut pu_push = Vec::new();
    encode_h3_frame(&H3Frame::PriorityUpdatePush { element_id: 0, priority_field_value: b"u=1" }, &mut pu_push).unwrap();
    // Before MAX_PUSH_ID is received -> rejected.
    err_code!(s.feed_control_frame(&pu_push), H3Error::IdError, H3ErrorCode::IdError);
    let mut max_push = Vec::new();
    encode_h3_frame(&H3Frame::MaxPushId { push_id: 2 }, &mut max_push).unwrap();
    s.feed_control_frame(&max_push).unwrap();
    // Push ID 0 (< 2) -> accepted; Push ID 2 (>= 2) -> rejected.
    s.feed_control_frame(&pu_push).unwrap();
    let mut pu_push2 = Vec::new();
    encode_h3_frame(&H3Frame::PriorityUpdatePush { element_id: 2, priority_field_value: b"u=1" }, &mut pu_push2).unwrap();
    err_code!(s.feed_control_frame(&pu_push2), H3Error::IdError, H3ErrorCode::IdError);

    // 2) FIN preserved on QPACK-blocked stream when finish_request_stream is called before unblocking.
    let (mut qenc, mut qes, mut blk) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
    qenc.encode_field_section_for_stream(0, &req4(b"GET", b"fin-blocked.example", b"/"), &mut blk, Some(&mut qes));
    let mut bs = srv_cfg(H3Config::new().with_qpack_blocked_streams(4));
    assert!(matches!(bs.feed_request_frame(0, &mk_hdrs_raw(&blk), false).unwrap().0, H3Event::HeadersBlocked { stream_id: 0 }));
    bs.finish_request_stream(0).unwrap();
    bs.feed_qpack_encoder_stream(&qes).unwrap();
    let ev = bs.poll_unblocked().unwrap().unwrap();
    assert!(matches!(ev, H3Event::RequestHeaders { stream_id: 0, fin: true, .. }));
    assert_eq!(bs.active_stream_count(), 0);

    // 3) Blocked-stream QPACK decode error cleans up blocked metadata and emits QPACK StreamCancellation.
    let mut bs2 = srv_cfg(H3Config::new().with_qpack_blocked_streams(4));
    let (mut qenc2, mut qes2, mut _blk2) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
    qenc2.encode_field_section_for_stream(4, &req4(b"GET", b"bad.example", b"/"), &mut _blk2, Some(&mut qes2));
    // Blocked section with ric=1 (0x02, 0x00) but static-only body (:method: GET = 0xd1) -> fails RFC 9204 §4.5.1 exactness on unblock!
    assert!(matches!(bs2.feed_request_frame(4, &mk_hdrs_raw(&[0x02, 0x00, 0xd1]), true).unwrap().0, H3Event::HeadersBlocked { stream_id: 4 }));
    bs2.feed_qpack_encoder_stream(&qes2).unwrap();
    assert_eq!(bs2.poll_unblocked().unwrap(), Err(H3Error::QpackDecompressionFailed));
    assert!(bs2.active_stream_count() == 0 && bs2.poll_unblocked().is_none());
    let dec_bytes = bs2.take_decoder_stream_bytes();
    assert_eq!(decode_decoder_instruction(&dec_bytes).unwrap().0, QpackDecoderInstruction::StreamCancellation(4));

    // 4) Datagram encryption-level validation (rejected before 0-RTT/1-RTT app data level).
    let init_conn = H3Connection::new(H3Config::new().with_enable_h3_datagram(true));
    assert_eq!(init_conn.feed_datagram(&[0x00, b'a']), Err(H3Error::InvalidEncryptionState));
    let mut init_drv = H3TransportDriver::new(init_conn);
    assert_eq!(init_drv.send_datagram(&mut MockTransport::default(), 0, b"a"), Err(H3Error::InvalidEncryptionState));

    // 5) Closed H3Connection rejects encode_request_headers before recording request_methods.
    let mut closed_cli = cli_cfg(H3Config::new());
    closed_cli.lifecycle_mut().on_connection_close(&ConnectionCloseFrame::Application { error_code: 0, reason: b"" });
    assert_eq!(closed_cli.encode_headers(0, &req4(b"HEAD", b"closed.example", b"/"), &mut Vec::new(), None), Err(H3Error::ConnectionClosed));

    // 6) 64-bit frame length exceeding max_payload_len returns FrameTooLarge (no 32-bit truncation).
    let mut big_frame = Vec::new();
    encode_varint_vec(H3FrameType::Data.as_u64(), &mut big_frame).unwrap();
    encode_varint_vec(1u64 << 33, &mut big_frame).unwrap();
    assert_eq!(parse_h3_frame(&big_frame, 65_536), Err(H3Error::FrameTooLarge));
}

#[test]
fn unbounded_established_connect_tunnels_exceeding_max_body() {
    let mut enc = QpackEncoder::new(0, true);
    let chunk = vec![0xABu8; 1024 * 1024]; // 1 MiB chunk
    let data_1mib = mk_data(&chunk);

    // 1) Server-side plain CONNECT exceeds default 16 MiB max_body (17 MiB total) without BodyTooLarge.
    let mut s = srv();
    s.feed_control_frame(&mk_settings(&[])).unwrap();
    let connect_req = mk_hdr_frame(&mut enc, &[(b":method", b"CONNECT"), (b":authority", b"tunnel.example:443")]);
    assert!(matches!(s.feed_request_frame(0, &connect_req, false).unwrap().0, H3Event::RequestHeaders { stream_id: 0, fin: false, .. }));
    let mut total_rx = 0usize;
    for i in 0..17 {
        let fin = i == 16;
        let (ev, n) = s.feed_request_frame(0, &data_1mib, fin).unwrap();
        assert_eq!(n, data_1mib.len());
        match ev {
            H3Event::Data { stream_id: 0, data, fin: ev_fin } => {
                total_rx += data.len();
                assert_eq!(ev_fin, fin);
            }
            other => panic!("expected Data, got {other:?}"),
        }
    }
    assert_eq!(total_rx, 17 * 1024 * 1024);

    // 2) Server-side RFC 9220 Extended CONNECT (connect-udp / websocket / webtransport) exceeds custom small max_body.
    let small_cfg = H3Config::new().with_enable_connect_protocol(true).with_max_body(1024);
    let mut s_ext = srv_cfg(small_cfg);
    s_ext.feed_control_frame(&mk_settings(&[setting(H3SettingId::EnableConnectProtocol, 1)])).unwrap();
    for (idx, proto) in [b"connect-udp".as_slice(), b"websocket", b"webtransport"].into_iter().enumerate() {
        let sid = (idx as u64) * 4;
        let ext_req = mk_hdr_frame(&mut enc, &[(b":method", b"CONNECT"), (b":protocol", proto), (b":scheme", b"https"), (b":authority", b"proxy.example"), (b":path", b"/.well-known/masque/udp/192.0.2.1/443/")]);
        assert!(matches!(s_ext.feed_request_frame(sid, &ext_req, false).unwrap().0, H3Event::RequestHeaders { .. }));
        let d_2k = mk_data(&[0x5Au8; 2048]);
        for j in 0..10 {
            let (ev, _) = s_ext.feed_request_frame(sid, &d_2k, j == 9).unwrap();
            assert!(matches!(ev, H3Event::Data { data, .. } if data.len() == 2048));
        }
    }
    // Non-CONNECT POST on the same server config MUST still enforce max_body (1024 bytes).
    let post_req = mk_hdr_frame(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"proxy.example"), (b":path", b"/upload")]);
    assert!(matches!(s_ext.feed_request_frame(12, &post_req, false).unwrap().0, H3Event::RequestHeaders { stream_id: 12, .. }));
    assert_eq!(s_ext.feed_request_frame(12, &mk_data(&[0x11u8; 1025]), false), Err(H3Error::BodyTooLarge));

    // 3) Client-side 2xx CONNECT & Extended CONNECT responses (including after 100 Continue) exceed 16 MiB.
    let mut c = cli_cfg(H3Config::new().with_enable_connect_protocol(true));
    c.feed_control_frame(&mk_settings(&[setting(H3SettingId::EnableConnectProtocol, 1)])).unwrap();
    let mut wire = Vec::new();
    c.encode_headers(0, &[(b":method", b"CONNECT"), (b":authority", b"tunnel.example:443")], &mut wire, None).unwrap();
    let resp_100 = mk_hdr_frame(&mut enc, &[(b":status", b"100")]);
    let resp_200 = mk_hdr_frame(&mut enc, &[(b":status", b"200")]);
    assert!(matches!(c.feed_response_frame(0, &resp_100, false).unwrap().0, H3Event::InformationalResponse { stream_id: 0, head } if head.status == 100));
    assert!(matches!(c.feed_response_frame(0, &resp_200, false).unwrap().0, H3Event::Response { stream_id: 0, .. }));
    let mut cli_rx = 0usize;
    for i in 0..17 {
        let (ev, _) = c.feed_response_frame(0, &data_1mib, i == 16).unwrap();
        assert!(matches!(ev, H3Event::Data { stream_id: 0, data, .. } if { cli_rx += data.len(); data.len() == 1024 * 1024 }));
    }
    assert_eq!(cli_rx, 17 * 1024 * 1024);

    // 4) Client-side non-2xx CONNECT response (403) and regular GET 200 response STILL enforce max_body.
    let mut c_small = cli_cfg(small_cfg);
    c_small.feed_control_frame(&mk_settings(&[setting(H3SettingId::EnableConnectProtocol, 1)])).unwrap();
    wire.clear();
    c_small.encode_headers(0, &[(b":method", b"CONNECT"), (b":authority", b"denied.example:443")], &mut wire, None).unwrap();
    let resp_403 = mk_hdr_frame(&mut enc, &[(b":status", b"403")]);
    assert!(matches!(c_small.feed_response_frame(0, &resp_403, false).unwrap().0, H3Event::Response { stream_id: 0, .. }));
    assert_eq!(c_small.feed_response_frame(0, &mk_data(&[0x22u8; 1025]), false), Err(H3Error::BodyTooLarge));
    wire.clear();
    c_small.encode_headers(4, &req4(b"GET", b"denied.example", b"/"), &mut wire, None).unwrap();
    assert!(matches!(c_small.feed_response_frame(4, &resp_200, false).unwrap().0, H3Event::Response { stream_id: 4, .. }));
    assert_eq!(c_small.feed_response_frame(4, &mk_data(&[0x33u8; 1025]), false), Err(H3Error::BodyTooLarge));

    // 5) H3TransportDriver end-to-end >16 MiB CONNECT tunnel.
    let (mut drv, mut tr) = drv_tr(srv());
    feed_uni_ok(&mut drv, &mut tr, 2, &mk_uni(UniStreamType::Control, &mk_settings(&[])), false).unwrap();
    feed_bidi_ok(&mut drv, &mut tr, 0, &connect_req, false).unwrap();
    let mut drv_rx = 0usize;
    for i in 0..17 {
        feed_bidi(&mut drv, &mut tr, 0, &data_1mib, i == 16, |ev, _| {
            if let H3Event::Data { data, .. } = ev {
                drv_rx += data.len();
            }
        })
        .unwrap();
    }
    assert_eq!(drv_rx, 17 * 1024 * 1024);
}

#[test]
fn rfc9297_http_capsule_codec_roundtrip_unknown_and_dos_bounds() {
    // 1) DATAGRAM capsule (type 0x00): empty and non-empty roundtrip.
    assert_eq!(CAPSULE_TYPE_DATAGRAM, 0x00);
    for payload in [b"".as_slice(), b"hello-rfc9297-datagram", &[0xEEu8; 300]] {
        let cap = Capsule::Datagram { payload };
        assert_eq!((cap.capsule_type(), cap.payload(), cap.is_unknown()), (0x00, payload, false));
        let mut wire = Vec::new();
        let written = encode_capsule(&cap, &mut wire).unwrap();
        assert_eq!(written, wire.len());
        let (decoded, consumed) = decode_capsule(&wire, 1024).unwrap();
        assert_eq!((decoded, consumed), (cap, wire.len()));
    }

    // 2) Unknown capsule types (RFC 9297 §3.2): skip or forward cleanly alongside DATAGRAM in a single DATA stream.
    let mut stream = Vec::new();
    let c1 = Capsule::Unknown { capsule_type: 0x21, value: b"ext-meta" };
    let c2 = Capsule::Datagram { payload: b"\x00udp-payload" };
    let c3 = Capsule::Unknown { capsule_type: 0x3fff_0001, value: b"" };
    assert_eq!((c1.capsule_type(), c1.payload(), c1.is_unknown()), (0x21, b"ext-meta".as_slice(), true));
    encode_capsule(&c1, &mut stream).unwrap();
    encode_capsule(&c2, &mut stream).unwrap();
    encode_capsule(&c3, &mut stream).unwrap();

    // Wrap the concatenated capsules inside an HTTP/3 DATA frame on a CONNECT stream and demux them.
    let mut s = srv();
    s.feed_control_frame(&mk_settings(&[])).unwrap();
    let mut enc = QpackEncoder::new(0, true);
    let creq = mk_hdr_frame(&mut enc, &[(b":method", b"CONNECT"), (b":authority", b"cap.example:443")]);
    s.feed_request_frame(0, &creq, false).unwrap();
    let cap_data_frame = mk_data(&stream);
    let (ev, _) = s.feed_request_frame(0, &cap_data_frame, true).unwrap();
    let data = match ev {
        H3Event::Data { data, .. } => data,
        other => panic!("expected Data, got {other:?}"),
    };
    let (mut pos, mut parsed) = (0usize, Vec::new());
    while pos < data.len() {
        let (cap, n) = decode_capsule(&data[pos..], 1024).unwrap();
        parsed.push(cap);
        pos += n;
    }
    assert_eq!((pos, parsed), (data.len(), vec![c1, c2, c3]));

    // 3) max_capsule_len DoS protection (including 64-bit length overflow).
    let mut big_cap = Vec::new();
    encode_capsule(&Capsule::Datagram { payload: &[0x42u8; 65] }, &mut big_cap).unwrap();
    assert_eq!(decode_capsule(&big_cap, 64), Err(H3Error::FrameTooLarge));
    assert!(decode_capsule(&big_cap, 65).is_ok());
    let mut huge_hdr = Vec::new();
    encode_varint_vec(CAPSULE_TYPE_DATAGRAM, &mut huge_hdr).unwrap();
    encode_varint_vec(1u64 << 33, &mut huge_hdr).unwrap();
    assert_eq!(decode_capsule(&huge_hdr, 65_536), Err(H3Error::FrameTooLarge));

    // 4) Truncated capsule header or payload -> Incomplete.
    assert_eq!(decode_capsule(&[], 1024), Err(H3Error::Incomplete));
    assert_eq!(decode_capsule(&[0x00], 1024), Err(H3Error::Incomplete));
    assert_eq!(decode_capsule(&[0x00, 0x05, b'a', b'b'], 1024), Err(H3Error::Incomplete));

    // 5) Encode VarIntOverflow and SliceSink atomic rollback on BufferTooSmall.
    assert_eq!(encode_capsule(&Capsule::Unknown { capsule_type: MAX_VARINT + 1, value: b"" }, &mut Vec::new()), Err(H3Error::VarIntOverflow));
    let mut tiny = [0u8; 5];
    let mut sink = SliceSink::new(&mut tiny);
    sink.push_slice(b"ab").unwrap();
    assert_eq!(encode_capsule(&Capsule::Datagram { payload: b"1234" }, &mut sink), Err(H3Error::BufferTooSmall));
    assert_eq!(sink.as_slice(), b"ab");
}

#[test]
fn zero_copy_payload_streaming_send_data_and_headers_backpressure() {
    let payload_small = [0x11u8; 128];
    let payload_large: Vec<u8> = (0..4096usize).map(|i| (i & 0xff) as u8).collect();

    // 1) Small payload (<= 256B) coalesces header+payload into 1 send_bidi_stream call; large (> 256B) streams zero-copy in 2 slices without copying into tx_wire_buf.
    let (mut drv, mut tr) = drv_tr(srv());
    drv.send_data(&mut tr, 0, &payload_small, true).unwrap();
    assert_eq!(tr.bidi.len(), 1);
    let expected_small = mk_data(&payload_small);
    assert_eq!((tr.bidi[0].1.as_slice(), tr.bidi[0].2), (expected_small.as_slice(), true));

    tr.bidi.clear();
    drv.send_data(&mut tr, 4, &payload_large, true).unwrap();
    assert_eq!(tr.bidi.len(), 2);
    assert!(!tr.bidi[0].2 && tr.bidi[1].2);
    let mut wire_large = Vec::new();
    wire_large.extend_from_slice(&tr.bidi[0].1);
    wire_large.extend_from_slice(&tr.bidi[1].1);
    assert_eq!(wire_large, mk_data(&payload_large));

    // 2) send_request & send_response with large (> 256B) body stream headers+DATA header then zero-copy body, round-tripping through H3Connection.
    let (mut cdrv, mut ctr) = drv_tr(cli_cfg(H3Config::new()));
    cdrv.send_request(&mut ctr, 0, &req4(b"POST", b"zc.example", b"/upload"), Some(&payload_large), true).unwrap();
    assert_eq!(ctr.bidi.len(), 2);
    assert!(!ctr.bidi[0].2 && ctr.bidi[1].2);
    let mut req_wire = Vec::new();
    for (_, chunk, _) in &ctr.bidi {
        req_wire.extend_from_slice(chunk);
    }
    let mut peer_srv = srv();
    let (ev_h, n_h) = peer_srv.feed_request_frame(0, &req_wire, false).unwrap();
    let (ev_d, n_d) = peer_srv.feed_request_frame(0, &req_wire[n_h..], true).unwrap();
    assert!(matches!(ev_h, H3Event::RequestHeaders { stream_id: 0, .. }));
    assert!(matches!(ev_d, H3Event::Data { stream_id: 0, data, fin: true } if data == payload_large.as_slice()));
    assert_eq!(n_h + n_d, req_wire.len());

    // 3) Partial-write backpressure on large zero-copy send_data & send_response:
    //    (a) send_data with complete stall (0 bytes written on fresh stream) returns BufferTooSmall without queuing.
    let (mut stall_drv, mut stall_tr) = drv_tr(srv());
    stall_tr.stall_bidi = true;
    assert_eq!(stall_drv.send_data(&mut stall_tr, 8, &payload_large, true), Err(H3Error::BufferTooSmall));
    assert!(!stall_drv.has_pending_writes());

    //    (b) send_data with partial header write (2B) or full header + partial payload write (64B) queues remaining bytes & flushes intact.
    for budget in [Some(2), Some(64)] {
        let (mut pdrv, mut ptr) = drv_tr(srv());
        ptr.budget = budget;
        pdrv.send_data(&mut ptr, 8, &payload_large, true).unwrap();
        assert!(pdrv.has_pending_writes());
        ptr.budget = None;
        pdrv.flush_pending(&mut ptr).unwrap();
        assert!(!pdrv.has_pending_writes());
        let mut got = Vec::new();
        let mut saw_fin = false;
        for (sid, chunk, fin) in &ptr.bidi {
            assert_eq!(*sid, 8);
            got.extend_from_slice(chunk);
            saw_fin |= *fin;
        }
        assert!(saw_fin);
        assert_eq!(got, mk_data(&payload_large));
    }

    //    (c) send_response with complete stall queues headers + DATA header + zero-copy body & flushes intact.
    let (mut rdrv, mut rtr) = drv_tr(srv());
    rtr.stall_bidi = true;
    rdrv.send_response(&mut rtr, 0, &[(b":status", b"200")], Some(&payload_large), true).unwrap();
    assert!(rdrv.has_pending_writes());
    rtr.stall_bidi = false;
    rdrv.flush_pending(&mut rtr).unwrap();
    assert!(!rdrv.has_pending_writes());
    let mut resp_wire = Vec::new();
    for (_, chunk, _) in &rtr.bidi {
        resp_wire.extend_from_slice(chunk);
    }
    let mut peer_cli = cli_cfg(H3Config::new());
    peer_cli.encode_headers(0, &req4(b"GET", b"zc.example", b"/"), &mut Vec::new(), None).unwrap();
    let (ev_rh, n_rh) = peer_cli.feed_response_frame(0, &resp_wire, false).unwrap();
    let (ev_rd, n_rd) = peer_cli.feed_response_frame(0, &resp_wire[n_rh..], true).unwrap();
    assert!(matches!(ev_rh, H3Event::Response { stream_id: 0, head, .. } if head.status == 200));
    assert!(matches!(ev_rd, H3Event::Data { stream_id: 0, data, fin: true } if data == payload_large.as_slice()));
    assert_eq!(n_rh + n_rd, resp_wire.len());

    // 4) Aggregate stream buffer cap enforced when zero-copy payload tail cannot be written immediately.
    let (mut cap_drv, mut cap_tr) = drv_tr(srv_cfg(H3Config::new().with_max_total_buffered_bytes(512)));
    cap_tr.stall_bidi = true;
    assert_eq!(cap_drv.send_response(&mut cap_tr, 0, &[(b":status", b"200")], Some(&payload_large), true), Err(H3Error::FrameTooLarge));
    assert!(!cap_drv.has_pending_writes());
}

#[cfg(feature = "tokio-quiche")]
#[test]
fn cycle16_tokio_quiche_transport_api_surface() {
    fn _assert_debug<T: core::fmt::Debug>(_: &T) {}
    fn _assert_api<'a>(t: &mut TokioQuicheTransport<'a>, d: &mut H3TransportDriver, scratch: &mut [u8]) -> Result<(Option<usize>, bool), H3Error> {
        _assert_debug(t);
        t.sync_lifecycle(d)?;
        t.poll_datagrams(d, scratch, |_, _| {})?;
        t.poll_readable(d, scratch, |_, _| {})?;
        let fin_ok = <TokioQuicheTransport<'a> as QuicTransport>::send_bidi_fin(t, 0).map_err(|_| H3Error::ConnectionClosed)?;
        Ok((<TokioQuicheTransport<'a> as QuicTransport>::max_datagram_size(t), fin_ok))
    }
    let _ = _assert_api as fn(&mut TokioQuicheTransport<'_>, &mut H3TransportDriver, &mut [u8]) -> Result<(Option<usize>, bool), H3Error>;
}
