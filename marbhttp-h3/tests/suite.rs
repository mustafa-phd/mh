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
fn mk_settings(s: &[H3Setting]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_h3_settings(s, &mut out).unwrap();
    out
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
fn hdrs_eq(sc: &QpackScratch, exp: &[(&[u8], &[u8])]) {
    assert_eq!(sc.len(), exp.len());
    for (h, &(en, ev)) in sc.headers().iter().zip(exp) {
        assert_eq!((h.name.as_slice(sc.buffer()), h.value.as_slice(sc.buffer())), (en, ev));
    }
}
fn feed_uni<F: FnMut(H3Event<'_>, &H3Connection)>(d: &mut H3TransportDriver, t: &mut MockTransport, stream_id: u64, data: &[u8], fin: bool, cb: F) -> Result<(), H3Error> {
    d.process_event(t, TransportEvent::UniStreamData { stream_id, data, fin }, cb)
}
fn feed_bidi<F: FnMut(H3Event<'_>, &H3Connection)>(d: &mut H3TransportDriver, t: &mut MockTransport, stream_id: u64, data: &[u8], fin: bool, cb: F) -> Result<(), H3Error> {
    d.process_event(t, TransportEvent::BidiStreamData { stream_id, data, fin }, cb)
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
    let mut conn = srv();
    for (id1, id2, wire, ty) in [(2, 6, 0x00u8, UniStreamType::Control), (10, 14, 0x02, UniStreamType::QpackEncoder), (18, 22, 0x03, UniStreamType::QpackDecoder)] {
        assert_eq!((conn.open_uni_stream(id1, &[wire]).unwrap().0, conn.open_uni_stream(id2, &[wire]).unwrap_err()), (ty, H3Error::DuplicateCriticalStream));
    }
    err_code!(conn.close_uni_stream(2), H3Error::ClosedCriticalStream, H3ErrorCode::ClosedCriticalStream);
    let (goaway, settings) = (mk_frame(H3Frame::GoAway { id: 0 }), mk_settings(&[H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 32_768 }]));
    err_code!(conn.feed_control_frame(&goaway), H3Error::MissingSettings, H3ErrorCode::MissingSettings);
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
    assert!(dec.decode_field_section(&fs, &mut sc, 65_536).unwrap() > 0);
    hdrs_eq(&sc, headers);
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
    feed_uni(&mut driver, &mut transport, 6, &mk_uni(UniStreamType::QpackEncoder, &enc_inst), false, |_, _| {}).unwrap();
    feed_bidi(&mut driver, &mut transport, 0, &mk_frame(H3Frame::Headers { encoded_field_section: &fs }), true, |ev, conn| {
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
    let mut enc_stream = Vec::new();
    encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(4096), false, &mut enc_stream);
    for i in 0..3u8 {
        encode_encoder_instruction(&QpackEncoderInstruction::InsertWithLiteralName { name: format!("x-h{i}").into_bytes(), value: b"val".to_vec() }, false, &mut enc_stream);
    }
    assert_eq!(dec.feed_encoder_stream(&enc_stream).unwrap(), enc_stream.len());
    for bad_block in [
        &[0x00u8, 0x02, 0x80][..],           // ric=0, base=2, dynamic rel=0 -> abs=1 >= ric(0)
        &[0x02, 0x02, 0x80][..],             // ric=1, base=3, dynamic rel=0 -> abs=2 >= ric(1)
        &[0x02, 0x02, 0x40, 0x01, b'a'][..], // ric=1, base=3, literal-with-dyn-name rel=0 -> abs=2 >= ric(1)
        &[0x02, 0x81, 0x80][..],             // ric=1, sign=1, delta_base=1 -> base underflow
        &[0x02, 0x00, 0x10][..],             // ric=1, base=1, post-base=0 -> abs=1 >= ric(1)
        &[0x00, 0x00, 0x27, 0x80][..],       // truncated prefixed int inside field section -> QpackDecompressionFailed
        &[0x00, 0x00, 0x50, 0x05, b'a'][..], // truncated literal value -> QpackDecompressionFailed
    ] {
        err_code!(dec.decode_field_section(bad_block, &mut sc, 65_536), H3Error::QpackDecompressionFailed, H3ErrorCode::QpackDecompressionFailed);
    }
    // 2) Encoder stream error mapping & zero-alloc Duplicate / InsertWithNameRef(dynamic).
    let mut dup_stream = Vec::new();
    encode_encoder_instruction(&QpackEncoderInstruction::Duplicate(0), false, &mut dup_stream);
    encode_encoder_instruction(&QpackEncoderInstruction::InsertWithNameRef { is_static: false, name_index: 1, value: b"v2".to_vec() }, false, &mut dup_stream);
    assert_eq!(dec.feed_encoder_stream(&dup_stream).unwrap(), dup_stream.len());
    assert_eq!(dec.dynamic_table().insert_count(), 5);
    assert_eq!(dec.dynamic_table().get_absolute(4), Some((b"x-h2".as_slice(), b"v2".as_slice())));
    for bad_enc in [&[0x1eu8][..], &[0xbf, 0x00, 0x00][..]] {
        let mut d = QpackDecoder::new(64, 0);
        err_code!(d.feed_encoder_stream(bad_enc), H3Error::QpackEncoderStreamError, H3ErrorCode::QpackEncoderStreamError);
    }
    assert_eq!(decode_decoder_instruction(&[0x00]), Err(H3Error::QpackDecoderStreamError));
    // 3) Flat-arena compaction across many insert/evict cycles.
    let mut dt = QpackDynamicTable::new(128);
    for i in 0..80u32 {
        let (k, v) = (format!("x-k{i:02}").into_bytes(), format!("val-{i:04}").into_bytes());
        let abs = dt.insert(&k, &v).unwrap();
        assert_eq!((abs, dt.get_absolute(abs), dt.find(&k, &v)), (i as u64, Some((k.as_slice(), v.as_slice())), Some((abs, true))));
        assert!(dt.size() <= 128);
    }
    assert!(dt.dropped_count() > 50);
    // 4) QpackEncoder MUST NOT self-evict an entry already referenced in the same field section.
    let (mut small_enc, mut small_dec, mut es, mut fs) = (QpackEncoder::new(112, true), QpackDecoder::new(112, 0), Vec::new(), Vec::new());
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
    small_enc.encode_field_section(many, &mut fs, Some(&mut es));
    assert_eq!(small_dec.feed_encoder_stream(&es).unwrap(), es.len());
    small_dec.decode_field_section(&fs, &mut sc, 65_536).unwrap();
    hdrs_eq(&sc, many);
}

#[test]
fn h3_post_trailer_framing_cl_enforcement_and_slot_leaks() {
    let mut enc = QpackEncoder::new(0, true);
    let req_cl5 = mk_hdr_frame(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/x"), (b"content-length", b"5")]);
    let trl = mk_hdr_frame(&mut enc, &[(b"x-checksum", b"deadbeef")]);
    let data5 = mk_frame(H3Frame::Data { payload: b"hello" });
    let data2 = mk_frame(H3Frame::Data { payload: b"hi" });
    let grease = mk_frame(H3Frame::Unknown { frame_type: 0x21, payload: b"g" });

    // 1) DATA or second HEADERS after trailing HEADERS MUST fail with FrameUnexpected & free stream slot.
    for second in [&data2, &trl] {
        let mut c = H3Connection::new_established(H3Config::new().with_max_concurrent_streams(1));
        c.feed_request_frame(0, &req_cl5, false).unwrap();
        c.feed_request_frame(0, &data5, false).unwrap();
        assert!(matches!(c.feed_request_frame(0, &trl, false).unwrap().0, H3Event::Trailers { stream_id: 0 }));
        err_code!(c.feed_request_frame(0, second, true), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
        assert_eq!(c.active_stream_count(), 0);
        // Slot was released so a new stream succeeds under max_concurrent_streams == 1.
        c.feed_request_frame(4, &req_cl5, false).unwrap();
        c.reset_request_stream(4);
        assert_eq!(c.active_stream_count(), 0);
    }
    // 2) Trailing HEADERS (fin=false) followed by finish_request_stream succeeds and releases slot.
    let mut c = H3Connection::new_established(H3Config::new().with_max_concurrent_streams(1));
    c.feed_request_frame(0, &req_cl5, false).unwrap();
    c.feed_request_frame(0, &data5, false).unwrap();
    c.feed_request_frame(0, &trl, false).unwrap();
    c.finish_request_stream(0).unwrap();
    assert_eq!(c.active_stream_count(), 0);
    // 3) Strict Content-Length on trailing HEADERS and Unknown+FIN, plus zero slot leaks on DATA/unexpected errors.
    for (tail, fin, exp) in [(&trl, false, H3Error::ContentLengthMismatch), (&grease, true, H3Error::ContentLengthMismatch), (&mk_frame(H3Frame::GoAway { id: 0 }), false, H3Error::FrameUnexpected)] {
        let mut conn = H3Connection::new_established(H3Config::new().with_max_concurrent_streams(1));
        conn.feed_request_frame(0, &req_cl5, false).unwrap();
        conn.feed_request_frame(0, &data2, false).unwrap();
        assert_eq!(conn.feed_request_frame(0, tail, fin).unwrap_err(), exp);
        assert_eq!(conn.active_stream_count(), 0);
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
    let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_max_uni_streams(4))), MockTransport::default());
    (0..4u64).for_each(|i| feed_uni(&mut drv, &mut tr, 2 + i * 4, &[0x21], false, |_, _| {}).unwrap());
    assert_eq!(drv.tracked_uni_stream_count(), 4);
    err_code!(feed_uni(&mut drv, &mut tr, 18, &[0x21], false, |_, _| {}), H3Error::MaxConcurrentStreamsExceeded, H3ErrorCode::ExcessiveLoad);
    (0..10u64).for_each(|i| feed_uni(&mut drv, &mut tr, 102 + i * 4, &[0x21], true, |_, _| {}).unwrap());
    drv.process_event(&mut tr, TransportEvent::UniStreamClosed { stream_id: 2 }, |_, _| {}).unwrap();
    assert_eq!(drv.tracked_uni_stream_count(), 3);

    // 2) Byte-by-byte fragmented reassembly across Control, QPACK Encoder, QPACK Decoder, and Bidi request streams.
    let (mut fdrv, mut ftr) = (H3TransportDriver::new(srv()), MockTransport::default());
    fdrv.set_local_qpack_decoder_stream(11);
    let mut ctrl = mk_uni(UniStreamType::Control, &mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }]));
    encode_h3_frame(&H3Frame::GoAway { id: 12 }, &mut ctrl).unwrap();
    let (mut got_settings, mut got_goaway) = (false, false);
    for b in &ctrl {
        feed_uni(&mut fdrv, &mut ftr, 2, core::slice::from_ref(b), false, |ev, _| match ev {
            H3Event::Settings(_) => got_settings = true,
            H3Event::GoAway { id: 12 } => got_goaway = true,
            _ => {}
        })
        .unwrap();
    }
    assert!(got_settings && got_goaway);
    let two_byte_uni = mk_uni(UniStreamType::Unknown(0x5f), &[]);
    assert_eq!(two_byte_uni.len(), 2);
    feed_uni(&mut fdrv, &mut ftr, 14, &two_byte_uni[..1], false, |_, _| {}).unwrap();
    feed_uni(&mut fdrv, &mut ftr, 14, &two_byte_uni[1..], true, |_, _| {}).unwrap();
    let (mut enc, mut enc_inst, mut fs, mut dec_inst) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new(), Vec::new());
    enc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"frag.example.com"), (b":path", b"/item"), (b"content-length", b"5")], &mut fs, Some(&mut enc_inst));
    encode_decoder_instruction(QpackDecoderInstruction::StreamCancellation(0), &mut dec_inst);
    for (sid, wire) in [(6u64, mk_uni(UniStreamType::QpackEncoder, &enc_inst)), (10, mk_uni(UniStreamType::QpackDecoder, &dec_inst))] {
        wire.iter().for_each(|b| feed_uni(&mut fdrv, &mut ftr, sid, core::slice::from_ref(b), false, |_, _| {}).unwrap());
    }
    let mut bidi_wire = mk_frame(H3Frame::Headers { encoded_field_section: &fs });
    bidi_wire.extend_from_slice(&mk_frame(H3Frame::Data { payload: b"world" }));
    bidi_wire.extend_from_slice(&mk_hdr_frame(&mut QpackEncoder::new(0, true), &[(b"x-end", b"1")]));
    let (mut got_hdr, mut got_data, mut got_trl) = (false, Vec::new(), false);
    for (i, b) in bidi_wire.iter().enumerate() {
        feed_bidi(&mut fdrv, &mut ftr, 0, core::slice::from_ref(b), i + 1 == bidi_wire.len(), |ev, conn| match ev {
            H3Event::RequestHeaders { head, .. } => {
                assert_eq!(head.authority(conn.header_scratch()), Some(b"frag.example.com".as_slice()));
                got_hdr = true;
            }
            H3Event::Data { data, .. } => got_data.extend_from_slice(data),
            H3Event::Trailers { stream_id: 0 } => got_trl = true,
            _ => {}
        })
        .unwrap();
    }
    assert!(got_hdr && got_data == b"world" && got_trl && fdrv.connection().active_stream_count() == 0);
    // DATA before HEADERS fails fast; truncated HEADERS at FIN returns FrameError; reset_bidi_stream cleans partial buffers.
    assert_eq!(feed_bidi(&mut fdrv, &mut ftr, 4, &[0x00, 0x05, b'a'], false, |_, _| {}), Err(H3Error::FrameUnexpected));
    feed_bidi(&mut fdrv, &mut ftr, 4, &[0x01, 0x05, b'a'], false, |_, _| {}).unwrap();
    assert_eq!(feed_bidi(&mut fdrv, &mut ftr, 4, b"b", true, |_, _| {}), Err(H3Error::FrameError));
    feed_bidi(&mut fdrv, &mut ftr, 8, &[0x01, 0x05, b'a'], false, |_, _| {}).unwrap();
    fdrv.reset_bidi_stream(8);

    // 3) Response sending via H3TransportDriver::send_response.
    let sent = fdrv.send_response(&mut ftr, 0, &[(b":status", b"200"), (b"content-type", b"text/plain"), (b"content-length", b"2")], Some(b"ok"), true).unwrap();
    assert_eq!((ftr.bidi.len(), ftr.bidi[0].0, ftr.bidi[0].1.len(), ftr.bidi[0].2), (1, 0, sent, true));
    let (H3Frame::Headers { encoded_field_section }, n1) = parse_h3_frame(&ftr.bidi[0].1, 4096).unwrap() else { panic!("expected HEADERS") };
    let (H3Frame::Data { payload }, n2) = parse_h3_frame(&ftr.bidi[0].1[n1..], 4096).unwrap() else { panic!("expected DATA") };
    assert_eq!((n1 + n2, payload), (sent, b"ok".as_slice()));
    let (mut rdec, mut rsc) = (QpackDecoder::new(0, 0), QpackScratch::new());
    rdec.decode_field_section(encoded_field_section, &mut rsc, 4096).unwrap();
    let rhead = validate_h3_response(&rsc, &SecureConfig::new()).unwrap();
    assert_eq!((rhead.status, rhead.content_length), (200, Some(2)));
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
    assert!(sec_err.source().is_some());
    assert!(H3Error::FrameError.source().is_none());
    assert_eq!(format!("{sec_err}"), format!("HTTP/3 header security error: {}", SecureError::TooLarge));
    let body_msg = format!("{}", H3Error::BodyTooLarge);
    assert!(!body_msg.contains("max_body") && body_msg.contains("maximum size"));
    assert_eq!(format!("{}", H3ErrorCode::NoError), "H3_NO_ERROR");
    assert_eq!(format!("{}", H3ErrorCode::Unknown(0xdead)), "UNKNOWN(0xdead)");
    assert_eq!(format!("{}", QuicTransportErrorCode::NoError), "NO_ERROR");
    assert_eq!(format!("{}", QuicTransportErrorCode::CryptoError(0x28)), "CRYPTO_ERROR(0x28)");
    assert_eq!(format!("{}", QuicTransportErrorCode::Unknown(0x99)), "UNKNOWN(0x99)");
    let _: u32 = H3Config::new().max_concurrent_streams;
    let sc = scratch(false, &[(b":method", b"GET"), (b":path", b"/hello"), (b"x-k", b"v")]);
    assert_eq!(sc.get(0), Some((b":method".as_slice(), b"GET".as_slice())));
    assert_eq!(sc.get(2), Some((b"x-k".as_slice(), b"v".as_slice())));
    assert_eq!(sc.get(3), None);
    let pairs: Vec<_> = sc.iter().collect();
    assert_eq!(pairs, vec![(b":method".as_slice(), b"GET".as_slice()), (b":path", b"/hello"), (b"x-k", b"v")]);
}

#[test]
fn qpack_blocked_streams_krc_refs_and_never_indexed() {
    // 1) Blocked-stream buffering, limit enforcement, cancellation, and automatic unblocking.
    let (mut enc, mut enc_stream, mut sections) = (QpackEncoder::new(4096, true), Vec::new(), [Vec::new(), Vec::new(), Vec::new()]);
    for (i, (sid, auth, path)) in [(0u64, b"s0.example.com".as_slice(), b"/0".as_slice()), (4, b"s4.example.com", b"/4"), (8, b"s8.example.com", b"/8")].into_iter().enumerate() {
        enc.encode_field_section_for_stream(sid, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", auth), (b":path", path)], &mut sections[i], Some(&mut enc_stream));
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
    assert_eq!(unblocked, vec![(0, b"s0.example.com".to_vec()), (8, b"s8.example.com".to_vec())]);
    assert_eq!((dec.blocked_stream_count(), dec.has_unblocked()), (0, false));

    // 2) KRC tracking, decoder feedback instructions, and eviction prevention for referenced entries.
    let (mut ref_enc, mut ref_es, mut b0, mut b4, mut b8) = (QpackEncoder::new(112, true), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    ref_enc.encode_field_section_for_stream(0, &[(b"x-pin", b"pinned-value-1234567890")], &mut b0, Some(&mut ref_es));
    assert_eq!((ref_enc.dynamic_table().insert_count(), ref_enc.dynamic_table().dropped_count(), ref_enc.unacked_section_count(), ref_enc.known_received_count()), (1, 0, 1, 0));
    // Attempting to insert another large entry while stream 0's entry is unacked MUST NOT evict it.
    ref_enc.encode_field_section_for_stream(4, &[(b"x-big", b"large-value-0123456789abcdef0123456789")], &mut b4, Some(&mut ref_es));
    assert_eq!(ref_enc.dynamic_table().dropped_count(), 0);
    // Invalid decoder instructions rejected per RFC 9204 §4.4.
    for bad in [QpackDecoderInstruction::SectionAck(999), QpackDecoderInstruction::InsertCountIncrement(0), QpackDecoderInstruction::InsertCountIncrement(99)] {
        err_code!(ref_enc.apply_decoder_instruction(bad), H3Error::QpackDecoderStreamError, H3ErrorCode::QpackDecoderStreamError);
    }
    // Valid InsertCountIncrement & SectionAck via wire decoder stream.
    let mut dec_wire = Vec::new();
    encode_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(1), &mut dec_wire);
    encode_decoder_instruction(QpackDecoderInstruction::SectionAck(0), &mut dec_wire);
    assert_eq!(ref_enc.feed_decoder_stream(&dec_wire).unwrap(), dec_wire.len());
    assert_eq!((ref_enc.known_received_count(), ref_enc.unacked_section_count()), (1, 0));
    // Now that stream 0 is acknowledged, new insert CAN evict the old entry.
    ref_enc.encode_field_section_for_stream(8, &[(b"x-big", b"large-value-0123456789abcdef0123456789")], &mut b8, Some(&mut ref_es));
    assert_eq!((ref_enc.dynamic_table().dropped_count(), ref_enc.unacked_section_count()), (1, 1));
    // StreamCancellation releases references without advancing KRC.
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
        let mut c = H3Connection::new_established(H3Config::new().with_enable_connect_protocol(true));
        assert!(c.local_enable_connect_protocol());
        match expected {
            Ok(flag) => {
                assert!(matches!(c.feed_control_frame(&s_wire).unwrap().0, H3Event::Settings(ps) if ps.enable_connect_protocol == flag));
                assert_eq!(c.peer_enable_connect_protocol(), flag);
            }
            Err(e) => err_code!(c.feed_control_frame(&s_wire), e, H3ErrorCode::SettingsError),
        }
    }
    err_code!(srv().feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::EnableConnectProtocol, value: 1 }; 2])), H3Error::SettingsError, H3ErrorCode::SettingsError);

    // 2) Local control stream encoding & Client role (uni stream parity, 1xx, Response, DATA, Trailers, 204/304).
    let mut server = H3Connection::new_established(H3Config::new().with_enable_connect_protocol(true).with_qpack_blocked_streams(4));
    let mut client = H3Connection::new_client_established(H3Config::new().with_enable_connect_protocol(true));
    assert_eq!((client.role(), server.role()), (H3Role::Client, H3Role::Server));
    let mut srv_ctrl = Vec::new();
    server.encode_local_control_stream(&mut srv_ctrl).unwrap();
    err_code!(client.open_uni_stream(2, &srv_ctrl), H3Error::IdError, H3ErrorCode::IdError);
    let (ty, n0) = client.open_uni_stream(3, &srv_ctrl).unwrap();
    assert_eq!(ty, UniStreamType::Control);
    assert!(matches!(client.feed_control_frame(&srv_ctrl[n0..]).unwrap().0, H3Event::Settings(ps) if ps.enable_connect_protocol && ps.qpack_blocked_streams == 4));
    assert!(client.peer_enable_connect_protocol());

    let mut enc = QpackEncoder::new(0, true);
    let (h100, h103, h200, h304, trl) = (
        mk_hdr_frame(&mut enc, &[(b":status", b"100")]),
        mk_hdr_frame(&mut enc, &[(b":status", b"103"), (b"link", b"</a.css>; rel=preload")]),
        mk_hdr_frame(&mut enc, &[(b":status", b"200"), (b"content-length", b"5")]),
        mk_hdr_frame(&mut enc, &[(b":status", b"304"), (b"content-length", b"99")]),
        mk_hdr_frame(&mut enc, &[(b"x-digest", b"ok")]),
    );
    let (d1, d2) = (mk_frame(H3Frame::Data { payload: b"he" }), mk_frame(H3Frame::Data { payload: b"llo" }));
    assert!(matches!(client.feed_response_frame(0, &h100, false).unwrap().0, H3Event::InformationalResponse { stream_id: 0, head } if head.status == 100));
    assert!(matches!(client.feed_response_frame(0, &h103, false).unwrap().0, H3Event::InformationalResponse { stream_id: 0, head } if head.status == 103));
    err_code!(client.feed_response_frame(0, &d1, false), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
    err_code!(client.feed_response_frame(4, &h100, true), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
    assert!(matches!(client.feed_response_frame(4, &h103, false).unwrap().0, H3Event::InformationalResponse { stream_id: 4, .. }));
    assert!(matches!(client.feed_response_frame(4, &h200, false).unwrap().0, H3Event::Response { stream_id: 4, head, fin: false } if head.status == 200 && head.content_length == Some(5)));
    assert!(matches!(client.feed_response_frame(4, &d1, false).unwrap().0, H3Event::Data { stream_id: 4, data: b"he", fin: false }));
    assert!(matches!(client.feed_response_frame(4, &d2, false).unwrap().0, H3Event::Data { stream_id: 4, data: b"llo", fin: false }));
    assert!(matches!(client.feed_response_frame(4, &trl, true).unwrap().0, H3Event::Trailers { stream_id: 4 }));
    assert_eq!(client.active_stream_count(), 0);
    assert!(matches!(client.feed_response_frame(8, &h304, true).unwrap().0, H3Event::Response { stream_id: 8, head, fin: true } if head.status == 304));

    // 3) Graceful GOAWAY enforcement on both Server and Client.
    let mut ga_wire = Vec::new();
    server.encode_goaway(8, &mut ga_wire).unwrap();
    assert_eq!(server.local_goaway_id(), Some(8));
    err_code!(server.encode_goaway(12, &mut Vec::new()), H3Error::IdError, H3ErrorCode::IdError);
    let req_wire = mk_hdr_frame(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/")]);
    err_code!(server.feed_request_frame(8, &req_wire, true), H3Error::RequestRejected, H3ErrorCode::RequestRejected);
    assert!(matches!(server.feed_request_frame(4, &req_wire, true).unwrap().0, H3Event::RequestHeaders { stream_id: 4, .. }));
    assert!(matches!(client.feed_control_frame(&ga_wire).unwrap().0, H3Event::GoAway { id: 8 }));
    assert_eq!(client.peer_goaway_id(), Some(8));
    err_code!(client.feed_control_frame(&mk_frame(H3Frame::GoAway { id: 5 })), H3Error::IdError, H3ErrorCode::IdError);
    err_code!(client.encode_headers(8, &[(b":method", b"GET")], &mut Vec::new(), None), H3Error::RequestRejected, H3ErrorCode::RequestRejected);
    assert!(client.encode_headers(4, &[(b":method", b"GET")], &mut Vec::new(), None).is_ok());

    // 4) H3TransportDriver end-to-end: control SETTINGS, GOAWAY, streaming request/DATA/trailers, resets & blocked-stream unblocking.
    let (mut cdrv, mut ctr) = (H3TransportDriver::new(H3Connection::new_client_established(H3Config::new())), MockTransport::default());
    let (mut sdrv, mut str_tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_qpack_blocked_streams(4))), MockTransport::default());
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    sdrv.set_local_qpack_decoder_stream(11);
    sdrv.send_goaway(&mut str_tr, 12).unwrap();
    assert_eq!(sdrv.connection().local_goaway_id(), Some(12));
    cdrv.send_request(&mut ctr, 0, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"drv.test"), (b":path", b"/stream")], None, false).unwrap();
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
    let (mut qenc, mut qes, mut qfs) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
    qenc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"blk.test"), (b":path", b"/u")], &mut qfs, Some(&mut qes));
    let (mut saw_blocked, mut saw_unblocked, mut saw_reset) = (false, false, false);
    feed_bidi(&mut sdrv, &mut str_tr, 4, &mk_frame(H3Frame::Headers { encoded_field_section: &qfs }), true, |ev, _| saw_blocked |= matches!(ev, H3Event::HeadersBlocked { stream_id: 4 })).unwrap();
    feed_uni(&mut sdrv, &mut str_tr, 6, &mk_uni(UniStreamType::QpackEncoder, &qes), false, |ev, conn| {
        if let H3Event::RequestHeaders { stream_id: 4, head, .. } = ev {
            assert_eq!(head.authority(conn.header_scratch()), Some(b"blk.test".as_slice()));
            saw_unblocked = true;
        }
    })
    .unwrap();
    assert!(saw_blocked && saw_unblocked && str_tr.uni.iter().any(|(id, _)| *id == 11));
    cdrv.reset_stream(&mut ctr, 4, H3ErrorCode::RequestCancelled).unwrap();
    assert_eq!(ctr.resets, vec![(4, H3ErrorCode::RequestCancelled)]);
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamReset { stream_id: 8, error_code: H3ErrorCode::RequestCancelled }, |ev, _| {
        saw_reset |= matches!(ev, H3Event::StreamReset { stream_id: 8, error_code: H3ErrorCode::RequestCancelled });
    })
    .unwrap();
    assert!(saw_reset);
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
        let (mut s, wire) = (H3Connection::new_established(H3Config::new().with_enable_connect_protocol(enabled)), mk_hdr_frame(&mut enc, hdrs));
        match exp {
            Ok(proto) => {
                let (H3Event::RequestHeaders { head, .. }, _) = s.feed_request_frame(0, &wire, false).unwrap() else { panic!("expected RequestHeaders") };
                let sc = s.header_scratch();
                assert_eq!((head.method(sc), head.protocol(sc), head.scheme(sc), head.path(sc)), (b"CONNECT".as_slice(), Some(proto), Some(b"https".as_slice()), Some(hdrs[4].1)));
            }
            Err(e) => assert_eq!(s.feed_request_frame(0, &wire, false).unwrap_err(), e),
        }
    }
    let (mut cdrv, mut ctr) = (H3TransportDriver::new(H3Connection::new_client_established(H3Config::new())), MockTransport::default());
    let (mut sdrv, mut str_tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_enable_connect_protocol(true))), MockTransport::default());
    err_code!(cdrv.send_request(&mut ctr, 0, ws, None, false), H3Error::InvalidPseudoHeader, H3ErrorCode::MessageError);
    err_code!(cdrv.connection_mut().encode_headers(0, ws, &mut Vec::new(), None), H3Error::InvalidPseudoHeader, H3ErrorCode::MessageError);
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    feed_uni(&mut cdrv, &mut ctr, 3, &str_tr.uni[0].1, false, |_, _| {}).unwrap();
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
    let mut enc_stream = Vec::new();
    encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(64), false, &mut enc_stream);
    encode_encoder_instruction(&QpackEncoderInstruction::InsertWithLiteralName { name: b"x-self-key".to_vec(), value: b"0123456789abcdef".to_vec() }, false, &mut enc_stream); // 32 + 10 + 16 = 58 bytes
    encode_encoder_instruction(&QpackEncoderInstruction::Duplicate(0), false, &mut enc_stream); // evicts entry 0 while duplicating it
    encode_encoder_instruction(&QpackEncoderInstruction::InsertWithNameRef { is_static: false, name_index: 0, value: b"fedcba9876543210".to_vec() }, false, &mut enc_stream);
    assert_eq!(dec.feed_encoder_stream(&enc_stream).unwrap(), enc_stream.len());
    assert_eq!(dec.dynamic_table().get_absolute(2), Some((b"x-self-key".as_slice(), b"fedcba9876543210".as_slice())));

    // 2) Blocked-stream per-stream cap (max 2) and total byte cap.
    let (mut enc, mut es, mut fs) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
    enc.encode_field_section_for_stream(0, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cap.example.com"), (b":path", b"/a")], &mut fs, Some(&mut es));
    let (mut bdec, mut sc) = (QpackDecoder::new(4096, 4).with_max_blocked_bytes(fs.len() * 2), QpackScratch::new());
    assert!(matches!(bdec.decode_field_section_or_block(0, &fs, &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { .. }));
    assert!(matches!(bdec.decode_field_section_or_block(0, &fs, &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { .. }));
    // 3rd section on same stream exceeds per-stream cap (2) and byte cap.
    err_code!(bdec.decode_field_section_or_block(0, &fs, &mut sc, 65_536), H3Error::QpackBlockedStreamLimit, H3ErrorCode::QpackDecompressionFailed);
    let mut bdec_bytes = QpackDecoder::new(4096, 4).with_max_blocked_bytes(fs.len());
    assert!(matches!(bdec_bytes.decode_field_section_or_block(0, &fs, &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { .. }));
    err_code!(bdec_bytes.decode_field_section_or_block(4, &fs, &mut sc, 65_536), H3Error::QpackBlockedStreamLimit, H3ErrorCode::QpackDecompressionFailed);

    // 3) 0-RTT anti-replay bypass via QPACK-blocked POST: rejected on unblock even after handshake reaches 1-RTT.
    let (mut zenc, mut zes, mut zfs) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
    zenc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"pay.example.com"), (b":path", b"/charge")], &mut zfs, Some(&mut zes));
    let zrtt = QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"1234", scid: b"5678", payload_len: 100, pn_len: 2 };
    let mut zconn = H3Connection::new(H3Config::new().with_qpack_blocked_streams(4));
    zconn.lifecycle_mut().on_zero_rtt_packet(&zrtt).unwrap();
    assert!(matches!(zconn.feed_request_frame(0, &mk_frame(H3Frame::Headers { encoded_field_section: &zfs }), true).unwrap().0, H3Event::HeadersBlocked { stream_id: 0 }));
    zconn.lifecycle_mut().on_handshake_alpn(b"h3").unwrap();
    let hs = QuicPacketHeader::Handshake { version: QUIC_VERSION_1, dcid: b"1234", scid: b"5678", payload_len: 64, pn_len: 2 };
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
    let mut client = H3Connection::new_client_established(H3Config::new());
    client.register_request_method(0, RequestMethod::Head);
    let head_resp = mk_hdr_frame(&mut QpackEncoder::new(0, true), &[(b":status", b"200"), (b"content-length", b"1000")]);
    assert!(matches!(client.feed_response_frame(0, &head_resp, true).unwrap().0, H3Event::Response { stream_id: 0, head, fin: true } if head.content_length == Some(1000)));
    assert_eq!(client.active_stream_count(), 0);
}

#[test]
fn p1_transport_partial_writes_concurrency_coalesced_blocked_and_streaming() {
    // 1) Partial writes (2 bytes/call) complete across uni/bidi; 0-byte stall returns BufferTooSmall; decoder stream prepends 0x03 once.
    let (mut cdrv, mut ctr) = (H3TransportDriver::new(H3Connection::new_client_established(H3Config::new())), MockTransport { max_chunk: Some(2), ..Default::default() });
    let (mut sdrv, mut str_tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_qpack_blocked_streams(4))), MockTransport { max_chunk: Some(2), ..Default::default() });
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    sdrv.set_local_qpack_decoder_stream(11);
    cdrv.send_request(&mut ctr, 0, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"part.test"), (b":path", b"/p")], Some(b"hello"), false).unwrap();
    cdrv.send_trailers(&mut ctr, 0, &[(b"x-t", b"1")]).unwrap();
    let mut zero_tr = MockTransport { max_chunk: Some(0), ..Default::default() };
    assert_eq!(cdrv.send_data(&mut zero_tr, 4, b"x", false), Err(H3Error::BufferTooSmall));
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
    let (mut lim_drv, mut lim_tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_max_concurrent_streams(1))), MockTransport::default());
    let req_wire = mk_hdr_frame(&mut QpackEncoder::new(0, true), &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.test"), (b":path", b"/")]);
    feed_bidi(&mut lim_drv, &mut lim_tr, 0, &req_wire[..2], false, |_, _| {}).unwrap();
    err_code!(feed_bidi(&mut lim_drv, &mut lim_tr, 4, &req_wire, true, |_, _| {}), H3Error::MaxConcurrentStreamsExceeded, H3ErrorCode::ExcessiveLoad);
    feed_bidi(&mut lim_drv, &mut lim_tr, 0, &req_wire[2..], true, |_, _| {}).unwrap();
    assert_eq!(lim_drv.connection().active_stream_count(), 0);
    feed_bidi(&mut lim_drv, &mut lim_tr, 4, &req_wire, true, |_, _| {}).unwrap();

    // 3) Coalesced blocked HEADERS + DATA resumes after QPACK encoder stream arrives, and decoder stream prepends 0x03 once.
    let (mut qenc, mut qes, mut qfs) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
    qenc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"coal.test"), (b":path", b"/c"), (b"content-length", b"4")], &mut qfs, Some(&mut qes));
    let mut coalesced = mk_frame(H3Frame::Headers { encoded_field_section: &qfs });
    coalesced.extend_from_slice(&mk_frame(H3Frame::Data { payload: b"body" }));
    let mut evs = Vec::new();
    feed_bidi(&mut sdrv, &mut str_tr, 4, &coalesced, true, |ev, _| evs.push(matches!(ev, H3Event::HeadersBlocked { stream_id: 4 }))).unwrap();
    assert_eq!(evs, vec![true]);
    let (mut saw_hdr, mut saw_body) = (false, Vec::new());
    feed_uni(&mut sdrv, &mut str_tr, 6, &mk_uni(UniStreamType::QpackEncoder, &qes), false, |ev, _| match ev {
        H3Event::RequestHeaders { stream_id: 4, .. } => saw_hdr = true,
        H3Event::Data { stream_id: 4, data, .. } => saw_body.extend_from_slice(data),
        _ => {}
    })
    .unwrap();
    assert!(saw_hdr && saw_body == b"body" && sdrv.connection().active_stream_count() == 0);
    let dec_bytes: Vec<u8> = str_tr.uni.iter().filter(|(id, _)| *id == 11).flat_map(|(_, b)| b.iter().copied()).collect();
    assert_eq!(dec_bytes.first(), Some(&0x03));

    // 4) Incremental DATA streaming delivers chunks without buffering the entire frame, and rejects truncated DATA at FIN.
    let (mut st_drv, mut st_tr) = (H3TransportDriver::new(srv()), MockTransport::default());
    let post_wire = mk_hdr_frame(&mut QpackEncoder::new(0, true), &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"stream.test"), (b":path", b"/up"), (b"content-length", b"9")]);
    feed_bidi(&mut st_drv, &mut st_tr, 0, &post_wire, false, |_, _| {}).unwrap();
    let data_wire = mk_frame(H3Frame::Data { payload: b"abcdefghi" }); // 2B header + 9B payload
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
    feed_bidi(&mut st_drv, &mut st_tr, 4, &post_wire, false, |_, _| {}).unwrap();
    assert_eq!(feed_bidi(&mut st_drv, &mut st_tr, 4, &data_wire[..5], true, |_, _| {}), Err(H3Error::FrameError));
}

#[test]
fn p2_parity_dynamic_qpack_priority_update_datagrams_and_quic_events() {
    // 1) Dynamic QPACK encoding wiring + per-header IndexingMode over H3TransportDriver.
    let (mut cdrv, mut ctr) = (H3TransportDriver::new(H3Connection::new_client_established(H3Config::new().with_qpack_max_table_capacity(4096).with_enable_h3_datagram(true))), MockTransport::default());
    let (mut sdrv, mut str_tr) =
        (H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4).with_enable_h3_datagram(true))), MockTransport::default());
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    feed_uni(&mut sdrv, &mut str_tr, 2, &ctr.uni[0].1, false, |_, _| {}).unwrap();
    feed_uni(&mut cdrv, &mut ctr, 3, &str_tr.uni[0].1, false, |_, _| {}).unwrap();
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
    for (id, data) in &enc_chunks {
        feed_uni(&mut sdrv, &mut str_tr, *id, data, false, |_, _| {}).unwrap();
    }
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
    let bad_prio = mk_frame(H3Frame::PriorityUpdateRequest { element_id: 1, priority_field_value: b"u=1" });
    err_code!(sdrv.connection_mut().feed_control_frame(&bad_prio), H3Error::IdError, H3ErrorCode::IdError);
    err_code!(sdrv.connection_mut().feed_request_frame(0, &mk_frame(H3Frame::PriorityUpdateRequest { element_id: 0, priority_field_value: b"u=1" }), false), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);

    // 3) RFC 9297 HTTP/3 Datagrams (SETTINGS_H3_DATAGRAM 0x33 + quarter-stream-id codec + driver).
    assert_eq!(encode_h3_settings(&[H3Setting { id: H3SettingId::H3Datagram, value: 2 }], &mut Vec::new()), Err(H3Error::SettingsError));
    err_code!(srv().feed_control_frame(&mk_frame(H3Frame::Settings { payload: &[0x33, 0x02] })), H3Error::SettingsError, H3ErrorCode::SettingsError);
    let mut dgram = Vec::new();
    encode_h3_datagram(8, b"ping", &mut dgram).unwrap();
    assert_eq!(decode_h3_datagram(&dgram).unwrap(), (8, b"ping".as_slice()));
    assert_eq!(encode_h3_datagram(2, b"x", &mut Vec::new()), Err(H3Error::IdError));
    cdrv.send_datagram(&mut ctr, 0, b"hello-dg").unwrap();
    let mut got_dg = None;
    sdrv.process_event(&mut str_tr, TransportEvent::Datagram { data: &ctr.datagrams[0] }, |ev, _| {
        if let H3Event::Datagram { stream_id, payload } = ev {
            got_dg = Some((stream_id, payload.to_vec()));
        }
    })
    .unwrap();
    assert_eq!(got_dg, Some((0, b"hello-dg".to_vec())));
    let (mut nodg_drv, mut nodg_tr) = (H3TransportDriver::new(srv()), MockTransport::default());
    assert_eq!(nodg_drv.send_datagram(&mut nodg_tr, 0, b"x"), Err(H3Error::SettingsError));

    // 4) QUIC lifecycle events on TransportEvent.
    let (mut ldrv, mut ltr) = (H3TransportDriver::new(H3Connection::new(H3Config::new())), MockTransport::default());
    let zrtt = QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"1234", scid: b"5678", payload_len: 32, pn_len: 2 };
    ldrv.process_event(&mut ltr, TransportEvent::ZeroRttPacket { header: zrtt }, |_, _| {}).unwrap();
    ldrv.process_event(&mut ltr, TransportEvent::HandshakeAlpn { alpn: b"h3" }, |_, _| {}).unwrap();
    assert!(!ldrv.connection().lifecycle().address_validated());
    ldrv.process_event(&mut ltr, TransportEvent::AddressValidated, |_, _| {}).unwrap();
    assert!(ldrv.connection().lifecycle().address_validated());
    ldrv.process_event(&mut ltr, TransportEvent::HandshakeConfirmed, |_, _| {}).unwrap();
    assert!(ldrv.connection().lifecycle().handshake_confirmed());
    ldrv.process_event(&mut ltr, TransportEvent::ConnectionClose { frame: ConnectionCloseFrame::Application { error_code: 0x100, reason: b"bye" } }, |_, _| {}).unwrap();
    assert!(ldrv.connection().lifecycle().is_closed());
    let mut ldrv2 = H3TransportDriver::new(srv());
    ldrv2.process_event(&mut ltr, TransportEvent::StatelessReset, |_, _| {}).unwrap();
    assert!(ldrv2.connection().lifecycle().is_closed());
}

#[test]
fn wave12b_bytesink_slicesink_zero_alloc_and_overflow() {
    use marbhttp_h3::frame::{encode_h3_datagram, encode_h3_settings, H3Priority};
    use marbhttp_h3::quic::{encode_connection_close, ConnectionCloseFrame, QuicPacketHeader};
    use marbhttp_h3::varint::encode_varint_vec;
    use marbhttp_h3::SliceSink;

    // 1) VarInt ByteSink parity & overflow rollback
    let mut vec_out = Vec::new();
    encode_varint_vec(1_000_000, &mut vec_out).unwrap();
    let mut stack = [0u8; 8];
    let mut sink = SliceSink::new(&mut stack);
    assert_eq!(encode_varint_vec(1_000_000, &mut sink).unwrap(), 4);
    assert_eq!(sink.as_slice(), vec_out.as_slice());
    let mut tiny = [0u8; 2];
    assert_eq!(encode_varint_vec(1_000_000, &mut SliceSink::new(&mut tiny)), Err(H3Error::BufferTooSmall));

    // 2) encode_h3_settings zero-alloc SliceSink parity & overflow
    let settings = [
        H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 },
        H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 16_384 },
        H3Setting { id: H3SettingId::QpackBlockedStreams, value: 8 },
        H3Setting { id: H3SettingId::EnableConnectProtocol, value: 1 },
    ];
    let mut sv = Vec::new();
    let n = encode_h3_settings(&settings, &mut sv).unwrap();
    let mut sbuf = [0u8; 64];
    let mut ssink = SliceSink::new(&mut sbuf);
    assert_eq!(encode_h3_settings(&settings, &mut ssink).unwrap(), n);
    assert_eq!(ssink.as_slice(), sv.as_slice());
    let mut small = [0u8; 4];
    let mut small_sink = SliceSink::new(&mut small);
    assert_eq!(encode_h3_settings(&settings, &mut small_sink), Err(H3Error::BufferTooSmall));
    assert!(small_sink.as_slice().is_empty());

    // 3) H3 frame, datagram, QUIC packet headers, CONNECTION_CLOSE, H3Priority
    let frame = H3Frame::Data { payload: b"hello-h3" };
    let (mut fv, mut fbuf) = (Vec::new(), [0u8; 32]);
    encode_h3_frame(&frame, &mut fv).unwrap();
    let mut fsink = SliceSink::new(&mut fbuf);
    encode_h3_frame(&frame, &mut fsink).unwrap();
    assert_eq!(fsink.as_slice(), fv.as_slice());
    assert_eq!(encode_h3_frame(&frame, &mut SliceSink::new(&mut [0u8; 3])), Err(H3Error::BufferTooSmall));

    let (mut dv, mut dbuf) = (Vec::new(), [0u8; 32]);
    encode_h3_datagram(8, b"dg", &mut dv).unwrap();
    let mut dsink = SliceSink::new(&mut dbuf);
    encode_h3_datagram(8, b"dg", &mut dsink).unwrap();
    assert_eq!(dsink.as_slice(), dv.as_slice());
    assert_eq!(encode_h3_datagram(8, b"dg", &mut SliceSink::new(&mut [0u8; 2])), Err(H3Error::BufferTooSmall));

    let hdr = QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: b"12345678", scid: b"abcd", token: b"tok", payload_len: 1200, pn_len: 2 };
    let (mut qv, mut qbuf) = (Vec::new(), [0u8; 64]);
    encode_quic_packet_header(&hdr, &mut qv).unwrap();
    let mut qsink = SliceSink::new(&mut qbuf);
    encode_quic_packet_header(&hdr, &mut qsink).unwrap();
    assert_eq!(qsink.as_slice(), qv.as_slice());
    assert_eq!(encode_quic_packet_header(&hdr, &mut SliceSink::new(&mut [0u8; 8])), Err(H3Error::BufferTooSmall));

    let cc = ConnectionCloseFrame::Application { error_code: 0x0100, reason: b"shutdown" };
    let (mut cv, mut cbuf) = (Vec::new(), [0u8; 32]);
    encode_connection_close(&cc, &mut cv).unwrap();
    let mut csink = SliceSink::new(&mut cbuf);
    encode_connection_close(&cc, &mut csink).unwrap();
    assert_eq!(csink.as_slice(), cv.as_slice());
    assert_eq!(encode_connection_close(&cc, &mut SliceSink::new(&mut [0u8; 3])), Err(H3Error::BufferTooSmall));

    let prio = H3Priority::new(1, true);
    let (mut pv, mut pbuf) = (Vec::new(), [0u8; 16]);
    prio.encode(&mut pv).unwrap();
    let mut psink = SliceSink::new(&mut pbuf);
    prio.encode(&mut psink).unwrap();
    assert_eq!(psink.as_slice(), pv.as_slice());
    assert_eq!(prio.encode(&mut SliceSink::new(&mut [0u8; 2])), Err(H3Error::BufferTooSmall));

    let conn = srv();
    let (mut ctrl_v, mut ctrl_buf) = (Vec::new(), [0u8; 64]);
    conn.encode_local_control_stream(&mut ctrl_v).unwrap();
    let mut ctrl_sink = SliceSink::new(&mut ctrl_buf);
    conn.encode_local_control_stream(&mut ctrl_sink).unwrap();
    assert_eq!(ctrl_sink.as_slice(), ctrl_v.as_slice());
}

#[test]
fn wave12b_cwe436_blocked_stream_no_duplicate_request_headers() {
    // 1) QpackDecoder strict per-stream FIFO: blocked RIC=1 followed by RIC=0 on same stream stays blocked in FIFO order.
    let mut enc = QpackEncoder::new(4096, true);
    let (mut enc_stream, mut blk1, mut blk2) = (Vec::new(), Vec::new(), Vec::new());
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cwe436.example"), (b":path", b"/a")], &mut blk1, Some(&mut enc_stream));
    let mut static_enc = QpackEncoder::new(0, true);
    static_enc.encode_field_section(&[(b"x-trailer", b"done")], &mut blk2, None);

    let mut dec = QpackDecoder::new(4096, 4);
    let mut sc = QpackScratch::new();
    assert!(matches!(dec.decode_field_section_or_block(0, &blk1, &mut sc, 16_384).unwrap(), QpackDecodeStatus::Blocked { required_insert_count } if required_insert_count > 0));
    assert_eq!(dec.blocked_stream_count(), 1);
    // Second section on stream 0 has RIC=0, but MUST remain blocked behind blk1 to preserve FIFO!
    assert!(matches!(dec.decode_field_section_or_block(0, &blk2, &mut sc, 16_384).unwrap(), QpackDecodeStatus::Blocked { .. }));
    assert_eq!(dec.blocked_stream_count(), 1);
    assert!(!dec.has_unblocked());

    dec.feed_encoder_stream(&enc_stream).unwrap();
    assert!(dec.has_unblocked());
    let (sid1, ric1) = dec.pop_unblocked(&mut sc).unwrap().unwrap();
    assert_eq!(sid1, 0);
    assert!(ric1 > 0);
    assert_eq!(sc.get(0), Some((b":method".as_slice(), b"GET".as_slice())));
    let (sid2, ric2) = dec.pop_unblocked(&mut sc).unwrap().unwrap();
    assert_eq!((sid2, ric2), (0, 0));
    assert_eq!(sc.get(0), Some((b"x-trailer".as_slice(), b"done".as_slice())));
    assert_eq!(dec.blocked_stream_count(), 0);

    // 2) H3Connection end-to-end CWE-436 guard: blocked initial HEADERS + second HEADERS on same stream
    // never emits two RequestHeaders; third HEADERS or HEADERS after FIN is rejected.
    let mut conn = H3Connection::new_established(H3Config::new().with_qpack_blocked_streams(4));
    let f1 = mk_frame(H3Frame::Headers { encoded_field_section: &blk1 });
    let f2 = mk_frame(H3Frame::Headers { encoded_field_section: &blk2 });
    let (ev1, _) = conn.feed_request_frame(0, &f1, false).unwrap();
    assert!(matches!(ev1, H3Event::HeadersBlocked { stream_id: 0 }));
    // Second HEADERS while blocked is queued as trailers (not duplicate RequestHeaders).
    let (ev2, _) = conn.feed_request_frame(0, &f2, true).unwrap();
    assert!(matches!(ev2, H3Event::HeadersBlocked { stream_id: 0 }));
    // Third HEADERS after queued FIN must fail with FrameUnexpected.
    err_code!(conn.feed_request_frame(0, &f2, true), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);

    conn.feed_qpack_encoder_stream(&enc_stream).unwrap();
    let mut req_count = 0usize;
    let mut tr_count = 0usize;
    while let Some(res) = conn.poll_unblocked() {
        match res.unwrap() {
            H3Event::RequestHeaders { stream_id: 0, .. } => req_count += 1,
            H3Event::Trailers { stream_id: 0 } => tr_count += 1,
            other => panic!("unexpected unblocked event: {other:?}"),
        }
    }
    assert_eq!((req_count, tr_count), (1, 1));
    assert_eq!(conn.active_stream_count(), 0);
}

#[test]
fn wave12b_qpack_bounded_stream_tracking_and_krc_gating() {
    // 1) Bounded stream_refs tracking prevents unbounded memory growth when peer never sends SectionAck.
    let mut enc = QpackEncoder::new(4096, true);
    enc.set_max_tracked_sections(4);
    let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"bound.example"), (b":path", b"/resource")];
    let mut enc_out = Vec::new();
    for i in 0..50u64 {
        let mut fs = Vec::new();
        enc.encode_field_section_for_stream(i * 4, hdrs, &mut fs, Some(&mut enc_out));
        if i >= 4 {
            // Once tracking cap (4) is reached, encoder falls back to RIC=0 (first two bytes 0x00, 0x00).
            assert_eq!(&fs[..2], &[0x00, 0x00]);
        }
        assert!(enc.unacked_section_count() <= 4);
    }
    assert_eq!(enc.unacked_section_count(), 4);
    // Acknowledge one stream and cancel another -> frees 2 tracking slots.
    enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(0)).unwrap();
    enc.apply_decoder_instruction(QpackDecoderInstruction::StreamCancellation(4)).unwrap();
    assert_eq!(enc.unacked_section_count(), 2);
    let mut fs_resumed = Vec::new();
    enc.encode_field_section_for_stream(400, hdrs, &mut fs_resumed, None);
    assert_ne!(&fs_resumed[..2], &[0x00, 0x00]);
    assert_eq!(enc.unacked_section_count(), 3);

    // 2) RFC 9204 §2.1.2 KRC gating when max_blocked_streams == 0:
    // Encoder inserts into dynamic table but NEVER emits RIC > 0 until InsertCountIncrement advances KRC.
    let mut krc_enc = QpackEncoder::new(4096, true);
    krc_enc.set_max_blocked_streams(0);
    let (mut krc_inst, mut fs_before_krc) = (Vec::new(), Vec::new());
    krc_enc.encode_field_section_for_stream(0, hdrs, &mut fs_before_krc, Some(&mut krc_inst));
    assert!(!krc_inst.is_empty(), "encoder should still populate dynamic table");
    assert_eq!(&fs_before_krc[..2], &[0x00, 0x00], "must not reference unacked dynamic entries when max_blocked_streams == 0");
    assert_eq!(krc_enc.potentially_blocked_stream_count(), 0);

    // Decoder processes encoder stream (without blocking!) and acknowledges inserts via InsertCountIncrement.
    let mut dec = QpackDecoder::new(4096, 0);
    let mut sc = QpackScratch::new();
    assert_eq!(dec.decode_field_section(&fs_before_krc, &mut sc, 16_384).unwrap(), 0);
    dec.feed_encoder_stream(&krc_inst).unwrap();
    let inserted = dec.dynamic_table().insert_count();
    assert!(inserted > 0);
    krc_enc.apply_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(inserted)).unwrap();
    assert_eq!(krc_enc.known_received_count(), inserted);

    // Now that KRC >= inserted, encoder references dynamic entries with RIC > 0 without blocking!
    let mut fs_after_krc = Vec::new();
    krc_enc.encode_field_section_for_stream(4, hdrs, &mut fs_after_krc, None);
    assert_ne!(&fs_after_krc[..2], &[0x00, 0x00]);
    let ric = dec.decode_field_section(&fs_after_krc, &mut sc, 16_384).unwrap();
    assert!(ric > 0 && ric <= inserted);
    assert_eq!(krc_enc.potentially_blocked_stream_count(), 0);

    // 3) max_blocked_streams == 1: stream 0 may block, stream 4 must stay RIC=0 until SectionAck(0).
    let mut b1_enc = QpackEncoder::new(4096, true);
    b1_enc.set_max_blocked_streams(1);
    let (mut b1_inst, mut b1_s0, mut b1_s4) = (Vec::new(), Vec::new(), Vec::new());
    b1_enc.encode_field_section_for_stream(0, hdrs, &mut b1_s0, Some(&mut b1_inst));
    assert_ne!(&b1_s0[..2], &[0x00, 0x00]);
    assert_eq!(b1_enc.potentially_blocked_stream_count(), 1);
    b1_enc.encode_field_section_for_stream(4, hdrs, &mut b1_s4, None);
    assert_eq!(&b1_s4[..2], &[0x00, 0x00], "second stream must not exceed max_blocked_streams == 1");
    b1_enc.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(0)).unwrap();
    assert_eq!(b1_enc.potentially_blocked_stream_count(), 0);
    let mut b1_s8 = Vec::new();
    b1_enc.encode_field_section_for_stream(8, hdrs, &mut b1_s8, None);
    assert_ne!(&b1_s8[..2], &[0x00, 0x00]);
}

#[test]
fn wave12b_transport_backpressure_queues_and_flush_pending() {
    let mut cdrv = H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_role(H3Role::Client).with_qpack_max_table_capacity(4096)));
    cdrv.set_local_control_stream(2);
    cdrv.set_local_qpack_encoder_stream(6);
    cdrv.set_local_qpack_decoder_stream(10);

    // Allow only 3 bytes -> control SETTINGS partially writes and queues the rest!
    let mut tr = MockTransport { budget: Some(3), ..Default::default() };
    cdrv.open_local_control_stream(&mut tr, 2).unwrap();
    assert!(cdrv.has_pending_writes());

    // Queue a GOAWAY while control stream is still stalled -> must append in order!
    cdrv.send_goaway(&mut tr, 0).unwrap();
    assert!(cdrv.has_pending_writes());

    // Now allow 5 bytes on bidi stream 0 -> partial write + queue remainder + FIN, then queue DATA!
    tr.budget = Some(5);
    cdrv.send_request(&mut tr, 0, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"bp.example"), (b":path", b"/upload")], Some(b"body-part-1"), false).unwrap();
    assert!(cdrv.has_pending_writes());
    cdrv.send_data(&mut tr, 0, b"-part-2", true).unwrap();
    assert!(cdrv.has_pending_writes());

    // Unblock transport incrementally (7 bytes at a time) until completely flushed.
    while cdrv.has_pending_writes() {
        tr.budget = Some(7);
        cdrv.flush_pending(&mut tr).unwrap();
    }
    assert!(!cdrv.has_pending_writes());

    // Verify the reassembled wire streams decode cleanly on a fresh server H3TransportDriver!
    let mut sdrv = H3TransportDriver::new(srv());
    let mut str_tr = MockTransport::default();
    let (mut saw_settings, mut saw_goaway) = (false, false);
    feed_uni(&mut sdrv, &mut str_tr, 2, &tr.uni_bytes(2), false, |ev, _| match ev {
        H3Event::Settings(_) => saw_settings = true,
        H3Event::GoAway { id: 0 } => saw_goaway = true,
        _ => {}
    })
    .unwrap();
    assert!(saw_settings && saw_goaway);

    let (bidi_bytes, bidi_fin) = tr.bidi_bytes(0);
    assert!(bidi_fin);
    let (mut got_req, mut got_body) = (false, Vec::new());
    feed_bidi(&mut sdrv, &mut str_tr, 0, &bidi_bytes, true, |ev, _| match ev {
        H3Event::RequestHeaders { .. } => got_req = true,
        H3Event::Data { data, .. } => got_body.extend_from_slice(data),
        _ => {}
    })
    .unwrap();
    assert!(got_req);
    assert_eq!(got_body, b"body-part-1-part-2");
}

#[test]
fn wave12b_connect_tunnels_zero_rtt_graceful_goaway_roles_stop_sending_and_rfc9218() {
    use marbhttp_h3::frame::H3Priority;
    use marbhttp_h3::{EncryptionLevel, MAX_CLIENT_BIDI_STREAM_ID};

    // 1) Client & server plain CONNECT + Extended CONNECT bidirectional DATA tunnels after 200 OK.
    let mut cconn = H3Connection::new_established(H3Config::new().with_role(H3Role::Client).with_enable_connect_protocol(true));
    let mut sconn = H3Connection::new_established(H3Config::new().with_enable_connect_protocol(true));
    let (mut c_ctrl, mut s_ctrl) = (Vec::new(), Vec::new());
    cconn.encode_local_control_stream(&mut c_ctrl).unwrap();
    sconn.encode_local_control_stream(&mut s_ctrl).unwrap();
    let (_, n_c) = sconn.open_uni_stream(2, &c_ctrl).unwrap();
    sconn.feed_control_frame(&c_ctrl[n_c..]).unwrap();
    let (_, n_s) = cconn.open_uni_stream(3, &s_ctrl).unwrap();
    cconn.feed_control_frame(&s_ctrl[n_s..]).unwrap();

    // Plain CONNECT on stream 0
    let mut req_wire = Vec::new();
    cconn.encode_headers(0, &[(b":method", b"CONNECT"), (b":authority", b"proxy.example:443")], &mut req_wire, None).unwrap();
    let (ev, _) = sconn.feed_request_frame(0, &req_wire, false).unwrap();
    assert!(matches!(ev, H3Event::RequestHeaders { stream_id: 0, .. }));
    let mut resp_wire = Vec::new();
    sconn.encode_headers(0, &[(b":status", b"200")], &mut resp_wire, None).unwrap();
    let (rev, _) = cconn.feed_response_frame(0, &resp_wire, false).unwrap();
    assert!(matches!(rev, H3Event::Response { stream_id: 0, head, fin: false } if head.status == 200));
    // Tunnel DATA flows in both directions after 200 OK!
    let mut tun_c2s = Vec::new();
    cconn.encode_data(b"client-tunnel", &mut tun_c2s).unwrap();
    assert!(matches!(sconn.feed_request_frame(0, &tun_c2s, true).unwrap().0, H3Event::Data { stream_id: 0, data: b"client-tunnel", fin: true }));
    let mut tun_s2c = Vec::new();
    sconn.encode_data(b"server-tunnel", &mut tun_s2c).unwrap();
    assert!(matches!(cconn.feed_response_frame(0, &tun_s2c, true).unwrap().0, H3Event::Data { stream_id: 0, data: b"server-tunnel", fin: true }));

    // 2) 0-RTT reception during QuicState::Handshake (safe GET accepted, unsafe POST rejected).
    let mut zconn = H3Connection::new(H3Config::new().with_zero_rtt_policy(ZeroRttPolicy::RejectNonIdempotent));
    let zrtt = QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"1234", scid: b"5678", payload_len: 32, pn_len: 2 };
    zconn.lifecycle_mut().on_zero_rtt_packet(&zrtt).unwrap();
    zconn.lifecycle_mut().on_handshake_alpn(b"h3").unwrap();
    assert_eq!(zconn.lifecycle().app_data_level(), Some(EncryptionLevel::ZeroRtt));
    let mut enc = QpackEncoder::new(0, true);
    let get_wire = mk_hdr_frame(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"z.example"), (b":path", b"/early")]);
    assert!(matches!(zconn.feed_request_frame(0, &get_wire, true).unwrap().0, H3Event::RequestHeaders { stream_id: 0, .. }));
    let post_wire = mk_hdr_frame(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"z.example"), (b":path", b"/mutate")]);
    assert_eq!(zconn.feed_request_frame(4, &post_wire, true), Err(H3Error::ZeroRttReplayRejected));

    // 3) Two-phase graceful GOAWAY shutdown & max_received_stream_id tracking.
    let mut gconn = srv();
    gconn.feed_request_frame(0, &get_wire, true).unwrap();
    gconn.feed_request_frame(8, &get_wire, true).unwrap();
    assert_eq!(gconn.max_received_stream_id(), Some(8));
    assert_eq!(gconn.next_goaway_stream_id(), 12);
    let mut g1 = Vec::new();
    gconn.encode_graceful_goaway_initial(&mut g1).unwrap();
    assert_eq!(parse_h3_frame(&g1, 1024).unwrap().0, H3Frame::GoAway { id: MAX_CLIENT_BIDI_STREAM_ID });
    let mut g2 = Vec::new();
    gconn.encode_graceful_goaway_final(&mut g2).unwrap();
    assert_eq!(parse_h3_frame(&g2, 1024).unwrap().0, H3Frame::GoAway { id: 12 });
    err_code!(gconn.feed_request_frame(12, &get_wire, true), H3Error::RequestRejected, H3ErrorCode::RequestRejected);

    // 4) Role validation & STOP_SENDING uni stream cleanup.
    let mut c_role = H3Connection::new_established(H3Config::new().with_role(H3Role::Client));
    c_role.feed_control_frame(&mk_settings(&[])).unwrap();
    err_code!(c_role.feed_control_frame(&mk_frame(H3Frame::MaxPushId { push_id: 4 })), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
    err_code!(c_role.feed_control_frame(&mk_frame(H3Frame::PriorityUpdateRequest { element_id: 0, priority_field_value: b"u=1" })), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
    let mut s_role = srv();
    let push_uni = mk_uni(UniStreamType::Push, b"");
    err_code!(s_role.open_uni_stream(10, &push_uni), H3Error::StreamCreationError, H3ErrorCode::StreamCreationError);
    let (mut sdrv, mut str_tr) = (H3TransportDriver::new(srv()), MockTransport::default());
    assert_eq!(sdrv.send_request(&mut str_tr, 0, &[(b":method", b"GET")], None, true), Err(H3Error::FrameUnexpected));
    let (mut cdrv, mut ctr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_role(H3Role::Client))), MockTransport::default());
    assert_eq!(cdrv.send_response(&mut ctr, 0, &[(b":status", b"200")], None, true), Err(H3Error::FrameUnexpected));

    let mut udrv = H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_max_uni_streams(2)));
    let mut utr = MockTransport::default();
    udrv.process_event(&mut utr, TransportEvent::UniStreamData { stream_id: 10, data: &[0x21], fin: false }, |_, _| {}).unwrap();
    udrv.process_event(&mut utr, TransportEvent::UniStreamData { stream_id: 14, data: &[0x21], fin: false }, |_, _| {}).unwrap();
    assert_eq!(udrv.tracked_uni_stream_count(), 2);
    assert_eq!(udrv.process_event(&mut utr, TransportEvent::UniStreamData { stream_id: 18, data: &[0x21], fin: false }, |_, _| {}), Err(H3Error::MaxConcurrentStreamsExceeded));
    udrv.stop_sending_uni_stream(&mut utr, 10, H3ErrorCode::NoError).unwrap();
    assert_eq!(utr.stopped, vec![(18, H3ErrorCode::NoError), (10, H3ErrorCode::NoError)]);
    assert_eq!(udrv.tracked_uni_stream_count(), 1);
    udrv.process_event(&mut utr, TransportEvent::UniStreamData { stream_id: 18, data: &[0x21], fin: false }, |_, _| {}).unwrap();
    assert_eq!(udrv.tracked_uni_stream_count(), 2);

    // 5) Complete RFC 9218 H3Priority parsing, encoding, request header extraction, and PRIORITY_UPDATE override.
    assert_eq!(H3Priority::parse(b""), Some(H3Priority::DEFAULT));
    assert_eq!(H3Priority::parse(b"u=1, i"), Some(H3Priority::new(1, true)));
    assert_eq!(H3Priority::parse(b"u=6, i=?0, foo=bar"), Some(H3Priority::new(6, false)));
    assert_eq!(H3Priority::parse(b"i=?1, u=0"), Some(H3Priority::new(0, true)));
    assert_eq!(H3Priority::parse(b"u=9"), Some(H3Priority::DEFAULT));
    assert_eq!(H3Priority::new(8, false).urgency, 7);

    let mut pconn = srv();
    pconn.feed_control_frame(&mk_settings(&[])).unwrap();
    let prio_req = mk_hdr_frame(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"prio.example"), (b":path", b"/asset"), (b"priority", b"u=2, i")]);
    pconn.feed_request_frame(0, &prio_req, false).unwrap();
    assert_eq!(pconn.stream_priority(0), H3Priority::new(2, true));
    // PRIORITY_UPDATE overrides the request's Priority header.
    pconn.feed_control_frame(&mk_frame(H3Frame::PriorityUpdateRequest { element_id: 0, priority_field_value: b"u=0, i=?0" })).unwrap();
    assert_eq!(pconn.stream_priority(0), H3Priority::new(0, false));
    // Request FIN preserves stored priority for response scheduling until explicitly cleared or reset.
    pconn.finish_request_stream(0).unwrap();
    assert_eq!(pconn.stream_priority(0), H3Priority::new(0, false));
    pconn.clear_stream_priority(0);
    assert_eq!(pconn.stream_priority(0), H3Priority::DEFAULT);
}

#[test]
fn qpack_rfc9204_zero_init_capacity_post_base_duplicate_ici_and_empty_decoder_checks() {
    // 1) RFC 9204 §3.2.3: Decoder starts at active capacity 0 until SetDynamicTableCapacity.
    let (mut dec, mut sc) = (QpackDecoder::new(4096, 4), QpackScratch::new());
    assert_eq!(dec.dynamic_table().capacity(), 0);
    assert_eq!(dec.dynamic_table().max_capacity(), 4096);
    let mut raw_insert = Vec::new();
    encode_encoder_instruction(&QpackEncoderInstruction::InsertWithLiteralName { name: b"x-early".to_vec(), value: b"1".to_vec() }, false, &mut raw_insert);
    err_code!(dec.feed_encoder_stream(&raw_insert), H3Error::QpackEncoderStreamError, H3ErrorCode::QpackEncoderStreamError);
    let mut set_cap = Vec::new();
    encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(4096), false, &mut set_cap);
    dec.feed_encoder_stream(&set_cap).unwrap();
    assert_eq!(dec.dynamic_table().capacity(), 4096);
    dec.feed_encoder_stream(&raw_insert).unwrap();
    assert_eq!(dec.dynamic_table().insert_count(), 1);

    // 2) QpackEncoder::duplicate (RFC 9204 §4.3.4) & InsertCountIncrement (RFC 9204 §4.4.3).
    let (mut enc, mut enc_stream, mut fs) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
    enc.encode_field_section_for_stream(0, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"dup.example"), (b":path", b"/a")], &mut fs, Some(&mut enc_stream));
    let dup_abs = enc.duplicate(0, &mut enc_stream).unwrap();
    assert_eq!(dup_abs, enc.dynamic_table().insert_count() - 1);
    err_code!(enc.duplicate(999, &mut enc_stream), H3Error::QpackEncoderStreamError, H3ErrorCode::QpackEncoderStreamError);

    let mut dec2 = QpackDecoder::new(4096, 4);
    assert_eq!(dec2.feed_encoder_stream(&enc_stream).unwrap(), enc_stream.len());
    assert_eq!(dec2.dynamic_table().insert_count(), enc.dynamic_table().insert_count());
    let mut dec_stream = Vec::new();
    let inc = dec2.emit_insert_count_increment(&mut dec_stream);
    assert_eq!(inc, dec2.dynamic_table().insert_count());
    assert_eq!(dec2.emit_insert_count_increment(&mut dec_stream), 0);
    enc.feed_decoder_stream(&dec_stream).unwrap();
    assert_eq!(enc.known_received_count(), inc);

    // 3) RFC 9204 §3.2.2: Shrinking capacity MUST NOT evict currently referenced entries.
    let orig_cap = enc.dynamic_table().capacity();
    enc.set_max_table_capacity(32, None);
    assert_eq!(enc.dynamic_table().capacity(), orig_cap);
    // After SectionAck releases stream 0 refs, shrinking succeeds.
    let mut ack = Vec::new();
    encode_decoder_instruction(QpackDecoderInstruction::SectionAck(0), &mut ack);
    enc.feed_decoder_stream(&ack).unwrap();
    enc.set_max_table_capacity(32, None);
    assert_eq!(enc.dynamic_table().capacity(), 32);

    // 4) Post-base indexed (0001xxxx) and post-base literal-with-name-ref (0000Nxxx) decoding.
    // dec2 has insert_count >= 3; craft a field section with ric = 3 (encoded = 4), sign = 1, delta_base = 2 => base = 3 - 2 - 1 = 0.
    // Post-base indexed 0 => abs = 0 (":authority": "dup.example"), post-base name-ref 1 => name from abs = 1 (":path") + literal "/post".
    let mut pb_block = vec![0x04, 0x82, 0x10, 0x01, 0x05];
    pb_block.extend_from_slice(b"/post");
    let ric = dec2.decode_field_section(&pb_block, &mut sc, 65_536).unwrap();
    assert_eq!(ric, 3);
    assert_eq!(sc.len(), 2);
    assert_eq!(sc.get(0), Some((b":authority".as_slice(), b"dup.example".as_slice())));
    assert_eq!(sc.get(1), Some((b":path".as_slice(), b"/post".as_slice())));

    // 5) Empty-table decoder stream semantic checks on H3Connection (RFC 9204 §4.4).
    let mut c = srv();
    let (mut bad_ack, mut bad_ici, mut ok_cancel) = (Vec::new(), Vec::new(), Vec::new());
    encode_decoder_instruction(QpackDecoderInstruction::SectionAck(0), &mut bad_ack);
    encode_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(1), &mut bad_ici);
    encode_decoder_instruction(QpackDecoderInstruction::StreamCancellation(0), &mut ok_cancel);
    err_code!(c.feed_qpack_decoder_stream(&bad_ack), H3Error::QpackDecoderStreamError, H3ErrorCode::QpackDecoderStreamError);
    err_code!(c.feed_qpack_decoder_stream(&bad_ici), H3Error::QpackDecoderStreamError, H3ErrorCode::QpackDecoderStreamError);
    assert_eq!(c.feed_qpack_decoder_stream(&ok_cancel).unwrap(), ok_cancel.len());

    // 6) H3Connection::emit_qpack_insert_count_increment round-trip.
    c.feed_qpack_encoder_stream(&enc_stream).unwrap();
    assert_eq!(c.emit_qpack_insert_count_increment(), dec2.dynamic_table().insert_count());
    assert!(!c.take_decoder_stream_bytes().is_empty());
    assert_eq!(c.emit_qpack_insert_count_increment(), 0);
}

#[test]
fn quic_rfc9000_reserved_bits_retry_token_max_push_id_and_error_scope() {
    // 1) Zero-length Retry token rejected on both encode and decode (RFC 9000 §17.2.5).
    let empty_retry = QuicPacketHeader::Retry { version: QUIC_VERSION_1, dcid: b"\x01\x02", scid: b"\x03\x04", retry_token: b"", integrity_tag: [0xaa; 16] };
    assert_eq!(encode_quic_packet_header(&empty_retry, &mut Vec::new()), Err(H3Error::InvalidQuicPacket));
    let mut raw_empty_retry = vec![0xf0];
    raw_empty_retry.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    raw_empty_retry.extend_from_slice(&[2, 1, 2, 2, 3, 4]);
    raw_empty_retry.extend_from_slice(&[0xaa; 16]);
    assert_eq!(parse_quic_packet_header(&raw_empty_retry, 2), Err(H3Error::InvalidQuicPacket));

    // 2) Non-zero reserved bits rejected on Long (0x0c) and Short (0x18) headers (RFC 9000 §17.2/§17.3).
    let mut init_wire = Vec::new();
    encode_quic_packet_header(&QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: b"\x01\x02", scid: b"\x03\x04", token: b"", payload_len: 10, pn_len: 2 }, &mut init_wire).unwrap();
    for bad_bits in [0x04u8, 0x08, 0x0c] {
        let mut mutated = init_wire.clone();
        mutated[0] |= bad_bits;
        assert_eq!(parse_quic_packet_header(&mutated, 2), Err(H3Error::InvalidQuicPacket));
    }
    let mut short_wire = Vec::new();
    encode_quic_packet_header(&QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: false, pn_len: 2, dcid: b"\x01\x02" }, &mut short_wire).unwrap();
    for bad_bits in [0x08u8, 0x10, 0x18] {
        let mut mutated = short_wire.clone();
        mutated[0] |= bad_bits;
        assert_eq!(parse_quic_packet_header(&mutated, 2), Err(H3Error::InvalidQuicPacket));
    }

    // 3) Decreasing MAX_PUSH_ID rejected with H3_ID_ERROR (RFC 9114 §7.2.7); equal/increasing accepted.
    let mut s = srv();
    s.feed_control_frame(&mk_settings(&[])).unwrap();
    assert_eq!(s.feed_control_frame(&mk_frame(H3Frame::MaxPushId { push_id: 10 })).unwrap().0, H3Event::MaxPushId { push_id: 10 });
    assert_eq!(s.feed_control_frame(&mk_frame(H3Frame::MaxPushId { push_id: 10 })).unwrap().0, H3Event::MaxPushId { push_id: 10 });
    assert_eq!(s.feed_control_frame(&mk_frame(H3Frame::MaxPushId { push_id: 12 })).unwrap().0, H3Event::MaxPushId { push_id: 12 });
    err_code!(s.feed_control_frame(&mk_frame(H3Frame::MaxPushId { push_id: 11 })), H3Error::IdError, H3ErrorCode::IdError);

    // 4) Outbound encode_h3_settings rejects reserved HTTP/2 IDs (0x02..=0x05) and invalid boolean values.
    for id in 0x02..=0x05u64 {
        assert_eq!(encode_h3_settings(&[H3Setting { id: H3SettingId::Unknown(id), value: 0 }], &mut Vec::new()), Err(H3Error::SettingsError));
    }
    assert_eq!(encode_h3_settings(&[H3Setting { id: H3SettingId::EnableConnectProtocol, value: 2 }], &mut Vec::new()), Err(H3Error::SettingsError));
    assert_eq!(encode_h3_settings(&[H3Setting { id: H3SettingId::H3Datagram, value: 3 }], &mut Vec::new()), Err(H3Error::SettingsError));

    // 5) H3ErrorScope classification (Connection vs Stream vs Local).
    assert_eq!(H3Error::FrameUnexpected.scope(), H3ErrorScope::Connection);
    assert!(H3Error::SettingsError.is_connection_error() && !H3Error::SettingsError.is_stream_error());
    assert_eq!(H3Error::RequestRejected.scope(), H3ErrorScope::Stream);
    assert!(H3Error::RequestRejected.is_stream_error() && !H3Error::RequestRejected.is_connection_error());
    assert_eq!(H3Error::Incomplete.scope(), H3ErrorScope::Local);
    assert!(!H3Error::Incomplete.is_connection_error() && !H3Error::Incomplete.is_stream_error());
}

#[test]
fn blocked_stream_decode_failure_slot_leak_and_duplicate_blocked_trailer_regressions() {
    // 1) Blocked section that fails QPACK decoding on unblock MUST clean up blocked_meta and stream slot.
    let mut conn = H3Connection::new_established(H3Config::new().with_qpack_blocked_streams(4).with_max_concurrent_streams(1));
    // Craft a blocked field section requiring ric = 1 (encoded_ric = 2, delta_base = 0) followed by invalid static index 127 (0xff, 0x40).
    let bad_blocked = mk_frame(H3Frame::Headers { encoded_field_section: &[0x02, 0x00, 0xff, 0x40] });
    assert_eq!(conn.feed_request_frame(0, &bad_blocked, true).unwrap().0, H3Event::HeadersBlocked { stream_id: 0 });
    assert_eq!(conn.qpack().blocked_stream_count(), 1);
    let ok_req = mk_hdr_frame(&mut QpackEncoder::new(0, true), &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ok.example"), (b":path", b"/")]);
    err_code!(conn.feed_request_frame(4, &ok_req, true), H3Error::MaxConcurrentStreamsExceeded, H3ErrorCode::ExcessiveLoad);
    let mut enc_stream = Vec::new();
    encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(4096), false, &mut enc_stream);
    encode_encoder_instruction(&QpackEncoderInstruction::InsertWithLiteralName { name: b"x-k".to_vec(), value: b"v".to_vec() }, false, &mut enc_stream);
    conn.feed_qpack_encoder_stream(&enc_stream).unwrap();
    err_code!(conn.poll_unblocked().unwrap(), H3Error::QpackDecompressionFailed, H3ErrorCode::QpackDecompressionFailed);
    assert_eq!((conn.active_stream_count(), conn.qpack().blocked_stream_count()), (0, 0));
    // Slot is freed so stream 4 can proceed under max_concurrent_streams == 1.
    assert!(matches!(conn.feed_request_frame(4, &ok_req, true).unwrap().0, H3Event::RequestHeaders { stream_id: 4, .. }));

    // 2) Client final response validation failure after 1xx MUST release active stream slot.
    let mut client = H3Connection::new_client_established(H3Config::new().with_max_concurrent_streams(1));
    let mut enc0 = QpackEncoder::new(0, true);
    let h100 = mk_hdr_frame(&mut enc0, &[(b":status", b"100")]);
    let bad_final = mk_hdr_frame(&mut enc0, &[(b":status", b"999")]);
    assert!(matches!(client.feed_response_frame(0, &h100, false).unwrap().0, H3Event::InformationalResponse { stream_id: 0, .. }));
    assert_eq!(client.active_stream_count(), 1);
    assert!(client.feed_response_frame(0, &bad_final, true).is_err());
    assert_eq!(client.active_stream_count(), 0);

    // 3) Duplicate blocked trailers on Server MUST be rejected with FrameUnexpected.
    let mut s = H3Connection::new_established(H3Config::new().with_qpack_blocked_streams(4));
    let req_open = mk_hdr_frame(&mut enc0, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"t.example"), (b":path", b"/")]);
    assert!(matches!(s.feed_request_frame(0, &req_open, false).unwrap().0, H3Event::RequestHeaders { stream_id: 0, .. }));
    let (mut denc, mut es, mut trl_fs) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
    denc.encode_field_section(&[(b"x-trl", b"1")], &mut trl_fs, Some(&mut es));
    let blocked_trl = mk_frame(H3Frame::Headers { encoded_field_section: &trl_fs });
    assert_eq!(s.feed_request_frame(0, &blocked_trl, false).unwrap().0, H3Event::HeadersBlocked { stream_id: 0 });
    err_code!(s.feed_request_frame(0, &blocked_trl, true), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
}

#[test]
fn transport_backpressure_preservation_bounds_and_rfc9218_priority_scheduler() {
    // 1) CursorBuf overflow preserves previously queued bytes instead of clearing them.
    let cfg = H3Config::new().with_max_frame_payload_size(64);
    let mut drv = H3TransportDriver::new(H3Connection::new_established(cfg));
    let mut tr = MockTransport { stall_bidi: true, ..Default::default() };
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], Some(b"first-chunk"), false).unwrap();
    assert!(drv.has_pending_writes());
    // Oversized follow-up DATA fails with FrameTooLarge, but earlier queued bytes MUST remain intact.
    assert_eq!(drv.send_data(&mut tr, 0, &[b'x'; 64], true), Err(H3Error::FrameTooLarge));
    assert!(drv.has_pending_writes());
    tr.stall_bidi = false;
    let flushed = drv.flush_pending(&mut tr).unwrap();
    assert!(flushed > 0 && !drv.has_pending_writes());
    assert!(tr.bidi.iter().any(|(sid, bytes, _)| *sid == 0 && bytes.windows(11).any(|w| w == b"first-chunk")));

    // 2) QPACK decoder ACKs are NOT dropped when local_qpack_decoder_stream_id is unset.
    let (mut enc, mut enc_stream, mut req_fs) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ack.example"), (b":path", b"/1")], &mut req_fs, Some(&mut enc_stream));
    let mut sdrv = H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_qpack_blocked_streams(4)));
    let mut str_tr = MockTransport::default();
    let enc_uni = mk_uni(UniStreamType::QpackEncoder, &enc_stream);
    sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 6, data: &enc_uni, fin: false }, |_, _| {}).unwrap();
    let req_wire = mk_frame(H3Frame::Headers { encoded_field_section: &req_fs });
    sdrv.process_event(&mut str_tr, TransportEvent::BidiStreamData { stream_id: 0, data: &req_wire, fin: true }, |_, _| {}).unwrap();
    // Decoder stream wasn't configured yet, so ACKs stayed safely in connection queue until configured + flushed.
    sdrv.set_local_qpack_decoder_stream(11);
    let ack_flushed = sdrv.flush_pending(&mut str_tr).unwrap();
    assert!(ack_flushed > 1);
    assert!(str_tr.uni.iter().any(|(sid, b)| *sid == 11 && b[0] == 0x03));

    // 3) RFC 9218 Priority Scheduling: urgency ordering (u=1 before u=3 before u=5) + incremental round-robin.
    let mut pdrv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut ptr = MockTransport { stall_bidi: true, ..Default::default() };
    let mut ctrl = mk_uni(UniStreamType::Control, &mk_settings(&[]));
    ctrl.extend_from_slice(&mk_frame(H3Frame::PriorityUpdateRequest { element_id: 0, priority_field_value: b"u=5, i=?0" }));
    ctrl.extend_from_slice(&mk_frame(H3Frame::PriorityUpdateRequest { element_id: 4, priority_field_value: b"u=1, i=?0" }));
    ctrl.extend_from_slice(&mk_frame(H3Frame::PriorityUpdateRequest { element_id: 8, priority_field_value: b"u=3, i=?0" }));
    pdrv.process_event(&mut ptr, TransportEvent::UniStreamData { stream_id: 2, data: &ctrl, fin: false }, |_, _| {}).unwrap();
    pdrv.send_response(&mut ptr, 0, &[(b":status", b"200")], Some(b"low"), true).unwrap();
    pdrv.send_response(&mut ptr, 4, &[(b":status", b"200")], Some(b"high"), true).unwrap();
    pdrv.send_response(&mut ptr, 8, &[(b":status", b"200")], Some(b"mid"), true).unwrap();
    ptr.stall_bidi = false;
    pdrv.flush_pending(&mut ptr).unwrap();
    let order: Vec<u64> = ptr.bidi.iter().map(|(sid, _, _)| *sid).collect();
    assert_eq!(order, vec![4, 8, 0]);

    // Incremental round-robin between two u=2, i streams with 4-byte chunk limit.
    ptr.stall_bidi = true;
    ptr.bidi.clear();
    let mut ctrl2 = mk_frame(H3Frame::PriorityUpdateRequest { element_id: 12, priority_field_value: b"u=2, i" });
    ctrl2.extend_from_slice(&mk_frame(H3Frame::PriorityUpdateRequest { element_id: 16, priority_field_value: b"u=2, i" }));
    pdrv.process_event(&mut ptr, TransportEvent::UniStreamData { stream_id: 2, data: &ctrl2, fin: false }, |_, _| {}).unwrap();
    pdrv.send_response(&mut ptr, 12, &[(b":status", b"200")], Some(b"aaaaaaaaaaaa"), true).unwrap();
    pdrv.send_response(&mut ptr, 16, &[(b":status", b"200")], Some(b"bbbbbbbbbbbb"), true).unwrap();
    ptr.stall_bidi = false;
    ptr.bidi_chunk_limit = Some(4);
    pdrv.flush_pending(&mut ptr).unwrap();
    assert!(!pdrv.has_pending_writes());
    let rr_sids: Vec<u64> = ptr.bidi.iter().map(|(sid, _, _)| *sid).collect();
    assert!(rr_sids.len() >= 4 && rr_sids[0] == 12 && rr_sids[1] == 16 && rr_sids[2] == 12 && rr_sids[3] == 16);

    // Wave 13B: H3Priority control-char rejection & huffman_encode_into crate-root re-export.
    assert_eq!(H3Priority::parse(b"u=1\r\n"), None);
    assert_eq!(H3Priority::parse(b"u=2\x7f"), None);
    let mut hbuf = [0u8; 32];
    let mut hsink = SliceSink::new(&mut hbuf);
    marbhttp_h3::huffman_encode_into(b"marbhttp-h3", &mut hsink).unwrap();
    assert_eq!(hsink.as_slice().len(), marbhttp_h3::huffman_encoded_len(b"marbhttp-h3"));
    let mut dec = Vec::new();
    marbhttp_h3::huffman_decode(hsink.as_slice(), &mut dec, 32).unwrap();
    assert_eq!(dec, b"marbhttp-h3");
}

#[test]
fn qpack_dynamic_cached_provenance_security_priority_and_static_tail_pad() {
    // 1. QpackDynamicTable cached provenance preserves strict_no_underscores, max_name/max_value,
    //    leading/trailing OWS rejection, and forbidden-header enforcement.
    let decode_dyn_req = |extra: &[(&[u8], &[u8])], cfg: &SecureConfig| -> Result<marbhttp_h3::H3RequestHead, marbhttp_h3::H3Error> {
        let (mut enc, mut dec, mut sc) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 0), QpackScratch::new());
        let mut req: Vec<(&[u8], &[u8])> = vec![(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"dyn.example"), (b":path", b"/v1/items?a=1&b=2")];
        req.extend_from_slice(extra);
        let (mut enc_stream, mut block) = (Vec::new(), Vec::new());
        enc.encode_field_section(&req, &mut block, Some(&mut enc_stream));
        dec.feed_encoder_stream(&enc_stream).unwrap();
        // Second encode uses warm dynamic indexed references exclusively.
        let mut warm_block = Vec::new();
        enc.encode_field_section(&req, &mut warm_block, None);
        dec.decode_field_section(&warm_block, &mut sc, 65_536).unwrap();
        validate_h3_request(&sc, cfg)
    };

    let cfg_default = SecureConfig::new();
    let cfg_allow_us = SecureConfig::new().with_strict_no_underscores(false);
    let cfg_strict_us = SecureConfig::new().with_strict_no_underscores(true);
    let cfg_small_name = SecureConfig::new().with_max_name(8);
    let cfg_small_val = SecureConfig::new().with_max_value(8);

    // Valid dynamic headers pass and reuse cached provenance.
    let ok_head = decode_dyn_req(&[(b"x-custom", b"ok-value"), (b"te", b"trailers")], &cfg_default).unwrap();
    assert_eq!(ok_head.header_count, 6);

    // Underscore header: allowed when strict_no_underscores=false, rejected when true; obscured security name always rejected.
    assert!(decode_dyn_req(&[(b"x_under", b"ok")], &cfg_allow_us).is_ok());
    assert!(decode_dyn_req(&[(b"x_under", b"ok")], &cfg_strict_us).is_err());
    assert!(decode_dyn_req(&[(b"content_length", b"5")], &cfg_allow_us).is_err());

    // max_name and max_value limits enforced even with cached provenance.
    assert!(decode_dyn_req(&[(b"x-very-long-name", b"ok")], &cfg_small_name).is_err());
    assert!(decode_dyn_req(&[(b"x-k", b"0123456789")], &cfg_small_val).is_err());

    // Leading/trailing OWS in dynamic values must still be rejected.
    assert_eq!(decode_dyn_req(&[(b"x-ows", b" leading")], &cfg_default), Err(H3Error::InvalidHeaderValue));
    assert_eq!(decode_dyn_req(&[(b"x-ows", b"trailing ")], &cfg_default), Err(H3Error::InvalidHeaderValue));
    assert_eq!(decode_dyn_req(&[(b"x-ows", b"\tleadtab")], &cfg_default), Err(H3Error::InvalidHeaderValue));

    // Forbidden headers inserted into dynamic table must still be rejected.
    assert_eq!(decode_dyn_req(&[(b"connection", b"keep-alive")], &cfg_default), Err(H3Error::ForbiddenHeader));
    assert_eq!(decode_dyn_req(&[(b"upgrade", b"h2c")], &cfg_default), Err(H3Error::ForbiddenHeader));
    assert_eq!(decode_dyn_req(&[(b"te", b"gzip")], &cfg_default), Err(H3Error::ForbiddenHeader));

    // 2. H3Connection priority capture without third scan: absent, single, duplicate first-wins.
    let mut enc = QpackEncoder::new(0, true);
    let mut conn = srv();
    conn.feed_control_frame(&mk_settings(&[])).unwrap();
    let req_dup = mk_hdr_frame(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"p.example"), (b":path", b"/"), (b"priority", b"u=1, i"), (b"priority", b"u=6")]);
    conn.feed_request_frame(0, &req_dup, false).unwrap();
    assert_eq!(conn.stream_priority(0), H3Priority::new(1, true));
    let req_none = mk_hdr_frame(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"p.example"), (b":path", b"/")]);
    conn.feed_request_frame(4, &req_none, false).unwrap();
    assert_eq!(conn.stream_priority(4), H3Priority::DEFAULT);

    // 3. PACKED_STATIC end-entry (index 98: x-frame-options: sameorigin) & index 1 (:path: /) padded copy.
    let (mut dec_s, mut sc_s) = (QpackDecoder::new(0, 0), QpackScratch::new());
    let mut blk = Vec::new();
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"s.example"), (b":path", b"/"), (b"x-frame-options", b"sameorigin")], &mut blk, None);
    dec_s.decode_field_section(&blk, &mut sc_s, 65_536).unwrap();
    assert_eq!(sc_s.get(3), Some((b":path".as_slice(), b"/".as_slice())));
    assert_eq!(sc_s.get(4), Some((b"x-frame-options".as_slice(), b"sameorigin".as_slice())));
    assert_eq!(validate_h3_request(&sc_s, &cfg_default).unwrap().header_count, 5);
}

#[test]
fn followup_security_krc_sensitive_headers_ici_size_limit_and_error_isolation() {
    // 1. Field-section size limit on static entry 58 (101B) and tiny dynamic table + static entry 58.
    let mut dec0 = QpackDecoder::new(0, 0);
    let mut sc = QpackScratch::new();
    // Static index 58 = strict-transport-security: max-age=31536000; includesubdomains; preload (25+44+32 = 101B).
    let static58_block = [0x00, 0x00, 0xc0 | 58];
    assert_eq!(dec0.decode_field_section(&static58_block, &mut sc, 100), Err(H3Error::FieldSectionTooLarge));
    assert_eq!(dec0.decode_field_section(&static58_block, &mut sc, 101), Ok(0));

    let (mut enc_s, mut dec_d) = (QpackEncoder::new(256, true), QpackDecoder::new(256, 0));
    let (mut es, mut blk) = (Vec::new(), Vec::new());
    enc_s.encode_field_section(&[(b"x-a", b"1")], &mut blk, Some(&mut es));
    dec_d.feed_encoder_stream(&es).unwrap();
    assert_eq!(dec_d.decode_field_section(&static58_block, &mut sc, 100), Err(H3Error::FieldSectionTooLarge));

    // 2. O(1) advance_krc on large InsertCountIncrement jump (independent of jump magnitude).
    let mut enc_krc = QpackEncoder::new(4096, true);
    let mut es_krc = Vec::new();
    for i in 0..1024u32 {
        let mut b = Vec::new();
        let val = format!("v-{i}");
        enc_krc.encode_field_section(&[(b"x-k", val.as_bytes())], &mut b, Some(&mut es_krc));
    }
    let mut b_last = Vec::new();
    enc_krc.encode_field_section_for_stream(0, &[(b"x-k", b"v-last")], &mut b_last, Some(&mut es_krc));
    let ic = enc_krc.dynamic_table().insert_count();
    assert!(ic >= 1025);
    assert_eq!(enc_krc.potentially_blocked_stream_count(), 1);
    enc_krc.apply_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(ic)).unwrap();
    assert_eq!(enc_krc.known_received_count(), ic);
    assert_eq!(enc_krc.potentially_blocked_stream_count(), 0);

    // 3. Default sensitive-header protection: authorization, cookie, proxy-authorization, set-cookie -> NeverIndexed.
    let mut enc_sens = QpackEncoder::new(4096, true);
    let (mut es_sens, mut fs_sens) = (Vec::new(), Vec::new());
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
    // Only :authority and x-public should enter the dynamic table; none of the 4 sensitive headers!
    assert_eq!(enc_sens.dynamic_table().len(), 2);
    let sens_ic = enc_sens.dynamic_table().insert_count();
    for i in 0..enc_sens.dynamic_table().len() {
        let (n, _) = enc_sens.dynamic_table().get_relative(sens_ic, i as u64).unwrap();
        assert!(!matches!(n, b"authorization" | b"cookie" | b"proxy-authorization" | b"set-cookie"));
    }

    // 4. Outbound SETTINGS_MAX_FIELD_SECTION_SIZE enforcement + >63B 2-byte varint framing round-trip.
    let mut cli = H3Connection::new_client_established(H3Config::new());
    cli.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 180 }])).unwrap();
    let mut wire = Vec::new();
    assert_eq!(cli.encode_headers(0, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"big.example"), (b":path", b"/"), (b"x-big", &[b'a'; 120])], &mut wire, None), Err(H3Error::FieldSectionTooLarge));
    assert_eq!(cli.encode_trailers(0, &[(b"x-tr", &[b'b'; 160])], &mut wire, None), Err(H3Error::FieldSectionTooLarge));
    // Valid >63B encoded payload round-trips cleanly without memmove corruption.
    let mut cli2 = H3Connection::new_client_established(H3Config::new());
    let long_path = format!("/api/v1/resources/{}", "abcdefghij".repeat(12));
    let mut wire2 = Vec::new();
    cli2.encode_headers(0, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"long.example"), (b":path", long_path.as_bytes())], &mut wire2, None).unwrap();
    assert!(wire2.len() > 70);
    let mut srv_rt = srv();
    let (ev, n) = srv_rt.feed_request_frame(0, &wire2, true).unwrap();
    assert_eq!(n, wire2.len());
    assert!(matches!(ev, H3Event::RequestHeaders { stream_id: 0, fin: true, .. }));

    // 5. Automatic InsertCountIncrement in H3TransportDriver when dynamic inserts arrive with no blocked streams.
    let mut drv_ici = H3TransportDriver::new(srv());
    let mut tr_ici = MockTransport::default();
    drv_ici.set_local_qpack_decoder_stream(11);
    let mut enc_ici = QpackEncoder::new(4096, true);
    let (mut es_ici, mut _b) = (Vec::new(), Vec::new());
    enc_ici.encode_field_section(&[(b"x-preload", b"value-1"), (b"x-preload2", b"value-2")], &mut _b, Some(&mut es_ici));
    feed_uni(&mut drv_ici, &mut tr_ici, 6, &mk_uni(UniStreamType::QpackEncoder, &es_ici), false, |_, _| {}).unwrap();
    let dec_bytes = tr_ici.uni_bytes(11);
    assert!(dec_bytes.len() >= 2 && dec_bytes[0] == 0x03);
    enc_ici.feed_decoder_stream(&dec_bytes[1..]).unwrap();
    assert_eq!(enc_ici.known_received_count(), 2);

    // 6. Error-scoped close_connection / reset_stream + stop_sending & unblock isolation.
    let mut drv_err = H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_qpack_blocked_streams(4)));
    let mut tr_err = MockTransport::default();
    let mut enc_iso = QpackEncoder::new(4096, true);
    let (mut es_iso, mut bad_blk, mut good_blk) = (Vec::new(), Vec::new(), Vec::new());
    // Stream 0: invalid forbidden Connection header (stream-scoped error).
    enc_iso.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"iso.example"), (b":path", b"/bad"), (b"connection", b"keep-alive")], &mut bad_blk, Some(&mut es_iso));
    // Stream 4: healthy request referencing same dynamic table.
    enc_iso.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"iso.example"), (b":path", b"/good")], &mut good_blk, Some(&mut es_iso));
    feed_bidi(&mut drv_err, &mut tr_err, 0, &mk_frame(H3Frame::Headers { encoded_field_section: &bad_blk }), true, |_, _| {}).unwrap();
    feed_bidi(&mut drv_err, &mut tr_err, 4, &mk_frame(H3Frame::Headers { encoded_field_section: &good_blk }), true, |_, _| {}).unwrap();
    let mut unblocked_good = false;
    feed_uni(&mut drv_err, &mut tr_err, 6, &mk_uni(UniStreamType::QpackEncoder, &es_iso), false, |ev, _| {
        if matches!(ev, H3Event::RequestHeaders { stream_id: 4, .. }) {
            unblocked_good = true;
        }
    })
    .unwrap();
    assert!(unblocked_good);
    assert_eq!(tr_err.resets, vec![(0, H3ErrorCode::MessageError)]);
    assert_eq!(tr_err.stopped, vec![(0, H3ErrorCode::MessageError)]);
    assert!(tr_err.closed.is_empty());

    // Direct bidi stream error resets/stops only that stream; connection error closes connection.
    let mut bad_direct = Vec::new();
    QpackEncoder::new(0, true).encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"x.example"), (b":path", b"/"), (b"connection", b"close")], &mut bad_direct, None);
    assert_eq!(feed_bidi(&mut drv_err, &mut tr_err, 8, &mk_frame(H3Frame::Headers { encoded_field_section: &bad_direct }), true, |_, _| {}), Err(H3Error::ForbiddenHeader));
    assert!(tr_err.resets.contains(&(8, H3ErrorCode::MessageError)));
    assert!(tr_err.stopped.contains(&(8, H3ErrorCode::MessageError)));
    assert!(tr_err.closed.is_empty());

    // Connection-level error (unexpected SETTINGS on bidi stream) calls close_connection.
    assert_eq!(feed_bidi(&mut drv_err, &mut tr_err, 12, &mk_settings(&[]), false, |_, _| {}), Err(H3Error::FrameUnexpected));
    assert_eq!(tr_err.closed, vec![H3ErrorCode::FrameUnexpected]);
}

#[test]
fn wave2_h3_state_leaks_priority_fin_ack_ic_and_stream_tracked_encoder() {
    use marbhttp_h3::frame::H3Priority;

    // 1. QpackDecoder must NOT advance acknowledged_insert_count when decode fails.
    let mut enc = QpackEncoder::new(4096, false);
    let mut dec = QpackDecoder::new(4096, 4);
    let (mut es, mut blk, mut sc) = (Vec::new(), Vec::new(), QpackScratch::new());
    enc.encode_field_section(&[(b"x-custom", b"val-long-enough-to-exceed-limit")], &mut blk, Some(&mut es));
    dec.feed_encoder_stream(&es).unwrap();
    assert_eq!(dec.acknowledged_insert_count(), 0);
    assert_eq!(dec.decode_field_section(&blk, &mut sc, 16), Err(H3Error::FieldSectionTooLarge));
    assert_eq!(dec.acknowledged_insert_count(), 0);
    assert_eq!(dec.decode_field_section(&blk, &mut sc, 1024), Ok(1));
    assert_eq!(dec.acknowledged_insert_count(), 1);

    // 2. blocked_unstarted underflow must NOT allow bypassing max_concurrent_streams.
    let mut conn = H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4).with_max_concurrent_streams(2));
    conn.feed_control_frame(&mk_settings(&[])).unwrap();
    let mut enc_b = QpackEncoder::new(4096, false);
    let (mut es_b, mut blk_dyn) = (Vec::new(), Vec::new());
    enc_b.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"b.example"), (b":path", b"/u"), (b"x-blk", b"1")], &mut blk_dyn, Some(&mut es_b));
    let mut blk_trl = Vec::new();
    enc_b.encode_field_section(&[(b"x-blk", b"1")], &mut blk_trl, None);
    // Stream 0 starts active (no FIN).
    let req0 = mk_hdr_frame(&mut QpackEncoder::new(0, false), &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"b.example"), (b":path", b"/a")]);
    conn.feed_request_frame(0, &req0, false).unwrap();
    // Stream 4 is blocked-unstarted (uses slot 2 of 2).
    assert!(matches!(conn.feed_request_frame(4, &mk_frame(H3Frame::Headers { encoded_field_section: &blk_dyn }), true).unwrap().0, H3Event::HeadersBlocked { stream_id: 4 }));
    // Stream 0 receives blocked trailers (stream 0 is already active, NOT unstarted).
    assert!(matches!(conn.feed_request_frame(0, &mk_frame(H3Frame::Headers { encoded_field_section: &blk_trl }), true).unwrap().0, H3Event::HeadersBlocked { stream_id: 0 }));
    // Resetting stream 0 frees only stream 0's active slot; stream 4 must remain counted in blocked_unstarted.
    conn.reset_request_stream(0);
    // Stream 8 takes the 1 freed slot; stream 12 must hit MaxConcurrentStreamsExceeded!
    conn.feed_request_frame(8, &req0, false).unwrap();
    assert_eq!(conn.feed_request_frame(12, &req0, false), Err(H3Error::MaxConcurrentStreamsExceeded));

    // 3. RFC 9218 Priority preserved on bodyless FIN request until response scheduling, then cleaned up on close.
    let mut drv = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    let mut tr = MockTransport::default();
    drv.open_local_control_stream(&mut tr, 3).unwrap();
    feed_uni(&mut drv, &mut tr, 2, &mk_uni(UniStreamType::Control, &mk_settings(&[])), false, |_, _| {}).unwrap();
    let prio_fin_req = mk_hdr_frame(&mut QpackEncoder::new(0, false), &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"p.example"), (b":path", b"/fast"), (b"priority", b"u=1, i")]);
    feed_bidi(&mut drv, &mut tr, 0, &prio_fin_req, true, |_, _| {}).unwrap();
    assert_eq!(drv.connection().stream_priority(0), H3Priority::new(1, true));
    // Sending final response with fin=true cleans up stream_priorities.
    drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, true).unwrap();
    assert_eq!(drv.connection().stream_priority(0), H3Priority::DEFAULT);

    // 4. Stale prio_queues entries removed on reset_bidi_stream.
    let mut tr_stall = MockTransport { stall_bidi: true, ..MockTransport::default() };
    feed_bidi(&mut drv, &mut tr_stall, 4, &prio_fin_req, true, |_, _| {}).unwrap();
    assert_eq!(drv.connection().stream_priority(4), H3Priority::new(1, true));
    drv.send_response(&mut tr_stall, 4, &[(b":status", b"200")], None, true).unwrap();
    assert!(drv.has_pending_writes());
    drv.reset_bidi_stream(4);
    assert!(!drv.has_pending_writes());
    assert_eq!(drv.connection().stream_priority(4), H3Priority::DEFAULT);
    tr_stall.stall_bidi = false;
    assert_eq!(drv.flush_pending(&mut tr_stall).unwrap(), 0);
    assert!(tr_stall.bidi.is_empty());

    // 5. Stream-tracked QPACK encoder with >8 dynamic refs (overflowing inline array) and SectionAck/Cancellation.
    let mut enc_st = QpackEncoder::new(8192, true);
    let mut dec_st = QpackDecoder::new(8192, 4);
    let mut es_st = Vec::new();
    let mut hdrs_many: Vec<(Vec<u8>, Vec<u8>)> =
        vec![(b":method".to_vec(), b"GET".to_vec()), (b":scheme".to_vec(), b"https".to_vec()), (b":authority".to_vec(), b"many.example".to_vec()), (b":path".to_vec(), b"/".to_vec())];
    for i in 0..12 {
        hdrs_many.push((format!("x-hdr-{i}").into_bytes(), format!("value-{i}").into_bytes()));
    }
    let refs_slice: Vec<(&[u8], &[u8])> = hdrs_many.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    let mut blk_st = Vec::new();
    enc_st.encode_field_section_for_stream(0, &refs_slice, &mut blk_st, Some(&mut es_st));
    assert_eq!(enc_st.unacked_section_count(), 1);
    dec_st.feed_encoder_stream(&es_st).unwrap();
    let mut sc_st = QpackScratch::new();
    let ric = dec_st.decode_field_section(&blk_st, &mut sc_st, 65_536).unwrap();
    assert!(ric > 0);
    assert_eq!(sc_st.len(), refs_slice.len());
    enc_st.apply_decoder_instruction(QpackDecoderInstruction::SectionAck(0)).unwrap();
    assert_eq!(enc_st.unacked_section_count(), 0);
    assert_eq!(enc_st.known_received_count(), ric);
}

#[test]
fn transport_driver_hardened_error_propagation_and_decoder_flush_failures() {
    // (a) Connection-scoped errors call close_connection with exact H3ErrorCode across uni, bidi, and lifecycle events.
    let mut drv_conn = H3TransportDriver::new(srv());
    let mut tr_conn = MockTransport::default();
    assert_eq!(drv_conn.process_event(&mut tr_conn, TransportEvent::HandshakeAlpn { alpn: b"h2" }, |_, _| {}), Err(H3Error::InvalidAlpn));
    assert_eq!(tr_conn.closed, vec![H3ErrorCode::GeneralProtocolError]);
    assert!(tr_conn.resets.is_empty() && tr_conn.stopped.is_empty());

    // Control stream missing initial SETTINGS (DATA on control stream) calls close_connection(MissingSettings).
    let mut drv_ctrl = H3TransportDriver::new(srv());
    let mut tr_ctrl = MockTransport::default();
    let bad_ctrl = mk_uni(UniStreamType::Control, &mk_frame(H3Frame::Data { payload: b"x" }));
    assert_eq!(feed_uni(&mut drv_ctrl, &mut tr_ctrl, 2, &bad_ctrl, false, |_, _| {}), Err(H3Error::MissingSettings));
    assert_eq!(tr_ctrl.closed, vec![H3ErrorCode::MissingSettings]);

    // Closing a critical unidirectional stream calls close_connection(ClosedCriticalStream).
    let mut drv_crit = H3TransportDriver::new(srv());
    let mut tr_crit = MockTransport::default();
    let ok_ctrl = mk_uni(UniStreamType::Control, &mk_settings(&[]));
    feed_uni(&mut drv_crit, &mut tr_crit, 2, &ok_ctrl, false, |_, _| {}).unwrap();
    assert_eq!(drv_crit.process_event(&mut tr_crit, TransportEvent::UniStreamClosed { stream_id: 2 }, |_, _| {}), Err(H3Error::ClosedCriticalStream));
    assert_eq!(tr_crit.closed, vec![H3ErrorCode::ClosedCriticalStream]);

    // (b) Stream-scoped errors on bidirectional streams call reset_stream + stop_sending with exact H3ErrorCode,
    // clean up pending outbound/priority state, and never close the connection.
    let mut drv_stream = H3TransportDriver::new(srv());
    let mut tr_stream = MockTransport { stall_bidi: true, ..MockTransport::default() };
    feed_uni(&mut drv_stream, &mut tr_stream, 2, &ok_ctrl, false, |_, _| {}).unwrap();
    let bad_hdrs = mk_hdr_frame(&mut QpackEncoder::new(0, false), &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"err.example"), (b":path", b"/"), (b"connection", b"keep-alive")]);
    drv_stream.send_response(&mut tr_stream, 0, &[(b":status", b"200")], None, false).unwrap();
    assert!(drv_stream.has_pending_writes());
    assert_eq!(feed_bidi(&mut drv_stream, &mut tr_stream, 0, &bad_hdrs, true, |_, _| {}), Err(H3Error::ForbiddenHeader));
    assert_eq!(tr_stream.resets, vec![(0, H3ErrorCode::MessageError)]);
    assert_eq!(tr_stream.stopped, vec![(0, H3ErrorCode::MessageError)]);
    assert!(tr_stream.closed.is_empty());
    assert!(!drv_stream.has_pending_writes());

    // (c) Transport write failures in flush_decoder_out_inner propagate Err(H3Error::ConnectionClosed)
    // from process_event (UniStreamData, BidiStreamData, BidiStreamReset) and reset_stream.
    let mut enc = QpackEncoder::new(4096, true);
    let (mut enc_inst, mut fs0, mut fs4, mut fs8) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"flush.example"), (b":path", b"/a"), (b"x-a", b"1")], &mut fs0, Some(&mut enc_inst));
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"flush.example"), (b":path", b"/b"), (b"x-b", b"2")], &mut fs4, Some(&mut enc_inst));
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"flush.example"), (b":path", b"/c"), (b"x-c", b"3")], &mut fs8, Some(&mut enc_inst));

    // c1: UniStreamData (QPACK encoder inserts trigger InsertCountIncrement flush failure).
    let mut drv_f1 = H3TransportDriver::new(srv());
    drv_f1.set_local_qpack_decoder_stream(11);
    let mut tr_f1 = MockTransport { fail_uni: true, ..MockTransport::default() };
    assert_eq!(feed_uni(&mut drv_f1, &mut tr_f1, 6, &mk_uni(UniStreamType::QpackEncoder, &enc_inst), false, |_, _| {}), Err(H3Error::ConnectionClosed));
    assert!(tr_f1.closed.is_empty());

    // c2: BidiStreamData (QPACK SectionAck flush failure returns ConnectionClosed without resetting stream).
    let mut drv_f2 = H3TransportDriver::new(srv());
    drv_f2.set_local_qpack_decoder_stream(11);
    let mut tr_f2 = MockTransport::default();
    feed_uni(&mut drv_f2, &mut tr_f2, 6, &mk_uni(UniStreamType::QpackEncoder, &enc_inst), false, |_, _| {}).unwrap();
    tr_f2.fail_uni = true;
    assert_eq!(feed_bidi(&mut drv_f2, &mut tr_f2, 0, &mk_frame(H3Frame::Headers { encoded_field_section: &fs0 }), true, |_, _| {}), Err(H3Error::ConnectionClosed));
    assert!(tr_f2.resets.is_empty() && tr_f2.stopped.is_empty() && tr_f2.closed.is_empty());

    // c3: BidiStreamReset (QPACK StreamCancellation flush failure returns ConnectionClosed).
    let mut drv_f3 = H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_qpack_blocked_streams(4)));
    drv_f3.set_local_qpack_decoder_stream(11);
    let mut tr_f3 = MockTransport::default();
    feed_bidi(&mut drv_f3, &mut tr_f3, 4, &mk_frame(H3Frame::Headers { encoded_field_section: &fs4 }), true, |_, _| {}).unwrap();
    tr_f3.fail_uni = true;
    assert_eq!(drv_f3.process_event(&mut tr_f3, TransportEvent::BidiStreamReset { stream_id: 4, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}), Err(H3Error::ConnectionClosed));

    // c4: reset_stream (QPACK StreamCancellation flush failure returns ConnectionClosed).
    let mut drv_f4 = H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_qpack_blocked_streams(4)));
    drv_f4.set_local_qpack_decoder_stream(11);
    let mut tr_f4 = MockTransport::default();
    feed_bidi(&mut drv_f4, &mut tr_f4, 8, &mk_frame(H3Frame::Headers { encoded_field_section: &fs8 }), true, |_, _| {}).unwrap();
    tr_f4.fail_uni = true;
    assert_eq!(drv_f4.reset_stream(&mut tr_f4, 8, H3ErrorCode::RequestCancelled), Err(H3Error::ConnectionClosed));
}

#[test]
fn qpack_cancel_stream_unlinks_waiters_and_ready_list_in_o1() {
    let mut enc = QpackEncoder::new(4096, true);
    let mut dec = QpackDecoder::new(4096, 8);
    let mut sc = QpackScratch::new();
    let (mut enc_stream, mut block) = (Vec::new(), Vec::new());
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"dos.example"), (b":path", b"/x"), (b"x-custom", b"v1")], &mut block, Some(&mut enc_stream));

    // Phase 1: Repeatedly block while waiting on RIC and cancel -> waiters must stay clean.
    for i in 0..2000u64 {
        let sid = i * 4;
        assert!(matches!(dec.decode_field_section_or_block(sid, &block, &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { .. }));
        assert!(dec.cancel_stream(sid));
    }
    assert!(!dec.has_unblocked());
    assert_eq!(dec.blocked_stream_count(), 0);
    assert!(dec.pop_unblocked(&mut sc).is_none());

    // Phase 2: Block, advance insert_count so stream moves to ready_list, then cancel before pop.
    let mut enc2 = QpackEncoder::new(4096, true);
    let (mut es2, mut b2) = (Vec::new(), Vec::new());
    enc2.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"r.example"), (b":path", b"/r"), (b"x-r", b"1")], &mut b2, Some(&mut es2));
    assert!(matches!(dec.decode_field_section_or_block(0, &b2, &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { .. }));
    dec.feed_encoder_stream(&es2).unwrap();
    assert!(dec.has_unblocked());
    assert!(dec.cancel_stream(0));
    assert!(!dec.has_unblocked());
    assert_eq!(dec.blocked_stream_count(), 0);
    assert!(dec.pop_unblocked(&mut sc).is_none());
}
