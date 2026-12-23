use alloc::vec;
use alloc::vec::Vec;
use marbhttp_header_secure::{SecureConfig, SecureError};

use crate::conn::{H3Config, H3Connection, H3Event};
use crate::error::{H3Error, H3ErrorCode, QuicTransportErrorCode};
use crate::frame::{encode_h3_frame, encode_h3_settings, parse_h3_frame, H3Frame, H3FrameHeader, H3FrameType, H3Setting, H3SettingId, UniStreamType};
use crate::huffman::{huffman_decode, huffman_encode, huffman_encoded_len};
use crate::qpack::{
    decode_decoder_instruction, decode_encoder_instruction, encode_decoder_instruction, encode_encoder_instruction, static_entry, QpackDecoder, QpackDecoderInstruction, QpackDynamicTable, QpackEncoder,
    QpackEncoderInstruction, QpackScratch, QPACK_STATIC_TABLE,
};
use crate::quic::{
    detect_stateless_reset, encode_connection_close, encode_quic_packet_header, parse_connection_close, parse_quic_packet_header, ConnectionCloseFrame, EncryptionLevel, QuicLifecycle, QuicPacketHeader, ZeroRttPolicy,
    MIN_INITIAL_DATAGRAM_LEN, QUIC_VERSION_1, QUIC_VERSION_2,
};
use crate::transport::{H3TransportDriver, QuicTransport, TransportEvent};
use crate::validate::{validate_h3_request, validate_h3_response, Framing, RequestMethod};
use crate::varint::{decode_varint, decode_varint_minimal, encode_varint, varint_len, MAX_VARINT, MAX_VARINT_1B, MAX_VARINT_2B, MAX_VARINT_4B};

// ---------------------------------------------------------------------------
// 1. QUIC VarInt boundary & minimal-length tests (RFC 9000 §16)
// ---------------------------------------------------------------------------

#[test]
fn varint_boundaries_roundtrip() {
    let cases = [(0u64, 1usize), (1, 1), (MAX_VARINT_1B, 1), (MAX_VARINT_1B + 1, 2), (MAX_VARINT_2B, 2), (MAX_VARINT_2B + 1, 4), (MAX_VARINT_4B, 4), (MAX_VARINT_4B + 1, 8), (MAX_VARINT, 8)];
    for (v, expected_len) in cases {
        assert_eq!(varint_len(v), Some(expected_len));
        let mut buf = [0u8; 8];
        let written = encode_varint(v, &mut buf).unwrap();
        assert_eq!(written, expected_len);
        let (decoded, consumed) = decode_varint(&buf[..written]).unwrap();
        assert_eq!((decoded, consumed), (v, expected_len));
        let (decoded_min, consumed_min) = decode_varint_minimal(&buf[..written]).unwrap();
        assert_eq!((decoded_min, consumed_min), (v, expected_len));
    }

    // Overflow (> 2^62 - 1)
    let mut buf = [0u8; 8];
    assert_eq!(varint_len(MAX_VARINT + 1), None);
    assert_eq!(encode_varint(MAX_VARINT + 1, &mut buf), Err(H3Error::VarIntOverflow));

    // Non-minimal encoding (value 37 encoded in 2 bytes: 0x40, 0x25)
    assert_eq!(decode_varint(&[0x40, 0x25]), Ok((37, 2)));
    assert_eq!(decode_varint_minimal(&[0x40, 0x25]), Err(H3Error::NonMinimalVarInt));
    assert_eq!(decode_varint(&[0x40]), Err(H3Error::Incomplete));
}

// ---------------------------------------------------------------------------
// 2. QUIC packet header codecs & encryption-level lifecycle tests
// ---------------------------------------------------------------------------

#[test]
fn quic_packet_headers_all_types_roundtrip() {
    let dcid = b"\x01\x02\x03\x04\x05\x06\x07\x08";
    let scid = b"\xaa\xbb\xcc\xdd";

    let headers = [
        QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid, scid, token: b"retry-tok", payload_len: 1150, pn_len: 2 },
        QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid, scid, payload_len: 512, pn_len: 4 },
        QuicPacketHeader::Handshake { version: QUIC_VERSION_2, dcid, scid, payload_len: 256, pn_len: 1 },
        QuicPacketHeader::Retry { version: QUIC_VERSION_1, dcid, scid, retry_token: b"server-retry-token", integrity_tag: [0x5a; 16] },
        QuicPacketHeader::VersionNegotiation { dcid, scid, versions: &[0x00, 0x00, 0x00, 0x01, 0x6b, 0x33, 0x43, 0xcf] },
        QuicPacketHeader::ShortOneRtt { spin_bit: true, key_phase: true, pn_len: 3, dcid },
    ];

    for hdr in headers {
        let mut wire = Vec::new();
        let n = encode_quic_packet_header(&hdr, &mut wire).unwrap();
        assert_eq!(n, wire.len());
        let (parsed, consumed) = parse_quic_packet_header(&wire, dcid.len()).unwrap();
        assert_eq!(consumed, wire.len());
        assert_eq!(parsed, hdr);
    }

    // Verify VersionNegotiation version list iterator.
    let vn = QuicPacketHeader::VersionNegotiation { dcid, scid, versions: &[0x00, 0x00, 0x00, 0x01, 0x6b, 0x33, 0x43, 0xcf] };
    let versions: Vec<u32> = vn.version_list().unwrap().collect();
    assert_eq!(versions, vec![QUIC_VERSION_1, QUIC_VERSION_2]);

    // Fixed bit == 0 on Short Header must be rejected.
    assert_eq!(parse_quic_packet_header(&[0x00, 1, 2, 3, 4], 4), Err(H3Error::InvalidQuicPacket));
}

#[test]
fn quic_lifecycle_initial_anti_amplification_handshake_and_key_phase() {
    let mut lc = QuicLifecycle::default();
    assert_eq!(lc.level(), EncryptionLevel::Initial);

    let init_hdr = QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: b"12345678", scid: b"abcd", token: b"", payload_len: 1180, pn_len: 2 };

    // Client Initial < 1200 bytes MUST be rejected (RFC 9000 §14.1).
    assert_eq!(lc.on_client_initial(MIN_INITIAL_DATAGRAM_LEN - 1, &init_hdr), Err(H3Error::InitialDatagramTooSmall));

    // Client Initial == 1200 bytes succeeds and grants 3x = 3600B anti-amplification budget.
    lc.on_client_initial(MIN_INITIAL_DATAGRAM_LEN, &init_hdr).unwrap();
    assert!(!lc.address_validated());
    assert_eq!(lc.remaining_amplification_budget(), 3600);
    assert!(lc.can_send_bytes(3600));
    assert!(!lc.can_send_bytes(3601));
    lc.record_sent_bytes(3000).unwrap();
    assert_eq!(lc.record_sent_bytes(601), Err(H3Error::AntiAmplificationLimit));
    lc.record_sent_bytes(600).unwrap();
    assert_eq!(lc.remaining_amplification_budget(), 0);

    // Non-h3 ALPN rejected; h3 ALPN transitions to Handshake and validates address.
    assert_eq!(lc.on_handshake_alpn(b"h2"), Err(H3Error::InvalidAlpn));
    lc.on_handshake_alpn(b"h3").unwrap();
    assert_eq!(lc.level(), EncryptionLevel::Handshake);
    assert!(lc.address_validated());
    assert_eq!(lc.remaining_amplification_budget(), u64::MAX);

    // Confirm handshake -> 1-RTT.
    lc.confirm_handshake().unwrap();
    assert_eq!(lc.level(), EncryptionLevel::OneRtt);
    assert!(lc.handshake_confirmed());

    // 1-RTT Short Header key phase flip tracking.
    let short_kp0 = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: false, pn_len: 2, dcid: b"12345678" };
    let short_kp1 = QuicPacketHeader::ShortOneRtt { spin_bit: true, key_phase: true, pn_len: 2, dcid: b"12345678" };
    assert_eq!(lc.on_short_header(&short_kp0), Ok(false));
    assert_eq!(lc.on_short_header(&short_kp1), Ok(true));
    assert_eq!(lc.key_updates(), 1);
    assert!(lc.key_phase());

    // Connection migration hooks.
    lc.on_path_challenge();
    lc.on_path_response_migrated().unwrap();
    assert_eq!(lc.migrations_completed(), 1);
}

#[test]
fn quic_stateless_reset_and_connection_close() {
    let token = [0xdeu8; 16];
    let mut reset_pkt = vec![0x43, 0x11, 0x22, 0x33, 0x44];
    reset_pkt.extend_from_slice(&token);
    assert!(detect_stateless_reset(&reset_pkt, &token));
    reset_pkt[0] = 0x80; // Long header bit -> not a stateless reset
    assert!(!detect_stateless_reset(&reset_pkt, &token));

    // Transport and Application CONNECTION_CLOSE round-trips.
    let frames = [
        ConnectionCloseFrame::Transport { error_code: QuicTransportErrorCode::ProtocolViolation.as_u64(), frame_type: 0x06, reason: b"bad crypto frame" },
        ConnectionCloseFrame::Application { error_code: H3ErrorCode::MissingSettings.as_u64(), reason: b"missing settings" },
    ];
    for frame in frames {
        let mut wire = Vec::new();
        encode_connection_close(&frame, &mut wire).unwrap();
        let (parsed, consumed) = parse_connection_close(&wire).unwrap();
        assert_eq!(consumed, wire.len());
        assert_eq!(parsed, frame);
    }
}

#[test]
fn zero_rtt_replay_safety_policy() {
    let mut enc = QpackEncoder::new(0, true);
    let mut get_block = Vec::new();
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/status")], &mut get_block, None);
    let mut get_wire = Vec::new();
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &get_block }, &mut get_wire).unwrap();

    let mut post_block = Vec::new();
    enc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/pay")], &mut post_block, None);
    let mut post_wire = Vec::new();
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &post_block }, &mut post_wire).unwrap();

    let zrtt_hdr = QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"1234", scid: b"5678", payload_len: 100, pn_len: 2 };

    // Default RejectNonIdempotent: GET allowed, POST rejected with H3_REQUEST_REJECTED.
    let mut conn = H3Connection::new(H3Config::new());
    conn.lifecycle_mut().on_zero_rtt_packet(&zrtt_hdr).unwrap();
    let (ev, _) = conn.feed_request_frame(0, &get_wire, true).unwrap();
    assert!(matches!(ev, H3Event::RequestHeaders { level: EncryptionLevel::ZeroRtt, .. }));

    let err = conn.feed_request_frame(4, &post_wire, true).unwrap_err();
    assert_eq!(err, H3Error::ZeroRttReplayRejected);
    assert_eq!(err.h3_error_code(), H3ErrorCode::RequestRejected);

    // Explicit opt-in AllowAll permits POST on 0-RTT.
    let mut conn_allow = H3Connection::new(H3Config::new().with_zero_rtt_policy(ZeroRttPolicy::AllowAll));
    conn_allow.lifecycle_mut().on_zero_rtt_packet(&zrtt_hdr).unwrap();
    let (ev_post, _) = conn_allow.feed_request_frame(0, &post_wire, true).unwrap();
    assert!(matches!(ev_post, H3Event::RequestHeaders { level: EncryptionLevel::ZeroRtt, .. }));
}

// ---------------------------------------------------------------------------
// 3. HTTP/3 framing & critical unidirectional stream security tests (RFC 9114)
// ---------------------------------------------------------------------------

#[test]
fn h3_reserved_h2_frames_and_critical_stream_guards() {
    // Reserved H2 frame types: 0x02 (PRIORITY), 0x06 (PING), 0x08 (WINDOW_UPDATE), 0x09 (CONTINUATION)
    for reserved in [0x02u8, 0x06, 0x08, 0x09] {
        let err = parse_h3_frame(&[reserved, 0x00], 1024).unwrap_err();
        assert_eq!(err, H3Error::FrameUnexpected);
        assert_eq!(err.h3_error_code(), H3ErrorCode::FrameUnexpected);
    }

    // GREASE frame type (0x1f * 2 + 0x21 = 0x5f) is parsed as Unknown and skipped cleanly.
    assert!(H3FrameType::is_grease(0x5f));
    let mut grease = Vec::new();
    encode_h3_frame(&H3Frame::Unknown { frame_type: 0x5f, payload: b"grease" }, &mut grease).unwrap();
    let (parsed, _) = parse_h3_frame(&grease, 1024).unwrap();
    assert_eq!(parsed, H3Frame::Unknown { frame_type: 0x5f, payload: b"grease" });

    // Critical stream guards: duplicate Control / QpackEncoder / QpackDecoder rejected.
    let mut conn = H3Connection::new_established(H3Config::new());
    assert_eq!(conn.open_uni_stream(2, &[0x00]).unwrap().0, UniStreamType::Control);
    assert_eq!(conn.open_uni_stream(6, &[0x00]).unwrap_err(), H3Error::DuplicateCriticalStream);
    assert_eq!(conn.open_uni_stream(10, &[0x02]).unwrap().0, UniStreamType::QpackEncoder);
    assert_eq!(conn.open_uni_stream(14, &[0x02]).unwrap_err(), H3Error::DuplicateCriticalStream);
    assert_eq!(conn.open_uni_stream(18, &[0x03]).unwrap().0, UniStreamType::QpackDecoder);
    assert_eq!(conn.open_uni_stream(22, &[0x03]).unwrap_err(), H3Error::DuplicateCriticalStream);

    // Closing any critical stream returns H3_CLOSED_CRITICAL_STREAM (0x0104).
    let close_err = conn.close_uni_stream(2).unwrap_err();
    assert_eq!(close_err, H3Error::ClosedCriticalStream);
    assert_eq!(close_err.h3_error_code(), H3ErrorCode::ClosedCriticalStream);

    // First frame on Control stream MUST be SETTINGS.
    let mut goaway = Vec::new();
    encode_h3_frame(&H3Frame::GoAway { id: 0 }, &mut goaway).unwrap();
    let miss_err = conn.feed_control_frame(&goaway).unwrap_err();
    assert_eq!(miss_err, H3Error::MissingSettings);
    assert_eq!(miss_err.h3_error_code(), H3ErrorCode::MissingSettings);

    // Valid SETTINGS succeeds; second SETTINGS is rejected.
    let mut settings = Vec::new();
    encode_h3_settings(&[H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 32_768 }], &mut settings).unwrap();
    let (ev, _) = conn.feed_control_frame(&settings).unwrap();
    assert!(matches!(ev, H3Event::Settings(s) if s.max_field_section_size == Some(32_768)));
    assert_eq!(conn.feed_control_frame(&settings).unwrap_err(), H3Error::FrameUnexpected);

    // DATA/HEADERS forbidden on Control stream; SETTINGS/GOAWAY forbidden on request stream.
    let mut data_frame = Vec::new();
    encode_h3_frame(&H3Frame::Data { payload: b"x" }, &mut data_frame).unwrap();
    assert_eq!(conn.feed_control_frame(&data_frame).unwrap_err(), H3Error::FrameUnexpected);
    assert_eq!(conn.feed_request_frame(0, &settings, false).unwrap_err(), H3Error::FrameUnexpected);
    assert_eq!(conn.feed_request_frame(0, &goaway, false).unwrap_err(), H3Error::FrameUnexpected);

    // Reserved HTTP/2 setting ID (0x02 ENABLE_PUSH) rejected with H3_SETTINGS_ERROR.
    assert_eq!(H3SettingId::from_u64(0x02), Err(H3Error::SettingsError));
}

// ---------------------------------------------------------------------------
// 4. QPACK static table, dynamic table, Huffman, and DoS guard tests (RFC 9204)
// ---------------------------------------------------------------------------

#[test]
fn qpack_static_dynamic_huffman_and_limits() {
    assert_eq!(QPACK_STATIC_TABLE.len(), 99);
    assert_eq!(static_entry(0), Some((b":authority".as_slice(), b"".as_slice())));
    assert_eq!(static_entry(17), Some((b":method".as_slice(), b"GET".as_slice())));
    assert_eq!(static_entry(25), Some((b":status".as_slice(), b"200".as_slice())));
    assert_eq!(static_entry(98), Some((b"x-frame-options".as_slice(), b"sameorigin".as_slice())));
    assert_eq!(static_entry(99), None);

    // Huffman round-trip & invalid EOS rejection.
    let sample = b"https://api.example.com/v1/users?active=true";
    let mut encoded = Vec::new();
    huffman_encode(sample, &mut encoded);
    assert_eq!(encoded.len(), huffman_encoded_len(sample));
    let mut decoded = Vec::new();
    huffman_decode(&encoded, &mut decoded, 256).unwrap();
    assert_eq!(decoded, sample);
    assert_eq!(huffman_decode(&[0xff, 0xff, 0xff, 0xff], &mut Vec::new(), 64), Err(H3Error::InvalidHuffman));

    // Encoder/Decoder stream instructions round-trip.
    let insts = [
        QpackEncoderInstruction::SetDynamicTableCapacity(4096),
        QpackEncoderInstruction::InsertWithNameRef { is_static: true, name_index: 0, value: b"api.example.com".to_vec() },
        QpackEncoderInstruction::InsertWithLiteralName { name: b"x-custom".to_vec(), value: b"val-123".to_vec() },
        QpackEncoderInstruction::Duplicate(0),
    ];
    for inst in &insts {
        let mut wire = Vec::new();
        encode_encoder_instruction(inst, true, &mut wire);
        let (parsed, n) = decode_encoder_instruction(&wire, 4096).unwrap();
        assert_eq!(n, wire.len());
        assert_eq!(&parsed, inst);
    }

    for dinst in [QpackDecoderInstruction::SectionAck(0), QpackDecoderInstruction::StreamCancellation(4), QpackDecoderInstruction::InsertCountIncrement(2)] {
        let mut wire = Vec::new();
        encode_decoder_instruction(dinst, &mut wire);
        let (parsed, n) = decode_decoder_instruction(&wire).unwrap();
        assert_eq!(n, wire.len());
        assert_eq!(parsed, dinst);
    }

    // Dynamic table encode -> encoder stream -> decode round-trip.
    let headers: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"cdn.example.com"), (b":path", b"/assets/app.js"), (b"x-trace-id", b"0123456789abcdef")];
    let mut enc = QpackEncoder::new(4096, true);
    let mut enc_stream = Vec::new();
    let mut field_section = Vec::new();
    enc.encode_field_section(headers, &mut field_section, Some(&mut enc_stream));
    assert!(!enc_stream.is_empty());

    // Decoding BEFORE feeding encoder stream hits blocked stream limit (max_blocked_streams = 0).
    let mut dec = QpackDecoder::new(4096, 0);
    let mut scratch = QpackScratch::new();
    assert_eq!(dec.decode_field_section(&field_section, &mut scratch, 65_536), Err(H3Error::QpackBlockedStreamLimit));

    // After feeding encoder stream, decoding succeeds and returns RIC > 0.
    let consumed = dec.feed_encoder_stream(&enc_stream).unwrap();
    assert_eq!(consumed, enc_stream.len());
    let ric = dec.decode_field_section(&field_section, &mut scratch, 65_536).unwrap();
    assert!(ric > 0);
    assert_eq!(scratch.len(), headers.len());
    for (h, &(en, ev)) in scratch.headers().iter().zip(headers.iter()) {
        assert_eq!(h.name.as_slice(scratch.buffer()), en);
        assert_eq!(h.value.as_slice(scratch.buffer()), ev);
    }

    // QPACK bomb guard: tiny max_field_section_size must reject.
    assert_eq!(dec.decode_field_section(&field_section, &mut scratch, 32), Err(H3Error::FieldSectionTooLarge));

    // Dynamic table capacity eviction check.
    let mut dt = QpackDynamicTable::new(128);
    dt.insert(b"k1", b"v1").unwrap();
    dt.insert(b"k2", b"v2").unwrap();
    dt.set_capacity(40).unwrap();
    assert!(dt.size() <= 40);
    assert_eq!(dt.set_capacity(256), Err(H3Error::QpackTableCapacityExceeded));
}

// ---------------------------------------------------------------------------
// 5. Core marbhttp-header-secure & body-length enforcement tests
// ---------------------------------------------------------------------------

#[test]
fn header_secure_body_secure_and_http1_bridge() {
    let cfg = SecureConfig::new();

    // Valid request -> HTTP/1.1 verified bridge.
    let mut scratch = QpackScratch::new();
    scratch.push(b":method", b"POST");
    scratch.push(b":scheme", b"https");
    scratch.push(b":authority", b"api.example.com");
    scratch.push(b":path", b"/v1/orders");
    scratch.push(b"content-length", b"11");
    scratch.push(b"te", b"trailers");
    let head = validate_h3_request(&scratch, &cfg).unwrap();
    assert_eq!(head.content_length, Some(11));
    let mut h1 = Vec::new();
    head.to_verified_http1(&scratch, &cfg, &mut h1).unwrap();
    assert!(h1.starts_with(b"POST /v1/orders HTTP/1.1\r\n"));

    // Smuggling / forbidden header rejections.
    let mut bad_te = QpackScratch::new();
    bad_te.push(b":method", b"GET");
    bad_te.push(b":scheme", b"https");
    bad_te.push(b":authority", b"example.com");
    bad_te.push(b":path", b"/");
    bad_te.push(b"transfer-encoding", b"chunked");
    assert_eq!(validate_h3_request(&bad_te, &cfg), Err(H3Error::ForbiddenHeader));

    let mut bad_upper = QpackScratch::new();
    bad_upper.push(b":method", b"GET");
    bad_upper.push(b":scheme", b"https");
    bad_upper.push(b":authority", b"example.com");
    bad_upper.push(b":path", b"/");
    bad_upper.push(b"X-Bad", b"1");
    assert_eq!(validate_h3_request(&bad_upper, &cfg), Err(H3Error::InvalidHeaderName));

    let mut bad_host = QpackScratch::new();
    bad_host.push(b":method", b"GET");
    bad_host.push(b":scheme", b"https");
    bad_host.push(b":authority", b"a.example.com");
    bad_host.push(b":path", b"/");
    bad_host.push(b"host", b"b.example.com");
    assert_eq!(validate_h3_request(&bad_host, &cfg), Err(H3Error::HeaderSecurity(SecureError::HostAuthorityMismatch)));

    // Response validation.
    let mut resp_scratch = QpackScratch::new();
    resp_scratch.push(b":status", b"200");
    resp_scratch.push(b"content-length", b"42");
    let resp = validate_h3_response(&resp_scratch, &cfg).unwrap();
    assert_eq!((resp.status, resp.content_length), (200, Some(42)));
    assert_eq!(resp.framing(RequestMethod::Other), Framing::ContentLength(42));
    assert_eq!(resp.framing(RequestMethod::Head), Framing::NoBody);
    assert_eq!(resp.framing(RequestMethod::Connect), Framing::NoBody);
    let mut r304 = QpackScratch::new();
    r304.push(b":status", b"304");
    r304.push(b"content-length", b"42");
    assert_eq!(validate_h3_response(&r304, &cfg).unwrap().framing(RequestMethod::Other), Framing::NoBody);

    // Content-Length vs DATA FIN mismatch via H3Connection.
    let mut enc = QpackEncoder::new(0, true);
    let mut hdr_block = Vec::new();
    enc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/upload"), (b"content-length", b"10")], &mut hdr_block, None);
    let mut hdr_frame = Vec::new();
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &hdr_block }, &mut hdr_frame).unwrap();

    // Premature FIN with only 4 bytes when content-length is 10 -> H3_MESSAGE_ERROR.
    let mut short_data = Vec::new();
    encode_h3_frame(&H3Frame::Data { payload: b"1234" }, &mut short_data).unwrap();
    let mut conn = H3Connection::new_established(H3Config::new());
    conn.feed_request_frame(0, &hdr_frame, false).unwrap();
    let err = conn.feed_request_frame(0, &short_data, true).unwrap_err();
    assert_eq!(err, H3Error::ContentLengthMismatch);
    assert_eq!(err.h3_error_code(), H3ErrorCode::MessageError);

    // Overflow (> content-length) -> H3_MESSAGE_ERROR.
    let mut over_data = Vec::new();
    encode_h3_frame(&H3Frame::Data { payload: b"0123456789EXTRA" }, &mut over_data).unwrap();
    let mut conn2 = H3Connection::new_established(H3Config::new());
    conn2.feed_request_frame(0, &hdr_frame, false).unwrap();
    assert_eq!(conn2.feed_request_frame(0, &over_data, true).unwrap_err(), H3Error::ContentLengthMismatch);

    // max_body enforcement (with and without content-length).
    let mut conn3 = H3Connection::new_established(H3Config::new().with_max_body(4));
    assert_eq!(conn3.feed_request_frame(0, &hdr_frame, false).unwrap_err(), H3Error::BodyTooLarge);
    let mut no_cl_blk = Vec::new();
    enc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/upload")], &mut no_cl_blk, None);
    let mut no_cl_frame = Vec::new();
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &no_cl_blk }, &mut no_cl_frame).unwrap();
    conn3.feed_request_frame(4, &no_cl_frame, false).unwrap();
    assert_eq!(conn3.feed_request_frame(4, &over_data, true).unwrap_err(), H3Error::BodyTooLarge);
}

#[derive(Default)]
struct MockTransport {
    uni_sent: Vec<(u64, Vec<u8>)>,
}

impl QuicTransport for MockTransport {
    type Error = ();

    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, Self::Error> {
        self.uni_sent.push((stream_id, data.to_vec()));
        Ok(data.len())
    }

    fn send_bidi_stream(&mut self, _stream_id: u64, data: &[u8], _fin: bool) -> Result<usize, Self::Error> {
        Ok(data.len())
    }

    fn close_connection(&mut self, _error_code: H3ErrorCode, _reason: &[u8]) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[test]
fn transport_driver_routes_uni_and_bidi_streams() {
    let mut driver = H3TransportDriver::new(H3Connection::new_established(H3Config::new()));
    driver.set_local_qpack_decoder_stream(11);
    let mut transport = MockTransport::default();

    // 1. Control stream with SETTINGS.
    let mut ctrl = Vec::new();
    UniStreamType::Control.encode(&mut ctrl).unwrap();
    encode_h3_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }], &mut ctrl).unwrap();
    let mut got_settings = false;
    driver
        .process_event(&mut transport, TransportEvent::UniStreamData { stream_id: 2, data: &ctrl, fin: false }, |ev, _| {
            if matches!(ev, H3Event::Settings(_)) {
                got_settings = true;
            }
        })
        .unwrap();
    assert!(got_settings);

    // 2. QPACK encoder stream + dynamic-table request stream -> flushes SectionAck to local decoder stream 11.
    let mut enc = QpackEncoder::new(4096, true);
    let mut enc_inst = Vec::new();
    let mut field_section = Vec::new();
    enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"h3.example.com"), (b":path", b"/hello")], &mut field_section, Some(&mut enc_inst));

    let mut qpack_uni = Vec::new();
    UniStreamType::QpackEncoder.encode(&mut qpack_uni).unwrap();
    qpack_uni.extend_from_slice(&enc_inst);
    driver.process_event(&mut transport, TransportEvent::UniStreamData { stream_id: 6, data: &qpack_uni, fin: false }, |_, _| {}).unwrap();

    let mut req_wire = Vec::new();
    encode_h3_frame(&H3Frame::Headers { encoded_field_section: &field_section }, &mut req_wire).unwrap();
    let mut got_req = false;
    driver
        .process_event(&mut transport, TransportEvent::BidiStreamData { stream_id: 0, data: &req_wire, fin: true }, |ev, conn| {
            if let H3Event::RequestHeaders { head, .. } = ev {
                assert_eq!(head.authority(conn.header_scratch()), Some(b"h3.example.com".as_slice()));
                got_req = true;
            }
        })
        .unwrap();
    assert!(got_req);
    assert_eq!(transport.uni_sent.len(), 1);
    assert_eq!(transport.uni_sent[0].0, 11);

    // Verify frame header encode/decode sanity.
    let mut fh = Vec::new();
    H3FrameHeader { frame_type: H3FrameType::Data, length: 128 }.encode(&mut fh).unwrap();
    let (parsed_fh, n) = H3FrameHeader::decode(&fh).unwrap();
    assert_eq!((parsed_fh.frame_type, parsed_fh.length, n), (H3FrameType::Data, 128, fh.len()));
}

#[test]
fn qpack_static_lookup_and_scratch_spill() {
    for (i, &(name, value)) in QPACK_STATIC_TABLE.iter().enumerate() {
        assert_eq!(crate::static_lookup(name, value), Some((i, true)));
        let (idx, exact) = crate::static_lookup(name, b"__non_matching_val__").unwrap();
        assert!(!exact);
        assert_eq!(QPACK_STATIC_TABLE[idx].0, name);
    }
    assert_eq!(crate::static_lookup(b"x-definitely-not-static", b"val"), None);

    // Exercise QpackScratch inline -> heap spill (>24 headers and >512 bytes) and clear/reuse.
    let mut scratch = QpackScratch::new();
    for i in 0..32u8 {
        let val = [b'a' + (i % 26); 24];
        scratch.push(b"x-spill-header", &val);
    }
    assert_eq!(scratch.len(), 32);
    assert!(scratch.buffer().len() > 512);
    assert_eq!(scratch.headers()[31].value.as_slice(scratch.buffer()), &[b'a' + (31 % 26); 24]);
    scratch.clear();
    assert!(scratch.is_empty());
    scratch.push(b":method", b"GET");
    assert_eq!(scratch.len(), 1);
    assert_eq!(scratch.headers()[0].value.as_slice(scratch.buffer()), b"GET");
}

#[test]
fn huffman_fast_and_slow_paths_and_dynamic_index() {
    // Roundtrip all 256 byte values (exercises 12-bit fast12, 8-bit fast8, and slow DFA/trie fallback).
    let all_bytes: Vec<u8> = (0u8..=255).collect();
    let mut enc = Vec::new();
    huffman_encode(&all_bytes, &mut enc);
    assert_eq!(enc.len(), huffman_encoded_len(&all_bytes));
    let mut dec = Vec::new();
    huffman_decode(&enc, &mut dec, 1024).unwrap();
    assert_eq!(dec, all_bytes);

    // Every short ASCII length 0..=32 (covers all padding lengths 0..=7 bits and fast8 tail).
    let sample = b"application/json; charset=utf-8!";
    for len in 0..=sample.len() {
        enc.clear();
        dec.clear();
        huffman_encode(&sample[..len], &mut enc);
        huffman_decode(&enc, &mut dec, 64).unwrap();
        assert_eq!(dec, &sample[..len]);
    }

    // Error cases: >7-bit padding, non-1 padding, embedded EOS, and max_out_len limit.
    dec.clear();
    assert_eq!(huffman_decode(&[0xff], &mut dec, 64), Err(H3Error::InvalidHuffman));
    assert_eq!(huffman_decode(&[0xff, 0xff, 0xff, 0xfc], &mut dec, 64), Err(H3Error::InvalidHuffman));
    enc.clear();
    huffman_encode(b"a", &mut enc); // 'a' = 00011 (5 bits) -> 00011_111 = 0x1f; flip last bit -> invalid padding.
    assert_eq!(huffman_decode(&[enc[0] & !1], &mut dec, 64), Err(H3Error::InvalidHuffman));
    assert_eq!(huffman_decode(&enc, &mut dec, 0), Err(H3Error::FieldSectionTooLarge));

    // QpackDynamicTable exact_index across insert, duplicate overwrite, name-only match, and eviction.
    let mut dt = QpackDynamicTable::new(160);
    let idx0 = dt.insert(b"x-key", b"val-0").unwrap();
    let idx1 = dt.insert(b"x-key", b"val-1").unwrap();
    assert_eq!(dt.find(b"x-key", b"val-0"), Some((idx0, true)));
    assert_eq!(dt.find(b"x-key", b"val-1"), Some((idx1, true)));
    assert_eq!(dt.find(b"x-key", b"other"), Some((idx1, false)));
    let idx2 = dt.insert(b"x-key", b"val-0").unwrap();
    assert_eq!(dt.find(b"x-key", b"val-0"), Some((idx2, true)));
    dt.set_capacity(48).unwrap();
    assert_eq!(dt.find(b"x-key", b"val-1"), Some((idx2, false)));
    assert_eq!(dt.find(b"x-key", b"val-0"), Some((idx2, true)));
    dt.set_capacity(0).unwrap();
    assert_eq!(dt.find(b"x-key", b"val-0"), None);
}

#[test]
fn validate_swar_and_boundary_edge_cases() {
    let mut cfg = SecureConfig::new();
    let mut s = QpackScratch::new();
    s.push(b":method", b"GET");
    s.push(b":scheme", b"https");
    s.push(b":authority", b"api.example.com");
    s.push(b":path", b"/v1/items/1234567890?a=1&b=2");
    s.push(b"x-long-val", b"0123456789abcdef\tmiddle-tab\x80obs");
    assert!(validate_h3_request(&s, &cfg).is_ok());

    // Control characters and leading/trailing OWS in values.
    for bad_val in [b" leading".as_slice(), b"trailing\t", b"01234567\x0089abcdef", b"01234567\x1f89abcdef", b"01234567\x7f89abcdef"] {
        s.clear();
        s.push(b":method", b"GET");
        s.push(b":scheme", b"https");
        s.push(b":path", b"/");
        s.push(b"x-test", bad_val);
        assert_eq!(validate_h3_request(&s, &cfg), Err(H3Error::InvalidHeaderValue));
    }

    // Underscore header name policy (strict vs relaxed).
    s.clear();
    s.push(b":method", b"GET");
    s.push(b":scheme", b"https");
    s.push(b":path", b"/");
    s.push(b"x_under", b"1");
    cfg.strict_no_underscores = true;
    assert_eq!(validate_h3_request(&s, &cfg), Err(H3Error::HeaderSecurity(SecureError::UnderscoreInHeaderName)));
    cfg.strict_no_underscores = false;
    assert!(validate_h3_request(&s, &cfg).is_ok());

    // Path SWAR boundaries (space, DEL, double slash).
    for bad_path in [b"/a b/cdefghij".as_slice(), b"/abcdefg\x7fhij", b"//double"] {
        s.clear();
        s.push(b":method", b"GET");
        s.push(b":scheme", b"https");
        s.push(b":path", bad_path);
        assert_eq!(validate_h3_request(&s, &cfg), Err(H3Error::HeaderSecurity(SecureError::MalformedRequestTarget)));
    }
}
