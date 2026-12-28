extern crate alloc;

mod common;

mod suite {

    use crate::common::{self, cli, cli_cfg, drv_tr, feed_bidi_ok, feed_uni_ok, mk_data, mk_hdrs, mk_hdrs_raw, mk_req, mk_settings, mk_uni, req4, srv, srv_cfg, MockTransport};
    use marbhttp_h3::*;
    use marbhttp_header_secure::{SecureConfig, SecureError};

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

    type HdrSlice = &'static [(&'static [u8], &'static [u8])];
    fn scratch(base: bool, hdrs: &[(&[u8], &[u8])]) -> QpackScratch {
        let mut s = QpackScratch::new();
        if base {
            req4(b"GET", b"example.com", b"/").iter().for_each(|&(k, v)| s.push(k, v));
        }
        hdrs.iter().for_each(|&(k, v)| s.push(k, v));
        s
    }
    fn mk_frame(f: H3Frame<'_>) -> Vec<u8> {
        common::mk_frame(&f)
    }
    fn mk_prio_req(element_id: u64, priority_field_value: &[u8]) -> Vec<u8> {
        mk_frame(H3Frame::PriorityUpdateRequest { element_id, priority_field_value })
    }
    fn mk_hdr_frame(enc: &mut QpackEncoder, hdrs: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut b = Vec::new();
        enc.encode_field_section(hdrs, &mut b, None);
        mk_hdrs_raw(&b)
    }
    fn mk_st(s: &[u8]) -> Vec<u8> {
        mk_hdrs(&[(b":status", s)])
    }
    fn setting(id: H3SettingId, value: u64) -> H3Setting {
        H3Setting { id, value }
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
    fn enc_pair(cap: usize, hdrs: &[(&[u8], &[u8])]) -> (Vec<u8>, Vec<u8>) {
        let (mut e, mut es, mut fs) = (QpackEncoder::new(cap, true), Vec::new(), Vec::new());
        e.encode_field_section(hdrs, &mut fs, Some(&mut es));
        (es, fs)
    }
    fn enc_einsts(insts: &[QpackEncoderInstruction]) -> Vec<u8> {
        let mut o = Vec::new();
        insts.iter().for_each(|i| encode_encoder_instruction(i, false, &mut o));
        o
    }
    fn e_cap(c: u64) -> QpackEncoderInstruction {
        QpackEncoderInstruction::SetDynamicTableCapacity(c)
    }
    fn e_lit(n: &[u8], v: &[u8]) -> QpackEncoderInstruction {
        QpackEncoderInstruction::InsertWithLiteralName { name: n.to_vec(), value: v.to_vec() }
    }
    fn e_ref(is_static: bool, name_index: u64, v: &[u8]) -> QpackEncoderInstruction {
        QpackEncoderInstruction::InsertWithNameRef { is_static, name_index, value: v.to_vec() }
    }
    fn enc_dinst(inst: QpackDecoderInstruction) -> Vec<u8> {
        let mut o = Vec::new();
        encode_decoder_instruction(inst, &mut o);
        o
    }
    fn req5<'a>(m: &'a [u8], a: &'a [u8], p: &'a [u8], k: &'a [u8], v: &'a [u8]) -> [(&'a [u8], &'a [u8]); 5] {
        [(b":method", m), (b":scheme", b"https"), (b":authority", a), (b":path", p), (k, v)]
    }
    fn hdrs_eq(sc: &QpackScratch, exp: &[(&[u8], &[u8])]) {
        assert_eq!(sc.iter().collect::<Vec<_>>(), exp);
    }
    fn feed_uni<F: FnMut(H3Event<'_>, &H3Connection)>(d: &mut H3TransportDriver, t: &mut MockTransport, stream_id: u64, data: &[u8], fin: bool, cb: F) -> Result<(), H3Error> {
        d.process_event(t, TransportEvent::UniStreamData { stream_id, data, fin }, cb)
    }
    fn feed_bidi<F: FnMut(H3Event<'_>, &H3Connection)>(d: &mut H3TransportDriver, t: &mut MockTransport, stream_id: u64, data: &[u8], fin: bool, cb: F) -> Result<(), H3Error> {
        d.process_event(t, TransportEvent::BidiStreamData { stream_id, data, fin }, cb)
    }
    fn flush_all(d: &mut H3TransportDriver, t: &mut MockTransport) {
        while d.has_pending_writes() {
            d.flush_pending(t).unwrap();
        }
    }
    fn huf_rt(sample: &[u8], limit: usize) {
        let (mut e, mut d) = (Vec::new(), Vec::new());
        huffman_encode(sample, &mut e);
        huffman_decode(&e, &mut d, limit).unwrap();
        assert_eq!((e.len(), d.as_slice()), (huffman_encoded_len(sample), sample));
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
        lc.on_path_challenge().unwrap();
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
        assert!(got_req && transport.uni.len() == 2 && transport.uni.iter().all(|(id, _)| *id == 11));
        let mut fh = Vec::new();
        H3FrameHeader { frame_type: H3FrameType::Data, length: 128 }.encode(&mut fh).unwrap();
        assert_eq!(H3FrameHeader::decode(&fh).unwrap(), (H3FrameHeader { frame_type: H3FrameType::Data, length: 128 }, fh.len()));
    }
    #[test]
    fn quic_anti_amplification_and_lifecycle_error_paths() {
        let forged_init = QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: b"12345678", scid: b"abcd", token: b"forged-unverified-token", payload_len: 1150, pn_len: 2 };
        let empty_init = QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: b"12345678", scid: b"abcd", token: b"", payload_len: 1170, pn_len: 2 };
        let mut lc = QuicLifecycle::default();
        lc.on_client_initial(MIN_INITIAL_DATAGRAM_LEN, &forged_init).unwrap();
        assert_eq!((lc.address_validated(), lc.remaining_amplification_budget(), lc.record_sent_bytes(3601)), (false, 3600, Err(H3Error::AntiAmplificationLimit)));
        for (hdr, verified, exp_validated) in [(&forged_init, false, false), (&empty_init, true, false), (&forged_init, true, true)] {
            let mut s = QuicLifecycle::default();
            s.on_client_initial_with_verified_token(MIN_INITIAL_DATAGRAM_LEN, hdr, verified).unwrap();
            assert_eq!(s.address_validated(), exp_validated);
            assert_eq!(s.remaining_amplification_budget() == u64::MAX, exp_validated);
        }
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
        let dup_stream = enc_einsts(&[QpackEncoderInstruction::Duplicate(0), QpackEncoderInstruction::InsertWithNameRef { is_static: false, name_index: 1, value: b"v2".to_vec() }]);
        assert_eq!((dec.feed_encoder_stream(&dup_stream).unwrap(), dec.dynamic_table().insert_count(), dec.dynamic_table().get_absolute(4)), (dup_stream.len(), 5, Some((b"x-h2".as_slice(), b"v2".as_slice()))));
        for bad_enc in [&[0x1eu8][..], &[0xbf, 0x00, 0x00][..]] {
            err_code!(QpackDecoder::new(64, 0).feed_encoder_stream(bad_enc), H3Error::QpackEncoderStreamError, H3ErrorCode::QpackEncoderStreamError);
        }
        assert_eq!(decode_decoder_instruction(&[0x00]), Err(H3Error::QpackDecoderStreamError));
        let mut dt = QpackDynamicTable::new(128);
        for i in 0..80u32 {
            let (k, v) = (format!("x-k{i:02}").into_bytes(), format!("val-{i:04}").into_bytes());
            let abs = dt.insert(&k, &v).unwrap();
            assert!(abs == i as u64 && dt.get_absolute(abs) == Some((k.as_slice(), v.as_slice())) && dt.find(&k, &v) == Some((abs, true)) && dt.size() <= 128);
        }
        assert!(dt.dropped_count() > 50);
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
        let mut c = srv_cfg(H3Config::new().with_max_concurrent_streams(1));
        c.feed_request_frame(0, &req_cl5, false).unwrap();
        c.feed_request_frame(0, &data5, false).unwrap();
        c.feed_request_frame(0, &trl, false).unwrap();
        c.finish_request_stream(0).unwrap();
        assert_eq!(c.active_stream_count(), 0);
        for (tail, fin, exp) in [(&trl, false, H3Error::ContentLengthMismatch), (&grease, true, H3Error::ContentLengthMismatch), (&mk_frame(H3Frame::GoAway { id: 0 }), false, H3Error::FrameUnexpected)] {
            let mut conn = srv_cfg(H3Config::new().with_max_concurrent_streams(1));
            conn.feed_request_frame(0, &req_cl5, false).unwrap();
            conn.feed_request_frame(0, &data2, false).unwrap();
            assert_eq!((conn.feed_request_frame(0, tail, fin).unwrap_err(), conn.active_stream_count()), (exp, 0));
        }
        let mut ctrl = srv();
        err_code!(
            ctrl.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::Unknown(0x21), value: 1 }, H3Setting { id: H3SettingId::Unknown(0x21), value: 2 }])),
            H3Error::SettingsError,
            H3ErrorCode::SettingsError
        );
        ctrl.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::Unknown(0x21), value: 1 }])).unwrap();
        ctrl.feed_control_frame(&mk_frame(H3Frame::GoAway { id: 8 })).unwrap();
        ctrl.feed_control_frame(&mk_frame(H3Frame::GoAway { id: 4 })).unwrap();
        err_code!(ctrl.feed_control_frame(&mk_frame(H3Frame::GoAway { id: 8 })), H3Error::IdError, H3ErrorCode::IdError);
    }
    #[test]
    fn transport_uni_dos_bound_fragmented_reassembly_and_send_response() {
        let (mut drv, mut tr) = drv_tr(srv_cfg(H3Config::new().with_max_uni_streams(4)));
        (0..4u64).for_each(|i| feed_uni_ok(&mut drv, &mut tr, 2 + i * 4, &[0x21], false).unwrap());
        assert_eq!(drv.tracked_uni_stream_count(), 4);
        err_code!(feed_uni_ok(&mut drv, &mut tr, 18, &[0x21], false), H3Error::MaxConcurrentStreamsExceeded, H3ErrorCode::ExcessiveLoad);
        (0..10u64).for_each(|i| feed_uni_ok(&mut drv, &mut tr, 102 + i * 4, &[0x21], true).unwrap());
        drv.process_event(&mut tr, TransportEvent::UniStreamClosed { stream_id: 2 }, |_, _| {}).unwrap();
        assert_eq!(drv.tracked_uni_stream_count(), 3);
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
        assert_eq!(feed_bidi_ok(&mut fdrv, &mut ftr, 4, &[0x00, 0x05, b'a'], false), Err(H3Error::FrameUnexpected));
        feed_bidi_ok(&mut fdrv, &mut ftr, 4, &[0x01, 0x05, b'a'], false).unwrap();
        assert_eq!(feed_bidi_ok(&mut fdrv, &mut ftr, 4, b"b", true), Err(H3Error::FrameError));
        feed_bidi_ok(&mut fdrv, &mut ftr, 8, &[0x01, 0x05, b'a'], false).unwrap();
        fdrv.reset_bidi_stream(8);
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
        assert_eq!(fdrv.send_response(&mut ftr, 4, &[(b":status", b"200")], None, true), Err(H3Error::ConnectionClosed));
    }
    #[test]
    fn rfc_9114_validation_and_error_code_matrix() {
        let cfg = SecureConfig::new();
        assert!(validate_h3_request(&scratch(false, &[(b":method", b"CONNECT"), (b":authority", b"proxy.example.com:443")]), &cfg).is_ok());
        assert!(validate_h3_request(&scratch(false, &[(b":method", b"OPTIONS"), (b":scheme", b"https"), (b":authority", b"a.example.com"), (b":path", b"*")]), &cfg).is_ok());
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
        let mut ga_wire = Vec::new();
        server.encode_goaway(8, &mut ga_wire).unwrap();
        assert_eq!(server.local_goaway_id(), Some(8));
        err_code!(server.encode_goaway(12, &mut Vec::new()), H3Error::IdError, H3ErrorCode::IdError);
        let req_wire = mk_req(b"GET", b"a.com", b"/");
        err_code!(server.feed_request_frame(8, &req_wire, true), H3Error::RequestRejected, H3ErrorCode::RequestRejected);
        assert!(matches!(server.feed_request_frame(4, &req_wire, true).unwrap().0, H3Event::RequestHeaders { stream_id: 4, .. }));
        assert!(matches!(client.feed_control_frame(&ga_wire).unwrap().0, H3Event::GoAway { id: 8 }) && client.peer_goaway_id() == Some(8));
        err_code!(client.feed_control_frame(&mk_frame(H3Frame::GoAway { id: 5 })), H3Error::IdError, H3ErrorCode::IdError);
        err_code!(client.encode_headers(8, &req4(b"GET", b"a.com", b"/"), &mut Vec::new(), None), H3Error::RequestRejected, H3ErrorCode::RequestRejected);
        assert!(client.encode_headers(4, &req4(b"GET", b"a.com", b"/"), &mut Vec::new(), None).is_ok());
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
        let mut dec = QpackDecoder::new(64, 0);
        let enc_stream = enc_einsts(&[
            QpackEncoderInstruction::SetDynamicTableCapacity(64),
            QpackEncoderInstruction::InsertWithLiteralName { name: b"x-self-key".to_vec(), value: b"0123456789abcdef".to_vec() },
            QpackEncoderInstruction::Duplicate(0),
            QpackEncoderInstruction::InsertWithNameRef { is_static: false, name_index: 0, value: b"fedcba9876543210".to_vec() },
        ]);
        assert_eq!((dec.feed_encoder_stream(&enc_stream).unwrap(), dec.dynamic_table().get_absolute(2)), (enc_stream.len(), Some((b"x-self-key".as_slice(), b"fedcba9876543210".as_slice()))));
        let (_, fs) = enc_pair(4096, &req4(b"GET", b"cap.example.com", b"/a"));
        let (mut bdec, mut sc) = (QpackDecoder::new(4096, 4).with_max_blocked_bytes(fs.len() * 16), QpackScratch::new());
        for _ in 0..8 {
            assert!(matches!(bdec.decode_field_section_or_block(0, &fs, &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { .. }));
        }
        err_code!(bdec.decode_field_section_or_block(0, &fs, &mut sc, 65_536), H3Error::QpackBlockedStreamLimit, H3ErrorCode::QpackDecompressionFailed);
        let mut bdec_bytes = QpackDecoder::new(4096, 4).with_max_blocked_bytes(fs.len());
        assert!(matches!(bdec_bytes.decode_field_section_or_block(0, &fs, &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { .. }));
        err_code!(bdec_bytes.decode_field_section_or_block(4, &fs, &mut sc, 65_536), H3Error::QpackBlockedStreamLimit, H3ErrorCode::QpackDecompressionFailed);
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
        let ok64: Vec<H3Setting> = (0..64u64).map(|i| H3Setting { id: H3SettingId::Unknown(0x21 + 0x1f * i), value: i }).collect();
        let mut bad65 = ok64.clone();
        bad65.push(H3Setting { id: H3SettingId::Unknown(0x21 + 0x1f * 64), value: 64 });
        assert!(srv().feed_control_frame(&mk_settings(&ok64)).is_ok());
        err_code!(srv().feed_control_frame(&mk_settings(&bad65)), H3Error::SettingsError, H3ErrorCode::SettingsError);
        let mut client = cli_cfg(H3Config::new());
        client.register_request_method(0, RequestMethod::Head);
        let head_resp = mk_hdr_frame(&mut QpackEncoder::new(0, true), &[(b":status", b"200"), (b"content-length", b"1000")]);
        assert!(matches!(client.feed_response_frame(0, &head_resp, true).unwrap().0, H3Event::Response { stream_id: 0, head, fin: true } if head.content_length == Some(1000)) && client.active_stream_count() == 0);
    }
    #[test]
    fn p1_transport_partial_writes_concurrency_coalesced_blocked_and_streaming() {
        let (mut cdrv, mut ctr) = (H3TransportDriver::new(cli_cfg(H3Config::new())), MockTransport { max_chunk: Some(2), ..Default::default() });
        let (mut sdrv, mut str_tr) = (H3TransportDriver::new(srv_cfg(H3Config::new().with_qpack_blocked_streams(4))), MockTransport { max_chunk: Some(2), ..Default::default() });
        cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
        sdrv.set_local_qpack_decoder_stream(11);
        cdrv.send_request(&mut ctr, 0, &req4(b"POST", b"part.test", b"/p"), Some(b"hello"), false).unwrap();
        cdrv.send_trailers(&mut ctr, 0, &[(b"x-t", b"1")]).unwrap();
        let (mut zdrv, mut ztr) = drv_tr(cli());
        zdrv.send_request(&mut ztr, 4, &req4(b"POST", b"part.test", b"/z"), None, false).unwrap();
        assert_eq!(zdrv.send_data(&mut MockTransport { max_chunk: Some(0), ..Default::default() }, 4, b"x", false), Err(H3Error::BufferTooSmall));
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
        let (mut lim_drv, mut lim_tr) = drv_tr(srv_cfg(H3Config::new().with_max_concurrent_streams(1)));
        let req_wire = mk_req(b"GET", b"a.test", b"/");
        feed_bidi_ok(&mut lim_drv, &mut lim_tr, 0, &req_wire[..2], false).unwrap();
        err_code!(feed_bidi_ok(&mut lim_drv, &mut lim_tr, 4, &req_wire, true), H3Error::MaxConcurrentStreamsExceeded, H3ErrorCode::ExcessiveLoad);
        feed_bidi_ok(&mut lim_drv, &mut lim_tr, 0, &req_wire[2..], true).unwrap();
        assert_eq!(lim_drv.connection().active_stream_count(), 0);
        feed_bidi_ok(&mut lim_drv, &mut lim_tr, 4, &req_wire, true).unwrap();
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
        assert!(evs == vec![true] && saw_hdr && saw_body == b"body" && sdrv.connection().active_stream_count() == 0 && crate::common::uni_bytes(&str_tr.uni, 11).first() == Some(&0x03));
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
        let req_hdrs = req4(b"GET", b"sink.example.com", b"/v1/items");
        let mode_hdrs = [
            (b":method".as_slice(), b"GET".as_slice(), IndexingMode::Indexed),
            (b":scheme", b"https", IndexingMode::Indexed),
            (b":authority", b"sink.example.com", IndexingMode::Indexed),
            (b":path", b"/", IndexingMode::Indexed),
            (b"authorization", b"Bearer tok", IndexingMode::NeverIndexed),
        ];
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
        feed_uni(&mut sdrv, &mut str_tr, 2, &crate::common::uni_bytes(&tr.uni, 2), false, |ev, _| match ev {
            H3Event::Settings(_) => saw_settings = true,
            H3Event::GoAway { id: 0 } => saw_goaway = true,
            _ => {}
        })
        .unwrap();
        let (bidi_bytes, bidi_fin) = crate::common::bidi_stream(&tr.bidi, 0);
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
        let (mut dec, mut sc) = (QpackDecoder::new(4096, 4), QpackScratch::new());
        assert_eq!((dec.dynamic_table().capacity(), dec.dynamic_table().max_capacity()), (0, 4096));
        let raw_insert = enc_einsts(&[QpackEncoderInstruction::InsertWithLiteralName { name: b"x-early".to_vec(), value: b"1".to_vec() }]);
        err_code!(dec.feed_encoder_stream(&raw_insert), H3Error::QpackEncoderStreamError, H3ErrorCode::QpackEncoderStreamError);
        dec.feed_encoder_stream(&enc_einsts(&[QpackEncoderInstruction::SetDynamicTableCapacity(4096)])).unwrap();
        dec.feed_encoder_stream(&raw_insert).unwrap();
        assert_eq!((dec.dynamic_table().capacity(), dec.dynamic_table().insert_count()), (4096, 1));
        let (mut enc, mut enc_stream, mut fs, mut dec_stream) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new(), Vec::new());
        enc.encode_field_section_for_stream(0, &req4(b"GET", b"dup.example", b"/a"), &mut fs, Some(&mut enc_stream));
        assert_eq!(enc.duplicate(0, &mut enc_stream).unwrap(), enc.dynamic_table().insert_count() - 1);
        err_code!(enc.duplicate(999, &mut enc_stream), H3Error::QpackEncoderStreamError, H3ErrorCode::QpackEncoderStreamError);
        let mut dec2 = QpackDecoder::new(4096, 4);
        assert_eq!((dec2.feed_encoder_stream(&enc_stream).unwrap(), dec2.dynamic_table().insert_count()), (enc_stream.len(), enc.dynamic_table().insert_count()));
        let inc = dec2.emit_insert_count_increment(&mut dec_stream);
        enc.feed_decoder_stream(&dec_stream).unwrap();
        assert_eq!((inc, dec2.emit_insert_count_increment(&mut dec_stream), enc.known_received_count()), (dec2.dynamic_table().insert_count(), 0, inc));
        let orig_cap = enc.dynamic_table().capacity();
        enc.set_max_table_capacity(32, None);
        assert_eq!(enc.dynamic_table().capacity(), orig_cap);
        enc.feed_decoder_stream(&enc_dinst(QpackDecoderInstruction::SectionAck(0))).unwrap();
        enc.set_max_table_capacity(32, None);
        assert_eq!(enc.dynamic_table().capacity(), 32);
        assert_eq!(dec2.decode_field_section(&[0x04, 0x82, 0x12, 0x01, 0x05, b'/', b'p', b'o', b's', b't'], &mut sc, 65_536).unwrap(), 3);
        hdrs_eq(&sc, &[(b":authority", b"dup.example"), (b":path", b"/post")]);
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
        let empty_retry = QuicPacketHeader::Retry { version: QUIC_VERSION_1, dcid: b"\x01\x02", scid: b"\x03\x04", retry_token: b"", integrity_tag: [0xaa; 16] };
        let mut raw_empty_retry = [0xf0, 0, 0, 0, 1, 2, 1, 2, 2, 3, 4].to_vec();
        raw_empty_retry.extend_from_slice(&[0xaa; 16]);
        assert_eq!((encode_quic_packet_header(&empty_retry, &mut Vec::new()), parse_quic_packet_header(&raw_empty_retry, 2)), (Err(H3Error::InvalidQuicPacket), Err(H3Error::InvalidQuicPacket)));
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
        let mut s = srv();
        s.feed_control_frame(&mk_settings(&[])).unwrap();
        for id in [10u64, 10, 12] {
            assert_eq!(s.feed_control_frame(&mk_frame(H3Frame::MaxPushId { push_id: id })).unwrap().0, H3Event::MaxPushId { push_id: id });
        }
        err_code!(s.feed_control_frame(&mk_frame(H3Frame::MaxPushId { push_id: 11 })), H3Error::IdError, H3ErrorCode::IdError);
        for (id, value) in [(H3SettingId::Unknown(2), 0), (H3SettingId::Unknown(3), 0), (H3SettingId::Unknown(4), 0), (H3SettingId::Unknown(5), 0), (H3SettingId::EnableConnectProtocol, 2), (H3SettingId::H3Datagram, 3)] {
            assert_eq!(encode_h3_settings(&[H3Setting { id, value }], &mut Vec::new()), Err(H3Error::SettingsError));
        }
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
        let mut conn = srv_cfg(H3Config::new().with_qpack_blocked_streams(4).with_max_concurrent_streams(1));
        let bad_blocked = mk_hdrs_raw(&[0x02, 0x00, 0xff, 0x40]);
        assert_eq!((conn.feed_request_frame(0, &bad_blocked, true).unwrap().0, conn.qpack().blocked_stream_count()), (H3Event::HeadersBlocked { stream_id: 0 }, 1));
        let ok_req = mk_req(b"GET", b"ok.example", b"/");
        err_code!(conn.feed_request_frame(4, &ok_req, true), H3Error::MaxConcurrentStreamsExceeded, H3ErrorCode::ExcessiveLoad);
        conn.feed_qpack_encoder_stream(&enc_einsts(&[QpackEncoderInstruction::SetDynamicTableCapacity(4096), QpackEncoderInstruction::InsertWithLiteralName { name: b"x-k".to_vec(), value: b"v".to_vec() }])).unwrap();
        err_code!(conn.poll_unblocked().unwrap(), H3Error::QpackDecompressionFailed, H3ErrorCode::QpackDecompressionFailed);
        assert_eq!((conn.active_stream_count(), conn.qpack().blocked_stream_count()), (0, 0));
        assert!(matches!(conn.feed_request_frame(4, &ok_req, true).unwrap().0, H3Event::RequestHeaders { stream_id: 4, .. }));
        let (mut client, mut enc0) = (cli_cfg(H3Config::new().with_max_concurrent_streams(1)), QpackEncoder::new(0, true));
        assert!(matches!(client.feed_response_frame(0, &mk_hdr_frame(&mut enc0, &[(b":status", b"100")]), false).unwrap().0, H3Event::InformationalResponse { stream_id: 0, .. }));
        assert!(client.active_stream_count() == 1 && client.feed_response_frame(0, &mk_hdr_frame(&mut enc0, &[(b":status", b"999")]), true) == Err(H3Error::InvalidPseudoHeader) && client.active_stream_count() == 0);
        let mut s = srv_cfg(H3Config::new().with_qpack_blocked_streams(4));
        assert!(matches!(s.feed_request_frame(0, &mk_req(b"POST", b"t.example", b"/"), false).unwrap().0, H3Event::RequestHeaders { stream_id: 0, .. }));
        let (_, trl_fs) = enc_pair(4096, &[(b"x-trl", b"1")]);
        let blocked_trl = mk_hdrs_raw(&trl_fs);
        assert_eq!(s.feed_request_frame(0, &blocked_trl, false).unwrap().0, H3Event::HeadersBlocked { stream_id: 0 });
        err_code!(s.feed_request_frame(0, &blocked_trl, true), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
    }
    #[test]
    fn transport_backpressure_preservation_bounds_and_rfc9218_priority_scheduler() {
        let (mut drv, mut tr) = (H3TransportDriver::new(srv_cfg(H3Config::new().with_max_frame_payload_size(64))), MockTransport { stall_bidi: true, ..Default::default() });
        drv.send_response(&mut tr, 0, &[(b":status", b"200")], Some(b"first-chunk"), false).unwrap();
        assert!(drv.has_pending_writes() && drv.send_data(&mut tr, 0, &[b'x'; 65], true).is_ok() && drv.has_pending_writes());
        tr.stall_bidi = false;
        assert!(drv.flush_pending(&mut tr).unwrap() > 0 && !drv.has_pending_writes() && tr.bidi.iter().any(|(sid, b, _)| *sid == 0 && b.windows(11).any(|w| w == b"first-chunk")));
        let (enc_stream, req_fs) = enc_pair(4096, &req4(b"GET", b"ack.example", b"/1"));
        let (mut sdrv, mut str_tr) = drv_tr(srv_cfg(H3Config::new().with_qpack_blocked_streams(4)));
        feed_uni_ok(&mut sdrv, &mut str_tr, 6, &mk_uni(UniStreamType::QpackEncoder, &enc_stream), false).unwrap();
        feed_bidi(&mut sdrv, &mut str_tr, 0, &mk_hdrs_raw(&req_fs), true, |_, _| {}).unwrap();
        sdrv.set_local_qpack_decoder_stream(11);
        assert!(sdrv.flush_pending(&mut str_tr).unwrap() > 1 && str_tr.uni.iter().any(|(sid, b)| *sid == 11 && b[0] == 0x03));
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
            ((b"x_under".as_slice(), b"ok".as_slice()), &cfg_us_strict, H3Error::HeaderSecurity(SecureError::UnderscoreInHeaderName)),
            ((b"content_length", b"5"), &cfg_us_ok, H3Error::HeaderSecurity(SecureError::UnderscoreInHeaderName)),
            ((b"x-very-long-name", b"ok"), &SecureConfig::new().with_max_name(8), H3Error::HeaderSecurity(SecureError::TooLarge)),
            ((b"x-k", b"0123456789"), &SecureConfig::new().with_max_value(8), H3Error::HeaderSecurity(SecureError::TooLarge)),
            ((b"x-ows", b" leading"), &cfg_def, H3Error::InvalidHeaderValue),
            ((b"x-ows", b"trailing "), &cfg_def, H3Error::InvalidHeaderValue),
            ((b"x-ows", b"\tleadtab"), &cfg_def, H3Error::InvalidHeaderValue),
            ((b"connection", b"keep-alive"), &cfg_def, H3Error::ForbiddenHeader),
            ((b"upgrade", b"h2c"), &cfg_def, H3Error::ForbiddenHeader),
            ((b"te", b"gzip"), &cfg_def, H3Error::ForbiddenHeader),
        ] {
            assert_eq!(decode_dyn_req(&[hdr], cfg), Err(exp_err));
        }
        let (mut enc, mut conn) = (QpackEncoder::new(0, true), srv());
        conn.feed_control_frame(&mk_settings(&[])).unwrap();
        let req_dup = mk_hdr_frame(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"p.example"), (b":path", b"/"), (b"priority", b"u=1, i"), (b"priority", b"u=6")]);
        conn.feed_request_frame(0, &req_dup, false).unwrap();
        conn.feed_request_frame(4, &mk_req(b"GET", b"p.example", b"/"), false).unwrap();
        assert_eq!((conn.stream_priority(0), conn.stream_priority(4)), (H3Priority::new(1, true), H3Priority::DEFAULT));
        let (mut dec_s, mut sc_s, mut blk) = (QpackDecoder::new(0, 0), QpackScratch::new(), Vec::new());
        enc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"s.example"), (b":path", b"/"), (b"x-frame-options", b"sameorigin")], &mut blk, None);
        dec_s.decode_field_section(&blk, &mut sc_s, 65_536).unwrap();
        assert_eq!(
            (sc_s.get(3), sc_s.get(4), validate_h3_request(&sc_s, &cfg_def).unwrap().header_count),
            (Some((b":path".as_slice(), b"/".as_slice())), Some((b"x-frame-options".as_slice(), b"sameorigin".as_slice())), 5)
        );
    }
    #[test]
    fn followup_security_krc_sensitive_headers_ici_size_limit_and_error_isolation() {
        let (mut dec0, mut sc, static58_block) = (QpackDecoder::new(0, 0), QpackScratch::new(), [0x00, 0x00, 0xc0 | 58]);
        assert_eq!((dec0.decode_field_section(&static58_block, &mut sc, 100), dec0.decode_field_section(&static58_block, &mut sc, 101)), (Err(H3Error::FieldSectionTooLarge), Ok(0)));
        let (es, _) = enc_pair(256, &[(b"x-a", b"1")]);
        let mut dec_d = QpackDecoder::new(256, 0);
        dec_d.feed_encoder_stream(&es).unwrap();
        assert_eq!(dec_d.decode_field_section(&static58_block, &mut sc, 100), Err(H3Error::FieldSectionTooLarge));
        let (mut enc_krc, mut es_krc) = (QpackEncoder::new(4096, true), Vec::new());
        for i in 0..1024u32 {
            enc_krc.encode_field_section(&[(b"x-k", format!("v-{i}").as_bytes())], &mut Vec::new(), Some(&mut es_krc));
        }
        enc_krc.encode_field_section_for_stream(0, &[(b"x-k", b"v-last")], &mut Vec::new(), Some(&mut es_krc));
        let ic = enc_krc.dynamic_table().insert_count();
        assert!(ic >= 1025 && enc_krc.potentially_blocked_stream_count() == 1);
        enc_krc.apply_decoder_instruction(QpackDecoderInstruction::InsertCountIncrement(ic)).unwrap();
        assert_eq!((enc_krc.known_received_count(), enc_krc.potentially_blocked_stream_count()), (ic, 0));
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
                (b"x-api-key", b"sk_live_secret"),
                (b"X-API-Key", b"sk_mixed_secret"),
                (b"x-public", b"cacheable"),
            ],
            &mut fs_sens,
            Some(&mut es_sens),
        );
        let sens_ic = enc_sens.dynamic_table().insert_count();
        assert_eq!(enc_sens.dynamic_table().len(), 2);
        for i in 0..enc_sens.dynamic_table().len() {
            assert!(!matches!(enc_sens.dynamic_table().get_relative(sens_ic, i as u64).unwrap().0, b"authorization" | b"cookie" | b"proxy-authorization" | b"set-cookie" | b"x-api-key" | b"X-API-Key"));
        }
        let (mut cli, mut wire, mut wire2) = (cli_cfg(H3Config::new()), Vec::new(), Vec::new());
        cli.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 180 }])).unwrap();
        assert_eq!(
            cli.encode_headers(0, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"big.example"), (b":path", b"/"), (b"x-big", &[b'a'; 120])], &mut wire, None),
            Err(H3Error::FieldSectionTooLarge)
        );
        assert_eq!(cli.encode_trailers(0, &[(b"x-tr", &[b'b'; 160])], &mut wire, None), Err(H3Error::FieldSectionTooLarge));
        let long_path = format!("/api/v1/resources/{}", "abcdefghij".repeat(12));
        cli_cfg(H3Config::new()).encode_headers(0, &req4(b"GET", b"long.example", long_path.as_bytes()), &mut wire2, None).unwrap();
        let (ev, n) = srv().feed_request_frame(0, &wire2, true).unwrap();
        assert!(wire2.len() > 70 && n == wire2.len() && matches!(ev, H3Event::RequestHeaders { stream_id: 0, fin: true, .. }));
        let (mut drv_ici, mut tr_ici) = drv_tr(srv());
        drv_ici.set_local_qpack_decoder_stream(11);
        let (mut enc_ici, mut es_ici) = (QpackEncoder::new(4096, true), Vec::new());
        enc_ici.encode_field_section(&[(b"x-preload", b"value-1"), (b"x-preload2", b"value-2")], &mut Vec::new(), Some(&mut es_ici));
        feed_uni_ok(&mut drv_ici, &mut tr_ici, 6, &mk_uni(UniStreamType::QpackEncoder, &es_ici), false).unwrap();
        let dec_bytes = crate::common::uni_bytes(&tr_ici.uni, 11);
        assert!(dec_bytes.len() >= 2 && dec_bytes[0] == 0x03);
        enc_ici.feed_decoder_stream(&dec_bytes[1..]).unwrap();
        assert_eq!(enc_ici.known_received_count(), 2);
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
        let (mut enc, mut dec, mut es, mut blk, mut sc) = (QpackEncoder::new(4096, false), QpackDecoder::new(4096, 4), Vec::new(), Vec::new(), QpackScratch::new());
        enc.encode_field_section(&[(b"x-custom", b"val-long-enough-to-exceed-limit")], &mut blk, Some(&mut es));
        dec.feed_encoder_stream(&es).unwrap();
        assert_eq!((dec.acknowledged_insert_count(), dec.decode_field_section(&blk, &mut sc, 16), dec.acknowledged_insert_count()), (0, Err(H3Error::FieldSectionTooLarge), 0));
        assert_eq!((dec.decode_field_section(&blk, &mut sc, 1024), dec.acknowledged_insert_count()), (Ok(1), 0));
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
        let (ok_ctrl, bad_ctrl) = (mk_uni(UniStreamType::Control, &mk_settings(&[])), mk_uni(UniStreamType::Control, &mk_data(b"x")));
        let (mut drv_conn, mut tr_conn) = drv_tr(srv());
        assert_eq!(drv_conn.process_event(&mut tr_conn, TransportEvent::HandshakeAlpn { alpn: b"h2" }, |_, _| {}), Err(H3Error::InvalidAlpn));
        assert!(tr_conn.closed == vec![H3ErrorCode::GeneralProtocolError] && tr_conn.resets.is_empty() && tr_conn.stopped.is_empty());
        let ((mut drv_ctrl, mut tr_ctrl), (mut drv_crit, mut tr_crit)) = (drv_tr(srv()), drv_tr(srv()));
        assert_eq!((feed_uni_ok(&mut drv_ctrl, &mut tr_ctrl, 2, &bad_ctrl, false), tr_ctrl.closed), (Err(H3Error::MissingSettings), vec![H3ErrorCode::MissingSettings]));
        feed_uni_ok(&mut drv_crit, &mut tr_crit, 2, &ok_ctrl, false).unwrap();
        assert_eq!((drv_crit.process_event(&mut tr_crit, TransportEvent::UniStreamClosed { stream_id: 2 }, |_, _| {}), tr_crit.closed), (Err(H3Error::ClosedCriticalStream), vec![H3ErrorCode::ClosedCriticalStream]));
        let (mut drv_stream, mut tr_stream) = (H3TransportDriver::new(srv()), MockTransport { stall_bidi: true, ..Default::default() });
        feed_uni_ok(&mut drv_stream, &mut tr_stream, 2, &ok_ctrl, false).unwrap();
        let bad_hdrs = mk_hdr_frame(&mut QpackEncoder::new(0, false), &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"err.example"), (b":path", b"/"), (b"connection", b"keep-alive")]);
        drv_stream.send_response(&mut tr_stream, 0, &[(b":status", b"200")], None, false).unwrap();
        assert!(drv_stream.has_pending_writes() && feed_bidi_ok(&mut drv_stream, &mut tr_stream, 0, &bad_hdrs, true) == Err(H3Error::ForbiddenHeader));
        assert!(tr_stream.resets == vec![(0, H3ErrorCode::MessageError)] && tr_stream.stopped == vec![(0, H3ErrorCode::MessageError)] && tr_stream.closed.is_empty() && !drv_stream.has_pending_writes());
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
        let iters = if cfg!(debug_assertions) { 400u64 } else { 2000u64 };
        for i in 0..iters {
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
        let (mut enc, mut enc_stream, mut blocked_fs, mut dec, mut sc) = (QpackEncoder::new(128, false), Vec::new(), Vec::new(), QpackDecoder::new(128, 4), QpackScratch::new());
        enc.encode_field_section(&[(b"x-r", b"g")], &mut blocked_fs, Some(&mut enc_stream));
        assert_eq!(dec.decode_field_section_or_block(0, &blocked_fs, &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { required_insert_count: 1 });
        let mut batch = enc_einsts(&[e_cap(128), e_lit(b"x-r", b"g")]);
        (1..8u8).for_each(|i| batch.extend_from_slice(&enc_einsts(&[e_lit(b"k", &[b'0' + i])])));
        batch.extend_from_slice(&enc_einsts(&[e_lit(b"x-r", b"admin")]));
        dec.feed_encoder_stream(&batch).unwrap();
        assert_eq!(dec.dynamic_table().insert_count(), 9);
        err_code!(dec.pop_unblocked(&mut sc).unwrap(), H3Error::QpackDecompressionFailed, H3ErrorCode::QpackDecompressionFailed);
        let mut dec_ok = QpackDecoder::new(128, 4);
        assert_eq!(dec_ok.decode_field_section_or_block(4, &blocked_fs, &mut sc, 65_536).unwrap(), QpackDecodeStatus::Blocked { required_insert_count: 1 });
        dec_ok.feed_encoder_stream(&enc_einsts(&[e_cap(128), e_lit(b"x-r", b"g"), e_lit(b"k", b"1"), e_lit(b"k", b"2")])).unwrap();
        assert!(dec_ok.pop_unblocked(&mut sc).unwrap().unwrap() == (4, 1) && sc.iter().any(|(n, v)| n == b"x-r" && v == b"g"));
    }
    #[test]
    fn cycle16_post_trailer_data_and_priority_exhaustion() {
        let (mut conn, req_hdrs, data_frame, static_tr) = (srv_cfg(H3Config::new().with_qpack_blocked_streams(4)), mk_req(b"POST", b"tr.test", b"/"), mk_data(b"after-trailer"), mk_hdrs(&[(b"x-t", b"1")]));
        let tr_frame = mk_hdrs_raw(&enc_pair(4096, &[(b"x-trailer-dyn", b"v1")]).1);
        conn.feed_request_frame(0, &req_hdrs, false).unwrap();
        assert!(matches!(conn.feed_request_frame(0, &tr_frame, false).unwrap().0, H3Event::HeadersBlocked { stream_id: 0 }));
        err_code!(conn.feed_request_frame(0, &data_frame, true), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
        assert_eq!(conn.active_stream_count(), 0);
        conn.feed_request_frame(4, &req_hdrs, false).unwrap();
        assert!(matches!(conn.feed_request_frame(4, &tr_frame, false).unwrap().0, H3Event::HeadersBlocked { stream_id: 4 }));
        err_code!(conn.feed_request_data_chunk(4, b"after-trailer", true), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
        assert_eq!(conn.active_stream_count(), 0);
        conn.feed_request_frame(8, &req_hdrs, false).unwrap();
        conn.feed_request_frame(8, &static_tr, false).unwrap();
        err_code!(conn.feed_request_frame(8, &data_frame, true), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
        let mut pconn = srv_cfg(H3Config::new().with_max_concurrent_streams(2));
        pconn.feed_control_frame(&mk_settings(&[])).unwrap();
        pconn.feed_request_frame(0, &req_hdrs, false).unwrap();
        pconn.feed_control_frame(&mk_prio_req(0, b"u=0, i")).unwrap();
        assert_eq!(pconn.stream_priority(0), H3Priority::new(0, true));
        (1..=100u64).for_each(|i| {
            pconn.feed_control_frame(&mk_prio_req(i * 4, b"u=7")).unwrap();
        });
        pconn.feed_control_frame(&mk_prio_req(4, b"u=1, i")).unwrap();
        pconn.encode_goaway(8, &mut Vec::new()).unwrap();
        pconn.feed_control_frame(&mk_prio_req(800, b"u=2")).unwrap();
        assert_eq!((pconn.stream_priority(0), pconn.stream_priority(4), pconn.stream_priority(800)), (H3Priority::new(0, true), H3Priority::new(1, true), H3Priority::DEFAULT));
    }
    #[test]
    fn cycle16_transport_driver_o1_prio_qpack_backpressure_and_head() {
        let (mut drv, mut tr) = (H3TransportDriver::new(srv()), MockTransport { stall_bidi: true, ..Default::default() });
        drv.connection_mut().feed_control_frame(&mk_settings(&[])).unwrap();
        for (id, p, b1, b2) in [(0u64, b"u=5".as_slice(), b"low-1".as_slice(), b"low-2".as_slice()), (4, b"u=0", b"high-1", b"high-2")] {
            drv.connection_mut().feed_control_frame(&mk_prio_req(id, p)).unwrap();
            drv.send_response(&mut tr, id, &[(b":status", b"200")], Some(b1), false).unwrap();
            drv.send_data(&mut tr, id, b2, true).unwrap();
        }
        (tr.stall_bidi, tr.max_chunk) = (false, Some(3));
        assert!(drv.flush_pending(&mut tr).unwrap() > 0 && tr.bidi[0].0 == 4);
        let before_s4 = tr.bidi.iter().filter(|(id, _, _)| *id == 4).count();
        drv.reset_bidi_stream(4);
        tr.max_chunk = None;
        drv.flush_pending(&mut tr).unwrap();
        assert!(!drv.has_pending_writes() && tr.bidi.iter().filter(|(id, _, _)| *id == 4).count() == before_s4 && tr.bidi.iter().any(|(id, _, fin)| *id == 0 && *fin));
        let (mut cdrv, mut ctr) = (H3TransportDriver::new(cli_cfg(H3Config::new().with_qpack_max_table_capacity(4096))), MockTransport { max_chunk: Some(1), ..Default::default() });
        let (mut sdrv, mut str_tr) = drv_tr(srv_cfg(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(8)));
        cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
        sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
        feed_uni_ok(&mut sdrv, &mut str_tr, 2, &crate::common::uni_bytes(&ctr.uni, 2), false).unwrap();
        feed_uni_ok(&mut cdrv, &mut ctr, 3, &crate::common::uni_bytes(&str_tr.uni, 3), false).unwrap();
        cdrv.set_local_qpack_encoder_stream(6);
        for i in 0..8u64 {
            let val = format!("dynamic-val-{i}-{}", "x".repeat(40));
            cdrv.send_request(&mut ctr, i * 4, &req5(b"GET", b"bp.test", b"/", b"x-bp", val.as_bytes()), None, true).unwrap();
        }
        ctr.max_chunk = None;
        flush_all(&mut cdrv, &mut ctr);
        let enc_bytes = crate::common::uni_bytes(&ctr.uni, 6);
        if !enc_bytes.is_empty() {
            feed_uni_ok(&mut sdrv, &mut str_tr, 6, &enc_bytes, false).unwrap();
        }
        let mut decoded_reqs = 0usize;
        for i in 0..8u64 {
            let sid = i * 4;
            feed_bidi(&mut sdrv, &mut str_tr, sid, &crate::common::bidi_stream(&ctr.bidi, sid).0, true, |ev, _| decoded_reqs += usize::from(matches!(ev, H3Event::RequestHeaders { .. }))).unwrap();
        }
        assert_eq!(decoded_reqs, 8);
        let (mut ddrv, mut dtr) = (H3TransportDriver::new(srv_cfg(H3Config::new().with_max_field_section_size(512).with_qpack_max_table_capacity(128))), MockTransport { max_chunk: Some(4), ..Default::default() });
        ddrv.set_local_qpack_decoder_stream(11);
        let (des, dfs) = enc_pair(128, &req5(b"GET", b"a.test", b"/", b"x-d", b"1"));
        ddrv.connection_mut().feed_qpack_encoder_stream(&des).unwrap();
        let dfrm = mk_hdrs_raw(&dfs);
        (0..350u64).for_each(|i| {
            ddrv.connection_mut().feed_request_frame(i * 4, &dfrm, true).unwrap();
        });
        assert!(ddrv.flush_pending(&mut dtr).unwrap() > 0);
        flush_all(&mut ddrv, &mut dtr);
        let sent_dec = crate::common::uni_bytes(&dtr.uni, 11);
        assert!(sent_dec[0] == 0x03 && sent_dec.len() > 600);
        let ((mut hcli, mut htr), head_resp, mut got_head_fin) = (drv_tr(cli()), mk_hdrs(&[(b":status", b"200"), (b"content-length", b"4096")]), false);
        hcli.send_request(&mut htr, 0, &req4(b"HEAD", b"head.test", b"/1"), None, true).unwrap();
        feed_bidi(&mut hcli, &mut htr, 0, &head_resp, true, |ev, _| {
            got_head_fin = matches!(ev, H3Event::Response { stream_id: 0, head, fin: true }
        if head.content_length == Some(4096))
        })
        .unwrap();
        assert!(got_head_fin && hcli.connection().active_stream_count() == 0);
        hcli.send_request(&mut htr, 4, &req4(b"HEAD", b"head.test", b"/2"), None, true).unwrap();
        feed_bidi_ok(&mut hcli, &mut htr, 4, &head_resp, false).unwrap();
        feed_bidi_ok(&mut hcli, &mut htr, 4, &[], true).unwrap();
        assert_eq!(hcli.connection().active_stream_count(), 0);
        hcli.send_request(&mut htr, 8, &req4(b"HEAD", b"head.test", b"/3"), None, true).unwrap();
        feed_bidi_ok(&mut hcli, &mut htr, 8, &head_resp, false).unwrap();
        err_code!(feed_bidi_ok(&mut hcli, &mut htr, 8, &mk_data(b"oops"), true), H3Error::ContentLengthMismatch, H3ErrorCode::MessageError);
    }
    #[test]
    fn cycle16_request_control_frame_errors_zero_rtt_datagrams_and_qpack_dyn() {
        let mut raw_conn = srv();
        for frame_ty in [0x03u64, 0x04, 0x05, 0x07, 0x0d, 0x0f0700, 0x0f0701] {
            let mut wire = Vec::new();
            encode_varint_vec(frame_ty, &mut wire).unwrap();
            wire.extend_from_slice(&[1, 0xc0]);
            err_code!(raw_conn.feed_request_frame(0, &wire, false), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
            let (mut drv, mut tr) = drv_tr(srv());
            err_code!(feed_bidi_ok(&mut drv, &mut tr, 0, &wire, false), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
        }
        let mut zcli = cli_cfg(H3Config::new().with_enable_h3_datagram(true));
        let saved = PeerSettings::new().with_qpack_max_table_capacity(4096).with_max_field_section_size(Some(16_384)).with_qpack_blocked_streams(8).with_enable_connect_protocol(true).with_h3_datagram(true);
        zcli.restore_zero_rtt_settings(saved).unwrap();
        assert!(zcli.zero_rtt_peer_settings() == Some(saved) && !zcli.remote_settings_received() && zcli.peer_settings() == saved);
        for downgrade in [mk_settings_5(2048, 16_384, 8, 1, 1), mk_settings_5(4096, 8192, 8, 1, 1), mk_settings_5(4096, 16_384, 4, 1, 1), mk_settings_5(4096, 16_384, 8, 0, 1), mk_settings_5(4096, 16_384, 8, 1, 0)] {
            let mut c = cli();
            c.restore_zero_rtt_settings(saved).unwrap();
            err_code!(c.feed_control_frame(&downgrade), H3Error::SettingsError, H3ErrorCode::SettingsError);
        }
        zcli.feed_control_frame(&mk_settings_5(4096, 32_768, 16, 1, 1)).unwrap();
        assert!(zcli.remote_settings_received() && zcli.peer_settings().qpack_max_table_capacity == 4096);
        err_code!(zcli.restore_zero_rtt_settings(saved), H3Error::SettingsError, H3ErrorCode::SettingsError);
        let (mut dg_wire, mut srv_dg) = (Vec::new(), srv_cfg(H3Config::new().with_enable_h3_datagram(true)));
        encode_h3_datagram(0, b"early-dg", &mut dg_wire).unwrap();
        assert!(!srv_dg.remote_settings_received() && srv_dg.feed_datagram(&dg_wire).unwrap() == H3Event::Datagram { stream_id: 0, payload: b"early-dg" });
        srv_dg.feed_control_frame(&mk_settings(&[])).unwrap();
        err_code!(srv_dg.feed_datagram(&dg_wire), H3Error::SettingsError, H3ErrorCode::SettingsError);
        err_code!(srv().feed_datagram(&dg_wire), H3Error::SettingsError, H3ErrorCode::SettingsError);
        assert_eq!(MockTransport::default().max_datagram_size(), None);
        let (mut qenc, mut qdec, mut es, mut fs, mut sc) = (QpackEncoder::new(256, true), QpackDecoder::new(256, 4), Vec::new(), Vec::new(), QpackScratch::new());
        qenc.encode_field_section(&[(b"x-custom-long-header-name", b"first-val")], &mut fs, Some(&mut es));
        let es_after_first = es.len();
        fs.clear();
        qenc.encode_field_section(&[(b"x-custom-long-header-name", b"second-val")], &mut fs, Some(&mut es));
        assert!(matches!(decode_encoder_instruction(&es[es_after_first..], 1024).unwrap().0, QpackEncoderInstruction::InsertWithNameRef { is_static: false, name_index: 0, .. }));
        qdec.feed_encoder_stream(&es).unwrap();
        qdec.decode_field_section(&fs, &mut sc, 65_536).unwrap();
        hdrs_eq(&sc, &[(b"x-custom-long-header-name", b"second-val")]);
        let (mut denc, mut ddec, mut des, mut dfs) = (QpackEncoder::new(256, true), QpackDecoder::new(256, 4), Vec::new(), Vec::new());
        for i in 0..4u8 {
            dfs.clear();
            denc.encode_field_section(&[(b"x-a", &[b'0' + i; 13])], &mut dfs, Some(&mut des));
        }
        let des_before_dup = des.len();
        dfs.clear();
        denc.encode_field_section(&[(b"x-a", &[b'0'; 13])], &mut dfs, Some(&mut des));
        assert!(matches!(decode_encoder_instruction(&des[des_before_dup..], 1024).unwrap().0, QpackEncoderInstruction::Duplicate(3)));
        ddec.feed_encoder_stream(&des).unwrap();
        ddec.decode_field_section(&dfs, &mut sc, 65_536).unwrap();
        hdrs_eq(&sc, &[(b"x-a", &[b'0'; 13])]);
    }
    #[test]
    fn cycle18_wave2b_priority_non_exhaustive_derives_and_slicesink_rollback() {
        let id_root: fn(H3Priority) -> marbhttp_header_secure::ExtensiblePriority = |p| p;
        let id_frame: fn(marbhttp_h3::frame::H3Priority) -> marbhttp_header_secure::ExtensiblePriority = |p| p;
        let p = id_root(H3Priority::new(1, true));
        assert!(
            core::any::TypeId::of::<H3Priority>() == core::any::TypeId::of::<marbhttp_header_secure::ExtensiblePriority>()
                && id_frame(p) == marbhttp_header_secure::ExtensiblePriority { urgency: 1, incremental: true }
                && H3Priority::default() == H3Priority::DEFAULT
                && H3Priority::try_parse(b"u=2, i") == Some(H3Priority::new(2, true))
                && H3Priority::parse_or_default(b"u=1\r\n") == H3Priority::DEFAULT
        );
        let mut pbuf = [0u8; 8];
        let mut psink = SliceSink::new(&mut pbuf[..5]);
        psink.try_extend_from_slice(b"pre").unwrap();
        assert_eq!((p.encode(&mut psink), psink.as_slice()), (Err(SinkOverflow), b"pre".as_slice()));
        let roles: std::collections::HashSet<H3Role> = [H3Role::Server, H3Role::Client].into_iter().collect();
        assert_eq!(roles.len(), 2);
        let ps = PeerSettings::default().with_qpack_max_table_capacity(4096).with_max_field_section_size(Some(8192)).with_qpack_blocked_streams(4).with_enable_connect_protocol(true).with_h3_datagram(true);
        let PeerSettings { qpack_max_table_capacity, max_field_section_size, qpack_blocked_streams, enable_connect_protocol, h3_datagram, .. } = ps;
        assert_eq!((qpack_max_table_capacity, max_field_section_size, qpack_blocked_streams, enable_connect_protocol, h3_datagram), (4096, Some(8192), 4, true, true));
        let (ev, tev) = (H3Event::Settings(ps), TransportEvent::HandshakeConfirmed);
        assert!(matches!(ev, H3Event::Settings(s) if s == ps) && matches!(ev, H3Event::Settings(_)) && matches!(tev, TransportEvent::HandshakeConfirmed));
        let (req_hdrs, mode_hdrs, trl_hdrs, trl_modes) = (
            req4(b"GET", b"rollback.example.com", b"/check"),
            [
                (b":method".as_slice(), b"GET".as_slice(), IndexingMode::Indexed),
                (b":scheme", b"https", IndexingMode::Indexed),
                (b":authority", b"rollback.example.com", IndexingMode::Indexed),
                (b":path", b"/", IndexingMode::Indexed),
                (b"authorization", b"Bearer secret", IndexingMode::NeverIndexed),
            ],
            [(b"x-checksum".as_slice(), b"sha256=deadbeef".as_slice())],
            [(b"x-sig".as_slice(), b"sig-value".as_slice(), IndexingMode::NeverIndexed)],
        );
        let check_prefix_rollback = |encode_fn: &dyn Fn(&mut H3Connection, &mut SliceSink<'_>) -> Result<usize, H3Error>| {
            let mut full_buf = [0u8; 256];
            let mut full_sink = SliceSink::new(&mut full_buf);
            full_sink.try_extend_from_slice(b"pre").unwrap();
            let written = encode_fn(&mut cli(), &mut full_sink).unwrap();
            assert!(written > 2 && full_sink.as_slice().starts_with(b"pre"));
            for cap in 3..(3 + written) {
                let mut small_buf = [0u8; 256];
                let mut small_sink = SliceSink::new(&mut small_buf[..cap]);
                small_sink.try_extend_from_slice(b"pre").unwrap();
                assert_eq!((encode_fn(&mut cli(), &mut small_sink), small_sink.as_slice()), (Err(H3Error::BufferTooSmall), b"pre".as_slice()));
            }
        };
        check_prefix_rollback(&|c, s| c.encode_headers(0, &req_hdrs, s, None));
        check_prefix_rollback(&|c, s| c.encode_headers_with_modes(0, &mode_hdrs, s, None));
        check_prefix_rollback(&|c, s| c.encode_trailers(0, &trl_hdrs, s, None));
        check_prefix_rollback(&|c, s| c.encode_trailers_with_modes(0, &trl_modes, s, None));
    }
    #[test]
    fn qpack_fast_huffman_and_unindexed_decoder_table_regressions() {
        let (mut enc, mut dec, mut sc, mut wire, mut ows_wire) = (QpackEncoder::new(0, true), QpackDecoder::new(4096, 0), QpackScratch::new(), Vec::new(), Vec::new());
        let hdrs: HdrSlice = &[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"api.example.com"),
            (b":path", b"/v1/orders/2026/summary?limit=50&currency=USD"),
            (b"x-short", b"ok"),
            (b"x-long", b"abcdefghijklmnopqrstuvwxyz0123456789-._~:/?#[]@!$&'()*+,;="),
            (b"x-high-bit", b"latin1-\xe9-\xff"),
        ];
        enc.encode_field_section(hdrs, &mut wire, None);
        assert_eq!(dec.decode_field_section(&wire, &mut sc, 65_536).unwrap(), 0);
        hdrs_eq(&sc, hdrs);
        enc.encode_field_section(&req5(b"GET", b"a.com", b"/", b"x-ows", b" bad "), &mut ows_wire, None);
        dec.decode_field_section(&ows_wire, &mut sc, 65_536).unwrap();
        assert!(validate_h3_request(&sc, &SecureConfig::new()) == Err(H3Error::InvalidHeaderValue) && dec.decode_field_section(&[0x00, 0x00, 0x5f, 0x00, 0x81, 0x00], &mut sc, 65_536) == Err(H3Error::InvalidHuffman));
        let mut enc_stream = Vec::new();
        for (inst, huff) in [
            (e_cap(2048), true),
            (e_ref(true, 0, b"dyn.example.com"), true),
            (e_lit(b"x-custom-huff", b"val-huff-123"), true),
            (e_lit(b"x-custom-raw", b"val-raw-456"), false),
            (e_ref(false, 1, b"val-dyn-ref"), true),
            (QpackEncoderInstruction::Duplicate(0), true),
        ] {
            encode_encoder_instruction(&inst, huff, &mut enc_stream);
        }
        let mut dyn_dec = QpackDecoder::new(2048, 0);
        assert_eq!((dyn_dec.feed_encoder_stream(&enc_stream).unwrap(), dyn_dec.dynamic_table().insert_count()), (enc_stream.len(), 5));
        for (i, exp) in [
            (0u64, (b":authority".as_slice(), b"dyn.example.com".as_slice())),
            (1, (b"x-custom-huff", b"val-huff-123")),
            (2, (b"x-custom-raw", b"val-raw-456")),
            (3, (b"x-custom-huff", b"val-dyn-ref")),
            (4, (b"x-custom-huff", b"val-dyn-ref")),
        ] {
            assert_eq!(dyn_dec.dynamic_table().get_absolute(i), Some(exp));
        }
        assert_eq!(
            (dyn_dec.dynamic_table().find(b"x-custom-raw", b"val-raw-456"), dyn_dec.dynamic_table().find(b"x-custom-huff", b"other"), dyn_dec.dynamic_table().find(b"x-missing", b"v")),
            (Some((2, true)), Some((4, false)), None)
        );
    }
    #[test]
    fn h3_conn_dos_flood_limits_and_o1_priority_eviction() {
        let (settings_wire, grease_ctrl, hdr_frame, empty_data, real_data) =
            (mk_settings(&[]), mk_frame(H3Frame::Unknown { frame_type: 0x21, payload: b"" }), mk_req(b"POST", b"dos.example.com", b"/upload"), mk_data(b""), mk_data(&[b'x'; 128]));
        let mut s = srv_cfg(H3Config::new().with_max_control_frames(4));
        assert!(matches!(s.feed_control_frame(&settings_wire).unwrap().0, H3Event::Settings(_)));
        (0..4).for_each(|_| assert!(matches!(s.feed_control_frame(&grease_ctrl).unwrap().0, H3Event::Ignored { frame_type: 0x21, .. })));
        err_code!(s.feed_control_frame(&grease_ctrl), H3Error::ControlFrameLimitExceeded, H3ErrorCode::ExcessiveLoad);
        assert!(H3Error::ControlFrameLimitExceeded.is_connection_error());
        let mut s2 = srv_cfg(H3Config::new().with_max_control_frames(3));
        assert!(matches!(s2.feed_request_frame(0, &hdr_frame, false).unwrap().0, H3Event::RequestHeaders { stream_id: 0, .. }));
        (0..3).for_each(|_| assert!(matches!(s2.feed_request_frame(0, &empty_data, false).unwrap().0, H3Event::Data { stream_id: 0, data: b"", fin: false })));
        assert!(matches!(s2.feed_request_frame(0, &real_data, false).unwrap().0, H3Event::Data { stream_id: 0, .. }));
        (0..2).for_each(|_| assert!(matches!(s2.feed_request_frame(0, &empty_data, false).unwrap().0, H3Event::Data { .. })));
        err_code!(s2.feed_request_frame(0, &empty_data, false), H3Error::ControlFrameLimitExceeded, H3ErrorCode::ExcessiveLoad);
        let mut s3 = srv_cfg(H3Config::new().with_max_control_frames(2));
        (0..2).for_each(|_| assert!(matches!(s3.feed_request_frame(0, &grease_ctrl, false).unwrap().0, H3Event::Ignored { .. })));
        assert!(matches!(s3.feed_request_frame(4, &hdr_frame, true).unwrap().0, H3Event::RequestHeaders { stream_id: 4, .. }));
        (0..2).for_each(|_| assert!(matches!(s3.feed_request_frame(0, &grease_ctrl, false).unwrap().0, H3Event::Ignored { .. })));
        err_code!(s3.feed_request_frame(0, &grease_ctrl, false), H3Error::ControlFrameLimitExceeded, H3ErrorCode::ExcessiveLoad);
        let (mut cli_c, info_frame) = (cli_cfg(H3Config::new().with_max_informational_responses(2).with_max_control_frames(10)), mk_hdrs(&[(b":status", b"103"), (b"link", b"</a.css>; rel=preload")]));
        (0..2).for_each(|_| assert!(matches!(cli_c.feed_response_frame(0, &info_frame, false).unwrap().0, H3Event::InformationalResponse { stream_id: 0, .. })));
        err_code!(cli_c.feed_response_frame(0, &info_frame, false), H3Error::ControlFrameLimitExceeded, H3ErrorCode::ExcessiveLoad);
        let mut pconn = srv_cfg(H3Config::new().with_max_concurrent_streams(16).with_max_control_frames(1_000));
        pconn.feed_control_frame(&settings_wire).unwrap();
        pconn.feed_request_frame(0, &hdr_frame, false).unwrap();
        pconn.feed_control_frame(&mk_prio_req(0, b"u=0")).unwrap();
        (1..64u64).for_each(|i| {
            pconn.feed_control_frame(&mk_prio_req(i * 4, b"u=1")).unwrap();
        });
        assert_eq!((pconn.stream_priority(0), pconn.stream_priority(4)), (H3Priority::new(0, false), H3Priority::new(1, false)));
        pconn.feed_control_frame(&mk_prio_req(256, b"u=2")).unwrap();
        assert_eq!(
            (pconn.stream_priority(0), pconn.stream_priority(4), pconn.stream_priority(8), pconn.stream_priority(256)),
            (H3Priority::new(0, false), H3Priority::DEFAULT, H3Priority::new(1, false), H3Priority::new(2, false))
        );
        pconn.finish_request_stream(0).unwrap();
        assert_eq!(pconn.stream_priority(0), H3Priority::new(0, false));
        pconn.clear_stream_priority(0);
        assert_eq!(pconn.stream_priority(0), H3Priority::DEFAULT);
    }
    #[test]
    fn h3_transport_driver_aggregate_stream_buffer_cap() {
        let (mut drv, mut tr) = drv_tr(srv_cfg(H3Config::new().with_max_frame_payload_size(4096).with_max_total_buffered_bytes(256)));
        assert_eq!(drv.buffered_stream_bytes(), 0);
        let mut partial_hdr = Vec::new();
        encode_varint_vec(H3FrameType::Headers.as_u64(), &mut partial_hdr).unwrap();
        encode_varint_vec(200, &mut partial_hdr).unwrap();
        partial_hdr.resize(100, 0x00);
        feed_bidi_ok(&mut drv, &mut tr, 0, &partial_hdr, false).unwrap();
        feed_bidi_ok(&mut drv, &mut tr, 4, &partial_hdr, false).unwrap();
        assert_eq!((drv.buffered_stream_bytes(), feed_bidi_ok(&mut drv, &mut tr, 8, &partial_hdr, false), drv.buffered_stream_bytes()), (200, Err(H3Error::FrameTooLarge), 200));
        drv.reset_bidi_stream(0);
        drv.reset_bidi_stream(4);
        assert_eq!(drv.buffered_stream_bytes(), 0);
        let (mut blocked_tr, body_150) = (MockTransport { stall_bidi: true, ..Default::default() }, [b'a'; 150]);
        drv.send_response(&mut blocked_tr, 12, &[(b":status", b"200")], Some(&body_150), true).unwrap();
        assert!(drv.buffered_stream_bytes() > 150 && drv.buffered_stream_bytes() <= 256 && drv.send_response(&mut blocked_tr, 16, &[(b":status", b"200")], Some(&body_150), true) == Err(H3Error::FrameTooLarge));
        blocked_tr.stall_bidi = false;
        drv.flush_pending(&mut blocked_tr).unwrap();
        assert_eq!(drv.buffered_stream_bytes(), 0);
    }
    #[test]
    fn cycle19_qpack_rollback_sensitive_ric_and_capacity_sync() {
        let (mut enc, mut enc_out, hdrs, mut tiny) = (QpackEncoder::new(4096, true), Vec::new(), req4(b"GET", b"rollback.example", b"/atomic"), [0u8; 3]);
        assert_eq!(enc.encode_field_section_for_stream_into(0, &hdrs, &mut SliceSink::new(&mut tiny), Some(&mut enc_out)), Err(H3Error::BufferTooSmall));
        assert_eq!((enc.dynamic_table().insert_count(), enc.dynamic_table().size(), enc_out.len(), enc.unacked_section_count()), (0, 0, 0, 0));
        let mut c_client = cli_cfg(H3Config::new().with_qpack_max_table_capacity(4096));
        c_client.feed_control_frame(&mk_settings(&[setting(H3SettingId::QpackMaxTableCapacity, 4096)])).unwrap();
        assert_eq!(c_client.encode_headers(0, &hdrs, &mut SliceSink::new(&mut tiny), Some(&mut enc_out)), Err(H3Error::BufferTooSmall));
        assert_eq!((c_client.encoder().dynamic_table().insert_count(), enc_out.len(), c_client.encoder().unacked_section_count()), (0, 0, 0));
        let (mut enc_s, mut fs_s, mut es_s, mut dec_s, mut sc) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new(), QpackDecoder::new(4096, 4), QpackScratch::new());
        let sens_modes = [
            (b"authorization".as_slice(), b"Bearer secret-token".as_slice(), IndexingMode::Indexed),
            (b"cookie", b"sid=1", IndexingMode::Indexed),
            (b"proxy-authorization", b"Basic abc", IndexingMode::Indexed),
            (b"set-cookie", b"a=1", IndexingMode::Indexed),
            (b"set-cookie", b"", IndexingMode::Indexed),
            (b"x-api-key", b"sk_live_1", IndexingMode::Indexed),
            (b"X-API-Key", b"", IndexingMode::WithoutIndexing),
        ];
        enc_s.encode_field_section_with_modes_into(&sens_modes, &mut fs_s, Some(&mut es_s)).unwrap();
        assert_eq!((enc_s.dynamic_table().insert_count(), es_s.len(), dec_s.decode_field_section(&fs_s, &mut sc, 16_384).unwrap(), sc.len(), fs_s[2] & 0xf0), (0, 0, 0, 7, 0x70));
        let (mut fs_s2, mut es_s2) = (Vec::new(), Vec::new());
        enc_s.encode_field_section_into(&[(b"authorization", b""), (b"cookie", b""), (b"set-cookie", b""), (b"x-api-key", b""), (b"X-API-Key", b"secret")], &mut fs_s2, Some(&mut es_s2)).unwrap();
        assert_eq!((enc_s.dynamic_table().insert_count(), es_s2.len(), fs_s2[2] & 0xf0, fs_s2[5] & 0xf0, fs_s2[7] & 0xf0), (0, 0, 0x70, 0x70, 0x70));
        let (mut fs_k, mut es_k) = (Vec::new(), Vec::new());
        enc_s.encode_field_section_into(&[(b"x-api-key", b"tok")], &mut fs_k, Some(&mut es_k)).unwrap();
        assert_eq!((enc_s.dynamic_table().insert_count(), es_k.len(), fs_k[2] & 0xf0), (0, 0, 0x30));
        let (mut fs_k2, mut es_k2) = (Vec::new(), Vec::new());
        enc_s.encode_field_section_into(&[(b"X-API-Key", b"tok")], &mut fs_k2, Some(&mut es_k2)).unwrap();
        assert_eq!((enc_s.dynamic_table().insert_count(), es_k2.len(), fs_k2[2] & 0xf0), (0, 0, 0x30));
        let (mut warm_fs1, mut warm_es1, mut warm_fs2, mut warm_es2, mut warm_dec) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), QpackDecoder::new(4096, 4));
        enc.encode_field_section_into(&hdrs, &mut warm_fs1, Some(&mut warm_es1)).unwrap();
        enc.encode_field_section_into(&hdrs, &mut warm_fs2, Some(&mut warm_es2)).unwrap();
        warm_dec.feed_encoder_stream(&warm_es1).unwrap();
        assert!(!warm_es1.is_empty() && warm_es2.is_empty() && warm_dec.decode_field_section(&warm_fs2, &mut sc, 16_384).unwrap() > 0);
        hdrs_eq(&sc, &hdrs);
        for bad in [&[0x02u8, 0x00, 0xd1][..], &[0x03, 0x00, 0x81]] {
            err_code!(warm_dec.decode_field_section(bad, &mut sc, 16_384), H3Error::QpackDecompressionFailed, H3ErrorCode::QpackDecompressionFailed);
        }
        assert_eq!(warm_dec.decode_field_section(&[0x03, 0x00, 0x80], &mut sc, 16_384).unwrap(), 2);
        let mut c0 = H3Connection::new(H3Config::new().with_role(H3Role::Client).with_qpack_max_table_capacity(4096));
        c0.lifecycle_mut().on_handshake_alpn(ALPN_H3).unwrap();
        c0.lifecycle_mut().on_zero_rtt_packet(&QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"\x01", scid: b"\x02", payload_len: 10, pn_len: 1 }).unwrap();
        c0.restore_zero_rtt_settings(PeerSettings::default().with_qpack_max_table_capacity(0)).unwrap();
        assert_eq!(c0.encoder().dynamic_table().capacity(), 0);
        c0.lifecycle_mut().confirm_handshake().unwrap();
        c0.feed_control_frame(&mk_settings(&[setting(H3SettingId::QpackMaxTableCapacity, 4096)])).unwrap();
        assert_eq!(c0.encoder().dynamic_table().capacity(), 4096);
        let (mut drv, mut tr) = drv_tr(c0);
        drv.set_local_qpack_encoder_stream(6);
        drv.send_request(&mut tr, 0, &hdrs, None, true).unwrap();
        let qenc_bytes = crate::common::uni_bytes(&tr.uni, 6);
        let mut peer_dec = QpackDecoder::new(4096, 4);
        peer_dec.feed_encoder_stream(&qenc_bytes[1..]).unwrap();
        assert!(!qenc_bytes.is_empty() && qenc_bytes[0] == 0x02 && peer_dec.dynamic_table().capacity() == 4096);
    }
    #[test]
    fn cycle19_transport_fin_backpressure_send_data_and_error_flush() {
        let mut drv = H3TransportDriver::new(srv_cfg(H3Config::new().with_max_total_buffered_bytes(160).with_qpack_blocked_streams(4)));
        drv.set_local_qpack_decoder_stream(11);
        let mut tr = MockTransport { block_fin: true, max_dgram: Some(64), ..Default::default() };
        drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();
        assert!(drv.send_data(&mut tr, 0, b"", true).unwrap() == 0 && drv.has_pending_writes() && !tr.fin_delivered);
        let calls_before = tr.bidi_calls;
        assert_eq!((drv.send_data(&mut tr, 0, b"after-fin", false), tr.bidi_calls), (Err(H3Error::FrameUnexpected), calls_before));
        tr.block_fin = false;
        drv.flush_pending(&mut tr).unwrap();
        assert!(!drv.has_pending_writes() && tr.fin_delivered);
        drv.send_response(&mut tr, 12, &[(b":status", b"200")], None, false).unwrap();
        tr.stall_bidi = true;
        drv.send_response(&mut tr, 4, &[(b":status", b"200")], Some(&[b'x'; 100]), false).unwrap();
        let calls_before_cap = tr.bidi_calls;
        assert_eq!((drv.send_data(&mut tr, 12, &[b'y'; 100], false), tr.bidi_calls), (Err(H3Error::FrameTooLarge), calls_before_cap));
        tr.stall_bidi = false;
        drv.flush_pending(&mut tr).unwrap();
        let (mut qenc, mut qes, mut blk) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
        qenc.encode_field_section_for_stream(8, &req5(b"GET", b"cancel.example", b"/", b"connection", b"keep-alive"), &mut blk, Some(&mut qes));
        feed_uni_ok(&mut drv, &mut tr, 2, &mk_uni(UniStreamType::QpackEncoder, &qes), false).unwrap();
        tr.uni.clear();
        assert!(feed_bidi_ok(&mut drv, &mut tr, 8, &mk_hdrs_raw(&blk), true).unwrap_err().is_stream_error());
        assert_eq!(decode_decoder_instruction(&crate::common::uni_bytes(&tr.uni, 11)).unwrap().0, QpackDecoderInstruction::StreamCancellation(8));
        let mut dg_conn = srv_cfg(H3Config::new().with_enable_h3_datagram(true));
        dg_conn.feed_control_frame(&mk_settings(&[setting(H3SettingId::H3Datagram, 1)])).unwrap();
        let mut dg_drv = H3TransportDriver::new(dg_conn);
        assert!(dg_drv.send_datagram(&mut tr, 0, &[0u8; 80]) == Err(H3Error::FrameTooLarge) && dg_drv.send_datagram(&mut tr, 0, &[0u8; 16]).is_ok());
    }
    #[test]
    fn cycle19_h3_rfc_validation_priority_push_blocked_fin_dgram_and_frame_len() {
        let mut s = srv();
        s.feed_control_frame(&mk_settings(&[])).unwrap();
        let (pu0, pu2, pu3) = (
            mk_frame(H3Frame::PriorityUpdatePush { element_id: 0, priority_field_value: b"u=1" }),
            mk_frame(H3Frame::PriorityUpdatePush { element_id: 2, priority_field_value: b"u=1" }),
            mk_frame(H3Frame::PriorityUpdatePush { element_id: 3, priority_field_value: b"u=1" }),
        );
        err_code!(s.feed_control_frame(&pu0), H3Error::IdError, H3ErrorCode::IdError);
        s.feed_control_frame(&mk_frame(H3Frame::MaxPushId { push_id: 2 })).unwrap();
        s.feed_control_frame(&pu0).unwrap();
        s.feed_control_frame(&pu2).unwrap();
        err_code!(s.feed_control_frame(&pu3), H3Error::IdError, H3ErrorCode::IdError);
        let (mut qenc, mut qes, mut blk, mut bs) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new(), srv_cfg(H3Config::new().with_qpack_blocked_streams(4)));
        qenc.encode_field_section_for_stream(0, &req4(b"GET", b"fin-blocked.example", b"/"), &mut blk, Some(&mut qes));
        assert!(matches!(bs.feed_request_frame(0, &mk_hdrs_raw(&blk), false).unwrap().0, H3Event::HeadersBlocked { stream_id: 0 }));
        bs.finish_request_stream(0).unwrap();
        bs.feed_qpack_encoder_stream(&qes).unwrap();
        assert!(matches!(bs.poll_unblocked().unwrap().unwrap(), H3Event::RequestHeaders { stream_id: 0, fin: true, .. }) && bs.active_stream_count() == 0);
        let (mut bs2, (qes2, _)) = (srv_cfg(H3Config::new().with_qpack_blocked_streams(4)), enc_pair(4096, &req4(b"GET", b"bad.example", b"/")));
        assert!(matches!(bs2.feed_request_frame(4, &mk_hdrs_raw(&[0x02, 0x00, 0xd1]), true).unwrap().0, H3Event::HeadersBlocked { stream_id: 4 }));
        bs2.feed_qpack_encoder_stream(&qes2).unwrap();
        assert!(bs2.poll_unblocked().unwrap() == Err(H3Error::QpackDecompressionFailed) && bs2.active_stream_count() == 0 && bs2.poll_unblocked().is_none());
        assert_eq!(decode_decoder_instruction(&bs2.take_decoder_stream_bytes()).unwrap().0, QpackDecoderInstruction::StreamCancellation(4));
        let init_conn = H3Connection::new(H3Config::new().with_enable_h3_datagram(true));
        assert_eq!(init_conn.feed_datagram(&[0x00, b'a']), Err(H3Error::InvalidEncryptionState));
        assert_eq!(H3TransportDriver::new(init_conn).send_datagram(&mut MockTransport::default(), 0, b"a"), Err(H3Error::InvalidEncryptionState));
        let mut closed_cli = cli();
        closed_cli.lifecycle_mut().on_connection_close(&ConnectionCloseFrame::Application { error_code: 0, reason: b"" });
        assert_eq!(closed_cli.encode_headers(0, &req4(b"HEAD", b"closed.example", b"/"), &mut Vec::new(), None), Err(H3Error::ConnectionClosed));
        let mut big_frame = Vec::new();
        encode_varint_vec(H3FrameType::Data.as_u64(), &mut big_frame).unwrap();
        encode_varint_vec(1u64 << 33, &mut big_frame).unwrap();
        assert_eq!(parse_h3_frame(&big_frame, 65_536), Err(H3Error::FrameTooLarge));
    }
    #[test]
    fn unbounded_established_connect_tunnels_exceeding_max_body() {
        let data_1mib = mk_data(&vec![0xABu8; 1024 * 1024]);
        let connect_req = mk_hdrs(&[(b":method", b"CONNECT"), (b":authority", b"tunnel.example:443")]);
        let (mut s, mut total_rx) = (srv(), 0usize);
        s.feed_control_frame(&mk_settings(&[])).unwrap();
        assert!(matches!(s.feed_request_frame(0, &connect_req, false).unwrap().0, H3Event::RequestHeaders { stream_id: 0, fin: false, .. }));
        for i in 0..17 {
            let (ev, n) = s.feed_request_frame(0, &data_1mib, i == 16).unwrap();
            assert!(n == data_1mib.len() && matches!(ev, H3Event::Data { stream_id: 0, data, fin } if { total_rx += data.len(); fin == (i == 16) }));
        }
        assert_eq!(total_rx, 17 * 1024 * 1024);
        let small_cfg = H3Config::new().with_enable_connect_protocol(true).with_max_body(1024);
        let (mut s_ext, d_2k) = (srv_cfg(small_cfg), mk_data(&[0x5Au8; 2048]));
        s_ext.feed_control_frame(&mk_settings(&[setting(H3SettingId::EnableConnectProtocol, 1)])).unwrap();
        for (idx, proto) in [b"connect-udp".as_slice(), b"websocket", b"webtransport"].into_iter().enumerate() {
            let sid = (idx as u64) * 4;
            let ext_req = mk_hdrs(&[(b":method", b"CONNECT"), (b":protocol", proto), (b":scheme", b"https"), (b":authority", b"proxy.example"), (b":path", b"/.well-known/masque/udp/192.0.2.1/443/")]);
            assert!(matches!(s_ext.feed_request_frame(sid, &ext_req, false).unwrap().0, H3Event::RequestHeaders { .. }));
            (0..10).for_each(|j| {
                assert!(matches!(s_ext.feed_request_frame(sid, &d_2k, j == 9).unwrap().0, H3Event::Data { data, .. }
        if data.len() == 2048))
            });
        }
        assert!(matches!(s_ext.feed_request_frame(12, &mk_req(b"POST", b"proxy.example", b"/upload"), false).unwrap().0, H3Event::RequestHeaders { stream_id: 12, .. }));
        assert_eq!(s_ext.feed_request_frame(12, &mk_data(&[0x11u8; 1025]), false), Err(H3Error::BodyTooLarge));
        let (mut c, mut wire, (resp_100, resp_200, resp_403)) = (cli_cfg(H3Config::new().with_enable_connect_protocol(true)), Vec::new(), (mk_st(b"100"), mk_st(b"200"), mk_st(b"403")));
        c.feed_control_frame(&mk_settings(&[setting(H3SettingId::EnableConnectProtocol, 1)])).unwrap();
        c.encode_headers(0, &[(b":method", b"CONNECT"), (b":authority", b"tunnel.example:443")], &mut wire, None).unwrap();
        assert!(matches!(c.feed_response_frame(0, &resp_100, false).unwrap().0, H3Event::InformationalResponse { stream_id: 0, head } if head.status == 100));
        assert!(matches!(c.feed_response_frame(0, &resp_200, false).unwrap().0, H3Event::Response { stream_id: 0, .. }));
        let mut cli_rx = 0usize;
        (0..17).for_each(|i| assert!(matches!(c.feed_response_frame(0, &data_1mib, i == 16).unwrap().0, H3Event::Data { stream_id: 0, data, .. } if { cli_rx += data.len(); data.len() == 1024 * 1024 })));
        assert_eq!(cli_rx, 17 * 1024 * 1024);
        let mut c_small = cli_cfg(small_cfg);
        c_small.feed_control_frame(&mk_settings(&[setting(H3SettingId::EnableConnectProtocol, 1)])).unwrap();
        c_small.encode_headers(0, &[(b":method", b"CONNECT"), (b":authority", b"denied.example:443")], &mut Vec::new(), None).unwrap();
        c_small.encode_headers(4, &req4(b"GET", b"denied.example", b"/"), &mut Vec::new(), None).unwrap();
        assert!(matches!(c_small.feed_response_frame(0, &resp_403, false).unwrap().0, H3Event::Response { stream_id: 0, .. }));
        assert!(matches!(c_small.feed_response_frame(4, &resp_200, false).unwrap().0, H3Event::Response { stream_id: 4, .. }));
        assert_eq!((c_small.feed_response_frame(0, &mk_data(&[0x22u8; 1025]), false), c_small.feed_response_frame(4, &mk_data(&[0x33u8; 1025]), false)), (Err(H3Error::BodyTooLarge), Err(H3Error::BodyTooLarge)));
        let ((mut drv, mut tr), mut drv_rx) = (drv_tr(srv()), 0usize);
        feed_uni_ok(&mut drv, &mut tr, 2, &mk_uni(UniStreamType::Control, &mk_settings(&[])), false).unwrap();
        feed_bidi_ok(&mut drv, &mut tr, 0, &connect_req, false).unwrap();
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
        assert_eq!(CAPSULE_TYPE_DATAGRAM, 0x00);
        for payload in [b"".as_slice(), b"hello-rfc9297-datagram", &[0xEEu8; 300]] {
            let cap = Capsule::Datagram { payload };
            assert_eq!((cap.capsule_type(), cap.payload(), cap.is_unknown()), (0x00, payload, false));
            rt_wire!(cap, |c, w| assert!(encode_capsule(c, w).is_ok()), |w| decode_capsule(w, 1024));
        }
        let (mut stream, c1, c2, c3) =
            (Vec::new(), Capsule::Unknown { capsule_type: 0x21, value: b"ext-meta" }, Capsule::Datagram { payload: b"\x00udp-payload" }, Capsule::Unknown { capsule_type: 0x3fff_0001, value: b"" });
        assert_eq!((c1.capsule_type(), c1.payload(), c1.is_unknown()), (0x21, b"ext-meta".as_slice(), true));
        [&c1, &c2, &c3].iter().for_each(|c| {
            encode_capsule(c, &mut stream).unwrap();
        });
        let mut s = srv();
        s.feed_control_frame(&mk_settings(&[])).unwrap();
        s.feed_request_frame(0, &mk_hdrs(&[(b":method", b"CONNECT"), (b":authority", b"cap.example:443")]), false).unwrap();
        let cap_df = mk_data(&stream);
        let (H3Event::Data { data, .. }, _) = s.feed_request_frame(0, &cap_df, true).unwrap() else { panic!("expected Data") };
        let (mut pos, mut parsed) = (0usize, Vec::new());
        while pos < data.len() {
            let (cap, n) = decode_capsule(&data[pos..], 1024).unwrap();
            parsed.push(cap);
            pos += n;
        }
        assert_eq!((pos, parsed), (data.len(), vec![c1, c2, c3]));
        let (mut big_cap, mut huge_hdr) = (Vec::new(), Vec::new());
        encode_capsule(&Capsule::Datagram { payload: &[0x42u8; 65] }, &mut big_cap).unwrap();
        encode_varint_vec(CAPSULE_TYPE_DATAGRAM, &mut huge_hdr).unwrap();
        encode_varint_vec(1u64 << 33, &mut huge_hdr).unwrap();
        assert!(decode_capsule(&big_cap, 64) == Err(H3Error::FrameTooLarge) && decode_capsule(&big_cap, 65).is_ok() && decode_capsule(&huge_hdr, 65_536) == Err(H3Error::FrameTooLarge));
        for trunc in [&[][..], &[0x00], &[0x00, 0x05, b'a', b'b']] {
            assert_eq!(decode_capsule(trunc, 1024), Err(H3Error::Incomplete));
        }
        assert_eq!(encode_capsule(&Capsule::Unknown { capsule_type: MAX_VARINT + 1, value: b"" }, &mut Vec::new()), Err(H3Error::VarIntOverflow));
        let mut tiny = [0u8; 5];
        let mut sink = SliceSink::new(&mut tiny);
        sink.push_slice(b"ab").unwrap();
        assert_eq!((encode_capsule(&Capsule::Datagram { payload: b"1234" }, &mut sink), sink.as_slice()), (Err(H3Error::BufferTooSmall), b"ab".as_slice()));
    }
    #[test]
    fn zero_copy_payload_streaming_send_data_and_headers_backpressure() {
        let (payload_small, payload_large) = ([0x11u8; 128], (0..4096usize).map(|i| (i & 0xff) as u8).collect::<Vec<_>>());
        let (mut drv, mut tr) = drv_tr(srv());
        drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, false).unwrap();
        tr.bidi.clear();
        drv.send_data(&mut tr, 0, &payload_small, true).unwrap();
        assert_eq!((tr.bidi.len(), tr.bidi[0].1.as_slice(), tr.bidi[0].2), (1, mk_data(&payload_small).as_slice(), true));
        drv.send_response(&mut tr, 4, &[(b":status", b"200")], None, false).unwrap();
        tr.bidi.clear();
        drv.send_data(&mut tr, 4, &payload_large, true).unwrap();
        assert!(tr.bidi.len() == 2 && !tr.bidi[0].2 && tr.bidi[1].2 && crate::common::bidi_stream(&tr.bidi, 4).0 == mk_data(&payload_large));
        let (mut cdrv, mut ctr) = drv_tr(cli());
        cdrv.send_request(&mut ctr, 0, &req4(b"POST", b"zc.example", b"/upload"), Some(&payload_large), true).unwrap();
        assert!(ctr.bidi.len() == 2 && !ctr.bidi[0].2 && ctr.bidi[1].2);
        let (req_wire, _) = crate::common::bidi_stream(&ctr.bidi, 0);
        let mut peer_srv = srv();
        let (ev_h, n_h) = peer_srv.feed_request_frame(0, &req_wire, false).unwrap();
        let (ev_d, n_d) = peer_srv.feed_request_frame(0, &req_wire[n_h..], true).unwrap();
        assert!(matches!(ev_h, H3Event::RequestHeaders { stream_id: 0, .. }) && matches!(ev_d, H3Event::Data { stream_id: 0, data, fin: true } if data == payload_large.as_slice()) && n_h + n_d == req_wire.len());
        let (mut stall_drv, mut stall_tr) = (H3TransportDriver::new(srv()), MockTransport::default());
        stall_drv.send_response(&mut stall_tr, 8, &[(b":status", b"200")], None, false).unwrap();
        stall_tr.stall_bidi = true;
        assert!(stall_drv.send_data(&mut stall_tr, 8, &payload_large, true) == Err(H3Error::BufferTooSmall) && !stall_drv.has_pending_writes());
        for budget in [Some(2), Some(64)] {
            let (mut pdrv, mut ptr) = (H3TransportDriver::new(srv()), MockTransport::default());
            pdrv.send_response(&mut ptr, 8, &[(b":status", b"200")], None, false).unwrap();
            ptr.bidi.clear();
            ptr.budget = budget;
            pdrv.send_data(&mut ptr, 8, &payload_large, true).unwrap();
            assert!(pdrv.has_pending_writes());
            ptr.budget = None;
            pdrv.flush_pending(&mut ptr).unwrap();
            assert!(!pdrv.has_pending_writes() && ptr.bidi.iter().all(|(sid, _, _)| *sid == 8) && crate::common::bidi_stream(&ptr.bidi, 8) == (mk_data(&payload_large), true));
        }
        let (mut rdrv, mut rtr) = (H3TransportDriver::new(srv()), MockTransport { stall_bidi: true, ..Default::default() });
        rdrv.send_response(&mut rtr, 0, &[(b":status", b"200")], Some(&payload_large), true).unwrap();
        assert!(rdrv.has_pending_writes());
        rtr.stall_bidi = false;
        rdrv.flush_pending(&mut rtr).unwrap();
        let (resp_wire, _) = crate::common::bidi_stream(&rtr.bidi, 0);
        let mut peer_cli = cli();
        peer_cli.encode_headers(0, &req4(b"GET", b"zc.example", b"/"), &mut Vec::new(), None).unwrap();
        let (ev_rh, n_rh) = peer_cli.feed_response_frame(0, &resp_wire, false).unwrap();
        let (ev_rd, n_rd) = peer_cli.feed_response_frame(0, &resp_wire[n_rh..], true).unwrap();
        assert!(
            !rdrv.has_pending_writes()
                && matches!(ev_rh, H3Event::Response { stream_id: 0, head, .. }
        if head.status == 200)
                && matches!(ev_rd, H3Event::Data { stream_id: 0, data, fin: true } if data == payload_large.as_slice())
                && n_rh + n_rd == resp_wire.len()
        );
        let (mut cap_drv, mut cap_tr) = (H3TransportDriver::new(srv_cfg(H3Config::new().with_max_total_buffered_bytes(512))), MockTransport { stall_bidi: true, ..Default::default() });
        assert!(cap_drv.send_response(&mut cap_tr, 0, &[(b":status", b"200")], Some(&payload_large), true) == Err(H3Error::FrameTooLarge) && !cap_drv.has_pending_writes());
    }
    #[test]
    fn cycle20_qpack_smuggling_cache_huffman_blocked_and_connect_trailers() {
        let (mut dec, mut sc) = (QpackDecoder::new(4096, 0), QpackScratch::new());
        for b in 0xa0u8..=0xaf {
            err_code!(dec.decode_field_section(&[0x00, 0x00, b, 0x01, b'a'], &mut sc, 65_536), H3Error::QpackDecompressionFailed, H3ErrorCode::QpackDecompressionFailed);
        }
        let mut enc0 = QpackEncoder::new(0, true);
        let mut req_blk = Vec::new();
        enc0.encode_field_section(&req4(b"GET", b"cache.example", b"/ok"), &mut req_blk, None);
        dec.decode_field_section(&req_blk, &mut sc, 65_536).unwrap();
        assert!(validate_h3_request(&sc, &SecureConfig::new()).is_ok());
        sc.push_with_flags(b"transfer-encoding", b"chunked", false, false, false);
        assert_eq!(validate_h3_request(&sc, &SecureConfig::new()), Err(H3Error::ForbiddenHeader));
        let mut hdec = QpackDecoder::new(64, 0);
        err_code!(hdec.feed_encoder_stream(&[0x7f, 0x22, 0x00]), H3Error::QpackEncoderStreamError, H3ErrorCode::QpackEncoderStreamError);
        let mut big_enc = QpackEncoder::new(4096, true);
        let (mut big_es, mut big_fs) = (Vec::new(), Vec::new());
        let big_hdrs: Vec<(Vec<u8>, Vec<u8>)> = (0..12).map(|i| (format!("x-hdr-{i:02}").into_bytes(), vec![b'a' + (i as u8); 40])).collect();
        let big_refs: Vec<(&[u8], &[u8])> = big_hdrs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
        big_enc.encode_field_section(&big_refs, &mut big_fs, Some(&mut big_es));
        big_fs.clear();
        big_enc.encode_field_section(&big_refs[..4], &mut big_fs, Some(&mut big_es));
        let mut big_dec = QpackDecoder::new(4096, 0);
        big_dec.feed_encoder_stream(&big_es).unwrap();
        assert!(big_dec.dynamic_table().size() > 384 && big_dec.decode_field_section(&big_fs, &mut sc, 65_536).unwrap() > 0);
        hdrs_eq(&sc, &big_refs[..4]);
        let mut bcli = cli_cfg(H3Config::new().with_qpack_blocked_streams(4));
        let (mut qenc, mut qes, mut f100, mut f103, mut f200, mut ftrl) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        qenc.encode_field_section_for_stream(0, &[(b":status", b"100"), (b"x-a", b"1")], &mut f100, Some(&mut qes));
        qenc.encode_field_section_for_stream(0, &[(b":status", b"103"), (b"link", b"</s.css>")], &mut f103, Some(&mut qes));
        qenc.encode_field_section_for_stream(0, &[(b":status", b"200"), (b"x-b", b"2")], &mut f200, Some(&mut qes));
        qenc.encode_field_section_for_stream(0, &[(b"x-end", b"done")], &mut ftrl, Some(&mut qes));
        for (blk, fin) in [(&f100, false), (&f103, false), (&f200, false), (&ftrl, true)] {
            assert!(matches!(bcli.feed_response_frame(0, &mk_hdrs_raw(blk), fin).unwrap().0, H3Event::HeadersBlocked { stream_id: 0 }));
        }
        bcli.feed_qpack_encoder_stream(&qes).unwrap();
        let mut kinds = Vec::new();
        while let Some(r) = bcli.poll_unblocked() {
            kinds.push(match r.unwrap() {
                H3Event::InformationalResponse { .. } => "1xx",
                H3Event::Response { .. } => "200",
                H3Event::Trailers { .. } => "trl",
                _ => "other",
            });
        }
        assert_eq!(kinds, vec!["1xx", "1xx", "200", "trl"]);
        let (mut cs, mut cc) = (srv(), cli());
        let conn_req = mk_hdrs(&[(b":method", b"CONNECT"), (b":authority", b"t.example:443")]);
        cs.feed_request_frame(0, &conn_req, false).unwrap();
        cs.feed_request_frame(0, &mk_data(b"tun"), false).unwrap();
        err_code!(cs.feed_request_frame(0, &mk_hdrs(&[(b"x-trl", b"1")]), true), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
        cc.encode_headers(0, &[(b":method", b"CONNECT"), (b":authority", b"t.example:443")], &mut Vec::new(), None).unwrap();
        cc.feed_response_frame(0, &mk_st(b"200"), false).unwrap();
        cc.feed_response_frame(0, &mk_data(b"tun"), false).unwrap();
        err_code!(cc.feed_response_frame(0, &mk_hdrs(&[(b"x-trl", b"1")]), true), H3Error::FrameUnexpected, H3ErrorCode::FrameUnexpected);
    }
    #[test]
    fn cycle20_outbound_validation_atomicity_cancellation_and_fin() {
        let (mut c, mut s) = (cli(), srv());
        for (bad, exp) in [
            (&[(b":method".as_slice(), b"GET".as_slice())][..], H3Error::InvalidPseudoHeader),
            (&req5(b"GET", b"a.com", b"/", b"connection", b"close"), H3Error::ForbiddenHeader),
            (&req5(b"GET", b"a.com", b"/", b"X-Upper", b"1"), H3Error::InvalidHeaderName),
            (&req5(b"GET", b"a.com", b"/", b"x-bad", b"a\r\nb"), H3Error::InvalidHeaderValue),
        ] {
            assert_eq!(c.encode_headers(0, bad, &mut Vec::new(), None), Err(exp));
        }
        for (bad, exp) in [
            (&[(b"x-no-status".as_slice(), b"1".as_slice())][..], H3Error::InvalidPseudoHeader),
            (&[(b":status", b"999")], H3Error::InvalidPseudoHeader),
            (&[(b":status", b"200"), (b"transfer-encoding", b"chunked")], H3Error::ForbiddenHeader),
        ] {
            assert_eq!(s.encode_headers(0, bad, &mut Vec::new(), None), Err(exp));
        }
        for (bad, exp) in [(&[(b":status".as_slice(), b"200".as_slice())][..], H3Error::InvalidPseudoHeader), (&[(b"connection", b"keep-alive")], H3Error::ForbiddenHeader)] {
            assert_eq!(s.encode_trailers(0, bad, &mut Vec::new(), None), Err(exp));
        }
        let mut c_atom = cli_cfg(H3Config::new().with_qpack_max_table_capacity(4096).with_max_total_buffered_bytes(48));
        c_atom.feed_control_frame(&mk_settings(&[setting(H3SettingId::QpackMaxTableCapacity, 4096)])).unwrap();
        let (mut adrv, mut atr) = (H3TransportDriver::new(c_atom), MockTransport { stall_bidi: true, ..Default::default() });
        adrv.set_local_qpack_encoder_stream(6);
        assert_eq!(adrv.send_request(&mut atr, 0, &req4(b"POST", b"atom.example", b"/"), Some(&[b'z'; 64]), true), Err(H3Error::FrameTooLarge));
        assert_eq!((adrv.connection().encoder().dynamic_table().insert_count(), adrv.connection().encoder().unacked_section_count(), crate::common::uni_bytes(&atr.uni, 6).len()), (0, 0, 0));
        let mut sc_conn = srv_cfg(H3Config::new().with_qpack_max_table_capacity(4096));
        sc_conn.feed_qpack_encoder_stream(&enc_einsts(&[e_cap(256)])).unwrap();
        assert_eq!(sc_conn.feed_request_frame(4, &mk_hdrs_raw(&[0x00, 0x00, 0xa0]), true), Err(H3Error::QpackDecompressionFailed));
        assert_eq!(decode_decoder_instruction(&sc_conn.take_decoder_stream_bytes()).unwrap().0, QpackDecoderInstruction::StreamCancellation(4));
        sc_conn.reset_request_stream(8);
        assert_eq!(decode_decoder_instruction(&sc_conn.take_decoder_stream_bytes()).unwrap().0, QpackDecoderInstruction::StreamCancellation(8));
        let (mut fdrv, mut ftr) = drv_tr(srv());
        let mut got_fin = false;
        feed_bidi_ok(&mut fdrv, &mut ftr, 0, &mk_req(b"POST", b"fin.example", b"/"), false).unwrap();
        feed_bidi(&mut fdrv, &mut ftr, 0, &[], true, |ev, _| {
            if let H3Event::Data { stream_id: 0, data: b"", fin: true } = ev {
                got_fin = true;
            }
        })
        .unwrap();
        assert!(got_fin && fdrv.connection().active_stream_count() == 0);
        let mut fconn = srv();
        err_code!(fconn.finish_request_stream(1), H3Error::IdError, H3ErrorCode::IdError);
        fconn.lifecycle_mut().on_connection_close(&ConnectionCloseFrame::Application { error_code: 0, reason: b"" });
        assert_eq!(fconn.finish_request_stream(0), Err(H3Error::ConnectionClosed));
        let (mut pfdrv, mut pftr) = drv_tr(srv_cfg(H3Config::new().with_max_frame_payload_size(40)));
        assert!(pfdrv.send_response(&mut pftr, 0, &[(b":status", b"200")], Some(&[b'p'; 35]), true).is_ok());
        assert!(pfdrv.send_response(&mut pftr, 4, &[(b":status", b"200")], Some(&[b'p'; 41]), true).is_ok());
    }
    #[test]
    fn cycle20_transport_hol_flushed_count_phase_and_quic_lifecycle() {
        let (mut hdrv, mut htr) = (H3TransportDriver::new(srv()), MockTransport { stall_bidi: true, ..Default::default() });
        hdrv.send_response(&mut htr, 0, &[(b":status", b"200")], Some(b"s0"), true).unwrap();
        hdrv.send_response(&mut htr, 4, &[(b":status", b"200")], Some(b"s4"), true).unwrap();
        (htr.stall_bidi, htr.fail_bidi_stream_id) = (false, Some(0));
        assert!(hdrv.flush_pending(&mut htr) == Err(H3Error::StreamStopped) && !hdrv.has_pending_writes() && htr.bidi.iter().any(|(sid, _, fin)| *sid == 4 && *fin));
        let (mut pdrv, mut ptr) = (H3TransportDriver::new(srv()), MockTransport { stall_bidi: true, ..Default::default() });
        pdrv.send_response(&mut ptr, 0, &[(b":status", b"200")], Some(b"first"), false).unwrap();
        let queued = pdrv.buffered_stream_bytes();
        ptr.stall_bidi = false;
        let total = pdrv.send_data(&mut ptr, 0, b"second", true).unwrap();
        assert_eq!(total, queued + mk_data(b"second").len());
        let (mut idrv, mut itr) = drv_tr(H3Connection::new(H3Config::new()));
        assert_eq!(idrv.send_data(&mut itr, 0, b"x", false), Err(H3Error::InvalidEncryptionState));
        let (mut phdrv, mut phtr) = drv_tr(srv());
        assert_eq!(phdrv.send_data(&mut phtr, 0, b"early", false), Err(H3Error::FrameUnexpected));
        phdrv.send_response(&mut phtr, 0, &[(b":status", b"103"), (b"link", b"</a>")], None, false).unwrap();
        assert_eq!(phdrv.send_data(&mut phtr, 0, b"during-1xx", false), Err(H3Error::FrameUnexpected));
        phdrv.send_response(&mut phtr, 0, &[(b":status", b"200")], Some(b"ok"), false).unwrap();
        assert_eq!(phdrv.send_response(&mut phtr, 0, &[(b":status", b"200")], None, true), Err(H3Error::FrameUnexpected));
        phdrv.send_trailers(&mut phtr, 0, &[(b"x-t", b"1")]).unwrap();
        assert_eq!(phdrv.send_data(&mut phtr, 0, b"post-trl", false), Err(H3Error::FrameUnexpected));
        let mut lc = QuicLifecycle::new(ZeroRttPolicy::RejectNonIdempotent);
        assert_eq!(lc.check_method_allowed_at_level(EncryptionLevel::Initial, b"GET"), Err(H3Error::InvalidEncryptionState));
        assert_eq!(lc.check_method_allowed_at_level(EncryptionLevel::Handshake, b"GET"), Err(H3Error::InvalidEncryptionState));
        lc.on_handshake_alpn(ALPN_H3).unwrap();
        lc.confirm_handshake().unwrap();
        let short = |kp| QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: kp, pn_len: 2, dcid: b"1234" };
        assert_eq!((lc.on_short_header_with_pn(&short(false), 1), lc.on_short_header_with_pn(&short(true), 5), lc.on_short_header_with_pn(&short(false), 2)), (Ok(false), Ok(true), Ok(false)));
        assert_eq!((lc.key_phase(), lc.key_updates()), (true, 1));
        lc.validate_address();
        lc.on_path_challenge().unwrap();
        assert!(!lc.address_validated() && lc.remaining_amplification_budget() == 0);
        lc.on_path_response_migrated().unwrap();
        assert!(lc.address_validated());
        lc.on_stateless_reset();
        assert_eq!(lc.on_path_challenge(), Err(H3Error::ConnectionClosed));
    }
    #[test]
    fn cycle20_h3_api_harmonization_and_capsule_reader() {
        use std::collections::HashSet;
        assert!(H3Error::Incomplete.is_local_error() && !H3Error::Incomplete.is_connection_error() && !H3Error::Incomplete.is_stream_error());
        assert!(H3Error::BufferTooSmall.is_local_error());
        assert!(!H3Error::FrameError.is_local_error() && !H3Error::InvalidPseudoHeader.is_local_error() && !H3Error::HeaderSecurity(SecureError::HostAuthorityMismatch).is_local_error());
        assert_eq!(HashSet::from([H3FrameHeader { frame_type: H3FrameType::Data, length: 5 }, H3FrameHeader { frame_type: H3FrameType::Headers, length: 5 }]).len(), 2);
        assert_eq!(HashSet::from([setting(H3SettingId::MaxFieldSectionSize, 1024), setting(H3SettingId::H3Datagram, 1)]).len(), 2);
        assert_eq!(HashSet::from([Capsule::Datagram { payload: b"a" }, Capsule::Unknown { capsule_type: 9, value: b"b" }]).len(), 2);
        assert_eq!(HashSet::from([ZeroRttPolicy::RejectNonIdempotent, ZeroRttPolicy::AllowAll, ZeroRttPolicy::Disabled]).len(), 3);
        assert_eq!(HashSet::from([QpackDecoderInstruction::SectionAck(0), QpackDecoderInstruction::StreamCancellation(4), QpackDecoderInstruction::InsertCountIncrement(1)]).len(), 3);
        assert_eq!(HashSet::from([QpackDecodeStatus::Decoded(0), QpackDecodeStatus::Blocked { required_insert_count: 2 }]).len(), 2);
        let big = [b'x'; 70];
        let expected: [(u64, &[u8]); 3] = [(CAPSULE_TYPE_DATAGRAM, b"hello"), (CAPSULE_TYPE_DATAGRAM, b""), (0x1234, &big)];
        let mut wire = Vec::new();
        encode_capsule(&Capsule::Datagram { payload: b"hello" }, &mut wire).unwrap();
        encode_capsule(&Capsule::Datagram { payload: b"" }, &mut wire).unwrap();
        encode_capsule(&Capsule::Unknown { capsule_type: 0x1234, value: &big }, &mut wire).unwrap();
        let mut r = CapsuleReader::new(70);
        assert_eq!((r.max_capsule_len(), r.is_empty(), r.buffered_len()), (70, true, 0));
        let mut got: Vec<(u64, Vec<u8>)> = Vec::new();
        assert_eq!(r.feed(&wire, |c| got.push((c.capsule_type(), c.payload().to_vec()))).unwrap(), 3);
        assert!(r.finish().is_ok() && got.iter().map(|(t, p)| (*t, p.as_slice())).eq(expected));
        got.clear();
        let mut total = 0;
        for (i, b) in wire.iter().enumerate() {
            total += r.feed(core::slice::from_ref(b), |c| got.push((c.capsule_type(), c.payload().to_vec()))).unwrap();
            if i + 1 < wire.len() && !r.is_empty() {
                assert_eq!(r.finish(), Err(H3Error::Incomplete));
            }
        }
        assert_eq!(total, 3);
        assert!(r.is_empty() && r.finish().is_ok() && got.iter().map(|(t, p)| (*t, p.as_slice())).eq(expected));
        let mut over = Vec::new();
        encode_capsule(&Capsule::Datagram { payload: &[b'z'; 71] }, &mut over).unwrap();
        assert_eq!(r.feed(&over, |_| {}), Err(H3Error::FrameTooLarge));
        assert_eq!(r.feed(&over[..1], |_| {}).unwrap(), 0);
        assert_eq!(r.buffered_len(), 1);
        assert_eq!(r.feed(&over[1..3], |_| {}), Err(H3Error::FrameTooLarge));
        assert!(r.is_empty());
        assert_eq!(r.feed(&wire[..3], |_| {}).unwrap(), 0);
        assert_eq!(r.finish(), Err(H3Error::Incomplete));
        r.clear();
        assert!(r.is_empty() && r.finish().is_ok());
    }
}

mod protocol_guards {

    use crate::common::{mk_frame, mk_settings, mk_uni, MockTransport as GuardTransport};
    use marbhttp_h3::*;
    fn req_hdrs(val: &[u8]) -> [(&[u8], &[u8]); 5] {
        [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"guard.example"), (b":path", b"/item"), (b"x-custom-guard", val)]
    }
    fn seed_decoder_out(drv: &mut H3TransportDriver, name: &[u8], val: &[u8]) {
        let mut e = Vec::new();
        encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(256), false, &mut e);
        encode_encoder_instruction(&QpackEncoderInstruction::InsertWithLiteralName { name: name.to_vec(), value: val.to_vec() }, false, &mut e);
        drv.connection_mut().feed_qpack_encoder_stream(&e).unwrap();
        assert_eq!(drv.connection_mut().emit_qpack_insert_count_increment(), 1);
    }
    fn decode_enc_and_bidi(enc_bytes: &[u8], bidi_bytes: &[u8], max_cap: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
        assert!(!enc_bytes.is_empty() && enc_bytes[0] == 0x02);
        let (mut dec, mut sc) = (QpackDecoder::new(max_cap, 4), QpackScratch::new());
        dec.feed_encoder_stream(&enc_bytes[1..]).unwrap();
        let (H3Frame::Headers { encoded_field_section }, _) = parse_h3_frame(bidi_bytes, 4096).unwrap() else { panic!("expected HEADERS") };
        dec.decode_field_section(encoded_field_section, &mut sc, 4096).unwrap();
        sc.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect()
    }

    fn dyn_cli_drv(max_buf: usize, tr: GuardTransport) -> (H3TransportDriver, GuardTransport) {
        let mut cfg = H3Config::new().with_qpack_max_table_capacity(4096);
        if max_buf > 0 {
            cfg = cfg.with_max_total_buffered_bytes(max_buf);
        }
        let mut conn = H3Connection::new_client_established(cfg);
        conn.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 4 }])).unwrap();
        let mut drv = H3TransportDriver::new(conn);
        drv.set_local_qpack_encoder_stream(6);
        (drv, tr)
    }

    #[test]
    fn send_headers_enforces_app_data_encryption_level() {
        let mut conn = H3Connection::new_client(H3Config::new().with_qpack_max_table_capacity(4096));
        conn.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }])).unwrap();
        let (mut drv, mut tr) = (H3TransportDriver::new(conn), GuardTransport::default());
        drv.set_local_qpack_encoder_stream(6);
        for step in 0..2 {
            assert_eq!(drv.send_request(&mut tr, 0, &req_hdrs(b"alpha-value"), None, true), Err(H3Error::InvalidEncryptionState));
            assert_eq!((drv.connection().encoder().dynamic_table().insert_count(), tr.uni.is_empty(), tr.bidi.is_empty()), (0, true, true));
            if step == 0 {
                drv.connection_mut().lifecycle_mut().on_handshake_alpn(ALPN_H3).unwrap();
            }
        }
        drv.connection_mut().lifecycle_mut().confirm_handshake().unwrap();
        assert!(drv.send_request(&mut tr, 0, &req_hdrs(b"alpha-value"), None, true).unwrap() > 0);
    }

    #[test]
    fn send_headers_frame_too_large_rolls_back_encoder_transactional() {
        let (mut drv, mut tr) = dyn_cli_drv(48, GuardTransport::default());
        assert_eq!(drv.send_request(&mut tr, 0, &req_hdrs(b"this-header-value-exceeds-remaining-cap"), Some(&[b'a'; 42]), true), Err(H3Error::FrameTooLarge));
        assert_eq!((drv.connection().encoder().dynamic_table().insert_count(), drv.connection().encoder().has_tracked_sections(), tr.uni.is_empty(), tr.bidi.is_empty()), (0, false, true, true));
        let small: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.test"), (b":path", b"/")];
        drv.send_request(&mut tr, 4, small, None, true).unwrap();
        let (bidi_bytes, fin) = crate::common::bidi_stream(&tr.bidi, 4);
        assert!(fin);
        assert_eq!(decode_enc_and_bidi(&crate::common::uni_bytes(&tr.uni, 6), &bidi_bytes, 4096), small.iter().map(|&(k, v)| (k.to_vec(), v.to_vec())).collect::<Vec<_>>());
    }

    #[test]
    fn send_headers_preserves_qpack_sync_and_cleans_refs_on_stream_stopped() {
        let (mut drv, mut tr) = dyn_cli_drv(0, GuardTransport { fail_bidi_stream_id: Some(0), ..Default::default() });
        assert_eq!(drv.send_request(&mut tr, 0, &req_hdrs(b"first-dynamic-entry"), None, true), Err(H3Error::StreamStopped));
        assert!(crate::common::uni_bytes(&tr.uni, 6).is_empty() && !drv.connection().encoder().has_tracked_sections());
        tr.fail_bidi_stream_id = None;
        drv.send_request(&mut tr, 4, &req_hdrs(b"first-dynamic-entry"), None, true).unwrap();
        let (bidi4, fin4) = crate::common::bidi_stream(&tr.bidi, 4);
        assert!(fin4);
        assert_eq!(decode_enc_and_bidi(&crate::common::uni_bytes(&tr.uni, 6), &bidi4, 4096), req_hdrs(b"first-dynamic-entry").iter().map(|&(k, v)| (k.to_vec(), v.to_vec())).collect::<Vec<_>>());
        let uni_before = crate::common::uni_bytes(&tr.uni, 6).len();
        tr.fail_bidi = true;
        assert_eq!(drv.send_request(&mut tr, 8, &req_hdrs(b"second-dynamic-entry"), None, true), Err(H3Error::ConnectionClosed));
        assert_eq!(crate::common::uni_bytes(&tr.uni, 6).len(), uni_before);
    }

    #[test]
    fn has_pending_writes_includes_unflushed_qpack_decoder_bytes() {
        let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096))), GuardTransport::default());
        drv.set_local_qpack_decoder_stream(11);
        assert!(!drv.has_pending_writes());
        seed_decoder_out(&mut drv, b"x-k", b"v");
        assert!(drv.has_pending_writes() && drv.flush_pending(&mut tr).unwrap() > 0 && !drv.has_pending_writes());
        let dec_bytes = crate::common::uni_bytes(&tr.uni, 11);
        assert!(dec_bytes.len() >= 2 && dec_bytes[0] == 0x03);
    }

    #[test]
    fn bidi_out_queue_preserves_entries_on_connection_closed_and_resets_on_stream_stopped() {
        let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), GuardTransport { stall_bidi: true, ..Default::default() });
        let (mut enc, mut fs) = (QpackEncoder::new(0, true), Vec::new());
        enc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"t.example"), (b":path", b"/a"), (b"priority", b"u=1")], &mut fs, None);
        let req_wire = mk_frame(&H3Frame::Headers { encoded_field_section: &fs });
        for (sid, body) in [(0u64, b"resp-zero".as_slice()), (4, b"resp-four")] {
            drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: sid, data: &req_wire, fin: false }, |_, _| {}).unwrap();
            drv.send_response(&mut tr, sid, &[(b":status", b"200")], Some(body), true).unwrap();
        }
        let queued = drv.buffered_stream_bytes();
        assert!(queued > 0 && drv.has_pending_writes());
        tr.stall_bidi = false;
        tr.fail_bidi = true;
        assert_eq!(drv.flush_pending(&mut tr), Err(H3Error::ConnectionClosed));
        assert_eq!((drv.buffered_stream_bytes(), drv.has_pending_writes()), (queued, true));
        tr.fail_bidi = false;
        tr.fail_bidi_stream_id = Some(0);
        assert_eq!(drv.flush_pending(&mut tr), Err(H3Error::StreamStopped));
        assert_eq!((drv.has_pending_writes(), drv.connection().has_active_stream(0), drv.connection().stream_priority(0)), (false, true, H3Priority::DEFAULT));
        let (b4, fin4) = crate::common::bidi_stream(&tr.bidi, 4);
        assert!(fin4 && b4.windows(9).any(|w| w == b"resp-four"));
    }

    #[test]
    fn non_fin_bidi_out_phase_is_bounded() {
        let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_max_concurrent_streams(4))), GuardTransport::default());
        for i in 0..80u64 {
            drv.send_response(&mut tr, i * 4, &[(b":status", b"200")], None, false).unwrap();
        }
        assert!(drv.send_response(&mut tr, 0, &[(b":status", b"200")], None, true).is_ok());
    }

    #[test]
    fn priority_update_promotes_queued_stream_in_bidi_out_queue() {
        let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new())), GuardTransport { stall_bidi: true, ..Default::default() });
        let ctrl_init = mk_uni(UniStreamType::Control, &[mk_settings(&[]), mk_frame(&H3Frame::PriorityUpdateRequest { element_id: 4, priority_field_value: b"u=6" })].concat());
        drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &ctrl_init, fin: false }, |_, _| {}).unwrap();
        drv.send_response(&mut tr, 0, &[(b":status", b"200")], Some(b"stream-0-body"), true).unwrap();
        drv.send_response(&mut tr, 4, &[(b":status", b"200")], Some(b"stream-4-body"), true).unwrap();
        drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &mk_frame(&H3Frame::PriorityUpdateRequest { element_id: 4, priority_field_value: b"u=0" }), fin: false }, |_, _| {}).unwrap();
        tr.stall_bidi = false;
        drv.flush_pending(&mut tr).unwrap();
        assert!(!tr.bidi.is_empty() && tr.bidi[0].0 == 4);
    }

    #[test]
    fn process_event_does_not_flush_decoder_after_fatal_uni_error() {
        let (mut drv, mut tr) = (H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_qpack_max_table_capacity(4096))), GuardTransport::default());
        drv.set_local_qpack_decoder_stream(11);
        seed_decoder_out(&mut drv, b"x-a", b"b");
        drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 2, data: &mk_uni(UniStreamType::Control, &mk_settings(&[])), fin: false }, |_, _| {}).unwrap();
        tr.uni.clear();
        drv.connection_mut().reset_request_stream(0);
        assert_eq!(drv.process_event(&mut tr, TransportEvent::UniStreamData { stream_id: 6, data: &mk_uni(UniStreamType::Control, &[]), fin: false }, |_, _| {}), Err(H3Error::DuplicateCriticalStream));
        assert!(crate::common::uni_bytes(&tr.uni, 11).is_empty());
    }

    #[test]
    fn peer_max_table_capacity_prevents_ric_wrap_divergence() {
        let mut cli = H3Connection::new_client_established(H3Config::new().with_qpack_max_table_capacity(256));
        cli.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 4 }])).unwrap();
        assert_eq!((cli.encoder().dynamic_table().max_capacity(), cli.encoder().peer_max_table_capacity()), (256, 4096));
        let (mut dec, mut es, mut fs, mut sc) = (QpackDecoder::new(4096, 4), Vec::new(), Vec::new(), QpackScratch::new());
        for i in 0..20u64 {
            es.clear();
            fs.clear();
            let val = format!("v{i:02}");
            let hdrs: &[(&[u8], &[u8])] = &[(b"x-r", val.as_bytes())];
            cli.encoder_mut().encode_field_section_for_stream_into(i * 4, hdrs, &mut fs, Some(&mut es)).unwrap();
            dec.feed_encoder_stream(&es).unwrap();
            assert_eq!((dec.decode_field_section(&fs, &mut sc, 4096).unwrap(), sc.iter().collect::<Vec<_>>()), (i + 1, hdrs.to_vec()));
            cli.encoder_mut().apply_decoder_instruction(QpackDecoderInstruction::SectionAck(i * 4)).unwrap();
        }
    }

    #[test]
    fn zero_rtt_qpack_max_table_capacity_requires_exact_equality_when_nonzero() {
        for (remembered, peer, expect_ok) in [(1024u64, 2048u64, false), (1024, 512, false), (1024, 1024, true), (0, 4096, true)] {
            let mut c = H3Connection::new_client_established(H3Config::new());
            c.restore_zero_rtt_settings(PeerSettings::new().with_qpack_max_table_capacity(remembered)).unwrap();
            let wire = mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: peer }]);
            let res = c.feed_control_frame(&wire);
            if expect_ok {
                assert!(res.is_ok());
            } else {
                let e = res.unwrap_err();
                assert_eq!((e, e.h3_error_code()), (H3Error::SettingsError, H3ErrorCode::SettingsError));
            }
        }
    }

    #[test]
    fn server_cancel_push_validates_against_peer_max_push_id() {
        let mut srv = H3Connection::new_established(H3Config::new());
        srv.feed_control_frame(&mk_settings(&[])).unwrap();
        let e1 = srv.feed_control_frame(&mk_frame(&H3Frame::CancelPush { push_id: 0 })).unwrap_err();
        assert_eq!((e1, e1.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));
        assert_eq!(srv.feed_control_frame(&mk_frame(&H3Frame::MaxPushId { push_id: 3 })).unwrap().0, H3Event::MaxPushId { push_id: 3 });
        let e2 = srv.feed_control_frame(&mk_frame(&H3Frame::CancelPush { push_id: 4 })).unwrap_err();
        assert_eq!((e2, e2.h3_error_code()), (H3Error::IdError, H3ErrorCode::IdError));
        for pid in [3u64, 0] {
            assert_eq!(srv.feed_control_frame(&mk_frame(&H3Frame::CancelPush { push_id: pid })).unwrap().0, H3Event::CancelPush { push_id: pid });
        }
    }

    #[test]
    fn quic_lifecycle_rejects_migration_before_one_rtt() {
        let (mut lc, zrtt) = (QuicLifecycle::new(ZeroRttPolicy::AllowAll), QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: b"1234", scid: b"5678", payload_len: 64, pn_len: 1 });
        for step in 0..3 {
            assert_eq!((lc.on_path_challenge(), lc.on_path_response_migrated()), (Err(H3Error::InvalidEncryptionState), Err(H3Error::InvalidEncryptionState)));
            match step {
                0 => {
                    lc.on_zero_rtt_packet(&zrtt).unwrap();
                    assert_eq!(lc.level(), EncryptionLevel::ZeroRtt);
                }
                1 => {
                    lc.on_handshake_alpn(ALPN_H3).unwrap();
                    assert_eq!(lc.level(), EncryptionLevel::Handshake);
                }
                _ => {
                    lc.confirm_handshake().unwrap();
                    assert_eq!(lc.level(), EncryptionLevel::OneRtt);
                }
            }
        }
        lc.on_path_challenge().unwrap();
        lc.on_path_response_migrated().unwrap();
        assert_eq!(lc.migrations_completed(), 1);
    }

    #[test]
    fn wave26d3_server_stop_sending_half_close_and_decoder_flush() {
        let (mut drv, mut tr) = (H3TransportDriver::new(crate::common::srv_cfg(H3Config::new().with_qpack_max_table_capacity(4096))), GuardTransport { stall_bidi: true, ..Default::default() });
        drv.set_local_qpack_decoder_stream(11);
        let (mut enc, mut fs, mut enc_stream) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
        enc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"t.example"), (b":path", b"/half"), (b"x-custom", b"dyn-val")], &mut fs, Some(&mut enc_stream));
        crate::common::feed_uni_ok(&mut drv, &mut tr, 6, &mk_uni(UniStreamType::QpackEncoder, &enc_stream), false).unwrap();
        crate::common::feed_bidi_ok(&mut drv, &mut tr, 0, &crate::common::mk_hdrs_raw(&fs), false).unwrap();
        drv.send_response(&mut tr, 0, &[(b":status", b"200")], Some(b"queued-body"), true).unwrap();
        assert!(drv.has_pending_writes());
        drv.process_event(&mut tr, TransportEvent::BidiStreamStopSending { stream_id: 0, error_code: H3ErrorCode::RequestCancelled }, |_, _| {}).unwrap();
        assert_eq!((drv.connection().has_active_stream(0), drv.connection().stream_priority(0)), (true, H3Priority::DEFAULT));
        let mut got_data = false;
        drv.process_event(&mut tr, TransportEvent::BidiStreamData { stream_id: 0, data: &crate::common::mk_data(b"client-body"), fin: true }, |ev, _| {
            if let H3Event::Data { stream_id: 0, data, .. } = ev {
                assert_eq!(data, b"client-body");
                got_data = true;
            }
        })
        .unwrap();
        assert!(got_data);
        tr.stall_bidi = false;
        let _ = drv.flush_pending(&mut tr);
        assert!(crate::common::uni_bytes(&tr.uni, 11).len() >= 2);
    }

    #[test]
    fn wave26d3_push_cancellation_and_out_uni_stalled_dedup() {
        let (mut cli, mut ctr) = crate::common::drv_tr(crate::common::cli());
        cli.open_local_control_stream(&mut ctr, 2).unwrap();
        cli.send_max_push_id(&mut ctr, 1200).unwrap();
        crate::common::feed_uni_ok(&mut cli, &mut ctr, 15, &[0x01, 5], false).unwrap();
        cli.send_cancel_push(&mut ctr, 5).unwrap();
        assert!(ctr.stopped.contains(&(15, H3ErrorCode::RequestCancelled)));
        crate::common::feed_uni_ok(&mut cli, &mut ctr, 15, &crate::common::mk_data(b"late-bytes"), true).unwrap();
        cli.send_cancel_push(&mut ctr, 7).unwrap();
        crate::common::feed_uni_ok(&mut cli, &mut ctr, 19, &[0x01, 7], false).unwrap();
        assert!(ctr.stopped.contains(&(19, H3ErrorCode::RequestCancelled)));

        let (mut srv, mut str_tr) = crate::common::drv_tr(crate::common::srv());
        srv.open_local_control_stream(&mut str_tr, 3).unwrap();
        let cli_ctrl = mk_uni(UniStreamType::Control, &[mk_settings(&[]), mk_frame(&H3Frame::MaxPushId { push_id: 20 })].concat());
        crate::common::feed_uni_ok(&mut srv, &mut str_tr, 2, &cli_ctrl, false).unwrap();
        crate::common::feed_bidi_ok(&mut srv, &mut str_tr, 0, &crate::common::mk_req(b"GET", b"t.example", b"/p"), true).unwrap();
        srv.send_push_promise(&mut str_tr, 0, 1, &crate::common::req4(b"GET", b"t.example", b"/asset")).unwrap();
        str_tr.stall_uni_id = Some(15);
        srv.open_push_stream(&mut str_tr, 15, 1).unwrap();
        for _ in 0..5 {
            assert_eq!(srv.flush_pending(&mut str_tr), Ok(0));
        }
        str_tr.stall_uni_id = None;
        assert!(srv.flush_pending(&mut str_tr).unwrap() > 0 && !srv.has_pending_writes());
    }
}

mod validation_guards {

    use crate::common::{cli, mk_data, mk_frame, mk_hdrs, mk_settings, req4, srv, srv_cfg, MockTransport};
    use alloc::{format, vec, vec::Vec};
    use marbhttp_h3::{
        parse_h3_frame, validate_h3_request, H3Config, H3Error, H3Event, H3Frame, H3Setting, H3SettingId, H3SettingsIter, H3TransportDriver, QpackDecoder, QpackEncoder, QpackScratch, SliceSink, TransportEvent,
        UniStreamType,
    };
    use marbhttp_header_secure::SecureConfig;

    #[test]
    fn p0_7b67121a_dynamic_indexed_sets_block_used_and_prevents_cross_request_leak() {
        let (mut enc, mut dec, mut enc_stream, mut secret_block) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 16), Vec::new(), Vec::new());
        let mut secret_hdrs: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (b":method".to_vec(), b"GET".to_vec()),
            (b":scheme".to_vec(), b"https".to_vec()),
            (b":authority".to_vec(), b"victim.example.com".to_vec()),
            (b":path".to_vec(), b"/secret".to_vec()),
            (b"authorization".to_vec(), b"Bearer victim-token".to_vec()),
        ];
        for i in 0..15 {
            secret_hdrs.push((format!("x-victim-{i}").into_bytes(), format!("secret-val-{i}").into_bytes()));
        }
        let refs: Vec<(&[u8], &[u8])> = secret_hdrs.iter().map(|(n, v)| (n.as_slice(), v.as_slice())).collect();
        let mut warmup = Vec::new();
        enc.encode_field_section(&refs, &mut warmup, Some(&mut enc_stream));
        dec.feed_encoder_stream(&enc_stream).unwrap();
        enc_stream.clear();
        enc.encode_field_section(&refs, &mut secret_block, Some(&mut enc_stream));
        assert!(enc_stream.is_empty());
        let mut scratch = QpackScratch::new();
        let ric = dec.decode_field_section(&secret_block, &mut scratch, 65_536).unwrap();
        assert!(ric > 0 && scratch.len() == refs.len());
        dec.decode_field_section(&[0x00, 0x00], &mut scratch, 65_536).unwrap();
        assert_eq!(scratch.len(), 0);
        assert!(scratch.iter().next().is_none());
        let (mut single_dyn, one) = (Vec::new(), [(b"x-victim-0".as_slice(), b"secret-val-0".as_slice())]);
        enc.encode_field_section(&one, &mut single_dyn, None);
        dec.decode_field_section(&single_dyn, &mut scratch, 512).unwrap();
        assert_eq!((scratch.len(), scratch.get(0)), (1, Some((b"x-victim-0".as_slice(), b"secret-val-0".as_slice()))));
        let mut static_block = Vec::new();
        QpackEncoder::new(0, false).encode_field_section(&req4(b"GET", b"next.example.com", b"/public"), &mut static_block, None);
        dec.decode_field_section(&static_block, &mut scratch, 65_536).unwrap();
        assert_eq!(scratch.len(), 4);
        assert!(scratch.iter().all(|(n, _)| n != b"x-victim-0"));
    }

    #[test]
    fn p1_outbound_validation_parity_101_duplicate_cl_authority_te_and_wide_headers() {
        let (mut server, mut client, mut out) = (srv(), cli(), Vec::new());
        assert_eq!(server.encode_headers(0, &[(b":status", b"101")], &mut out, None), Err(H3Error::InvalidPseudoHeader));
        assert!(matches!(server.encode_headers(0, &[(b":status", b"200"), (b"content-length", b"5"), (b"content-length", b"5")], &mut out, None), Err(H3Error::HeaderSecurity(_))));
        assert!(matches!(
            client.encode_headers(0, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (b"content-length", b"5"), (b"content-length", b"5")], &mut out, None),
            Err(H3Error::HeaderSecurity(_))
        ));
        for bad_host in [b"a.0".as_slice(), b"foo:bar", b"foo:99999", b"a..b", b"user@example.com"] {
            assert!(
                matches!(client.encode_headers(4, &req4(b"GET", bad_host, b"/"), &mut out, None), Err(H3Error::HeaderSecurity(_)) | Err(H3Error::InvalidHeaderValue)),
                "outbound should reject bad :authority {:?}",
                core::str::from_utf8(bad_host)
            );
            let (mut blk, mut dec, mut sc) = (Vec::new(), QpackDecoder::new(0, 0), QpackScratch::new());
            QpackEncoder::new(0, true).encode_field_section(&req4(b"GET", bad_host, b"/"), &mut blk, None);
            dec.decode_field_section(&blk, &mut sc, 65_536).unwrap();
            assert!(matches!(validate_h3_request(&sc, &SecureConfig::new()), Err(H3Error::HeaderSecurity(_) | H3Error::InvalidHeaderValue)), "inbound should reject bad :authority {:?}", core::str::from_utf8(bad_host));
        }
        out.clear();
        client.encode_headers(8, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (b"te", b"trailers")], &mut out, None).unwrap();
        assert_eq!(client.encode_headers(12, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (b"te", b"gzip")], &mut out, None), Err(H3Error::ForbiddenHeader));
        let mut wide: Vec<(Vec<u8>, Vec<u8>)> =
            vec![(b":method".to_vec(), b"GET".to_vec()), (b":scheme".to_vec(), b"https".to_vec()), (b":authority".to_vec(), b"example.com".to_vec()), (b":path".to_vec(), b"/wide".to_vec())];
        for i in 0..30 {
            wide.push((format!("x-hdr-{i:02}").into_bytes(), format!("value-padding-{i:02}-abcdefghij").into_bytes()));
        }
        let wrefs: Vec<(&[u8], &[u8])> = wide.iter().map(|(n, v)| (n.as_slice(), v.as_slice())).collect();
        out.clear();
        assert!(client.encode_headers(16, &wrefs, &mut out, None).is_ok());
    }

    #[test]
    fn p1_push_promise_transactional_rollback_on_small_sink_and_oversized_frame() {
        let mut server = srv_cfg(H3Config::new().with_qpack_max_table_capacity(4096).with_max_frame_payload_size(128));
        server.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 }, H3Setting { id: H3SettingId::QpackBlockedStreams, value: 16 }])).unwrap();
        server.feed_control_frame(&mk_frame(&H3Frame::MaxPushId { push_id: 4 })).unwrap();
        let hdrs = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"push.example.com"), (b":path", b"/asset.js"), (b"x-push-tag", b"transactional-test")];
        let (mut enc_out, mut tiny) = (Vec::new(), [0u8; 4]);
        assert_eq!(server.encode_push_promise(0, 0, &hdrs, &mut SliceSink::new(&mut tiny), Some(&mut enc_out)), Err(H3Error::BufferTooSmall));
        assert_eq!((server.encoder().dynamic_table().insert_count(), enc_out.is_empty()), (0, true));
        let huge_val = vec![b'a'; 5000];
        let huge_hdrs = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"push.example.com"), (b":path", b"/huge"), (b"x-huge", huge_val.as_slice())];
        let mut out = Vec::new();
        assert_eq!(server.encode_push_promise(0, 0, &huge_hdrs, &mut out, Some(&mut enc_out)), Err(H3Error::FrameTooLarge));
        assert_eq!((server.encoder().dynamic_table().insert_count(), enc_out.is_empty()), (0, true));
        out.clear();
        server.encode_push_promise(0, 0, &hdrs, &mut out, Some(&mut enc_out)).unwrap();
        assert!(!out.is_empty());
        assert_eq!(server.encode_push_promise(0, 0, &hdrs, &mut out, Some(&mut enc_out)), Err(H3Error::IdError));
    }

    #[test]
    fn p1_webtransport_fc4dd657_gating_body_order_fast_fin_cleanup_and_split_0x40() {
        let hdr_frame = mk_hdrs(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example.com"), (b":path", b"/session")]);
        let mut srv_no_wt = srv_cfg(H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(false));
        srv_no_wt.feed_request_frame(0, &hdr_frame, false).unwrap();
        assert_eq!(srv_no_wt.active_webtransport_session_count(), 0);
        let bad_frame = mk_hdrs(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example.com"), (b":path", b"/session"), (b"content-length", b"99999")]);
        let mut srv_wt = srv_cfg(H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(true).with_webtransport_max_sessions(4).with_max_body(100));
        assert_eq!(srv_wt.feed_request_frame(0, &bad_frame, false), Err(H3Error::HeaderSecurity(marbhttp_header_secure::SecureError::UnexpectedBody)));
        assert_eq!(srv_wt.active_webtransport_session_count(), 0);
        srv_wt.feed_request_frame(4, &hdr_frame, false).unwrap();
        assert_eq!(srv_wt.active_webtransport_session_count(), 0);
        srv_wt.encode_headers(4, &[(b":status", b"200")], &mut Vec::new(), None).unwrap();
        assert_eq!(srv_wt.active_webtransport_session_count(), 1);
        srv_wt.feed_request_frame(4, &mk_data(b"bye"), true).unwrap();
        assert_eq!(srv_wt.active_webtransport_session_count(), 0);
        let (mut drv, mut t) = (
            H3TransportDriver::new(srv_cfg(H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(true).with_webtransport_max_sessions(4))),
            MockTransport { max_chunk: Some(usize::MAX), stream_cap: Some(usize::MAX), ..Default::default() },
        );
        let (mut saw_req, mut ev1_cnt, mut saw_ignored) = (false, 0usize, false);
        drv.process_event(&mut t, TransportEvent::BidiStreamData { stream_id: 0, data: &hdr_frame, fin: false }, |ev, _| saw_req |= matches!(ev, H3Event::RequestHeaders { .. })).unwrap();
        drv.process_event(&mut t, TransportEvent::BidiStreamData { stream_id: 4, data: &[0x40], fin: false }, |_, _| ev1_cnt += 1).unwrap();
        drv.process_event(&mut t, TransportEvent::BidiStreamData { stream_id: 4, data: &[0x40, 0x00], fin: true }, |ev, _| saw_ignored |= matches!(ev, H3Event::Ignored { frame_type: 0x40, stream_id: 4 })).unwrap();
        assert_eq!((saw_req, ev1_cnt, saw_ignored), (true, 0, true));
    }

    #[test]
    fn p1_bounded_push_id_sets_sequential_and_sparse_dos() {
        let mut server = srv_cfg(H3Config::new().with_max_concurrent_streams(64).with_max_control_frames(100_000));
        server.feed_control_frame(&mk_settings(&[])).unwrap();
        server.feed_control_frame(&mk_frame(&H3Frame::MaxPushId { push_id: 1_000_000 })).unwrap();
        let iters = if cfg!(debug_assertions) { 1_000u64 } else { 10_000u64 };
        for id in 0..iters {
            server.feed_control_frame(&mk_frame(&H3Frame::CancelPush { push_id: id })).unwrap();
        }
        assert_eq!(server.tracked_push_id_count(), 0);
        for i in 0..iters {
            server.feed_control_frame(&mk_frame(&H3Frame::CancelPush { push_id: 20_000 + i * 3 })).unwrap();
        }
        assert!(server.tracked_push_id_count() <= 512);
    }

    #[test]
    fn p1_warm_qpack_encoder_wide_32_and_64_headers() {
        for count in [32usize, 64] {
            let (mut enc, mut dec) = (QpackEncoder::new(16_384, true), QpackDecoder::new(16_384, 16));
            let mut hdrs: Vec<(Vec<u8>, Vec<u8>)> =
                vec![(b":method".to_vec(), b"GET".to_vec()), (b":scheme".to_vec(), b"https".to_vec()), (b":authority".to_vec(), b"wide.example.com".to_vec()), (b":path".to_vec(), b"/items".to_vec())];
            while hdrs.len() < count {
                let i = hdrs.len();
                hdrs.push((format!("x-w-{i:02}").into_bytes(), format!("v-{i:02}").into_bytes()));
            }
            let refs: Vec<(&[u8], &[u8])> = hdrs.iter().map(|(n, v)| (n.as_slice(), v.as_slice())).collect();
            let (mut blk1, mut enc_stream, mut blk2, mut enc_stream2) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
            enc.encode_field_section(&refs, &mut blk1, Some(&mut enc_stream));
            dec.feed_encoder_stream(&enc_stream).unwrap();
            enc.encode_field_section(&refs, &mut blk2, Some(&mut enc_stream2));
            if !enc_stream2.is_empty() {
                dec.feed_encoder_stream(&enc_stream2).unwrap();
            }
            assert!(blk2.len() < count * 4);
            let mut scratch = QpackScratch::new();
            assert!(dec.decode_field_section(&blk2, &mut scratch, 65_536).unwrap() > 0 && scratch.len() == count);
            for (i, (n, v)) in refs.iter().enumerate() {
                assert_eq!(scratch.get(i), Some((*n, *v)));
            }
        }
    }

    #[test]
    fn p2_grease_custom_settings_peer_unknown_settings_and_partial_send_data() {
        let mut conn = srv_cfg(H3Config::new().with_grease(true));
        assert_eq!((conn.add_custom_setting(0x02, 1), conn.add_custom_setting(0x06, 1024)), (Err(H3Error::SettingsError), Err(H3Error::SettingsError)));
        conn.add_custom_setting(0x99, 42).unwrap();
        assert_eq!((conn.add_custom_setting(0x99, 43), conn.custom_settings()), (Err(H3Error::SettingsError), &[H3Setting { id: H3SettingId::Unknown(0x99), value: 42 }][..]));
        let mut ctrl = Vec::new();
        conn.encode_local_control_stream(&mut ctrl).unwrap();
        let (ty, n0) = UniStreamType::decode(&ctrl).unwrap();
        assert_eq!(ty, UniStreamType::Control);
        let (H3Frame::Settings { payload }, n1) = parse_h3_frame(&ctrl[n0..], 65_536).unwrap() else { panic!("expected SETTINGS") };
        let parsed: Vec<H3Setting> = H3SettingsIter::new(payload).collect::<Result<_, _>>().unwrap();
        assert!(parsed.contains(&H3Setting { id: H3SettingId::Unknown(0x99), value: 42 }) && parsed.contains(&H3Setting { id: H3SettingId::Unknown(0x21), value: 0 }));
        let (f2, n2) = parse_h3_frame(&ctrl[n0 + n1..], 65_536).unwrap();
        assert_eq!((f2, n0 + n1 + n2), (H3Frame::Unknown { frame_type: 0x21, payload: &[] }, ctrl.len()));
        let mut peer = srv();
        peer.feed_control_frame(&ctrl[n0..n0 + n1]).unwrap();
        assert_eq!((peer.peer_setting(0x99), peer.peer_setting(0x21), peer.peer_setting(0x777), peer.peer_unknown_settings().len()), (Some(42), Some(0), None, 2));
        let (mut drv, mut t) = (H3TransportDriver::new(srv()), MockTransport { max_chunk: Some(1024), stream_cap: Some(1024), ..Default::default() });
        drv.send_headers(&mut t, 0, &[(b":status", b"200")], false).unwrap();
        t.bidi.clear();
        t.stream_cap = Some(10);
        t.max_chunk = Some(10);
        let (sent, _) = drv.send_data_partial(&mut t, 0, b"0123456789abcdef", true).unwrap();
        assert_eq!((sent, t.bidi.len(), t.bidi[0].2), (8, 1, false));
        let (sent2, _) = drv.send_data_partial(&mut t, 0, &b"0123456789abcdef"[sent..], true).unwrap();
        assert_eq!((sent2, t.bidi[1].2), (8, true));
    }
}

mod robustness_guards {

    use crate::common::{cli_cfg, drv_tr, feed_bidi_ok, mk_frame, mk_hdrs as encode_headers_frame, mk_req, mk_settings, srv, srv_cfg};
    use alloc::{vec, vec::Vec};
    use marbhttp_h3::{encode_h3_frame, encode_webtransport_bidi_header, parse_h3_frame, H3Config, H3Connection, H3Error, H3Event, H3Frame, H3SettingId, H3SettingsIter, TransportEvent};

    #[test]
    fn p1_a0016f45_server_head_response_with_content_length_auto_tracked() {
        let (mut conn, head_req) = (srv(), mk_req(b"HEAD", b"example.com", b"/asset.bin"));
        let (ev, consumed) = conn.feed_request_frame(0, &head_req, true).unwrap();
        assert!(consumed == head_req.len() && matches!(ev, H3Event::RequestHeaders { stream_id: 0, fin: true, .. }));
        let mut out = Vec::new();
        conn.encode_headers(0, &[(b":status", b"200"), (b"content-length", b"1024")], &mut out, None).unwrap();
        assert!(!out.is_empty());
        let (mut drv, mut tx, mut events) = (drv_tr(srv()).0, drv_tr(srv()).1, Vec::new());
        drv.process_event(&mut tx, TransportEvent::BidiStreamData { stream_id: 0, data: &head_req, fin: true }, &mut |ev: H3Event<'_>, _: &H3Connection| {
            events.push(matches!(ev, H3Event::RequestHeaders { stream_id: 0, fin: true, .. }))
        })
        .unwrap();
        assert_eq!(events, vec![true]);
        drv.send_headers(&mut tx, 0, &[(b":status", b"200"), (b"content-length", b"1024")], true).unwrap();
        feed_bidi_ok(&mut drv, &mut tx, 4, &head_req, false).unwrap();
        feed_bidi_ok(&mut drv, &mut tx, 4, b"", true).unwrap();
        drv.send_headers(&mut tx, 4, &[(b":status", b"103"), (b"link", b"</style.css>; rel=preload")], false).unwrap();
        drv.send_headers(&mut tx, 4, &[(b":status", b"200"), (b"content-length", b"4096")], true).unwrap();
        feed_bidi_ok(&mut drv, &mut tx, 8, &head_req, true).unwrap();
        drv.send_headers(&mut tx, 8, &[(b":status", b"200"), (b"content-length", b"1024")], false).unwrap();
        assert_eq!(drv.send_data(&mut tx, 8, b"illegal-body", true), Err(H3Error::ContentLengthMismatch));
    }

    #[test]
    fn p1_a0016f45_webtransport_config_default_max_sessions() {
        let cfg = H3Config::new().with_enable_webtransport(true);
        assert_eq!((cfg.enable_webtransport, cfg.webtransport_max_sessions), (true, 64));
        let mut settings_wire = Vec::new();
        srv_cfg(cfg).encode_local_control_stream(&mut settings_wire).unwrap();
        let (H3Frame::Settings { payload }, _) = parse_h3_frame(&settings_wire[1..], 4096).unwrap() else { panic!("expected SETTINGS frame") };
        let (mut saw_enable, mut saw_max) = (false, None);
        for s in H3SettingsIter::new(payload).map(Result::unwrap) {
            match s.id {
                H3SettingId::EnableWebTransport => saw_enable = s.value == 1,
                H3SettingId::WebTransportMaxSessions => saw_max = Some(s.value),
                _ => {}
            }
        }
        assert_eq!((saw_enable, saw_max), (true, Some(64)));
        assert_eq!(
            (
                H3Config::new().with_webtransport_max_sessions(4).with_enable_webtransport(true).webtransport_max_sessions,
                H3Config::new().with_enable_webtransport(true).with_webtransport_max_sessions(4).webtransport_max_sessions,
                H3Config::new().with_enable_webtransport(true).with_webtransport_max_sessions(0).webtransport_max_sessions
            ),
            (4, 4, 0)
        );
        let mut server = srv_cfg(H3Config::new().with_enable_webtransport(true));
        let wt_connect = encode_headers_frame(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example.com"), (b":path", b"/echo")]);
        assert!(matches!(server.feed_request_frame(0, &wt_connect, false).unwrap().0, H3Event::RequestHeaders { stream_id: 0, fin: false, .. }) && !server.is_webtransport_session(0));
        server.encode_headers(0, &[(b":status", b"200")], &mut Vec::new(), None).unwrap();
        assert!(server.is_webtransport_session(0));
    }

    #[test]
    fn p1_a0016f45_webtransport_bidi_inbound_fin_allows_server_reply() {
        let (mut drv, mut tx) = drv_tr(srv_cfg(H3Config::new().with_enable_webtransport(true)));
        let wt_connect = encode_headers_frame(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example.com"), (b":path", b"/echo")]);
        feed_bidi_ok(&mut drv, &mut tx, 0, &wt_connect, false).unwrap();
        drv.send_response(&mut tx, 0, &[(b":status", b"200")], None, false).unwrap();
        assert!(drv.connection().is_webtransport_session(0));
        let (mut bidi_open_fin, mut got) = (Vec::new(), Vec::new());
        encode_webtransport_bidi_header(0, &mut bidi_open_fin).unwrap();
        bidi_open_fin.extend_from_slice(b"ping");
        drv.process_event(&mut tx, TransportEvent::BidiStreamData { stream_id: 4, data: &bidi_open_fin, fin: true }, &mut |ev: H3Event<'_>, _: &H3Connection| {
            if let H3Event::WebTransportBidiData { stream_id, session_id, data, fin } = ev {
                got.push((stream_id, session_id, data.to_vec(), fin));
            }
        })
        .unwrap();
        assert_eq!((got, drv.connection().webtransport_bidi_session(4)), (vec![(4, 0, b"ping".to_vec(), true)], Some(0)));
        drv.send_webtransport_bidi_data(&mut tx, 4, b"pong-1", false).unwrap();
        assert_eq!(drv.connection().webtransport_bidi_session(4), Some(0));
        drv.send_webtransport_bidi_data(&mut tx, 4, b"pong-2", true).unwrap();
        assert_eq!(drv.connection().webtransport_bidi_session(4), None);
        let mut bidi_open = Vec::new();
        encode_webtransport_bidi_header(0, &mut bidi_open).unwrap();
        bidi_open.extend_from_slice(b"hello");
        feed_bidi_ok(&mut drv, &mut tx, 8, &bidi_open, false).unwrap();
        feed_bidi_ok(&mut drv, &mut tx, 8, b"-world", true).unwrap();
        assert_eq!(drv.connection().webtransport_bidi_session(8), Some(0));
        drv.send_webtransport_bidi_data(&mut tx, 8, b"ack", true).unwrap();
        assert_eq!(drv.connection().webtransport_bidi_session(8), None);
        let mut bidi_open3 = Vec::new();
        encode_webtransport_bidi_header(0, &mut bidi_open3).unwrap();
        feed_bidi_ok(&mut drv, &mut tx, 12, &bidi_open3, true).unwrap();
        assert_eq!(drv.connection().webtransport_bidi_session(12), Some(0));
        drv.connection_mut().close_webtransport_session(0);
        assert_eq!(drv.connection().webtransport_bidi_session(12), None);
    }

    #[test]
    fn p1_a0016f45_bounded_push_id_sets_under_churn() {
        let mut client = cli_cfg(H3Config::new().with_max_concurrent_streams(8).with_max_control_frames(4096));
        client.feed_control_frame(&mk_settings(&[])).unwrap();
        client.encode_max_push_id(10_000, &mut Vec::new()).unwrap();
        for i in 0..512u64 {
            assert_eq!(client.feed_control_frame(&mk_frame(&H3Frame::CancelPush { push_id: i * 17 + 1 })).unwrap().0, H3Event::CancelPush { push_id: i * 17 + 1 });
        }
        assert!(client.tracked_push_id_count() <= 64);
        for i in 0..512u64 {
            assert_eq!(client.feed_control_frame(&mk_frame(&H3Frame::CancelPush { push_id: i })).unwrap().0, H3Event::CancelPush { push_id: i });
        }
        assert!(client.tracked_push_id_count() <= 64 && client.local_max_push_id() == Some(10_000));
    }

    #[test]
    fn wave21a_h3_error_hash_config_strict_and_conn_parity() {
        use marbhttp_h3::{H3ErrorCode, H3ErrorScope, ZeroRttPolicy, MAX_VARINT};
        use std::collections::HashSet;
        let (e1, e2, mut errs) = (H3Error::FrameUnexpected, H3Error::HeaderSecurity(marbhttp_header_secure::SecureError::UnexpectedBody), HashSet::new());
        errs.insert(e1);
        errs.insert(e2);
        assert_eq!(
            (errs.len(), e1.error_code(), e1.h3_error_code(), e1.scope(), e1.is_connection_error(), e1.is_stream_error(), e1.is_local_error()),
            (2, H3ErrorCode::FrameUnexpected, H3ErrorCode::FrameUnexpected, H3ErrorScope::Connection, true, false, false)
        );
        let strict = H3Config::strict()
            .with_max_field_section_size(usize::MAX)
            .with_qpack_max_table_capacity(usize::MAX)
            .with_qpack_blocked_streams(u64::MAX)
            .with_webtransport_max_sessions(u64::MAX)
            .with_max_frame_payload_size(usize::MAX);
        assert!(strict.header_security.require_authority_or_host);
        assert_eq!(
            (strict.zero_rtt_policy, strict.max_field_section_size, strict.qpack_max_table_capacity, strict.qpack_blocked_streams, strict.webtransport_max_sessions),
            (ZeroRttPolicy::Disabled, MAX_VARINT as usize, MAX_VARINT as usize, MAX_VARINT, MAX_VARINT)
        );
        let (mut srv, mut settings, mut orig) = (H3Connection::new_established(H3Config::strict()), Vec::new(), Vec::new());
        assert!(!srv.peer_settings_received());
        encode_h3_frame(&H3Frame::Settings { payload: &[] }, &mut settings).unwrap();
        srv.feed_control_frame(&settings).unwrap();
        assert!(srv.peer_settings_received());
        srv.send_origin(&[b"https://example.com"], &mut orig).unwrap();
        assert!(matches!(parse_h3_frame(&orig, 4096).unwrap().0, H3Frame::Origin { .. }));
    }

    #[test]
    fn rfc9114_s431_mandatory_authority_or_host_for_http_https() {
        use marbhttp_h3::{validate_h3_request, H3ErrorCode, QpackDecoder, QpackEncoder, QpackScratch};
        use marbhttp_header_secure::SecureError;
        let cfg = H3Config::new().header_security;
        assert!(cfg.require_authority_or_host);
        let check = |hdrs: &[(&[u8], &[u8])]| {
            let mut sc = QpackScratch::new();
            hdrs.iter().for_each(|&(k, v)| sc.push(k, v));
            validate_h3_request(&sc, &cfg)
        };
        let illegal: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")];
        let err = check(illegal).unwrap_err();
        assert_eq!((err, err.h3_error_code()), (H3Error::HeaderSecurity(SecureError::MissingHost), H3ErrorCode::MessageError));
        for scheme in [b"http".as_slice(), b"HTTPS"] {
            assert_eq!(check(&[(b":method", b"GET"), (b":scheme", scheme), (b":path", b"/")]), Err(H3Error::HeaderSecurity(SecureError::MissingHost)));
        }
        assert_eq!(srv().feed_request_frame(0, &encode_headers_frame(illegal), true), Err(H3Error::HeaderSecurity(SecureError::MissingHost)));
        assert_eq!(cli_cfg(H3Config::new()).encode_headers(0, illegal, &mut Vec::new(), None), Err(H3Error::HeaderSecurity(SecureError::MissingHost)));
        for ok in [
            &[(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")][..],
            &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"host", b"example.com")],
            &[(b":method", b"OPTIONS"), (b":scheme", b"https"), (b":path", b"*")],
            &[(b":method", b"GET"), (b":scheme", b"urn"), (b":path", b"/foo")],
        ] {
            assert!(check(ok).is_ok());
        }
        let (mut block, mut qsc) = (Vec::new(), QpackScratch::new());
        QpackEncoder::new(0, true).encode_field_section(illegal, &mut block, None);
        QpackDecoder::new(4096, 0).decode_field_section(&block, &mut qsc, 65_536).unwrap();
        assert_eq!(validate_h3_request(&qsc, &cfg), Err(H3Error::HeaderSecurity(SecureError::MissingHost)));
    }
}

mod api_parity {

    use crate::common::{cli, cli_cfg, drv_tr, mk_data, mk_frame, mk_hdrs, mk_hdrs_raw, mk_req, mk_settings, req4, srv, srv_cfg};
    use core::{fmt::Debug, hash::Hash};
    use marbhttp_h3::*;
    use marbhttp_header_secure::{SecureConfig, SecureError};
    fn wt_cfg(max_sessions: u64) -> H3Config {
        H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(max_sessions)
    }
    fn wt_settings(max_sessions: u64) -> Vec<u8> {
        mk_settings(&[
            H3Setting { id: H3SettingId::EnableConnectProtocol, value: 1 },
            H3Setting { id: H3SettingId::H3Datagram, value: 1 },
            H3Setting { id: H3SettingId::EnableWebTransport, value: 1 },
            H3Setting { id: H3SettingId::WebTransportMaxSessions, value: max_sessions },
        ])
    }
    fn wt_connect_req<'a>(auth: &'a [u8], path: &'a [u8]) -> [(&'a [u8], &'a [u8]); 5] {
        [(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", auth), (b":path", path)]
    }

    #[test]
    fn wave26d_outbound_request_validation_delegation_parity() {
        let (mut c, mut out) = (cli(), Vec::new());
        assert!(c.encode_headers(0, &[(b":method", b"OPTIONS"), (b":scheme", b"https"), (b":path", b"*")], &mut out, None).is_ok());
        assert_eq!(c.encode_headers(4, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")], &mut out, None), Err(H3Error::HeaderSecurity(SecureError::MissingHost)));
        assert!(c.encode_headers(8, &[(b":method", b"CONNECT"), (b":authority", b"tunnel.example:443")], &mut out, None).is_ok());
        for (hdrs, exp) in [
            (&[(b":method".as_slice(), b"CONNECT".as_slice()), (b":authority", b"tunnel.example")][..], H3Error::HeaderSecurity(SecureError::MalformedHost)),
            (&[(b":method", b"CONNECT"), (b":authority", b"tunnel.example:443"), (b":path", b"/")], H3Error::InvalidPseudoHeader),
            (&[(b":method", b"CONNECT"), (b":authority", b"tunnel.example:443"), (b"content-length", b"10")], H3Error::HeaderSecurity(SecureError::UnexpectedBody)),
            (&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt")], H3Error::InvalidPseudoHeader),
        ] {
            out.clear();
            assert_eq!(c.encode_headers(12, hdrs, &mut out, None), Err(exp));
        }
        let wt_settings =
            mk_settings(&[H3Setting { id: H3SettingId::EnableWebTransport, value: 1 }, H3Setting { id: H3SettingId::H3Datagram, value: 1 }, H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 4 }]);
        c.feed_control_frame(&wt_settings).unwrap();
        out.clear();
        assert!(c.encode_headers(12, &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt")], &mut out, None).is_ok());
        for (hdrs, exp) in [
            (&[(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example"), (b":path", b"/ws")][..], H3Error::InvalidPseudoHeader),
            (
                &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt"), (b"content-length", b"0")],
                H3Error::HeaderSecurity(SecureError::UnexpectedBody),
            ),
            (
                &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt"), (b"host", b"evil.example")],
                H3Error::HeaderSecurity(SecureError::HostAuthorityMismatch),
            ),
        ] {
            out.clear();
            assert_eq!(c.encode_headers(16, hdrs, &mut out, None), Err(exp));
        }
        let mut tight = cli_cfg(H3Config::new().with_header_security(SecureConfig::new().with_max_headers(4)));
        tight.feed_control_frame(&wt_settings).unwrap();
        out.clear();
        assert_eq!(
            tight.encode_headers(0, &[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt")], &mut out, None),
            Err(H3Error::HeaderSecurity(SecureError::TooLarge))
        );
    }

    #[test]
    fn wave26d_outbound_response_and_trailer_validation_delegation_parity() {
        let (mut s, mut out) = (srv(), Vec::new());
        for (hdrs, exp) in [
            (&[(b"content-type".as_slice(), b"text/plain".as_slice())][..], H3Error::InvalidPseudoHeader),
            (&[(b":status", b"101")], H3Error::InvalidPseudoHeader),
            (&[(b":status", b"200"), (b":status", b"200")], H3Error::InvalidPseudoHeader),
            (&[(b":status", b"20\r\n")], H3Error::InvalidHeaderValue),
        ] {
            assert_eq!(s.encode_headers(0, hdrs, &mut out, None), Err(exp));
        }
        for (hdrs, exp) in
            [(&[(b":status".as_slice(), b"200".as_slice())][..], H3Error::InvalidPseudoHeader), (&[(b"content-length", b"5")], H3Error::ForbiddenHeader), (&[(b"host", b"example.com")], H3Error::ForbiddenHeader)]
        {
            assert_eq!(s.encode_trailers(0, hdrs, &mut out, None), Err(exp));
        }
        assert!(s.encode_trailers(0, &[(b"x-checksum", b"sha256=abc")], &mut out, None).is_ok());
    }

    #[test]
    fn wave26d_qpack_set_capacity_try_evict_to_is_atomic_on_referenced_entry() {
        let (mut enc, mut enc_inst, mut wire) = (QpackEncoder::new(256, true), Vec::new(), Vec::new());
        enc.set_max_blocked_streams(4);
        enc.encode_field_section_for_stream(0, &[(b"x-first", b"1")], &mut wire, Some(&mut enc_inst));
        enc.feed_decoder_stream(&[0x80]).unwrap();
        wire.clear();
        enc.encode_field_section_for_stream(4, &[(b"x-second", b"2")], &mut wire, Some(&mut enc_inst));
        let (before_len, before_dropped) = (enc.dynamic_table().len(), enc.dynamic_table().dropped_count());
        assert_eq!(before_len, 2);
        let mut tbl = enc.dynamic_table().clone();
        assert_eq!((tbl.set_capacity(0), tbl.len(), tbl.dropped_count()), (Err(H3Error::QpackEncoderStreamError), before_len, before_dropped));
        enc.feed_decoder_stream(&[0x84]).unwrap();
        let mut tbl2 = enc.dynamic_table().clone();
        assert!(tbl2.set_capacity(0).is_ok() && tbl2.is_empty());
    }

    #[test]
    fn wave26d_public_trait_harmonization_hash_and_debug() {
        fn hd<T: Hash + Debug>() {}
        fn dbg<T: Debug>() {}
        hd::<(H3Error, H3ErrorCode, QuicTransportErrorCode, H3ErrorScope, H3FrameType, H3SettingId, UniStreamType, H3FrameHeader, H3Setting, H3Frame<'_>)>();
        hd::<(Capsule<'_>, EncryptionLevel, ZeroRttPolicy, QuicPacketHeader<'_>, ConnectionCloseFrame<'_>, QpackEncoderInstruction, QpackDecoderInstruction, QpackDecodeStatus, H3Role, PeerSettings)>();
        dbg::<(H3Config, H3Connection, QpackScratch, QpackDynamicTable, QpackDecoder, QpackEncoder, QuicLifecycle)>();
        dbg::<(H3SettingsIter<'_>, H3OriginIter<'_>, CapsuleReader, VersionListIter<'_>, H3RequestHead, H3ResponseHead, H3TransportDriver)>();
    }

    #[test]
    fn crate_root_reexports_and_error_hash_parity() {
        use marbhttp_h3::{ExtensiblePriority, Framing, H3Framing, Header, SecureConfig, SecureError, Span};
        use std::collections::HashSet;
        let _: H3Framing = Framing::ContentLength(0);
        let prio: ExtensiblePriority = H3Priority::DEFAULT;
        let hdr = Header { name: Span { off: 0, len: 4 }, value: Span { off: 5, len: 3 } };
        assert!(prio.urgency == 3 && (hdr.name.len, hdr.value.len) == (4, 3) && SecureConfig::new().max_headers > 0);
        let set = HashSet::from([
            H3Error::FrameError,
            H3Error::FrameUnexpected,
            H3Error::HeaderSecurity(SecureError::UnexpectedBody),
            H3Error::HeaderSecurity(SecureError::DuplicateContentLength),
            H3Error::HeaderSecurity(SecureError::DuplicateHost),
        ]);
        assert_eq!(set.len(), 5);
    }

    #[test]
    fn p1_rejected_request_headers_do_not_advance_goaway_or_leak_method() {
        let mut s = srv_cfg(H3Config::new().with_max_body(8));
        assert_eq!(s.feed_request_frame(0, &mk_hdrs(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.example"), (b":path", b"/big"), (b"content-length", b"100")]), false), Err(H3Error::BodyTooLarge));
        assert_eq!((s.next_goaway_stream_id(), s.active_stream_count()), (0, 0));
        assert_eq!(
            s.feed_request_frame(4, &mk_hdrs(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.example"), (b":path", b"/fin"), (b"content-length", b"4")]), true),
            Err(H3Error::ContentLengthMismatch)
        );
        assert_eq!((s.next_goaway_stream_id(), s.active_stream_count()), (0, 0));
        let mut srv_wt = srv_cfg(wt_cfg(1));
        srv_wt.feed_control_frame(&wt_settings(1)).unwrap();
        let frame_wt = mk_hdrs(&wt_connect_req(b"wt.example", b"/s"));
        srv_wt.feed_request_frame(0, &frame_wt, false).unwrap();
        assert_eq!((srv_wt.next_goaway_stream_id(), srv_wt.feed_request_frame(4, &frame_wt, false), srv_wt.next_goaway_stream_id()), (4, Err(H3Error::MaxConcurrentStreamsExceeded), 4));
    }

    #[test]
    fn p1_qpack_unblocked_error_and_inline_push_promise_error_cleanup() {
        let sw = wt_settings(4);
        let mut c = cli_cfg(wt_cfg(4).with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4));
        c.feed_control_frame(&sw).unwrap();
        c.encode_headers(0, &wt_connect_req(b"wt.example", b"/s"), &mut Vec::new(), None).unwrap();
        let (mut srv_enc, mut enc_inst, mut bad_resp_fs) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new());
        srv_enc.encode_field_section_for_stream(0, &[(b":status", b"200"), (b"content-length", b"5"), (b"x-dyn-trigger", b"abc")], &mut bad_resp_fs, Some(&mut enc_inst));
        assert!(matches!(c.feed_request_frame(0, &mk_hdrs_raw(&bad_resp_fs), false).unwrap().0, H3Event::HeadersBlocked { stream_id: 0, .. }));
        c.feed_qpack_encoder_stream(&enc_inst).unwrap();
        assert_eq!(c.poll_unblocked(), Some(Err(H3Error::HeaderSecurity(SecureError::UnexpectedBody))));
        c.encode_goaway(0, &mut Vec::new()).unwrap();
        assert!(c.is_drained());
        let mut cli2 = cli();
        cli2.feed_control_frame(&sw).unwrap();
        cli2.encode_max_push_id(10, &mut Vec::new()).unwrap();
        cli2.encode_headers(0, &req4(b"GET", b"p.example", b"/"), &mut Vec::new(), None).unwrap();
        cli2.feed_request_frame(0, &mk_hdrs(&[(b":status", b"103")]), false).unwrap();
        assert_eq!(cli2.active_stream_count(), 1);
        let (mut enc0, mut fs_pp) = (QpackEncoder::new(0, true), Vec::new());
        enc0.encode_field_section(&req4(b"POST", b"p.example", b"/push"), &mut fs_pp, None);
        assert!(cli2.feed_request_frame(0, &mk_frame(&H3Frame::PushPromise { push_id: 0, encoded_field_section: &fs_pp }), false) == Err(H3Error::InvalidPseudoHeader) && cli2.active_stream_count() == 0);
    }

    #[test]
    fn h3_api_harmonization_and_early_abort_fused_qpack() {
        use core::hash::{Hash, Hasher};
        use marbhttp_h3::{encode_varint_into, encode_varint_vec, BoundedVecSink, SliceSink};
        use std::collections::hash_map::DefaultHasher;
        fn hash_of<T: Hash>(v: &T) -> u64 {
            let mut h = DefaultHasher::new();
            v.hash(&mut h);
            h.finish()
        }
        assert!(hash_of(&H3Config::new()) == hash_of(&H3Config::new()) && hash_of(&H3Config::new()) != hash_of(&H3Config::new().with_enable_h3_datagram(true)));
        let (mut sbuf, mut bvs_buf, mut vec_out, mut tiny_buf) = ([0u8; 8], Vec::new(), Vec::new(), Vec::new());
        let (mut slice_sink, mut bvs) = (SliceSink::new(&mut sbuf), BoundedVecSink::new(&mut bvs_buf, 8));
        assert_eq!((encode_varint_into(16384, &mut slice_sink), encode_varint_into(16384, &mut bvs), encode_varint_vec(16384, &mut vec_out)), (Ok(4), Ok(4), Ok(4)));
        assert!(slice_sink.as_slice() == bvs.as_slice() && bvs.as_slice() == vec_out.as_slice());
        assert_eq!((encode_varint_into(1u64 << 62, &mut vec_out), encode_varint_into(16384, &mut BoundedVecSink::new(&mut tiny_buf, 2))), (Err(H3Error::VarIntOverflow), Err(H3Error::BufferTooSmall)));
        let mut s = srv_cfg(H3Config::new().with_max_field_section_size(8192));
        s.feed_control_frame(&mk_settings(&[
            H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 4096 },
            H3Setting { id: H3SettingId::EnableConnectProtocol, value: 1 },
            H3Setting { id: H3SettingId::H3Datagram, value: 1 },
            H3Setting { id: H3SettingId::EnableWebTransport, value: 1 },
            H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 7 },
            H3Setting { id: H3SettingId::Unknown(0x21), value: 99 },
        ]))
        .unwrap();
        s.feed_control_frame(&mk_frame(&H3Frame::MaxPushId { push_id: 12 })).unwrap();
        assert_eq!(
            (
                s.remote_settings(),
                s.remote_enable_connect_protocol(),
                s.remote_h3_datagram(),
                s.remote_enable_webtransport(),
                s.remote_webtransport_max_sessions(),
                s.remote_max_push_id(),
                s.remote_unknown_settings(),
                s.remote_setting(0x21)
            ),
            (
                s.peer_settings(),
                s.peer_enable_connect_protocol(),
                s.peer_h3_datagram(),
                s.peer_enable_webtransport(),
                s.peer_webtransport_max_sessions(),
                s.peer_max_push_id(),
                s.peer_unknown_settings(),
                s.peer_setting(0x21)
            )
        );
        assert_eq!((s.remote_setting(0x21), s.remote_max_push_id()), (Some(99), Some(12)));
        let wt_cfg = wt_cfg(4);
        let mut c = cli_cfg(wt_cfg);
        c.feed_control_frame(&mk_settings(&[
            H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 300 },
            H3Setting { id: H3SettingId::EnableConnectProtocol, value: 1 },
            H3Setting { id: H3SettingId::H3Datagram, value: 1 },
            H3Setting { id: H3SettingId::EnableWebTransport, value: 1 },
            H3Setting { id: H3SettingId::WebTransportMaxSessions, value: 4 },
        ]))
        .unwrap();
        let mut out = Vec::new();
        c.encode_headers(0, &[(b":method", b"CONNECT"), (b":authority", b"tunnel.example:443")], &mut out, None).unwrap();
        assert!(!out.is_empty());
        out.clear();
        c.encode_headers(4, &wt_connect_req(b"wt.example", b"/s"), &mut out, None).unwrap();
        assert!(!out.is_empty());
        let (big_val, mut kept) = (vec![b'v'; 250], b"KEEP".to_vec());
        assert_eq!(c.encode_headers(8, &[(b":method", b"CONNECT"), (b":authority", b"tunnel.example:443"), (b"x-pad", &big_val)], &mut kept, None), Err(H3Error::FieldSectionTooLarge));
        assert_eq!(kept, b"KEEP");
        let mut cli_dyn = cli_cfg(wt_cfg);
        cli_dyn
            .feed_control_frame(&mk_settings(&[
                H3Setting { id: H3SettingId::QpackMaxTableCapacity, value: 4096 },
                H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 200 },
                H3Setting { id: H3SettingId::EnableConnectProtocol, value: 1 },
            ]))
            .unwrap();
        let (mut enc_inst, mut kept_dyn, mut kept_forbid) = (Vec::new(), b"KEEP".to_vec(), b"KEEP".to_vec());
        assert_eq!(cli_dyn.encode_headers(0, &[(b":method", b"CONNECT"), (b":authority", b"tunnel.example:443"), (b"x-pad", &big_val)], &mut kept_dyn, Some(&mut enc_inst)), Err(H3Error::FieldSectionTooLarge));
        assert!(kept_dyn == b"KEEP" && enc_inst.is_empty());
        assert_eq!(
            c.encode_headers(12, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/"), (b"connection", b"keep-alive")], &mut kept_forbid, None),
            Err(H3Error::ForbiddenHeader)
        );
        assert_eq!(kept_forbid, b"KEEP");
    }

    #[test]
    fn settings_supports_64_unknown_entries_and_rejects_duplicates_and_overflow() {
        let (mut conn, settings): (_, Vec<H3Setting>) = (srv(), (0..64u64).map(|i| H3Setting { id: H3SettingId::Unknown(0x200 + i), value: i }).collect());
        let wire = mk_settings(&settings);
        assert_eq!((conn.feed_control_frame(&wire).unwrap().1, conn.peer_unknown_settings().len()), (wire.len(), 64));
        let mut over = settings.clone();
        over.push(H3Setting { id: H3SettingId::Unknown(0x200 + 64), value: 64 });
        assert_eq!(srv().feed_control_frame(&mk_settings(&over)), Err(H3Error::SettingsError));
        let mut dup = settings;
        dup[63] = H3Setting { id: H3SettingId::Unknown(0x200 + 42), value: 999 };
        assert_eq!(srv().feed_control_frame(&mk_settings(&dup)), Err(H3Error::SettingsError));
    }

    #[test]
    fn quic_lifecycle_rejects_packet_number_above_max_varint() {
        let mut lc = QuicLifecycle::established(ZeroRttPolicy::Disabled);
        let h0 = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: false, pn_len: 1, dcid: b"\x01\x02\x03\x04" };
        let h1 = QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: true, pn_len: 1, dcid: b"\x01\x02\x03\x04" };
        assert_eq!(
            (
                lc.on_short_header_with_pn(&h0, 0),
                lc.on_short_header_with_pn(&h0, MAX_VARINT),
                lc.on_short_header_with_pn(&h0, MAX_VARINT + 1),
                lc.on_short_header_with_pn(&h0, u64::MAX),
                lc.on_short_header_with_pn(&h1, 0)
            ),
            (Ok(false), Ok(false), Err(H3Error::InvalidQuicPacket), Err(H3Error::InvalidQuicPacket), Ok(false))
        );
    }

    #[test]
    fn finish_fast_data_server_clears_head_method_on_error() {
        let (mut drv, mut tr) = drv_tr(srv());
        drv.connection_mut().feed_request_frame(0, &mk_hdrs(&[(b":method", b"HEAD"), (b":scheme", b"https"), (b":authority", b"head.example"), (b":path", b"/"), (b"content-length", b"5")]), false).unwrap();
        assert_eq!(drv.connection_mut().feed_request_frame(0, &mk_data(b"abc"), true), Err(H3Error::ContentLengthMismatch));
        drv.send_response(&mut tr, 0, &[(b":status", b"400"), (b"content-length", b"3")], Some(b"err"), true).unwrap();
    }

    #[test]
    fn conn_quic_and_frame_public_api_coverage() {
        assert!([0x02, 0x06, 0x08, 0x09].into_iter().all(H3FrameType::is_reserved_h2) && ![0x00, 0x01, 0x04].into_iter().any(H3FrameType::is_reserved_h2));
        assert!((0x02..=0x05).all(|s| H3SettingId::from_u64(s) == Err(H3Error::SettingsError)));
        assert!(
            UniStreamType::Control.is_critical()
                && UniStreamType::QpackEncoder.is_critical()
                && UniStreamType::QpackDecoder.is_critical()
                && !UniStreamType::Push.is_critical()
                && !UniStreamType::WebTransport.is_critical()
                && !UniStreamType::Unknown(0x21).is_critical()
        );
        assert_eq!(
            (QuicTransportErrorCode::ConnectionIdLimitError.as_u64(), QuicTransportErrorCode::from_u64(0x09), format!("{}", QuicTransportErrorCode::ConnectionIdLimitError)),
            (0x09, QuicTransportErrorCode::ConnectionIdLimitError, "CONNECTION_ID_LIMIT_ERROR".to_string())
        );
        assert_eq!(
            (
                QuicPacketHeader::Initial { version: QUIC_VERSION_1, dcid: &[], scid: &[], token: &[], payload_len: 0, pn_len: 1 }.encryption_level(),
                QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: &[], scid: &[], payload_len: 0, pn_len: 1 }.encryption_level(),
                QuicPacketHeader::Handshake { version: QUIC_VERSION_1, dcid: &[], scid: &[], payload_len: 0, pn_len: 1 }.encryption_level(),
                QuicPacketHeader::ShortOneRtt { spin_bit: false, key_phase: false, pn_len: 1, dcid: &[] }.encryption_level(),
                QuicPacketHeader::Retry { version: QUIC_VERSION_1, dcid: &[], scid: &[], retry_token: &[], integrity_tag: [0; 16] }.encryption_level(),
                QuicPacketHeader::VersionNegotiation { dcid: &[], scid: &[], versions: &[] }.encryption_level()
            ),
            (Some(EncryptionLevel::Initial), Some(EncryptionLevel::ZeroRtt), Some(EncryptionLevel::Handshake), Some(EncryptionLevel::OneRtt), None, None)
        );
        assert!([b"GET".as_slice(), b"HEAD", b"OPTIONS", b"TRACE"].into_iter().all(is_safe_zero_rtt_method) && ![b"POST".as_slice(), b"PUT", b"DELETE", b"CONNECT"].into_iter().any(is_safe_zero_rtt_method));
        let mut lc = QuicLifecycle::new(ZeroRttPolicy::RejectNonIdempotent);
        assert!(!lc.zero_rtt_accepted() && !lc.alpn_h3_negotiated() && lc.check_method_allowed(b"GET") == Err(H3Error::InvalidEncryptionState));
        lc.on_zero_rtt_packet(&QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: &[], scid: &[], payload_len: 0, pn_len: 1 }).unwrap();
        assert!(lc.zero_rtt_accepted() && lc.check_method_allowed(b"GET") == Ok(()) && lc.check_method_allowed(b"POST") == Err(H3Error::ZeroRttReplayRejected));
        lc.on_handshake_alpn(ALPN_H3).unwrap();
        assert!(lc.alpn_h3_negotiated());
        lc.confirm_handshake().unwrap();
        assert_eq!(lc.check_method_allowed(b"POST"), Ok(()));
        let mut conn = srv_cfg(H3Config::new().with_enable_h3_datagram(true).with_max_concurrent_streams(32));
        assert!(conn.config().max_concurrent_streams == 32 && conn.local_h3_datagram() && !conn.h3_datagram_enabled());
        conn.feed_control_frame(&mk_settings(&[H3Setting { id: H3SettingId::H3Datagram, value: 1 }])).unwrap();
        assert!(conn.h3_datagram_enabled());
        assert_eq!((conn.control_stream_id(), conn.qpack_encoder_stream_id(), conn.qpack_decoder_stream_id()), (None, None, None));
        for (sid, b) in [(2u64, 0x00u8), (6, 0x02), (10, 0x03)] {
            conn.open_uni_stream(sid, &[b]).unwrap();
        }
        assert_eq!((conn.control_stream_id(), conn.qpack_encoder_stream_id(), conn.qpack_decoder_stream_id()), (Some(2), Some(6), Some(10)));
        conn.feed_request_frame(0, &mk_req(b"POST", b"rst.example", b"/"), false).unwrap();
        assert_eq!(conn.active_stream_count(), 1);
        assert_eq!((conn.on_stream_stop_sending(0, H3ErrorCode::RequestCancelled), conn.active_stream_count()), (H3Event::StreamStopSending { stream_id: 0, error_code: H3ErrorCode::RequestCancelled }, 1));
        assert_eq!((conn.on_stream_reset(0, H3ErrorCode::RequestCancelled), conn.active_stream_count()), (H3Event::StreamReset { stream_id: 0, error_code: H3ErrorCode::RequestCancelled }, 0));
        let mut c = cli();
        c.encode_max_push_id(4, &mut Vec::new()).unwrap();
        c.open_uni_stream(7, &[0x01]).unwrap();
        c.bind_push_stream(7, &[0x00]).unwrap();
        assert_eq!(c.push_stream_id(7), Some(0));
        c.release_uni_stream_state(7);
        assert_eq!(c.push_stream_id(7), None);
    }

    #[test]
    fn audit_pillar2_cached_static_guards_deferred_ack_and_wt_cap() {
        // 1. Cached static request enforces max_concurrent_streams and duplicate stream guards
        let mut s = srv_cfg(H3Config::new().with_max_concurrent_streams(1));
        let req_wire = mk_req(b"GET", b"cache-guard.example", b"/");
        // Warm the static request cache on stream 0 (fin = true so stream 0 finishes)
        for sid in [0u64, 4] {
            s.feed_request_frame(sid, &req_wire, true).unwrap();
        }
        // Keep stream 8 open (fin = false) -> reaches max_concurrent_streams == 1
        s.feed_request_frame(8, &req_wire, false).unwrap();
        // Second HEADERS on open stream 8 is validated as trailers (rejects pseudo-headers), and stream 12 hits max_concurrent_streams
        assert_eq!(s.feed_request_frame(12, &req_wire, true), Err(H3Error::MaxConcurrentStreamsExceeded));
        assert_eq!(s.feed_request_frame(8, &req_wire, false), Err(H3Error::InvalidPseudoHeader));

        // 2. Deferred SectionAck: semantically invalid dynamic request emits ONLY StreamCancellation, not SectionAck
        let mut s2 = srv_cfg(H3Config::new().with_qpack_max_table_capacity(4096).with_qpack_blocked_streams(4));
        let (mut qenc, mut qes, mut bad_blk, mut ok_blk) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new(), Vec::new());
        qenc.encode_field_section_for_stream(0, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ack.example"), (b":path", b"/bad"), (b"connection", b"keep-alive")], &mut bad_blk, Some(&mut qes));
        qenc.encode_field_section_for_stream(4, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ack.example"), (b":path", b"/ok"), (b"x-good", b"1")], &mut ok_blk, Some(&mut qes));
        s2.feed_qpack_encoder_stream(&qes).unwrap();
        assert_eq!(s2.feed_request_frame(0, &crate::common::mk_hdrs_raw(&bad_blk), true), Err(H3Error::ForbiddenHeader));
        assert_eq!(s2.qpack().acknowledged_insert_count(), 0);
        assert!(s2.take_decoder_stream_bytes().is_empty(), "semantically rejected request must not emit SectionAck");
        s2.reset_request_stream(0);
        let dec_bytes = s2.take_decoder_stream_bytes();
        let (inst, consumed) = decode_decoder_instruction(&dec_bytes).unwrap();
        assert_eq!((inst, consumed), (QpackDecoderInstruction::StreamCancellation(0), dec_bytes.len()));
        s2.feed_request_frame(4, &crate::common::mk_hdrs_raw(&ok_blk), true).unwrap();
        assert!(s2.qpack().acknowledged_insert_count() > 0);
        let ack_bytes = s2.take_decoder_stream_bytes();
        assert_eq!(decode_decoder_instruction(&ack_bytes).unwrap().0, QpackDecoderInstruction::SectionAck(4));

        // 3. Client WebTransport session cap counts pending + active sessions
        let mut c = cli_cfg(wt_cfg(1));
        c.feed_control_frame(&wt_settings(4)).unwrap();
        let wt_req = wt_connect_req(b"wt.example", b"/s");
        c.encode_headers(0, &wt_req, &mut Vec::new(), None).unwrap();
        assert_eq!(c.encode_headers(4, &wt_req, &mut Vec::new(), None), Err(H3Error::MaxConcurrentStreamsExceeded));
    }

    #[test]
    fn audit_pillar5_wt_error_code_mapping_and_grease_skip() {
        assert_eq!((WT_ERROR_FIRST, WT_ERROR_LAST), (0x52e4_a40f_a8db, 0x52e5_ac98_3162));
        for code in [0u32, 1, 0x1d, 0x1e, 0x1f, 0x20, 0x1000, u32::MAX] {
            let h3 = wt_error_to_h3(code);
            let raw = h3.as_u64();
            assert!((WT_ERROR_FIRST..=WT_ERROR_LAST).contains(&raw) && !H3FrameType::is_grease(raw));
            assert_eq!(h3_error_to_wt(h3), Some(code));
        }
        assert_eq!(h3_error_to_wt(H3ErrorCode::from_u64(WT_ERROR_FIRST - 1)), None);
        assert_eq!(h3_error_to_wt(H3ErrorCode::from_u64(WT_ERROR_LAST + 1)), None);
        // Any GREASE value in the WT range must return None
        let first_grease_in_range = ((WT_ERROR_FIRST - 0x21).div_ceil(0x1f)) * 0x1f + 0x21;
        assert!(H3FrameType::is_grease(first_grease_in_range) && first_grease_in_range <= WT_ERROR_LAST);
        assert_eq!(h3_error_to_wt(H3ErrorCode::from_u64(first_grease_in_range)), None);
    }

    #[test]
    fn max_varint_stream_id_sentinel_rejected_everywhere() {
        let mut cli = H3Connection::new_client_established(H3Config::new());
        let mut srv = H3Connection::new_established(H3Config::new());
        // u64::MAX == NO_ID has low bits 0b11 (client-received uni); must be rejected and not corrupt control_stream_id.
        assert_eq!(cli.open_uni_stream(u64::MAX, &[0x00]), Err(H3Error::IdError));
        assert_eq!(cli.control_stream_id(), None);
        assert_eq!(cli.bind_push_stream(u64::MAX, &[0x00]), Err(H3Error::IdError));
        assert_eq!(cli.feed_push_frame(u64::MAX, &[0x00, 0x00], true), Err(H3Error::IdError));
        assert_eq!(srv.open_uni_stream(u64::MAX - 1, &[0x00]), Err(H3Error::IdError));
        assert_eq!(srv.control_stream_id(), None);
        // Client-bidi stream IDs above MAX_VARINT (low bits 0b00): MAX_VARINT + 1 and u64::MAX - 3.
        let req_hdrs = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")];
        let resp_hdrs = [(b":status".as_slice(), b"200".as_slice())];
        for bad_bidi in [MAX_VARINT + 1, u64::MAX - 3] {
            assert_eq!(srv.feed_request_frame(bad_bidi, &[0x01, 0x00], true), Err(H3Error::IdError));
            assert_eq!(srv.feed_request_data_chunk(bad_bidi, b"", true), Err(H3Error::IdError));
            assert_eq!(srv.finish_request_stream(bad_bidi), Err(H3Error::IdError));
            assert_eq!(cli.encode_headers(bad_bidi, &req_hdrs, &mut Vec::new(), None), Err(H3Error::IdError));
            assert_eq!(srv.encode_headers(bad_bidi, &resp_hdrs, &mut Vec::new(), None), Err(H3Error::IdError));
            assert_eq!(srv.encode_push_promise(bad_bidi, 0, &req_hdrs, &mut Vec::new(), None), Err(H3Error::IdError));
        }
        assert_eq!(srv.encode_push_headers(u64::MAX, &resp_hdrs, &mut Vec::new(), None), Err(H3Error::IdError));
        let (mut drv, mut tr) = drv_tr(srv);
        assert_eq!(drv.open_push_stream(&mut tr, u64::MAX, 0), Err(H3Error::IdError));
        assert_eq!(drv.send_response(&mut tr, MAX_VARINT + 1, &resp_hdrs, None, true), Err(H3Error::IdError));
    }

    #[test]
    fn h3_connection_inline_size_guard() {
        const MAX_H3_CONN_BYTES: usize = 2048;
        const _: () = assert!(core::mem::size_of::<H3Connection>() <= MAX_H3_CONN_BYTES);
        assert!(core::mem::size_of::<H3Connection>() <= MAX_H3_CONN_BYTES);
    }

    #[test]
    fn public_sans_io_priority_scheduler_rfc9218_ordering_blocking_and_reprioritize() {
        let mut sched = H3PriorityScheduler::with_seed(0x9e37_79b9);
        assert!(sched.is_empty() && sched.active_len() == 0 && sched.peek_next().is_none());

        // Stream 0 (client-initiated bidi stream 0) is supported alongside higher IDs.
        sched.push(0, H3Priority { urgency: 3, incremental: false });
        sched.push(4, H3Priority { urgency: 1, incremental: false });
        sched.push(8, H3Priority { urgency: 1, incremental: false });
        sched.push(12, H3Priority { urgency: 0, incremental: true });
        sched.push(16, H3Priority { urgency: 0, incremental: true });
        assert_eq!((sched.len(), sched.active_len(), sched.contains(0), sched.contains(99)), (5, 5, true, false));

        // Urgency 0 incremental streams round-robin cleanly without removing them.
        assert_eq!(sched.peek_next().map(|(id, _)| id), Some(12));
        assert_eq!(sched.next_stream().map(|(id, _)| id), Some(12));
        assert_eq!(sched.next_stream().map(|(id, _)| id), Some(16));
        assert_eq!(sched.next_stream().map(|(id, _)| id), Some(12));

        // Block both urgency-0 streams -> urgency-1 non-incremental FIFO (stream 4 stays head until blocked/removed).
        sched.on_stream_blocked(12);
        sched.on_stream_blocked(12);
        sched.on_stream_blocked(16);
        assert_eq!((sched.len(), sched.active_len()), (5, 3));
        assert_eq!(sched.next_stream().map(|(id, _)| id), Some(4));
        assert_eq!(sched.next_stream().map(|(id, _)| id), Some(4));

        // Reprioritize stream 0 to urgency 0 -> immediately preempts stream 4.
        sched.reprioritize(0, H3Priority { urgency: 0, incremental: false });
        assert_eq!(sched.next_stream().map(|(id, _)| id), Some(0));

        // Unblock stream 12 -> joins urgency 0 behind stream 0 (remove 0 to observe 12).
        sched.on_stream_writable(12);
        sched.on_stream_writable(12);
        assert!(sched.remove(0));
        assert!(!sched.remove(0));
        assert_eq!(sched.next_stream().map(|(id, _)| id), Some(12));

        // push_from_connection pulls the RFC 9218 priority stored on H3Connection.
        let mut srv = H3Connection::new_established(H3Config::new());
        srv.feed_control_frame(&mk_settings(&[])).unwrap();
        srv.feed_control_frame(&mk_frame(&H3Frame::PriorityUpdateRequest { element_id: 20, priority_field_value: b"u=0, i" })).unwrap();
        sched.remove(12);
        sched.remove(16);
        sched.push_from_connection(20, &srv);
        assert_eq!(sched.next_stream(), Some((20, H3Priority { urgency: 0, incremental: true })));

        // Clear resets all state and frees slots cleanly for reuse.
        sched.clear();
        assert!(sched.is_empty() && sched.active_len() == 0);
        sched.push(0, H3Priority::DEFAULT);
        assert_eq!(sched.next_stream(), Some((0, H3Priority::DEFAULT)));
    }

    #[test]
    fn opt_in_extension_frames_control_request_push_and_reserved_rejection() {
        let ext_ty = 0x1337u64;
        let payload = b"custom-ext-payload";
        let mut srv = H3Connection::new_established(H3Config::new());
        let mut cli = H3Connection::new_client_established(H3Config::new());

        // Built-in H3 and reserved HTTP/2 frame types cannot be registered or encoded as extension frames.
        for forbidden in [0x00u64, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0c, 0x0d, 0x0f_0700, 0x0f_0701, MAX_VARINT + 1] {
            assert!(srv.register_extension_frame_type(forbidden).is_err());
            assert!(cli.encode_extension_frame(forbidden, payload, &mut Vec::new()).is_err());
        }

        // Encode an opt-in extension frame.
        let mut ext_wire = Vec::new();
        let written = cli.encode_extension_frame(ext_ty, payload, &mut ext_wire).unwrap();
        assert_eq!(written, ext_wire.len());

        // Default behavior when unregistered: safely ignored (RFC 9114 §9).
        srv.feed_control_frame(&mk_settings(&[])).unwrap();
        assert_eq!(srv.feed_control_frame(&ext_wire).unwrap().0, H3Event::Ignored { frame_type: ext_ty, stream_id: 2 });
        assert_eq!(srv.feed_request_frame(0, &ext_wire, false).unwrap().0, H3Event::Ignored { frame_type: ext_ty, stream_id: 0 });

        // Register extension frame type -> delivered as H3Event::ExtensionFrame on Control and Request streams.
        srv.register_extension_frame_type(ext_ty).unwrap();
        assert!(srv.is_extension_frame_type_registered(ext_ty));
        assert_eq!(srv.feed_control_frame(&ext_wire).unwrap().0, H3Event::ExtensionFrame { frame_type: ext_ty, stream_id: 2, payload });
        assert_eq!(srv.feed_request_frame(0, &ext_wire, false).unwrap().0, H3Event::ExtensionFrame { frame_type: ext_ty, stream_id: 0, payload });

        // Reserved HTTP/2 frame types are still strictly rejected even with extension frames registered.
        assert_eq!(srv.feed_control_frame(&[0x02, 0x00]), Err(H3Error::FrameUnexpected));

        // Unregister reverts back to H3Event::Ignored.
        srv.unregister_extension_frame_type(ext_ty);
        assert!(!srv.is_extension_frame_type_registered(ext_ty));
        assert_eq!(srv.feed_control_frame(&ext_wire).unwrap().0, H3Event::Ignored { frame_type: ext_ty, stream_id: 2 });

        // Also works on Push streams (client side).
        cli.feed_control_frame(&mk_settings(&[])).unwrap();
        let mut max_push_wire = Vec::new();
        cli.encode_max_push_id(4, &mut max_push_wire).unwrap();
        srv.feed_control_frame(&max_push_wire).unwrap();
        let mut pp = Vec::new();
        srv.encode_push_promise(0, 0, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.test"), (b":path", b"/p")], &mut pp, None).unwrap();
        cli.feed_request_frame(0, &pp, false).unwrap();
        let mut push_open = Vec::new();
        UniStreamType::Push.encode(&mut push_open).unwrap();
        cli.open_uni_stream(3, &push_open).unwrap();
        let mut pid_buf = Vec::new();
        encode_varint_vec(0, &mut pid_buf).unwrap();
        cli.bind_push_stream(3, &pid_buf).unwrap();
        cli.register_extension_frame_type(ext_ty).unwrap();
        assert_eq!(cli.feed_push_frame(3, &ext_wire, false).unwrap().0, H3Event::ExtensionFrame { frame_type: ext_ty, stream_id: 3, payload });
    }

    #[test]
    fn typed_request_and_response_head_zero_alloc_stack_and_overflow_paths() {
        let mut cli = H3Connection::new_client_established(H3Config::new());
        let mut srv = H3Connection::new_established(H3Config::new());

        // Common path (<= 32 headers, <= 512 bytes of lowercased names) with mixed-case names.
        let mut req_head = RequestHead::new(b"GET", b"/stack-path").unwrap();
        req_head.headers_mut().append(b"X-Custom-One", b"val1").unwrap();
        req_head.headers_mut().append(b"Accept-Encoding", b"gzip").unwrap();
        let mut req_wire = Vec::new();
        cli.encode_request_head(0, &req_head, b"https", Some(b"typed.example"), &mut req_wire, None).unwrap();
        let (ev, _) = srv.feed_request_frame(0, &req_wire, true).unwrap();
        let H3Event::RequestHeaders { head, .. } = ev else { panic!("expected RequestHeaders") };
        assert_eq!(head.path(srv.header_scratch()), Some(b"/stack-path".as_slice()));
        let req_hm = srv.header_scratch().to_header_map().unwrap();
        assert_eq!(req_hm.get(b"x-custom-one"), Some(b"val1".as_slice()));
        assert_eq!(req_hm.get(b"accept-encoding"), Some(b"gzip".as_slice()));

        // Overflow path (> 32 headers AND > 512 bytes of lowercased names).
        let mut resp_head = ResponseHead::new(200).unwrap();
        for i in 0..40u32 {
            let name = format!("X-Overflow-Header-Name-Padding-{i:02}");
            let val = format!("v-{i:02}");
            resp_head.headers_mut().append(name.as_bytes(), val.as_bytes()).unwrap();
        }
        let mut resp_wire = Vec::new();
        srv.encode_response_head(0, &resp_head, &mut resp_wire, None).unwrap();
        let (ev2, _) = cli.feed_request_frame(0, &resp_wire, true).unwrap();
        let H3Event::Response { head: rhead, .. } = ev2 else { panic!("expected Response") };
        assert_eq!(rhead.status, 200);
        let resp_hm = cli.header_scratch().to_header_map().unwrap();
        assert_eq!(resp_hm.get(b"x-overflow-header-name-padding-00"), Some(b"v-00".as_slice()));
        assert_eq!(resp_hm.get(b"x-overflow-header-name-padding-39"), Some(b"v-39".as_slice()));
    }

    #[test]
    fn p1_a4290b52_extension_frame_0x41_rejected_and_priority_scheduler_correctness() {
        use marbhttp_header_secure::ExtensiblePriority;
        let (mut conn, mut out) = (srv(), Vec::new());
        assert_eq!((conn.register_extension_frame_type(0x41), conn.encode_extension_frame(0x41, b"wt", &mut out)), (Err(H3Error::FrameUnexpected), Err(H3Error::FrameUnexpected)));
        assert!(out.is_empty());

        let mut sched = H3PriorityScheduler::new();
        assert_eq!((sched.len(), sched.is_empty(), sched.active_len(), sched.next_stream()), (0, true, 0, None));
        sched.reprioritize(4, ExtensiblePriority { urgency: 1, incremental: false });
        sched.on_stream_blocked(4);
        sched.on_stream_writable(4);
        assert_eq!((sched.contains(4), sched.len(), sched.active_len(), sched.next_stream()), (false, 0, 0, None));

        sched.push(0, ExtensiblePriority { urgency: 5, incremental: false });
        sched.push(4, ExtensiblePriority { urgency: 3, incremental: false });
        assert_eq!((sched.len(), sched.active_len(), sched.next_stream().map(|(id, _)| id)), (2, 2, Some(4)));

        sched.on_stream_blocked(0);
        assert_eq!((sched.active_len(), sched.next_stream().map(|(id, _)| id)), (1, Some(4)));
        sched.reprioritize(0, ExtensiblePriority { urgency: 1, incremental: true });
        assert_eq!((sched.active_len(), sched.next_stream().map(|(id, _)| id)), (1, Some(4)));
        sched.on_stream_writable(0);
        assert_eq!((sched.active_len(), sched.next_stream()), (2, Some((0, ExtensiblePriority { urgency: 1, incremental: true }))));

        sched.on_stream_blocked(0);
        assert!(sched.remove(0) && !sched.contains(0));
        assert_eq!((sched.len(), sched.active_len()), (1, 1));
        sched.reprioritize(0, ExtensiblePriority { urgency: 0, incremental: false });
        assert_eq!((sched.contains(0), sched.len()), (false, 1));

        let mut sched2 = H3PriorityScheduler::default();
        for round in 0u64..16 {
            let sid = round * 4;
            sched2.push(sid, ExtensiblePriority { urgency: (round % 8) as u8, incremental: round % 2 == 0 });
            assert_eq!(sched2.next_stream().map(|(id, _)| id), Some(sid));
            assert!(sched2.remove(sid) && sched2.is_empty());
        }
    }

    #[test]
    fn p1_7eebd682_trailer_allowlist_stack_and_heap_o1_paths() {
        let cfg = marbhttp_header_secure::SecureConfig::new();
        let make_scratch = |hdrs: &[(&[u8], &[u8])]| {
            let (mut enc, mut dec, mut wire, mut sc) = (marbhttp_h3::QpackEncoder::new(0, false), marbhttp_h3::QpackDecoder::new(0, 0), Vec::new(), marbhttp_h3::QpackScratch::new());
            enc.encode_field_section(hdrs, &mut wire, None);
            dec.decode_field_section(&wire, &mut sc, 65_536).unwrap();
            sc
        };

        // Empty trailers succeed even with empty allowlist; non-empty trailers fail with empty allowlist.
        let empty = make_scratch(&[]);
        marbhttp_h3::validate_h3_trailers_allowlist(&empty, &cfg, &[]).unwrap();
        let one = make_scratch(&[(b"x-checksum", b"abc123")]);
        assert_eq!(marbhttp_h3::validate_h3_trailers_allowlist(&one, &cfg, &[]), Err(H3Error::ForbiddenHeader));

        // Stack fast-path (<= 16 allowlist entries): case-insensitive and handles duplicates.
        let stack_allow: &[&[u8]] = &[b"X-Checksum", b"x-checksum", b"Grpc-Status", b"grpc-message"];
        let ok_stack = make_scratch(&[(b"x-checksum", b"sha256=deadbeef"), (b"grpc-status", b"0")]);
        marbhttp_h3::validate_h3_trailers_allowlist(&ok_stack, &cfg, stack_allow).unwrap();
        let bad_stack = make_scratch(&[(b"x-checksum", b"ok"), (b"x-unlisted", b"nope")]);
        assert_eq!(marbhttp_h3::validate_h3_trailers_allowlist(&bad_stack, &cfg, stack_allow), Err(H3Error::ForbiddenHeader));

        // Heap O(1) hash-table path (> 16 allowlist entries, e.g. 64 entries).
        let heap_owned: Vec<Vec<u8>> = (0..64).map(|i| format!("X-Allowed-Trailer-{i:02}").into_bytes()).collect();
        let heap_refs: Vec<&[u8]> = heap_owned.iter().map(|v| v.as_slice()).collect();
        let ok_heap = make_scratch(&[(b"x-allowed-trailer-00", b"v0"), (b"x-allowed-trailer-31", b"v31"), (b"x-allowed-trailer-63", b"v63")]);
        marbhttp_h3::validate_h3_trailers_allowlist(&ok_heap, &cfg, &heap_refs).unwrap();
        let bad_heap = make_scratch(&[(b"x-allowed-trailer-00", b"v0"), (b"x-allowed-trailer-64", b"v64")]);
        assert_eq!(marbhttp_h3::validate_h3_trailers_allowlist(&bad_heap, &cfg, &heap_refs), Err(H3Error::ForbiddenHeader));

        // Forbidden trailer (e.g. content-length) must remain rejected even if listed in allowlist.
        let forbidden = make_scratch(&[(b"content-length", b"10")]);
        assert_eq!(marbhttp_h3::validate_h3_trailers_allowlist(&forbidden, &cfg, &[b"content-length"]), Err(H3Error::ForbiddenHeader));
    }

    #[test]
    fn outbound_header_map_fast_mixed_case_host_skip_and_large_count() {
        use marbhttp_header_secure::{RequestHead, ResponseHead};
        let (mut s, mut c, mut wire) = (srv(), cli(), Vec::new());
        let rt_resp = |s: &mut H3Connection, c: &mut H3Connection, wire: &mut Vec<u8>, sid: u64, head: &ResponseHead, status: u16| {
            wire.clear();
            s.encode_response_head(sid, head, wire, None).unwrap();
            assert!(matches!(c.feed_request_frame(sid, wire, true).unwrap().0, H3Event::Response { head, .. } if head.status == status));
        };
        let mut resp8 = ResponseHead::new(200).unwrap();
        for (k, v) in [(b"content-type".as_slice(), b"application/json".as_slice()), (b"cache-control", b"no-store"), (b"x-req-id", b"fast-8")] {
            resp8.headers_mut().insert(k, v).unwrap();
        }
        rt_resp(&mut s, &mut c, &mut wire, 0, &resp8, 200);

        let mut resp12 = ResponseHead::new(201).unwrap();
        for i in 0..11 {
            resp12.headers_mut().insert(format!("x-h-{i:02}").as_bytes(), format!("val-{i:02}").as_bytes()).unwrap();
        }
        rt_resp(&mut s, &mut c, &mut wire, 4, &resp12, 201);

        let mut req = RequestHead::new(b"GET", b"/mixed").unwrap();
        for (k, v) in [(b"Host".as_slice(), b"ignored.example.com".as_slice()), (b"User-Agent", b"MixedCase/1.0"), (b"X-Custom-Header", b"abc")] {
            req.headers_mut().insert(k, v).unwrap();
        }
        let mut srv2 = srv();
        wire.clear();
        c.encode_request_head(8, &req, b"https", Some(b"auth.example.com"), &mut wire, None).unwrap();
        let H3Event::RequestHeaders { head, .. } = srv2.feed_request_frame(8, &wire, true).unwrap().0 else { panic!("expected RequestHeaders") };
        assert_eq!((head.authority(srv2.header_scratch()), head.path(srv2.header_scratch())), (Some(&b"auth.example.com"[..]), Some(&b"/mixed"[..])));
        assert!(srv2.header_scratch().iter().any(|(k, v)| k == b"user-agent" && v == b"MixedCase/1.0") && !srv2.header_scratch().iter().any(|(k, _)| k == b"host"));

        let mut resp20 = ResponseHead::new(200).unwrap();
        for i in 0..20 {
            resp20.headers_mut().insert(format!("x-big-{i:02}").as_bytes(), b"v").unwrap();
        }
        rt_resp(&mut s, &mut c, &mut wire, 12, &resp20, 200);

        let mut resp_bad = ResponseHead::new(200).unwrap();
        resp_bad.headers_mut().insert(b"connection", b"keep-alive").unwrap();
        wire.clear();
        assert!(s.encode_response_head(16, &resp_bad, &mut wire, None).is_err());
    }

    #[test]
    fn encode_request_head_connect_rfc9114_and_extended_connect() {
        use marbhttp_header_secure::RequestHead;
        let cfg = H3Config::new().with_enable_connect_protocol(true);
        let (mut cli_conn, mut srv_conn) = (H3Connection::new_client_established(cfg), H3Connection::new_established(cfg));
        let (mut c_ctrl, mut s_ctrl) = (Vec::new(), Vec::new());
        cli_conn.encode_local_control_stream(&mut c_ctrl).unwrap();
        srv_conn.encode_local_control_stream(&mut s_ctrl).unwrap();
        let (_, nc) = srv_conn.open_uni_stream(2, &c_ctrl).unwrap();
        srv_conn.feed_control_frame(&c_ctrl[nc..]).unwrap();
        let (_, ns) = cli_conn.open_uni_stream(3, &s_ctrl).unwrap();
        cli_conn.feed_control_frame(&s_ctrl[ns..]).unwrap();

        // 1. Standard CONNECT via encode_request_head: must omit :scheme and :path per RFC 9114 §4.4.
        let req_std = RequestHead::new(b"CONNECT", b"proxy.example:443").unwrap();
        let mut wire = Vec::new();
        cli_conn.encode_request_head(0, &req_std, b"https", Some(b"proxy.example:443"), &mut wire, None).unwrap();
        let (H3Event::RequestHeaders { stream_id: 0, head, .. }, _) = srv_conn.feed_request_frame(0, &wire, false).unwrap() else {
            panic!("expected RequestHeaders for standard CONNECT");
        };
        let sc = srv_conn.header_scratch();
        assert_eq!(head.method(sc), b"CONNECT");
        assert_eq!(head.authority(sc), Some(b"proxy.example:443".as_slice()));
        assert_eq!(head.scheme(sc), None);
        assert_eq!(head.path(sc), None);
        assert!(!sc.iter().any(|(k, _)| k == b":scheme" || k == b":path"));

        // 2. Standard CONNECT falling back to target when authority arg is None.
        let req_target = RequestHead::new(b"CONNECT", b"tunnel.example:8443").unwrap();
        wire.clear();
        cli_conn.encode_request_head(4, &req_target, b"https", None, &mut wire, None).unwrap();
        let (H3Event::RequestHeaders { stream_id: 4, head, .. }, _) = srv_conn.feed_request_frame(4, &wire, false).unwrap() else {
            panic!("expected RequestHeaders for target-authority CONNECT");
        };
        let sc = srv_conn.header_scratch();
        assert_eq!(head.authority(sc), Some(b"tunnel.example:8443".as_slice()));
        assert_eq!(head.scheme(sc), None);
        assert_eq!(head.path(sc), None);

        // 3. Extended CONNECT with :protocol via encode_request must emit :method, :scheme, :authority, :path, :protocol.
        wire.clear();
        let ext_hdrs = marbhttp_h3::connect_udp_request_headers(b"proxy.example", b"/.well-known/masque/udp/192.0.2.6/443/");
        cli_conn.encode_headers(8, &ext_hdrs, &mut wire, None).unwrap();
        let (H3Event::RequestHeaders { stream_id: 8, head, .. }, _) = srv_conn.feed_request_frame(8, &wire, false).unwrap() else {
            panic!("expected RequestHeaders for Extended CONNECT");
        };
        let sc = srv_conn.header_scratch();
        assert_eq!(head.method(sc), b"CONNECT");
        assert_eq!(head.scheme(sc), Some(b"https".as_slice()));
        assert_eq!(head.authority(sc), Some(b"proxy.example".as_slice()));
        assert_eq!(head.path(sc), Some(b"/.well-known/masque/udp/192.0.2.6/443/".as_slice()));
        assert_eq!(head.protocol(sc), Some(b"connect-udp".as_slice()));
        assert_eq!(sc.iter().filter(|(k, _)| *k == b":protocol").count(), 1);
    }

    #[test]
    fn outbound_response_head_over_16_headers_and_mixed_case_names() {
        use marbhttp_header_secure::ResponseHead;
        let (mut s, mut c, mut wire) = (srv(), cli(), Vec::new());

        // 24 headers with mixed-case custom names (exercises stack N=64 + inline lowercase buffer).
        let mut resp = ResponseHead::new(200).unwrap();
        for i in 0..24 {
            let name = format!("X-Custom-Mixed-{i:02}");
            let val = format!("value-{i:02}");
            resp.headers_mut().insert(name.as_bytes(), val.as_bytes()).unwrap();
        }
        s.encode_response_head(0, &resp, &mut wire, None).unwrap();
        let (H3Event::Response { stream_id: 0, head, .. }, _) = c.feed_response_frame(0, &wire, true).unwrap() else {
            panic!("expected Response");
        };
        assert_eq!(head.status, 200);
        let sc = c.header_scratch();
        assert_eq!(sc.len(), 25); // :status + 24 headers
        for i in 0..24 {
            let exp_name = format!("x-custom-mixed-{i:02}");
            let exp_val = format!("value-{i:02}");
            assert!(sc.iter().any(|(k, v)| k == exp_name.as_bytes() && v == exp_val.as_bytes()), "missing {exp_name}");
        }

        // >512B total uppercase header names (exercises slow path fallback cleanly).
        let mut resp_huge = ResponseHead::new(202).unwrap();
        for i in 0..20 {
            let name = format!("X-VERY-LONG-UPPERCASE-HEADER-NAME-PADDING-{i:02}");
            resp_huge.headers_mut().insert(name.as_bytes(), b"ok").unwrap();
        }
        wire.clear();
        s.encode_response_head(4, &resp_huge, &mut wire, None).unwrap();
        let (H3Event::Response { stream_id: 4, head, .. }, _) = c.feed_response_frame(4, &wire, true).unwrap() else {
            panic!("expected Response");
        };
        assert_eq!(head.status, 202);
        assert_eq!(c.header_scratch().len(), 21);
    }

    #[test]
    fn encode_push_promise_on_wt_bidi_stream_leaves_qpack_encoder_intact() {
        let cfg = H3Config::new().with_enable_connect_protocol(true).with_enable_webtransport(true).with_qpack_max_table_capacity(4096);
        let mut s = srv_cfg(cfg);
        let mut cli_ctrl = Vec::new();
        let mut c = cli_cfg(cfg);
        c.encode_local_control_stream(&mut cli_ctrl).unwrap();
        c.encode_max_push_id(2, &mut cli_ctrl).unwrap();
        let (_, n0) = s.open_uni_stream(2, &cli_ctrl).unwrap();
        let mut pos = n0;
        while pos < cli_ctrl.len() {
            let (_, n) = s.feed_control_frame(&cli_ctrl[pos..]).unwrap();
            pos += n;
        }
        s.register_webtransport_session(0).unwrap();
        s.feed_webtransport_bidi_header(4, &[0x40, 0x41, 0x00]).unwrap();
        let mut enc_out = Vec::new();
        s.encoder_mut().set_max_table_capacity(4096, Some(&mut enc_out));
        enc_out.clear();
        let insert_before = s.encoder().dynamic_table().insert_count();
        let promised: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"wt-push.example"), (b":path", b"/no-mutate"), (b"x-push-probe", b"untouched")];
        let mut wire = Vec::new();
        assert_eq!(s.encode_push_promise(4, 1, promised, &mut wire, Some(&mut enc_out)), Err(H3Error::FrameUnexpected));
        assert!(wire.is_empty());
        assert!(enc_out.is_empty());
        assert_eq!(s.encoder().dynamic_table().insert_count(), insert_before);
        // Same push_id=1 still succeeds on a normal client request stream 8.
        assert!(s.encode_push_promise(8, 1, promised, &mut wire, Some(&mut enc_out)).unwrap() > 0);
    }
}
