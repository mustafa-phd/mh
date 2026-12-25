mod common;
marbhttp_header_secure::compact_items! {
    use common::{enc_frame, enc_headers as enc_headers_with_cap};
    use marbhttp_h2::{encode_frame, encode_settings, ErrorCode, Frame, FrameHeader, FrameType, H2Config, H2Connection, H2Error, H2Event, HeaderBlockScratch, HpackDecoder, HpackEncoder, PrioritySpec, Setting, SettingId, StreamErrorContext};

    fn enc_headers(hdrs: &[(&[u8], &[u8])]) -> Vec<u8> { enc_headers_with_cap(hdrs, 0) }
    fn hdr_f(sid: u32, es: bool, blk: &[u8]) -> Vec<u8> { enc_frame(&Frame::Headers { stream_id: sid, end_stream: es, end_headers: true, priority: None, header_block: blk, pad_len: 0 }) }
    fn data_f(sid: u32, es: bool, data: &[u8]) -> Vec<u8> { enc_frame(&Frame::Data { stream_id: sid, end_stream: es, data, pad_len: 0 }) }

    #[test] fn malformed_priority_on_idle_stream_escalates_and_never_leaves_unresettable_context() {
        let mut s = H2Connection::new(H2Config::new());
        let req = enc_headers(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")]);
        s.feed_frame(&hdr_f(1, false, &req)).unwrap(); s.feed_frame(&hdr_f(3, true, &req)).unwrap();

        let bad_len_idle = [0, 0, 3, FrameType::Priority.as_u8(), 0, 0, 0, 0, 5, 0, 0, 0];
        assert_eq!(s.feed_frame_with_consumed(&bad_len_idle), Err((H2Error::ProtocolError, 0)));
        assert_eq!((s.last_stream_error(), s.last_consumed_frame_len()), (None, 0));
        assert_eq!(s.send_rst_stream(5, ErrorCode::FrameSizeError, &mut Vec::new()), Err(H2Error::ProtocolError));

        let self_dep_idle = [0, 0, 5, FrameType::Priority.as_u8(), 0, 0, 0, 0, 7, 0, 0, 0, 7, 16];
        assert_eq!(s.feed_frame_with_consumed(&self_dep_idle), Err((H2Error::ProtocolError, 0)));
        assert_eq!((s.last_stream_error(), s.last_consumed_frame_len()), (None, 0));

        let valid_idle = enc_frame(&Frame::Priority { stream_id: 9, priority: PrioritySpec { exclusive: false, dependency: 0, weight: 15 } });
        assert_eq!(s.feed_frame(&valid_idle).unwrap(), (H2Event::Priority { stream_id: 9, priority: PrioritySpec { exclusive: false, dependency: 0, weight: 15 } }, 14));

        let bad_len_open = [0, 0, 3, FrameType::Priority.as_u8(), 0, 0, 0, 0, 1, 0, 0, 0];
        assert_eq!(s.feed_frame_with_consumed(&bad_len_open), Err((H2Error::StreamFrameSizeError, 12)));
        let ctx = s.take_last_stream_error().unwrap();
        assert_eq!(ctx, StreamErrorContext { stream_id: 1, error_code: ErrorCode::FrameSizeError, error: H2Error::StreamFrameSizeError });
        let mut rst = Vec::new(); s.send_rst_stream(ctx.stream_id, ctx.error_code, &mut rst).unwrap(); assert!(!rst.is_empty());

        let self_dep_hc = [0, 0, 5, FrameType::Priority.as_u8(), 0, 0, 0, 0, 3, 0, 0, 0, 3, 16];
        assert_eq!(s.feed_frame_with_consumed(&self_dep_hc), Err((H2Error::StreamProtocolError, 14)));
        let ctx = s.take_last_stream_error().unwrap();
        assert_eq!(ctx, StreamErrorContext { stream_id: 3, error_code: ErrorCode::ProtocolError, error: H2Error::StreamProtocolError });
        s.send_rst_stream(ctx.stream_id, ctx.error_code, &mut rst).unwrap();

        let mut c = H2Connection::new_client(H2Config::new());
        let bad_cli_idle = [0, 0, 2, FrameType::Priority.as_u8(), 0, 0, 0, 0, 99, 0, 0];
        assert_eq!(c.feed_frame_with_consumed(&bad_cli_idle), Err((H2Error::ProtocolError, 0)));
        assert_eq!(c.last_stream_error(), None);
    }

    #[test] fn rejected_connect_responses_enforce_max_body_while_2xx_tunnels_stay_exempt() {
        let mut c = H2Connection::new_client(H2Config::new().with_max_body(32));
        let mut peer_settings = Vec::new(); encode_settings(&[Setting { id: SettingId::EnableConnectProtocol, value: 1 }], &mut peer_settings).unwrap();
        c.feed_frame(&peer_settings).unwrap();
        let mut out = Vec::new();
        let connect_req = &[(b":method".as_slice(), b"CONNECT".as_slice()), (b":authority", b"tunnel.example:443")];
        let ext_connect_req = &[(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example"), (b":path", b"/chat")];

        let s1 = c.send_request(connect_req, false, &mut out).unwrap();
        let r403_cl = enc_headers(&[(b":status", b"403"), (b"content-length", b"100")]);
        assert_eq!(c.feed_frame(&hdr_f(s1, false, &r403_cl)), Err(H2Error::BodyTooLarge));

        let s3 = c.send_request(connect_req, false, &mut out).unwrap();
        let r407 = enc_headers(&[(b":status", b"407")]);
        assert!(matches!(c.feed_frame(&hdr_f(s3, false, &r407)).unwrap().0, H2Event::Response { stream_id, .. } if stream_id == s3));
        assert_eq!(c.feed_frame(&data_f(s3, false, &[b'x'; 40])), Err(H2Error::BodyTooLarge));

        let s5 = c.send_request(connect_req, false, &mut out).unwrap();
        let r502 = enc_headers(&[(b":status", b"502")]);
        c.feed_frame(&hdr_f(s5, false, &r502)).unwrap(); c.feed_frame(&data_f(s5, false, &[b'a'; 20])).unwrap();
        assert_eq!(c.feed_frame(&data_f(s5, false, &[b'b'; 20])), Err(H2Error::BodyTooLarge));

        let s7 = c.send_request(connect_req, false, &mut out).unwrap();
        let r403 = enc_headers(&[(b":status", b"403")]);
        c.feed_frame(&hdr_f(s7, false, &r403)).unwrap();
        assert!(matches!(c.feed_frame(&data_f(s7, true, &[b'z'; 16])).unwrap().0, H2Event::Data { stream_id, end_stream: true, .. } if stream_id == s7));

        let s9 = c.send_request(connect_req, false, &mut out).unwrap();
        let r200 = enc_headers(&[(b":status", b"200")]);
        c.feed_frame(&hdr_f(s9, false, &r200)).unwrap();
        assert!(matches!(c.feed_frame(&data_f(s9, false, &[b't'; 100])).unwrap().0, H2Event::Data { stream_id, .. } if stream_id == s9));

        let s11 = c.send_request(ext_connect_req, false, &mut out).unwrap();
        c.feed_frame(&hdr_f(s11, false, &r403)).unwrap();
        assert_eq!(c.feed_frame(&data_f(s11, false, &[b'e'; 40])), Err(H2Error::BodyTooLarge));

        let s13 = c.send_request(ext_connect_req, false, &mut out).unwrap();
        c.feed_frame(&hdr_f(s13, false, &r200)).unwrap();
        assert!(matches!(c.feed_frame(&data_f(s13, false, &[b'w'; 100])).unwrap().0, H2Event::Data { stream_id, .. } if stream_id == s13));
        assert!(format!("{}", H2Error::BodyTooLarge).contains("message body"));
    }

    #[test] fn hpack_encode_never_indexed_flushes_pending_dynamic_table_size_updates() {
        let (mut enc, mut dec, mut scratch, mut warm) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new());
        enc.encode_into(&[(b"x-custom-name", b"alpha-value"), (b"x-another", b"beta-value")], &mut warm);
        dec.decode_into(&warm, &mut scratch, 65_536).unwrap();

        enc.set_max_table_size(256); dec.set_protocol_max_table_size(256);
        let mut blk1 = Vec::new(); enc.encode_never_indexed(b"authorization", b"Bearer secret-1", &mut blk1);
        dec.decode_into(&blk1, &mut scratch, 65_536).unwrap();
        assert_eq!((scratch.len(), scratch.get(0), scratch.is_never_indexed(0), dec.dynamic_table().max_size()), (1, Some((b"authorization".as_slice(), b"Bearer secret-1".as_slice())), true, 256));

        enc.set_max_table_size(128); dec.set_protocol_max_table_size(128);
        let mut blk2 = Vec::new(); enc.encode_never_indexed(b"cookie", b"sid=abc", &mut blk2);
        enc.encode_into(&[(b":method", b"GET"), (b":path", b"/v1")], &mut blk2);
        dec.decode_into(&blk2, &mut scratch, 65_536).unwrap();
        assert_eq!((scratch.len(), scratch.get(0), scratch.is_never_indexed(0), scratch.get(1), dec.dynamic_table().max_size()), (3, Some((b"cookie".as_slice(), b"sid=abc".as_slice())), true, Some((b":method".as_slice(), b"GET".as_slice())), 128));

        enc.set_max_table_size(0); dec.set_protocol_max_table_size(0);
        let mut blk3 = Vec::new(); enc.encode_into(&[(b":method", b"POST")], &mut blk3); enc.encode_never_indexed(b"authorization", b"Bearer secret-2", &mut blk3);
        dec.decode_into(&blk3, &mut scratch, 65_536).unwrap();
        assert_eq!((scratch.len(), scratch.get(1), scratch.is_never_indexed(1), dec.dynamic_table().max_size()), (2, Some((b"authorization".as_slice(), b"Bearer secret-2".as_slice())), true, 0));
    }

    #[test] fn frame_unknown_validates_stream_id_before_reserving_buffer() {
        let payload = vec![0xAAu8; 1024 * 1024];
        let bad = Frame::Unknown { header: FrameHeader { length: payload.len() as u32, frame_type: FrameType::Unknown(0xFE), flags: 0, stream_id: 0x8000_0001 }, payload: &payload };
        let mut out = Vec::new();
        assert_eq!(encode_frame(&bad, &mut out), Err(H2Error::InvalidStreamId)); assert_eq!((out.len(), out.capacity()), (0, 0));
        let good = Frame::Unknown { header: FrameHeader { length: 4, frame_type: FrameType::Unknown(0xFE), flags: 0x05, stream_id: 1 }, payload: b"test" };
        assert_eq!(encode_frame(&good, &mut out), Ok(13)); assert_eq!(out.len(), 13);
    }
}
