marbhttp_header_secure::compact_items! {
    mod common; #[path = "common/data.rs"] mod data; #[path = "common/hdr_end.rs"] mod hdr_end;
    use common::{enc_frame, enc_headers as enc_headers_with_cap}; use data::data_f; use hdr_end::hdr_f;
    use marbhttp_h2::{encode_frame, encode_settings, ErrorCode, Frame, FrameHeader, FrameType, H2Config, H2Connection, H2Error, H2Event, HeaderBlockScratch, HpackDecoder, HpackEncoder, PrioritySpec, Setting, SettingId, StreamErrorContext};
    fn enc_headers(hdrs: &[(&[u8], &[u8])]) -> Vec<u8> { enc_headers_with_cap(hdrs, 0) }
    #[test] fn malformed_priority_on_idle_stream_escalates_and_never_leaves_unresettable_context() {
        let (mut s, req, pt) = (H2Connection::new(H2Config::new()), enc_headers(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")]), FrameType::Priority.as_u8());
        s.feed_frame(&hdr_f(1, false, &req)).unwrap(); s.feed_frame(&hdr_f(3, true, &req)).unwrap();
        assert_eq!((s.feed_frame_with_consumed(&[0, 0, 3, pt, 0, 0, 0, 0, 5, 0, 0, 0]), s.last_stream_error(), s.last_consumed_frame_len()), (Err((H2Error::ProtocolError, 0)), None, 0));
        assert_eq!(s.send_rst_stream(5, ErrorCode::FrameSizeError, &mut Vec::new()), Err(H2Error::ProtocolError));
        assert_eq!((s.feed_frame_with_consumed(&[0, 0, 5, pt, 0, 0, 0, 0, 7, 0, 0, 0, 7, 16]), s.last_stream_error(), s.last_consumed_frame_len()), (Err((H2Error::ProtocolError, 0)), None, 0));
        let prio = PrioritySpec { exclusive: false, dependency: 0, weight: 15 };
        assert_eq!(s.feed_frame(&enc_frame(&Frame::Priority { stream_id: 9, priority: prio })).unwrap(), (H2Event::Priority { stream_id: 9, priority: prio }, 14));
        let mut rst = Vec::new();
        for (raw, err, len, sid, code) in [(&[0, 0, 3, pt, 0, 0, 0, 0, 1, 0, 0, 0][..], H2Error::StreamFrameSizeError, 12, 1, ErrorCode::FrameSizeError), (&[0, 0, 5, pt, 0, 0, 0, 0, 3, 0, 0, 0, 3, 16][..], H2Error::StreamProtocolError, 14, 3, ErrorCode::ProtocolError)] {
            assert_eq!(s.feed_frame_with_consumed(raw), Err((err, len)));
            let ctx = s.take_last_stream_error().unwrap(); assert_eq!(ctx, StreamErrorContext { stream_id: sid, error_code: code, error: err });
            s.send_rst_stream(ctx.stream_id, ctx.error_code, &mut rst).unwrap(); assert!(!rst.is_empty());
        }
        let mut c = H2Connection::new_client(H2Config::new());
        assert_eq!((c.feed_frame_with_consumed(&[0, 0, 2, pt, 0, 0, 0, 0, 99, 0, 0]), c.last_stream_error()), (Err((H2Error::ProtocolError, 0)), None));
    }
    #[test] fn rejected_connect_responses_enforce_max_body_while_2xx_tunnels_stay_exempt() {
        let (mut c, mut peer_settings, mut out) = (H2Connection::new_client(H2Config::new().with_max_body(32)), Vec::new(), Vec::new());
        encode_settings(&[Setting { id: SettingId::EnableConnectProtocol, value: 1 }], &mut peer_settings).unwrap(); c.feed_frame(&peer_settings).unwrap();
        let connect_req = &[(b":method".as_slice(), b"CONNECT".as_slice()), (b":authority", b"tunnel.example:443")];
        let ext_connect_req = &[(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example"), (b":path", b"/chat")];
        let (r403_cl, r407, r502, r403, r200) = (enc_headers(&[(b":status", b"403"), (b"content-length", b"100")]), enc_headers(&[(b":status", b"407")]), enc_headers(&[(b":status", b"502")]), enc_headers(&[(b":status", b"403")]), enc_headers(&[(b":status", b"200")]));
        let s1 = c.send_request(connect_req, false, &mut out).unwrap(); assert_eq!(c.feed_frame(&hdr_f(s1, false, &r403_cl)), Err(H2Error::BodyTooLarge));
        let s3 = c.send_request(connect_req, false, &mut out).unwrap();
        assert!(matches!(c.feed_frame(&hdr_f(s3, false, &r407)).unwrap().0, H2Event::Response { stream_id, .. } if stream_id == s3));
        assert_eq!(c.feed_frame(&data_f(s3, false, &[b'x'; 40])), Err(H2Error::BodyTooLarge));
        let s5 = c.send_request(connect_req, false, &mut out).unwrap();
        c.feed_frame(&hdr_f(s5, false, &r502)).unwrap(); c.feed_frame(&data_f(s5, false, &[b'a'; 20])).unwrap();
        assert_eq!(c.feed_frame(&data_f(s5, false, &[b'b'; 20])), Err(H2Error::BodyTooLarge));
        let s7 = c.send_request(connect_req, false, &mut out).unwrap(); c.feed_frame(&hdr_f(s7, false, &r403)).unwrap();
        assert!(matches!(c.feed_frame(&data_f(s7, true, &[b'z'; 16])).unwrap().0, H2Event::Data { stream_id, end_stream: true, .. } if stream_id == s7));
        let s9 = c.send_request(connect_req, false, &mut out).unwrap(); c.feed_frame(&hdr_f(s9, false, &r200)).unwrap();
        assert!(matches!(c.feed_frame(&data_f(s9, false, &[b't'; 100])).unwrap().0, H2Event::Data { stream_id, .. } if stream_id == s9));
        let s11 = c.send_request(ext_connect_req, false, &mut out).unwrap(); c.feed_frame(&hdr_f(s11, false, &r403)).unwrap();
        assert_eq!(c.feed_frame(&data_f(s11, false, &[b'e'; 40])), Err(H2Error::BodyTooLarge));
        let s13 = c.send_request(ext_connect_req, false, &mut out).unwrap(); c.feed_frame(&hdr_f(s13, false, &r200)).unwrap();
        assert!(matches!(c.feed_frame(&data_f(s13, false, &[b'w'; 100])).unwrap().0, H2Event::Data { stream_id, .. } if stream_id == s13));
        assert!(format!("{}", H2Error::BodyTooLarge).contains("message body"));
    }
    #[test] fn hpack_encode_never_indexed_flushes_pending_dynamic_table_size_updates() {
        let (mut enc, mut dec, mut scratch, mut warm) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new());
        enc.encode_into(&[(b"x-custom-name", b"alpha-value"), (b"x-another", b"beta-value")], &mut warm); dec.decode_into(&warm, &mut scratch, 65_536).unwrap();
        enc.set_max_table_size(256); dec.set_protocol_max_table_size(256);
        let mut blk1 = Vec::new(); enc.encode_never_indexed(b"authorization", b"Bearer secret-1", &mut blk1); dec.decode_into(&blk1, &mut scratch, 65_536).unwrap();
        assert_eq!((scratch.len(), scratch.get(0), scratch.is_never_indexed(0), dec.dynamic_table().max_size()), (1, Some((b"authorization".as_slice(), b"Bearer secret-1".as_slice())), true, 256));
        enc.set_max_table_size(128); dec.set_protocol_max_table_size(128);
        let mut blk2 = Vec::new(); enc.encode_never_indexed(b"cookie", b"sid=abc", &mut blk2); enc.encode_into(&[(b":method", b"GET"), (b":path", b"/v1")], &mut blk2);
        dec.decode_into(&blk2, &mut scratch, 65_536).unwrap();
        assert_eq!((scratch.len(), scratch.get(0), scratch.is_never_indexed(0), scratch.get(1), dec.dynamic_table().max_size()), (3, Some((b"cookie".as_slice(), b"sid=abc".as_slice())), true, Some((b":method".as_slice(), b"GET".as_slice())), 128));
        enc.set_max_table_size(0); dec.set_protocol_max_table_size(0);
        let mut blk3 = Vec::new(); enc.encode_into(&[(b":method", b"POST")], &mut blk3); enc.encode_never_indexed(b"authorization", b"Bearer secret-2", &mut blk3);
        dec.decode_into(&blk3, &mut scratch, 65_536).unwrap();
        assert_eq!((scratch.len(), scratch.get(1), scratch.is_never_indexed(1), dec.dynamic_table().max_size()), (2, Some((b"authorization".as_slice(), b"Bearer secret-2".as_slice())), true, 0));
    }
    #[test] fn frame_unknown_validates_stream_id_before_reserving_buffer() {
        let (payload, mut out) = (vec![0xAAu8; 1024 * 1024], Vec::new());
        let bad = Frame::Unknown { header: FrameHeader { length: payload.len() as u32, frame_type: FrameType::Unknown(0xFE), flags: 0, stream_id: 0x8000_0001 }, payload: &payload };
        assert_eq!((encode_frame(&bad, &mut out), out.len(), out.capacity()), (Err(H2Error::InvalidStreamId), 0, 0));
        let good = Frame::Unknown { header: FrameHeader { length: 4, frame_type: FrameType::Unknown(0xFE), flags: 0x05, stream_id: 1 }, payload: b"test" };
        assert_eq!((encode_frame(&good, &mut out), out.len()), (Ok(13), 13));
    }
    #[test] fn static_table_single_rodata_buffer_and_fused_h2c_settings() {
        let (base, total) = (marbhttp_h2::STATIC_TABLE[0].0.as_ptr() as usize, marbhttp_h2::STATIC_TABLE.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>());
        assert_eq!(total, 684);
        for &(k, v) in &marbhttp_h2::STATIC_TABLE {
            assert!((k.as_ptr() as usize).wrapping_sub(base) + k.len() <= total);
            if !v.is_empty() { assert!((v.as_ptr() as usize).wrapping_sub(base) + v.len() <= total); }
        }
        let raw_mid = b"GET /resume HTTP/1.1\r\nHost: ex.com\r\nX-A: 1\r\nX-B: 2\r\nConnection: Upgrade, HTTP2-Settings, X-Drop\r\nX-Drop: gone\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAA\r\n\r\n";
        let (conn, head, consumed) = H2Connection::from_h2c_upgrade(H2Config::new(), raw_mid).unwrap();
        assert_eq!((consumed, head.path.map(|s| s.as_slice(conn.header_scratch().buffer())), conn.header_scratch().get(4), conn.header_scratch().get(5), conn.header_scratch().len()), (raw_mid.len(), Some(b"/resume".as_slice()), Some((b"x-a".as_slice(), b"1".as_slice())), Some((b"x-b".as_slice(), b"2".as_slice())), 6));
        let raw_post = b"GET /post HTTP/1.1\r\nHost: ex.com\r\nX-Keep: ok\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAEAAAgA\r\n\r\n";
        let (conn2, _, consumed2) = H2Connection::from_h2c_upgrade(H2Config::new(), raw_post).unwrap();
        assert_eq!((consumed2, conn2.remote_header_table_size(), conn2.header_scratch().get(4)), (raw_post.len(), 2048, Some((b"x-keep".as_slice(), b"ok".as_slice()))));
        let (mut out, mut dec_buf) = (b"pre".to_vec(), Vec::new());
        assert_eq!(encode_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 10 }, Setting { id: SettingId::EnablePush, value: 2 }], &mut out), Err(H2Error::ProtocolError));
        assert_eq!(out, b"pre");
        assert_eq!(marbhttp_h2::h2c::decode_http2_settings(b"AAMAAABkAAIAAAAC", 16_384, &mut dec_buf), Err(H2Error::ProtocolError));
        assert!(dec_buf.is_empty());
    }
}
