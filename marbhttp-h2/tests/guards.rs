use marbhttp_h2::{
    encode_frame, encode_settings, ErrorCode, Frame, FrameHeader, FrameType, H2Config, H2Connection, H2Error, H2Event, HeaderBlockScratch, HpackDecoder, HpackEncoder, PrioritySpec, Setting, SettingId, StreamErrorContext,
};

fn enc_headers(hdrs: &[(&[u8], &[u8])]) -> Vec<u8> {
    let (mut enc, mut blk) = (HpackEncoder::new(0), Vec::new());
    enc.encode_into(hdrs, &mut blk);
    blk
}

fn enc_frame(frame: &Frame<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_frame(frame, &mut out).unwrap();
    out
}

#[test]
fn malformed_priority_on_idle_stream_escalates_and_never_leaves_unresettable_context() {
    let mut s = H2Connection::new(H2Config::new());
    let req = enc_headers(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")]);
    s.feed_frame(&enc_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &req, pad_len: 0 })).unwrap();
    s.feed_frame(&enc_frame(&Frame::Headers { stream_id: 3, end_stream: true, end_headers: true, priority: None, header_block: &req, pad_len: 0 })).unwrap();

    // Idle stream 5: malformed PRIORITY (length != 5) escalates to connection ProtocolError.
    let bad_len_idle = [0, 0, 3, FrameType::Priority.as_u8(), 0, 0, 0, 0, 5, 0, 0, 0];
    assert_eq!(s.feed_frame_with_consumed(&bad_len_idle), Err((H2Error::ProtocolError, 0)));
    assert_eq!(s.last_stream_error(), None);
    assert_eq!(s.last_consumed_frame_len(), 0);
    assert_eq!(s.send_rst_stream(5, ErrorCode::FrameSizeError, &mut Vec::new()), Err(H2Error::ProtocolError));

    // Idle stream 7: malformed PRIORITY (self-dependency) escalates to connection ProtocolError.
    let self_dep_idle = [0, 0, 5, FrameType::Priority.as_u8(), 0, 0, 0, 0, 7, 0, 0, 0, 7, 16];
    assert_eq!(s.feed_frame_with_consumed(&self_dep_idle), Err((H2Error::ProtocolError, 0)));
    assert_eq!(s.last_stream_error(), None);
    assert_eq!(s.last_consumed_frame_len(), 0);

    // Valid PRIORITY on idle stream 9 remains allowed per RFC 9113 §5.1.
    let valid_idle = enc_frame(&Frame::Priority { stream_id: 9, priority: PrioritySpec { exclusive: false, dependency: 0, weight: 15 } });
    assert_eq!(s.feed_frame(&valid_idle).unwrap(), (H2Event::Priority { stream_id: 9, priority: PrioritySpec { exclusive: false, dependency: 0, weight: 15 } }, 14));

    // Open stream 1: malformed PRIORITY (length != 5) is a resettable stream error.
    let bad_len_open = [0, 0, 3, FrameType::Priority.as_u8(), 0, 0, 0, 0, 1, 0, 0, 0];
    assert_eq!(s.feed_frame_with_consumed(&bad_len_open), Err((H2Error::StreamFrameSizeError, 12)));
    let ctx = s.take_last_stream_error().unwrap();
    assert_eq!(ctx, StreamErrorContext { stream_id: 1, error_code: ErrorCode::FrameSizeError, error: H2Error::StreamFrameSizeError });
    let mut rst = Vec::new();
    s.send_rst_stream(ctx.stream_id, ctx.error_code, &mut rst).unwrap();
    assert!(!rst.is_empty());

    // Half-closed remote stream 3: malformed PRIORITY (self-dependency) is a resettable stream error.
    let self_dep_hc = [0, 0, 5, FrameType::Priority.as_u8(), 0, 0, 0, 0, 3, 0, 0, 0, 3, 16];
    assert_eq!(s.feed_frame_with_consumed(&self_dep_hc), Err((H2Error::StreamProtocolError, 14)));
    let ctx = s.take_last_stream_error().unwrap();
    assert_eq!(ctx, StreamErrorContext { stream_id: 3, error_code: ErrorCode::ProtocolError, error: H2Error::StreamProtocolError });
    s.send_rst_stream(ctx.stream_id, ctx.error_code, &mut rst).unwrap();

    // Client role also escalates malformed PRIORITY on idle streams.
    let mut c = H2Connection::new_client(H2Config::new());
    let bad_cli_idle = [0, 0, 2, FrameType::Priority.as_u8(), 0, 0, 0, 0, 99, 0, 0];
    assert_eq!(c.feed_frame_with_consumed(&bad_cli_idle), Err((H2Error::ProtocolError, 0)));
    assert_eq!(c.last_stream_error(), None);
}

#[test]
fn rejected_connect_responses_enforce_max_body_while_2xx_tunnels_stay_exempt() {
    let mut c = H2Connection::new_client(H2Config::new().with_max_body(32));
    let mut peer_settings = Vec::new();
    encode_settings(&[Setting { id: SettingId::EnableConnectProtocol, value: 1 }], &mut peer_settings).unwrap();
    c.feed_frame(&peer_settings).unwrap();

    let mut out = Vec::new();
    let connect_req = &[(b":method".as_slice(), b"CONNECT".as_slice()), (b":authority", b"tunnel.example:443")];
    let ext_connect_req = &[(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example"), (b":path", b"/chat")];

    // 403 with content-length > max_body rejected immediately on HEADERS.
    let s1 = c.send_request(connect_req, false, &mut out).unwrap();
    let r403_cl = enc_headers(&[(b":status", b"403"), (b"content-length", b"100")]);
    assert_eq!(c.feed_frame(&enc_frame(&Frame::Headers { stream_id: s1, end_stream: false, end_headers: true, priority: None, header_block: &r403_cl, pad_len: 0 })), Err(H2Error::BodyTooLarge));

    // 407 without content-length enforces max_body on DATA.
    let s3 = c.send_request(connect_req, false, &mut out).unwrap();
    let r407 = enc_headers(&[(b":status", b"407")]);
    assert!(
        matches!(c.feed_frame(&enc_frame(&Frame::Headers { stream_id: s3, end_stream: false, end_headers: true, priority: None, header_block: &r407, pad_len: 0 })).unwrap().0, H2Event::Response { stream_id, .. } if stream_id == s3)
    );
    assert_eq!(c.feed_frame(&enc_frame(&Frame::Data { stream_id: s3, end_stream: false, data: &[b'x'; 40], pad_len: 0 })), Err(H2Error::BodyTooLarge));

    // 502 enforces cumulative max_body across multiple DATA frames.
    let s5 = c.send_request(connect_req, false, &mut out).unwrap();
    let r502 = enc_headers(&[(b":status", b"502")]);
    c.feed_frame(&enc_frame(&Frame::Headers { stream_id: s5, end_stream: false, end_headers: true, priority: None, header_block: &r502, pad_len: 0 })).unwrap();
    c.feed_frame(&enc_frame(&Frame::Data { stream_id: s5, end_stream: false, data: &[b'a'; 20], pad_len: 0 })).unwrap();
    assert_eq!(c.feed_frame(&enc_frame(&Frame::Data { stream_id: s5, end_stream: false, data: &[b'b'; 20], pad_len: 0 })), Err(H2Error::BodyTooLarge));

    // 403 within max_body succeeds cleanly.
    let s7 = c.send_request(connect_req, false, &mut out).unwrap();
    let r403 = enc_headers(&[(b":status", b"403")]);
    c.feed_frame(&enc_frame(&Frame::Headers { stream_id: s7, end_stream: false, end_headers: true, priority: None, header_block: &r403, pad_len: 0 })).unwrap();
    assert!(matches!(c.feed_frame(&enc_frame(&Frame::Data { stream_id: s7, end_stream: true, data: &[b'z'; 16], pad_len: 0 })).unwrap().0, H2Event::Data { stream_id, end_stream: true, .. } if stream_id == s7));

    // Established 200 CONNECT tunnel remains exempt from max_body.
    let s9 = c.send_request(connect_req, false, &mut out).unwrap();
    let r200 = enc_headers(&[(b":status", b"200")]);
    c.feed_frame(&enc_frame(&Frame::Headers { stream_id: s9, end_stream: false, end_headers: true, priority: None, header_block: &r200, pad_len: 0 })).unwrap();
    assert!(matches!(c.feed_frame(&enc_frame(&Frame::Data { stream_id: s9, end_stream: false, data: &[b't'; 100], pad_len: 0 })).unwrap().0, H2Event::Data { stream_id, .. } if stream_id == s9));

    // Rejected Extended CONNECT (403) enforces max_body; established 200 Extended CONNECT stays exempt.
    let s11 = c.send_request(ext_connect_req, false, &mut out).unwrap();
    c.feed_frame(&enc_frame(&Frame::Headers { stream_id: s11, end_stream: false, end_headers: true, priority: None, header_block: &r403, pad_len: 0 })).unwrap();
    assert_eq!(c.feed_frame(&enc_frame(&Frame::Data { stream_id: s11, end_stream: false, data: &[b'e'; 40], pad_len: 0 })), Err(H2Error::BodyTooLarge));

    let s13 = c.send_request(ext_connect_req, false, &mut out).unwrap();
    c.feed_frame(&enc_frame(&Frame::Headers { stream_id: s13, end_stream: false, end_headers: true, priority: None, header_block: &r200, pad_len: 0 })).unwrap();
    assert!(matches!(c.feed_frame(&enc_frame(&Frame::Data { stream_id: s13, end_stream: false, data: &[b'w'; 100], pad_len: 0 })).unwrap().0, H2Event::Data { stream_id, .. } if stream_id == s13));

    assert!(format!("{}", H2Error::BodyTooLarge).contains("message body"));
}

#[test]
fn hpack_encode_never_indexed_flushes_pending_dynamic_table_size_updates() {
    let (mut enc, mut dec, mut scratch) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new());
    let mut warm = Vec::new();
    enc.encode_into(&[(b"x-custom-name", b"alpha-value"), (b"x-another", b"beta-value")], &mut warm);
    dec.decode_into(&warm, &mut scratch, 65_536).unwrap();

    // Case A: standalone block starting with encode_never_indexed after shrinking table size.
    enc.set_max_table_size(256);
    dec.set_protocol_max_table_size(256);
    let mut blk1 = Vec::new();
    enc.encode_never_indexed(b"authorization", b"Bearer secret-1", &mut blk1);
    dec.decode_into(&blk1, &mut scratch, 65_536).unwrap();
    assert_eq!((scratch.len(), scratch.get(0), scratch.is_never_indexed(0), dec.dynamic_table().max_size()), (1, Some((b"authorization".as_slice(), b"Bearer secret-1".as_slice())), true, 256));

    // Case B: encode_never_indexed followed by encode_into in the same block after another resize.
    enc.set_max_table_size(128);
    dec.set_protocol_max_table_size(128);
    let mut blk2 = Vec::new();
    enc.encode_never_indexed(b"cookie", b"sid=abc", &mut blk2);
    enc.encode_into(&[(b":method", b"GET"), (b":path", b"/v1")], &mut blk2);
    dec.decode_into(&blk2, &mut scratch, 65_536).unwrap();
    assert_eq!(
        (scratch.len(), scratch.get(0), scratch.is_never_indexed(0), scratch.get(1), dec.dynamic_table().max_size()),
        (3, Some((b"cookie".as_slice(), b"sid=abc".as_slice())), true, Some((b":method".as_slice(), b"GET".as_slice())), 128)
    );

    // Case C: encode_into followed by encode_never_indexed after shrinking to 0 (no mid-block update).
    enc.set_max_table_size(0);
    dec.set_protocol_max_table_size(0);
    let mut blk3 = Vec::new();
    enc.encode_into(&[(b":method", b"POST")], &mut blk3);
    enc.encode_never_indexed(b"authorization", b"Bearer secret-2", &mut blk3);
    dec.decode_into(&blk3, &mut scratch, 65_536).unwrap();
    assert_eq!((scratch.len(), scratch.get(1), scratch.is_never_indexed(1), dec.dynamic_table().max_size()), (2, Some((b"authorization".as_slice(), b"Bearer secret-2".as_slice())), true, 0));
}

#[test]
fn frame_unknown_validates_stream_id_before_reserving_buffer() {
    let payload = vec![0xAAu8; 1024 * 1024];
    let bad = Frame::Unknown { header: FrameHeader { length: payload.len() as u32, frame_type: FrameType::Unknown(0xFE), flags: 0, stream_id: 0x8000_0001 }, payload: &payload };
    let mut out = Vec::new();
    assert_eq!(encode_frame(&bad, &mut out), Err(H2Error::InvalidStreamId));
    assert_eq!((out.len(), out.capacity()), (0, 0));

    let good = Frame::Unknown { header: FrameHeader { length: 4, frame_type: FrameType::Unknown(0xFE), flags: 0x05, stream_id: 1 }, payload: b"test" };
    assert_eq!(encode_frame(&good, &mut out), Ok(13));
    assert_eq!(out.len(), 13);
}
