use marbhttp_h2::*;
use marbhttp_header_secure::{SecureConfig, SecureError};

macro_rules! def_helpers {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty => $body:expr;)*) => { $(fn $name($($arg: $ty),*) -> $ret { $body })* };
}
def_helpers! {
    hex(s: &str) -> Vec<u8> => { let b: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect(); assert_eq!(b.len() % 2, 0); b.as_chunks::<2>().0.iter().map(|c| (((c[0] as char).to_digit(16).unwrap() as u8) << 4) | ((c[1] as char).to_digit(16).unwrap() as u8)).collect() };
    decode_vec(dec: &mut HpackDecoder, block: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> => { let mut sc = HeaderBlockScratch::new(); dec.decode_into(block, &mut sc, 65_536).unwrap(); sc.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect() };
    encode_req(enc: &mut HpackEncoder, headers: &[(&[u8], &[u8])]) -> Vec<u8> => { let mut out = Vec::new(); enc.encode_into(headers, &mut out); out };
    enc_f(frame: &Frame<'_>) -> Vec<u8> => { let mut out = Vec::new(); encode_frame(frame, &mut out).unwrap(); out };
    hdr_f(sid: u32, es: bool, eh: bool, blk: &[u8]) -> Vec<u8> => enc_f(&Frame::Headers { stream_id: sid, end_stream: es, end_headers: eh, priority: None, header_block: blk, pad_len: 0 });
    data_f(sid: u32, es: bool, data: &[u8]) -> Vec<u8> => enc_f(&Frame::Data { stream_id: sid, end_stream: es, data, pad_len: 0 });
    scratch_of(pairs: &[(&[u8], &[u8])]) -> HeaderBlockScratch => { let mut sc = HeaderBlockScratch::new(); for &(n, v) in pairs { sc.push_raw(n, v).unwrap(); } sc };
    b64url_encode_no_pad(input: &[u8]) -> Vec<u8> => {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let (mut out, (chunks, tail)) = (Vec::with_capacity(input.len().div_ceil(3) * 4), input.as_chunks::<3>());
        for &[b0, b1, b2] in chunks { let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32); out.extend_from_slice(&[A[(n >> 18) as usize & 63], A[(n >> 12) as usize & 63], A[(n >> 6) as usize & 63], A[n as usize & 63]]); }
        if let [b0] = *tail { out.extend_from_slice(&[A[(b0 >> 2) as usize], A[((b0 & 3) << 4) as usize]]); } else if let [b0, b1] = *tail { let n = ((b0 as u32) << 16) | ((b1 as u32) << 8); out.extend_from_slice(&[A[(n >> 18) as usize & 63], A[(n >> 12) as usize & 63], A[(n >> 6) as usize & 63]]); }
        out
    };
}

macro_rules! check_table {
    ($f:expr; $($args:expr => $exp:expr;)*) => { $(assert_eq!($f($args), $exp);)* };
}
macro_rules! check_frames {
    ($($frame:expr;)*) => { $({ let f = $frame; let w = enc_f(&f); assert_eq!(parse_frame(&w, MIN_MAX_FRAME_SIZE).unwrap(), (f, w.len())); })* };
}

#[test]
fn rfc7541_c1_to_c6_vectors_and_huffman_limits() {
    for (val, prefix, exp) in [(10usize, 5u8, &[0x0a][..]), (1337, 5, &[0x1f, 0x9a, 0x0a]), (42, 8, &[0x2a])] {
        let mut out = Vec::new();
        encode_int(val, prefix, 0x00, &mut out);
        assert_eq!((out.as_slice(), decode_int(&out, prefix)), (exp, Ok((val, exp.len()))));
    }
    check_table! { |b| decode_int(b, 5);
        &[0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01] => Err(H2Error::IntegerOverflow);
        &[0x1f, 0x80] => Err(H2Error::CompressionError); &[] => Err(H2Error::CompressionError);
    }

    let mut dec = HpackDecoder::default();
    check_table! { |(h, reset): (&str, bool)| { if reset { dec = HpackDecoder::default(); } (decode_vec(&mut dec, &hex(h)), dec.dynamic_table().size()) };
        ("400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572", true) => (vec![(b"custom-key".to_vec(), b"custom-header".to_vec())], 55);
        ("040c 2f73 616d 706c 652f 7061 7468", true) => (vec![(b":path".to_vec(), b"/sample/path".to_vec())], 0);
        ("1008 7061 7373 776f 7264 0673 6563 7265 74", false) => (vec![(b"password".to_vec(), b"secret".to_vec())], 0);
        ("82", false) => (vec![(b":method".to_vec(), b"GET".to_vec())], 0);
    }

    let (mut d1, mut h1, mut d2, mut h2) = (HpackDecoder::default(), HpackDecoder::default(), HpackDecoder::new(256), HpackDecoder::new(256));
    for (raw, huf, sz, last) in [
        ("8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d", "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff", 57, (b":authority".as_slice(), b"www.example.com".as_slice())),
        ("8286 84be 5808 6e6f 2d63 6163 6865", "8286 84be 5886 a8eb 1064 9cbf", 110, (b"cache-control", b"no-cache")),
        ("8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65", "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf", 164, (b"custom-key", b"custom-value")),
    ] {
        let (r, hr) = (decode_vec(&mut d1, &hex(raw)), decode_vec(&mut h1, &hex(huf)));
        assert_eq!((r.as_slice(), r.last().unwrap(), d1.dynamic_table().size(), h1.dynamic_table().size()), (hr.as_slice(), &(last.0.to_vec(), last.1.to_vec()), sz, sz));
    }
    for (raw, huf, sz, st) in [
        ("4803 3330 3258 0770 7269 7661 7465 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133 3a32 3120 474d 546e 1768 7474 7073 3a2f 2f77 7777 2e65 7861 6d70 6c65 2e63 6f6d", "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3", 222, b"302".as_slice()),
        ("4803 3330 37c1 c0bf", "4883 640e ffc1 c0bf", 222, b"307"),
        ("88c1 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133 3a32 3220 474d 54c0 5a04 677a 6970 7738 666f 6f3d 4153 444a 4b48 514b 425a 584f 5157 454f 5049 5541 5851 5745 4f49 553b 206d 6178 2d61 6765 3d33 3630 303b 2076 6572 7369 6f6e 3d31", "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab 77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07", 215, b"200"),
    ] {
        let (r, hr) = (decode_vec(&mut d2, &hex(raw)), decode_vec(&mut h2, &hex(huf)));
        assert_eq!((r.as_slice(), &r[0], d2.dynamic_table().size(), h2.dynamic_table().size()), (hr.as_slice(), &(b":status".to_vec(), st.to_vec()), sz, sz));
    }

    let (all, mixed): (Vec<u8>, Vec<u8>) = ((0u8..=255).collect(), b"api.example.com/v1/users?q=a+b!~|\\\x00\x0a\x0d\x7f\x80\xff".repeat(4));
    for input in [&all, &mixed] {
        let (mut enc, mut out) = (Vec::new(), Vec::new());
        huffman_encode(input, &mut enc);
        huffman_decode(&enc, &mut out, input.len()).unwrap();
        assert_eq!((enc.len(), &out), (huffman_encoded_len(input), input));
    }
    let (mut em, mut tight, mut out) = (Vec::new(), b"prefix:".to_vec(), Vec::new());
    huffman_encode(&mixed, &mut em);
    let lim = tight.len() + mixed.len() - 1;
    assert_eq!((huffman_decode(&em, &mut tight, lim), tight.as_slice()), (Err(H2Error::HeaderListTooLarge), b"prefix:".as_slice()));
    huffman_decode(&[0x07], &mut out, 8).unwrap();
    assert_eq!(out, b"0");
    check_table! { |b| { out.clear(); huffman_decode(b, &mut out, 64) };
        &[0x00] => Err(H2Error::InvalidHuffman); &[0xFF] => Err(H2Error::InvalidHuffman); &[0xFF, 0xFF, 0xFF, 0xFF] => Err(H2Error::InvalidHuffman);
        &[0xFF, 0xC0] => Err(H2Error::InvalidHuffman); &[0x07, 0xFF, 0xFF, 0xFF, 0xFF] => Err(H2Error::InvalidHuffman);
    }
}

#[test]
fn hpack_size_update_bomb_compaction_and_frames() {
    let (mut dec, mut sc, mut blk, mut big, mut mid) = (HpackDecoder::new(256), HeaderBlockScratch::new(), Vec::new(), Vec::new(), vec![0x82]);
    encode_int(128, 5, 0x20, &mut blk);
    blk.push(0x82);
    dec.decode_into(&blk, &mut sc, 4096).unwrap();
    assert_eq!(dec.dynamic_table().max_size(), 128);
    encode_int(512, 5, 0x20, &mut big);
    encode_int(64, 5, 0x20, &mut mid);
    check_table! { |(inp, lim)| dec.decode_into(inp, &mut sc, lim);
        (&big[..], 4096) => Err(H2Error::InvalidDynamicTableSizeUpdate); (&mid, 4096) => Err(H2Error::InvalidDynamicTableSizeUpdate);
        (&[0x82; 200], 256) => Err(H2Error::HeaderListTooLarge); (&[0x80], 4096) => Err(H2Error::InvalidTableIndex); (&[0xFE], 4096) => Err(H2Error::InvalidTableIndex);
    }

    let mut dt = DynamicTable::new(256);
    for i in 0u32..80 {
        let (n, v) = (format!("x-hdr-{i:03}"), format!("value-{i:04}-payload"));
        dt.insert(n.as_bytes(), v.as_bytes());
        assert!(dt.size() <= 256 && dt.get(0) == Some((n.as_bytes(), v.as_bytes())));
    }
    let exp_sz: usize = (0..dt.len())
        .map(|idx| {
            let ((n, v), i) = (dt.get(idx).unwrap(), 79 - idx as u32);
            assert_eq!((n, v), (format!("x-hdr-{i:03}").as_bytes(), format!("value-{i:04}-payload").as_bytes()));
            n.len() + v.len() + HPACK_ENTRY_OVERHEAD
        })
        .sum();
    assert_eq!(dt.size(), exp_sz);

    check_table! { verify_preface; CLIENT_PREFACE => Ok(24); &CLIENT_PREFACE[..10] => Err(H2Error::Incomplete); b"GET / HTTP/1.1\r\n\r\n" => Err(H2Error::InvalidPreface); }
    let prio = PrioritySpec { exclusive: true, dependency: 3, weight: 15 };
    check_frames! {
        Frame::Data { stream_id: 1, end_stream: true, data: b"payload", pad_len: 3 }; Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: Some(prio), header_block: b"\x82\x86\x84", pad_len: 2 };
        Frame::Priority { stream_id: 5, priority: prio }; Frame::RstStream { stream_id: 5, error_code: ErrorCode::Cancel };
        Frame::Settings { ack: true, payload: &[] }; Frame::PushPromise { stream_id: 1, end_headers: true, promised_stream_id: 2, header_block: b"\x82", pad_len: 1 };
        Frame::Ping { ack: false, opaque_data: *b"12345678" }; Frame::GoAway { last_stream_id: 7, error_code: ErrorCode::NoError, debug_data: b"bye" };
        Frame::WindowUpdate { stream_id: 0, increment: 1024 }; Frame::Continuation { stream_id: 1, end_headers: true, header_block: b"\x87" };
    }
    let settings = [Setting { id: SettingId::MaxConcurrentStreams, value: 128 }, Setting { id: SettingId::InitialWindowSize, value: 65_535 }, Setting { id: SettingId::MaxFrameSize, value: 32_768 }];
    let mut wire = Vec::new();
    encode_settings(&settings, &mut wire).unwrap();
    let (Frame::Settings { ack: false, payload }, _) = parse_frame(&wire, MIN_MAX_FRAME_SIZE).unwrap() else { unreachable!() };
    assert_eq!(SettingsIter::new(payload).map(Result::unwrap).collect::<Vec<_>>(), settings);
    check_table! { |r| parse_frame(r, MIN_MAX_FRAME_SIZE);
        &[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0x10, 0] => Err(H2Error::ProtocolError); &[0, 0, 3, 0, FrameFlags::PADDED, 0, 0, 0, 1, 3, 0, 0] => Err(H2Error::InvalidPadding);
        &[0, 0, 0, 0, 0, 0, 0, 0, 0] => Err(H2Error::InvalidStreamId); &[0, 0, 8, 6, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0] => Err(H2Error::InvalidStreamId);
        &[0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0] => Err(H2Error::WindowOverflow);
    }
}

#[test]
fn conn_security_body_and_validation() {
    let mut enc = HpackEncoder::default();
    let blk = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/a/b/c/d/e/f/g")]);
    let (p1, p2) = blk.split_at(blk.len() / 2);

    let mut conn = H2Connection::new(H2Config::new().with_max_continuation_frames(2).with_max_rst_stream_per_conn(2));
    assert_eq!(conn.feed_frame(&hdr_f(1, true, false, p1)).unwrap().0, H2Event::ContinuationPending { stream_id: 1 });
    assert_eq!(conn.feed_frame(&enc_f(&Frame::Ping { ack: false, opaque_data: [0; 8] })), Err(H2Error::ContinuationRequired));
    let f2 = enc_f(&Frame::Continuation { stream_id: 1, end_headers: true, header_block: p2 });
    assert!(matches!(conn.feed_frame(&f2).unwrap().0, H2Event::RequestHeaders { stream_id: 1, end_stream: true, .. }));
    assert_eq!(conn.feed_frame(&f2), Err(H2Error::UnexpectedContinuation));

    conn.feed_frame(&hdr_f(3, true, false, p1)).unwrap();
    let fc = enc_f(&Frame::Continuation { stream_id: 3, end_headers: false, header_block: &[] });
    for _ in 0..2 {
        conn.feed_frame(&fc).unwrap();
    }
    assert_eq!(conn.feed_frame(&fc), Err(H2Error::ContinuationLimitExceeded));
    for (i, sid) in [5u32, 7, 9].into_iter().enumerate() {
        conn.feed_frame(&hdr_f(sid, false, true, &blk)).unwrap();
        let rst = enc_f(&Frame::RstStream { stream_id: sid, error_code: ErrorCode::Cancel });
        let res = conn.feed_frame(&rst);
        assert!(if i < 2 { res.is_ok() } else { res == Err(H2Error::RapidResetLimitExceeded) && res.unwrap_err().error_code() == ErrorCode::EnhanceYourCalm });
    }
    assert_eq!(conn.feed_frame(&enc_f(&Frame::WindowUpdate { stream_id: 0, increment: MAX_WINDOW_SIZE })), Err(H2Error::WindowOverflow));
    // Stream 7 is closed; on a fresh connection closed-stream HEADERS returns StreamClosed (RFC 9113 §5.1), while wrong-parity returns InvalidStreamId.
    let mut c_closed = H2Connection::new(H2Config::new());
    c_closed.feed_frame(&hdr_f(3, true, true, &blk)).unwrap();
    c_closed.feed_frame(&enc_f(&Frame::RstStream { stream_id: 3, error_code: ErrorCode::Cancel })).unwrap();
    let err_closed = c_closed.feed_frame(&hdr_f(3, true, true, &blk)).unwrap_err();
    assert_eq!((err_closed, err_closed.error_code(), err_closed.scope()), (H2Error::StreamClosed, ErrorCode::StreamClosed, ErrorScope::Stream));
    assert_eq!(c_closed.feed_frame(&hdr_f(2, true, true, &blk)), Err(H2Error::InvalidStreamId));

    let (mut mc, mut sw) = (H2Connection::new(H2Config::new()), Vec::new());
    for sid in [1u32, 3, 5] {
        assert!(matches!(mc.feed_frame(&hdr_f(sid, false, true, &blk)).unwrap().0, H2Event::RequestHeaders { stream_id, .. } if stream_id == sid));
    }
    encode_settings(&[Setting { id: SettingId::InitialWindowSize, value: 32_768 }], &mut sw).unwrap();
    mc.feed_frame(&sw).unwrap();
    assert_eq!((mc.active_stream_count(), mc.remote_initial_window_size()), (3, 32_768));
    mc.close_local(1);
    mc.feed_frame(&data_f(1, true, b"")).unwrap();
    mc.feed_frame(&enc_f(&Frame::RstStream { stream_id: 3, error_code: ErrorCode::Cancel })).unwrap();
    assert_eq!((mc.stream_state(1), mc.stream_state(3), mc.stream_state(5), mc.active_stream_count()), (StreamState::Closed, StreamState::Closed, StreamState::Open, 1));

    let (mut benc, mut bc) = (HpackEncoder::default(), H2Connection::new(H2Config::new().with_max_body(1024)));
    let cl_blk = encode_req(&mut benc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/upload"), (b"content-length", b"5")]);
    bc.feed_frame(&hdr_f(1, false, true, &cl_blk)).unwrap();
    assert_eq!(bc.feed_frame(&data_f(1, true, b"hi")), Err(H2Error::ContentLengthMismatch));
    bc.feed_frame(&hdr_f(3, false, true, &cl_blk)).unwrap();
    assert_eq!((bc.feed_frame(&data_f(3, false, b"123456")), bc.feed_frame(&hdr_f(5, true, true, &cl_blk))), (Err(H2Error::ContentLengthMismatch), Err(H2Error::ContentLengthMismatch)));
    bc.feed_frame(&hdr_f(7, false, true, &cl_blk)).unwrap();
    assert_eq!(bc.feed_frame(&data_f(7, false, b"hel")).unwrap().0, H2Event::Data { stream_id: 7, data: b"hel", end_stream: false });
    assert_eq!(bc.feed_frame(&data_f(7, false, b"lo")).unwrap().0, H2Event::Data { stream_id: 7, data: b"lo", end_stream: false });
    let trl = encode_req(&mut benc, &[(b"x-digest", b"sha256=ok")]);
    assert_eq!((bc.feed_frame(&hdr_f(7, true, true, &trl)).unwrap().0, bc.stream_state(7)), (H2Event::Trailers { stream_id: 7 }, StreamState::HalfClosedRemote));

    let (mut small, mut senc) = (H2Connection::new(H2Config::new().with_max_body(4)), HpackEncoder::default());
    let cl5 = encode_req(&mut senc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/upload"), (b"content-length", b"5")]);
    assert_eq!(small.feed_frame(&hdr_f(1, false, true, &cl5)), Err(H2Error::BodyTooLarge));
    let no_cl = encode_req(&mut senc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/upload")]);
    small.feed_frame(&hdr_f(3, false, true, &no_cl)).unwrap();
    assert_eq!(small.feed_frame(&data_f(3, true, b"12345")), Err(H2Error::BodyTooLarge));
    check_table! { |s: String| !s.is_empty();
        format!("{}", H2Error::ContentLengthMismatch) => true; format!("{}", H2Error::BodyTooLarge) => true;
        format!("{}", ErrorCode::EnhanceYourCalm) => true; format!("{}", H2Error::H2cUpgradeDisabled) => true; format!("{}", H2Error::InvalidH2cUpgrade) => true;
    }

    let cfg = SecureConfig::new();
    let sc = scratch_of(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/orders"), (b"content-length", b"12"), (b"te", b"trailers")]);
    let (head, mut http1) = (validate_h2_request(&sc, &cfg).unwrap(), Vec::new());
    assert_eq!((head.framing(), head.to_verified_http1(&sc, &cfg, &mut http1).unwrap().content_length), (Framing::ContentLength(12), Some(12)));
    assert!(http1.starts_with(b"POST /v1/orders HTTP/1.1\r\nhost: api.example.com\r\n"));
    assert!(validate_h2_request(&scratch_of(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/valid/path!~09"), (b"x-custom-hdr-123", b"ok")]), &cfg).is_ok());

    check_table! { |p| validate_h2_request(&scratch_of(p), &cfg);
        &[(b":method", b"GET"), (b"x-a", b"1"), (b":scheme", b"https"), (b":path", b"/")] => Err(H2Error::InvalidPseudoHeader);
        &[(b":method", b"GET"), (b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")] => Err(H2Error::InvalidPseudoHeader);
        &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"host", b"b.com")] => Err(H2Error::HeaderSecurity(SecureError::HostAuthorityMismatch));
        &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/1234567 90")] => Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
        &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/1234567\x7f90")] => Err(H2Error::InvalidHeaderValue);
        &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/1234567\x8090")] => Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
    }
    check_table! { |(n, v)| validate_h2_request(&scratch_of(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (n, v)]), &cfg);
        (b"X-Upper".as_slice(), b"1".as_slice()) => Err(H2Error::InvalidHeaderName); (b"x_bad", b"1") => Err(H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName));
        (b"x-inj", b"a\r\nb") => Err(H2Error::InvalidHeaderValue); (b"x-bad,header-name", b"ok") => Err(H2Error::InvalidHeaderName);
        (b"x-bad-Header-name", b"ok") => Err(H2Error::InvalidHeaderName); (b"x-bad_header-name", b"ok") => Err(H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName));
        (b"x-bad-\x80-name", b"ok") => Err(H2Error::InvalidHeaderName); (b"connection", b"keep-alive") => Err(H2Error::ForbiddenHeader);
        (b"keep-alive", b"timeout=5") => Err(H2Error::ForbiddenHeader); (b"proxy-connection", b"keep-alive") => Err(H2Error::ForbiddenHeader);
        (b"transfer-encoding", b"chunked") => Err(H2Error::ForbiddenHeader); (b"upgrade", b"websocket") => Err(H2Error::ForbiddenHeader); (b"te", b"gzip") => Err(H2Error::ForbiddenHeader);
    }

    let rsc = scratch_of(&[(b":status", b"200"), (b"content-length", b"4")]);
    let (rhead, mut r1) = (validate_h2_response(&rsc, &cfg).unwrap(), Vec::new());
    rhead.write_http1(&rsc, &mut r1).unwrap();
    assert!(r1.starts_with(b"HTTP/1.1 200 \r\ncontent-length: 4\r\n\r\n"));
    assert_eq!(
        (rhead.status, rhead.content_length, rhead.framing(RequestMethod::Other), rhead.framing(RequestMethod::Head), rhead.framing(RequestMethod::Connect)),
        (200, Some(4), Framing::ContentLength(4), Framing::NoBody, Framing::NoBody)
    );
    assert_eq!(validate_h2_response(&scratch_of(&[(b":status", b"304"), (b"content-length", b"4")]), &cfg).unwrap().framing(RequestMethod::Other), Framing::NoBody);
    assert_eq!(validate_h2_response(&scratch_of(&[(b":status", b"204"), (b"content-length", b"4")]), &cfg), Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody)));
}

#[test]
fn h2c_detection_settings_upgrade_and_hardening() {
    assert_eq!(H2C_UPGRADE_RESPONSE, b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n");
    let mut with_tail = CLIENT_PREFACE.to_vec();
    with_tail.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    check_table! { detect_cleartext_protocol;
        CLIENT_PREFACE.as_slice() => CleartextProtocol::H2cPriorKnowledge; &with_tail => CleartextProtocol::H2cPriorKnowledge; b"" => CleartextProtocol::Incomplete;
        b"GET / HTTP/1.1\r\nHost: ex.com\r\n\r\n" => CleartextProtocol::Http1; b"POST /api HTTP/1.1\r\n" => CleartextProtocol::Http1;
        b"PROPFIND /dav HTTP/1.1\r\n" => CleartextProtocol::Http1; b"GET" => CleartextProtocol::Http1;
        b"PRI * HTTP/1.1\r\nHost: ex.com\r\n\r\n" => CleartextProtocol::Invalid; b"PRI / HTTP/1.1\r\n" => CleartextProtocol::Invalid;
        b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n" => CleartextProtocol::Invalid; b"PRI\x00" => CleartextProtocol::Invalid;
        b"\x16\x03\x01\x00\xa5" => CleartextProtocol::Invalid; b" GET / HTTP/1.1\r\n" => CleartextProtocol::Invalid;
    }
    assert!((1..CLIENT_PREFACE.len()).all(|len| detect_cleartext_protocol(&CLIENT_PREFACE[..len]) == CleartextProtocol::Incomplete));

    let mut out = Vec::new();
    decode_http2_settings(b"", MIN_MAX_FRAME_SIZE, &mut out).unwrap();
    assert!(out.is_empty());
    let raw_s: [u8; 12] = [0, 3, 0, 0, 0, 0x64, 0, 4, 0, 2, 0xFB, 0xFF];
    let enc_s = b64url_encode_no_pad(&raw_s);
    assert!(enc_s.contains(&b'-') || enc_s.contains(&b'_'));
    decode_http2_settings(&enc_s, MIN_MAX_FRAME_SIZE, &mut out).unwrap();
    assert_eq!(out, raw_s);
    assert!([&b"AAMAAA=="[..], b"AA+A", b"AA/A", b"AA A", b"A", b"AB", b"AAB"].iter().all(|b| decode_base64url_no_pad(b, &mut out) == Err(H2Error::InvalidH2cUpgrade)));
    assert_eq!((decode_http2_settings(b"AAMAAA==", MIN_MAX_FRAME_SIZE, &mut out), decode_http2_settings(b"AAAA", MIN_MAX_FRAME_SIZE, &mut out)), (Err(H2Error::InvalidH2cUpgrade), Err(H2Error::FrameSizeError)));
    check_table! { |raw: [u8; 6]| decode_http2_settings(&b64url_encode_no_pad(&raw), MIN_MAX_FRAME_SIZE, &mut out);
        [0, 2, 0, 0, 0, 2] => Err(H2Error::ProtocolError); [0, 4, 0x80, 0, 0, 0] => Err(H2Error::FlowControlError); [0, 5, 0, 0, 0x10, 0] => Err(H2Error::ProtocolError);
    }

    let upg = b"GET /v1/items?a=1 HTTP/1.1\r\nHost: api.example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAgAA\r\nX-Trace-Id: abc123\r\n\r\n";
    let (mut conn, head, consumed) = H2Connection::from_h2c_upgrade(H2Config::new(), upg).unwrap();
    assert_eq!(
        (consumed, conn.last_remote_stream_id(), conn.stream_state(1), conn.active_stream_count(), conn.remote_initial_window_size(), conn.preface_received()),
        (upg.len(), 1, StreamState::HalfClosedRemote, 1, 131_072, false)
    );
    let sc = conn.header_scratch();
    assert_eq!((head.method(sc), head.scheme(sc), head.authority(sc), head.path(sc)), (b"GET".as_slice(), Some(b"http".as_slice()), Some(b"api.example.com".as_slice()), Some(b"/v1/items?a=1".as_slice())));
    assert_eq!(head.regular_headers(sc).iter().map(|h| (h.name.as_slice(sc.buffer()), h.value.as_slice(sc.buffer()))).collect::<Vec<_>>(), vec![(b"x-trace-id".as_slice(), b"abc123".as_slice())]);
    assert_eq!(conn.feed_frame(&data_f(1, true, b"x")), Err(H2Error::StreamClosed));
    conn.close_local(1);
    assert_eq!((conn.stream_state(1), conn.active_stream_count()), (StreamState::Closed, 0));

    let s3_blk = encode_req(&mut HpackEncoder::default(), &[(b":method", b"POST"), (b":scheme", b"http"), (b":authority", b"api.example.com"), (b":path", b"/v1/next"), (b"content-length", b"2")]);
    let mut wire = CLIENT_PREFACE.to_vec();
    wire.extend_from_slice(&hdr_f(3, false, true, &s3_blk));
    wire.extend_from_slice(&data_f(3, true, b"ok"));
    let pos = conn.feed_preface(&wire).unwrap();
    let (ev1, n1) = conn.feed_frame(&wire[pos..]).unwrap();
    assert!(conn.preface_received() && matches!(ev1, H2Event::RequestHeaders { stream_id: 3, end_stream: false, .. }));
    assert_eq!((conn.feed_frame(&wire[pos + n1..]).unwrap().0, conn.stream_state(3)), (H2Event::Data { stream_id: 3, data: b"ok", end_stream: true }, StreamState::HalfClosedRemote));

    let mut preq = marbhttp_header::span::Request::default();
    marbhttp_header::span::parse_request(upg, &mut preq).unwrap();
    let (c2, h2) = H2Connection::from_h2c_upgrade_request(H2Config::new(), upg, &preq).unwrap();
    assert_eq!((c2.remote_initial_window_size(), h2.path(c2.header_scratch())), (131_072, Some(b"/v1/items?a=1".as_slice())));
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new().with_allow_h2c_upgrade(false), upg).unwrap_err(), H2Error::H2cUpgradeDisabled);

    let req = |start: &str, extra: &str| format!("{start}\r\nHost: ex.com\r\n{extra}\r\n\r\n").into_bytes();
    check_table! { |r: Vec<u8>| H2Connection::from_h2c_upgrade(H2Config::new(), &r).unwrap_err();
        req("GET / HTTP/1.1", "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2\r\nHTTP2-Settings: AAMAAABk") => H2Error::InvalidH2cUpgrade;
        req("GET / HTTP/1.1", "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2, h2c\r\nHTTP2-Settings: AAMAAABk") => H2Error::InvalidH2cUpgrade;
        req("GET / HTTP/1.1", "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nHTTP2-Settings: AAMAAABk") => H2Error::InvalidH2cUpgrade;
        req("GET / HTTP/1.1", "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c") => H2Error::InvalidH2cUpgrade;
        req("GET / HTTP/1.1", "Connection: Upgrade\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk") => H2Error::InvalidH2cUpgrade;
        req("GET / HTTP/1.1", "Connection: HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk") => H2Error::InvalidH2cUpgrade;
        req("POST / HTTP/1.1", "Content-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk") => H2Error::HeaderSecurity(SecureError::ContentLengthAndTransferEncoding);
        b"CONNECT ex.com:443 HTTP/1.1\r\nHost: ex.com:443\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n".to_vec() => H2Error::InvalidH2cUpgrade;
        req("GET / HTTP/1.0", "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk") => H2Error::InvalidH2cUpgrade;
        upg[..20].to_vec() => H2Error::Incomplete;
    }
}

#[test]
fn security_smuggling_h2c_path_and_validation_alignment() {
    let upg = |start: &str, extra: &str| format!("{start}\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n{extra}\r\n\r\n").into_bytes();

    // CWE-444: reject body-bearing h2c upgrades on both entry points; allow CL: 0.
    for body_hdr in ["Content-Length: 5", "Transfer-Encoding: chunked"] {
        let raw = upg("POST /submit HTTP/1.1", body_hdr);
        assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &raw).unwrap_err(), H2Error::InvalidH2cUpgrade);
        let mut preq = marbhttp_header::span::Request::default();
        marbhttp_header::span::parse_request(&raw, &mut preq).unwrap();
        assert_eq!(H2Connection::from_h2c_upgrade_request(H2Config::new(), &raw, &preq).unwrap_err(), H2Error::InvalidH2cUpgrade);
    }
    let (_, cl0_head, _) = H2Connection::from_h2c_upgrade(H2Config::new(), &upg("POST /ok HTTP/1.1", "Content-Length: 0")).unwrap();
    assert_eq!(cl0_head.content_length, Some(0));

    // Absolute-form h2c target-to-path must never promote query strings into :path.
    check_table! { |target: &str| {
            let raw = upg(&format!("GET {target} HTTP/1.1"), "X-Test: 1");
            let (c, h, _) = H2Connection::from_h2c_upgrade(H2Config::new(), &raw).unwrap();
            h.path(c.header_scratch()).unwrap().to_vec()
        };
        "http://ex.com?/admin/secret" => b"/?/admin/secret".to_vec();
        "http://ex.com?a=1&b=2" => b"/?a=1&b=2".to_vec();
        "http://ex.com" => b"/".to_vec();
        "http://ex.com/v1/items?next=/admin" => b"/v1/items?next=/admin".to_vec();
    }

    // :path pchar alignment (fragments, malformed %, browser target toggle).
    let (strict, browser) = (SecureConfig::new(), SecureConfig::new().with_allow_browser_target(true));
    check_table! { |(p, cfg): (&[u8], &SecureConfig)| validate_h2_request(&scratch_of(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", p)]), cfg).map(|_| ());
        (b"/ok%20path%C3%A9?a=1", &strict) => Ok(());
        (b"/0123456789abcdef%20ghij", &strict) => Ok(());
        (b"/a#frag", &strict) => Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
        (b"/0123456789abcdef#frag", &strict) => Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
        (b"/bad%ZZ", &strict) => Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
        (b"/bad%2", &strict) => Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
        (b"/bad%", &strict) => Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
        (b"/items[0]", &strict) => Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
        (b"/items[0]", &browser) => Ok(());
        (b"/0123456789abcdef{1}", &strict) => Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
        (b"/0123456789abcdef{1}", &browser) => Ok(());
    }

    // Lenient underscore mode still rejects obscured security/connection headers.
    let lenient_us = SecureConfig::new().with_strict_no_underscores(false);
    assert!(validate_h2_request(&scratch_of(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x_custom_id", b"1")]), &lenient_us).is_ok());
    check_table! { |n: &[u8]| validate_h2_request(&scratch_of(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (n, b"1")]), &lenient_us).unwrap_err();
        b"content_length" => H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName);
        b"transfer_encoding" => H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName);
        b"h_o_s_t" => H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName);
        b"keep_alive" => H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName);
        b"proxy_connection" => H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName);
        b"c_o_n_n_e_c_t_i_o_n" => H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName);
        b"u_p_g_r_a_d_e" => H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName);
    }

    // CONNECT requires non-empty port on :authority; multiple cookies fold in HTTP/1.1 translation.
    check_table! { |auth: &[u8]| validate_h2_request(&scratch_of(&[(b":method", b"CONNECT"), (b":authority", auth)]), &strict).map(|_| ());
        b"ex.com:443" => Ok(());
        b"[::1]:8443" => Ok(());
        b"ex.com" => Err(H2Error::HeaderSecurity(SecureError::MalformedHost));
        b"ex.com:" => Err(H2Error::HeaderSecurity(SecureError::MalformedHost));
        b"[::1]" => Err(H2Error::HeaderSecurity(SecureError::MalformedHost));
        b"[::1]:" => Err(H2Error::HeaderSecurity(SecureError::MalformedHost));
    }
    let csc = scratch_of(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/"), (b"cookie", b"a=1"), (b"x-a", b"2"), (b"cookie", b"b=3")]);
    let (chead, mut h1) = (validate_h2_request(&csc, &strict).unwrap(), Vec::new());
    chead.write_http1(&csc, &mut h1).unwrap();
    assert_eq!(h1, b"GET / HTTP/1.1\r\nhost: ex.com\r\nx-a: 2\r\ncookie: a=1; b=3\r\n\r\n");
}

#[test]
fn flow_control_replenishment_stream_leaks_and_flood_guards() {
    // Receive window replenishment allows > 65 KiB without stalling + padded-0 DATA accounts 1 pad-len byte.
    let mut enc = HpackEncoder::default();
    let req_blk = encode_req(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/big")]);
    let mut conn = H2Connection::new(H2Config::new());
    conn.feed_frame(&hdr_f(1, false, true, &req_blk)).unwrap();
    let df = data_f(1, false, &vec![b'x'; 16_384]);
    for _ in 0..5 {
        let (ev, _) = conn.feed_frame(&df).unwrap();
        assert!(matches!(ev, H2Event::Data { stream_id: 1, data, end_stream: false } if data.len() == 16_384));
        conn.replenish_recv_window(0, 16_384).unwrap();
        conn.replenish_recv_window(1, 16_384).unwrap();
    }
    assert_eq!((conn.conn_recv_window(), conn.stream_recv_window(1), conn.stream_send_window(1)), (65_535, Some(65_535), Some(65_535)));
    let padded_zero: [u8; 14] = [0, 0, 5, 0, FrameFlags::PADDED, 0, 0, 0, 1, 0, b'a', b'b', b'c', b'd'];
    conn.feed_frame(&padded_zero).unwrap();
    assert_eq!((conn.conn_recv_window(), conn.stream_recv_window(1)), (65_530, Some(65_530)));
    check_table! { |(sid, inc)| conn.replenish_recv_window(sid, inc);
        (0, 0) => Err(H2Error::WindowOverflow);
        (0, MAX_WINDOW_SIZE) => Err(H2Error::WindowOverflow);
        (2, 100) => Err(H2Error::ProtocolError);
        (3, 100) => Err(H2Error::ProtocolError);
    }
    // Idle even stream WINDOW_UPDATE is a PROTOCOL_ERROR.
    assert_eq!(conn.feed_frame(&enc_f(&Frame::WindowUpdate { stream_id: 2, increment: 10 })), Err(H2Error::ProtocolError));

    // Rejected streams must not leak max_concurrent_streams slots or accept DATA.
    let mut c1 = H2Connection::new(H2Config::new().with_max_concurrent_streams(1).with_max_continuation_frames(1));
    let bad_blk = encode_req(&mut HpackEncoder::new(0), &[(b":method", b"GET"), (b":path", b"/")]);
    for sid in [1u32, 3, 5] {
        assert_eq!(c1.feed_frame(&hdr_f(sid, false, true, &bad_blk)), Err(H2Error::InvalidPseudoHeader));
        assert_eq!((c1.active_stream_count(), c1.stream_state(sid)), (0, StreamState::Closed));
        assert_eq!(c1.feed_frame(&data_f(sid, false, b"smuggled")), Err(H2Error::StreamClosed));
    }
    c1.feed_frame(&hdr_f(7, false, false, &req_blk[..4])).unwrap();
    c1.feed_frame(&enc_f(&Frame::Continuation { stream_id: 7, end_headers: false, header_block: &[] })).unwrap();
    assert_eq!(c1.feed_frame(&enc_f(&Frame::Continuation { stream_id: 7, end_headers: false, header_block: &[] })), Err(H2Error::ContinuationLimitExceeded));
    assert_eq!((c1.active_stream_count(), c1.feed_frame(&data_f(7, false, b"x"))), (0, Err(H2Error::StreamClosed)));
    assert!(matches!(c1.feed_frame(&hdr_f(9, true, true, &req_blk)).unwrap().0, H2Event::RequestHeaders { stream_id: 9, .. }));
    assert_eq!(c1.replenish_recv_window(1, 10), Err(H2Error::StreamClosed));

    // Control-frame & empty-DATA flood guards (PING, SETTINGS, PRIORITY, Unknown, empty DATA) + streak reset.
    let flood_frames = [
        enc_f(&Frame::Ping { ack: false, opaque_data: [1; 8] }),
        enc_f(&Frame::Settings { ack: false, payload: &[] }),
        enc_f(&Frame::Priority { stream_id: 1, priority: PrioritySpec { exclusive: false, dependency: 0, weight: 1 } }),
        enc_f(&Frame::Unknown { header: FrameHeader { length: 0, frame_type: FrameType::Unknown(0xEE), flags: 0, stream_id: 0 }, payload: &[] }),
    ];
    for frame in &flood_frames {
        let mut fc = H2Connection::new(H2Config::new().with_max_control_frames(3));
        for _ in 0..3 {
            fc.feed_frame(frame).unwrap();
        }
        let err = fc.feed_frame(frame).unwrap_err();
        assert_eq!((err, err.error_code()), (H2Error::ControlFrameLimitExceeded, ErrorCode::EnhanceYourCalm));
    }
    let mut ed = H2Connection::new(H2Config::new().with_max_control_frames(2));
    ed.feed_frame(&hdr_f(1, false, true, &req_blk)).unwrap();
    ed.feed_frame(&data_f(1, false, b"")).unwrap();
    ed.feed_frame(&data_f(1, false, b"")).unwrap();
    // 1-byte DATA MUST NOT reset control_frame_streak (CVE-class micro-DATA flood defense).
    ed.feed_frame(&data_f(1, false, b"x")).unwrap();
    assert_eq!(ed.feed_frame(&data_f(1, false, b"")), Err(H2Error::ControlFrameLimitExceeded));
    // Substantive DATA (>=128B) decays control_frame_streak so legitimate traffic succeeds.
    let mut ed2 = H2Connection::new(H2Config::new().with_max_control_frames(2));
    ed2.feed_frame(&hdr_f(1, false, true, &req_blk)).unwrap();
    ed2.feed_frame(&data_f(1, false, b"")).unwrap();
    ed2.feed_frame(&data_f(1, false, b"")).unwrap();
    ed2.feed_frame(&data_f(1, false, &[b'a'; 128])).unwrap();
    ed2.feed_frame(&data_f(1, false, b"")).unwrap();
    ed2.feed_frame(&data_f(1, false, b"")).unwrap();
    assert_eq!(ed2.feed_frame(&data_f(1, false, b"")), Err(H2Error::ControlFrameLimitExceeded));
}

#[test]
fn hpack_rfc7541_double_size_update_and_encoder_hash_sync() {
    // RFC 7541 §4.2: shrink then grow before next block must emit BOTH updates so decoder evicts and stays in sync.
    let (mut enc, mut dec) = (HpackEncoder::default(), HpackDecoder::default());
    let h1 = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"a.example"), (b":path", b"/one"), (b"x-custom", b"val-1")];
    let b1 = encode_req(&mut enc, &h1);
    assert_eq!(decode_vec(&mut dec, &b1).len(), h1.len());
    assert!(!dec.dynamic_table().is_empty());

    enc.set_max_table_size(0);
    enc.set_max_table_size(4096);
    let h2 = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"b.example"), (b":path", b"/two"), (b"x-custom", b"val-2")];
    let b2 = encode_req(&mut enc, &h2);
    let decoded = decode_vec(&mut dec, &b2);
    assert_eq!(decoded, h2.iter().map(|&(n, v)| (n.to_vec(), v.to_vec())).collect::<Vec<_>>());
    assert_eq!((dec.dynamic_table().max_size(), dec.dynamic_table().len()), (4096, 3));

    // Reject 3+ consecutive dynamic table size updates at start of block.
    let mut sc = HeaderBlockScratch::new();
    assert_eq!(dec.decode_into(&[0x20, 0x20, 0x20, 0x82], &mut sc, 4096), Err(H2Error::InvalidDynamicTableSizeUpdate));

    // Stress O(1) encoder dynamic table hash lookup across evictions, name-only hits, exact hits, and non-compressible values.
    let (mut e2, mut d2) = (HpackEncoder::new(512), HpackDecoder::new(512));
    for i in 0u32..40 {
        let (k, v) = (format!("x-hdr-{}", i % 10), format!("val-{i:02}-\x00\x01"));
        let hdrs = [(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":path", b"/"), (k.as_bytes(), v.as_bytes())];
        let blk = encode_req(&mut e2, &hdrs);
        let got = decode_vec(&mut d2, &blk);
        assert_eq!(got, hdrs.iter().map(|&(n, v)| (n.to_vec(), v.to_vec())).collect::<Vec<_>>());
    }
}

#[test]
fn contract_alignment_aliases_config_clamping_and_error_wording() {
    let mut cfg = H2Config::new();
    let _: u32 = cfg.max_concurrent_streams;
    cfg.max_frame_size = 1;
    cfg.initial_window_size = u32::MAX;
    let c1 = H2Connection::new(cfg);
    assert_eq!((c1.config().max_frame_size, c1.config().initial_window_size), (MIN_MAX_FRAME_SIZE, MAX_WINDOW_SIZE));
    cfg.max_frame_size = u32::MAX;
    assert_eq!(H2Connection::new(cfg).config().max_frame_size, MAX_MAX_FRAME_SIZE);
    let msg = format!("{}", H2Error::BodyTooLarge);
    assert!(!msg.contains("max_body") && msg.contains("maximum size"));
    let _: H2ErrorCode = ErrorCode::NoError;
    let _: H2FrameType = FrameType::Data;
    let _: H2SettingId = SettingId::MaxFrameSize;
    let _: H2Setting = Setting { id: H2SettingId::MaxFrameSize, value: MIN_MAX_FRAME_SIZE };
    let _: H2Frame<'_> = Frame::Ping { ack: false, opaque_data: [0; 8] };
}

#[test]
fn hpack_indexing_modes_and_never_indexed_tracking() {
    assert_eq!(IndexingMode::default(), IndexingMode::Indexed);
    let (mut enc, mut dec, mut sc) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new());
    enc.set_use_huffman(false);

    let mut enc_one = |n: &[u8], v: &[u8], m: IndexingMode| {
        let mut b = Vec::new();
        enc.encode_header_with_mode(n, v, m, &mut b);
        b
    };
    let b_warm = enc_one(b"x-shared", b"v1", IndexingMode::Indexed);
    dec.decode_into(&b_warm, &mut sc, 4096).unwrap();
    assert_eq!((dec.dynamic_table().len(), sc.is_never_indexed(0)), (1, false));
    assert_eq!((enc_one(b"x-shared", b"v2", IndexingMode::WithoutIndexing)[0] & 0xF0, enc_one(b"x-custom-secret", b"tok", IndexingMode::NeverIndexed)[0] & 0xF0, enc.dynamic_table().len()), (0x00, 0x10, 1));

    let hdrs: &[(&[u8], &[u8], IndexingMode)] = &[
        (b":method", b"GET", IndexingMode::Indexed),
        (b":path", b"/secret", IndexingMode::WithoutIndexing),
        (b"authorization", b"Bearer abc", IndexingMode::NeverIndexed),
        (b"cookie", b"sid=123", IndexingMode::NeverIndexed),
        (b"x-trace", b"t1", IndexingMode::WithoutIndexing),
    ];
    let mut blk = Vec::new();
    enc.encode_headers_with_modes(hdrs, &mut blk);
    dec.decode_into(&blk, &mut sc, 4096).unwrap();
    let got: Vec<_> = sc.iter_with_never_indexed().map(|(n, v, ni)| (n.to_vec(), v.to_vec(), ni)).collect();
    let exp: Vec<_> = hdrs.iter().map(|&(n, v, m)| (n.to_vec(), v.to_vec(), m == IndexingMode::NeverIndexed)).collect();
    assert_eq!((dec.dynamic_table().len(), got, sc.is_never_indexed(99)), (1, exp, false));

    // >64 headers bitset spill and clear() reset.
    let mut big_blk = Vec::new();
    for i in 0..70usize {
        enc.encode_header_with_mode(b"x-k", format!("v{i}").as_bytes(), if matches!(i, 0 | 63 | 64 | 69) { IndexingMode::NeverIndexed } else { IndexingMode::WithoutIndexing }, &mut big_blk);
    }
    dec.decode_into(&big_blk, &mut sc, 65_536).unwrap();
    assert!(sc.len() == 70 && (0..70).all(|i| sc.is_never_indexed(i) == matches!(i, 0 | 63 | 64 | 69)));
    sc.clear();
    assert!(!sc.is_never_indexed(0) && !sc.is_never_indexed(64));
}

#[test]
fn stateful_outbound_framing_flow_control_and_controls() {
    let (mut client, mut server, mut c2s, mut s2c) =
        (H2Connection::new_client(H2Config::new().with_max_header_list_size(128_000)), H2Connection::new(H2Config::new().with_max_header_list_size(128_000)), Vec::new(), Vec::new());
    fn feed_all<'a>(conn: &mut H2Connection, wire: &'a [u8], mut f: impl FnMut(H2Event<'a>)) {
        let mut pos = 0;
        while pos < wire.len() {
            let (ev, n) = conn.feed_frame(&wire[pos..]).unwrap();
            pos += n;
            f(ev);
        }
    }

    // Preface + local settings + ACK + PING/PING ACK loopback.
    assert_eq!((client.write_client_preface(&mut c2s), server.write_client_preface(&mut s2c)), (Ok(24), Err(H2Error::ProtocolError)));
    client.send_local_settings(&mut c2s).unwrap();
    client.send_ping(*b"12345678", false, &mut c2s).unwrap();
    let pos = server.feed_preface(&c2s).unwrap();
    let mut srv_evs = Vec::new();
    feed_all(&mut server, &c2s[pos..], |ev| srv_evs.push(ev));
    assert_eq!(srv_evs, vec![H2Event::Settings { ack: false }, H2Event::Ping { ack: false, opaque_data: *b"12345678" }]);

    server.send_settings_ack(&mut s2c).unwrap();
    server.send_local_settings(&mut s2c).unwrap();
    server.send_ping(*b"12345678", true, &mut s2c).unwrap();
    let mut cli_evs = Vec::new();
    feed_all(&mut client, &s2c, |ev| cli_evs.push(ev));
    assert_eq!(cli_evs, vec![H2Event::Settings { ack: true }, H2Event::Settings { ack: false }, H2Event::Ping { ack: true, opaque_data: *b"12345678" }]);

    // Request with modes -> 100 + 103 informational -> 200 final -> chunked DATA -> trailers.
    c2s.clear();
    let sid = client
        .send_request_with_modes(
            &[
                (b":method", b"POST", IndexingMode::Indexed),
                (b":scheme", b"https", IndexingMode::Indexed),
                (b":authority", b"api.example.com", IndexingMode::Indexed),
                (b":path", b"/upload", IndexingMode::WithoutIndexing),
                (b"authorization", b"Bearer s3cr3t", IndexingMode::NeverIndexed),
            ],
            false,
            &mut c2s,
        )
        .unwrap();
    assert_eq!((sid, client.last_local_stream_id(), client.stream_state(sid)), (1, 1, StreamState::Open));
    client.send_data(sid, b"hello", true, &mut c2s).unwrap();
    assert_eq!((client.stream_state(sid), client.conn_send_window(), client.stream_send_window(sid)), (StreamState::HalfClosedLocal, 65_530, Some(65_530)));

    let (ev1, n1) = server.feed_frame(&c2s).unwrap();
    assert!(matches!(ev1, H2Event::RequestHeaders { stream_id: 1, end_stream: false, .. }) && server.header_scratch().is_never_indexed(4));
    let (ev2, n2) = server.feed_frame(&c2s[n1..]).unwrap();
    assert_eq!((ev2, n1 + n2, server.stream_state(1)), (H2Event::Data { stream_id: 1, data: b"hello", end_stream: true }, c2s.len(), StreamState::HalfClosedRemote));

    s2c.clear();
    server.send_informational_response(1, &[(b":status", b"100")], &mut s2c).unwrap();
    server.send_informational_response(1, &[(b":status", b"103"), (b"link", b"</style.css>; rel=preload")], &mut s2c).unwrap();
    server.send_response(1, &[(b":status", b"200"), (b"content-type", b"application/octet-stream")], false, &mut s2c).unwrap();
    server.send_data(1, &vec![b'z'; 20_000], false, &mut s2c).unwrap(); // splits into 2 DATA frames (> 16_384)
    server.send_trailers(1, &[(b"x-checksum", b"ok")], &mut s2c).unwrap();
    assert_eq!((server.stream_state(1), server.conn_send_window()), (StreamState::Closed, 65_535 - 20_000));

    let (mut got_body, mut info_codes, mut got_final, mut got_trailers) = (Vec::new(), Vec::new(), None, false);
    feed_all(&mut client, &s2c, |ev| match ev {
        H2Event::InformationalResponse { stream_id: 1, head } => info_codes.push(head.status),
        H2Event::Response { stream_id: 1, head, end_stream: false } => got_final = Some(head.status),
        H2Event::Data { stream_id: 1, data, end_stream: false } => got_body.extend_from_slice(data),
        H2Event::Trailers { stream_id: 1 } => got_trailers = true,
        other => panic!("unexpected client event: {other:?}"),
    });
    assert_eq!((info_codes, got_final, got_body.len(), got_trailers, client.stream_state(1)), (vec![100, 103], Some(200), 20_000, true, StreamState::Closed));

    // Automatic HEADERS -> CONTINUATION splitting when header block > remote_max_frame_size.
    c2s.clear();
    let bv = vec![b'~'; 4_000];
    let big_hdrs: &[(&[u8], &[u8])] =
        &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/big-hdrs"), (b"x-a", &bv), (b"x-b", &bv), (b"x-c", &bv), (b"x-d", &bv), (b"x-e", &bv), (b"x-f", &bv)];
    assert_eq!(client.send_request(big_hdrs, true, &mut c2s), Ok(3));
    let (f0, n0) = parse_frame(&c2s, MIN_MAX_FRAME_SIZE).unwrap();
    assert!(matches!(f0, Frame::Headers { stream_id: 3, end_stream: true, end_headers: false, .. }));
    assert!(matches!(parse_frame(&c2s[n0..], MIN_MAX_FRAME_SIZE).unwrap().0, Frame::Continuation { stream_id: 3, .. }));
    let mut saw_req = false;
    feed_all(&mut server, &c2s, |ev| {
        if let H2Event::RequestHeaders { stream_id: 3, head, end_stream: true } = ev {
            assert_eq!(head.header_count, 10);
            saw_req = true;
        }
    });
    assert!(saw_req);

    // Send window enforcement + WINDOW_UPDATE replenishment + RST_STREAM + GOAWAY.
    let (mut c2, mut s2, mut w1, mut w2) = (H2Connection::new_client(H2Config::new()), H2Connection::new(H2Config::new()), Vec::new(), Vec::new());
    let get_req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")];
    let st = c2.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/win")], false, &mut w1).unwrap();
    s2.feed_frame(&w1).unwrap();
    let big = vec![b'x'; 70_000];
    assert_eq!((c2.send_data(st, &big, false, &mut w1), c2.conn_send_window(), c2.stream_send_window(st)), (Err(H2Error::FlowControlError), 65_535, Some(65_535)));
    s2.send_window_update(0, 10_000, &mut w2).unwrap();
    s2.send_window_update(st, 10_000, &mut w2).unwrap();
    assert_eq!((s2.conn_recv_window(), s2.stream_recv_window(st)), (75_535, Some(75_535)));
    feed_all(&mut c2, &w2, |_| {});
    w1.clear();
    c2.send_data(st, &big, false, &mut w1).unwrap();
    assert_eq!((c2.conn_send_window(), c2.stream_send_window(st)), (5_535, Some(5_535)));

    w1.clear();
    assert_eq!(c2.send_rst_stream(99, ErrorCode::Cancel, &mut w1), Err(H2Error::ProtocolError));
    c2.send_rst_stream(st, ErrorCode::Cancel, &mut w1).unwrap();
    s2.feed_frame(&w1).unwrap();
    assert_eq!((c2.stream_state(st), s2.stream_state(st)), (StreamState::Closed, StreamState::Closed));

    w2.clear();
    s2.send_goaway(1, ErrorCode::NoError, b"draining", &mut w2).unwrap();
    assert_eq!((s2.local_goaway_last_stream_id(), s2.send_goaway(3, ErrorCode::NoError, b"", &mut w2)), (Some(1), Err(H2Error::ProtocolError)));
    assert_eq!(c2.feed_frame(&w2).unwrap().0, H2Event::GoAway { last_stream_id: 1, error_code: ErrorCode::NoError, debug_data: b"draining" });
    assert_eq!((c2.remote_goaway_last_stream_id(), c2.send_request(get_req, true, &mut w1)), (Some(1), Err(H2Error::RefusedStream)));
    assert_eq!(s2.feed_frame(&hdr_f(3, true, true, &encode_req(&mut HpackEncoder::default(), get_req))), Err(H2Error::RefusedStream));
}

#[test]
fn client_role_parity_informational_and_response_framing() {
    let (mut client, mut server, mut enc, mut out) = (H2Connection::with_role(H2Config::new(), H2Role::Client), H2Connection::new(H2Config::new()), HpackEncoder::default(), Vec::new());
    assert_eq!((client.role(), server.role()), (H2Role::Client, H2Role::Server));

    let req_blk = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")]);
    let (resp_ok, resp_100, resp_head_cl) = (encode_req(&mut enc, &[(b":status", b"200")]), encode_req(&mut enc, &[(b":status", b"100")]), encode_req(&mut enc, &[(b":status", b"200"), (b"content-length", b"100")]));
    let upg = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";

    // Stream ID parity & role guards.
    assert_eq!(
        (server.feed_frame(&hdr_f(2, true, true, &req_blk)), client.feed_frame(&hdr_f(2, true, true, &resp_ok)), client.feed_frame(&hdr_f(1, true, true, &resp_ok))),
        (Err(H2Error::InvalidStreamId), Err(H2Error::InvalidStreamId), Err(H2Error::InvalidStreamId))
    );
    assert_eq!(
        (
            server.send_request(&[(b":method", b"GET")], true, &mut out),
            client.send_response(1, &[(b":status", b"200")], true, &mut out),
            client.send_informational_response(1, &[(b":status", b"100")], &mut out),
            H2Connection::from_h2c_upgrade(H2Config::new().with_role(H2Role::Client), upg).unwrap_err()
        ),
        (Err(H2Error::ProtocolError), Err(H2Error::ProtocolError), Err(H2Error::ProtocolError), H2Error::ProtocolError)
    );

    // 1xx with END_STREAM rejected; DATA before final response rejected; HEAD with content-length + END_STREAM accepted.
    let s1 = client.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/a")], true, &mut out).unwrap();
    assert_eq!(
        (client.feed_frame(&hdr_f(s1, true, true, &resp_100)), client.stream_state(s1), client.feed_frame(&hdr_f(s1, true, true, &resp_ok))),
        (Err(H2Error::ProtocolError), StreamState::Closed, Err(H2Error::StreamClosed))
    );

    let s3 = client.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/b")], true, &mut out).unwrap();
    assert!(matches!(client.feed_frame(&hdr_f(s3, false, true, &resp_100)).unwrap().0, H2Event::InformationalResponse { stream_id: 3, .. }));
    assert_eq!(client.feed_frame(&data_f(s3, false, b"early")), Err(H2Error::ProtocolError));

    let s5 = client.send_request(&[(b":method", b"HEAD"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/c")], true, &mut out).unwrap();
    assert!(matches!(client.feed_frame(&hdr_f(s5, true, true, &resp_head_cl)).unwrap().0, H2Event::Response { stream_id: 5, head, end_stream: true } if head.status == 200 && head.content_length == Some(100)));
    assert_eq!(client.stream_state(s5), StreamState::Closed);

    server.feed_frame(&hdr_f(1, true, true, &req_blk)).unwrap();
    assert_eq!(server.send_informational_response(1, &[(b":status", b"200")], &mut out), Err(H2Error::InvalidPseudoHeader));
}

#[test]
fn rfc8441_extended_connect_settings_and_e2e() {
    assert_eq!((SettingId::from_u16(0x8), SettingId::EnableConnectProtocol.as_u16()), (SettingId::EnableConnectProtocol, 0x8));
    check_table! { |v: u32| (Setting { id: SettingId::EnableConnectProtocol, value: v }).validate();
        0 => Ok(()); 1 => Ok(()); 2 => Err(H2Error::ProtocolError); u32::MAX => Err(H2Error::ProtocolError);
    }
    assert_eq!(parse_frame(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 2], MIN_MAX_FRAME_SIZE), Err(H2Error::ProtocolError));

    // Table-driven standalone validate_h2_request Extended CONNECT checks.
    let (cfg_off, cfg_on) = (SecureConfig::new(), SecureConfig::new().with_allow_extended_connect(true));
    type Hdr<'a> = (&'a [u8], &'a [u8]);
    let ws_hdrs: &[Hdr<'_>] = &[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example.com"), (b":path", b"/chat")];
    let ws_sc = scratch_of(ws_hdrs);
    let head = validate_h2_request(&ws_sc, &cfg_on).unwrap();
    assert_eq!(
        (head.protocol(&ws_sc), head.scheme(&ws_sc), head.path(&ws_sc), head.authority(&ws_sc)),
        (Some(b"websocket".as_slice()), Some(b"https".as_slice()), Some(b"/chat".as_slice()), Some(b"ws.example.com".as_slice()))
    );
    check_table! { |(p, cfg): (&[Hdr<'_>], &SecureConfig)| validate_h2_request(&scratch_of(p), cfg).map(|_| ());
        (ws_hdrs, &cfg_off) => Err(H2Error::InvalidPseudoHeader);
        (&[(b":method", b"GET"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], &cfg_on) => Err(H2Error::InvalidPseudoHeader);
        (&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":authority", b"ex.com"), (b":path", b"/chat")], &cfg_on) => Err(H2Error::InvalidPseudoHeader);
        (&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ex.com")], &cfg_on) => Err(H2Error::InvalidPseudoHeader);
        (&[(b":method", b"CONNECT"), (b":protocol", b""), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], &cfg_on) => Err(H2Error::InvalidPseudoHeader);
        (&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/"), (b"content-length", b"4")], &cfg_on) => Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody));
    }

    // Settings negotiation + 1->0 rejection + client outbound guard + end-to-end roundtrip.
    let (mut srv, mut cli, mut wire) = (H2Connection::new(H2Config::new().with_enable_connect_protocol(true)), H2Connection::new_client(H2Config::new()), Vec::new());
    assert_eq!((srv.local_enable_connect_protocol(), srv.peer_enable_connect_protocol(), cli.local_enable_connect_protocol(), cli.peer_enable_connect_protocol()), (true, false, false, false));

    // Client rejects :protocol before peer advertises SETTINGS_ENABLE_CONNECT_PROTOCOL = 1.
    assert_eq!(cli.send_request(ws_hdrs, false, &mut wire), Err(H2Error::ProtocolError));
    assert_eq!(cli.send_request_with_modes(&[(b":method", b"CONNECT", IndexingMode::Indexed), (b":protocol", b"websocket", IndexingMode::WithoutIndexing)], false, &mut wire), Err(H2Error::ProtocolError));
    assert!(wire.is_empty());

    // Server with enable_connect_protocol = false rejects inbound Extended CONNECT; dynamic send_settings(1) enables it.
    let mut srv_off = H2Connection::new(H2Config::new());
    let ws_blk = encode_req(&mut HpackEncoder::default(), ws_hdrs);
    assert_eq!(srv_off.feed_frame(&hdr_f(1, false, true, &ws_blk)), Err(H2Error::InvalidPseudoHeader));
    srv_off.send_settings(&[Setting { id: SettingId::EnableConnectProtocol, value: 1 }], &mut wire).unwrap();
    assert!(matches!(srv_off.feed_frame(&hdr_f(3, false, true, &ws_blk)).unwrap().0, H2Event::RequestHeaders { stream_id: 3, head, .. } if head.protocol(srv_off.header_scratch()) == Some(b"websocket")));

    // Server advertises EnableConnectProtocol = 1 -> client enables outbound Extended CONNECT.
    wire.clear();
    srv.send_local_settings(&mut wire).unwrap();
    let (Frame::Settings { ack: false, payload }, _) = parse_frame(&wire, MIN_MAX_FRAME_SIZE).unwrap() else { unreachable!() };
    assert!(SettingsIter::new(payload).map(Result::unwrap).any(|s| s == Setting { id: SettingId::EnableConnectProtocol, value: 1 }));
    cli.feed_frame(&wire).unwrap();
    assert!(cli.peer_enable_connect_protocol());

    // RFC 8441 §3: disabling (1 -> 0) after enabling is a PROTOCOL_ERROR both inbound and outbound.
    let mut disable_wire = Vec::new();
    encode_settings(&[Setting { id: SettingId::EnableConnectProtocol, value: 0 }], &mut disable_wire).unwrap();
    assert_eq!((cli.feed_frame(&disable_wire), srv.send_settings(&[Setting { id: SettingId::EnableConnectProtocol, value: 0 }], &mut wire)), (Err(H2Error::ProtocolError), Err(H2Error::ProtocolError)));
    let mut w = Vec::new();
    cli.send_settings(&[Setting { id: SettingId::EnableConnectProtocol, value: 0 }], &mut w).unwrap();
    assert!(!cli.local_enable_connect_protocol());
    cli.send_settings(&[Setting { id: SettingId::EnableConnectProtocol, value: 1 }], &mut w).unwrap();
    assert!(cli.local_enable_connect_protocol());

    // Client still rejects malformed :protocol (non-CONNECT or empty) even when peer enabled it.
    wire.clear();
    assert_eq!(cli.send_request(&[(b":method", b"GET"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], false, &mut wire), Err(H2Error::InvalidPseudoHeader));
    assert_eq!(cli.send_request(&[(b":method", b"CONNECT"), (b":protocol", b""), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], false, &mut wire), Err(H2Error::InvalidPseudoHeader));

    // Full client <-> server Extended CONNECT + 200 + bidirectional DATA tunnel roundtrip.
    let sid = cli.send_request(ws_hdrs, false, &mut wire).unwrap();
    cli.send_data(sid, b"ping-ws", true, &mut wire).unwrap();
    let (ev_req, n1) = srv.feed_frame(&wire).unwrap();
    assert!(matches!(ev_req, H2Event::RequestHeaders { stream_id: 1, head, end_stream: false } if head.protocol(srv.header_scratch()) == Some(b"websocket")));
    assert_eq!(srv.feed_frame(&wire[n1..]).unwrap().0, H2Event::Data { stream_id: 1, data: b"ping-ws", end_stream: true });

    let mut resp_wire = Vec::new();
    srv.send_response(1, &[(b":status", b"200")], false, &mut resp_wire).unwrap();
    srv.send_data(1, b"pong-ws", true, &mut resp_wire).unwrap();
    let (ev_resp, rn1) = cli.feed_frame(&resp_wire).unwrap();
    assert!(matches!(ev_resp, H2Event::Response { stream_id: 1, head, end_stream: false } if head.status == 200));
    assert_eq!((cli.feed_frame(&resp_wire[rn1..]).unwrap().0, cli.stream_state(1), srv.stream_state(1)), (H2Event::Data { stream_id: 1, data: b"pong-ws", end_stream: true }, StreamState::Closed, StreamState::Closed));
}

#[test]
fn hpack_zero_cap_outbound_sync_and_static_mask_soundness() {
    // HpackEncoder::new(0) emits WithoutIndexing (0x00) instead of IncrementalIndexing (0x40) and no size updates.
    let (mut enc0, mut blk) = (HpackEncoder::new(0), Vec::new());
    enc0.set_max_table_size(0);
    enc0.encode_into(&[(b":method", b"GET"), (b":path", b"/a"), (b"content-type", b"text/plain"), (b"x-custom", b"v")], &mut blk);
    assert_eq!((blk[0], blk[1] & 0xF0), (0x82, 0x00));
    let (mut dec, mut sc) = (HpackDecoder::default(), HeaderBlockScratch::new());
    dec.decode_into(&blk, &mut sc, 4096).unwrap();
    assert_eq!((dec.dynamic_table().len(), sc.len()), (0, 4));

    // Peer SETTINGS_HEADER_TABLE_SIZE clamped to local cap (prevents peer-driven memory DoS) & lazy encoder syncs size update.
    let (mut cli, mut srv, mut wire) = (H2Connection::new_client(H2Config::new().with_header_table_size(1024)), H2Connection::new(H2Config::new().with_header_table_size(1024)), Vec::new());
    encode_settings(&[Setting { id: SettingId::HeaderTableSize, value: u32::MAX }], &mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();
    assert_eq!(cli.remote_header_table_size(), 1024);

    wire.clear();
    encode_settings(&[Setting { id: SettingId::HeaderTableSize, value: 256 }], &mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();
    assert_eq!(cli.remote_header_table_size(), 256);
    wire.clear();
    cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/sync"), (b"x-dyn", b"val")], true, &mut wire).unwrap();
    let (Frame::Headers { header_block, .. }, _) = parse_frame(&wire, MIN_MAX_FRAME_SIZE).unwrap() else { unreachable!() };
    assert_eq!(header_block[0] & 0xE0, 0x20);
    srv.feed_frame(&wire).unwrap();

    // Static-table validation mask soundness: index 57 (transfer-encoding), misordered pseudo, and trailer host/cl still rejected.
    let cfg = SecureConfig::new();
    let mut dec_s = HpackDecoder::default();
    let mut sc_s = HeaderBlockScratch::new();
    // Static indexed transfer-encoding (0x80 + 57 = 0xB9) and literal-name transfer-encoding (0x0F, 57-15=42, 0x01, b'x').
    dec_s.decode_into(&[0x82, 0x87, 0x84, 0xB9], &mut sc_s, 4096).unwrap();
    assert_eq!(validate_h2_request(&sc_s, &cfg), Err(H2Error::ForbiddenHeader));
    dec_s.decode_into(&[0x82, 0x87, 0x84, 0x0F, 42, 0x01, b'x'], &mut sc_s, 4096).unwrap();
    assert_eq!(validate_h2_request(&sc_s, &cfg), Err(H2Error::ForbiddenHeader));
    // Pseudo-header (:method = 0x82) after static regular header (accept-encoding = 0x90).
    dec_s.decode_into(&[0x82, 0x87, 0x84, 0x90, 0x82], &mut sc_s, 4096).unwrap();
    assert_eq!(validate_h2_request(&sc_s, &cfg), Err(H2Error::InvalidPseudoHeader));
    // Static host (38 -> 0xA6) and content-length (28 -> 0x9C) in trailers.
    for b in [0xA6u8, 0x9C] {
        dec_s.decode_into(&[b], &mut sc_s, 4096).unwrap();
        assert_eq!(validate_h2_trailers(&sc_s, &cfg), Err(H2Error::ForbiddenHeader));
    }
    // Valid static regular headers pass cleanly.
    dec_s.decode_into(&[0x82, 0x87, 0x84, 0x90], &mut sc_s, 4096).unwrap();
    assert_eq!(validate_h2_request(&sc_s, &cfg).unwrap().header_count, 4);
}

#[test]
fn settings_ack_recv_window_partial_data_and_conformance() {
    // SETTINGS ACK lifecycle + unsolicited ACK rejection + configurable initial_connection_window_size.
    let (mut cli, mut srv, mut c2s, mut s2c) =
        (H2Connection::new_client(H2Config::new().with_initial_connection_window_size(262_144)), H2Connection::new(H2Config::new().with_initial_connection_window_size(131_072)), Vec::new(), Vec::new());
    assert_eq!((cli.conn_recv_window(), srv.conn_recv_window(), cli.pending_settings_acks()), (262_144, 131_072, 0));
    assert_eq!(cli.feed_frame(&enc_f(&Frame::Settings { ack: true, payload: &[] })), Err(H2Error::ProtocolError));
    assert_eq!(H2Connection::new(H2Config::new().with_initial_connection_window_size(100)).conn_recv_window(), 65_535);

    cli.send_local_settings(&mut c2s).unwrap();
    assert_eq!(cli.pending_settings_acks(), 1);
    let (ev1, n1) = srv.feed_frame(&c2s).unwrap();
    let (ev2, n2) = srv.feed_frame(&c2s[n1..]).unwrap();
    assert_eq!((ev1, ev2, n1 + n2, srv.conn_send_window()), (H2Event::Settings { ack: false }, H2Event::WindowUpdate { stream_id: 0, increment: 262_144 - 65_535 }, c2s.len(), 262_144));

    srv.send_settings_ack(&mut s2c).unwrap();
    cli.feed_frame(&s2c).unwrap();
    assert_eq!(cli.pending_settings_acks(), 0);
    assert_eq!(cli.feed_frame(&s2c), Err(H2Error::ProtocolError));

    // Client rejects server SETTINGS_ENABLE_PUSH = 1; server rejects outbound EnablePush = 1.
    let mut push_w = Vec::new();
    encode_settings(&[Setting { id: SettingId::EnablePush, value: 1 }], &mut push_w).unwrap();
    assert_eq!((cli.feed_frame(&push_w), srv.send_settings(&[Setting { id: SettingId::EnablePush, value: 1 }], &mut s2c)), (Err(H2Error::ProtocolError), Err(H2Error::ProtocolError)));

    // Partial send_data_partial + available_send_window + release_capacity.
    c2s.clear();
    let sid = cli.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/stream")], false, &mut c2s).unwrap();
    srv.feed_frame(&c2s).unwrap();
    let big = vec![b'a'; 70_000];
    c2s.clear();
    assert_eq!(cli.available_send_window(sid), Some(65_535));
    let (sent1, _) = cli.send_data_partial(sid, &big, true, &mut c2s).unwrap();
    assert_eq!((sent1, cli.available_send_window(sid), cli.stream_state(sid)), (65_535, Some(0), StreamState::Open));
    assert_eq!(cli.send_data_partial(sid, &big[sent1..], true, &mut c2s), Ok((0, 0)));
    let (mut pos, mut got) = (0usize, 0usize);
    while pos < c2s.len() {
        let (ev, n) = srv.feed_frame(&c2s[pos..]).unwrap();
        pos += n;
        if let H2Event::Data { data, end_stream, .. } = ev {
            assert!(!end_stream);
            got += data.len();
        }
    }
    assert_eq!(got, 65_535);
    s2c.clear();
    srv.release_capacity(sid, 65_535, &mut s2c).unwrap();
    pos = 0;
    while pos < s2c.len() {
        let (_, n) = cli.feed_frame(&s2c[pos..]).unwrap();
        pos += n;
    }
    c2s.clear();
    let (sent2, _) = cli.send_data_partial(sid, &big[sent1..], true, &mut c2s).unwrap();
    assert_eq!((sent2, cli.stream_state(sid)), (4_465, StreamState::HalfClosedLocal));
    let (ev_end, _) = srv.feed_frame(&c2s).unwrap();
    assert!(matches!(ev_end, H2Event::Data { stream_id: 1, end_stream: true, data } if data.len() == 4_465));
    // release_capacity on HalfClosedRemote emits only connection WINDOW_UPDATE (13 bytes).
    s2c.clear();
    assert_eq!(srv.release_capacity(sid, 4_465, &mut s2c), Ok(13));

    // Closed-stream DATA must still deduct conn_recv_window and enforce connection flow-control overflow.
    let before = srv.conn_recv_window();
    assert_eq!(srv.feed_frame(&data_f(sid, false, b"late-bytes")), Err(H2Error::StreamClosed));
    assert_eq!(srv.conn_recv_window(), before - 10);
    let mut tiny = H2Connection::new(H2Config::new());
    let blk = encode_req(&mut HpackEncoder::default(), &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")]);
    tiny.feed_frame(&hdr_f(1, true, true, &blk)).unwrap();
    for _ in 0..3 {
        assert_eq!(tiny.feed_frame(&data_f(1, false, &vec![0u8; 16_384])), Err(H2Error::StreamClosed));
    }
    assert_eq!(tiny.feed_frame(&data_f(1, false, &vec![0u8; 16_383])), Err(H2Error::StreamClosed));
    assert_eq!(tiny.conn_recv_window(), 0);
    assert_eq!(tiny.feed_frame(&data_f(1, false, b"overflow")), Err(H2Error::FlowControlError));

    // Refused stream keeps HPACK decoder synchronized + >32 concurrent streams overflow path.
    let mut lim = H2Connection::new(H2Config::new().with_max_concurrent_streams(1));
    let mut enc = HpackEncoder::default();
    let b1 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/1"), (b"x-sync", b"one")]);
    let b2 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/2"), (b"x-sync", b"two")]);
    let b3 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/2"), (b"x-sync", b"two")]);
    lim.feed_frame(&hdr_f(1, false, true, &b1)).unwrap();
    assert_eq!(lim.feed_frame(&hdr_f(3, true, true, &b2)), Err(H2Error::MaxConcurrentStreamsExceeded));
    lim.feed_frame(&enc_f(&Frame::RstStream { stream_id: 1, error_code: ErrorCode::Cancel })).unwrap();
    assert!(matches!(lim.feed_frame(&hdr_f(5, true, true, &b3)).unwrap().0, H2Event::RequestHeaders { stream_id: 5, .. }));

    let mut many = H2Connection::new(H2Config::new().with_max_concurrent_streams(64));
    for i in 0..40u32 {
        many.feed_frame(&hdr_f(i * 2 + 1, false, true, &blk)).unwrap();
    }
    assert_eq!(many.active_stream_count(), 40);
    let mut sw = Vec::new();
    encode_settings(&[Setting { id: SettingId::InitialWindowSize, value: 32_768 }], &mut sw).unwrap();
    many.feed_frame(&sw).unwrap();
    assert_eq!(many.stream_send_window(79), Some(32_768));
}

#[test]
fn rfc9218_priority_update_and_setting() {
    assert_eq!((FrameType::from_u8(0x10), FrameType::from_u8(0x11), SettingId::from_u16(0x9)), (FrameType::PriorityUpdate, FrameType::PriorityUpdatePush, SettingId::NoRfc7540Priorities));
    check_table! { |v: u32| (Setting { id: SettingId::NoRfc7540Priorities, value: v }).validate();
        0 => Ok(()); 1 => Ok(()); 2 => Err(H2Error::ProtocolError);
    }
    check_frames! {
        Frame::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=1, i" };
        Frame::PriorityUpdate { push: true, prioritized_element_id: 2, priority_field_value: b"" };
    }
    check_table! { |r| parse_frame(r, MIN_MAX_FRAME_SIZE);
        &[0, 0, 4, 0x10, 0, 0, 0, 0, 1, 0, 0, 0, 1] => Err(H2Error::InvalidStreamId);
        &[0, 0, 3, 0x10, 0, 0, 0, 0, 0, 0, 0, 1] => Err(H2Error::FrameSizeError);
        &[0, 0, 4, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0] => Err(H2Error::InvalidStreamId);
    }
    let (mut cli, mut srv, mut wire) = (H2Connection::new_client(H2Config::new()), H2Connection::new(H2Config::new().with_max_control_frames(2)), Vec::new());
    cli.send_priority_update(1, b"u=0, i", &mut wire).unwrap();
    assert_eq!(srv.feed_frame(&wire).unwrap().0, H2Event::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=0, i" });
    srv.feed_frame(&wire).unwrap();
    assert_eq!(srv.feed_frame(&wire), Err(H2Error::ControlFrameLimitExceeded));
}

#[test]
fn wave12b3_bytesink_slicesink_and_rollback() {
    let mut buf = [0u8; 64];
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!(write_client_preface(&mut sink), Ok(CLIENT_PREFACE.len()));
    assert_eq!(sink.into_written(), CLIENT_PREFACE);

    // Overflow rollback leaves written prefix intact.
    let mut small = [0u8; 10];
    let mut small_sink = SliceSink::new(&mut small);
    assert_eq!(write_client_preface(&mut small_sink), Err(H2Error::BufferTooSmall));
    assert_eq!(small_sink.into_written().len(), 0);

    // Zero-alloc control frame encoding + rollback on short SliceSink.
    let mut srv = H2Connection::new(H2Config::new());
    let mut exact = [0u8; 17];
    let mut s = SliceSink::new(&mut exact);
    assert_eq!(srv.send_ping(*b"12345678", false, &mut s), Ok(17));
    assert_eq!(s.into_written().len(), 17);

    let mut short = [0u8; 16];
    let mut s_short = SliceSink::new(&mut short);
    assert_eq!(srv.send_ping(*b"12345678", false, &mut s_short), Err(H2Error::BufferTooSmall));
    assert_eq!(s_short.into_written().len(), 0);

    // FrameHeader::encode_into and encode_settings into SliceSink.
    let mut set_buf = [0u8; 21];
    let mut set_sink = SliceSink::new(&mut set_buf);
    let settings = [Setting { id: SettingId::MaxConcurrentStreams, value: 64 }, Setting { id: SettingId::MaxFrameSize, value: 16_384 }];
    assert_eq!(encode_settings(&settings, &mut set_sink), Ok(21));
    assert_eq!(set_sink.into_written().len(), 21);

    let mut set_short = [0u8; 20];
    let mut set_short_sink = SliceSink::new(&mut set_short);
    assert_eq!(encode_settings(&settings, &mut set_short_sink), Err(H2Error::BufferTooSmall));
    assert_eq!(set_short_sink.into_written().len(), 0);
}

#[test]
fn wave12b3_local_settings_ack_sync() {
    let mut srv = H2Connection::new(H2Config::new().with_max_frame_size(32_768));
    let mut out = Vec::new();
    // Open stream 1 so InitialWindowSize change on ACK is observed.
    let blk = encode_req(&mut HpackEncoder::default(), &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")]);
    srv.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    assert_eq!(srv.stream_recv_window(1), Some(65_535));

    // Send local SETTINGS reducing MaxFrameSize to 16384 and InitialWindowSize to 32768.
    srv.send_settings(&[Setting { id: SettingId::MaxFrameSize, value: 16_384 }, Setting { id: SettingId::InitialWindowSize, value: 32_768 }], &mut out).unwrap();
    assert_eq!(srv.pending_settings_acks(), 1);
    // Before peer ACK, old local limits (32768 max frame size, 65535 stream recv window) remain active.
    assert_eq!(srv.stream_recv_window(1), Some(65_535));
    let big_data = data_f(1, false, &vec![b'x'; 20_000]);
    assert!(matches!(srv.feed_frame(&big_data), Ok((H2Event::Data { stream_id: 1, .. }, _))));
    assert_eq!(srv.stream_recv_window(1), Some(65_535 - 20_000));

    // Peer ACKs our SETTINGS -> new limits take effect atomically!
    srv.feed_frame(&enc_f(&Frame::Settings { ack: true, payload: &[] })).unwrap();
    assert_eq!(srv.pending_settings_acks(), 0);
    // Delta = 32768 - 65535 = -32767 applied to active stream recv_window (45535 - 32767 = 12768).
    assert_eq!(srv.stream_recv_window(1), Some(12_768));
    // Now a 20000-byte frame exceeds our ACKed local MaxFrameSize (16384).
    assert_eq!(srv.feed_frame(&big_data), Err(H2Error::FrameSizeError));
}

#[test]
fn wave12b3_padded_data_flow_control_and_release_capacity() {
    let mut srv = H2Connection::new(H2Config::new());
    let blk = encode_req(&mut HpackEncoder::default(), &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/pad")]);
    srv.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();

    // Build padded DATA frame: 100 payload bytes + 50 padding bytes => 1 + 100 + 50 = 151 flow-controlled bytes.
    let mut padded_wire = Vec::new();
    encode_frame(&Frame::Data { stream_id: 1, data: &[b'p'; 100], end_stream: false, pad_len: 50 }, &mut padded_wire).unwrap();
    let (ev, _) = srv.feed_frame(&padded_wire).unwrap();
    assert!(matches!(ev, H2Event::Data { stream_id: 1, data, end_stream: false } if data.len() == 100));
    assert_eq!(srv.last_data_flow_len(), 151);
    assert_eq!(srv.conn_recv_window(), 65_535 - 151);
    assert_eq!(srv.stream_recv_window(1), Some(65_535 - 151));

    // Releasing data.len() (100) automatically folds in the 51 pending padding bytes so BOTH windows return to 65535 (no leak!).
    let mut wu = Vec::new();
    srv.release_capacity(1, 100, &mut wu).unwrap();
    assert_eq!(srv.conn_recv_window(), 65_535);
    assert_eq!(srv.stream_recv_window(1), Some(65_535));

    // Also test 0-byte payload + 20 bytes padding => 21 flow-controlled bytes; release_capacity(1, 0, ...) replenishes all 21 bytes.
    let mut zero_pad = Vec::new();
    encode_frame(&Frame::Data { stream_id: 1, data: b"", end_stream: false, pad_len: 20 }, &mut zero_pad).unwrap();
    let (ev2, _) = srv.feed_frame(&zero_pad).unwrap();
    assert!(matches!(ev2, H2Event::Data { stream_id: 1, data, end_stream: false } if data.is_empty()));
    assert_eq!(srv.last_data_flow_len(), 21);
    assert_eq!(srv.conn_recv_window(), 65_535 - 21);
    assert_eq!(srv.stream_recv_window(1), Some(65_535 - 21));
    wu.clear();
    srv.release_capacity(1, 0, &mut wu).unwrap();
    assert_eq!(srv.conn_recv_window(), 65_535);
    assert_eq!(srv.stream_recv_window(1), Some(65_535));
}

#[test]
fn wave12b3_refused_stream_continuation_hpack_sync() {
    let mut srv = H2Connection::new(H2Config::new().with_max_concurrent_streams(1));
    let mut enc = HpackEncoder::default();
    let b1 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/1")]);
    // Stream 3 will be refused (max_concurrent_streams=1), split across HEADERS + CONTINUATION, inserting x-custom: synced.
    let b2 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/2"), (b"x-custom", b"synced")]);
    // Stream 5 references the dynamic table entry inserted by stream 3!
    let b3 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/2"), (b"x-custom", b"synced")]);

    srv.feed_frame(&hdr_f(1, false, true, &b1)).unwrap();
    let split = b2.len() / 2;
    let h3 = hdr_f(3, true, false, &b2[..split]);
    let c3 = enc_f(&Frame::Continuation { stream_id: 3, end_headers: true, header_block: &b2[split..] });
    // HEADERS without END_HEADERS buffers continuation instead of aborting early.
    assert_eq!(srv.feed_frame(&h3).unwrap().0, H2Event::ContinuationPending { stream_id: 3 });
    // CONTINUATION with END_HEADERS decodes the full HPACK block, updates dynamic table, then returns MaxConcurrentStreamsExceeded.
    assert_eq!(srv.feed_frame(&c3), Err(H2Error::MaxConcurrentStreamsExceeded));
    // Close stream 1, then send stream 5 -> decodes cleanly with x-custom: synced!
    srv.feed_frame(&enc_f(&Frame::RstStream { stream_id: 1, error_code: ErrorCode::Cancel })).unwrap();
    let h5 = hdr_f(5, true, true, &b3);
    let (ev, _) = srv.feed_frame(&h5).unwrap();
    assert!(matches!(ev, H2Event::RequestHeaders { stream_id: 5, .. }));
    assert_eq!(srv.header_scratch().iter().find(|(k, _)| *k == b"x-custom"), Some((b"x-custom".as_slice(), b"synced".as_slice())));
}

#[test]
fn wave12b3_error_scope_graceful_goaway_and_monotonicity() {
    assert_eq!(H2Error::RefusedStream.scope(), ErrorScope::Stream);
    assert!(H2Error::StreamClosed.is_stream_error());
    assert!(H2Error::MaxConcurrentStreamsExceeded.is_stream_error());
    assert!(H2Error::HeaderSecurity(SecureError::DuplicateContentLength).is_stream_error());
    assert_eq!(H2Error::ProtocolError.scope(), ErrorScope::Connection);
    assert!(!H2Error::CompressionError.is_stream_error());
    assert!(!H2Error::FlowControlError.is_stream_error());

    // Two-phase graceful GOAWAY draining.
    let mut srv = H2Connection::new(H2Config::new());
    let blk = encode_req(&mut HpackEncoder::default(), &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")]);
    srv.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    let mut out = Vec::new();
    srv.begin_graceful_shutdown(*b"drain123", &mut out).unwrap();
    let (f1, n1) = parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap();
    let (f_ping, _) = parse_frame(&out[n1..], MIN_MAX_FRAME_SIZE).unwrap();
    assert_eq!(f1, Frame::GoAway { last_stream_id: 0x7FFF_FFFF, error_code: ErrorCode::NoError, debug_data: &[] });
    assert_eq!(f_ping, Frame::Ping { ack: false, opaque_data: *b"drain123" });
    assert!(!srv.is_drained());
    // Phase 1 still accepts in-flight new stream 3.
    srv.feed_frame(&hdr_f(3, true, true, &blk)).unwrap();
    out.clear();
    srv.finish_graceful_shutdown(&mut out).unwrap();
    let (f2, _) = parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap();
    assert_eq!(f2, Frame::GoAway { last_stream_id: 3, error_code: ErrorCode::NoError, debug_data: &[] });
    // Phase 2 refuses higher stream 5.
    assert_eq!(srv.feed_frame(&hdr_f(5, true, true, &blk)), Err(H2Error::RefusedStream));
    // Close active streams 1 and 3 -> is_drained() becomes true.
    srv.feed_frame(&enc_f(&Frame::RstStream { stream_id: 1, error_code: ErrorCode::Cancel })).unwrap();
    srv.feed_frame(&enc_f(&Frame::RstStream { stream_id: 3, error_code: ErrorCode::Cancel })).unwrap();
    assert!(srv.is_drained());

    // Peer GOAWAY monotonicity + flood guard.
    let mut cli = H2Connection::new_client(H2Config::new().with_max_control_frames(3));
    cli.feed_frame(&enc_f(&Frame::GoAway { last_stream_id: 5, error_code: ErrorCode::NoError, debug_data: &[] })).unwrap();
    // Increasing last_stream_id is a PROTOCOL_ERROR (also counts toward control frame budget).
    assert_eq!(cli.feed_frame(&enc_f(&Frame::GoAway { last_stream_id: 7, error_code: ErrorCode::NoError, debug_data: &[] })), Err(H2Error::ProtocolError));
    // Decreasing/equal succeeds up to control frame limit (3rd frame), then 4th trips ControlFrameLimitExceeded.
    cli.feed_frame(&enc_f(&Frame::GoAway { last_stream_id: 3, error_code: ErrorCode::NoError, debug_data: &[] })).unwrap();
    assert_eq!(cli.feed_frame(&enc_f(&Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::NoError, debug_data: &[] })), Err(H2Error::ControlFrameLimitExceeded));
}

#[test]
fn wave12b3_flood_guards_1xx_and_h2c_settings() {
    // 1xx informational response flood guard.
    let (mut cli, mut srv, mut c2s, mut s2c) = (H2Connection::new_client(H2Config::new().with_max_informational_responses(2)), H2Connection::new(H2Config::new()), Vec::new(), Vec::new());
    let sid = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], true, &mut c2s).unwrap();
    srv.feed_frame(&c2s).unwrap();
    for _ in 0..2 {
        s2c.clear();
        srv.send_informational_response(sid, &[(b":status", b"103"), (b"link", b"</a.css>; rel=preload")], &mut s2c).unwrap();
        assert!(matches!(cli.feed_frame(&s2c), Ok((H2Event::InformationalResponse { stream_id: 1, .. }, _))));
    }
    s2c.clear();
    srv.send_informational_response(sid, &[(b":status", b"103"), (b"link", b"</b.css>; rel=preload")], &mut s2c).unwrap();
    assert_eq!(cli.feed_frame(&s2c), Err(H2Error::ControlFrameLimitExceeded));

    // h2c HTTP2-Settings flood cap (>384 decoded bytes rejected).
    let b64 = String::from_utf8(b64url_encode_no_pad(&vec![0u8; 390])).unwrap(); // 65 settings * 6 bytes = 390 > 384
    let req = format!("GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: {b64}\r\n\r\n");
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), req.as_bytes()).err(), Some(H2Error::ControlFrameLimitExceeded));
}

#[test]
fn wave12b3_rfc9218_priority_and_stream_table_stress() {
    // StreamPriority::parse conformance (RFC 9218 §4 ignores invalid/unknown values).
    assert_eq!(StreamPriority::parse(b""), StreamPriority::default());
    assert_eq!(StreamPriority::parse(b"u=0, i"), StreamPriority { urgency: 0, incremental: true });
    assert_eq!(StreamPriority::parse(b"u=7, i=?0, x=ignored"), StreamPriority { urgency: 7, incremental: false });
    assert_eq!(StreamPriority::parse(b"u=8"), StreamPriority::default());
    assert_eq!(StreamPriority::parse(b"u=-1"), StreamPriority::default());

    // SETTINGS_NO_RFC7540_PRIORITIES negotiation + immutability + client rejection of PRIORITY_UPDATE.
    let mut srv = H2Connection::new(H2Config::new().with_no_rfc7540_priorities(true));
    let mut cli = H2Connection::new_client(H2Config::new().with_no_rfc7540_priorities(true));
    assert!(srv.local_no_rfc7540_priorities());
    assert!(!srv.peer_no_rfc7540_priorities());
    let mut s = Vec::new();
    encode_settings(&[Setting { id: SettingId::NoRfc7540Priorities, value: 1 }], &mut s).unwrap();
    srv.feed_frame(&s).unwrap();
    assert!(srv.peer_no_rfc7540_priorities());
    // Changing NO_RFC7540_PRIORITIES value after initial receipt is a PROTOCOL_ERROR (RFC 9218 §5.1).
    let mut s_change = Vec::new();
    encode_settings(&[Setting { id: SettingId::NoRfc7540Priorities, value: 0 }], &mut s_change).unwrap();
    assert_eq!(srv.feed_frame(&s_change), Err(H2Error::ProtocolError));
    // Client rejects inbound PRIORITY_UPDATE.
    let mut pu = Vec::new();
    encode_frame(&Frame::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=1" }, &mut pu).unwrap();
    assert_eq!(cli.feed_frame(&pu), Err(H2Error::ProtocolError));
    // Parity validation: even ID on 0x10 and odd ID on 0x11 rejected; odd promised_stream_id on PUSH_PROMISE rejected.
    assert_eq!(parse_frame(&[0, 0, 4, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 2], MIN_MAX_FRAME_SIZE), Err(H2Error::InvalidStreamId));
    assert_eq!(parse_frame(&[0, 0, 4, 0x11, 0, 0, 0, 0, 0, 0, 0, 0, 3], MIN_MAX_FRAME_SIZE), Err(H2Error::InvalidStreamId));
    assert_eq!(parse_frame(&[0, 0, 4, 0x05, 0x04, 0, 0, 0, 1, 0, 0, 0, 3], MIN_MAX_FRAME_SIZE), Err(H2Error::InvalidStreamId));

    // O(1) StreamTable stress test: 128 concurrent streams -> close half -> open 128 more -> verify windows.
    let mut st = H2Connection::new(H2Config::new().with_max_concurrent_streams(256));
    let blk = encode_req(&mut HpackEncoder::default(), &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/s")]);
    for i in 0..128u32 {
        st.feed_frame(&hdr_f(i * 2 + 1, false, true, &blk)).unwrap();
    }
    assert_eq!(st.active_stream_count(), 128);
    for i in (0..128u32).step_by(2) {
        st.feed_frame(&enc_f(&Frame::RstStream { stream_id: i * 2 + 1, error_code: ErrorCode::Cancel })).unwrap();
    }
    assert_eq!(st.active_stream_count(), 64);
    for i in 128..256u32 {
        st.feed_frame(&hdr_f(i * 2 + 1, false, true, &blk)).unwrap();
    }
    assert_eq!(st.active_stream_count(), 192);
    assert_eq!(st.stream_state(1), StreamState::Closed);
    assert_eq!(st.stream_state(3), StreamState::Open);
    assert_eq!(st.stream_send_window(511), Some(65_535));
}

#[test]
fn frame_decode_fast_and_slow_path_edge_cases() {
    let mk_settings = |flags: u8, sid: u32, pairs: &[(u16, u32)]| {
        let len = (pairs.len() * 6) as u32;
        let mut out = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, 0x4, flags];
        out.extend_from_slice(&sid.to_be_bytes());
        for &(id, val) in pairs {
            out.extend_from_slice(&id.to_be_bytes());
            out.extend_from_slice(&val.to_be_bytes());
        }
        out
    };
    // 0/1/2/3-entry SETTINGS valid cases (including reserved MSB on stream_id=0 and unknown IDs).
    for (flags, sid, pairs) in [
        (0, 0, &[][..]),
        (FrameFlags::ACK, 0x8000_0000, &[][..]),
        (0, 0, &[(0x2, 0)][..]),
        (0, 0, &[(0x2, 1)][..]),
        (0, 0, &[(0x4, MAX_WINDOW_SIZE)][..]),
        (0, 0, &[(0x5, MIN_MAX_FRAME_SIZE)][..]),
        (0, 0, &[(0x5, MAX_MAX_FRAME_SIZE)][..]),
        (0, 0, &[(0x8, 1), (0x9, 1)][..]),
        (0, 0, &[(0x0, u32::MAX), (0xFFFF, u32::MAX)][..]),
        (0, 0, &[(0x1, 4096), (0x3, 128), (0x5, 32_768)][..]),
    ] {
        let w = mk_settings(flags, sid, pairs);
        assert_eq!(parse_frame(&w, MIN_MAX_FRAME_SIZE), Ok((Frame::Settings { ack: (flags & FrameFlags::ACK) != 0, payload: &w[9..] }, w.len())));
    }
    // 1/2/3-entry SETTINGS error cases (exact RFC 9113 error codes preserved across fast/slow paths).
    for (flags, sid, pairs, err) in [
        (FrameFlags::ACK, 0, &[(0x3, 100)][..], H2Error::FrameSizeError),
        (FrameFlags::ACK, 0, &[(0x3, 100), (0x4, 65_535)][..], H2Error::FrameSizeError),
        (0, 1, &[][..], H2Error::InvalidStreamId),
        (0, 0, &[(0x2, 2)][..], H2Error::ProtocolError),
        (0, 0, &[(0x4, 0x8000_0000)][..], H2Error::FlowControlError),
        (0, 0, &[(0x5, MIN_MAX_FRAME_SIZE - 1)][..], H2Error::ProtocolError),
        (0, 0, &[(0x5, MAX_MAX_FRAME_SIZE + 1)][..], H2Error::ProtocolError),
        (0, 0, &[(0x8, 2)][..], H2Error::ProtocolError),
        (0, 0, &[(0x9, 2)][..], H2Error::ProtocolError),
        (0, 0, &[(0x3, 128), (0x4, 0x8000_0000)][..], H2Error::FlowControlError),
        (0, 0, &[(0x5, 16_383), (0x3, 128)][..], H2Error::ProtocolError),
    ] {
        let w = mk_settings(flags, sid, pairs);
        assert_eq!(parse_frame(&w, MIN_MAX_FRAME_SIZE), Err(err));
    }
    // WINDOW_UPDATE reserved MSB ignored; zero after mask is WindowOverflow; bad length is FrameSizeError.
    assert_eq!(parse_frame(&[0, 0, 4, 0x8, 0, 0x80, 0, 0, 1, 0x80, 0, 0, 1], MIN_MAX_FRAME_SIZE), Ok((Frame::WindowUpdate { stream_id: 1, increment: 1 }, 13)));
    check_table! { |r| parse_frame(r, MIN_MAX_FRAME_SIZE);
        &[0, 0, 4, 0x8, 0, 0, 0, 0, 0, 0x80, 0, 0, 0] => Err(H2Error::WindowOverflow);
        &[0, 0, 3, 0x8, 0, 0, 0, 0, 0, 0, 0, 1] => Err(H2Error::FrameSizeError);
        &[0, 0, 0, 0x0, 0, 0x80, 0, 0, 0] => Err(H2Error::InvalidStreamId);
        &[0, 0, 0, 0x1, 0x04, 0x80, 0, 0, 0] => Err(H2Error::InvalidStreamId);
        &[0, 0, 5, 0x1, FrameFlags::PRIORITY, 0, 0, 0, 3, 0, 0, 0, 3, 10] => Err(H2Error::ProtocolError);
        &[0, 0x40, 0x01, 0x0, 0, 0, 0, 0, 1] => Err(H2Error::FrameSizeError);
        &[0, 0, 4, 0x0, 0, 0, 0, 0, 1, 1, 2] => Err(H2Error::Incomplete);
    }
    // Reserved MSB on non-zero stream ID and zero-length padding on DATA/HEADERS slow path.
    assert_eq!(parse_frame(&[0, 0, 2, 0x0, 0x01, 0x80, 0, 0, 5, b'o', b'k'], MIN_MAX_FRAME_SIZE), Ok((Frame::Data { stream_id: 5, end_stream: true, data: b"ok", pad_len: 0 }, 11)));
    assert_eq!(parse_frame(&[0, 0, 3, 0x0, FrameFlags::PADDED, 0, 0, 0, 5, 0, b'o', b'k'], MIN_MAX_FRAME_SIZE), Ok((Frame::Data { stream_id: 5, end_stream: false, data: b"ok", pad_len: 0 }, 12)));
    assert_eq!(
        parse_frame(&[0, 0, 2, 0x1, FrameFlags::PADDED | FrameFlags::END_HEADERS, 0, 0, 0, 5, 0, 0x82], MIN_MAX_FRAME_SIZE),
        Ok((Frame::Headers { stream_id: 5, end_stream: false, end_headers: true, priority: None, header_block: &[0x82], pad_len: 0 }, 11))
    );
}

#[test]
fn cve_2025_8671_stream_error_dos_and_error_context() {
    // Peer-induced stream errors (e.g. invalid pseudo-headers / content-length mismatch / closed-stream DATA)
    // must count toward rst_stream / control_frame DoS budgets and populate StreamErrorContext.
    let cfg = H2Config::new().with_max_rst_stream_per_conn(3).with_max_control_frames(10);
    let mut conn = H2Connection::new(cfg);
    let mut enc = HpackEncoder::default();
    let bad_hdr = encode_req(&mut enc, &[(b":method", b"GET"), (b":path", b"/")]); // missing :scheme
    for sid in [1u32, 3, 5] {
        assert_eq!(conn.feed_frame(&hdr_f(sid, true, true, &bad_hdr)), Err(H2Error::InvalidPseudoHeader));
        let ctx = conn.last_stream_error().expect("stream error context populated");
        assert_eq!(ctx, StreamErrorContext { stream_id: sid, error_code: ErrorCode::ProtocolError, error: H2Error::InvalidPseudoHeader });
        assert_eq!(conn.take_last_stream_error(), Some(ctx));
        assert_eq!(conn.last_stream_error(), None);
    }
    // 4th peer-induced stream error exceeds max_rst_stream_per_conn -> RapidResetLimitExceeded (CVE-2025-8671).
    assert_eq!(conn.feed_frame(&hdr_f(7, true, true, &bad_hdr)), Err(H2Error::RapidResetLimitExceeded));

    // Also verify control_frame_streak DoS cap triggers on consecutive stream errors.
    let cfg2 = H2Config::new().with_max_rst_stream_per_conn(100).with_max_control_frames(2);
    let mut conn2 = H2Connection::new(cfg2);
    assert_eq!(conn2.feed_frame(&hdr_f(1, true, true, &bad_hdr)), Err(H2Error::InvalidPseudoHeader));
    assert_eq!(conn2.feed_frame(&hdr_f(3, true, true, &bad_hdr)), Err(H2Error::InvalidPseudoHeader));
    assert_eq!(conn2.feed_frame(&hdr_f(5, true, true, &bad_hdr)), Err(H2Error::ControlFrameLimitExceeded));
}

#[test]
fn conn_window_deadlock_and_closed_stream_hpack_sync() {
    // 1. Rejected DATA on closed stream, content-length mismatch, and stream-window overflow must deduct
    //    conn_recv_window AND queue the rejected flow_len for replenishment via flush_window_updates.
    let mut conn = H2Connection::new(H2Config::new());
    let mut enc = HpackEncoder::default();
    let req_end = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"ex.com")]);
    assert!(matches!(conn.feed_frame(&hdr_f(1, true, true, &req_end)), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));
    assert_eq!(conn.feed_frame(&data_f(1, false, &[b'x'; 200])), Err(H2Error::StreamClosed));
    assert_eq!(conn.conn_recv_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64 - 200);

    // Content-length mismatch DATA on stream 3.
    let req_cl = encode_req(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"ex.com"), (b"content-length", b"4")]);
    assert!(matches!(conn.feed_frame(&hdr_f(3, false, true, &req_cl)), Ok((H2Event::RequestHeaders { stream_id: 3, .. }, _))));
    assert_eq!(conn.feed_frame(&data_f(3, false, &[b'y'; 100])), Err(H2Error::ContentLengthMismatch));
    assert_eq!(conn.conn_recv_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64 - 300);

    // Flushing window updates replenishes the entire 300-byte connection window without deadlock.
    let mut out = Vec::new();
    conn.flush_window_updates(None, &mut out).unwrap();
    assert_eq!(conn.conn_recv_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64);
    assert_eq!(parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap().0, Frame::WindowUpdate { stream_id: 0, increment: 300 });

    // 2. Server HalfClosedRemote HEADERS + CONTINUATION must still decode HPACK before returning StreamClosed.
    let mut srv = H2Connection::new(H2Config::new());
    let mut cenc = HpackEncoder::default();
    let b1 = encode_req(&mut cenc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/1"), (b":authority", b"a.test")]);
    assert!(matches!(srv.feed_frame(&hdr_f(1, true, true, &b1)), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));
    let b_closed = encode_req(&mut cenc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/1"), (b":authority", b"a.test"), (b"x-dyn-sync", b"must-stay-synced")]);
    let split = b_closed.len() / 2;
    assert_eq!(srv.feed_frame(&hdr_f(1, true, false, &b_closed[..split])).unwrap().0, H2Event::ContinuationPending { stream_id: 1 });
    let cont = enc_f(&Frame::Continuation { stream_id: 1, end_headers: true, header_block: &b_closed[split..] });
    assert_eq!(srv.feed_frame(&cont), Err(H2Error::StreamClosed));
    // Stream 3 reuses the dynamic entry inserted during the rejected stream-1 HEADERS+CONTINUATION.
    let b3 = encode_req(&mut cenc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/3"), (b":authority", b"a.test"), (b"x-dyn-sync", b"must-stay-synced")]);
    assert!(matches!(srv.feed_frame(&hdr_f(3, true, true, &b3)), Ok((H2Event::RequestHeaders { stream_id: 3, .. }, _))));
    assert!(srv.header_scratch().iter().any(|(k, v)| k == b"x-dyn-sync" && v == b"must-stay-synced"));

    // 3. Client closed-stream HEADERS must also decode HPACK to preserve dynamic table sync.
    let mut cli = H2Connection::new_client(H2Config::new());
    let mut wire = Vec::new();
    assert_eq!(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.test")], true, &mut wire).unwrap(), 1);
    let mut senc = HpackEncoder::default();
    let r1 = encode_req(&mut senc, &[(b":status", b"200")]);
    assert!(matches!(cli.feed_frame(&hdr_f(1, true, true, &r1)), Ok((H2Event::Response { stream_id: 1, .. }, _))));
    // Stream 1 is now closed; extra HEADERS with a new dynamic entry must decode HPACK before returning StreamClosed.
    let r_closed = encode_req(&mut senc, &[(b":status", b"200"), (b"x-srv-dyn", b"synced-client")]);
    assert_eq!(cli.feed_frame(&hdr_f(1, true, true, &r_closed)), Err(H2Error::StreamClosed));
    assert_eq!(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/2"), (b":authority", b"a.test")], true, &mut wire).unwrap(), 3);
    let r3 = encode_req(&mut senc, &[(b":status", b"200"), (b"x-srv-dyn", b"synced-client")]);
    assert!(matches!(cli.feed_frame(&hdr_f(3, true, true, &r3)), Ok((H2Event::Response { stream_id: 3, .. }, _))));
    assert!(cli.header_scratch().iter().any(|(k, v)| k == b"x-srv-dyn" && v == b"synced-client"));
}

#[test]
fn pipelined_settings_lifecycle_and_remote_header_list_size() {
    // Pipelined SETTINGS: reducing local max_frame_size and header_table_size must NOT take effect until peer ACK.
    let cfg = H2Config::new().with_max_frame_size(32_768).with_max_header_list_size(8192).with_header_table_size(4096);
    let mut conn = H2Connection::new(cfg);
    let mut out = Vec::new();
    conn.send_settings(&[Setting { id: SettingId::MaxFrameSize, value: 16_384 }, Setting { id: SettingId::HeaderTableSize, value: 512 }, Setting { id: SettingId::MaxHeaderListSize, value: 256 }], &mut out).unwrap();
    // Before ACK, 20_000-byte frame and 4096-byte HPACK table size are still allowed.
    let mut enc = HpackEncoder::default();
    let req = encode_req(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/big"), (b":authority", b"ex.com"), (b"x-pad", &[b'a'; 180])]);
    assert!(matches!(conn.feed_frame(&hdr_f(1, false, true, &req)), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));
    let big_data = data_f(1, true, &[b'b'; 20_000]);
    assert!(matches!(conn.feed_frame(&big_data), Ok((H2Event::Data { stream_id: 1, .. }, _))));

    // After peer ACKs the pipelined SETTINGS, the reduced limits become active!
    let ack = enc_f(&Frame::Settings { ack: true, payload: &[] });
    assert_eq!(conn.feed_frame(&ack).unwrap().0, H2Event::Settings { ack: true });
    assert_eq!(conn.feed_frame(&data_f(3, true, &[b'b'; 20_000])), Err(H2Error::FrameSizeError));

    // Remote SETTINGS_MAX_HEADER_LIST_SIZE enforcement + outbound RFC 9113 checks.
    let mut cli = H2Connection::new_client(H2Config::new());
    assert_eq!(cli.remote_max_header_list_size(), None);
    let mut set_wire = Vec::new();
    encode_settings(&[Setting { id: SettingId::MaxHeaderListSize, value: 128 }], &mut set_wire).unwrap();
    assert_eq!(cli.feed_frame(&set_wire).unwrap().0, H2Event::Settings { ack: false });
    assert_eq!(cli.remote_max_header_list_size(), Some(128));
    let mut tx = Vec::new();
    let too_big = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.test"), (b"x-huge", &[b'z'; 100])];
    assert_eq!(cli.send_request(&too_big, true, &mut tx), Err(H2Error::HeaderListTooLarge));
    assert!(tx.is_empty());

    // Outbound 1xx status in send_response and pseudo-header in send_trailers rejected; self-dependency in PrioritySpec rejected.
    let mut srv = H2Connection::new(H2Config::new());
    let mut enc2 = HpackEncoder::default();
    let req2 = encode_req(&mut enc2, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.test")]);
    srv.feed_frame(&hdr_f(1, true, true, &req2)).unwrap();
    assert_eq!(srv.send_response(1, &[(b":status", b"103")], false, &mut tx), Err(H2Error::InvalidPseudoHeader));
    srv.send_response(1, &[(b":status", b"200")], false, &mut tx).unwrap();
    assert_eq!(srv.send_trailers(1, &[(b":status", b"200")], &mut tx), Err(H2Error::InvalidPseudoHeader));
    let self_dep = Frame::Priority { stream_id: 5, priority: PrioritySpec { exclusive: false, dependency: 5, weight: 16 } };
    assert_eq!(encode_frame(&self_dep, &mut tx), Err(H2Error::ProtocolError));
}

#[test]
fn transactional_slicesink_rollback_all_outbound() {
    // Every outbound H2Connection method must leave SliceSink and internal state untouched on BufferTooSmall.
    let mut srv = H2Connection::new(H2Config::new());
    let mut enc = HpackEncoder::default();
    let req = encode_req(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/tx"), (b":authority", b"tx.test")]);
    srv.feed_frame(&hdr_f(1, false, true, &req)).unwrap();
    srv.feed_frame(&data_f(1, false, &[b'a'; 100])).unwrap();

    // 1. send_window_update rollback.
    let mut tiny = [0u8; 8];
    let mut sink = SliceSink::new(&mut tiny);
    assert_eq!(srv.send_window_update(0, 100, &mut sink), Err(H2Error::BufferTooSmall));
    assert_eq!(sink.into_written().len(), 0);
    assert_eq!(srv.conn_recv_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64 - 100);

    // 2. release_capacity rollback (needs 26 bytes for conn + stream WINDOW_UPDATE).
    let mut buf16 = [0u8; 16];
    let mut sink = SliceSink::new(&mut buf16);
    assert_eq!(srv.release_capacity(1, 100, &mut sink), Err(H2Error::BufferTooSmall));
    assert_eq!(sink.into_written().len(), 0);
    assert_eq!(srv.conn_recv_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64 - 100);

    // 3. send_settings rollback.
    let mut sink = SliceSink::new(&mut tiny);
    assert_eq!(srv.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 16 }], &mut sink), Err(H2Error::BufferTooSmall));
    assert_eq!(sink.into_written().len(), 0);
    // Unsolicited ACK must still fail because no pending settings were queued!
    assert_eq!(srv.feed_frame(&enc_f(&Frame::Settings { ack: true, payload: &[] })), Err(H2Error::ProtocolError));

    // 4. begin_graceful_shutdown rollback.
    let mut sink = SliceSink::new(&mut tiny);
    assert_eq!(srv.begin_graceful_shutdown(*b"ping1234", &mut sink), Err(H2Error::BufferTooSmall));
    assert_eq!(sink.into_written().len(), 0);

    // 5. send_response rollback preserves stream state & encoder dynamic table.
    let mut sink = SliceSink::new(&mut tiny);
    assert_eq!(srv.send_response(1, &[(b":status", b"200"), (b"x-tx", b"rollback-check")], false, &mut sink), Err(H2Error::BufferTooSmall));
    assert_eq!(sink.into_written().len(), 0);
    // Succeeds with adequate buffer.
    let mut ok_buf = [0u8; 256];
    let mut ok_sink = SliceSink::new(&mut ok_buf);
    srv.send_response(1, &[(b":status", b"200"), (b"x-tx", b"rollback-check")], false, &mut ok_sink).unwrap();
    assert!(ok_sink.into_written().len() > 9);

    // 6. send_data rollback preserves send windows.
    let cw_before = srv.conn_send_window();
    let mut sink = SliceSink::new(&mut tiny);
    assert_eq!(srv.send_data(1, b"hello world", true, &mut sink), Err(H2Error::BufferTooSmall));
    assert_eq!(sink.into_written().len(), 0);
    assert_eq!(srv.conn_send_window(), cw_before);
}

#[test]
fn window_update_coalescing_and_flush() {
    let cfg = H2Config::new().with_window_update_threshold(256);
    let mut srv = H2Connection::new(cfg);
    let mut enc = HpackEncoder::default();
    let req = encode_req(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/wu"), (b":authority", b"wu.test")]);
    srv.feed_frame(&hdr_f(1, false, true, &req)).unwrap();

    // Receive 100 bytes twice (below 256 threshold -> coalesced, zero frames emitted).
    let mut out = Vec::new();
    srv.feed_frame(&data_f(1, false, &[b'a'; 100])).unwrap();
    srv.release_capacity(1, 100, &mut out).unwrap();
    assert!(out.is_empty());
    srv.feed_frame(&data_f(1, false, &[b'b'; 100])).unwrap();
    srv.release_capacity(1, 100, &mut out).unwrap();
    assert!(out.is_empty());

    // Receive 100 more bytes (total 300 >= 256 -> emits single coalesced conn + stream WINDOW_UPDATE of 300 each!).
    srv.feed_frame(&data_f(1, false, &[b'c'; 100])).unwrap();
    srv.release_capacity(1, 100, &mut out).unwrap();
    let (f1, n1) = parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap();
    let (f2, n2) = parse_frame(&out[n1..], MIN_MAX_FRAME_SIZE).unwrap();
    assert_eq!((n1 + n2, f1, f2), (out.len(), Frame::WindowUpdate { stream_id: 0, increment: 300 }, Frame::WindowUpdate { stream_id: 1, increment: 300 }));
    assert_eq!(srv.conn_recv_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64);

    // Remaining sub-threshold release flushed explicitly via flush_window_updates.
    out.clear();
    srv.feed_frame(&data_f(1, false, &[b'd'; 50])).unwrap();
    srv.release_capacity(1, 50, &mut out).unwrap();
    assert!(out.is_empty());
    srv.flush_window_updates(Some(1), &mut out).unwrap();
    assert_eq!(out.len(), 26);
    assert_eq!(srv.conn_recv_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64);
}

#[test]
fn rfc9218_priority_scheduler_header_parsing_and_encoding() {
    // 1. StreamPriority::encode round-trips with StreamPriority::parse across all urgency/incremental combinations.
    for u in 0..=7u8 {
        for inc in [false, true] {
            let p = StreamPriority { urgency: u, incremental: inc };
            let mut buf = [0u8; 8];
            let mut sink = SliceSink::new(&mut buf);
            let n = p.encode(&mut sink).unwrap();
            assert_eq!(StreamPriority::parse(&sink.into_written()[..n]), p);
        }
    }
    assert_eq!(StreamPriority::default().encode(&mut SliceSink::new(&mut [0u8; 0])), Ok(0));

    // 2. PRIORITY_UPDATE for idle stream, active stream, closed stream, and `priority` request header precedence.
    let mut srv = H2Connection::new(H2Config::new());
    let mut enc = HpackEncoder::default();
    // Pre-HEADERS PRIORITY_UPDATE on idle stream 1 (u=1, i).
    let pu1 = enc_f(&Frame::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=1, i" });
    assert_eq!(srv.feed_frame(&pu1).unwrap().0, H2Event::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=1, i" });
    // Stream 1 HEADERS carry `priority: u=5`, which MUST NOT override the earlier PRIORITY_UPDATE (RFC 9218 §7).
    let req1 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/1"), (b":authority", b"p.test"), (b"priority", b"u=5")]);
    srv.feed_frame(&hdr_f(1, false, true, &req1)).unwrap();
    assert_eq!(srv.stream_priority(1), StreamPriority { urgency: 1, incremental: true });

    // Stream 3 uses `priority: u=0` request header (highest urgency).
    let req3 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/3"), (b":authority", b"p.test"), (b"priority", b"u=0")]);
    srv.feed_frame(&hdr_f(3, false, true, &req3)).unwrap();
    assert_eq!(srv.stream_priority(3), StreamPriority { urgency: 0, incremental: false });

    // Stream 5 defaults to u=3, i=false; then updated via set_stream_priority to u=1, i=true.
    let req5 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/5"), (b":authority", b"p.test")]);
    srv.feed_frame(&hdr_f(5, false, true, &req5)).unwrap();
    assert_eq!(srv.stream_priority(5), StreamPriority::default());
    assert!(srv.set_stream_priority(5, StreamPriority { urgency: 1, incremental: true }));

    // H2Connection::next_writable_stream selects urgency 0 (stream 3) first, then u=1 (stream 1) after stream 3 closes.
    assert_eq!(srv.next_writable_stream(), Some(3));
    let mut wire = Vec::new();
    srv.send_response(3, &[(b":status", b"200")], true, &mut wire).unwrap();
    assert_eq!(srv.next_writable_stream(), Some(1));

    // O(1) 8-bucket PriorityScheduler: urgency ordering, closed-stream skipping, and incremental round-robin rotation.
    let mut sched = PriorityScheduler::new();
    sched.push(5, srv.stream_priority(5));
    sched.push(1, srv.stream_priority(1));
    sched.push(3, StreamPriority { urgency: 0, incremental: false }); // closed stream 3 is skipped automatically
    assert_eq!(sched.next_stream(&srv, true), Some(5)); // incremental round-robin rotates 5 -> 1 -> 5
    assert_eq!(sched.next_stream(&srv, true), Some(1));
    assert_eq!(sched.next_stream(&srv, true), Some(5));

    // PRIORITY_UPDATE on closed stream 3 is silently ignored without error.
    let pu_closed = enc_f(&Frame::PriorityUpdate { push: false, prioritized_element_id: 3, priority_field_value: b"u=2" });
    assert_eq!(srv.feed_frame(&pu_closed).unwrap().0, H2Event::PriorityUpdate { push: false, prioritized_element_id: 3, priority_field_value: b"u=2" });

    // Wave 13B: RFC 9218 control-char rejection parity, SinkOverflow re-export, and unsized ByteSink.
    assert_eq!(StreamPriority::try_parse(b"u=1\r\n"), None);
    assert_eq!(StreamPriority::try_parse(b"u=1\x00"), None);
    assert_eq!(StreamPriority::parse(b"u=0\x7f"), StreamPriority::default());
    let pu_bad = enc_f(&Frame::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=0\r\n" });
    srv.feed_frame(&pu_bad).unwrap();
    assert_eq!(srv.stream_priority(1), StreamPriority { urgency: 1, incremental: true });

    let _ovf: marbhttp_h2::SinkOverflow = marbhttp_h2::SinkOverflow;
    let mut dyn_vec = Vec::new();
    let dyn_sink: &mut dyn ByteSink = &mut dyn_vec;
    assert_eq!(write_client_preface(dyn_sink), Ok(CLIENT_PREFACE.len()));
    assert!(encode_frame(&Frame::Ping { ack: false, opaque_data: [7; 8] }, dyn_sink).is_ok());
    assert!(StreamPriority { urgency: 1, incremental: true }.encode(dyn_sink).is_ok());
}

#[test]
fn p1_security_o1_and_competitor_parity() {
    // 1. h2c upgrade hardening: Connection arbitrary hop-by-hop header stripping + https scheme preservation.
    let settings_b64 = String::from_utf8(b64url_encode_no_pad(&[0, 3, 0, 0, 0, 100])).unwrap();
    let req_hop = format!(
        "GET /items HTTP/1.1\r\nHost: secure.example:443\r\nConnection: Upgrade, HTTP2-Settings, X-Hop-A, x-hop-b\r\nUpgrade: h2c\r\nHTTP2-Settings: {settings_b64}\r\nX-Hop-A: secret\r\nX-Hop-B: drop-me\r\nX-Keep: yes\r\n\r\n"
    );
    let (conn_hop, head_hop, _) = H2Connection::from_h2c_upgrade(H2Config::new(), req_hop.as_bytes()).unwrap();
    assert_eq!(head_hop.scheme(conn_hop.header_scratch()), Some(b"https".as_slice()));
    assert!(conn_hop.header_scratch().iter().any(|(k, v)| k == b"x-keep" && v == b"yes"));
    assert!(!conn_hop.header_scratch().iter().any(|(k, _)| k == b"x-hop-a" || k == b"x-hop-b"));
    let req_abs_https = format!("GET https://api.example/v1 HTTP/1.1\r\nHost: api.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: {settings_b64}\r\n\r\n");
    let (conn_abs, head_abs, _) = H2Connection::from_h2c_upgrade(H2Config::new(), req_abs_https.as_bytes()).unwrap();
    assert_eq!((head_abs.scheme(conn_abs.header_scratch()), head_abs.path(conn_abs.header_scratch())), (Some(b"https".as_slice()), Some(b"/v1".as_slice())));

    // 2. ErrorScope::Local, stream-scoped flow-control errors, zero-increment WINDOW_UPDATE scope, empty DATA under negative window.
    assert!((H2Error::Incomplete.scope(), H2Error::BufferTooSmall.scope()) == (ErrorScope::Local, ErrorScope::Local));
    assert!(H2Error::Incomplete.is_local_error() && !H2Error::Incomplete.is_connection_error() && !H2Error::Incomplete.is_stream_error());
    assert_eq!((H2Error::StreamFlowControlError.scope(), H2Error::StreamFlowControlError.error_code()), (ErrorScope::Stream, ErrorCode::FlowControlError));
    assert_eq!((H2Error::StreamProtocolError.scope(), H2Error::StreamProtocolError.error_code()), (ErrorScope::Stream, ErrorCode::ProtocolError));
    // Zero-increment WINDOW_UPDATE: stream 0 -> Connection (WindowOverflow), stream >0 -> Stream (StreamProtocolError).
    assert_eq!(parse_frame(&[0, 0, 4, 0x8, 0, 0, 0, 0, 0, 0, 0, 0, 0], MIN_MAX_FRAME_SIZE), Err(H2Error::WindowOverflow));
    assert_eq!(parse_frame(&[0, 0, 4, 0x8, 0, 0, 0, 0, 1, 0, 0, 0, 0], MIN_MAX_FRAME_SIZE), Err(H2Error::StreamProtocolError));
    // Stream receive window overflow resets ONLY offending stream 1; sibling stream 3 survives.
    let mut fc = H2Connection::new(H2Config::new().with_initial_window_size(16));
    let blk = encode_req(&mut HpackEncoder::default(), &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")]);
    fc.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    fc.feed_frame(&hdr_f(3, false, true, &blk)).unwrap();
    assert_eq!(fc.feed_frame(&data_f(1, false, &[b'a'; 20])), Err(H2Error::StreamFlowControlError));
    assert_eq!((fc.stream_state(1), fc.stream_state(3), fc.active_stream_count()), (StreamState::Closed, StreamState::Open, 1));
    assert!(fc.feed_frame(&data_f(3, true, b"ok")).is_ok());
    // Stream send WINDOW_UPDATE overflow resets only offending stream 5.
    fc.feed_frame(&hdr_f(5, false, true, &blk)).unwrap();
    assert_eq!(fc.feed_frame(&enc_f(&Frame::WindowUpdate { stream_id: 5, increment: MAX_WINDOW_SIZE })), Err(H2Error::StreamFlowControlError));
    assert_eq!(fc.stream_state(5), StreamState::Closed);
    // Valid empty DATA allowed even when stream recv_window is negative (after SETTINGS_INITIAL_WINDOW_SIZE reduction).
    let mut nw = H2Connection::new(H2Config::new().with_initial_window_size(10));
    nw.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    nw.feed_frame(&data_f(1, false, &[b'z'; 10])).unwrap();
    let mut s_out = Vec::new();
    nw.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 0 }], &mut s_out).unwrap();
    nw.feed_frame(&enc_f(&Frame::Settings { ack: true, payload: &[] })).unwrap();
    assert_eq!(nw.stream_recv_window(1), Some(-10));
    assert_eq!(nw.feed_frame(&data_f(1, true, b"")).unwrap().0, H2Event::Data { stream_id: 1, data: b"", end_stream: true });

    // 3. Half-closed stream slot leak fix on errors + require_preface enforcement (Server & Client).
    let mut hcl = H2Connection::new(H2Config::new());
    hcl.feed_frame(&hdr_f(1, true, true, &blk)).unwrap();
    assert_eq!((hcl.stream_state(1), hcl.active_stream_count()), (StreamState::HalfClosedRemote, 1));
    assert_eq!(hcl.feed_frame(&data_f(1, false, b"bad")), Err(H2Error::StreamClosed));
    assert_eq!((hcl.stream_state(1), hcl.active_stream_count()), (StreamState::Closed, 0));
    // require_preface: server requires preface then non-ACK SETTINGS; client requires initial non-ACK SETTINGS.
    let mut psrv = H2Connection::new(H2Config::new().with_require_preface(true));
    assert_eq!(psrv.feed_frame(&enc_f(&Frame::Settings { ack: false, payload: &[] })), Err(H2Error::InvalidPreface));
    psrv.feed_preface(CLIENT_PREFACE).unwrap();
    assert!(psrv.preface_received() && !psrv.remote_settings_received());
    assert_eq!(psrv.feed_frame(&enc_f(&Frame::Settings { ack: true, payload: &[] })), Err(H2Error::ProtocolError));
    assert_eq!(psrv.feed_frame(&hdr_f(1, true, true, &blk)), Err(H2Error::ProtocolError));
    psrv.feed_frame(&enc_f(&Frame::Settings { ack: false, payload: &[] })).unwrap();
    assert!(psrv.remote_settings_received());
    assert!(psrv.feed_frame(&hdr_f(1, true, true, &blk)).is_ok());
    let mut pcli = H2Connection::new_client(H2Config::new().with_require_preface(true));
    assert_eq!(pcli.feed_frame(&enc_f(&Frame::Ping { ack: false, opaque_data: [0; 8] })), Err(H2Error::ProtocolError));
    pcli.feed_frame(&enc_f(&Frame::Settings { ack: false, payload: &[] })).unwrap();
    assert!(pcli.remote_settings_received());
    assert!(pcli.feed_frame(&enc_f(&Frame::Ping { ack: false, opaque_data: [0; 8] })).is_ok());

    // 4. O(1) PriorityScheduler dedup/remove/reprioritize, O(1) next_writable_stream window unblock, and stride-collision StreamTable.
    let mut sched = PriorityScheduler::new();
    let mut sc = H2Connection::new(H2Config::new().with_max_concurrent_streams(256));
    let mut tx = Vec::new();
    for sid in [1u32, 3, 5] {
        sc.feed_frame(&hdr_f(sid, false, true, &blk)).unwrap();
    }
    sched.push(1, StreamPriority { urgency: 5, incremental: false });
    sched.push(1, StreamPriority { urgency: 2, incremental: false }); // dedup + reprioritize
    sched.push(3, StreamPriority { urgency: 2, incremental: true });
    sched.push(5, StreamPriority { urgency: 1, incremental: false });
    assert!(!sched.is_empty());
    sched.remove(5);
    assert_eq!(sched.next_stream(&sc, true), Some(1));
    // Exhaust stream 1 send window via SETTINGS_INITIAL_WINDOW_SIZE=0, then unblock stream 3 via WINDOW_UPDATE.
    let mut sw = Vec::new();
    encode_settings(&[Setting { id: SettingId::InitialWindowSize, value: 0 }], &mut sw).unwrap();
    sc.feed_frame(&sw).unwrap();
    assert_eq!(sc.next_writable_stream(), None);
    sc.feed_frame(&enc_f(&Frame::WindowUpdate { stream_id: 3, increment: 100 })).unwrap();
    assert_eq!(sc.next_writable_stream(), Some(3));
    // Power-of-2 stride StreamTable collision stress (128 streams spaced by 32).
    for i in 1..=128u32 {
        sc.feed_frame(&hdr_f(i * 32 + 1, false, true, &blk)).unwrap();
    }
    assert_eq!(sc.active_stream_count(), 131);

    // 5. Competitor parity:
    // (a) nghttp2: oversized HPACK literal must NOT wipe existing dynamic table entries.
    let (mut henc, mut hdec) = (HpackEncoder::new(128), HpackDecoder::new(128));
    let mut hb = Vec::new();
    henc.encode_into(&[(b"x-keep", b"val")], &mut hb);
    assert_eq!(henc.dynamic_table().len(), 1);
    let mut hb2 = Vec::new();
    henc.encode_into(&[(b"x-huge", &[b'q'; 200])], &mut hb2);
    assert_eq!(henc.dynamic_table().len(), 1); // NOT wiped!
    assert_eq!(decode_vec(&mut hdec, &hb), vec![(b"x-keep".to_vec(), b"val".to_vec())]);
    assert_eq!(decode_vec(&mut hdec, &hb2), vec![(b"x-huge".to_vec(), vec![b'q'; 200])]);
    // (b) nghttp2: rst_stream_count decays after clean stream completions.
    let mut dec_c = H2Connection::new(H2Config::new().with_max_rst_stream_per_conn(2));
    dec_c.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    dec_c.feed_frame(&enc_f(&Frame::RstStream { stream_id: 1, error_code: ErrorCode::Cancel })).unwrap();
    assert_eq!(dec_c.rst_stream_count(), 1);
    for i in 0..8u32 {
        let sid = 3 + i * 2;
        dec_c.feed_frame(&hdr_f(sid, true, true, &blk)).unwrap();
        tx.clear();
        dec_c.send_response(sid, &[(b":status", b"200")], true, &mut tx).unwrap();
    }
    assert_eq!(dec_c.rst_stream_count(), 0);
    // (c) hyperium/h2: local send_rst_stream grace period ignores in-flight DATA & HEADERS while keeping conn window & HPACK synced.
    let mut gr = H2Connection::new(H2Config::new());
    let mut genc = HpackEncoder::default();
    let g1 = encode_req(&mut genc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/g1")]);
    gr.feed_frame(&hdr_f(1, false, true, &g1)).unwrap();
    tx.clear();
    gr.send_rst_stream(1, ErrorCode::Cancel, &mut tx).unwrap();
    // In-flight DATA on locally reset stream 1 is ignored (not StreamClosed error) and deducts conn_recv_window.
    assert!(matches!(gr.feed_frame(&data_f(1, false, &[b'x'; 50])), Ok((H2Event::Ignored { frame_type: FrameType::Data, stream_id: 1 }, _))));
    assert_eq!(gr.conn_recv_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64 - 50);
    // In-flight HEADERS with new dynamic entry on locally reset stream 1 is ignored AND keeps HPACK dynamic table synced for stream 3.
    let g1_trl = encode_req(&mut genc, &[(b"x-grace-dyn", b"kept-in-sync")]);
    assert!(matches!(gr.feed_frame(&hdr_f(1, true, true, &g1_trl)), Ok((H2Event::Ignored { frame_type: FrameType::Headers, stream_id: 1 }, _))));
    let g3 = encode_req(&mut genc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/g3"), (b"x-grace-dyn", b"kept-in-sync")]);
    assert!(matches!(gr.feed_frame(&hdr_f(3, true, true, &g3)), Ok((H2Event::RequestHeaders { stream_id: 3, .. }, _))));
    assert!(gr.header_scratch().iter().any(|(k, v)| k == b"x-grace-dyn" && v == b"kept-in-sync"));
}

#[test]
fn p1_error_scope_rfc9113_and_scheduler_fixes() {
    let blk = encode_req(&mut HpackEncoder::default(), &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")]);

    // 1. Stream WINDOW_UPDATE(0) and stream window overflows return stream-scoped errors and count toward CVE-2025-8671 reset limits.
    let mut cve = H2Connection::new(H2Config::new().with_initial_window_size(8).with_max_rst_stream_per_conn(2));
    for sid in [1u32, 3, 5] {
        cve.feed_frame(&hdr_f(sid, false, true, &blk)).unwrap();
    }
    let wu0_s1 = [0, 0, 4, 0x8, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    let e1 = cve.feed_frame(&wu0_s1).unwrap_err();
    assert!(e1.is_stream_error() && e1 == H2Error::StreamProtocolError && cve.rst_stream_count() == 1);
    let e2 = cve.feed_frame(&data_f(3, false, &[b'a'; 16])).unwrap_err();
    assert!(e2.is_stream_error() && e2.error_code() == ErrorCode::FlowControlError && cve.rst_stream_count() == 2);
    // 3rd stream window overflow exceeds max_rst_stream_per_conn (2) -> RapidResetLimitExceeded!
    let e3 = cve.feed_frame(&enc_f(&Frame::WindowUpdate { stream_id: 5, increment: MAX_WINDOW_SIZE })).unwrap_err();
    assert_eq!(e3, H2Error::RapidResetLimitExceeded);

    // 2. Server closed-stream HEADERS (both RST-closed and HalfClosedRemote) still run HPACK decoding to keep dynamic table synced.
    let mut srv = H2Connection::new(H2Config::new());
    let mut enc = HpackEncoder::default();
    let r1 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/1")]);
    srv.feed_frame(&hdr_f(1, true, true, &r1)).unwrap();
    // Closed-stream (HalfClosedRemote) HEADERS inserts a dynamic header.
    let r1_extra = encode_req(&mut enc, &[(b"x-closed-sync", b"alpha")]);
    assert_eq!(srv.feed_frame(&hdr_f(1, true, true, &r1_extra)), Err(H2Error::StreamClosed));
    // Now stream 1 is fully closed; another HEADERS on closed stream 1 inserts a second dynamic header.
    let r1_again = encode_req(&mut enc, &[(b"x-closed-sync2", b"beta")]);
    assert_eq!(srv.feed_frame(&hdr_f(1, true, true, &r1_again)), Err(H2Error::StreamClosed));
    // Subsequent valid stream 3 referencing both dynamic entries decodes cleanly.
    let r3 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/3"), (b"x-closed-sync", b"alpha"), (b"x-closed-sync2", b"beta")]);
    assert!(matches!(srv.feed_frame(&hdr_f(3, true, true, &r3)), Ok((H2Event::RequestHeaders { stream_id: 3, .. }, _))));
    assert!(srv.header_scratch().iter().any(|(k, v)| k == b"x-closed-sync" && v == b"alpha"));
    assert!(srv.header_scratch().iter().any(|(k, v)| k == b"x-closed-sync2" && v == b"beta"));

    // 3. Manual window updates (send_window_update & replenish_recv_window) must deduct pending_conn_release.
    let mut mw = H2Connection::new(H2Config::new());
    mw.feed_frame(&hdr_f(1, true, true, &blk)).unwrap();
    // Rejected DATA on HalfClosedRemote adds 100 bytes to pending_conn_release and debits conn_recv_window by 100.
    assert_eq!(mw.feed_frame(&data_f(1, false, &[b'x'; 100])), Err(H2Error::StreamClosed));
    assert_eq!(mw.conn_recv_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64 - 100);
    let mut out = Vec::new();
    mw.send_window_update(0, 60, &mut out).unwrap();
    mw.replenish_recv_window(0, 40).unwrap();
    assert_eq!(mw.conn_recv_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64);
    out.clear();
    // pending_conn_release is now 0, so flush_window_updates emits 0 bytes (no double-release!).
    assert_eq!(mw.flush_window_updates(None, &mut out).unwrap(), 0);
    assert!(out.is_empty());

    // 4. Both endpoints reject forbidden :status: 101 responses (and direct validate_h2_response rejects 101).
    let (mut s101, mut c101, mut wire) = (H2Connection::new(H2Config::new()), H2Connection::new_client(H2Config::new()), Vec::new());
    let sid = c101.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/ws")], true, &mut wire).unwrap();
    s101.feed_frame(&wire).unwrap();
    let mut tx = Vec::new();
    assert_eq!(s101.send_informational_response(sid, &[(b":status", b"101")], &mut tx), Err(H2Error::InvalidPseudoHeader));
    assert!(s101.send_informational_response(sid, &[(b":status", b"103"), (b"link", b"</a.css>; rel=preload")], &mut tx).is_ok());
    // Client receives forged :status: 101 response -> rejected as stream-scoped InvalidPseudoHeader.
    let mut raw101 = Vec::new();
    HpackEncoder::default().encode_into(&[(b":status", b"101")], &mut raw101);
    let err101 = c101.feed_frame(&hdr_f(sid, false, true, &raw101)).unwrap_err();
    assert!(err101 == H2Error::InvalidPseudoHeader && err101.is_stream_error());
    assert_eq!(c101.stream_state(sid), StreamState::Closed);
    let mut scratch101 = HeaderBlockScratch::new();
    scratch101.push_raw(b":status", b"101").unwrap();
    assert_eq!(validate_h2_response(&scratch101, &SecureConfig::new()), Err(H2Error::InvalidPseudoHeader));

    // 5. Reduced initial SETTINGS sent via send_local_settings must NOT reject pre-ACK RFC-default traffic.
    let mut pre = H2Connection::new(H2Config::new().with_initial_window_size(16).with_header_table_size(256).with_max_concurrent_streams(1).with_max_header_list_size(128));
    let mut set_out = Vec::new();
    pre.send_local_settings(&mut set_out).unwrap();
    let mut penc = HpackEncoder::default(); // 4096B table
    let big_req = encode_req(&mut penc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/pre"), (b"x-pre", &[b'p'; 160])]);
    assert!(matches!(pre.feed_frame(&hdr_f(1, false, true, &big_req)), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));
    // Pre-ACK: 2nd concurrent stream and 64-byte DATA (> 16B reduced window, <= 65535B RFC default) are accepted!
    assert!(matches!(pre.feed_frame(&hdr_f(3, false, true, &blk)), Ok((H2Event::RequestHeaders { stream_id: 3, .. }, _))));
    assert!(matches!(pre.feed_frame(&data_f(1, false, &[b'd'; 64])), Ok((H2Event::Data { stream_id: 1, .. }, _))));
    // After peer ACKs our reduced initial SETTINGS, reduced limits take effect!
    pre.feed_frame(&enc_f(&Frame::Settings { ack: true, payload: &[] })).unwrap();
    assert_eq!(pre.stream_recv_window(1), Some(16 - 64)); // adjusted by (16 - 65535) wait: 65535 - 64 + (16 - 65535) = 16 - 64 = -48!
                                                          // Next header block without required RFC 7541 size update <= 256 is rejected with InvalidDynamicTableSizeUpdate.
    assert_eq!(pre.feed_frame(&hdr_f(5, true, true, &blk)), Err(H2Error::InvalidDynamicTableSizeUpdate));

    // 6. PriorityScheduler: never schedules idle streams, never drops non-incremental streams, never duplicates urgencies.
    let mut sched = PriorityScheduler::new();
    let mut sc = H2Connection::new(H2Config::new());
    // Idle stream 99 must never be scheduled.
    sched.push(99, StreamPriority { urgency: 0, incremental: false });
    assert_eq!(sched.next_stream(&sc, true), None);
    assert!(sched.is_empty());
    // Open two non-incremental streams 1 and 3 at urgency 3.
    sc.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    sc.feed_frame(&hdr_f(3, false, true, &blk)).unwrap();
    sched.push(1, StreamPriority { urgency: 5, incremental: false });
    sched.push(1, StreamPriority { urgency: 3, incremental: false }); // no urgency duplication
    sched.push(3, StreamPriority { urgency: 3, incremental: false });
    // Non-incremental stream 1 is NOT dropped when requeue_if_incremental == true; it stays at the front until closed/removed.
    assert_eq!(sched.next_stream(&sc, true), Some(1));
    assert_eq!(sched.next_stream(&sc, true), Some(1));
    sched.remove(1);
    assert_eq!(sched.next_stream(&sc, true), Some(3));
    assert_eq!(sched.next_stream(&sc, false), Some(3)); // one-shot pop removes stream 3
    assert_eq!(sched.next_stream(&sc, true), None);

    // 7. HpackDecoder::set_protocol_max_table_size enforces required RFC 7541 dynamic table size update.
    let (mut dec, mut scratch) = (HpackDecoder::new(4096), HeaderBlockScratch::new());
    dec.set_protocol_max_table_size(256);
    // Static-only block without leading size update must be rejected!
    assert_eq!(dec.decode_into(&[0x82], &mut scratch, 65_536), Err(H2Error::InvalidDynamicTableSizeUpdate));
    // Empty block without leading size update must be rejected!
    assert_eq!(dec.decode_into(&[], &mut scratch, 65_536), Err(H2Error::InvalidDynamicTableSizeUpdate));
    // Size update > 256 must be rejected!
    let mut bad_upd = Vec::new();
    encode_int(512, 5, 0x20, &mut bad_upd);
    bad_upd.push(0x82);
    assert_eq!(dec.decode_into(&bad_upd, &mut scratch, 65_536), Err(H2Error::InvalidDynamicTableSizeUpdate));
    // Valid size update <= 256 satisfies the requirement and allows subsequent blocks.
    let mut ok_upd = Vec::new();
    encode_int(256, 5, 0x20, &mut ok_upd);
    ok_upd.push(0x82);
    dec.decode_into(&ok_upd, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.get(0), Some((b":method".as_slice(), b"GET".as_slice())));
    dec.decode_into(&[0x82], &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.get(0), Some((b":method".as_slice(), b"GET".as_slice())));
}

#[test]
fn p2_warm_hpack_dynamic_table_provenance() {
    // 1. Warm dynamic-table entries (both Huffman and plain literal) reuse cached cleanliness provenance & validate cleanly.
    for use_huffman in [true, false] {
        let (mut enc, mut dec, mut scratch) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new());
        enc.set_use_huffman(use_huffman);
        let req = [
            (b":method".as_slice(), b"GET".as_slice()),
            (b":scheme", b"https"),
            (b":authority", b"api.example.com"),
            (b":path", b"/v1/users/12345/profile?expand=roles"),
            (b"x-request-id", b"req-9f8e7d6c5b4a"),
            (b"user-agent", b"marbhttp-bench/1.0"),
            (b"priority", b"u=1, i"),
        ];
        let mut b1 = Vec::new();
        enc.encode_into(&req, &mut b1);
        dec.decode_into(&b1, &mut scratch, 65_536).unwrap();
        let h1 = validate_h2_request(&scratch, &SecureConfig::new()).unwrap();
        assert_eq!(h1.header_count, req.len());

        // Second request hits warm dynamic table (all indexed lookups).
        let mut b2 = Vec::new();
        enc.encode_into(&req, &mut b2);
        assert!(b2.len() <= req.len() + 2);
        dec.decode_into(&b2, &mut scratch, 65_536).unwrap();
        let h2 = validate_h2_request(&scratch, &SecureConfig::new()).unwrap();
        assert_eq!(h2.header_count, req.len());
        assert_eq!(scratch.get(4), Some((b"x-request-id".as_slice(), b"req-9f8e7d6c5b4a".as_slice())));
        assert_eq!(scratch.get(5), Some((b"user-agent".as_slice(), b"marbhttp-bench/1.0".as_slice())));

        // Verify H2Connection picks up cached priority from warm dynamic-table entry!
        let mut srv = H2Connection::new(H2Config::new());
        assert!(matches!(srv.feed_frame(&hdr_f(1, true, true, &b1)), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));
        assert!(matches!(srv.feed_frame(&hdr_f(3, true, true, &b2)), Ok((H2Event::RequestHeaders { stream_id: 3, .. }, _))));
        assert_eq!(srv.stream_priority(3), StreamPriority { urgency: 1, incremental: true });
    }

    // 2. Dirty dynamic-table entries MUST NOT be cached as clean (security invariants preserved on warm lookups!).
    let dirty_cases: &[(&[u8], &[u8], H2Error)] = &[
        (b"X-Upper", b"ok", H2Error::InvalidHeaderName),
        (b"x_under", b"ok", H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName)),
        (b"x-ctrl", b"bad\r\nval", H2Error::InvalidHeaderValue),
        (b"x-lead-sp", b" leading", H2Error::InvalidHeaderValue),
        (b"x-trail-sp", b"trailing ", H2Error::InvalidHeaderValue),
        (b"connection", b"keep-alive", H2Error::ForbiddenHeader),
    ];
    for &(bad_name, bad_val, expected_err) in dirty_cases {
        for use_huffman in [true, false] {
            let (mut enc, mut dec, mut scratch) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new());
            enc.set_use_huffman(use_huffman);
            let req = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/"), (bad_name, bad_val)];
            let (mut b1, mut b2) = (Vec::new(), Vec::new());
            enc.encode_into(&req, &mut b1);
            enc.encode_into(&req, &mut b2);
            let cfg = SecureConfig::new().with_strict_no_underscores(true);
            dec.decode_into(&b1, &mut scratch, 65_536).unwrap();
            assert_eq!(validate_h2_request(&scratch, &cfg), Err(expected_err));
            // Warm dynamic lookup must STILL return the exact same security error!
            dec.decode_into(&b2, &mut scratch, 65_536).unwrap();
            assert_eq!(validate_h2_request(&scratch, &cfg), Err(expected_err));
        }
    }
}
