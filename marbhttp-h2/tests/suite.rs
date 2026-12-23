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
    assert_eq!(conn.feed_frame(&hdr_f(7, true, true, &blk)), Err(H2Error::InvalidStreamId));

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
    ed.feed_frame(&data_f(1, false, b"x")).unwrap(); // productive DATA resets streak
    ed.feed_frame(&data_f(1, false, b"")).unwrap();
    ed.feed_frame(&data_f(1, false, b"")).unwrap();
    assert_eq!(ed.feed_frame(&data_f(1, false, b"")), Err(H2Error::ControlFrameLimitExceeded));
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
