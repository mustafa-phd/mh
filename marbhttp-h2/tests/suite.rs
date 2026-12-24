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
    rst_f(sid: u32) -> Vec<u8> => enc_f(&Frame::RstStream { stream_id: sid, error_code: ErrorCode::Cancel });
    set_ack_f() -> Vec<u8> => enc_f(&Frame::Settings { ack: true, payload: &[] });
    set_f(settings: &[Setting]) -> Vec<u8> => { let mut out = Vec::new(); encode_settings(settings, &mut out).unwrap(); out };
    wu_f(sid: u32, increment: u32) -> Vec<u8> => enc_f(&Frame::WindowUpdate { stream_id: sid, increment });
    std_req(method: &[u8], path: &[u8]) -> Vec<u8> => encode_req(&mut HpackEncoder::new(0), &[(b":method", method), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", path)]);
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
fn check_sink(cap: usize, mut f: impl FnMut(&mut SliceSink<'_>) -> Result<usize, H2Error>, exp: Result<usize, H2Error>) {
    let mut buf = vec![0u8; cap];
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!(f(&mut sink), exp);
    assert_eq!(sink.into_written().len(), exp.unwrap_or(0));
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
        &[0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0] => Err(H2Error::ProtocolError);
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
        let rst = rst_f(sid);
        let res = conn.feed_frame(&rst);
        assert!(if i < 2 { res.is_ok() } else { res == Err(H2Error::RapidResetLimitExceeded) && res.unwrap_err().error_code() == ErrorCode::EnhanceYourCalm });
    }
    assert_eq!(conn.feed_frame(&wu_f(0, MAX_WINDOW_SIZE)), Err(H2Error::WindowOverflow));
    // Stream 7 is closed; on a fresh connection closed-stream HEADERS returns StreamClosed (RFC 9113 §5.1), while wrong-parity returns InvalidStreamId.
    let mut c_closed = H2Connection::new(H2Config::new());
    c_closed.feed_frame(&hdr_f(3, true, true, &blk)).unwrap();
    c_closed.feed_frame(&rst_f(3)).unwrap();
    let err_closed = c_closed.feed_frame(&hdr_f(3, true, true, &blk)).unwrap_err();
    assert_eq!((err_closed, err_closed.error_code(), err_closed.scope()), (H2Error::StreamClosed, ErrorCode::StreamClosed, ErrorScope::Stream));
    assert_eq!(c_closed.feed_frame(&hdr_f(2, true, true, &blk)), Err(H2Error::InvalidStreamId));

    let mut mc = H2Connection::new(H2Config::new());
    for sid in [1u32, 3, 5] {
        assert!(matches!(mc.feed_frame(&hdr_f(sid, false, true, &blk)).unwrap().0, H2Event::RequestHeaders { stream_id, .. } if stream_id == sid));
    }
    mc.feed_frame(&set_f(&[Setting { id: SettingId::InitialWindowSize, value: 32_768 }])).unwrap();
    assert_eq!((mc.active_stream_count(), mc.remote_initial_window_size()), (3, 32_768));
    mc.close_local(1);
    mc.feed_frame(&data_f(1, true, b"")).unwrap();
    mc.feed_frame(&rst_f(3)).unwrap();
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

    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new().with_allow_h2c_upgrade(false), upg).unwrap_err(), H2Error::H2cUpgradeDisabled);
    // Pipelined HTTP/2 preface after HTTP/1.1 upgrade head, plus >16 headers stack-to-heap spill.
    let mut pipelined = upg.to_vec();
    pipelined.extend_from_slice(CLIENT_PREFACE);
    let (mut c_pipe, _, n_pipe) = H2Connection::from_h2c_upgrade(H2Config::new(), &pipelined).unwrap();
    assert_eq!((n_pipe, c_pipe.feed_preface(&pipelined[n_pipe..])), (upg.len(), Ok(CLIENT_PREFACE.len())));
    let mut many = String::from("GET /many HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n");
    for i in 0..18 {
        many.push_str(&format!("X-H-{i}: v{i}\r\n"));
    }
    many.push_str("\r\n");
    let (c_many, h_many, n_many) = H2Connection::from_h2c_upgrade(H2Config::new(), many.as_bytes()).unwrap();
    assert_eq!((n_many, h_many.regular_headers(c_many.header_scratch()).len()), (many.len(), 18));
    let tiny_head = H2Config::new().with_header_security(SecureConfig::new().with_max_head(32));
    assert_eq!(H2Connection::from_h2c_upgrade(tiny_head, upg).unwrap_err(), H2Error::HeaderSecurity(SecureError::TooLarge));
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), b"GET / HTTP/1.1\nHost: ex.com\r\n\r\n").unwrap_err(), H2Error::HeaderSecurity(SecureError::BareLineEnding));
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), b"GET / HTTP/1.1\r").unwrap_err(), H2Error::Incomplete);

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

    // CWE-444: reject body-bearing h2c upgrades; allow CL: 0.
    for body_hdr in ["Content-Length: 5", "Transfer-Encoding: chunked"] {
        let raw = upg("POST /submit HTTP/1.1", body_hdr);
        assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &raw).unwrap_err(), H2Error::InvalidH2cUpgrade);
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
    assert_eq!(conn.feed_frame(&wu_f(2, 10)), Err(H2Error::ProtocolError));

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
    assert_eq!((c1.active_stream_count(), c1.feed_frame(&data_f(7, false, b"x"))), (0, Err(H2Error::ConnectionStreamClosed)));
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
        (Err(H2Error::StreamProtocolError), StreamState::Closed, Err(H2Error::StreamClosed))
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
    assert_eq!(
        (cli.feed_frame(&set_f(&[Setting { id: SettingId::EnableConnectProtocol, value: 0 }])), srv.send_settings(&[Setting { id: SettingId::EnableConnectProtocol, value: 0 }], &mut wire)),
        (Err(H2Error::ProtocolError), Err(H2Error::ProtocolError))
    );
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
    assert_eq!(cli.feed_frame(&set_ack_f()), Err(H2Error::ProtocolError));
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
    assert_eq!(
        (cli.feed_frame(&set_f(&[Setting { id: SettingId::EnablePush, value: 1 }])), srv.send_settings(&[Setting { id: SettingId::EnablePush, value: 1 }], &mut s2c)),
        (Err(H2Error::ProtocolError), Err(H2Error::ProtocolError))
    );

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
    let blk = std_req(b"GET", b"/");
    tiny.feed_frame(&hdr_f(1, true, true, &blk)).unwrap();
    for i in 0..3 {
        assert_eq!(tiny.feed_frame(&data_f(1, false, &vec![0u8; 16_384])), Err(if i == 0 { H2Error::StreamClosed } else { H2Error::ConnectionStreamClosed }));
    }
    assert_eq!(tiny.feed_frame(&data_f(1, false, &vec![0u8; 16_383])), Err(H2Error::ConnectionStreamClosed));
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
    lim.feed_frame(&rst_f(1)).unwrap();
    assert!(matches!(lim.feed_frame(&hdr_f(5, true, true, &b3)).unwrap().0, H2Event::RequestHeaders { stream_id: 5, .. }));

    let mut many = H2Connection::new(H2Config::new().with_max_concurrent_streams(64));
    for i in 0..40u32 {
        many.feed_frame(&hdr_f(i * 2 + 1, false, true, &blk)).unwrap();
    }
    assert_eq!(many.active_stream_count(), 40);
    many.feed_frame(&set_f(&[Setting { id: SettingId::InitialWindowSize, value: 32_768 }])).unwrap();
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
    let mut srv = H2Connection::new(H2Config::new());
    let settings = [Setting { id: SettingId::MaxConcurrentStreams, value: 64 }, Setting { id: SettingId::MaxFrameSize, value: 16_384 }];
    let mut buf = [0u8; 64];
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!(write_client_preface(&mut sink), Ok(CLIENT_PREFACE.len()));
    assert_eq!(sink.into_written(), CLIENT_PREFACE);
    check_sink(10, |s| write_client_preface(s), Err(H2Error::BufferTooSmall));
    check_sink(17, |s| srv.send_ping(*b"12345678", false, s), Ok(17));
    check_sink(16, |s| srv.send_ping(*b"12345678", false, s), Err(H2Error::BufferTooSmall));
    check_sink(21, |s| encode_settings(&settings, s), Ok(21));
    check_sink(20, |s| encode_settings(&settings, s), Err(H2Error::BufferTooSmall));
}

#[test]
fn wave12b3_local_settings_ack_sync() {
    let (mut srv, mut out) = (H2Connection::new(H2Config::new().with_max_frame_size(32_768)), Vec::new());
    let blk = std_req(b"POST", b"/");
    srv.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    assert_eq!(srv.stream_recv_window(1), Some(65_535));
    srv.send_settings(&[Setting { id: SettingId::MaxFrameSize, value: 16_384 }, Setting { id: SettingId::InitialWindowSize, value: 32_768 }], &mut out).unwrap();
    assert_eq!((srv.pending_settings_acks(), srv.stream_recv_window(1)), (1, Some(65_535)));
    let big_data = data_f(1, false, &vec![b'x'; 20_000]);
    assert!(matches!(srv.feed_frame(&big_data), Ok((H2Event::Data { stream_id: 1, .. }, _))));
    assert_eq!(srv.stream_recv_window(1), Some(65_535 - 20_000));
    srv.feed_frame(&set_ack_f()).unwrap();
    assert_eq!((srv.pending_settings_acks(), srv.stream_recv_window(1), srv.feed_frame(&big_data)), (0, Some(12_768), Err(H2Error::FrameSizeError)));
}

#[test]
fn wave12b3_padded_data_flow_control_and_release_capacity() {
    let mut srv = H2Connection::new(H2Config::new());
    let blk = std_req(b"POST", b"/pad");
    srv.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    for (data, pad_len, flow_len) in [(&[b'p'; 100][..], 50u8, 151u32), (&[][..], 20, 21)] {
        let wire = enc_f(&Frame::Data { stream_id: 1, data, end_stream: false, pad_len });
        assert!(matches!(srv.feed_frame(&wire).unwrap().0, H2Event::Data { stream_id: 1, data: d, end_stream: false } if d.len() == data.len()));
        assert_eq!((srv.last_data_flow_len(), srv.conn_recv_window(), srv.stream_recv_window(1)), (flow_len, 65_535 - flow_len as i64, Some(65_535 - flow_len as i64)));
        let mut wu = Vec::new();
        srv.release_capacity(1, data.len() as u32, &mut wu).unwrap();
        assert_eq!((srv.conn_recv_window(), srv.stream_recv_window(1)), (65_535, Some(65_535)));
    }
}

#[test]
fn wave12b3_refused_stream_continuation_hpack_sync() {
    let (mut srv, mut enc) = (H2Connection::new(H2Config::new().with_max_concurrent_streams(1)), HpackEncoder::default());
    let b1 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/1")]);
    let b2 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/2"), (b"x-custom", b"synced")]);
    let b3 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/2"), (b"x-custom", b"synced")]);
    srv.feed_frame(&hdr_f(1, false, true, &b1)).unwrap();
    let (p1, p2) = b2.split_at(b2.len() / 2);
    assert_eq!(srv.feed_frame(&hdr_f(3, true, false, p1)).unwrap().0, H2Event::ContinuationPending { stream_id: 3 });
    assert_eq!(srv.feed_frame(&enc_f(&Frame::Continuation { stream_id: 3, end_headers: true, header_block: p2 })), Err(H2Error::MaxConcurrentStreamsExceeded));
    srv.feed_frame(&rst_f(1)).unwrap();
    assert!(matches!(srv.feed_frame(&hdr_f(5, true, true, &b3)).unwrap().0, H2Event::RequestHeaders { stream_id: 5, .. }));
    assert_eq!(srv.header_scratch().iter().find(|(k, _)| *k == b"x-custom"), Some((b"x-custom".as_slice(), b"synced".as_slice())));
}

#[test]
fn wave12b3_error_scope_graceful_goaway_and_monotonicity() {
    check_table! { |e: H2Error| (e.scope(), e.is_stream_error());
        H2Error::RefusedStream => (ErrorScope::Stream, true); H2Error::StreamClosed => (ErrorScope::Stream, true);
        H2Error::MaxConcurrentStreamsExceeded => (ErrorScope::Stream, true); H2Error::HeaderSecurity(SecureError::DuplicateContentLength) => (ErrorScope::Stream, true);
        H2Error::ProtocolError => (ErrorScope::Connection, false); H2Error::CompressionError => (ErrorScope::Connection, false); H2Error::FlowControlError => (ErrorScope::Connection, false);
    }
    let (mut srv, mut out) = (H2Connection::new(H2Config::new()), Vec::new());
    let blk = std_req(b"GET", b"/");
    srv.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    srv.begin_graceful_shutdown(*b"drain123", &mut out).unwrap();
    let ((f1, n1), (f_ping, _)) = (parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap(), parse_frame(&out[parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap().1..], MIN_MAX_FRAME_SIZE).unwrap());
    assert_eq!(
        (f1, f_ping, n1 > 0, srv.is_drained()),
        (Frame::GoAway { last_stream_id: 0x7FFF_FFFF, error_code: ErrorCode::NoError, debug_data: &[] }, Frame::Ping { ack: false, opaque_data: *b"drain123" }, true, false)
    );
    srv.feed_frame(&hdr_f(3, true, true, &blk)).unwrap();
    out.clear();
    srv.finish_graceful_shutdown(&mut out).unwrap();
    assert_eq!(
        (parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap().0, srv.feed_frame(&hdr_f(5, true, true, &blk))),
        (Frame::GoAway { last_stream_id: 3, error_code: ErrorCode::NoError, debug_data: &[] }, Err(H2Error::RefusedStream))
    );
    for sid in [1u32, 3] {
        srv.feed_frame(&rst_f(sid)).unwrap();
    }
    assert!(srv.is_drained());

    let mut cli = H2Connection::new_client(H2Config::new().with_max_control_frames(3));
    let ga = |id| enc_f(&Frame::GoAway { last_stream_id: id, error_code: ErrorCode::NoError, debug_data: &[] });
    assert!(cli.feed_frame(&ga(5)).is_ok());
    assert_eq!(cli.feed_frame(&ga(7)), Err(H2Error::ProtocolError));
    assert!(cli.feed_frame(&ga(3)).is_ok());
    assert_eq!(cli.feed_frame(&ga(1)), Err(H2Error::ControlFrameLimitExceeded));
}

#[test]
fn wave12b3_flood_guards_1xx_and_h2c_settings() {
    let (mut cli, mut srv, mut c2s, mut s2c) = (H2Connection::new_client(H2Config::new().with_max_informational_responses(2)), H2Connection::new(H2Config::new()), Vec::new(), Vec::new());
    let sid = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], true, &mut c2s).unwrap();
    srv.feed_frame(&c2s).unwrap();
    for i in 0..3 {
        s2c.clear();
        srv.send_informational_response(sid, &[(b":status", b"103"), (b"link", b"</a.css>; rel=preload")], &mut s2c).unwrap();
        if i < 2 {
            assert!(matches!(cli.feed_frame(&s2c), Ok((H2Event::InformationalResponse { stream_id: 1, .. }, _))));
        } else {
            assert_eq!(cli.feed_frame(&s2c), Err(H2Error::ControlFrameLimitExceeded));
        }
    }
    let b64 = String::from_utf8(b64url_encode_no_pad(&vec![0u8; 390])).unwrap();
    let req = format!("GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: {b64}\r\n\r\n");
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), req.as_bytes()).err(), Some(H2Error::ControlFrameLimitExceeded));
}

#[test]
fn wave12b3_rfc9218_priority_and_stream_table_stress() {
    check_table! { StreamPriority::parse_or_default;
        b"".as_slice() => StreamPriority::default(); b"u=0, i" => StreamPriority { urgency: 0, incremental: true };
        b"u=7, i=?0, x=ignored" => StreamPriority { urgency: 7, incremental: false }; b"u=8" => StreamPriority::default(); b"u=-1" => StreamPriority::default();
    }
    let (mut srv, mut cli) = (H2Connection::new(H2Config::new().with_no_rfc7540_priorities(true)), H2Connection::new_client(H2Config::new().with_no_rfc7540_priorities(true)));
    assert_eq!((srv.local_no_rfc7540_priorities(), srv.peer_no_rfc7540_priorities()), (true, false));
    srv.feed_frame(&set_f(&[Setting { id: SettingId::NoRfc7540Priorities, value: 1 }])).unwrap();
    assert!(srv.peer_no_rfc7540_priorities());
    assert_eq!(srv.feed_frame(&set_f(&[Setting { id: SettingId::NoRfc7540Priorities, value: 0 }])), Err(H2Error::ProtocolError));
    assert_eq!(cli.feed_frame(&enc_f(&Frame::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=1" })), Err(H2Error::ProtocolError));
    check_table! { |r| parse_frame(r, MIN_MAX_FRAME_SIZE);
        &[0, 0, 4, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 2] => Err(H2Error::InvalidStreamId);
        &[0, 0, 4, 0x11, 0, 0, 0, 0, 0, 0, 0, 0, 3] => Err(H2Error::InvalidStreamId);
        &[0, 0, 4, 0x05, 0x04, 0, 0, 0, 1, 0, 0, 0, 3] => Err(H2Error::InvalidStreamId);
    }
    let mut st = H2Connection::new(H2Config::new().with_max_concurrent_streams(256));
    let blk = std_req(b"POST", b"/s");
    for i in 0..128u32 {
        st.feed_frame(&hdr_f(i * 2 + 1, false, true, &blk)).unwrap();
    }
    assert_eq!(st.active_stream_count(), 128);
    for i in (0..128u32).step_by(2) {
        st.feed_frame(&rst_f(i * 2 + 1)).unwrap();
    }
    assert_eq!(st.active_stream_count(), 64);
    for i in 128..256u32 {
        st.feed_frame(&hdr_f(i * 2 + 1, false, true, &blk)).unwrap();
    }
    assert_eq!((st.active_stream_count(), st.stream_state(1), st.stream_state(3), st.stream_send_window(511)), (192, StreamState::Closed, StreamState::Open, Some(65_535)));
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
        assert_eq!(parse_frame(&mk_settings(flags, sid, pairs), MIN_MAX_FRAME_SIZE), Err(err));
    }
    check_table! { |r| parse_frame(r, MIN_MAX_FRAME_SIZE);
        &[0, 0, 4, 0x8, 0, 0x80, 0, 0, 1, 0x80, 0, 0, 1] => Ok((Frame::WindowUpdate { stream_id: 1, increment: 1 }, 13));
        &[0, 0, 4, 0x8, 0, 0, 0, 0, 0, 0x80, 0, 0, 0] => Err(H2Error::ProtocolError); &[0, 0, 3, 0x8, 0, 0, 0, 0, 0, 0, 0, 1] => Err(H2Error::FrameSizeError);
        &[0, 0, 0, 0x0, 0, 0x80, 0, 0, 0] => Err(H2Error::InvalidStreamId); &[0, 0, 0, 0x1, 0x04, 0x80, 0, 0, 0] => Err(H2Error::InvalidStreamId);
        &[0, 0, 5, 0x1, FrameFlags::PRIORITY, 0, 0, 0, 3, 0, 0, 0, 3, 10] => Err(H2Error::ProtocolError);
        &[0, 0x40, 0x01, 0x0, 0, 0, 0, 0, 1] => Err(H2Error::FrameSizeError); &[0, 0, 4, 0x0, 0, 0, 0, 0, 1, 1, 2] => Err(H2Error::Incomplete);
        &[0, 0, 2, 0x0, 0x01, 0x80, 0, 0, 5, b'o', b'k'] => Ok((Frame::Data { stream_id: 5, end_stream: true, data: b"ok", pad_len: 0 }, 11));
        &[0, 0, 3, 0x0, FrameFlags::PADDED, 0, 0, 0, 5, 0, b'o', b'k'] => Ok((Frame::Data { stream_id: 5, end_stream: false, data: b"ok", pad_len: 0 }, 12));
        &[0, 0, 2, 0x1, FrameFlags::PADDED | FrameFlags::END_HEADERS, 0, 0, 0, 5, 0, 0x82] => Ok((Frame::Headers { stream_id: 5, end_stream: false, end_headers: true, priority: None, header_block: &[0x82], pad_len: 0 }, 11));
    }
}

#[test]
fn cve_2025_8671_stream_error_dos_and_error_context() {
    let mut conn = H2Connection::new(H2Config::new().with_max_rst_stream_per_conn(3).with_max_control_frames(10));
    let bad_hdr = encode_req(&mut HpackEncoder::default(), &[(b":method", b"GET"), (b":path", b"/")]);
    for sid in [1u32, 3, 5] {
        assert_eq!(conn.feed_frame(&hdr_f(sid, true, true, &bad_hdr)), Err(H2Error::InvalidPseudoHeader));
        let ctx = conn.last_stream_error().expect("stream error context populated");
        assert_eq!((ctx, conn.take_last_stream_error(), conn.last_stream_error()), (StreamErrorContext { stream_id: sid, error_code: ErrorCode::ProtocolError, error: H2Error::InvalidPseudoHeader }, Some(ctx), None));
    }
    assert_eq!(conn.feed_frame(&hdr_f(7, true, true, &bad_hdr)), Err(H2Error::RapidResetLimitExceeded));

    let mut conn2 = H2Connection::new(H2Config::new().with_max_rst_stream_per_conn(100).with_max_control_frames(2));
    for (sid, exp) in [(1, H2Error::InvalidPseudoHeader), (3, H2Error::InvalidPseudoHeader), (5, H2Error::ControlFrameLimitExceeded)] {
        assert_eq!(conn2.feed_frame(&hdr_f(sid, true, true, &bad_hdr)), Err(exp));
    }
}

#[test]
fn conn_window_deadlock_and_closed_stream_hpack_sync() {
    let (mut conn, mut enc, mut out) = (H2Connection::new(H2Config::new()), HpackEncoder::default(), Vec::new());
    let req_end = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"ex.com")]);
    assert!(matches!(conn.feed_frame(&hdr_f(1, true, true, &req_end)), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));
    assert_eq!((conn.feed_frame(&data_f(1, false, &[b'x'; 200])), conn.conn_recv_window()), (Err(H2Error::StreamClosed), DEFAULT_INITIAL_WINDOW_SIZE as i64 - 200));
    let req_cl = encode_req(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"ex.com"), (b"content-length", b"4")]);
    assert!(matches!(conn.feed_frame(&hdr_f(3, false, true, &req_cl)), Ok((H2Event::RequestHeaders { stream_id: 3, .. }, _))));
    assert_eq!((conn.feed_frame(&data_f(3, false, &[b'y'; 100])), conn.conn_recv_window()), (Err(H2Error::ContentLengthMismatch), DEFAULT_INITIAL_WINDOW_SIZE as i64 - 300));
    conn.flush_window_updates(None, &mut out).unwrap();
    assert_eq!((conn.conn_recv_window(), parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap().0), (DEFAULT_INITIAL_WINDOW_SIZE as i64, Frame::WindowUpdate { stream_id: 0, increment: 300 }));

    let (mut srv, mut cenc) = (H2Connection::new(H2Config::new()), HpackEncoder::default());
    let b1 = encode_req(&mut cenc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/1"), (b":authority", b"a.test")]);
    assert!(matches!(srv.feed_frame(&hdr_f(1, true, true, &b1)), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));
    let b_closed = encode_req(&mut cenc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/1"), (b":authority", b"a.test"), (b"x-dyn-sync", b"must-stay-synced")]);
    let (p1, p2) = b_closed.split_at(b_closed.len() / 2);
    assert_eq!(srv.feed_frame(&hdr_f(1, true, false, p1)).unwrap().0, H2Event::ContinuationPending { stream_id: 1 });
    assert_eq!(srv.feed_frame(&enc_f(&Frame::Continuation { stream_id: 1, end_headers: true, header_block: p2 })), Err(H2Error::StreamClosed));
    let b3 = encode_req(&mut cenc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/3"), (b":authority", b"a.test"), (b"x-dyn-sync", b"must-stay-synced")]);
    assert!(matches!(srv.feed_frame(&hdr_f(3, true, true, &b3)), Ok((H2Event::RequestHeaders { stream_id: 3, .. }, _))));
    assert!(srv.header_scratch().iter().any(|(k, v)| k == b"x-dyn-sync" && v == b"must-stay-synced"));

    let (mut cli, mut wire, mut senc) = (H2Connection::new_client(H2Config::new()), Vec::new(), HpackEncoder::default());
    assert_eq!(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.test")], true, &mut wire).unwrap(), 1);
    let (r1, r_closed, r3) = (
        encode_req(&mut senc, &[(b":status", b"200")]),
        encode_req(&mut senc, &[(b":status", b"200"), (b"x-srv-dyn", b"synced-client")]),
        encode_req(&mut senc, &[(b":status", b"200"), (b"x-srv-dyn", b"synced-client")]),
    );
    assert!(matches!(cli.feed_frame(&hdr_f(1, true, true, &r1)), Ok((H2Event::Response { stream_id: 1, .. }, _))));
    assert_eq!(cli.feed_frame(&hdr_f(1, true, true, &r_closed)), Err(H2Error::ConnectionStreamClosed));
    assert_eq!(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/2"), (b":authority", b"a.test")], true, &mut wire).unwrap(), 3);
    assert!(matches!(cli.feed_frame(&hdr_f(3, true, true, &r3)), Ok((H2Event::Response { stream_id: 3, .. }, _))));
    assert!(cli.header_scratch().iter().any(|(k, v)| k == b"x-srv-dyn" && v == b"synced-client"));
}

#[test]
fn pipelined_settings_lifecycle_and_remote_header_list_size() {
    let (mut conn, mut out, mut enc) = (H2Connection::new(H2Config::new().with_max_frame_size(32_768).with_max_header_list_size(8192).with_header_table_size(4096)), Vec::new(), HpackEncoder::default());
    conn.send_settings(&[Setting { id: SettingId::MaxFrameSize, value: 16_384 }, Setting { id: SettingId::HeaderTableSize, value: 512 }, Setting { id: SettingId::MaxHeaderListSize, value: 256 }], &mut out).unwrap();
    let req = encode_req(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/big"), (b":authority", b"ex.com"), (b"x-pad", &[b'a'; 180])]);
    assert!(matches!(conn.feed_frame(&hdr_f(1, false, true, &req)), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));
    assert!(matches!(conn.feed_frame(&data_f(1, true, &[b'b'; 20_000])), Ok((H2Event::Data { stream_id: 1, .. }, _))));
    assert_eq!(conn.feed_frame(&set_ack_f()).unwrap().0, H2Event::Settings { ack: true });
    assert_eq!(conn.feed_frame(&data_f(3, true, &[b'b'; 20_000])), Err(H2Error::FrameSizeError));

    let (mut cli, mut tx) = (H2Connection::new_client(H2Config::new()), Vec::new());
    assert_eq!(cli.remote_max_header_list_size(), None);
    assert_eq!((cli.feed_frame(&set_f(&[Setting { id: SettingId::MaxHeaderListSize, value: 128 }])).unwrap().0, cli.remote_max_header_list_size()), (H2Event::Settings { ack: false }, Some(128)));
    assert_eq!(cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.test"), (b"x-huge", &[b'z'; 100])], true, &mut tx), Err(H2Error::HeaderListTooLarge));
    assert!(tx.is_empty());

    let mut srv = H2Connection::new(H2Config::new());
    let req2 = encode_req(&mut HpackEncoder::default(), &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.test")]);
    srv.feed_frame(&hdr_f(1, true, true, &req2)).unwrap();
    assert_eq!(srv.send_response(1, &[(b":status", b"103")], false, &mut tx), Err(H2Error::InvalidPseudoHeader));
    srv.send_response(1, &[(b":status", b"200")], false, &mut tx).unwrap();
    assert_eq!(srv.send_trailers(1, &[(b":status", b"200")], &mut tx), Err(H2Error::InvalidPseudoHeader));
    assert_eq!(encode_frame(&Frame::Priority { stream_id: 5, priority: PrioritySpec { exclusive: false, dependency: 5, weight: 16 } }, &mut tx), Err(H2Error::ProtocolError));
}

#[test]
fn transactional_slicesink_rollback_all_outbound() {
    let mut srv = H2Connection::new(H2Config::new());
    let req = encode_req(&mut HpackEncoder::default(), &[(b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/tx"), (b":authority", b"tx.test")]);
    srv.feed_frame(&hdr_f(1, false, true, &req)).unwrap();
    srv.feed_frame(&data_f(1, false, &[b'a'; 100])).unwrap();
    check_sink(8, |s| srv.send_window_update(0, 100, s), Err(H2Error::BufferTooSmall));
    assert_eq!(srv.conn_recv_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64 - 100);
    check_sink(16, |s| srv.release_capacity(1, 100, s), Err(H2Error::BufferTooSmall));
    assert_eq!(srv.conn_recv_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64 - 100);
    check_sink(8, |s| srv.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 16 }], s), Err(H2Error::BufferTooSmall));
    assert_eq!(srv.feed_frame(&set_ack_f()), Err(H2Error::ProtocolError));
    check_sink(8, |s| srv.begin_graceful_shutdown(*b"ping1234", s), Err(H2Error::BufferTooSmall));
    check_sink(8, |s| srv.send_response(1, &[(b":status", b"200"), (b"x-tx", b"rollback-check")], false, s), Err(H2Error::BufferTooSmall));
    let mut ok_buf = [0u8; 256];
    let mut ok_sink = SliceSink::new(&mut ok_buf);
    srv.send_response(1, &[(b":status", b"200"), (b"x-tx", b"rollback-check")], false, &mut ok_sink).unwrap();
    assert!(ok_sink.into_written().len() > 9);
    let cw_before = srv.conn_send_window();
    check_sink(8, |s| srv.send_data(1, b"hello world", true, s), Err(H2Error::BufferTooSmall));
    assert_eq!(srv.conn_send_window(), cw_before);
}

#[test]
fn window_update_coalescing_and_flush() {
    let (mut srv, mut out) = (H2Connection::new(H2Config::new().with_window_update_threshold(256)), Vec::new());
    let req = encode_req(&mut HpackEncoder::default(), &[(b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/wu"), (b":authority", b"wu.test")]);
    srv.feed_frame(&hdr_f(1, false, true, &req)).unwrap();
    for b in *b"ab" {
        srv.feed_frame(&data_f(1, false, &[b; 100])).unwrap();
        srv.release_capacity(1, 100, &mut out).unwrap();
        assert!(out.is_empty());
    }
    srv.feed_frame(&data_f(1, false, &[b'c'; 100])).unwrap();
    srv.release_capacity(1, 100, &mut out).unwrap();
    let (f1, n1) = parse_frame(&out, MIN_MAX_FRAME_SIZE).unwrap();
    let (f2, n2) = parse_frame(&out[n1..], MIN_MAX_FRAME_SIZE).unwrap();
    assert_eq!((n1 + n2, f1, f2, srv.conn_recv_window()), (out.len(), Frame::WindowUpdate { stream_id: 0, increment: 300 }, Frame::WindowUpdate { stream_id: 1, increment: 300 }, DEFAULT_INITIAL_WINDOW_SIZE as i64));
    out.clear();
    srv.feed_frame(&data_f(1, false, &[b'd'; 50])).unwrap();
    srv.release_capacity(1, 50, &mut out).unwrap();
    assert!(out.is_empty());
    srv.flush_window_updates(Some(1), &mut out).unwrap();
    assert_eq!((out.len(), srv.conn_recv_window()), (26, DEFAULT_INITIAL_WINDOW_SIZE as i64));
}

#[test]
fn rfc9218_priority_scheduler_header_parsing_and_encoding() {
    for u in 0..=7u8 {
        for inc in [false, true] {
            let (p, mut buf) = (StreamPriority { urgency: u, incremental: inc }, [0u8; 8]);
            let mut sink = SliceSink::new(&mut buf);
            let n = p.encode(&mut sink).unwrap();
            assert_eq!(StreamPriority::parse(&sink.into_written()[..n]), Some(p));
        }
    }
    assert_eq!(StreamPriority::default().encode(&mut SliceSink::new(&mut [0u8; 0])), Ok(0));
    let (mut srv, mut enc, mut wire) = (H2Connection::new(H2Config::new()), HpackEncoder::default(), Vec::new());
    let pu1 = enc_f(&Frame::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=1, i" });
    assert_eq!(srv.feed_frame(&pu1).unwrap().0, H2Event::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=1, i" });
    let r1 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/1"), (b":authority", b"p.test"), (b"priority", b"u=5")]);
    let r3 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/3"), (b":authority", b"p.test"), (b"priority", b"u=0")]);
    let r5 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/5"), (b":authority", b"p.test")]);
    for (sid, blk) in [(1, &r1), (3, &r3), (5, &r5)] {
        srv.feed_frame(&hdr_f(sid, false, true, blk)).unwrap();
    }
    assert_eq!((srv.stream_priority(1), srv.stream_priority(3), srv.stream_priority(5)), (StreamPriority { urgency: 1, incremental: true }, StreamPriority { urgency: 0, incremental: false }, StreamPriority::default()));
    assert!(srv.set_stream_priority(5, StreamPriority { urgency: 1, incremental: true }));
    assert_eq!(srv.next_writable_stream(), Some(3));
    srv.send_response(3, &[(b":status", b"200")], true, &mut wire).unwrap();
    assert_eq!(srv.next_writable_stream(), Some(1));

    let mut sched = PriorityScheduler::new();
    for (sid, p) in [(5, srv.stream_priority(5)), (1, srv.stream_priority(1)), (3, StreamPriority { urgency: 0, incremental: false })] {
        sched.push(sid, p);
    }
    assert_eq!((sched.next_stream(&srv, true), sched.next_stream(&srv, true), sched.next_stream(&srv, true)), (Some(5), Some(1), Some(5)));
    let pu_closed = enc_f(&Frame::PriorityUpdate { push: false, prioritized_element_id: 3, priority_field_value: b"u=2" });
    assert_eq!(srv.feed_frame(&pu_closed).unwrap().0, H2Event::PriorityUpdate { push: false, prioritized_element_id: 3, priority_field_value: b"u=2" });
    assert_eq!(
        (StreamPriority::try_parse(b"u=1\r\n"), StreamPriority::try_parse(b"u=1\x00"), StreamPriority::parse(b"u=0\x7f"), StreamPriority::parse_or_default(b"u=0\x7f")),
        (None, None, None, StreamPriority::default())
    );
    srv.feed_frame(&enc_f(&Frame::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=0\r\n" })).unwrap();
    assert_eq!(srv.stream_priority(1), StreamPriority { urgency: 1, incremental: true });
    let (_ovf, mut dyn_vec) = (marbhttp_h2::SinkOverflow, Vec::new());
    let dyn_sink: &mut dyn ByteSink = &mut dyn_vec;
    assert_eq!(write_client_preface(dyn_sink), Ok(CLIENT_PREFACE.len()));
    assert!(encode_frame(&Frame::Ping { ack: false, opaque_data: [7; 8] }, dyn_sink).is_ok());
    assert!(StreamPriority { urgency: 1, incremental: true }.encode(dyn_sink).is_ok());
}

#[test]
fn p1_security_o1_and_competitor_parity() {
    let settings_b64 = String::from_utf8(b64url_encode_no_pad(&[0, 3, 0, 0, 0, 100])).unwrap();
    let req_hop = format!("GET /items HTTP/1.1\r\nHost: secure.example:443\r\nConnection: Upgrade, HTTP2-Settings, X-Hop-A, x-hop-b\r\nUpgrade: h2c\r\nHTTP2-Settings: {settings_b64}\r\nX-Hop-A: secret\r\nX-Hop-B: drop-me\r\nX-Keep: yes\r\n\r\n");
    let (conn_hop, head_hop, _) = H2Connection::from_h2c_upgrade(H2Config::new(), req_hop.as_bytes()).unwrap();
    assert_eq!(head_hop.scheme(conn_hop.header_scratch()), Some(b"https".as_slice()));
    assert!(conn_hop.header_scratch().iter().any(|(k, v)| k == b"x-keep" && v == b"yes") && !conn_hop.header_scratch().iter().any(|(k, _)| k == b"x-hop-a" || k == b"x-hop-b"));
    let req_abs = format!("GET https://api.example/v1 HTTP/1.1\r\nHost: api.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: {settings_b64}\r\n\r\n");
    let (conn_abs, head_abs, _) = H2Connection::from_h2c_upgrade(H2Config::new(), req_abs.as_bytes()).unwrap();
    assert_eq!((head_abs.scheme(conn_abs.header_scratch()), head_abs.path(conn_abs.header_scratch())), (Some(b"https".as_slice()), Some(b"/v1".as_slice())));

    assert!(
        (H2Error::Incomplete.scope(), H2Error::BufferTooSmall.scope()) == (ErrorScope::Local, ErrorScope::Local)
            && H2Error::Incomplete.is_local_error()
            && !H2Error::Incomplete.is_connection_error()
            && !H2Error::Incomplete.is_stream_error()
    );
    assert_eq!(
        (H2Error::StreamFlowControlError.scope(), H2Error::StreamFlowControlError.error_code(), H2Error::StreamProtocolError.scope(), H2Error::StreamProtocolError.error_code()),
        (ErrorScope::Stream, ErrorCode::FlowControlError, ErrorScope::Stream, ErrorCode::ProtocolError)
    );
    assert_eq!(
        (parse_frame(&[0, 0, 4, 0x8, 0, 0, 0, 0, 0, 0, 0, 0, 0], MIN_MAX_FRAME_SIZE), parse_frame(&[0, 0, 4, 0x8, 0, 0, 0, 0, 1, 0, 0, 0, 0], MIN_MAX_FRAME_SIZE)),
        (Err(H2Error::ProtocolError), Err(H2Error::StreamProtocolError))
    );

    let blk = std_req(b"POST", b"/");
    let mut fc = H2Connection::new(H2Config::new().with_initial_window_size(16));
    for sid in [1u32, 3] {
        fc.feed_frame(&hdr_f(sid, false, true, &blk)).unwrap();
    }
    assert_eq!(fc.feed_frame(&data_f(1, false, &[b'a'; 20])), Err(H2Error::StreamFlowControlError));
    assert_eq!((fc.stream_state(1), fc.stream_state(3), fc.active_stream_count()), (StreamState::Closed, StreamState::Open, 1));
    assert!(fc.feed_frame(&data_f(3, true, b"ok")).is_ok());
    fc.feed_frame(&hdr_f(5, false, true, &blk)).unwrap();
    assert_eq!((fc.feed_frame(&wu_f(5, MAX_WINDOW_SIZE)), fc.stream_state(5)), (Err(H2Error::StreamFlowControlError), StreamState::Closed));

    let (mut nw, mut s_out) = (H2Connection::new(H2Config::new().with_initial_window_size(10)), Vec::new());
    nw.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    nw.feed_frame(&data_f(1, false, &[b'z'; 10])).unwrap();
    nw.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 0 }], &mut s_out).unwrap();
    nw.feed_frame(&set_ack_f()).unwrap();
    assert_eq!((nw.stream_recv_window(1), nw.feed_frame(&data_f(1, true, b"")).unwrap().0), (Some(-10), H2Event::Data { stream_id: 1, data: b"", end_stream: true }));

    let mut hcl = H2Connection::new(H2Config::new());
    hcl.feed_frame(&hdr_f(1, true, true, &blk)).unwrap();
    assert_eq!(
        (hcl.stream_state(1), hcl.active_stream_count(), hcl.feed_frame(&data_f(1, false, b"bad")), hcl.stream_state(1), hcl.active_stream_count()),
        (StreamState::HalfClosedRemote, 1, Err(H2Error::StreamClosed), StreamState::Closed, 0)
    );

    let mut psrv = H2Connection::new(H2Config::new().with_require_preface(true));
    assert_eq!(psrv.feed_frame(&enc_f(&Frame::Settings { ack: false, payload: &[] })), Err(H2Error::InvalidPreface));
    psrv.feed_preface(CLIENT_PREFACE).unwrap();
    assert!(psrv.preface_received() && !psrv.remote_settings_received());
    assert_eq!((psrv.feed_frame(&set_ack_f()), psrv.feed_frame(&hdr_f(1, true, true, &blk))), (Err(H2Error::ProtocolError), Err(H2Error::ProtocolError)));
    psrv.feed_frame(&enc_f(&Frame::Settings { ack: false, payload: &[] })).unwrap();
    assert!(psrv.remote_settings_received() && psrv.feed_frame(&hdr_f(1, true, true, &blk)).is_ok());
    let mut pcli = H2Connection::new_client(H2Config::new().with_require_preface(true));
    assert_eq!(pcli.feed_frame(&enc_f(&Frame::Ping { ack: false, opaque_data: [0; 8] })), Err(H2Error::ProtocolError));
    pcli.feed_frame(&enc_f(&Frame::Settings { ack: false, payload: &[] })).unwrap();
    assert!(pcli.remote_settings_received() && pcli.feed_frame(&enc_f(&Frame::Ping { ack: false, opaque_data: [0; 8] })).is_ok());

    let (mut sched, mut sc, mut tx) = (PriorityScheduler::new(), H2Connection::new(H2Config::new().with_max_concurrent_streams(256)), Vec::new());
    for sid in [1u32, 3, 5] {
        sc.feed_frame(&hdr_f(sid, false, true, &blk)).unwrap();
    }
    for (sid, u, inc) in [(1, 5, false), (1, 2, false), (3, 2, true), (5, 1, false)] {
        sched.push(sid, StreamPriority { urgency: u, incremental: inc });
    }
    assert!(!sched.is_empty());
    sched.remove(5);
    assert_eq!(sched.next_stream(&sc, true), Some(1));
    sc.feed_frame(&set_f(&[Setting { id: SettingId::InitialWindowSize, value: 0 }])).unwrap();
    assert_eq!(sc.next_writable_stream(), None);
    sc.feed_frame(&wu_f(3, 100)).unwrap();
    assert_eq!(sc.next_writable_stream(), Some(3));
    for i in 1..=128u32 {
        sc.feed_frame(&hdr_f(i * 32 + 1, false, true, &blk)).unwrap();
    }
    assert_eq!(sc.active_stream_count(), 131);

    let (mut henc, mut hdec, mut hb, mut hb2) = (HpackEncoder::new(128), HpackDecoder::new(128), Vec::new(), Vec::new());
    henc.encode_into(&[(b"x-keep", b"val")], &mut hb);
    henc.encode_into(&[(b"x-huge", &[b'q'; 200])], &mut hb2);
    assert_eq!((henc.dynamic_table().len(), decode_vec(&mut hdec, &hb), decode_vec(&mut hdec, &hb2)), (1, vec![(b"x-keep".to_vec(), b"val".to_vec())], vec![(b"x-huge".to_vec(), vec![b'q'; 200])]));

    let mut dec_c = H2Connection::new(H2Config::new().with_max_rst_stream_per_conn(2));
    dec_c.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    dec_c.feed_frame(&rst_f(1)).unwrap();
    assert_eq!(dec_c.rst_stream_count(), 1);
    for i in 0..8u32 {
        let sid = 3 + i * 2;
        dec_c.feed_frame(&hdr_f(sid, true, true, &blk)).unwrap();
        tx.clear();
        dec_c.send_response(sid, &[(b":status", b"200")], true, &mut tx).unwrap();
    }
    assert_eq!(dec_c.rst_stream_count(), 0);

    let (mut gr, mut genc) = (H2Connection::new(H2Config::new()), HpackEncoder::default());
    let g1 = encode_req(&mut genc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/g1")]);
    gr.feed_frame(&hdr_f(1, false, true, &g1)).unwrap();
    tx.clear();
    gr.send_rst_stream(1, ErrorCode::Cancel, &mut tx).unwrap();
    assert!(matches!(gr.feed_frame(&data_f(1, false, &[b'x'; 50])), Ok((H2Event::Ignored { frame_type: FrameType::Data, stream_id: 1 }, _))));
    assert_eq!(gr.conn_recv_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64 - 50);
    let g1_trl = encode_req(&mut genc, &[(b"x-grace-dyn", b"kept-in-sync")]);
    assert!(matches!(gr.feed_frame(&hdr_f(1, true, true, &g1_trl)), Ok((H2Event::Ignored { frame_type: FrameType::Headers, stream_id: 1 }, _))));
    let g3 = encode_req(&mut genc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/g3"), (b"x-grace-dyn", b"kept-in-sync")]);
    assert!(matches!(gr.feed_frame(&hdr_f(3, true, true, &g3)), Ok((H2Event::RequestHeaders { stream_id: 3, .. }, _))));
    assert!(gr.header_scratch().iter().any(|(k, v)| k == b"x-grace-dyn" && v == b"kept-in-sync"));
}

#[test]
fn p1_error_scope_rfc9113_and_scheduler_fixes() {
    let blk = std_req(b"POST", b"/");
    let mut cve = H2Connection::new(H2Config::new().with_initial_window_size(8).with_max_rst_stream_per_conn(2));
    for sid in [1u32, 3, 5] {
        cve.feed_frame(&hdr_f(sid, false, true, &blk)).unwrap();
    }
    let e1 = cve.feed_frame(&[0, 0, 4, 0x8, 0, 0, 0, 0, 1, 0, 0, 0, 0]).unwrap_err();
    assert!(e1.is_stream_error() && e1 == H2Error::StreamProtocolError && cve.rst_stream_count() == 1);
    let e2 = cve.feed_frame(&data_f(3, false, &[b'a'; 16])).unwrap_err();
    assert!(e2.is_stream_error() && e2.error_code() == ErrorCode::FlowControlError && cve.rst_stream_count() == 2);
    assert_eq!(cve.feed_frame(&wu_f(5, MAX_WINDOW_SIZE)), Err(H2Error::RapidResetLimitExceeded));

    let (mut srv, mut enc) = (H2Connection::new(H2Config::new()), HpackEncoder::default());
    let (r1, r1_e, r1_a, r3) = (
        encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/1")]),
        encode_req(&mut enc, &[(b"x-closed-sync", b"alpha")]),
        encode_req(&mut enc, &[(b"x-closed-sync2", b"beta")]),
        encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/3"), (b"x-closed-sync", b"alpha"), (b"x-closed-sync2", b"beta")]),
    );
    srv.feed_frame(&hdr_f(1, true, true, &r1)).unwrap();
    assert_eq!((srv.feed_frame(&hdr_f(1, true, true, &r1_e)), srv.feed_frame(&hdr_f(1, true, true, &r1_a))), (Err(H2Error::StreamClosed), Err(H2Error::ConnectionStreamClosed)));
    assert!(matches!(srv.feed_frame(&hdr_f(3, true, true, &r3)), Ok((H2Event::RequestHeaders { stream_id: 3, .. }, _))));
    assert!(srv.header_scratch().iter().any(|(k, v)| k == b"x-closed-sync" && v == b"alpha") && srv.header_scratch().iter().any(|(k, v)| k == b"x-closed-sync2" && v == b"beta"));

    let (mut mw, mut out) = (H2Connection::new(H2Config::new()), Vec::new());
    mw.feed_frame(&hdr_f(1, true, true, &blk)).unwrap();
    assert_eq!((mw.feed_frame(&data_f(1, false, &[b'x'; 100])), mw.conn_recv_window()), (Err(H2Error::StreamClosed), DEFAULT_INITIAL_WINDOW_SIZE as i64 - 100));
    mw.send_window_update(0, 60, &mut out).unwrap();
    mw.replenish_recv_window(0, 40).unwrap();
    out.clear();
    assert_eq!((mw.conn_recv_window(), mw.flush_window_updates(None, &mut out).unwrap(), out.is_empty()), (DEFAULT_INITIAL_WINDOW_SIZE as i64, 0, true));

    let (mut s101, mut c101, mut wire, mut tx) = (H2Connection::new(H2Config::new()), H2Connection::new_client(H2Config::new()), Vec::new(), Vec::new());
    let sid = c101.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/ws")], true, &mut wire).unwrap();
    s101.feed_frame(&wire).unwrap();
    assert_eq!(s101.send_informational_response(sid, &[(b":status", b"101")], &mut tx), Err(H2Error::InvalidPseudoHeader));
    assert!(s101.send_informational_response(sid, &[(b":status", b"103"), (b"link", b"</a.css>; rel=preload")], &mut tx).is_ok());
    let raw101 = encode_req(&mut HpackEncoder::default(), &[(b":status", b"101")]);
    let err101 = c101.feed_frame(&hdr_f(sid, false, true, &raw101)).unwrap_err();
    assert!(err101 == H2Error::InvalidPseudoHeader && err101.is_stream_error() && c101.stream_state(sid) == StreamState::Closed);
    assert_eq!(validate_h2_response(&scratch_of(&[(b":status", b"101")]), &SecureConfig::new()), Err(H2Error::InvalidPseudoHeader));

    let (mut pre, mut set_out, mut penc) =
        (H2Connection::new(H2Config::new().with_initial_window_size(16).with_header_table_size(256).with_max_concurrent_streams(1).with_max_header_list_size(128)), Vec::new(), HpackEncoder::default());
    pre.send_local_settings(&mut set_out).unwrap();
    let big_req = encode_req(&mut penc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/pre"), (b"x-pre", &[b'p'; 160])]);
    assert!(matches!(pre.feed_frame(&hdr_f(1, false, true, &big_req)), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));
    assert!(matches!(pre.feed_frame(&hdr_f(3, false, true, &blk)), Ok((H2Event::RequestHeaders { stream_id: 3, .. }, _))));
    assert!(matches!(pre.feed_frame(&data_f(1, false, &[b'd'; 64])), Ok((H2Event::Data { stream_id: 1, .. }, _))));
    pre.feed_frame(&set_ack_f()).unwrap();
    assert_eq!((pre.stream_recv_window(1), pre.feed_frame(&hdr_f(5, true, true, &blk))), (Some(16 - 64), Err(H2Error::InvalidDynamicTableSizeUpdate)));

    let (mut sched, mut sc) = (PriorityScheduler::new(), H2Connection::new(H2Config::new()));
    sched.push(99, StreamPriority { urgency: 0, incremental: false });
    assert_eq!((sched.next_stream(&sc, true), sched.is_empty()), (None, true));
    for sid in [1u32, 3] {
        sc.feed_frame(&hdr_f(sid, false, true, &blk)).unwrap();
    }
    for (sid, u) in [(1, 5), (1, 3), (3, 3)] {
        sched.push(sid, StreamPriority { urgency: u, incremental: false });
    }
    assert_eq!((sched.next_stream(&sc, true), sched.next_stream(&sc, true)), (Some(1), Some(1)));
    sched.remove(1);
    assert_eq!((sched.next_stream(&sc, true), sched.next_stream(&sc, false), sched.next_stream(&sc, true)), (Some(3), Some(3), None));

    let (mut dec, mut scratch, mut bad_upd, mut ok_upd) = (HpackDecoder::new(4096), HeaderBlockScratch::new(), Vec::new(), Vec::new());
    dec.set_protocol_max_table_size(256);
    encode_int(512, 5, 0x20, &mut bad_upd);
    bad_upd.push(0x82);
    encode_int(256, 5, 0x20, &mut ok_upd);
    ok_upd.push(0x82);
    check_table! { |b: &[u8]| dec.decode_into(b, &mut scratch, 65_536);
        &[0x82] => Err(H2Error::InvalidDynamicTableSizeUpdate); &[] => Err(H2Error::InvalidDynamicTableSizeUpdate); &bad_upd => Err(H2Error::InvalidDynamicTableSizeUpdate);
    }
    for b in [&ok_upd[..], &[0x82][..]] {
        dec.decode_into(b, &mut scratch, 65_536).unwrap();
        assert_eq!(scratch.get(0), Some((b":method".as_slice(), b"GET".as_slice())));
    }
}

#[test]
fn p2_warm_hpack_dynamic_table_provenance() {
    let req = [
        (b":method".as_slice(), b"GET".as_slice()),
        (b":scheme", b"https"),
        (b":authority", b"api.example.com"),
        (b":path", b"/v1/users/12345/profile?expand=roles"),
        (b"x-request-id", b"req-9f8e7d6c5b4a"),
        (b"user-agent", b"marbhttp-bench/1.0"),
        (b"priority", b"u=1, i"),
    ];
    for use_huffman in [true, false] {
        let (mut enc, mut dec, mut scratch, mut srv) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), H2Connection::new(H2Config::new()));
        enc.set_use_huffman(use_huffman);
        let (b1, b2) = (encode_req(&mut enc, &req), encode_req(&mut enc, &req));
        assert!(b2.len() <= req.len() + 2);
        for b in [&b1, &b2] {
            dec.decode_into(b, &mut scratch, 65_536).unwrap();
            assert_eq!(validate_h2_request(&scratch, &SecureConfig::new()).unwrap().header_count, req.len());
        }
        assert_eq!((scratch.get(4), scratch.get(5)), (Some((b"x-request-id".as_slice(), b"req-9f8e7d6c5b4a".as_slice())), Some((b"user-agent".as_slice(), b"marbhttp-bench/1.0".as_slice()))));
        assert!(matches!(srv.feed_frame(&hdr_f(1, true, true, &b1)), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));
        assert!(matches!(srv.feed_frame(&hdr_f(3, true, true, &b2)), Ok((H2Event::RequestHeaders { stream_id: 3, .. }, _))));
        assert_eq!(srv.stream_priority(3), StreamPriority { urgency: 1, incremental: true });
    }
    let cfg = SecureConfig::new().with_strict_no_underscores(true);
    for &(bad_name, bad_val, expected_err) in &[
        (b"X-Upper".as_slice(), b"ok".as_slice(), H2Error::InvalidHeaderName),
        (b"x_under", b"ok", H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName)),
        (b"x-ctrl", b"bad\r\nval", H2Error::InvalidHeaderValue),
        (b"x-lead-sp", b" leading", H2Error::InvalidHeaderValue),
        (b"x-trail-sp", b"trailing ", H2Error::InvalidHeaderValue),
        (b"connection", b"keep-alive", H2Error::ForbiddenHeader),
    ] {
        for use_huffman in [true, false] {
            let (mut enc, mut dec, mut scratch) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new());
            enc.set_use_huffman(use_huffman);
            let bad = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/"), (bad_name, bad_val)];
            for b in [encode_req(&mut enc, &bad), encode_req(&mut enc, &bad)] {
                dec.decode_into(&b, &mut scratch, 65_536).unwrap();
                assert_eq!(validate_h2_request(&scratch, &cfg), Err(expected_err));
            }
        }
    }
}

#[test]
fn wave16_scratch_leak_and_peer_table_shrink_below_4096() {
    // 1. HeaderBlockScratch must not leak stale inline/heap bytes across static-only fast path -> materialize_static / slow path.
    let (mut dec, mut scratch) = (HpackDecoder::new(0), HeaderBlockScratch::new());
    let big_val = vec![b'v'; 512];
    let mut enc0 = HpackEncoder::new(0);
    let mut big_blk = Vec::new();
    enc0.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/big"), (b"x-big", &big_val)], &mut big_blk);
    dec.decode_into(&big_blk, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), 5);
    // Static-only fast path (3 static indexed headers: :method GET, :scheme https, :path /).
    dec.decode_into(&[0x82, 0x87, 0x84], &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), 3);
    // Calling push_raw triggers materialize_static; buffer must NOT contain stale big_val bytes.
    scratch.push_raw(b":authority", b"clean.example").unwrap();
    assert_eq!(scratch.len(), 4);
    assert_eq!(scratch.get(0), Some((b":method".as_slice(), b"GET".as_slice())));
    assert_eq!(scratch.get(3), Some((b":authority".as_slice(), b"clean.example".as_slice())));
    assert!(validate_h2_request(&scratch, &SecureConfig::new()).is_ok());

    // 2. Peer shrinking SETTINGS_HEADER_TABLE_SIZE below 4096 must trigger required RFC 7541 §4.2 size update
    //    even when local config.header_table_size is already <= peer's new size.
    let (mut cli, mut srv) = (H2Connection::new_client(H2Config::new().with_header_table_size(1024)), H2Connection::new(H2Config::new().with_header_table_size(2048)));
    let mut s2c = Vec::new();
    srv.send_local_settings(&mut s2c).unwrap();
    cli.feed_frame(&s2c).unwrap();
    let mut c2s = Vec::new();
    cli.send_settings_ack(&mut c2s).unwrap();
    srv.feed_frame(&c2s).unwrap();
    c2s.clear();
    cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/shrink")], true, &mut c2s).unwrap();
    let (Frame::Headers { header_block, .. }, _) = parse_frame(&c2s, MIN_MAX_FRAME_SIZE).unwrap() else { unreachable!() };
    assert_eq!(header_block[0] & 0xE0, 0x20, "must emit dynamic table size update");
    assert!(matches!(srv.feed_frame(&c2s), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));
}

#[test]
fn wave16_dos_pre_ack_streams_local_reset_flood_and_settings_coalesce() {
    let blk = std_req(b"GET", b"/");

    // 1. Pre-ACK concurrent streams must stay strictly bounded (never u32::MAX) when peer withholds SETTINGS ACK.
    let (mut srv, mut out) = (H2Connection::new(H2Config::new().with_max_concurrent_streams(10)), Vec::new());
    srv.send_local_settings(&mut out).unwrap();
    for i in 0..100u32 {
        assert!(matches!(srv.feed_frame(&hdr_f(i * 2 + 1, false, true, &blk)), Ok((H2Event::RequestHeaders { .. }, _))));
    }
    assert_eq!(srv.feed_frame(&hdr_f(201, false, true, &blk)), Err(H2Error::MaxConcurrentStreamsExceeded));

    // 2. Post-local-reset HEADERS/DATA frames must charge flood-guard accounting.
    let (mut lr, mut lr_out) = (H2Connection::new(H2Config::new().with_max_control_frames(3)), Vec::new());
    lr.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    lr.send_rst_stream(1, ErrorCode::Cancel, &mut lr_out).unwrap();
    for _ in 0..3 {
        assert_eq!(lr.feed_frame(&data_f(1, false, b"")), Ok((H2Event::Ignored { frame_type: FrameType::Data, stream_id: 1 }, 9)));
    }
    assert_eq!(lr.feed_frame(&data_f(1, false, b"")), Err(H2Error::ControlFrameLimitExceeded));

    let (mut lr2, mut lr2_out) = (H2Connection::new(H2Config::new().with_max_control_frames(2)), Vec::new());
    lr2.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    lr2.send_rst_stream(1, ErrorCode::Cancel, &mut lr2_out).unwrap();
    for _ in 0..2 {
        assert!(matches!(lr2.feed_frame(&hdr_f(1, true, true, &blk)), Ok((H2Event::Ignored { frame_type: FrameType::Headers, stream_id: 1 }, _))));
    }
    assert_eq!(lr2.feed_frame(&hdr_f(1, true, true, &blk)), Err(H2Error::ControlFrameLimitExceeded));

    // 3. Repeated SETTINGS INITIAL_WINDOW_SIZE: cap >64 params and coalesce within a single SETTINGS frame.
    let mut sc = H2Connection::new(H2Config::new());
    sc.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    let too_many: Vec<Setting> = (0..65).map(|i| Setting { id: SettingId::InitialWindowSize, value: if i % 2 == 0 { 0 } else { 65_535 } }).collect();
    assert_eq!(sc.feed_frame(&set_f(&too_many)), Err(H2Error::ControlFrameLimitExceeded));

    let coalesced = [Setting { id: SettingId::InitialWindowSize, value: 0 }, Setting { id: SettingId::InitialWindowSize, value: 131_072 }, Setting { id: SettingId::InitialWindowSize, value: 32_768 }];
    assert_eq!(sc.feed_frame(&set_f(&coalesced)).unwrap().0, H2Event::Settings { ack: false });
    assert_eq!((sc.remote_initial_window_size(), sc.stream_send_window(1)), (32_768, Some(32_768)));

    // Intermediate overflow inside coalesced SETTINGS must still be caught.
    sc.feed_frame(&wu_f(1, MAX_WINDOW_SIZE - 32_768)).unwrap();
    assert_eq!(sc.feed_frame(&set_f(&[Setting { id: SettingId::InitialWindowSize, value: 65_535 }, Setting { id: SettingId::InitialWindowSize, value: 32_768 }])), Err(H2Error::WindowOverflow));
}

#[test]
fn wave16_rfc9113_error_scopes_and_priority_window_update() {
    let blk = std_req(b"GET", b"/");

    // 1. Implicitly closed stream (open 5, then frame on 1) -> ConnectionStreamClosed (Connection scope, STREAM_CLOSED code).
    let mut srv = H2Connection::new(H2Config::new());
    srv.feed_frame(&hdr_f(5, false, true, &blk)).unwrap();
    let err_impl = srv.feed_frame(&hdr_f(1, true, true, &blk)).unwrap_err();
    assert_eq!((err_impl, err_impl.error_code(), err_impl.scope()), (H2Error::ConnectionStreamClosed, ErrorCode::StreamClosed, ErrorScope::Connection));
    let err_data = srv.feed_frame(&data_f(3, true, b"x")).unwrap_err();
    assert_eq!((err_data, err_data.error_code(), err_data.scope()), (H2Error::ConnectionStreamClosed, ErrorCode::StreamClosed, ErrorScope::Connection));

    // 2. Zero-increment WINDOW_UPDATE on idle stream or before initial SETTINGS -> Connection PROTOCOL_ERROR.
    let wu_zero_idle = [0, 0, 4, 0x8, 0, 0, 0, 0, 9, 0, 0, 0, 0];
    let err_idle = srv.feed_frame(&wu_zero_idle).unwrap_err();
    assert_eq!((err_idle, err_idle.scope()), (H2Error::ProtocolError, ErrorScope::Connection));

    let mut strict = H2Connection::new(H2Config::new().with_require_preface(true));
    strict.feed_preface(CLIENT_PREFACE).unwrap();
    let err_pre_settings = strict.feed_frame(&wu_zero_idle).unwrap_err();
    assert_eq!((err_pre_settings, err_pre_settings.scope()), (H2Error::ProtocolError, ErrorScope::Connection));

    // 3. PRIORITY frame with length != 5 -> stream-scoped FRAME_SIZE_ERROR (does not tear down healthy connection).
    let bad_prio = [0, 0, 4, 0x2, 0, 0, 0, 0, 5, 0, 0, 0, 0];
    let err_prio = srv.feed_frame(&bad_prio).unwrap_err();
    assert_eq!((err_prio, err_prio.error_code(), err_prio.scope()), (H2Error::StreamFrameSizeError, ErrorCode::FrameSizeError, ErrorScope::Stream));
}

#[test]
fn wave16_o1_cold_queues_h2c_extra_hops_fairness_antithrash_and_bdp() {
    let blk = std_req(b"GET", b"/");

    // 1. ColdQueues local_reset_streams O(1) deduplication: repeated resets on stream 1 must not evict stream 3.
    let (mut srv, mut out) = (H2Connection::new(H2Config::new().with_max_control_frames(1000)), Vec::new());
    srv.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    srv.feed_frame(&hdr_f(3, false, true, &blk)).unwrap();
    srv.send_rst_stream(3, ErrorCode::Cancel, &mut out).unwrap();
    for _ in 0..80 {
        out.clear();
        srv.send_rst_stream(1, ErrorCode::Cancel, &mut out).unwrap();
    }
    assert!(matches!(srv.feed_frame(&data_f(3, false, b"late")), Ok((H2Event::Ignored { frame_type: FrameType::Data, stream_id: 3 }, _))));

    // 2. h2c upgrade with extra Connection hop-by-hop headers (single-pass + O(1) bloom filter).
    let upg = b"GET /v1/test HTTP/1.1\r\nHost: api.example.com\r\nConnection: Upgrade, HTTP2-Settings, X-Hop-One, X-Hop-Two\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAgAA\r\nX-Hop-One: drop\r\nX-Keep: yes\r\nX-Hop-Two: drop2\r\n\r\n";
    let (h2c_conn, head, consumed) = H2Connection::from_h2c_upgrade(H2Config::new(), upg).unwrap();
    assert_eq!(consumed, upg.len());
    let regs: Vec<_> = head.regular_headers(h2c_conn.header_scratch()).iter().map(|h| (h.name.as_slice(h2c_conn.header_scratch().buffer()), h.value.as_slice(h2c_conn.header_scratch().buffer()))).collect();
    assert_eq!(regs, vec![(b"x-keep".as_slice(), b"yes".as_slice())]);

    // 3. RFC 9218 incremental round-robin fairness + PriorityScheduler skips flow-control-blocked streams.
    let mut fc = H2Connection::new(H2Config::new());
    let blk_inc = encode_req(&mut HpackEncoder::new(0), &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/"), (b"priority", b"u=2, i")]);
    fc.feed_frame(&hdr_f(1, true, true, &blk_inc)).unwrap();
    fc.feed_frame(&hdr_f(3, true, true, &blk_inc)).unwrap();
    out.clear();
    fc.send_response(1, &[(b":status", b"200")], false, &mut out).unwrap();
    fc.send_response(3, &[(b":status", b"200")], false, &mut out).unwrap();
    assert_eq!(fc.next_writable_stream(), Some(1));
    fc.send_data(1, b"chunk1", false, &mut out).unwrap();
    assert_eq!(fc.next_writable_stream(), Some(3), "incremental stream 1 must rotate behind stream 3");
    fc.send_data(3, b"chunk3", false, &mut out).unwrap();
    assert_eq!(fc.next_writable_stream(), Some(1));

    // PriorityScheduler skips blocked high-urgency stream and serves unblocked lower-urgency stream.
    let mut sched = PriorityScheduler::new();
    fc.feed_frame(&hdr_f(5, true, true, &blk)).unwrap();
    fc.set_stream_priority(5, StreamPriority { urgency: 0, incremental: false });
    sched.push(5, StreamPriority { urgency: 0, incremental: false });
    sched.push(1, StreamPriority { urgency: 2, incremental: true });
    fc.feed_frame(&set_f(&[Setting { id: SettingId::InitialWindowSize, value: 0 }])).unwrap();
    fc.feed_frame(&wu_f(1, 1024)).unwrap();
    assert_eq!(sched.next_stream(&fc, true), Some(1));
    fc.feed_frame(&wu_f(5, 1024)).unwrap();
    assert_eq!(sched.next_stream(&fc, true), Some(5));

    // 4. HPACK anti-thrash (volatile & oversized headers not indexed) + intra-block dynamic reuse.
    let (mut enc, mut dec, mut sc) = (HpackEncoder::new(256), HpackDecoder::new(256), HeaderBlockScratch::new());
    let mut b_anti = Vec::new();
    let oversized = vec![b'x'; 200]; // 200 + 6 + 32 = 238 > 75% of 256 (192)
    enc.encode_into(&[(b"date", b"Thu, 24 Dec 2026 00:00:00 GMT"), (b"etag", b"\"v1\""), (b"x-big", &oversized), (b"x-dup", b"same"), (b"x-dup", b"same")], &mut b_anti);
    assert_eq!(enc.dynamic_table().len(), 1, "only x-dup should be indexed; volatile/oversized skipped");
    dec.decode_into(&b_anti, &mut sc, 65_536).unwrap();
    assert_eq!(sc.len(), 5);
    assert_eq!(sc.get(3), Some((b"x-dup".as_slice(), b"same".as_slice())));
    assert_eq!(sc.get(4), Some((b"x-dup".as_slice(), b"same".as_slice())));

    // 5. Adaptive BDP flow control: runtime resize + PING-RTT BDP auto-tuning.
    let (mut bdp_srv, mut wire) = (H2Connection::new(H2Config::new().with_window_update_threshold(32_768)), Vec::new());
    bdp_srv.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    bdp_srv.send_bdp_ping(1_000, *b"bdpprobe", &mut wire).unwrap();
    assert!(matches!(parse_frame(&wire, MIN_MAX_FRAME_SIZE).unwrap().0, Frame::Ping { ack: false, opaque_data } if opaque_data == *b"bdpprobe"));
    for _ in 0..4 {
        bdp_srv.feed_frame(&data_f(1, false, &[b'a'; 12_000])).unwrap(); // 48_000 bytes >= 2/3 of 65_535
    }
    wire.clear();
    let new_win = bdp_srv.on_bdp_ping_ack(*b"bdpprobe", 21_000, 1_048_576, &mut wire).unwrap();
    assert_eq!(bdp_srv.last_rtt_us(), Some(20_000));
    assert_eq!(new_win, Some(131_070));
    assert!(matches!(parse_frame(&wire, MIN_MAX_FRAME_SIZE).unwrap().0, Frame::WindowUpdate { stream_id: 0, increment: 65_535 }));
    wire.clear();
    assert!(bdp_srv.set_conn_recv_window_target(262_144, &mut wire).unwrap() > 0);
    assert_eq!(bdp_srv.config().initial_connection_window_size, 262_144);
}

#[test]
fn hpack_empty_dynamic_entry_indexed_fast_path() {
    // Literal with incremental indexing (name="", value=""): 0x40, 0x00, 0x00,
    // followed by indexed header field referencing dynamic index 62 (0x80 | 62 = 0xBE).
    let mut dec = HpackDecoder::default();
    let got = decode_vec(&mut dec, &[0x40, 0x00, 0x00, 0xBE]);
    assert_eq!(got, vec![(Vec::new(), Vec::new()), (Vec::new(), Vec::new())]);
    assert_eq!((dec.dynamic_table().len(), dec.dynamic_table().size()), (1, HPACK_ENTRY_OVERHEAD));
    // Re-referencing the sole empty dynamic entry in a fresh block also exercises the indexed fast path.
    assert_eq!(decode_vec(&mut dec, &[0xBE, 0xBE]), vec![(Vec::new(), Vec::new()), (Vec::new(), Vec::new())]);
}

#[test]
fn canonical_priority_parity_aliases_and_non_exhaustive_event() {
    // 1. Compile-time type identity: StreamPriority == H2Priority == marbhttp_header_secure::ExtensiblePriority.
    let id_stream_to_ext: fn(StreamPriority) -> marbhttp_header_secure::ExtensiblePriority = |p| p;
    let id_h2_to_stream: fn(H2Priority) -> StreamPriority = |p| p;
    let id_h2_to_bin: fn(H2Priority) -> marbhttp_header_secure::binary_http::ExtensiblePriority = |p| p;
    let p = H2Priority::new(9, true);
    assert_eq!(id_stream_to_ext(id_h2_to_stream(p)), marbhttp_header_secure::ExtensiblePriority { urgency: 7, incremental: true });
    assert_eq!(id_h2_to_bin(H2Priority::DEFAULT), StreamPriority::default());
    assert_eq!(H2Priority::parse(b"u=2, i"), Some(StreamPriority { urgency: 2, incremental: true }));
    assert_eq!(H2Priority::try_parse(b"u=2\x00"), None);
    assert_eq!(H2Priority::parse_or_default(b"u=2\x00"), H2Priority::DEFAULT);
    let mut tiny = [0u8; 2];
    assert_eq!(H2Priority::new(1, false).encode(&mut SliceSink::new(&mut tiny)), Err(SinkOverflow));

    // 2. Compile-time type identity: H2ErrorScope == ErrorScope.
    let id_scope: fn(H2ErrorScope) -> ErrorScope = |s| s;
    assert_eq!(id_scope(H2Error::StreamClosed.scope()), H2ErrorScope::Stream);
    assert_eq!(id_scope(H2Error::ProtocolError.scope()), H2ErrorScope::Connection);
    assert_eq!(id_scope(H2Error::Incomplete.scope()), H2ErrorScope::Local);

    // 3. #[non_exhaustive] on H2Event: matching all current variants still requires `_` outside marbhttp-h2.
    fn event_tag(ev: &H2Event<'_>) -> &'static str {
        match ev {
            H2Event::Settings { .. } => "settings",
            H2Event::Ping { .. } => "ping",
            H2Event::WindowUpdate { .. } => "window_update",
            H2Event::GoAway { .. } => "goaway",
            H2Event::RstStream { .. } => "rst_stream",
            H2Event::Priority { .. } => "priority",
            H2Event::PriorityUpdate { .. } => "priority_update",
            H2Event::RequestHeaders { .. } => "request_headers",
            H2Event::InformationalResponse { .. } => "informational_response",
            H2Event::Response { .. } => "response",
            H2Event::Trailers { .. } => "trailers",
            H2Event::Data { .. } => "data",
            H2Event::ContinuationPending { .. } => "continuation_pending",
            H2Event::Ignored { .. } => "ignored",
            _ => "future_variant",
        }
    }
    let mut conn = H2Connection::new(H2Config::new());
    let settings_wire = set_f(&[]);
    let (ev, _) = conn.feed_frame(&settings_wire).unwrap();
    assert_eq!(event_tag(&ev), "settings");
}

#[test]
fn cycle19_wave2_strict_config_scheduler_blocked_and_zero_clone_fallback() {
    // 1. H2Config::strict() enforces RFC 9113 §3.4/§3.5 client preface + mandatory initial SETTINGS.
    let strict_cfg = H2Config::strict();
    assert!(strict_cfg.require_preface);
    let mut srv = H2Connection::new(strict_cfg);
    let req_blk = encode_req(&mut HpackEncoder::new(0), &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"strict.test"), (b":path", b"/")]);
    assert_eq!(srv.feed_frame(&set_f(&[])), Err(H2Error::InvalidPreface));
    srv.feed_preface(CLIENT_PREFACE).unwrap();
    assert_eq!(srv.feed_frame(&hdr_f(1, true, true, &req_blk)), Err(H2Error::ProtocolError));
    srv.feed_frame(&set_f(&[])).unwrap();
    assert!(matches!(srv.feed_frame(&hdr_f(1, true, true, &req_blk)), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));

    // 2. Allocation-free PriorityScheduler: blocked high-priority streams across multiple buckets
    // never starve lower-priority ready streams, survive all-blocked scans, and resume when unblocked.
    let mut conn = H2Connection::new(H2Config::new());
    for (sid, u, inc) in [(1u32, 0u8, false), (3, 0, true), (5, 1, false), (7, 3, true), (9, 5, false)] {
        conn.feed_frame(&hdr_f(sid, true, true, &req_blk)).unwrap();
        assert!(conn.set_stream_priority(sid, StreamPriority::new(u, inc)));
    }
    let mut sched = PriorityScheduler::new();
    for sid in [1u32, 3, 5, 7, 9] {
        sched.push(sid, conn.stream_priority(sid));
    }
    // Block all streams via SETTINGS_INITIAL_WINDOW_SIZE = 0, then unblock only lower-priority 7 & 9.
    conn.feed_frame(&set_f(&[Setting { id: SettingId::InitialWindowSize, value: 0 }])).unwrap();
    assert_eq!(sched.next_stream(&conn, true), None);
    assert!(!sched.is_empty());
    conn.feed_frame(&wu_f(7, 512)).unwrap();
    conn.feed_frame(&wu_f(9, 512)).unwrap();
    // Urgency 0 (streams 1, 3) and urgency 1 (stream 5) are blocked; urgency 3 (stream 7) must be served first.
    assert_eq!(sched.next_stream(&conn, true), Some(7));
    assert_eq!(sched.next_stream(&conn, false), Some(7));
    // Now stream 7 is dequeued; urgency 5 (stream 9) must be served while 1, 3, 5 remain blocked.
    assert_eq!(sched.next_stream(&conn, true), Some(9));
    // Reprioritize stream 5 in conn from u=1 to u=0 while still blocked, and unblock stream 3 (u=0).
    assert!(conn.set_stream_priority(5, StreamPriority::new(0, false)));
    conn.feed_frame(&wu_f(3, 512)).unwrap();
    assert_eq!(sched.next_stream(&conn, true), Some(3));
    // Unblock stream 1 (u=0) and stream 5 (u=0): both must take precedence over stream 9 (u=5).
    conn.feed_frame(&wu_f(1, 512)).unwrap();
    conn.feed_frame(&wu_f(5, 512)).unwrap();
    let first = sched.next_stream(&conn, false).unwrap();
    let second = sched.next_stream(&conn, false).unwrap();
    let third = sched.next_stream(&conn, false).unwrap();
    let mut high = [first, second, third];
    high.sort_unstable();
    assert_eq!(high, [1, 3, 5]);
    assert_eq!(sched.next_stream(&conn, false), Some(9));
    assert_eq!(sched.next_stream(&conn, true), None);
    assert!(sched.is_empty());

    // 3. Zero-clone SliceSink fallback rollback + HPACK dynamic table sync across client/server.
    let mut cli = H2Connection::new_client(H2Config::new());
    let mut srv2 = H2Connection::new(H2Config::new());
    let mut wire = Vec::new();
    // Warm the client's outbound HPACK dynamic table with a normal Vec request.
    let s1 = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"sync.test"), (b":path", b"/warm"), (b"x-warm", b"value-1")], true, &mut wire).unwrap();
    assert_eq!(s1, 1);
    let (ev1, _) = srv2.feed_frame(&wire).unwrap();
    assert!(matches!(ev1, H2Event::RequestHeaders { stream_id: 1, .. }));
    // Shrink peer header table size to queue a pending HPACK dynamic table size update.
    cli.feed_frame(&set_f(&[Setting { id: SettingId::HeaderTableSize, value: 1024 }])).unwrap();
    // Trigger tight SliceSink fallback that fails with BufferTooSmall (must NOT corrupt HPACK or consume pending size update).
    let req2: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"sync.test"), (b":path", b"/fallback"), (b"x-warm", b"value-1"), (b"x-extra", b"new-header")];
    let mut tiny = [0u8; 12];
    assert_eq!(cli.send_request(req2, true, &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));
    // Now trigger tight SliceSink fallback that SUCCEEDS (size < conservative max_wire, but >= actual encoded bytes).
    let mut tight = [0u8; 96];
    let mut sink = SliceSink::new(&mut tight);
    let s2 = cli.send_request(req2, true, &mut sink).unwrap();
    assert_eq!(s2, 3);
    let (ev2, n2) = srv2.feed_frame(sink.as_slice()).unwrap();
    assert_eq!(n2, sink.as_slice().len());
    assert!(matches!(ev2, H2Event::RequestHeaders { stream_id: 3, .. }));
    assert!(srv2.header_scratch().iter().any(|(k, v)| k == b"x-extra" && v == b"new-header"));
    // Follow up with a third request on Vec to confirm encoder & decoder remain 100% synchronized.
    wire.clear();
    let s3 = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"sync.test"), (b":path", b"/after"), (b"x-warm", b"value-1")], true, &mut wire).unwrap();
    assert_eq!(s3, 5);
    let (ev3, _) = srv2.feed_frame(&wire).unwrap();
    assert!(matches!(ev3, H2Event::RequestHeaders { stream_id: 5, .. }));
    assert!(srv2.header_scratch().iter().any(|(k, v)| k == b"x-warm" && v == b"value-1"));
}

#[test]
fn cycle19_wave3_goaway_refused_streams_keep_draining_conn_alive() {
    let mut enc = HpackEncoder::default();
    let req = encode_req(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"drain.test"), (b":path", b"/upload")]);
    let trailers = encode_req(&mut enc, &[(b"x-checksum", b"abc123")]);
    let mut srv = H2Connection::new(H2Config::new());
    let mut out = Vec::new();

    // Open active draining stream 1, then send GOAWAY(last_stream_id = 1).
    assert!(matches!(srv.feed_frame(&hdr_f(1, false, true, &req)).unwrap().0, H2Event::RequestHeaders { stream_id: 1, .. }));
    srv.send_goaway(1, ErrorCode::NoError, b"draining", &mut out).unwrap();

    // Peer pipelines stream 3 (> last_stream_id) HEADERS + DATA + WINDOW_UPDATE + RST_STREAM + trailers.
    let err = srv.feed_frame(&hdr_f(3, false, true, &req)).unwrap_err();
    assert_eq!((err, err.scope(), err.error_code()), (H2Error::RefusedStream, ErrorScope::Stream, ErrorCode::RefusedStream));
    assert_eq!(srv.last_stream_error().map(|e| (e.stream_id, e.error_code)), Some((3, ErrorCode::RefusedStream)));

    // Follow-up DATA on refused stream 3 must be ignored (not fatal ProtocolError) while counting toward connection flow control.
    let before_win = srv.conn_recv_window();
    assert_eq!(srv.feed_frame(&data_f(3, false, b"pipelined-body")).unwrap().0, H2Event::Ignored { frame_type: FrameType::Data, stream_id: 3 });
    assert_eq!(srv.conn_recv_window(), before_win - 14);

    // Follow-up WINDOW_UPDATE and RST_STREAM on refused stream 3 must not abort the draining connection.
    assert_eq!(srv.feed_frame(&wu_f(3, 1024)).unwrap().0, H2Event::WindowUpdate { stream_id: 3, increment: 1024 });
    assert_eq!(srv.feed_frame(&rst_f(3)).unwrap().0, H2Event::RstStream { stream_id: 3, error_code: ErrorCode::Cancel });

    // Server can also explicitly send RST_STREAM(REFUSED_STREAM) for stream 5 > last_stream_id, and follow-up HEADERS/DATA are ignored cleanly.
    out.clear();
    assert_eq!(srv.feed_frame(&hdr_f(5, false, true, &req)), Err(H2Error::RefusedStream));
    assert!(srv.send_rst_stream(5, ErrorCode::RefusedStream, &mut out).unwrap() > 0);
    assert_eq!(srv.feed_frame(&hdr_f(5, true, true, &trailers)).unwrap().0, H2Event::Ignored { frame_type: FrameType::Headers, stream_id: 5 });
    assert_eq!(srv.feed_frame(&data_f(5, true, b"tail")).unwrap().0, H2Event::Ignored { frame_type: FrameType::Data, stream_id: 5 });

    // Active draining stream 1 must remain completely healthy and complete cleanly.
    assert_eq!(srv.feed_frame(&data_f(1, true, b"active-payload")).unwrap().0, H2Event::Data { stream_id: 1, data: b"active-payload", end_stream: true });
    out.clear();
    srv.send_response(1, &[(b":status", b"200")], true, &mut out).unwrap();
    assert!(srv.is_drained());
}

#[test]
fn cycle19_wave3_conn_flow_control_bdp_1xx_priority_and_h2c() {
    // 1. Shrinking connection receive window target must shrink coalesced threshold (no stall) and drain excess credit without peer overflow on re-grow.
    let mut srv = H2Connection::new(H2Config::new().with_window_update_threshold(32_768));
    let mut wire = Vec::new();
    let blk = std_req(b"POST", b"/flow");
    srv.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();

    // Grow to 262_144 (emits WINDOW_UPDATE for 196_609, threshold -> 131_072).
    assert!(srv.set_conn_recv_window_target(262_144, &mut wire).unwrap() > 0);
    assert_eq!((srv.conn_recv_window(), srv.config().window_update_threshold), (262_144, 131_072));
    // Shrink back to 65_535: threshold must shrink to 32_767 (not remain 131_072!).
    wire.clear();
    assert_eq!(srv.set_conn_recv_window_target(65_535, &mut wire).unwrap(), 0);
    assert_eq!((srv.config().initial_connection_window_size, srv.config().window_update_threshold), (65_535, 32_767));
    // Re-growing to 262_144 before draining must NOT emit another WINDOW_UPDATE (no peer window overflow).
    assert_eq!(srv.set_conn_recv_window_target(262_144, &mut wire).unwrap(), 0);
    assert_eq!(srv.conn_recv_window(), 262_144);
    // Shrink again to 65_535, consume data in chunks, verify excess credit is absorbed and coalesced updates resume cleanly at 65_535.
    assert_eq!(srv.set_conn_recv_window_target(65_535, &mut wire).unwrap(), 0);
    srv.feed_frame(&set_f(&[Setting { id: SettingId::InitialWindowSize, value: 65_535 }])).unwrap();
    for _ in 0..4 {
        srv.feed_frame(&data_f(1, false, &[b'x'; 16_000])).unwrap();
        wire.clear();
        srv.release_capacity(1, 16_000, &mut wire).unwrap();
    }
    // After 64_000 bytes consumed out of 196_609 excess, conn_recv_window drained to 198_144 (no conn WU emitted yet).
    assert_eq!(srv.conn_recv_window(), 262_144 - 64_000);
    // Pre-settings resize on a connection with initial_connection_window_size > 65_535 must not desync with send_local_settings.
    let (mut cli_pre, mut srv_pre, mut c2s) = (H2Connection::new_client(H2Config::new().with_initial_connection_window_size(200_000)), H2Connection::new(H2Config::new()), Vec::new());
    cli_pre.set_conn_recv_window_target(120_000, &mut c2s).unwrap();
    cli_pre.send_local_settings(&mut c2s).unwrap();
    let mut pos = 0usize;
    while pos < c2s.len() {
        let (_, n) = srv_pre.feed_frame(&c2s[pos..]).unwrap();
        pos += n;
    }
    assert_eq!((cli_pre.conn_recv_window(), srv_pre.conn_send_window()), (120_000, 120_000));

    // 2. Transactional BDP ping ACK: BufferTooSmall must not clear ping_in_flight or mutate last_rtt_us.
    let mut bdp = H2Connection::new(H2Config::new());
    let mut out = Vec::new();
    bdp.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    bdp.send_bdp_ping(1_000, *b"bdptxn01", &mut out).unwrap();
    for _ in 0..4 {
        bdp.feed_frame(&data_f(1, false, &[b'b'; 12_000])).unwrap();
    }
    let mut tiny = [0u8; 4];
    assert_eq!(bdp.on_bdp_ping_ack(*b"bdptxn01", 11_000, 1_048_576, &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));
    assert_eq!(bdp.last_rtt_us(), None);
    // Retrying with a sufficient sink must succeed and update RTT + window.
    out.clear();
    assert_eq!(bdp.on_bdp_ping_ack(*b"bdptxn01", 11_000, 1_048_576, &mut out).unwrap(), Some(131_070));
    assert_eq!(bdp.last_rtt_us(), Some(10_000));

    // 3. 1xx informational response with END_STREAM is stream-scoped (StreamProtocolError), leaving sibling streams healthy.
    let (mut cli, mut enc, mut c_out) = (H2Connection::new_client(H2Config::new()), HpackEncoder::default(), Vec::new());
    let s1 = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/1")], true, &mut c_out).unwrap();
    let s3 = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/3")], true, &mut c_out).unwrap();
    let r103 = encode_req(&mut enc, &[(b":status", b"103")]);
    let r200 = encode_req(&mut enc, &[(b":status", b"200")]);
    let err_1xx = cli.feed_frame(&hdr_f(s1, true, true, &r103)).unwrap_err();
    assert_eq!((err_1xx, err_1xx.scope(), err_1xx.error_code()), (H2Error::StreamProtocolError, ErrorScope::Stream, ErrorCode::ProtocolError));
    assert_eq!(cli.last_stream_error().map(|e| (e.stream_id, e.error_code)), Some((s1, ErrorCode::ProtocolError)));
    assert!(matches!(cli.feed_frame(&hdr_f(s3, true, true, &r200)).unwrap().0, H2Event::Response { stream_id: 3, head, end_stream: true } if head.status == 200));

    // 4. RFC 9218 role check: server MUST NOT send PRIORITY_UPDATE.
    let mut role_srv = H2Connection::new(H2Config::new());
    out.clear();
    assert_eq!(role_srv.send_priority_update(1, b"u=1, i", &mut out), Err(H2Error::ProtocolError));
    assert!(out.is_empty());

    // 5. h2c upgrade honors Priority header on stream 1 and rejects underscore-obscured hop-by-hop headers.
    let h2c_prio = b"GET /prio HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nPriority: u=1, i\r\n\r\n";
    let (h2c_conn, _, consumed) = H2Connection::from_h2c_upgrade(H2Config::new(), h2c_prio).unwrap();
    assert_eq!((consumed, h2c_conn.stream_priority(1)), (h2c_prio.len(), StreamPriority::new(1, true)));

    for bad_hdr in [b"Keep_Alive: timeout=5".as_slice(), b"Proxy_Connection: keep-alive", b"T_E: gzip", b"Keep__Alive: timeout=5"] {
        let mut req = b"GET /sec HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n".to_vec();
        req.extend_from_slice(bad_hdr);
        req.extend_from_slice(b"\r\n\r\n");
        assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &req).unwrap_err(), H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName));
    }
}

#[test]
fn cycle19_wave4_frame_byte_count_recovery_on_stream_errors() {
    // 1. Concatenated stream with a stream-level header error on stream 3 (with HPACK dynamic table mutation)
    //    must report exact consumed frame bytes so subsequent frames on stream 1 and stream 5 stay synchronized.
    let mut enc = HpackEncoder::default();
    let req1 = encode_req(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"sync.test"), (b":path", b"/s1"), (b"x-shared", b"dyn-val")]);
    let bad3 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"sync.test"), (b":path", b"/s3"), (b"connection", b"keep-alive"), (b"x-from-s3", b"must-stay-in-hpack")]);
    let req5 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"sync.test"), (b":path", b"/s5"), (b"x-from-s3", b"must-stay-in-hpack")]);

    let f_s1_hdr = hdr_f(1, false, true, &req1);
    let f_s3_bad = hdr_f(3, true, true, &bad3);
    let f_s1_data = data_f(1, true, b"hello-s1");
    let f_s5_hdr = hdr_f(5, true, true, &req5);

    let mut wire = Vec::new();
    wire.extend_from_slice(&f_s1_hdr);
    wire.extend_from_slice(&f_s3_bad);
    wire.extend_from_slice(&f_s1_data);
    wire.extend_from_slice(&f_s5_hdr);

    let mut srv = H2Connection::new(H2Config::new());
    let mut pos = 0usize;

    // Stream 1 HEADERS succeeds.
    let (ev, n) = srv.feed_frame(&wire[pos..]).unwrap();
    assert!(matches!(ev, H2Event::RequestHeaders { stream_id: 1, end_stream: false, .. }));
    assert_eq!((n, srv.last_consumed_frame_len()), (f_s1_hdr.len(), f_s1_hdr.len()));
    pos += n;

    // Stream 3 HEADERS fails with stream-scoped ForbiddenHeader; caller recovers exact frame length and sends RST_STREAM.
    let err = srv.feed_frame(&wire[pos..]).unwrap_err();
    assert_eq!((err, err.scope()), (H2Error::ForbiddenHeader, ErrorScope::Stream));
    assert_eq!(srv.last_consumed_frame_len(), f_s3_bad.len());
    let ctx = srv.take_last_stream_error().unwrap();
    assert_eq!((ctx.stream_id, ctx.error_code, ctx.error), (3, ErrorCode::ProtocolError, H2Error::ForbiddenHeader));
    let mut rst_out = Vec::new();
    srv.send_rst_stream(ctx.stream_id, ctx.error_code, &mut rst_out).unwrap();
    assert!(!rst_out.is_empty());
    pos += srv.last_consumed_frame_len();

    // Stream 1 DATA and Stream 5 HEADERS (referencing HPACK entry inserted by stream 3) decode cleanly.
    let (ev, n) = srv.feed_frame(&wire[pos..]).unwrap();
    assert_eq!((ev, n), (H2Event::Data { stream_id: 1, data: b"hello-s1", end_stream: true }, f_s1_data.len()));
    pos += n;
    let (ev, n) = srv.feed_frame(&wire[pos..]).unwrap();
    assert!(matches!(ev, H2Event::RequestHeaders { stream_id: 5, end_stream: true, .. }));
    assert_eq!(n, f_s5_hdr.len());
    assert!(srv.header_scratch().iter().any(|(k, v)| k == b"x-from-s3" && v == b"must-stay-in-hpack"));
    assert_eq!(pos + n, wire.len());

    // 2. feed_frame_with_consumed on parse_frame-level stream errors (zero-increment WINDOW_UPDATE, bad PRIORITY) and Incomplete.
    let mut srv2 = H2Connection::new(H2Config::new());
    let mut enc2 = HpackEncoder::new(0);
    let r1 = encode_req(&mut enc2, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/1")]);
    let r3 = encode_req(&mut enc2, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/3"), (b"content-length", b"4")]);
    let r5 = encode_req(&mut enc2, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/5")]);
    srv2.feed_frame(&hdr_f(1, false, true, &r1)).unwrap();
    srv2.feed_frame(&hdr_f(3, false, true, &r3)).unwrap();

    // Raw zero-increment WINDOW_UPDATE on stream 3 (13 bytes) + bad PRIORITY (len=3, 12 bytes) + DATA on stream 1 + HEADERS on stream 5.
    let raw_wu0_s3: [u8; 13] = [0, 0, 4, FrameType::WindowUpdate.as_u8(), 0, 0, 0, 0, 3, 0, 0, 0, 0];
    let raw_bad_prio_s3: [u8; 12] = [0, 0, 3, FrameType::Priority.as_u8(), 0, 0, 0, 0, 3, 0, 0, 0];
    let f_d1 = data_f(1, true, b"ok1");
    let f_h5 = hdr_f(5, true, true, &r5);
    let mut w2 = Vec::new();
    w2.extend_from_slice(&raw_wu0_s3);
    w2.extend_from_slice(&raw_bad_prio_s3);
    w2.extend_from_slice(&f_d1);
    w2.extend_from_slice(&f_h5);

    let mut p2 = 0usize;
    assert_eq!(srv2.feed_frame_with_consumed(&w2[p2..]), Err((H2Error::StreamProtocolError, 13)));
    p2 += 13;
    assert_eq!(srv2.feed_frame_with_consumed(&w2[p2..]), Err((H2Error::StreamFrameSizeError, 12)));
    p2 += 12;
    let (ev, n) = srv2.feed_frame_with_consumed(&w2[p2..]).unwrap();
    assert_eq!((ev, n), (H2Event::Data { stream_id: 1, data: b"ok1", end_stream: true }, f_d1.len()));
    p2 += n;
    let (ev, n) = srv2.feed_frame_with_consumed(&w2[p2..]).unwrap();
    assert!(matches!(ev, H2Event::RequestHeaders { stream_id: 5, end_stream: true, .. }));
    assert_eq!(p2 + n, w2.len());

    // Incomplete input must report 0 consumed bytes.
    assert_eq!(srv2.feed_frame_with_consumed(&f_h5[..4]), Err((H2Error::Incomplete, 0)));
    assert_eq!(srv2.last_consumed_frame_len(), 0);
}

#[test]
fn cycle19_wave4_outbound_header_validation_transactional() {
    let mut cli = H2Connection::new_client(H2Config::new());
    let mut srv = H2Connection::new(H2Config::new());
    let mut c2s = Vec::new();
    let mut s2c = Vec::new();

    // Warm client & server HPACK dynamic tables.
    let s1 = cli.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"val.test"), (b":path", b"/init"), (b"x-warm", b"v1"), (b"te", b"trailers")], false, &mut c2s).unwrap();
    assert_eq!(s1, 1);
    assert!(matches!(srv.feed_frame(&c2s).unwrap().0, H2Event::RequestHeaders { stream_id: 1, .. }));

    // Rejected outbound requests MUST NOT mutate HPACK dynamic table, stream IDs, or output buffer.
    type HdrCase<'a> = (&'a [(&'a [u8], &'a [u8])], H2Error);
    let bad_requests: &[HdrCase<'_>] = &[
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"X-Upper", b"1")], H2Error::InvalidHeaderName),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"", b"1")], H2Error::InvalidHeaderName),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"bad name", b"1")], H2Error::InvalidHeaderName),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-v", b"a\r\nb")], H2Error::InvalidHeaderValue),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-v", b"a\nb")], H2Error::InvalidHeaderValue),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-v", b"a\0b")], H2Error::InvalidHeaderValue),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-v", b" leading")], H2Error::InvalidHeaderValue),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-v", b"trailing ")], H2Error::InvalidHeaderValue),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"connection", b"close")], H2Error::ForbiddenHeader),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"keep-alive", b"timeout=5")], H2Error::ForbiddenHeader),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"proxy-connection", b"keep-alive")], H2Error::ForbiddenHeader),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"transfer-encoding", b"chunked")], H2Error::ForbiddenHeader),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"upgrade", b"websocket")], H2Error::ForbiddenHeader),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"te", b"gzip")], H2Error::ForbiddenHeader),
        (&[(b":scheme", b"https"), (b":path", b"/")], H2Error::InvalidPseudoHeader),
        (&[(b":method", b"GET"), (b":path", b"/")], H2Error::InvalidPseudoHeader),
        (&[(b":method", b"GET"), (b":scheme", b"https")], H2Error::InvalidPseudoHeader),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"")], H2Error::InvalidPseudoHeader),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":unknown", b"1")], H2Error::InvalidPseudoHeader),
        (&[(b":method", b"GET"), (b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/")], H2Error::InvalidPseudoHeader),
        (&[(b"x-first", b"1"), (b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")], H2Error::InvalidPseudoHeader),
        (&[(b":method", b"CONNECT"), (b":scheme", b"https"), (b":authority", b"ex.com:443"), (b":path", b"/")], H2Error::InvalidPseudoHeader),
        (&[(b":method", b"CONNECT")], H2Error::InvalidPseudoHeader),
    ];
    for &(hdrs, exp) in bad_requests {
        c2s.clear();
        assert_eq!(cli.send_request(hdrs, true, &mut c2s), Err(exp));
        assert!(c2s.is_empty());
        let with_modes: Vec<_> = hdrs.iter().map(|&(n, v)| (n, v, IndexingMode::Indexed)).collect();
        assert_eq!(cli.send_request_with_modes(&with_modes, true, &mut c2s), Err(exp));
        assert!(c2s.is_empty());
    }
    // Next valid request must still be stream 3 and decode cleanly on server (HPACK untouched).
    c2s.clear();
    let s3 = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"val.test"), (b":path", b"/ok"), (b"x-warm", b"v1")], true, &mut c2s).unwrap();
    assert_eq!(s3, 3);
    assert!(matches!(srv.feed_frame(&c2s).unwrap().0, H2Event::RequestHeaders { stream_id: 3, .. }));
    assert!(srv.header_scratch().iter().any(|(k, v)| k == b"x-warm" && v == b"v1"));

    // Rejected outbound responses & informational responses MUST NOT mutate server HPACK or stream state.
    let bad_responses: &[HdrCase<'_>] = &[
        (&[(b"content-type", b"text/plain")], H2Error::InvalidPseudoHeader),
        (&[(b":status", b"200"), (b":status", b"201")], H2Error::InvalidPseudoHeader),
        (&[(b":status", b"99")], H2Error::InvalidPseudoHeader),
        (&[(b":status", b"600")], H2Error::InvalidPseudoHeader),
        (&[(b":status", b"101")], H2Error::InvalidPseudoHeader),
        (&[(b":status", b"103")], H2Error::InvalidPseudoHeader),
        (&[(b"x-a", b"1"), (b":status", b"200")], H2Error::InvalidPseudoHeader),
        (&[(b":status", b"200"), (b"Content-Type", b"text/plain")], H2Error::InvalidHeaderName),
        (&[(b":status", b"200"), (b"x-bad", b"a\rb")], H2Error::InvalidHeaderValue),
        (&[(b":status", b"200"), (b"connection", b"keep-alive")], H2Error::ForbiddenHeader),
        (&[(b":status", b"200"), (b"transfer-encoding", b"chunked")], H2Error::ForbiddenHeader),
    ];
    for &(hdrs, exp) in bad_responses {
        s2c.clear();
        assert_eq!(srv.send_response(1, hdrs, false, &mut s2c), Err(exp));
        assert!(s2c.is_empty());
    }
    assert_eq!(srv.send_informational_response(1, &[(b":status", b"103"), (b"Link", b"</a.css>")], &mut s2c), Err(H2Error::InvalidHeaderName));
    assert_eq!(srv.send_informational_response(1, &[(b":status", b"103"), (b"connection", b"keep-alive")], &mut s2c), Err(H2Error::ForbiddenHeader));
    assert_eq!(srv.send_informational_response(1, &[(b":status", b"103"), (b"x-v", b"bad\0val")], &mut s2c), Err(H2Error::InvalidHeaderValue));
    assert!(s2c.is_empty());

    // Valid response succeeds and decodes cleanly on client.
    srv.send_response(1, &[(b":status", b"200"), (b"x-srv", b"ok")], false, &mut s2c).unwrap();
    assert!(matches!(cli.feed_frame(&s2c).unwrap().0, H2Event::Response { stream_id: 1, head, end_stream: false } if head.status == 200));

    // Rejected outbound trailers MUST NOT mutate HPACK or close stream.
    let bad_trailers: &[HdrCase<'_>] = &[
        (&[(b":status", b"200")], H2Error::InvalidPseudoHeader),
        (&[(b"X-Sig", b"abc")], H2Error::InvalidHeaderName),
        (&[(b"x-sig", b"abc\n")], H2Error::InvalidHeaderValue),
        (&[(b"connection", b"close")], H2Error::ForbiddenHeader),
        (&[(b"te", b"trailers")], H2Error::ForbiddenHeader),
        (&[(b"content-length", b"0")], H2Error::ForbiddenHeader),
        (&[(b"host", b"val.test")], H2Error::ForbiddenHeader),
    ];
    for &(hdrs, exp) in bad_trailers {
        s2c.clear();
        assert_eq!(srv.send_trailers(1, hdrs, &mut s2c), Err(exp));
        assert!(s2c.is_empty());
    }
    s2c.clear();
    srv.send_trailers(1, &[(b"x-sig", b"valid")], &mut s2c).unwrap();
    assert_eq!(cli.feed_frame(&s2c).unwrap().0, H2Event::Trailers { stream_id: 1 });
}

#[test]
fn cycle19_wave4_data_ready_o1_priority_scheduling() {
    let mut srv = H2Connection::new(H2Config::new());
    let blk = std_req(b"GET", b"/sched");
    for (sid, prio) in [(1u32, StreamPriority::new(0, false)), (3, StreamPriority::new(3, false)), (5, StreamPriority::new(1, true)), (7, StreamPriority::new(1, true))] {
        srv.feed_frame(&hdr_f(sid, true, true, &blk)).unwrap();
        assert!(srv.set_stream_priority(sid, prio));
    }

    // Initially no stream is data-ready: next_writable_stream still returns u=0 stream 1, next_ready_writable_stream is None.
    assert_eq!(srv.next_writable_stream(), Some(1));
    assert_eq!(srv.next_ready_writable_stream(), None);
    assert!(!srv.set_stream_data_ready(99, true));
    assert!(!srv.is_stream_data_ready(99));

    // Mark urgency-3 stream 3 data-ready while urgency-0 stream 1 stays idle: stream 1 MUST NOT starve stream 3.
    assert!(srv.set_stream_data_ready(3, true));
    assert!(srv.is_stream_data_ready(3));
    assert_eq!(srv.next_writable_stream(), Some(1));
    assert_eq!(srv.next_ready_writable_stream(), Some(3));

    // Mark urgency-1 incremental streams 5 & 7 data-ready: urgency 1 preempts urgency 3, and send_data rotates 5 <-> 7.
    assert!(srv.set_stream_data_ready(5, true));
    assert!(srv.set_stream_data_ready(7, true));
    assert_eq!(srv.next_ready_writable_stream(), Some(5));
    let mut out = Vec::new();
    srv.send_response(5, &[(b":status", b"200")], false, &mut out).unwrap();
    srv.send_response(7, &[(b":status", b"200")], false, &mut out).unwrap();
    srv.send_data(5, b"chunk", false, &mut out).unwrap();
    assert_eq!(srv.next_ready_writable_stream(), Some(7));
    srv.send_data(7, b"chunk", false, &mut out).unwrap();
    assert_eq!(srv.next_ready_writable_stream(), Some(5));

    // Toggling stream 1 (u=0) data-ready immediately preempts urgency 1; clearing it restores stream 5.
    assert!(srv.set_stream_data_ready(1, true));
    assert_eq!(srv.next_ready_writable_stream(), Some(1));
    assert!(srv.set_stream_data_ready(1, false));
    assert_eq!(srv.next_ready_writable_stream(), Some(5));

    // Reprioritizing data-ready stream 3 from u=3 to u=0 moves it to head of ready_writable in O(1).
    assert!(srv.set_stream_priority(3, StreamPriority::new(0, false)));
    assert_eq!(srv.next_ready_writable_stream(), Some(3));

    // Blocking all send windows via SETTINGS_INITIAL_WINDOW_SIZE = 0 removes all streams; WINDOW_UPDATE restores only data-ready ones.
    srv.feed_frame(&set_f(&[Setting { id: SettingId::InitialWindowSize, value: 0 }])).unwrap();
    assert_eq!(srv.next_ready_writable_stream(), None);
    srv.feed_frame(&wu_f(1, 1024)).unwrap(); // stream 1 is NOT data-ready
    assert_eq!(srv.next_ready_writable_stream(), None);
    srv.feed_frame(&wu_f(7, 1024)).unwrap(); // stream 7 IS data-ready
    assert_eq!(srv.next_ready_writable_stream(), Some(7));
    srv.feed_frame(&wu_f(3, 1024)).unwrap(); // stream 3 IS data-ready with u=0
    assert_eq!(srv.next_ready_writable_stream(), Some(3));

    // Closing stream 3 unlinks it from ready_writable cleanly.
    srv.close_local(3);
    assert_eq!(srv.next_ready_writable_stream(), Some(7));
}

#[test]
fn cycle19_wave4_stream_level_bdp_auto_tuning() {
    // 1. Default config (bdp_auto_tune_stream_window = false) only scales connection window (100% backward compatible).
    let mut srv_default = H2Connection::new(H2Config::new());
    let blk = std_req(b"POST", b"/bdp");
    let mut out = Vec::new();
    srv_default.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    srv_default.send_bdp_ping(1_000, *b"defbdp01", &mut out).unwrap();
    for _ in 0..4 {
        srv_default.feed_frame(&data_f(1, false, &[b'a'; 12_000])).unwrap();
    }
    out.clear();
    assert_eq!(srv_default.on_bdp_ping_ack(*b"defbdp01", 11_000, 1_048_576, &mut out).unwrap(), Some(131_070));
    assert_eq!(srv_default.pending_settings_acks(), 0);
    assert_eq!(out.len(), 13); // Only 13-byte WINDOW_UPDATE frame.

    // 2. Enabled stream-level BDP auto-tuning scales BOTH connection window and SETTINGS_INITIAL_WINDOW_SIZE transactionally.
    let mut srv = H2Connection::new(H2Config::new().with_bdp_auto_tune_stream_window(true));
    let mut cli = H2Connection::new_client(H2Config::new());
    let mut c2s = Vec::new();
    let mut s2c = Vec::new();

    let s1 = cli.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"bdp.test"), (b":path", b"/upload")], false, &mut c2s).unwrap();
    assert_eq!(s1, 1);
    srv.feed_frame(&c2s).unwrap();
    srv.send_bdp_ping(1_000, *b"strmbdp1", &mut s2c).unwrap();
    for _ in 0..4 {
        c2s.clear();
        cli.send_data(1, &[b'z'; 12_000], false, &mut c2s).unwrap();
        srv.feed_frame(&c2s).unwrap();
    }

    // Transactional rollback: 16B sink fits WINDOW_UPDATE (13B) but NOT WINDOW_UPDATE + SETTINGS (28B).
    let mut half_buf = [0u8; 16];
    let mut half_sink = SliceSink::new(&mut half_buf);
    let prev_conn_win = srv.conn_recv_window();
    assert_eq!(srv.on_bdp_ping_ack(*b"strmbdp1", 21_000, 1_048_576, &mut half_sink), Err(H2Error::BufferTooSmall));
    assert!(half_sink.as_slice().is_empty());
    assert_eq!((srv.conn_recv_window(), srv.pending_settings_acks(), srv.last_rtt_us()), (prev_conn_win, 0, None));

    // Retry with sufficient sink: emits WINDOW_UPDATE + SETTINGS(INITIAL_WINDOW_SIZE = 131_070).
    s2c.clear();
    assert_eq!(srv.on_bdp_ping_ack(*b"strmbdp1", 21_000, 1_048_576, &mut s2c).unwrap(), Some(131_070));
    assert_eq!((srv.pending_settings_acks(), srv.last_rtt_us()), (1, Some(20_000)));

    // Client processes both frames: stream 1 send window and remote_initial_window_size grow beyond 65_535.
    let mut pos = 0usize;
    let mut saw_wu = false;
    let mut saw_settings = false;
    while pos < s2c.len() {
        let (ev, n) = cli.feed_frame(&s2c[pos..]).unwrap();
        match ev {
            H2Event::WindowUpdate { stream_id: 0, increment } => {
                assert_eq!(increment, 131_070 - DEFAULT_INITIAL_WINDOW_SIZE);
                saw_wu = true;
            }
            H2Event::Settings { ack: false } => saw_settings = true,
            _ => unreachable!("unexpected event: {ev:?}"),
        }
        pos += n;
    }
    assert!(saw_wu && saw_settings);
    assert_eq!(cli.remote_initial_window_size(), 131_070);
    assert_eq!(cli.stream_send_window(1), Some(131_070 - 48_000));

    // Client ACKs SETTINGS -> server updates config.initial_window_size and active stream 1 recv_window.
    c2s.clear();
    cli.send_settings_ack(&mut c2s).unwrap();
    srv.feed_frame(&c2s).unwrap();
    assert_eq!((srv.config().initial_window_size, srv.stream_recv_window(1), srv.pending_settings_acks()), (131_070, Some(131_070 - 48_000), 0));

    // 3. RFC 9113 §6.9.2 overflow safety: an active stream with a very large recv_window clamps SETTINGS_INITIAL_WINDOW_SIZE.
    s2c.clear();
    let cur_s1 = srv.stream_recv_window(1).unwrap() as u32;
    let boost = MAX_WINDOW_SIZE - cur_s1 - 1_000;
    srv.send_window_update(1, boost, &mut s2c).unwrap();
    assert_eq!(srv.stream_recv_window(1), Some((MAX_WINDOW_SIZE - 1_000) as i64));
    s2c.clear();
    assert!(srv.set_stream_recv_window_target(MAX_WINDOW_SIZE, &mut s2c).unwrap() > 0);
    // Applying the ACK must succeed without WindowOverflow and leave stream 1 at exactly MAX_WINDOW_SIZE.
    srv.feed_frame(&set_ack_f()).unwrap();
    assert_eq!(srv.stream_recv_window(1), Some(MAX_WINDOW_SIZE as i64));
    assert_eq!(srv.config().initial_window_size, 131_070 + 1_000);
}

#[test]
fn hpack_short_block_leading_table_size_updates() {
    let mut sc = HeaderBlockScratch::new();
    let large_limit = 1usize << 20;

    // 1. Leading size-0 update on a short block evicts dynamic entries and still decodes following indexed headers.
    let mut dec = HpackDecoder::new(4096);
    let seed = hex("4003 782d 6101 31"); // literal incremental: x-a: 1
    dec.decode_into(&seed, &mut sc, large_limit).unwrap();
    assert_eq!(dec.dynamic_table().len(), 1);
    dec.decode_into(&[0x20, 0x82, 0x86], &mut sc, large_limit).unwrap();
    assert_eq!((dec.dynamic_table().max_size(), dec.dynamic_table().len()), (0, 0));
    assert_eq!(sc.iter().collect::<Vec<_>>(), vec![(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"http")]);
    // Dynamic index 62 (0xBE) was evicted by size-0 update.
    assert_eq!(dec.decode_into(&[0xBE], &mut sc, large_limit), Err(H2Error::InvalidTableIndex));

    // Size-0-only block evicts dynamic entries and decodes zero headers.
    let mut dec0 = HpackDecoder::new(4096);
    dec0.decode_into(&seed, &mut sc, large_limit).unwrap();
    assert_eq!(dec0.dynamic_table().len(), 1);
    dec0.decode_into(&[0x20], &mut sc, large_limit).unwrap();
    assert_eq!((dec0.dynamic_table().max_size(), dec0.dynamic_table().len(), sc.len()), (0, 0, 0));

    // 2. Leading size-shrink-then-grow sequence (0 -> 4096) on a short block evicts prior entries and restores capacity.
    let mut dec_sg = HpackDecoder::new(4096);
    dec_sg.decode_into(&seed, &mut sc, large_limit).unwrap();
    assert_eq!(dec_sg.dynamic_table().len(), 1);
    let mut shrink_grow = Vec::new();
    encode_int(0, 5, 0x20, &mut shrink_grow);
    encode_int(4096, 5, 0x20, &mut shrink_grow);
    shrink_grow.extend_from_slice(&[0x82, 0x84]);
    dec_sg.decode_into(&shrink_grow, &mut sc, large_limit).unwrap();
    assert_eq!((dec_sg.dynamic_table().max_size(), dec_sg.dynamic_table().len()), (4096, 0));
    assert_eq!(sc.iter().collect::<Vec<_>>(), vec![(b":method".as_slice(), b"GET".as_slice()), (b":path", b"/")]);

    // 3. Short block with leading size update + indexed + Huffman literal (nghttp2-16384-4096/story_00 case 0).
    let mut dec_ng = HpackDecoder::new(16_384);
    let ng_block = hex("3fe11f82864188f439ce75c875fa5784");
    dec_ng.decode_into(&ng_block, &mut sc, 65_536).unwrap();
    assert_eq!(dec_ng.dynamic_table().max_size(), 4096);
    assert_eq!(sc.iter().collect::<Vec<_>>(), vec![(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"http"), (b":authority", b"yahoo.co.jp"), (b":path", b"/")]);

    // 4. Mid-block dynamic table size updates, over-limit updates, and 3+ leading updates are rejected on short blocks.
    let mut dec_err = HpackDecoder::new(256);
    let mut over_limit = Vec::new();
    encode_int(512, 5, 0x20, &mut over_limit);
    over_limit.push(0x82);
    check_table! { |inp: &[u8]| dec_err.decode_into(inp, &mut sc, large_limit);
        &[0x82, 0x20] => Err(H2Error::InvalidDynamicTableSizeUpdate);
        &[0x20, 0x82, 0x20] => Err(H2Error::InvalidDynamicTableSizeUpdate);
        &[0x20, 0x20, 0x20, 0x82] => Err(H2Error::InvalidDynamicTableSizeUpdate);
        &over_limit => Err(H2Error::InvalidDynamicTableSizeUpdate);
    }
}

#[test]
fn cycle20_wave1_zero_clone_fallback_and_decoder_consistency() {
    // 1. Uninitialized outbound encoder with double pending size updates (shrink -> grow) on SliceSink rollback + retry.
    let mut cli = H2Connection::new_client(H2Config::new());
    let mut srv = H2Connection::new(H2Config::new());
    // Peer shrinks table to 256, then grows to 1024 before client has ever initialized its outbound encoder.
    cli.feed_frame(&set_f(&[Setting { id: SettingId::HeaderTableSize, value: 256 }, Setting { id: SettingId::HeaderTableSize, value: 1024 }])).unwrap();
    srv.send_settings(&[Setting { id: SettingId::HeaderTableSize, value: 256 }, Setting { id: SettingId::HeaderTableSize, value: 1024 }], &mut Vec::new()).unwrap();
    srv.feed_frame(&set_ack_f()).unwrap();

    let req1: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"zero-clone.test"), (b":path", b"/init"), (b"x-init", b"v1")];
    let mut tiny = [0u8; 10];
    assert_eq!(cli.send_request(req1, false, &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));
    assert_eq!(cli.active_stream_count(), 0);
    assert_eq!(cli.last_local_stream_id(), 0);

    // Retry with a tight SliceSink (< conservative max_wire, >= actual encoded length): must emit both pending size updates and succeed.
    let mut tight = [0u8; 96];
    let mut sink = SliceSink::new(&mut tight);
    let s1 = cli.send_request(req1, false, &mut sink).unwrap();
    assert_eq!(s1, 1);
    let (ev1, n1) = srv.feed_frame(sink.as_slice()).unwrap();
    assert_eq!(n1, sink.as_slice().len());
    assert!(matches!(ev1, H2Event::RequestHeaders { stream_id: 1, end_stream: false, .. }));
    assert!(srv.header_scratch().iter().any(|(k, v)| k == b"x-init" && v == b"v1"));

    // 2. Warm dynamic table via Vec<u8>, then test send_request_with_modes / send_response_with_modes / send_trailers_with_modes fallback rollback & sync.
    let mut wire = Vec::new();
    let s2 = cli
        .send_request_with_modes(
            &[
                (b":method", b"GET", IndexingMode::Indexed),
                (b":scheme", b"https", IndexingMode::Indexed),
                (b":authority", b"zero-clone.test", IndexingMode::Indexed),
                (b":path", b"/warm-modes", IndexingMode::Indexed),
                (b"x-shared", b"cached-value", IndexingMode::Indexed),
                (b"authorization", b"Bearer secret-tok", IndexingMode::NeverIndexed),
            ],
            false,
            &mut wire,
        )
        .unwrap();
    assert_eq!(s2, 3);
    assert!(matches!(srv.feed_frame(&wire).unwrap().0, H2Event::RequestHeaders { stream_id: 3, .. }));
    assert!(srv.header_scratch().iter_with_never_indexed().any(|(k, v, ni)| k == b"authorization" && v == b"Bearer secret-tok" && ni));

    // Failing tight SliceSink on send_request_with_modes must not mutate dynamic table or allocate stream ID.
    let modes_req: &[(&[u8], &[u8], IndexingMode)] = &[
        (b":method", b"GET", IndexingMode::Indexed),
        (b":scheme", b"https", IndexingMode::Indexed),
        (b":authority", b"zero-clone.test", IndexingMode::Indexed),
        (b":path", b"/tight-modes", IndexingMode::Indexed),
        (b"x-shared", b"cached-value", IndexingMode::Indexed),
        (b"x-no-idx", b"transient", IndexingMode::WithoutIndexing),
    ];
    assert_eq!(cli.send_request_with_modes(modes_req, true, &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));
    assert_eq!(cli.last_local_stream_id(), 3);

    // Succeeding tight SliceSink on send_request_with_modes must keep client/server HPACK state synchronized.
    let mut tight2 = [0u8; 96];
    let mut sink2 = SliceSink::new(&mut tight2);
    let s3 = cli.send_request_with_modes(modes_req, true, &mut sink2).unwrap();
    assert_eq!(s3, 5);
    assert!(matches!(srv.feed_frame(sink2.as_slice()).unwrap().0, H2Event::RequestHeaders { stream_id: 5, end_stream: true, .. }));
    assert!(srv.header_scratch().iter().any(|(k, v)| k == b"x-shared" && v == b"cached-value"));
    assert!(srv.header_scratch().iter().any(|(k, v)| k == b"x-no-idx" && v == b"transient"));

    // Server send_response_with_modes + send_trailers_with_modes rollback on tiny SliceSink, then succeed on tight SliceSink & Vec.
    let resp_modes: &[(&[u8], &[u8], IndexingMode)] = &[(b":status", b"200", IndexingMode::Indexed), (b"x-resp-tag", b"ok-1", IndexingMode::Indexed)];
    assert_eq!(srv.send_response_with_modes(3, resp_modes, false, &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));
    let mut tight_resp = [0u8; 64];
    let mut sink_resp = SliceSink::new(&mut tight_resp);
    srv.send_response_with_modes(3, resp_modes, false, &mut sink_resp).unwrap();
    assert!(matches!(cli.feed_frame(sink_resp.as_slice()).unwrap().0, H2Event::Response { stream_id: 3, end_stream: false, .. }));
    assert!(cli.header_scratch().iter().any(|(k, v)| k == b"x-resp-tag" && v == b"ok-1"));

    let trailers_modes: &[(&[u8], &[u8], IndexingMode)] = &[(b"x-digest", b"sha256=deadbeef", IndexingMode::WithoutIndexing)];
    assert_eq!(srv.send_trailers_with_modes(3, trailers_modes, &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));
    assert_eq!(srv.stream_state(3), StreamState::Open);
    let mut tight_tr = [0u8; 64];
    let mut sink_tr = SliceSink::new(&mut tight_tr);
    srv.send_trailers_with_modes(3, trailers_modes, &mut sink_tr).unwrap();
    assert!(matches!(cli.feed_frame(sink_tr.as_slice()).unwrap().0, H2Event::Trailers { stream_id: 3 }));
    assert!(cli.header_scratch().iter().any(|(k, v)| k == b"x-digest" && v == b"sha256=deadbeef"));

    // Follow-up Vec request & response confirm dynamic tables remain 100% consistent in both directions.
    wire.clear();
    let s4 = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"zero-clone.test"), (b":path", b"/final"), (b"x-shared", b"cached-value")], true, &mut wire).unwrap();
    assert_eq!(s4, 7);
    assert!(matches!(srv.feed_frame(&wire).unwrap().0, H2Event::RequestHeaders { stream_id: 7, end_stream: true, .. }));
    assert!(srv.header_scratch().iter().any(|(k, v)| k == b"x-shared" && v == b"cached-value"));

    wire.clear();
    srv.send_response(7, &[(b":status", b"200"), (b"x-resp-tag", b"ok-1")], true, &mut wire).unwrap();
    assert!(matches!(cli.feed_frame(&wire).unwrap().0, H2Event::Response { stream_id: 7, end_stream: true, .. }));
    assert!(cli.header_scratch().iter().any(|(k, v)| k == b"x-resp-tag" && v == b"ok-1"));

    // 3. Merged HPACK decode_loop: leading size update + warm indexed run + dynamic priority + literal headers.
    let mut enc = HpackEncoder::new(4096);
    let mut dec = HpackDecoder::new(4096);
    let mut sc = HeaderBlockScratch::new();
    let mut blk = Vec::new();
    enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"prio.test"), (b":path", b"/p"), (b"priority", b"u=1, i")], &mut blk);
    dec.decode_into(&blk, &mut sc, 65_536).unwrap();
    assert_eq!(sc.len(), 5);
    enc.set_max_table_size(2048);
    blk.clear();
    enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"prio.test"), (b":path", b"/p"), (b"priority", b"u=1, i"), (b"x-lit", b"after-indexed")], &mut blk);
    dec.decode_into(&blk, &mut sc, 65_536).unwrap();
    assert_eq!(dec.dynamic_table().max_size(), 2048);
    assert_eq!(sc.len(), 6);
    assert!(sc.iter().any(|(k, v)| k == b"priority" && v == b"u=1, i"));
    assert!(sc.iter().any(|(k, v)| k == b"x-lit" && v == b"after-indexed"));
}
