#[path = "common/b64.rs"]
mod b64;
mod common;
#[path = "common/frames.rs"]
mod frames;
use b64::b64url_no_pad as b64url_encode_no_pad;
use common::{enc_frame as enc_f, enc_headers, hdr_f};
use frames::{data_f, rst_f};
use marbhttp_h2::*;
use marbhttp_header_secure::{SecureConfig, SecureError};

macro_rules! def_helpers {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty => $body:expr;)*) => { $(fn $name($($arg: $ty),*) -> $ret { $body })* };
}
def_helpers! {
    hex(s: &str) -> Vec<u8> => { let b: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect(); assert_eq!(b.len() % 2, 0); b.as_chunks::<2>().0.iter().map(|c| (((c[0] as char).to_digit(16).unwrap() as u8) << 4) | ((c[1] as char).to_digit(16).unwrap() as u8)).collect() };
    decode_vec(dec: &mut HpackDecoder, block: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> => { let mut sc = HeaderBlockScratch::new(); dec.decode_into(block, &mut sc, 65_536).unwrap(); sc.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect() };
    encode_req(enc: &mut HpackEncoder, headers: &[(&[u8], &[u8])]) -> Vec<u8> => { let mut out = Vec::new(); enc.encode_into(headers, &mut out); out };
    set_ack_f() -> Vec<u8> => enc_f(&Frame::Settings { ack: true, payload: &[] });
    set_f(settings: &[Setting]) -> Vec<u8> => { let mut out = Vec::new(); encode_settings(settings, &mut out).unwrap(); out };
    wu_f(sid: u32, increment: u32) -> Vec<u8> => enc_f(&Frame::WindowUpdate { stream_id: sid, increment });
    std_req(method: &[u8], path: &[u8]) -> Vec<u8> => enc_headers(&[(b":method", method), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", path)], 0);
    scratch_of(pairs: &[(&[u8], &[u8])]) -> HeaderBlockScratch => { let mut sc = HeaderBlockScratch::new(); for &(n, v) in pairs { sc.push_raw(n, v).unwrap(); } sc };
    srv() -> H2Connection => H2Connection::new(H2Config::new());
    cli() -> H2Connection => H2Connection::new_client(H2Config::new());
}
macro_rules! check_table { ($f:expr; $($args:expr => $exp:expr;)*) => { $(assert_eq!($f($args), $exp);)* }; }
macro_rules! check_frames { ($($frame:expr;)*) => { $({ let f = $frame; let w = enc_f(&f); assert_eq!(parse_frame(&w, MIN_MAX_FRAME_SIZE).unwrap(), (f, w.len())); })* }; }
fn pf(w: &[u8]) -> (Frame<'_>, usize) {
    parse_frame(w, MIN_MAX_FRAME_SIZE).unwrap()
}
fn feed_all<'a>(c: &mut H2Connection, w: &'a [u8], mut f: impl FnMut(H2Event<'a>)) {
    let mut pos = 0;
    while pos < w.len() {
        let (ev, n) = c.feed_frame(&w[pos..]).unwrap();
        pos += n;
        f(ev);
    }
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
    check_table! { |b| decode_int(b, 5); &[0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01] => Err(H2Error::IntegerOverflow); &[0x1f, 0x80] => Err(H2Error::CompressionError); &[] => Err(H2Error::CompressionError); }
    let mut dec = HpackDecoder::default();
    check_table! { |(h, reset): (&str, bool)| { if reset { dec = HpackDecoder::default(); } (decode_vec(&mut dec, &hex(h)), dec.dynamic_table().size()) };
        ("400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572", true) => (vec![(b"custom-key".to_vec(), b"custom-header".to_vec())], 55);
        ("040c 2f73 616d 706c 652f 7061 7468", true) => (vec![(b":path".to_vec(), b"/sample/path".to_vec())], 0);
        ("1008 7061 7373 776f 7264 0673 6563 7265 74", false) => (vec![(b"password".to_vec(), b"secret".to_vec())], 0); ("82", false) => (vec![(b":method".to_vec(), b"GET".to_vec())], 0);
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
    ] { let (r, hr) = (decode_vec(&mut d2, &hex(raw)), decode_vec(&mut h2, &hex(huf))); assert_eq!((r.as_slice(), &r[0], d2.dynamic_table().size(), h2.dynamic_table().size()), (hr.as_slice(), &(b":status".to_vec(), st.to_vec()), sz, sz)); }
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
    check_table! { |b| { out.clear(); huffman_decode(b, &mut out, 64) }; &[0x00] => Err(H2Error::InvalidHuffman); &[0xFF] => Err(H2Error::InvalidHuffman); &[0xFF, 0xFF, 0xFF, 0xFF] => Err(H2Error::InvalidHuffman); &[0xFF, 0xC0] => Err(H2Error::InvalidHuffman); &[0x07, 0xFF, 0xFF, 0xFF, 0xFF] => Err(H2Error::InvalidHuffman); }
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
    let wire = set_f(&settings);
    let (Frame::Settings { ack: false, payload }, _) = pf(&wire) else { unreachable!() };
    assert_eq!(SettingsIter::new(payload).map(Result::unwrap).collect::<Vec<_>>(), settings);
    check_table! { |r| parse_frame(r, MIN_MAX_FRAME_SIZE);
        &[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0x10, 0] => Err(H2Error::ProtocolError); &[0, 0, 3, 0, FrameFlags::PADDED, 0, 0, 0, 1, 3, 0, 0] => Err(H2Error::InvalidPadding);
        &[0, 0, 0, 0, 0, 0, 0, 0, 0] => Err(H2Error::InvalidStreamId); &[0, 0, 8, 6, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0] => Err(H2Error::InvalidStreamId);
        &[0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0] => Err(H2Error::ProtocolError);
    }
}
#[test]
fn conn_continuation_rapid_reset_and_body_limits() {
    let mut enc = HpackEncoder::default();
    let blk = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/a/b/c/d/e/f/g")]);
    let ((p1, p2), mut conn) = (blk.split_at(blk.len() / 2), H2Connection::new(H2Config::new().with_max_continuation_frames(2).with_max_rst_stream_per_conn(2)));
    assert_eq!(
        (conn.feed_frame(&hdr_f(1, true, false, p1)).unwrap().0, conn.feed_frame(&enc_f(&Frame::Ping { ack: false, opaque_data: [0; 8] }))),
        (H2Event::ContinuationPending { stream_id: 1 }, Err(H2Error::ContinuationRequired))
    );
    let f2 = enc_f(&Frame::Continuation { stream_id: 1, end_headers: true, header_block: p2 });
    assert!(matches!(conn.feed_frame(&f2).unwrap().0, H2Event::RequestHeaders { stream_id: 1, end_stream: true, .. }) && conn.feed_frame(&f2) == Err(H2Error::UnexpectedContinuation));
    conn.feed_frame(&hdr_f(3, true, false, p1)).unwrap();
    let fc = enc_f(&Frame::Continuation { stream_id: 3, end_headers: false, header_block: &[] });
    for _ in 0..2 {
        conn.feed_frame(&fc).unwrap();
    }
    assert_eq!(conn.feed_frame(&fc), Err(H2Error::ContinuationLimitExceeded));
    for (i, sid) in [5u32, 7, 9].into_iter().enumerate() {
        conn.feed_frame(&hdr_f(sid, false, true, &blk)).unwrap();
        let rf = rst_f(sid);
        let res = conn.feed_frame(&rf);
        assert!(if i < 2 { res.is_ok() } else { res == Err(H2Error::RapidResetLimitExceeded) && res.unwrap_err().error_code() == ErrorCode::EnhanceYourCalm });
    }
    assert_eq!(conn.feed_frame(&wu_f(0, MAX_WINDOW_SIZE)), Err(H2Error::WindowOverflow));
    let mut c_closed = srv();
    c_closed.feed_frame(&hdr_f(3, true, true, &blk)).unwrap();
    c_closed.feed_frame(&rst_f(3)).unwrap();
    let err_closed = c_closed.feed_frame(&hdr_f(3, true, true, &blk)).unwrap_err();
    assert_eq!(
        (err_closed, err_closed.error_code(), err_closed.scope(), c_closed.feed_frame(&hdr_f(2, true, true, &blk))),
        (H2Error::StreamClosed, ErrorCode::StreamClosed, ErrorScope::Stream, Err(H2Error::InvalidStreamId))
    );
    let mut mc = srv();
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
    assert_eq!(
        (bc.feed_frame(&data_f(7, false, b"hel")).unwrap().0, bc.feed_frame(&data_f(7, false, b"lo")).unwrap().0),
        (H2Event::Data { stream_id: 7, data: b"hel", end_stream: false }, H2Event::Data { stream_id: 7, data: b"lo", end_stream: false })
    );
    assert_eq!((bc.feed_frame(&hdr_f(7, true, true, &encode_req(&mut benc, &[(b"x-digest", b"sha256=ok")]))).unwrap().0, bc.stream_state(7)), (H2Event::Trailers { stream_id: 7 }, StreamState::HalfClosedRemote));
    let (mut small, mut senc) = (H2Connection::new(H2Config::new().with_max_body(4)), HpackEncoder::default());
    assert_eq!(
        small.feed_frame(&hdr_f(1, false, true, &encode_req(&mut senc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/upload"), (b"content-length", b"5")]))),
        Err(H2Error::BodyTooLarge)
    );
    small.feed_frame(&hdr_f(3, false, true, &encode_req(&mut senc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/upload")]))).unwrap();
    assert_eq!(small.feed_frame(&data_f(3, true, b"12345")), Err(H2Error::BodyTooLarge));
}
#[test]
fn request_and_response_header_validation_tables() {
    check_table! { |s: String| !s.is_empty(); format!("{}", H2Error::ContentLengthMismatch) => true; format!("{}", H2Error::BodyTooLarge) => true; format!("{}", ErrorCode::EnhanceYourCalm) => true; format!("{}", H2Error::H2cUpgradeDisabled) => true; format!("{}", H2Error::InvalidH2cUpgrade) => true; }
    let (cfg, sc) = (SecureConfig::new(), scratch_of(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/orders"), (b"content-length", b"12"), (b"te", b"trailers")]));
    let (head, mut http1) = (validate_h2_request(&sc, &cfg).unwrap(), Vec::new());
    assert_eq!((head.framing(), head.to_verified_http1(&sc, &cfg, &mut http1).unwrap().content_length), (Framing::ContentLength(12), Some(12)));
    assert!(
        http1.starts_with(b"POST /v1/orders HTTP/1.1\r\nhost: api.example.com\r\n")
            && validate_h2_request(&scratch_of(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/valid/path!~09"), (b"x-custom-hdr-123", b"ok")]), &cfg).is_ok()
    );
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
        (
            rhead.status,
            rhead.content_length,
            rhead.framing(RequestMethod::Other),
            rhead.framing(RequestMethod::Head),
            rhead.framing(RequestMethod::Connect),
            validate_h2_response(&scratch_of(&[(b":status", b"304"), (b"content-length", b"4")]), &cfg).unwrap().framing(RequestMethod::Other),
            validate_h2_response(&scratch_of(&[(b":status", b"204"), (b"content-length", b"4")]), &cfg)
        ),
        (200, Some(4), Framing::ContentLength(4), Framing::NoBody, Framing::NoBody, Framing::NoBody, Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody)))
    );
}
#[test]
fn h2c_cleartext_detection_and_settings_decoding() {
    assert_eq!(H2C_UPGRADE_RESPONSE, b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n");
    let mut with_tail = CLIENT_PREFACE.to_vec();
    with_tail.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    check_table! { detect_cleartext_protocol;
        CLIENT_PREFACE.as_slice() => CleartextProtocol::H2cPriorKnowledge; &with_tail => CleartextProtocol::H2cPriorKnowledge; b"" => CleartextProtocol::Incomplete;
        b"GET / HTTP/1.1\r\nHost: ex.com\r\n\r\n" => CleartextProtocol::Http1; b"POST /api HTTP/1.1\r\n" => CleartextProtocol::Http1; b"PROPFIND /dav HTTP/1.1\r\n" => CleartextProtocol::Http1; b"GET" => CleartextProtocol::Http1;
        b"PRI * HTTP/1.1\r\nHost: ex.com\r\n\r\n" => CleartextProtocol::Invalid; b"PRI / HTTP/1.1\r\n" => CleartextProtocol::Invalid; b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n" => CleartextProtocol::Invalid; b"PRI\x00" => CleartextProtocol::Invalid; b"\x16\x03\x01\x00\xa5" => CleartextProtocol::Invalid; b" GET / HTTP/1.1\r\n" => CleartextProtocol::Invalid;
    }
    assert!((1..CLIENT_PREFACE.len()).all(|len| detect_cleartext_protocol(&CLIENT_PREFACE[..len]) == CleartextProtocol::Incomplete));
    let (mut out, raw_s) = (Vec::new(), [0u8, 3, 0, 0, 0, 0x64, 0, 4, 0, 2, 0xFB, 0xFF]);
    decode_http2_settings(b"", MIN_MAX_FRAME_SIZE, &mut out).unwrap();
    assert!(out.is_empty());
    let enc_s = b64url_encode_no_pad(&raw_s);
    decode_http2_settings(&enc_s, MIN_MAX_FRAME_SIZE, &mut out).unwrap();
    assert!((enc_s.contains(&b'-') || enc_s.contains(&b'_')) && out == raw_s);
    assert!([&b"AAMAAA=="[..], b"AA+A", b"AA/A", b"AA A", b"A", b"AB", b"AAB"].iter().all(|b| decode_base64url_no_pad(b, &mut out) == Err(H2Error::InvalidH2cUpgrade)));
    assert_eq!((decode_http2_settings(b"AAMAAA==", MIN_MAX_FRAME_SIZE, &mut out), decode_http2_settings(b"AAAA", MIN_MAX_FRAME_SIZE, &mut out)), (Err(H2Error::InvalidH2cUpgrade), Err(H2Error::FrameSizeError)));
    check_table! { |raw: [u8; 6]| decode_http2_settings(&b64url_encode_no_pad(&raw), MIN_MAX_FRAME_SIZE, &mut out); [0, 2, 0, 0, 0, 2] => Err(H2Error::ProtocolError); [0, 4, 0x80, 0, 0, 0] => Err(H2Error::FlowControlError); [0, 5, 0, 0, 0x10, 0] => Err(H2Error::ProtocolError); }
}
#[test]
fn h2c_upgrade_lifecycle_and_invalid_request_rejection() {
    let upg = b"GET /v1/items?a=1 HTTP/1.1\r\nHost: api.example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAgAA\r\nX-Trace-Id: abc123\r\n\r\n";
    let (mut conn, head, consumed) = H2Connection::from_h2c_upgrade(H2Config::new(), upg).unwrap();
    assert_eq!(
        (consumed, conn.last_remote_stream_id(), conn.stream_state(1), conn.active_stream_count(), conn.remote_initial_window_size(), conn.preface_received()),
        (upg.len(), 1, StreamState::HalfClosedRemote, 1, 131_072, false)
    );
    let sc = conn.header_scratch();
    assert_eq!(
        (head.method(sc), head.scheme(sc), head.authority(sc), head.path(sc), head.regular_headers(sc).iter().map(|h| (h.name.as_slice(sc.buffer()), h.value.as_slice(sc.buffer()))).collect::<Vec<_>>()),
        (b"GET".as_slice(), Some(b"http".as_slice()), Some(b"api.example.com".as_slice()), Some(b"/v1/items?a=1".as_slice()), vec![(b"x-trace-id".as_slice(), b"abc123".as_slice())])
    );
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
    assert_eq!(
        (conn.feed_frame(&wire[pos + n1..]).unwrap().0, conn.stream_state(3), H2Connection::from_h2c_upgrade(H2Config::new().with_allow_h2c_upgrade(false), upg).unwrap_err()),
        (H2Event::Data { stream_id: 3, data: b"ok", end_stream: true }, StreamState::HalfClosedRemote, H2Error::H2cUpgradeDisabled)
    );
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
    assert_eq!(
        (
            n_many,
            h_many.regular_headers(c_many.header_scratch()).len(),
            H2Connection::from_h2c_upgrade(H2Config::new().with_header_security(SecureConfig::new().with_max_head(32)), upg).unwrap_err(),
            H2Connection::from_h2c_upgrade(H2Config::new(), b"GET / HTTP/1.1\nHost: ex.com\r\n\r\n").unwrap_err(),
            H2Connection::from_h2c_upgrade(H2Config::new(), b"GET / HTTP/1.1\r").unwrap_err()
        ),
        (many.len(), 18, H2Error::HeaderSecurity(SecureError::TooLarge), H2Error::HeaderSecurity(SecureError::BareLineEnding), H2Error::Incomplete)
    );
    let req = |start: &str, extra: &str| format!("{start}\r\nHost: ex.com\r\n{extra}\r\n\r\n").into_bytes();
    check_table! { |r: Vec<u8>| H2Connection::from_h2c_upgrade(H2Config::new(), &r).unwrap_err();
        req("GET / HTTP/1.1", "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2\r\nHTTP2-Settings: AAMAAABk") => H2Error::InvalidH2cUpgrade; req("GET / HTTP/1.1", "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2, h2c\r\nHTTP2-Settings: AAMAAABk") => H2Error::InvalidH2cUpgrade;
        req("GET / HTTP/1.1", "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nHTTP2-Settings: AAMAAABk") => H2Error::InvalidH2cUpgrade; req("GET / HTTP/1.1", "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c") => H2Error::InvalidH2cUpgrade;
        req("GET / HTTP/1.1", "Connection: Upgrade\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk") => H2Error::InvalidH2cUpgrade; req("GET / HTTP/1.1", "Connection: HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk") => H2Error::InvalidH2cUpgrade;
        req("POST / HTTP/1.1", "Content-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk") => H2Error::HeaderSecurity(SecureError::ContentLengthAndTransferEncoding);
        b"CONNECT ex.com:443 HTTP/1.1\r\nHost: ex.com:443\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n".to_vec() => H2Error::InvalidH2cUpgrade;
        req("GET / HTTP/1.0", "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk") => H2Error::InvalidH2cUpgrade; upg[..20].to_vec() => H2Error::Incomplete;
    }
}
#[test]
fn security_smuggling_h2c_path_and_validation_alignment() {
    let upg = |start: &str, extra: &str| format!("{start}\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n{extra}\r\n\r\n").into_bytes();
    for body_hdr in ["Content-Length: 5", "Transfer-Encoding: chunked"] {
        assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &upg("POST /submit HTTP/1.1", body_hdr)).unwrap_err(), H2Error::InvalidH2cUpgrade);
    }
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &upg("POST /ok HTTP/1.1", "Content-Length: 0")).unwrap().1.content_length, Some(0));
    check_table! { |target: &str| { let (c, h, _) = H2Connection::from_h2c_upgrade(H2Config::new(), &upg(&format!("GET {target} HTTP/1.1"), "X-Test: 1")).unwrap(); h.path(c.header_scratch()).unwrap().to_vec() };
        "http://ex.com?/admin/secret" => b"/?/admin/secret".to_vec(); "http://ex.com?a=1&b=2" => b"/?a=1&b=2".to_vec();
        "http://ex.com" => b"/".to_vec(); "http://ex.com/v1/items?next=/admin" => b"/v1/items?next=/admin".to_vec();
    }
    let (strict, browser) = (SecureConfig::new(), SecureConfig::new().with_allow_browser_target(true));
    check_table! { |(p, cfg): (&[u8], &SecureConfig)| validate_h2_request(&scratch_of(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", p)]), cfg).map(|_| ());
        (b"/ok%20path%C3%A9?a=1", &strict) => Ok(()); (b"/0123456789abcdef%20ghij", &strict) => Ok(());
        (b"/a#frag", &strict) => Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)); (b"/0123456789abcdef#frag", &strict) => Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
        (b"/bad%ZZ", &strict) => Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)); (b"/bad%2", &strict) => Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
        (b"/bad%", &strict) => Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)); (b"/items[0]", &strict) => Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
        (b"/items[0]", &browser) => Ok(()); (b"/0123456789abcdef{1}", &strict) => Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)); (b"/0123456789abcdef{1}", &browser) => Ok(());
    }
    let lenient_us = SecureConfig::new().with_strict_no_underscores(false);
    assert!(validate_h2_request(&scratch_of(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x_custom_id", b"1")]), &lenient_us).is_ok());
    check_table! { |n: &[u8]| validate_h2_request(&scratch_of(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (n, b"1")]), &lenient_us).unwrap_err();
        b"content_length" => H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName); b"transfer_encoding" => H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName);
        b"h_o_s_t" => H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName); b"keep_alive" => H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName);
        b"proxy_connection" => H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName); b"c_o_n_n_e_c_t_i_o_n" => H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName);
        b"u_p_g_r_a_d_e" => H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName);
    }
    check_table! { |auth: &[u8]| validate_h2_request(&scratch_of(&[(b":method", b"CONNECT"), (b":authority", auth)]), &strict).map(|_| ());
        b"ex.com:443" => Ok(()); b"[::1]:8443" => Ok(()); b"ex.com" => Err(H2Error::HeaderSecurity(SecureError::MalformedHost));
        b"ex.com:" => Err(H2Error::HeaderSecurity(SecureError::MalformedHost)); b"[::1]" => Err(H2Error::HeaderSecurity(SecureError::MalformedHost)); b"[::1]:" => Err(H2Error::HeaderSecurity(SecureError::MalformedHost));
    }
    let csc = scratch_of(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/"), (b"cookie", b"a=1"), (b"x-a", b"2"), (b"cookie", b"b=3")]);
    let (chead, mut h1) = (validate_h2_request(&csc, &strict).unwrap(), Vec::new());
    chead.write_http1(&csc, &mut h1).unwrap();
    assert_eq!(h1, b"GET / HTTP/1.1\r\nhost: ex.com\r\nx-a: 2\r\ncookie: a=1; b=3\r\n\r\n");
}
#[test]
fn flow_control_replenishment_stream_leaks_and_flood_guards() {
    let (req_blk, mut conn, df) =
        (encode_req(&mut HpackEncoder::default(), &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/big")]), srv(), data_f(1, false, &vec![b'x'; 16_384]));
    conn.feed_frame(&hdr_f(1, false, true, &req_blk)).unwrap();
    for _ in 0..5 {
        assert!(matches!(conn.feed_frame(&df).unwrap().0, H2Event::Data { stream_id: 1, data, end_stream: false } if data.len() == 16_384));
        conn.replenish_recv_window(0, 16_384).unwrap();
        conn.replenish_recv_window(1, 16_384).unwrap();
    }
    assert_eq!((conn.conn_recv_window(), conn.stream_recv_window(1), conn.stream_send_window(1)), (65_535, Some(65_535), Some(65_535)));
    conn.feed_frame(&[0, 0, 5, 0, FrameFlags::PADDED, 0, 0, 0, 1, 0, b'a', b'b', b'c', b'd']).unwrap();
    assert_eq!((conn.conn_recv_window(), conn.stream_recv_window(1), conn.feed_frame(&wu_f(2, 10))), (65_530, Some(65_530), Err(H2Error::ProtocolError)));
    check_table! { |(sid, inc)| conn.replenish_recv_window(sid, inc); (0, 0) => Err(H2Error::WindowOverflow); (0, MAX_WINDOW_SIZE) => Err(H2Error::WindowOverflow); (2, 100) => Err(H2Error::ProtocolError); (3, 100) => Err(H2Error::ProtocolError); }
    let (mut c1, bad_blk) = (H2Connection::new(H2Config::new().with_max_concurrent_streams(1).with_max_continuation_frames(1)), encode_req(&mut HpackEncoder::new(0), &[(b":method", b"GET"), (b":path", b"/")]));
    for sid in [1u32, 3, 5] {
        assert_eq!(
            (c1.feed_frame(&hdr_f(sid, false, true, &bad_blk)), c1.active_stream_count(), c1.stream_state(sid), c1.feed_frame(&data_f(sid, false, b"smuggled"))),
            (Err(H2Error::InvalidPseudoHeader), 0, StreamState::Closed, Err(H2Error::StreamClosed))
        );
    }
    c1.feed_frame(&hdr_f(7, false, false, &req_blk[..4])).unwrap();
    let cont7 = enc_f(&Frame::Continuation { stream_id: 7, end_headers: false, header_block: &[] });
    c1.feed_frame(&cont7).unwrap();
    assert_eq!(
        (c1.feed_frame(&cont7), c1.active_stream_count(), c1.feed_frame(&data_f(7, false, b"x")), c1.replenish_recv_window(1, 10)),
        (Err(H2Error::ContinuationLimitExceeded), 0, Err(H2Error::ConnectionStreamClosed), Err(H2Error::StreamClosed))
    );
    assert!(matches!(c1.feed_frame(&hdr_f(9, true, true, &req_blk)).unwrap().0, H2Event::RequestHeaders { stream_id: 9, .. }));
    for frame in [
        enc_f(&Frame::Ping { ack: false, opaque_data: [1; 8] }),
        enc_f(&Frame::Settings { ack: false, payload: &[] }),
        enc_f(&Frame::Priority { stream_id: 1, priority: PrioritySpec { exclusive: false, dependency: 0, weight: 1 } }),
        enc_f(&Frame::Unknown { header: FrameHeader { length: 0, frame_type: FrameType::Unknown(0xEE), flags: 0, stream_id: 0 }, payload: &[] }),
    ] {
        let mut fc = H2Connection::new(H2Config::new().with_max_control_frames(3));
        for _ in 0..3 {
            fc.feed_frame(&frame).unwrap();
        }
        let err = fc.feed_frame(&frame).unwrap_err();
        assert_eq!((err, err.error_code()), (H2Error::ControlFrameLimitExceeded, ErrorCode::EnhanceYourCalm));
    }
    let (mut ed, mut ed2) = (H2Connection::new(H2Config::new().with_max_control_frames(2)), H2Connection::new(H2Config::new().with_max_control_frames(2)));
    ed.feed_frame(&hdr_f(1, false, true, &req_blk)).unwrap();
    for p in [&b""[..], b"", b"x"] {
        ed.feed_frame(&data_f(1, false, p)).unwrap();
    }
    assert_eq!(ed.feed_frame(&data_f(1, false, b"")), Err(H2Error::ControlFrameLimitExceeded));
    ed2.feed_frame(&hdr_f(1, false, true, &req_blk)).unwrap();
    for p in [&b""[..], b"", &[b'a'; 128][..], b"", b""] {
        ed2.feed_frame(&data_f(1, false, p)).unwrap();
    }
    assert_eq!(ed2.feed_frame(&data_f(1, false, b"")), Err(H2Error::ControlFrameLimitExceeded));
}
#[test]
fn hpack_rfc7541_double_size_update_and_encoder_hash_sync() {
    let (mut enc, mut dec) = (HpackEncoder::default(), HpackDecoder::default());
    let h1 = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"a.example"), (b":path", b"/one"), (b"x-custom", b"val-1")];
    let b1 = encode_req(&mut enc, &h1);
    assert_eq!(decode_vec(&mut dec, &b1).len(), h1.len());
    assert!(!dec.dynamic_table().is_empty());
    enc.set_max_table_size(0);
    enc.set_max_table_size(4096);
    let h2 = [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"b.example"), (b":path", b"/two"), (b"x-custom", b"val-2")];
    let b2 = encode_req(&mut enc, &h2);
    assert_eq!(decode_vec(&mut dec, &b2), h2.iter().map(|&(n, v)| (n.to_vec(), v.to_vec())).collect::<Vec<_>>());
    assert_eq!((dec.dynamic_table().max_size(), dec.dynamic_table().len()), (4096, 3));
    assert_eq!(dec.decode_into(&[0x20, 0x20, 0x20, 0x82], &mut HeaderBlockScratch::new(), 4096), Err(H2Error::InvalidDynamicTableSizeUpdate));
    let (mut e2, mut d2) = (HpackEncoder::new(512), HpackDecoder::new(512));
    for i in 0u32..40 {
        let (k, v) = (format!("x-hdr-{}", i % 10), format!("val-{i:02}-\x00\x01"));
        let hdrs = [(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":path", b"/"), (k.as_bytes(), v.as_bytes())];
        let blk = encode_req(&mut e2, &hdrs);
        assert_eq!(decode_vec(&mut d2, &blk), hdrs.iter().map(|&(n, v)| (n.to_vec(), v.to_vec())).collect::<Vec<_>>());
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
    let (_a, _b, _c, _d, _e): (H2ErrorCode, H2FrameType, H2SettingId, H2Setting, H2Frame<'_>) =
        (ErrorCode::NoError, FrameType::Data, SettingId::MaxFrameSize, Setting { id: H2SettingId::MaxFrameSize, value: MIN_MAX_FRAME_SIZE }, Frame::Ping { ack: false, opaque_data: [0; 8] });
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
fn stateful_outbound_request_response_and_continuation_framing() {
    let (mut client, mut server, mut c2s, mut s2c) =
        (H2Connection::new_client(H2Config::new().with_max_header_list_size(128_000)), H2Connection::new(H2Config::new().with_max_header_list_size(128_000)), Vec::new(), Vec::new());
    assert_eq!((client.write_client_preface(&mut c2s), server.write_client_preface(&mut s2c)), (Ok(24), Err(H2Error::ProtocolError)));
    client.send_local_settings(&mut c2s).unwrap();
    client.send_ping(*b"12345678", false, &mut c2s).unwrap();
    let (pos, mut srv_evs, mut cli_evs) = (server.feed_preface(&c2s).unwrap(), Vec::new(), Vec::new());
    feed_all(&mut server, &c2s[pos..], |ev| srv_evs.push(ev));
    assert_eq!(srv_evs, vec![H2Event::Settings { ack: false }, H2Event::Ping { ack: false, opaque_data: *b"12345678" }]);
    server.send_settings_ack(&mut s2c).unwrap();
    server.send_local_settings(&mut s2c).unwrap();
    server.send_ping(*b"12345678", true, &mut s2c).unwrap();
    feed_all(&mut client, &s2c, |ev| cli_evs.push(ev));
    assert_eq!(cli_evs, vec![H2Event::Settings { ack: true }, H2Event::Settings { ack: false }, H2Event::Ping { ack: true, opaque_data: *b"12345678" }]);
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
    server.send_data(1, &vec![b'z'; 20_000], false, &mut s2c).unwrap();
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
}
#[test]
fn stateful_outbound_oversized_headers_emit_continuation() {
    let (mut client, mut server, mut c2s) = (H2Connection::new_client(H2Config::new().with_max_header_list_size(128_000)), H2Connection::new(H2Config::new().with_max_header_list_size(128_000)), Vec::new());
    let bv = vec![b'~'; 4_000];
    assert_eq!(
        client.send_request(
            &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/big-hdrs"), (b"x-a", &bv), (b"x-b", &bv), (b"x-c", &bv), (b"x-d", &bv), (b"x-e", &bv), (b"x-f", &bv)],
            true,
            &mut c2s
        ),
        Ok(1)
    );
    let (f0, n0) = pf(&c2s);
    assert!(matches!(f0, Frame::Headers { stream_id: 1, end_stream: true, end_headers: false, .. }) && matches!(pf(&c2s[n0..]).0, Frame::Continuation { stream_id: 1, .. }));
    let mut saw_req = false;
    feed_all(&mut server, &c2s, |ev| {
        if let H2Event::RequestHeaders { stream_id: 1, head, end_stream: true } = ev {
            assert_eq!(head.header_count, 10);
            saw_req = true;
        }
    });
    assert!(saw_req);
}
#[test]
fn stateful_outbound_flow_control_rst_and_goaway() {
    let (mut c2, mut s2, mut w1, mut w2, big) = (cli(), srv(), Vec::new(), Vec::new(), vec![b'x'; 70_000]);
    let get_req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")];
    let st = c2.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/win")], false, &mut w1).unwrap();
    s2.feed_frame(&w1).unwrap();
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
    assert_eq!(
        (
            s2.local_goaway_last_stream_id(),
            s2.send_goaway(3, ErrorCode::NoError, b"", &mut w2),
            c2.feed_frame(&w2).unwrap().0,
            c2.remote_goaway_last_stream_id(),
            c2.send_request(get_req, true, &mut w1),
            s2.feed_frame(&hdr_f(3, true, true, &encode_req(&mut HpackEncoder::default(), get_req)))
        ),
        (Some(1), Err(H2Error::ProtocolError), H2Event::GoAway { last_stream_id: 1, error_code: ErrorCode::NoError, debug_data: b"draining" }, Some(1), Err(H2Error::RefusedStream), Err(H2Error::RefusedStream))
    );
}
#[test]
fn client_role_parity_informational_and_response_framing() {
    let (mut client, mut server, mut enc, mut out) = (H2Connection::with_role(H2Config::new(), H2Role::Client), srv(), HpackEncoder::default(), Vec::new());
    assert_eq!((client.role(), server.role()), (H2Role::Client, H2Role::Server));
    let req_blk = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")]);
    let (resp_ok, resp_100, resp_head_cl) = (encode_req(&mut enc, &[(b":status", b"200")]), encode_req(&mut enc, &[(b":status", b"100")]), encode_req(&mut enc, &[(b":status", b"200"), (b"content-length", b"100")]));
    let upg = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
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
fn rfc8441_extended_connect_setting_and_validation() {
    assert_eq!(
        (SettingId::from_u16(0x8), SettingId::EnableConnectProtocol.as_u16(), parse_frame(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 2], MIN_MAX_FRAME_SIZE)),
        (SettingId::EnableConnectProtocol, 0x8, Err(H2Error::ProtocolError))
    );
    check_table! { |v: u32| (Setting { id: SettingId::EnableConnectProtocol, value: v }).validate(); 0 => Ok(()); 1 => Ok(()); 2 => Err(H2Error::ProtocolError); u32::MAX => Err(H2Error::ProtocolError); }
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
        (ws_hdrs, &cfg_off) => Err(H2Error::InvalidPseudoHeader); (&[(b":method", b"GET"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], &cfg_on) => Err(H2Error::InvalidPseudoHeader);
        (&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":authority", b"ex.com"), (b":path", b"/chat")], &cfg_on) => Err(H2Error::InvalidPseudoHeader); (&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ex.com")], &cfg_on) => Err(H2Error::InvalidPseudoHeader);
        (&[(b":method", b"CONNECT"), (b":protocol", b""), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], &cfg_on) => Err(H2Error::InvalidPseudoHeader); (&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/"), (b"content-length", b"4")], &cfg_on) => Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody));
    }
}
#[test]
fn rfc8441_extended_connect_e2e_lifecycle() {
    let ws_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example.com"), (b":path", b"/chat")];
    let (mut s, mut c, mut wire, mut srv_off, ws_blk) = (H2Connection::new(H2Config::new().with_enable_connect_protocol(true)), cli(), Vec::new(), srv(), encode_req(&mut HpackEncoder::default(), ws_hdrs));
    assert_eq!(
        (
            s.local_enable_connect_protocol(),
            s.peer_enable_connect_protocol(),
            c.local_enable_connect_protocol(),
            c.peer_enable_connect_protocol(),
            c.send_request(ws_hdrs, false, &mut wire),
            c.send_request_with_modes(&[(b":method", b"CONNECT", IndexingMode::Indexed), (b":protocol", b"websocket", IndexingMode::WithoutIndexing)], false, &mut wire),
            wire.is_empty(),
            srv_off.feed_frame(&hdr_f(1, false, true, &ws_blk))
        ),
        (true, false, false, false, Err(H2Error::ProtocolError), Err(H2Error::ProtocolError), true, Err(H2Error::InvalidPseudoHeader))
    );
    srv_off.send_settings(&[Setting { id: SettingId::EnableConnectProtocol, value: 1 }], &mut wire).unwrap();
    assert!(matches!(srv_off.feed_frame(&hdr_f(3, false, true, &ws_blk)).unwrap().0, H2Event::RequestHeaders { stream_id: 3, head, .. } if head.protocol(srv_off.header_scratch()) == Some(b"websocket")));
    wire.clear();
    s.send_local_settings(&mut wire).unwrap();
    let (Frame::Settings { ack: false, payload }, _) = pf(&wire) else { unreachable!() };
    assert!(SettingsIter::new(payload).map(Result::unwrap).any(|x| x == Setting { id: SettingId::EnableConnectProtocol, value: 1 }));
    c.feed_frame(&wire).unwrap();
    assert!(c.peer_enable_connect_protocol());
    assert_eq!(
        (c.feed_frame(&set_f(&[Setting { id: SettingId::EnableConnectProtocol, value: 0 }])), s.send_settings(&[Setting { id: SettingId::EnableConnectProtocol, value: 0 }], &mut wire)),
        (Err(H2Error::ProtocolError), Err(H2Error::ProtocolError))
    );
    let mut w = Vec::new();
    c.send_settings(&[Setting { id: SettingId::EnableConnectProtocol, value: 0 }], &mut w).unwrap();
    assert!(!c.local_enable_connect_protocol());
    c.send_settings(&[Setting { id: SettingId::EnableConnectProtocol, value: 1 }], &mut w).unwrap();
    assert!(c.local_enable_connect_protocol());
    wire.clear();
    assert_eq!(
        (
            c.send_request(&[(b":method", b"GET"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], false, &mut wire),
            c.send_request(&[(b":method", b"CONNECT"), (b":protocol", b""), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], false, &mut wire)
        ),
        (Err(H2Error::InvalidPseudoHeader), Err(H2Error::InvalidPseudoHeader))
    );
    let sid = c.send_request(ws_hdrs, false, &mut wire).unwrap();
    c.send_data(sid, b"ping-ws", true, &mut wire).unwrap();
    let (ev_req, n1) = s.feed_frame(&wire).unwrap();
    assert!(matches!(ev_req, H2Event::RequestHeaders { stream_id: 1, head, end_stream: false } if head.protocol(s.header_scratch()) == Some(b"websocket")));
    assert_eq!(s.feed_frame(&wire[n1..]).unwrap().0, H2Event::Data { stream_id: 1, data: b"ping-ws", end_stream: true });
    let mut rw = Vec::new();
    s.send_response(1, &[(b":status", b"200")], false, &mut rw).unwrap();
    s.send_data(1, b"pong-ws", true, &mut rw).unwrap();
    let (ev_resp, rn1) = c.feed_frame(&rw).unwrap();
    assert!(matches!(ev_resp, H2Event::Response { stream_id: 1, head, end_stream: false } if head.status == 200));
    assert_eq!((c.feed_frame(&rw[rn1..]).unwrap().0, c.stream_state(1), s.stream_state(1)), (H2Event::Data { stream_id: 1, data: b"pong-ws", end_stream: true }, StreamState::Closed, StreamState::Closed));
}
#[test]
fn hpack_zero_cap_outbound_sync_and_static_mask_soundness() {
    let (mut enc0, mut blk) = (HpackEncoder::new(0), Vec::new());
    enc0.set_max_table_size(0);
    enc0.encode_into(&[(b":method", b"GET"), (b":path", b"/a"), (b"content-type", b"text/plain"), (b"x-custom", b"v")], &mut blk);
    assert_eq!((blk[0], blk[1] & 0xF0), (0x82, 0x00));
    let (mut dec, mut sc) = (HpackDecoder::default(), HeaderBlockScratch::new());
    dec.decode_into(&blk, &mut sc, 4096).unwrap();
    assert_eq!((dec.dynamic_table().len(), sc.len()), (0, 4));
    let (mut c, mut s, mut wire) = (H2Connection::new_client(H2Config::new().with_header_table_size(1024)), H2Connection::new(H2Config::new().with_header_table_size(1024)), Vec::new());
    c.feed_frame(&set_f(&[Setting { id: SettingId::HeaderTableSize, value: u32::MAX }])).unwrap();
    assert_eq!(c.remote_header_table_size(), 1024);
    c.feed_frame(&set_f(&[Setting { id: SettingId::HeaderTableSize, value: 256 }])).unwrap();
    assert_eq!(c.remote_header_table_size(), 256);
    c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/sync"), (b"x-dyn", b"val")], true, &mut wire).unwrap();
    let (Frame::Headers { header_block, .. }, _) = pf(&wire) else { unreachable!() };
    assert_eq!(header_block[0] & 0xE0, 0x20);
    s.feed_frame(&wire).unwrap();
    let (cfg, mut ds, mut ss) = (SecureConfig::new(), HpackDecoder::default(), HeaderBlockScratch::new());
    for (raw, err) in [(&[0x82u8, 0x87, 0x84, 0xB9][..], H2Error::ForbiddenHeader), (&[0x82, 0x87, 0x84, 0x0F, 42, 0x01, b'x'], H2Error::ForbiddenHeader), (&[0x82, 0x87, 0x84, 0x90, 0x82], H2Error::InvalidPseudoHeader)]
    {
        ds.decode_into(raw, &mut ss, 4096).unwrap();
        assert_eq!(validate_h2_request(&ss, &cfg), Err(err));
    }
    for b in [0xA6u8, 0x9C] {
        ds.decode_into(&[b], &mut ss, 4096).unwrap();
        assert_eq!(validate_h2_trailers(&ss, &cfg), Err(H2Error::ForbiddenHeader));
    }
    ds.decode_into(&[0x82, 0x87, 0x84, 0x90], &mut ss, 4096).unwrap();
    assert_eq!(validate_h2_request(&ss, &cfg).unwrap().header_count, 4);
}
#[test]
fn settings_ack_initial_conn_window_and_partial_data() {
    let (mut c, mut s, mut c2s, mut s2c) =
        (H2Connection::new_client(H2Config::new().with_initial_connection_window_size(262_144)), H2Connection::new(H2Config::new().with_initial_connection_window_size(131_072)), Vec::new(), Vec::new());
    assert_eq!(
        (c.conn_recv_window(), s.conn_recv_window(), c.pending_settings_acks(), c.feed_frame(&set_ack_f()), H2Connection::new(H2Config::new().with_initial_connection_window_size(100)).conn_recv_window()),
        (262_144, 131_072, 0, Err(H2Error::ProtocolError), 65_535)
    );
    c.send_local_settings(&mut c2s).unwrap();
    assert_eq!(c.pending_settings_acks(), 1);
    let (ev1, n1) = s.feed_frame(&c2s).unwrap();
    let (ev2, n2) = s.feed_frame(&c2s[n1..]).unwrap();
    assert_eq!((ev1, ev2, n1 + n2, s.conn_send_window()), (H2Event::Settings { ack: false }, H2Event::WindowUpdate { stream_id: 0, increment: 262_144 - 65_535 }, c2s.len(), 262_144));
    s.send_settings_ack(&mut s2c).unwrap();
    c.feed_frame(&s2c).unwrap();
    assert_eq!((c.pending_settings_acks(), c.feed_frame(&s2c), c.feed_frame(&set_f(&[Setting { id: SettingId::EnablePush, value: 1 }]))), (0, Err(H2Error::ProtocolError), Err(H2Error::ProtocolError)));
    assert_eq!(s.send_settings(&[Setting { id: SettingId::EnablePush, value: 1 }], &mut s2c), Err(H2Error::ProtocolError));
    c2s.clear();
    let sid = c.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/stream")], false, &mut c2s).unwrap();
    s.feed_frame(&c2s).unwrap();
    let big = vec![b'a'; 70_000];
    c2s.clear();
    assert_eq!(c.available_send_window(sid), Some(65_535));
    let (sent1, _) = c.send_data_partial(sid, &big, true, &mut c2s).unwrap();
    assert_eq!((sent1, c.available_send_window(sid), c.stream_state(sid), c.send_data_partial(sid, &big[sent1..], true, &mut c2s)), (65_535, Some(0), StreamState::Open, Ok((0, 0))));
    let mut got = 0usize;
    feed_all(&mut s, &c2s, |ev| {
        if let H2Event::Data { data, end_stream, .. } = ev {
            assert!(!end_stream);
            got += data.len();
        }
    });
    assert_eq!(got, 65_535);
    s2c.clear();
    s.release_capacity(sid, 65_535, &mut s2c).unwrap();
    feed_all(&mut c, &s2c, |_| {});
    c2s.clear();
    let (sent2, _) = c.send_data_partial(sid, &big[sent1..], true, &mut c2s).unwrap();
    assert_eq!((sent2, c.stream_state(sid)), (4_465, StreamState::HalfClosedLocal));
    assert!(matches!(s.feed_frame(&c2s).unwrap().0, H2Event::Data { stream_id: 1, end_stream: true, data } if data.len() == 4_465));
    s2c.clear();
    assert_eq!(s.release_capacity(sid, 4_465, &mut s2c), Ok(13));
    let before = s.conn_recv_window();
    assert_eq!((s.feed_frame(&data_f(sid, false, b"late-bytes")), s.conn_recv_window()), (Err(H2Error::StreamClosed), before - 10));
}
#[test]
fn closed_stream_flow_control_and_max_concurrent_streams() {
    let (mut tiny, blk) = (srv(), std_req(b"GET", b"/"));
    tiny.feed_frame(&hdr_f(1, true, true, &blk)).unwrap();
    for i in 0..3 {
        assert_eq!(tiny.feed_frame(&data_f(1, false, &vec![0u8; 16_384])), Err(if i == 0 { H2Error::StreamClosed } else { H2Error::ConnectionStreamClosed }));
    }
    assert_eq!(
        (tiny.feed_frame(&data_f(1, false, &vec![0u8; 16_383])), tiny.conn_recv_window(), tiny.feed_frame(&data_f(1, false, b"overflow"))),
        (Err(H2Error::ConnectionStreamClosed), 0, Err(H2Error::FlowControlError))
    );
    let (mut lim, mut enc) = (H2Connection::new(H2Config::new().with_max_concurrent_streams(1)), HpackEncoder::default());
    let (b1, b2, b3) = (
        encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/1"), (b"x-sync", b"one")]),
        encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/2"), (b"x-sync", b"two")]),
        encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/2"), (b"x-sync", b"two")]),
    );
    lim.feed_frame(&hdr_f(1, false, true, &b1)).unwrap();
    assert_eq!(lim.feed_frame(&hdr_f(3, true, true, &b2)), Err(H2Error::MaxConcurrentStreamsExceeded));
    lim.feed_frame(&rst_f(1)).unwrap();
    assert!(matches!(lim.feed_frame(&hdr_f(5, true, true, &b3)).unwrap().0, H2Event::RequestHeaders { stream_id: 5, .. }));
    let mut many = H2Connection::new(H2Config::new().with_max_concurrent_streams(64));
    for i in 0..40u32 {
        many.feed_frame(&hdr_f(i * 2 + 1, false, true, &blk)).unwrap();
    }
    many.feed_frame(&set_f(&[Setting { id: SettingId::InitialWindowSize, value: 32_768 }])).unwrap();
    assert_eq!((many.active_stream_count(), many.stream_send_window(79)), (40, Some(32_768)));
}
#[test]
fn rfc9218_priority_update_and_setting() {
    assert_eq!((FrameType::from_u8(0x10), FrameType::from_u8(0x11), SettingId::from_u16(0x9)), (FrameType::PriorityUpdate, FrameType::PriorityUpdatePush, SettingId::NoRfc7540Priorities));
    check_table! { |v: u32| (Setting { id: SettingId::NoRfc7540Priorities, value: v }).validate(); 0 => Ok(()); 1 => Ok(()); 2 => Err(H2Error::ProtocolError); }
    check_frames! { Frame::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=1, i" }; Frame::PriorityUpdate { push: true, prioritized_element_id: 2, priority_field_value: b"" }; }
    check_table! { |r| parse_frame(r, MIN_MAX_FRAME_SIZE);
        &[0, 0, 4, 0x10, 0, 0, 0, 0, 1, 0, 0, 0, 1] => Err(H2Error::InvalidStreamId);
        &[0, 0, 3, 0x10, 0, 0, 0, 0, 0, 0, 0, 1] => Err(H2Error::FrameSizeError);
        &[0, 0, 4, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0] => Err(H2Error::InvalidStreamId);
    }
    let (mut c, mut s, mut wire) = (cli(), H2Connection::new(H2Config::new().with_max_control_frames(2)), Vec::new());
    c.send_priority_update(1, b"u=0, i", &mut wire).unwrap();
    assert_eq!(s.feed_frame(&wire).unwrap().0, H2Event::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=0, i" });
    s.feed_frame(&wire).unwrap();
    assert_eq!(s.feed_frame(&wire), Err(H2Error::ControlFrameLimitExceeded));
}
#[test]
fn bytesink_slicesink_and_rollback() {
    let mut s = srv();
    let settings = [Setting { id: SettingId::MaxConcurrentStreams, value: 64 }, Setting { id: SettingId::MaxFrameSize, value: 16_384 }];
    let mut buf = [0u8; 64];
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!(write_client_preface(&mut sink), Ok(CLIENT_PREFACE.len()));
    assert_eq!(sink.into_written(), CLIENT_PREFACE);
    check_sink(10, |s| write_client_preface(s), Err(H2Error::BufferTooSmall));
    check_sink(17, |sk| s.send_ping(*b"12345678", false, sk), Ok(17));
    check_sink(16, |sk| s.send_ping(*b"12345678", false, sk), Err(H2Error::BufferTooSmall));
    check_sink(21, |sk| encode_settings(&settings, sk), Ok(21));
    check_sink(20, |sk| encode_settings(&settings, sk), Err(H2Error::BufferTooSmall));
}
#[test]
fn local_settings_ack_sync() {
    let (mut s, mut out) = (H2Connection::new(H2Config::new().with_max_frame_size(32_768)), Vec::new());
    s.feed_frame(&hdr_f(1, false, true, &std_req(b"POST", b"/"))).unwrap();
    assert_eq!(s.stream_recv_window(1), Some(65_535));
    s.send_settings(&[Setting { id: SettingId::MaxFrameSize, value: 16_384 }, Setting { id: SettingId::InitialWindowSize, value: 32_768 }], &mut out).unwrap();
    assert_eq!((s.pending_settings_acks(), s.stream_recv_window(1)), (1, Some(65_535)));
    let big_data = data_f(1, false, &vec![b'x'; 20_000]);
    assert!(matches!(s.feed_frame(&big_data), Ok((H2Event::Data { stream_id: 1, .. }, _))));
    assert_eq!(s.stream_recv_window(1), Some(65_535 - 20_000));
    s.feed_frame(&set_ack_f()).unwrap();
    assert_eq!((s.pending_settings_acks(), s.stream_recv_window(1), s.feed_frame(&big_data)), (0, Some(12_768), Err(H2Error::FrameSizeError)));
}
#[test]
fn padded_data_flow_control_and_release_capacity() {
    let mut s = srv();
    s.feed_frame(&hdr_f(1, false, true, &std_req(b"POST", b"/pad"))).unwrap();
    for (data, pad_len, flow_len) in [(&[b'p'; 100][..], 50u8, 151u32), (&[][..], 20, 21)] {
        let wire = enc_f(&Frame::Data { stream_id: 1, data, end_stream: false, pad_len });
        assert!(matches!(s.feed_frame(&wire).unwrap().0, H2Event::Data { stream_id: 1, data: d, end_stream: false } if d.len() == data.len()));
        assert_eq!((s.last_data_flow_len(), s.conn_recv_window(), s.stream_recv_window(1)), (flow_len, 65_535 - flow_len as i64, Some(65_535 - flow_len as i64)));
        s.release_capacity(1, data.len() as u32, &mut Vec::new()).unwrap();
        assert_eq!((s.conn_recv_window(), s.stream_recv_window(1)), (65_535, Some(65_535)));
    }
}
#[test]
fn refused_stream_continuation_hpack_sync() {
    let (mut s, mut enc) = (H2Connection::new(H2Config::new().with_max_concurrent_streams(1)), HpackEncoder::default());
    let b1 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/1")]);
    let b2 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/2"), (b"x-custom", b"synced")]);
    let b3 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/2"), (b"x-custom", b"synced")]);
    s.feed_frame(&hdr_f(1, false, true, &b1)).unwrap();
    let (p1, p2) = b2.split_at(b2.len() / 2);
    assert_eq!(s.feed_frame(&hdr_f(3, true, false, p1)).unwrap().0, H2Event::ContinuationPending { stream_id: 3 });
    assert_eq!(s.feed_frame(&enc_f(&Frame::Continuation { stream_id: 3, end_headers: true, header_block: p2 })), Err(H2Error::MaxConcurrentStreamsExceeded));
    s.feed_frame(&rst_f(1)).unwrap();
    assert!(matches!(s.feed_frame(&hdr_f(5, true, true, &b3)).unwrap().0, H2Event::RequestHeaders { stream_id: 5, .. }));
    assert_eq!(s.header_scratch().iter().find(|(k, _)| *k == b"x-custom"), Some((b"x-custom".as_slice(), b"synced".as_slice())));
}
#[test]
fn error_scope_graceful_goaway_and_monotonicity() {
    check_table! { |e: H2Error| (e.scope(), e.is_stream_error());
        H2Error::RefusedStream => (ErrorScope::Stream, true); H2Error::StreamClosed => (ErrorScope::Stream, true);
        H2Error::MaxConcurrentStreamsExceeded => (ErrorScope::Stream, true); H2Error::HeaderSecurity(SecureError::DuplicateContentLength) => (ErrorScope::Stream, true);
        H2Error::ProtocolError => (ErrorScope::Connection, false); H2Error::CompressionError => (ErrorScope::Connection, false); H2Error::FlowControlError => (ErrorScope::Connection, false);
    }
    let (mut s, mut out, blk) = (srv(), Vec::new(), std_req(b"GET", b"/"));
    s.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    s.begin_graceful_shutdown(*b"drain123", &mut out).unwrap();
    let (f1, n1) = pf(&out);
    let (f_ping, _) = pf(&out[n1..]);
    assert_eq!((f1, f_ping, n1 > 0, s.is_drained()), (Frame::GoAway { last_stream_id: 0x7FFF_FFFF, error_code: ErrorCode::NoError, debug_data: &[] }, Frame::Ping { ack: false, opaque_data: *b"drain123" }, true, false));
    s.feed_frame(&hdr_f(3, true, true, &blk)).unwrap();
    out.clear();
    s.finish_graceful_shutdown(&mut out).unwrap();
    assert_eq!((pf(&out).0, s.feed_frame(&hdr_f(5, true, true, &blk))), (Frame::GoAway { last_stream_id: 3, error_code: ErrorCode::NoError, debug_data: &[] }, Err(H2Error::RefusedStream)));
    for sid in [1u32, 3] {
        s.feed_frame(&rst_f(sid)).unwrap();
    }
    assert!(s.is_drained());
    let mut c = H2Connection::new_client(H2Config::new().with_max_control_frames(3));
    let ga = |id| enc_f(&Frame::GoAway { last_stream_id: id, error_code: ErrorCode::NoError, debug_data: &[] });
    assert!(c.feed_frame(&ga(5)).is_ok());
    assert_eq!(c.feed_frame(&ga(7)), Err(H2Error::ProtocolError));
    assert!(c.feed_frame(&ga(3)).is_ok());
    assert_eq!(c.feed_frame(&ga(1)), Err(H2Error::ControlFrameLimitExceeded));
}
#[test]
fn flood_guards_1xx_and_h2c_settings() {
    let (mut c, mut s, mut c2s, mut s2c) = (H2Connection::new_client(H2Config::new().with_max_informational_responses(2)), srv(), Vec::new(), Vec::new());
    let sid = c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")], true, &mut c2s).unwrap();
    s.feed_frame(&c2s).unwrap();
    for i in 0..3 {
        s2c.clear();
        s.send_informational_response(sid, &[(b":status", b"103"), (b"link", b"</a.css>; rel=preload")], &mut s2c).unwrap();
        if i < 2 {
            assert!(matches!(c.feed_frame(&s2c), Ok((H2Event::InformationalResponse { stream_id: 1, .. }, _))));
        } else {
            assert_eq!(c.feed_frame(&s2c), Err(H2Error::ControlFrameLimitExceeded));
        }
    }
    let b64 = String::from_utf8(b64url_encode_no_pad(&vec![0u8; 390])).unwrap();
    let req = format!("GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: {b64}\r\n\r\n");
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), req.as_bytes()).err(), Some(H2Error::ControlFrameLimitExceeded));
}
#[test]
fn rfc9218_priority_and_stream_table_stress() {
    check_table! { StreamPriority::parse_or_default;
        b"".as_slice() => StreamPriority::default(); b"u=0, i" => StreamPriority { urgency: 0, incremental: true };
        b"u=7, i=?0, x=ignored" => StreamPriority { urgency: 7, incremental: false }; b"u=8" => StreamPriority::default(); b"u=-1" => StreamPriority::default();
    }
    let (mut s, mut c) = (H2Connection::new(H2Config::new().with_no_rfc7540_priorities(true)), H2Connection::new_client(H2Config::new().with_no_rfc7540_priorities(true)));
    assert_eq!((s.local_no_rfc7540_priorities(), s.peer_no_rfc7540_priorities()), (true, false));
    s.feed_frame(&set_f(&[Setting { id: SettingId::NoRfc7540Priorities, value: 1 }])).unwrap();
    assert!(s.peer_no_rfc7540_priorities());
    assert_eq!(s.feed_frame(&set_f(&[Setting { id: SettingId::NoRfc7540Priorities, value: 0 }])), Err(H2Error::ProtocolError));
    assert_eq!(c.feed_frame(&enc_f(&Frame::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=1" })), Err(H2Error::ProtocolError));
    check_table! { |r| parse_frame(r, MIN_MAX_FRAME_SIZE);
        &[0, 0, 4, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 2] => Err(H2Error::InvalidStreamId);
        &[0, 0, 4, 0x11, 0, 0, 0, 0, 0, 0, 0, 0, 3] => Err(H2Error::InvalidStreamId);
        &[0, 0, 4, 0x05, 0x04, 0, 0, 0, 1, 0, 0, 0, 3] => Err(H2Error::InvalidStreamId);
    }
    let (mut st, blk) = (H2Connection::new(H2Config::new().with_max_concurrent_streams(256)), std_req(b"POST", b"/s"));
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
    let mk_s = |flags: u8, sid: u32, pairs: &[(u16, u32)]| {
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
        let w = mk_s(flags, sid, pairs);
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
        assert_eq!(parse_frame(&mk_s(flags, sid, pairs), MIN_MAX_FRAME_SIZE), Err(err));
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
    let (mut conn, mut enc, mut out) = (srv(), HpackEncoder::default(), Vec::new());
    let req_end = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"ex.com")]);
    assert!(matches!(conn.feed_frame(&hdr_f(1, true, true, &req_end)), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));
    assert_eq!((conn.feed_frame(&data_f(1, false, &[b'x'; 200])), conn.conn_recv_window()), (Err(H2Error::StreamClosed), DEFAULT_INITIAL_WINDOW_SIZE as i64 - 200));
    let req_cl = encode_req(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"ex.com"), (b"content-length", b"4")]);
    assert!(matches!(conn.feed_frame(&hdr_f(3, false, true, &req_cl)), Ok((H2Event::RequestHeaders { stream_id: 3, .. }, _))));
    assert_eq!((conn.feed_frame(&data_f(3, false, &[b'y'; 100])), conn.conn_recv_window()), (Err(H2Error::ContentLengthMismatch), DEFAULT_INITIAL_WINDOW_SIZE as i64 - 300));
    conn.flush_window_updates(None, &mut out).unwrap();
    assert_eq!((conn.conn_recv_window(), pf(&out).0), (DEFAULT_INITIAL_WINDOW_SIZE as i64, Frame::WindowUpdate { stream_id: 0, increment: 300 }));
    let (mut s, mut cenc) = (srv(), HpackEncoder::default());
    let b1 = encode_req(&mut cenc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/1"), (b":authority", b"a.test")]);
    assert!(matches!(s.feed_frame(&hdr_f(1, true, true, &b1)), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));
    let b_closed = encode_req(&mut cenc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/1"), (b":authority", b"a.test"), (b"x-dyn-sync", b"must-stay-synced")]);
    let (p1, p2) = b_closed.split_at(b_closed.len() / 2);
    assert_eq!(s.feed_frame(&hdr_f(1, true, false, p1)).unwrap().0, H2Event::ContinuationPending { stream_id: 1 });
    assert_eq!(s.feed_frame(&enc_f(&Frame::Continuation { stream_id: 1, end_headers: true, header_block: p2 })), Err(H2Error::StreamClosed));
    let b3 = encode_req(&mut cenc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/3"), (b":authority", b"a.test"), (b"x-dyn-sync", b"must-stay-synced")]);
    assert!(matches!(s.feed_frame(&hdr_f(3, true, true, &b3)), Ok((H2Event::RequestHeaders { stream_id: 3, .. }, _))));
    assert!(s.header_scratch().iter().any(|(k, v)| k == b"x-dyn-sync" && v == b"must-stay-synced"));
    let (mut c, mut wire, mut senc) = (cli(), Vec::new(), HpackEncoder::default());
    assert_eq!(c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.test")], true, &mut wire).unwrap(), 1);
    let (r1, r_closed, r3) = (
        encode_req(&mut senc, &[(b":status", b"200")]),
        encode_req(&mut senc, &[(b":status", b"200"), (b"x-srv-dyn", b"synced-client")]),
        encode_req(&mut senc, &[(b":status", b"200"), (b"x-srv-dyn", b"synced-client")]),
    );
    assert!(matches!(c.feed_frame(&hdr_f(1, true, true, &r1)), Ok((H2Event::Response { stream_id: 1, .. }, _))));
    assert_eq!(c.feed_frame(&hdr_f(1, true, true, &r_closed)), Err(H2Error::ConnectionStreamClosed));
    assert_eq!(c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/2"), (b":authority", b"a.test")], true, &mut wire).unwrap(), 3);
    assert!(matches!(c.feed_frame(&hdr_f(3, true, true, &r3)), Ok((H2Event::Response { stream_id: 3, .. }, _))));
    assert!(c.header_scratch().iter().any(|(k, v)| k == b"x-srv-dyn" && v == b"synced-client"));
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
    let (mut c, mut tx) = (cli(), Vec::new());
    assert_eq!(c.remote_max_header_list_size(), None);
    assert_eq!((c.feed_frame(&set_f(&[Setting { id: SettingId::MaxHeaderListSize, value: 128 }])).unwrap().0, c.remote_max_header_list_size()), (H2Event::Settings { ack: false }, Some(128)));
    assert_eq!(c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.test"), (b"x-huge", &[b'z'; 100])], true, &mut tx), Err(H2Error::HeaderListTooLarge));
    assert!(tx.is_empty());
    let mut s = srv();
    s.feed_frame(&hdr_f(1, true, true, &encode_req(&mut HpackEncoder::default(), &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.test")]))).unwrap();
    assert_eq!(s.send_response(1, &[(b":status", b"103")], false, &mut tx), Err(H2Error::InvalidPseudoHeader));
    s.send_response(1, &[(b":status", b"200")], false, &mut tx).unwrap();
    assert_eq!(s.send_trailers(1, &[(b":status", b"200")], &mut tx), Err(H2Error::InvalidPseudoHeader));
    assert_eq!(encode_frame(&Frame::Priority { stream_id: 5, priority: PrioritySpec { exclusive: false, dependency: 5, weight: 16 } }, &mut tx), Err(H2Error::ProtocolError));
}
#[test]
fn transactional_slicesink_rollback_all_outbound() {
    let mut s = srv();
    s.feed_frame(&hdr_f(1, false, true, &encode_req(&mut HpackEncoder::default(), &[(b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/tx"), (b":authority", b"tx.test")]))).unwrap();
    s.feed_frame(&data_f(1, false, &[b'a'; 100])).unwrap();
    check_sink(8, |sk| s.send_window_update(0, 100, sk), Err(H2Error::BufferTooSmall));
    assert_eq!(s.conn_recv_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64 - 100);
    check_sink(16, |sk| s.release_capacity(1, 100, sk), Err(H2Error::BufferTooSmall));
    assert_eq!(s.conn_recv_window(), DEFAULT_INITIAL_WINDOW_SIZE as i64 - 100);
    check_sink(8, |sk| s.send_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 16 }], sk), Err(H2Error::BufferTooSmall));
    assert_eq!(s.feed_frame(&set_ack_f()), Err(H2Error::ProtocolError));
    check_sink(8, |sk| s.begin_graceful_shutdown(*b"ping1234", sk), Err(H2Error::BufferTooSmall));
    check_sink(8, |sk| s.send_response(1, &[(b":status", b"200"), (b"x-tx", b"rollback-check")], false, sk), Err(H2Error::BufferTooSmall));
    let mut ok_buf = [0u8; 256];
    let mut ok_sink = SliceSink::new(&mut ok_buf);
    s.send_response(1, &[(b":status", b"200"), (b"x-tx", b"rollback-check")], false, &mut ok_sink).unwrap();
    assert!(ok_sink.into_written().len() > 9);
    let cw_before = s.conn_send_window();
    check_sink(8, |sk| s.send_data(1, b"hello world", true, sk), Err(H2Error::BufferTooSmall));
    assert_eq!(s.conn_send_window(), cw_before);
}
#[test]
fn window_update_coalescing_and_flush() {
    let (mut s, mut out) = (H2Connection::new(H2Config::new().with_window_update_threshold(256)), Vec::new());
    s.feed_frame(&hdr_f(1, false, true, &encode_req(&mut HpackEncoder::default(), &[(b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/wu"), (b":authority", b"wu.test")]))).unwrap();
    for b in *b"ab" {
        s.feed_frame(&data_f(1, false, &[b; 100])).unwrap();
        s.release_capacity(1, 100, &mut out).unwrap();
        assert!(out.is_empty());
    }
    s.feed_frame(&data_f(1, false, &[b'c'; 100])).unwrap();
    s.release_capacity(1, 100, &mut out).unwrap();
    let (f1, n1) = pf(&out);
    let (f2, n2) = pf(&out[n1..]);
    assert_eq!((n1 + n2, f1, f2, s.conn_recv_window()), (out.len(), Frame::WindowUpdate { stream_id: 0, increment: 300 }, Frame::WindowUpdate { stream_id: 1, increment: 300 }, DEFAULT_INITIAL_WINDOW_SIZE as i64));
    out.clear();
    s.feed_frame(&data_f(1, false, &[b'd'; 50])).unwrap();
    s.release_capacity(1, 50, &mut out).unwrap();
    assert!(out.is_empty());
    s.flush_window_updates(Some(1), &mut out).unwrap();
    assert_eq!((out.len(), s.conn_recv_window()), (26, DEFAULT_INITIAL_WINDOW_SIZE as i64));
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
    let (mut s, mut enc, mut wire) = (srv(), HpackEncoder::default(), Vec::new());
    let pu1 = enc_f(&Frame::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=1, i" });
    assert_eq!(s.feed_frame(&pu1).unwrap().0, H2Event::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=1, i" });
    let r1 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/1"), (b":authority", b"p.test"), (b"priority", b"u=5")]);
    let r3 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/3"), (b":authority", b"p.test"), (b"priority", b"u=0")]);
    let r5 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/5"), (b":authority", b"p.test")]);
    for (sid, blk) in [(1, &r1), (3, &r3), (5, &r5)] {
        s.feed_frame(&hdr_f(sid, false, true, blk)).unwrap();
    }
    assert_eq!((s.stream_priority(1), s.stream_priority(3), s.stream_priority(5)), (StreamPriority { urgency: 1, incremental: true }, StreamPriority { urgency: 0, incremental: false }, StreamPriority::default()));
    assert!(s.set_stream_priority(5, StreamPriority { urgency: 1, incremental: true }));
    assert_eq!(s.next_writable_stream(), Some(3));
    s.send_response(3, &[(b":status", b"200")], true, &mut wire).unwrap();
    assert_eq!(s.next_writable_stream(), Some(1));
    let mut sched = PriorityScheduler::new();
    for (sid, p) in [(5, s.stream_priority(5)), (1, s.stream_priority(1)), (3, StreamPriority { urgency: 0, incremental: false })] {
        sched.push(sid, p);
    }
    assert_eq!((sched.next_stream(&s, true), sched.next_stream(&s, true), sched.next_stream(&s, true)), (Some(5), Some(1), Some(5)));
    assert_eq!(
        s.feed_frame(&enc_f(&Frame::PriorityUpdate { push: false, prioritized_element_id: 3, priority_field_value: b"u=2" })).unwrap().0,
        H2Event::PriorityUpdate { push: false, prioritized_element_id: 3, priority_field_value: b"u=2" }
    );
    assert_eq!(
        (StreamPriority::try_parse(b"u=1\r\n"), StreamPriority::try_parse(b"u=1\x00"), StreamPriority::parse(b"u=0\x7f"), StreamPriority::parse_or_default(b"u=0\x7f")),
        (None, None, None, StreamPriority::default())
    );
    s.feed_frame(&enc_f(&Frame::PriorityUpdate { push: false, prioritized_element_id: 1, priority_field_value: b"u=0\r\n" })).unwrap();
    assert_eq!(s.stream_priority(1), StreamPriority { urgency: 1, incremental: true });
    let (_ovf, mut dyn_vec) = (marbhttp_h2::SinkOverflow, Vec::new());
    let dyn_sink: &mut dyn ByteSink = &mut dyn_vec;
    assert_eq!(write_client_preface(dyn_sink), Ok(CLIENT_PREFACE.len()));
    assert!(encode_frame(&Frame::Ping { ack: false, opaque_data: [7; 8] }, dyn_sink).is_ok());
    assert!(StreamPriority { urgency: 1, incremental: true }.encode(dyn_sink).is_ok());
}
#[test]
fn h2c_hop_by_hop_stripping_error_scopes_and_preface_enforcement() {
    let settings_b64 = String::from_utf8(b64url_encode_no_pad(&[0, 3, 0, 0, 0, 100])).unwrap();
    let req_hop = format!("GET /items HTTP/1.1\r\nHost: secure.example:443\r\nConnection: Upgrade, HTTP2-Settings, X-Hop-A, x-hop-b\r\nUpgrade: h2c\r\nHTTP2-Settings: {settings_b64}\r\nX-Hop-A: secret\r\nX-Hop-B: drop-me\r\nX-Keep: yes\r\n\r\n");
    let (conn_hop, head_hop, _) = H2Connection::from_h2c_upgrade(H2Config::new(), req_hop.as_bytes()).unwrap();
    assert!(
        head_hop.scheme(conn_hop.header_scratch()) == Some(b"http".as_slice())
            && conn_hop.header_scratch().iter().any(|(k, v)| k == b"x-keep" && v == b"yes")
            && !conn_hop.header_scratch().iter().any(|(k, _)| k == b"x-hop-a" || k == b"x-hop-b")
    );
    let req_abs_https = format!("GET https://api.example/v1 HTTP/1.1\r\nHost: api.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: {settings_b64}\r\n\r\n");
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), req_abs_https.as_bytes()).unwrap_err(), H2Error::InvalidH2cUpgrade);
    let req_abs_http = format!("GET http://api.example/v1 HTTP/1.1\r\nHost: api.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: {settings_b64}\r\n\r\n");
    let (conn_abs, head_abs, _) = H2Connection::from_h2c_upgrade(H2Config::new(), req_abs_http.as_bytes()).unwrap();
    assert_eq!((head_abs.scheme(conn_abs.header_scratch()), head_abs.path(conn_abs.header_scratch())), (Some(b"http".as_slice()), Some(b"/v1".as_slice())));
    assert!(
        (H2Error::Incomplete.scope(), H2Error::BufferTooSmall.scope()) == (ErrorScope::Local, ErrorScope::Local)
            && H2Error::Incomplete.is_local_error()
            && !H2Error::Incomplete.is_connection_error()
            && !H2Error::Incomplete.is_stream_error()
    );
    assert_eq!(
        (
            H2Error::StreamFlowControlError.scope(),
            H2Error::StreamFlowControlError.error_code(),
            H2Error::StreamProtocolError.scope(),
            H2Error::StreamProtocolError.error_code(),
            parse_frame(&[0, 0, 4, 0x8, 0, 0, 0, 0, 0, 0, 0, 0, 0], MIN_MAX_FRAME_SIZE),
            parse_frame(&[0, 0, 4, 0x8, 0, 0, 0, 0, 1, 0, 0, 0, 0], MIN_MAX_FRAME_SIZE)
        ),
        (ErrorScope::Stream, ErrorCode::FlowControlError, ErrorScope::Stream, ErrorCode::ProtocolError, Err(H2Error::ProtocolError), Err(H2Error::StreamProtocolError))
    );
    let (blk, mut fc) = (std_req(b"POST", b"/"), H2Connection::new(H2Config::new().with_initial_window_size(16)));
    for sid in [1u32, 3] {
        fc.feed_frame(&hdr_f(sid, false, true, &blk)).unwrap();
    }
    assert_eq!((fc.feed_frame(&data_f(1, false, &[b'a'; 20])), fc.stream_state(1), fc.stream_state(3), fc.active_stream_count()), (Err(H2Error::StreamFlowControlError), StreamState::Closed, StreamState::Open, 1));
    assert!(fc.feed_frame(&data_f(3, true, b"ok")).is_ok());
    fc.feed_frame(&hdr_f(5, false, true, &blk)).unwrap();
    assert_eq!((fc.feed_frame(&wu_f(5, MAX_WINDOW_SIZE)), fc.stream_state(5)), (Err(H2Error::StreamFlowControlError), StreamState::Closed));
    let (mut nw, mut s_out) = (H2Connection::new(H2Config::new().with_initial_window_size(10)), Vec::new());
    nw.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    nw.feed_frame(&data_f(1, false, &[b'z'; 10])).unwrap();
    nw.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: 0 }], &mut s_out).unwrap();
    nw.feed_frame(&set_ack_f()).unwrap();
    assert_eq!((nw.stream_recv_window(1), nw.feed_frame(&data_f(1, true, b"")).unwrap().0), (Some(-10), H2Event::Data { stream_id: 1, data: b"", end_stream: true }));
    let mut hcl = srv();
    hcl.feed_frame(&hdr_f(1, true, true, &blk)).unwrap();
    assert_eq!(
        (hcl.stream_state(1), hcl.active_stream_count(), hcl.feed_frame(&data_f(1, false, b"bad")), hcl.stream_state(1), hcl.active_stream_count()),
        (StreamState::HalfClosedRemote, 1, Err(H2Error::StreamClosed), StreamState::Closed, 0)
    );
}
#[test]
fn require_preface_enforces_initial_settings_before_other_frames() {
    let blk = std_req(b"POST", b"/");
    let mut psrv = H2Connection::new(H2Config::new().with_require_preface(true));
    assert_eq!(psrv.feed_frame(&set_f(&[])), Err(H2Error::InvalidPreface));
    psrv.feed_preface(CLIENT_PREFACE).unwrap();
    assert!(psrv.preface_received() && !psrv.remote_settings_received());
    assert_eq!((psrv.feed_frame(&set_ack_f()), psrv.feed_frame(&hdr_f(1, true, true, &blk))), (Err(H2Error::ProtocolError), Err(H2Error::ProtocolError)));
    psrv.feed_frame(&set_f(&[])).unwrap();
    assert!(psrv.remote_settings_received() && psrv.feed_frame(&hdr_f(1, true, true, &blk)).is_ok());
    let (mut pcli, ping) = (H2Connection::new_client(H2Config::new().with_require_preface(true)), enc_f(&Frame::Ping { ack: false, opaque_data: [0; 8] }));
    assert_eq!(pcli.feed_frame(&ping), Err(H2Error::ProtocolError));
    pcli.feed_frame(&set_f(&[])).unwrap();
    assert!(pcli.remote_settings_received() && pcli.feed_frame(&ping).is_ok());
}
#[test]
fn priority_scheduler_o1_rst_decay_and_local_reset_grace() {
    let (blk, mut sched, mut sc, mut tx) = (std_req(b"POST", b"/"), PriorityScheduler::new(), H2Connection::new(H2Config::new().with_max_concurrent_streams(256)), Vec::new());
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
    let (mut gr, mut genc) = (srv(), HpackEncoder::default());
    gr.feed_frame(&hdr_f(1, false, true, &encode_req(&mut genc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/g1")]))).unwrap();
    tx.clear();
    gr.send_rst_stream(1, ErrorCode::Cancel, &mut tx).unwrap();
    assert_eq!((gr.feed_frame(&data_f(1, false, &[b'x'; 50])).unwrap().0, gr.conn_recv_window()), (H2Event::Ignored { frame_type: FrameType::Data, stream_id: 1 }, DEFAULT_INITIAL_WINDOW_SIZE as i64 - 50));
    assert_eq!(gr.feed_frame(&hdr_f(1, true, true, &encode_req(&mut genc, &[(b"x-grace-dyn", b"kept-in-sync")]))).unwrap().0, H2Event::Ignored { frame_type: FrameType::Headers, stream_id: 1 });
    assert!(
        matches!(
            gr.feed_frame(&hdr_f(3, true, true, &encode_req(&mut genc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/g3"), (b"x-grace-dyn", b"kept-in-sync")]))),
            Ok((H2Event::RequestHeaders { stream_id: 3, .. }, _))
        ) && gr.header_scratch().iter().any(|(k, v)| k == b"x-grace-dyn" && v == b"kept-in-sync")
    );
}
#[test]
fn stream_error_rst_accounting_closed_hpack_sync_and_101_rejection() {
    let (blk, mut cve) = (std_req(b"POST", b"/"), H2Connection::new(H2Config::new().with_initial_window_size(8).with_max_rst_stream_per_conn(2)));
    for sid in [1u32, 3, 5] {
        cve.feed_frame(&hdr_f(sid, false, true, &blk)).unwrap();
    }
    let e1 = cve.feed_frame(&[0, 0, 4, 0x8, 0, 0, 0, 0, 1, 0, 0, 0, 0]).unwrap_err();
    assert!(e1.is_stream_error() && e1 == H2Error::StreamProtocolError && cve.rst_stream_count() == 1);
    let e2 = cve.feed_frame(&data_f(3, false, &[b'a'; 16])).unwrap_err();
    assert!(e2.is_stream_error() && e2.error_code() == ErrorCode::FlowControlError && cve.rst_stream_count() == 2 && cve.feed_frame(&wu_f(5, MAX_WINDOW_SIZE)) == Err(H2Error::RapidResetLimitExceeded));
    let (mut s, mut enc) = (srv(), HpackEncoder::default());
    let (r1, r1_e, r1_a, r3) = (
        encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/1")]),
        encode_req(&mut enc, &[(b"x-closed-sync", b"alpha")]),
        encode_req(&mut enc, &[(b"x-closed-sync2", b"beta")]),
        encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/3"), (b"x-closed-sync", b"alpha"), (b"x-closed-sync2", b"beta")]),
    );
    s.feed_frame(&hdr_f(1, true, true, &r1)).unwrap();
    assert_eq!((s.feed_frame(&hdr_f(1, true, true, &r1_e)), s.feed_frame(&hdr_f(1, true, true, &r1_a))), (Err(H2Error::StreamClosed), Err(H2Error::ConnectionStreamClosed)));
    assert!(
        matches!(s.feed_frame(&hdr_f(3, true, true, &r3)), Ok((H2Event::RequestHeaders { stream_id: 3, .. }, _)))
            && s.header_scratch().iter().any(|(k, v)| k == b"x-closed-sync" && v == b"alpha")
            && s.header_scratch().iter().any(|(k, v)| k == b"x-closed-sync2" && v == b"beta")
    );
    let (mut mw, mut out) = (srv(), Vec::new());
    mw.feed_frame(&hdr_f(1, true, true, &blk)).unwrap();
    assert_eq!((mw.feed_frame(&data_f(1, false, &[b'x'; 100])), mw.conn_recv_window()), (Err(H2Error::StreamClosed), DEFAULT_INITIAL_WINDOW_SIZE as i64 - 100));
    mw.send_window_update(0, 60, &mut out).unwrap();
    mw.replenish_recv_window(0, 40).unwrap();
    out.clear();
    assert_eq!((mw.conn_recv_window(), mw.flush_window_updates(None, &mut out).unwrap(), out.is_empty()), (DEFAULT_INITIAL_WINDOW_SIZE as i64, 0, true));
    let (mut s101, mut c101, mut wire, mut tx) = (srv(), cli(), Vec::new(), Vec::new());
    let sid = c101.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/ws")], true, &mut wire).unwrap();
    s101.feed_frame(&wire).unwrap();
    assert_eq!(
        (s101.send_informational_response(sid, &[(b":status", b"101")], &mut tx), s101.send_informational_response(sid, &[(b":status", b"103"), (b"link", b"</a.css>; rel=preload")], &mut tx).is_ok()),
        (Err(H2Error::InvalidPseudoHeader), true)
    );
    let err101 = c101.feed_frame(&hdr_f(sid, false, true, &encode_req(&mut HpackEncoder::default(), &[(b":status", b"101")]))).unwrap_err();
    assert!(
        err101 == H2Error::InvalidPseudoHeader
            && err101.is_stream_error()
            && c101.stream_state(sid) == StreamState::Closed
            && validate_h2_response(&scratch_of(&[(b":status", b"101")]), &SecureConfig::new()) == Err(H2Error::InvalidPseudoHeader)
    );
}
#[test]
fn pre_ack_settings_grace_scheduler_cleanup_and_decoder_max_table_size() {
    let (blk, mut pre, mut set_out, mut penc) = (
        std_req(b"POST", b"/"),
        H2Connection::new(H2Config::new().with_initial_window_size(16).with_header_table_size(256).with_max_concurrent_streams(1).with_max_header_list_size(128)),
        Vec::new(),
        HpackEncoder::default(),
    );
    pre.send_local_settings(&mut set_out).unwrap();
    let big_req = encode_req(&mut penc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/pre"), (b"x-pre", &[b'p'; 160])]);
    assert!(
        matches!(pre.feed_frame(&hdr_f(1, false, true, &big_req)), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _)))
            && matches!(pre.feed_frame(&hdr_f(3, false, true, &blk)), Ok((H2Event::RequestHeaders { stream_id: 3, .. }, _)))
            && matches!(pre.feed_frame(&data_f(1, false, &[b'd'; 64])), Ok((H2Event::Data { stream_id: 1, .. }, _)))
    );
    pre.feed_frame(&set_ack_f()).unwrap();
    assert_eq!((pre.stream_recv_window(1), pre.feed_frame(&hdr_f(5, true, true, &blk))), (Some(16 - 64), Err(H2Error::InvalidDynamicTableSizeUpdate)));
    let (mut sched, mut sc) = (PriorityScheduler::new(), srv());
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
    check_table! { |b: &[u8]| dec.decode_into(b, &mut scratch, 65_536); &[0x82] => Err(H2Error::InvalidDynamicTableSizeUpdate); &[] => Err(H2Error::InvalidDynamicTableSizeUpdate); &bad_upd => Err(H2Error::InvalidDynamicTableSizeUpdate); }
    for b in [&ok_upd[..], &[0x82][..]] {
        dec.decode_into(b, &mut scratch, 65_536).unwrap();
        assert_eq!(scratch.get(0), Some((b":method".as_slice(), b"GET".as_slice())));
    }
}
#[test]
fn warm_hpack_dynamic_table_provenance() {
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
        let (mut enc, mut dec, mut scratch, mut s) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), srv());
        enc.set_use_huffman(use_huffman);
        let (b1, b2) = (encode_req(&mut enc, &req), encode_req(&mut enc, &req));
        assert!(b2.len() <= req.len() + 2);
        for b in [&b1, &b2] {
            dec.decode_into(b, &mut scratch, 65_536).unwrap();
            assert_eq!(validate_h2_request(&scratch, &SecureConfig::new()).unwrap().header_count, req.len());
        }
        assert_eq!((scratch.get(4), scratch.get(5)), (Some((b"x-request-id".as_slice(), b"req-9f8e7d6c5b4a".as_slice())), Some((b"user-agent".as_slice(), b"marbhttp-bench/1.0".as_slice()))));
        assert!(matches!(s.feed_frame(&hdr_f(1, true, true, &b1)), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));
        assert!(matches!(s.feed_frame(&hdr_f(3, true, true, &b2)), Ok((H2Event::RequestHeaders { stream_id: 3, .. }, _))));
        assert_eq!(s.stream_priority(3), StreamPriority { urgency: 1, incremental: true });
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
fn scratch_reset_and_peer_table_shrink_below_4096() {
    let (mut dec, mut scratch, big_val) = (HpackDecoder::new(0), HeaderBlockScratch::new(), vec![b'v'; 512]);
    let big_blk = encode_req(&mut HpackEncoder::new(0), &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/big"), (b"x-big", &big_val)]);
    dec.decode_into(&big_blk, &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), 5);
    dec.decode_into(&[0x82, 0x87, 0x84], &mut scratch, 65_536).unwrap();
    assert_eq!(scratch.len(), 3);
    scratch.push_raw(b":authority", b"clean.example").unwrap();
    assert_eq!((scratch.len(), scratch.get(0), scratch.get(3)), (4, Some((b":method".as_slice(), b"GET".as_slice())), Some((b":authority".as_slice(), b"clean.example".as_slice()))));
    assert!(validate_h2_request(&scratch, &SecureConfig::new()).is_ok());
    let (mut c, mut s, mut s2c, mut c2s) = (H2Connection::new_client(H2Config::new().with_header_table_size(1024)), H2Connection::new(H2Config::new().with_header_table_size(2048)), Vec::new(), Vec::new());
    s.send_local_settings(&mut s2c).unwrap();
    c.feed_frame(&s2c).unwrap();
    c.send_settings_ack(&mut c2s).unwrap();
    s.feed_frame(&c2s).unwrap();
    c2s.clear();
    c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/shrink")], true, &mut c2s).unwrap();
    let (Frame::Headers { header_block, .. }, _) = pf(&c2s) else { unreachable!() };
    assert_eq!(header_block[0] & 0xE0, 0x20, "must emit dynamic table size update");
    assert!(matches!(s.feed_frame(&c2s), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));
}
#[test]
fn pre_ack_streams_local_reset_flood_and_settings_coalesce() {
    let (blk, mut s, mut out) = (std_req(b"GET", b"/"), H2Connection::new(H2Config::new().with_max_concurrent_streams(10)), Vec::new());
    s.send_local_settings(&mut out).unwrap();
    for i in 0..100u32 {
        assert!(matches!(s.feed_frame(&hdr_f(i * 2 + 1, false, true, &blk)), Ok((H2Event::RequestHeaders { .. }, _))));
    }
    assert_eq!(s.feed_frame(&hdr_f(201, false, true, &blk)), Err(H2Error::MaxConcurrentStreamsExceeded));
    let (mut lr, mut lr_out, mut lr2, mut lr2_out) = (H2Connection::new(H2Config::new().with_max_control_frames(3)), Vec::new(), H2Connection::new(H2Config::new().with_max_control_frames(2)), Vec::new());
    lr.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    lr.send_rst_stream(1, ErrorCode::Cancel, &mut lr_out).unwrap();
    for _ in 0..3 {
        assert_eq!(lr.feed_frame(&data_f(1, false, b"")), Ok((H2Event::Ignored { frame_type: FrameType::Data, stream_id: 1 }, 9)));
    }
    assert_eq!(lr.feed_frame(&data_f(1, false, b"")), Err(H2Error::ControlFrameLimitExceeded));
    lr2.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    lr2.send_rst_stream(1, ErrorCode::Cancel, &mut lr2_out).unwrap();
    for _ in 0..2 {
        assert!(matches!(lr2.feed_frame(&hdr_f(1, true, true, &blk)), Ok((H2Event::Ignored { frame_type: FrameType::Headers, stream_id: 1 }, _))));
    }
    assert_eq!(lr2.feed_frame(&hdr_f(1, true, true, &blk)), Err(H2Error::ControlFrameLimitExceeded));
    let mut sc = srv();
    sc.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    let too_many: Vec<Setting> = (0..65).map(|i| Setting { id: SettingId::InitialWindowSize, value: if i % 2 == 0 { 0 } else { 65_535 } }).collect();
    assert_eq!(
        (
            sc.feed_frame(&set_f(&too_many)),
            sc.feed_frame(&set_f(&[Setting { id: SettingId::InitialWindowSize, value: 0 }, Setting { id: SettingId::InitialWindowSize, value: 131_072 }, Setting { id: SettingId::InitialWindowSize, value: 32_768 }]))
                .unwrap()
                .0,
            sc.remote_initial_window_size(),
            sc.stream_send_window(1)
        ),
        (Err(H2Error::ControlFrameLimitExceeded), H2Event::Settings { ack: false }, 32_768, Some(32_768))
    );
    sc.feed_frame(&wu_f(1, MAX_WINDOW_SIZE - 32_768)).unwrap();
    assert_eq!(sc.feed_frame(&set_f(&[Setting { id: SettingId::InitialWindowSize, value: 65_535 }, Setting { id: SettingId::InitialWindowSize, value: 32_768 }])), Err(H2Error::WindowOverflow));
}
#[test]
fn rfc9113_error_scopes_and_priority_window_update() {
    let (blk, mut s, wu_zero_idle) = (std_req(b"GET", b"/"), srv(), [0, 0, 4, 0x8, 0, 0, 0, 0, 9, 0, 0, 0, 0]);
    s.feed_frame(&hdr_f(5, false, true, &blk)).unwrap();
    let (e_impl, e_data, e_idle, e_prio) = (
        s.feed_frame(&hdr_f(1, true, true, &blk)).unwrap_err(),
        s.feed_frame(&data_f(3, true, b"x")).unwrap_err(),
        s.feed_frame(&wu_zero_idle).unwrap_err(),
        s.feed_frame(&[0, 0, 4, 0x2, 0, 0, 0, 0, 5, 0, 0, 0, 0]).unwrap_err(),
    );
    let mut strict = H2Connection::new(H2Config::new().with_require_preface(true));
    strict.feed_preface(CLIENT_PREFACE).unwrap();
    let e_pre = strict.feed_frame(&wu_zero_idle).unwrap_err();
    assert_eq!(
        ((e_impl, e_impl.error_code(), e_impl.scope()), (e_data, e_data.error_code(), e_data.scope()), (e_idle, e_idle.scope()), (e_pre, e_pre.scope()), (e_prio, e_prio.error_code(), e_prio.scope())),
        (
            (H2Error::ConnectionStreamClosed, ErrorCode::StreamClosed, ErrorScope::Connection),
            (H2Error::ConnectionStreamClosed, ErrorCode::StreamClosed, ErrorScope::Connection),
            (H2Error::ProtocolError, ErrorScope::Connection),
            (H2Error::ProtocolError, ErrorScope::Connection),
            (H2Error::StreamFrameSizeError, ErrorCode::FrameSizeError, ErrorScope::Stream)
        )
    );
}
#[test]
fn o1_cold_queues_h2c_extra_hops_fairness_antithrash_and_bdp() {
    let (blk, mut s, mut out) = (std_req(b"GET", b"/"), H2Connection::new(H2Config::new().with_max_control_frames(1000)), Vec::new());
    s.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    s.feed_frame(&hdr_f(3, false, true, &blk)).unwrap();
    s.send_rst_stream(3, ErrorCode::Cancel, &mut out).unwrap();
    for _ in 0..80 {
        out.clear();
        s.send_rst_stream(1, ErrorCode::Cancel, &mut out).unwrap();
    }
    assert!(matches!(s.feed_frame(&data_f(3, false, b"late")), Ok((H2Event::Ignored { frame_type: FrameType::Data, stream_id: 3 }, _))));
    let upg = b"GET /v1/test HTTP/1.1\r\nHost: api.example.com\r\nConnection: Upgrade, HTTP2-Settings, X-Hop-One, X-Hop-Two\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAgAA\r\nX-Hop-One: drop\r\nX-Keep: yes\r\nX-Hop-Two: drop2\r\n\r\n";
    let (h2c_conn, head, consumed) = H2Connection::from_h2c_upgrade(H2Config::new(), upg).unwrap();
    assert_eq!(
        (consumed, head.regular_headers(h2c_conn.header_scratch()).iter().map(|h| (h.name.as_slice(h2c_conn.header_scratch().buffer()), h.value.as_slice(h2c_conn.header_scratch().buffer()))).collect::<Vec<_>>()),
        (upg.len(), vec![(b"x-keep".as_slice(), b"yes".as_slice())])
    );
    let (mut fc, blk_inc) = (srv(), encode_req(&mut HpackEncoder::new(0), &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/"), (b"priority", b"u=2, i")]));
    fc.feed_frame(&hdr_f(1, true, true, &blk_inc)).unwrap();
    fc.feed_frame(&hdr_f(3, true, true, &blk_inc)).unwrap();
    out.clear();
    fc.send_response(1, &[(b":status", b"200")], false, &mut out).unwrap();
    fc.send_response(3, &[(b":status", b"200")], false, &mut out).unwrap();
    assert_eq!(fc.next_writable_stream(), Some(1));
    fc.send_data(1, b"chunk1", false, &mut out).unwrap();
    assert_eq!(fc.next_writable_stream(), Some(3));
    fc.send_data(3, b"chunk3", false, &mut out).unwrap();
    assert_eq!(fc.next_writable_stream(), Some(1));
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
    let (mut enc, mut dec, mut sc, mut b_anti, oversized) = (HpackEncoder::new(256), HpackDecoder::new(256), HeaderBlockScratch::new(), Vec::new(), vec![b'x'; 200]);
    enc.encode_into(&[(b"date", b"Thu, 24 Dec 2026 00:00:00 GMT"), (b"etag", b"\"v1\""), (b"x-big", &oversized), (b"x-dup", b"same"), (b"x-dup", b"same")], &mut b_anti);
    dec.decode_into(&b_anti, &mut sc, 65_536).unwrap();
    assert_eq!((enc.dynamic_table().len(), sc.len(), sc.get(3), sc.get(4)), (1, 5, Some((b"x-dup".as_slice(), b"same".as_slice())), Some((b"x-dup".as_slice(), b"same".as_slice()))));
    let (mut bdp_srv, mut wire) = (H2Connection::new(H2Config::new().with_window_update_threshold(32_768)), Vec::new());
    bdp_srv.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    bdp_srv.send_bdp_ping(1_000, *b"bdpprobe", &mut wire).unwrap();
    assert!(matches!(pf(&wire).0, Frame::Ping { ack: false, opaque_data } if opaque_data == *b"bdpprobe"));
    for _ in 0..4 {
        bdp_srv.feed_frame(&data_f(1, false, &[b'a'; 12_000])).unwrap();
    }
    wire.clear();
    let new_win = bdp_srv.on_bdp_ping_ack(*b"bdpprobe", 21_000, 1_048_576, &mut wire).unwrap();
    assert!(bdp_srv.last_rtt_us() == Some(20_000) && new_win == Some(131_070) && matches!(pf(&wire).0, Frame::WindowUpdate { stream_id: 0, increment: 65_535 }));
    wire.clear();
    assert!(bdp_srv.set_conn_recv_window_target(262_144, &mut wire).unwrap() > 0 && bdp_srv.config().initial_connection_window_size == 262_144);
}
#[test]
fn hpack_empty_dynamic_entry_indexed_fast_path() {
    let mut dec = HpackDecoder::default();
    assert_eq!(decode_vec(&mut dec, &[0x40, 0x00, 0x00, 0xBE]), vec![(Vec::new(), Vec::new()), (Vec::new(), Vec::new())]);
    assert_eq!((dec.dynamic_table().len(), dec.dynamic_table().size()), (1, HPACK_ENTRY_OVERHEAD));
    assert_eq!(decode_vec(&mut dec, &[0xBE, 0xBE]), vec![(Vec::new(), Vec::new()), (Vec::new(), Vec::new())]);
}
#[test]
fn canonical_priority_parity_aliases_and_non_exhaustive_event() {
    let id1: fn(StreamPriority) -> marbhttp_header_secure::ExtensiblePriority = |p| p;
    let id2: fn(H2Priority) -> StreamPriority = |p| p;
    let id3: fn(H2Priority) -> marbhttp_header_secure::binary_http::ExtensiblePriority = |p| p;
    assert_eq!(id1(id2(H2Priority::new(9, true))), marbhttp_header_secure::ExtensiblePriority { urgency: 7, incremental: true });
    assert_eq!(
        (id3(H2Priority::DEFAULT), H2Priority::parse(b"u=2, i"), H2Priority::try_parse(b"u=2\x00"), H2Priority::parse_or_default(b"u=2\x00")),
        (StreamPriority::default(), Some(StreamPriority { urgency: 2, incremental: true }), None, H2Priority::DEFAULT)
    );
    let mut tiny = [0u8; 2];
    assert_eq!(H2Priority::new(1, false).encode(&mut SliceSink::new(&mut tiny)), Err(SinkOverflow));
    let id_scope: fn(H2ErrorScope) -> ErrorScope = |s| s;
    assert_eq!((id_scope(H2Error::StreamClosed.scope()), id_scope(H2Error::ProtocolError.scope()), id_scope(H2Error::Incomplete.scope())), (H2ErrorScope::Stream, H2ErrorScope::Connection, H2ErrorScope::Local));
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
    let (mut conn, sw) = (srv(), set_f(&[]));
    assert_eq!(event_tag(&conn.feed_frame(&sw).unwrap().0), "settings");
}
#[test]
fn strict_config_scheduler_blocked_and_zero_clone_fallback() {
    let strict_cfg = H2Config::strict();
    assert!(strict_cfg.require_preface);
    let (mut s, req_blk) = (H2Connection::new(strict_cfg), encode_req(&mut HpackEncoder::new(0), &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"strict.test"), (b":path", b"/")]));
    assert_eq!(s.feed_frame(&set_f(&[])), Err(H2Error::InvalidPreface));
    s.feed_preface(CLIENT_PREFACE).unwrap();
    assert_eq!(s.feed_frame(&hdr_f(1, true, true, &req_blk)), Err(H2Error::ProtocolError));
    s.feed_frame(&set_f(&[])).unwrap();
    assert!(matches!(s.feed_frame(&hdr_f(1, true, true, &req_blk)), Ok((H2Event::RequestHeaders { stream_id: 1, .. }, _))));
    let (mut conn, mut sched) = (srv(), PriorityScheduler::new());
    for (sid, u, inc) in [(1u32, 0u8, false), (3, 0, true), (5, 1, false), (7, 3, true), (9, 5, false)] {
        conn.feed_frame(&hdr_f(sid, true, true, &req_blk)).unwrap();
        assert!(conn.set_stream_priority(sid, StreamPriority::new(u, inc)));
        sched.push(sid, conn.stream_priority(sid));
    }
    conn.feed_frame(&set_f(&[Setting { id: SettingId::InitialWindowSize, value: 0 }])).unwrap();
    assert_eq!((sched.next_stream(&conn, true), sched.is_empty()), (None, false));
    conn.feed_frame(&wu_f(7, 512)).unwrap();
    conn.feed_frame(&wu_f(9, 512)).unwrap();
    assert_eq!((sched.next_stream(&conn, true), sched.next_stream(&conn, false), sched.next_stream(&conn, true)), (Some(7), Some(7), Some(9)));
    assert!(conn.set_stream_priority(5, StreamPriority::new(0, false)));
    conn.feed_frame(&wu_f(3, 512)).unwrap();
    assert_eq!(sched.next_stream(&conn, true), Some(3));
    conn.feed_frame(&wu_f(1, 512)).unwrap();
    conn.feed_frame(&wu_f(5, 512)).unwrap();
    let mut high = [sched.next_stream(&conn, false).unwrap(), sched.next_stream(&conn, false).unwrap(), sched.next_stream(&conn, false).unwrap()];
    high.sort_unstable();
    assert_eq!((high, sched.next_stream(&conn, false), sched.next_stream(&conn, true), sched.is_empty()), ([1, 3, 5], Some(9), None, true));
    let (mut c, mut s2, mut wire) = (cli(), srv(), Vec::new());
    assert_eq!(c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"sync.test"), (b":path", b"/warm"), (b"x-warm", b"value-1")], true, &mut wire).unwrap(), 1);
    assert!(matches!(s2.feed_frame(&wire).unwrap().0, H2Event::RequestHeaders { stream_id: 1, .. }));
    c.feed_frame(&set_f(&[Setting { id: SettingId::HeaderTableSize, value: 1024 }])).unwrap();
    let req2: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"sync.test"), (b":path", b"/fallback"), (b"x-warm", b"value-1"), (b"x-extra", b"new-header")];
    assert_eq!(c.send_request(req2, true, &mut SliceSink::new(&mut [0u8; 12])), Err(H2Error::BufferTooSmall));
    let mut tight = [0u8; 96];
    let mut sink = SliceSink::new(&mut tight);
    assert_eq!(c.send_request(req2, true, &mut sink).unwrap(), 3);
    let (ev2, n2) = s2.feed_frame(sink.as_slice()).unwrap();
    assert!(n2 == sink.as_slice().len() && matches!(ev2, H2Event::RequestHeaders { stream_id: 3, .. }) && s2.header_scratch().iter().any(|(k, v)| k == b"x-extra" && v == b"new-header"));
    wire.clear();
    assert_eq!(c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"sync.test"), (b":path", b"/after"), (b"x-warm", b"value-1")], true, &mut wire).unwrap(), 5);
    assert!(matches!(s2.feed_frame(&wire).unwrap().0, H2Event::RequestHeaders { stream_id: 5, .. }) && s2.header_scratch().iter().any(|(k, v)| k == b"x-warm" && v == b"value-1"));
}
#[test]
fn goaway_refused_streams_keep_draining_conn_alive() {
    let (mut enc, mut s, mut out) = (HpackEncoder::default(), srv(), Vec::new());
    let (req, trailers) = (encode_req(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"drain.test"), (b":path", b"/upload")]), encode_req(&mut enc, &[(b"x-checksum", b"abc123")]));
    assert!(matches!(s.feed_frame(&hdr_f(1, false, true, &req)).unwrap().0, H2Event::RequestHeaders { stream_id: 1, .. }));
    s.send_goaway(1, ErrorCode::NoError, b"draining", &mut out).unwrap();
    let err = s.feed_frame(&hdr_f(3, false, true, &req)).unwrap_err();
    assert_eq!(
        (err, err.scope(), err.error_code(), s.last_stream_error().map(|e| (e.stream_id, e.error_code))),
        (H2Error::RefusedStream, ErrorScope::Stream, ErrorCode::RefusedStream, Some((3, ErrorCode::RefusedStream)))
    );
    let bw = s.conn_recv_window();
    assert_eq!(
        (s.feed_frame(&data_f(3, false, b"pipelined-body")).unwrap().0, s.conn_recv_window(), s.feed_frame(&wu_f(3, 1024)).unwrap().0, s.feed_frame(&rst_f(3)).unwrap().0, s.feed_frame(&hdr_f(5, false, true, &req))),
        (
            H2Event::Ignored { frame_type: FrameType::Data, stream_id: 3 },
            bw - 14,
            H2Event::WindowUpdate { stream_id: 3, increment: 1024 },
            H2Event::RstStream { stream_id: 3, error_code: ErrorCode::Cancel },
            Err(H2Error::RefusedStream)
        )
    );
    out.clear();
    assert!(s.send_rst_stream(5, ErrorCode::RefusedStream, &mut out).unwrap() > 0);
    assert_eq!(
        (s.feed_frame(&hdr_f(5, true, true, &trailers)).unwrap().0, s.feed_frame(&data_f(5, true, b"tail")).unwrap().0, s.feed_frame(&data_f(1, true, b"active-payload")).unwrap().0),
        (H2Event::Ignored { frame_type: FrameType::Headers, stream_id: 5 }, H2Event::Ignored { frame_type: FrameType::Data, stream_id: 5 }, H2Event::Data { stream_id: 1, data: b"active-payload", end_stream: true })
    );
    out.clear();
    s.send_response(1, &[(b":status", b"200")], true, &mut out).unwrap();
    assert!(s.is_drained());
}
#[test]
fn conn_flow_control_bdp_1xx_priority_and_h2c() {
    let (mut s, mut wire, blk) = (H2Connection::new(H2Config::new().with_window_update_threshold(32_768)), Vec::new(), std_req(b"POST", b"/flow"));
    s.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    assert!(s.set_conn_recv_window_target(262_144, &mut wire).unwrap() > 0);
    assert_eq!((s.conn_recv_window(), s.config().window_update_threshold), (262_144, 131_072));
    wire.clear();
    assert_eq!(s.set_conn_recv_window_target(65_535, &mut wire).unwrap(), 0);
    assert_eq!((s.config().initial_connection_window_size, s.config().window_update_threshold), (65_535, 32_767));
    assert_eq!((s.set_conn_recv_window_target(262_144, &mut wire).unwrap(), s.conn_recv_window()), (0, 262_144));
    assert_eq!(s.set_conn_recv_window_target(65_535, &mut wire).unwrap(), 0);
    s.feed_frame(&set_f(&[Setting { id: SettingId::InitialWindowSize, value: 65_535 }])).unwrap();
    for _ in 0..4 {
        s.feed_frame(&data_f(1, false, &[b'x'; 16_000])).unwrap();
        wire.clear();
        s.release_capacity(1, 16_000, &mut wire).unwrap();
    }
    assert_eq!(s.conn_recv_window(), 262_144 - 64_000);
    let (mut cli_pre, mut srv_pre, mut c2s) = (H2Connection::new_client(H2Config::new().with_initial_connection_window_size(200_000)), srv(), Vec::new());
    cli_pre.set_conn_recv_window_target(120_000, &mut c2s).unwrap();
    cli_pre.send_local_settings(&mut c2s).unwrap();
    feed_all(&mut srv_pre, &c2s, |_| {});
    assert_eq!((cli_pre.conn_recv_window(), srv_pre.conn_send_window()), (120_000, 120_000));
    let (mut bdp, mut out) = (srv(), Vec::new());
    bdp.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    bdp.send_bdp_ping(1_000, *b"bdptxn01", &mut out).unwrap();
    for _ in 0..4 {
        bdp.feed_frame(&data_f(1, false, &[b'b'; 12_000])).unwrap();
    }
    let mut tiny = [0u8; 4];
    assert_eq!((bdp.on_bdp_ping_ack(*b"bdptxn01", 11_000, 1_048_576, &mut SliceSink::new(&mut tiny)), bdp.last_rtt_us()), (Err(H2Error::BufferTooSmall), None));
    out.clear();
    assert_eq!((bdp.on_bdp_ping_ack(*b"bdptxn01", 11_000, 1_048_576, &mut out).unwrap(), bdp.last_rtt_us()), (Some(131_070), Some(10_000)));
    let (mut c, mut enc, mut c_out) = (cli(), HpackEncoder::default(), Vec::new());
    let s1 = c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/1")], true, &mut c_out).unwrap();
    let s3 = c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/3")], true, &mut c_out).unwrap();
    let (r103, r200) = (encode_req(&mut enc, &[(b":status", b"103")]), encode_req(&mut enc, &[(b":status", b"200")]));
    let e1xx = c.feed_frame(&hdr_f(s1, true, true, &r103)).unwrap_err();
    assert_eq!(
        (e1xx, e1xx.scope(), e1xx.error_code(), c.last_stream_error().map(|e| (e.stream_id, e.error_code))),
        (H2Error::StreamProtocolError, ErrorScope::Stream, ErrorCode::ProtocolError, Some((s1, ErrorCode::ProtocolError)))
    );
    assert!(matches!(c.feed_frame(&hdr_f(s3, true, true, &r200)).unwrap().0, H2Event::Response { stream_id: 3, head, end_stream: true } if head.status == 200));
    let mut role_srv = srv();
    out.clear();
    assert_eq!((role_srv.send_priority_update(1, b"u=1, i", &mut out), out.is_empty()), (Err(H2Error::ProtocolError), true));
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
fn frame_byte_count_recovery_on_stream_errors() {
    let mut enc = HpackEncoder::default();
    let req1 = encode_req(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"sync.test"), (b":path", b"/s1"), (b"x-shared", b"dyn-val")]);
    let bad3 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"sync.test"), (b":path", b"/s3"), (b"connection", b"keep-alive"), (b"x-from-s3", b"must-stay-in-hpack")]);
    let req5 = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"sync.test"), (b":path", b"/s5"), (b"x-from-s3", b"must-stay-in-hpack")]);
    let (f_s1_hdr, f_s3_bad, f_s1_data, f_s5_hdr) = (hdr_f(1, false, true, &req1), hdr_f(3, true, true, &bad3), data_f(1, true, b"hello-s1"), hdr_f(5, true, true, &req5));
    let mut wire = Vec::new();
    for f in [&f_s1_hdr, &f_s3_bad, &f_s1_data, &f_s5_hdr] {
        wire.extend_from_slice(f);
    }
    let (mut s, mut pos) = (srv(), 0usize);
    let (ev, n) = s.feed_frame(&wire[pos..]).unwrap();
    assert!(matches!(ev, H2Event::RequestHeaders { stream_id: 1, end_stream: false, .. }) && n == f_s1_hdr.len() && s.last_consumed_frame_len() == f_s1_hdr.len());
    pos += n;
    let err = s.feed_frame(&wire[pos..]).unwrap_err();
    assert_eq!((err, err.scope(), s.last_consumed_frame_len()), (H2Error::ForbiddenHeader, ErrorScope::Stream, f_s3_bad.len()));
    let ctx = s.take_last_stream_error().unwrap();
    assert_eq!((ctx.stream_id, ctx.error_code, ctx.error), (3, ErrorCode::ProtocolError, H2Error::ForbiddenHeader));
    let mut rst_out = Vec::new();
    s.send_rst_stream(ctx.stream_id, ctx.error_code, &mut rst_out).unwrap();
    assert!(!rst_out.is_empty());
    pos += s.last_consumed_frame_len();
    let (ev, n) = s.feed_frame(&wire[pos..]).unwrap();
    assert_eq!((ev, n), (H2Event::Data { stream_id: 1, data: b"hello-s1", end_stream: true }, f_s1_data.len()));
    pos += n;
    let (ev, n) = s.feed_frame(&wire[pos..]).unwrap();
    assert!(
        matches!(ev, H2Event::RequestHeaders { stream_id: 5, end_stream: true, .. })
            && n == f_s5_hdr.len()
            && s.header_scratch().iter().any(|(k, v)| k == b"x-from-s3" && v == b"must-stay-in-hpack")
            && pos + n == wire.len()
    );
    let (mut s2, mut enc2) = (srv(), HpackEncoder::new(0));
    let r1 = encode_req(&mut enc2, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/1")]);
    let r3 = encode_req(&mut enc2, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/3"), (b"content-length", b"4")]);
    let r5 = encode_req(&mut enc2, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/5")]);
    s2.feed_frame(&hdr_f(1, false, true, &r1)).unwrap();
    s2.feed_frame(&hdr_f(3, false, true, &r3)).unwrap();
    let (f_d1, f_h5) = (data_f(1, true, b"ok1"), hdr_f(5, true, true, &r5));
    let mut w2 = vec![0, 0, 4, FrameType::WindowUpdate.as_u8(), 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 3, FrameType::Priority.as_u8(), 0, 0, 0, 0, 3, 0, 0, 0];
    w2.extend_from_slice(&f_d1);
    w2.extend_from_slice(&f_h5);
    assert_eq!(s2.feed_frame_with_consumed(&w2[..]), Err((H2Error::StreamProtocolError, 13)));
    assert_eq!(s2.feed_frame_with_consumed(&w2[13..]), Err((H2Error::StreamFrameSizeError, 12)));
    let (ev, n) = s2.feed_frame_with_consumed(&w2[25..]).unwrap();
    assert_eq!((ev, n), (H2Event::Data { stream_id: 1, data: b"ok1", end_stream: true }, f_d1.len()));
    let (ev, n2) = s2.feed_frame_with_consumed(&w2[25 + n..]).unwrap();
    assert!(matches!(ev, H2Event::RequestHeaders { stream_id: 5, end_stream: true, .. }) && 25 + n + n2 == w2.len());
    assert_eq!((s2.feed_frame_with_consumed(&f_h5[..4]), s2.last_consumed_frame_len()), (Err((H2Error::Incomplete, 0)), 0));
}
#[test]
fn outbound_request_header_validation_transactional() {
    let (mut c, mut s, mut c2s) = (cli(), srv(), Vec::new());
    assert_eq!(c.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"val.test"), (b":path", b"/init"), (b"x-warm", b"v1"), (b"te", b"trailers")], false, &mut c2s).unwrap(), 1);
    assert!(matches!(s.feed_frame(&c2s).unwrap().0, H2Event::RequestHeaders { stream_id: 1, .. }));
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
        let wm: Vec<_> = hdrs.iter().map(|&(n, v)| (n, v, IndexingMode::Indexed)).collect();
        assert_eq!((c.send_request(hdrs, true, &mut c2s), c.send_request_with_modes(&wm, true, &mut c2s), c2s.is_empty()), (Err(exp), Err(exp), true));
    }
    c2s.clear();
    assert_eq!(c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"val.test"), (b":path", b"/ok"), (b"x-warm", b"v1")], true, &mut c2s).unwrap(), 3);
    assert!(matches!(s.feed_frame(&c2s).unwrap().0, H2Event::RequestHeaders { stream_id: 3, .. }) && s.header_scratch().iter().any(|(k, v)| k == b"x-warm" && v == b"v1"));
}
#[test]
fn outbound_response_and_trailer_validation_transactional() {
    let (mut c, mut s, mut c2s, mut s2c) = (cli(), srv(), Vec::new(), Vec::new());
    c.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"val.test"), (b":path", b"/init")], false, &mut c2s).unwrap();
    s.feed_frame(&c2s).unwrap();
    type HdrCase<'a> = (&'a [(&'a [u8], &'a [u8])], H2Error);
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
        assert_eq!((s.send_response(1, hdrs, false, &mut s2c), s2c.is_empty()), (Err(exp), true));
    }
    assert_eq!(
        (
            s.send_informational_response(1, &[(b":status", b"103"), (b"Link", b"</a.css>")], &mut s2c),
            s.send_informational_response(1, &[(b":status", b"103"), (b"connection", b"keep-alive")], &mut s2c),
            s.send_informational_response(1, &[(b":status", b"103"), (b"x-v", b"bad\0val")], &mut s2c),
            s2c.is_empty()
        ),
        (Err(H2Error::InvalidHeaderName), Err(H2Error::ForbiddenHeader), Err(H2Error::InvalidHeaderValue), true)
    );
    s.send_response(1, &[(b":status", b"200"), (b"x-srv", b"ok")], false, &mut s2c).unwrap();
    assert!(matches!(c.feed_frame(&s2c).unwrap().0, H2Event::Response { stream_id: 1, head, end_stream: false } if head.status == 200));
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
        assert_eq!((s.send_trailers(1, hdrs, &mut s2c), s2c.is_empty()), (Err(exp), true));
    }
    s2c.clear();
    s.send_trailers(1, &[(b"x-sig", b"valid")], &mut s2c).unwrap();
    assert_eq!(c.feed_frame(&s2c).unwrap().0, H2Event::Trailers { stream_id: 1 });
}
#[test]
fn data_ready_o1_priority_scheduling() {
    let (mut s, blk, mut out) = (srv(), std_req(b"GET", b"/sched"), Vec::new());
    for (sid, prio) in [(1u32, StreamPriority::new(0, false)), (3, StreamPriority::new(3, false)), (5, StreamPriority::new(1, true)), (7, StreamPriority::new(1, true))] {
        s.feed_frame(&hdr_f(sid, true, true, &blk)).unwrap();
        assert!(s.set_stream_priority(sid, prio));
    }
    assert_eq!((s.next_writable_stream(), s.next_ready_writable_stream(), s.set_stream_data_ready(99, true), s.is_stream_data_ready(99)), (Some(1), None, false, false));
    assert!(s.set_stream_data_ready(3, true) && s.is_stream_data_ready(3));
    assert_eq!((s.next_writable_stream(), s.next_ready_writable_stream()), (Some(1), Some(3)));
    assert!(s.set_stream_data_ready(5, true) && s.set_stream_data_ready(7, true) && s.next_ready_writable_stream() == Some(5));
    s.send_response(5, &[(b":status", b"200")], false, &mut out).unwrap();
    s.send_response(7, &[(b":status", b"200")], false, &mut out).unwrap();
    s.send_data(5, b"chunk", false, &mut out).unwrap();
    assert_eq!(s.next_ready_writable_stream(), Some(7));
    s.send_data(7, b"chunk", false, &mut out).unwrap();
    assert_eq!(s.next_ready_writable_stream(), Some(5));
    assert!(s.set_stream_data_ready(1, true) && s.next_ready_writable_stream() == Some(1));
    assert!(s.set_stream_data_ready(1, false) && s.next_ready_writable_stream() == Some(5));
    assert!(s.set_stream_priority(3, StreamPriority::new(0, false)) && s.next_ready_writable_stream() == Some(3));
    s.feed_frame(&set_f(&[Setting { id: SettingId::InitialWindowSize, value: 0 }])).unwrap();
    assert_eq!(s.next_ready_writable_stream(), None);
    s.feed_frame(&wu_f(1, 1024)).unwrap();
    assert_eq!(s.next_ready_writable_stream(), None);
    s.feed_frame(&wu_f(7, 1024)).unwrap();
    assert_eq!(s.next_ready_writable_stream(), Some(7));
    s.feed_frame(&wu_f(3, 1024)).unwrap();
    assert_eq!(s.next_ready_writable_stream(), Some(3));
    s.close_local(3);
    assert_eq!(s.next_ready_writable_stream(), Some(7));
}
#[test]
fn stream_level_bdp_auto_tuning() {
    let (mut srv_def, blk, mut out) = (srv(), std_req(b"POST", b"/bdp"), Vec::new());
    srv_def.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    srv_def.send_bdp_ping(1_000, *b"defbdp01", &mut out).unwrap();
    for _ in 0..4 {
        srv_def.feed_frame(&data_f(1, false, &[b'a'; 12_000])).unwrap();
    }
    out.clear();
    assert_eq!((srv_def.on_bdp_ping_ack(*b"defbdp01", 11_000, 1_048_576, &mut out).unwrap(), srv_def.pending_settings_acks(), out.len()), (Some(131_070), 0, 13));
    let (mut s, mut c, mut c2s, mut s2c) = (H2Connection::new(H2Config::new().with_bdp_auto_tune_stream_window(true)), cli(), Vec::new(), Vec::new());
    assert_eq!(c.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"bdp.test"), (b":path", b"/upload")], false, &mut c2s).unwrap(), 1);
    s.feed_frame(&c2s).unwrap();
    s.send_bdp_ping(1_000, *b"strmbdp1", &mut s2c).unwrap();
    for _ in 0..4 {
        c2s.clear();
        c.send_data(1, &[b'z'; 12_000], false, &mut c2s).unwrap();
        s.feed_frame(&c2s).unwrap();
    }
    let (mut half_buf, prev_conn_win) = ([0u8; 16], s.conn_recv_window());
    let mut half_sink = SliceSink::new(&mut half_buf);
    assert_eq!(s.on_bdp_ping_ack(*b"strmbdp1", 21_000, 1_048_576, &mut half_sink), Err(H2Error::BufferTooSmall));
    assert!(half_sink.as_slice().is_empty() && (s.conn_recv_window(), s.pending_settings_acks(), s.last_rtt_us()) == (prev_conn_win, 0, None));
    s2c.clear();
    assert_eq!((s.on_bdp_ping_ack(*b"strmbdp1", 21_000, 1_048_576, &mut s2c).unwrap(), s.pending_settings_acks(), s.last_rtt_us()), (Some(131_070), 1, Some(20_000)));
    let (mut saw_wu, mut saw_settings) = (false, false);
    feed_all(&mut c, &s2c, |ev| match ev {
        H2Event::WindowUpdate { stream_id: 0, increment } => {
            assert_eq!(increment, 131_070 - DEFAULT_INITIAL_WINDOW_SIZE);
            saw_wu = true;
        }
        H2Event::Settings { ack: false } => saw_settings = true,
        _ => unreachable!("unexpected event: {ev:?}"),
    });
    assert!(saw_wu && saw_settings && c.remote_initial_window_size() == 131_070 && c.stream_send_window(1) == Some(131_070 - 48_000));
    c2s.clear();
    c.send_settings_ack(&mut c2s).unwrap();
    s.feed_frame(&c2s).unwrap();
    assert_eq!((s.config().initial_window_size, s.stream_recv_window(1), s.pending_settings_acks()), (131_070, Some(131_070 - 48_000), 0));
    s2c.clear();
    let cur_s1 = s.stream_recv_window(1).unwrap() as u32;
    s.send_window_update(1, MAX_WINDOW_SIZE - cur_s1 - 1_000, &mut s2c).unwrap();
    assert_eq!(s.stream_recv_window(1), Some((MAX_WINDOW_SIZE - 1_000) as i64));
    s2c.clear();
    assert!(s.set_stream_recv_window_target(MAX_WINDOW_SIZE, &mut s2c).unwrap() > 0);
    s.feed_frame(&set_ack_f()).unwrap();
    assert_eq!((s.stream_recv_window(1), s.config().initial_window_size), (Some(MAX_WINDOW_SIZE as i64), 131_070 + 1_000));
}
#[test]
fn hpack_short_block_leading_table_size_updates() {
    let (mut sc, large_limit, seed) = (HeaderBlockScratch::new(), 1usize << 20, hex("4003 782d 6101 31"));
    let mut dec = HpackDecoder::new(4096);
    dec.decode_into(&seed, &mut sc, large_limit).unwrap();
    assert_eq!(dec.dynamic_table().len(), 1);
    dec.decode_into(&[0x20, 0x82, 0x86], &mut sc, large_limit).unwrap();
    assert_eq!((dec.dynamic_table().max_size(), dec.dynamic_table().len(), sc.iter().collect::<Vec<_>>()), (0, 0, vec![(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"http")]));
    assert_eq!(dec.decode_into(&[0xBE], &mut sc, large_limit), Err(H2Error::InvalidTableIndex));
    let mut dec0 = HpackDecoder::new(4096);
    dec0.decode_into(&seed, &mut sc, large_limit).unwrap();
    assert_eq!(dec0.dynamic_table().len(), 1);
    dec0.decode_into(&[0x20], &mut sc, large_limit).unwrap();
    assert_eq!((dec0.dynamic_table().max_size(), dec0.dynamic_table().len(), sc.len()), (0, 0, 0));
    let mut dec_sg = HpackDecoder::new(4096);
    dec_sg.decode_into(&seed, &mut sc, large_limit).unwrap();
    assert_eq!(dec_sg.dynamic_table().len(), 1);
    let mut sg = Vec::new();
    encode_int(0, 5, 0x20, &mut sg);
    encode_int(4096, 5, 0x20, &mut sg);
    sg.extend_from_slice(&[0x82, 0x84]);
    dec_sg.decode_into(&sg, &mut sc, large_limit).unwrap();
    assert_eq!((dec_sg.dynamic_table().max_size(), dec_sg.dynamic_table().len(), sc.iter().collect::<Vec<_>>()), (4096, 0, vec![(b":method".as_slice(), b"GET".as_slice()), (b":path", b"/")]));
    let mut dec_ng = HpackDecoder::new(16_384);
    dec_ng.decode_into(&hex("3fe11f82864188f439ce75c875fa5784"), &mut sc, 65_536).unwrap();
    assert_eq!((dec_ng.dynamic_table().max_size(), sc.iter().collect::<Vec<_>>()), (4096, vec![(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"http"), (b":authority", b"yahoo.co.jp"), (b":path", b"/")]));
    let (mut dec_err, mut over_limit) = (HpackDecoder::new(256), Vec::new());
    encode_int(512, 5, 0x20, &mut over_limit);
    over_limit.push(0x82);
    check_table! { |inp: &[u8]| dec_err.decode_into(inp, &mut sc, large_limit);
        &[0x82, 0x20] => Err(H2Error::InvalidDynamicTableSizeUpdate); &[0x20, 0x82, 0x20] => Err(H2Error::InvalidDynamicTableSizeUpdate);
        &[0x20, 0x20, 0x20, 0x82] => Err(H2Error::InvalidDynamicTableSizeUpdate); &over_limit => Err(H2Error::InvalidDynamicTableSizeUpdate);
    }
}
#[test]
fn zero_clone_fallback_requests_and_modes_transactional() {
    let (mut c, mut s) = (cli(), srv());
    let s_pair = [Setting { id: SettingId::HeaderTableSize, value: 256 }, Setting { id: SettingId::HeaderTableSize, value: 1024 }];
    c.feed_frame(&set_f(&s_pair)).unwrap();
    s.send_settings(&s_pair, &mut Vec::new()).unwrap();
    s.feed_frame(&set_ack_f()).unwrap();
    let req1: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"zero-clone.test"), (b":path", b"/init"), (b"x-init", b"v1")];
    let mut tiny = [0u8; 10];
    assert_eq!(c.send_request(req1, false, &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));
    assert_eq!((c.active_stream_count(), c.last_local_stream_id()), (0, 0));
    let mut tight = [0u8; 96];
    let mut sink = SliceSink::new(&mut tight);
    assert_eq!(c.send_request(req1, false, &mut sink).unwrap(), 1);
    let (ev1, n1) = s.feed_frame(sink.as_slice()).unwrap();
    assert!(n1 == sink.as_slice().len() && matches!(ev1, H2Event::RequestHeaders { stream_id: 1, end_stream: false, .. }) && s.header_scratch().iter().any(|(k, v)| k == b"x-init" && v == b"v1"));
    let mut wire = Vec::new();
    assert_eq!(
        c.send_request_with_modes(
            &[
                (b":method", b"GET", IndexingMode::Indexed),
                (b":scheme", b"https", IndexingMode::Indexed),
                (b":authority", b"zero-clone.test", IndexingMode::Indexed),
                (b":path", b"/warm-modes", IndexingMode::Indexed),
                (b"x-shared", b"cached-value", IndexingMode::Indexed),
                (b"authorization", b"Bearer secret-tok", IndexingMode::NeverIndexed)
            ],
            false,
            &mut wire
        )
        .unwrap(),
        3
    );
    assert!(
        matches!(s.feed_frame(&wire).unwrap().0, H2Event::RequestHeaders { stream_id: 3, .. }) && s.header_scratch().iter_with_never_indexed().any(|(k, v, ni)| k == b"authorization" && v == b"Bearer secret-tok" && ni)
    );
    let modes_req: &[(&[u8], &[u8], IndexingMode)] = &[
        (b":method", b"GET", IndexingMode::Indexed),
        (b":scheme", b"https", IndexingMode::Indexed),
        (b":authority", b"zero-clone.test", IndexingMode::Indexed),
        (b":path", b"/tight-modes", IndexingMode::Indexed),
        (b"x-shared", b"cached-value", IndexingMode::Indexed),
        (b"x-no-idx", b"transient", IndexingMode::WithoutIndexing),
    ];
    assert_eq!((c.send_request_with_modes(modes_req, true, &mut SliceSink::new(&mut tiny)), c.last_local_stream_id()), (Err(H2Error::BufferTooSmall), 3));
    let mut tight2 = [0u8; 96];
    let mut sink2 = SliceSink::new(&mut tight2);
    assert_eq!(c.send_request_with_modes(modes_req, true, &mut sink2).unwrap(), 5);
    assert!(matches!(s.feed_frame(sink2.as_slice()).unwrap().0, H2Event::RequestHeaders { stream_id: 5, end_stream: true, .. }));
    assert!(s.header_scratch().iter().any(|(k, v)| k == b"x-shared" && v == b"cached-value") && s.header_scratch().iter().any(|(k, v)| k == b"x-no-idx" && v == b"transient"));
}
#[test]
fn zero_clone_fallback_responses_trailers_and_decoder_resize() {
    let (mut c, mut s, mut wire, mut tiny) = (cli(), srv(), Vec::new(), [0u8; 10]);
    c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"zero-clone.test"), (b":path", b"/s1"), (b"x-shared", b"cached-value")], false, &mut wire).unwrap();
    s.feed_frame(&wire).unwrap();
    let resp_modes: &[(&[u8], &[u8], IndexingMode)] = &[(b":status", b"200", IndexingMode::Indexed), (b"x-resp-tag", b"ok-1", IndexingMode::Indexed)];
    assert_eq!(s.send_response_with_modes(1, resp_modes, false, &mut SliceSink::new(&mut tiny)), Err(H2Error::BufferTooSmall));
    let mut tight_resp = [0u8; 64];
    let mut sink_resp = SliceSink::new(&mut tight_resp);
    s.send_response_with_modes(1, resp_modes, false, &mut sink_resp).unwrap();
    assert!(matches!(c.feed_frame(sink_resp.as_slice()).unwrap().0, H2Event::Response { stream_id: 1, end_stream: false, .. }) && c.header_scratch().iter().any(|(k, v)| k == b"x-resp-tag" && v == b"ok-1"));
    let tr_modes: &[(&[u8], &[u8], IndexingMode)] = &[(b"x-digest", b"sha256=deadbeef", IndexingMode::WithoutIndexing)];
    assert_eq!((s.send_trailers_with_modes(1, tr_modes, &mut SliceSink::new(&mut tiny)), s.stream_state(1)), (Err(H2Error::BufferTooSmall), StreamState::Open));
    let mut tight_tr = [0u8; 64];
    let mut sink_tr = SliceSink::new(&mut tight_tr);
    s.send_trailers_with_modes(1, tr_modes, &mut sink_tr).unwrap();
    assert!(matches!(c.feed_frame(sink_tr.as_slice()).unwrap().0, H2Event::Trailers { stream_id: 1 }) && c.header_scratch().iter().any(|(k, v)| k == b"x-digest" && v == b"sha256=deadbeef"));
    wire.clear();
    assert_eq!(c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"zero-clone.test"), (b":path", b"/final"), (b"x-shared", b"cached-value")], true, &mut wire).unwrap(), 3);
    assert!(matches!(s.feed_frame(&wire).unwrap().0, H2Event::RequestHeaders { stream_id: 3, end_stream: true, .. }) && s.header_scratch().iter().any(|(k, v)| k == b"x-shared" && v == b"cached-value"));
    wire.clear();
    s.send_response(3, &[(b":status", b"200"), (b"x-resp-tag", b"ok-1")], true, &mut wire).unwrap();
    assert!(matches!(c.feed_frame(&wire).unwrap().0, H2Event::Response { stream_id: 3, end_stream: true, .. }) && c.header_scratch().iter().any(|(k, v)| k == b"x-resp-tag" && v == b"ok-1"));
    let (mut enc, mut dec, mut sc, mut blk) = (HpackEncoder::new(4096), HpackDecoder::new(4096), HeaderBlockScratch::new(), Vec::new());
    enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"prio.test"), (b":path", b"/p"), (b"priority", b"u=1, i")], &mut blk);
    dec.decode_into(&blk, &mut sc, 65_536).unwrap();
    assert_eq!(sc.len(), 5);
    enc.set_max_table_size(2048);
    blk.clear();
    enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"prio.test"), (b":path", b"/p"), (b"priority", b"u=1, i"), (b"x-lit", b"after-indexed")], &mut blk);
    dec.decode_into(&blk, &mut sc, 65_536).unwrap();
    assert_eq!((dec.dynamic_table().max_size(), sc.len()), (2048, 6));
    assert!(sc.iter().any(|(k, v)| k == b"priority" && v == b"u=1, i") && sc.iter().any(|(k, v)| k == b"x-lit" && v == b"after-indexed"));
}
#[test]
fn h2c_del_byte_priority_update_pruning_and_table_size_updates() {
    let base = b"GET /ok HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\nX-Test: ";
    let (mut h2c_ok, mut h2c_del) = (base.to_vec(), base.to_vec());
    h2c_ok.extend_from_slice(b"\xff~aaaaaa\r\n\r\n");
    h2c_del.extend_from_slice(b"\xff\x7faaaaaa\r\n\r\n");
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &h2c_ok).unwrap().1.header_count, 5);
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &h2c_del).unwrap_err(), H2Error::HeaderSecurity(SecureError::MalformedHeaderValue));
    let mut cfg0 = H2Config::new();
    cfg0.max_frame_size = 0;
    assert!(H2Connection::from_h2c_upgrade(cfg0, &h2c_ok).is_ok());
    let mut s = srv();
    for i in 0..64u32 {
        s.feed_frame(&enc_f(&Frame::PriorityUpdate { push: false, prioritized_element_id: 2 * i + 1, priority_field_value: b"u=1" })).unwrap();
    }
    s.feed_frame(&hdr_f(129, true, true, &std_req(b"GET", b"/prune"))).unwrap();
    s.feed_frame(&enc_f(&Frame::PriorityUpdate { push: false, prioritized_element_id: 131, priority_field_value: b"u=0, i" })).unwrap();
    s.feed_frame(&hdr_f(131, true, true, &std_req(b"GET", b"/after"))).unwrap();
    assert_eq!(s.stream_priority(131), StreamPriority::new(0, true));
    let (mut s2, mut s3, mut out) = (srv(), srv(), Vec::new());
    let pair = [Setting { id: SettingId::HeaderTableSize, value: 256 }, Setting { id: SettingId::HeaderTableSize, value: 4096 }];
    s2.send_settings(&pair, &mut out).unwrap();
    s2.feed_frame(&set_ack_f()).unwrap();
    assert_eq!(s2.feed_frame(&hdr_f(1, true, true, &std_req(b"GET", b"/no-upd"))), Err(H2Error::InvalidDynamicTableSizeUpdate));
    out.clear();
    s3.send_settings(&pair, &mut out).unwrap();
    s3.feed_frame(&set_ack_f()).unwrap();
    let mut upd_blk = Vec::new();
    encode_int(256, 5, 0x20, &mut upd_blk);
    encode_int(4096, 5, 0x20, &mut upd_blk);
    upd_blk.extend_from_slice(&std_req(b"GET", b"/with-upd"));
    assert!(matches!(s3.feed_frame(&hdr_f(1, true, true, &upd_blk)).unwrap().0, H2Event::RequestHeaders { stream_id: 1, .. }));
}
#[test]
fn outbound_frame_size_and_header_security_rejections() {
    let (mut c, mut w) = (cli(), Vec::new());
    assert_eq!(
        (
            c.send_priority_update(1, &vec![b'a'; 16_381], &mut w),
            c.send_goaway(0, ErrorCode::NoError, &vec![b'd'; 16_377], &mut w),
            c.send_settings(&vec![Setting { id: SettingId::MaxConcurrentStreams, value: 100 }; 2_731], &mut w)
        ),
        (Err(H2Error::FrameSizeError), Err(H2Error::FrameSizeError), Err(H2Error::FrameSizeError))
    );
    type HdrList<'a> = &'a [(&'a [u8], &'a [u8])];
    let bad_reqs: [(HdrList<'_>, H2Error); 10] = [
        (&[(b":method", b"CONNECT"), (b":authority", b"")], H2Error::HeaderSecurity(SecureError::MalformedHost)),
        (&[(b":method", b"CONNECT"), (b":authority", b"example.com")], H2Error::HeaderSecurity(SecureError::MalformedHost)),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"user@example.com"), (b":path", b"/")], H2Error::HeaderSecurity(SecureError::MalformedHost)),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"no-slash")], H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"*")], H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/a b")], H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.example"), (b":path", b"/"), (b"host", b"b.example")], H2Error::HeaderSecurity(SecureError::HostAuthorityMismatch)),
        (&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.example"), (b":path", b"/"), (b"content-length", b"abc")], H2Error::HeaderSecurity(SecureError::MalformedContentLength)),
        (
            &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.example"), (b":path", b"/"), (b"content-length", b"1"), (b"content-length", b"2")],
            H2Error::HeaderSecurity(SecureError::DuplicateContentLength),
        ),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.example"), (b":path", b"/"), (b"x_bad", b"1")], H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName)),
    ];
    for (bad_req, exp) in bad_reqs {
        assert_eq!(c.send_request(bad_req, true, &mut w), Err(exp));
    }
    assert!(c.send_request(&[(b":method", b"OPTIONS"), (b":scheme", b"https"), (b":authority", b"a.example"), (b":path", b"*"), (b"host", b"A.EXAMPLE")], true, &mut w).is_ok());
    let mut s_out = srv();
    s_out.feed_frame(&hdr_f(1, true, true, &std_req(b"GET", b"/r"))).unwrap();
    for (bad_resp, exp) in [
        (&[(b":status".as_slice(), b"200".as_slice()), (b"content-length", b"bad")][..], H2Error::HeaderSecurity(SecureError::MalformedContentLength)),
        (&[(b":status", b"200"), (b"content-length", b"1"), (b"content-length", b"1")], H2Error::HeaderSecurity(SecureError::DuplicateContentLength)),
        (&[(b":status", b"204"), (b"content-length", b"0")], H2Error::HeaderSecurity(SecureError::UnexpectedBody)),
        (&[(b":status", b"200"), (b"x_bad", b"1")], H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName)),
    ] {
        assert_eq!(s_out.send_response(1, bad_resp, true, &mut w), Err(exp));
    }
}
#[test]
fn flood_guards_flow_control_and_forbidden_trailers() {
    let (mut s, req_blk, ping) = (H2Connection::new(H2Config::new().with_max_control_frames(6)), std_req(b"GET", b"/"), enc_f(&Frame::Ping { ack: false, opaque_data: [1; 8] }));
    for _ in 0..5 {
        s.feed_frame(&ping).unwrap();
    }
    s.feed_frame(&hdr_f(1, true, true, &req_blk)).unwrap();
    for _ in 0..3 {
        s.feed_frame(&ping).unwrap();
    }
    assert_eq!(s.feed_frame(&ping), Err(H2Error::ControlFrameLimitExceeded));
    let mut sc = H2Connection::new(H2Config::new().with_max_control_frames(3).with_max_continuation_frames(4));
    sc.feed_frame(&hdr_f(1, true, false, &req_blk[..2])).unwrap();
    for sl in [&req_blk[2..4], &req_blk[4..6], &req_blk[6..8]] {
        sc.feed_frame(&enc_f(&Frame::Continuation { stream_id: 1, end_headers: false, header_block: sl })).unwrap();
    }
    assert_eq!(sc.feed_frame(&enc_f(&Frame::Continuation { stream_id: 1, end_headers: true, header_block: &req_blk[8..] })), Err(H2Error::ControlFrameLimitExceeded));
    let (mut sf, mut wire, chunk) = (H2Connection::new(H2Config::new().with_window_update_threshold(32_768)), Vec::new(), vec![b'x'; 16_384]);
    sf.set_conn_recv_window_target(1_048_576, &mut wire).unwrap();
    assert_eq!(sf.config().window_update_threshold, 524_288);
    sf.feed_frame(&hdr_f(1, false, true, &std_req(b"POST", b"/stream"))).unwrap();
    for _ in 0..3 {
        sf.feed_frame(&data_f(1, false, &chunk)).unwrap();
    }
    wire.clear();
    assert!(sf.release_capacity(1, 32_768, &mut wire).unwrap() > 0 && pf(&wire).0 == Frame::WindowUpdate { stream_id: 1, increment: 32_768 });
    let (mut c_tr, mut w_tr, mut dec, mut scratch, cfg) = (cli(), Vec::new(), HpackDecoder::default(), HeaderBlockScratch::new(), SecureConfig::new());
    let sid = c_tr.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"tr.example"), (b":path", b"/t")], false, &mut w_tr).unwrap();
    for &name in &[
        b"authorization".as_slice(),
        b"cache-control",
        b"content-encoding",
        b"content-type",
        b"content-length",
        b"host",
        b"max-forwards",
        b"range",
        b"if-match",
        b"if-none-match",
        b"expires",
        b"location",
        b"trailer",
        b"te",
        b"upgrade",
        b"cookie",
        b"set-cookie",
        b"www-authenticate",
        b"proxy-authorization",
    ] {
        assert_eq!(c_tr.send_trailers(sid, &[(name, b"v")], &mut w_tr), Err(H2Error::ForbiddenHeader));
        let mut blk = Vec::new();
        HpackEncoder::default().encode_into(&[(name, b"v")], &mut blk);
        dec.decode_into(&blk, &mut scratch, 65_536).unwrap();
        assert_eq!(validate_h2_trailers(&scratch, &cfg), Err(H2Error::ForbiddenHeader));
    }
    assert!(c_tr.send_trailers(sid, &[(b"x-checksum", b"sha256=ok")], &mut w_tr).is_ok());
}
#[test]
fn goaway_connect_frame_reserve_sched_and_timers() {
    let (mut c, mut w) = (cli(), Vec::new());
    let req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"g.example"), (b":path", b"/")];
    assert_eq!((c.send_request(req, false, &mut w).unwrap(), c.send_request(req, false, &mut w).unwrap(), c.send_request(req, false, &mut w).unwrap()), (1, 3, 5));
    c.feed_frame(&enc_f(&Frame::GoAway { last_stream_id: 0x7FFF_FFFF, error_code: ErrorCode::NoError, debug_data: &[] })).unwrap();
    assert_eq!((c.send_request(req, true, &mut w), c.active_stream_count()), (Err(H2Error::RefusedStream), 3));
    c.feed_frame(&enc_f(&Frame::GoAway { last_stream_id: 1, error_code: ErrorCode::NoError, debug_data: &[] })).unwrap();
    assert_eq!((c.active_stream_count(), c.stream_state(1), c.stream_state(3), c.stream_state(5)), (1, StreamState::Open, StreamState::Closed, StreamState::Closed));
    let (mut s_conn, mut enc) = (H2Connection::new(H2Config::new().with_max_body(32).with_enable_connect_protocol(true)), HpackEncoder::default());
    let (blk_c, blk_ec) = (
        encode_req(&mut enc, &[(b":method", b"CONNECT"), (b":authority", b"tunnel.example:443")]),
        encode_req(&mut enc, &[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example"), (b":path", b"/chat")]),
    );
    s_conn.feed_frame(&hdr_f(1, false, true, &blk_c)).unwrap();
    assert!(matches!(s_conn.feed_frame(&data_f(1, false, &[b'a'; 100])).unwrap().0, H2Event::Data { stream_id: 1, .. }));
    s_conn.feed_frame(&hdr_f(3, false, true, &blk_ec)).unwrap();
    assert!(matches!(s_conn.feed_frame(&data_f(3, false, &[b'b'; 100])).unwrap().0, H2Event::Data { stream_id: 3, .. }));
    s_conn.feed_frame(&hdr_f(5, false, true, &std_req(b"POST", b"/cap"))).unwrap();
    assert_eq!(s_conn.feed_frame(&data_f(5, false, &[b'c'; 100])), Err(H2Error::BodyTooLarge));
    assert_eq!(
        (
            encode_frame(&Frame::Data { stream_id: 1, end_stream: false, data: &vec![0u8; MAX_MAX_FRAME_SIZE as usize + 1], pad_len: 0 }, &mut Vec::new()),
            encode_settings(&vec![Setting { id: SettingId::MaxConcurrentStreams, value: 1 }; (MAX_MAX_FRAME_SIZE as usize / 6) + 1], &mut Vec::new())
        ),
        (Err(H2Error::FrameSizeError), Err(H2Error::FrameSizeError))
    );
    let (mut s_many, mut sched) = (srv(), PriorityScheduler::new());
    for i in 0..16u32 {
        let (sid, p) = (2 * i + 1, StreamPriority::new((i % 8) as u8, (i & 1) == 0));
        s_many.feed_frame(&hdr_f(sid, false, true, &std_req(b"GET", b"/m"))).unwrap();
        s_many.set_stream_priority(sid, p);
        s_many.set_stream_data_ready(sid, true);
        sched.push(sid, p);
        sched.reprioritize(sid, StreamPriority::new(((i + 1) % 8) as u8, true));
        sched.reprioritize(sid, p);
    }
    assert_eq!((s_many.active_stream_count(), s_many.next_writable_stream(), s_many.next_ready_writable_stream(), sched.next_stream(&s_many, true)), (16, Some(1), Some(1), Some(1)));
    for i in 0..16u32 {
        sched.remove(2 * i + 1);
    }
    assert!(sched.is_empty());
    let (mut t_conn, mut tout) =
        (H2Connection::new(H2Config::new().with_settings_ack_timeout_us(5_000).with_keep_alive_interval_us(10_000).with_keep_alive_timeout_us(2_000).with_keep_alive_while_idle(true)), Vec::new());
    t_conn.send_local_settings(&mut tout).unwrap();
    assert_eq!((t_conn.poll_timers(1_000, &mut tout).unwrap(), t_conn.next_timeout_us()), (0, Some(6_000)));
    let err = t_conn.poll_timers(6_000, &mut tout).unwrap_err();
    assert_eq!((err, err.error_code()), (H2Error::SettingsTimeout, ErrorCode::SettingsTimeout));
    t_conn.feed_frame(&set_ack_f()).unwrap();
    t_conn.record_activity(7_000);
    tout.clear();
    assert_eq!((t_conn.next_timeout_us(), t_conn.poll_timers(16_999, &mut tout).unwrap(), t_conn.poll_timers(17_000, &mut tout).unwrap(), t_conn.next_timeout_us()), (Some(17_000), 0, 17, Some(19_000)));
    let (Frame::Ping { ack: false, opaque_data }, _) = pf(&tout) else { panic!("expected keep-alive PING") };
    t_conn.feed_frame(&enc_f(&Frame::Ping { ack: true, opaque_data })).unwrap();
    assert_eq!(t_conn.poll_timers(20_000, &mut tout).unwrap(), 0);
    tout.clear();
    assert_eq!((t_conn.poll_timers(30_000, &mut tout).unwrap(), t_conn.poll_timers(32_000, &mut tout)), (17, Err(H2Error::KeepAliveTimeout)));
}
#[test]
fn hpack_hash_and_fused_request_validation_limits() {
    let owned: Vec<(Vec<u8>, Vec<u8>)> = (0..104u8).map(|i| (format!("x-{i:02}").into_bytes(), format!("v{i:02}").into_bytes())).collect();
    let pairs: Vec<(&[u8], &[u8])> = owned.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    let (mut enc, mut dec, mut sc, mut cold_blk, mut warm_blk) = (HpackEncoder::new(DEFAULT_HEADER_TABLE_SIZE), HpackDecoder::new(DEFAULT_HEADER_TABLE_SIZE), HeaderBlockScratch::new(), Vec::new(), Vec::new());
    enc.encode_into(&pairs, &mut cold_blk);
    dec.decode_into(&cold_blk, &mut sc, 65_536).unwrap();
    assert_eq!((enc.dynamic_table().len(), sc.len()), (104, 104));
    enc.encode_into(&pairs, &mut warm_blk);
    assert!(warm_blk.len() <= 208);
    dec.decode_into(&warm_blk, &mut sc, 65_536).unwrap();
    assert_eq!(sc.iter().collect::<Vec<_>>(), pairs);
    let (mut e2, mut d2, mut s2, mut b) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new());
    let base_req: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example"), (b":path", b"/v1/items"), (b"content-length", b"64"), (b"x-req", b"abc")];
    for huff in [false, true] {
        e2.set_use_huffman(huff);
        for _ in 0..2 {
            b.clear();
            e2.encode_into(base_req, &mut b);
            d2.decode_into(&b, &mut s2, 65_536).unwrap();
            let head = validate_h2_request(&s2, &SecureConfig::default()).unwrap();
            assert_eq!((head.content_length, head.regular_start, head.header_count), (Some(64), 4, 6));
            for (cfg, exp) in [
                (SecureConfig::default().with_max_target(4), SecureError::TargetTooLarge),
                (SecureConfig::default().with_max_name(4), SecureError::TooLarge),
                (SecureConfig::default().with_max_headers(5), SecureError::TooLarge),
                (SecureConfig::default().with_max_value(2), SecureError::TooLarge),
            ] {
                assert_eq!(validate_h2_request(&s2, &cfg), Err(H2Error::HeaderSecurity(exp)));
            }
        }
    }
    type HdrList<'a> = &'a [(&'a [u8], &'a [u8])];
    let bad_cases: &[(HdrList<'_>, H2Error)] = &[
        (
            &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.test"), (b":path", b"/ok"), (b"content-length", b"10"), (b"content-length", b"10")],
            H2Error::HeaderSecurity(SecureError::DuplicateContentLength),
        ),
        (
            &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.test"), (b":path", b"/ok"), (b"content-length", b"10"), (b"content-length", b"20")],
            H2Error::HeaderSecurity(SecureError::DuplicateContentLength),
        ),
        (&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.test"), (b":path", b"/ok"), (b"content-length", b"abc")], H2Error::HeaderSecurity(SecureError::MalformedContentLength)),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.test"), (b":path", b"/ok"), (b"host", b"b.test")], H2Error::HeaderSecurity(SecureError::HostAuthorityMismatch)),
        (&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.test"), (b":path", b"/bad\x7fpath")], H2Error::InvalidHeaderValue),
    ];
    for &(req, exp) in bad_cases {
        b.clear();
        e2.encode_into(req, &mut b);
        d2.decode_into(&b, &mut s2, 65_536).unwrap();
        assert_eq!(validate_h2_request(&s2, &SecureConfig::default()), Err(exp));
    }
    let mut big_req: Vec<(&[u8], &[u8])> = vec![(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.test"), (b":path", b"/ok"), (b"host", b"a.test"), (b"priority", b"u=1, i")];
    big_req.extend_from_slice(&pairs[..14]);
    b.clear();
    e2.encode_into(&big_req, &mut b);
    d2.decode_into(&b, &mut s2, 65_536).unwrap();
    let big_head = validate_h2_request(&s2, &SecureConfig::default()).unwrap();
    assert_eq!((big_head.header_count, big_head.regular_start), (20, 4));
}
#[test]
fn single_frame_outbound_exact_slicesink_and_rollback() {
    let (mut cli_c, mut svr, mut wire) = (cli(), srv(), Vec::new());
    let req: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fast.example"), (b":path", b"/ping"), (b"x-client", b"mh")];
    assert_eq!(cli_c.send_request(req, true, &mut wire).unwrap(), 1);
    assert!(matches!(svr.feed_frame(&wire).unwrap().0, H2Event::RequestHeaders { stream_id: 1, end_stream: true, .. }));
    assert_eq!(cli_c.send_request(req, true, &mut SliceSink::new(&mut [0u8; 13])), Err(H2Error::BufferTooSmall));
    let mut exact = [0u8; 14];
    let mut sink = SliceSink::new(&mut exact);
    let s3 = cli_c.send_request(req, true, &mut sink).unwrap();
    let written = sink.into_written();
    assert_eq!((s3, written.len()), (3, 14));
    assert!(matches!(svr.feed_frame(written).unwrap().0, H2Event::RequestHeaders { stream_id: 3, end_stream: true, .. }));
    let req2: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"fast.example"), (b":path", b"/ping2"), (b"x-new-hdr", b"rollback-check")];
    assert_eq!(cli_c.send_request(req2, true, &mut SliceSink::new(&mut [0u8; 12])), Err(H2Error::BufferTooSmall));
    wire.clear();
    assert_eq!(cli_c.send_request(req2, true, &mut wire).unwrap(), 5);
    assert!(matches!(svr.feed_frame(&wire).unwrap().0, H2Event::RequestHeaders { stream_id: 5, end_stream: true, .. }) && svr.header_scratch().get(4) == Some((&b"x-new-hdr"[..], &b"rollback-check"[..])));
}
#[test]
fn remote_max_concurrent_streams_getter() {
    let mut c = cli();
    assert_eq!(c.remote_max_concurrent_streams(), None);
    for limit in [64u32, 128, 0] {
        assert_eq!((c.feed_frame(&set_f(&[Setting { id: SettingId::MaxConcurrentStreams, value: limit }])).unwrap().0, c.remote_max_concurrent_streams()), (H2Event::Settings { ack: false }, Some(limit)));
    }
}
#[test]
fn h2c_settings_cap_encode_validation_and_forbidden_trailers() {
    let (mut out, mut out2, mut enc_out) = (Vec::new(), Vec::new(), Vec::new());
    assert_eq!(
        (decode_http2_settings(&[b'A'; 1024], 60, &mut out), out.capacity(), decode_http2_settings(b"AAAA", MIN_MAX_FRAME_SIZE, &mut out2), out2.capacity()),
        (Err(H2Error::FrameSizeError), 0, Err(H2Error::FrameSizeError), 0)
    );
    for (payload, expected) in [
        ([0, 2, 0, 0, 0, 2], H2Error::ProtocolError),
        ([0, 4, 0x80, 0, 0, 0], H2Error::FlowControlError),
        ([0, 5, 0, 0, 0x3F, 0xFF], H2Error::ProtocolError),
        ([0, 5, 0x01, 0, 0, 0], H2Error::ProtocolError),
        ([0, 8, 0, 0, 0, 2], H2Error::ProtocolError),
        ([0, 9, 0, 0, 0, 2], H2Error::ProtocolError),
    ] {
        enc_out.clear();
        assert_eq!((encode_frame(&Frame::Settings { ack: false, payload: &payload }, &mut enc_out), enc_out.is_empty()), (Err(expected), true));
    }
    assert!(encode_frame(&Frame::Settings { ack: false, payload: &[0, 3, 0, 0, 0, 100] }, &mut enc_out).is_ok());
    let (mut c_tr, mut s_tr, mut wire) = (cli(), srv(), Vec::new());
    let sid = c_tr.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/t")], false, &mut wire).unwrap();
    s_tr.feed_frame(&wire).unwrap();
    for name in [b"via".as_slice(), b"forwarded", b"http2-settings", b"authentication-info", b"proxy-authentication-info"] {
        wire.clear();
        assert_eq!(
            (validate_h2_trailers(&scratch_of(&[(name, b"v")]), &SecureConfig::new()), c_tr.send_trailers(sid, &[(name, b"v")], &mut wire), wire.is_empty()),
            (Err(H2Error::ForbiddenHeader), Err(H2Error::ForbiddenHeader), true)
        );
    }
}
#[test]
fn window_update_threshold_header_list_limit_and_stream_churn() {
    let (mut fc, blk, half, mut wu_out) = (H2Connection::new(H2Config::new().with_window_update_threshold(100_000)), std_req(b"POST", b"/upload"), (DEFAULT_INITIAL_WINDOW_SIZE / 2) as usize, Vec::new());
    fc.feed_frame(&hdr_f(1, false, true, &blk)).unwrap();
    fc.feed_frame(&data_f(1, false, &vec![b'a'; 16_384])).unwrap();
    fc.feed_frame(&data_f(1, false, &vec![b'b'; half - 16_384])).unwrap();
    assert_eq!(fc.release_capacity(1, half as u32, &mut wu_out).unwrap(), 26);
    let (f0, c0) = pf(&wu_out);
    assert_eq!((f0, pf(&wu_out[c0..]).0), (Frame::WindowUpdate { stream_id: 0, increment: half as u32 }, Frame::WindowUpdate { stream_id: 1, increment: half as u32 }));
    let (mut c_lim, mut s_lim, mut w, big) = (cli(), srv(), Vec::new(), [b'x'; 200]);
    for c in [&mut c_lim, &mut s_lim] {
        c.feed_frame(&set_f(&[Setting { id: SettingId::MaxHeaderListSize, value: 200 }])).unwrap();
    }
    assert_eq!((c_lim.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"x-big", &big)], true, &mut w), w.is_empty()), (Err(H2Error::HeaderListTooLarge), true));
    let ok_sid = c_lim.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/")], false, &mut w).unwrap();
    s_lim.feed_frame(&w).unwrap();
    w.clear();
    assert_eq!(
        (
            s_lim.send_informational_response(ok_sid, &[(b":status", b"103"), (b"x-big", &big)], &mut w),
            s_lim.send_response(ok_sid, &[(b":status", b"200"), (b"x-big", &big)], true, &mut w),
            c_lim.send_trailers(ok_sid, &[(b"x-big", &big)], &mut w),
            w.is_empty()
        ),
        (Err(H2Error::HeaderListTooLarge), Err(H2Error::HeaderListTooLarge), Err(H2Error::HeaderListTooLarge), true)
    );
    let mut ms = H2Connection::new(H2Config::new().with_max_concurrent_streams(64));
    for i in 0..32u32 {
        let s_id = i * 2 + 1;
        ms.feed_frame(&hdr_f(s_id, false, true, &blk)).unwrap();
        ms.feed_frame(&data_f(s_id, false, b"hi")).unwrap();
    }
    assert_eq!(ms.active_stream_count(), 32);
    for i in (0..32u32).step_by(2) {
        let s_id = i * 2 + 1;
        ms.feed_frame(&data_f(s_id, true, b"")).unwrap();
        w.clear();
        ms.send_response(s_id, &[(b":status", b"200")], true, &mut w).unwrap();
    }
    assert_eq!(ms.active_stream_count(), 16);
    for i in 32..48u32 {
        let s_id = i * 2 + 1;
        ms.feed_frame(&hdr_f(s_id, false, true, &blk)).unwrap();
        assert_eq!(ms.stream_state(s_id), StreamState::Open);
    }
    assert_eq!(ms.active_stream_count(), 32);
}
#[test]
fn hpack_eviction_roundtrip_and_warm_dyn_parity() {
    let (mut enc, mut dec, mut sc, mut wire) = (HpackEncoder::new(256), HpackDecoder::new(256), HeaderBlockScratch::new(), Vec::new());
    for i in 0u32..80 {
        let (val, id) = (format!("/v1/items/{i:04}?lang=en&sort=asc"), format!("req-{i:08x}"));
        let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", val.as_bytes()), (b"content-length", b"64"), (b"x-request-id", id.as_bytes())];
        wire.clear();
        enc.encode_into(hdrs, &mut wire);
        dec.decode_into(&wire, &mut sc, 65_536).unwrap();
        assert_eq!(sc.len(), hdrs.len());
        for (j, &(k, v)) in hdrs.iter().enumerate() {
            assert_eq!(sc.get(j), Some((k, v)));
        }
    }
}
#[test]
fn outbound_content_length_and_bodyless_framing() {
    let (mut c, mut s, mut out) = (H2Connection::new_client(H2Config::new().with_enable_connect_protocol(true)), H2Connection::new(H2Config::new().with_enable_connect_protocol(true)), Vec::new());
    let post5: &[(&[u8], &[u8])] = &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"cl.test"), (b":path", b"/up"), (b"content-length", b"5")];
    assert_eq!((c.send_request(post5, true, &mut out), out.is_empty()), (Err(H2Error::ContentLengthMismatch), true));
    let s1 = c.send_request(post5, false, &mut out).unwrap();
    out.clear();
    assert_eq!(
        (c.send_data(s1, b"123456", false, &mut out), c.send_data(s1, b"123", true, &mut out), c.send_trailers(s1, &[(b"x-digest", b"sha")], &mut out), out.is_empty()),
        (Err(H2Error::ContentLengthMismatch), Err(H2Error::ContentLengthMismatch), Err(H2Error::ContentLengthMismatch), true)
    );
    c.feed_frame(&set_f(&[Setting { id: SettingId::InitialWindowSize, value: 3 }])).unwrap();
    assert_eq!((c.send_data_partial(s1, b"123456", false, &mut out), out.is_empty()), (Err(H2Error::ContentLengthMismatch), true));
    assert_eq!(c.send_data_partial(s1, b"12345", true, &mut out).unwrap().0, 3);
    out.clear();
    assert_eq!((c.send_trailers(s1, &[(b"x-digest", b"sha")], &mut out), out.is_empty()), (Err(H2Error::ContentLengthMismatch), true));
    c.feed_frame(&wu_f(s1, 10)).unwrap();
    assert_eq!((c.send_data_partial(s1, b"45", true, &mut out).unwrap().0, c.stream_state(s1)), (2, StreamState::HalfClosedLocal));
    c.feed_frame(&set_f(&[Setting { id: SettingId::InitialWindowSize, value: 65_535 }])).unwrap();
    out.clear();
    let s3 = c.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"cl.test"), (b":path", b"/trl"), (b"content-length", b"3")], false, &mut out).unwrap();
    c.send_data(s3, b"abc", false, &mut out).unwrap();
    c.send_trailers(s3, &[(b"x-sum", b"ok")], &mut out).unwrap();
    let (head_blk, get_blk, conn_blk) = (std_req(b"HEAD", b"/h"), std_req(b"GET", b"/g"), encode_req(&mut HpackEncoder::new(0), &[(b":method", b"CONNECT"), (b":authority", b"t.test:443")]));
    for (sid, b, es) in [(1u32, &head_blk, true), (3, &head_blk, true), (5, &get_blk, true), (7, &get_blk, true), (9, &get_blk, true), (11, &get_blk, true), (13, &conn_blk, false), (15, &conn_blk, false)] {
        s.feed_frame(&hdr_f(sid, es, true, b)).unwrap();
    }
    out.clear();
    s.send_response(1, &[(b":status", b"200"), (b"content-length", b"100")], true, &mut out).unwrap();
    s.send_response(3, &[(b":status", b"200"), (b"content-length", b"100")], false, &mut out).unwrap();
    out.clear();
    assert_eq!((s.send_data(3, b"x", true, &mut out), out.is_empty()), (Err(H2Error::ContentLengthMismatch), true));
    s.send_data(3, b"", true, &mut out).unwrap();
    out.clear();
    s.send_response(5, &[(b":status", b"204")], false, &mut out).unwrap();
    out.clear();
    assert_eq!((s.send_data(5, b"x", true, &mut out), out.is_empty()), (Err(H2Error::ContentLengthMismatch), true));
    s.send_data(5, b"", true, &mut out).unwrap();
    s.send_response(7, &[(b":status", b"304"), (b"content-length", b"42")], true, &mut out).unwrap();
    s.send_response(9, &[(b":status", b"304"), (b"content-length", b"42")], false, &mut out).unwrap();
    out.clear();
    assert_eq!(
        (s.send_data(9, b"z", false, &mut out), s.send_response(11, &[(b":status", b"200"), (b"content-length", b"4")], true, &mut out), out.is_empty()),
        (Err(H2Error::ContentLengthMismatch), Err(H2Error::ContentLengthMismatch), true)
    );
    s.send_response(11, &[(b":status", b"200"), (b"content-length", b"4")], false, &mut out).unwrap();
    out.clear();
    assert_eq!((s.send_data(11, b"12345", true, &mut out), out.is_empty()), (Err(H2Error::ContentLengthMismatch), true));
    s.send_data(11, b"1234", true, &mut out).unwrap();
    out.clear();
    s.send_response(13, &[(b":status", b"200")], false, &mut out).unwrap();
    s.send_data(13, b"tunnel-payload", false, &mut out).unwrap();
    s.send_response(15, &[(b":status", b"403"), (b"content-length", b"4")], false, &mut out).unwrap();
    out.clear();
    assert_eq!((s.send_data(15, b"12345", true, &mut out), out.is_empty()), (Err(H2Error::ContentLengthMismatch), true));
    s.send_data(15, b"1234", true, &mut out).unwrap();
}
#[test]
fn feed_frame_into_auto_replies_and_error_recovery() {
    let (mut s, mut out, sf, ack_f, ping, ping_ack) = (
        srv(),
        Vec::new(),
        set_f(&[Setting { id: SettingId::MaxConcurrentStreams, value: 64 }]),
        set_ack_f(),
        enc_f(&Frame::Ping { ack: false, opaque_data: *b"pingtest" }),
        enc_f(&Frame::Ping { ack: true, opaque_data: *b"pingtest" }),
    );
    let r = s.feed_frame_into(&sf, &mut out).unwrap();
    assert_eq!((r.event, r.consumed, r.written, pf(&out).0), (H2Event::Settings { ack: false }, sf.len(), 9, Frame::Settings { ack: true, payload: &[] }));
    out.clear();
    s.send_local_settings(&mut out).unwrap();
    out.clear();
    let r = s.feed_frame_into(&ack_f, &mut out).unwrap();
    assert_eq!((r.event, r.consumed, r.written, out.is_empty()), (H2Event::Settings { ack: true }, 9, 0, true));
    let r = s.feed_frame_into(&ping, &mut out).unwrap();
    assert_eq!((r.event, r.consumed, r.written, pf(&out).0), (H2Event::Ping { ack: false, opaque_data: *b"pingtest" }, 17, 17, Frame::Ping { ack: true, opaque_data: *b"pingtest" }));
    out.clear();
    let blk = std_req(b"POST", b"/into");
    assert_eq!(
        (
            s.feed_frame_into(&ping_ack, &mut out).unwrap().written,
            s.feed_frame_into(&wu_f(0, 1024), &mut out).unwrap().written,
            s.feed_frame_into(&hdr_f(1, false, true, &blk), &mut out).unwrap().written,
            s.feed_frame_into(&data_f(1, true, b"hi"), &mut out).unwrap().written
        ),
        (0, 0, 0, 0)
    );
    let inc = s.feed_frame_into(&[0, 0, 4], &mut out).unwrap_err();
    assert_eq!((inc.error, inc.consumed, inc.written, out.is_empty()), (H2Error::Incomplete, 0, 0, true));
    let (mut c, mut c_out) = (cli(), Vec::new());
    let sid = c.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"pp.test"), (b":path", b"/")], true, &mut c_out).unwrap();
    c_out.clear();
    let pp = enc_f(&Frame::PushPromise { stream_id: sid, end_headers: true, promised_stream_id: 2, header_block: &std_req(b"GET", b"/push"), pad_len: 0 });
    let r = c.feed_frame_into(&pp, &mut c_out).unwrap();
    assert_eq!((r.event, r.consumed, r.written, pf(&c_out).0), (H2Event::PushPromiseCancelled { stream_id: sid, promised_stream_id: 2 }, pp.len(), 13, Frame::RstStream { stream_id: 2, error_code: ErrorCode::Cancel }));
    let bad_blk = encode_req(&mut HpackEncoder::new(0), &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/bad"), (b"connection", b"keep-alive")]);
    let mut wire = hdr_f(3, true, true, &bad_blk);
    let bad_len = wire.len();
    wire.extend_from_slice(&hdr_f(5, true, true, &blk));
    let fe = s.feed_frame_into(&wire, &mut out).unwrap_err();
    assert_eq!((fe.error, fe.consumed, fe.written, s.take_last_stream_error(), pf(&out).0), (H2Error::ForbiddenHeader, bad_len, 13, None, Frame::RstStream { stream_id: 3, error_code: ErrorCode::ProtocolError }));
    out.clear();
    let next = s.feed_frame_into(&wire[fe.consumed..], &mut out).unwrap();
    assert!(matches!(next.event, H2Event::RequestHeaders { stream_id: 5, .. }) && next.written == 0);
    let conn_err = s.feed_frame_into(&[0, 0, 4, 0x8, 0, 0, 0, 0, 0, 0, 0, 0, 0], &mut out).unwrap_err();
    assert_eq!((conn_err.error, conn_err.written, pf(&out).0), (H2Error::ProtocolError, 17, Frame::GoAway { last_stream_id: 5, error_code: ErrorCode::ProtocolError, debug_data: &[] }));
}
#[test]
fn feed_frame_into_slicesink_transactional_rollback() {
    let sf = set_f(&[Setting { id: SettingId::MaxConcurrentStreams, value: 64 }]);
    let ping = enc_f(&Frame::Ping { ack: false, opaque_data: *b"pingtest" });
    let bad_blk = encode_req(&mut HpackEncoder::new(0), &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/bad"), (b"connection", b"keep-alive")]);
    let (mut s2, mut small, mut exact9, mut exact17, mut exact13) = (srv(), [0u8; 8], [0u8; 9], [0u8; 17], [0u8; 13]);
    let mut ss = SliceSink::new(&mut small);
    let e_set = s2.feed_frame_into(&sf, &mut ss).unwrap_err();
    assert_eq!((e_set.error, e_set.consumed, e_set.written, ss.len(), s2.feed_frame_into(&sf, &mut SliceSink::new(&mut exact9)).unwrap().written), (H2Error::BufferTooSmall, 0, 0, 0, 9));
    let mut ss8 = SliceSink::new(&mut small);
    let e_ping = s2.feed_frame_into(&ping, &mut ss8).unwrap_err();
    assert_eq!((e_ping.error, e_ping.consumed, e_ping.written, ss8.len(), s2.feed_frame_into(&ping, &mut SliceSink::new(&mut exact17)).unwrap().written), (H2Error::BufferTooSmall, 0, 0, 0, 17));
    let mut ss8b = SliceSink::new(&mut small);
    let e_rst = s2.feed_frame_into(&hdr_f(1, true, true, &bad_blk), &mut ss8b).unwrap_err();
    assert_eq!((e_rst.error, e_rst.written, ss8b.len()), (H2Error::ForbiddenHeader, 0, 0));
    let mut ss13 = SliceSink::new(&mut exact13);
    let flushed = s2.feed_frame_into(&[], &mut ss13).unwrap_err();
    assert_eq!((flushed.error, flushed.written, pf(ss13.as_slice()).0), (H2Error::Incomplete, 13, Frame::RstStream { stream_id: 1, error_code: ErrorCode::ProtocolError }));
}
#[test]
fn rfc7838_altsvc_and_rfc8336_origin_frame_codec() {
    assert_eq!((FrameType::from_u8(0x0a), FrameType::from_u8(0x0c)), (FrameType::AltSvc, FrameType::Origin));
    let mut origin_payload = Vec::new();
    for o in [b"https://a.example".as_slice(), b"https://b.example:8443"] {
        origin_payload.extend_from_slice(&(o.len() as u16).to_be_bytes());
        origin_payload.extend_from_slice(o);
    }
    check_frames! {
        Frame::AltSvc { stream_id: 0, origin: b"https://example.com", field_value: b"h3=\":443\"; ma=3600" };
        Frame::AltSvc { stream_id: 1, origin: b"", field_value: b"h3=\":443\"" };
        Frame::Origin { payload: b"" }; Frame::Origin { payload: &origin_payload };
    }
    assert_eq!(marbhttp_h2::OriginIter::new(&origin_payload).map(Result::unwrap).collect::<Vec<_>>(), vec![b"https://a.example".as_slice(), b"https://b.example:8443".as_slice()]);
    assert_eq!((marbhttp_h2::OriginIter::new(&[0x00]).next(), marbhttp_h2::OriginIter::new(&[0x00, 0x05, b'a']).next()), (Some(Err(H2Error::FrameSizeError)), Some(Err(H2Error::FrameSizeError))));
    for bad in [&[0, 0, 1, 0x0a, 0, 0, 0, 0, 0, 0][..], &[0, 0, 3, 0x0a, 0, 0, 0, 0, 0, 0, 5, b'a'], &[0, 0, 1, 0x0c, 0, 0, 0, 0, 0, 0], &[0, 0, 3, 0x0c, 0, 0, 0, 0, 0, 0, 5, b'a']] {
        assert_eq!(parse_frame(bad, MIN_MAX_FRAME_SIZE), Err(H2Error::FrameSizeError));
    }
}
#[test]
fn rfc7838_altsvc_and_rfc8336_origin_conn_apis_and_flood_guards() {
    let mut origin_payload = Vec::new();
    for o in [b"https://a.example".as_slice(), b"https://b.example:8443"] {
        origin_payload.extend_from_slice(&(o.len() as u16).to_be_bytes());
        origin_payload.extend_from_slice(o);
    }
    let (mut s, mut c, mut out, huge) = (srv(), cli(), Vec::new(), vec![b'a'; MIN_MAX_FRAME_SIZE as usize]);
    assert_eq!(
        (
            c.send_altsvc(0, b"https://a.test", b"h3=\":443\"", &mut out),
            c.send_origin(&[b"https://a.test"], &mut out),
            s.send_altsvc(0, b"", b"h3=\":443\"", &mut out),
            s.send_altsvc(1, b"https://a.test", b"h3=\":443\"", &mut out)
        ),
        (Err(H2Error::ProtocolError), Err(H2Error::ProtocolError), Err(H2Error::ProtocolError), Err(H2Error::ProtocolError))
    );
    assert_eq!((s.send_altsvc(0, b"https://a.test", &huge, &mut out), s.send_origin(&[&huge], &mut out), out.is_empty()), (Err(H2Error::FrameSizeError), Err(H2Error::FrameSizeError), true));
    check_sink(8, |sk| s.send_altsvc(0, b"https://a.test", b"h3=\":443\"", sk), Err(H2Error::BufferTooSmall));
    check_sink(8, |sk| s.send_origin(&[b"https://a.test"], sk), Err(H2Error::BufferTooSmall));
    s.send_altsvc(0, b"https://a.test", b"h3=\":443\"", &mut out).unwrap();
    let (ev, n1) = c.feed_frame(&out).unwrap();
    assert_eq!(ev, H2Event::AltSvc { stream_id: 0, origin: b"https://a.test", field_value: b"h3=\":443\"" });
    out.clear();
    s.send_origin(&[b"https://a.test", b"https://b.test"], &mut out).unwrap();
    let (ev2, n2) = c.feed_frame(&out).unwrap();
    let H2Event::Origin { payload } = ev2 else { unreachable!() };
    assert_eq!((n1 > 0, n2 == out.len(), marbhttp_h2::H2OriginIter::new(payload).map(Result::unwrap).collect::<Vec<_>>()), (true, true, vec![b"https://a.test".as_slice(), b"https://b.test".as_slice()]));
    let (mut s_flood, as_valid, orig_valid) =
        (H2Connection::new(H2Config::new().with_max_control_frames(2)), enc_f(&Frame::AltSvc { stream_id: 0, origin: b"https://a.test", field_value: b"h3=\":443\"" }), enc_f(&Frame::Origin { payload: &origin_payload }));
    assert_eq!(
        (s_flood.feed_frame(&as_valid).unwrap().0, s_flood.feed_frame(&orig_valid).unwrap().0, s_flood.feed_frame(&as_valid)),
        (H2Event::Ignored { frame_type: FrameType::AltSvc, stream_id: 0 }, H2Event::Ignored { frame_type: FrameType::Origin, stream_id: 0 }, Err(H2Error::ControlFrameLimitExceeded))
    );
    let mut c_ign = H2Connection::new_client(H2Config::new().with_max_control_frames(4));
    assert_eq!(
        (
            c_ign.feed_frame(&enc_f(&Frame::AltSvc { stream_id: 0, origin: b"", field_value: b"h3=\":443\"" })).unwrap().0,
            c_ign.feed_frame(&enc_f(&Frame::AltSvc { stream_id: 1, origin: b"https://a.test", field_value: b"h3=\":443\"" })).unwrap().0,
            c_ign.feed_frame(&[0, 0, 0, 0x0c, 0, 0, 0, 0, 1]).unwrap().0,
            c_ign.feed_frame(&[0, 0, 0, 0x0c, 0x01, 0, 0, 0, 0]).unwrap().0,
            c_ign.feed_frame(&[0, 0, 0, 0x0c, 0x01, 0, 0, 0, 0])
        ),
        (
            H2Event::Ignored { frame_type: FrameType::AltSvc, stream_id: 0 },
            H2Event::Ignored { frame_type: FrameType::AltSvc, stream_id: 1 },
            H2Event::Ignored { frame_type: FrameType::Origin, stream_id: 1 },
            H2Event::Ignored { frame_type: FrameType::Origin, stream_id: 0 },
            Err(H2Error::ControlFrameLimitExceeded)
        )
    );
}
#[test]
fn stream_queues_o1_multiplexed_next_writable_stream() {
    let (mut s, blk, mut out) = (H2Connection::new(H2Config::new().with_max_concurrent_streams(300)), std_req(b"GET", b"/m"), Vec::new());
    assert_eq!(s.next_writable_stream(), None);
    s.feed_frame(&hdr_f(1, true, true, &blk)).unwrap();
    assert_eq!(s.next_writable_stream(), Some(1));
    s.send_response(1, &[(b":status", b"200")], true, &mut out).unwrap();
    assert_eq!(s.next_writable_stream(), None);
    for i in 1..=256u32 {
        s.feed_frame(&hdr_f(i * 2 + 1, true, true, &blk)).unwrap();
    }
    assert_eq!(s.active_stream_count(), 256);
    for i in 1..=256u32 {
        let expected = i * 2 + 1;
        assert_eq!(s.next_writable_stream(), Some(expected));
        out.clear();
        s.send_response(expected, &[(b":status", b"200")], true, &mut out).unwrap();
    }
    assert_eq!((s.next_writable_stream(), s.active_stream_count()), (None, 0));
}
#[test]
fn h2c_bounded_detection_connection_exclusions_and_single_pass_spill_promotion() {
    // Bounded method-token scan in detect_cleartext_protocol (32B cap).
    let exact_32 = [b'A'; 32];
    let over_33 = [b'A'; 33];
    let huge_64k = vec![b'X'; 65_536];
    let mut exact_32_sp = exact_32.to_vec();
    exact_32_sp.extend_from_slice(b" / HTTP/1.1\r\n");
    let mut over_33_sp = over_33.to_vec();
    over_33_sp.extend_from_slice(b" / HTTP/1.1\r\n");
    assert_eq!(detect_cleartext_protocol(b"GET"), CleartextProtocol::Http1);
    assert_eq!(detect_cleartext_protocol(&exact_32), CleartextProtocol::Http1);
    assert_eq!(detect_cleartext_protocol(&exact_32_sp), CleartextProtocol::Http1);
    assert_eq!(detect_cleartext_protocol(&over_33), CleartextProtocol::Invalid);
    assert_eq!(detect_cleartext_protocol(&over_33_sp), CleartextProtocol::Invalid);
    assert_eq!(detect_cleartext_protocol(&huge_64k), CleartextProtocol::Invalid);

    // Connection listing Content-Length or Host is rejected cleanly by framing validation and never desyncs metadata.
    let cl_conn_bad = b"POST /sync HTTP/1.1\r\nHost: sync.example\r\nConnection: Upgrade, HTTP2-Settings, Content-Length, Host\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), cl_conn_bad).unwrap_err(), H2Error::HeaderSecurity(SecureError::ConnectionListsFramingHeader));

    // Valid Connection with custom hop-by-hop X-Drop keeps Content-Length: 0 synchronized with HeaderBlockScratch.
    let cl_conn_req = b"POST /sync HTTP/1.1\r\nHost: sync.example\r\nConnection: Upgrade, HTTP2-Settings, X-Drop\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nContent-Length: 0\r\nX-Drop: bye\r\nX-Keep: ok\r\n\r\n";
    let (c_cl, h_cl, n_cl) = H2Connection::from_h2c_upgrade(H2Config::new(), cl_conn_req).unwrap();
    assert_eq!((n_cl, h_cl.content_length), (cl_conn_req.len(), Some(0)));
    assert!(c_cl.header_scratch().iter().any(|(k, v)| k == b"content-length" && v == b"0"));
    assert!(c_cl.header_scratch().iter().all(|(k, _)| k != b"x-drop"));
    assert!(c_cl.header_scratch().iter().any(|(k, v)| k == b"x-keep" && v == b"ok"));

    // Warm inline slab promotion on overflow (> 512B and > 24 headers) with extra_hops compaction and Priority.
    let mut warm = H2Connection::new(H2Config::new().with_require_preface(false));
    warm.feed_frame(&hdr_f(1, true, true, &std_req(b"GET", b"/warm-slab"))).unwrap();
    let mut spill_raw = String::from(
        "POST /promote HTTP/1.1\r\nHost: promote.example\r\nConnection: Upgrade, HTTP2-Settings, X-Strip\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nContent-Length: 0\r\nX-Strip: gone\r\nPriority: u=1, i\r\n",
    );
    for i in 0..26 {
        spill_raw.push_str(&format!("X-Hdr-{i:02}: val-{i:02}-0123456789abcdef\r\n"));
    }
    spill_raw.push_str("\r\n");
    let (h_warm, n_warm) = warm.from_h2c_upgrade_into(H2Config::new(), spill_raw.as_bytes()).unwrap();
    assert_eq!((n_warm, h_warm.content_length, h_warm.header_count, warm.stream_priority(1)), (spill_raw.len(), Some(0), 32, StreamPriority::new(1, true)));
    assert_eq!(
        (h_warm.method(warm.header_scratch()), h_warm.authority(warm.header_scratch()), h_warm.path(warm.header_scratch())),
        (b"POST".as_slice(), Some(b"promote.example".as_slice()), Some(b"/promote".as_slice()))
    );
    assert!(warm.header_scratch().iter().any(|(k, v)| k == b"content-length" && v == b"0"));
    assert!(warm.header_scratch().iter().all(|(k, _)| k != b"x-strip"));
    assert!(warm.header_scratch().iter().any(|(k, v)| k == b"x-hdr-25" && v == b"val-25-0123456789abcdef"));

    // Pooled reuse after spill returns cleanly to compact inline-sized upgrade.
    let (h_reused, n_reused) = warm.from_h2c_upgrade_into(H2Config::new(), cl_conn_req).unwrap();
    assert_eq!((n_reused, h_reused.content_length), (cl_conn_req.len(), Some(0)));
    assert!(warm.header_scratch().iter().any(|(k, v)| k == b"content-length" && v == b"0"));
}
