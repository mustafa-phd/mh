use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use marbhttp_body::Framing;
use marbhttp_body_secure::SecureBodyConfig;
use marbhttp_header_secure::{SecureConfig, SecureError};

use crate::*;

fn hex(s: &str) -> Vec<u8> {
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert_eq!(bytes.len() % 2, 0);
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| {
            let hi = (c[0] as char).to_digit(16).unwrap() as u8;
            let lo = (c[1] as char).to_digit(16).unwrap() as u8;
            (hi << 4) | lo
        })
        .collect()
}

fn decode_vec(dec: &mut HpackDecoder, block: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut scratch = HeaderBlockScratch::new();
    dec.decode_into(block, &mut scratch, 65_536).unwrap();
    scratch.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect()
}

fn encode_req(enc: &mut HpackEncoder, headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    enc.encode_into(headers, &mut out);
    out
}

#[test]
fn rfc7541_c1_integers_and_overflow() {
    // C.1.1: Encoding 10 using a 5-bit prefix
    let mut out = Vec::new();
    encode_int(10, 5, 0x00, &mut out);
    assert_eq!(out, [0x0a]);
    assert_eq!(decode_int(&out, 5), Ok((10, 1)));

    // C.1.2: Encoding 1337 using a 5-bit prefix
    out.clear();
    encode_int(1337, 5, 0x00, &mut out);
    assert_eq!(out, [0x1f, 0x9a, 0x0a]);
    assert_eq!(decode_int(&out, 5), Ok((1337, 3)));

    // C.1.3: Encoding 42 starting at an octet boundary (8-bit prefix)
    out.clear();
    encode_int(42, 8, 0x00, &mut out);
    assert_eq!(out, [0x2a]);
    assert_eq!(decode_int(&out, 8), Ok((42, 1)));

    // Overflow and truncated integer checks
    let overflow = [0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
    assert_eq!(decode_int(&overflow, 5), Err(H2Error::IntegerOverflow));
    assert_eq!(decode_int(&[0x1f, 0x80], 5), Err(H2Error::CompressionError));
    assert_eq!(decode_int(&[], 5), Err(H2Error::CompressionError));
}

#[test]
fn rfc7541_c2_header_field_examples() {
    // C.2.1: Literal Header Field with Indexing
    let mut dec = HpackDecoder::default();
    let b1 = hex("400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572");
    assert_eq!(decode_vec(&mut dec, &b1), vec![(b"custom-key".to_vec(), b"custom-header".to_vec())]);
    assert_eq!(dec.dynamic_table().size(), 55);

    // C.2.2: Literal Header Field without Indexing
    let mut dec2 = HpackDecoder::default();
    let b2 = hex("040c 2f73 616d 706c 652f 7061 7468");
    assert_eq!(decode_vec(&mut dec2, &b2), vec![(b":path".to_vec(), b"/sample/path".to_vec())]);
    assert_eq!(dec2.dynamic_table().size(), 0);

    // C.2.3: Literal Header Field Never Indexed
    let b3 = hex("1008 7061 7373 776f 7264 0673 6563 7265 74");
    assert_eq!(decode_vec(&mut dec2, &b3), vec![(b"password".to_vec(), b"secret".to_vec())]);
    assert_eq!(dec2.dynamic_table().size(), 0);

    // C.2.4: Indexed Header Field
    let b4 = hex("82");
    assert_eq!(decode_vec(&mut dec2, &b4), vec![(b":method".to_vec(), b"GET".to_vec())]);
}

#[test]
fn rfc7541_c3_and_c4_request_examples() {
    // C.3: Without Huffman
    let mut dec = HpackDecoder::default();
    let c3_1 = hex("8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d");
    assert_eq!(
        decode_vec(&mut dec, &c3_1),
        vec![(b":method".to_vec(), b"GET".to_vec()), (b":scheme".to_vec(), b"http".to_vec()), (b":path".to_vec(), b"/".to_vec()), (b":authority".to_vec(), b"www.example.com".to_vec()),]
    );
    assert_eq!(dec.dynamic_table().size(), 57);

    let c3_2 = hex("8286 84be 5808 6e6f 2d63 6163 6865");
    assert_eq!(
        decode_vec(&mut dec, &c3_2),
        vec![
            (b":method".to_vec(), b"GET".to_vec()),
            (b":scheme".to_vec(), b"http".to_vec()),
            (b":path".to_vec(), b"/".to_vec()),
            (b":authority".to_vec(), b"www.example.com".to_vec()),
            (b"cache-control".to_vec(), b"no-cache".to_vec()),
        ]
    );
    assert_eq!(dec.dynamic_table().size(), 110);

    let c3_3 = hex("8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65");
    assert_eq!(
        decode_vec(&mut dec, &c3_3),
        vec![
            (b":method".to_vec(), b"GET".to_vec()),
            (b":scheme".to_vec(), b"https".to_vec()),
            (b":path".to_vec(), b"/index.html".to_vec()),
            (b":authority".to_vec(), b"www.example.com".to_vec()),
            (b"custom-key".to_vec(), b"custom-value".to_vec()),
        ]
    );
    assert_eq!(dec.dynamic_table().size(), 164);

    // C.4: With Huffman
    let mut hdec = HpackDecoder::default();
    let c4_1 = hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff");
    assert_eq!(decode_vec(&mut hdec, &c4_1), decode_vec(&mut HpackDecoder::default(), &c3_1));
    let c4_2 = hex("8286 84be 5886 a8eb 1064 9cbf");
    assert_eq!(decode_vec(&mut hdec, &c4_2)[4], (b"cache-control".to_vec(), b"no-cache".to_vec()));
    let c4_3 = hex("8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf");
    assert_eq!(decode_vec(&mut hdec, &c4_3)[4], (b"custom-key".to_vec(), b"custom-value".to_vec()));
    assert_eq!(hdec.dynamic_table().size(), 164);
}

#[test]
fn rfc7541_c5_and_c6_response_examples_with_eviction() {
    // C.5: Without Huffman, 256-byte dynamic table
    let mut dec = HpackDecoder::new(256);
    let c5_1 = hex("4803 3330 3258 0770 7269 7661 7465 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133 3a32 3120 474d 546e 1768 7474 7073 3a2f 2f77 7777 2e65 7861 6d70 6c65 2e63 6f6d");
    let r1 = decode_vec(&mut dec, &c5_1);
    assert_eq!(r1[0], (b":status".to_vec(), b"302".to_vec()));
    assert_eq!(r1[3], (b"location".to_vec(), b"https://www.example.com".to_vec()));
    assert_eq!(dec.dynamic_table().size(), 222);

    let c5_2 = hex("4803 3330 37c1 c0bf");
    let r2 = decode_vec(&mut dec, &c5_2);
    assert_eq!(r2[0], (b":status".to_vec(), b"307".to_vec()));
    assert_eq!(dec.dynamic_table().size(), 222);

    let c5_3 = hex(
        "88c1 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133 3a32 3220 474d 54c0 5a04 677a 6970 7738 666f 6f3d 4153 444a 4b48 514b 425a 584f 5157 454f 5049 5541 5851 5745 4f49 553b 206d 6178 2d61 6765 3d33 3630 303b 2076 6572 7369 6f6e 3d31",
    );
    let r3 = decode_vec(&mut dec, &c5_3);
    assert_eq!(r3[0], (b":status".to_vec(), b"200".to_vec()));
    assert_eq!(r3[4], (b"content-encoding".to_vec(), b"gzip".to_vec()));
    assert_eq!(dec.dynamic_table().size(), 215);

    // C.6: With Huffman, 256-byte dynamic table
    let mut hdec = HpackDecoder::new(256);
    let c6_1 = hex("4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3");
    assert_eq!(decode_vec(&mut hdec, &c6_1), r1);
    let c6_2 = hex("4883 640e ffc1 c0bf");
    assert_eq!(decode_vec(&mut hdec, &c6_2), r2);
    let c6_3 = hex("88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab 77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07");
    assert_eq!(decode_vec(&mut hdec, &c6_3), r3);
    assert_eq!(hdec.dynamic_table().size(), 215);
}

#[test]
fn huffman_round_trip_and_invalid_padding_rejection() {
    let all_bytes: Vec<u8> = (0u8..=255).collect();
    let mut enc = Vec::new();
    huffman_encode(&all_bytes, &mut enc);
    assert_eq!(enc.len(), huffman_encoded_len(&all_bytes));

    let mut dec = Vec::new();
    huffman_decode(&enc, &mut dec, 1024).unwrap();
    assert_eq!(dec, all_bytes);

    // Non-1 padding bit (0x00 is '0' (00000) + 3 zero padding bits -> invalid)
    dec.clear();
    assert_eq!(huffman_decode(&[0x00], &mut dec, 64), Err(H2Error::InvalidHuffman));

    // >7 bits of 1-padding (0xFF is 8 ones -> invalid)
    dec.clear();
    assert_eq!(huffman_decode(&[0xFF], &mut dec, 64), Err(H2Error::InvalidHuffman));

    // Embedded 30-bit EOS (4 bytes of 0xFF) -> invalid
    dec.clear();
    assert_eq!(huffman_decode(&[0xFF, 0xFF, 0xFF, 0xFF], &mut dec, 64), Err(H2Error::InvalidHuffman));
}

#[test]
fn hpack_dynamic_table_size_update_and_bomb_defense() {
    let mut dec = HpackDecoder::new(256);
    let mut scratch = HeaderBlockScratch::new();

    // Valid size update at start (128 <= 256)
    let mut blk = Vec::new();
    encode_int(128, 5, 0x20, &mut blk);
    blk.push(0x82); // :method: GET
    dec.decode_into(&blk, &mut scratch, 4096).unwrap();
    assert_eq!(dec.dynamic_table().max_size(), 128);

    // Size update > protocol_max_table_size -> rejected
    let mut too_big = Vec::new();
    encode_int(512, 5, 0x20, &mut too_big);
    assert_eq!(dec.decode_into(&too_big, &mut scratch, 4096), Err(H2Error::InvalidDynamicTableSizeUpdate));

    // Size update mid-block (after a header) -> rejected
    let mut mid_block = vec![0x82];
    encode_int(64, 5, 0x20, &mut mid_block);
    assert_eq!(dec.decode_into(&mid_block, &mut scratch, 4096), Err(H2Error::InvalidDynamicTableSizeUpdate));

    // HPACK bomb defense: repeated indexed static entry exceeding max_header_list_size
    let bomb = vec![0x82; 200];
    assert_eq!(dec.decode_into(&bomb, &mut scratch, 256), Err(H2Error::HeaderListTooLarge));

    // Invalid index 0 and out-of-range index
    assert_eq!(dec.decode_into(&[0x80], &mut scratch, 4096), Err(H2Error::InvalidTableIndex));
    assert_eq!(dec.decode_into(&[0xFE], &mut scratch, 4096), Err(H2Error::InvalidTableIndex));
}

#[test]
fn preface_and_all_frame_types_round_trip() {
    assert_eq!(verify_preface(CLIENT_PREFACE), Ok(24));
    assert_eq!(verify_preface(&CLIENT_PREFACE[..10]), Err(H2Error::Incomplete));
    assert_eq!(verify_preface(b"GET / HTTP/1.1\r\n\r\n"), Err(H2Error::InvalidPreface));

    let mut wire = Vec::new();
    let prio = PrioritySpec { exclusive: true, dependency: 3, weight: 15 };
    let frames = [
        Frame::Data { stream_id: 1, end_stream: true, data: b"payload", pad_len: 3 },
        Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: Some(prio), header_block: b"\x82\x86\x84", pad_len: 2 },
        Frame::Priority { stream_id: 5, priority: prio },
        Frame::RstStream { stream_id: 5, error_code: ErrorCode::Cancel },
        Frame::Settings { ack: true, payload: &[] },
        Frame::PushPromise { stream_id: 1, end_headers: true, promised_stream_id: 2, header_block: b"\x82", pad_len: 1 },
        Frame::Ping { ack: false, opaque_data: *b"12345678" },
        Frame::GoAway { last_stream_id: 7, error_code: ErrorCode::NoError, debug_data: b"bye" },
        Frame::WindowUpdate { stream_id: 0, increment: 1024 },
        Frame::Continuation { stream_id: 1, end_headers: true, header_block: b"\x87" },
    ];

    for frame in frames {
        wire.clear();
        let written = encode_frame(&frame, &mut wire).unwrap();
        let (decoded, consumed) = parse_frame(&wire, MIN_MAX_FRAME_SIZE).unwrap();
        assert_eq!((decoded, consumed), (frame, written));
    }

    // Settings encode + iter + invalid parameter validation
    wire.clear();
    let settings = [Setting { id: SettingId::MaxConcurrentStreams, value: 128 }, Setting { id: SettingId::InitialWindowSize, value: 65_535 }, Setting { id: SettingId::MaxFrameSize, value: 32_768 }];
    encode_settings(&settings, &mut wire).unwrap();
    let (Frame::Settings { ack: false, payload }, _) = parse_frame(&wire, MIN_MAX_FRAME_SIZE).unwrap() else {
        unreachable!();
    };
    let parsed: Vec<Setting> = SettingsIter::new(payload).map(Result::unwrap).collect();
    assert_eq!(parsed, settings);

    // Invalid SETTINGS_MAX_FRAME_SIZE (< 16384)
    let bad_settings = [0, 0, 6, 0x04, 0, 0, 0, 0, 0, 0, 0x05, 0, 0, 0x10, 0x00];
    assert_eq!(parse_frame(&bad_settings, MIN_MAX_FRAME_SIZE), Err(H2Error::ProtocolError));

    // Invalid padding (pad_len >= payload_len)
    let bad_pad = [0, 0, 3, 0x00, FrameFlags::PADDED, 0, 0, 0, 1, 3, 0, 0];
    assert_eq!(parse_frame(&bad_pad, MIN_MAX_FRAME_SIZE), Err(H2Error::InvalidPadding));

    // Stream 0 on DATA -> InvalidStreamId; non-zero stream on PING -> InvalidStreamId
    let bad_data_sid = [0, 0, 0, 0x00, 0, 0, 0, 0, 0];
    assert_eq!(parse_frame(&bad_data_sid, MIN_MAX_FRAME_SIZE), Err(H2Error::InvalidStreamId));
    let bad_ping_sid = [0, 0, 8, 0x06, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(parse_frame(&bad_ping_sid, MIN_MAX_FRAME_SIZE), Err(H2Error::InvalidStreamId));

    // WINDOW_UPDATE increment 0 -> WindowOverflow
    let bad_wu = [0, 0, 4, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(parse_frame(&bad_wu, MIN_MAX_FRAME_SIZE), Err(H2Error::WindowOverflow));
}

#[test]
fn continuation_interleaving_flood_rapid_reset_and_window_overflow() {
    let mut enc = HpackEncoder::default();
    let blk = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/")]);
    let (p1, p2) = blk.split_at(blk.len() / 2);

    // 1. Interleaved PING between HEADERS(no END_HEADERS) and CONTINUATION -> ContinuationRequired
    let mut conn = H2Connection::new(H2Config::new().with_max_continuation_frames(2).with_max_rst_stream_per_conn(2));
    let mut f1 = Vec::new();
    encode_frame(&Frame::Headers { stream_id: 1, end_stream: true, end_headers: false, priority: None, header_block: p1, pad_len: 0 }, &mut f1).unwrap();
    assert_eq!(conn.feed_frame(&f1).unwrap().0, H2Event::ContinuationPending { stream_id: 1 });

    let mut ping = Vec::new();
    encode_frame(&Frame::Ping { ack: false, opaque_data: [0; 8] }, &mut ping).unwrap();
    assert_eq!(conn.feed_frame(&ping), Err(H2Error::ContinuationRequired));

    // Complete with CONTINUATION on stream 1
    let mut f2 = Vec::new();
    encode_frame(&Frame::Continuation { stream_id: 1, end_headers: true, header_block: p2 }, &mut f2).unwrap();
    assert!(matches!(conn.feed_frame(&f2).unwrap().0, H2Event::RequestHeaders { stream_id: 1, end_stream: true, .. }));

    // Unexpected CONTINUATION without open header block
    assert_eq!(conn.feed_frame(&f2), Err(H2Error::UnexpectedContinuation));

    // 2. CONTINUATION flood (> max_continuation_frames = 2) -> ContinuationLimitExceeded
    let mut fh = Vec::new();
    encode_frame(&Frame::Headers { stream_id: 3, end_stream: true, end_headers: false, priority: None, header_block: p1, pad_len: 0 }, &mut fh).unwrap();
    conn.feed_frame(&fh).unwrap();
    let mut fc = Vec::new();
    encode_frame(&Frame::Continuation { stream_id: 3, end_headers: false, header_block: &[] }, &mut fc).unwrap();
    conn.feed_frame(&fc).unwrap(); // 1
    conn.feed_frame(&fc).unwrap(); // 2
    assert_eq!(conn.feed_frame(&fc), Err(H2Error::ContinuationLimitExceeded));

    // 3. CVE-2023-44487 Rapid Reset guard (> max_rst_stream_per_conn = 2) -> RapidResetLimitExceeded
    for (i, sid) in [5u32, 7, 9].into_iter().enumerate() {
        let mut h = Vec::new();
        encode_frame(&Frame::Headers { stream_id: sid, end_stream: false, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut h).unwrap();
        conn.feed_frame(&h).unwrap();
        let mut rst = Vec::new();
        encode_frame(&Frame::RstStream { stream_id: sid, error_code: ErrorCode::Cancel }, &mut rst).unwrap();
        let res = conn.feed_frame(&rst);
        if i < 2 {
            assert!(res.is_ok());
        } else {
            assert_eq!(res, Err(H2Error::RapidResetLimitExceeded));
            assert_eq!(res.unwrap_err().error_code(), ErrorCode::EnhanceYourCalm);
        }
    }

    // 4. Connection WINDOW_UPDATE overflow > 2^31 - 1
    let mut wu = Vec::new();
    encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: MAX_WINDOW_SIZE }, &mut wu).unwrap();
    assert_eq!(conn.feed_frame(&wu), Err(H2Error::WindowOverflow));

    // 5. Stream-ID monotonicity violation (sid <= 9) and even stream ID
    let mut bad_sid = Vec::new();
    encode_frame(&Frame::Headers { stream_id: 7, end_stream: true, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut bad_sid).unwrap();
    assert_eq!(conn.feed_frame(&bad_sid), Err(H2Error::InvalidStreamId));
}

#[test]
fn pseudo_headers_smuggling_and_http1_bridge() {
    let cfg = SecureConfig::new();
    let check_req = |pairs: &[(&[u8], &[u8])]| {
        let mut sc = HeaderBlockScratch::new();
        for &(n, v) in pairs {
            sc.push_raw(n, v).unwrap();
        }
        validate_h2_request(&sc, &cfg)
    };

    // Valid request + HTTP/1.1 wire bridge verified by marbhttp-header
    let mut sc = HeaderBlockScratch::new();
    for (n, v) in [(b":method".as_slice(), b"POST".as_slice()), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/orders"), (b"content-length", b"12"), (b"te", b"trailers")] {
        sc.push_raw(n, v).unwrap();
    }
    let head = validate_h2_request(&sc, &cfg).unwrap();
    assert_eq!(head.framing(), Framing::ContentLength(12));
    let mut http1 = Vec::new();
    let outcome = head.to_verified_http1(&sc, &cfg, &mut http1).unwrap();
    assert_eq!(outcome.content_length, Some(12));
    assert!(http1.starts_with(b"POST /v1/orders HTTP/1.1\r\nhost: api.example.com\r\n"));

    // Pseudo-header after regular header -> InvalidPseudoHeader
    assert_eq!(check_req(&[(b":method", b"GET"), (b"x-a", b"1"), (b":scheme", b"https"), (b":path", b"/")]), Err(H2Error::InvalidPseudoHeader));
    // Duplicate pseudo-header
    assert_eq!(check_req(&[(b":method", b"GET"), (b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")]), Err(H2Error::InvalidPseudoHeader));
    // Uppercase regular header name
    assert_eq!(check_req(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"X-Upper", b"1")]), Err(H2Error::InvalidHeaderName));
    // Forbidden connection-specific headers and non-trailers TE
    for (n, v) in
        [(b"connection".as_slice(), b"keep-alive".as_slice()), (b"keep-alive", b"timeout=5"), (b"proxy-connection", b"keep-alive"), (b"transfer-encoding", b"chunked"), (b"upgrade", b"websocket"), (b"te", b"gzip")]
    {
        assert_eq!(check_req(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (n, v)]), Err(H2Error::ForbiddenHeader));
    }
    // Underscore header rejected by marbhttp-header-secure
    assert_eq!(check_req(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x_bad", b"1")]), Err(H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName)));
    // :authority vs host mismatch
    assert_eq!(check_req(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"host", b"b.com")]), Err(H2Error::HeaderSecurity(SecureError::HostAuthorityMismatch)));
    // CRLF injection in value
    assert_eq!(check_req(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-inj", b"a\r\nb")]), Err(H2Error::InvalidHeaderValue));

    // Response validation & 204 + content-length rejection
    let mut rsc = HeaderBlockScratch::new();
    rsc.push_raw(b":status", b"200").unwrap();
    rsc.push_raw(b"content-length", b"4").unwrap();
    let rhead = validate_h2_response(&rsc, &cfg).unwrap();
    assert_eq!((rhead.status, rhead.content_length), (200, Some(4)));
    let mut r1 = Vec::new();
    rhead.write_http1(&rsc, &mut r1).unwrap();
    assert!(r1.starts_with(b"HTTP/1.1 200 \r\ncontent-length: 4\r\n\r\n"));

    let mut rsc204 = HeaderBlockScratch::new();
    rsc204.push_raw(b":status", b"204").unwrap();
    rsc204.push_raw(b"content-length", b"4").unwrap();
    assert_eq!(validate_h2_response(&rsc204, &cfg), Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody)));
}

#[test]
fn content_length_vs_data_end_stream_mismatch() {
    let mut enc = HpackEncoder::default();
    let blk = encode_req(&mut enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/upload"), (b"content-length", b"5")]);

    // 1. Short DATA with END_STREAM -> ContentLengthMismatch
    let mut conn = H2Connection::new(H2Config::new().with_body_security(SecureBodyConfig::new().with_max_body(1024)));
    let mut w = Vec::new();
    encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut w).unwrap();
    conn.feed_frame(&w).unwrap();
    w.clear();
    encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"hi", pad_len: 0 }, &mut w).unwrap();
    assert_eq!(conn.feed_frame(&w), Err(H2Error::ContentLengthMismatch));

    // 2. Excess DATA (> content-length) -> ContentLengthMismatch
    w.clear();
    encode_frame(&Frame::Headers { stream_id: 3, end_stream: false, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut w).unwrap();
    conn.feed_frame(&w).unwrap();
    w.clear();
    encode_frame(&Frame::Data { stream_id: 3, end_stream: false, data: b"123456", pad_len: 0 }, &mut w).unwrap();
    assert_eq!(conn.feed_frame(&w), Err(H2Error::ContentLengthMismatch));

    // 3. HEADERS with END_STREAM and non-zero content-length -> ContentLengthMismatch
    w.clear();
    encode_frame(&Frame::Headers { stream_id: 5, end_stream: true, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut w).unwrap();
    assert_eq!(conn.feed_frame(&w), Err(H2Error::ContentLengthMismatch));

    // 4. Exact match across two DATA frames + trailers -> Ok
    w.clear();
    encode_frame(&Frame::Headers { stream_id: 7, end_stream: false, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut w).unwrap();
    conn.feed_frame(&w).unwrap();
    w.clear();
    encode_frame(&Frame::Data { stream_id: 7, end_stream: false, data: b"hel", pad_len: 0 }, &mut w).unwrap();
    assert_eq!(conn.feed_frame(&w).unwrap().0, H2Event::Data { stream_id: 7, data: b"hel", end_stream: false });
    w.clear();
    encode_frame(&Frame::Data { stream_id: 7, end_stream: false, data: b"lo", pad_len: 0 }, &mut w).unwrap();
    assert_eq!(conn.feed_frame(&w).unwrap().0, H2Event::Data { stream_id: 7, data: b"lo", end_stream: false });
    let trl_blk = encode_req(&mut enc, &[(b"x-digest", b"sha256=ok")]);
    w.clear();
    encode_frame(&Frame::Headers { stream_id: 7, end_stream: true, end_headers: true, priority: None, header_block: &trl_blk, pad_len: 0 }, &mut w).unwrap();
    assert_eq!(conn.feed_frame(&w).unwrap().0, H2Event::Trailers { stream_id: 7 });
    assert_eq!(conn.stream_state(7), StreamState::HalfClosedRemote);

    // Display formatting coverage
    assert!(!format!("{}", H2Error::ContentLengthMismatch).is_empty());
    assert!(!format!("{}", ErrorCode::EnhanceYourCalm).is_empty());
    assert!(!format!("{}", H2Error::H2cUpgradeDisallowed).is_empty());
    assert!(!format!("{}", H2Error::InvalidH2cUpgrade).is_empty());
    assert!(!format!("{}", H2Error::InvalidHttp2Settings).is_empty());
}

#[test]
fn h2c_prior_knowledge_detection() {
    assert_eq!(detect_cleartext_protocol(CLIENT_PREFACE), CleartextProtocol::Http2PriorKnowledge);
    assert!(is_client_preface_prefix(CLIENT_PREFACE));

    let mut with_frame = CLIENT_PREFACE.to_vec();
    with_frame.extend_from_slice(&[0u8; 9]);
    assert_eq!(detect_cleartext_protocol(&with_frame), CleartextProtocol::Http2PriorKnowledge);
    assert!(is_client_preface_prefix(&with_frame));

    // Partial / incomplete prefixes (including empty)
    assert_eq!(detect_cleartext_protocol(b""), CleartextProtocol::Incomplete);
    assert!(is_client_preface_prefix(b""));
    assert_eq!(detect_cleartext_protocol(b"PRI "), CleartextProtocol::Incomplete);
    assert!(is_client_preface_prefix(b"PRI "));
    assert_eq!(detect_cleartext_protocol(&CLIENT_PREFACE[..23]), CleartextProtocol::Incomplete);
    assert!(is_client_preface_prefix(&CLIENT_PREFACE[..23]));

    // HTTP/1.1 and mismatches
    for sample in [b"GET / HTTP/1.1\r\n".as_slice(), b"POST /api HTTP/1.1\r\n", b"PRI * HTTP/1.1\r\n\r\nSM\r\n\r\n", b"PRX"] {
        assert_eq!(detect_cleartext_protocol(sample), CleartextProtocol::Http1);
        assert!(!is_client_preface_prefix(sample));
    }
}

#[test]
fn h2c_base64url_and_http2_settings_decoding() {
    // Standard RFC 7540 example: SETTINGS_MAX_CONCURRENT_STREAMS=100 (0x0003 0x00000064),
    // SETTINGS_INITIAL_WINDOW_SIZE=65535 (0x0004 0x0000FFFF) => "AAMAAABkAAQAAP__"
    let mut out = Vec::new();
    let n = decode_http2_settings(b"AAMAAABkAAQAAP__", MIN_MAX_FRAME_SIZE, &mut out).unwrap();
    assert_eq!(n, 12);
    let settings: Vec<Setting> = SettingsIter::new(&out).map(|r| r.unwrap()).collect();
    assert_eq!(settings, vec![Setting { id: SettingId::MaxConcurrentStreams, value: 100 }, Setting { id: SettingId::InitialWindowSize, value: 65_535 }]);

    // Empty HTTP2-Settings is valid (0-byte SETTINGS payload)
    out.clear();
    assert_eq!(decode_http2_settings(b"", MIN_MAX_FRAME_SIZE, &mut out), Ok(0));

    // Base64url lengths with remainder 2 and 3 (canonical trailing zero bits)
    out.clear();
    assert_eq!(decode_base64url_no_pad(b"Zg", &mut out), Ok(1));
    assert_eq!(out, b"f");
    out.clear();
    assert_eq!(decode_base64url_no_pad(b"Zm8", &mut out), Ok(2));
    assert_eq!(out, b"fo");
    out.clear();
    assert_eq!(decode_base64url_no_pad(b"Zm9v", &mut out), Ok(3));
    assert_eq!(out, b"foo");

    // Reject padding '=', standard base64 '+'/'/', whitespace, len%4==1, non-zero trailing bits
    for bad in [b"AAMAAABkAAQAAP__==".as_slice(), b"AAMAAABkAAQAAP//", b"AAMAAABkAAQAAP++", b"AAM AAABk", b"A", b"Zh", b"Zm9"] {
        out.clear();
        assert_eq!(decode_base64url_no_pad(bad, &mut out), Err(H2Error::InvalidHttp2Settings));
    }

    // Reject decoded length not a multiple of 6
    out.clear();
    assert_eq!(decode_http2_settings(b"Zm9v", MIN_MAX_FRAME_SIZE, &mut out), Err(H2Error::InvalidHttp2Settings));

    // Reject invalid SETTINGS values inside HTTP2-Settings:
    // SETTINGS_ENABLE_PUSH = 2 (00 02 00 00 00 02 -> "AAIAAAAC")
    out.clear();
    assert_eq!(decode_http2_settings(b"AAIAAAAC", MIN_MAX_FRAME_SIZE, &mut out), Err(H2Error::ProtocolError));
    // SETTINGS_INITIAL_WINDOW_SIZE = 0x80000000 (00 04 80 00 00 00 -> "AASAAAAA")
    out.clear();
    assert_eq!(decode_http2_settings(b"AASAAAAA", MIN_MAX_FRAME_SIZE, &mut out), Err(H2Error::FlowControlError));
    // SETTINGS_MAX_FRAME_SIZE = 16383 (00 05 00 00 3F FF -> "AAUAAA__")
    out.clear();
    assert_eq!(decode_http2_settings(b"AAUAAA__", MIN_MAX_FRAME_SIZE, &mut out), Err(H2Error::ProtocolError));
}

#[test]
fn h2c_http1_upgrade_roundtrip_and_security() {
    let upgrade_req = b"GET /h2c/items?a=1 HTTP/1.1\r\n\
Host: api.example.com\r\n\
Connection: Upgrade, HTTP2-Settings\r\n\
Upgrade: h2c\r\n\
HTTP2-Settings: AAMAAABkAAQAAP__\r\n\
User-Agent: marbhttp-test/1.0\r\n\
TE: trailers\r\n\
\r\n";

    // Fail-closed by default (allow_h2c_upgrade = false)
    assert_eq!(H2Connection::from_h2c_upgrade(upgrade_req, H2Config::new()).unwrap_err(), H2Error::H2cUpgradeDisallowed);

    // Partial HTTP/1.1 upgrade request -> Incomplete
    let allow_cfg = H2Config::new().with_allow_h2c_upgrade(true);
    assert_eq!(H2Connection::from_h2c_upgrade(&upgrade_req[..40], allow_cfg).unwrap_err(), H2Error::Incomplete);

    // Valid round-trip into Stream 1 (HalfClosedRemote) + 101 response + subsequent preface & Stream 3
    let (mut conn, head, consumed) = H2Connection::from_h2c_upgrade(upgrade_req, allow_cfg).unwrap();
    assert_eq!(consumed, upgrade_req.len());
    assert_eq!(conn.stream_state(1), StreamState::HalfClosedRemote);
    assert_eq!(conn.active_stream_count(), 1);
    assert!(!conn.preface_received());
    assert_eq!(head.method(conn.header_scratch()), b"GET");
    assert_eq!(head.scheme(conn.header_scratch()), Some(b"http".as_slice()));
    assert_eq!(head.authority(conn.header_scratch()), Some(b"api.example.com".as_slice()));
    assert_eq!(head.path(conn.header_scratch()), Some(b"/h2c/items?a=1".as_slice()));
    // Hop-by-hop headers (Connection, Upgrade, HTTP2-Settings) must be stripped
    for h in head.regular_headers(conn.header_scratch()) {
        let n = h.name.as_slice(conn.header_scratch().buffer());
        assert!(!matches!(n, b"connection" | b"upgrade" | b"http2-settings"));
    }

    let mut resp = Vec::new();
    write_h2c_upgrade_response(&mut resp);
    assert_eq!(resp, H2C_UPGRADE_RESPONSE);

    // Client then sends HTTP/2 preface + Stream 3 request; Stream 1 DATA must be rejected (HalfClosedRemote)
    let mut enc = HpackEncoder::default();
    let s3_blk = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"api.example.com"), (b":path", b"/next")]);
    let mut h2_wire = CLIENT_PREFACE.to_vec();
    encode_frame(&Frame::Headers { stream_id: 3, end_stream: true, end_headers: true, priority: None, header_block: &s3_blk, pad_len: 0 }, &mut h2_wire).unwrap();

    let pos = conn.feed_preface(&h2_wire).unwrap();
    assert!(conn.preface_received());
    let (ev, _) = conn.feed_frame(&h2_wire[pos..]).unwrap();
    assert!(matches!(ev, H2Event::RequestHeaders { stream_id: 3, end_stream: true, .. }));

    // Reusing Stream 1 for DATA or HEADERS is rejected
    let mut bad_s1 = Vec::new();
    encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"x", pad_len: 0 }, &mut bad_s1).unwrap();
    assert_eq!(conn.feed_frame(&bad_s1), Err(H2Error::StreamClosed));
    conn.close_local(1);
    assert_eq!(conn.stream_state(1), StreamState::Closed);

    // Case-insensitive `Upgrade: H2C` and separate Connection lines succeed
    let ci_req = b"GET /ci HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade\r\nConnection: HTTP2-Settings\r\nUpgrade: H2C\r\nHTTP2-Settings: \r\n\r\n";
    assert!(parse_h2c_upgrade(ci_req, &allow_cfg).is_ok());

    // Security rejections:
    // 1. Upgrade: h2 (TLS-only token over cleartext)
    let upg_h2 = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n";
    assert_eq!(parse_h2c_upgrade(upg_h2, &allow_cfg).unwrap_err(), H2Error::InvalidH2cUpgrade);

    // 2. Missing Upgrade token in Connection
    let no_conn_upg = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n";
    assert_eq!(parse_h2c_upgrade(no_conn_upg, &allow_cfg).unwrap_err(), H2Error::InvalidH2cUpgrade);

    // 3. Missing HTTP2-Settings token in Connection
    let no_conn_h2s = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n";
    assert_eq!(parse_h2c_upgrade(no_conn_h2s, &allow_cfg).unwrap_err(), H2Error::InvalidH2cUpgrade);

    // 4. Missing HTTP2-Settings header
    let no_h2s = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\r\n";
    assert_eq!(parse_h2c_upgrade(no_h2s, &allow_cfg).unwrap_err(), H2Error::InvalidHttp2Settings);

    // 5. Duplicate HTTP2-Settings headers
    let dup_h2s = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n";
    assert_eq!(parse_h2c_upgrade(dup_h2s, &allow_cfg).unwrap_err(), H2Error::InvalidHttp2Settings);

    // 6. Smuggling guards: non-zero Content-Length, Transfer-Encoding: chunked, Connection: close, CONNECT
    let with_body = b"POST / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\nContent-Length: 5\r\n\r\n";
    assert_eq!(parse_h2c_upgrade(with_body, &allow_cfg).unwrap_err(), H2Error::InvalidH2cUpgrade);

    let with_chunked = b"POST / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert_eq!(parse_h2c_upgrade(with_chunked, &allow_cfg).unwrap_err(), H2Error::InvalidH2cUpgrade);

    let with_close = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: close, Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n";
    assert_eq!(parse_h2c_upgrade(with_close, &allow_cfg).unwrap_err(), H2Error::InvalidH2cUpgrade);

    let with_connect = b"CONNECT ex.com:80 HTTP/1.1\r\nHost: ex.com:80\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n";
    assert_eq!(parse_h2c_upgrade(with_connect, &allow_cfg).unwrap_err(), H2Error::InvalidH2cUpgrade);
}
