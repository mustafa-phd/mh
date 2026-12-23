use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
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
    assert_eq!(rhead.framing(RequestMethod::Other), Framing::ContentLength(4));
    assert_eq!(rhead.framing(RequestMethod::Head), Framing::NoBody);
    assert_eq!(rhead.framing(RequestMethod::Connect), Framing::NoBody);
    let mut r1 = Vec::new();
    rhead.write_http1(&rsc, &mut r1).unwrap();
    assert!(r1.starts_with(b"HTTP/1.1 200 \r\ncontent-length: 4\r\n\r\n"));

    let mut rsc304 = HeaderBlockScratch::new();
    rsc304.push_raw(b":status", b"304").unwrap();
    rsc304.push_raw(b"content-length", b"4").unwrap();
    assert_eq!(validate_h2_response(&rsc304, &cfg).unwrap().framing(RequestMethod::Other), Framing::NoBody);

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
    let mut conn = H2Connection::new(H2Config::new().with_max_body(1024));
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

    // 5. max_body enforcement (with and without content-length)
    let mut small = H2Connection::new(H2Config::new().with_max_body(4));
    let mut small_enc = HpackEncoder::default();
    let cl5 = encode_req(&mut small_enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/upload"), (b"content-length", b"5")]);
    w.clear();
    encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &cl5, pad_len: 0 }, &mut w).unwrap();
    assert_eq!(small.feed_frame(&w), Err(H2Error::BodyTooLarge));
    let no_cl = encode_req(&mut small_enc, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/upload")]);
    w.clear();
    encode_frame(&Frame::Headers { stream_id: 3, end_stream: false, end_headers: true, priority: None, header_block: &no_cl, pad_len: 0 }, &mut w).unwrap();
    small.feed_frame(&w).unwrap();
    w.clear();
    encode_frame(&Frame::Data { stream_id: 3, end_stream: true, data: b"12345", pad_len: 0 }, &mut w).unwrap();
    assert_eq!(small.feed_frame(&w), Err(H2Error::BodyTooLarge));

    // Display formatting coverage
    assert!(!format!("{}", H2Error::ContentLengthMismatch).is_empty());
    assert!(!format!("{}", H2Error::BodyTooLarge).is_empty());
    assert!(!format!("{}", ErrorCode::EnhanceYourCalm).is_empty());
    assert!(!format!("{}", H2Error::H2cUpgradeDisabled).is_empty());
    assert!(!format!("{}", H2Error::InvalidH2cUpgrade).is_empty());
}

fn b64url_encode_no_pad(input: &[u8]) -> Vec<u8> {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Vec::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(ALPHA[((n >> 18) & 0x3F) as usize]);
        out.push(ALPHA[((n >> 12) & 0x3F) as usize]);
        out.push(ALPHA[((n >> 6) & 0x3F) as usize]);
        out.push(ALPHA[(n & 0x3F) as usize]);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let n = (input[i] as u32) << 16;
            out.push(ALPHA[((n >> 18) & 0x3F) as usize]);
            out.push(ALPHA[((n >> 12) & 0x3F) as usize]);
        }
        2 => {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
            out.push(ALPHA[((n >> 18) & 0x3F) as usize]);
            out.push(ALPHA[((n >> 12) & 0x3F) as usize]);
            out.push(ALPHA[((n >> 6) & 0x3F) as usize]);
        }
        _ => {}
    }
    out
}

#[test]
fn h2c_detect_cleartext_protocol_cases() {
    // Full 24-byte preface (exact and with trailing frame bytes)
    assert_eq!(detect_cleartext_protocol(CLIENT_PREFACE), CleartextProtocol::H2cPriorKnowledge);
    let mut with_tail = CLIENT_PREFACE.to_vec();
    with_tail.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    assert_eq!(detect_cleartext_protocol(&with_tail), CleartextProtocol::H2cPriorKnowledge);

    // Empty and every partial prefix of CLIENT_PREFACE -> Incomplete
    assert_eq!(detect_cleartext_protocol(b""), CleartextProtocol::Incomplete);
    for len in 1..CLIENT_PREFACE.len() {
        assert_eq!(detect_cleartext_protocol(&CLIENT_PREFACE[..len]), CleartextProtocol::Incomplete);
    }

    // HTTP/1.1 requests -> Http1
    assert_eq!(detect_cleartext_protocol(b"GET / HTTP/1.1\r\nHost: ex.com\r\n\r\n"), CleartextProtocol::Http1);
    assert_eq!(detect_cleartext_protocol(b"POST /api HTTP/1.1\r\n"), CleartextProtocol::Http1);
    assert_eq!(detect_cleartext_protocol(b"PROPFIND /dav HTTP/1.1\r\n"), CleartextProtocol::Http1);
    assert_eq!(detect_cleartext_protocol(b"GET"), CleartextProtocol::Http1);

    // Invalid PRI prefixes and binary/TLS garbage -> Invalid
    assert_eq!(detect_cleartext_protocol(b"PRI * HTTP/1.1\r\nHost: ex.com\r\n\r\n"), CleartextProtocol::Invalid);
    assert_eq!(detect_cleartext_protocol(b"PRI / HTTP/1.1\r\n"), CleartextProtocol::Invalid);
    assert_eq!(detect_cleartext_protocol(b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n"), CleartextProtocol::Invalid);
    assert_eq!(detect_cleartext_protocol(b"PRI\x00"), CleartextProtocol::Invalid);
    assert_eq!(detect_cleartext_protocol(b"\x16\x03\x01\x00\xa5"), CleartextProtocol::Invalid);
    assert_eq!(detect_cleartext_protocol(b" GET / HTTP/1.1\r\n"), CleartextProtocol::Invalid);
}

#[test]
fn h2c_base64url_and_http2_settings_decoding() {
    let mut out = Vec::new();

    // Empty HTTP2-Settings is valid (0 bytes is a multiple of 6)
    decode_http2_settings(b"", MIN_MAX_FRAME_SIZE, &mut out).unwrap();
    assert!(out.is_empty());

    // Valid settings with '-' and '_' base64url chars (e.g. 0xFB, 0xFF)
    let raw_settings: [u8; 12] = [0x00, 0x03, 0x00, 0x00, 0x00, 0x64, 0x00, 0x04, 0x00, 0x02, 0xFB, 0xFF];
    let encoded = b64url_encode_no_pad(&raw_settings);
    assert!(encoded.contains(&b'-') || encoded.contains(&b'_'));
    decode_http2_settings(&encoded, MIN_MAX_FRAME_SIZE, &mut out).unwrap();
    assert_eq!(out, raw_settings);

    // Reject '=' padding
    assert_eq!(decode_base64url_no_pad(b"AAMAAA==", &mut out), Err(H2Error::InvalidH2cUpgrade));
    assert_eq!(decode_http2_settings(b"AAMAAA==", MIN_MAX_FRAME_SIZE, &mut out), Err(H2Error::InvalidH2cUpgrade));

    // Reject standard base64 '+' and '/' and whitespace
    assert_eq!(decode_base64url_no_pad(b"AA+A", &mut out), Err(H2Error::InvalidH2cUpgrade));
    assert_eq!(decode_base64url_no_pad(b"AA/A", &mut out), Err(H2Error::InvalidH2cUpgrade));
    assert_eq!(decode_base64url_no_pad(b"AA A", &mut out), Err(H2Error::InvalidH2cUpgrade));

    // Reject invalid length (len % 4 == 1) and non-zero trailing bits
    assert_eq!(decode_base64url_no_pad(b"A", &mut out), Err(H2Error::InvalidH2cUpgrade));
    assert_eq!(decode_base64url_no_pad(b"AB", &mut out), Err(H2Error::InvalidH2cUpgrade));
    assert_eq!(decode_base64url_no_pad(b"AAB", &mut out), Err(H2Error::InvalidH2cUpgrade));

    // Reject non-multiple-of-6 payload
    assert_eq!(decode_http2_settings(b"AAAA", MIN_MAX_FRAME_SIZE, &mut out), Err(H2Error::FrameSizeError));

    // Reject invalid setting values via SettingsIter validation
    let bad_push = b64url_encode_no_pad(&[0x00, 0x02, 0x00, 0x00, 0x00, 0x02]);
    assert_eq!(decode_http2_settings(&bad_push, MIN_MAX_FRAME_SIZE, &mut out), Err(H2Error::ProtocolError));
    let bad_win = b64url_encode_no_pad(&[0x00, 0x04, 0x80, 0x00, 0x00, 0x00]);
    assert_eq!(decode_http2_settings(&bad_win, MIN_MAX_FRAME_SIZE, &mut out), Err(H2Error::FlowControlError));
    let bad_mfs = b64url_encode_no_pad(&[0x00, 0x05, 0x00, 0x00, 0x10, 0x00]);
    assert_eq!(decode_http2_settings(&bad_mfs, MIN_MAX_FRAME_SIZE, &mut out), Err(H2Error::ProtocolError));
}

#[test]
fn h2c_upgrade_round_trip_and_security_hardening() {
    assert_eq!(H2C_UPGRADE_RESPONSE, b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n");

    // 1. Valid h2c HTTP/1.1 upgrade -> Stream 1 HalfClosedRemote + peer Settings applied + Stream 3 handling
    // AAMAAABkAAQAAgAA => MAX_CONCURRENT_STREAMS=100, INITIAL_WINDOW_SIZE=131072
    let upgrade_req = b"GET /v1/items?a=1 HTTP/1.1\r\n\
        Host: api.example.com\r\n\
        Connection: Upgrade, HTTP2-Settings\r\n\
        Upgrade: h2c\r\n\
        HTTP2-Settings: AAMAAABkAAQAAgAA\r\n\
        X-Trace-Id: abc123\r\n\
        \r\n";

    let (mut conn, head, consumed) = H2Connection::from_h2c_upgrade(H2Config::new(), upgrade_req).unwrap();
    assert_eq!(consumed, upgrade_req.len());
    assert_eq!(conn.last_remote_stream_id(), 1);
    assert_eq!(conn.stream_state(1), StreamState::HalfClosedRemote);
    assert_eq!(conn.active_stream_count(), 1);
    assert_eq!(conn.remote_initial_window_size(), 131_072);
    assert!(!conn.preface_received());
    assert_eq!(head.method(conn.header_scratch()), b"GET");
    assert_eq!(head.scheme(conn.header_scratch()), Some(b"http".as_slice()));
    assert_eq!(head.authority(conn.header_scratch()), Some(b"api.example.com".as_slice()));
    assert_eq!(head.path(conn.header_scratch()), Some(b"/v1/items?a=1".as_slice()));
    let regular: Vec<(&[u8], &[u8])> = head.regular_headers(conn.header_scratch()).iter().map(|h| (h.name.as_slice(conn.header_scratch().buffer()), h.value.as_slice(conn.header_scratch().buffer()))).collect();
    assert_eq!(regular, vec![(b"x-trace-id".as_slice(), b"abc123".as_slice())]);

    // Stream 1 is HalfClosedRemote: further client DATA on Stream 1 is rejected
    let mut bad_data = Vec::new();
    encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"x", pad_len: 0 }, &mut bad_data).unwrap();
    assert_eq!(conn.feed_frame(&bad_data), Err(H2Error::StreamClosed));

    // Server closes Stream 1 after sending response -> Closed
    conn.close_local(1);
    assert_eq!(conn.stream_state(1), StreamState::Closed);
    assert_eq!(conn.active_stream_count(), 0);

    // Client sends 24-byte preface + Stream 3 HEADERS + DATA
    let mut enc = HpackEncoder::default();
    let s3_blk = encode_req(&mut enc, &[(b":method", b"POST"), (b":scheme", b"http"), (b":authority", b"api.example.com"), (b":path", b"/v1/next"), (b"content-length", b"2")]);
    let mut wire = Vec::new();
    wire.extend_from_slice(CLIENT_PREFACE);
    encode_frame(&Frame::Headers { stream_id: 3, end_stream: false, end_headers: true, priority: None, header_block: &s3_blk, pad_len: 0 }, &mut wire).unwrap();
    encode_frame(&Frame::Data { stream_id: 3, end_stream: true, data: b"ok", pad_len: 0 }, &mut wire).unwrap();

    let mut pos = conn.feed_preface(&wire).unwrap();
    assert!(conn.preface_received());
    let (ev1, n1) = conn.feed_frame(&wire[pos..]).unwrap();
    pos += n1;
    assert!(matches!(ev1, H2Event::RequestHeaders { stream_id: 3, end_stream: false, .. }));
    let (ev2, _) = conn.feed_frame(&wire[pos..]).unwrap();
    assert_eq!(ev2, H2Event::Data { stream_id: 3, data: b"ok", end_stream: true });
    assert_eq!(conn.stream_state(3), StreamState::HalfClosedRemote);

    // 2. Pre-parsed marbhttp_header::span::Request entry point
    let mut parsed_req = marbhttp_header::span::Request::default();
    marbhttp_header::span::parse_request(upgrade_req, &mut parsed_req).unwrap();
    let (conn2, head2) = H2Connection::from_h2c_upgrade_request(H2Config::new(), upgrade_req, &parsed_req).unwrap();
    assert_eq!(conn2.remote_initial_window_size(), 131_072);
    assert_eq!(head2.path(conn2.header_scratch()), Some(b"/v1/items?a=1".as_slice()));

    // 3. allow_h2c_upgrade = false
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new().with_allow_h2c_upgrade(false), upgrade_req).unwrap_err(), H2Error::H2cUpgradeDisabled);

    // 4. Reject Upgrade: h2 over cleartext (alone and alongside h2c)
    let upg_h2 = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), upg_h2).unwrap_err(), H2Error::InvalidH2cUpgrade);
    let upg_h2_mixed = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2, h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), upg_h2_mixed).unwrap_err(), H2Error::InvalidH2cUpgrade);

    // 5. Reject duplicate HTTP2-Settings and missing HTTP2-Settings
    let dup_settings = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), dup_settings).unwrap_err(), H2Error::InvalidH2cUpgrade);
    let no_settings = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\r\n";
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), no_settings).unwrap_err(), H2Error::InvalidH2cUpgrade);

    // 6. Reject missing Connection tokens (missing HTTP2-Settings or missing Upgrade)
    let missing_conn_settings = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), missing_conn_settings).unwrap_err(), H2Error::InvalidH2cUpgrade);
    let missing_conn_upgrade = b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), missing_conn_upgrade).unwrap_err(), H2Error::InvalidH2cUpgrade);

    // 7. Reject smuggling-prone requests: conflicting CL+TE, CONNECT method, HTTP/1.0, incomplete
    let cl_te = b"POST / HTTP/1.1\r\nHost: ex.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), cl_te).unwrap_err(), H2Error::HeaderSecurity(SecureError::ContentLengthAndTransferEncoding));

    let connect_req = b"CONNECT ex.com:443 HTTP/1.1\r\nHost: ex.com:443\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), connect_req).unwrap_err(), H2Error::InvalidH2cUpgrade);

    let http10_req = b"GET / HTTP/1.0\r\nHost: ex.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), http10_req).unwrap_err(), H2Error::InvalidH2cUpgrade);

    assert_eq!(H2Connection::from_h2c_upgrade(H2Config::new(), &upgrade_req[..20]).unwrap_err(), H2Error::Incomplete);
}

#[test]
fn huffman_edge_cases_slow_codes_padding_and_limits() {
    // Long string mixing 5..=8-bit, 10..=12-bit, and 13..=30-bit codes across >64B staging flushes
    let mut mixed = Vec::new();
    for _ in 0..4 {
        mixed.extend_from_slice(b"api.example.com/v1/users?q=a+b!~|\\\x00\x0a\x0d\x7f\x80\xff");
    }
    let mut enc = Vec::new();
    huffman_encode(&mixed, &mut enc);
    assert_eq!(enc.len(), huffman_encoded_len(&mixed));

    let mut dec = Vec::new();
    huffman_decode(&enc, &mut dec, mixed.len()).unwrap();
    assert_eq!(dec, mixed);

    // Tight max_out_len rejection (1 byte short) must leave `out` untouched
    let mut tight = b"prefix:".to_vec();
    let tight_limit = tight.len() + mixed.len() - 1;
    assert_eq!(huffman_decode(&enc, &mut tight, tight_limit), Err(H2Error::HeaderListTooLarge));
    assert_eq!(tight, b"prefix:");

    // Valid 1..=7-bit 1-padding: '0' (00000) + 3 ones = 0x07 -> "0"
    dec.clear();
    huffman_decode(&[0x07], &mut dec, 8).unwrap();
    assert_eq!(dec, b"0");

    // Truncated 13-bit code (12 bits of 0x1ff8) -> InvalidHuffman
    dec.clear();
    assert_eq!(huffman_decode(&[0xFF, 0xC0], &mut dec, 16), Err(H2Error::InvalidHuffman));

    // Embedded EOS after '0' (5 bits '00000' + 30 ones + 5 ones) -> InvalidHuffman
    dec.clear();
    assert_eq!(huffman_decode(&[0x07, 0xFF, 0xFF, 0xFF, 0xFF], &mut dec, 16), Err(H2Error::InvalidHuffman));
}

#[test]
fn dynamic_table_compaction_and_multi_stream_spillover() {
    // Exercise DynamicTable FIFO eviction + arena compaction across many insertions
    let mut dt = DynamicTable::new(256);
    for i in 0u32..80 {
        let name = format!("x-hdr-{i:03}");
        let val = format!("value-{i:04}-payload");
        dt.insert(name.as_bytes(), val.as_bytes());
        assert!(dt.size() <= 256);
        assert_eq!(dt.get(0), Some((name.as_bytes(), val.as_bytes())));
    }
    // Verify all surviving entries remain intact after compaction
    let mut expected_size = 0;
    for idx in 0..dt.len() {
        let (n, v) = dt.get(idx).unwrap();
        let i = 79 - idx as u32;
        assert_eq!(n, format!("x-hdr-{i:03}").as_bytes());
        assert_eq!(v, format!("value-{i:04}-payload").as_bytes());
        expected_size += n.len() + v.len() + HPACK_ENTRY_OVERHEAD;
    }
    assert_eq!(dt.size(), expected_size);

    // Exercise H2Connection primary_stream + BTreeMap spillover + SETTINGS window delta
    let mut enc = HpackEncoder::default();
    let blk = encode_req(&mut enc, &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/a/b/c/d/e/f/g")]);
    let mut conn = H2Connection::new(H2Config::new());
    let mut wire = Vec::new();
    for sid in [1u32, 3, 5] {
        wire.clear();
        encode_frame(&Frame::Headers { stream_id: sid, end_stream: false, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut wire).unwrap();
        assert!(matches!(conn.feed_frame(&wire).unwrap().0, H2Event::RequestHeaders { stream_id, .. } if stream_id == sid));
    }
    assert_eq!(conn.active_stream_count(), 3);

    // Apply SETTINGS InitialWindowSize across both primary and spillover streams
    wire.clear();
    encode_settings(&[Setting { id: SettingId::InitialWindowSize, value: 32_768 }], &mut wire).unwrap();
    conn.feed_frame(&wire).unwrap();
    assert_eq!(conn.remote_initial_window_size(), 32_768);

    // Close primary stream (1) and spillover stream (3); stream 5 remains open
    conn.close_local(1);
    wire.clear();
    encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"", pad_len: 0 }, &mut wire).unwrap();
    conn.feed_frame(&wire).unwrap();
    assert_eq!(conn.stream_state(1), StreamState::Closed);
    assert_eq!(conn.active_stream_count(), 2);

    wire.clear();
    encode_frame(&Frame::RstStream { stream_id: 3, error_code: ErrorCode::Cancel }, &mut wire).unwrap();
    conn.feed_frame(&wire).unwrap();
    assert_eq!(conn.stream_state(3), StreamState::Closed);
    assert_eq!(conn.stream_state(5), StreamState::Open);
    assert_eq!(conn.active_stream_count(), 1);
}

#[test]
fn swar_header_name_and_path_boundary_validation() {
    let cfg = SecureConfig::new();
    let check = |pairs: &[(&[u8], &[u8])]| {
        let mut sc = HeaderBlockScratch::new();
        for &(n, v) in pairs {
            sc.push_raw(n, v).unwrap();
        }
        validate_h2_request(&sc, &cfg)
    };

    // >= 8B header names with '-', digits, and boundary invalid chars (',', 'A', 'Z', '_', 0x80)
    assert!(check(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/valid/path!~09"), (b"x-custom-hdr-123", b"ok")]).is_ok());
    assert_eq!(check(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-bad,header-name", b"ok")]), Err(H2Error::InvalidHeaderName));
    assert_eq!(check(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-bad-Header-name", b"ok")]), Err(H2Error::InvalidHeaderName));
    assert_eq!(check(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-bad_header-name", b"ok")]), Err(H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName)));
    assert_eq!(check(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-bad-\x80-name", b"ok")]), Err(H2Error::InvalidHeaderName));

    // >= 8B paths with boundary bytes (0x20 SP, 0x7F DEL, 0x80 high-bit)
    assert_eq!(check(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/1234567 90")]), Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)));
    assert_eq!(check(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/1234567\x7f90")]), Err(H2Error::InvalidHeaderValue));
    assert_eq!(check(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/1234567\x8090")]), Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)));
}
