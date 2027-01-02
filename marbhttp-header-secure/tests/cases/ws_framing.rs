use crate::common::{assert_enc_err, enc_stack};
use marbhttp_header_secure::{
    websocket::{
        apply_mask, apply_mask_offset, encode_close_payload, is_valid_close_code, parse_close_payload, strip_deflate_trailer, ClientMaxWindowBits, FrameHeader, FrameHeaderStatus, Opcode, PerMessageDeflateConfig,
        PerMessageDeflateError, PerMessageDeflateOffer, PerMessageDeflatePolicy, SecWebSocketExtensions, Utf8Validator, WsBackpressureConfig, WsBackpressureState, WsDeflateCompressor, WsDeflateDecompressor,
        WsFrameConfig, WsFrameDecoder, WsFrameError, WsKeepalive, WsKeepaliveAction, WsKeepaliveConfig, WsKeepaliveDeadline, WsKeepaliveTimerKind, WsMessageCompressor, WsMessageDecompressor, WsOutboundBackpressure,
        WsRole, DEFLATE_TRAILER, MAX_CONTROL_PAYLOAD, MAX_WINDOW_BITS, MIN_WINDOW_BITS, PERMESSAGE_DEFLATE,
    },
    ByteSink, SliceSink,
};

fn ref_mask(mask: [u8; 4], data: &mut [u8], offset: usize) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= mask[(offset + i) & 3];
    }
}

#[test]
fn opcode_classification_and_reserved_rejection() {
    let valid = [
        (0x0, Opcode::Continuation, false, true),
        (0x1, Opcode::Text, false, true),
        (0x2, Opcode::Binary, false, true),
        (0x8, Opcode::Close, true, false),
        (0x9, Opcode::Ping, true, false),
        (0xA, Opcode::Pong, true, false),
    ];
    for (raw, expected, ctrl, data) in valid {
        let op = Opcode::from_u8(raw).unwrap();
        assert_eq!(op, expected);
        assert_eq!(op.as_u8(), raw);
        assert_eq!(op.is_control(), ctrl);
        assert_eq!(op.is_data(), data);
    }
    for reserved in [0x3u8, 0x4, 0x5, 0x6, 0x7, 0xB, 0xC, 0xD, 0xE, 0xF] {
        assert_eq!(Opcode::from_u8(reserved), Err(WsFrameError::InvalidOpcode));
    }
}

#[test]
fn frame_header_encode_decode_roundtrip_and_incremental() {
    let cases = [
        FrameHeader::new(true, Opcode::Text, 0),
        FrameHeader::new(true, Opcode::Text, 125).with_mask(Some([0x12, 0x34, 0x56, 0x78])),
        FrameHeader::new(false, Opcode::Binary, 126),
        FrameHeader::new(true, Opcode::Binary, 65_535).with_mask(Some([0xAA, 0xBB, 0xCC, 0xDD])),
        FrameHeader::new(true, Opcode::Binary, 65_536),
        FrameHeader::new(true, Opcode::Binary, (1u64 << 63) - 1).with_mask(Some([1, 2, 3, 4])),
        FrameHeader::new(true, Opcode::Ping, MAX_CONTROL_PAYLOAD as u64),
        FrameHeader::new(false, Opcode::Text, 10).with_rsv1(true),
    ];
    for hdr in cases {
        let mut buf = [0u8; 16];
        let mut sink = SliceSink::new(&mut buf);
        let written = hdr.encode(&mut sink).unwrap();
        assert_eq!(written, hdr.encoded_len());
        let wire = sink.into_written();
        for split in 0..written {
            let st = FrameHeader::decode(&wire[..split], true).unwrap();
            assert!(matches!(st, FrameHeaderStatus::Partial(n) if n >= 1));
        }
        assert_eq!(FrameHeader::decode(wire, true), Ok(FrameHeaderStatus::Complete(hdr, written)));
    }
    let mut tiny = [0u8; 1];
    let mut sink = SliceSink::new(&mut tiny);
    assert_eq!(FrameHeader::new(true, Opcode::Text, 5).encode(&mut sink), Err(WsFrameError::BufferTooSmall));
}

#[test]
fn frame_header_rejects_non_minimal_and_protocol_violations() {
    // Non-minimal 16-bit length (125 encoded in 2 bytes)
    assert_eq!(FrameHeader::decode(&[0x82, 126, 0, 125], false), Err(WsFrameError::NonMinimalLength));
    // Non-minimal 64-bit length (65535 encoded in 8 bytes)
    assert_eq!(FrameHeader::decode(&[0x82, 127, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF], false), Err(WsFrameError::NonMinimalLength));
    // 64-bit length MSB set
    assert_eq!(FrameHeader::decode(&[0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 0], false), Err(WsFrameError::PayloadLengthOverflow));
    // Control frame fragmented (FIN=0)
    assert_eq!(FrameHeader::decode(&[0x09, 0x00], false), Err(WsFrameError::FragmentedControlFrame));
    // Control frame > 125 bytes
    assert_eq!(FrameHeader::decode(&[0x89, 126, 0, 126], false), Err(WsFrameError::ControlFrameTooLarge));
    // RSV bits
    assert_eq!(FrameHeader::decode(&[0xC1, 0x00], false), Err(WsFrameError::InvalidRsvBits));
    assert_eq!(FrameHeader::decode(&[0xA1, 0x00], true), Err(WsFrameError::InvalidRsvBits));
    assert_eq!(FrameHeader::decode(&[0x91, 0x00], true), Err(WsFrameError::InvalidRsvBits));
    // RSV1 forbidden on control and continuation frames even when allow_rsv1=true
    assert_eq!(FrameHeader::decode(&[0xC8, 0x00], true), Err(WsFrameError::InvalidRsvBits));
    assert_eq!(FrameHeader::decode(&[0xC0, 0x00], true), Err(WsFrameError::InvalidRsvBits));
    // Encode rejects invalid headers too
    let mut buf = [0u8; 16];
    assert_eq!(FrameHeader::new(false, Opcode::Ping, 0).encode(&mut SliceSink::new(&mut buf)), Err(WsFrameError::FragmentedControlFrame));
    assert_eq!(FrameHeader::new(true, Opcode::Ping, 126).encode(&mut SliceSink::new(&mut buf)), Err(WsFrameError::ControlFrameTooLarge));
    assert_eq!(FrameHeader::new(true, Opcode::Binary, 1u64 << 63).encode(&mut SliceSink::new(&mut buf)), Err(WsFrameError::PayloadLengthOverflow));
}

#[test]
fn swar_apply_mask_exact_parity_all_lengths_and_alignments() {
    let mask = [0x37, 0xFA, 0x21, 0x3D];
    let mut backing = [0u8; 200];
    let mut expected = [0u8; 200];
    for align in 0..8 {
        for len in 0..=129 {
            for (i, b) in backing[align..align + len].iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(31).wrapping_add(7);
            }
            expected[align..align + len].copy_from_slice(&backing[align..align + len]);
            ref_mask(mask, &mut expected[align..align + len], 0);
            apply_mask(mask, &mut backing[align..align + len]);
            assert_eq!(&backing[align..align + len], &expected[align..align + len], "mismatch at align={align}, len={len}");
            // Applying twice restores original
            apply_mask(mask, &mut backing[align..align + len]);
            for (i, &b) in backing[align..align + len].iter().enumerate() {
                assert_eq!(b, (i as u8).wrapping_mul(31).wrapping_add(7));
            }
        }
    }
    // Streaming apply_mask_offset across arbitrary chunk splits
    let mut stream = [0u8; 73];
    for (i, b) in stream.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(13);
    }
    let mut oneshot = stream;
    apply_mask(mask, &mut oneshot);
    let splits = [1usize, 2, 3, 5, 7, 8, 9, 13, 17, 8];
    let mut off = 0usize;
    for s in splits {
        apply_mask_offset(mask, off, &mut stream[off..off + s]);
        off += s;
    }
    assert_eq!(off, stream.len());
    assert_eq!(stream, oneshot);
}

#[test]
fn incremental_utf8_validator_handles_splits_and_rejects_invalid() {
    let sample = "Hello, café € 🚀!".as_bytes();
    // Feed 1 byte at a time
    let mut v = Utf8Validator::new();
    for &b in sample {
        v.push(&[b]).unwrap();
    }
    assert!(v.is_complete());
    v.finish().unwrap();

    // Feed 2 bytes at a time
    v.reset();
    for chunk in sample.chunks(2) {
        v.push(chunk).unwrap();
    }
    v.finish().unwrap();

    // Truncated 4-byte emoji fails on finish
    v.reset();
    v.push(&[0xF0, 0x9F, 0x9A]).unwrap();
    assert!(!v.is_complete());
    assert_eq!(v.finish(), Err(WsFrameError::InvalidUtf8));

    // Invalid continuation byte fails immediately on push
    v.reset();
    v.push(&[0xE2, 0x82]).unwrap();
    assert_eq!(v.push(&[0x20]), Err(WsFrameError::InvalidUtf8));

    // Overlong & surrogate rejections
    for bad in [&[0xC0u8, 0xAF][..], &[0xED, 0xA0, 0x80][..], &[0xF4, 0x90, 0x80, 0x80][..], &[0x80][..]] {
        v.reset();
        assert_eq!(v.push(bad), Err(WsFrameError::InvalidUtf8));
    }
}

#[test]
fn close_code_and_payload_validation() {
    assert_eq!(parse_close_payload(b""), Ok(None));
    assert_eq!(parse_close_payload(&[0x03]), Err(WsFrameError::InvalidClosePayload));
    assert_eq!(parse_close_payload(&[0x03, 0xE8, b'b', b'y', b'e']), Ok(Some((1000, "bye"))));
    assert_eq!(parse_close_payload(&[0x03, 0xE8, 0xFF]), Err(WsFrameError::InvalidUtf8));
    for valid in [1000u16, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014, 3000, 4999] {
        assert!(is_valid_close_code(valid));
    }
    for invalid in [0u16, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000] {
        assert!(!is_valid_close_code(invalid));
        assert_eq!(parse_close_payload(&invalid.to_be_bytes()), Err(WsFrameError::InvalidClosePayload));
    }
}

#[test]
fn decoder_fragmentation_interleaved_controls_rsv1_and_role_masking() {
    let mask = [0x11, 0x22, 0x33, 0x44];
    let mut dec = WsFrameDecoder::new(WsFrameConfig::new(WsRole::Server).with_allow_rsv1(true).with_max_frame_payload(1024).with_max_message_payload(2048));

    // Server rejects unmasked client frame
    let mut raw = [0u8; 16];
    let n = FrameHeader::new(true, Opcode::Text, 2).encode(&mut SliceSink::new(&mut raw)).unwrap();
    assert_eq!(dec.decode_header(&raw[..n]), Err(WsFrameError::UnmaskedClientFrame));

    // Client rejects masked server frame
    let mut cdec = WsFrameDecoder::new(WsFrameConfig::new(WsRole::Client));
    let n = FrameHeader::new(true, Opcode::Text, 2).with_mask(Some(mask)).encode(&mut SliceSink::new(&mut raw)).unwrap();
    assert_eq!(cdec.decode_header(&raw[..n]), Err(WsFrameError::MaskedServerFrame));

    // Fragmented Text message with 4-byte emoji split across fragments + interleaved Ping & Close
    let f1 = FrameHeader::new(false, Opcode::Text, 2).with_mask(Some(mask));
    let n = f1.encode(&mut SliceSink::new(&mut raw)).unwrap();
    let FrameHeaderStatus::Complete(h1, _) = dec.decode_header(&raw[..n]).unwrap() else { panic!("expected complete") };
    assert!(dec.is_fragmented());
    dec.validate_payload_chunk(&h1, &[0xF0, 0x9F], true).unwrap();

    // Interleaved Ping
    let ping = FrameHeader::new(true, Opcode::Ping, 4).with_mask(Some(mask));
    let n = ping.encode(&mut SliceSink::new(&mut raw)).unwrap();
    let FrameHeaderStatus::Complete(hp, _) = dec.decode_header(&raw[..n]).unwrap() else { panic!("expected complete") };
    dec.validate_payload_chunk(&hp, b"ping", true).unwrap();
    assert!(dec.is_fragmented());

    // Interleaved Close frame must NOT clobber active Text UTF-8 state
    let close = FrameHeader::new(true, Opcode::Close, 4).with_mask(Some(mask));
    let n = close.encode(&mut SliceSink::new(&mut raw)).unwrap();
    let FrameHeaderStatus::Complete(hc, _) = dec.decode_header(&raw[..n]).unwrap() else { panic!("expected complete") };
    dec.validate_payload_chunk(&hc, &[0x03, 0xE8, b'o', b'k'], true).unwrap();
    assert!(dec.is_fragmented());

    // New Text frame while fragmented is rejected
    let bad_new = FrameHeader::new(true, Opcode::Text, 1).with_mask(Some(mask));
    let n = bad_new.encode(&mut SliceSink::new(&mut raw)).unwrap();
    assert_eq!(dec.decode_header(&raw[..n]), Err(WsFrameError::ExpectedContinuation));

    // Final Continuation finishes the 4-byte emoji
    let f2 = FrameHeader::new(true, Opcode::Continuation, 2).with_mask(Some(mask));
    let n = f2.encode(&mut SliceSink::new(&mut raw)).unwrap();
    let FrameHeaderStatus::Complete(h2, _) = dec.decode_header(&raw[..n]).unwrap() else { panic!("expected complete") };
    assert_eq!(dec.message_bytes(), 4);
    dec.validate_payload_chunk(&h2, &[0x9A, 0x80], true).unwrap();
    assert!(!dec.is_fragmented());

    // Unexpected Continuation when idle is rejected
    assert_eq!(dec.decode_header(&raw[..n]), Err(WsFrameError::UnexpectedContinuation));

    // RSV1 compressed Text message skips raw UTF-8 check on compressed bytes
    let comp = FrameHeader::new(true, Opcode::Text, 3).with_rsv1(true).with_mask(Some(mask));
    let n = comp.encode(&mut SliceSink::new(&mut raw)).unwrap();
    let FrameHeaderStatus::Complete(hcomp, _) = dec.decode_header(&raw[..n]).unwrap() else { panic!("expected complete") };
    assert!(dec.is_message_compressed());
    dec.validate_payload_chunk(&hcomp, &[0xFF, 0xFE, 0xFD], true).unwrap();
    assert!(!dec.is_fragmented());

    // Zero-length final Continuation catches truncated UTF-8 from prior fragment
    let f_trunc = FrameHeader::new(false, Opcode::Text, 1).with_mask(Some(mask));
    let n = f_trunc.encode(&mut SliceSink::new(&mut raw)).unwrap();
    let FrameHeaderStatus::Complete(ht, _) = dec.decode_header(&raw[..n]).unwrap() else { panic!("expected complete") };
    assert_eq!(dec.active_opcode(), Some(Opcode::Text));
    dec.validate_payload_chunk(&ht, &[0xE2], true).unwrap();
    let f_empty_end = FrameHeader::new(true, Opcode::Continuation, 0).with_mask(Some(mask));
    let n = f_empty_end.encode(&mut SliceSink::new(&mut raw)).unwrap();
    assert_eq!(dec.decode_header(&raw[..n]), Err(WsFrameError::InvalidUtf8));

    // Fail-fast 1-byte Close header rejection
    dec.reset();
    assert_eq!(dec.active_opcode(), None);
    let bad_close = FrameHeader::new(true, Opcode::Close, 1).with_mask(Some(mask));
    let n = bad_close.encode(&mut SliceSink::new(&mut raw)).unwrap();
    assert_eq!(dec.decode_header(&raw[..n]), Err(WsFrameError::InvalidClosePayload));
}

#[test]
fn close_payload_encode_roundtrip_and_bounds() {
    let (buf, n) = enc_stack::<128, _>(|s| encode_close_payload(1000, "normal closure", s));
    assert_eq!(parse_close_payload(&buf[..n]), Ok(Some((1000, "normal closure"))));
    let (buf_empty, n_empty) = enc_stack::<16, _>(|s| encode_close_payload(1001, "", s));
    assert_eq!(parse_close_payload(&buf_empty[..n_empty]), Ok(Some((1001, ""))));

    assert_enc_err(16, WsFrameError::InvalidClosePayload, |s| encode_close_payload(1005, "nope", s));
    assert_enc_err(128, WsFrameError::ControlFrameTooLarge, |s| encode_close_payload(1000, &"a".repeat(124), s));
    assert_enc_err(4, WsFrameError::BufferTooSmall, |s| encode_close_payload(1000, "hello", s));
}

#[test]
fn rfc7692_permessage_deflate_offer_parse_encode_and_validation() {
    assert_eq!(PERMESSAGE_DEFLATE, b"permessage-deflate");
    assert_eq!(DEFLATE_TRAILER, [0x00, 0x00, 0xFF, 0xFF]);
    assert_eq!((MIN_WINDOW_BITS, MAX_WINDOW_BITS), (8, 15));

    // Minimal offer
    let exts = SecWebSocketExtensions::parse(b"permessage-deflate").unwrap();
    let offer = PerMessageDeflateOffer::parse(&exts.iter().next().unwrap()).unwrap();
    assert_eq!(offer, PerMessageDeflateOffer::new());
    let (buf, n) = enc_stack::<128, _>(|s| offer.encode(s));
    assert_eq!(&buf[..n], b"permessage-deflate");
    assert_eq!(offer.to_string(), "permessage-deflate");

    // Full offer with quoted window bits and valueless client_max_window_bits
    let exts = SecWebSocketExtensions::parse(br#"permessage-deflate; server_no_context_takeover; client_no_context_takeover; server_max_window_bits="9"; client_max_window_bits"#).unwrap();
    let offer = PerMessageDeflateOffer::parse(&exts.iter().next().unwrap()).unwrap();
    assert_eq!(
        offer,
        PerMessageDeflateOffer::new().with_server_no_context_takeover(true).with_client_no_context_takeover(true).with_server_max_window_bits(Some(9)).with_client_max_window_bits(ClientMaxWindowBits::Negotiable)
    );
    let (buf, n) = enc_stack::<128, _>(|s| offer.encode(s));
    assert_eq!(&buf[..n], b"permessage-deflate; server_no_context_takeover; client_no_context_takeover; server_max_window_bits=9; client_max_window_bits");

    // Explicit client_max_window_bits roundtrip across 8..=15
    for bits in MIN_WINDOW_BITS..=MAX_WINDOW_BITS {
        let off = PerMessageDeflateOffer::new().with_server_max_window_bits(Some(bits)).with_client_max_window_bits(ClientMaxWindowBits::Bits(bits));
        let (buf, n) = enc_stack::<128, _>(|s| off.encode(s));
        let parsed_exts = SecWebSocketExtensions::parse(&buf[..n]).unwrap();
        assert_eq!(PerMessageDeflateOffer::parse(&parsed_exts.iter().next().unwrap()), Ok(off));
    }

    // Reject non-permessage-deflate, unknown, duplicate, unexpected value, missing value, invalid window bits
    let cases: &[(&[u8], PerMessageDeflateError)] = &[
        (b"x-webkit-deflate-frame", PerMessageDeflateError::NotPerMessageDeflate),
        (b"permessage-deflate; unknown_param", PerMessageDeflateError::UnknownParameter),
        (b"permessage-deflate; server_no_context_takeover; server_no_context_takeover", PerMessageDeflateError::DuplicateParameter),
        (b"permessage-deflate; client_no_context_takeover; client_no_context_takeover", PerMessageDeflateError::DuplicateParameter),
        (b"permessage-deflate; server_max_window_bits=10; server_max_window_bits=12", PerMessageDeflateError::DuplicateParameter),
        (b"permessage-deflate; client_max_window_bits=10; client_max_window_bits", PerMessageDeflateError::DuplicateParameter),
        (b"permessage-deflate; server_no_context_takeover=1", PerMessageDeflateError::UnexpectedParameterValue),
        (br#"permessage-deflate; client_no_context_takeover="""#, PerMessageDeflateError::UnexpectedParameterValue),
        (b"permessage-deflate; server_max_window_bits", PerMessageDeflateError::MissingParameterValue),
        (b"permessage-deflate; server_max_window_bits=7", PerMessageDeflateError::InvalidWindowBits),
        (b"permessage-deflate; server_max_window_bits=16", PerMessageDeflateError::InvalidWindowBits),
        (b"permessage-deflate; server_max_window_bits=08", PerMessageDeflateError::InvalidWindowBits),
        (b"permessage-deflate; client_max_window_bits=09", PerMessageDeflateError::InvalidWindowBits),
        (br#"permessage-deflate; client_max_window_bits="""#, PerMessageDeflateError::InvalidWindowBits),
    ];
    for &(raw, expected) in cases {
        let exts = SecWebSocketExtensions::parse(raw).unwrap();
        assert_eq!(PerMessageDeflateOffer::parse(&exts.iter().next().unwrap()), Err(expected), "failed for {:?}", core::str::from_utf8(raw));
    }

    // Encode rejects out-of-range window bits and rolls back on BufferTooSmall
    assert_enc_err(64, PerMessageDeflateError::InvalidWindowBits, |s| PerMessageDeflateOffer::new().with_server_max_window_bits(Some(7)).encode(s));
    assert_enc_err(64, PerMessageDeflateError::InvalidWindowBits, |s| PerMessageDeflateOffer::new().with_client_max_window_bits(ClientMaxWindowBits::Bits(16)).encode(s));
    assert_enc_err(8, PerMessageDeflateError::BufferTooSmall, |s| PerMessageDeflateOffer::new().encode(s));
}

#[test]
fn rfc7692_permessage_deflate_negotiation_and_response_validation() {
    // Server skips unknown / incompatible offers and negotiates the first valid offer
    let exts = SecWebSocketExtensions::parse(b"foo; bar=1, permessage-deflate; bad_param, permessage-deflate; server_max_window_bits=8, permessage-deflate; server_max_window_bits=12; client_max_window_bits").unwrap();
    let policy = PerMessageDeflatePolicy::new().with_min_window_bits(10).with_max_server_window_bits(11).with_max_client_window_bits(12).with_client_no_context_takeover(true);
    let cfg = PerMessageDeflateConfig::negotiate_from_extensions(&exts, &policy).unwrap();
    assert_eq!(cfg, PerMessageDeflateConfig::new().with_client_no_context_takeover(true).with_server_max_window_bits(Some(11)).with_client_max_window_bits(Some(12)));
    assert_eq!((cfg.effective_server_window_bits(), cfg.effective_client_window_bits()), (11, 12));
    assert_eq!((cfg.no_context_takeover_for_sender(WsRole::Server), cfg.no_context_takeover_for_receiver(WsRole::Server)), (false, true));
    assert_eq!((cfg.no_context_takeover_for_sender(WsRole::Client), cfg.no_context_takeover_for_receiver(WsRole::Client)), (true, false));

    // Encode + parse_response roundtrip + validate_response against client offer
    let (wire, n) = enc_stack::<128, _>(|s| cfg.encode(s));
    assert_eq!(&wire[..n], cfg.to_string().as_bytes());
    let resp_exts = SecWebSocketExtensions::parse(&wire[..n]).unwrap();
    let parsed_resp = PerMessageDeflateConfig::parse_response(&resp_exts.iter().next().unwrap()).unwrap();
    assert_eq!(parsed_resp, cfg);

    let matching_offer = PerMessageDeflateOffer::new().with_server_max_window_bits(Some(12)).with_client_max_window_bits(ClientMaxWindowBits::Negotiable);
    assert_eq!(parsed_resp.validate_response(&matching_offer), Ok(()));

    // Server response with valueless client_max_window_bits is forbidden by RFC 7692 §7.1.2.2
    let bad_resp = SecWebSocketExtensions::parse(b"permessage-deflate; client_max_window_bits").unwrap();
    assert_eq!(PerMessageDeflateConfig::parse_response(&bad_resp.iter().next().unwrap()), Err(PerMessageDeflateError::MissingParameterValue));

    // Client response validation rejects constraint violations
    let strict_offer = PerMessageDeflateOffer::new().with_server_no_context_takeover(true).with_server_max_window_bits(Some(10)).with_client_max_window_bits(ClientMaxWindowBits::Unspecified);
    assert_eq!(PerMessageDeflateConfig::new().validate_response(&strict_offer), Err(PerMessageDeflateError::ServerResponseMismatch));
    assert_eq!(PerMessageDeflateConfig::new().with_server_no_context_takeover(true).validate_response(&strict_offer), Err(PerMessageDeflateError::ServerResponseMismatch));
    assert_eq!(PerMessageDeflateConfig::new().with_server_no_context_takeover(true).with_server_max_window_bits(Some(11)).validate_response(&strict_offer), Err(PerMessageDeflateError::ServerResponseMismatch));
    assert_eq!(
        PerMessageDeflateConfig::new().with_server_no_context_takeover(true).with_server_max_window_bits(Some(10)).with_client_max_window_bits(Some(12)).validate_response(&strict_offer),
        Err(PerMessageDeflateError::ServerResponseMismatch)
    );
    assert_eq!(PerMessageDeflateConfig::new().with_server_no_context_takeover(true).with_server_max_window_bits(Some(10)).validate_response(&strict_offer), Ok(()));

    // WsFrameConfig::with_permessage_deflate enables RSV1
    let fcfg = WsFrameConfig::new(WsRole::Client).with_permessage_deflate(cfg);
    assert!(fcfg.allow_rsv1);
}

/// Pure-safe RFC 1951 stored-block (`BTYPE=00`) compressor for testing RFC 7692 framing hooks.
struct StoredDeflateCompressor {
    resets: usize,
    messages: usize,
    emit_trailer: bool,
}
impl StoredDeflateCompressor {
    fn new(emit_trailer: bool) -> Self {
        Self { resets: 0, messages: 0, emit_trailer }
    }
}
impl WsDeflateCompressor for StoredDeflateCompressor {
    fn compress_chunk<S: ByteSink + ?Sized>(&mut self, input: &[u8], out: &mut S) -> Result<(), WsFrameError> {
        for chunk in input.chunks(u16::MAX as usize) {
            let len = chunk.len() as u16;
            let nlen = !len;
            out.try_push(0x00)?; // BFINAL=0, BTYPE=00 (non-final stored block)
            out.try_extend_from_slice(&len.to_le_bytes())?;
            out.try_extend_from_slice(&nlen.to_le_bytes())?;
            out.try_extend_from_slice(chunk)?;
        }
        Ok(())
    }
    fn finish_message<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<(), WsFrameError> {
        self.messages += 1;
        // Empty stored block (SYNC_FLUSH): [0x00, 0x00, 0x00, 0xFF, 0xFF]
        out.try_push(0x00)?;
        if self.emit_trailer {
            out.try_extend_from_slice(&DEFLATE_TRAILER)?;
        }
        Ok(())
    }
    fn reset(&mut self) {
        self.resets += 1;
    }
}

/// Pure-safe RFC 1951 stored-block (`BTYPE=00`) streaming decompressor for testing RFC 7692 framing hooks.
struct StoredDeflateDecompressor {
    buf: Vec<u8>,
    resets: usize,
    messages: usize,
}
impl StoredDeflateDecompressor {
    fn new() -> Self {
        Self { buf: Vec::new(), resets: 0, messages: 0 }
    }
}
impl WsDeflateDecompressor for StoredDeflateDecompressor {
    fn decompress_chunk<S: ByteSink + ?Sized>(&mut self, input: &[u8], out: &mut S) -> Result<(), WsFrameError> {
        self.buf.extend_from_slice(input);
        let mut pos = 0usize;
        while pos + 5 <= self.buf.len() {
            let hdr = self.buf[pos];
            if (hdr & 0x06) != 0 {
                return Err(WsFrameError::DecompressionFailed);
            }
            let len = u16::from_le_bytes([self.buf[pos + 1], self.buf[pos + 2]]);
            let nlen = u16::from_le_bytes([self.buf[pos + 3], self.buf[pos + 4]]);
            if len != !nlen {
                return Err(WsFrameError::DecompressionFailed);
            }
            let end = pos + 5 + len as usize;
            if end > self.buf.len() {
                break;
            }
            if len > 0 {
                out.try_extend_from_slice(&self.buf[pos + 5..end])?;
            }
            pos = end;
        }
        if pos > 0 {
            self.buf.drain(..pos);
        }
        Ok(())
    }
    fn finish_message<S: ByteSink + ?Sized>(&mut self, _out: &mut S) -> Result<(), WsFrameError> {
        if !self.buf.is_empty() {
            self.buf.clear();
            return Err(WsFrameError::DecompressionFailed);
        }
        self.messages += 1;
        Ok(())
    }
    fn reset(&mut self) {
        self.buf.clear();
        self.resets += 1;
    }
}

#[test]
fn rfc7692_streaming_and_oneshot_deflate_framing_utf8_bomb_and_context_takeover() {
    assert_eq!(strip_deflate_trailer(&[0x00, 0x00, 0x00, 0xFF, 0xFF]), Some(&[0x00][..]));
    assert_eq!(strip_deflate_trailer(&[0x00, 0x01, 0x02]), None);

    let cfg_no_ctx = PerMessageDeflateConfig::new().with_client_no_context_takeover(true).with_server_no_context_takeover(false);
    let mut comp = WsMessageCompressor::for_role(StoredDeflateCompressor::new(true), &cfg_no_ctx, WsRole::Client);
    let mut decomp = WsMessageDecompressor::for_role(StoredDeflateDecompressor::new(), &cfg_no_ctx, WsRole::Server, 64);
    assert!(comp.no_context_takeover());
    assert!(decomp.no_context_takeover());

    // 1. Oneshot empty message produces RFC 7692 §7.2.3.6 single byte [0x00] and roundtrips
    let mut wire = [0u8; 64];
    let mut wsink = SliceSink::new(&mut wire);
    let wn = comp.compress_message(Opcode::Text, b"", &mut wsink).unwrap();
    assert_eq!(&wire[..wn], &[0x00]);
    assert_eq!(comp.inner().resets, 1);

    let mut plain = [0u8; 64];
    let mut psink = SliceSink::new(&mut plain);
    let pn = decomp.decompress_message(Opcode::Text, &wire[..wn], &mut psink).unwrap();
    assert_eq!(pn, 0);
    assert_eq!(decomp.inner().resets, 1);

    // 2. Streaming fragmented Text message with split 4-byte UTF-8 emoji
    let mut wsink = SliceSink::new(&mut wire);
    comp.start_message(Opcode::Text).unwrap();
    comp.push_chunk(b"hi ", &mut wsink).unwrap();
    comp.push_chunk(&[0xF0, 0x9F], &mut wsink).unwrap();
    comp.push_chunk(&[0x9A, 0x80], &mut wsink).unwrap();
    let wn = comp.finish_message(&mut wsink).unwrap();
    assert_eq!(comp.inner().resets, 2);

    let mut psink = SliceSink::new(&mut plain);
    decomp.start_message(Opcode::Text).unwrap();
    for chunk in wire[..wn].chunks(3) {
        decomp.push_chunk(chunk, &mut psink).unwrap();
    }
    let pn = decomp.finish_message(&mut psink).unwrap();
    assert_eq!(&plain[..pn], "hi 🚀".as_bytes());
    assert_eq!(decomp.inner().resets, 2);

    // 3. Invalid UTF-8 in compressed Text is rejected; same bytes in Binary succeed
    let mut wsink = SliceSink::new(&mut wire);
    let wn = comp.compress_message(Opcode::Text, &[0xFF, 0xFE], &mut wsink).unwrap();
    assert_eq!(decomp.decompress_message(Opcode::Text, &wire[..wn], &mut SliceSink::new(&mut plain)), Err(WsFrameError::InvalidUtf8));
    let mut psink = SliceSink::new(&mut plain);
    let pn = decomp.decompress_message(Opcode::Binary, &wire[..wn], &mut psink).unwrap();
    assert_eq!(&plain[..pn], &[0xFF, 0xFE]);

    // 4. Decompression bomb limit enforced fail-fast
    let mut big_wire = [0u8; 256];
    let mut big_sink = SliceSink::new(&mut big_wire);
    let bwn = comp.compress_message(Opcode::Binary, &[b'A'; 80], &mut big_sink).unwrap();
    let mut big_out = [0u8; 256];
    assert_eq!(decomp.decompress_message(Opcode::Binary, &big_wire[..bwn], &mut SliceSink::new(&mut big_out)), Err(WsFrameError::PayloadTooLarge));

    // 5. Context takeover (no_context_takeover = false) does NOT reset between messages
    let mut comp_keep = WsMessageCompressor::for_role(StoredDeflateCompressor::new(true), &cfg_no_ctx, WsRole::Server);
    let mut decomp_keep = WsMessageDecompressor::for_role(StoredDeflateDecompressor::new(), &cfg_no_ctx, WsRole::Client, 64);
    assert!(!comp_keep.no_context_takeover());
    assert!(!decomp_keep.no_context_takeover());
    let mut wsink = SliceSink::new(&mut wire);
    let wn = comp_keep.compress_message(Opcode::Text, b"keep", &mut wsink).unwrap();
    assert_eq!(comp_keep.inner().resets, 0);
    let mut psink = SliceSink::new(&mut plain);
    let pn = decomp_keep.decompress_message(Opcode::Text, &wire[..wn], &mut psink).unwrap();
    assert_eq!(&plain[..pn], b"keep");
    assert_eq!(decomp_keep.inner().resets, 0);

    // 6. Missing sync-flush trailer rejected with CompressionFailed; control opcodes rejected
    let mut bad_comp = WsMessageCompressor::new(StoredDeflateCompressor::new(false), true);
    assert_eq!(bad_comp.compress_message(Opcode::Text, b"abc", &mut SliceSink::new(&mut wire)), Err(WsFrameError::CompressionFailed));
    assert_eq!(bad_comp.compress_message(Opcode::Ping, b"abc", &mut SliceSink::new(&mut wire)), Err(WsFrameError::InvalidOpcode));
    assert_eq!(decomp_keep.start_message(Opcode::Close), Err(WsFrameError::InvalidOpcode));
}

#[test]
fn wave126b_empty_continuations_ratio_bomb_window_bits_and_fragment_recovery() {
    let enc_hdr = |hdr: FrameHeader| -> ([u8; 16], usize) {
        let mut buf = [0u8; 16];
        let n = hdr.encode(&mut SliceSink::new(&mut buf)).unwrap();
        (buf, n)
    };
    let dec_complete = |dec: &mut WsFrameDecoder, buf: &[u8]| -> FrameHeader {
        match dec.decode_header(buf).unwrap() {
            FrameHeaderStatus::Complete(h, _) => h,
            FrameHeaderStatus::Partial(_) => panic!("expected complete header"),
        }
    };

    // 1. Bounded zero-byte continuation frame DoS cap
    let mut dec = WsFrameDecoder::new(WsFrameConfig::new(WsRole::Server).with_max_empty_continuations(3));
    let (b0, n0) = enc_hdr(FrameHeader::new(false, Opcode::Text, 0).with_mask(Some([1, 2, 3, 4])));
    let _ = dec_complete(&mut dec, &b0[..n0]);
    let (bc, nc) = enc_hdr(FrameHeader::new(false, Opcode::Continuation, 0).with_mask(Some([1, 2, 3, 4])));
    for _ in 0..3 {
        let _ = dec_complete(&mut dec, &bc[..nc]);
    }
    assert_eq!(dec.decode_header(&bc[..nc]), Err(WsFrameError::TooManyEmptyContinuations));

    // Per-message empty continuation cap cannot be bypassed by interleaving 1-byte frames; next message resets it
    let mut dec2 = WsFrameDecoder::new(WsFrameConfig::new(WsRole::Server).with_max_empty_continuations(2));
    let _ = dec_complete(&mut dec2, &b0[..n0]);
    let _ = dec_complete(&mut dec2, &bc[..nc]);
    let (b1, n1) = enc_hdr(FrameHeader::new(false, Opcode::Continuation, 1).with_mask(Some([1, 2, 3, 4])));
    let h1 = dec_complete(&mut dec2, &b1[..n1]);
    dec2.validate_payload_chunk(&h1, b"a", true).unwrap();
    let _ = dec_complete(&mut dec2, &bc[..nc]);
    assert_eq!(dec2.decode_header(&bc[..nc]), Err(WsFrameError::TooManyEmptyContinuations));
    let (bfin, nfin) = enc_hdr(FrameHeader::new(true, Opcode::Continuation, 0).with_mask(Some([1, 2, 3, 4])));
    let _ = dec_complete(&mut dec2, &bfin[..nfin]);
    // New message resets empty-continuation counter
    let _ = dec_complete(&mut dec2, &b0[..n0]);
    let _ = dec_complete(&mut dec2, &bc[..nc]);
    let _ = dec_complete(&mut dec2, &bfin[..nfin]);

    // 2. Compression ratio bomb guard catches high expansion even below max_decompressed
    struct BombDecompressor;
    impl WsDeflateDecompressor for BombDecompressor {
        fn decompress_chunk<S: ByteSink + ?Sized>(&mut self, input: &[u8], out: &mut S) -> Result<(), WsFrameError> {
            for _ in 0..input.len() * 20 {
                out.try_push(b'X').map_err(|_| WsFrameError::PayloadTooLarge)?;
            }
            Ok(())
        }
        fn finish_message<S: ByteSink + ?Sized>(&mut self, _out: &mut S) -> Result<(), WsFrameError> {
            Ok(())
        }
        fn reset(&mut self) {}
    }
    let mut bomb_dec = WsMessageDecompressor::new(BombDecompressor, true, 1024 * 1024).with_max_compression_ratio(10).with_compression_ratio_floor(64);
    let mut out = [0u8; 512];
    // 10 compressed bytes -> ratio cap = max(10 * 10, 64) = 100, but expander emits 200 bytes.
    assert_eq!(bomb_dec.decompress_message(Opcode::Binary, &[0u8; 10], &mut SliceSink::new(&mut out)), Err(WsFrameError::PayloadTooLarge));

    // 3. Out-of-range window_bits never panics in Display and fails closed in encode
    let bad_offer = PerMessageDeflateOffer { server_no_context_takeover: false, client_no_context_takeover: false, server_max_window_bits: Some(7), client_max_window_bits: ClientMaxWindowBits::Bits(16) };
    let rendered_offer = format!("{bad_offer}");
    assert_eq!(rendered_offer, "permessage-deflate");
    let mut ext_buf = [0u8; 128];
    assert_eq!(bad_offer.encode(&mut SliceSink::new(&mut ext_buf)), Err(PerMessageDeflateError::InvalidWindowBits));

    let bad_cfg = PerMessageDeflateConfig { server_no_context_takeover: true, client_no_context_takeover: false, server_max_window_bits: Some(16), client_max_window_bits: Some(0) };
    let rendered_cfg = format!("{bad_cfg}");
    assert_eq!(rendered_cfg, "permessage-deflate; server_no_context_takeover");
    assert_eq!(bad_cfg.encode(&mut SliceSink::new(&mut ext_buf)), Err(PerMessageDeflateError::InvalidWindowBits));

    // 4. Fragmented UTF-8 error recovery in WsFrameDecoder and active-message guard in WsMessageCompressor
    let mut fdec = WsFrameDecoder::new(WsFrameConfig::new(WsRole::Client));
    let (b_txt, n_txt) = enc_hdr(FrameHeader::new(false, Opcode::Text, 1));
    let h_txt = dec_complete(&mut fdec, &b_txt[..n_txt]);
    // Truncated 2-byte UTF-8 lead byte followed by FIN empty continuation
    fdec.validate_payload_chunk(&h_txt, &[0xC3], true).unwrap();
    let (b_fin, n_fin) = enc_hdr(FrameHeader::new(true, Opcode::Continuation, 0));
    assert_eq!(fdec.decode_header(&b_fin[..n_fin]), Err(WsFrameError::InvalidUtf8));
    // Active message state must be cleared so a new Text frame is accepted cleanly.
    let (b_ok, n_ok) = enc_hdr(FrameHeader::new(true, Opcode::Text, 2));
    let h_ok = dec_complete(&mut fdec, &b_ok[..n_ok]);
    fdec.validate_payload_chunk(&h_ok, b"ok", true).unwrap();

    // Invalid UTF-8 mid-stream also clears active message state
    let h_txt2 = dec_complete(&mut fdec, &b_txt[..n_txt]);
    assert_eq!(fdec.validate_payload_chunk(&h_txt2, &[0xFF], true), Err(WsFrameError::InvalidUtf8));
    let h_ok2 = dec_complete(&mut fdec, &b_ok[..n_ok]);
    fdec.validate_payload_chunk(&h_ok2, b"ok", true).unwrap();

    // WsMessageCompressor rejects oneshot compress_message while a streaming message is active
    let mut comp = WsMessageCompressor::new(StoredDeflateCompressor::new(true), true);
    comp.start_message(Opcode::Text).unwrap();
    let mut wbuf = [0u8; 64];
    assert_eq!(comp.compress_message(Opcode::Text, b"hi", &mut SliceSink::new(&mut wbuf)), Err(WsFrameError::ExpectedContinuation));
}

#[test]
fn permessage_deflate_window_bits_preservation_and_bypass_thresholds() {
    use marbhttp_header_secure::websocket::{CompressedMessage, DEFAULT_MIN_COMPRESS_SIZE};

    let cfg = PerMessageDeflateConfig::new().with_server_max_window_bits(Some(10)).with_client_max_window_bits(Some(9)).with_server_no_context_takeover(true);
    let fcfg = WsFrameConfig::new(WsRole::Server).with_permessage_deflate(cfg);
    assert!(fcfg.allow_rsv1);
    assert_eq!(fcfg.permessage_deflate(), Some(cfg));
    assert_eq!((fcfg.effective_server_window_bits(), fcfg.effective_client_window_bits()), (10, 9));
    assert_eq!((cfg.effective_sender_window_bits(WsRole::Server), cfg.effective_receiver_window_bits(WsRole::Server)), (10, 9));
    assert_eq!((cfg.effective_sender_window_bits(WsRole::Client), cfg.effective_receiver_window_bits(WsRole::Client)), (9, 10));

    let mut comp = WsMessageCompressor::for_role(StoredDeflateCompressor::new(true), &cfg, WsRole::Server);
    let decomp = WsMessageDecompressor::for_role(StoredDeflateDecompressor::new(), &cfg, WsRole::Server, 4096);
    assert_eq!(comp.window_bits(), 10);
    assert_eq!(decomp.window_bits(), 9);
    assert_eq!(comp.min_compress_size(), DEFAULT_MIN_COMPRESS_SIZE);
    assert!(comp.bypass_incompressible());

    // Below min_compress_size -> bypassed uncompressed without touching compressor
    let mut out = [0u8; 256];
    let mut sink = SliceSink::new(&mut out);
    let res = comp.compress_message_or_bypass(Opcode::Text, b"tiny", &mut sink).unwrap();
    assert_eq!(res, CompressedMessage { len: 4, compressed: false });
    assert_eq!(sink.into_written(), b"tiny");
    assert_eq!(comp.inner().messages, 0);

    // StoredDeflateCompressor always expands payload (adds stored-block headers) -> incompressible bypass triggers
    let payload = [b'Z'; 80];
    let mut sink = SliceSink::new(&mut out);
    let res = comp.compress_message_or_bypass(Opcode::Binary, &payload, &mut sink).unwrap();
    assert_eq!(res, CompressedMessage { len: 80, compressed: false });
    assert_eq!(sink.into_written(), &payload);
    assert_eq!(comp.inner().messages, 1);

    // With bypass_incompressible = false, compressed output is kept even when larger
    let mut comp_force = comp.with_bypass_incompressible(false);
    let mut sink = SliceSink::new(&mut out);
    let res = comp_force.compress_message_or_bypass(Opcode::Binary, &payload, &mut sink).unwrap();
    assert!(res.compressed);
    assert!(res.len > payload.len());
}

#[test]
fn rfc6455_close_handshake_state_machine_and_decoder_enforcement() {
    use marbhttp_header_secure::websocket::{WsCloseHandshake, WsCloseState};

    // 1. Peer-initiated Close -> CloseReceived -> Echo-Close -> Closed
    let mut hs = WsCloseHandshake::new();
    assert_eq!(hs.state(), WsCloseState::Open);
    assert!(hs.is_open() && !hs.is_closed() && !hs.needs_echo_close());

    // Invalid Close payloads fail without mutating state
    assert_eq!(hs.on_recv_close(&[0x03]), Err(WsFrameError::InvalidClosePayload));
    assert_eq!(hs.on_recv_close(&1005u16.to_be_bytes()), Err(WsFrameError::InvalidClosePayload));
    assert_eq!(hs.on_recv_close(&[0x03, 0xE8, 0xFF]), Err(WsFrameError::InvalidUtf8));
    assert_eq!(hs.state(), WsCloseState::Open);

    let ev = hs.on_recv_close(&[0x03, 0xE8, b'b', b'y', b'e']).unwrap();
    assert_eq!((ev.code, ev.reason, ev.state, ev.should_echo), (Some(1000), "bye", WsCloseState::CloseReceived, true));
    assert!(hs.needs_echo_close());
    assert_eq!(hs.check_recv_frame(Opcode::Text), Err(WsFrameError::ConnectionClosed));
    assert_eq!(hs.check_recv_frame(Opcode::Binary), Err(WsFrameError::ConnectionClosed));
    assert_eq!(hs.check_recv_frame(Opcode::Close), Err(WsFrameError::ConnectionClosed));
    assert_eq!(hs.check_send_frame(Opcode::Text), Err(WsFrameError::ConnectionClosed));
    assert_eq!(hs.check_send_frame(Opcode::Close), Ok(()));

    // Echo-Close encodes server unmasked Close frame with peer status code and transitions to Closed
    let mut wire = [0u8; 32];
    let mut sink = SliceSink::new(&mut wire);
    let n = hs.encode_echo_close(WsRole::Server, None, &mut sink).unwrap();
    assert_eq!(hs.state(), WsCloseState::Closed);
    assert!(hs.is_closed() && !hs.needs_echo_close());
    let FrameHeaderStatus::Complete(hdr, hlen) = FrameHeader::decode(&wire[..n], false).unwrap() else { panic!("expected complete") };
    assert_eq!((hdr.opcode, hdr.fin, hdr.mask, hdr.payload_len), (Opcode::Close, true, None, 2));
    assert_eq!(parse_close_payload(&wire[hlen..n]), Ok(Some((1000, ""))));

    // Sending or receiving anything after Closed fails
    assert_eq!(hs.on_send_close(Some(1000), ""), Err(WsFrameError::ConnectionClosed));
    assert_eq!(hs.on_recv_close(b""), Err(WsFrameError::ConnectionClosed));
    assert_eq!(hs.check_recv_frame(Opcode::Ping), Err(WsFrameError::ConnectionClosed));

    // 2. Local-initiated Close -> CloseSent -> Peer Echo-Close -> Closed
    let mut client_hs = WsCloseHandshake::new();
    let mask = [0x12, 0x34, 0x56, 0x78];
    let mut sink = SliceSink::new(&mut wire);
    let n = client_hs.encode_close_frame(WsRole::Client, Some(mask), Some(1001), "going away", &mut sink).unwrap();
    assert_eq!(client_hs.state(), WsCloseState::CloseSent);
    assert_eq!(client_hs.local_close_code(), Some(1001));
    assert_eq!(client_hs.check_send_frame(Opcode::Text), Err(WsFrameError::ConnectionClosed));
    // Verify wire frame is masked and decodes back to (1001, "going away")
    let FrameHeaderStatus::Complete(chdr, chlen) = FrameHeader::decode(&wire[..n], false).unwrap() else { panic!("expected complete") };
    assert_eq!(chdr.mask, Some(mask));
    let mut unmasked = wire[chlen..n].to_vec();
    apply_mask(mask, &mut unmasked);
    assert_eq!(parse_close_payload(&unmasked), Ok(Some((1001, "going away"))));
    let close_echo_bytes = 1001u16.to_be_bytes();
    let ev2 = client_hs.on_recv_close(&close_echo_bytes).unwrap();
    assert_eq!((ev2.code, ev2.state, ev2.should_echo), (Some(1001), WsCloseState::Closed, false));

    // 3. WsFrameDecoder with enforce_close_handshake(true) rejects post-Close data frames & supports encode_echo_close
    let mut dec = WsFrameDecoder::new(WsFrameConfig::new(WsRole::Server).with_enforce_close_handshake(true));
    let mut raw = [0u8; 32];
    let c_hdr = FrameHeader::new(true, Opcode::Close, 2).with_mask(Some(mask));
    let cn = c_hdr.encode(&mut SliceSink::new(&mut raw)).unwrap();
    let FrameHeaderStatus::Complete(h_close, _) = dec.decode_header(&raw[..cn]).unwrap() else { panic!("expected close") };
    dec.validate_payload_chunk(&h_close, &1000u16.to_be_bytes(), true).unwrap();
    assert_eq!(dec.close_state(), WsCloseState::CloseReceived);

    // Post-Close data frame is rejected with ConnectionClosed
    let d_hdr = FrameHeader::new(true, Opcode::Text, 2).with_mask(Some(mask));
    let dn = d_hdr.encode(&mut SliceSink::new(&mut raw)).unwrap();
    assert_eq!(dec.decode_header(&raw[..dn]), Err(WsFrameError::ConnectionClosed));

    // Echo-Close transitions decoder to Closed
    let mut echo_buf = [0u8; 16];
    let en = dec.encode_echo_close(None, &mut SliceSink::new(&mut echo_buf)).unwrap();
    assert_eq!(en, 4);
    assert_eq!(dec.close_state(), WsCloseState::Closed);
}

#[test]
fn ws_outbound_backpressure_and_keepalive_hooks() {
    // 1. Outbound backpressure hysteresis (high/low water marks) and OutboundQueueFull.
    let bp_cfg = WsBackpressureConfig::new().with_high_water_mark(100).with_low_water_mark(40).with_max_queued_bytes(100);
    let mut bp = WsOutboundBackpressure::new(bp_cfg);
    assert_eq!(bp.state(), WsBackpressureState::Ready);
    assert_eq!(bp.try_enqueue(60), Ok(WsBackpressureState::Ready));
    assert_eq!(bp.try_enqueue(40), Ok(WsBackpressureState::Backpressured));
    assert!(bp.is_backpressured());
    assert_eq!(bp.try_enqueue(1), Err(WsFrameError::OutboundQueueFull));
    // Flushing 50 leaves 50 > 40 -> still Backpressured (hysteresis).
    assert_eq!(bp.on_flushed(50), WsBackpressureState::Backpressured);
    // Flushing 10 leaves 40 <= 40 -> transitions back to Ready.
    assert_eq!(bp.on_flushed(10), WsBackpressureState::Ready);
    assert!(!bp.is_backpressured());
    bp.reset();
    assert_eq!(bp.queued_bytes(), 0);

    // 2. Idle keepalive ping/pong lifecycle and wire encoding.
    let ka_cfg = WsKeepaliveConfig::new().with_idle_ping_interval_ms(1_000).with_pong_timeout_ms(500);
    let mut ka = WsKeepalive::new(ka_cfg, 100);
    assert_eq!(ka.next_deadline(), Some(WsKeepaliveDeadline { kind: WsKeepaliveTimerKind::IdlePing, deadline_ms: 1_100 }));
    assert_eq!(ka.poll(1_099), WsKeepaliveAction::None);
    let WsKeepaliveAction::SendPing { payload } = ka.poll(1_100) else { panic!("expected SendPing") };
    assert_eq!(ka.next_deadline(), Some(WsKeepaliveDeadline { kind: WsKeepaliveTimerKind::PongTimeout, deadline_ms: 1_600 }));

    // Encode ping frame for server (unmasked) and client (masked).
    let mut wire = [0u8; 32];
    let sn = ka.encode_keepalive_ping(WsRole::Server, None, payload, &mut SliceSink::new(&mut wire)).unwrap();
    assert_eq!(sn, 10);
    let FrameHeaderStatus::Complete(shdr, shlen) = FrameHeader::decode(&wire[..sn], false).unwrap() else { panic!("expected ping") };
    assert_eq!((shdr.opcode, shdr.fin, shdr.mask, &wire[shlen..sn]), (Opcode::Ping, true, None, payload.as_slice()));
    assert_eq!(ka.encode_keepalive_ping(WsRole::Client, None, payload, &mut SliceSink::new(&mut wire)), Err(WsFrameError::UnmaskedClientFrame));

    // Mismatched pong does not clear pending ping; matching pong does.
    assert!(!ka.on_recv_pong(&[0u8; 8], 1_200));
    assert!(ka.has_pending_ping());
    assert!(ka.on_recv_pong(&payload, 1_250));
    assert!(!ka.has_pending_ping());
    assert_eq!(ka.next_deadline(), Some(WsKeepaliveDeadline { kind: WsKeepaliveTimerKind::IdlePing, deadline_ms: 2_250 }));

    // Unanswered ping expires with TimedOut.
    let WsKeepaliveAction::SendPing { .. } = ka.poll(2_250) else { panic!("expected second SendPing") };
    assert_eq!(ka.poll(2_750), WsKeepaliveAction::TimedOut);
    assert!(ka.is_timed_out());
}

#[cfg(feature = "alloc")]
#[test]
fn ws_context_takeover_preserved_across_incompressible_message() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    struct CountingCompressor {
        resets: Arc<AtomicUsize>,
    }
    impl WsDeflateCompressor for CountingCompressor {
        fn compress_chunk<S: ByteSink + ?Sized>(&mut self, input: &[u8], out: &mut S) -> Result<(), WsFrameError> {
            out.try_extend_from_slice(input)?;
            out.try_extend_from_slice(b"EXTRA_OVERHEAD")?;
            Ok(())
        }
        fn finish_message<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<(), WsFrameError> {
            out.try_extend_from_slice(&DEFLATE_TRAILER)?;
            Ok(())
        }
        fn reset(&mut self) {
            self.resets.fetch_add(1, Ordering::SeqCst);
        }
    }

    // With context takeover enabled (no_context_takeover = false): must NOT reset or bypass.
    let ct_resets = Arc::new(AtomicUsize::new(0));
    let mut ct = WsMessageCompressor::new(CountingCompressor { resets: Arc::clone(&ct_resets) }, false).with_min_compress_size(0).with_bypass_incompressible(true);
    let mut out = Vec::new();
    let res_ct = ct.compress_message_or_bypass(Opcode::Text, b"hello", &mut out).unwrap();
    assert!(res_ct.compressed, "context takeover must keep RSV1=1 to preserve LZ77 window sync");
    assert_eq!(out, b"helloEXTRA_OVERHEAD");
    assert_eq!(ct_resets.load(Ordering::SeqCst), 0);

    // With no_context_takeover = true: bypass is safe and resets after message.
    let nct_resets = Arc::new(AtomicUsize::new(0));
    let mut nct = WsMessageCompressor::new(CountingCompressor { resets: Arc::clone(&nct_resets) }, true).with_min_compress_size(0).with_bypass_incompressible(true);
    out.clear();
    let res_nct = nct.compress_message_or_bypass(Opcode::Text, b"hello", &mut out).unwrap();
    assert!(!res_nct.compressed, "no_context_takeover may safely bypass incompressible message");
    assert_eq!(out, b"hello");
    assert_eq!(nct_resets.load(Ordering::SeqCst), 1);
}
