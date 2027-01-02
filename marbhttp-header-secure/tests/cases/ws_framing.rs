use marbhttp_header_secure::{
    websocket::{apply_mask, apply_mask_offset, is_valid_close_code, parse_close_payload, FrameHeader, FrameHeaderStatus, Opcode, Utf8Validator, WsFrameConfig, WsFrameDecoder, WsFrameError, WsRole, MAX_CONTROL_PAYLOAD},
    SliceSink,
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
    dec.validate_payload_chunk(&ht, &[0xE2], true).unwrap();
    let f_empty_end = FrameHeader::new(true, Opcode::Continuation, 0).with_mask(Some(mask));
    let n = f_empty_end.encode(&mut SliceSink::new(&mut raw)).unwrap();
    assert_eq!(dec.decode_header(&raw[..n]), Err(WsFrameError::InvalidUtf8));
}
