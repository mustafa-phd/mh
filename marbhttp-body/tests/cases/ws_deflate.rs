use marbhttp_body::{ws_message_compressor, ws_message_decompressor, SliceSink, WsRawDeflateCompressor, WsRawDeflateDecompressor};
use marbhttp_header_secure::websocket::{
    apply_mask, parse_close_payload, CompressedMessage, FrameHeader, FrameHeaderStatus, Opcode, PerMessageDeflateConfig, WsCloseState, WsFrameConfig, WsFrameDecoder, WsFrameError, WsMessageCompressor,
    WsMessageDecompressor, WsRole,
};

#[test]
fn ws_deflate_end_to_end_context_takeover_and_no_context_takeover() {
    // 1. Context takeover enabled: repeated messages shrink significantly on subsequent frames
    let cfg_takeover = PerMessageDeflateConfig::new();
    let mut comp = ws_message_compressor(&cfg_takeover, WsRole::Client).with_min_compress_size(0);
    let mut decomp = ws_message_decompressor(&cfg_takeover, WsRole::Server, 64 * 1024);
    assert!(!comp.no_context_takeover());
    assert!(!decomp.no_context_takeover());
    assert_eq!((comp.window_bits(), decomp.window_bits()), (15, 15));

    let msg = b"{\"event\":\"ticker\",\"symbol\":\"BTC-USD\",\"bids\":[[\"98765.00\",\"1.25\"],[\"98764.00\",\"2.50\"],[\"98763.00\",\"3.75\"]],\"asks\":[[\"98766.00\",\"1.25\"],[\"98767.00\",\"2.50\"],[\"98768.00\",\"3.75\"]]}";
    let mut wire1 = Vec::new();
    let r1 = comp.compress_message_or_bypass(Opcode::Text, msg, &mut wire1).unwrap();
    assert!(r1.compressed);

    let mut plain1 = Vec::new();
    let n1 = decomp.decompress_message(Opcode::Text, &wire1, &mut plain1).unwrap();
    assert_eq!(&plain1[..n1], msg);

    let mut wire2 = Vec::new();
    let r2 = comp.compress_message_or_bypass(Opcode::Text, msg, &mut wire2).unwrap();
    assert!(r2.compressed);
    assert!(r2.len < r1.len, "context takeover should shrink repeated message: {} vs {}", r2.len, r1.len);

    let mut plain2 = Vec::new();
    let n2 = decomp.decompress_message(Opcode::Text, &wire2, &mut plain2).unwrap();
    assert_eq!(&plain2[..n2], msg);

    // 2. no_context_takeover enabled: each message is self-contained and identical inputs yield identical sizes
    let cfg_no_ctx = PerMessageDeflateConfig::new().with_client_no_context_takeover(true).with_server_no_context_takeover(true);
    let mut comp_nc = ws_message_compressor(&cfg_no_ctx, WsRole::Client).with_min_compress_size(0);
    let decomp_nc = ws_message_decompressor(&cfg_no_ctx, WsRole::Server, 64 * 1024);
    assert!(comp_nc.no_context_takeover());
    assert!(decomp_nc.no_context_takeover());

    let mut nc1 = Vec::new();
    let c1 = comp_nc.compress_message_or_bypass(Opcode::Text, msg, &mut nc1).unwrap();
    let mut nc2 = Vec::new();
    let c2 = comp_nc.compress_message_or_bypass(Opcode::Text, msg, &mut nc2).unwrap();
    assert_eq!(c1.len, c2.len);

    // Fresh decompressor can decode the second message independently
    let mut fresh_decomp = ws_message_decompressor(&cfg_no_ctx, WsRole::Server, 64 * 1024);
    let mut out = Vec::new();
    let pn = fresh_decomp.decompress_message(Opcode::Text, &nc2, &mut out).unwrap();
    assert_eq!(&out[..pn], msg);
}

#[test]
fn ws_deflate_negotiated_window_bits_enforced() {
    // Negotiate 9-bit (512-byte) client window and 10-bit (1024-byte) server window
    let cfg = PerMessageDeflateConfig::new().with_client_max_window_bits(Some(9)).with_server_max_window_bits(Some(10));
    let mut client_comp = ws_message_compressor(&cfg, WsRole::Client);
    let mut server_decomp = ws_message_decompressor(&cfg, WsRole::Server, 64 * 1024);
    assert_eq!((client_comp.window_bits(), client_comp.inner().window_bits()), (9, 9));
    assert_eq!((server_decomp.window_bits(), server_decomp.inner().window_bits()), (9, 9));

    // Payload with a pattern repeated 2048 bytes apart (> 512-byte 9-bit window)
    let mut payload = Vec::with_capacity(3000);
    payload.extend_from_slice(b"UNIQUE_MARKER_BLOCK_0123456789ABCDEF");
    for i in 0..2048usize {
        payload.push(((i.wrapping_mul(131) ^ (i >> 3)) & 0xFF) as u8);
    }
    payload.extend_from_slice(b"UNIQUE_MARKER_BLOCK_0123456789ABCDEF");

    // Client compressor with window_bits=9 must roundtrip cleanly into server decompressor with window_bits=9
    let mut wire = Vec::new();
    let wn = client_comp.compress_message(Opcode::Binary, &payload, &mut wire).unwrap();
    let mut plain = Vec::new();
    let pn = server_decomp.decompress_message(Opcode::Binary, &wire[..wn], &mut plain).unwrap();
    assert_eq!(&plain[..pn], payload.as_slice());

    // Conversely, a 15-bit compressor emits a back-reference > 256 bytes that an 8-bit decompressor MUST reject
    let mut wide_comp = WsMessageCompressor::new(WsRawDeflateCompressor::with_window_bits(15), true);
    let mut narrow_decomp = WsMessageDecompressor::new(WsRawDeflateDecompressor::with_window_bits(8), true, 64 * 1024);
    let mut wide_wire = Vec::new();
    let wlen = wide_comp.compress_message(Opcode::Binary, &payload, &mut wide_wire).unwrap();
    let mut narrow_out = Vec::new();
    assert_eq!(narrow_decomp.decompress_message(Opcode::Binary, &wide_wire[..wlen], &mut narrow_out), Err(WsFrameError::DecompressionFailed));
}

#[test]
fn ws_deflate_small_and_incompressible_bypass_preserves_context_takeover() {
    let cfg = PerMessageDeflateConfig::new(); // context takeover active
    let mut comp = ws_message_compressor(&cfg, WsRole::Server).with_min_compress_size(64);
    let mut decomp = ws_message_decompressor(&cfg, WsRole::Client, 64 * 1024);

    // 1. Small message (< 64 bytes) bypassed uncompressed (RSV1 = 0)
    let small = b"{\"ack\":true}";
    let mut buf = Vec::new();
    let r_small = comp.compress_message_or_bypass(Opcode::Text, small, &mut buf).unwrap();
    assert_eq!(r_small, CompressedMessage { len: small.len(), compressed: false });
    assert_eq!(buf.as_slice(), small);

    // 2. Compressible message (>= 64 bytes) compressed (RSV1 = 1)
    let compressible = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    buf.clear();
    let r_comp1 = comp.compress_message_or_bypass(Opcode::Text, compressible, &mut buf).unwrap();
    assert!(r_comp1.compressed && r_comp1.len < compressible.len());
    let mut plain = Vec::new();
    let pn = decomp.decompress_message(Opcode::Text, &buf, &mut plain).unwrap();
    assert_eq!(&plain[..pn], compressible);

    // 3. Incompressible high-entropy payload (>= 64 bytes):
    //    - Under active context takeover, stays compressed (RSV1 = 1) to keep sender/receiver LZ77 state synchronized.
    //    - Under no_context_takeover, bypassed uncompressed (RSV1 = 0).
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut incompressible = Vec::with_capacity(256);
    for _ in 0..256 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        incompressible.push((state & 0xFF) as u8);
    }
    buf.clear();
    let r_incomp = comp.compress_message_or_bypass(Opcode::Binary, &incompressible, &mut buf).unwrap();
    assert!(r_incomp.compressed);
    plain.clear();
    let pn_incomp = decomp.decompress_message(Opcode::Binary, &buf, &mut plain).unwrap();
    assert_eq!(&plain[..pn_incomp], incompressible.as_slice());

    let nct_cfg = PerMessageDeflateConfig::new().with_server_no_context_takeover(true);
    let mut nct_comp = ws_message_compressor(&nct_cfg, WsRole::Server).with_min_compress_size(64);
    buf.clear();
    let r_bypass = nct_comp.compress_message_or_bypass(Opcode::Binary, &incompressible, &mut buf).unwrap();
    assert_eq!(r_bypass, CompressedMessage { len: incompressible.len(), compressed: false });
    assert_eq!(buf.as_slice(), incompressible.as_slice());

    // 4. Subsequent compressed message STILL decodes cleanly with synchronized context takeover!
    let next_msg = b"hello world hello world hello world hello world hello world hello world hello world";
    buf.clear();
    let r_comp2 = comp.compress_message_or_bypass(Opcode::Text, next_msg, &mut buf).unwrap();
    assert!(r_comp2.compressed);
    plain.clear();
    let pn2 = decomp.decompress_message(Opcode::Text, &buf, &mut plain).unwrap();
    assert_eq!(&plain[..pn2], next_msg);
}

#[test]
fn ws_deflate_bomb_ratio_protection_and_close_handshake_e2e() {
    // 1. Real DEFLATE decompression bomb caught by expansion-ratio guard
    let cfg = PerMessageDeflateConfig::new();
    let mut comp = ws_message_compressor(&cfg, WsRole::Client).with_min_compress_size(0);
    let mut decomp = ws_message_decompressor(&cfg, WsRole::Server, 4 * 1024 * 1024).with_max_compression_ratio(20).with_compression_ratio_floor(1024);

    let bomb_plain = vec![b'A'; 64 * 1024];
    let mut bomb_wire = Vec::new();
    let bwn = comp.compress_message(Opcode::Binary, &bomb_plain, &mut bomb_wire).unwrap();
    assert!(bwn < 512, "64 KiB of 'A' should compress to < 512 bytes, got {bwn}");

    let mut out = Vec::new();
    assert_eq!(decomp.decompress_message(Opcode::Binary, &bomb_wire[..bwn], &mut out), Err(WsFrameError::PayloadTooLarge));

    // 2. Full framed compressed message + RFC 6455 Close handshake end-to-end
    let mask = [0xDE, 0xAD, 0xBE, 0xEF];
    let mut server_dec = WsFrameDecoder::new(WsFrameConfig::new(WsRole::Server).with_permessage_deflate(cfg).with_enforce_close_handshake(true));
    assert_eq!(server_dec.close_state(), WsCloseState::Open);

    let text = b"End-to-end WebSocket permessage-deflate message repeated repeated repeated repeated!";
    let mut comp_payload = Vec::new();
    let res = comp.compress_message_or_bypass(Opcode::Text, text, &mut comp_payload).unwrap();
    assert!(res.compressed);

    let hdr = FrameHeader::new(true, Opcode::Text, res.len as u64).with_rsv1(res.compressed).with_mask(Some(mask));
    let mut frame_wire = [0u8; 256];
    let hlen = hdr.encode(&mut SliceSink::new(&mut frame_wire)).unwrap();
    let FrameHeaderStatus::Complete(decoded_hdr, _) = server_dec.decode_header(&frame_wire[..hlen]).unwrap() else { panic!("expected complete") };
    assert!(decoded_hdr.rsv1);
    server_dec.validate_payload_chunk(&decoded_hdr, &comp_payload, true).unwrap();

    let mut server_decomp = ws_message_decompressor(&cfg, WsRole::Server, 64 * 1024);
    let mut plain_out = Vec::new();
    let pn = server_decomp.decompress_message(decoded_hdr.opcode, &comp_payload, &mut plain_out).unwrap();
    assert_eq!(&plain_out[..pn], text);

    // Client sends Close(1000, "done"), server decodes, rejects post-Close data, echoes Close -> Closed
    let mut close_hdr_buf = [0u8; 16];
    let close_payload = [0x03u8, 0xE8, b'd', b'o', b'n', b'e'];
    let chdr = FrameHeader::new(true, Opcode::Close, close_payload.len() as u64).with_mask(Some(mask));
    let chlen = chdr.encode(&mut SliceSink::new(&mut close_hdr_buf)).unwrap();
    let FrameHeaderStatus::Complete(dh_close, _) = server_dec.decode_header(&close_hdr_buf[..chlen]).unwrap() else { panic!("expected close") };
    let mut masked_close = close_payload;
    apply_mask(mask, &mut masked_close);
    apply_mask(mask, &mut masked_close);
    server_dec.validate_payload_chunk(&dh_close, &masked_close, true).unwrap();
    assert_eq!(server_dec.close_state(), WsCloseState::CloseReceived);

    // Post-Close data frame is rejected
    assert_eq!(server_dec.decode_header(&frame_wire[..hlen]), Err(WsFrameError::ConnectionClosed));

    // Server echoes Close -> Closed
    let mut echo_wire = [0u8; 16];
    let elen = server_dec.encode_echo_close(None, &mut SliceSink::new(&mut echo_wire)).unwrap();
    assert_eq!(server_dec.close_state(), WsCloseState::Closed);
    let FrameHeaderStatus::Complete(ehdr, ehlen) = FrameHeader::decode(&echo_wire[..elen], false).unwrap() else { panic!("expected echo close") };
    assert_eq!((ehdr.opcode, ehdr.mask), (Opcode::Close, None));
    assert_eq!(parse_close_payload(&echo_wire[ehlen..elen]), Ok(Some((1000, ""))));
}
