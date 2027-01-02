//! Wave 130 performance, memory, binary-size, and competitor-parity regression tests for `marbhttp-body`.
#![forbid(unsafe_code)]

use marbhttp_body::{decode_chunked_in_place, decode_chunked_with_trailers_policy, BodyConfig, BodyError, Framing, InPlaceDecoded};

#[cfg(feature = "alloc")]
fn run_codec_all<C: marbhttp_body::codec::StreamCodec>(mut codec: C, input: &[u8]) -> Result<Vec<u8>, marbhttp_body::codec::CodecError> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let mut pos = 0;
    loop {
        let p = codec.process(&input[pos..], &mut buf, true)?;
        pos += p.consumed;
        out.extend_from_slice(&buf[..p.produced]);
        if p.finished {
            break;
        }
        assert!(p.consumed > 0 || p.produced > 0, "codec stalled");
    }
    Ok(out)
}

#[cfg(feature = "alloc")]
fn run_codec_1byte<C: marbhttp_body::codec::StreamCodec>(mut codec: C, input: &[u8]) -> Result<Vec<u8>, marbhttp_body::codec::CodecError> {
    let mut out = Vec::new();
    let mut buf = [0u8; 17];
    let mut pos = 0;
    while pos < input.len() {
        let p = codec.process(&input[pos..pos + 1], &mut buf, false)?;
        pos += p.consumed;
        out.extend_from_slice(&buf[..p.produced]);
        if p.finished {
            break;
        }
    }
    while !codec.is_finished() {
        let p = codec.process(&[], &mut buf, true)?;
        out.extend_from_slice(&buf[..p.produced]);
        if p.finished {
            break;
        }
        assert!(p.produced > 0, "codec stalled at eof");
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Item 1: WebSocket raw-deflate & sync-flush fast paths
// ---------------------------------------------------------------------------

#[cfg(feature = "deflate")]
#[test]
fn ws_deflate_sync_flush_and_context_takeover_roundtrips() {
    use marbhttp_body::codec::{CompressionLevel, DeflateDecoder, DeflateEncoder, StreamCodec};
    use marbhttp_body::{WsRawDeflateCompressor, WsRawDeflateDecompressor};
    use marbhttp_header_secure::websocket::{WsDeflateCompressor, WsDeflateDecompressor};

    for no_ctx_takeover in [false, true] {
        let mut comp = WsRawDeflateCompressor::with_level(CompressionLevel::Default);
        let mut decomp = WsRawDeflateDecompressor::new();
        if no_ctx_takeover {
            comp.reset();
            decomp.reset();
        }

        let messages: Vec<Vec<u8>> = vec![
            b"hello world".to_vec(),
            b"{\"type\":\"ping\",\"seq\":1,\"payload\":\"hello world\"}".to_vec(),
            b"{\"type\":\"pong\",\"seq\":2,\"payload\":\"hello world\"}".to_vec(),
            b"a".repeat(512),
            (0..8192).map(|i| b"0123456789abcdef"[i % 16]).collect(),
            b"tiny".to_vec(),
            Vec::new(),
            (0..40_000).map(|i| ((i * 31 + 7) % 251) as u8).collect(),
        ];

        for (idx, msg) in messages.iter().enumerate() {
            let mut wire = Vec::new();
            for chunk in msg.chunks(1024) {
                comp.compress_chunk(chunk, &mut wire).unwrap();
            }
            comp.finish_message(&mut wire).unwrap();

            let mut decoded = Vec::new();
            for chunk in wire.chunks(512) {
                decomp.decompress_chunk(chunk, &mut decoded).unwrap();
            }
            decomp.finish_message(&mut decoded).unwrap();
            assert_eq!(decoded, *msg, "mismatch at msg {idx} (no_ctx_takeover={no_ctx_takeover})");
            if no_ctx_takeover {
                comp.reset();
                decomp.reset();
            }
        }
    }

    // Verify DeflateEncoder::sync_flush on fresh small message + second message with retained history.
    let mut enc = DeflateEncoder::with_level(CompressionLevel::Default);
    let mut out1 = vec![0u8; 256];
    let p1 = enc.process(b"{\"event\":\"subscribe\",\"channel\":\"orders\"}", &mut out1, false).unwrap();
    assert_eq!(p1.consumed, 40);
    let mut flushed = out1[..p1.produced].to_vec();
    loop {
        let mut tmp = [0u8; 128];
        let fp = enc.sync_flush(&mut tmp).unwrap();
        flushed.extend_from_slice(&tmp[..fp.produced]);
        if fp.finished {
            break;
        }
    }
    assert!(flushed.ends_with(&[0x00, 0x00, 0xFF, 0xFF]));

    let p2 = enc.process(b"{\"event\":\"subscribe\",\"channel\":\"trades\"}", &mut out1, true).unwrap();
    assert_eq!(p2.consumed, 40);
    flushed.extend_from_slice(&out1[..p2.produced]);
    while !enc.is_finished() {
        let mut tmp = [0u8; 128];
        let p = enc.process(&[], &mut tmp, true).unwrap();
        flushed.extend_from_slice(&tmp[..p.produced]);
    }
    let decoded = run_codec_all(DeflateDecoder::new(), &flushed).unwrap();
    assert_eq!(decoded, b"{\"event\":\"subscribe\",\"channel\":\"orders\"}{\"event\":\"subscribe\",\"channel\":\"trades\"}");
}

// ---------------------------------------------------------------------------
// Item 2: RFC 9842 Shared Dictionaries (Brotli lazy init & ZstdSharedDictionary)
// ---------------------------------------------------------------------------

#[cfg(feature = "brotli")]
#[test]
fn brotli_shared_dictionary_lazy_init_and_dcb_reuse() {
    use marbhttp_body::codec::{BrotliSharedDictionary, CompressionLevel, DcbDecoder, DcbEncoder};

    let dict_bytes = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: public, max-age=3600\r\n{\"status\":\"ok\",\"items\":[{\"id\":1,\"name\":\"widget\"}]}".repeat(8);
    let dict = BrotliSharedDictionary::new(&dict_bytes).unwrap();

    let payload = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{\"status\":\"ok\",\"items\":[{\"id\":42,\"name\":\"widget\"}]}";
    let encoded1 = run_codec_all(DcbEncoder::with_level(dict.clone(), CompressionLevel::Default), payload).unwrap();
    let encoded2 = run_codec_all(DcbEncoder::with_level(dict.clone(), CompressionLevel::Default), payload).unwrap();
    assert_eq!(encoded1, encoded2);
    assert!(encoded1.len() < payload.len() + 36, "dictionary should compress payload");

    let dec1 = run_codec_all(DcbDecoder::new(dict.clone()), &encoded1).unwrap();
    let dec2 = run_codec_1byte(DcbDecoder::new(dict), &encoded1).unwrap();
    assert_eq!(dec1, payload);
    assert_eq!(dec2, payload);
}

#[cfg(feature = "zstd")]
#[test]
fn zstd_shared_dictionary_dcz_and_transcoder_reuse() {
    use marbhttp_body::codec::{CompressionLevel, ContentEncoding, DczDecoder, DczEncoder, DecompressionGuardConfig, ZstdSharedDictionary};
    use marbhttp_body::{ContentTranscoder, HeaderUpdates, TranscodeAction, TranscodePlan};

    let dict_bytes = b"{\"api_version\":\"2026-01\",\"region\":\"us-west-2\",\"service\":\"payments\",\"currency\":\"USD\",\"status\":\"settled\"}".repeat(16);
    let shared = ZstdSharedDictionary::from_raw(&dict_bytes).unwrap();
    assert_eq!(shared.as_bytes(), dict_bytes.as_slice());
    assert_eq!(shared.dict_id(), None);

    let payload = b"{\"api_version\":\"2026-01\",\"region\":\"us-west-2\",\"service\":\"payments\",\"currency\":\"USD\",\"status\":\"settled\",\"amount\":1999}";
    let encoded = run_codec_all(DczEncoder::from_shared_dictionary(shared.clone(), CompressionLevel::Default), payload).unwrap();
    assert_eq!(&encoded[8..40], &shared.sha256());

    let decoded = run_codec_all(DczDecoder::from_shared_dictionary(shared.clone()), &encoded).unwrap();
    assert_eq!(decoded, payload);

    let decoded_win = run_codec_1byte(DczDecoder::from_shared_dictionary_with_max_window(shared.clone(), 1024 * 1024), &encoded).unwrap();
    assert_eq!(decoded_win, payload);

    // Transcode dcz -> identity using prebuilt ZstdSharedDictionary.
    let decode_plan = TranscodePlan {
        origin: ContentEncoding::Dcz,
        target: ContentEncoding::Identity,
        action: TranscodeAction::Decode(ContentEncoding::Dcz),
        headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
    };
    let tc_dec = ContentTranscoder::from_plan_with_dcz_shared(&decode_plan, shared.clone(), CompressionLevel::Default, DecompressionGuardConfig::new()).unwrap();
    assert_eq!(run_codec_all(tc_dec, &encoded).unwrap(), payload);

    // Transcode identity -> dcz using prebuilt ZstdSharedDictionary.
    let encode_plan = TranscodePlan {
        origin: ContentEncoding::Identity,
        target: ContentEncoding::Dcz,
        action: TranscodeAction::Encode(ContentEncoding::Dcz),
        headers: HeaderUpdates { content_encoding: Some("dcz"), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
    };
    let tc_enc = ContentTranscoder::from_plan_with_dcz_shared(&encode_plan, shared.clone(), CompressionLevel::Default, DecompressionGuardConfig::new()).unwrap();
    let re_encoded = run_codec_all(tc_enc, payload).unwrap();
    assert_eq!(run_codec_all(DczDecoder::from_shared_dictionary(shared), &re_encoded).unwrap(), payload);
}

// ---------------------------------------------------------------------------
// Item 3: BodyWriter trailers, FormWriter::fields, FormEncoder escaped, MultipartWriter::finish
// ---------------------------------------------------------------------------

#[cfg(feature = "std")]
#[test]
fn body_form_and_multipart_writers_staged_paths() {
    use marbhttp_body::form::{collect_form_bounded, FormConfig, FormDecoder, FormEncoder, FormWriter};
    use marbhttp_body::io::BodyWriter;
    use marbhttp_body::multipart::MultipartWriter;
    use marbhttp_body::BodyEncoder;
    use std::io::Write;

    // BodyWriter::finish_with_trailers
    let mut bw = BodyWriter::new(Vec::<u8>::new(), BodyEncoder::new(Framing::Chunked));
    bw.write_all(b"chunk-payload").unwrap();
    let trailers_in: [(&[u8], &[u8]); 2] = [(b"X-Checksum", b"abc123"), (b"X-Count", b"1")];
    let wire = bw.finish_with_trailers(trailers_in).unwrap();
    let mut body = Vec::new();
    let decoded = decode_chunked_with_trailers_policy(&wire, &BodyConfig::default(), |d| body.extend_from_slice(d)).unwrap();
    assert_eq!(body, b"chunk-payload");
    assert_eq!(decoded.trailers, b"X-Checksum: abc123\r\nX-Count: 1\r\n");

    // FormWriter::fields + tiered escaped FormEncoder::write_field_vectored
    let v_med = "x & y = z%20".repeat(30);
    let v_big = "a+b/c?d#e".repeat(250);
    let mut fw = FormWriter::new(Vec::<u8>::new(), FormEncoder::new());
    fw.fields([(&b"a"[..], &b"hello world!"[..]), (&b"b"[..], v_med.as_bytes()), (&b"c"[..], v_big.as_bytes())]).unwrap();
    let form_bytes = fw.into_inner();
    let mut fdec = FormDecoder::new(FormConfig::default());
    let pairs = collect_form_bounded(&mut fdec, &form_bytes, 64 * 1024).unwrap();
    assert_eq!(pairs.len(), 3);
    assert_eq!((pairs[0].0.as_slice(), pairs[0].1.as_slice()), (&b"a"[..], &b"hello world!"[..]));
    assert_eq!((pairs[1].0.as_slice(), pairs[1].1.as_slice()), (&b"b"[..], v_med.as_bytes()));
    assert_eq!((pairs[2].0.as_slice(), pairs[2].1.as_slice()), (&b"c"[..], v_big.as_bytes()));

    let mut direct_out = Vec::new();
    let mut fe = FormEncoder::new();
    fe.write_field_vectored(b"key with spaces", b"val&1=2+3", &mut direct_out).unwrap();
    assert_eq!(direct_out, b"key+with+spaces=val%261%3D2%2B3");

    // MultipartWriter::finish (short boundary stack fast path)
    let mut mw = MultipartWriter::new(Vec::<u8>::new(), b"----short-bnd").unwrap();
    mw.write_form_field(b"field", b"value").unwrap();
    let mp = mw.finish().unwrap();
    assert!(mp.ends_with(b"\r\n------short-bnd--\r\n"));
}

// ---------------------------------------------------------------------------
// Item 4: CodecReader, CodecWriter, and Body::recycle_data
// ---------------------------------------------------------------------------

#[cfg(feature = "std")]
#[test]
fn codec_reader_zero_realloc_and_writer_identity_fast_path() {
    use marbhttp_body::body::{Body, BodyFrame, Collect};
    use marbhttp_body::codec::{CodecBody, CodecReader, CodecWriter, IdentityCodec};
    use marbhttp_body::io::{BodyReader, BodyStreamReader, BodyWriter, ReadBody};
    use marbhttp_body::{BodyDecoder, BodyEncoder};
    use std::io::{Cursor, Read, Write};

    // CodecWriter identity fast path
    let mut cw = CodecWriter::<_, _, 8192>::new(Vec::<u8>::new(), IdentityCodec::new());
    let payload = vec![b'k'; 20_000];
    cw.write_all(&payload).unwrap();
    let out = cw.finish().unwrap();
    assert_eq!(out, payload);

    // CodecReader::read_to_end with exact pre-allocated capacity must not reallocate on EOF!
    let exact_len = 32_768;
    let src = vec![0x5Au8; exact_len];
    let mut cr = CodecReader::<_, _, 8192>::new(Cursor::new(src.as_slice()), IdentityCodec::new());
    let mut dst = Vec::with_capacity(exact_len);
    let initial_ptr = dst.as_ptr();
    let n = cr.read_to_end(&mut dst).unwrap();
    assert_eq!(n, exact_len);
    assert_eq!(dst.len(), exact_len);
    assert_eq!(dst.capacity(), exact_len, "read_to_end must not over-allocate on EOF");
    assert_eq!(dst.as_ptr(), initial_ptr, "read_to_end must not reallocate exact-capacity Vec");

    // Body::recycle_data across ReadBody -> CodecBody -> Collect
    let big = vec![0x33u8; 64 * 1024];
    let rb = ReadBody::<_, 4096>::new(Cursor::new(big.as_slice()));
    let cb = CodecBody::<_, _, 4096>::new(rb, IdentityCodec::new());
    let collected = Collect::new(cb).collect().unwrap();
    assert_eq!(collected.body, big);

    // Body::recycle_data through BodyReader -> BodyStreamReader
    let br = BodyReader::<_, _, 4096>::new(Cursor::new(big.as_slice()), BodyDecoder::new(Framing::ContentLength(big.len() as u64), BodyConfig::default()).unwrap());
    let mut bsr = BodyStreamReader::new(br);
    let mut read_back = Vec::new();
    bsr.read_to_end(&mut read_back).unwrap();
    assert_eq!(read_back, big);

    // Body::recycle_data through BodyWriter::write_body
    let rb2 = ReadBody::<_, 4096>::new(Cursor::new(big.as_slice()));
    let bw = BodyWriter::new(Vec::<u8>::new(), BodyEncoder::new(Framing::ContentLength(big.len() as u64)));
    assert_eq!(bw.write_body(rb2).unwrap(), big);

    // Verify ReadBody directly recycles the exact same Vec allocation across frames!
    let mut rb3 = ReadBody::<_, 4096>::with_exact_len(Cursor::new(big.as_slice()), big.len() as u64);
    let f1 = match rb3.next_frame().unwrap().unwrap() {
        BodyFrame::Data(v) => v,
        BodyFrame::Trailers(_) => panic!("unexpected trailers"),
    };
    let ptr1 = f1.as_ptr();
    rb3.recycle_data(f1);
    let f2 = match rb3.next_frame().unwrap().unwrap() {
        BodyFrame::Data(v) => v,
        BodyFrame::Trailers(_) => panic!("unexpected trailers"),
    };
    assert_eq!(f2.as_ptr(), ptr1, "ReadBody::recycle_data must reuse the exact Vec buffer");
}

// ---------------------------------------------------------------------------
// Item 5: De-monomorphized chunked decoding (>102,400 B checked + in-place uniform/non-uniform)
// ---------------------------------------------------------------------------

#[test]
fn chunked_checked_large_and_in_place_regressions() {
    // Build a >120 KiB uniform chunked body with trailers to exercise decode_chunked_driver_checked_core.
    let mut wire = Vec::new();
    let mut expected = Vec::new();
    for i in 0..2000u32 {
        let block = [(i % 251) as u8; 64];
        wire.extend_from_slice(b"40\r\n");
        wire.extend_from_slice(&block);
        wire.extend_from_slice(b"\r\n");
        expected.extend_from_slice(&block);
    }
    wire.extend_from_slice(b"0\r\nX-Big: yes\r\n\r\n");
    assert!(wire.len() >= 102_400);

    let cfg = BodyConfig::default();
    let mut out = Vec::new();
    let decoded = decode_chunked_with_trailers_policy(&wire, &cfg, |d| out.extend_from_slice(d)).unwrap();
    assert_eq!(decoded.consumed, wire.len());
    assert_eq!(out, expected);
    assert_eq!(decoded.trailers, b"X-Big: yes\r\n");

    // In-place oneshot decode on the same >120 KiB buffer (uniform run scanner).
    let mut in_place = wire.clone();
    let InPlaceDecoded { decoded_len, consumed, trailers_start, trailers_end } = decode_chunked_in_place(&mut in_place, &cfg).unwrap();
    assert_eq!(consumed, wire.len());
    assert_eq!(&in_place[..decoded_len], expected.as_slice());
    assert_eq!(&in_place[trailers_start..trailers_end], b"X-Big: yes\r\n");

    // Verify max_body limit is still enforced in scan_uniform_run_in_place.
    let mut limited_buf = wire.clone();
    let mut limited_cfg = BodyConfig::default();
    limited_cfg.max_body = 1000;
    let err = decode_chunked_in_place(&mut limited_buf, &limited_cfg).unwrap_err();
    assert_eq!(err, BodyError::BodyTooLarge);
}

// ---------------------------------------------------------------------------
// Item 6: Zstd & Brotli competitor parity
// ---------------------------------------------------------------------------

#[cfg(feature = "zstd")]
#[test]
fn zstd_rep_offsets_block_splitting_and_high_level_ratio() {
    use marbhttp_body::codec::{CompressionLevel, ZstdDecoder, ZstdEncoder};

    // 1. Interleaved 3-repeat-offset pattern.
    let mut rep_data = Vec::new();
    let a = b"alpha_record_key_001:";
    let b = b"beta_record_key_002::";
    let c = b"gamma_record_key_003:";
    for i in 0..200u32 {
        rep_data.extend_from_slice(a);
        rep_data.extend_from_slice(b);
        rep_data.extend_from_slice(c);
        rep_data.push(b'0' + (i % 10) as u8);
    }
    for lvl in [CompressionLevel::Fast, CompressionLevel::Default, CompressionLevel::Level(7), CompressionLevel::Best] {
        let enc = run_codec_all(ZstdEncoder::with_level(lvl), &rep_data).unwrap();
        let dec = run_codec_all(ZstdDecoder::new(), &enc).unwrap();
        assert_eq!(dec, rep_data);
    }

    // 2. Heterogeneous 32 KiB payload (exercises entropy-based block splitting at level >= 6).
    let mut hetero = Vec::with_capacity(32_768);
    for i in 0..16_384 {
        hetero.push(b"etaoinshrdlucmfwypvbgkqjxz \n"[i % 28]);
    }
    for i in 0..16_384 {
        hetero.push(128u8.wrapping_add(((i * 17 + (i >> 3)) % 64) as u8));
    }
    let enc_fast = run_codec_all(ZstdEncoder::with_level(CompressionLevel::Fast), &hetero).unwrap();
    let enc_best = run_codec_all(ZstdEncoder::with_level(CompressionLevel::Best), &hetero).unwrap();
    assert_eq!(run_codec_all(ZstdDecoder::new(), &enc_fast).unwrap(), hetero);
    assert_eq!(run_codec_all(ZstdDecoder::new(), &enc_best).unwrap(), hetero);
    assert!(enc_best.len() <= enc_fast.len(), "Best ({}) should be <= Fast ({})", enc_best.len(), enc_fast.len());
}

#[cfg(feature = "brotli")]
#[test]
fn brotli_distance_context_modeling_block_splitting_and_large_window_decode() {
    use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder, CodecError, CompressionLevel};

    // 1. Payload with heterogeneous sections (64 KiB) + mixed short/long matches to exercise distance context modeling & recursive block splitting.
    let mut data = Vec::with_capacity(70_000);
    for i in 0..400 {
        let s = format!("{{\"id\":{i},\"path\":\"/api/v1/users/{}/profile\",\"active\":true,\"role\":\"member\",\"tag\":\"ab{}\"}}\n", i % 17, i % 9);
        data.extend_from_slice(s.as_bytes());
    }
    for i in 0..32_768 {
        data.push(192u8.wrapping_add(((i * 13 + (i >> 4)) % 32) as u8));
    }
    for lvl in [CompressionLevel::Fast, CompressionLevel::Default, CompressionLevel::Level(7), CompressionLevel::Best] {
        let enc = run_codec_all(BrotliEncoder::with_level(lvl), &data).unwrap();
        let dec = run_codec_all(BrotliDecoder::new(), &enc).unwrap_or_else(|e| panic!("brotli decode failed at {lvl:?}: {e:?}"));
        assert_eq!(dec, data, "brotli roundtrip failed at {lvl:?}");
        if matches!(lvl, CompressionLevel::Best) {
            let dec1 = run_codec_1byte(BrotliDecoder::new(), &enc).unwrap();
            assert_eq!(dec1, data, "brotli 1-byte streaming roundtrip failed at Best");
        }
    }

    // 2. Large Window Brotli decode (wbits = 25):
    fn build_large_window_brotli(wbits: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut bit_buf = 0u64;
        let mut bit_len = 0u32;
        fn push_bits(out: &mut Vec<u8>, bit_buf: &mut u64, bit_len: &mut u32, val: u64, nb: u32) {
            *bit_buf |= val << *bit_len;
            *bit_len += nb;
            while *bit_len >= 8 {
                out.push((*bit_buf & 0xFF) as u8);
                *bit_buf >>= 8;
                *bit_len -= 8;
            }
        }
        // Large window header: 1 (1b) | 000 (3b) | 001 (3b) | wbits (6b)
        push_bits(&mut out, &mut bit_buf, &mut bit_len, 1, 1);
        push_bits(&mut out, &mut bit_buf, &mut bit_len, 0, 3);
        push_bits(&mut out, &mut bit_buf, &mut bit_len, 1, 3);
        push_bits(&mut out, &mut bit_buf, &mut bit_len, u64::from(wbits), 6);
        // Uncompressed meta-block
        push_bits(&mut out, &mut bit_buf, &mut bit_len, 0, 1); // ISLAST = 0
        push_bits(&mut out, &mut bit_buf, &mut bit_len, 0, 2); // MNIBBLES = 4
        push_bits(&mut out, &mut bit_buf, &mut bit_len, (payload.len() - 1) as u64, 16);
        push_bits(&mut out, &mut bit_buf, &mut bit_len, 1, 1); // ISUNCOMPRESSED = 1
        if bit_len > 0 {
            out.push((bit_buf & 0xFF) as u8);
            bit_buf = 0;
            bit_len = 0;
        }
        out.extend_from_slice(payload);
        // Empty last meta-block: ISLAST=1, ISLASTEMPTY=1
        push_bits(&mut out, &mut bit_buf, &mut bit_len, 0b11, 2);
        if bit_len > 0 {
            out.push((bit_buf & 0xFF) as u8);
        }
        out
    }

    let lw_payload = b"Large Window Brotli payload verified byte-for-byte!";
    let lw25 = build_large_window_brotli(25, lw_payload);
    // Default max window (16 MiB) must reject wbits=25 (32 MiB - 16) with DecompressedTooLarge.
    assert_eq!(run_codec_all(BrotliDecoder::new(), &lw25), Err(CodecError::DecompressedTooLarge));
    // With 32 MiB max window, both oneshot and 1-byte streaming must succeed!
    let dec25 = run_codec_all(BrotliDecoder::with_max_window_bytes(32 * 1024 * 1024), &lw25).unwrap();
    assert_eq!(dec25, lw_payload);
    let dec25_1b = run_codec_1byte(BrotliDecoder::with_max_window_bytes(32 * 1024 * 1024), &lw25).unwrap();
    assert_eq!(dec25_1b, lw_payload);

    // Invalid Large Window wbits (e.g. lw = 31 > 30 or lw = 9 < 10) must fail with InvalidData.
    let lw_bad_hi = build_large_window_brotli(31, lw_payload);
    assert_eq!(run_codec_all(BrotliDecoder::with_max_window_bytes(usize::MAX), &lw_bad_hi), Err(CodecError::InvalidData));
    let lw_bad_lo = build_large_window_brotli(9, lw_payload);
    assert_eq!(run_codec_all(BrotliDecoder::with_max_window_bytes(usize::MAX), &lw_bad_lo), Err(CodecError::InvalidData));
}
