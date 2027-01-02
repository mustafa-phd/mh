//! Wave 131-E RFC 9842 `dcb`/`dcz` transcoding & decompression-bomb tests for `marbhttp-body`.
#![forbid(unsafe_code)]

#[cfg(any(feature = "brotli", feature = "zstd"))]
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

#[cfg(feature = "brotli")]
#[test]
fn dcb_from_plan_all_actions_and_rejections() {
    use marbhttp_body::codec::{BrotliSharedDictionary, CodecError, CompressionLevel, ContentEncoding, ContentTranscoder, DcbDecoder, DcbEncoder, DecompressionGuardConfig};
    use marbhttp_body::{HeaderUpdates, TranscodeAction, TranscodePlan};

    let dict_bytes = b"{\"service\":\"edge\",\"region\":\"us-east-1\",\"currency\":\"USD\",\"tier\":\"enterprise\"}".repeat(16);
    let dict = BrotliSharedDictionary::new(&dict_bytes).unwrap();
    let payload = b"{\"service\":\"edge\",\"region\":\"us-east-1\",\"currency\":\"USD\",\"tier\":\"enterprise\",\"amount\":9900}".repeat(8);
    let guard = DecompressionGuardConfig::new();

    // 1. Encode: identity -> dcb
    let enc_plan = TranscodePlan {
        origin: ContentEncoding::Identity,
        target: ContentEncoding::Dcb,
        action: TranscodeAction::Encode(ContentEncoding::Dcb),
        headers: HeaderUpdates { content_encoding: Some("dcb"), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
    };
    let enc_tx = ContentTranscoder::from_plan_with_dcb(&enc_plan, dict.clone(), CompressionLevel::Fast, guard).unwrap();
    let dcb_wire = run_codec_all(enc_tx, &payload).unwrap();
    assert_eq!(run_codec_all(DcbDecoder::new(dict.clone()), &dcb_wire).unwrap(), payload);

    // 2. PassThrough: dcb -> dcb (bytes pass unmodified)
    let pt_plan = TranscodePlan {
        origin: ContentEncoding::Dcb,
        target: ContentEncoding::Dcb,
        action: TranscodeAction::PassThrough(ContentEncoding::Dcb),
        headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: false, remove_content_length: false, weaken_etag: false },
    };
    let pt_tx = ContentTranscoder::from_plan_with_dcb(&pt_plan, dict.clone(), CompressionLevel::Fast, guard).unwrap();
    assert!(pt_tx.is_pass_through());
    assert_eq!(run_codec_all(pt_tx, &dcb_wire).unwrap(), dcb_wire);

    // 3. Decode: dcb -> identity
    let dec_plan = TranscodePlan {
        origin: ContentEncoding::Dcb,
        target: ContentEncoding::Identity,
        action: TranscodeAction::Decode(ContentEncoding::Dcb),
        headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
    };
    let dec_tx = ContentTranscoder::from_plan_with_dcb(&dec_plan, dict.clone(), CompressionLevel::Fast, guard).unwrap();
    assert_eq!(run_codec_all(dec_tx, &dcb_wire).unwrap(), payload);

    // 4. Transcode (both directions) with gzip when deflate is enabled
    #[cfg(feature = "deflate")]
    {
        use marbhttp_body::codec::{GzipDecoder, GzipEncoder};
        let gz_wire = run_codec_all(GzipEncoder::with_level(CompressionLevel::Fast), &payload).unwrap();

        let to_dcb_plan = TranscodePlan {
            origin: ContentEncoding::Gzip,
            target: ContentEncoding::Dcb,
            action: TranscodeAction::Transcode { from: ContentEncoding::Gzip, to: ContentEncoding::Dcb },
            headers: HeaderUpdates { content_encoding: Some("dcb"), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
        };
        let to_dcb_tx = ContentTranscoder::from_plan_with_dcb(&to_dcb_plan, dict.clone(), CompressionLevel::Fast, guard).unwrap();
        let transcoded_dcb = run_codec_all(to_dcb_tx, &gz_wire).unwrap();
        assert_eq!(run_codec_all(DcbDecoder::new(dict.clone()), &transcoded_dcb).unwrap(), payload);

        let from_dcb_plan = TranscodePlan {
            origin: ContentEncoding::Dcb,
            target: ContentEncoding::Gzip,
            action: TranscodeAction::Transcode { from: ContentEncoding::Dcb, to: ContentEncoding::Gzip },
            headers: HeaderUpdates { content_encoding: Some("gzip"), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
        };
        let from_dcb_tx = ContentTranscoder::from_plan_with_dcb(&from_dcb_plan, dict.clone(), CompressionLevel::Fast, guard).unwrap();
        let transcoded_gz = run_codec_all(from_dcb_tx, &dcb_wire).unwrap();
        assert_eq!(run_codec_all(GzipDecoder::new(), &transcoded_gz).unwrap(), payload);
    }

    // 5. Rejected mismatched plans (e.g. dcz action passed to from_plan_with_dcb)
    let bad_plan = TranscodePlan {
        origin: ContentEncoding::Dcz,
        target: ContentEncoding::Identity,
        action: TranscodeAction::Decode(ContentEncoding::Dcz),
        headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
    };
    assert_eq!(ContentTranscoder::from_plan_with_dcb(&bad_plan, dict.clone(), CompressionLevel::Fast, guard).unwrap_err(), CodecError::UnsupportedEncoding);

    // Sanity check direct DcbEncoder roundtrip
    let direct_wire = run_codec_all(DcbEncoder::with_level(dict.clone(), CompressionLevel::Fast), &payload).unwrap();
    assert_eq!(run_codec_all(DcbDecoder::new(dict), &direct_wire).unwrap(), payload);
}

#[cfg(feature = "zstd")]
#[test]
fn dcz_from_plan_all_actions_and_rejections() {
    use marbhttp_body::codec::{CodecError, CompressionLevel, ContentEncoding, ContentTranscoder, DczDecoder, DecompressionGuardConfig, ZstdSharedDictionary};
    use marbhttp_body::{HeaderUpdates, TranscodeAction, TranscodePlan};

    let dict_bytes = b"{\"service\":\"edge\",\"region\":\"eu-west-1\",\"currency\":\"EUR\",\"tier\":\"enterprise\"}".repeat(16);
    let shared = ZstdSharedDictionary::from_raw(&dict_bytes).unwrap();
    let payload = b"{\"service\":\"edge\",\"region\":\"eu-west-1\",\"currency\":\"EUR\",\"tier\":\"enterprise\",\"amount\":4200}".repeat(8);
    let guard = DecompressionGuardConfig::new();

    // 1. Encode: identity -> dcz (both raw bytes and shared dictionary variants)
    let enc_plan = TranscodePlan {
        origin: ContentEncoding::Identity,
        target: ContentEncoding::Dcz,
        action: TranscodeAction::Encode(ContentEncoding::Dcz),
        headers: HeaderUpdates { content_encoding: Some("dcz"), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
    };
    let dcz_wire = run_codec_all(ContentTranscoder::from_plan_with_dcz(&enc_plan, &dict_bytes, CompressionLevel::Fast, guard).unwrap(), &payload).unwrap();
    let dcz_wire_shared = run_codec_all(ContentTranscoder::from_plan_with_dcz_shared(&enc_plan, shared.clone(), CompressionLevel::Fast, guard).unwrap(), &payload).unwrap();
    assert_eq!(run_codec_all(DczDecoder::new(&dict_bytes).unwrap(), &dcz_wire).unwrap(), payload);
    assert_eq!(run_codec_all(DczDecoder::from_shared_dictionary(shared.clone()), &dcz_wire_shared).unwrap(), payload);

    // 2. PassThrough: dcz -> dcz
    let pt_plan = TranscodePlan {
        origin: ContentEncoding::Dcz,
        target: ContentEncoding::Dcz,
        action: TranscodeAction::PassThrough(ContentEncoding::Dcz),
        headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: false, remove_content_length: false, weaken_etag: false },
    };
    let pt_raw = ContentTranscoder::from_plan_with_dcz(&pt_plan, &dict_bytes, CompressionLevel::Fast, guard).unwrap();
    let pt_shared = ContentTranscoder::from_plan_with_dcz_shared(&pt_plan, shared.clone(), CompressionLevel::Fast, guard).unwrap();
    assert!(pt_raw.is_pass_through());
    assert!(pt_shared.is_pass_through());
    assert_eq!(run_codec_all(pt_raw, &dcz_wire).unwrap(), dcz_wire);
    assert_eq!(run_codec_all(pt_shared, &dcz_wire_shared).unwrap(), dcz_wire_shared);

    // 3. Decode: dcz -> identity
    let dec_plan = TranscodePlan {
        origin: ContentEncoding::Dcz,
        target: ContentEncoding::Identity,
        action: TranscodeAction::Decode(ContentEncoding::Dcz),
        headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
    };
    assert_eq!(run_codec_all(ContentTranscoder::from_plan_with_dcz(&dec_plan, &dict_bytes, CompressionLevel::Fast, guard).unwrap(), &dcz_wire).unwrap(), payload);
    assert_eq!(run_codec_all(ContentTranscoder::from_plan_with_dcz_shared(&dec_plan, shared.clone(), CompressionLevel::Fast, guard).unwrap(), &dcz_wire_shared).unwrap(), payload);

    // 4. Transcode (both directions) with gzip when deflate is enabled
    #[cfg(feature = "deflate")]
    {
        use marbhttp_body::codec::{GzipDecoder, GzipEncoder};
        let gz_wire = run_codec_all(GzipEncoder::with_level(CompressionLevel::Fast), &payload).unwrap();

        let to_dcz_plan = TranscodePlan {
            origin: ContentEncoding::Gzip,
            target: ContentEncoding::Dcz,
            action: TranscodeAction::Transcode { from: ContentEncoding::Gzip, to: ContentEncoding::Dcz },
            headers: HeaderUpdates { content_encoding: Some("dcz"), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
        };
        let out_raw = run_codec_all(ContentTranscoder::from_plan_with_dcz(&to_dcz_plan, &dict_bytes, CompressionLevel::Fast, guard).unwrap(), &gz_wire).unwrap();
        let out_shared = run_codec_all(ContentTranscoder::from_plan_with_dcz_shared(&to_dcz_plan, shared.clone(), CompressionLevel::Fast, guard).unwrap(), &gz_wire).unwrap();
        assert_eq!(run_codec_all(DczDecoder::new(&dict_bytes).unwrap(), &out_raw).unwrap(), payload);
        assert_eq!(run_codec_all(DczDecoder::from_shared_dictionary(shared.clone()), &out_shared).unwrap(), payload);

        let from_dcz_plan = TranscodePlan {
            origin: ContentEncoding::Dcz,
            target: ContentEncoding::Gzip,
            action: TranscodeAction::Transcode { from: ContentEncoding::Dcz, to: ContentEncoding::Gzip },
            headers: HeaderUpdates { content_encoding: Some("gzip"), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
        };
        let gz_raw = run_codec_all(ContentTranscoder::from_plan_with_dcz(&from_dcz_plan, &dict_bytes, CompressionLevel::Fast, guard).unwrap(), &dcz_wire).unwrap();
        let gz_shared = run_codec_all(ContentTranscoder::from_plan_with_dcz_shared(&from_dcz_plan, shared.clone(), CompressionLevel::Fast, guard).unwrap(), &dcz_wire_shared).unwrap();
        assert_eq!(run_codec_all(GzipDecoder::new(), &gz_raw).unwrap(), payload);
        assert_eq!(run_codec_all(GzipDecoder::new(), &gz_shared).unwrap(), payload);
    }

    // 5. Rejected mismatched plans (e.g. dcb action passed to from_plan_with_dcz / _shared)
    let bad_plan = TranscodePlan {
        origin: ContentEncoding::Dcb,
        target: ContentEncoding::Identity,
        action: TranscodeAction::Decode(ContentEncoding::Dcb),
        headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
    };
    assert_eq!(ContentTranscoder::from_plan_with_dcz(&bad_plan, &dict_bytes, CompressionLevel::Fast, guard).unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(ContentTranscoder::from_plan_with_dcz_shared(&bad_plan, shared, CompressionLevel::Fast, guard).unwrap_err(), CodecError::UnsupportedEncoding);
}

#[cfg(feature = "brotli")]
#[test]
fn dcb_decompression_bomb_and_max_window_limits() {
    use marbhttp_body::codec::{BoundedDecoder, BrotliDecoder, BrotliSharedDictionary, CodecError, CompressionLevel, ContentEncoding, ContentTranscoder, DcbDecoder, DcbEncoder, DecompressionGuardConfig};
    use marbhttp_body::{HeaderUpdates, TranscodeAction, TranscodePlan};

    let dict_bytes = b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".repeat(8);
    let dict = BrotliSharedDictionary::new(&dict_bytes).unwrap();
    let bomb_plain = vec![b'A'; 65_536];
    let dcb_bomb = run_codec_all(DcbEncoder::with_level(dict.clone(), CompressionLevel::Default), &bomb_plain).unwrap();
    assert!(dcb_bomb.len() < 1024, "expected highly compressed dcb bomb, got {} bytes", dcb_bomb.len());

    let dec_plan = TranscodePlan {
        origin: ContentEncoding::Dcb,
        target: ContentEncoding::Identity,
        action: TranscodeAction::Decode(ContentEncoding::Dcb),
        headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
    };

    // 1. ExpansionRatioExceeded
    let ratio_guard = DecompressionGuardConfig::new().with_max_output_bytes(1024 * 1024).with_max_expansion_ratio(4).with_ratio_grace_bytes(64);
    let ratio_tx = ContentTranscoder::from_plan_with_dcb(&dec_plan, dict.clone(), CompressionLevel::Fast, ratio_guard).unwrap();
    assert_eq!(run_codec_all(ratio_tx, &dcb_bomb), Err(CodecError::ExpansionRatioExceeded));

    // 2. DecompressedTooLarge
    let size_guard = DecompressionGuardConfig::new().with_max_output_bytes(2048).with_max_expansion_ratio(10_000);
    let size_tx = ContentTranscoder::from_plan_with_dcb(&dec_plan, dict.clone(), CompressionLevel::Fast, size_guard).unwrap();
    assert_eq!(run_codec_all(size_tx, &dcb_bomb), Err(CodecError::DecompressedTooLarge));

    // 3. max_window_bytes rejection on DcbDecoder::with_decoder
    let tight_win = DcbDecoder::with_decoder(dict, BrotliDecoder::with_max_window_bytes(1024));
    let bounded = BoundedDecoder::new(tight_win, DecompressionGuardConfig::new().with_max_expansion_ratio(10_000));
    assert_eq!(run_codec_all(bounded, &dcb_bomb), Err(CodecError::DecompressedTooLarge));
}

#[cfg(feature = "zstd")]
#[test]
fn dcz_decompression_bomb_and_max_window_limits() {
    use marbhttp_body::codec::{BoundedDecoder, CodecError, CompressionLevel, ContentEncoding, ContentTranscoder, DczDecoder, DczEncoder, DecompressionGuardConfig, ZstdSharedDictionary};
    use marbhttp_body::{HeaderUpdates, TranscodeAction, TranscodePlan};

    let dict_bytes = b"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".repeat(8);
    let shared = ZstdSharedDictionary::from_raw(&dict_bytes).unwrap();
    let bomb_plain = vec![b'B'; 65_536];
    let dcz_bomb = run_codec_all(DczEncoder::from_shared_dictionary(shared.clone(), CompressionLevel::Default), &bomb_plain).unwrap();
    assert!(dcz_bomb.len() < 1024, "expected highly compressed dcz bomb, got {} bytes", dcz_bomb.len());

    let dec_plan = TranscodePlan {
        origin: ContentEncoding::Dcz,
        target: ContentEncoding::Identity,
        action: TranscodeAction::Decode(ContentEncoding::Dcz),
        headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
    };

    // 1. ExpansionRatioExceeded (both raw and shared plan constructors)
    let ratio_guard = DecompressionGuardConfig::new().with_max_output_bytes(1024 * 1024).with_max_expansion_ratio(4).with_ratio_grace_bytes(64);
    assert_eq!(run_codec_all(ContentTranscoder::from_plan_with_dcz(&dec_plan, &dict_bytes, CompressionLevel::Fast, ratio_guard).unwrap(), &dcz_bomb), Err(CodecError::ExpansionRatioExceeded));
    assert_eq!(run_codec_all(ContentTranscoder::from_plan_with_dcz_shared(&dec_plan, shared.clone(), CompressionLevel::Fast, ratio_guard).unwrap(), &dcz_bomb), Err(CodecError::ExpansionRatioExceeded));

    // 2. DecompressedTooLarge (both raw and shared plan constructors)
    let size_guard = DecompressionGuardConfig::new().with_max_output_bytes(2048).with_max_expansion_ratio(10_000);
    assert_eq!(run_codec_all(ContentTranscoder::from_plan_with_dcz(&dec_plan, &dict_bytes, CompressionLevel::Fast, size_guard).unwrap(), &dcz_bomb), Err(CodecError::DecompressedTooLarge));
    assert_eq!(run_codec_all(ContentTranscoder::from_plan_with_dcz_shared(&dec_plan, shared.clone(), CompressionLevel::Fast, size_guard).unwrap(), &dcz_bomb), Err(CodecError::DecompressedTooLarge));

    // 3. max_window_bytes rejection on DczDecoder::from_shared_dictionary_with_max_window
    let tight_win = DczDecoder::from_shared_dictionary_with_max_window(shared, 1024);
    let bounded = BoundedDecoder::new(tight_win, DecompressionGuardConfig::new().with_max_expansion_ratio(10_000));
    assert_eq!(run_codec_all(bounded, &dcz_bomb), Err(CodecError::DecompressedTooLarge));
}
