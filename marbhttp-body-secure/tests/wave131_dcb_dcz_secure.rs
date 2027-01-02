//! Wave 131-E RFC 9842 `dcb`/`dcz` policy, transcoding & decompression-bomb tests for `marbhttp-body-secure`.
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

#[cfg(feature = "alloc")]
#[test]
fn secure_decompression_with_dcb_and_with_dcz_toggles() {
    use marbhttp_body::codec::ContentEncoding;
    use marbhttp_body_secure::SecureDecompressionConfig;

    let default_cfg = SecureDecompressionConfig::new();
    assert!(default_cfg.allowed_encodings.allows(ContentEncoding::Dcb));
    assert!(default_cfg.allowed_encodings.allows(ContentEncoding::Dcz));

    let disabled = default_cfg.with_dcb(false).with_dcz(false);
    assert!(!disabled.allowed_encodings.allows(ContentEncoding::Dcb));
    assert!(!disabled.allowed_encodings.allows(ContentEncoding::Dcz));

    let enabled = disabled.with_dcb(true).with_dcz(true);
    assert!(enabled.allowed_encodings.allows(ContentEncoding::Dcb));
    assert!(enabled.allowed_encodings.allows(ContentEncoding::Dcz));
}

#[cfg(feature = "brotli")]
#[test]
fn secure_transcode_plan_dcb_all_branches_and_policy_guards() {
    use marbhttp_body::codec::{BrotliSharedDictionary, CodecError, CompressionLevel, ContentEncoding, DcbDecoder};
    use marbhttp_body::{HeaderUpdates, TranscodeAction, TranscodePlan};
    use marbhttp_body_secure::SecureTranscodeConfig;

    let dict_bytes = b"{\"tenant\":\"alpha\",\"route\":\"/v1/items\",\"status\":\"ok\"}".repeat(16);
    let dict = BrotliSharedDictionary::new(&dict_bytes).unwrap();
    let payload = b"{\"tenant\":\"alpha\",\"route\":\"/v1/items\",\"status\":\"ok\",\"count\":123}".repeat(8);

    let mut cfg = SecureTranscodeConfig::new();
    cfg.policy.allow_dictionary_transcode = true;
    cfg.policy.allowed_client = cfg.policy.allowed_client.with_dcb(true);
    cfg.policy.allowed_origin = cfg.policy.allowed_origin.with_dcb(true);
    cfg.decompression = cfg.decompression.with_dcb(true);

    // 1. Encode: identity -> dcb
    let enc_plan = TranscodePlan {
        origin: ContentEncoding::Identity,
        target: ContentEncoding::Dcb,
        action: TranscodeAction::Encode(ContentEncoding::Dcb),
        headers: HeaderUpdates { content_encoding: Some("dcb"), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
    };
    let dcb_wire = run_codec_all(cfg.transcoder_for_plan_with_dcb(&enc_plan, dict.clone(), CompressionLevel::Fast).unwrap(), &payload).unwrap();
    assert_eq!(run_codec_all(DcbDecoder::new(dict.clone()), &dcb_wire).unwrap(), payload);

    // 2. PassThrough: dcb -> dcb
    let pt_plan = TranscodePlan {
        origin: ContentEncoding::Dcb,
        target: ContentEncoding::Dcb,
        action: TranscodeAction::PassThrough(ContentEncoding::Dcb),
        headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: false, remove_content_length: false, weaken_etag: false },
    };
    let pt_tx = cfg.transcoder_for_plan_with_dcb(&pt_plan, dict.clone(), CompressionLevel::Fast).unwrap();
    assert!(pt_tx.is_pass_through());
    assert_eq!(run_codec_all(pt_tx, &dcb_wire).unwrap(), dcb_wire);

    // 3. Decode: dcb -> identity
    let dec_plan = TranscodePlan {
        origin: ContentEncoding::Dcb,
        target: ContentEncoding::Identity,
        action: TranscodeAction::Decode(ContentEncoding::Dcb),
        headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
    };
    assert_eq!(run_codec_all(cfg.transcoder_for_plan_with_dcb(&dec_plan, dict.clone(), CompressionLevel::Fast).unwrap(), &dcb_wire).unwrap(), payload);

    // 4. Transcode both directions (gzip <-> dcb, exercising from_guarded_decoder_to_dcb)
    #[cfg(feature = "deflate")]
    {
        use marbhttp_body::codec::{ContentTranscoder, DcbEncoder, GzipDecoder, GzipEncoder};
        let gz_wire = run_codec_all(GzipEncoder::with_level(CompressionLevel::Fast), &payload).unwrap();

        let to_dcb_plan = TranscodePlan {
            origin: ContentEncoding::Gzip,
            target: ContentEncoding::Dcb,
            action: TranscodeAction::Transcode { from: ContentEncoding::Gzip, to: ContentEncoding::Dcb },
            headers: HeaderUpdates { content_encoding: Some("dcb"), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
        };
        let out_dcb = run_codec_all(cfg.transcoder_for_plan_with_dcb(&to_dcb_plan, dict.clone(), CompressionLevel::Fast).unwrap(), &gz_wire).unwrap();
        assert_eq!(run_codec_all(DcbDecoder::new(dict.clone()), &out_dcb).unwrap(), payload);

        let from_dcb_plan = TranscodePlan {
            origin: ContentEncoding::Dcb,
            target: ContentEncoding::Gzip,
            action: TranscodeAction::Transcode { from: ContentEncoding::Dcb, to: ContentEncoding::Gzip },
            headers: HeaderUpdates { content_encoding: Some("gzip"), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
        };
        let out_gz = run_codec_all(cfg.transcoder_for_plan_with_dcb(&from_dcb_plan, dict.clone(), CompressionLevel::Fast).unwrap(), &dcb_wire).unwrap();
        assert_eq!(run_codec_all(GzipDecoder::new(), &out_gz).unwrap(), payload);

        // Direct from_guarded_decoder_to_dcb with tight bomb guard on inbound gzip
        let bomb_gz = run_codec_all(GzipEncoder::with_level(CompressionLevel::Default), &vec![b'Z'; 65_536]).unwrap();
        let tight_dec = cfg.decompression.with_max_expansion_ratio(4).with_ratio_grace_bytes(64).decoder_for_typed_encoding(ContentEncoding::Gzip).unwrap();
        let direct_tx = ContentTranscoder::from_guarded_decoder_to_dcb(ContentEncoding::Gzip, tight_dec, DcbEncoder::with_level(dict.clone(), CompressionLevel::Fast));
        assert_eq!(run_codec_all(direct_tx, &bomb_gz), Err(CodecError::ExpansionRatioExceeded));
    }

    // 5. Policy rejections must return exact CodecError::UnsupportedEncoding
    let mut no_dict_cfg = cfg;
    no_dict_cfg.policy.allow_dictionary_transcode = false;
    assert_eq!(no_dict_cfg.transcoder_for_plan_with_dcb(&enc_plan, dict.clone(), CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(no_dict_cfg.transcoder_for_plan_with_dcb(&dec_plan, dict.clone(), CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);

    let mut no_dcb_dec = cfg;
    no_dcb_dec.decompression = no_dcb_dec.decompression.with_dcb(false);
    assert_eq!(no_dcb_dec.transcoder_for_plan_with_dcb(&dec_plan, dict, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);
}

#[cfg(feature = "zstd")]
#[test]
fn secure_transcode_plan_dcz_and_shared_all_branches_and_policy_guards() {
    use marbhttp_body::codec::{CodecError, CompressionLevel, ContentEncoding, DczDecoder, ZstdSharedDictionary};
    use marbhttp_body::{HeaderUpdates, TranscodeAction, TranscodePlan};
    use marbhttp_body_secure::SecureTranscodeConfig;

    let dict_bytes = b"{\"tenant\":\"beta\",\"route\":\"/v2/orders\",\"status\":\"ok\"}".repeat(16);
    let shared = ZstdSharedDictionary::from_raw(&dict_bytes).unwrap();
    let payload = b"{\"tenant\":\"beta\",\"route\":\"/v2/orders\",\"status\":\"ok\",\"count\":456}".repeat(8);

    let mut cfg = SecureTranscodeConfig::new();
    cfg.policy.allow_dictionary_transcode = true;
    cfg.policy.allowed_client = cfg.policy.allowed_client.with_dcz(true);
    cfg.policy.allowed_origin = cfg.policy.allowed_origin.with_dcz(true);
    cfg.decompression = cfg.decompression.with_dcz(true);

    // 1. Encode: identity -> dcz (both raw and shared)
    let enc_plan = TranscodePlan {
        origin: ContentEncoding::Identity,
        target: ContentEncoding::Dcz,
        action: TranscodeAction::Encode(ContentEncoding::Dcz),
        headers: HeaderUpdates { content_encoding: Some("dcz"), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
    };
    let dcz_wire = run_codec_all(cfg.transcoder_for_plan_with_dcz(&enc_plan, &dict_bytes, CompressionLevel::Fast).unwrap(), &payload).unwrap();
    let dcz_wire_shared = run_codec_all(cfg.transcoder_for_plan_with_dcz_shared(&enc_plan, shared.clone(), CompressionLevel::Fast).unwrap(), &payload).unwrap();
    assert_eq!(run_codec_all(DczDecoder::new(&dict_bytes).unwrap(), &dcz_wire).unwrap(), payload);
    assert_eq!(run_codec_all(DczDecoder::from_shared_dictionary(shared.clone()), &dcz_wire_shared).unwrap(), payload);

    // 2. PassThrough: dcz -> dcz
    let pt_plan = TranscodePlan {
        origin: ContentEncoding::Dcz,
        target: ContentEncoding::Dcz,
        action: TranscodeAction::PassThrough(ContentEncoding::Dcz),
        headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: false, remove_content_length: false, weaken_etag: false },
    };
    let pt_raw = cfg.transcoder_for_plan_with_dcz(&pt_plan, &dict_bytes, CompressionLevel::Fast).unwrap();
    let pt_shared = cfg.transcoder_for_plan_with_dcz_shared(&pt_plan, shared.clone(), CompressionLevel::Fast).unwrap();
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
    assert_eq!(run_codec_all(cfg.transcoder_for_plan_with_dcz(&dec_plan, &dict_bytes, CompressionLevel::Fast).unwrap(), &dcz_wire).unwrap(), payload);
    assert_eq!(run_codec_all(cfg.transcoder_for_plan_with_dcz_shared(&dec_plan, shared.clone(), CompressionLevel::Fast).unwrap(), &dcz_wire_shared).unwrap(), payload);

    // 4. Transcode both directions (gzip <-> dcz, exercising from_guarded_decoder_to_dcz)
    #[cfg(feature = "deflate")]
    {
        use marbhttp_body::codec::{ContentTranscoder, DczEncoder, GzipDecoder, GzipEncoder};
        let gz_wire = run_codec_all(GzipEncoder::with_level(CompressionLevel::Fast), &payload).unwrap();

        let to_dcz_plan = TranscodePlan {
            origin: ContentEncoding::Gzip,
            target: ContentEncoding::Dcz,
            action: TranscodeAction::Transcode { from: ContentEncoding::Gzip, to: ContentEncoding::Dcz },
            headers: HeaderUpdates { content_encoding: Some("dcz"), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
        };
        let out_raw = run_codec_all(cfg.transcoder_for_plan_with_dcz(&to_dcz_plan, &dict_bytes, CompressionLevel::Fast).unwrap(), &gz_wire).unwrap();
        let out_shared = run_codec_all(cfg.transcoder_for_plan_with_dcz_shared(&to_dcz_plan, shared.clone(), CompressionLevel::Fast).unwrap(), &gz_wire).unwrap();
        assert_eq!(run_codec_all(DczDecoder::new(&dict_bytes).unwrap(), &out_raw).unwrap(), payload);
        assert_eq!(run_codec_all(DczDecoder::from_shared_dictionary(shared.clone()), &out_shared).unwrap(), payload);

        let from_dcz_plan = TranscodePlan {
            origin: ContentEncoding::Dcz,
            target: ContentEncoding::Gzip,
            action: TranscodeAction::Transcode { from: ContentEncoding::Dcz, to: ContentEncoding::Gzip },
            headers: HeaderUpdates { content_encoding: Some("gzip"), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
        };
        let gz_raw = run_codec_all(cfg.transcoder_for_plan_with_dcz(&from_dcz_plan, &dict_bytes, CompressionLevel::Fast).unwrap(), &dcz_wire).unwrap();
        let gz_shared = run_codec_all(cfg.transcoder_for_plan_with_dcz_shared(&from_dcz_plan, shared.clone(), CompressionLevel::Fast).unwrap(), &dcz_wire_shared).unwrap();
        assert_eq!(run_codec_all(GzipDecoder::new(), &gz_raw).unwrap(), payload);
        assert_eq!(run_codec_all(GzipDecoder::new(), &gz_shared).unwrap(), payload);

        // Direct from_guarded_decoder_to_dcz with tight bomb guard on inbound gzip
        let bomb_gz = run_codec_all(GzipEncoder::with_level(CompressionLevel::Default), &vec![b'Y'; 65_536]).unwrap();
        let tight_dec = cfg.decompression.with_max_output_bytes(2048).with_max_expansion_ratio(10_000).decoder_for_typed_encoding(ContentEncoding::Gzip).unwrap();
        let direct_tx = ContentTranscoder::from_guarded_decoder_to_dcz(ContentEncoding::Gzip, tight_dec, DczEncoder::from_shared_dictionary(shared.clone(), CompressionLevel::Fast));
        assert_eq!(run_codec_all(direct_tx, &bomb_gz), Err(CodecError::DecompressedTooLarge));
    }

    // 5. Policy rejections must return exact CodecError::UnsupportedEncoding
    let mut no_dict_cfg = cfg;
    no_dict_cfg.policy.allow_dictionary_transcode = false;
    assert_eq!(no_dict_cfg.transcoder_for_plan_with_dcz(&enc_plan, &dict_bytes, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(no_dict_cfg.transcoder_for_plan_with_dcz_shared(&enc_plan, shared.clone(), CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);

    let mut no_dcz_dec = cfg;
    no_dcz_dec.decompression = no_dcz_dec.decompression.with_dcz(false);
    assert_eq!(no_dcz_dec.transcoder_for_plan_with_dcz(&dec_plan, &dict_bytes, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(no_dcz_dec.transcoder_for_plan_with_dcz_shared(&dec_plan, shared, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);
}

#[cfg(feature = "brotli")]
#[test]
fn secure_dcb_decompression_bomb_and_max_window_limits() {
    use marbhttp_body::codec::{BrotliSharedDictionary, CodecError, CompressionLevel, ContentEncoding, DcbEncoder};
    use marbhttp_body::{HeaderUpdates, TranscodeAction, TranscodePlan};
    use marbhttp_body_secure::SecureTranscodeConfig;

    let dict_bytes = b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".repeat(8);
    let dict = BrotliSharedDictionary::new(&dict_bytes).unwrap();
    let dcb_bomb = run_codec_all(DcbEncoder::with_level(dict.clone(), CompressionLevel::Default), &vec![b'A'; 65_536]).unwrap();
    assert!(dcb_bomb.len() < 1024);

    let dec_plan = TranscodePlan {
        origin: ContentEncoding::Dcb,
        target: ContentEncoding::Identity,
        action: TranscodeAction::Decode(ContentEncoding::Dcb),
        headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
    };

    let mut base = SecureTranscodeConfig::new();
    base.policy.allow_dictionary_transcode = true;
    base.policy.allowed_client = base.policy.allowed_client.with_dcb(true);
    base.policy.allowed_origin = base.policy.allowed_origin.with_dcb(true);
    base.decompression = base.decompression.with_dcb(true);

    // 1. ExpansionRatioExceeded
    let mut ratio_cfg = base;
    ratio_cfg.decompression = ratio_cfg.decompression.with_max_output_bytes(1024 * 1024).with_max_expansion_ratio(4).with_ratio_grace_bytes(64);
    assert_eq!(run_codec_all(ratio_cfg.transcoder_for_plan_with_dcb(&dec_plan, dict.clone(), CompressionLevel::Fast).unwrap(), &dcb_bomb), Err(CodecError::ExpansionRatioExceeded));

    // 2. DecompressedTooLarge
    let mut size_cfg = base;
    size_cfg.decompression = size_cfg.decompression.with_max_output_bytes(2048).with_max_expansion_ratio(10_000);
    assert_eq!(run_codec_all(size_cfg.transcoder_for_plan_with_dcb(&dec_plan, dict.clone(), CompressionLevel::Fast).unwrap(), &dcb_bomb), Err(CodecError::DecompressedTooLarge));

    // 3. max_brotli_window_bytes rejection
    let mut win_cfg = base;
    win_cfg.decompression = win_cfg.decompression.with_max_output_bytes(1024 * 1024).with_max_expansion_ratio(10_000).with_max_brotli_window_bytes(1024);
    assert_eq!(run_codec_all(win_cfg.transcoder_for_plan_with_dcb(&dec_plan, dict, CompressionLevel::Fast).unwrap(), &dcb_bomb), Err(CodecError::DecompressedTooLarge));
}

#[cfg(feature = "zstd")]
#[test]
fn secure_dcz_decompression_bomb_and_max_window_limits() {
    use marbhttp_body::codec::{CodecError, CompressionLevel, ContentEncoding, DczEncoder, ZstdSharedDictionary};
    use marbhttp_body::{HeaderUpdates, TranscodeAction, TranscodePlan};
    use marbhttp_body_secure::SecureTranscodeConfig;

    let dict_bytes = b"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".repeat(8);
    let shared = ZstdSharedDictionary::from_raw(&dict_bytes).unwrap();
    let dcz_bomb = run_codec_all(DczEncoder::from_shared_dictionary(shared.clone(), CompressionLevel::Default), &vec![b'B'; 65_536]).unwrap();
    assert!(dcz_bomb.len() < 1024);

    let dec_plan = TranscodePlan {
        origin: ContentEncoding::Dcz,
        target: ContentEncoding::Identity,
        action: TranscodeAction::Decode(ContentEncoding::Dcz),
        headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
    };

    let mut base = SecureTranscodeConfig::new();
    base.policy.allow_dictionary_transcode = true;
    base.policy.allowed_client = base.policy.allowed_client.with_dcz(true);
    base.policy.allowed_origin = base.policy.allowed_origin.with_dcz(true);
    base.decompression = base.decompression.with_dcz(true);

    // 1. ExpansionRatioExceeded (raw + shared)
    let mut ratio_cfg = base;
    ratio_cfg.decompression = ratio_cfg.decompression.with_max_output_bytes(1024 * 1024).with_max_expansion_ratio(4).with_ratio_grace_bytes(64);
    assert_eq!(run_codec_all(ratio_cfg.transcoder_for_plan_with_dcz(&dec_plan, &dict_bytes, CompressionLevel::Fast).unwrap(), &dcz_bomb), Err(CodecError::ExpansionRatioExceeded));
    assert_eq!(run_codec_all(ratio_cfg.transcoder_for_plan_with_dcz_shared(&dec_plan, shared.clone(), CompressionLevel::Fast).unwrap(), &dcz_bomb), Err(CodecError::ExpansionRatioExceeded));

    // 2. DecompressedTooLarge (raw + shared)
    let mut size_cfg = base;
    size_cfg.decompression = size_cfg.decompression.with_max_output_bytes(2048).with_max_expansion_ratio(10_000);
    assert_eq!(run_codec_all(size_cfg.transcoder_for_plan_with_dcz(&dec_plan, &dict_bytes, CompressionLevel::Fast).unwrap(), &dcz_bomb), Err(CodecError::DecompressedTooLarge));
    assert_eq!(run_codec_all(size_cfg.transcoder_for_plan_with_dcz_shared(&dec_plan, shared.clone(), CompressionLevel::Fast).unwrap(), &dcz_bomb), Err(CodecError::DecompressedTooLarge));

    // 3. max_zstd_window_bytes rejection (raw + shared)
    let mut win_cfg = base;
    win_cfg.decompression = win_cfg.decompression.with_max_output_bytes(1024 * 1024).with_max_expansion_ratio(10_000).with_max_zstd_window_bytes(1024);
    assert_eq!(run_codec_all(win_cfg.transcoder_for_plan_with_dcz(&dec_plan, &dict_bytes, CompressionLevel::Fast).unwrap(), &dcz_bomb), Err(CodecError::DecompressedTooLarge));
    assert_eq!(run_codec_all(win_cfg.transcoder_for_plan_with_dcz_shared(&dec_plan, shared, CompressionLevel::Fast).unwrap(), &dcz_bomb), Err(CodecError::DecompressedTooLarge));
}
