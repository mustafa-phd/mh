#[cfg(all(feature = "deflate", feature = "zstd"))]
use crate::common::codec::run_codec_chunked;
#[cfg(all(feature = "deflate", feature = "zstd"))]
use marbhttp_body_secure::body::{Body, BodyFrame, Full};
#[cfg(all(feature = "deflate", feature = "zstd"))]
use marbhttp_body_secure::codec::{CodecError, CompressionLevel, ContentEncoding, GzipEncoder, ZstdDecoder};
#[cfg(all(feature = "deflate", feature = "zstd"))]
use marbhttp_body_secure::{AllowedEncodings, SecureContentTranscoder, SecureDecompressionConfig, SecureTranscodeConfig, TranscodeAction, TranscodeData, TranscodeLevels};

#[cfg(all(feature = "deflate", feature = "zstd"))]
#[test]
fn secure_transcode_enforces_allowlist_and_bomb_limits() {
    use alloc::vec::Vec;
    let plain = b"{\"message\":\"secure transcoding pipeline test\",\"items\":[1,2,3,4,5,6,7,8,9,10]}".repeat(25);
    let gz = run_codec_chunked(&mut GzipEncoder::new(), &plain, 64, 256).unwrap();

    // 1. Disallowing gzip in SecureDecompressionConfig blocks negotiating gzip origin
    let no_gz = SecureTranscodeConfig::new().with_decompression(SecureDecompressionConfig::new().with_allowed_encodings(AllowedEncodings::all().with_gzip(false)));
    assert_eq!(no_gz.negotiate(ContentEncoding::Gzip, Some(b"zstd"), Some(b"application/json"), Some(gz.len() as u64)), Err(CodecError::UnsupportedEncoding));

    // 2. Normal gzip -> zstd transcode via SecureTranscodeConfig::body_for_plan
    let cfg = SecureTranscodeConfig::new();
    let plan = cfg.negotiate(ContentEncoding::Gzip, Some(b"zstd"), Some(b"application/json"), Some(gz.len() as u64)).unwrap();
    assert_eq!(plan.action, TranscodeAction::Transcode { from: ContentEncoding::Gzip, to: ContentEncoding::Zstd });
    let mut body = cfg.body_for_plan(Full::new(gz.as_slice()), &plan, CompressionLevel::Default).unwrap();
    assert!(!body.is_pass_through());
    let mut zstd_wire = Vec::new();
    while let Some(frame) = body.next_frame().unwrap() {
        if let BodyFrame::Data(TranscodeData::Transcoded(chunk)) = frame {
            zstd_wire.extend_from_slice(&chunk);
        }
    }
    let roundtrip = run_codec_chunked(&mut ZstdDecoder::new(), &zstd_wire, 64, 256).unwrap();
    assert_eq!(roundtrip, plain);

    // 2b. Per-algorithm TranscodeLevels via SecureTranscodeConfig::{transcoder_for_plan_with_levels, body_for_plan_with_levels} and SecureContentTranscoder::from_plan_with_levels
    let levels = TranscodeLevels::new().with_gzip(CompressionLevel::Fast).with_zstd(CompressionLevel::Fast);
    let mut tc_lvl = cfg.transcoder_for_plan_with_levels(&plan, levels).unwrap();
    assert!(!tc_lvl.is_pass_through());
    assert_eq!((tc_lvl.origin(), tc_lvl.target()), (ContentEncoding::Gzip, ContentEncoding::Zstd));
    let zstd_lvl = run_codec_chunked(&mut tc_lvl, &gz, 48, 256).unwrap();
    assert_eq!(run_codec_chunked(&mut ZstdDecoder::new(), &zstd_lvl, 48, 256).unwrap(), plain);

    let mut tc_direct = SecureContentTranscoder::from_plan_with_levels(&plan, levels, cfg).unwrap();
    let zstd_direct = run_codec_chunked(&mut tc_direct, &gz, 48, 256).unwrap();
    assert_eq!(run_codec_chunked(&mut ZstdDecoder::new(), &zstd_direct, 48, 256).unwrap(), plain);

    let mut body_lvl = cfg.body_for_plan_with_levels(Full::new(gz.as_slice()), &plan, levels).unwrap();
    let mut zstd_body_lvl = Vec::new();
    while let Some(frame) = body_lvl.next_frame().unwrap() {
        if let BodyFrame::Data(TranscodeData::Transcoded(chunk)) = frame {
            zstd_body_lvl.extend_from_slice(&chunk);
        }
    }
    assert_eq!(run_codec_chunked(&mut ZstdDecoder::new(), &zstd_body_lvl, 48, 256).unwrap(), plain);

    let pt_plan = cfg.negotiate(ContentEncoding::Gzip, Some(b"gzip"), Some(b"application/json"), Some(gz.len() as u64)).unwrap();
    let body_pt = cfg.body_for_plan_with_levels(Full::new(gz.as_slice()), &pt_plan, levels).unwrap();
    assert!(body_pt.is_pass_through());

    // 3. Decompression bomb during gzip -> zstd transcoding is aborted by SecureDecompressionConfig
    let bomb_plain = alloc::vec![b'Z'; 128 * 1024];
    let bomb_gz = run_codec_chunked(&mut GzipEncoder::new(), &bomb_plain, 64, 256).unwrap();
    let strict_cfg = SecureTranscodeConfig::new().with_decompression(SecureDecompressionConfig::new().with_max_output_bytes(8192).with_max_expansion_ratio(20).with_ratio_grace_bytes(1024));
    let mut tc = strict_cfg.transcoder_for_plan(&plan, CompressionLevel::Fast).unwrap();
    let err = run_codec_chunked(&mut tc, &bomb_gz, 64, 256).unwrap_err();
    assert!(matches!(err, CodecError::DecompressedTooLarge | CodecError::ExpansionRatioExceeded), "unexpected error: {err:?}");
}

#[test]
fn secure_transcode_config_negotiate_request_and_headers_enforces_allowlist_and_guards() {
    use marbhttp_body_secure::codec::{CodecError, ContentEncoding};
    use marbhttp_body_secure::{AllowedEncodings, SecureDecompressionConfig, SecureTranscodeConfig, TranscodeAction, TranscodeGuardReason, TranscodePolicy, TranscodeRequest};
    use marbhttp_header_secure::{HeaderMap, KnownHeader};

    let cfg = SecureTranscodeConfig::new();
    let req = TranscodeRequest::new().with_status_code(200).with_accept_encoding(b"zstd").with_content_encoding(b"gzip").with_content_type(b"application/json").with_content_length(4096);
    let dec_res = cfg.negotiate_request(&req);
    if cfg!(all(feature = "deflate", feature = "zstd")) {
        let dec = dec_res.unwrap();
        assert_eq!(dec.plan.action, TranscodeAction::Transcode { from: ContentEncoding::Gzip, to: ContentEncoding::Zstd });
        assert_eq!(dec.guard_reason, None);
    } else if cfg!(feature = "deflate") {
        let dec = dec_res.unwrap();
        assert_eq!(dec.plan.action, TranscodeAction::Decode(ContentEncoding::Gzip));
        assert_eq!(dec.guard_reason, None);
    } else {
        assert_eq!(dec_res, Err(CodecError::UnsupportedEncoding));
    }

    // Allowlist rejection on negotiate_request
    let no_gz = SecureTranscodeConfig::new().with_decompression(SecureDecompressionConfig::new().with_allowed_encodings(AllowedEncodings::all().with_gzip(false)));
    assert_eq!(no_gz.negotiate_request(&req), Err(CodecError::UnsupportedEncoding));

    // Cache-Control: no-transform guard preserved by negotiate_request
    let no_tx_req = req.with_req_cache_control(b"private, no-transform");
    let guarded = cfg.negotiate_request(&no_tx_req).unwrap();
    assert_eq!(guarded.guard_reason, Some(TranscodeGuardReason::NoTransform));
    assert!(guarded.plan.is_pass_through());

    // negotiate_headers: normal transcode, allowlist rejection, and no-transform guard
    let mut req_hdrs = HeaderMap::new();
    req_hdrs.insert(KnownHeader::AcceptEncoding, b"zstd").unwrap();
    let mut resp_hdrs = HeaderMap::new();
    resp_hdrs.insert(KnownHeader::ContentEncoding, b"gzip").unwrap();
    resp_hdrs.insert(KnownHeader::ContentType, b"application/json").unwrap();
    resp_hdrs.insert(KnownHeader::ContentLength, b"4096").unwrap();

    let hdec_res = cfg.negotiate_headers(Some(200), Some(&req_hdrs), &resp_hdrs);
    if cfg!(all(feature = "deflate", feature = "zstd")) {
        assert_eq!(hdec_res.unwrap().plan.action, TranscodeAction::Transcode { from: ContentEncoding::Gzip, to: ContentEncoding::Zstd });
    } else if cfg!(feature = "deflate") {
        assert_eq!(hdec_res.unwrap().plan.action, TranscodeAction::Decode(ContentEncoding::Gzip));
    } else {
        assert_eq!(hdec_res, Err(CodecError::UnsupportedEncoding));
    }
    assert_eq!(no_gz.negotiate_headers(Some(200), Some(&req_hdrs), &resp_hdrs), Err(CodecError::UnsupportedEncoding));

    resp_hdrs.insert(KnownHeader::CacheControl, b"no-transform").unwrap();
    let hguarded = cfg.negotiate_headers(Some(200), Some(&req_hdrs), &resp_hdrs).unwrap();
    assert_eq!(hguarded.guard_reason, Some(TranscodeGuardReason::NoTransform));
    assert!(hguarded.plan.is_pass_through());

    // Custom TranscodePolicy via with_policy
    let custom = SecureTranscodeConfig::new().with_policy(TranscodePolicy::new().with_min_compress_bytes(8192));
    assert_eq!(custom.policy.min_compress_bytes, 8192);
}

#[test]
fn apply_response_transcode_header_mutations_and_integrity_digest_guards() {
    use marbhttp_header_secure::transcode::{
        apply_response_transcode, negotiate_transcoding_headers, TranscodeAction as HsAction, TranscodeEncoding as HsEnc, TranscodeError, TranscodeGuardReason, TranscodeMode, TranscodePolicy as HsPolicy,
    };
    use marbhttp_header_secure::{HeaderMap, KnownHeader};

    // 1. negotiate_transcoding_headers protects Unencoded-Digest by default and allows when stripping is enabled.
    let mut req = HeaderMap::new();
    req.insert(KnownHeader::AcceptEncoding, b"zstd").unwrap();
    let mut resp = HeaderMap::new();
    resp.insert(KnownHeader::ContentType, b"application/json").unwrap();
    resp.insert(KnownHeader::ContentLength, b"4096").unwrap();
    resp.insert(KnownHeader::ContentEncoding, b"gzip").unwrap();
    resp.insert(KnownHeader::ETag, b"\"v1\"").unwrap();
    resp.insert(KnownHeader::AcceptRanges, b"bytes").unwrap();
    resp.insert(b"content-md5".as_slice(), b"1B2M2Y8AsgTpgAmY7PhCfg==").unwrap();
    resp.insert(b"content-digest".as_slice(), b"sha-256=:AAAA:").unwrap();
    resp.insert(b"repr-digest".as_slice(), b"sha-256=:BBBB:").unwrap();
    resp.insert(b"digest".as_slice(), b"sha-256=CCCC").unwrap();
    resp.insert(b"unencoded-digest".as_slice(), b"sha-256=:DDDD:").unwrap();

    let guarded_plan = negotiate_transcoding_headers(Some(200), Some(&req), &resp, &HsPolicy::new()).unwrap();
    assert_eq!(guarded_plan.guard_reason(), Some(TranscodeGuardReason::IntegrityDigestProtected));

    let allow_strip = HsPolicy::new().with_allow_strip_integrity_digests(true);
    let transcode_plan = negotiate_transcoding_headers(Some(200), Some(&req), &resp, &allow_strip).unwrap();
    assert_eq!(transcode_plan.action, HsAction::Transcode { from: HsEnc::Gzip, to: HsEnc::Zstd });

    // 2. apply_response_transcode weakens strong ETag, updates Content-Encoding/Length, strips Range & encoded digests.
    resp.insert(KnownHeader::ContentRange, b"bytes 0-4095/4096").unwrap();
    apply_response_transcode(&mut resp, None, Some(b"zstd"), Some(512), TranscodeMode::RepresentationChange).unwrap();
    assert_eq!(resp.get(KnownHeader::ETag), Some(b"W/\"v1\"".as_slice()));
    assert_eq!(resp.get(KnownHeader::ContentEncoding), Some(b"zstd".as_slice()));
    assert_eq!(resp.get(KnownHeader::ContentLength), Some(b"512".as_slice()));
    assert!(resp.get(KnownHeader::AcceptRanges).is_none());
    assert!(resp.get(KnownHeader::ContentRange).is_none());
    for hdr in [b"content-md5".as_slice(), b"content-digest", b"repr-digest", b"digest"] {
        assert!(resp.get(hdr).is_none(), "expected {hdr:?} to be stripped");
    }

    // 3. Cache-Control: no-transform and invalid ETag fail atomically without mutating headers.
    let mut no_tx = HeaderMap::new();
    no_tx.insert(KnownHeader::CacheControl, b"private, no-transform").unwrap();
    no_tx.insert(KnownHeader::ETag, b"\"v2\"").unwrap();
    assert_eq!(apply_response_transcode(&mut no_tx, None, Some(b"zstd"), None, TranscodeMode::RepresentationChange), Err(TranscodeError::NoTransformForbidden));
    assert_eq!(no_tx.get(KnownHeader::ETag), Some(b"\"v2\"".as_slice()));

    let mut bad_etag = HeaderMap::new();
    bad_etag.insert(KnownHeader::ETag, b"not-a-valid-etag").unwrap();
    assert_eq!(apply_response_transcode(&mut bad_etag, None, Some(b"br"), None, TranscodeMode::RepresentationChange), Err(TranscodeError::InvalidETag));
    assert!(bad_etag.get(KnownHeader::ContentEncoding).is_none());
}

#[cfg(all(feature = "alloc", feature = "deflate", feature = "brotli", feature = "zstd"))]
#[test]
fn secure_transcode_rfc9842_dictionary_and_stacked_headers() {
    use marbhttp_body::codec::{BrotliEncoder, BrotliSharedDictionary, CodecError, CompressionLevel, ContentEncoding, DcbEncoder, DczEncoder, GzipDecoder, GzipEncoder, StreamCodec, ZstdDecoder};
    use marbhttp_body_secure::{SecureDecompressionConfig, SecureTranscodeConfig, TranscodeAction, TranscodePolicy, TranscodeRequest};

    let dict_bytes = b"secure-rfc9842-dict-payload-prefix ".repeat(32);
    let payload = b"secure-rfc9842-dict-payload-prefix body=hello ".repeat(24);
    let br_dict = BrotliSharedDictionary::new(&dict_bytes).unwrap();

    // Default SecureTranscodeConfig rejects dcb/dcz transcoders until allow_dictionary_transcode is opted in.
    let default_cfg = SecureTranscodeConfig::new();
    assert_eq!(default_cfg.transcoder_for_dcb(br_dict.clone(), ContentEncoding::Zstd, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(default_cfg.transcoder_for_dcz(&dict_bytes, ContentEncoding::Gzip, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);

    // Opt-in dictionary transcode succeeds and propagates add_vary_available_dictionary.
    let dict_cfg = SecureTranscodeConfig::new().with_policy(TranscodePolicy::new().with_allow_dictionary_transcode(true));
    let req = TranscodeRequest::new().with_content_encoding(b"dcz").with_accept_encoding(b"gzip").with_available_dictionary(b":hash:");
    let dec = dict_cfg.negotiate_request(&req).unwrap();
    assert_eq!(dec.plan.action, TranscodeAction::Transcode { from: ContentEncoding::Dcz, to: ContentEncoding::Gzip });
    assert!(dec.add_vary_available_dictionary);

    let mut dcb_enc = DcbEncoder::new(br_dict.clone());
    let mut dcb_wire = alloc::vec![0u8; payload.len() + 512];
    let n = dcb_enc.process(&payload, &mut dcb_wire, true).unwrap().produced;
    dcb_wire.truncate(n);
    let mut dcb_tx = dict_cfg.transcoder_for_dcb(br_dict, ContentEncoding::Zstd, CompressionLevel::Fast).unwrap();
    let mut z_wire = alloc::vec![0u8; payload.len() + 512];
    let zn = dcb_tx.process(&dcb_wire, &mut z_wire, true).unwrap().produced;
    z_wire.truncate(zn);
    let mut zdec = ZstdDecoder::new();
    let mut out = alloc::vec![0u8; payload.len() + 64];
    let dp = zdec.process(&z_wire, &mut out, true).unwrap();
    assert!(dp.finished && &out[..dp.produced] == payload.as_slice());

    let mut dcz_enc = DczEncoder::new(&dict_bytes).unwrap();
    let mut dcz_wire = alloc::vec![0u8; payload.len() + 512];
    let dn = dcz_enc.process(&payload, &mut dcz_wire, true).unwrap().produced;
    dcz_wire.truncate(dn);
    let mut dcz_tx = dict_cfg.transcoder_for_dcz(&dict_bytes, ContentEncoding::Gzip, CompressionLevel::Fast).unwrap();
    let mut g_wire = alloc::vec![0u8; payload.len() + 512];
    let gn = dcz_tx.process(&dcz_wire, &mut g_wire, true).unwrap().produced;
    g_wire.truncate(gn);
    let mut gdec = GzipDecoder::new();
    let gp = gdec.process(&g_wire, &mut out, true).unwrap();
    assert!(gp.finished && &out[..gp.produced] == payload.as_slice());

    // Stacked header transcode enforces depth/allowlist and decodes gzip, br -> zstd.
    let mut l1 = alloc::vec![0u8; payload.len() + 512];
    let n1 = GzipEncoder::with_level(CompressionLevel::Fast).process(&payload, &mut l1, true).unwrap().produced;
    l1.truncate(n1);
    let mut l2 = alloc::vec![0u8; l1.len() + 512];
    let n2 = BrotliEncoder::with_level(CompressionLevel::Fast).process(&l1, &mut l2, true).unwrap().produced;
    l2.truncate(n2);

    let depth1_cfg = SecureTranscodeConfig::new().with_decompression(SecureDecompressionConfig::new().with_max_encoding_depth(1));
    assert_eq!(depth1_cfg.transcoder_for_header(b"gzip, br", ContentEncoding::Zstd, CompressionLevel::Fast).unwrap_err(), CodecError::EncodingDepthExceeded);

    let mut stx = default_cfg.transcoder_for_header(b"gzip, br", ContentEncoding::Zstd, CompressionLevel::Fast).unwrap();
    let sn = stx.process(&l2, &mut z_wire, true).unwrap().produced;
    zdec.reset();
    let sdp = zdec.process(&z_wire[..sn], &mut out, true).unwrap();
    assert!(sdp.finished && &out[..sdp.produced] == payload.as_slice());
}

#[cfg(feature = "alloc")]
#[test]
fn secure_transcode_disabled_codec_negotiation_and_std_without_codecs() {
    use marbhttp_body_secure::codec::{CodecError, CompressionLevel, ContentEncoding};
    use marbhttp_body_secure::{SecureDecompressionConfig, SecureTranscodeConfig, TranscodePolicy, TranscodeRequest};

    let tcfg = SecureTranscodeConfig::new().with_policy(TranscodePolicy::new().with_min_compress_bytes(0));
    let plan = tcfg.negotiate(ContentEncoding::Identity, Some(b"zstd, br, gzip, identity"), Some(b"application/json"), Some(2048)).unwrap();
    assert!(plan.target.is_supported());
    assert!(tcfg.transcoder_for_plan(&plan, CompressionLevel::Fast).is_ok());

    let req = TranscodeRequest::new().with_status_code(200).with_accept_encoding(b"zstd, br, gzip, identity").with_content_type(b"application/json").with_content_length(2048);
    let dec = tcfg.negotiate_request(&req).unwrap();
    assert!(dec.plan.target.is_supported());

    let dcfg = SecureDecompressionConfig::new();
    for (enc, tok) in [(ContentEncoding::Gzip, b"gzip".as_slice()), (ContentEncoding::Deflate, b"deflate"), (ContentEncoding::Br, b"br"), (ContentEncoding::Zstd, b"zstd")] {
        if !enc.is_supported() {
            assert_eq!(dcfg.decoder_for_encoding(tok).unwrap_err(), CodecError::UnsupportedEncoding);
            assert_eq!(dcfg.decoder_for_typed_encoding(enc).unwrap_err(), CodecError::UnsupportedEncoding);
            assert_eq!(tcfg.transcoder_for_header(tok, ContentEncoding::Identity, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);
            assert_eq!(tcfg.transcoder_for_header(b"identity", enc, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);
        }
    }

    #[cfg(feature = "std")]
    {
        use std::io::{Cursor, Read};
        let mut out = Vec::new();
        dcfg.reader_for_encoding(Cursor::new(b"secure-std-identity".as_slice()), b"identity").unwrap().read_to_end(&mut out).unwrap();
        assert_eq!(out, b"secure-std-identity");
        for (enc, tok) in [(ContentEncoding::Gzip, b"gzip".as_slice()), (ContentEncoding::Br, b"br"), (ContentEncoding::Zstd, b"zstd")] {
            if !enc.is_supported() {
                assert_eq!(dcfg.reader_for_encoding(Cursor::new(b"".as_slice()), tok).unwrap_err(), CodecError::UnsupportedEncoding);
            }
        }
    }
}

#[cfg(feature = "alloc")]
#[test]
fn rfc9842_dcb_dcz_transcoding_guards_and_identity_header_fast_path() {
    use marbhttp_body_secure::codec::{CodecError, CompressionLevel, ContentEncoding};
    use marbhttp_body_secure::{ContentTranscoder, HeaderUpdates, SecureContentTranscoder, SecureTranscodeConfig, TranscodeAction, TranscodePlan, TranscodePolicy};

    let tcfg = SecureTranscodeConfig::new().with_policy(TranscodePolicy::new().with_allow_dictionary_transcode(true));

    // 1. Identity header -> identity target uses PassThrough (no pipeline buffer) and single-pass header parse.
    let id_pt = tcfg.transcoder_for_header(b"identity", ContentEncoding::Identity, CompressionLevel::Fast).unwrap();
    assert!(id_pt.is_pass_through());
    assert_eq!(id_pt.origin(), ContentEncoding::Identity);
    assert_eq!(id_pt.target(), ContentEncoding::Identity);

    // 2. Non-pass-through plans advertising dcb/dcz MUST be rejected without a dictionary.
    for (ce, target) in [("dcb", ContentEncoding::Br), ("dcz", ContentEncoding::Zstd)] {
        let plan = TranscodePlan {
            origin: ContentEncoding::Identity,
            target,
            action: TranscodeAction::Encode(target),
            headers: HeaderUpdates { content_encoding: Some(ce), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
        };
        assert_eq!(ContentTranscoder::from_plan(&plan, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);
        assert_eq!(SecureContentTranscoder::from_plan(&plan, CompressionLevel::Fast, tcfg).unwrap_err(), CodecError::UnsupportedEncoding);
    }

    #[cfg(any(feature = "brotli", feature = "zstd"))]
    fn run_all(codec: &mut impl marbhttp_body_secure::codec::StreamCodec, input: &[u8]) -> Result<Vec<u8>, CodecError> {
        let (mut in_pos, mut out, mut tmp) = (0usize, Vec::new(), [0u8; 512]);
        loop {
            let p = codec.process(&input[in_pos..], &mut tmp, true)?;
            in_pos += p.consumed;
            out.extend_from_slice(&tmp[..p.produced]);
            if p.finished {
                return Ok(out);
            }
        }
    }

    #[cfg(any(feature = "brotli", feature = "zstd"))]
    let dict_bytes = b"shared-dictionary-prefix-for-rfc9842-transcode-tests-0123456789";
    #[cfg(any(feature = "brotli", feature = "zstd"))]
    let payload = b"shared-dictionary-prefix-for-rfc9842-transcode-tests-payload-body-repeated-shared-dictionary-prefix";

    #[cfg(feature = "brotli")]
    {
        use marbhttp_body_secure::codec::{BrotliSharedDictionary, DCB_MAGIC};
        let dict = BrotliSharedDictionary::new(dict_bytes).unwrap();
        let plan_dcb = TranscodePlan {
            origin: ContentEncoding::Identity,
            target: ContentEncoding::Br,
            action: TranscodeAction::Encode(ContentEncoding::Br),
            headers: HeaderUpdates { content_encoding: Some("dcb"), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
        };
        let mut enc = tcfg.transcoder_for_plan_with_dcb(&plan_dcb, dict.clone(), CompressionLevel::Fast).unwrap();
        let dcb_wire = run_all(&mut enc, payload).unwrap();
        assert_eq!(&dcb_wire[..4], &DCB_MAGIC);

        let mut dec = tcfg.transcoder_for_dcb(dict, ContentEncoding::Identity, CompressionLevel::Fast).unwrap();
        assert_eq!(run_all(&mut dec, &dcb_wire).unwrap(), payload);

        // Wrong dictionary hash must fail cleanly on decode.
        let wrong_dict = BrotliSharedDictionary::new(b"different-dictionary-bytes-for-negative-test").unwrap();
        let mut bad_dec = tcfg.transcoder_for_dcb(wrong_dict, ContentEncoding::Identity, CompressionLevel::Fast).unwrap();
        assert!(run_all(&mut bad_dec, &dcb_wire).is_err());
    }

    #[cfg(feature = "zstd")]
    {
        use marbhttp_body_secure::codec::DCZ_MAGIC;
        let plan_dcz = TranscodePlan {
            origin: ContentEncoding::Identity,
            target: ContentEncoding::Zstd,
            action: TranscodeAction::Encode(ContentEncoding::Zstd),
            headers: HeaderUpdates { content_encoding: Some("dcz"), add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
        };
        let mut enc = tcfg.transcoder_for_plan_with_dcz(&plan_dcz, dict_bytes, CompressionLevel::Fast).unwrap();
        let dcz_wire = run_all(&mut enc, payload).unwrap();
        assert_eq!(&dcz_wire[..8], &DCZ_MAGIC);

        let mut dec = tcfg.transcoder_for_dcz(dict_bytes, ContentEncoding::Identity, CompressionLevel::Fast).unwrap();
        assert_eq!(run_all(&mut dec, &dcz_wire).unwrap(), payload);

        // Wrong dictionary hash must fail cleanly on decode.
        let mut bad_dec = tcfg.transcoder_for_dcz(b"different-dictionary-bytes-for-negative-test", ContentEncoding::Identity, CompressionLevel::Fast).unwrap();
        assert!(run_all(&mut bad_dec, &dcz_wire).is_err());
    }
}

#[cfg(all(feature = "alloc", feature = "brotli", feature = "zstd"))]
#[test]
fn rfc9842_dcb_dcz_inbound_plain_decoder_rejected_and_negotiated_roundtrip() {
    use marbhttp_body_secure::codec::{
        BrotliSharedDictionary, CodecError, CompressionLevel, ContentEncoding, ContentEncodingDecoder, ContentEncodingEncoder, ContentTranscoder, DcbEncoder, DczEncoder, StreamCodec, TranscodeAction, TranscodePlan,
        DCB_MAGIC, DCZ_MAGIC,
    };
    use marbhttp_body_secure::{SecureContentTranscoder, SecureTranscodeConfig, TranscodePolicy, TranscodeRequest};

    // ContentEncoding parses dcb/dcz distinctly and plain codecs always reject them.
    assert_eq!(ContentEncoding::from_token(b"dcb"), Ok(ContentEncoding::Dcb));
    assert_eq!(ContentEncoding::from_token(b"dcz"), Ok(ContentEncoding::Dcz));
    assert!(ContentEncoding::Dcb.is_dictionary() && ContentEncoding::Dcz.is_dictionary());
    for enc in [ContentEncoding::Dcb, ContentEncoding::Dcz] {
        assert_eq!(ContentEncodingDecoder::try_from_encoding(enc).unwrap_err(), CodecError::UnsupportedEncoding);
        assert_eq!(ContentEncodingEncoder::try_new(enc).unwrap_err(), CodecError::UnsupportedEncoding);
    }

    let dict_bytes = b"wave128b-rfc9842-shared-dictionary-bytes-0123456789 ".repeat(16);
    let payload = b"wave128b-rfc9842-shared-dictionary-bytes-0123456789 payload=ok ".repeat(16);
    let br_dict = BrotliSharedDictionary::new(&dict_bytes).unwrap();
    let tcfg = SecureTranscodeConfig::new().with_policy(TranscodePolicy::new().with_allow_dictionary_transcode(true));

    // Negotiated inbound dcb/dcz plans MUST be rejected by plain from_plan() and succeed via explicit dictionary helpers.
    for (ce, expected_from) in [(b"dcb".as_slice(), ContentEncoding::Dcb), (b"dcz".as_slice(), ContentEncoding::Dcz)] {
        let req = TranscodeRequest::new().with_content_encoding(ce).with_accept_encoding(b"identity").with_available_dictionary(b":hash:");
        let dec = tcfg.negotiate_request(&req).unwrap();
        assert_eq!(dec.plan.action, TranscodeAction::Decode(expected_from));
        assert_eq!(ContentTranscoder::from_plan(&dec.plan, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);
        assert_eq!(SecureContentTranscoder::from_plan(&dec.plan, CompressionLevel::Fast, tcfg).unwrap_err(), CodecError::UnsupportedEncoding);
    }

    // End-to-end negotiated dcb -> identity and dcz -> identity via transcoder_for_plan_with_dcb/dcz.
    let mut dcb_wire = alloc::vec![0u8; payload.len() + 512];
    let n = DcbEncoder::new(br_dict.clone()).process(&payload, &mut dcb_wire, true).unwrap().produced;
    dcb_wire.truncate(n);
    assert_eq!(&dcb_wire[..4], &DCB_MAGIC);
    let dcb_req = TranscodeRequest::new().with_content_encoding(b"dcb").with_accept_encoding(b"identity").with_available_dictionary(b":hash:");
    let dcb_plan: TranscodePlan = tcfg.negotiate_request(&dcb_req).unwrap().plan;
    let mut dcb_tx = tcfg.transcoder_for_plan_with_dcb(&dcb_plan, br_dict, CompressionLevel::Fast).unwrap();
    let mut out = alloc::vec![0u8; payload.len() + 64];
    let dp = dcb_tx.process(&dcb_wire, &mut out, true).unwrap();
    assert!(dp.finished && &out[..dp.produced] == payload.as_slice());

    let mut dcz_wire = alloc::vec![0u8; payload.len() + 512];
    let dn = DczEncoder::new(&dict_bytes).unwrap().process(&payload, &mut dcz_wire, true).unwrap().produced;
    dcz_wire.truncate(dn);
    assert_eq!(&dcz_wire[..8], &DCZ_MAGIC);
    let dcz_req = TranscodeRequest::new().with_content_encoding(b"dcz").with_accept_encoding(b"identity").with_available_dictionary(b":hash:");
    let dcz_plan: TranscodePlan = tcfg.negotiate_request(&dcz_req).unwrap().plan;
    let mut dcz_tx = tcfg.transcoder_for_plan_with_dcz(&dcz_plan, &dict_bytes, CompressionLevel::Fast).unwrap();
    let zp = dcz_tx.process(&dcz_wire, &mut out, true).unwrap();
    assert!(zp.finished && &out[..zp.produced] == payload.as_slice());
}
