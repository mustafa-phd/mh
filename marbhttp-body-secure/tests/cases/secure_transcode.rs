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
    let dec = cfg.negotiate_request(&req).unwrap();
    assert_eq!(dec.plan.action, TranscodeAction::Transcode { from: ContentEncoding::Gzip, to: ContentEncoding::Zstd });
    assert_eq!(dec.guard_reason, None);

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

    let hdec = cfg.negotiate_headers(Some(200), Some(&req_hdrs), &resp_hdrs).unwrap();
    assert_eq!(hdec.plan.action, TranscodeAction::Transcode { from: ContentEncoding::Gzip, to: ContentEncoding::Zstd });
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
