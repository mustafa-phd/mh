#[cfg(feature = "std")]
use crate::common::codec::run_codec_chunked;
#[cfg(feature = "std")]
use marbhttp_body_secure::body::{Body, BodyFrame, Full};
#[cfg(feature = "std")]
use marbhttp_body_secure::codec::{CodecError, CompressionLevel, ContentEncoding, GzipEncoder, ZstdDecoder};
#[cfg(feature = "std")]
use marbhttp_body_secure::{AllowedEncodings, SecureDecompressionConfig, SecureTranscodeConfig, TranscodeAction, TranscodeData};

#[cfg(feature = "std")]
#[test]
fn secure_transcode_enforces_allowlist_and_bomb_limits() {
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

    // 3. Decompression bomb during gzip -> zstd transcoding is aborted by SecureDecompressionConfig
    let bomb_plain = vec![b'Z'; 128 * 1024];
    let bomb_gz = run_codec_chunked(&mut GzipEncoder::new(), &bomb_plain, 64, 256).unwrap();
    let strict_cfg = SecureTranscodeConfig::new().with_decompression(SecureDecompressionConfig::new().with_max_output_bytes(8192).with_max_expansion_ratio(20).with_ratio_grace_bytes(1024));
    let mut tc = strict_cfg.transcoder_for_plan(&plan, CompressionLevel::Fast).unwrap();
    let err = run_codec_chunked(&mut tc, &bomb_gz, 64, 256).unwrap_err();
    assert!(matches!(err, CodecError::DecompressedTooLarge | CodecError::ExpansionRatioExceeded), "unexpected error: {err:?}");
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
