#![cfg(feature = "alloc")]

use marbhttp_body_secure::body::{Body, BodyFrame, Full};
use marbhttp_body_secure::codec::{CodecError, CompressionLevel, ContentEncoding, GzipEncoder, StreamCodec, ZstdDecoder};
use marbhttp_body_secure::{AllowedEncodings, SecureDecompressionConfig, SecureTranscodeConfig, TranscodeAction, TranscodeData};

fn run_codec<C: StreamCodec>(codec: &mut C, input: &[u8]) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    let mut pos = 0usize;
    while !codec.is_finished() {
        let end = (pos + 64).min(input.len());
        let p = codec.process(&input[pos..end], &mut buf, end == input.len())?;
        pos += p.consumed;
        out.extend_from_slice(&buf[..p.produced]);
        if p.finished {
            break;
        }
    }
    Ok(out)
}

#[test]
fn secure_transcode_enforces_allowlist_and_bomb_limits() {
    let plain = b"{\"message\":\"secure transcoding pipeline test\",\"items\":[1,2,3,4,5,6,7,8,9,10]}".repeat(25);
    let gz = run_codec(&mut GzipEncoder::new(), &plain).unwrap();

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
    let roundtrip = run_codec(&mut ZstdDecoder::new(), &zstd_wire).unwrap();
    assert_eq!(roundtrip, plain);

    // 3. Decompression bomb during gzip -> zstd transcoding is aborted by SecureDecompressionConfig
    let bomb_plain = vec![b'Z'; 128 * 1024];
    let bomb_gz = run_codec(&mut GzipEncoder::new(), &bomb_plain).unwrap();
    let strict_cfg = SecureTranscodeConfig::new().with_decompression(SecureDecompressionConfig::new().with_max_output_bytes(8192).with_max_expansion_ratio(20).with_ratio_grace_bytes(1024));
    let mut tc = strict_cfg.transcoder_for_plan(&plan, CompressionLevel::Fast).unwrap();
    let err = run_codec(&mut tc, &bomb_gz).unwrap_err();
    assert!(matches!(err, CodecError::DecompressedTooLarge | CodecError::ExpansionRatioExceeded), "unexpected error: {err:?}");
}
