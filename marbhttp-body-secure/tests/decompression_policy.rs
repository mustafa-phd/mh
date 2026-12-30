use marbhttp_body_secure::codec::{AllowedEncodings, ContentEncoding, DEFAULT_MAX_GZIP_HEADER_BYTES};
use marbhttp_body_secure::SecureDecompressionConfig;

#[test]
fn allowed_encodings_bitmask_and_defaults_no_std() {
    assert_eq!(DEFAULT_MAX_GZIP_HEADER_BYTES, 64 * 1024);

    let all = AllowedEncodings::all();
    for enc in [ContentEncoding::Identity, ContentEncoding::Gzip, ContentEncoding::Deflate, ContentEncoding::Zstd, ContentEncoding::Br] {
        assert!(all.allows(enc));
    }

    let none = AllowedEncodings::none();
    for enc in [ContentEncoding::Identity, ContentEncoding::Gzip, ContentEncoding::Deflate, ContentEncoding::Zstd, ContentEncoding::Br] {
        assert!(!none.allows(enc));
    }

    let cfg = SecureDecompressionConfig::new();
    assert_eq!(cfg.allowed_encodings, AllowedEncodings::all());
    assert_eq!(cfg.max_gzip_header_bytes, DEFAULT_MAX_GZIP_HEADER_BYTES);

    let custom = cfg.with_gzip(false).with_br(false).with_max_gzip_header_bytes(1024);
    assert!(custom.allowed_encodings.allows(ContentEncoding::Identity));
    assert!(!custom.allowed_encodings.allows(ContentEncoding::Gzip));
    assert!(custom.allowed_encodings.allows(ContentEncoding::Deflate));
    assert!(custom.allowed_encodings.allows(ContentEncoding::Zstd));
    assert!(!custom.allowed_encodings.allows(ContentEncoding::Br));
    assert_eq!(custom.max_gzip_header_bytes, 1024);
}

#[cfg(feature = "alloc")]
#[test]
fn secure_decompression_allowlist_and_gzip_header_cap_alloc() {
    extern crate alloc;
    use alloc::vec::Vec;
    use marbhttp_body_secure::codec::{CodecError, CompressionLevel, GzipEncoder, GzipHeaderBuilder, StreamCodec};
    use marbhttp_body_secure::{Body, BodyFrame, Full};

    // Per-algorithm allow/deny + x-gzip alias handling
    let no_gzip = SecureDecompressionConfig::new().with_gzip(false);
    assert_eq!(no_gzip.decoder_for_encoding(b"gzip").unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(no_gzip.decoder_for_encoding(b"x-gzip").unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(no_gzip.decoder_for_encoding(b"X-GZIP").unwrap_err(), CodecError::UnsupportedEncoding);
    assert!(no_gzip.decoder_for_encoding(b"deflate").is_ok());
    assert!(no_gzip.decoder_for_encoding(b"zstd").is_ok());
    assert!(no_gzip.decoder_for_encoding(b"br").is_ok());
    assert!(no_gzip.decoder_for_encoding(b"identity").is_ok());

    let no_identity = SecureDecompressionConfig::new().with_identity(false);
    assert_eq!(no_identity.decoder_for_encoding(b"identity").unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(no_identity.decoder_for_encoding(b"gzip, identity").unwrap_err(), CodecError::UnsupportedEncoding);

    // Stacked header rejected when either layer is disallowed
    let no_br = SecureDecompressionConfig::new().with_br(false);
    assert_eq!(no_br.decoder_for_encoding(b"gzip, br").unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(no_br.decoder_for_encoding(b"br, gzip").unwrap_err(), CodecError::UnsupportedEncoding);
    assert!(no_br.body_for_encoding(Full::new(b"".as_slice()), b"gzip, br").is_err());

    let only_zstd = SecureDecompressionConfig::new().with_allowed_encodings(AllowedEncodings::none().with_zstd(true));
    assert!(only_zstd.decoder_for_encoding(b"zstd").is_ok());
    assert_eq!(only_zstd.decoder_for_encoding(b"deflate").unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(only_zstd.decoder_for_encoding(b"gzip").unwrap_err(), CodecError::UnsupportedEncoding);

    // Custom max_gzip_header_bytes enforcement via decoder_for_encoding and body_for_encoding
    let hdr = GzipHeaderBuilder::new().filename(b"very-long-metadata-filename-for-header-cap-testing.txt").comment(b"extra-comment-bytes-0123456789").build();
    let mut enc = GzipEncoder::with_header(CompressionLevel::Default, hdr);
    let mut gz = [0u8; 512];
    let p = enc.process(b"hello gzip header cap", &mut gz, true).unwrap();
    let gz = &gz[..p.produced];

    // Tight cap rejects oversized gzip header
    let tight = SecureDecompressionConfig::new().with_max_gzip_header_bytes(32);
    let mut dec_tight = tight.decoder_for_encoding(b"gzip").unwrap();
    let mut out = [0u8; 64];
    assert_eq!(dec_tight.process(gz, &mut out, true), Err(CodecError::InvalidData));

    let mut body_tight = tight.body_for_encoding(Full::new(gz), b"gzip").unwrap();
    assert!(body_tight.next_frame().is_err());

    // Sufficient cap decodes cleanly
    let roomy = SecureDecompressionConfig::new().with_max_gzip_header_bytes(256);
    let mut body_roomy = roomy.body_for_encoding(Full::new(gz), b"gzip").unwrap();
    let mut plain = Vec::new();
    while let Some(frame) = body_roomy.next_frame().unwrap() {
        if let BodyFrame::Data(d) = frame {
            plain.extend_from_slice(&d);
        }
    }
    assert_eq!(plain, b"hello gzip header cap");
}

#[cfg(feature = "std")]
#[test]
fn secure_decompression_allowlist_and_gzip_header_cap_std_readers() {
    use marbhttp_body_secure::codec::{CodecError, CompressionLevel, GzipEncoder, GzipHeaderBuilder, StreamCodec};
    use std::io::Read;

    let no_deflate = SecureDecompressionConfig::new().with_deflate(false);
    assert_eq!(no_deflate.reader_for_encoding(&b""[..], b"deflate").unwrap_err(), CodecError::UnsupportedEncoding);

    let hdr = GzipHeaderBuilder::new().filename(b"long-filename-exceeding-tight-gzip-header-cap.bin").build();
    let mut enc = GzipEncoder::with_header(CompressionLevel::Default, hdr);
    let mut gz = [0u8; 256];
    let p = enc.process(b"payload", &mut gz, true).unwrap();
    let gz = &gz[..p.produced];

    let tight = SecureDecompressionConfig::new().with_max_gzip_header_bytes(24);
    let mut r_tight = tight.gzip_reader(gz);
    let mut buf = Vec::new();
    let err = r_tight.read_to_end(&mut buf).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    let mut r_enc_tight = tight.reader_for_encoding(gz, b"x-gzip").unwrap();
    let err2 = r_enc_tight.read_to_end(&mut buf).unwrap_err();
    assert_eq!(err2.kind(), std::io::ErrorKind::InvalidData);

    let roomy = SecureDecompressionConfig::new().with_max_gzip_header_bytes(256);
    let mut r_ok = roomy.gzip_reader(gz);
    let mut plain = Vec::new();
    r_ok.read_to_end(&mut plain).unwrap();
    assert_eq!(plain, b"payload");
}
