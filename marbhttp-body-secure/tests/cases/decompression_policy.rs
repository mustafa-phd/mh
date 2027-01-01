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

#[cfg(feature = "deflate")]
#[test]
fn secure_decompression_allowlist_and_gzip_header_cap_alloc() {
    extern crate alloc;
    use alloc::vec::Vec;
    use marbhttp_body_secure::codec::{CodecError, CompressionLevel, GzipDecoder, GzipEncoder, GzipHeaderBuilder, StreamCodec};
    use marbhttp_body_secure::{Body, BodyFrame, Full};

    // Per-algorithm allow/deny + x-gzip alias handling
    let no_gzip = SecureDecompressionConfig::new().with_gzip(false);
    assert_eq!(no_gzip.decoder_for_encoding(b"gzip").unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(no_gzip.decoder_for_encoding(b"x-gzip").unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(no_gzip.decoder_for_encoding(b"X-GZIP").unwrap_err(), CodecError::UnsupportedEncoding);
    assert!(no_gzip.decoder_for_encoding(b"deflate").is_ok());
    assert_eq!(no_gzip.decoder_for_encoding(b"zstd").is_ok(), cfg!(feature = "zstd"));
    assert_eq!(no_gzip.decoder_for_encoding(b"br").is_ok(), cfg!(feature = "brotli"));
    assert!(no_gzip.decoder_for_encoding(b"identity").is_ok());

    let no_identity = SecureDecompressionConfig::new().with_identity(false);
    for hdr in [b"identity".as_slice(), b"gzip, identity", b"", b"   ", b" , "] {
        assert_eq!(no_identity.decoder_for_encoding(hdr).unwrap_err(), CodecError::UnsupportedEncoding);
        assert_eq!(no_identity.body_for_encoding(Full::new(b"".as_slice()), hdr).unwrap_err(), CodecError::UnsupportedEncoding);
    }
    // Default config still accepts empty and comma-only Content-Encoding as identity
    let default_cfg = SecureDecompressionConfig::new();
    for hdr in [b"".as_slice(), b" , "] {
        let mut dec = default_cfg.decoder_for_encoding(hdr).unwrap();
        let mut out = [0u8; 16];
        let p = dec.process(b"plain", &mut out, true).unwrap();
        assert_eq!((p.produced, p.finished, &out[..p.produced]), (5, true, b"plain".as_slice()));
    }

    // Stacked header rejected when either layer is disallowed
    let no_br = SecureDecompressionConfig::new().with_br(false);
    assert_eq!(no_br.decoder_for_encoding(b"gzip, br").unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(no_br.decoder_for_encoding(b"br, gzip").unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(no_br.body_for_encoding(Full::new(b"".as_slice()), b"gzip, br").unwrap_err(), CodecError::UnsupportedEncoding);

    let only_zstd = SecureDecompressionConfig::new().with_allowed_encodings(AllowedEncodings::none().with_zstd(true));
    assert_eq!(only_zstd.decoder_for_encoding(b"zstd").is_ok(), cfg!(feature = "zstd"));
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
    assert_eq!(body_tight.next_frame(), Err(CodecError::InvalidData));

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

    // GzipDecoder::with_max_header_bytes boundaries: 0, 10, cumulative multi-member across reset_member, and reset()
    let mut min_enc = GzipEncoder::new();
    let mut min_gz = [0u8; 128];
    let p_min = min_enc.process(b"m1", &mut min_gz, true).unwrap();
    let member1 = &min_gz[..p_min.produced];

    let mut dec0 = GzipDecoder::new().with_max_header_bytes(0);
    assert_eq!(dec0.process(member1, &mut out, true), Err(CodecError::InvalidData));

    let mut dec10 = GzipDecoder::new().with_max_header_bytes(10);
    let p10 = dec10.process(member1, &mut out, true).unwrap();
    assert_eq!((p10.finished, &out[..p10.produced]), (true, b"m1".as_slice()));

    let mut dec10_fname = GzipDecoder::new().with_max_header_bytes(10);
    assert_eq!(dec10_fname.process(gz, &mut out, true), Err(CodecError::InvalidData));

    // Concatenated 2-member gzip stream: each member has a 10-byte header -> 20 cumulative header bytes
    let mut two_members = Vec::with_capacity(member1.len() * 2);
    two_members.extend_from_slice(member1);
    two_members.extend_from_slice(member1);

    let mut dec_cum_fail = GzipDecoder::new().with_max_header_bytes(15);
    assert_eq!(dec_cum_fail.process(&two_members, &mut out, true), Err(CodecError::InvalidData));

    // Calling reset() clears cumulative header byte counter so a fresh single member succeeds
    dec_cum_fail.reset();
    let p_after_reset = dec_cum_fail.process(member1, &mut out, true).unwrap();
    assert_eq!((p_after_reset.finished, &out[..p_after_reset.produced]), (true, b"m1".as_slice()));

    // Exact 20-byte cumulative cap allows both members
    let mut dec_cum_ok = GzipDecoder::new().with_max_header_bytes(20);
    let p20 = dec_cum_ok.process(&two_members, &mut out, true).unwrap();
    assert_eq!((p20.finished, &out[..p20.produced]), (true, b"m1m1".as_slice()));
}

#[cfg(all(feature = "std", feature = "deflate"))]
#[test]
fn secure_decompression_allowlist_and_gzip_header_cap_std_readers() {
    use marbhttp_body_secure::codec::{CodecError, CompressionLevel, GzipEncoder, GzipHeaderBuilder, StreamCodec};
    use std::io::{ErrorKind, Read};

    let no_deflate = SecureDecompressionConfig::new().with_deflate(false);
    assert_eq!(no_deflate.reader_for_encoding(&b""[..], b"deflate").unwrap_err(), CodecError::UnsupportedEncoding);

    let no_identity = SecureDecompressionConfig::new().with_identity(false);
    assert_eq!(no_identity.reader_for_encoding(&b""[..], b"").unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(no_identity.reader_for_encoding(&b""[..], b" , ").unwrap_err(), CodecError::UnsupportedEncoding);

    let hdr = GzipHeaderBuilder::new().filename(b"long-filename-exceeding-tight-gzip-header-cap.bin").build();
    let mut enc = GzipEncoder::with_header(CompressionLevel::Default, hdr);
    let mut gz = [0u8; 256];
    let p = enc.process(b"payload", &mut gz, true).unwrap();
    let gz = &gz[..p.produced];

    let tight = SecureDecompressionConfig::new().with_max_gzip_header_bytes(24);
    let mut r_tight = tight.gzip_reader(gz);
    let mut buf = Vec::new();
    let err = r_tight.read_to_end(&mut buf).unwrap_err();
    crate::common::io::assert_io_err(&err, ErrorKind::InvalidData, &CodecError::InvalidData);

    let mut r_enc_tight = tight.reader_for_encoding(gz, b"x-gzip").unwrap();
    let err2 = r_enc_tight.read_to_end(&mut buf).unwrap_err();
    crate::common::io::assert_io_err(&err2, ErrorKind::InvalidData, &CodecError::InvalidData);

    let roomy = SecureDecompressionConfig::new().with_max_gzip_header_bytes(256);
    let mut r_ok = roomy.gzip_reader(gz);
    let mut plain = Vec::new();
    r_ok.read_to_end(&mut plain).unwrap();
    assert_eq!(plain, b"payload");
}
