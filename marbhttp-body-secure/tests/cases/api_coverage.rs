//! Behavioral coverage tests for public APIs across `marbhttp-body-secure`.

use core::time::Duration;

use marbhttp_body::body::{Body, BodyFrame, Full};
use marbhttp_body::codec::{CodecError, IdentityCodec, StreamCodec};
use marbhttp_body::ndjson::NdjsonFormat;
use marbhttp_body_secure::{BodyTimeoutConfig, SecureDecompressionConfig, SecureNdjsonConfig, TimeoutBody, TrailerAllowlist};

use crate::clock::CountingClock;

#[test]
fn no_std_allowlist_ndjson_decompression_wrap_and_timeout_clock() {
    let empty_seeded = TrailerAllowlist::empty_with_seed(0xA5A5_5A5A_1234_5678);
    assert!(!empty_seeded.as_ref().contains(b"x-digest"));

    let ncfg = SecureNdjsonConfig::new().with_format(NdjsonFormat::JsonSeq);
    assert_eq!(ncfg.inner.format, NdjsonFormat::JsonSeq);

    let dcfg = SecureDecompressionConfig::new().with_max_output_bytes(8);
    let mut wrapped = dcfg.wrap(IdentityCodec::new());
    let mut out = [0u8; 16];
    let p = wrapped.process(b"12345", &mut out, false).unwrap();
    assert_eq!((p.consumed, p.produced, &out[..p.produced]), (5, 5, b"12345".as_slice()));
    assert_eq!(wrapped.process(b"6789", &mut out, true).unwrap_err(), CodecError::DecompressedTooLarge);

    let clk = CountingClock::new(100);
    let mut tbody = TimeoutBody::new(Full::new(b"hi".as_slice()), BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))), &clk);
    assert_eq!(tbody.clock().reads.get(), 0);
    assert!(matches!(tbody.next_frame().unwrap(), Some(BodyFrame::Data(b)) if b == b"hi"));
    assert!(tbody.clock().reads.get() > 0);
}

#[cfg(feature = "alloc")]
mod alloc_disabled_codec_guards {
    use marbhttp_body_secure::multipart::{SecureMultipartBodyBuilder, SecureMultipartConfig};

    #[test]
    fn alloc_multipart_config_builders_and_secure_ndjson_encoder() {
        let mcfg = SecureMultipartConfig::new();
        let b1: SecureMultipartBodyBuilder<core::convert::Infallible> = SecureMultipartBodyBuilder::from_random_bytes_with_config([0x22; 30], mcfg).unwrap();
        assert!(!b1.boundary().is_empty());
        let b2: SecureMultipartBodyBuilder<core::convert::Infallible> = SecureMultipartBodyBuilder::byteranges_with_config(b"sec-br", mcfg).unwrap();
        assert_eq!(b2.boundary(), b"sec-br");

        let mut enc: marbhttp_body_secure::SecureNdjsonEncoder = marbhttp_body_secure::SecureNdjsonConfig::new().encoder();
        let mut out = [0u8; 32];
        let mut sink = marbhttp_body_secure::SliceSink::new(&mut out);
        enc.write_record(b"{\"k\":1}", &mut sink).unwrap();
        assert_eq!(sink.as_slice(), b"{\"k\":1}\n");
    }

    #[cfg(not(feature = "deflate"))]
    #[test]
    fn disabled_deflate_secure_guards_return_unsupported_encoding() {
        use marbhttp_body::body::{Body, Full};
        use marbhttp_body::codec::{CodecError, CompressionLevel, ContentEncoding, StreamCodec};
        use marbhttp_body_secure::{SecureDecompressionConfig, SecureTranscodeConfig};

        let dcfg = SecureDecompressionConfig::new();
        let tcfg = SecureTranscodeConfig::new();
        let mut out = [0u8; 32];
        for (hdr, enc) in [(b"gzip".as_slice(), ContentEncoding::Gzip), (b"deflate".as_slice(), ContentEncoding::Deflate)] {
            let mut dec = dcfg.decoder_for_encoding(hdr).unwrap();
            assert_eq!(dec.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));

            let mut dec_t = dcfg.decoder_for_typed_encoding(enc).unwrap();
            assert_eq!(dec_t.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));

            let mut body = dcfg.body_for_encoding(Full::new(b"payload".as_slice()), hdr).unwrap();
            assert_eq!(body.next_frame(), Err(CodecError::UnsupportedEncoding));

            let plan = tcfg.negotiate(enc, Some(b"identity"), Some(b"text/plain"), Some(2048)).unwrap();
            let mut tc = tcfg.transcoder_for_plan(&plan, CompressionLevel::Fast).unwrap();
            assert_eq!(tc.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));
        }
    }

    #[cfg(not(feature = "brotli"))]
    #[test]
    fn disabled_brotli_secure_guards_return_unsupported_encoding() {
        use marbhttp_body::body::{Body, Full};
        use marbhttp_body::codec::{CodecError, CompressionLevel, ContentEncoding, StreamCodec};
        use marbhttp_body_secure::{SecureDecompressionConfig, SecureTranscodeConfig};

        let dcfg = SecureDecompressionConfig::new();
        let tcfg = SecureTranscodeConfig::new();
        let mut out = [0u8; 32];

        let mut dec = dcfg.decoder_for_encoding(b"br").unwrap();
        assert_eq!(dec.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));

        let mut dec_t = dcfg.decoder_for_typed_encoding(ContentEncoding::Br).unwrap();
        assert_eq!(dec_t.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));

        let mut body = dcfg.body_for_encoding(Full::new(b"payload".as_slice()), b"br").unwrap();
        assert_eq!(body.next_frame(), Err(CodecError::UnsupportedEncoding));

        let plan = tcfg.negotiate(ContentEncoding::Br, Some(b"identity"), Some(b"text/plain"), Some(2048)).unwrap();
        let mut tc = tcfg.transcoder_for_plan(&plan, CompressionLevel::Fast).unwrap();
        assert_eq!(tc.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));
    }

    #[cfg(not(feature = "zstd"))]
    #[test]
    fn disabled_zstd_secure_guards_return_unsupported_encoding() {
        use marbhttp_body::body::{Body, Full};
        use marbhttp_body::codec::{CodecError, CompressionLevel, ContentEncoding, StreamCodec};
        use marbhttp_body_secure::{SecureDecompressionConfig, SecureTranscodeConfig};

        let dcfg = SecureDecompressionConfig::new();
        let tcfg = SecureTranscodeConfig::new();
        let mut out = [0u8; 32];

        let mut dec = dcfg.decoder_for_encoding(b"zstd").unwrap();
        assert_eq!(dec.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));

        let mut dec_t = dcfg.decoder_for_typed_encoding(ContentEncoding::Zstd).unwrap();
        assert_eq!(dec_t.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));

        let mut body = dcfg.body_for_encoding(Full::new(b"payload".as_slice()), b"zstd").unwrap();
        assert_eq!(body.next_frame(), Err(CodecError::UnsupportedEncoding));

        let plan = tcfg.negotiate(ContentEncoding::Zstd, Some(b"identity"), Some(b"text/plain"), Some(2048)).unwrap();
        let mut tc = tcfg.transcoder_for_plan(&plan, CompressionLevel::Fast).unwrap();
        assert_eq!(tc.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));
    }
}

#[cfg(all(feature = "deflate", feature = "brotli", feature = "zstd"))]
mod alloc_coverage {
    extern crate alloc;
    use alloc::vec::Vec;

    use marbhttp_body::codec::{negotiate_transcoding, CompressionLevel, ContentEncoding, GzipEncoder, TranscodePolicy, ZstdDecoder};
    use marbhttp_body_secure::{SecureContentTranscoder, SecureTranscodeConfig};

    use crate::common::codec::{codec_all, run_codec_chunked};

    #[test]
    fn alloc_secure_content_transcoder_from_plan_and_multipart_config_builders() {
        let payload = b"secure-transcode-plan-payload-0123456789-".repeat(8);
        let gz = codec_all(GzipEncoder::with_level(CompressionLevel::Fast), &payload).unwrap();
        let plan = negotiate_transcoding(ContentEncoding::Gzip, Some(b"zstd"), Some(b"text/plain"), Some(payload.len() as u64), &TranscodePolicy::new()).unwrap();

        let mut tc = SecureContentTranscoder::from_plan(&plan, CompressionLevel::Fast, SecureTranscodeConfig::new()).unwrap();
        assert_eq!((tc.origin(), tc.target()), (ContentEncoding::Gzip, ContentEncoding::Zstd));
        let z_wire: Vec<u8> = run_codec_chunked(&mut tc, &gz, 11, 23).unwrap();
        assert_eq!(codec_all(ZstdDecoder::new(), &z_wire).unwrap(), payload);
    }

    #[test]
    fn alloc_decoder_for_typed_encoding_allowlist_and_bomb_guard() {
        use marbhttp_body::codec::{AllowedEncodings, BrotliEncoder, CodecError, ZlibEncoder, ZstdEncoder};
        use marbhttp_body_secure::SecureDecompressionConfig;

        let plain = b"typed-encoding-decoder-test-payload-0123456789".repeat(8);
        let cfg = SecureDecompressionConfig::new().with_max_output_bytes(4096);

        for (enc, wire) in [
            (ContentEncoding::Identity, plain.clone()),
            (ContentEncoding::Gzip, codec_all(GzipEncoder::with_level(CompressionLevel::Fast), &plain).unwrap()),
            (ContentEncoding::Deflate, codec_all(ZlibEncoder::with_level(CompressionLevel::Fast), &plain).unwrap()),
            (ContentEncoding::Zstd, codec_all(ZstdEncoder::with_level(CompressionLevel::Fast), &plain).unwrap()),
            (ContentEncoding::Br, codec_all(BrotliEncoder::with_level(CompressionLevel::Fast), &plain).unwrap()),
        ] {
            let mut dec = cfg.decoder_for_typed_encoding(enc).unwrap();
            assert_eq!(run_codec_chunked(&mut dec, &wire, 17, 29).unwrap(), plain);
        }

        // Allowlist rejection.
        let no_zstd = SecureDecompressionConfig::new().with_allowed_encodings(AllowedEncodings::all().with_zstd(false));
        assert_eq!(no_zstd.decoder_for_typed_encoding(ContentEncoding::Zstd).unwrap_err(), CodecError::UnsupportedEncoding);

        // Bomb cap enforcement.
        let gz = codec_all(GzipEncoder::with_level(CompressionLevel::Fast), &plain).unwrap();
        let tiny = SecureDecompressionConfig::new().with_max_output_bytes(16);
        let mut dec = tiny.decoder_for_typed_encoding(ContentEncoding::Gzip).unwrap();
        assert_eq!(run_codec_chunked(&mut dec, &gz, 17, 29).unwrap_err(), CodecError::DecompressedTooLarge);
    }
}

#[cfg(feature = "std")]
mod std_coverage {
    use std::io::{Cursor, Read};
    use std::time::Duration;

    use marbhttp_body::body::{Body, BodyFrame, Full};
    use marbhttp_body::codec::{CompressionLevel, DeflateEncoder, ZlibEncoder};
    use marbhttp_body::Framing;
    use marbhttp_body_secure::multipart::{SecureMultipartBodyBuilder, SecureMultipartConfig};
    use marbhttp_body_secure::{BodyTimeoutConfig, SecureBodyConfig, SecureDecompressionConfig, SecureTimeoutConfig, TimeoutBody};

    use crate::common::codec::codec_all;

    #[test]
    fn std_zlib_deflate_readers_timeout_and_multipart_random_config() {
        let plain = b"secure-zlib-and-deflate-reader-payload";
        let zlib_wire = codec_all(ZlibEncoder::with_level(CompressionLevel::Fast), plain).unwrap();
        let deflate_wire = codec_all(DeflateEncoder::with_level(CompressionLevel::Fast), plain).unwrap();

        let dcfg = SecureDecompressionConfig::new().with_max_output_bytes(1024);
        let mut zr = dcfg.zlib_reader(Cursor::new(zlib_wire.clone()));
        let mut zout = Vec::new();
        zr.read_to_end(&mut zout).unwrap();
        assert_eq!(zout, plain);

        let mut dr = dcfg.deflate_reader(Cursor::new(deflate_wire.clone()));
        let mut dout = Vec::new();
        dr.read_to_end(&mut dout).unwrap();
        assert_eq!(dout, plain);

        // Bomb cap enforced by zlib_reader and deflate_reader
        let tiny_cfg = SecureDecompressionConfig::new().with_max_output_bytes(8);
        let mut zr_fail = tiny_cfg.zlib_reader(Cursor::new(zlib_wire));
        let zerr = zr_fail.read_to_end(&mut Vec::new()).unwrap_err();
        crate::common::io::assert_io_err(&zerr, std::io::ErrorKind::InvalidData, &marbhttp_body::codec::CodecError::DecompressedTooLarge);
        let mut dr_fail = tiny_cfg.deflate_reader(Cursor::new(deflate_wire));
        let derr = dr_fail.read_to_end(&mut Vec::new()).unwrap_err();
        crate::common::io::assert_io_err(&derr, std::io::ErrorKind::InvalidData, &marbhttp_body::codec::CodecError::DecompressedTooLarge);

        // TimeoutBody::with_std_clock & StdMonotonicClock
        let clk = marbhttp_body_secure::StdMonotonicClock::default();
        let t0 = marbhttp_body_secure::BodyClock::now(&clk);
        assert!(marbhttp_body_secure::BodyClock::now(&clk) >= t0);
        let mut tb = TimeoutBody::with_std_clock(Full::new(b"std-clock-body".as_slice()), BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))));
        assert!(matches!(tb.next_frame().unwrap(), Some(BodyFrame::Data(b)) if b == b"std-clock-body"));

        // SecureTimeoutConfig::{wrap_reader, body_reader} + TimeoutReader::{get_mut, clock}
        let tcfg = SecureTimeoutConfig::new(SecureBodyConfig::new(), BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))));
        let mut tr = tcfg.wrap_reader(Cursor::new(b"wrapped-reader".to_vec()));
        let t_tr = marbhttp_body_secure::BodyClock::now(tr.clock());
        assert!(marbhttp_body_secure::BodyClock::now(tr.clock()) >= t_tr);
        assert_eq!(tr.get_mut().position(), 0);
        let mut rbuf = Vec::new();
        tr.read_to_end(&mut rbuf).unwrap();
        assert_eq!(rbuf, b"wrapped-reader");

        let mut br = tcfg.body_reader(Cursor::new(b"body-reader".to_vec()), Framing::ContentLength(11)).unwrap();
        let mut bbuf = Vec::new();
        br.read_to_end(&mut bbuf).unwrap();
        assert_eq!(bbuf, b"body-reader");

        let b_rand: SecureMultipartBodyBuilder<core::convert::Infallible> = SecureMultipartBodyBuilder::with_random_boundary_and_config(SecureMultipartConfig::new()).unwrap();
        assert!(!b_rand.boundary().is_empty());

        // Direct SecureFormWriter & SecureNdjsonWriter usage
        let mut fw: marbhttp_body_secure::SecureFormWriter<Vec<u8>> = marbhttp_body_secure::SecureFormEncoder::new(marbhttp_body_secure::SecureFormConfig::new()).into_writer(Vec::new());
        fw.field(b"a", b"1").unwrap();
        assert_eq!(fw.into_inner(), b"a=1");

        let mut nw: marbhttp_body_secure::SecureNdjsonWriter<Vec<u8>> = marbhttp_body_secure::SecureNdjsonConfig::new().writer(Vec::new());
        nw.write_records_vectored(&[b"{\"n\":1}".as_slice(), b"{\"n\":2}".as_slice()]).unwrap();
        assert_eq!(nw.into_inner(), b"{\"n\":1}\n{\"n\":2}\n");
    }
}
