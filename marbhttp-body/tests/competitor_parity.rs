//! Integration tests for Body Competitor Parity features in `marbhttp-body`:
//! 1. Compression sync-flush (`StreamCodec::sync_flush` and `CodecWriter::flush`)
//! 2. `MultipartBodyBuilder` `Send` bound and custom per-part headers
//! 3. Header-driven & stacked `Content-Encoding` decoding (`ContentEncodingDecoder`, `CodecBody`, `CodecReader`)

#[cfg(feature = "alloc")]
extern crate alloc;

use marbhttp_body::codec::{CodecError, ContentEncoding, DEFAULT_MAX_ENCODING_DEPTH};

#[test]
fn content_encoding_token_parsing_no_std() {
    assert_eq!(DEFAULT_MAX_ENCODING_DEPTH, 4);
    for (tok, exp) in [
        (b"identity".as_slice(), Ok(ContentEncoding::Identity)),
        (b"IDENTITY", Ok(ContentEncoding::Identity)),
        (b"gzip", Ok(ContentEncoding::Gzip)),
        (b"x-gzip", Ok(ContentEncoding::Gzip)),
        (b"X-GZIP", Ok(ContentEncoding::Gzip)),
        (b"deflate", Ok(ContentEncoding::Deflate)),
        (b"DeFlAtE", Ok(ContentEncoding::Deflate)),
        (b"br", Err(CodecError::UnsupportedEncoding)),
        (b"zstd", Err(CodecError::UnsupportedEncoding)),
        (b"", Err(CodecError::UnsupportedEncoding)),
    ] {
        assert_eq!(ContentEncoding::from_token(tok), exp);
    }
}

#[cfg(feature = "alloc")]
#[path = "common/body_drain.rs"]
mod body_drain;
#[cfg(feature = "alloc")]
#[path = "common/codec_driver.rs"]
mod codec_driver;
#[cfg(feature = "alloc")]
#[path = "mp_common/driver.rs"]
mod mp_driver;

#[cfg(feature = "alloc")]
fn decode_incremental<D: marbhttp_body::codec::StreamCodec>(dec: &mut D, input: &[u8], is_eof: bool) -> (alloc::vec::Vec<u8>, bool) {
    let (mut out, mut tmp, mut pos) = (alloc::vec::Vec::new(), [0u8; 64], 0usize);
    loop {
        let p = dec.process(&input[pos..], &mut tmp, is_eof).unwrap();
        pos += p.consumed;
        out.extend_from_slice(&tmp[..p.produced]);
        if p.finished {
            return (out, true);
        }
        if p.consumed == 0 && p.produced == 0 {
            assert_eq!(pos, input.len());
            return (out, false);
        }
    }
}

#[cfg(feature = "alloc")]
mod alloc_tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use marbhttp_body::codec::{
        parse_content_encoding, CodecBody, CodecError, CompressionLevel, ContentEncoding, ContentEncodingDecoder, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, StreamCodec, ZlibDecoder, ZlibEncoder,
    };
    use marbhttp_body::multipart::{MultipartBody, MultipartBodyBuilder, MultipartConfig, MultipartDecoder};
    use marbhttp_body::{Body, Full};

    use super::{body_drain, codec_driver, decode_incremental, mp_driver};

    fn assert_send<T: Send>() {}

    fn feed_and_sync_flush<E: StreamCodec>(enc: &mut E, chunk: &[u8], out_step: usize) -> Vec<u8> {
        let mut wire = Vec::new();
        let mut tmp = vec![0u8; out_step];
        let mut pos = 0usize;
        while pos < chunk.len() {
            let p = enc.process(&chunk[pos..], &mut tmp, false).unwrap();
            pos += p.consumed;
            wire.extend_from_slice(&tmp[..p.produced]);
            assert!(!p.finished);
            assert!(p.consumed > 0 || p.produced > 0);
        }
        loop {
            let p = enc.sync_flush(&mut tmp).unwrap();
            wire.extend_from_slice(&tmp[..p.produced]);
            if p.finished {
                break;
            }
            assert!(p.produced > 0);
        }
        wire
    }

    fn finish_encoder<E: StreamCodec>(enc: &mut E, out_step: usize) -> Vec<u8> {
        let mut wire = Vec::new();
        let mut tmp = vec![0u8; out_step];
        loop {
            let p = enc.process(&[], &mut tmp, true).unwrap();
            wire.extend_from_slice(&tmp[..p.produced]);
            if p.finished {
                return wire;
            }
            assert!(p.produced > 0);
        }
    }

    fn verify_sync_flush_pair<E: StreamCodec, D: StreamCodec>(mut enc: E, mut dec: D, out_step: usize) {
        for frame in [
            b"event: message\ndata: {\"seq\":1,\"msg\":\"hello streaming world\"}\n\n".as_slice(),
            b"event: message\ndata: {\"seq\":2,\"msg\":\"hello streaming world again\"}\n\n",
            b"event: done\ndata: {\"seq\":3,\"ok\":true}\n\n",
        ] {
            let wire = feed_and_sync_flush(&mut enc, frame, out_step);
            assert!(wire.ends_with(&[0x00, 0x00, 0xFF, 0xFF]), "flushed chunk must end with RFC 1951 sync-flush marker");
            let (decoded, fin) = decode_incremental(&mut dec, &wire, false);
            assert!(!fin && decoded == frame);
        }
        let tail = finish_encoder(&mut enc, out_step);
        let (d4, fin4) = decode_incremental(&mut dec, &tail, true);
        assert!(fin4 && d4.is_empty());
    }

    #[test]
    fn sync_flush_incremental_decompression_deflate_gzip_zlib_all_levels() {
        for level in [CompressionLevel::None, CompressionLevel::Fast, CompressionLevel::Default] {
            for out_step in [3usize, 128] {
                verify_sync_flush_pair(DeflateEncoder::with_level(level), DeflateDecoder::new(), out_step);
                verify_sync_flush_pair(GzipEncoder::with_level(level), GzipDecoder::new(), out_step);
                verify_sync_flush_pair(ZlibEncoder::with_level(level), ZlibDecoder::new(), out_step);
            }
        }
    }

    #[test]
    fn multipart_body_is_send_boxed_and_supports_custom_part_headers() {
        assert_send::<MultipartBody>();
        assert_send::<MultipartBodyBuilder>();
        assert_send::<MultipartBody<CodecError>>();
        assert_send::<MultipartBodyBuilder<CodecError>>();

        let body = MultipartBodyBuilder::<core::convert::Infallible>::new(b"parity-bnd")
            .unwrap()
            .field_with_headers(b"meta", b"{\"v\":1}", [(b"Content-Type".as_slice(), b"application/json".as_slice()), (b"X-Part-Id".as_slice(), b"p1".as_slice())])
            .unwrap()
            .file_with_headers(b"doc", b"report.txt", Some(b"text/plain"), [(b"Content-ID".as_slice(), b"<doc-1>".as_slice())], b"report body")
            .unwrap()
            .file_utf8_with_headers(b"u8", "café.txt", Some(b"text/plain"), [(b"X-Lang".as_slice(), b"fr".as_slice())], b"bonjour")
            .unwrap()
            .stream_part_with_headers(b"stream", Some(b"s.bin"), Some(b"application/octet-stream"), [(b"X-Stream".as_slice(), b"yes".as_slice())], Full::new(b"streamed-bytes"))
            .unwrap()
            .part_with_headers([(b"Content-ID".as_slice(), b"<raw-1>".as_slice()), (b"X-Custom".as_slice(), b"42".as_slice())], b"raw-part")
            .unwrap()
            .stream_with_headers([(b"Content-ID".as_slice(), b"<raw-2>".as_slice())], Full::new(b"raw-stream"))
            .unwrap()
            .build()
            .unwrap();

        let exact = body.size_hint().exact().unwrap();
        let wire = body_drain::drain_body_data(body.boxed()).unwrap();
        assert_eq!(wire.len() as u64, exact);

        let mut dec = MultipartDecoder::new(b"parity-bnd", MultipartConfig::new()).unwrap();
        let parts = mp_driver::drive_mp_step(&mut dec, &wire, usize::MAX, None, |n, v, _| (n.to_vec(), v.to_vec())).unwrap();
        let expected: [(&[u8], &[u8], &[u8]); 6] = [
            (b"X-Part-Id", b"p1", b"{\"v\":1}"),
            (b"Content-ID", b"<doc-1>", b"report body"),
            (b"X-Lang", b"fr", b"bonjour"),
            (b"X-Stream", b"yes", b"streamed-bytes"),
            (b"X-Custom", b"42", b"raw-part"),
            (b"Content-ID", b"<raw-2>", b"raw-stream"),
        ];
        assert_eq!(parts.len(), expected.len());
        for (part, (k, v, body)) in parts.iter().zip(expected) {
            assert!(part.0.contains(&(k.to_vec(), v.to_vec())) && part.1 == body);
        }
    }

    #[test]
    fn content_encoding_parse_and_stacked_body_decoding() {
        assert_eq!(parse_content_encoding(b"", 4), Ok(Vec::new()));
        assert_eq!(parse_content_encoding(b"identity", 4), Ok(Vec::new()));
        assert_eq!(parse_content_encoding(b"deflate, gzip", 4), Ok(vec![ContentEncoding::Gzip, ContentEncoding::Deflate]));
        assert_eq!(parse_content_encoding(b"identity, gzip, identity, deflate", 4), Ok(vec![ContentEncoding::Deflate, ContentEncoding::Gzip]));
        assert_eq!(parse_content_encoding(b"gzip, br", 4), Err(CodecError::UnsupportedEncoding));
        assert_eq!(parse_content_encoding(b"gzip, deflate, gzip, deflate, gzip", 4), Err(CodecError::EncodingDepthExceeded));

        let plain = b"Stacked Content-Encoding test payload! ".repeat(64);
        let gz = codec_driver::codec_all(GzipEncoder::new(), &plain).unwrap();
        let zl = codec_driver::codec_all(ZlibEncoder::new(), &plain).unwrap();
        let def_then_gz = codec_driver::codec_all(GzipEncoder::new(), &zl).unwrap();
        let gz_then_def = codec_driver::codec_all(ZlibEncoder::new(), &gz).unwrap();

        for (hdr, wire) in [
            (b"identity".as_slice(), plain.as_slice()),
            (b"gzip".as_slice(), gz.as_slice()),
            (b"x-gzip".as_slice(), gz.as_slice()),
            (b"deflate".as_slice(), zl.as_slice()),
            (b"deflate, gzip".as_slice(), def_then_gz.as_slice()),
            (b"gzip, deflate".as_slice(), gz_then_def.as_slice()),
        ] {
            let body = CodecBody::from_content_encoding(Full::new(wire.to_vec()), hdr).unwrap();
            assert_eq!(body_drain::drain_body_data(body).unwrap(), plain, "header {:?}", core::str::from_utf8(hdr));
        }

        // Stacked decoding with 5-byte chunks and reset/reuse
        let mut dec = ContentEncodingDecoder::from_header(b"deflate, gzip").unwrap();
        assert_eq!(dec.depth(), 2);
        for _ in 0..2 {
            let out = codec_driver::run_codec_chunked(&mut dec, &def_then_gz, 5, 17).unwrap();
            assert_eq!(out, plain);
            dec.reset();
        }

        // Errors
        assert_eq!(CodecBody::from_content_encoding(Full::new(b"".to_vec()), b"br").unwrap_err(), CodecError::UnsupportedEncoding);
        assert_eq!(CodecBody::from_content_encoding_with_max_depth(Full::new(b"".to_vec()), b"deflate, gzip", 1).unwrap_err(), CodecError::EncodingDepthExceeded);
    }
}

#[cfg(feature = "std")]
mod std_tests {
    use std::io::{self, Cursor, Read, Write};
    use std::sync::{Arc, Mutex};

    use marbhttp_body::codec::{CodecReader, CodecWriter, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, StreamCodec, ZlibDecoder, ZlibEncoder};
    use marbhttp_body::multipart::MultipartBodyBuilder;
    use marbhttp_body::Body;

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl SharedBuf {
        fn take_bytes(&self) -> Vec<u8> {
            core::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    use super::{body_drain, codec_driver, decode_incremental};

    fn verify_codec_writer_flush<E: StreamCodec, D: StreamCodec>(enc: E, mut dec: D) {
        let shared = SharedBuf::default();
        let mut w = CodecWriter::<_, _, 8192>::new(shared.clone(), enc);
        for line in [b"{\"line\":1}\n".as_slice(), b"{\"line\":2}\n"] {
            w.write_all(line).unwrap();
            w.flush().unwrap();
            let chunk = shared.take_bytes();
            assert!(chunk.ends_with(&[0x00, 0x00, 0xFF, 0xFF]));
            let (out, fin) = decode_incremental(&mut dec, &chunk, false);
            assert!(!fin && out == line);
        }
        let _ = w.finish().unwrap();
        let (out3, fin3) = decode_incremental(&mut dec, &shared.take_bytes(), true);
        assert!(fin3 && out3.is_empty());
    }

    #[test]
    fn codec_writer_flush_emits_immediately_decompressible_chunks() {
        verify_codec_writer_flush(DeflateEncoder::new(), DeflateDecoder::new());
        verify_codec_writer_flush(GzipEncoder::new(), GzipDecoder::new());
        verify_codec_writer_flush(ZlibEncoder::new(), ZlibDecoder::new());
    }

    #[test]
    fn multipart_body_boxed_sends_across_threads() {
        let body = MultipartBodyBuilder::<io::Error>::new(b"thr-bnd").unwrap().field_with_headers(b"k", b"v", [(b"X-Thread".as_slice(), b"ok".as_slice())]).unwrap().build().unwrap().boxed();
        let wire = std::thread::spawn(move || body_drain::drain_body_data(body).unwrap()).join().unwrap();
        assert!(wire.windows(12).any(|w| w == b"X-Thread: ok"));
    }

    #[test]
    fn codec_reader_from_content_encoding_stacked() {
        let plain = b"CodecReader stacked decompression check! ".repeat(50);
        let stacked = codec_driver::codec_all(GzipEncoder::new(), &codec_driver::codec_all(ZlibEncoder::new(), &plain).unwrap()).unwrap();
        let mut out = Vec::new();
        CodecReader::from_content_encoding(Cursor::new(stacked), b"deflate, gzip").unwrap().read_to_end(&mut out).unwrap();
        assert_eq!(out, plain);
    }
}
