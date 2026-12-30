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
        (b"zstd", Ok(ContentEncoding::Zstd)),
        (b"ZSTD", Ok(ContentEncoding::Zstd)),
        (b"ZsTd", Ok(ContentEncoding::Zstd)),
        (b"br", Ok(ContentEncoding::Br)),
        (b"BR", Ok(ContentEncoding::Br)),
        (b"lz4", Err(CodecError::UnsupportedEncoding)),
        (b"", Err(CodecError::UnsupportedEncoding)),
    ] {
        assert_eq!(ContentEncoding::from_token(tok), exp);
    }
    assert_eq!((ContentEncoding::Identity.as_str(), ContentEncoding::Identity.header_value()), ("identity", None));
    assert_eq!((ContentEncoding::Gzip.as_str(), ContentEncoding::Gzip.header_value()), ("gzip", Some("gzip")));
    assert_eq!((ContentEncoding::Deflate.as_str(), ContentEncoding::Deflate.header_value()), ("deflate", Some("deflate")));
    assert_eq!((ContentEncoding::Zstd.as_str(), ContentEncoding::Zstd.header_value()), ("zstd", Some("zstd")));
    assert_eq!((ContentEncoding::Br.as_str(), ContentEncoding::Br.header_value()), ("br", Some("br")));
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
use marbhttp_body::codec::{
    parse_content_encoding, CodecBody, CompressionLevel, ContentEncodingDecoder, ContentEncodingEncoder, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, StreamCodec, ZlibDecoder, ZlibEncoder,
};
#[cfg(feature = "std")]
use marbhttp_body::codec::{CodecReader, CodecWriter};
#[cfg(feature = "alloc")]
use marbhttp_body::multipart::{MultipartBody, MultipartBodyBuilder, MultipartConfig, MultipartDecoder};
#[cfg(feature = "alloc")]
use marbhttp_body::{Body, Full};
#[cfg(feature = "std")]
use std::io::{self, Cursor, Read, Write};
#[cfg(feature = "std")]
use std::sync::{Arc, Mutex};

#[cfg(feature = "alloc")]
fn decode_incremental<D: StreamCodec>(dec: &mut D, input: &[u8], is_eof: bool) -> (alloc::vec::Vec<u8>, bool) {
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
fn assert_send<T: Send>() {}

#[cfg(feature = "alloc")]
fn drain_enc_step(out_step: usize, mut f: impl FnMut(&mut [u8]) -> marbhttp_body::codec::CodecProgress) -> alloc::vec::Vec<u8> {
    let (mut wire, mut tmp) = (alloc::vec::Vec::new(), alloc::vec![0u8; out_step]);
    loop {
        let p = f(&mut tmp);
        wire.extend_from_slice(&tmp[..p.produced]);
        if p.finished {
            return wire;
        }
        assert!(p.produced > 0);
    }
}

#[cfg(feature = "alloc")]
fn verify_sync_flush_pair<E: StreamCodec, D: StreamCodec>(mut enc: E, mut dec: D, out_step: usize) {
    for frame in [
        b"event: message\ndata: {\"seq\":1,\"msg\":\"hello streaming world\"}\n\n".as_slice(),
        b"event: message\ndata: {\"seq\":2,\"msg\":\"hello streaming world again\"}\n\n",
        b"event: done\ndata: {\"seq\":3,\"ok\":true}\n\n",
    ] {
        let (mut wire, mut tmp, mut pos) = (alloc::vec::Vec::new(), alloc::vec![0u8; out_step], 0usize);
        while pos < frame.len() {
            let p = enc.process(&frame[pos..], &mut tmp, false).unwrap();
            pos += p.consumed;
            wire.extend_from_slice(&tmp[..p.produced]);
            assert!(!p.finished && (p.consumed > 0 || p.produced > 0));
        }
        wire.extend_from_slice(&drain_enc_step(out_step, |buf| enc.sync_flush(buf).unwrap()));
        assert!(wire.ends_with(&[0x00, 0x00, 0xFF, 0xFF]), "flushed chunk must end with RFC 1951 sync-flush marker");
        let (decoded, fin) = decode_incremental(&mut dec, &wire, false);
        assert!(!fin && decoded == frame);
    }
    let tail = drain_enc_step(out_step, |buf| enc.process(&[], buf, true).unwrap());
    let (d4, fin4) = decode_incremental(&mut dec, &tail, true);
    assert!(fin4 && d4.is_empty());
}

#[cfg(feature = "alloc")]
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

#[cfg(feature = "alloc")]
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

#[cfg(feature = "alloc")]
#[test]
fn content_encoding_parse_and_stacked_body_decoding() {
    use alloc::vec;
    use alloc::vec::Vec;

    assert_eq!(parse_content_encoding(b"", 4), Ok(Vec::new()));
    assert_eq!(parse_content_encoding(b"identity", 4), Ok(Vec::new()));
    assert_eq!(parse_content_encoding(b"deflate, gzip", 4), Ok(vec![ContentEncoding::Gzip, ContentEncoding::Deflate]));
    assert_eq!(parse_content_encoding(b"identity, gzip, identity, deflate", 4), Ok(vec![ContentEncoding::Deflate, ContentEncoding::Gzip]));
    assert_eq!(parse_content_encoding(b"gzip, br", 4), Ok(vec![ContentEncoding::Br, ContentEncoding::Gzip]));
    assert_eq!(parse_content_encoding(b"gzip, lz4", 4), Err(CodecError::UnsupportedEncoding));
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

    let mut dec = ContentEncodingDecoder::from_header(b"deflate, gzip").unwrap();
    assert_eq!(dec.depth(), 2);
    for _ in 0..2 {
        assert_eq!(codec_driver::run_codec_chunked(&mut dec, &def_then_gz, 5, 17).unwrap(), plain);
        dec.reset();
    }

    assert_eq!(CodecBody::from_content_encoding(Full::new(b"".to_vec()), b"lz4").unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(CodecBody::from_content_encoding_with_max_depth(Full::new(b"".to_vec()), b"deflate, gzip", 1).unwrap_err(), CodecError::EncodingDepthExceeded);
}

#[cfg(feature = "std")]
#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);
#[cfg(feature = "std")]
impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "std")]
fn verify_codec_writer_flush<E: StreamCodec, D: StreamCodec>(enc: E, mut dec: D) {
    let shared = SharedBuf::default();
    let mut w = CodecWriter::<_, _, 8192>::new(shared.clone(), enc);
    for line in [b"{\"line\":1}\n".as_slice(), b"{\"line\":2}\n"] {
        w.write_all(line).unwrap();
        w.flush().unwrap();
        let chunk = core::mem::take(&mut *shared.0.lock().unwrap());
        assert!(chunk.ends_with(&[0x00, 0x00, 0xFF, 0xFF]));
        let (out, fin) = decode_incremental(&mut dec, &chunk, false);
        assert!(!fin && out == line);
    }
    let finished = w.finish().unwrap();
    let tail = core::mem::take(&mut *finished.0.lock().unwrap());
    assert!(!tail.is_empty());
    let (out3, fin3) = decode_incremental(&mut dec, &tail, true);
    assert!(fin3 && out3.is_empty());
}

#[cfg(feature = "std")]
#[test]
fn codec_writer_flush_emits_immediately_decompressible_chunks() {
    verify_codec_writer_flush(DeflateEncoder::new(), DeflateDecoder::new());
    verify_codec_writer_flush(GzipEncoder::new(), GzipDecoder::new());
    verify_codec_writer_flush(ZlibEncoder::new(), ZlibDecoder::new());
}

#[cfg(feature = "std")]
#[test]
fn multipart_body_boxed_sends_across_threads() {
    let body = MultipartBodyBuilder::<io::Error>::new(b"thr-bnd").unwrap().field_with_headers(b"k", b"v", [(b"X-Thread".as_slice(), b"ok".as_slice())]).unwrap().build().unwrap().boxed();
    let wire = std::thread::spawn(move || body_drain::drain_body_data(body).unwrap()).join().unwrap();
    assert!(wire.windows(12).any(|w| w == b"X-Thread: ok"));
}

#[cfg(feature = "std")]
#[test]
fn codec_reader_from_content_encoding_stacked() {
    let plain = b"CodecReader stacked decompression check! ".repeat(50);
    let stacked = codec_driver::codec_all(GzipEncoder::new(), &codec_driver::codec_all(ZlibEncoder::new(), &plain).unwrap()).unwrap();
    let mut out = Vec::new();
    CodecReader::from_content_encoding(Cursor::new(stacked), b"deflate, gzip").unwrap().read_to_end(&mut out).unwrap();
    assert_eq!(out, plain);
}

#[cfg(feature = "alloc")]
#[test]
fn content_encoding_encoder_and_codec_body_encode() {
    fn assert_send_sync<T: Send + Sync + Clone + Default + core::fmt::Debug>() {}
    assert_send_sync::<ContentEncodingEncoder>();

    let def_enc = ContentEncodingEncoder::default();
    assert_eq!((def_enc.encoding(), def_enc.content_encoding_header()), (ContentEncoding::Identity, None));
    assert_eq!(ContentEncodingEncoder::from_token(b"lz4").unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(ContentEncodingEncoder::from_token_with_level(b"lz4", CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);

    let plain = b"Dynamic outbound ContentEncodingEncoder payload! ".repeat(48);
    for (enc_kind, token, expected_hdr) in [
        (ContentEncoding::Identity, b"IDENTITY".as_slice(), None),
        (ContentEncoding::Gzip, b"x-gzip", Some("gzip")),
        (ContentEncoding::Deflate, b"DeFlAtE", Some("deflate")),
        (ContentEncoding::Zstd, b"ZSTD", Some("zstd")),
        (ContentEncoding::Br, b"BR", Some("br")),
    ] {
        for level in [CompressionLevel::None, CompressionLevel::Fast, CompressionLevel::Default] {
            let mut enc = ContentEncodingEncoder::from_token_with_level(token, level).unwrap();
            assert_eq!((enc.encoding(), enc.content_encoding_header()), (enc_kind, expected_hdr));
            // Encode twice across reset() to verify reuse.
            for _ in 0..2 {
                let wire = codec_driver::run_codec_chunked(&mut enc, &plain, 19, 23).unwrap();
                assert!(enc.is_finished());
                let decoded = codec_driver::codec_all(ContentEncodingDecoder::from_header(enc_kind.as_str().as_bytes()).unwrap(), &wire).unwrap();
                assert_eq!(decoded, plain);
                enc.reset();
                assert!(!enc.is_finished());
            }
            if matches!(enc_kind, ContentEncoding::Gzip | ContentEncoding::Deflate) {
                verify_sync_flush_pair(ContentEncodingEncoder::with_level(enc_kind, level), ContentEncodingDecoder::from_header(enc_kind.as_str().as_bytes()).unwrap(), 17);
            } else if enc_kind == ContentEncoding::Identity {
                let mut id_enc = ContentEncodingEncoder::new(ContentEncoding::Identity);
                let mut out = [0u8; 32];
                let p = id_enc.process(b"pass", &mut out, false).unwrap();
                assert_eq!((p.consumed, p.produced, p.finished, &out[..p.produced]), (4, 4, false, b"pass".as_slice()));
                let f = id_enc.sync_flush(&mut out).unwrap();
                assert_eq!((f.consumed, f.produced, f.finished), (0, 0, true));
            }

            // CodecBody::encode* constructors.
            for encoded_body in [
                CodecBody::encode(Full::new(plain.clone()), enc_kind),
                CodecBody::encode_with_level(Full::new(plain.clone()), enc_kind, level),
                CodecBody::encode_from_token(Full::new(plain.clone()), token).unwrap(),
                CodecBody::encode_from_token_with_level(Full::new(plain.clone()), token, level).unwrap(),
            ] {
                let wire = body_drain::drain_body_data(encoded_body).unwrap();
                let decoded = body_drain::drain_body_data(CodecBody::from_content_encoding(Full::new(wire), enc_kind.as_str().as_bytes()).unwrap()).unwrap();
                assert_eq!(decoded, plain);
            }
        }
    }
    assert_eq!(CodecBody::encode_from_token(Full::new(b"".to_vec()), b"lz4").unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(CodecBody::encode_from_token_with_level(Full::new(b"".to_vec()), b"lz4", CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);
}

#[cfg(feature = "std")]
#[test]
fn codec_writer_and_reader_dynamic_content_encoding() {
    let plain = b"Dynamic CodecWriter & CodecReader round-trip payload! ".repeat(40);
    for (enc_kind, token) in [(ContentEncoding::Identity, b"identity".as_slice()), (ContentEncoding::Gzip, b"gzip"), (ContentEncoding::Deflate, b"deflate"), (ContentEncoding::Zstd, b"zstd"), (ContentEncoding::Br, b"br")]
    {
        // CodecWriter::from_encoding / from_encoding_with_level / from_token / from_token_with_level.
        for mut writer in [
            CodecWriter::from_encoding(Vec::new(), enc_kind),
            CodecWriter::from_encoding_with_level(Vec::new(), enc_kind, CompressionLevel::Fast),
            CodecWriter::from_token(Vec::new(), token).unwrap(),
            CodecWriter::from_token_with_level(Vec::new(), token, CompressionLevel::Default).unwrap(),
        ] {
            writer.write_all(&plain[..100]).unwrap();
            writer.flush().unwrap();
            writer.write_all(&plain[100..]).unwrap();
            let wire = writer.finish().unwrap();
            let mut decoded = Vec::new();
            CodecReader::from_content_encoding(Cursor::new(wire), enc_kind.as_str().as_bytes()).unwrap().read_to_end(&mut decoded).unwrap();
            assert_eq!(decoded, plain);
        }

        // CodecReader::encode / encode_with_level / encode_from_token / encode_from_token_with_level.
        for mut reader in [
            CodecReader::encode(Cursor::new(plain.clone()), enc_kind),
            CodecReader::encode_with_level(Cursor::new(plain.clone()), enc_kind, CompressionLevel::Fast),
            CodecReader::encode_from_token(Cursor::new(plain.clone()), token).unwrap(),
            CodecReader::encode_from_token_with_level(Cursor::new(plain.clone()), token, CompressionLevel::Default).unwrap(),
        ] {
            let mut wire = Vec::new();
            reader.read_to_end(&mut wire).unwrap();
            let mut decoded = Vec::new();
            CodecReader::from_content_encoding(Cursor::new(wire), enc_kind.as_str().as_bytes()).unwrap().read_to_end(&mut decoded).unwrap();
            assert_eq!(decoded, plain);
        }
    }
    assert_eq!(CodecWriter::<Vec<u8>, ContentEncodingEncoder>::from_token(Vec::new(), b"lz4").unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(CodecReader::<Cursor<&[u8]>, ContentEncodingEncoder>::encode_from_token(Cursor::new(b"".as_slice()), b"lz4").unwrap_err(), CodecError::UnsupportedEncoding);
}

#[cfg(feature = "std")]
#[test]
fn content_encoding_decoder_single_and_stacked_read_to_end_and_reset() {
    let encode_with = |enc: ContentEncoding, data: &[u8]| {
        let mut w = CodecWriter::from_encoding(Vec::new(), enc);
        w.write_all(data).unwrap();
        w.finish().unwrap()
    };
    let plain = b"HTTP/1.1 200 OK\r\nContent-Encoding parity payload 0123456789abcdef\r\n".repeat(1024);
    let gz = encode_with(ContentEncoding::Gzip, &plain);
    let zl = encode_with(ContentEncoding::Deflate, &plain);
    let gz_then_zl = encode_with(ContentEncoding::Deflate, &gz);

    for (hdr, wire) in [(b"identity".as_slice(), plain.as_slice()), (b"gzip", gz.as_slice()), (b"deflate", zl.as_slice()), (b"gzip, deflate", gz_then_zl.as_slice())] {
        // Verify CodecReader::read_to_end with pre-existing buffer content.
        let mut out = b"PREFIX:".to_vec();
        let mut reader = CodecReader::from_content_encoding(Cursor::new(wire), hdr).unwrap();
        let n = reader.read_to_end(&mut out).unwrap();
        assert_eq!((n, &out[..7], &out[7..]), (plain.len(), b"PREFIX:".as_slice(), plain.as_slice()));
    }
}

#[cfg(feature = "alloc")]
#[test]
fn content_encoding_decoder_reset_single_and_stacked_alloc() {
    use alloc::vec::Vec;
    use marbhttp_body::codec::{ContentEncodingDecoder, GzipEncoder, StreamCodec, ZlibEncoder};

    fn encode_all(mut codec: impl StreamCodec, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let (mut pos, mut scratch) = (0usize, [0u8; 8192]);
        loop {
            let p = codec.process(&input[pos..], &mut scratch, true).unwrap();
            pos += p.consumed;
            out.extend_from_slice(&scratch[..p.produced]);
            if p.finished {
                return out;
            }
        }
    }
    let plain = b"HTTP/1.1 200 OK\r\nContent-Encoding parity payload 0123456789abcdef\r\n".repeat(1024);
    let gz = encode_all(GzipEncoder::new(), &plain);
    let zl = encode_all(ZlibEncoder::new(), &plain);
    let gz_then_zl = encode_all(ZlibEncoder::new(), &gz);

    for (hdr, wire) in [(b"identity".as_slice(), plain.as_slice()), (b"gzip", gz.as_slice()), (b"deflate", zl.as_slice()), (b"gzip, deflate", gz_then_zl.as_slice())] {
        // Verify ContentEncodingDecoder::reset() works cleanly for both Single/Identity and Stack modes.
        let mut dec = ContentEncodingDecoder::from_header(hdr).unwrap();
        for _ in 0..2 {
            dec.reset();
            let mut decoded = Vec::new();
            let (mut pos, mut scratch) = (0usize, [0u8; 8192]);
            loop {
                let p = dec.process(&wire[pos..], &mut scratch, true).unwrap();
                pos += p.consumed;
                decoded.extend_from_slice(&scratch[..p.produced]);
                if p.finished {
                    break;
                }
            }
            assert_eq!(decoded, plain);
        }
    }
}

#[cfg(feature = "alloc")]
#[test]
fn body_multipart_streaming_early_drop_constraints_and_errors() {
    use marbhttp_body::{BodyFrame, BodyMultipart, BodyMultipartError, IterBody, MultipartBodyBuilder, MultipartConfig, MultipartConstraints, MultipartError};

    let body = MultipartBodyBuilder::<core::convert::Infallible>::new(b"bm-bnd")
        .unwrap()
        .field(b"skip_me", b"this payload will be dropped unread across chunks")
        .unwrap()
        .file(b"upload", b"hello.txt", Some(b"text/plain"), b"hello streaming world")
        .unwrap()
        .field(b"bad_utf8", [0xff, 0xfe, 0xfd])
        .unwrap()
        .build()
        .unwrap();
    let wire = body_drain::drain_body_data(body).unwrap();

    // 1. 1-byte chunked Body: early drop auto-drain + text/bytes_bounded + InvalidUtf8.
    let one_byte_body = IterBody::new(wire.iter().copied().map(|b| Ok::<_, core::convert::Infallible>(BodyFrame::<_, ()>::Data(alloc::vec![b]))));
    let mut mp = BodyMultipart::<_, _, 64>::from_content_type(one_byte_body, b"multipart/form-data; boundary=bm-bnd", MultipartConfig::new()).unwrap();

    {
        let f1 = mp.next_field().unwrap().unwrap();
        assert_eq!(f1.name_str(), Some("skip_me"));
        assert!(!f1.is_finished());
        // Drop f1 without reading its body; next_field() must auto-drain it.
    }
    {
        let mut f2 = mp.next_field().unwrap().unwrap();
        assert_eq!((f2.name_str(), f2.filename_str(), f2.content_type_str()), (Some("upload"), Some("hello.txt"), Some("text/plain")));
        assert_eq!(f2.text().unwrap(), "hello streaming world");
        assert!(f2.is_finished());
    }
    {
        let mut f3 = mp.next_field().unwrap().unwrap();
        assert_eq!(f3.name_str(), Some("bad_utf8"));
        assert!(matches!(f3.text(), Err(BodyMultipartError::InvalidUtf8(_))));
    }
    assert!(mp.next_field().unwrap().is_none());
    assert!(mp.is_done());

    // 2. collect_all + MultipartConstraints.
    let mut mp2 = BodyMultipart::<_, _, 256>::from_boundary(Full::new(wire.clone()), b"bm-bnd", MultipartConfig::new()).unwrap();
    let parts = mp2.collect_all(1024).unwrap();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[1].body_str().unwrap(), "hello streaming world");

    let constraints = MultipartConstraints::new().with_allowlist_only(true).allow_field(b"upload");
    let mut mp3 = BodyMultipart::<_, _, 256>::from_boundary(Full::new(wire), b"bm-bnd", MultipartConfig::new()).unwrap().with_constraints(constraints);
    assert!(mp3.constraints().is_some());
    assert_eq!(mp3.next_field().unwrap_err(), BodyMultipartError::Multipart(MultipartError::FieldNotAllowed));

    // 3. Body error propagation.
    let err_body = IterBody::new([Err::<BodyFrame<alloc::vec::Vec<u8>, ()>, &'static str>("boom")].into_iter());
    let mut mp_err = BodyMultipart::<_, _, 64>::from_boundary(err_body, b"bm-bnd", MultipartConfig::new()).unwrap();
    assert_eq!(mp_err.next_field().unwrap_err(), BodyMultipartError::Body("boom"));
}

#[cfg(feature = "alloc")]
#[test]
fn codec_body_sync_flush_all_encoders() {
    use core::cell::Cell;
    use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder, CodecBody, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, StreamCodec, ZlibDecoder, ZlibEncoder, ZstdDecoder, ZstdEncoder};
    use marbhttp_body::{Body, BodyFrame};

    struct ControlledBody<'a> {
        chunks: alloc::vec::Vec<&'static [u8]>,
        idx: usize,
        allow_eof: &'a Cell<bool>,
    }
    impl Body for ControlledBody<'_> {
        type Data = &'static [u8];
        type Trailers = ();
        type Error = core::convert::Infallible;
        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            if self.idx < self.chunks.len() {
                let c = self.chunks[self.idx];
                self.idx += 1;
                Ok(Some(BodyFrame::Data(c)))
            } else if self.allow_eof.get() {
                Ok(None)
            } else {
                panic!("sync_flush CodecBody pulled past current chunk before flushing");
            }
        }
    }

    fn verify_sync_flush<E: StreamCodec, D: StreamCodec>(enc: E, mut dec: D) {
        let chunks = [b"data: event-1\n\n".as_slice(), b"data: event-2-payload\n\n".as_slice(), b"data: event-3-final\n\n".as_slice()];
        let allow_eof = Cell::new(false);
        let body = ControlledBody { chunks: chunks.to_vec(), idx: 0, allow_eof: &allow_eof };
        let mut cb = CodecBody::<_, _, 4096>::new(body, enc).with_sync_flush(true);
        assert!(cb.sync_flush());

        let mut dec_scratch = [0u8; 4096];
        for &expected in &chunks {
            let frame = cb.next_frame().unwrap().expect("expected flushed frame before EOF");
            let wire = match frame {
                BodyFrame::Data(d) => d,
                BodyFrame::Trailers(_) => panic!("unexpected trailers"),
            };
            assert!(!wire.is_empty(), "sync_flush must emit compressed bytes immediately");
            let mut decoded = alloc::vec::Vec::new();
            let mut pos = 0;
            while pos < wire.len() {
                let p = dec.process(&wire[pos..], &mut dec_scratch, false).unwrap();
                pos += p.consumed;
                decoded.extend_from_slice(&dec_scratch[..p.produced]);
                if p.consumed == 0 && p.produced == 0 {
                    break;
                }
            }
            assert_eq!(decoded, expected, "decoder must recover full chunk immediately upon sync_flush");
        }
        // Now allow EOF and drain trailer/finish bytes.
        allow_eof.set(true);
        let mut tail = alloc::vec::Vec::new();
        while let Some(BodyFrame::Data(d)) = cb.next_frame().unwrap() {
            tail.extend_from_slice(&d);
        }
        let mut pos = 0;
        loop {
            let p = dec.process(&tail[pos..], &mut dec_scratch, true).unwrap();
            pos += p.consumed;
            if p.finished {
                break;
            }
            assert!(p.consumed > 0 || p.produced > 0);
        }
    }

    verify_sync_flush(GzipEncoder::new(), GzipDecoder::new());
    verify_sync_flush(DeflateEncoder::new(), DeflateDecoder::new());
    verify_sync_flush(ZlibEncoder::new(), ZlibDecoder::new());
    verify_sync_flush(ZstdEncoder::new(), ZstdDecoder::new());
    verify_sync_flush(BrotliEncoder::new(), BrotliDecoder::new());
}

#[cfg(feature = "alloc")]
#[test]
fn brotli_shared_dictionary_and_rfc9842_dcb_dcz() {
    use marbhttp_body::codec::{
        parse_dcb_header, parse_dcz_header, BrotliDecoder, BrotliEncoder, BrotliSharedDictionary, CodecError, CompressionLevel, DcbDecoder, DcbEncoder, DczDecoder, DczEncoder, StreamCodec, DCB_MAGIC, DCZ_MAGIC,
    };

    fn run_ref<C: StreamCodec>(codec: &mut C, input: &[u8]) -> Result<alloc::vec::Vec<u8>, CodecError> {
        let mut out = alloc::vec::Vec::new();
        let mut scratch = [0u8; 4096];
        let mut pos = 0;
        loop {
            let p = codec.process(&input[pos..], &mut scratch, true)?;
            pos += p.consumed;
            out.extend_from_slice(&scratch[..p.produced]);
            if p.finished {
                return Ok(out);
            }
            assert!(p.consumed > 0 || p.produced > 0);
        }
    }

    let dict_bytes = br#"{"service":"marbhttp","region":"us-west-2","headers":{"content-type":"application/json","cache-control":"public, max-age=3600"},"status":"healthy","version":"2026.12"}"#.repeat(8);
    let payload = br#"{"service":"marbhttp","region":"us-west-2","headers":{"content-type":"application/json","cache-control":"public, max-age=3600"},"status":"healthy","version":"2026.12","request_id":42}"#;

    // 1. Raw BrotliSharedDictionary encode/decode + compression ratio improvement + reset reuse.
    let br_dict = BrotliSharedDictionary::new(&dict_bytes).unwrap();
    assert_eq!(br_dict.as_bytes(), dict_bytes.as_slice());
    let plain_br = codec_driver::codec_all(BrotliEncoder::with_level(CompressionLevel::Default), payload).unwrap();
    let mut br_enc = BrotliEncoder::with_level(CompressionLevel::Default).with_dictionary(br_dict.clone());
    assert!(br_enc.dictionary().is_some());
    let dict_br = run_ref(&mut br_enc, payload).unwrap();
    assert!(dict_br.len() < plain_br.len(), "shared dictionary should shrink brotli output ({} vs {})", dict_br.len(), plain_br.len());

    let mut br_dec = BrotliDecoder::new().with_dictionary(br_dict.clone());
    assert!(br_dec.dictionary().is_some());
    for _ in 0..2 {
        br_dec.reset();
        // 1-byte streaming decode.
        let mut out = alloc::vec::Vec::new();
        let mut scratch = [0u8; 32];
        for (i, &b) in dict_br.iter().enumerate() {
            let is_eof = i + 1 == dict_br.len();
            let mut slice = core::slice::from_ref(&b);
            loop {
                let p = br_dec.process(slice, &mut scratch, is_eof).unwrap();
                slice = &slice[p.consumed..];
                out.extend_from_slice(&scratch[..p.produced]);
                if p.finished || (slice.is_empty() && !is_eof) || (p.consumed == 0 && p.produced == 0) {
                    break;
                }
            }
        }
        assert_eq!(out, payload);
    }

    // 2. RFC 9842 dcb (Dictionary-Compressed Brotli).
    let mut dcb_enc = DcbEncoder::new(br_dict.clone());
    let dcb_wire = run_ref(&mut dcb_enc, payload).unwrap();
    assert_eq!(&dcb_wire[..4], &DCB_MAGIC);
    let dcb_hash = parse_dcb_header(&dcb_wire).unwrap();
    assert_eq!(dcb_hash, br_dict.sha256());

    let mut dcb_dec = DcbDecoder::new(br_dict.clone());
    assert_eq!(run_ref(&mut dcb_dec, &dcb_wire).unwrap(), payload);
    dcb_dec.reset();
    assert_eq!(run_ref(&mut dcb_dec, &dcb_wire).unwrap(), payload);

    // Wrong dictionary hash must be rejected.
    let wrong_dict = BrotliSharedDictionary::new(b"different dictionary contents").unwrap();
    assert_eq!(codec_driver::codec_all(DcbDecoder::new(wrong_dict), &dcb_wire).unwrap_err(), CodecError::InvalidData);

    // 3. RFC 9842 dcz (Dictionary-Compressed Zstandard).
    let mut dcz_enc = DczEncoder::new(&dict_bytes).unwrap();
    let dcz_wire = run_ref(&mut dcz_enc, payload).unwrap();
    assert_eq!(&dcz_wire[..8], &DCZ_MAGIC);
    let dcz_hash = parse_dcz_header(&dcz_wire).unwrap();
    assert_eq!(dcz_hash, dcz_enc.dict_sha256());

    let mut dcz_dec = DczDecoder::new(&dict_bytes).unwrap();
    assert_eq!(run_ref(&mut dcz_dec, &dcz_wire).unwrap(), payload);
    dcz_dec.reset();
    assert_eq!(run_ref(&mut dcz_dec, &dcz_wire).unwrap(), payload);

    assert_eq!(codec_driver::codec_all(DczDecoder::new(b"wrong zstd dict").unwrap(), &dcz_wire).unwrap_err(), CodecError::InvalidData);
}
