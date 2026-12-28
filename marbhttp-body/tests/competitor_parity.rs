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
    assert_eq!(ContentEncoding::from_token(b"identity"), Ok(ContentEncoding::Identity));
    assert_eq!(ContentEncoding::from_token(b"IDENTITY"), Ok(ContentEncoding::Identity));
    assert_eq!(ContentEncoding::from_token(b"gzip"), Ok(ContentEncoding::Gzip));
    assert_eq!(ContentEncoding::from_token(b"x-gzip"), Ok(ContentEncoding::Gzip));
    assert_eq!(ContentEncoding::from_token(b"X-GZIP"), Ok(ContentEncoding::Gzip));
    assert_eq!(ContentEncoding::from_token(b"deflate"), Ok(ContentEncoding::Deflate));
    assert_eq!(ContentEncoding::from_token(b"DeFlAtE"), Ok(ContentEncoding::Deflate));
    assert_eq!(ContentEncoding::from_token(b"br"), Err(CodecError::UnsupportedEncoding));
    assert_eq!(ContentEncoding::from_token(b"zstd"), Err(CodecError::UnsupportedEncoding));
    assert_eq!(ContentEncoding::from_token(b""), Err(CodecError::UnsupportedEncoding));
}

#[cfg(feature = "alloc")]
mod alloc_tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use marbhttp_body::codec::{
        parse_content_encoding, CodecBody, CodecError, CompressionLevel, ContentEncoding, ContentEncodingDecoder, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, StreamCodec, ZlibDecoder, ZlibEncoder,
    };
    use marbhttp_body::multipart::{MultipartBody, MultipartBodyBuilder, MultipartConfig, MultipartDecoder, MultipartStep};
    use marbhttp_body::{Body, BodyFrame, Full};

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

    fn decode_incremental<D: StreamCodec>(dec: &mut D, input: &[u8], is_eof: bool) -> (Vec<u8>, bool) {
        let mut out = Vec::new();
        let mut tmp = [0u8; 64];
        let mut pos = 0usize;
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

    fn encode_all<E: StreamCodec>(mut enc: E, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut tmp = [0u8; 256];
        let mut pos = 0usize;
        loop {
            let p = enc.process(&input[pos..], &mut tmp, true).unwrap();
            pos += p.consumed;
            out.extend_from_slice(&tmp[..p.produced]);
            if p.finished {
                return out;
            }
        }
    }

    fn verify_sync_flush_pair<E: StreamCodec, D: StreamCodec>(mut enc: E, mut dec: D, out_step: usize) {
        let frame1 = b"event: message\ndata: {\"seq\":1,\"msg\":\"hello streaming world\"}\n\n";
        let frame2 = b"event: message\ndata: {\"seq\":2,\"msg\":\"hello streaming world again\"}\n\n";
        let frame3 = b"event: done\ndata: {\"seq\":3,\"ok\":true}\n\n";

        let w1 = feed_and_sync_flush(&mut enc, frame1, out_step);
        assert!(w1.ends_with(&[0x00, 0x00, 0xFF, 0xFF]), "flushed chunk must end with RFC 1951 sync-flush marker");
        let (d1, fin1) = decode_incremental(&mut dec, &w1, false);
        assert!(!fin1);
        assert_eq!(d1, frame1);

        let w2 = feed_and_sync_flush(&mut enc, frame2, out_step);
        assert!(w2.ends_with(&[0x00, 0x00, 0xFF, 0xFF]));
        let (d2, fin2) = decode_incremental(&mut dec, &w2, false);
        assert!(!fin2);
        assert_eq!(d2, frame2);

        let w3 = feed_and_sync_flush(&mut enc, frame3, out_step);
        assert!(w3.ends_with(&[0x00, 0x00, 0xFF, 0xFF]));
        let (d3, fin3) = decode_incremental(&mut dec, &w3, false);
        assert!(!fin3);
        assert_eq!(d3, frame3);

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
        let mut boxed = body.boxed();
        let mut wire = Vec::new();
        while let Some(frame) = boxed.next_frame().unwrap() {
            if let BodyFrame::Data(chunk) = frame {
                wire.extend_from_slice(&chunk);
            }
        }
        assert_eq!(wire.len() as u64, exact);

        let mut dec = MultipartDecoder::new(b"parity-bnd", MultipartConfig::new()).unwrap();
        let mut pos = 0usize;
        let mut parts = Vec::new();
        let mut cur_hdrs = Vec::new();
        let mut cur_body = Vec::new();
        while pos < wire.len() {
            match dec.step(&wire[pos..]).unwrap() {
                MultipartStep::PartStart { consumed } => {
                    cur_hdrs.clear();
                    cur_body.clear();
                    pos += consumed;
                }
                MultipartStep::Header { name, value, consumed } => {
                    cur_hdrs.push((name.to_vec(), value.to_vec()));
                    pos += consumed;
                }
                MultipartStep::HeadersEnd { consumed } => pos += consumed,
                MultipartStep::Body { data, consumed } => {
                    cur_body.extend_from_slice(data);
                    pos += consumed;
                }
                MultipartStep::PartEnd { consumed } => {
                    parts.push((core::mem::take(&mut cur_hdrs), core::mem::take(&mut cur_body)));
                    pos += consumed;
                }
                MultipartStep::Done { .. } | MultipartStep::Incomplete { .. } => {
                    break;
                }
            }
        }
        assert_eq!(parts.len(), 6);
        assert!(parts[0].0.contains(&(b"X-Part-Id".to_vec(), b"p1".to_vec())));
        assert_eq!(parts[0].1, b"{\"v\":1}");
        assert!(parts[1].0.contains(&(b"Content-ID".to_vec(), b"<doc-1>".to_vec())));
        assert_eq!(parts[1].1, b"report body");
        assert!(parts[2].0.contains(&(b"X-Lang".to_vec(), b"fr".to_vec())));
        assert_eq!(parts[2].1, b"bonjour");
        assert!(parts[3].0.contains(&(b"X-Stream".to_vec(), b"yes".to_vec())));
        assert_eq!(parts[3].1, b"streamed-bytes");
        assert!(parts[4].0.contains(&(b"X-Custom".to_vec(), b"42".to_vec())));
        assert_eq!(parts[4].1, b"raw-part");
        assert!(parts[5].0.contains(&(b"Content-ID".to_vec(), b"<raw-2>".to_vec())));
        assert_eq!(parts[5].1, b"raw-stream");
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
        let gz = encode_all(GzipEncoder::new(), &plain);
        let zl = encode_all(ZlibEncoder::new(), &plain);
        let def_then_gz = encode_all(GzipEncoder::new(), &zl);
        let gz_then_def = encode_all(ZlibEncoder::new(), &gz);

        for (hdr, wire) in [
            (b"identity".as_slice(), plain.as_slice()),
            (b"gzip".as_slice(), gz.as_slice()),
            (b"x-gzip".as_slice(), gz.as_slice()),
            (b"deflate".as_slice(), zl.as_slice()),
            (b"deflate, gzip".as_slice(), def_then_gz.as_slice()),
            (b"gzip, deflate".as_slice(), gz_then_def.as_slice()),
        ] {
            let mut body = CodecBody::from_content_encoding(Full::new(wire.to_vec()), hdr).unwrap();
            let mut out = Vec::new();
            while let Some(frame) = body.next_frame().unwrap() {
                if let BodyFrame::Data(d) = frame {
                    out.extend_from_slice(&d);
                }
            }
            assert_eq!(out, plain, "header {:?}", core::str::from_utf8(hdr));
        }

        // Stacked decoding with 5-byte chunks and reset/reuse
        let mut dec = ContentEncodingDecoder::from_header(b"deflate, gzip").unwrap();
        assert_eq!(dec.depth(), 2);
        for _ in 0..2 {
            let mut out = Vec::new();
            let mut tmp = [0u8; 17];
            let mut pos = 0usize;
            loop {
                let end = (pos + 5).min(def_then_gz.len());
                let is_eof = end == def_then_gz.len();
                let p = dec.process(&def_then_gz[pos..end], &mut tmp, is_eof).unwrap();
                pos += p.consumed;
                out.extend_from_slice(&tmp[..p.produced]);
                if p.finished {
                    break;
                }
            }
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
    use marbhttp_body::{Body, BodyFrame};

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

    fn drain_decoder<D: StreamCodec>(dec: &mut D, input: &[u8], is_eof: bool) -> (Vec<u8>, bool) {
        let mut out = Vec::new();
        let mut tmp = [0u8; 64];
        let mut pos = 0usize;
        loop {
            let p = dec.process(&input[pos..], &mut tmp, is_eof).unwrap();
            pos += p.consumed;
            out.extend_from_slice(&tmp[..p.produced]);
            if p.finished {
                return (out, true);
            }
            if p.consumed == 0 && p.produced == 0 {
                return (out, false);
            }
        }
    }

    fn verify_codec_writer_flush<E: StreamCodec, D: StreamCodec>(enc: E, mut dec: D) {
        let shared = SharedBuf::default();
        let mut w = CodecWriter::<_, _, 8192>::new(shared.clone(), enc);

        w.write_all(b"{\"line\":1}\n").unwrap();
        w.flush().unwrap();
        let chunk1 = shared.take_bytes();
        assert!(chunk1.ends_with(&[0x00, 0x00, 0xFF, 0xFF]));
        let (out1, fin1) = drain_decoder(&mut dec, &chunk1, false);
        assert!(!fin1 && out1 == b"{\"line\":1}\n");

        w.write_all(b"{\"line\":2}\n").unwrap();
        w.flush().unwrap();
        let chunk2 = shared.take_bytes();
        assert!(chunk2.ends_with(&[0x00, 0x00, 0xFF, 0xFF]));
        let (out2, fin2) = drain_decoder(&mut dec, &chunk2, false);
        assert!(!fin2 && out2 == b"{\"line\":2}\n");

        let _ = w.finish().unwrap();
        let tail = shared.take_bytes();
        let (out3, fin3) = drain_decoder(&mut dec, &tail, true);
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

        let handle = std::thread::spawn(move || {
            let mut b = body;
            let mut wire = Vec::new();
            while let Some(frame) = b.next_frame().unwrap() {
                if let BodyFrame::Data(d) = frame {
                    wire.extend_from_slice(&d);
                }
            }
            wire
        });
        let wire = handle.join().unwrap();
        assert!(wire.windows(12).any(|w| w == b"X-Thread: ok"));
    }

    #[test]
    fn codec_reader_from_content_encoding_stacked() {
        let plain = b"CodecReader stacked decompression check! ".repeat(50);
        let mut zw = CodecWriter::<_, _, 8192>::new(Vec::new(), ZlibEncoder::new());
        zw.write_all(&plain).unwrap();
        let deflated = zw.finish().unwrap();

        let mut gw = CodecWriter::<_, _, 8192>::new(Vec::new(), GzipEncoder::new());
        gw.write_all(&deflated).unwrap();
        let stacked = gw.finish().unwrap();

        let mut reader = CodecReader::from_content_encoding(Cursor::new(stacked), b"deflate, gzip").unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, plain);
    }
}
