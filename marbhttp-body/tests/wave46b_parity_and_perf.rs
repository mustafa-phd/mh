#[cfg(feature = "alloc")]
extern crate alloc;

use marbhttp_body::{framing_from_headers_with_config, BodyConfig, BodyError, Framing};

#[test]
fn te_list_parser_fast_path_accepts_valid_lists_and_rejects_invalid() {
    let cfg = BodyConfig::new().with_allow_te_list(true);
    let ok_cases: &[&[u8]] = &[b"chunked", b"  chunked  ", b"\tCHUNKED\t", b"gzip, chunked", b"gzip , deflate , chunked", b"br,\tchunked "];
    for te in ok_cases {
        let f = framing_from_headers_with_config([(b"Transfer-Encoding".as_slice(), *te)], 1, Framing::NoBody, &cfg).unwrap();
        assert_eq!(f, Framing::Chunked, "expected Chunked for {:?}", core::str::from_utf8(te));
    }
    let bad_cases: &[&[u8]] = &[b"", b"   ", b"gzip", b"chunked, gzip", b"chunked, chunked", b"gzip, , chunked", b", chunked", b"gzip, chunked,", b"bad token, chunked"];
    for te in bad_cases {
        let err = framing_from_headers_with_config([(b"Transfer-Encoding".as_slice(), *te)], 1, Framing::NoBody, &cfg).unwrap_err();
        assert_eq!(err, BodyError::FramingConflict, "expected FramingConflict for {:?}", core::str::from_utf8(te));
    }
}

#[test]
fn sse_encoder_retry_and_no_retry_roundtrip() {
    use marbhttp_body::sse::{SseConfig, SseDecoder, SseEncoder, SseEvent, SseStep};
    use marbhttp_body::SliceSink;

    let mut enc = SseEncoder::new();
    let mut buf = [0u8; 256];
    let mut sink = SliceSink::new(&mut buf);
    let ev1 = SseEvent { event: Some(b"msg"), id: Some(b"1"), retry: None, data: b"hello", comment: None };
    let ev2 = SseEvent { event: Some(b"tick"), id: Some(b"2"), retry: Some(2500), data: b"world", comment: None };
    enc.encode_event(&ev1, &mut sink).unwrap();
    enc.encode_event(&ev2, &mut sink).unwrap();
    enc.retry(0, &mut sink).unwrap();
    let wire = sink.as_slice();
    assert!(wire.starts_with(b"event: msg\nid: 1\ndata: hello\n\n"));
    assert!(wire.windows(12).any(|w| w == b"retry: 2500\n"));
    assert!(wire.ends_with(b"retry: 0\n"));

    let mut dec = SseDecoder::new(SseConfig::new());
    let mut pos = 0;
    let mut dispatches = 0;
    while pos < wire.len() {
        match dec.step(&wire[pos..]).unwrap() {
            SseStep::Dispatch { consumed } => {
                dispatches += 1;
                pos += consumed;
            }
            SseStep::Incomplete { .. } => break,
            SseStep::EventType { consumed, .. } | SseStep::Id { consumed, .. } | SseStep::Data { consumed, .. } | SseStep::Retry { consumed, .. } | SseStep::Comment { consumed, .. } => pos += consumed,
        }
    }
    assert_eq!(dispatches, 2);
}

#[cfg(feature = "alloc")]
mod alloc_tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use marbhttp_body::body::{Body, BodyFrame, Collect, Full, IterBody};
    use marbhttp_body::codec::{CodecBody, CodecError, CompressionLevel, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, StreamCodec, ZlibDecoder, ZlibEncoder};
    use marbhttp_body::multipart::{byteranges_wire_len, FormPartSpec, MultipartBodyBuilder, MultipartConfig, MultipartDecoder, MultipartEncoder, MultipartStep};
    use marbhttp_body::sse::{SseConfig, SseEventDecoder, SseEventStep};

    fn run_codec_chunked<C: StreamCodec>(codec: &mut C, input: &[u8], in_step: usize, out_step: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut tmp = vec![0u8; out_step];
        let mut pos = 0usize;
        loop {
            let end = (pos + in_step).min(input.len());
            let is_eof = end == input.len();
            let p = codec.process(&input[pos..end], &mut tmp, is_eof).unwrap();
            out.extend_from_slice(&tmp[..p.produced]);
            pos += p.consumed;
            if p.finished {
                assert_eq!(pos, input.len());
                assert!(codec.is_finished());
                break;
            }
            assert!(p.consumed > 0 || p.produced > 0, "codec stalled at pos={pos}/{}", input.len());
        }
        out
    }

    fn make_payloads() -> Vec<Vec<u8>> {
        let mut pseudo_rand = Vec::with_capacity(4096);
        let mut x = 0x1234_5678_9ABC_DEF0u64;
        for _ in 0..4096 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            pseudo_rand.push((x & 0xFF) as u8);
        }
        let mut large = Vec::with_capacity(140_000);
        for i in 0..7000u32 {
            large.extend_from_slice(b"marbhttp-streaming-");
            large.extend_from_slice(&i.to_le_bytes());
        }
        vec![Vec::new(), b"a".to_vec(), b"hello world! hello world! hello world!".to_vec(), vec![b'A'; 70_000], pseudo_rand, large]
    }

    #[test]
    fn streaming_deflate_zlib_gzip_roundtrip_all_levels() {
        let payloads = make_payloads();
        let levels = [CompressionLevel::None, CompressionLevel::Fast, CompressionLevel::Default];

        for &level in &levels {
            let mut def_enc = DeflateEncoder::with_level(level);
            let mut def_dec = DeflateDecoder::new();
            let mut zlib_enc = ZlibEncoder::with_level(level);
            let mut zlib_dec = ZlibDecoder::new();
            let mut gzip_enc = GzipEncoder::with_level(level);
            let mut gzip_dec = GzipDecoder::new();

            for payload in &payloads {
                def_enc.reset();
                def_dec.reset();
                let c = run_codec_chunked(&mut def_enc, payload, 1024, 512);
                let d = run_codec_chunked(&mut def_dec, &c, 777, 1024);
                assert_eq!(d, *payload, "deflate mismatch at level={level:?} len={}", payload.len());
                assert_eq!(def_enc.process(b"x", &mut [0u8; 8], true), Err(CodecError::AlreadyFinished));

                zlib_enc.reset();
                zlib_dec.reset();
                let c = run_codec_chunked(&mut zlib_enc, payload, 2048, 256);
                let d = run_codec_chunked(&mut zlib_dec, &c, 513, 1024);
                assert_eq!(d, *payload, "zlib mismatch at level={level:?} len={}", payload.len());

                gzip_enc.reset();
                gzip_dec.reset();
                let c = run_codec_chunked(&mut gzip_enc, payload, 4096, 128);
                let d = run_codec_chunked(&mut gzip_dec, &c, 333, 2048);
                assert_eq!(d, *payload, "gzip mismatch at level={level:?} len={}", payload.len());
            }
        }
    }

    #[test]
    fn streaming_encoders_handle_one_byte_io() {
        let payload = b"The quick brown fox jumps over the lazy dog. The quick brown fox jumps over the lazy dog.";
        for &level in &[CompressionLevel::None, CompressionLevel::Fast, CompressionLevel::Default] {
            let mut enc = GzipEncoder::with_level(level);
            let mut dec = GzipDecoder::new();
            let compressed = run_codec_chunked(&mut enc, payload, 1, 1);
            let decoded = run_codec_chunked(&mut dec, &compressed, 1, 1);
            assert_eq!(decoded, payload);
        }
    }

    #[test]
    fn codec_body_gzip_compress_and_decompress_roundtrip() {
        let payload = b"repeated-json-payload-{\"ok\":true}\n".repeat(500);
        let compressed_body = CodecBody::<_, _, 512>::new(Full::new(payload.clone()), GzipEncoder::new());
        let compressed = Collect::new(compressed_body).collect().unwrap().body;
        assert!(compressed.len() < payload.len() / 2, "expected real compression: {} vs {}", compressed.len(), payload.len());

        let decompressed_body = CodecBody::<_, _, 512>::new(Full::new(compressed), GzipDecoder::new());
        let decompressed = Collect::new(decompressed_body).collect().unwrap().body;
        assert_eq!(decompressed, payload);
    }

    #[test]
    fn multipart_body_builder_form_data_exact_size_hint_and_roundtrip() {
        let boundary = b"wave46b-boundary";
        let stream_body = Full::new(b"streamed-bytes".to_vec());
        let mut body = MultipartBodyBuilder::new(boundary)
            .unwrap()
            .field(b"user", b"alice".to_vec())
            .unwrap()
            .file(b"doc", b"notes.txt", Some(b"text/plain"), b"hello file".to_vec())
            .unwrap()
            .file_utf8(b"intl", "résumé.pdf", Some(b"application/pdf"), b"%PDF".to_vec())
            .unwrap()
            .stream_part(b"chunked", Some(b"data.bin"), Some(b"application/octet-stream"), stream_body)
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(body.boundary(), boundary);
        assert_eq!(body.content_type(), "multipart/form-data; boundary=wave46b-boundary");
        let expected_exact = body.size_hint().exact().expect("all parts have exact sizes");

        let mut wire = Vec::new();
        while let Some(frame) = body.next_frame().unwrap() {
            if let BodyFrame::Data(d) = frame {
                wire.extend_from_slice(&d);
            }
        }
        assert!(body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(0));
        assert_eq!(wire.len() as u64, expected_exact);

        // Verify pure-ASCII form_data_wire_len parity on a 2-part form.
        let simple = MultipartBodyBuilder::<core::convert::Infallible>::new(boundary).unwrap().field(b"k", b"val".to_vec()).unwrap().file(b"f", b"a.txt", Some(b"text/plain"), b"12345".to_vec()).unwrap().build().unwrap();
        let spec_len = MultipartEncoder::form_data_wire_len(boundary, &[FormPartSpec::new(b"k", 3), FormPartSpec::new(b"f", 5).with_filename(b"a.txt").with_content_type(b"text/plain")]);
        assert_eq!(simple.size_hint().exact(), spec_len);

        // Decode with MultipartDecoder to verify RFC 2046/7578 wire validity.
        let mut dec = MultipartDecoder::new(boundary, MultipartConfig::new()).unwrap();
        let mut pos = 0;
        let mut parts = Vec::new();
        let mut cur_body = Vec::new();
        loop {
            match dec.step(&wire[pos..]).unwrap() {
                MultipartStep::PartStart { consumed } | MultipartStep::Header { consumed, .. } | MultipartStep::HeadersEnd { consumed } => pos += consumed,
                MultipartStep::Body { data, consumed } => {
                    cur_body.extend_from_slice(data);
                    pos += consumed;
                }
                MultipartStep::PartEnd { consumed } => {
                    parts.push(core::mem::take(&mut cur_body));
                    pos += consumed;
                }
                MultipartStep::Done { consumed } => {
                    pos += consumed;
                    break;
                }
                MultipartStep::Incomplete { .. } => panic!("unexpected incomplete"),
            }
        }
        assert_eq!(pos, wire.len());
        assert_eq!(parts, vec![b"alice".to_vec(), b"hello file".to_vec(), b"%PDF".to_vec(), b"streamed-bytes".to_vec()]);
    }

    #[test]
    fn multipart_body_builder_byteranges_and_unknown_size_hint() {
        let boundary = b"range-b";
        let mut body = MultipartBodyBuilder::byteranges(boundary)
            .unwrap()
            .byterange_bytes(b"text/plain", 0, 4, 20, b"hello".to_vec())
            .unwrap()
            .byterange_stream(b"text/plain", 10, 14, 20, Full::new(b"world".as_slice()))
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(body.content_type(), "multipart/byteranges; boundary=range-b");
        let expected_len = byteranges_wire_len(boundary, b"text/plain", 20, &[(0, 4), (10, 14)]);
        assert_eq!(body.size_hint().exact(), expected_len);

        let collected = Collect::new(&mut body).collect().unwrap().body;
        assert_eq!(collected.len() as u64, expected_len.unwrap());

        // Unknown-size streaming part yields upper == None.
        let iter_body = IterBody::new([Ok::<BodyFrame<Vec<u8>, ()>, core::convert::Infallible>(BodyFrame::Data(b"abc".to_vec())), Ok(BodyFrame::Data(b"def".to_vec()))].into_iter());
        let unsized_mp = MultipartBodyBuilder::new(boundary).unwrap().stream_part(b"s", None, None, iter_body).unwrap().build().unwrap();
        assert_eq!(unsized_mp.size_hint().upper(), None);
        let wire = Collect::new(unsized_mp).collect().unwrap().body;
        assert!(wire.windows(6).any(|w| w == b"abcdef"));
    }

    #[test]
    fn sse_event_decoder_multi_line_assembly_regression() {
        let mut dec = SseEventDecoder::new(SseConfig::new());
        let wire = b"\xEF\xBB\xBFevent: update\nid: 42\nretry: 1500\ndata: line1\ndata: line2\n\n";
        let SseEventStep::Event { event: ev, consumed } = dec.step(wire).unwrap() else {
            panic!("expected dispatched SSE event");
        };
        assert_eq!(consumed, wire.len());
        assert_eq!((ev.event.as_slice(), ev.last_event_id.as_slice(), ev.retry, ev.data.as_slice()), (b"update".as_slice(), b"42".as_slice(), Some(1500), b"line1\nline2".as_slice()));
    }
}

#[cfg(feature = "std")]
mod std_tests {
    use std::io::{Cursor, Read, Write};

    use marbhttp_body::body::{Body, BodyFrame};
    use marbhttp_body::codec::{CodecReader, CodecWriter, CompressionLevel, GzipDecoder, GzipEncoder, ZlibDecoder, ZlibEncoder};
    use marbhttp_body::form::{FormEncoder, FormWriter};
    use marbhttp_body::{BodyConfig, BodyDecoder, BodyReader, Framing, ReadBody};

    #[test]
    fn codec_writer_and_reader_gzip_zlib_roundtrip() {
        let payload = b"streaming writer payload 0123456789\n".repeat(400);
        let mut writer = CodecWriter::<_, _, 4096>::new(Vec::new(), GzipEncoder::with_level(CompressionLevel::Default));
        for chunk in payload.chunks(37) {
            writer.write_all(chunk).unwrap();
        }
        let compressed = writer.finish().unwrap();
        assert!(compressed.len() < payload.len() / 2);

        let mut reader = CodecReader::<_, _, 4096>::new(Cursor::new(compressed), GzipDecoder::new());
        let mut decoded = Vec::new();
        reader.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, payload);

        let mut zwriter = CodecWriter::<_, _, 4096>::new(Vec::new(), ZlibEncoder::with_level(CompressionLevel::Fast));
        zwriter.write_all(&payload).unwrap();
        let zcompressed = zwriter.finish().unwrap();
        let mut zreader = CodecReader::<_, _, 4096>::new(Cursor::new(zcompressed), ZlibDecoder::new());
        let mut zdecoded = Vec::new();
        zreader.read_to_end(&mut zdecoded).unwrap();
        assert_eq!(zdecoded, payload);
    }

    #[test]
    fn form_writer_fields_batched_matches_field_by_field() {
        let mut batched = FormWriter::new(Vec::new(), FormEncoder::new());
        let n = batched.fields([(b"a".as_slice(), b"hello world".as_slice()), (b"b".as_slice(), b"x+y=z&100%".as_slice()), (b"c".as_slice(), b"".as_slice())]).unwrap();
        let out = batched.into_inner();
        assert_eq!(n, out.len());
        assert_eq!(out, b"a=hello+world&b=x%2By%3Dz%26100%25&c=");
    }

    #[test]
    fn body_reader_chunked_and_close_delimited_direct_read_to_end_and_limits() {
        let mut wire = Vec::new();
        for _ in 0..20 {
            wire.extend_from_slice(b"400\r\n");
            wire.extend_from_slice(&[b'x'; 1024]);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\nX-Check: ok\r\n\r\n");
        wire.extend_from_slice(b"PIPELINED");

        let mut reader = BodyReader::<_, _, 4096>::new(Cursor::new(&wire), BodyDecoder::new(Framing::Chunked, BodyConfig::new().with_max_body(64 * 1024)).unwrap());
        let mut out = Vec::new();
        let read_n = reader.read_to_end(&mut out).unwrap();
        assert_eq!(read_n, 20 * 1024);
        assert_eq!(out.len(), 20 * 1024);
        assert!(out.iter().all(|&b| b == b'x'));
        assert_eq!(reader.trailers(), &[(b"X-Check".to_vec(), b"ok".to_vec())]);
        let (_, _, trailing, _) = reader.into_parts();
        assert_eq!(trailing, b"PIPELINED");

        // Close-delimited direct read_to_end + max_body enforcement.
        let payload = vec![b'z'; 10_000];
        let mut creader = BodyReader::<_, _, 4096>::new(Cursor::new(&payload), BodyDecoder::new(Framing::CloseDelimited, BodyConfig::new().with_max_body(10_000)).unwrap());
        let mut cout = Vec::new();
        assert_eq!(creader.read_to_end(&mut cout).unwrap(), 10_000);
        assert_eq!(cout, payload);

        let mut over = BodyReader::<_, _, 4096>::new(Cursor::new(&payload), BodyDecoder::new(Framing::CloseDelimited, BodyConfig::new().with_max_body(9_999)).unwrap());
        let mut oout = Vec::new();
        assert!(over.read_to_end(&mut oout).is_err());
    }

    #[test]
    fn read_body_streams_multi_frame_and_exact_limit() {
        let data = vec![b'q'; 20_000];
        let mut body = ReadBody::<_, 4096>::with_exact_len(Cursor::new(data.clone()), 20_000);
        assert_eq!(body.size_hint().exact(), Some(20_000));
        let mut collected = Vec::new();
        let mut frames = 0;
        while let Some(BodyFrame::Data(chunk)) = body.next_frame().unwrap() {
            frames += 1;
            collected.extend_from_slice(&chunk);
        }
        assert!(frames >= 5);
        assert_eq!(collected, data);
        assert!(body.is_end_stream());
    }
}
