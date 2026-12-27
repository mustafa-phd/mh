use marbhttp_body::multipart::{FieldRule, MultipartConfig, MultipartDecoder, MultipartError, MultipartFieldRules, MultipartStep};
use marbhttp_body::ndjson::{NdjsonConfig, NdjsonDecoder, NdjsonStep};
use marbhttp_body::{BodyConfig, BodyDecoder, DrainStep, Framing, Step};

#[test]
fn multipart_rule_cache_aba_in_place_mutation_enforces_updated_policy() {
    let mut rules_arr = [
        FieldRule::new(b"f0"),
        FieldRule::new(b"f1"),
        FieldRule::new(b"f2"),
        FieldRule::new(b"f3"),
        FieldRule::new(b"f4"),
        FieldRule::new(b"f5"),
        FieldRule::new(b"f6"),
        FieldRule::new(b"f7"),
        FieldRule::new(b"f8"),
        FieldRule::new(b"target").with_max_body(64),
    ];
    let wire = b"--bnd\r\nContent-Disposition: form-data; name=\"target\"\r\n\r\n0123456789abcdef\r\n--bnd--\r\n";

    let mut dec = MultipartDecoder::new(b"bnd", MultipartConfig::new()).unwrap();
    {
        let rules = MultipartFieldRules::allowlist(&rules_arr);
        let mut pos = 0;
        while pos < wire.len() {
            match dec.step_with_rules(&wire[pos..], &rules).unwrap() {
                MultipartStep::Done { .. } => break,
                MultipartStep::PartStart { consumed }
                | MultipartStep::Header { consumed, .. }
                | MultipartStep::HeadersEnd { consumed }
                | MultipartStep::Body { consumed, .. }
                | MultipartStep::PartEnd { consumed }
                | MultipartStep::Incomplete { consumed } => pos += consumed,
            }
        }
        dec.finish_eof().unwrap();
    }

    // Mutate rule set in place at the exact same pointer & length (ABA scenario):
    // tighter max_body on "target" must be enforced, not bypassed by stale cache.
    rules_arr[9] = FieldRule::new(b"target").with_max_body(4);
    dec.reset();
    {
        let rules = MultipartFieldRules::allowlist(&rules_arr);
        let mut pos = 0;
        let mut got_err = None;
        while pos < wire.len() {
            match dec.step_with_rules(&wire[pos..], &rules) {
                Ok(
                    MultipartStep::PartStart { consumed }
                    | MultipartStep::Header { consumed, .. }
                    | MultipartStep::HeadersEnd { consumed }
                    | MultipartStep::Body { consumed, .. }
                    | MultipartStep::PartEnd { consumed }
                    | MultipartStep::Done { consumed }
                    | MultipartStep::Incomplete { consumed },
                ) => pos += consumed,
                Err(e) => {
                    got_err = Some(e);
                    break;
                }
            }
        }
        assert_eq!(got_err, Some(MultipartError::PartBodyTooLarge));
    }

    // Mutate rule set in place again: remove "target" from allowlist -> must return FieldNotAllowed.
    rules_arr[9] = FieldRule::new(b"other");
    dec.reset();
    {
        let rules = MultipartFieldRules::allowlist(&rules_arr);
        let mut pos = 0;
        let mut got_err = None;
        while pos < wire.len() {
            match dec.step_with_rules(&wire[pos..], &rules) {
                Ok(
                    MultipartStep::PartStart { consumed }
                    | MultipartStep::Header { consumed, .. }
                    | MultipartStep::HeadersEnd { consumed }
                    | MultipartStep::Body { consumed, .. }
                    | MultipartStep::PartEnd { consumed }
                    | MultipartStep::Done { consumed }
                    | MultipartStep::Incomplete { consumed },
                ) => pos += consumed,
                Err(e) => {
                    got_err = Some(e);
                    break;
                }
            }
        }
        assert_eq!(got_err, Some(MultipartError::FieldNotAllowed));
    }
}

#[test]
fn ndjson_utf8_bom_only_line_emits_empty_record_full_and_streaming() {
    let wire = b"\xEF\xBB\xBF\n\n{\"ok\":true}\n";
    // Full buffer decode
    let mut dec = NdjsonDecoder::new(NdjsonConfig::new().with_skip_empty_lines(true));
    let mut pos = 0;
    let mut seen_empty = false;
    let mut seen_json = false;
    while pos < wire.len() {
        match dec.step(&wire[pos..]).unwrap() {
            NdjsonStep::Record { data, consumed } => {
                if !seen_empty {
                    assert_eq!(data, b"");
                    seen_empty = true;
                } else {
                    assert_eq!(data, b"{\"ok\":true}");
                    seen_json = true;
                }
                pos += consumed;
            }
            NdjsonStep::Incomplete { .. } => break,
        }
    }
    assert!(seen_empty && seen_json);

    // 1-byte streaming decode across BOM boundary
    let mut dec2 = NdjsonDecoder::new(NdjsonConfig::new().with_skip_empty_lines(true));
    let mut start = 0usize;
    let mut end = 0usize;
    let mut records = 0usize;
    while end < wire.len() {
        end += 1;
        loop {
            match dec2.step(&wire[start..end]).unwrap() {
                NdjsonStep::Record { data, consumed } => {
                    if records == 0 {
                        assert_eq!(data, b"");
                    } else {
                        assert_eq!(data, b"{\"ok\":true}");
                    }
                    records += 1;
                    start += consumed;
                }
                NdjsonStep::Incomplete { consumed } => {
                    start += consumed;
                    break;
                }
            }
        }
    }
    assert_eq!(records, 2);
}

#[test]
fn body_decoder_chunked_drain_incremental_splits_and_budget() {
    let wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trl: 1\r\n\r\n";
    for chunk_sz in [1usize, 2, 3, 7, 13, wire.len()] {
        let mut dec = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
        let (mut start, mut end, mut drained) = (0usize, 0usize, 0usize);
        while !dec.is_done() {
            if end < wire.len() {
                end = (end + chunk_sz).min(wire.len());
            }
            // Budget must be large enough to cover a full trailer line ("X-Trl: 1\r\n" = 10 bytes).
            let (used, done) = match dec.drain(&wire[start..end], 16).unwrap() {
                DrainStep::Done { consumed } => (consumed, true),
                DrainStep::LimitExceeded { consumed } | DrainStep::Incomplete { consumed } => (consumed, false),
            };
            start += used;
            drained += used;
            if done {
                break;
            }
            if used == 0 && end == wire.len() {
                panic!("stalled draining chunked body with chunk_sz={chunk_sz}");
            }
        }
        assert!(dec.is_done());
        assert_eq!(drained, wire.len());
    }
    // Tight budget smaller than a trailer line returns LimitExceeded without stalling/corrupting state.
    let mut dec_tight = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
    let step = dec_tight.drain(wire, 4).unwrap();
    assert!(matches!(step, DrainStep::LimitExceeded { .. }));
    // Verify normal step parity too
    let mut dec = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
    let mut pos = 0;
    let mut out = [0u8; 32];
    let mut out_len = 0;
    while !dec.is_done() {
        match dec.step(&wire[pos..]).unwrap() {
            Step::Data { data, consumed } => {
                out[out_len..out_len + data.len()].copy_from_slice(data);
                out_len += data.len();
                pos += consumed;
            }
            Step::End { consumed, .. } | Step::Incomplete { consumed } => pos += consumed,
        }
    }
    assert_eq!(&out[..out_len], b"hello world");
}

#[cfg(feature = "alloc")]
mod alloc_regressions {
    use marbhttp_body::codec::{crc32_update, CodecBody, CodecError, CompressionLevel, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, StreamCodec, ZlibDecoder, ZlibEncoder};
    use marbhttp_body::multipart::{MultipartBodyBuilder, MultipartConfig, MultipartDecoder, MultipartError};
    use marbhttp_body::{Body, BodyFrame, Full};

    fn encode_all<C: StreamCodec>(mut enc: C, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 256];
        let mut pos = 0;
        loop {
            let p = enc.process(&input[pos..], &mut buf, true).unwrap();
            pos += p.consumed;
            out.extend_from_slice(&buf[..p.produced]);
            if p.finished {
                break;
            }
        }
        out
    }

    fn decode_all<C: StreamCodec>(mut dec: C, input: &[u8]) -> Result<Vec<u8>, CodecError> {
        let mut out = Vec::new();
        let mut buf = [0u8; 256];
        let mut pos = 0;
        loop {
            let p = dec.process(&input[pos..], &mut buf, true)?;
            pos += p.consumed;
            out.extend_from_slice(&buf[..p.produced]);
            if p.finished {
                return Ok(out);
            }
        }
    }

    #[test]
    fn deflate_decoder_rejects_trailing_bytes_after_done() {
        let comp = encode_all(DeflateEncoder::new(), b"hello deflate world");
        let mut dec = DeflateDecoder::new();
        let mut out = [0u8; 64];
        let p = dec.process(&comp, &mut out, true).unwrap();
        assert!(p.finished);
        assert_eq!(&out[..p.produced], b"hello deflate world");
        assert_eq!(dec.process(b"garbage", &mut out, true), Err(CodecError::AlreadyFinished));
        assert!(dec.process(&[], &mut out, true).unwrap().finished);
    }

    #[test]
    fn decoders_zero_byte_output_slice_does_not_latch_unexpected_eof() {
        let payload = b"0-byte output slice regression test payload";
        let d_comp = encode_all(DeflateEncoder::new(), payload);
        let z_comp = encode_all(ZlibEncoder::new(), payload);
        let g_comp = encode_all(GzipEncoder::new(), payload);

        for (mut dec_kind, comp) in [(0u8, d_comp), (1u8, z_comp), (2u8, g_comp)] {
            let mut out = [0u8; 128];
            match dec_kind {
                0 => {
                    let mut dec = DeflateDecoder::new();
                    let p0 = dec.process(&comp, &mut [], true).unwrap();
                    assert!(!p0.finished);
                    let p1 = dec.process(&comp[p0.consumed..], &mut out, true).unwrap();
                    assert!(p1.finished);
                    assert_eq!(&out[..p1.produced], payload);
                }
                1 => {
                    let mut dec = ZlibDecoder::new();
                    let p0 = dec.process(&comp, &mut [], true).unwrap();
                    assert!(!p0.finished);
                    let p1 = dec.process(&comp[p0.consumed..], &mut out, true).unwrap();
                    assert!(p1.finished);
                    assert_eq!(&out[..p1.produced], payload);
                }
                _ => {
                    dec_kind = 2;
                    let _ = dec_kind;
                    let mut dec = GzipDecoder::new();
                    let p0 = dec.process(&comp, &mut [], true).unwrap();
                    assert!(!p0.finished);
                    let p1 = dec.process(&comp[p0.consumed..], &mut out, true).unwrap();
                    assert!(p1.finished);
                    assert_eq!(&out[..p1.produced], payload);
                }
            }
        }
    }

    #[test]
    fn gzip_fhcrc_validation_and_cumulative_header_budget() {
        let payload = b"gzip fhcrc test payload";
        let raw_deflate = encode_all(DeflateEncoder::new(), payload);
        let crc = crc32_update(0, payload);
        let isize_mod = payload.len() as u32;

        // Build gzip header with FHCRC | FEXTRA | FNAME | FCOMMENT (0x02 | 0x04 | 0x08 | 0x10 = 0x1E)
        let mut hdr = vec![0x1F, 0x8B, 8, 0x1E, 0, 0, 0, 0, 0, 255];
        hdr.extend_from_slice(&4u16.to_le_bytes()); // XLEN = 4
        hdr.extend_from_slice(b"EXT!");
        hdr.extend_from_slice(b"test.bin\0");
        hdr.extend_from_slice(b"comment text\0");
        let hdr_crc16 = (crc32_update(0, &hdr) & 0xFFFF) as u16;

        let mut valid_gz = hdr.clone();
        valid_gz.extend_from_slice(&hdr_crc16.to_le_bytes());
        valid_gz.extend_from_slice(&raw_deflate);
        valid_gz.extend_from_slice(&crc.to_le_bytes());
        valid_gz.extend_from_slice(&isize_mod.to_le_bytes());

        // Full buffer decode
        assert_eq!(decode_all(GzipDecoder::new(), &valid_gz).unwrap(), payload);

        // 1-byte streaming decode
        let mut dec = GzipDecoder::new();
        let mut out = Vec::new();
        let mut tmp = [0u8; 16];
        for (i, b) in valid_gz.iter().enumerate() {
            let is_eof = i + 1 == valid_gz.len();
            let mut slice = core::slice::from_ref(b);
            loop {
                let p = dec.process(slice, &mut tmp, is_eof).unwrap();
                out.extend_from_slice(&tmp[..p.produced]);
                slice = &slice[p.consumed..];
                if p.finished || (slice.is_empty() && p.produced == 0) {
                    break;
                }
            }
        }
        assert!(dec.is_finished());
        assert_eq!(out, payload);

        // Corrupted FHCRC must fail with ChecksumMismatch
        let mut bad_gz = valid_gz.clone();
        bad_gz[hdr.len()] ^= 0x01;
        assert_eq!(decode_all(GzipDecoder::new(), &bad_gz), Err(CodecError::ChecksumMismatch));

        // Cumulative header budget across concatenated members (even when each member emits bytes)
        let member = encode_all(GzipEncoder::new(), b"a");
        let mut multi = Vec::new();
        for _ in 0..8 {
            multi.extend_from_slice(&member);
        }
        // Each member has 10-byte header -> 80 bytes total > 64 byte cumulative budget
        assert_eq!(decode_all(GzipDecoder::new().with_max_header_bytes(64), &multi), Err(CodecError::InvalidData));
    }

    #[test]
    fn codec_body_rejects_trailing_bytes_and_handles_empty_frames() {
        let mut gz = encode_all(GzipEncoder::new(), b"hello codec body");
        gz.extend_from_slice(b"TRAILING");
        let mut body = CodecBody::<_, _, 64>::new(Full::new(gz), GzipDecoder::new());
        let mut got_err = None;
        loop {
            match body.next_frame() {
                Ok(Some(BodyFrame::Data(_))) | Ok(Some(BodyFrame::Trailers(()))) => {}
                Ok(None) => break,
                Err(e) => {
                    got_err = Some(e);
                    break;
                }
            }
        }
        assert_eq!(got_err, Some(CodecError::InvalidData));

        // Single-stream ZlibDecoder with trailing bytes in the same frame emits decoded data then rejects trailing bytes.
        let mut z = encode_all(ZlibEncoder::new(), b"hello codec body");
        z.extend_from_slice(b"TRAILING");
        let mut zbody = CodecBody::<_, _, 64>::new(Full::new(z), ZlibDecoder::new());
        let mut zcollected = Vec::new();
        let mut zerr = None;
        loop {
            match zbody.next_frame() {
                Ok(Some(BodyFrame::Data(d))) => zcollected.extend_from_slice(&d),
                Ok(Some(BodyFrame::Trailers(()))) => {}
                Ok(None) => break,
                Err(e) => {
                    zerr = Some(e);
                    break;
                }
            }
        }
        assert_eq!(zcollected, b"hello codec body");
        assert_eq!(zerr, Some(CodecError::InvalidData));

        // Trailing data in a separate subsequent frame must also be rejected.
        struct TwoFrameBody {
            frames: [Option<Vec<u8>>; 2],
            idx: usize,
        }
        impl Body for TwoFrameBody {
            type Data = Vec<u8>;
            type Trailers = ();
            type Error = core::convert::Infallible;
            fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
                if self.idx < 2 {
                    let f = self.frames[self.idx].take().unwrap();
                    self.idx += 1;
                    Ok(Some(BodyFrame::Data(f)))
                } else {
                    Ok(None)
                }
            }
        }
        let valid_deflate = encode_all(DeflateEncoder::new(), b"part1");
        let mut body2 = CodecBody::<_, _, 64>::new(TwoFrameBody { frames: [Some(valid_deflate), Some(b"extra".to_vec())], idx: 0 }, DeflateDecoder::new());
        let mut got_err2 = None;
        loop {
            match body2.next_frame() {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(e) => {
                    got_err2 = Some(e);
                    break;
                }
            }
        }
        assert_eq!(got_err2, Some(CodecError::InvalidData));
    }

    #[test]
    fn deflate_encoder_tiny_payloads_stored_fast_path_and_reset() {
        for level in [CompressionLevel::None, CompressionLevel::Fast, CompressionLevel::Default] {
            let mut enc = DeflateEncoder::with_level(level);
            for payload in [b"".as_slice(), b"a", b"ab", b"abc", b"hello hello hello world!"] {
                let comp = encode_all(enc.clone(), payload);
                assert_eq!(decode_all(DeflateDecoder::new(), &comp).unwrap(), payload);
                enc.reset();
            }
        }
        // Large stored-block fast path (> 65535 bytes)
        let large = vec![0x5Au8; 70_000];
        let comp = encode_all(DeflateEncoder::with_level(CompressionLevel::None), &large);
        assert_eq!(decode_all(DeflateDecoder::new(), &comp).unwrap(), large);
    }

    #[test]
    fn multipart_body_builder_rejects_mixing_validates_ranges_and_coalesces_frames() {
        // Mixing form-data with byteranges rejected
        let err = MultipartBodyBuilder::<core::convert::Infallible>::new(b"bnd").unwrap().byterange_bytes(b"text/plain", 0, 3, 10, b"abcd").unwrap_err();
        assert_eq!(err, MultipartError::InvalidRange);

        let err = MultipartBodyBuilder::<core::convert::Infallible>::byteranges(b"bnd").unwrap().field(b"a", b"1").unwrap_err();
        assert_eq!(err, MultipartError::InvalidField);

        // Byte-range length mismatch rejected (too short and too long)
        let err = MultipartBodyBuilder::<core::convert::Infallible>::byteranges(b"bnd").unwrap().byterange_bytes(b"text/plain", 0, 4, 10, b"1234").unwrap_err();
        assert_eq!(err, MultipartError::InvalidRange);
        let err = MultipartBodyBuilder::<core::convert::Infallible>::byteranges(b"bnd").unwrap().byterange_bytes(b"text/plain", 0, 2, 10, b"1234").unwrap_err();
        assert_eq!(err, MultipartError::InvalidRange);
        let err = MultipartBodyBuilder::<core::convert::Infallible>::byteranges(b"bnd").unwrap().byterange_stream(b"text/plain", 0, 4, 10, Full::new(b"12")).unwrap_err();
        assert_eq!(err, MultipartError::InvalidRange);

        // Coalescing: 5 in-memory fields -> 1 single Data frame!
        let mut body = MultipartBodyBuilder::<core::convert::Infallible>::new(b"coalesce-bnd")
            .unwrap()
            .field(b"k1", b"v1")
            .unwrap()
            .field(b"k2", b"v2")
            .unwrap()
            .field(b"k3", b"v3")
            .unwrap()
            .field(b"k4", b"v4")
            .unwrap()
            .file(b"f1", b"a.txt", Some(b"text/plain"), b"hello")
            .unwrap()
            .build()
            .unwrap();
        let exact = body.size_hint().exact().unwrap();
        let mut frames = Vec::new();
        while let Some(BodyFrame::Data(d)) = body.next_frame().unwrap() {
            frames.push(d);
        }
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].len() as u64, exact);
        assert!(body.is_end_stream());

        let mut dec = MultipartDecoder::new(b"coalesce-bnd", MultipartConfig::new()).unwrap();
        let parts = dec.collect_bounded(&frames[0], 1024).unwrap();
        assert_eq!(parts.len(), 5);
        assert_eq!(parts[0].body, b"v1");
        assert_eq!(parts[4].body, b"hello");
    }
}

#[cfg(feature = "std")]
mod std_regressions {
    use std::io::{ErrorKind, Read};

    use marbhttp_body::codec::{CodecError, CodecReader, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, StreamCodec, ZlibDecoder, ZlibEncoder};
    use marbhttp_body::io::BodyReader;
    use marbhttp_body::ndjson::{NdjsonConfig, NdjsonDecoder, NdjsonEncoder, NdjsonFormat, NdjsonReader, NdjsonWriter};
    use marbhttp_body::{BodyConfig, BodyDecoder, Framing, LimitedError};

    fn compress_all<C: StreamCodec>(mut enc: C, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 512];
        let mut pos = 0;
        loop {
            let p = enc.process(&input[pos..], &mut buf, true).unwrap();
            pos += p.consumed;
            out.extend_from_slice(&buf[..p.produced]);
            if p.finished {
                break;
            }
        }
        out
    }

    #[test]
    fn codec_reader_rejects_trailing_bytes_in_read_and_read_to_end() {
        let payload = b"codec reader trailing bytes check";
        let mut gz = compress_all(GzipEncoder::new(), payload);
        gz.extend_from_slice(b"EXTRA");

        // read_to_end
        let mut r1 = CodecReader::<_, _, 4096>::new(std::io::Cursor::new(gz.clone()), GzipDecoder::new());
        let mut out1 = Vec::new();
        let err1 = r1.read_to_end(&mut out1).unwrap_err();
        assert_eq!(err1.kind(), ErrorKind::InvalidData);
        assert_eq!(err1.get_ref().and_then(|e| e.downcast_ref::<CodecError>()), Some(&CodecError::InvalidData));

        // read() loop on GzipDecoder with trailing garbage rejects with InvalidData
        let mut r2 = CodecReader::<_, _, 4096>::new(std::io::Cursor::new(gz), GzipDecoder::new());
        let mut buf = [0u8; 16];
        let mut err2 = None;
        loop {
            match r2.read(&mut buf) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => {
                    err2 = Some(e);
                    break;
                }
            }
        }
        let err2 = err2.expect("expected trailing bytes error");
        assert_eq!(err2.kind(), ErrorKind::InvalidData);
        assert_eq!(err2.get_ref().and_then(|e| e.downcast_ref::<CodecError>()), Some(&CodecError::InvalidData));

        // read() loop on ZlibDecoder with small output buffer rejects trailing bytes buffered inside deflate bit_buf
        let mut z_read = compress_all(ZlibEncoder::new(), payload);
        z_read.push(0xAA);
        let mut rz_read = CodecReader::<_, _, 4096>::new(std::io::Cursor::new(z_read.clone()), ZlibDecoder::new());
        let mut err_z = None;
        loop {
            match rz_read.read(&mut buf) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => {
                    err_z = Some(e);
                    break;
                }
            }
        }
        assert_eq!(err_z.expect("expected trailing bytes error").kind(), ErrorKind::InvalidData);

        // read() loop on ZlibDecoder with large output buffer yields full payload then rejects trailing bytes on EOF check
        let mut rz_big = CodecReader::<_, _, 4096>::new(std::io::Cursor::new(z_read), ZlibDecoder::new());
        let mut big_buf = [0u8; 128];
        let n = rz_big.read(&mut big_buf).unwrap();
        assert_eq!(&big_buf[..n], payload);
        assert_eq!(rz_big.read(&mut big_buf).unwrap_err().kind(), ErrorKind::InvalidData);

        // Also check DeflateDecoder and ZlibDecoder trailing bytes in CodecReader
        let mut z = compress_all(ZlibEncoder::new(), payload);
        z.push(0xAA);
        let mut rz = CodecReader::<_, _, 4096>::new(std::io::Cursor::new(z), ZlibDecoder::new());
        assert_eq!(rz.read_to_end(&mut Vec::new()).unwrap_err().kind(), ErrorKind::InvalidData);

        let mut d = compress_all(DeflateEncoder::new(), payload);
        d.push(0xBB);
        let mut rd = CodecReader::<_, _, 4096>::new(std::io::Cursor::new(d), DeflateDecoder::new());
        assert_eq!(rd.read_to_end(&mut Vec::new()).unwrap_err().kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn codec_reader_read_to_end_large_payload() {
        let mut payload = Vec::with_capacity(128 * 1024);
        for i in 0..(128 * 1024) {
            payload.push(((i * 31) ^ (i >> 5)) as u8);
        }
        let gz = compress_all(GzipEncoder::new(), &payload);
        let mut reader = CodecReader::<_, _, 4096>::new(std::io::Cursor::new(gz), GzipDecoder::new());
        let mut out = Vec::new();
        let n = reader.read_to_end(&mut out).unwrap();
        assert_eq!(n, payload.len());
        assert_eq!(out, payload);
    }

    #[test]
    fn ndjson_writer_reader_3byte_bom_roundtrip() {
        let mut wire = Vec::new();
        let mut w = NdjsonWriter::new(&mut wire, NdjsonEncoder::new(NdjsonFormat::Ndjson));
        w.write_record(b"\xEF\xBB\xBF").unwrap();
        w.write_record(b"{\"k\":1}").unwrap();
        let mut r = NdjsonReader::<_, 256>::new(std::io::Cursor::new(&wire), NdjsonDecoder::new(NdjsonConfig::new()));
        assert_eq!(r.next_record().unwrap(), Some(b"".to_vec()));
        assert_eq!(r.next_record().unwrap(), Some(b"{\"k\":1}".to_vec()));
        assert_eq!(r.next_record().unwrap(), None);
    }

    #[test]
    fn chunked_body_reader_limit_error_keeps_buffer_synchronized() {
        // Case 1: Single oversized chunk fails atomically without dropping any bytes from buffer.
        let wire1 = b"a\r\n0123456789\r\n0\r\n\r\n";
        let mut r1 = BodyReader::<_, _, 64>::new(std::io::Cursor::new(wire1.as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        let err1 = r1.collect_bounded(4).unwrap_err();
        assert!(matches!(err1, LimitedError::LimitExceeded(_)));
        let mut rest1 = Vec::new();
        r1.read_to_end(&mut rest1).unwrap();
        assert_eq!(rest1, b"0123456789");

        // Case 2: First chunk fits in limit, second chunk overflows; remaining bytes stay synchronized.
        let wire2 = b"4\r\n0123\r\n6\r\n456789\r\n0\r\n\r\n";
        let mut r2 = BodyReader::<_, _, 64>::new(std::io::Cursor::new(wire2.as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        let err2 = r2.collect_bounded(4).unwrap_err();
        assert!(matches!(err2, LimitedError::LimitExceeded(_)));
        let mut rest2 = Vec::new();
        r2.read_to_end(&mut rest2).unwrap();
        assert_eq!(rest2, b"456789");
    }
}
