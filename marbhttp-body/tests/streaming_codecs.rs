//! Integration tests for streaming writers, NDJSON/RFC 7464 JSON-seq, compression/decompression
//! codecs with bomb guards, SpillBuf/BodyReader direct Content-Length reads, ReadBody/BodyStreamReader,
//! and multipart security/boundary/disposition fixes.

use marbhttp_body::codec::{adler32_update, crc32_update, BoundedDecoder, CodecError, DecompressionGuard, DecompressionGuardConfig, IdentityCodec, StreamCodec};
use marbhttp_body::multipart::{extract_multipart_boundary, ContentDisposition, MultipartConfig, MultipartDecoder, MultipartError, MultipartStep};
use marbhttp_body::ndjson::{NdjsonConfig, NdjsonDecoder, NdjsonEncoder, NdjsonError, NdjsonFormat, NdjsonStep};
use marbhttp_body::SliceSink;

#[test]
fn crc32_and_adler32_reference_vectors() {
    // RFC 1952 / ISO 3309 standard check value for "123456789"
    assert_eq!(crc32_update(0, b"123456789"), 0xCBF4_3926);
    let c1 = crc32_update(0, b"1234");
    assert_eq!(crc32_update(c1, b"56789"), 0xCBF4_3926);
    // RFC 1950 standard check value for "Wikipedia"
    assert_eq!(adler32_update(1, b"Wikipedia"), 0x11E6_0398);
    let a1 = adler32_update(1, b"Wiki");
    assert_eq!(adler32_update(a1, b"pedia"), 0x11E6_0398);
}

#[test]
fn identity_codec_and_decompression_guard_no_std() {
    let mut codec = BoundedDecoder::new(IdentityCodec::new(), DecompressionGuardConfig::new().with_max_output_bytes(10));
    let mut out = [0u8; 4];
    let p1 = codec.process(b"hello world", &mut out, false).unwrap();
    assert_eq!((p1.consumed, p1.produced, p1.finished, &out[..p1.produced]), (4, 4, false, b"hell".as_slice()));
    let p2 = codec.process(b"o world", &mut out, false).unwrap();
    assert_eq!((p2.consumed, p2.produced, p2.finished, &out[..p2.produced]), (4, 4, false, b"o wo".as_slice()));
    assert_eq!(codec.process(b"rld", &mut out, true), Err(CodecError::DecompressedTooLarge));

    // Ratio guard allows small payloads below grace threshold, rejects above.
    let mut guard = DecompressionGuard::new(DecompressionGuardConfig::new().with_max_output_bytes(100_000).with_max_expansion_ratio(10).with_ratio_grace_bytes(64));
    assert!(guard.record(1, 64).is_ok());
    assert!(guard.record(0, 10).is_ok());
    assert_eq!(guard.record(0, 1), Err(CodecError::ExpansionRatioExceeded));
    guard.reset();
    assert!(guard.record(10, 100).is_ok());
}

#[test]
fn ndjson_and_json_seq_no_std_streaming() {
    // NDJSON: BOM, CRLF, blank lines, trailing record without LF
    let wire = b"\xEF\xBB\xBF{\"a\":1}\r\n\n{\"b\":2}\n{\"c\":3}";
    let mut dec = NdjsonDecoder::new(NdjsonConfig::new().with_allow_trailing_without_lf(true));
    let mut pos = 0;
    let mut recs: [&[u8]; 3] = [b""; 3];
    let mut idx = 0;
    while pos < wire.len() {
        match dec.step(&wire[pos..]).unwrap() {
            NdjsonStep::Record { data, consumed } => {
                recs[idx] = data;
                idx += 1;
                pos += consumed;
            }
            NdjsonStep::Incomplete { consumed } => {
                pos += consumed;
                break;
            }
        }
    }
    if let Some(last) = dec.finish_eof(&wire[pos..]).unwrap() {
        recs[idx] = last;
        idx += 1;
    }
    assert_eq!(idx, 3);
    assert_eq!(recs, [b"{\"a\":1}".as_slice(), b"{\"b\":2}".as_slice(), b"{\"c\":3}".as_slice()]);

    // RFC 7464 JSON Text Sequences
    let mut buf = [0u8; 64];
    let mut sink = SliceSink::new(&mut buf);
    let mut enc = NdjsonEncoder::new(NdjsonFormat::JsonSeq);
    enc.write_record(b"{\"k\":1}", &mut sink).unwrap();
    enc.write_record(b"{\"k\":2}", &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"\x1E{\"k\":1}\n\x1E{\"k\":2}\n");
    assert_eq!(enc.write_record(b"bad\nline", &mut sink), Err(NdjsonError::InvalidRecord));
    assert_eq!(enc.write_record(b"bad\x1Ers", &mut sink), Err(NdjsonError::InvalidRecord));

    let mut sdec = NdjsonDecoder::new(NdjsonConfig::json_seq());
    let s1 = sdec.step(sink.as_slice()).unwrap();
    assert_eq!(s1, NdjsonStep::Record { data: b"{\"k\":1}", consumed: 9 });
    let s2 = sdec.step(&sink.as_slice()[9..]).unwrap();
    assert_eq!(s2, NdjsonStep::Record { data: b"{\"k\":2}", consumed: 9 });
    assert_eq!(sdec.finish_eof(b""), Ok(None));

    // JSON-seq error cases: missing RS, embedded RS, truncated record
    let mut bad1 = NdjsonDecoder::new(NdjsonConfig::json_seq());
    assert_eq!(bad1.step(b"{\"no_rs\":1}\n"), Err(NdjsonError::MissingRecordSeparator));
    let mut bad2 = NdjsonDecoder::new(NdjsonConfig::json_seq());
    assert_eq!(bad2.step(b"\x1E{\"a\":\x1E1}\n"), Err(NdjsonError::InvalidRecord));
    let mut bad3 = NdjsonDecoder::new(NdjsonConfig::json_seq());
    assert_eq!(bad3.finish_eof(b"\x1E{\"trunc\":1}"), Err(NdjsonError::TruncatedRecord));
}

#[test]
fn multipart_duplicate_content_disposition_and_lossless_header_into() {
    // Duplicate Content-Disposition within a single part must be rejected.
    let wire = b"--b\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Disposition: form-data; name=\"admin\"\r\n\r\nhi\r\n--b--\r\n";
    let mut dec = MultipartDecoder::new(b"b", MultipartConfig::new()).unwrap();
    let mut pos = 0;
    let mut got_err = None;
    while pos < wire.len() {
        match dec.step(&wire[pos..]) {
            Ok(
                MultipartStep::PartStart { consumed }
                | MultipartStep::Header { consumed, .. }
                | MultipartStep::HeadersEnd { consumed }
                | MultipartStep::Body { consumed, .. }
                | MultipartStep::PartEnd { consumed }
                | MultipartStep::Done { consumed },
            ) => pos += consumed,
            Ok(MultipartStep::Incomplete { .. }) => break,
            Err(e) => {
                got_err = Some(e);
                break;
            }
        }
    }
    assert_eq!(got_err, Some(MultipartError::InvalidContentDisposition));

    // Unified boundary escape rejection
    let ct = b"multipart/form-data; boundary=\"ab\\-cd\"";
    assert_eq!(extract_multipart_boundary(ct, 70), Err(MultipartError::InvalidBoundary));
    assert_eq!(MultipartDecoder::from_content_type(ct, MultipartConfig::new()).unwrap_err(), MultipartError::InvalidBoundary);

    // Lossless ContentDisposition::from_header_into preserving filename*
    let parsed = marbhttp_header_secure::content_disposition::parse_content_disposition(b"form-data; name=\"file\"; filename=\"fallback.txt\"; filename*=UTF-8'en'hello%20%E2%9C%93.txt").unwrap();
    let mut small = [0u8; 4];
    assert_eq!(ContentDisposition::from_header_into(parsed, &mut small), Err(MultipartError::SinkOverflow));
    let mut ext_buf = [0u8; 64];
    let cd = ContentDisposition::from_header_into(parsed, &mut ext_buf).unwrap();
    assert_eq!(cd.name, Some(b"file".as_slice()));
    assert_eq!(cd.filename, Some(b"fallback.txt".as_slice()));
    assert_eq!(cd.filename_ext, Some(b"UTF-8'en'hello%20%E2%9C%93.txt".as_slice()));
    let mut fn_buf = [0u8; 64];
    assert_eq!(cd.resolved_filename(&mut fn_buf), Ok(Some("hello \u{2713}.txt")));
}

#[test]
fn multipart_cached_kmp_fallback_across_parts_and_reset() {
    // Adversarial body full of near-miss boundary prefixes to trigger KMP fallback multiple times.
    let bnd = b"aaaaaab";
    let mut dec = MultipartDecoder::new(bnd, MultipartConfig::new()).unwrap();
    let mut wire = [0u8; 1024];
    let mut w = 0;
    let push = |dst: &mut [u8], pos: &mut usize, src: &[u8]| {
        dst[*pos..*pos + src.len()].copy_from_slice(src);
        *pos += src.len();
    };
    push(&mut wire, &mut w, b"--aaaaaab\r\nContent-Disposition: form-data; name=\"p1\"\r\n\r\n");
    for _ in 0..40 {
        push(&mut wire, &mut w, b"\r\n--aaaaaac");
    }
    push(&mut wire, &mut w, b"\r\n--aaaaaab\r\nContent-Disposition: form-data; name=\"p2\"\r\n\r\n");
    for _ in 0..40 {
        push(&mut wire, &mut w, b"\r\n--aaaaaac");
    }
    push(&mut wire, &mut w, b"\r\n--aaaaaab--\r\n");

    for _round in 0..2 {
        let mut pos = 0;
        let mut body_bytes = 0usize;
        while pos < w {
            match dec.step(&wire[pos..w]).unwrap() {
                MultipartStep::Body { data, consumed } => {
                    body_bytes += data.len();
                    pos += consumed;
                }
                MultipartStep::Done { .. } => {
                    break;
                }
                MultipartStep::PartStart { consumed } | MultipartStep::Header { consumed, .. } | MultipartStep::HeadersEnd { consumed } | MultipartStep::PartEnd { consumed } | MultipartStep::Incomplete { consumed } => {
                    pos += consumed
                }
            }
        }
        assert!(dec.is_done());
        assert_eq!(body_bytes, 80 * 11);
        dec.reset();
    }
}

#[cfg(feature = "alloc")]
mod alloc_tests {
    extern crate alloc;
    use alloc::vec::Vec;

    use marbhttp_body::body::{Body, BodyFrame, Full};
    use marbhttp_body::codec::{BoundedDecoder, CodecBody, CodecError, DecompressionGuardConfig, DeflateDecoder, GzipDecoder, StreamCodec, ZlibDecoder};
    use marbhttp_body::multipart::{collect_multipart_bounded, MultipartConfig, MultipartConstraints, MultipartDecoder, MultipartError};

    // Independent Python zlib/gzip reference vectors
    const Z1: &[u8] =
        &[120, 218, 243, 72, 205, 201, 201, 215, 81, 200, 77, 44, 74, 202, 40, 41, 41, 80, 40, 46, 41, 74, 77, 204, 205, 204, 75, 87, 72, 206, 79, 73, 77, 86, 84, 240, 24, 85, 48, 170, 128, 190, 10, 0, 47, 90, 238, 93];
    const G1: &[u8] = &[
        31, 139, 8, 0, 118, 200, 47, 107, 2, 255, 243, 72, 205, 201, 201, 215, 81, 200, 77, 44, 74, 202, 40, 41, 41, 80, 40, 46, 41, 74, 77, 204, 205, 204, 75, 87, 72, 206, 79, 73, 77, 86, 84, 240, 24, 85, 48, 170, 128,
        190, 10, 0, 134, 165, 12, 232, 148, 2, 0, 0,
    ];
    const RAW2: &[u8] = &[11, 201, 72, 85, 40, 44, 205, 76, 206, 86, 72, 42, 202, 47, 207, 83, 72, 203, 175, 80, 200, 42, 205, 45, 40, 86, 200, 47, 75, 45, 82, 40, 1, 74, 231, 36, 86, 85, 42, 164, 228, 167, 235, 1, 0];
    const DYN_RAW: &[u8] = &[
        237, 205, 75, 14, 194, 32, 24, 4, 224, 189, 167, 248, 157, 53, 38, 214, 183, 156, 195, 157, 49, 6, 133, 210, 106, 203, 143, 64, 125, 180, 241, 238, 114, 10, 87, 221, 205, 100, 50, 249, 6, 212, 26, 178, 16, 112,
        170, 53, 144, 80, 141, 175, 20, 4, 146, 178, 17, 242, 136, 82, 197, 148, 107, 111, 2, 207, 180, 241, 57, 58, 62, 199, 164, 113, 18, 104, 163, 205, 143, 67, 101, 232, 209, 213, 215, 59, 93, 2, 191, 28, 149, 252,
        166, 91, 215, 250, 72, 252, 52, 129, 82, 158, 27, 213, 127, 72, 179, 165, 121, 177, 88, 174, 214, 155, 237, 110, 63, 197, 119, 50, 140, 246, 104, 255, 201, 254, 1,
    ];
    const BOMB: &[u8] = &[
        31, 139, 8, 0, 118, 200, 47, 107, 2, 255, 237, 193, 1, 1, 0, 0, 0, 128, 144, 254, 175, 238, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 106, 235, 142, 151, 215, 0, 0, 1, 0,
    ];

    fn decode_chunked<C: StreamCodec>(codec: &mut C, input: &[u8], in_step: usize, out_step: usize) -> Result<Vec<u8>, CodecError> {
        let mut out = Vec::new();
        let mut tmp = alloc::vec![0u8; out_step];
        let mut pos = 0;
        loop {
            let end = (pos + in_step).min(input.len());
            let is_eof = end == input.len();
            let p = codec.process(&input[pos..end], &mut tmp, is_eof)?;
            pos += p.consumed;
            out.extend_from_slice(&tmp[..p.produced]);
            if p.finished {
                return Ok(out);
            }
            if p.consumed == 0 && p.produced == 0 && is_eof {
                return Err(CodecError::UnexpectedEof);
            }
        }
    }

    #[test]
    fn deflate_zlib_gzip_stored_fixed_dynamic_and_byte_streaming() {
        // Stored deflate block: BFINAL=1, BTYPE=00, LEN=5, NLEN=!5, "hello"
        let stored = [0x01u8, 0x05, 0x00, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o'];
        let mut d = DeflateDecoder::new();
        assert_eq!(decode_chunked(&mut d, &stored, 1, 1).unwrap(), b"hello");

        // Fixed Huffman (RAW2)
        d.reset();
        assert_eq!(decode_chunked(&mut d, RAW2, 1, 3).unwrap(), b"The quick brown fox jumps over the lazy dog.");

        // Dynamic Huffman (DYN_RAW)
        d.reset();
        let expected_dyn = b"{\"id\":1,\"name\":\"alpha\",\"tags\":[\"fast\",\"zero-dep\",\"no_std\"],\"msg\":\"The quick brown fox jumps over the lazy dog 0123456789!\"}\n".repeat(6);
        assert_eq!(decode_chunked(&mut d, DYN_RAW, 1, 7).unwrap(), expected_dyn);

        // Zlib (Z1) + backreferences
        let expected_1 = b"Hello, marbhttp streaming codec! ".repeat(20);
        let mut z = ZlibDecoder::new();
        assert_eq!(decode_chunked(&mut z, Z1, 2, 11).unwrap(), expected_1);

        // Gzip (G1)
        let mut g = GzipDecoder::new();
        assert_eq!(decode_chunked(&mut g, G1, 3, 13).unwrap(), expected_1);

        // Gzip with FEXTRA | FNAME | FCOMMENT | FHCRC
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x1E, 0, 0, 0, 0, 0, 255]); // FHCRC|FEXTRA|FNAME|FCOMMENT
        hdr.extend_from_slice(&[3, 0, b'x', b'y', b'z']); // FEXTRA
        hdr.extend_from_slice(b"test.txt\0"); // FNAME
        hdr.extend_from_slice(b"a comment\0"); // FCOMMENT
        let hcrc = (marbhttp_body::codec::crc32_update(0, &hdr) & 0xFFFF) as u16;
        hdr.extend_from_slice(&hcrc.to_le_bytes());
        let msg = b"The quick brown fox jumps over the lazy dog.";
        hdr.extend_from_slice(RAW2);
        hdr.extend_from_slice(&marbhttp_body::codec::crc32_update(0, msg).to_le_bytes());
        hdr.extend_from_slice(&(msg.len() as u32).to_le_bytes());
        g.reset();
        assert_eq!(decode_chunked(&mut g, &hdr, 1, 5).unwrap(), msg);

        // Error paths: corrupt block type 3, bad zlib checksum, bad gzip CRC/ISIZE
        d.reset();
        assert_eq!(decode_chunked(&mut d, &[0x07], 1, 16), Err(CodecError::InvalidData));
        let mut bad_z = Z1.to_vec();
        let last = bad_z.len() - 1;
        bad_z[last] ^= 0xFF;
        z.reset();
        assert_eq!(decode_chunked(&mut z, &bad_z, 64, 1024), Err(CodecError::ChecksumMismatch));
        let mut bad_g = G1.to_vec();
        let glast = bad_g.len() - 1;
        bad_g[glast] ^= 0x01;
        g.reset();
        assert_eq!(decode_chunked(&mut g, &bad_g, 64, 1024), Err(CodecError::LengthMismatch));
    }

    #[test]
    fn gzip_zip_bomb_blocked_by_bounded_decoder_and_codec_body() {
        // Ratio guard blocks 680x zip bomb
        let mut bounded = BoundedDecoder::new(GzipDecoder::new(), DecompressionGuardConfig::new().with_max_output_bytes(1024 * 1024).with_max_expansion_ratio(100).with_ratio_grace_bytes(4096));
        assert_eq!(decode_chunked(&mut bounded, BOMB, 32, 4096), Err(CodecError::ExpansionRatioExceeded));

        // Output limit guard blocks zip bomb
        let mut bounded2 = BoundedDecoder::new(GzipDecoder::new(), DecompressionGuardConfig::new().with_max_output_bytes(1024).with_max_expansion_ratio(0));
        assert_eq!(decode_chunked(&mut bounded2, BOMB, 32, 4096), Err(CodecError::DecompressedTooLarge));

        // CodecBody end-to-end decompression
        let mut body = CodecBody::<_, _, 64>::new(Full::new(G1), BoundedDecoder::new(GzipDecoder::new(), DecompressionGuardConfig::new()));
        let mut out = Vec::new();
        while let Some(frame) = body.next_frame().unwrap() {
            if let BodyFrame::Data(chunk) = frame {
                out.extend_from_slice(&chunk);
            }
        }
        assert!(body.is_end_stream());
        assert_eq!(out, b"Hello, marbhttp streaming codec! ".repeat(20));
    }

    #[test]
    fn multipart_constraints_o1_long_escaped_name_and_presized_and_dup_cd() {
        let mut c = MultipartConstraints::with_capacity(8, 512).with_allowlist_only(true);
        let long_name = [b"a".repeat(260).as_slice(), b"\"\\tail"].concat();
        let escaped_name = [b"a".repeat(260).as_slice(), b"\\\"\\\\tail"].concat();
        c.add_field(&long_name, Some(4));

        let wire_ok = [b"--b\r\nContent-Disposition: form-data; name=\"".as_slice(), &escaped_name, b"\"\r\n\r\n1234\r\n--b--\r\n"].concat();
        let mut dec = MultipartDecoder::new(b"b", MultipartConfig::new()).unwrap();
        let mut pos = 0;
        while pos < wire_ok.len() {
            let step = dec.step_with_constraints(&wire_ok[pos..], &c).unwrap();
            match step {
                marbhttp_body::multipart::MultipartStep::Done { .. } => break,
                marbhttp_body::multipart::MultipartStep::PartStart { consumed }
                | marbhttp_body::multipart::MultipartStep::Header { consumed, .. }
                | marbhttp_body::multipart::MultipartStep::HeadersEnd { consumed }
                | marbhttp_body::multipart::MultipartStep::Body { consumed, .. }
                | marbhttp_body::multipart::MultipartStep::PartEnd { consumed }
                | marbhttp_body::multipart::MultipartStep::Incomplete { consumed } => pos += consumed,
            }
        }
        assert!(dec.is_done());

        let wire_too_big = [b"--b\r\nContent-Disposition: form-data; name=\"".as_slice(), &escaped_name, b"\"\r\n\r\n12345\r\n--b--\r\n"].concat();
        dec.reset();
        let mut pos = 0;
        let mut err = None;
        while pos < wire_too_big.len() {
            match dec.step_with_constraints(&wire_too_big[pos..], &c) {
                Ok(
                    marbhttp_body::multipart::MultipartStep::PartStart { consumed }
                    | marbhttp_body::multipart::MultipartStep::Header { consumed, .. }
                    | marbhttp_body::multipart::MultipartStep::HeadersEnd { consumed }
                    | marbhttp_body::multipart::MultipartStep::Body { consumed, .. }
                    | marbhttp_body::multipart::MultipartStep::PartEnd { consumed }
                    | marbhttp_body::multipart::MultipartStep::Done { consumed },
                ) => pos += consumed,
                Ok(marbhttp_body::multipart::MultipartStep::Incomplete { .. }) => break,
                Err(e) => {
                    err = Some(e);
                    break;
                }
            }
        }
        assert_eq!(err, Some(MultipartError::PartBodyTooLarge));

        // collect_multipart_bounded also rejects duplicate Content-Disposition
        let dup = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nx\r\n--b--\r\n";
        let mut dup_dec = MultipartDecoder::new(b"b", MultipartConfig::new()).unwrap();
        assert_eq!(collect_multipart_bounded(&mut dup_dec, dup, 1024), Err(MultipartError::InvalidContentDisposition));
    }
}

#[cfg(feature = "std")]
mod std_tests {
    use std::io::{Cursor, ErrorKind, Read};

    use marbhttp_body::body::{Body, BodyFrame, Empty, Full};
    use marbhttp_body::codec::{BoundedDecoder, CodecReader, DecompressionGuardConfig, GzipDecoder};
    use marbhttp_body::form::{FormConfig, FormDecoder, FormEncoder, FormReader};
    use marbhttp_body::ndjson::{NdjsonConfig, NdjsonDecoder, NdjsonEncoder, NdjsonFormat, NdjsonReader};
    use marbhttp_body::sse::{SseConfig, SseEncoder, SseEvent, SseEventDecoder, SseReader};
    use marbhttp_body::{BodyConfig, BodyDecoder, BodyReader, BodyStreamReader, Framing, ReadBody};

    #[test]
    fn body_reader_large_cl_direct_read_to_end_and_pipelined_preservation() {
        // Test 128 B, 64 KiB, and 256 KiB Content-Length bodies with pipelined trailing data
        for size in [128usize, 65_536, 262_144] {
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let mut wire = payload.clone();
            wire.extend_from_slice(b"NEXT_REQUEST");
            let dec = BodyDecoder::new(Framing::ContentLength(size as u64), BodyConfig::new()).unwrap();
            let mut reader: BodyReader<_> = BodyReader::new(Cursor::new(wire), dec);
            let mut out = Vec::new();
            let n = reader.read_to_end(&mut out).unwrap();
            assert_eq!(n, size);
            assert_eq!(out, payload);
            assert!(reader.buffered().is_empty());
            let (mut inner, _) = reader.into_inner();
            let mut tail = Vec::new();
            inner.read_to_end(&mut tail).unwrap();
            assert_eq!(tail, b"NEXT_REQUEST");
        }

        // Premature EOF on large Content-Length body must return InvalidData
        let dec = BodyDecoder::new(Framing::ContentLength(100_000), BodyConfig::new()).unwrap();
        let mut reader: BodyReader<_> = BodyReader::new(Cursor::new(vec![b'x'; 70_000]), dec);
        let mut out = Vec::new();
        assert_eq!(reader.read_to_end(&mut out).unwrap_err().kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn read_body_size_adapting_and_body_stream_reader_read_to_end() {
        // Small 512 B ReadBody should not over-allocate 8 KiB per chunk
        let small = vec![b's'; 512];
        let mut rb = ReadBody::<_, 8192>::new(Cursor::new(small.clone()));
        let frame = rb.next_frame().unwrap().unwrap();
        let BodyFrame::Data(chunk) = frame else { panic!("expected data frame") };
        assert_eq!(chunk, small);
        assert!(chunk.capacity() <= 1024, "expected small capacity, got {}", chunk.capacity());
        assert!(rb.next_frame().unwrap().is_none());

        // Large 128 KiB ReadBody through BodyStreamReader::read_to_end
        let big: Vec<u8> = (0..131_072).map(|i| (i % 199) as u8).collect();
        let rb_big = ReadBody::<_, 8192>::new(Cursor::new(big.clone()));
        let mut sr = BodyStreamReader::new(rb_big);
        let mut got = Vec::new();
        assert_eq!(sr.read_to_end(&mut got).unwrap(), big.len());
        assert_eq!(got, big);

        // Full and Empty through BodyStreamReader::read_to_end
        let mut sr_full = BodyStreamReader::new(Full::new(b"hello world".as_slice()));
        let mut g2 = Vec::new();
        assert_eq!(sr_full.read_to_end(&mut g2).unwrap(), 11);
        assert_eq!(g2, b"hello world");

        let mut sr_empty = BodyStreamReader::new(Empty::<&[u8]>::new());
        let mut g3 = Vec::new();
        assert_eq!(sr_empty.read_to_end(&mut g3).unwrap(), 0);
        assert!(g3.is_empty());
    }

    #[test]
    fn form_writer_and_sse_writer_streaming_roundtrips() {
        // FormWriter -> FormReader roundtrip
        let mut fw = FormEncoder::new().into_writer(Vec::new());
        fw.field(b"user", b"alice smith").unwrap();
        fw.field(b"role", b"a&b=c").unwrap();
        let wire = fw.into_inner();
        assert_eq!(wire, b"user=alice+smith&role=a%26b%3Dc");
        let mut fr: FormReader<_> = FormReader::new(Cursor::new(wire), FormDecoder::new(FormConfig::new()));
        let mut pairs = Vec::new();
        while let Some((k, v)) = fr.next_field().unwrap() {
            pairs.push((k, v));
        }
        assert_eq!(pairs, vec![(b"user".to_vec(), b"alice smith".to_vec()), (b"role".to_vec(), b"a&b=c".to_vec())]);

        // SseWriter -> SseReader roundtrip
        let mut sw = SseEncoder::new().into_writer(Vec::new());
        sw.keep_alive().unwrap();
        sw.comment(b"hello").unwrap();
        sw.event(b"update").unwrap();
        sw.id(b"42").unwrap();
        sw.retry(1500).unwrap();
        sw.data(b"line1\nline2").unwrap();
        sw.end_event().unwrap();
        sw.encode_event(&SseEvent { event: Some(b"ping"), data: b"ok", id: None, retry: None, comment: None }).unwrap();
        let sse_wire = sw.into_inner();
        let mut sr: SseReader<_> = SseReader::new(Cursor::new(sse_wire), SseEventDecoder::new(SseConfig::new()));
        let mut events = Vec::new();
        while let Some(ev) = sr.next_event().unwrap() {
            events.push(ev);
        }
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event, b"update");
        assert_eq!(events[0].data, b"line1\nline2");
        assert_eq!(events[0].last_event_id, b"42");
        assert_eq!(events[0].retry, Some(1500));
        assert_eq!(events[1].event, b"ping");
        assert_eq!(events[1].data, b"ok");
    }

    #[test]
    fn ndjson_reader_writer_and_codec_reader_roundtrips() {
        for fmt in [NdjsonFormat::Ndjson, NdjsonFormat::JsonSeq] {
            let mut w = NdjsonEncoder::new(fmt).into_writer(Vec::new());
            w.write_record(b"{\"n\":1}").unwrap();
            w.write_record(b"{\"n\":2}").unwrap();
            let wire = w.into_inner();
            let cfg = if fmt == NdjsonFormat::Ndjson { NdjsonConfig::new() } else { NdjsonConfig::json_seq() };
            let mut r: NdjsonReader<_> = NdjsonReader::new(Cursor::new(wire), NdjsonDecoder::new(cfg));
            let mut out = Vec::new();
            while let Some(rec) = r.next_record().unwrap() {
                out.push(rec);
            }
            assert_eq!(out, vec![b"{\"n\":1}".to_vec(), b"{\"n\":2}".to_vec()]);
        }

        // CodecReader gzip decompression + bomb rejection
        const G1: &[u8] = &[
            31, 139, 8, 0, 118, 200, 47, 107, 2, 255, 243, 72, 205, 201, 201, 215, 81, 200, 77, 44, 74, 202, 40, 41, 41, 80, 40, 46, 41, 74, 77, 204, 205, 204, 75, 87, 72, 206, 79, 73, 77, 86, 84, 240, 24, 85, 48, 170,
            128, 190, 10, 0, 134, 165, 12, 232, 148, 2, 0, 0,
        ];
        const BOMB: &[u8] = &[
            31, 139, 8, 0, 118, 200, 47, 107, 2, 255, 237, 193, 1, 1, 0, 0, 0, 128, 144, 254, 175, 238, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 106, 235, 142, 151, 215, 0, 0, 1, 0,
        ];
        let mut cr: CodecReader<_, _> = CodecReader::new(Cursor::new(G1), BoundedDecoder::new(GzipDecoder::new(), DecompressionGuardConfig::new()));
        let mut out = Vec::new();
        cr.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"Hello, marbhttp streaming codec! ".repeat(20));

        let mut bomb_r: CodecReader<_, _> = CodecReader::new(Cursor::new(BOMB), BoundedDecoder::new(GzipDecoder::new(), DecompressionGuardConfig::new().with_max_expansion_ratio(50).with_ratio_grace_bytes(4096)));
        let mut bomb_out = Vec::new();
        let bomb_err = bomb_r.read_to_end(&mut bomb_out).unwrap_err();
        assert_eq!(bomb_err.kind(), ErrorKind::InvalidData);
        assert_eq!(bomb_err.get_ref().and_then(|e| e.downcast_ref::<marbhttp_body::codec::CodecError>()), Some(&marbhttp_body::codec::CodecError::ExpansionRatioExceeded));
    }

    #[test]
    fn codec_reader_stalled_input_cap_and_multimember_gzip_read_to_end() {
        use marbhttp_body::codec::{CodecError, CodecProgress, StreamCodec};

        struct StallingCodec;
        impl StreamCodec for StallingCodec {
            fn process(&mut self, _input: &[u8], _output: &mut [u8], _is_eof: bool) -> Result<CodecProgress, CodecError> {
                Ok(CodecProgress { consumed: 0, produced: 0, finished: false })
            }
            fn is_finished(&self) -> bool {
                false
            }
            fn reset(&mut self) {}
        }

        // Stalling codec must hit the bounded input buffer cap cleanly instead of growing unboundedly.
        let big = vec![0xAAu8; 256 * 1024];
        let mut stalled: CodecReader<_, _, 1024> = CodecReader::new(Cursor::new(big), StallingCodec);
        let mut out = Vec::new();
        let err = stalled.read_to_end(&mut out).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert_eq!(err.get_ref().and_then(|e| e.downcast_ref::<CodecError>()), Some(&CodecError::InvalidData));

        // Multi-member gzip via CodecReader::read_to_end
        const G1: &[u8] = &[
            31, 139, 8, 0, 118, 200, 47, 107, 2, 255, 243, 72, 205, 201, 201, 215, 81, 200, 77, 44, 74, 202, 40, 41, 41, 80, 40, 46, 41, 74, 77, 204, 205, 204, 75, 87, 72, 206, 79, 73, 77, 86, 84, 240, 24, 85, 48, 170,
            128, 190, 10, 0, 134, 165, 12, 232, 148, 2, 0, 0,
        ];
        let mut multi = Vec::with_capacity(G1.len() * 2);
        multi.extend_from_slice(G1);
        multi.extend_from_slice(G1);
        let mut cr: CodecReader<_, _, 64> = CodecReader::new(Cursor::new(multi), BoundedDecoder::new(GzipDecoder::new(), DecompressionGuardConfig::new()));
        let mut dec_out = Vec::new();
        let n = cr.read_to_end(&mut dec_out).unwrap();
        let expected = b"Hello, marbhttp streaming codec! ".repeat(40);
        assert_eq!(n, expected.len());
        assert_eq!(dec_out, expected);
    }
}

#[test]
fn wave44b_decompression_guard_latching_and_all_ndjson_error_variants() {
    // 1. DecompressionGuard error latching (ratio & max output)
    let mut g_ratio = DecompressionGuard::new(DecompressionGuardConfig::new().with_max_output_bytes(100_000).with_max_expansion_ratio(10).with_ratio_grace_bytes(64));
    assert!(g_ratio.record(1, 74).is_ok());
    assert_eq!(g_ratio.record(0, 1), Err(CodecError::ExpansionRatioExceeded));
    assert_eq!(g_ratio.latched_error(), Some(CodecError::ExpansionRatioExceeded));
    // Subsequent valid-looking call must still return the latched error!
    assert_eq!(g_ratio.record(1000, 1), Err(CodecError::ExpansionRatioExceeded));
    g_ratio.reset();
    assert_eq!(g_ratio.latched_error(), None);
    assert!(g_ratio.record(10, 50).is_ok());

    // BoundedDecoder latching: once DecompressedTooLarge latches, retry immediately returns latched error.
    let mut bd = BoundedDecoder::new(IdentityCodec::new(), DecompressionGuardConfig::new().with_max_output_bytes(4));
    let mut out = [0u8; 8];
    assert_eq!(bd.process(b"12345", &mut out, false), Err(CodecError::DecompressedTooLarge));
    assert_eq!(bd.process(b"a", &mut out, false), Err(CodecError::DecompressedTooLarge));
    bd.reset();
    assert_eq!(bd.process(b"ok", &mut out, true).unwrap().produced, 2);
    // AlreadyFinished on IdentityCodec
    assert_eq!(bd.process(b"x", &mut out, true), Err(CodecError::AlreadyFinished));

    // 2. All NDJSON error variants (including previously untested RecordTooLarge, TooManyRecords, StreamTooLarge, InvalidUtf8, SinkOverflow)
    let mut dec_rec = NdjsonDecoder::new(NdjsonConfig::new().with_max_record_bytes(4));
    assert_eq!(dec_rec.step(b"12345\n"), Err(NdjsonError::RecordTooLarge));
    // Latched error on retry
    assert_eq!(dec_rec.step(b"ok\n"), Err(NdjsonError::RecordTooLarge));

    let mut dec_cnt = NdjsonDecoder::new(NdjsonConfig::new().with_max_records(1));
    assert!(matches!(dec_cnt.step(b"a\nb\n"), Ok(NdjsonStep::Record { data: b"a", consumed: 2 })));
    assert_eq!(dec_cnt.step(b"b\n"), Err(NdjsonError::TooManyRecords));

    let mut dec_stream = NdjsonDecoder::new(NdjsonConfig::new().with_max_stream_bytes(5));
    assert!(matches!(dec_stream.step(b"ab\n"), Ok(NdjsonStep::Record { data: b"ab", consumed: 3 })));
    assert_eq!(dec_stream.step(b"cd\n"), Err(NdjsonError::StreamTooLarge));

    let mut dec_utf8 = NdjsonDecoder::new(NdjsonConfig::new().with_require_utf8(true));
    assert_eq!(dec_utf8.step(b"ok\xFF\n"), Err(NdjsonError::InvalidUtf8));
    // Multi-byte valid UTF-8 passes single-pass SWAR scanner
    let mut dec_utf8_ok = NdjsonDecoder::new(NdjsonConfig::new().with_require_utf8(true));
    let utf8_line = "{\"s\":\"héllo 🚀\"}\n".as_bytes();
    assert_eq!(dec_utf8_ok.step(utf8_line), Ok(NdjsonStep::Record { data: &utf8_line[..utf8_line.len() - 1], consumed: utf8_line.len() }));

    // SinkOverflow on NdjsonEncoder
    let mut tiny = [0u8; 2];
    let mut enc = NdjsonEncoder::ndjson();
    assert_eq!(enc.write_record(b"abc", &mut SliceSink::new(&mut tiny)), Err(NdjsonError::SinkOverflow));
}

#[cfg(feature = "alloc")]
#[test]
fn wave44b_gzip_header_dos_multimember_codec_body_trailers_and_multipart_256_rules() {
    extern crate alloc;
    use alloc::vec::Vec;
    use marbhttp_body::body::{Body, BodyFrame, Full, IterBody, WithTrailers};
    use marbhttp_body::codec::{BoundedDecoder, CodecBody, CodecError, DecompressionGuardConfig, DeflateDecoder, GzipDecoder, StreamCodec, ZlibDecoder};
    use marbhttp_body::multipart::{FieldRule, MultipartConfig, MultipartDecoder, MultipartError, MultipartFieldRules, MultipartStep};

    const G1: &[u8] = &[
        31, 139, 8, 0, 118, 200, 47, 107, 2, 255, 243, 72, 205, 201, 201, 215, 81, 200, 77, 44, 74, 202, 40, 41, 41, 80, 40, 46, 41, 74, 77, 204, 205, 204, 75, 87, 72, 206, 79, 73, 77, 86, 84, 240, 24, 85, 48, 170, 128,
        190, 10, 0, 134, 165, 12, 232, 148, 2, 0, 0,
    ];
    // Minimal empty gzip member (0 output bytes)
    const GZ_EMPTY: &[u8] = &[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0xFF, 0x03, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];

    // 1. Gzip unbounded FNAME / FCOMMENT DoS cap
    let mut fname_dos = alloc::vec![0x1F, 0x8B, 0x08, 0x08, 0, 0, 0, 0, 0, 0xFF];
    fname_dos.extend(core::iter::repeat_n(b'a', 200));
    let mut gz_cap = GzipDecoder::new().with_max_header_bytes(64);
    let mut out = [0u8; 64];
    assert_eq!(gz_cap.process(&fname_dos, &mut out, false), Err(CodecError::InvalidData));

    let mut fcomment_dos = alloc::vec![0x1F, 0x8B, 0x08, 0x10, 0, 0, 0, 0, 0, 0xFF];
    fcomment_dos.extend(core::iter::repeat_n(b'b', 200));
    let mut gz_cap2 = GzipDecoder::new().with_max_header_bytes(64);
    assert_eq!(gz_cap2.process(&fcomment_dos, &mut out, false), Err(CodecError::InvalidData));

    // Empty-member gzip flood cap (no output produced across repeated headers)
    let mut empty_flood = Vec::new();
    for _ in 0..20 {
        empty_flood.extend_from_slice(GZ_EMPTY);
    }
    let mut gz_flood = GzipDecoder::new().with_max_header_bytes(64);
    let mut fpos = 0;
    let mut flood_err = None;
    while fpos < empty_flood.len() {
        match gz_flood.process(&empty_flood[fpos..], &mut out, false) {
            Ok(p) => {
                fpos += p.consumed;
                if p.consumed == 0 {
                    break;
                }
            }
            Err(e) => {
                flood_err = Some(e);
                break;
            }
        }
    }
    assert_eq!(flood_err, Some(CodecError::InvalidData));

    // 2. Multi-member gzip (1-byte input splits, 3-byte output splits) + trailing garbage rejection
    let mut multi = Vec::new();
    multi.extend_from_slice(G1);
    multi.extend_from_slice(G1);
    let mut gz = GzipDecoder::new();
    let mut dec = Vec::new();
    let mut pos = 0;
    let mut small_out = [0u8; 3];
    loop {
        let end = (pos + 1).min(multi.len());
        let is_eof = end == multi.len();
        let p = gz.process(&multi[pos..end], &mut small_out, is_eof).unwrap();
        pos += p.consumed;
        dec.extend_from_slice(&small_out[..p.produced]);
        if p.finished {
            break;
        }
    }
    assert_eq!(dec, b"Hello, marbhttp streaming codec! ".repeat(40));
    // AlreadyFinished after multi-member EOF
    assert_eq!(gz.process(b"x", &mut small_out, true), Err(CodecError::AlreadyFinished));

    // Trailing non-gzip garbage after valid member must fail with InvalidData
    let mut bad_tail = G1.to_vec();
    bad_tail.extend_from_slice(b"junk");
    let mut gz_tail = GzipDecoder::new();
    let mut tpos = 0;
    let mut tail_err = None;
    let mut big_out = [0u8; 1024];
    loop {
        match gz_tail.process(&bad_tail[tpos..], &mut big_out, true) {
            Ok(p) => {
                tpos += p.consumed;
                if p.finished {
                    break;
                }
            }
            Err(e) => {
                tail_err = Some(e);
                break;
            }
        }
    }
    assert_eq!(tail_err, Some(CodecError::InvalidData));

    // 3. Previously untested CodecError variants: UnexpectedEof, UnsupportedMethod, AlreadyFinished
    let mut gz_eof = GzipDecoder::new();
    let _ = gz_eof.process(&G1[..G1.len() - 3], &mut big_out, true).unwrap();
    assert_eq!(gz_eof.process(b"", &mut big_out, true), Err(CodecError::UnexpectedEof));
    let mut gz_meth = GzipDecoder::new();
    assert_eq!(gz_meth.process(&[0x1F, 0x8B, 0x09, 0x00, 0, 0, 0, 0, 0, 0], &mut big_out, true), Err(CodecError::UnsupportedMethod));
    let mut zl_meth = ZlibDecoder::new();
    assert_eq!(zl_meth.process(&[0x79, 0x01], &mut big_out, true), Err(CodecError::UnsupportedMethod));
    let mut def_eof = DeflateDecoder::new();
    let _ = def_eof.process(&[0x01, 0x05, 0x00, 0xFA, 0xFF, b'h'], &mut big_out, true).unwrap();
    assert_eq!(def_eof.process(b"", &mut big_out, true), Err(CodecError::UnexpectedEof));

    // 4. CodecBody trailer preservation after decompression EOF
    let body_with_tr = WithTrailers::new(Full::new(G1), alloc::vec![(b"x-digest".to_vec(), b"ok".to_vec())]);
    let mut cb = CodecBody::<_, _, 128>::new(body_with_tr, BoundedDecoder::new(GzipDecoder::new(), DecompressionGuardConfig::new()));
    let mut body_out = Vec::new();
    let mut got_trailers = None;
    while let Some(frame) = cb.next_frame().unwrap() {
        match frame {
            BodyFrame::Data(chunk) => body_out.extend_from_slice(&chunk),
            BodyFrame::Trailers(tr) => got_trailers = Some(tr),
        }
    }
    assert_eq!(body_out, b"Hello, marbhttp streaming codec! ".repeat(20));
    assert_eq!(got_trailers, Some(alloc::vec![(b"x-digest".to_vec(), b"ok".to_vec())]));
    assert!(cb.is_end_stream());

    // 5. CodecBody 1-byte chunk streaming (must not livelock on partial compressed frames)
    let one_byte_chunks: Vec<&[u8]> = G1.chunks(1).collect();
    let mut cb_1b = CodecBody::<_, _, 64>::new(IterBody::new(one_byte_chunks.into_iter().map(|c| Ok::<_, CodecError>(BodyFrame::<&[u8], ()>::Data(c)))), GzipDecoder::new());
    let mut out_1b = Vec::new();
    while let Some(frame) = cb_1b.next_frame().unwrap() {
        if let BodyFrame::Data(chunk) = frame {
            out_1b.extend_from_slice(&chunk);
        }
    }
    assert_eq!(out_1b, b"Hello, marbhttp streaming codec! ".repeat(20));

    // 6. Multipart 256-rule O(1) MultipartFieldRules via RuleIndex
    let names: Vec<alloc::string::String> = (0..256).map(|i| alloc::format!("field_{i:03}")).collect();
    let rule_vec: Vec<FieldRule<'_>> = names.iter().enumerate().map(|(i, n)| FieldRule::new(n.as_bytes()).with_max_body((i + 1) as u64)).collect();
    let rules = MultipartFieldRules::allowlist(&rule_vec);
    let wire = b"--b\r\nContent-Disposition: form-data; name=\"field_000\"\r\n\r\na\r\n--b\r\nContent-Disposition: form-data; name=\"field_255\"\r\n\r\nhello\r\n--b--\r\n";
    let mut mdec = MultipartDecoder::new(b"b", MultipartConfig::new()).unwrap();
    for _ in 0..2 {
        let mut mpos = 0;
        let mut parts = 0usize;
        while mpos < wire.len() {
            match mdec.step_with_rules(&wire[mpos..], &rules).unwrap() {
                MultipartStep::PartStart { consumed } => {
                    parts += 1;
                    mpos += consumed;
                }
                MultipartStep::Done { .. } => break,
                MultipartStep::Header { consumed, .. } | MultipartStep::HeadersEnd { consumed } | MultipartStep::Body { consumed, .. } | MultipartStep::PartEnd { consumed } | MultipartStep::Incomplete { consumed } => {
                    mpos += consumed
                }
            }
        }
        assert!(mdec.is_done());
        assert_eq!(parts, 2);
        mdec.reset();
    }
    // Unlisted field rejected by 256-rule allowlist
    let wire_bad = b"--b\r\nContent-Disposition: form-data; name=\"field_999\"\r\n\r\nx\r\n--b--\r\n";
    let mut mpos = 0;
    let mut merr = None;
    while mpos < wire_bad.len() {
        match mdec.step_with_rules(&wire_bad[mpos..], &rules) {
            Ok(
                MultipartStep::PartStart { consumed }
                | MultipartStep::Header { consumed, .. }
                | MultipartStep::HeadersEnd { consumed }
                | MultipartStep::Body { consumed, .. }
                | MultipartStep::PartEnd { consumed }
                | MultipartStep::Done { consumed }
                | MultipartStep::Incomplete { consumed },
            ) => mpos += consumed,
            Err(e) => {
                merr = Some(e);
                break;
            }
        }
    }
    assert_eq!(merr, Some(MultipartError::FieldNotAllowed));
}

#[cfg(feature = "alloc")]
#[test]
fn dynamic_huffman_roundtrip_stored_fallback_multiblock_and_reset() {
    use marbhttp_body::codec::{CompressionLevel, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, StreamCodec, ZlibDecoder, ZlibEncoder};

    fn run_codec<C: StreamCodec>(codec: &mut C, input: &[u8], in_step: usize, out_cap: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut scratch = vec![0u8; out_cap];
        let mut off = 0;
        loop {
            let end = (off + in_step).min(input.len());
            let is_eof = end == input.len();
            let p = codec.process(&input[off..end], &mut scratch, is_eof).unwrap();
            off += p.consumed;
            out.extend_from_slice(&scratch[..p.produced]);
            if p.finished {
                break;
            }
            assert!(p.consumed > 0 || p.produced > 0, "codec stalled");
        }
        out
    }

    // 1. Structured JSON (~64 KiB) — exercises Dynamic Huffman emission and high compression ratio
    let mut json = Vec::new();
    for i in 0..800usize {
        json.extend_from_slice(format!("{{\"id\":{i},\"user\":\"alice_{}\",\"active\":true,\"tags\":[\"http\",\"body\",\"codec\"]}}\n", i % 17).as_bytes());
    }
    // 2. Incompressible PRNG (70 KiB) — exercises Stored block fallback across >65535 B boundary
    let mut rand = Vec::with_capacity(70_000);
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..70_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        rand.push((x >> 56) as u8);
    }
    // 3. Multi-block compressible payload (150 KiB) — exercises multiple dynamic blocks
    let mut multi = Vec::with_capacity(150_000);
    for i in 0..150_000usize {
        multi.push(b"abcdefghijklmnopqrstuvwxyz0123456789 \n"[(i * 7 + (i >> 6)) % 38]);
    }

    for level in [CompressionLevel::Fast, CompressionLevel::Default] {
        let mut d_enc = DeflateEncoder::with_level(level);
        let mut d_dec = DeflateDecoder::new();
        let mut z_enc = ZlibEncoder::with_level(level);
        let mut z_dec = ZlibDecoder::new();
        let mut g_enc = GzipEncoder::with_level(level);
        let mut g_dec = GzipDecoder::new();

        for (idx, payload) in [&b""[..], &b"hello"[..], &json[..], &rand[..], &multi[..]].iter().enumerate() {
            let def = run_codec(&mut d_enc, payload, 4096, 2048);
            if idx == 2 {
                // Dynamic Huffman should compress 64 KiB JSON to < 10% of raw size
                assert!(def.len() < payload.len() / 10, "expected <10% ratio, got {} / {}", def.len(), payload.len());
            }
            if idx == 3 {
                // Stored block fallback should keep incompressible expansion tiny (<1%)
                assert!(def.len() < payload.len() + 256, "stored fallback expanded too much: {} vs {}", def.len(), payload.len());
            }
            let dec_step = if idx <= 1 { 1 } else { 1024 };
            assert_eq!(run_codec(&mut d_dec, &def, dec_step, 512), *payload);
            d_enc.reset();
            d_dec.reset();

            let zl = run_codec(&mut z_enc, payload, 3000, 1500);
            assert_eq!(run_codec(&mut z_dec, &zl, dec_step, 512), *payload);
            z_enc.reset();
            z_dec.reset();

            let gz = run_codec(&mut g_enc, payload, 3000, 1500);
            assert_eq!(run_codec(&mut g_dec, &gz, dec_step, 512), *payload);
            g_enc.reset();
            g_dec.reset();
        }
    }

    // 4. Slicing-by-16 CRC32 boundary lengths (0..=64) via GzipEncoder + GzipDecoder
    for len in 0..=64usize {
        let payload: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37).wrapping_add(11)).collect();
        let mut g_enc = GzipEncoder::with_level(CompressionLevel::Default);
        let mut g_dec = GzipDecoder::new();
        let gz = run_codec(&mut g_enc, &payload, 7, 64);
        assert_eq!(run_codec(&mut g_dec, &gz, 5, 32), payload);
    }
}
