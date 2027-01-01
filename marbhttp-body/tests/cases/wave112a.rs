use marbhttp_body::{BodyConfig, BodyDecoder, ChunkedDecoder, Framing, Step};

#[test]
fn body_decoder_batch_slices_chunked_and_cl_no_std() {
    // 4 uniform chunks of 16 bytes + trailer.
    let wire = b"10\r\n0123456789abcdef\r\n10\r\nfedcba9876543210\r\n10\r\n0123456789abcdef\r\n10\r\nfedcba9876543210\r\n0\r\nX-Check: ok\r\n\r\n";
    let mut dec = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
    let mut out = [&[][..]; 2];
    let mut pos = 0usize;
    let mut collected = [0u8; 64];
    let mut cpos = 0usize;
    loop {
        let step = dec.decode_batch_slices(&wire[pos..], &mut out).unwrap();
        for s in &out[..step.slices] {
            collected[cpos..cpos + s.len()].copy_from_slice(s);
            cpos += s.len();
        }
        pos += step.consumed;
        if step.finished {
            assert_eq!(step.trailers, b"X-Check: ok\r\n");
            break;
        }
        assert!(step.consumed > 0 || step.slices > 0);
    }
    assert_eq!(pos, wire.len());
    assert_eq!(cpos, 64);
    assert_eq!(&collected[..16], b"0123456789abcdef");
    assert_eq!(&collected[16..32], b"fedcba9876543210");

    // Content-Length batch decode.
    let mut cl = BodyDecoder::new(Framing::ContentLength(11), BodyConfig::new()).unwrap();
    let mut cl_out = [&[][..]; 4];
    let s1 = cl.decode_batch_slices(b"hello ", &mut cl_out).unwrap();
    assert!(!s1.finished);
    assert_eq!(s1.slices, 1);
    assert_eq!(cl_out[0], b"hello ");
    let s2 = cl.decode_batch_slices(b"world", &mut cl_out).unwrap();
    assert!(s2.finished);
    assert_eq!(s2.slices, 1);
    assert_eq!(cl_out[0], b"world");
}

#[test]
fn chunked_split_buffer_uniform_1024_edge_boundaries() {
    // 6 chunks of 64 bytes (40\r\n + 64B + \r\n = 70 bytes each) split at tricky boundaries.
    let mut wire = [0u8; 425];
    let mut wpos = 0usize;
    for i in 0..6u8 {
        wire[wpos..wpos + 4].copy_from_slice(b"40\r\n");
        wpos += 4;
        for b in &mut wire[wpos..wpos + 64] {
            *b = b'a' + i;
        }
        wpos += 64;
        wire[wpos..wpos + 2].copy_from_slice(b"\r\n");
        wpos += 2;
    }
    wire[wpos..wpos + 5].copy_from_slice(b"0\r\n\r\n");
    wpos += 5;
    let wire = &wire[..wpos];
    for split in [1usize, 3, 5, 7, 64, 67, 68, 69, 70, 71, 128] {
        let mut dec = ChunkedDecoder::new(BodyConfig::new());
        let (mut p, mut av, mut total) = (0usize, split.min(wire.len()), 0usize);
        loop {
            match dec.step(&wire[p..av]).unwrap() {
                Step::Data { data, consumed } => {
                    total += data.len();
                    p += consumed;
                }
                Step::End { consumed, .. } => {
                    assert_eq!(p + consumed, wire.len());
                    assert_eq!(total, 6 * 64);
                    break;
                }
                Step::Incomplete { consumed } => {
                    p += consumed;
                    assert!(av < wire.len() || consumed > 0, "stalled at split={split}");
                    av = (av + split).min(wire.len());
                }
            }
        }
    }
}

#[cfg(feature = "std")]
#[test]
fn body_decoder_batch_io_slices_write_vectored() {
    use std::io::{IoSlice, Write};
    let wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let mut dec = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
    let mut iov = [IoSlice::new(&[]); 8];
    let step = dec.decode_batch_io_slices(wire, &mut iov).unwrap();
    assert!(step.finished);
    assert_eq!(step.consumed, wire.len());
    assert_eq!(step.slices, 2);
    let mut sink = std::vec::Vec::new();
    let written = sink.write_vectored(&iov[..step.slices]).unwrap();
    assert_eq!(written, 11);
    assert_eq!(sink, b"hello world");
}

#[cfg(feature = "alloc")]
#[test]
fn zstd_oneshot_256k_ratio_and_multiblock_decode() {
    use alloc::vec;
    use marbhttp_body::codec::{StreamCodec, ZstdDecoder, ZstdEncoder};

    let pattern = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: public, max-age=3600\r\n{\"status\":\"ok\",\"service\":\"marbhttp\",\"items\":[1,2,3,4,5,6,7,8]}\r\n";
    let mut raw = alloc::vec::Vec::with_capacity(256 * 1024);
    while raw.len() < 256 * 1024 {
        let take = (256 * 1024 - raw.len()).min(pattern.len());
        raw.extend_from_slice(&pattern[..take]);
    }
    let mut enc = ZstdEncoder::new();
    let mut compressed = vec![0u8; raw.len() + 4096];
    let ep = enc.process(&raw, &mut compressed, true).unwrap();
    assert!(ep.finished);
    assert_eq!(ep.consumed, raw.len());
    compressed.truncate(ep.produced);
    // Cross-block LZ77 history must keep 256 KiB repetitive payload tightly compressed (< 4% of raw).
    assert!(compressed.len() < raw.len() / 25, "expected strong 256 KiB Zstd oneshot compression ratio, got {} / {} bytes", compressed.len(), raw.len());

    let mut dec = ZstdDecoder::new();
    let mut decoded = vec![0u8; raw.len() + 64];
    let dp = dec.process(&compressed, &mut decoded, true).unwrap();
    assert!(dp.finished);
    assert_eq!(dp.consumed, compressed.len());
    assert_eq!(&decoded[..dp.produced], raw.as_slice());
}

#[cfg(feature = "alloc")]
#[test]
fn brotli_default_level_static_dict_and_transcoder_pipeline() {
    use alloc::vec;
    use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder, CompressionLevel, ContentEncoding, ContentTranscoder, GzipEncoder, StreamCodec, ZstdDecoder};

    let text = b"<!DOCTYPE html><html><head><title>Documentation</title></head><body><div class=\"container\"><h1>Welcome to the documentation</h1><p>This is a standard web response with common English words, headers, content-type, authorization, and application/json payloads.</p></div></body></html>";
    let mut br_enc = BrotliEncoder::with_level(CompressionLevel::Default);
    let mut br_out = vec![0u8; text.len() + 256];
    let ep = br_enc.process(text, &mut br_out, true).unwrap();
    assert!(ep.finished);
    br_out.truncate(ep.produced);
    assert!(br_out.len() < text.len());
    let mut br_dec = BrotliDecoder::new();
    let mut back = vec![0u8; text.len() + 64];
    let dp = br_dec.process(&br_out, &mut back, true).unwrap();
    assert!(dp.finished);
    assert_eq!(&back[..dp.produced], text.as_slice());

    // Transcode gzip -> zstd via both stack-direct fast path and tiny-output spill path.
    let mut gz = GzipEncoder::new();
    let mut gz_wire = vec![0u8; text.len() + 256];
    let gp = gz.process(text, &mut gz_wire, true).unwrap();
    assert!(gp.finished);
    gz_wire.truncate(gp.produced);

    for out_chunk in [2048usize, 24usize] {
        let mut tc = ContentTranscoder::from_encodings(ContentEncoding::Gzip, ContentEncoding::Zstd, CompressionLevel::Default).unwrap();
        let mut zstd_wire = alloc::vec::Vec::new();
        let mut tmp = vec![0u8; out_chunk];
        let mut pos = 0usize;
        loop {
            let p = tc.process(&gz_wire[pos..], &mut tmp, true).unwrap();
            pos += p.consumed;
            zstd_wire.extend_from_slice(&tmp[..p.produced]);
            if p.finished {
                break;
            }
            assert!(p.consumed > 0 || p.produced > 0);
        }
        let mut zd = ZstdDecoder::new();
        let mut dec = vec![0u8; text.len() + 64];
        let zp = zd.process(&zstd_wire, &mut dec, true).unwrap();
        assert!(zp.finished);
        assert_eq!(&dec[..zp.produced], text.as_slice());
    }
}

#[test]
fn body_decoder_batch_slices_edges_and_uniform_run_no_std() {
    use marbhttp_body::{decode_chunked_in_place, decode_chunked_with, BodyError};
    let (mut dec, mut nb, mut out) = (BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), BodyDecoder::new(Framing::NoBody, BodyConfig::new()).unwrap(), [&[][..]; 2]);
    let (es, ns) = (dec.decode_batch_slices(b"5\r\nhello\r\n0\r\n\r\n", &mut []).unwrap(), nb.decode_batch_slices(b"ignored", &mut out).unwrap());
    assert_eq!(((es.slices, es.consumed, es.finished), (ns.slices, ns.consumed, ns.finished)), ((0, 0, false), (0, 0, true)));
    let mut cd = BodyDecoder::new(Framing::CloseDelimited, BodyConfig::new().with_max_body(5)).unwrap();
    let s1 = cd.decode_batch_slices(b"abc", &mut out).unwrap();
    assert_eq!((s1.slices, s1.consumed, s1.finished, out[0]), (1, 3, false, b"abc".as_slice()));
    assert_eq!((cd.decode_batch_slices(b"def", &mut out), cd.decode_batch_slices(b"a", &mut out)), (Err(BodyError::BodyTooLarge), Err(BodyError::BodyTooLarge)));
    let mut wire = [0u8; 135];
    for i in 0..10 {
        wire[i * 13..i * 13 + 13].copy_from_slice(b"8\r\n01234567\r\n");
    }
    wire[130..135].copy_from_slice(b"0\r\n\r\n");
    let (mut slice_total, mut ip_buf, mut bdec, mut bout) = (0usize, wire, BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), [&[][..]; 12]);
    assert_eq!(decode_chunked_with(&wire, &BodyConfig::new(), |c| slice_total += c.len()), Ok(135));
    let (ip, bs) = (decode_chunked_in_place(&mut ip_buf, &BodyConfig::new()).unwrap(), bdec.decode_batch_slices(&wire, &mut bout).unwrap());
    assert_eq!((slice_total, ip.consumed, ip.body(&ip_buf).len(), bs.slices, bs.consumed, bs.finished), (80, 135, 80, 10, 135, true));
}

#[cfg(feature = "alloc")]
#[test]
fn codec_oneshot_streaming_parity_and_rodata_boundaries() {
    use alloc::vec;
    use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder, CompressionLevel, GzipDecoder, GzipEncoder, StreamCodec, ZlibDecoder, ZlibEncoder, ZstdDecoder, ZstdEncoder};
    fn check_parity<E: StreamCodec, D: StreamCodec>(mut enc: E, mut d1: D, mut d2: D, raw: &[u8]) {
        let mut wire = vec![0u8; raw.len() + 512];
        let ep = enc.process(raw, &mut wire, true).unwrap();
        assert!(ep.finished);
        wire.truncate(ep.produced);
        let mut one = vec![0u8; raw.len() + 64];
        let p1 = d1.process(&wire, &mut one, true).unwrap();
        assert!(p1.finished && &one[..p1.produced] == raw);
        let (mut st, mut tmp, mut pos) = (alloc::vec::Vec::new(), [0u8; 7], 0usize);
        loop {
            let end = (pos + 1).min(wire.len());
            let p = d2.process(&wire[pos..end], &mut tmp, end == wire.len()).unwrap();
            pos += p.consumed;
            st.extend_from_slice(&tmp[..p.produced]);
            if p.finished {
                break;
            }
            assert!(p.consumed > 0 || p.produced > 0);
        }
        assert_eq!((pos, st.as_slice()), (wire.len(), raw));
    }
    for len in [31usize, 64, 130] {
        let raw: alloc::vec::Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
        check_parity(ZlibEncoder::new(), ZlibDecoder::new(), ZlibDecoder::new(), &raw);
        check_parity(GzipEncoder::new(), GzipDecoder::new(), GzipDecoder::new(), &raw);
    }
    let br = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>The quick brown fox jumps over the lazy dog. \x80\xfe\xff\x01\x7f</body></html>".repeat(8);
    check_parity(BrotliEncoder::with_level(CompressionLevel::Default), BrotliDecoder::new(), BrotliDecoder::new(), &br);
    check_parity(ZstdEncoder::new().with_checksum(true), ZstdDecoder::new(), ZstdDecoder::new(), &vec![b'Z'; 4096]);
}

#[cfg(feature = "alloc")]
#[test]
fn multipart_rule_session_and_cd_parity() {
    use alloc::vec::Vec;
    use marbhttp_body::multipart::{collect_multipart_bounded_with_rules, parse_content_disposition, FieldRule, MultipartConfig, MultipartDecoder, MultipartError, MultipartFieldRules, MultipartStep};
    let cd = parse_content_disposition(b"form-data; name=\"f\\\"01\"; filename=\"a.txt\"").unwrap();
    assert_eq!((cd.disposition_type, cd.name, cd.filename), (b"form-data".as_slice(), Some(b"f\\\"01".as_slice()), Some(b"a.txt".as_slice())));
    let names: Vec<alloc::string::String> = (0..20).map(|i| alloc::format!("field_{i:02}")).collect();
    let rule_vec: Vec<FieldRule<'_>> = names.iter().map(|n| FieldRule::new(n.as_bytes()).with_max_body(4)).collect();
    let (rules, wire) = (MultipartFieldRules::allowlist(&rule_vec), b"--b\r\nContent-Disposition: form-data; name=\"field_19\"\r\n\r\n1234\r\n--b--\r\n");
    let mut dec = MultipartDecoder::new(b"b", MultipartConfig::new()).unwrap();
    let parts = collect_multipart_bounded_with_rules(&mut dec, wire, 1024, &rules).unwrap();
    assert_eq!((parts.len(), parts[0].name.as_deref(), parts[0].body.as_slice()), (1, Some(b"field_19".as_slice()), b"1234".as_slice()));
    dec.reset();
    let (mut sess, mut pos) = (dec.rule_session(&rules), 0usize);
    while !sess.is_done() {
        pos += match sess.step(&wire[pos..]).unwrap() {
            MultipartStep::PartStart { consumed }
            | MultipartStep::Header { consumed, .. }
            | MultipartStep::HeadersEnd { consumed }
            | MultipartStep::Body { consumed, .. }
            | MultipartStep::PartEnd { consumed }
            | MultipartStep::Done { consumed }
            | MultipartStep::Incomplete { consumed } => consumed,
        };
    }
    assert_eq!(pos, wire.len());
    drop(sess);
    dec.reset();
    assert_eq!(collect_multipart_bounded_with_rules(&mut dec, b"--b\r\nContent-Disposition: form-data; name=\"field_19\"\r\n\r\n12345\r\n--b--\r\n", 1024, &rules), Err(MultipartError::PartBodyTooLarge));
}
