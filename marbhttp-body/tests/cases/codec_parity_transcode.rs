#[cfg(any(feature = "deflate", feature = "brotli", feature = "zstd"))]
use crate::common::codec::run_codec_chunked;
#[cfg(all(feature = "deflate", feature = "brotli", feature = "zstd"))]
use marbhttp_body::body::{Body, Full};
#[cfg(feature = "deflate")]
use marbhttp_body::body::{BodyFrame, IterBody, WithTrailers};
use marbhttp_body::codec::{is_compressible_content_type, negotiate_transcoding, AcceptEncoding, AllowedEncodings, CodecError, ContentEncoding, TranscodeAction, TranscodePolicy, DEFAULT_ENCODING_PREFERENCE};
#[cfg(feature = "brotli")]
use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder};
#[cfg(feature = "deflate")]
use marbhttp_body::codec::{CodecBody, GzipDecoder, GzipEncoder};
#[cfg(any(feature = "brotli", feature = "zstd"))]
use marbhttp_body::codec::{CompressionLevel, StreamCodec};
#[cfg(all(feature = "deflate", feature = "brotli", feature = "zstd"))]
use marbhttp_body::codec::{ContentEncodingDecoder, ContentEncodingEncoder, ContentTranscoder, DecompressionGuardConfig, DeflateDecoder, DeflateEncoder, TranscodeBody, TranscodeData, ZlibDecoder, ZlibEncoder};
#[cfg(feature = "zstd")]
use marbhttp_body::codec::{ZstdDecoder, ZstdEncoder};
use marbhttp_body::{collect_multipart_bounded, MultipartConfig, MultipartDecoder, MultipartEncoder};

#[cfg(any(feature = "deflate", feature = "brotli", feature = "zstd"))]
fn sample_html_payload(repeats: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..repeats {
        let row = format!(
            "<article class=\"post-card\" data-id=\"{i}\"><h2>Welcome to the HTTP compression benchmark page number {i}</h2>\
             <p>The quick brown fox jumps over the lazy dog while modern web servers negotiate content-encoding headers \
             with zstd, brotli, and gzip for fast delivery of HTML, JSON, and JavaScript resources.</p>\
             <a href=\"https://example.org/articles/{i}?ref=index&amp;lang=en\">Read more about article {i}</a></article>\n"
        );
        out.extend_from_slice(row.as_bytes());
    }
    out
}

#[cfg(all(feature = "deflate", feature = "brotli", feature = "zstd"))]
fn sample_json_payload(repeats: usize) -> Vec<u8> {
    let mut out = Vec::from(&b"{\"items\":["[..]);
    for i in 0..repeats {
        if i > 0 {
            out.push(b',');
        }
        let item = format!(
            "{{\"id\":{i},\"name\":\"service-node-{i:04}\",\"region\":\"us-east-1\",\"status\":\"healthy\",\
             \"latency_ms\":{},\"tags\":[\"http\",\"proxy\",\"compression\",\"streaming\"],\"active\":true}}",
            (i * 17 + 3) % 97
        );
        out.extend_from_slice(item.as_bytes());
    }
    out.extend_from_slice(b"]}");
    out
}

#[cfg(any(feature = "brotli", feature = "zstd"))]
fn sample_low_lz_english_text() -> Vec<u8> {
    // Distinct English sentences with few 4-byte repeats to exercise Huffman literals + Brotli static dict.
    b"Modern hypertext transfer protocols carry structured documents, configuration manifests, telemetry streams, \
      and interactive client bundles across heterogeneous networks where bandwidth efficiency matters greatly. \
      Entropy coding shrinks skewed byte alphabets such as printable ASCII prose even when sliding-window \
      backreferences find sparse matches, whereas static dictionaries capture common English vocabulary, \
      punctuation delimiters, and markup fragments immediately on the very first occurrence in a response body. \
      Combining Huffman literal trees, adaptive finite-state entropy tables, repeat distance rings, and UTF-8 \
      context modeling narrows the compression gap between pure-Rust zero-dependency codecs and reference C libraries."
        .to_vec()
}

#[cfg(all(feature = "deflate", feature = "brotli", feature = "zstd"))]
#[test]
fn compression_level_api_and_roundtrips_across_all_codecs() {
    assert_eq!(CompressionLevel::None.as_level(), 0);
    assert!(CompressionLevel::None.is_none());
    assert!(!CompressionLevel::None.is_fast());
    assert_eq!(CompressionLevel::Fast.as_level(), 1);
    assert!(CompressionLevel::Fast.is_fast());
    assert_eq!(CompressionLevel::Default.as_level(), 5);
    assert_eq!(CompressionLevel::Best.as_level(), 9);
    assert_eq!(CompressionLevel::level(0), CompressionLevel::None);
    assert_eq!(CompressionLevel::level(1), CompressionLevel::Fast);
    assert_eq!(CompressionLevel::level(5), CompressionLevel::Default);
    assert_eq!(CompressionLevel::level(9), CompressionLevel::Best);
    assert_eq!(CompressionLevel::from_level(7).as_level(), 7);
    assert_eq!(CompressionLevel::level(99).as_level(), CompressionLevel::MAX_LEVEL);
    assert!(CompressionLevel::Level(0).is_none());

    let payload = sample_json_payload(30);
    for lvl_num in [0u8, 1, 3, 5, 6, 7, 9, 11] {
        let level = CompressionLevel::level(lvl_num);

        // Zstd
        let z_wire = run_codec_chunked(&mut ZstdEncoder::with_level(level), &payload, payload.len(), 65_536).unwrap();
        let z_dec = run_codec_chunked(&mut ZstdDecoder::new(), &z_wire, 13, 29).unwrap();
        assert_eq!(z_dec, payload, "zstd mismatch at level {lvl_num}");

        // Brotli
        let b_wire = run_codec_chunked(&mut BrotliEncoder::with_level(level), &payload, payload.len(), 65_536).unwrap();
        let b_dec = run_codec_chunked(&mut BrotliDecoder::new(), &b_wire, 13, 29).unwrap();
        assert_eq!(b_dec, payload, "brotli mismatch at level {lvl_num}");

        // Gzip
        let g_wire = run_codec_chunked(&mut GzipEncoder::with_level(level), &payload, payload.len(), 65_536).unwrap();
        let g_dec = run_codec_chunked(&mut GzipDecoder::new(), &g_wire, 19, 31).unwrap();
        assert_eq!(g_dec, payload, "gzip mismatch at level {lvl_num}");

        // Deflate + Zlib
        let d_wire = run_codec_chunked(&mut DeflateEncoder::with_level(level), &payload, payload.len(), 65_536).unwrap();
        let d_dec = run_codec_chunked(&mut DeflateDecoder::new(), &d_wire, 23, 37).unwrap();
        assert_eq!(d_dec, payload, "deflate mismatch at level {lvl_num}");

        let zl_wire = run_codec_chunked(&mut ZlibEncoder::with_level(level), &payload, payload.len(), 65_536).unwrap();
        let zl_dec = run_codec_chunked(&mut ZlibDecoder::new(), &zl_wire, 23, 37).unwrap();
        assert_eq!(zl_dec, payload, "zlib mismatch at level {lvl_num}");
    }
}

#[cfg(feature = "zstd")]
#[test]
fn zstd_huffman_literals_and_adaptive_fse_improve_ratio_and_roundtrip() {
    let html = sample_html_payload(80);
    let prose = sample_low_lz_english_text();

    // Prose with minimal LZ77 matches: Fast (no Huffman) vs Best (Huffman literals).
    let z_prose_fast = run_codec_chunked(&mut ZstdEncoder::with_level(CompressionLevel::Fast), &prose, prose.len(), 4096).unwrap();
    let z_prose_best = run_codec_chunked(&mut ZstdEncoder::with_level(CompressionLevel::Best), &prose, prose.len(), 4096).unwrap();
    assert!(z_prose_best.len() < z_prose_fast.len(), "expected Zstd Best ({}B) to beat Fast ({}B) via Huffman literals on prose", z_prose_best.len(), z_prose_fast.len());
    assert_eq!(run_codec_chunked(&mut ZstdDecoder::new(), &z_prose_best, 1, 7).unwrap(), prose);

    // HTML payload: Best (Huffman + adaptive/RLE FSE + deeper chains) beats Fast.
    let z_html_fast = run_codec_chunked(&mut ZstdEncoder::with_level(CompressionLevel::Fast), &html, html.len(), 65_536).unwrap();
    let z_html_def = run_codec_chunked(&mut ZstdEncoder::with_level(CompressionLevel::Default), &html, html.len(), 65_536).unwrap();
    let z_html_best = run_codec_chunked(&mut ZstdEncoder::with_level(CompressionLevel::Best), &html, html.len(), 65_536).unwrap();
    assert!(z_html_best.len() <= z_html_def.len() && z_html_best.len() < z_html_fast.len(), "expected Zstd HTML Best ({}B) <= Default ({}B) < Fast ({}B)", z_html_best.len(), z_html_def.len(), z_html_fast.len());
    assert_eq!(run_codec_chunked(&mut ZstdDecoder::new(), &z_html_def, 17, 41).unwrap(), html);
    assert_eq!(run_codec_chunked(&mut ZstdDecoder::new(), &z_html_best, 7, 19).unwrap(), html);

    // Multi-block (> 128 KiB) streaming roundtrip at Best + reset reuse.
    let big = sample_html_payload(600);
    assert!(big.len() > 131_072);
    let mut enc = ZstdEncoder::with_level(CompressionLevel::Best);
    let w1 = run_codec_chunked(&mut enc, &big, 4096, 2048).unwrap();
    assert_eq!(run_codec_chunked(&mut ZstdDecoder::new(), &w1, 1024, 2048).unwrap(), big);
    enc.reset();
    let w2 = run_codec_chunked(&mut enc, &big, 8192, 4096).unwrap();
    assert_eq!(w1, w2);
}

#[cfg(feature = "brotli")]
#[test]
fn brotli_repeat_distance_static_dict_and_context_model_improve_ratio_and_roundtrip() {
    let html = sample_html_payload(80);
    let prose = sample_low_lz_english_text();

    // Prose: static dictionary + UTF8 2-tree context modeling at Best beats Fast.
    let b_prose_fast = run_codec_chunked(&mut BrotliEncoder::with_level(CompressionLevel::Fast), &prose, prose.len(), 4096).unwrap();
    let b_prose_best = run_codec_chunked(&mut BrotliEncoder::with_level(CompressionLevel::Best), &prose, prose.len(), 4096).unwrap();
    assert!(b_prose_best.len() < b_prose_fast.len(), "expected Brotli Best ({}B) to beat Fast ({}B) via static dictionary + context modeling on prose", b_prose_best.len(), b_prose_fast.len());
    assert_eq!(run_codec_chunked(&mut BrotliDecoder::new(), &b_prose_best, 1, 5).unwrap(), prose);

    // HTML: Best beats Fast.
    let b_html_fast = run_codec_chunked(&mut BrotliEncoder::with_level(CompressionLevel::Fast), &html, html.len(), 65_536).unwrap();
    let b_html_best = run_codec_chunked(&mut BrotliEncoder::with_level(CompressionLevel::Best), &html, html.len(), 65_536).unwrap();
    assert!(b_html_best.len() < b_html_fast.len(), "expected Brotli HTML Best ({}B) < Fast ({}B)", b_html_best.len(), b_html_fast.len());
    assert_eq!(run_codec_chunked(&mut BrotliDecoder::new(), &b_html_best, 11, 23).unwrap(), html);

    // Multi-block (> 64 KiB) streaming roundtrip at Best (tests last_dist, total_written, and prev1/prev2 across meta-blocks).
    let big = sample_html_payload(350);
    assert!(big.len() > 65_536);
    let mut enc = BrotliEncoder::with_level(CompressionLevel::Best);
    let w1 = run_codec_chunked(&mut enc, &big, 3000, 1500).unwrap();
    assert_eq!(run_codec_chunked(&mut BrotliDecoder::new(), &w1, 1024, 2048).unwrap(), big);
    enc.reset();
    let w2 = run_codec_chunked(&mut enc, &big, 3000, 1500).unwrap();
    assert_eq!(w1, w2);
}

#[test]
fn accept_encoding_parsing_and_negotiate_transcoding() {
    let ae = AcceptEncoding::parse(b"gzip;q=0.75, br;q=0.9, zstd;q=1.0, unknown;q=0.5").unwrap();
    assert_eq!(ae.quality(ContentEncoding::Zstd), 1000);
    assert_eq!(ae.quality(ContentEncoding::Br), 900);
    assert_eq!(ae.quality(ContentEncoding::Gzip), 750);
    assert_eq!(ae.quality(ContentEncoding::Identity), 1000);
    assert_eq!(ae.select(&DEFAULT_ENCODING_PREFERENCE, AllowedEncodings::all()), Some(ContentEncoding::Zstd));

    // Wildcard exclusion
    let no_id = AcceptEncoding::parse(b"br, *;q=0").unwrap();
    assert!(no_id.accepts(ContentEncoding::Br));
    assert!(!no_id.accepts(ContentEncoding::Identity));
    assert!(!no_id.accepts(ContentEncoding::Gzip));

    // Malformed q-value rejected
    assert_eq!(AcceptEncoding::parse(b"gzip;q=1.5"), Err(CodecError::InvalidData));
    assert_eq!(AcceptEncoding::parse(b"gzip;q=abc"), Err(CodecError::InvalidData));

    // Compressible content-type classification
    assert!(is_compressible_content_type(b"text/html; charset=utf-8"));
    assert!(is_compressible_content_type(b"application/json"));
    assert!(is_compressible_content_type(b"image/svg+xml"));
    assert!(is_compressible_content_type(b"image/bmp"));
    assert!(!is_compressible_content_type(b"image/jpeg"));
    assert!(!is_compressible_content_type(b"font/woff2"));
    assert!(!is_compressible_content_type(b"application/zip"));

    let policy = TranscodePolicy::new();

    // Small identity body -> pass-through without Vary
    let small = negotiate_transcoding(ContentEncoding::Identity, Some(b"zstd, gzip"), Some(b"text/plain"), Some(256), &policy).unwrap();
    assert_eq!(small.action, TranscodeAction::PassThrough(ContentEncoding::Identity));
    assert!(!small.headers.add_vary_accept_encoding);
    assert!(!small.headers.remove_content_length);
    assert!(!small.headers.weaken_etag);

    // Incompressible content-type -> pass-through
    let png = negotiate_transcoding(ContentEncoding::Identity, Some(b"zstd, br"), Some(b"image/png"), Some(65_536), &policy).unwrap();
    assert_eq!(png.action, TranscodeAction::PassThrough(ContentEncoding::Identity));

    // Origin gzip, client accepts gzip -> zero-copy pass-through
    let pt = negotiate_transcoding(ContentEncoding::Gzip, Some(b"zstd, gzip;q=0.5"), Some(b"application/json"), Some(8192), &policy).unwrap();
    assert_eq!(pt.action, TranscodeAction::PassThrough(ContentEncoding::Gzip));
    assert_eq!(pt.headers.content_encoding, Some("gzip"));
    assert!(pt.headers.add_vary_accept_encoding);
    assert!(!pt.headers.remove_content_length);
    assert!(!pt.headers.weaken_etag);

    // Origin gzip, client only accepts zstd -> Transcode when both codecs compiled in, Decode when only deflate is compiled in, else UnsupportedEncoding
    let tc_res = negotiate_transcoding(ContentEncoding::Gzip, Some(b"zstd, identity;q=0.1"), Some(b"application/json"), Some(8192), &policy);
    if cfg!(all(feature = "deflate", feature = "zstd")) {
        let tc = tc_res.unwrap();
        assert_eq!(tc.action, TranscodeAction::Transcode { from: ContentEncoding::Gzip, to: ContentEncoding::Zstd });
        assert_eq!(tc.headers.content_encoding, Some("zstd"));
        assert!(tc.headers.add_vary_accept_encoding);
        assert!(tc.headers.remove_content_length);
        assert!(tc.headers.weaken_etag);
    } else if cfg!(feature = "deflate") {
        let tc = tc_res.unwrap();
        assert_eq!(tc.action, TranscodeAction::Decode(ContentEncoding::Gzip));
        assert_eq!(tc.headers.content_encoding, None);
    } else {
        assert_eq!(tc_res, Err(CodecError::UnsupportedEncoding));
    }

    // Origin br, client has no Accept-Encoding -> Decode to identity when brotli is compiled in, else UnsupportedEncoding
    let dec_res = negotiate_transcoding(ContentEncoding::Br, None, Some(b"text/html"), Some(8192), &policy);
    if cfg!(feature = "brotli") {
        let dec = dec_res.unwrap();
        assert_eq!(dec.action, TranscodeAction::Decode(ContentEncoding::Br));
        assert_eq!(dec.headers.content_encoding, None);
        assert!(dec.headers.remove_content_length);
        assert!(dec.headers.weaken_etag);
    } else {
        assert_eq!(dec_res, Err(CodecError::UnsupportedEncoding));
    }
}

#[cfg(all(feature = "deflate", feature = "brotli", feature = "zstd"))]
#[test]
fn content_transcoder_and_transcode_body_streaming_roundtrips() {
    let payload = sample_json_payload(60);

    for (from, to) in [
        (ContentEncoding::Gzip, ContentEncoding::Zstd),
        (ContentEncoding::Zstd, ContentEncoding::Br),
        (ContentEncoding::Br, ContentEncoding::Gzip),
        (ContentEncoding::Deflate, ContentEncoding::Zstd),
        (ContentEncoding::Identity, ContentEncoding::Br),
        (ContentEncoding::Zstd, ContentEncoding::Identity),
        (ContentEncoding::Gzip, ContentEncoding::Gzip),
    ] {
        let origin_wire = run_codec_chunked(&mut ContentEncodingEncoder::with_level(from, CompressionLevel::Default), &payload, payload.len(), 65_536).unwrap();

        // Single-pipeline streaming transcoder with tiny chunk sizes
        let mut transcoder = ContentTranscoder::from_encodings(from, to, CompressionLevel::Default).unwrap();
        assert_eq!(transcoder.is_pass_through(), from == to);
        let client_wire = run_codec_chunked(&mut transcoder, &origin_wire, 19, 37).unwrap();

        // Decode client_wire with target decoder and verify exact payload
        let decoded = run_codec_chunked(&mut ContentEncodingDecoder::from_header(to.as_str().as_bytes()).unwrap(), &client_wire, 29, 43).unwrap();
        assert_eq!(decoded, payload, "transcode {from:?} -> {to:?} mismatch");

        // Reset and reuse: byte-identical on identical chunking, and decodes identically on larger chunking
        transcoder.reset();
        let client_wire_same = run_codec_chunked(&mut transcoder, &origin_wire, 19, 37).unwrap();
        assert_eq!(client_wire, client_wire_same);
        transcoder.reset();
        let client_wire2 = run_codec_chunked(&mut transcoder, &origin_wire, 256, 512).unwrap();
        let decoded2 = run_codec_chunked(&mut ContentEncodingDecoder::from_header(to.as_str().as_bytes()).unwrap(), &client_wire2, 64, 128).unwrap();
        assert_eq!(decoded2, payload);
    }

    // Zero-copy TranscodeBody pass-through vs transcoded with trailers
    let pt_plan = negotiate_transcoding(ContentEncoding::Identity, Some(b"gzip"), Some(b"image/png"), Some(4096), &TranscodePolicy::new()).unwrap();
    let mut pt_body = TranscodeBody::from_plan(WithTrailers::new(Full::new(payload.as_slice()), "X-Done: 1"), &pt_plan, CompressionLevel::Default).unwrap();
    assert!(pt_body.is_pass_through());
    let f1 = pt_body.next_frame().unwrap().unwrap();
    match f1 {
        BodyFrame::Data(TranscodeData::PassThrough(slice)) => assert_eq!(slice, payload.as_slice()),
        other => panic!("expected zero-copy PassThrough frame, got {other:?}"),
    }
    assert_eq!(pt_body.next_frame().unwrap(), Some(BodyFrame::Trailers("X-Done: 1")));
    assert_eq!(pt_body.next_frame().unwrap(), None);

    // TranscodeBody gzip -> zstd
    let gz_wire = run_codec_chunked(&mut GzipEncoder::new(), &payload, payload.len(), 65_536).unwrap();
    let tc_plan = negotiate_transcoding(ContentEncoding::Gzip, Some(b"zstd"), Some(b"application/json"), Some(gz_wire.len() as u64), &TranscodePolicy::new()).unwrap();
    let mut tc_body = TranscodeBody::from_plan(Full::new(gz_wire.as_slice()), &tc_plan, CompressionLevel::Default).unwrap();
    assert!(!tc_body.is_pass_through());
    let mut zstd_out = Vec::new();
    while let Some(frame) = tc_body.next_frame().unwrap() {
        if let BodyFrame::Data(d) = frame {
            assert!(matches!(d, TranscodeData::Transcoded(_)));
            zstd_out.extend_from_slice(&d);
        }
    }
    assert_eq!(run_codec_chunked(&mut ZstdDecoder::new(), &zstd_out, 64, 128).unwrap(), payload);

    // Decompression bomb cap in ContentTranscoder
    let bomb_plain = vec![b'A'; 64 * 1024];
    let bomb_gz = run_codec_chunked(&mut GzipEncoder::new(), &bomb_plain, bomb_plain.len(), 65_536).unwrap();
    let tight_guard = DecompressionGuardConfig::new().with_max_output_bytes(4096);
    let mut bomb_tc = ContentTranscoder::from_encodings_with_guard(ContentEncoding::Gzip, ContentEncoding::Zstd, CompressionLevel::Fast, tight_guard).unwrap();
    let err = run_codec_chunked(&mut bomb_tc, &bomb_gz, 64, 128).unwrap_err();
    assert_eq!(err, CodecError::DecompressedTooLarge);
}

#[cfg(feature = "deflate")]
#[test]
fn codec_body_next_frame_into_reuses_caller_buffer_without_reallocation() {
    let payload = sample_html_payload(100);
    let gz = run_codec_chunked(&mut GzipEncoder::new(), &payload, payload.len(), 65_536).unwrap();
    let chunks: Vec<&[u8]> = gz.chunks(37).collect();
    let inner = WithTrailers::new(IterBody::new(chunks.into_iter().map(|c| Ok::<BodyFrame<&[u8], ()>, CodecError>(BodyFrame::Data(c)))), "X-Trailer: ok");
    let mut body: CodecBody<_, _, 512> = CodecBody::new(inner, GzipDecoder::new());

    let mut scratch = Vec::with_capacity(512);
    let initial_ptr = scratch.as_ptr();
    let initial_cap = scratch.capacity();
    let mut decoded = Vec::new();
    let mut saw_trailer = None;
    while let Some(frame) = body.next_frame_into(&mut scratch).unwrap() {
        match frame {
            BodyFrame::Data(n) => {
                assert_eq!(n, scratch.len());
                assert_eq!(scratch.as_ptr(), initial_ptr, "caller buffer should not reallocate");
                assert_eq!(scratch.capacity(), initial_cap);
                decoded.extend_from_slice(&scratch[..n]);
            }
            BodyFrame::Trailers(t) => saw_trailer = Some(t),
        }
    }
    assert_eq!(decoded, payload);
    assert_eq!(saw_trailer, Some("X-Trailer: ok"));
}

#[test]
fn multipart_utf8_filename_single_pass_with_and_without_extra_headers() {
    let mut enc = MultipartEncoder::new(b"bndry123").unwrap();
    let mut wire = Vec::new();

    // 1. Short UTF-8 filename without extra headers (emit_form_part_utf8_fast)
    enc.start_form_part_utf8(b"doc1", Some("résumé \"final\" 2026.pdf"), Some(b"application/pdf"), core::iter::empty(), &mut wire).unwrap();
    enc.write_body(b"hello1", &mut wire).unwrap();

    // 2. Short UTF-8 filename WITH extra headers (write_utf8_filename_params single-pass)
    enc.start_form_part_utf8(b"doc2", Some("日本語ファイル (v2).txt"), Some(b"text/plain"), [(b"X-Custom".as_slice(), b"val".as_slice())], &mut wire).unwrap();
    enc.write_body(b"hello2", &mut wire).unwrap();

    // 3. Long UTF-8 filename (> 256 bytes suffix -> emit_form_part_utf8_long)
    let long_name = format!("prefix_{}_é.bin", "あ".repeat(100));
    enc.start_form_part_utf8(b"doc3", Some(&long_name), None, core::iter::empty(), &mut wire).unwrap();
    enc.write_body(b"hello3", &mut wire).unwrap();
    enc.finish(&mut wire).unwrap();

    // Verify wire decodes cleanly and contains exact RFC 8187 parameters
    let mut dec = MultipartDecoder::new(b"bndry123", MultipartConfig::new()).unwrap();
    let parts = collect_multipart_bounded(&mut dec, &wire, 65_536).unwrap();
    let bodies: Vec<&[u8]> = parts.iter().map(|p| p.body.as_slice()).collect();
    assert_eq!(bodies, vec![b"hello1".as_slice(), b"hello2".as_slice(), b"hello3".as_slice()]);
    assert!(wire.windows(18).any(|w| w == b"filename*=UTF-8''r"));
}

#[cfg(all(feature = "deflate", feature = "brotli", feature = "zstd"))]
#[test]
fn brotli_default_level_static_dict_and_transcoder_pipeline() {
    use alloc::vec;
    use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder, CompressionLevel, ContentEncoding, ContentTranscoder, GzipEncoder, StreamCodec, ZstdDecoder};

    let text = concat!(
        "<!DOCTYPE html><html><head><title>Documentation</title></head><body>",
        "<div class=\"container\"><h1>Welcome to the documentation</h1>",
        "<p>This is a standard web response with common English words, headers, ",
        "content-type, authorization, and application/json payloads.</p></div></body></html>"
    )
    .as_bytes();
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
    assert_eq!(&back[..dp.produced], text);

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
        assert_eq!(&dec[..zp.produced], text);
    }
}

#[cfg(all(feature = "deflate", feature = "brotli", feature = "zstd"))]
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

#[test]
fn transcode_dict_negotiation_restricted_allowed_client_and_passthrough_origin_allowlist() {
    use marbhttp_body::codec::{negotiate_transcoding_headers, negotiate_transcoding_request, TranscodeRequest};
    use marbhttp_header_secure::{HeaderMap, KnownHeader};

    // 1. Dictionary negotiation with restricted allowed_client must not spuriously return UnsupportedEncoding
    //    because HsEnc::Dcb placeholders were left in the preference array.
    let gzip_only_client = TranscodePolicy::new().with_allow_dictionary_transcode(true).with_allowed_client(AllowedEncodings::none().with_gzip(true).with_identity(true));
    let mut req = TranscodeRequest::new();
    req.accept_encoding = Some(b"dcb, gzip");
    req.available_dictionary = Some(b":AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:");
    req.content_type = Some(b"text/html");
    req.content_length = Some(2048);
    let decision = negotiate_transcoding_request(&req, &gzip_only_client).unwrap();
    assert_eq!(decision.plan.action, if cfg!(feature = "deflate") { TranscodeAction::Encode(ContentEncoding::Gzip) } else { TranscodeAction::PassThrough(ContentEncoding::Identity) });

    // Also via negotiate_transcoding_headers with Available-Dictionary and restricted allowed_client.
    let mut req_hdrs = HeaderMap::new();
    req_hdrs.insert(KnownHeader::AcceptEncoding, b"dcz, br").unwrap();
    req_hdrs.insert(b"Available-Dictionary".as_slice(), b":AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:").unwrap();
    let mut resp_hdrs = HeaderMap::new();
    resp_hdrs.insert(KnownHeader::ContentType, b"application/json").unwrap();
    resp_hdrs.insert(KnownHeader::ContentLength, b"2048").unwrap();
    let br_only_client = TranscodePolicy::new().with_allow_dictionary_transcode(true).with_allowed_client(AllowedEncodings::none().with_br(true).with_identity(true));
    let decision_hdr = negotiate_transcoding_headers(Some(200), Some(&req_hdrs), &resp_hdrs, &br_only_client).unwrap();
    assert_eq!(decision_hdr.plan.action, if cfg!(feature = "brotli") { TranscodeAction::Encode(ContentEncoding::Br) } else { TranscodeAction::PassThrough(ContentEncoding::Identity) });

    // 2. PassThrough paths must enforce policy.allowed_origin across all three negotiation entry points.
    let no_gzip_origin = TranscodePolicy::new().with_allowed_origin(AllowedEncodings::all().with_gzip(false));
    assert_eq!(negotiate_transcoding(ContentEncoding::Gzip, Some(b"gzip"), Some(b"text/plain"), Some(2048), &no_gzip_origin), Err(CodecError::UnsupportedEncoding));
    let mut req_gz_origin = TranscodeRequest::new();
    req_gz_origin.content_encoding = Some(b"gzip");
    req_gz_origin.accept_encoding = Some(b"gzip");
    req_gz_origin.content_type = Some(b"text/plain");
    req_gz_origin.content_length = Some(2048);
    assert_eq!(negotiate_transcoding_request(&req_gz_origin, &no_gzip_origin), Err(CodecError::UnsupportedEncoding));

    let mut req_gz = HeaderMap::new();
    req_gz.insert(KnownHeader::AcceptEncoding, b"gzip").unwrap();
    let mut resp_gz = HeaderMap::new();
    resp_gz.insert(KnownHeader::ContentEncoding, b"gzip").unwrap();
    resp_gz.insert(KnownHeader::ContentType, b"text/plain").unwrap();
    resp_gz.insert(KnownHeader::ContentLength, b"2048").unwrap();
    assert_eq!(negotiate_transcoding_headers(Some(200), Some(&req_gz), &resp_gz, &no_gzip_origin), Err(CodecError::UnsupportedEncoding));

    // PassThrough also rejects disallowed identity origin and disallowed client encoding.
    let no_id_origin = TranscodePolicy::new().with_allowed_origin(AllowedEncodings::all().with_identity(false));
    assert_eq!(negotiate_transcoding(ContentEncoding::Identity, Some(b"identity"), Some(b"text/plain"), Some(2048), &no_id_origin), Err(CodecError::UnsupportedEncoding));
    let no_gz_client = TranscodePolicy::new().with_allowed_client(AllowedEncodings::all().with_gzip(false));
    let no_gz_res = negotiate_transcoding(ContentEncoding::Gzip, Some(b"gzip"), Some(b"image/png"), Some(2048), &no_gz_client);
    if cfg!(feature = "deflate") {
        assert_eq!(no_gz_res.unwrap().action, TranscodeAction::Decode(ContentEncoding::Gzip));
    } else {
        assert_eq!(no_gz_res, Err(CodecError::UnsupportedEncoding));
    }
    let no_gz_or_id_client = TranscodePolicy::new().with_allowed_client(AllowedEncodings::all().with_gzip(false).with_identity(false));
    assert_eq!(negotiate_transcoding(ContentEncoding::Gzip, Some(b"gzip"), Some(b"image/png"), Some(2048), &no_gz_or_id_client), Err(CodecError::UnsupportedEncoding));

    // Allowed PassThrough continues to succeed.
    let ok_pt = negotiate_transcoding(ContentEncoding::Gzip, Some(b"gzip"), Some(b"text/plain"), Some(2048), &TranscodePolicy::new()).unwrap();
    assert_eq!(ok_pt.action, TranscodeAction::PassThrough(ContentEncoding::Gzip));
}

#[test]
fn single_codec_feature_gating_encoder_decoder_coverage() {
    use marbhttp_body::codec::{ContentEncodingDecoder, ContentEncodingEncoder, StreamCodec};

    let payload = b"single-codec feature gate roundtrip payload 0123456789".repeat(8);
    let cases: &[(ContentEncoding, &[u8], bool)] = &[
        (ContentEncoding::Identity, b"identity", true),
        (ContentEncoding::Gzip, b"gzip", cfg!(feature = "deflate")),
        (ContentEncoding::Deflate, b"deflate", cfg!(feature = "deflate")),
        (ContentEncoding::Br, b"br", cfg!(feature = "brotli")),
        (ContentEncoding::Zstd, b"zstd", cfg!(feature = "zstd")),
    ];

    for &(enc_kind, hdr, enabled) in cases {
        let mut enc = ContentEncodingEncoder::new(enc_kind);
        assert_eq!(enc.encoding(), enc_kind);
        let mut wire = alloc::vec![0u8; payload.len() + 512];
        if enabled {
            let ep = enc.process(&payload, &mut wire, true).unwrap();
            assert!(ep.finished);
            wire.truncate(ep.produced);
            let mut dec = ContentEncodingDecoder::from_header(hdr).unwrap();
            let mut out = alloc::vec![0u8; payload.len() + 64];
            let dp = dec.process(&wire, &mut out, true).unwrap();
            assert!(dp.finished && &out[..dp.produced] == payload.as_slice());
        } else {
            assert_eq!(ContentEncodingEncoder::try_new(enc_kind).unwrap_err(), CodecError::UnsupportedEncoding);
            assert_eq!(ContentEncodingEncoder::from_token(hdr).unwrap_err(), CodecError::UnsupportedEncoding);
            assert_eq!(ContentEncodingDecoder::try_from_encoding(enc_kind).unwrap_err(), CodecError::UnsupportedEncoding);
            assert_eq!(ContentEncodingDecoder::from_header(hdr).unwrap_err(), CodecError::UnsupportedEncoding);
            assert_eq!(enc.process(&payload, &mut wire, true), Err(CodecError::UnsupportedEncoding));
            let mut dec = ContentEncodingDecoder::from_encoding(enc_kind);
            let mut out = alloc::vec![0u8; 64];
            assert_eq!(dec.process(&payload, &mut out, true), Err(CodecError::UnsupportedEncoding));
        }
    }
}

#[cfg(all(feature = "deflate", feature = "brotli", feature = "zstd"))]
#[test]
fn rfc9842_dictionary_and_stacked_transcode_negotiation_and_pipelines() {
    use marbhttp_body::codec::{
        negotiate_transcoding_request, BoundedDecoder, BrotliSharedDictionary, CompressionLevel, ContentTranscoder, DcbDecoder, DcbEncoder, DczDecoder, DczEncoder, DecompressionGuardConfig, StreamCodec, TranscodeAction,
        TranscodeGuardReason, TranscodePolicy, TranscodeRequest,
    };

    // 1. RFC 9842 dcb/dcz negotiation: default passes through with CompressionDictionaryTransport; opt-in allows transcode & sets add_vary_available_dictionary.
    let dcb_req = TranscodeRequest::new().with_content_encoding(b"dcb").with_accept_encoding(b"zstd").with_available_dictionary(b":hash:");
    let default_dec = negotiate_transcoding_request(&dcb_req, &TranscodePolicy::new()).unwrap();
    assert_eq!(default_dec.guard_reason, Some(TranscodeGuardReason::CompressionDictionaryTransport));
    assert!(default_dec.plan.is_pass_through());

    let dict_policy = TranscodePolicy::new().with_allow_dictionary_transcode(true);
    let dcb_dec = negotiate_transcoding_request(&dcb_req, &dict_policy).unwrap();
    assert_eq!(dcb_dec.guard_reason, None);
    assert_eq!(dcb_dec.plan.action, TranscodeAction::Transcode { from: ContentEncoding::Dcb, to: ContentEncoding::Zstd });
    assert_eq!(dcb_dec.plan.headers.content_encoding, Some("zstd"));
    assert!(dcb_dec.add_vary_available_dictionary);

    // 2. End-to-end dcb -> zstd and dcz -> gzip streaming transcode pipelines.
    let dict_bytes = b"shared-rfc9842-dictionary-template-for-http-json-responses ".repeat(32);
    let payload = b"shared-rfc9842-dictionary-template-for-http-json-responses payload=12345 ".repeat(24);
    let br_dict = BrotliSharedDictionary::new(&dict_bytes).unwrap();
    let mut dcb_enc = DcbEncoder::new(br_dict.clone());
    let mut dcb_wire = alloc::vec![0u8; payload.len() + 512];
    let dp = dcb_enc.process(&payload, &mut dcb_wire, true).unwrap();
    assert!(dp.finished);
    dcb_wire.truncate(dp.produced);

    let mut dcb_tx = ContentTranscoder::from_dcb_decoder(BoundedDecoder::new(DcbDecoder::new(br_dict), DecompressionGuardConfig::new()), ContentEncoding::Zstd, CompressionLevel::Fast);
    let mut zstd_wire = alloc::vec![0u8; payload.len() + 512];
    let tp = dcb_tx.process(&dcb_wire, &mut zstd_wire, true).unwrap();
    assert!(tp.finished);
    zstd_wire.truncate(tp.produced);
    let mut zdec = marbhttp_body::codec::ZstdDecoder::new();
    let mut out = alloc::vec![0u8; payload.len() + 64];
    let zp = zdec.process(&zstd_wire, &mut out, true).unwrap();
    assert!(zp.finished && &out[..zp.produced] == payload.as_slice());

    let mut dcz_enc = DczEncoder::new(&dict_bytes).unwrap();
    let mut dcz_wire = alloc::vec![0u8; payload.len() + 512];
    let ep = dcz_enc.process(&payload, &mut dcz_wire, true).unwrap();
    assert!(ep.finished);
    dcz_wire.truncate(ep.produced);
    let mut dcz_tx = ContentTranscoder::from_dcz_decoder(BoundedDecoder::new(DczDecoder::new(&dict_bytes).unwrap(), DecompressionGuardConfig::new()), ContentEncoding::Gzip, CompressionLevel::Fast);
    let mut gz_wire = alloc::vec![0u8; payload.len() + 512];
    let gtp = dcz_tx.process(&dcz_wire, &mut gz_wire, true).unwrap();
    assert!(gtp.finished);
    gz_wire.truncate(gtp.produced);
    let mut gdec = marbhttp_body::codec::GzipDecoder::new();
    let gp = gdec.process(&gz_wire, &mut out, true).unwrap();
    assert!(gp.finished && &out[..gp.produced] == payload.as_slice());

    // 3. Stacked Content-Encoding negotiation + end-to-end gzip, br -> zstd transcode.
    let stacked_req = TranscodeRequest::new().with_content_encoding(b"gzip, br").with_accept_encoding(b"zstd");
    let stacked_default = negotiate_transcoding_request(&stacked_req, &TranscodePolicy::new()).unwrap();
    assert_eq!(stacked_default.guard_reason, Some(TranscodeGuardReason::StackedContentEncoding));
    let stacked_allowed = negotiate_transcoding_request(&stacked_req, &TranscodePolicy::new().with_allow_stacked_transcode(true)).unwrap();
    assert_eq!(stacked_allowed.guard_reason, None);
    assert_eq!(stacked_allowed.plan.action, TranscodeAction::Transcode { from: ContentEncoding::Br, to: ContentEncoding::Zstd });

    let mut gz_enc = marbhttp_body::codec::GzipEncoder::with_level(CompressionLevel::Fast);
    let mut layer1 = alloc::vec![0u8; payload.len() + 512];
    let l1 = gz_enc.process(&payload, &mut layer1, true).unwrap();
    layer1.truncate(l1.produced);
    let mut br_enc = marbhttp_body::codec::BrotliEncoder::with_level(CompressionLevel::Fast);
    let mut layer2 = alloc::vec![0u8; layer1.len() + 512];
    let l2 = br_enc.process(&layer1, &mut layer2, true).unwrap();
    layer2.truncate(l2.produced);

    let mut stacked_tx = ContentTranscoder::from_header_with_guard(b"gzip, br", ContentEncoding::Zstd, CompressionLevel::Fast, DecompressionGuardConfig::new()).unwrap();
    let mut zstd_out = alloc::vec![0u8; payload.len() + 512];
    let stp = stacked_tx.process(&layer2, &mut zstd_out, true).unwrap();
    assert!(stp.finished);
    zstd_out.truncate(stp.produced);
    zdec.reset();
    let fdp = zdec.process(&zstd_out, &mut out, true).unwrap();
    assert!(fdp.finished && &out[..fdp.produced] == payload.as_slice());
}

#[test]
fn disabled_codec_negotiation_and_early_constructor_rejection() {
    use marbhttp_body::codec::{
        negotiate_transcoding, negotiate_transcoding_headers, negotiate_transcoding_request, AllowedEncodings, CodecError, CompressionLevel, ContentEncoding, ContentEncodingDecoder, ContentEncodingEncoder,
        ContentTranscoder, DecompressionGuardConfig, TranscodeAction, TranscodePolicy, TranscodeRequest,
    };
    use marbhttp_header_secure::{HeaderMap, KnownHeader};

    // 1. ContentEncoding::is_supported and AllowedEncodings::supported / intersect match feature flags.
    assert!(ContentEncoding::Identity.is_supported());
    assert_eq!(ContentEncoding::Gzip.is_supported(), cfg!(feature = "deflate"));
    assert_eq!(ContentEncoding::Deflate.is_supported(), cfg!(feature = "deflate"));
    assert_eq!(ContentEncoding::Br.is_supported(), cfg!(feature = "brotli"));
    assert_eq!(ContentEncoding::Zstd.is_supported(), cfg!(feature = "zstd"));

    let supported = AllowedEncodings::supported();
    assert!(supported.allows(ContentEncoding::Identity));
    assert_eq!(supported.allows(ContentEncoding::Gzip), cfg!(feature = "deflate"));
    assert_eq!(supported.allows(ContentEncoding::Br), cfg!(feature = "brotli"));
    assert_eq!(supported.allows(ContentEncoding::Zstd), cfg!(feature = "zstd"));
    assert_eq!(AllowedEncodings::all().intersect(supported), supported);

    // 2. Negotiation never selects a disabled codec for Encode, Decode, or Transcode.
    let policy = TranscodePolicy::new().with_min_compress_bytes(0);
    let plan = negotiate_transcoding(ContentEncoding::Identity, Some(b"zstd, br, gzip, deflate, identity"), Some(b"application/json"), Some(2048), &policy).unwrap();
    assert!(plan.target.is_supported());
    if let TranscodeAction::Encode(enc) = plan.action {
        assert!(enc.is_supported());
    }

    let mut req_hdrs = HeaderMap::new();
    req_hdrs.insert(KnownHeader::AcceptEncoding, b"zstd, br, gzip, identity").unwrap();
    let mut resp_hdrs = HeaderMap::new();
    resp_hdrs.insert(KnownHeader::ContentType, b"application/json").unwrap();
    resp_hdrs.insert(KnownHeader::ContentLength, b"2048").unwrap();
    let hdr_dec = negotiate_transcoding_headers(Some(200), Some(&req_hdrs), &resp_hdrs, &policy).unwrap();
    assert!(hdr_dec.plan.target.is_supported());

    // Stacked transcode override rejects disabled origin layers early.
    let stacked_req = TranscodeRequest::new().with_content_encoding(b"gzip, br").with_accept_encoding(b"zstd, identity").with_content_type(b"text/plain").with_content_length(2048);
    let stacked_res = negotiate_transcoding_request(&stacked_req, &TranscodePolicy::new().with_allow_stacked_transcode(true));
    if cfg!(all(feature = "deflate", feature = "brotli")) {
        let dec = stacked_res.unwrap();
        assert!(dec.plan.target.is_supported());
    } else {
        assert_eq!(stacked_res, Err(CodecError::UnsupportedEncoding));
    }

    // 3. Fallible constructors fail early with UnsupportedEncoding for every disabled codec, and succeed for identity.
    assert!(ContentEncodingDecoder::try_from_encoding(ContentEncoding::Identity).is_ok());
    assert!(ContentEncodingDecoder::try_from_encodings(&[ContentEncoding::Identity]).is_ok());
    assert!(ContentEncodingEncoder::try_new(ContentEncoding::Identity).is_ok());
    assert!(ContentEncodingEncoder::try_with_level(ContentEncoding::Identity, CompressionLevel::Fast).is_ok());

    for (enc, tok) in [(ContentEncoding::Gzip, b"gzip".as_slice()), (ContentEncoding::Deflate, b"deflate"), (ContentEncoding::Br, b"br"), (ContentEncoding::Zstd, b"zstd")] {
        if !enc.is_supported() {
            assert_eq!(ContentEncodingDecoder::try_from_encoding(enc).unwrap_err(), CodecError::UnsupportedEncoding);
            assert_eq!(ContentEncodingDecoder::try_from_encodings(&[enc]).unwrap_err(), CodecError::UnsupportedEncoding);
            assert_eq!(ContentEncodingDecoder::from_header(tok).unwrap_err(), CodecError::UnsupportedEncoding);
            assert_eq!(ContentEncodingEncoder::try_new(enc).unwrap_err(), CodecError::UnsupportedEncoding);
            assert_eq!(ContentEncodingEncoder::try_with_level(enc, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);
            assert_eq!(ContentEncodingEncoder::from_token(tok).unwrap_err(), CodecError::UnsupportedEncoding);
            assert_eq!(ContentEncodingEncoder::from_token_with_level(tok, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);
            assert_eq!(ContentTranscoder::from_encodings(ContentEncoding::Identity, enc, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);
            assert_eq!(ContentTranscoder::from_encodings(enc, ContentEncoding::Identity, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);
            assert_eq!(ContentTranscoder::from_header_with_guard(tok, ContentEncoding::Identity, CompressionLevel::Fast, DecompressionGuardConfig::new()).unwrap_err(), CodecError::UnsupportedEncoding);
            assert_eq!(ContentTranscoder::from_header_with_guard(b"identity", enc, CompressionLevel::Fast, DecompressionGuardConfig::new()).unwrap_err(), CodecError::UnsupportedEncoding);
            // If client does not accept identity and only asks for a disabled codec, negotiation fails cleanly.
            assert_eq!(negotiate_transcoding(ContentEncoding::Identity, Some(tok), Some(b"text/plain"), Some(2048), &policy).unwrap().action, TranscodeAction::PassThrough(ContentEncoding::Identity));
            let no_id_policy = policy.with_allowed_client(AllowedEncodings::all().with_identity(false));
            assert_eq!(negotiate_transcoding(ContentEncoding::Identity, Some(tok), Some(b"text/plain"), Some(2048), &no_id_policy), Err(CodecError::UnsupportedEncoding));
        }
    }

    #[cfg(feature = "std")]
    {
        use marbhttp_body::codec::{CodecReader, CodecWriter};
        use std::io::{Cursor, Read, Write};

        let mut w = CodecWriter::from_token(Vec::new(), b"identity").unwrap();
        w.write_all(b"std-without-codecs-ok").unwrap();
        let wire = w.finish().unwrap();
        let mut out = Vec::new();
        CodecReader::from_content_encoding(Cursor::new(wire), b"identity").unwrap().read_to_end(&mut out).unwrap();
        assert_eq!(out, b"std-without-codecs-ok");

        for (enc, tok) in [(ContentEncoding::Gzip, b"gzip".as_slice()), (ContentEncoding::Br, b"br"), (ContentEncoding::Zstd, b"zstd")] {
            if !enc.is_supported() {
                assert_eq!(CodecWriter::from_token(Vec::<u8>::new(), tok).unwrap_err(), CodecError::UnsupportedEncoding);
                assert_eq!(CodecReader::from_content_encoding(Cursor::new(b"".as_slice()), tok).unwrap_err(), CodecError::UnsupportedEncoding);
                assert_eq!(CodecReader::encode_from_token(Cursor::new(b"".as_slice()), tok).unwrap_err(), CodecError::UnsupportedEncoding);
            }
        }
    }
}

#[cfg(all(feature = "deflate", feature = "brotli", feature = "zstd"))]
#[test]
fn transcode_stacked_multi_headers_single_guard_and_streaming_reset() {
    extern crate alloc;
    use crate::common::codec::codec_all;
    use alloc::vec::Vec;
    use marbhttp_body::codec::{negotiate_transcoding_headers, CodecError, CompressionLevel, ContentEncoding, ContentTranscoder, DecompressionGuardConfig, StreamCodec, TranscodeAction, TranscodePolicy};
    use marbhttp_header_secure::HeaderMap;

    // 1. Multiple separate Content-Encoding headers negotiate stacked transcode without Vec joining.
    let mut req = HeaderMap::new();
    req.append(b"accept-encoding", b"zstd").unwrap();
    let mut resp = HeaderMap::new();
    resp.append(b"content-encoding", b"gzip").unwrap();
    resp.append(b"content-encoding", b"br").unwrap();
    let policy = TranscodePolicy::new().with_allow_stacked_transcode(true);
    let dec = negotiate_transcoding_headers(Some(200), Some(&req), &resp, &policy).unwrap();
    assert_eq!(dec.plan.action, TranscodeAction::Transcode { from: ContentEncoding::Br, to: ContentEncoding::Zstd });
    assert_eq!(dec.guard_reason, None);

    // 2. ContentTranscoder::from_header_with_guard enforces bomb limits without double-wrapping
    // and streams cleanly across small chunks + reset().
    let payload = b"transcode-streaming-reuse-payload-".repeat(256);
    let gz = codec_all(marbhttp_body::codec::GzipEncoder::new(), &payload).unwrap();
    let guard = DecompressionGuardConfig::new().with_max_output_bytes(payload.len() as u64).with_max_expansion_ratio(0);
    let mut tx = ContentTranscoder::from_header_with_guard(b"gzip", ContentEncoding::Zstd, CompressionLevel::Fast, guard).unwrap();
    for _ in 0..2 {
        let mut out_zstd = Vec::new();
        let mut chunk_out = [0u8; 256];
        for chunk in gz.chunks(31) {
            let mut pos = 0;
            while pos < chunk.len() {
                let p = tx.process(&chunk[pos..], &mut chunk_out, false).unwrap();
                pos += p.consumed;
                out_zstd.extend_from_slice(&chunk_out[..p.produced]);
            }
        }
        loop {
            let p = tx.process(&[], &mut chunk_out, true).unwrap();
            out_zstd.extend_from_slice(&chunk_out[..p.produced]);
            if p.finished {
                break;
            }
        }
        assert_eq!(codec_all(marbhttp_body::codec::ZstdDecoder::new(), &out_zstd).unwrap(), payload);
        tx.reset();
    }

    // Bomb limit enforced on single-layer from_header_with_guard.
    let tight = DecompressionGuardConfig::new().with_max_output_bytes(64).with_max_expansion_ratio(0);
    let mut tx_bomb = ContentTranscoder::from_header_with_guard(b"gzip", ContentEncoding::Zstd, CompressionLevel::Fast, tight).unwrap();
    let mut scratch = [0u8; 512];
    let mut hit_limit = false;
    let mut pos = 0;
    while pos < gz.len() {
        match tx_bomb.process(&gz[pos..], &mut scratch, false) {
            Ok(p) => pos += p.consumed,
            Err(CodecError::DecompressedTooLarge) => {
                hit_limit = true;
                break;
            }
            Err(e) => panic!("unexpected error: {e:?}"),
        }
    }
    assert!(hit_limit, "expected DecompressedTooLarge");
}

#[cfg(all(feature = "deflate", feature = "brotli", feature = "zstd"))]
#[test]
fn negotiate_transcoding_headers_uses_shared_integrity_digest_predicate() {
    use marbhttp_body::codec::negotiate_transcoding_headers;
    use marbhttp_header_secure::transcode::{is_integrity_digest_header, TranscodeGuardReason, INTEGRITY_DIGEST_HEADERS};
    use marbhttp_header_secure::{HeaderMap, KnownHeader};

    for &hdr in &INTEGRITY_DIGEST_HEADERS {
        assert!(is_integrity_digest_header(hdr));
        let mut req = HeaderMap::new();
        req.insert(KnownHeader::AcceptEncoding, b"zstd").unwrap();
        let mut resp = HeaderMap::new();
        resp.insert(KnownHeader::ContentEncoding, b"gzip, br").unwrap();
        resp.insert(KnownHeader::ContentType, b"application/json").unwrap();
        resp.insert(hdr, b"sha-256=:AAAA:").unwrap();

        let protected = TranscodePolicy::new().with_allow_stacked_transcode(true);
        let d_block = negotiate_transcoding_headers(Some(200), Some(&req), &resp, &protected).unwrap();
        assert!(d_block.plan.is_pass_through());
        assert_eq!(d_block.guard_reason, Some(TranscodeGuardReason::IntegrityDigestProtected));
        assert!(!d_block.strip_integrity_digests);

        let allowed = protected.with_allow_strip_integrity_digests(true);
        let d_strip = negotiate_transcoding_headers(Some(200), Some(&req), &resp, &allowed).unwrap();
        assert!(!d_strip.plan.is_pass_through());
        assert_eq!(d_strip.guard_reason, None);
        assert!(d_strip.strip_integrity_digests);
    }

    assert!(!is_integrity_digest_header(b"x-custom-digest"));
    let mut req = HeaderMap::new();
    req.insert(KnownHeader::AcceptEncoding, b"zstd").unwrap();
    let mut resp = HeaderMap::new();
    resp.insert(KnownHeader::ContentEncoding, b"gzip, br").unwrap();
    resp.insert(b"x-custom-digest".as_slice(), b"sha-256=:BBBB:").unwrap();
    let policy = TranscodePolicy::new().with_allow_stacked_transcode(true);
    let d = negotiate_transcoding_headers(Some(200), Some(&req), &resp, &policy).unwrap();
    assert!(!d.plan.is_pass_through());
    assert!(!d.strip_integrity_digests);
}

#[cfg(all(feature = "std", feature = "deflate"))]
#[test]
fn codec_reader_read_vectored_preserves_bytes_on_error_and_handles_empty_slices() {
    use marbhttp_body::codec::{CodecError, CodecReader, GzipDecoder, GzipEncoder};
    use std::io::{Cursor, ErrorKind, IoSliceMut, Read};

    let gz = crate::common::codec::codec_all(GzipEncoder::new(), b"hello").unwrap();
    assert!(gz.len() > 8);

    // 1. Underlying I/O error on slice 1 after slice 0 already received decoded bytes:
    //    chunk 0 holds the full deflate block plus 2 bytes of the 8-byte gzip trailer,
    //    so slice 0 decodes b"hello" while leaving 2 buffered bytes that force slice 1
    //    to enter step_read and trigger refill() -> ConnectionReset.
    let split = gz.len() - 6;
    let steps = vec![Ok(gz[..split].to_vec()), Err(std::io::Error::new(ErrorKind::ConnectionReset, "peer reset"))];
    let mut r_io = CodecReader::<_, _, 256>::new(crate::common::io::ScriptedReader::new(steps), GzipDecoder::new());
    let (mut s0, mut s1) = ([0u8; 5], [0u8; 16]);
    let n = r_io.read_vectored(&mut [IoSliceMut::new(&mut s0), IoSliceMut::new(&mut s1)]).unwrap();
    assert_eq!(n, 5);
    assert_eq!(&s0, b"hello");
    // All-empty vectored read must not consume or lose the deferred I/O error.
    assert_eq!(r_io.read_vectored(&mut [IoSliceMut::new(&mut [])]).unwrap(), 0);
    let err = r_io.read(&mut s1).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ConnectionReset);

    // Same deferred I/O error path verified via a subsequent read_vectored call.
    let steps2 = vec![Ok(gz[..split].to_vec()), Err(std::io::Error::new(ErrorKind::BrokenPipe, "broken pipe"))];
    let mut r_io2 = CodecReader::<_, _, 256>::new(crate::common::io::ScriptedReader::new(steps2), GzipDecoder::new());
    let (mut a0, mut a1) = ([0u8; 5], [0u8; 16]);
    assert_eq!(r_io2.read_vectored(&mut [IoSliceMut::new(&mut a0), IoSliceMut::new(&mut a1)]).unwrap(), 5);
    assert_eq!(&a0, b"hello");
    let err2 = r_io2.read_vectored(&mut [IoSliceMut::new(&mut a1)]).unwrap_err();
    assert_eq!(err2.kind(), ErrorKind::BrokenPipe);

    // 2. Corrupt-stream codec error (bad gzip trailer ISIZE) on slice 1 preserves slice 0 bytes.
    let mut corrupt_gz = gz.clone();
    *corrupt_gz.last_mut().unwrap() ^= 0xFF;
    let mut r_corrupt = CodecReader::<_, _, 256>::new(Cursor::new(corrupt_gz), GzipDecoder::new());
    let (mut c0, mut c1) = ([0u8; 3], [0u8; 16]);
    assert_eq!(r_corrupt.read_vectored(&mut [IoSliceMut::new(&mut c0), IoSliceMut::new(&mut c1)]).unwrap(), 3);
    assert_eq!(&c0, b"hel");
    let cerr = r_corrupt.read(&mut c1).unwrap_err();
    crate::common::io::assert_io_err(&cerr, ErrorKind::InvalidData, &CodecError::LengthMismatch);
    // Sticky codec error remains latched on subsequent read_vectored calls.
    let cerr2 = r_corrupt.read_vectored(&mut [IoSliceMut::new(&mut c1)]).unwrap_err();
    crate::common::io::assert_io_err(&cerr2, ErrorKind::InvalidData, &CodecError::LengthMismatch);

    // 3. Truncated stream (UnexpectedEof) on slice 1 preserves slice 0 bytes.
    let trunc_gz = gz[..gz.len() - 4].to_vec();
    let mut r_trunc = CodecReader::<_, _, 256>::new(Cursor::new(trunc_gz), GzipDecoder::new());
    let (mut t0, mut t1) = ([0u8; 5], [0u8; 16]);
    assert_eq!(r_trunc.read_vectored(&mut [IoSliceMut::new(&mut t0), IoSliceMut::new(&mut t1)]).unwrap(), 5);
    assert_eq!(&t0, b"hello");
    let terr = r_trunc.read_vectored(&mut [IoSliceMut::new(&mut t1)]).unwrap_err();
    crate::common::io::assert_io_err(&terr, ErrorKind::UnexpectedEof, &CodecError::UnexpectedEof);

    // 4. Empty IoSliceMut entries (all-empty, leading, interleaved) do not cause false EOF,
    //    drop bytes, or trigger extra underlying reads when total > 0.
    struct CountingReader<R> {
        inner: R,
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }
    impl<R: Read> Read for CountingReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.read(buf)
        }
    }
    let payload = b"vectored-empty-slices-check!";
    let gz_full = crate::common::codec::codec_all(GzipEncoder::new(), payload).unwrap();
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let r_steps = vec![Ok(gz_full)];
    let mut r_emp = CodecReader::<_, _, 256>::new(CountingReader { inner: crate::common::io::ScriptedReader::new(r_steps), calls: calls.clone() }, GzipDecoder::new());
    assert_eq!(r_emp.read_vectored(&mut []).unwrap(), 0);
    assert_eq!(r_emp.read_vectored(&mut [IoSliceMut::new(&mut []), IoSliceMut::new(&mut [])]).unwrap(), 0);
    assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 0);

    let mut out = Vec::new();
    let (mut e0, mut p0, mut e1, mut p1, mut e2) = ([0u8; 0], [0u8; 8], [0u8; 0], [0u8; 64], [0u8; 0]);
    let got = r_emp.read_vectored(&mut [IoSliceMut::new(&mut e0), IoSliceMut::new(&mut p0), IoSliceMut::new(&mut e1), IoSliceMut::new(&mut p1), IoSliceMut::new(&mut e2)]).unwrap();
    assert!(got >= 8);
    assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1, "must not issue an extra underlying read once total > 0");
    let first = got.min(p0.len());
    out.extend_from_slice(&p0[..first]);
    if got > first {
        out.extend_from_slice(&p1[..got - first]);
    }
    r_emp.read_to_end(&mut out).unwrap();
    assert_eq!(out.as_slice(), payload);
}
