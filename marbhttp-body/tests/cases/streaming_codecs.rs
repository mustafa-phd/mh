//! Integration tests for streaming writers, NDJSON/RFC 7464 JSON-seq, compression/decompression
//! codecs with bomb guards, BodyReader/ReadBody/BodyStreamReader, and multipart builders/guards.

#[cfg(feature = "alloc")]
extern crate alloc;

use marbhttp_body::codec::{adler32_update, crc32_update, BoundedDecoder, CodecError, DecompressionGuard, DecompressionGuardConfig, IdentityCodec, StreamCodec};
use marbhttp_body::multipart::{extract_multipart_boundary, ContentDisposition, FieldRule, MultipartConfig, MultipartDecoder, MultipartError, MultipartFieldRules, MultipartStep};
use marbhttp_body::ndjson::{NdjsonConfig, NdjsonDecoder, NdjsonEncoder, NdjsonError, NdjsonFormat, NdjsonStep};
use marbhttp_body::SliceSink;

fn drive_mp(wire: &[u8], mut step_fn: impl FnMut(&[u8]) -> Result<MultipartStep<'_>, MultipartError>) -> Result<(usize, usize), MultipartError> {
    let (mut pos, mut parts, mut body_bytes) = (0usize, 0usize, 0usize);
    while pos < wire.len() {
        match step_fn(&wire[pos..])? {
            MultipartStep::PartStart { consumed } => {
                parts += 1;
                pos += consumed;
            }
            MultipartStep::Body { data, consumed } => {
                body_bytes += data.len();
                pos += consumed;
            }
            MultipartStep::Done { .. } => break,
            MultipartStep::Incomplete { consumed } => {
                pos += consumed;
                if consumed == 0 {
                    break;
                }
            }
            MultipartStep::Header { consumed, .. } | MultipartStep::HeadersEnd { consumed } | MultipartStep::PartEnd { consumed } => pos += consumed,
        }
    }
    Ok((parts, body_bytes))
}

#[cfg(any(feature = "deflate", all(feature = "std", any(feature = "brotli", feature = "zstd"))))]
use crate::common::codec::codec_all;
#[cfg(feature = "deflate")]
use crate::common::codec::{run_codec_chunked, BOMB, G1};

#[test]
fn crc32_adler32_identity_codec_and_decompression_guard_no_std() {
    assert_eq!((crc32_update(0, b"123456789"), crc32_update(crc32_update(0, b"1234"), b"56789")), (0xCBF4_3926, 0xCBF4_3926));
    assert_eq!((adler32_update(1, b"Wikipedia"), adler32_update(adler32_update(1, b"Wiki"), b"pedia")), (0x11E6_0398, 0x11E6_0398));

    let mut codec = BoundedDecoder::new(IdentityCodec::new(), DecompressionGuardConfig::new().with_max_output_bytes(10));
    let mut out = [0u8; 4];
    let p1 = codec.process(b"hello world", &mut out, false).unwrap();
    assert_eq!((p1.consumed, p1.produced, p1.finished, &out[..p1.produced]), (4, 4, false, b"hell".as_slice()));
    let p2 = codec.process(b"o world", &mut out, false).unwrap();
    assert_eq!((p2.consumed, p2.produced, p2.finished, &out[..p2.produced]), (4, 4, false, b"o wo".as_slice()));
    assert_eq!(codec.process(b"rld", &mut out, true), Err(CodecError::DecompressedTooLarge));

    let mut guard = DecompressionGuard::new(DecompressionGuardConfig::new().with_max_output_bytes(100_000).with_max_expansion_ratio(10).with_ratio_grace_bytes(64));
    assert!(guard.record(1, 64).is_ok() && guard.record(0, 10).is_ok());
    assert_eq!((guard.record(0, 1), guard.latched_error(), guard.record(1000, 1)), (Err(CodecError::ExpansionRatioExceeded), Some(CodecError::ExpansionRatioExceeded), Err(CodecError::ExpansionRatioExceeded)));
    guard.reset();
    assert!(guard.latched_error().is_none() && guard.record(10, 100).is_ok());

    let mut bd = BoundedDecoder::new(IdentityCodec::new(), DecompressionGuardConfig::new().with_max_output_bytes(4));
    let mut out8 = [0u8; 8];
    assert_eq!((bd.process(b"12345", &mut out8, false), bd.process(b"a", &mut out8, false)), (Err(CodecError::DecompressedTooLarge), Err(CodecError::DecompressedTooLarge)));
    bd.reset();
    assert_eq!((bd.process(b"ok", &mut out8, true).unwrap().produced, bd.process(b"x", &mut out8, true)), (2, Err(CodecError::AlreadyFinished)));
}

#[test]
fn ndjson_and_json_seq_no_std_streaming_bom_and_all_errors() {
    let wire = b"\xEF\xBB\xBF{\"a\":1}\r\n\n{\"b\":2}\n{\"c\":3}";
    let (mut dec, mut pos, mut recs, mut idx) = (NdjsonDecoder::new(NdjsonConfig::new().with_allow_trailing_without_lf(true)), 0, [b"".as_slice(); 3], 0);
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
    assert_eq!((idx, recs), (3, [b"{\"a\":1}".as_slice(), b"{\"b\":2}".as_slice(), b"{\"c\":3}".as_slice()]));

    // BOM-only line emits empty record in both full and 1-byte streaming modes.
    let bom_wire = b"\xEF\xBB\xBF\n\n{\"ok\":true}\n";
    for step_sz in [bom_wire.len(), 1] {
        let (mut d, mut start, mut end, mut n) = (NdjsonDecoder::new(NdjsonConfig::new().with_skip_empty_lines(true)), 0, 0, 0);
        let expected: [&[u8]; 2] = [b"", b"{\"ok\":true}"];
        while end < bom_wire.len() {
            end = (end + step_sz).min(bom_wire.len());
            loop {
                match d.step(&bom_wire[start..end]).unwrap() {
                    NdjsonStep::Record { data, consumed } => {
                        assert_eq!(data, expected[n]);
                        n += 1;
                        start += consumed;
                    }
                    NdjsonStep::Incomplete { consumed } => {
                        start += consumed;
                        break;
                    }
                }
            }
        }
        assert_eq!(n, 2);
    }

    // RFC 7464 JSON Text Sequences
    let (mut buf, mut enc) = ([0u8; 64], NdjsonEncoder::new(NdjsonFormat::JsonSeq));
    let mut sink = SliceSink::new(&mut buf);
    enc.write_record(b"{\"k\":1}", &mut sink).unwrap();
    enc.write_record(b"{\"k\":2}", &mut sink).unwrap();
    let bad_nl = enc.write_record(b"bad\nline", &mut sink);
    let bad_rs = enc.write_record(b"bad\x1Ers", &mut sink);
    assert_eq!((sink.as_slice(), bad_nl, bad_rs), (b"\x1E{\"k\":1}\n\x1E{\"k\":2}\n".as_slice(), Err(NdjsonError::InvalidRecord), Err(NdjsonError::InvalidRecord)));
    let mut sdec = NdjsonDecoder::new(NdjsonConfig::json_seq());
    assert_eq!(
        (sdec.step(sink.as_slice()), sdec.step(&sink.as_slice()[9..]), sdec.finish_eof(b"")),
        (Ok(NdjsonStep::Record { data: b"{\"k\":1}", consumed: 9 }), Ok(NdjsonStep::Record { data: b"{\"k\":2}", consumed: 9 }), Ok(None))
    );

    for (cfg, input, err) in [
        (NdjsonConfig::json_seq(), b"{\"no_rs\":1}\n".as_slice(), NdjsonError::MissingRecordSeparator),
        (NdjsonConfig::json_seq(), b"\x1E{\"a\":\x1E1}\n", NdjsonError::InvalidRecord),
        (NdjsonConfig::new().with_max_record_bytes(4), b"12345\n", NdjsonError::RecordTooLarge),
        (NdjsonConfig::new().with_require_utf8(true), b"ok\xFF\n", NdjsonError::InvalidUtf8),
    ] {
        let mut d = NdjsonDecoder::new(cfg);
        assert_eq!((d.step(input), d.step(b"ok\n")), (Err(err), Err(err)));
    }
    assert_eq!(NdjsonDecoder::new(NdjsonConfig::json_seq()).finish_eof(b"\x1E{\"trunc\":1}"), Err(NdjsonError::TruncatedRecord));
    let mut dec_cnt = NdjsonDecoder::new(NdjsonConfig::new().with_max_records(1));
    assert_eq!((dec_cnt.step(b"a\nb\n"), dec_cnt.step(b"b\n")), (Ok(NdjsonStep::Record { data: b"a", consumed: 2 }), Err(NdjsonError::TooManyRecords)));
    let mut dec_stream = NdjsonDecoder::new(NdjsonConfig::new().with_max_stream_bytes(5));
    assert_eq!((dec_stream.step(b"ab\n"), dec_stream.step(b"cd\n")), (Ok(NdjsonStep::Record { data: b"ab", consumed: 3 }), Err(NdjsonError::StreamTooLarge)));
    let utf8_line = "{\"s\":\"héllo 🚀\"}\n".as_bytes();
    assert_eq!(NdjsonDecoder::new(NdjsonConfig::new().with_require_utf8(true)).step(utf8_line), Ok(NdjsonStep::Record { data: &utf8_line[..utf8_line.len() - 1], consumed: utf8_line.len() }));
    assert_eq!(NdjsonEncoder::ndjson().write_record(b"abc", &mut SliceSink::new(&mut [0u8; 2])), Err(NdjsonError::SinkOverflow));

    // Edge cases: finish_eof with leading BOM, bare BOM, BOM exceeding max_stream_bytes, and embedded LF.
    let mut d_bom_eof = NdjsonDecoder::new(NdjsonConfig::new().with_allow_trailing_without_lf(true));
    assert_eq!(d_bom_eof.finish_eof(b"\xEF\xBB\xBF{\"x\":1}"), Ok(Some(b"{\"x\":1}".as_slice())));
    assert_eq!(d_bom_eof.total_bytes(), 10);
    let mut d_bom_only = NdjsonDecoder::new(NdjsonConfig::new().with_allow_trailing_without_lf(true));
    assert_eq!(d_bom_only.finish_eof(b"\xEF\xBB\xBF"), Ok(None));
    assert_eq!(d_bom_only.total_bytes(), 3);
    let mut d_bom_cr = NdjsonDecoder::new(NdjsonConfig::new().with_allow_trailing_without_lf(true).with_skip_empty_lines(true));
    assert_eq!(d_bom_cr.finish_eof(b"\xEF\xBB\xBF\r"), Ok(Some(b"".as_slice())));
    let mut d_bom_lim = NdjsonDecoder::new(NdjsonConfig::new().with_allow_trailing_without_lf(true).with_max_stream_bytes(2));
    assert_eq!(d_bom_lim.finish_eof(b"\xEF\xBB\xBFa"), Err(NdjsonError::StreamTooLarge));
    let mut d_lf_eof = NdjsonDecoder::new(NdjsonConfig::new().with_allow_trailing_without_lf(true));
    assert_eq!(d_lf_eof.finish_eof(b"{\"a\":1}\n{\"b\":2}"), Err(NdjsonError::InvalidRecord));
}

#[test]
fn json_seq_outbound_mask16_boundaries_and_utf8() {
    let mut buf = [0u8; 128];
    let mut rec = [b'a'; 64];
    for len in [16usize, 24, 31, 32, 48, 64] {
        for &delim in &[b'\n', b'\r', 0x1E] {
            for &pos in &[0usize, 1, 15, 16, 17, 23, 24, 25, 31, 32, 33, 47, 48, 63] {
                if pos >= len {
                    continue;
                }
                rec[..len].fill(b'a');
                rec[pos] = delim;
                let mut enc_u = NdjsonEncoder::new(NdjsonFormat::JsonSeq);
                let mut enc_c = NdjsonEncoder::new(NdjsonConfig::json_seq().with_require_utf8(true));
                let mut s1 = SliceSink::new(&mut buf);
                assert_eq!((enc_u.write_record(&rec[..len], &mut s1), s1.as_slice().len()), (Err(NdjsonError::InvalidRecord), 0));
                let mut s2 = SliceSink::new(&mut buf);
                assert_eq!((enc_c.write_record(&rec[..len], &mut s2), s2.as_slice().len()), (Err(NdjsonError::InvalidRecord), 0));
            }
        }
    }

    // Valid ASCII and valid UTF-8 across 16/24/32-byte boundaries roundtrip cleanly.
    for len in [15usize, 16, 17, 23, 24, 25, 31, 32, 33, 48] {
        rec[..len].fill(b'x');
        if len >= 2 {
            rec[len - 2] = 0xC3;
            rec[len - 1] = 0xA9;
        }
        let mut enc = NdjsonEncoder::new(NdjsonConfig::json_seq().with_require_utf8(true));
        let mut sink = SliceSink::new(&mut buf);
        let n = enc.write_record(&rec[..len], &mut sink).unwrap();
        assert_eq!(n, len + 2);
        let mut dec = NdjsonDecoder::new(NdjsonConfig::json_seq().with_require_utf8(true));
        assert_eq!(dec.step(sink.as_slice()), Ok(NdjsonStep::Record { data: &rec[..len], consumed: n }));
    }

    // Invalid UTF-8 across 16/24/32-byte boundaries is caught by checked encoder and ignored by unchecked.
    for &bad_pos in &[0usize, 15, 16, 17, 23, 24, 31, 32, 47] {
        rec[..48].fill(b'a');
        rec[bad_pos] = 0xFF;
        let mut enc_c = NdjsonEncoder::new(NdjsonConfig::json_seq().with_require_utf8(true));
        let mut enc_u = NdjsonEncoder::new(NdjsonFormat::JsonSeq);
        assert_eq!(enc_c.write_record(&rec[..48], &mut SliceSink::new(&mut buf)), Err(NdjsonError::InvalidUtf8));
        assert_eq!(enc_u.write_record(&rec[..48], &mut SliceSink::new(&mut buf)), Ok(50));
    }

    // Non-ASCII bytes before or after a delimiter in the same or adjacent 16-byte chunk still report InvalidRecord.
    for &(delim_pos, bad_pos) in &[(0usize, 5usize), (10, 5), (15, 14), (16, 20), (20, 2), (24, 31)] {
        for &delim in &[b'\n', b'\r', 0x1E] {
            rec[..48].fill(b'a');
            rec[delim_pos] = delim;
            rec[bad_pos] = 0xFF;
            let mut enc_c = NdjsonEncoder::new(NdjsonConfig::json_seq().with_require_utf8(true));
            assert_eq!(enc_c.write_record(&rec[..48], &mut SliceSink::new(&mut buf)), Err(NdjsonError::InvalidRecord));
        }
    }
}

#[test]
fn multipart_dup_cd_header_into_kmp_fallback_and_rule_cache_aba() {
    let dup = b"--b\r\nContent-Disposition: form-data; name=\"safe\"\r\nContent-Disposition: form-data; name=\"admin\"\r\n\r\nhi\r\n--b--\r\n";
    let mut dec = MultipartDecoder::new(b"b", MultipartConfig::new()).unwrap();
    assert_eq!(drive_mp(dup, |s| dec.step(s)), Err(MultipartError::InvalidContentDisposition));

    let ct = b"multipart/form-data; boundary=\"ab\\-cd\"";
    assert_eq!((extract_multipart_boundary(ct, 70), MultipartDecoder::from_content_type(ct, MultipartConfig::new()).unwrap_err()), (Err(MultipartError::InvalidBoundary), MultipartError::InvalidBoundary));

    let parsed = marbhttp_header_secure::content_disposition::parse_content_disposition(b"form-data; name=\"file\"; filename=\"fallback.txt\"; filename*=UTF-8'en'hello%20%E2%9C%93.txt").unwrap();
    let (mut small, mut ext_buf, mut fn_buf) = ([0u8; 4], [0u8; 64], [0u8; 64]);
    assert_eq!(ContentDisposition::from_header_into(parsed, &mut small), Err(MultipartError::SinkOverflow));
    let cd = ContentDisposition::from_header_into(parsed, &mut ext_buf).unwrap();
    assert_eq!(
        (cd.name, cd.filename, cd.filename_ext, cd.resolved_filename(&mut fn_buf)),
        (Some(b"file".as_slice()), Some(b"fallback.txt".as_slice()), Some(b"UTF-8'en'hello%20%E2%9C%93.txt".as_slice()), Ok(Some("hello \u{2713}.txt")))
    );

    // Adversarial near-miss boundary prefixes trigger KMP fallback across parts and reset.
    let (mut dec_kmp, mut wire, mut w) = (MultipartDecoder::new(b"aaaaaab", MultipartConfig::new()).unwrap(), [0u8; 1024], 0);
    let push = |dst: &mut [u8], pos: &mut usize, src: &[u8]| {
        dst[*pos..*pos + src.len()].copy_from_slice(src);
        *pos += src.len();
    };
    for hdr in [b"--aaaaaab\r\nContent-Disposition: form-data; name=\"p1\"\r\n\r\n".as_slice(), b"\r\n--aaaaaab\r\nContent-Disposition: form-data; name=\"p2\"\r\n\r\n"] {
        push(&mut wire, &mut w, hdr);
        for _ in 0..40 {
            push(&mut wire, &mut w, b"\r\n--aaaaaac");
        }
    }
    push(&mut wire, &mut w, b"\r\n--aaaaaab--\r\n");
    for _ in 0..2 {
        assert_eq!(drive_mp(&wire[..w], |s| dec_kmp.step(s)).unwrap().1, 80 * 11);
        assert!(dec_kmp.is_done());
        dec_kmp.reset();
    }

    // Rule cache ABA in-place mutation enforces updated policy.
    let mut rules_arr = [b"f0".as_slice(), b"f1", b"f2", b"f3", b"f4", b"f5", b"f6", b"f7", b"f8", b"target"].map(FieldRule::new);
    rules_arr[9] = rules_arr[9].with_max_body(64);
    let aba_wire = b"--bnd\r\nContent-Disposition: form-data; name=\"target\"\r\n\r\n0123456789abcdef\r\n--bnd--\r\n";
    let mut dec_aba = MultipartDecoder::new(b"bnd", MultipartConfig::new()).unwrap();
    drive_mp(aba_wire, |s| dec_aba.step_with_rules(s, &MultipartFieldRules::allowlist(&rules_arr))).unwrap();
    dec_aba.finish_eof().unwrap();
    for (rule, err) in [(FieldRule::new(b"target").with_max_body(4), MultipartError::PartBodyTooLarge), (FieldRule::new(b"other"), MultipartError::FieldNotAllowed)] {
        rules_arr[9] = rule;
        dec_aba.reset();
        assert_eq!(drive_mp(aba_wire, |s| dec_aba.step_with_rules(s, &MultipartFieldRules::allowlist(&rules_arr))), Err(err));
    }
}

#[cfg(feature = "alloc")]
mod alloc_tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::drive_mp;
    #[cfg(feature = "deflate")]
    use super::{codec_all, run_codec_chunked as decode_chunked, BOMB, G1};
    #[cfg(feature = "deflate")]
    use marbhttp_body::body::WithTrailers;
    use marbhttp_body::body::{Body, BodyFrame, Collect, Full, IterBody};
    #[cfg(feature = "deflate")]
    use marbhttp_body::codec::{crc32_update, BoundedDecoder, CodecBody, CompressionLevel, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, ZlibDecoder, ZlibEncoder};
    use marbhttp_body::codec::{CodecError, DecompressionGuardConfig, StreamCodec};
    use marbhttp_body::multipart::{
        byteranges_wire_len, collect_multipart_bounded, FieldRule, FormPartSpec, MultipartBodyBuilder, MultipartConfig, MultipartConstraints, MultipartDecoder, MultipartEncoder, MultipartError, MultipartFieldRules,
    };

    #[cfg(feature = "deflate")]
    const Z1: &[u8] =
        &[120, 218, 243, 72, 205, 201, 201, 215, 81, 200, 77, 44, 74, 202, 40, 41, 41, 80, 40, 46, 41, 74, 77, 204, 205, 204, 75, 87, 72, 206, 79, 73, 77, 86, 84, 240, 24, 85, 48, 170, 128, 190, 10, 0, 47, 90, 238, 93];
    #[cfg(feature = "deflate")]
    const RAW2: &[u8] = &[11, 201, 72, 85, 40, 44, 205, 76, 206, 86, 72, 42, 202, 47, 207, 83, 72, 203, 175, 80, 200, 42, 205, 45, 40, 86, 200, 47, 75, 45, 82, 40, 1, 74, 231, 36, 86, 85, 42, 164, 228, 167, 235, 1, 0];
    #[cfg(feature = "deflate")]
    const DYN_RAW: &[u8] = &[
        237, 205, 75, 14, 194, 32, 24, 4, 224, 189, 167, 248, 157, 53, 38, 214, 183, 156, 195, 157, 49, 6, 133, 210, 106, 203, 143, 64, 125, 180, 241, 238, 114, 10, 87, 221, 205, 100, 50, 249, 6, 212, 26, 178, 16, 112,
        170, 53, 144, 80, 141, 175, 20, 4, 146, 178, 17, 242, 136, 82, 197, 148, 107, 111, 2, 207, 180, 241, 57, 58, 62, 199, 164, 113, 18, 104, 163, 205, 143, 67, 101, 232, 209, 213, 215, 59, 93, 2, 191, 28, 149, 252,
        166, 91, 215, 250, 72, 252, 52, 129, 82, 158, 27, 213, 127, 72, 179, 165, 121, 177, 88, 174, 214, 155, 237, 110, 63, 197, 119, 50, 140, 246, 104, 255, 201, 254, 1,
    ];
    #[cfg(feature = "deflate")]
    const GZ_EMPTY: &[u8] = &[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0xFF, 0x03, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];

    #[cfg(feature = "deflate")]
    fn drain_codec_body<B: Body<Data = Vec<u8>, Error = CodecError>>(mut body: B) -> (Vec<u8>, Option<CodecError>) {
        let mut out = Vec::new();
        loop {
            match body.next_frame() {
                Ok(Some(BodyFrame::Data(d))) => out.extend_from_slice(&d),
                Ok(Some(BodyFrame::Trailers(_))) => {}
                Ok(None) => return (out, None),
                Err(e) => return (out, Some(e)),
            }
        }
    }

    #[cfg(feature = "deflate")]
    fn roundtrip<E: StreamCodec, D: StreamCodec>(enc: &mut E, dec: &mut D, payload: &[u8], steps: (usize, usize, usize, usize)) -> Vec<u8> {
        let comp = decode_chunked(enc, payload, steps.0, steps.1).unwrap();
        assert_eq!(decode_chunked(dec, &comp, steps.2, steps.3).unwrap(), payload);
        assert!(enc.is_finished() && dec.is_finished());
        enc.reset();
        dec.reset();
        comp
    }

    #[cfg(feature = "deflate")]
    #[test]
    fn deflate_zlib_gzip_reference_vectors_headers_trailing_and_zero_out_slice() {
        let mut d = DeflateDecoder::new();
        assert_eq!(decode_chunked(&mut d, &[0x01, 0x05, 0x00, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o'], 1, 1).unwrap(), b"hello");
        d.reset();
        assert_eq!(decode_chunked(&mut d, RAW2, 1, 3).unwrap(), b"The quick brown fox jumps over the lazy dog.");
        d.reset();
        assert_eq!(
            decode_chunked(&mut d, DYN_RAW, 1, 7).unwrap(),
            b"{\"id\":1,\"name\":\"alpha\",\"tags\":[\"fast\",\"zero-dep\",\"no_std\"],\"msg\":\"The quick brown fox jumps over the lazy dog 0123456789!\"}\n".repeat(6)
        );
        let exp1 = b"Hello, marbhttp streaming codec! ".repeat(20);
        let (mut z, mut g) = (ZlibDecoder::new(), GzipDecoder::new());
        assert_eq!((decode_chunked(&mut z, Z1, 2, 11).unwrap(), decode_chunked(&mut g, G1, 3, 13).unwrap()), (exp1.clone(), exp1));

        // Gzip with FEXTRA | FNAME | FCOMMENT | FHCRC + corrupted FHCRC check
        let msg = b"The quick brown fox jumps over the lazy dog.";
        let mut hdr = vec![0x1F, 0x8B, 0x08, 0x1E, 0, 0, 0, 0, 0, 255, 3, 0, b'x', b'y', b'z'];
        hdr.extend_from_slice(b"test.txt\0a comment\0");
        let hcrc = (crc32_update(0, &hdr) & 0xFFFF) as u16;
        let full_gz = [hdr.as_slice(), &hcrc.to_le_bytes(), RAW2, &crc32_update(0, msg).to_le_bytes(), &(msg.len() as u32).to_le_bytes()].concat();
        g.reset();
        assert_eq!(decode_chunked(&mut g, &full_gz, 1, 5).unwrap(), msg);
        let mut bad_hcrc = full_gz;
        bad_hcrc[hdr.len()] ^= 0x01;
        assert_eq!(codec_all(GzipDecoder::new(), &bad_hcrc), Err(CodecError::ChecksumMismatch));

        // Corrupt block, checksum, length, unsupported method, unexpected EOF
        d.reset();
        assert_eq!(decode_chunked(&mut d, &[0x07], 1, 16), Err(CodecError::InvalidData));
        let (mut bad_z, mut bad_g) = (Z1.to_vec(), G1.to_vec());
        *bad_z.last_mut().unwrap() ^= 0xFF;
        *bad_g.last_mut().unwrap() ^= 0x01;
        z.reset();
        g.reset();
        assert_eq!((decode_chunked(&mut z, &bad_z, 64, 1024), decode_chunked(&mut g, &bad_g, 64, 1024)), (Err(CodecError::ChecksumMismatch), Err(CodecError::LengthMismatch)));

        let mut big_out = [0u8; 1024];
        let (mut gz_eof, mut def_eof) = (GzipDecoder::new(), DeflateDecoder::new());
        let p_gz = gz_eof.process(&G1[..G1.len() - 3], &mut big_out, true).unwrap();
        let p_def = def_eof.process(&[0x01, 0x05, 0x00, 0xFA, 0xFF, b'h'], &mut big_out, true).unwrap();
        assert!(!p_gz.finished && !p_def.finished);
        assert_eq!(
            (
                gz_eof.process(b"", &mut big_out, true),
                def_eof.process(b"", &mut big_out, true),
                GzipDecoder::new().process(&[0x1F, 0x8B, 0x09, 0x00, 0, 0, 0, 0, 0, 0], &mut big_out, true),
                ZlibDecoder::new().process(&[0x79, 0x01], &mut big_out, true),
            ),
            (Err(CodecError::UnexpectedEof), Err(CodecError::UnexpectedEof), Err(CodecError::UnsupportedMethod), Err(CodecError::UnsupportedMethod))
        );

        // Trailing bytes after DeflateDecoder done & zero-byte output slice regression
        let comp = codec_all(DeflateEncoder::new(), b"hello deflate world").unwrap();
        let (mut dd, mut out64) = (DeflateDecoder::new(), [0u8; 64]);
        let p = dd.process(&comp, &mut out64, true).unwrap();
        assert!(p.finished && &out64[..p.produced] == b"hello deflate world");
        assert_eq!((dd.process(b"garbage", &mut out64, true), dd.process(&[], &mut out64, true).unwrap().finished), (Err(CodecError::AlreadyFinished), true));

        fn check_zero_out<C: StreamCodec>(mut dec: C, comp: &[u8], payload: &[u8]) {
            let mut out = [0u8; 128];
            let p0 = dec.process(comp, &mut [], true).unwrap();
            let p1 = dec.process(&comp[p0.consumed..], &mut out, true).unwrap();
            assert!(!p0.finished && p1.finished && &out[..p1.produced] == payload);
        }
        let zp = b"0-byte output slice regression test payload";
        check_zero_out(DeflateDecoder::new(), &codec_all(DeflateEncoder::new(), zp).unwrap(), zp);
        check_zero_out(ZlibDecoder::new(), &codec_all(ZlibEncoder::new(), zp).unwrap(), zp);
        check_zero_out(GzipDecoder::new(), &codec_all(GzipEncoder::new(), zp).unwrap(), zp);
    }

    #[cfg(feature = "deflate")]
    #[test]
    fn gzip_bombs_header_dos_multimember_and_codec_body_trailers_and_trailing() {
        let mut bounded = BoundedDecoder::new(GzipDecoder::new(), DecompressionGuardConfig::new().with_max_output_bytes(1024 * 1024).with_max_expansion_ratio(100).with_ratio_grace_bytes(4096));
        assert_eq!(decode_chunked(&mut bounded, BOMB, 32, 4096), Err(CodecError::ExpansionRatioExceeded));
        let mut bounded2 = BoundedDecoder::new(GzipDecoder::new(), DecompressionGuardConfig::new().with_max_output_bytes(1024).with_max_expansion_ratio(0));
        assert_eq!(decode_chunked(&mut bounded2, BOMB, 32, 4096), Err(CodecError::DecompressedTooLarge));

        let mut out = [0u8; 64];
        for (flag, fill) in [(0x08u8, b'a'), (0x10, b'b')] {
            let mut hdr_dos = vec![0x1F, 0x8B, 0x08, flag, 0, 0, 0, 0, 0, 0xFF];
            hdr_dos.extend(core::iter::repeat_n(fill, 200));
            assert_eq!(GzipDecoder::new().with_max_header_bytes(64).process(&hdr_dos, &mut out, false), Err(CodecError::InvalidData));
        }
        let empty_flood = GZ_EMPTY.repeat(20);
        assert_eq!(decode_chunked(&mut GzipDecoder::new().with_max_header_bytes(64), &empty_flood, empty_flood.len(), 64), Err(CodecError::InvalidData));
        let multi8 = codec_all(GzipEncoder::new(), b"a").unwrap().repeat(8);
        assert_eq!(codec_all(GzipDecoder::new().with_max_header_bytes(64), &multi8), Err(CodecError::InvalidData));

        let multi = [G1, G1].concat();
        let mut gz = GzipDecoder::new();
        assert_eq!(decode_chunked(&mut gz, &multi, 1, 3).unwrap(), b"Hello, marbhttp streaming codec! ".repeat(40));
        assert_eq!(gz.process(b"x", &mut [0u8; 3], true), Err(CodecError::AlreadyFinished));
        let bad_tail = [G1, b"junk"].concat();
        assert_eq!(decode_chunked(&mut GzipDecoder::new(), &bad_tail, bad_tail.len(), 1024), Err(CodecError::InvalidData));

        // CodecBody decompression, trailer preservation, 1-byte streaming, compress+decompress roundtrip, trailing rejection
        let exp1 = b"Hello, marbhttp streaming codec! ".repeat(20);
        let body_with_tr = WithTrailers::new(Full::new(G1), vec![(b"x-digest".to_vec(), b"ok".to_vec())]);
        let mut cb = CodecBody::<_, _, 128>::new(body_with_tr, BoundedDecoder::new(GzipDecoder::new(), DecompressionGuardConfig::new()));
        let (mut body_out, mut got_trailers) = (Vec::new(), None);
        while let Some(frame) = cb.next_frame().unwrap() {
            match frame {
                BodyFrame::Data(c) => body_out.extend_from_slice(&c),
                BodyFrame::Trailers(tr) => got_trailers = Some(tr),
            }
        }
        assert!(cb.is_end_stream() && body_out == exp1 && got_trailers == Some(vec![(b"x-digest".to_vec(), b"ok".to_vec())]));

        let one_byte_chunks: Vec<&[u8]> = G1.chunks(1).collect();
        let cb_1b = CodecBody::<_, _, 64>::new(IterBody::new(one_byte_chunks.into_iter().map(|c| Ok::<_, CodecError>(BodyFrame::<&[u8], ()>::Data(c)))), GzipDecoder::new());
        assert_eq!(drain_codec_body(cb_1b), (exp1, None));

        let payload = b"repeated-json-payload-{\"ok\":true}\n".repeat(500);
        let compressed = Collect::new(CodecBody::<_, _, 512>::new(Full::new(payload.clone()), GzipEncoder::new())).collect().unwrap().body;
        assert!(compressed.len() < payload.len() / 2);
        assert_eq!(Collect::new(CodecBody::<_, _, 512>::new(Full::new(compressed), GzipDecoder::new())).collect().unwrap().body, payload);

        let gz_t = [codec_all(GzipEncoder::new(), b"hello codec body").unwrap().as_slice(), b"TRAILING"].concat();
        let z_t = [codec_all(ZlibEncoder::new(), b"hello codec body").unwrap().as_slice(), b"TRAILING"].concat();
        assert_eq!(drain_codec_body(CodecBody::<_, _, 64>::new(Full::new(gz_t), GzipDecoder::new())).1, Some(CodecError::InvalidData));
        assert_eq!(drain_codec_body(CodecBody::<_, _, 64>::new(Full::new(z_t), ZlibDecoder::new())), (b"hello codec body".to_vec(), Some(CodecError::InvalidData)));
        let two_frame = IterBody::new([Ok::<_, core::convert::Infallible>(BodyFrame::<Vec<u8>, ()>::Data(codec_all(DeflateEncoder::new(), b"part1").unwrap())), Ok(BodyFrame::Data(b"extra".to_vec()))].into_iter());
        assert_eq!(drain_codec_body(CodecBody::<_, _, 64>::new(two_frame, DeflateDecoder::new())).1, Some(CodecError::InvalidData));
    }

    #[cfg(feature = "deflate")]
    #[test]
    fn streaming_encoders_all_levels_dynamic_huffman_stored_fallback_and_crc32_lengths() {
        let mut json = Vec::new();
        let json_rows = if cfg!(debug_assertions) { 200usize } else { 800usize };
        for i in 0..json_rows {
            json.extend_from_slice(alloc::format!("{{\"id\":{i},\"user\":\"alice_{}\",\"active\":true,\"tags\":[\"http\",\"body\",\"codec\"]}}\n", i % 17).as_bytes());
        }
        let rand_len = if cfg!(debug_assertions) { 18_000usize } else { 70_000usize };
        let (mut rand, mut x) = (Vec::with_capacity(rand_len), 0x9e37_79b9_7f4a_7c15u64);
        for _ in 0..rand_len {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            rand.push((x >> 56) as u8);
        }
        let multi_len = if cfg!(debug_assertions) { 70_000usize } else { 150_000usize };
        let multi: Vec<u8> = (0..multi_len).map(|i| b"abcdefghijklmnopqrstuvwxyz0123456789 \n"[(i * 7 + (i >> 6)) % 38]).collect();
        let payloads: [&[u8]; 7] = [b"", b"a", b"ab", b"hello", &json, &rand, &multi];

        for level in [CompressionLevel::None, CompressionLevel::Fast, CompressionLevel::Default] {
            let (mut d_enc, mut d_dec) = (DeflateEncoder::with_level(level), DeflateDecoder::new());
            let (mut z_enc, mut z_dec) = (ZlibEncoder::with_level(level), ZlibDecoder::new());
            let (mut g_enc, mut g_dec) = (GzipEncoder::with_level(level), GzipDecoder::new());
            for (idx, &payload) in payloads.iter().enumerate() {
                let dec_step = if idx <= 3 { 1 } else { 1024 };
                let def = roundtrip(&mut d_enc, &mut d_dec, payload, (4096, 2048, dec_step, 512));
                if level != CompressionLevel::None && idx == 4 {
                    assert!(def.len() < payload.len() / 10);
                }
                if idx == 5 {
                    assert!(def.len() < payload.len() + 256);
                }
                roundtrip(&mut z_enc, &mut z_dec, payload, (3000, 1500, dec_step, 512));
                roundtrip(&mut g_enc, &mut g_dec, payload, (3000, 1500, dec_step, 512));
            }
            // 1-byte I/O streaming check
            let fox = b"The quick brown fox jumps over the lazy dog. The quick brown fox jumps over the lazy dog.";
            roundtrip(&mut g_enc, &mut g_dec, fox, (1, 1, 1, 1));
        }

        // Slicing-by-16 CRC32 boundary lengths (0..=64)
        for len in 0..=64usize {
            let payload: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37).wrapping_add(11)).collect();
            let (mut g_enc, mut g_dec) = (GzipEncoder::with_level(CompressionLevel::Default), GzipDecoder::new());
            roundtrip(&mut g_enc, &mut g_dec, &payload, (7, 64, 5, 32));
        }
    }

    #[test]
    fn multipart_constraints_256_rules_and_body_builder_roundtrips() {
        let mut c = MultipartConstraints::with_capacity(8, 512).with_allowlist_only(true);
        let long_name = [b"a".repeat(260).as_slice(), b"\"\\tail"].concat();
        let escaped_name = [b"a".repeat(260).as_slice(), b"\\\"\\\\tail"].concat();
        c.add_field(&long_name, Some(4));
        let wire_ok = [b"--b\r\nContent-Disposition: form-data; name=\"".as_slice(), &escaped_name, b"\"\r\n\r\n1234\r\n--b--\r\n"].concat();
        let mut dec = MultipartDecoder::new(b"b", MultipartConfig::new()).unwrap();
        drive_mp(&wire_ok, |s| dec.step_with_constraints(s, &c)).unwrap();
        assert!(dec.is_done());
        dec.reset();
        let wire_big = [b"--b\r\nContent-Disposition: form-data; name=\"".as_slice(), &escaped_name, b"\"\r\n\r\n12345\r\n--b--\r\n"].concat();
        assert_eq!(drive_mp(&wire_big, |s| dec.step_with_constraints(s, &c)), Err(MultipartError::PartBodyTooLarge));
        let dup = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nx\r\n--b--\r\n";
        assert_eq!(collect_multipart_bounded(&mut MultipartDecoder::new(b"b", MultipartConfig::new()).unwrap(), dup, 1024), Err(MultipartError::InvalidContentDisposition));

        // 256-rule O(1) MultipartFieldRules via RuleIndex
        let names: Vec<alloc::string::String> = (0..256).map(|i| alloc::format!("field_{i:03}")).collect();
        let rule_vec: Vec<FieldRule<'_>> = names.iter().enumerate().map(|(i, n)| FieldRule::new(n.as_bytes()).with_max_body((i + 1) as u64)).collect();
        let rules = MultipartFieldRules::allowlist(&rule_vec);
        let wire256 = b"--b\r\nContent-Disposition: form-data; name=\"field_000\"\r\n\r\na\r\n--b\r\nContent-Disposition: form-data; name=\"field_255\"\r\n\r\nhello\r\n--b--\r\n";
        let mut mdec = MultipartDecoder::new(b"b", MultipartConfig::new()).unwrap();
        for _ in 0..2 {
            assert_eq!(drive_mp(wire256, |s| mdec.step_with_rules(s, &rules)).unwrap().0, 2);
            assert!(mdec.is_done());
            mdec.reset();
        }
        assert_eq!(drive_mp(b"--b\r\nContent-Disposition: form-data; name=\"field_999\"\r\n\r\nx\r\n--b--\r\n", |s| mdec.step_with_rules(s, &rules)), Err(MultipartError::FieldNotAllowed));

        // MultipartBodyBuilder validation, coalescing, form-data, byteranges, and unknown-size streaming
        let mk_mb = |b| MultipartBodyBuilder::<core::convert::Infallible>::new(b).unwrap();
        let mk_br = |b| MultipartBodyBuilder::<core::convert::Infallible>::byteranges(b).unwrap();
        assert_eq!(mk_mb(b"bnd").byterange_bytes(b"text/plain", 0, 3, 10, b"abcd").unwrap_err(), MultipartError::InvalidRange);
        assert_eq!(mk_br(b"bnd").field(b"a", b"1").unwrap_err(), MultipartError::InvalidField);
        for (end, data) in [(4, b"1234".as_slice()), (2, b"1234")] {
            assert_eq!(mk_br(b"bnd").byterange_bytes(b"text/plain", 0, end, 10, data).unwrap_err(), MultipartError::InvalidRange);
        }
        assert_eq!(mk_br(b"bnd").byterange_stream(b"text/plain", 0, 4, 10, Full::new(b"12")).unwrap_err(), MultipartError::InvalidRange);

        // Coalescing 5 in-memory fields into 1 single Data frame
        let mut coal = (1..=4)
            .fold(mk_mb(b"coalesce-bnd"), |b, i| b.field(alloc::format!("k{i}").as_bytes(), alloc::format!("v{i}").as_bytes()).unwrap())
            .file(b"f1", b"a.txt", Some(b"text/plain"), b"hello")
            .unwrap()
            .build()
            .unwrap();
        let exact = coal.size_hint().exact().unwrap();
        let mut frames = Vec::new();
        while let Some(BodyFrame::Data(d)) = coal.next_frame().unwrap() {
            frames.push(d);
        }
        assert!(frames.len() == 1 && frames[0].len() as u64 == exact && coal.is_end_stream());
        let cparts = MultipartDecoder::new(b"coalesce-bnd", MultipartConfig::new()).unwrap().collect_bounded(&frames[0], 1024).unwrap();
        assert_eq!((cparts.len(), cparts[0].body.as_slice(), cparts[4].body.as_slice()), (5, b"v1".as_slice(), b"hello".as_slice()));

        // Mixed form-data + utf8 + stream_part
        let bnd = b"wave46b-boundary";
        let mut body = mk_mb(bnd)
            .field(b"user", b"alice".to_vec())
            .unwrap()
            .file(b"doc", b"notes.txt", Some(b"text/plain"), b"hello file".to_vec())
            .unwrap()
            .file_utf8(b"intl", "résumé.pdf", Some(b"application/pdf"), b"%PDF".to_vec())
            .unwrap()
            .stream_part(b"chunked", Some(b"data.bin"), Some(b"application/octet-stream"), Full::new(b"streamed-bytes"))
            .unwrap()
            .build()
            .unwrap();
        assert_eq!((body.boundary(), body.content_type().as_str()), (bnd.as_slice(), "multipart/form-data; boundary=wave46b-boundary"));
        let expected_exact = body.size_hint().exact().unwrap();
        let wire = Collect::new(&mut body).collect().unwrap().body;
        assert!(body.is_end_stream() && body.size_hint().exact() == Some(0) && wire.len() as u64 == expected_exact);
        let decoded = MultipartDecoder::new(bnd, MultipartConfig::new()).unwrap().collect_bounded(&wire, 1024).unwrap();
        assert_eq!(decoded.iter().map(|p| p.body.as_slice()).collect::<Vec<_>>(), vec![b"alice".as_slice(), b"hello file", b"%PDF", b"streamed-bytes"]);

        let simple = mk_mb(bnd).field(b"k", b"val".to_vec()).unwrap().file(b"f", b"a.txt", Some(b"text/plain"), b"12345".to_vec()).unwrap().build().unwrap();
        assert_eq!(simple.size_hint().exact(), MultipartEncoder::form_data_wire_len(bnd, &[FormPartSpec::new(b"k", 3), FormPartSpec::new(b"f", 5).with_filename(b"a.txt").with_content_type(b"text/plain")]));

        let rbnd = b"range-b";
        let mut rbody = mk_br(rbnd).byterange_bytes(b"text/plain", 0, 4, 20, b"hello".to_vec()).unwrap().byterange_stream(b"text/plain", 10, 14, 20, Full::new(b"world".as_slice())).unwrap().build().unwrap();
        let exp_rlen = byteranges_wire_len(rbnd, b"text/plain", 20, &[(0, 4), (10, 14)]);
        assert_eq!((rbody.content_type().as_str(), rbody.size_hint().exact()), ("multipart/byteranges; boundary=range-b", exp_rlen));
        assert_eq!(Collect::new(&mut rbody).collect().unwrap().body.len() as u64, exp_rlen.unwrap());

        let iter_body = IterBody::new([Ok::<BodyFrame<Vec<u8>, ()>, core::convert::Infallible>(BodyFrame::Data(b"abc".to_vec())), Ok(BodyFrame::Data(b"def".to_vec()))].into_iter());
        let unsized_mp = mk_mb(rbnd).stream_part(b"s", None, None, iter_body).unwrap().build().unwrap();
        assert!(unsized_mp.size_hint().upper().is_none() && Collect::new(unsized_mp).collect().unwrap().body.windows(6).any(|w| w == b"abcdef"));
    }

    #[test]
    fn content_encoding_decoder_guarded_identity_limits_alloc() {
        use marbhttp_body::body::{Body, Full};
        use marbhttp_body::codec::{CodecBody, ContentEncodingDecoder};

        // Direct ContentEncodingDecoder::from_header_guarded must enforce output limits on identity / empty encodings.
        for hdr in [b"identity".as_slice(), b"".as_slice(), b" , IDENTITY , ".as_slice()] {
            let gcfg = DecompressionGuardConfig::new().with_max_output_bytes(8).with_max_expansion_ratio(0);
            let mut dec = ContentEncodingDecoder::from_header_guarded(hdr, 4, gcfg).unwrap();
            let mut out = [0u8; 32];
            assert_eq!(dec.process(b"0123456789", &mut out, true), Err(CodecError::DecompressedTooLarge));
            assert!(!dec.is_finished());
            assert_eq!(dec.process(b"ok", &mut out, true), Err(CodecError::DecompressedTooLarge));
            dec.reset();
            let p = dec.process(b"01234567", &mut out, true).unwrap();
            assert_eq!((p.consumed, p.produced, p.finished, &out[..p.produced], dec.is_finished()), (8, 8, true, b"01234567".as_slice(), true));

            let mut cbody = CodecBody::<_, _>::new(Full::new(b"0123456789".as_slice()), ContentEncodingDecoder::from_header_guarded(hdr, 4, gcfg).unwrap());
            assert_eq!(cbody.next_frame(), Err(CodecError::DecompressedTooLarge));
            assert_eq!(cbody.next_frame(), Err(CodecError::DecompressedTooLarge));
        }
    }
}

#[cfg(feature = "std")]
mod std_tests {
    #[cfg(feature = "deflate")]
    use std::io::Write;
    use std::io::{Cursor, ErrorKind, Read};

    #[cfg(feature = "deflate")]
    use super::codec_all;
    use crate::common::io::assert_io_err;
    use marbhttp_body::body::{Body, BodyFrame, Empty, Full};
    #[cfg(feature = "deflate")]
    use marbhttp_body::codec::{BoundedDecoder, CodecProgress, CodecWriter, CompressionLevel, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, StreamCodec, ZlibDecoder, ZlibEncoder};
    use marbhttp_body::codec::{CodecError, CodecReader, DecompressionGuardConfig};
    use marbhttp_body::form::{FormConfig, FormDecoder, FormEncoder, FormReader, FormWriter};
    use marbhttp_body::ndjson::{NdjsonConfig, NdjsonDecoder, NdjsonEncoder, NdjsonFormat, NdjsonReader, NdjsonWriter};
    use marbhttp_body::sse::{SseConfig, SseEncoder, SseEvent, SseEventDecoder, SseReader};
    use marbhttp_body::{BodyConfig, BodyError, BodyStreamReader, Framing, LimitedError, ReadBody};

    #[cfg(feature = "deflate")]
    fn read_to_err(mut r: impl Read) -> std::io::Error {
        let mut buf = [0u8; 16];
        loop {
            match r.read(&mut buf) {
                Ok(0) => panic!("expected error"),
                Ok(_) => {}
                Err(e) => return e,
            }
        }
    }

    use crate::common::io::mk_br_cursor as mk_br;

    #[test]
    fn body_reader_direct_read_to_end_cl_chunked_close_and_limit_sync() {
        for size in [128usize, 65_536, 262_144] {
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let mut reader = mk_br::<_, 8192>([payload.as_slice(), b"NEXT_REQUEST"].concat(), Framing::ContentLength(size as u64), BodyConfig::new());
            let mut out = Vec::new();
            assert_eq!((reader.read_to_end(&mut out).unwrap(), out.as_slice(), reader.buffered().is_empty()), (size, payload.as_slice(), true));
            let (mut inner, _) = reader.into_inner();
            let mut tail = Vec::new();
            inner.read_to_end(&mut tail).unwrap();
            assert_eq!(tail, b"NEXT_REQUEST");
        }
        assert_io_err(&mk_br::<_, 8192>(vec![b'x'; 70_000], Framing::ContentLength(100_000), BodyConfig::new()).read_to_end(&mut Vec::new()).unwrap_err(), ErrorKind::InvalidData, &BodyError::Incomplete);

        let mut cwire = [b"400\r\n".as_slice(), &[b'x'; 1024], b"\r\n"].concat().repeat(20);
        cwire.extend_from_slice(b"0\r\nX-Check: ok\r\n\r\nPIPELINED");
        let mut cr = mk_br::<_, 4096>(&cwire, Framing::Chunked, BodyConfig::new().with_max_body(64 * 1024));
        let mut cout = Vec::new();
        assert_eq!(cr.read_to_end(&mut cout).unwrap(), 20 * 1024);
        assert!(cout.iter().all(|&b| b == b'x') && cr.trailers() == [(b"X-Check".to_vec(), b"ok".to_vec())] && cr.into_parts().2 == b"PIPELINED");

        let payload = vec![b'z'; 10_000];
        let mut ok_cd = mk_br::<_, 4096>(&payload, Framing::CloseDelimited, BodyConfig::new().with_max_body(10_000));
        let mut cd_out = Vec::new();
        assert_eq!((ok_cd.read_to_end(&mut cd_out).unwrap(), cd_out.as_slice()), (10_000, payload.as_slice()));
        assert_io_err(&mk_br::<_, 4096>(&payload, Framing::CloseDelimited, BodyConfig::new().with_max_body(9_999)).read_to_end(&mut Vec::new()).unwrap_err(), ErrorKind::InvalidData, &BodyError::BodyTooLarge);

        for (wire, expected_rest) in [(b"a\r\n0123456789\r\n0\r\n\r\n".as_slice(), b"0123456789".as_slice()), (b"4\r\n0123\r\n6\r\n456789\r\n0\r\n\r\n", b"456789")] {
            let mut r = mk_br::<_, 64>(wire, Framing::Chunked, BodyConfig::new());
            assert!(matches!(r.collect_bounded(4).unwrap_err(), LimitedError::LimitExceeded(_)));
            let mut rest = Vec::new();
            r.read_to_end(&mut rest).unwrap();
            assert_eq!(rest, expected_rest);
        }

        // Close-delimited limit recovery must never drop the probed byte (limit > 0 and limit == 0).
        for (limit, expected_rest) in [(4u64, b"456789".as_slice()), (0u64, b"0123456789".as_slice())] {
            let mut r = mk_br::<_, 64>(b"0123456789".as_slice(), Framing::CloseDelimited, BodyConfig::new());
            assert!(matches!(r.collect_bounded(limit).unwrap_err(), LimitedError::LimitExceeded(l) if l.limit == limit));
            let mut rest = Vec::new();
            r.read_to_end(&mut rest).unwrap();
            assert_eq!(rest, expected_rest);
        }

        // CodecReader with guarded ContentEncodingDecoder must enforce output limits on identity / empty encodings.
        for hdr in [b"identity".as_slice(), b"".as_slice(), b" , IDENTITY , ".as_slice()] {
            let gcfg = DecompressionGuardConfig::new().with_max_output_bytes(8).with_max_expansion_ratio(0);
            let mut creader = CodecReader::<_, _>::new(Cursor::new(b"0123456789".as_slice()), marbhttp_body::codec::ContentEncodingDecoder::from_header_guarded(hdr, 4, gcfg).unwrap());
            let err = creader.read_to_end(&mut Vec::new()).unwrap_err();
            assert_io_err(&err, ErrorKind::InvalidData, &CodecError::DecompressedTooLarge);
        }
    }

    #[test]
    fn read_body_size_adapting_multi_frame_and_body_stream_reader() {
        let small = vec![b's'; 512];
        let mut rb = ReadBody::<_, 8192>::new(Cursor::new(small.clone()));
        let BodyFrame::Data(chunk) = rb.next_frame().unwrap().unwrap() else { panic!("expected data frame") };
        assert!(chunk == small && chunk.capacity() <= 1024 && rb.next_frame().unwrap().is_none());

        let big: Vec<u8> = (0..131_072).map(|i| (i % 199) as u8).collect();
        let mut got = Vec::new();
        assert_eq!(BodyStreamReader::new(ReadBody::<_, 8192>::new(Cursor::new(big.clone()))).read_to_end(&mut got).unwrap(), big.len());
        assert_eq!(got, big);

        let (mut g2, mut g3) = (Vec::new(), Vec::new());
        assert_eq!(BodyStreamReader::new(Full::new(b"hello world".as_slice())).read_to_end(&mut g2).unwrap(), 11);
        assert_eq!((g2.as_slice(), BodyStreamReader::new(Empty::<&[u8]>::new()).read_to_end(&mut g3).unwrap(), g3.is_empty()), (b"hello world".as_slice(), 0, true));

        let data = vec![b'q'; 20_000];
        let mut body = ReadBody::<_, 4096>::with_exact_len(Cursor::new(data.clone()), 20_000);
        assert_eq!(body.size_hint().exact(), Some(20_000));
        let (mut collected, mut frames) = (Vec::new(), 0);
        while let Some(BodyFrame::Data(c)) = body.next_frame().unwrap() {
            frames += 1;
            collected.extend_from_slice(&c);
        }
        assert!(frames >= 5 && collected == data && body.is_end_stream());
    }

    #[test]
    fn form_sse_and_ndjson_std_reader_writer_roundtrips() {
        let mut fw = FormEncoder::new().into_writer(Vec::new());
        fw.field(b"user", b"alice smith").unwrap();
        fw.field(b"role", b"a&b=c").unwrap();
        let wire = fw.into_inner();
        assert_eq!(wire, b"user=alice+smith&role=a%26b%3Dc");
        let pairs: Vec<_> = FormReader::<_, _, 4096>::new(Cursor::new(wire), FormDecoder::new(FormConfig::new())).collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(pairs, vec![(b"user".to_vec(), b"alice smith".to_vec()), (b"role".to_vec(), b"a&b=c".to_vec())]);

        let mut batched = FormWriter::new(Vec::new(), FormEncoder::new());
        let n = batched.fields([(b"a".as_slice(), b"hello world".as_slice()), (b"b", b"x+y=z&100%"), (b"c", b"")]).unwrap();
        let bout = batched.into_inner();
        assert_eq!((n, bout.as_slice()), (bout.len(), b"a=hello+world&b=x%2By%3Dz%26100%25&c=".as_slice()));

        let mut sw = SseEncoder::new().into_writer(Vec::new());
        sw.keep_alive().unwrap();
        sw.comment(b"hello").unwrap();
        sw.event(b"update").unwrap();
        sw.id(b"42").unwrap();
        sw.retry(1500).unwrap();
        sw.data(b"line1\nline2").unwrap();
        sw.end_event().unwrap();
        sw.encode_event(&SseEvent { event: Some(b"ping"), data: b"ok", id: None, retry: None, comment: None }).unwrap();
        let events: Vec<_> = SseReader::<_, _, 4096>::new(Cursor::new(sw.into_inner()), SseEventDecoder::new(SseConfig::new())).collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(
            (events.len(), events[0].event.as_slice(), events[0].data.as_slice(), events[0].last_event_id.as_slice(), events[0].retry, events[1].event.as_slice(), events[1].data.as_slice()),
            (2, b"update".as_slice(), b"line1\nline2".as_slice(), b"42".as_slice(), Some(1500), b"ping".as_slice(), b"ok".as_slice())
        );

        for fmt in [NdjsonFormat::Ndjson, NdjsonFormat::JsonSeq] {
            let mut w = NdjsonEncoder::new(fmt).into_writer(Vec::new());
            w.write_record(b"{\"n\":1}").unwrap();
            w.write_record(b"{\"n\":2}").unwrap();
            let cfg = if fmt == NdjsonFormat::Ndjson { NdjsonConfig::new() } else { NdjsonConfig::json_seq() };
            let mut r: NdjsonReader<_> = NdjsonReader::new(Cursor::new(w.into_inner()), NdjsonDecoder::new(cfg));
            let mut out = Vec::new();
            while let Some(rec) = r.next_record().unwrap() {
                out.push(rec);
            }
            assert_eq!(out, vec![b"{\"n\":1}".to_vec(), b"{\"n\":2}".to_vec()]);
        }

        let mut bom_wire = Vec::new();
        let mut bw = NdjsonWriter::new(&mut bom_wire, NdjsonEncoder::new(NdjsonFormat::Ndjson));
        bw.write_record(b"\xEF\xBB\xBF").unwrap();
        bw.write_record(b"{\"k\":1}").unwrap();
        let mut br = NdjsonReader::<_, 256>::new(Cursor::new(&bom_wire), NdjsonDecoder::new(NdjsonConfig::new()));
        assert_eq!((br.next_record().unwrap(), br.next_record().unwrap(), br.next_record().unwrap()), (Some(b"".to_vec()), Some(b"{\"k\":1}".to_vec()), None));
    }

    #[cfg(feature = "deflate")]
    #[test]
    fn codec_reader_writer_bombs_stalled_cap_multimember_and_trailing_bytes() {
        let mut out = Vec::new();
        CodecReader::<_, _>::new(Cursor::new(super::G1), BoundedDecoder::new(GzipDecoder::new(), DecompressionGuardConfig::new())).read_to_end(&mut out).unwrap();
        assert_eq!(out, b"Hello, marbhttp streaming codec! ".repeat(20));

        let mut bomb_r: CodecReader<_, _> = CodecReader::new(Cursor::new(super::BOMB), BoundedDecoder::new(GzipDecoder::new(), DecompressionGuardConfig::new().with_max_expansion_ratio(50).with_ratio_grace_bytes(4096)));
        assert_io_err(&bomb_r.read_to_end(&mut Vec::new()).unwrap_err(), ErrorKind::InvalidData, &CodecError::ExpansionRatioExceeded);

        struct StallingCodec;
        impl StreamCodec for StallingCodec {
            fn process(&mut self, _: &[u8], _: &mut [u8], _: bool) -> Result<CodecProgress, CodecError> {
                Ok(CodecProgress { consumed: 0, produced: 0, finished: false })
            }
            fn is_finished(&self) -> bool {
                false
            }
            fn reset(&mut self) {}
        }
        let err = CodecReader::<_, _, 1024>::new(Cursor::new(vec![0xAAu8; 256 * 1024]), StallingCodec).read_to_end(&mut Vec::new()).unwrap_err();
        assert_io_err(&err, ErrorKind::InvalidData, &CodecError::InvalidData);

        let multi = [super::G1, super::G1].concat();
        let mut dec_out = Vec::new();
        let n = CodecReader::<_, _, 64>::new(Cursor::new(multi), BoundedDecoder::new(GzipDecoder::new(), DecompressionGuardConfig::new())).read_to_end(&mut dec_out).unwrap();
        assert_eq!((n, dec_out), (b"Hello, marbhttp streaming codec! ".repeat(40).len(), b"Hello, marbhttp streaming codec! ".repeat(40)));

        // CodecWriter + CodecReader roundtrip + large payload
        fn rw_rt<E: StreamCodec, D: StreamCodec>(payload: &[u8], chunk_sz: usize, enc: E, dec: D) -> Vec<u8> {
            let mut w = CodecWriter::<_, _, 4096>::new(Vec::new(), enc);
            for chunk in payload.chunks(chunk_sz) {
                w.write_all(chunk).unwrap();
            }
            let comp = w.finish().unwrap();
            let mut dec_buf = Vec::new();
            CodecReader::<_, _, 4096>::new(Cursor::new(&comp), dec).read_to_end(&mut dec_buf).unwrap();
            assert_eq!(dec_buf, payload);
            comp
        }
        let p400 = b"streaming writer payload 0123456789\n".repeat(400);
        assert!(rw_rt(&p400, 37, GzipEncoder::with_level(CompressionLevel::Default), GzipDecoder::new()).len() < p400.len() / 2);
        rw_rt(&p400, p400.len(), ZlibEncoder::with_level(CompressionLevel::Fast), ZlibDecoder::new());
        let big: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 31) ^ (i >> 5)) as u8).collect();
        rw_rt(&big, big.len(), GzipEncoder::new(), GzipDecoder::new());

        // Trailing bytes rejected in read() and read_to_end() across gzip, zlib, deflate
        let payload = b"codec reader trailing bytes check";
        fn check_trailing<D: StreamCodec>(wire: &[u8], dec: impl Fn() -> D) {
            let e1 = CodecReader::<_, _, 4096>::new(Cursor::new(wire), dec()).read_to_end(&mut Vec::new()).unwrap_err();
            let e2 = read_to_err(CodecReader::<_, _, 4096>::new(Cursor::new(wire), dec()));
            for e in [&e1, &e2] {
                assert_io_err(e, ErrorKind::InvalidData, &CodecError::InvalidData);
            }
        }
        let gz = [codec_all(GzipEncoder::new(), payload).unwrap().as_slice(), b"EXTRA"].concat();
        check_trailing(&gz, GzipDecoder::new);
        let z = [codec_all(ZlibEncoder::new(), payload).unwrap().as_slice(), &[0xAA]].concat();
        check_trailing(&z, ZlibDecoder::new);
        let (mut rz_big, mut big_buf) = (CodecReader::<_, _, 4096>::new(Cursor::new(z), ZlibDecoder::new()), [0u8; 128]);
        let n = rz_big.read(&mut big_buf).unwrap();
        assert_eq!(&big_buf[..n], payload);
        assert_io_err(&rz_big.read(&mut big_buf).unwrap_err(), ErrorKind::InvalidData, &CodecError::InvalidData);
        let d = [codec_all(DeflateEncoder::new(), payload).unwrap().as_slice(), &[0xBB]].concat();
        assert_io_err(&CodecReader::<_, _, 4096>::new(Cursor::new(d), DeflateDecoder::new()).read_to_end(&mut Vec::new()).unwrap_err(), ErrorKind::InvalidData, &CodecError::InvalidData);
    }

    #[test]
    fn streaming_error_latching_regressions() {
        use marbhttp_body::ndjson::{NdjsonError, NdjsonReadError};

        #[cfg(feature = "deflate")]
        {
            use marbhttp_body::codec::CodecBody;
            let gz_full = codec_all(GzipEncoder::new(), b"streaming latching regression payload").unwrap();
            let gz_trunc = &gz_full[..gz_full.len() - 4];
            let (gz_trail, mut buf) = ([gz_full.as_slice(), b"EXTRA"].concat(), [0u8; 64]);
            for (wire, kind, expected) in [(gz_trail.as_slice(), ErrorKind::InvalidData, CodecError::InvalidData), (gz_trunc, ErrorKind::UnexpectedEof, CodecError::UnexpectedEof)] {
                let mut cr = CodecReader::<_, _, 64>::new(Cursor::new(wire), GzipDecoder::new());
                while let Ok(n) = cr.read(&mut buf) {
                    assert!(n > 0, "CodecReader returned clean EOF on invalid/truncated stream");
                }
                for _ in 0..3 {
                    assert_io_err(&cr.read(&mut buf).unwrap_err(), kind, &expected);
                }
            }

            let gz_bomb = codec_all(GzipEncoder::new(), &vec![0u8; 4096]).unwrap();
            let cfg = DecompressionGuardConfig::new().with_max_output_bytes(512).with_max_expansion_ratio(0);
            let mut bdec = BoundedDecoder::new(GzipDecoder::new(), cfg);
            assert!(bdec.process(&gz_bomb, &mut [0u8; 1024], true).unwrap_err() == CodecError::DecompressedTooLarge && !bdec.is_finished());
            let mut cr_bomb = CodecReader::<_, _, 64>::new(Cursor::new(gz_bomb), BoundedDecoder::new(GzipDecoder::new(), cfg));
            assert_io_err(&cr_bomb.read_to_end(&mut Vec::new()).unwrap_err(), ErrorKind::InvalidData, &CodecError::DecompressedTooLarge);
            for _ in 0..3 {
                assert_io_err(&cr_bomb.read(&mut buf).unwrap_err(), ErrorKind::InvalidData, &CodecError::DecompressedTooLarge);
            }

            for (wire, expected) in [([gz_full.as_slice(), &[0x99]].concat(), CodecError::InvalidData), (gz_trunc.to_vec(), CodecError::UnexpectedEof)] {
                let mut cb = CodecBody::<_, _, 64>::new(Full::new(wire), GzipDecoder::new());
                while let Ok(Some(BodyFrame::Data(_))) = cb.next_frame() {}
                for _ in 0..3 {
                    assert_eq!(cb.next_frame().unwrap_err(), expected);
                }
            }
        }

        for (wire, cfg, first_ok, expected) in [
            (b"{\"a\":1}\n{\"b\":2}".as_slice(), NdjsonConfig::new().with_allow_trailing_without_lf(false), true, NdjsonError::TruncatedRecord),
            (b"{\"a\":1}\n\xFF\xFE", NdjsonConfig::new().with_require_utf8(true).with_allow_trailing_without_lf(true), true, NdjsonError::InvalidUtf8),
            (b"123456789\n", NdjsonConfig::new().with_max_record_bytes(4), false, NdjsonError::RecordTooLarge),
        ] {
            let mut nr = NdjsonReader::<_, 32>::new(Cursor::new(wire), NdjsonDecoder::new(cfg));
            if first_ok {
                assert_eq!(nr.next_record().unwrap(), Some(b"{\"a\":1}".to_vec()));
            }
            for _ in 0..3 {
                assert!(matches!(nr.next_record(), Err(NdjsonReadError::Ndjson(e)) if e == expected));
            }
        }

        // NdjsonReader::next_record_into_sink with SliceSink / BoundedVecSink / Vec<u8> and clean SinkOverflow recovery.
        {
            use marbhttp_body::{BoundedVecSink, SliceSink};
            let cfg = NdjsonConfig::new().with_allow_trailing_without_lf(true);
            let wire = b"{\"a\":1}\n{\"long\":\"0123456789\"}\n{\"tail\":\"abcdef\"}";
            let mut nr = NdjsonReader::<_, 32>::new(Cursor::new(wire.as_slice()), NdjsonDecoder::new(cfg));

            let mut small = [0u8; 8];
            let mut ss = SliceSink::new(&mut small);
            assert!(nr.next_record_into_sink(&mut ss).unwrap() && ss.as_slice() == b"{\"a\":1}" && nr.decoder().record_count() == 1);

            // Second record overflows 8-byte SliceSink; state must remain clean and uncorrupted.
            assert!(matches!(nr.next_record_into_sink(&mut ss), Err(NdjsonReadError::Ndjson(NdjsonError::SinkOverflow))) && ss.as_slice().is_empty() && nr.decoder().record_count() == 1);

            // Retry with BoundedVecSink (too small, then large enough) recovers the exact same record.
            let mut bvec = Vec::new();
            assert!(matches!(nr.next_record_into_sink(&mut BoundedVecSink::new(&mut bvec, 10)), Err(NdjsonReadError::Ndjson(NdjsonError::SinkOverflow))) && bvec.is_empty() && nr.decoder().record_count() == 1);
            assert!(nr.next_record_into_sink(&mut BoundedVecSink::new(&mut bvec, 32)).unwrap() && bvec == b"{\"long\":\"0123456789\"}" && nr.decoder().record_count() == 2);

            // Final trailing EOF record overflows 8-byte SliceSink; done must NOT latch, retry into Vec succeeds.
            assert!(matches!(nr.next_record_into_sink(&mut ss), Err(NdjsonReadError::Ndjson(NdjsonError::SinkOverflow))) && nr.decoder().record_count() == 2);
            let mut vec_out = b"stale".to_vec();
            assert!(nr.next_record_into(&mut vec_out).unwrap() && vec_out == b"{\"tail\":\"abcdef\"}" && nr.decoder().record_count() == 3 && !nr.next_record_into_sink(&mut ss).unwrap());
        }
    }

    #[test]
    fn codec_reader_read_vectored_preserves_partial_bytes_on_error() {
        use std::cell::Cell;
        use std::io::{self, IoSliceMut};
        use std::rc::Rc;

        use marbhttp_body::codec::{CodecProgress, StreamCodec};

        // 1. Later-slice codec error preserves decoded bytes from earlier slices and latches error for next read.
        struct FailOnSecondCall {
            calls: usize,
            err: Option<CodecError>,
        }
        impl StreamCodec for FailOnSecondCall {
            fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CodecError> {
                self.calls += 1;
                if self.calls == 1 {
                    let n = output.len().min(4);
                    output[..n].copy_from_slice(&b"ABCD"[..n]);
                    // Consume only 1 byte so buffered input remains non-empty for the next IoSliceMut.
                    return Ok(CodecProgress { consumed: input.len().min(1), produced: n, finished: false });
                }
                if let Some(e) = self.err {
                    return Err(e);
                }
                if is_eof {
                    return Ok(CodecProgress { consumed: 0, produced: 0, finished: false });
                }
                Ok(CodecProgress { consumed: 0, produced: 0, finished: false })
            }
            fn is_finished(&self) -> bool {
                false
            }
            fn reset(&mut self) {
                self.calls = 0;
            }
        }

        {
            let mut cr = CodecReader::<_, _, 64>::new(Cursor::new(b"xx".as_slice()), FailOnSecondCall { calls: 0, err: Some(CodecError::InvalidData) });
            let (mut a, mut b) = ([0u8; 4], [0u8; 4]);
            let n = cr.read_vectored(&mut [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)]).unwrap();
            assert_eq!((n, &a), (4, b"ABCD"));
            assert_io_err(&cr.read(&mut b).unwrap_err(), ErrorKind::InvalidData, &CodecError::InvalidData);
            assert_io_err(&cr.read_vectored(&mut [IoSliceMut::new(&mut b)]).unwrap_err(), ErrorKind::InvalidData, &CodecError::InvalidData);
        }

        // 2. Later-slice EOF error (UnexpectedEof) preserves decoded bytes and latches UnexpectedEof for next read.
        {
            let mut cr = CodecReader::<_, _, 64>::new(Cursor::new(b"xx".as_slice()), FailOnSecondCall { calls: 0, err: None });
            let (mut a, mut b) = ([0u8; 4], [0u8; 4]);
            let n = cr.read_vectored(&mut [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)]).unwrap();
            assert_eq!((n, &a), (4, b"ABCD"));
            assert_io_err(&cr.read(&mut b).unwrap_err(), ErrorKind::UnexpectedEof, &CodecError::UnexpectedEof);
            assert_io_err(&cr.read_vectored(&mut [IoSliceMut::new(&mut b)]).unwrap_err(), ErrorKind::UnexpectedEof, &CodecError::UnexpectedEof);
        }

        // 3. Later-slice underlying io::Error preserves decoded bytes and defers the exact io::Error to the next read.
        struct OneChunkThenIoErr {
            reads: Rc<Cell<usize>>,
        }
        impl Read for OneChunkThenIoErr {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n_call = self.reads.get() + 1;
                self.reads.set(n_call);
                match n_call {
                    1 => {
                        let data = b"xy";
                        let n = buf.len().min(data.len());
                        buf[..n].copy_from_slice(&data[..n]);
                        Ok(n)
                    }
                    2 => Err(io::Error::new(ErrorKind::ConnectionReset, "peer reset")),
                    _ => Ok(0),
                }
            }
        }
        {
            let reads = Rc::new(Cell::new(0));
            let mut cr = CodecReader::<_, _, 64>::new(OneChunkThenIoErr { reads: Rc::clone(&reads) }, FailOnSecondCall { calls: 0, err: None });
            let (mut a, mut b) = ([0u8; 4], [0u8; 4]);
            let n = cr.read_vectored(&mut [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)]).unwrap();
            assert_eq!((n, &a, reads.get()), (4, b"ABCD", 2));
            let err = cr.read(&mut b).unwrap_err();
            assert_eq!((err.kind(), err.to_string().as_str(), reads.get()), (ErrorKind::ConnectionReset, "peer reset", 2));
        }

        // 4. Real GzipDecoder cases: guard error (DecompressedTooLarge), corrupt CRC (InvalidData), and truncated stream (UnexpectedEof).
        #[cfg(feature = "deflate")]
        {
            let payload = b"vectored partial progress payload!";
            let gz = codec_all(GzipEncoder::new(), payload).unwrap();

            // 4a. BoundedDecoder limit exceeded on second slice.
            let cfg = DecompressionGuardConfig::new().with_max_output_bytes(8).with_max_expansion_ratio(0);
            let mut cr_lim = CodecReader::<_, _, 64>::new(Cursor::new(gz.as_slice()), BoundedDecoder::new(GzipDecoder::new(), cfg));
            let (mut a, mut b) = ([0u8; 8], [0u8; 16]);
            let n = cr_lim.read_vectored(&mut [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)]).unwrap();
            assert_eq!((n, &a[..]), (8, &payload[..8]));
            assert_io_err(&cr_lim.read(&mut b).unwrap_err(), ErrorKind::InvalidData, &CodecError::DecompressedTooLarge);

            // 4b. Corrupt gzip CRC detected on second slice after first slice decoded plaintext.
            let mut gz_bad_crc = gz.clone();
            let crc_idx = gz_bad_crc.len() - 8;
            gz_bad_crc[crc_idx] ^= 0xFF;
            let mut cr_crc = CodecReader::<_, _, 64>::new(Cursor::new(gz_bad_crc.as_slice()), GzipDecoder::new());
            let (mut a, mut b) = ([0u8; 16], [0u8; 64]);
            let n = cr_crc.read_vectored(&mut [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)]).unwrap();
            assert!(n >= 16 && a[..] == payload[..16]);
            let mut rest = Vec::new();
            let err = cr_crc.read_to_end(&mut rest).unwrap_err();
            assert_io_err(&err, ErrorKind::InvalidData, &CodecError::ChecksumMismatch);

            // 4c. Truncated gzip stream hits UnexpectedEof on second slice after first slice decoded plaintext.
            let gz_trunc = &gz[..gz.len() - 4];
            let mut cr_eof = CodecReader::<_, _, 64>::new(Cursor::new(gz_trunc), GzipDecoder::new());
            let (mut a, mut b) = ([0u8; 16], [0u8; 64]);
            let n = cr_eof.read_vectored(&mut [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)]).unwrap();
            assert!(n >= 16 && a[..] == payload[..16]);
            let mut rest = Vec::new();
            let err = cr_eof.read_to_end(&mut rest).unwrap_err();
            assert_io_err(&err, ErrorKind::UnexpectedEof, &CodecError::UnexpectedEof);
        }
    }

    #[test]
    fn codec_reader_read_vectored_empty_buffers_skip_trailing_eof_probe() {
        use std::cell::Cell;
        use std::io::{self, IoSliceMut};
        use std::rc::Rc;

        use marbhttp_body::codec::{CodecProgress, StreamCodec};

        struct CountingTrailingReader {
            data: &'static [u8],
            pos: usize,
            reads: Rc<Cell<usize>>,
        }
        impl Read for CountingTrailingReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.reads.set(self.reads.get() + 1);
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                let take = buf.len().min(self.data.len() - self.pos);
                buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
                self.pos += take;
                Ok(take)
            }
        }
        struct SingleByteDoneCodec {
            done: bool,
        }
        impl StreamCodec for SingleByteDoneCodec {
            fn process(&mut self, input: &[u8], output: &mut [u8], _is_eof: bool) -> Result<CodecProgress, CodecError> {
                if self.done {
                    return Ok(CodecProgress { consumed: 0, produced: 0, finished: true });
                }
                if input.is_empty() || output.is_empty() {
                    return Ok(CodecProgress { consumed: 0, produced: 0, finished: false });
                }
                output[0] = input[0];
                self.done = true;
                Ok(CodecProgress { consumed: 1, produced: 1, finished: true })
            }
            fn is_finished(&self) -> bool {
                self.done
            }
            fn reset(&mut self) {
                self.done = false;
            }
        }

        // 1. Finished stream with trailing byte buffered: empty read_vectored must not probe or latch trailing error.
        let reads = Rc::new(Cell::new(0));
        let mut cr = CodecReader::<_, _, 64>::new(CountingTrailingReader { data: b"A!", pos: 0, reads: Rc::clone(&reads) }, SingleByteDoneCodec { done: false });
        let mut one = [0u8; 1];
        assert_eq!(cr.read(&mut one).unwrap(), 1);
        assert_eq!((&one, reads.get()), (b"A", 1));

        assert_eq!(cr.read_vectored(&mut []).unwrap(), 0);
        assert_eq!(cr.read_vectored(&mut [IoSliceMut::new(&mut []), IoSliceMut::new(&mut [])]).unwrap(), 0);
        assert_eq!(cr.read(&mut []).unwrap(), 0);
        assert_eq!(reads.get(), 1);

        // Non-empty vectored read probes trailing EOF and latches InvalidData.
        assert_io_err(&cr.read_vectored(&mut [IoSliceMut::new(&mut one)]).unwrap_err(), ErrorKind::InvalidData, &CodecError::InvalidData);
        // Once latched, empty vectored reads match read(&mut []) by returning the latched error.
        assert_io_err(&cr.read_vectored(&mut []).unwrap_err(), ErrorKind::InvalidData, &CodecError::InvalidData);
        assert_io_err(&cr.read_vectored(&mut [IoSliceMut::new(&mut [])]).unwrap_err(), ErrorKind::InvalidData, &CodecError::InvalidData);
        assert_io_err(&cr.read(&mut []).unwrap_err(), ErrorKind::InvalidData, &CodecError::InvalidData);

        // 2. Finished stream with clean underlying reader not yet at EOF: empty read_vectored must not issue a probe read.
        let clean_reads = Rc::new(Cell::new(0));
        let mut cr_clean = CodecReader::<_, _, 64>::new(CountingTrailingReader { data: b"Z", pos: 0, reads: Rc::clone(&clean_reads) }, SingleByteDoneCodec { done: false });
        assert_eq!(cr_clean.read(&mut one).unwrap(), 1);
        assert_eq!((&one, clean_reads.get()), (b"Z", 1));
        assert_eq!(cr_clean.read_vectored(&mut []).unwrap(), 0);
        assert_eq!(cr_clean.read_vectored(&mut [IoSliceMut::new(&mut []), IoSliceMut::new(&mut [])]).unwrap(), 0);
        assert_eq!(clean_reads.get(), 1);
        assert_eq!(cr_clean.read_vectored(&mut [IoSliceMut::new(&mut one)]).unwrap(), 0);
        assert_eq!(clean_reads.get(), 2);
    }
}

#[cfg(feature = "deflate")]
#[test]
fn deflate_streaming_incremental_freqs_reset_and_huffman_clamping() {
    use marbhttp_body::codec::{CompressionLevel, DeflateDecoder, DeflateEncoder};

    // 1. Streaming many small chunks across block flushes + window slide + reset/reuse.
    let payload: alloc::vec::Vec<u8> = (0..90_000usize).map(|i| if i % 17 < 12 { b'a' + (i % 13) as u8 } else { ((i * 31) ^ (i >> 3)) as u8 }).collect();
    let mut enc = DeflateEncoder::with_level(CompressionLevel::Default);
    for _ in 0..2 {
        let wire = run_codec_chunked(&mut enc, &payload, 317, 512).unwrap();
        let decoded = codec_all(DeflateDecoder::new(), &wire).unwrap();
        assert_eq!(decoded, payload);
        enc.reset();
    }

    // 2. Fibonacci-skewed symbol frequencies forcing Moffat-Katajainen Huffman depth > 15 clamping,
    //    plus 1-symbol, 2-symbol, and 256-symbol dynamic blocks.
    let mut skewed = alloc::vec::Vec::new();
    let (mut a, mut b) = (1usize, 1usize);
    for sym in 0..22u8 {
        for _ in 0..a {
            skewed.push(sym);
            skewed.push(sym ^ 0x80);
        }
        let next = a + b;
        a = b;
        b = next.min(2048);
    }
    let all_256: alloc::vec::Vec<u8> = (0..1024usize).map(|i| (i & 0xFF) as u8).collect();
    for sample in [alloc::vec![b'Z'; 4096], b"AB".repeat(2048), skewed, all_256] {
        let wire = codec_all(DeflateEncoder::with_level(CompressionLevel::Default), &sample).unwrap();
        let decoded = codec_all(DeflateDecoder::new(), &wire).unwrap();
        assert_eq!(decoded, sample);
    }
}

fn ref_crc32(mut crc: u32, data: &[u8]) -> u32 {
    crc = !crc;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 { 0xEDB8_8320 ^ (crc >> 1) } else { crc >> 1 };
        }
    }
    !crc
}

#[test]
fn crc32_parallel_slice_by_4_matches_reference_across_lengths_and_splits() {
    let mut data = [0u8; 8192];
    let mut state = 0x9E37_79B9u32;
    for b in &mut data {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        *b = (state >> 24) as u8;
    }

    // Exhaustive lengths 0..=2100 plus superblock boundary lengths up to 8192.
    let mut ref_crc = 0u32;
    for len in 0..=2100usize {
        if len > 0 {
            ref_crc = ref_crc32(ref_crc, &data[len - 1..len]);
        }
        assert_eq!(crc32_update(0, &data[..len]), ref_crc, "mismatch at len={len}");
    }
    for len in [2559, 2560, 2561, 4095, 4096, 4097, 6143, 6144, 6145, 8191, 8192] {
        assert_eq!(crc32_update(0, &data[..len]), ref_crc32(0, &data[..len]), "mismatch at len={len}");
        assert_eq!(crc32_update(0x1234_5678, &data[..len]), ref_crc32(0x1234_5678, &data[..len]), "seeded mismatch at len={len}");
    }

    // Arbitrary multi-chunk streaming splits must match one-shot reference.
    let expected_full = ref_crc32(0, &data);
    for split in [1usize, 3, 7, 17, 511, 512, 513, 1024, 2047, 2048, 2049, 3001] {
        let running = data.chunks(split).fold(0u32, crc32_update);
        assert_eq!(running, expected_full, "streaming mismatch at split={split}");
    }
}

#[cfg(feature = "deflate")]
#[test]
fn deflate_gzip_zlib_oneshot_reuse_mixed_sizes_and_empty_non_eof() {
    use marbhttp_body::codec::{CompressionLevel, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, ZlibDecoder, ZlibEncoder};

    fn make_payload(len: usize, seed: u8) -> alloc::vec::Vec<u8> {
        (0..len).map(|i| if i % 11 < 7 { b'a' + ((i + usize::from(seed)) % 19) as u8 } else { ((i * 29) ^ usize::from(seed)) as u8 }).collect()
    }
    fn check_reuse<E: StreamCodec, D: StreamCodec>(enc: &mut E, dec: &mut D, sizes: &[usize], seed_off: u8) {
        for (idx, &sz) in sizes.iter().enumerate() {
            let payload = make_payload(sz, idx as u8 + seed_off);
            let wire = run_codec_chunked(enc, &payload, payload.len().max(1), 8192).unwrap();
            assert_eq!(run_codec_chunked(dec, &wire, 4096, 8192).unwrap(), payload, "roundtrip failed at step {idx} len={sz}");
            enc.reset();
            dec.reset();
        }
    }

    let sizes: &[usize] = if cfg!(debug_assertions) { &[0, 2, 128, 512, 2048, 16_384, 65_535, 70_000, 512] } else { &[0, 2, 128, 512, 2048, 16_384, 65_535, 70_000, 65_535, 512, 2, 16_384, 70_000, 128] };
    let (mut d_enc, mut d_dec) = (DeflateEncoder::with_level(CompressionLevel::Default), DeflateDecoder::new());
    check_reuse(&mut d_enc, &mut d_dec, sizes, 0);

    // Empty non-EOF call followed by <=65,535B EOF call (keeps self.end == 0 && self.pos == 0).
    let mut out = alloc::vec![0u8; 80_000];
    let p0 = d_enc.process(b"", &mut out, false).unwrap();
    assert_eq!((p0.consumed, p0.produced, p0.finished), (0, 0, false));
    let payload = make_payload(4096, 7);
    let wire = run_codec_chunked(&mut d_enc, &payload, payload.len(), out.len()).unwrap();
    assert_eq!(codec_all(DeflateDecoder::new(), &wire).unwrap(), payload);

    // GzipEncoder and ZlibEncoder reuse across mixed sizes.
    let mixed: &[usize] = if cfg!(debug_assertions) { &[128, 65_535, 70_000, 512] } else { &[128, 65_535, 70_000, 512, 65_535] };
    check_reuse(&mut GzipEncoder::with_level(CompressionLevel::Default), &mut GzipDecoder::new(), mixed, 33);
    check_reuse(&mut ZlibEncoder::with_level(CompressionLevel::Default), &mut ZlibDecoder::new(), mixed, 33);
}

#[cfg(feature = "deflate")]
#[test]
fn deflate_deep_huffman_oneshot_64k_streaming_none_and_checksum_boundaries() {
    use marbhttp_body::codec::{CompressionLevel, DeflateDecoder, DeflateEncoder};

    // 1. Skewed 64 KiB payload producing deep (12..15-bit) dynamic Huffman codes -> exercises 2-level subtable lookup.
    let mut rng = 0x5EED_CAFE_BABE_1234u64;
    let mut skewed = alloc::vec::Vec::with_capacity(65_536);
    for i in 0..65_536usize {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let r = (rng >> 48) as u16;
        if r < 120 {
            skewed.push((r as u8).wrapping_mul(2).wrapping_add((i & 1) as u8));
        } else {
            skewed.push(b"etaoinshrdlu\n "[((rng >> 56) as usize) % 14]);
        }
    }
    let skewed_wire = codec_all(DeflateEncoder::with_level(CompressionLevel::Default), &skewed).unwrap();
    assert_eq!(codec_all(DeflateDecoder::new(), &skewed_wire).unwrap(), skewed);
    let mut stream_dec = DeflateDecoder::new();
    assert_eq!(run_codec_chunked(&mut stream_dec, &skewed_wire, 19, 128).unwrap(), skewed);

    // 2. Exact 65_536-byte oneshot encoding (hits oneshot fast path with MAX_STORED_BLOCK clamping).
    let exact_64k: alloc::vec::Vec<u8> = (0..65_536usize).map(|i| ((i.wrapping_mul(31) ^ (i >> 4)) & 0x7F) as u8).collect();
    for level in [CompressionLevel::None, CompressionLevel::Fast, CompressionLevel::Default] {
        let wire = codec_all(DeflateEncoder::with_level(level), &exact_64k).unwrap();
        assert_eq!(codec_all(DeflateDecoder::new(), &wire).unwrap(), exact_64k);
    }

    // 3. Streaming 4 KiB chunks with CompressionLevel::None (direct output writes) and incompressible payload (persisted misses).
    let mut rand_64k = alloc::vec::Vec::with_capacity(65_536);
    for _ in 0..65_536usize {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        rand_64k.push((rng >> 56) as u8);
    }
    for level in [CompressionLevel::None, CompressionLevel::Default] {
        let wire = run_codec_chunked(&mut DeflateEncoder::with_level(level), &rand_64k, 4096, 8192).unwrap();
        assert_eq!(codec_all(DeflateDecoder::new(), &wire).unwrap(), rand_64k);
    }

    // 4. CRC-32 and Adler-32 reference & chunked-boundary verification across 5552 / 2048 / 16 / 8 boundaries.
    let ref_adler32 = |data: &[u8]| -> u32 {
        let (mut s1, mut s2) = (1u32, 0u32);
        for &b in data {
            s1 = (s1 + u32::from(b)) % 65521;
            s2 = (s2 + s1) % 65521;
        }
        (s2 << 16) | s1
    };
    for &len in &[0usize, 1, 7, 8, 15, 16, 17, 31, 32, 2047, 2048, 2049, 5551, 5552, 5553, 11_104, 16_384, 65_536] {
        let slice = &rand_64k[..len];
        let mid = len / 2;
        assert_eq!((adler32_update(1, slice), adler32_update(adler32_update(1, &slice[..mid]), &slice[mid..])), (ref_adler32(slice), ref_adler32(slice)));
        assert_eq!((crc32_update(0, slice), crc32_update(crc32_update(0, &slice[..mid]), &slice[mid..])), (ref_crc32(0, slice), ref_crc32(0, slice)));
    }

    // 5. Large (>64 KiB) compressible payload through uncapped oneshot and multi-slide streaming encoders.
    let mut large_text = alloc::vec::Vec::with_capacity(160 * 1024);
    for i in 0..2560usize {
        let tag = [b'0' + ((i / 100) % 10) as u8, b'0' + ((i / 10) % 10) as u8, b'0' + (i % 10) as u8];
        large_text.extend_from_slice(b"{\"service\":\"marbhttp\",\"status\":200,\"path\":\"/api/v1/item/");
        large_text.extend_from_slice(&tag);
        large_text.extend_from_slice(b"\"}\n");
    }
    for level in [CompressionLevel::Fast, CompressionLevel::Default] {
        let mut enc = DeflateEncoder::with_level(level);
        let oneshot = codec_all(DeflateEncoder::with_level(level), &large_text).unwrap();
        let streamed = run_codec_chunked(&mut enc, &large_text, 16_384, 8_192).unwrap();
        assert!(oneshot.len() < large_text.len() / 5 && streamed.len() < large_text.len() / 5);
        assert_eq!(codec_all(DeflateDecoder::new(), &oneshot).unwrap(), large_text);
        assert_eq!(codec_all(DeflateDecoder::new(), &streamed).unwrap(), large_text);
    }
}

#[cfg(feature = "std")]
#[test]
fn vec_flush_sink_atomic_rollback_and_failed_flush_no_stale_bytes() {
    use std::io::{self, Cursor};

    use marbhttp_body::form::{FormConfig, FormEncoder, FormError, FormWriteError, FormWriter};
    use marbhttp_body::multipart::{MultipartConfig, MultipartDecoder, MultipartError, MultipartReader, MultipartWriteError, MultipartWriter};
    use marbhttp_body::sse::{SseConfig, SseEncodePolicy, SseEncoder, SseError, SseEvent, SseWriteError, SseWriter};

    #[derive(Clone, Copy)]
    struct LimitSsePolicy(SseConfig);
    impl SseEncodePolicy for LimitSsePolicy {
        fn limits(&self) -> Option<SseConfig> {
            Some(self.0)
        }
    }

    // 1. FormWriter::field crossing >4096 bytes before hitting TotalBytesTooLarge must roll back completely with 0 bytes written.
    let form_cfg = FormConfig::new().with_max_name_bytes(8192).with_max_value_bytes(8192).with_max_total_bytes(5000);
    let mut fw = FormWriter::new(Vec::new(), FormEncoder::with_policy(form_cfg));
    let big_name = vec![b'a'; 4200];
    let big_val = vec![b'&'; 400]; // raw len 4600 <= 5000, encoded len 4200 + 1 + 1200 = 5401 > 5000
    assert!(matches!(fw.field(&big_name, &big_val), Err(FormWriteError::Form(FormError::TotalBytesTooLarge))));
    assert!(fw.into_inner().is_empty());

    // Subsequent valid write on the same FormWriter after rollback must emit only the valid field.
    let mut fw = FormWriter::new(Vec::new(), FormEncoder::with_policy(form_cfg));
    assert!(matches!(fw.field(&big_name, &big_val), Err(FormWriteError::Form(FormError::TotalBytesTooLarge))));
    fw.field(b"ok", b"1").unwrap();
    assert_eq!(fw.into_inner(), b"ok=1");

    // 2. SseWriter::encode_event crossing >4096 bytes before exceeding max_event_bytes must roll back with 0 bytes written.
    let mut sw = SseWriter::new(Vec::new(), SseEncoder::with_policy(LimitSsePolicy(SseConfig::new().with_max_event_bytes(5000))));
    let mut multi_line = Vec::new();
    for _ in 0..80 {
        multi_line.extend_from_slice(&[b'x'; 70]);
        multi_line.push(b'\n');
    }
    let bad_ev = SseEvent { event: Some(b"big"), data: &multi_line, id: None, retry: None, comment: None };
    assert!(matches!(sw.encode_event(&bad_ev), Err(SseWriteError::Sse(SseError::EventTooLarge))));
    let ok_ev = SseEvent { event: Some(b"ok"), data: b"hi", id: None, retry: None, comment: None };
    sw.encode_event(&ok_ev).unwrap();
    assert_eq!(sw.into_inner(), b"event: ok\ndata: hi\n\n");

    // 3. MultipartWriter::start_part crossing >4096 bytes in header 1 before failing on invalid header 2 must write 0 bytes.
    let mut mw = MultipartWriter::new(Vec::new(), b"rb-bnd").unwrap();
    let long_hdr = vec![b'h'; 4500];
    let headers: [(&[u8], &[u8]); 2] = [(b"X-Long", &long_hdr), (b"Bad\r\nHeader", b"val")];
    assert!(matches!(mw.start_part(headers), Err(MultipartWriteError::Multipart(MultipartError::InvalidField))));
    mw.write_form_field(b"clean", b"yes").unwrap();
    let wire = mw.finish().unwrap();
    let parts = MultipartReader::<_, _, 256>::new(Cursor::new(&wire), MultipartDecoder::new(b"rb-bnd", MultipartConfig::new()).unwrap()).collect_all(1024).unwrap();
    assert_eq!(parts.len(), 1);
    assert_eq!((parts[0].name_str(), parts[0].body_str().unwrap()), (Some("clean"), "yes"));

    // 4. Failed flush (io::Error) must clear staged buffer and never resurrect stale bytes on subsequent writes.
    let mut sw = SseWriter::new(crate::common::io::FailOnceWriter::new(io::ErrorKind::BrokenPipe, "simulated flush failure"), SseEncoder::new());
    let stale_payload = vec![b'Z'; 5000];
    let io_err = sw.comment(&stale_payload).unwrap_err();
    assert!(matches!(io_err, SseWriteError::Io(ref e) if e.kind() == io::ErrorKind::BrokenPipe));
    sw.comment(b"fresh").unwrap();
    assert_eq!(sw.into_inner().out, b": fresh\n");
}

#[cfg(all(feature = "deflate", feature = "brotli", feature = "zstd"))]
#[test]
fn codec_body_multi_frame_reuse_and_trailers() {
    use marbhttp_body::{
        Body, BodyFrame, BrotliDecoder, BrotliEncoder, CodecBody, CompressionLevel, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, IterBody, ZlibDecoder, ZlibEncoder, ZstdDecoder, ZstdEncoder,
    };

    let payload: Vec<u8> = (0..4096usize).map(|i| ((i.wrapping_mul(37) ^ (i >> 3)) & 0xFF) as u8).collect();
    let chunks: Vec<Result<BodyFrame<Vec<u8>, &'static str>, core::convert::Infallible>> =
        payload.chunks(113).map(|c| Ok(BodyFrame::Data(c.to_vec()))).chain(core::iter::once(Ok(BodyFrame::Trailers("x-trailer=ok")))).collect();

    fn roundtrip<E: marbhttp_body::StreamCodec, D: marbhttp_body::StreamCodec>(chunks: &[Result<BodyFrame<Vec<u8>, &'static str>, core::convert::Infallible>], enc: E, dec: D, expected: &[u8]) {
        let enc_body = CodecBody::<_, _, 64>::new(IterBody::new(chunks.iter().cloned()), enc);
        let mut dec_body = CodecBody::<_, _, 64>::new(enc_body, dec);
        let mut out = Vec::new();
        let mut data_frames = 0usize;
        let mut trailers = Vec::new();
        while let Some(frame) = dec_body.next_frame().unwrap() {
            match frame {
                BodyFrame::Data(d) => {
                    assert!(!d.is_empty());
                    data_frames += 1;
                    out.extend_from_slice(&d);
                }
                BodyFrame::Trailers(t) => trailers.push(t),
            }
        }
        assert!(dec_body.is_end_stream());
        assert!(data_frames > 10, "expected multi-frame streaming with OUT=64, got {data_frames}");
        assert_eq!(out, expected);
        assert_eq!(trailers, vec!["x-trailer=ok"]);
    }

    roundtrip(&chunks, GzipEncoder::new(), GzipDecoder::new(), &payload);
    roundtrip(&chunks, DeflateEncoder::new(), DeflateDecoder::new(), &payload);
    roundtrip(&chunks, ZlibEncoder::new(), ZlibDecoder::new(), &payload);
    roundtrip(&chunks, BrotliEncoder::with_level(CompressionLevel::Default), BrotliDecoder::new(), &payload);
    roundtrip(&chunks, ZstdEncoder::new(), ZstdDecoder::new(), &payload);
}

#[cfg(feature = "deflate")]
#[test]
fn zlib_fdict_roundtrip_errors_reset_and_full_flush() {
    use marbhttp_body::codec::{CodecError, CompressionLevel, DeflateDecoder, StreamCodec, ZlibDecoder, ZlibEncoder};

    let dict = b"{\"service\":\"marbhttp\",\"protocol\":\"HTTP/1.1\",\"content_type\":\"application/json\",\"status\":\"ok\"}".repeat(400);
    assert!(dict.len() > 32_768);
    let payload = b"{\"service\":\"marbhttp\",\"protocol\":\"HTTP/1.1\",\"content_type\":\"application/json\",\"status\":\"ok\",\"seq\":42}".repeat(20);

    // 1. FDICT roundtrip + compression gain vs no-dict + reset() dictionary preservation.
    let mut enc = ZlibEncoder::with_dictionary(CompressionLevel::Default, &dict);
    let mut dec = ZlibDecoder::with_dictionary(&dict);
    assert_eq!(enc.dictionary_id(), dec.dictionary_id());
    assert!(enc.dictionary_id().is_some());

    let mut wire = vec![0u8; payload.len() + 256];
    let ep = enc.process(&payload, &mut wire, true).unwrap();
    assert!(ep.finished);
    wire.truncate(ep.produced);
    assert_ne!(wire[1] & 0x20, 0, "FLG.FDICT must be set");
    assert_eq!((u16::from(wire[0]) * 256 + u16::from(wire[1])) % 31, 0);

    let mut out = vec![0u8; payload.len() + 64];
    let dp = dec.process(&wire, &mut out, true).unwrap();
    assert!(dp.finished && &out[..dp.produced] == payload.as_slice());

    // Error paths: FDICT without decoder dict -> UnsupportedMethod; wrong dict -> InvalidData.
    let mut no_dict_dec = ZlibDecoder::new();
    assert_eq!(no_dict_dec.process(&wire, &mut out, true), Err(CodecError::UnsupportedMethod));
    let mut wrong_dict_dec = ZlibDecoder::with_dictionary(b"wrong-dictionary-bytes");
    assert_eq!(wrong_dict_dec.process(&wire, &mut out, true), Err(CodecError::InvalidData));

    // Reset preserves dictionary on both encoder and decoder.
    enc.reset();
    dec.reset();
    let mut wire2 = vec![0u8; payload.len() + 256];
    let ep2 = enc.process(&payload, &mut wire2, true).unwrap();
    assert!(ep2.finished);
    wire2.truncate(ep2.produced);
    let dp2 = dec.process(&wire2, &mut out, true).unwrap();
    assert!(dp2.finished && &out[..dp2.produced] == payload.as_slice());

    // 2. ZlibEncoder::full_flush emits independent post-flush block decodable by a fresh raw DeflateDecoder.
    let seg1 = b"prefix-history-alpha-beta-gamma-0123456789 ".repeat(40);
    let seg2 = b"prefix-history-alpha-beta-gamma-0123456789 ".repeat(40);
    let mut ff_enc = ZlibEncoder::with_level(CompressionLevel::Default);
    let mut full_wire = Vec::new();
    let mut tmp = [0u8; 4096];
    let p1 = ff_enc.process(&seg1, &mut tmp, false).unwrap();
    assert_eq!(p1.consumed, seg1.len());
    full_wire.extend_from_slice(&tmp[..p1.produced]);
    loop {
        let fp = ff_enc.full_flush(&mut tmp).unwrap();
        full_wire.extend_from_slice(&tmp[..fp.produced]);
        if fp.finished {
            break;
        }
    }
    let split_off = full_wire.len();
    let p2 = ff_enc.process(&seg2, &mut tmp, true).unwrap();
    assert!(p2.finished && p2.consumed == seg2.len());
    full_wire.extend_from_slice(&tmp[..p2.produced]);

    // Full zlib decode recovers seg1 + seg2.
    let mut zdec = ZlibDecoder::new();
    let mut full_out = vec![0u8; seg1.len() + seg2.len() + 64];
    let zdp = zdec.process(&full_wire, &mut full_out, true).unwrap();
    assert!(zdp.finished);
    let mut expected = seg1.clone();
    expected.extend_from_slice(&seg2);
    assert_eq!(&full_out[..zdp.produced], expected.as_slice());

    // Independent raw DEFLATE decode starting right after the full_flush boundary recovers seg2 without seg1 history!
    let post_flush_deflate = &full_wire[split_off..full_wire.len() - 4];
    let mut indep = DeflateDecoder::new();
    let mut seg2_out = vec![0u8; seg2.len() + 64];
    let idp = indep.process(post_flush_deflate, &mut seg2_out, true).unwrap();
    assert!(idp.finished && &seg2_out[..idp.produced] == seg2.as_slice());
}

#[cfg(all(feature = "zstd", feature = "brotli"))]
#[test]
fn zstd_and_brotli_large_oneshot_and_multiblock_adaptive_fse() {
    use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder, CompressionLevel, StreamCodec, ZstdDecoder, ZstdEncoder};

    let sample = b"{\"event\":\"request\",\"path\":\"/api/v1/items\",\"status\":200,\"region\":\"us-west-2\",\"ok\":true}\n";
    for &target_len in &[16_384usize, 60_000, 131_072] {
        let mut payload = Vec::with_capacity(target_len + sample.len());
        while payload.len() < target_len {
            payload.extend_from_slice(sample);
        }
        payload.truncate(target_len);

        for level in [CompressionLevel::Fast, CompressionLevel::Default] {
            // Zstd oneshot
            let mut zenc = ZstdEncoder::with_level(level);
            let mut zwire = vec![0u8; payload.len() + 4096];
            let zp = zenc.process(&payload, &mut zwire, true).unwrap();
            assert!(zp.finished && zp.consumed == payload.len());
            zwire.truncate(zp.produced);
            assert!(zwire.len() < payload.len() / 5, "zstd {level:?} len={target_len} ratio too weak: {}", zwire.len());
            let mut zdec = ZstdDecoder::new();
            let mut zout = vec![0u8; payload.len() + 64];
            let zdp = zdec.process(&zwire, &mut zout, true).unwrap();
            assert!(zdp.finished && &zout[..zdp.produced] == payload.as_slice());

            // Brotli oneshot
            let mut benc = BrotliEncoder::with_level(level);
            let mut bwire = vec![0u8; payload.len() + 4096];
            let bp = benc.process(&payload, &mut bwire, true).unwrap();
            assert!(bp.finished && bp.consumed == payload.len());
            bwire.truncate(bp.produced);
            assert!(bwire.len() < payload.len() / 5, "brotli {level:?} len={target_len} ratio too weak: {}", bwire.len());
            let mut bdec = BrotliDecoder::new();
            let mut bout = vec![0u8; payload.len() + 64];
            let bdp = bdec.process(&bwire, &mut bout, true).unwrap();
            assert!(bdp.finished && &bout[..bdp.produced] == payload.as_slice());
        }
    }

    // Multi-block Zstd streaming mixing compressible blocks and an incompressible pseudo-random block
    // (verifies rollback of entropy state on raw-block fallback without cloning).
    let mut mixed = Vec::new();
    for _ in 0..2000 {
        mixed.extend_from_slice(sample);
    }
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    for _ in 0..140_000 {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        mixed.push((rng >> 33) as u8);
    }
    for _ in 0..2000 {
        mixed.extend_from_slice(sample);
    }
    let mut zenc = ZstdEncoder::with_level(CompressionLevel::Default);
    let mut zwire = Vec::new();
    let mut out_chunk = vec![0u8; 8192];
    for chunk in mixed.chunks(16_384) {
        let mut off = 0;
        while off < chunk.len() {
            let p = zenc.process(&chunk[off..], &mut out_chunk, false).unwrap();
            off += p.consumed;
            zwire.extend_from_slice(&out_chunk[..p.produced]);
        }
    }
    loop {
        let p = zenc.process(&[], &mut out_chunk, true).unwrap();
        zwire.extend_from_slice(&out_chunk[..p.produced]);
        if p.finished {
            break;
        }
    }
    let mut zdec = ZstdDecoder::new();
    let mut decoded = Vec::with_capacity(mixed.len());
    let mut off = 0;
    loop {
        let p = zdec.process(&zwire[off..], &mut out_chunk, true).unwrap();
        off += p.consumed;
        decoded.extend_from_slice(&out_chunk[..p.produced]);
        if p.finished {
            break;
        }
    }
    assert_eq!(decoded, mixed);
}

#[test]
fn chunked_split_read_promotion_across_varied_split_sizes() {
    use marbhttp_body::{BodyConfig, ChunkedDecoder, Step};

    let mut wire = Vec::new();
    let mut expected = Vec::new();
    for i in 0..12usize {
        let chunk = vec![b'a' + (i as u8); 128 + i * 37];
        wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        wire.extend_from_slice(&chunk);
        wire.extend_from_slice(b"\r\n");
        expected.extend_from_slice(&chunk);
    }
    wire.extend_from_slice(b"0\r\nX-Check: ok\r\n\r\n");

    for &split in &[1usize, 3, 7, 16, 64, 512, 1024] {
        let mut dec = ChunkedDecoder::new(BodyConfig::new());
        let mut body = Vec::new();
        let mut trailers = Vec::new();
        let mut pos = 0usize;
        let mut done = false;
        while !done {
            let mut end = (pos + split).min(wire.len());
            loop {
                let slice = &wire[pos..end];
                match dec.step(slice).unwrap() {
                    Step::Incomplete { consumed } => {
                        pos += consumed;
                        assert!(end < wire.len(), "stalled at split={split}");
                        end = (end + split).min(wire.len());
                    }
                    Step::Data { data, consumed } => {
                        body.extend_from_slice(data);
                        pos += consumed;
                        break;
                    }
                    Step::End { consumed, trailers: trl } => {
                        trailers.extend_from_slice(trl);
                        pos += consumed;
                        done = true;
                        break;
                    }
                }
            }
        }
        assert_eq!(pos, wire.len());
        assert_eq!(body, expected);
        assert_eq!(trailers, b"X-Check: ok\r\n");
    }
}

#[cfg(feature = "std")]
#[test]
fn codec_writer_write_vectored_coalesces_slices_and_reuses_staging_buf() {
    use crate::common::io::CountingWriter;
    use marbhttp_body::codec::{CodecWriter, IdentityCodec};
    use std::io::{IoSlice, Write};

    // 16 small slices coalesce into a single inner write instead of 16 separate inner writes.
    let parts: Vec<[u8; 64]> = (0..16u8).map(|i| [b'a' + i; 64]).collect();
    let iov: Vec<IoSlice<'_>> = parts.iter().map(|p| IoSlice::new(p)).collect();
    let mut cw = CodecWriter::<_, _, 4096>::new(CountingWriter::default(), IdentityCodec::new());
    assert_eq!(cw.write_vectored(&[]).unwrap(), 0);
    let n = cw.write_vectored(&iov).unwrap();
    assert_eq!(n, 16 * 64);
    let inner = cw.into_inner();
    assert_eq!(inner.writes, 1, "16 small IoSlices must coalesce into 1 inner write");
    let expected: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
    assert_eq!(inner.buf, expected);

    // Payload exceeding BUF flushes smoothly when the staging buffer fills and writes the remainder.
    let big = vec![b'z'; 300];
    let big_iov = [IoSlice::new(&big[..100]), IoSlice::new(&big[100..200]), IoSlice::new(&big[200..])];
    let mut cw_small = CodecWriter::<_, _, 128>::new(CountingWriter::default(), IdentityCodec::new());
    assert_eq!(cw_small.write_vectored(&big_iov).unwrap(), 300);
    let inner_small = cw_small.finish().unwrap();
    assert_eq!(inner_small.buf, big);
    assert!(inner_small.writes <= 3);

    #[cfg(feature = "deflate")]
    {
        use marbhttp_body::codec::{GzipDecoder, GzipEncoder};
        let mut gz = CodecWriter::<_, _, 8192>::new(CountingWriter::default(), GzipEncoder::new());
        assert_eq!(gz.write_vectored(&iov).unwrap(), 16 * 64);
        gz.flush().unwrap();
        let inner = gz.finish().unwrap();
        assert_eq!(codec_all(GzipDecoder::new(), &inner.buf).unwrap(), expected);
    }
}

#[cfg(feature = "std")]
#[test]
fn codec_writer_wouldblock_retains_pending_bytes_and_small_4k_streaming_roundtrips() {
    #[cfg(any(feature = "deflate", feature = "brotli", feature = "zstd"))]
    use marbhttp_body::codec::CompressionLevel;
    use marbhttp_body::codec::{CodecWriter, IdentityCodec, StreamCodec};
    use std::io::{ErrorKind, Write};

    use std::cell::Cell;
    use std::rc::Rc;

    struct WouldBlockWriter {
        out: Vec<u8>,
        step: usize,
        max_per_write: usize,
        block_enabled: Rc<Cell<bool>>,
    }
    impl WouldBlockWriter {
        fn new(max_per_write: usize, block_enabled: Rc<Cell<bool>>) -> Self {
            Self { out: Vec::new(), step: 0, max_per_write, block_enabled }
        }
    }
    impl Write for WouldBlockWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.step += 1;
            if self.block_enabled.get() && self.step % 2 == 1 {
                return Err(std::io::Error::new(ErrorKind::WouldBlock, "would block"));
            }
            let n = if self.block_enabled.get() { buf.len().min(self.max_per_write) } else { buf.len() };
            self.out.extend_from_slice(&buf[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.step += 1;
            if self.block_enabled.get() && self.step % 2 == 1 {
                return Err(std::io::Error::new(ErrorKind::WouldBlock, "flush would block"));
            }
            Ok(())
        }
    }

    fn write_all_nonblocking<W: Write>(w: &mut W, mut data: &[u8]) {
        while !data.is_empty() {
            match w.write(data) {
                Ok(n) => data = &data[n..],
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => panic!("unexpected write error: {e}"),
            }
        }
    }
    fn flush_nonblocking<W: Write>(w: &mut W) {
        loop {
            match w.flush() {
                Ok(()) => return,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => panic!("unexpected flush error: {e}"),
            }
        }
    }
    fn finish_after_flush<C: StreamCodec>(cw: CodecWriter<WouldBlockWriter, C, 256>, block_enabled: &Cell<bool>) -> Vec<u8> {
        block_enabled.set(false);
        cw.finish().unwrap().out
    }

    // Build a 4 KiB compressible payload.
    let mut payload = Vec::with_capacity(4096);
    while payload.len() < 4096 {
        payload.extend_from_slice(b"{\"wave\":\"126-D\",\"streaming\":true,\"fast_path\":4096,\"ok\":1}\n");
    }
    payload.truncate(4096);

    // IdentityCodec non-blocking write + flush preserves every byte.
    let blk = Rc::new(Cell::new(true));
    let mut id_w = CodecWriter::<_, _, 256>::new(WouldBlockWriter::new(17, Rc::clone(&blk)), IdentityCodec::new());
    write_all_nonblocking(&mut id_w, &payload);
    flush_nonblocking(&mut id_w);
    assert_eq!(finish_after_flush(id_w, &blk), payload);

    #[cfg(feature = "deflate")]
    {
        use marbhttp_body::codec::{DeflateEncoder, GzipDecoder, GzipEncoder};
        // 4 KiB multi-chunk streaming via CodecWriter hits lazy oneshot path and round-trips cleanly.
        let mut gz = CodecWriter::<_, _, 8192>::new(Vec::new(), GzipEncoder::with_level(CompressionLevel::Default));
        gz.write_all(&payload[..1500]).unwrap();
        gz.write_all(&payload[1500..3000]).unwrap();
        gz.write_all(&payload[3000..]).unwrap();
        let wire = gz.finish().unwrap();
        assert_eq!(codec_all(GzipDecoder::new(), &wire).unwrap(), payload);

        // Non-blocking WouldBlock during DeflateEncoder/GzipEncoder streaming write/flush drops zero bytes.
        let blk_d = Rc::new(Cell::new(true));
        let mut wb = CodecWriter::<_, _, 256>::new(WouldBlockWriter::new(19, Rc::clone(&blk_d)), DeflateEncoder::with_level(CompressionLevel::Fast));
        write_all_nonblocking(&mut wb, &payload);
        flush_nonblocking(&mut wb);
        let wire_d = finish_after_flush(wb, &blk_d);
        assert_eq!(codec_all(marbhttp_body::codec::DeflateDecoder::new(), &wire_d).unwrap(), payload);

        let blk_g = Rc::new(Cell::new(true));
        let mut enc_clean = CodecWriter::<_, _, 256>::new(WouldBlockWriter::new(13, Rc::clone(&blk_g)), GzipEncoder::with_level(CompressionLevel::Fast));
        write_all_nonblocking(&mut enc_clean, &payload[..2048]);
        flush_nonblocking(&mut enc_clean);
        write_all_nonblocking(&mut enc_clean, &payload[2048..]);
        flush_nonblocking(&mut enc_clean);
        let wire2 = finish_after_flush(enc_clean, &blk_g);
        assert_eq!(codec_all(GzipDecoder::new(), &wire2).unwrap(), payload);
    }

    #[cfg(feature = "zstd")]
    {
        use marbhttp_body::codec::{ZstdDecoder, ZstdDecoderDictionary, ZstdEncoder, ZstdEncoderDictionary};
        let mut zs = CodecWriter::<_, _, 8192>::new(Vec::new(), ZstdEncoder::with_level(CompressionLevel::Default));
        zs.write_all(&payload[..2048]).unwrap();
        zs.write_all(&payload[2048..]).unwrap();
        let wire = zs.finish().unwrap();
        assert_eq!(codec_all(ZstdDecoder::new(), &wire).unwrap(), payload);

        // Small dictionary stream via CodecWriter.
        let dict_bytes = b"{\"wave\":\"126-D\",\"streaming\":true,\"fast_path\":4096,\"ok\":1}\n";
        let enc_dict = ZstdEncoderDictionary::new(dict_bytes).unwrap();
        let dec_dict = ZstdDecoderDictionary::new(dict_bytes).unwrap();
        let mut zsd = CodecWriter::<_, _, 8192>::new(Vec::new(), ZstdEncoder::with_level(CompressionLevel::Default).with_dictionary(enc_dict));
        zsd.write_all(&payload[..2048]).unwrap();
        zsd.write_all(&payload[2048..]).unwrap();
        let wire_d = zsd.finish().unwrap();
        assert_eq!(codec_all(ZstdDecoder::with_dictionary(dec_dict), &wire_d).unwrap(), payload);
    }

    #[cfg(feature = "brotli")]
    {
        use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder};
        let mut br = CodecWriter::<_, _, 8192>::new(Vec::new(), BrotliEncoder::with_level(CompressionLevel::Default));
        br.write_all(&payload[..2048]).unwrap();
        br.write_all(&payload[2048..]).unwrap();
        let wire = br.finish().unwrap();
        assert_eq!(codec_all(BrotliDecoder::new(), &wire).unwrap(), payload);
    }
}

#[cfg(feature = "alloc")]
#[test]
fn codec_body_next_frame_into_fallible_clears_buffer_on_error() {
    use marbhttp_body::body::{Body, BodyFrame};
    use marbhttp_body::codec::{CodecBody, CodecBodyError, IdentityCodec};

    struct FailBody;
    impl Body for FailBody {
        type Data = Vec<u8>;
        type Trailers = ();
        type Error = &'static str;
        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            Err("boom")
        }
    }

    let mut cb = CodecBody::<_, _, 8192>::new(FailBody, IdentityCodec::new());
    let mut out = Vec::new();
    let err = cb.next_frame_into_fallible(&mut out).unwrap_err();
    assert_eq!(err, CodecBodyError::Inner("boom"));
    assert!(out.is_empty(), "caller buffer must not be polluted with 8 KiB of zeroes on error");
}

#[cfg(feature = "std")]
#[test]
fn body_reader_coalesces_64_small_chunks_and_body_writer_small_vectored_roundtrips() {
    use marbhttp_body::{BodyConfig, BodyDecoder, BodyEncoder, BodyReader, BodyWriter, Framing};
    use std::io::{Cursor, IoSlice, Write};

    // 64 small chunks via BodyWriter::write_vectored (hits stack coalescing fast path).
    let mut bw = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::Chunked));
    let mut expected = Vec::new();
    for i in 0..64u8 {
        let a = [b'A' + (i % 26); 8];
        let b = [b'0' + (i % 10); 8];
        expected.extend_from_slice(&a);
        expected.extend_from_slice(&b);
        assert_eq!(bw.write_vectored(&[IoSlice::new(&a), IoSlice::new(&[]), IoSlice::new(&b)]).unwrap(), 16);
    }
    let wire = bw.finish().unwrap();

    // Collect all 64 small chunks via BodyReader::collect_bounded (hits single-pass coalesce_chunked_into).
    let mut br = BodyReader::<_, _, 4096>::new(Cursor::new(wire.as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
    let collected = br.collect_bounded(4096).unwrap();
    assert_eq!(collected.body, expected);
    assert!(collected.trailers.is_empty());
}
