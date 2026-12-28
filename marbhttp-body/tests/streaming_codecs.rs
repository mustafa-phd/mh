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

#[cfg(feature = "alloc")]
const G1: &[u8] = &[
    31, 139, 8, 0, 118, 200, 47, 107, 2, 255, 243, 72, 205, 201, 201, 215, 81, 200, 77, 44, 74, 202, 40, 41, 41, 80, 40, 46, 41, 74, 77, 204, 205, 204, 75, 87, 72, 206, 79, 73, 77, 86, 84, 240, 24, 85, 48, 170, 128,
    190, 10, 0, 134, 165, 12, 232, 148, 2, 0, 0,
];
#[cfg(feature = "alloc")]
const BOMB: &[u8] = &[
    31, 139, 8, 0, 118, 200, 47, 107, 2, 255, 237, 193, 1, 1, 0, 0, 0, 128, 144, 254, 175, 238, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 106, 235, 142, 151, 215, 0, 0, 1, 0,
];

#[cfg(feature = "alloc")]
#[path = "common/codec_driver.rs"]
mod codec_driver;
#[cfg(feature = "alloc")]
use codec_driver::{codec_all, run_codec_chunked};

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

    use super::{codec_all, drive_mp, run_codec_chunked as decode_chunked, BOMB, G1};
    use marbhttp_body::body::{Body, BodyFrame, Collect, Full, IterBody, WithTrailers};
    use marbhttp_body::codec::{
        crc32_update, BoundedDecoder, CodecBody, CodecError, CompressionLevel, DecompressionGuardConfig, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, StreamCodec, ZlibDecoder, ZlibEncoder,
    };
    use marbhttp_body::multipart::{
        byteranges_wire_len, collect_multipart_bounded, FieldRule, FormPartSpec, MultipartBodyBuilder, MultipartConfig, MultipartConstraints, MultipartDecoder, MultipartEncoder, MultipartError, MultipartFieldRules,
    };

    const Z1: &[u8] =
        &[120, 218, 243, 72, 205, 201, 201, 215, 81, 200, 77, 44, 74, 202, 40, 41, 41, 80, 40, 46, 41, 74, 77, 204, 205, 204, 75, 87, 72, 206, 79, 73, 77, 86, 84, 240, 24, 85, 48, 170, 128, 190, 10, 0, 47, 90, 238, 93];
    const RAW2: &[u8] = &[11, 201, 72, 85, 40, 44, 205, 76, 206, 86, 72, 42, 202, 47, 207, 83, 72, 203, 175, 80, 200, 42, 205, 45, 40, 86, 200, 47, 75, 45, 82, 40, 1, 74, 231, 36, 86, 85, 42, 164, 228, 167, 235, 1, 0];
    const DYN_RAW: &[u8] = &[
        237, 205, 75, 14, 194, 32, 24, 4, 224, 189, 167, 248, 157, 53, 38, 214, 183, 156, 195, 157, 49, 6, 133, 210, 106, 203, 143, 64, 125, 180, 241, 238, 114, 10, 87, 221, 205, 100, 50, 249, 6, 212, 26, 178, 16, 112,
        170, 53, 144, 80, 141, 175, 20, 4, 146, 178, 17, 242, 136, 82, 197, 148, 107, 111, 2, 207, 180, 241, 57, 58, 62, 199, 164, 113, 18, 104, 163, 205, 143, 67, 101, 232, 209, 213, 215, 59, 93, 2, 191, 28, 149, 252,
        166, 91, 215, 250, 72, 252, 52, 129, 82, 158, 27, 213, 127, 72, 179, 165, 121, 177, 88, 174, 214, 155, 237, 110, 63, 197, 119, 50, 140, 246, 104, 255, 201, 254, 1,
    ];
    const GZ_EMPTY: &[u8] = &[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0xFF, 0x03, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];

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

    fn roundtrip<E: StreamCodec, D: StreamCodec>(enc: &mut E, dec: &mut D, payload: &[u8], steps: (usize, usize, usize, usize)) -> Vec<u8> {
        let comp = decode_chunked(enc, payload, steps.0, steps.1).unwrap();
        assert_eq!(decode_chunked(dec, &comp, steps.2, steps.3).unwrap(), payload);
        assert!(enc.is_finished() && dec.is_finished());
        enc.reset();
        dec.reset();
        comp
    }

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
        let mut full_gz = hdr.clone();
        full_gz.extend_from_slice(&hcrc.to_le_bytes());
        full_gz.extend_from_slice(RAW2);
        full_gz.extend_from_slice(&crc32_update(0, msg).to_le_bytes());
        full_gz.extend_from_slice(&(msg.len() as u32).to_le_bytes());
        g.reset();
        assert_eq!(decode_chunked(&mut g, &full_gz, 1, 5).unwrap(), msg);
        let mut bad_hcrc = full_gz.clone();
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
        let _ = gz_eof.process(&G1[..G1.len() - 3], &mut big_out, true).unwrap();
        let _ = def_eof.process(&[0x01, 0x05, 0x00, 0xFA, 0xFF, b'h'], &mut big_out, true).unwrap();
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

        let mut gz_t = codec_all(GzipEncoder::new(), b"hello codec body").unwrap();
        gz_t.extend_from_slice(b"TRAILING");
        assert_eq!(drain_codec_body(CodecBody::<_, _, 64>::new(Full::new(gz_t), GzipDecoder::new())).1, Some(CodecError::InvalidData));
        let mut z_t = codec_all(ZlibEncoder::new(), b"hello codec body").unwrap();
        z_t.extend_from_slice(b"TRAILING");
        assert_eq!(drain_codec_body(CodecBody::<_, _, 64>::new(Full::new(z_t), ZlibDecoder::new())), (b"hello codec body".to_vec(), Some(CodecError::InvalidData)));
        let two_frame = IterBody::new([Ok::<_, core::convert::Infallible>(BodyFrame::<Vec<u8>, ()>::Data(codec_all(DeflateEncoder::new(), b"part1").unwrap())), Ok(BodyFrame::Data(b"extra".to_vec()))].into_iter());
        assert_eq!(drain_codec_body(CodecBody::<_, _, 64>::new(two_frame, DeflateDecoder::new())).1, Some(CodecError::InvalidData));
    }

    #[test]
    fn streaming_encoders_all_levels_dynamic_huffman_stored_fallback_and_crc32_lengths() {
        let mut json = Vec::new();
        for i in 0..800usize {
            json.extend_from_slice(alloc::format!("{{\"id\":{i},\"user\":\"alice_{}\",\"active\":true,\"tags\":[\"http\",\"body\",\"codec\"]}}\n", i % 17).as_bytes());
        }
        let (mut rand, mut x) = (Vec::with_capacity(70_000), 0x9e37_79b9_7f4a_7c15u64);
        for _ in 0..70_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            rand.push((x >> 56) as u8);
        }
        let multi: Vec<u8> = (0..150_000usize).map(|i| b"abcdefghijklmnopqrstuvwxyz0123456789 \n"[(i * 7 + (i >> 6)) % 38]).collect();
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
        assert_eq!(MultipartBodyBuilder::<core::convert::Infallible>::new(b"bnd").unwrap().byterange_bytes(b"text/plain", 0, 3, 10, b"abcd").unwrap_err(), MultipartError::InvalidRange);
        assert_eq!(MultipartBodyBuilder::<core::convert::Infallible>::byteranges(b"bnd").unwrap().field(b"a", b"1").unwrap_err(), MultipartError::InvalidField);
        for (end, data) in [(4, b"1234".as_slice()), (2, b"1234")] {
            assert_eq!(MultipartBodyBuilder::<core::convert::Infallible>::byteranges(b"bnd").unwrap().byterange_bytes(b"text/plain", 0, end, 10, data).unwrap_err(), MultipartError::InvalidRange);
        }
        assert_eq!(MultipartBodyBuilder::<core::convert::Infallible>::byteranges(b"bnd").unwrap().byterange_stream(b"text/plain", 0, 4, 10, Full::new(b"12")).unwrap_err(), MultipartError::InvalidRange);

        // Coalescing 5 in-memory fields into 1 single Data frame
        let mut coal = MultipartBodyBuilder::<core::convert::Infallible>::new(b"coalesce-bnd")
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
        let mut body = MultipartBodyBuilder::new(bnd)
            .unwrap()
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
        let bodies: Vec<&[u8]> = decoded.iter().map(|p| p.body.as_slice()).collect();
        assert_eq!(bodies, vec![b"alice".as_slice(), b"hello file", b"%PDF", b"streamed-bytes"]);

        let simple = MultipartBodyBuilder::<core::convert::Infallible>::new(bnd).unwrap().field(b"k", b"val".to_vec()).unwrap().file(b"f", b"a.txt", Some(b"text/plain"), b"12345".to_vec()).unwrap().build().unwrap();
        assert_eq!(simple.size_hint().exact(), MultipartEncoder::form_data_wire_len(bnd, &[FormPartSpec::new(b"k", 3), FormPartSpec::new(b"f", 5).with_filename(b"a.txt").with_content_type(b"text/plain")]));

        let rbnd = b"range-b";
        let mut rbody = MultipartBodyBuilder::byteranges(rbnd)
            .unwrap()
            .byterange_bytes(b"text/plain", 0, 4, 20, b"hello".to_vec())
            .unwrap()
            .byterange_stream(b"text/plain", 10, 14, 20, Full::new(b"world".as_slice()))
            .unwrap()
            .build()
            .unwrap();
        let exp_rlen = byteranges_wire_len(rbnd, b"text/plain", 20, &[(0, 4), (10, 14)]);
        assert_eq!((rbody.content_type().as_str(), rbody.size_hint().exact()), ("multipart/byteranges; boundary=range-b", exp_rlen));
        assert_eq!(Collect::new(&mut rbody).collect().unwrap().body.len() as u64, exp_rlen.unwrap());

        let iter_body = IterBody::new([Ok::<BodyFrame<Vec<u8>, ()>, core::convert::Infallible>(BodyFrame::Data(b"abc".to_vec())), Ok(BodyFrame::Data(b"def".to_vec()))].into_iter());
        let unsized_mp = MultipartBodyBuilder::new(rbnd).unwrap().stream_part(b"s", None, None, iter_body).unwrap().build().unwrap();
        assert!(unsized_mp.size_hint().upper().is_none() && Collect::new(unsized_mp).collect().unwrap().body.windows(6).any(|w| w == b"abcdef"));
    }
}

#[cfg(feature = "std")]
mod std_tests {
    use std::io::{Cursor, ErrorKind, Read, Write};

    use super::codec_all;
    use marbhttp_body::body::{Body, BodyFrame, Empty, Full};
    use marbhttp_body::codec::{
        BoundedDecoder, CodecError, CodecProgress, CodecReader, CodecWriter, CompressionLevel, DecompressionGuardConfig, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder, StreamCodec, ZlibDecoder, ZlibEncoder,
    };
    use marbhttp_body::form::{FormConfig, FormDecoder, FormEncoder, FormReader, FormWriter};
    use marbhttp_body::ndjson::{NdjsonConfig, NdjsonDecoder, NdjsonEncoder, NdjsonFormat, NdjsonReader, NdjsonWriter};
    use marbhttp_body::sse::{SseConfig, SseEncoder, SseEvent, SseEventDecoder, SseReader};
    use marbhttp_body::{BodyConfig, BodyDecoder, BodyReader, BodyStreamReader, Framing, LimitedError, ReadBody};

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

    #[test]
    fn body_reader_direct_read_to_end_cl_chunked_close_and_limit_sync() {
        for size in [128usize, 65_536, 262_144] {
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let mut wire = [payload.as_slice(), b"NEXT_REQUEST"].concat();
            let mut reader: BodyReader<_> = BodyReader::new(Cursor::new(core::mem::take(&mut wire)), BodyDecoder::new(Framing::ContentLength(size as u64), BodyConfig::new()).unwrap());
            let mut out = Vec::new();
            assert_eq!((reader.read_to_end(&mut out).unwrap(), out.as_slice(), reader.buffered().is_empty()), (size, payload.as_slice(), true));
            let (mut inner, _) = reader.into_inner();
            let mut tail = Vec::new();
            inner.read_to_end(&mut tail).unwrap();
            assert_eq!(tail, b"NEXT_REQUEST");
        }
        let mut r_eof: BodyReader<_> = BodyReader::new(Cursor::new(vec![b'x'; 70_000]), BodyDecoder::new(Framing::ContentLength(100_000), BodyConfig::new()).unwrap());
        assert_eq!(r_eof.read_to_end(&mut Vec::new()).unwrap_err().kind(), ErrorKind::InvalidData);

        let mut cwire = [b"400\r\n".as_slice(), &[b'x'; 1024], b"\r\n"].concat().repeat(20);
        cwire.extend_from_slice(b"0\r\nX-Check: ok\r\n\r\nPIPELINED");
        let mut cr = BodyReader::<_, _, 4096>::new(Cursor::new(&cwire), BodyDecoder::new(Framing::Chunked, BodyConfig::new().with_max_body(64 * 1024)).unwrap());
        let mut cout = Vec::new();
        assert_eq!(cr.read_to_end(&mut cout).unwrap(), 20 * 1024);
        assert!(cout.iter().all(|&b| b == b'x') && cr.trailers() == [(b"X-Check".to_vec(), b"ok".to_vec())] && cr.into_parts().2 == b"PIPELINED");

        let payload = vec![b'z'; 10_000];
        let mut ok_cd = BodyReader::<_, _, 4096>::new(Cursor::new(&payload), BodyDecoder::new(Framing::CloseDelimited, BodyConfig::new().with_max_body(10_000)).unwrap());
        let mut cd_out = Vec::new();
        assert_eq!((ok_cd.read_to_end(&mut cd_out).unwrap(), cd_out.as_slice()), (10_000, payload.as_slice()));
        let mut over_cd = BodyReader::<_, _, 4096>::new(Cursor::new(&payload), BodyDecoder::new(Framing::CloseDelimited, BodyConfig::new().with_max_body(9_999)).unwrap());
        assert!(over_cd.read_to_end(&mut Vec::new()).is_err());

        for (wire, expected_rest) in [(b"a\r\n0123456789\r\n0\r\n\r\n".as_slice(), b"0123456789".as_slice()), (b"4\r\n0123\r\n6\r\n456789\r\n0\r\n\r\n", b"456789")] {
            let mut r = BodyReader::<_, _, 64>::new(Cursor::new(wire), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
            assert!(matches!(r.collect_bounded(4).unwrap_err(), LimitedError::LimitExceeded(_)));
            let mut rest = Vec::new();
            r.read_to_end(&mut rest).unwrap();
            assert_eq!(rest, expected_rest);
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

    #[test]
    fn codec_reader_writer_bombs_stalled_cap_multimember_and_trailing_bytes() {
        let mut out = Vec::new();
        CodecReader::<_, _>::new(Cursor::new(super::G1), BoundedDecoder::new(GzipDecoder::new(), DecompressionGuardConfig::new())).read_to_end(&mut out).unwrap();
        assert_eq!(out, b"Hello, marbhttp streaming codec! ".repeat(20));

        let mut bomb_r: CodecReader<_, _> = CodecReader::new(Cursor::new(super::BOMB), BoundedDecoder::new(GzipDecoder::new(), DecompressionGuardConfig::new().with_max_expansion_ratio(50).with_ratio_grace_bytes(4096)));
        let bomb_err = bomb_r.read_to_end(&mut Vec::new()).unwrap_err();
        assert_eq!((bomb_err.kind(), bomb_err.get_ref().and_then(|e| e.downcast_ref::<CodecError>())), (ErrorKind::InvalidData, Some(&CodecError::ExpansionRatioExceeded)));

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
        assert_eq!((err.kind(), err.get_ref().and_then(|e| e.downcast_ref::<CodecError>())), (ErrorKind::InvalidData, Some(&CodecError::InvalidData)));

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
        let mut gz = codec_all(GzipEncoder::new(), payload).unwrap();
        gz.extend_from_slice(b"EXTRA");
        let e1 = CodecReader::<_, _, 4096>::new(Cursor::new(gz.clone()), GzipDecoder::new()).read_to_end(&mut Vec::new()).unwrap_err();
        let e2 = read_to_err(CodecReader::<_, _, 4096>::new(Cursor::new(gz), GzipDecoder::new()));
        for e in [&e1, &e2] {
            assert_eq!((e.kind(), e.get_ref().and_then(|s| s.downcast_ref::<CodecError>())), (ErrorKind::InvalidData, Some(&CodecError::InvalidData)));
        }
        let mut z = codec_all(ZlibEncoder::new(), payload).unwrap();
        z.push(0xAA);
        assert_eq!(read_to_err(CodecReader::<_, _, 4096>::new(Cursor::new(z.clone()), ZlibDecoder::new())).kind(), ErrorKind::InvalidData);
        assert_eq!(CodecReader::<_, _, 4096>::new(Cursor::new(z.clone()), ZlibDecoder::new()).read_to_end(&mut Vec::new()).unwrap_err().kind(), ErrorKind::InvalidData);
        let (mut rz_big, mut big_buf) = (CodecReader::<_, _, 4096>::new(Cursor::new(z), ZlibDecoder::new()), [0u8; 128]);
        let n = rz_big.read(&mut big_buf).unwrap();
        assert_eq!(&big_buf[..n], payload.as_slice());
        assert_eq!(rz_big.read(&mut big_buf).unwrap_err().kind(), ErrorKind::InvalidData);
        let mut d = codec_all(DeflateEncoder::new(), payload).unwrap();
        d.push(0xBB);
        assert_eq!(CodecReader::<_, _, 4096>::new(Cursor::new(d), DeflateDecoder::new()).read_to_end(&mut Vec::new()).unwrap_err().kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn streaming_error_latching_regressions() {
        use marbhttp_body::codec::{CodecBody, DecompressionGuardConfig, StreamCodec};
        use marbhttp_body::ndjson::{NdjsonConfig, NdjsonDecoder, NdjsonError, NdjsonReadError, NdjsonReader};
        use marbhttp_body::{Body, BodyFrame, Full};

        let payload = b"streaming latching regression payload";

        // 1. CodecReader trailing bytes stay strictly latched across subsequent reads
        let mut gz_trail = codec_all(GzipEncoder::new(), payload).unwrap();
        gz_trail.extend_from_slice(b"EXTRA");
        let mut cr = CodecReader::<_, _, 64>::new(Cursor::new(gz_trail), GzipDecoder::new());
        let mut buf = [0u8; 64];
        while let Ok(n) = cr.read(&mut buf) {
            assert!(n > 0, "CodecReader returned clean EOF on trailing bytes");
        }
        for _ in 0..3 {
            let err = cr.read(&mut buf).unwrap_err();
            assert_eq!((err.kind(), err.get_ref().and_then(|s| s.downcast_ref::<CodecError>())), (ErrorKind::InvalidData, Some(&CodecError::InvalidData)));
        }

        // 2. CodecReader truncated stream stays strictly latched on UnexpectedEof
        let gz_full = codec_all(GzipEncoder::new(), payload).unwrap();
        let gz_trunc = &gz_full[..gz_full.len() - 4];
        let mut cr_trunc = CodecReader::<_, _, 64>::new(Cursor::new(gz_trunc), GzipDecoder::new());
        let _ = cr_trunc.read(&mut buf);
        for _ in 0..3 {
            let err = cr_trunc.read(&mut buf).unwrap_err();
            assert_eq!((err.kind(), err.get_ref().and_then(|s| s.downcast_ref::<CodecError>())), (ErrorKind::UnexpectedEof, Some(&CodecError::UnexpectedEof)));
        }

        // 3. BoundedDecoder decompression bomb stays strictly latched in CodecReader and is_finished() is false
        let zeros = vec![0u8; 4096];
        let gz_bomb = codec_all(GzipEncoder::new(), &zeros).unwrap();
        let mut bdec = BoundedDecoder::new(GzipDecoder::new(), DecompressionGuardConfig::new().with_max_output_bytes(512).with_max_expansion_ratio(0));
        let mut out_tmp = [0u8; 1024];
        let bomb_err = bdec.process(&gz_bomb, &mut out_tmp, true).unwrap_err();
        assert_eq!(bomb_err, CodecError::DecompressedTooLarge);
        assert!(!bdec.is_finished());
        let mut cr_bomb = CodecReader::<_, _, 64>::new(Cursor::new(gz_bomb), BoundedDecoder::new(GzipDecoder::new(), DecompressionGuardConfig::new().with_max_output_bytes(512).with_max_expansion_ratio(0)));
        let mut drained = Vec::new();
        let first_err = cr_bomb.read_to_end(&mut drained).unwrap_err();
        assert_eq!((first_err.kind(), first_err.get_ref().and_then(|s| s.downcast_ref::<CodecError>())), (ErrorKind::InvalidData, Some(&CodecError::DecompressedTooLarge)));
        for _ in 0..3 {
            let err = cr_bomb.read(&mut buf).unwrap_err();
            assert_eq!((err.kind(), err.get_ref().and_then(|s| s.downcast_ref::<CodecError>())), (ErrorKind::InvalidData, Some(&CodecError::DecompressedTooLarge)));
        }

        // 4. CodecBody trailing bytes and truncated stream stay strictly latched across next_frame()
        let mut gz_body_trail = codec_all(GzipEncoder::new(), payload).unwrap();
        gz_body_trail.push(0x99);
        let mut cb_trail = CodecBody::<_, _, 64>::new(Full::new(gz_body_trail), GzipDecoder::new());
        while let Ok(Some(BodyFrame::Data(_))) = cb_trail.next_frame() {}
        for _ in 0..3 {
            assert_eq!(cb_trail.next_frame().unwrap_err(), CodecError::InvalidData);
        }

        let mut cb_trunc = CodecBody::<_, _, 64>::new(Full::new(gz_trunc.to_vec()), GzipDecoder::new());
        while let Ok(Some(BodyFrame::Data(_))) = cb_trunc.next_frame() {}
        for _ in 0..3 {
            assert_eq!(cb_trunc.next_frame().unwrap_err(), CodecError::UnexpectedEof);
        }

        // 5. NdjsonReader errors at EOF (TruncatedRecord, InvalidUtf8) and mid-stream (RecordTooLarge) stay strictly latched
        let mut nr_trunc = NdjsonReader::<_, 32>::new(Cursor::new(b"{\"a\":1}\n{\"b\":2}".as_slice()), NdjsonDecoder::new(NdjsonConfig::new().with_allow_trailing_without_lf(false)));
        assert_eq!(nr_trunc.next_record().unwrap(), Some(b"{\"a\":1}".to_vec()));
        for _ in 0..3 {
            assert!(matches!(nr_trunc.next_record(), Err(NdjsonReadError::Ndjson(NdjsonError::TruncatedRecord))));
        }

        let mut nr_utf8 = NdjsonReader::<_, 32>::new(Cursor::new(b"{\"a\":1}\n\xFF\xFE".as_slice()), NdjsonDecoder::new(NdjsonConfig::new().with_require_utf8(true).with_allow_trailing_without_lf(true)));
        assert_eq!(nr_utf8.next_record().unwrap(), Some(b"{\"a\":1}".to_vec()));
        for _ in 0..3 {
            assert!(matches!(nr_utf8.next_record(), Err(NdjsonReadError::Ndjson(NdjsonError::InvalidUtf8))));
        }

        let mut nr_big = NdjsonReader::<_, 32>::new(Cursor::new(b"123456789\n".as_slice()), NdjsonDecoder::new(NdjsonConfig::new().with_max_record_bytes(4)));
        for _ in 0..3 {
            assert!(matches!(nr_big.next_record(), Err(NdjsonReadError::Ndjson(NdjsonError::RecordTooLarge))));
        }
    }
}

#[cfg(feature = "alloc")]
#[test]
fn deflate_streaming_incremental_freqs_reset_and_huffman_clamping() {
    use marbhttp_body::codec::{CompressionLevel, DeflateDecoder, DeflateEncoder};

    // 1. Streaming many small chunks across block flushes + window slide + reset/reuse.
    let mut payload = alloc::vec::Vec::with_capacity(90_000);
    for i in 0..90_000usize {
        payload.push(if i % 17 < 12 { b'a' + (i % 13) as u8 } else { ((i * 31) ^ (i >> 3)) as u8 });
    }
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
