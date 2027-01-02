#[cfg(feature = "std")]
use crate::common::io::FailOnceWriter;
#[cfg(feature = "std")]
use crate::common::io::FailReader;
use crate::mp_common;

use crate::common::{assert_enc_err, assert_hash_eq, enc_with, with_sink, TestSink};
use marbhttp_body::multipart::{
    byteranges_wire_len, decode_rfc8187_utf8, extract_multipart_boundary, parse_content_disposition, unescape_quoted_string, validate_boundary, ContentDisposition, FieldRule, FormPartSpec, MultipartConfig,
    MultipartConfig as MC, MultipartDecoder, MultipartEncoder, MultipartError, MultipartError as ME, MultipartFieldRules, MultipartStep, MultipartStep as MS, MAX_BOUNDARY_LEN,
};
#[cfg(feature = "alloc")]
use marbhttp_body::multipart::{collect_multipart_bounded, collect_multipart_bounded_with_rules, CollectedPart, ContentRange, MultipartConstraints};
#[cfg(feature = "std")]
use marbhttp_body::multipart::{MultipartReadError, MultipartReader, MultipartWriteError, MultipartWriter};
use marbhttp_body::{ByteSink, SliceSink};
use mp_common::{drive_multipart, drive_multipart_dec, drive_multipart_hdrs, drive_multipart_with_rules};
#[cfg(feature = "std")]
use std::io::{self, Cursor, ErrorKind, Read, Write};

type HdrUs = (Vec<u8>, Vec<u8>, bool);
fn drive_chunks(boundary: &[u8], wire: &[u8], cfg: MultipartConfig, chunk_size: usize) -> Result<Vec<mp_common::Part<HdrUs>>, MultipartError> {
    drive_multipart(boundary, wire, cfg, chunk_size, |n, v, u| (n.to_vec(), v.to_vec(), u))
}
fn mp_dec(bnd: &[u8], cfg: MultipartConfig) -> MultipartDecoder {
    MultipartDecoder::new(bnd, cfg).unwrap()
}
fn enc_ts(bnd: &[u8], f: impl FnOnce(&mut MultipartEncoder, &mut TestSink)) -> Vec<u8> {
    let (mut wire, mut enc) = (TestSink::default(), MultipartEncoder::new(bnd).unwrap());
    f(&mut enc, &mut wire);
    enc.finish(&mut wire).unwrap();
    wire.0
}
#[cfg(feature = "alloc")]
fn mp_collect(bnd: &[u8], cfg: MultipartConfig, wire: &[u8], cap: usize) -> Result<Vec<CollectedPart>, MultipartError> {
    mp_dec(bnd, cfg).collect_bounded(wire, cap)
}
#[cfg(feature = "alloc")]
fn mp_collect_rules(bnd: &[u8], wire: &[u8], cap: usize, c: &MultipartConstraints) -> Result<Vec<CollectedPart>, MultipartError> {
    mp_dec(bnd, MultipartConfig::new()).collect_bounded_with_rules(wire, cap, c)
}
#[cfg(feature = "std")]
fn mp_reader<'a, const N: usize>(data: &'a [u8], bnd: &[u8], cfg: MultipartConfig) -> MultipartReader<Cursor<&'a [u8]>, MultipartDecoder, N> {
    MultipartReader::<_, _, N>::from_boundary(Cursor::new(data), bnd, cfg).unwrap()
}
#[cfg(feature = "std")]
fn mp_reader_ct<'a, const N: usize>(data: &'a [u8], ct: &[u8], cfg: MultipartConfig) -> MultipartReader<Cursor<&'a [u8]>, MultipartDecoder, N> {
    MultipartReader::<_, _, N>::from_content_type(Cursor::new(data), ct, cfg).unwrap()
}

#[test]
fn boundary_validation_rfc2046_edges() {
    for (b, m, exp) in [
        (b"".as_slice(), 70, Err(ME::InvalidBoundary)),
        (&[b'a'; 71][..], 70, Err(ME::InvalidBoundary)),
        (&[b'a'; 70][..], 70, Ok(())),
        (b"abc ", 70, Err(ME::InvalidBoundary)),
        (b"a b", 70, Ok(())),
        (b"----WebKitFormBoundary'()+_,-./:=?", 70, Ok(())),
        (b"bad\r\n", 70, Err(ME::InvalidBoundary)),
        (b"bad;semi", 70, Err(ME::InvalidBoundary)),
        (b"too_long", 5, Err(ME::InvalidBoundary)),
    ] {
        assert_eq!(validate_boundary(b, m), exp);
    }
    assert_eq!(MAX_BOUNDARY_LEN, 70);
}

#[test]
fn form_data_roundtrip_and_arbitrary_splits() {
    let (boundary, mut out) = (b"----marbhttpBoundary7MA4YWxkTrZu0gW", [0u8; 1024]);
    let (mut enc, mut sink) = (MultipartEncoder::new(boundary).unwrap(), SliceSink::new(&mut out));
    enc.start_form_part(b"field1", None, None, [], &mut sink).unwrap();
    enc.write_body(b"value-one", &mut sink).unwrap();
    enc.start_form_part(b"file1", Some(b"hello.txt"), Some(b"text/plain"), [(b"X-Custom".as_slice(), b"yes".as_slice())], &mut sink).unwrap();
    enc.write_body(b"line1\r\n--not-a-boundary\r\n----marbhttpBoundary7MA4YWxkTrZu0gW-extra\r\nline2", &mut sink).unwrap();
    enc.start_form_part(b"empty", None, None, [], &mut sink).unwrap();
    enc.finish(&mut sink).unwrap();
    assert!(enc.is_finished() && enc.wire_written() as usize == sink.as_slice().len());
    let wire = sink.as_slice();
    let expected = drive_multipart_hdrs(boundary, wire, MC::new(), usize::MAX).unwrap();
    assert_eq!(
        (expected.len(), expected[0].1.as_slice(), expected[1].1.as_slice(), expected[2].1.as_slice()),
        (3, b"value-one".as_slice(), b"line1\r\n--not-a-boundary\r\n----marbhttpBoundary7MA4YWxkTrZu0gW-extra\r\nline2".as_slice(), b"".as_slice())
    );
    assert_eq!(parse_content_disposition(&expected[0].0[0].1).unwrap(), ContentDisposition { disposition_type: b"form-data", name: Some(b"field1"), filename: None, filename_ext: None });
    assert_eq!(parse_content_disposition(&expected[1].0[0].1).unwrap(), ContentDisposition { disposition_type: b"form-data", name: Some(b"file1"), filename: Some(b"hello.txt"), filename_ext: None });
    for split in [1, 2, 3, 5, 7, 13, 31, 64, 128] {
        assert_eq!(drive_multipart_hdrs(boundary, wire, MC::new(), split).unwrap(), expected, "mismatch at split={split}");
    }
}

#[test]
fn byteranges_roundtrip_and_exact_wire_len() {
    let (boundary, entity, ranges) = (b"3d6b6a416f9b5", b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ", [(0u64, 9u64), (15u64, 20u64), (35u64, 35u64)]);
    let expected_len = byteranges_wire_len(boundary, b"application/octet-stream", entity.len() as u64, &ranges).unwrap();
    let (mut enc, mut out, mut out2) = (MultipartEncoder::new(boundary).unwrap(), [0u8; 1024], [0u8; 64]);
    let mut sink = SliceSink::new(&mut out);
    for &(s, e) in &ranges {
        enc.start_byterange_part(b"application/octet-stream", s, e, entity.len() as u64, &mut sink).unwrap();
        enc.write_body(&entity[s as usize..=e as usize], &mut sink).unwrap();
    }
    enc.finish(&mut sink).unwrap();
    assert_eq!((sink.as_slice().len() as u64, enc.wire_written()), (expected_len, expected_len));
    for split in [1, 4, 19, usize::MAX] {
        let parts = drive_multipart_hdrs(boundary, sink.as_slice(), MC::new(), split).unwrap();
        assert_eq!(
            (parts.len(), parts[0].1.as_slice(), parts[1].1.as_slice(), parts[2].1.as_slice(), parts[0].0[1].clone()),
            (3, b"0123456789".as_slice(), b"FGHIJK".as_slice(), b"Z".as_slice(), (b"Content-Range".to_vec(), b"bytes 0-9/36".to_vec()))
        );
    }
    let empty_len = byteranges_wire_len(boundary, b"text/plain", 10, &[]).unwrap();
    enc.reset();
    let mut sink2 = SliceSink::new(&mut out2);
    enc.finish(&mut sink2).unwrap();
    assert_eq!(sink2.as_slice().len() as u64, empty_len);
    for (b, ct, r) in [(boundary.as_slice(), b"text/plain".as_slice(), [(5, 4)].as_slice()), (boundary, b"text/plain", &[(0, 10)]), (b"", b"text/plain", &[(0, 1)]), (boundary, b"text/plain\r\n", &[(0, 1)])] {
        assert_eq!(byteranges_wire_len(b, ct, 10, r), None);
    }
}

#[test]
fn preamble_epilogue_eof_bare_lf_and_zero_parts() {
    let (b, wire, lead_crlf, lf_wire) = (b"bnd", b"ignored preamble\r\n--bnd  \t\r\nX-A: 1\r\n\r\nhi\r\n--bnd--\r\ntrailing epilogue", b"\r\n--bnd\r\n\r\nok\r\n--bnd--", b"--bnd\nX-A: 1\n\nhi\n--bnd--\n");
    let exp_hi = vec![(vec![(b"X-A".to_vec(), b"1".to_vec())], b"hi".to_vec())];
    for split in [1, 3, usize::MAX] {
        assert_eq!(drive_multipart_hdrs(b, wire, MC::new(), split).unwrap(), exp_hi);
    }
    for split in [1, usize::MAX] {
        assert_eq!(drive_multipart_hdrs(b, lead_crlf, MC::new(), split).unwrap(), vec![(vec![], b"ok".to_vec())]);
    }
    assert_eq!((drive_multipart_hdrs(b, b"--bnd--\r\n", MC::new(), 1).unwrap(), drive_multipart_hdrs(b, b"--bnd--", MC::new(), 1).unwrap()), (vec![], vec![]));
    assert_eq!(drive_multipart_hdrs(b, lf_wire, MC::new(), 1), Err(ME::MalformedDelimiter));
    for split in [1, 4, usize::MAX] {
        assert_eq!(drive_multipart_hdrs(b, lf_wire, MC::new().with_strict_crlf(false), split).unwrap(), exp_hi);
    }
}

#[test]
fn dos_caps_and_error_latching() {
    let b = b"b";
    for (w, cfg, err) in [
        (b"--b\r\n\r\na\r\n--b\r\n\r\nb\r\n--b--\r\n".as_slice(), MC::new().with_max_parts(1), ME::TooManyParts),
        (b"--b\r\nA: 1\r\nB: 2\r\n\r\nx\r\n--b--\r\n", MC::new().with_max_part_headers(1), ME::TooManyHeaders),
        (b"--b\r\nX-Long: 1234567890\r\n\r\nx\r\n--b--\r\n", MC::new().with_max_part_header_line(10), ME::HeaderLineTooLong),
        (b"--b\r\nA: 12345\r\nB: 67890\r\n\r\nx\r\n--b--\r\n", MC::new().with_max_header_bytes_per_part(15), ME::HeaderBytesTooLarge),
        (b"--b\r\nA: 12345\r\n\r\nx\r\n--b\r\nB: 67890\r\n\r\ny\r\n--b--\r\n", MC::new().with_max_total_header_bytes(15), ME::HeaderBytesTooLarge),
        (b"--b\r\n\r\n123456\r\n--b--\r\n", MC::new().with_max_part_body(5), ME::PartBodyTooLarge),
        (b"--b\r\n\r\n1234\r\n--b\r\n\r\n5678\r\n--b--\r\n", MC::new().with_max_part_body(4).with_max_total_body(6), ME::TotalBodyTooLarge),
        (b"0123456789\r\n--b\r\n\r\nx\r\n--b--\r\n", MC::new().with_max_preamble_bytes(5), ME::PreambleTooLarge),
        (b"--b\r\n\r\nx\r\n--b--\r\n0123456789", MC::new().with_max_epilogue_bytes(5), ME::EpilogueTooLarge),
        (b"--b\r\n\r\nunterminated", MC::new(), ME::PrematureEof),
    ] {
        assert_eq!(drive_multipart_hdrs(b, w, cfg, 1), Err(err));
    }
    let mut dec = MultipartDecoder::new(b, MC::new().with_max_part_body(2)).unwrap();
    assert_eq!(dec.step(b"--b\r\n\r\n12345\r\n--b--\r\n"), Ok(MS::PartStart { consumed: 5 }));
    assert_eq!(dec.step(b"\r\n12345\r\n--b--\r\n"), Ok(MS::HeadersEnd { consumed: 2 }));
    assert_eq!((dec.step(b"12345\r\n--b--\r\n"), dec.step(b"--b--\r\n"), dec.finish_eof()), (Err(ME::PartBodyTooLarge), Err(ME::PartBodyTooLarge), Err(ME::PartBodyTooLarge)));
    dec.reset();
    assert_eq!(dec.step(b"--b--\r\n"), Ok(MS::Done { consumed: 7 }));
}

#[test]
fn content_disposition_and_encoder_injection_guards() {
    let cd = parse_content_disposition(br#"form-data; name="avatar"; filename="a\"b.png"; filename*=UTF-8''%E2%9C%93.png"#).unwrap();
    assert_eq!(cd, ContentDisposition { disposition_type: b"form-data", name: Some(b"avatar"), filename: Some(br#"a\"b.png"#), filename_ext: Some(b"UTF-8''%E2%9C%93.png") });
    for bad in
        [b"".as_slice(), b"form-data; ", b"form-data; name=\"a\"; name=\"b\"", b"form-data; name=\"unclosed", b"form-data; name=\"a\" garbage", b"form-data; name=\"a\r\nX-Inject: 1\"", b"form-data; filename*=badformat"]
    {
        assert_eq!(parse_content_disposition(bad), Err(ME::InvalidContentDisposition), "expected err for {bad:?}");
    }
    let (mut enc, mut buf) = (MultipartEncoder::new(b"bnd").unwrap(), [0u8; 64]);
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!(enc.start_form_part(b"bad\r\nname", None, None, [], &mut sink), Err(ME::InvalidField));
    assert_eq!(enc.start_form_part(b"ok", Some(b"bad\"quote"), None, [], &mut sink), Err(ME::InvalidField));
    assert_eq!(enc.start_form_part(b"ok", None, Some(b"text/plain\x00"), [], &mut sink), Err(ME::InvalidField));
    assert_eq!(enc.start_part([(b"Bad Name".as_slice(), b"v".as_slice())], &mut sink), Err(ME::InvalidField));
    assert_eq!(sink.as_slice().len(), 0);
}

#[test]
fn adversarial_repeated_prefix_bmh_linear() {
    let boundary = [b'a'; 64];
    let wire = [b"--".as_slice(), &boundary, b"\r\n\r\n", &vec![b'a'; 65_536], b"\r\n--", &boundary, b"--\r\n"].concat();
    let parts = drive_multipart_hdrs(&boundary, &wire, MC::new(), usize::MAX).unwrap();
    assert_eq!((parts.len(), parts[0].1.len()), (1, 65_536));
}

use crate::counting_sink::CountingSink;

#[test]
fn fragmented_one_byte_header_upload_linear_and_exact() {
    let (boundary, long_val) = (b"guard-bnd-linear", vec![b'v'; 7_500]);
    let wire = [b"--guard-bnd-linear\r\nX-Long-Header: ".as_slice(), &long_val, b"\r\nX_With_Underscore: ok\r\n\r\nhello payload\r\n--guard-bnd-linear--\r\n"].concat();
    let parts = drive_chunks(boundary, &wire, MultipartConfig::new().with_max_part_header_line(8_000).with_max_header_bytes_per_part(16_384), 1).unwrap();
    assert_eq!((parts.len(), parts[0].0.len(), parts[0].1.as_slice()), (1, 2, b"hello payload".as_slice()));
    assert_eq!((&parts[0].0[0], &parts[0].0[1]), (&(b"X-Long-Header".to_vec(), long_val, false), &(b"X_With_Underscore".to_vec(), b"ok".to_vec(), true)));
    let exact = drive_chunks(b"b", b"--b\r\nX-A: 12345\r\n\r\nok\r\n--b--\r\n", MultipartConfig::new().with_max_part_header_line(10), 1).unwrap();
    assert_eq!(exact[0].0[0], (b"X-A".to_vec(), b"12345".to_vec(), false));
    assert_eq!(drive_chunks(b"b", b"--b\r\nX-A: 123456\r\n\r\nok\r\n--b--\r\n", MultipartConfig::new().with_max_part_header_line(10), 1), Err(MultipartError::HeaderLineTooLong));
}

#[test]
fn part_header_value_control_bytes_rejected_and_htab_allowed() {
    for ctl in [0x00u8, 0x01, 0x0B, 0x0C, 0x1F, 0x7F] {
        let wire = [b"--b\r\nX-Test: a".as_slice(), &[ctl], b"b\r\n\r\nok\r\n--b--\r\n"].concat();
        for chunk in [1usize, usize::MAX] {
            assert_eq!(drive_chunks(b"b", &wire, MultipartConfig::new(), chunk), Err(MultipartError::MalformedHeader), "ctl=0x{ctl:02x} chunk={chunk}");
        }
    }
    for chunk in [1usize, usize::MAX] {
        assert_eq!(drive_chunks(b"b", b"--b\r\nX-Test: a\rb\r\n\r\nok\r\n--b--\r\n", MultipartConfig::new(), chunk), Err(MultipartError::MalformedHeader));
        let parts = drive_chunks(b"b", b"--b\r\nX-Tab: \t hello\tworld \t\r\n\r\nbody\r\n--b--\r\n", MultipartConfig::new(), chunk).unwrap();
        assert_eq!((&parts[0].0[0], parts[0].1.as_slice()), (&(b"X-Tab".to_vec(), b"hello\tworld".to_vec(), false), b"body".as_slice()));
    }
}

#[test]
fn content_disposition_filename_ext_rfc5987_validation() {
    assert_eq!(
        parse_content_disposition(b"form-data; name=\"f\"; filename*=UTF-8''hello%20world.txt").unwrap(),
        ContentDisposition { disposition_type: b"form-data", name: Some(b"f"), filename: None, filename_ext: Some(b"UTF-8''hello%20world.txt") }
    );
    assert_eq!(parse_content_disposition(b"attachment; filename*=utf-8'en-US'report%2D2026%2Epdf").unwrap().filename_ext, Some(b"utf-8'en-US'report%2D2026%2Epdf".as_slice()));
    let pfx = b"form-data; filename*=".as_slice();
    for bad_suf in [
        b"\"UTF-8''hello%20world.txt\"".as_slice(),
        b"\"garbage\"",
        b"UTF-8''bad%2G.txt",
        b"UTF-8''truncated%2",
        b"UTF-8''dangling%",
        b"''missing-charset.txt",
        b"UTF-8'only-one-quote.txt",
        b"UTF-8'-badlang'a.txt",
        b"UTF-8'badlang-'a.txt",
        b"UTF-8''unencoded space.txt",
        b"UTF-8''extra'quote.txt",
        b"BAD/CHARSET''a.txt",
    ] {
        let bad = [pfx, bad_suf].concat();
        assert_eq!(parse_content_disposition(&bad), Err(MultipartError::InvalidContentDisposition), "expected err for {bad:?}");
    }
}

#[test]
fn multipart_encoder_batched_writes_and_decoder_roundtrip() {
    let (boundary, mut buf, big_val) = (b"batch-bnd-42", [0u8; 2048], vec![b'x'; 700]);
    let (mut enc, mut sink) = (MultipartEncoder::new(boundary).unwrap(), CountingSink::new(&mut buf));
    enc.start_form_part(b"field", Some(b"note.txt"), Some(b"text/plain"), [(b"X-Extra".as_slice(), b"val".as_slice())], &mut sink).unwrap();
    assert_eq!(sink.writes, 1);
    enc.write_body(b"hello batched multipart", &mut sink).unwrap();
    assert_eq!(sink.writes, 2);
    enc.start_part([(b"X-Big".as_slice(), big_val.as_slice())], &mut sink).unwrap();
    enc.write_body(b"second part", &mut sink).unwrap();
    let wbf = sink.writes;
    enc.finish(&mut sink).unwrap();
    assert_eq!((sink.writes, enc.wire_written() as usize), (wbf + 1, sink.inner.len()));
    for chunk in [1usize, 7, 64, usize::MAX] {
        let parts = drive_chunks(boundary, sink.inner.as_slice(), MultipartConfig::new(), chunk).unwrap();
        assert_eq!((parts.len(), parts[0].1.as_slice(), &parts[1].0, parts[1].1.as_slice()), (2, b"hello batched multipart".as_slice(), &vec![(b"X-Big".to_vec(), big_val.clone(), false)], b"second part".as_slice()));
    }
    let (mut enc2, mut small) = (MultipartEncoder::new(boundary).unwrap(), [0u8; 1024]);
    let mut ss = SliceSink::new(&mut small);
    assert_eq!(enc2.start_part([(b"X-Big".as_slice(), big_val.as_slice()), (b"Bad Name".as_slice(), b"1".as_slice())], &mut ss), Err(MultipartError::InvalidField));
    assert_eq!(ss.as_slice().len(), 0);
}

#[test]
fn multipart_rfc2046_nested_prefix_and_binary_delimiters() {
    let (bnd, body_all_splits) = (b"bnd", b"before\r\n--bnd_inner\r\n--bnd-nested\r\n--bnd foo\r\n--bnd\rX\r\n--bnd123\r\nafter");
    let wire = [b"preamble\r\n--bnd_prefix\r\n--bnd\r\nContent-Type: application/octet-stream\r\n\r\n".as_slice(), body_all_splits, b"\r\n--bnd \t \r\n\r\nsecond\r\n--bnd-- \t \r\n"].concat();
    for step_sz in [1, 2, 3, 7, wire.len()] {
        let parts = drive_multipart_hdrs(bnd, &wire, MultipartConfig::new(), step_sz).unwrap_or_else(|e| panic!("step_sz={step_sz} failed: {e:?}"));
        assert_eq!((parts.len(), parts[0].1.as_slice(), parts[1].1.as_slice()), (2, body_all_splits.as_slice(), b"second".as_slice()), "step_sz={step_sz}");
    }
    let cd_pfx = b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--bnd--".as_slice();
    let min_pfx = b"--bnd\r\n\r\nhi\r\n--bnd--".as_slice();
    let mut malformed_close_cases: Vec<Vec<u8>> = [b"\r \n".as_slice(), b"\r\x06\n", b"\r*", b"\r\x0b", b"\rB", b"\r'\n"].into_iter().map(|s| [cd_pfx, s].concat()).collect();
    malformed_close_cases.extend([b"\rX".as_slice(), b"X", b"-", b"nested\r\n", b"nested\r\n--bnd--\r\n", b" \t \rX", b" \t X"].into_iter().map(|s| [min_pfx, s].concat()));
    malformed_close_cases.extend([b"pre\r\n--bnd--\rX".to_vec(), b"pre\r\n--bnd--notclose\r\n--bnd\r\n\r\nhi\r\n--bnd--\r\n".to_vec(), b"--bnd--\rX".to_vec(), b"--bnd-- \t \rX".to_vec()]);
    for bad in &malformed_close_cases {
        for strict in [true, false] {
            let cfg = MultipartConfig::new().with_strict_crlf(strict);
            let full = drive_multipart_hdrs(bnd, bad, cfg, bad.len());
            assert_eq!(full, Err(MultipartError::MalformedDelimiter), "strict={strict} bad={bad:?}");
            for step_sz in [1, 2, 3, 5, 7] {
                assert_eq!(drive_multipart_hdrs(bnd, bad, cfg, step_sz), full, "strict={strict} step_sz={step_sz} bad={bad:?}");
            }
        }
    }
    let overlong_pad = [min_pfx, &[b' '; 65], b"\r\n"].concat();
    for step_sz in [1, 2, 7, 32, overlong_pad.len()] {
        assert_eq!(drive_multipart_hdrs(bnd, &overlong_pad, MultipartConfig::new(), step_sz), Err(MultipartError::MalformedDelimiter), "step_sz={step_sz}");
    }
}

#[test]
fn multipart_finish_eof_dangling_cr_strict_vs_lenient() {
    let wire = b"--bnd\r\n\r\nhi\r\n--bnd--\r";
    for step_sz in [1, 3, wire.len()] {
        assert_eq!(drive_multipart_hdrs(b"bnd", wire, MultipartConfig::new().with_strict_crlf(true), step_sz), Err(MultipartError::MalformedDelimiter));
        let parts = drive_multipart_hdrs(b"bnd", wire, MultipartConfig::new().with_strict_crlf(false), step_sz).unwrap();
        assert_eq!((parts.len(), parts[0].1.as_slice()), (1, b"hi".as_slice()));
    }
    let parts = drive_multipart_hdrs(b"bnd", b"--bnd\r\n\r\nhi\r\n--bnd--\r\n", MultipartConfig::new().with_strict_crlf(true), 1).unwrap();
    assert_eq!((parts.len(), parts[0].1.as_slice()), (1, b"hi".as_slice()));
}

#[test]
fn multipart_encoder_rejects_duplicate_cd_and_ct_atomically() {
    let (mut enc, mut buf) = (MultipartEncoder::new(b"bnd").unwrap(), [0u8; 512]);
    let mut out = SliceSink::new(&mut buf);
    for (ct, hdrs) in [
        (None, &[(b"content-disposition".as_slice(), b"form-data; name=\"evil\"".as_slice())][..]),
        (Some(b"text/plain".as_slice()), &[(b"Content-Type".as_slice(), b"text/html".as_slice())][..]),
        (None, &[(b"Content-Type".as_slice(), b"text/plain".as_slice()), (b"content-type".as_slice(), b"text/html".as_slice())][..]),
    ] {
        assert_eq!(enc.start_form_part(b"field", None, ct, hdrs.iter().copied(), &mut out), Err(MultipartError::InvalidField));
        assert!(out.as_slice().is_empty() && enc.wire_written() == 0);
    }
    let n = enc.start_form_part(b"field", None, None, [(b"Content-Type".as_slice(), b"text/plain".as_slice())], &mut out).unwrap();
    assert!(n == out.as_slice().len() && out.as_slice().windows(24).any(|w| w == b"Content-Type: text/plain"));
}

#[test]
fn multipart_counters_not_mutated_on_limit_errors_and_reset_recovers() {
    let wire = b"--bnd\r\n\r\n12345\r\n--bnd\r\n\r\n67890\r\n--bnd--\r\n";
    let drive_err = |dec: &mut MultipartDecoder| -> (MultipartError, usize) {
        let mut off = 0;
        loop {
            match dec.step(&wire[off..]) {
                Ok(MultipartStep::PartStart { consumed } | MultipartStep::HeadersEnd { consumed } | MultipartStep::Body { consumed, .. } | MultipartStep::PartEnd { consumed }) => off += consumed,
                Err(e) => return (e, off),
                other => panic!("unexpected {other:?}"),
            }
        }
    };
    let mut dec = mp_dec(b"bnd", MultipartConfig::new().with_max_parts(1));
    let (err, off) = drive_err(&mut dec);
    assert_eq!((err, dec.part_count(), dec.step(&wire[off..]), dec.finish_eof()), (MultipartError::TooManyParts, 1, Err(MultipartError::TooManyParts), Err(MultipartError::TooManyParts)));
    dec.reset();
    assert_eq!((dec.part_count(), dec.total_body_bytes()), (0, 0));
    let mut dec2 = mp_dec(b"bnd", MultipartConfig::new().with_max_part_body(3));
    assert_eq!((drive_err(&mut dec2).0, dec2.total_body_bytes()), (MultipartError::PartBodyTooLarge, 0));
}

#[test]
fn multipart_adversarial_70b_repetitive_boundary_correctness() {
    let mut bnd = [b'a'; 70];
    bnd[69] = b'X';
    let body = [b"\r\n--".as_slice(), &bnd[..69], b"Y"].concat().repeat(2048);
    let wire = [b"--".as_slice(), &bnd, b"\r\n\r\n", &body, b"\r\n--", &bnd, b"--\r\n"].concat();
    let parts = drive_multipart_hdrs(&bnd, &wire, MultipartConfig::new(), wire.len()).unwrap();
    assert_eq!((parts.len(), parts[0].1.as_slice()), (1, body.as_slice()));
}

#[test]
fn content_disposition_strict_ctl_rejection_and_unescape_name() {
    let mut buf = [0u8; 32];
    for ctl in [0x00u8, 0x01, 0x09, 0x0A, 0x0D, 0x1F, 0x7F] {
        let (name_raw, name_esc) = ([b"form-data; name=\"a".as_slice(), &[ctl], b"b\""].concat(), [b"form-data; name=\"a\\".as_slice(), &[ctl], b"b\""].concat());
        let (fn_raw, fn_esc) = ([b"form-data; name=\"k\"; filename=\"a".as_slice(), &[ctl], b"b\""].concat(), [b"form-data; name=\"k\"; filename=\"a\\".as_slice(), &[ctl], b"b\""].concat());
        let (ext_hdr, ext_val) = (format!("form-data; name=\"k\"; filename*=UTF-8''a%{ctl:02X}b"), format!("UTF-8''a%{ctl:02X}b"));
        for raw in [&name_raw[..], &name_esc[..], &fn_raw[..], &fn_esc[..], ext_hdr.as_bytes()] {
            assert_eq!(parse_content_disposition(raw), Err(MultipartError::InvalidContentDisposition), "ctl {ctl:#x}");
        }
        assert_eq!(decode_rfc8187_utf8(ext_val.as_bytes(), &mut buf), Err(MultipartError::InvalidContentDisposition), "ext dec {ctl:#x}");
    }
    for bad_ext in [b"UTF-8'-en'a.txt".as_slice(), b"UTF-8'en-'a.txt", b"UTF-8'en_US'a.txt", b"''a.txt", b"ISO-8859-1''a.txt"] {
        assert_eq!(decode_rfc8187_utf8(bad_ext, &mut buf), Err(MultipartError::InvalidContentDisposition));
    }
    let cd = parse_content_disposition(br#"form-data; name="a\"b\\c"; filename="f\"1.txt""#).unwrap();
    assert_eq!(cd.unescape_name(&mut buf).unwrap(), Some(br#"a"b\c"#.as_slice()));
    assert_eq!(cd.unescape_filename(&mut buf).unwrap(), Some(br#"f"1.txt"#.as_slice()));
    let mut tiny = [0u8; 2];
    assert_eq!((cd.unescape_name(&mut tiny), parse_content_disposition(b"attachment").unwrap().unescape_name(&mut buf)), (Err(MultipartError::SinkOverflow), Ok(None)));
    assert_hash_eq(MultipartError::InvalidContentDisposition);
    assert_hash_eq(MultipartConfig::new());
    assert_hash_eq(MultipartStep::PartStart { consumed: 4 });
    assert_hash_eq(FieldRule::new(b"a").with_max_body(10));
    assert_hash_eq(MultipartFieldRules::allowlist(&[FieldRule::new(b"a")]));
    assert_hash_eq(ContentDisposition { disposition_type: b"form-data", name: Some(b"a"), filename: None, filename_ext: None });
    assert_hash_eq(FormPartSpec::new(b"a", 5));
}

#[cfg(feature = "alloc")]
#[test]
fn collect_multipart_bounded_decodes_parts_and_enforces_cap() {
    let bytes = enc_ts(b"bnd26b", |enc, s| {
        enc.start_form_part_escaped(b"meta\"1", None, Some(b"text/plain"), [(b"X-Tag".as_slice(), b"v1".as_slice())], s).unwrap();
        enc.write_body(b"hello", s).unwrap();
        enc.start_form_part_utf8(b"upload", Some("résumé.pdf"), Some(b"application/pdf"), [], s).unwrap();
        enc.write_body(b"%PDF-1.7", s).unwrap();
    });
    let parts = mp_collect(b"bnd26b", MultipartConfig::new(), &bytes, 13).unwrap();
    assert_eq!(parts.len(), 2);
    assert_eq!((parts[0].name_str(), parts[0].filename_str(), parts[0].content_type_str(), parts[0].body_str().unwrap()), (Some("meta\"1"), None, Some("text/plain"), "hello"));
    assert_eq!((parts[1].name_str(), parts[1].filename_str(), parts[1].content_type_str(), parts[1].body.as_slice()), (Some("upload"), Some("résumé.pdf"), Some("application/pdf"), b"%PDF-1.7".as_slice()));
    assert_hash_eq(parts[0].clone());
    assert_eq!(mp_collect(b"bnd26b", MultipartConfig::new(), &bytes, 12), Err(MultipartError::TotalBodyTooLarge));
}

#[cfg(feature = "std")]
#[test]
fn multipart_reader_streaming_read_early_drop_drain_and_collect_all() {
    use marbhttp_body::multipart::MultipartReadError;
    use std::io::Read;
    let data = enc_ts(b"stream-bnd", |enc, s| {
        enc.start_form_part(b"skip_me", None, Some(b"text/plain"), [], s).unwrap();
        enc.write_body(b"0123456789abcdef", s).unwrap();
        enc.start_form_part_utf8(b"file", Some("café.txt"), Some(b"text/plain; charset=utf-8"), [], s).unwrap();
        enc.write_body(b"hello streaming world!", s).unwrap();
        enc.start_form_part(b"final", None, None, [], s).unwrap();
        enc.write_body(b"done", s).unwrap();
    });
    let mut reader = mp_reader::<64>(&data, b"stream-bnd", MultipartConfig::new());
    let (mut f1, mut first3) = (reader.next_field().unwrap().unwrap(), [0u8; 3]);
    f1.read_exact(&mut first3).unwrap();
    assert_eq!((f1.name_str(), &first3), (Some("skip_me"), b"012"));
    drop(f1);
    let (mut f2, mut out, mut tiny) = (reader.next_field().unwrap().unwrap(), Vec::new(), [0u8; 4]);
    assert_eq!((f2.name_str(), f2.filename_str(), f2.content_type_str()), (Some("file"), Some("café.txt"), Some("text/plain; charset=utf-8")));
    while let Ok(n @ 1..) = f2.read(&mut tiny) {
        out.extend_from_slice(&tiny[..n]);
    }
    assert!(out == b"hello streaming world!" && f2.is_finished());
    drop(f2);
    let mut f3 = reader.next_field().unwrap().unwrap();
    assert!(f3.name_str() == Some("final") && f3.text().unwrap() == "done");
    drop(f3);
    assert!(reader.next_field().unwrap().is_none() && reader.is_done());
    let all = mp_reader_ct::<64>(&data, b"multipart/form-data; boundary=stream-bnd", MultipartConfig::new()).collect_all(1024).unwrap();
    assert_eq!((all.len(), all[0].body.as_slice(), all[1].body.as_slice(), all[2].body.as_slice()), (3, b"0123456789abcdef".as_slice(), b"hello streaming world!".as_slice(), b"done".as_slice()));
    assert!(matches!(mp_reader::<64>(&data, b"stream-bnd", MultipartConfig::new()).collect_all(10), Err(MultipartReadError::Multipart(MultipartError::TotalBodyTooLarge))));
}

#[cfg(feature = "std")]
#[test]
fn multipart_reader_tiny_buf_handles_preamble_headers_drain_and_closing() {
    let bnd = b"----TinyBufBoundary1234567890";
    let wire = [
        b"some-preamble-before-boundary\r\n--".as_slice(),
        bnd,
        b"\r\nContent-Disposition: form-data; name=\"skip\"\r\nX-Long-Header: 0123456789abcdef0123456789abcdef\r\n\r\nignored-body-bytes-0123456789\r\n--",
        bnd,
        b"\r\nContent-Disposition: form-data; name=\"keep\"; filename=\"f.txt\"\r\nContent-Type: text/plain\r\n\r\nhello-from-tiny-buf!\r\n--",
        bnd,
        b"--\r\n",
    ]
    .concat();
    fn run_with_buf<const BUF: usize>(wire: &[u8], bnd: &[u8]) {
        let mut reader = mp_reader::<BUF>(wire, bnd, MultipartConfig::new());
        let (mut f1, mut head) = (reader.next_field().unwrap().unwrap(), [0u8; 4]);
        f1.read_exact(&mut head).unwrap();
        assert_eq!((f1.name_str(), &head), (Some("skip"), b"igno"));
        drop(f1);
        let mut f2 = reader.next_field().unwrap().unwrap();
        assert!(f2.name_str() == Some("keep") && f2.filename_str() == Some("f.txt") && f2.content_type_str() == Some("text/plain") && f2.text().unwrap() == "hello-from-tiny-buf!");
        drop(f2);
        assert!(reader.next_field().unwrap().is_none() && reader.is_done());
    }
    run_with_buf::<1>(&wire, bnd);
    run_with_buf::<4>(&wire, bnd);
    run_with_buf::<8>(&wire, bnd);
    run_with_buf::<16>(&wire, bnd);
}

#[test]
fn multipart_field_rules_long_quoted_name_over_256_bytes_and_cd_cache() {
    assert!(core::mem::size_of::<MultipartDecoder>() <= 368);
    let (expected, quoted) = ([[b'a'; 260].as_slice(), b"\"\\end"].concat(), [[b'a'; 260].as_slice(), b"\\\"\\\\end"].concat());
    let wire = [b"--b\r\nContent-Disposition: form-data; name=\"".as_slice(), &quoted, b"\"; filename=\"x.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n12345\r\n--b--\r\n"].concat();
    let (r_ok, r_tight, r_other) = ([FieldRule::new(&expected).with_max_body(5)], [FieldRule::new(&expected).with_max_body(4)], [FieldRule::new(b"other").with_max_body(10)]);
    assert_eq!(drive_multipart_with_rules(b"b", &wire, MultipartConfig::new(), &MultipartFieldRules::allowlist(&r_ok)).unwrap().len(), 1);
    assert_eq!(drive_multipart_with_rules(b"b", &wire, MultipartConfig::new(), &MultipartFieldRules::allowlist(&r_tight)), Err(MultipartError::PartBodyTooLarge));
    assert_eq!(drive_multipart_with_rules(b"b", &wire, MultipartConfig::new(), &MultipartFieldRules::allowlist(&r_other)), Err(MultipartError::FieldNotAllowed));
    for (bad_esc, expected_err) in
        [(b'\\', MultipartError::InvalidContentDisposition), (b'\t', MultipartError::InvalidContentDisposition), (0x07, MultipartError::MalformedHeader), (0x7f, MultipartError::MalformedHeader)]
    {
        let mut bad_q = vec![b'a'; 260];
        if bad_esc == b'\\' {
            bad_q.push(b'\\');
        } else {
            bad_q.extend_from_slice(&[b'\\', bad_esc]);
        }
        let bad_wire = [b"--b\r\nContent-Disposition: form-data; name=\"".as_slice(), &bad_q, b"\"\r\n\r\nhi\r\n--b--\r\n"].concat();
        assert_eq!(drive_multipart_with_rules(b"b", &bad_wire, MultipartConfig::new(), &MultipartFieldRules::allowlist(&r_ok)), Err(expected_err));
        assert_eq!(parse_content_disposition(&[b"form-data; name=\"".as_slice(), &bad_q, b"\""].concat()), Err(MultipartError::InvalidContentDisposition));
    }
    #[cfg(feature = "alloc")]
    {
        static STATIC_RULES: [FieldRule<'static>; 1] = [FieldRule::new(b"k").with_max_body(10)];
        let wire_simple = b"--b\r\nContent-Disposition: form-data; name=\"k\"; filename=\"f.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b--\r\n";
        let parts = MultipartDecoder::new(b"b", MultipartConfig::new()).unwrap().with_field_rules(MultipartFieldRules::allowlist(&STATIC_RULES)).collect_bounded(wire_simple, 64).unwrap();
        assert_eq!((parts.len(), parts[0].name_str(), parts[0].filename_str(), parts[0].content_type_str(), parts[0].body.as_slice()), (1, Some("k"), Some("f.txt"), Some("text/plain"), b"hello".as_slice()));
    }
}

#[test]
fn rfc8187_single_pass_pct09_ctl_and_multipart_encoder_compact_size() {
    assert!(core::mem::size_of::<marbhttp_body::multipart::MultipartEncoder>() <= 104);
    let (mut buf, mut small) = ([0u8; 64], [0u8; 4]);
    for bad in [
        b"UTF-8''a%09b.txt".as_slice(),
        b"utf-8'en'a%09b.txt",
        b"UTF-8''a\tb.txt",
        b"UTF-8''%00",
        b"UTF-8''%0a",
        b"UTF-8''%0d",
        b"UTF-8''%1f",
        b"UTF-8''%7f",
        b"UTF-8''%7F",
        b"UTF-8''bad%2",
        b"UTF-8''bad%GG",
        b"UTF-8''%C3%28",
        b"UTF-8'-en'ok.txt",
        b"UTF-8'en-'ok.txt",
        b"UTF-8'en_US'ok.txt",
        b"UTF-8'en",
        b"ISO-8859-1''ok.txt",
        b"UTF-8''bad space.txt",
    ] {
        assert_eq!(decode_rfc8187_utf8(bad, &mut buf), Err(MultipartError::InvalidContentDisposition), "expected reject for {bad:?}");
    }
    assert_eq!(parse_content_disposition(b"form-data; name=\"k\"; filename*=UTF-8''a%09b.txt"), Err(MultipartError::InvalidContentDisposition));
    assert_eq!(decode_rfc8187_utf8(b"UTF-8''", &mut buf), Ok(""));
    assert_eq!(decode_rfc8187_utf8(b"utf-8'en-US'hello%20caf%c3%a9.txt", &mut buf), Ok("hello café.txt"));
    assert_eq!(decode_rfc8187_utf8(b"UTF-8''hello", &mut small), Err(MultipartError::SinkOverflow));
    assert_eq!(decode_rfc8187_utf8(b"UTF-8''abcd%20", &mut small), Err(MultipartError::SinkOverflow));
}

#[cfg(feature = "std")]
#[test]
fn multipart_reader_oversized_spill_headers_rejected_and_valid_spill_accepted() {
    use marbhttp_body::multipart::MultipartField;
    let cfg = MultipartConfig::new().with_max_part_header_line(256).with_max_header_bytes_per_part(512);
    let ok_wire = [b"--b\r\nContent-Disposition: form-data; name=\"f\"\r\nX-Long: ".as_slice(), &[b'a'; 140], b"\r\n\r\nbody\r\n--b--\r\n"].concat();
    let mut reader = mp_reader::<64>(&ok_wire, b"b", cfg);
    let mut field = reader.next_field().unwrap().unwrap();
    assert!(field.name_str() == Some("f") && MultipartField::bytes(&mut field).unwrap() == b"body");
    drop(field);
    assert!(reader.next_field().unwrap().is_none());
    let bad_wire = [b"--b\r\nContent-Disposition: form-data; name=\"f\"\r\nX-Long: ".as_slice(), &[b'z'; 300], b"\r\n\r\nbody\r\n--b--\r\n"].concat();
    let err = mp_reader::<64>(&bad_wire, b"b", cfg).next_field().unwrap_err();
    let err_dyn: &dyn core::error::Error = &err;
    assert!(matches!(err, MultipartReadError::Multipart(MultipartError::HeaderLineTooLong)) && !err_dyn.to_string().is_empty());
}

#[test]
fn content_disposition_bidirectional_try_from_bridges() {
    use marbhttp_header_secure::content_disposition as hs_cd;
    let raw = br#"form-data; name="field\"1"; filename="a\"b.txt""#;
    let sec_cd = hs_cd::parse_content_disposition(raw).unwrap();
    let body_cd = marbhttp_body::ContentDisposition::try_from(sec_cd).unwrap();
    assert_eq!(
        (body_cd.disposition_type, body_cd.name, body_cd.filename, body_cd.filename_ext, body_cd.name.unwrap().as_ptr()),
        (b"form-data".as_slice(), sec_cd.name, sec_cd.filename, None, sec_cd.name.unwrap().as_ptr())
    );
    let sec_rt = hs_cd::ContentDisposition::try_from(body_cd).unwrap();
    assert_eq!((sec_rt.kind, sec_rt.name, sec_rt.name_quoted, sec_rt.filename, sec_rt.filename_quoted, sec_rt.filename_ext), (hs_cd::DispositionType::FormData, body_cd.name, true, body_cd.filename, true, None));
    let body_ext = parse_content_disposition(br#"form-data; name="field\"1"; filename="a\"b.txt"; filename*=UTF-8'en'hello%20world.txt"#).unwrap();
    let sec_from_body = hs_cd::ContentDisposition::try_from(body_ext).unwrap();
    assert_eq!((sec_from_body.kind, sec_from_body.filename_ext), (hs_cd::DispositionType::FormData, Some(hs_cd::ExtValue { charset: b"UTF-8", language: Some(b"en"), value: b"hello%20world.txt" })));
    assert_eq!(marbhttp_body::ContentDisposition::try_from(sec_from_body), Err(MultipartError::InvalidContentDisposition));
    assert_eq!(
        hs_cd::ContentDisposition::try_from(marbhttp_body::ContentDisposition { disposition_type: b"form-data", name: Some(b"f"), filename: None, filename_ext: Some(b"not-valid-ext") }),
        Err(hs_cd::DispositionError::InvalidExtValue)
    );
}

#[test]
fn multipart_aligned_boundary_split_and_direct_encoders() {
    // Exercise MultipartEncoder fast paths (empty extra_headers + byterange) on SliceSink (and Vec under alloc).
    fn encode_aligned<S: ByteSink>(out: &mut S) {
        let mut enc = MultipartEncoder::new(b"w36a").unwrap();
        enc.start_form_part(b"f1", Some(b"a.txt"), Some(b"text/plain"), [], out).unwrap();
        enc.write_body(b"hello", out).unwrap();
        enc.start_byterange_part(b"application/octet-stream", 0, 3, 10, out).unwrap();
        enc.write_body(b"1234", out).unwrap();
        enc.finish(out).unwrap();
    }
    let (_, wire) = with_sink::<512, _>(|s| encode_aligned(s));

    #[cfg(feature = "alloc")]
    {
        let mut vec_out = Vec::new();
        encode_aligned(&mut vec_out);
        assert_eq!(vec_out, wire);
    }

    // Exercise step_body MP_FLG_AT_DELIM across split boundary suffix (NeedMore -> aligned resume).
    let mut dec = mp_dec(b"w36a", MultipartConfig::new());
    let parts = drive_multipart_dec(&mut dec, &wire, 1, |_, _, _| ()).unwrap();
    let bodies: Vec<Vec<u8>> = parts.into_iter().map(|(_, b)| b).collect();
    assert_eq!(bodies, vec![b"hello".to_vec(), b"1234".to_vec()]);
}

#[test]
fn extract_multipart_boundary_and_from_content_type_matrix() {
    for &(ct, exp) in &[
        (b"multipart/form-data; boundary=abc123".as_slice(), b"abc123".as_slice()),
        (b"MULTIPART/FORM-DATA; BOUNDARY=\"quoted-bnd\"", b"quoted-bnd"),
        (b"multipart/mixed; charset=utf-8; boundary=\"a-b_c\"; foo=bar", b"a-b_c"),
        (b"multipart/byteranges; boundary=\"----WebKitFormBoundary'()+_,-./:=?\"", b"----WebKitFormBoundary'()+_,-./:=?"),
        (b"multipart/form-data; boundary=\"a b\"", b"a b"),
        (b"multipart/form-data;\t boundary=\"x\"", b"x"),
    ] {
        assert_eq!((extract_multipart_boundary(ct, 70).unwrap(), MultipartDecoder::from_content_type(ct, MultipartConfig::new()).unwrap().boundary()), (exp, exp));
    }
    let escaped_ct = b"multipart/form-data; boundary=\"a\\-b\"";
    assert_eq!((extract_multipart_boundary(escaped_ct, 70), MultipartDecoder::from_content_type(escaped_ct, MultipartConfig::new()).unwrap_err()), (Err(MultipartError::InvalidBoundary), MultipartError::InvalidBoundary));
    let pfx = b"multipart/form-data; ".as_slice();
    let mut bad_cts: Vec<Vec<u8>> = [b"".as_slice(), b"text/plain; boundary=abc", b"multipart/; boundary=abc", b"multipart/form-data"].into_iter().map(<[u8]>::to_vec).collect();
    bad_cts.extend(
        [
            b"charset=utf-8".as_slice(),
            b"boundary=",
            b"boundary=\"\"",
            b"boundary=abc; boundary=def",
            b"boundary=abc; BOUNDARY=abc",
            b"boundary=abc def",
            b"boundary=a;b=c; boundary=d",
            b"boundary=\"unclosed",
            b"boundary=\"trailing \"",
            b"boundary=\"ok\"garbage",
            b"boundary=bad(tspecial)",
            b"boundary=bad\x01ctl",
            b"boundary=\"bad\x7fctl\"",
            b"boundary=\"bad\\\"",
        ]
        .into_iter()
        .map(|s| [pfx, s].concat()),
    );
    bad_cts.push([b"multipart/form-data; boundary=".as_slice(), &[b'x'; 71]].concat());
    for ct in &bad_cts {
        assert_eq!(
            (extract_multipart_boundary(ct, 70), MultipartDecoder::from_content_type(ct, MultipartConfig::new()).unwrap_err()),
            (Err(MultipartError::InvalidBoundary), MultipartError::InvalidBoundary),
            "ct={ct:?}"
        );
    }
    assert_eq!(extract_multipart_boundary(b"multipart/form-data; boundary=abcd", 3), Err(MultipartError::InvalidBoundary));
}

#[test]
fn rfc8187_and_quoted_filename_decoding_and_precedence() {
    let (mut out, mut small) = ([0u8; 128], [0u8; 4]);
    assert_eq!(decode_rfc8187_utf8(b"UTF-8''caf%C3%A9%20%F0%9F%93%84.pdf", &mut out).unwrap(), "café 📄.pdf");
    assert_eq!(decode_rfc8187_utf8(b"utf-8'en-US'hello%20world.txt", &mut out).unwrap(), "hello world.txt");
    for bad in [b"ISO-8859-1''%A3.txt".as_slice(), b"UTF-8'no-second-quote", b"UTF-8''bad%2", b"UTF-8''bad%ZZ.txt", b"UTF-8''%FF%FE.bin", b"UTF-8''bad space.txt"] {
        assert_eq!(decode_rfc8187_utf8(bad, &mut out), Err(MultipartError::InvalidContentDisposition));
    }
    assert_eq!((decode_rfc8187_utf8(b"UTF-8''abcdef", &mut small), unescape_quoted_string(br#"a\"b\\c"#, &mut out).unwrap()), (Err(MultipartError::SinkOverflow), br#"a"b\c"#.as_slice()));
    assert_eq!((unescape_quoted_string(b"dangling\\", &mut out), unescape_quoted_string(b"abcdef", &mut small)), (Err(MultipartError::InvalidContentDisposition), Err(MultipartError::SinkOverflow)));
    let cd_both = parse_content_disposition(br#"form-data; name="doc"; filename="fallback\"name.txt"; filename*=UTF-8''%E2%9C%93.txt"#).unwrap();
    assert_eq!(cd_both.decode_filename_ext(&mut out).unwrap(), Some("✓.txt"));
    assert_eq!(cd_both.unescape_filename(&mut out).unwrap(), Some(br#"fallback"name.txt"#.as_slice()));
    assert_eq!(cd_both.resolved_filename(&mut out).unwrap(), Some("✓.txt"));
    let cd_only = parse_content_disposition(br#"form-data; name="doc"; filename="a\"b.txt""#).unwrap();
    assert_eq!(cd_only.decode_filename_ext(&mut out), Ok(None));
    assert_eq!(cd_only.resolved_filename(&mut out).unwrap(), Some(r#"a"b.txt"#));
    assert_eq!(parse_content_disposition(b"form-data; name=\"field\"").unwrap().resolved_filename(&mut out), Ok(None));
}

#[test]
fn start_form_part_utf8_roundtrip_and_ctl_rollback() {
    let ct = b"multipart/form-data; boundary=\"mp-utf8-bnd\"";
    let (mut wire_buf, mut enc) = ([0u8; 1024], MultipartEncoder::new(extract_multipart_boundary(ct, 70).unwrap()).unwrap());
    let mut sink = SliceSink::new(&mut wire_buf);
    for bad in ["bad\r\n.txt", "bad\x00.txt"] {
        assert_eq!(enc.start_form_part_utf8(b"f", Some(bad), None, [], &mut sink), Err(MultipartError::InvalidField));
    }
    assert_eq!((sink.as_slice().len(), enc.wire_written()), (0, 0));
    let orig_name = "résumé \"2026\" 日本語.pdf";
    enc.start_form_part_utf8(b"upload", Some(orig_name), Some(b"application/pdf"), [], &mut sink).unwrap();
    enc.write_body(b"%PDF-1.7", &mut sink).unwrap();
    enc.finish(&mut sink).unwrap();
    let mut dec = MultipartDecoder::from_content_type(ct, MultipartConfig::new()).unwrap();
    let parts = drive_multipart_dec(&mut dec, sink.as_slice(), usize::MAX, |n, v, _| (n.to_vec(), v.to_vec())).unwrap();
    assert!(dec.is_done() && parts[0].1 == b"%PDF-1.7");
    let cd_val = parts[0].0.iter().find(|(n, _)| n.eq_ignore_ascii_case(b"Content-Disposition")).unwrap().1.as_slice();
    let (cd, mut resolved) = (parse_content_disposition(cd_val).unwrap(), [0u8; 128]);
    assert!(cd.name == Some(b"upload".as_slice()) && cd.filename.is_some() && cd.filename_ext.is_some() && cd.resolved_filename(&mut resolved).unwrap() == Some(orig_name));
}

#[test]
fn multipart_kmp_fallback_adversarial_boundaries_strict_and_lenient() {
    let payload = [b"\r\n--".as_slice(), &[b'a'; 68], b"x"].concat().repeat(200);
    for (boundary, strict) in
        [([b'a'; 69].into_iter().chain(*b"b").collect::<Vec<u8>>(), true), ([b'a'; 68].into_iter().chain(*b"--").collect::<Vec<u8>>(), true), ([b'a'; 69].into_iter().chain(*b"b").collect::<Vec<u8>>(), false)]
    {
        let wire = enc_ts(&boundary, |enc, w| {
            enc.start_form_part(b"f", None, None, [], w).unwrap();
            enc.write_body(&payload, w).unwrap();
        });
        let cfg = MultipartConfig::new().with_strict_crlf(strict);
        for step_sz in [37usize, 512, wire.len()] {
            let parts = drive_multipart(&boundary, &wire, cfg, step_sz, |_, _, _| ()).unwrap();
            assert_eq!((parts.len(), parts[0].1.as_slice()), (1, payload.as_slice()));
        }
    }
}

#[test]
fn multipart_rules_and_encoder_ergonomics() {
    let (bnd, mut ct) = (b"b+nd:1", TestSink::default());
    let enc = MultipartEncoder::new(bnd).unwrap();
    assert_eq!((enc.write_content_type(&mut ct).unwrap(), ct.0.as_slice()), (enc.content_type_len(), b"multipart/form-data; boundary=\"b+nd:1\"".as_slice()));
    let specs = [FormPartSpec::new(b"meta\"1", 5), FormPartSpec::new(b"file\\a", 7).with_filename(b"a\"b\\c.txt").with_content_type(b"text/plain")];
    let expected_wire_len = MultipartEncoder::form_data_wire_len(bnd, &specs).unwrap();
    let wire = enc_ts(bnd, |enc, w| {
        enc.start_form_part_escaped(b"meta\"1", None, None, [], w).unwrap();
        enc.write_body(b"hello", w).unwrap();
        enc.start_form_part_escaped(b"file\\a", Some(b"a\"b\\c.txt"), Some(b"text/plain"), [], w).unwrap();
        enc.write_body(b"1234567", w).unwrap();
    });
    assert_eq!(wire.len() as u64, expected_wire_len);
    static RULES_SLICE: &[FieldRule<'static>] = &[FieldRule::new(b"meta\"1").with_max_body(5), FieldRule::new(b"file\\a").with_max_body(10)];
    let rules = MultipartFieldRules::new(RULES_SLICE).with_allowlist_only(true);
    assert!(rules.allowlist_only);
    let mut dec = MultipartDecoder::new(bnd, MultipartConfig::new()).unwrap().with_field_rules(rules);
    let parts = drive_multipart_dec(&mut dec, &wire, usize::MAX, |n, v, _| (n.to_vec(), v.to_vec())).unwrap();
    let filenames: Vec<_> = parts
        .iter()
        .flat_map(|(hs, _)| hs.iter())
        .filter(|(n, _)| n.eq_ignore_ascii_case(b"content-disposition"))
        .filter_map(|(_, v)| parse_content_disposition(v).unwrap().unescape_filename(&mut [0u8; 64]).unwrap().map(|f| f.to_vec()))
        .collect();
    assert_eq!(filenames, vec![b"a\"b\\c.txt".to_vec()]);
    static ONLY_ONE: &[FieldRule<'static>] = &[FieldRule::new(b"meta\"1")];
    for (r, exp) in
        [(Some(MultipartFieldRules::new(ONLY_ONE).with_allowlist_only(true)), Err(MultipartError::FieldNotAllowed)), (Some(MultipartFieldRules::new(ONLY_ONE).with_allowlist_only(false)), Ok(2)), (None, Ok(2))]
    {
        dec.reset();
        dec.set_field_rules(r);
        assert_eq!(drive_multipart_dec(&mut dec, &wire, usize::MAX, |_, _, _| ()).map(|v| v.len()), exp);
    }
    let tight = [FieldRule::new(b"meta\"1").with_max_body(4), FieldRule::new(b"file\\a")];
    assert_eq!(drive_multipart_with_rules(bnd, &wire, MultipartConfig::new(), &MultipartFieldRules::allowlist(&tight)), Err(MultipartError::PartBodyTooLarge));
    assert_eq!(drive_multipart_with_rules(bnd, &wire, MultipartConfig::new(), &MultipartFieldRules::allowlist(ONLY_ONE)), Err(MultipartError::FieldNotAllowed));
}

#[test]
fn multipart_inline_ctl_and_encoder_utf8_guards() {
    for bad_cd in [b"form-data; name=\"a\tb\"".as_slice(), b"form-data; name=\"a\x01b\"", b"form-data; name=\"a\x7fb\"", b"form-data; name=\"a\\\x00b\""] {
        assert_eq!(parse_content_disposition(bad_cd), Err(MultipartError::InvalidContentDisposition));
    }
    assert_eq!(
        (
            extract_multipart_boundary(b"multipart/form-data; boundary=\"a\x01b\"", 70),
            extract_multipart_boundary(b"multipart/form-data; x=\"\x7f\"; boundary=abc", 70),
            extract_multipart_boundary(b"multipart/form-data; x=\"ok\t1\"; boundary=abc", 70)
        ),
        (Err(MultipartError::InvalidBoundary), Err(MultipartError::InvalidBoundary), Ok(b"abc".as_slice()))
    );
    let out_bytes = enc_with(512, |s| MultipartEncoder::new(b"bnd").unwrap().start_form_part_utf8(b"file1", Some("caf\u{e9}.txt"), Some(b"text/plain"), [], s));
    let out = core::str::from_utf8(&out_bytes).unwrap();
    assert!(out.contains("name=\"file1\"") && out.contains("filename=\"caf__.txt\"; filename*=UTF-8''caf%C3%A9.txt"));
    for bad in ["bad\0name.txt", "bad\tname.txt", "bad\rname.txt", "bad\nname.txt", "bad\x7fname.txt"] {
        assert_enc_err(256, MultipartError::InvalidField, |s| MultipartEncoder::new(b"bnd").unwrap().start_form_part_utf8(b"f", Some(bad), None, [], s));
        assert_enc_err(256, MultipartError::InvalidField, |s| MultipartEncoder::new(b"bnd").unwrap().start_form_part(b"f", Some(bad.as_bytes()), None, [], s));
    }
}

#[test]
fn multipart_large_crlf_json_and_adversarial_near_matches() {
    let bnd = b"----WebKitFormBoundary7MA4YWxkTrZu0gW";
    let (mut json_body, adv_body) = (Vec::with_capacity(65_536), b"\r\n------WebKitFormBoundary7MA4YWxkTrZu0gX".repeat(800));
    for i in 0..2000 {
        json_body.extend_from_slice(format!("{{\"id\":{i},\"ok\":true}}\r\n").as_bytes());
    }
    let wire =
        [b"--".as_slice(), bnd, b"\r\nContent-Disposition: form-data; name=\"j\"\r\n\r\n", &json_body, b"\r\n--", bnd, b"\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n", &adv_body, b"\r\n--", bnd, b"--\r\n"]
            .concat();
    let cfg = MultipartConfig::new().with_max_part_body(1 << 20).with_max_total_body(1 << 21);
    for step_sz in [64, 4096, wire.len()] {
        let parts = drive_multipart(bnd, &wire, cfg, step_sz, |_, _, _| ()).unwrap();
        assert_eq!((parts.len(), parts[0].1.as_slice(), parts[1].1.as_slice()), (2, json_body.as_slice(), adv_body.as_slice()));
    }
}

#[test]
fn multipart_encoder_byterange_invalid_range_error() {
    let (mut enc, mut buf) = (MultipartEncoder::new(b"rng").unwrap(), [0u8; 256]);
    let mut sink = SliceSink::new(&mut buf);
    for (s, e, t) in [(10, 5, 20), (0, 20, 20), (5, 5, 5)] {
        assert_eq!(enc.start_byterange_part(b"text/plain", s, e, t, &mut sink), Err(MultipartError::InvalidRange));
    }
    assert!(sink.as_slice().is_empty() && !format!("{}", MultipartError::InvalidRange).is_empty());
}

#[cfg(feature = "alloc")]
#[test]
fn collect_multipart_bounded_enforces_total_body_and_epilogue_limits() {
    let wire = b"--b\r\nContent-Disposition: form-data; name=\"p1\"\r\nContent-Type: text/plain\r\n\r\n123456\r\n--b\r\nContent-Disposition: form-data; name=\"p2\"\r\n\r\n789012\r\n--b--\r\nshort";
    let mut dec = mp_dec(b"b", MultipartConfig::new().with_max_part_body(100).with_max_epilogue_bytes(16));
    let parts = collect_multipart_bounded(&mut dec, wire, 12).unwrap();
    assert_eq!(
        (parts.len(), parts[0].name_str(), parts[0].content_type_str(), parts[0].body.as_slice(), parts[1].name_str(), parts[1].body.as_slice()),
        (2, Some("p1"), Some("text/plain"), b"123456".as_slice(), Some("p2"), b"789012".as_slice())
    );
    assert_eq!(collect_multipart_bounded(&mut mp_dec(b"b", MultipartConfig::new().with_max_part_body(100)), wire, 10), Err(MultipartError::TotalBodyTooLarge));
    let big_epi = [b"--b\r\nContent-Disposition: form-data; name=\"p1\"\r\n\r\nhi\r\n--b--\r\n".as_slice(), &[b'e'; 200]].concat();
    assert_eq!(collect_multipart_bounded(&mut mp_dec(b"b", MultipartConfig::new().with_max_epilogue_bytes(16)), &big_epi, 100), Err(MultipartError::EpilogueTooLarge));
}

#[cfg(feature = "std")]
#[test]
fn multipart_reader_collect_all_total_body_epilogue_io_and_field_apis() {
    use core::error::Error as _;
    let (two_parts, cfg) = (
        b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain\r\n\r\n123456\r\n--b\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n789012\r\n--b--\r\n",
        MultipartConfig::new().with_max_part_body(100),
    );
    assert!(matches!(mp_reader::<64>(two_parts, b"b", cfg).collect_all(10), Err(MultipartReadError::Multipart(MultipartError::TotalBodyTooLarge))));
    assert!(matches!(mp_reader::<64>(two_parts, b"b", MultipartConfig::new().with_max_part_body(4)).collect_all(100), Err(MultipartReadError::Multipart(MultipartError::PartBodyTooLarge))));
    let (epi_wire, epi_cfg) = ([b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--b--\r\n".as_slice(), &[b'E'; 200]].concat(), MultipartConfig::new().with_max_epilogue_bytes(16));
    assert!(matches!(mp_reader::<512>(&epi_wire, b"b", epi_cfg).collect_all(100), Err(MultipartReadError::Multipart(MultipartError::EpilogueTooLarge))));
    assert!(matches!(mp_reader::<16>(&epi_wire, b"b", epi_cfg).collect_all(100), Err(MultipartReadError::Multipart(MultipartError::EpilogueTooLarge))));
    let collected = mp_reader::<16>(b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--b--\r\n0123456789abcdef", b"b", epi_cfg).collect_all(100).unwrap();
    assert_eq!((collected.len(), collected[0].body.as_slice()), (1, b"hi".as_slice()));
    let piped = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Type: application/json\r\n\r\n{\"ok\":1}\r\n--b--\r\nPIPELINED";
    let mut r_stream = mp_reader::<256>(piped, b"b", cfg);
    assert_eq!(r_stream.decoder_mut().boundary(), b"b");
    {
        let mut f = r_stream.next_field().unwrap().unwrap();
        assert_eq!(f.content_type(), Some(b"application/json".as_slice()));
        assert!(matches!(f.bytes_bounded(4), Err(MultipartReadError::Multipart(MultipartError::PartBodyTooLarge))));
    }
    let mut r_stream2 = mp_reader::<256>(piped, b"b", cfg);
    {
        let mut f = r_stream2.next_field().unwrap().unwrap();
        assert_eq!(f.content_type(), Some(b"application/json".as_slice()));
        assert_eq!(f.bytes_bounded(8).unwrap(), b"{\"ok\":1}");
    }
    assert!(r_stream2.next_field().unwrap().is_none() && r_stream2.remaining_buffered() == b"PIPELINED");
    let io_err = MultipartReader::<_, _, 64>::from_boundary(FailReader::new(ErrorKind::BrokenPipe, "pipe broken"), b"b", cfg).unwrap().next_field().unwrap_err();
    assert!(matches!(&io_err, MultipartReadError::Io(e) if e.kind() == ErrorKind::BrokenPipe) && io_err.source().is_some() && io_err.to_string().contains("pipe broken"));
}

#[test]
fn start_form_part_utf8_run_batched_long_overflow_quotes_ctl_and_rollback() {
    let (mut dec_buf, tail) = ([0u8; 512], "a".repeat(64));
    let long_tail_name = format!("é_{tail}.txt");
    let wire1_bytes = enc_with(2048, |s| MultipartEncoder::new(b"utf8-batch-bnd").unwrap().start_form_part_utf8(b"f1", Some(&long_tail_name), Some(b"text/plain"), [], s));
    let wire1 = core::str::from_utf8(&wire1_bytes).unwrap();
    assert!(wire1.contains(&format!("filename=\"___{tail}.txt\"; filename*=UTF-8''%C3%A9_{tail}.txt")));
    let cd1 = parse_content_disposition(&wire1.lines().find(|l| l.starts_with("Content-Disposition: ")).unwrap().as_bytes()[21..]).unwrap();
    assert_eq!(cd1.resolved_filename(&mut dec_buf).unwrap(), Some(long_tail_name.as_str()));
    let big_utf8 = format!("{}\"q\"\\s {}", "🚀".repeat(25), "z".repeat(64));
    let wire2_bytes = enc_with(2048, |s| MultipartEncoder::new(b"utf8-batch-bnd").unwrap().start_form_part_utf8(b"f2", Some(&big_utf8), None, [], s));
    let cd2 = parse_content_disposition(&core::str::from_utf8(&wire2_bytes).unwrap().lines().find(|l| l.starts_with("Content-Disposition: ")).unwrap().as_bytes()[21..]).unwrap();
    assert!(cd2.filename_ext.unwrap().len() > 300 && cd2.filename == Some(format!("{}_q__s {}", "_".repeat(100), "z".repeat(64)).as_bytes()) && cd2.resolved_filename(&mut dec_buf).unwrap() == Some(big_utf8.as_str()));
    let mut enc3 = MultipartEncoder::new(b"bnd").unwrap();
    for bad in [format!("é_{}\x00.txt", "a".repeat(40)), format!("é_{}\t.txt", "a".repeat(40)), format!("é_{}\r\n.txt", "a".repeat(40)), format!("é_{}\x7f.txt", "a".repeat(40))] {
        assert_enc_err(512, MultipartError::InvalidField, |s| enc3.start_form_part_utf8(b"f", Some(&bad), None, [], s));
        assert_eq!(enc3.wire_written(), 0);
    }
    for cap in [64usize, 120, 200] {
        let (mut small, mut enc4) = (vec![0u8; cap], MultipartEncoder::new(b"bnd").unwrap());
        let mut ss = SliceSink::new(&mut small);
        use marbhttp_body::ByteSink as _;
        ss.try_extend_from_slice(b"PRE:").unwrap();
        assert_eq!((enc4.start_form_part_utf8(b"f", Some(&big_utf8), None, [], &mut ss), ss.as_slice(), enc4.wire_written()), (Err(MultipartError::SinkOverflow), b"PRE:".as_slice(), 0));
    }
    let ok_cd = parse_content_disposition(b"form-data;\t name\t=\t\"field\"\t;\tother=\"ok\tval\";\tfilename*=UTF-8''a%20b.txt\t").unwrap();
    assert_eq!((ok_cd.name, ok_cd.filename_ext), (Some(b"field".as_slice()), Some(b"UTF-8''a%20b.txt".as_slice())));
}

#[cfg(feature = "alloc")]
#[test]
fn start_form_part_utf8_sink_parity_and_bounded_vec_overflow_atomicity() {
    use marbhttp_body::BoundedVecSink;

    let cases = [
        (b"doc".as_slice(), "café.txt".to_owned(), Some(b"text/plain".as_slice())),
        (b"img".as_slice(), format!("prefix_é_\"q\"\\s_{}.bin", "a".repeat(32)), None),
        (b"big".as_slice(), format!("{}_tail.dat", "🚀".repeat(16)), Some(b"application/octet-stream".as_slice())),
    ];
    for (name, filename, ct) in cases {
        let mut slice_buf = [0u8; 2048];
        let mut slice_sink = SliceSink::new(&mut slice_buf);
        let mut enc_s = MultipartEncoder::new(b"utf8-parity-bnd").unwrap();
        let n_s = enc_s.start_form_part_utf8(name, Some(&filename), ct, [], &mut slice_sink).unwrap();

        let mut vec_sink = Vec::new();
        let mut enc_v = MultipartEncoder::new(b"utf8-parity-bnd").unwrap();
        let n_v = enc_v.start_form_part_utf8(name, Some(&filename), ct, [], &mut vec_sink).unwrap();

        let mut bvec_buf = Vec::new();
        let mut bvec_sink = BoundedVecSink::new(&mut bvec_buf, 2048);
        let mut enc_b = MultipartEncoder::new(b"utf8-parity-bnd").unwrap();
        let n_b = enc_b.start_form_part_utf8(name, Some(&filename), ct, [], &mut bvec_sink).unwrap();

        let mut dyn_vec = Vec::new();
        let dyn_sink: &mut dyn ByteSink = &mut dyn_vec;
        let mut enc_d = MultipartEncoder::new(b"utf8-parity-bnd").unwrap();
        let n_d = enc_d.start_form_part_utf8(name, Some(&filename), ct, [], dyn_sink).unwrap();

        let expected = slice_sink.as_slice();
        assert_eq!((n_v, n_b, n_d), (n_s, n_s, n_s));
        assert_eq!((enc_v.wire_written(), enc_b.wire_written(), enc_d.wire_written()), (enc_s.wire_written(), enc_s.wire_written(), enc_s.wire_written()));
        assert_eq!(vec_sink.as_slice(), expected);
        assert_eq!(bvec_buf.as_slice(), expected);
        assert_eq!(dyn_vec.as_slice(), expected);

        // Overflow atomicity on BoundedVecSink with pre-existing prefix at required - 1 and required bytes.
        let prefix = b"PRE:";
        let mut fail_buf = prefix.to_vec();
        let mut tight_fail = BoundedVecSink::new(&mut fail_buf, prefix.len() + expected.len() - 1);
        let mut enc_fail = MultipartEncoder::new(b"utf8-parity-bnd").unwrap();
        assert_eq!(enc_fail.start_form_part_utf8(name, Some(&filename), ct, [], &mut tight_fail), Err(MultipartError::SinkOverflow));
        assert_eq!((fail_buf.as_slice(), enc_fail.wire_written()), (prefix.as_slice(), 0));

        let mut ok_buf = prefix.to_vec();
        let mut tight_ok = BoundedVecSink::new(&mut ok_buf, prefix.len() + expected.len());
        let mut enc_ok = MultipartEncoder::new(b"utf8-parity-bnd").unwrap();
        assert_eq!(enc_ok.start_form_part_utf8(name, Some(&filename), ct, [], &mut tight_ok), Ok(expected.len()));
        assert_eq!((&ok_buf[..prefix.len()], &ok_buf[prefix.len()..], enc_ok.wire_written()), (prefix.as_slice(), expected, expected.len() as u64));
    }
}

#[test]
fn multipart_field_rules_single_pass_escaped_long_and_ctl_validation() {
    let run_all = |dec: &mut MultipartDecoder, wire: &[u8]| drive_multipart_dec(dec, wire, usize::MAX, |_, _, _| ()).map(|_| ());
    const RULES: [FieldRule<'static>; 1] = [FieldRule::new(b"a\"b\\c").with_max_body(3)];
    let cfg = MultipartConfig::new();
    let mut dec = MultipartDecoder::new(b"b", cfg).unwrap().with_field_rules(MultipartFieldRules::new(&RULES));
    let wire = b"--b\r\nContent-Disposition: form-data; name=\"a\\\"b\\\\c\"\r\n\r\n1234\r\n--b--\r\n";
    assert_eq!(run_all(&mut dec, wire), Err(MultipartError::PartBodyTooLarge));

    // >256-byte rule name exercises the fallback path cleanly.
    const LONG_NAME: [u8; 280] = [b'x'; 280];
    const LONG_RULES: [FieldRule<'static>; 1] = [FieldRule::new(&LONG_NAME).with_max_body(2)];
    let mut dec_long = MultipartDecoder::new(b"b", cfg).unwrap().with_field_rules(MultipartFieldRules::new(&LONG_RULES));
    let wire_long = [b"--b\r\nContent-Disposition: form-data; name=\"".as_slice(), &LONG_NAME, b"\"\r\n\r\nabc\r\n--b--\r\n"].concat();
    assert_eq!(run_all(&mut dec_long, &wire_long), Err(MultipartError::PartBodyTooLarge));

    // Invalid escape/CTL in quoted name must still be rejected even with non-matching rules.
    const OTHER_RULES: [FieldRule<'static>; 1] = [FieldRule::new(b"other").with_max_body(10)];
    let mut dec_ctl = MultipartDecoder::new(b"b", cfg).unwrap().with_field_rules(MultipartFieldRules::new(&OTHER_RULES));
    assert_eq!(run_all(&mut dec_ctl, b"--b\r\nContent-Disposition: form-data; name=\"a\\\x01b\"\r\n\r\nok\r\n--b--\r\n"), Err(MultipartError::MalformedHeader));
}

#[cfg(feature = "std")]
#[test]
fn multipart_writer_streaming_roundtrip_and_body_writer_composition() {
    use marbhttp_body::{BodyConfig, BodyDecoder, BodyEncoder, BodyReader, BodyWriter, Framing};
    let mut mw = MultipartWriter::new(Vec::new(), b"stream-bnd").unwrap();
    assert_eq!(mw.content_type(), "multipart/form-data; boundary=stream-bnd");
    mw.write_form_field(b"title", b"hello world").unwrap();
    {
        let mut part = mw.start_form_part(b"upload", Some(b"data.bin"), Some(b"application/octet-stream"), []).unwrap();
        io::copy(&mut Cursor::new(&vec![0xABu8; 8192]), &mut part).unwrap();
        part.flush().unwrap();
    }
    let wire = mw.finish().unwrap();
    let mut mr = mp_reader::<256>(&wire, b"stream-bnd", MultipartConfig::new());
    let mut f1 = mr.next_field().unwrap().unwrap();
    assert_eq!(f1.name(), Some(b"title".as_slice()));
    assert_eq!(f1.text().unwrap(), "hello world");
    let mut f2 = mr.next_field().unwrap().unwrap();
    assert_eq!((f2.name(), f2.filename(), f2.content_type()), (Some(b"upload".as_slice()), Some(b"data.bin".as_slice()), Some(b"application/octet-stream".as_slice())));
    assert_eq!(marbhttp_body::multipart::MultipartField::bytes(&mut f2).unwrap(), vec![0xABu8; 8192]);
    assert!(mr.next_field().unwrap().is_none());

    // Compose MultipartWriter directly on top of chunked BodyWriter.
    let mut cmw = MultipartWriter::new(BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::Chunked)), b"chunk-mp").unwrap();
    cmw.write_form_field(b"k", b"v").unwrap();
    let chunked_wire = cmw.finish().unwrap().finish().unwrap();
    let br = BodyReader::<_, _, 128>::new(Cursor::new(chunked_wire), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
    let mut cmr = MultipartReader::<_, _, 128>::from_boundary(br, b"chunk-mp", MultipartConfig::new()).unwrap();
    let mut cf = cmr.next_field().unwrap().unwrap();
    assert_eq!(cf.name(), Some(b"k".as_slice()));
    assert_eq!(marbhttp_body::multipart::MultipartField::bytes(&mut cf).unwrap().as_slice(), b"v");
    assert!(cmr.next_field().unwrap().is_none());
}

#[cfg(feature = "std")]
#[test]
fn multipart_field_next_chunk_writer_from_encoder_and_write_error_source() {
    use core::error::Error as _;
    let mut mw = MultipartWriter::from_encoder(Vec::new(), MultipartEncoder::new(b"chunk-api").unwrap());
    let payload = b"hello-zero-copy-chunk-stream-".repeat(16);
    mw.write_form_field(b"f1", &payload).unwrap();
    let wire = mw.finish().unwrap();
    let mut mr = mp_reader::<64>(&wire, b"chunk-api", MultipartConfig::new());
    {
        let mut field = mr.next_field().unwrap().unwrap();
        assert_eq!(field.name(), Some(b"f1".as_slice()));
        let (mut chunks, mut collected) = (0usize, Vec::new());
        while let Some(chunk) = field.next_chunk().unwrap() {
            assert!(!chunk.is_empty());
            collected.extend_from_slice(chunk);
            chunks += 1;
        }
        assert!(chunks > 1 && collected == payload && field.is_finished() && field.next_chunk().unwrap().is_none());
    }
    assert!(mr.next_field().unwrap().is_none());

    let mp_err = MultipartWriteError::Multipart(MultipartError::InvalidField);
    assert!(mp_err.source().and_then(|e| e.downcast_ref::<MultipartError>()) == Some(&MultipartError::InvalidField) && !format!("{mp_err}").is_empty());
    let io_err = MultipartWriter::from_encoder(FailOnceWriter::new(ErrorKind::BrokenPipe, "broken"), MultipartEncoder::new(b"err-bnd").unwrap()).write_form_field(b"a", b"b").unwrap_err();
    assert!(matches!(io_err, MultipartWriteError::Io(ref e) if e.kind() == ErrorKind::BrokenPipe));
    assert!(io_err.source().and_then(|e| e.downcast_ref::<io::Error>()).is_some_and(|e| e.kind() == ErrorKind::BrokenPipe) && !format!("{io_err}").is_empty());
}

#[test]
fn random_bytes_boundary_format_unquoted_and_roundtrip() {
    let mut enc = MultipartEncoder::from_random_bytes(core::array::from_fn(|i| (i as u8).wrapping_mul(9).wrapping_add(1)));
    let bnd = enc.boundary().to_vec();
    assert!(bnd.len() == 60 && bnd.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    let (mut ct_buf, mut wire) = ([0u8; 128], [0u8; 512]);
    let (mut ct_sink, mut ws) = (SliceSink::new(&mut ct_buf), SliceSink::new(&mut wire));
    assert_eq!((enc.write_content_type(&mut ct_sink).unwrap(), enc.content_type_len(), ct_sink.as_slice().contains(&b'"')), (90, 90, false));
    enc.start_form_part(b"k", None, None, [], &mut ws).unwrap();
    enc.write_body(b"val", &mut ws).unwrap();
    enc.finish(&mut ws).unwrap();
    let dec = MultipartDecoder::from_content_type(ct_sink.as_slice(), MultipartConfig::new()).unwrap();
    assert_eq!(dec.boundary(), bnd.as_slice());
    let parts = drive_multipart_hdrs(dec.boundary(), ws.as_slice(), MultipartConfig::new(), 7).unwrap();
    assert_eq!((parts.len(), parts[0].1.as_slice()), (1, b"val".as_slice()));
}

#[cfg(feature = "alloc")]
#[test]
fn owned_constraints_o1_table_seed_and_collect_with_rules() {
    // Verify with_seed, rehash across many dynamic fields, update semantics, and seed-independent PartialEq.
    let (mut c1, mut c2) = (MultipartConstraints::allowlist_with_seed(0xdead_beef_cafe_babe), MultipartConstraints::allowlist_with_seed(0x1234_5678_9abc_def0));
    assert!(c1.is_empty() && c1.is_allowlist_only());
    for i in 0..64u64 {
        let name = format!("field_{i}");
        (c1, c2) = (c1.with_field_limit(&name, 100 + i), c2.with_field_limit(&name, 100 + i));
    }
    c1 = c1.allow_field("field_0"); // does not erase existing max_body
    assert_eq!((c1.len(), c1.max_body_for(b"field_0"), c1.max_body_for(b"field_63"), c1.max_body_for(b"missing")), (64, Some(Some(100)), Some(Some(163)), None));
    assert!(c1.contains(b"field_31") && !c1.contains(b"unknown") && c1 == c2);

    let wire = enc_ts(b"rule-bnd", |enc, w| {
        enc.start_form_part(b"meta", None, None, [], w).unwrap();
        enc.write_body(b"1234", w).unwrap();
        enc.start_form_part(b"avatar", Some(b"a.png"), Some(b"image/png"), [], w).unwrap();
        enc.write_body(b"0123456789", w).unwrap();
    });

    let rules_slice = [FieldRule::new(b"meta").with_max_body(4), FieldRule::new(b"avatar").with_max_body(10)];
    let borrowed = MultipartFieldRules::allowlist(&rules_slice);
    let owned = MultipartConstraints::from_field_rules_with_seed(borrowed, 42);
    let p_borrowed = collect_multipart_bounded_with_rules(&mut mp_dec(b"rule-bnd", MultipartConfig::new()), &wire, 64, &borrowed).unwrap();
    let p_owned = mp_collect_rules(b"rule-bnd", &wire, 64, &owned).unwrap();
    assert_eq!((p_borrowed, p_owned.len(), p_owned[0].name_str(), p_owned[1].body.as_slice()), (p_owned.clone(), 2, Some("meta"), b"0123456789".as_slice()));

    let tight = MultipartConstraints::allowlist().with_field_limit("meta", 3).allow_field("avatar");
    let partial = MultipartConstraints::allowlist().allow_field("meta");
    assert_eq!((mp_collect_rules(b"rule-bnd", &wire, 64, &tight), mp_collect_rules(b"rule-bnd", &wire, 64, &partial)), (Err(MultipartError::PartBodyTooLarge), Err(MultipartError::FieldNotAllowed)));

    let unnamed_wire = b"--u\r\nContent-Type: text/plain\r\n\r\nhi\r\n--u--\r\n";
    assert_eq!(mp_collect_rules(b"u", unnamed_wire, 64, &partial), Err(MultipartError::FieldNotAllowed));
    let p_unlisted = mp_collect_rules(b"u", unnamed_wire, 64, &MultipartConstraints::new().with_field_limit("meta", 2)).unwrap();
    assert_eq!((p_unlisted.len(), p_unlisted[0].body.as_slice()), (1, b"hi".as_slice()));

    let long_unescaped = format!("{}\"end", "a".repeat(260));
    let esc_wire = enc_ts(b"esc", |enc, w| {
        enc.start_form_part_escaped(long_unescaped.as_bytes(), None, None, [], w).unwrap();
        enc.write_body(b"12345", w).unwrap();
    });
    assert_eq!(mp_collect_rules(b"esc", &esc_wire, 64, &MultipartConstraints::allowlist().with_field_limit(&long_unescaped, 5)).unwrap()[0].name_str(), Some(long_unescaped.as_str()));
    assert_eq!(mp_collect_rules(b"esc", &esc_wire, 64, &MultipartConstraints::allowlist().with_field_limit(&long_unescaped, 4)), Err(MultipartError::PartBodyTooLarge));

    let mut dyn_rules = MultipartConstraints::from_field_rules(borrowed);
    assert!(dyn_rules.is_allowlist_only() && dyn_rules.len() == 2);
    dyn_rules.set_allowlist_only(false);
    dyn_rules.add_field(b"extra", Some(3));
    let dyn_rules = dyn_rules.with_field_rule(FieldRule::new(b"meta").with_max_body(4));
    assert!(!dyn_rules.is_allowlist_only());
    assert_eq!((dyn_rules.max_body_for(b"extra"), dyn_rules.max_body_for(b"meta")), (Some(Some(3)), Some(Some(4))));
    let run_constraints = |c: &MultipartConstraints| -> Result<(usize, usize), MultipartError> {
        let (mut dec, mut pos, mut body_bytes) = (mp_dec(b"rule-bnd", MultipartConfig::new()), 0, 0);
        loop {
            match dec.step_with_constraints(&wire[pos..], c)? {
                MultipartStep::PartStart { consumed } | MultipartStep::Header { consumed, .. } | MultipartStep::HeadersEnd { consumed } | MultipartStep::PartEnd { consumed } => pos += consumed,
                MultipartStep::Body { data, consumed } => (body_bytes, pos) = (body_bytes + data.len(), pos + consumed),
                MultipartStep::Done { consumed } => return Ok((pos + consumed, body_bytes)),
                MultipartStep::Incomplete { .. } => panic!("unexpected incomplete"),
            }
        }
    };
    assert_eq!((run_constraints(&dyn_rules), run_constraints(&partial)), (Ok((wire.len(), 14)), Err(MultipartError::FieldNotAllowed)));
}

#[cfg(feature = "alloc")]
#[test]
fn content_range_single_pass_decode_and_rejection() {
    let entity = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let wire = enc_ts(b"rng-bnd", |enc, w| {
        enc.start_byterange_part(b"text/plain", 0, 9, entity.len() as u64, w).unwrap();
        enc.write_body(&entity[0..=9], w).unwrap();
        enc.start_byterange_part(b"text/plain", 15, 20, entity.len() as u64, w).unwrap();
        enc.write_body(&entity[15..=20], w).unwrap();
    });
    let parts = mp_collect(b"rng-bnd", MultipartConfig::new(), &wire, 256).unwrap();
    assert_eq!(
        (parts.len(), parts[0].content_range, parts[1].content_range),
        (2, Some(ContentRange::Bytes { start: 0, end: 9, complete_len: Some(36) }), Some(ContentRange::Bytes { start: 15, end: 20, complete_len: Some(36) }))
    );
    assert_hash_eq(parts[0].clone());

    let special = b"--r\r\nContent-Range: bytes 0-4/*\r\n\r\nhello\r\n--r\r\nContent-Range: bytes */42\r\n\r\n\r\n--r--\r\n";
    let sp = mp_collect(b"r", MultipartConfig::new(), special, 64).unwrap();
    assert_eq!((sp[0].content_range, sp[1].content_range), (Some(ContentRange::Bytes { start: 0, end: 4, complete_len: None }), Some(ContentRange::Unsatisfied { complete_len: 42 })));
    assert_hash_eq(sp[1].clone());

    for bad in [
        b"--r\r\nContent-Range: items 0-1/2\r\n\r\na\r\n--r--\r\n".as_slice(),
        b"--r\r\nContent-Range: bytes 5-2/10\r\n\r\na\r\n--r--\r\n",
        b"--r\r\nContent-Range: bytes 0-1/10\r\nContent-Range: bytes 2-3/10\r\n\r\nab\r\n--r--\r\n",
    ] {
        assert_eq!(mp_collect(b"r", MultipartConfig::new(), bad, 64), Err(MultipartError::InvalidRange));
    }
}

#[cfg(feature = "std")]
#[test]
fn std_random_boundary_reader_constraints_and_content_range() {
    let (e1, e2) = (MultipartEncoder::with_random_boundary(), MultipartEncoder::with_random_boundary());
    assert!(e1.boundary().len() == 60 && e2.boundary().len() == 60 && e1.boundary().iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) && e1.boundary() != e2.boundary());

    let mut mw: MultipartWriter<Vec<u8>> = MultipartWriter::with_random_boundary(Vec::new());
    let ct = mw.content_type();
    assert!(ct.starts_with("multipart/form-data; boundary=") && ct.len() == 90 && !ct.contains('"'));
    mw.write_form_field(b"title", b"hello").unwrap();
    mw.write_form_field(b"note", b"world").unwrap();
    let wire = mw.finish().unwrap();

    let constraints = MultipartConstraints::allowlist().with_field_limit("title", 5).with_field_limit("note", 5);
    let mut mr = mp_reader_ct::<64>(&wire, ct.as_bytes(), MultipartConfig::new()).with_constraints(constraints.clone());
    assert_eq!(mr.constraints(), Some(&constraints));
    let collected = mr.collect_all(64).unwrap();
    assert_eq!((collected.len(), collected[0].name_str(), collected[1].body_str().unwrap()), (2, Some("title"), "world"));

    let mut mr_rej = mp_reader_ct::<64>(&wire, ct.as_bytes(), MultipartConfig::new()).with_constraints(MultipartConstraints::allowlist().allow_field("title"));
    assert_eq!(mr_rej.next_field().unwrap().unwrap().name_str(), Some("title"));
    assert!(matches!(mr_rej.next_field(), Err(MultipartReadError::Multipart(MultipartError::FieldNotAllowed))));

    let mut mr_dyn = mp_reader_ct::<64>(&wire, ct.as_bytes(), MultipartConfig::new()).with_constraints(MultipartConstraints::allowlist().allow_field("title"));
    assert_eq!(mr_dyn.next_field().unwrap().unwrap().text().unwrap(), "hello");
    mr_dyn.set_constraints(None);
    assert!(mr_dyn.constraints().is_none() && mr_dyn.next_field().unwrap().unwrap().text().unwrap() == "world" && mr_dyn.next_field().unwrap().is_none());

    let mut rw: MultipartWriter<Vec<u8>> = MultipartWriter::with_random_boundary(Vec::new());
    let rbnd = rw.boundary().to_vec();
    rw.start_byterange_part(b"application/octet-stream", 10, 14, 100).unwrap().write_all(b"abcde").unwrap();
    let rwire = rw.finish().unwrap();
    let exp_range = Some(ContentRange::Bytes { start: 10, end: 14, complete_len: Some(100) });
    let mut rr = mp_reader::<64>(&rwire, &rbnd, MultipartConfig::new());
    let mut f = rr.next_field().unwrap().unwrap();
    assert_eq!(f.content_range(), exp_range);
    assert_eq!(marbhttp_body::multipart::MultipartField::bytes(&mut f).unwrap(), b"abcde");
    assert_eq!(mp_reader::<64>(&rwire, &rbnd, MultipartConfig::new()).collect_all(64).unwrap()[0].content_range, exp_range);

    let dup_range = b"--rb\r\nContent-Range: bytes 0-1/5\r\nContent-Range: bytes 2-3/5\r\n\r\nab\r\n--rb--\r\n";
    assert!(matches!(mp_reader::<64>(dup_range, b"rb", MultipartConfig::new()).next_field(), Err(MultipartReadError::Multipart(MultipartError::InvalidRange))));
}

#[test]
fn multipart_encoder_cached_quoting_preserved_across_reset() {
    let mut enc = MultipartEncoder::new(b"b+nd:1").unwrap();
    let (n1, s1) = with_sink::<64, _>(|s| enc.write_content_type(s).unwrap());
    enc_with(128, |s| enc.start_form_part(b"f", None, None, [], s));
    enc_with(64, |s| enc.finish(s));
    assert!(enc.is_finished());
    enc.reset();
    assert!(!enc.is_finished());
    let (n2, s2) = with_sink::<64, _>(|s| enc.write_content_type(s).unwrap());
    assert_eq!((n1, n2, enc.content_type_len(), s1.as_slice(), s2.as_slice()), (38, 38, 38, b"multipart/form-data; boundary=\"b+nd:1\"".as_slice(), b"multipart/form-data; boundary=\"b+nd:1\"".as_slice()));
}

#[cfg(feature = "std")]
#[test]
fn multipart_writer_write_form_field_coalesces_writes() {
    let mut mw = MultipartWriter::new(crate::common::io::CountingWriter::default(), b"coal-bnd").unwrap();
    for i in 0..10u8 {
        mw.write_form_field(format!("k{i}").as_bytes(), format!("val_{i}").as_bytes()).unwrap();
    }
    let cw = mw.finish().unwrap();
    assert_eq!(cw.writes, 11);
    let parts = mp_reader::<128>(&cw.buf, b"coal-bnd", MultipartConfig::new()).collect_all(1024).unwrap();
    assert_eq!(parts.len(), 10);
    for (i, p) in parts.iter().enumerate() {
        assert_eq!((p.name_str(), p.body_str().unwrap()), (Some(format!("k{i}").as_str()), format!("val_{i}").as_str()));
    }
}

#[cfg(feature = "alloc")]
#[test]
fn multipart_constraints_full_public_api_coverage() {
    let def = MultipartConstraints::default();
    assert!(def.is_empty() && !def.is_allowlist_only() && !def.contains(b"x") && def.max_body_for(b"x").is_none());

    let mut c = MultipartConstraints::with_capacity(4, 32).with_allowlist_only(true);
    assert!(c.is_empty() && c.is_allowlist_only());
    c.set_allowlist_only(false);
    c.add_field(b"doc", Some(1024));
    assert!(!c.is_allowlist_only() && (c.len(), c.contains(b"doc"), c.max_body_for(b"doc")) == (1, true, Some(Some(1024))));
    let mut c = c.allow_field("doc").with_field_rule(FieldRule::new(b"sig").with_max_body(64));
    assert_eq!((c.max_body_for(b"doc"), c.max_body_for(b"sig")), (Some(Some(1024)), Some(Some(64))));
    c.add_field(b"doc", Some(512));
    assert_eq!(c.max_body_for(b"doc"), Some(Some(512)));
    assert_eq!(c, MultipartConstraints::with_seed(0x1234).with_field_limit("doc", 512).with_field_limit("sig", 64));
    assert_eq!(c, MultipartConstraints::with_capacity_and_seed(2, 16, 0x5678).with_field_limit("doc", 512).with_field_limit("sig", 64));
    let rules = [FieldRule::new(b"doc").with_max_body(512), FieldRule::new(b"sig").with_max_body(64)];
    let from_rules = MultipartConstraints::from_field_rules(MultipartFieldRules::new(&rules).with_allowlist_only(true));
    assert!(from_rules.is_allowlist_only() && from_rules.len() == 2 && from_rules.max_body_for(b"doc") == Some(Some(512)));
}

#[cfg(feature = "std")]
#[test]
fn multipart_writer_validates_random_boundary_before_emitting() {
    use marbhttp_body::multipart::{MultipartStreamEncoder, MultipartWriteError, MultipartWriter, RandomBoundaryEncoder};
    use marbhttp_header_secure::ByteSink;

    struct BadBoundaryEncoder(&'static [u8]);
    impl MultipartStreamEncoder for BadBoundaryEncoder {
        fn boundary(&self) -> &[u8] {
            self.0
        }
        fn wire_written(&self) -> u64 {
            0
        }
        fn is_finished(&self) -> bool {
            false
        }
        fn content_type_len(&self) -> usize {
            30 + self.0.len()
        }
        fn write_content_type<S: ByteSink + ?Sized>(&self, _: &mut S) -> Result<usize, MultipartError> {
            Ok(0)
        }
        fn start_part<'a, S: ByteSink + ?Sized>(&mut self, _: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, _: &mut S) -> Result<usize, MultipartError> {
            Ok(0)
        }
        fn start_form_part<'a, S: ByteSink + ?Sized>(&mut self, _: &[u8], _: Option<&[u8]>, _: Option<&[u8]>, _: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, _: &mut S) -> Result<usize, MultipartError> {
            Ok(0)
        }
        fn start_form_part_escaped<'a, S: ByteSink + ?Sized>(&mut self, _: &[u8], _: Option<&[u8]>, _: Option<&[u8]>, _: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, _: &mut S) -> Result<usize, MultipartError> {
            Ok(0)
        }
        fn start_form_part_utf8<'a, S: ByteSink + ?Sized>(&mut self, _: &[u8], _: Option<&str>, _: Option<&[u8]>, _: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, _: &mut S) -> Result<usize, MultipartError> {
            Ok(0)
        }
        fn start_byterange_part<S: ByteSink + ?Sized>(&mut self, _: &[u8], _: u64, _: u64, _: u64, _: &mut S) -> Result<usize, MultipartError> {
            Ok(0)
        }
        fn write_body<S: ByteSink + ?Sized>(&mut self, _: &[u8], _: &mut S) -> Result<usize, MultipartError> {
            Ok(0)
        }
        fn finish<S: ByteSink + ?Sized>(&mut self, _: &mut S) -> Result<usize, MultipartError> {
            Ok(0)
        }
    }
    impl RandomBoundaryEncoder for BadBoundaryEncoder {
        fn from_random_bytes_default(_: [u8; 30]) -> Self {
            Self(b"bad\r\nboundary")
        }
    }

    let over70: &'static [u8] = &[b'a'; 71];
    for bad in [b"".as_slice(), over70, b"trailing ", b"bad\r\nboundary", b"bad\"quote"] {
        let mut mw = MultipartWriter::from_encoder(Vec::new(), BadBoundaryEncoder(bad));
        let mut ct_buf = Vec::new();
        assert_eq!(mw.write_content_type(&mut ct_buf), Err(MultipartError::InvalidBoundary));
        assert!(mw.content_type().is_empty());
        assert!(matches!(mw.start_part([]), Err(MultipartWriteError::Multipart(MultipartError::InvalidBoundary))));
        assert!(matches!(mw.start_form_part(b"k", None, None, []), Err(MultipartWriteError::Multipart(MultipartError::InvalidBoundary))));
        assert!(matches!(mw.start_form_part_escaped(b"k", None, None, []), Err(MultipartWriteError::Multipart(MultipartError::InvalidBoundary))));
        assert!(matches!(mw.start_form_part_utf8(b"k", None, None, []), Err(MultipartWriteError::Multipart(MultipartError::InvalidBoundary))));
        assert!(matches!(mw.start_byterange_part(b"text/plain", 0, 1, 2), Err(MultipartWriteError::Multipart(MultipartError::InvalidBoundary))));
        assert!(matches!(mw.finish(), Err(MultipartWriteError::Multipart(MultipartError::InvalidBoundary))));
    }

    let mw_rand: MultipartWriter<Vec<u8>, BadBoundaryEncoder> = MultipartWriter::with_random_boundary(Vec::new());
    assert!(mw_rand.content_type().is_empty());
    assert!(matches!(mw_rand.finish(), Err(MultipartWriteError::Multipart(MultipartError::InvalidBoundary))));
}

#[test]
fn multipart_constraints_hash_reexports_rfc8187_tab_and_utf8_filenames() {
    use marbhttp_header_secure::{ContentRange as HsContentRange, ResolvedByteRange};
    assert_hash_eq(ResolvedByteRange { start: 0, end: 9 });
    assert_hash_eq(HsContentRange::Bytes { start: 0, end: 9, complete_len: Some(100) });

    let mut dec_buf = [0u8; 64];
    assert_eq!(decode_rfc8187_utf8(b"UTF-8''a%09b.txt", &mut dec_buf), Err(MultipartError::InvalidContentDisposition));
    assert_eq!(decode_rfc8187_utf8(b"UTF-8''caf%C3%A9.txt", &mut dec_buf), Ok("café.txt"));

    let (short_utf8, long_utf8) = ("résumé_日本語_2026.pdf", format!("{}_日本語.bin", "ä".repeat(70)));
    assert!(short_utf8.len() <= 128 && long_utf8.len() > 128);
    for name in [short_utf8, long_utf8.as_str()] {
        let _wire = enc_ts(b"utf8-bnd", |enc, w| {
            enc.start_form_part_utf8(b"file", Some(name), Some(b"application/octet-stream"), [], w).unwrap();
            enc.write_body(b"payload", w).unwrap();
        });
        #[cfg(feature = "alloc")]
        {
            let parts = marbhttp_body::collect_multipart_bounded(&mut mp_dec(b"utf8-bnd", MultipartConfig::new()), &_wire, 1024).unwrap();
            assert_eq!((parts.len(), parts[0].filename_str(), parts[0].body.as_slice()), (1, Some(name), b"payload".as_slice()));
            let _: marbhttp_body::CollectedPart = parts[0].clone();
            assert_hash_eq(parts[0].clone());
        }
    }
    assert_enc_err(256, MultipartError::InvalidField, |s| MultipartEncoder::new(b"utf8-bnd").unwrap().start_form_part_utf8(b"f", Some("bad\tname"), None, [], s));

    #[cfg(feature = "alloc")]
    {
        let empty = MultipartConstraints::from_field_rules_with_seed(MultipartFieldRules::new(&[]), 42);
        assert!(empty.is_empty() && !empty.is_allowlist_only());
        let rules = [
            FieldRule::new(b"a").with_max_body(10),
            FieldRule::new(b"b").with_max_body(20),
            FieldRule::new(b"a").with_max_body(30),
            FieldRule::new(b"c"),
            FieldRule::new(b"d").with_max_body(40),
            FieldRule::new(b"e").with_max_body(50),
            FieldRule::new(b"f").with_max_body(60),
        ];
        let (c1, c2) = (MultipartConstraints::from_field_rules(MultipartFieldRules::allowlist(&rules)), MultipartConstraints::from_field_rules_with_seed(MultipartFieldRules::allowlist(&rules), 99));
        assert_eq!((c1 == c2, c1.len(), c1.is_allowlist_only(), c1.max_body_for(b"a"), c1.max_body_for(b"c"), c1.max_body_for(b"f")), (true, 6, true, Some(Some(30)), Some(None), Some(Some(60))));
        let bad_wire = b"--bnd\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''a%09b\r\n\r\nhi\r\n--bnd--\r\n";
        assert_eq!(marbhttp_body::collect_multipart_bounded(&mut mp_dec(b"bnd", MultipartConfig::new()), bad_wire, 64), Err(MultipartError::InvalidContentDisposition));
    }
    #[cfg(feature = "std")]
    {
        let wire = enc_ts(b"root-bnd", |enc, w| {
            enc.start_form_part(b"k", None, None, [], w).unwrap();
            enc.write_body(b"v", w).unwrap();
        });
        let mut reader: marbhttp_body::MultipartReader<_> = marbhttp_body::MultipartReader::from_boundary(Cursor::new(wire), b"root-bnd", MultipartConfig::new()).unwrap();
        let field_res: Result<Option<marbhttp_body::MultipartField<'_, _>>, marbhttp_body::MultipartReadError> = reader.next_field();
        assert_eq!(field_res.unwrap().unwrap().text().unwrap(), "v");
    }
}

fn drive_rule_step(wire: &[u8], step_sz: usize, stop_at_part_end: bool, mut f: impl FnMut(&[u8]) -> Result<MultipartStep<'_>, MultipartError>) -> Result<(usize, Vec<Vec<u8>>), MultipartError> {
    let (mut pos, mut avail, mut bodies, mut cur_body) = (0usize, step_sz.min(wire.len()), Vec::new(), Vec::new());
    while pos < wire.len() {
        match f(&wire[pos..avail])? {
            MultipartStep::PartStart { consumed } => {
                pos += consumed;
                cur_body.clear();
            }
            MultipartStep::Header { consumed, .. } | MultipartStep::HeadersEnd { consumed } => pos += consumed,
            MultipartStep::Body { data, consumed } => {
                cur_body.extend_from_slice(data);
                pos += consumed;
            }
            MultipartStep::PartEnd { consumed } => {
                pos += consumed;
                bodies.push(core::mem::take(&mut cur_body));
                if stop_at_part_end {
                    break;
                }
            }
            MultipartStep::Done { consumed } => {
                pos += consumed;
                if pos >= wire.len() {
                    break;
                }
                if pos == avail {
                    avail = (avail + step_sz).min(wire.len());
                }
            }
            MultipartStep::Incomplete { consumed } => {
                pos += consumed;
                if avail == wire.len() && consumed == 0 {
                    break;
                }
                avail = (avail + step_sz).min(wire.len());
            }
        }
    }
    Ok((pos, bodies))
}

#[test]
fn multipart_rule_session_and_swapped_slice_soundness() {
    assert!(core::mem::size_of::<MultipartDecoder>() <= 272);

    // Build > RULE_INDEX_THRESHOLD (8) rules including an escaped field name.
    let names: Vec<Vec<u8>> = (0..20).map(|i| format!("field_{i}").into_bytes()).collect();
    let mut rule_list: Vec<FieldRule<'_>> = names.iter().map(|n| FieldRule::new(n.as_slice()).with_max_body(16)).collect();
    rule_list.push(FieldRule::new(b"esc\"name").with_max_body(8));
    let rules = MultipartFieldRules::allowlist(&rule_list);

    let wire = enc_ts(b"sess-bnd", |enc, w| {
        enc.start_form_part(b"field_0", None, Some(b"text/plain"), [(b"X-Custom".as_slice(), b"1".as_slice())], w).unwrap();
        enc.write_body(b"hello", w).unwrap();
        enc.start_form_part_escaped(b"esc\"name", None, Some(b"text/plain"), [], w).unwrap();
        enc.write_body(b"12345678", w).unwrap();
        enc.start_form_part(b"field_19", None, Some(b"application/octet-stream"), [], w).unwrap();
        enc.write_body(b"tail", w).unwrap();
    });

    // Stream through MultipartRuleSession across small and full chunk sizes.
    for step_sz in [1usize, 7, 32, wire.len()] {
        let mut dec = mp_dec(b"sess-bnd", MultipartConfig::new());
        let mut sess = dec.rule_session(&rules);
        assert_eq!(sess.boundary(), b"sess-bnd");
        let (_, bodies) = drive_rule_step(&wire, step_sz, false, |s| sess.step(s)).unwrap();
        sess.finish_eof().unwrap();
        assert!(sess.is_done() && sess.part_count() == 3 && sess.total_body_bytes() == 17);
        assert_eq!(bodies, vec![b"hello".to_vec(), b"12345678".to_vec(), b"tail".to_vec()]);
    }

    // Error parity under MultipartRuleSession: FieldNotAllowed, PartBodyTooLarge, InvalidContentDisposition, unnamed part.
    for (bad_wire, expected) in [
        (b"--sess-bnd\r\nContent-Disposition: form-data; name=\"nope\"\r\n\r\nhi\r\n--sess-bnd--\r\n".as_slice(), MultipartError::FieldNotAllowed),
        (b"--sess-bnd\r\nContent-Disposition: form-data; name=\"esc\\\"name\"\r\n\r\n123456789\r\n--sess-bnd--\r\n".as_slice(), MultipartError::PartBodyTooLarge),
        (b"--sess-bnd\r\nContent-Disposition: form-data; name=\"field_0\"\r\nContent-Disposition: form-data; name=\"field_1\"\r\n\r\nhi\r\n--sess-bnd--\r\n".as_slice(), MultipartError::InvalidContentDisposition),
        (b"--sess-bnd\r\nContent-Type: text/plain\r\n\r\nhi\r\n--sess-bnd--\r\n".as_slice(), MultipartError::FieldNotAllowed),
    ] {
        let mut dec = mp_dec(b"sess-bnd", MultipartConfig::new());
        let mut sess = dec.rule_session(&rules);
        assert_eq!(drive_rule_step(bad_wire, bad_wire.len(), false, |s| sess.step(s)), Err(expected));
    }

    // Soundness of step_with_rules when caller mutates/swaps two >8-rule slices at the exact same stack address.
    let mut stack_rules = [b"a0".as_slice(), b"a1", b"a2", b"a3", b"a4", b"a5", b"a6", b"a7", b"a8", b"only_first"].map(FieldRule::new);
    let swap_wire = b"--sw\r\nContent-Disposition: form-data; name=\"only_first\"\r\nContent-Type: text/plain\r\n\r\nok\r\n--sw\r\nContent-Disposition: form-data; name=\"only_first\"\r\n\r\nok\r\n--sw--\r\n";
    let mut dec = mp_dec(b"sw", MultipartConfig::new());
    let (pos, _) = drive_rule_step(swap_wire, swap_wire.len(), true, |s| dec.step_with_rules(s, &MultipartFieldRules::allowlist(&stack_rules))).unwrap();
    stack_rules[9] = FieldRule::new(b"only_second");
    assert_eq!(drive_rule_step(&swap_wire[pos..], swap_wire.len(), false, |s| dec.step_with_rules(s, &MultipartFieldRules::allowlist(&stack_rules))), Err(MultipartError::FieldNotAllowed));

    #[cfg(feature = "alloc")]
    {
        let mut dec2 = mp_dec(b"sess-bnd", MultipartConfig::new());
        let collected = dec2.collect_bounded_with_rules(&wire, 1024, &rules).unwrap();
        assert_eq!((collected.len(), collected[0].name_str(), collected[1].name_str(), collected[2].name_str()), (3, Some("field_0"), Some("esc\"name"), Some("field_19")));
    }

    // Soundness of miss-path invalidation when caller mutates a >8-rule slice in place to ADD a new rule at the exact same stack address.
    let mut add_rules = [b"r0".as_slice(), b"r1", b"r2", b"r3", b"r4", b"r5", b"r6", b"r7", b"r8", b"r9"].map(FieldRule::new);
    let add_wire = b"--ad\r\nContent-Disposition: form-data; name=\"r0\"\r\n\r\na\r\n--ad\r\nContent-Disposition: form-data; name=\"added_rule\"\r\n\r\nb\r\n--ad--\r\n";
    let mut dec_add = mp_dec(b"ad", MultipartConfig::new());
    let (pos_add, _) = drive_rule_step(add_wire, add_wire.len(), true, |s| dec_add.step_with_rules(s, &MultipartFieldRules::allowlist(&add_rules))).unwrap();
    add_rules[9] = FieldRule::new(b"added_rule").with_max_body(1);
    drive_rule_step(&add_wire[pos_add..], add_wire.len(), false, |s| dec_add.step_with_rules(s, &MultipartFieldRules::allowlist(&add_rules))).unwrap();
    assert!(dec_add.is_done());
}

#[test]
fn multipart_utf8_filename_batching_and_swar_unescape() {
    let fname = "résumé-über-naïve-データ-report-2026.pdf";
    let mut enc_slice = MultipartEncoder::new(b"bnd-utf8").unwrap();
    let mut out_buf = [0u8; 512];
    let mut out_slice = SliceSink::new(&mut out_buf);

    enc_slice.start_form_part_utf8(b"doc", Some(fname), Some(b"application/pdf"), [], &mut out_slice).unwrap();
    enc_slice.write_body(b"PDF", &mut out_slice).unwrap();
    enc_slice.finish(&mut out_slice).unwrap();
    #[cfg(feature = "alloc")]
    {
        let mut enc_vec = MultipartEncoder::new(b"bnd-utf8").unwrap();
        let mut out_vec = Vec::new();
        enc_vec.start_form_part_utf8(b"doc", Some(fname), Some(b"application/pdf"), [], &mut out_vec).unwrap();
        enc_vec.write_body(b"PDF", &mut out_vec).unwrap();
        enc_vec.finish(&mut out_vec).unwrap();
        assert_eq!(out_vec.as_slice(), out_slice.as_slice());
    }

    // Long clean runs (> 32 bytes) + escapes + tab + unescaped quote/trailing backslash rejection in SWAR unescape.
    let mut dst = [0u8; 128];
    let raw = b"0123456789abcdef0123456789abcdef\\\"quoted\\\\tail\tok";
    let out = marbhttp_body::multipart::unescape_quoted_string(raw, &mut dst).unwrap();
    assert_eq!(out, b"0123456789abcdef0123456789abcdef\"quoted\\tail\tok");
    assert_eq!(marbhttp_body::multipart::unescape_quoted_string(b"0123456789abcdef\"bad", &mut dst), Err(MultipartError::InvalidContentDisposition));
    assert_eq!(marbhttp_body::multipart::unescape_quoted_string(b"0123456789abcdef\\", &mut dst), Err(MultipartError::InvalidContentDisposition));
}

#[cfg(feature = "alloc")]
#[test]
fn multipart_byterange_stream_enforces_exact_range_length() {
    use marbhttp_body::{Body, BodyFrame, IterBody, MultipartBodyBuilder, MultipartBodyError};

    // Exact match succeeds (range 0..=4 expects 5 bytes).
    let exact = IterBody::new([Ok::<_, core::convert::Infallible>(BodyFrame::<Vec<u8>, ()>::Data(b"ab".to_vec())), Ok(BodyFrame::Data(b"cde".to_vec()))].into_iter());
    let mut body = MultipartBodyBuilder::<core::convert::Infallible>::byteranges(b"br-exact").unwrap().byterange_stream(b"text/plain", 0, 4, 10, exact).unwrap().build().unwrap();
    let mut out = Vec::new();
    while let Some(frame) = body.next_frame().unwrap() {
        if let BodyFrame::Data(d) = frame {
            out.extend_from_slice(&d);
        }
    }
    let parts = mp_collect(b"br-exact", MultipartConfig::new(), &out, 64).unwrap();
    assert_eq!((parts.len(), parts[0].body.as_slice()), (1, b"abcde".as_slice()));

    // Short stream (underflow: 3 bytes yielded for 5-byte range) fails at stream EOF with InvalidRange.
    let short = IterBody::new([Ok::<_, core::convert::Infallible>(BodyFrame::<Vec<u8>, ()>::Data(b"abc".to_vec()))].into_iter());
    let mut short_body = MultipartBodyBuilder::<core::convert::Infallible>::byteranges(b"br-short").unwrap().byterange_stream(b"text/plain", 0, 4, 10, short).unwrap().build().unwrap();
    let mut saw_err = None;
    loop {
        match short_body.next_frame() {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => {
                saw_err = Some(e);
                break;
            }
        }
    }
    assert_eq!(saw_err, Some(MultipartBodyError::Multipart(MultipartError::InvalidRange)));

    // Long stream (overflow: 3 + 3 = 6 bytes for 5-byte range) fails immediately on the overflowing chunk.
    let long = IterBody::new([Ok::<_, core::convert::Infallible>(BodyFrame::<Vec<u8>, ()>::Data(b"abc".to_vec())), Ok(BodyFrame::Data(b"def".to_vec()))].into_iter());
    let mut long_body = MultipartBodyBuilder::<core::convert::Infallible>::byteranges(b"br-long").unwrap().byterange_stream(b"text/plain", 0, 4, 10, long).unwrap().build().unwrap();
    let mut saw_overflow = None;
    loop {
        match long_body.next_frame() {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => {
                saw_overflow = Some(e);
                break;
            }
        }
    }
    assert_eq!(saw_overflow, Some(MultipartBodyError::Multipart(MultipartError::InvalidRange)));
}

#[test]
fn multipart_field_rules_seeded_o1_table_and_semantic_eq() {
    let rules = [
        FieldRule::new(b"alpha").with_max_body(10),
        FieldRule::new(b"beta").with_max_body(20),
        FieldRule::new(b"alpha").with_max_body(99), // duplicate: first-match (10) must win
        FieldRule::new(b"gamma").with_max_body(30),
        FieldRule::new(b"esc\"field").with_max_body(4),
    ];
    let r1 = MultipartFieldRules::new_with_seed(&rules, 0x1111_2222_3333_4444).with_allowlist_only(true);
    let r2 = MultipartFieldRules::allowlist(&rules).with_seed(0x9999_AAAA_BBBB_CCCC);
    assert_eq!(r1, r2);
    assert_hash_eq(r1);

    let wire = enc_ts(b"o1-bnd", |enc, w| {
        enc.start_form_part(b"alpha", None, None, [], w).unwrap();
        enc.write_body(b"01234567890", w).unwrap(); // 11 bytes > first-match limit 10
    });
    assert_eq!(drive_multipart_with_rules(b"o1-bnd", &wire, MultipartConfig::new(), &r1), Err(MultipartError::PartBodyTooLarge));
    assert_eq!(drive_multipart_with_rules(b"o1-bnd", &wire, MultipartConfig::new(), &r2), Err(MultipartError::PartBodyTooLarge));

    let wire_esc = enc_ts(b"o1-esc", |enc, w| {
        enc.start_form_part_escaped(b"esc\"field", None, None, [], w).unwrap();
        enc.write_body(b"1234", w).unwrap();
    });
    let parts = drive_multipart_with_rules(b"o1-esc", &wire_esc, MultipartConfig::new(), &r2).unwrap();
    assert_eq!((parts.len(), parts[0].1.as_slice()), (1, b"1234".as_slice()));
}

#[cfg(feature = "alloc")]
#[test]
fn multipart_body_latches_error_and_reports_not_end_stream() {
    use marbhttp_body::{Body, BodyFrame, IterBody, MultipartBodyBuilder, MultipartBodyError};

    // A byterange stream that claims 5 bytes (0..=4) but yields only 2 bytes triggers MultipartError::InvalidRange during streaming
    let short_stream = IterBody::new([Ok::<_, ()>(BodyFrame::<Vec<u8>, ()>::Data(b"ab".to_vec()))].into_iter());
    let mut body = MultipartBodyBuilder::<(), ()>::byteranges(b"latch-bnd").unwrap().byterange_stream(b"text/plain", 0, 4, 10, short_stream).unwrap().build().unwrap();
    // Drain header frame + 2-byte data frame, then hit error on EOF of short stream
    let mut err1 = None;
    for _ in 0..8 {
        match body.next_frame() {
            Ok(Some(_)) => continue,
            Ok(None) => panic!("expected MultipartError::InvalidRange, got Ok(None)"),
            Err(e) => {
                err1 = Some(e);
                break;
            }
        }
    }
    assert!(matches!(err1, Some(MultipartBodyError::Multipart(MultipartError::InvalidRange))));
    assert!(!body.is_end_stream());
    // Subsequent polls must return the latched error rather than Ok(None)
    let err2 = body.next_frame().unwrap_err();
    assert!(matches!(err2, MultipartBodyError::Multipart(MultipartError::InvalidRange)));
    assert!(!body.is_end_stream());
}

#[test]
fn utf8_filename_single_pass_boundaries_and_rollback() {
    fn expected_utf8_header(boundary: &[u8], name: &[u8], filename: &str) -> Vec<u8> {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut out = Vec::new();
        out.extend_from_slice(b"--");
        out.extend_from_slice(boundary);
        out.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
        out.extend_from_slice(name);
        out.extend_from_slice(b"\"; filename=\"");
        for &b in filename.as_bytes() {
            out.push(if matches!(b, 0x20..=0x7E) && b != b'"' && b != b'\\' { b } else { b'_' });
        }
        out.extend_from_slice(b"\"; filename*=UTF-8''");
        for &b in filename.as_bytes() {
            let attr = b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~');
            if attr {
                out.push(b);
            } else {
                out.push(b'%');
                out.push(HEX[(b >> 4) as usize]);
                out.push(HEX[(b & 0x0F) as usize]);
            }
        }
        out.extend_from_slice(b"\r\n\r\n");
        out
    }

    let boundary = b"utf8-sp-bnd";
    let exact_256 = format!("pre_{}{}", "é", "a".repeat(254)); // suffix after "pre_" is 2 + 254 = 256 bytes
    let over_256 = format!("pre_{}{}", "é", "a".repeat(255)); // suffix after "pre_" is 2 + 255 = 257 bytes
    let long_utf8 = format!("p_{}", "€".repeat(120)); // suffix is 360 bytes (> 256)
    let cases = ["plain-ascii.txt", "café.txt", "prefix_café \"a\"\\b€🎉.pdf", exact_256.as_str(), over_256.as_str(), long_utf8.as_str()];

    for &fname in &cases {
        let expected = expected_utf8_header(boundary, b"file", fname);

        // 1. TestSink matches reference byte-for-byte.
        let mut enc = MultipartEncoder::new(boundary).unwrap();
        let mut wire = TestSink(Vec::new());
        let n = enc.start_form_part_utf8(b"file", Some(fname), None, [], &mut wire).unwrap();
        assert_eq!(n, expected.len());
        assert_eq!(wire.0.as_slice(), expected.as_slice(), "mismatch for filename len={}", fname.len());

        // 2. Exact-capacity SliceSink succeeds, 1-byte-short SliceSink rolls back atomically.
        let exact_out = enc_with(expected.len(), |s| MultipartEncoder::new(boundary).unwrap().start_form_part_utf8(b"file", Some(fname), None, [], s));
        assert_eq!(exact_out, expected);

        let mut enc_short = MultipartEncoder::new(boundary).unwrap();
        assert_enc_err(expected.len() - 1, MultipartError::SinkOverflow, |s| enc_short.start_form_part_utf8(b"file", Some(fname), None, [], s));
        assert_eq!(enc_short.wire_written(), 0);
    }

    // 3. CTL bytes in filename are rejected cleanly on both short and long filenames.
    for bad in ["bad\rname.txt", "bad\nname.txt", "bad\0name.txt", "bad\x7fname.txt", &format!("{}é\r\n", "a".repeat(300))] {
        let mut enc = MultipartEncoder::new(boundary).unwrap();
        assert_eq!(enc.start_form_part_utf8(b"f", Some(bad), None, [], &mut TestSink(Vec::new())), Err(MultipartError::InvalidField));
        assert_eq!(enc.wire_written(), 0);
    }

    // 4. Round-trip encoded UTF-8 parts through BodyMultipart::collect_all and MultipartReader::collect_all.
    #[cfg(feature = "std")]
    {
        use marbhttp_body::{BodyMultipart, Full, MultipartReader};
        let mut enc = MultipartEncoder::new(boundary).unwrap();
        let mut full_wire = Vec::new();
        for &fname in &["café.txt", long_utf8.as_str()] {
            enc.start_form_part_utf8(b"upload", Some(fname), Some(b"application/octet-stream"), [], &mut full_wire).unwrap();
            enc.write_body(b"payload", &mut full_wire).unwrap();
        }
        enc.finish(&mut full_wire).unwrap();

        let from_body = BodyMultipart::<_, _, 64>::from_boundary(Full::new(full_wire.as_slice()), boundary, MultipartConfig::new()).unwrap().collect_all(16 * 1024).unwrap();
        let from_reader = MultipartReader::<_, _, 64>::from_boundary(std::io::Cursor::new(full_wire.as_slice()), boundary, MultipartConfig::new()).unwrap().collect_all(16 * 1024).unwrap();
        assert_eq!(from_body.len(), 2);
        assert_eq!(from_body, from_reader);
        assert_eq!(from_body[0].filename_str(), Some("café.txt"));
        assert_eq!(from_body[1].filename_str(), Some(long_utf8.as_str()));
        assert_eq!(from_body[1].body, b"payload");
    }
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

#[cfg(feature = "std")]
#[test]
fn std_multipart_writer_stack_staging_small_and_spill_headers() {
    use marbhttp_body::multipart::{MultipartConfig, MultipartDecoder, MultipartWriter};
    use std::io::Write as _;

    let mut mw = MultipartWriter::new(Vec::new(), b"stage-bnd").unwrap();
    // Small headers (< 512B): stays entirely on the stack via StageSink<512>.
    mw.write_form_field(b"small", b"value-1").unwrap();
    {
        let mut p = mw.start_form_part(b"file_small", Some(b"a.txt"), Some(b"text/plain"), [(b"x-tag".as_slice(), b"ok".as_slice())]).unwrap();
        p.write_all(b"small-body").unwrap();
    }
    // Oversized header (> 512B): spills cleanly from StageSink<512> to heap buffer.
    let long_val = vec![b'h'; 700];
    {
        let mut p = mw.start_form_part(b"file_spill", Some(b"big.bin"), Some(b"application/octet-stream"), [(b"x-large".as_slice(), long_val.as_slice())]).unwrap();
        p.write_all(b"spill-body").unwrap();
    }
    let wire = mw.finish().unwrap();
    let cfg = MultipartConfig::new().with_max_part_header_line(1024).with_max_header_bytes_per_part(2048);
    let mut dec = MultipartDecoder::new(b"stage-bnd", cfg).unwrap();
    let parts = dec.collect_bounded(&wire, 4096).unwrap();
    assert_eq!(parts.len(), 3);
    assert_eq!((parts[0].name.as_deref(), parts[0].body.as_slice()), (Some(b"small".as_slice()), b"value-1".as_slice()));
    assert_eq!((parts[1].name.as_deref(), parts[1].body.as_slice()), (Some(b"file_small".as_slice()), b"small-body".as_slice()));
    assert_eq!((parts[2].name.as_deref(), parts[2].body.as_slice()), (Some(b"file_spill".as_slice()), b"spill-body".as_slice()));
}
