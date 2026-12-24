use marbhttp_body::multipart::{
    byteranges_wire_len, parse_content_disposition, validate_boundary, ContentDisposition, MultipartConfig, MultipartDecoder, MultipartEncoder, MultipartError, MultipartStep, MAX_BOUNDARY_LEN,
};
use marbhttp_body::{Framing, SliceSink};
use marbhttp_header_secure::ResponseFraming;

type DecodedPart = (Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>);

fn drive_multipart(boundary: &[u8], wire: &[u8], cfg: MultipartConfig, chunk_size: usize) -> Result<Vec<DecodedPart>, MultipartError> {
    let mut dec = MultipartDecoder::new(boundary, cfg)?;
    let (mut cur, mut avail, mut parts) = (0usize, chunk_size.min(wire.len()), Vec::<DecodedPart>::new());
    let (mut cur_hdrs, mut cur_body, mut in_part) = (Vec::new(), Vec::new(), false);
    loop {
        match dec.step(&wire[cur..avail])? {
            MultipartStep::PartStart { consumed } => {
                assert!(!in_part);
                in_part = true;
                cur += consumed;
            }
            MultipartStep::Header { name, value, consumed } => {
                assert!(in_part);
                cur_hdrs.push((name.to_vec(), value.to_vec()));
                cur += consumed;
            }
            MultipartStep::HeadersEnd { consumed } => {
                assert!(in_part);
                cur += consumed;
            }
            MultipartStep::Body { data, consumed } => {
                assert!(in_part);
                cur_body.extend_from_slice(data);
                cur += consumed;
            }
            MultipartStep::PartEnd { consumed } => {
                assert!(in_part);
                parts.push((core::mem::take(&mut cur_hdrs), core::mem::take(&mut cur_body)));
                in_part = false;
                cur += consumed;
            }
            MultipartStep::Done { consumed } => {
                cur += consumed;
                avail = avail.max(cur);
                if avail >= wire.len() && cur >= wire.len() {
                    dec.finish_eof()?;
                    assert!(dec.is_done());
                    return Ok(parts);
                }
                avail = avail.saturating_add(chunk_size).min(wire.len());
            }
            MultipartStep::Incomplete { consumed } => {
                cur += consumed;
                avail = avail.max(cur);
                if consumed == 0 {
                    if avail >= wire.len() {
                        dec.finish_eof()?;
                        assert!(dec.is_done());
                        return Ok(parts);
                    }
                    avail = avail.saturating_add(chunk_size).min(wire.len());
                }
            }
        }
        avail = avail.max(cur);
    }
}

#[test]
fn boundary_validation_rfc2046_edges() {
    assert_eq!(validate_boundary(b"", 70), Err(MultipartError::InvalidBoundary));
    assert_eq!(validate_boundary(&[b'a'; 71], 70), Err(MultipartError::InvalidBoundary));
    assert_eq!(validate_boundary(&[b'a'; 70], 70), Ok(()));
    assert_eq!(validate_boundary(b"abc ", 70), Err(MultipartError::InvalidBoundary));
    assert_eq!(validate_boundary(b"a b", 70), Ok(()));
    assert_eq!(validate_boundary(b"----WebKitFormBoundary'()+_,-./:=?", 70), Ok(()));
    assert_eq!(validate_boundary(b"bad\r\n", 70), Err(MultipartError::InvalidBoundary));
    assert_eq!(validate_boundary(b"bad;semi", 70), Err(MultipartError::InvalidBoundary));
    assert_eq!(validate_boundary(b"too_long", 5), Err(MultipartError::InvalidBoundary));
    assert_eq!(MAX_BOUNDARY_LEN, 70);
}

#[test]
fn form_data_roundtrip_and_arbitrary_splits() {
    let boundary = b"----marbhttpBoundary7MA4YWxkTrZu0gW";
    let mut enc = MultipartEncoder::new(boundary).unwrap();
    let mut out = [0u8; 1024];
    let mut sink = SliceSink::new(&mut out);

    enc.start_form_part(b"field1", None, None, [], &mut sink).unwrap();
    enc.write_body(b"value-one", &mut sink).unwrap();
    enc.start_form_part(b"file1", Some(b"hello.txt"), Some(b"text/plain"), [(b"X-Custom".as_slice(), b"yes".as_slice())], &mut sink).unwrap();
    enc.write_body(b"line1\r\n--not-a-boundary\r\n----marbhttpBoundary7MA4YWxkTrZu0gW-extra\r\nline2", &mut sink).unwrap();
    enc.start_form_part(b"empty", None, None, [], &mut sink).unwrap();
    enc.finish(&mut sink).unwrap();
    assert!(enc.is_finished());
    assert_eq!(enc.wire_written() as usize, sink.as_slice().len());

    let wire = sink.as_slice();
    let expected = drive_multipart(boundary, wire, MultipartConfig::new(), usize::MAX).unwrap();
    assert_eq!(expected.len(), 3);
    assert_eq!(expected[0].1, b"value-one");
    assert_eq!(expected[1].1, b"line1\r\n--not-a-boundary\r\n----marbhttpBoundary7MA4YWxkTrZu0gW-extra\r\nline2");
    assert_eq!(expected[2].1, b"");

    let cd0 = parse_content_disposition(&expected[0].0[0].1).unwrap();
    assert_eq!(cd0, ContentDisposition { disposition_type: b"form-data", name: Some(b"field1"), filename: None, filename_ext: None });
    let cd1 = parse_content_disposition(&expected[1].0[0].1).unwrap();
    assert_eq!(cd1, ContentDisposition { disposition_type: b"form-data", name: Some(b"file1"), filename: Some(b"hello.txt"), filename_ext: None });

    for split in [1, 2, 3, 5, 7, 13, 31, 64, 128] {
        assert_eq!(drive_multipart(boundary, wire, MultipartConfig::new(), split).unwrap(), expected, "mismatch at split={split}");
    }
}

#[test]
fn byteranges_roundtrip_and_exact_wire_len() {
    let boundary = b"3d6b6a416f9b5";
    let entity = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let ranges = [(0u64, 9u64), (15u64, 20u64), (35u64, 35u64)];
    let expected_len = byteranges_wire_len(boundary, b"application/octet-stream", entity.len() as u64, &ranges).unwrap();

    let mut enc = MultipartEncoder::new(boundary).unwrap();
    let mut out = [0u8; 1024];
    let mut sink = SliceSink::new(&mut out);
    for &(s, e) in &ranges {
        enc.start_byterange_part(b"application/octet-stream", s, e, entity.len() as u64, &mut sink).unwrap();
        enc.write_body(&entity[s as usize..=e as usize], &mut sink).unwrap();
    }
    enc.finish(&mut sink).unwrap();
    assert_eq!(sink.as_slice().len() as u64, expected_len);
    assert_eq!(enc.wire_written(), expected_len);

    for split in [1, 4, 19, usize::MAX] {
        let parts = drive_multipart(boundary, sink.as_slice(), MultipartConfig::new(), split).unwrap();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].1, b"0123456789");
        assert_eq!(parts[1].1, b"FGHIJK");
        assert_eq!(parts[2].1, b"Z");
        assert_eq!(parts[0].0[1], (b"Content-Range".to_vec(), b"bytes 0-9/36".to_vec()));
    }

    // Empty ranges wire length matches encoder with 0 parts.
    let empty_len = byteranges_wire_len(boundary, b"text/plain", 10, &[]).unwrap();
    enc.reset();
    let mut out2 = [0u8; 64];
    let mut sink2 = SliceSink::new(&mut out2);
    enc.finish(&mut sink2).unwrap();
    assert_eq!(sink2.as_slice().len() as u64, empty_len);

    // Invalid ranges rejected.
    assert_eq!(byteranges_wire_len(boundary, b"text/plain", 10, &[(5, 4)]), None);
    assert_eq!(byteranges_wire_len(boundary, b"text/plain", 10, &[(0, 10)]), None);
    assert_eq!(byteranges_wire_len(b"", b"text/plain", 10, &[(0, 1)]), None);
    assert_eq!(byteranges_wire_len(boundary, b"text/plain\r\n", 10, &[(0, 1)]), None);
}

#[test]
fn preamble_epilogue_eof_bare_lf_and_zero_parts() {
    let b = b"bnd";
    // Preamble + leading CRLF + transport padding + epilogue + no trailing CRLF variants.
    let wire = b"ignored preamble\r\n--bnd  \t\r\nX-A: 1\r\n\r\nhi\r\n--bnd--\r\ntrailing epilogue";
    for split in [1, 3, usize::MAX] {
        let parts = drive_multipart(b, wire, MultipartConfig::new(), split).unwrap();
        assert_eq!(parts, vec![(vec![(b"X-A".to_vec(), b"1".to_vec())], b"hi".to_vec())]);
    }
    // Leading CRLF with empty preamble.
    let lead_crlf = b"\r\n--bnd\r\n\r\nok\r\n--bnd--";
    for split in [1, usize::MAX] {
        let parts = drive_multipart(b, lead_crlf, MultipartConfig::new(), split).unwrap();
        assert_eq!(parts, vec![(vec![], b"ok".to_vec())]);
    }
    // Zero parts.
    assert_eq!(drive_multipart(b, b"--bnd--\r\n", MultipartConfig::new(), 1).unwrap(), vec![]);
    assert_eq!(drive_multipart(b, b"--bnd--", MultipartConfig::new(), 1).unwrap(), vec![]);
    // Bare LF rejected under strict_crlf=true, accepted under strict_crlf=false.
    let lf_wire = b"--bnd\nX-A: 1\n\nhi\n--bnd--\n";
    assert_eq!(drive_multipart(b, lf_wire, MultipartConfig::new(), 1), Err(MultipartError::MalformedDelimiter));
    for split in [1, 4, usize::MAX] {
        let parts = drive_multipart(b, lf_wire, MultipartConfig::new().with_strict_crlf(false), split).unwrap();
        assert_eq!(parts, vec![(vec![(b"X-A".to_vec(), b"1".to_vec())], b"hi".to_vec())]);
    }
}

#[test]
fn dos_caps_and_error_latching() {
    let b = b"b";
    assert_eq!(drive_multipart(b, b"--b\r\n\r\na\r\n--b\r\n\r\nb\r\n--b--\r\n", MultipartConfig::new().with_max_parts(1), 1), Err(MultipartError::TooManyParts));
    assert_eq!(drive_multipart(b, b"--b\r\nA: 1\r\nB: 2\r\n\r\nx\r\n--b--\r\n", MultipartConfig::new().with_max_part_headers(1), 1), Err(MultipartError::TooManyHeaders));
    assert_eq!(drive_multipart(b, b"--b\r\nX-Long: 1234567890\r\n\r\nx\r\n--b--\r\n", MultipartConfig::new().with_max_part_header_line(10), 1), Err(MultipartError::HeaderLineTooLong));
    assert_eq!(drive_multipart(b, b"--b\r\nA: 12345\r\nB: 67890\r\n\r\nx\r\n--b--\r\n", MultipartConfig::new().with_max_header_bytes_per_part(15), 1), Err(MultipartError::HeaderBytesTooLarge));
    assert_eq!(drive_multipart(b, b"--b\r\nA: 12345\r\n\r\nx\r\n--b\r\nB: 67890\r\n\r\ny\r\n--b--\r\n", MultipartConfig::new().with_max_total_header_bytes(15), 1), Err(MultipartError::HeaderBytesTooLarge));
    assert_eq!(drive_multipart(b, b"--b\r\n\r\n123456\r\n--b--\r\n", MultipartConfig::new().with_max_part_body(5), 1), Err(MultipartError::PartBodyTooLarge));
    assert_eq!(drive_multipart(b, b"--b\r\n\r\n1234\r\n--b\r\n\r\n5678\r\n--b--\r\n", MultipartConfig::new().with_max_part_body(4).with_max_total_body(6), 1), Err(MultipartError::TotalBodyTooLarge));
    assert_eq!(drive_multipart(b, b"0123456789\r\n--b\r\n\r\nx\r\n--b--\r\n", MultipartConfig::new().with_max_preamble_bytes(5), 1), Err(MultipartError::PreambleTooLarge));
    assert_eq!(drive_multipart(b, b"--b\r\n\r\nx\r\n--b--\r\n0123456789", MultipartConfig::new().with_max_epilogue_bytes(5), 1), Err(MultipartError::EpilogueTooLarge));
    assert_eq!(drive_multipart(b, b"--b\r\n\r\nunterminated", MultipartConfig::new(), 1), Err(MultipartError::PrematureEof));

    // Error latching + reset.
    let mut dec = MultipartDecoder::new(b, MultipartConfig::new().with_max_part_body(2)).unwrap();
    assert_eq!(dec.step(b"--b\r\n\r\n12345\r\n--b--\r\n"), Ok(MultipartStep::PartStart { consumed: 5 }));
    assert_eq!(dec.step(b"\r\n12345\r\n--b--\r\n"), Ok(MultipartStep::HeadersEnd { consumed: 2 }));
    assert_eq!(dec.step(b"12345\r\n--b--\r\n"), Err(MultipartError::PartBodyTooLarge));
    assert_eq!(dec.step(b"--b--\r\n"), Err(MultipartError::PartBodyTooLarge));
    assert_eq!(dec.finish_eof(), Err(MultipartError::PartBodyTooLarge));
    dec.reset();
    assert_eq!(dec.step(b"--b--\r\n"), Ok(MultipartStep::Done { consumed: 7 }));
}

#[test]
fn content_disposition_and_encoder_injection_guards() {
    let cd = parse_content_disposition(br#"form-data; name="avatar"; filename="a\"b.png"; filename*=UTF-8''%E2%9C%93.png"#).unwrap();
    assert_eq!(cd.disposition_type, b"form-data");
    assert_eq!(cd.name, Some(b"avatar".as_slice()));
    assert_eq!(cd.filename, Some(br#"a\"b.png"#.as_slice()));
    assert_eq!(cd.filename_ext, Some(b"UTF-8''%E2%9C%93.png".as_slice()));

    for bad in
        [b"".as_slice(), b"form-data; ", b"form-data; name=\"a\"; name=\"b\"", b"form-data; name=\"unclosed", b"form-data; name=\"a\" garbage", b"form-data; name=\"a\r\nX-Inject: 1\"", b"form-data; filename*=badformat"]
    {
        assert_eq!(parse_content_disposition(bad), Err(MultipartError::InvalidContentDisposition), "expected err for {bad:?}");
    }

    let mut enc = MultipartEncoder::new(b"bnd").unwrap();
    let mut buf = [0u8; 64];
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!(enc.start_form_part(b"bad\r\nname", None, None, [], &mut sink), Err(MultipartError::InvalidField));
    assert_eq!(enc.start_form_part(b"ok", Some(b"bad\"quote"), None, [], &mut sink), Err(MultipartError::InvalidField));
    assert_eq!(enc.start_form_part(b"ok", None, Some(b"text/plain\x00"), [], &mut sink), Err(MultipartError::InvalidField));
    assert_eq!(enc.start_part([(b"Bad Name".as_slice(), b"v".as_slice())], &mut sink), Err(MultipartError::InvalidField));
    assert_eq!(sink.as_slice().len(), 0); // transactional rollback
}

#[test]
fn adversarial_repeated_prefix_bmh_linear() {
    let boundary = [b'a'; 64];
    let mut wire = Vec::with_capacity(70_000);
    wire.extend_from_slice(b"--");
    wire.extend_from_slice(&boundary);
    wire.extend_from_slice(b"\r\n\r\n");
    wire.extend(core::iter::repeat_n(b'a', 65_536));
    wire.extend_from_slice(b"\r\n--");
    wire.extend_from_slice(&boundary);
    wire.extend_from_slice(b"--\r\n");
    let parts = drive_multipart(&boundary, &wire, MultipartConfig::new(), usize::MAX).unwrap();
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0].1.len(), 65_536);
}

#[test]
fn response_framing_conversion_parity() {
    let pairs = [
        (ResponseFraming::NoBody, Framing::NoBody),
        (ResponseFraming::ContentLength(0), Framing::ContentLength(0)),
        (ResponseFraming::ContentLength(42), Framing::ContentLength(42)),
        (ResponseFraming::Chunked, Framing::Chunked),
        (ResponseFraming::CloseDelimited, Framing::CloseDelimited),
    ];
    for (rf, f) in pairs {
        assert_eq!(Framing::from(rf), f);
        assert_eq!(ResponseFraming::from(f), rf);
    }
}
