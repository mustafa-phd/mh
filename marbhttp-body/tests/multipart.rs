use marbhttp_body::multipart::{
    byteranges_wire_len, parse_content_disposition, validate_boundary, ContentDisposition, MultipartConfig as MC, MultipartDecoder, MultipartEncoder, MultipartError as ME, MultipartStep as MS, MAX_BOUNDARY_LEN,
};
use marbhttp_body::{Framing as F, SliceSink};
use marbhttp_header_secure::{compact_items, ResponseFraming as RF};

type DecodedPart = (Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>);

compact_items! {
    fn drive_multipart(boundary: &[u8], wire: &[u8], cfg: MC, chunk_size: usize) -> Result<Vec<DecodedPart>, ME> {
        let mut dec = MultipartDecoder::new(boundary, cfg)?;
        let (mut cur, mut avail, mut parts, mut cur_hdrs, mut cur_body, mut in_part) = (0usize, chunk_size.min(wire.len()), Vec::<DecodedPart>::new(), Vec::new(), Vec::new(), false);
        loop {
            match dec.step(&wire[cur..avail])? {
                MS::PartStart { consumed } => { assert!(!in_part); in_part = true; cur += consumed; }
                MS::Header { name, value, consumed } => { assert!(in_part); cur_hdrs.push((name.to_vec(), value.to_vec())); cur += consumed; }
                MS::HeadersEnd { consumed } => { assert!(in_part); cur += consumed; }
                MS::Body { data, consumed } => { assert!(in_part); cur_body.extend_from_slice(data); cur += consumed; }
                MS::PartEnd { consumed } => { assert!(in_part); parts.push((core::mem::take(&mut cur_hdrs), core::mem::take(&mut cur_body))); in_part = false; cur += consumed; }
                MS::Done { consumed } => {
                    cur += consumed; avail = avail.max(cur);
                    if avail >= wire.len() && cur >= wire.len() { dec.finish_eof()?; assert!(dec.is_done()); return Ok(parts); }
                    avail = avail.saturating_add(chunk_size).min(wire.len());
                }
                MS::Incomplete { consumed } => {
                    cur += consumed; avail = avail.max(cur);
                    if consumed == 0 {
                        if avail >= wire.len() { dec.finish_eof()?; assert!(dec.is_done()); return Ok(parts); }
                        avail = avail.saturating_add(chunk_size).min(wire.len());
                    }
                }
            }
            avail = avail.max(cur);
        }
    }

    #[test] fn boundary_validation_rfc2046_edges() {
        for (b, m, exp) in [
            (b"".as_slice(), 70, Err(ME::InvalidBoundary)), (&[b'a'; 71][..], 70, Err(ME::InvalidBoundary)), (&[b'a'; 70][..], 70, Ok(())),
            (b"abc ", 70, Err(ME::InvalidBoundary)), (b"a b", 70, Ok(())), (b"----WebKitFormBoundary'()+_,-./:=?", 70, Ok(())),
            (b"bad\r\n", 70, Err(ME::InvalidBoundary)), (b"bad;semi", 70, Err(ME::InvalidBoundary)), (b"too_long", 5, Err(ME::InvalidBoundary)),
        ] { assert_eq!(validate_boundary(b, m), exp); }
        assert_eq!(MAX_BOUNDARY_LEN, 70);
    }

    #[test] fn form_data_roundtrip_and_arbitrary_splits() {
        let (boundary, mut out) = (b"----marbhttpBoundary7MA4YWxkTrZu0gW", [0u8; 1024]);
        let (mut enc, mut sink) = (MultipartEncoder::new(boundary).unwrap(), SliceSink::new(&mut out));
        enc.start_form_part(b"field1", None, None, [], &mut sink).unwrap(); enc.write_body(b"value-one", &mut sink).unwrap();
        enc.start_form_part(b"file1", Some(b"hello.txt"), Some(b"text/plain"), [(b"X-Custom".as_slice(), b"yes".as_slice())], &mut sink).unwrap();
        enc.write_body(b"line1\r\n--not-a-boundary\r\n----marbhttpBoundary7MA4YWxkTrZu0gW-extra\r\nline2", &mut sink).unwrap();
        enc.start_form_part(b"empty", None, None, [], &mut sink).unwrap(); enc.finish(&mut sink).unwrap();
        assert!(enc.is_finished() && enc.wire_written() as usize == sink.as_slice().len());
        let wire = sink.as_slice();
        let expected = drive_multipart(boundary, wire, MC::new(), usize::MAX).unwrap();
        assert_eq!((expected.len(), expected[0].1.as_slice(), expected[1].1.as_slice(), expected[2].1.as_slice()), (3, b"value-one".as_slice(), b"line1\r\n--not-a-boundary\r\n----marbhttpBoundary7MA4YWxkTrZu0gW-extra\r\nline2".as_slice(), b"".as_slice()));
        assert_eq!(parse_content_disposition(&expected[0].0[0].1).unwrap(), ContentDisposition { disposition_type: b"form-data", name: Some(b"field1"), filename: None, filename_ext: None });
        assert_eq!(parse_content_disposition(&expected[1].0[0].1).unwrap(), ContentDisposition { disposition_type: b"form-data", name: Some(b"file1"), filename: Some(b"hello.txt"), filename_ext: None });
        for split in [1, 2, 3, 5, 7, 13, 31, 64, 128] { assert_eq!(drive_multipart(boundary, wire, MC::new(), split).unwrap(), expected, "mismatch at split={split}"); }
    }

    #[test] fn byteranges_roundtrip_and_exact_wire_len() {
        let (boundary, entity, ranges) = (b"3d6b6a416f9b5", b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ", [(0u64, 9u64), (15u64, 20u64), (35u64, 35u64)]);
        let expected_len = byteranges_wire_len(boundary, b"application/octet-stream", entity.len() as u64, &ranges).unwrap();
        let (mut enc, mut out, mut out2) = (MultipartEncoder::new(boundary).unwrap(), [0u8; 1024], [0u8; 64]);
        let mut sink = SliceSink::new(&mut out);
        for &(s, e) in &ranges { enc.start_byterange_part(b"application/octet-stream", s, e, entity.len() as u64, &mut sink).unwrap(); enc.write_body(&entity[s as usize..=e as usize], &mut sink).unwrap(); }
        enc.finish(&mut sink).unwrap();
        assert_eq!((sink.as_slice().len() as u64, enc.wire_written()), (expected_len, expected_len));
        for split in [1, 4, 19, usize::MAX] {
            let parts = drive_multipart(boundary, sink.as_slice(), MC::new(), split).unwrap();
            assert_eq!((parts.len(), parts[0].1.as_slice(), parts[1].1.as_slice(), parts[2].1.as_slice(), parts[0].0[1].clone()), (3, b"0123456789".as_slice(), b"FGHIJK".as_slice(), b"Z".as_slice(), (b"Content-Range".to_vec(), b"bytes 0-9/36".to_vec())));
        }
        let empty_len = byteranges_wire_len(boundary, b"text/plain", 10, &[]).unwrap();
        enc.reset();
        let mut sink2 = SliceSink::new(&mut out2); enc.finish(&mut sink2).unwrap();
        assert_eq!(sink2.as_slice().len() as u64, empty_len);
        for (b, ct, r) in [(boundary.as_slice(), b"text/plain".as_slice(), [(5, 4)].as_slice()), (boundary, b"text/plain", &[(0, 10)]), (b"", b"text/plain", &[(0, 1)]), (boundary, b"text/plain\r\n", &[(0, 1)])] {
            assert_eq!(byteranges_wire_len(b, ct, 10, r), None);
        }
    }

    #[test] fn preamble_epilogue_eof_bare_lf_and_zero_parts() {
        let (b, wire, lead_crlf, lf_wire) = (b"bnd", b"ignored preamble\r\n--bnd  \t\r\nX-A: 1\r\n\r\nhi\r\n--bnd--\r\ntrailing epilogue", b"\r\n--bnd\r\n\r\nok\r\n--bnd--", b"--bnd\nX-A: 1\n\nhi\n--bnd--\n");
        let exp_hi = vec![(vec![(b"X-A".to_vec(), b"1".to_vec())], b"hi".to_vec())];
        for split in [1, 3, usize::MAX] { assert_eq!(drive_multipart(b, wire, MC::new(), split).unwrap(), exp_hi); }
        for split in [1, usize::MAX] { assert_eq!(drive_multipart(b, lead_crlf, MC::new(), split).unwrap(), vec![(vec![], b"ok".to_vec())]); }
        assert_eq!((drive_multipart(b, b"--bnd--\r\n", MC::new(), 1).unwrap(), drive_multipart(b, b"--bnd--", MC::new(), 1).unwrap()), (vec![], vec![]));
        assert_eq!(drive_multipart(b, lf_wire, MC::new(), 1), Err(ME::MalformedDelimiter));
        for split in [1, 4, usize::MAX] { assert_eq!(drive_multipart(b, lf_wire, MC::new().with_strict_crlf(false), split).unwrap(), exp_hi); }
    }

    #[test] fn dos_caps_and_error_latching() {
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
        ] { assert_eq!(drive_multipart(b, w, cfg, 1), Err(err)); }
        let mut dec = MultipartDecoder::new(b, MC::new().with_max_part_body(2)).unwrap();
        assert_eq!(dec.step(b"--b\r\n\r\n12345\r\n--b--\r\n"), Ok(MS::PartStart { consumed: 5 }));
        assert_eq!(dec.step(b"\r\n12345\r\n--b--\r\n"), Ok(MS::HeadersEnd { consumed: 2 }));
        assert_eq!((dec.step(b"12345\r\n--b--\r\n"), dec.step(b"--b--\r\n"), dec.finish_eof()), (Err(ME::PartBodyTooLarge), Err(ME::PartBodyTooLarge), Err(ME::PartBodyTooLarge)));
        dec.reset();
        assert_eq!(dec.step(b"--b--\r\n"), Ok(MS::Done { consumed: 7 }));
    }

    #[test] fn content_disposition_and_encoder_injection_guards() {
        let cd = parse_content_disposition(br#"form-data; name="avatar"; filename="a\"b.png"; filename*=UTF-8''%E2%9C%93.png"#).unwrap();
        assert_eq!(cd, ContentDisposition { disposition_type: b"form-data", name: Some(b"avatar"), filename: Some(br#"a\"b.png"#), filename_ext: Some(b"UTF-8''%E2%9C%93.png") });
        for bad in [b"".as_slice(), b"form-data; ", b"form-data; name=\"a\"; name=\"b\"", b"form-data; name=\"unclosed", b"form-data; name=\"a\" garbage", b"form-data; name=\"a\r\nX-Inject: 1\"", b"form-data; filename*=badformat"] {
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

    #[test] fn adversarial_repeated_prefix_bmh_linear() {
        let (boundary, mut wire) = ([b'a'; 64], Vec::with_capacity(70_000));
        wire.extend_from_slice(b"--"); wire.extend_from_slice(&boundary); wire.extend_from_slice(b"\r\n\r\n");
        wire.extend(core::iter::repeat_n(b'a', 65_536));
        wire.extend_from_slice(b"\r\n--"); wire.extend_from_slice(&boundary); wire.extend_from_slice(b"--\r\n");
        let parts = drive_multipart(&boundary, &wire, MC::new(), usize::MAX).unwrap();
        assert_eq!((parts.len(), parts[0].1.len()), (1, 65_536));
    }

    #[test] fn response_framing_conversion_parity() {
        for (rf, f) in [(RF::NoBody, F::NoBody), (RF::ContentLength(0), F::ContentLength(0)), (RF::ContentLength(42), F::ContentLength(42)), (RF::Chunked, F::Chunked), (RF::CloseDelimited, F::CloseDelimited)] {
            assert_eq!((F::from(rf), RF::from(f)), (f, rf));
        }
    }
}
