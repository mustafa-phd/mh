mod mp_common;
type Hdr = (Vec<u8>, Vec<u8>);
fn drive_multipart(boundary: &[u8], wire: &[u8], cfg: MC, chunk_size: usize) -> Result<Vec<mp_common::Part<Hdr>>, ME> {
    mp_common::drive_multipart(boundary, wire, cfg, chunk_size, |n, v, _| (n.to_vec(), v.to_vec()))
}
use marbhttp_body::multipart::{
    byteranges_wire_len, parse_content_disposition, validate_boundary, ContentDisposition, MultipartConfig as MC, MultipartDecoder, MultipartEncoder, MultipartError as ME, MultipartStep as MS, MAX_BOUNDARY_LEN,
};
use marbhttp_body::{Framing as F, SliceSink};
use marbhttp_header_secure::{compact_items, ResponseFraming as RF};

compact_items! {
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
        let to_f: fn(RF) -> F = From::from;
        let to_rf: fn(F) -> RF = From::from;
        for (rf, f) in [(RF::NoBody, F::NoBody), (RF::ContentLength(0), F::ContentLength(0)), (RF::ContentLength(42), F::ContentLength(42)), (RF::Chunked, F::Chunked), (RF::CloseDelimited, F::CloseDelimited)] {
            assert_eq!((to_f(rf), to_rf(f)), (f, rf));
        }
    }
}

mod multipart_guards {
    use super::mp_common;
    use marbhttp_body::multipart::{parse_content_disposition, ContentDisposition, MultipartConfig, MultipartEncoder, MultipartError};
    use marbhttp_body::{ByteSink, SinkOverflow, SliceSink};
    use marbhttp_header_secure::compact_items;

    compact_items! {
        type HdrUs = (Vec<u8>, Vec<u8>, bool);
        fn drive_chunks(boundary: &[u8], wire: &[u8], cfg: MultipartConfig, chunk_size: usize) -> Result<Vec<mp_common::Part<HdrUs>>, MultipartError> { mp_common::drive_multipart(boundary, wire, cfg, chunk_size, |n, v, u| (n.to_vec(), v.to_vec(), u)) }
        struct CountingSink<'a> { inner: SliceSink<'a>, writes: usize }
        impl<'a> ByteSink for CountingSink<'a> {
            fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> { self.writes += 1; self.inner.try_push(byte) }
            fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> { self.writes += 1; self.inner.try_extend_from_slice(bytes) }
            fn len(&self) -> usize { self.inner.len() }
            fn truncate(&mut self, len: usize) { self.inner.truncate(len) }
        }

        #[test] fn fragmented_one_byte_header_upload_linear_and_exact() {
            let (boundary, long_val) = (b"guard-bnd-linear", vec![b'v'; 7_500]);
            let wire = [b"--guard-bnd-linear\r\nX-Long-Header: ".as_slice(), &long_val, b"\r\nX_With_Underscore: ok\r\n\r\nhello payload\r\n--guard-bnd-linear--\r\n"].concat();
            let parts = drive_chunks(boundary, &wire, MultipartConfig::new().with_max_part_header_line(8_000).with_max_header_bytes_per_part(16_384), 1).unwrap();
            assert_eq!((parts.len(), parts[0].0.len(), parts[0].1.as_slice()), (1, 2, b"hello payload".as_slice()));
            assert_eq!((&parts[0].0[0], &parts[0].0[1]), (&(b"X-Long-Header".to_vec(), long_val, false), &(b"X_With_Underscore".to_vec(), b"ok".to_vec(), true)));
            let exact = drive_chunks(b"b", b"--b\r\nX-A: 12345\r\n\r\nok\r\n--b--\r\n", MultipartConfig::new().with_max_part_header_line(10), 1).unwrap();
            assert_eq!(exact[0].0[0], (b"X-A".to_vec(), b"12345".to_vec(), false));
            assert_eq!(drive_chunks(b"b", b"--b\r\nX-A: 123456\r\n\r\nok\r\n--b--\r\n", MultipartConfig::new().with_max_part_header_line(10), 1), Err(MultipartError::HeaderLineTooLong));
        }

        #[test] fn part_header_value_control_bytes_rejected_and_htab_allowed() {
            for ctl in [0x00u8, 0x01, 0x0B, 0x0C, 0x1F, 0x7F] {
                let wire = [b"--b\r\nX-Test: a".as_slice(), &[ctl], b"b\r\n\r\nok\r\n--b--\r\n"].concat();
                for chunk in [1usize, usize::MAX] { assert_eq!(drive_chunks(b"b", &wire, MultipartConfig::new(), chunk), Err(MultipartError::MalformedHeader), "ctl=0x{ctl:02x} chunk={chunk}"); }
            }
            for chunk in [1usize, usize::MAX] {
                assert_eq!(drive_chunks(b"b", b"--b\r\nX-Test: a\rb\r\n\r\nok\r\n--b--\r\n", MultipartConfig::new(), chunk), Err(MultipartError::MalformedHeader));
                let parts = drive_chunks(b"b", b"--b\r\nX-Tab: \t hello\tworld \t\r\n\r\nbody\r\n--b--\r\n", MultipartConfig::new(), chunk).unwrap();
                assert_eq!((&parts[0].0[0], parts[0].1.as_slice()), (&(b"X-Tab".to_vec(), b"hello\tworld".to_vec(), false), b"body".as_slice()));
            }
        }

        #[test] fn content_disposition_filename_ext_rfc5987_validation() {
            assert_eq!(parse_content_disposition(b"form-data; name=\"f\"; filename*=UTF-8''hello%20world.txt").unwrap(), ContentDisposition { disposition_type: b"form-data", name: Some(b"f"), filename: None, filename_ext: Some(b"UTF-8''hello%20world.txt") });
            assert_eq!(parse_content_disposition(b"attachment; filename*=utf-8'en-US'report%2D2026%2Epdf").unwrap().filename_ext, Some(b"utf-8'en-US'report%2D2026%2Epdf".as_slice()));
            for bad in [
                b"form-data; filename*=\"UTF-8''hello%20world.txt\"".as_slice(), b"form-data; filename*=\"garbage\"", b"form-data; filename*=UTF-8''bad%2G.txt",
                b"form-data; filename*=UTF-8''truncated%2", b"form-data; filename*=UTF-8''dangling%", b"form-data; filename*=''missing-charset.txt",
                b"form-data; filename*=UTF-8'only-one-quote.txt", b"form-data; filename*=UTF-8'-badlang'a.txt", b"form-data; filename*=UTF-8'badlang-'a.txt",
                b"form-data; filename*=UTF-8''unencoded space.txt", b"form-data; filename*=UTF-8''extra'quote.txt", b"form-data; filename*=BAD/CHARSET''a.txt",
            ] { assert_eq!(parse_content_disposition(bad), Err(MultipartError::InvalidContentDisposition), "expected err for {bad:?}"); }
        }

        #[test] fn multipart_encoder_batched_writes_and_decoder_roundtrip() {
            let (boundary, mut buf, big_val) = (b"batch-bnd-42", [0u8; 2048], vec![b'x'; 700]);
            let (mut enc, mut sink) = (MultipartEncoder::new(boundary).unwrap(), CountingSink { inner: SliceSink::new(&mut buf), writes: 0 });
            enc.start_form_part(b"field", Some(b"note.txt"), Some(b"text/plain"), [(b"X-Extra".as_slice(), b"val".as_slice())], &mut sink).unwrap(); assert_eq!(sink.writes, 1);
            enc.write_body(b"hello batched multipart", &mut sink).unwrap(); assert_eq!(sink.writes, 2);
            enc.start_part([(b"X-Big".as_slice(), big_val.as_slice())], &mut sink).unwrap(); enc.write_body(b"second part", &mut sink).unwrap();
            let wbf = sink.writes; enc.finish(&mut sink).unwrap();
            assert_eq!((sink.writes, enc.wire_written() as usize), (wbf + 1, sink.inner.len()));
            for chunk in [1usize, 7, 64, usize::MAX] {
                let parts = drive_chunks(boundary, sink.inner.as_slice(), MultipartConfig::new(), chunk).unwrap();
                assert_eq!((parts.len(), parts[0].1.as_slice(), &parts[1].0, parts[1].1.as_slice()), (2, b"hello batched multipart".as_slice(), &vec![(b"X-Big".to_vec(), big_val.clone(), false)], b"second part".as_slice()));
            }
            let (mut enc2, mut small) = (MultipartEncoder::new(boundary).unwrap(), [0u8; 1024]); let mut ss = SliceSink::new(&mut small);
            assert_eq!(enc2.start_part([(b"X-Big".as_slice(), big_val.as_slice()), (b"Bad Name".as_slice(), b"1".as_slice())], &mut ss), Err(MultipartError::InvalidField));
            assert_eq!(ss.as_slice().len(), 0);
        }
    }
}

mod p0_p1_guards {
    use super::mp_common;
    use marbhttp_body::multipart::{MultipartConfig, MultipartDecoder, MultipartEncoder, MultipartError, MultipartStep};
    use marbhttp_body::{BodyConfig, BodyDecoder, BodyError, ChunkedDecoder, DrainStep, Framing, SliceSink, Step};
    use marbhttp_header_secure::compact_items;

    compact_items! {
        type Hdr = (Vec<u8>, Vec<u8>);
        fn decode_multipart_split(wire: &[u8], bnd: &[u8], cfg: MultipartConfig, step_size: usize) -> Result<Vec<mp_common::Part<Hdr>>, MultipartError> { mp_common::drive_multipart(bnd, wire, cfg, step_size, |n, v, _| (n.to_vec(), v.to_vec())) }

        #[test] fn body_decoder_interleaved_step_trailers_drain_max_body_no_bypass_or_underflow() {
            let (chunk, mut dec) = (b"10\r\n0123456789abcdef\r\n", BodyDecoder::new(Framing::Chunked, BodyConfig::new().with_max_body(48)).unwrap());
            let wire = [chunk.repeat(4), b"0\r\n\r\n".to_vec()].concat();
            let Step::Data { data: d1, consumed: c1 } = dec.step(&wire).unwrap() else { panic!("expected Data") }; assert_eq!((d1.len(), dec.total_decoded()), (16, 16));
            let Step::Data { data: d2, consumed: c2 } = dec.step_with_trailers(&wire[c1..], |_| {}).unwrap() else { panic!("expected Data") }; assert_eq!((d2.len(), dec.total_decoded()), (16, 32));
            let Step::Data { data: d3, consumed: c3 } = dec.step(&wire[c1 + c2..]).unwrap() else { panic!("expected Data") }; assert_eq!((d3.len(), dec.total_decoded()), (16, 48));
            assert_eq!((dec.step(&wire[c1 + c2 + c3..]), dec.is_errored(), dec.total_decoded()), (Err(BodyError::BodyTooLarge), true, 48));
            assert_eq!((dec.step(&wire[c1 + c2 + c3..]), dec.finish_eof()), (Err(BodyError::BodyTooLarge), Err(BodyError::BodyTooLarge)));
            dec.reset(Framing::Chunked).unwrap(); assert!(!dec.is_errored() && dec.total_decoded() == 0);
            assert_eq!((dec.drain(&wire, chunk.len()).unwrap(), dec.total_decoded()), (DrainStep::LimitExceeded { consumed: chunk.len() }, 16));
            let Step::Data { consumed: a, .. } = dec.step(&wire[chunk.len()..]).unwrap() else { panic!() };
            let Step::Data { consumed: b, .. } = dec.step(&wire[chunk.len() + a..]).unwrap() else { panic!() };
            assert_eq!((dec.total_decoded(), dec.step(&wire[chunk.len() + a + b..])), (48, Err(BodyError::BodyTooLarge)));
        }

        #[test] fn multipart_rfc2046_nested_prefix_and_binary_delimiters() {
            let (bnd, body_all_splits) = (b"bnd", b"before\r\n--bnd_inner\r\n--bnd-nested\r\n--bnd foo\r\n--bnd\rX\r\n--bnd123\r\nafter");
            let wire = [b"preamble\r\n--bnd_prefix\r\n--bnd\r\nContent-Type: application/octet-stream\r\n\r\n".as_slice(), body_all_splits, b"\r\n--bnd \t \r\n\r\nsecond\r\n--bnd-- \t \r\n"].concat();
            for step_sz in [1, 2, 3, 7, wire.len()] { let parts = decode_multipart_split(&wire, bnd, MultipartConfig::new(), step_sz).unwrap_or_else(|e| panic!("step_sz={step_sz} failed: {e:?}")); assert_eq!((parts.len(), parts[0].1.as_slice(), parts[1].1.as_slice()), (2, body_all_splits.as_slice(), b"second".as_slice()), "step_sz={step_sz}"); }
            let malformed_close_cases: &[&[u8]] = &[
                b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--bnd--\r \n", b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--bnd--\r\x06\n",
                b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--bnd--\r*", b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--bnd--\r\x0b",
                b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--bnd--\rB", b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--bnd--\r'\n",
                b"--bnd\r\n\r\nhi\r\n--bnd--\rX", b"--bnd\r\n\r\nhi\r\n--bnd--X", b"--bnd\r\n\r\nhi\r\n--bnd---", b"--bnd\r\n\r\nhi\r\n--bnd--nested\r\n",
                b"--bnd\r\n\r\nhi\r\n--bnd--nested\r\n--bnd--\r\n", b"--bnd\r\n\r\nhi\r\n--bnd-- \t \rX", b"--bnd\r\n\r\nhi\r\n--bnd-- \t X",
                b"pre\r\n--bnd--\rX", b"pre\r\n--bnd--notclose\r\n--bnd\r\n\r\nhi\r\n--bnd--\r\n", b"--bnd--\rX", b"--bnd-- \t \rX",
            ];
            for &bad in malformed_close_cases { for strict in [true, false] { let cfg = MultipartConfig::new().with_strict_crlf(strict); let full = decode_multipart_split(bad, bnd, cfg, bad.len()); assert_eq!(full, Err(MultipartError::MalformedDelimiter), "strict={strict} bad={bad:?}"); for step_sz in [1, 2, 3, 5, 7] { assert_eq!(decode_multipart_split(bad, bnd, cfg, step_sz), full, "strict={strict} step_sz={step_sz} bad={bad:?}"); } } }
            let overlong_pad = [b"--bnd\r\n\r\nhi\r\n--bnd--".as_slice(), &[b' '; 65], b"\r\n"].concat();
            for step_sz in [1, 2, 7, 32, overlong_pad.len()] { assert_eq!(decode_multipart_split(&overlong_pad, bnd, MultipartConfig::new(), step_sz), Err(MultipartError::MalformedDelimiter), "step_sz={step_sz}"); }
        }

        #[test] fn multipart_finish_eof_dangling_cr_strict_vs_lenient() {
            let wire = b"--bnd\r\n\r\nhi\r\n--bnd--\r";
            for step_sz in [1, 3, wire.len()] { assert_eq!(decode_multipart_split(wire, b"bnd", MultipartConfig::new().with_strict_crlf(true), step_sz), Err(MultipartError::MalformedDelimiter)); let parts = decode_multipart_split(wire, b"bnd", MultipartConfig::new().with_strict_crlf(false), step_sz).unwrap(); assert_eq!((parts.len(), parts[0].1.as_slice()), (1, b"hi".as_slice())); }
            let parts = decode_multipart_split(b"--bnd\r\n\r\nhi\r\n--bnd--\r\n", b"bnd", MultipartConfig::new().with_strict_crlf(true), 1).unwrap();
            assert_eq!((parts.len(), parts[0].1.as_slice()), (1, b"hi".as_slice()));
        }

        #[test] fn multipart_encoder_rejects_duplicate_cd_and_ct_atomically() {
            let (mut enc, mut buf) = (MultipartEncoder::new(b"bnd").unwrap(), [0u8; 512]); let mut out = SliceSink::new(&mut buf);
            for (ct, hdrs) in [(None, &[(b"content-disposition".as_slice(), b"form-data; name=\"evil\"".as_slice())][..]), (Some(b"text/plain".as_slice()), &[(b"Content-Type".as_slice(), b"text/html".as_slice())][..]), (None, &[(b"Content-Type".as_slice(), b"text/plain".as_slice()), (b"content-type".as_slice(), b"text/html".as_slice())][..])] {
                assert_eq!(enc.start_form_part(b"field", None, ct, hdrs.iter().copied(), &mut out), Err(MultipartError::InvalidField)); assert!(out.as_slice().is_empty() && enc.wire_written() == 0);
            }
            let n = enc.start_form_part(b"field", None, None, [(b"Content-Type".as_slice(), b"text/plain".as_slice())], &mut out).unwrap();
            assert!(n == out.as_slice().len() && out.as_slice().windows(24).any(|w| w == b"Content-Type: text/plain"));
        }

        #[test] fn multipart_counters_not_mutated_on_limit_errors_and_reset_recovers() {
            let wire = b"--bnd\r\n\r\n12345\r\n--bnd\r\n\r\n67890\r\n--bnd--\r\n";
            let (mut dec, mut off) = (MultipartDecoder::new(b"bnd", MultipartConfig::new().with_max_parts(1)).unwrap(), 0);
            let err = loop { match dec.step(&wire[off..]) { Ok(MultipartStep::PartStart { consumed } | MultipartStep::HeadersEnd { consumed } | MultipartStep::Body { consumed, .. } | MultipartStep::PartEnd { consumed }) => off += consumed, Err(e) => break e, other => panic!("unexpected {other:?}") } };
            assert_eq!((err, dec.part_count(), dec.step(&wire[off..]), dec.finish_eof()), (MultipartError::TooManyParts, 1, Err(MultipartError::TooManyParts), Err(MultipartError::TooManyParts)));
            dec.reset(); assert_eq!((dec.part_count(), dec.total_body_bytes()), (0, 0));
            let (mut dec2, mut off2) = (MultipartDecoder::new(b"bnd", MultipartConfig::new().with_max_part_body(3)).unwrap(), 0);
            let err2 = loop { match dec2.step(&wire[off2..]) { Ok(MultipartStep::PartStart { consumed } | MultipartStep::HeadersEnd { consumed }) => off2 += consumed, Err(e) => break e, other => panic!("unexpected {other:?}") } };
            assert_eq!((err2, dec2.total_body_bytes()), (MultipartError::PartBodyTooLarge, 0));
        }

        #[test] fn multipart_adversarial_70b_repetitive_boundary_correctness() {
            let mut bnd = [b'a'; 70]; bnd[69] = b'X';
            let body = [b"\r\n--".as_slice(), &bnd[..69], b"Y"].concat().repeat(2048);
            let wire = [b"--".as_slice(), &bnd, b"\r\n\r\n", &body, b"\r\n--", &bnd, b"--\r\n"].concat();
            let parts = decode_multipart_split(&wire, &bnd, MultipartConfig::new(), wire.len()).unwrap();
            assert_eq!((parts.len(), parts[0].1.as_slice()), (1, body.as_slice()));
        }

        #[test] fn chunked_ext_cache_varying_sizes_and_trailer_line_cap() {
            let wire = b"10;ext=1\r\n0123456789abcdef\r\n10\r\nfedcba9876543210\r\n5\r\nhello\r\n0\r\nX-Ok: yes\r\n\r\n";
            for step_sz in [1, 3, 7, 19, wire.len()] {
                let (mut dec, mut off, mut out, mut end) = (ChunkedDecoder::new(BodyConfig::new()), 0usize, Vec::new(), step_sz.min(wire.len()));
                loop { match dec.step(&wire[off..end]).unwrap() { Step::Data { data, consumed } => { out.extend_from_slice(data); off += consumed; } Step::End { consumed, .. } => { off += consumed; break; } Step::Incomplete { consumed } => { off += consumed; assert!(end < wire.len()); end = (end + step_sz).min(wire.len()); } } end = end.max(off); }
                assert_eq!((off, out.as_slice()), (wire.len(), b"0123456789abcdeffedcba9876543210hello".as_slice()));
            }
            let bad = [b"0\r\nX-Big: ".as_slice(), &[b'a'; 1024], b"\r\n\r\n"].concat();
            assert_eq!(ChunkedDecoder::new(BodyConfig::new().with_max_trailer_line(64)).step(&bad), Err(BodyError::MalformedTrailer));
        }
    }
}

#[path = "common/hash.rs"]
mod hash_util;

mod multipart_cd_and_hash_guards {
    use super::hash_util::assert_hash_eq;
    use marbhttp_body::multipart::{decode_rfc8187_utf8, parse_content_disposition, ContentDisposition, FieldRule, FormPartSpec, MultipartConfig, MultipartError, MultipartFieldRules, MultipartStep};
    #[cfg(feature = "alloc")]
    use marbhttp_body::multipart::{MultipartDecoder, MultipartEncoder};
    #[cfg(feature = "alloc")]
    use marbhttp_body::SliceSink;

    #[test]
    fn content_disposition_strict_ctl_rejection_and_unescape_name() {
        // Reject ALL control bytes (< 0x20 || == 0x7F, including \t, NUL, CR, LF) in name, filename, filename*
        for ctl in [0x00u8, 0x01, 0x09, 0x0A, 0x0D, 0x1F, 0x7F] {
            let name_raw = [b"form-data; name=\"a".as_slice(), &[ctl], b"b\""].concat();
            let name_esc = [b"form-data; name=\"a\\".as_slice(), &[ctl], b"b\""].concat();
            let fn_raw = [b"form-data; name=\"k\"; filename=\"a".as_slice(), &[ctl], b"b\""].concat();
            let fn_esc = [b"form-data; name=\"k\"; filename=\"a\\".as_slice(), &[ctl], b"b\""].concat();
            let ext_hdr = format!("form-data; name=\"k\"; filename*=UTF-8''a%{ctl:02X}b");
            let ext_val = format!("UTF-8''a%{ctl:02X}b");

            assert_eq!(parse_content_disposition(&name_raw), Err(MultipartError::InvalidContentDisposition), "name raw {ctl:#x}");
            assert_eq!(parse_content_disposition(&name_esc), Err(MultipartError::InvalidContentDisposition), "name esc {ctl:#x}");
            assert_eq!(parse_content_disposition(&fn_raw), Err(MultipartError::InvalidContentDisposition), "fn raw {ctl:#x}");
            assert_eq!(parse_content_disposition(&fn_esc), Err(MultipartError::InvalidContentDisposition), "fn esc {ctl:#x}");
            assert_eq!(parse_content_disposition(ext_hdr.as_bytes()), Err(MultipartError::InvalidContentDisposition), "ext hdr {ctl:#x}");
            let mut buf = [0u8; 32];
            assert_eq!(decode_rfc8187_utf8(ext_val.as_bytes(), &mut buf), Err(MultipartError::InvalidContentDisposition), "ext dec {ctl:#x}");
        }

        // Consistent language-tag & charset validation
        for bad_ext in [b"UTF-8'-en'a.txt".as_slice(), b"UTF-8'en-'a.txt", b"UTF-8'en_US'a.txt", b"''a.txt", b"ISO-8859-1''a.txt"] {
            let mut buf = [0u8; 32];
            assert_eq!(decode_rfc8187_utf8(bad_ext, &mut buf), Err(MultipartError::InvalidContentDisposition));
        }

        // ContentDisposition::unescape_name
        let cd = parse_content_disposition(br#"form-data; name="a\"b\\c"; filename="f\"1.txt""#).unwrap();
        let mut buf = [0u8; 32];
        assert_eq!(cd.unescape_name(&mut buf).unwrap(), Some(br#"a"b\c"#.as_slice()));
        assert_eq!(cd.unescape_filename(&mut buf).unwrap(), Some(br#"f"1.txt"#.as_slice()));
        let mut tiny = [0u8; 2];
        assert_eq!(cd.unescape_name(&mut tiny), Err(MultipartError::SinkOverflow));
        assert_eq!(parse_content_disposition(b"attachment").unwrap().unescape_name(&mut buf), Ok(None));

        // Hash derives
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
        let mut wire = [0u8; 1024];
        let mut enc = MultipartEncoder::new(b"bnd26b").unwrap();
        let mut sink = SliceSink::new(&mut wire);
        enc.start_form_part_escaped(b"meta\"1", None, Some(b"text/plain"), [(b"X-Tag".as_slice(), b"v1".as_slice())], &mut sink).unwrap();
        enc.write_body(b"hello", &mut sink).unwrap();
        enc.start_form_part_utf8(b"upload", Some("résumé.pdf"), Some(b"application/pdf"), [], &mut sink).unwrap();
        enc.write_body(b"%PDF-1.7", &mut sink).unwrap();
        enc.finish(&mut sink).unwrap();
        let bytes = sink.as_slice();

        let mut dec = MultipartDecoder::new(b"bnd26b", MultipartConfig::new()).unwrap();
        let parts = dec.collect_bounded(bytes, 13).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].name_str(), Some("meta\"1"));
        assert_eq!(parts[0].filename_str(), None);
        assert_eq!(parts[0].content_type_str(), Some("text/plain"));
        assert_eq!(parts[0].body_str().unwrap(), "hello");
        assert_eq!(parts[1].name_str(), Some("upload"));
        assert_eq!(parts[1].filename_str(), Some("résumé.pdf"));
        assert_eq!(parts[1].content_type_str(), Some("application/pdf"));
        assert_eq!(parts[1].body, b"%PDF-1.7");
        assert_hash_eq(parts[0].clone());

        // 1 byte over total budget fails with TotalBodyTooLarge
        let mut dec2 = MultipartDecoder::new(b"bnd26b", MultipartConfig::new()).unwrap();
        assert_eq!(dec2.collect_bounded(bytes, 12), Err(MultipartError::TotalBodyTooLarge));
    }

    #[cfg(feature = "std")]
    #[test]
    fn multipart_reader_streaming_read_early_drop_drain_and_collect_all() {
        use marbhttp_body::multipart::{MultipartReadError, MultipartReader};
        use std::io::{Cursor, Read};

        let mut wire = [0u8; 1024];
        let mut enc = MultipartEncoder::new(b"stream-bnd").unwrap();
        let mut sink = SliceSink::new(&mut wire);
        enc.start_form_part(b"skip_me", None, Some(b"text/plain"), [], &mut sink).unwrap();
        enc.write_body(b"0123456789abcdef", &mut sink).unwrap();
        enc.start_form_part_utf8(b"file", Some("café.txt"), Some(b"text/plain; charset=utf-8"), [], &mut sink).unwrap();
        enc.write_body(b"hello streaming world!", &mut sink).unwrap();
        enc.start_form_part(b"final", None, None, [], &mut sink).unwrap();
        enc.write_body(b"done", &mut sink).unwrap();
        enc.finish(&mut sink).unwrap();
        let data = sink.as_slice().to_vec();

        // Streaming next_field with early drop auto-drain + tiny std::io::Read + next_chunk + text()
        let mut reader = MultipartReader::<_, _, 64>::from_boundary(Cursor::new(data.clone()), b"stream-bnd", MultipartConfig::new()).unwrap();
        {
            let mut f1 = reader.next_field().unwrap().unwrap();
            assert_eq!(f1.name_str(), Some("skip_me"));
            let mut first3 = [0u8; 3];
            f1.read_exact(&mut first3).unwrap();
            assert_eq!(&first3, b"012");
            // Drop f1 early without reading the remaining 13 bytes!
        }
        {
            let mut f2 = reader.next_field().unwrap().unwrap();
            assert_eq!(f2.name_str(), Some("file"));
            assert_eq!(f2.filename_str(), Some("café.txt"));
            assert_eq!(f2.content_type_str(), Some("text/plain; charset=utf-8"));
            let mut out = Vec::new();
            let mut tiny = [0u8; 4];
            loop {
                let n = f2.read(&mut tiny).unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&tiny[..n]);
            }
            assert_eq!(out, b"hello streaming world!");
            assert!(f2.is_finished());
        }
        {
            let mut f3 = reader.next_field().unwrap().unwrap();
            assert_eq!(f3.name_str(), Some("final"));
            assert_eq!(f3.text().unwrap(), "done");
        }
        assert!(reader.next_field().unwrap().is_none());
        assert!(reader.is_done());

        // collect_all enforces total byte budget
        let mut r2 = MultipartReader::<_, _, 64>::from_content_type(Cursor::new(data.clone()), b"multipart/form-data; boundary=stream-bnd", MultipartConfig::new()).unwrap();
        let all = r2.collect_all(1024).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].body, b"0123456789abcdef");
        assert_eq!(all[1].body, b"hello streaming world!");
        assert_eq!(all[2].body, b"done");

        let mut r3 = MultipartReader::<_, _, 64>::from_boundary(Cursor::new(data), b"stream-bnd", MultipartConfig::new()).unwrap();
        assert!(matches!(r3.collect_all(10), Err(MultipartReadError::Multipart(MultipartError::TotalBodyTooLarge))));
    }

    #[cfg(feature = "std")]
    #[test]
    fn multipart_reader_tiny_buf_handles_preamble_headers_drain_and_closing() {
        use marbhttp_body::multipart::{MultipartConfig, MultipartDecoder, MultipartReader};
        use std::io::{Cursor, Read};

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
            let mut reader = MultipartReader::<_, _, BUF>::new(Cursor::new(wire), MultipartDecoder::new(bnd, MultipartConfig::new()).unwrap());
            {
                let mut f1 = reader.next_field().unwrap().unwrap();
                assert_eq!(f1.name_str(), Some("skip"));
                let mut head = [0u8; 4];
                f1.read_exact(&mut head).unwrap();
                assert_eq!(&head, b"igno");
            }
            {
                let mut f2 = reader.next_field().unwrap().unwrap();
                assert_eq!(f2.name_str(), Some("keep"));
                assert_eq!(f2.filename_str(), Some("f.txt"));
                assert_eq!(f2.content_type_str(), Some("text/plain"));
                assert_eq!(f2.text().unwrap(), "hello-from-tiny-buf!");
            }
            assert!(reader.next_field().unwrap().is_none());
            assert!(reader.is_done());
        }

        run_with_buf::<1>(&wire, bnd);
        run_with_buf::<4>(&wire, bnd);
        run_with_buf::<8>(&wire, bnd);
        run_with_buf::<16>(&wire, bnd);
    }

    #[test]
    fn multipart_field_rules_long_quoted_name_over_256_bytes_and_cd_cache() {
        use marbhttp_body::multipart::{FieldRule, MultipartConfig, MultipartDecoder, MultipartError, MultipartFieldRules};

        assert!(core::mem::size_of::<MultipartDecoder>() <= 288);

        let mut expected = Vec::with_capacity(300);
        expected.extend_from_slice(&[b'a'; 260]);
        expected.extend_from_slice(b"\"\\end");
        let mut quoted = Vec::with_capacity(310);
        quoted.extend_from_slice(&[b'a'; 260]);
        quoted.extend_from_slice(b"\\\"\\\\end");

        let wire = [b"--b\r\nContent-Disposition: form-data; name=\"".as_slice(), &quoted, b"\"; filename=\"x.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n12345\r\n--b--\r\n"].concat();

        let r_ok = [FieldRule::new(&expected).with_max_body(5)];
        assert_eq!(crate::mp_common::drive_multipart_with_rules(b"b", &wire, MultipartConfig::new(), &MultipartFieldRules::allowlist(&r_ok)).unwrap().len(), 1);

        // Over-limit on matching >256B quoted name must trigger PartBodyTooLarge
        let r_tight = [FieldRule::new(&expected).with_max_body(4)];
        assert_eq!(crate::mp_common::drive_multipart_with_rules(b"b", &wire, MultipartConfig::new(), &MultipartFieldRules::allowlist(&r_tight)), Err(MultipartError::PartBodyTooLarge));

        // Non-matching allowlist rejects unknown >256B quoted name
        let r_other = [FieldRule::new(b"other").with_max_body(10)];
        assert_eq!(crate::mp_common::drive_multipart_with_rules(b"b", &wire, MultipartConfig::new(), &MultipartFieldRules::allowlist(&r_other)), Err(MultipartError::FieldNotAllowed));

        // Malformed >256B escaped field name: unclosed escape and escaped HTAB reach CD rules -> InvalidContentDisposition;
        // raw CTL/DEL in header value are rejected earlier at header validation -> MalformedHeader.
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
            assert_eq!(crate::mp_common::drive_multipart_with_rules(b"b", &bad_wire, MultipartConfig::new(), &MultipartFieldRules::allowlist(&r_ok)), Err(expected_err));
            let bad_cd = [b"form-data; name=\"".as_slice(), &bad_q, b"\""].concat();
            assert_eq!(parse_content_disposition(&bad_cd), Err(MultipartError::InvalidContentDisposition));
        }

        #[cfg(feature = "alloc")]
        {
            // Verify single-pass Content-Disposition cache works seamlessly with collect_bounded
            static STATIC_RULES: [FieldRule<'static>; 1] = [FieldRule::new(b"k").with_max_body(10)];
            let static_rules = MultipartFieldRules::allowlist(&STATIC_RULES);
            let wire_simple = b"--b\r\nContent-Disposition: form-data; name=\"k\"; filename=\"f.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b--\r\n";
            let mut dec4 = MultipartDecoder::new(b"b", MultipartConfig::new()).unwrap().with_field_rules(static_rules);
            let parts = dec4.collect_bounded(wire_simple, 64).unwrap();
            assert_eq!(parts.len(), 1);
            assert_eq!(parts[0].name_str(), Some("k"));
            assert_eq!(parts[0].filename_str(), Some("f.txt"));
            assert_eq!(parts[0].content_type_str(), Some("text/plain"));
            assert_eq!(parts[0].body, b"hello");
        }
    }

    #[test]
    fn rfc8187_single_pass_pct09_ctl_and_multipart_encoder_compact_size() {
        assert!(core::mem::size_of::<marbhttp_body::multipart::MultipartEncoder>() <= 104);
        let mut buf = [0u8; 64];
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
        let mut small = [0u8; 4];
        assert_eq!(decode_rfc8187_utf8(b"UTF-8''hello", &mut small), Err(MultipartError::SinkOverflow));
        assert_eq!(decode_rfc8187_utf8(b"UTF-8''abcd%20", &mut small), Err(MultipartError::SinkOverflow));
    }

    #[cfg(feature = "std")]
    #[test]
    fn multipart_reader_oversized_spill_headers_rejected_and_valid_spill_accepted() {
        use marbhttp_body::multipart::{MultipartReadError, MultipartReader};
        use std::io::Cursor;

        // Valid header larger than stack BUF (64B) but within max_part_header_line (256B) succeeds via SpillBuf.
        let cfg = MultipartConfig::new().with_max_part_header_line(256).with_max_header_bytes_per_part(512);
        let ok_val = vec![b'a'; 140];
        let ok_wire = [b"--b\r\nContent-Disposition: form-data; name=\"f\"\r\nX-Long: ".as_slice(), &ok_val, b"\r\n\r\nbody\r\n--b--\r\n"].concat();
        let mut reader = MultipartReader::<_, _, 64>::from_boundary(Cursor::new(ok_wire), b"b", cfg).unwrap();
        let mut field = reader.next_field().unwrap().unwrap();
        assert_eq!(field.name_str(), Some("f"));
        assert_eq!(field.bytes().unwrap(), b"body");
        assert!(reader.next_field().unwrap().is_none());

        // Oversized header exceeding max_part_header_line while spilling past BUF (64B) fails with HeaderLineTooLong.
        let bad_val = vec![b'z'; 300];
        let bad_wire = [b"--b\r\nContent-Disposition: form-data; name=\"f\"\r\nX-Long: ".as_slice(), &bad_val, b"\r\n\r\nbody\r\n--b--\r\n"].concat();
        let mut reader2 = MultipartReader::<_, _, 64>::from_boundary(Cursor::new(bad_wire), b"b", cfg).unwrap();
        let err = reader2.next_field().unwrap_err();
        assert!(matches!(err, MultipartReadError::Multipart(MultipartError::HeaderLineTooLong)));
        let err_dyn: &dyn core::error::Error = &err;
        assert!(!err_dyn.to_string().is_empty());
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn bounded_vec_sink_reexport() {
        use marbhttp_body::BoundedVecSink;
        use marbhttp_header_secure::ByteSink;
        let mut buf = Vec::new();
        let mut sink = BoundedVecSink::new(&mut buf, 8);
        sink.try_extend_from_slice(b"body").unwrap();
        assert_eq!(sink.as_slice(), b"body");
    }

    #[test]
    fn content_disposition_bidirectional_try_from_bridges() {
        use marbhttp_header_secure::content_disposition as hs_cd;

        // Secure -> Body -> Secure zero-copy round-trip (without filename*)
        let raw = br#"form-data; name="field\"1"; filename="a\"b.txt""#;
        let sec_cd = hs_cd::parse_content_disposition(raw).unwrap();
        let body_cd = marbhttp_body::ContentDisposition::try_from(sec_cd).unwrap();
        assert_eq!(body_cd.disposition_type, b"form-data");
        assert_eq!(body_cd.name, sec_cd.name);
        assert_eq!(body_cd.filename, sec_cd.filename);
        assert_eq!(body_cd.filename_ext, None);
        assert_eq!(body_cd.name.unwrap().as_ptr(), sec_cd.name.unwrap().as_ptr());

        let sec_roundtrip = hs_cd::ContentDisposition::try_from(body_cd).unwrap();
        assert_eq!(sec_roundtrip.kind, hs_cd::DispositionType::FormData);
        assert_eq!(sec_roundtrip.name, body_cd.name);
        assert!(sec_roundtrip.name_quoted);
        assert_eq!(sec_roundtrip.filename, body_cd.filename);
        assert!(sec_roundtrip.filename_quoted);
        assert_eq!(sec_roundtrip.filename_ext, None);

        // Body -> Secure with filename* parses ExtValue zero-copy
        let raw_ext = br#"form-data; name="field\"1"; filename="a\"b.txt"; filename*=UTF-8'en'hello%20world.txt"#;
        let body_ext = parse_content_disposition(raw_ext).unwrap();
        let sec_from_body = hs_cd::ContentDisposition::try_from(body_ext).unwrap();
        assert_eq!(sec_from_body.kind, hs_cd::DispositionType::FormData);
        assert_eq!(sec_from_body.filename_ext, Some(hs_cd::ExtValue { charset: b"UTF-8", language: Some(b"en"), value: b"hello%20world.txt" }));

        // Secure -> Body rejects split ExtValue (cannot be represented as a single raw slice without unsafe)
        assert_eq!(marbhttp_body::ContentDisposition::try_from(sec_from_body), Err(MultipartError::InvalidContentDisposition));

        // Body -> Secure rejects malformed filename_ext
        let bad_body = marbhttp_body::ContentDisposition { disposition_type: b"form-data", name: Some(b"f"), filename: None, filename_ext: Some(b"not-valid-ext") };
        assert!(hs_cd::ContentDisposition::try_from(bad_body).is_err());
    }
}

#[path = "common/test_sink.rs"]
mod test_sink;

mod multipart_relocated_and_api_coverage {
    use super::mp_common::{drive_multipart, drive_multipart_dec, drive_multipart_with_rules};
    use super::test_sink::TestSink;
    use marbhttp_body::multipart::{
        decode_rfc8187_utf8, extract_multipart_boundary, parse_content_disposition, unescape_quoted_string, FieldRule, FormPartSpec, MultipartConfig, MultipartDecoder, MultipartEncoder, MultipartError,
        MultipartFieldRules, MultipartStep,
    };
    use marbhttp_body::SliceSink;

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
        assert_eq!((extract_multipart_boundary(escaped_ct, 70), MultipartDecoder::from_content_type(escaped_ct, MultipartConfig::new()).unwrap().boundary()), (Err(MultipartError::InvalidBoundary), b"a-b".as_slice()));
        let long_ct = [b"multipart/form-data; boundary=".as_slice(), &[b'x'; 71]].concat();
        for &ct in &[
            b"".as_slice(),
            b"text/plain; boundary=abc",
            b"multipart/; boundary=abc",
            b"multipart/form-data",
            b"multipart/form-data; charset=utf-8",
            b"multipart/form-data; boundary=",
            b"multipart/form-data; boundary=\"\"",
            b"multipart/form-data; boundary=abc; boundary=def",
            b"multipart/form-data; boundary=abc; BOUNDARY=abc",
            b"multipart/form-data; boundary=abc def",
            b"multipart/form-data; boundary=a;b=c; boundary=d",
            b"multipart/form-data; boundary=\"unclosed",
            b"multipart/form-data; boundary=\"trailing \"",
            b"multipart/form-data; boundary=\"ok\"garbage",
            b"multipart/form-data; boundary=bad(tspecial)",
            b"multipart/form-data; boundary=bad\x01ctl",
            b"multipart/form-data; boundary=\"bad\x7fctl\"",
            b"multipart/form-data; boundary=\"bad\\\"",
            long_ct.as_slice(),
        ] {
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
        assert_eq!(decode_rfc8187_utf8(b"UTF-8''abcdef", &mut small), Err(MultipartError::SinkOverflow));
        assert_eq!(unescape_quoted_string(br#"a\"b\\c"#, &mut out).unwrap(), br#"a"b\c"#);
        assert_eq!(unescape_quoted_string(b"dangling\\", &mut out), Err(MultipartError::InvalidContentDisposition));
        assert_eq!(unescape_quoted_string(b"abcdef", &mut small), Err(MultipartError::SinkOverflow));
        let cd_both = parse_content_disposition(br#"form-data; name="doc"; filename="fallback\"name.txt"; filename*=UTF-8''%E2%9C%93.txt"#).unwrap();
        assert_eq!(cd_both.decode_filename_ext(&mut out).unwrap(), Some("✓.txt"));
        assert_eq!(cd_both.unescape_filename(&mut out).unwrap(), Some(br#"fallback"name.txt"#.as_slice()));
        assert_eq!(cd_both.resolved_filename(&mut out).unwrap(), Some("✓.txt"));
        let cd_only_fn = parse_content_disposition(br#"form-data; name="doc"; filename="a\"b.txt""#).unwrap();
        assert_eq!(cd_only_fn.decode_filename_ext(&mut out), Ok(None));
        assert_eq!(cd_only_fn.resolved_filename(&mut out).unwrap(), Some(r#"a"b.txt"#));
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
        let (wire, mut dec, mut cur, mut cd_val, mut body) = (sink.as_slice(), MultipartDecoder::from_content_type(ct, MultipartConfig::new()).unwrap(), 0, Vec::new(), Vec::new());
        loop {
            match dec.step(&wire[cur..]).unwrap() {
                MultipartStep::PartStart { consumed } | MultipartStep::HeadersEnd { consumed } | MultipartStep::PartEnd { consumed } => cur += consumed,
                MultipartStep::Header { name, value, consumed } => {
                    if name.eq_ignore_ascii_case(b"Content-Disposition") {
                        cd_val = value.to_vec();
                    }
                    cur += consumed;
                }
                MultipartStep::Body { data, consumed } => {
                    body.extend_from_slice(data);
                    cur += consumed;
                }
                MultipartStep::Done { consumed } => {
                    cur += consumed;
                    break;
                }
                MultipartStep::Incomplete { .. } => panic!("unexpected incomplete"),
            }
        }
        assert_eq!((cur, body.as_slice()), (wire.len(), b"%PDF-1.7".as_slice()));
        let (cd, mut resolved) = (parse_content_disposition(&cd_val).unwrap(), [0u8; 128]);
        assert!(cd.name == Some(b"upload".as_slice()) && cd.filename.is_some() && cd.filename_ext.is_some() && cd.resolved_filename(&mut resolved).unwrap() == Some(orig_name));
    }

    #[test]
    fn multipart_kmp_fallback_adversarial_boundaries_strict_and_lenient() {
        for (boundary, strict) in
            [([b'a'; 69].into_iter().chain(*b"b").collect::<Vec<u8>>(), true), ([b'a'; 68].into_iter().chain(*b"--").collect::<Vec<u8>>(), true), ([b'a'; 69].into_iter().chain(*b"b").collect::<Vec<u8>>(), false)]
        {
            let mut payload = Vec::with_capacity(16384);
            for _ in 0..200 {
                payload.extend_from_slice(b"\r\n--");
                payload.extend(core::iter::repeat_n(b'a', 68));
                payload.push(b'x');
            }
            let mut wire = TestSink::default();
            let mut enc = MultipartEncoder::new(&boundary).unwrap();
            enc.start_form_part(b"f", None, None, [], &mut wire).unwrap();
            enc.write_body(&payload, &mut wire).unwrap();
            enc.finish(&mut wire).unwrap();
            let wire = wire.0;

            let cfg = MultipartConfig::new().with_strict_crlf(strict);
            for step_sz in [37usize, 512, wire.len()] {
                let parts = drive_multipart(&boundary, &wire, cfg, step_sz, |_, _, _| ()).unwrap();
                assert_eq!(parts.len(), 1);
                assert_eq!(parts[0].1, payload);
            }
        }
    }

    #[test]
    fn multipart_rules_and_encoder_ergonomics() {
        let bnd = b"b+nd:1"; // contains ':' (non-tchar -> must be quoted!)
        let mut enc = MultipartEncoder::new(bnd).unwrap();
        let mut ct = TestSink::default();
        let ct_len = enc.write_content_type(&mut ct).unwrap();
        assert_eq!(ct_len, enc.content_type_len());
        assert_eq!(ct.0, b"multipart/form-data; boundary=\"b+nd:1\"");

        let specs = [FormPartSpec::new(b"meta\"1", 5), FormPartSpec::new(b"file\\a", 7).with_filename(b"a\"b\\c.txt").with_content_type(b"text/plain")];
        let expected_wire_len = MultipartEncoder::form_data_wire_len(bnd, &specs).unwrap();
        let mut wire = TestSink::default();
        enc.start_form_part_escaped(b"meta\"1", None, None, [], &mut wire).unwrap();
        enc.write_body(b"hello", &mut wire).unwrap();
        enc.start_form_part_escaped(b"file\\a", Some(b"a\"b\\c.txt"), Some(b"text/plain"), [], &mut wire).unwrap();
        enc.write_body(b"1234567", &mut wire).unwrap();
        enc.finish(&mut wire).unwrap();
        let wire = wire.0;
        assert_eq!(wire.len() as u64, expected_wire_len);

        // Per-field rules: allowlist + per-field max_body via with_field_rules and set_field_rules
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

        // set_field_rules replaces or clears rules on a reused decoder
        static ONLY_ONE: &[FieldRule<'static>] = &[FieldRule::new(b"meta\"1")];
        dec.reset();
        dec.set_field_rules(Some(MultipartFieldRules::new(ONLY_ONE).with_allowlist_only(true)));
        assert_eq!(drive_multipart_dec(&mut dec, &wire, usize::MAX, |_, _, _| ()), Err(MultipartError::FieldNotAllowed));
        dec.reset();
        dec.set_field_rules(Some(MultipartFieldRules::new(ONLY_ONE).with_allowlist_only(false)));
        assert_eq!(drive_multipart_dec(&mut dec, &wire, usize::MAX, |_, _, _| ()).unwrap().len(), 2);
        dec.reset();
        dec.set_field_rules(None);
        assert_eq!(drive_multipart_dec(&mut dec, &wire, usize::MAX, |_, _, _| ()).unwrap().len(), 2);

        // Per-field size limit exceeded
        let tight = [FieldRule::new(b"meta\"1").with_max_body(4), FieldRule::new(b"file\\a")];
        let tight_rules = MultipartFieldRules::allowlist(&tight);
        assert_eq!(drive_multipart_with_rules(bnd, &wire, MultipartConfig::new(), &tight_rules), Err(MultipartError::PartBodyTooLarge));

        // Unlisted field rejected with FieldNotAllowed
        let only_rules = MultipartFieldRules::allowlist(ONLY_ONE);
        assert_eq!(drive_multipart_with_rules(bnd, &wire, MultipartConfig::new(), &only_rules), Err(MultipartError::FieldNotAllowed));
    }

    #[test]
    fn multipart_inline_ctl_and_encoder_utf8_guards() {
        assert_eq!(parse_content_disposition(b"form-data; name=\"a\tb\""), Err(MultipartError::InvalidContentDisposition));
        assert_eq!(parse_content_disposition(b"form-data; name=\"a\x01b\""), Err(MultipartError::InvalidContentDisposition));
        assert_eq!(parse_content_disposition(b"form-data; name=\"a\x7fb\""), Err(MultipartError::InvalidContentDisposition));
        assert_eq!(parse_content_disposition(b"form-data; name=\"a\\\x00b\""), Err(MultipartError::InvalidContentDisposition));
        assert_eq!(extract_multipart_boundary(b"multipart/form-data; boundary=\"a\x01b\"", 70), Err(MultipartError::InvalidBoundary));
        assert_eq!(extract_multipart_boundary(b"multipart/form-data; x=\"\x7f\"; boundary=abc", 70), Err(MultipartError::InvalidBoundary));
        assert_eq!(extract_multipart_boundary(b"multipart/form-data; x=\"ok\t1\"; boundary=abc", 70), Ok(b"abc".as_slice()));

        let mut menc = MultipartEncoder::new(b"bnd").unwrap();
        let mut mbuf = [0u8; 512];
        let mut msink = SliceSink::new(&mut mbuf);
        menc.start_form_part_utf8(b"file1", Some("caf\u{e9}.txt"), Some(b"text/plain"), [], &mut msink).unwrap();
        let out = core::str::from_utf8(msink.as_slice()).unwrap();
        assert!(out.contains("name=\"file1\""));
        assert!(out.contains("filename=\"caf__.txt\"; filename*=UTF-8''caf%C3%A9.txt"));

        for bad in ["bad\0name.txt", "bad\tname.txt", "bad\rname.txt", "bad\nname.txt", "bad\x7fname.txt"] {
            let mut e = MultipartEncoder::new(b"bnd").unwrap();
            let mut b = [0u8; 256];
            let mut s = SliceSink::new(&mut b);
            assert_eq!(e.start_form_part_utf8(b"f", Some(bad), None, [], &mut s), Err(MultipartError::InvalidField));
            let mut e2 = MultipartEncoder::new(b"bnd").unwrap();
            let mut b2 = [0u8; 256];
            let mut s2 = SliceSink::new(&mut b2);
            assert_eq!(e2.start_form_part(b"f", Some(bad.as_bytes()), None, [], &mut s2), Err(MultipartError::InvalidField));
        }
    }

    #[test]
    fn multipart_large_crlf_json_and_adversarial_near_matches() {
        let bnd = b"----WebKitFormBoundary7MA4YWxkTrZu0gW";
        let mut json_body = Vec::with_capacity(65_536);
        for i in 0..2000 {
            json_body.extend_from_slice(format!("{{\"id\":{i},\"ok\":true}}\r\n").as_bytes());
        }
        let mut adv_body = Vec::with_capacity(32_768);
        for _ in 0..800 {
            adv_body.extend_from_slice(b"\r\n------WebKitFormBoundary7MA4YWxkTrZu0gX");
        }
        let wire =
            [b"--".as_slice(), bnd, b"\r\nContent-Disposition: form-data; name=\"j\"\r\n\r\n", &json_body, b"\r\n--", bnd, b"\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n", &adv_body, b"\r\n--", bnd, b"--\r\n"]
                .concat();
        let cfg = MultipartConfig::new().with_max_part_body(1 << 20).with_max_total_body(1 << 21);
        for step_sz in [64, 4096, wire.len()] {
            let parts = drive_multipart(bnd, &wire, cfg, step_sz, |_, _, _| ()).unwrap();
            assert_eq!(parts.len(), 2);
            assert_eq!(parts[0].1, json_body);
            assert_eq!(parts[1].1, adv_body);
        }
    }

    #[test]
    fn multipart_encoder_byterange_invalid_range_error() {
        let mut enc = MultipartEncoder::new(b"rng").unwrap();
        let mut buf = [0u8; 256];
        let mut sink = SliceSink::new(&mut buf);
        assert_eq!(enc.start_byterange_part(b"text/plain", 10, 5, 20, &mut sink), Err(MultipartError::InvalidRange));
        assert_eq!(enc.start_byterange_part(b"text/plain", 0, 20, 20, &mut sink), Err(MultipartError::InvalidRange));
        assert_eq!(enc.start_byterange_part(b"text/plain", 5, 5, 5, &mut sink), Err(MultipartError::InvalidRange));
        assert_eq!(sink.as_slice().len(), 0);
        assert!(!format!("{}", MultipartError::InvalidRange).is_empty());
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn collect_multipart_bounded_enforces_total_body_and_epilogue_limits() {
        use marbhttp_body::multipart::collect_multipart_bounded;

        let wire = b"--b\r\nContent-Disposition: form-data; name=\"p1\"\r\nContent-Type: text/plain\r\n\r\n123456\r\n--b\r\nContent-Disposition: form-data; name=\"p2\"\r\n\r\n789012\r\n--b--\r\nshort";
        let mut dec = MultipartDecoder::new(b"b", MultipartConfig::new().with_max_part_body(100).with_max_epilogue_bytes(16)).unwrap();
        let parts = collect_multipart_bounded(&mut dec, wire, 12).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!((parts[0].name_str(), parts[0].content_type_str(), parts[0].body.as_slice()), (Some("p1"), Some("text/plain"), b"123456".as_slice()));
        assert_eq!((parts[1].name_str(), parts[1].body.as_slice()), (Some("p2"), b"789012".as_slice()));

        // Cumulative body exceeds max_total_bytes -> TotalBodyTooLarge
        let mut dec_tot = MultipartDecoder::new(b"b", MultipartConfig::new().with_max_part_body(100)).unwrap();
        assert_eq!(collect_multipart_bounded(&mut dec_tot, wire, 10), Err(MultipartError::TotalBodyTooLarge));

        // Oversized epilogue -> EpilogueTooLarge
        let big_epi = [b"--b\r\nContent-Disposition: form-data; name=\"p1\"\r\n\r\nhi\r\n--b--\r\n".as_slice(), &[b'e'; 200]].concat();
        let mut dec_epi = MultipartDecoder::new(b"b", MultipartConfig::new().with_max_epilogue_bytes(16)).unwrap();
        assert_eq!(collect_multipart_bounded(&mut dec_epi, &big_epi, 100), Err(MultipartError::EpilogueTooLarge));
    }

    #[cfg(feature = "std")]
    #[test]
    fn multipart_reader_collect_all_total_body_epilogue_io_and_field_apis() {
        use core::error::Error as _;
        use marbhttp_body::multipart::{MultipartReadError, MultipartReader};
        use std::io::{self, Cursor, ErrorKind, Read};

        // Bug 1 regression: two 6-byte parts exceed max_total_bytes=10 under max_part_body=100 -> TotalBodyTooLarge
        let two_parts = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain\r\n\r\n123456\r\n--b\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n789012\r\n--b--\r\n";
        let cfg = MultipartConfig::new().with_max_part_body(100);
        let mut r_tot = MultipartReader::<_, _, 64>::from_boundary(Cursor::new(two_parts.as_slice()), b"b", cfg).unwrap();
        assert!(matches!(r_tot.collect_all(10), Err(MultipartReadError::Multipart(MultipartError::TotalBodyTooLarge))));

        // Single part exceeding decoder max_part_body still returns PartBodyTooLarge
        let mut r_part = MultipartReader::<_, _, 64>::from_boundary(Cursor::new(two_parts.as_slice()), b"b", MultipartConfig::new().with_max_part_body(4)).unwrap();
        assert!(matches!(r_part.collect_all(100), Err(MultipartReadError::Multipart(MultipartError::PartBodyTooLarge))));

        // Bug 2 regression: 200-byte epilogue under max_epilogue_bytes(16) -> EpilogueTooLarge (both large and tiny BUF)
        let epi_wire = [b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--b--\r\n".as_slice(), &[b'E'; 200]].concat();
        let epi_cfg = MultipartConfig::new().with_max_epilogue_bytes(16);
        let mut r_epi_big = MultipartReader::<_, _, 512>::from_boundary(Cursor::new(epi_wire.as_slice()), b"b", epi_cfg).unwrap();
        assert!(matches!(r_epi_big.collect_all(100), Err(MultipartReadError::Multipart(MultipartError::EpilogueTooLarge))));
        let mut r_epi_small = MultipartReader::<_, _, 16>::from_boundary(Cursor::new(epi_wire.as_slice()), b"b", epi_cfg).unwrap();
        assert!(matches!(r_epi_small.collect_all(100), Err(MultipartReadError::Multipart(MultipartError::EpilogueTooLarge))));

        // Valid epilogue within max_epilogue_bytes succeeds
        let ok_epi = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--b--\r\n0123456789abcdef";
        let mut r_ok_epi = MultipartReader::<_, _, 16>::from_boundary(Cursor::new(ok_epi.as_slice()), b"b", epi_cfg).unwrap();
        let collected = r_ok_epi.collect_all(100).unwrap();
        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0].body, b"hi");

        // Streaming next_field preserves pipelined/trailing bytes in remaining_buffered(), plus decoder_mut, content_type, bytes_bounded
        let piped = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Type: application/json\r\n\r\n{\"ok\":1}\r\n--b--\r\nPIPELINED";
        let mut r_stream = MultipartReader::<_, _, 256>::from_boundary(Cursor::new(piped.as_slice()), b"b", cfg).unwrap();
        assert_eq!(r_stream.decoder_mut().boundary(), b"b");
        {
            let mut f = r_stream.next_field().unwrap().unwrap();
            assert_eq!(f.content_type(), Some(b"application/json".as_slice()));
            assert!(matches!(f.bytes_bounded(4), Err(MultipartReadError::Multipart(MultipartError::PartBodyTooLarge))));
        }
        let mut r_stream2 = MultipartReader::<_, _, 256>::from_boundary(Cursor::new(piped.as_slice()), b"b", cfg).unwrap();
        {
            let mut f = r_stream2.next_field().unwrap().unwrap();
            assert_eq!(f.content_type(), Some(b"application/json".as_slice()));
            assert_eq!(f.bytes_bounded(8).unwrap(), b"{\"ok\":1}");
        }
        assert!(r_stream2.next_field().unwrap().is_none());
        assert_eq!(r_stream2.remaining_buffered(), b"PIPELINED");

        // MultipartReadError::Io from failing Read
        #[derive(Debug)]
        struct BrokenReader;
        impl Read for BrokenReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(ErrorKind::BrokenPipe, "pipe broken"))
            }
        }
        let mut r_io = MultipartReader::<_, _, 64>::from_boundary(BrokenReader, b"b", cfg).unwrap();
        let io_err = r_io.next_field().unwrap_err();
        match &io_err {
            MultipartReadError::Io(e) => assert_eq!(e.kind(), ErrorKind::BrokenPipe),
            other => panic!("expected MultipartReadError::Io, got {other:?}"),
        }
        assert!(io_err.source().is_some());
        assert!(io_err.to_string().contains("pipe broken"));
    }

    #[test]
    fn start_form_part_utf8_run_batched_long_overflow_quotes_ctl_and_rollback() {
        let mut out = [0u8; 2048];
        let mut enc = MultipartEncoder::new(b"utf8-batch-bnd").unwrap();

        // 1. UTF-8 prefix + long ASCII tail (exercises batched is_safe_q and is_attr_char runs)
        let tail = "a".repeat(64);
        let long_tail_name = format!("é_{tail}.txt");
        let mut sink = SliceSink::new(&mut out);
        enc.start_form_part_utf8(b"f1", Some(&long_tail_name), Some(b"text/plain"), [], &mut sink).unwrap();
        let wire1 = core::str::from_utf8(sink.as_slice()).unwrap();
        assert!(wire1.contains(&format!("filename=\"___{tail}.txt\"; filename*=UTF-8''%C3%A9_{tail}.txt")));
        let cd_line1 = wire1.lines().find(|l| l.starts_with("Content-Disposition: ")).unwrap();
        let cd1 = parse_content_disposition(&cd_line1.as_bytes()[21..]).unwrap();
        let mut dec_buf = [0u8; 512];
        assert_eq!(cd1.resolved_filename(&mut dec_buf).unwrap(), Some(long_tail_name.as_str()));

        // 2. >192-byte percent-encoded UTF-8 filename with quotes, backslashes, spaces, and ASCII tail
        let big_utf8 = format!("{}\"q\"\\s {}", "🚀".repeat(25), "z".repeat(64));
        let mut out2 = [0u8; 2048];
        let mut sink2 = SliceSink::new(&mut out2);
        let mut enc2 = MultipartEncoder::new(b"utf8-batch-bnd").unwrap();
        enc2.start_form_part_utf8(b"f2", Some(&big_utf8), None, [], &mut sink2).unwrap();
        let wire2 = core::str::from_utf8(sink2.as_slice()).unwrap();
        let cd_line2 = wire2.lines().find(|l| l.starts_with("Content-Disposition: ")).unwrap();
        let cd2 = parse_content_disposition(&cd_line2.as_bytes()[21..]).unwrap();
        assert!(cd2.filename_ext.unwrap().len() > 300);
        let expected_fallback = format!("{}_q__s {}", "_".repeat(100), "z".repeat(64));
        assert_eq!(cd2.filename, Some(expected_fallback.as_bytes()));
        assert_eq!(cd2.resolved_filename(&mut dec_buf).unwrap(), Some(big_utf8.as_str()));

        // 3. Control-byte rejection after ASCII/UTF-8 runs rolls back sink and counters atomically
        let mut out3 = [0u8; 512];
        let mut sink3 = SliceSink::new(&mut out3);
        let mut enc3 = MultipartEncoder::new(b"bnd").unwrap();
        for bad in [format!("é_{}\x00.txt", "a".repeat(40)), format!("é_{}\t.txt", "a".repeat(40)), format!("é_{}\r\n.txt", "a".repeat(40)), format!("é_{}\x7f.txt", "a".repeat(40))] {
            assert_eq!(enc3.start_form_part_utf8(b"f", Some(&bad), None, [], &mut sink3), Err(MultipartError::InvalidField));
            assert_eq!((sink3.as_slice().len(), enc3.wire_written()), (0, 0));
        }

        // 4. SinkOverflow during fallback or filename* streaming rolls back sink atomically
        for cap in [64usize, 120, 200] {
            let mut small = vec![0u8; cap];
            let mut ss = SliceSink::new(&mut small);
            use marbhttp_body::ByteSink as _;
            ss.try_extend_from_slice(b"PRE:").unwrap();
            let mut enc4 = MultipartEncoder::new(b"bnd").unwrap();
            assert_eq!(enc4.start_form_part_utf8(b"f", Some(&big_utf8), None, [], &mut ss), Err(MultipartError::SinkOverflow));
            assert_eq!((ss.as_slice(), enc4.wire_written()), (b"PRE:".as_slice(), 0));
        }

        // 5. parse_content_disposition accepts OWS tabs & tabs inside unknown quoted params while rejecting strict tabs
        let ok_cd = parse_content_disposition(b"form-data;\t name\t=\t\"field\"\t;\tother=\"ok\tval\";\tfilename*=UTF-8''a%20b.txt\t").unwrap();
        assert_eq!((ok_cd.name, ok_cd.filename_ext), (Some(b"field".as_slice()), Some(b"UTF-8''a%20b.txt".as_slice())));
    }
}
