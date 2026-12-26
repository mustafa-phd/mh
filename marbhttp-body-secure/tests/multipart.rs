mod mp_common;

use marbhttp_body_secure::multipart::{MultipartConfig, MultipartError, MultipartStep, SecureMultipartConfig, SecureMultipartDecoder, SecureMultipartEncoder};
use marbhttp_body_secure::SliceSink;

#[test]
fn secure_multipart_defaults_and_header_policies() {
    let cfg = SecureMultipartConfig::new();
    assert!(cfg.inner.strict_crlf);
    assert!(cfg.strict_no_underscores);
    assert_eq!(cfg.max_header_name, 256);

    // with_limits always enforces strict_crlf = true even if caller passes false.
    let forced = SecureMultipartConfig::new().with_limits(MultipartConfig::new().with_strict_crlf(false));
    assert!(forced.inner.strict_crlf);
    let mut dec = SecureMultipartDecoder::new(b"b", forced).unwrap();
    assert_eq!(dec.step(b"--b\n\nhello\n--b--\n"), Err(MultipartError::MalformedDelimiter));

    // Reject underscore in part header name by default, and latch error.
    let mut dec = SecureMultipartDecoder::new(b"b", cfg).unwrap();
    assert_eq!(dec.step(b"--b\r\nX_Custom: 1\r\n\r\nhi\r\n--b--\r\n"), Ok(MultipartStep::PartStart { consumed: 5 }));
    assert_eq!(dec.step(b"X_Custom: 1\r\n\r\nhi\r\n--b--\r\n"), Err(MultipartError::ForbiddenHeader));
    assert_eq!(dec.step(b"--b--\r\n"), Err(MultipartError::ForbiddenHeader));
    assert_eq!(dec.finish_eof(), Err(MultipartError::ForbiddenHeader));
    assert!(!dec.is_done());

    // Even with strict_no_underscores=false, obfuscated framing header names are rejected.
    let lenient = cfg.with_strict_no_underscores(false);
    let mut dec2 = SecureMultipartDecoder::new(b"b", lenient).unwrap();
    assert_eq!(dec2.step(b"--b\r\nContent_Length: 5\r\n\r\nhi\r\n--b--\r\n"), Ok(MultipartStep::PartStart { consumed: 5 }));
    assert_eq!(dec2.step(b"Content_Length: 5\r\n\r\nhi\r\n--b--\r\n"), Err(MultipartError::ForbiddenHeader));

    // Control byte in part header value rejected.
    let mut dec3 = SecureMultipartDecoder::new(b"b", cfg).unwrap();
    assert_eq!(dec3.step(b"--b\r\nX-A: a\x01b\r\n\r\nhi\r\n--b--\r\n"), Ok(MultipartStep::PartStart { consumed: 5 }));
    assert_eq!(dec3.step(b"X-A: a\x01b\r\n\r\nhi\r\n--b--\r\n"), Err(MultipartError::MalformedHeader));

    // Oversized part header name rejected.
    let mut dec4 = SecureMultipartDecoder::new(b"b", cfg.with_max_header_name(4)).unwrap();
    assert_eq!(dec4.step(b"--b\r\nX-Five: 1\r\n\r\nhi\r\n--b--\r\n"), Ok(MultipartStep::PartStart { consumed: 5 }));
    assert_eq!(dec4.step(b"X-Five: 1\r\n\r\nhi\r\n--b--\r\n"), Err(MultipartError::ForbiddenHeader));
}

#[test]
fn secure_multipart_encoder_policy_and_roundtrip() {
    let cfg = SecureMultipartConfig::new();
    let mut enc = SecureMultipartEncoder::new(b"sec-bnd", cfg).unwrap();
    let mut buf = [0u8; 512];
    let mut sink = SliceSink::new(&mut buf);

    assert_eq!(enc.start_part([(b"X_Bad".as_slice(), b"1".as_slice())], &mut sink), Err(MultipartError::ForbiddenHeader));
    assert_eq!(enc.start_form_part(b"f", None, None, [(b"X-Val".as_slice(), b"a\x7fb".as_slice())], &mut sink), Err(MultipartError::ForbiddenHeader));
    assert_eq!(sink.as_slice().len(), 0);

    enc.start_form_part(b"field", Some(b"doc.txt"), Some(b"text/plain"), [(b"X-Tag".as_slice(), b"ok".as_slice())], &mut sink).unwrap();
    enc.write_body(b"secure payload", &mut sink).unwrap();
    enc.finish(&mut sink).unwrap();
    assert!(enc.is_finished());

    let wire = sink.as_slice();
    let mut dec = SecureMultipartDecoder::new(b"sec-bnd", cfg).unwrap();
    let parts = mp_common::drive_secure_dec(&mut dec, wire, usize::MAX).unwrap();
    assert_eq!(parts[0].1, b"secure payload");
    assert_eq!(dec.part_count(), 1);
    assert_eq!(dec.total_body_bytes(), 14);
    assert!(dec.is_done());
    assert_eq!(dec.finish_eof(), Ok(()));
}

mod multipart_parity {
    use marbhttp_body_secure::multipart::{byteranges_wire_len, MultipartConfig, SecureMultipartConfig, SecureMultipartDecoder, SecureMultipartEncoder, MAX_BOUNDARY_LEN};
    use marbhttp_header_secure::SliceSink;

    const CONST_WIRE_LEN: Option<u64> = SecureMultipartEncoder::byteranges_wire_len(b"bnd123", b"text/plain", 100, &[(0, 9), (20, 29)]);
    const CONST_EMPTY_RANGES_LEN: Option<u64> = SecureMultipartEncoder::byteranges_wire_len(b"bnd123", b"text/plain", 100, &[]);
    const CONST_INVALID_BOUNDARY: Option<u64> = SecureMultipartEncoder::byteranges_wire_len(b"bad ", b"text/plain", 100, &[(0, 5)]);
    const CONST_INVALID_RANGE: Option<u64> = SecureMultipartEncoder::byteranges_wire_len(b"bnd123", b"text/plain", 10, &[(5, 10)]);
    const _: usize = MAX_BOUNDARY_LEN;
    const _: fn(&SecureMultipartDecoder) -> &[u8] = SecureMultipartDecoder::boundary;
    const _: fn(&SecureMultipartEncoder) -> &[u8] = SecureMultipartEncoder::boundary;

    #[test]
    fn secure_multipart_decoder_exposes_boundary_and_config() {
        let inner = MultipartConfig::new().with_max_parts(12).with_max_part_body(4096).with_strict_crlf(false);
        let cfg = SecureMultipartConfig::new().with_limits(inner);
        let dec = SecureMultipartDecoder::new(b"my-boundary-42", cfg).unwrap();

        assert_eq!(dec.boundary(), b"my-boundary-42");
        let exposed: MultipartConfig = dec.config();
        assert_eq!(exposed.max_parts, 12);
        assert_eq!(exposed.max_part_body, 4096);
        assert!(exposed.strict_crlf, "SecureMultipartDecoder must enforce strict_crlf = true");
        assert_eq!(dec.secure_config().inner, exposed);
        assert!(!dec.last_header_has_underscore());
    }

    #[test]
    fn secure_multipart_encoder_const_byteranges_wire_len_matches_encoder_and_wire_output() {
        assert_eq!(CONST_WIRE_LEN, byteranges_wire_len(b"bnd123", b"text/plain", 100, &[(0, 9), (20, 29)]));
        assert_eq!(CONST_EMPTY_RANGES_LEN, byteranges_wire_len(b"bnd123", b"text/plain", 100, &[]));
        assert_eq!(CONST_INVALID_BOUNDARY, None);
        assert_eq!(CONST_INVALID_RANGE, None);

        // Verify exact byte count against actual SecureMultipartEncoder wire output.
        let mut enc = SecureMultipartEncoder::new(b"bnd123", SecureMultipartConfig::new()).unwrap();
        let mut buf = [0u8; 512];
        let mut sink = SliceSink::new(&mut buf);
        enc.start_byterange_part(b"text/plain", 0, 9, 100, &mut sink).unwrap();
        enc.write_body(b"0123456789", &mut sink).unwrap();
        enc.start_byterange_part(b"text/plain", 20, 29, 100, &mut sink).unwrap();
        enc.write_body(b"abcdefghij", &mut sink).unwrap();
        enc.finish(&mut sink).unwrap();
        assert_eq!(CONST_WIRE_LEN, Some(sink.as_slice().len() as u64));
        assert_eq!(CONST_WIRE_LEN, Some(enc.wire_written()));

        // Edge cases: invalid content-type (empty, CTL, DEL), invalid boundary (empty, >70 bytes), reversed range, overflow.
        for (b, ct, total, ranges) in [
            (b"".as_slice(), b"text/plain".as_slice(), 10u64, &[(0, 1)][..]),
            (&[b'a'; 71][..], b"text/plain", 10, &[(0, 1)][..]),
            (b"ok", b"", 10, &[(0, 1)][..]),
            (b"ok", b"text/plain\r\n", 10, &[(0, 1)][..]),
            (b"ok", b"text/\x7fplain", 10, &[(0, 1)][..]),
            (b"ok", b"text/plain", 10, &[(5, 4)][..]),
            (b"ok", b"text/plain", u64::MAX, &[(0, u64::MAX - 1), (0, u64::MAX - 1)][..]),
        ] {
            assert_eq!(SecureMultipartEncoder::byteranges_wire_len(b, ct, total, ranges), None);
            assert_eq!(byteranges_wire_len(b, ct, total, ranges), None);
        }

        // Valid HTAB in content-type is accepted by both.
        assert_eq!(SecureMultipartEncoder::byteranges_wire_len(b"ok", b"text/plain;\tcharset=utf-8", 50, &[(0, 0)]), byteranges_wire_len(b"ok", b"text/plain;\tcharset=utf-8", 50, &[(0, 0)]),);
    }
}

mod p1_secure_guards {
    use super::mp_common;
    use marbhttp_body::multipart::{MultipartError, MultipartStep};
    use marbhttp_body_secure::multipart::{SecureMultipartConfig, SecureMultipartDecoder, SecureMultipartEncoder};
    use marbhttp_body_secure::{DrainStep, Framing, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, SliceSink, Step};
    use marbhttp_header_secure::compact_items;
    use mp_common::drive_secure_multipart;

    compact_items! {
        struct NonCloneHeaders<'a> { items: &'a [(&'a [u8], &'a [u8])], idx: usize }
        impl<'a> Iterator for NonCloneHeaders<'a> { type Item = (&'a [u8], &'a [u8]); fn next(&mut self) -> Option<Self::Item> { let item = *self.items.get(self.idx)?; self.idx += 1; Some(item) } }
        fn decode_secure_multipart_split(wire: &[u8], bnd: &[u8], cfg: SecureMultipartConfig, step_size: usize) -> Result<Vec<mp_common::DecodedPart>, MultipartError> { drive_secure_multipart(bnd, wire, cfg, step_size) }

        #[test] fn secure_body_decoder_interleaved_max_body_no_bypass_or_underflow() {
            let (chunk, mut dec) = (b"10\r\n0123456789abcdef\r\n", SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::new().with_max_body(48)).unwrap());
            let wire = [chunk.repeat(4), b"0\r\n\r\n".to_vec()].concat();
            let Step::Data { consumed: c1, .. } = dec.step(&wire).unwrap() else { panic!() };
            let Step::Data { consumed: c2, .. } = dec.step_with_trailers(&wire[c1..], |_| {}).unwrap() else { panic!() };
            let Step::Data { consumed: c3, .. } = dec.step(&wire[c1 + c2..]).unwrap() else { panic!() };
            assert_eq!((dec.total_decoded(), dec.step(&wire[c1 + c2 + c3..])), (48, Err(SecureBodyError::BodyTooLarge)));
            assert!(dec.is_errored() && dec.finish_eof() == Err(SecureBodyError::BodyTooLarge));
            dec.reset(Framing::Chunked).unwrap();
            assert_eq!(dec.drain(&wire, chunk.len()).unwrap(), DrainStep::LimitExceeded { consumed: chunk.len() });
            let Step::Data { consumed: a, .. } = dec.step(&wire[chunk.len()..]).unwrap() else { panic!() };
            let Step::Data { consumed: b, .. } = dec.step(&wire[chunk.len() + a..]).unwrap() else { panic!() };
            assert_eq!((dec.total_decoded(), dec.step(&wire[chunk.len() + a + b..])), (48, Err(SecureBodyError::BodyTooLarge)));
        }

        #[test] fn secure_multipart_decoder_split_buffer_policy_and_latch_reset() {
            let (strict, relaxed) = (SecureMultipartConfig::new(), SecureMultipartConfig::new().with_strict_no_underscores(false));
            let (us_wire, obf_wire, ctl_wire) = (b"--bnd\r\nX_Custom: ok\r\n\r\nbody\r\n--bnd--\r\n", b"--bnd\r\nContent_Length: 4\r\n\r\nbody\r\n--bnd--\r\n", b"--bnd\r\nX-Ctl: a\x7fb\r\n\r\nbody\r\n--bnd--\r\n");
            for &(w, cfg, exp) in &[(us_wire.as_slice(), strict, MultipartError::ForbiddenHeader), (obf_wire.as_slice(), relaxed, MultipartError::ForbiddenHeader), (ctl_wire.as_slice(), strict, MultipartError::MalformedHeader)] { for step_sz in [1, 3, w.len()] { assert_eq!(decode_secure_multipart_split(w, b"bnd", cfg, step_sz), Err(exp)); } }
            for step_sz in [1, 3, us_wire.len()] { let parts = decode_secure_multipart_split(us_wire, b"bnd", relaxed, step_sz).unwrap(); assert_eq!((parts.len(), parts[0].0.as_slice(), parts[0].1.as_slice()), (1, &[(b"X_Custom".to_vec(), b"ok".to_vec())][..], b"body".as_slice())); }
            assert_eq!(decode_secure_multipart_split(b"--bnd\r\nX-Long: ok\r\n\r\nbody\r\n--bnd--\r\n", b"bnd", strict.with_max_header_name(4), 3), Err(MultipartError::ForbiddenHeader));
            let mut dec = SecureMultipartDecoder::new(b"bnd", strict).unwrap();
            let MultipartStep::PartStart { consumed } = dec.step(us_wire).unwrap() else { panic!() };
            assert_eq!((dec.step(&us_wire[consumed..]), dec.step(&us_wire[consumed..]), dec.finish_eof()), (Err(MultipartError::ForbiddenHeader), Err(MultipartError::ForbiddenHeader), Err(MultipartError::ForbiddenHeader)));
            dec.reset();
            let ok_wire = b"--bnd\r\nContent-Type: text/plain\r\n\r\nhi\r\n--bnd--\r\n";
            assert_eq!(mp_common::drive_secure_dec(&mut dec, ok_wire, usize::MAX).unwrap()[0].1, b"hi");
        }

        #[test] fn secure_multipart_encoder_single_pass_non_clone_and_duplicate_rejection() {
            let (mut enc, mut buf) = (SecureMultipartEncoder::new(b"bnd", SecureMultipartConfig::new()).unwrap(), [0u8; 1024]); let mut out = SliceSink::new(&mut buf);
            fn nc<'a>(items: &'a [(&'a [u8], &'a [u8])]) -> NonCloneHeaders<'a> { NonCloneHeaders { items, idx: 0 } }
            enc.start_part(nc(&[(b"Content-Type".as_slice(), b"text/plain".as_slice())]), &mut out).unwrap(); enc.write_body(b"hello", &mut out).unwrap();
            enc.start_form_part(b"file", Some(b"a.txt"), Some(b"application/octet-stream"), nc(&[(b"X-Note", b"ok")]), &mut out).unwrap(); enc.write_body(b"world", &mut out).unwrap();
            let (before_len, before_wire) = (out.as_slice().len(), enc.wire_written());
            assert_eq!((enc.start_part(nc(&[(b"X-Ok", b"1"), (b"X_Bad", b"2")]), &mut out), out.as_slice().len(), enc.wire_written()), (Err(MultipartError::ForbiddenHeader), before_len, before_wire));
            for (ct, hdrs) in [(None, &[(b"Content-Disposition".as_slice(), b"form-data; name=\"x\"".as_slice())][..]), (Some(b"text/plain".as_slice()), &[(b"content-type".as_slice(), b"text/html".as_slice())][..])] { assert_eq!((enc.start_form_part(b"f", None, ct, nc(hdrs), &mut out), out.as_slice().len()), (Err(MultipartError::InvalidField), before_len)); }
            enc.finish(&mut out).unwrap();
            let parts = decode_secure_multipart_split(out.as_slice(), b"bnd", SecureMultipartConfig::new(), 5).unwrap();
            assert_eq!((parts.len(), parts[0].1.as_slice(), parts[1].1.as_slice()), (2, b"hello".as_slice(), b"world".as_slice()));
            let expected = SecureMultipartEncoder::byteranges_wire_len(b"rng", b"text/plain", 100, &[(0u64, 4u64), (10u64, 15u64)]).unwrap();
            let (mut renc, mut rbuf) = (SecureMultipartEncoder::new(b"rng", SecureMultipartConfig::new()).unwrap(), [0u8; 512]); let mut rout = SliceSink::new(&mut rbuf);
            for (s, e, body) in [(0u64, 4u64, b"01234".as_slice()), (10, 15, b"abcdef")] { renc.start_byterange_part(b"text/plain", s, e, 100, &mut rout).unwrap(); renc.write_body(body, &mut rout).unwrap(); }
            renc.finish(&mut rout).unwrap(); assert_eq!(rout.as_slice().len() as u64, expected);
        }
    }
}

#[path = "../../marbhttp-body/tests/common/hash.rs"]
mod hash_util;

mod secure_multipart_guards {
    use super::hash_util::assert_hash_eq;
    use marbhttp_body_secure::multipart::{parse_content_disposition, MultipartError, SecureMultipartConfig};
    #[cfg(feature = "alloc")]
    use marbhttp_body_secure::multipart::{SecureMultipartDecoder, SecureMultipartEncoder};
    #[cfg(feature = "alloc")]
    use marbhttp_body_secure::SliceSink;
    use marbhttp_header_secure::compact_items;

    compact_items! {
        #[test] fn secure_content_disposition_ctl_and_config_hash() {
            assert_eq!(parse_content_disposition(b"form-data; name=\"a\tb\""), Err(MultipartError::InvalidContentDisposition));
            assert_eq!(parse_content_disposition(b"form-data; name=\"k\"; filename*=UTF-8''a%09b"), Err(MultipartError::InvalidContentDisposition));
            let (cd, mut buf) = (parse_content_disposition(br#"form-data; name="k\"1""#).unwrap(), [0u8; 16]);
            assert_eq!(cd.unescape_name(&mut buf).unwrap(), Some(br#"k"1"#.as_slice()));
            assert_hash_eq(SecureMultipartConfig::new());
        }

        #[cfg(feature = "alloc")] #[test] fn secure_multipart_collect_bounded_and_policy_enforcement() {
            let (cfg, mut wire) = (SecureMultipartConfig::new(), [0u8; 512]);
            let (mut enc, mut sink) = (SecureMultipartEncoder::new(b"sec-mp", cfg).unwrap(), SliceSink::new(&mut wire));
            enc.start_form_part_utf8(b"doc", Some("report-é.txt"), Some(b"text/plain"), [], &mut sink).unwrap(); enc.write_body(b"secure-data", &mut sink).unwrap(); enc.finish(&mut sink).unwrap();
            let parts = SecureMultipartDecoder::new(b"sec-mp", cfg).unwrap().collect_bounded(sink.as_slice(), 64).unwrap();
            assert_eq!((parts.len(), parts[0].name_str(), parts[0].filename_str(), parts[0].body.as_slice()), (1, Some("doc"), Some("report-é.txt"), b"secure-data".as_slice()));
            assert_eq!(SecureMultipartDecoder::new(b"sec-mp", cfg).unwrap().collect_bounded(b"--sec-mp\r\nX_Bad: 1\r\n\r\nhi\r\n--sec-mp--\r\n", 64), Err(MultipartError::ForbiddenHeader));
        }

        #[cfg(feature = "std")] #[test] fn secure_multipart_reader_streams_and_enforces_header_policy() {
            use marbhttp_body_secure::multipart::{MultipartReadError, SecureMultipartReader};
            use std::io::{Cursor, Read};
            let (cfg, mut wire) = (SecureMultipartConfig::new(), [0u8; 512]);
            let (mut enc, mut sink) = (SecureMultipartEncoder::new(b"sec-rdr", cfg).unwrap(), SliceSink::new(&mut wire));
            enc.start_form_part(b"first", None, None, [], &mut sink).unwrap(); enc.write_body(b"ignored-rest", &mut sink).unwrap();
            enc.start_form_part(b"second", Some(b"a.bin"), Some(b"application/octet-stream"), [], &mut sink).unwrap(); enc.write_body(b"payload", &mut sink).unwrap();
            enc.finish(&mut sink).unwrap();
            let mut reader: SecureMultipartReader<_, 64> = SecureMultipartDecoder::new(b"sec-rdr", cfg).unwrap().into_reader(Cursor::new(sink.as_slice().to_vec()));
            { let f1 = reader.next_field().unwrap().unwrap(); assert_eq!(f1.name_str(), Some("first")); }
            { let mut f2 = reader.next_field().unwrap().unwrap(); let mut out = Vec::new(); f2.read_to_end(&mut out).unwrap(); assert_eq!((f2.name_str(), f2.filename_str(), out.as_slice()), (Some("second"), Some("a.bin"), b"payload".as_slice())); }
            assert!(reader.next_field().unwrap().is_none());
            let bad_wire = b"--sec-rdr\r\nX_Evil: 1\r\n\r\nhi\r\n--sec-rdr--\r\n";
            let mut bad_reader: SecureMultipartReader<_, 64> = SecureMultipartDecoder::new(b"sec-rdr", cfg).unwrap().into_reader(Cursor::new(bad_wire.as_slice()));
            assert!(matches!(bad_reader.next_field(), Err(MultipartReadError::Multipart(MultipartError::ForbiddenHeader))));
            let mut tiny_reader: SecureMultipartReader<_, 4> = SecureMultipartDecoder::new(b"sec-rdr", cfg).unwrap().into_reader(Cursor::new(sink.as_slice().to_vec()));
            { let mut f1 = tiny_reader.next_field().unwrap().unwrap(); assert_eq!(f1.name_str(), Some("first")); assert_eq!(f1.text().unwrap(), "ignored-rest"); }
            { let mut f2 = tiny_reader.next_field().unwrap().unwrap(); assert_eq!((f2.name_str(), f2.filename_str()), (Some("second"), Some("a.bin"))); assert_eq!(f2.text().unwrap(), "payload"); }
            assert!(tiny_reader.next_field().unwrap().is_none());
            let mut bad_tiny: SecureMultipartReader<_, 4> = SecureMultipartDecoder::new(b"sec-rdr", cfg).unwrap().into_reader(Cursor::new(bad_wire.as_slice()));
            assert!(matches!(bad_tiny.next_field(), Err(MultipartReadError::Multipart(MultipartError::ForbiddenHeader))));
        }

        #[cfg(feature = "alloc")] #[test] fn bounded_vec_sink_reexport() {
            use marbhttp_body_secure::BoundedVecSink;
            use marbhttp_header_secure::ByteSink;
            let mut buf = Vec::new();
            let mut sink = BoundedVecSink::new(&mut buf, 16);
            sink.try_extend_from_slice(b"secure").unwrap(); assert_eq!(sink.as_slice(), b"secure");
        }

        #[test] fn secure_multipart_from_content_type_and_utf8_encoder_roundtrip() {
            use super::mp_common::drive_secure_dec;
            use marbhttp_body_secure::multipart::{SecureMultipartDecoder, SecureMultipartEncoder};
            use marbhttp_body_secure::SliceSink;
            let (ct, cfg) = (b"multipart/form-data; boundary=\"sec-utf8-bnd\"", SecureMultipartConfig::new());
            assert_eq!((SecureMultipartDecoder::from_content_type(b"text/plain; boundary=a", cfg).unwrap_err(), SecureMultipartDecoder::from_content_type(b"multipart/form-data; boundary=a; boundary=b", cfg).unwrap_err()), (MultipartError::InvalidBoundary, MultipartError::InvalidBoundary));
            let (mut enc, mut buf) = (SecureMultipartEncoder::new(b"sec-utf8-bnd", cfg).unwrap(), [0u8; 1024]);
            let mut sink = SliceSink::new(&mut buf);
            assert_eq!((enc.start_form_part_utf8(b"file", Some("ok.txt"), None, [(b"X_Bad".as_slice(), b"1".as_slice())], &mut sink), sink.as_slice().len()), (Err(MultipartError::ForbiddenHeader), 0));
            let orig = "secure-café-2026.txt";
            enc.start_form_part_utf8(b"file", Some(orig), Some(b"text/plain"), [(b"X-Safe".as_slice(), b"yes".as_slice())], &mut sink).unwrap(); enc.write_body(b"payload", &mut sink).unwrap(); enc.finish(&mut sink).unwrap();
            let mut dec = SecureMultipartDecoder::from_content_type(ct, cfg).unwrap();
            assert_eq!(dec.boundary(), b"sec-utf8-bnd");
            let parts = drive_secure_dec(&mut dec, sink.as_slice(), usize::MAX).unwrap();
            let cd_val = parts[0].0.iter().find(|(n, _)| n.eq_ignore_ascii_case(b"Content-Disposition")).unwrap().1.as_slice();
            assert_eq!((parts[0].1.as_slice(), parse_content_disposition(cd_val).unwrap().resolved_filename(&mut [0u8; 64]).unwrap()), (b"payload".as_slice(), Some(orig)));
        }

        #[test] fn secure_multipart_rules_encoder_ergonomics_packing_and_controls() {
            use super::mp_common::{drive_secure_dec, drive_secure_with_rules};
            use marbhttp_body_secure::multipart::{FieldRule, FormPartSpec, MultipartFieldRules, SecureMultipartDecoder, SecureMultipartEncoder};
            use marbhttp_body_secure::SliceSink;
            assert!(core::mem::size_of::<SecureMultipartDecoder>() <= core::mem::size_of::<marbhttp_body::multipart::MultipartDecoder>() + 16);
            let mp_cfg = SecureMultipartConfig::new().with_max_header_name(64).with_strict_no_underscores(false);
            let mp_dec = SecureMultipartDecoder::new(b"b", mp_cfg).unwrap();
            assert_eq!((mp_dec.secure_config(), mp_dec.config()), (mp_cfg, mp_cfg.inner));
            let (bnd, mut ct_buf, mut wire_buf) = (b"sec-bnd-1", [0u8; 128], [0u8; 256]);
            let (mut enc, mut ct) = (SecureMultipartEncoder::new(bnd, SecureMultipartConfig::new()).unwrap(), SliceSink::new(&mut ct_buf));
            assert_eq!((enc.write_content_type(&mut ct).unwrap(), ct.as_slice()), (enc.content_type_len(), b"multipart/form-data; boundary=sec-bnd-1".as_slice()));
            let wire_len = SecureMultipartEncoder::form_data_wire_len(bnd, &[FormPartSpec::new(b"doc", 4).with_filename(b"a\"b.txt")]).unwrap();
            let mut wire_sink = SliceSink::new(&mut wire_buf);
            enc.start_form_part_escaped(b"doc", Some(b"a\"b.txt"), None, [], &mut wire_sink).unwrap(); enc.write_body(b"data", &mut wire_sink).unwrap(); enc.finish(&mut wire_sink).unwrap();
            let wire = wire_sink.as_slice();
            assert_eq!(wire.len() as u64, wire_len);
            let rules = [FieldRule::new(b"doc").with_max_body(3)];
            assert_eq!(drive_secure_with_rules(&mut SecureMultipartDecoder::new(bnd, SecureMultipartConfig::new()).unwrap(), wire, &MultipartFieldRules::allowlist(&rules)), Err(MultipartError::PartBodyTooLarge));
            let (bnd2, body) = (b"----SecBoundary12345", b"{\"k\":\"v\"}\r\n".repeat(4000));
            let wire2 = [b"--".as_slice(), bnd2, b"\r\nContent-Disposition: form-data; name=\"d\"\r\n\r\n", &body, b"\r\n--", bnd2, b"--\r\n"].concat();
            let mut mdec = SecureMultipartDecoder::new(bnd2, SecureMultipartConfig::new()).unwrap();
            let parts = drive_secure_dec(&mut mdec, &wire2, usize::MAX).unwrap();
            assert!(mdec.is_done() && parts[0].1 == body);
            for bad in ["a\0b.txt", "a\tb.txt", "a\rb.txt", "a\nb.txt", "a\x7fb.txt"] {
                let (mut enc2, mut buf) = (SecureMultipartEncoder::new(b"bnd", SecureMultipartConfig::new()).unwrap(), [0u8; 256]);
                assert_eq!(enc2.start_form_part_utf8(b"f", Some(bad), None, [], &mut SliceSink::new(&mut buf)), Err(MultipartError::InvalidField));
            }
            let (long_utf8, mut big_buf, mut tiny_buf) = (format!("{}\"q\"\\{}", "€".repeat(30), "x".repeat(48)), [0u8; 2048], [0u8; 96]);
            let (mut big_sink, mut enc_utf8) = (SliceSink::new(&mut big_buf), SecureMultipartEncoder::new(b"sec-u8", SecureMultipartConfig::new()).unwrap());
            enc_utf8.start_form_part_utf8(b"doc", Some(&long_utf8), Some(b"text/plain"), [], &mut big_sink).unwrap(); enc_utf8.write_body(b"ok", &mut big_sink).unwrap(); enc_utf8.finish(&mut big_sink).unwrap();
            let parts_u8 = drive_secure_dec(&mut SecureMultipartDecoder::new(b"sec-u8", SecureMultipartConfig::new()).unwrap(), big_sink.as_slice(), usize::MAX).unwrap();
            let cd_u8 = parts_u8[0].0.iter().find(|(n, _)| n.eq_ignore_ascii_case(b"Content-Disposition")).unwrap().1.as_slice();
            assert_eq!(parse_content_disposition(cd_u8).unwrap().resolved_filename(&mut [0u8; 256]).unwrap(), Some(long_utf8.as_str()));
            let (mut tiny_sink, mut enc_ovf) = (SliceSink::new(&mut tiny_buf), SecureMultipartEncoder::new(b"sec-u8", SecureMultipartConfig::new()).unwrap());
            assert_eq!((enc_ovf.start_form_part_utf8(b"doc", Some(&long_utf8), None, [], &mut tiny_sink), tiny_sink.as_slice().len(), enc_ovf.wire_written()), (Err(MultipartError::SinkOverflow), 0, 0));
        }

        #[cfg(feature = "std")] #[test] fn secure_multipart_writer_roundtrip_and_forbidden_header_policy() {
            use marbhttp_body_secure::{MultipartWriteError, SecureMultipartReader, SecureMultipartWriter};
            use std::io::{self, Cursor, Write};

            let mut mw: SecureMultipartWriter<Vec<u8>> = SecureMultipartEncoder::new(b"sec-stream", SecureMultipartConfig::new()).unwrap().into_writer(Vec::new());
            assert_eq!(mw.content_type(), "multipart/form-data; boundary=sec-stream");
            // Underscore header rejected by SecureMultipartConfig default policy.
            let err = mw.start_form_part(b"bad", None, None, [(b"X_Bad".as_slice(), b"1".as_slice())]).unwrap_err();
            assert!(matches!(err, MultipartWriteError::Multipart(MultipartError::ForbiddenHeader)));

            mw.write_form_field(b"note", b"hello").unwrap();
            {
                let mut part = mw.start_form_part(b"file", Some(b"a.bin"), Some(b"application/octet-stream"), [(b"X-Good".as_slice(), b"ok".as_slice())]).unwrap();
                io::copy(&mut Cursor::new(b"streamed-bytes".as_slice()), &mut part).unwrap();
                part.flush().unwrap();
            }
            let wire = mw.finish().unwrap();

            let mut mr: SecureMultipartReader<_> = SecureMultipartReader::from_boundary(Cursor::new(wire), b"sec-stream", SecureMultipartConfig::new()).unwrap();
            let mut f1 = mr.next_field().unwrap().unwrap();
            assert_eq!(f1.name(), Some(b"note".as_slice()));
            assert_eq!(f1.text().unwrap(), "hello");
            let mut f2 = mr.next_field().unwrap().unwrap();
            assert_eq!((f2.name(), f2.filename()), (Some(b"file".as_slice()), Some(b"a.bin".as_slice())));
            assert_eq!(f2.bytes().unwrap().as_slice(), b"streamed-bytes".as_slice());
            assert!(mr.next_field().unwrap().is_none());
        }

        #[test] fn secure_multipart_max_header_name_overscan_cap_full_and_split() {
            use crate::mp_common::drive_secure_dec;
            use marbhttp_body_secure::SecureMultipartDecoder;
            // Default SecureMultipartConfig caps header names at 256 bytes.
            // Feed a 4 KiB header name without ':' or CRLF and verify immediate ForbiddenHeader rejection.
            let bnd = b"capbnd";
            let mut wire = Vec::from(&b"--capbnd\r\n"[..]);
            wire.extend(core::iter::repeat_n(b'a', 4096));
            let mut dec = SecureMultipartDecoder::new(bnd, SecureMultipartConfig::new()).unwrap();
            assert_eq!(drive_secure_dec(&mut dec, &wire, usize::MAX), Err(MultipartError::ForbiddenHeader));

            // Split-buffer streaming should also reject as soon as >256 name bytes are seen.
            let mut dec_split = SecureMultipartDecoder::new(bnd, SecureMultipartConfig::new()).unwrap();
            assert_eq!(drive_secure_dec(&mut dec_split, &wire, 64), Err(MultipartError::ForbiddenHeader));

            // Exact 256-byte header name is accepted when within line limit.
            let mut ok_wire = Vec::from(&b"--capbnd\r\n"[..]);
            ok_wire.extend(core::iter::repeat_n(b'x', 256));
            ok_wire.extend_from_slice(b": ok\r\n\r\nbody\r\n--capbnd--\r\n");
            let mut dec_ok = SecureMultipartDecoder::new(bnd, SecureMultipartConfig::new()).unwrap();
            let parts = drive_secure_dec(&mut dec_ok, &ok_wire, usize::MAX).unwrap();
            assert_eq!((parts.len(), parts[0].1.as_slice()), (1, b"body".as_slice()));
        }
    }
}
