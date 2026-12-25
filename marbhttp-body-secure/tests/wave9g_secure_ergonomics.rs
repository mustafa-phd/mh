use marbhttp_body_secure::multipart::{parse_content_disposition, MultipartError, MultipartStep, SecureMultipartConfig, SecureMultipartDecoder, SecureMultipartEncoder};
use marbhttp_body_secure::{framing_from_secure_request_headers, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, SliceSink, Step};
use marbhttp_header_secure::compact_items;

compact_items! {
    #[test] fn secure_multipart_from_content_type_and_utf8_encoder_roundtrip() {
        let (ct, cfg) = (b"multipart/form-data; boundary=\"sec-wave9g-bnd\"", SecureMultipartConfig::new());
        assert_eq!((SecureMultipartDecoder::from_content_type(b"text/plain; boundary=a", cfg).unwrap_err(), SecureMultipartDecoder::from_content_type(b"multipart/form-data; boundary=a; boundary=b", cfg).unwrap_err()), (MultipartError::InvalidBoundary, MultipartError::InvalidBoundary));
        let (mut enc, mut buf) = (SecureMultipartEncoder::new(b"sec-wave9g-bnd", cfg).unwrap(), [0u8; 1024]); let mut sink = SliceSink::new(&mut buf);
        assert_eq!((enc.start_form_part_utf8(b"file", Some("ok.txt"), None, [(b"X_Bad".as_slice(), b"1".as_slice())], &mut sink), sink.as_slice().len()), (Err(MultipartError::ForbiddenHeader), 0));
        let orig = "secure-café-2026.txt";
        enc.start_form_part_utf8(b"file", Some(orig), Some(b"text/plain"), [(b"X-Safe".as_slice(), b"yes".as_slice())], &mut sink).unwrap();
        enc.write_body(b"payload", &mut sink).unwrap(); enc.finish(&mut sink).unwrap();
        let mut dec = SecureMultipartDecoder::from_content_type(ct, cfg).unwrap(); assert_eq!(dec.boundary(), b"sec-wave9g-bnd");
        let (wire, mut cur, mut cd_val, mut body) = (sink.as_slice(), 0usize, Vec::new(), Vec::new());
        loop { match dec.step(&wire[cur..]).unwrap() { MultipartStep::PartStart { consumed } | MultipartStep::HeadersEnd { consumed } | MultipartStep::PartEnd { consumed } => cur += consumed, MultipartStep::Header { name, value, consumed } => { if name.eq_ignore_ascii_case(b"Content-Disposition") { cd_val = value.to_vec(); } cur += consumed; } MultipartStep::Body { data, consumed } => { body.extend_from_slice(data); cur += consumed; } MultipartStep::Done { consumed } => { cur += consumed; break; } MultipartStep::Incomplete { .. } => panic!("unexpected incomplete") } }
        assert_eq!((cur, body.as_slice(), parse_content_disposition(&cd_val).unwrap().resolved_filename(&mut [0u8; 64]).unwrap()), (wire.len(), b"payload".as_slice(), Some(orig)));
    }

    #[test] fn secure_expect_417_and_keep_alive_reset_latching() {
        let cfg = SecureBodyConfig::new();
        let bad = [(b"Host".as_slice(), b"example.com".as_slice()), (b"Content-Length".as_slice(), b"4".as_slice()), (b"Expect".as_slice(), b"unknown-token".as_slice())];
        assert_eq!((framing_from_secure_request_headers(bad, 1, &cfg), SecureBodyDecoder::from_request_headers(bad, 1, cfg).unwrap_err()), (Err(SecureBodyError::ExpectationFailed), SecureBodyError::ExpectationFailed));
        let mut dec = SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"example.com".as_slice()), (b"Content-Length".as_slice(), b"3".as_slice()), (b"Expect".as_slice(), b"100-continue".as_slice())], 1, cfg).unwrap();
        assert!(dec.expects_100_continue() && dec.step(b"abc") == Ok(Step::Data { data: b"abc", consumed: 3 }) && dec.is_done());
        assert_eq!((dec.reset_from_request_headers(bad, 1), dec.is_errored(), dec.step(b"x")), (Err(SecureBodyError::ExpectationFailed), true, Err(SecureBodyError::ExpectationFailed)));
    }
}

#[cfg(feature = "std")]
mod std_secure_io_tests {
    use marbhttp_body_secure::{Framing, SecureBodyConfig, SecureBodyDecoder, SecureBodyEncoder, SecureBodyReader};
    use marbhttp_header_secure::compact_items;
    use std::io::{Cursor, ErrorKind, Read, Write};

    compact_items! {
        #[test] fn secure_body_writer_and_reader_roundtrip_and_forbidden_trailer_guard() {
            let mut w_bad = SecureBodyEncoder::new(Framing::Chunked).into_writer(Vec::new());
            w_bad.write_all(b"hello").unwrap();
            assert_eq!(w_bad.finish_with_trailers([(b"Host".as_slice(), b"evil.com".as_slice())]).unwrap_err().kind(), ErrorKind::InvalidInput);
            let mut w_ok = SecureBodyEncoder::new(Framing::Chunked).into_writer(Vec::new());
            w_ok.write_all(b"secure ").unwrap(); w_ok.write_all(b"stream").unwrap();
            let wire = w_ok.finish_with_trailers([(b"X-Digest".as_slice(), b"sha256=abc".as_slice())]).unwrap();
            let mut reader = SecureBodyReader::<_, 32>::new(Cursor::new(wire), SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::new()).unwrap());
            let mut decoded = Vec::new(); reader.read_to_end(&mut decoded).unwrap();
            assert!(decoded == b"secure stream" && reader.decoder().is_done());
        }
    }
}
