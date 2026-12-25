use marbhttp_body_secure::multipart::{parse_content_disposition, MultipartError, MultipartStep, SecureMultipartConfig, SecureMultipartDecoder, SecureMultipartEncoder};
use marbhttp_body_secure::{framing_from_secure_request_headers, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, SliceSink, Step};

#[test]
fn secure_multipart_from_content_type_and_utf8_encoder_roundtrip() {
    let ct = b"multipart/form-data; boundary=\"sec-wave9g-bnd\"";
    let cfg = SecureMultipartConfig::new();

    // Invalid / duplicate / non-multipart Content-Type rejected.
    assert_eq!(SecureMultipartDecoder::from_content_type(b"text/plain; boundary=a", cfg).unwrap_err(), MultipartError::InvalidBoundary);
    assert_eq!(SecureMultipartDecoder::from_content_type(b"multipart/form-data; boundary=a; boundary=b", cfg).unwrap_err(), MultipartError::InvalidBoundary);

    // Secure encoder enforces header policy on start_form_part_utf8 atomically.
    let mut enc = SecureMultipartEncoder::new(b"sec-wave9g-bnd", cfg).unwrap();
    let mut buf = [0u8; 1024];
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!(enc.start_form_part_utf8(b"file", Some("ok.txt"), None, [(b"X_Bad".as_slice(), b"1".as_slice())], &mut sink), Err(MultipartError::ForbiddenHeader));
    assert_eq!(sink.as_slice().len(), 0);

    let orig = "secure-café-2026.txt";
    enc.start_form_part_utf8(b"file", Some(orig), Some(b"text/plain"), [(b"X-Safe".as_slice(), b"yes".as_slice())], &mut sink).unwrap();
    enc.write_body(b"payload", &mut sink).unwrap();
    enc.finish(&mut sink).unwrap();

    // Decode with SecureMultipartDecoder::from_content_type and verify strict CRLF + resolved_filename.
    let mut dec = SecureMultipartDecoder::from_content_type(ct, cfg).unwrap();
    assert_eq!(dec.boundary(), b"sec-wave9g-bnd");
    let wire = sink.as_slice();
    let (mut cur, mut cd_val, mut body) = (0usize, Vec::new(), Vec::new());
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
    assert_eq!(cur, wire.len());
    assert_eq!(body, b"payload");
    let cd = parse_content_disposition(&cd_val).unwrap();
    let mut resolved = [0u8; 64];
    assert_eq!(cd.resolved_filename(&mut resolved).unwrap(), Some(orig));
}

#[test]
fn secure_expect_417_and_keep_alive_reset_latching() {
    let cfg = SecureBodyConfig::new();

    // Unknown Expect value rejected with SecureBodyError::ExpectationFailed across all entry points.
    let bad = [(b"Host".as_slice(), b"example.com".as_slice()), (b"Content-Length".as_slice(), b"4".as_slice()), (b"Expect".as_slice(), b"unknown-token".as_slice())];
    assert_eq!(framing_from_secure_request_headers(bad, 1, &cfg), Err(SecureBodyError::ExpectationFailed));
    assert_eq!(SecureBodyDecoder::from_request_headers(bad, 1, cfg).unwrap_err(), SecureBodyError::ExpectationFailed);

    // Valid Expect: 100-continue succeeds, then reset_from_request_headers latches ExpectationFailed on invalid Expect.
    let mut dec =
        SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"example.com".as_slice()), (b"Content-Length".as_slice(), b"3".as_slice()), (b"Expect".as_slice(), b"100-continue".as_slice())], 1, cfg).unwrap();
    assert!(dec.expects_100_continue());
    assert_eq!(dec.step(b"abc"), Ok(Step::Data { data: b"abc", consumed: 3 }));
    assert!(dec.is_done());

    assert_eq!(dec.reset_from_request_headers(bad, 1), Err(SecureBodyError::ExpectationFailed));
    assert!(dec.is_errored());
    assert_eq!(dec.step(b"x"), Err(SecureBodyError::ExpectationFailed));
}

#[cfg(feature = "std")]
mod std_secure_io_tests {
    use std::io::{Cursor, ErrorKind, Read, Write};

    use marbhttp_body_secure::{Framing, SecureBodyConfig, SecureBodyDecoder, SecureBodyEncoder, SecureBodyReader};

    #[test]
    fn secure_body_writer_and_reader_roundtrip_and_forbidden_trailer_guard() {
        // SecureBodyEncoder::into_writer rejects RFC 9110 §6.5.1 forbidden trailers.
        let mut w_bad = SecureBodyEncoder::new(Framing::Chunked).into_writer(Vec::new());
        w_bad.write_all(b"hello").unwrap();
        let err = w_bad.finish_with_trailers([(b"Host".as_slice(), b"evil.com".as_slice())]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);

        // Allowed trailer round-trips through SecureBodyReader.
        let mut w_ok = SecureBodyEncoder::new(Framing::Chunked).into_writer(Vec::new());
        w_ok.write_all(b"secure ").unwrap();
        w_ok.write_all(b"stream").unwrap();
        let wire = w_ok.finish_with_trailers([(b"X-Digest".as_slice(), b"sha256=abc".as_slice())]).unwrap();

        let dec = SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::new()).unwrap();
        let mut reader = SecureBodyReader::<_, 32>::new(Cursor::new(wire), dec);
        let mut decoded = Vec::new();
        reader.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, b"secure stream");
        assert!(reader.decoder().is_done());
    }
}
