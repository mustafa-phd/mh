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
    let (mut cur, mut body) = (0usize, Vec::new());
    loop {
        match dec.step(&wire[cur..]).unwrap() {
            MultipartStep::PartStart { consumed } | MultipartStep::Header { consumed, .. } | MultipartStep::HeadersEnd { consumed } | MultipartStep::PartEnd { consumed } => cur += consumed,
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
    assert_eq!(body, b"secure payload");
    assert_eq!(dec.part_count(), 1);
    assert_eq!(dec.total_body_bytes(), 14);
    assert!(dec.is_done());
    assert_eq!(dec.finish_eof(), Ok(()));
}
