use marbhttp_body::multipart::{decode_rfc8187_utf8, extract_multipart_boundary, parse_content_disposition, unescape_quoted_string, MultipartConfig, MultipartDecoder, MultipartEncoder, MultipartError, MultipartStep};
use marbhttp_body::{BodyConfig, BodyDecoder, BodyEncoder, BodyError, Framing, RequestMethod, SliceSink, Step};
use marbhttp_header_secure::{SecureMetadata, SecureOutcome, SecureResponseOutcome, Span};

#[test]
fn extract_multipart_boundary_and_from_content_type_matrix() {
    for &(ct, expected) in &[
        (b"multipart/form-data; boundary=abc123".as_slice(), b"abc123".as_slice()),
        (b"MULTIPART/FORM-DATA; BOUNDARY=\"quoted-bnd\"", b"quoted-bnd"),
        (b"multipart/mixed; charset=utf-8; boundary=\"a-b_c\"; foo=bar", b"a-b_c"),
        (b"multipart/byteranges; boundary=\"----WebKitFormBoundary'()+_,-./:=?\"", b"----WebKitFormBoundary'()+_,-./:=?"),
        (b"multipart/form-data; boundary=\"a b\"", b"a b"),
        (b"multipart/form-data;\t boundary=\"x\"", b"x"),
    ] {
        assert_eq!(extract_multipart_boundary(ct, 70).unwrap(), expected);
        assert_eq!(MultipartDecoder::from_content_type(ct, MultipartConfig::new()).unwrap().boundary(), expected);
    }
    let escaped_ct = b"multipart/form-data; boundary=\"a\\-b\"";
    assert_eq!(extract_multipart_boundary(escaped_ct, 70), Err(MultipartError::InvalidBoundary));
    assert_eq!(MultipartDecoder::from_content_type(escaped_ct, MultipartConfig::new()).unwrap().boundary(), b"a-b");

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
    assert_eq!((unescape_quoted_string(b"dangling\\", &mut out), unescape_quoted_string(b"abcdef", &mut small)), (Err(MultipartError::InvalidContentDisposition), Err(MultipartError::SinkOverflow)));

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
    let ct = b"multipart/form-data; boundary=\"wave9g-utf8-bnd\"";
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
    assert!(cd.name == Some(b"upload".as_slice()) && cd.filename.is_some() && cd.filename_ext.is_some());
    assert_eq!(cd.resolved_filename(&mut resolved).unwrap(), Some(orig_name));
}

#[test]
fn expect_417_and_keep_alive_reset_ergonomics() {
    let cfg = BodyConfig::new();
    for bad_expect in [b"".as_slice(), b"   ", b"200-ok", b"100-continue, unknown", b"100-continue; foo=bar"] {
        assert_eq!(BodyDecoder::from_request_headers([(b"Content-Length".as_slice(), b"5".as_slice()), (b"Expect", bad_expect)], 1, cfg).unwrap_err(), BodyError::ExpectationFailed);
    }
    let mut dec = BodyDecoder::from_request_headers([(b"Content-Length".as_slice(), b"5".as_slice()), (b"Expect", b"100-Continue")], 1, cfg).unwrap();
    assert!(dec.expects_100_continue() && dec.needs_100_continue());
    assert_eq!(dec.step(b"hello"), Ok(Step::Data { data: b"hello", consumed: 5 }));
    assert!(dec.is_done());
    assert!(!BodyDecoder::from_request_headers([(b"Content-Length".as_slice(), b"2".as_slice()), (b"Expect", b"100-continue")], 0, cfg).unwrap().expects_100_continue());

    dec.reset_with_keep_alive_and_expect(Framing::ContentLength(3), true, false).unwrap();
    assert!(!dec.expects_100_continue() && !dec.can_keep_alive());
    assert_eq!(dec.step(b"abc"), Ok(Step::Data { data: b"abc", consumed: 3 }));
    assert!(dec.is_done() && dec.can_keep_alive());

    dec.reset_from_request_headers([(b"Content-Length".as_slice(), b"2".as_slice()), (b"Expect", b"100-continue")], 1).unwrap();
    assert!(dec.expects_100_continue() && dec.step(b"hi") == Ok(Step::Data { data: b"hi", consumed: 2 }));
    assert_eq!(dec.reset_from_request_headers([(b"Expect".as_slice(), b"bogus".as_slice())], 1), Err(BodyError::ExpectationFailed));
    assert!(dec.is_errored() && dec.step(b"x") == Err(BodyError::ExpectationFailed));

    dec.reset_from_response_headers([(b"Content-Length".as_slice(), b"4".as_slice())], 1, 200, RequestMethod::Other).unwrap();
    assert!(!dec.expects_100_continue() && !dec.is_errored() && dec.step(b"done") == Ok(Step::Data { data: b"done", consumed: 4 }) && dec.is_done());

    let mut req_out = SecureOutcome::_from_meta(0, Span::default(), Span::default(), 1, 0, SecureMetadata::_new(Some(3), false, None, None, false, Default::default()));
    req_out.expect_100_continue = true;
    dec.reset_from_secure_outcome(&req_out).unwrap();
    assert!(dec.expects_100_continue() && dec.step(b"xyz") == Ok(Step::Data { data: b"xyz", consumed: 3 }));
    let resp_out = SecureResponseOutcome::_from_meta(0, 1, 200, Span::default(), 0, SecureMetadata::_new(Some(2), false, None, None, false, Default::default()));
    dec.reset_from_secure_response_outcome(&resp_out, RequestMethod::Other).unwrap();
    assert!(!dec.expects_100_continue() && dec.step(b"ok") == Ok(Step::Data { data: b"ok", consumed: 2 }));
}

#[test]
fn vectored_chunk_write_into_edges() {
    let mut enc = BodyEncoder::new(Framing::Chunked);
    let mut chunk = enc.frame_chunk(b"hello").unwrap();
    let (mut small, mut exact, mut rem, mut fin_buf) = ([0u8; 9], [0u8; 10], [0u8; 16], [0u8; 32]);
    assert_eq!((chunk.wire_len(), chunk.write_into(&mut small), chunk.wire_len()), (10, None, 10));
    assert_eq!((chunk.write_into(&mut exact), exact.as_slice()), (Some(10), b"5\r\nhello\r\n".as_slice()));
    chunk.advance(4);
    assert_eq!((chunk.write_into(&mut rem), &rem[..6]), (Some(6), b"ello\r\n".as_slice()));
    let n = enc.frame_final_chunk(b"end").unwrap().write_into(&mut fin_buf).unwrap();
    assert_eq!(&fin_buf[..n], b"3\r\nend\r\n0\r\n\r\n");
}

#[cfg(feature = "std")]
mod std_io_tests {
    use std::io::{self, Cursor, ErrorKind, Read, Write};

    use marbhttp_body::{BodyConfig, BodyDecoder, BodyEncoder, BodyReader, BodyWriter, Framing};

    struct ShortWriter {
        out: Vec<u8>,
        max_write: usize,
    }

    impl Write for ShortWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let n = buf.len().min(self.max_write);
            self.out.extend_from_slice(&buf[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn body_reader_chunked_cl_close_delimited_pipelining_and_tiny_reads() {
        let wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trl: 1\r\n\r\nGET /next HTTP/1.1\r\n";
        let dec = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
        let mut reader = BodyReader::<_, _, 64>::new(Cursor::new(&wire[..]), dec);
        let mut out = Vec::new();
        let mut small = [0u8; 2];
        loop {
            let n = reader.read(&mut small).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&small[..n]);
        }
        assert_eq!(out, b"hello world");
        assert!(reader.decoder().is_done());
        assert_eq!(reader.buffered(), b"GET /next HTTP/1.1\r\n");

        let dec_cl = BodyDecoder::new(Framing::ContentLength(10), BodyConfig::new()).unwrap();
        let mut r_cl = BodyReader::<_, _, 32>::new(Cursor::new(b"short".as_slice()), dec_cl);
        let mut tmp = Vec::new();
        let err = r_cl.read_to_end(&mut tmp).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert_eq!(tmp, b"short");

        let dec_cd = BodyDecoder::new(Framing::CloseDelimited, BodyConfig::new()).unwrap();
        let mut r_cd = BodyReader::<_, _, 16>::new(Cursor::new(b"until-eof".as_slice()), dec_cd);
        let mut cd_out = Vec::new();
        r_cd.read_to_end(&mut cd_out).unwrap();
        assert_eq!(cd_out, b"until-eof");
    }

    #[test]
    fn body_writer_chunked_cl_short_writes_and_trailers() {
        let sw = ShortWriter { out: Vec::new(), max_write: 3 };
        let mut w = BodyWriter::new(sw, BodyEncoder::new(Framing::Chunked));
        w.write_all(b"hello").unwrap();
        w.write_all(b" world").unwrap();
        w.flush().unwrap();
        let sw = w.finish_with_trailers([(b"X-Digest".as_slice(), b"ok".as_slice())]).unwrap();
        assert_eq!(sw.out, b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Digest: ok\r\n\r\n");

        let mut w_cl = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::ContentLength(5)));
        w_cl.write_all(b"abc").unwrap();
        assert_eq!(w_cl.write(b"def").unwrap_err().kind(), ErrorKind::InvalidInput);
        let mut w_cl2 = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::ContentLength(5)));
        w_cl2.write_all(b"abc").unwrap();
        assert_eq!(w_cl2.finish().unwrap_err().kind(), ErrorKind::InvalidInput);

        let mut w_ok = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::ContentLength(5)));
        w_ok.write_all(b"hello").unwrap();
        assert_eq!(w_ok.finish().unwrap(), b"hello");
    }
}
