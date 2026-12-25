mod mp_common;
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
