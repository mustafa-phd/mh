use marbhttp_body::multipart::{parse_content_disposition, ContentDisposition, MultipartConfig, MultipartDecoder, MultipartEncoder, MultipartError, MultipartStep};
use marbhttp_body::{ByteSink, SinkOverflow, SliceSink};

type DecodedPart = (Vec<(Vec<u8>, Vec<u8>, bool)>, Vec<u8>);

fn drive_chunks(boundary: &[u8], wire: &[u8], cfg: MultipartConfig, chunk: usize) -> Result<Vec<DecodedPart>, MultipartError> {
    let mut dec = MultipartDecoder::new(boundary, cfg)?;
    let (mut cur, mut avail) = (0usize, chunk.min(wire.len()));
    let (mut parts, mut hdrs, mut body, mut in_part) = (Vec::new(), Vec::new(), Vec::new(), false);
    loop {
        match dec.step(&wire[cur..avail])? {
            MultipartStep::PartStart { consumed } => {
                assert!(!in_part);
                in_part = true;
                cur += consumed;
            }
            MultipartStep::Header { name, value, consumed } => {
                assert!(in_part);
                hdrs.push((name.to_vec(), value.to_vec(), dec.last_header_has_underscore()));
                cur += consumed;
            }
            MultipartStep::HeadersEnd { consumed } => {
                assert!(in_part);
                cur += consumed;
            }
            MultipartStep::Body { data, consumed } => {
                assert!(in_part);
                body.extend_from_slice(data);
                cur += consumed;
            }
            MultipartStep::PartEnd { consumed } => {
                assert!(in_part);
                parts.push((core::mem::take(&mut hdrs), core::mem::take(&mut body)));
                in_part = false;
                cur += consumed;
            }
            MultipartStep::Done { consumed } => {
                cur += consumed;
                avail = avail.max(cur);
                if avail >= wire.len() && cur >= wire.len() {
                    dec.finish_eof()?;
                    return Ok(parts);
                }
                avail = avail.saturating_add(chunk).min(wire.len());
            }
            MultipartStep::Incomplete { consumed } => {
                cur += consumed;
                avail = avail.max(cur);
                if consumed == 0 {
                    if avail >= wire.len() {
                        dec.finish_eof()?;
                        return Ok(parts);
                    }
                    avail = avail.saturating_add(chunk).min(wire.len());
                }
            }
        }
        avail = avail.max(cur);
    }
}

#[test]
fn fragmented_one_byte_header_upload_linear_and_exact() {
    let boundary = b"guard-bnd-linear";
    let long_val = vec![b'v'; 7_500];
    let mut wire = Vec::with_capacity(8_192);
    wire.extend_from_slice(b"--guard-bnd-linear\r\n");
    wire.extend_from_slice(b"X-Long-Header: ");
    wire.extend_from_slice(&long_val);
    wire.extend_from_slice(b"\r\nX_With_Underscore: ok\r\n\r\nhello payload\r\n--guard-bnd-linear--\r\n");

    let cfg = MultipartConfig::new().with_max_part_header_line(8_000).with_max_header_bytes_per_part(16_384);
    let parts = drive_chunks(boundary, &wire, cfg, 1).unwrap();
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0].0.len(), 2);
    assert_eq!(parts[0].0[0], (b"X-Long-Header".to_vec(), long_val, false));
    assert_eq!(parts[0].0[1], (b"X_With_Underscore".to_vec(), b"ok".to_vec(), true));
    assert_eq!(parts[0].1, b"hello payload");

    // Exact max_part_header_line boundary: line length == limit passes, limit + 1 fails.
    let exact_wire = b"--b\r\nX-A: 12345\r\n\r\nok\r\n--b--\r\n";
    let exact = drive_chunks(b"b", exact_wire, MultipartConfig::new().with_max_part_header_line(10), 1).unwrap();
    assert_eq!(exact[0].0[0], (b"X-A".to_vec(), b"12345".to_vec(), false));
    assert_eq!(drive_chunks(b"b", b"--b\r\nX-A: 123456\r\n\r\nok\r\n--b--\r\n", MultipartConfig::new().with_max_part_header_line(10), 1), Err(MultipartError::HeaderLineTooLong));
}

#[test]
fn part_header_value_control_bytes_rejected_and_htab_allowed() {
    for ctl in [0x00u8, 0x01, 0x0B, 0x0C, 0x1F, 0x7F] {
        let mut wire = Vec::new();
        wire.extend_from_slice(b"--b\r\nX-Test: a");
        wire.push(ctl);
        wire.extend_from_slice(b"b\r\n\r\nok\r\n--b--\r\n");
        for chunk in [1usize, usize::MAX] {
            assert_eq!(drive_chunks(b"b", &wire, MultipartConfig::new(), chunk), Err(MultipartError::ForbiddenHeader), "expected ForbiddenHeader for ctl=0x{ctl:02x} chunk={chunk}");
        }
    }

    // Bare CR inside header value is malformed.
    for chunk in [1usize, usize::MAX] {
        assert_eq!(drive_chunks(b"b", b"--b\r\nX-Test: a\rb\r\n\r\nok\r\n--b--\r\n", MultipartConfig::new(), chunk), Err(MultipartError::MalformedHeader));
    }

    // HTAB (0x09) is allowed inside header values and trimmed at OWS edges per RFC 9110.
    let tab_wire = b"--b\r\nX-Tab: \t hello\tworld \t\r\n\r\nbody\r\n--b--\r\n";
    for chunk in [1usize, usize::MAX] {
        let parts = drive_chunks(b"b", tab_wire, MultipartConfig::new(), chunk).unwrap();
        assert_eq!(parts[0].0[0], (b"X-Tab".to_vec(), b"hello\tworld".to_vec(), false));
        assert_eq!(parts[0].1, b"body");
    }
}

#[test]
fn content_disposition_filename_ext_rfc5987_validation() {
    // Valid unquoted RFC 5987 / RFC 8187 ext-values.
    let cd1 = parse_content_disposition(b"form-data; name=\"f\"; filename*=UTF-8''hello%20world.txt").unwrap();
    assert_eq!(cd1, ContentDisposition { disposition_type: b"form-data", name: Some(b"f"), filename: None, filename_ext: Some(b"UTF-8''hello%20world.txt") });
    let cd2 = parse_content_disposition(b"attachment; filename*=utf-8'en-US'report%2D2026%2Epdf").unwrap();
    assert_eq!(cd2.filename_ext, Some(b"utf-8'en-US'report%2D2026%2Epdf".as_slice()));

    // Rejected: quoted filename*, invalid percent-encoding, missing charset/quotes, illegal chars.
    for bad in [
        b"form-data; filename*=\"UTF-8''hello%20world.txt\"".as_slice(),
        b"form-data; filename*=\"garbage\"",
        b"form-data; filename*=UTF-8''bad%2G.txt",
        b"form-data; filename*=UTF-8''truncated%2",
        b"form-data; filename*=UTF-8''dangling%",
        b"form-data; filename*=''missing-charset.txt",
        b"form-data; filename*=UTF-8'only-one-quote.txt",
        b"form-data; filename*=UTF-8'-badlang'a.txt",
        b"form-data; filename*=UTF-8'badlang-'a.txt",
        b"form-data; filename*=UTF-8''unencoded space.txt",
        b"form-data; filename*=UTF-8''extra'quote.txt",
        b"form-data; filename*=BAD/CHARSET''a.txt",
    ] {
        assert_eq!(parse_content_disposition(bad), Err(MultipartError::InvalidContentDisposition), "expected err for {bad:?}");
    }
}

struct CountingSink<'a> {
    inner: SliceSink<'a>,
    writes: usize,
}

impl<'a> ByteSink for CountingSink<'a> {
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        self.writes += 1;
        self.inner.try_push(byte)
    }
    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        self.writes += 1;
        self.inner.try_extend_from_slice(bytes)
    }
    fn len(&self) -> usize {
        self.inner.len()
    }
    fn truncate(&mut self, len: usize) {
        self.inner.truncate(len)
    }
}

#[test]
fn multipart_encoder_batched_writes_and_decoder_roundtrip() {
    let boundary = b"batch-bnd-42";
    let mut enc = MultipartEncoder::new(boundary).unwrap();
    let mut buf = [0u8; 2048];
    let mut sink = CountingSink { inner: SliceSink::new(&mut buf), writes: 0 };

    // Each typical part header block flushes in a single contiguous sink write.
    enc.start_form_part(b"field", Some(b"note.txt"), Some(b"text/plain"), [(b"X-Extra".as_slice(), b"val".as_slice())], &mut sink).unwrap();
    assert_eq!(sink.writes, 1);
    enc.write_body(b"hello batched multipart", &mut sink).unwrap();
    assert_eq!(sink.writes, 2);

    // Large header (> 512B stack batch buffer) flushes cleanly and round-trips.
    let big_val = vec![b'x'; 700];
    enc.start_part([(b"X-Big".as_slice(), big_val.as_slice())], &mut sink).unwrap();
    enc.write_body(b"second part", &mut sink).unwrap();

    // Closing delimiter is a single contiguous write.
    let writes_before_finish = sink.writes;
    enc.finish(&mut sink).unwrap();
    assert_eq!(sink.writes, writes_before_finish + 1);
    assert_eq!(enc.wire_written() as usize, sink.inner.len());

    let wire = sink.inner.as_slice();
    for chunk in [1usize, 7, 64, usize::MAX] {
        let parts = drive_chunks(boundary, wire, MultipartConfig::new(), chunk).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].1, b"hello batched multipart");
        assert_eq!(parts[1].0, vec![(b"X-Big".to_vec(), big_val.clone(), false)]);
        assert_eq!(parts[1].1, b"second part");
    }

    // Atomic rollback on oversized header error after batch buffer flush.
    let mut enc2 = MultipartEncoder::new(boundary).unwrap();
    let mut small = [0u8; 1024];
    let mut small_sink = SliceSink::new(&mut small);
    assert_eq!(enc2.start_part([(b"X-Big".as_slice(), big_val.as_slice()), (b"Bad Name".as_slice(), b"1".as_slice())], &mut small_sink), Err(MultipartError::InvalidField));
    assert_eq!(small_sink.as_slice().len(), 0);
}
