use marbhttp_body::multipart::{MultipartError, MultipartStep};
use marbhttp_body_secure::multipart::{SecureMultipartConfig, SecureMultipartDecoder, SecureMultipartEncoder};
use marbhttp_body_secure::{DrainStep, Framing, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, Step};

struct NonCloneHeaders<'a> {
    items: &'a [(&'a [u8], &'a [u8])],
    idx: usize,
}

impl<'a> Iterator for NonCloneHeaders<'a> {
    type Item = (&'a [u8], &'a [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        let item = *self.items.get(self.idx)?;
        self.idx += 1;
        Some(item)
    }
}

type DecodedPart = (Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>);

fn decode_secure_multipart_split(wire: &[u8], bnd: &[u8], cfg: SecureMultipartConfig, step_size: usize) -> Result<Vec<DecodedPart>, MultipartError> {
    let mut dec = SecureMultipartDecoder::new(bnd, cfg)?;
    let mut parts: Vec<DecodedPart> = Vec::new();
    let (mut off, mut cur_hdrs, mut cur_body) = (0usize, Vec::new(), Vec::new());
    let mut end = step_size.min(wire.len());
    loop {
        match dec.step(&wire[off..end])? {
            MultipartStep::PartStart { consumed } => {
                off += consumed;
                cur_hdrs.clear();
                cur_body.clear();
            }
            MultipartStep::Header { name, value, consumed } => {
                cur_hdrs.push((name.to_vec(), value.to_vec()));
                off += consumed;
            }
            MultipartStep::HeadersEnd { consumed } => off += consumed,
            MultipartStep::Body { data, consumed } => {
                cur_body.extend_from_slice(data);
                off += consumed;
            }
            MultipartStep::PartEnd { consumed } => {
                parts.push((core::mem::take(&mut cur_hdrs), core::mem::take(&mut cur_body)));
                off += consumed;
            }
            MultipartStep::Done { consumed } => {
                off += consumed;
                if end == wire.len() {
                    break;
                }
                end = (end + step_size).min(wire.len());
            }
            MultipartStep::Incomplete { consumed } => {
                off += consumed;
                if consumed == 0 {
                    if end == wire.len() {
                        break;
                    }
                    end = (end + step_size).min(wire.len());
                }
            }
        }
        if off > end {
            end = off;
        }
    }
    dec.finish_eof()?;
    Ok(parts)
}

#[test]
fn secure_body_decoder_interleaved_max_body_no_bypass_or_underflow() {
    let chunk = b"10\r\n0123456789abcdef\r\n";
    let mut wire = Vec::new();
    for _ in 0..4 {
        wire.extend_from_slice(chunk);
    }
    wire.extend_from_slice(b"0\r\n\r\n");

    let cfg = SecureBodyConfig::new().with_max_body(48);
    let mut dec = SecureBodyDecoder::new(Framing::Chunked, cfg).unwrap();

    let Step::Data { consumed: c1, .. } = dec.step(&wire).unwrap() else { panic!() };
    let Step::Data { consumed: c2, .. } = dec.step_with_trailers(&wire[c1..], |_| {}).unwrap() else { panic!() };
    let Step::Data { consumed: c3, .. } = dec.step(&wire[c1 + c2..]).unwrap() else { panic!() };
    assert_eq!(dec.total_decoded(), 48);
    assert_eq!(dec.step(&wire[c1 + c2 + c3..]), Err(SecureBodyError::BodyTooLarge));
    assert!(dec.is_errored());
    assert_eq!(dec.finish_eof(), Err(SecureBodyError::BodyTooLarge));

    dec.reset(Framing::Chunked).unwrap();
    let d1 = dec.drain(&wire, chunk.len()).unwrap();
    assert_eq!(d1, DrainStep::LimitExceeded { consumed: chunk.len() });
    let Step::Data { consumed: a, .. } = dec.step(&wire[chunk.len()..]).unwrap() else { panic!() };
    let Step::Data { consumed: b, .. } = dec.step(&wire[chunk.len() + a..]).unwrap() else { panic!() };
    assert_eq!(dec.total_decoded(), 48);
    assert_eq!(dec.step(&wire[chunk.len() + a + b..]), Err(SecureBodyError::BodyTooLarge));
}

#[test]
fn secure_multipart_decoder_split_buffer_policy_and_latch_reset() {
    // Underscore header rejected under strict_no_underscores = true across 1B/3B/full splits.
    let us_wire = b"--bnd\r\nX_Custom: ok\r\n\r\nbody\r\n--bnd--\r\n";
    for step_sz in [1, 3, us_wire.len()] {
        assert_eq!(decode_secure_multipart_split(us_wire, b"bnd", SecureMultipartConfig::new(), step_sz), Err(MultipartError::ForbiddenHeader));
    }
    // Allowed when strict_no_underscores = false for non-obfuscated header.
    let relaxed = SecureMultipartConfig::new().with_strict_no_underscores(false);
    for step_sz in [1, 3, us_wire.len()] {
        let parts = decode_secure_multipart_split(us_wire, b"bnd", relaxed, step_sz).unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].0, vec![(b"X_Custom".to_vec(), b"ok".to_vec())]);
        assert_eq!(parts[0].1, b"body");
    }

    // Obfuscated framing headers ALWAYS rejected even when strict_no_underscores = false.
    let obf_wire = b"--bnd\r\nContent_Length: 4\r\n\r\nbody\r\n--bnd--\r\n";
    for step_sz in [1, 3, obf_wire.len()] {
        assert_eq!(decode_secure_multipart_split(obf_wire, b"bnd", relaxed, step_sz), Err(MultipartError::ForbiddenHeader));
    }

    // Control characters and oversized header names rejected.
    let ctl_wire = b"--bnd\r\nX-Ctl: a\x7fb\r\n\r\nbody\r\n--bnd--\r\n";
    for step_sz in [1, 3, ctl_wire.len()] {
        assert_eq!(decode_secure_multipart_split(ctl_wire, b"bnd", SecureMultipartConfig::new(), step_sz), Err(MultipartError::ForbiddenHeader));
    }
    let long_name_cfg = SecureMultipartConfig::new().with_max_header_name(4);
    let long_wire = b"--bnd\r\nX-Long: ok\r\n\r\nbody\r\n--bnd--\r\n";
    assert_eq!(decode_secure_multipart_split(long_wire, b"bnd", long_name_cfg, 3), Err(MultipartError::ForbiddenHeader));

    // Error stays latched until reset().
    let mut dec = SecureMultipartDecoder::new(b"bnd", SecureMultipartConfig::new()).unwrap();
    let MultipartStep::PartStart { consumed } = dec.step(us_wire).unwrap() else { panic!() };
    assert_eq!(dec.step(&us_wire[consumed..]), Err(MultipartError::ForbiddenHeader));
    assert_eq!(dec.step(&us_wire[consumed..]), Err(MultipartError::ForbiddenHeader));
    assert_eq!(dec.finish_eof(), Err(MultipartError::ForbiddenHeader));

    dec.reset();
    let ok_wire = b"--bnd\r\nContent-Type: text/plain\r\n\r\nhi\r\n--bnd--\r\n";
    let mut off = 0;
    loop {
        match dec.step(&ok_wire[off..]).unwrap() {
            MultipartStep::Done { consumed } => {
                off += consumed;
                break;
            }
            MultipartStep::PartStart { consumed } | MultipartStep::Header { consumed, .. } | MultipartStep::HeadersEnd { consumed } | MultipartStep::Body { consumed, .. } | MultipartStep::PartEnd { consumed } => {
                off += consumed
            }
            MultipartStep::Incomplete { .. } => panic!("unexpected incomplete"),
        }
    }
    assert_eq!(off, ok_wire.len());
    dec.finish_eof().unwrap();
}

#[test]
fn secure_multipart_encoder_single_pass_non_clone_and_duplicate_rejection() {
    let mut enc = SecureMultipartEncoder::new(b"bnd", SecureMultipartConfig::new()).unwrap();
    let mut out = Vec::new();

    // Works with a non-Clone iterator for start_part and start_form_part.
    let hdrs = [(b"Content-Type".as_slice(), b"text/plain".as_slice())];
    enc.start_part(NonCloneHeaders { items: &hdrs, idx: 0 }, &mut out).unwrap();
    enc.write_body(b"hello", &mut out).unwrap();

    let extra = [(b"X-Note".as_slice(), b"ok".as_slice())];
    enc.start_form_part(b"file", Some(b"a.txt"), Some(b"application/octet-stream"), NonCloneHeaders { items: &extra, idx: 0 }, &mut out).unwrap();
    enc.write_body(b"world", &mut out).unwrap();

    // Policy error on non-Clone iterator rolls back atomically.
    let before_len = out.len();
    let before_wire = enc.wire_written();
    let bad_hdrs = [(b"X-Ok".as_slice(), b"1".as_slice()), (b"X_Bad".as_slice(), b"2".as_slice())];
    assert_eq!(enc.start_part(NonCloneHeaders { items: &bad_hdrs, idx: 0 }, &mut out), Err(MultipartError::ForbiddenHeader));
    assert_eq!(out.len(), before_len);
    assert_eq!(enc.wire_written(), before_wire);

    // Duplicate Content-Disposition / Content-Type rejected atomically.
    let dup_cd = [(b"Content-Disposition".as_slice(), b"form-data; name=\"x\"".as_slice())];
    assert_eq!(enc.start_form_part(b"f", None, None, NonCloneHeaders { items: &dup_cd, idx: 0 }, &mut out), Err(MultipartError::InvalidField));
    assert_eq!(out.len(), before_len);

    let dup_ct = [(b"content-type".as_slice(), b"text/html".as_slice())];
    assert_eq!(enc.start_form_part(b"f", None, Some(b"text/plain"), NonCloneHeaders { items: &dup_ct, idx: 0 }, &mut out), Err(MultipartError::InvalidField));
    assert_eq!(out.len(), before_len);

    enc.finish(&mut out).unwrap();
    let parts = decode_secure_multipart_split(&out, b"bnd", SecureMultipartConfig::new(), 5).unwrap();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].1, b"hello");
    assert_eq!(parts[1].1, b"world");

    // byteranges_wire_len matches actual encoded output.
    let ranges = [(0u64, 4u64), (10u64, 15u64)];
    let expected = SecureMultipartEncoder::byteranges_wire_len(b"rng", b"text/plain", 100, &ranges).unwrap();
    let mut renc = SecureMultipartEncoder::new(b"rng", SecureMultipartConfig::new()).unwrap();
    let mut rout = Vec::new();
    renc.start_byterange_part(b"text/plain", 0, 4, 100, &mut rout).unwrap();
    renc.write_body(b"01234", &mut rout).unwrap();
    renc.start_byterange_part(b"text/plain", 10, 15, 100, &mut rout).unwrap();
    renc.write_body(b"abcdef", &mut rout).unwrap();
    renc.finish(&mut rout).unwrap();
    assert_eq!(rout.len() as u64, expected);
}
