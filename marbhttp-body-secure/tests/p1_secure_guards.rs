mod mp_common;
use marbhttp_body::multipart::{MultipartError, MultipartStep};
use marbhttp_body_secure::multipart::{SecureMultipartConfig, SecureMultipartDecoder, SecureMultipartEncoder};
use marbhttp_body_secure::{DrainStep, Framing, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, SliceSink, Step};
use mp_common::drive_secure_multipart;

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

fn decode_secure_multipart_split(wire: &[u8], bnd: &[u8], cfg: SecureMultipartConfig, step_size: usize) -> Result<Vec<mp_common::DecodedPart>, MultipartError> {
    drive_secure_multipart(bnd, wire, cfg, step_size)
}

#[test]
fn secure_body_decoder_interleaved_max_body_no_bypass_or_underflow() {
    let chunk = b"10\r\n0123456789abcdef\r\n";
    let wire = [chunk.repeat(4), b"0\r\n\r\n".to_vec()].concat();
    let mut dec = SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::new().with_max_body(48)).unwrap();

    let Step::Data { consumed: c1, .. } = dec.step(&wire).unwrap() else { panic!() };
    let Step::Data { consumed: c2, .. } = dec.step_with_trailers(&wire[c1..], |_| {}).unwrap() else { panic!() };
    let Step::Data { consumed: c3, .. } = dec.step(&wire[c1 + c2..]).unwrap() else { panic!() };
    assert_eq!(dec.total_decoded(), 48);
    assert_eq!(dec.step(&wire[c1 + c2 + c3..]), Err(SecureBodyError::BodyTooLarge));
    assert!(dec.is_errored() && dec.finish_eof() == Err(SecureBodyError::BodyTooLarge));

    dec.reset(Framing::Chunked).unwrap();
    assert_eq!(dec.drain(&wire, chunk.len()).unwrap(), DrainStep::LimitExceeded { consumed: chunk.len() });
    let Step::Data { consumed: a, .. } = dec.step(&wire[chunk.len()..]).unwrap() else { panic!() };
    let Step::Data { consumed: b, .. } = dec.step(&wire[chunk.len() + a..]).unwrap() else { panic!() };
    assert_eq!((dec.total_decoded(), dec.step(&wire[chunk.len() + a + b..])), (48, Err(SecureBodyError::BodyTooLarge)));
}

#[test]
fn secure_multipart_decoder_split_buffer_policy_and_latch_reset() {
    let (strict, relaxed) = (SecureMultipartConfig::new(), SecureMultipartConfig::new().with_strict_no_underscores(false));
    let (us_wire, obf_wire, ctl_wire) = (b"--bnd\r\nX_Custom: ok\r\n\r\nbody\r\n--bnd--\r\n", b"--bnd\r\nContent_Length: 4\r\n\r\nbody\r\n--bnd--\r\n", b"--bnd\r\nX-Ctl: a\x7fb\r\n\r\nbody\r\n--bnd--\r\n");
    for &(w, cfg) in &[(us_wire.as_slice(), strict), (obf_wire.as_slice(), relaxed), (ctl_wire.as_slice(), strict)] {
        for step_sz in [1, 3, w.len()] {
            assert_eq!(decode_secure_multipart_split(w, b"bnd", cfg, step_sz), Err(MultipartError::ForbiddenHeader));
        }
    }
    for step_sz in [1, 3, us_wire.len()] {
        let parts = decode_secure_multipart_split(us_wire, b"bnd", relaxed, step_sz).unwrap();
        assert_eq!((parts.len(), parts[0].0.as_slice(), parts[0].1.as_slice()), (1, &[(b"X_Custom".to_vec(), b"ok".to_vec())][..], b"body".as_slice()));
    }
    assert_eq!(decode_secure_multipart_split(b"--bnd\r\nX-Long: ok\r\n\r\nbody\r\n--bnd--\r\n", b"bnd", strict.with_max_header_name(4), 3), Err(MultipartError::ForbiddenHeader));

    let mut dec = SecureMultipartDecoder::new(b"bnd", strict).unwrap();
    let MultipartStep::PartStart { consumed } = dec.step(us_wire).unwrap() else { panic!() };
    assert_eq!((dec.step(&us_wire[consumed..]), dec.step(&us_wire[consumed..]), dec.finish_eof()), (Err(MultipartError::ForbiddenHeader), Err(MultipartError::ForbiddenHeader), Err(MultipartError::ForbiddenHeader)));

    dec.reset();
    let (ok_wire, mut off) = (b"--bnd\r\nContent-Type: text/plain\r\n\r\nhi\r\n--bnd--\r\n", 0);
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
    let (mut enc, mut buf) = (SecureMultipartEncoder::new(b"bnd", SecureMultipartConfig::new()).unwrap(), [0u8; 1024]);
    let mut out = SliceSink::new(&mut buf);
    fn nc<'a>(items: &'a [(&'a [u8], &'a [u8])]) -> NonCloneHeaders<'a> {
        NonCloneHeaders { items, idx: 0 }
    }

    enc.start_part(nc(&[(b"Content-Type".as_slice(), b"text/plain".as_slice())]), &mut out).unwrap();
    enc.write_body(b"hello", &mut out).unwrap();
    enc.start_form_part(b"file", Some(b"a.txt"), Some(b"application/octet-stream"), nc(&[(b"X-Note", b"ok")]), &mut out).unwrap();
    enc.write_body(b"world", &mut out).unwrap();

    let (before_len, before_wire) = (out.as_slice().len(), enc.wire_written());
    assert_eq!(enc.start_part(nc(&[(b"X-Ok", b"1"), (b"X_Bad", b"2")]), &mut out), Err(MultipartError::ForbiddenHeader));
    assert_eq!((out.as_slice().len(), enc.wire_written()), (before_len, before_wire));
    for (ct, hdrs) in [(None, &[(b"Content-Disposition".as_slice(), b"form-data; name=\"x\"".as_slice())][..]), (Some(b"text/plain".as_slice()), &[(b"content-type".as_slice(), b"text/html".as_slice())][..])] {
        assert_eq!(enc.start_form_part(b"f", None, ct, nc(hdrs), &mut out), Err(MultipartError::InvalidField));
        assert_eq!(out.as_slice().len(), before_len);
    }

    enc.finish(&mut out).unwrap();
    let parts = decode_secure_multipart_split(out.as_slice(), b"bnd", SecureMultipartConfig::new(), 5).unwrap();
    assert_eq!((parts.len(), parts[0].1.as_slice(), parts[1].1.as_slice()), (2, b"hello".as_slice(), b"world".as_slice()));

    let expected = SecureMultipartEncoder::byteranges_wire_len(b"rng", b"text/plain", 100, &[(0u64, 4u64), (10u64, 15u64)]).unwrap();
    let (mut renc, mut rbuf) = (SecureMultipartEncoder::new(b"rng", SecureMultipartConfig::new()).unwrap(), [0u8; 512]);
    let mut rout = SliceSink::new(&mut rbuf);
    for (s, e, body) in [(0u64, 4u64, b"01234".as_slice()), (10, 15, b"abcdef")] {
        renc.start_byterange_part(b"text/plain", s, e, 100, &mut rout).unwrap();
        renc.write_body(body, &mut rout).unwrap();
    }
    renc.finish(&mut rout).unwrap();
    assert_eq!(rout.as_slice().len() as u64, expected);
}
