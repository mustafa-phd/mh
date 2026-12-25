mod mp_common;
use marbhttp_body::multipart::{MultipartConfig, MultipartDecoder, MultipartEncoder, MultipartError, MultipartStep};
use marbhttp_body::{BodyConfig, BodyDecoder, BodyError, ChunkedDecoder, DrainStep, Framing, SliceSink, Step};

type Hdr = (Vec<u8>, Vec<u8>);
fn decode_multipart_split(wire: &[u8], bnd: &[u8], cfg: MultipartConfig, step_size: usize) -> Result<Vec<mp_common::Part<Hdr>>, MultipartError> {
    mp_common::drive_multipart(bnd, wire, cfg, step_size, |n, v, _| (n.to_vec(), v.to_vec()))
}

#[test]
fn body_decoder_interleaved_step_trailers_drain_max_body_no_bypass_or_underflow() {
    let chunk = b"10\r\n0123456789abcdef\r\n";
    let wire = [chunk.repeat(4), b"0\r\n\r\n".to_vec()].concat();
    let mut dec = BodyDecoder::new(Framing::Chunked, BodyConfig::new().with_max_body(48)).unwrap();

    let Step::Data { data: d1, consumed: c1 } = dec.step(&wire).unwrap() else { panic!("expected Data") };
    assert_eq!((d1.len(), dec.total_decoded()), (16, 16));
    let Step::Data { data: d2, consumed: c2 } = dec.step_with_trailers(&wire[c1..], |_| {}).unwrap() else { panic!("expected Data") };
    assert_eq!((d2.len(), dec.total_decoded()), (16, 32));
    let Step::Data { data: d3, consumed: c3 } = dec.step(&wire[c1 + c2..]).unwrap() else { panic!("expected Data") };
    assert_eq!((d3.len(), dec.total_decoded()), (16, 48));

    assert_eq!(dec.step(&wire[c1 + c2 + c3..]), Err(BodyError::BodyTooLarge));
    assert!(dec.is_errored() && dec.total_decoded() == 48);
    assert_eq!(dec.step(&wire[c1 + c2 + c3..]), Err(BodyError::BodyTooLarge));
    assert_eq!(dec.finish_eof(), Err(BodyError::BodyTooLarge));

    dec.reset(Framing::Chunked).unwrap();
    assert!(!dec.is_errored() && dec.total_decoded() == 0);
    assert_eq!(dec.drain(&wire, chunk.len()).unwrap(), DrainStep::LimitExceeded { consumed: chunk.len() });
    assert_eq!(dec.total_decoded(), 16);
    let Step::Data { consumed: a, .. } = dec.step(&wire[chunk.len()..]).unwrap() else { panic!() };
    let Step::Data { consumed: b, .. } = dec.step(&wire[chunk.len() + a..]).unwrap() else { panic!() };
    assert_eq!(dec.total_decoded(), 48);
    assert_eq!(dec.step(&wire[chunk.len() + a + b..]), Err(BodyError::BodyTooLarge));
}

#[test]
fn multipart_rfc2046_nested_prefix_and_binary_delimiters() {
    let (bnd, body_all_splits) = (b"bnd", b"before\r\n--bnd_inner\r\n--bnd-nested\r\n--bnd foo\r\n--bnd\rX\r\n--bnd123\r\nafter");
    let wire = [b"preamble\r\n--bnd_prefix\r\n--bnd\r\nContent-Type: application/octet-stream\r\n\r\n".as_slice(), body_all_splits, b"\r\n--bnd \t \r\n\r\nsecond\r\n--bnd-- \t \r\n"].concat();
    for step_sz in [1, 2, 3, 7, wire.len()] {
        let parts = decode_multipart_split(&wire, bnd, MultipartConfig::new(), step_sz).unwrap_or_else(|e| panic!("step_sz={step_sz} failed: {e:?}"));
        assert_eq!((parts.len(), parts[0].1.as_slice(), parts[1].1.as_slice()), (2, body_all_splits.as_slice(), b"second".as_slice()), "step_sz={step_sz}");
    }

    let malformed_close_cases: &[&[u8]] = &[
        b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--bnd--\r \n",
        b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--bnd--\r\x06\n",
        b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--bnd--\r*",
        b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--bnd--\r\x0b",
        b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--bnd--\rB",
        b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--bnd--\r'\n",
        b"--bnd\r\n\r\nhi\r\n--bnd--\rX",
        b"--bnd\r\n\r\nhi\r\n--bnd--X",
        b"--bnd\r\n\r\nhi\r\n--bnd---",
        b"--bnd\r\n\r\nhi\r\n--bnd--nested\r\n",
        b"--bnd\r\n\r\nhi\r\n--bnd--nested\r\n--bnd--\r\n",
        b"--bnd\r\n\r\nhi\r\n--bnd-- \t \rX",
        b"--bnd\r\n\r\nhi\r\n--bnd-- \t X",
        b"pre\r\n--bnd--\rX",
        b"pre\r\n--bnd--notclose\r\n--bnd\r\n\r\nhi\r\n--bnd--\r\n",
        b"--bnd--\rX",
        b"--bnd-- \t \rX",
    ];
    for &bad in malformed_close_cases {
        for strict in [true, false] {
            let cfg = MultipartConfig::new().with_strict_crlf(strict);
            let full = decode_multipart_split(bad, bnd, cfg, bad.len());
            assert_eq!(full, Err(MultipartError::MalformedDelimiter), "strict={strict} bad={bad:?}");
            for step_sz in [1, 2, 3, 5, 7] {
                assert_eq!(decode_multipart_split(bad, bnd, cfg, step_sz), full, "strict={strict} step_sz={step_sz} bad={bad:?}");
            }
        }
    }

    let overlong_pad = [b"--bnd\r\n\r\nhi\r\n--bnd--".as_slice(), &[b' '; 65], b"\r\n"].concat();
    for step_sz in [1, 2, 7, 32, overlong_pad.len()] {
        assert_eq!(decode_multipart_split(&overlong_pad, bnd, MultipartConfig::new(), step_sz), Err(MultipartError::MalformedDelimiter), "step_sz={step_sz}");
    }
}

#[test]
fn multipart_finish_eof_dangling_cr_strict_vs_lenient() {
    let wire = b"--bnd\r\n\r\nhi\r\n--bnd--\r";
    for step_sz in [1, 3, wire.len()] {
        assert_eq!(decode_multipart_split(wire, b"bnd", MultipartConfig::new().with_strict_crlf(true), step_sz), Err(MultipartError::MalformedDelimiter));
        let parts = decode_multipart_split(wire, b"bnd", MultipartConfig::new().with_strict_crlf(false), step_sz).unwrap();
        assert_eq!((parts.len(), parts[0].1.as_slice()), (1, b"hi".as_slice()));
    }
    let parts = decode_multipart_split(b"--bnd\r\n\r\nhi\r\n--bnd--\r\n", b"bnd", MultipartConfig::new().with_strict_crlf(true), 1).unwrap();
    assert_eq!((parts.len(), parts[0].1.as_slice()), (1, b"hi".as_slice()));
}

#[test]
fn multipart_encoder_rejects_duplicate_cd_and_ct_atomically() {
    let (mut enc, mut buf) = (MultipartEncoder::new(b"bnd").unwrap(), [0u8; 512]);
    let mut out = SliceSink::new(&mut buf);
    for (ct, hdrs) in [
        (None, &[(b"content-disposition".as_slice(), b"form-data; name=\"evil\"".as_slice())][..]),
        (Some(b"text/plain".as_slice()), &[(b"Content-Type".as_slice(), b"text/html".as_slice())][..]),
        (None, &[(b"Content-Type".as_slice(), b"text/plain".as_slice()), (b"content-type".as_slice(), b"text/html".as_slice())][..]),
    ] {
        assert_eq!(enc.start_form_part(b"field", None, ct, hdrs.iter().copied(), &mut out), Err(MultipartError::InvalidField));
        assert!(out.as_slice().is_empty() && enc.wire_written() == 0);
    }
    let n = enc.start_form_part(b"field", None, None, [(b"Content-Type".as_slice(), b"text/plain".as_slice())], &mut out).unwrap();
    assert_eq!(n, out.as_slice().len());
    assert!(out.as_slice().windows(24).any(|w| w == b"Content-Type: text/plain"));
}

#[test]
fn multipart_counters_not_mutated_on_limit_errors_and_reset_recovers() {
    let wire = b"--bnd\r\n\r\n12345\r\n--bnd\r\n\r\n67890\r\n--bnd--\r\n";
    let (mut dec, mut off) = (MultipartDecoder::new(b"bnd", MultipartConfig::new().with_max_parts(1)).unwrap(), 0);
    let err = loop {
        match dec.step(&wire[off..]) {
            Ok(MultipartStep::PartStart { consumed } | MultipartStep::HeadersEnd { consumed } | MultipartStep::Body { consumed, .. } | MultipartStep::PartEnd { consumed }) => off += consumed,
            Err(e) => break e,
            other => panic!("unexpected {other:?}"),
        }
    };
    assert_eq!((err, dec.part_count()), (MultipartError::TooManyParts, 1));
    assert_eq!((dec.step(&wire[off..]), dec.finish_eof()), (Err(MultipartError::TooManyParts), Err(MultipartError::TooManyParts)));
    dec.reset();
    assert_eq!((dec.part_count(), dec.total_body_bytes()), (0, 0));

    let (mut dec2, mut off2) = (MultipartDecoder::new(b"bnd", MultipartConfig::new().with_max_part_body(3)).unwrap(), 0);
    let err2 = loop {
        match dec2.step(&wire[off2..]) {
            Ok(MultipartStep::PartStart { consumed } | MultipartStep::HeadersEnd { consumed }) => off2 += consumed,
            Err(e) => break e,
            other => panic!("unexpected {other:?}"),
        }
    };
    assert_eq!((err2, dec2.total_body_bytes()), (MultipartError::PartBodyTooLarge, 0));
}

#[test]
fn multipart_adversarial_70b_repetitive_boundary_correctness() {
    let mut bnd = [b'a'; 70];
    bnd[69] = b'X';
    let body = [b"\r\n--".as_slice(), &bnd[..69], b"Y"].concat().repeat(2048);
    let wire = [b"--".as_slice(), &bnd, b"\r\n\r\n", &body, b"\r\n--", &bnd, b"--\r\n"].concat();
    let parts = decode_multipart_split(&wire, &bnd, MultipartConfig::new(), wire.len()).unwrap();
    assert_eq!((parts.len(), parts[0].1.as_slice()), (1, body.as_slice()));
}

#[test]
fn chunked_ext_cache_varying_sizes_and_trailer_line_cap() {
    let wire = b"10;ext=1\r\n0123456789abcdef\r\n10\r\nfedcba9876543210\r\n5\r\nhello\r\n0\r\nX-Ok: yes\r\n\r\n";
    for step_sz in [1, 3, 7, 19, wire.len()] {
        let (mut dec, mut off, mut out, mut end) = (ChunkedDecoder::new(BodyConfig::new()), 0usize, Vec::new(), step_sz.min(wire.len()));
        loop {
            match dec.step(&wire[off..end]).unwrap() {
                Step::Data { data, consumed } => {
                    out.extend_from_slice(data);
                    off += consumed;
                }
                Step::End { consumed, .. } => {
                    off += consumed;
                    break;
                }
                Step::Incomplete { consumed } => {
                    off += consumed;
                    assert!(end < wire.len());
                    end = (end + step_sz).min(wire.len());
                }
            }
            end = end.max(off);
        }
        assert_eq!((off, out.as_slice()), (wire.len(), b"0123456789abcdeffedcba9876543210hello".as_slice()));
    }
    let bad = [b"0\r\nX-Big: ".as_slice(), &[b'a'; 1024], b"\r\n\r\n"].concat();
    assert_eq!(ChunkedDecoder::new(BodyConfig::new().with_max_trailer_line(64)).step(&bad), Err(BodyError::MalformedTrailer));
}
