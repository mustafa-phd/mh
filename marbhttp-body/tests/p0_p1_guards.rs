mod mp_common;
use marbhttp_body::multipart::{MultipartConfig, MultipartDecoder, MultipartEncoder, MultipartError, MultipartStep};
use marbhttp_body::{BodyConfig, BodyDecoder, BodyError, ChunkedDecoder, DrainStep, Framing, SliceSink, Step};

type Hdr = (Vec<u8>, Vec<u8>);
fn decode_multipart_split(wire: &[u8], bnd: &[u8], cfg: MultipartConfig, step_size: usize) -> Result<Vec<mp_common::Part<Hdr>>, MultipartError> {
    mp_common::drive_multipart(bnd, wire, cfg, step_size, |n, v, _| (n.to_vec(), v.to_vec()))
}

#[test]
fn body_decoder_interleaved_step_trailers_drain_max_body_no_bypass_or_underflow() {
    // 16-byte chunks ("10\r\n" + 16 bytes + "\r\n") populate the header cache.
    // Interleaving step(), step_with_trailers(), and drain() must never desync
    // remaining/total or allow max_body bypass/underflow.
    let chunk = b"10\r\n0123456789abcdef\r\n";
    let mut wire = Vec::new();
    for _ in 0..4 {
        wire.extend_from_slice(chunk);
    }
    wire.extend_from_slice(b"0\r\n\r\n");

    // Exact max_body = 48 (3 chunks ok, 4th chunk must fail with BodyTooLarge).
    let cfg = BodyConfig::new().with_max_body(48);
    let mut dec = BodyDecoder::new(Framing::Chunked, cfg).unwrap();

    // Chunk 1 via step() (populates header cache).
    let s1 = dec.step(&wire).unwrap();
    let Step::Data { data, consumed: c1 } = s1 else { panic!("expected Data") };
    assert_eq!(data.len(), 16);
    assert_eq!(dec.total_decoded(), 16);

    // Chunk 2 via step_with_trailers() (advances total to 32).
    let s2 = dec.step_with_trailers(&wire[c1..], |_| {}).unwrap();
    let Step::Data { data, consumed: c2 } = s2 else { panic!("expected Data") };
    assert_eq!(data.len(), 16);
    assert_eq!(dec.total_decoded(), 32);

    // Chunk 3 via step() (cached fast path: advances total to 48 == max_body).
    let s3 = dec.step(&wire[c1 + c2..]).unwrap();
    let Step::Data { data, consumed: c3 } = s3 else { panic!("expected Data") };
    assert_eq!(data.len(), 16);
    assert_eq!(dec.total_decoded(), 48);

    // Chunk 4 via step() MUST NOT bypass max_body or underflow!
    let err = dec.step(&wire[c1 + c2 + c3..]).unwrap_err();
    assert_eq!(err, BodyError::BodyTooLarge);
    assert!(dec.is_errored());
    assert_eq!(dec.total_decoded(), 48);
    // Error stays latched.
    assert_eq!(dec.step(&wire[c1 + c2 + c3..]), Err(BodyError::BodyTooLarge));
    assert_eq!(dec.finish_eof(), Err(BodyError::BodyTooLarge));

    // Reset clears latched error and enforces max_body fresh.
    dec.reset(Framing::Chunked).unwrap();
    assert!(!dec.is_errored());
    assert_eq!(dec.total_decoded(), 0);

    // Interleave drain() + step(): drain 1 chunk (22 wire bytes), then step() 2 more chunks, 4th fails.
    let d1 = dec.drain(&wire, chunk.len()).unwrap();
    assert_eq!(d1, DrainStep::LimitExceeded { consumed: chunk.len() });
    assert_eq!(dec.total_decoded(), 16);
    let Step::Data { consumed: a, .. } = dec.step(&wire[chunk.len()..]).unwrap() else { panic!() };
    let Step::Data { consumed: b, .. } = dec.step(&wire[chunk.len() + a..]).unwrap() else { panic!() };
    assert_eq!(dec.total_decoded(), 48);
    assert_eq!(dec.step(&wire[chunk.len() + a + b..]), Err(BodyError::BodyTooLarge));
}

#[test]
fn multipart_rfc2046_nested_prefix_and_binary_delimiters() {
    let bnd = b"bnd";
    // Prefix boundaries and binary payloads work across every arbitrary split size (including 1B).
    let body_all_splits = b"before\r\n--bnd_inner\r\n--bnd-nested\r\n--bnd foo\r\n--bnd\rX\r\n--bnd123\r\nafter";
    let mut wire = Vec::new();
    wire.extend_from_slice(b"preamble\r\n--bnd_prefix\r\n--bnd\r\n");
    wire.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
    wire.extend_from_slice(body_all_splits);
    wire.extend_from_slice(b"\r\n--bnd \t \r\n\r\nsecond\r\n--bnd-- \t \r\n");

    for step_sz in [1, 2, 3, 7, wire.len()] {
        let parts = decode_multipart_split(&wire, bnd, MultipartConfig::new(), step_sz).unwrap_or_else(|e| panic!("step_sz={step_sz} failed: {e:?}"));
        assert_eq!(parts.len(), 2, "step_sz={step_sz}");
        assert_eq!(parts[0].1, body_all_splits, "step_sz={step_sz}");
        assert_eq!(parts[1].1, b"second", "step_sz={step_sz}");
    }

    // Double-dash closing delimiters followed by non-EOL bytes (--bnd--X, --bnd--\rX, --bnd-- \t \rX, etc.)
    // must fail consistently with MalformedDelimiter across every split size (strict chunk-split invariance).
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
                let split = decode_multipart_split(bad, bnd, cfg, step_sz);
                assert_eq!(split, full, "full vs split mismatch strict={strict} step_sz={step_sz} bad={bad:?}");
            }
        }
    }

    // Overlong transport-padding (> 64 bytes) after closing boundary also fails identically across all splits.
    let mut overlong_pad = b"--bnd\r\n\r\nhi\r\n--bnd--".to_vec();
    overlong_pad.extend_from_slice(&[b' '; 65]);
    overlong_pad.extend_from_slice(b"\r\n");
    for step_sz in [1, 2, 7, 32, overlong_pad.len()] {
        assert_eq!(decode_multipart_split(&overlong_pad, bnd, MultipartConfig::new(), step_sz), Err(MultipartError::MalformedDelimiter), "step_sz={step_sz}");
    }
}

#[test]
fn multipart_finish_eof_dangling_cr_strict_vs_lenient() {
    let wire = b"--bnd\r\n\r\nhi\r\n--bnd--\r";
    // Strict CRLF must reject dangling trailing CR at EOF.
    for step_sz in [1, 3, wire.len()] {
        let err = decode_multipart_split(wire, b"bnd", MultipartConfig::new().with_strict_crlf(true), step_sz).unwrap_err();
        assert_eq!(err, MultipartError::MalformedDelimiter, "step_sz={step_sz}");
    }
    // Lenient CRLF accepts dangling trailing CR at EOF.
    for step_sz in [1, 3, wire.len()] {
        let parts = decode_multipart_split(wire, b"bnd", MultipartConfig::new().with_strict_crlf(false), step_sz).unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].1, b"hi");
    }
    // Complete CRLF split between \r and \n succeeds under strict_crlf.
    let ok_wire = b"--bnd\r\n\r\nhi\r\n--bnd--\r\n";
    let parts = decode_multipart_split(ok_wire, b"bnd", MultipartConfig::new().with_strict_crlf(true), 1).unwrap();
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0].1, b"hi");
}

#[test]
fn multipart_encoder_rejects_duplicate_cd_and_ct_atomically() {
    let mut enc = MultipartEncoder::new(b"bnd").unwrap();
    let mut buf = [0u8; 512];
    let mut out = SliceSink::new(&mut buf);

    // Duplicate Content-Disposition (any case) rejected, sink untouched.
    assert_eq!(enc.start_form_part(b"field", None, None, [(b"content-disposition".as_slice(), b"form-data; name=\"evil\"".as_slice())], &mut out), Err(MultipartError::InvalidField));
    assert!(out.as_slice().is_empty());
    assert_eq!(enc.wire_written(), 0);

    // Duplicate Content-Type when content_type is Some(...) rejected, sink untouched.
    assert_eq!(enc.start_form_part(b"field", None, Some(b"text/plain"), [(b"Content-Type".as_slice(), b"text/html".as_slice())], &mut out), Err(MultipartError::InvalidField));
    assert!(out.as_slice().is_empty());

    // Two Content-Type headers when content_type is None rejected, sink untouched.
    assert_eq!(enc.start_form_part(b"field", None, None, [(b"Content-Type".as_slice(), b"text/plain".as_slice()), (b"content-type".as_slice(), b"text/html".as_slice())], &mut out), Err(MultipartError::InvalidField));
    assert!(out.as_slice().is_empty());

    // Single Content-Type via extra_headers when content_type is None is allowed.
    let n = enc.start_form_part(b"field", None, None, [(b"Content-Type".as_slice(), b"text/plain".as_slice())], &mut out).unwrap();
    assert_eq!(n, out.as_slice().len());
    assert!(out.as_slice().windows(24).any(|w| w == b"Content-Type: text/plain"));
}

#[test]
fn multipart_counters_not_mutated_on_limit_errors_and_reset_recovers() {
    let wire = b"--bnd\r\n\r\n12345\r\n--bnd\r\n\r\n67890\r\n--bnd--\r\n";

    // TooManyParts: max_parts = 1 must keep part_count() == 1 on error.
    let mut dec = MultipartDecoder::new(b"bnd", MultipartConfig::new().with_max_parts(1)).unwrap();
    let mut off = 0;
    let err = loop {
        match dec.step(&wire[off..]) {
            Ok(MultipartStep::PartStart { consumed } | MultipartStep::HeadersEnd { consumed } | MultipartStep::Body { consumed, .. } | MultipartStep::PartEnd { consumed }) => off += consumed,
            Err(e) => break e,
            other => panic!("unexpected {other:?}"),
        }
    };
    assert_eq!(err, MultipartError::TooManyParts);
    assert_eq!(dec.part_count(), 1);
    assert_eq!(dec.step(&wire[off..]), Err(MultipartError::TooManyParts));
    assert_eq!(dec.finish_eof(), Err(MultipartError::TooManyParts));

    // Reset recovers cleanly.
    dec.reset();
    assert_eq!(dec.part_count(), 0);
    assert_eq!(dec.total_body_bytes(), 0);

    // PartBodyTooLarge: max_part_body = 3 must keep total_body_bytes() == 0 on 5B body error.
    let mut dec2 = MultipartDecoder::new(b"bnd", MultipartConfig::new().with_max_part_body(3)).unwrap();
    let mut off2 = 0;
    let err2 = loop {
        match dec2.step(&wire[off2..]) {
            Ok(MultipartStep::PartStart { consumed } | MultipartStep::HeadersEnd { consumed }) => off2 += consumed,
            Err(e) => break e,
            other => panic!("unexpected {other:?}"),
        }
    };
    assert_eq!(err2, MultipartError::PartBodyTooLarge);
    assert_eq!(dec2.total_body_bytes(), 0);
}

#[test]
fn multipart_adversarial_70b_repetitive_boundary_correctness() {
    // 70-byte adversarial boundary "aaaa...aX" with many near-matches "\r\n--aaaa...aY".
    let mut bnd = [b'a'; 70];
    bnd[69] = b'X';

    let mut body = Vec::new();
    let mut near = Vec::from(b"\r\n--".as_slice());
    near.extend_from_slice(&bnd[..69]);
    near.push(b'Y');
    for _ in 0..2048 {
        body.extend_from_slice(&near);
    }

    let mut wire = Vec::new();
    wire.extend_from_slice(b"--");
    wire.extend_from_slice(&bnd);
    wire.extend_from_slice(b"\r\n\r\n");
    wire.extend_from_slice(&body);
    wire.extend_from_slice(b"\r\n--");
    wire.extend_from_slice(&bnd);
    wire.extend_from_slice(b"--\r\n");

    let parts = decode_multipart_split(&wire, &bnd, MultipartConfig::new(), wire.len()).unwrap();
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0].1, body);
}

#[test]
fn chunked_ext_cache_varying_sizes_and_trailer_line_cap() {
    // Chunk 0 with extension, followed by same-size chunks, varying-size chunk, split CRLF, and trailers.
    let wire = b"10;ext=1\r\n0123456789abcdef\r\n10\r\nfedcba9876543210\r\n5\r\nhello\r\n0\r\nX-Ok: yes\r\n\r\n";
    for step_sz in [1, 3, 7, 19, wire.len()] {
        let mut dec = ChunkedDecoder::new(BodyConfig::new());
        let (mut off, mut out) = (0usize, Vec::new());
        let mut end = step_sz.min(wire.len());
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
            if off > end {
                end = off;
            }
        }
        assert_eq!(off, wire.len());
        assert_eq!(out, b"0123456789abcdeffedcba9876543210hello");
    }

    // Overlong trailer line rejected cleanly under max_trailer_line cap.
    let mut bad = b"0\r\nX-Big: ".to_vec();
    bad.extend_from_slice(&vec![b'a'; 1024]);
    bad.extend_from_slice(b"\r\n\r\n");
    let mut dec = ChunkedDecoder::new(BodyConfig::new().with_max_trailer_line(64));
    assert_eq!(dec.step(&bad), Err(BodyError::MalformedTrailer));
}
