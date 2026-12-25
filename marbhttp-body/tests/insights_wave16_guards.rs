use marbhttp_body::{
    decode_chunked_in_place, decode_chunked_with, decode_chunked_with_trailers,
    form::{FormConfig, FormDecoder, FormEncoder, FormError, FormStep},
    multipart::{parse_content_disposition, FieldRule, FormPartSpec, MultipartConfig, MultipartDecoder, MultipartEncoder, MultipartError, MultipartFieldRules, MultipartStep},
    sse::{SseConfig, SseDecoder, SseEncoder, SseError, SseStep},
    BodyConfig, BodyDecoder, BodyError, ChunkedDecoder, DrainStep, Framing, InPlaceChunkedDecoder, Step, TrailerIter,
};
use marbhttp_header_secure::SliceSink;

#[path = "common/test_sink.rs"]
mod test_sink;
use test_sink::TestSink;

#[test]
fn sse_incremental_cursor_split_and_long_unknown_field() {
    // 4 KiB data line fed 16 bytes at a time, plus 4 KiB unknown field without colon
    let mut wire = Vec::new();
    wire.extend_from_slice(b"data: ");
    wire.extend(core::iter::repeat_n(b'a', 4096));
    wire.extend_from_slice(b"\r\n");
    wire.extend(core::iter::repeat_n(b'z', 4096));
    wire.extend_from_slice(b"\nretry: 1500\n\n");

    let cfg = SseConfig::new().with_max_line_bytes(8192).with_max_event_bytes(16384);
    for chunk in [1usize, 16, 64, wire.len()] {
        let mut dec = SseDecoder::new(cfg);
        let (mut cur, mut avail, mut got_data, mut got_retry, mut dispatched) = (0usize, chunk.min(wire.len()), Vec::new(), None, false);
        loop {
            match dec.step(&wire[cur..avail]).unwrap() {
                SseStep::Data { data, consumed } => {
                    got_data.extend_from_slice(data);
                    cur += consumed;
                }
                SseStep::Retry { millis, consumed } => {
                    got_retry = Some(millis);
                    cur += consumed;
                }
                SseStep::Dispatch { consumed } => {
                    dispatched = true;
                    cur += consumed;
                }
                SseStep::Incomplete { consumed } => {
                    cur += consumed;
                    if avail >= wire.len() {
                        break;
                    }
                    avail = (avail + chunk).min(wire.len());
                }
                SseStep::EventType { consumed, .. } | SseStep::Id { consumed, .. } | SseStep::Comment { consumed, .. } => {
                    cur += consumed;
                }
            }
            avail = avail.max(cur);
        }
        assert_eq!(got_data.len(), 4096);
        assert_eq!(got_retry, Some(1500));
        assert!(dispatched);
        dec.finish_eof().unwrap();
    }

    // LineTooLong triggers incrementally without waiting for newline
    let mut dec = SseDecoder::new(SseConfig::new().with_max_line_bytes(10));
    assert_eq!(dec.step(b"data: 1234"), Ok(SseStep::Incomplete { consumed: 0 }));
    assert_eq!(dec.step(b"data: 12345"), Err(SseError::LineTooLong));
}

#[test]
fn multipart_kmp_fallback_adversarial_boundaries_strict_and_lenient() {
    for (boundary, strict) in
        [([b'a'; 69].into_iter().chain(*b"b").collect::<Vec<u8>>(), true), ([b'a'; 68].into_iter().chain(*b"--").collect::<Vec<u8>>(), true), ([b'a'; 69].into_iter().chain(*b"b").collect::<Vec<u8>>(), false)]
    {
        let mut payload = Vec::with_capacity(16384);
        for _ in 0..200 {
            payload.extend_from_slice(b"\r\n--");
            payload.extend(core::iter::repeat_n(b'a', 68));
            payload.push(b'x');
        }
        let mut wire = TestSink::default();
        let mut enc = MultipartEncoder::new(&boundary).unwrap();
        enc.start_form_part(b"f", None, None, [], &mut wire).unwrap();
        enc.write_body(&payload, &mut wire).unwrap();
        enc.finish(&mut wire).unwrap();
        let wire = wire.0;

        let cfg = MultipartConfig::new().with_strict_crlf(strict);
        for step_sz in [37usize, 512, wire.len()] {
            let mut dec = MultipartDecoder::new(&boundary, cfg).unwrap();
            let (mut cur, mut avail, mut body) = (0usize, step_sz.min(wire.len()), Vec::new());
            loop {
                match dec.step(&wire[cur..avail]).unwrap() {
                    MultipartStep::Body { data, consumed } => {
                        body.extend_from_slice(data);
                        cur += consumed;
                    }
                    MultipartStep::Done { .. } => break,
                    MultipartStep::Incomplete { consumed } => {
                        cur += consumed;
                        avail = avail.max(cur);
                        if consumed == 0 {
                            assert!(avail < wire.len());
                            avail = (avail + step_sz).min(wire.len());
                        }
                    }
                    MultipartStep::PartStart { consumed } | MultipartStep::Header { consumed, .. } | MultipartStep::HeadersEnd { consumed } | MultipartStep::PartEnd { consumed } => {
                        cur += consumed;
                    }
                }
                avail = avail.max(cur);
            }
            dec.finish_eof().unwrap();
            assert_eq!(body, payload);
        }
    }
}

#[test]
fn truncated_malformed_trailers_rejected_across_decoders() {
    let cfg = BodyConfig::new();
    for bad in [&b"0\r\nfoo\r"[..], b"0\r\n:bar\r", b"0\r\nfoo\n"] {
        assert_eq!(decode_chunked_with(bad, &cfg, |_| {}), Err(BodyError::MalformedTrailer));
        assert_eq!(decode_chunked_with_trailers(bad, &cfg, |_| {}), Err(BodyError::MalformedTrailer));
        let mut copy = bad.to_vec();
        assert_eq!(decode_chunked_in_place(&mut copy, &cfg), Err(BodyError::MalformedTrailer));
        for split in [1usize, 3, bad.len()] {
            let mut d = ChunkedDecoder::new(cfg);
            let (mut cur, mut avail, mut got_err) = (0usize, split.min(bad.len()), None);
            loop {
                match d.step(&bad[cur..avail]) {
                    Ok(Step::Incomplete { consumed }) => {
                        cur += consumed;
                        if avail >= bad.len() {
                            break;
                        }
                        avail = (avail + split).min(bad.len());
                    }
                    Err(e) => {
                        got_err = Some(e);
                        break;
                    }
                    Ok(other) => panic!("unexpected step {other:?}"),
                }
                avail = avail.max(cur);
            }
            assert_eq!(got_err, Some(BodyError::MalformedTrailer));
        }
        let mut ip = InPlaceChunkedDecoder::new(cfg);
        let mut buf = bad.to_vec();
        assert_eq!(ip.step(&mut buf), Err(BodyError::MalformedTrailer));
    }
    // Incomplete trailer without CR/LF remains Incomplete
    assert_eq!(decode_chunked_with(b"0\r\n:bar", &cfg, |_| {}), Err(BodyError::Incomplete));
    assert_eq!(decode_chunked_with(b"0\r\nfoo", &cfg, |_| {}), Err(BodyError::Incomplete));
}

#[test]
fn varied_size_chunked_and_cl_drain_o1_semantics() {
    let cfg = BodyConfig::new();
    let mut wire = Vec::new();
    let mut expected = Vec::new();
    for sz in [1usize, 13, 255, 7, 1024, 33, 512, 3, 4096, 17] {
        wire.extend_from_slice(format!("{sz:x}\r\n").as_bytes());
        let chunk = vec![(sz as u8).wrapping_mul(31); sz];
        wire.extend_from_slice(&chunk);
        expected.extend_from_slice(&chunk);
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"0\r\n\r\n");

    let mut out = Vec::new();
    assert_eq!(decode_chunked_with(&wire, &cfg, |d| out.extend_from_slice(d)), Ok(wire.len()));
    assert_eq!(out, expected);

    for split in [17usize, 64, 1024, wire.len()] {
        let mut d = BodyDecoder::new(Framing::Chunked, cfg).unwrap();
        let (mut cur, mut avail, mut acc) = (0usize, split.min(wire.len()), Vec::new());
        loop {
            match d.step(&wire[cur..avail]).unwrap() {
                Step::Data { data, consumed } => {
                    acc.extend_from_slice(data);
                    cur += consumed;
                }
                Step::End { consumed, .. } => {
                    cur += consumed;
                    break;
                }
                Step::Incomplete { consumed } => {
                    cur += consumed;
                    avail = (avail + split).min(wire.len());
                }
            }
            avail = avail.max(cur);
        }
        assert_eq!((cur, acc), (wire.len(), expected.clone()));
    }

    // Content-Length O(1) drain: Done, Incomplete, LimitExceeded
    let mut cl = BodyDecoder::new(Framing::ContentLength(10), cfg).unwrap();
    assert_eq!(cl.drain(b"0123456789EXTRA", 6), Ok(DrainStep::LimitExceeded { consumed: 6 }));
    assert_eq!(cl.size_hint().exact(), Some(4));
    assert_eq!(cl.drain(b"67", 10), Ok(DrainStep::Incomplete { consumed: 2 }));
    assert_eq!(cl.drain(b"89NEXT", 10), Ok(DrainStep::Done { consumed: 2 }));
    assert!(cl.is_done());
}

#[test]
fn form_encoder_single_pass_and_sse_encoder_retry_and_data() {
    let mut enc = FormEncoder::new();
    let mut out = TestSink::default();
    enc.field(b"simple_key", b"plain_val-1.2*3", &mut out).unwrap();
    enc.field(b"hello world", b"a+b=c&d\xC3\xA9", &mut out).unwrap();
    let out = out.0;
    assert_eq!(out, b"simple_key=plain_val-1.2*3&hello+world=a%2Bb%3Dc%26d%C3%A9");

    // Roundtrip with FormDecoder
    let mut dec = FormDecoder::new(FormConfig::new());
    let (mut cur, mut pairs, mut k, mut v) = (0usize, Vec::new(), Vec::new(), Vec::new());
    loop {
        match dec.step(&out[cur..]).unwrap() {
            FormStep::Name { data, consumed } => {
                k.extend_from_slice(data);
                cur += consumed;
            }
            FormStep::Value { data, consumed } => {
                v.extend_from_slice(data);
                cur += consumed;
            }
            FormStep::FieldEnd { consumed } => {
                pairs.push((core::mem::take(&mut k), core::mem::take(&mut v)));
                cur += consumed;
            }
            FormStep::End { .. } => break,
            FormStep::Incomplete { .. } => break,
        }
    }
    if let FormStep::FieldEnd { .. } = dec.finish().unwrap() {
        pairs.push((core::mem::take(&mut k), core::mem::take(&mut v)));
    }
    assert_eq!(pairs, vec![(b"simple_key".to_vec(), b"plain_val-1.2*3".to_vec()), (b"hello world".to_vec(), b"a+b=c&d\xC3\xA9".to_vec())]);

    // Rollback on tiny sink
    let mut tiny = [0u8; 4];
    let mut sink = SliceSink::new(&mut tiny);
    assert_eq!(enc.field(b"k", b"12345", &mut sink), Err(FormError::SinkOverflow));
    assert_eq!(sink.as_slice(), b"");

    // SseEncoder retry + multi-line data
    let mut se = SseEncoder::new();
    let mut sout = TestSink::default();
    se.retry(4200, &mut sout).unwrap();
    se.data(b"line1\r\nline2\rline3\n", &mut sout).unwrap();
    se.end_event(&mut sout).unwrap();
    assert_eq!(sout.0, b"retry: 4200\ndata: line1\ndata: line2\ndata: line3\ndata:\n\n");
}

#[test]
fn htab_trailer_values_and_multipart_rules_and_encoder_ergonomics() {
    // HTAB in trailer value is valid RFC 9110; CTL after HTAB is still rejected in secure crate
    let raw = format!("X-Tab: a\t{}\tb\r\n", "x".repeat(64));
    let mut trls = Vec::new();
    for t in TrailerIter::new(raw.as_bytes(), BodyConfig::new()) {
        let t = t.unwrap();
        trls.push((t.name.to_vec(), t.value.to_vec()));
    }
    assert_eq!(trls.len(), 1);
    assert_eq!(trls[0].0, b"X-Tab");
    assert!(trls[0].1.contains(&b'\t'));

    // MultipartEncoder ergonomics: write_content_type, content_type_len, form_data_wire_len, start_form_part_escaped
    let bnd = b"b+nd:1"; // contains ':' (non-tchar -> must be quoted!)
    let mut enc = MultipartEncoder::new(bnd).unwrap();
    let mut ct = TestSink::default();
    let ct_len = enc.write_content_type(&mut ct).unwrap();
    assert_eq!(ct_len, enc.content_type_len());
    assert_eq!(ct.0, b"multipart/form-data; boundary=\"b+nd:1\"");

    let specs = [FormPartSpec::new(b"meta\"1", 5), FormPartSpec::new(b"file\\a", 7).with_filename(b"a\"b\\c.txt").with_content_type(b"text/plain")];
    let expected_wire_len = MultipartEncoder::form_data_wire_len(bnd, &specs).unwrap();
    let mut wire = TestSink::default();
    enc.start_form_part_escaped(b"meta\"1", None, None, [], &mut wire).unwrap();
    enc.write_body(b"hello", &mut wire).unwrap();
    enc.start_form_part_escaped(b"file\\a", Some(b"a\"b\\c.txt"), Some(b"text/plain"), [], &mut wire).unwrap();
    enc.write_body(b"1234567", &mut wire).unwrap();
    enc.finish(&mut wire).unwrap();
    let wire = wire.0;
    assert_eq!(wire.len() as u64, expected_wire_len);

    // Per-field rules: allowlist + per-field max_body
    static RULES_SLICE: &[FieldRule<'static>] = &[FieldRule::new(b"meta\"1").with_max_body(5), FieldRule::new(b"file\\a").with_max_body(10)];
    let rules = MultipartFieldRules::allowlist(RULES_SLICE);
    let mut dec = MultipartDecoder::new(bnd, MultipartConfig::new()).unwrap().with_field_rules(rules);
    let (mut cur, mut filenames) = (0usize, Vec::new());
    loop {
        match dec.step(&wire[cur..]).unwrap() {
            MultipartStep::Header { name, value, consumed } => {
                if name.eq_ignore_ascii_case(b"content-disposition") {
                    let cd = parse_content_disposition(value).unwrap();
                    let mut tmp = [0u8; 64];
                    if let Some(f) = cd.unescape_filename(&mut tmp).unwrap() {
                        filenames.push(f.to_vec());
                    }
                }
                cur += consumed;
            }
            MultipartStep::Done { .. } => break,
            MultipartStep::PartStart { consumed } | MultipartStep::HeadersEnd { consumed } | MultipartStep::Body { consumed, .. } | MultipartStep::PartEnd { consumed } | MultipartStep::Incomplete { consumed } => {
                cur += consumed;
            }
        }
    }
    assert_eq!(filenames, vec![b"a\"b\\c.txt".to_vec()]);

    // Per-field size limit exceeded
    let tight = [FieldRule::new(b"meta\"1").with_max_body(4), FieldRule::new(b"file\\a")];
    let tight_rules = MultipartFieldRules::allowlist(&tight);
    let mut dec2 = MultipartDecoder::new(bnd, MultipartConfig::new()).unwrap();
    let mut cur = 0usize;
    let err = loop {
        match dec2.step_with_rules(&wire[cur..], &tight_rules) {
            Ok(MultipartStep::Done { .. }) => panic!("expected PartBodyTooLarge"),
            Ok(
                MultipartStep::PartStart { consumed }
                | MultipartStep::Header { consumed, .. }
                | MultipartStep::HeadersEnd { consumed }
                | MultipartStep::Body { consumed, .. }
                | MultipartStep::PartEnd { consumed }
                | MultipartStep::Incomplete { consumed },
            ) => cur += consumed,
            Err(e) => break e,
        }
    };
    assert_eq!(err, MultipartError::PartBodyTooLarge);

    // Unlisted field rejected with FieldNotAllowed
    let only_one = [FieldRule::new(b"meta\"1")];
    let only_rules = MultipartFieldRules::allowlist(&only_one);
    let mut dec3 = MultipartDecoder::new(bnd, MultipartConfig::new()).unwrap();
    let mut cur = 0usize;
    let err3 = loop {
        match dec3.step_with_rules(&wire[cur..], &only_rules) {
            Ok(MultipartStep::Done { .. }) => panic!("expected FieldNotAllowed"),
            Ok(
                MultipartStep::PartStart { consumed }
                | MultipartStep::Header { consumed, .. }
                | MultipartStep::HeadersEnd { consumed }
                | MultipartStep::Body { consumed, .. }
                | MultipartStep::PartEnd { consumed }
                | MultipartStep::Incomplete { consumed },
            ) => cur += consumed,
            Err(e) => break e,
        }
    };
    assert_eq!(err3, MultipartError::FieldNotAllowed);
}

#[cfg(feature = "alloc")]
#[test]
fn collect_body_bounded_cl_chunked_and_close() {
    use marbhttp_body::collect_body_bounded;
    let cfg = BodyConfig::new().with_max_body(16);
    let (c, n) = collect_body_bounded(Framing::Chunked, b"5\r\nhello\r\n0\r\nX-A: 1\r\n\r\nNEXT", cfg).unwrap();
    assert_eq!((c.body.as_slice(), n, c.trailers.len()), (b"hello".as_slice(), 23, 1));
    assert_eq!(c.trailers[0], (b"X-A".to_vec(), b"1".to_vec()));

    let (c2, n2) = collect_body_bounded(Framing::CloseDelimited, b"eof-body", cfg).unwrap();
    assert_eq!((c2.body.as_slice(), n2), (b"eof-body".as_slice(), 8));

    assert_eq!(collect_body_bounded(Framing::ContentLength(20), b"12345678901234567890", cfg), Err(BodyError::BodyTooLarge));
}

#[cfg(feature = "std")]
#[test]
fn body_reader_bufread_and_keep_alive_into_parts() {
    use marbhttp_body::{BodyEncoder, BodyReader, BodyWriter};
    use std::io::{BufRead, Cursor, Write};

    let wire = b"6\r\nline1\n\r\n6\r\nline2\n\r\n0\r\nX-T: ok\r\n\r\nGET /next HTTP/1.1\r\n";
    let mut r = BodyReader::<_, _, 4096>::new(Cursor::new(&wire[..]), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
    let mut l1 = String::new();
    let mut l2 = String::new();
    assert_eq!(r.read_line(&mut l1).unwrap(), 6);
    assert_eq!(r.read_line(&mut l2).unwrap(), 6);
    assert_eq!((l1.as_str(), l2.as_str()), ("line1\n", "line2\n"));
    let mut eof = String::new();
    assert_eq!(r.read_line(&mut eof).unwrap(), 0);
    assert_eq!(r.trailers(), &[(b"X-T".to_vec(), b"ok".to_vec())]);
    assert_eq!(r.remaining_wire(), b"GET /next HTTP/1.1\r\n");
    let (_inner, dec, rem, trls) = r.into_parts();
    assert!(dec.is_done());
    assert_eq!(rem, b"GET /next HTTP/1.1\r\n");
    assert_eq!(trls, vec![(b"X-T".to_vec(), b"ok".to_vec())]);

    let mut w = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::Chunked));
    w.write_all(b"hi").unwrap();
    assert_eq!(w.encoder_mut().total_payload(), 2);
    assert!(!w.get_ref().is_empty());
    let out = w.finish().unwrap();
    assert_eq!(out, b"2\r\nhi\r\n0\r\n\r\n");
}

#[test]
fn wave24b_form_iter_single_pass_and_multipart_inline_ctl() {
    use marbhttp_body::{form::FormIter, multipart::extract_multipart_boundary};

    type Pair<'a> = (&'a [u8], &'a [u8]);
    let cases: &[(&[u8], &[Pair<'_>])] = &[
        (b"", &[]),
        (b"&&&", &[]),
        (b"&&a=1&&b&&=val&&c=x=y&", &[(b"a", b"1"), (b"b", b""), (b"", b"val"), (b"c", b"x=y")]),
        (
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb&key_only_longer_than_thirty_two_bytes_xyz",
            &[(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"), (b"key_only_longer_than_thirty_two_bytes_xyz", b"")],
        ),
    ];
    for &(raw, expected) in cases {
        let got: Vec<_> = FormIter::new(raw).collect();
        assert_eq!(got.as_slice(), expected);
    }

    // Inline CTL validation in parse_content_disposition and extract_multipart_boundary
    assert!(parse_content_disposition(b"form-data; name=\"a\tb\"").is_ok());
    assert_eq!(parse_content_disposition(b"form-data; name=\"a\x01b\""), Err(MultipartError::InvalidContentDisposition));
    assert_eq!(parse_content_disposition(b"form-data; name=\"a\x7fb\""), Err(MultipartError::InvalidContentDisposition));
    assert_eq!(parse_content_disposition(b"form-data; name=\"a\\\x00b\""), Err(MultipartError::InvalidContentDisposition));
    assert_eq!(extract_multipart_boundary(b"multipart/form-data; boundary=\"a\x01b\"", 70), Err(MultipartError::InvalidBoundary));
    assert_eq!(extract_multipart_boundary(b"multipart/form-data; x=\"\x7f\"; boundary=abc", 70), Err(MultipartError::InvalidBoundary));
    assert_eq!(extract_multipart_boundary(b"multipart/form-data; x=\"ok\t1\"; boundary=abc", 70), Ok(b"abc".as_slice()));
}
