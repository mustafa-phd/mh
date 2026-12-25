use marbhttp_body_secure::{
    decode_secure_chunked_with,
    form::{FormError, SecureFormConfig, SecureFormEncoder},
    multipart::{FieldRule, FormPartSpec, MultipartError, MultipartFieldRules, MultipartStep, SecureMultipartConfig, SecureMultipartDecoder, SecureMultipartEncoder},
    sse::{SecureSseConfig, SecureSseDecoder, SecureSseEncoder, SseError, SseStep},
    validate_trailers, DrainStep, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, SecureChunkedDecoder, SecureFraming, SecureTrailerIter,
};
#[path = "../../marbhttp-body/tests/common/test_sink.rs"]
mod test_sink;
use test_sink::TestSink;

#[test]
fn secure_sse_comment_limit_matches_decoder_and_single_pass_data() {
    let cfg = SecureSseConfig::new().with_max_comment_bytes(5);
    let mut enc = SecureSseEncoder::new(cfg);
    let mut wire = TestSink::default();
    // 4-byte comment -> ": abcd\n" -> decoder strips ":" leaving " abcd" (5 bytes == limit)
    enc.comment(b"abcd", &mut wire).unwrap();
    assert_eq!(wire.0, b": abcd\n");
    let mut dec = SecureSseDecoder::new(cfg);
    assert_eq!(dec.step(&wire.0), Ok(SseStep::Comment { comment: b" abcd", consumed: 7 }));
    // Next 1-byte comment exceeds cumulative limit of 5
    assert_eq!(enc.comment(b"x", &mut wire), Err(SseError::CommentTooLarge));

    // Fresh encoder: 5-byte comment would produce 6 decoder comment bytes -> rejected immediately
    let mut enc2 = SecureSseEncoder::new(cfg);
    let mut w2 = TestSink::default();
    assert_eq!(enc2.comment(b"12345", &mut w2), Err(SseError::CommentTooLarge));
    assert!(w2.0.is_empty());

    // Single-pass data rollback on TooManyFields
    let dcfg = SecureSseConfig::new().with_max_fields_per_event(2);
    let mut denc = SecureSseEncoder::new(dcfg);
    let mut dw = TestSink::default();
    assert_eq!(denc.data(b"a\nb\nc", &mut dw), Err(SseError::TooManyFields));
    assert!(dw.0.is_empty());
    assert_eq!(denc.wire_written(), 0);
    denc.data(b"a\r\nb", &mut dw).unwrap();
    assert_eq!(dw.0, b"data: a\ndata: b\n");
}

#[test]
fn secure_form_encoder_single_pass_precedence_and_utf8() {
    let cfg = SecureFormConfig::new().with_max_total_bytes(8);
    let mut enc = SecureFormEncoder::new(cfg);
    let mut out = TestSink::default();
    // NUL takes precedence over InvalidUtf8 and TotalBytesTooLarge
    assert_eq!(enc.field(b"a\xff\0", b"1234567890", &mut out), Err(FormError::NullByte));
    assert_eq!(enc.field(b"a\xff", b"1234567890", &mut out), Err(FormError::InvalidUtf8));
    assert_eq!(enc.field(b"abcd", b"12345", &mut out), Err(FormError::TotalBytesTooLarge));
    assert!(out.0.is_empty());
    enc.field(b"ok", b"12345", &mut out).unwrap();
    assert_eq!(out.0, b"ok=12345");
}

#[test]
fn secure_truncated_malformed_trailers_and_htab_simd() {
    let cfg = SecureBodyConfig::new();
    for bad in [&b"0\r\nfoo\r"[..], b"0\r\n:bar\r"] {
        assert_eq!(decode_secure_chunked_with(bad, &cfg, |_| {}), Err(SecureBodyError::MalformedTrailer));
        let mut d = SecureChunkedDecoder::new(cfg);
        assert_eq!(d.step(bad), Err(SecureBodyError::MalformedTrailer));
    }

    // Long HTAB-containing trailer value accepted via SIMD, forbidden CTL after HTAB rejected
    let good = format!("X-Good: a\t{}\tb\r\n", "v".repeat(128));
    assert_eq!(validate_trailers(good.as_bytes(), &cfg), Ok(()));
    let collected: Vec<_> = SecureTrailerIter::new(good.as_bytes(), cfg).map(|r| r.unwrap()).collect();
    assert_eq!(collected.len(), 1);
    assert_eq!(collected[0].name, b"X-Good");

    let bad_ctl = format!("X-Bad: a\t{}\x07b\r\n", "v".repeat(64));
    assert_eq!(validate_trailers(bad_ctl.as_bytes(), &cfg), Err(SecureBodyError::TrailerMalformedValue));
}

#[test]
fn secure_multipart_rules_and_encoder_ergonomics() {
    let bnd = b"sec-bnd-1";
    let mut enc = SecureMultipartEncoder::new(bnd, SecureMultipartConfig::new()).unwrap();
    let mut ct = TestSink::default();
    assert_eq!(enc.write_content_type(&mut ct).unwrap(), enc.content_type_len());
    assert_eq!(ct.0, b"multipart/form-data; boundary=sec-bnd-1");

    let specs = [FormPartSpec::new(b"doc", 4).with_filename(b"a\"b.txt")];
    let wire_len = SecureMultipartEncoder::form_data_wire_len(bnd, &specs).unwrap();
    let mut wire = TestSink::default();
    enc.start_form_part_escaped(b"doc", Some(b"a\"b.txt"), None, [], &mut wire).unwrap();
    enc.write_body(b"data", &mut wire).unwrap();
    enc.finish(&mut wire).unwrap();
    let wire = wire.0;
    assert_eq!(wire.len() as u64, wire_len);

    let rules = [FieldRule::new(b"doc").with_max_body(3)];
    let fr = MultipartFieldRules::allowlist(&rules);
    let mut dec = SecureMultipartDecoder::new(bnd, SecureMultipartConfig::new()).unwrap();
    let mut cur = 0usize;
    let err = loop {
        match dec.step_with_rules(&wire[cur..], &fr) {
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
}

#[test]
fn secure_body_decoder_cl_drain_and_collect_bounded() {
    let cfg = SecureBodyConfig::new().with_max_body(32);
    let mut d = SecureBodyDecoder::new(SecureFraming::ContentLength(6), cfg).unwrap();
    assert_eq!(d.drain(b"abcdef", 4), Ok(DrainStep::LimitExceeded { consumed: 4 }));
    assert_eq!(d.drain(b"ef", 4), Ok(DrainStep::Done { consumed: 2 }));
    assert!(d.is_done());

    #[cfg(feature = "alloc")]
    {
        use marbhttp_body_secure::collect_secure_body_bounded;
        let (col, n) = collect_secure_body_bounded(SecureFraming::Chunked, b"3\r\nabc\r\n0\r\nX-Check: 1\r\n\r\n", cfg).unwrap();
        assert_eq!((col.body.as_slice(), n, col.trailers.len()), (b"abc".as_slice(), 25, 1));
        // Forbidden trailer rejected by collect_secure_body_bounded
        assert_eq!(collect_secure_body_bounded(SecureFraming::Chunked, b"0\r\nHost: evil\r\n\r\n", cfg), Err(SecureBodyError::TrailerFramingHeader));
    }
}

#[cfg(feature = "std")]
#[test]
fn secure_body_reader_bufread_and_into_parts() {
    use marbhttp_body_secure::SecureBodyReader;
    use std::io::{BufRead, Cursor};
    let wire = b"4\r\nfoo\n\r\n0\r\n\r\nNEXT";
    let mut r = SecureBodyReader::<_, 4096>::new(Cursor::new(&wire[..]), SecureBodyDecoder::new(SecureFraming::Chunked, SecureBodyConfig::new()).unwrap());
    let mut line = String::new();
    assert_eq!(r.read_line(&mut line).unwrap(), 4);
    assert_eq!(line, "foo\n");
    assert_eq!(r.read_line(&mut line).unwrap(), 0);
    assert_eq!(r.remaining_wire(), b"NEXT");
    let (_, dec, rem, trls) = r.into_parts();
    assert!(dec.is_done());
    assert_eq!(rem, b"NEXT");
    assert!(trls.is_empty());
}

#[test]
fn wave24b_struct_packing_tight_form_budget_and_slow_trailer_precedence() {
    use core::mem::size_of;
    use marbhttp_body_secure::{form::SecureFormDecoder, SliceSink};

    // Struct packing: SecureFormDecoder (-40B), SecureSseDecoder (-40B), SecureMultipartDecoder (-88B)
    assert_eq!(size_of::<SecureFormDecoder>(), size_of::<marbhttp_body::form::FormDecoder>());
    assert_eq!(size_of::<SecureSseDecoder>(), size_of::<marbhttp_body::sse::SseDecoder>());
    assert!(size_of::<SecureMultipartDecoder>() <= size_of::<marbhttp_body::multipart::MultipartDecoder>() + 16);

    const FORM_CFG: SecureFormConfig = SecureFormConfig::new().with_max_fields(12);
    const FORM_DEC: SecureFormDecoder = SecureFormDecoder::new(FORM_CFG);
    assert_eq!(FORM_DEC.secure_config(), FORM_CFG);
    assert_eq!(FORM_DEC.config(), FORM_CFG.inner);

    const SSE_CFG: SecureSseConfig = SecureSseConfig::new().with_max_line_bytes(1024);
    const SSE_DEC: SecureSseDecoder = SecureSseDecoder::new(SSE_CFG);
    assert_eq!(SSE_DEC.secure_config(), SSE_CFG);
    assert_eq!(SSE_DEC.config(), SSE_CFG.inner);

    let mp_cfg = SecureMultipartConfig::new().with_max_header_name(64).with_strict_no_underscores(false);
    let mp_dec = SecureMultipartDecoder::new(b"b", mp_cfg).unwrap();
    assert_eq!(mp_dec.secure_config(), mp_cfg);
    assert_eq!(mp_dec.config(), mp_cfg.inner);

    // Tight-budget FormEncoder valid write and small-sink precedence
    let fcfg = SecureFormConfig::new().with_max_total_bytes(10);
    let mut fenc = SecureFormEncoder::new(fcfg);
    let mut tiny = [0u8; 4];
    assert_eq!(fenc.field(b"a\xff\0", b"1234567890", &mut SliceSink::new(&mut tiny)), Err(FormError::NullByte));
    assert_eq!(fenc.field(b"a\xff", b"1234567890", &mut SliceSink::new(&mut tiny)), Err(FormError::InvalidUtf8));
    assert_eq!(fenc.field(b"a b", b"12345678", &mut SliceSink::new(&mut tiny)), Err(FormError::TotalBytesTooLarge));
    assert_eq!(fenc.field(b"a b", b"12", &mut SliceSink::new(&mut tiny)), Err(FormError::SinkOverflow));
    let mut out = TestSink::default();
    assert_eq!(fenc.field(b"a b", b"123456", &mut out), Ok(10));
    assert_eq!(out.0, b"a+b=123456");

    // Slow trailer validation error precedence with CTL bytes
    let tcfg = SecureBodyConfig::new().with_max_trailer_line(32);
    assert_eq!(validate_trailers(b"Host: a\x01\r\n", &tcfg), Err(SecureBodyError::TrailerFramingHeader));
    assert_eq!(validate_trailers(b"X_Bad: a\x01\r\n", &tcfg), Err(SecureBodyError::TrailerUnderscore));
    assert_eq!(validate_trailers(b"X Bad: a\x01\r\n", &tcfg), Err(SecureBodyError::TrailerMalformedName));
    assert_eq!(validate_trailers(b"X-Ok: a\x01\r\n", &tcfg), Err(SecureBodyError::TrailerMalformedValue));
    assert_eq!(decode_secure_chunked_with(b"0\r\nX-Ok: a\x01", &tcfg, |_| {}), Err(SecureBodyError::Incomplete));
    assert_eq!(decode_secure_chunked_with(b"0\r\nX-Ok: a\x01\r", &tcfg, |_| {}), Err(SecureBodyError::Incomplete));
    assert_eq!(decode_secure_chunked_with(b"0\r\nX-Ok: a\x01\rx", &tcfg, |_| {}), Err(SecureBodyError::MalformedTrailer));
}
