use crate::common::assert_hash_eq;
use crate::common::TestSink;
use crate::common::{drive_form_chunked, Fields};
use marbhttp_body::form::{form_decode_into, form_decode_slice, FormConfig, FormDecoder, FormEncoder, FormError, FormIter, FormStep};
use marbhttp_body::sse::{SseConfig, SseDecoder, SseEncoder, SseError, SseEvent, SseStep};
use marbhttp_body::SliceSink;

fn enc_form(pairs: &[(&[u8], &[u8])]) -> Vec<u8> {
    let (mut enc, mut out) = (FormEncoder::new(), TestSink::default());
    for &(k, v) in pairs {
        enc.field(k, v, &mut out).unwrap();
    }
    out.0
}

fn decode_all_chunked(input: &[u8], chunk_size: usize, cfg: FormConfig) -> Result<Fields, FormError> {
    drive_form_chunked(&mut FormDecoder::new(cfg), input, chunk_size)
}

#[derive(Debug, PartialEq, Eq)]
enum Ev {
    Data(Vec<u8>),
    Event(Vec<u8>),
    Id(Vec<u8>),
    Retry(u64),
    Comment(Vec<u8>),
    Dispatch,
}

fn decode_sse_chunked(input: &[u8], chunk_size: usize, cfg: SseConfig) -> Result<Vec<Ev>, SseError> {
    let (mut dec, mut out, mut buf, mut pos) = (SseDecoder::new(cfg), Vec::new(), Vec::new(), 0usize);
    while pos < input.len() {
        let end = (pos + chunk_size).min(input.len());
        buf.extend_from_slice(&input[pos..end]);
        pos = end;
        loop {
            let (consumed, ev) = match dec.step(&buf)? {
                SseStep::Data { data, consumed } => (consumed, Some(Ev::Data(data.to_vec()))),
                SseStep::EventType { event, consumed } => (consumed, Some(Ev::Event(event.to_vec()))),
                SseStep::Id { id, consumed } => (consumed, Some(Ev::Id(id.to_vec()))),
                SseStep::Retry { millis, consumed } => (consumed, Some(Ev::Retry(millis))),
                SseStep::Comment { comment, consumed } => (consumed, Some(Ev::Comment(comment.to_vec()))),
                SseStep::Dispatch { consumed } => (consumed, Some(Ev::Dispatch)),
                SseStep::Incomplete { consumed } => (consumed, None),
            };
            buf.drain(..consumed);
            match ev {
                Some(e) => out.push(e),
                None => break,
            }
        }
    }
    dec.finish_eof()?;
    Ok(out)
}

#[test]
fn form_decoder_whatwg_strict_lenient_caps_iter_and_encoder_roundtrip() {
    let raw = b"&&a=hello+world&missing_eq&=only_val&=&eq_in_val=a=b=c&pct=%2B%25%26%3D%C3%A9&&";
    let expected = vec![
        (b"a".to_vec(), b"hello world".to_vec()),
        (b"missing_eq".to_vec(), b"".to_vec()),
        (b"".to_vec(), b"only_val".to_vec()),
        (b"".to_vec(), b"".to_vec()),
        (b"eq_in_val".to_vec(), b"a=b=c".to_vec()),
        (b"pct".to_vec(), " +%&=é".as_bytes()[1..].to_vec()),
    ];
    for chunk in [1usize, 2, 3, 5, 16, raw.len()] {
        assert_eq!(decode_all_chunked(raw, chunk, FormConfig::new()).unwrap(), expected, "chunk={chunk}");
    }
    for bad in [b"a=%".as_slice(), b"a=%2", b"a=%2G", b"a=%ZZ", b"%2=1", b"a=%2&b=1"] {
        for chunk in [1, bad.len()] {
            assert_eq!(decode_all_chunked(bad, chunk, FormConfig::new()), Err(FormError::InvalidPercentEncoding));
        }
    }
    let lenient = FormConfig::new().with_strict_percent(false);
    for chunk in [1, 2, 16] {
        assert_eq!(decode_all_chunked(b"a=%2&b=%ZZ&c=%", chunk, lenient).unwrap(), vec![(b"a".to_vec(), b"%2".to_vec()), (b"b".to_vec(), b"%ZZ".to_vec()), (b"c".to_vec(), b"%".to_vec())]);
    }
    let (nul_cfg, utf8_cfg) = (FormConfig::new().with_reject_nul(true), FormConfig::new().with_require_utf8(true));
    assert_eq!((decode_all_chunked(b"a=x%00y", 1, nul_cfg), decode_all_chunked(b"a=x\x00y", 1, nul_cfg)), (Err(FormError::NullByte), Err(FormError::NullByte)));
    assert_eq!(decode_all_chunked(b"k=%E2%82%AC", 1, utf8_cfg).unwrap(), vec![(b"k".to_vec(), "€".as_bytes().to_vec())]);
    assert_eq!((decode_all_chunked(b"k=%E2%82", 1, utf8_cfg), decode_all_chunked(b"k=%FF", 1, utf8_cfg)), (Err(FormError::InvalidUtf8), Err(FormError::InvalidUtf8)));
    for (w, ch, cfg, err) in [
        (b"a=1&b=2&c=3".as_slice(), 2, FormConfig::new().with_max_fields(2), FormError::TooManyFields),
        (b"abcd=1", 1, FormConfig::new().with_max_name_bytes(3), FormError::NameTooLong),
        (b"a=1234", 1, FormConfig::new().with_max_value_bytes(3), FormError::ValueTooLong),
        (b"a=123456", 2, FormConfig::new().with_max_total_bytes(5), FormError::TotalBytesTooLarge),
    ] {
        assert_eq!(decode_all_chunked(w, ch, cfg), Err(err));
    }

    type Pair<'a> = (&'a [u8], &'a [u8]);
    for &(r, exp) in &[
        (b"".as_slice(), &[][..]),
        (b"&&&", &[]),
        (b"&a=1+2&&b&c=d=e&", &[(b"a".as_slice(), b"1+2".as_slice()), (b"b", b""), (b"c", b"d=e")]),
        (b"&&a=1&&b&&=val&&c=x=y&", &[(b"a".as_slice(), b"1".as_slice()), (b"b", b""), (b"", b"val"), (b"c", b"x=y")]),
        (
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb&key_only_longer_than_thirty_two_bytes_xyz",
            &[(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".as_slice(), b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".as_slice()), (b"key_only_longer_than_thirty_two_bytes_xyz", b"")],
        ),
    ] as &[(&[u8], &[Pair<'_>])]
    {
        assert_eq!(FormIter::new(r).collect::<Vec<_>>().as_slice(), exp);
    }

    let (mut out, mut small) = ([0u8; 64], [0u8; 3]);
    assert_eq!(form_decode_slice(b"hello+world%21%20%7E", &mut out, true).unwrap(), b"hello world! ~");
    assert_eq!(form_decode_slice(b"bad%2", &mut out, true), Err(FormError::InvalidPercentEncoding));
    assert_eq!(form_decode_slice(b"bad%2", &mut out, false).unwrap(), b"bad%2");
    assert_eq!(form_decode_into(b"abcd", &mut SliceSink::new(&mut small), true), Err(FormError::SinkOverflow));

    let (mut enc_buf, mut enc) = ([0u8; 256], FormEncoder::new());
    let mut sink = SliceSink::new(&mut enc_buf);
    enc.field(b"a b*.-_~!", b"caf\xc3\xa9 &=+", &mut sink).unwrap();
    enc.field(b"k2", b"v2", &mut sink).unwrap();
    assert_eq!(
        (sink.as_slice(), enc.fields_written(), enc.wire_written() as usize, FormEncoder::encoded_len(b"a b*.-_~!")),
        (b"a+b*.-_%7E%21=caf%C3%A9+%26%3D%2B&k2=v2".as_slice(), 2, sink.as_slice().len(), b"a+b*.-_%7E%21".len())
    );
    assert_eq!(decode_all_chunked(sink.as_slice(), 1, FormConfig::new()).unwrap(), vec![(b"a b*.-_~!".to_vec(), b"caf\xc3\xa9 &=+".to_vec()), (b"k2".to_vec(), b"v2".to_vec())]);

    assert_eq!(enc_form(&[(b"simple_key", b"plain_val-1.2*3"), (b"hello world", b"a+b=c&d\xC3\xA9")]), b"simple_key=plain_val-1.2*3&hello+world=a%2Bb%3Dc%26d%C3%A9");
    let mut tiny = [0u8; 4];
    let mut tsink = SliceSink::new(&mut tiny);
    assert_eq!((enc.field(b"k", b"12345", &mut tsink), tsink.as_slice()), (Err(FormError::SinkOverflow), b"".as_slice()));

    let expected_pairs: &[(&[u8], &[u8])] =
        &[(b"k", b"v"), (b"short_key", b"a b+c&d=e"), (b"medium_key_16_bb", b"0123456789abcdef value!"), (b"long_key_over_32_bytes_pure_safe_chars", b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa b")];
    let wire3 = enc_form(expected_pairs);
    let pairs = decode_all_chunked(&wire3, wire3.len(), FormConfig::new()).unwrap();
    assert_eq!(pairs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect::<Vec<_>>(), expected_pairs);
}

#[test]
fn form_batched_decode_error_precedence_overflow_and_bitmask_parity() {
    assert_eq!(enc_form(&[(b"alpha", b"123_456-7.8*"), (b"beta", b"ok")]), b"alpha=123_456-7.8*&beta=ok");

    let mut out = [0u8; 128];
    let mut osink = SliceSink::new(&mut out);
    form_decode_into(&b"%E2%82%AC".repeat(30), &mut osink, true).unwrap();
    assert_eq!(osink.as_slice(), "€".repeat(30).as_bytes());
    let mut msink = SliceSink::new(&mut out);
    form_decode_into(b"abc+def%20ghi+jkl%2Fmno%3Dpqr+stu", &mut msink, true).unwrap();
    assert_eq!(msink.as_slice(), b"abc def ghi jkl/mno=pqr stu");
    for bad in [b"%ZZ".as_slice(), b"a%2", b"a%"] {
        let mut bout = [0u8; 16];
        assert_eq!(form_decode_into(bad, &mut SliceSink::new(&mut bout), true), Err(FormError::InvalidPercentEncoding));
        let mut lsink = SliceSink::new(&mut bout);
        form_decode_into(bad, &mut lsink, false).unwrap();
        assert_eq!(lsink.as_slice(), bad);
    }

    let wire2 = enc_form(&[(b"a b+c", b"x  y+z!@#$%^&*()_short")]);
    assert_eq!(wire2, b"a+b%2Bc=x++y%2Bz%21%40%23%24%25%5E%26*%28%29_short");
    assert_eq!(decode_all_chunked(&wire2, wire2.len(), FormConfig::new().with_reject_nul(true).with_require_utf8(true)).unwrap(), vec![(b"a b+c".to_vec(), b"x  y+z!@#$%^&*()_short".to_vec())]);
    assert_eq!(decode_all_chunked(b"k=abc%00def", 11, FormConfig::new().with_reject_nul(true)), Err(FormError::NullByte));

    let run_two = |cfg: FormConfig, a: &[u8], b: &[u8]| -> Result<(), FormError> {
        let mut dec = FormDecoder::new(cfg);
        for chunk in [a, b] {
            let mut cur = 0;
            while cur < chunk.len() {
                match dec.step(&chunk[cur..])? {
                    FormStep::Name { consumed, .. } | FormStep::Value { consumed, .. } | FormStep::FieldEnd { consumed } => cur += consumed,
                    FormStep::Incomplete { consumed } => {
                        assert_eq!(cur + consumed, chunk.len());
                        break;
                    }
                    FormStep::End { .. } => break,
                }
            }
        }
        while !matches!(dec.finish()?, FormStep::End { .. }) {}
        Ok(())
    };
    let (v_nul, v_utf, n_nul, n_utf) = (
        FormConfig::new().with_max_value_bytes(1).with_reject_nul(true),
        FormConfig::new().with_max_value_bytes(1).with_require_utf8(true),
        FormConfig::new().with_max_name_bytes(1).with_reject_nul(true),
        FormConfig::new().with_max_name_bytes(1).with_require_utf8(true),
    );
    for (cfg, raw, a, b, err) in [
        (v_nul, b"a=x%00".as_slice(), b"a=x%0".as_slice(), b"0".as_slice(), FormError::ValueTooLong),
        (v_nul, b"a=x\x00", b"a=x", b"\x00", FormError::ValueTooLong),
        (v_utf, b"a=x%FF", b"a=x%F", b"F", FormError::ValueTooLong),
        (n_nul, b"a%00=1", b"a%0", b"0=1", FormError::NameTooLong),
        (n_nul, b"a\x00=1", b"a", b"\x00=1", FormError::NameTooLong),
        (n_utf, b"a%FF=1", b"a%F", b"F=1", FormError::NameTooLong),
    ] {
        assert_eq!((decode_all_chunked(raw, raw.len(), cfg), decode_all_chunked(raw, 1, cfg), run_two(cfg, a, b)), (Err(err), Err(err), Err(err)));
    }
    let mut dec = FormDecoder::new(FormConfig::new());
    assert_eq!(dec.field_count(), 0);
    let fields = drive_form_chunked(&mut dec, b"k1=v1&k2=v2&k3=v3", 4).unwrap();
    assert_eq!((fields.len(), dec.field_count()), (3, 3));
    dec.reset();
    assert_eq!(dec.field_count(), 0);

    // NullByte > InvalidUtf8 > TotalBytesTooLarge > SinkOverflow.
    let cfg = FormConfig::new().with_max_total_bytes(4).with_reject_nul(true).with_require_utf8(true);
    let (mut tiny, mut enc) = ([0u8; 2], FormEncoder::with_policy(cfg));
    for (k, v, err) in [
        (b"\xff\x00long".as_slice(), b"val".as_slice(), FormError::NullByte),
        (b"key", b"\xff\x00long", FormError::NullByte),
        (b"\xfflong", b"val", FormError::InvalidUtf8),
        (b"key", b"\xfflong", FormError::InvalidUtf8),
        (b"longkey", b"val", FormError::TotalBytesTooLarge),
        (b"a", b"b", FormError::SinkOverflow),
    ] {
        assert_eq!(enc.field(k, v, &mut SliceSink::new(&mut tiny)), Err(err));
    }

    for b in 0u8..=255 {
        let mut out = [0u8; 16];
        let mut sink = SliceSink::new(&mut out);
        FormEncoder::new().field(b"k", &[b], &mut sink).unwrap();
        let val = &sink.as_slice()[2..];
        if b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_') {
            assert_eq!(val, &[b]);
        } else if b == b' ' {
            assert_eq!(val, b"+");
        } else {
            assert!(val.len() == 3 && val[0] == b'%');
        }
    }
}

#[test]
fn sse_decoder_encoder_whatwg_limits_atomicity_and_hash_derives() {
    let stream = b"\xEF\xBB\xBF: ping\r\nevent:  two-spaces\rdata: line1\r\ndata:line2\nunknown: ignored\r\nretry: not-a-number\nretry: 1500\r\nid: 42\r\n\r\ndata\n\n";
    let expected = vec![
        Ev::Comment(b" ping".to_vec()),
        Ev::Event(b" two-spaces".to_vec()),
        Ev::Data(b"line1".to_vec()),
        Ev::Data(b"line2".to_vec()),
        Ev::Retry(1500),
        Ev::Id(b"42".to_vec()),
        Ev::Dispatch,
        Ev::Data(b"".to_vec()),
        Ev::Dispatch,
    ];
    for chunk in [1usize, 2, 3, 7, 32, stream.len()] {
        assert_eq!(decode_sse_chunked(stream, chunk, SseConfig::new()).unwrap(), expected, "chunk={chunk}");
    }
    for (wire, chunk, cfg, err) in [
        (b"id: abc\x00def\n\n".as_slice(), 1, SseConfig::new(), SseError::InvalidField),
        (b"data: 1234567890\n", 4, SseConfig::new().with_max_line_bytes(8), SseError::LineTooLong),
        (b"data: a\ndata: b\ndata: c\n", 5, SseConfig::new().with_max_fields_per_event(2), SseError::TooManyFields),
        (b"data: 12345\ndata: 67890\n", 8, SseConfig::new().with_max_event_bytes(16), SseError::EventTooLarge),
        (b": 123456789\n", 4, SseConfig::new().with_max_comment_bytes(5), SseError::CommentTooLarge),
        (b"data: hello\n\n", 3, SseConfig::new().with_max_stream_bytes(8), SseError::StreamTooLarge),
    ] {
        assert_eq!(decode_sse_chunked(wire, chunk, cfg), Err(err));
    }

    let (mut raw, mut enc) = ([0u8; 256], SseEncoder::new());
    let mut sink = SliceSink::new(&mut raw);
    for bad in [b"a\nb".as_slice(), b"a\rb", b"a\x00b"] {
        assert_eq!((enc.event(bad, &mut sink), enc.id(bad, &mut sink), enc.comment(bad, &mut sink)), (Err(SseError::InvalidField), Err(SseError::InvalidField), Err(SseError::InvalidField)));
    }
    assert_eq!((sink.as_slice().len(), enc.wire_written()), (0, 0));
    enc.keep_alive(&mut sink).unwrap();
    enc.comment(b"hello", &mut sink).unwrap();
    enc.event(b"token", &mut sink).unwrap();
    enc.id(b"evt-1", &mut sink).unwrap();
    enc.retry(3000, &mut sink).unwrap();
    enc.data(b"line1\r\nline2\nline3\rline4", &mut sink).unwrap();
    enc.end_event(&mut sink).unwrap();
    assert_eq!(sink.as_slice(), b":\n: hello\nevent: token\nid: evt-1\nretry: 3000\ndata: line1\ndata: line2\ndata: line3\ndata: line4\n\n");
    assert_eq!(
        decode_sse_chunked(sink.as_slice(), 1, SseConfig::new()).unwrap(),
        vec![
            Ev::Comment(b"".to_vec()),
            Ev::Comment(b" hello".to_vec()),
            Ev::Event(b"token".to_vec()),
            Ev::Id(b"evt-1".to_vec()),
            Ev::Retry(3000),
            Ev::Data(b"line1".to_vec()),
            Ev::Data(b"line2".to_vec()),
            Ev::Data(b"line3".to_vec()),
            Ev::Data(b"line4".to_vec()),
            Ev::Dispatch
        ]
    );

    let ev = SseEvent::new(b"line1\r\nline2").with_event(b"update").with_id(b"id-7").with_retry(2500);
    let (mut buf, mut enc_ev) = ([0u8; 128], SseEncoder::new());
    let mut esink = SliceSink::new(&mut buf);
    let n = enc_ev.encode_event(&ev, &mut esink).unwrap();
    assert_eq!((esink.as_slice(), n), (b"event: update\nid: id-7\nretry: 2500\ndata: line1\ndata: line2\n\n".as_slice(), esink.as_slice().len()));

    let bad_ev = SseEvent::new(b"ok").with_event(b"good").with_id(b"bad\nid");
    let (mut buf2, mut enc2) = ([0u8; 128], SseEncoder::new());
    let mut sink2 = SliceSink::new(&mut buf2);
    assert_eq!(enc2.encode_event(&bad_ev, &mut sink2), Err(SseError::InvalidField));
    assert!(sink2.as_slice().is_empty() && enc2.wire_written() == 0);
    let mut tiny = [0u8; 8];
    let mut tsink = SliceSink::new(&mut tiny);
    assert_eq!(enc2.encode_event(&ev, &mut tsink), Err(SseError::SinkOverflow));
    assert!(tsink.as_slice().is_empty() && enc2.wire_written() == 0);

    let (ev_c, mut enc_c, mut out_c) = (SseEvent::new(b"hello").with_comment(b"ping").with_event(b"msg").with_id(b"1").with_retry(250), SseEncoder::new(), TestSink::default());
    enc_c.encode_event(&ev_c, &mut out_c).unwrap();
    assert_eq!(out_c.0, b": ping\nevent: msg\nid: 1\nretry: 250\ndata: hello\n\n");

    let (mut se, mut sout) = (SseEncoder::new(), TestSink::default());
    se.retry(4200, &mut sout).unwrap();
    se.data(b"line1\r\nline2\rline3\n", &mut sout).unwrap();
    se.end_event(&mut sout).unwrap();
    assert_eq!(sout.0, b"retry: 4200\ndata: line1\ndata: line2\ndata: line3\ndata:\n\n");

    let (mut renc, mut rout) = (SseEncoder::new(), TestSink::default());
    for (ms, exp) in [(0u64, b"retry: 0\n".as_slice()), (1500, b"retry: 1500\n".as_slice()), (u64::MAX, b"retry: 18446744073709551615\n".as_slice())] {
        let before = rout.0.len();
        assert_eq!((renc.retry(ms, &mut rout).unwrap(), &rout.0[before..]), (exp.len(), exp));
    }
    assert_eq!(renc.wire_written() as usize, rout.0.len());

    // Retry vs no-retry roundtrip.
    let (mut enc_r, mut rbuf) = (SseEncoder::new(), [0u8; 256]);
    let mut rsink = SliceSink::new(&mut rbuf);
    enc_r.encode_event(&SseEvent { event: Some(b"msg"), id: Some(b"1"), retry: None, data: b"hello", comment: None }, &mut rsink).unwrap();
    enc_r.encode_event(&SseEvent { event: Some(b"tick"), id: Some(b"2"), retry: Some(2500), data: b"world", comment: None }, &mut rsink).unwrap();
    enc_r.retry(0, &mut rsink).unwrap();
    let rwire = rsink.as_slice();
    assert!(rwire.starts_with(b"event: msg\nid: 1\ndata: hello\n\n") && rwire.windows(12).any(|w| w == b"retry: 2500\n") && rwire.ends_with(b"retry: 0\n"));
    assert_eq!(decode_sse_chunked(rwire, rwire.len(), SseConfig::new()).unwrap().iter().filter(|e| matches!(e, Ev::Dispatch)).count(), 2);

    // Bare fields and unknown fields.
    assert_eq!(
        decode_sse_chunked(b"event\ndata\nid\nretry\nunknown: ignored\nfoo\nevent: custom\ndata: hi\n\n", 100, SseConfig::new()).unwrap(),
        vec![Ev::Event(b"".to_vec()), Ev::Data(b"".to_vec()), Ev::Id(b"".to_vec()), Ev::Event(b"custom".to_vec()), Ev::Data(b"hi".to_vec()), Ev::Dispatch]
    );

    assert_hash_eq(ev);
    assert_hash_eq(SseError::InvalidField);
    assert_hash_eq(SseConfig::new());
    assert_hash_eq(SseStep::Dispatch { consumed: 1 });
    assert_hash_eq(FormError::NullByte);
    assert_hash_eq(FormConfig::new());
    assert_hash_eq(FormStep::FieldEnd { consumed: 1 });
    assert_hash_eq(FormIter::new(b"a=1&b=2"));
}

#[test]
fn sse_incremental_cursor_split_limits_and_error_display() {
    let mut wire = Vec::from(b"data: ".as_slice());
    wire.extend(core::iter::repeat_n(b'a', 4096));
    wire.extend_from_slice(b"\r\n");
    wire.extend(core::iter::repeat_n(b'z', 4096));
    wire.extend_from_slice(b"\nretry: 1500\n\n");
    let cfg = SseConfig::new().with_max_line_bytes(8192).with_max_event_bytes(16384);
    for chunk in [1usize, 16, 64, wire.len()] {
        let evs = decode_sse_chunked(&wire, chunk, cfg).unwrap();
        assert!(evs.iter().any(|e| matches!(e, Ev::Data(d) if d.len() == 4096)) && evs.contains(&Ev::Retry(1500)) && evs.contains(&Ev::Dispatch));
    }
    let mut dec = SseDecoder::new(SseConfig::new().with_max_line_bytes(10));
    assert_eq!((dec.step(b"data: 1234"), dec.step(b"data: 12345")), (Ok(SseStep::Incomplete { consumed: 0 }), Err(SseError::LineTooLong)));
    assert_eq!(SseDecoder::new(SseConfig::new().with_max_line_bytes(16)).step(&[b'a'; 32]), Err(SseError::LineTooLong));
    let mut dec2 = SseDecoder::new(SseConfig::new().with_max_line_bytes(16));
    assert_eq!((dec2.step(&[b'a'; 10]), dec2.step(&[b'a'; 17])), (Ok(SseStep::Incomplete { consumed: 0 }), Err(SseError::LineTooLong)));
    let mut dec3 = SseDecoder::new(SseConfig::new().with_max_stream_bytes(20));
    assert_eq!(dec3.step(b"data: 123456\n"), Ok(SseStep::Data { data: b"123456", consumed: 13 }));
    assert_eq!((dec3.total_bytes(), dec3.event_fields(), dec3.event_bytes(), dec3.step(b"data: 789012")), (13, 1, 12, Err(SseError::StreamTooLarge)));
    assert_eq!(SseDecoder::new(SseConfig::new().with_max_comment_bytes(8)).step(b":123456789"), Err(SseError::CommentTooLarge));
    let mut dec5 = SseDecoder::new(SseConfig::new().with_max_event_bytes(20));
    assert_eq!((dec5.step(b"data: 12345678\n"), dec5.step(b"data: 90123")), (Ok(SseStep::Data { data: b"12345678", consumed: 15 }), Err(SseError::EventTooLarge)));

    fn assert_display_ne_debug<E: core::fmt::Display + core::fmt::Debug>(errs: &[E]) {
        for e in errs {
            assert!(!format!("{e}").is_empty() && format!("{e}") != format!("{e:?}"));
        }
    }
    assert_display_ne_debug(&[SseError::LineTooLong, SseError::TooManyFields, SseError::EventTooLarge, SseError::CommentTooLarge, SseError::StreamTooLarge, SseError::InvalidField, SseError::SinkOverflow]);
    assert_display_ne_debug(&[
        FormError::TooManyFields,
        FormError::NameTooLong,
        FormError::ValueTooLong,
        FormError::TotalBytesTooLarge,
        FormError::InvalidPercentEncoding,
        FormError::NullByte,
        FormError::InvalidUtf8,
        FormError::SinkOverflow,
    ]);
}

#[cfg(feature = "alloc")]
#[test]
fn alloc_sse_event_decoder_and_collect_form_bounded() {
    use marbhttp_body::form::collect_form_bounded;
    use marbhttp_body::sse::{OwnedSseEvent, SseEventDecoder, SseEventStep};

    let stream = concat!(": keep-alive\n\n", "event: orphan\n\n", "data: hello\ndata: world\nid: 10\nretry: 3000\n\n", "event: custom\ndata: second\n\n", "id:\ndata:\n\n").as_bytes();
    let expected = vec![
        OwnedSseEvent { event: b"message".to_vec(), data: b"hello\nworld".to_vec(), last_event_id: b"10".to_vec(), retry: Some(3000) },
        OwnedSseEvent { event: b"custom".to_vec(), data: b"second".to_vec(), last_event_id: b"10".to_vec(), retry: None },
        OwnedSseEvent { event: b"message".to_vec(), data: b"".to_vec(), last_event_id: b"".to_vec(), retry: None },
    ];
    for chunk in [1usize, 3, 7, stream.len()] {
        let (mut dec, mut buf, mut pos, mut events) = (SseDecoder::new(SseConfig::new()).into_event_decoder(), Vec::new(), 0usize, Vec::new());
        while pos < stream.len() {
            let end = (pos + chunk).min(stream.len());
            buf.extend_from_slice(&stream[pos..end]);
            pos = end;
            loop {
                match dec.step(&buf).unwrap() {
                    SseEventStep::Event { event, consumed } => {
                        events.push(event);
                        buf.drain(..consumed);
                    }
                    SseEventStep::Incomplete { consumed } => {
                        buf.drain(..consumed);
                        break;
                    }
                }
            }
        }
        dec.finish_eof().unwrap();
        assert_eq!((dec.retry(), dec.last_event_id(), events.as_slice()), (Some(3000), b"".as_slice(), expected.as_slice()));
        assert_hash_eq(events[0].clone());
    }

    let step_ev = |d: &mut SseEventDecoder, wire: &[u8]| -> (OwnedSseEvent, usize) {
        let SseEventStep::Event { event, consumed } = d.step(wire).unwrap() else { panic!() };
        (event, consumed)
    };
    let mut dec = SseDecoder::new(SseConfig::new()).into_event_decoder();
    let (event, _) = step_ev(&mut dec, b"id: good\ndata: a\n\n");
    assert_eq!((event.last_event_id.as_slice(), dec.step(b"id: bad\x00id\ndata: b\n\n"), dec.last_event_id()), (b"good".as_slice(), Err(SseError::InvalidField), b"good".as_slice()));

    let mut tdec = SseDecoder::new(SseConfig::new()).into_event_decoder();
    let (event, _) = step_ev(&mut tdec, b"id: committed\ndata: ok\n\n");
    assert_eq!(
        (event.last_event_id.as_slice(), tdec.step(b"id: uncommitted\ndata: partial\n").unwrap(), tdec.last_event_id()),
        (b"committed".as_slice(), SseEventStep::Incomplete { consumed: 30 }, b"committed".as_slice())
    );
    tdec.finish_eof().unwrap();
    assert_eq!(tdec.last_event_id(), b"committed");
    assert_eq!(tdec.step(b"id: stale\n").unwrap(), SseEventStep::Incomplete { consumed: 10 });
    tdec.reset();
    let (after_reset, _) = step_ev(&mut tdec, b"data: fresh\n\n");
    assert_eq!((after_reset.last_event_id.as_slice(), tdec.step(b"id: empty-commit\n\n").unwrap(), tdec.last_event_id()), (b"".as_slice(), SseEventStep::Incomplete { consumed: 18 }, b"empty-commit".as_slice()));
    let (follow, _) = step_ev(&mut tdec, b"data: next\n\n");
    assert_eq!((follow.last_event_id.as_slice(), tdec.step(b"id:\n\n").unwrap(), tdec.last_event_id()), (b"empty-commit".as_slice(), SseEventStep::Incomplete { consumed: 5 }, b"".as_slice()));

    let wire = b"id: 10\ndata: first\n\nevent: custom\ndata: line1\ndata: line2\nretry: 500\n\ndata: third\n\n";
    let (mut sdec, mut ev, mut pos) = (SseEventDecoder::new(SseConfig::new()), OwnedSseEvent::default(), 0);
    for (et, dt, id, rt) in [("message", "first", "10", None), ("custom", "line1\nline2", "10", Some(500)), ("message", "third", "10", None)] {
        let (dispatched, n) = sdec.step_into(&wire[pos..], &mut ev).unwrap();
        assert!(dispatched);
        pos += n;
        assert_eq!((ev.event_str().unwrap(), ev.data_str().unwrap(), ev.last_event_id_str().unwrap(), ev.retry), (et, dt, id, rt));
    }
    assert_eq!((sdec.retry(), pos, sdec.step_into(b"data: partial\n", &mut ev).unwrap()), (Some(500), wire.len(), (false, 14)));

    let mut seeded = SseEventDecoder::from_decoder(SseDecoder::new(SseConfig::new())).with_last_event_id(b"seed-42").unwrap();
    assert_eq!((seeded.last_event_id(), seeded.total_bytes()), (b"seed-42".as_slice(), 0));
    assert_eq!(seeded.decoder_mut().total_bytes(), 0);
    assert_eq!(SseEventDecoder::new(SseConfig::new()).with_last_event_id(b"bad\nid").unwrap_err(), SseError::InvalidField);
    let (sev, consumed) = step_ev(&mut seeded, b"event: tick\nretry: 750\ndata: payload\n\n");
    assert_eq!((consumed, seeded.total_bytes(), sev.last_event_id.as_slice()), (38, 38, b"seed-42".as_slice()));
    let borrowed = sev.as_event();
    assert_eq!((borrowed.event, borrowed.data, borrowed.id, borrowed.retry), (Some(b"tick".as_slice()), b"payload".as_slice(), Some(b"seed-42".as_slice()), Some(750)));
    let (mut enc, mut out) = (SseEncoder::new(), TestSink::default());
    enc.encode_event(&borrowed, &mut out).unwrap();
    assert_eq!(out.0, b"event: tick\nid: seed-42\nretry: 750\ndata: payload\n\n");

    let w_bom = b"\xEF\xBB\xBFevent: update\nid: 42\nretry: 1500\ndata: line1\ndata: line2\n\n";
    let (bev, bc) = step_ev(&mut SseEventDecoder::new(SseConfig::new()), w_bom);
    assert_eq!((bc, bev.event.as_slice(), bev.last_event_id.as_slice(), bev.retry, bev.data.as_slice()), (w_bom.len(), b"update".as_slice(), b"42".as_slice(), Some(1500), b"line1\nline2".as_slice()));

    assert_eq!(
        collect_form_bounded(&mut FormDecoder::new(FormConfig::new()), b"a=1+2&b=hello%20world&empty=", 1024).unwrap(),
        vec![(b"a".to_vec(), b"1 2".to_vec()), (b"b".to_vec(), b"hello world".to_vec()), (b"empty".to_vec(), b"".to_vec())]
    );
    assert_eq!(collect_form_bounded(&mut FormDecoder::new(FormConfig::new()), b"key=1234567890", 8), Err(FormError::TotalBytesTooLarge));
}

#[cfg(feature = "std")]
#[test]
fn std_sse_and_form_readers_and_read_error_sources() {
    use core::error::Error as _;
    use marbhttp_body::form::{FormReadError, FormReader};
    use marbhttp_body::sse::{OwnedSseEvent, SseEventDecoder, SseReadError, SseReader};
    use std::io::{self, Cursor, ErrorKind};

    let wire = b"\xEF\xBB\xBFid: 1\nevent: ping\nretry: 500\ndata: line1\ndata: line2\n\ndata: second\n\ndata: trailing_discarded";
    let (mut reader, mut ev) = (SseReader::<_, _, 16>::with_prefill(Cursor::new(&wire[10..]), SseEventDecoder::new(SseConfig::new()), &wire[..10]), OwnedSseEvent::default());
    for exp in [(b"ping".as_slice(), b"line1\nline2".as_slice(), b"1".as_slice(), Some(500)), (b"message", b"second", b"1", None)] {
        assert!(reader.next_event_into(&mut ev).unwrap());
        assert_eq!((ev.event.as_slice(), ev.data.as_slice(), ev.last_event_id.as_slice(), ev.retry), exp);
    }
    assert!(!reader.next_event_into(&mut ev).unwrap());

    let events: Vec<_> = SseReader::<_, _, 32>::new(Cursor::new(b"data: a\n\ndata: b\n\n".as_slice()), SseEventDecoder::new(SseConfig::new())).collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!((events.len(), events[0].data.as_slice(), events[1].data.as_slice()), (2, b"a".as_slice(), b"b".as_slice()));
    let long_line = [b"data: ".as_slice(), &[b'x'; 64], b"\n\n"].concat();
    assert!(matches!(SseReader::<_, _, 16>::new(Cursor::new(long_line), SseEventDecoder::new(SseConfig::new().with_max_line_bytes(16))).next_event(), Err(SseReadError::Sse(SseError::LineTooLong))));

    let fwire = b"name=hello%20world&plus=a+b&tail=%2Fend";
    let all = FormReader::<_, _, 7>::with_prefill(Cursor::new(&fwire[5..]), FormDecoder::new(FormConfig::new()), &fwire[..5]).collect_all(1024).unwrap();
    assert_eq!(all, vec![(b"name".to_vec(), b"hello world".to_vec()), (b"plus".to_vec(), b"a b".to_vec()), (b"tail".to_vec(), b"/end".to_vec())]);
    assert_eq!(FormReader::<_, _, 5>::new(Cursor::new(fwire.as_slice()), FormDecoder::new(FormConfig::new())).collect::<Result<Vec<_>, _>>().unwrap(), all);

    let check_io_src = |err: &dyn core::error::Error| assert!(err.source().and_then(|e| e.downcast_ref::<io::Error>()).is_some_and(|e| e.kind() == ErrorKind::ConnectionAborted) && !format!("{err}").is_empty());
    let fe = FormReader::<_, _, 16>::new(Cursor::new(b"a=%ZZ".as_slice()), FormDecoder::new(FormConfig::new())).collect_all(64).unwrap_err();
    assert!(matches!(fe, FormReadError::Form(FormError::InvalidPercentEncoding)) && fe.source().and_then(|e| e.downcast_ref::<FormError>()) == Some(&FormError::InvalidPercentEncoding) && !format!("{fe}").is_empty());
    let fio = FormReader::<_, _, 16>::new(crate::common::io::FailReader::new(ErrorKind::ConnectionAborted, "aborted"), FormDecoder::new(FormConfig::new())).collect_all(64).unwrap_err();
    assert!(matches!(fio, FormReadError::Io(ref e) if e.kind() == ErrorKind::ConnectionAborted));
    check_io_src(&fio);
    let se = SseReader::<_, _, 16>::new(Cursor::new(b"id: a\x00b\n\n".as_slice()), SseEventDecoder::new(SseConfig::new())).next_event().unwrap_err();
    assert!(matches!(se, SseReadError::Sse(SseError::InvalidField)) && se.source().and_then(|e| e.downcast_ref::<SseError>()) == Some(&SseError::InvalidField) && !format!("{se}").is_empty());
    let sio = SseReader::<_, _, 16>::new(crate::common::io::FailReader::new(ErrorKind::ConnectionAborted, "aborted"), SseEventDecoder::new(SseConfig::new())).next_event().unwrap_err();
    assert!(matches!(sio, SseReadError::Io(ref e) if e.kind() == ErrorKind::ConnectionAborted));
    check_io_src(&sio);

    let mut sink = TestSink(b"prefix:".to_vec());
    assert_eq!((marbhttp_body::form::form_decode_into(b"hello+world%20%ZZ", &mut sink, true), sink.0.as_slice()), (Err(FormError::InvalidPercentEncoding), b"prefix:".as_slice()));
    assert_eq!((marbhttp_body::form::form_decode_into(b"hello+world%21", &mut sink, true), sink.0.as_slice()), (Ok(12), b"prefix:hello world!".as_slice()));
}

#[test]
fn form_short_run_and_clean_scan_plus_ndjson_reader_sink_overflow_retry() {
    use marbhttp_body::form::{FormConfig, FormEncoder, FormError};

    // FormEncoder alternating short safe runs and frequent escapes.
    let mut enc = FormEncoder::new();
    let mut enc_buf = [0u8; 256];
    let mut enc_sink = SliceSink::new(&mut enc_buf);
    enc.field(b"a b/c+d=e&f", b"0123456789abcdef0123456789abcdef!x/y z", &mut enc_sink).unwrap();
    assert_eq!(enc_sink.as_slice(), b"a+b%2Fc%2Bd%3De%26f=0123456789abcdef0123456789abcdef%21x%2Fy+z");

    // FormDecoder clean-run SIMD scan with non-ASCII bytes at various offsets (0..20) under require_utf8 true/false.
    for offset in [0usize, 7, 15, 16, 17] {
        let mut raw = [b'a'; 36];
        raw[3] = b'=';
        raw[4 + offset] = 0xFF;
        assert_eq!(decode_all_chunked(&raw, raw.len(), FormConfig::new().with_require_utf8(true)), Err(FormError::InvalidUtf8), "expected InvalidUtf8 at offset {offset}");
        assert!(decode_all_chunked(&raw, raw.len(), FormConfig::new().with_require_utf8(false)).is_ok());
    }

    // NdjsonReader SinkOverflow retry on both normal newline-terminated record and EOF trailing record.
    #[cfg(feature = "std")]
    {
        use marbhttp_body::ndjson::{NdjsonConfig, NdjsonDecoder, NdjsonError, NdjsonReadError, NdjsonReader};
        use std::io::Cursor;

        let wire = b"{\"first\":\"0123456789\"}\n{\"last\":\"abcdefghij\"}";
        let mut reader = NdjsonReader::<_, 16>::new(Cursor::new(wire.as_slice()), NdjsonDecoder::new(NdjsonConfig::new().with_allow_trailing_without_lf(true)));

        let mut tiny = [0u8; 8];
        assert!(matches!(reader.next_record_into_sink(&mut SliceSink::new(&mut tiny)), Err(NdjsonReadError::Ndjson(NdjsonError::SinkOverflow))));

        let mut big = [0u8; 64];
        let mut s1 = SliceSink::new(&mut big);
        assert!(reader.next_record_into_sink(&mut s1).unwrap());
        assert_eq!(s1.as_slice(), b"{\"first\":\"0123456789\"}");

        // Trigger SinkOverflow on the trailing EOF record as well, then retry with a larger sink.
        assert!(matches!(reader.next_record_into_sink(&mut SliceSink::new(&mut tiny)), Err(NdjsonReadError::Ndjson(NdjsonError::SinkOverflow))));
        let mut s2 = SliceSink::new(&mut big);
        assert!(reader.next_record_into_sink(&mut s2).unwrap());
        assert_eq!(s2.as_slice(), b"{\"last\":\"abcdefghij\"}");
        assert!(!reader.next_record_into_sink(&mut SliceSink::new(&mut big)).unwrap());
    }
}

#[test]
fn form_encode_safe_run_tail_after_unsafe_byte_regression() {
    let check_encoded = |raw: &[u8], expected_val: &[u8]| {
        let out = enc_form(&[(b"k", raw)]);
        assert_eq!(&out[2..], expected_val);
        assert_eq!(FormEncoder::encoded_len(raw), out.len() - 2);
        assert_eq!(decode_all_chunked(&out, out.len(), FormConfig::new()).unwrap(), vec![(b"k".to_vec(), raw.to_vec())]);
    };

    // Regression test for encode_component_inner exiting the safe-run loop at run == 16 when
    // raw.len() - i < 16, causing the next safe byte to be percent-encoded.
    check_encoded(b"a b0123456789abcdef0123456", b"a+b0123456789abcdef0123456");

    // Sweep safe tail lengths 16..=35 after an unsafe byte, both at end-of-input and followed by another unsafe byte.
    let alphabet = b"0123456789abcdefghijklmnopqrstuvwxyz";
    for safe_len in 16..=35 {
        let mut raw = [b"a ".as_slice(), &alphabet[..safe_len]].concat();
        let mut exp = [b"a+".as_slice(), &alphabet[..safe_len]].concat();
        check_encoded(&raw, &exp);
        raw.push(b'!');
        exp.extend_from_slice(b"%21");
        check_encoded(&raw, &exp);
    }

    // Exact difffuzz failing inputs from PR #631 regression.
    let difffuzz_cases: &[(&[u8], &[u8])] = &[
        (
            &[48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 97, 98, 99, 100, 101, 102, 48, 49, 50, 35, 52, 53, 54, 55, 56, 57, 97, 98, 99, 100, 101, 102, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 97, 130, 98, 99, 100, 101, 102],
            b"0123456789abcdef012%23456789abcdef0123456789a%82bcdef",
        ),
        (
            &[48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 97, 98, 99, 100, 101, 102, 48, 49, 50, 51, 52, 53, 54, 55, 56, 190, 97, 98, 99, 100, 101, 102, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 97, 98, 99, 100, 101, 102],
            b"0123456789abcdef012345678%BEabcdef0123456789abcdef",
        ),
        (&[48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 97, 98, 227, 100, 101, 102, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 97, 98, 99, 100, 101, 102, 48], b"0123456789ab%E3def0123456789abcdef0"),
    ];
    for &(input, expected_val) in difffuzz_cases {
        check_encoded(input, expected_val);
    }
}

#[cfg(feature = "deflate")]
#[test]
fn sse_body_and_body_sse_compose_with_codec_body_and_digest_body() {
    extern crate alloc;
    use alloc::vec;
    use alloc::vec::Vec;
    use marbhttp_body::codec::{CodecBody, GzipDecoder, GzipEncoder};
    use marbhttp_body::sse::OwnedSseEvent;
    use marbhttp_body::{Body, BodyFrame, BodySse, DigestAlgorithms, DigestBody, Full, SseBody, SseBodyItem};

    let items = vec![
        SseBodyItem::keep_alive(),
        SseBodyItem::comment(b"hello comment"),
        SseBodyItem::event(OwnedSseEvent { event: b"update".to_vec(), data: b"line1\nline2".to_vec(), last_event_id: b"42".to_vec(), retry: Some(1500) }),
        SseBodyItem::data(b"second"),
    ];
    let sse_body = marbhttp_body::MapErr::new(SseBody::from_items(items.into_iter()), |_| marbhttp_body::CodecError::InvalidData);
    let mut compressed = DigestBody::content_digest(CodecBody::<_, _, 4096>::new(sse_body, GzipEncoder::new()), DigestAlgorithms::sha256());
    let mut wire = Vec::new();
    let mut has_digest_trailer = false;
    while let Some(frame) = compressed.next_frame().unwrap() {
        match frame {
            BodyFrame::Data(d) => wire.extend_from_slice(&d),
            BodyFrame::Trailers(t) => has_digest_trailer = !t.is_empty(),
        }
    }
    assert!(has_digest_trailer && !wire.is_empty());

    // Decode gzipped SSE stream back through CodecBody + BodySse
    let dec_body = CodecBody::<_, _, 4096>::new(Full::new(wire.as_slice()), GzipDecoder::new());
    let mut body_sse = BodySse::with_config(dec_body, SseConfig::new());
    let events: Vec<_> = (&mut body_sse).collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!((events[0].event.as_slice(), events[0].data.as_slice(), events[0].last_event_id.as_slice(), events[0].retry), (b"update".as_slice(), b"line1\nline2".as_slice(), b"42".as_slice(), Some(1500)));
    assert_eq!((events[1].event.as_slice(), events[1].data.as_slice(), events[1].last_event_id.as_slice(), events[1].retry), (b"message".as_slice(), b"second".as_slice(), b"42".as_slice(), None));
    assert_eq!((body_sse.last_event_id(), body_sse.retry()), (b"42".as_slice(), Some(1500)));
}

#[cfg(feature = "alloc")]
#[test]
fn body_sse_refill_drains_current_spillover_before_eof_and_next_chunk() {
    extern crate alloc;
    use alloc::vec::Vec;
    use marbhttp_body::{BodyFrame, BodySse, IterBody};

    // max_line_bytes = 16 -> BodySse::refill cap = 20 bytes.
    let cfg = SseConfig::new().with_max_line_bytes(16);

    // (a) Oversized spillover chunk followed by EOF:
    // Chunk 1 seeds a partial line into `self.buf` (9 bytes), then Chunk 2 (> room = 11 bytes)
    // fills `self.buf` to `cap` (leaving a partial line `"data: "` in `self.buf` after dispatching
    // event 1) and stashes trailing events in `self.current` across multiple refills before EOF.
    let chunks_eof = [Ok::<_, ()>(BodyFrame::<&[u8], ()>::Data(b"data: abc")), Ok(BodyFrame::Data(b"def\n\ndata: second\n\ndata: third\n\ndata: fourth\n\n"))];
    let events_eof: Vec<_> = BodySse::with_config(IterBody::new(chunks_eof.into_iter()), cfg).collect::<Result<Vec<_>, _>>().unwrap();
    let payloads_eof: Vec<&[u8]> = events_eof.iter().map(|e| e.data.as_slice()).collect();
    assert_eq!(payloads_eof, [b"abcdef".as_slice(), b"second", b"third", b"fourth"]);

    // (b) Multiple chunks where a spillover chunk into `self.current` is followed by another chunk:
    // Chunk 2 spills `"second\n\ndata: third\n\ndata: fi"` into `self.current` while `"data: "` stays
    // in `self.buf`. Chunk 3 completes `"fifth"` and adds `"sixth"`. Spillover bytes must be drained
    // in exact stream order before Chunk 3 is polled (never spliced out of order or overwritten).
    let chunks_multi = [Ok::<_, ()>(BodyFrame::<&[u8], ()>::Data(b"data: abc")), Ok(BodyFrame::Data(b"def\n\ndata: second\n\ndata: third\n\ndata: fi")), Ok(BodyFrame::Data(b"fth\n\ndata: sixth\n\ndata: seventh\n\n"))];
    let events_multi: Vec<_> = BodySse::with_config(IterBody::new(chunks_multi.into_iter()), cfg).collect::<Result<Vec<_>, _>>().unwrap();
    let payloads_multi: Vec<&[u8]> = events_multi.iter().map(|e| e.data.as_slice()).collect();
    assert_eq!(payloads_multi, [b"abcdef".as_slice(), b"second", b"third", b"fifth", b"sixth", b"seventh"]);
}

#[cfg(feature = "std")]
#[test]
fn sse_writer_coalesced_vectored_single_call_and_direct_control_methods() {
    use marbhttp_body::sse::{SseEncoder, SseEvent, SseWriter};
    use std::io::{IoSlice, Write};

    #[derive(Default)]
    struct CountingVecWriter {
        buf: Vec<u8>,
        writes: usize,
        vectored_writes: usize,
    }
    impl Write for CountingVecWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.writes += 1;
            self.buf.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> std::io::Result<usize> {
            self.vectored_writes += 1;
            let mut n = 0;
            for b in bufs {
                self.buf.extend_from_slice(b);
                n += b.len();
            }
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut w_ev = SseWriter::new(CountingVecWriter::default(), SseEncoder::new());
    let ev = SseEvent::new(b"line1\nline2\r\n\nline4").with_event(b"upd").with_id(b"7").with_retry(2500).with_comment(b"note");
    let n_ev = w_ev.encode_event(&ev).unwrap();
    let ev_inner = w_ev.into_inner();
    assert_eq!(ev_inner.vectored_writes, 1, "multi-line encode_event must coalesce headers and data into 1 write_vectored call");
    assert_eq!(ev_inner.writes, 0);

    // Direct zero-alloc control methods + empty comment + single-line/empty data fast paths.
    let mut w = SseWriter::new(CountingVecWriter::default(), SseEncoder::new());
    assert_eq!(w.encode_event(&ev).unwrap(), n_ev);
    let n_ka = w.keep_alive().unwrap();
    let n_ec = w.comment(b"").unwrap();
    let n_rt = w.retry(1000).unwrap();
    let n_sd = w.data(b"single").unwrap();
    let n_ed = w.data(b"").unwrap();
    let n_ee = w.end_event().unwrap();
    let total = n_ev + n_ka + n_ec + n_rt + n_sd + n_ed + n_ee;
    assert_eq!(w.wire_written(), total as u64);

    let mut ref_enc = SseEncoder::new();
    let mut ref_buf = Vec::new();
    ref_enc.encode_event(&ev, &mut ref_buf).unwrap();
    ref_enc.keep_alive(&mut ref_buf).unwrap();
    ref_enc.comment(b"", &mut ref_buf).unwrap();
    ref_enc.retry(1000, &mut ref_buf).unwrap();
    ref_enc.data(b"single", &mut ref_buf).unwrap();
    ref_enc.data(b"", &mut ref_buf).unwrap();
    ref_enc.end_event(&mut ref_buf).unwrap();
    assert_eq!(w.into_inner().buf, ref_buf);
}

#[cfg(feature = "std")]
#[test]
fn std_form_writer_large_escaped_fields_stack_staged_single_pass() {
    use marbhttp_body::form::{collect_form_bounded, FormConfig, FormDecoder, FormEncoder, FormError, FormWriteError, FormWriter};

    let sizes = [64usize, 600, 2500, 10_000];
    let mut fw = FormWriter::new(Vec::new(), FormEncoder::new());
    let mut ref_enc = FormEncoder::new();
    let mut ref_buf = Vec::new();
    let mut expected = Vec::new();
    for (idx, &sz) in sizes.iter().enumerate() {
        let name = format!("field_{idx} & key");
        let val = "hello world & 100% café! ".repeat((sz / 24) + 1);
        let wn = fw.field(name.as_bytes(), val.as_bytes()).unwrap();
        let rn = ref_enc.field(name.as_bytes(), val.as_bytes(), &mut ref_buf).unwrap();
        assert_eq!(wn, rn);
        expected.push((name.into_bytes(), val.into_bytes()));
    }
    let wire = fw.into_inner();
    assert_eq!(wire, ref_buf);
    let decoded = collect_form_bounded(&mut FormDecoder::new(FormConfig::new().with_max_total_bytes(65_536).with_max_value_bytes(32_768)), &wire, 65_536).unwrap();
    assert_eq!(decoded, expected);

    // Bounded FormWriter with large escaped field enforces policy atomically before writing any bytes.
    let cfg = FormConfig::new().with_max_total_bytes(600).with_reject_nul(true).with_require_utf8(true);
    let mut bfw = FormWriter::new(Vec::new(), FormEncoder::with_policy(cfg));
    let big_val = b"hello world & more! ".repeat(40);
    let mut with_nul = b"a ".repeat(200);
    with_nul.push(0);
    let mut with_bad_utf8 = b"a ".repeat(200);
    with_bad_utf8.push(0xFF);
    assert!(matches!(bfw.field(b"k", &big_val), Err(FormWriteError::Form(FormError::TotalBytesTooLarge))));
    assert!(matches!(bfw.field(b"k", &with_nul), Err(FormWriteError::Form(FormError::NullByte))));
    assert!(matches!(bfw.field(b"k", &with_bad_utf8), Err(FormWriteError::Form(FormError::InvalidUtf8))));
    assert!(bfw.into_inner().is_empty());
}
