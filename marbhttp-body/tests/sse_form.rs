#[path = "common/form_driver.rs"]
mod form_driver;

mod form_codec {
    use super::form_driver::{drive_form_chunked, Fields};
    use marbhttp_body::form::{form_decode_into, form_decode_slice, FormConfig, FormDecoder, FormEncoder, FormError, FormIter};
    use marbhttp_body::SliceSink;
    pub(super) fn decode_all_chunked(input: &[u8], chunk_size: usize, cfg: FormConfig) -> Result<Fields, FormError> {
        let mut dec = FormDecoder::new(cfg);
        drive_form_chunked(&mut dec, input, chunk_size)
    }

    #[test]
    fn form_decoder_whatwg_segments_plus_and_split_percent_across_1byte_chunks() {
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
    }

    #[test]
    fn form_decoder_strict_vs_lenient_percent_and_nul_utf8_and_caps() {
        for bad in [b"a=%".as_slice(), b"a=%2", b"a=%2G", b"a=%ZZ", b"%2=1", b"a=%2&b=1"] {
            for chunk in [1, bad.len()] {
                assert_eq!(decode_all_chunked(bad, chunk, FormConfig::new()), Err(FormError::InvalidPercentEncoding), "bad={bad:?} chunk={chunk}");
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
    }

    #[test]
    fn form_iter_decode_helpers_and_whatwg_encoder_roundtrip() {
        assert_eq!(FormIter::new(b"&a=1+2&&b&c=d=e&").collect::<Vec<_>>(), vec![(b"a".as_slice(), b"1+2".as_slice()), (b"b", b""), (b"c", b"d=e")]);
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
    }
}

mod sse_codec {
    use marbhttp_body::sse::{SseConfig, SseDecoder, SseEncoder, SseError, SseStep};
    use marbhttp_body::SliceSink;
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
                match dec.step(&buf)? {
                    SseStep::Data { data, consumed } => {
                        out.push(Ev::Data(data.to_vec()));
                        buf.drain(..consumed);
                    }
                    SseStep::EventType { event, consumed } => {
                        out.push(Ev::Event(event.to_vec()));
                        buf.drain(..consumed);
                    }
                    SseStep::Id { id, consumed } => {
                        out.push(Ev::Id(id.to_vec()));
                        buf.drain(..consumed);
                    }
                    SseStep::Retry { millis, consumed } => {
                        out.push(Ev::Retry(millis));
                        buf.drain(..consumed);
                    }
                    SseStep::Comment { comment, consumed } => {
                        out.push(Ev::Comment(comment.to_vec()));
                        buf.drain(..consumed);
                    }
                    SseStep::Dispatch { consumed } => {
                        out.push(Ev::Dispatch);
                        buf.drain(..consumed);
                    }
                    SseStep::Incomplete { consumed } => {
                        buf.drain(..consumed);
                        break;
                    }
                }
            }
        }
        dec.finish_eof()?;
        Ok(out)
    }

    #[test]
    fn sse_decoder_bom_line_endings_split_crlf_and_whatwg_rules() {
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
    }

    #[test]
    fn sse_decoder_rejects_nul_in_id_and_enforces_limits() {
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
    }

    #[test]
    fn sse_encoder_injection_safety_and_roundtrip() {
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
    }
}

#[path = "common/hash.rs"]
mod hash_util;
#[path = "common/test_sink.rs"]
mod test_sink;

mod sse_form_and_hash_guards {
    use super::hash_util::assert_hash_eq;
    use marbhttp_body::form::{FormConfig, FormError, FormIter, FormStep};
    use marbhttp_body::sse::{SseConfig, SseEncoder, SseError, SseEvent, SseStep};
    use marbhttp_body::SliceSink;
    #[test]
    fn sse_event_builder_encode_event_atomicity_and_hash_derives() {
        let ev = SseEvent::new(b"line1\r\nline2").with_event(b"update").with_id(b"id-7").with_retry(2500);
        let (mut buf, mut enc) = ([0u8; 128], SseEncoder::new());
        let mut sink = SliceSink::new(&mut buf);
        let n = enc.encode_event(&ev, &mut sink).unwrap();
        assert_eq!((sink.as_slice(), n), (b"event: update\nid: id-7\nretry: 2500\ndata: line1\ndata: line2\n\n".as_slice(), sink.as_slice().len()));

        let bad_ev = SseEvent::new(b"ok").with_event(b"good").with_id(b"bad\nid");
        let (mut buf2, mut enc2) = ([0u8; 128], SseEncoder::new());
        let mut sink2 = SliceSink::new(&mut buf2);
        assert_eq!(enc2.encode_event(&bad_ev, &mut sink2), Err(SseError::InvalidField));
        assert!(sink2.as_slice().is_empty() && enc2.wire_written() == 0);
        let mut tiny = [0u8; 8];
        let mut tsink = SliceSink::new(&mut tiny);
        assert_eq!(enc2.encode_event(&ev, &mut tsink), Err(SseError::SinkOverflow));
        assert!(tsink.as_slice().is_empty() && enc2.wire_written() == 0);

        assert_hash_eq(ev);
        assert_hash_eq(SseError::InvalidField);
        assert_hash_eq(SseConfig::new());
        assert_hash_eq(SseStep::Dispatch { consumed: 1 });
        assert_hash_eq(FormError::NullByte);
        assert_hash_eq(FormConfig::new());
        assert_hash_eq(FormStep::FieldEnd { consumed: 1 });
        assert_hash_eq(FormIter::new(b"a=1&b=2"));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn sse_event_decoder_whatwg_assembly_and_last_event_id() {
        use marbhttp_body::sse::{OwnedSseEvent, SseDecoder, SseEventStep};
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
            assert_eq!((dec.retry(), dec.last_event_id()), (Some(3000), b"".as_slice()));
            assert_eq!(events, expected, "chunk={chunk}");
            assert_hash_eq(events[0].clone());
        }

        let mut dec = SseDecoder::new(SseConfig::new()).into_event_decoder();
        let SseEventStep::Event { event, .. } = dec.step(b"id: good\ndata: a\n\n").unwrap() else { panic!() };
        assert_eq!((event.last_event_id.as_slice(), dec.step(b"id: bad\x00id\ndata: b\n\n"), dec.last_event_id()), (b"good".as_slice(), Err(SseError::InvalidField), b"good".as_slice()));

        let mut tdec = SseDecoder::new(SseConfig::new()).into_event_decoder();
        let SseEventStep::Event { event, .. } = tdec.step(b"id: committed\ndata: ok\n\n").unwrap() else { panic!() };
        assert_eq!(
            (event.last_event_id.as_slice(), tdec.step(b"id: uncommitted\ndata: partial\n").unwrap(), tdec.last_event_id()),
            (b"committed".as_slice(), SseEventStep::Incomplete { consumed: 30 }, b"committed".as_slice())
        );
        tdec.finish_eof().unwrap();
        assert_eq!(tdec.last_event_id(), b"committed");

        assert_eq!(tdec.step(b"id: stale\n").unwrap(), SseEventStep::Incomplete { consumed: 10 });
        tdec.reset();
        let SseEventStep::Event { event: after_reset, .. } = tdec.step(b"data: fresh\n\n").unwrap() else { panic!() };
        assert_eq!(after_reset.last_event_id, b"");

        assert_eq!((tdec.step(b"id: empty-commit\n\n").unwrap(), tdec.last_event_id()), (SseEventStep::Incomplete { consumed: 18 }, b"empty-commit".as_slice()));
        let SseEventStep::Event { event: follow, .. } = tdec.step(b"data: next\n\n").unwrap() else { panic!() };
        assert_eq!((follow.last_event_id.as_slice(), tdec.step(b"id:\n\n").unwrap(), tdec.last_event_id()), (b"empty-commit".as_slice(), SseEventStep::Incomplete { consumed: 5 }, b"".as_slice()));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn sse_event_decoder_step_into_reuses_buffers_and_matches_step() {
        use marbhttp_body::sse::{OwnedSseEvent, SseConfig, SseEventDecoder};
        let wire = b"id: 10\ndata: first\n\nevent: custom\ndata: line1\ndata: line2\nretry: 500\n\ndata: third\n\n";
        let (mut dec, mut ev, mut pos) = (SseEventDecoder::new(SseConfig::new()), OwnedSseEvent::default(), 0);
        for (et, dt, id, rt) in [("message", "first", "10", None), ("custom", "line1\nline2", "10", Some(500)), ("message", "third", "10", None)] {
            let (dispatched, n) = dec.step_into(&wire[pos..], &mut ev).unwrap();
            assert!(dispatched);
            pos += n;
            assert_eq!((ev.event_str().unwrap(), ev.data_str().unwrap(), ev.last_event_id_str().unwrap(), ev.retry), (et, dt, id, rt));
        }
        assert_eq!((dec.retry(), pos, dec.step_into(b"data: partial\n", &mut ev).unwrap()), (Some(500), wire.len(), (false, 14)));
    }
}

mod sse_form_relocated_and_api_coverage {
    use super::form_codec::decode_all_chunked;
    use super::test_sink::TestSink;
    use marbhttp_body::form::{FormConfig, FormEncoder, FormError, FormIter};
    use marbhttp_body::sse::{SseConfig, SseDecoder, SseEncoder, SseError, SseEvent, SseStep};
    use marbhttp_body::SliceSink;
    #[test]
    fn sse_incremental_cursor_split_and_long_unknown_field() {
        let mut wire = Vec::from(b"data: ".as_slice());
        wire.extend(core::iter::repeat_n(b'a', 4096));
        wire.extend_from_slice(b"\r\n");
        wire.extend(core::iter::repeat_n(b'z', 4096));
        wire.extend_from_slice(b"\nretry: 1500\n\n");
        let cfg = SseConfig::new().with_max_line_bytes(8192).with_max_event_bytes(16384);
        for chunk in [1usize, 16, 64, wire.len()] {
            let (mut dec, mut cur, mut avail, mut got_data, mut got_retry, mut dispatched) = (SseDecoder::new(cfg), 0usize, chunk.min(wire.len()), Vec::new(), None, false);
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
                    SseStep::EventType { consumed, .. } | SseStep::Id { consumed, .. } | SseStep::Comment { consumed, .. } => cur += consumed,
                }
                avail = avail.max(cur);
            }
            assert!(got_data.len() == 4096 && got_retry == Some(1500) && dispatched);
            dec.finish_eof().unwrap();
        }
        let mut dec = SseDecoder::new(SseConfig::new().with_max_line_bytes(10));
        assert_eq!((dec.step(b"data: 1234"), dec.step(b"data: 12345")), (Ok(SseStep::Incomplete { consumed: 0 }), Err(SseError::LineTooLong)));
    }

    #[test]
    fn form_encoder_single_pass_and_sse_encoder_retry_and_data() {
        let (mut enc, mut out) = (FormEncoder::new(), TestSink::default());
        enc.field(b"simple_key", b"plain_val-1.2*3", &mut out).unwrap();
        enc.field(b"hello world", b"a+b=c&d\xC3\xA9", &mut out).unwrap();
        assert_eq!(out.0, b"simple_key=plain_val-1.2*3&hello+world=a%2Bb%3Dc%26d%C3%A9");
        assert_eq!(decode_all_chunked(&out.0, out.0.len(), FormConfig::new()).unwrap(), vec![(b"simple_key".to_vec(), b"plain_val-1.2*3".to_vec()), (b"hello world".to_vec(), b"a+b=c&d\xC3\xA9".to_vec())]);
        let mut tiny = [0u8; 4];
        let mut sink = SliceSink::new(&mut tiny);
        assert_eq!((enc.field(b"k", b"12345", &mut sink), sink.as_slice()), (Err(FormError::SinkOverflow), b"".as_slice()));
        let (mut se, mut sout) = (SseEncoder::new(), TestSink::default());
        se.retry(4200, &mut sout).unwrap();
        se.data(b"line1\r\nline2\rline3\n", &mut sout).unwrap();
        se.end_event(&mut sout).unwrap();
        assert_eq!(sout.0, b"retry: 4200\ndata: line1\ndata: line2\ndata: line3\ndata:\n\n");
    }

    #[test]
    fn form_iter_single_pass_and_encoder_roundtrip_lengths() {
        type Pair<'a> = (&'a [u8], &'a [u8]);
        for &(raw, expected) in &[
            (b"".as_slice(), &[][..]),
            (b"&&&", &[]),
            (b"&&a=1&&b&&=val&&c=x=y&", &[(b"a".as_slice(), b"1".as_slice()), (b"b", b""), (b"", b"val"), (b"c", b"x=y")]),
            (
                b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb&key_only_longer_than_thirty_two_bytes_xyz",
                &[(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".as_slice(), b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".as_slice()), (b"key_only_longer_than_thirty_two_bytes_xyz", b"")],
            ),
        ] as &[(&[u8], &[Pair<'_>])]
        {
            assert_eq!(FormIter::new(raw).collect::<Vec<_>>().as_slice(), expected);
        }
        let (mut enc, mut buf) = (FormEncoder::new(), [0u8; 512]);
        let mut sink = SliceSink::new(&mut buf);
        let expected_pairs: &[(&[u8], &[u8])] =
            &[(b"k", b"v"), (b"short_key", b"a b+c&d=e"), (b"medium_key_16_bb", b"0123456789abcdef value!"), (b"long_key_over_32_bytes_pure_safe_chars", b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa b")];
        for &(k, v) in expected_pairs {
            enc.field(k, v, &mut sink).unwrap();
        }
        let pairs = decode_all_chunked(sink.as_slice(), sink.as_slice().len(), FormConfig::new()).unwrap();
        assert_eq!(pairs.len(), expected_pairs.len());
        for (got, &(ek, ev)) in pairs.iter().zip(expected_pairs) {
            assert_eq!((got.0.as_slice(), got.1.as_slice()), (ek, ev));
        }
    }

    #[test]
    fn sse_enforces_all_limits_and_accessors() {
        assert_eq!(SseDecoder::new(SseConfig::new().with_max_line_bytes(16)).step(&[b'a'; 32]), Err(SseError::LineTooLong));
        let mut dec2 = SseDecoder::new(SseConfig::new().with_max_line_bytes(16));
        assert_eq!((dec2.step(&[b'a'; 10]), dec2.step(&[b'a'; 17])), (Ok(SseStep::Incomplete { consumed: 0 }), Err(SseError::LineTooLong)));
        let mut dec3 = SseDecoder::new(SseConfig::new().with_max_stream_bytes(20));
        assert_eq!(dec3.step(b"data: 123456\n"), Ok(SseStep::Data { data: b"123456", consumed: 13 }));
        assert_eq!((dec3.total_bytes(), dec3.event_fields(), dec3.event_bytes(), dec3.step(b"data: 789012")), (13, 1, 12, Err(SseError::StreamTooLarge)));
        assert_eq!(SseDecoder::new(SseConfig::new().with_max_comment_bytes(8)).step(b":123456789"), Err(SseError::CommentTooLarge));
        let mut dec5 = SseDecoder::new(SseConfig::new().with_max_event_bytes(20));
        assert_eq!((dec5.step(b"data: 12345678\n"), dec5.step(b"data: 90123")), (Ok(SseStep::Data { data: b"12345678", consumed: 15 }), Err(SseError::EventTooLarge)));
        let (ev, mut enc, mut out) = (SseEvent::new(b"hello").with_comment(b"ping").with_event(b"msg").with_id(b"1").with_retry(250), SseEncoder::new(), TestSink::default());
        enc.encode_event(&ev, &mut out).unwrap();
        assert_eq!(out.0, b": ping\nevent: msg\nid: 1\nretry: 250\ndata: hello\n\n");
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn sse_event_decoder_from_decoder_with_last_event_id_accessors_and_as_event() {
        use marbhttp_body::sse::{SseEventDecoder, SseEventStep};
        let mut dec = SseEventDecoder::from_decoder(SseDecoder::new(SseConfig::new())).with_last_event_id(b"seed-42").unwrap();
        assert_eq!((dec.last_event_id(), dec.total_bytes()), (b"seed-42".as_slice(), 0));
        assert_eq!(dec.decoder_mut().total_bytes(), 0);
        assert_eq!(SseEventDecoder::new(SseConfig::new()).with_last_event_id(b"bad\nid").unwrap_err(), SseError::InvalidField);
        let SseEventStep::Event { event, consumed } = dec.step(b"event: tick\nretry: 750\ndata: payload\n\n").unwrap() else { panic!("expected event") };
        assert_eq!((consumed, dec.total_bytes(), dec.decoder_mut().total_bytes(), event.last_event_id.as_slice()), (38, 38, 38, b"seed-42".as_slice()));
        let borrowed = event.as_event();
        assert_eq!((borrowed.event, borrowed.data, borrowed.id, borrowed.retry), (Some(b"tick".as_slice()), b"payload".as_slice(), Some(b"seed-42".as_slice()), Some(750)));
        let (mut enc, mut out) = (SseEncoder::new(), TestSink::default());
        enc.encode_event(&borrowed, &mut out).unwrap();
        assert_eq!(out.0, b"event: tick\nid: seed-42\nretry: 750\ndata: payload\n\n");
    }

    #[test]
    fn sse_encoder_retry_digit_bypass_formatting_and_wire_written() {
        let (mut enc, mut out) = (SseEncoder::new(), TestSink::default());
        for (ms, expected) in [(0u64, b"retry: 0\n".as_slice()), (1500, b"retry: 1500\n".as_slice()), (u64::MAX, b"retry: 18446744073709551615\n".as_slice())] {
            let before = out.0.len();
            let n = enc.retry(ms, &mut out).unwrap();
            assert_eq!((n, &out.0[before..]), (expected.len(), expected));
        }
        assert_eq!(enc.wire_written() as usize, out.0.len());
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn collect_form_bounded_decodes_and_enforces_cap() {
        use marbhttp_body::form::{collect_form_bounded, FormConfig, FormDecoder, FormError};
        let mut dec = FormDecoder::new(FormConfig::new());
        let fields = collect_form_bounded(&mut dec, b"a=1+2&b=hello%20world&empty=", 1024).unwrap();
        assert_eq!(fields, vec![(b"a".to_vec(), b"1 2".to_vec()), (b"b".to_vec(), b"hello world".to_vec()), (b"empty".to_vec(), b"".to_vec())]);
        let mut dec2 = FormDecoder::new(FormConfig::new());
        assert_eq!(collect_form_bounded(&mut dec2, b"key=1234567890", 8), Err(FormError::TotalBytesTooLarge));
    }

    #[cfg(feature = "std")]
    #[test]
    fn sse_reader_streams_reuses_buffers_handles_bom_prefill_and_limits() {
        use marbhttp_body::sse::{OwnedSseEvent, SseEventDecoder, SseReadError, SseReader};
        use std::io::Cursor;

        let wire = b"\xEF\xBB\xBFid: 1\nevent: ping\nretry: 500\ndata: line1\ndata: line2\n\ndata: second\n\ndata: trailing_discarded";
        let mut reader = SseReader::<_, _, 16>::with_prefill(Cursor::new(&wire[10..]), SseEventDecoder::new(SseConfig::new()), &wire[..10]);
        let mut ev = OwnedSseEvent::default();
        assert!(reader.next_event_into(&mut ev).unwrap());
        assert_eq!((ev.event.as_slice(), ev.data.as_slice(), ev.last_event_id.as_slice(), ev.retry), (b"ping".as_slice(), b"line1\nline2".as_slice(), b"1".as_slice(), Some(500)));
        assert!(reader.next_event_into(&mut ev).unwrap());
        assert_eq!((ev.event.as_slice(), ev.data.as_slice(), ev.last_event_id.as_slice(), ev.retry), (b"message".as_slice(), b"second".as_slice(), b"1".as_slice(), None));
        assert!(!reader.next_event_into(&mut ev).unwrap());

        // Iterator interface
        let events: Vec<_> = SseReader::<_, _, 32>::new(Cursor::new(b"data: a\n\ndata: b\n\n".as_slice()), SseEventDecoder::new(SseConfig::new())).collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!((events[0].data.as_slice(), events[1].data.as_slice()), (b"a".as_slice(), b"b".as_slice()));

        // LineTooLong error when line exceeds configured max_line_bytes
        let long_line = [b"data: ".as_slice(), &[b'x'; 64], b"\n\n"].concat();
        let mut r_lim = SseReader::<_, _, 16>::new(Cursor::new(long_line), SseEventDecoder::new(SseConfig::new().with_max_line_bytes(16)));
        assert!(matches!(r_lim.next_event(), Err(SseReadError::Sse(SseError::LineTooLong))));
    }

    #[cfg(feature = "std")]
    #[test]
    fn form_reader_streams_split_percent_prefill_and_iterator() {
        use marbhttp_body::form::{FormConfig, FormDecoder, FormReader};
        use std::io::Cursor;

        let wire = b"name=hello%20world&plus=a+b&tail=%2Fend";
        let mut reader = FormReader::<_, _, 7>::with_prefill(Cursor::new(&wire[5..]), FormDecoder::new(FormConfig::new()), &wire[..5]);
        let all = reader.collect_all(1024).unwrap();
        assert_eq!(all, vec![(b"name".to_vec(), b"hello world".to_vec()), (b"plus".to_vec(), b"a b".to_vec()), (b"tail".to_vec(), b"/end".to_vec())]);

        let iter_fields: Vec<_> = FormReader::<_, _, 5>::new(Cursor::new(wire.as_slice()), FormDecoder::new(FormConfig::new())).collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(iter_fields, all);
    }

    #[test]
    fn sse_encode_event_atomicity_and_form_batched_decode_dense_escapes() {
        use marbhttp_body::form::{form_decode_into, FormEncoder, FormError};
        use marbhttp_body::sse::{SseEncoder, SseError, SseEvent};
        use marbhttp_body::SliceSink;

        // SseEncoder::encode_event writes 0 bytes on InvalidField or SinkOverflow.
        let mut buf = [0u8; 64];
        let mut sink = SliceSink::new(&mut buf);
        let mut enc = SseEncoder::new();
        let bad_ev = SseEvent { event: Some(b"good"), id: Some(b"bad\nid"), retry: Some(100), comment: None, data: b"payload" };
        assert_eq!(enc.encode_event(&bad_ev, &mut sink), Err(SseError::InvalidField));
        assert!(sink.as_slice().is_empty());
        let mut tiny = [0u8; 8];
        let mut tiny_sink = SliceSink::new(&mut tiny);
        let ovf_ev = SseEvent { event: Some(b"msg"), id: Some(b"1"), retry: Some(50), comment: None, data: b"hello\nworld" };
        assert_eq!(enc.encode_event(&ovf_ev, &mut tiny_sink), Err(SseError::SinkOverflow));
        assert!(tiny_sink.as_slice().is_empty());

        // FormEncoder all-safe fast path + separator handling.
        let mut fbuf = [0u8; 64];
        let mut fsink = SliceSink::new(&mut fbuf);
        let mut fenc = FormEncoder::new();
        fenc.field(b"alpha", b"123_456-7.8*", &mut fsink).unwrap();
        fenc.field(b"beta", b"ok", &mut fsink).unwrap();
        assert_eq!(fsink.as_slice(), b"alpha=123_456-7.8*&beta=ok");

        // Dense percent-encoded UTF-8 (>64B to exercise stack buffer flushes) + mixed literal/+/%XX.
        let dense_in = b"%E2%82%AC".repeat(30); // 30 Euro signs -> 90 decoded bytes
        let mut out = [0u8; 128];
        let mut osink = SliceSink::new(&mut out);
        form_decode_into(&dense_in, &mut osink, true).unwrap();
        assert_eq!(osink.as_slice(), "€".repeat(30).as_bytes());

        let mixed_in = b"abc+def%20ghi+jkl%2Fmno%3Dpqr+stu";
        let mut mout = [0u8; 64];
        let mut msink = SliceSink::new(&mut mout);
        form_decode_into(mixed_in, &mut msink, true).unwrap();
        assert_eq!(msink.as_slice(), b"abc def ghi jkl/mno=pqr stu");

        // Strict vs non-strict malformed escapes.
        for bad in [b"%ZZ".as_slice(), b"a%2".as_slice(), b"a%".as_slice()] {
            let mut bout = [0u8; 16];
            assert_eq!(form_decode_into(bad, &mut SliceSink::new(&mut bout), true), Err(FormError::InvalidPercentEncoding));
            let mut lsink = SliceSink::new(&mut bout);
            form_decode_into(bad, &mut lsink, false).unwrap();
            assert_eq!(lsink.as_slice(), bad);
        }

        // Wave 36a: SSE bare fields, unknown fields, and step_into event_type swap.
        let wire = b"event\ndata\nid\nretry\nunknown: ignored\nfoo\nevent: custom\ndata: hi\n\n";
        let mut sdec = SseDecoder::new(SseConfig::new());
        let mut pos = 0;
        let mut steps = Vec::new();
        while pos < wire.len() {
            let st = sdec.step(&wire[pos..]).unwrap();
            let c = match st {
                SseStep::Data { consumed, .. }
                | SseStep::EventType { consumed, .. }
                | SseStep::Id { consumed, .. }
                | SseStep::Retry { consumed, .. }
                | SseStep::Comment { consumed, .. }
                | SseStep::Dispatch { consumed }
                | SseStep::Incomplete { consumed } => consumed,
            };
            steps.push(st);
            pos += c;
        }
        assert!(matches!(steps[0], SseStep::EventType { event: b"", .. }));
        assert!(matches!(steps[1], SseStep::Data { data: b"", .. }));
        assert!(matches!(steps[2], SseStep::Id { id: b"", .. }));
        assert!(matches!(steps[3], SseStep::EventType { event: b"custom", .. }));
        assert!(matches!(steps[4], SseStep::Data { data: b"hi", .. }));
        assert!(matches!(steps[5], SseStep::Dispatch { .. }));

        #[cfg(feature = "alloc")]
        {
            use marbhttp_body::sse::{OwnedSseEvent, SseEventDecoder};
            let mut edec = SseEventDecoder::new(SseConfig::new());
            let mut ev = OwnedSseEvent::default();
            let (dispatched, consumed) = edec.step_into(b"event: ping\ndata: ok\n\n", &mut ev).unwrap();
            assert!(dispatched && consumed == 22);
            assert_eq!((ev.event.as_slice(), ev.data.as_slice()), (b"ping".as_slice(), b"ok".as_slice()));
            // Second event with default event type clears/reuses ev.event cleanly.
            let (d2, c2) = edec.step_into(b"data: two\n\n", &mut ev).unwrap();
            assert!(d2 && c2 == 11);
            assert_eq!((ev.event.as_slice(), ev.data.as_slice()), (b"message".as_slice(), b"two".as_slice()));
        }

        // Wave 36a: FormEncoder adjacent unsafe bytes + short safe prefixes + FormDecoder escape coalescing + NUL/UTF-8 check.
        {
            use marbhttp_body::form::{FormConfig, FormDecoder, FormStep};
            let mut fbuf2 = [0u8; 128];
            let mut fsink2 = SliceSink::new(&mut fbuf2);
            let mut fenc2 = FormEncoder::new();
            fenc2.field(b"a b+c", b"x  y+z!@#$%^&*()_short", &mut fsink2).unwrap();
            let fwire = fsink2.as_slice();
            assert_eq!(fwire, b"a+b%2Bc=x++y%2Bz%21%40%23%24%25%5E%26*%28%29_short");
            let mut fdec = FormDecoder::new(FormConfig::new().with_reject_nul(true).with_require_utf8(true));
            let mut dec_val = Vec::new();
            let mut fpos = 0;
            while fpos < fwire.len() {
                match fdec.step(&fwire[fpos..]).unwrap() {
                    FormStep::Name { consumed, .. } | FormStep::FieldEnd { consumed } | FormStep::End { consumed } | FormStep::Incomplete { consumed } => fpos += consumed,
                    FormStep::Value { data, consumed } => {
                        dec_val.extend_from_slice(data);
                        fpos += consumed;
                    }
                }
            }
            assert_eq!(dec_val, b"x  y+z!@#$%^&*()_short");
            // NUL inside percent-encoded escape must still be rejected.
            let mut fdec_nul = FormDecoder::new(FormConfig::new().with_reject_nul(true));
            let mut np = 0;
            let mut got_nul = false;
            let nul_wire = b"k=abc%00def";
            while np < nul_wire.len() {
                match fdec_nul.step(&nul_wire[np..]) {
                    Ok(FormStep::Name { consumed, .. } | FormStep::Value { consumed, .. } | FormStep::FieldEnd { consumed } | FormStep::End { consumed } | FormStep::Incomplete { consumed }) => np += consumed,
                    Err(FormError::NullByte) => {
                        got_nul = true;
                        break;
                    }
                    Err(e) => panic!("unexpected error: {e:?}"),
                }
            }
            assert!(got_nul);
        }
    }

    #[test]
    fn form_decoder_error_precedence_size_before_content_and_field_count() {
        use marbhttp_body::form::{FormConfig, FormDecoder, FormStep};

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
            loop {
                if matches!(dec.finish()?, FormStep::End { .. }) {
                    break;
                }
            }
            Ok(())
        };

        // ValueTooLong must precede NullByte and InvalidUtf8 regardless of chunk boundaries.
        let cfg_val_nul = FormConfig::new().with_max_value_bytes(1).with_reject_nul(true);
        assert_eq!(decode_all_chunked(b"a=x%00", 6, cfg_val_nul), Err(FormError::ValueTooLong));
        assert_eq!(decode_all_chunked(b"a=x%00", 1, cfg_val_nul), Err(FormError::ValueTooLong));
        assert_eq!(run_two(cfg_val_nul, b"a=x%0", b"0"), Err(FormError::ValueTooLong));
        assert_eq!(decode_all_chunked(b"a=x\x00", 4, cfg_val_nul), Err(FormError::ValueTooLong));
        assert_eq!(decode_all_chunked(b"a=x\x00", 1, cfg_val_nul), Err(FormError::ValueTooLong));

        let cfg_val_utf8 = FormConfig::new().with_max_value_bytes(1).with_require_utf8(true);
        assert_eq!(decode_all_chunked(b"a=x%FF", 6, cfg_val_utf8), Err(FormError::ValueTooLong));
        assert_eq!(run_two(cfg_val_utf8, b"a=x%F", b"F"), Err(FormError::ValueTooLong));

        // NameTooLong must precede NullByte and InvalidUtf8 regardless of chunk boundaries.
        let cfg_name_nul = FormConfig::new().with_max_name_bytes(1).with_reject_nul(true);
        assert_eq!(decode_all_chunked(b"a%00=1", 6, cfg_name_nul), Err(FormError::NameTooLong));
        assert_eq!(run_two(cfg_name_nul, b"a%0", b"0=1"), Err(FormError::NameTooLong));
        assert_eq!(decode_all_chunked(b"a\x00=1", 4, cfg_name_nul), Err(FormError::NameTooLong));

        let cfg_name_utf8 = FormConfig::new().with_max_name_bytes(1).with_require_utf8(true);
        assert_eq!(decode_all_chunked(b"a%FF=1", 6, cfg_name_utf8), Err(FormError::NameTooLong));
        assert_eq!(run_two(cfg_name_utf8, b"a%F", b"F=1"), Err(FormError::NameTooLong));

        // FormDecoder::field_count tracks completed fields and resets cleanly.
        let mut dec = FormDecoder::new(FormConfig::new());
        assert_eq!(dec.field_count(), 0);
        let fields = super::form_driver::drive_form_chunked(&mut dec, b"k1=v1&k2=v2&k3=v3", 4).unwrap();
        assert_eq!((fields.len(), dec.field_count()), (3, 3));
        dec.reset();
        assert_eq!(dec.field_count(), 0);
    }

    #[test]
    fn sse_and_form_error_display_and_read_error_source() {
        for e in [SseError::LineTooLong, SseError::TooManyFields, SseError::EventTooLarge, SseError::CommentTooLarge, SseError::StreamTooLarge, SseError::InvalidField, SseError::SinkOverflow] {
            assert!(!format!("{e}").is_empty() && format!("{e}") != format!("{e:?}"));
        }
        for e in [
            FormError::TooManyFields,
            FormError::NameTooLong,
            FormError::ValueTooLong,
            FormError::TotalBytesTooLarge,
            FormError::InvalidPercentEncoding,
            FormError::NullByte,
            FormError::InvalidUtf8,
            FormError::SinkOverflow,
        ] {
            assert!(!format!("{e}").is_empty() && format!("{e}") != format!("{e:?}"));
        }
        #[cfg(feature = "std")]
        {
            use core::error::Error as _;
            use marbhttp_body::form::{FormConfig, FormDecoder, FormReadError, FormReader};
            use marbhttp_body::sse::{SseEventDecoder, SseReadError, SseReader};
            use std::io::{self, Cursor, ErrorKind, Read};

            struct FailReader;
            impl Read for FailReader {
                fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                    Err(io::Error::new(ErrorKind::ConnectionAborted, "aborted"))
                }
            }

            let mut fr_bad = FormReader::<_, _, 16>::new(Cursor::new(b"a=%ZZ".as_slice()), FormDecoder::new(FormConfig::new()));
            let fe = fr_bad.collect_all(64).unwrap_err();
            assert!(matches!(fe, FormReadError::Form(FormError::InvalidPercentEncoding)));
            assert!(fe.source().and_then(|e| e.downcast_ref::<FormError>()) == Some(&FormError::InvalidPercentEncoding) && !format!("{fe}").is_empty());

            let mut fr_io = FormReader::<_, _, 16>::new(FailReader, FormDecoder::new(FormConfig::new()));
            let fio = fr_io.collect_all(64).unwrap_err();
            assert!(matches!(fio, FormReadError::Io(ref e) if e.kind() == ErrorKind::ConnectionAborted));
            assert!(fio.source().and_then(|e| e.downcast_ref::<io::Error>()).is_some_and(|e| e.kind() == ErrorKind::ConnectionAborted) && !format!("{fio}").is_empty());

            let mut sr_bad = SseReader::<_, _, 16>::new(Cursor::new(b"id: a\x00b\n\n".as_slice()), SseEventDecoder::new(SseConfig::new()));
            let se = sr_bad.next_event().unwrap_err();
            assert!(matches!(se, SseReadError::Sse(SseError::InvalidField)));
            assert!(se.source().and_then(|e| e.downcast_ref::<SseError>()) == Some(&SseError::InvalidField) && !format!("{se}").is_empty());

            let mut sr_io = SseReader::<_, _, 16>::new(FailReader, SseEventDecoder::new(SseConfig::new()));
            let sio = sr_io.next_event().unwrap_err();
            assert!(matches!(sio, SseReadError::Io(ref e) if e.kind() == ErrorKind::ConnectionAborted));
            assert!(sio.source().and_then(|e| e.downcast_ref::<io::Error>()).is_some_and(|e| e.kind() == ErrorKind::ConnectionAborted) && !format!("{sio}").is_empty());
        }
    }

    #[test]
    fn form_encoder_overflow_precedence_and_bitmask_parity() {
        use marbhttp_body::form::{FormConfig, FormEncoder, FormError};
        use marbhttp_header_secure::SliceSink;

        // NullByte > InvalidUtf8 > TotalBytesTooLarge even when sink overflows.
        let cfg = FormConfig::new().with_max_total_bytes(4).with_reject_nul(true).with_require_utf8(true);
        let mut tiny = [0u8; 2];
        let mut enc = FormEncoder::new();
        assert_eq!(enc.field_checked(b"\xff\x00long", b"val", &cfg, &mut SliceSink::new(&mut tiny)), Err(FormError::NullByte));
        assert_eq!(enc.field_checked(b"key", b"\xff\x00long", &cfg, &mut SliceSink::new(&mut tiny)), Err(FormError::NullByte));
        assert_eq!(enc.field_checked(b"\xfflong", b"val", &cfg, &mut SliceSink::new(&mut tiny)), Err(FormError::InvalidUtf8));
        assert_eq!(enc.field_checked(b"key", b"\xfflong", &cfg, &mut SliceSink::new(&mut tiny)), Err(FormError::InvalidUtf8));
        assert_eq!(enc.field_checked(b"longkey", b"val", &cfg, &mut SliceSink::new(&mut tiny)), Err(FormError::TotalBytesTooLarge));
        assert_eq!(enc.field_checked(b"a", b"b", &cfg, &mut SliceSink::new(&mut tiny)), Err(FormError::SinkOverflow));

        // Verify FORM_SAFE_MASK matches WHATWG application/x-www-form-urlencoded safe set for all 0..=255.
        for b in 0u8..=255 {
            let mut out = [0u8; 16];
            let mut sink = SliceSink::new(&mut out);
            let mut e = FormEncoder::new();
            e.field(b"k", &[b], &mut sink).unwrap();
            let val = &sink.as_slice()[2..];
            let expected_safe = b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_');
            if expected_safe {
                assert_eq!(val, &[b], "byte {b:#x} should be unescaped");
            } else if b == b' ' {
                assert_eq!(val, b"+");
            } else {
                assert_eq!(val.len(), 3, "byte {b:#x} should be percent-encoded");
                assert_eq!(val[0], b'%');
            }
        }
    }
}
