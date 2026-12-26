mod form_codec {
    use marbhttp_body::form::{form_decode_into, form_decode_slice, FormConfig, FormDecoder, FormEncoder, FormError, FormIter, FormStep};
    use marbhttp_body::SliceSink;
    use marbhttp_header_secure::compact_items;

    compact_items! {
        type Fields = Vec<(Vec<u8>, Vec<u8>)>;
        fn decode_all_chunked(input: &[u8], chunk_size: usize, cfg: FormConfig) -> Result<Fields, FormError> {
            let (mut dec, mut fields, mut name, mut val, mut pos) = (FormDecoder::new(cfg), Vec::new(), Vec::new(), Vec::new(), 0usize);
            while pos < input.len() {
                let (end, mut cur) = ((pos + chunk_size).min(input.len()), pos);
                while cur < end { match dec.step(&input[cur..end])? {
                    FormStep::Name { data, consumed } => { name.extend_from_slice(data); cur += consumed; }
                    FormStep::Value { data, consumed } => { val.extend_from_slice(data); cur += consumed; }
                    FormStep::FieldEnd { consumed } => { fields.push((core::mem::take(&mut name), core::mem::take(&mut val))); cur += consumed; }
                    FormStep::End { .. } => break,
                    FormStep::Incomplete { consumed } => { cur += consumed; assert_eq!(cur, end, "Incomplete must consume to end of chunk"); break; }
                } }
                pos = end;
            }
            loop { match dec.finish()? {
                FormStep::Name { data, .. } => name.extend_from_slice(data), FormStep::Value { data, .. } => val.extend_from_slice(data),
                FormStep::FieldEnd { .. } => fields.push((core::mem::take(&mut name), core::mem::take(&mut val))),
                FormStep::End { .. } => break, FormStep::Incomplete { .. } => panic!("unexpected Incomplete from finish"),
            } }
            assert!(dec.is_done()); Ok(fields)
        }

        #[test] fn form_decoder_whatwg_segments_plus_and_split_percent_across_1byte_chunks() {
            let raw = b"&&a=hello+world&missing_eq&=only_val&=&eq_in_val=a=b=c&pct=%2B%25%26%3D%C3%A9&&";
            let expected = vec![(b"a".to_vec(), b"hello world".to_vec()), (b"missing_eq".to_vec(), b"".to_vec()), (b"".to_vec(), b"only_val".to_vec()), (b"".to_vec(), b"".to_vec()), (b"eq_in_val".to_vec(), b"a=b=c".to_vec()), (b"pct".to_vec(), " +%&=é".as_bytes()[1..].to_vec())];
            for chunk in [1usize, 2, 3, 5, 16, raw.len()] { assert_eq!(decode_all_chunked(raw, chunk, FormConfig::new()).unwrap(), expected, "chunk={chunk}"); }
        }

        #[test] fn form_decoder_strict_vs_lenient_percent_and_nul_utf8_and_caps() {
            for bad in [b"a=%".as_slice(), b"a=%2", b"a=%2G", b"a=%ZZ", b"%2=1", b"a=%2&b=1"] { for chunk in [1, bad.len()] { assert_eq!(decode_all_chunked(bad, chunk, FormConfig::new()), Err(FormError::InvalidPercentEncoding), "bad={bad:?} chunk={chunk}"); } }
            let lenient = FormConfig::new().with_strict_percent(false);
            for chunk in [1, 2, 16] { assert_eq!(decode_all_chunked(b"a=%2&b=%ZZ&c=%", chunk, lenient).unwrap(), vec![(b"a".to_vec(), b"%2".to_vec()), (b"b".to_vec(), b"%ZZ".to_vec()), (b"c".to_vec(), b"%".to_vec())]); }
            let (nul_cfg, utf8_cfg) = (FormConfig::new().with_reject_nul(true), FormConfig::new().with_require_utf8(true));
            assert_eq!((decode_all_chunked(b"a=x%00y", 1, nul_cfg), decode_all_chunked(b"a=x\x00y", 1, nul_cfg)), (Err(FormError::NullByte), Err(FormError::NullByte)));
            assert_eq!(decode_all_chunked(b"k=%E2%82%AC", 1, utf8_cfg).unwrap(), vec![(b"k".to_vec(), "€".as_bytes().to_vec())]);
            assert_eq!((decode_all_chunked(b"k=%E2%82", 1, utf8_cfg), decode_all_chunked(b"k=%FF", 1, utf8_cfg)), (Err(FormError::InvalidUtf8), Err(FormError::InvalidUtf8)));
            for (w, ch, cfg, err) in [
                (b"a=1&b=2&c=3".as_slice(), 2, FormConfig::new().with_max_fields(2), FormError::TooManyFields), (b"abcd=1", 1, FormConfig::new().with_max_name_bytes(3), FormError::NameTooLong),
                (b"a=1234", 1, FormConfig::new().with_max_value_bytes(3), FormError::ValueTooLong), (b"a=123456", 2, FormConfig::new().with_max_total_bytes(5), FormError::TotalBytesTooLarge),
            ] { assert_eq!(decode_all_chunked(w, ch, cfg), Err(err)); }
        }

        #[test] fn form_iter_decode_helpers_and_whatwg_encoder_roundtrip() {
            assert_eq!(FormIter::new(b"&a=1+2&&b&c=d=e&").collect::<Vec<_>>(), vec![(b"a".as_slice(), b"1+2".as_slice()), (b"b", b""), (b"c", b"d=e")]);
            let (mut out, mut small) = ([0u8; 64], [0u8; 3]);
            assert_eq!(form_decode_slice(b"hello+world%21%20%7E", &mut out, true).unwrap(), b"hello world! ~");
            assert_eq!(form_decode_slice(b"bad%2", &mut out, true), Err(FormError::InvalidPercentEncoding)); assert_eq!(form_decode_slice(b"bad%2", &mut out, false).unwrap(), b"bad%2");
            assert_eq!(form_decode_into(b"abcd", &mut SliceSink::new(&mut small), true), Err(FormError::SinkOverflow));
            let (mut enc_buf, mut enc) = ([0u8; 256], FormEncoder::new()); let mut sink = SliceSink::new(&mut enc_buf);
            enc.field(b"a b*.-_~!", b"caf\xc3\xa9 &=+", &mut sink).unwrap(); enc.field(b"k2", b"v2", &mut sink).unwrap();
            assert_eq!((sink.as_slice(), enc.fields_written(), enc.wire_written() as usize, FormEncoder::encoded_len(b"a b*.-_~!")), (b"a+b*.-_%7E%21=caf%C3%A9+%26%3D%2B&k2=v2".as_slice(), 2, sink.as_slice().len(), b"a+b*.-_%7E%21".len()));
            assert_eq!(decode_all_chunked(sink.as_slice(), 1, FormConfig::new()).unwrap(), vec![(b"a b*.-_~!".to_vec(), b"caf\xc3\xa9 &=+".to_vec()), (b"k2".to_vec(), b"v2".to_vec())]);
        }
    }
}

mod sse_codec {
    use marbhttp_body::sse::{SseConfig, SseDecoder, SseEncoder, SseError, SseStep};
    use marbhttp_body::SliceSink;
    use marbhttp_header_secure::compact_items;

    compact_items! {
        #[derive(Debug, PartialEq, Eq)] enum Ev { Data(Vec<u8>), Event(Vec<u8>), Id(Vec<u8>), Retry(u64), Comment(Vec<u8>), Dispatch }
        fn decode_sse_chunked(input: &[u8], chunk_size: usize, cfg: SseConfig) -> Result<Vec<Ev>, SseError> {
            let (mut dec, mut out, mut buf, mut pos) = (SseDecoder::new(cfg), Vec::new(), Vec::new(), 0usize);
            while pos < input.len() {
                let end = (pos + chunk_size).min(input.len()); buf.extend_from_slice(&input[pos..end]); pos = end;
                loop { match dec.step(&buf)? {
                    SseStep::Data { data, consumed } => { out.push(Ev::Data(data.to_vec())); buf.drain(..consumed); }
                    SseStep::EventType { event, consumed } => { out.push(Ev::Event(event.to_vec())); buf.drain(..consumed); }
                    SseStep::Id { id, consumed } => { out.push(Ev::Id(id.to_vec())); buf.drain(..consumed); }
                    SseStep::Retry { millis, consumed } => { out.push(Ev::Retry(millis)); buf.drain(..consumed); }
                    SseStep::Comment { comment, consumed } => { out.push(Ev::Comment(comment.to_vec())); buf.drain(..consumed); }
                    SseStep::Dispatch { consumed } => { out.push(Ev::Dispatch); buf.drain(..consumed); }
                    SseStep::Incomplete { consumed } => { buf.drain(..consumed); break; }
                } }
            }
            dec.finish_eof()?; Ok(out)
        }

        #[test] fn sse_decoder_bom_line_endings_split_crlf_and_whatwg_rules() {
            let stream = b"\xEF\xBB\xBF: ping\r\nevent:  two-spaces\rdata: line1\r\ndata:line2\nunknown: ignored\r\nretry: not-a-number\nretry: 1500\r\nid: 42\r\n\r\ndata\n\n";
            let expected = vec![Ev::Comment(b" ping".to_vec()), Ev::Event(b" two-spaces".to_vec()), Ev::Data(b"line1".to_vec()), Ev::Data(b"line2".to_vec()), Ev::Retry(1500), Ev::Id(b"42".to_vec()), Ev::Dispatch, Ev::Data(b"".to_vec()), Ev::Dispatch];
            for chunk in [1usize, 2, 3, 7, 32, stream.len()] { assert_eq!(decode_sse_chunked(stream, chunk, SseConfig::new()).unwrap(), expected, "chunk={chunk}"); }
        }

        #[test] fn sse_decoder_rejects_nul_in_id_and_enforces_limits() {
            for (wire, chunk, cfg, err) in [
                (b"id: abc\x00def\n\n".as_slice(), 1, SseConfig::new(), SseError::InvalidField), (b"data: 1234567890\n", 4, SseConfig::new().with_max_line_bytes(8), SseError::LineTooLong),
                (b"data: a\ndata: b\ndata: c\n", 5, SseConfig::new().with_max_fields_per_event(2), SseError::TooManyFields), (b"data: 12345\ndata: 67890\n", 8, SseConfig::new().with_max_event_bytes(16), SseError::EventTooLarge),
                (b": 123456789\n", 4, SseConfig::new().with_max_comment_bytes(5), SseError::CommentTooLarge), (b"data: hello\n\n", 3, SseConfig::new().with_max_stream_bytes(8), SseError::StreamTooLarge),
            ] { assert_eq!(decode_sse_chunked(wire, chunk, cfg), Err(err)); }
        }

        #[test] fn sse_encoder_injection_safety_and_roundtrip() {
            let (mut raw, mut enc) = ([0u8; 256], SseEncoder::new()); let mut sink = SliceSink::new(&mut raw);
            for bad in [b"a\nb".as_slice(), b"a\rb", b"a\x00b"] { assert_eq!((enc.event(bad, &mut sink), enc.id(bad, &mut sink), enc.comment(bad, &mut sink)), (Err(SseError::InvalidField), Err(SseError::InvalidField), Err(SseError::InvalidField))); }
            assert_eq!((sink.as_slice().len(), enc.wire_written()), (0, 0));
            enc.keep_alive(&mut sink).unwrap(); enc.comment(b"hello", &mut sink).unwrap(); enc.event(b"token", &mut sink).unwrap(); enc.id(b"evt-1", &mut sink).unwrap();
            enc.retry(3000, &mut sink).unwrap(); enc.data(b"line1\r\nline2\nline3\rline4", &mut sink).unwrap(); enc.end_event(&mut sink).unwrap();
            assert_eq!(sink.as_slice(), b":\n: hello\nevent: token\nid: evt-1\nretry: 3000\ndata: line1\ndata: line2\ndata: line3\ndata: line4\n\n");
            assert_eq!(decode_sse_chunked(sink.as_slice(), 1, SseConfig::new()).unwrap(), vec![Ev::Comment(b"".to_vec()), Ev::Comment(b" hello".to_vec()), Ev::Event(b"token".to_vec()), Ev::Id(b"evt-1".to_vec()), Ev::Retry(3000), Ev::Data(b"line1".to_vec()), Ev::Data(b"line2".to_vec()), Ev::Data(b"line3".to_vec()), Ev::Data(b"line4".to_vec()), Ev::Dispatch]);
        }
    }
}

#[path = "common/hash.rs"]
mod hash_util;

mod sse_form_and_hash_guards {
    use super::hash_util::assert_hash_eq;
    use marbhttp_body::form::{FormConfig, FormError, FormIter, FormStep};
    use marbhttp_body::sse::{SseConfig, SseEncoder, SseError, SseEvent, SseStep};
    use marbhttp_body::SliceSink;

    #[test]
    fn sse_event_builder_encode_event_atomicity_and_hash_derives() {
        let ev = SseEvent::new(b"line1\r\nline2").with_event(b"update").with_id(b"id-7").with_retry(2500);
        let mut buf = [0u8; 128];
        let mut enc = SseEncoder::new();
        let mut sink = SliceSink::new(&mut buf);
        let n = enc.encode_event(&ev, &mut sink).unwrap();
        assert_eq!(sink.as_slice(), b"event: update\nid: id-7\nretry: 2500\ndata: line1\ndata: line2\n\n");
        assert_eq!(n, sink.as_slice().len());

        // Atomic rollback on invalid field (newline in id) and tiny sink
        let bad_ev = SseEvent::new(b"ok").with_event(b"good").with_id(b"bad\nid");
        let mut buf2 = [0u8; 128];
        let mut enc2 = SseEncoder::new();
        let mut sink2 = SliceSink::new(&mut buf2);
        assert_eq!(enc2.encode_event(&bad_ev, &mut sink2), Err(SseError::InvalidField));
        assert!(sink2.as_slice().is_empty() && enc2.wire_written() == 0);

        let mut tiny = [0u8; 8];
        let mut tsink = SliceSink::new(&mut tiny);
        assert_eq!(enc2.encode_event(&ev, &mut tsink), Err(SseError::SinkOverflow));
        assert!(tsink.as_slice().is_empty() && enc2.wire_written() == 0);

        // Hash derives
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

        let stream = concat!(": keep-alive\n\n", "event: orphan\n\n", "data: hello\ndata: world\nid: 10\nretry: 3000\n\n", "event: custom\ndata: second\n\n", "id:\ndata:\n\n",).as_bytes();

        for chunk in [1usize, 3, 7, stream.len()] {
            let mut dec = SseDecoder::new(SseConfig::new()).into_event_decoder();
            let (mut buf, mut pos, mut events) = (Vec::new(), 0usize, Vec::new());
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
            assert_eq!(dec.retry(), Some(3000));
            assert_eq!(dec.last_event_id(), b"");
            assert_eq!(
                events,
                vec![
                    OwnedSseEvent { event: b"message".to_vec(), data: b"hello\nworld".to_vec(), last_event_id: b"10".to_vec(), retry: Some(3000) },
                    OwnedSseEvent { event: b"custom".to_vec(), data: b"second".to_vec(), last_event_id: b"10".to_vec(), retry: None },
                    OwnedSseEvent { event: b"message".to_vec(), data: b"".to_vec(), last_event_id: b"".to_vec(), retry: None },
                ],
                "chunk={chunk}"
            );
            assert_hash_eq(events[0].clone());
        }

        // NUL in id rejected without mutating last_event_id
        let mut dec = SseDecoder::new(SseConfig::new()).into_event_decoder();
        let SseEventStep::Event { event, .. } = dec.step(b"id: good\ndata: a\n\n").unwrap() else { panic!() };
        assert_eq!(event.last_event_id, b"good");
        assert_eq!(dec.step(b"id: bad\x00id\ndata: b\n\n"), Err(SseError::InvalidField));
        assert_eq!(dec.last_event_id(), b"good");

        // Truncated SSE stream with uncommitted id: must not mutate last_event_id before dispatch or on finish_eof
        let mut tdec = SseDecoder::new(SseConfig::new()).into_event_decoder();
        let SseEventStep::Event { event, .. } = tdec.step(b"id: committed\ndata: ok\n\n").unwrap() else { panic!() };
        assert_eq!(event.last_event_id, b"committed");
        assert_eq!(tdec.step(b"id: uncommitted\ndata: partial\n").unwrap(), SseEventStep::Incomplete { consumed: 30 });
        assert_eq!(tdec.last_event_id(), b"committed");
        tdec.finish_eof().unwrap();
        assert_eq!(tdec.last_event_id(), b"committed");

        // reset() clears staged pending_id so it cannot leak into subsequent events
        assert_eq!(tdec.step(b"id: stale\n").unwrap(), SseEventStep::Incomplete { consumed: 10 });
        tdec.reset();
        let SseEventStep::Event { event: after_reset, .. } = tdec.step(b"data: fresh\n\n").unwrap() else { panic!() };
        assert_eq!(after_reset.last_event_id, b"");

        // WHATWG: blank line commits id: even when data buffer is empty (no event dispatched)
        assert_eq!(tdec.step(b"id: empty-commit\n\n").unwrap(), SseEventStep::Incomplete { consumed: 18 });
        assert_eq!(tdec.last_event_id(), b"empty-commit");
        let SseEventStep::Event { event: follow, .. } = tdec.step(b"data: next\n\n").unwrap() else { panic!() };
        assert_eq!(follow.last_event_id, b"empty-commit");
        assert_eq!(tdec.step(b"id:\n\n").unwrap(), SseEventStep::Incomplete { consumed: 5 });
        assert_eq!(tdec.last_event_id(), b"");
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn sse_event_decoder_step_into_reuses_buffers_and_matches_step() {
        use marbhttp_body::sse::{OwnedSseEvent, SseConfig, SseEventDecoder};

        let wire = b"id: 10\ndata: first\n\nevent: custom\ndata: line1\ndata: line2\nretry: 500\n\ndata: third\n\n";
        let mut dec = SseEventDecoder::new(SseConfig::new());
        let mut ev = OwnedSseEvent::default();
        let mut pos = 0;

        // Event 1: default "message", id = "10"
        let (dispatched, n) = dec.step_into(&wire[pos..], &mut ev).unwrap();
        assert!(dispatched);
        pos += n;
        assert_eq!((ev.event_str().unwrap(), ev.data_str().unwrap(), ev.last_event_id_str().unwrap(), ev.retry), ("message", "first", "10", None));

        // Event 2: custom type, multi-line data, same id = "10", retry = 500
        let (dispatched, n) = dec.step_into(&wire[pos..], &mut ev).unwrap();
        assert!(dispatched);
        pos += n;
        assert_eq!((ev.event_str().unwrap(), ev.data_str().unwrap(), ev.last_event_id_str().unwrap(), ev.retry), ("custom", "line1\nline2", "10", Some(500)));

        // Event 3: back to default "message", unchanged id = "10", per-event retry cleared while dec.retry() persists
        let (dispatched, n) = dec.step_into(&wire[pos..], &mut ev).unwrap();
        assert!(dispatched);
        pos += n;
        assert_eq!((ev.event_str().unwrap(), ev.data_str().unwrap(), ev.last_event_id_str().unwrap(), ev.retry), ("message", "third", "10", None));
        assert_eq!(dec.retry(), Some(500));
        assert_eq!(pos, wire.len());

        // Incomplete chunk returns (false, consumed)
        let (dispatched, n) = dec.step_into(b"data: partial\n", &mut ev).unwrap();
        assert!(!dispatched);
        assert_eq!(n, 14);
    }
}
