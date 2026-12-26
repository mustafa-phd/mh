use marbhttp_body_secure::form::{FormError, FormStep, SecureFormConfig, SecureFormDecoder, SecureFormEncoder};
use marbhttp_body_secure::sse::{SecureSseConfig, SecureSseDecoder, SecureSseEncoder, SseError, SseStep};
use marbhttp_body_secure::SliceSink;
use marbhttp_header_secure::compact_items;

compact_items! {
    #[test] fn secure_form_decoder_and_encoder_enforce_hardened_policy() {
        let mut dec = SecureFormDecoder::new(SecureFormConfig::new().with_max_fields(2).with_max_name_bytes(4).with_max_value_bytes(8));
        for (raw, err) in [(b"a=%00".as_slice(), FormError::NullByte), (b"a=%FF", FormError::InvalidUtf8), (b"a=%2Z", FormError::InvalidPercentEncoding), (b"a=123456789", FormError::ValueTooLong)] {
            assert_eq!(dec.step(raw), Ok(FormStep::Name { data: b"a", consumed: 1 })); assert_eq!(dec.step(&raw[1..]), Err(err)); dec.reset();
        }
        assert_eq!(dec.step(b"toolong=1"), Err(FormError::NameTooLong));
        let (mut buf, mut enc) = ([0u8; 128], SecureFormEncoder::new(SecureFormConfig::new().with_max_fields(2).with_max_name_bytes(8).with_max_value_bytes(16)));
        let mut sink = SliceSink::new(&mut buf);
        assert_eq!((enc.field(b"k\x00", b"v", &mut sink), enc.field(b"k", b"\xff", &mut sink)), (Err(FormError::NullByte), Err(FormError::InvalidUtf8)));
        enc.field(b"user", b"alice bob", &mut sink).unwrap(); enc.field(b"role", b"admin", &mut sink).unwrap();
        assert_eq!((enc.field(b"extra", b"1", &mut sink), sink.as_slice()), (Err(FormError::TooManyFields), b"user=alice+bob&role=admin".as_slice()));
        let (mut dec2, mut pos, mut pairs, mut n, mut v) = (SecureFormDecoder::new(SecureFormConfig::new()), 0, Vec::new(), Vec::new(), Vec::new());
        while pos < sink.as_slice().len() { match dec2.step(&sink.as_slice()[pos..]).unwrap() { FormStep::Name { data, consumed } => { n.extend_from_slice(data); pos += consumed; } FormStep::Value { data, consumed } => { v.extend_from_slice(data); pos += consumed; } FormStep::FieldEnd { consumed } => { pairs.push((core::mem::take(&mut n), core::mem::take(&mut v))); pos += consumed; } FormStep::End { .. } | FormStep::Incomplete { .. } => break } }
        loop { match dec2.finish().unwrap() { FormStep::FieldEnd { .. } => pairs.push((core::mem::take(&mut n), core::mem::take(&mut v))), FormStep::End { .. } => break, _ => {} } }
        assert_eq!(pairs, vec![(b"user".to_vec(), b"alice bob".to_vec()), (b"role".to_vec(), b"admin".to_vec())]);
    }

    #[test] fn secure_sse_decoder_and_encoder_enforce_hardened_policy() {
        let cfg = SecureSseConfig::new().with_max_line_bytes(32).with_max_fields_per_event(2).with_max_event_bytes(48).with_max_comment_bytes(16).with_max_stream_bytes(64);
        let mut dec = SecureSseDecoder::new(cfg);
        assert_eq!(dec.step(b"id: bad\x00id\n"), Err(SseError::InvalidField)); dec.reset();
        assert_eq!(dec.step(b": 012345678901234567\n"), Err(SseError::CommentTooLarge)); dec.reset();
        assert_eq!((dec.step(b"data: 1\ndata: 2\ndata: 3\n"), dec.step(b"data: 2\ndata: 3\n"), dec.step(b"data: 3\n")), (Ok(SseStep::Data { data: b"1", consumed: 8 }), Ok(SseStep::Data { data: b"2", consumed: 8 }), Err(SseError::TooManyFields)));
        let (mut buf, mut enc) = ([0u8; 128], SecureSseEncoder::new(cfg)); let mut sink = SliceSink::new(&mut buf);
        assert_eq!((enc.event(b"bad\nevent", &mut sink), enc.comment(b"012345678901234567", &mut sink)), (Err(SseError::InvalidField), Err(SseError::CommentTooLarge)));
        enc.event(b"msg", &mut sink).unwrap(); enc.data(b"ok", &mut sink).unwrap();
        assert_eq!(enc.id(b"third", &mut sink), Err(SseError::TooManyFields));
        enc.end_event(&mut sink).unwrap(); assert_eq!(sink.as_slice(), b"event: msg\ndata: ok\n\n");
    }
}

#[path = "../../marbhttp-body/tests/common/hash.rs"]
mod hash_util;
#[path = "../../marbhttp-body/tests/common/test_sink.rs"]
mod test_sink;

mod secure_sse_form_guards {
    use super::hash_util::assert_hash_eq;
    use marbhttp_body_secure::form::SecureFormConfig;
    use marbhttp_body_secure::sse::{SecureSseConfig, SecureSseEncoder, SseError, SseEvent};
    use marbhttp_body_secure::SliceSink;
    use marbhttp_header_secure::compact_items;

    compact_items! {
        #[test] fn secure_sse_encoder_keep_alive_and_encode_event_limits_regression() {
            let mut buf = [0u8; 32];
            let (mut enc_line0, mut sink0) = (SecureSseEncoder::new(SecureSseConfig::new().with_max_line_bytes(0)), SliceSink::new(&mut buf));
            assert!(enc_line0.keep_alive(&mut sink0) == Err(SseError::LineTooLong) && sink0.as_slice().is_empty() && enc_line0.wire_written() == 0);
            let (mut enc_line1, mut sink_l1) = (SecureSseEncoder::new(SecureSseConfig::new().with_max_line_bytes(1)), SliceSink::new(&mut buf));
            assert_eq!((enc_line1.keep_alive(&mut sink_l1), enc_line1.comment(b"x", &mut sink_l1), sink_l1.as_slice(), enc_line1.wire_written()), (Ok(2), Err(SseError::LineTooLong), b":\n".as_slice(), 2));
            let (mut enc_stream1, mut sink1) = (SecureSseEncoder::new(SecureSseConfig::new().with_max_stream_bytes(1)), SliceSink::new(&mut buf));
            assert!(enc_stream1.keep_alive(&mut sink1) == Err(SseError::StreamTooLarge) && sink1.as_slice().is_empty() && enc_stream1.wire_written() == 0);
            let (mut enc_stream4, mut sink4) = (SecureSseEncoder::new(SecureSseConfig::new().with_max_stream_bytes(4)), SliceSink::new(&mut buf));
            assert_eq!((enc_stream4.keep_alive(&mut sink4), enc_stream4.keep_alive(&mut sink4), enc_stream4.keep_alive(&mut sink4), sink4.as_slice(), enc_stream4.wire_written()), (Ok(2), Ok(2), Err(SseError::StreamTooLarge), b":\n:\n".as_slice(), 4));
            let (mut enc_ovf, mut b0, mut b1) = (SecureSseEncoder::new(SecureSseConfig::new()), [0u8; 0], [0u8; 1]);
            assert_eq!((enc_ovf.keep_alive(&mut SliceSink::new(&mut b0)), enc_ovf.keep_alive(&mut SliceSink::new(&mut b1)), enc_ovf.wire_written()), (Err(SseError::SinkOverflow), Err(SseError::SinkOverflow), 0));
            let (mut enc_mix, mut sink_mix) = (SecureSseEncoder::new(SecureSseConfig::new().with_max_comment_bytes(3).with_max_stream_bytes(16)), SliceSink::new(&mut buf));
            assert_eq!((enc_mix.keep_alive(&mut sink_mix), enc_mix.comment(b"ok", &mut sink_mix), enc_mix.data(b"hi", &mut sink_mix), enc_mix.keep_alive(&mut sink_mix), enc_mix.end_event(&mut sink_mix)), (Ok(2), Ok(5), Ok(9), Err(SseError::StreamTooLarge), Err(SseError::StreamTooLarge)));
            assert_eq!((sink_mix.as_slice(), enc_mix.wire_written()), (b":\n: ok\ndata: hi\n".as_slice(), 16));

            let (mut enc, mut out) = (SecureSseEncoder::new(SecureSseConfig::new().with_max_fields_per_event(2)), [0u8; 128]);
            let mut sink = SliceSink::new(&mut out);
            assert_eq!(enc.encode_event(&SseEvent::new(b"a\nb").with_event(b"e"), &mut sink), Err(SseError::TooManyFields));
            assert!(sink.as_slice().is_empty() && enc.wire_written() == 0);
            enc.encode_event(&SseEvent::new(b"hi").with_id(b"1"), &mut sink).unwrap();
            assert_eq!(sink.as_slice(), b"id: 1\ndata: hi\n\n");
            assert_hash_eq(SecureSseConfig::new()); assert_hash_eq(SecureFormConfig::new());
        }

        #[cfg(feature = "alloc")] #[test] fn secure_sse_event_decoder_whatwg_assembly_and_limits() {
            use marbhttp_body_secure::sse::{OwnedSseEvent, SecureSseDecoder, SecureSseEventDecoder, SseEventStep};
            let cfg = SecureSseConfig::new().with_max_line_bytes(32).with_max_fields_per_event(4);
            let (mut dec, wire, mut pos, mut events) = (SecureSseDecoder::new(cfg).into_event_decoder(), b": ping\n\nid: 7\ndata: a\ndata: b\n\ndata: c\n\n", 0usize, Vec::new());
            while pos < wire.len() { match dec.step(&wire[pos..]).unwrap() { SseEventStep::Event { event, consumed } => { events.push(event); pos += consumed; } SseEventStep::Incomplete { consumed } => { pos += consumed; if consumed == 0 { break; } } } }
            dec.finish_eof().unwrap();
            assert_eq!((events.len(), dec.last_event_id()), (2, b"7".as_slice()));
            assert_eq!((events[0].event_str().unwrap(), events[0].data_str().unwrap(), events[0].last_event_id_str().unwrap()), ("message", "a\nb", "7"));
            assert_eq!((events[1].event_str().unwrap(), events[1].data_str().unwrap(), events[1].last_event_id_str().unwrap()), ("message", "c", "7"));
            assert_eq!(SecureSseDecoder::new(SecureSseConfig::new().with_max_fields_per_event(1)).into_event_decoder().step(b"data: 1\ndata: 2\n\n"), Err(SseError::TooManyFields));

            let (mut dec_reuse, mut ev) = (SecureSseEventDecoder::new(SecureSseConfig::new().with_max_fields_per_event(2)), OwnedSseEvent::default());
            assert_eq!(dec_reuse.step_into(b"id: 9\ndata: hi\n\n", &mut ev).unwrap(), (true, 16));
            assert_eq!((ev.event_str().unwrap(), ev.data_str().unwrap(), ev.last_event_id_str().unwrap()), ("message", "hi", "9"));
            assert!(!dec_reuse.step_into(b"id: leak\ndata: partial\n", &mut ev).unwrap().0 && dec_reuse.last_event_id() == b"9");
            dec_reuse.finish_eof().unwrap(); assert_eq!(dec_reuse.last_event_id(), b"9");
            dec_reuse.reset(); assert_eq!(dec_reuse.step_into(b"data: 1\ndata: 2\ndata: 3\n\n", &mut ev), Err(SseError::TooManyFields));

            let mut seeded = SecureSseEventDecoder::new(SecureSseConfig::new()).with_last_event_id(b"sec-seed").unwrap();
            assert_eq!((seeded.last_event_id(), seeded.retry(), SecureSseEventDecoder::new(SecureSseConfig::new()).with_last_event_id(b"bad\rid").unwrap_err()), (b"sec-seed".as_slice(), None, SseError::InvalidField));
            let SseEventStep::Event { event, .. } = seeded.step(b"retry: 1200\ndata: ok\n\n").unwrap() else { panic!("expected event") };
            assert_eq!((event.last_event_id.as_slice(), event.retry, seeded.retry()), (b"sec-seed".as_slice(), Some(1200), Some(1200)));
        }
    }
}

mod secure_sse_form_relocated_and_api_coverage {
    use super::test_sink::TestSink;
    use marbhttp_body_secure::form::{FormError, SecureFormConfig, SecureFormDecoder, SecureFormEncoder};
    use marbhttp_body_secure::sse::{SecureSseConfig, SecureSseDecoder, SecureSseEncoder, SseError, SseStep};
    use marbhttp_body_secure::SliceSink;
    use marbhttp_header_secure::compact_items;

    compact_items! {
        #[test] fn secure_sse_comment_limit_matches_decoder_single_pass_data_and_retry() {
            let cfg = SecureSseConfig::new().with_max_comment_bytes(5);
            let (mut enc, mut wire) = (SecureSseEncoder::new(cfg), TestSink::default());
            enc.comment(b"abcd", &mut wire).unwrap(); assert_eq!(wire.0, b": abcd\n");
            assert_eq!(SecureSseDecoder::new(cfg).step(&wire.0), Ok(SseStep::Comment { comment: b" abcd", consumed: 7 }));
            assert_eq!(enc.comment(b"x", &mut wire), Err(SseError::CommentTooLarge));
            let (mut enc2, mut w2) = (SecureSseEncoder::new(cfg), TestSink::default());
            assert!(enc2.comment(b"12345", &mut w2) == Err(SseError::CommentTooLarge) && w2.0.is_empty());
            let (mut denc, mut dw) = (SecureSseEncoder::new(SecureSseConfig::new().with_max_fields_per_event(2)), TestSink::default());
            assert!(denc.data(b"a\nb\nc", &mut dw) == Err(SseError::TooManyFields) && dw.0.is_empty() && denc.wire_written() == 0);
            denc.data(b"a\r\nb", &mut dw).unwrap(); assert_eq!(dw.0, b"data: a\ndata: b\n");
            let (mut renc, mut rw) = (SecureSseEncoder::new(SecureSseConfig::new().with_max_stream_bytes(16)), TestSink::default());
            assert_eq!(renc.retry(2500, &mut rw), Ok(12)); assert_eq!(rw.0.as_slice(), b"retry: 2500\n");
            assert_eq!(renc.retry(1000, &mut rw), Err(SseError::StreamTooLarge));
        }

        #[test] fn secure_form_encoder_single_pass_precedence_utf8_and_struct_packing() {
            assert_eq!((core::mem::size_of::<SecureFormDecoder>(), core::mem::size_of::<SecureSseDecoder>()), (core::mem::size_of::<marbhttp_body::form::FormDecoder>(), core::mem::size_of::<marbhttp_body::sse::SseDecoder>()));
            const FORM_CFG: SecureFormConfig = SecureFormConfig::new().with_max_fields(12);
            const FORM_DEC: SecureFormDecoder = SecureFormDecoder::new(FORM_CFG);
            assert_eq!((FORM_DEC.secure_config(), FORM_DEC.config()), (FORM_CFG, FORM_CFG.inner));
            const SSE_CFG: SecureSseConfig = SecureSseConfig::new().with_max_line_bytes(1024);
            const SSE_DEC: SecureSseDecoder = SecureSseDecoder::new(SSE_CFG);
            assert_eq!((SSE_DEC.secure_config(), SSE_DEC.config()), (SSE_CFG, SSE_CFG.inner));

            let (mut enc, mut out) = (SecureFormEncoder::new(SecureFormConfig::new().with_max_total_bytes(8)), TestSink::default());
            assert_eq!((enc.field(b"a\xff\0", b"1234567890", &mut out), enc.field(b"a\xff", b"1234567890", &mut out), enc.field(b"abcd", b"12345", &mut out)), (Err(FormError::NullByte), Err(FormError::InvalidUtf8), Err(FormError::TotalBytesTooLarge)));
            assert!(out.0.is_empty()); enc.field(b"ok", b"12345", &mut out).unwrap(); assert_eq!(out.0, b"ok=12345");

            let (mut fenc, mut tiny) = (SecureFormEncoder::new(SecureFormConfig::new().with_max_total_bytes(10)), [0u8; 4]);
            assert_eq!((fenc.field(b"a\xff\0", b"1234567890", &mut SliceSink::new(&mut tiny)), fenc.field(b"a\xff", b"1234567890", &mut SliceSink::new(&mut tiny)), fenc.field(b"a b", b"12345678", &mut SliceSink::new(&mut tiny)), fenc.field(b"a b", b"12", &mut SliceSink::new(&mut tiny))), (Err(FormError::NullByte), Err(FormError::InvalidUtf8), Err(FormError::TotalBytesTooLarge), Err(FormError::SinkOverflow)));
            let mut out2 = TestSink::default();
            assert_eq!((fenc.field(b"a b", b"123456", &mut out2), out2.0.as_slice()), (Ok(10), b"a+b=123456".as_slice()));
        }

        #[test] fn secure_sse_limits_on_split_and_buffered_paths() {
            let mut dec = SecureSseDecoder::new(SecureSseConfig::new().with_max_line_bytes(16));
            assert_eq!((dec.step(&[b'a'; 10]), dec.step(&[b'a'; 17])), (Ok(SseStep::Incomplete { consumed: 0 }), Err(SseError::LineTooLong)));
            let mut dec2 = SecureSseDecoder::new(SecureSseConfig::new().with_max_stream_bytes(20));
            assert_eq!((dec2.step(b"data: 123456\n"), dec2.step(b"data: 789012")), (Ok(SseStep::Data { data: b"123456", consumed: 13 }), Err(SseError::StreamTooLarge)));
            assert_eq!(SecureSseDecoder::new(SecureSseConfig::new().with_max_comment_bytes(8)).step(b":123456789"), Err(SseError::CommentTooLarge));
            let mut dec4 = SecureSseDecoder::new(SecureSseConfig::new().with_max_event_bytes(20));
            assert_eq!((dec4.step(b"data: 12345678\n"), dec4.step(b"data: 90123")), (Ok(SseStep::Data { data: b"12345678", consumed: 15 }), Err(SseError::EventTooLarge)));
        }

        #[cfg(feature = "alloc")] #[test] fn secure_collect_form_bounded_enforces_utf8_nul_and_cap() {
            use marbhttp_body_secure::form::{FormError, SecureFormConfig, SecureFormDecoder};
            use marbhttp_body_secure::collect_form_bounded;
            let mut dec = SecureFormDecoder::new(SecureFormConfig::new());
            let fields = collect_form_bounded(&mut dec, b"k=v%201&u=ok", 64).unwrap();
            assert_eq!(fields, vec![(b"k".to_vec(), b"v 1".to_vec()), (b"u".to_vec(), b"ok".to_vec())]);
            let mut dec_bad = SecureFormDecoder::new(SecureFormConfig::new());
            assert_eq!(collect_form_bounded(&mut dec_bad, b"k=%00", 64), Err(FormError::NullByte));
        }

        #[cfg(feature = "std")] #[test] fn secure_sse_reader_and_secure_form_reader_enforce_policies() {
            use marbhttp_body_secure::form::{FormError, SecureFormConfig, SecureFormDecoder};
            use marbhttp_body_secure::sse::SecureSseEventDecoder;
            use marbhttp_body_secure::{FormReadError, SecureFormReader, SecureSseReader, SseReadError};
            use std::io::Cursor;

            let mut sr: SecureSseReader<_> = SecureSseReader::new(Cursor::new(b"id: 9\ndata: hi\n\n".as_slice()), SecureSseEventDecoder::new(SecureSseConfig::new()));
            let ev = sr.next_event().unwrap().unwrap();
            assert_eq!((ev.data.as_slice(), ev.last_event_id.as_slice()), (b"hi".as_slice(), b"9".as_slice()));
            assert!(sr.next_event().unwrap().is_none());

            let mut sr_bad: SecureSseReader<_> = SecureSseReader::new(Cursor::new(b"id: bad\x00id\ndata: x\n\n".as_slice()), SecureSseEventDecoder::new(SecureSseConfig::new()));
            assert!(matches!(sr_bad.next_event(), Err(SseReadError::Sse(SseError::InvalidField))));

            let mut fr: SecureFormReader<_> = SecureFormReader::new(Cursor::new(b"a=1&b=hello+world".as_slice()), SecureFormDecoder::new(SecureFormConfig::new()));
            assert_eq!(fr.collect_all(1024).unwrap(), vec![(b"a".to_vec(), b"1".to_vec()), (b"b".to_vec(), b"hello world".to_vec())]);

            let mut fr_bad: SecureFormReader<_> = SecureFormReader::new(Cursor::new(b"a=%FF".as_slice()), SecureFormDecoder::new(SecureFormConfig::new()));
            assert!(matches!(fr_bad.collect_all(1024), Err(FormReadError::Form(FormError::InvalidUtf8))));
        }

        #[test] fn secure_sse_encode_event_single_atomic_scope_rollback() {
            use marbhttp_body::sse::SseEvent;
            use marbhttp_body::SliceSink;
            let cfg = SecureSseConfig::new().with_max_event_bytes(48).with_max_fields_per_event(4);
            let mut enc = SecureSseEncoder::new(cfg);
            let mut buf = [0u8; 128];
            let mut sink = SliceSink::new(&mut buf);

            // Too many fields (event + id + retry + 2 data lines = 5 > 4): 0 bytes written and encoder remains usable.
            let too_many = SseEvent { event: Some(b"ev"), id: Some(b"1"), retry: Some(500), comment: None, data: b"a\nb" };
            assert_eq!(enc.encode_event(&too_many, &mut sink), Err(SseError::TooManyFields));
            assert!(sink.as_slice().is_empty());

            // EventTooLarge: 0 bytes written.
            let too_big = SseEvent { event: Some(b"ev"), id: Some(b"1"), retry: None, comment: None, data: b"01234567890123456789012345678901234567890123456789" };
            assert_eq!(enc.encode_event(&too_big, &mut sink), Err(SseError::EventTooLarge));
            assert!(sink.as_slice().is_empty());

            // SinkOverflow: 0 bytes written.
            let mut tiny = [0u8; 6];
            let mut tiny_sink = SliceSink::new(&mut tiny);
            let small_ev = SseEvent { event: Some(b"ev"), id: Some(b"1"), retry: Some(10), comment: None, data: b"hi" };
            assert_eq!(enc.encode_event(&small_ev, &mut tiny_sink), Err(SseError::SinkOverflow));
            assert!(tiny_sink.as_slice().is_empty());

            // Subsequent valid event succeeds cleanly (event + id + 2 data lines = 4 <= 4).
            let ok_ev = SseEvent { event: Some(b"ok"), id: Some(b"2"), retry: None, comment: None, data: b"hi\nthere" };
            enc.encode_event(&ok_ev, &mut sink).unwrap();
            assert_eq!(sink.as_slice(), b"event: ok\nid: 2\ndata: hi\ndata: there\n\n");
        }
    }
}
