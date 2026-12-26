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

    #[cfg(feature = "std")] #[test] fn secure_body_reader_trailers_spill_prefill_and_drain() {
        use std::io::{Cursor, ErrorKind, Read};
        use marbhttp_body_secure::{Framing, SecureBodyConfig, SecureBodyDecoder, SecureBodyReader};
        let val = vec![b'x'; 8185];
        let wire = [b"2\r\nok\r\n0\r\nX-Sig: ".as_slice(), &val, b"\r\n\r\nNEXT"].concat();
        let mut reader: SecureBodyReader<_> = SecureBodyReader::new(Cursor::new(wire), SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::new()).unwrap());
        let mut out = Vec::new(); reader.read_to_end(&mut out).unwrap();
        assert!(out == b"ok" && reader.trailers() == [(b"X-Sig".to_vec(), val)]);
        let mut rem = reader.buffered().to_vec(); let (mut inner, _) = reader.into_inner(); inner.read_to_end(&mut rem).unwrap(); assert_eq!(rem, b"NEXT");
        let mut rb: SecureBodyReader<_> = SecureBodyReader::new(Cursor::new(b"2\r\nhi\r\n0\r\nContent-Length: 5\r\n\r\n".as_slice()), SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::new()).unwrap());
        assert_eq!(rb.read_to_end(&mut Vec::new()).unwrap_err().kind(), ErrorKind::InvalidData);
        let mut rd: SecureBodyReader<_> = SecureBodyReader::with_prefill(Cursor::new(b"0\r\n\r\nNEXT2".as_slice()), SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::new()).unwrap(), b"4\r\ndata\r\n");
        assert!(rd.drain(64).unwrap() && rd.decoder().can_keep_alive() && rd.buffered() == b"NEXT2");
    }
}

#[path = "../../marbhttp-body/tests/common/hash.rs"]
mod hash_util;

mod secure_sse_form_guards {
    use super::hash_util::assert_hash_eq;
    use marbhttp_body_secure::form::SecureFormConfig;
    use marbhttp_body_secure::sse::{SecureSseConfig, SecureSseEncoder, SseError, SseEvent};
    use marbhttp_body_secure::SliceSink;

    #[test]
    fn secure_sse_encoder_keep_alive_and_encode_event_limits_regression() {
        // Regression: keep_alive must enforce max_line_bytes (1 byte for ":") and max_stream_bytes (2 bytes for ":\n")
        let mut buf = [0u8; 32];
        let mut enc_line0 = SecureSseEncoder::new(SecureSseConfig::new().with_max_line_bytes(0));
        let mut sink0 = SliceSink::new(&mut buf);
        assert_eq!(enc_line0.keep_alive(&mut sink0), Err(SseError::LineTooLong));
        assert!(sink0.as_slice().is_empty() && enc_line0.wire_written() == 0);

        // Exact max_line_bytes == 1 accepts keep_alive(":\n") while rejecting non-empty comment
        let mut enc_line1 = SecureSseEncoder::new(SecureSseConfig::new().with_max_line_bytes(1));
        let mut sink_l1 = SliceSink::new(&mut buf);
        assert_eq!(enc_line1.keep_alive(&mut sink_l1), Ok(2));
        assert_eq!(enc_line1.comment(b"x", &mut sink_l1), Err(SseError::LineTooLong));
        assert_eq!((sink_l1.as_slice(), enc_line1.wire_written()), (b":\n".as_slice(), 2));

        let mut enc_stream1 = SecureSseEncoder::new(SecureSseConfig::new().with_max_stream_bytes(1));
        let mut sink1 = SliceSink::new(&mut buf);
        assert_eq!(enc_stream1.keep_alive(&mut sink1), Err(SseError::StreamTooLarge));
        assert!(sink1.as_slice().is_empty() && enc_stream1.wire_written() == 0);

        let mut enc_stream4 = SecureSseEncoder::new(SecureSseConfig::new().with_max_stream_bytes(4));
        let mut sink4 = SliceSink::new(&mut buf);
        assert_eq!(enc_stream4.keep_alive(&mut sink4), Ok(2));
        assert_eq!(enc_stream4.keep_alive(&mut sink4), Ok(2));
        assert_eq!(enc_stream4.keep_alive(&mut sink4), Err(SseError::StreamTooLarge));
        assert_eq!((sink4.as_slice(), enc_stream4.wire_written()), (b":\n:\n".as_slice(), 4));

        // SinkOverflow atomicity: 0-byte and 1-byte sinks leave wire_written and sink unchanged
        let mut enc_ovf = SecureSseEncoder::new(SecureSseConfig::new());
        let mut b0 = [0u8; 0];
        let mut b1 = [0u8; 1];
        assert_eq!(enc_ovf.keep_alive(&mut SliceSink::new(&mut b0)), Err(SseError::SinkOverflow));
        assert_eq!(enc_ovf.keep_alive(&mut SliceSink::new(&mut b1)), Err(SseError::SinkOverflow));
        assert_eq!(enc_ovf.wire_written(), 0);

        // Interleaved keep_alive + comment + data + end_event under tight max_stream_bytes & max_comment_bytes
        let mut enc_mix = SecureSseEncoder::new(SecureSseConfig::new().with_max_comment_bytes(3).with_max_stream_bytes(16));
        let mut sink_mix = SliceSink::new(&mut buf);
        assert_eq!(enc_mix.keep_alive(&mut sink_mix), Ok(2)); // ":\n" (2B; comment_bytes still 0)
        assert_eq!(enc_mix.comment(b"ok", &mut sink_mix), Ok(5)); // ": ok\n" (7B total; comment_bytes = 3)
        assert_eq!(enc_mix.data(b"hi", &mut sink_mix), Ok(9)); // "data: hi\n" (16B total)
        assert_eq!(enc_mix.keep_alive(&mut sink_mix), Err(SseError::StreamTooLarge));
        assert_eq!(enc_mix.end_event(&mut sink_mix), Err(SseError::StreamTooLarge));
        assert_eq!((sink_mix.as_slice(), enc_mix.wire_written()), (b":\n: ok\ndata: hi\n".as_slice(), 16));

        // SecureSseEncoder::encode_event atomicity and limit enforcement
        let cfg = SecureSseConfig::new().with_max_fields_per_event(2);
        let mut enc = SecureSseEncoder::new(cfg);
        let mut out = [0u8; 128];
        let mut sink = SliceSink::new(&mut out);
        let too_many = SseEvent::new(b"a\nb").with_event(b"e");
        assert_eq!(enc.encode_event(&too_many, &mut sink), Err(SseError::TooManyFields));
        assert!(sink.as_slice().is_empty() && enc.wire_written() == 0);

        let ok_ev = SseEvent::new(b"hi").with_id(b"1");
        enc.encode_event(&ok_ev, &mut sink).unwrap();
        assert_eq!(sink.as_slice(), b"id: 1\ndata: hi\n\n");

        // Hash derives on secure configs
        assert_hash_eq(SecureSseConfig::new());
        assert_hash_eq(SecureFormConfig::new());
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn secure_sse_event_decoder_whatwg_assembly_and_limits() {
        use marbhttp_body_secure::sse::{SecureSseDecoder, SseEventStep};

        let cfg = SecureSseConfig::new().with_max_line_bytes(32).with_max_fields_per_event(4);
        let mut dec = SecureSseDecoder::new(cfg).into_event_decoder();
        let wire = b": ping\n\nid: 7\ndata: a\ndata: b\n\ndata: c\n\n";
        let (mut pos, mut events) = (0usize, Vec::new());
        while pos < wire.len() {
            match dec.step(&wire[pos..]).unwrap() {
                SseEventStep::Event { event, consumed } => {
                    events.push(event);
                    pos += consumed;
                }
                SseEventStep::Incomplete { consumed } => {
                    pos += consumed;
                    if consumed == 0 {
                        break;
                    }
                }
            }
        }
        dec.finish_eof().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!((events[0].event_str().unwrap(), events[0].data_str().unwrap(), events[0].last_event_id_str().unwrap()), ("message", "a\nb", "7"));
        assert_eq!((events[1].event_str().unwrap(), events[1].data_str().unwrap(), events[1].last_event_id_str().unwrap()), ("message", "c", "7"));
        assert_eq!(dec.last_event_id(), b"7");

        // Limit enforcement
        let mut dec_lim = SecureSseDecoder::new(SecureSseConfig::new().with_max_fields_per_event(1)).into_event_decoder();
        assert_eq!(dec_lim.step(b"data: 1\ndata: 2\n\n"), Err(SseError::TooManyFields));

        // step_into buffer reuse + limit enforcement
        let mut dec_reuse = marbhttp_body_secure::sse::SecureSseEventDecoder::new(SecureSseConfig::new().with_max_fields_per_event(2));
        let mut ev = marbhttp_body_secure::sse::OwnedSseEvent::default();
        let (dispatched, n) = dec_reuse.step_into(b"id: 9\ndata: hi\n\n", &mut ev).unwrap();
        assert!(dispatched && n == 16);
        assert_eq!((ev.event_str().unwrap(), ev.data_str().unwrap(), ev.last_event_id_str().unwrap()), ("message", "hi", "9"));
        // Truncated uncommitted id: must not overwrite committed last_event_id
        let (dispatched2, _) = dec_reuse.step_into(b"id: leak\ndata: partial\n", &mut ev).unwrap();
        assert!(!dispatched2);
        assert_eq!(dec_reuse.last_event_id(), b"9");
        dec_reuse.finish_eof().unwrap();
        assert_eq!(dec_reuse.last_event_id(), b"9");
        dec_reuse.reset();
        assert_eq!(dec_reuse.step_into(b"data: 1\ndata: 2\ndata: 3\n\n", &mut ev), Err(SseError::TooManyFields));

        // SecureSseEventDecoder::with_last_event_id and retry()
        let mut seeded = marbhttp_body_secure::sse::SecureSseEventDecoder::new(SecureSseConfig::new()).with_last_event_id(b"sec-seed").unwrap();
        assert_eq!(seeded.last_event_id(), b"sec-seed");
        assert_eq!(seeded.retry(), None);
        assert_eq!(marbhttp_body_secure::sse::SecureSseEventDecoder::new(SecureSseConfig::new()).with_last_event_id(b"bad\rid").unwrap_err(), SseError::InvalidField);
        let SseEventStep::Event { event, .. } = seeded.step(b"retry: 1200\ndata: ok\n\n").unwrap() else {
            panic!("expected event");
        };
        assert_eq!(event.last_event_id, b"sec-seed");
        assert_eq!(event.retry, Some(1200));
        assert_eq!(seeded.retry(), Some(1200));
    }
}

#[path = "../../marbhttp-body/tests/common/test_sink.rs"]
mod test_sink;

mod secure_sse_form_relocated_and_api_coverage {
    use super::test_sink::TestSink;
    use marbhttp_body_secure::form::{FormError, SecureFormConfig, SecureFormDecoder, SecureFormEncoder};
    use marbhttp_body_secure::sse::{SecureSseConfig, SecureSseDecoder, SecureSseEncoder, SseError, SseStep};
    use marbhttp_body_secure::SliceSink;

    #[test]
    fn secure_sse_comment_limit_matches_decoder_single_pass_data_and_retry() {
        let cfg = SecureSseConfig::new().with_max_comment_bytes(5);
        let mut enc = SecureSseEncoder::new(cfg);
        let mut wire = TestSink::default();
        enc.comment(b"abcd", &mut wire).unwrap();
        assert_eq!(wire.0, b": abcd\n");
        let mut dec = SecureSseDecoder::new(cfg);
        assert_eq!(dec.step(&wire.0), Ok(SseStep::Comment { comment: b" abcd", consumed: 7 }));
        assert_eq!(enc.comment(b"x", &mut wire), Err(SseError::CommentTooLarge));

        let mut enc2 = SecureSseEncoder::new(cfg);
        let mut w2 = TestSink::default();
        assert_eq!(enc2.comment(b"12345", &mut w2), Err(SseError::CommentTooLarge));
        assert!(w2.0.is_empty());

        let dcfg = SecureSseConfig::new().with_max_fields_per_event(2);
        let mut denc = SecureSseEncoder::new(dcfg);
        let mut dw = TestSink::default();
        assert_eq!(denc.data(b"a\nb\nc", &mut dw), Err(SseError::TooManyFields));
        assert!(dw.0.is_empty());
        assert_eq!(denc.wire_written(), 0);
        denc.data(b"a\r\nb", &mut dw).unwrap();
        assert_eq!(dw.0, b"data: a\ndata: b\n");

        // SecureSseEncoder::retry valid + stream limit enforcement
        let mut renc = SecureSseEncoder::new(SecureSseConfig::new().with_max_stream_bytes(16));
        let mut rw = TestSink::default();
        assert_eq!(renc.retry(2500, &mut rw), Ok(12));
        assert_eq!(rw.0, b"retry: 2500\n");
        assert_eq!(renc.retry(1000, &mut rw), Err(SseError::StreamTooLarge));
    }

    #[test]
    fn secure_form_encoder_single_pass_precedence_utf8_and_struct_packing() {
        assert_eq!(core::mem::size_of::<SecureFormDecoder>(), core::mem::size_of::<marbhttp_body::form::FormDecoder>());
        assert_eq!(core::mem::size_of::<SecureSseDecoder>(), core::mem::size_of::<marbhttp_body::sse::SseDecoder>());

        const FORM_CFG: SecureFormConfig = SecureFormConfig::new().with_max_fields(12);
        const FORM_DEC: SecureFormDecoder = SecureFormDecoder::new(FORM_CFG);
        assert_eq!(FORM_DEC.secure_config(), FORM_CFG);
        assert_eq!(FORM_DEC.config(), FORM_CFG.inner);

        const SSE_CFG: SecureSseConfig = SecureSseConfig::new().with_max_line_bytes(1024);
        const SSE_DEC: SecureSseDecoder = SecureSseDecoder::new(SSE_CFG);
        assert_eq!(SSE_DEC.secure_config(), SSE_CFG);
        assert_eq!(SSE_DEC.config(), SSE_CFG.inner);

        let cfg = SecureFormConfig::new().with_max_total_bytes(8);
        let mut enc = SecureFormEncoder::new(cfg);
        let mut out = TestSink::default();
        assert_eq!(enc.field(b"a\xff\0", b"1234567890", &mut out), Err(FormError::NullByte));
        assert_eq!(enc.field(b"a\xff", b"1234567890", &mut out), Err(FormError::InvalidUtf8));
        assert_eq!(enc.field(b"abcd", b"12345", &mut out), Err(FormError::TotalBytesTooLarge));
        assert!(out.0.is_empty());
        enc.field(b"ok", b"12345", &mut out).unwrap();
        assert_eq!(out.0, b"ok=12345");

        let fcfg = SecureFormConfig::new().with_max_total_bytes(10);
        let mut fenc = SecureFormEncoder::new(fcfg);
        let mut tiny = [0u8; 4];
        assert_eq!(fenc.field(b"a\xff\0", b"1234567890", &mut SliceSink::new(&mut tiny)), Err(FormError::NullByte));
        assert_eq!(fenc.field(b"a\xff", b"1234567890", &mut SliceSink::new(&mut tiny)), Err(FormError::InvalidUtf8));
        assert_eq!(fenc.field(b"a b", b"12345678", &mut SliceSink::new(&mut tiny)), Err(FormError::TotalBytesTooLarge));
        assert_eq!(fenc.field(b"a b", b"12", &mut SliceSink::new(&mut tiny)), Err(FormError::SinkOverflow));
        let mut out2 = TestSink::default();
        assert_eq!(fenc.field(b"a b", b"123456", &mut out2), Ok(10));
        assert_eq!(out2.0, b"a+b=123456");
    }

    #[test]
    fn secure_sse_limits_on_split_and_buffered_paths() {
        let mut dec = SecureSseDecoder::new(SecureSseConfig::new().with_max_line_bytes(16));
        assert_eq!(dec.step(&[b'a'; 10]), Ok(SseStep::Incomplete { consumed: 0 }));
        assert_eq!(dec.step(&[b'a'; 17]), Err(SseError::LineTooLong));

        let mut dec2 = SecureSseDecoder::new(SecureSseConfig::new().with_max_stream_bytes(20));
        assert_eq!(dec2.step(b"data: 123456\n"), Ok(SseStep::Data { data: b"123456", consumed: 13 }));
        assert_eq!(dec2.step(b"data: 789012"), Err(SseError::StreamTooLarge));

        let mut dec3 = SecureSseDecoder::new(SecureSseConfig::new().with_max_comment_bytes(8));
        assert_eq!(dec3.step(b":123456789"), Err(SseError::CommentTooLarge));

        let mut dec4 = SecureSseDecoder::new(SecureSseConfig::new().with_max_event_bytes(20));
        assert_eq!(dec4.step(b"data: 12345678\n"), Ok(SseStep::Data { data: b"12345678", consumed: 15 }));
        assert_eq!(dec4.step(b"data: 90123"), Err(SseError::EventTooLarge));
    }
}
