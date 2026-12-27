#[path = "../../marbhttp-body/tests/common/form_driver.rs"]
mod form_driver;
#[path = "../../marbhttp-body/tests/common/hash.rs"]
mod hash_util;
#[path = "../../marbhttp-body/tests/common/test_sink.rs"]
mod test_sink;

use hash_util::assert_hash_eq;
use marbhttp_body_secure::form::{FormError, FormStep, SecureFormConfig, SecureFormDecoder, SecureFormEncoder};
use marbhttp_body_secure::sse::{SecureSseConfig, SecureSseDecoder, SecureSseEncoder, SseError, SseEvent, SseStep};
use marbhttp_body_secure::SliceSink;
use test_sink::TestSink;

#[test]
fn secure_form_decoder_encoder_policy_precedence_and_packing() {
    let mut dec = SecureFormDecoder::new(SecureFormConfig::new().with_max_fields(2).with_max_name_bytes(4).with_max_value_bytes(8));
    for (raw, err) in [(b"a=%00".as_slice(), FormError::NullByte), (b"a=%FF", FormError::InvalidUtf8), (b"a=%2Z", FormError::InvalidPercentEncoding), (b"a=123456789", FormError::ValueTooLong)] {
        assert_eq!(dec.step(raw), Ok(FormStep::Name { data: b"a", consumed: 1 }));
        assert_eq!(dec.step(&raw[1..]), Err(err));
        dec.reset();
    }
    assert_eq!(dec.step(b"toolong=1"), Err(FormError::NameTooLong));

    let (mut buf, mut enc) = ([0u8; 128], SecureFormEncoder::new(SecureFormConfig::new().with_max_fields(2).with_max_name_bytes(8).with_max_value_bytes(16)));
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!((enc.field(b"k\x00", b"v", &mut sink), enc.field(b"k", b"\xff", &mut sink)), (Err(FormError::NullByte), Err(FormError::InvalidUtf8)));
    enc.field(b"user", b"alice bob", &mut sink).unwrap();
    enc.field(b"role", b"admin", &mut sink).unwrap();
    assert_eq!((enc.field(b"extra", b"1", &mut sink), sink.as_slice()), (Err(FormError::TooManyFields), b"user=alice+bob&role=admin".as_slice()));
    let mut dec2 = SecureFormDecoder::new(SecureFormConfig::new());
    assert_eq!(dec2.field_count(), 0);
    let pairs = form_driver::drive_form_chunked(&mut dec2, sink.as_slice(), usize::MAX).unwrap();
    assert_eq!((pairs, dec2.field_count()), (vec![(b"user".to_vec(), b"alice bob".to_vec()), (b"role".to_vec(), b"admin".to_vec())], 2));
    dec2.reset();
    assert_eq!(dec2.field_count(), 0);

    assert_eq!((core::mem::size_of::<SecureFormDecoder>(), core::mem::size_of::<SecureSseDecoder>()), (core::mem::size_of::<marbhttp_body::form::FormDecoder>(), core::mem::size_of::<marbhttp_body::sse::SseDecoder>()));
    const FORM_CFG: SecureFormConfig = SecureFormConfig::new().with_max_fields(12);
    const FORM_DEC: SecureFormDecoder = SecureFormDecoder::new(FORM_CFG);
    const SSE_CFG: SecureSseConfig = SecureSseConfig::new().with_max_line_bytes(1024);
    const SSE_DEC: SecureSseDecoder = SecureSseDecoder::new(SSE_CFG);
    assert_eq!((FORM_DEC.secure_config(), FORM_DEC.config(), SSE_DEC.secure_config(), SSE_DEC.config()), (FORM_CFG, FORM_CFG.inner, SSE_CFG, SSE_CFG.inner));
    assert_hash_eq(SecureFormConfig::new());
    assert_hash_eq(SecureSseConfig::new());

    let (mut penc, mut out) = (SecureFormEncoder::new(SecureFormConfig::new().with_max_total_bytes(8)), TestSink::default());
    assert_eq!(
        (penc.field(b"a\xff\0", b"1234567890", &mut out), penc.field(b"a\xff", b"1234567890", &mut out), penc.field(b"abcd", b"12345", &mut out), out.0.is_empty()),
        (Err(FormError::NullByte), Err(FormError::InvalidUtf8), Err(FormError::TotalBytesTooLarge), true)
    );
    penc.field(b"ok", b"12345", &mut out).unwrap();
    assert_eq!(out.0, b"ok=12345");

    let (mut fenc, mut tiny) = (SecureFormEncoder::new(SecureFormConfig::new().with_max_total_bytes(10)), [0u8; 4]);
    for (k, v, err) in [
        (b"a\xff\0".as_slice(), b"1234567890".as_slice(), FormError::NullByte),
        (b"a\xff", b"1234567890", FormError::InvalidUtf8),
        (b"a b", b"12345678", FormError::TotalBytesTooLarge),
        (b"a b", b"12", FormError::SinkOverflow),
    ] {
        assert_eq!(fenc.field(k, v, &mut SliceSink::new(&mut tiny)), Err(err));
    }
    let mut out2 = TestSink::default();
    assert_eq!((fenc.field(b"a b", b"123456", &mut out2), out2.0.as_slice()), (Ok(10), b"a+b=123456".as_slice()));
}

#[test]
fn secure_sse_decoder_encoder_policy_limits_and_atomicity() {
    let cfg = SecureSseConfig::new().with_max_line_bytes(32).with_max_fields_per_event(2).with_max_event_bytes(48).with_max_comment_bytes(16).with_max_stream_bytes(64);
    let mut dec = SecureSseDecoder::new(cfg);
    assert_eq!(dec.step(b"id: bad\x00id\n"), Err(SseError::InvalidField));
    dec.reset();
    assert_eq!(dec.step(b": 012345678901234567\n"), Err(SseError::CommentTooLarge));
    dec.reset();
    assert_eq!(
        (dec.step(b"data: 1\ndata: 2\ndata: 3\n"), dec.step(b"data: 2\ndata: 3\n"), dec.step(b"data: 3\n")),
        (Ok(SseStep::Data { data: b"1", consumed: 8 }), Ok(SseStep::Data { data: b"2", consumed: 8 }), Err(SseError::TooManyFields))
    );

    let (mut buf, mut enc) = ([0u8; 128], SecureSseEncoder::new(cfg));
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!((enc.event(b"bad\nevent", &mut sink), enc.comment(b"012345678901234567", &mut sink)), (Err(SseError::InvalidField), Err(SseError::CommentTooLarge)));
    enc.event(b"msg", &mut sink).unwrap();
    enc.data(b"ok", &mut sink).unwrap();
    assert_eq!(enc.id(b"third", &mut sink), Err(SseError::TooManyFields));
    enc.end_event(&mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"event: msg\ndata: ok\n\n");

    // Keep-alive & encode_event limits + rollback.
    let mut kbuf = [0u8; 32];
    let (mut enc_l0, mut s0) = (SecureSseEncoder::new(SecureSseConfig::new().with_max_line_bytes(0)), SliceSink::new(&mut kbuf));
    assert!(enc_l0.keep_alive(&mut s0) == Err(SseError::LineTooLong) && s0.as_slice().is_empty() && enc_l0.wire_written() == 0);
    let (mut enc_l1, mut s1) = (SecureSseEncoder::new(SecureSseConfig::new().with_max_line_bytes(1)), SliceSink::new(&mut kbuf));
    assert_eq!((enc_l1.keep_alive(&mut s1), enc_l1.comment(b"x", &mut s1), s1.as_slice(), enc_l1.wire_written()), (Ok(2), Err(SseError::LineTooLong), b":\n".as_slice(), 2));
    let (mut enc_s1, mut ss1) = (SecureSseEncoder::new(SecureSseConfig::new().with_max_stream_bytes(1)), SliceSink::new(&mut kbuf));
    assert!(enc_s1.keep_alive(&mut ss1) == Err(SseError::StreamTooLarge) && ss1.as_slice().is_empty() && enc_s1.wire_written() == 0);
    let (mut enc_s4, mut ss4) = (SecureSseEncoder::new(SecureSseConfig::new().with_max_stream_bytes(4)), SliceSink::new(&mut kbuf));
    assert_eq!((enc_s4.keep_alive(&mut ss4), enc_s4.keep_alive(&mut ss4), enc_s4.keep_alive(&mut ss4), ss4.as_slice(), enc_s4.wire_written()), (Ok(2), Ok(2), Err(SseError::StreamTooLarge), b":\n:\n".as_slice(), 4));
    let mut enc_ovf = SecureSseEncoder::new(SecureSseConfig::new());
    assert_eq!((enc_ovf.keep_alive(&mut SliceSink::new(&mut [])), enc_ovf.keep_alive(&mut SliceSink::new(&mut [0u8; 1])), enc_ovf.wire_written()), (Err(SseError::SinkOverflow), Err(SseError::SinkOverflow), 0));
    let (mut enc_mix, mut smix) = (SecureSseEncoder::new(SecureSseConfig::new().with_max_comment_bytes(3).with_max_stream_bytes(16)), SliceSink::new(&mut kbuf));
    assert_eq!(
        (enc_mix.keep_alive(&mut smix), enc_mix.comment(b"ok", &mut smix), enc_mix.data(b"hi", &mut smix), enc_mix.keep_alive(&mut smix), enc_mix.end_event(&mut smix)),
        (Ok(2), Ok(5), Ok(9), Err(SseError::StreamTooLarge), Err(SseError::StreamTooLarge))
    );
    assert_eq!((smix.as_slice(), enc_mix.wire_written()), (b":\n: ok\ndata: hi\n".as_slice(), 16));

    let (mut e2, mut out2) = (SecureSseEncoder::new(SecureSseConfig::new().with_max_fields_per_event(2)), [0u8; 128]);
    let mut sink2 = SliceSink::new(&mut out2);
    assert!(e2.encode_event(&SseEvent::new(b"a\nb").with_event(b"e"), &mut sink2) == Err(SseError::TooManyFields) && sink2.as_slice().is_empty() && e2.wire_written() == 0);
    e2.encode_event(&SseEvent::new(b"hi").with_id(b"1"), &mut sink2).unwrap();
    assert_eq!(sink2.as_slice(), b"id: 1\ndata: hi\n\n");

    let ccfg = SecureSseConfig::new().with_max_comment_bytes(5);
    let (mut cenc, mut cwire) = (SecureSseEncoder::new(ccfg), TestSink::default());
    cenc.comment(b"abcd", &mut cwire).unwrap();
    assert_eq!((cwire.0.as_slice(), SecureSseDecoder::new(ccfg).step(&cwire.0)), (b": abcd\n".as_slice(), Ok(SseStep::Comment { comment: b" abcd", consumed: 7 })));
    assert_eq!(cenc.comment(b"x", &mut cwire), Err(SseError::CommentTooLarge));
    let (mut cenc2, mut cw2) = (SecureSseEncoder::new(ccfg), TestSink::default());
    assert!(cenc2.comment(b"12345", &mut cw2) == Err(SseError::CommentTooLarge) && cw2.0.is_empty());
    let (mut denc, mut dw) = (SecureSseEncoder::new(SecureSseConfig::new().with_max_fields_per_event(2)), TestSink::default());
    assert!(denc.data(b"a\nb\nc", &mut dw) == Err(SseError::TooManyFields) && dw.0.is_empty() && denc.wire_written() == 0);
    denc.data(b"a\r\nb", &mut dw).unwrap();
    assert_eq!(dw.0, b"data: a\ndata: b\n");
    let (mut renc, mut rw) = (SecureSseEncoder::new(SecureSseConfig::new().with_max_stream_bytes(16)), TestSink::default());
    assert_eq!((renc.retry(2500, &mut rw), rw.0.as_slice()), (Ok(12), b"retry: 2500\n".as_slice()));
    assert_eq!(renc.retry(1000, &mut rw), Err(SseError::StreamTooLarge));

    // Split & buffered decoder limits.
    let mut dl = SecureSseDecoder::new(SecureSseConfig::new().with_max_line_bytes(16));
    assert_eq!((dl.step(&[b'a'; 10]), dl.step(&[b'a'; 17])), (Ok(SseStep::Incomplete { consumed: 0 }), Err(SseError::LineTooLong)));
    let mut ds = SecureSseDecoder::new(SecureSseConfig::new().with_max_stream_bytes(20));
    assert_eq!((ds.step(b"data: 123456\n"), ds.step(b"data: 789012")), (Ok(SseStep::Data { data: b"123456", consumed: 13 }), Err(SseError::StreamTooLarge)));
    assert_eq!(SecureSseDecoder::new(SecureSseConfig::new().with_max_comment_bytes(8)).step(b":123456789"), Err(SseError::CommentTooLarge));
    let mut de = SecureSseDecoder::new(SecureSseConfig::new().with_max_event_bytes(20));
    assert_eq!((de.step(b"data: 12345678\n"), de.step(b"data: 90123")), (Ok(SseStep::Data { data: b"12345678", consumed: 15 }), Err(SseError::EventTooLarge)));

    // Single atomic scope rollback on encode_event.
    let (mut aenc, mut abuf) = (SecureSseEncoder::new(SecureSseConfig::new().with_max_event_bytes(48).with_max_fields_per_event(4)), [0u8; 128]);
    let mut asink = SliceSink::new(&mut abuf);
    assert_eq!(aenc.encode_event(&SseEvent { event: Some(b"ev"), id: Some(b"1"), retry: Some(500), comment: None, data: b"a\nb" }, &mut asink), Err(SseError::TooManyFields));
    assert!(asink.as_slice().is_empty());
    assert_eq!(aenc.encode_event(&SseEvent { event: Some(b"ev"), id: Some(b"1"), retry: None, comment: None, data: &[b'0'; 50] }, &mut asink), Err(SseError::EventTooLarge));
    assert!(asink.as_slice().is_empty());
    let mut tiny = [0u8; 6];
    let mut tsink = SliceSink::new(&mut tiny);
    assert_eq!(aenc.encode_event(&SseEvent { event: Some(b"ev"), id: Some(b"1"), retry: Some(10), comment: None, data: b"hi" }, &mut tsink), Err(SseError::SinkOverflow));
    assert!(tsink.as_slice().is_empty());
    aenc.encode_event(&SseEvent { event: Some(b"ok"), id: Some(b"2"), retry: None, comment: None, data: b"hi\nthere" }, &mut asink).unwrap();
    assert_eq!(asink.as_slice(), b"event: ok\nid: 2\ndata: hi\ndata: there\n\n");
}

#[cfg(feature = "alloc")]
#[test]
fn alloc_secure_sse_event_decoder_and_collect_form_bounded() {
    use marbhttp_body_secure::collect_form_bounded;
    use marbhttp_body_secure::sse::{OwnedSseEvent, SecureSseEventDecoder, SseEventStep};

    let cfg = SecureSseConfig::new().with_max_line_bytes(32).with_max_fields_per_event(4);
    let (mut dec, wire, mut pos, mut events) = (SecureSseDecoder::new(cfg).into_event_decoder(), b": ping\n\nid: 7\ndata: a\ndata: b\n\ndata: c\n\n", 0usize, Vec::new());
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
    assert_eq!((events.len(), dec.last_event_id()), (2, b"7".as_slice()));
    assert_eq!((events[0].event_str().unwrap(), events[0].data_str().unwrap(), events[0].last_event_id_str().unwrap()), ("message", "a\nb", "7"));
    assert_eq!((events[1].event_str().unwrap(), events[1].data_str().unwrap(), events[1].last_event_id_str().unwrap()), ("message", "c", "7"));
    assert_eq!(SecureSseDecoder::new(SecureSseConfig::new().with_max_fields_per_event(1)).into_event_decoder().step(b"data: 1\ndata: 2\n\n"), Err(SseError::TooManyFields));

    let (mut dec_reuse, mut ev) = (SecureSseEventDecoder::new(SecureSseConfig::new().with_max_fields_per_event(2)), OwnedSseEvent::default());
    assert_eq!(dec_reuse.step_into(b"id: 9\ndata: hi\n\n", &mut ev).unwrap(), (true, 16));
    assert_eq!((ev.event_str().unwrap(), ev.data_str().unwrap(), ev.last_event_id_str().unwrap()), ("message", "hi", "9"));
    assert!(!dec_reuse.step_into(b"id: leak\ndata: partial\n", &mut ev).unwrap().0 && dec_reuse.last_event_id() == b"9");
    dec_reuse.finish_eof().unwrap();
    assert_eq!(dec_reuse.last_event_id(), b"9");
    dec_reuse.reset();
    assert_eq!(dec_reuse.step_into(b"data: 1\ndata: 2\ndata: 3\n\n", &mut ev), Err(SseError::TooManyFields));

    let mut seeded = SecureSseEventDecoder::new(SecureSseConfig::new()).with_last_event_id(b"sec-seed").unwrap();
    assert_eq!((seeded.last_event_id(), seeded.retry(), SecureSseEventDecoder::new(SecureSseConfig::new()).with_last_event_id(b"bad\rid").unwrap_err()), (b"sec-seed".as_slice(), None, SseError::InvalidField));
    let SseEventStep::Event { event, .. } = seeded.step(b"retry: 1200\ndata: ok\n\n").unwrap() else { panic!() };
    assert_eq!((event.last_event_id.as_slice(), event.retry, seeded.retry()), (b"sec-seed".as_slice(), Some(1200), Some(1200)));

    assert_eq!(collect_form_bounded(&mut SecureFormDecoder::new(SecureFormConfig::new()), b"k=v%201&u=ok", 64).unwrap(), vec![(b"k".to_vec(), b"v 1".to_vec()), (b"u".to_vec(), b"ok".to_vec())]);
    assert_eq!(collect_form_bounded(&mut SecureFormDecoder::new(SecureFormConfig::new()), b"k=%00", 64), Err(FormError::NullByte));
}

#[cfg(feature = "std")]
#[test]
fn std_secure_sse_and_form_readers_enforce_policies() {
    use marbhttp_body_secure::sse::SecureSseEventDecoder;
    use marbhttp_body_secure::{FormReadError, SecureFormReader, SecureSseReader, SseReadError};
    use std::io::Cursor;

    let mut sr: SecureSseReader<_> = SecureSseReader::new(Cursor::new(b"id: 9\ndata: hi\n\n".as_slice()), SecureSseEventDecoder::new(SecureSseConfig::new()));
    let ev = sr.next_event().unwrap().unwrap();
    assert_eq!((ev.data.as_slice(), ev.last_event_id.as_slice()), (b"hi".as_slice(), b"9".as_slice()));
    assert!(sr.next_event().unwrap().is_none());
    assert!(matches!(SecureSseReader::<_>::new(Cursor::new(b"id: bad\x00id\ndata: x\n\n".as_slice()), SecureSseEventDecoder::new(SecureSseConfig::new())).next_event(), Err(SseReadError::Sse(SseError::InvalidField))));

    let mut fr: SecureFormReader<_> = SecureFormReader::new(Cursor::new(b"a=1&b=hello+world".as_slice()), SecureFormDecoder::new(SecureFormConfig::new()));
    assert_eq!(fr.collect_all(1024).unwrap(), vec![(b"a".to_vec(), b"1".to_vec()), (b"b".to_vec(), b"hello world".to_vec())]);
    assert!(matches!(SecureFormReader::<_>::new(Cursor::new(b"a=%FF".as_slice()), SecureFormDecoder::new(SecureFormConfig::new())).collect_all(1024), Err(FormReadError::Form(FormError::InvalidUtf8))));
}
