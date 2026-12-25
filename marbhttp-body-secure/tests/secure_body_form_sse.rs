use marbhttp_body_secure::form::{FormError, FormStep, SecureFormConfig, SecureFormDecoder, SecureFormEncoder};
use marbhttp_body_secure::sse::{SecureSseConfig, SecureSseDecoder, SecureSseEncoder, SseError, SseStep};
use marbhttp_body_secure::SliceSink;

#[test]
fn secure_form_decoder_and_encoder_enforce_hardened_policy() {
    let mut dec = SecureFormDecoder::new(SecureFormConfig::new().with_max_fields(2).with_max_name_bytes(4).with_max_value_bytes(8));

    // Rejects NUL and invalid UTF-8 and malformed %XX by default.
    assert_eq!(dec.step(b"a=%00"), Ok(FormStep::Name { data: b"a", consumed: 1 }));
    assert_eq!(dec.step(b"=%00"), Err(FormError::NullByte));
    dec.reset();
    assert_eq!(dec.step(b"a=%FF"), Ok(FormStep::Name { data: b"a", consumed: 1 }));
    assert_eq!(dec.step(b"=%FF"), Err(FormError::InvalidUtf8));
    dec.reset();
    assert_eq!(dec.step(b"a=%2Z"), Ok(FormStep::Name { data: b"a", consumed: 1 }));
    assert_eq!(dec.step(b"=%2Z"), Err(FormError::InvalidPercentEncoding));
    dec.reset();
    assert_eq!(dec.step(b"toolong=1"), Err(FormError::NameTooLong));
    dec.reset();
    assert_eq!(dec.step(b"a=123456789"), Ok(FormStep::Name { data: b"a", consumed: 1 }));
    assert_eq!(dec.step(b"=123456789"), Err(FormError::ValueTooLong));

    // Valid round-trip with SecureFormEncoder.
    let mut buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut buf);
    let mut enc = SecureFormEncoder::new(SecureFormConfig::new().with_max_fields(2).with_max_name_bytes(8).with_max_value_bytes(16));
    assert_eq!(enc.field(b"k\x00", b"v", &mut sink), Err(FormError::NullByte));
    assert_eq!(enc.field(b"k", b"\xff", &mut sink), Err(FormError::InvalidUtf8));
    enc.field(b"user", b"alice bob", &mut sink).unwrap();
    enc.field(b"role", b"admin", &mut sink).unwrap();
    assert_eq!(enc.field(b"extra", b"1", &mut sink), Err(FormError::TooManyFields));
    assert_eq!(sink.as_slice(), b"user=alice+bob&role=admin");

    let mut dec2 = SecureFormDecoder::new(SecureFormConfig::new());
    let mut pos = 0;
    let mut pairs = Vec::new();
    let (mut n, mut v) = (Vec::new(), Vec::new());
    while pos < sink.as_slice().len() {
        match dec2.step(&sink.as_slice()[pos..]).unwrap() {
            FormStep::Name { data, consumed } => {
                n.extend_from_slice(data);
                pos += consumed;
            }
            FormStep::Value { data, consumed } => {
                v.extend_from_slice(data);
                pos += consumed;
            }
            FormStep::FieldEnd { consumed } => {
                pairs.push((core::mem::take(&mut n), core::mem::take(&mut v)));
                pos += consumed;
            }
            FormStep::End { .. } | FormStep::Incomplete { .. } => break,
        }
    }
    loop {
        match dec2.finish().unwrap() {
            FormStep::FieldEnd { .. } => pairs.push((core::mem::take(&mut n), core::mem::take(&mut v))),
            FormStep::End { .. } => break,
            _ => {}
        }
    }
    assert_eq!(pairs, vec![(b"user".to_vec(), b"alice bob".to_vec()), (b"role".to_vec(), b"admin".to_vec())]);
}

#[test]
fn secure_sse_decoder_and_encoder_enforce_hardened_policy() {
    let cfg = SecureSseConfig::new().with_max_line_bytes(32).with_max_fields_per_event(2).with_max_event_bytes(48).with_max_comment_bytes(16).with_max_stream_bytes(64);
    let mut dec = SecureSseDecoder::new(cfg);

    assert_eq!(dec.step(b"id: bad\x00id\n"), Err(SseError::InvalidField));
    dec.reset();
    assert_eq!(dec.step(b": 012345678901234567\n"), Err(SseError::CommentTooLarge));
    dec.reset();
    assert_eq!(dec.step(b"data: 1\ndata: 2\ndata: 3\n"), Ok(SseStep::Data { data: b"1", consumed: 8 }));
    assert_eq!(dec.step(b"data: 2\ndata: 3\n"), Ok(SseStep::Data { data: b"2", consumed: 8 }));
    assert_eq!(dec.step(b"data: 3\n"), Err(SseError::TooManyFields));

    let mut buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut buf);
    let mut enc = SecureSseEncoder::new(cfg);
    assert_eq!(enc.event(b"bad\nevent", &mut sink), Err(SseError::InvalidField));
    assert_eq!(enc.comment(b"012345678901234567", &mut sink), Err(SseError::CommentTooLarge));
    enc.event(b"msg", &mut sink).unwrap();
    enc.data(b"ok", &mut sink).unwrap();
    assert_eq!(enc.id(b"third", &mut sink), Err(SseError::TooManyFields));
    enc.end_event(&mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"event: msg\ndata: ok\n\n");
}

#[cfg(feature = "std")]
#[test]
fn secure_body_reader_trailers_spill_prefill_and_drain() {
    use std::io::{Cursor, ErrorKind, Read};

    use marbhttp_body_secure::{Framing, SecureBodyConfig, SecureBodyDecoder, SecureBodyReader};

    // Valid 8192-byte trailer line succeeds on SecureBodyReader (BUF = 4096).
    let val = vec![b'x'; 8185];
    let mut wire = Vec::new();
    wire.extend_from_slice(b"2\r\nok\r\n0\r\nX-Sig: ");
    wire.extend_from_slice(&val);
    wire.extend_from_slice(b"\r\n\r\nNEXT");

    let dec = SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::new()).unwrap();
    let mut reader: SecureBodyReader<_> = SecureBodyReader::new(Cursor::new(wire), dec);
    let mut out = Vec::new();
    reader.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"ok");
    assert_eq!(reader.trailers(), &[(b"X-Sig".to_vec(), val)]);
    let mut rem = reader.buffered().to_vec();
    let (mut inner, _) = reader.into_inner();
    inner.read_to_end(&mut rem).unwrap();
    assert_eq!(rem, b"NEXT");

    // Forbidden framing trailer (Content-Length) is rejected by SecureBodyReader.
    let bad_wire = b"2\r\nhi\r\n0\r\nContent-Length: 5\r\n\r\n";
    let dec_bad = SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::new()).unwrap();
    let mut reader_bad: SecureBodyReader<_> = SecureBodyReader::new(Cursor::new(bad_wire.as_slice()), dec_bad);
    let mut out_bad = Vec::new();
    assert_eq!(reader_bad.read_to_end(&mut out_bad).unwrap_err().kind(), ErrorKind::InvalidData);

    // Prefill + drain for keep-alive.
    let dec_d = SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::new()).unwrap();
    let mut reader_d: SecureBodyReader<_> = SecureBodyReader::with_prefill(Cursor::new(b"0\r\n\r\nNEXT2".as_slice()), dec_d, b"4\r\ndata\r\n");
    assert!(reader_d.drain(64).unwrap());
    assert!(reader_d.decoder().can_keep_alive());
    assert_eq!(reader_d.buffered(), b"NEXT2");
}
