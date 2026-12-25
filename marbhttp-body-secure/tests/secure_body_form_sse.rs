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
