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
