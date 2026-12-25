use marbhttp_body::form::{form_decode_into, form_decode_slice, FormConfig, FormDecoder, FormEncoder, FormError, FormIter, FormStep};
use marbhttp_body::SliceSink;

type Fields = Vec<(Vec<u8>, Vec<u8>)>;

fn decode_all_chunked(input: &[u8], chunk_size: usize, cfg: FormConfig) -> Result<Fields, FormError> {
    let mut dec = FormDecoder::new(cfg);
    let mut fields = Vec::new();
    let mut name = Vec::new();
    let mut val = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        let end = (pos + chunk_size).min(input.len());
        let mut cur = pos;
        while cur < end {
            match dec.step(&input[cur..end])? {
                FormStep::Name { data, consumed } => {
                    name.extend_from_slice(data);
                    cur += consumed;
                }
                FormStep::Value { data, consumed } => {
                    val.extend_from_slice(data);
                    cur += consumed;
                }
                FormStep::FieldEnd { consumed } => {
                    fields.push((core::mem::take(&mut name), core::mem::take(&mut val)));
                    cur += consumed;
                }
                FormStep::End { .. } => {
                    break;
                }
                FormStep::Incomplete { consumed } => {
                    cur += consumed;
                    assert_eq!(cur, end, "Incomplete must consume to end of chunk");
                    break;
                }
            }
        }
        pos = end;
    }
    loop {
        match dec.finish()? {
            FormStep::Name { data, .. } => name.extend_from_slice(data),
            FormStep::Value { data, .. } => val.extend_from_slice(data),
            FormStep::FieldEnd { .. } => fields.push((core::mem::take(&mut name), core::mem::take(&mut val))),
            FormStep::End { .. } => break,
            FormStep::Incomplete { .. } => panic!("unexpected Incomplete from finish"),
        }
    }
    assert!(dec.is_done());
    Ok(fields)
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
        let got = decode_all_chunked(raw, chunk, FormConfig::new()).unwrap();
        assert_eq!(got, expected, "mismatch at chunk={chunk}");
    }
}

#[test]
fn form_decoder_strict_vs_lenient_percent_and_nul_utf8_and_caps() {
    // Strict rejects truncated or invalid %XX even when split 1 byte at a time.
    for bad in [b"a=%".as_slice(), b"a=%2", b"a=%2G", b"a=%ZZ", b"%2=1", b"a=%2&b=1"] {
        for chunk in [1, bad.len()] {
            assert_eq!(decode_all_chunked(bad, chunk, FormConfig::new()), Err(FormError::InvalidPercentEncoding), "bad={bad:?} chunk={chunk}");
        }
    }

    // Non-strict passes literal '%' through.
    let lenient = FormConfig::new().with_strict_percent(false);
    for chunk in [1, 2, 16] {
        assert_eq!(decode_all_chunked(b"a=%2&b=%ZZ&c=%", chunk, lenient).unwrap(), vec![(b"a".to_vec(), b"%2".to_vec()), (b"b".to_vec(), b"%ZZ".to_vec()), (b"c".to_vec(), b"%".to_vec()),]);
    }

    // NUL rejection (raw and percent-encoded).
    let nul_cfg = FormConfig::new().with_reject_nul(true);
    assert_eq!(decode_all_chunked(b"a=x%00y", 1, nul_cfg), Err(FormError::NullByte));
    assert_eq!(decode_all_chunked(b"a=x\x00y", 1, nul_cfg), Err(FormError::NullByte));

    // UTF-8 validation across 1-byte chunks (valid multi-byte vs invalid/truncated).
    let utf8_cfg = FormConfig::new().with_require_utf8(true);
    assert_eq!(decode_all_chunked(b"k=%E2%82%AC", 1, utf8_cfg).unwrap(), vec![(b"k".to_vec(), "€".as_bytes().to_vec())]);
    assert_eq!(decode_all_chunked(b"k=%E2%82", 1, utf8_cfg), Err(FormError::InvalidUtf8));
    assert_eq!(decode_all_chunked(b"k=%FF", 1, utf8_cfg), Err(FormError::InvalidUtf8));

    // DoS caps.
    assert_eq!(decode_all_chunked(b"a=1&b=2&c=3", 2, FormConfig::new().with_max_fields(2)), Err(FormError::TooManyFields));
    assert_eq!(decode_all_chunked(b"abcd=1", 1, FormConfig::new().with_max_name_bytes(3)), Err(FormError::NameTooLong));
    assert_eq!(decode_all_chunked(b"a=1234", 1, FormConfig::new().with_max_value_bytes(3)), Err(FormError::ValueTooLong));
    assert_eq!(decode_all_chunked(b"a=123456", 2, FormConfig::new().with_max_total_bytes(5)), Err(FormError::TotalBytesTooLarge));
}

#[test]
fn form_iter_decode_helpers_and_whatwg_encoder_roundtrip() {
    let pairs: Vec<_> = FormIter::new(b"&a=1+2&&b&c=d=e&").collect();
    assert_eq!(pairs, vec![(b"a".as_slice(), b"1+2".as_slice()), (b"b", b""), (b"c", b"d=e")]);

    let mut out = [0u8; 64];
    assert_eq!(form_decode_slice(b"hello+world%21%20%7E", &mut out, true).unwrap(), b"hello world! ~");
    assert_eq!(form_decode_slice(b"bad%2", &mut out, true), Err(FormError::InvalidPercentEncoding));
    assert_eq!(form_decode_slice(b"bad%2", &mut out, false).unwrap(), b"bad%2");

    let mut small = [0u8; 3];
    assert_eq!(form_decode_into(b"abcd", &mut SliceSink::new(&mut small), true), Err(FormError::SinkOverflow));

    // WHATWG §5.2 exact serializer vectors: space -> '+', '*'/'-'/'.'/'_' literal, '~' -> '%7E', uppercase hex.
    let mut enc_buf = [0u8; 256];
    let mut sink = SliceSink::new(&mut enc_buf);
    let mut enc = FormEncoder::new();
    enc.field(b"a b*.-_~!", b"caf\xc3\xa9 &=+", &mut sink).unwrap();
    enc.field(b"k2", b"v2", &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"a+b*.-_%7E%21=caf%C3%A9+%26%3D%2B&k2=v2");
    assert_eq!(enc.fields_written(), 2);
    assert_eq!(enc.wire_written() as usize, sink.as_slice().len());
    assert_eq!(FormEncoder::encoded_len(b"a b*.-_~!"), b"a+b*.-_%7E%21".len());

    // Round-trip encoded bytes through streaming FormDecoder at 1-byte chunks.
    let decoded = decode_all_chunked(sink.as_slice(), 1, FormConfig::new()).unwrap();
    assert_eq!(decoded, vec![(b"a b*.-_~!".to_vec(), b"caf\xc3\xa9 &=+".to_vec()), (b"k2".to_vec(), b"v2".to_vec())]);
}
