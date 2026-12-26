//! Integration tests for marbhttp-body-secure streaming writers, NDJSON/JSON-seq,
//! decompression-bomb guards, and compiled trailer allowlist fast paths.

use marbhttp_body_secure::{
    encode_chunk_end_with_compiled_allowlist, encode_chunk_end_with_trailers_config, BodyEncoder, EncodeError, Framing, SecureBodyConfig, SecureChunkedEncoder, SecureNdjsonConfig, SliceSink, TrailerAllowlist,
};

#[test]
fn compiled_allowlist_and_small_slice_fast_path() {
    let cfg = SecureBodyConfig::new();
    let allow_names: [&[u8]; 2] = [b"X-Sig", b"ETag"];
    let compiled = TrailerAllowlist::try_from_slice(&allow_names).unwrap();

    // Standalone compiled allowlist helper
    let mut buf1 = [0u8; 128];
    let mut buf2 = [0u8; 128];
    let n1 = encode_chunk_end_with_compiled_allowlist([(b"X-Sig".as_slice(), b"abc".as_slice())], &cfg, &compiled, &mut SliceSink::new(&mut buf1)).unwrap();
    let n2 = encode_chunk_end_with_trailers_config([(b"X-Sig".as_slice(), b"abc".as_slice())], &cfg, Some(&allow_names), &mut SliceSink::new(&mut buf2)).unwrap();
    assert_eq!((n1, &buf1[..n1]), (n2, &buf2[..n2]));

    // Rejected trailer not in allowlist
    assert_eq!(encode_chunk_end_with_compiled_allowlist([(b"X-Other".as_slice(), b"1".as_slice())], &cfg, &compiled, &mut SliceSink::new(&mut buf1)), Err(EncodeError::ForbiddenTrailer));
    assert_eq!(encode_chunk_end_with_trailers_config([(b"X-Other".as_slice(), b"1".as_slice())], &cfg, Some(&allow_names), &mut SliceSink::new(&mut buf2)), Err(EncodeError::ForbiddenTrailer));

    // > 16 distinct custom entries in slice allowlist fails closed with ForbiddenTrailer
    let too_many: [&[u8]; 17] = [b"X-00", b"X-01", b"X-02", b"X-03", b"X-04", b"X-05", b"X-06", b"X-07", b"X-08", b"X-09", b"X-10", b"X-11", b"X-12", b"X-13", b"X-14", b"X-15", b"X-16"];
    assert_eq!(encode_chunk_end_with_trailers_config([(b"X-00".as_slice(), b"1".as_slice())], &cfg, Some(&too_many), &mut SliceSink::new(&mut buf1)), Err(EncodeError::ForbiddenTrailer));

    // SecureChunkedEncoder & BodyEncoder finish_with_compiled_allowlist
    let mut sce = SecureChunkedEncoder::new();
    let mut out = [0u8; 128];
    let mut s = SliceSink::new(&mut out);
    sce.write_chunk(b"hi", &mut s).unwrap();
    sce.finish_with_compiled_allowlist([(b"ETag".as_slice(), b"\"1\"".as_slice())], &compiled, &mut s).unwrap();
    assert_eq!(s.as_slice(), b"2\r\nhi\r\n0\r\nETag: \"1\"\r\n\r\n");

    let mut sbe = BodyEncoder::new(Framing::Chunked);
    let mut out2 = [0u8; 128];
    let mut s2 = SliceSink::new(&mut out2);
    sbe.write(b"ok", &mut s2).unwrap();
    sbe.finish_with_compiled_allowlist([(b"X-Sig".as_slice(), b"v".as_slice())], &compiled, &mut s2).unwrap();
    assert_eq!(s2.as_slice(), b"2\r\nok\r\n0\r\nX-Sig: v\r\n\r\n");
}

#[test]
fn secure_ndjson_config_defaults_and_utf8_enforcement() {
    let cfg = SecureNdjsonConfig::new();
    assert!(cfg.inner.require_utf8);
    assert_eq!(cfg.inner.max_record_bytes, 64 * 1024);
    let mut dec = cfg.decoder();
    assert_eq!(dec.step(b"\xFF\xFE\n"), Err(marbhttp_body_secure::ndjson::NdjsonError::InvalidUtf8));
    let mut seq = SecureNdjsonConfig::json_seq().decoder();
    assert_eq!(seq.step(b"\x1E{\"ok\":true}\n"), Ok(marbhttp_body_secure::ndjson::NdjsonStep::Record { data: b"{\"ok\":true}", consumed: 13 }));
}

#[cfg(feature = "std")]
mod std_secure_tests {
    use std::io::{Cursor, ErrorKind, Read};

    use marbhttp_body_secure::form::{FormError, SecureFormConfig, SecureFormEncoder};
    use marbhttp_body_secure::sse::{SecureSseConfig, SecureSseEncoder, SseError};
    use marbhttp_body_secure::{SecureDecompressionConfig, SecureNdjsonConfig};

    const G1: &[u8] = &[
        31, 139, 8, 0, 118, 200, 47, 107, 2, 255, 243, 72, 205, 201, 201, 215, 81, 200, 77, 44, 74, 202, 40, 41, 41, 80, 40, 46, 41, 74, 77, 204, 205, 204, 75, 87, 72, 206, 79, 73, 77, 86, 84, 240, 24, 85, 48, 170, 128,
        190, 10, 0, 134, 165, 12, 232, 148, 2, 0, 0,
    ];
    const BOMB: &[u8] = &[
        31, 139, 8, 0, 118, 200, 47, 107, 2, 255, 237, 193, 1, 1, 0, 0, 0, 128, 144, 254, 175, 238, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 106, 235, 142, 151, 215, 0, 0, 1, 0,
    ];

    #[test]
    fn secure_form_writer_and_sse_writer_enforce_policies() {
        let mut fw = SecureFormEncoder::new(SecureFormConfig::new()).into_writer(Vec::new());
        fw.field(b"k", b"v").unwrap();
        assert!(matches!(fw.field(b"bad\0k", b"v"), Err(marbhttp_body_secure::form::FormWriteError::Form(FormError::NullByte))));
        assert_eq!(fw.into_inner(), b"k=v");

        let mut sw = SecureSseEncoder::new(SecureSseConfig::new().with_max_line_bytes(16)).into_writer(Vec::new());
        sw.event(b"msg").unwrap();
        sw.data(b"hi").unwrap();
        sw.end_event().unwrap();
        assert!(matches!(sw.data(&[b'x'; 32]), Err(marbhttp_body_secure::sse::SseWriteError::Sse(SseError::LineTooLong))));
        assert_eq!(sw.into_inner(), b"event: msg\ndata: hi\n\n");
    }

    #[test]
    fn secure_ndjson_reader_writer_and_decompression_config() {
        let cfg = SecureNdjsonConfig::json_seq();
        let mut w = cfg.writer(Vec::new());
        w.write_record(b"{\"a\":1}").unwrap();
        let wire = w.into_inner();
        let mut r = cfg.reader(Cursor::new(wire));
        assert_eq!(r.next_record().unwrap(), Some(b"{\"a\":1}".to_vec()));
        assert_eq!(r.next_record().unwrap(), None);

        let dcfg = SecureDecompressionConfig::new();
        let mut gr = dcfg.gzip_reader(Cursor::new(G1));
        let mut out = Vec::new();
        gr.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"Hello, marbhttp streaming codec! ".repeat(20));

        let mut bomb_r = dcfg.gzip_reader(Cursor::new(BOMB));
        let mut bomb_out = Vec::new();
        assert_eq!(bomb_r.read_to_end(&mut bomb_out).unwrap_err().kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn wave44b_secure_ndjson_writer_caps_builders_and_random_boundary_try_ctors() {
        use marbhttp_body_secure::multipart::{MultipartError, SecureMultipartConfig, SecureMultipartEncoder};
        use marbhttp_body_secure::ndjson::{NdjsonError, NdjsonWriteError};

        // SecureNdjsonConfig builders + SecureNdjsonWriter DoS caps
        let cfg = SecureNdjsonConfig::new().with_max_record_bytes(8).with_max_records(2).with_max_stream_bytes(14).with_require_utf8(true).with_allow_trailing_without_lf(false).with_skip_empty_lines(true);
        let mut w = cfg.writer(Vec::new());
        // Oversized record rejected
        assert!(matches!(w.write_record(b"123456789"), Err(NdjsonWriteError::Ndjson(NdjsonError::RecordTooLarge))));
        // Invalid UTF-8 rejected
        assert!(matches!(w.write_record(b"\xFF\xFE"), Err(NdjsonWriteError::Ndjson(NdjsonError::InvalidUtf8))));
        // Valid records up to max_records
        assert_eq!(w.write_record(b"{\"a\":1}").unwrap(), 8);
        assert_eq!(w.records_written(), 1);
        assert_eq!(w.wire_written(), 8);
        // Exceeding max_stream_bytes (8 + 8 = 16 > 14) rejected
        assert!(matches!(w.write_record(b"{\"b\":2}"), Err(NdjsonWriteError::Ndjson(NdjsonError::StreamTooLarge))));
        // Smaller record fits (8 + 3 = 11 <= 14)
        assert_eq!(w.write_record(b"{}").unwrap(), 3);
        // Exceeding max_records (2) rejected
        assert!(matches!(w.write_record(b"{}"), Err(NdjsonWriteError::Ndjson(NdjsonError::TooManyRecords))));

        // SecureDecompressionConfig builders
        let dcfg = SecureDecompressionConfig::new().with_max_output_bytes(128).with_max_expansion_ratio(20).with_ratio_grace_bytes(64);
        assert_eq!(dcfg.inner.max_output_bytes, 128);
        assert_eq!(dcfg.inner.max_expansion_ratio, 20);
        assert_eq!(dcfg.inner.ratio_grace_bytes, 64);
        let mut gr = dcfg.gzip_reader(Cursor::new(G1));
        let mut out = Vec::new();
        let err = gr.read_to_end(&mut out).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert_eq!(err.get_ref().and_then(|e| e.downcast_ref::<marbhttp_body_secure::codec::CodecError>()), Some(&marbhttp_body_secure::codec::CodecError::DecompressedTooLarge));

        // SecureMultipartEncoder eager random-boundary validation
        let short_cfg = SecureMultipartConfig::new().with_max_boundary_len(32);
        assert_eq!(SecureMultipartEncoder::try_from_random_bytes([0x42; 30], short_cfg), Err(MultipartError::InvalidBoundary));
        assert_eq!(SecureMultipartEncoder::try_with_random_boundary(short_cfg), Err(MultipartError::InvalidBoundary));
        assert!(SecureMultipartEncoder::try_from_random_bytes([0x42; 30], SecureMultipartConfig::new()).is_ok());
        assert!(SecureMultipartEncoder::try_with_random_boundary(SecureMultipartConfig::new()).is_ok());
    }
}
