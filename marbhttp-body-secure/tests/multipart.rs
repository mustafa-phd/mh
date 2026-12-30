#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
#[path = "../../marbhttp-body/tests/common/body_drain.rs"]
mod body_drain;
#[path = "../../marbhttp-body/tests/common/hash.rs"]
mod hash_util;
mod mp_common;

use hash_util::assert_hash_eq;
use marbhttp_body_secure::multipart::{
    byteranges_wire_len, parse_content_disposition, FieldRule, FormPartSpec, MultipartConfig, MultipartError, MultipartFieldRules, MultipartStep, SecureMultipartConfig, SecureMultipartDecoder, SecureMultipartEncoder,
    MAX_BOUNDARY_LEN,
};
use marbhttp_body_secure::SliceSink;
use mp_common::{drive_secure_dec, drive_secure_multipart, drive_secure_with_rules};

const CONST_WIRE_LEN: Option<u64> = SecureMultipartEncoder::byteranges_wire_len(b"bnd123", b"text/plain", 100, &[(0, 9), (20, 29)]);
const CONST_EMPTY_RANGES_LEN: Option<u64> = SecureMultipartEncoder::byteranges_wire_len(b"bnd123", b"text/plain", 100, &[]);
const CONST_INVALID_BOUNDARY: Option<u64> = SecureMultipartEncoder::byteranges_wire_len(b"bad ", b"text/plain", 100, &[(0, 5)]);
const CONST_INVALID_RANGE: Option<u64> = SecureMultipartEncoder::byteranges_wire_len(b"bnd123", b"text/plain", 10, &[(5, 10)]);
const _: usize = MAX_BOUNDARY_LEN;
const _: fn(&SecureMultipartDecoder) -> &[u8] = SecureMultipartDecoder::boundary;
const _: fn(&SecureMultipartEncoder) -> &[u8] = SecureMultipartEncoder::boundary;

fn sec_dec(bnd: &[u8], cfg: SecureMultipartConfig) -> SecureMultipartDecoder {
    SecureMultipartDecoder::new(bnd, cfg).unwrap()
}

fn enc_one(bnd: &[u8], cfg: SecureMultipartConfig, f: impl FnOnce(&mut SecureMultipartEncoder, &mut SliceSink<'_>) -> Result<(), MultipartError>) -> Vec<u8> {
    let (mut enc, mut buf) = (SecureMultipartEncoder::new(bnd, cfg).unwrap(), [0u8; 2048]);
    let mut sink = SliceSink::new(&mut buf);
    f(&mut enc, &mut sink).unwrap();
    enc.finish(&mut sink).unwrap();
    sink.as_slice().to_vec()
}

#[test]
fn secure_multipart_defaults_policies_config_and_encoder_roundtrip() {
    let cfg = SecureMultipartConfig::new();
    assert!(cfg.inner.strict_crlf && cfg.strict_no_underscores && cfg.max_header_name == 256);
    let forced = SecureMultipartConfig::new().with_limits(MultipartConfig::new().with_strict_crlf(false));
    assert!(forced.inner.strict_crlf && sec_dec(b"b", forced).step(b"--b\n\nhello\n--b--\n") == Err(MultipartError::MalformedDelimiter));

    let mut dec = sec_dec(b"b", cfg);
    assert_eq!(
        (dec.step(b"--b\r\nX_Custom: 1\r\n\r\nhi\r\n--b--\r\n"), dec.step(b"X_Custom: 1\r\n\r\nhi\r\n--b--\r\n"), dec.step(b"--b--\r\n"), dec.finish_eof(), dec.is_done()),
        (Ok(MultipartStep::PartStart { consumed: 5 }), Err(MultipartError::ForbiddenHeader), Err(MultipartError::ForbiddenHeader), Err(MultipartError::ForbiddenHeader), false)
    );
    for (c, wire, err) in [
        (cfg.with_strict_no_underscores(false), b"--b\r\nContent_Length: 5\r\n\r\nhi\r\n--b--\r\n".as_slice(), MultipartError::ForbiddenHeader),
        (cfg, b"--b\r\nX-A: a\x01b\r\n\r\nhi\r\n--b--\r\n", MultipartError::MalformedHeader),
        (cfg.with_max_header_name(4), b"--b\r\nX-Five: 1\r\n\r\nhi\r\n--b--\r\n", MultipartError::ForbiddenHeader),
    ] {
        let mut d = sec_dec(b"b", c);
        assert_eq!((d.step(wire), d.step(&wire[5..])), (Ok(MultipartStep::PartStart { consumed: 5 }), Err(err)));
    }

    let (mut buf, mut enc) = ([0u8; 512], SecureMultipartEncoder::new(b"sec-bnd", cfg).unwrap());
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!(
        (enc.start_part([(b"X_Bad".as_slice(), b"1".as_slice())], &mut sink), enc.start_form_part(b"f", None, None, [(b"X-Val".as_slice(), b"a\x7fb".as_slice())], &mut sink), sink.as_slice().len()),
        (Err(MultipartError::ForbiddenHeader), Err(MultipartError::ForbiddenHeader), 0)
    );
    enc.start_form_part(b"field", Some(b"doc.txt"), Some(b"text/plain"), [(b"X-Tag".as_slice(), b"ok".as_slice())], &mut sink).unwrap();
    enc.write_body(b"secure payload", &mut sink).unwrap();
    enc.finish(&mut sink).unwrap();
    assert!(enc.is_finished());
    let mut dec2 = sec_dec(b"sec-bnd", cfg);
    let parts = drive_secure_dec(&mut dec2, sink.as_slice(), usize::MAX).unwrap();
    assert_eq!((parts[0].1.as_slice(), dec2.part_count(), dec2.total_body_bytes(), dec2.is_done(), dec2.finish_eof()), (b"secure payload".as_slice(), 1, 14, true, Ok(())));

    let dcfg = SecureMultipartConfig::new().with_limits(MultipartConfig::new().with_max_parts(12).with_max_part_body(4096).with_strict_crlf(false));
    let dec3 = sec_dec(b"my-boundary-42", dcfg);
    let exposed: MultipartConfig = dec3.config();
    assert!(dec3.boundary() == b"my-boundary-42" && exposed.max_parts == 12 && exposed.max_part_body == 4096 && exposed.strict_crlf && dec3.secure_config().inner == exposed && !dec3.last_header_has_underscore());

    let bcfg = SecureMultipartConfig::new()
        .with_max_parts(12)
        .with_max_part_headers(8)
        .with_max_part_header_line(512)
        .with_max_header_bytes_per_part(1024)
        .with_max_total_header_bytes(4096)
        .with_max_part_body(8192)
        .with_max_total_body(16384)
        .with_max_preamble_bytes(128)
        .with_max_epilogue_bytes(64)
        .with_max_boundary_len(40);
    assert_eq!(
        (
            bcfg.inner.max_parts,
            bcfg.inner.max_part_headers,
            bcfg.inner.max_part_header_line,
            bcfg.inner.max_header_bytes_per_part,
            bcfg.inner.max_total_header_bytes,
            bcfg.inner.max_part_body,
            bcfg.inner.max_total_body,
            bcfg.inner.max_preamble_bytes,
            bcfg.inner.max_epilogue_bytes,
            bcfg.inner.max_boundary_len
        ),
        (12, 8, 512, 1024, 4096, 8192, 16384, 128, 64, 40)
    );
    #[cfg(feature = "std")]
    assert!(matches!(marbhttp_body_secure::MultipartReadError::from(MultipartError::InvalidBoundary), marbhttp_body_secure::MultipartReadError::Multipart(MultipartError::InvalidBoundary)));
}

#[test]
fn secure_multipart_byteranges_split_buffer_non_clone_and_overscan_cap() {
    assert_eq!(
        (CONST_WIRE_LEN, CONST_EMPTY_RANGES_LEN, CONST_INVALID_BOUNDARY, CONST_INVALID_RANGE),
        (byteranges_wire_len(b"bnd123", b"text/plain", 100, &[(0, 9), (20, 29)]), byteranges_wire_len(b"bnd123", b"text/plain", 100, &[]), None, None)
    );
    let (mut enc, mut buf) = (SecureMultipartEncoder::new(b"bnd123", SecureMultipartConfig::new()).unwrap(), [0u8; 512]);
    let mut sink = SliceSink::new(&mut buf);
    for (s, e, body) in [(0u64, 9u64, b"0123456789".as_slice()), (20, 29, b"abcdefghij")] {
        enc.start_byterange_part(b"text/plain", s, e, 100, &mut sink).unwrap();
        enc.write_body(body, &mut sink).unwrap();
    }
    enc.finish(&mut sink).unwrap();
    assert_eq!((CONST_WIRE_LEN, CONST_WIRE_LEN), (Some(sink.as_slice().len() as u64), Some(enc.wire_written())));
    for (b, ct, total, ranges) in [
        (b"".as_slice(), b"text/plain".as_slice(), 10u64, &[(0, 1)][..]),
        (&[b'a'; 71][..], b"text/plain", 10, &[(0, 1)][..]),
        (b"ok", b"", 10, &[(0, 1)][..]),
        (b"ok", b"text/plain\r\n", 10, &[(0, 1)][..]),
        (b"ok", b"text/\x7fplain", 10, &[(0, 1)][..]),
        (b"ok", b"text/plain", 10, &[(5, 4)][..]),
        (b"ok", b"text/plain", u64::MAX, &[(0, u64::MAX - 1), (0, u64::MAX - 1)][..]),
    ] {
        assert_eq!((SecureMultipartEncoder::byteranges_wire_len(b, ct, total, ranges), byteranges_wire_len(b, ct, total, ranges)), (None, None));
    }
    assert_eq!(SecureMultipartEncoder::byteranges_wire_len(b"ok", b"text/plain;\tcharset=utf-8", 50, &[(0, 0)]), byteranges_wire_len(b"ok", b"text/plain;\tcharset=utf-8", 50, &[(0, 0)]));

    let (strict, relaxed) = (SecureMultipartConfig::new(), SecureMultipartConfig::new().with_strict_no_underscores(false));
    let (us_wire, obf_wire, ctl_wire) = (b"--bnd\r\nX_Custom: ok\r\n\r\nbody\r\n--bnd--\r\n", b"--bnd\r\nContent_Length: 4\r\n\r\nbody\r\n--bnd--\r\n", b"--bnd\r\nX-Ctl: a\x7fb\r\n\r\nbody\r\n--bnd--\r\n");
    for &(w, cfg, exp) in &[(us_wire.as_slice(), strict, MultipartError::ForbiddenHeader), (obf_wire.as_slice(), relaxed, MultipartError::ForbiddenHeader), (ctl_wire.as_slice(), strict, MultipartError::MalformedHeader)]
    {
        for step_sz in [1, 3, w.len()] {
            assert_eq!(drive_secure_multipart(b"bnd", w, cfg, step_sz), Err(exp));
        }
    }
    for step_sz in [1, 3, us_wire.len()] {
        let parts = drive_secure_multipart(b"bnd", us_wire, relaxed, step_sz).unwrap();
        assert_eq!((parts.len(), parts[0].0.as_slice(), parts[0].1.as_slice()), (1, &[(b"X_Custom".to_vec(), b"ok".to_vec())][..], b"body".as_slice()));
    }
    assert_eq!(drive_secure_multipart(b"bnd", b"--bnd\r\nX-Long: ok\r\n\r\nbody\r\n--bnd--\r\n", strict.with_max_header_name(4), 3), Err(MultipartError::ForbiddenHeader));
    let mut dec = sec_dec(b"bnd", strict);
    let MultipartStep::PartStart { consumed } = dec.step(us_wire).unwrap() else { panic!() };
    assert_eq!((dec.step(&us_wire[consumed..]), dec.step(&us_wire[consumed..]), dec.finish_eof()), (Err(MultipartError::ForbiddenHeader), Err(MultipartError::ForbiddenHeader), Err(MultipartError::ForbiddenHeader)));
    dec.reset();
    assert_eq!(drive_secure_dec(&mut dec, b"--bnd\r\nContent-Type: text/plain\r\n\r\nhi\r\n--bnd--\r\n", usize::MAX).unwrap()[0].1, b"hi");

    // Single-pass non-Clone header iterator and duplicate rejection.
    struct NonCloneHeaders<'a>(&'a [(&'a [u8], &'a [u8])], usize);
    impl<'a> Iterator for NonCloneHeaders<'a> {
        type Item = (&'a [u8], &'a [u8]);
        fn next(&mut self) -> Option<Self::Item> {
            let item = *self.0.get(self.1)?;
            self.1 += 1;
            Some(item)
        }
    }
    fn nc<'a>(items: &'a [(&'a [u8], &'a [u8])]) -> NonCloneHeaders<'a> {
        NonCloneHeaders(items, 0)
    }
    let (mut enc2, mut buf2) = (SecureMultipartEncoder::new(b"bnd", strict).unwrap(), [0u8; 1024]);
    let mut out = SliceSink::new(&mut buf2);
    enc2.start_part(nc(&[(b"Content-Type".as_slice(), b"text/plain".as_slice())]), &mut out).unwrap();
    enc2.write_body(b"hello", &mut out).unwrap();
    enc2.start_form_part(b"file", Some(b"a.txt"), Some(b"application/octet-stream"), nc(&[(b"X-Note", b"ok")]), &mut out).unwrap();
    enc2.write_body(b"world", &mut out).unwrap();
    let (before_len, before_wire) = (out.as_slice().len(), enc2.wire_written());
    assert_eq!((enc2.start_part(nc(&[(b"X-Ok", b"1"), (b"X_Bad", b"2")]), &mut out), out.as_slice().len(), enc2.wire_written()), (Err(MultipartError::ForbiddenHeader), before_len, before_wire));
    for (ct, hdrs) in [(None, &[(b"Content-Disposition".as_slice(), b"form-data; name=\"x\"".as_slice())][..]), (Some(b"text/plain".as_slice()), &[(b"content-type".as_slice(), b"text/html".as_slice())][..])] {
        assert_eq!((enc2.start_form_part(b"f", None, ct, nc(hdrs), &mut out), out.as_slice().len()), (Err(MultipartError::InvalidField), before_len));
    }
    enc2.finish(&mut out).unwrap();
    let parts = drive_secure_multipart(b"bnd", out.as_slice(), strict, 5).unwrap();
    assert_eq!((parts.len(), parts[0].1.as_slice(), parts[1].1.as_slice()), (2, b"hello".as_slice(), b"world".as_slice()));

    // Max header name overscan cap (full + split) and exact 256-byte acceptance.
    let long_hdr = [b"--capbnd\r\n".as_slice(), &[b'a'; 4096]].concat();
    for step_sz in [usize::MAX, 64] {
        assert_eq!(drive_secure_dec(&mut sec_dec(b"capbnd", strict), &long_hdr, step_sz), Err(MultipartError::ForbiddenHeader));
    }
    let ok_wire = [b"--capbnd\r\n".as_slice(), &[b'x'; 256], b": ok\r\n\r\nbody\r\n--capbnd--\r\n"].concat();
    let ok_parts = drive_secure_dec(&mut sec_dec(b"capbnd", strict), &ok_wire, usize::MAX).unwrap();
    assert_eq!((ok_parts.len(), ok_parts[0].1.as_slice()), (1, b"body".as_slice()));
}

#[test]
fn secure_multipart_cd_utf8_rules_random_bytes_and_packing() {
    assert_eq!(parse_content_disposition(b"form-data; name=\"a\tb\""), Err(MultipartError::InvalidContentDisposition));
    assert_eq!(parse_content_disposition(b"form-data; name=\"k\"; filename*=UTF-8''a%09b"), Err(MultipartError::InvalidContentDisposition));
    let (cd, mut buf) = (parse_content_disposition(br#"form-data; name="k\"1""#).unwrap(), [0u8; 16]);
    assert_eq!(cd.unescape_name(&mut buf).unwrap(), Some(br#"k"1"#.as_slice()));
    assert_hash_eq(SecureMultipartConfig::new());

    let (ct, cfg) = (b"multipart/form-data; boundary=\"sec-utf8-bnd\"", SecureMultipartConfig::new());
    assert_eq!(
        (SecureMultipartDecoder::from_content_type(b"text/plain; boundary=a", cfg).unwrap_err(), SecureMultipartDecoder::from_content_type(b"multipart/form-data; boundary=a; boundary=b", cfg).unwrap_err()),
        (MultipartError::InvalidBoundary, MultipartError::InvalidBoundary)
    );
    let (mut enc, mut ubuf) = (SecureMultipartEncoder::new(b"sec-utf8-bnd", cfg).unwrap(), [0u8; 1024]);
    let mut sink = SliceSink::new(&mut ubuf);
    assert_eq!((enc.start_form_part_utf8(b"file", Some("ok.txt"), None, [(b"X_Bad".as_slice(), b"1".as_slice())], &mut sink), sink.as_slice().len()), (Err(MultipartError::ForbiddenHeader), 0));
    let orig = "secure-café-2026.txt";
    enc.start_form_part_utf8(b"file", Some(orig), Some(b"text/plain"), [(b"X-Safe".as_slice(), b"yes".as_slice())], &mut sink).unwrap();
    enc.write_body(b"payload", &mut sink).unwrap();
    enc.finish(&mut sink).unwrap();
    let mut dec = SecureMultipartDecoder::from_content_type(ct, cfg).unwrap();
    assert_eq!(dec.boundary(), b"sec-utf8-bnd");
    let parts = drive_secure_dec(&mut dec, sink.as_slice(), usize::MAX).unwrap();
    let cd_val = parts[0].0.iter().find(|(n, _)| n.eq_ignore_ascii_case(b"Content-Disposition")).unwrap().1.as_slice();
    assert_eq!((parts[0].1.as_slice(), parse_content_disposition(cd_val).unwrap().resolved_filename(&mut [0u8; 64]).unwrap()), (b"payload".as_slice(), Some(orig)));

    assert!(core::mem::size_of::<SecureMultipartDecoder>() <= core::mem::size_of::<marbhttp_body::multipart::MultipartDecoder>() + 16);
    let mp_cfg = SecureMultipartConfig::new().with_max_header_name(64).with_strict_no_underscores(false);
    let mp_dec = SecureMultipartDecoder::new(b"b", mp_cfg).unwrap();
    assert_eq!((mp_dec.secure_config(), mp_dec.config()), (mp_cfg, mp_cfg.inner));
    let (bnd, mut ct_buf, mut wire_buf) = (b"sec-bnd-1", [0u8; 128], [0u8; 256]);
    let (mut enc2, mut ct_s) = (SecureMultipartEncoder::new(bnd, cfg).unwrap(), SliceSink::new(&mut ct_buf));
    assert_eq!((enc2.write_content_type(&mut ct_s).unwrap(), ct_s.as_slice()), (enc2.content_type_len(), b"multipart/form-data; boundary=sec-bnd-1".as_slice()));
    let wire_len = SecureMultipartEncoder::form_data_wire_len(bnd, &[FormPartSpec::new(b"doc", 4).with_filename(b"a\"b.txt")]).unwrap();
    let mut wire_sink = SliceSink::new(&mut wire_buf);
    enc2.start_form_part_escaped(b"doc", Some(b"a\"b.txt"), None, [], &mut wire_sink).unwrap();
    enc2.write_body(b"data", &mut wire_sink).unwrap();
    enc2.finish(&mut wire_sink).unwrap();
    assert_eq!(wire_sink.as_slice().len() as u64, wire_len);
    let rules = [FieldRule::new(b"doc").with_max_body(3)];
    assert_eq!(drive_secure_with_rules(&mut SecureMultipartDecoder::new(bnd, cfg).unwrap(), wire_sink.as_slice(), &MultipartFieldRules::allowlist(&rules)), Err(MultipartError::PartBodyTooLarge));

    let (bnd2, body) = (b"----SecBoundary12345", b"{\"k\":\"v\"}\r\n".repeat(4000));
    let wire2 = [b"--".as_slice(), bnd2, b"\r\nContent-Disposition: form-data; name=\"d\"\r\n\r\n", &body, b"\r\n--", bnd2, b"--\r\n"].concat();
    let mut mdec = SecureMultipartDecoder::new(bnd2, cfg).unwrap();
    assert!(drive_secure_dec(&mut mdec, &wire2, usize::MAX).unwrap()[0].1 == body && mdec.is_done());

    for bad in ["a\0b.txt", "a\tb.txt", "a\rb.txt", "a\nb.txt", "a\x7fb.txt"] {
        assert_eq!(SecureMultipartEncoder::new(b"bnd", cfg).unwrap().start_form_part_utf8(b"f", Some(bad), None, [], &mut SliceSink::new(&mut [0u8; 256])), Err(MultipartError::InvalidField));
    }
    let (long_utf8, mut tiny_buf) = (format!("{}\"q\"\\{}", "€".repeat(30), "x".repeat(48)), [0u8; 96]);
    let u8_wire = enc_one(b"sec-u8", cfg, |e, s| {
        e.start_form_part_utf8(b"doc", Some(&long_utf8), Some(b"text/plain"), [], s)?;
        e.write_body(b"ok", s).map(|_| ())
    });
    let parts_u8 = drive_secure_dec(&mut sec_dec(b"sec-u8", cfg), &u8_wire, usize::MAX).unwrap();
    let cd_u8 = parts_u8[0].0.iter().find(|(n, _)| n.eq_ignore_ascii_case(b"Content-Disposition")).unwrap().1.as_slice();
    assert_eq!(parse_content_disposition(cd_u8).unwrap().resolved_filename(&mut [0u8; 256]).unwrap(), Some(long_utf8.as_str()));
    let (mut tiny_sink, mut enc_ovf) = (SliceSink::new(&mut tiny_buf), SecureMultipartEncoder::new(b"sec-u8", cfg).unwrap());
    assert_eq!((enc_ovf.start_form_part_utf8(b"doc", Some(&long_utf8), None, [], &mut tiny_sink), tiny_sink.as_slice().len(), enc_ovf.wire_written()), (Err(MultipartError::SinkOverflow), 0, 0));

    // Random bytes boundary & max_boundary_len guard.
    let mut renc = SecureMultipartEncoder::from_random_bytes([0x5a; 30], cfg);
    let short_enc = SecureMultipartEncoder::from_random_bytes([0x5a; 30], cfg.with_max_boundary_len(59));
    assert_eq!(short_enc.write_content_type(&mut SliceSink::new(&mut [0u8; 128])), Err(MultipartError::InvalidBoundary));
    assert_eq!(renc.boundary(), b"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a".as_slice());
    let (mut rct_buf, mut rwire) = ([0u8; 128], [0u8; 512]);
    let (mut rct, mut rws) = (SliceSink::new(&mut rct_buf), SliceSink::new(&mut rwire));
    renc.write_content_type(&mut rct).unwrap();
    renc.start_form_part(b"f", None, None, [], &mut rws).unwrap();
    renc.write_body(b"ok", &mut rws).unwrap();
    renc.finish(&mut rws).unwrap();
    let mut rdec = SecureMultipartDecoder::from_content_type(rct.as_slice(), cfg).unwrap();
    assert_eq!(rdec.boundary(), renc.boundary());
    assert_eq!(drive_secure_dec(&mut rdec, rws.as_slice(), 11).unwrap()[0].1.as_slice(), b"ok".as_slice());
}

#[cfg(feature = "alloc")]
#[test]
fn alloc_secure_multipart_collect_constraints_and_content_range() {
    use marbhttp_body_secure::multipart::{collect_multipart_bounded_with_rules, ContentRange, MultipartConstraints};
    let cfg = SecureMultipartConfig::new();
    let wire = enc_one(b"sec-mp", cfg, |e, s| {
        e.start_form_part_utf8(b"doc", Some("report-é.txt"), Some(b"text/plain"), [], s)?;
        e.write_body(b"secure-data", s).map(|_| ())
    });
    let parts = sec_dec(b"sec-mp", cfg).collect_bounded(&wire, 64).unwrap();
    assert_eq!((parts.len(), parts[0].name_str(), parts[0].filename_str(), parts[0].body.as_slice()), (1, Some("doc"), Some("report-é.txt"), b"secure-data".as_slice()));
    assert_eq!(sec_dec(b"sec-mp", cfg).collect_bounded(b"--sec-mp\r\nX_Bad: 1\r\n\r\nhi\r\n--sec-mp--\r\n", 64), Err(MultipartError::ForbiddenHeader));

    let (mut rwire, mut enc2) = (Vec::new(), SecureMultipartEncoder::from_random_bytes([0xab; 30], cfg));
    enc2.start_form_part(b"doc", Some(b"f.txt"), Some(b"text/plain"), [], &mut rwire).unwrap();
    enc2.write_body(b"12345", &mut rwire).unwrap();
    enc2.finish(&mut rwire).unwrap();
    let collect_rules = |c: &MultipartConstraints| collect_multipart_bounded_with_rules(&mut sec_dec(enc2.boundary(), cfg), &rwire, 64, c);
    let ok_parts = collect_rules(&MultipartConstraints::allowlist_with_seed(99).with_field_limit("doc", 5)).unwrap();
    assert_eq!((ok_parts.len(), ok_parts[0].name_str(), ok_parts[0].body.as_slice()), (1, Some("doc"), b"12345".as_slice()));
    assert_eq!(collect_rules(&MultipartConstraints::allowlist_with_seed(99).with_field_limit("doc", 4)), Err(MultipartError::PartBodyTooLarge));
    assert_eq!(collect_rules(&MultipartConstraints::allowlist_with_seed(99).allow_field("other")), Err(MultipartError::FieldNotAllowed));

    let (mut brwire, mut renc) = (Vec::new(), SecureMultipartEncoder::from_random_bytes([0xcd; 30], cfg));
    renc.start_byterange_part(b"application/octet-stream", 2, 5, 20, &mut brwire).unwrap();
    renc.write_body(b"wxyz", &mut brwire).unwrap();
    renc.finish(&mut brwire).unwrap();
    assert_eq!(sec_dec(renc.boundary(), cfg).collect_bounded(&brwire, 64).unwrap()[0].content_range, Some(ContentRange::Bytes { start: 2, end: 5, complete_len: Some(20) }));
    assert_eq!(sec_dec(b"sr", cfg).collect_bounded(b"--sr\r\nContent-Range: bytes 9-2/10\r\n\r\na\r\n--sr--\r\n", 64), Err(MultipartError::InvalidRange));
}

#[cfg(feature = "std")]
#[test]
fn std_secure_multipart_reader_writer_random_boundary_and_constraints() {
    use marbhttp_body_secure::multipart::{ContentRange, MultipartConstraints, MultipartReadError, MultipartWriteError, SecureMultipartReader, SecureMultipartWriter};
    use std::io::{self, Cursor, Read, Write};

    let cfg = SecureMultipartConfig::new();
    let wire = enc_one(b"sec-rdr", cfg, |e, s| {
        e.start_form_part(b"first", None, None, [], s)?;
        e.write_body(b"ignored-rest", s)?;
        e.start_form_part(b"second", Some(b"a.bin"), Some(b"application/octet-stream"), [], s)?;
        e.write_body(b"payload", s).map(|_| ())
    });
    let mut reader: SecureMultipartReader<_, 64> = sec_dec(b"sec-rdr", cfg).into_reader(Cursor::new(wire.clone()));
    assert_eq!(reader.next_field().unwrap().unwrap().name_str(), Some("first"));
    {
        let mut f2 = reader.next_field().unwrap().unwrap();
        let mut out = Vec::new();
        f2.read_to_end(&mut out).unwrap();
        assert_eq!((f2.name_str(), f2.filename_str(), out.as_slice()), (Some("second"), Some("a.bin"), b"payload".as_slice()));
    }
    assert!(reader.next_field().unwrap().is_none());
    let bad_wire = b"--sec-rdr\r\nX_Evil: 1\r\n\r\nhi\r\n--sec-rdr--\r\n";
    assert!(matches!(sec_dec(b"sec-rdr", cfg).into_reader::<_, 64>(Cursor::new(bad_wire.as_slice())).next_field(), Err(MultipartReadError::Multipart(MultipartError::ForbiddenHeader))));
    let mut tiny_reader: SecureMultipartReader<_, 4> = sec_dec(b"sec-rdr", cfg).into_reader(Cursor::new(wire));
    for (exp_name, exp_fn, exp_text) in [(Some("first"), None, "ignored-rest"), (Some("second"), Some("a.bin"), "payload")] {
        let mut f = tiny_reader.next_field().unwrap().unwrap();
        assert_eq!((f.name_str(), f.filename_str()), (exp_name, exp_fn));
        assert_eq!(f.text().unwrap(), exp_text);
    }
    assert!(tiny_reader.next_field().unwrap().is_none());
    assert!(matches!(sec_dec(b"sec-rdr", cfg).into_reader::<_, 4>(Cursor::new(bad_wire.as_slice())).next_field(), Err(MultipartReadError::Multipart(MultipartError::ForbiddenHeader))));

    // SecureMultipartWriter roundtrip + forbidden header policy.
    let mut mw: SecureMultipartWriter<Vec<u8>> = SecureMultipartEncoder::new(b"sec-stream", cfg).unwrap().into_writer(Vec::new());
    assert_eq!(mw.content_type(), "multipart/form-data; boundary=sec-stream");
    assert!(matches!(mw.start_form_part(b"bad", None, None, [(b"X_Bad".as_slice(), b"1".as_slice())]), Err(MultipartWriteError::Multipart(MultipartError::ForbiddenHeader))));
    mw.write_form_field(b"note", b"hello").unwrap();
    {
        let mut part = mw.start_form_part(b"file", Some(b"a.bin"), Some(b"application/octet-stream"), [(b"X-Good".as_slice(), b"ok".as_slice())]).unwrap();
        io::copy(&mut Cursor::new(b"streamed-bytes".as_slice()), &mut part).unwrap();
        part.flush().unwrap();
    }
    let mut mr: SecureMultipartReader<_> = SecureMultipartReader::from_boundary(Cursor::new(mw.finish().unwrap()), b"sec-stream", cfg).unwrap();
    let mut f1 = mr.next_field().unwrap().unwrap();
    assert_eq!(f1.name(), Some(b"note".as_slice()));
    assert_eq!(f1.text().unwrap(), "hello");
    let mut f2 = mr.next_field().unwrap().unwrap();
    assert_eq!((f2.name(), f2.filename()), (Some(b"file".as_slice()), Some(b"a.bin".as_slice())));
    assert_eq!(marbhttp_body_secure::multipart::MultipartField::bytes(&mut f2).unwrap().as_slice(), b"streamed-bytes".as_slice());
    assert!(mr.next_field().unwrap().is_none());

    // Random boundary writer/encoder + constraints + byteranges + tight boundary guard.
    let (se1, se2) = (SecureMultipartEncoder::with_random_boundary(cfg), SecureMultipartEncoder::with_random_boundary(cfg));
    assert_eq!(SecureMultipartEncoder::with_random_boundary(cfg.with_max_boundary_len(59)).write_content_type(&mut Vec::new()), Err(MultipartError::InvalidBoundary));
    assert!(se1.boundary().len() == 60 && se2.boundary().len() == 60 && se1.boundary() != se2.boundary());
    let mut sw = SecureMultipartWriter::with_random_boundary(Vec::new());
    let ct = sw.content_type();
    assert!(ct.starts_with("multipart/form-data; boundary=") && ct.len() == 90 && !ct.contains('"'));
    sw.write_form_field(b"allowed", b"ok").unwrap();
    sw.write_form_field(b"extra", b"blocked").unwrap();
    let swire = sw.finish().unwrap();
    let mut sr = SecureMultipartReader::<_, 64>::from_content_type(Cursor::new(swire.clone()), ct.as_bytes(), cfg).unwrap().with_constraints(MultipartConstraints::allowlist().with_field_limit("allowed", 2));
    let mut sf1 = sr.next_field().unwrap().unwrap();
    assert_eq!(sf1.name_str(), Some("allowed"));
    assert_eq!(sf1.text().unwrap(), "ok");
    assert!(matches!(sr.next_field(), Err(MultipartReadError::Multipart(MultipartError::FieldNotAllowed))));
    let both = MultipartConstraints::allowlist().with_field_limit("allowed", 2).with_field_limit("extra", 7);
    let sparts = SecureMultipartReader::<_, 64>::from_content_type(Cursor::new(swire), ct.as_bytes(), cfg).unwrap().with_constraints(both).collect_all(64).unwrap();
    assert_eq!((sparts.len(), sparts[1].name_str(), sparts[1].body.as_slice()), (2, Some("extra"), b"blocked".as_slice()));

    let mut brw = SecureMultipartWriter::with_random_boundary(Vec::new());
    let bnd = brw.boundary().to_vec();
    brw.start_byterange_part(b"text/plain", 0, 3, 10).unwrap().write_all(b"abcd").unwrap();
    let mut brr = SecureMultipartReader::<_, 64>::from_boundary(Cursor::new(brw.finish().unwrap()), &bnd, cfg).unwrap();
    assert_eq!(brr.next_field().unwrap().unwrap().content_range(), Some(ContentRange::Bytes { start: 0, end: 3, complete_len: Some(10) }));

    let tight_cfg = cfg.with_max_boundary_len(32);
    let (mut tight_enc, mut out) = (SecureMultipartEncoder::from_random_bytes([0x11; 30], tight_cfg), Vec::new());
    let errs = [
        tight_enc.write_content_type(&mut out),
        tight_enc.start_part([], &mut out),
        tight_enc.start_form_part(b"k", None, None, [], &mut out),
        tight_enc.start_form_part_escaped(b"k", None, None, [], &mut out),
        tight_enc.start_form_part_utf8(b"k", None, None, [], &mut out),
        tight_enc.start_byterange_part(b"text/plain", 0, 1, 2, &mut out),
        tight_enc.finish(&mut out),
    ];
    assert!(out.is_empty() && errs.into_iter().all(|r| r == Err(MultipartError::InvalidBoundary)));
    let tight_w = SecureMultipartEncoder::with_random_boundary(tight_cfg).into_writer(Vec::new());
    assert!(tight_w.content_type().is_empty() && matches!(tight_w.finish(), Err(MultipartWriteError::Multipart(MultipartError::InvalidBoundary))));
}

#[test]
fn secure_multipart_rule_session_and_many_rules_enforcement() {
    use marbhttp_body_secure::multipart::MultipartRuleSession;
    let cfg = SecureMultipartConfig::new();
    let names: Vec<Vec<u8>> = (0..16).map(|i| format!("sec_field_{i}").into_bytes()).collect();
    let rule_list: Vec<FieldRule<'_>> = names.iter().map(|n| FieldRule::new(n.as_slice()).with_max_body(12)).collect();
    let rules = MultipartFieldRules::allowlist(&rule_list);

    let wire = enc_one(b"sec-sess", cfg, |e, s| {
        e.start_form_part(b"sec_field_0", None, Some(b"text/plain"), [], s)?;
        e.write_body(b"ok-1", s)?;
        e.start_form_part(b"sec_field_15", None, Some(b"text/plain"), [], s)?;
        e.write_body(b"ok-2", s).map(|_| ())
    });

    let mut dec = sec_dec(b"sec-sess", cfg);
    let mut sess: MultipartRuleSession<'_, '_, SecureMultipartConfig> = dec.rule_session(&rules);
    let mut pos = 0usize;
    while pos < wire.len() {
        match sess.step(&wire[pos..]).unwrap() {
            MultipartStep::Done { consumed } => {
                pos += consumed;
                if consumed == 0 || pos >= wire.len() {
                    break;
                }
            }
            MultipartStep::PartStart { consumed }
            | MultipartStep::Header { consumed, .. }
            | MultipartStep::HeadersEnd { consumed }
            | MultipartStep::Body { consumed, .. }
            | MultipartStep::PartEnd { consumed }
            | MultipartStep::Incomplete { consumed } => {
                pos += consumed;
            }
        }
    }
    sess.finish_eof().unwrap();
    assert_eq!((sess.part_count(), sess.total_body_bytes(), sess.is_done()), (2, 8, true));

    #[cfg(feature = "alloc")]
    {
        use marbhttp_body_secure::multipart::collect_multipart_bounded_with_rules;
        let parts = collect_multipart_bounded_with_rules(&mut sec_dec(b"sec-sess", cfg), &wire, 64, &rules).unwrap();
        assert_eq!((parts.len(), parts[0].name_str(), parts[1].name_str()), (2, Some("sec_field_0"), Some("sec_field_15")));
        let forbidden = b"--sec-sess\r\nContent-Disposition: form-data; name=\"sec_field_0\"\r\nX_Bad: 1\r\n\r\nhi\r\n--sec-sess--\r\n";
        assert_eq!(collect_multipart_bounded_with_rules(&mut sec_dec(b"sec-sess", cfg), forbidden, 64, &rules), Err(MultipartError::ForbiddenHeader));
    }
}

#[cfg(feature = "alloc")]
#[test]
fn secure_multipart_body_builder_single_pass_validation_and_rollback() {
    use marbhttp_body_secure::multipart::SecureMultipartBodyBuilder;
    use marbhttp_body_secure::{Body, BodyFrame, Full, WithDeferredTrailers};

    let cfg = SecureMultipartConfig::new();
    let mk_form = |c| SecureMultipartBodyBuilder::<core::convert::Infallible>::with_config(b"b", c).unwrap();
    let mk_br = |c| SecureMultipartBodyBuilder::<core::convert::Infallible>::byteranges_with_config(b"b", c).unwrap();

    // Valid form-data + UTF-8 filename + extra headers round-trip.
    let body = SecureMultipartBodyBuilder::<core::convert::Infallible>::with_config(b"sec-bb", cfg)
        .unwrap()
        .field(b"a", b"one")
        .unwrap()
        .file_utf8_with_headers(b"doc", "café.txt", Some(b"text/plain"), [(b"X-Safe".as_slice(), b"ok".as_slice())], b"two")
        .unwrap()
        .build()
        .unwrap();
    let wire = body_drain::drain_body_data(body).unwrap();
    let parts = sec_dec(b"sec-bb", cfg).collect_bounded(&wire, 256).unwrap();
    assert_eq!((parts.len(), parts[0].name_str(), parts[0].body.as_slice(), parts[1].filename_str(), parts[1].body.as_slice()), (2, Some("a"), b"one".as_slice(), Some("café.txt"), b"two".as_slice()));

    // Error precedence and atomic rollback on synthesized header line limit, header count, invalid range, and forbidden headers.
    let (tight_line, tight_count) = (cfg.with_max_part_header_line(24), cfg.with_max_part_headers(1));
    for (res, exp) in [
        (mk_form(tight_line).field(b"a", b"1"), MultipartError::HeaderLineTooLong),
        (mk_br(tight_line).byterange_bytes(b"text/plain", 0, 1, 10, b"ab"), MultipartError::HeaderLineTooLong),
        (mk_form(tight_count).file(b"f", b"a.txt", Some(b"text/plain"), b"x"), MultipartError::TooManyHeaders),
        (mk_br(tight_count).byterange_stream(b"text/plain", 0, 1, 10, Full::new(b"ab")), MultipartError::TooManyHeaders),
        (mk_br(tight_line).byterange_bytes(b"text/plain", 5, 2, 10, b""), MultipartError::InvalidRange),
        (mk_form(cfg).field_with_headers(b"a", b"1", [(b"X_Bad".as_slice(), b"1".as_slice())]), MultipartError::ForbiddenHeader),
        (mk_form(cfg).field_with_headers(b"a", b"1", [(b"Content-Disposition".as_slice(), b"form-data; name=\"a\"".as_slice())]), MultipartError::InvalidField),
    ] {
        assert_eq!(res.err(), Some(exp));
    }

    // Byterange bytes & stream round-trip.
    let br_body = SecureMultipartBodyBuilder::<core::convert::Infallible>::byteranges_with_config(b"sec-br", cfg)
        .unwrap()
        .byterange_bytes(b"text/plain", 0, 2, 10, b"abc")
        .unwrap()
        .byterange_stream(b"text/plain", 5, 6, 10, Full::new(b"fg"))
        .unwrap()
        .build()
        .unwrap();
    let br_wire = body_drain::drain_body_data(br_body).unwrap();
    let br_parts = sec_dec(b"sec-br", cfg).collect_bounded(&br_wire, 256).unwrap();
    assert_eq!((br_parts.len(), br_parts[0].body.as_slice(), br_parts[1].body.as_slice()), (2, b"abc".as_slice(), b"fg".as_slice()));

    // Verify `WithDeferredTrailers` is re-exported at the crate root of `marbhttp-body-secure`.
    let mut wrapped: WithDeferredTrailers<_, _, _, _> = Full::new(b"hello".as_slice()).with_deferred_trailers(0usize, |acc, d| *acc += d.len(), Some);
    assert_eq!((wrapped.next_frame().unwrap(), wrapped.next_frame().unwrap(), wrapped.next_frame().unwrap()), (Some(BodyFrame::Data(b"hello".as_slice())), Some(BodyFrame::Trailers(5usize)), None));
}

#[test]
fn secure_multipart_encoder_enforces_write_body_boundary_and_all_7_budgets() {
    let base = SecureMultipartConfig::new();

    // 1. write_body must reject an invalid random boundary.
    let (mut bad_enc, mut buf) = (SecureMultipartEncoder::from_random_bytes([0x11; 30], base.with_max_boundary_len(32)), [0u8; 256]);
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!(bad_enc.write_body(b"payload", &mut sink), Err(MultipartError::InvalidBoundary));
    assert!(sink.as_slice().is_empty());

    // 2. max_parts (plus atomicity + reset)
    let (mut e, mut b) = (SecureMultipartEncoder::new(b"b", base.with_max_parts(1)).unwrap(), [0u8; 512]);
    let mut s = SliceSink::new(&mut b);
    e.start_form_part(b"p1", None, None, [], &mut s).unwrap();
    e.write_body(b"ok", &mut s).unwrap();
    let before = s.as_slice().len();
    assert_eq!((e.start_form_part(b"p2", None, None, [], &mut s), s.as_slice().len()), (Err(MultipartError::TooManyParts), before));
    e.reset();
    e.start_form_part(b"p1", None, None, [], &mut s).unwrap();

    // 3-5. max_part_headers, max_part_header_line, max_header_bytes_per_part
    for (cfg, name, fname, ct, exp) in [
        (base.with_max_part_headers(1), b"f".as_slice(), Some(b"a.txt".as_slice()), Some(b"text/plain".as_slice()), MultipartError::TooManyHeaders),
        (base.with_max_part_header_line(20), b"a", None, None, MultipartError::HeaderLineTooLong),
        (base.with_max_header_bytes_per_part(40), b"a", None, Some(b"text/plain"), MultipartError::HeaderBytesTooLarge),
    ] {
        let mut e = SecureMultipartEncoder::new(b"b", cfg).unwrap();
        assert_eq!(e.start_form_part(name, fname, ct, [], &mut SliceSink::new(&mut b)), Err(exp));
    }

    // 6. max_total_header_bytes
    let (mut e, mut s) = (SecureMultipartEncoder::new(b"b", base.with_max_total_header_bytes(60)).unwrap(), SliceSink::new(&mut b));
    e.start_form_part(b"a", None, None, [], &mut s).unwrap();
    let before = s.as_slice().len();
    assert_eq!((e.start_form_part(b"b", None, None, [], &mut s), s.as_slice().len()), (Err(MultipartError::HeaderBytesTooLarge), before));

    // 7. max_part_body & max_total_body (plus atomicity)
    let (mut e, mut s) = (SecureMultipartEncoder::new(b"b", base.with_max_part_body(4).with_max_total_body(6)).unwrap(), SliceSink::new(&mut b));
    e.start_form_part(b"p1", None, None, [], &mut s).unwrap();
    e.write_body(b"123", &mut s).unwrap();
    let before = s.as_slice().len();
    assert_eq!((e.write_body(b"45", &mut s), s.as_slice().len()), (Err(MultipartError::PartBodyTooLarge), before));
    e.write_body(b"4", &mut s).unwrap();
    e.start_form_part(b"p2", None, None, [], &mut s).unwrap();
    let before2 = s.as_slice().len();
    assert_eq!((e.write_body(b"567", &mut s), s.as_slice().len()), (Err(MultipartError::TotalBodyTooLarge), before2));
    e.write_body(b"56", &mut s).unwrap();
    e.finish(&mut s).unwrap();
}

#[cfg(feature = "alloc")]
#[test]
fn secure_multipart_body_builder_enforces_part_and_total_body_budgets() {
    use marbhttp_body_secure::multipart::SecureMultipartBodyBuilder;
    use marbhttp_body_secure::{BodyFrame, Full, IterBody};

    let cfg = SecureMultipartConfig::new().with_max_part_body(4).with_max_total_body(6);
    let mk_form = || SecureMultipartBodyBuilder::<core::convert::Infallible>::with_config(b"b", cfg).unwrap();
    let mk_br = || SecureMultipartBodyBuilder::<core::convert::Infallible>::byteranges_with_config(b"b", cfg).unwrap();

    for (res, exp) in [
        (mk_form().field(b"a", b"12345"), MultipartError::PartBodyTooLarge),
        (mk_form().file(b"f", b"a.txt", None, b"12345"), MultipartError::PartBodyTooLarge),
        (mk_form().field(b"a", b"1234").unwrap().field(b"b", b"567"), MultipartError::TotalBodyTooLarge),
        (mk_br().byterange_bytes(b"text/plain", 0, 4, 10, b"12345"), MultipartError::PartBodyTooLarge),
        (mk_form().stream_part(b"s", None, None, Full::new(b"12345")), MultipartError::PartBodyTooLarge),
        (mk_form().field(b"a", b"1234").unwrap().stream_part(b"s", None, None, Full::new(b"567")), MultipartError::TotalBodyTooLarge),
        (mk_br().byterange_stream(b"text/plain", 0, 4, 10, Full::new(b"12345")), MultipartError::PartBodyTooLarge),
    ] {
        assert_eq!(res.err(), Some(exp));
    }

    // Unknown-size streaming part (no size_hint upper) is accepted up to exact total budget.
    let iter_ok = IterBody::new([Ok::<_, core::convert::Infallible>(BodyFrame::<Vec<u8>, ()>::Data(b"ab".to_vec())), Ok(BodyFrame::Data(b"cd".to_vec()))].into_iter());
    let body = mk_form().field(b"a", b"12").unwrap().stream_part(b"s", None, None, iter_ok).unwrap().build().unwrap();
    let wire = body_drain::drain_body_data(body).unwrap();
    let parts = sec_dec(b"b", cfg).collect_bounded(&wire, 64).unwrap();
    assert_eq!((parts.len(), parts[0].body.as_slice(), parts[1].body.as_slice()), (2, b"12".as_slice(), b"abcd".as_slice()));

    // Unknown-size streaming part exceeding max_part_body during next_frame() fails immediately with PartBodyTooLarge.
    let iter_part_over = IterBody::new([Ok::<_, core::convert::Infallible>(BodyFrame::<Vec<u8>, ()>::Data(b"abc".to_vec())), Ok(BodyFrame::Data(b"de".to_vec()))].into_iter());
    let mut part_over_body = mk_form().stream_part(b"s", None, None, iter_part_over).unwrap().build().unwrap();
    assert_eq!(body_drain::drain_body_data(&mut part_over_body), Err(marbhttp_body_secure::MultipartBodyError::Multipart(MultipartError::PartBodyTooLarge)));

    // Unknown-size streaming part exceeding max_total_body across multiple parts fails during next_frame() with TotalBodyTooLarge.
    let iter_tot_over = IterBody::new([Ok::<_, core::convert::Infallible>(BodyFrame::<Vec<u8>, ()>::Data(b"ab".to_vec())), Ok(BodyFrame::Data(b"cd".to_vec()))].into_iter());
    let mut tot_over_body = mk_form().field(b"a", b"123").unwrap().stream_part(b"s", None, None, iter_tot_over).unwrap().build().unwrap();
    assert_eq!(body_drain::drain_body_data(&mut tot_over_body), Err(marbhttp_body_secure::MultipartBodyError::Multipart(MultipartError::TotalBodyTooLarge)));

    // SecureMultipartBodyBuilder byterange_stream rejects both short and overflowing streams with InvalidRange.
    let br_short = IterBody::new([Ok::<_, core::convert::Infallible>(BodyFrame::<Vec<u8>, ()>::Data(b"ab".to_vec()))].into_iter());
    let mut br_short_body = mk_br().byterange_stream(b"text/plain", 0, 2, 10, br_short).unwrap().build().unwrap();
    assert_eq!(body_drain::drain_body_data(&mut br_short_body), Err(marbhttp_body_secure::MultipartBodyError::Multipart(MultipartError::InvalidRange)));

    let br_long = IterBody::new([Ok::<_, core::convert::Infallible>(BodyFrame::<Vec<u8>, ()>::Data(b"ab".to_vec())), Ok(BodyFrame::Data(b"cd".to_vec()))].into_iter());
    let mut br_long_body = mk_br().byterange_stream(b"text/plain", 0, 2, 10, br_long).unwrap().build().unwrap();
    assert_eq!(body_drain::drain_body_data(&mut br_long_body), Err(marbhttp_body_secure::MultipartBodyError::Multipart(MultipartError::InvalidRange)));
}
