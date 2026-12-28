use marbhttp_header::content_disposition::{encode_rfc8187_utf8, parse_content_disposition, ContentDispositionBuilder, DispositionError, DispositionType};
use marbhttp_header::media::{encode_content_encoding, encode_media_type, format_media_type_into, parse_media_type, ContentCoding, MediaTypeBuildError, MediaTypeBuilder};
use marbhttp_header::uri::{encode_query_pairs, encode_query_pairs_slice, parse_target_bytes, percent_decode, QueryBuildError, QueryBuilder, QueryIter};
use marbhttp_header::{encode_allow, ByteSink, Method, SinkOverflow, SliceSink};

#[test]
fn query_builder_roundtrip_and_encoding() {
    let mut buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut buf);
    let mut qb = QueryBuilder::with_leading_question_mark(&mut sink);
    assert!(qb.is_empty());
    qb.append_pair(b"q", b"hello world & a=b+c#frag").unwrap().append_flag(b"debug").unwrap().append_pair(b"utf8", "café".as_bytes()).unwrap();
    assert!(!qb.is_empty());
    let n = qb.finish();
    assert_eq!(&buf[..n], b"?q=hello%20world%20%26%20a%3Db%2Bc%23frag&debug&utf8=caf%C3%A9");

    // Valid as part of an origin-form request-target.
    let mut target_buf = [0u8; 160];
    target_buf[..7].copy_from_slice(b"/search");
    target_buf[7..7 + n].copy_from_slice(&buf[..n]);
    let parsed = parse_target_bytes(&target_buf[..7 + n]).unwrap();
    let q_bytes = parsed.path_and_query.unwrap().query.unwrap().get(&target_buf[..7 + n]).unwrap();
    let mut it = QueryIter::new(q_bytes);
    let (k0, v0) = it.next().unwrap();
    assert_eq!(k0, b"q");
    let mut dec_buf = [0u8; 64];
    let dec = percent_decode(v0, &mut dec_buf).unwrap();
    assert_eq!(dec.as_bytes(), b"hello world & a=b+c#frag");
    assert_eq!(it.next(), Some((b"debug".as_slice(), b"".as_slice())));
    let (k2, v2) = it.next().unwrap();
    assert_eq!(k2, b"utf8");
    let dec2 = percent_decode(v2, &mut dec_buf).unwrap();
    assert_eq!(dec2.as_bytes(), "café".as_bytes());
    assert_eq!(it.next(), None);
}

#[test]
fn query_builder_rejects_ctl_and_rolls_back_atomically() {
    let mut buf = [0u8; 32];
    let mut sink = SliceSink::new(&mut buf);
    let mut qb = QueryBuilder::new(&mut sink);
    qb.append_pair(b"a", b"1").unwrap();
    assert_eq!(qb.len(), 3);

    // Reject CR, LF, NUL, DEL, and other CTLs in keys and values.
    for bad in [b"x\r\ny".as_slice(), b"x\ny", b"x\0y", b"x\x7fy", b"\x01"] {
        assert_eq!(qb.append_pair(bad, b"ok").unwrap_err(), QueryBuildError::ControlChar);
        assert_eq!(qb.append_pair(b"ok", bad).unwrap_err(), QueryBuildError::ControlChar);
        assert_eq!(qb.append_flag(bad).unwrap_err(), QueryBuildError::ControlChar);
        assert_eq!(qb.len(), 3);
    }

    // Overflow rolls back atomically.
    assert_eq!(qb.append_pair(b"long_key", b"very_long_value_that_overflows_the_buffer").unwrap_err(), QueryBuildError::BufferTooSmall);
    assert_eq!(qb.len(), 3);
    let n = qb.finish();
    assert_eq!(&buf[..n], b"a=1");

    // Slice helper atomic rollback.
    let mut small = [0u8; 6];
    assert_eq!(encode_query_pairs_slice(&[(b"a", b"1"), (b"b", b"2345")], &mut small).unwrap_err(), QueryBuildError::BufferTooSmall);
    let mut ok_buf = [0u8; 32];
    let s = encode_query_pairs_slice(&[(b"k", b"v"), (b"x", b"y=z")], &mut ok_buf).unwrap();
    assert_eq!(s, "k=v&x=y%3Dz");
    let mut sink2 = SliceSink::new(&mut ok_buf);
    assert_eq!(encode_query_pairs(&[(b"a", b"1\r\n")], &mut sink2), Err(QueryBuildError::ControlChar));
    assert_eq!(sink2.len(), 0);
}

#[test]
fn media_type_builder_roundtrip_quoting_and_rejection() {
    let mut buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut buf);
    let mut mtb = MediaTypeBuilder::new(b"text", b"plain", &mut sink).unwrap();
    mtb.charset(b"utf-8").unwrap().param(b"note", br#"hello "world" \ path"#).unwrap().param(b"empty", b"").unwrap();
    let n = mtb.finish();
    assert_eq!(&buf[..n], br#"text/plain; charset=utf-8; note="hello \"world\" \\ path"; empty="""#);

    let parsed = parse_media_type(&buf[..n]).unwrap();
    assert!(parsed.is_type(b"text", b"plain"));
    assert_eq!(parsed.charset(), Some(b"utf-8".as_slice()));
    let mut unesc_buf = [0u8; 64];
    assert_eq!(parsed.param_unescaped(b"note", &mut unesc_buf), Some(br#"hello "world" \ path"#.as_slice()));
    assert_eq!(parsed.param(b"empty"), Some(b"".as_slice()));

    // Multipart boundary helper.
    let mut mp_buf = [0u8; 96];
    let mut mp_sink = SliceSink::new(&mut mp_buf);
    let mut mp = MediaTypeBuilder::new(b"multipart", b"form-data", &mut mp_sink).unwrap();
    mp.boundary(b"----Boundary123").unwrap();
    let mn = mp.finish();
    assert_eq!(&mp_buf[..mn], b"multipart/form-data; boundary=----Boundary123");
    assert_eq!(parse_media_type(&mp_buf[..mn]).unwrap().boundary(), Some(b"----Boundary123".as_slice()));
}

#[test]
fn media_type_builder_rejects_injection_and_invalid_tokens() {
    let mut buf = [0u8; 64];
    assert_eq!(format_media_type_into(b"", b"json", &[], &mut buf), Err(MediaTypeBuildError::InvalidType));
    assert_eq!(format_media_type_into(b"text/html", b"plain", &[], &mut buf), Err(MediaTypeBuildError::InvalidType));
    assert_eq!(format_media_type_into(b"text\r\n", b"plain", &[], &mut buf), Err(MediaTypeBuildError::ControlChar));
    assert_eq!(format_media_type_into(b"text", b"plain\nEvil: 1", &[], &mut buf), Err(MediaTypeBuildError::ControlChar));
    assert_eq!(format_media_type_into(b"text", b"plain", &[(b"bad name", b"v")], &mut buf), Err(MediaTypeBuildError::InvalidParamName));
    assert_eq!(format_media_type_into(b"text", b"plain", &[(b"charset", b"utf-8\r\nX-Injected: 1")], &mut buf), Err(MediaTypeBuildError::ControlChar));
    assert_eq!(format_media_type_into(b"text", b"plain", &[(b"charset", b"utf-8\0")], &mut buf), Err(MediaTypeBuildError::ControlChar));

    // Atomic rollback on overflow.
    let mut small = [0u8; 12];
    let mut sink = SliceSink::new(&mut small);
    assert_eq!(encode_media_type(b"application", b"json", &[(b"charset", b"utf-8")], &mut sink), Err(MediaTypeBuildError::BufferTooSmall));
    assert_eq!(sink.len(), 0);
}

#[test]
fn content_disposition_builder_rfc8187_and_injection_rejection() {
    let mut buf = [0u8; 160];
    let n = ContentDispositionBuilder::attachment().filename(br#"my "report" \ 2026.pdf"#).filename_utf8_with_lang("résumé 2026.pdf", "en").format_into(&mut buf).unwrap();
    assert_eq!(&buf[..n], br#"attachment; filename="my \"report\" \\ 2026.pdf"; filename*=UTF-8'en'r%C3%A9sum%C3%A9%202026.pdf"#);

    let parsed = parse_content_disposition(&buf[..n]).unwrap();
    assert_eq!(parsed.kind, DispositionType::Attachment);
    let ext = parsed.filename_ext.unwrap();
    assert_eq!(ext.charset, b"UTF-8");
    assert_eq!(ext.language, Some(b"en".as_slice()));
    let mut dec_buf = [0u8; 64];
    let mut dec_sink = SliceSink::new(&mut dec_buf);
    ext.decode(&mut dec_sink).unwrap();
    assert_eq!(dec_sink.as_slice(), "résumé 2026.pdf".as_bytes());

    // form-data with name and filename.
    let n2 = ContentDispositionBuilder::form_data().name(b"avatar").filename(b"pic.png").format_into(&mut buf).unwrap();
    assert_eq!(&buf[..n2], b"form-data; name=\"avatar\"; filename=\"pic.png\"");

    // Reject CR/LF/NUL/CTL in every field.
    assert_eq!(ContentDispositionBuilder::custom(b"att\r\n").format_into(&mut buf), Err(DispositionError::ControlChar));
    assert_eq!(ContentDispositionBuilder::custom(b"bad type").format_into(&mut buf), Err(DispositionError::InvalidType));
    assert_eq!(ContentDispositionBuilder::attachment().filename(b"a\r\nb.pdf").format_into(&mut buf), Err(DispositionError::ControlChar));
    assert_eq!(ContentDispositionBuilder::attachment().filename_utf8("a\nb.pdf").format_into(&mut buf), Err(DispositionError::ControlChar));
    assert_eq!(ContentDispositionBuilder::attachment().filename_utf8("a\0b.pdf").format_into(&mut buf), Err(DispositionError::ControlChar));
    assert_eq!(ContentDispositionBuilder::attachment().filename_utf8_with_lang("a.pdf", "-en").format_into(&mut buf), Err(DispositionError::InvalidExtValue));

    // Standalone RFC 8187 encoder + atomic rollback on overflow.
    let mut small = [0u8; 8];
    let mut sink = SliceSink::new(&mut small);
    assert_eq!(encode_rfc8187_utf8("résumé.pdf", None, &mut sink), Err(DispositionError::BufferTooSmall));
    assert_eq!(sink.len(), 0);
}

#[test]
fn token_list_encoders_rollback_atomically_on_overflow() {
    let mut small = [0u8; 5];
    let mut sink = SliceSink::new(&mut small);
    assert_eq!(encode_allow(&[Method::Get, Method::Post], &mut sink), Err(SinkOverflow));
    assert_eq!(sink.len(), 0);

    assert_eq!(encode_content_encoding(&[ContentCoding::Gzip, ContentCoding::Br], &mut sink), Err(SinkOverflow));
    assert_eq!(sink.len(), 0);
}

#[cfg(feature = "alloc")]
#[test]
fn alloc_string_builder_helpers() {
    use marbhttp_header::media::encode_media_type_string;
    use marbhttp_header::uri::encode_query_pairs_string;

    assert_eq!(encode_query_pairs_string(&[(b"a", b"1 2"), (b"b", b"x&y")]).unwrap(), "a=1%202&b=x%26y");
    assert_eq!(encode_media_type_string(b"application", b"json", &[(b"charset", b"utf-8")]).unwrap(), "application/json; charset=utf-8");
    assert_eq!(encode_media_type_string(b"text", b"plain", &[(b"x", b"\xff")]).unwrap_err(), MediaTypeBuildError::InvalidUtf8);
    assert_eq!(ContentDispositionBuilder::inline().filename_utf8("naïve.txt").encode_to_string().unwrap(), "inline; filename*=UTF-8''na%C3%AFve.txt");
    assert_eq!(ContentDispositionBuilder::attachment().filename(b"\xff").encode_to_string().unwrap_err(), DispositionError::InvalidUtf8);
}

#[test]
fn single_pass_builder_rollback_and_edge_cases() {
    // MediaTypeBuilder: token prefix followed by quotes/backslashes/spaces, and rollback on CTL mid-value.
    let mut buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut buf);
    let mut mtb = MediaTypeBuilder::new(b"text", b"plain", &mut sink).unwrap();
    mtb.param(b"quoted", br#"prefix_token "a\b" tail"#).unwrap();
    let len_before = mtb.len();
    assert_eq!(mtb.param(b"bad", b"prefix_token with space\r\nEvil: 1").unwrap_err(), MediaTypeBuildError::ControlChar);
    assert_eq!(mtb.len(), len_before);
    let n = mtb.finish();
    assert_eq!(&buf[..n], br#"text/plain; quoted="prefix_token \"a\\b\" tail""#);

    // ContentDispositionBuilder: rollback on CTL in filename_utf8 after valid filename.
    let mut cd_buf = [0u8; 128];
    let mut cd_sink = SliceSink::new(&mut cd_buf);
    cd_sink.try_extend_from_slice(b"pfx:").unwrap();
    assert_eq!(ContentDispositionBuilder::attachment().filename(b"ok.txt").filename_utf8("bad\r\n.txt").encode(&mut cd_sink), Err(DispositionError::ControlChar));
    assert_eq!(cd_sink.as_slice(), b"pfx:");
    assert_eq!(ContentDispositionBuilder::attachment().filename_utf8_with_lang("ok.txt", "en\r").encode(&mut cd_sink), Err(DispositionError::ControlChar));
    assert_eq!(cd_sink.as_slice(), b"pfx:");

    // QueryBuilder: rollback on CTL in value after valid key.
    let mut q_buf = [0u8; 64];
    let mut q_sink = SliceSink::new(&mut q_buf);
    let mut qb = QueryBuilder::with_leading_question_mark(&mut q_sink);
    qb.append_pair(b"a", b"1").unwrap();
    assert_eq!(qb.append_pair(b"valid_key", b"prefix\nctl").unwrap_err(), QueryBuildError::ControlChar);
    assert_eq!(qb.finish(), 4);
    assert_eq!(&q_buf[..4], b"?a=1");
}

#[cfg(feature = "alloc")]
#[test]
fn erased_bytesink_encoders_match_slice_and_vec() {
    use marbhttp_header::cond::{encode_age, CacheControl, EntityTag, HttpDate, RetryAfter, Vary};
    use marbhttp_header::media::{ContentEncoding, MediaType};
    use marbhttp_header::range::IfRange;
    use marbhttp_header::Allow;

    fn run_all<S: ByteSink + ?Sized>(sink: &mut S) -> usize {
        let mut total = 0usize;
        total += Allow::parse(b"GET, POST").unwrap().encode(sink).unwrap();
        total += encode_allow(&[Method::Get, Method::Head], sink).unwrap();
        total += IfRange::parse(b"\"abc\"").unwrap().encode(sink).unwrap();
        let dt = HttpDate::from_unix_secs(1_445_412_480).unwrap();
        total += dt.encode(sink).unwrap();
        total += RetryAfter::DelaySeconds(120).encode(sink).unwrap();
        total += RetryAfter::Date(dt).encode(sink).unwrap();
        total += EntityTag { weak: true, tag: b"v1" }.encode(sink).unwrap();
        total += Vary::parse(b"Accept-Encoding, Origin").unwrap().encode(sink).unwrap();
        total += Vary::Any.encode(sink).unwrap();
        total += encode_age(3600, sink).unwrap();
        total += CacheControl::parse(b"public, max-age=60").unwrap().encode(sink).unwrap();
        total += MediaType::parse(b"text/plain; charset=utf-8").unwrap().encode(sink).unwrap();
        total += ContentEncoding::parse(b"gzip, br").unwrap().encode(sink).unwrap();
        total += encode_content_encoding(&[ContentCoding::Zstd, ContentCoding::Gzip], sink).unwrap();
        total += ContentDispositionBuilder::attachment().filename(b"a.txt").filename_utf8("é.txt").encode(sink).unwrap();
        total += encode_rfc8187_utf8("é.txt", Some("fr"), sink).unwrap();
        total += encode_query_pairs(&[(b"k", b"a b")], sink).unwrap();
        total += encode_media_type(b"application", b"json", &[(b"charset", b"utf-8")], sink).unwrap();
        total
    }

    let mut raw = [0u8; 512];
    let mut slice_sink = SliceSink::new(&mut raw);
    let mut vec_sink = Vec::new();
    let n1 = run_all(&mut slice_sink);
    let n2 = run_all(&mut vec_sink);
    assert_eq!(n1, n2);
    assert_eq!(slice_sink.as_slice(), vec_sink.as_slice());
}
