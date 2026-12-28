use marbhttp_header::content_disposition::{encode_rfc8187_utf8, parse_content_disposition, ContentDispositionBuilder, DispositionError, DispositionType};
use marbhttp_header::media::{encode_content_encoding, encode_media_type, format_media_type_into, parse_media_type, ContentCoding, MediaTypeBuildError, MediaTypeBuilder};
use marbhttp_header::uri::{encode_query_pairs, encode_query_pairs_slice, parse_target_bytes, percent_decode, QueryBuildError, QueryBuilder, QueryIter};
use marbhttp_header::{encode_allow, ByteSink, Method, SinkOverflow, SliceSink};

fn with_sink<const N: usize, R>(f: impl FnOnce(&mut SliceSink<'_>) -> R) -> (R, Vec<u8>) {
    let mut buf = [0u8; N];
    let mut sink = SliceSink::new(&mut buf);
    let r = f(&mut sink);
    (r, sink.as_slice().to_vec())
}

#[test]
fn query_builder_roundtrip_and_encoding() {
    let (n, raw) = with_sink::<128, _>(|sink| {
        let mut qb = QueryBuilder::with_leading_question_mark(sink);
        assert!(qb.is_empty());
        qb.append_pair(b"q", b"hello world & a=b+c#frag").unwrap().append_flag(b"debug").unwrap().append_pair(b"utf8", "café".as_bytes()).unwrap();
        assert!(!qb.is_empty());
        qb.finish()
    });
    assert_eq!(&raw[..n], b"?q=hello%20world%20%26%20a%3Db%2Bc%23frag&debug&utf8=caf%C3%A9");

    // Valid as part of an origin-form request-target.
    let target_buf = [b"/search".as_slice(), &raw[..n]].concat();
    let q_bytes = parse_target_bytes(&target_buf).unwrap().path_and_query.unwrap().query.unwrap().get(&target_buf).unwrap();
    let (mut it, mut dec_buf) = (QueryIter::new(q_bytes), [0u8; 64]);
    let (k0, v0) = it.next().unwrap();
    assert_eq!((k0, percent_decode(v0, &mut dec_buf).unwrap().as_bytes(), it.next()), (b"q".as_slice(), b"hello world & a=b+c#frag".as_slice(), Some((b"debug".as_slice(), b"".as_slice()))));
    let (k2, v2) = it.next().unwrap();
    assert_eq!((k2, percent_decode(v2, &mut dec_buf).unwrap().as_bytes(), it.next()), (b"utf8".as_slice(), "café".as_bytes(), None));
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
    let mut ok_buf = [0u8; 32];
    assert_eq!(
        (
            encode_query_pairs_slice(&[(b"a", b"1"), (b"b", b"2345")], &mut [0u8; 6]),
            encode_query_pairs_slice(&[(b"k", b"v"), (b"x", b"y=z")], &mut ok_buf),
            with_sink::<32, _>(|s| encode_query_pairs(&[(b"a", b"1\r\n")], s))
        ),
        (Err(QueryBuildError::BufferTooSmall), Ok("k=v&x=y%3Dz"), (Err(QueryBuildError::ControlChar), Vec::new()))
    );
}

#[test]
fn media_type_builder_roundtrip_quoting_and_rejection() {
    let (n, raw) = with_sink::<128, _>(|sink| {
        let mut mtb = MediaTypeBuilder::new(b"text", b"plain", sink).unwrap();
        mtb.charset(b"utf-8").unwrap().param(b"note", br#"hello "world" \ path"#).unwrap().param(b"empty", b"").unwrap();
        mtb.finish()
    });
    assert_eq!(&raw[..n], br#"text/plain; charset=utf-8; note="hello \"world\" \\ path"; empty="""#);
    let parsed = parse_media_type(&raw[..n]).unwrap();
    let mut unesc_buf = [0u8; 64];
    assert!(parsed.is_type(b"text", b"plain"));
    assert_eq!((parsed.charset(), parsed.param_unescaped(b"note", &mut unesc_buf), parsed.param(b"empty")), (Some(b"utf-8".as_slice()), Some(br#"hello "world" \ path"#.as_slice()), Some(b"".as_slice())));

    // Multipart boundary helper.
    let (_, mp_raw) = with_sink::<96, _>(|s| {
        let mut mp = MediaTypeBuilder::new(b"multipart", b"form-data", s).unwrap();
        mp.boundary(b"----Boundary123").unwrap();
        mp.finish()
    });
    assert_eq!((mp_raw.as_slice(), parse_media_type(&mp_raw).unwrap().boundary()), (b"multipart/form-data; boundary=----Boundary123".as_slice(), Some(b"----Boundary123".as_slice())));
}

#[test]
fn media_type_builder_rejects_injection_and_invalid_tokens() {
    let mut buf = [0u8; 64];
    for &(ty, sub, params, err) in &[
        (b"".as_slice(), b"json".as_slice(), &[][..], MediaTypeBuildError::InvalidType),
        (b"text/html", b"plain", &[], MediaTypeBuildError::InvalidType),
        (b"text\r\n", b"plain", &[], MediaTypeBuildError::ControlChar),
        (b"text", b"plain\nEvil: 1", &[], MediaTypeBuildError::ControlChar),
        (b"text", b"plain", &[(b"bad name".as_slice(), b"v".as_slice())], MediaTypeBuildError::InvalidParamName),
        (b"text", b"plain", &[(b"charset", b"utf-8\r\nX-Injected: 1")], MediaTypeBuildError::ControlChar),
        (b"text", b"plain", &[(b"charset", b"utf-8\0")], MediaTypeBuildError::ControlChar),
    ] {
        assert_eq!(format_media_type_into(ty, sub, params, &mut buf), Err(err));
    }
    // Atomic rollback on overflow.
    assert_eq!(with_sink::<12, _>(|s| encode_media_type(b"application", b"json", &[(b"charset", b"utf-8")], s)), (Err(MediaTypeBuildError::BufferTooSmall), Vec::new()));
}

#[test]
fn content_disposition_builder_rfc8187_and_injection_rejection() {
    let mut buf = [0u8; 160];
    let n = ContentDispositionBuilder::attachment().filename(br#"my "report" \ 2026.pdf"#).filename_utf8_with_lang("résumé 2026.pdf", "en").format_into(&mut buf).unwrap();
    assert_eq!(&buf[..n], br#"attachment; filename="my \"report\" \\ 2026.pdf"; filename*=UTF-8'en'r%C3%A9sum%C3%A9%202026.pdf"#);

    let parsed = parse_content_disposition(&buf[..n]).unwrap();
    let ext = parsed.filename_ext.unwrap();
    assert_eq!(
        (parsed.kind, ext.charset, ext.language, with_sink::<64, _>(|s| ext.decode(s).unwrap()).1.as_slice()),
        (DispositionType::Attachment, b"UTF-8".as_slice(), Some(b"en".as_slice()), "résumé 2026.pdf".as_bytes())
    );

    // form-data with name and filename.
    let n2 = ContentDispositionBuilder::form_data().name(b"avatar").filename(b"pic.png").format_into(&mut buf).unwrap();
    assert_eq!(&buf[..n2], b"form-data; name=\"avatar\"; filename=\"pic.png\"");

    // Reject CR/LF/NUL/CTL in every field.
    for (builder, err) in [
        (ContentDispositionBuilder::custom(b"att\r\n"), DispositionError::ControlChar),
        (ContentDispositionBuilder::custom(b"bad type"), DispositionError::InvalidType),
        (ContentDispositionBuilder::attachment().filename(b"a\r\nb.pdf"), DispositionError::ControlChar),
        (ContentDispositionBuilder::attachment().filename_utf8("a\nb.pdf"), DispositionError::ControlChar),
        (ContentDispositionBuilder::attachment().filename_utf8("a\0b.pdf"), DispositionError::ControlChar),
        (ContentDispositionBuilder::attachment().filename_utf8_with_lang("a.pdf", "-en"), DispositionError::InvalidExtValue),
    ] {
        assert_eq!(builder.format_into(&mut buf), Err(err));
    }

    // Standalone RFC 8187 encoder + atomic rollback on overflow.
    assert_eq!(with_sink::<8, _>(|s| encode_rfc8187_utf8("résumé.pdf", None, s)), (Err(DispositionError::BufferTooSmall), Vec::new()));
}

#[test]
fn token_list_encoders_rollback_atomically_on_overflow() {
    assert_eq!(with_sink::<5, _>(|s| encode_allow(&[Method::Get, Method::Post], s)), (Err(SinkOverflow), Vec::new()));
    assert_eq!(with_sink::<5, _>(|s| encode_content_encoding(&[ContentCoding::Gzip, ContentCoding::Br], s)), (Err(SinkOverflow), Vec::new()));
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
    let (n, raw) = with_sink::<128, _>(|sink| {
        let mut mtb = MediaTypeBuilder::new(b"text", b"plain", sink).unwrap();
        mtb.param(b"quoted", br#"prefix_token "a\b" tail"#).unwrap();
        let len_before = mtb.len();
        assert_eq!((mtb.param(b"bad", b"prefix_token with space\r\nEvil: 1").unwrap_err(), mtb.len()), (MediaTypeBuildError::ControlChar, len_before));
        mtb.finish()
    });
    assert_eq!(&raw[..n], br#"text/plain; quoted="prefix_token \"a\\b\" tail""#);

    // ContentDispositionBuilder: rollback on CTL in filename_utf8 after valid filename.
    let mut cd_buf = [0u8; 128];
    let mut cd_sink = SliceSink::new(&mut cd_buf);
    cd_sink.try_extend_from_slice(b"pfx:").unwrap();
    for b in [ContentDispositionBuilder::attachment().filename(b"ok.txt").filename_utf8("bad\r\n.txt"), ContentDispositionBuilder::attachment().filename_utf8_with_lang("ok.txt", "en\r")] {
        assert_eq!((b.encode(&mut cd_sink), cd_sink.as_slice()), (Err(DispositionError::ControlChar), b"pfx:".as_slice()));
    }

    // QueryBuilder: rollback on CTL in value after valid key.
    let (qn, qraw) = with_sink::<64, _>(|q_sink| {
        let mut qb = QueryBuilder::with_leading_question_mark(q_sink);
        qb.append_pair(b"a", b"1").unwrap();
        assert_eq!(qb.append_pair(b"valid_key", b"prefix\nctl").unwrap_err(), QueryBuildError::ControlChar);
        qb.finish()
    });
    assert_eq!((qn, qraw.as_slice()), (4, b"?a=1".as_slice()));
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

#[test]
fn query_build_error_from_uri_build_error_and_unified_http_date() {
    use core::hash::{Hash, Hasher};
    use marbhttp_header::uri::UriBuildError;

    assert_eq!(QueryBuildError::from(UriBuildError::BufferTooSmall), QueryBuildError::BufferTooSmall);
    assert_eq!(QueryBuildError::from(UriBuildError::InvalidControlByte), QueryBuildError::ControlChar);

    // cond::HttpDate and marbhttp_header_secure::cookie::HttpDate are the exact same type with Hash.
    let d_cond: marbhttp_header::cond::HttpDate = marbhttp_header::cond::parse_http_date(b"Wed, 21 Oct 2015 07:28:00 GMT").unwrap();
    let d_sec: marbhttp_header_secure::cookie::HttpDate = d_cond;
    assert_eq!(d_cond, d_sec);

    struct SimpleHasher(u64);
    impl Hasher for SimpleHasher {
        fn finish(&self) -> u64 {
            self.0
        }
        fn write(&mut self, bytes: &[u8]) {
            for &b in bytes {
                self.0 = self.0.wrapping_mul(31).wrapping_add(b as u64);
            }
        }
    }
    let (mut h1, mut h2) = (SimpleHasher(0), SimpleHasher(0));
    d_cond.hash(&mut h1);
    d_sec.hash(&mut h2);
    assert_eq!(h1.finish(), h2.finish());

    let mut dbuf = [0u8; 29];
    assert_eq!(d_sec.format_into(&mut dbuf), Some("Wed, 21 Oct 2015 07:28:00 GMT"));
}
