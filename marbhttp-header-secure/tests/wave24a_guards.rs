#[cfg(feature = "alloc")]
use marbhttp_header_secure::binary_http::DynamicArena;
use marbhttp_header_secure::{
    auth::{decode_basic_into, parse_challenges, AuthError},
    binary_http::{
        eq_bytes_swar, next_intmap_seed, split_prefixed_string, validate_outbound_request, validate_outbound_response, validate_outbound_trailers, validate_request_ex, write_http1_request, BinaryHttpError,
        ValidationProvenance,
    },
    content_disposition::{_parse_disposition_raw, _parse_ext_value, ContentDisposition, DispositionError},
    is_forbidden_trailer_name, ExtensiblePriority, Header, SecureConfig, SecureError, SliceSink, Span,
};

#[test]
fn wave24a_decode_basic_into_zeroes_output_on_error() {
    let mut out = [0xAAu8; 32];
    // "user:pass\x07" -> base64 "dXNlcjpwYXNzBw=="
    assert_eq!(decode_basic_into(b"dXNlcjpwYXNzBw==", &mut out), Err(AuthError::InvalidControlByte));
    assert!(out[..10].iter().all(|&b| b == 0));

    let mut out2 = [0xBBu8; 32];
    // "nocolon" -> base64 "bm9jb2xvbg=="
    assert_eq!(decode_basic_into(b"bm9jb2xvbg==", &mut out2), Err(AuthError::MissingColon));
    assert!(out2[..7].iter().all(|&b| b == 0));

    let mut out3 = [0u8; 32];
    let creds = decode_basic_into(b"QWxhZGRpbjpvcGVuIHNlc2FtZQ==", &mut out3).unwrap();
    assert_eq!((creds.user_id, creds.password), (b"Aladdin".as_slice(), b"open sesame".as_slice()));
}

#[test]
fn wave24a_challenge_iter_lazy_ctl_and_precedence() {
    let mut it = parse_challenges(b"Basic realm=\"ok\", Bearer error=\"bad\x01\"");
    assert!(it.next().unwrap().is_ok());
    assert_eq!(it.next(), Some(Err(AuthError::InvalidControlByte)));
    assert_eq!(it.next(), None);
}

#[test]
fn wave24a_content_disposition_ctl_lang_and_raw_helpers() {
    assert_eq!(ContentDisposition::parse(b"attachment; filename*=UTF-8''a%20b\x01"), Err(DispositionError::ControlChar));
    assert_eq!(ContentDisposition::parse(b"attachment; filename*=UTF-8'-en'a"), Err(DispositionError::InvalidExtValue));
    assert_eq!(ContentDisposition::parse(b"attachment; filename*=UTF-8'en-'a"), Err(DispositionError::InvalidExtValue));
    assert!(ContentDisposition::parse(b"attachment; filename*=UTF-8'en-US'a%20b.txt").is_ok());

    let ext = _parse_ext_value(b"UTF-8'en'hello%20world").unwrap();
    assert_eq!((ext.charset, ext.language, ext.value), (b"UTF-8".as_slice(), Some(b"en".as_slice()), b"hello%20world".as_slice()));
    let (kind, name, filename, quoted, filename_ext) = _parse_disposition_raw(b"form-data; name=\"File\"; filename=\"A.txt\"; filename*=UTF-8''B.txt").unwrap();
    assert_eq!((kind, name, filename, quoted, filename_ext), (b"form-data".as_slice(), Some(b"File".as_slice()), Some(b"A.txt".as_slice()), true, Some(b"UTF-8''B.txt".as_slice())));
}

#[test]
fn wave24a_priority_merge_transactional() {
    let mut p = ExtensiblePriority::parse(b"u=1, i").unwrap();
    assert_eq!(p.merge(b"u=5"), Some(()));
    assert_eq!((p.urgency, p.incremental), (5, true));
    assert_eq!(p.merge(b"u=2, bad=\"unterminated"), None);
    assert_eq!((p.urgency, p.incremental), (5, true));
}

#[test]
fn wave24a_dynamic_arena_try_evict_to_and_codec_helpers() {
    #[cfg(feature = "alloc")]
    {
        let mut arena = DynamicArena::<u32>::new(256);
        arena.insert(b"k1", b"v1", 1, false).unwrap();
        arena.insert(b"k2", b"v2", 0, false).unwrap();
        // Blocked by ref_count > 0 on oldest entry -> no mutation.
        assert_eq!(arena.try_evict_to::<()>(0, |_abs, &rc| Ok(rc == 0)), Ok(false));
        assert_eq!(arena.len(), 2);
        // Error aborts without mutation.
        assert_eq!(arena.try_evict_to::<&str>(0, |_abs, _| Err("pinned")), Err("pinned"));
        assert_eq!(arena.len(), 2);
        // Clear ref_count and evict all.
        *arena.meta_mut_absolute(0).unwrap() = 0;
        assert_eq!(arena.try_evict_to::<()>(0, |_abs, &rc| Ok(rc == 0)), Ok(true));
        assert!(arena.is_empty());
    }

    assert!(eq_bytes_swar(b"abcdefgh1234", b"abcdefgh1234"));
    assert!(!eq_bytes_swar(b"abcdefgh1234", b"abcdefgh1235"));
    assert!(eq_bytes_swar(b"abcd", b"abcd"));
    assert!(!eq_bytes_swar(b"ab", b"ac"));

    let (payload, consumed, is_huff) = split_prefixed_string(&[3, b'a', b'b', b'c'], 7, 0x80).unwrap();
    assert_eq!((payload, consumed, is_huff), (b"abc".as_slice(), 4, false));
    assert_ne!(next_intmap_seed(), next_intmap_seed());
}

#[test]
fn wave24a_binary_http_outbound_options_star_and_multi_cookie_rollback() {
    let cfg = SecureConfig::default();
    assert_eq!(validate_outbound_request(b"GET", Some(b"https"), Some(b"example.com"), Some(b"/ok"), [(b"accept".as_slice(), b"*/*".as_slice())], &cfg), Ok(None));
    assert_eq!(validate_outbound_request(b"GET", Some(b"https"), Some(b"example.com"), Some(b"/ok"), [(b"connection".as_slice(), b"keep-alive".as_slice())], &cfg), Err(BinaryHttpError::ForbiddenHeader));
    assert_eq!(validate_outbound_response(200, [(b"content-length".as_slice(), b"42".as_slice())], &cfg), Ok(Some(42)));
    assert_eq!(validate_outbound_response(204, [(b"content-length".as_slice(), b"0".as_slice())], &cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody)));
    assert_eq!(validate_outbound_trailers([(b"x-checksum".as_slice(), b"abc".as_slice())], &cfg), Ok(()));
    assert_eq!(validate_outbound_trailers([(b"content-length".as_slice(), b"5".as_slice())], &cfg), Err(BinaryHttpError::ForbiddenHeader));

    // validate_request_ex with ALLOW_OPTIONS_STAR_NO_HOST = true
    let mut buf = Vec::new();
    let mut push_hdr = |k: &[u8], v: &[u8]| {
        let no = buf.len() as u32;
        buf.extend_from_slice(k);
        let vo = buf.len() as u32;
        buf.extend_from_slice(v);
        Header { name: Span { off: no, len: k.len() as u32 }, value: Span { off: vo, len: v.len() as u32 } }
    };
    let hs = [push_hdr(b":method", b"OPTIONS"), push_hdr(b":scheme", b"https"), push_hdr(b":path", b"*")];
    let req_host_cfg = SecureConfig::new().with_require_authority_or_host(true);
    assert_eq!(validate_request_ex::<false, true, false>(&hs, &buf, ValidationProvenance::default(), &req_host_cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::MissingHost)));
    assert!(validate_request_ex::<false, true, true>(&hs, &buf, ValidationProvenance::default(), &req_host_cfg).is_ok());

    // write_http1_request single-pass multi-cookie + atomic rollback on tiny buffer
    let mut hbuf = Vec::new();
    let mut add = |s: &[u8]| {
        let off = hbuf.len() as u32;
        hbuf.extend_from_slice(s);
        Span { off, len: s.len() as u32 }
    };
    let (m, a, p) = (add(b"GET"), add(b"example.com"), add(b"/"));
    let reg = [Header { name: add(b"cookie"), value: add(b"a=1") }, Header { name: add(b"x-id"), value: add(b"9") }, Header { name: add(b"cookie"), value: add(b"b=2") }];
    let mut out = [0u8; 128];
    let mut sink = SliceSink::new(&mut out);
    write_http1_request(m, Some(a), Some(p), None, &reg, &hbuf, &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"GET / HTTP/1.1\r\nhost: example.com\r\nx-id: 9\r\ncookie: a=1; b=2\r\n\r\n");

    let mut tiny = [0u8; 12];
    let mut tsink = SliceSink::new(&mut tiny);
    assert_eq!(write_http1_request(m, Some(a), Some(p), None, &reg, &hbuf, &mut tsink), Err(BinaryHttpError::BufferTooSmall));
    assert!(tsink.as_slice().is_empty());
}

#[test]
fn wave24a_forbidden_trailers_perfect_hash_completeness() {
    for &name in &[
        b"te".as_slice(),
        b"Age",
        b"VIA",
        b"date",
        b"host",
        b"vary",
        b"range",
        b"cookie",
        b"expect",
        b"pragma",
        b"expires",
        b"trailer",
        b"upgrade",
        b"warning",
        b"if-match",
        b"if-range",
        b"location",
        b"forwarded",
        b"connection",
        b"keep-alive",
        b"set-cookie",
        b"retry-after",
        b"content-type",
        b"max-forwards",
        b"authorization",
        b"cache-control",
        b"content-range",
        b"if-none-match",
        b"content-length",
        b"http2-settings",
        b"content-encoding",
        b"content-location",
        b"proxy-connection",
        b"www-authenticate",
        b"if-modified-since",
        b"transfer-encoding",
        b"proxy-authenticate",
        b"authentication-info",
        b"if-unmodified-since",
        b"proxy-authorization",
        b"proxy-authentication-info",
    ] {
        assert!(is_forbidden_trailer_name(name), "expected forbidden: {:?}", core::str::from_utf8(name));
    }
    assert!(!is_forbidden_trailer_name(b"x-checksum"));
    assert!(!is_forbidden_trailer_name(b"grpc-status"));
}
