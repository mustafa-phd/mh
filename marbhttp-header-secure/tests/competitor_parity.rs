use marbhttp_header_secure::{
    content_disposition::{encode_ext_value, encode_utf8_ext_value, parse_content_disposition, ContentDisposition, DispositionError, DispositionType},
    cookie::{default_path, domain_matches, find_cookie_multi, parse_cookies_multi, parse_set_cookie, path_matches, CookieError, HttpDate, SetCookie},
    uri::{encode_query_component, encode_query_pairs, percent_decode_slice, QueryEncoder, QueryIter, UriBuildError},
    SliceSink,
};

#[test]
fn multi_cookie_iter_and_find_no_std() {
    let hdrs = [b"sid=abc; theme=dark".as_slice(), b"lang=en", b"prefs=\"v1\"; sid=override"];
    let mut it = parse_cookies_multi(hdrs);
    for exp in [(b"sid".as_slice(), b"abc".as_slice()), (b"theme", b"dark"), (b"lang", b"en"), (b"prefs", b"\"v1\""), (b"sid", b"override")] {
        assert_eq!(it.next(), Some(Ok(exp)));
    }
    assert_eq!((it.next(), it.next()), (None, None));
    for (k, exp) in [(b"lang".as_slice(), Some(b"en".as_slice())), (b"sid", Some(b"abc")), (b"SID", None), (b"missing", None)] {
        assert_eq!(find_cookie_multi(hdrs, k), Ok(exp));
    }
    // Rejects empty or malformed header in the middle of a multi-header stream.
    assert_eq!(find_cookie_multi([b"a=1".as_slice(), b"   ", b"b=2"], b"a"), Err(CookieError::EmptyName));
    assert_eq!(find_cookie_multi([b"a=1".as_slice(), b"no_equals"], b"a"), Err(CookieError::MissingEquals));
}

#[test]
fn http_date_parsing_and_formatting() {
    // IMF-fixdate (RFC 9110 §5.6.7)
    let imf = HttpDate::parse(b"Wed, 21 Oct 2015 07:28:00 GMT").unwrap();
    assert_eq!((imf, imf.to_unix_secs(), HttpDate::from_unix_secs(1_445_412_480)), (HttpDate { year: 2015, month: 10, day: 21, hour: 7, minute: 28, second: 0 }, 1_445_412_480, Some(imf)));

    let mut buf = [0u8; 32];
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!((imf.encode(&mut sink).unwrap(), sink.as_slice()), (29, b"Wed, 21 Oct 2015 07:28:00 GMT".as_slice()));

    // RFC 6265 hyphenated 4-digit year, RFC 850 (2-digit year), and asctime formats
    let hyphen4 = HttpDate::parse(b"Thu, 01-Jan-1970 00:00:00 GMT").unwrap();
    let rfc850 = HttpDate::parse(b"Sunday, 06-Nov-94 08:49:37 GMT").unwrap();
    assert_eq!(
        (
            hyphen4.to_unix_secs(),
            HttpDate::from_unix_secs(0),
            rfc850,
            HttpDate::parse(b"Friday, 15-May-26 12:00:00 GMT").unwrap().year,
            HttpDate::parse(b"Sun Nov  6 08:49:37 1994").unwrap(),
            HttpDate::parse(b"Wed Oct 21 07:28:00 2015").unwrap(),
        ),
        (0, Some(hyphen4), HttpDate { year: 1994, month: 11, day: 6, hour: 8, minute: 49, second: 37 }, 2026, rfc850, imf)
    );

    // Leap year valid vs invalid + invalid dates
    for (raw, ok) in [(b"Sat, 29 Feb 2020 00:00:00 GMT".as_slice(), true), (b"Thu, 29 Feb 2021 00:00:00 GMT", false), (b"Fri, 29 Feb 2000 00:00:00 GMT", true), (b"Thu, 29 Feb 1900 00:00:00 GMT", false)] {
        assert_eq!(HttpDate::parse(raw).is_ok(), ok);
    }
    for bad in [
        b"not a date".as_slice(),
        b"Wed, 32 Oct 2015 07:28:00 GMT",
        b"Wed, 21 Oct 2015 24:00:00 GMT",
        b"Wed, 21 Oct 2015 07:60:00 GMT",
        b"Wed, 21 Foo 2015 07:28:00 GMT",
        b"Xxx, 21 Oct 2015 07:28:00 GMT",
        b"Wed, 21 Oct 2015 07:28:00 UTC",
    ] {
        assert_eq!(HttpDate::parse(bad), Err(CookieError::InvalidAttribute));
    }

    // SetCookie::expires_date and is_expired_at
    let sc = parse_set_cookie(b"sid=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Path=/api").unwrap();
    let (before, after) = (HttpDate::from_unix_secs(1_445_412_479).unwrap(), HttpDate::from_unix_secs(1_445_412_481).unwrap());
    let (sc_no_exp, sc_bad_exp) = (SetCookie::new(b"sid", b"1"), SetCookie::new(b"sid", b"1").with_expires(b"garbage"));
    assert_eq!(
        (sc.expires_date(), sc.is_expired_at(before), sc.is_expired_at(imf), sc.is_expired_at(after), sc_no_exp.expires_date(), sc_no_exp.is_expired_at(imf), sc_bad_exp.expires_date(), sc_bad_exp.is_expired_at(imf)),
        (Some(Ok(imf)), Some(false), Some(true), Some(true), None, None, Some(Err(CookieError::InvalidAttribute)), None)
    );
}

#[test]
fn set_cookie_rfc6265_domain_and_path_matching() {
    // Domain matching (RFC 6265 §5.1.3) including IP literal exact-only rules
    for (req_host, dom, exp) in [
        (b"example.com".as_slice(), b"example.com".as_slice(), true),
        (b"EXAMPLE.COM", b"example.com", true),
        (b"sub.example.com", b"example.com", true),
        (b"a.b.example.com", b".example.com", true),
        (b"example.com", b".example.com", true),
        (b"notexample.com", b"example.com", false),
        (b"example.com", b"sub.example.com", false),
        (b"example.com", b"..example.com", false),
        (b"example.com", b"example.com.", false),
        (b"", b"example.com", false),
        (b"example.com", b"", false),
        (b"example.com", b".", false),
        (b"127.0.0.1", b"127.0.0.1", true),
        (b"127.0.0.1", b"0.1", false),
        (b"127.0.0.1", b".0.1", false),
        (b"[::1]", b"[::1]", true),
        (b"::1", b"1", false),
    ] {
        assert_eq!(domain_matches(req_host, dom), exp, "req={req_host:?} dom={dom:?}");
    }

    // SetCookie::matches_domain & matches_request_host
    let (host_only, domain_sc) = (SetCookie::new(b"a", b"1"), SetCookie::new(b"a", b"1").with_domain(b".example.com"));
    assert!(
        !host_only.matches_domain(b"example.com")
            && host_only.matches_request_host(b"example.com", b"EXAMPLE.COM")
            && !host_only.matches_request_host(b"sub.example.com", b"example.com")
            && domain_sc.matches_domain(b"api.example.com")
            && !domain_sc.matches_domain(b"evil-example.com")
            && domain_sc.matches_request_host(b"api.example.com", b"www.example.com")
            && !domain_sc.matches_request_host(b"api.example.com", b"attacker.org")
    );

    // Path matching (RFC 6265 §5.1.4) & default_path
    for (req_path, cpath, exp) in [
        (b"/".as_slice(), b"/".as_slice(), true),
        (b"/a", b"/", true),
        (b"/a/b", b"/a", true),
        (b"/a", b"/a", true),
        (b"/ab", b"/a", false),
        (b"/a/b", b"/a/", true),
        (b"/a", b"/a/", false),
        (b"/b", b"/a", false),
        (b"/a", b"", false),
    ] {
        assert_eq!(path_matches(req_path, cpath), exp, "req={req_path:?} cpath={cpath:?}");
    }
    for (inp, exp) in [(b"".as_slice(), b"/".as_slice()), (b"no-leading-slash", b"/"), (b"/", b"/"), (b"/file", b"/"), (b"/a/b/c", b"/a/b"), (b"/a/", b"/a")] {
        assert_eq!(default_path(inp), exp);
    }
    let (sc_path, sc_default_path) = (SetCookie::new(b"a", b"1").with_path(b"/api"), SetCookie::new(b"a", b"1"));
    assert!(sc_path.matches_path(b"/api") && sc_path.matches_path(b"/api/v1") && !sc_path.matches_path(b"/apiv1") && sc_default_path.matches_path(b"/anything") && !sc_default_path.matches_path(b"relative"));
}

#[test]
fn structured_query_encoding_no_std() {
    let mut buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut buf);
    let n = encode_query_component(b"hello world&a=b+c/d?e#f%g", &mut sink).unwrap();
    assert_eq!(&sink.as_slice()[..n], b"hello%20world%26a%3Db%2Bc%2Fd%3Fe%23f%25g");

    // Reject CR/LF/NUL/CTL injection atomically
    sink.clear();
    for bad in [b"a\r\nb".as_slice(), b"a\nb", b"a\0b", b"a\tb", b"a\x7fb"] {
        assert_eq!((encode_query_component(bad, &mut sink), sink.as_slice().is_empty()), (Err(UriBuildError::InvalidControlByte), true));
    }

    // encode_query_pairs + round-trip via QueryIter and percent_decode_slice
    encode_query_pairs(&[(b"q", b"rust & http"), (b"page", b"2"), (b"tag", "café".as_bytes())], &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"q=rust%20%26%20http&page=2&tag=caf%C3%A9");

    let mut pairs = QueryIter::new(sink.as_slice());
    let mut dec = [0u8; 32];
    let (k1, v1) = pairs.next().unwrap();
    assert_eq!((k1, percent_decode_slice(v1, &mut dec).unwrap(), pairs.next()), (b"q".as_slice(), b"rust & http".as_slice(), Some((b"page".as_slice(), b"2".as_slice()))));
    let (k3, v3) = pairs.next().unwrap();
    assert_eq!((k3, percent_decode_slice(v3, &mut dec).unwrap(), pairs.next()), (b"tag".as_slice(), "café".as_bytes(), None));

    // QueryEncoder streaming + rollback on CTL injection
    sink.clear();
    let mut enc = QueryEncoder::new(&mut sink);
    enc.pair(b"k1", b"v 1").unwrap().flag(b"debug").unwrap().pair(b"k2", b"a=b").unwrap();
    assert_eq!(enc.pair(b"evil", b"x\r\nHost: bad").err(), Some(UriBuildError::InvalidControlByte));
    let written = enc.bytes_written();
    assert_eq!(&sink.as_slice()[..written], b"k1=v%201&debug&k2=a%3Db");
}

#[test]
fn structured_content_disposition_builder_and_rfc8187_no_std() {
    let mut buf = [0u8; 160];
    let mut sink = SliceSink::new(&mut buf);
    encode_utf8_ext_value(Some(b"en"), "résumé 2026.pdf", &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"UTF-8'en'r%C3%A9sum%C3%A9%202026.pdf");

    // Reject CR/LF/NUL/CTL in value, charset, language
    sink.clear();
    for bad in ["bad\r\nname", "bad\nname", "bad\0name", "bad\tname", "bad\x7fname"] {
        assert_eq!((encode_utf8_ext_value(None, bad, &mut sink), sink.as_slice().is_empty()), (Err(DispositionError::ControlChar), true));
    }
    assert_eq!((encode_ext_value(b"", None, b"a", &mut sink), encode_ext_value(b"UTF-8", Some(b"-en"), b"a", &mut sink)), (Err(DispositionError::InvalidCharset), Err(DispositionError::InvalidExtValue)));

    // Fluent builder + encode_with_filename_utf8 + full round-trip
    let cd = ContentDisposition::attachment().with_name(b"upload").with_filename(b"resume.pdf");
    cd.encode_with_filename_utf8(None, "résumé.pdf", &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"attachment; name=\"upload\"; filename=\"resume.pdf\"; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf");

    let parsed = parse_content_disposition(sink.as_slice()).unwrap();
    assert_eq!((parsed.kind, parsed.name, parsed.filename), (DispositionType::Attachment, Some(b"upload".as_slice()), Some(b"resume.pdf".as_slice())));
    let mut dec_buf = [0u8; 32];
    let mut dec_sink = SliceSink::new(&mut dec_buf);
    parsed.filename_ext.unwrap().decode(&mut dec_sink).unwrap();
    assert_eq!(dec_sink.as_slice(), "résumé.pdf".as_bytes());

    // Duplicate filename_ext is rejected
    let dup_cd = ContentDisposition::inline().with_filename_ext(parsed.filename_ext.unwrap());
    assert_eq!(dup_cd.encode_with_filename_utf8(None, "x.txt", &mut SliceSink::new(&mut [0u8; 64])), Err(DispositionError::DuplicateParameter));
}

#[cfg(feature = "alloc")]
mod alloc_tests {
    extern crate alloc;
    use alloc::{string::ToString, vec, vec::Vec};
    use marbhttp_header_secure::{
        content_disposition::{ContentDisposition, DispositionError},
        cookie::{CookieError, Cookies, HttpDate},
        uri::{QueryBuilder, UriBuildError, UriBuilder},
        Entry, HeaderMap, KnownHeader, RequestHead, ResponseHead, SecureError, StrictTransportSecurity,
    };

    #[test]
    fn multi_header_cookies_combinable_typed_header() {
        let mut map = HeaderMap::new();
        map.append(KnownHeader::Cookie, b"a=1; b=2").unwrap();
        map.append(KnownHeader::Cookie, b"c=3").unwrap();
        map.append(KnownHeader::Cookie, b"d=\"4\"; a=later").unwrap();

        let cookies = map.typed_try_get_combined::<Cookies<'_>>().unwrap().unwrap();
        assert_eq!((cookies.header_count(), cookies.is_empty()), (3, false));
        for &(k, exp) in &[(b"a".as_slice(), Some(b"1".as_slice())), (b"b", Some(b"2")), (b"c", Some(b"3")), (b"d", Some(b"\"4\"")), (b"missing", None)] {
            assert_eq!(cookies.get(k), exp);
        }
        assert_eq!(cookies.iter().collect::<Vec<_>>(), vec![(b"a".as_slice(), b"1".as_slice()), (b"b", b"2"), (b"c", b"3"), (b"d", b"\"4\""), (b"a", b"later")]);

        // Re-encoding joins multiple headers with "; " per RFC 9113 §8.2.3
        let mut encoded = Vec::new();
        cookies.encode(&mut encoded).unwrap();
        assert_eq!(encoded, b"a=1; b=2; c=3; d=\"4\"; a=later");

        // Error in second header surfaces cleanly
        let mut bad_map = HeaderMap::new();
        for v in [b"ok=1".as_slice(), b"bad_pair"] {
            bad_map.append(KnownHeader::Cookie, v).unwrap();
        }
        assert_eq!(bad_map.typed_try_get_combined::<Cookies<'_>>(), Err(CookieError::MissingEquals));

        // Works directly via RequestHead typed getter
        let req = RequestHead::new(b"GET", b"/").unwrap().append_header(KnownHeader::Cookie, b"x=10").unwrap().append_header(KnownHeader::Cookie, b"y=20").unwrap();
        let req_cookies = req.typed_try_get_combined::<Cookies<'_>>().unwrap().unwrap();
        assert_eq!((req_cookies.get(b"x"), req_cookies.get(b"y")), (Some(b"10".as_slice()), Some(b"20".as_slice())));
    }

    #[test]
    fn http_date_display() {
        let d = HttpDate::parse(b"Wed, 21 Oct 2015 07:28:00 GMT").unwrap();
        assert_eq!(d.to_string(), "Wed, 21 Oct 2015 07:28:00 GMT");
    }

    #[test]
    fn header_map_removal_entry_capacity_and_collection_traits() {
        let mut map = HeaderMap::with_capacity(8);
        assert!(map.capacity() >= 8);
        map.reserve(16);
        assert!(map.capacity() >= 16);
        for (k, v) in [(b"Set-Cookie".as_slice(), b"a=1".as_slice()), (b"Set-Cookie", b"b=2"), (b"Set-Cookie", b"c=3"), (b"X-Multi", b"m1"), (b"X-Multi", b"m2")] {
            map.append(k, v).unwrap();
        }
        assert_eq!(
            (map.take_first(KnownHeader::SetCookie), map.get(KnownHeader::SetCookie), map.get_all(KnownHeader::SetCookie).collect::<Vec<_>>(), map.keys().any(|k| k.eq_ignore_ascii_case(b"set-cookie"))),
            (Some(b"a=1".to_vec()), Some(b"b=2".as_slice()), vec![b"b=2".as_slice(), b"c=3"], true)
        );
        assert_eq!((map.remove_all(KnownHeader::SetCookie), map.contains_key(KnownHeader::SetCookie), map.remove_all(KnownHeader::SetCookie).is_empty()), (vec![b"b=2".to_vec(), b"c=3".to_vec()], false, true));
        assert_eq!(
            (map.take_first(b"x-multi"), map.get(b"X-Multi").map(<[u8]>::to_vec), map.take_first(b"X-Multi"), map.contains_key(b"x-multi")),
            (Some(b"m1".to_vec()), Some(b"m2".to_vec()), Some(b"m2".to_vec()), false)
        );

        for v in [b"first".as_slice(), b"second"] {
            map.append(b"X-Drop", v).unwrap();
        }
        assert_eq!((map.remove_value(b"x-drop"), map.contains_key(b"x-drop"), map.remove_value(b"x-drop")), (Some(b"first".to_vec()), false, None));
        map.insert(KnownHeader::Host, b"example.com").unwrap();
        assert!(map.remove(KnownHeader::Host) && !map.remove(KnownHeader::Host));

        // Entry::and_modify + OccupiedEntry::remove_value / remove_all
        map.insert(b"X-Tag", b"v1").unwrap();
        let _ = map.entry(b"x-tag").and_modify(|e| {
            let _ = e.append(b"v2");
        });
        assert_eq!(map.get_all(b"X-Tag").collect::<Vec<_>>(), vec![b"v1".as_slice(), b"v2"]);
        let Entry::Occupied(occ) = map.entry(b"x-tag") else { panic!("expected occupied entry") };
        assert_eq!((occ.remove_all(), map.contains_key(b"x-tag")), (vec![b"v1".to_vec(), b"v2".to_vec()], false));
        map.insert(KnownHeader::Accept, b"text/plain").unwrap();
        let Entry::Occupied(occ) = map.entry(KnownHeader::Accept) else { panic!("expected occupied entry") };
        assert_eq!(occ.remove_value(), b"text/plain".to_vec());

        // shrink_to_fit, IntoIterator, FromIterator, Extend, try_from_iter, try_extend
        for i in 0..32u8 {
            map.append(b"X-Tmp", [b'a' + (i % 26)]).unwrap();
        }
        map.remove(b"x-tmp");
        map.insert(KnownHeader::Host, b"keep.example").unwrap();
        map.shrink_to_fit();
        assert_eq!((map.len(), map.get(KnownHeader::Host)), (1, Some(b"keep.example".as_slice())));
        assert_eq!(map.into_iter().collect::<Vec<_>>(), vec![(b"host".to_vec(), b"keep.example".to_vec())]);

        let collected: HeaderMap = [(b"Host".as_slice(), b"ex.com".as_slice()), (b"Bad\r\nName", b"v"), (b"X-Ok", b"1")].into_iter().collect();
        let mut ext_map = HeaderMap::new();
        ext_map.extend([(KnownHeader::Server, b"mh".as_slice()), (KnownHeader::Date, b"bad\r\nval")]);
        assert_eq!(
            (collected.len(), collected.get(KnownHeader::Host), collected.get(b"x-ok"), ext_map.len(), ext_map.get(KnownHeader::Server)),
            (2, Some(b"ex.com".as_slice()), Some(b"1".as_slice()), 1, Some(b"mh".as_slice()))
        );
        let built = HeaderMap::try_from_iter([(KnownHeader::Host, b"a.test".as_slice()), (KnownHeader::Accept, b"*/*")]).unwrap();
        let mut atomic = built.clone();
        assert!(
            built.len() == 2
                && matches!(HeaderMap::try_from_iter([(b"X-Ok".as_slice(), b"1".as_slice()), (b"X-Bad", b"v\r\n")]), Err(SecureError::MalformedHeaderValue))
                && matches!(atomic.try_extend([(b"X-New".as_slice(), b"ok".as_slice()), (b"X-Bad", b"nope\n")]), Err(SecureError::MalformedHeaderValue))
                && atomic == built
        );
    }

    #[test]
    fn request_and_response_head_eq_and_typed_getters() {
        let req1 = RequestHead::new(b"GET", b"/items").unwrap().header(KnownHeader::Host, b"api.example").unwrap().header(b"X-Id", b"42").unwrap();
        let req2 = RequestHead::new(b"GET", b"/items").unwrap().header(b"X-Id", b"42").unwrap().header(KnownHeader::Host, b"api.example").unwrap();
        assert!(req1 == req2 && req1 != RequestHead::new(b"POST", b"/items").unwrap().header(KnownHeader::Host, b"api.example").unwrap());
        assert_eq!(
            (req1.get_header(KnownHeader::Host), req1.get_header_str(b"x-id"), req1.get_all_headers(KnownHeader::Host).collect::<Vec<_>>()),
            (Some(b"api.example".as_slice()), Some(Ok("42")), vec![b"api.example".as_slice()])
        );

        let hsts = StrictTransportSecurity { max_age: 31_536_000, include_sub_domains: true, preload: false };
        let resp1 = ResponseHead::new(200).unwrap().typed_header(&hsts).unwrap();
        let resp2 = ResponseHead::new(200).unwrap().header(KnownHeader::StrictTransportSecurity, b"max-age=31536000; includeSubDomains").unwrap();
        assert!(resp1 == resp2 && resp1 != ResponseHead::new(404).unwrap());
        assert_eq!(
            (resp1.typed_try_get::<StrictTransportSecurity>(), resp1.typed_get::<StrictTransportSecurity>(), resp1.typed_get_all::<StrictTransportSecurity>().collect::<Vec<_>>()),
            (Ok(Some(hsts)), Some(Ok(hsts)), vec![Ok(hsts)])
        );
    }

    #[test]
    fn query_builder_and_content_disposition_to_string() {
        let mut qb = QueryBuilder::with_capacity(32);
        qb.pair("q", "a & b").unwrap().flag("pretty").unwrap().pair("city", "München").unwrap();
        assert_eq!((qb.to_string(), qb.pair("evil", "1\r\nX: 2")), ("q=a%20%26%20b&pretty&city=M%C3%BCnchen".to_string(), Err(UriBuildError::InvalidControlByte)));
        assert_eq!(
            (qb.as_str(), UriBuilder::new().path(b"/search").query(qb.as_bytes()).build_vec().unwrap(), QueryBuilder::new().append_pair("k", "v").unwrap().append_flag("f").unwrap().into_string()),
            ("q=a%20%26%20b&pretty&city=M%C3%BCnchen", b"/search?q=a%20%26%20b&pretty&city=M%C3%BCnchen".to_vec(), "k=v&f".to_string())
        );

        let cd = ContentDisposition::form_data().with_name(b"avatar").with_filename(b"pic.png");
        assert_eq!(
            (cd.encode_to_string(), cd.encode_with_filename_utf8_to_string(Some(b"fr"), "été.png"), cd.encode_with_filename_utf8_to_string(None, "bad\r\n.png")),
            (
                Ok("form-data; name=\"avatar\"; filename=\"pic.png\"".to_string()),
                Ok("form-data; name=\"avatar\"; filename=\"pic.png\"; filename*=UTF-8'fr'%C3%A9t%C3%A9.png".to_string()),
                Err(DispositionError::ControlChar)
            )
        );
    }
}

#[cfg(feature = "std")]
#[test]
fn http_date_system_time_round_trip() {
    let dt = HttpDate::parse(b"Wed, 21 Oct 2015 07:28:00 GMT").unwrap();
    let st = dt.to_system_time().unwrap();
    assert_eq!(HttpDate::from_system_time(st), Some(dt));
}

#[test]
fn macro_typed_headers_round_trip_ows_and_errors_no_std() {
    use marbhttp_header_secure::{
        auth::Credentials, decode_combined, AcceptRanges, AccessControlAllowCredentials, AccessControlExposeHeaders, AccessControlMaxAge, Connection, ContentLength, Expires, Header, HeaderIndex, Host, IfModifiedSince,
        IfUnmodifiedSince, KnownHeader, LastModified, Location, MaxForwards, ProxyAuthorization, Referer, Server, Span, TransferEncoding, TypedHeader, TypedHeaderName, UserAgent,
    };

    assert_eq!(KnownHeader::COUNT, 70);
    assert_eq!(core::mem::size_of::<HeaderIndex>(), 80);

    let mut buf = [0u8; 128];
    macro_rules! check_rt {
        ($ty:ty, $kh:ident, $input:expr, $expected:expr) => {{
            assert_eq!(<$ty as TypedHeader<'_>>::NAME, TypedHeaderName::Known(KnownHeader::$kh));
            let val = <$ty as TypedHeader<'_>>::decode($input).unwrap();
            let mut sink = SliceSink::new(&mut buf);
            <$ty as TypedHeader<'_>>::encode(&val, &mut sink).unwrap();
            assert_eq!(sink.as_slice(), $expected);
            val
        }};
    }

    let host = check_rt!(Host, Host, b" example.com:8080 ", b"example.com:8080");
    assert_eq!(host.authority().unwrap().port, Some(8080));
    assert!(Host::decode(b"bad host").is_err());

    let cl = check_rt!(ContentLength, ContentLength, b" 4096 ", b"4096");
    assert_eq!(cl.0, 4096);
    assert!(ContentLength::decode(b"12a").is_err());

    let dt = b"Wed, 21 Oct 2015 07:28:00 GMT";
    let lm = check_rt!(LastModified, LastModified, dt, dt);
    let exp = check_rt!(Expires, Expires, dt, dt);
    let ims = check_rt!(IfModifiedSince, IfModifiedSince, dt, dt);
    let ius = check_rt!(IfUnmodifiedSince, IfUnmodifiedSince, dt, dt);
    assert_eq!((lm.0, exp.0, ims.0), (ius.0, ius.0, ius.0));
    assert!(LastModified::decode(b"not-a-date").is_err());

    let pa = check_rt!(ProxyAuthorization, ProxyAuthorization, b"Bearer tok123", b"Bearer tok123");
    assert!(matches!(pa.0, Credentials::Bearer(b"tok123")));
    assert!(ProxyAuthorization::decode(b"").is_err());

    let acac = check_rt!(AccessControlAllowCredentials, AccessControlAllowCredentials, b" true ", b"true");
    assert!(acac.0);
    assert!(AccessControlAllowCredentials::decode(b"false").is_err());

    let acma = check_rt!(AccessControlMaxAge, AccessControlMaxAge, b" 86400 ", b"86400");
    assert_eq!(acma.0, 86_400);
    assert!(AccessControlMaxAge::decode(b"-5").is_err());

    let _aceh = check_rt!(AccessControlExposeHeaders, AccessControlExposeHeaders, b"X-Req-Id, X-Rate", b"X-Req-Id, X-Rate");
    assert!(AccessControlExposeHeaders::decode(b"").is_err());

    let ar = check_rt!(AcceptRanges, AcceptRanges, b" bytes ", b"bytes");
    assert_eq!(ar.as_bytes(), b"bytes");
    assert!(AcceptRanges::decode(b"bad range").is_err());

    let loc = check_rt!(Location, Location, b" /next/page?a=1 ", b"/next/page?a=1");
    assert_eq!(loc.as_bytes(), b"/next/page?a=1");
    assert!(Location::decode(b"/bad\r\npath").is_err());
    assert!(Location::decode(b"/bad path").is_err());

    let referer = check_rt!(Referer, Referer, b" https://example.com/ref ", b"https://example.com/ref");
    assert_eq!(referer.as_bytes(), b"https://example.com/ref");
    assert!(Referer::decode(b"").is_err());

    let ua = check_rt!(UserAgent, UserAgent, b" mh/1.0 (no_std) ", b"mh/1.0 (no_std)");
    assert_eq!(ua.as_bytes(), b"mh/1.0 (no_std)");
    assert!(UserAgent::decode(b"bad\x00ua").is_err());

    let srv = check_rt!(Server, Server, b" marbhttp/1.0 ", b"marbhttp/1.0");
    assert_eq!(srv.as_bytes(), b"marbhttp/1.0");
    assert!(Server::decode(b"bad\nsrv").is_err());

    let mf = check_rt!(MaxForwards, MaxForwards, b" 5 ", b"5");
    assert_eq!(mf.0, 5);
    assert!(MaxForwards::decode(b"xyz").is_err());

    let conn = check_rt!(Connection, Connection, b" keep-alive, upgrade ", b"keep-alive, upgrade");
    assert!(conn.has_keep_alive() && conn.has_upgrade() && !conn.has_close());
    let conn_comb = decode_combined::<Connection>([b"keep-alive".as_slice(), b"close"].into_iter()).unwrap().unwrap();
    assert!(conn_comb.has_keep_alive() && conn_comb.has_close());
    assert!(Connection::decode(b"bad token!@").is_err());

    let te = check_rt!(TransferEncoding, TransferEncoding, b" gzip, chunked ", b"gzip, chunked");
    assert!(te.is_chunked());
    let te_comb = decode_combined::<TransferEncoding>([b"gzip".as_slice(), b"chunked"].into_iter()).unwrap().unwrap();
    assert!(te_comb.is_chunked());
    // Rejects another coding after chunked
    assert!(decode_combined::<TransferEncoding>([b"chunked".as_slice(), b"gzip"].into_iter()).unwrap().is_err());

    // O(1) HeaderIndex lookup
    let raw = b"Host: api.example\r\nContent-Length: 99\r\nMax-Forwards: 3\r\n";
    let hdrs = [
        Header { name: Span { off: 0, len: 4 }, value: Span { off: 6, len: 11 } },
        Header { name: Span { off: 19, len: 14 }, value: Span { off: 35, len: 2 } },
        Header { name: Span { off: 39, len: 12 }, value: Span { off: 53, len: 1 } },
    ];
    let idx = HeaderIndex::from_headers(raw, &hdrs);
    assert_eq!(idx.typed_try_get::<Host>(raw, &hdrs).unwrap().unwrap().as_bytes(), b"api.example");
    assert_eq!(idx.typed_try_get::<ContentLength>(raw, &hdrs), Ok(Some(ContentLength(99))));
    assert_eq!(idx.typed_try_get::<MaxForwards>(raw, &hdrs), Ok(Some(MaxForwards(3))));
}

#[cfg(feature = "alloc")]
#[test]
fn macro_typed_headers_header_map_integration() {
    use marbhttp_header_secure::{Connection, ContentLength, HeaderMap, Host, Location, Server, TransferEncoding};

    let mut map = HeaderMap::new();
    map.typed_insert(&Host::parse(b"example.com").unwrap()).unwrap();
    map.typed_insert(&ContentLength(128)).unwrap();
    map.typed_insert(&Location::parse(b"/v2").unwrap()).unwrap();
    map.typed_insert(&Server::parse(b"mh").unwrap()).unwrap();
    map.typed_append(&Connection::parse(b"keep-alive").unwrap()).unwrap();
    map.typed_append(&Connection::parse(b"upgrade").unwrap()).unwrap();
    map.typed_append(&TransferEncoding::parse(b"gzip").unwrap()).unwrap();
    map.typed_append(&TransferEncoding::parse(b"chunked").unwrap()).unwrap();

    assert_eq!(map.typed_try_get::<Host>().unwrap().unwrap().as_bytes(), b"example.com");
    assert_eq!(map.typed_try_get::<ContentLength>(), Ok(Some(ContentLength(128))));
    assert_eq!(map.typed_try_get::<Location>().unwrap().unwrap().as_bytes(), b"/v2");
    assert_eq!(map.typed_try_get::<Server>().unwrap().unwrap().as_bytes(), b"mh");
    let conn = map.typed_get_combined::<Connection>().unwrap().unwrap();
    assert!(conn.has_keep_alive() && conn.has_upgrade());
    let te = map.typed_get_combined::<TransferEncoding>().unwrap().unwrap();
    assert!(te.is_chunked());
}
