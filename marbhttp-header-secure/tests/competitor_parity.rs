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
    assert_eq!(it.next(), Some(Ok((b"sid".as_slice(), b"abc".as_slice()))));
    assert_eq!(it.next(), Some(Ok((b"theme".as_slice(), b"dark".as_slice()))));
    assert_eq!(it.next(), Some(Ok((b"lang".as_slice(), b"en".as_slice()))));
    assert_eq!(it.next(), Some(Ok((b"prefs".as_slice(), b"\"v1\"".as_slice()))));
    assert_eq!(it.next(), Some(Ok((b"sid".as_slice(), b"override".as_slice()))));
    assert_eq!(it.next(), None);
    assert_eq!(it.next(), None);

    assert_eq!(find_cookie_multi(hdrs, b"lang"), Ok(Some(b"en".as_slice())));
    assert_eq!(find_cookie_multi(hdrs, b"sid"), Ok(Some(b"abc".as_slice())));
    assert_eq!(find_cookie_multi(hdrs, b"SID"), Ok(None));
    assert_eq!(find_cookie_multi(hdrs, b"missing"), Ok(None));

    // Rejects empty or malformed header in the middle of a multi-header stream.
    let bad_empty = [b"a=1".as_slice(), b"   ", b"b=2"];
    assert_eq!(find_cookie_multi(bad_empty, b"a"), Err(CookieError::EmptyName));
    let bad_pair = [b"a=1".as_slice(), b"no_equals"];
    assert_eq!(find_cookie_multi(bad_pair, b"a"), Err(CookieError::MissingEquals));
}

#[test]
fn http_date_parsing_and_formatting() {
    // IMF-fixdate (RFC 9110 §5.6.7)
    let imf = HttpDate::parse(b"Wed, 21 Oct 2015 07:28:00 GMT").unwrap();
    assert_eq!(imf, HttpDate { year: 2015, month: 10, day: 21, hour: 7, minute: 28, second: 0 });
    assert_eq!(imf.to_unix_secs(), 1_445_412_480);
    assert_eq!(HttpDate::from_unix_secs(1_445_412_480), Some(imf));

    let mut buf = [0u8; 32];
    let mut sink = SliceSink::new(&mut buf);
    let n = imf.encode(&mut sink).unwrap();
    assert_eq!(n, 29);
    assert_eq!(sink.as_slice(), b"Wed, 21 Oct 2015 07:28:00 GMT");

    // RFC 6265 hyphenated 4-digit year Expires format
    let hyphen4 = HttpDate::parse(b"Thu, 01-Jan-1970 00:00:00 GMT").unwrap();
    assert_eq!(hyphen4.to_unix_secs(), 0);
    assert_eq!(HttpDate::from_unix_secs(0), Some(hyphen4));

    // RFC 850 (2-digit year)
    let rfc850 = HttpDate::parse(b"Sunday, 06-Nov-94 08:49:37 GMT").unwrap();
    assert_eq!(rfc850, HttpDate { year: 1994, month: 11, day: 6, hour: 8, minute: 49, second: 37 });
    let rfc850_2000s = HttpDate::parse(b"Friday, 15-May-26 12:00:00 GMT").unwrap();
    assert_eq!(rfc850_2000s.year, 2026);

    // asctime
    let asc_single = HttpDate::parse(b"Sun Nov  6 08:49:37 1994").unwrap();
    assert_eq!(asc_single, rfc850);
    let asc_double = HttpDate::parse(b"Wed Oct 21 07:28:00 2015").unwrap();
    assert_eq!(asc_double, imf);

    // Leap year valid vs invalid
    assert!(HttpDate::parse(b"Sat, 29 Feb 2020 00:00:00 GMT").is_ok());
    assert!(HttpDate::parse(b"Thu, 29 Feb 2021 00:00:00 GMT").is_err());
    assert!(HttpDate::parse(b"Fri, 29 Feb 2000 00:00:00 GMT").is_ok());
    assert!(HttpDate::parse(b"Thu, 29 Feb 1900 00:00:00 GMT").is_err());

    // Invalid dates
    assert!(HttpDate::parse(b"not a date").is_err());
    assert!(HttpDate::parse(b"Wed, 32 Oct 2015 07:28:00 GMT").is_err());
    assert!(HttpDate::parse(b"Wed, 21 Oct 2015 24:00:00 GMT").is_err());
    assert!(HttpDate::parse(b"Wed, 21 Oct 2015 07:60:00 GMT").is_err());
    assert!(HttpDate::parse(b"Wed, 21 Foo 2015 07:28:00 GMT").is_err());
    assert!(HttpDate::parse(b"Xxx, 21 Oct 2015 07:28:00 GMT").is_err());
    assert!(HttpDate::parse(b"Wed, 21 Oct 2015 07:28:00 UTC").is_err());

    // SetCookie::expires_date and is_expired_at
    let sc = parse_set_cookie(b"sid=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Path=/api").unwrap();
    assert_eq!(sc.expires_date(), Some(Ok(imf)));
    let before = HttpDate::from_unix_secs(1_445_412_479).unwrap();
    let after = HttpDate::from_unix_secs(1_445_412_481).unwrap();
    assert_eq!(sc.is_expired_at(before), Some(false));
    assert_eq!(sc.is_expired_at(imf), Some(true));
    assert_eq!(sc.is_expired_at(after), Some(true));

    let sc_no_exp = SetCookie::new(b"sid", b"1");
    assert_eq!(sc_no_exp.expires_date(), None);
    assert_eq!(sc_no_exp.is_expired_at(imf), None);

    let sc_bad_exp = SetCookie::new(b"sid", b"1").with_expires(b"garbage");
    assert_eq!(sc_bad_exp.expires_date(), Some(Err(CookieError::InvalidAttribute)));
    assert_eq!(sc_bad_exp.is_expired_at(imf), None);
}

#[test]
fn set_cookie_rfc6265_domain_and_path_matching() {
    // Domain matching (RFC 6265 §5.1.3)
    assert!(domain_matches(b"example.com", b"example.com"));
    assert!(domain_matches(b"EXAMPLE.COM", b"example.com"));
    assert!(domain_matches(b"sub.example.com", b"example.com"));
    assert!(domain_matches(b"a.b.example.com", b".example.com"));
    assert!(domain_matches(b"example.com", b".example.com"));
    assert!(!domain_matches(b"notexample.com", b"example.com"));
    assert!(!domain_matches(b"example.com", b"sub.example.com"));
    assert!(!domain_matches(b"example.com", b"..example.com"));
    assert!(!domain_matches(b"example.com", b"example.com."));
    assert!(!domain_matches(b"", b"example.com"));
    assert!(!domain_matches(b"example.com", b""));
    assert!(!domain_matches(b"example.com", b"."));

    // IP literals: exact match allowed, suffix match forbidden
    assert!(domain_matches(b"127.0.0.1", b"127.0.0.1"));
    assert!(!domain_matches(b"127.0.0.1", b"0.1"));
    assert!(!domain_matches(b"127.0.0.1", b".0.1"));
    assert!(domain_matches(b"[::1]", b"[::1]"));
    assert!(!domain_matches(b"::1", b"1"));

    // SetCookie::matches_domain & matches_request_host
    let host_only = SetCookie::new(b"a", b"1");
    assert!(!host_only.matches_domain(b"example.com"));
    assert!(host_only.matches_request_host(b"example.com", b"EXAMPLE.COM"));
    assert!(!host_only.matches_request_host(b"sub.example.com", b"example.com"));

    let domain_sc = SetCookie::new(b"a", b"1").with_domain(b".example.com");
    assert!(domain_sc.matches_domain(b"api.example.com"));
    assert!(!domain_sc.matches_domain(b"evil-example.com"));
    assert!(domain_sc.matches_request_host(b"api.example.com", b"www.example.com"));
    assert!(!domain_sc.matches_request_host(b"api.example.com", b"attacker.org"));

    // Path matching (RFC 6265 §5.1.4)
    assert!(path_matches(b"/", b"/"));
    assert!(path_matches(b"/a", b"/"));
    assert!(path_matches(b"/a/b", b"/a"));
    assert!(path_matches(b"/a", b"/a"));
    assert!(!path_matches(b"/ab", b"/a"));
    assert!(path_matches(b"/a/b", b"/a/"));
    assert!(!path_matches(b"/a", b"/a/"));
    assert!(!path_matches(b"/b", b"/a"));
    assert!(!path_matches(b"/a", b""));

    assert_eq!(default_path(b""), b"/");
    assert_eq!(default_path(b"no-leading-slash"), b"/");
    assert_eq!(default_path(b"/"), b"/");
    assert_eq!(default_path(b"/file"), b"/");
    assert_eq!(default_path(b"/a/b/c"), b"/a/b");
    assert_eq!(default_path(b"/a/"), b"/a");

    let sc_path = SetCookie::new(b"a", b"1").with_path(b"/api");
    assert!(sc_path.matches_path(b"/api"));
    assert!(sc_path.matches_path(b"/api/v1"));
    assert!(!sc_path.matches_path(b"/apiv1"));

    let sc_default_path = SetCookie::new(b"a", b"1");
    assert!(sc_default_path.matches_path(b"/anything"));
    assert!(!sc_default_path.matches_path(b"relative"));
}

#[test]
fn structured_query_encoding_no_std() {
    let mut buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut buf);
    let n = encode_query_component(b"hello world&a=b+c/d?e#f%g", &mut sink).unwrap();
    assert_eq!(&sink.as_slice()[..n], b"hello%20world%26a%3Db%2Bc%2Fd%3Fe%23f%25g");

    // Reject CR/LF/NUL/CTL injection atomically
    let mut err_buf = [0u8; 32];
    let mut err_sink = SliceSink::new(&mut err_buf);
    for bad in [b"a\r\nb".as_slice(), b"a\nb", b"a\0b", b"a\tb", b"a\x7fb"] {
        assert_eq!(encode_query_component(bad, &mut err_sink), Err(UriBuildError::InvalidControlByte));
        assert!(err_sink.as_slice().is_empty());
    }

    // encode_query_pairs + round-trip via QueryIter and percent_decode_slice
    let mut qbuf = [0u8; 128];
    let mut qsink = SliceSink::new(&mut qbuf);
    encode_query_pairs(&[(b"q", b"rust & http"), (b"page", b"2"), (b"tag", "café".as_bytes())], &mut qsink).unwrap();
    assert_eq!(qsink.as_slice(), b"q=rust%20%26%20http&page=2&tag=caf%C3%A9");

    let mut pairs = QueryIter::new(qsink.as_slice());
    let (k1, v1) = pairs.next().unwrap();
    let mut dec = [0u8; 32];
    assert_eq!(k1, b"q");
    assert_eq!(percent_decode_slice(v1, &mut dec).unwrap(), b"rust & http");
    assert_eq!(pairs.next(), Some((b"page".as_slice(), b"2".as_slice())));
    let (k3, v3) = pairs.next().unwrap();
    assert_eq!(k3, b"tag");
    assert_eq!(percent_decode_slice(v3, &mut dec).unwrap(), "café".as_bytes());
    assert_eq!(pairs.next(), None);

    // QueryEncoder streaming + rollback on CTL injection
    let mut ebuf = [0u8; 64];
    let mut esink = SliceSink::new(&mut ebuf);
    let mut enc = QueryEncoder::new(&mut esink);
    enc.pair(b"k1", b"v 1").unwrap().flag(b"debug").unwrap().pair(b"k2", b"a=b").unwrap();
    assert_eq!(enc.pair(b"evil", b"x\r\nHost: bad").err(), Some(UriBuildError::InvalidControlByte));
    let written = enc.bytes_written();
    assert_eq!(&esink.as_slice()[..written], b"k1=v%201&debug&k2=a%3Db");
}

#[test]
fn structured_content_disposition_builder_and_rfc8187_no_std() {
    let mut buf = [0u8; 160];
    let mut sink = SliceSink::new(&mut buf);
    encode_utf8_ext_value(Some(b"en"), "résumé 2026.pdf", &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"UTF-8'en'r%C3%A9sum%C3%A9%202026.pdf");

    // Reject CR/LF/NUL/CTL in value, charset, language
    let mut ebuf = [0u8; 64];
    let mut esink = SliceSink::new(&mut ebuf);
    for bad in ["bad\r\nname", "bad\nname", "bad\0name", "bad\tname", "bad\x7fname"] {
        assert_eq!(encode_utf8_ext_value(None, bad, &mut esink), Err(DispositionError::ControlChar));
        assert!(esink.as_slice().is_empty());
    }
    assert_eq!(encode_ext_value(b"", None, b"a", &mut esink), Err(DispositionError::InvalidCharset));
    assert_eq!(encode_ext_value(b"UTF-8", Some(b"-en"), b"a", &mut esink), Err(DispositionError::InvalidExtValue));

    // Fluent builder + encode_with_filename_utf8 + full round-trip
    let cd = ContentDisposition::attachment().with_name(b"upload").with_filename(b"resume.pdf");
    let mut out = [0u8; 160];
    let mut out_sink = SliceSink::new(&mut out);
    cd.encode_with_filename_utf8(None, "résumé.pdf", &mut out_sink).unwrap();
    assert_eq!(out_sink.as_slice(), b"attachment; name=\"upload\"; filename=\"resume.pdf\"; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf");

    let parsed = parse_content_disposition(out_sink.as_slice()).unwrap();
    assert_eq!(parsed.kind, DispositionType::Attachment);
    assert_eq!(parsed.name, Some(b"upload".as_slice()));
    assert_eq!(parsed.filename, Some(b"resume.pdf".as_slice()));
    let mut dec_buf = [0u8; 32];
    let mut dec_sink = SliceSink::new(&mut dec_buf);
    parsed.filename_ext.unwrap().decode(&mut dec_sink).unwrap();
    assert_eq!(dec_sink.as_slice(), "résumé.pdf".as_bytes());

    // Duplicate filename_ext is rejected
    let dup_cd = ContentDisposition::inline().with_filename_ext(parsed.filename_ext.unwrap());
    let mut dup_buf = [0u8; 64];
    let mut dup_sink = SliceSink::new(&mut dup_buf);
    assert_eq!(dup_cd.encode_with_filename_utf8(None, "x.txt", &mut dup_sink), Err(DispositionError::DuplicateParameter));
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
        assert_eq!(cookies.header_count(), 3);
        assert!(!cookies.is_empty());
        assert_eq!(cookies.get(b"a"), Some(b"1".as_slice()));
        assert_eq!(cookies.get(b"b"), Some(b"2".as_slice()));
        assert_eq!(cookies.get(b"c"), Some(b"3".as_slice()));
        assert_eq!(cookies.get(b"d"), Some(b"\"4\"".as_slice()));
        assert_eq!(cookies.get(b"missing"), None);

        let all: Vec<(&[u8], &[u8])> = cookies.iter().collect();
        assert_eq!(all, vec![(b"a".as_slice(), b"1".as_slice()), (b"b", b"2"), (b"c", b"3"), (b"d", b"\"4\""), (b"a", b"later")]);

        // Re-encoding joins multiple headers with "; " per RFC 9113 §8.2.3
        let mut encoded = Vec::new();
        cookies.encode(&mut encoded).unwrap();
        assert_eq!(encoded, b"a=1; b=2; c=3; d=\"4\"; a=later");

        // Error in second header surfaces cleanly
        let mut bad_map = HeaderMap::new();
        bad_map.append(KnownHeader::Cookie, b"ok=1").unwrap();
        bad_map.append(KnownHeader::Cookie, b"bad_pair").unwrap();
        assert_eq!(bad_map.typed_try_get_combined::<Cookies<'_>>(), Err(CookieError::MissingEquals));

        // Works directly via RequestHead typed getter
        let req = RequestHead::new(b"GET", b"/").unwrap().append_header(KnownHeader::Cookie, b"x=10").unwrap().append_header(KnownHeader::Cookie, b"y=20").unwrap();
        let req_cookies = req.typed_try_get_combined::<Cookies<'_>>().unwrap().unwrap();
        assert_eq!(req_cookies.get(b"x"), Some(b"10".as_slice()));
        assert_eq!(req_cookies.get(b"y"), Some(b"20".as_slice()));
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

        map.append(KnownHeader::SetCookie, b"a=1").unwrap();
        map.append(KnownHeader::SetCookie, b"b=2").unwrap();
        map.append(KnownHeader::SetCookie, b"c=3").unwrap();
        map.append(b"X-Multi", b"m1").unwrap();
        map.append(b"X-Multi", b"m2").unwrap();

        // take_first removes only the first value and keeps remaining values & key visibility
        assert_eq!(map.take_first(KnownHeader::SetCookie), Some(b"a=1".to_vec()));
        assert_eq!(map.get(KnownHeader::SetCookie), Some(b"b=2".as_slice()));
        assert_eq!(map.get_all(KnownHeader::SetCookie).collect::<Vec<_>>(), vec![b"b=2".as_slice(), b"c=3"]);
        assert!(map.keys().any(|k| k.eq_ignore_ascii_case(b"set-cookie")));

        // remove_all removes all remaining values in insertion order
        assert_eq!(map.remove_all(KnownHeader::SetCookie), vec![b"b=2".to_vec(), b"c=3".to_vec()]);
        assert!(!map.contains_key(KnownHeader::SetCookie));
        assert!(map.remove_all(KnownHeader::SetCookie).is_empty());

        // take_first on custom multi-value header
        assert_eq!(map.take_first(b"x-multi"), Some(b"m1".to_vec()));
        assert_eq!(map.get(b"X-Multi"), Some(b"m2".as_slice()));
        assert_eq!(map.take_first(b"X-Multi"), Some(b"m2".to_vec()));
        assert!(!map.contains_key(b"x-multi"));

        // remove_value returns first value and removes all entries for key
        map.append(b"X-Drop", b"first").unwrap();
        map.append(b"X-Drop", b"second").unwrap();
        assert_eq!(map.remove_value(b"x-drop"), Some(b"first".to_vec()));
        assert!(!map.contains_key(b"x-drop"));
        assert_eq!(map.remove_value(b"x-drop"), None);

        // Existing remove -> bool stays 100% compatible
        map.insert(KnownHeader::Host, b"example.com").unwrap();
        assert!(map.remove(KnownHeader::Host));
        assert!(!map.remove(KnownHeader::Host));

        // Entry::and_modify + OccupiedEntry::remove_value / remove_all
        map.insert(b"X-Tag", b"v1").unwrap();
        let _ = map.entry(b"x-tag").and_modify(|e| {
            let _ = e.append(b"v2");
        });
        assert_eq!(map.get_all(b"X-Tag").collect::<Vec<_>>(), vec![b"v1".as_slice(), b"v2"]);
        if let Entry::Occupied(occ) = map.entry(b"x-tag") {
            assert_eq!(occ.remove_all(), vec![b"v1".to_vec(), b"v2".to_vec()]);
        } else {
            panic!("expected occupied entry");
        }
        assert!(!map.contains_key(b"x-tag"));

        map.insert(KnownHeader::Accept, b"text/plain").unwrap();
        if let Entry::Occupied(occ) = map.entry(KnownHeader::Accept) {
            assert_eq!(occ.remove_value(), b"text/plain".to_vec());
        } else {
            panic!("expected occupied entry");
        }

        // shrink_to_fit compacts and releases spare capacity
        for i in 0..32u8 {
            map.append(b"X-Tmp", [b'a' + (i % 26)]).unwrap();
        }
        map.remove(b"x-tmp");
        map.insert(KnownHeader::Host, b"keep.example").unwrap();
        map.shrink_to_fit();
        assert_eq!(map.len(), 1);
        assert_eq!(map.get(KnownHeader::Host), Some(b"keep.example".as_slice()));

        // IntoIterator for HeaderMap (owned)
        let owned_pairs: Vec<(Vec<u8>, Vec<u8>)> = map.into_iter().collect();
        assert_eq!(owned_pairs, vec![(b"host".to_vec(), b"keep.example".to_vec())]);

        // FromIterator & Extend (skips invalid without panicking)
        let collected: HeaderMap = [(b"Host".as_slice(), b"ex.com".as_slice()), (b"Bad\r\nName", b"v"), (b"X-Ok", b"1")].into_iter().collect();
        assert_eq!(collected.len(), 2);
        assert_eq!(collected.get(KnownHeader::Host), Some(b"ex.com".as_slice()));
        assert_eq!(collected.get(b"x-ok"), Some(b"1".as_slice()));

        let mut ext_map = HeaderMap::new();
        ext_map.extend([(KnownHeader::Server, b"mh".as_slice()), (KnownHeader::Date, b"bad\r\nval")]);
        assert_eq!(ext_map.len(), 1);
        assert_eq!(ext_map.get(KnownHeader::Server), Some(b"mh".as_slice()));

        // try_from_iter & atomic try_extend
        let built = HeaderMap::try_from_iter([(KnownHeader::Host, b"a.test".as_slice()), (KnownHeader::Accept, b"*/*")]).unwrap();
        assert_eq!(built.len(), 2);
        assert!(matches!(HeaderMap::try_from_iter([(b"X-Ok".as_slice(), b"1".as_slice()), (b"X-Bad", b"v\r\n")]), Err(SecureError::MalformedHeaderValue)));

        let mut atomic = built.clone();
        assert!(atomic.try_extend([(b"X-New".as_slice(), b"ok".as_slice()), (b"X-Bad", b"nope\n")]).is_err());
        assert_eq!(atomic, built);
    }

    #[test]
    fn request_and_response_head_eq_and_typed_getters() {
        let req1 = RequestHead::new(b"GET", b"/items").unwrap().header(KnownHeader::Host, b"api.example").unwrap().header(b"X-Id", b"42").unwrap();
        let req2 = RequestHead::new(b"GET", b"/items").unwrap().header(b"X-Id", b"42").unwrap().header(KnownHeader::Host, b"api.example").unwrap();
        assert_eq!(req1, req2);
        assert_eq!(req1.get_header(KnownHeader::Host), Some(b"api.example".as_slice()));
        assert_eq!(req1.get_header_str(b"x-id"), Some(Ok("42")));
        assert_eq!(req1.get_all_headers(KnownHeader::Host).collect::<Vec<_>>(), vec![b"api.example".as_slice()]);

        let req_diff = RequestHead::new(b"POST", b"/items").unwrap().header(KnownHeader::Host, b"api.example").unwrap();
        assert_ne!(req1, req_diff);

        let hsts = StrictTransportSecurity { max_age: 31_536_000, include_sub_domains: true, preload: false };
        let resp1 = ResponseHead::new(200).unwrap().typed_header(&hsts).unwrap();
        let resp2 = ResponseHead::new(200).unwrap().header(KnownHeader::StrictTransportSecurity, b"max-age=31536000; includeSubDomains").unwrap();
        assert_eq!(resp1, resp2);
        assert_eq!(resp1.typed_try_get::<StrictTransportSecurity>(), Ok(Some(hsts)));
        assert_eq!(resp1.typed_get::<StrictTransportSecurity>(), Some(Ok(hsts)));
        assert_eq!(resp1.typed_get_all::<StrictTransportSecurity>().collect::<Vec<_>>(), vec![Ok(hsts)]);

        let resp_diff = ResponseHead::new(404).unwrap();
        assert_ne!(resp1, resp_diff);
    }

    #[test]
    fn query_builder_and_content_disposition_to_string() {
        let mut qb = QueryBuilder::with_capacity(32);
        qb.pair("q", "a & b").unwrap().flag("pretty").unwrap().pair("city", "München").unwrap();
        assert_eq!(qb.as_str(), "q=a%20%26%20b&pretty&city=M%C3%BCnchen");
        assert_eq!(qb.to_string(), "q=a%20%26%20b&pretty&city=M%C3%BCnchen");

        // Rejects CTL atomically without mutating existing buffer
        assert_eq!(qb.pair("evil", "1\r\nX: 2"), Err(UriBuildError::InvalidControlByte));
        assert_eq!(qb.as_str(), "q=a%20%26%20b&pretty&city=M%C3%BCnchen");

        // Integrates cleanly with UriBuilder
        let uri = UriBuilder::new().path(b"/search").query(qb.as_bytes()).build_vec().unwrap();
        assert_eq!(uri, b"/search?q=a%20%26%20b&pretty&city=M%C3%BCnchen");

        let qb2 = QueryBuilder::new().append_pair("k", "v").unwrap().append_flag("f").unwrap();
        assert_eq!(qb2.into_string(), "k=v&f");

        // ContentDisposition::encode_to_string and encode_with_filename_utf8_to_string
        let cd = ContentDisposition::form_data().with_name(b"avatar").with_filename(b"pic.png");
        assert_eq!(cd.encode_to_string().unwrap(), "form-data; name=\"avatar\"; filename=\"pic.png\"");
        assert_eq!(cd.encode_with_filename_utf8_to_string(Some(b"fr"), "été.png").unwrap(), "form-data; name=\"avatar\"; filename=\"pic.png\"; filename*=UTF-8'fr'%C3%A9t%C3%A9.png");
        assert_eq!(cd.encode_with_filename_utf8_to_string(None, "bad\r\n.png"), Err(DispositionError::ControlChar));
    }
}

#[cfg(feature = "std")]
#[test]
fn http_date_system_time_round_trip() {
    let dt = HttpDate::parse(b"Wed, 21 Oct 2015 07:28:00 GMT").unwrap();
    let st = dt.to_system_time().unwrap();
    assert_eq!(HttpDate::from_system_time(st), Some(dt));
}
