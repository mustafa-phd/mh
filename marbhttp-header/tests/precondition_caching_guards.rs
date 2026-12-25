macro_rules! def_items { ($($it:item)*) => { $($it)* }; }
def_items! {
    use marbhttp_header::{
        cond::{evaluate_preconditions, format_age_into, if_match, if_modified_since, if_none_match, if_range, if_unmodified_since, parse_age, parse_cache_control, parse_etag, parse_http_date, parse_retry_after, parse_vary, CacheControl, CondError, EntityTag, HttpDate, PreconditionResult, Preconditions, RetryAfter, Vary},
        Method,
    };

    fn dt(s: &[u8]) -> HttpDate { parse_http_date(s).unwrap() }

    #[test] fn date_preconditions_ims_and_ius() {
        let (t1, t2, t0, hdr) = (dt(b"Wed, 21 Oct 2015 07:28:00 GMT"), dt(b"Wed, 21 Oct 2015 07:28:01 GMT"), dt(b"Wed, 21 Oct 2015 07:27:59 GMT"), b"Wed, 21 Oct 2015 07:28:00 GMT");
        assert_eq!((if_modified_since(hdr, t2), if_modified_since(hdr, t1), if_modified_since(hdr, t0), if_modified_since(b"not-a-date", t1)), (Ok(true), Ok(false), Ok(false), Err(CondError::InvalidDate)));
        assert_eq!((if_unmodified_since(hdr, t0), if_unmodified_since(hdr, t1), if_unmodified_since(hdr, t2), if_unmodified_since(b"garbage", t1)), (Ok(true), Ok(true), Ok(false), Err(CondError::InvalidDate)));
    }

    #[test] fn if_range_strong_etag_and_exact_date() {
        let (strong, weak, t1, t2) = (parse_etag(b"\"v1\"").unwrap(), parse_etag(b"W/\"v1\"").unwrap(), dt(b"Wed, 21 Oct 2015 07:28:00 GMT"), dt(b"Wed, 21 Oct 2015 07:28:01 GMT"));
        for &(hdr, et, lm, exp) in &[
            (b"\"v1\"".as_slice(), Some(&strong), Some(t1), Ok(true)),
            (b" \"v1\" ", Some(&strong), Some(t1), Ok(true)),
            (b"\"v2\"", Some(&strong), Some(t1), Ok(false)),
            (b"\"v1\"", Some(&weak), Some(t1), Ok(false)),
            (b"W/\"v1\"", Some(&strong), Some(t1), Ok(false)),
            (b"W/\"v1\"", Some(&weak), Some(t1), Ok(false)),
            (b"\"v1\"", None, Some(t1), Ok(false)),
            (b"Wed, 21 Oct 2015 07:28:00 GMT", Some(&strong), Some(t1), Ok(true)),
            (b"Wed, 21 Oct 2015 07:28:00 GMT", Some(&strong), Some(t2), Ok(false)),
            (b"Wed, 21 Oct 2015 07:28:00 GMT", Some(&strong), None, Ok(false)),
            (b"", Some(&strong), Some(t1), Err(CondError::InvalidDate)),
            (b"\"unterminated", Some(&strong), Some(t1), Err(CondError::InvalidETag)),
            (b"W/bad", Some(&strong), Some(t1), Err(CondError::InvalidETag)),
            (b"not-a-date", Some(&strong), Some(t1), Err(CondError::InvalidDate)),
        ] { assert_eq!(if_range(hdr, et, lm), exp); }
    }

    #[test] fn rfc9110_13_2_2_five_step_precedence_matrix() {
        use PreconditionResult::*;
        let (strong, weak, t1) = (parse_etag(b"\"v1\"").unwrap(), parse_etag(b"W/\"v1\"").unwrap(), dt(b"Wed, 21 Oct 2015 07:28:00 GMT"));
        let (older, exact, newer) = (b"Wed, 21 Oct 2015 07:27:00 GMT".as_slice(), b"Wed, 21 Oct 2015 07:28:00 GMT".as_slice(), b"Wed, 21 Oct 2015 07:29:00 GMT".as_slice());
        assert_eq!((if_match(b"W/\"v1\"", Some(&strong)), if_none_match(b"*", Some(&strong)), if_none_match(b"*", None)), (Ok(false), Ok(false), Ok(true)));
        let cases = [
            (Method::Get, Preconditions::default(), Some(&strong), Ok(Proceed)),
            (Method::Get, Preconditions { has_range: true, ..Default::default() }, Some(&strong), Ok(ProcessRange)),
            (Method::Head, Preconditions { has_range: true, ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Get, Preconditions { if_match: Some(b"\"v2\""), if_none_match: Some(b"\"v1\""), ..Default::default() }, Some(&strong), Ok(PreconditionFailed)),
            (Method::Put, Preconditions { if_match: Some(b"\"v1\""), ..Default::default() }, Some(&weak), Ok(PreconditionFailed)),
            (Method::Put, Preconditions { if_match: Some(b"\"v1\""), if_unmodified_since: Some(older), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Put, Preconditions { if_unmodified_since: Some(older), ..Default::default() }, Some(&strong), Ok(PreconditionFailed)),
            (Method::Put, Preconditions { if_unmodified_since: Some(exact), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Put, Preconditions { if_unmodified_since: Some(b"invalid-date"), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Get, Preconditions { if_none_match: Some(b"W/\"v1\""), ..Default::default() }, Some(&strong), Ok(NotModified)),
            (Method::Head, Preconditions { if_none_match: Some(b"W/\"v1\""), ..Default::default() }, Some(&strong), Ok(NotModified)),
            (Method::Put, Preconditions { if_none_match: Some(b"W/\"v1\""), ..Default::default() }, Some(&strong), Ok(PreconditionFailed)),
            (Method::Post, Preconditions { if_none_match: Some(b"W/\"v1\""), ..Default::default() }, Some(&strong), Ok(PreconditionFailed)),
            (Method::Delete, Preconditions { if_none_match: Some(b"W/\"v1\""), ..Default::default() }, Some(&strong), Ok(PreconditionFailed)),
            (Method::Get, Preconditions { if_none_match: Some(b"\"v2\""), if_modified_since: Some(newer), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Get, Preconditions { if_modified_since: Some(exact), ..Default::default() }, Some(&strong), Ok(NotModified)),
            (Method::Head, Preconditions { if_modified_since: Some(exact), ..Default::default() }, Some(&strong), Ok(NotModified)),
            (Method::Put, Preconditions { if_modified_since: Some(exact), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Get, Preconditions { if_modified_since: Some(older), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Get, Preconditions { if_modified_since: Some(b"bogus"), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Get, Preconditions { has_range: true, if_range: Some(b"\"v1\""), ..Default::default() }, Some(&strong), Ok(ProcessRange)),
            (Method::Get, Preconditions { has_range: true, if_range: Some(b"W/\"v1\""), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Get, Preconditions { has_range: true, if_range: Some(exact), ..Default::default() }, Some(&strong), Ok(ProcessRange)),
            (Method::Get, Preconditions { has_range: true, if_range: Some(older), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Post, Preconditions { has_range: true, if_range: Some(b"\"v1\""), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Get, Preconditions { if_match: Some(b"not-quoted"), ..Default::default() }, Some(&strong), Err(CondError::InvalidETag)),
        ];
        for &(m, ref pre, et, exp) in &cases { assert_eq!(evaluate_preconditions(m, pre, et, Some(t1)), exp); }
    }

    #[test] fn vary_parser_matcher_and_iterator() {
        let (any, any_mixed, fields) = (Vary::parse(b"*").unwrap(), parse_vary(b"Accept-Encoding, *, User-Agent").unwrap(), parse_vary(b" Accept-Encoding , , User-Agent, Origin ").unwrap());
        assert!(any.is_any() && any.contains(b"Accept-Encoding") && any.iter().count() == 0 && any_mixed == Vary::Any && any_mixed.contains(b"Cookie"));
        assert!(!fields.is_any() && fields.contains(b"accept-encoding") && fields.contains(b"USER-AGENT") && fields.contains(b"origin") && !fields.contains(b"Accept-Language"));
        assert_eq!(fields.iter().collect::<Vec<_>>(), vec![b"Accept-Encoding".as_slice(), b"User-Agent".as_slice(), b"Origin".as_slice()]);
        for bad in [b"".as_slice(), b" , , ", b"Accept Encoding", b"*, bad header"] { assert_eq!(parse_vary(bad), Err(CondError::InvalidVary)); }
    }

    #[test] fn age_parser_overflow_clamping_and_formatter() {
        for &(raw, exp) in &[(b"0".as_slice(), Ok(0)), (b" 12345 ", Ok(12345)), (b"4294967295", Ok(u32::MAX)), (b"4294967296", Ok(u32::MAX)), (b"99999999999999999999999999", Ok(u32::MAX)), (b"", Err(CondError::InvalidAge)), (b"-1", Err(CondError::InvalidAge)), (b"+5", Err(CondError::InvalidAge)), (b"12s", Err(CondError::InvalidAge))] {
            assert_eq!(parse_age(raw), exp);
        }
        let (mut buf, mut tiny) = ([0u8; 16], [0u8; 2]);
        for v in [0u32, 7, 42, 999, 123_456_789, u32::MAX] { let n = format_age_into(v, &mut buf).unwrap(); assert_eq!(parse_age(&buf[..n]), Ok(v)); }
        assert_eq!((format_age_into(100, &mut tiny), format_age_into(99, &mut tiny), &tiny), (None, Some(2), b"99"));
    }

    #[test] fn etag_and_http_date_format_roundtrips() {
        let mut buf = [0u8; 64];
        for raw in [b"\"\"".as_slice(), b"\"abc-123\"", b"W/\"weak-tag\"", b"\"obs-\x80\xff\""] { let et = parse_etag(raw).unwrap(); let n = et.format_into(&mut buf).unwrap(); assert_eq!((&buf[..n], parse_etag(&buf[..n])), (raw, Ok(et))); }
        let (et, mut small, mut exact) = (EntityTag { weak: true, tag: b"abc" }, [0u8; 6], [0u8; 7]);
        assert_eq!((et.format_into(&mut small), et.format_into(&mut exact), &exact), (None, Some(7), b"W/\"abc\""));
        for bad_tag in [b"has\"quote".as_slice(), b"has space", b"has\x7fdel", b"has\nctl"] { assert_eq!(EntityTag { weak: false, tag: bad_tag }.format_into(&mut buf), None); }
        let (d, mut dbuf) = (dt(b"Sun, 06 Nov 1994 08:49:37 GMT"), [0u8; 29]);
        assert_eq!(d.format_into(&mut dbuf), Some("Sun, 06 Nov 1994 08:49:37 GMT"));
        assert_eq!(parse_http_date(&dbuf), Ok(d));
    }

    #[test] fn cache_control_format_into_roundtrip_and_freshness_ttl() {
        let (mut buf, empty) = ([0u8; 256], CacheControl::default());
        assert_eq!(empty.format_into(&mut buf), Some(0));
        let mut cc = CacheControl::default().with_public(true).with_no_cache(true).with_no_transform(true).with_must_revalidate(true).with_immutable(true).with_has_max_stale(true);
        (cc.max_age, cc.s_maxage, cc.min_fresh, cc.stale_while_revalidate, cc.stale_if_error) = (Some(3600), Some(600), Some(30), Some(120), Some(86400));
        let n = cc.format_into(&mut buf).unwrap(); assert_eq!(parse_cache_control(&buf[..n]), Ok(cc));
        cc.max_stale = Some(45); let n2 = cc.format_into(&mut buf).unwrap(); assert_eq!(parse_cache_control(&buf[..n2]), Ok(cc));
        let flags_only = CacheControl::default().with_private(true).with_no_store(true).with_only_if_cached(true).with_proxy_revalidate(true).with_must_understand(true);
        let n3 = flags_only.format_into(&mut buf).unwrap(); assert_eq!((parse_cache_control(&buf[..n3]), cc.format_into(&mut [0u8; 5])), (Ok(flags_only), None));
        let (d_now, d_exp, d_past) = (dt(b"Wed, 21 Oct 2015 07:00:00 GMT"), dt(b"Wed, 21 Oct 2015 07:10:00 GMT"), dt(b"Wed, 21 Oct 2015 06:50:00 GMT"));
        let mut both = CacheControl::default(); (both.s_maxage, both.max_age) = (Some(120), Some(300));
        assert_eq!((both.freshness_lifetime(true, Some(d_now), Some(d_exp)), both.freshness_lifetime(false, Some(d_now), Some(d_exp)), both.remaining_ttl(true, Some(d_now), Some(d_exp), 50), both.remaining_ttl(true, Some(d_now), Some(d_exp), 200)), (Some(120), Some(300), Some(70), Some(0)));
        assert_eq!((empty.freshness_lifetime(true, Some(d_now), Some(d_exp)), empty.remaining_ttl(false, Some(d_now), Some(d_exp), 150), empty.freshness_lifetime(true, Some(d_now), Some(d_past)), empty.freshness_lifetime(true, Some(d_now), None), empty.freshness_lifetime(true, None, Some(d_exp))), (Some(600), Some(450), Some(0), None, None));
    }

    #[test] fn http_date_from_unix_secs_roundtrips_leap_years_and_boundaries() {
        let mk = |y, mo, d, h, mi, s| HttpDate { year: y, month: mo, day: d, hour: h, minute: mi, second: s };
        let (min_dt, max_dt) = (mk(0, 1, 1, 0, 0, 0), mk(9999, 12, 31, 23, 59, 59));
        assert_eq!((HttpDate::from_unix_secs(-62_167_219_200), min_dt.to_unix_secs(), HttpDate::from_unix_secs(-62_167_219_201), HttpDate::from_unix_secs(253_402_300_799), max_dt.to_unix_secs(), HttpDate::from_unix_secs(253_402_300_800), HttpDate::from_unix_secs(i64::MIN), HttpDate::from_unix_secs(i64::MAX)), (Some(min_dt), -62_167_219_200, None, Some(max_dt), 253_402_300_799, None, None, None));
        for (ts, exp) in [(0, mk(1970, 1, 1, 0, 0, 0)), (-1, mk(1969, 12, 31, 23, 59, 59)), (-86_400, mk(1969, 12, 31, 0, 0, 0)), (-86_401, mk(1969, 12, 30, 23, 59, 59))] { assert_eq!(HttpDate::from_unix_secs(ts), Some(exp)); }
        for expected in [mk(0, 2, 29, 12, 34, 56), mk(0, 3, 1, 0, 0, 0), mk(1900, 2, 28, 23, 59, 59), mk(1900, 3, 1, 0, 0, 0), mk(1968, 2, 29, 6, 7, 8), mk(1994, 11, 6, 8, 49, 37), mk(2000, 2, 29, 0, 0, 0), mk(2000, 3, 1, 0, 0, 0), mk(2015, 10, 21, 7, 28, 0), mk(2024, 2, 29, 23, 59, 59), mk(2100, 2, 28, 23, 59, 59), mk(2100, 3, 1, 0, 0, 0)] {
            assert_eq!(HttpDate::from_unix_secs(expected.to_unix_secs()), Some(expected), "failed round-trip for {expected:?}");
            let mut buf = [0u8; 29]; assert_eq!(parse_http_date(expected.format_into(&mut buf).unwrap().as_bytes()), Ok(expected));
        }
        assert_eq!((HttpDate::from_unix_secs(mk(1900, 2, 28, 23, 59, 59).to_unix_secs() + 1), HttpDate::from_unix_secs(mk(2000, 2, 28, 23, 59, 59).to_unix_secs() + 1)), (Some(mk(1900, 3, 1, 0, 0, 0)), Some(mk(2000, 2, 29, 0, 0, 0))));
    }

    #[cfg(feature = "std")] #[test] fn http_date_system_time_roundtrips() {
        use std::time::{Duration, UNIX_EPOCH};
        let (epoch, d, pre_exact) = (HttpDate::from_system_time(UNIX_EPOCH).unwrap(), HttpDate::from_system_time(UNIX_EPOCH + Duration::new(1_445_412_480, 999_999_999)).unwrap(), UNIX_EPOCH - Duration::from_secs(1));
        assert_eq!((epoch, epoch.to_system_time(), d, d.to_system_time()), (HttpDate { year: 1970, month: 1, day: 1, hour: 0, minute: 0, second: 0 }, Some(UNIX_EPOCH), dt(b"Wed, 21 Oct 2015 07:28:00 GMT"), Some(UNIX_EPOCH + Duration::from_secs(1_445_412_480))));
        let d_pre = HttpDate::from_system_time(pre_exact).unwrap();
        let pre_exp = HttpDate { year: 1969, month: 12, day: 31, hour: 23, minute: 59, second: 59 };
        assert_eq!((d_pre, d_pre.to_system_time(), HttpDate::from_system_time(UNIX_EPOCH - Duration::from_millis(250)), HttpDate { year: 2024, month: 2, day: 30, hour: 0, minute: 0, second: 0 }.to_system_time()), (pre_exp, Some(pre_exact), Some(pre_exp), None));
    }

    #[test] fn retry_after_parse_format_display_and_errors() {
        assert_eq!((RetryAfter::parse(b"0"), parse_retry_after(b" 120 \t"), parse_retry_after(b"18446744073709551615")), (Ok(RetryAfter::DelaySeconds(0)), Ok(RetryAfter::DelaySeconds(120)), Ok(RetryAfter::DelaySeconds(u64::MAX))));
        let (mut buf, mut tiny) = ([0u8; 32], [0u8; 2]);
        for &(v, exp) in &[(0u64, "0"), (120, "120"), (u64::MAX, "18446744073709551615")] {
            let ra = RetryAfter::DelaySeconds(v); assert_eq!((ra.format_into(&mut buf), format!("{ra}").as_str(), RetryAfter::parse(exp.as_bytes())), (Some(exp), exp, Ok(ra)));
        }
        assert_eq!(RetryAfter::DelaySeconds(120).format_into(&mut tiny), None);
        assert_eq!(RetryAfter::DelaySeconds(99).format_into(&mut tiny), Some("99"));
        let (imf, sun) = (dt(b"Wed, 21 Oct 2015 07:28:00 GMT"), dt(b"Sun, 06 Nov 1994 08:49:37 GMT"));
        assert_eq!((RetryAfter::parse(b"Wed, 21 Oct 2015 07:28:00 GMT"), parse_retry_after(b"  Sun, 06 Nov 1994 08:49:37 GMT  "), parse_retry_after(b"Sunday, 06-Nov-94 08:49:37 GMT")), (Ok(RetryAfter::Date(imf)), Ok(RetryAfter::Date(sun)), Ok(RetryAfter::Date(sun))));
        assert_eq!((RetryAfter::Date(imf).format_into(&mut buf), format!("{}", RetryAfter::Date(imf)).as_str()), (Some("Wed, 21 Oct 2015 07:28:00 GMT"), "Wed, 21 Oct 2015 07:28:00 GMT"));
        assert_eq!(RetryAfter::Date(imf).format_into(&mut buf[..28]), None);
        for bad in [b"".as_slice(), b"   ", b"+120", b"-5", b"18446744073709551616", b"99999999999999999999999", b"120s", b"12 34", b"not-a-date", b"Wed, 32 Oct 2015 07:28:00 GMT"] { assert_eq!(parse_retry_after(bad), Err(CondError::InvalidRetryAfter), "expected error for {:?}", core::str::from_utf8(bad)); }
    }

    #[test] fn etag_and_cache_control_display_parity() {
        use core::fmt::Write as _;
        let mut buf = [0u8; 256];
        for raw in [b"\"\"".as_slice(), b"\"v1-abc\"", b"W/\"weak-42\""] {
            let et = parse_etag(raw).unwrap();
            let n = et.format_into(&mut buf).unwrap();
            assert_eq!(format!("{et}").as_bytes(), &buf[..n]);
        }
        let long_tag = vec![b'a'; 140];
        let long_et = EntityTag { weak: true, tag: &long_tag };
        let mut big = [0u8; 256];
        let ln = long_et.format_into(&mut big).unwrap();
        assert_eq!(format!("{long_et}").as_bytes(), &big[..ln]);
        let mut err_s = String::new();
        assert!(write!(&mut err_s, "{}", EntityTag { weak: false, tag: b"bad\"tag" }).is_err());

        let mut cc = CacheControl::default().with_public(true).with_no_cache(true).with_no_transform(true).with_must_revalidate(true).with_immutable(true).with_has_max_stale(true);
        (cc.max_age, cc.s_maxage, cc.min_fresh, cc.stale_while_revalidate, cc.stale_if_error) = (Some(3600), Some(600), Some(30), Some(120), Some(86400));
        let n = cc.format_into(&mut buf).unwrap();
        assert_eq!(format!("{cc}").as_bytes(), &buf[..n]);
        cc.max_stale = Some(45);
        let n2 = cc.format_into(&mut buf).unwrap();
        assert_eq!(format!("{cc}").as_bytes(), &buf[..n2]);
        assert_eq!(format!("{}", CacheControl::default()), "");
    }
}
