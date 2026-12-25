use marbhttp_header::{
    cond::{
        evaluate_preconditions, format_age_into, if_match, if_modified_since, if_none_match, if_range, if_unmodified_since, parse_age, parse_cache_control, parse_etag, parse_http_date, parse_retry_after, parse_vary,
        CacheControl, CondError, EntityTag, HttpDate, PreconditionResult, Preconditions, RetryAfter, Vary,
    },
    Method,
};

fn dt(s: &[u8]) -> HttpDate {
    parse_http_date(s).unwrap()
}

#[test]
fn date_preconditions_ims_and_ius() {
    let t1 = dt(b"Wed, 21 Oct 2015 07:28:00 GMT");
    let t2 = dt(b"Wed, 21 Oct 2015 07:28:01 GMT");
    let t0 = dt(b"Wed, 21 Oct 2015 07:27:59 GMT");

    // If-Modified-Since: true iff last_modified > header_date
    assert_eq!(if_modified_since(b"Wed, 21 Oct 2015 07:28:00 GMT", t2), Ok(true));
    assert_eq!(if_modified_since(b"Wed, 21 Oct 2015 07:28:00 GMT", t1), Ok(false));
    assert_eq!(if_modified_since(b"Wed, 21 Oct 2015 07:28:00 GMT", t0), Ok(false));
    assert_eq!(if_modified_since(b"not-a-date", t1), Err(CondError::InvalidDate));

    // If-Unmodified-Since: true iff last_modified <= header_date
    assert_eq!(if_unmodified_since(b"Wed, 21 Oct 2015 07:28:00 GMT", t0), Ok(true));
    assert_eq!(if_unmodified_since(b"Wed, 21 Oct 2015 07:28:00 GMT", t1), Ok(true));
    assert_eq!(if_unmodified_since(b"Wed, 21 Oct 2015 07:28:00 GMT", t2), Ok(false));
    assert_eq!(if_unmodified_since(b"garbage", t1), Err(CondError::InvalidDate));
}

#[test]
fn if_range_strong_etag_and_exact_date() {
    let strong = parse_etag(b"\"v1\"").unwrap();
    let weak = parse_etag(b"W/\"v1\"").unwrap();
    let t1 = dt(b"Wed, 21 Oct 2015 07:28:00 GMT");
    let t2 = dt(b"Wed, 21 Oct 2015 07:28:01 GMT");

    // Strong ETag matches strong ETag only
    assert_eq!(if_range(b"\"v1\"", Some(&strong), Some(t1)), Ok(true));
    assert_eq!(if_range(b" \"v1\" ", Some(&strong), Some(t1)), Ok(true));
    assert_eq!(if_range(b"\"v2\"", Some(&strong), Some(t1)), Ok(false));
    assert_eq!(if_range(b"\"v1\"", Some(&weak), Some(t1)), Ok(false));
    assert_eq!(if_range(b"W/\"v1\"", Some(&strong), Some(t1)), Ok(false));
    assert_eq!(if_range(b"W/\"v1\"", Some(&weak), Some(t1)), Ok(false));
    assert_eq!(if_range(b"\"v1\"", None, Some(t1)), Ok(false));

    // HTTP-date must match Last-Modified exactly (RFC 9110 §13.1.5)
    assert_eq!(if_range(b"Wed, 21 Oct 2015 07:28:00 GMT", Some(&strong), Some(t1)), Ok(true));
    assert_eq!(if_range(b"Wed, 21 Oct 2015 07:28:00 GMT", Some(&strong), Some(t2)), Ok(false));
    assert_eq!(if_range(b"Wed, 21 Oct 2015 07:28:00 GMT", Some(&strong), None), Ok(false));

    // Malformed values
    assert_eq!(if_range(b"", Some(&strong), Some(t1)), Err(CondError::InvalidDate));
    assert_eq!(if_range(b"\"unterminated", Some(&strong), Some(t1)), Err(CondError::InvalidETag));
    assert_eq!(if_range(b"W/bad", Some(&strong), Some(t1)), Err(CondError::InvalidETag));
    assert_eq!(if_range(b"not-a-date", Some(&strong), Some(t1)), Err(CondError::InvalidDate));
}

#[test]
fn rfc9110_13_2_2_five_step_precedence_matrix() {
    let strong = parse_etag(b"\"v1\"").unwrap();
    let weak = parse_etag(b"W/\"v1\"").unwrap();
    let t1 = dt(b"Wed, 21 Oct 2015 07:28:00 GMT");
    let older = b"Wed, 21 Oct 2015 07:27:00 GMT";
    let exact = b"Wed, 21 Oct 2015 07:28:00 GMT";
    let newer = b"Wed, 21 Oct 2015 07:29:00 GMT";

    // No preconditions -> Proceed (or ProcessRange if GET + has_range)
    let empty = Preconditions::default();
    assert_eq!(evaluate_preconditions(Method::Get, &empty, Some(&strong), Some(t1)), Ok(PreconditionResult::Proceed));
    let range_only = Preconditions { has_range: true, ..Default::default() };
    assert_eq!(evaluate_preconditions(Method::Get, &range_only, Some(&strong), Some(t1)), Ok(PreconditionResult::ProcessRange));
    assert_eq!(evaluate_preconditions(Method::Head, &range_only, Some(&strong), Some(t1)), Ok(PreconditionResult::Proceed));

    // Step 1: If-Match fails -> 412 (even for GET, even with weak tag matching opaque bytes)
    let im_fail = Preconditions { if_match: Some(b"\"v2\""), if_none_match: Some(b"\"v1\""), ..Default::default() };
    assert_eq!(evaluate_preconditions(Method::Get, &im_fail, Some(&strong), Some(t1)), Ok(PreconditionResult::PreconditionFailed));
    let im_weak = Preconditions { if_match: Some(b"\"v1\""), ..Default::default() };
    assert_eq!(evaluate_preconditions(Method::Put, &im_weak, Some(&weak), Some(t1)), Ok(PreconditionResult::PreconditionFailed));
    assert_eq!(if_match(b"W/\"v1\"", Some(&strong)), Ok(false));

    // Step 1 -> skips Step 2: If-Match succeeds, failing If-Unmodified-Since MUST be ignored!
    let im_pass_ius_fail = Preconditions { if_match: Some(b"\"v1\""), if_unmodified_since: Some(older), ..Default::default() };
    assert_eq!(evaluate_preconditions(Method::Put, &im_pass_ius_fail, Some(&strong), Some(t1)), Ok(PreconditionResult::Proceed));

    // Step 2: No If-Match, If-Unmodified-Since evaluated
    let ius_fail = Preconditions { if_unmodified_since: Some(older), ..Default::default() };
    assert_eq!(evaluate_preconditions(Method::Put, &ius_fail, Some(&strong), Some(t1)), Ok(PreconditionResult::PreconditionFailed));
    let ius_pass = Preconditions { if_unmodified_since: Some(exact), ..Default::default() };
    assert_eq!(evaluate_preconditions(Method::Put, &ius_pass, Some(&strong), Some(t1)), Ok(PreconditionResult::Proceed));
    // Invalid If-Unmodified-Since date MUST be ignored per RFC 9110 §13.1.4
    let ius_invalid = Preconditions { if_unmodified_since: Some(b"invalid-date"), ..Default::default() };
    assert_eq!(evaluate_preconditions(Method::Put, &ius_invalid, Some(&strong), Some(t1)), Ok(PreconditionResult::Proceed));

    // Step 3: If-None-Match uses weak comparison; GET/HEAD -> 304, others -> 412
    let inm_match = Preconditions { if_none_match: Some(b"W/\"v1\""), ..Default::default() };
    assert_eq!(evaluate_preconditions(Method::Get, &inm_match, Some(&strong), Some(t1)), Ok(PreconditionResult::NotModified));
    assert_eq!(evaluate_preconditions(Method::Head, &inm_match, Some(&strong), Some(t1)), Ok(PreconditionResult::NotModified));
    assert_eq!(evaluate_preconditions(Method::Put, &inm_match, Some(&strong), Some(t1)), Ok(PreconditionResult::PreconditionFailed));
    assert_eq!(evaluate_preconditions(Method::Post, &inm_match, Some(&strong), Some(t1)), Ok(PreconditionResult::PreconditionFailed));
    assert_eq!(evaluate_preconditions(Method::Delete, &inm_match, Some(&strong), Some(t1)), Ok(PreconditionResult::PreconditionFailed));
    assert_eq!(if_none_match(b"*", Some(&strong)), Ok(false));
    assert_eq!(if_none_match(b"*", None), Ok(true));

    // Step 3 -> skips Step 4: If-None-Match passes, failing If-Modified-Since MUST be ignored!
    let inm_pass_ims_fail = Preconditions { if_none_match: Some(b"\"v2\""), if_modified_since: Some(newer), ..Default::default() };
    assert_eq!(evaluate_preconditions(Method::Get, &inm_pass_ims_fail, Some(&strong), Some(t1)), Ok(PreconditionResult::Proceed));

    // Step 4: No If-None-Match, If-Modified-Since applies ONLY to GET/HEAD
    let ims_not_mod = Preconditions { if_modified_since: Some(exact), ..Default::default() };
    assert_eq!(evaluate_preconditions(Method::Get, &ims_not_mod, Some(&strong), Some(t1)), Ok(PreconditionResult::NotModified));
    assert_eq!(evaluate_preconditions(Method::Head, &ims_not_mod, Some(&strong), Some(t1)), Ok(PreconditionResult::NotModified));
    assert_eq!(evaluate_preconditions(Method::Put, &ims_not_mod, Some(&strong), Some(t1)), Ok(PreconditionResult::Proceed));
    let ims_mod = Preconditions { if_modified_since: Some(older), ..Default::default() };
    assert_eq!(evaluate_preconditions(Method::Get, &ims_mod, Some(&strong), Some(t1)), Ok(PreconditionResult::Proceed));
    // Invalid If-Modified-Since date MUST be ignored per RFC 9110 §13.1.3
    let ims_invalid = Preconditions { if_modified_since: Some(b"bogus"), ..Default::default() };
    assert_eq!(evaluate_preconditions(Method::Get, &ims_invalid, Some(&strong), Some(t1)), Ok(PreconditionResult::Proceed));

    // Step 5: GET + Range + If-Range
    let ir_etag_ok = Preconditions { has_range: true, if_range: Some(b"\"v1\""), ..Default::default() };
    assert_eq!(evaluate_preconditions(Method::Get, &ir_etag_ok, Some(&strong), Some(t1)), Ok(PreconditionResult::ProcessRange));
    let ir_etag_weak = Preconditions { has_range: true, if_range: Some(b"W/\"v1\""), ..Default::default() };
    assert_eq!(evaluate_preconditions(Method::Get, &ir_etag_weak, Some(&strong), Some(t1)), Ok(PreconditionResult::Proceed));
    let ir_date_ok = Preconditions { has_range: true, if_range: Some(exact), ..Default::default() };
    assert_eq!(evaluate_preconditions(Method::Get, &ir_date_ok, Some(&strong), Some(t1)), Ok(PreconditionResult::ProcessRange));
    let ir_date_mismatch = Preconditions { has_range: true, if_range: Some(older), ..Default::default() };
    assert_eq!(evaluate_preconditions(Method::Get, &ir_date_mismatch, Some(&strong), Some(t1)), Ok(PreconditionResult::Proceed));
    // Non-GET ignores If-Range
    assert_eq!(evaluate_preconditions(Method::Post, &ir_etag_ok, Some(&strong), Some(t1)), Ok(PreconditionResult::Proceed));
    // Malformed If-Match / If-None-Match bubbles CondError::InvalidETag
    let bad_im = Preconditions { if_match: Some(b"not-quoted"), ..Default::default() };
    assert_eq!(evaluate_preconditions(Method::Get, &bad_im, Some(&strong), Some(t1)), Err(CondError::InvalidETag));
}

#[test]
fn vary_parser_matcher_and_iterator() {
    let any = Vary::parse(b"*").unwrap();
    assert!(any.is_any());
    assert!(any.contains(b"Accept-Encoding"));
    assert_eq!(any.iter().count(), 0);

    let any_mixed = parse_vary(b"Accept-Encoding, *, User-Agent").unwrap();
    assert_eq!(any_mixed, Vary::Any);
    assert!(any_mixed.contains(b"Cookie"));

    let fields = parse_vary(b" Accept-Encoding , , User-Agent, Origin ").unwrap();
    assert!(!fields.is_any());
    assert!(fields.contains(b"accept-encoding"));
    assert!(fields.contains(b"USER-AGENT"));
    assert!(fields.contains(b"origin"));
    assert!(!fields.contains(b"Accept-Language"));
    let collected: Vec<&[u8]> = fields.iter().collect();
    assert_eq!(collected, vec![b"Accept-Encoding".as_slice(), b"User-Agent".as_slice(), b"Origin".as_slice()]);

    // Invalid Vary headers
    assert_eq!(parse_vary(b""), Err(CondError::InvalidVary));
    assert_eq!(parse_vary(b" , , "), Err(CondError::InvalidVary));
    assert_eq!(parse_vary(b"Accept Encoding"), Err(CondError::InvalidVary));
    assert_eq!(parse_vary(b"*, bad header"), Err(CondError::InvalidVary));
}

#[test]
fn age_parser_overflow_clamping_and_formatter() {
    assert_eq!(parse_age(b"0"), Ok(0));
    assert_eq!(parse_age(b" 12345 "), Ok(12345));
    assert_eq!(parse_age(b"4294967295"), Ok(u32::MAX));
    // RFC 9111 §5.1 overflow clamps cleanly to u32::MAX
    assert_eq!(parse_age(b"4294967296"), Ok(u32::MAX));
    assert_eq!(parse_age(b"99999999999999999999999999"), Ok(u32::MAX));

    assert_eq!(parse_age(b""), Err(CondError::InvalidAge));
    assert_eq!(parse_age(b"-1"), Err(CondError::InvalidAge));
    assert_eq!(parse_age(b"+5"), Err(CondError::InvalidAge));
    assert_eq!(parse_age(b"12s"), Err(CondError::InvalidAge));

    let mut buf = [0u8; 16];
    for v in [0u32, 7, 42, 999, 123_456_789, u32::MAX] {
        let n = format_age_into(v, &mut buf).unwrap();
        assert_eq!(parse_age(&buf[..n]), Ok(v));
    }
    let mut tiny = [0u8; 2];
    assert_eq!(format_age_into(100, &mut tiny), None);
    assert_eq!(format_age_into(99, &mut tiny), Some(2));
    assert_eq!(&tiny, b"99");
}

#[test]
fn etag_and_http_date_format_roundtrips() {
    let mut buf = [0u8; 64];
    for raw in [b"\"\"".as_slice(), b"\"abc-123\"", b"W/\"weak-tag\"", b"\"obs-\x80\xff\""] {
        let et = parse_etag(raw).unwrap();
        let n = et.format_into(&mut buf).unwrap();
        assert_eq!(&buf[..n], raw);
        assert_eq!(parse_etag(&buf[..n]), Ok(et));
    }
    // Tight buffer and invalid etagc rejection
    let et = EntityTag { weak: true, tag: b"abc" };
    let mut small = [0u8; 6];
    assert_eq!(et.format_into(&mut small), None);
    let mut exact = [0u8; 7];
    assert_eq!(et.format_into(&mut exact), Some(7));
    assert_eq!(&exact, b"W/\"abc\"");

    for bad_tag in [b"has\"quote".as_slice(), b"has space", b"has\x7fdel", b"has\nctl"] {
        let bad = EntityTag { weak: false, tag: bad_tag };
        assert_eq!(bad.format_into(&mut buf), None);
    }

    // HttpDate round-trip
    let d = dt(b"Sun, 06 Nov 1994 08:49:37 GMT");
    let mut dbuf = [0u8; 29];
    assert_eq!(d.format_into(&mut dbuf), Some("Sun, 06 Nov 1994 08:49:37 GMT"));
    assert_eq!(parse_http_date(&dbuf), Ok(d));
}

#[test]
fn cache_control_format_into_roundtrip_and_freshness_ttl() {
    let mut buf = [0u8; 256];

    // Empty Cache-Control
    let empty = CacheControl::default();
    assert_eq!(empty.format_into(&mut buf), Some(0));

    // Full directive set round-trip
    let mut cc = CacheControl::default().with_public(true).with_no_cache(true).with_no_transform(true).with_must_revalidate(true).with_immutable(true).with_has_max_stale(true);
    cc.max_age = Some(3600);
    cc.s_maxage = Some(600);
    cc.min_fresh = Some(30);
    cc.stale_while_revalidate = Some(120);
    cc.stale_if_error = Some(86400);

    let n = cc.format_into(&mut buf).unwrap();
    let encoded = &buf[..n];
    assert_eq!(parse_cache_control(encoded), Ok(cc));

    // Numeric max-stale round-trip
    cc.max_stale = Some(45);
    let n2 = cc.format_into(&mut buf).unwrap();
    assert_eq!(parse_cache_control(&buf[..n2]), Ok(cc));

    // All remaining flags
    let flags_only = CacheControl::default().with_private(true).with_no_store(true).with_only_if_cached(true).with_proxy_revalidate(true).with_must_understand(true);
    let n3 = flags_only.format_into(&mut buf).unwrap();
    assert_eq!(parse_cache_control(&buf[..n3]), Ok(flags_only));

    // Buffer too small returns None
    let mut tiny = [0u8; 5];
    assert_eq!(cc.format_into(&mut tiny), None);

    // RFC 9111 §4.2.1 freshness lifetime precedence: s-maxage (shared) > max-age > Expires - Date
    let d_now = dt(b"Wed, 21 Oct 2015 07:00:00 GMT");
    let d_exp = dt(b"Wed, 21 Oct 2015 07:10:00 GMT"); // +600s
    let d_past = dt(b"Wed, 21 Oct 2015 06:50:00 GMT"); // -600s

    let mut both = CacheControl::default();
    both.s_maxage = Some(120);
    both.max_age = Some(300);
    assert_eq!(both.freshness_lifetime(true, Some(d_now), Some(d_exp)), Some(120));
    assert_eq!(both.freshness_lifetime(false, Some(d_now), Some(d_exp)), Some(300));
    assert_eq!(both.remaining_ttl(true, Some(d_now), Some(d_exp), 50), Some(70));
    assert_eq!(both.remaining_ttl(true, Some(d_now), Some(d_exp), 200), Some(0));

    // Expires - Date fallback
    assert_eq!(empty.freshness_lifetime(true, Some(d_now), Some(d_exp)), Some(600));
    assert_eq!(empty.remaining_ttl(false, Some(d_now), Some(d_exp), 150), Some(450));
    // Past Expires clamps to 0
    assert_eq!(empty.freshness_lifetime(true, Some(d_now), Some(d_past)), Some(0));
    // Missing Date or Expires -> None
    assert_eq!(empty.freshness_lifetime(true, Some(d_now), None), None);
    assert_eq!(empty.freshness_lifetime(true, None, Some(d_exp)), None);
}

#[test]
fn http_date_from_unix_secs_roundtrips_leap_years_and_boundaries() {
    // Boundaries: 0000-01-01T00:00:00Z ..= 9999-12-31T23:59:59Z
    let min_dt = HttpDate { year: 0, month: 1, day: 1, hour: 0, minute: 0, second: 0 };
    let max_dt = HttpDate { year: 9999, month: 12, day: 31, hour: 23, minute: 59, second: 59 };
    assert_eq!(HttpDate::from_unix_secs(-62_167_219_200), Some(min_dt));
    assert_eq!(min_dt.to_unix_secs(), -62_167_219_200);
    assert_eq!(HttpDate::from_unix_secs(-62_167_219_201), None);
    assert_eq!(HttpDate::from_unix_secs(253_402_300_799), Some(max_dt));
    assert_eq!(max_dt.to_unix_secs(), 253_402_300_799);
    assert_eq!(HttpDate::from_unix_secs(253_402_300_800), None);
    assert_eq!(HttpDate::from_unix_secs(i64::MIN), None);
    assert_eq!(HttpDate::from_unix_secs(i64::MAX), None);

    // Epoch and negative timestamps (div_euclid / rem_euclid)
    assert_eq!(HttpDate::from_unix_secs(0), Some(HttpDate { year: 1970, month: 1, day: 1, hour: 0, minute: 0, second: 0 }));
    assert_eq!(HttpDate::from_unix_secs(-1), Some(HttpDate { year: 1969, month: 12, day: 31, hour: 23, minute: 59, second: 59 }));
    assert_eq!(HttpDate::from_unix_secs(-86_400), Some(HttpDate { year: 1969, month: 12, day: 31, hour: 0, minute: 0, second: 0 }));
    assert_eq!(HttpDate::from_unix_secs(-86_401), Some(HttpDate { year: 1969, month: 12, day: 30, hour: 23, minute: 59, second: 59 }));

    // Leap years (0000, 1968, 2000, 2024) and non-leap century years (1900, 2100)
    let cases = [
        HttpDate { year: 0, month: 2, day: 29, hour: 12, minute: 34, second: 56 },
        HttpDate { year: 0, month: 3, day: 1, hour: 0, minute: 0, second: 0 },
        HttpDate { year: 1900, month: 2, day: 28, hour: 23, minute: 59, second: 59 },
        HttpDate { year: 1900, month: 3, day: 1, hour: 0, minute: 0, second: 0 },
        HttpDate { year: 1968, month: 2, day: 29, hour: 6, minute: 7, second: 8 },
        HttpDate { year: 1994, month: 11, day: 6, hour: 8, minute: 49, second: 37 },
        HttpDate { year: 2000, month: 2, day: 29, hour: 0, minute: 0, second: 0 },
        HttpDate { year: 2000, month: 3, day: 1, hour: 0, minute: 0, second: 0 },
        HttpDate { year: 2015, month: 10, day: 21, hour: 7, minute: 28, second: 0 },
        HttpDate { year: 2024, month: 2, day: 29, hour: 23, minute: 59, second: 59 },
        HttpDate { year: 2100, month: 2, day: 28, hour: 23, minute: 59, second: 59 },
        HttpDate { year: 2100, month: 3, day: 1, hour: 0, minute: 0, second: 0 },
    ];
    for expected in cases {
        let secs = expected.to_unix_secs();
        assert_eq!(HttpDate::from_unix_secs(secs), Some(expected), "failed round-trip for {expected:?}");
        let mut buf = [0u8; 29];
        let s = expected.format_into(&mut buf).unwrap();
        assert_eq!(parse_http_date(s.as_bytes()), Ok(expected));
    }
    // Check 1900-02-28 + 1s == 1900-03-01 (no Feb 29)
    assert_eq!(HttpDate::from_unix_secs(HttpDate { year: 1900, month: 2, day: 28, hour: 23, minute: 59, second: 59 }.to_unix_secs() + 1), Some(HttpDate { year: 1900, month: 3, day: 1, hour: 0, minute: 0, second: 0 }));
    // Check 2000-02-28 + 1s == 2000-02-29 (leap century)
    assert_eq!(HttpDate::from_unix_secs(HttpDate { year: 2000, month: 2, day: 28, hour: 23, minute: 59, second: 59 }.to_unix_secs() + 1), Some(HttpDate { year: 2000, month: 2, day: 29, hour: 0, minute: 0, second: 0 }));
}

#[cfg(feature = "std")]
#[test]
fn http_date_system_time_roundtrips() {
    use std::time::{Duration, UNIX_EPOCH};

    let epoch = HttpDate::from_system_time(UNIX_EPOCH).unwrap();
    assert_eq!(epoch, HttpDate { year: 1970, month: 1, day: 1, hour: 0, minute: 0, second: 0 });
    assert_eq!(epoch.to_system_time(), Some(UNIX_EPOCH));

    let t = UNIX_EPOCH + Duration::new(1_445_412_480, 999_999_999);
    let d = HttpDate::from_system_time(t).unwrap();
    assert_eq!(d, dt(b"Wed, 21 Oct 2015 07:28:00 GMT"));
    assert_eq!(d.to_system_time(), Some(UNIX_EPOCH + Duration::from_secs(1_445_412_480)));

    // Pre-epoch with and without sub-second nanos
    let pre_exact = UNIX_EPOCH - Duration::from_secs(1);
    let d_pre = HttpDate::from_system_time(pre_exact).unwrap();
    assert_eq!(d_pre, HttpDate { year: 1969, month: 12, day: 31, hour: 23, minute: 59, second: 59 });
    assert_eq!(d_pre.to_system_time(), Some(pre_exact));

    let pre_frac = UNIX_EPOCH - Duration::from_millis(250);
    assert_eq!(HttpDate::from_system_time(pre_frac), Some(HttpDate { year: 1969, month: 12, day: 31, hour: 23, minute: 59, second: 59 }));

    // Invalid HttpDate -> None
    let bad = HttpDate { year: 2024, month: 2, day: 30, hour: 0, minute: 0, second: 0 };
    assert_eq!(bad.to_system_time(), None);
}

#[test]
fn retry_after_parse_format_display_and_errors() {
    // Delay-seconds
    assert_eq!(RetryAfter::parse(b"0"), Ok(RetryAfter::DelaySeconds(0)));
    assert_eq!(parse_retry_after(b" 120 \t"), Ok(RetryAfter::DelaySeconds(120)));
    assert_eq!(parse_retry_after(b"18446744073709551615"), Ok(RetryAfter::DelaySeconds(u64::MAX)));

    let mut buf = [0u8; 32];
    for &(v, expected) in &[(0u64, "0"), (120, "120"), (u64::MAX, "18446744073709551615")] {
        let ra = RetryAfter::DelaySeconds(v);
        assert_eq!(ra.format_into(&mut buf), Some(expected));
        assert_eq!(format!("{ra}"), expected);
        assert_eq!(RetryAfter::parse(expected.as_bytes()), Ok(ra));
    }
    let mut tiny = [0u8; 2];
    assert_eq!(RetryAfter::DelaySeconds(120).format_into(&mut tiny), None);
    assert_eq!(RetryAfter::DelaySeconds(99).format_into(&mut tiny), Some("99"));

    // HTTP-date (IMF-fixdate, RFC 850, asctime)
    let imf = dt(b"Wed, 21 Oct 2015 07:28:00 GMT");
    assert_eq!(RetryAfter::parse(b"Wed, 21 Oct 2015 07:28:00 GMT"), Ok(RetryAfter::Date(imf)));
    assert_eq!(parse_retry_after(b"  Sun, 06 Nov 1994 08:49:37 GMT  "), Ok(RetryAfter::Date(dt(b"Sun, 06 Nov 1994 08:49:37 GMT"))));
    assert_eq!(parse_retry_after(b"Sunday, 06-Nov-94 08:49:37 GMT"), Ok(RetryAfter::Date(dt(b"Sun, 06 Nov 1994 08:49:37 GMT"))));
    assert_eq!(RetryAfter::Date(imf).format_into(&mut buf), Some("Wed, 21 Oct 2015 07:28:00 GMT"));
    assert_eq!(format!("{}", RetryAfter::Date(imf)), "Wed, 21 Oct 2015 07:28:00 GMT");
    assert_eq!(RetryAfter::Date(imf).format_into(&mut buf[..28]), None);

    // Invalid Retry-After values fail closed
    for bad in [b"".as_slice(), b"   ", b"+120", b"-5", b"18446744073709551616", b"99999999999999999999999", b"120s", b"12 34", b"not-a-date", b"Wed, 32 Oct 2015 07:28:00 GMT"] {
        assert_eq!(parse_retry_after(bad), Err(CondError::InvalidRetryAfter), "expected error for {:?}", core::str::from_utf8(bad));
    }
}
