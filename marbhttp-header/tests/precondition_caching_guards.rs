use marbhttp_header::{
    cond::{
        evaluate_preconditions, format_age_into, if_match, if_modified_since, if_none_match, if_range, if_unmodified_since, parse_age, parse_cache_control, parse_etag, parse_http_date, parse_vary, CacheControl,
        CondError, EntityTag, HttpDate, PreconditionResult, Preconditions, Vary,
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
