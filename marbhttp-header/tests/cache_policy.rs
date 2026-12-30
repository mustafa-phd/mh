//! RFC 9111 HTTP Cache Policy integration tests.

use marbhttp_header::cache::{
    calculate_age, calculate_freshness_lifetime, is_cacheable_method, is_heuristically_cacheable_status, is_understood_status, vary_matches, CacheOptions, CachePolicyMeta, CacheRequest, CacheResponse, ExpiresHeader,
    MAX_VARY_FIELDS,
};
use marbhttp_header::cond::{parse_cache_control, parse_http_date};

const T0: u64 = 1_445_412_480; // Wed, 21 Oct 2015 07:28:00 GMT
const DATE_T0: &[u8] = b"Wed, 21 Oct 2015 07:28:00 GMT";
const DATE_PLUS_10M: &[u8] = b"Wed, 21 Oct 2015 07:38:00 GMT";
const DATE_MINUS_1000S: &[u8] = b"Wed, 21 Oct 2015 07:11:20 GMT";

#[test]
fn no_std_core_status_and_method_helpers() {
    for st in [200, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414, 501] {
        assert!(is_heuristically_cacheable_status(st), "status {st} should be heuristically cacheable");
        assert!(is_understood_status(st), "status {st} should be understood");
    }
    for st in [302, 303, 307, 400, 403, 500, 503] {
        assert!(!is_heuristically_cacheable_status(st));
        assert!(is_understood_status(st));
    }
    for st in [100, 101, 103, 304, 599, 999] {
        assert!(!is_heuristically_cacheable_status(st));
        assert!(!is_understood_status(st));
    }
    assert!(is_cacheable_method(b"GET"));
    assert!(is_cacheable_method(b"HEAD"));
    assert!(!is_cacheable_method(b"POST"));
    assert!(!is_cacheable_method(b"PUT"));
    assert!(!is_cacheable_method(b"DELETE"));
    assert!(!is_cacheable_method(b"get"));
}

#[test]
fn no_std_core_age_and_freshness_calculation() {
    let date = parse_http_date(DATE_T0).unwrap();
    // Apparent age = (T0 + 10) - T0 = 10; response_delay = (T0 + 10) - (T0 + 6) = 4;
    // corrected_age_value = 3 + 4 = 7; corrected_initial_age = max(10, 7) = 10;
    // resident_time = (T0 + 40) - (T0 + 10) = 30; total = 40.
    assert_eq!(calculate_age(Some(date), 3, T0 + 6, T0 + 10, T0 + 40), 40);

    // Higher Age header dominates apparent age:
    // apparent_age = 2; response_delay = 5; corrected_age_value = 20 + 5 = 25; resident = 10 -> 35.
    assert_eq!(calculate_age(Some(date), 20, T0 - 3, T0 + 2, T0 + 12), 35);

    // Negative clock skew (Date in the future) clamps apparent_age to 0.
    assert_eq!(calculate_age(Some(date), 0, T0 - 20, T0 - 20, T0 - 15), 5);

    // Freshness precedence: s-maxage > max-age > Expires > heuristic
    let cc = parse_cache_control(b"max-age=60, s-maxage=300").unwrap();
    let exp = parse_http_date(DATE_PLUS_10M).unwrap();
    let lm = parse_http_date(DATE_MINUS_1000S).unwrap();
    assert_eq!(calculate_freshness_lifetime(cc, 200, Some(date), ExpiresHeader::Valid(exp), Some(lm), T0, &CacheOptions::shared()), 300);
    assert_eq!(calculate_freshness_lifetime(cc, 200, Some(date), ExpiresHeader::Valid(exp), Some(lm), T0, &CacheOptions::private()), 60);

    // Invalid Expires forces 0 lifetime even with Last-Modified
    let empty_cc = parse_cache_control(b"").unwrap();
    assert_eq!(calculate_freshness_lifetime(empty_cc, 200, Some(date), ExpiresHeader::Invalid, Some(lm), T0, &CacheOptions::shared()), 0);

    // Heuristic 10% of (Date - Last-Modified = 1000s) = 100s
    assert_eq!(calculate_freshness_lifetime(empty_cc, 200, Some(date), ExpiresHeader::Absent, Some(lm), T0, &CacheOptions::shared()), 100);
    // Capped by heuristic_max_age
    let capped_opts = CacheOptions::shared().with_heuristic_percent(50).with_heuristic_max_age(120);
    assert_eq!(calculate_freshness_lifetime(empty_cc, 200, Some(date), ExpiresHeader::Absent, Some(lm), T0, &capped_opts), 120);
}

#[test]
fn no_std_core_vary_matches_and_meta() {
    assert!(vary_matches(&[b"Accept-Encoding, Accept-Language"], &[(b"Accept-Encoding", b"gzip,  br"), (b"Accept-Language", b"en-US")], &[(b"accept-encoding", b"  gzip,\t br  "), (b"accept-language", b"en-US")],));
    // Multi-line header combining
    assert!(vary_matches(&[b"Accept-Encoding"], &[(b"Accept-Encoding", b"gzip"), (b"Accept-Encoding", b"br")], &[(b"accept-encoding", b"gzip, br")],));
    // Vary: * always rejects
    assert!(!vary_matches(&[b"*"], &[], &[]));
    assert!(!vary_matches(&[b"Accept-Encoding, *"], &[(b"Accept-Encoding", b"gzip")], &[(b"Accept-Encoding", b"gzip")]));
    // Absent vs present-empty does not match
    assert!(!vary_matches(&[b"Accept-Encoding"], &[], &[(b"Accept-Encoding", b"")]));
    // Both absent matches
    assert!(vary_matches(&[b"Accept-Encoding"], &[], &[]));
    // Exceeding MAX_VARY_FIELDS fails closed
    assert_eq!(MAX_VARY_FIELDS, 16);
    assert!(!vary_matches(&[b"x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17"], &[], &[],));

    let req = CacheRequest::new(b"GET", b"/v1/data", &[]);
    let resp = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=120")]);
    let meta = CachePolicyMeta::evaluate(&req, &resp, CacheOptions::shared(), T0, T0);
    assert!(meta.is_storable());
    assert_eq!(meta.freshness_lifetime(), 120);
    assert_eq!(meta.time_to_live(T0 + 50), 70);
    assert!(!meta.stale(T0 + 119));
    assert!(meta.stale(T0 + 120));
    assert!(meta.satisfies_freshness(parse_cache_control(b"").unwrap(), T0 + 100));
    assert!(!meta.satisfies_freshness(parse_cache_control(b"no-cache").unwrap(), T0 + 10));
}

#[cfg(feature = "alloc")]
mod owned_policy {
    use super::*;
    use marbhttp_header::cache::CachePolicy;

    const DATE_MINUS_100S: &[u8] = b"Wed, 21 Oct 2015 07:26:20 GMT";

    #[test]
    fn shared_vs_private_and_authorization_rules() {
        let req = CacheRequest::new(b"GET", b"/profile", &[]);
        let resp_private = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"private, max-age=60")]);

        // Shared cache rejects `private`; private cache stores it.
        let shared = CachePolicy::with_options(&req, &resp_private, CacheOptions::shared(), T0, T0);
        let priv_p = CachePolicy::with_options(&req, &resp_private, CacheOptions::private(), T0, T0);
        assert!(!shared.is_storable());
        assert!(priv_p.is_storable());
        assert!(priv_p.satisfies_without_revalidation(&req, T0 + 30));

        // Authorization in shared cache: rejected without public / must-revalidate / s-maxage.
        let auth_req = CacheRequest::new(b"GET", b"/secret", &[(b"Authorization", b"Bearer tok")]);
        let plain_resp = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"max-age=60")]);
        assert!(!CachePolicy::with_options(&auth_req, &plain_resp, CacheOptions::shared(), T0, T0).is_storable());
        assert!(CachePolicy::with_options(&auth_req, &plain_resp, CacheOptions::private(), T0, T0).is_storable());

        for cc in [b"public, max-age=60".as_slice(), b"must-revalidate, max-age=60", b"s-maxage=60"] {
            let hdrs = [(b"Date".as_slice(), DATE_T0), (b"Cache-Control", cc)];
            let r = CacheResponse::new(200, &hdrs);
            let p = CachePolicy::with_options(&auth_req, &r, CacheOptions::shared(), T0, T0);
            assert!(p.is_storable(), "shared cache with Authorization should store when CC={:?}", core::str::from_utf8(cc));
        }
    }

    #[test]
    fn methods_and_status_code_cacheability() {
        // Non-GET/HEAD methods are not storable.
        for method in [b"POST".as_slice(), b"PUT", b"DELETE", b"PATCH", b"OPTIONS"] {
            let req = CacheRequest::new(method, b"/items", &[]);
            let resp = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=60")]);
            assert!(!CachePolicy::new(&req, &resp, T0).is_storable());
        }

        // Stored GET satisfies HEAD, but stored HEAD does NOT satisfy GET.
        let get_req = CacheRequest::new(b"GET", b"/doc", &[(b"Host", b"example.com")]);
        let head_req = CacheRequest::new(b"HEAD", b"/doc", &[(b"Host", b"EXAMPLE.COM")]);
        let resp = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"max-age=60")]);

        let get_policy = CachePolicy::new(&get_req, &resp, T0);
        assert!(get_policy.matches_request(&get_req));
        assert!(get_policy.matches_request(&head_req));
        assert!(get_policy.satisfies_without_revalidation(&head_req, T0 + 10));

        let head_policy = CachePolicy::new(&head_req, &resp, T0);
        assert!(head_policy.matches_request(&head_req));
        assert!(!head_policy.matches_request(&get_req));

        // Heuristically cacheable status codes without explicit freshness are storable.
        for st in [200, 203, 204, 206, 300, 301, 404, 405, 410, 414, 501] {
            let r = CacheResponse::new(st, &[(b"Date", DATE_T0)]);
            assert!(CachePolicy::new(&get_req, &r, T0).is_storable(), "status {st} should be storable");
        }

        // 302/307/500 require explicit freshness or public.
        for st in [302, 307, 500] {
            let r_plain = CacheResponse::new(st, &[(b"Date", DATE_T0)]);
            assert!(!CachePolicy::new(&get_req, &r_plain, T0).is_storable());
            let r_exp = CacheResponse::new(st, &[(b"Date", DATE_T0), (b"Cache-Control", b"max-age=30")]);
            assert!(CachePolicy::new(&get_req, &r_exp, T0).is_storable());
        }

        // 1xx, 304, and unknown 599 are not storable even with max-age.
        for st in [100, 304, 599] {
            let r = CacheResponse::new(st, &[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=60")]);
            assert!(!CachePolicy::new(&get_req, &r, T0).is_storable());
        }
    }

    #[test]
    fn no_store_no_cache_pragma_and_immutable() {
        let req = CacheRequest::new(b"GET", b"/app.js", &[]);

        // Response no-store -> non-storable
        let r_ns = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"no-store, max-age=3600")]);
        assert!(!CachePolicy::new(&req, &r_ns, T0).is_storable());

        // Request no-store -> non-storable
        let req_ns = CacheRequest::new(b"GET", b"/app.js", &[(b"Cache-Control", b"no-store")]);
        let r_ok = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=3600")]);
        assert!(!CachePolicy::new(&req_ns, &r_ok, T0).is_storable());

        // Response no-cache -> storable, but always stale / requires revalidation
        let r_nc = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"no-cache, max-age=3600")]);
        let p_nc = CachePolicy::new(&req, &r_nc, T0);
        assert!(p_nc.is_storable());
        assert!(p_nc.stale(T0));
        assert_eq!(p_nc.time_to_live(T0), 0);
        assert!(!p_nc.satisfies_without_revalidation(&req, T0));

        // Request Pragma: no-cache honored when Cache-Control absent, ignored when Cache-Control present
        let p_ok = CachePolicy::new(&req, &r_ok, T0);
        let req_pragma = CacheRequest::new(b"GET", b"/app.js", &[(b"Pragma", b"no-cache")]);
        assert!(!p_ok.satisfies_without_revalidation(&req_pragma, T0 + 10));
        let req_pragma_with_cc = CacheRequest::new(b"GET", b"/app.js", &[(b"Pragma", b"no-cache"), (b"Cache-Control", b"max-age=600")]);
        assert!(p_ok.satisfies_without_revalidation(&req_pragma_with_cc, T0 + 10));

        // Immutable directive
        let r_imm = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=31536000, immutable")]);
        let p_imm = CachePolicy::new(&req, &r_imm, T0);
        assert!(p_imm.is_immutable());
        assert!(p_imm.satisfies_without_revalidation(&req, T0 + 86_400));
    }

    #[test]
    fn age_expires_request_directives_and_stale_extensions() {
        let req = CacheRequest::new(b"GET", b"/feed", &[]);
        // Date = T0, Age = 10, request_time = T0 + 2, response_time = T0 + 5 ->
        // apparent_age = 5, response_delay = 3, corrected_age_value = 13 -> initial_age = 13.
        let resp = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Age", b"10"), (b"Cache-Control", b"public, max-age=100, stale-while-revalidate=30, stale-if-error=60")]);
        let p = CachePolicy::with_options(&req, &resp, CacheOptions::shared(), T0 + 2, T0 + 5);
        assert_eq!(p.age(T0 + 5), 13);
        assert_eq!(p.age(T0 + 25), 33);
        assert_eq!(p.freshness_lifetime(), 100);
        assert_eq!(p.time_to_live(T0 + 25), 67);

        // Request max-age and min-fresh
        let req_ma = CacheRequest::new(b"GET", b"/feed", &[(b"Cache-Control", b"max-age=30")]);
        assert!(!p.satisfies_without_revalidation(&req_ma, T0 + 25)); // age 33 > 30
        assert!(p.satisfies_without_revalidation(&req_ma, T0 + 20)); // age 28 <= 30

        let req_ma0 = CacheRequest::new(b"GET", b"/feed", &[(b"Cache-Control", b"max-age=0")]);
        assert!(!p.satisfies_without_revalidation(&req_ma0, T0 + 5));

        let req_mf = CacheRequest::new(b"GET", b"/feed", &[(b"Cache-Control", b"min-fresh=70")]);
        assert!(!p.satisfies_without_revalidation(&req_mf, T0 + 25)); // ttl 67 < 70
        assert!(p.satisfies_without_revalidation(&req_mf, T0 + 20)); // ttl 72 >= 70

        // Stale at T0 + 92 (age = 13 + 87 = 100)
        assert!(p.stale(T0 + 92));
        assert!(p.stale_while_revalidate(T0 + 92)); // age 100 < 130
        assert!(p.stale_while_revalidate(T0 + 121)); // age 129 < 130
        assert!(!p.stale_while_revalidate(T0 + 122)); // age 130 >= 130

        assert!(p.stale_if_error(T0 + 151)); // age 159 < 160
        assert!(!p.stale_if_error(T0 + 152)); // age 160 >= 160
        assert!(p.satisfies_on_error(&req, T0 + 151));

        // Request max-stale (bounded & unbounded)
        let req_ms20 = CacheRequest::new(b"GET", b"/feed", &[(b"Cache-Control", b"max-stale=20")]);
        assert!(p.satisfies_without_revalidation(&req_ms20, T0 + 112)); // stale by 20 <= 20
        assert!(!p.satisfies_without_revalidation(&req_ms20, T0 + 113)); // stale by 21 > 20

        let req_ms_any = CacheRequest::new(b"GET", b"/feed", &[(b"Cache-Control", b"max-stale")]);
        assert!(p.satisfies_without_revalidation(&req_ms_any, T0 + 10_000));

        // must-revalidate and proxy-revalidate forbid max-stale and stale-while-revalidate
        let resp_mr = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"max-age=10, must-revalidate, stale-while-revalidate=60")]);
        let p_mr = CachePolicy::new(&req, &resp_mr, T0);
        assert!(!p_mr.satisfies_without_revalidation(&req_ms_any, T0 + 20));
        assert!(!p_mr.stale_while_revalidate(T0 + 20));

        let resp_pr = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"max-age=10, proxy-revalidate")]);
        let p_pr_shared = CachePolicy::with_options(&req, &resp_pr, CacheOptions::shared(), T0, T0);
        let p_pr_priv = CachePolicy::with_options(&req, &resp_pr, CacheOptions::private(), T0, T0);
        assert!(!p_pr_shared.satisfies_without_revalidation(&req_ms_any, T0 + 20));
        assert!(p_pr_priv.satisfies_without_revalidation(&req_ms_any, T0 + 20));

        // Expires header (valid and invalid)
        let resp_exp = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Expires", DATE_PLUS_10M)]);
        let p_exp = CachePolicy::new(&req, &resp_exp, T0);
        assert_eq!(p_exp.freshness_lifetime(), 600);

        let resp_exp0 = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Expires", b"0")]);
        let p_exp0 = CachePolicy::new(&req, &resp_exp0, T0);
        assert!(p_exp0.is_storable());
        assert_eq!(p_exp0.freshness_lifetime(), 0);
        assert!(p_exp0.stale(T0));
    }

    #[test]
    fn vary_target_matching_and_bounded_limits() {
        let req = CacheRequest::new(b"GET", b"/api/v1/items?sort=asc", &[(b"Host", b"api.example.com"), (b"Accept-Encoding", b"gzip,  br"), (b"Accept-Language", b"en-US"), (b"Accept-Language", b"fr")]);
        let resp = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"max-age=60"), (b"Vary", b"Accept-Encoding"), (b"Vary", b"accept-language, Accept-Encoding")]);
        let policy = CachePolicy::new(&req, &resp, T0);
        assert!(policy.is_storable());
        assert!(!policy.vary_any());

        // Normalized OWS, case-insensitive header names, combined multi-line values match!
        let matching_req = CacheRequest::new(b"GET", b"/api/v1/items?sort=asc", &[(b"host", b"API.EXAMPLE.COM"), (b"accept-encoding", b"  gzip,\tbr "), (b"ACCEPT-LANGUAGE", b"en-US, fr")]);
        assert!(policy.matches_request(&matching_req));
        assert!(policy.satisfies_without_revalidation(&matching_req, T0 + 10));

        // Different Vary header value -> no match
        let diff_enc = CacheRequest::new(b"GET", b"/api/v1/items?sort=asc", &[(b"Host", b"api.example.com"), (b"Accept-Encoding", b"gzip"), (b"Accept-Language", b"en-US, fr")]);
        assert!(!policy.matches_request(&diff_enc));

        // Different URI or Host -> no match
        let diff_uri = CacheRequest::new(b"GET", b"/api/v1/items?sort=desc", &[(b"Host", b"api.example.com"), (b"Accept-Encoding", b"gzip, br"), (b"Accept-Language", b"en-US, fr")]);
        assert!(!policy.matches_request(&diff_uri));

        // Vary: * never matches
        let resp_star = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"max-age=60"), (b"Vary", b"*")]);
        let p_star = CachePolicy::new(&req, &resp_star, T0);
        assert!(p_star.vary_any());
        assert!(!p_star.matches_request(&req));
        assert!(!p_star.satisfies_without_revalidation(&req, T0));

        // Bounded max_stored_bytes fails closed on oversized inputs
        let tiny_opts = CacheOptions::shared().with_max_stored_bytes(8);
        let p_capped = CachePolicy::with_options(&req, &resp, tiny_opts, T0, T0);
        assert!(!p_capped.is_storable());
    }

    #[test]
    fn conditional_revalidation_and_304_merging() {
        let req = CacheRequest::new(b"GET", b"/article", &[(b"Accept-Encoding", b"gzip")]);
        let resp = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Last-Modified", DATE_MINUS_100S), (b"ETag", b"\"v1\""), (b"Cache-Control", b"public, max-age=60"), (b"Vary", b"Accept-Encoding")]);
        let policy = CachePolicy::new(&req, &resp, T0);
        assert!(policy.can_revalidate());
        let rh = policy.revalidation_headers();
        assert_eq!(rh.if_none_match(), Some(b"\"v1\"".as_slice()));
        assert_eq!(rh.if_modified_since(), Some(DATE_MINUS_100S));
        assert_eq!(rh.if_modified_since_str(), Some("Wed, 21 Oct 2015 07:26:20 GMT"));
        assert!(!rh.is_empty());

        // Fallback to Date when Last-Modified is absent
        let resp_no_lm = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"max-age=60")]);
        let p_no_lm = CachePolicy::new(&req, &resp_no_lm, T0);
        assert_eq!(p_no_lm.revalidation_headers().if_none_match(), None);
        assert_eq!(p_no_lm.revalidation_headers().if_modified_since(), Some(DATE_T0));

        // 304 Not Modified at T0 + 100 refreshes lifetime, resets Age, preserves ETag & Vary
        let resp_304 = CacheResponse::new(304, &[(b"Date", DATE_PLUS_10M), (b"Cache-Control", b"public, max-age=120")]);
        let t1 = T0 + 600;
        let res = policy.revalidated_policy(&req, &resp_304, t1);
        assert!(!res.modified);
        assert!(res.policy.is_storable());
        assert_eq!(res.policy.age(t1), 0);
        assert_eq!(res.policy.freshness_lifetime(), 120);
        assert!(res.policy.satisfies_without_revalidation(&req, t1 + 60));
        assert_eq!(res.policy.etag(), Some(b"\"v1\"".as_slice()));
        // Stored Vary was preserved across 304
        let req_br = CacheRequest::new(b"GET", b"/article", &[(b"Accept-Encoding", b"br")]);
        assert!(!res.policy.matches_request(&req_br));

        // 304 with no-store makes merged policy non-storable
        let resp_304_ns = CacheResponse::new(304, &[(b"Cache-Control", b"no-store")]);
        let res_ns = policy.revalidated_policy(&req, &resp_304_ns, t1);
        assert!(!res_ns.modified);
        assert!(!res_ns.policy.is_storable());

        // 304 with mismatched ETag marks modified = true
        let resp_304_mismatch = CacheResponse::new(304, &[(b"ETag", b"\"v2\"")]);
        let res_mm = policy.revalidated_policy(&req, &resp_304_mismatch, t1);
        assert!(res_mm.modified);

        // 200 OK replaces the stored policy and sets modified = true
        let resp_200_new = CacheResponse::new(200, &[(b"Date", DATE_PLUS_10M), (b"ETag", b"\"v2\""), (b"Cache-Control", b"public, max-age=300")]);
        let res_new = policy.revalidated_policy(&req, &resp_200_new, t1);
        assert!(res_new.modified);
        assert!(res_new.policy.is_storable());
        assert_eq!(res_new.policy.etag(), Some(b"\"v2\"".as_slice()));
        assert_eq!(res_new.policy.freshness_lifetime(), 300);
        // New 200 had no Vary, so req_br now matches
        assert!(res_new.policy.matches_request(&req_br));
    }

    #[test]
    fn revalidation_304_fast_path_and_etag_vary_updates() {
        let req = CacheRequest::new(b"GET", b"/asset", &[(b"Host", b"cdn.example.com"), (b"Accept-Encoding", b"gzip, br"), (b"Accept-Language", b"en-US")]);
        let resp = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"ETag", b"\"v1\""), (b"Cache-Control", b"public, max-age=60"), (b"Vary", b"Accept-Encoding, Accept-Language")]);
        let policy = CachePolicy::new(&req, &resp, T0);
        assert!(policy.is_storable());

        // 1. 304 with identical ETag and no Vary -> fast path clones existing arena & Vary
        let t1 = T0 + 600;
        let resp_304_same = CacheResponse::new(304, &[(b"Date", DATE_PLUS_10M), (b"ETag", b"\"v1\""), (b"Cache-Control", b"public, max-age=180")]);
        let res_same = policy.revalidated_policy_at(&req, &resp_304_same, t1 - 2, t1);
        assert!(!res_same.modified);
        assert!(res_same.policy.is_storable());
        assert_eq!(res_same.policy.etag(), Some(b"\"v1\"".as_slice()));
        assert_eq!(res_same.policy.age(t1), 2); // response_delay = 2
        assert_eq!(res_same.policy.freshness_lifetime(), 180);
        assert!(res_same.policy.satisfies_without_revalidation(&req, t1 + 100));

        // 2. 304 with weak-matching ETag whose raw bytes changed ("v1" -> W/"v1")
        let resp_304_weak = CacheResponse::new(304, &[(b"Date", DATE_PLUS_10M), (b"ETag", b"W/\"v1\""), (b"Cache-Control", b"public, max-age=240")]);
        let res_weak = policy.revalidated_policy(&req, &resp_304_weak, t1);
        assert!(!res_weak.modified);
        assert!(res_weak.policy.is_storable());
        assert_eq!(res_weak.policy.etag(), Some(b"W/\"v1\"".as_slice()));
        assert_eq!(res_weak.policy.freshness_lifetime(), 240);
        assert!(res_weak.policy.matches_request(&req));

        // 3. 304 adding an ETag when original had none
        let resp_no_etag = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Last-Modified", DATE_MINUS_100S), (b"Cache-Control", b"max-age=60"), (b"Vary", b"Accept-Encoding")]);
        let p_no_etag = CachePolicy::new(&req, &resp_no_etag, T0);
        assert_eq!(p_no_etag.etag(), None);
        let res_added = p_no_etag.revalidated_policy(&req, &resp_304_same, t1);
        assert!(!res_added.modified);
        assert_eq!(res_added.policy.etag(), Some(b"\"v1\"".as_slice()));
        assert!(res_added.policy.matches_request(&req));

        // 4. 304 updating Vary to a new single field and to multiple fields
        let req_new_vary = CacheRequest::new(b"GET", b"/asset", &[(b"Host", b"cdn.example.com"), (b"Origin", b"https://app.example.com"), (b"Accept-Encoding", b"br")]);
        let resp_304_vary = CacheResponse::new(304, &[(b"Date", DATE_PLUS_10M), (b"Vary", b"Origin")]);
        let res_vary = policy.revalidated_policy(&req_new_vary, &resp_304_vary, t1);
        assert!(!res_vary.modified);
        assert!(res_vary.policy.is_storable());
        assert!(!res_vary.policy.vary_any());
        assert!(res_vary.policy.matches_request(&req_new_vary));
        assert!(!res_vary.policy.matches_request(&req)); // missing Origin

        let resp_304_multi_vary = CacheResponse::new(304, &[(b"Date", DATE_PLUS_10M), (b"Vary", b"Origin"), (b"Vary", b"Accept-Encoding, Origin")]);
        let res_mv = policy.revalidated_policy(&req_new_vary, &resp_304_multi_vary, t1);
        assert!(!res_mv.modified);
        assert!(res_mv.policy.is_storable());
        assert!(res_mv.policy.matches_request(&req_new_vary));

        // 5. 304 with Vary: * marks vary_any and never matches
        let resp_304_star = CacheResponse::new(304, &[(b"Date", DATE_PLUS_10M), (b"Vary", b"*")]);
        let res_star = policy.revalidated_policy(&req, &resp_304_star, t1);
        assert!(!res_star.modified);
        assert!(res_star.policy.vary_any());
        assert!(!res_star.policy.matches_request(&req));
    }

    #[test]
    fn single_pass_request_and_multi_field_vary_matching() {
        let req = CacheRequest::new(
            b"GET",
            b"/v2/search?q=rust",
            &[(b"Host", b"search.example.com"), (b"Accept-Encoding", b"gzip, br"), (b"Accept-Language", b"en-US"), (b"X-Region", b"us-west"), (b"X-Multi", b"a"), (b"X-Multi", b"b")],
        );
        let resp = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=100, stale-if-error=50"), (b"Vary", b"Accept-Encoding, Accept-Language"), (b"Vary", b"X-Region, X-Multi, X-Absent")]);
        let policy = CachePolicy::new(&req, &resp, T0);
        assert!(policy.is_storable());

        // Fast normalized slice match + multi-line match + absent Vary field match
        let hit_req =
            CacheRequest::new(b"GET", b"/v2/search?q=rust", &[(b"x-multi", b"a, b"), (b"accept-encoding", b"gzip, br"), (b"Host", b"SEARCH.EXAMPLE.COM"), (b"accept-language", b"  en-US "), (b"x-region", b"us-west")]);
        assert!(policy.matches_request(&hit_req));
        assert!(policy.satisfies_without_revalidation(&hit_req, T0 + 50));
        assert!(!policy.satisfies_without_revalidation(&hit_req, T0 + 100));
        assert!(policy.satisfies_on_error(&hit_req, T0 + 120));
        assert!(!policy.satisfies_on_error(&hit_req, T0 + 150));

        // Request Cache-Control max-age & Pragma combined with Vary in single pass
        let hit_with_cc = CacheRequest::new(
            b"GET",
            b"/v2/search?q=rust",
            &[
                (b"Host", b"search.example.com"),
                (b"Accept-Encoding", b"gzip,\t  br"),
                (b"Accept-Language", b"en-US"),
                (b"X-Region", b"us-west"),
                (b"X-Multi", b"a"),
                (b"X-Multi", b"b"),
                (b"Cache-Control", b"max-age=40, stale-if-error=200"),
            ],
        );
        assert!(policy.satisfies_without_revalidation(&hit_with_cc, T0 + 40));
        assert!(!policy.satisfies_without_revalidation(&hit_with_cc, T0 + 41));
        // Request stale-if-error=200 extends error window beyond response's 50
        assert!(policy.satisfies_on_error(&hit_with_cc, T0 + 250));
        assert!(!policy.satisfies_on_error(&hit_with_cc, T0 + 300));

        // Present X-Absent fails match even if empty
        let bad_absent = CacheRequest::new(
            b"GET",
            b"/v2/search?q=rust",
            &[(b"Host", b"search.example.com"), (b"Accept-Encoding", b"gzip, br"), (b"Accept-Language", b"en-US"), (b"X-Region", b"us-west"), (b"X-Multi", b"a, b"), (b"X-Absent", b"")],
        );
        assert!(!policy.matches_request(&bad_absent));

        // Non-storable response preserves metadata while failing match
        let ns_resp = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"no-store"), (b"ETag", b"\"ns\""), (b"Vary", b"*")]);
        let ns_policy = CachePolicy::new(&req, &ns_resp, T0);
        assert!(!ns_policy.is_storable());
        assert!(ns_policy.vary_any());
        assert_eq!(ns_policy.etag(), None);
        assert!(!ns_policy.matches_request(&req));
    }
}

#[test]
fn exhaustive_understood_status_matches_canonical_reason() {
    for status in 0u16..=999 {
        let expected = (200..=599).contains(&status) && status != 304 && marbhttp_header::StatusCode::from_u16(status).and_then(marbhttp_header::StatusCode::canonical_reason).is_some();
        assert_eq!(is_understood_status(status), expected, "mismatch for HTTP status code {status}");
    }
}

#[test]
fn precomputed_freshness_and_age_match_standalone_calculators() {
    let date = parse_http_date(DATE_T0).unwrap();
    let lm = parse_http_date(DATE_MINUS_1000S).unwrap();
    let exp = parse_http_date(DATE_PLUS_10M).unwrap();

    // Heuristic freshness with non-zero request/response delay and Age header
    let req = CacheRequest::new(b"GET", b"/static/logo.png", &[]);
    let resp = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Last-Modified", DATE_MINUS_1000S), (b"Age", b"15")]);
    let opts = CacheOptions::shared().with_heuristic_percent(10).with_heuristic_max_age(500);
    let req_t = T0 + 2;
    let resp_t = T0 + 7;
    let meta = CachePolicyMeta::evaluate(&req, &resp, opts, req_t, resp_t);
    assert!(meta.is_storable());

    let expected_lifetime = calculate_freshness_lifetime(parse_cache_control(b"").unwrap(), 200, Some(date), ExpiresHeader::Absent, Some(lm), resp_t, &opts);
    assert_eq!(meta.freshness_lifetime(), expected_lifetime);
    assert_eq!(meta.freshness_lifetime(), 100);

    for delta in [0u64, 1, 10, 79, 80, 100, 500] {
        let now = resp_t + delta;
        assert_eq!(meta.age(now), calculate_age(Some(date), 15, req_t, resp_t, now));
    }

    // Expires-based freshness
    let resp_exp = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Expires", DATE_PLUS_10M)]);
    let meta_exp = CachePolicyMeta::evaluate(&req, &resp_exp, CacheOptions::shared(), T0, T0);
    assert_eq!(meta_exp.freshness_lifetime(), calculate_freshness_lifetime(parse_cache_control(b"").unwrap(), 200, Some(date), ExpiresHeader::Valid(exp), None, T0, &CacheOptions::shared()));
    assert_eq!(meta_exp.freshness_lifetime(), 600);
    assert_eq!(meta_exp.time_to_live(T0 + 250), 350);
}

#[test]
fn expires_zero_not_overwritten_and_malformed_req_cc_pragma_fallback() {
    let req = CacheRequest::new(b"GET", b"/expires-order", &[]);
    // Earlier invalid `Expires: 0` followed by valid future `Expires` must stay expired (RFC 9111 §5.3).
    let resp_invalid_first = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Expires", b"0"), (b"Expires", DATE_PLUS_10M)]);
    let meta_inv = CachePolicyMeta::evaluate(&req, &resp_invalid_first, CacheOptions::shared(), T0, T0);
    assert!(meta_inv.is_storable());
    assert_eq!(meta_inv.expires(), None);
    assert_eq!(meta_inv.freshness_lifetime(), 0);
    assert!(meta_inv.stale(T0));

    // Later invalid `Expires: 0` after a valid `Expires` also forces already-expired.
    let resp_invalid_second = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Expires", DATE_PLUS_10M), (b"Expires", b"0")]);
    let meta_inv2 = CachePolicyMeta::evaluate(&req, &resp_invalid_second, CacheOptions::shared(), T0, T0);
    assert!(meta_inv2.is_storable());
    assert_eq!(meta_inv2.expires(), None);
    assert_eq!(meta_inv2.freshness_lifetime(), 0);

    // CacheOptions builders and getters (including >100 clamping).
    let opts = CacheOptions::new().with_shared(false).with_heuristic_percent(150).with_heuristic_max_age(900).with_max_stored_bytes(4096);
    assert_eq!(opts, CacheOptions::default().with_shared(false).with_heuristic_percent(100).with_heuristic_max_age(900).with_max_stored_bytes(4096));

    // CachePolicyMeta getters & stale extensions coverage.
    let date = parse_http_date(DATE_T0).unwrap();
    let lm = parse_http_date(DATE_MINUS_1000S).unwrap();
    let exp = parse_http_date(DATE_PLUS_10M).unwrap();
    let resp_full = CacheResponse::new(
        200,
        &[(b"Date", DATE_T0), (b"Last-Modified", DATE_MINUS_1000S), (b"Expires", DATE_PLUS_10M), (b"Cache-Control", b"public, max-age=60, immutable, stale-while-revalidate=30, stale-if-error=120"), (b"Vary", b"*")],
    );
    let meta = CachePolicyMeta::evaluate(&req, &resp_full, opts, T0, T0);
    assert_eq!(meta.options(), opts);
    assert_eq!(meta.status(), 200);
    assert_eq!(meta.date(), Some(date));
    assert_eq!(meta.last_modified(), Some(lm));
    assert_eq!(meta.expires(), Some(exp));
    assert!(meta.response_cache_control().public());
    assert!(meta.vary_any());
    assert!(meta.is_immutable());
    assert!(meta.stale_while_revalidate(T0 + 70));
    assert!(!meta.stale_while_revalidate(T0 + 90));
    assert!(meta.stale_if_error(T0 + 170));
    assert!(!meta.stale_if_error(T0 + 180));
    assert!(meta.stale_if_error_with_request(parse_cache_control(b"stale-if-error=300").unwrap(), T0 + 300));
    assert!(!meta.stale_if_error_with_request(parse_cache_control(b"stale-if-error=300").unwrap(), T0 + 360));
}

#[cfg(feature = "alloc")]
#[test]
fn revalidated_policy_at_rfc9111_edge_cases_and_full_api() {
    use marbhttp_header::cache::CachePolicy;

    let req = CacheRequest::new(b"GET", b"/article", &[(b"Accept-Encoding", b"gzip")]);
    let date_t0 = parse_http_date(DATE_T0).unwrap();
    let date_t1 = parse_http_date(DATE_PLUS_10M).unwrap();
    let date_lm = parse_http_date(DATE_MINUS_1000S).unwrap();

    // 1. Non-storable cached response must NEVER be resurrected by a 304.
    let resp_ns = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"no-store")]);
    let ns_policy = CachePolicy::new(&req, &resp_ns, T0);
    assert!(!ns_policy.is_storable());
    let resp_304_pub = CacheResponse::new(304, &[(b"Date", DATE_PLUS_10M), (b"Cache-Control", b"public, max-age=3600")]);
    let res_still_ns = ns_policy.revalidated_policy_at(&req, &resp_304_pub, T0 + 598, T0 + 600);
    assert!(!res_still_ns.modified);
    assert!(!res_still_ns.policy.is_storable());
    assert!(!res_still_ns.policy.satisfies_without_revalidation(&req, T0 + 600));

    // A full 200 OK replacement on a non-storable policy creates a fresh storable policy.
    let resp_200 = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Last-Modified", DATE_MINUS_1000S), (b"Expires", DATE_PLUS_10M), (b"Cache-Control", b"public, max-age=60")]);
    let res_replaced = ns_policy.revalidated_policy_at(&req, &resp_200, T0, T0);
    assert!(res_replaced.modified);
    assert!(res_replaced.policy.is_storable());
    let policy = res_replaced.policy;

    // Verify all CachePolicy getter delegations.
    assert_eq!(policy.meta().status(), 200);
    assert_eq!(policy.options(), CacheOptions::shared());
    assert_eq!(policy.status(), 200);
    assert!(policy.response_cache_control().public());
    assert_eq!(policy.date(), Some(date_t0));
    assert_eq!(policy.last_modified(), Some(date_lm));
    assert_eq!(policy.expires(), Some(date_t1));
    assert!(policy.can_revalidate());

    // 2. 304 omitting `Date` preserves stored `Date` (RFC 9111 §3.2) and keeps Expires/heuristic accurate.
    let resp_304_no_date = CacheResponse::new(304, &[(b"Cache-Control", b"public, max-age=180")]);
    let t1 = T0 + 120;
    let res_keep_date = policy.revalidated_policy_at(&req, &resp_304_no_date, t1 - 2, t1);
    assert!(!res_keep_date.modified);
    assert!(res_keep_date.policy.is_storable());
    assert_eq!(res_keep_date.policy.date(), Some(date_t0));
    assert_eq!(res_keep_date.policy.age(t1), 2); // response_delay = 2, not (t1 - T0)
    assert_eq!(res_keep_date.policy.freshness_lifetime(), 180);
    assert!(res_keep_date.policy.satisfies_without_revalidation(&req, t1 + 100));

    // When stored response only had Date (no ETag/Last-Modified), 304 omitting Date preserves Date for revalidation_headers.
    let resp_date_only = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Expires", DATE_PLUS_10M)]);
    let p_date_only = CachePolicy::new(&req, &resp_date_only, T0);
    let resp_304_empty = CacheResponse::new(304, &[]);
    let res_preserved = p_date_only.revalidated_policy_at(&req, &resp_304_empty, t1, t1);
    assert!(!res_preserved.modified);
    assert!(res_preserved.policy.is_storable());
    assert_eq!(res_preserved.policy.date(), Some(date_t0));
    assert_eq!(res_preserved.policy.freshness_lifetime(), 600);
    assert_eq!(res_preserved.policy.revalidation_headers().if_modified_since(), Some(DATE_T0));

    // 3. 304 updating Expires, Last-Modified, and Age updates freshness & validators accurately.
    let resp_304_upd = CacheResponse::new(304, &[(b"Date", DATE_PLUS_10M), (b"Last-Modified", DATE_T0), (b"Expires", b"0"), (b"Age", b"5")]);
    let res_upd = p_date_only.revalidated_policy_at(&req, &resp_304_upd, T0 + 599, T0 + 600);
    assert!(!res_upd.modified);
    assert!(res_upd.policy.is_storable());
    assert_eq!(res_upd.policy.date(), Some(date_t1));
    assert_eq!(res_upd.policy.last_modified(), Some(date_t0));
    assert_eq!(res_upd.policy.expires(), None);
    assert_eq!(res_upd.policy.freshness_lifetime(), 0);
    assert_eq!(res_upd.policy.age(T0 + 600), 6); // Age(5) + delay(1)

    // 4. Policy without any validators has can_revalidate() == false and empty RevalidationHeaders.
    let resp_no_val = CacheResponse::new(200, &[(b"Cache-Control", b"public, max-age=60")]);
    let p_no_val = CachePolicy::new(&req, &resp_no_val, T0);
    assert!(!p_no_val.can_revalidate());
    assert!(p_no_val.revalidation_headers().is_empty());

    // 5. Malformed request Cache-Control must NOT suppress Pragma: no-cache fallback (RFC 9111 §5.4).
    assert_eq!(parse_cache_control(b"max-age=\"unterminated"), Err(marbhttp_header::cond::CondError::InvalidCacheControl));
    assert_eq!(parse_cache_control(b"=bad"), Err(marbhttp_header::cond::CondError::InvalidCacheControl));
    let req_bad_cc_before = CacheRequest::new(b"GET", b"/article", &[(b"Cache-Control", b"max-age=\"unterminated"), (b"Pragma", b"no-cache")]);
    let req_bad_cc_after = CacheRequest::new(b"GET", b"/article", &[(b"Pragma", b"no-cache"), (b"Cache-Control", b"=bad")]);
    assert!(!policy.satisfies_without_revalidation(&req_bad_cc_before, T0 + 10));
    assert!(!policy.satisfies_without_revalidation(&req_bad_cc_after, T0 + 10));

    // Same check when the policy has Vary headers (exercises the Vary loop in match_request_inner).
    let resp_vary = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=60"), (b"Vary", b"Accept-Encoding")]);
    let p_vary = CachePolicy::new(&req, &resp_vary, T0);
    let req_vary_bad_cc = CacheRequest::new(b"GET", b"/article", &[(b"Accept-Encoding", b"gzip"), (b"Cache-Control", b"=bad"), (b"Pragma", b"no-cache")]);
    assert!(!p_vary.satisfies_without_revalidation(&req_vary_bad_cc, T0 + 10));
}

#[test]
fn workspace_reexports_smoke() {
    use marbhttp_header::{
        altsvc::AltSvc, csp::ContentSecurityPolicy, digest::ContentDigest, trace_context::Traceparent, AcceptRanges, AccessControlAllowCredentials, AccessControlExposeHeaders, AccessControlMaxAge, Connection,
        ContentLength, Expires, Host, IfModifiedSince, IfUnmodifiedSince, LastModified, Location, MaxForwards, ProxyAuthorization, Referer, Server, TransferEncoding, TypedHeader, UserAgent,
    };

    assert_eq!(AltSvc::parse(b"h3=\":443\"; ma=3600").unwrap().iter().count(), 1);
    assert_eq!(ContentSecurityPolicy::parse(b"default-src 'self'").unwrap().first_policy().directives().count(), 1);
    assert_eq!(ContentDigest::parse(b"sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:").unwrap().iter().count(), 1);
    assert_eq!(Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap().trace_flags, 1);

    assert_eq!(AcceptRanges::decode(b"bytes").unwrap().as_bytes(), b"bytes");
    assert_eq!(AccessControlAllowCredentials::decode(b"true").unwrap(), AccessControlAllowCredentials(true));
    assert_eq!(AccessControlExposeHeaders::decode(b"X-Req-Id").unwrap().0.iter().count(), 1);
    assert_eq!(AccessControlMaxAge::decode(b"600").unwrap().0, 600);
    assert!(Connection::decode(b"keep-alive").unwrap().has_keep_alive());
    assert_eq!(ContentLength::decode(b"123").unwrap().0, 123);
    assert_eq!(Expires::decode(DATE_T0).unwrap().0, parse_http_date(DATE_T0).unwrap());
    assert_eq!(Host::decode(b"example.com").unwrap().as_bytes(), b"example.com");
    assert_eq!(IfModifiedSince::decode(DATE_T0).unwrap().0, parse_http_date(DATE_T0).unwrap());
    assert_eq!(IfUnmodifiedSince::decode(DATE_T0).unwrap().0, parse_http_date(DATE_T0).unwrap());
    assert_eq!(LastModified::decode(DATE_T0).unwrap().0, parse_http_date(DATE_T0).unwrap());
    assert_eq!(Location::decode(b"/next").unwrap().as_bytes(), b"/next");
    assert_eq!(MaxForwards::decode(b"5").unwrap().0, 5);
    assert!(ProxyAuthorization::decode(b"Basic dXNlcjpwYXNz").is_ok());
    assert_eq!(Referer::decode(b"https://example.com/").unwrap().as_bytes(), b"https://example.com/");
    assert_eq!(Server::decode(b"marb/1.0").unwrap().as_bytes(), b"marb/1.0");
    assert_eq!(TransferEncoding::decode(b"chunked").unwrap().lines(), &[b"chunked".as_slice()]);
    assert_eq!(UserAgent::decode(b"curl/8.0").unwrap().as_bytes(), b"curl/8.0");

    #[cfg(feature = "alloc")]
    {
        let mut map = marbhttp_header::HeaderMap::new();
        map.insert(b"X-Test", b"1").unwrap();
        let iter: marbhttp_header::HeaderMapIntoIter = map.into_iter();
        assert_eq!(iter.count(), 1);
    }
}
