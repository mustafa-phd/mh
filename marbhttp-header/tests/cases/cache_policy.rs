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

fn get<'a>(uri: &'a [u8], hdrs: &'a [(&'a [u8], &'a [u8])]) -> CacheRequest<'a> {
    CacheRequest::new(b"GET", uri, hdrs)
}

fn resp200<'a>(hdrs: &'a [(&'a [u8], &'a [u8])]) -> CacheResponse<'a> {
    CacheResponse::new(200, hdrs)
}

#[cfg(feature = "alloc")]
fn resp304<'a>(hdrs: &'a [(&'a [u8], &'a [u8])]) -> CacheResponse<'a> {
    CacheResponse::new(304, hdrs)
}

#[test]
fn no_std_core_status_and_method_helpers() {
    for (codes, heur, under) in [(&[200u16, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414, 501][..], true, true), (&[302, 303, 307, 400, 403, 500, 503], false, true), (&[100, 101, 103, 304, 599, 999], false, false)] {
        for &st in codes {
            assert_eq!((is_heuristically_cacheable_status(st), is_understood_status(st)), (heur, under), "status {st}");
        }
    }
    for (m, exp) in [(b"GET".as_slice(), true), (b"HEAD", true), (b"POST", false), (b"PUT", false), (b"DELETE", false), (b"get", false)] {
        assert_eq!(is_cacheable_method(m), exp);
    }
}

#[test]
fn no_std_core_age_and_freshness_calculation() {
    let (date, exp, lm) = (parse_http_date(DATE_T0).unwrap(), parse_http_date(DATE_PLUS_10M).unwrap(), parse_http_date(DATE_MINUS_1000S).unwrap());
    for (age, rt, rs, now, want) in [(3, T0 + 6, T0 + 10, T0 + 40, 40), (20, T0 - 3, T0 + 2, T0 + 12, 35), (0, T0 - 20, T0 - 20, T0 - 15, 5)] {
        assert_eq!(calculate_age(Some(date), age, rt, rs, now), want);
    }
    let cc = parse_cache_control(b"max-age=60, s-maxage=300").unwrap();
    let empty = parse_cache_control(b"").unwrap();
    let capped = CacheOptions::shared().with_heuristic_percent(50).with_heuristic_max_age(120);
    for (c, ex, opts, want) in [
        (cc, ExpiresHeader::Valid(exp), CacheOptions::shared(), 300),
        (cc, ExpiresHeader::Valid(exp), CacheOptions::private(), 60),
        (empty, ExpiresHeader::Invalid, CacheOptions::shared(), 0),
        (empty, ExpiresHeader::Absent, CacheOptions::shared(), 100),
        (empty, ExpiresHeader::Absent, capped, 120),
    ] {
        assert_eq!(calculate_freshness_lifetime(c, 200, Some(date), ex, Some(lm), T0, &opts), want);
    }
}

#[test]
fn no_std_core_vary_matches_and_meta() {
    assert_eq!(MAX_VARY_FIELDS, 16);
    for (vary, stored, req_h, exp) in [
        (
            &[b"Accept-Encoding, Accept-Language".as_slice()][..],
            &[(b"Accept-Encoding".as_slice(), b"gzip,  br".as_slice()), (b"Accept-Language", b"en-US")][..],
            &[(b"accept-encoding".as_slice(), b"  gzip,\t br  ".as_slice()), (b"accept-language", b"en-US")][..],
            true,
        ),
        (&[b"Accept-Encoding"], &[(b"Accept-Encoding", b"gzip"), (b"Accept-Encoding", b"br")], &[(b"accept-encoding", b"gzip, br")], true),
        (&[b"*"], &[], &[], false),
        (&[b"Accept-Encoding, *"], &[(b"Accept-Encoding", b"gzip")], &[(b"Accept-Encoding", b"gzip")], false),
        (&[b"Accept-Encoding"], &[], &[(b"Accept-Encoding", b"")], false),
        (&[b"Accept-Encoding"], &[], &[], true),
        (&[b"x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17"], &[], &[], false),
    ] {
        assert_eq!(vary_matches(vary, stored, req_h), exp);
    }

    let req = get(b"/v1/data", &[]);
    let resp = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=120")]);
    let meta = CachePolicyMeta::evaluate(&req, &resp, CacheOptions::shared(), T0, T0);
    assert!(meta.is_storable() && !meta.stale(T0 + 119) && meta.stale(T0 + 120));
    assert_eq!((meta.freshness_lifetime(), meta.time_to_live(T0 + 50)), (120, 70));
    assert!(meta.satisfies_freshness(parse_cache_control(b"").unwrap(), T0 + 100));
    assert!(!meta.satisfies_freshness(parse_cache_control(b"no-cache").unwrap(), T0 + 10));
}

#[cfg(feature = "alloc")]
mod owned_policy {
    use super::*;
    use marbhttp_header::cache::CachePolicy;

    const DATE_MINUS_100S: &[u8] = b"Wed, 21 Oct 2015 07:26:20 GMT";

    fn policy200(req: &CacheRequest<'_>, hdrs: &[(&[u8], &[u8])]) -> CachePolicy {
        CachePolicy::new(req, &resp200(hdrs), T0)
    }

    #[test]
    fn shared_vs_private_and_authorization_rules() {
        let req = get(b"/profile", &[]);
        let resp_private = resp200(&[(b"Date", DATE_T0), (b"Cache-Control", b"private, max-age=60")]);
        let shared = CachePolicy::with_options(&req, &resp_private, CacheOptions::shared(), T0, T0);
        let priv_p = CachePolicy::with_options(&req, &resp_private, CacheOptions::private(), T0, T0);
        assert!(!shared.is_storable() && priv_p.is_storable() && priv_p.satisfies_without_revalidation(&req, T0 + 30));

        let auth_req = get(b"/secret", &[(b"Authorization", b"Bearer tok")]);
        let plain_resp = resp200(&[(b"Date", DATE_T0), (b"Cache-Control", b"max-age=60")]);
        assert!(!CachePolicy::with_options(&auth_req, &plain_resp, CacheOptions::shared(), T0, T0).is_storable());
        assert!(CachePolicy::with_options(&auth_req, &plain_resp, CacheOptions::private(), T0, T0).is_storable());

        for cc in [b"public, max-age=60".as_slice(), b"must-revalidate, max-age=60", b"s-maxage=60"] {
            assert!(CachePolicy::with_options(&auth_req, &resp200(&[(b"Date", DATE_T0), (b"Cache-Control", cc)]), CacheOptions::shared(), T0, T0).is_storable());
        }
    }

    #[test]
    fn methods_and_status_code_cacheability() {
        let pub_resp = resp200(&[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=60")]);
        for method in [b"POST".as_slice(), b"PUT", b"DELETE", b"PATCH", b"OPTIONS"] {
            assert!(!CachePolicy::new(&CacheRequest::new(method, b"/items", &[]), &pub_resp, T0).is_storable());
        }

        let get_req = get(b"/doc", &[(b"Host", b"example.com")]);
        let head_req = CacheRequest::new(b"HEAD", b"/doc", &[(b"Host", b"EXAMPLE.COM")]);
        let resp = resp200(&[(b"Date", DATE_T0), (b"Cache-Control", b"max-age=60")]);
        let (get_policy, head_policy) = (CachePolicy::new(&get_req, &resp, T0), CachePolicy::new(&head_req, &resp, T0));
        assert!(get_policy.matches_request(&get_req) && get_policy.matches_request(&head_req) && get_policy.satisfies_without_revalidation(&head_req, T0 + 10));
        assert!(head_policy.matches_request(&head_req) && !head_policy.matches_request(&get_req));

        for st in [200, 203, 204, 206, 300, 301, 404, 405, 410, 414, 501] {
            assert!(CachePolicy::new(&get_req, &CacheResponse::new(st, &[(b"Date", DATE_T0)]), T0).is_storable());
        }
        for st in [302, 307, 500] {
            assert!(!CachePolicy::new(&get_req, &CacheResponse::new(st, &[(b"Date", DATE_T0)]), T0).is_storable());
            assert!(CachePolicy::new(&get_req, &CacheResponse::new(st, &[(b"Date", DATE_T0), (b"Cache-Control", b"max-age=30")]), T0).is_storable());
        }
        for st in [100, 304, 599] {
            assert!(!CachePolicy::new(&get_req, &CacheResponse::new(st, &[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=60")]), T0).is_storable());
        }
    }

    #[test]
    fn no_store_no_cache_pragma_and_immutable() {
        let req = get(b"/app.js", &[]);
        let r_ok = resp200(&[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=3600")]);
        assert!(!policy200(&req, &[(b"Date", DATE_T0), (b"Cache-Control", b"no-store, max-age=3600")]).is_storable());
        assert!(!CachePolicy::new(&get(b"/app.js", &[(b"Cache-Control", b"no-store")]), &r_ok, T0).is_storable());

        let p_nc = policy200(&req, &[(b"Date", DATE_T0), (b"Cache-Control", b"no-cache, max-age=3600")]);
        assert!(p_nc.is_storable() && p_nc.stale(T0) && p_nc.time_to_live(T0) == 0 && !p_nc.satisfies_without_revalidation(&req, T0));

        let p_ok = CachePolicy::new(&req, &r_ok, T0);
        assert!(!p_ok.satisfies_without_revalidation(&get(b"/app.js", &[(b"Pragma", b"no-cache")]), T0 + 10));
        assert!(p_ok.satisfies_without_revalidation(&get(b"/app.js", &[(b"Pragma", b"no-cache"), (b"Cache-Control", b"max-age=600")]), T0 + 10));

        let p_imm = policy200(&req, &[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=31536000, immutable")]);
        assert!(p_imm.is_immutable() && p_imm.satisfies_without_revalidation(&req, T0 + 86_400));
    }

    #[test]
    fn age_expires_request_directives_and_stale_extensions() {
        let req = get(b"/feed", &[]);
        let resp = resp200(&[(b"Date", DATE_T0), (b"Age", b"10"), (b"Cache-Control", b"public, max-age=100, stale-while-revalidate=30, stale-if-error=60")]);
        let p = CachePolicy::with_options(&req, &resp, CacheOptions::shared(), T0 + 2, T0 + 5);
        assert_eq!((p.age(T0 + 5), p.age(T0 + 25), p.freshness_lifetime(), p.time_to_live(T0 + 25)), (13, 33, 100, 67));

        for (cc, t, want) in [
            (b"max-age=30".as_slice(), T0 + 25, false),
            (b"max-age=30", T0 + 20, true),
            (b"max-age=0", T0 + 5, false),
            (b"min-fresh=70", T0 + 25, false),
            (b"min-fresh=70", T0 + 20, true),
            (b"max-stale=20", T0 + 112, true),
            (b"max-stale=20", T0 + 113, false),
            (b"max-stale", T0 + 10_000, true),
        ] {
            assert_eq!(p.satisfies_without_revalidation(&get(b"/feed", &[(b"Cache-Control", cc)]), t), want);
        }

        assert!(p.stale(T0 + 92) && p.stale_while_revalidate(T0 + 92) && p.stale_while_revalidate(T0 + 121) && !p.stale_while_revalidate(T0 + 122));
        assert!(p.stale_if_error(T0 + 151) && !p.stale_if_error(T0 + 152) && p.satisfies_on_error(&req, T0 + 151));

        let req_ms_any = get(b"/feed", &[(b"Cache-Control", b"max-stale")]);
        let p_mr = policy200(&req, &[(b"Date", DATE_T0), (b"Cache-Control", b"max-age=10, must-revalidate, stale-while-revalidate=60")]);
        assert!(!p_mr.satisfies_without_revalidation(&req_ms_any, T0 + 20) && !p_mr.stale_while_revalidate(T0 + 20));

        let resp_pr = resp200(&[(b"Date", DATE_T0), (b"Cache-Control", b"max-age=10, proxy-revalidate")]);
        assert!(!CachePolicy::with_options(&req, &resp_pr, CacheOptions::shared(), T0, T0).satisfies_without_revalidation(&req_ms_any, T0 + 20));
        assert!(CachePolicy::with_options(&req, &resp_pr, CacheOptions::private(), T0, T0).satisfies_without_revalidation(&req_ms_any, T0 + 20));

        assert_eq!(policy200(&req, &[(b"Date", DATE_T0), (b"Expires", DATE_PLUS_10M)]).freshness_lifetime(), 600);
        let p_exp0 = policy200(&req, &[(b"Date", DATE_T0), (b"Expires", b"0")]);
        assert!(p_exp0.is_storable() && p_exp0.freshness_lifetime() == 0 && p_exp0.stale(T0));
    }

    #[test]
    fn vary_target_matching_and_bounded_limits() {
        let req = get(b"/api/v1/items?sort=asc", &[(b"Host", b"api.example.com"), (b"Accept-Encoding", b"gzip,  br"), (b"Accept-Language", b"en-US"), (b"Accept-Language", b"fr")]);
        let resp = resp200(&[(b"Date", DATE_T0), (b"Cache-Control", b"max-age=60"), (b"Vary", b"Accept-Encoding"), (b"Vary", b"accept-language, Accept-Encoding")]);
        let policy = CachePolicy::new(&req, &resp, T0);
        assert!(policy.is_storable() && !policy.vary_any());

        let matching_req = get(b"/api/v1/items?sort=asc", &[(b"host", b"API.EXAMPLE.COM"), (b"accept-encoding", b"  gzip,\tbr "), (b"ACCEPT-LANGUAGE", b"en-US, fr")]);
        assert!(policy.matches_request(&matching_req) && policy.satisfies_without_revalidation(&matching_req, T0 + 10));
        assert!(!policy.matches_request(&get(b"/api/v1/items?sort=asc", &[(b"Host", b"api.example.com"), (b"Accept-Encoding", b"gzip"), (b"Accept-Language", b"en-US, fr")])));
        assert!(!policy.matches_request(&get(b"/api/v1/items?sort=desc", &[(b"Host", b"api.example.com"), (b"Accept-Encoding", b"gzip, br"), (b"Accept-Language", b"en-US, fr")])));

        let p_star = policy200(&req, &[(b"Date", DATE_T0), (b"Cache-Control", b"max-age=60"), (b"Vary", b"*")]);
        assert!(p_star.vary_any() && !p_star.matches_request(&req) && !p_star.satisfies_without_revalidation(&req, T0));
        assert!(!CachePolicy::with_options(&req, &resp, CacheOptions::shared().with_max_stored_bytes(8), T0, T0).is_storable());
    }

    #[test]
    fn conditional_revalidation_and_304_merging() {
        let req = get(b"/article", &[(b"Accept-Encoding", b"gzip")]);
        let policy = policy200(&req, &[(b"Date", DATE_T0), (b"Last-Modified", DATE_MINUS_100S), (b"ETag", b"\"v1\""), (b"Cache-Control", b"public, max-age=60"), (b"Vary", b"Accept-Encoding")]);
        let rh = policy.revalidation_headers();
        assert!(policy.can_revalidate() && !rh.is_empty());
        assert_eq!((rh.if_none_match(), rh.if_modified_since(), rh.if_modified_since_str()), (Some(b"\"v1\"".as_slice()), Some(DATE_MINUS_100S), Some("Wed, 21 Oct 2015 07:26:20 GMT")));

        let p_no_lm = policy200(&req, &[(b"Date", DATE_T0), (b"Cache-Control", b"max-age=60")]);
        assert_eq!((p_no_lm.revalidation_headers().if_none_match(), p_no_lm.revalidation_headers().if_modified_since()), (None, Some(DATE_T0)));

        let t1 = T0 + 600;
        let res = policy.revalidated_policy(&req, &resp304(&[(b"Date", DATE_PLUS_10M), (b"Cache-Control", b"public, max-age=120")]), t1);
        let req_br = get(b"/article", &[(b"Accept-Encoding", b"br")]);
        assert!(!res.modified && res.policy.is_storable() && res.policy.satisfies_without_revalidation(&req, t1 + 60) && !res.policy.matches_request(&req_br));
        assert_eq!((res.policy.age(t1), res.policy.freshness_lifetime(), res.policy.etag()), (0, 120, Some(b"\"v1\"".as_slice())));

        let res_ns = policy.revalidated_policy(&req, &resp304(&[(b"Cache-Control", b"no-store")]), t1);
        assert!(!res_ns.modified && !res_ns.policy.is_storable());
        assert!(policy.revalidated_policy(&req, &resp304(&[(b"ETag", b"\"v2\"")]), t1).modified);

        let res_new = policy.revalidated_policy(&req, &resp200(&[(b"Date", DATE_PLUS_10M), (b"ETag", b"\"v2\""), (b"Cache-Control", b"public, max-age=300")]), t1);
        assert!(res_new.modified && res_new.policy.is_storable() && res_new.policy.matches_request(&req_br));
        assert_eq!((res_new.policy.etag(), res_new.policy.freshness_lifetime()), (Some(b"\"v2\"".as_slice()), 300));
    }

    #[test]
    fn revalidation_304_fast_path_and_etag_vary_updates() {
        let req = get(b"/asset", &[(b"Host", b"cdn.example.com"), (b"Accept-Encoding", b"gzip, br"), (b"Accept-Language", b"en-US")]);
        let policy = policy200(&req, &[(b"Date", DATE_T0), (b"ETag", b"\"v1\""), (b"Cache-Control", b"public, max-age=60"), (b"Vary", b"Accept-Encoding, Accept-Language")]);
        let t1 = T0 + 600;
        let resp_304_same = resp304(&[(b"Date", DATE_PLUS_10M), (b"ETag", b"\"v1\""), (b"Cache-Control", b"public, max-age=180")]);

        let res_same = policy.revalidated_policy_at(&req, &resp_304_same, t1 - 2, t1);
        assert!(!res_same.modified && res_same.policy.is_storable() && res_same.policy.satisfies_without_revalidation(&req, t1 + 100));
        assert_eq!((res_same.policy.etag(), res_same.policy.age(t1), res_same.policy.freshness_lifetime()), (Some(b"\"v1\"".as_slice()), 2, 180));

        let res_weak = policy.revalidated_policy(&req, &resp304(&[(b"Date", DATE_PLUS_10M), (b"ETag", b"W/\"v1\""), (b"Cache-Control", b"public, max-age=240")]), t1);
        assert!(!res_weak.modified && res_weak.policy.is_storable() && res_weak.policy.matches_request(&req));
        assert_eq!((res_weak.policy.etag(), res_weak.policy.freshness_lifetime()), (Some(b"W/\"v1\"".as_slice()), 240));

        let p_no_etag = policy200(&req, &[(b"Date", DATE_T0), (b"Last-Modified", DATE_MINUS_100S), (b"Cache-Control", b"max-age=60"), (b"Vary", b"Accept-Encoding")]);
        let res_added = p_no_etag.revalidated_policy(&req, &resp_304_same, t1);
        assert!(p_no_etag.etag().is_none() && !res_added.modified && res_added.policy.etag() == Some(b"\"v1\"".as_slice()) && res_added.policy.matches_request(&req));

        let req_new_vary = get(b"/asset", &[(b"Host", b"cdn.example.com"), (b"Origin", b"https://app.example.com"), (b"Accept-Encoding", b"br")]);
        let res_vary = policy.revalidated_policy(&req_new_vary, &resp304(&[(b"Date", DATE_PLUS_10M), (b"Vary", b"Origin")]), t1);
        assert!(!res_vary.modified && res_vary.policy.is_storable() && !res_vary.policy.vary_any() && res_vary.policy.matches_request(&req_new_vary) && !res_vary.policy.matches_request(&req));

        let res_mv = policy.revalidated_policy(&req_new_vary, &resp304(&[(b"Date", DATE_PLUS_10M), (b"Vary", b"Origin"), (b"Vary", b"Accept-Encoding, Origin")]), t1);
        assert!(!res_mv.modified && res_mv.policy.is_storable() && res_mv.policy.matches_request(&req_new_vary));

        let res_star = policy.revalidated_policy(&req, &resp304(&[(b"Date", DATE_PLUS_10M), (b"Vary", b"*")]), t1);
        assert!(!res_star.modified && res_star.policy.vary_any() && !res_star.policy.matches_request(&req));
    }

    #[test]
    fn single_pass_request_and_multi_field_vary_matching() {
        let req = get(b"/v2/search?q=rust", &[(b"Host", b"search.example.com"), (b"Accept-Encoding", b"gzip, br"), (b"Accept-Language", b"en-US"), (b"X-Region", b"us-west"), (b"X-Multi", b"a"), (b"X-Multi", b"b")]);
        let resp = resp200(&[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=100, stale-if-error=50"), (b"Vary", b"Accept-Encoding, Accept-Language"), (b"Vary", b"X-Region, X-Multi, X-Absent")]);
        let policy = CachePolicy::new(&req, &resp, T0);
        assert!(policy.is_storable());

        let hit_req = get(b"/v2/search?q=rust", &[(b"x-multi", b"a, b"), (b"accept-encoding", b"gzip, br"), (b"Host", b"SEARCH.EXAMPLE.COM"), (b"accept-language", b"  en-US "), (b"x-region", b"us-west")]);
        assert!(
            policy.matches_request(&hit_req)
                && policy.satisfies_without_revalidation(&hit_req, T0 + 50)
                && !policy.satisfies_without_revalidation(&hit_req, T0 + 100)
                && policy.satisfies_on_error(&hit_req, T0 + 120)
                && !policy.satisfies_on_error(&hit_req, T0 + 150)
        );

        let hit_with_cc = get(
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
        assert!(
            policy.satisfies_without_revalidation(&hit_with_cc, T0 + 40)
                && !policy.satisfies_without_revalidation(&hit_with_cc, T0 + 41)
                && policy.satisfies_on_error(&hit_with_cc, T0 + 250)
                && !policy.satisfies_on_error(&hit_with_cc, T0 + 300)
        );

        let bad_absent =
            get(b"/v2/search?q=rust", &[(b"Host", b"search.example.com"), (b"Accept-Encoding", b"gzip, br"), (b"Accept-Language", b"en-US"), (b"X-Region", b"us-west"), (b"X-Multi", b"a, b"), (b"X-Absent", b"")]);
        assert!(!policy.matches_request(&bad_absent));

        let ns_policy = policy200(&req, &[(b"Date", DATE_T0), (b"Cache-Control", b"no-store"), (b"ETag", b"\"ns\""), (b"Vary", b"*")]);
        assert!(!ns_policy.is_storable() && ns_policy.vary_any() && ns_policy.etag().is_none() && !ns_policy.matches_request(&req));
    }
}

#[test]
fn exhaustive_understood_status_matches_canonical_reason() {
    for status in 0u16..=999 {
        let expected = (200..=599).contains(&status) && status != 304 && marbhttp_header::StatusCode::from_u16(status).and_then(marbhttp_header::StatusCode::canonical_reason).is_some();
        assert_eq!(is_understood_status(status), expected, "status {status}");
    }
}

#[test]
fn precomputed_freshness_and_age_match_standalone_calculators() {
    let (date, lm, exp) = (parse_http_date(DATE_T0).unwrap(), parse_http_date(DATE_MINUS_1000S).unwrap(), parse_http_date(DATE_PLUS_10M).unwrap());
    let req = get(b"/static/logo.png", &[]);
    let resp = resp200(&[(b"Date", DATE_T0), (b"Last-Modified", DATE_MINUS_1000S), (b"Age", b"15")]);
    let opts = CacheOptions::shared().with_heuristic_percent(10).with_heuristic_max_age(500);
    let (req_t, resp_t) = (T0 + 2, T0 + 7);
    let meta = CachePolicyMeta::evaluate(&req, &resp, opts, req_t, resp_t);
    let empty = parse_cache_control(b"").unwrap();
    assert!(meta.is_storable());
    assert_eq!((meta.freshness_lifetime(), calculate_freshness_lifetime(empty, 200, Some(date), ExpiresHeader::Absent, Some(lm), resp_t, &opts)), (100, 100));
    for delta in [0u64, 1, 10, 79, 80, 100, 500] {
        assert_eq!(meta.age(resp_t + delta), calculate_age(Some(date), 15, req_t, resp_t, resp_t + delta));
    }

    let meta_exp = CachePolicyMeta::evaluate(&req, &resp200(&[(b"Date", DATE_T0), (b"Expires", DATE_PLUS_10M)]), CacheOptions::shared(), T0, T0);
    assert_eq!((meta_exp.freshness_lifetime(), calculate_freshness_lifetime(empty, 200, Some(date), ExpiresHeader::Valid(exp), None, T0, &CacheOptions::shared()), meta_exp.time_to_live(T0 + 250)), (600, 600, 350));
}

#[test]
fn expires_zero_not_overwritten_and_malformed_req_cc_pragma_fallback() {
    let req = get(b"/expires-order", &[]);
    for hdrs in [&[(b"Date".as_slice(), DATE_T0), (b"Expires", b"0"), (b"Expires", DATE_PLUS_10M)][..], &[(b"Date", DATE_T0), (b"Expires", DATE_PLUS_10M), (b"Expires", b"0")]] {
        let meta = CachePolicyMeta::evaluate(&req, &resp200(hdrs), CacheOptions::shared(), T0, T0);
        assert!(meta.is_storable() && meta.expires().is_none() && meta.freshness_lifetime() == 0 && meta.stale(T0));
    }

    let opts = CacheOptions::new().with_shared(false).with_heuristic_percent(150).with_heuristic_max_age(900).with_max_stored_bytes(4096);
    assert_eq!(opts, CacheOptions::default().with_shared(false).with_heuristic_percent(100).with_heuristic_max_age(900).with_max_stored_bytes(4096));

    let (date, lm, exp) = (parse_http_date(DATE_T0).unwrap(), parse_http_date(DATE_MINUS_1000S).unwrap(), parse_http_date(DATE_PLUS_10M).unwrap());
    let resp_full = resp200(&[
        (b"Date", DATE_T0),
        (b"Last-Modified", DATE_MINUS_1000S),
        (b"Expires", DATE_PLUS_10M),
        (b"Cache-Control", b"public, max-age=60, immutable, stale-while-revalidate=30, stale-if-error=120"),
        (b"Vary", b"*"),
    ]);
    let meta = CachePolicyMeta::evaluate(&req, &resp_full, opts, T0, T0);
    assert_eq!((meta.options(), meta.status(), meta.date(), meta.last_modified(), meta.expires()), (opts, 200, Some(date), Some(lm), Some(exp)));
    assert!(meta.response_cache_control().public() && meta.vary_any() && meta.is_immutable());
    assert!(meta.stale_while_revalidate(T0 + 70) && !meta.stale_while_revalidate(T0 + 90) && meta.stale_if_error(T0 + 170) && !meta.stale_if_error(T0 + 180));
    let req_sie = parse_cache_control(b"stale-if-error=300").unwrap();
    assert!(meta.stale_if_error_with_request(req_sie, T0 + 300) && !meta.stale_if_error_with_request(req_sie, T0 + 360));
}

#[cfg(feature = "alloc")]
#[test]
fn revalidated_policy_at_rfc9111_edge_cases_and_full_api() {
    use marbhttp_header::cache::CachePolicy;

    let req = get(b"/article", &[(b"Accept-Encoding", b"gzip")]);
    let (date_t0, date_t1, date_lm) = (parse_http_date(DATE_T0).unwrap(), parse_http_date(DATE_PLUS_10M).unwrap(), parse_http_date(DATE_MINUS_1000S).unwrap());

    let ns_policy = CachePolicy::new(&req, &resp200(&[(b"Date", DATE_T0), (b"Cache-Control", b"no-store")]), T0);
    let res_still_ns = ns_policy.revalidated_policy_at(&req, &resp304(&[(b"Date", DATE_PLUS_10M), (b"Cache-Control", b"public, max-age=3600")]), T0 + 598, T0 + 600);
    assert!(!ns_policy.is_storable() && !res_still_ns.modified && !res_still_ns.policy.is_storable() && !res_still_ns.policy.satisfies_without_revalidation(&req, T0 + 600));

    let resp_200 = resp200(&[(b"Date", DATE_T0), (b"Last-Modified", DATE_MINUS_1000S), (b"Expires", DATE_PLUS_10M), (b"Cache-Control", b"public, max-age=60")]);
    let res_replaced = ns_policy.revalidated_policy_at(&req, &resp_200, T0, T0);
    assert!(res_replaced.modified && res_replaced.policy.is_storable());
    let policy = res_replaced.policy;
    assert_eq!((policy.meta().status(), policy.options(), policy.status(), policy.date(), policy.last_modified(), policy.expires()), (200, CacheOptions::shared(), 200, Some(date_t0), Some(date_lm), Some(date_t1)));
    assert!(policy.response_cache_control().public() && policy.can_revalidate());

    let t1 = T0 + 120;
    let res_keep = policy.revalidated_policy_at(&req, &resp304(&[(b"Cache-Control", b"public, max-age=180")]), t1 - 2, t1);
    assert!(!res_keep.modified && res_keep.policy.is_storable() && res_keep.policy.satisfies_without_revalidation(&req, t1 + 100));
    assert_eq!((res_keep.policy.date(), res_keep.policy.age(t1), res_keep.policy.freshness_lifetime()), (Some(date_t0), 2, 180));

    let p_date_only = CachePolicy::new(&req, &resp200(&[(b"Date", DATE_T0), (b"Expires", DATE_PLUS_10M)]), T0);
    let res_pres = p_date_only.revalidated_policy_at(&req, &resp304(&[]), t1, t1);
    assert!(!res_pres.modified && res_pres.policy.is_storable());
    assert_eq!((res_pres.policy.date(), res_pres.policy.freshness_lifetime(), res_pres.policy.revalidation_headers().if_modified_since()), (Some(date_t0), 600, Some(DATE_T0)));

    let res_upd = p_date_only.revalidated_policy_at(&req, &resp304(&[(b"Date", DATE_PLUS_10M), (b"Last-Modified", DATE_T0), (b"Expires", b"0"), (b"Age", b"5")]), T0 + 599, T0 + 600);
    assert!(!res_upd.modified && res_upd.policy.is_storable());
    assert_eq!((res_upd.policy.date(), res_upd.policy.last_modified(), res_upd.policy.expires(), res_upd.policy.freshness_lifetime(), res_upd.policy.age(T0 + 600)), (Some(date_t1), Some(date_t0), None, 0, 6));

    let p_no_val = CachePolicy::new(&req, &resp200(&[(b"Cache-Control", b"public, max-age=60")]), T0);
    assert!(!p_no_val.can_revalidate() && p_no_val.revalidation_headers().is_empty());

    for bad in [b"max-age=\"unterminated".as_slice(), b"=bad"] {
        assert_eq!(parse_cache_control(bad), Err(marbhttp_header::cond::CondError::InvalidCacheControl));
    }
    for hdrs in [&[(b"Cache-Control".as_slice(), b"max-age=\"unterminated".as_slice()), (b"Pragma", b"no-cache")][..], &[(b"Pragma", b"no-cache"), (b"Cache-Control", b"=bad")]] {
        assert!(!policy.satisfies_without_revalidation(&get(b"/article", hdrs), T0 + 10));
    }
    let p_vary = CachePolicy::new(&req, &resp200(&[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=60"), (b"Vary", b"Accept-Encoding")]), T0);
    assert!(!p_vary.satisfies_without_revalidation(&get(b"/article", &[(b"Accept-Encoding", b"gzip"), (b"Cache-Control", b"=bad"), (b"Pragma", b"no-cache")]), T0 + 10));
}

#[test]
fn workspace_reexports_smoke() {
    use marbhttp_header::{
        altsvc::AltSvc, digest::ContentDigest, AcceptRanges, AccessControlAllowCredentials, AccessControlExposeHeaders, AccessControlMaxAge, Connection, ContentLength, Expires, Host, IfModifiedSince, IfUnmodifiedSince,
        LastModified, Location, MaxForwards, ProxyAuthorization, Referer, Server, TransferEncoding, TypedHeader, UserAgent,
    };

    let d = parse_http_date(DATE_T0).unwrap();
    assert_eq!((AltSvc::parse(b"h3=\":443\"; ma=3600").unwrap().iter().count(), ContentDigest::parse(b"sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:").unwrap().iter().count(),), (1, 1));
    #[cfg(feature = "extensions")]
    {
        use marbhttp_header::{csp::ContentSecurityPolicy, trace_context::Traceparent};
        assert_eq!(
            (ContentSecurityPolicy::parse(b"default-src 'self'").unwrap().first_policy().directives().count(), Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap().trace_flags,),
            (1, 1)
        );
    }
    assert_eq!(
        (
            AcceptRanges::decode(b"bytes").unwrap().as_bytes(),
            AccessControlAllowCredentials::decode(b"true").unwrap(),
            AccessControlExposeHeaders::decode(b"X-Req-Id").unwrap().0.iter().count(),
            AccessControlMaxAge::decode(b"600").unwrap().0,
            Connection::decode(b"keep-alive").unwrap().has_keep_alive(),
            ContentLength::decode(b"123").unwrap().0,
            Expires::decode(DATE_T0).unwrap().0,
            Host::decode(b"example.com").unwrap().as_bytes(),
            IfModifiedSince::decode(DATE_T0).unwrap().0,
        ),
        (b"bytes".as_slice(), AccessControlAllowCredentials(true), 1, 600, true, 123, d, b"example.com".as_slice(), d)
    );
    assert_eq!(
        (
            IfUnmodifiedSince::decode(DATE_T0).unwrap().0,
            LastModified::decode(DATE_T0).unwrap().0,
            Location::decode(b"/next").unwrap().as_bytes(),
            MaxForwards::decode(b"5").unwrap().0,
            ProxyAuthorization::decode(b"Basic dXNlcjpwYXNz").is_ok(),
            Referer::decode(b"https://example.com/").unwrap().as_bytes(),
            Server::decode(b"marb/1.0").unwrap().as_bytes(),
            TransferEncoding::decode(b"chunked").unwrap().lines(),
            UserAgent::decode(b"curl/8.0").unwrap().as_bytes(),
        ),
        (d, d, b"/next".as_slice(), 5, true, b"https://example.com/".as_slice(), b"marb/1.0".as_slice(), &[b"chunked".as_slice()][..], b"curl/8.0".as_slice())
    );
    #[cfg(feature = "alloc")]
    {
        let mut map = marbhttp_header::HeaderMap::new();
        map.insert(b"X-Test", b"1").unwrap();
        let iter: marbhttp_header::HeaderMapIntoIter = map.into_iter();
        assert_eq!(iter.count(), 1);
    }
}

#[test]
fn vary_16_fields_colliding_length_and_repeated_headers() {
    let vary_hdr: &[(&[u8], &[u8])] = &[(
        b"Vary",
        b"X-Custom-01, X-Custom-02, X-Custom-03, X-Custom-04, X-Custom-05, X-Custom-06, X-Custom-07, X-Custom-08, X-Custom-09, X-Custom-10, X-Custom-11, X-Custom-12, X-Custom-13, X-Custom-14, X-Custom-15, X-Custom-16",
    )];
    let stored: &[(&[u8], &[u8])] = &[
        (b"X-Custom-01", b"v1"),
        (b"X-Custom-02", b"v2"),
        (b"X-Custom-03", b"v3"),
        (b"X-Custom-04", b"v4"),
        (b"X-Custom-05", b"a"),
        (b"X-Custom-05", b"b"),
        (b"X-Custom-06", b"v6"),
        (b"X-Custom-07", b"v7"),
        (b"X-Custom-08", b"v8"),
        (b"X-Custom-09", b"v9"),
        (b"X-Custom-10", b"v10"),
        (b"X-Custom-11", b"v11"),
        (b"X-Custom-12", b"v12"),
        (b"X-Custom-13", b"v13"),
        (b"X-Custom-14", b"v14"),
        (b"X-Custom-15", b"v15"),
        (b"X-Custom-16", b"v16"),
    ];
    let matching: &[(&[u8], &[u8])] = &[
        (b"x-custom-16", b"  v16 "),
        (b"x-custom-15", b"v15"),
        (b"x-custom-14", b"v14"),
        (b"x-custom-13", b"v13"),
        (b"x-custom-12", b"v12"),
        (b"x-custom-11", b"v11"),
        (b"x-custom-10", b"v10"),
        (b"x-custom-09", b"v9"),
        (b"x-custom-08", b"v8"),
        (b"x-custom-07", b"v7"),
        (b"x-custom-06", b"v6"),
        (b"x-custom-05", b"a, b"),
        (b"x-custom-04", b"v4"),
        (b"x-custom-03", b"v3"),
        (b"x-custom-02", b"v2"),
        (b"x-custom-01", b"v1"),
    ];
    let mismatch_16: &[(&[u8], &[u8])] = &[
        (b"x-custom-16", b"DIFFERENT"),
        (b"x-custom-15", b"v15"),
        (b"x-custom-14", b"v14"),
        (b"x-custom-13", b"v13"),
        (b"x-custom-12", b"v12"),
        (b"x-custom-11", b"v11"),
        (b"x-custom-10", b"v10"),
        (b"x-custom-09", b"v9"),
        (b"x-custom-08", b"v8"),
        (b"x-custom-07", b"v7"),
        (b"x-custom-06", b"v6"),
        (b"x-custom-05", b"a, b"),
        (b"x-custom-04", b"v4"),
        (b"x-custom-03", b"v3"),
        (b"x-custom-02", b"v2"),
        (b"x-custom-01", b"v1"),
    ];
    assert!(vary_matches(&[vary_hdr[0].1], stored, matching));
    assert!(!vary_matches(&[vary_hdr[0].1], stored, mismatch_16));

    #[cfg(feature = "alloc")]
    {
        let req_stored = get(b"/vary16", stored);
        let req_match = get(b"/vary16", matching);
        let req_miss = get(b"/vary16", mismatch_16);
        let resp_hdrs = [(b"Date".as_slice(), DATE_T0), (b"Cache-Control", b"public, max-age=120"), vary_hdr[0]];
        let resp = resp200(&resp_hdrs);
        let policy = marbhttp_header::cache::CachePolicy::new(&req_stored, &resp, T0);
        assert!(policy.is_storable());
        assert!(policy.matches_request(&req_match));
        assert!(!policy.matches_request(&req_miss));
    }
}

#[test]
fn rfc9213_cdn_cache_control_overrides_and_reexport() {
    let parsed = marbhttp_header::cdn_cache::CdnCacheControl::parse(b"max-age=600, stale-while-revalidate=30").unwrap();
    assert_eq!(parsed.max_age, Some(600));
    assert_eq!(parsed.stale_while_revalidate, Some(30));

    let req = get(b"/cdn-asset", &[]);

    // Shared cache: CDN-Cache-Control overrides Cache-Control (even private / shorter max-age)
    let resp_override = resp200(&[(b"Date", DATE_T0), (b"Cache-Control", b"private, max-age=10"), (b"CDN-Cache-Control", b"max-age=300")]);
    let shared_meta = CachePolicyMeta::evaluate(&req, &resp_override, CacheOptions::shared(), T0, T0);
    assert!(shared_meta.is_storable());
    assert_eq!(shared_meta.freshness_lifetime(), 300);

    // Private cache: ignores CDN-Cache-Control and uses Cache-Control
    let priv_meta = CachePolicyMeta::evaluate(&req, &resp_override, CacheOptions::private(), T0, T0);
    assert!(priv_meta.is_storable());
    assert_eq!(priv_meta.freshness_lifetime(), 10);

    // Shared cache: CDN-Cache-Control: no-store blocks storage even when Cache-Control is public
    let resp_nostore = resp200(&[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=600"), (b"CDN-Cache-Control", b"no-store")]);
    let shared_ns = CachePolicyMeta::evaluate(&req, &resp_nostore, CacheOptions::shared(), T0, T0);
    assert!(!shared_ns.is_storable());
    let priv_ns = CachePolicyMeta::evaluate(&req, &resp_nostore, CacheOptions::private(), T0, T0);
    assert!(priv_ns.is_storable());

    // Malformed CDN-Cache-Control falls back to Cache-Control
    let resp_bad_cdn = resp200(&[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=45"), (b"CDN-Cache-Control", b"max-age=\"bad\"")]);
    let shared_fb = CachePolicyMeta::evaluate(&req, &resp_bad_cdn, CacheOptions::shared(), T0, T0);
    assert!(shared_fb.is_storable());
    assert_eq!(shared_fb.freshness_lifetime(), 45);

    #[cfg(feature = "alloc")]
    {
        let policy = marbhttp_header::cache::CachePolicy::with_options(&req, &resp_override, CacheOptions::shared(), T0, T0);
        assert!(policy.is_storable());
        assert_eq!(policy.freshness_lifetime(), 300);
        let reval = policy.revalidated_policy(&req, &resp304(&[(b"Date", DATE_PLUS_10M), (b"Cache-Control", b"max-age=5"), (b"CDN-Cache-Control", b"max-age=900")]), T0 + 600);
        assert!(!reval.modified && reval.policy.is_storable() && reval.policy.freshness_lifetime() == 900);
    }
}

#[test]
fn malformed_request_cache_control_fails_closed() {
    let resp = resp200(&[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=120, stale-if-error=60")]);
    for bad_cc in [b"=bad".as_slice(), b"no-store, max-age=\"unterminated", b"no-store, =bad"] {
        let bad_hdrs = [(b"Cache-Control".as_slice(), bad_cc)];
        let bad_req = get(b"/item", &bad_hdrs);
        let meta = CachePolicyMeta::evaluate(&bad_req, &resp, CacheOptions::shared(), T0, T0);
        assert!(!meta.is_storable(), "meta must fail closed on malformed request Cache-Control {bad_cc:?}");
        #[cfg(feature = "alloc")]
        {
            let policy_from_bad = marbhttp_header::cache::CachePolicy::new(&bad_req, &resp, T0);
            assert!(!policy_from_bad.is_storable());

            // Valid stored policy must not be served without revalidation or on error when incoming request has malformed Cache-Control
            let good_req = get(b"/item", &[]);
            let stored = marbhttp_header::cache::CachePolicy::new(&good_req, &resp, T0);
            assert!(stored.is_storable());
            assert!(!stored.satisfies_without_revalidation(&bad_req, T0 + 10));
            assert!(!stored.satisfies_on_error(&bad_req, T0 + 130));
            // 304 revalidation with malformed request Cache-Control also fails closed
            let reval = stored.revalidated_policy(&bad_req, &resp304(&[(b"Date", DATE_PLUS_10M), (b"Cache-Control", b"public, max-age=300")]), T0 + 600);
            assert!(!reval.policy.is_storable());

            // Also verify vary_count == 1 and vary_count > 1 paths in match_request_inner
            let vary1_resp = resp200(&[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=120"), (b"Vary", b"Accept-Encoding")]);
            let stored_v1 = marbhttp_header::cache::CachePolicy::new(&get(b"/item", &[(b"Accept-Encoding", b"gzip")]), &vary1_resp, T0);
            assert!(!stored_v1.satisfies_without_revalidation(&get(b"/item", &[(b"Accept-Encoding", b"gzip"), (b"Cache-Control", bad_cc)]), T0 + 10));

            let vary2_resp = resp200(&[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=120"), (b"Vary", b"Accept-Encoding, Accept-Language")]);
            let stored_v2 = marbhttp_header::cache::CachePolicy::new(&get(b"/item", &[(b"Accept-Encoding", b"gzip"), (b"Accept-Language", b"en")]), &vary2_resp, T0);
            assert!(!stored_v2.satisfies_without_revalidation(&get(b"/item", &[(b"Accept-Encoding", b"gzip"), (b"Accept-Language", b"en"), (b"Cache-Control", bad_cc)]), T0 + 10));
        }
    }
}
