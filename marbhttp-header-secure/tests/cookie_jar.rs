//! Integration tests for stateful RFC 6265 `CookieJar`.

#![cfg(feature = "alloc")]

extern crate alloc;

use alloc::vec::Vec;
use marbhttp_header_secure::{
    cookie::{CookieError, CookieJar, CookieJarLimits, HttpDate, SameSite, SetCookie},
    ByteSink, SinkOverflow, SliceSink,
};

#[test]
fn cookie_jar_rfc6265_storage_replacement_and_sorting() {
    let mut jar = CookieJar::with_seed(0x1234_5678_9abc_def0);
    let now = 1_700_000_000i64;

    // Host-only cookie (no Domain attribute) + domain cookie with leading dot and uppercase.
    assert!(jar.store_raw(b"host_c=1; Path=/", b"API.Example.COM", b"/v1/items", true, now).unwrap());
    assert!(jar.store_raw(b"dom_root=a; Domain=.Example.COM; Path=/", b"api.example.com", b"/v1/items", true, now).unwrap());
    assert!(jar.store_raw(b"dom_v1=b; Domain=example.com; Path=/v1", b"api.example.com", b"/v1/items", true, now).unwrap());
    assert!(jar.store_raw(b"dom_deep=c; Domain=example.com; Path=/v1/items", b"api.example.com", b"/v1/items", true, now).unwrap());

    assert_eq!(jar.len(), 4);
    assert_eq!(jar.domain_count(), 2);

    // RFC 6265 §5.4 sorting: descending path length, then ascending creation_seq.
    let mut out = Vec::new();
    let n = jar.write_cookie_header(b"api.example.com", b"/v1/items", true, now, &mut out).unwrap();
    assert_eq!(&out[..n], b"dom_deep=c; dom_v1=b; host_c=1; dom_root=a");

    // Replacement preserves creation_seq: updating host_c keeps it BEFORE dom_root!
    assert!(jar.store_raw(b"host_c=updated_longer_value; Path=/", b"api.example.com", b"/", true, now + 10).unwrap());
    assert_eq!(jar.len(), 4);
    out.clear();
    jar.write_cookie_header(b"api.example.com", b"/v1/items", true, now + 10, &mut out).unwrap();
    assert_eq!(out, b"dom_deep=c; dom_v1=b; host_c=updated_longer_value; dom_root=a");

    // Host-only cookie must NOT be sent to sibling or child subdomains.
    out.clear();
    jar.write_cookie_header(b"sub.api.example.com", b"/v1/items", true, now + 10, &mut out).unwrap();
    assert_eq!(out, b"dom_deep=c; dom_v1=b; dom_root=a");

    // Unrelated domain receives 0 bytes.
    out.clear();
    let n_none = jar.write_cookie_header(b"other.org", b"/", true, now + 10, &mut out).unwrap();
    assert_eq!((n_none, out.is_empty()), (0, true));
}

#[test]
fn cookie_jar_expiry_max_age_precedence_and_eviction() {
    let mut jar = CookieJar::with_seed(42);
    let now = 1_700_000_000i64;

    // Max-Age takes precedence over past Expires.
    assert!(jar.store_raw(b"keep=1; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/", b"example.com", b"/", true, now).unwrap());
    assert_eq!(jar.len(), 1);
    let matched = jar.matching_cookies(b"example.com", b"/", true, true, now + 30);
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].expires_at, Some(now + 60));
    assert!(matched[0].persistent);

    // At now + 60, cookie is expired (excluded from matching_cookies).
    assert!(jar.matching_cookies(b"example.com", b"/", true, true, now + 60).is_empty());

    // Max-Age <= 0 overrides future Expires and immediately evicts existing cookie.
    assert!(!jar.store_raw(b"keep=gone; Max-Age=0; Expires=Fri, 31 Dec 9999 23:59:59 GMT; Path=/", b"example.com", b"/", true, now + 10).unwrap());
    assert_eq!(jar.len(), 0);

    // HttpDate-based storage and expiry.
    let t0 = HttpDate::from_unix_secs(now).unwrap();
    let t_exp = HttpDate::from_unix_secs(now + 120).unwrap();
    assert!(jar.store_raw_at(b"sess=s; Path=/", b"example.com", b"/", true, t0).unwrap());
    assert!(jar.store_raw_at(b"pers=p; Max-Age=100; Path=/", b"example.com", b"/", true, t0).unwrap());
    assert_eq!(jar.len(), 2);

    // purge_expired_at removes persistent expired cookie while keeping session cookie.
    assert_eq!(jar.purge_expired_at(t_exp), 1);
    assert_eq!(jar.len(), 1);
    assert_eq!(jar.matching_cookies_at(b"example.com", b"/", true, true, t_exp)[0].name, b"sess");

    // clear_session_cookies removes session cookies only.
    assert!(jar.store_raw(b"pers2=p2; Max-Age=500; Path=/", b"example.com", b"/", true, now).unwrap());
    assert_eq!(jar.clear_session_cookies(), 1);
    assert_eq!(jar.len(), 1);
    assert_eq!(jar.matching_cookies(b"example.com", b"/", true, true, now)[0].name, b"pers2");

    jar.clear();
    assert!(jar.is_empty());
    assert_eq!(jar.domain_count(), 0);
}

#[test]
fn cookie_jar_security_prefixes_ip_literals_psl_and_flags() {
    let mut jar = CookieJar::with_seed(7);
    let now = 1_700_000_000i64;

    // __Secure- and __Host- require Secure flag AND secure request origin.
    assert_eq!(jar.store_raw(b"__Secure-id=1; Path=/", b"example.com", b"/", true, now), Err(CookieError::InsecurePrefix));
    assert_eq!(jar.store_raw(b"__Secure-id=1; Secure; Path=/", b"example.com", b"/", false, now), Err(CookieError::InsecurePrefix));
    assert!(jar.store_raw(b"__Secure-id=1; Secure; HttpOnly; SameSite=Strict; Partitioned; Path=/", b"example.com", b"/", true, now).unwrap());

    assert_eq!(jar.store_raw(b"__Host-tok=1; Secure; Domain=example.com; Path=/", b"example.com", b"/", true, now), Err(CookieError::InsecurePrefix));
    assert_eq!(jar.store_raw(b"__Host-tok=1; Secure; Path=/sub", b"example.com", b"/", true, now), Err(CookieError::InsecurePrefix));
    assert_eq!(jar.store_raw(b"__Host-tok=1; Secure; Path=/", b"example.com", b"/", false, now), Err(CookieError::InsecurePrefix));
    assert!(jar.store_raw(b"__Host-tok=1; Secure; Path=/", b"example.com", b"/", true, now).unwrap());

    // SameSite=None and Partitioned without Secure rejected.
    assert_eq!(jar.store_raw(b"a=1; SameSite=None", b"example.com", b"/", true, now), Err(CookieError::SameSiteNoneWithoutSecure));
    assert_eq!(jar.store_raw(b"a=1; Partitioned", b"example.com", b"/", true, now), Err(CookieError::PartitionedWithoutSecure));

    // Verify tracked attributes on StoredCookieRef.
    let cookies = jar.matching_cookies(b"example.com", b"/", true, true, now);
    assert_eq!(cookies.len(), 2);
    assert_eq!((cookies[0].name, cookies[0].secure, cookies[0].http_only, cookies[0].same_site, cookies[0].partitioned, cookies[0].host_only), (b"__Secure-id".as_slice(), true, true, Some(SameSite::Strict), true, true));

    // Secure cookies excluded on non-HTTPS requests; HttpOnly excluded on non-HTTP API.
    assert!(jar.matching_cookies(b"example.com", b"/", false, true, now).is_empty());
    let js_visible = jar.matching_cookies(b"example.com", b"/", true, false, now);
    assert_eq!(js_visible.len(), 1);
    assert_eq!(js_visible[0].name, b"__Host-tok");

    // IP literals: host-only allowed, domain cookies rejected.
    assert!(jar.store_raw(b"ip_ho=1; Path=/", b"127.0.0.1", b"/", false, now).unwrap());
    assert!(!jar.store_raw(b"ip_dom=1; Domain=127.0.0.1; Path=/", b"127.0.0.1", b"/", false, now).unwrap());
    assert!(jar.store_raw(b"v6_ho=1; Path=/", b"[::1]", b"/", false, now).unwrap());
    assert!(!jar.store_raw(b"v6_dom=1; Domain=[::1]; Path=/", b"[::1]", b"/", false, now).unwrap());
    assert_eq!(jar.matching_cookies(b"127.0.0.1", b"/", false, true, now).len(), 1);
    assert_eq!(jar.matching_cookies(b"[::1]", b"/", false, true, now).len(), 1);

    // Caller-supplied public suffix predicate blocks eTLD supercookies.
    let is_psl = |d: &[u8]| d == b"co.uk" || d == b"com";
    assert!(!jar.store_raw_with_psl(b"super=1; Domain=co.uk; Path=/", b"app.co.uk", b"/", true, now, is_psl).unwrap());
    assert!(jar.matching_cookies(b"app.co.uk", b"/", true, true, now).is_empty());

    // Exact match to public suffix becomes host-only (RFC 6265 §5.3 step 5), never sent to subdomains.
    assert!(jar.store_raw_with_psl(b"exact_psl=1; Domain=co.uk; Path=/", b"co.uk", b"/", true, now, is_psl).unwrap());
    assert_eq!(jar.matching_cookies(b"co.uk", b"/", true, true, now).len(), 1);
    assert!(jar.matching_cookies(b"co.uk", b"/", true, true, now)[0].host_only);
    assert!(jar.matching_cookies(b"evil.co.uk", b"/", true, true, now).is_empty());
}

#[test]
fn cookie_jar_limits_eviction_compaction_and_sink_rollback() {
    let limits = CookieJarLimits::new().with_max_cookies(6).with_max_per_domain(3).with_max_bytes(256);
    let mut jar = CookieJar::with_seed_and_limits(99, limits);
    let now = 1_700_000_000i64;

    // Per-domain cap evicts oldest cookie in that domain.
    for i in 0..5u8 {
        let hdr = alloc::format!("k{i}=v{i}; Path=/");
        assert!(jar.store_raw(hdr.as_bytes(), b"a.example.com", b"/", true, now).unwrap());
    }
    assert_eq!(jar.len(), 3);
    let names: Vec<&[u8]> = jar.matching_cookies(b"a.example.com", b"/", true, true, now).iter().map(|c| c.name).collect();
    assert_eq!(names, alloc::vec![b"k2".as_slice(), b"k3", b"k4"]);

    // Global cap evicts oldest across domains.
    for d in 0..5u8 {
        let host = alloc::format!("d{d}.example.org");
        let hdr = alloc::format!("x{d}=val; Path=/");
        assert!(jar.store_raw(hdr.as_bytes(), host.as_bytes(), b"/", true, now).unwrap());
    }
    assert!(jar.len() <= limits.max_cookies);
    assert!(jar.live_bytes() <= limits.max_bytes);

    // Oversized single cookie is rejected without panicking.
    let huge = alloc::format!("big={}", "a".repeat(300));
    assert!(!jar.store_raw(huge.as_bytes(), b"example.com", b"/", true, now).unwrap());

    // Repeated churn triggers arena compaction and keeps live_bytes bounded.
    for i in 0..200u32 {
        let hdr = alloc::format!("churn=val_{i:04}; Path=/");
        assert!(jar.store_raw(hdr.as_bytes(), b"churn.example.com", b"/", true, now).unwrap());
    }
    assert!(jar.len() <= limits.max_cookies);
    assert!(jar.live_bytes() <= limits.max_bytes);

    // Undersized SliceSink rolls back atomically on write_cookie_header.
    let mut small = [0u8; 4];
    let mut sink = SliceSink::new(&mut small);
    sink.try_extend_from_slice(b"ab").unwrap();
    assert_eq!(jar.write_cookie_header(b"churn.example.com", b"/", true, now, &mut sink), Err(SinkOverflow));
    assert_eq!(sink.as_slice(), b"ab");

    // SetCookie::new direct ingestion validates invalid names/values.
    assert_eq!(jar.store_set_cookie(&SetCookie::new(b"", b"1"), b"example.com", b"/", true, now), Err(CookieError::EmptyName));
    assert_eq!(jar.store_set_cookie(&SetCookie::new(b"bad name", b"1"), b"example.com", b"/", true, now), Err(CookieError::InvalidName));
    assert_eq!(jar.store_set_cookie(&SetCookie::new(b"ok", b"bad val"), b"example.com", b"/", true, now), Err(CookieError::InvalidValue));
}

#[cfg(feature = "std")]
#[test]
fn cookie_jar_std_now_convenience_wrappers() {
    let mut jar = CookieJar::new();
    assert!(jar.store_raw_now(b"live=yes; Max-Age=3600; Path=/", b"example.com", b"/", true).unwrap());
    assert!(jar.store_set_cookie_now(&SetCookie::new(b"s2", b"ok").with_path(b"/"), b"example.com", b"/", true).unwrap());
    assert_eq!(jar.matching_cookies_now(b"example.com", b"/", true, true).len(), 2);

    let mut out = Vec::new();
    let n = jar.write_cookie_header_now(b"example.com", b"/", true, &mut out).unwrap();
    assert_eq!(&out[..n], b"live=yes; s2=ok");
    assert_eq!(jar.purge_expired_now(), 0);
}

#[test]
fn cookie_jar_rfc6265bis_secure_origin_protection() {
    let mut jar = CookieJar::with_seed(0x5ec0_1234);
    let now = 1_700_000_000i64;

    // 1. Insecure origin MUST NOT create any Secure cookie (even without __Secure-/__Host- prefix).
    assert!(!jar.store_raw(b"sid=secret; Secure; Path=/", b"api.example.com", b"/", false, now).unwrap());
    assert!(jar.is_empty());

    // Secure origin CAN create it.
    assert!(jar.store_raw(b"sid=secret; Secure; Path=/app", b"api.example.com", b"/app", true, now).unwrap());
    assert_eq!(jar.len(), 1);

    // 2. Insecure origin MUST NOT overwrite or downgrade an existing Secure cookie.
    assert!(!jar.store_raw(b"sid=hijacked; Path=/app", b"api.example.com", b"/app", false, now + 1).unwrap());
    assert!(!jar.store_raw(b"sid=hijacked; Secure; Path=/app", b"api.example.com", b"/app", false, now + 1).unwrap());
    let cur = jar.matching_cookies(b"api.example.com", b"/app", true, true, now + 1);
    assert_eq!(cur.len(), 1);
    assert_eq!((cur[0].value, cur[0].secure), (b"secret".as_slice(), true));

    // 3. Insecure origin MUST NOT delete an existing Secure cookie via Max-Age=0 or past Expires.
    assert!(!jar.store_raw(b"sid=gone; Max-Age=0; Path=/app", b"api.example.com", b"/app", false, now + 2).unwrap());
    assert!(!jar.store_raw(b"sid=gone; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/app", b"api.example.com", b"/app", false, now + 2).unwrap());
    assert_eq!(jar.len(), 1);
    assert_eq!(jar.matching_cookies(b"api.example.com", b"/app", true, true, now + 2)[0].value, b"secret");

    // 4. Insecure origin MUST NOT shadow an existing Secure cookie via overlapping domain or path.
    // Parent domain shadowing host-only Secure cookie on api.example.com/app:
    assert!(!jar.store_raw(b"sid=shadow_dom; Domain=example.com; Path=/", b"api.example.com", b"/", false, now + 3).unwrap());
    assert!(!jar.store_raw(b"sid=shadow_parent; Domain=example.com; Path=/app", b"example.com", b"/app", false, now + 3).unwrap());
    // Overlapping subpath or ancestor path on same host:
    assert!(!jar.store_raw(b"sid=shadow_root; Path=/", b"api.example.com", b"/", false, now + 3).unwrap());
    assert!(!jar.store_raw(b"sid=shadow_sub; Path=/app/v1", b"api.example.com", b"/app/v1", false, now + 3).unwrap());
    assert_eq!(jar.len(), 1);

    // 5. Non-overlapping path or unrelated domain from insecure origin IS allowed.
    assert!(jar.store_raw(b"sid=public_ok; Path=/public", b"api.example.com", b"/public", false, now + 4).unwrap());
    assert!(jar.store_raw(b"sid=other_ok; Path=/app", b"other.org", b"/app", false, now + 4).unwrap());
    assert_eq!(jar.len(), 3);

    // 6. Existing Domain Secure cookie cannot be shadowed by insecure host-only cookie on subdomain.
    assert!(jar.store_raw(b"domsec=v1; Secure; Domain=example.com; Path=/", b"example.com", b"/", true, now + 5).unwrap());
    assert!(!jar.store_raw(b"domsec=evil; Path=/sub", b"sub.example.com", b"/sub", false, now + 6).unwrap());
    assert!(!jar.store_raw(b"domsec=gone; Max-Age=0; Domain=example.com; Path=/", b"sub.example.com", b"/", false, now + 6).unwrap());
    let dom_cur = jar.matching_cookies(b"sub.example.com", b"/sub", true, true, now + 6);
    assert_eq!(dom_cur.len(), 1);
    assert_eq!((dom_cur[0].name, dom_cur[0].value, dom_cur[0].secure), (b"domsec".as_slice(), b"v1".as_slice(), true));

    // 7. Once a Secure cookie has expired, an insecure origin CAN set a non-Secure cookie of the same name.
    assert!(jar.store_raw(b"temp=sec; Secure; Max-Age=10; Path=/", b"exp.example.com", b"/", true, now).unwrap());
    assert!(!jar.store_raw(b"temp=insec; Path=/", b"exp.example.com", b"/", false, now + 5).unwrap());
    assert!(jar.store_raw(b"temp=insec; Path=/", b"exp.example.com", b"/", false, now + 10).unwrap());
    let exp_cur = jar.matching_cookies(b"exp.example.com", b"/", false, true, now + 10);
    assert_eq!(exp_cur.len(), 1);
    assert_eq!((exp_cur[0].value, exp_cur[0].secure), (b"insec".as_slice(), false));

    // 8. Secure origin CAN overwrite, downgrade, and delete its own Secure cookie.
    assert!(jar.store_raw(b"sid=updated; Secure; Path=/app", b"api.example.com", b"/app", true, now + 11).unwrap());
    assert_eq!(jar.matching_cookies(b"api.example.com", b"/app", true, true, now + 11)[0].value, b"updated");
    assert!(jar.store_raw(b"sid=downgraded; Path=/app", b"api.example.com", b"/app", true, now + 12).unwrap());
    let dg = jar.matching_cookies(b"api.example.com", b"/app", false, true, now + 12);
    assert_eq!(dg.len(), 1);
    assert_eq!((dg[0].value, dg[0].secure), (b"downgraded".as_slice(), false));
    assert!(!jar.store_raw(b"sid=gone; Max-Age=0; Path=/app", b"api.example.com", b"/app", true, now + 13).unwrap());
    assert!(!jar.matching_cookies(b"api.example.com", b"/app", true, true, now + 13).iter().any(|c| c.name == b"sid"));
}

#[test]
fn cookie_jar_stack_and_heap_spill_sorting_parity() {
    let limits = CookieJarLimits::new().with_max_cookies(256).with_max_per_domain(128).with_max_bytes(65_536);
    let mut jar = CookieJar::with_seed_and_limits(0xfeed_face, limits);
    let now = 1_700_000_000i64;
    let paths: [&[u8]; 4] = [b"/", b"/a", b"/a/b", b"/a/b/c"];

    // Test three regimes: <=32 (stack insertion sort), 33..=64 (stack sort_unstable_by), >64 (heap spill).
    for total in [16usize, 48, 80] {
        jar.clear();
        for i in 0..total {
            let p = paths[i % paths.len()];
            let hdr = alloc::format!("c{i:02}=v{i:02}; Path={}", core::str::from_utf8(p).unwrap());
            assert!(jar.store_raw(hdr.as_bytes(), b"many.example.com", b"/a/b/c", true, now).unwrap());
        }

        let matched = jar.matching_cookies(b"many.example.com", b"/a/b/c", true, true, now);
        assert_eq!(matched.len(), total);

        // Verify RFC 6265 §5.4 order: descending path length, then ascending creation_seq.
        for pair in matched.windows(2) {
            assert!(pair[0].path.len() > pair[1].path.len() || (pair[0].path.len() == pair[1].path.len() && pair[0].creation_seq < pair[1].creation_seq));
        }

        // Verify write_cookie_header into a fixed SliceSink matches matching_cookies byte-for-byte.
        let mut buf = [0u8; 2048];
        let mut sink = SliceSink::new(&mut buf);
        let n = jar.write_cookie_header(b"many.example.com", b"/a/b/c", true, now, &mut sink).unwrap();
        let mut expected = Vec::new();
        for (idx, c) in matched.iter().enumerate() {
            if idx > 0 {
                expected.extend_from_slice(b"; ");
            }
            expected.extend_from_slice(c.name);
            expected.push(b'=');
            expected.extend_from_slice(c.value);
        }
        assert_eq!(&sink.as_slice()[..n], expected.as_slice());
    }
}

#[test]
fn cookie_jar_leading_dot_host_rejection_o1_eviction_and_api_coverage() {
    let mut jar = CookieJar::with_seed(0xabc1_2345);
    let now = 1_700_000_000i64;

    // Leading-dot request hosts must be rejected on both store and lookup.
    assert_eq!(jar.store_raw(b"sid=1; Domain=example.com; Path=/", b"api.example.com", b"/", true, now), Ok(true));
    assert_eq!(jar.store_raw(b"bad=1; Path=/", b".example.com", b"/", true, now), Ok(false));
    assert_eq!(jar.store_raw(b"bad2=1; Path=/", b"..example.com", b"/", true, now), Ok(false));
    assert!(jar.matching_cookies(b".example.com", b"/", true, true, now).is_empty());
    assert!(jar.matching_cookies(b"..example.com", b"/", true, true, now).is_empty());
    let mut buf = [0u8; 64];
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!(jar.write_cookie_header(b".example.com", b"/", true, now, &mut sink), Ok(0));
    assert_eq!(sink.len(), 0);

    // store_set_cookie_with_psl direct coverage.
    let sc_psl = SetCookie::new(b"psl_block", b"1").with_domain(b"co.uk").with_path(b"/");
    assert_eq!(jar.store_set_cookie_with_psl(&sc_psl, b"sub.co.uk", b"/", true, now, |d| d == b"co.uk"), Ok(false));
    let sc_ok = SetCookie::new(b"psl_ok", b"2").with_domain(b"app.co.uk").with_path(b"/").with_http_only(true);
    assert_eq!(jar.store_set_cookie_with_psl(&sc_ok, b"sub.app.co.uk", b"/", true, now, |d| d == b"co.uk"), Ok(true));
    let sc_js = SetCookie::new(b"js_ok", b"3").with_domain(b"app.co.uk").with_path(b"/");
    assert_eq!(jar.store_set_cookie_with_psl(&sc_js, b"sub.app.co.uk", b"/", true, now, |d| d == b"co.uk"), Ok(true));

    // write_cookie_header_for_api excludes HttpOnly when is_http_api = false and includes it when true.
    let mut api_buf = [0u8; 64];
    let mut api_sink = SliceSink::new(&mut api_buf);
    let n_http = jar.write_cookie_header_for_api(b"sub.app.co.uk", b"/", true, true, now, &mut api_sink).unwrap();
    assert_eq!(&api_sink.as_slice()[..n_http], b"psl_ok=2; js_ok=3");
    api_sink.clear();
    let n_js = jar.write_cookie_header_for_api(b"sub.app.co.uk", b"/", true, false, now, &mut api_sink).unwrap();
    assert_eq!(&api_sink.as_slice()[..n_js], b"js_ok=3");

    // O(1) global eviction order: verify exact FIFO eviction across distinct domains and replacement growth with exclude_slot.
    let limits = CookieJarLimits::new().with_max_cookies(4).with_max_per_domain(4).with_max_bytes(80);
    let mut evict_jar = CookieJar::with_seed_and_limits(0x7777, limits);
    assert_eq!(evict_jar.store_raw(b"a=1; Path=/", b"d0.test", b"/", true, now), Ok(true));
    assert_eq!(evict_jar.store_raw(b"b=2; Path=/", b"d1.test", b"/", true, now), Ok(true));
    assert_eq!(evict_jar.store_raw(b"c=3; Path=/", b"d2.test", b"/", true, now), Ok(true));
    assert_eq!(evict_jar.store_raw(b"d=4; Path=/", b"d3.test", b"/", true, now), Ok(true));
    // Replacing oldest cookie 'a' with a much larger value must evict 'b' (next oldest) while preserving 'a' (exclude_slot)!
    assert_eq!(evict_jar.store_raw(b"a=12345678901234567890123456789012345678901234567890; Path=/", b"d0.test", b"/", true, now), Ok(true));
    assert_eq!(evict_jar.matching_cookies(b"d0.test", b"/", true, true, now).len(), 1);
    assert!(evict_jar.matching_cookies(b"d1.test", b"/", true, true, now).is_empty());
    // Inserting a 5th cookie when at max_cookies must evict oldest remaining ('a' has creation_seq 1).
    let limits2 = CookieJarLimits::new().with_max_cookies(2).with_max_per_domain(2).with_max_bytes(256);
    let mut fifo = CookieJar::with_seed_and_limits(0x8888, limits2);
    assert_eq!(fifo.store_raw(b"first=1; Path=/", b"d0.test", b"/", true, now), Ok(true));
    assert_eq!(fifo.store_raw(b"second=2; Path=/", b"d1.test", b"/", true, now), Ok(true));
    assert_eq!(fifo.store_raw(b"third=3; Path=/", b"d2.test", b"/", true, now), Ok(true));
    assert!(fifo.matching_cookies(b"d0.test", b"/", true, true, now).is_empty());
    assert_eq!(fifo.matching_cookies(b"d1.test", b"/", true, true, now).len(), 1);
    assert_eq!(fifo.matching_cookies(b"d2.test", b"/", true, true, now).len(), 1);
}
