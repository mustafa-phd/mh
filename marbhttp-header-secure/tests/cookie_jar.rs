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
