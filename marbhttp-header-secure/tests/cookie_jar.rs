//! Integration tests for stateful RFC 6265 `CookieJar`.

#![cfg(feature = "alloc")]

extern crate alloc;

use alloc::vec::Vec;
use marbhttp_header_secure::{
    cookie::{CookieError, CookieJar, CookieJarLimits, HttpDate, SameSite, SetCookie},
    ByteSink, SinkOverflow, SliceSink,
};

const NOW: i64 = 1_700_000_000;

fn header_of(jar: &CookieJar, host: &[u8], path: &[u8], secure: bool, now: i64) -> Vec<u8> {
    let mut out = Vec::new();
    let n = jar.write_cookie_header(host, path, secure, now, &mut out).unwrap();
    assert_eq!(n, out.len());
    out
}

#[test]
fn cookie_jar_rfc6265_storage_replacement_and_sorting() {
    let mut jar = CookieJar::with_seed(0x1234_5678_9abc_def0);
    for (raw, host) in [
        (b"host_c=1; Path=/".as_slice(), b"API.Example.COM".as_slice()),
        (b"dom_root=a; Domain=.Example.COM; Path=/", b"api.example.com"),
        (b"dom_v1=b; Domain=example.com; Path=/v1", b"api.example.com"),
        (b"dom_deep=c; Domain=example.com; Path=/v1/items", b"api.example.com"),
    ] {
        assert!(jar.store_raw(raw, host, b"/v1/items", true, NOW).unwrap());
    }
    assert_eq!((jar.len(), jar.domain_count()), (4, 2));
    assert_eq!(header_of(&jar, b"api.example.com", b"/v1/items", true, NOW), b"dom_deep=c; dom_v1=b; host_c=1; dom_root=a");

    assert!(jar.store_raw(b"host_c=updated_longer_value; Path=/", b"api.example.com", b"/", true, NOW + 10).unwrap());
    assert_eq!(jar.len(), 4);
    assert_eq!(header_of(&jar, b"api.example.com", b"/v1/items", true, NOW + 10), b"dom_deep=c; dom_v1=b; host_c=updated_longer_value; dom_root=a");
    assert_eq!(header_of(&jar, b"sub.api.example.com", b"/v1/items", true, NOW + 10), b"dom_deep=c; dom_v1=b; dom_root=a");
    assert!(header_of(&jar, b"other.org", b"/", true, NOW + 10).is_empty());
}

#[test]
fn cookie_jar_expiry_max_age_precedence_and_eviction() {
    let mut jar = CookieJar::with_seed(42);
    assert!(jar.store_raw(b"keep=1; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/", b"example.com", b"/", true, NOW).unwrap());
    let matched = jar.matching_cookies(b"example.com", b"/", true, true, NOW + 30);
    assert_eq!((jar.len(), matched.len(), matched[0].expires_at, matched[0].persistent), (1, 1, Some(NOW + 60), true));
    assert!(jar.matching_cookies(b"example.com", b"/", true, true, NOW + 60).is_empty());

    assert!(!jar.store_raw(b"keep=gone; Max-Age=0; Expires=Fri, 31 Dec 9999 23:59:59 GMT; Path=/", b"example.com", b"/", true, NOW + 10).unwrap());
    assert_eq!(jar.len(), 0);

    let (t0, t_exp) = (HttpDate::from_unix_secs(NOW).unwrap(), HttpDate::from_unix_secs(NOW + 120).unwrap());
    assert!(jar.store_raw_at(b"sess=s; Path=/", b"example.com", b"/", true, t0).unwrap());
    assert!(jar.store_raw_at(b"pers=p; Max-Age=100; Path=/", b"example.com", b"/", true, t0).unwrap());
    assert_eq!((jar.len(), jar.purge_expired_at(t_exp), jar.len()), (2, 1, 1));
    assert_eq!(jar.matching_cookies_at(b"example.com", b"/", true, true, t_exp)[0].name, b"sess");

    assert!(jar.store_raw(b"pers2=p2; Max-Age=500; Path=/", b"example.com", b"/", true, NOW).unwrap());
    assert_eq!((jar.clear_session_cookies(), jar.len(), jar.matching_cookies(b"example.com", b"/", true, true, NOW)[0].name), (1, 1, b"pers2".as_slice()));
    jar.clear();
    assert!(jar.is_empty() && jar.domain_count() == 0);
}

#[test]
fn cookie_jar_security_prefixes_ip_literals_psl_and_flags() {
    let mut jar = CookieJar::with_seed(7);
    for (raw, sec, err) in [
        (b"__Secure-id=1; Path=/".as_slice(), true, CookieError::InsecurePrefix),
        (b"__Secure-id=1; Secure; Path=/", false, CookieError::InsecurePrefix),
        (b"__Host-tok=1; Secure; Domain=example.com; Path=/", true, CookieError::InsecurePrefix),
        (b"__Host-tok=1; Secure; Path=/sub", true, CookieError::InsecurePrefix),
        (b"__Host-tok=1; Secure; Path=/", false, CookieError::InsecurePrefix),
        (b"a=1; SameSite=None", true, CookieError::SameSiteNoneWithoutSecure),
        (b"a=1; Partitioned", true, CookieError::PartitionedWithoutSecure),
    ] {
        assert_eq!(jar.store_raw(raw, b"example.com", b"/", sec, NOW), Err(err));
    }
    assert!(jar.store_raw(b"__Secure-id=1; Secure; HttpOnly; SameSite=Strict; Partitioned; Path=/", b"example.com", b"/", true, NOW).unwrap());
    assert!(jar.store_raw(b"__Host-tok=1; Secure; Path=/", b"example.com", b"/", true, NOW).unwrap());

    let cookies = jar.matching_cookies(b"example.com", b"/", true, true, NOW);
    assert_eq!(cookies.len(), 2);
    assert_eq!((cookies[0].name, cookies[0].secure, cookies[0].http_only, cookies[0].same_site, cookies[0].partitioned, cookies[0].host_only), (b"__Secure-id".as_slice(), true, true, Some(SameSite::Strict), true, true));
    assert!(jar.matching_cookies(b"example.com", b"/", false, true, NOW).is_empty());
    let js_visible = jar.matching_cookies(b"example.com", b"/", true, false, NOW);
    assert_eq!((js_visible.len(), js_visible[0].name), (1, b"__Host-tok".as_slice()));

    for (raw, host, ok) in [
        (b"ip_ho=1; Path=/".as_slice(), b"127.0.0.1".as_slice(), true),
        (b"ip_dom=1; Domain=127.0.0.1; Path=/", b"127.0.0.1", false),
        (b"v6_ho=1; Path=/", b"[::1]", true),
        (b"v6_dom=1; Domain=[::1]; Path=/", b"[::1]", false),
    ] {
        assert_eq!(jar.store_raw(raw, host, b"/", false, NOW).unwrap(), ok);
    }
    assert_eq!((jar.matching_cookies(b"127.0.0.1", b"/", false, true, NOW).len(), jar.matching_cookies(b"[::1]", b"/", false, true, NOW).len()), (1, 1));

    let is_psl = |d: &[u8]| d == b"co.uk" || d == b"com";
    assert!(!jar.store_raw_with_psl(b"super=1; Domain=co.uk; Path=/", b"app.co.uk", b"/", true, NOW, is_psl).unwrap());
    assert!(jar.matching_cookies(b"app.co.uk", b"/", true, true, NOW).is_empty());
    assert!(jar.store_raw_with_psl(b"exact_psl=1; Domain=co.uk; Path=/", b"co.uk", b"/", true, NOW, is_psl).unwrap());
    let exact = jar.matching_cookies(b"co.uk", b"/", true, true, NOW);
    assert!(exact.len() == 1 && exact[0].host_only && jar.matching_cookies(b"evil.co.uk", b"/", true, true, NOW).is_empty());
}

#[test]
fn cookie_jar_limits_eviction_compaction_and_sink_rollback() {
    let limits = CookieJarLimits::new().with_max_cookies(6).with_max_per_domain(3).with_max_bytes(256);
    let mut jar = CookieJar::with_seed_and_limits(99, limits);
    for i in 0..5u8 {
        assert!(jar.store_raw(alloc::format!("k{i}=v{i}; Path=/").as_bytes(), b"a.example.com", b"/", true, NOW).unwrap());
    }
    let names: Vec<&[u8]> = jar.matching_cookies(b"a.example.com", b"/", true, true, NOW).iter().map(|c| c.name).collect();
    assert_eq!((jar.len(), names), (3, alloc::vec![b"k2".as_slice(), b"k3", b"k4"]));

    for d in 0..5u8 {
        assert!(jar.store_raw(alloc::format!("x{d}=val; Path=/").as_bytes(), alloc::format!("d{d}.example.org").as_bytes(), b"/", true, NOW).unwrap());
    }
    assert!(jar.len() <= limits.max_cookies && jar.live_bytes() <= limits.max_bytes);
    assert!(!jar.store_raw(alloc::format!("big={}", "a".repeat(300)).as_bytes(), b"example.com", b"/", true, NOW).unwrap());

    for i in 0..200u32 {
        assert!(jar.store_raw(alloc::format!("churn=val_{i:04}; Path=/").as_bytes(), b"churn.example.com", b"/", true, NOW).unwrap());
    }
    assert!(jar.len() <= limits.max_cookies && jar.live_bytes() <= limits.max_bytes);

    let mut small = [0u8; 4];
    let mut sink = SliceSink::new(&mut small);
    sink.try_extend_from_slice(b"ab").unwrap();
    assert_eq!((jar.write_cookie_header(b"churn.example.com", b"/", true, NOW, &mut sink), sink.as_slice()), (Err(SinkOverflow), b"ab".as_slice()));

    for (n, v, err) in [(b"".as_slice(), b"1".as_slice(), CookieError::EmptyName), (b"bad name", b"1", CookieError::InvalidName), (b"ok", b"bad val", CookieError::InvalidValue)] {
        assert_eq!(jar.store_set_cookie(&SetCookie::new(n, v), b"example.com", b"/", true, NOW), Err(err));
    }
}

#[cfg(feature = "std")]
#[test]
fn cookie_jar_std_now_convenience_wrappers() {
    let mut jar = CookieJar::new();
    assert!(jar.store_raw_now(b"live=yes; Max-Age=3600; Path=/", b"example.com", b"/", true).unwrap());
    assert!(jar.store_set_cookie_now(&SetCookie::new(b"s2", b"ok").with_path(b"/"), b"example.com", b"/", true).unwrap());
    let mut out = Vec::new();
    let n = jar.write_cookie_header_now(b"example.com", b"/", true, &mut out).unwrap();
    assert_eq!((jar.matching_cookies_now(b"example.com", b"/", true, true).len(), &out[..n], jar.purge_expired_now()), (2, b"live=yes; s2=ok".as_slice(), 0));
}

#[test]
fn cookie_jar_rfc6265bis_secure_origin_protection() {
    let mut jar = CookieJar::with_seed(0x5ec0_1234);
    assert!(!jar.store_raw(b"sid=secret; Secure; Path=/", b"api.example.com", b"/", false, NOW).unwrap() && jar.is_empty());
    assert!(jar.store_raw(b"sid=secret; Secure; Path=/app", b"api.example.com", b"/app", true, NOW).unwrap());

    for (raw, host, path, dt) in [
        (b"sid=hijacked; Path=/app".as_slice(), b"api.example.com".as_slice(), b"/app".as_slice(), 1),
        (b"sid=hijacked; Secure; Path=/app", b"api.example.com", b"/app", 1),
        (b"sid=gone; Max-Age=0; Path=/app", b"api.example.com", b"/app", 2),
        (b"sid=gone; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/app", b"api.example.com", b"/app", 2),
        (b"sid=shadow_dom; Domain=example.com; Path=/", b"api.example.com", b"/", 3),
        (b"sid=shadow_parent; Domain=example.com; Path=/app", b"example.com", b"/app", 3),
        (b"sid=shadow_root; Path=/", b"api.example.com", b"/", 3),
        (b"sid=shadow_sub; Path=/app/v1", b"api.example.com", b"/app/v1", 3),
    ] {
        assert!(!jar.store_raw(raw, host, path, false, NOW + dt).unwrap());
    }
    let cur = jar.matching_cookies(b"api.example.com", b"/app", true, true, NOW + 3);
    assert_eq!((jar.len(), cur.len(), cur[0].value, cur[0].secure), (1, 1, b"secret".as_slice(), true));

    assert!(jar.store_raw(b"sid=public_ok; Path=/public", b"api.example.com", b"/public", false, NOW + 4).unwrap());
    assert!(jar.store_raw(b"sid=other_ok; Path=/app", b"other.org", b"/app", false, NOW + 4).unwrap());
    assert_eq!(jar.len(), 3);

    assert!(jar.store_raw(b"domsec=v1; Secure; Domain=example.com; Path=/", b"example.com", b"/", true, NOW + 5).unwrap());
    assert!(!jar.store_raw(b"domsec=evil; Path=/sub", b"sub.example.com", b"/sub", false, NOW + 6).unwrap());
    assert!(!jar.store_raw(b"domsec=gone; Max-Age=0; Domain=example.com; Path=/", b"sub.example.com", b"/", false, NOW + 6).unwrap());
    let dom_cur = jar.matching_cookies(b"sub.example.com", b"/sub", true, true, NOW + 6);
    assert_eq!((dom_cur.len(), dom_cur[0].name, dom_cur[0].value, dom_cur[0].secure), (1, b"domsec".as_slice(), b"v1".as_slice(), true));

    assert!(jar.store_raw(b"temp=sec; Secure; Max-Age=10; Path=/", b"exp.example.com", b"/", true, NOW).unwrap());
    assert!(!jar.store_raw(b"temp=insec; Path=/", b"exp.example.com", b"/", false, NOW + 5).unwrap());
    assert!(jar.store_raw(b"temp=insec; Path=/", b"exp.example.com", b"/", false, NOW + 10).unwrap());
    let exp_cur = jar.matching_cookies(b"exp.example.com", b"/", false, true, NOW + 10);
    assert_eq!((exp_cur.len(), exp_cur[0].value, exp_cur[0].secure), (1, b"insec".as_slice(), false));

    assert!(jar.store_raw(b"sid=updated; Secure; Path=/app", b"api.example.com", b"/app", true, NOW + 11).unwrap());
    assert_eq!(jar.matching_cookies(b"api.example.com", b"/app", true, true, NOW + 11)[0].value, b"updated");
    assert!(jar.store_raw(b"sid=downgraded; Path=/app", b"api.example.com", b"/app", true, NOW + 12).unwrap());
    let dg = jar.matching_cookies(b"api.example.com", b"/app", false, true, NOW + 12);
    assert_eq!((dg.len(), dg[0].value, dg[0].secure), (1, b"downgraded".as_slice(), false));
    assert!(!jar.store_raw(b"sid=gone; Max-Age=0; Path=/app", b"api.example.com", b"/app", true, NOW + 13).unwrap());
    assert!(!jar.matching_cookies(b"api.example.com", b"/app", true, true, NOW + 13).iter().any(|c| c.name == b"sid"));
}

#[test]
fn cookie_jar_stack_and_heap_spill_sorting_parity() {
    let limits = CookieJarLimits::new().with_max_cookies(256).with_max_per_domain(128).with_max_bytes(65_536);
    let mut jar = CookieJar::with_seed_and_limits(0xfeed_face, limits);
    let paths = [b"/".as_slice(), b"/a", b"/a/b", b"/a/b/c"];
    for total in [16usize, 48, 80] {
        jar.clear();
        for i in 0..total {
            let hdr = alloc::format!("c{i:02}=v{i:02}; Path={}", core::str::from_utf8(paths[i % paths.len()]).unwrap());
            assert!(jar.store_raw(hdr.as_bytes(), b"many.example.com", b"/a/b/c", true, NOW).unwrap());
        }
        let matched = jar.matching_cookies(b"many.example.com", b"/a/b/c", true, true, NOW);
        assert_eq!(matched.len(), total);
        for pair in matched.windows(2) {
            assert!(pair[0].path.len() > pair[1].path.len() || (pair[0].path.len() == pair[1].path.len() && pair[0].creation_seq < pair[1].creation_seq));
        }
        let mut buf = [0u8; 2048];
        let mut sink = SliceSink::new(&mut buf);
        let n = jar.write_cookie_header(b"many.example.com", b"/a/b/c", true, NOW, &mut sink).unwrap();
        let expected: Vec<u8> = matched.iter().map(|c| [c.name, b"=", c.value].concat()).collect::<Vec<_>>().join(&b"; "[..]);
        assert_eq!(&sink.as_slice()[..n], expected.as_slice());
    }
}

#[test]
fn cookie_jar_leading_dot_host_rejection_o1_eviction_and_api_coverage() {
    let mut jar = CookieJar::with_seed(0xabc1_2345);
    assert_eq!(jar.store_raw(b"sid=1; Domain=example.com; Path=/", b"api.example.com", b"/", true, NOW), Ok(true));
    for (raw, host) in [(b"bad=1; Path=/".as_slice(), b".example.com".as_slice()), (b"bad2=1; Path=/", b"..example.com")] {
        assert_eq!(jar.store_raw(raw, host, b"/", true, NOW), Ok(false));
        assert!(jar.matching_cookies(host, b"/", true, true, NOW).is_empty());
    }
    let mut buf = [0u8; 64];
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!((jar.write_cookie_header(b".example.com", b"/", true, NOW, &mut sink), sink.len()), (Ok(0), 0));

    let psl = |d: &[u8]| d == b"co.uk";
    assert_eq!(jar.store_set_cookie_with_psl(&SetCookie::new(b"psl_block", b"1").with_domain(b"co.uk").with_path(b"/"), b"sub.co.uk", b"/", true, NOW, psl), Ok(false));
    assert_eq!(jar.store_set_cookie_with_psl(&SetCookie::new(b"psl_ok", b"2").with_domain(b"app.co.uk").with_path(b"/").with_http_only(true), b"sub.app.co.uk", b"/", true, NOW, psl), Ok(true));
    assert_eq!(jar.store_set_cookie_with_psl(&SetCookie::new(b"js_ok", b"3").with_domain(b"app.co.uk").with_path(b"/"), b"sub.app.co.uk", b"/", true, NOW, psl), Ok(true));

    let n_http = jar.write_cookie_header_for_api(b"sub.app.co.uk", b"/", true, true, NOW, &mut sink).unwrap();
    assert_eq!(&sink.as_slice()[..n_http], b"psl_ok=2; js_ok=3");
    sink.clear();
    let n_js = jar.write_cookie_header_for_api(b"sub.app.co.uk", b"/", true, false, NOW, &mut sink).unwrap();
    assert_eq!(&sink.as_slice()[..n_js], b"js_ok=3");

    let mut evict_jar = CookieJar::with_seed_and_limits(0x7777, CookieJarLimits::new().with_max_cookies(4).with_max_per_domain(4).with_max_bytes(80));
    for (raw, host) in [(b"a=1; Path=/".as_slice(), b"d0.test".as_slice()), (b"b=2; Path=/", b"d1.test"), (b"c=3; Path=/", b"d2.test"), (b"d=4; Path=/", b"d3.test")] {
        assert_eq!(evict_jar.store_raw(raw, host, b"/", true, NOW), Ok(true));
    }
    assert_eq!(evict_jar.store_raw(b"a=12345678901234567890123456789012345678901234567890; Path=/", b"d0.test", b"/", true, NOW), Ok(true));
    assert_eq!((evict_jar.matching_cookies(b"d0.test", b"/", true, true, NOW).len(), evict_jar.matching_cookies(b"d1.test", b"/", true, true, NOW).len()), (1, 0));

    let mut fifo = CookieJar::with_seed_and_limits(0x8888, CookieJarLimits::new().with_max_cookies(2).with_max_per_domain(2).with_max_bytes(256));
    for (raw, host) in [(b"first=1; Path=/".as_slice(), b"d0.test".as_slice()), (b"second=2; Path=/", b"d1.test"), (b"third=3; Path=/", b"d2.test")] {
        assert_eq!(fifo.store_raw(raw, host, b"/", true, NOW), Ok(true));
    }
    assert_eq!((fifo.matching_cookies(b"d0.test", b"/", true, true, NOW).len(), fifo.matching_cookies(b"d1.test", b"/", true, true, NOW).len(), fifo.matching_cookies(b"d2.test", b"/", true, true, NOW).len()), (0, 1, 1));
}

#[test]
fn cookie_jar_rfc6265bis_samesite_request_context_filtering() {
    use marbhttp_header_secure::cookie::CookieRequestContext;

    let mut jar = CookieJar::with_seed(0x5a3e_517e);
    for raw in [
        b"strict=1; Path=/; Secure; SameSite=Strict".as_slice(),
        b"lax=2; Path=/; Secure; SameSite=Lax",
        b"def=3; Path=/; Secure",
        b"none_sec=4; Path=/; Secure; SameSite=None",
        b"http_only=5; Path=/; Secure; HttpOnly; SameSite=None",
    ] {
        assert!(jar.store_raw_in_context(raw, b"api.example.com", b"/", true, NOW, CookieRequestContext::SAME_SITE).unwrap());
    }

    let hdr_ctx = |ctx: CookieRequestContext<'_>| -> Vec<u8> {
        let mut buf = [0u8; 256];
        let mut sink = SliceSink::new(&mut buf);
        let n = jar.write_cookie_header_in_context(b"api.example.com", b"/v1", true, NOW, ctx, &mut sink).unwrap();
        sink.as_slice()[..n].to_vec()
    };

    // Same-site HTTP request gets all 5 cookies in creation order.
    assert_eq!(hdr_ctx(CookieRequestContext::SAME_SITE), b"strict=1; lax=2; def=3; none_sec=4; http_only=5");
    // Same-site non-HTTP API omits HttpOnly.
    assert_eq!(hdr_ctx(CookieRequestContext::SAME_SITE.with_http_api(false)), b"strict=1; lax=2; def=3; none_sec=4");
    // Cross-site top-level safe navigation includes Lax, default-Lax, and None; Secure, but excludes Strict.
    assert_eq!(hdr_ctx(CookieRequestContext::CROSS_SITE_TOP_LEVEL_NAVIGATION), b"lax=2; def=3; none_sec=4; http_only=5");
    // Cross-site subresource emits ONLY SameSite=None; Secure cookies.
    assert_eq!(hdr_ctx(CookieRequestContext::CROSS_SITE_SUBRESOURCE), b"none_sec=4; http_only=5");
    // Cross-site subresource over insecure HTTP omits even SameSite=None; Secure.
    let mut empty_buf = [0u8; 64];
    let mut empty_sink = SliceSink::new(&mut empty_buf);
    assert_eq!(jar.write_cookie_header_in_context(b"api.example.com", b"/v1", false, NOW, CookieRequestContext::CROSS_SITE_SUBRESOURCE, &mut empty_sink), Ok(0));
}

#[test]
fn cookie_jar_chips_partition_key_isolation_and_lifecycle() {
    use marbhttp_header_secure::cookie::CookieRequestContext;

    let mut jar = CookieJar::with_seed(0xc41b_5001);
    let ctx_site_a = CookieRequestContext::CROSS_SITE_SUBRESOURCE.with_partition_key(b"https://Site-A.Example");
    let ctx_site_b = CookieRequestContext::CROSS_SITE_SUBRESOURCE.with_partition_key(b"https://site-b.example");
    let ctx_no_pk = CookieRequestContext::CROSS_SITE_SUBRESOURCE;

    // Partitioned without Secure is rejected with PartitionedWithoutSecure.
    assert_eq!(jar.store_raw_in_context(b"p=bad; Path=/; Partitioned", b"embed.cdn.test", b"/", true, NOW, ctx_site_a), Err(CookieError::PartitionedWithoutSecure));
    // Partitioned without a caller-provided partition key is ignored (Ok(false)).
    assert_eq!(jar.store_raw_in_context(b"p=no_pk; Path=/; Secure; SameSite=None; Partitioned", b"embed.cdn.test", b"/", true, NOW, ctx_no_pk), Ok(false));
    assert!(jar.is_empty());

    // Store identical (domain, name, path) under site A, site B, and unpartitioned: all 3 coexist!
    assert_eq!(jar.store_raw_in_context(b"sid=from_a; Path=/; Secure; SameSite=None; Partitioned", b"embed.cdn.test", b"/", true, NOW, ctx_site_a), Ok(true));
    assert_eq!(jar.store_raw_in_context(b"sid=from_b; Path=/; Secure; SameSite=None; Partitioned", b"embed.cdn.test", b"/", true, NOW, ctx_site_b), Ok(true));
    assert_eq!(jar.store_raw_in_context(b"sid=unpart; Path=/; Secure; SameSite=None", b"embed.cdn.test", b"/", true, NOW, ctx_site_a), Ok(true));
    assert_eq!(jar.len(), 3);

    // Matching under site A (case-insensitive partition key) returns site A's partitioned cookie + unpartitioned cookie, never site B's.
    let m_a = jar.matching_cookies_in_context(b"embed.cdn.test", b"/", true, NOW, CookieRequestContext::CROSS_SITE_SUBRESOURCE.with_partition_key(b"https://site-a.example"));
    assert_eq!(m_a.len(), 2);
    assert_eq!((m_a[0].value, m_a[0].partitioned, m_a[0].partition_key), (b"from_a".as_slice(), true, Some(b"https://site-a.example".as_slice())));
    assert_eq!((m_a[1].value, m_a[1].partitioned, m_a[1].partition_key), (b"unpart".as_slice(), false, None));

    // Matching under site B returns site B's partitioned cookie + unpartitioned cookie.
    let m_b = jar.matching_cookies_in_context(b"embed.cdn.test", b"/", true, NOW, ctx_site_b);
    assert_eq!(m_b.len(), 2);
    assert_eq!((m_b[0].value, m_b[0].partition_key), (b"from_b".as_slice(), Some(b"https://site-b.example".as_slice())));
    assert_eq!((m_b[1].value, m_b[1].partition_key), (b"unpart".as_slice(), None));

    // Matching under an unknown site C returns only the unpartitioned cookie.
    let m_c = jar.matching_cookies_in_context(b"embed.cdn.test", b"/", true, NOW, CookieRequestContext::CROSS_SITE_SUBRESOURCE.with_partition_key(b"https://site-c.example"));
    assert_eq!((m_c.len(), m_c[0].value, m_c[0].partition_key), (1, b"unpart".as_slice(), None));

    // Legacy non-context matching does NOT leak CHIPS-partitioned cookies.
    let legacy = jar.matching_cookies(b"embed.cdn.test", b"/", true, true, NOW);
    assert_eq!((legacy.len(), legacy[0].value), (1, b"unpart".as_slice()));

    // In-place replacement within site A preserves site B and unpartitioned cookies.
    assert_eq!(jar.store_raw_in_context(b"sid=from_a_v2; Path=/; Secure; SameSite=None; Partitioned", b"embed.cdn.test", b"/", true, NOW + 5, ctx_site_a), Ok(true));
    assert_eq!(jar.len(), 3);
    assert_eq!(jar.matching_cookies_in_context(b"embed.cdn.test", b"/", true, NOW + 5, ctx_site_a)[0].value, b"from_a_v2");
    assert_eq!(jar.matching_cookies_in_context(b"embed.cdn.test", b"/", true, NOW + 5, ctx_site_b)[0].value, b"from_b");

    // Expiration removal (Max-Age=0) in site A removes ONLY site A's partitioned cookie.
    assert_eq!(jar.store_raw_in_context(b"sid=gone; Max-Age=0; Path=/; Secure; SameSite=None; Partitioned", b"embed.cdn.test", b"/", true, NOW + 10, ctx_site_a), Ok(false));
    assert_eq!(jar.len(), 2);
    let after_a = jar.matching_cookies_in_context(b"embed.cdn.test", b"/", true, NOW + 10, ctx_site_a);
    assert_eq!((after_a.len(), after_a[0].value), (1, b"unpart".as_slice()));
    let after_b = jar.matching_cookies_in_context(b"embed.cdn.test", b"/", true, NOW + 10, ctx_site_b);
    assert_eq!((after_b.len(), after_b[0].value), (2, b"from_b".as_slice()));

    // Context + PSL rejection still blocks public-suffix supercookies.
    let is_psl = |d: &[u8]| d == b"co.uk";
    assert_eq!(jar.store_raw_in_context_with_psl(b"sup=1; Domain=co.uk; Path=/; Secure; SameSite=None; Partitioned", (b"app.co.uk", b"/", true), NOW + 10, ctx_site_a, is_psl), Ok(false));
}

#[test]
fn cookie_jar_insecure_subdomain_cannot_attack_parent_host_only_secure_cookie() {
    let mut jar = CookieJar::with_seed(0x5ec0_495a);

    // Parent HTTPS origin sets a host-only Secure cookie on example.com (Path=/).
    assert_eq!(jar.store_raw(b"sid=secret_parent; Secure; Path=/", b"example.com", b"/", true, NOW), Ok(true));
    // Also set a host-only Secure cookie on a subpath /app.
    assert_eq!(jar.store_raw(b"app_tok=secret_app; Secure; Path=/app", b"example.com", b"/app", true, NOW), Ok(true));
    // Also set a host-only Secure cookie on intermediate subdomain b.example.com.
    assert_eq!(jar.store_raw(b"mid=secret_mid; Secure; Path=/", b"b.example.com", b"/", true, NOW), Ok(true));
    assert_eq!(jar.len(), 3);

    // 1. Overwrite / downgrade attempt from insecure HTTP subdomain using Domain=example.com.
    assert_eq!(jar.store_raw(b"sid=evil; Domain=example.com; Path=/", b"sub.example.com", b"/", false, NOW + 1), Ok(false));
    // 2. Deletion attempt via Max-Age=0 from insecure HTTP subdomain.
    assert_eq!(jar.store_raw(b"sid=gone; Domain=example.com; Path=/; Max-Age=0", b"sub.example.com", b"/", false, NOW + 1), Ok(false));
    // 3. Deletion attempt via past Expires from insecure HTTP subdomain.
    assert_eq!(jar.store_raw(b"sid=gone; Domain=example.com; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT", b"sub.example.com", b"/", false, NOW + 1), Ok(false));
    // 4. Subpath shadowing: parent has Path=/, HTTP subdomain tries Domain=example.com; Path=/admin.
    assert_eq!(jar.store_raw(b"sid=shadow; Domain=example.com; Path=/admin", b"sub.example.com", b"/admin", false, NOW + 1), Ok(false));
    // 5. Reverse subpath shadowing: parent has Path=/app, HTTP subdomain tries Domain=example.com; Path=/.
    assert_eq!(jar.store_raw(b"app_tok=shadow_root; Domain=example.com; Path=/", b"sub.example.com", b"/", false, NOW + 1), Ok(false));
    // 6. Subpath shadowing under /app/v1: parent has Path=/app, HTTP subdomain tries Domain=example.com; Path=/app/v1.
    assert_eq!(jar.store_raw(b"app_tok=shadow_sub; Domain=example.com; Path=/app/v1", b"sub.example.com", b"/app/v1", false, NOW + 1), Ok(false));
    // 7. Multi-level subdomain (a.b.example.com) targeting Domain=example.com must NOT shadow intermediate b.example.com's host-only Secure cookie.
    assert_eq!(jar.store_raw(b"mid=evil_mid; Domain=example.com; Path=/", b"a.b.example.com", b"/", false, NOW + 1), Ok(false));

    // Verify all 3 original Secure cookies remain intact and untouched!
    assert_eq!(jar.len(), 3);
    assert_eq!(header_of(&jar, b"example.com", b"/app/v1", true, NOW + 2), b"app_tok=secret_app; sid=secret_parent");
    assert_eq!(header_of(&jar, b"b.example.com", b"/", true, NOW + 2), b"mid=secret_mid");
    assert_eq!(header_of(&jar, b"example.com", b"/admin", true, NOW + 2), b"sid=secret_parent");

    // Non-conflicting cookie name from HTTP subdomain on Domain=example.com IS still allowed.
    assert_eq!(jar.store_raw(b"other=ok; Domain=example.com; Path=/", b"sub.example.com", b"/", false, NOW + 2), Ok(true));
    assert_eq!(header_of(&jar, b"example.com", b"/", false, NOW + 2), b"other=ok");

    // Non-overlapping path on same name IS still allowed (e.g. parent has /app, HTTP sets /other).
    assert_eq!(jar.store_raw(b"app_tok=unrelated; Domain=example.com; Path=/other", b"sub.example.com", b"/other", false, NOW + 2), Ok(true));
    assert_eq!(header_of(&jar, b"example.com", b"/app", true, NOW + 2), b"app_tok=secret_app; sid=secret_parent; other=ok");
}

#[test]
fn cookie_jar_default_limits_stale_bucket_shift_cannot_bypass_secure_protection() {
    // Regression test for P1 f75d7357 using CookieJarLimits::DEFAULT (1 MiB max_bytes).
    // Fill near 1 MiB with expired domains so probe chains collide with victim.example;
    // then upgrade victim.example's cookie from non-Secure -> Secure with a larger value
    // that forces purge_expired_except / evict_oldest_global and backward-shifts victim's bucket.
    let pad_60k = alloc::vec![b'x'; 60 * 1024];
    let grow_80k = alloc::vec![b'S'; 80 * 1024];

    for seed in [1u64, 7, 42, 0x9e37_79b9_7f4a_7c15] {
        let mut jar = CookieJar::with_seed(seed);
        assert_eq!(jar.limits(), CookieJarLimits::DEFAULT);

        // Insert 16 expired domains (~960 KiB) plus victim.example (~30 B).
        for i in 0..16usize {
            let host = alloc::format!("exp{i}.shift.test");
            let sc = SetCookie::new(b"blob", &pad_60k).with_path(b"/").with_max_age(1);
            assert_eq!(jar.store_set_cookie(&sc, host.as_bytes(), b"/", false, NOW), Ok(true));
        }
        assert_eq!(jar.store_raw(b"sid=init; Path=/", b"victim.example", b"/", false, NOW), Ok(true));
        // Insert one more expired domain so total is ~1,020 KiB (just below 1 MiB).
        let sc_last = SetCookie::new(b"blob", &pad_60k).with_path(b"/").with_max_age(1);
        assert_eq!(jar.store_set_cookie(&sc_last, b"exp16.shift.test", b"/", false, NOW), Ok(true));

        // Advance time so all exp*.shift.test cookies are expired, then replace victim.example's
        // cookie with a larger Secure cookie (growth ~80 KiB pushes live_bytes > 1 MiB,
        // triggering purge_expired_except and backward-shift deletion in domain_table).
        let sc_upgrade = SetCookie::new(b"sid", &grow_80k).with_path(b"/").with_secure(true);
        assert_eq!(jar.store_set_cookie(&sc_upgrade, b"victim.example", b"/", true, NOW + 10), Ok(true));
        assert_eq!(jar.len(), 1);

        // An insecure HTTP origin MUST NOT be able to overwrite or delete the Secure cookie!
        assert_eq!(jar.store_raw(b"sid=hijacked; Path=/", b"victim.example", b"/", false, NOW + 11), Ok(false));
        assert_eq!(jar.store_raw(b"sid=gone; Max-Age=0; Path=/", b"victim.example", b"/", false, NOW + 11), Ok(false));
        assert_eq!(jar.store_raw(b"sid=gone; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/", b"victim.example", b"/", false, NOW + 11), Ok(false));

        let matched = jar.matching_cookies(b"victim.example", b"/", true, true, NOW + 12);
        assert_eq!(matched.len(), 1);
        assert!(matched[0].secure);
        assert_eq!(matched[0].value, grow_80k.as_slice());
    }
}

#[test]
fn cookie_jar_500_same_domain_o1_scaling_eviction_and_slot_stage_tiers() {
    assert!(core::mem::size_of::<CookieJar>() <= 192);

    // Exercise SlotStage::Empty, One, Small(2..=8), Stack(9..=64), Heap(>64) and 500 same-domain cookies.
    let limits = CookieJarLimits::new().with_max_cookies(600).with_max_per_domain(500).with_max_bytes(4 * 1024 * 1024);
    let mut jar = CookieJar::with_seed_and_limits(0x6b0a_1356, limits);

    // Empty lookup
    assert!(jar.matching_cookies(b"bulk.example.com", b"/", true, true, NOW).is_empty());
    assert!(header_of(&jar, b"bulk.example.com", b"/", true, NOW).is_empty());

    // 1 match (SlotStage::One)
    assert_eq!(jar.store_raw(b"c0=v0; Path=/", b"bulk.example.com", b"/", true, NOW), Ok(true));
    assert_eq!(header_of(&jar, b"bulk.example.com", b"/", true, NOW), b"c0=v0");

    // 5 matches (SlotStage::Small)
    for i in 1..5usize {
        let raw = alloc::format!("c{i}=v{i}; Path=/");
        assert_eq!(jar.store_raw(raw.as_bytes(), b"bulk.example.com", b"/", true, NOW), Ok(true));
    }
    assert_eq!(jar.matching_cookies(b"bulk.example.com", b"/", true, true, NOW).len(), 5);

    // 20 matches (SlotStage::Stack)
    for i in 5..20usize {
        let raw = alloc::format!("c{i}=v{i}; Path=/");
        assert_eq!(jar.store_raw(raw.as_bytes(), b"bulk.example.com", b"/", true, NOW), Ok(true));
    }
    assert_eq!(jar.matching_cookies(b"bulk.example.com", b"/", true, true, NOW).len(), 20);

    // Up to 500 same-domain cookies (SlotStage::Heap + active CookieKeyIndex)
    for i in 20..500usize {
        let raw = alloc::format!("c{i}=v{i}; Path=/");
        assert_eq!(jar.store_raw(raw.as_bytes(), b"bulk.example.com", b"/", true, NOW), Ok(true));
    }
    assert_eq!((jar.len(), jar.domain_count()), (500, 1));

    // In-place replacement of 100 cookies preserves creation_seq order
    for i in 0..100usize {
        let raw = alloc::format!("c{i}=updated_{i}; Path=/");
        assert_eq!(jar.store_raw(raw.as_bytes(), b"bulk.example.com", b"/", true, NOW + 1), Ok(true));
    }
    assert_eq!(jar.len(), 500);
    let all = jar.matching_cookies(b"bulk.example.com", b"/", true, true, NOW + 1);
    assert_eq!(all.len(), 500);
    assert_eq!((all[0].name, all[0].value), (b"c0".as_slice(), b"updated_0".as_slice()));
    assert_eq!((all[499].name, all[499].value), (b"c499".as_slice(), b"v499".as_slice()));

    // Trigger 50 per-domain evictions (evicts oldest c0..c49 in O(1) via tail pointer)
    for i in 500..550usize {
        let raw = alloc::format!("c{i}=v{i}; Path=/");
        assert_eq!(jar.store_raw(raw.as_bytes(), b"bulk.example.com", b"/", true, NOW + 2), Ok(true));
    }
    assert_eq!(jar.len(), 500);
    let after_evict = jar.matching_cookies(b"bulk.example.com", b"/", true, true, NOW + 2);
    assert_eq!(after_evict.len(), 500);
    assert_eq!((after_evict[0].name, after_evict[0].value), (b"c50".as_slice(), b"updated_50".as_slice()));
    assert_eq!((after_evict[499].name, after_evict[499].value), (b"c549".as_slice(), b"v549".as_slice()));

    // Remove 25 cookies via Max-Age=0 in O(1) via CookieKeyIndex + doubly-linked unlink
    for i in 50..75usize {
        let raw = alloc::format!("c{i}=gone; Max-Age=0; Path=/");
        assert_eq!(jar.store_raw(raw.as_bytes(), b"bulk.example.com", b"/", true, NOW + 3), Ok(false));
    }
    assert_eq!(jar.len(), 475);
    let after_del = jar.matching_cookies(b"bulk.example.com", b"/", true, true, NOW + 3);
    assert_eq!(after_del.len(), 475);
    assert_eq!(after_del[0].name, b"c75");
}
