//! Integration tests for stateful RFC 6265 `CookieJar`.

#![cfg(feature = "alloc")]

extern crate alloc;

use alloc::vec::Vec;
use marbhttp_header_secure::{
    cookie::{CookieError, CookieJar, CookieJarLimits, HttpDate, SameSite, SetCookie},
    ByteSink, SinkOverflow, SliceSink,
};

fn header_of(jar: &CookieJar, host: &[u8], path: &[u8], secure: bool, now: i64) -> Vec<u8> {
    let mut out = Vec::new();
    let n = jar.write_cookie_header(host, path, secure, now, &mut out).unwrap();
    assert_eq!(n, out.len());
    out
}

#[test]
fn cookie_jar_rfc6265_storage_replacement_and_sorting() {
    let mut jar = CookieJar::with_seed(0x1234_5678_9abc_def0);
    let now = 1_700_000_000i64;
    for (raw, host) in [
        (b"host_c=1; Path=/".as_slice(), b"API.Example.COM".as_slice()),
        (b"dom_root=a; Domain=.Example.COM; Path=/", b"api.example.com"),
        (b"dom_v1=b; Domain=example.com; Path=/v1", b"api.example.com"),
        (b"dom_deep=c; Domain=example.com; Path=/v1/items", b"api.example.com"),
    ] {
        assert!(jar.store_raw(raw, host, b"/v1/items", true, now).unwrap());
    }
    assert_eq!((jar.len(), jar.domain_count()), (4, 2));
    assert_eq!(header_of(&jar, b"api.example.com", b"/v1/items", true, now), b"dom_deep=c; dom_v1=b; host_c=1; dom_root=a");

    assert!(jar.store_raw(b"host_c=updated_longer_value; Path=/", b"api.example.com", b"/", true, now + 10).unwrap());
    assert_eq!(jar.len(), 4);
    assert_eq!(header_of(&jar, b"api.example.com", b"/v1/items", true, now + 10), b"dom_deep=c; dom_v1=b; host_c=updated_longer_value; dom_root=a");
    assert_eq!(header_of(&jar, b"sub.api.example.com", b"/v1/items", true, now + 10), b"dom_deep=c; dom_v1=b; dom_root=a");
    assert!(header_of(&jar, b"other.org", b"/", true, now + 10).is_empty());
}

#[test]
fn cookie_jar_expiry_max_age_precedence_and_eviction() {
    let mut jar = CookieJar::with_seed(42);
    let now = 1_700_000_000i64;
    assert!(jar.store_raw(b"keep=1; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/", b"example.com", b"/", true, now).unwrap());
    let matched = jar.matching_cookies(b"example.com", b"/", true, true, now + 30);
    assert_eq!((jar.len(), matched.len(), matched[0].expires_at, matched[0].persistent), (1, 1, Some(now + 60), true));
    assert!(jar.matching_cookies(b"example.com", b"/", true, true, now + 60).is_empty());

    assert!(!jar.store_raw(b"keep=gone; Max-Age=0; Expires=Fri, 31 Dec 9999 23:59:59 GMT; Path=/", b"example.com", b"/", true, now + 10).unwrap());
    assert_eq!(jar.len(), 0);

    let (t0, t_exp) = (HttpDate::from_unix_secs(now).unwrap(), HttpDate::from_unix_secs(now + 120).unwrap());
    assert!(jar.store_raw_at(b"sess=s; Path=/", b"example.com", b"/", true, t0).unwrap());
    assert!(jar.store_raw_at(b"pers=p; Max-Age=100; Path=/", b"example.com", b"/", true, t0).unwrap());
    assert_eq!((jar.len(), jar.purge_expired_at(t_exp), jar.len()), (2, 1, 1));
    assert_eq!(jar.matching_cookies_at(b"example.com", b"/", true, true, t_exp)[0].name, b"sess");

    assert!(jar.store_raw(b"pers2=p2; Max-Age=500; Path=/", b"example.com", b"/", true, now).unwrap());
    assert_eq!((jar.clear_session_cookies(), jar.len(), jar.matching_cookies(b"example.com", b"/", true, true, now)[0].name), (1, 1, b"pers2".as_slice()));
    jar.clear();
    assert!(jar.is_empty() && jar.domain_count() == 0);
}

#[test]
fn cookie_jar_security_prefixes_ip_literals_psl_and_flags() {
    let mut jar = CookieJar::with_seed(7);
    let now = 1_700_000_000i64;
    for (raw, sec, err) in [
        (b"__Secure-id=1; Path=/".as_slice(), true, CookieError::InsecurePrefix),
        (b"__Secure-id=1; Secure; Path=/", false, CookieError::InsecurePrefix),
        (b"__Host-tok=1; Secure; Domain=example.com; Path=/", true, CookieError::InsecurePrefix),
        (b"__Host-tok=1; Secure; Path=/sub", true, CookieError::InsecurePrefix),
        (b"__Host-tok=1; Secure; Path=/", false, CookieError::InsecurePrefix),
        (b"a=1; SameSite=None", true, CookieError::SameSiteNoneWithoutSecure),
        (b"a=1; Partitioned", true, CookieError::PartitionedWithoutSecure),
    ] {
        assert_eq!(jar.store_raw(raw, b"example.com", b"/", sec, now), Err(err));
    }
    assert!(jar.store_raw(b"__Secure-id=1; Secure; HttpOnly; SameSite=Strict; Partitioned; Path=/", b"example.com", b"/", true, now).unwrap());
    assert!(jar.store_raw(b"__Host-tok=1; Secure; Path=/", b"example.com", b"/", true, now).unwrap());

    let cookies = jar.matching_cookies(b"example.com", b"/", true, true, now);
    assert_eq!(cookies.len(), 2);
    assert_eq!((cookies[0].name, cookies[0].secure, cookies[0].http_only, cookies[0].same_site, cookies[0].partitioned, cookies[0].host_only), (b"__Secure-id".as_slice(), true, true, Some(SameSite::Strict), true, true));
    assert!(jar.matching_cookies(b"example.com", b"/", false, true, now).is_empty());
    let js_visible = jar.matching_cookies(b"example.com", b"/", true, false, now);
    assert_eq!((js_visible.len(), js_visible[0].name), (1, b"__Host-tok".as_slice()));

    for (raw, host, ok) in [
        (b"ip_ho=1; Path=/".as_slice(), b"127.0.0.1".as_slice(), true),
        (b"ip_dom=1; Domain=127.0.0.1; Path=/", b"127.0.0.1", false),
        (b"v6_ho=1; Path=/", b"[::1]", true),
        (b"v6_dom=1; Domain=[::1]; Path=/", b"[::1]", false),
    ] {
        assert_eq!(jar.store_raw(raw, host, b"/", false, now).unwrap(), ok);
    }
    assert_eq!((jar.matching_cookies(b"127.0.0.1", b"/", false, true, now).len(), jar.matching_cookies(b"[::1]", b"/", false, true, now).len()), (1, 1));

    let is_psl = |d: &[u8]| d == b"co.uk" || d == b"com";
    assert!(!jar.store_raw_with_psl(b"super=1; Domain=co.uk; Path=/", b"app.co.uk", b"/", true, now, is_psl).unwrap());
    assert!(jar.matching_cookies(b"app.co.uk", b"/", true, true, now).is_empty());
    assert!(jar.store_raw_with_psl(b"exact_psl=1; Domain=co.uk; Path=/", b"co.uk", b"/", true, now, is_psl).unwrap());
    let exact = jar.matching_cookies(b"co.uk", b"/", true, true, now);
    assert!(exact.len() == 1 && exact[0].host_only && jar.matching_cookies(b"evil.co.uk", b"/", true, true, now).is_empty());
}

#[test]
fn cookie_jar_limits_eviction_compaction_and_sink_rollback() {
    let limits = CookieJarLimits::new().with_max_cookies(6).with_max_per_domain(3).with_max_bytes(256);
    let mut jar = CookieJar::with_seed_and_limits(99, limits);
    let now = 1_700_000_000i64;
    for i in 0..5u8 {
        assert!(jar.store_raw(alloc::format!("k{i}=v{i}; Path=/").as_bytes(), b"a.example.com", b"/", true, now).unwrap());
    }
    let names: Vec<&[u8]> = jar.matching_cookies(b"a.example.com", b"/", true, true, now).iter().map(|c| c.name).collect();
    assert_eq!((jar.len(), names), (3, alloc::vec![b"k2".as_slice(), b"k3", b"k4"]));

    for d in 0..5u8 {
        assert!(jar.store_raw(alloc::format!("x{d}=val; Path=/").as_bytes(), alloc::format!("d{d}.example.org").as_bytes(), b"/", true, now).unwrap());
    }
    assert!(jar.len() <= limits.max_cookies && jar.live_bytes() <= limits.max_bytes);
    assert!(!jar.store_raw(alloc::format!("big={}", "a".repeat(300)).as_bytes(), b"example.com", b"/", true, now).unwrap());

    for i in 0..200u32 {
        assert!(jar.store_raw(alloc::format!("churn=val_{i:04}; Path=/").as_bytes(), b"churn.example.com", b"/", true, now).unwrap());
    }
    assert!(jar.len() <= limits.max_cookies && jar.live_bytes() <= limits.max_bytes);

    let mut small = [0u8; 4];
    let mut sink = SliceSink::new(&mut small);
    sink.try_extend_from_slice(b"ab").unwrap();
    assert_eq!((jar.write_cookie_header(b"churn.example.com", b"/", true, now, &mut sink), sink.as_slice()), (Err(SinkOverflow), b"ab".as_slice()));

    for (n, v, err) in [(b"".as_slice(), b"1".as_slice(), CookieError::EmptyName), (b"bad name", b"1", CookieError::InvalidName), (b"ok", b"bad val", CookieError::InvalidValue)] {
        assert_eq!(jar.store_set_cookie(&SetCookie::new(n, v), b"example.com", b"/", true, now), Err(err));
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
    let now = 1_700_000_000i64;
    assert!(!jar.store_raw(b"sid=secret; Secure; Path=/", b"api.example.com", b"/", false, now).unwrap() && jar.is_empty());
    assert!(jar.store_raw(b"sid=secret; Secure; Path=/app", b"api.example.com", b"/app", true, now).unwrap());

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
        assert!(!jar.store_raw(raw, host, path, false, now + dt).unwrap());
    }
    let cur = jar.matching_cookies(b"api.example.com", b"/app", true, true, now + 3);
    assert_eq!((jar.len(), cur.len(), cur[0].value, cur[0].secure), (1, 1, b"secret".as_slice(), true));

    assert!(jar.store_raw(b"sid=public_ok; Path=/public", b"api.example.com", b"/public", false, now + 4).unwrap());
    assert!(jar.store_raw(b"sid=other_ok; Path=/app", b"other.org", b"/app", false, now + 4).unwrap());
    assert_eq!(jar.len(), 3);

    assert!(jar.store_raw(b"domsec=v1; Secure; Domain=example.com; Path=/", b"example.com", b"/", true, now + 5).unwrap());
    assert!(!jar.store_raw(b"domsec=evil; Path=/sub", b"sub.example.com", b"/sub", false, now + 6).unwrap());
    assert!(!jar.store_raw(b"domsec=gone; Max-Age=0; Domain=example.com; Path=/", b"sub.example.com", b"/", false, now + 6).unwrap());
    let dom_cur = jar.matching_cookies(b"sub.example.com", b"/sub", true, true, now + 6);
    assert_eq!((dom_cur.len(), dom_cur[0].name, dom_cur[0].value, dom_cur[0].secure), (1, b"domsec".as_slice(), b"v1".as_slice(), true));

    assert!(jar.store_raw(b"temp=sec; Secure; Max-Age=10; Path=/", b"exp.example.com", b"/", true, now).unwrap());
    assert!(!jar.store_raw(b"temp=insec; Path=/", b"exp.example.com", b"/", false, now + 5).unwrap());
    assert!(jar.store_raw(b"temp=insec; Path=/", b"exp.example.com", b"/", false, now + 10).unwrap());
    let exp_cur = jar.matching_cookies(b"exp.example.com", b"/", false, true, now + 10);
    assert_eq!((exp_cur.len(), exp_cur[0].value, exp_cur[0].secure), (1, b"insec".as_slice(), false));

    assert!(jar.store_raw(b"sid=updated; Secure; Path=/app", b"api.example.com", b"/app", true, now + 11).unwrap());
    assert_eq!(jar.matching_cookies(b"api.example.com", b"/app", true, true, now + 11)[0].value, b"updated");
    assert!(jar.store_raw(b"sid=downgraded; Path=/app", b"api.example.com", b"/app", true, now + 12).unwrap());
    let dg = jar.matching_cookies(b"api.example.com", b"/app", false, true, now + 12);
    assert_eq!((dg.len(), dg[0].value, dg[0].secure), (1, b"downgraded".as_slice(), false));
    assert!(!jar.store_raw(b"sid=gone; Max-Age=0; Path=/app", b"api.example.com", b"/app", true, now + 13).unwrap());
    assert!(!jar.matching_cookies(b"api.example.com", b"/app", true, true, now + 13).iter().any(|c| c.name == b"sid"));
}

#[test]
fn cookie_jar_stack_and_heap_spill_sorting_parity() {
    let limits = CookieJarLimits::new().with_max_cookies(256).with_max_per_domain(128).with_max_bytes(65_536);
    let mut jar = CookieJar::with_seed_and_limits(0xfeed_face, limits);
    let (now, paths) = (1_700_000_000i64, [b"/".as_slice(), b"/a", b"/a/b", b"/a/b/c"]);
    for total in [16usize, 48, 80] {
        jar.clear();
        for i in 0..total {
            let hdr = alloc::format!("c{i:02}=v{i:02}; Path={}", core::str::from_utf8(paths[i % paths.len()]).unwrap());
            assert!(jar.store_raw(hdr.as_bytes(), b"many.example.com", b"/a/b/c", true, now).unwrap());
        }
        let matched = jar.matching_cookies(b"many.example.com", b"/a/b/c", true, true, now);
        assert_eq!(matched.len(), total);
        for pair in matched.windows(2) {
            assert!(pair[0].path.len() > pair[1].path.len() || (pair[0].path.len() == pair[1].path.len() && pair[0].creation_seq < pair[1].creation_seq));
        }
        let (mut buf, mut expected) = ([0u8; 2048], Vec::new());
        let mut sink = SliceSink::new(&mut buf);
        let n = jar.write_cookie_header(b"many.example.com", b"/a/b/c", true, now, &mut sink).unwrap();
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
    assert_eq!(jar.store_raw(b"sid=1; Domain=example.com; Path=/", b"api.example.com", b"/", true, now), Ok(true));
    for (raw, host) in [(b"bad=1; Path=/".as_slice(), b".example.com".as_slice()), (b"bad2=1; Path=/", b"..example.com")] {
        assert_eq!(jar.store_raw(raw, host, b"/", true, now), Ok(false));
        assert!(jar.matching_cookies(host, b"/", true, true, now).is_empty());
    }
    let mut buf = [0u8; 64];
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!((jar.write_cookie_header(b".example.com", b"/", true, now, &mut sink), sink.len()), (Ok(0), 0));

    let psl = |d: &[u8]| d == b"co.uk";
    assert_eq!(jar.store_set_cookie_with_psl(&SetCookie::new(b"psl_block", b"1").with_domain(b"co.uk").with_path(b"/"), b"sub.co.uk", b"/", true, now, psl), Ok(false));
    assert_eq!(jar.store_set_cookie_with_psl(&SetCookie::new(b"psl_ok", b"2").with_domain(b"app.co.uk").with_path(b"/").with_http_only(true), b"sub.app.co.uk", b"/", true, now, psl), Ok(true));
    assert_eq!(jar.store_set_cookie_with_psl(&SetCookie::new(b"js_ok", b"3").with_domain(b"app.co.uk").with_path(b"/"), b"sub.app.co.uk", b"/", true, now, psl), Ok(true));

    let n_http = jar.write_cookie_header_for_api(b"sub.app.co.uk", b"/", true, true, now, &mut sink).unwrap();
    assert_eq!(&sink.as_slice()[..n_http], b"psl_ok=2; js_ok=3");
    sink.clear();
    let n_js = jar.write_cookie_header_for_api(b"sub.app.co.uk", b"/", true, false, now, &mut sink).unwrap();
    assert_eq!(&sink.as_slice()[..n_js], b"js_ok=3");

    let mut evict_jar = CookieJar::with_seed_and_limits(0x7777, CookieJarLimits::new().with_max_cookies(4).with_max_per_domain(4).with_max_bytes(80));
    for (raw, host) in [(b"a=1; Path=/".as_slice(), b"d0.test".as_slice()), (b"b=2; Path=/", b"d1.test"), (b"c=3; Path=/", b"d2.test"), (b"d=4; Path=/", b"d3.test")] {
        assert_eq!(evict_jar.store_raw(raw, host, b"/", true, now), Ok(true));
    }
    assert_eq!(evict_jar.store_raw(b"a=12345678901234567890123456789012345678901234567890; Path=/", b"d0.test", b"/", true, now), Ok(true));
    assert_eq!((evict_jar.matching_cookies(b"d0.test", b"/", true, true, now).len(), evict_jar.matching_cookies(b"d1.test", b"/", true, true, now).len()), (1, 0));

    let mut fifo = CookieJar::with_seed_and_limits(0x8888, CookieJarLimits::new().with_max_cookies(2).with_max_per_domain(2).with_max_bytes(256));
    for (raw, host) in [(b"first=1; Path=/".as_slice(), b"d0.test".as_slice()), (b"second=2; Path=/", b"d1.test"), (b"third=3; Path=/", b"d2.test")] {
        assert_eq!(fifo.store_raw(raw, host, b"/", true, now), Ok(true));
    }
    assert_eq!((fifo.matching_cookies(b"d0.test", b"/", true, true, now).len(), fifo.matching_cookies(b"d1.test", b"/", true, true, now).len(), fifo.matching_cookies(b"d2.test", b"/", true, true, now).len()), (0, 1, 1));
}
