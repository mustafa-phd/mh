#[cfg(feature = "alloc")]
use std::panic::{catch_unwind, AssertUnwindSafe};
#[cfg(feature = "alloc")]
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use marbhttp_header_secure::{
    binary_http::verify_http1_request_head,
    browser_sec::{BrowserSecError, ReferrerPolicy},
    cors::{CorsAllowedOrigins, CorsHeaderList, CorsMethod, CorsMethodMask, CorsPolicy, CorsRejectReason},
    Header, KnownHeader, SecureConfig, SecureError, Span,
};
#[cfg(feature = "alloc")]
use marbhttp_header_secure::{uri::UriBuilder, Extensions, HeaderMap, RequestHead};

#[cfg(feature = "alloc")]
#[test]
fn redirect_resolver_prevents_cwe601_and_host_corruption() {
    let cfg = SecureConfig::new();

    // Explicit http://localhost* redirects MUST NOT strip synthetic prefix or corrupt host.
    for loc in [b"http://localhost/evil".as_slice(), b"http://localhost.evil.com/p", b"http://localhost:8080/p?x=1"] {
        let mut req = RequestHead::new(b"GET", b"/app/page").unwrap();
        req.resolve_redirect_target(loc, &cfg).unwrap();
        assert_eq!(req.target(), loc);
    }

    // Scheme-relative redirects against origin-form target MUST be rejected (no scheme to inherit).
    let mut req = RequestHead::new(b"GET", b"/app/page").unwrap();
    for bad in [b"//localhost/evil".as_slice(), b"//evil.com/p"] {
        assert_eq!((req.resolve_redirect_target(bad, &cfg), req.target()), (Err(SecureError::MalformedRequestTarget), b"/app/page".as_slice()));
    }

    // Relative, origin-path, query-only, and fragment-only redirects resolve cleanly.
    let mut req = RequestHead::new(b"GET", b"/a/b/c?old=1").unwrap();
    for &(loc, exp) in &[(b"../d?new=2#frag".as_slice(), b"/a/d?new=2".as_slice()), (b"?only=query#x", b"/a/d?only=query"), (b"#onlyfrag", b"/a/d?only=query"), (b"/root/path", b"/root/path")] {
        req.resolve_redirect_target(loc, &cfg).unwrap();
        assert_eq!(req.target(), exp);
    }

    // Long target (> 256 bytes stack buffer) falls back to heap cleanly.
    let long_seg = vec![b'x'; 300];
    let mut long_loc = vec![b'/'];
    long_loc.extend_from_slice(&long_seg);
    let mut req = RequestHead::with_uri_builder(b"GET", &UriBuilder::new().path(&long_loc), &cfg).unwrap();
    assert_eq!(req.target(), long_loc.as_slice());
    req.resolve_redirect_target(b"sibling", &cfg).unwrap();
    assert_eq!(req.target(), b"/sibling");
}

#[test]
fn cors_wildcard_rejects_authorization_and_o1_preflight() {
    let any = CorsHeaderList::parse(b"*").unwrap();
    assert!(!any.allows_known(KnownHeader::Authorization) && !any.allows(b"Authorization") && !any.allows(b"authorization") && any.allows_known(KnownHeader::ContentType) && any.allows(b"X-Custom-Header"));

    let mut methods = CorsMethodMask::EMPTY;
    methods.insert(CorsMethod::Post);
    let policy_any = CorsPolicy::new(CorsAllowedOrigins::Any).with_methods(methods).with_allow_any_header(true);
    let policy_any_with_auth = policy_any.with_headers(&[b"Authorization"]);
    let policy_explicit = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://app.example")).with_methods(methods).with_headers(&[b"Content-Type", b"Authorization", b"X-Api-Key"]);
    for (pol, hdrs, exp_err) in [
        (&policy_any, b"Content-Type, X-Trace".as_slice(), None),
        (&policy_any, b"Content-Type, Authorization", Some(CorsRejectReason::HeaderNotAllowed)),
        (&policy_any_with_auth, b"Authorization, X-Trace", None),
        (&policy_explicit, b"content-type, AUTHORIZATION, x-api-key", None),
        (&policy_explicit, b"Content-Type, X-Forbidden", Some(CorsRejectReason::HeaderNotAllowed)),
        (&policy_explicit, b"Accept", Some(CorsRejectReason::HeaderNotAllowed)),
    ] {
        assert_eq!(pol.evaluate_preflight(Some(b"https://app.example"), Some(b"POST"), Some(hdrs)).err(), exp_err);
    }
}

#[test]
fn referrer_policy_o1_dispatch_all_variants() {
    for (raw, expected) in [
        (b"origin".as_slice(), Ok(ReferrerPolicy::Origin)),
        (b"ORIGIN", Ok(ReferrerPolicy::Origin)),
        (b"unsafe-url", Ok(ReferrerPolicy::UnsafeUrl)),
        (b"no-referrer", Ok(ReferrerPolicy::NoReferrer)),
        (b"same-origin", Ok(ReferrerPolicy::SameOrigin)),
        (b"SAME-ORIGIN", Ok(ReferrerPolicy::SameOrigin)),
        (b"strict-origin", Ok(ReferrerPolicy::StrictOrigin)),
        (b"origin-when-cross-origin", Ok(ReferrerPolicy::OriginWhenCrossOrigin)),
        (b"no-referrer-when-downgrade", Ok(ReferrerPolicy::NoReferrerWhenDowngrade)),
        (b"strict-origin-when-cross-origin", Ok(ReferrerPolicy::StrictOriginWhenCrossOrigin)),
        (b"   ", Err(BrowserSecError::Empty)),
        (b"xame-origin", Err(BrowserSecError::InvalidValue)),
        (b"no-referrez", Err(BrowserSecError::InvalidValue)),
    ] {
        assert_eq!(ReferrerPolicy::parse(raw), expected);
    }
}

#[cfg(feature = "alloc")]
#[test]
fn header_map_retain_is_unwind_safe_and_preserves_invariants() {
    let mut map = HeaderMap::new();
    for (k, v) in [(b"Host".as_slice(), b"example.com".as_slice()), (b"Accept", b"text/html"), (b"Accept", b"application/json"), (b"x-custom", b"one"), (b"x-custom", b"two"), (b"x-keep", b"stay")] {
        map.append(k, v).unwrap();
    }

    // Panic mid-retain after removing head of Accept and head of x-custom.
    let res = catch_unwind(AssertUnwindSafe(|| {
        let mut seen = 0usize;
        map.retain(|name, val| {
            seen += 1;
            if seen == 5 {
                panic!("simulated user predicate panic");
            }
            !(name.eq_ignore_ascii_case(b"accept") && val == b"text/html") && !(name.eq_ignore_ascii_case(b"x-custom") && val == b"one")
        });
    }));
    assert!(res.is_err());

    // Map must remain 100% consistent after caught panic!
    assert_eq!(
        (
            map.len(),
            map.keys().count(),
            map.get(KnownHeader::Host),
            map.get(KnownHeader::Accept),
            map.get_all(KnownHeader::Accept).collect::<Vec<_>>(),
            map.get(b"x-custom"),
            map.get_all(b"x-custom").collect::<Vec<_>>(),
            map.get(b"x-keep"),
        ),
        (4, 4, Some(b"example.com".as_slice()), Some(b"application/json".as_slice()), vec![b"application/json".as_slice()], Some(b"two".as_slice()), vec![b"two".as_slice()], Some(b"stay".as_slice()))
    );

    // Subsequent mutations and HTTP/1.1 encoding succeed cleanly.
    map.insert(KnownHeader::ContentLength, b"0").unwrap();
    let mut out = Vec::new();
    marbhttp_header_secure::encode_http1_request_head_map(b"GET", b"/", &map, &SecureConfig::new(), &mut out).unwrap();
    assert!(out.starts_with(b"GET / HTTP/1.1\r\n"));
}

#[cfg(feature = "alloc")]
#[derive(Clone)]
struct PanicOnDrop {
    should_panic: bool,
    drops: Arc<AtomicUsize>,
}

#[cfg(feature = "alloc")]
impl Drop for PanicOnDrop {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
        if self.should_panic {
            panic!("simulated Drop panic");
        }
    }
}

#[cfg(feature = "alloc")]
#[test]
fn extensions_small_to_map_and_unwind_safety() {
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct T<const N: usize>(u32);

    // Small storage (1..=4 entries) and promotion to Map (5 entries).
    let mut ext = Extensions::new();
    assert_eq!((ext.insert(T::<1>(1)), ext.insert(T::<2>(2)), ext.insert(T::<3>(3)), ext.insert(T::<4>(4))), (None, None, None, None));
    assert_eq!((ext.len(), ext.get::<T<3>>()), (4, Some(&T::<3>(3))));
    assert_eq!(ext.insert(T::<5>(5)), None);
    assert_eq!((ext.len(), ext.get::<T<1>>(), ext.get::<T<5>>()), (5, Some(&T::<1>(1)), Some(&T::<5>(5))));

    // Panicking closure in get_or_insert_with must not corrupt Extensions.
    assert!(catch_unwind(AssertUnwindSafe(|| {
        let _ = ext.get_or_insert_with::<u64, _>(|| panic!("boom"));
    }))
    .is_err());
    assert_eq!((ext.len(), ext.contains::<u64>(), ext.get::<T<5>>()), (5, false, Some(&T::<5>(5))));

    // Panicking Drop during clear() in both Small and Map modes must leave Extensions empty & reusable.
    let drops = Arc::new(AtomicUsize::new(0));
    let check_clear_unwind = |mut e: Extensions| {
        e.insert(PanicOnDrop { should_panic: true, drops: drops.clone() });
        assert!(catch_unwind(AssertUnwindSafe(|| e.clear())).is_err());
        assert_eq!((e.is_empty(), e.len(), e.get::<T<1>>()), (true, 0, None));
        e.insert(T::<2>(20));
        assert_eq!((e.len(), e.get::<T<2>>()), (1, Some(&T::<2>(20))));
    };
    let mut small_ext = Extensions::new();
    small_ext.insert(T::<1>(10));
    check_clear_unwind(small_ext);

    let mut map_ext = Extensions::new();
    map_ext.insert(T::<1>(1));
    map_ext.insert(T::<2>(2));
    map_ext.insert(T::<3>(3));
    map_ext.insert(T::<4>(4));
    check_clear_unwind(map_ext);
}

#[test]
fn unified_leading_empty_lines_and_strict_crlf_parity() {
    let (raw_1, raw_2, raw_lf) = (b"\r\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n", b"\r\n\r\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n", b"\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    let (cfg_def, cfg_2, cfg_lax) = (SecureConfig::default(), SecureConfig::default().with_max_leading_empty_lines(2), SecureConfig::default().with_strict_crlf(false).with_max_leading_empty_lines(1));
    for (raw, cfg, exp_err) in
        [(raw_1.as_slice(), &cfg_def, None), (raw_2, &cfg_def, Some(SecureError::TooManyLeadingEmptyLines)), (raw_lf, &cfg_def, Some(SecureError::BareLineEnding)), (raw_2, &cfg_2, None), (raw_lf, &cfg_lax, None)]
    {
        assert_eq!(verify_http1_request_head(raw, cfg).err(), exp_err);
    }

    // validate_request_headers_strict also enforces max_leading_empty_lines.
    let hs = [Header { name: Span { off: 20, len: 4 }, value: Span { off: 26, len: 11 } }];
    assert_eq!(marbhttp_header_secure::validate_request_headers_strict(raw_2, &hs, &cfg_def, Some(Span { off: 8, len: 1 }), 1, Some(Span { off: 4, len: 3 })), Err(SecureError::TooManyLeadingEmptyLines));
    assert!(marbhttp_header_secure::validate_request_headers_strict(raw_2, &hs, &cfg_2, Some(Span { off: 8, len: 1 }), 1, Some(Span { off: 4, len: 3 })).is_ok());
}

#[cfg(feature = "alloc")]
#[test]
fn header_map_extend_and_try_extend_are_unwind_safe() {
    let raw = b"Host: example.com\r\nAccept: text/html\r\nX-Custom: val\r\n";
    let hs = [
        Header { name: Span { off: 0, len: 4 }, value: Span { off: 6, len: 11 } },
        Header { name: Span { off: 19, len: 6 }, value: Span { off: 27, len: 9 } },
        Header { name: Span { off: 38, len: 8 }, value: Span { off: 48, len: 3 } },
    ];

    // 1. Empty-map fast path: panic mid-loop in is_sensitive must roll back to clean empty state.
    let mut empty_map = HeaderMap::new();
    let res = catch_unwind(AssertUnwindSafe(|| {
        let _ = empty_map.extend_from_headers_with_flags(raw, &hs, |i| {
            if i == 1 {
                panic!("is_sensitive panic on empty fast path");
            }
            false
        });
    }));
    assert!(res.is_err());
    assert_eq!((empty_map.len(), empty_map.is_empty(), empty_map.iter().count()), (0, true, 0));
    // Subsequent insert + remove must not underflow wire_bytes.
    empty_map.insert(KnownHeader::Host, b"after.example").unwrap();
    assert!(empty_map.remove(KnownHeader::Host));
    assert!(empty_map.is_empty());

    // 2. Non-empty path: panic mid-loop in is_sensitive must roll back to exact prior snapshot.
    let mut non_empty = HeaderMap::new();
    non_empty.insert(KnownHeader::Server, b"mh").unwrap();
    let res = catch_unwind(AssertUnwindSafe(|| {
        let _ = non_empty.extend_from_headers_with_flags(raw, &hs, |i| {
            if i == 2 {
                panic!("is_sensitive panic on non-empty path");
            }
            false
        });
    }));
    assert!(res.is_err());
    assert_eq!((non_empty.len(), non_empty.iter().count(), non_empty.get(KnownHeader::Server), non_empty.get(KnownHeader::Host)), (1, 1, Some(b"mh".as_slice()), None));

    // 3. try_extend: panicking iterator must roll back partial insertions.
    struct PanicIter(usize);
    impl Iterator for PanicIter {
        type Item = (&'static [u8], &'static [u8]);
        fn next(&mut self) -> Option<Self::Item> {
            self.0 += 1;
            match self.0 {
                1 => Some((b"accept", b"text/plain")),
                2 => panic!("iterator panic during try_extend"),
                _ => None,
            }
        }
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let _ = non_empty.try_extend(PanicIter(0));
    }));
    assert!(res.is_err());
    assert_eq!((non_empty.len(), non_empty.iter().count(), non_empty.get(KnownHeader::Server), non_empty.get(KnownHeader::Accept)), (1, 1, Some(b"mh".as_slice()), None));
    assert!(non_empty.remove(KnownHeader::Server));
    assert!(non_empty.is_empty());
}

#[cfg(feature = "alloc")]
#[test]
fn slab_priority_scheduler_drain_pending_recheck_is_unwind_safe() {
    use marbhttp_header_secure::{
        binary_http::{PendingRecheckAction, SlabPriorityScheduler},
        ExtensiblePriority,
    };

    let prio = ExtensiblePriority { urgency: 3, incremental: true };

    // Case A: panic on middle stream; earlier transition commits, remaining streams stay validly linked.
    let mut sched = SlabPriorityScheduler::<u32>::new();
    for id in [1u32, 3, 5, 7] {
        sched.push(id, prio);
        assert!(sched.mark_blocked(id));
    }
    sched.move_blocked_to_pending_recheck();

    let res = catch_unwind(AssertUnwindSafe(|| {
        sched.drain_pending_recheck(|id| match id {
            1 => PendingRecheckAction::Unblock,
            3 => panic!("decide panic on stream 3"),
            _ => PendingRecheckAction::KeepBlocked,
        });
    }));
    assert!(res.is_err());

    // Stream 1 was unblocked; streams 3, 5, 7 remain queued in pending_recheck.
    // Removing stream 3 must NOT wipe streams 5 and 7.
    assert!(sched.remove(3));
    assert!(sched.mark_unblocked(5));
    let mut drained = Vec::new();
    sched.drain_pending_recheck(|id| {
        drained.push(id);
        PendingRecheckAction::Unblock
    });
    assert_eq!(drained, vec![7]);

    let mut active = Vec::new();
    while let Some(id) = sched.next_stream() {
        active.push(id);
        assert!(sched.remove(id));
    }
    assert_eq!(active, vec![1, 5, 7]);

    // Case B: panic on head stream followed immediately by mark_unblocked(head) must preserve tail.
    let mut sched2 = SlabPriorityScheduler::<u32>::new();
    for id in [11u32, 13] {
        sched2.push(id, prio);
        assert!(sched2.mark_blocked(id));
    }
    sched2.move_blocked_to_pending_recheck();
    let res2 = catch_unwind(AssertUnwindSafe(|| {
        sched2.drain_pending_recheck(|id| {
            if id == 11 {
                panic!("decide panic on head stream");
            }
            PendingRecheckAction::Unblock
        });
    }));
    assert!(res2.is_err());
    assert!(sched2.mark_unblocked(11));
    let mut drained2 = Vec::new();
    sched2.drain_pending_recheck(|id| {
        drained2.push(id);
        PendingRecheckAction::Unblock
    });
    assert_eq!(drained2, vec![13]);
}
