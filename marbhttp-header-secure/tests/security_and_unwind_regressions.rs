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
fn assert_panics(f: impl FnOnce()) {
    assert!(catch_unwind(AssertUnwindSafe(f)).is_err());
}

#[cfg(feature = "alloc")]
#[test]
fn header_map_retain_is_unwind_safe_and_preserves_invariants() {
    let mut map = HeaderMap::new();
    for (k, v) in [(b"Host".as_slice(), b"example.com".as_slice()), (b"Accept", b"text/html"), (b"Accept", b"application/json"), (b"x-custom", b"one"), (b"x-custom", b"two"), (b"x-keep", b"stay")] {
        map.append(k, v).unwrap();
    }

    // Panic mid-retain after removing head of Accept and head of x-custom.
    assert_panics(|| {
        let mut seen = 0usize;
        map.retain(|name, val| {
            seen += 1;
            if seen == 5 {
                panic!("simulated user predicate panic");
            }
            !(name.eq_ignore_ascii_case(b"accept") && val == b"text/html") && !(name.eq_ignore_ascii_case(b"x-custom") && val == b"one")
        });
    });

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
    assert_panics(|| {
        let _ = ext.get_or_insert_with::<u64, _>(|| panic!("boom"));
    });
    assert_eq!((ext.len(), ext.contains::<u64>(), ext.get::<T<5>>()), (5, false, Some(&T::<5>(5))));

    // Panicking Drop during clear() in both Small and Map modes must leave Extensions empty & reusable.
    let drops = Arc::new(AtomicUsize::new(0));
    let check_clear_unwind = |mut e: Extensions| {
        e.insert(PanicOnDrop { should_panic: true, drops: drops.clone() });
        assert_panics(|| e.clear());
        assert_eq!((e.is_empty(), e.len(), e.get::<T<1>>()), (true, 0, None));
        e.insert(T::<2>(20));
        assert_eq!((e.len(), e.get::<T<2>>()), (1, Some(&T::<2>(20))));
    };
    let mut small_ext = Extensions::new();
    small_ext.insert(T::<1>(10));
    check_clear_unwind(small_ext);

    let mut map_ext = Extensions::new();
    let _ = (map_ext.insert(T::<1>(1)), map_ext.insert(T::<2>(2)), map_ext.insert(T::<3>(3)), map_ext.insert(T::<4>(4)));
    check_clear_unwind(map_ext);
}

#[test]
fn unified_leading_empty_lines_and_strict_crlf_parity() {
    let (raw_1, raw_2, raw_lf) = (b"\r\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n", b"\r\n\r\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n", b"\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    let (cfg_def, cfg_opt, cfg_2, cfg_lax) = (
        SecureConfig::default(),
        SecureConfig::default().with_allow_leading_empty_crlf(true),
        SecureConfig::default().with_max_leading_empty_lines(2),
        SecureConfig::default().with_strict_crlf(false).with_max_leading_empty_lines(1),
    );
    assert_eq!((cfg_def.max_leading_empty_lines, cfg_def.allow_leading_empty_crlf, cfg_def.allow_missing_reason_sp), (0, false, false));
    assert_eq!((cfg_def.effective_max_leading_empty_lines(), cfg_opt.effective_max_leading_empty_lines(), cfg_2.effective_max_leading_empty_lines()), (0, 1, 2));
    for (raw, cfg, exp_err) in [
        (raw_1.as_slice(), &cfg_def, Some(SecureError::TooManyLeadingEmptyLines)),
        (raw_1.as_slice(), &cfg_opt, None),
        (raw_2.as_slice(), &cfg_def, Some(SecureError::TooManyLeadingEmptyLines)),
        (raw_2.as_slice(), &cfg_opt, Some(SecureError::TooManyLeadingEmptyLines)),
        (raw_lf.as_slice(), &cfg_def, Some(SecureError::BareLineEnding)),
        (raw_lf.as_slice(), &cfg_opt, Some(SecureError::BareLineEnding)),
        (raw_2.as_slice(), &cfg_2, None),
        (raw_lf.as_slice(), &cfg_lax, None),
    ] {
        assert_eq!(verify_http1_request_head(raw, cfg).err(), exp_err);
    }

    // validate_request_headers_strict also enforces effective_max_leading_empty_lines.
    let hs1 = [Header { name: Span { off: 18, len: 4 }, value: Span { off: 24, len: 11 } }];
    assert_eq!(marbhttp_header_secure::validate_request_headers_strict(raw_1, &hs1, &cfg_def, Some(Span { off: 6, len: 1 }), 1, Some(Span { off: 2, len: 3 })), Err(SecureError::TooManyLeadingEmptyLines));
    assert!(marbhttp_header_secure::validate_request_headers_strict(raw_1, &hs1, &cfg_opt, Some(Span { off: 6, len: 1 }), 1, Some(Span { off: 2, len: 3 })).is_ok());
    let hs2 = [Header { name: Span { off: 20, len: 4 }, value: Span { off: 26, len: 11 } }];
    assert_eq!(marbhttp_header_secure::validate_request_headers_strict(raw_2, &hs2, &cfg_def, Some(Span { off: 8, len: 1 }), 1, Some(Span { off: 4, len: 3 })), Err(SecureError::TooManyLeadingEmptyLines));
    assert_eq!(marbhttp_header_secure::validate_request_headers_strict(raw_2, &hs2, &cfg_opt, Some(Span { off: 8, len: 1 }), 1, Some(Span { off: 4, len: 3 })), Err(SecureError::TooManyLeadingEmptyLines));
    assert!(marbhttp_header_secure::validate_request_headers_strict(raw_2, &hs2, &cfg_2, Some(Span { off: 8, len: 1 }), 1, Some(Span { off: 4, len: 3 })).is_ok());

    // Response status-line without SP after status code is rejected by default and accepted when opted in.
    let resp_no_sp = b"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n";
    let resp_sp_empty = b"HTTP/1.1 200 \r\nContent-Length: 0\r\n\r\n";
    let resp_ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let resp_no_sp_hdrs = [Header { name: Span { off: 14, len: 14 }, value: Span { off: 30, len: 1 } }];
    let resp_sp_hdrs = [Header { name: Span { off: 15, len: 14 }, value: Span { off: 31, len: 1 } }];
    let resp_ok_hdrs = [Header { name: Span { off: 17, len: 14 }, value: Span { off: 33, len: 1 } }];
    let cfg_sp = SecureConfig::default().with_allow_missing_reason_sp(true);
    assert_eq!(marbhttp_header_secure::validate_response_headers(resp_no_sp, &resp_no_sp_hdrs, &cfg_def, 1, Some(200)), Err(SecureError::Parse(marbhttp_header_secure::ParseError::Invalid)));
    assert_eq!(marbhttp_header_secure::validate_preparsed_response_headers(resp_no_sp, &resp_no_sp_hdrs, &cfg_def, 1, Some(200)), Err(SecureError::Parse(marbhttp_header_secure::ParseError::Invalid)));
    assert!(marbhttp_header_secure::validate_response_headers(resp_no_sp, &resp_no_sp_hdrs, &cfg_sp, 1, Some(200)).is_ok());
    assert!(marbhttp_header_secure::validate_preparsed_response_headers(resp_no_sp, &resp_no_sp_hdrs, &cfg_sp, 1, Some(200)).is_ok());
    assert!(marbhttp_header_secure::validate_response_headers(resp_sp_empty, &resp_sp_hdrs, &cfg_def, 1, Some(200)).is_ok());
    assert!(marbhttp_header_secure::validate_response_headers(resp_ok, &resp_ok_hdrs, &cfg_def, 1, Some(200)).is_ok());
    assert_eq!(marbhttp_header_secure::validate_response_headers(b"HTTP/1.1 204\r\n\r\n", &[], &cfg_def, 1, Some(204)), Err(SecureError::Parse(marbhttp_header_secure::ParseError::Invalid)));
    assert!(marbhttp_header_secure::validate_response_headers(b"HTTP/1.1 204\r\n\r\n", &[], &cfg_sp, 1, Some(204)).is_ok());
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
    assert_panics(|| {
        let _ = empty_map.extend_from_headers_with_flags(raw, &hs, |i| {
            assert!(i != 1, "is_sensitive panic on empty fast path");
            false
        });
    });
    assert_eq!((empty_map.len(), empty_map.is_empty(), empty_map.iter().count()), (0, true, 0));
    empty_map.insert(KnownHeader::Host, b"after.example").unwrap();
    assert!(empty_map.remove(KnownHeader::Host) && empty_map.is_empty());

    // 2. Non-empty path: panic mid-loop in is_sensitive must roll back to exact prior snapshot.
    let mut non_empty = HeaderMap::new();
    non_empty.insert(KnownHeader::Server, b"mh").unwrap();
    assert_panics(|| {
        let _ = non_empty.extend_from_headers_with_flags(raw, &hs, |i| {
            assert!(i != 2, "is_sensitive panic on non-empty path");
            false
        });
    });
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
    assert_panics(|| {
        let _ = non_empty.try_extend(PanicIter(0));
    });
    assert_eq!((non_empty.len(), non_empty.iter().count(), non_empty.get(KnownHeader::Server), non_empty.get(KnownHeader::Accept)), (1, 1, Some(b"mh".as_slice()), None));
    assert!(non_empty.remove(KnownHeader::Server) && non_empty.is_empty());
}

#[cfg(feature = "alloc")]
#[test]
fn slab_priority_scheduler_drain_pending_recheck_is_unwind_safe() {
    use marbhttp_header_secure::{
        binary_http::{PendingRecheckAction, SlabPriorityScheduler},
        ExtensiblePriority,
    };

    let prio = ExtensiblePriority { urgency: 3, incremental: true };
    let setup_pending = |ids: &[u32]| {
        let mut s = SlabPriorityScheduler::<u32>::new();
        for &id in ids {
            s.push(id, prio);
            assert!(s.mark_blocked(id));
        }
        s.move_blocked_to_pending_recheck();
        s
    };
    let drain_all = |s: &mut SlabPriorityScheduler<u32>| {
        let mut out = Vec::new();
        s.drain_pending_recheck(|id| {
            out.push(id);
            PendingRecheckAction::Unblock
        });
        out
    };

    // Case A: panic on middle stream; earlier transition commits, remaining streams stay validly linked.
    let mut sched = setup_pending(&[1, 3, 5, 7]);
    assert_panics(|| {
        sched.drain_pending_recheck(|id| match id {
            1 => PendingRecheckAction::Unblock,
            3 => panic!("decide panic on stream 3"),
            _ => PendingRecheckAction::KeepBlocked,
        });
    });
    assert!(sched.remove(3) && sched.mark_unblocked(5));
    assert_eq!(drain_all(&mut sched), vec![7]);
    let mut active = Vec::new();
    while let Some(id) = sched.next_stream() {
        active.push(id);
        assert!(sched.remove(id));
    }
    assert_eq!(active, vec![1, 5, 7]);

    // Case B: panic on head stream followed immediately by mark_unblocked(head) must preserve tail.
    let mut sched2 = setup_pending(&[11, 13]);
    assert_panics(|| {
        sched2.drain_pending_recheck(|id| {
            assert!(id != 11, "decide panic on head stream");
            PendingRecheckAction::Unblock
        });
    });
    assert!(sched2.mark_unblocked(11));
    assert_eq!(drain_all(&mut sched2), vec![13]);
}

#[test]
fn bhttp_strict_no_underscores_not_bypassed_by_valid_name_provenance() {
    use marbhttp_header_secure::{
        binary_http::{validate_request, validate_response, validate_trailers, BinaryHttpError, ValidationProvenance},
        Header, SecureConfig, SecureError, Span,
    };

    let pack = |pairs: &[(&[u8], &[u8])]| -> (Vec<Header>, Vec<u8>) {
        let mut buf = Vec::new();
        let mut headers = Vec::new();
        for &(n, v) in pairs {
            let noff = buf.len() as u32;
            buf.extend_from_slice(n);
            let voff = buf.len() as u32;
            buf.extend_from_slice(v);
            headers.push(Header { name: Span { off: noff, len: n.len() as u32 }, value: Span { off: voff, len: v.len() as u32 } });
        }
        (headers, buf)
    };

    let (req_h, req_b) = pack(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (b"x_custom", b"val")]);
    let (resp_h, resp_b) = pack(&[(b":status", b"200"), (b"x_custom", b"val")]);
    let (trl_h, trl_b) = pack(&[(b"x_custom", b"val")]);

    let all_clean_prov = ValidationProvenance { valid_name: u64::MAX, valid_value: u64::MAX, non_forbidden: u64::MAX, valid_pchar: u64::MAX };
    // Partial provenance (valid_name set, valid_value cleared) exercises walk_reg_slow directly.
    let slow_valid_name_prov = ValidationProvenance { valid_name: u64::MAX, valid_value: 0, non_forbidden: u64::MAX, valid_pchar: u64::MAX };

    let strict_cfg = SecureConfig::new(); // strict_no_underscores = true
    let mut relaxed_cfg = SecureConfig::new();
    relaxed_cfg.strict_no_underscores = false;

    for prov in [all_clean_prov, slow_valid_name_prov] {
        // Strict mode must reject underscored header names even when provenance claims valid_name=true.
        assert_eq!(validate_request::<true, true>(&req_h, &req_b, prov, &strict_cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::UnderscoreInHeaderName)));
        assert_eq!(validate_response::<true>(&resp_h, &resp_b, prov, &strict_cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::UnderscoreInHeaderName)));
        assert_eq!(validate_trailers::<true>(&trl_h, &trl_b, prov, &strict_cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::UnderscoreInHeaderName)));

        // Relaxed mode accepts non-forbidden underscored names.
        assert!(validate_request::<true, true>(&req_h, &req_b, prov, &relaxed_cfg).is_ok());
        assert!(validate_response::<true>(&resp_h, &resp_b, prov, &relaxed_cfg).is_ok());
        assert!(validate_trailers::<true>(&trl_h, &trl_b, prov, &relaxed_cfg).is_ok());
    }

    // Even in relaxed mode, forbidden underscore-smuggled framing headers (e.g. content_length) remain rejected.
    let (smug_h, smug_b) = pack(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/"), (b"content_length", b"5")]);
    assert_eq!(validate_request::<true, true>(&smug_h, &smug_b, all_clean_prov, &relaxed_cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::UnderscoreInHeaderName)));
    assert_eq!(validate_request::<true, true>(&smug_h, &smug_b, slow_valid_name_prov, &relaxed_cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::UnderscoreInHeaderName)));
}

#[test]
fn compiled_trailer_allowlist_in_header_secure() {
    use marbhttp_header_secure::{
        binary_http::{validate_trailer_allowlist_compiled, validate_trailers_allowlist_compiled, BinaryHttpError},
        Header, Span, TrailerAllowlist, TrailerAllowlistError, MAX_CUSTOM_ALLOWLIST,
    };

    let list = TrailerAllowlist::try_from_slice(&[b"ETag", b"X-Checksum"]).unwrap();
    assert!(list.contains(b"etag"));
    assert!(list.contains(b"x-checksum"));
    assert!(!list.contains(b"x-other"));

    let mut buf = Vec::new();
    let mut headers = Vec::new();
    for &(n, v) in &[(b"etag".as_slice(), b"\"v1\"".as_slice()), (b"x-checksum".as_slice(), b"abc".as_slice())] {
        let noff = buf.len() as u32;
        buf.extend_from_slice(n);
        let voff = buf.len() as u32;
        buf.extend_from_slice(v);
        headers.push(Header { name: Span { off: noff, len: n.len() as u32 }, value: Span { off: voff, len: v.len() as u32 } });
    }
    assert_eq!(validate_trailers_allowlist_compiled(&headers, &buf, &list), Ok(()));
    assert_eq!(validate_trailer_allowlist_compiled([b"x-other".as_slice()], &list), Err(BinaryHttpError::ForbiddenHeader));

    // Framing headers are rejected when parsing a Trailer header.
    assert_eq!(TrailerAllowlist::from_trailer_header(b"content-length"), Err(TrailerAllowlistError::ForbiddenTrailer));

    // Overflowing custom capacity fails closed.
    let mut names = [[0u8; 6]; MAX_CUSTOM_ALLOWLIST + 1];
    for (i, slot) in names.iter_mut().enumerate() {
        *slot = *b"x-c-00";
        slot[4] = b'0' + ((i / 10) as u8);
        slot[5] = b'0' + ((i % 10) as u8);
    }
    let mut overflow = TrailerAllowlist::empty();
    for (idx, name) in names.iter().enumerate() {
        let res = overflow.extend_from_trailer_header(name);
        if idx < MAX_CUSTOM_ALLOWLIST {
            assert_eq!(res, Ok(()));
        } else {
            assert_eq!(res, Err(TrailerAllowlistError::Overflow));
        }
    }
    assert!(overflow.is_overflowed());
    assert!(!overflow.contains(b"x-c-00"));
    assert_eq!(validate_trailer_allowlist_compiled([b"x-c-00".as_slice()], &overflow), Err(BinaryHttpError::ForbiddenHeader));
}
