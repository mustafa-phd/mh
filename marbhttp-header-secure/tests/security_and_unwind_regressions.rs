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

    // Explicit http://localhost/evil MUST NOT strip synthetic prefix into /evil.
    let mut req = RequestHead::new(b"GET", b"/app/page").unwrap();
    req.resolve_redirect_target(b"http://localhost/evil", &cfg).unwrap();
    assert_eq!(req.target(), b"http://localhost/evil");

    // Host sharing "localhost" prefix MUST NOT be corrupted into ".evil.com/p" or ":8080/p".
    let mut req = RequestHead::new(b"GET", b"/app/page").unwrap();
    req.resolve_redirect_target(b"http://localhost.evil.com/p", &cfg).unwrap();
    assert_eq!(req.target(), b"http://localhost.evil.com/p");

    let mut req = RequestHead::new(b"GET", b"/app/page").unwrap();
    req.resolve_redirect_target(b"http://localhost:8080/p?x=1", &cfg).unwrap();
    assert_eq!(req.target(), b"http://localhost:8080/p?x=1");

    // Scheme-relative redirects against origin-form target MUST be rejected (no scheme to inherit).
    let mut req = RequestHead::new(b"GET", b"/app/page").unwrap();
    assert_eq!(req.resolve_redirect_target(b"//localhost/evil", &cfg), Err(SecureError::MalformedRequestTarget));
    assert_eq!(req.target(), b"/app/page");
    assert_eq!(req.resolve_redirect_target(b"//evil.com/p", &cfg), Err(SecureError::MalformedRequestTarget));
    assert_eq!(req.target(), b"/app/page");

    // Relative, origin-path, query-only, and fragment-only redirects resolve cleanly.
    let mut req = RequestHead::new(b"GET", b"/a/b/c?old=1").unwrap();
    req.resolve_redirect_target(b"../d?new=2#frag", &cfg).unwrap();
    assert_eq!(req.target(), b"/a/d?new=2");
    req.resolve_redirect_target(b"?only=query#x", &cfg).unwrap();
    assert_eq!(req.target(), b"/a/d?only=query");
    req.resolve_redirect_target(b"#onlyfrag", &cfg).unwrap();
    assert_eq!(req.target(), b"/a/d?only=query");
    req.resolve_redirect_target(b"/root/path", &cfg).unwrap();
    assert_eq!(req.target(), b"/root/path");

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
    assert!(!any.allows_known(KnownHeader::Authorization));
    assert!(!any.allows(b"Authorization"));
    assert!(!any.allows(b"authorization"));
    assert!(any.allows_known(KnownHeader::ContentType));
    assert!(any.allows(b"X-Custom-Header"));

    let mut methods = CorsMethodMask::EMPTY;
    methods.insert(CorsMethod::Post);
    let policy_any = CorsPolicy::new(CorsAllowedOrigins::Any).with_methods(methods).with_allow_any_header(true);
    assert!(policy_any.evaluate_preflight(Some(b"https://app.example"), Some(b"POST"), Some(b"Content-Type, X-Trace")).is_ok());
    assert_eq!(policy_any.evaluate_preflight(Some(b"https://app.example"), Some(b"POST"), Some(b"Content-Type, Authorization")), Err(CorsRejectReason::HeaderNotAllowed));

    // Explicitly listing Authorization alongside wildcard permits it.
    let policy_any_with_auth = policy_any.with_headers(&[b"Authorization"]);
    assert!(policy_any_with_auth.evaluate_preflight(Some(b"https://app.example"), Some(b"POST"), Some(b"Authorization, X-Trace")).is_ok());

    // Explicit allowlist with known + custom headers.
    let policy_explicit = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://app.example")).with_methods(methods).with_headers(&[b"Content-Type", b"Authorization", b"X-Api-Key"]);
    assert!(policy_explicit.evaluate_preflight(Some(b"https://app.example"), Some(b"POST"), Some(b"content-type, AUTHORIZATION, x-api-key")).is_ok());
    assert_eq!(policy_explicit.evaluate_preflight(Some(b"https://app.example"), Some(b"POST"), Some(b"Content-Type, X-Forbidden")), Err(CorsRejectReason::HeaderNotAllowed));
    assert_eq!(policy_explicit.evaluate_preflight(Some(b"https://app.example"), Some(b"POST"), Some(b"Accept")), Err(CorsRejectReason::HeaderNotAllowed));
}

#[test]
fn referrer_policy_o1_dispatch_all_variants() {
    let cases = [
        (b"origin".as_slice(), ReferrerPolicy::Origin),
        (b"ORIGIN", ReferrerPolicy::Origin),
        (b"unsafe-url", ReferrerPolicy::UnsafeUrl),
        (b"no-referrer", ReferrerPolicy::NoReferrer),
        (b"same-origin", ReferrerPolicy::SameOrigin),
        (b"SAME-ORIGIN", ReferrerPolicy::SameOrigin),
        (b"strict-origin", ReferrerPolicy::StrictOrigin),
        (b"origin-when-cross-origin", ReferrerPolicy::OriginWhenCrossOrigin),
        (b"no-referrer-when-downgrade", ReferrerPolicy::NoReferrerWhenDowngrade),
        (b"strict-origin-when-cross-origin", ReferrerPolicy::StrictOriginWhenCrossOrigin),
    ];
    for (raw, expected) in cases {
        assert_eq!(ReferrerPolicy::parse(raw), Ok(expected));
    }
    assert_eq!(ReferrerPolicy::parse(b"   "), Err(BrowserSecError::Empty));
    assert_eq!(ReferrerPolicy::parse(b"xame-origin"), Err(BrowserSecError::InvalidValue));
    assert_eq!(ReferrerPolicy::parse(b"no-referrez"), Err(BrowserSecError::InvalidValue));
}

#[cfg(feature = "alloc")]
#[test]
fn header_map_retain_is_unwind_safe_and_preserves_invariants() {
    let mut map = HeaderMap::new();
    map.insert(KnownHeader::Host, b"example.com").unwrap();
    map.append(KnownHeader::Accept, b"text/html").unwrap();
    map.append(KnownHeader::Accept, b"application/json").unwrap();
    map.append(b"x-custom", b"one").unwrap();
    map.append(b"x-custom", b"two").unwrap();
    map.insert(b"x-keep", b"stay").unwrap();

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
    assert_eq!(map.len(), 4);
    assert_eq!(map.get(KnownHeader::Host), Some(b"example.com".as_slice()));
    assert_eq!(map.get(KnownHeader::Accept), Some(b"application/json".as_slice()));
    assert_eq!(map.get_all(KnownHeader::Accept).collect::<Vec<_>>(), vec![b"application/json"]);
    assert_eq!(map.get(b"x-custom"), Some(b"two".as_slice()));
    assert_eq!(map.get_all(b"x-custom").collect::<Vec<_>>(), vec![b"two"]);
    assert_eq!(map.get(b"x-keep"), Some(b"stay".as_slice()));
    assert_eq!(map.keys().count(), 4);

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
    struct T1(u32);
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct T2(u32);
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct T3(u32);
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct T4(u32);
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct T5(u32);

    // Small storage (1..=4 entries) and promotion to Map (5 entries).
    let mut ext = Extensions::new();
    assert_eq!(ext.insert(T1(1)), None);
    assert_eq!(ext.insert(T2(2)), None);
    assert_eq!(ext.insert(T3(3)), None);
    assert_eq!(ext.insert(T4(4)), None);
    assert_eq!(ext.len(), 4);
    assert_eq!(ext.get::<T3>(), Some(&T3(3)));
    assert_eq!(ext.insert(T5(5)), None);
    assert_eq!(ext.len(), 5);
    assert_eq!(ext.get::<T1>(), Some(&T1(1)));
    assert_eq!(ext.get::<T5>(), Some(&T5(5)));

    // Panicking closure in get_or_insert_with must not corrupt Extensions.
    let r = catch_unwind(AssertUnwindSafe(|| {
        let _ = ext.get_or_insert_with::<u64, _>(|| panic!("boom"));
    }));
    assert!(r.is_err());
    assert_eq!(ext.len(), 5);
    assert!(!ext.contains::<u64>());
    assert_eq!(ext.get::<T5>(), Some(&T5(5)));

    // Panicking Drop during clear() in Small mode must leave Extensions empty & reusable.
    let drops = Arc::new(AtomicUsize::new(0));
    let mut small_ext = Extensions::new();
    small_ext.insert(T1(10));
    small_ext.insert(PanicOnDrop { should_panic: true, drops: drops.clone() });
    let r = catch_unwind(AssertUnwindSafe(|| small_ext.clear()));
    assert!(r.is_err());
    assert!(small_ext.is_empty());
    assert_eq!(small_ext.len(), 0);
    assert_eq!(small_ext.get::<T1>(), None);
    small_ext.insert(T2(20));
    assert_eq!(small_ext.get::<T2>(), Some(&T2(20)));

    // Panicking Drop during clear() in Map mode must leave Extensions empty & reusable.
    let mut map_ext = Extensions::new();
    map_ext.insert(T1(1));
    map_ext.insert(T2(2));
    map_ext.insert(T3(3));
    map_ext.insert(T4(4));
    map_ext.insert(PanicOnDrop { should_panic: true, drops: drops.clone() });
    let r = catch_unwind(AssertUnwindSafe(|| map_ext.clear()));
    assert!(r.is_err());
    assert!(map_ext.is_empty());
    assert_eq!(map_ext.len(), 0);
    assert_eq!(map_ext.get::<T1>(), None);
    map_ext.insert(T5(50));
    assert_eq!(map_ext.len(), 1);
    assert_eq!(map_ext.get::<T5>(), Some(&T5(50)));
}

#[test]
fn unified_leading_empty_lines_and_strict_crlf_parity() {
    let raw_1 = b"\r\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let raw_2 = b"\r\n\r\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let raw_lf = b"\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n";

    let cfg_def = SecureConfig::default(); // max_leading_empty_lines = 1, strict_crlf = true
    assert!(verify_http1_request_head(raw_1, &cfg_def).is_ok());
    assert_eq!(verify_http1_request_head(raw_2, &cfg_def), Err(SecureError::TooManyLeadingEmptyLines));
    assert_eq!(verify_http1_request_head(raw_lf, &cfg_def), Err(SecureError::BareLineEnding));

    let cfg_2 = SecureConfig::default().with_max_leading_empty_lines(2);
    assert!(verify_http1_request_head(raw_2, &cfg_2).is_ok());

    let cfg_lax = SecureConfig::default().with_strict_crlf(false).with_max_leading_empty_lines(1);
    assert!(verify_http1_request_head(raw_lf, &cfg_lax).is_ok());

    // validate_request_headers_strict also enforces max_leading_empty_lines.
    let hs = [Header { name: Span { off: 20, len: 4 }, value: Span { off: 26, len: 11 } }];
    assert_eq!(marbhttp_header_secure::validate_request_headers_strict(raw_2, &hs, &cfg_def, Some(Span { off: 8, len: 1 }), 1, Some(Span { off: 4, len: 3 })), Err(SecureError::TooManyLeadingEmptyLines));
    assert!(marbhttp_header_secure::validate_request_headers_strict(raw_2, &hs, &cfg_2, Some(Span { off: 8, len: 1 }), 1, Some(Span { off: 4, len: 3 })).is_ok());
}
