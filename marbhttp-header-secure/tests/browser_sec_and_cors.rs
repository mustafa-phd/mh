use marbhttp_header_secure::{
    browser_sec::{
        evaluate_fetch_metadata, BrowserSecError, CrossOriginEmbedderPolicy, CrossOriginOpenerPolicy, CrossOriginResourcePolicy, FetchMetadataDecision, ReferrerPolicy, SecFetchDest, SecFetchMode, SecFetchSite,
        SecFetchUser, XContentTypeOptions, XFrameOptions,
    },
    cors::{AccessControlAllowOrigin, CorsAllowedOrigins, CorsMethod, CorsMethodMask, CorsPolicy, CorsRejectReason},
    decode_combined, ExtensiblePriority, Header, HeaderIndex, KnownHeader, SliceSink, Span, TypedHeader,
};

#[test]
fn browser_security_headers_round_trip_and_errors() {
    assert_eq!(KnownHeader::COUNT, 70);
    let mut buf = [0u8; 64];

    assert_eq!(SecFetchSite::parse(b"same-origin").unwrap(), SecFetchSite::SameOrigin);
    assert_eq!(SecFetchSite::parse(b"cross-site").unwrap(), SecFetchSite::CrossSite);
    assert_eq!(SecFetchSite::parse(b"same-site").unwrap(), SecFetchSite::SameSite);
    assert_eq!(SecFetchSite::parse(b"none").unwrap(), SecFetchSite::None);
    assert_eq!(SecFetchSite::parse(b""), Err(BrowserSecError::Empty));
    assert_eq!(SecFetchSite::parse(b"Cross-Site"), Err(BrowserSecError::InvalidValue));

    assert_eq!(SecFetchMode::parse(b"navigate").unwrap(), SecFetchMode::Navigate);
    assert_eq!(SecFetchMode::parse(b"cors").unwrap(), SecFetchMode::Cors);
    assert_eq!(SecFetchDest::parse(b"document").unwrap(), SecFetchDest::Document);
    assert_eq!(SecFetchDest::parse(b"empty").unwrap(), SecFetchDest::Empty);
    assert_eq!(SecFetchUser::parse(b"?1").unwrap(), SecFetchUser::UserActivated);

    assert_eq!(CrossOriginOpenerPolicy::parse(b"same-origin").unwrap(), CrossOriginOpenerPolicy::SameOrigin);
    assert_eq!(CrossOriginEmbedderPolicy::parse(b"require-corp").unwrap(), CrossOriginEmbedderPolicy::RequireCorp);
    assert_eq!(CrossOriginResourcePolicy::parse(b"same-site").unwrap(), CrossOriginResourcePolicy::SameSite);
    assert_eq!(XContentTypeOptions::parse(b"NOSNIFF").unwrap(), XContentTypeOptions::NoSniff);
    assert_eq!(XFrameOptions::parse(b"DENY").unwrap(), XFrameOptions::Deny);
    assert_eq!(XFrameOptions::parse(b"SAMEORIGIN").unwrap(), XFrameOptions::SameOrigin);
    assert_eq!(ReferrerPolicy::parse(b"strict-origin-when-cross-origin").unwrap(), ReferrerPolicy::StrictOriginWhenCrossOrigin);

    let mut sink = SliceSink::new(&mut buf);
    let n = ReferrerPolicy::StrictOriginWhenCrossOrigin.encode(&mut sink).unwrap();
    assert_eq!(&sink.as_slice()[..n], b"strict-origin-when-cross-origin");
    assert_eq!(CrossOriginOpenerPolicy::NAME.as_bytes(), b"cross-origin-opener-policy");
}

#[test]
fn fetch_metadata_csrf_resource_isolation_policy() {
    // Non-supporting browsers / same-origin / same-site / user-initiated allowed
    assert_eq!(evaluate_fetch_metadata(None, None, None, false), FetchMetadataDecision::Allow);
    assert_eq!(evaluate_fetch_metadata(Some(SecFetchSite::SameOrigin), Some(SecFetchMode::Cors), Some(SecFetchDest::Empty), false), FetchMetadataDecision::Allow);
    assert_eq!(evaluate_fetch_metadata(Some(SecFetchSite::SameSite), Some(SecFetchMode::Cors), Some(SecFetchDest::Empty), false), FetchMetadataDecision::Allow);
    assert_eq!(evaluate_fetch_metadata(Some(SecFetchSite::None), Some(SecFetchMode::Navigate), Some(SecFetchDest::Document), true), FetchMetadataDecision::Allow);

    // Cross-site safe top-level navigation allowed unless object/embed
    assert_eq!(evaluate_fetch_metadata(Some(SecFetchSite::CrossSite), Some(SecFetchMode::Navigate), Some(SecFetchDest::Document), true), FetchMetadataDecision::Allow);
    assert_eq!(evaluate_fetch_metadata(Some(SecFetchSite::CrossSite), Some(SecFetchMode::Navigate), Some(SecFetchDest::Object), true), FetchMetadataDecision::Reject);
    assert_eq!(evaluate_fetch_metadata(Some(SecFetchSite::CrossSite), Some(SecFetchMode::Navigate), Some(SecFetchDest::Embed), true), FetchMetadataDecision::Reject);

    // Cross-site state-changing or non-navigate requests rejected
    assert_eq!(evaluate_fetch_metadata(Some(SecFetchSite::CrossSite), Some(SecFetchMode::Navigate), Some(SecFetchDest::Document), false), FetchMetadataDecision::Reject);
    assert_eq!(evaluate_fetch_metadata(Some(SecFetchSite::CrossSite), Some(SecFetchMode::Cors), Some(SecFetchDest::Empty), true), FetchMetadataDecision::Reject);
    assert_eq!(evaluate_fetch_metadata(Some(SecFetchSite::CrossSite), Some(SecFetchMode::NoCors), Some(SecFetchDest::Image), true), FetchMetadataDecision::Reject);
}

#[test]
fn cors_policy_actual_and_preflight_evaluation() {
    let mut methods = CorsMethodMask::EMPTY;
    methods.insert(CorsMethod::Get);
    methods.insert(CorsMethod::Post);
    methods.insert(CorsMethod::Put);

    let origins: &[&[u8]] = &[b"https://app.example.com", b"https://admin.example.com"];
    let headers: &[&[u8]] = &[b"content-type", b"x-api-key"];
    let policy = CorsPolicy::new(CorsAllowedOrigins::List(origins)).with_methods(methods).with_headers(headers).with_credentials(true).with_max_age(600);

    let act = policy.evaluate_actual(Some(b"https://app.example.com")).unwrap();
    assert!(act.allow_credentials && act.vary_origin);
    assert!(matches!(act.allow_origin, AccessControlAllowOrigin::Origin(_)));
    assert_eq!(policy.evaluate_actual(Some(b"https://evil.example.com")), Err(CorsRejectReason::OriginNotAllowed));
    assert_eq!(policy.evaluate_actual(None), Err(CorsRejectReason::MissingOrigin));

    let pre = policy.evaluate_preflight(Some(b"https://admin.example.com"), Some(b"PUT"), Some(b"Content-Type, X-Api-Key")).unwrap();
    assert_eq!(pre.max_age, Some(600));
    assert!(pre.allow_credentials && pre.vary_origin);
    assert_eq!(policy.evaluate_preflight(Some(b"https://app.example.com"), Some(b"DELETE"), None), Err(CorsRejectReason::MethodNotAllowed));
    assert_eq!(policy.evaluate_preflight(Some(b"https://app.example.com"), Some(b"POST"), Some(b"X-Forbidden")), Err(CorsRejectReason::HeaderNotAllowed));

    // Fetch spec: wildcard + credentials MUST fail closed
    let bad_cred = CorsPolicy::new(CorsAllowedOrigins::Any).with_credentials(true);
    assert_eq!(bad_cred.evaluate_actual(Some(b"https://app.example.com")), Err(CorsRejectReason::WildcardWithCredentials));

    // Wildcard without credentials succeeds without Vary: Origin
    let open = CorsPolicy::new(CorsAllowedOrigins::Any);
    let d = open.evaluate_actual(Some(b"https://any.example.com")).unwrap();
    assert_eq!(d.allow_origin, AccessControlAllowOrigin::Any);
    assert!(!d.vary_origin && !d.allow_credentials);
}

#[test]
fn combinable_typed_header_nostd_and_index() {
    let raw = b"Priority: u=1\r\nPriority: i\r\n";
    let hdrs = [Header { name: Span { off: 0, len: 8 }, value: Span { off: 10, len: 3 } }, Header { name: Span { off: 15, len: 8 }, value: Span { off: 25, len: 1 } }];
    let idx = HeaderIndex::from_headers(raw, &hdrs);
    let combined = idx.typed_try_get_combined::<ExtensiblePriority>(raw, &hdrs).unwrap().unwrap();
    assert_eq!((combined.urgency, combined.incremental), (1, true));

    let via_fn = decode_combined::<ExtensiblePriority>([b"u=5".as_slice(), b"i"].into_iter()).unwrap().unwrap();
    assert_eq!((via_fn.urgency, via_fn.incremental), (5, true));
}

#[cfg(feature = "alloc")]
#[test]
fn combinable_typed_header_and_browser_sec_in_header_map() {
    use marbhttp_header_secure::HeaderMap;

    let mut map = HeaderMap::new();
    map.append(b"Priority", b"u=2").unwrap();
    map.append(b"Priority", b"i").unwrap();
    let prio = map.typed_try_get_combined::<ExtensiblePriority>().unwrap().unwrap();
    assert_eq!((prio.urgency, prio.incremental), (2, true));

    map.typed_insert(&CrossOriginOpenerPolicy::SameOrigin).unwrap();
    map.typed_insert(&XContentTypeOptions::NoSniff).unwrap();
    assert_eq!(map.typed_try_get::<CrossOriginOpenerPolicy>().unwrap(), Some(CrossOriginOpenerPolicy::SameOrigin));
    assert_eq!(map.typed_try_get::<XContentTypeOptions>().unwrap(), Some(XContentTypeOptions::NoSniff));
}
