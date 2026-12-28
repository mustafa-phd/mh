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
    assert_eq!(map.typed_get_combined::<ExtensiblePriority>().unwrap().unwrap(), prio);
}

#[test]
fn cors_policy_edge_cases_error_variants_and_preindexed_tables() {
    let mut methods = CorsMethodMask::EMPTY;
    methods.insert(CorsMethod::Get);
    methods.insert(CorsMethod::Post);

    // Edge case 1: Origin: null MUST be rejected for Exact("null") and List(&["null"]),
    // while Any without credentials accepts it and emits `*`.
    let exact_null = CorsPolicy::new(CorsAllowedOrigins::Exact(b"null")).with_methods(methods);
    assert_eq!(exact_null.evaluate_actual(Some(b"null")), Err(CorsRejectReason::OriginNotAllowed));
    assert_eq!(exact_null.evaluate_preflight(Some(b"null"), Some(b"GET"), None), Err(CorsRejectReason::OriginNotAllowed));
    let list_null = CorsPolicy::new(CorsAllowedOrigins::List(&[b"null", b"https://app.example.com"])).with_methods(methods);
    assert_eq!(list_null.evaluate_actual(Some(b"null")), Err(CorsRejectReason::OriginNotAllowed));
    let open = CorsPolicy::new(CorsAllowedOrigins::Any).with_methods(methods);
    assert_eq!(open.evaluate_actual(Some(b"null")).unwrap().allow_origin, AccessControlAllowOrigin::Any);

    // Edge case 2: allow_any_header(true) + credentials(true) disables wildcard `*` and enforces explicit allowlist.
    let cred_any_hdr = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://app.example.com")).with_methods(methods).with_allow_any_header(true).with_credentials(true).with_headers(&[b"Content-Type", b"X-Allowed"]);
    let dec = cred_any_hdr.evaluate_preflight(Some(b"https://app.example.com"), Some(b"POST"), Some(b"content-type, x-allowed")).unwrap();
    assert!(!dec.allow_any_header && dec.allow_credentials);
    assert_eq!(cred_any_hdr.evaluate_preflight(Some(b"https://app.example.com"), Some(b"POST"), Some(b"X-Other")), Err(CorsRejectReason::HeaderNotAllowed));

    // Uncovered CorsRejectReason variants: InvalidOrigin, MissingRequestMethod, InvalidRequestMethod, InvalidRequestHeaders.
    assert_eq!(open.evaluate_actual(Some(b"not-an-origin")), Err(CorsRejectReason::InvalidOrigin));
    assert_eq!(open.evaluate_preflight(Some(b"https://app.example.com"), None, None), Err(CorsRejectReason::MissingRequestMethod));
    assert_eq!(open.evaluate_preflight(Some(b"https://app.example.com"), Some(b"BAD METHOD"), None), Err(CorsRejectReason::InvalidRequestMethod));
    assert_eq!(open.evaluate_preflight(Some(b"https://app.example.com"), Some(b"GET"), Some(b"Bad Header")), Err(CorsRejectReason::InvalidRequestHeaders));

    // Pre-indexed 128-origin allowlist + with_seed + >8 / >64 custom header allowlist + PartialEq / Debug.
    let origin_strs: Vec<String> = (0..128).map(|i| format!("https://tenant{i:03}.example.com")).collect();
    let origin_refs: Vec<&[u8]> = origin_strs.iter().map(String::as_bytes).collect();
    let hdr_strs: Vec<String> = (0..72).map(|i| format!("X-Tenant-Hdr-{i:02}")).collect();
    let hdr_refs: Vec<&[u8]> = hdr_strs.iter().map(String::as_bytes).collect();

    let pol = CorsPolicy::new(CorsAllowedOrigins::List(&origin_refs)).with_methods(methods).with_headers(&hdr_refs);
    let pol_seeded = pol.with_seed(0xdead_beef_cafe_babe);
    assert_eq!(pol, pol_seeded);
    assert!(format!("{pol:?}").contains("CorsPolicy"));

    for p in [&pol, &pol_seeded] {
        assert!(p.evaluate_actual(Some(b"https://tenant000.example.com")).is_ok());
        assert!(p.evaluate_actual(Some(b"HTTPS://TENANT064.EXAMPLE.COM")).is_ok());
        assert!(p.evaluate_actual(Some(b"https://tenant127.example.com")).is_ok());
        assert_eq!(p.evaluate_actual(Some(b"https://tenant128.example.com")), Err(CorsRejectReason::OriginNotAllowed));
        assert!(p.evaluate_preflight(Some(b"https://tenant127.example.com"), Some(b"POST"), Some(b"x-tenant-hdr-00, X-Tenant-Hdr-71")).is_ok());
        assert_eq!(p.evaluate_preflight(Some(b"https://tenant127.example.com"), Some(b"POST"), Some(b"x-tenant-hdr-99")), Err(CorsRejectReason::HeaderNotAllowed));
    }

    // Overflow (>96 custom headers) fallback path remains exact.
    let many_hdrs: Vec<String> = (0..104).map(|i| format!("X-Many-{i:03}")).collect();
    let many_refs: Vec<&[u8]> = many_hdrs.iter().map(String::as_bytes).collect();
    let pol_many = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://app.example.com")).with_methods(methods).with_headers(&many_refs);
    assert!(pol_many.evaluate_preflight(Some(b"https://app.example.com"), Some(b"POST"), Some(b"x-many-000, x-many-103")).is_ok());
    assert_eq!(pol_many.evaluate_preflight(Some(b"https://app.example.com"), Some(b"POST"), Some(b"x-many-104")), Err(CorsRejectReason::HeaderNotAllowed));
}

#[test]
fn uncovered_public_apis_and_error_variants() {
    use marbhttp_header_secure::capsule::{encode_raw_capsule_header, CapsuleCodecError};
    use marbhttp_header_secure::range::{parse_content_range, ContentRange, RangeError, ResolvedByteRange};
    use marbhttp_header_secure::uri::{resolve_reference_into, UriBuildError, UriBuilder, UriResolveError};
    use marbhttp_header_secure::varint::{decode_varint_minimal, encode_varint_into, VarIntError, MAX_VARINT};
    use marbhttp_header_secure::websocket::{SecWebSocketAccept, SecWebSocketKey, SecWebSocketVersion};
    use marbhttp_header_secure::{validate_preparsed_request_headers, validate_request_headers_strict, SecureConfig, TypedHeaderName};

    // varint: decode_varint_minimal, encode_varint_into, VarIntError::NonMinimal
    let mut vbuf = [0u8; 16];
    let mut vsink = SliceSink::new(&mut vbuf);
    assert_eq!(encode_varint_into(42, &mut vsink), Ok(1));
    assert_eq!(encode_varint_into(16_384, &mut vsink), Ok(4));
    assert_eq!(decode_varint_minimal(&vsink.as_slice()[..1]), Ok((42, 1)));
    assert_eq!(decode_varint_minimal(&vsink.as_slice()[1..]), Ok((16_384, 4)));
    assert_eq!(decode_varint_minimal(&[0x40, 0x25]), Err(VarIntError::NonMinimal));

    // capsule: VarIntOverflow
    let mut chdr = [0u8; 16];
    assert_eq!(encode_raw_capsule_header(MAX_VARINT + 1, 0, &mut chdr), Err(CapsuleCodecError::VarIntOverflow));

    // range: ResolvedByteRange::content_range, ContentRange::unsatisfied, RangeError variants
    let r = ResolvedByteRange { start: 10, end: 29 };
    assert_eq!(r.content_range(Some(100)), ContentRange::Bytes { start: 10, end: 29, complete_len: Some(100) });
    assert_eq!(ContentRange::unsatisfied(100), ContentRange::Unsatisfied { complete_len: 100 });
    assert_eq!(parse_content_range(b"items 0-5/10"), Err(RangeError::InvalidUnit));
    assert_eq!(RangeError::TooManyRanges.to_string(), "too many byte ranges");
    assert_eq!(RangeError::TooManyOverlaps.to_string(), "too many overlapping byte ranges");

    // typed & HeaderIndex::typed_get_combined
    assert_eq!(TypedHeaderName::Known(KnownHeader::Host).as_known(), Some(KnownHeader::Host));
    assert_eq!(TypedHeaderName::Custom(b"x-foo").as_known(), None);
    let raw = b"Priority: u=4\r\nPriority: i\r\n";
    let hdrs = [Header { name: Span { off: 0, len: 8 }, value: Span { off: 10, len: 3 } }, Header { name: Span { off: 15, len: 8 }, value: Span { off: 25, len: 1 } }];
    let idx = HeaderIndex::from_headers(raw, &hdrs);
    let prio = idx.typed_get_combined::<ExtensiblePriority>(raw, &hdrs).unwrap().unwrap();
    assert_eq!((prio.urgency, prio.incremental), (4, true));

    // uri: UriBuilder::write_slice, UriBuildError variants, UriResolveError::InvalidReference
    let mut ubuf = [0u8; 64];
    let built = UriBuilder::new().scheme(b"https").host(b"example.com").port(8443).path(b"/v1").query(b"a=1").write_slice(&mut ubuf).unwrap();
    assert_eq!(built, b"https://example.com:8443/v1?a=1");
    assert_eq!(UriBuilder::new().write_slice(&mut ubuf), Err(UriBuildError::MissingComponent));
    assert_eq!(UriBuilder::new().scheme(b"https").authority(b"bad host").write_slice(&mut ubuf), Err(UriBuildError::InvalidAuthority));
    assert_eq!(UriBuilder::new().host(b"example.com").write_slice(&mut ubuf), Err(UriBuildError::InvalidPort));
    assert_eq!(UriBuilder::new().path(b"/v1").query(b"bad q").write_slice(&mut ubuf), Err(UriBuildError::InvalidQuery));
    assert_eq!(UriBuilder::new().path(b"/v1").query(b"bad\x01q").write_slice(&mut ubuf), Err(UriBuildError::InvalidControlByte));
    let mut rbuf = [0u8; 64];
    let mut rsink = SliceSink::new(&mut rbuf);
    assert_eq!(resolve_reference_into(b"https://example.com/a", b"/bad\x01ref", &mut rsink), Err(UriResolveError::InvalidReference));

    // websocket: SecWebSocketAccept::from_key & SecWebSocketVersion::as_u8
    let key = SecWebSocketKey::parse(b"dGhlIHNhbXBsZSBub25jZQ==").unwrap();
    assert_eq!(SecWebSocketAccept::from_key(key).as_bytes(), b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    assert_eq!(SecWebSocketVersion::parse(b"13").unwrap().as_u8(), 13);

    // Header validation >16B / >32B names + Content-Length fast-path parity
    let long_req = b"POST /api HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 42\r\nStrict-Transport-Security: max-age=31536000\r\nContent-Security-Policy-Report-Only: default-src 'self'\r\n\r\n";
    let lhdrs = [
        Header { name: Span { off: 20, len: 4 }, value: Span { off: 26, len: 15 } },
        Header { name: Span { off: 43, len: 14 }, value: Span { off: 59, len: 2 } },
        Header { name: Span { off: 63, len: 25 }, value: Span { off: 90, len: 16 } },
        Header { name: Span { off: 108, len: 35 }, value: Span { off: 145, len: 18 } },
    ];
    let cfg = SecureConfig::default();
    let m1 = validate_request_headers_strict(long_req, &lhdrs, &cfg, Some(Span { off: 5, len: 4 }), 1, Some(Span { off: 0, len: 4 })).unwrap();
    let m2 = validate_preparsed_request_headers(long_req, &lhdrs, &cfg, Some(Span { off: 5, len: 4 }), 1, Some(Span { off: 0, len: 4 })).unwrap();
    assert_eq!(m1, m2);
    assert_eq!(m1.content_length, Some(42));
}

#[cfg(feature = "alloc")]
#[test]
fn uncovered_alloc_apis_and_header_map_retain_repeated_values() {
    use marbhttp_header_secure::capsule::{encode_raw_capsule_parts, RawCapsuleReader};
    use marbhttp_header_secure::uri::UriBuilder;
    use marbhttp_header_secure::HeaderMap;

    // UriBuilder::build_vec
    let built = UriBuilder::new().scheme(b"https").host(b"example.com").path(b"/hello").build_vec().unwrap();
    assert_eq!(built, b"https://example.com/hello");

    // RawCapsuleReader::{max_capsule_len, set_max_capsule_len, buffered_len}
    let mut reader = RawCapsuleReader::new(64);
    assert_eq!(reader.max_capsule_len(), 64);
    reader.set_max_capsule_len(128);
    assert_eq!(reader.max_capsule_len(), 128);
    let mut wire = Vec::new();
    encode_raw_capsule_parts(0x00, b"", b"hello", &mut wire).unwrap();
    let mut seen = Vec::new();
    reader
        .feed(
            &wire[..3],
            |e| e,
            |ty, payload| {
                seen.push((ty, payload.to_vec()));
                Ok(())
            },
        )
        .unwrap();
    assert!(reader.buffered_len() > 0 && seen.is_empty());
    reader
        .feed(
            &wire[3..],
            |e| e,
            |ty, payload| {
                seen.push((ty, payload.to_vec()));
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(reader.buffered_len(), 0);
    assert_eq!(seen, vec![(0, b"hello".to_vec())]);

    // HeaderMap::retain O(N) correctness on many repeated known & custom header values
    let mut map = HeaderMap::new();
    for i in 0..256u32 {
        map.append(KnownHeader::SetCookie, format!("k={i}")).unwrap();
        map.append(b"X-Repeat", format!("v={i}")).unwrap();
    }
    map.insert(KnownHeader::Host, b"example.com").unwrap();
    map.retain(|name, val| if name.eq_ignore_ascii_case(b"host") { true } else { val.last().is_some_and(|&b| (b - b'0').is_multiple_of(2)) });
    assert_eq!(map.get(KnownHeader::Host), Some(b"example.com".as_slice()));
    assert_eq!(map.get_all(KnownHeader::SetCookie).count(), 128);
    assert_eq!(map.get_all(b"x-repeat").count(), 128);
    assert_eq!(map.keys_len(), 3);
    assert_eq!(map.len(), 257);
}
