use marbhttp_header_secure::{
    browser_sec::{
        evaluate_fetch_metadata, BrowserSecError, CrossOriginEmbedderPolicy, CrossOriginOpenerPolicy, CrossOriginResourcePolicy, FetchMetadataDecision, ReferrerPolicy, SecFetchDest, SecFetchMode, SecFetchSite,
        SecFetchUser, XContentTypeOptions, XFrameOptions,
    },
    cors::{parse_origin, AccessControlAllowOrigin, CorsAllowedOrigins, CorsMethod, CorsMethodMask, CorsPolicy, CorsRejectReason},
    decode_combined, ExtensiblePriority, Header, HeaderIndex, KnownHeader, SliceSink, Span, TypedHeader,
};

use crate::common::{assert_enc_err, enc_with};

#[test]
fn browser_security_headers_round_trip_and_errors() {
    assert_eq!(KnownHeader::COUNT, 70);
    for &(raw, exp) in &[
        (b"same-origin".as_slice(), Ok(SecFetchSite::SameOrigin)),
        (b"cross-site", Ok(SecFetchSite::CrossSite)),
        (b"same-site", Ok(SecFetchSite::SameSite)),
        (b"none", Ok(SecFetchSite::None)),
        (b"", Err(BrowserSecError::Empty)),
        (b"Cross-Site", Err(BrowserSecError::InvalidValue)),
    ] {
        assert_eq!(SecFetchSite::parse(raw), exp);
    }
    assert_eq!(
        (
            SecFetchMode::parse(b"navigate"),
            SecFetchMode::parse(b"cors"),
            SecFetchDest::parse(b"document"),
            SecFetchDest::parse(b"empty"),
            SecFetchUser::parse(b"?1"),
            CrossOriginOpenerPolicy::parse(b"same-origin"),
            CrossOriginEmbedderPolicy::parse(b"require-corp"),
            CrossOriginResourcePolicy::parse(b"same-site"),
            XContentTypeOptions::parse(b"NOSNIFF"),
            XFrameOptions::parse(b"DENY"),
            XFrameOptions::parse(b"SAMEORIGIN"),
            ReferrerPolicy::parse(b"strict-origin-when-cross-origin"),
        ),
        (
            Ok(SecFetchMode::Navigate),
            Ok(SecFetchMode::Cors),
            Ok(SecFetchDest::Document),
            Ok(SecFetchDest::Empty),
            Ok(SecFetchUser::UserActivated),
            Ok(CrossOriginOpenerPolicy::SameOrigin),
            Ok(CrossOriginEmbedderPolicy::RequireCorp),
            Ok(CrossOriginResourcePolicy::SameSite),
            Ok(XContentTypeOptions::NoSniff),
            Ok(XFrameOptions::Deny),
            Ok(XFrameOptions::SameOrigin),
            Ok(ReferrerPolicy::StrictOriginWhenCrossOrigin),
        )
    );

    assert_eq!(
        (enc_with(64, |s| ReferrerPolicy::StrictOriginWhenCrossOrigin.encode(s)).as_slice(), CrossOriginOpenerPolicy::NAME.as_bytes()),
        (b"strict-origin-when-cross-origin".as_slice(), b"cross-origin-opener-policy".as_slice())
    );
}

#[test]
fn fetch_metadata_csrf_resource_isolation_policy() {
    use FetchMetadataDecision::*;
    for (site, mode, dest, safe, exp) in [
        (None, None, None, false, Allow),
        (Some(SecFetchSite::SameOrigin), Some(SecFetchMode::Cors), Some(SecFetchDest::Empty), false, Allow),
        (Some(SecFetchSite::SameSite), Some(SecFetchMode::Cors), Some(SecFetchDest::Empty), false, Allow),
        (Some(SecFetchSite::None), Some(SecFetchMode::Navigate), Some(SecFetchDest::Document), true, Allow),
        (Some(SecFetchSite::CrossSite), Some(SecFetchMode::Navigate), Some(SecFetchDest::Document), true, Allow),
        (Some(SecFetchSite::CrossSite), Some(SecFetchMode::Navigate), Some(SecFetchDest::Object), true, Reject),
        (Some(SecFetchSite::CrossSite), Some(SecFetchMode::Navigate), Some(SecFetchDest::Embed), true, Reject),
        (Some(SecFetchSite::CrossSite), Some(SecFetchMode::Navigate), Some(SecFetchDest::Document), false, Reject),
        (Some(SecFetchSite::CrossSite), Some(SecFetchMode::Cors), Some(SecFetchDest::Empty), true, Reject),
        (Some(SecFetchSite::CrossSite), Some(SecFetchMode::NoCors), Some(SecFetchDest::Image), true, Reject),
    ] {
        assert_eq!(evaluate_fetch_metadata(site, mode, dest, safe), exp);
    }
}

fn mk_methods(ms: &[CorsMethod]) -> CorsMethodMask {
    let mut mask = CorsMethodMask::EMPTY;
    for &m in ms {
        mask.insert(m);
    }
    mask
}

#[test]
fn cors_policy_actual_and_preflight_evaluation() {
    let methods = mk_methods(&[CorsMethod::Get, CorsMethod::Post, CorsMethod::Put]);
    let origins: &[&[u8]] = &[b"https://app.example.com", b"https://admin.example.com"];
    let headers: &[&[u8]] = &[b"content-type", b"x-api-key"];
    let policy = CorsPolicy::new(CorsAllowedOrigins::List(origins)).with_methods(methods).with_headers(headers).with_credentials(true).with_max_age(600);

    let act = policy.evaluate_actual(Some(b"https://app.example.com")).unwrap();
    assert!(act.allow_credentials && act.vary_origin && matches!(act.allow_origin, AccessControlAllowOrigin::Origin(_)));
    assert_eq!((policy.evaluate_actual(Some(b"https://evil.example.com")), policy.evaluate_actual(None)), (Err(CorsRejectReason::OriginNotAllowed), Err(CorsRejectReason::MissingOrigin)));

    let pre = policy.evaluate_preflight(Some(b"https://admin.example.com"), Some(b"PUT"), Some(b"Content-Type, X-Api-Key")).unwrap();
    assert!(pre.max_age == Some(600) && pre.allow_credentials && pre.vary_origin);
    assert_eq!(
        (policy.evaluate_preflight(Some(b"https://app.example.com"), Some(b"DELETE"), None), policy.evaluate_preflight(Some(b"https://app.example.com"), Some(b"POST"), Some(b"X-Forbidden"))),
        (Err(CorsRejectReason::MethodNotAllowed), Err(CorsRejectReason::HeaderNotAllowed))
    );

    // Fetch spec: wildcard + credentials MUST fail closed; wildcard without credentials succeeds without Vary: Origin.
    assert_eq!(CorsPolicy::new(CorsAllowedOrigins::Any).with_credentials(true).evaluate_actual(Some(b"https://app.example.com")), Err(CorsRejectReason::WildcardWithCredentials));
    let d = CorsPolicy::new(CorsAllowedOrigins::Any).evaluate_actual(Some(b"https://any.example.com")).unwrap();
    assert!(d.allow_origin == AccessControlAllowOrigin::Any && !d.vary_origin && !d.allow_credentials);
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
    let methods = mk_methods(&[CorsMethod::Get, CorsMethod::Post]);

    // Edge case 1: Origin: null MUST be rejected for Exact("null") and List(&["null"]),
    // while Any without credentials accepts it and emits `*`.
    let exact_null = CorsPolicy::new(CorsAllowedOrigins::Exact(b"null")).with_methods(methods);
    let list_null = CorsPolicy::new(CorsAllowedOrigins::List(&[b"null", b"https://app.example.com"])).with_methods(methods);
    let open = CorsPolicy::new(CorsAllowedOrigins::Any).with_methods(methods);
    assert_eq!(
        (exact_null.evaluate_actual(Some(b"null")), exact_null.evaluate_preflight(Some(b"null"), Some(b"GET"), None), list_null.evaluate_actual(Some(b"null")), open.evaluate_actual(Some(b"null")).unwrap().allow_origin),
        (Err(CorsRejectReason::OriginNotAllowed), Err(CorsRejectReason::OriginNotAllowed), Err(CorsRejectReason::OriginNotAllowed), AccessControlAllowOrigin::Any)
    );

    // Edge case 2: allow_any_header(true) + credentials(true) disables wildcard `*` and enforces explicit allowlist.
    let cred_any_hdr = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://app.example.com")).with_methods(methods).with_allow_any_header(true).with_credentials(true).with_headers(&[b"Content-Type", b"X-Allowed"]);
    let dec = cred_any_hdr.evaluate_preflight(Some(b"https://app.example.com"), Some(b"POST"), Some(b"content-type, x-allowed")).unwrap();
    assert!(!dec.allow_any_header && dec.allow_credentials);
    assert_eq!(cred_any_hdr.evaluate_preflight(Some(b"https://app.example.com"), Some(b"POST"), Some(b"X-Other")), Err(CorsRejectReason::HeaderNotAllowed));

    // Uncovered CorsRejectReason variants: InvalidOrigin, MissingRequestMethod, InvalidRequestMethod, InvalidRequestHeaders.
    assert_eq!(open.evaluate_actual(Some(b"not-an-origin")), Err(CorsRejectReason::InvalidOrigin));
    for (method, hdrs, err) in [
        (None, None, CorsRejectReason::MissingRequestMethod),
        (Some(b"BAD METHOD".as_slice()), None, CorsRejectReason::InvalidRequestMethod),
        (Some(b"GET"), Some(b"Bad Header".as_slice()), CorsRejectReason::InvalidRequestHeaders),
    ] {
        assert_eq!(open.evaluate_preflight(Some(b"https://app.example.com"), method, hdrs), Err(err));
    }

    // Pre-indexed 128-origin allowlist + with_seed + >8 / >64 custom header allowlist + PartialEq / Debug.
    let origin_strs: Vec<String> = (0..128).map(|i| format!("https://tenant{i:03}.example.com")).collect();
    let origin_refs: Vec<&[u8]> = origin_strs.iter().map(String::as_bytes).collect();
    let hdr_strs: Vec<String> = (0..72).map(|i| format!("X-Tenant-Hdr-{i:02}")).collect();
    let hdr_refs: Vec<&[u8]> = hdr_strs.iter().map(String::as_bytes).collect();

    let pol = CorsPolicy::new(CorsAllowedOrigins::List(&origin_refs)).with_methods(methods).with_headers(&hdr_refs);
    let pol_seeded = pol.with_seed(0xdead_beef_cafe_babe);
    assert!(pol == pol_seeded && format!("{pol:?}").contains("CorsPolicy"));

    for p in [&pol, &pol_seeded] {
        for ok_o in [b"https://tenant000.example.com".as_slice(), b"HTTPS://TENANT064.EXAMPLE.COM", b"https://tenant127.example.com"] {
            assert_eq!(p.evaluate_actual(Some(ok_o)).unwrap().allow_origin, AccessControlAllowOrigin::Origin(parse_origin(ok_o).unwrap()));
        }
        assert_eq!(p.evaluate_actual(Some(b"https://tenant128.example.com")), Err(CorsRejectReason::OriginNotAllowed));
        assert_eq!(
            p.evaluate_preflight(Some(b"https://tenant127.example.com"), Some(b"POST"), Some(b"x-tenant-hdr-00, X-Tenant-Hdr-71")).unwrap().allow_origin,
            AccessControlAllowOrigin::Origin(parse_origin(b"https://tenant127.example.com").unwrap())
        );
        assert_eq!(p.evaluate_preflight(Some(b"https://tenant127.example.com"), Some(b"POST"), Some(b"x-tenant-hdr-99")), Err(CorsRejectReason::HeaderNotAllowed));
    }

    // Overflow (>96 custom headers) fallback path remains exact.
    let many_hdrs: Vec<String> = (0..104).map(|i| format!("X-Many-{i:03}")).collect();
    let many_refs: Vec<&[u8]> = many_hdrs.iter().map(String::as_bytes).collect();
    let pol_many = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://app.example.com")).with_methods(methods).with_headers(&many_refs);
    assert_eq!(
        pol_many.evaluate_preflight(Some(b"https://app.example.com"), Some(b"POST"), Some(b"x-many-000, x-many-103")).unwrap().allow_origin,
        AccessControlAllowOrigin::Origin(parse_origin(b"https://app.example.com").unwrap())
    );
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

    // varint, capsule, range, typed & HeaderIndex::typed_get_combined
    let mut vbuf = [0u8; 16];
    let mut vsink = SliceSink::new(&mut vbuf);
    assert_eq!((encode_varint_into(42, &mut vsink), encode_varint_into(16_384, &mut vsink)), (Ok(1), Ok(4)));
    assert_eq!((decode_varint_minimal(&vsink.as_slice()[..1]), decode_varint_minimal(&vsink.as_slice()[1..]), decode_varint_minimal(&[0x40, 0x25])), (Ok((42, 1)), Ok((16_384, 4)), Err(VarIntError::NonMinimal)));
    assert_eq!(encode_raw_capsule_header(MAX_VARINT + 1, 0, &mut [0u8; 16]), Err(CapsuleCodecError::VarIntOverflow));
    assert_eq!(
        (
            ResolvedByteRange { start: 10, end: 29 }.content_range(Some(100)),
            ContentRange::unsatisfied(100),
            parse_content_range(b"items 0-5/10"),
            RangeError::TooManyRanges.to_string(),
            RangeError::TooManyOverlaps.to_string(),
            TypedHeaderName::Known(KnownHeader::Host).as_known(),
            TypedHeaderName::Custom(b"x-foo").as_known(),
        ),
        (
            ContentRange::Bytes { start: 10, end: 29, complete_len: Some(100) },
            ContentRange::Unsatisfied { complete_len: 100 },
            Err(RangeError::InvalidUnit),
            "too many byte ranges".to_string(),
            "too many overlapping byte ranges".to_string(),
            Some(KnownHeader::Host),
            None,
        )
    );
    let raw = b"Priority: u=4\r\nPriority: i\r\n";
    let hdrs = [Header { name: Span { off: 0, len: 8 }, value: Span { off: 10, len: 3 } }, Header { name: Span { off: 15, len: 8 }, value: Span { off: 25, len: 1 } }];
    let prio = HeaderIndex::from_headers(raw, &hdrs).typed_get_combined::<ExtensiblePriority>(raw, &hdrs).unwrap().unwrap();
    assert_eq!((prio.urgency, prio.incremental), (4, true));

    // uri: UriBuilder::write_slice, UriBuildError variants, UriResolveError::InvalidReference
    let mut ubuf = [0u8; 64];
    let built = UriBuilder::new().scheme(b"https").host(b"example.com").port(8443).path(b"/v1").query(b"a=1").write_slice(&mut ubuf).unwrap();
    assert_eq!(built, b"https://example.com:8443/v1?a=1");
    for (b, err) in [
        (UriBuilder::new(), UriBuildError::MissingComponent),
        (UriBuilder::new().scheme(b"https").authority(b"bad host"), UriBuildError::InvalidAuthority),
        (UriBuilder::new().host(b"example.com"), UriBuildError::InvalidPort),
        (UriBuilder::new().path(b"/v1").query(b"bad q"), UriBuildError::InvalidQuery),
        (UriBuilder::new().path(b"/v1").query(b"bad\x01q"), UriBuildError::InvalidControlByte),
    ] {
        assert_eq!(b.write_slice(&mut ubuf), Err(err));
    }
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
    let feed = |reader: &mut RawCapsuleReader, seen: &mut Vec<(u64, Vec<u8>)>, chunk: &[u8]| {
        reader
            .feed(
                chunk,
                |e| e,
                |ty, payload| {
                    seen.push((ty, payload.to_vec()));
                    Ok(())
                },
            )
            .unwrap();
    };
    feed(&mut reader, &mut seen, &wire[..3]);
    assert!(reader.buffered_len() > 0 && seen.is_empty());
    feed(&mut reader, &mut seen, &wire[3..]);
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
    assert_eq!((map.get(KnownHeader::Host), map.get_all(KnownHeader::SetCookie).count(), map.get_all(b"x-repeat").count(), map.keys_len(), map.len()), (Some(b"example.com".as_slice()), 128, 128, 3, 257));
}

#[test]
fn cors_policy_size_cap_and_compiled_equivalence_no_std() {
    use marbhttp_header_secure::cors::CompiledCorsPolicy;

    assert!(core::mem::size_of::<CorsPolicy<'_>>() <= 200);

    // Equivalence across Any, Exact, and small list (<= 4 origins)
    let small_origins: [&[u8]; 3] = [b"https://a.example", b"https://b.example", b"https://c.example"];
    let custom_hdrs: [&[u8]; 4] = [b"Content-Type", b"X-Trace-Id", b"X-Tenant", b"Authorization"];
    let policies = [
        CorsPolicy::new(CorsAllowedOrigins::Any).with_methods(CorsMethodMask::ALL_STANDARD).with_allow_any_header(true),
        CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://a.example")).with_credentials(true).with_headers(&custom_hdrs).with_max_age(600),
        CorsPolicy::new(CorsAllowedOrigins::List(&small_origins)).with_headers(&custom_hdrs).with_seed(0xdead_beef_cafe_1234),
    ];

    let probe_origins: [Option<&[u8]>; 6] = [None, Some(b"null"), Some(b"https://a.example"), Some(b"HTTPS://B.EXAMPLE"), Some(b"https://evil.example"), Some(b"not-an-origin")];
    let probe_methods: [Option<&[u8]>; 3] = [None, Some(b"GET"), Some(b"DELETE")];
    let probe_hdrs: [Option<&[u8]>; 4] = [None, Some(b"content-type, x-trace-id"), Some(b"x-tenant, authorization"), Some(b"x-forbidden")];

    for p in policies {
        let compiled: CompiledCorsPolicy<'_> = p.compile();
        assert_eq!(compiled.policy(), &p);
        assert_eq!(compiled.clone(), compiled);
        for &o in &probe_origins {
            assert_eq!(p.evaluate_actual(o), compiled.evaluate_actual(o));
            for &m in &probe_methods {
                for &h in &probe_hdrs {
                    assert_eq!(p.evaluate_preflight(o, m, h), compiled.evaluate_preflight(o, m, h));
                }
            }
        }
    }
}

#[cfg(feature = "alloc")]
#[test]
fn cors_policy_compiled_equivalence_large_and_oversized_lists() {
    let origins_owned: Vec<Vec<u8>> = (0..210).map(|i| format!("https://app-{i}.example.com").into_bytes()).collect();
    let origins_slices: Vec<&[u8]> = origins_owned.iter().map(Vec::as_slice).collect();
    let hdrs_owned: Vec<Vec<u8>> = (0..40).map(|i| format!("X-Custom-{i}").into_bytes()).collect();
    let mut hdrs_slices: Vec<&[u8]> = hdrs_owned.iter().map(Vec::as_slice).collect();
    hdrs_slices.push(b"Content-Type");

    // 5..=192 origins (hash-indexed in CompiledCorsPolicy) and >192 origins (Bloom fallback)
    for count in [5usize, 64, 192, 210] {
        let p = CorsPolicy::new(CorsAllowedOrigins::List(&origins_slices[..count])).with_methods(CorsMethodMask::ALL_STANDARD).with_headers(&hdrs_slices).with_seed(0x1234_5678_9abc_def0 ^ (count as u64));
        let compiled = p.compile();
        for probe in [b"https://app-0.example.com".as_slice(), b"HTTPS://APP-4.EXAMPLE.COM", b"https://app-63.example.com", b"https://app-191.example.com", b"https://app-209.example.com", b"https://app-999.example.com"]
        {
            assert_eq!(p.evaluate_actual(Some(probe)), compiled.evaluate_actual(Some(probe)));
            assert_eq!(
                p.evaluate_preflight(Some(probe), Some(b"PUT"), Some(b"content-type, x-custom-0, x-custom-39")),
                compiled.evaluate_preflight(Some(probe), Some(b"PUT"), Some(b"content-type, x-custom-0, x-custom-39"))
            );
            assert_eq!(p.evaluate_preflight(Some(probe), Some(b"PUT"), Some(b"x-custom-99")), compiled.evaluate_preflight(Some(probe), Some(b"PUT"), Some(b"x-custom-99")));
        }
    }
}

#[test]
fn cors_policy_randomized_seeds_and_deterministic_with_seed() {
    use marbhttp_header_secure::cors::CompiledCorsPolicy;

    let origins: [&[u8]; 6] = [b"https://alpha.example.com", b"https://beta.example.com", b"https://gamma.example.com", b"https://delta.example.com", b"https://epsilon.example.com", b"https://zeta.example.com"];
    let headers: [&[u8]; 5] = [b"Content-Type", b"X-Tenant-Id", b"X-Request-Id", b"X-Trace-Token", b"X-Custom-Auth"];

    // Two independently constructed runtime policies must receive distinct randomized seeds.
    let p1 = CorsPolicy::new(CorsAllowedOrigins::List(&origins)).with_methods(CorsMethodMask::ALL_STANDARD).with_headers(&headers);
    let p2 = CorsPolicy::new(CorsAllowedOrigins::List(&origins)).with_methods(CorsMethodMask::ALL_STANDARD).with_headers(&headers);
    let (o1, h1) = p1._seeds();
    let (o2, h2) = p2._seeds();
    assert_ne!(o1, o2);
    assert_ne!(h1, h2);
    assert_ne!(o1, h1);
    assert_ne!(o2, h2);
    assert_eq!((o1 & 1, h1 & 1, o2 & 1, h2 & 1), (1, 1, 1, 1));
    assert_eq!(p1, p2);

    // Exact / Any policies also randomize header_seed for subsequent with_headers().
    let e1 = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://alpha.example.com")).with_headers(&headers);
    let e2 = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://alpha.example.com")).with_headers(&headers);
    assert_ne!(e1._seeds().1, e2._seeds().1);

    let a1 = CorsPolicy::new(CorsAllowedOrigins::Any).with_headers(&headers);
    let a2 = CorsPolicy::new(CorsAllowedOrigins::Any).with_headers(&headers);
    assert_ne!(a1._seeds().1, a2._seeds().1);

    // CompiledCorsPolicy preserves the distinct randomized seeds and exact lookup behavior.
    let c1 = p1.compile();
    let c2 = p2.compile();
    assert_ne!(c1.policy()._seeds(), c2.policy()._seeds());
    assert_eq!(c1, c2);

    for (pol, comp) in [(&p1, &c1), (&p2, &c2)] {
        for &ok in &origins {
            let (act, pre) = (pol.evaluate_actual(Some(ok)), pol.evaluate_preflight(Some(ok), Some(b"PUT"), Some(b"content-type, x-tenant-id, X-CUSTOM-AUTH")));
            let expected_origin = AccessControlAllowOrigin::Origin(parse_origin(ok).unwrap());
            assert_eq!(act.as_ref().unwrap().allow_origin, expected_origin);
            assert_eq!(pre.as_ref().unwrap().allow_origin, expected_origin);
            assert_eq!((act, pre), (comp.evaluate_actual(Some(ok)), comp.evaluate_preflight(Some(ok), Some(b"PUT"), Some(b"content-type, x-tenant-id, X-CUSTOM-AUTH"))));
        }
        assert_eq!((pol.evaluate_actual(Some(b"https://omega.example.com")), comp.evaluate_actual(Some(b"https://omega.example.com"))), (Err(CorsRejectReason::OriginNotAllowed), Err(CorsRejectReason::OriginNotAllowed)));
        assert_eq!(
            (pol.evaluate_preflight(Some(b"https://alpha.example.com"), Some(b"PUT"), Some(b"X-Unknown-Hdr")), comp.evaluate_preflight(Some(b"https://alpha.example.com"), Some(b"PUT"), Some(b"X-Unknown-Hdr"))),
            (Err(CorsRejectReason::HeaderNotAllowed), Err(CorsRejectReason::HeaderNotAllowed))
        );
    }

    // Explicit .with_seed(...) remains 100% deterministic (regardless of order with .with_headers).
    let d1 = CorsPolicy::new(CorsAllowedOrigins::List(&origins)).with_headers(&headers).with_seed(0x0123_4567_89ab_cdef);
    let d2 = CorsPolicy::new(CorsAllowedOrigins::List(&origins)).with_headers(&headers).with_seed(0x0123_4567_89ab_cdef);
    let d3 = CorsPolicy::new(CorsAllowedOrigins::List(&origins)).with_headers(&headers).with_seed(0xfedc_ba98_7654_3210);
    assert_eq!(d1._seeds(), d2._seeds());
    assert_ne!(d1._seeds(), d3._seeds());

    let ord1 = CorsPolicy::new(CorsAllowedOrigins::List(&origins)).with_seed(0x55aa_55aa_1234_5678).with_headers(&headers);
    let ord2 = CorsPolicy::new(CorsAllowedOrigins::List(&origins)).with_seed(0x55aa_55aa_1234_5678).with_headers(&headers);
    assert_eq!(ord1._seeds(), ord2._seeds());

    // const construction via CorsPolicy::new_with_seed + compile_const() remains deterministic and accurate.
    const CONST_ORIGINS: &[&[u8]] = &[b"https://c1.example", b"https://c2.example", b"https://c3.example", b"https://c4.example", b"https://c5.example"];
    const CONST_HEADERS: &[&[u8]] = &[b"Content-Type", b"X-Const-A", b"X-Const-B"];
    const CONST_POLICY: CorsPolicy<'static> = CorsPolicy::new_with_seed(CorsAllowedOrigins::List(CONST_ORIGINS), 0x4242_4242).with_methods(CorsMethodMask::ALL_STANDARD).with_headers(CONST_HEADERS);
    const CONST_COMPILED: CompiledCorsPolicy<'static> = CONST_POLICY.compile_const();
    assert_eq!(CONST_POLICY._seeds(), CorsPolicy::new_with_seed(CorsAllowedOrigins::List(CONST_ORIGINS), 0x4242_4242).with_headers(CONST_HEADERS)._seeds());
    assert_eq!(
        CONST_COMPILED.evaluate_preflight(Some(b"HTTPS://C5.EXAMPLE"), Some(b"PATCH"), Some(b"x-const-a, X-CONST-B")).unwrap().allow_origin,
        AccessControlAllowOrigin::Origin(parse_origin(b"HTTPS://C5.EXAMPLE").unwrap())
    );
    assert_eq!(CONST_COMPILED.evaluate_preflight(Some(b"https://c5.example"), Some(b"PATCH"), Some(b"X-Const-C")), Err(CorsRejectReason::HeaderNotAllowed));
}

#[test]
fn cors_policy_randomized_large_lists_bloom_and_probe_ci_table_accuracy() {
    let origins_owned: Vec<Vec<u8>> = (0..210).map(|i| format!("https://svc-{i:03}.example.com").into_bytes()).collect();
    let origins_slices: Vec<&[u8]> = origins_owned.iter().map(Vec::as_slice).collect();
    let hdrs_owned: Vec<Vec<u8>> = (0..104).map(|i| format!("X-Svc-Hdr-{i:03}").into_bytes()).collect();
    let hdrs_slices: Vec<&[u8]> = hdrs_owned.iter().map(Vec::as_slice).collect();

    // Test hash-indexed (64, 192) and Bloom-fallback (210 origins, 104 custom headers) without .with_seed().
    for (o_count, h_count) in [(64usize, 48usize), (192, 96), (210, 104)] {
        let p1 = CorsPolicy::new(CorsAllowedOrigins::List(&origins_slices[..o_count])).with_methods(CorsMethodMask::ALL_STANDARD).with_headers(&hdrs_slices[..h_count]);
        let p2 = CorsPolicy::new(CorsAllowedOrigins::List(&origins_slices[..o_count])).with_methods(CorsMethodMask::ALL_STANDARD).with_headers(&hdrs_slices[..h_count]);
        assert_ne!(p1._seeds().0, p2._seeds().0);
        assert_ne!(p1._seeds().1, p2._seeds().1);

        let c1 = p1.compile();
        let c2 = p2.compile();
        for idx in [0, 1, o_count / 2, o_count - 1] {
            let ok_origin = origins_slices[idx];
            assert_eq!(p1.evaluate_actual(Some(ok_origin)), c1.evaluate_actual(Some(ok_origin)));
            assert_eq!(p2.evaluate_actual(Some(ok_origin)), c2.evaluate_actual(Some(ok_origin)));
            assert_eq!(c1.evaluate_actual(Some(ok_origin)).unwrap().allow_origin, AccessControlAllowOrigin::Origin(parse_origin(ok_origin).unwrap()));
        }
        assert_eq!(p1.evaluate_actual(Some(b"https://svc-999.example.com")), Err(CorsRejectReason::OriginNotAllowed));
        assert_eq!(c1.evaluate_actual(Some(b"https://svc-999.example.com")), Err(CorsRejectReason::OriginNotAllowed));

        let ok_hdr_pair = format!("x-svc-hdr-000, X-SVC-HDR-{:03}", h_count - 1);
        assert_eq!(p1.evaluate_preflight(Some(origins_slices[0]), Some(b"POST"), Some(ok_hdr_pair.as_bytes())).unwrap().allow_origin, AccessControlAllowOrigin::Origin(parse_origin(origins_slices[0]).unwrap()));
        assert_eq!(p1.evaluate_preflight(Some(origins_slices[0]), Some(b"POST"), Some(ok_hdr_pair.as_bytes())), c1.evaluate_preflight(Some(origins_slices[0]), Some(b"POST"), Some(ok_hdr_pair.as_bytes())));
        assert_eq!(p1.evaluate_preflight(Some(origins_slices[0]), Some(b"POST"), Some(b"X-Svc-Hdr-999")), Err(CorsRejectReason::HeaderNotAllowed));
        assert_eq!(c1.evaluate_preflight(Some(origins_slices[0]), Some(b"POST"), Some(b"X-Svc-Hdr-999")), Err(CorsRejectReason::HeaderNotAllowed));
    }
}

#[test]
fn cors_compiled_dynamic_hash_table_large_origins_and_headers() {
    // Cover inline boundary (192), immediate overflow (193), and large allowlists (512, 1024).
    let origins_owned: Vec<Vec<u8>> = (0..1024).map(|i| format!("https://tenant-{i:04}.example.com").into_bytes()).collect();
    let origins_slices: Vec<&[u8]> = origins_owned.iter().map(Vec::as_slice).collect();

    for count in [192usize, 193, 512, 1024] {
        let policy = CorsPolicy::new(CorsAllowedOrigins::List(&origins_slices[..count])).with_methods(CorsMethodMask::ALL_STANDARD).with_credentials(true).with_max_age(600);
        let compiled = policy.compile();
        assert_eq!(compiled.policy(), &policy);
        assert_eq!(compiled.clone(), compiled);

        // Verify hits across first, middle, last, and mixed-case origins.
        for idx in [0, 1, count / 3, count / 2, count - 2, count - 1] {
            let exact = origins_slices[idx];
            let dec_p = policy.evaluate_actual(Some(exact)).unwrap();
            let dec_c = compiled.evaluate_actual(Some(exact)).unwrap();
            assert_eq!(dec_p, dec_c);
            assert!(dec_c.vary_origin && dec_c.allow_credentials);

            let upper = String::from_utf8_lossy(exact).to_ascii_uppercase();
            assert_eq!(policy.evaluate_actual(Some(upper.as_bytes())), compiled.evaluate_actual(Some(upper.as_bytes())));
            assert_eq!(compiled.evaluate_actual(Some(upper.as_bytes())).unwrap().allow_origin, AccessControlAllowOrigin::Origin(parse_origin(upper.as_bytes()).unwrap()));
        }

        // Verify misses, opaque null origin, and invalid origin rejection.
        for miss in [b"https://tenant-9999.example.com".as_slice(), b"https://evil.example.com", b"null"] {
            assert_eq!(policy.evaluate_actual(Some(miss)), Err(CorsRejectReason::OriginNotAllowed));
            assert_eq!(compiled.evaluate_actual(Some(miss)), Err(CorsRejectReason::OriginNotAllowed));
        }
        assert_eq!(compiled.evaluate_actual(Some(b"not-a-valid-origin")), Err(CorsRejectReason::InvalidOrigin));
        assert_eq!(compiled.evaluate_actual(None), Err(CorsRejectReason::MissingOrigin));
    }

    // Duplicate origins above inline threshold and literal "null" in list must still preserve exact semantics.
    let mut dup_origins: Vec<&[u8]> = Vec::with_capacity(260);
    dup_origins.push(b"null");
    for i in 0..200 {
        dup_origins.push(origins_slices[i % 100]);
    }
    let dup_compiled = CorsPolicy::new(CorsAllowedOrigins::List(&dup_origins)).compile();
    assert_eq!(dup_compiled.evaluate_actual(Some(origins_slices[0])).unwrap().allow_origin, AccessControlAllowOrigin::Origin(parse_origin(origins_slices[0]).unwrap()));
    assert_eq!(dup_compiled.evaluate_actual(Some(origins_slices[99])).unwrap().allow_origin, AccessControlAllowOrigin::Origin(parse_origin(origins_slices[99]).unwrap()));
    assert_eq!(dup_compiled.evaluate_actual(Some(origins_slices[100])), Err(CorsRejectReason::OriginNotAllowed));
    assert_eq!(dup_compiled.evaluate_actual(Some(b"null")), Err(CorsRejectReason::OriginNotAllowed));

    // Cover custom-header inline boundary (95), immediate overflow (96), and large allowlists (256).
    let hdrs_owned: Vec<Vec<u8>> = (0..256).map(|i| format!("X-Custom-Header-{i:03}").into_bytes()).collect();
    let hdrs_slices: Vec<&[u8]> = hdrs_owned.iter().map(Vec::as_slice).collect();

    for count in [95usize, 96, 128, 256] {
        let mut mixed_hdrs = Vec::with_capacity(count + 2);
        mixed_hdrs.push(b"Content-Type".as_slice());
        mixed_hdrs.push(b"Authorization".as_slice());
        mixed_hdrs.extend_from_slice(&hdrs_slices[..count]);

        let policy = CorsPolicy::new(CorsAllowedOrigins::List(&origins_slices[..256])).with_methods(CorsMethodMask::ALL_STANDARD).with_headers(&mixed_hdrs);
        let compiled = policy.compile();

        for idx in [0, 1, count / 2, count - 1] {
            let lower = format!("content-type, x-custom-header-{idx:03}");
            let upper = format!("AUTHORIZATION, X-CUSTOM-HEADER-{idx:03}");
            let exp_255 = AccessControlAllowOrigin::Origin(parse_origin(origins_slices[255]).unwrap());
            assert_eq!(policy.evaluate_preflight(Some(origins_slices[255]), Some(b"PUT"), Some(lower.as_bytes())), compiled.evaluate_preflight(Some(origins_slices[255]), Some(b"PUT"), Some(lower.as_bytes())));
            assert_eq!(compiled.evaluate_preflight(Some(origins_slices[255]), Some(b"PUT"), Some(lower.as_bytes())).unwrap().allow_origin, exp_255);
            assert_eq!(compiled.evaluate_preflight(Some(origins_slices[255]), Some(b"PUT"), Some(upper.as_bytes())).unwrap().allow_origin, exp_255);
        }

        for bad in [b"x-custom-header-999".as_slice(), b"X-Custom-Header-256", b"X-Unknown-Header"] {
            assert_eq!(policy.evaluate_preflight(Some(origins_slices[0]), Some(b"POST"), Some(bad)), Err(CorsRejectReason::HeaderNotAllowed));
            assert_eq!(compiled.evaluate_preflight(Some(origins_slices[0]), Some(b"POST"), Some(bad)), Err(CorsRejectReason::HeaderNotAllowed));
        }
    }

    // >255 total headers with <96 custom headers (forces u8 index overflow -> dynamic table).
    let mut wide_hdrs: Vec<&[u8]> = vec![b"Content-Type"; 260];
    wide_hdrs.push(b"X-Tail-Custom-One");
    wide_hdrs.push(b"X-Tail-Custom-Two");
    let wide_compiled = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://app.example.com")).with_methods(CorsMethodMask::ALL_STANDARD).with_headers(&wide_hdrs).compile();
    assert_eq!(
        wide_compiled.evaluate_preflight(Some(b"https://app.example.com"), Some(b"POST"), Some(b"content-type, x-tail-custom-one, X-TAIL-CUSTOM-TWO")).unwrap().allow_origin,
        AccessControlAllowOrigin::Origin(parse_origin(b"https://app.example.com").unwrap())
    );
    assert_eq!(wide_compiled.evaluate_preflight(Some(b"https://app.example.com"), Some(b"POST"), Some(b"X-Tail-Missing")), Err(CorsRejectReason::HeaderNotAllowed));
}

#[cfg(feature = "alloc")]
#[test]
fn cors_compiled_large_allowlist_o1_scaling_smoke() {
    use std::hint::black_box;
    use std::time::Instant;

    fn bench_pair<T>(iters: usize, mut hit: impl FnMut() -> T, mut miss: impl FnMut() -> T) -> (u128, u128) {
        let t0 = Instant::now();
        for _ in 0..iters {
            let _ = black_box(hit());
        }
        let hit_ns = t0.elapsed().as_nanos();
        let t1 = Instant::now();
        for _ in 0..iters {
            let _ = black_box(miss());
        }
        (hit_ns / iters as u128, t1.elapsed().as_nanos() / iters as u128)
    }

    let origins_owned: Vec<Vec<u8>> = (0..1024).map(|i| format!("https://tenant-{i:04}.example.com").into_bytes()).collect();
    let origins_slices: Vec<&[u8]> = origins_owned.iter().map(Vec::as_slice).collect();
    let iters = if cfg!(debug_assertions) { 250usize } else { 20_000usize };
    let measure_origin = |count: usize| -> (u128, u128) {
        let compiled = CorsPolicy::new(CorsAllowedOrigins::List(&origins_slices[..count])).with_seed(0x1122_3344_5566_7788).compile();
        let hit = origins_slices[count - 1];
        let miss = b"https://missing-origin.example.com";
        bench_pair(iters, || compiled.evaluate_actual(Some(black_box(hit))), || compiled.evaluate_actual(Some(black_box(miss))))
    };
    assert!(black_box([192, 193, 512, 1024].map(measure_origin))[0].0 < u128::MAX);

    let hdrs_owned: Vec<Vec<u8>> = (0..256).map(|i| format!("X-Custom-Hdr-{i:03}").into_bytes()).collect();
    let hdrs_slices: Vec<&[u8]> = hdrs_owned.iter().map(Vec::as_slice).collect();
    let measure_hdr = |count: usize| -> (u128, u128) {
        let compiled = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://app.example.com")).with_methods(CorsMethodMask::ALL_STANDARD).with_headers(&hdrs_slices[..count]).with_seed(0x8877_6655_4433_2211).compile();
        let hit = hdrs_slices[count - 1];
        let miss = b"X-Custom-Hdr-999";
        bench_pair(
            iters,
            || compiled.evaluate_preflight(Some(b"https://app.example.com"), Some(b"POST"), Some(black_box(hit))),
            || compiled.evaluate_preflight(Some(b"https://app.example.com"), Some(b"POST"), Some(black_box(miss))),
        )
    };
    assert!(black_box([95, 96, 256].map(measure_hdr))[0].0 < u128::MAX);
}

#[test]
fn new_browser_sec_enums_round_trip_and_invariants() {
    use marbhttp_header_secure::browser_sec::{OriginAgentCluster, XDnsPrefetchControl, XPermittedCrossDomainPolicies};

    assert_eq!((KnownHeader::COUNT, core::mem::size_of::<HeaderIndex>()), (70, 80));

    // Origin-Agent-Cluster (case-sensitive ?1 / ?0)
    for (raw, exp) in [
        (b"?1".as_slice(), Ok(OriginAgentCluster::Enabled)),
        (b" ?0 ", Ok(OriginAgentCluster::Disabled)),
        (b"", Err(BrowserSecError::Empty)),
        (b"1", Err(BrowserSecError::InvalidValue)),
        (b"?2", Err(BrowserSecError::InvalidValue)),
    ] {
        assert_eq!(OriginAgentCluster::parse(raw), exp);
    }
    assert_eq!(OriginAgentCluster::NAME.as_bytes(), b"origin-agent-cluster");

    // X-DNS-Prefetch-Control (case-insensitive off / on)
    for (raw, exp) in [
        (b"off".as_slice(), Ok(XDnsPrefetchControl::Off)),
        (b"OFF", Ok(XDnsPrefetchControl::Off)),
        (b"On", Ok(XDnsPrefetchControl::On)),
        (b" \t ", Err(BrowserSecError::Empty)),
        (b"yes", Err(BrowserSecError::InvalidValue)),
    ] {
        assert_eq!(XDnsPrefetchControl::parse(raw), exp);
    }
    assert_eq!(XDnsPrefetchControl::NAME.as_bytes(), b"x-dns-prefetch-control");

    // X-Permitted-Cross-Domain-Policies (case-insensitive O(1) dispatch)
    for &(raw, exp, canonical) in &[
        (b"none".as_slice(), XPermittedCrossDomainPolicies::None, b"none".as_slice()),
        (b"NONE", XPermittedCrossDomainPolicies::None, b"none"),
        (b"Master-Only", XPermittedCrossDomainPolicies::MasterOnly, b"master-only"),
        (b"BY-CONTENT-TYPE", XPermittedCrossDomainPolicies::ByContentType, b"by-content-type"),
        (b"By-Ftp-Filename", XPermittedCrossDomainPolicies::ByFtpFilename, b"by-ftp-filename"),
        (b"ALL", XPermittedCrossDomainPolicies::All, b"all"),
        (b"None-This-Response", XPermittedCrossDomainPolicies::NoneThisResponse, b"none-this-response"),
    ] {
        let parsed = XPermittedCrossDomainPolicies::parse(raw).unwrap();
        assert_eq!(parsed, exp);
        assert_eq!(enc_with(32, |s| parsed.encode(s)), canonical);
    }
    assert_eq!(XPermittedCrossDomainPolicies::parse(b""), Err(BrowserSecError::Empty));
    assert_eq!(XPermittedCrossDomainPolicies::parse(b"by-unknown-type"), Err(BrowserSecError::InvalidValue));
    assert_eq!(XPermittedCrossDomainPolicies::parse(b"none\r\n"), Err(BrowserSecError::InvalidValue));
    assert_eq!(XPermittedCrossDomainPolicies::NAME.as_bytes(), b"x-permitted-cross-domain-policies");
}

#[test]
fn clear_site_data_parse_encode_and_errors() {
    use marbhttp_header_secure::browser_sec::ClearSiteData;

    let csd = ClearSiteData::parse(b"\"cache\", \"cookies\", \"storage\", \"executionContexts\", \"clientHints\"").unwrap();
    assert!(csd.contains(ClearSiteData::CACHE | ClearSiteData::COOKIES | ClearSiteData::STORAGE | ClearSiteData::EXECUTION_CONTEXTS | ClearSiteData::CLIENT_HINTS));
    assert!(!csd.contains(ClearSiteData::ALL) && !csd.is_empty());

    assert_eq!(enc_with(128, |s| csd.encode(s)), b"\"cache\", \"cookies\", \"storage\", \"executionContexts\", \"clientHints\"");
    assert_eq!(csd.to_string(), "\"cache\", \"cookies\", \"storage\", \"executionContexts\", \"clientHints\"");

    // Wildcard ALL encodes cleanly as "*" without duplicates even if combined with other flags.
    let all = ClearSiteData::parse(b"\"*\", \"cache\"").unwrap();
    assert!(all.contains(ClearSiteData::ALL) && all.contains(ClearSiteData::CACHE));
    assert_eq!(enc_with(16, |s| all.encode(s)), b"\"*\"");

    // Empty and invalid inputs
    assert_eq!(ClearSiteData::parse(b""), Err(BrowserSecError::Empty));
    assert_eq!(ClearSiteData::parse(b"   "), Err(BrowserSecError::Empty));
    assert_enc_err(16, BrowserSecError::Empty, |s| ClearSiteData::EMPTY.encode(s));
    for bad in [b"cache".as_slice(), b"*", b"\"CACHE\"", b"\"unknown\"", b"\"cache\",", b", \"cache\"", b"\"cache\" \"cookies\"", b"\"cache\"\r\n", b"\"\""] {
        assert_eq!(ClearSiteData::parse(bad), Err(BrowserSecError::InvalidValue), "bad={bad:?}");
    }

    // Undersized buffer triggers Overflow and rolls back cleanly.
    assert_enc_err(8, BrowserSecError::Overflow, |s| (ClearSiteData::CACHE | ClearSiteData::COOKIES).encode(s));
}

#[test]
fn permissions_policy_parse_builder_and_errors() {
    use marbhttp_header_secure::browser_sec::{PermissionsAllowlist, PermissionsPolicy, PermissionsPolicyBuilder};
    use marbhttp_header_secure::SinkOverflow;

    let raw = b"geolocation=(self \"https://maps.example.com:8443\"), camera=(), fullscreen=*";
    let pp = PermissionsPolicy::parse(raw).unwrap();
    assert_eq!((pp.as_bytes(), pp.iter().count(), PermissionsPolicy::NAME.as_bytes()), (raw.as_slice(), 3, b"permissions-policy".as_slice()));
    assert_eq!(enc_with(128, |s| pp.encode(s)), raw);

    // Undersized sink returns SinkOverflow.
    assert_enc_err(8, SinkOverflow, |s| pp.encode(s));

    // Valid RFC 9651 SFV extension parameters on members and inner-list items are accepted per W3C Permissions Policy §6.
    for ok_with_params in
        [b"geolocation=(self);k=1".as_slice(), b"geolocation=(self;k=1)", b"fullscreen=*;report-to=\"default\"", b"camera=();report-to=\"cam\", geolocation=(self;foo=bar \"https://maps.example.com\";baz=?1);ext=\"v1\""]
    {
        let parsed = PermissionsPolicy::parse(ok_with_params).unwrap();
        assert_eq!(parsed.as_bytes(), ok_with_params);
        assert_eq!(enc_with(256, |s| parsed.encode(s)), ok_with_params);
    }

    // Reject empty, non-inner-list items (other than `*`), invalid origins, malformed SFV parameters, and CTLs.
    assert_eq!(PermissionsPolicy::parse(b""), Err(BrowserSecError::Empty));
    assert_eq!(PermissionsPolicy::parse(b"  "), Err(BrowserSecError::Empty));
    for bad in [
        b"geolocation=1".as_slice(),
        b"geolocation=?1",
        b"geolocation=self",
        b"geolocation=\"https://example.com\"",
        b"geolocation=(\"not-an-origin\")",
        b"geolocation=(\"null\")",
        b"geolocation=(\"https://example.com/path\")",
        b"geolocation=(foo)",
        b"geolocation=(123)",
        b"geolocation=(self);BAD=1",
        b"geolocation=(self;k=\"unclosed)",
        b"fullscreen=*;report-to=\"a\r\nb\"",
        b"geolocation=*\r\n",
        b"BAD_KEY=()",
    ] {
        assert_eq!(PermissionsPolicy::parse(bad), Err(BrowserSecError::InvalidValue), "bad={bad:?}");
    }

    // Zero-allocation no_std PermissionsPolicyBuilder round-trip.
    let origins: [&[u8]; 1] = [b"https://maps.example.com"];
    let built = PermissionsPolicyBuilder::<8>::new()
        .disallow(b"camera")
        .unwrap()
        .allow_self(b"microphone")
        .unwrap()
        .allow_self_and(b"geolocation", &origins)
        .unwrap()
        .allow_all(b"fullscreen")
        .unwrap()
        .directive(b"payment", PermissionsAllowlist::Origins(&origins))
        .unwrap();
    assert_eq!((built.len(), built.is_empty()), (5, false));

    let wire = enc_with(256, |s| built.encode(s));
    let expected = b"camera=(), microphone=(self), geolocation=(self \"https://maps.example.com\"), fullscreen=*, payment=(\"https://maps.example.com\")";
    assert_eq!(wire, expected);
    assert_eq!(PermissionsPolicy::parse(&wire).unwrap().as_bytes(), expected);

    // Builder rejects invalid origin and undersized sink.
    let bad_origins: [&[u8]; 1] = [b"not-an-origin"];
    let bad_builder = PermissionsPolicyBuilder::<4>::new().allow_origins(b"geolocation", &bad_origins).unwrap();
    assert_enc_err(256, BrowserSecError::InvalidValue, |s| bad_builder.encode(s));
    assert_enc_err(10, BrowserSecError::Overflow, |s| built.encode(s));

    // Duplicate keys follow RFC 9651 §3.2 ordered last-write-wins deduplication.
    let dedup = PermissionsPolicyBuilder::<4>::new().disallow(b"camera").unwrap().allow_self(b"microphone").unwrap().allow_all(b"camera").unwrap();
    assert_eq!(enc_with(64, |s| dedup.encode(s)), b"camera=*, microphone=(self)");
}

#[test]
fn hardened_response_headers_nostd_emission() {
    use marbhttp_header_secure::browser_sec::{ClearSiteData, HardenedResponseHeaders, PermissionsPolicy};
    use marbhttp_header_secure::SinkOverflow;

    let pp = PermissionsPolicy::parse(b"camera=(), microphone=()").unwrap();
    let preset =
        HardenedResponseHeaders::helmet_defaults().with_coep(Some(CrossOriginEmbedderPolicy::RequireCorp)).with_permissions_policy(Some(pp)).with_clear_site_data(Some(ClearSiteData::CACHE | ClearSiteData::COOKIES));

    let mut count = 0usize;
    preset
        .visit_headers::<()>(|_name, _val| {
            count += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(count, 11);

    let wire_bytes = enc_with(512, |s| preset.write_http1_headers(s));
    let wire = core::str::from_utf8(&wire_bytes).unwrap();
    for expected_line in [
        "cross-origin-opener-policy: same-origin\r\n",
        "cross-origin-embedder-policy: require-corp\r\n",
        "cross-origin-resource-policy: same-origin\r\n",
        "origin-agent-cluster: ?1\r\n",
        "referrer-policy: no-referrer\r\n",
        "x-content-type-options: nosniff\r\n",
        "x-frame-options: sameorigin\r\n",
        "x-dns-prefetch-control: off\r\n",
        "x-permitted-cross-domain-policies: none\r\n",
        "permissions-policy: camera=(), microphone=()\r\n",
        "clear-site-data: \"cache\", \"cookies\"\r\n",
    ] {
        assert!(wire.contains(expected_line), "missing {expected_line:?} in {wire:?}");
    }

    // Undersized SliceSink rolls back atomically.
    assert_enc_err(32, SinkOverflow, |s| preset.write_http1_headers(s));
}

#[cfg(feature = "alloc")]
#[test]
fn hardened_response_headers_header_map_and_response_head() {
    use marbhttp_header_secure::browser_sec::{ClearSiteData, HardenedResponseHeaders, OriginAgentCluster, PermissionsPolicy, XDnsPrefetchControl, XPermittedCrossDomainPolicies};
    use marbhttp_header_secure::{HeaderMap, ResponseHead};

    let pp = PermissionsPolicy::parse(b"geolocation=(self)").unwrap();
    let preset = HardenedResponseHeaders::helmet_defaults().with_permissions_policy(Some(pp)).with_clear_site_data(Some(ClearSiteData::ALL));

    let mut map = HeaderMap::new();
    preset.apply_to_header_map(&mut map).unwrap();
    assert_eq!(
        (
            map.typed_try_get::<CrossOriginOpenerPolicy>().unwrap(),
            map.typed_try_get::<CrossOriginResourcePolicy>().unwrap(),
            map.typed_try_get::<OriginAgentCluster>().unwrap(),
            map.typed_try_get::<ReferrerPolicy>().unwrap(),
            map.typed_try_get::<XContentTypeOptions>().unwrap(),
            map.typed_try_get::<XFrameOptions>().unwrap(),
            map.typed_try_get::<XDnsPrefetchControl>().unwrap(),
            map.typed_try_get::<XPermittedCrossDomainPolicies>().unwrap(),
            map.typed_try_get::<PermissionsPolicy<'_>>().unwrap(),
            map.typed_try_get::<ClearSiteData>().unwrap(),
        ),
        (
            Some(CrossOriginOpenerPolicy::SameOrigin),
            Some(CrossOriginResourcePolicy::SameOrigin),
            Some(OriginAgentCluster::Enabled),
            Some(ReferrerPolicy::NoReferrer),
            Some(XContentTypeOptions::NoSniff),
            Some(XFrameOptions::SameOrigin),
            Some(XDnsPrefetchControl::Off),
            Some(XPermittedCrossDomainPolicies::None),
            Some(pp),
            Some(ClearSiteData::ALL),
        )
    );

    // ResponseHead convenience builder wrapper and in-place apply_hardened_headers.
    let resp = ResponseHead::new(200).unwrap().hardened_headers(&HardenedResponseHeaders::helmet_defaults()).unwrap();
    assert_eq!(
        (resp.typed_try_get::<OriginAgentCluster>().unwrap(), resp.typed_try_get::<XDnsPrefetchControl>().unwrap(), resp.typed_try_get::<XPermittedCrossDomainPolicies>().unwrap()),
        (Some(OriginAgentCluster::Enabled), Some(XDnsPrefetchControl::Off), Some(XPermittedCrossDomainPolicies::None))
    );

    let mut resp_in_place = ResponseHead::new(200).unwrap();
    resp_in_place.apply_hardened_headers(&preset).unwrap();
    assert_eq!(
        (resp_in_place.typed_try_get::<CrossOriginOpenerPolicy>().unwrap(), resp_in_place.typed_try_get::<PermissionsPolicy<'_>>().unwrap(), resp_in_place.typed_try_get::<ClearSiteData>().unwrap()),
        (Some(CrossOriginOpenerPolicy::SameOrigin), Some(pp), Some(ClearSiteData::ALL))
    );
}

#[test]
fn permissions_policy_more_than_64_directives_dedup() {
    use marbhttp_header_secure::browser_sec::{PermissionsPolicy, PermissionsPolicyBuilder};

    let mut names = [[0u8; 6]; 72];
    for (i, slot) in names.iter_mut().enumerate() {
        slot[0] = b'f';
        slot[1] = b'-';
        slot[2] = b'0' + ((i / 100) as u8);
        slot[3] = b'0' + (((i / 10) % 10) as u8);
        slot[4] = b'0' + ((i % 10) as u8);
        slot[5] = b'a';
    }

    let mut b = PermissionsPolicyBuilder::<96>::new();
    for name in &names {
        b = b.disallow(name).unwrap();
    }
    // Duplicate overrides for early, middle, and >64 directives (last value wins, first-occurrence order preserved).
    b = b.allow_self(&names[0]).unwrap();
    b = b.allow_all(&names[35]).unwrap();
    b = b.allow_self(&names[70]).unwrap();

    let encoded = enc_with(2048, |s| b.encode(s));
    assert_eq!(PermissionsPolicy::parse(&encoded).unwrap().as_bytes(), encoded.as_slice());

    let mut count = 0usize;
    for entry in marbhttp_header_secure::sfv::parse_dict(&encoded) {
        let (key, member) = entry.unwrap();
        assert_eq!(key, &names[count][..]);
        match count {
            0 | 70 => assert!(matches!(member, marbhttp_header_secure::sfv::ListMember::InnerList(il) if il.iter().count() == 1)),
            35 => assert!(matches!(member, marbhttp_header_secure::sfv::ListMember::Item(it) if it.bare == marbhttp_header_secure::sfv::BareItem::Token(b"*"))),
            _ => assert!(matches!(member, marbhttp_header_secure::sfv::ListMember::InnerList(il) if il.iter().count() == 0)),
        }
        count += 1;
    }
    assert_eq!(count, 72);
}

#[test]
fn browser_sec_o1_token_dispatch_and_staged_encoders() {
    use marbhttp_header_secure::altsvc::{encode_entries, AltSvcEntry, AltSvcError};
    use marbhttp_header_secure::browser_sec::{BrowserSecError, CrossOriginEmbedderPolicy, CrossOriginOpenerPolicy, CrossOriginResourcePolicy, SecFetchDest, SecFetchMode, SecFetchSite};
    use marbhttp_header_secure::http_sig::{encode_signature, encode_signature_base, encode_signature_input, ComponentId, DerivedComponent, HttpSigError, SignatureParams};
    use marbhttp_header_secure::server_timing::{encode_server_timing, ServerTimingError, ServerTimingMetric};
    use marbhttp_header_secure::{ByteSink, SliceSink};

    // All 23 SecFetchDest variants + same-(len, first_byte) negatives
    let all_dests: &[(&[u8], SecFetchDest)] = &[
        (b"audio", SecFetchDest::Audio),
        (b"audioworklet", SecFetchDest::Audioworklet),
        (b"document", SecFetchDest::Document),
        (b"embed", SecFetchDest::Embed),
        (b"empty", SecFetchDest::Empty),
        (b"fencedframe", SecFetchDest::Fencedframe),
        (b"font", SecFetchDest::Font),
        (b"frame", SecFetchDest::Frame),
        (b"iframe", SecFetchDest::Iframe),
        (b"image", SecFetchDest::Image),
        (b"json", SecFetchDest::Json),
        (b"manifest", SecFetchDest::Manifest),
        (b"object", SecFetchDest::Object),
        (b"paintworklet", SecFetchDest::Paintworklet),
        (b"report", SecFetchDest::Report),
        (b"script", SecFetchDest::Script),
        (b"serviceworker", SecFetchDest::Serviceworker),
        (b"sharedworker", SecFetchDest::Sharedworker),
        (b"style", SecFetchDest::Style),
        (b"track", SecFetchDest::Track),
        (b"video", SecFetchDest::Video),
        (b"worker", SecFetchDest::Worker),
        (b"xslt", SecFetchDest::Xslt),
    ];
    for &(wire, expected) in all_dests {
        assert_eq!(SecFetchDest::parse(wire), Ok(expected));
        assert_eq!(expected.as_bytes(), wire);
    }
    for bad in [b"emxxx".as_slice(), b"audi0", b"font1", b"jsoX", b"JSON", b"fencedframX", b"FENCEDFRAME", b"serviceworkeX", b"AUDIO", b"x"] {
        assert_eq!(SecFetchDest::parse(bad), Err(BrowserSecError::InvalidValue));
    }
    assert_eq!(SecFetchSite::parse(b"same-origin"), Ok(SecFetchSite::SameOrigin));
    assert_eq!(SecFetchSite::parse(b"same-origiX"), Err(BrowserSecError::InvalidValue));
    assert_eq!(SecFetchMode::parse(b"websocket"), Ok(SecFetchMode::Websocket));
    assert_eq!(CrossOriginOpenerPolicy::parse(b"same-origin-allow-popups"), Ok(CrossOriginOpenerPolicy::SameOriginAllowPopups));
    assert_eq!(CrossOriginEmbedderPolicy::parse(b"credentialless"), Ok(CrossOriginEmbedderPolicy::Credentialless));
    assert_eq!(CrossOriginResourcePolicy::parse(b"cross-origin"), Ok(CrossOriginResourcePolicy::CrossOrigin));

    // Multi-flush (>256B) + transactional rollback on overflow for StageSink-backed encoders
    let long_desc = [b'x'; 200];
    let metrics = [ServerTimingMetric::new(b"m1").with_dur(b"1.25").with_desc(&long_desc), ServerTimingMetric::new(b"m2").with_dur(b"2.50").with_desc(&long_desc)];
    let st_wire = enc_with(600, |s| encode_server_timing(&metrics, s));
    assert!(st_wire.len() > 400);
    let mut tiny = [0u8; 16];
    let mut tiny_sink = SliceSink::new(&mut tiny);
    tiny_sink.try_extend_from_slice(b"pre:").unwrap();
    assert_eq!(encode_server_timing(&metrics, &mut tiny_sink), Err(ServerTimingError::Overflow));
    assert_eq!(tiny_sink.as_slice(), b"pre:");

    // Alt-Svc multi-flush (>256B) + overflow rollback
    let entries = [
        AltSvcEntry::new(b"h3", Some(b"edge-alpha-01.cdn.example.com"), 443).with_max_age(86400).with_persist(true),
        AltSvcEntry::new(b"h3", Some(b"edge-beta-02.cdn.example.com"), 443).with_max_age(86400).with_persist(true),
        AltSvcEntry::new(b"h3", Some(b"edge-gamma-03.cdn.example.com"), 443).with_max_age(86400).with_persist(true),
        AltSvcEntry::new(b"h3", Some(b"edge-delta-04.cdn.example.com"), 443).with_max_age(86400).with_persist(true),
        AltSvcEntry::new(b"h2", Some(b"edge-epsilon-05.cdn.example.com"), 8443).with_max_age(3600),
    ];
    assert!(enc_with(512, |s| encode_entries(&entries, s)).len() > 256);
    let mut atiny = [0u8; 32];
    let mut atiny_sink = SliceSink::new(&mut atiny);
    atiny_sink.try_extend_from_slice(b"x:").unwrap();
    assert_eq!(encode_entries(&entries, &mut atiny_sink), Err(AltSvcError::Overflow));
    assert_eq!(atiny_sink.as_slice(), b"x:");

    // HTTP Signature base (>512B) multi-flush + overflow rollback
    let comps = [ComponentId::derived(DerivedComponent::Method), ComponentId::field(b"x-payload-a"), ComponentId::field(b"x-payload-b")];
    let params = SignatureParams::new().with_created(1_700_000_000).with_keyid(b"k1");
    let val_a = [b'A'; 300];
    let val_b = [b'B'; 300];
    let sbase = enc_with(1024, |s| {
        encode_signature_base(
            &comps,
            &params,
            |c| match c.name {
                b"@method" => Some(b"POST".as_slice()),
                b"x-payload-a" => Some(&val_a),
                b"x-payload-b" => Some(&val_b),
                _ => None,
            },
            s,
        )
    });
    assert!(sbase.len() > 600);
    let mut stiny = [0u8; 64];
    let mut stiny_sink = SliceSink::new(&mut stiny);
    stiny_sink.try_extend_from_slice(b"ok").unwrap();
    assert_eq!(
        encode_signature_base(
            &comps,
            &params,
            |c| match c.name {
                b"@method" => Some(b"POST".as_slice()),
                b"x-payload-a" => Some(&val_a),
                b"x-payload-b" => Some(&val_b),
                _ => None,
            },
            &mut stiny_sink,
        ),
        Err(HttpSigError::Overflow)
    );
    assert_eq!(stiny_sink.as_slice(), b"ok");

    assert!(enc_with(256, |s| encode_signature_input(b"sig1", &comps, &params, s)).starts_with(b"sig1=(\"@method\" \"x-payload-a\" \"x-payload-b\");created=1700000000;keyid=\"k1\""));

    let raw_sig = [0xABu8; 64];
    let sig_bytes = enc_with(128, |s| encode_signature(b"sig1", &raw_sig, s));
    assert!(sig_bytes.starts_with(b"sig1=:") && sig_bytes.ends_with(b":"));
}

#[cfg(feature = "alloc")]
#[test]
fn cors_vary_mask_all_16_combinations() {
    use marbhttp_header_secure::cors;

    for mask in 0u8..16 {
        let dec = cors::CorsDecision {
            allow_origin: cors::AccessControlAllowOrigin::Any,
            allow_credentials: false,
            vary_origin: (mask & 1) != 0,
            allow_methods: cors::CorsMethodMask::EMPTY,
            max_age: None,
            allow_headers: &[],
            allow_any_header: false,
            expose_headers: &[],
            vary_request_method: (mask & 2) != 0,
            vary_request_headers: (mask & 4) != 0,
            allow_private_network: false,
            vary_request_private_network: (mask & 8) != 0,
        };
        let mut expected = Vec::new();
        for (bit, name) in [(1u8, &b"Origin"[..]), (2, b"Access-Control-Request-Method"), (4, b"Access-Control-Request-Headers"), (8, b"Access-Control-Request-Private-Network")] {
            if (mask & bit) != 0 {
                if !expected.is_empty() {
                    expected.extend_from_slice(b", ");
                }
                expected.extend_from_slice(name);
            }
        }
        let mut headers = marbhttp_header_secure::HeaderMap::new();
        dec.apply_to_headers(&mut headers).unwrap();
        if expected.is_empty() {
            assert!(headers.get(b"vary").is_none(), "mask={mask}");
        } else {
            assert_eq!(headers.get(b"vary"), Some(expected.as_slice()), "mask={mask}");
        }
    }
}

#[test]
fn browser_sec_w3c_whatwg_rfc9651_conformance_and_adversarial() {
    use marbhttp_header_secure::browser_sec::{ClearSiteData, PermissionsPolicy};
    use marbhttp_header_secure::sfv::BareItem;

    // 1. Referrer-Policy (W3C Referrer Policy §8.1): comma-separated fallback lists, last recognized wins, unknown tokens ignored.
    for &(raw, expected) in &[
        (b"no-referrer, strict-origin-when-cross-origin".as_slice(), ReferrerPolicy::StrictOriginWhenCrossOrigin),
        (b"strict-origin-when-cross-origin, unknown-future-policy", ReferrerPolicy::StrictOriginWhenCrossOrigin),
        (b"unknown-a, origin, unknown-b", ReferrerPolicy::Origin),
        (b"NO-REFERRER, Same-Origin", ReferrerPolicy::SameOrigin),
        (b"no-referrer, , origin, ", ReferrerPolicy::Origin),
        (b", no-referrer", ReferrerPolicy::NoReferrer),
        (b"unsafe-url, no-referrer-when-downgrade, strict-origin, origin-when-cross-origin", ReferrerPolicy::OriginWhenCrossOrigin),
    ] {
        assert_eq!(ReferrerPolicy::parse(raw), Ok(expected), "referrer ok={raw:?}");
    }
    assert_eq!(ReferrerPolicy::parse(b""), Err(BrowserSecError::Empty));
    assert_eq!(ReferrerPolicy::parse(b" \t "), Err(BrowserSecError::Empty));
    for bad in [
        b"unknown-only".as_slice(),
        b"unknown-a, unknown-b",
        b",",
        b" , , ",
        b"no-referrer, bad token",
        b"no-referrer, \"origin\"",
        b"no-referrer;foo=bar",
        b"no-referrer, origin;foo=bar",
        b"no-referrer, foo\r\n",
        b"no-referrer, \x00",
    ] {
        assert_eq!(ReferrerPolicy::parse(bad), Err(BrowserSecError::InvalidValue), "referrer bad={bad:?}");
    }

    // 2. COOP & COEP (HTML / RFC 9651 SFV Item): accept valid parameters (e.g. report-to) and COOP noopener-allow-popups.
    for &(raw, expected, report_to) in &[
        (b"noopener-allow-popups".as_slice(), CrossOriginOpenerPolicy::NoopenerAllowPopups, None),
        (b"same-origin; report-to=\"coop-endpoint\"", CrossOriginOpenerPolicy::SameOrigin, Some(b"coop-endpoint".as_slice())),
        (b"same-origin-allow-popups; report-to=\"default\"; extra=1", CrossOriginOpenerPolicy::SameOriginAllowPopups, Some(b"default")),
        (b"noopener-allow-popups; report-to=\"nap\"", CrossOriginOpenerPolicy::NoopenerAllowPopups, Some(b"nap")),
        (b"unsafe-none; flag", CrossOriginOpenerPolicy::UnsafeNone, None),
    ] {
        assert_eq!(CrossOriginOpenerPolicy::parse(raw), Ok(expected), "coop ok={raw:?}");
        let (pol, params) = CrossOriginOpenerPolicy::parse_with_params(raw).unwrap();
        assert_eq!(pol, expected);
        assert_eq!(params.get(b"report-to"), report_to.map(BareItem::String));
    }
    assert_eq!(enc_with(32, |s| CrossOriginOpenerPolicy::NoopenerAllowPopups.encode(s)), b"noopener-allow-popups");
    assert_eq!(CrossOriginOpenerPolicy::parse_with_params(b"  "), Err(BrowserSecError::Empty));
    for bad in [
        b"SAME-ORIGIN".as_slice(),
        b"\"same-origin\"",
        b"same-origin; BAD_KEY=1",
        b"same-origin; report-to=\"unclosed",
        b"same-origin; report-to=\"a\r\nb\"",
        b"same-origin, unsafe-none",
        b"same-origin; ",
        b"unknown-coop; report-to=\"x\"",
    ] {
        assert_eq!(CrossOriginOpenerPolicy::parse(bad), Err(BrowserSecError::InvalidValue), "coop bad={bad:?}");
        assert_eq!(CrossOriginOpenerPolicy::parse_with_params(bad), Err(BrowserSecError::InvalidValue), "coop_p bad={bad:?}");
    }

    for &(raw, expected, report_to) in &[
        (b"require-corp; report-to=\"coep-endpoint\"".as_slice(), CrossOriginEmbedderPolicy::RequireCorp, Some(b"coep-endpoint".as_slice())),
        (b"credentialless; report-to=\"default\"", CrossOriginEmbedderPolicy::Credentialless, Some(b"default")),
        (b"unsafe-none; report-to=\"none\"; k=?1", CrossOriginEmbedderPolicy::UnsafeNone, Some(b"none")),
    ] {
        assert_eq!(CrossOriginEmbedderPolicy::parse(raw), Ok(expected), "coep ok={raw:?}");
        let (pol, params) = CrossOriginEmbedderPolicy::parse_with_params(raw).unwrap();
        assert_eq!(pol, expected);
        assert_eq!(params.get(b"report-to"), report_to.map(BareItem::String));
    }
    assert_eq!(CrossOriginEmbedderPolicy::parse_with_params(b""), Err(BrowserSecError::Empty));
    for bad in [b"REQUIRE-CORP".as_slice(), b"\"require-corp\"", b"require-corp; BAD=1", b"require-corp; report-to=\"a\n\"", b"require-corp, credentialless", b"unknown; report-to=\"x\""] {
        assert_eq!(CrossOriginEmbedderPolicy::parse(bad), Err(BrowserSecError::InvalidValue), "coep bad={bad:?}");
        assert_eq!(CrossOriginEmbedderPolicy::parse_with_params(bad), Err(BrowserSecError::InvalidValue), "coep_p bad={bad:?}");
    }

    // 3. Clear-Site-Data (W3C Clear Site Data §3.1): ignore valid unknown quoted directives, reject malformed/control/unquoted.
    assert_eq!(ClearSiteData::parse(b"\"cache\", \"prefetchCache\""), Ok(ClearSiteData::CACHE));
    assert_eq!(ClearSiteData::parse(b"\"prefetchCache\", \"cookies\", \"prerenderCache\", \"clientHints\""), Ok(ClearSiteData::COOKIES | ClearSiteData::CLIENT_HINTS));
    assert_eq!(ClearSiteData::parse(b"\"*\", \"prefetchCache\""), Ok(ClearSiteData::ALL));
    assert_eq!(ClearSiteData::parse(b"\"storage\", \"ext\\\\\\\"val\""), Ok(ClearSiteData::STORAGE));
    for bad in [
        b"\"prefetchCache\"".as_slice(),
        b"\"cache\", unquoted",
        b"\"cache\", \"\"",
        b"\"cache\", \"bad\"quote\"",
        b"\"cache\", \"bad\\x\"",
        b"\"cache\", \"trailing\\\"",
        b"\"cache\", \"ctl\r\n\"",
        b"\"cache\", \"ctl\x00\"",
        b"\"cache\", \"del\x7f\"",
        b"\"cache\", \"nonascii\x80\"",
    ] {
        assert_eq!(ClearSiteData::parse(bad), Err(BrowserSecError::InvalidValue), "csd bad={bad:?}");
    }

    // 4. X-Content-Type-Options (WHATWG Fetch): first comma-separated token case-insensitive `nosniff`.
    for ok in [b"nosniff".as_slice(), b"NOSNIFF", b"nosniff, nosniff", b"nosniff, foo", b"  NoSniff , bar, baz", b"nosniff,"] {
        assert_eq!(XContentTypeOptions::parse(ok), Ok(XContentTypeOptions::NoSniff), "xcto ok={ok:?}");
    }
    assert_eq!(XContentTypeOptions::parse(b""), Err(BrowserSecError::Empty));
    for bad in [b"foo, nosniff".as_slice(), b", nosniff", b"nosniff\r\n", b"nosniff, foo\r\n", b"nosniff, \x00", b"nosniff;foo=1", b"sniff"] {
        assert_eq!(XContentTypeOptions::parse(bad), Err(BrowserSecError::InvalidValue), "xcto bad={bad:?}");
    }

    // 5. Sec-Fetch-Dest (W3C Fetch Metadata): fencedframe and json.
    assert_eq!(SecFetchDest::parse(b"fencedframe"), Ok(SecFetchDest::Fencedframe));
    assert_eq!(SecFetchDest::parse(b"json"), Ok(SecFetchDest::Json));
    assert_eq!(enc_with(16, |s| SecFetchDest::Fencedframe.encode(s)), b"fencedframe");
    assert_eq!(enc_with(16, |s| SecFetchDest::Json.encode(s)), b"json");
    assert_eq!(evaluate_fetch_metadata(Some(SecFetchSite::CrossSite), Some(SecFetchMode::Navigate), Some(SecFetchDest::Fencedframe), true), FetchMetadataDecision::Allow);
    assert_eq!(evaluate_fetch_metadata(Some(SecFetchSite::CrossSite), Some(SecFetchMode::Cors), Some(SecFetchDest::Json), true), FetchMetadataDecision::Reject);

    // 6. Permissions-Policy (W3C Permissions Policy §6): accept valid SFV params on members and inner-list items.
    let pp = PermissionsPolicy::parse(b"fullscreen=*;report-to=\"fs\", geolocation=(self;k=1 \"https://example.com\";v=\"a\");report-to=\"geo\"").unwrap();
    assert_eq!(pp.iter().count(), 2);
}
