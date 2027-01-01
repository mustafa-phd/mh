use crate::common::{assert_enc_err, decode_hex, enc_with, with_sink, NoClaimSink};

use marbhttp_header_secure::{
    auth::{encode_basic, encode_bearer, encode_challenge_token68, AuthScheme},
    baggage::{encode_baggage, encode_baggage_member_with_properties, is_valid_baggage_value, BaggageMember, BaggageProperty},
    base64,
    binary_http::{OutboundHeaderValidator, OutboundMode},
    capsule,
    cdn_cache::{CacheIdentifier, CacheStatusEntry, CacheStatusForward, CdnCacheControl, CdnCacheError},
    csp::{CspBuilder, CspDirective, CspError, CspHashAlgorithm, CspSource},
    http_sig::{
        encode_signature, encode_signature_base, encode_signature_base_with, encode_signature_input, parse_signature, parse_signature_input, ComponentId, DerivedComponent, HttpSigError, Signature, SignatureInput,
        SignatureParams,
    },
    link::{encode_link_value, LinkValue},
    origin::encode_payload_into,
    redirect::{classify_redirect, is_redirect_body_header, rewrite_redirect_method, RedirectMethodRewrite, RedirectRelation},
    server_timing::{encode_server_timing, encode_timing_allow_origin, parse_duration_micros, parse_server_timing, ServerTiming, ServerTimingError, ServerTimingMetric, TimingAllowOrigin},
    trace_context::Tracestate,
    SecureConfig, SliceSink, TypedHeader,
};

#[test]
fn redirect_non_tls_downgrades_and_method_rewrite() {
    for target in [b"http://example.com/a".as_slice(), b"ftp://example.com/a", b"ws://example.com/a", b"file://localhost/etc/passwd"] {
        assert_eq!(classify_redirect(b"https://example.com/start", target).unwrap(), RedirectRelation::SchemeDowngrade);
    }
    assert_eq!(classify_redirect(b"wss://example.com/s", b"ws://example.com/s").unwrap(), RedirectRelation::SchemeDowngrade);
    assert_eq!(classify_redirect(b"https://example.com/a", b"wss://example.com/b").unwrap(), RedirectRelation::CrossOrigin);

    assert_eq!(rewrite_redirect_method(301, b"POST"), RedirectMethodRewrite { method: b"GET", strip_body: true });
    assert_eq!(rewrite_redirect_method(302, b"POST"), RedirectMethodRewrite { method: b"GET", strip_body: true });
    assert_eq!(rewrite_redirect_method(302, b"PUT"), RedirectMethodRewrite { method: b"PUT", strip_body: false });
    assert_eq!(rewrite_redirect_method(303, b"PUT"), RedirectMethodRewrite { method: b"GET", strip_body: true });
    assert_eq!(rewrite_redirect_method(303, b"GET"), RedirectMethodRewrite { method: b"GET", strip_body: false });
    assert_eq!(rewrite_redirect_method(303, b"HEAD"), RedirectMethodRewrite { method: b"HEAD", strip_body: false });
    assert_eq!(rewrite_redirect_method(307, b"POST"), RedirectMethodRewrite { method: b"POST", strip_body: false });
    assert_eq!(rewrite_redirect_method(308, b"POST"), RedirectMethodRewrite { method: b"POST", strip_body: false });

    assert!(is_redirect_body_header(b"Content-Length"));
    assert!(is_redirect_body_header(b"content-type"));
    assert!(is_redirect_body_header(b"Transfer-Encoding"));
    assert!(is_redirect_body_header(b"Content-Encoding"));
    assert!(is_redirect_body_header(b"Content-Language"));
    assert!(is_redirect_body_header(b"Content-Location"));
    assert!(is_redirect_body_header(b"Content-Digest"));
    assert!(is_redirect_body_header(b"Repr-Digest"));
    assert!(is_redirect_body_header(b"Content-MD5"));
    assert!(!is_redirect_body_header(b"Accept"));
}

#[cfg(feature = "alloc")]
#[test]
fn redirect_headers_sanitize_strip_body_and_host_update() {
    use marbhttp_header_secure::{
        redirect::{sanitize_redirect_headers, strip_redirect_body_headers, update_redirect_host_header},
        HeaderMap,
    };

    let mut hdrs = HeaderMap::new();
    hdrs.insert(b"authorization", b"Bearer secret").unwrap();
    hdrs.insert(b"cookie", b"sid=1").unwrap();
    hdrs.insert(b"referer", b"https://example.com/private").unwrap();
    hdrs.insert(b"accept", b"text/plain").unwrap();
    let rel = sanitize_redirect_headers(&mut hdrs, b"https://example.com/private", b"ftp://example.com/pub").unwrap();
    assert_eq!(rel, RedirectRelation::SchemeDowngrade);
    assert!(hdrs.get(b"authorization").is_none());
    assert!(hdrs.get(b"cookie").is_none());
    assert!(hdrs.get(b"referer").is_none());
    assert_eq!(hdrs.get(b"accept"), Some(b"text/plain".as_slice()));

    let mut req = HeaderMap::new();
    req.insert(b"content-length", b"42").unwrap();
    req.insert(b"content-type", b"application/json").unwrap();
    req.insert(b"content-encoding", b"gzip").unwrap();
    req.insert(b"accept", b"*/*").unwrap();
    strip_redirect_body_headers(&mut req);
    assert!(req.get(b"content-length").is_none());
    assert!(req.get(b"content-type").is_none());
    assert!(req.get(b"content-encoding").is_none());
    assert_eq!(req.get(b"accept"), Some(b"*/*".as_slice()));

    update_redirect_host_header(&mut req, b"https://api.example.com:443/v2").unwrap();
    assert_eq!(req.get(b"host"), Some(b"api.example.com".as_slice()));
    update_redirect_host_header(&mut req, b"https://api.example.com:8443/v2").unwrap();
    assert_eq!(req.get(b"host"), Some(b"api.example.com:8443".as_slice()));
    update_redirect_host_header(&mut req, b"http://[::1]:8080/v2").unwrap();
    assert_eq!(req.get(b"host"), Some(b"[::1]:8080".as_slice()));
}

#[cfg(feature = "alloc")]
#[test]
fn arena_insert_packed_bounds_and_intmap_unwind_and_lru4_swar() {
    use marbhttp_header_secure::binary_http::{DynamicArena, IntMap, Lru4ArenaSlot, Lru4SectionArena};

    #[derive(Clone, Copy)]
    struct DummySlot;
    impl Lru4ArenaSlot for DummySlot {
        const EMPTY: Self = Self;
        fn is_live(&self) -> bool {
            false
        }
        fn invalidate(&mut self) {}
        fn buf_span(&self) -> (usize, usize) {
            (0, 0)
        }
        fn aux_span(&self) -> (usize, usize) {
            (0, 0)
        }
        fn set_buf_off(&mut self, _new_off: usize) {}
        fn set_aux_off(&mut self, _new_off: usize) {}
    }

    let mut arena: DynamicArena<u32> = DynamicArena::new(256);
    assert!(arena.insert(b"host", b"example.com", 1, true).is_some());
    assert_eq!(arena.len(), 1);
    assert!(arena.insert_packed(b"abc", 10, 2, false).is_none());
    assert_eq!(arena.len(), 1);
    assert_eq!(arena.get_newest(0), Some((b"host".as_slice(), b"example.com".as_slice())));

    let mut map: IntMap<u32> = IntMap::new();
    map.insert(7, 70);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = map.get_or_insert_with(42, || panic!("boom normal"));
    }));
    assert!(res.is_err());
    assert_eq!(map.len(), 1);
    assert_eq!(map.get(42), None);
    assert_eq!(map.get(7), Some(&70));

    let res_max = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = map.get_or_insert_with(u64::MAX, || panic!("boom max"));
    }));
    assert!(res_max.is_err());
    assert_eq!(map.len(), 1);
    assert_eq!(map.get(u64::MAX), None);

    assert_eq!(*map.get_or_insert_with(42, || 420), 420);
    assert_eq!(*map.get_or_insert_with(u64::MAX, || 999), 999);
    assert_eq!(map.len(), 3);

    let mut lru: Lru4SectionArena<DummySlot, u8, 2, 8> = Lru4SectionArena::new();
    assert!(!lru.has_tag_in_set(0, 0x1234));
    lru.tags[0] = 0x1234;
    lru.tags[1] = 0x5678;
    lru.tags[2] = 0x9abc;
    lru.tags[3] = 0xdef0;
    for tag in [0x1234u16, 0x5678, 0x9abc, 0xdef0] {
        assert!(lru.has_tag_in_set(0, tag));
    }
    assert!(!lru.has_tag_in_set(0, 0x1235));
    assert!(!lru.has_tag_in_set(1, 0x1234));
}

#[cfg(feature = "alloc")]
#[test]
fn cookie_jar_expiry_fast_path_hysteresis_secure_suffix_index_and_encoders() {
    use marbhttp_header_secure::{
        cookie::{encode_cookies, CookieJar, CookieJarLimits, SetCookie},
        BoundedVecSink, ByteSink,
    };

    let limits = CookieJarLimits::new().with_max_bytes(256).with_max_cookies(64).with_max_per_domain(64);
    let mut jar = CookieJar::with_limits(limits);

    jar.store_raw(b"a=1; Max-Age=900; Secure", b"app.example.com", b"/", true, 100).unwrap();
    jar.store_raw(b"b=2; Max-Age=1900; Secure", b"app.example.com", b"/", true, 100).unwrap();
    assert_eq!(jar.purge_expired(500), 0);
    assert_eq!(jar.len(), 2);
    assert_eq!(jar.purge_expired(1000), 1);
    assert_eq!(jar.len(), 1);
    assert_eq!(jar.purge_expired(2000), 1);
    assert_eq!(jar.len(), 0);

    let mut big_jar = CookieJar::new();
    for i in 0..20u32 {
        let host = format!("d{i}.other.test");
        let sc = format!("tok=v{i}; Domain=d{i}.other.test; Path=/; Secure");
        big_jar.store_raw(sc.as_bytes(), host.as_bytes(), b"/", true, 100).unwrap();
    }
    big_jar.store_raw(b"session=good; Domain=victim.test; Path=/; Secure", b"sub.victim.test", b"/", true, 100).unwrap();
    assert!(!big_jar.store_raw(b"session=evil; Domain=victim.test; Path=/", b"sub.victim.test", b"/", false, 101).unwrap());
    assert!(big_jar.store_raw(b"session=ok; Domain=clean.test; Path=/", b"sub.clean.test", b"/", false, 101).unwrap());

    let cap_limits = CookieJarLimits::new().with_max_bytes(128);
    let mut cap_jar = CookieJar::with_limits(cap_limits);
    for i in 0..40u32 {
        let sc = format!("k=val_{i:04}; Path=/; Secure");
        cap_jar.store_raw(sc.as_bytes(), b"app.example.com", b"/", true, 100).unwrap();
    }
    assert_eq!(cap_jar.len(), 1);

    let pairs: &[(&[u8], &[u8])] = &[(b"sid", b"abc123"), (b"theme", b"dark")];
    let (n1, s_out) = with_sink::<64, _>(|s| encode_cookies(pairs, s).unwrap());
    let mut vbuf = Vec::new();
    let n2 = encode_cookies(pairs, &mut vbuf).unwrap();
    let mut bstorage = Vec::new();
    let mut bbuf = BoundedVecSink::new(&mut bstorage, 64);
    let n3 = encode_cookies(pairs, &mut bbuf).unwrap();
    assert_eq!((n1, n2, n3), (22, 22, 22));
    assert_eq!(s_out.as_slice(), b"sid=abc123; theme=dark");
    assert_eq!(vbuf.as_slice(), b"sid=abc123; theme=dark");
    assert_eq!(bstorage.as_slice(), b"sid=abc123; theme=dark");

    let mut tiny = [0u8; 8];
    let mut tsink = SliceSink::new(&mut tiny);
    tsink.try_extend_from_slice(b"PRE").unwrap();
    assert_eq!(encode_cookies(pairs, &mut tsink), Err(marbhttp_header_secure::cookie::CookieError::Overflow));
    assert_eq!(tsink.as_slice(), b"PRE");

    let long_host = format!("{}.example.com", "a".repeat(20));
    let sc_str = format!("a=1; Domain={long_host}; Secure; Path=/; Partitioned");
    let sc = SetCookie::parse(sc_str.as_bytes()).unwrap();
    assert_eq!(sc.domain, Some(long_host.as_bytes()));
}

#[test]
fn binary_http_strict_no_underscores() {
    let strict_cfg = SecureConfig::new().with_strict_no_underscores(true);
    let mut v = OutboundHeaderValidator::new(OutboundMode::Request);
    assert_eq!(v.push_regular(b"x_bad", b"1", false, false, &strict_cfg), Err(marbhttp_header_secure::binary_http::BinaryHttpError::HeaderSecurity(marbhttp_header_secure::SecureError::UnderscoreInHeaderName)));
    assert_eq!(v.push_regular(b"x-good", b"1", false, false, &strict_cfg), Ok(()));
}

#[cfg(feature = "alloc")]
#[test]
fn cors_vary_dedup_spill_and_high_cardinality() {
    use marbhttp_header_secure::{
        cors::{CorsAllowedOrigins, CorsMethodMask, CorsPolicy},
        HeaderMap,
    };

    let policy = CorsPolicy::new(CorsAllowedOrigins::List(&[b"https://app.example"])).with_methods(CorsMethodMask::ALL_STANDARD);
    let decision = policy.evaluate_actual(Some(b"https://app.example")).unwrap();

    let mut hmap = HeaderMap::new();
    let mut vary_line = String::new();
    for i in 0..24 {
        if i > 0 {
            vary_line.push_str(", ");
        }
        vary_line.push_str(&format!("X-Custom-Vary-Header-{i:02}"));
    }
    vary_line.push_str(", x-custom-vary-header-05, X-CUSTOM-VARY-HEADER-19");
    hmap.insert(b"vary", vary_line.as_bytes()).unwrap();
    decision.apply_to_headers(&mut hmap).unwrap();
    let merged = core::str::from_utf8(hmap.get(b"vary").unwrap()).unwrap();
    let tokens: Vec<&str> = merged.split(", ").collect();
    assert_eq!(tokens.len(), 25);
    assert_eq!(tokens.last().copied(), Some("Origin"));

    let mut hmap_star = HeaderMap::new();
    hmap_star.insert(b"vary", format!("{vary_line}, *").as_bytes()).unwrap();
    decision.apply_to_headers(&mut hmap_star).unwrap();
    assert_eq!(hmap_star.get(b"vary"), Some(b"*".as_slice()));
}

#[test]
fn vectorized_csp_baggage_and_optimized_encoders_parity() {
    for tok in [b"YWJj".as_slice(), b"YWJjZA==", b"r4nd0mN0nc3_with-url_chars_1234567890", b"47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU=", b"47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="] {
        assert!(base64::is_valid_csp_token(tok), "expected valid: {:?}", core::str::from_utf8(tok));
        enc_with(128, |s| CspBuilder::new(s).directive(CspDirective::ScriptSrc, &[CspSource::Hash(CspHashAlgorithm::Sha256, tok)]).map(|_| ()));
    }
    assert_enc_err(64, CspError::InvalidControlByte, |s| CspBuilder::new(s).directive(CspDirective::ScriptSrc, &[CspSource::Nonce(b"valid\r\nEvil: 1")]).map(|_| ()));

    for len in 0..=40 {
        let valid = vec![b'a'; len];
        assert!(is_valid_baggage_value(&valid));
        if len > 0 {
            for &bad in &[b' ', b'"', b',', b';', b'\\', b'\t', b'\r', b'\n', 0x00, 0x7f, 0x80] {
                for pos in [0, len / 2, len - 1] {
                    let mut v = valid.clone();
                    v[pos] = bad;
                    assert!(!is_valid_baggage_value(&v), "len={len} pos={pos} bad={bad:#x}");
                }
            }
        }
    }

    let m1 = BaggageMember::new(b"user", b"alice");
    let m2 = BaggageMember::new(b"env", b"prod");
    assert_eq!(enc_with(64, |s| encode_baggage(&[m1, m2], s)), b"user=alice, env=prod");

    let props = [BaggageProperty { key: b"p1", value: Some(b"v1") }, BaggageProperty { key: b"flag", value: None }];
    assert_eq!(enc_with(64, |s| encode_baggage_member_with_properties(b"k", b"v", &props, s)), b"k=v;p1=v1;flag");

    let ts_small = Tracestate::parse(b"a=1,b=2,c=3").unwrap();
    assert_eq!(ts_small.len(), 3);
    assert_eq!(Tracestate::parse(b"a=1,b=2,a=3"), Err(marbhttp_header_secure::trace_context::TraceContextError::DuplicateKey));
    let ts_large = Tracestate::parse(b"k1=1,k2=2,k3=3,k4=4,k5=5,k6=6").unwrap();
    assert_eq!(ts_large.len(), 6);
    assert_eq!(Tracestate::parse(b"k1=1,k2=2,k3=3,k4=4,k5=5,k2=9"), Err(marbhttp_header_secure::trace_context::TraceContextError::DuplicateKey));
    assert_eq!(enc_with(64, |s| ts_large.encode(s)), b"k1=1,k2=2,k3=3,k4=4,k5=5,k6=6");

    let origins: &[&[u8]] = &[b"https://a.example", b"https://b.example"];
    assert_eq!(&enc_with(64, |s| encode_payload_into(origins, s))[..2], &17u16.to_be_bytes());

    let lv = LinkValue::parse(b"</style.css>").unwrap();
    assert_eq!(enc_with(32, |s| lv.encode(s)), b"</style.css>");
    assert_eq!(enc_with(32, |s| encode_link_value(b"/style.css", &[], s)), b"</style.css>");

    assert_eq!(enc_with(32, |s| capsule::encode_raw_capsule_parts(0, b"", b"hello", s)), b"\x00\x05hello");

    let cc = CdnCacheControl::new().with_max_age(600).with_no_cache(true).with_stale_if_error(30);
    assert_eq!(CdnCacheControl::parse(&enc_with(64, |s| cc.encode(s))).unwrap(), cc);
    assert_enc_err(64, CdnCacheError::InvalidDirective, |s| CdnCacheControl::new().with_max_age(1_000_000_000_000_000).encode(s));

    let cse = CacheStatusEntry::token(b"Edge").with_hit(true).with_fwd(CacheStatusForward::Stale).with_fwd_status(200).with_ttl(-5).with_stored(false).with_collapsed(true).with_key(b"k1").with_detail(b"ok");
    let cse_out = enc_with(128, |s| cse.encode(s));
    let parsed_cse = marbhttp_header_secure::cdn_cache::parse_cache_status(&cse_out).next().unwrap().unwrap();
    assert_eq!(parsed_cse, cse);
    assert_enc_err(64, CdnCacheError::InvalidDirective, |s| CacheStatusEntry::new(CacheIdentifier::Token(b"Edge")).with_ttl(1_000_000_000_000_000).encode(s));

    assert_eq!(enc_with(64, |s| encode_basic(b"user", b"pass", s)), b"Basic dXNlcjpwYXNz");
    assert_eq!(enc_with(64, |s| encode_bearer(b"tok123==", s)), b"Bearer tok123==");
    assert_eq!(enc_with(64, |s| encode_challenge_token68(AuthScheme::Bearer, b"abc123", s)), b"Bearer abc123");
}

#[test]
fn server_timing_and_timing_allow_origin_round_trip() {
    let raw = b"db;dur=53.125;desc=\"Read, primary\", cache;desc=hit;dur=0.5, miss;DUR=10;dur=99";
    let st = ServerTiming::parse(raw).unwrap();
    assert_eq!(st.len(), 3);
    assert!(!st.is_empty());
    let db = st.get(b"db").unwrap();
    assert_eq!(db.dur, Some(b"53.125".as_slice()));
    assert_eq!(db.dur_micros(), Some(53_125));
    assert_eq!(db.desc, Some(b"Read, primary".as_slice()));
    assert!(db.desc_quoted);
    let miss = st.get(b"miss").unwrap();
    assert_eq!(miss.dur, Some(b"10".as_slice()));
    assert_eq!(parse_duration_micros(b"0.001"), Some(1));
    assert_eq!(parse_duration_micros(b"bad"), None);

    assert_eq!(ServerTiming::parse(b""), Err(ServerTimingError::Empty));
    assert_eq!(parse_server_timing(b"db;dur=-1").next().unwrap(), Err(ServerTimingError::InvalidDuration));
    assert_eq!(parse_server_timing(b"db;dur=12.").next().unwrap(), Err(ServerTimingError::InvalidDuration));

    let st_out = enc_with(128, |s| encode_server_timing(&[ServerTimingMetric::new(b"db").with_dur(b"12.5").with_desc(b"a \"b\""), ServerTimingMetric::new(b"miss")], s));
    assert_eq!(st_out, b"db;dur=12.5;desc=\"a \\\"b\\\"\", miss");

    let decoded = <ServerTiming<'_> as TypedHeader<'_>>::decode(&st_out).unwrap();
    assert_eq!(decoded.len(), 2);

    let tao = TimingAllowOrigin::parse(b"https://a.example, https://b.example:8443").unwrap();
    assert!(tao.allows(b"https://a.example"));
    assert!(tao.allows(b"https://b.example:8443"));
    assert!(!tao.allows(b"https://c.example"));
    let any = TimingAllowOrigin::parse(b"https://a.example, *").unwrap();
    assert_eq!(any, TimingAllowOrigin::Any);
    assert!(any.allows(b"https://anything.example"));
    assert_eq!(TimingAllowOrigin::parse(b"not an origin"), Err(ServerTimingError::InvalidOrigin));

    assert_eq!(enc_with(64, |s| encode_timing_allow_origin(&[b"https://a.example", b"null"], s)), b"https://a.example, null");
}

#[test]
fn http_sig_rfc9421_parse_encode_and_signature_base() {
    let comps = [
        ComponentId::derived(DerivedComponent::Method),
        ComponentId::derived(DerivedComponent::Authority),
        ComponentId::query_param(b"foo"),
        ComponentId::field(b"content-type"),
        ComponentId::field(b"example-dict").with_key(b"a"),
    ];
    let params = SignatureParams::new().with_created(1_618_884_473).with_expires(1_618_888_073).with_nonce(b"n123").with_alg(b"ed25519").with_keyid(b"k1").with_tag(b"app");

    let inp_out = enc_with(256, |s| encode_signature_input(b"sig1", &comps, &params, s));
    let parsed_inp = SignatureInput::parse(&inp_out).unwrap();
    assert_eq!(parsed_inp.len(), 1);
    let entry = parsed_inp.get(b"sig1").unwrap();
    assert_eq!(entry.params, params);
    let parsed_comps: Vec<_> = entry.components().collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(parsed_comps.as_slice(), &comps);

    let base_out = enc_with(512, |s| {
        encode_signature_base(
            &comps[..2],
            &SignatureParams::new().with_created(1_618_884_473),
            |c| match c.derived_kind() {
                Some(DerivedComponent::Method) => Some(b"POST".as_slice()),
                Some(DerivedComponent::Authority) => Some(b"example.com".as_slice()),
                _ => None,
            },
            s,
        )
    });
    assert_eq!(base_out, b"\"@method\": POST\n\"@authority\": example.com\n\"@signature-params\": (\"@method\" \"@authority\");created=1618884473");

    let dup_comps = [ComponentId::field(b"host"), ComponentId::field(b"host")];
    assert_enc_err(128, HttpSigError::DuplicateComponent, |s| encode_signature_base(&dup_comps, &SignatureParams::new(), |_| Some(b"example.com".as_slice()), s));
    assert_enc_err(128, HttpSigError::MissingComponent, |s| encode_signature_base(&[ComponentId::field(b"host")], &SignatureParams::new(), |_| None, s));

    let stream_out = enc_with(128, |s| encode_signature_base_with(&[ComponentId::derived(DerivedComponent::Status)], &SignatureParams::new(), |_, s| Ok(s.try_extend_from_slice(b"200")?), s));
    assert_eq!(stream_out, b"\"@status\": 200\n\"@signature-params\": (\"@status\")");

    assert_eq!(ComponentId::field(b"Host").validate(), Err(HttpSigError::InvalidComponent));
    assert_eq!(ComponentId::derived(DerivedComponent::QueryParam).validate(), Err(HttpSigError::InvalidComponent));
    assert_eq!(ComponentId::field(b"host").with_bs(true).with_sf(true).validate(), Err(HttpSigError::InvalidComponent));

    let raw_sig = b"0123456789abcdef0123456789abcdef";
    let sig_out = enc_with(128, |s| encode_signature(b"sig1", raw_sig, s));

    let parsed_sig = Signature::parse(&sig_out).unwrap();
    assert_eq!(parsed_sig.len(), 1);
    let sig_entry = parsed_sig.get(b"sig1").unwrap();
    let mut dec = [0u8; 64];
    let dec_len = sig_entry.decode_bytes_into(&mut dec).unwrap();
    assert_eq!(&dec[..dec_len], raw_sig);
    assert_eq!(parse_signature(b"sig1=\"not-bytes\"").next().unwrap(), Err(HttpSigError::InvalidSignature));
    assert_eq!(parse_signature_input(b"sig1=42").next().unwrap(), Err(HttpSigError::InvalidSyntax));
}

#[test]
fn http_sig_duplicate_label_last_wins_and_trusted_dict_escapes() {
    for (raw_inp, exp_len, exp_sig1_created, exp_sig1_keyid, exp_sig1_tag, exp_sig1_comps, exp_sig2_created, missing) in [
        (
            b"sig1=(\"@method\");created=100;keyid=\"old\", sig2=(\"host\");created=200, sig1=(\"@method\" \"host\");created=300;keyid=\"new\"".as_slice(),
            3usize,
            Some(300i64),
            Some(b"new".as_slice()),
            None,
            Some([ComponentId::derived(DerivedComponent::Method), ComponentId::field(b"host")].as_slice()),
            Some(200i64),
            b"missing".as_slice(),
        ),
        (
            br#"sig1=("@method" "@path");created=100;tag="first", sig2=("@authority");created=200, sig1=("@status");created=300;tag="second""#.as_slice(),
            3,
            Some(300),
            None,
            Some(b"second".as_slice()),
            None,
            Some(200),
            b"nope".as_slice(),
        ),
    ] {
        let inp = SignatureInput::parse(raw_inp).unwrap();
        assert_eq!(inp.len(), exp_len);
        let sig1 = inp.get(b"sig1").unwrap();
        assert_eq!((sig1.params.created, sig1.params.keyid, sig1.params.tag), (exp_sig1_created, exp_sig1_keyid, exp_sig1_tag));
        if let Some(exp_c) = exp_sig1_comps {
            let comps: Vec<_> = sig1.components().collect::<Result<Vec<_>, _>>().unwrap();
            assert_eq!(comps.as_slice(), exp_c);
        }
        assert_eq!(inp.get(b"sig2").unwrap().params.created, exp_sig2_created);
        assert!(inp.get(missing).is_none());
    }

    for (raw_sig, exp_len, exp_s1_b64, exp_s1_bytes, exp_s2_b64, exp_s2_bytes) in [
        (b"sig1=:AQID:, sig2=:BAUG:, sig1=:BwgJ:, sig1=:CgsM:".as_slice(), 4usize, b"CgsM".as_slice(), Some(b"\x0a\x0b\x0c".as_slice()), b"BAUG".as_slice(), Some(b"\x04\x05\x06".as_slice())),
        (br#"sig1=:AQID:, sig2=:BAUG:;extra="hello\"world";disp=%"hi%22there", sig1=:BwgJ:"#.as_slice(), 3, b"BwgJ", None, b"BAUG", None),
    ] {
        let sig = Signature::parse(raw_sig).unwrap();
        assert_eq!(sig.len(), exp_len);
        let (s1, s2) = (sig.get(b"sig1").unwrap(), sig.get(b"sig2").unwrap());
        assert_eq!((s1.value_b64, s2.value_b64), (exp_s1_b64, exp_s2_b64));
        assert!(sig.get(b"missing").is_none());
        let mut out = [0u8; 8];
        if let Some(b1) = exp_s1_bytes {
            let n = s1.decode_bytes_into(&mut out).unwrap();
            assert_eq!(&out[..n], b1);
        }
        if let Some(b2) = exp_s2_bytes {
            let n2 = s2.decode_bytes_into(&mut out).unwrap();
            assert_eq!(&out[..n2], b2);
        }
    }
}

#[test]
fn http_sig_parsed_sfv_strings_no_double_escape_and_param_order_preservation() {
    // Non-canonical parameter order, unknown extension parameters, and escaped quotes/backslashes in both component and signature params.
    let raw_inp = br#"sig1=("@query-param";name="a\"b\\c" "example-dict";req;key="k\"1\\2");keyid="kid\"1\\2";ext="v\"x\\y";created=1618884473;custom=42;flag;nonce="n\"1";alg="ed\"25519";tag="t\\1""#;
    let parsed = SignatureInput::parse(raw_inp).unwrap();
    let entry = parsed.get(b"sig1").unwrap();
    let comps: Vec<_> = entry.components().collect::<Result<Vec<_>, _>>().unwrap();

    // Individual ComponentId::encode must preserve parameter order and avoid double-escaping.
    assert_eq!(enc_with(128, |s| comps[0].encode(s)), br#""@query-param";name="a\"b\\c""#);
    assert_eq!(enc_with(128, |s| comps[1].encode(s)), br#""example-dict";req;key="k\"1\\2""#);

    // encode_signature_input with parsed comps + entry.params must round-trip verbatim.
    assert_eq!(enc_with(512, |s| encode_signature_input(entry.label, &comps, &entry.params, s)), raw_inp);

    // SignatureInputEntry::encode_signature_params must match the exact @signature-params value.
    let expected_sig_params = &raw_inp[b"sig1=".len()..];
    assert_eq!(enc_with(512, |s| entry.encode_signature_params(s)), expected_sig_params);

    // Both encode_signature_base(&comps, &entry.params, ...) and entry.encode_signature_base(...) must produce the exact RFC 9421 §2.5 signature base.
    let expected_base = br#""@query-param";name="a\"b\\c": val1
"example-dict";req;key="k\"1\\2": val2
"@signature-params": ("@query-param";name="a\"b\\c" "example-dict";req;key="k\"1\\2");keyid="kid\"1\\2";ext="v\"x\\y";created=1618884473;custom=42;flag;nonce="n\"1";alg="ed\"25519";tag="t\\1""#;

    let resolver = |c: &ComponentId<'_>| match c.name {
        b"@query-param" => Some(b"val1".as_slice()),
        b"example-dict" => Some(b"val2".as_slice()),
        _ => None,
    };

    assert_eq!(enc_with(512, |s| encode_signature_base(&comps, &entry.params, resolver, s)), expected_base);
    assert_eq!(enc_with(512, |s| entry.encode_signature_base(resolver, s)), expected_base);

    // Programmatically constructed unescaped strings still escape cleanly.
    let prog_comps = [ComponentId::query_param(br#"a"b\c"#), ComponentId::field(b"example-dict").with_key(br#"k"1\2"#).with_req(true)];
    let prog_params = SignatureParams::new().with_keyid(br#"kid"1\2"#).with_nonce(br#"n"1"#);
    assert_eq!(enc_with(256, |s| encode_signature_input(b"sig1", &prog_comps, &prog_params, s)), br#"sig1=("@query-param";name="a\"b\\c" "example-dict";key="k\"1\\2";req);nonce="n\"1";keyid="kid\"1\\2""#);

    // Mutating one field on a parsed SignatureParams still avoids double-escaping untouched parsed fields while escaping newly assigned ones.
    let mut mutated_params = entry.params;
    mutated_params.tag = Some(br#"fresh"tag"#);
    assert_eq!(
        enc_with(256, |s| encode_signature_input(b"sig1", &[ComponentId::derived(DerivedComponent::Method)], &mutated_params, s)),
        br#"sig1=("@method");created=1618884473;nonce="n\"1";alg="ed\"25519";keyid="kid\"1\\2";tag="fresh\"tag""#
    );
}

#[test]
fn http_sig_rejects_crlf_injection_in_resolved_values() {
    let comps = [ComponentId::derived(DerivedComponent::Method), ComponentId::field(b"host")];
    let params = SignatureParams::new().with_created(1_618_884_473);
    let entry = SignatureInput::parse(b"sig1=(\"@method\" \"host\");created=1618884473").unwrap().get(b"sig1").unwrap();

    for bad_val in [b"evil.com\n\"@authority\": spoof".as_slice(), b"evil.com\rspoof".as_slice(), b"evil.com\r\n\"@status\": 200".as_slice()] {
        let resolver = |c: &ComponentId<'_>| match c.name {
            b"@method" => Some(b"GET".as_slice()),
            b"host" => Some(bad_val),
            _ => None,
        };
        assert_enc_err(256, HttpSigError::InvalidComponent, |s| encode_signature_base(&comps, &params, resolver, s));
        assert_enc_err(256, HttpSigError::InvalidComponent, |s| entry.encode_signature_base(resolver, s));
    }

    // Also test single-byte try_push('\r') and try_push('\n') through encode_signature_base_with.
    for bad_byte in *b"\r\n" {
        assert_enc_err(256, HttpSigError::InvalidComponent, |s| {
            encode_signature_base_with(
                &comps,
                &params,
                |c, s| {
                    if c.name == b"@method" {
                        s.try_extend_from_slice(b"GET")?;
                    } else {
                        s.try_extend_from_slice(b"example.com")?;
                        s.try_push(bad_byte)?;
                    }
                    Ok(())
                },
                s,
            )
        });
    }
}

#[test]
fn http_sig_param_mutation_invalidates_raw_params_and_serializes_canonically() {
    let raw_inp = br#"sig1=("@query-param";name="a\"b\\c" "example-dict";req;key="k\"1\\2");keyid="kid\"1\\2";ext="v\"x\\y";created=1618884473;custom=42;flag;nonce="n\"1";alg="ed\"25519";tag="t\\1""#;
    let parsed = SignatureInput::parse(raw_inp).unwrap();
    let entry = parsed.get(b"sig1").unwrap();
    assert!(entry.params.raw_params().is_some(), "unmodified parsed SignatureParams must retain raw_params");

    // Direct field mutation must immediately invalidate raw_params() and drop stale extension params.
    let mut field_mut = entry.params;
    field_mut.created = Some(1_700_000_000);
    assert!(field_mut.raw_params().is_none(), "direct field mutation must invalidate raw_params()");

    let mut cleared_mut = entry.params;
    cleared_mut.created = None;
    assert!(cleared_mut.raw_params().is_none(), "clearing a field must invalidate raw_params()");

    // Builder mutation (even with the same value) must invalidate raw_params() and emit canonical RFC 9421 order
    // without resurrecting stale extension params or double-escaping untouched parsed string fields.
    let same_val_builder = entry.params.with_created(1_618_884_473);
    assert!(same_val_builder.raw_params().is_none(), "with_* builder must invalidate raw_params() even on same value");
    let mut buf = [0u8; 512];
    let mut sink = SliceSink::new(&mut buf);
    encode_signature_input(b"sig1", &[ComponentId::derived(DerivedComponent::Method)], &same_val_builder, &mut sink).unwrap();
    assert_eq!(sink.as_slice(), br#"sig1=("@method");created=1618884473;nonce="n\"1";alg="ed\"25519";keyid="kid\"1\\2";tag="t\\1""#);

    let builder_mut = entry.params.with_created(1_700_000_000).with_tag(br#"fresh"tag"#);
    assert!(builder_mut.raw_params().is_none());
    sink.clear();
    encode_signature_input(b"sig1", &[ComponentId::derived(DerivedComponent::Method)], &builder_mut, &mut sink).unwrap();
    assert_eq!(sink.as_slice(), br#"sig1=("@method");created=1700000000;nonce="n\"1";alg="ed\"25519";keyid="kid\"1\\2";tag="fresh\"tag""#);

    // ComponentId builder mutation must invalidate stale raw_params and emit canonical parameter order
    // without double-escaping untouched parsed string fields.
    let comps: Vec<_> = entry.components().collect::<Result<Vec<_>, _>>().unwrap();
    let comp_mut_same_req = comps[1].with_req(true);
    sink.clear();
    comp_mut_same_req.encode(&mut sink).unwrap();
    assert_eq!(sink.as_slice(), br#""example-dict";key="k\"1\\2";req"#);

    let comp_mut_key = comps[1].with_key(br#"new"key"#);
    sink.clear();
    comp_mut_key.encode(&mut sink).unwrap();
    assert_eq!(sink.as_slice(), br#""example-dict";key="new\"key";req"#);

    // Mutating entry.params on a parsed SignatureInputEntry must be reflected in both
    // encode_signature_params and encode_signature_base / encode_signature_base_with.
    let mut mutated_entry = entry;
    mutated_entry.params = mutated_entry.params.with_created(1_700_000_000).with_tag(br#"fresh"tag"#);
    let expected_mut_params = br#"("@query-param";name="a\"b\\c" "example-dict";req;key="k\"1\\2");created=1700000000;nonce="n\"1";alg="ed\"25519";keyid="kid\"1\\2";tag="fresh\"tag""#;

    sink.clear();
    mutated_entry.encode_signature_params(&mut sink).unwrap();
    assert_eq!(sink.as_slice(), expected_mut_params);

    let base_out = enc_with(512, |s| {
        mutated_entry.encode_signature_base(
            |c| match c.name {
                b"@query-param" => Some(b"val1".as_slice()),
                b"example-dict" => Some(b"val2".as_slice()),
                _ => None,
            },
            s,
        )
    });
    let expected_mut_base = br#""@query-param";name="a\"b\\c": val1
"example-dict";req;key="k\"1\\2": val2
"@signature-params": ("@query-param";name="a\"b\\c" "example-dict";req;key="k\"1\\2");created=1700000000;nonce="n\"1";alg="ed\"25519";keyid="kid\"1\\2";tag="fresh\"tag""#;
    assert_eq!(base_out, expected_mut_base);

    // Invalid mutated parameter on entry must fail closed and roll back the sink atomically.
    mutated_entry.params.created = Some(i64::MAX);
    sink.clear();
    assert_eq!(mutated_entry.encode_signature_params(&mut sink), Err(HttpSigError::InvalidParam));
    assert!(sink.as_slice().is_empty());
}

#[test]
fn http_sig_parse_rejects_duplicate_and_excessive_covered_components() {
    use marbhttp_header_secure::http_sig::MAX_COVERED_COMPONENTS;

    // Duplicate covered components must be rejected immediately by SignatureInput::parse and parse_signature_input.
    for dup_raw in [
        br#"sig1=("host" "host");created=100"#.as_slice(),
        br#"sig1=("@method" "@method")"#.as_slice(),
        br#"sig1=("example-dict";req;key="a" "example-dict";key="a";req)"#.as_slice(),
        br#"sig1=("host"), sig2=("@method" "content-type" "@method")"#.as_slice(),
    ] {
        assert_eq!(SignatureInput::parse(dup_raw), Err(HttpSigError::DuplicateComponent), "expected DuplicateComponent for {:?}", core::str::from_utf8(dup_raw));
        let mut saw_dup = false;
        for item in parse_signature_input(dup_raw) {
            if item == Err(HttpSigError::DuplicateComponent) {
                saw_dup = true;
                break;
            }
        }
        assert!(saw_dup, "parse_signature_input must surface DuplicateComponent");
    }

    // Distinct components across separate labels or with distinct parameters remain valid.
    assert!(SignatureInput::parse(br#"sig1=("host"), sig2=("host")"#).is_ok());
    assert!(SignatureInput::parse(br#"sig1=("example-dict";key="a" "example-dict";key="b")"#).is_ok());

    // encode_signature_input must also reject duplicate covered components.
    assert_enc_err(128, HttpSigError::DuplicateComponent, |s| encode_signature_input(b"sig1", &[ComponentId::field(b"host"), ComponentId::field(b"host")], &SignatureParams::new(), s));

    // Exactly MAX_COVERED_COMPONENTS distinct components must succeed; MAX_COVERED_COMPONENTS + 1 must be rejected immediately.
    let build_header = |n: usize| {
        let mut out = String::from("sig1=(");
        for i in 0..n {
            if i > 0 {
                out.push(' ');
            }
            out.push_str(&format!("\"x-h{i}\""));
        }
        out.push_str(");created=100");
        out.into_bytes()
    };

    let at_limit = build_header(MAX_COVERED_COMPONENTS);
    let parsed_at_limit = SignatureInput::parse(&at_limit).unwrap();
    assert_eq!(parsed_at_limit.get(b"sig1").unwrap().components().count(), MAX_COVERED_COMPONENTS);

    let over_limit = build_header(MAX_COVERED_COMPONENTS + 1);
    assert_eq!(SignatureInput::parse(&over_limit), Err(HttpSigError::InvalidComponent));
    assert_eq!(parse_signature_input(&over_limit).next().unwrap(), Err(HttpSigError::InvalidComponent));
}

#[test]
fn server_timing_quoted_desc_round_trip_no_double_escape() {
    // Parsed quoted desc containing escaped quotes and backslashes must round-trip identically without double-escaping.
    for wire in [br#"db;desc="cache \"miss\"""#.as_slice(), br#"db;dur=12.5;desc="a\\b \"c\"""#.as_slice(), br#"db;desc="token""#.as_slice(), br#"db;desc="""#.as_slice()] {
        let m = parse_server_timing(wire).next().unwrap().unwrap();
        assert!(m.desc_quoted);
        let mut buf = [0u8; 128];
        let mut sink = SliceSink::new(&mut buf);
        m.encode(&mut sink).unwrap();
        assert_eq!(sink.as_slice(), wire);

        // Also via encode_server_timing.
        sink.clear();
        encode_server_timing(&[m], &mut sink).unwrap();
        assert_eq!(sink.as_slice(), wire);
    }

    // Programmatically constructed unescaped desc must still escape quotes and backslashes cleanly.
    let prog = ServerTimingMetric::new(b"db").with_desc(br#"cache "miss" \x"#);
    assert!(!prog.desc_quoted);
    let prog_out = enc_with(128, |s| prog.encode(s));
    assert_eq!(prog_out, br#"db;desc="cache \"miss\" \\x""#);

    // Re-parsing and re-encoding the programmatic output must be idempotent.
    let reparsed = parse_server_timing(&prog_out).next().unwrap().unwrap();
    assert_eq!(enc_with(128, |s| reparsed.encode(s)), prog_out);

    // Invalid unescaped quote when desc_quoted is true must be rejected.
    let bad = ServerTimingMetric { name: b"db", dur: None, desc: Some(br#"unescaped "quote""#), desc_quoted: true };
    assert_enc_err(64, ServerTimingError::InvalidParam, |s| bad.encode(s));
}

#[test]
fn single_pass_validation_and_fallback_sink_paths() {
    use marbhttp_header_secure::{baggage::BaggageError, link::LinkError};

    // parse_duration_micros single-pass edge cases
    assert_eq!(parse_duration_micros(b""), None);
    assert_eq!(parse_duration_micros(b"."), None);
    assert_eq!(parse_duration_micros(b".5"), None);
    assert_eq!(parse_duration_micros(b"5."), None);
    assert_eq!(parse_duration_micros(b"0"), Some(0));
    assert_eq!(parse_duration_micros(b"47.2569"), Some(47_256));
    assert_eq!(parse_duration_micros(b"47.256x"), None);
    assert_eq!(parse_duration_micros(b"47.2.3"), None);
    assert_eq!(parse_duration_micros(b"1a"), None);
    assert_eq!(parse_duration_micros(b"18446744073709551.615"), Some(u64::MAX));
    assert_eq!(parse_duration_micros(b"18446744073709551.616"), None);

    // BaggageMember::encode & encode_baggage via fallback sink and with properties
    let mut sink = NoClaimSink { buf: Vec::new(), cap: 128 };
    let parsed_with_props = BaggageMember::parse(b"k1=v1; p1 = a ; flag ; p2=b").unwrap();
    parsed_with_props.encode(&mut sink).unwrap();
    assert_eq!(sink.buf.as_slice(), b"k1=v1;p1=a;flag;p2=b");

    sink.buf.clear();
    let plain = BaggageMember::new(b"k2", b"v2");
    plain.encode(&mut sink).unwrap();
    assert_eq!(sink.buf.as_slice(), b"k2=v2");

    sink.buf.clear();
    assert_eq!(BaggageMember::new(b"bad key", b"v").encode(&mut sink), Err(BaggageError::InvalidKey));
    assert_eq!(BaggageMember::new(b"k", b"bad,val").encode(&mut sink), Err(BaggageError::InvalidValue));
    assert!(sink.buf.is_empty());

    encode_baggage(&[parsed_with_props, plain], &mut sink).unwrap();
    assert_eq!(sink.buf.as_slice(), b"k1=v1;p1=a;flag;p2=b, k2=v2");

    sink.buf.clear();
    assert_eq!(encode_baggage(&[parsed_with_props, BaggageMember::new(b"", b"v")], &mut sink), Err(BaggageError::InvalidKey));
    assert!(sink.buf.is_empty());

    // ServerTimingMetric::encode via fallback sink
    sink.buf.clear();
    ServerTimingMetric::new(b"db").with_dur(b"12.5").encode(&mut sink).unwrap();
    assert_eq!(sink.buf.as_slice(), b"db;dur=12.5");
    sink.buf.clear();
    assert_eq!(ServerTimingMetric::new(b"db").with_dur(b"12.5x").encode(&mut sink), Err(ServerTimingError::InvalidDuration));
    assert!(sink.buf.is_empty());

    // LinkValue::encode & encode_link_value via fallback sink
    sink.buf.clear();
    LinkValue::new(b"/next").encode(&mut sink).unwrap();
    assert_eq!(sink.buf.as_slice(), b"</next>");
    sink.buf.clear();
    encode_link_value(b"/style.css", &[], &mut sink).unwrap();
    assert_eq!(sink.buf.as_slice(), b"</style.css>");
    sink.buf.clear();
    assert_eq!(LinkValue::new(b"/bad>target").encode(&mut sink), Err(LinkError::InvalidTarget));
    assert_eq!(encode_link_value(b"/bad<target", &[], &mut sink), Err(LinkError::InvalidTarget));
    assert!(sink.buf.is_empty());

    // http_sig key & component validation
    sink.buf.clear();
    assert_eq!(encode_signature_input(b"BadLabel", &[ComponentId::field(b"host")], &SignatureParams::new(), &mut sink), Err(HttpSigError::InvalidLabel));
    assert_eq!(encode_signature_input(b"sig1", &[ComponentId::field(b"Bad-Host")], &SignatureParams::new(), &mut sink), Err(HttpSigError::InvalidComponent));
    assert_eq!(encode_signature(b"BadLabel", b"\x01", &mut sink), Err(HttpSigError::InvalidLabel));
    assert!(sink.buf.is_empty());
}

#[test]
fn rfc9421_large_multi_label_and_mutation_regression() {
    // 1) 8-component Signature-Input parse + lookup + encode_signature_base_with
    let sig8 = br#"sig1=("@method" "@target-uri" "@authority" "host" "date" "content-type" "content-digest" "x-req-id");created=1700000000;keyid="k8";alg="ed25519""#;
    let parsed8 = SignatureInput::parse(sig8).unwrap();
    let entry8 = parsed8.get(b"sig1").unwrap();
    assert_eq!(entry8.components().count(), 8);
    let base8 = enc_with(1024, |s| {
        entry8.encode_signature_base_with(
            |comp, sink| {
                sink.try_extend_from_slice(comp.name)?;
                Ok(())
            },
            s,
        )
    });
    assert!(base8.starts_with(b"\"@method\": @method\n"));
    assert!(base8.ends_with(b"\"@signature-params\": (\"@method\" \"@target-uri\" \"@authority\" \"host\" \"date\" \"content-type\" \"content-digest\" \"x-req-id\");created=1700000000;keyid=\"k8\";alg=\"ed25519\""));

    // 2) 8-label / 60-component Signature-Input parse + get + base encode
    let mut multi = Vec::new();
    for lbl in 0..8usize {
        if lbl > 0 {
            multi.extend_from_slice(b", ");
        }
        multi.extend_from_slice(format!("s{lbl}=(").as_bytes());
        for c in 0..60usize {
            if c > 0 {
                multi.push(b' ');
            }
            multi.extend_from_slice(format!("\"x-h-{c}\"").as_bytes());
        }
        multi.extend_from_slice(format!(");created={};keyid=\"k{lbl}\"", 1_700_000_000 + lbl).as_bytes());
    }
    let parsed_multi = SignatureInput::parse(&multi).unwrap();
    let e7 = parsed_multi.get(b"s7").unwrap();
    assert_eq!(e7.components().count(), 60);
    assert_eq!(e7.params.keyid, Some(b"k7".as_slice()));
    let base60 = enc_with(4096, |s| {
        e7.encode_signature_base_with(
            |comp, sink| {
                sink.try_extend_from_slice(comp.name)?;
                Ok(())
            },
            s,
        )
    });
    assert!(base60.starts_with(b"\"x-h-0\": x-h-0\n"));

    // 3) >8-component duplicate detection in both parse and encode
    let mut dup_wire = b"s1=(".to_vec();
    for c in 0..12usize {
        if c > 0 {
            dup_wire.push(b' ');
        }
        dup_wire.extend_from_slice(format!("\"x-c-{c}\"").as_bytes());
    }
    dup_wire.extend_from_slice(b" \"x-c-0\");created=1");
    assert_eq!(SignatureInput::parse(&dup_wire), Err(HttpSigError::DuplicateComponent));

    let names: Vec<String> = (0..12).map(|i| format!("x-c-{i}")).collect();
    let mut comps: Vec<ComponentId<'_>> = names.iter().map(|s| ComponentId::field(s.as_bytes())).collect();
    comps.push(ComponentId::field(names[10].as_bytes()));
    assert_enc_err(512, HttpSigError::DuplicateComponent, |s| encode_signature_input(b"s1", &comps, &SignatureParams::new(), s));

    // 4) Direct field mutation invalidates raw pass-through
    let mut mutated_entry = entry8;
    mutated_entry.params.created = Some(1_800_000_000);
    let mutated_base = enc_with(1024, |s| {
        mutated_entry.encode_signature_base_with(
            |comp, sink| {
                sink.try_extend_from_slice(comp.name)?;
                Ok(())
            },
            s,
        )
    });
    assert!(mutated_base.windows(18).any(|w| w == b"created=1800000000"));
    assert!(!mutated_base.windows(18).any(|w| w == b"created=1700000000"));

    let mut comp = entry8.components().nth(3).unwrap().unwrap();
    comp.bs = true;
    assert_eq!(enc_with(128, |s| encode_signature_input(b"sig1", &[comp], &SignatureParams::new(), s)), b"sig1=(\"host\";bs)");
}

#[cfg(feature = "alloc")]
#[test]
fn header_map_lazy_known_table_and_fused_extend_regression() {
    use marbhttp_header_secure::{encode_http1_request_head_map, Header, HeaderMap, KnownHeader, Span};

    // Small HeaderMap (<= 16 entries, lazy known-header index)
    let mut small = HeaderMap::new();
    small.insert(KnownHeader::Host, b"example.com").unwrap();
    small.append(KnownHeader::SetCookie, b"a=1").unwrap();
    small.append(KnownHeader::SetCookie, b"b=2").unwrap();
    small.insert(KnownHeader::ContentType, b"application/json").unwrap();
    assert_eq!(small.get(KnownHeader::Host), Some(b"example.com".as_slice()));
    assert_eq!(small.get_all(KnownHeader::SetCookie).collect::<Vec<_>>(), vec![b"a=1".as_slice(), b"b=2".as_slice()]);
    assert_eq!(small.take_first(KnownHeader::SetCookie), Some(b"a=1".to_vec()));
    assert_eq!(small.get_all(KnownHeader::SetCookie).collect::<Vec<_>>(), vec![b"b=2".as_slice()]);

    // Materialize a second map (> 16 entries), then shrink back to match `small` and test PartialEq
    let mut materialized = HeaderMap::new();
    materialized.insert(KnownHeader::Host, b"example.com").unwrap();
    materialized.append(KnownHeader::SetCookie, b"b=2").unwrap();
    materialized.insert(KnownHeader::ContentType, b"application/json").unwrap();
    for i in 0..20usize {
        materialized.append(KnownHeader::Vary, format!("x-v-{i}").as_bytes()).unwrap();
    }
    assert_eq!(materialized.get_all(KnownHeader::Vary).count(), 20);
    materialized.remove(KnownHeader::Vary);
    assert_eq!(small, materialized);
    assert_eq!(materialized, small);

    // Fused extend_from_headers: contiguous packed buffer vs non-contiguous buffer with uppercase + underscore
    let packed = b"hostexample.comX-Custom_Oneval1x-lowerval2";
    let packed_hdrs = [
        Header { name: Span { off: 0, len: 4 }, value: Span { off: 4, len: 11 } },
        Header { name: Span { off: 15, len: 12 }, value: Span { off: 27, len: 4 } },
        Header { name: Span { off: 31, len: 7 }, value: Span { off: 38, len: 4 } },
    ];
    let m_packed = HeaderMap::from_headers(packed, &packed_hdrs).unwrap();
    assert_eq!(m_packed.get(KnownHeader::Host), Some(b"example.com".as_slice()));
    assert_eq!(m_packed.get(b"x-custom_one"), Some(b"val1".as_slice()));
    assert_eq!(m_packed.get(b"x-lower"), Some(b"val2".as_slice()));
    let mut strict_cfg = SecureConfig::default();
    strict_cfg.strict_no_underscores = true;
    assert_eq!(encode_http1_request_head_map(b"GET", b"/", &m_packed, &strict_cfg, &mut Vec::new()), Err(marbhttp_header_secure::Http1EncodeError::Security(marbhttp_header_secure::SecureError::UnderscoreInHeaderName)));

    let non_contig = b"host: example.com\r\nX-Custom_One: val1\r\nx-lower: val2\r\n";
    let non_contig_hdrs = [
        Header { name: Span { off: 0, len: 4 }, value: Span { off: 6, len: 11 } },
        Header { name: Span { off: 19, len: 12 }, value: Span { off: 33, len: 4 } },
        Header { name: Span { off: 39, len: 7 }, value: Span { off: 48, len: 4 } },
    ];
    let m_non_contig = HeaderMap::from_headers(non_contig, &non_contig_hdrs).unwrap();
    assert_eq!(m_packed, m_non_contig);
}

#[test]
fn rfc4231_hmac_sha256_and_sha512_vectors() {
    use marbhttp_header_secure::http_sig::{ct_eq, hmac_sha256, hmac_sha512, verify_hmac_sha256, verify_hmac_sha512};

    assert!(ct_eq(b"hello", b"hello"));
    assert!(!ct_eq(b"hello", b"hellp"));
    assert!(!ct_eq(b"hello", b"hell"));
    assert!(ct_eq(b"", b""));

    // RFC 4231 Test Case 1
    let key1 = [0x0bu8; 20];
    let data1 = b"Hi There";
    let exp256_1: [u8; 32] = decode_hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    let exp512_1: [u8; 64] = decode_hex("87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854");
    assert_eq!(hmac_sha256(&key1, data1), exp256_1);
    assert!(verify_hmac_sha256(&key1, data1, &exp256_1));
    assert!(!verify_hmac_sha256(&key1, b"Hi There!", &exp256_1));
    assert_eq!(hmac_sha512(&key1, data1), exp512_1);
    assert!(verify_hmac_sha512(&key1, data1, &exp512_1));
    assert!(!verify_hmac_sha512(&key1, b"Hi There!", &exp512_1));

    // RFC 4231 Test Case 2
    let key2 = b"Jefe";
    let data2 = b"what do ya want for nothing?";
    let exp256_2: [u8; 32] = decode_hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    let exp512_2: [u8; 64] = decode_hex("164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737");
    assert_eq!(hmac_sha256(key2, data2), exp256_2);
    assert_eq!(hmac_sha512(key2, data2), exp512_2);

    // RFC 4231 Test Case 6 (key > block size: 131 bytes of 0xaa)
    let key6 = [0xaau8; 131];
    let data6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
    let exp256_6: [u8; 32] = decode_hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    let exp512_6: [u8; 64] = decode_hex("80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598");
    assert_eq!(hmac_sha256(&key6, data6), exp256_6);
    assert_eq!(hmac_sha512(&key6, data6), exp512_6);
}

#[test]
fn rfc8032_ed25519_test_vectors_and_strict_verification() {
    use marbhttp_header_secure::http_sig::{ed25519_public_key, ed25519_sign, ed25519_verify};

    // RFC 8032 §7.1 TEST 1 (empty message)
    let seed1: [u8; 32] = decode_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let pk1: [u8; 32] = decode_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let sig1: [u8; 64] = decode_hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    assert_eq!(ed25519_public_key(&seed1), pk1);
    assert_eq!(ed25519_sign(&seed1, b""), sig1);
    assert!(ed25519_verify(&pk1, b"", &sig1));
    assert!(!ed25519_verify(&pk1, b"x", &sig1));

    // RFC 8032 §7.1 TEST 2 (1-byte message 0x72)
    let seed2: [u8; 32] = decode_hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    let pk2: [u8; 32] = decode_hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    let sig2: [u8; 64] = decode_hex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
    assert_eq!(ed25519_public_key(&seed2), pk2);
    assert_eq!(ed25519_sign(&seed2, &[0x72]), sig2);
    assert!(ed25519_verify(&pk2, &[0x72], &sig2));

    // RFC 8032 §7.1 TEST 3 (2-byte message 0xaf82)
    let seed3: [u8; 32] = decode_hex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
    let pk3: [u8; 32] = decode_hex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
    let sig3: [u8; 64] = decode_hex("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");
    assert_eq!(ed25519_public_key(&seed3), pk3);
    assert_eq!(ed25519_sign(&seed3, &[0xaf, 0x82]), sig3);
    assert!(ed25519_verify(&pk3, &[0xaf, 0x82], &sig3));

    // Tampered signature byte must fail
    let mut bad_sig = sig1;
    bad_sig[0] ^= 1;
    assert!(!ed25519_verify(&pk1, b"", &bad_sig));

    // Non-canonical S >= L must be rejected (malleability protection)
    let mut non_canon_s = sig1;
    non_canon_s[32..64].copy_from_slice(&[0xff; 32]);
    assert!(!ed25519_verify(&pk1, b"", &non_canon_s));

    // Non-canonical public key (y >= 2^255 - 19) must be rejected
    let non_canon_pk = [0xff; 32];
    assert!(!ed25519_verify(&non_canon_pk, b"", &sig1));
}

#[test]
fn rfc9421_spec_gaps_status_req_and_registered_algs() {
    use marbhttp_header_secure::http_sig::{ed25519_public_key, ed25519_sign, ed25519_verify, SignatureAlgorithm};

    // @status;req MUST be rejected (RFC 9421 §2.2.9 / §2.4)
    assert_eq!(ComponentId::derived(DerivedComponent::Status).with_req(true).validate(), Err(HttpSigError::InvalidComponent));
    assert_eq!(SignatureInput::parse(b"sig1=(\"@status\";req);created=1618884473"), Err(HttpSigError::InvalidComponent));
    // @status without ;req and @method;req remain valid
    assert!(ComponentId::derived(DerivedComponent::Status).validate().is_ok());
    assert!(ComponentId::derived(DerivedComponent::Method).with_req(true).validate().is_ok());
    assert!(SignatureInput::parse(b"sig1=(\"@status\" \"@method\";req);created=1618884473").is_ok());

    // RFC 9421 §6.2 registered algorithms
    for (wire, expected) in [
        (b"rsa-pss-sha512".as_slice(), SignatureAlgorithm::RsaPssSha512),
        (b"rsa-v1_5-sha256", SignatureAlgorithm::RsaV15Sha256),
        (b"hmac-sha256", SignatureAlgorithm::HmacSha256),
        (b"ecdsa-p256-sha256", SignatureAlgorithm::EcdsaP256Sha256),
        (b"ecdsa-p384-sha384", SignatureAlgorithm::EcdsaP384Sha384),
        (b"ed25519", SignatureAlgorithm::Ed25519),
    ] {
        assert_eq!(SignatureAlgorithm::from_bytes(wire), Some(expected));
        assert_eq!(expected.as_bytes(), wire);
    }
    assert_eq!(SignatureAlgorithm::from_bytes(b"md5"), None);
    assert_eq!(SignatureAlgorithm::from_bytes(b"none"), None);

    assert!(SignatureInput::parse_strict(b"sig1=(\"@method\");alg=\"ed25519\";created=1618884473").is_ok());
    assert!(SignatureInput::parse_strict(b"sig1=(\"@method\");created=1618884473").is_ok());
    assert_eq!(SignatureInput::parse_strict(b"sig1=(\"@method\");alg=\"md5\""), Err(HttpSigError::InvalidParam));

    // End-to-end RFC 9421 signature base + Ed25519 sign & verify
    let comps = [ComponentId::derived(DerivedComponent::Method), ComponentId::field(b"host")];
    let params = SignatureParams::new().with_created(1_618_884_473).with_alg(b"ed25519").with_keyid(b"k1");
    let base_out = enc_with(256, |s| {
        encode_signature_base(
            &comps,
            &params,
            |c| match c.name {
                b"@method" => Some(b"POST".as_slice()),
                b"host" => Some(b"example.com".as_slice()),
                _ => None,
            },
            s,
        )
    });
    let seed = [0x42u8; 32];
    let pk = ed25519_public_key(&seed);
    let sig = ed25519_sign(&seed, &base_out);
    assert!(ed25519_verify(&pk, &base_out, &sig));

    let inp_out = enc_with(128, |s| encode_signature_input(b"sig1", &comps, &params, s));
    let parsed = SignatureInput::parse_strict(&inp_out).unwrap();
    assert_eq!(parsed.get(b"sig1").unwrap().validate_alg(), Ok(Some(SignatureAlgorithm::Ed25519)));
}

#[test]
fn cdn_cache_control_must_understand_and_only_if_cached() {
    let cc = CdnCacheControl::parse(b"max-age=60, must-understand, only-if-cached, must-revalidate").unwrap();
    assert_eq!((cc.max_age, cc.must_understand, cc.only_if_cached, cc.must_revalidate), (Some(60), true, true, true));

    let built = CdnCacheControl::new().with_max_age(60).with_must_understand(true).with_only_if_cached(true);
    let out = enc_with(128, |s| built.encode(s));
    assert_eq!(out, b"max-age=60, must-understand, only-if-cached");
    assert_eq!(CdnCacheControl::parse(&out).unwrap(), built);

    // Indexed dispatch smoke check for CacheStatusForward / CacheStatusEntry
    for (tok, exp) in [
        (b"bypass".as_slice(), CacheStatusForward::Bypass),
        (b"method", CacheStatusForward::Method),
        (b"uri-miss", CacheStatusForward::UriMiss),
        (b"vary-miss", CacheStatusForward::VaryMiss),
        (b"miss", CacheStatusForward::Miss),
        (b"request", CacheStatusForward::Request),
        (b"stale", CacheStatusForward::Stale),
        (b"partial", CacheStatusForward::Partial),
    ] {
        assert_eq!(CacheStatusForward::from_token(tok), Some(exp));
    }
    let e = CacheStatusEntry::token(b"Edge").with_hit(true).with_fwd(CacheStatusForward::Stale).with_fwd_status(200).with_ttl(10);
    assert_eq!(enc_with(128, |s| e.encode(s)), b"Edge;hit;fwd=stale;fwd-status=200;ttl=10");
}

#[test]
fn rfc9530_strict_digest_deprecated_algorithms() {
    use marbhttp_header_secure::digest::{is_deprecated_algorithm, ContentDigest, DigestError, ReprDigest, WantContentDigest, WantReprDigest};

    for alg in [b"md5".as_slice(), b"sha", b"unixsum", b"unixcksum", b"adler32", b"crc32c"] {
        assert!(is_deprecated_algorithm(alg));
    }
    assert!(!is_deprecated_algorithm(b"sha-256"));
    assert!(!is_deprecated_algorithm(b"sha-512"));

    assert!(ContentDigest::parse_strict(b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:").is_ok());
    assert_eq!(ContentDigest::parse_strict(b"md5=:XrY7u+Ae7tCTyyK7j1rNww==:"), Err(DigestError::DeprecatedAlgorithm));
    assert_eq!(ContentDigest::parse_strict(b"sha=:2jmj7l5rSw0yVb/vlWAYkK/YBwk=:"), Err(DigestError::DeprecatedAlgorithm));
    assert_eq!(ReprDigest::parse_strict(b"adler32=:AAAAAA==:"), Err(DigestError::DeprecatedAlgorithm));
    assert_eq!(ReprDigest::parse_strict(b"crc32c=:AAAAAA==:"), Err(DigestError::DeprecatedAlgorithm));
    assert_eq!(ReprDigest::parse_strict(b"unixsum=:AAAAAA==:"), Err(DigestError::DeprecatedAlgorithm));
    assert_eq!(ReprDigest::parse_strict(b"unixcksum=:AAAAAA==:"), Err(DigestError::DeprecatedAlgorithm));

    // Want-*-Digest strict rejects deprecated algorithms with non-zero weight, allows weight=0
    assert!(WantContentDigest::parse_strict(b"sha-256=10, md5=0").is_ok());
    assert_eq!(WantContentDigest::parse_strict(b"sha-256=10, md5=1"), Err(DigestError::DeprecatedAlgorithm));
    assert_eq!(WantReprDigest::parse_strict(b"sha=5"), Err(DigestError::DeprecatedAlgorithm));
}

#[test]
fn rfc9842_compression_dictionary_headers() {
    use marbhttp_header_secure::compression_dict::{AvailableDictionary, CompressionDictError, DictionaryId, UseAsDictionary, MAX_DICTIONARY_ID_LEN};

    assert_eq!(UseAsDictionary::NAME.as_bytes(), b"use-as-dictionary");
    assert_eq!(AvailableDictionary::NAME.as_bytes(), b"available-dictionary");
    assert_eq!(DictionaryId::NAME.as_bytes(), b"dictionary-id");

    let uad = UseAsDictionary::parse(b"match=\"/static/*.js\", match-dest=(\"script\" \"worker\"), id=\"v42\", type=raw, ext=1").unwrap();
    assert_eq!(uad.match_pattern, b"/static/*.js");
    assert_eq!(uad.id, Some(b"v42".as_slice()));
    assert_eq!(uad.dict_type, Some(b"raw".as_slice()));
    let mut dests = uad.match_dest_iter();
    assert_eq!(dests.next(), Some(b"script".as_slice()));
    assert_eq!(dests.next(), Some(b"worker".as_slice()));
    assert_eq!(dests.next(), None);

    let uad_out = enc_with(128, |s| uad.encode(s));
    assert_eq!(uad_out, b"match=\"/static/*.js\", match-dest=(\"script\" \"worker\"), id=\"v42\", type=raw");
    assert_eq!(UseAsDictionary::parse(&uad_out).unwrap().id, Some(b"v42".as_slice()));

    assert_eq!(UseAsDictionary::parse(b"id=\"no-match\""), Err(CompressionDictError::MissingMatch));

    let hash = [0x5au8; 32];
    let avail_wire = enc_with(64, |s| AvailableDictionary::encode_hash(&hash, s));
    let avail = AvailableDictionary::parse(&avail_wire).unwrap();
    assert_eq!(avail.decode_hash().unwrap(), hash);
    assert_eq!(AvailableDictionary::parse(b":AAAA:"), Err(CompressionDictError::InvalidHashLength));

    let did = DictionaryId::parse(b"\"dict-123\"").unwrap();
    assert_eq!(did.id, b"dict-123");
    assert_eq!(enc_with(32, |s| did.encode(s)), b"\"dict-123\"");

    let too_long = [b'a'; MAX_DICTIONARY_ID_LEN + 1];
    assert_enc_err(32, CompressionDictError::IdTooLong, |s| DictionaryId::new(&too_long).encode(s));
}

#[cfg(feature = "alloc")]
#[test]
fn alloc_fast_paths_server_timing_and_content_disposition_string() {
    extern crate alloc;
    use alloc::vec::Vec;
    use marbhttp_header_secure::content_disposition::{ContentDisposition, DispositionError};

    // ServerTimingMetric::encode stack fast path on Vec<u8> (claim_is_zero_fill() == true)
    let mut v = Vec::new();
    let n = ServerTimingMetric::new(b"db").with_dur(b"14.5").encode(&mut v).unwrap();
    assert_eq!((n, v.as_slice()), (11, b"db;dur=14.5".as_slice()));

    // ContentDisposition::encode_to_string clean ASCII fast path + escaped + invalid UTF-8
    let cd_ascii = ContentDisposition::attachment().with_name(b"file").with_filename(b"report-2026.pdf");
    assert_eq!(cd_ascii.encode_to_string().unwrap(), "attachment; name=\"file\"; filename=\"report-2026.pdf\"");
    let cd_esc = ContentDisposition::attachment().with_filename(b"a\"b\\c");
    assert_eq!(cd_esc.encode_to_string().unwrap(), "attachment; filename=\"a\\\"b\\\\c\"");
    let cd_bad_utf8 = ContentDisposition::attachment().with_filename(&[0xff, 0xfe]);
    assert_eq!(cd_bad_utf8.encode_to_string(), Err(DispositionError::InvalidUtf8));
}

#[test]
fn early_data_header_parse_encode_and_typed_header() {
    use marbhttp_header_secure::{
        decode_combined,
        early_data::{has_early_data_header, EarlyData, EarlyDataError, EARLY_DATA_HEADER_NAME},
        KnownHeader, SinkOverflow, TypedHeaderName,
    };

    assert_eq!(EarlyData::NAME, TypedHeaderName::Custom(EARLY_DATA_HEADER_NAME));
    assert_eq!(KnownHeader::COUNT, 70);

    let ed = EarlyData::parse(b"1").unwrap();
    assert_eq!(ed.as_bytes(), b"1");
    assert_eq!(EarlyData::parse(b" \t1\t "), Ok(EarlyData));
    assert_eq!(EarlyData::parse(b""), Err(EarlyDataError::Empty));
    assert_eq!(EarlyData::parse(b"   "), Err(EarlyDataError::Empty));
    assert_eq!(EarlyData::parse(b"0"), Err(EarlyDataError::InvalidValue));
    assert_eq!(EarlyData::parse(b"1, 1"), Err(EarlyDataError::InvalidValue));
    assert_eq!(EarlyData::parse(b"true"), Err(EarlyDataError::InvalidValue));

    let (res, out) = with_sink::<4, _>(|s| TypedHeader::encode(&ed, s));
    assert_eq!((res, out.as_slice()), (Ok(1), b"1".as_slice()));
    assert_enc_err(0, SinkOverflow, |s| ed.encode(s));

    // CombinableTypedHeader for multiple Early-Data: 1 lines
    assert_eq!(decode_combined::<EarlyData>([b"1".as_slice(), b" 1 ".as_slice()].into_iter()), Some(Ok(EarlyData)));
    assert_eq!(decode_combined::<EarlyData>([b"1".as_slice(), b"2".as_slice()].into_iter()), Some(Err(EarlyDataError::InvalidValue)));

    // RFC 8470 §5.1 multi-header presence ignores non-"1" values
    assert!(has_early_data_header([(b"Host".as_slice(), b"example.com".as_slice()), (b"Early-Data".as_slice(), b"0".as_slice()), (b"early-data".as_slice(), b" 1 ".as_slice())]));
    assert!(!has_early_data_header([(b"Early-Data".as_slice(), b"0".as_slice()), (b"Early-Data".as_slice(), b"2".as_slice())]));
}

#[test]
fn early_data_policy_rfc8470_semantics_and_425_helpers() {
    use marbhttp_header_secure::{
        early_data::{
            can_retry_after_425, encode_too_early_http1, is_idempotent_method, is_safe_method, EarlyDataDecision, EarlyDataPolicy, EarlyDataRequest, TooEarlyReason, TOO_EARLY_H2_H3_HEADERS, TOO_EARLY_HTTP1_RESPONSE,
            TOO_EARLY_STATUS,
        },
        SinkOverflow,
    };

    assert!(is_safe_method(b"GET") && is_safe_method(b"HEAD") && is_safe_method(b"OPTIONS") && is_safe_method(b"TRACE"));
    assert!(!is_safe_method(b"PUT") && !is_safe_method(b"DELETE") && !is_safe_method(b"POST") && !is_safe_method(b"get"));
    assert!(is_idempotent_method(b"PUT") && is_idempotent_method(b"DELETE") && is_idempotent_method(b"GET"));
    assert!(!is_idempotent_method(b"POST") && !is_idempotent_method(b"PATCH"));

    let default_policy = EarlyDataPolicy::new();

    // Non-early-data requests are always allowed regardless of method
    let post_normal = EarlyDataRequest::new(b"POST", b"/orders");
    assert!(!post_normal.is_early_data());
    assert_eq!(default_policy.evaluate(&post_normal), EarlyDataDecision::Allow);

    // Transport 0-RTT GET without Early-Data header -> AllowAndForwardHeader (RFC 8470 §5.1)
    let get_0rtt = EarlyDataRequest::new(b"GET", b"/items").with_received_in_early_data(true);
    assert!(get_0rtt.must_add_early_data_header());
    let dec = default_policy.evaluate(&get_0rtt);
    assert_eq!(dec, EarlyDataDecision::AllowAndForwardHeader);
    assert!(dec.is_allowed() && !dec.is_rejected() && dec.should_add_early_data_header() && dec.status_code().is_none());

    // Transport 0-RTT GET already carrying Early-Data: 1 -> Allow (no duplicate header needed)
    let get_0rtt_hdr = get_0rtt.with_has_early_data_header(true);
    assert!(!get_0rtt_hdr.must_add_early_data_header());
    assert_eq!(default_policy.evaluate(&get_0rtt_hdr), EarlyDataDecision::Allow);

    // Default policy rejects unsafe methods (POST, PUT, DELETE, PATCH)
    for m in [b"POST".as_slice(), b"PUT", b"DELETE", b"PATCH"] {
        let dec = default_policy.evaluate_method(m, true);
        assert_eq!(dec, EarlyDataDecision::RejectTooEarly(TooEarlyReason::UnsafeMethod));
        assert!(dec.is_rejected() && !dec.is_allowed() && dec.status_code() == Some(TOO_EARLY_STATUS));
    }

    // Opting into idempotent methods allows PUT/DELETE while still rejecting POST/PATCH
    let idemp_policy = EarlyDataPolicy::new().with_allow_idempotent_methods(true);
    assert_eq!(idemp_policy.evaluate_method(b"PUT", true), EarlyDataDecision::Allow);
    assert_eq!(idemp_policy.evaluate_method(b"DELETE", true), EarlyDataDecision::Allow);
    assert_eq!(idemp_policy.evaluate_method(b"POST", true), EarlyDataDecision::RejectTooEarly(TooEarlyReason::NonIdempotentMethod));

    // Strict policy rejects query strings and authenticated requests
    let strict = EarlyDataPolicy::strict();
    let get_query = EarlyDataRequest::new(b"GET", b"/search?q=1").with_has_early_data_header(true);
    assert_eq!(strict.evaluate(&get_query), EarlyDataDecision::RejectTooEarly(TooEarlyReason::QueryStringDisallowed));
    let get_auth = EarlyDataRequest::new(b"GET", b"/me").with_has_early_data_header(true).with_has_credentials(true);
    assert_eq!(strict.evaluate(&get_auth), EarlyDataDecision::RejectTooEarly(TooEarlyReason::AuthenticatedDisallowed));
    let get_clean = EarlyDataRequest::new(b"GET", b"/static/app.js").with_has_early_data_header(true);
    assert_eq!(strict.evaluate(&get_clean), EarlyDataDecision::Allow);

    // Reject-all policy rejects even clean GET
    let reject_all = EarlyDataPolicy::reject_all();
    assert_eq!(reject_all.evaluate(&get_clean), EarlyDataDecision::RejectTooEarly(TooEarlyReason::PolicyRejectAll));

    // 425 Too Early helpers
    assert!(can_retry_after_425(true));
    assert!(!can_retry_after_425(false));
    assert_eq!(TOO_EARLY_H2_H3_HEADERS, [(b":status".as_slice(), b"425".as_slice()), (b"content-length".as_slice(), b"0".as_slice())]);

    let (n, out) = with_sink::<64, _>(|s| encode_too_early_http1(s).unwrap());
    assert_eq!((n, out.as_slice()), (TOO_EARLY_HTTP1_RESPONSE.len(), TOO_EARLY_HTTP1_RESPONSE));
    assert_enc_err(10, SinkOverflow, |s| encode_too_early_http1(s));

    #[cfg(feature = "alloc")]
    {
        let head = marbhttp_header_secure::early_data::too_early_response_head().unwrap();
        assert_eq!(head.status(), 425);
        assert_eq!(head.headers().get(marbhttp_header_secure::KnownHeader::ContentLength), Some(b"0".as_slice()));
    }
}

#[test]
fn binary_http_h1_stage_batches_cookies_and_headers_into_single_sink_write() {
    use crate::common::CountingSink;
    use marbhttp_header_secure::{
        binary_http::{write_http1_request, write_http1_response},
        Header, Span,
    };

    let mut raw = [0u8; 512];
    let mut pos = 0usize;
    let mut push = |s: &[u8]| -> Span {
        let off = pos as u32;
        raw[pos..pos + s.len()].copy_from_slice(s);
        pos += s.len();
        Span { off, len: s.len() as u32 }
    };

    let method = push(b"GET");
    let authority = push(b"example.com");
    let path = push(b"/api/v1/items");
    let h_accept = Header { name: push(b"accept"), value: push(b"application/json") };
    let h_c1 = Header { name: push(b"cookie"), value: push(b"a=1") };
    let h_c2 = Header { name: push(b"cookie"), value: push(b"b=2") };
    let h_c3 = Header { name: push(b"cookie"), value: push(b"c=3") };
    let h_c4 = Header { name: push(b"cookie"), value: push(b"d=4") };
    let regular = [h_accept, h_c1, h_c2, h_c3, h_c4];

    let mut out_buf = [0u8; 512];
    let mut sink = CountingSink::new(&mut out_buf);
    write_http1_request(method, Some(authority), Some(path), None, &regular, &raw[..pos], &mut sink).unwrap();

    assert_eq!(sink.inner.as_slice(), b"GET /api/v1/items HTTP/1.1\r\nhost: example.com\r\naccept: application/json\r\ncookie: a=1; b=2; c=3; d=4\r\n\r\n");
    // Entire request head including 4 coalesced cookie headers flushes in 1 sink write!
    assert_eq!(sink.writes, 1);

    // Response with oversized header (> 512B) writes cleanly with minimal sink flushes
    let mut resp_raw = [0u8; 1024];
    let mut rpos = 0usize;
    let mut rpush = |s: &[u8]| -> Span {
        let off = rpos as u32;
        resp_raw[rpos..rpos + s.len()].copy_from_slice(s);
        rpos += s.len();
        Span { off, len: s.len() as u32 }
    };
    let big_val = [b'x'; 600];
    let h_big = Header { name: rpush(b"x-big"), value: rpush(&big_val) };
    let h_cl = Header { name: rpush(b"content-length"), value: rpush(b"0") };
    let mut resp_out = [0u8; 1024];
    let mut rsink = CountingSink::new(&mut resp_out);
    write_http1_response(200, &[h_big, h_cl], &resp_raw[..rpos], &mut rsink).unwrap();
    assert!(rsink.inner.as_slice().starts_with(b"HTTP/1.1 200 \r\nx-big: "));
    assert!(rsink.inner.as_slice().ends_with(b"\r\ncontent-length: 0\r\n\r\n"));
    assert!(rsink.writes <= 4);
}

#[test]
fn sha384_fips_180_4_vectors_and_streaming() {
    use marbhttp_header_secure::sig_crypto::{constant_time_eq, Sha256, Sha384, Sha512};

    // Empty message
    let expected_empty: [u8; 48] = [
        0x38, 0xb0, 0x60, 0xa7, 0x51, 0xac, 0x96, 0x38, 0x4c, 0xd9, 0x32, 0x7e, 0xb1, 0xb1, 0xe3, 0x6a, 0x21, 0xfd, 0xb7, 0x11, 0x14, 0xbe, 0x07, 0x43, 0x4c, 0x0c, 0xc7, 0xbf, 0x63, 0xf6, 0xe1, 0xda, 0x27, 0x4e, 0xde,
        0xbf, 0xe7, 0x6f, 0x65, 0xfb, 0xd5, 0x1a, 0xd2, 0xf1, 0x48, 0x98, 0xb9, 0x5b,
    ];
    assert_eq!(Sha384::digest(b""), expected_empty);

    // "abc"
    let expected_abc: [u8; 48] = [
        0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50, 0x07, 0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed, 0x80, 0x86, 0x07,
        0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
    ];
    assert_eq!(Sha384::digest(b"abc"), expected_abc);

    // Multi-block streaming vs one-shot + finalize_reset
    let msg = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    let expected_multi: [u8; 48] = [
        0x09, 0x33, 0x0c, 0x33, 0xf7, 0x11, 0x47, 0xe8, 0x3d, 0x19, 0x2f, 0xc7, 0x82, 0xcd, 0x1b, 0x47, 0x53, 0x11, 0x1b, 0x17, 0x3b, 0x3b, 0x05, 0xd2, 0x2f, 0xa0, 0x80, 0x86, 0xe3, 0xb0, 0xf7, 0x12, 0xfc, 0xc7, 0xc7,
        0x1a, 0x55, 0x7e, 0x2d, 0xb9, 0x66, 0xc3, 0xe9, 0xfa, 0x91, 0x74, 0x60, 0x39,
    ];
    assert_eq!(Sha384::digest(msg), expected_multi);

    let mut h = Sha384::new();
    for chunk in msg.chunks(13) {
        h.update(chunk);
    }
    assert_eq!(h.finalize_reset(), expected_multi);
    h.update(b"abc");
    assert_eq!(h.finalize(), expected_abc);

    // Verify constant_time_eq and Sha256/Sha512 sanity
    assert!(constant_time_eq(&Sha256::digest(b"abc"), &Sha256::digest(b"abc")));
    assert!(!constant_time_eq(&Sha256::digest(b"abc"), &Sha256::digest(b"abd")));
    assert!(!constant_time_eq(&Sha512::digest(b"abc"), &Sha256::digest(b"abc")));
}

#[test]
fn no_vary_search_queries_and_urls_equivalence() {
    use marbhttp_header_secure::cdn_cache::NoVarySearch;

    // key-order only: reordering equivalent, different values not equivalent
    let ko = NoVarySearch::parse(b"key-order").unwrap();
    assert!(ko.queries_equivalent(b"a=1&b=2", b"b=2&a=1"));
    assert!(ko.queries_equivalent(b"a=hello+world&b=1", b"b=1&a=hello%20world"));
    assert!(!ko.queries_equivalent(b"a=1&b=2", b"a=1&b=3"));
    // Duplicate keys preserve relative value order under key-order
    assert!(ko.queries_equivalent(b"a=1&b=9&a=2", b"b=9&a=1&a=2"));
    assert!(!ko.queries_equivalent(b"a=1&a=2", b"a=2&a=1"));

    // params=?1 ignores all query params
    let all = NoVarySearch::parse(b"params").unwrap();
    assert!(all.queries_equivalent(b"a=1&b=2", b"c=3"));
    assert!(all.urls_equivalent(b"/items?a=1#frag1", b"/items?b=2#frag2"));
    assert!(!all.urls_equivalent(b"/items?a=1", b"/other?a=1"));

    // params=("utm_source" "utm_medium") ignores listed keys only
    let ignore_utm = NoVarySearch::parse(b"params=(\"utm_source\" \"utm_medium\")").unwrap();
    assert!(ignore_utm.urls_equivalent(b"/search?q=rust&utm_source=x&page=2", b"/search?q=rust&utm_medium=y&page=2"));
    assert!(!ignore_utm.urls_equivalent(b"/search?q=rust&page=2", b"/search?page=2&q=rust"));

    // params=("utm_source"), key-order
    let ignore_and_order = NoVarySearch::parse(b"params=(\"utm_source\"), key-order").unwrap();
    assert!(ignore_and_order.urls_equivalent(b"/search?q=rust&utm_source=x&page=2", b"/search?page=2&q=rust"));

    // params, except=("id") ignores everything except "id"
    let only_id = NoVarySearch::parse(b"params, except=(\"id\")").unwrap();
    assert!(only_id.urls_equivalent(b"/p?id=42&ref=a", b"/p?tracking=1&id=42"));
    assert!(!only_id.urls_equivalent(b"/p?id=42&ref=a", b"/p?id=43&ref=a"));
}

#[test]
fn accept_signature_parse_encode_and_negotiate() {
    use marbhttp_header_secure::http_sig::{encode_accept_signature, negotiate_accept_signature, AcceptSignature, SignatureAlgorithm};

    let comps = [ComponentId::derived(DerivedComponent::Method), ComponentId::derived(DerivedComponent::Authority), ComponentId::field(b"content-digest")];
    let mut params = SignatureParams::default();
    params.alg = Some(b"ed25519");
    params.keyid = Some(b"k1");
    let encoded = enc_with(256, |s| encode_accept_signature(b"sig1", &comps, &params, s));

    let parsed = AcceptSignature::parse_strict(&encoded).unwrap();
    let chosen = negotiate_accept_signature(&parsed, &[SignatureAlgorithm::HmacSha256, SignatureAlgorithm::Ed25519]).unwrap();
    assert_eq!(chosen.label, b"sig1");
    assert_eq!(chosen.params.alg, Some(b"ed25519".as_slice()));
    assert_eq!(chosen.params.keyid, Some(b"k1".as_slice()));

    // Unsupported algorithm returns None
    assert!(negotiate_accept_signature(&parsed, &[SignatureAlgorithm::RsaPssSha512]).is_none());

    // Multi-entry preference order picks first supported
    let multi = AcceptSignature::parse(b"s1=(\"@method\");alg=\"rsa-pss-sha512\", s2=(\"@method\" \"@path\");alg=\"hmac-sha256\"").unwrap();
    let chosen2 = negotiate_accept_signature(&multi, &[SignatureAlgorithm::HmacSha256]).unwrap();
    assert_eq!(chosen2.label, b"s2");
}

#[test]
fn shared_webtransport_protocol_codec_and_origin_policy() {
    use marbhttp_header_secure::webtransport::{check_same_origin, encode_wt_available_protocols, encode_wt_protocol, negotiate_wt_protocol, validate_origin_policy, OriginPolicy, WtProtocolError};

    let offered = enc_with(128, |s| encode_wt_available_protocols(&[b"chat.v2", b"chat.v1"], s));
    assert_eq!(offered, b"\"chat.v2\", \"chat.v1\"");

    let selected = negotiate_wt_protocol(&offered, &[b"chat.v1", b"chat.v2"]).unwrap();
    assert_eq!(selected, Some(b"chat.v2".as_slice()));
    assert_eq!(negotiate_wt_protocol(&offered, &[b"other"]).unwrap(), None);

    assert_eq!(enc_with(64, |s| encode_wt_protocol(b"chat.v2", s)), b"\"chat.v2\"");

    assert!(check_same_origin(b"https://example.com:443", b"https", b"example.com"));
    assert!(!check_same_origin(b"https://evil.example", b"https", b"example.com"));
    assert!(validate_origin_policy(Some(b"https://example.com"), b"https", b"example.com", None, OriginPolicy::SameOrigin).is_ok());
    assert_eq!(validate_origin_policy(Some(b"https://evil.example"), b"https", b"example.com", None, OriginPolicy::SameOrigin), Err(WtProtocolError::OriginRejected));
    assert!(validate_origin_policy(Some(b"https://app.example"), b"https", b"api.example", None, OriginPolicy::AllowList(&[b"https://app.example"])).is_ok());
}

#[test]
fn sig_crypto_ed25519_and_hmac_long_key_and_edge_vectors() {
    use marbhttp_header_secure::http_sig::{ed25519_public_key, ed25519_sign, ed25519_verify, hmac_sha256, hmac_sha512, verify_hmac_sha256, verify_hmac_sha512};

    // Exercise Ed25519 sign/verify across diverse seeds and message lengths (including 0, block-boundary, multi-block).
    for seed_byte in [0x00u8, 0x01, 0x55, 0xaa, 0xff] {
        let seed = [seed_byte; 32];
        let pk = ed25519_public_key(&seed);
        for msg_len in [0usize, 1, 31, 32, 63, 64, 127, 128, 257] {
            let mut msg = [0u8; 257];
            for (i, b) in msg[..msg_len].iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(37).wrapping_add(seed_byte);
            }
            let sig = ed25519_sign(&seed, &msg[..msg_len]);
            assert!(ed25519_verify(&pk, &msg[..msg_len], &sig));

            // Flip a bit in signature -> must reject.
            let mut bad_sig = sig;
            bad_sig[0] ^= 0x01;
            assert!(!ed25519_verify(&pk, &msg[..msg_len], &bad_sig));

            // Non-canonical S (all 0xff in upper half) -> must reject.
            let mut non_canon = sig;
            non_canon[32..64].fill(0xff);
            assert!(!ed25519_verify(&pk, &msg[..msg_len], &non_canon));
        }
    }

    // HMAC-SHA256 and HMAC-SHA512 with keys longer than block size (64 / 128 bytes).
    let long_key_256 = [0xabu8; 131];
    let long_key_512 = [0xcdu8; 200];
    let msg = b"RFC 9421 HTTP message signature payload";
    let mac256 = hmac_sha256(&long_key_256, msg);
    assert!(verify_hmac_sha256(&long_key_256, msg, &mac256));
    let mut bad256 = mac256;
    bad256[31] ^= 0x80;
    assert!(!verify_hmac_sha256(&long_key_256, msg, &bad256));

    let mac512 = hmac_sha512(&long_key_512, msg);
    assert!(verify_hmac_sha512(&long_key_512, msg, &mac512));
    let mut bad512 = mac512;
    bad512[63] ^= 0x01;
    assert!(!verify_hmac_sha512(&long_key_512, msg, &bad512));
}

#[test]
fn sfv_unescaping_roundtrip_and_limits_for_dict_and_no_vary_search() {
    use marbhttp_header_secure::{
        cdn_cache::NoVarySearch,
        compression_dict::{CompressionDictError, DictionaryId, UseAsDictionary},
    };

    // UseAsDictionary: escaped \" and \\ in id, match, and match-dest must not double-escape on round-trip.
    let raw_hdr = br#"match="/app/a\"b\\c/*", id="dict\"1\\2", match-dest=("doc\"a" "script\\b")"#;
    let parsed = UseAsDictionary::parse(raw_hdr).unwrap();
    let encoded = enc_with(256, |s| parsed.encode(s));
    let reparsed = UseAsDictionary::parse(&encoded).unwrap();
    assert!(reparsed.match_pattern == parsed.match_pattern);
    assert_eq!(reparsed.id, parsed.id);
    let policy = marbhttp_header_secure::compression_dict::DictionaryMatchPolicy::new();
    assert!(policy.matches_dest(&reparsed, Some(b"doc\"a")));
    assert!(policy.matches_dest(&reparsed, Some(b"script\\b")));
    assert!(!policy.matches_dest(&reparsed, Some(br#"doc\"a"#)));

    // DictionaryId: escaped \" and \\ must not double-escape on round-trip.
    let raw_did = br#""my\"dict\\id""#;
    let did = DictionaryId::parse(raw_did).unwrap();
    let did_enc = enc_with(64, |s| did.encode(s));
    assert_eq!(did_enc, raw_did);

    // Logical 1024-byte ID limit: 512 escaped \" pairs => 1024 raw bytes, 512 logical bytes (OK);
    // 1024 logical bytes with escapes (raw > 1024) => OK; 1025 logical bytes => IdTooLong.
    let mut exact_1024_logical = [0u8; 1030];
    exact_1024_logical[0] = b'"';
    exact_1024_logical[1] = b'\\';
    exact_1024_logical[2] = b'"';
    exact_1024_logical[3] = b'\\';
    exact_1024_logical[4] = b'\\';
    // 2 logical bytes written above; fill 1022 more 'a' => 1024 logical bytes, 1026 raw bytes inside quotes.
    for b in &mut exact_1024_logical[5..1027] {
        *b = b'a';
    }
    exact_1024_logical[1027] = b'"';
    assert!(DictionaryId::parse(&exact_1024_logical[..1028]).is_ok());

    let mut over_1025_logical = [0u8; 1030];
    over_1025_logical[..1027].copy_from_slice(&exact_1024_logical[..1027]);
    over_1025_logical[1027] = b'b';
    over_1025_logical[1028] = b'"';
    assert_eq!(DictionaryId::parse(&over_1025_logical[..1029]), Err(CompressionDictError::IdTooLong));

    // NoVarySearch: SFV escaped rule strings match percent-encoded query keys and round-trip without double-escaping.
    let nvs_raw = br#"params=("a\"b" "c\\d"), key-order"#;
    let nvs = NoVarySearch::parse(nvs_raw).unwrap();
    let nvs_enc = enc_with(128, |s| nvs.encode(s));
    let nvs2 = NoVarySearch::parse(&nvs_enc).unwrap();
    assert!(nvs2.ignores_param(b"a\"b"));
    assert!(nvs2.ignores_param(b"c\\d"));
    assert!(nvs2.ignores_param(b"a%22b"));
    assert!(nvs2.ignores_param(b"c%5Cd"));
    assert!(!nvs2.ignores_param(b"other"));
    assert!(nvs2.urls_equivalent(b"/x?k=1&a%22b=9&c%5Cd=8", b"/x?k=1"));
    assert!(nvs2.urls_equivalent(b"/x?p=1&q=2&a%22b=foo", b"/x?q=2&p=1"));
}

#[test]
fn compression_dict_url_pattern_relative_query_regex_and_linear_wildcard() {
    use marbhttp_header_secure::compression_dict::{DictionaryMatchPolicy, UseAsDictionary};

    let policy = DictionaryMatchPolicy::new();
    let dict_uri = b"https://example.com/static/v1/dict.bin";

    // Relative path pattern ("*.js") resolves relative to /static/v1/
    let rel_js = UseAsDictionary::parse(b"match=\"*.js\"").unwrap();
    assert!(policy.matches_request(&rel_js, dict_uri, b"https://example.com/static/v1/app.js", Some(b"script")));
    assert!(!policy.matches_request(&rel_js, dict_uri, b"https://example.com/other/app.js", Some(b"script")));

    // Dot-segment relative pattern ("../shared/*.js") resolves to /static/shared/*.js
    let dot_rel = UseAsDictionary::parse(b"match=\"../shared/*.js\"").unwrap();
    assert!(policy.matches_request(&dot_rel, dict_uri, b"https://example.com/static/shared/lib.js", Some(b"script")));
    assert!(!policy.matches_request(&dot_rel, dict_uri, b"https://example.com/static/v1/lib.js", Some(b"script")));

    // Query-only relative pattern ("?v=*") resolves against dict_uri path /static/v1/dict.bin
    let q_rel = UseAsDictionary::parse(b"match=\"?v=*\"").unwrap();
    assert!(policy.matches_request(&q_rel, dict_uri, b"https://example.com/static/v1/dict.bin?v=42", None));
    assert!(!policy.matches_request(&q_rel, dict_uri, b"https://example.com/static/v1/dict.bin", None));
    assert!(!policy.matches_request(&q_rel, dict_uri, b"https://example.com/static/v1/dict.bin?x=1", None));

    // Protocol-relative pattern ("//example.com/app/*") inherits scheme from dict_uri
    let proto_rel = UseAsDictionary::parse(b"match=\"//example.com/app/*\"").unwrap();
    assert!(policy.matches_request(&proto_rel, dict_uri, b"https://example.com/app/main.js", None));
    assert!(!policy.matches_request(&proto_rel, dict_uri, b"http://example.com/app/main.js", None));

    // Pattern without '?' matches requests both with and without query strings (RFC 9842 / URLPattern)
    let no_q = UseAsDictionary::parse(b"match=\"/app/*.js\"").unwrap();
    assert!(policy.matches_request(&no_q, dict_uri, b"https://example.com/app/main.js", None));
    assert!(policy.matches_request(&no_q, dict_uri, b"https://example.com/app/main.js?v=123&cache=bust", None));

    // Pattern with '?' enforces query matching; trailing '?' matches empty query only
    let with_q = UseAsDictionary::parse(b"match=\"/app/*.js?v=1\"").unwrap();
    assert!(policy.matches_request(&with_q, dict_uri, b"https://example.com/app/main.js?v=1", None));
    assert!(!policy.matches_request(&with_q, dict_uri, b"https://example.com/app/main.js?v=2", None));
    assert!(!policy.matches_request(&with_q, dict_uri, b"https://example.com/app/main.js", None));

    let empty_q = UseAsDictionary::parse(b"match=\"/app/main.js?\"").unwrap();
    assert!(policy.matches_request(&empty_q, dict_uri, b"https://example.com/app/main.js", None));
    assert!(policy.matches_request(&empty_q, dict_uri, b"https://example.com/app/main.js?", None));
    assert!(!policy.matches_request(&empty_q, dict_uri, b"https://example.com/app/main.js?a=1", None));

    // Custom URLPattern regex groups (...) must be rejected (RFC 9842 ReDoS safeguard)
    let regex_grp = UseAsDictionary::parse(b"match=\"/app/([0-9]+).js\"").unwrap();
    assert!(!policy.matches_request(&regex_grp, dict_uri, b"https://example.com/app/123.js", None));
    let regex_alt = UseAsDictionary::parse(b"match=\"/app/(a|b).js\"").unwrap();
    assert!(!policy.matches_request(&regex_alt, dict_uri, b"https://example.com/app/a.js", None));

    // Adversarial multi-wildcard pattern must execute in linear time without backtracking blowup.
    let pat = b"match=\"/a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b\"";
    let adv = UseAsDictionary::parse(pat).unwrap();
    let mut long_req = [b'a'; 2048];
    let prefix = b"https://example.com/";
    long_req[..prefix.len()].copy_from_slice(prefix);
    assert!(!policy.matches_request(&adv, dict_uri, &long_req, None));
    long_req[2047] = b'b';
    assert!(policy.matches_request(&adv, dict_uri, &long_req, None));
}

#[test]
fn websocket_canonical_fast_path_and_http_sig_slice_parity() {
    use marbhttp_header_secure::websocket::{SecWebSocketExtensions, SecWebSocketProtocol, Upgrade};

    // Canonical inputs emit identically; non-canonical inputs normalize OWS cleanly.
    let up_canon = Upgrade::parse(b"websocket, h2c/1.0").unwrap();
    let up_dirty = Upgrade::parse(b"  websocket ,   h2c/1.0  ").unwrap();
    assert_eq!(enc_with(64, |s| up_canon.encode(s)), b"websocket, h2c/1.0");
    assert_eq!(enc_with(64, |s| up_dirty.encode(s)), b"websocket, h2c/1.0");

    let proto_canon = SecWebSocketProtocol::parse(b"chat, superchat").unwrap();
    let proto_dirty = SecWebSocketProtocol::parse(b"chat,superchat").unwrap();
    assert_eq!(enc_with(64, |s| proto_canon.encode(s)), b"chat, superchat");
    assert_eq!(enc_with(64, |s| proto_dirty.encode(s)), b"chat, superchat");

    let ext_canon = SecWebSocketExtensions::parse(b"permessage-deflate; client_max_window_bits=15, x-webkit-deflate-frame").unwrap();
    let ext_dirty = SecWebSocketExtensions::parse(b"permessage-deflate ; client_max_window_bits = 15 , x-webkit-deflate-frame").unwrap();
    assert_eq!(enc_with(128, |s| ext_canon.encode(s)), b"permessage-deflate; client_max_window_bits=15, x-webkit-deflate-frame");
    assert_eq!(enc_with(128, |s| ext_dirty.encode(s)), b"permessage-deflate; client_max_window_bits=15, x-webkit-deflate-frame");

    // HTTP signature slice-resolver fast path matches streaming path and rejects CRLF with InvalidComponent.
    let comps = [ComponentId::derived(DerivedComponent::Method), ComponentId::field(b"host")];
    let params = SignatureParams::new().with_created(1_700_000_000);
    let fast = enc_with(256, |s| {
        encode_signature_base(
            &comps,
            &params,
            |c| match c.name {
                b"@method" => Some(b"GET".as_slice()),
                b"host" => Some(b"example.com".as_slice()),
                _ => None,
            },
            s,
        )
    });
    let stream = enc_with(256, |s| {
        encode_signature_base_with(
            &comps,
            &params,
            |c, dst| {
                let v = match c.name {
                    b"@method" => b"GET".as_slice(),
                    b"host" => b"example.com".as_slice(),
                    _ => return Err(HttpSigError::MissingComponent),
                };
                dst.try_extend_from_slice(v)?;
                Ok(())
            },
            s,
        )
    });
    assert_eq!(fast, stream);

    let mut crlf_buf = [0u8; 256];
    let mut crlf_sink = SliceSink::new(&mut crlf_buf);
    let err = encode_signature_base(&comps, &params, |_| Some(b"bad\r\nvalue".as_slice()), &mut crlf_sink);
    assert_eq!(err, Err(HttpSigError::InvalidComponent));
    assert!(crlf_sink.as_slice().is_empty());
}

#[cfg(feature = "alloc")]
#[test]
fn connection_pool_intrusive_idle_non_monotonic_and_mux_heap_edge_cases() {
    use marbhttp_header_secure::{AcquireOutcome, ConnectionPool, MuxAcquireOutcome, MuxReleaseOutcome, OriginKey, PoolConfig, PoolKey, ReuseOrder};

    let key_a = OriginKey::new(b"https", b"a.example", 443);
    let key_b = OriginKey::new(b"https", b"b.example", 443);
    let mux_key = PoolKey::from_origin(key_a.clone());

    // Non-monotonic timestamps + global idle eviction + evict_expired.
    let cfg = PoolConfig::new().with_max_total_idle(3).with_max_idle_per_origin(3).with_idle_timeout_secs(100).with_reuse_order(ReuseOrder::Lifo);
    let mut pool = ConnectionPool::<u32>::new(cfg);

    assert_eq!(pool.acquire(&key_a, 10), Ok(AcquireOutcome::NeedNew));
    assert_eq!(pool.acquire(&key_a, 10), Ok(AcquireOutcome::NeedNew));
    assert_eq!(pool.acquire(&key_b, 10), Ok(AcquireOutcome::NeedNew));
    assert_eq!(pool.acquire(&key_b, 10), Ok(AcquireOutcome::NeedNew));

    // Release with out-of-order timestamps (50, 20, 40) to exercise sorted fallback in intrusive list.
    assert_eq!(pool.release(&key_a, 101, 50), None);
    assert_eq!(pool.release(&key_a, 102, 20), None);
    assert_eq!(pool.release(&key_b, 103, 40), None);
    // Global cap is 3; releasing 104 at ts=60 must evict the globally oldest idle (102 @ ts=20).
    assert_eq!(pool.release(&key_b, 104, 60), Some(102));
    assert_eq!(pool.stats().total_idle, 3);

    // At now=145, 103 (ts=40, age 105 >= 100) expires; 101 (ts=50) and 104 (ts=60) remain.
    let expired = pool.evict_expired(145);
    assert_eq!(expired.as_slice(), &[103]);
    assert_eq!(pool.stats().total_idle, 2);

    // LIFO checkout from key_a returns 101.
    assert_eq!(pool.acquire(&key_a, 145), Ok(AcquireOutcome::Reused(101)));
    assert_eq!(pool.stats().total_idle, 1);
    pool.discard(&key_a);

    // Mux heap: 3 H2 connections with varying active streams must always select least-loaded.
    let mut mux_pool = ConnectionPool::<&'static str>::new(PoolConfig::new());
    let m1 = mux_pool.register_mux_conn(&mux_key, "c1", 4, 0, 10).unwrap();
    let m2 = mux_pool.register_mux_conn(&mux_key, "c2", 4, 0, 10).unwrap();
    let m3 = mux_pool.register_mux_conn(&mux_key, "c3", 4, 0, 10).unwrap();

    // First 3 acquisitions spread across m1, m2, m3 (0 -> 1 each).
    let s1 = match mux_pool.acquire_mux_stream(&mux_key, 11).unwrap() {
        MuxAcquireOutcome::Reused { id, active_streams: 1, .. } => id,
        other => panic!("unexpected: {other:?}"),
    };
    let s2 = match mux_pool.acquire_mux_stream(&mux_key, 11).unwrap() {
        MuxAcquireOutcome::Reused { id, active_streams: 1, .. } => id,
        other => panic!("unexpected: {other:?}"),
    };
    let s3 = match mux_pool.acquire_mux_stream(&mux_key, 11).unwrap() {
        MuxAcquireOutcome::Reused { id, active_streams: 1, .. } => id,
        other => panic!("unexpected: {other:?}"),
    };
    assert_ne!(s1, s2);
    assert_ne!(s2, s3);
    assert_ne!(s1, s3);

    // Release stream on s2 -> s2 now has 0 active streams and must be picked next.
    assert_eq!(mux_pool.release_mux_stream(s2, 12), MuxReleaseOutcome::StillActive { active_streams: 0 });
    assert_eq!(mux_pool.acquire_mux_stream(&mux_key, 13), Ok(MuxAcquireOutcome::Reused { id: s2, active_streams: 1, max_streams: 4 }));

    // Mark m1 draining/goaway -> must not be selected even if it has 0 streams.
    assert_eq!(mux_pool.release_mux_stream(m1, 14), MuxReleaseOutcome::StillActive { active_streams: 0 });
    assert_eq!(mux_pool.mark_mux_goaway(m1), Some("c1"));
    let next = match mux_pool.acquire_mux_stream(&mux_key, 15).unwrap() {
        MuxAcquireOutcome::Reused { id, .. } => id,
        other => panic!("unexpected: {other:?}"),
    };
    assert!(next == m2 || next == m3);
}
