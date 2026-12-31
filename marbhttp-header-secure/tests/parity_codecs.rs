//! Unit and integration tests for competitor-parity codecs:
//! - `3c4913f2`: Cross-origin & scheme-downgrade redirect header sanitization (`redirect`)
//! - `b95eba7e`: W3C Baggage header codec (`baggage`)
//! - `69b95f15`: RFC 9213 `CDN-Cache-Control` and RFC 9211 `Cache-Status` codecs (`cdn_cache`)

use marbhttp_header_secure::{
    baggage::{encode_baggage, encode_baggage_member_with_properties, find_baggage, is_baggage_octet, is_valid_baggage_value, parse_baggage, Baggage, BaggageError, BaggageMember, BaggageProperty},
    cdn_cache::{encode_cache_status, parse_cache_status, CacheIdentifier, CacheStatus, CacheStatusEntry, CacheStatusForward, CdnCacheControl, CdnCacheError},
    redirect::{classify_redirect, is_scheme_downgrade, is_sensitive_redirect_header, parse_uri_origin, same_origin, RedirectError, RedirectRelation},
    SliceSink, TypedHeader,
};

#[test]
fn redirect_origin_classification_and_downgrade_no_std() {
    let o = parse_uri_origin(b"https://Example.COM:443/path?q=1").unwrap();
    assert_eq!((o.scheme, o.host, o.port), (b"https".as_slice(), b"Example.COM".as_slice(), Some(443)));

    // Same-origin with default-port normalization & case insensitivity
    assert!(same_origin(b"https://example.com/a", b"HTTPS://EXAMPLE.COM:443/b").unwrap());
    assert!(same_origin(b"http://example.com:80/a", b"http://example.com/b").unwrap());
    assert_eq!(classify_redirect(b"https://example.com/a", b"https://example.com/b"), Ok(RedirectRelation::SameOrigin));
    assert!(!RedirectRelation::SameOrigin.strips_credentials());

    // Cross-origin (different host, different port, or upgrade http -> https)
    assert!(!same_origin(b"https://example.com/a", b"https://api.example.com/b").unwrap());
    assert_eq!(classify_redirect(b"https://example.com/a", b"https://example.com:8443/b"), Ok(RedirectRelation::CrossOrigin));
    assert_eq!(classify_redirect(b"http://example.com/a", b"https://example.com/b"), Ok(RedirectRelation::CrossOrigin));
    assert!(RedirectRelation::CrossOrigin.strips_credentials());

    // Scheme downgrade (https -> http, wss -> ws)
    assert!(is_scheme_downgrade(b"https://example.com/a", b"http://example.com/b").unwrap());
    assert!(is_scheme_downgrade(b"wss://example.com/a", b"ws://example.com/b").unwrap());
    assert_eq!(classify_redirect(b"https://example.com/a", b"http://other.example/b"), Ok(RedirectRelation::SchemeDowngrade));
    assert!(RedirectRelation::SchemeDowngrade.strips_credentials());

    // Sensitive redirect header classification
    for h in [b"Authorization".as_slice(), b"authorization", b"Proxy-Authorization", b"Cookie", b"cookie2", b"COOKIE2"] {
        assert!(is_sensitive_redirect_header(h), "expected sensitive: {h:?}");
    }
    for h in [b"Accept".as_slice(), b"User-Agent", b"Referer", b"X-Custom"] {
        assert!(!is_sensitive_redirect_header(h), "expected non-sensitive: {h:?}");
    }

    // Error cases
    assert_eq!(parse_uri_origin(b""), Err(RedirectError::EmptyUri));
    assert_eq!(parse_uri_origin(b"/relative/path"), Err(RedirectError::MissingScheme));
    assert_eq!(parse_uri_origin(b"https://user:pass@example.com/"), Err(RedirectError::InvalidUri));
    assert_eq!(parse_uri_origin(b"https://"), Err(RedirectError::InvalidUri));
}

#[cfg(feature = "alloc")]
#[test]
fn redirect_header_map_and_request_head_sanitization() {
    use marbhttp_header_secure::{
        redirect::{sanitize_redirect_headers_with_config, RedirectSanitizeConfig},
        sanitize_redirect_headers, HeaderMap, KnownHeader, RequestHead,
    };

    let make_map = || {
        let mut m = HeaderMap::new();
        m.insert(KnownHeader::Authorization, b"Bearer secret-tok").unwrap();
        m.insert(KnownHeader::ProxyAuthorization, b"Basic cHJveHk=").unwrap();
        m.insert(KnownHeader::Cookie, b"sid=abc").unwrap();
        m.insert(b"Cookie2", b"$Version=1").unwrap();
        m.insert(KnownHeader::Referer, b"https://origin.example/private").unwrap();
        m.insert(KnownHeader::Accept, b"application/json").unwrap();
        m.insert_sensitive(b"X-Api-Key", b"super-secret").unwrap();
        m
    };

    // 1. Same-origin redirect keeps all headers
    let mut same = make_map();
    assert_eq!(sanitize_redirect_headers(&mut same, b"https://origin.example:443/v1", b"https://ORIGIN.EXAMPLE/v2"), Ok(RedirectRelation::SameOrigin));
    assert!(same.contains_key(KnownHeader::Authorization));
    assert!(same.contains_key(KnownHeader::ProxyAuthorization));
    assert!(same.contains_key(KnownHeader::Cookie));
    assert!(same.contains_key(b"cookie2"));
    assert!(same.contains_key(b"x-api-key"));
    assert!(same.contains_key(KnownHeader::Referer));

    // 2. Cross-origin (https -> https) strips Authorization, Proxy-Authorization, Cookie, Cookie2, sensitive entries; preserves Accept & Referer
    let mut cross = make_map();
    assert_eq!(sanitize_redirect_headers(&mut cross, b"https://origin.example/v1", b"https://other.example/v2"), Ok(RedirectRelation::CrossOrigin));
    assert!(!cross.contains_key(KnownHeader::Authorization));
    assert!(!cross.contains_key(KnownHeader::ProxyAuthorization));
    assert!(!cross.contains_key(KnownHeader::Cookie));
    assert!(!cross.contains_key(b"cookie2"));
    assert!(!cross.contains_key(b"x-api-key"));
    assert_eq!(cross.get(KnownHeader::Accept), Some(b"application/json".as_slice()));
    assert_eq!(cross.get(KnownHeader::Referer), Some(b"https://origin.example/private".as_slice()));

    // 3. Scheme downgrade (https -> http) also strips Referer by default
    let mut down = make_map();
    assert_eq!(sanitize_redirect_headers(&mut down, b"https://origin.example/v1", b"http://origin.example/v2"), Ok(RedirectRelation::SchemeDowngrade));
    assert!(!down.contains_key(KnownHeader::Authorization));
    assert!(!down.contains_key(KnownHeader::Cookie));
    assert!(!down.contains_key(b"x-api-key"));
    assert!(!down.contains_key(KnownHeader::Referer));
    assert_eq!(down.get(KnownHeader::Accept), Some(b"application/json".as_slice()));

    // 4. Custom config allowing Referer on downgrade
    let mut down_keep_ref = make_map();
    let cfg = RedirectSanitizeConfig::new().with_strip_referer_on_downgrade(false);
    assert_eq!(sanitize_redirect_headers_with_config(&mut down_keep_ref, b"https://origin.example/a", b"http://origin.example/b", &cfg), Ok(RedirectRelation::SchemeDowngrade));
    assert!(down_keep_ref.contains_key(KnownHeader::Referer));
    assert!(!down_keep_ref.contains_key(KnownHeader::Authorization));

    // 5. RequestHead integration
    let mut req = RequestHead::new(b"GET", b"/v1").unwrap().header(KnownHeader::Authorization, b"Bearer tok").unwrap().sensitive_header(b"X-Token", b"top-secret").unwrap().header(KnownHeader::Accept, b"*/*").unwrap();
    assert_eq!(req.sanitize_redirect(b"https://a.example/v1", b"https://b.example/v2"), Ok(RedirectRelation::CrossOrigin));
    assert!(!req.headers().contains_key(KnownHeader::Authorization));
    assert!(!req.headers().contains_key(b"x-token"));
    assert_eq!(req.get_header(KnownHeader::Accept), Some(b"*/*".as_slice()));
}

#[test]
fn w3c_baggage_parse_validate_and_encode_no_std() {
    assert!(is_baggage_octet(b'a') && is_baggage_octet(b'%') && is_baggage_octet(b'='));
    for bad in [b' ', b'\t', b'\r', b'\n', b'"', b',', b';', b'\\', 0x00, 0x7f, 0x80] {
        assert!(!is_baggage_octet(bad), "expected forbidden baggage octet: {bad:#x}");
    }
    assert!(is_valid_baggage_value(b"DF%2028"));
    assert!(!is_valid_baggage_value(b"bad value"));

    let raw = b"userId=alice, serverNode=DF%2028;prop1=val1;flag;p2=, emptyVal=, userId=bob";
    let mut it = parse_baggage(raw);
    let m0 = it.next().unwrap().unwrap();
    assert_eq!((m0.key, m0.value, m0.has_properties()), (b"userId".as_slice(), b"alice".as_slice(), false));

    let m1 = it.next().unwrap().unwrap();
    assert_eq!((m1.key, m1.value, m1.has_properties()), (b"serverNode".as_slice(), b"DF%2028".as_slice(), true));
    assert_eq!(m1.get_property(b"prop1"), Some(Some(b"val1".as_slice())));
    assert_eq!(m1.get_property(b"flag"), Some(None));
    assert_eq!(m1.get_property(b"p2"), Some(Some(b"".as_slice())));
    assert_eq!(m1.get_property(b"missing"), None);

    let m2 = it.next().unwrap().unwrap();
    assert_eq!((m2.key, m2.value), (b"emptyVal".as_slice(), b"".as_slice()));
    let m3 = it.next().unwrap().unwrap();
    assert_eq!((m3.key, m3.value), (b"userId".as_slice(), b"bob".as_slice()));
    assert!(it.next().is_none());

    // Last-wins deduplication lookup
    assert_eq!(find_baggage(raw, b"userId").unwrap().unwrap().value, b"bob");
    assert_eq!(find_baggage(raw, b"missing").unwrap(), None);

    // TypedHeader Baggage wrapper round-trip
    let bag = Baggage::decode(raw).unwrap();
    assert_eq!((bag.len(), bag.is_empty()), (4, false));
    assert_eq!(bag.get(b"userId").unwrap().value, b"bob");
    let mut buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut buf);
    let n = bag.encode(&mut sink).unwrap();
    assert_eq!(&sink.as_slice()[..n], raw);

    // Encode members and properties
    let mut out = [0u8; 128];
    let mut s = SliceSink::new(&mut out);
    let members = [BaggageMember::new(b"k1", b"v1"), m1];
    let n = encode_baggage(&members, &mut s).unwrap();
    assert_eq!(&s.as_slice()[..n], b"k1=v1, serverNode=DF%2028;prop1=val1;flag;p2=");

    let mut out2 = [0u8; 64];
    let mut s2 = SliceSink::new(&mut out2);
    let props = [BaggageProperty { key: b"env", value: Some(b"prod") }, BaggageProperty { key: b"debug", value: None }];
    let n2 = encode_baggage_member_with_properties(b"tenant", b"acme", &props, &mut s2).unwrap();
    assert_eq!(&s2.as_slice()[..n2], b"tenant=acme;env=prod;debug");

    // Error cases
    assert_eq!(Baggage::parse(b"   "), Err(BaggageError::Empty));
    assert_eq!(BaggageMember::parse(b"noequals"), Err(BaggageError::MissingEquals));
    assert_eq!(BaggageMember::parse(b"=val"), Err(BaggageError::InvalidKey));
    assert_eq!(BaggageMember::parse(b"bad key=val"), Err(BaggageError::InvalidKey));
    assert_eq!(BaggageMember::parse(b"k=bad val"), Err(BaggageError::InvalidValue));
    assert_eq!(BaggageMember::parse(b"k=v;"), Err(BaggageError::InvalidProperty));
    assert_eq!(BaggageMember::parse(b"k=v;bad prop=1"), Err(BaggageError::InvalidProperty));
    assert_eq!(Baggage::parse(b"a=1, "), Err(BaggageError::Empty));

    // Sink overflow rolls back atomically
    let mut tiny = [0u8; 4];
    let mut tsink = SliceSink::new(&mut tiny);
    assert_eq!(encode_baggage(&members, &mut tsink), Err(BaggageError::Overflow));
    assert!(tsink.as_slice().is_empty());
}

#[test]
fn rfc9213_cdn_cache_control_and_rfc9211_cache_status_no_std() {
    // RFC 9213 CDN-Cache-Control parse & encode
    let cc = CdnCacheControl::parse(b"max-age=600, s-maxage=1200, must-revalidate, stale-while-revalidate=30, stale-if-error=86400, custom-ext=42").unwrap();
    assert_eq!(cc.max_age, Some(600));
    assert_eq!(cc.s_maxage, Some(1200));
    assert!(cc.must_revalidate && !cc.no_store && !cc.no_cache && !cc.private && !cc.public && !cc.proxy_revalidate);
    assert_eq!(cc.stale_while_revalidate, Some(30));
    assert_eq!(cc.stale_if_error, Some(86400));

    let mut buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut buf);
    let n = cc.encode(&mut sink).unwrap();
    assert_eq!(&sink.as_slice()[..n], b"max-age=600, s-maxage=1200, must-revalidate, stale-while-revalidate=30, stale-if-error=86400");
    assert_eq!(CdnCacheControl::decode(sink.as_slice()), Ok(cc));

    // Builder + no-store
    let ns = CdnCacheControl::new().with_no_store(true).with_private(true);
    let mut buf2 = [0u8; 64];
    let mut sink2 = SliceSink::new(&mut buf2);
    ns.encode(&mut sink2).unwrap();
    assert_eq!(sink2.as_slice(), b"no-store, private");

    // Invalid directives
    assert_eq!(CdnCacheControl::parse(b""), Err(CdnCacheError::Empty));
    assert_eq!(CdnCacheControl::parse(b"max-age=-5"), Err(CdnCacheError::InvalidDirective));
    assert_eq!(CdnCacheControl::parse(b"max-age=\"60\""), Err(CdnCacheError::InvalidDirective));
    assert_eq!(CdnCacheControl::parse(b"no-store=123"), Err(CdnCacheError::InvalidDirective));
    assert_eq!(CdnCacheControl::new().encode(&mut SliceSink::new(&mut buf2)), Err(CdnCacheError::Empty));

    // RFC 9211 Cache-Status parse & encode
    let raw_cs = br#"OriginCache; hit; ttl=-5; key="k1"; detail=fast, "CDN Edge"; fwd=uri-miss; fwd-status=200; stored; collapsed=?0; detail="upstream ok""#;
    let cs = CacheStatus::decode(raw_cs).unwrap();
    assert_eq!((cs.len(), cs.is_empty()), (2, false));

    let mut it = parse_cache_status(raw_cs);
    let e0 = it.next().unwrap().unwrap();
    assert_eq!(e0.cache, CacheIdentifier::Token(b"OriginCache"));
    assert!(e0.hit);
    assert_eq!(e0.ttl, Some(-5));
    assert_eq!(e0.key, Some(b"k1".as_slice()));
    assert_eq!((e0.detail, e0.detail_is_token), (Some(b"fast".as_slice()), true));

    let e1 = it.next().unwrap().unwrap();
    assert_eq!(e1.cache, CacheIdentifier::String(b"CDN Edge"));
    assert!(!e1.hit);
    assert_eq!(e1.fwd, Some(CacheStatusForward::UriMiss));
    assert_eq!(e1.fwd_status, Some(200));
    assert_eq!(e1.stored, Some(true));
    assert_eq!(e1.collapsed, Some(false));
    assert_eq!((e1.detail, e1.detail_is_token), (Some(b"upstream ok".as_slice()), false));
    assert!(it.next().is_none());

    // Round-trip encode_cache_status
    let mut cs_buf = [0u8; 256];
    let mut cs_sink = SliceSink::new(&mut cs_buf);
    let n_cs = encode_cache_status(&[e0, e1], &mut cs_sink).unwrap();
    let reparsed_0 = parse_cache_status(&cs_sink.as_slice()[..n_cs]).next().unwrap().unwrap();
    let reparsed_1 = parse_cache_status(&cs_sink.as_slice()[..n_cs]).nth(1).unwrap().unwrap();
    assert_eq!((reparsed_0, reparsed_1), (e0, e1));

    // All standard fwd tokens round-trip
    for fwd in [
        CacheStatusForward::Bypass,
        CacheStatusForward::Method,
        CacheStatusForward::UriMiss,
        CacheStatusForward::VaryMiss,
        CacheStatusForward::Miss,
        CacheStatusForward::Request,
        CacheStatusForward::Stale,
        CacheStatusForward::Partial,
    ] {
        assert_eq!(CacheStatusForward::from_token(fwd.as_token()), Some(fwd));
    }

    // Error cases
    assert_eq!(CacheStatus::parse(b"   "), Err(CdnCacheError::Empty));
    assert_eq!(CacheStatus::parse(b"123; hit"), Err(CdnCacheError::InvalidDirective));
    assert_eq!(CacheStatus::parse(b"Edge; fwd=unknown-reason"), Err(CdnCacheError::InvalidDirective));
    assert_eq!(CacheStatus::parse(b"Edge; fwd-status=99"), Err(CdnCacheError::InvalidDirective));
    assert_eq!(CacheStatus::parse(b"Edge; ttl=\"10\""), Err(CdnCacheError::InvalidDirective));

    // Atomic rollback on overflow
    let mut tiny = [0u8; 4];
    let mut tsink = SliceSink::new(&mut tiny);
    assert_eq!(encode_cache_status(&[CacheStatusEntry::token(b"Edge").with_hit(true)], &mut tsink), Err(CdnCacheError::Overflow));
    assert!(tsink.as_slice().is_empty());
}

#[test]
fn redirect_uri_tail_rejects_ctls_and_spaces() {
    use marbhttp_header_secure::redirect::format_host_for_uri;

    let bad_uris: &[&[u8]] = &[
        b"https://example.com/ok\r\nX-Injected: 1",
        b"https://example.com/a\rb",
        b"https://example.com/a\nb",
        b"https://example.com/a\0b",
        b"https://example.com/a\tb",
        b"https://example.com/a\x1fb",
        b"https://example.com/a\x7fb",
        b"https://example.com/has space",
        b"https://example.com?q=1\r\nHost: evil.test",
        b"https://example.com#frag\x00tail",
        b"https://[::1]:8443/path\nfoo",
    ];
    let mut host_buf = [0u8; 64];
    for &uri in bad_uris {
        assert_eq!(parse_uri_origin(uri), Err(RedirectError::InvalidUri), "expected InvalidUri for {uri:?}");
        assert_eq!(classify_redirect(b"https://example.com/start", uri), Err(RedirectError::InvalidUri), "classify_redirect should reject {uri:?}");
        assert_eq!(same_origin(b"https://example.com/start", uri), Err(RedirectError::InvalidUri), "same_origin should reject {uri:?}");
        let mut sink = SliceSink::new(&mut host_buf);
        assert_eq!(format_host_for_uri(uri, &mut sink), Err(RedirectError::InvalidUri), "format_host_for_uri should reject {uri:?}");
        assert!(sink.as_slice().is_empty());
    }
    // Valid path, query, and fragment bytes continue to parse cleanly.
    let ok = parse_uri_origin(b"https://example.com/p/q?a=1&b=2#frag").unwrap();
    assert_eq!((ok.scheme, ok.host, ok.port), (b"https".as_slice(), b"example.com".as_slice(), Some(443)));
}

#[test]
fn cdn_cache_builders_invalid_syntax_and_baggage_raw_properties() {
    // CdnCacheError::InvalidSyntax on malformed Structured Field syntax
    assert_eq!(CdnCacheControl::parse(b"max-age=\"unterminated"), Err(CdnCacheError::InvalidSyntax));
    assert_eq!(CdnCacheControl::parse(b",max-age=10"), Err(CdnCacheError::InvalidSyntax));
    assert_eq!(CacheStatus::parse(b"\"unterminated"), Err(CdnCacheError::InvalidSyntax));
    assert_eq!(CacheStatus::parse(b"Edge; hit; =bad"), Err(CdnCacheError::InvalidSyntax));

    // Exercise all CdnCacheControl builder methods and round-trip encode -> parse
    let cc = CdnCacheControl::new()
        .with_max_age(600)
        .with_s_maxage(1200)
        .with_no_cache(true)
        .with_no_store(true)
        .with_private(true)
        .with_public(true)
        .with_must_revalidate(true)
        .with_proxy_revalidate(true)
        .with_stale_while_revalidate(30)
        .with_stale_if_error(90);
    let mut cc_buf = [0u8; 256];
    let mut cc_sink = SliceSink::new(&mut cc_buf);
    let n_cc = cc.encode(&mut cc_sink).unwrap();
    assert_eq!(CdnCacheControl::parse(&cc_sink.as_slice()[..n_cc]), Ok(cc));

    // Exercise all CacheStatusEntry builder methods and round-trip encode -> parse
    let entry_tok =
        CacheStatusEntry::token(b"EdgeTok").with_hit(true).with_fwd(CacheStatusForward::Stale).with_fwd_status(200).with_ttl(45).with_stored(true).with_collapsed(false).with_key(b"k1").with_detail_token(b"fast-path");
    let entry_str = CacheStatusEntry::string(b"Edge Str").with_hit(false).with_detail(b"human detail");
    let mut cs_buf = [0u8; 256];
    let mut cs_sink = SliceSink::new(&mut cs_buf);
    let n_cs = encode_cache_status(&[entry_tok, entry_str], &mut cs_sink).unwrap();
    let mut parsed = parse_cache_status(&cs_sink.as_slice()[..n_cs]);
    assert_eq!(parsed.next().unwrap(), Ok(entry_tok));
    assert_eq!(parsed.next().unwrap(), Ok(entry_str));
    assert!(parsed.next().is_none());

    // BaggageMember::raw_properties() for both empty and populated properties
    let mut bit = parse_baggage(b"a=1, b=2;p1=v1;flag");
    let m0 = bit.next().unwrap().unwrap();
    let m1 = bit.next().unwrap().unwrap();
    assert_eq!((m0.key, m0.value, m0.raw_properties()), (b"a".as_slice(), b"1".as_slice(), b"".as_slice()));
    assert_eq!((m1.key, m1.value, m1.raw_properties()), (b"b".as_slice(), b"2".as_slice(), b"p1=v1;flag".as_slice()));
    assert!(bit.next().is_none());
}

#[cfg(feature = "alloc")]
#[test]
fn redirect_sanitize_with_strip_sensitive_entries_toggle() {
    use marbhttp_header_secure::{
        redirect::{sanitize_redirect_headers_with_config, RedirectSanitizeConfig},
        HeaderMap,
    };

    let make_map = || {
        let mut m = HeaderMap::new();
        m.insert_sensitive(b"x-api-key", b"secret-token").unwrap();
        m.insert(b"authorization", b"Bearer tok").unwrap();
        m.insert(b"accept", b"application/json").unwrap();
        m
    };

    // Default strips sensitive entries on cross-origin redirect
    let mut m_strip = make_map();
    let rel = sanitize_redirect_headers_with_config(&mut m_strip, b"https://a.example/x", b"https://b.example/y", &RedirectSanitizeConfig::default().with_strip_sensitive_entries(true)).unwrap();
    assert_eq!(rel, RedirectRelation::CrossOrigin);
    assert!(m_strip.get(b"x-api-key").is_none());
    assert!(m_strip.get(b"authorization").is_none());
    assert_eq!(m_strip.get(b"accept"), Some(b"application/json".as_slice()));

    // Disabling strip_sensitive_entries preserves non-credential sensitive headers while still stripping credentials
    let mut m_keep = make_map();
    let rel2 = sanitize_redirect_headers_with_config(&mut m_keep, b"https://a.example/x", b"https://b.example/y", &RedirectSanitizeConfig::default().with_strip_sensitive_entries(false)).unwrap();
    assert_eq!(rel2, RedirectRelation::CrossOrigin);
    assert_eq!(m_keep.get(b"x-api-key"), Some(b"secret-token".as_slice()));
    assert!(m_keep.get(b"authorization").is_none());
    assert_eq!(m_keep.get(b"accept"), Some(b"application/json".as_slice()));
}
