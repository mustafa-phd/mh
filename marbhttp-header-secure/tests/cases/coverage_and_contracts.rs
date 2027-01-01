use crate::common::{assert_enc_err, enc_with, with_sink};
use core::net::{Ipv4Addr, Ipv6Addr};
use marbhttp_header_secure::{
    altsvc::{AltSvc, AltSvcEntry, AltSvcError},
    base64::{decode_url_nopad_into, decode_url_nopad_into_sink, encode_url_nopad_into, encode_url_nopad_into_sink, is_valid_csp_token, url_nopad_decoded_len, url_nopad_encoded_len},
    binary_http::{BinaryHttpError, OutboundHeaderValidator, OutboundMode},
    browser_sec::{ClearSiteData, HardenedResponseHeaders},
    cookie::CookieRequestContext,
    csp::{encode_default_policy, ContentSecurityPolicy, ContentSecurityPolicyReportOnly, CspBuilder, CspDirective, CspError, CspHashAlgorithm, CspKeyword, CspSource},
    digest::{encode_digests, encode_want_digests, ContentDigest, DigestEntry, DigestError, DigestPreference, WantContentDigest},
    forwarded::{ForwardedError, IpCidr, Ipv4Cidr, Ipv6Cidr},
    sfv::SfvError,
    trace_context::{TraceContextError, Traceparent, Tracestate},
    ByteSink, SecureConfig, SinkOverflow, SliceSink,
};

#[test]
fn untested_error_variants_altsvc_digest_trace_context() {
    // AltSvcError::InvalidProtocol: parse and encode paths
    assert_eq!(AltSvc::parse(b"=\"example.com:443\""), Err(AltSvcError::InvalidProtocol));
    let bad_entry = AltSvcEntry { protocol_id: b"h3 bad", authority: b":443", host: None, port: 443, max_age: None, persist: false };
    assert_enc_err(64, AltSvcError::InvalidProtocol, |s| bad_entry.encode(s));

    // DigestError::Sfv and DigestError::Overflow
    assert_eq!(ContentDigest::parse(b"BAD_KEY=:AAAA:"), Err(DigestError::Sfv(SfvError::InvalidKey)));
    assert_eq!(WantContentDigest::parse(b"BAD_KEY=5"), Err(DigestError::Sfv(SfvError::InvalidKey)));
    assert_enc_err(64, DigestError::Sfv(SfvError::InvalidKey), |s| encode_digests(&[DigestEntry { algorithm: b"BAD_KEY", value: b"AAAA" }], s));
    assert_enc_err(4, DigestError::Overflow, |s| encode_digests(&[DigestEntry { algorithm: b"sha-256", value: b"AAAA" }], s));
    assert_enc_err(4, DigestError::Overflow, |s| encode_want_digests(&[DigestPreference { algorithm: b"sha-256", weight: 5 }], s));

    // TraceContextError::Empty, InvalidDelimiter, Overflow
    assert_eq!(Traceparent::parse(b""), Err(TraceContextError::Empty));
    assert_eq!(Traceparent::parse(b"   \t  "), Err(TraceContextError::Empty));
    assert_eq!(Traceparent::parse(b"00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"), Err(TraceContextError::InvalidDelimiter));
    assert_eq!(Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736_00f067aa0ba902b7-01"), Err(TraceContextError::InvalidDelimiter));
    assert_eq!(Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7_01"), Err(TraceContextError::InvalidDelimiter));

    let tp = Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap();
    assert_enc_err(16, TraceContextError::Overflow, |s| tp.encode(s));
    let ts = Tracestate::parse(b"vendor1=val1, vendor2=val2").unwrap();
    assert_enc_err(4, TraceContextError::Overflow, |s| ts.encode(s));
}

#[test]
fn cidr_ipv4_ipv6_and_ip_cidr_methods() {
    let v4_zero = Ipv4Cidr::new([192, 168, 1, 9], 0).unwrap();
    assert_eq!((v4_zero.network(), v4_zero.prefix_len()), (Ipv4Addr::new(0, 0, 0, 0), 0));
    assert!(v4_zero.contains(Ipv4Addr::new(8, 8, 8, 8)));

    let v4 = Ipv4Cidr::from_ipv4(Ipv4Addr::new(10, 20, 30, 40), 16).unwrap();
    assert_eq!((v4.network(), v4.prefix_len()), (Ipv4Addr::new(10, 20, 0, 0), 16));
    assert!(v4.contains(Ipv4Addr::new(10, 20, 255, 254)));
    assert!(v4.contains_octets([10, 20, 0, 1]));
    assert!(!v4.contains(Ipv4Addr::new(10, 21, 0, 1)));
    assert_eq!(Ipv4Cidr::new([10, 0, 0, 1], 33), Err(ForwardedError::InvalidCidr));
    assert_eq!(Ipv4Cidr::parse(b" 192.168.10.5/24 "), Ok(Ipv4Cidr::new([192, 168, 10, 0], 24).unwrap()));
    assert_eq!(Ipv4Cidr::parse(b""), Err(ForwardedError::Empty));
    assert_eq!(Ipv4Cidr::parse(b"192.168.1.1"), Err(ForwardedError::InvalidCidr));

    let v6_zero = Ipv6Cidr::new([0xff; 16], 0).unwrap();
    assert_eq!((v6_zero.network(), v6_zero.prefix_len()), (Ipv6Addr::UNSPECIFIED, 0));
    assert!(v6_zero.contains(Ipv6Addr::LOCALHOST));

    let v6 = Ipv6Cidr::from_ipv6(Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 1, 0, 0, 0, 5), 32).unwrap();
    assert_eq!((v6.network(), v6.prefix_len()), (Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), 32));
    assert!(v6.contains(Ipv6Addr::new(0x2001, 0x0db8, 0xffff, 0, 0, 0, 0, 1)));
    assert!(v6.contains_octets(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1).octets()));
    assert!(!v6.contains(Ipv6Addr::new(0x2001, 0x0db9, 0, 0, 0, 0, 0, 1)));
    assert_eq!(Ipv6Cidr::new([0; 16], 129), Err(ForwardedError::InvalidCidr));
    assert_eq!(Ipv6Cidr::parse(b" 2001:db8::1/64 ").unwrap().prefix_len(), 64);
    assert_eq!(Ipv6Cidr::parse(b""), Err(ForwardedError::Empty));

    let c4 = IpCidr::from(v4);
    let c6 = IpCidr::from(v6);
    assert!(c4.contains_bytes(b"10.20.1.2") && !c4.contains_bytes(b"2001:db8::1"));
    assert!(c6.contains_bytes(b"2001:db8::42") && !c6.contains_bytes(b"10.20.1.2"));
    assert_eq!(IpCidr::parse(b"10.20.0.0/16"), Ok(c4));
    assert_eq!(IpCidr::parse(b"2001:db8::/32"), Ok(c6));
}

#[test]
fn clear_site_data_union_and_hardened_headers_encoding() {
    let u = ClearSiteData::CACHE.union(ClearSiteData::COOKIES).union(ClearSiteData::CLIENT_HINTS);
    assert!(!u.is_empty());
    assert!(u.contains(ClearSiteData::CACHE) && u.contains(ClearSiteData::COOKIES) && u.contains(ClearSiteData::CLIENT_HINTS));
    assert!(!u.contains(ClearSiteData::STORAGE));
    assert_eq!(u.bits(), (ClearSiteData::CACHE | ClearSiteData::COOKIES | ClearSiteData::CLIENT_HINTS).bits());

    let enc_u = enc_with(64, |s| u.encode(s));
    assert_eq!(enc_u.as_slice(), b"\"cache\", \"cookies\", \"clientHints\"");
    assert_eq!(ClearSiteData::parse(&enc_u), Ok(u));

    let all_u = u.union(ClearSiteData::ALL);
    assert_eq!(enc_with(64, |s| all_u.encode(s)), b"\"*\"");

    // HardenedResponseHeaders::write_http1_headers with ClearSiteData + overflow atomicity
    let h = HardenedResponseHeaders::helmet_defaults().with_clear_site_data(Some(u));
    let (n, out_bytes) = with_sink::<512, _>(|s| h.write_http1_headers(s).unwrap());
    assert_eq!(n, out_bytes.len());
    assert!(core::str::from_utf8(&out_bytes).unwrap().contains("clear-site-data: \"cache\", \"cookies\", \"clientHints\"\r\n"));

    assert_enc_err(8, SinkOverflow, |s| h.write_http1_headers(s));
}

#[test]
fn csp_builder_report_only_and_default_policy() {
    assert_eq!(CspDirective::DefaultSrc.as_str(), "default-src");
    assert_eq!(CspDirective::DefaultSrc.as_bytes(), b"default-src");
    assert_eq!(CspDirective::from_bytes(b"SCRIPT-SRC"), Some(CspDirective::ScriptSrc));
    assert_eq!(CspHashAlgorithm::Sha256.prefix_bytes(), b"'sha256-");

    let mut buf = [0u8; 256];
    let mut sink = SliceSink::new(&mut buf);
    let mut b = CspBuilder::new(&mut sink);
    b.directive(CspDirective::DefaultSrc, &[CspSource::Keyword(CspKeyword::Self_)]).unwrap();
    assert!(b.bytes_written() > 0);
    b.directive_nonce(CspDirective::ScriptSrc, &[CspSource::Keyword(CspKeyword::StrictDynamic)], b"abc123XYZ+8=").unwrap();
    b.directive_hash(CspDirective::StyleSrc, &[], CspHashAlgorithm::Sha256, b"47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=").unwrap();
    b.flag(CspDirective::UpgradeInsecureRequests).unwrap();
    b.directive_name(b"report-to", &[CspSource::Raw(b"csp-endpoint")]).unwrap();
    b.next_policy().unwrap();
    b.directive(CspDirective::FrameAncestors, &[CspSource::Keyword(CspKeyword::None)]).unwrap();
    let written = b.finish().unwrap();
    assert_eq!(written, sink.len());

    let parsed = ContentSecurityPolicy::parse(sink.as_slice()).unwrap();
    assert_eq!(parsed.policies().count(), 2);
    assert!(parsed.get(CspDirective::ScriptSrc).is_some());
    assert!(parsed.get_name(b"REPORT-TO").is_some());
    assert!(!parsed.first_policy().as_bytes().is_empty());

    let ro = ContentSecurityPolicyReportOnly::parse(sink.as_slice()).unwrap();
    assert_eq!(ro.as_bytes(), parsed.as_bytes());
    assert_eq!(ro.policies().count(), 2);
    assert_eq!(with_sink::<256, _>(|s| ro.encode(s)), (Ok(written), sink.as_slice().to_vec()));

    let (def_n, def_bytes) = with_sink::<256, _>(|s| encode_default_policy(s).unwrap());
    assert_eq!(def_n, def_bytes.len());
    assert!(ContentSecurityPolicy::parse(&def_bytes).is_ok());

    assert_enc_err(4, CspError::Overflow, |s| encode_default_policy(s));
}

#[test]
fn base64_url_nopad_and_csp_token_boundaries() {
    assert_eq!(url_nopad_encoded_len(0), 0);
    assert_eq!(url_nopad_encoded_len(1), 2);
    assert_eq!(url_nopad_encoded_len(2), 3);
    assert_eq!(url_nopad_encoded_len(3), 4);
    assert_eq!(url_nopad_decoded_len(0), Some(0));
    assert_eq!(url_nopad_decoded_len(1), None);
    assert_eq!(url_nopad_decoded_len(2), Some(1));
    assert_eq!(url_nopad_decoded_len(3), Some(2));
    assert_eq!(url_nopad_decoded_len(4), Some(3));

    for len in [0usize, 1, 2, 3, 4, 15, 16, 17, 31, 32, 33, 63, 64, 100] {
        let input: [u8; 100] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(0xFB));
        let src = &input[..len];
        let mut enc = [0u8; 200];
        let el = encode_url_nopad_into(src, &mut enc).unwrap();
        assert_eq!(el, url_nopad_encoded_len(len));
        assert!(!enc[..el].contains(&b'='));

        let mut dec = [0u8; 128];
        let dl = decode_url_nopad_into(&enc[..el], &mut dec).unwrap();
        assert_eq!(&dec[..dl], src);

        assert_eq!(with_sink::<200, _>(|s| encode_url_nopad_into_sink(src, s)), (Ok(el), enc[..el].to_vec()));
        assert_eq!(with_sink::<128, _>(|s| decode_url_nopad_into_sink(&enc[..el], s, SinkOverflow)), (Ok(len), src.to_vec()));
    }

    // Overflow & invalid input checks for url_nopad sinks
    assert_enc_err(2, SinkOverflow, |s| encode_url_nopad_into_sink(b"hello", s));
    assert_enc_err(16, SinkOverflow, |s| decode_url_nopad_into_sink(b"a", s, SinkOverflow));
    assert_enc_err(16, SinkOverflow, |s| decode_url_nopad_into_sink(b"!!!!", s, SinkOverflow));

    // is_valid_csp_token across 16-byte SIMD chunk boundaries and padding edges
    assert!(!is_valid_csp_token(b""));
    assert!(!is_valid_csp_token(b"="));
    assert!(!is_valid_csp_token(b"=="));
    assert!(!is_valid_csp_token(b"abc==="));
    assert!(!is_valid_csp_token(b"abc=="));
    assert!(!is_valid_csp_token(b"ab=="));
    assert!(is_valid_csp_token(b"YQ=="));
    assert!(is_valid_csp_token(b"abc="));
    for len in [1usize, 15, 16, 17, 31, 32, 33, 64] {
        let mut tok = [b'A'; 64];
        tok[len - 1] = b'_';
        assert!(is_valid_csp_token(&tok[..len]));
        for pos in [0, len / 2, len - 1] {
            tok[pos] = b' ';
            assert!(!is_valid_csp_token(&tok[..len]));
            tok[pos] = b'=';
            if pos + 1 < len {
                assert!(!is_valid_csp_token(&tok[..len]));
            }
            tok[pos] = b'a';
        }
    }
}

#[test]
fn outbound_header_validator_with_allow_extended_connect() {
    let cfg = SecureConfig::default();
    assert!(!cfg.allow_extended_connect);

    // Default config rejects :protocol on CONNECT
    let mut v_default = OutboundHeaderValidator::new(OutboundMode::Request);
    assert_eq!(v_default.push(b":method", b"CONNECT", &cfg), Ok(()));
    assert_eq!(v_default.push(b":protocol", b"websocket", &cfg), Err(BinaryHttpError::InvalidPseudoHeader));

    // Overriding with_allow_extended_connect(true) accepts RFC 8441 / RFC 9220 Extended CONNECT
    let mut v_allow = OutboundHeaderValidator::new(OutboundMode::Request).with_allow_extended_connect(true);
    assert_eq!(v_allow.push(b":method", b"CONNECT", &cfg), Ok(()));
    assert_eq!(v_allow.push(b":protocol", b"websocket", &cfg), Ok(()));
    assert_eq!(v_allow.push(b":scheme", b"https", &cfg), Ok(()));
    assert_eq!(v_allow.push(b":authority", b"example.com", &cfg), Ok(()));
    assert_eq!(v_allow.push(b":path", b"/chat", &cfg), Ok(()));
    assert!(v_allow.finish(&cfg).is_ok());

    // Overriding with_allow_extended_connect(false) rejects even when cfg.allow_extended_connect == true
    let cfg_ext = SecureConfig::default().with_allow_extended_connect(true);
    let mut v_deny = OutboundHeaderValidator::new(OutboundMode::Request).with_allow_extended_connect(false);
    assert_eq!(v_deny.push(b":method", b"CONNECT", &cfg_ext), Ok(()));
    assert_eq!(v_deny.push(b":protocol", b"websocket", &cfg_ext), Err(BinaryHttpError::InvalidPseudoHeader));
}

#[test]
fn cookie_request_context_builders() {
    let d = CookieRequestContext::default();
    assert_eq!(d, CookieRequestContext::same_site());
    assert!(d.same_site && !d.top_level_safe_navigation && d.is_http_api && d.partition_key.is_none());

    let sub = CookieRequestContext::cross_site_subresource().with_partition_key(b"https://top.example").with_http_api(false);
    assert!(!sub.same_site && !sub.top_level_safe_navigation && !sub.is_http_api && sub.partition_key == Some(b"https://top.example".as_slice()));

    let nav = CookieRequestContext::cross_site_top_level_navigation().with_same_site(true).with_top_level_safe_navigation(false);
    assert!(nav.same_site && !nav.top_level_safe_navigation);
    assert_eq!(sub.without_partition_key().partition_key, None);
}

#[cfg(feature = "alloc")]
#[test]
fn cookie_jar_in_context_samesite_chips_and_psl() {
    use marbhttp_header_secure::cookie::{parse_set_cookie, CookieJar};

    let mut jar = CookieJar::new();
    let now = 1_700_000_000i64;
    let ctx_a = CookieRequestContext::same_site().with_partition_key(b"https://site-a.example");
    let ctx_b = CookieRequestContext::same_site().with_partition_key(b"https://site-b.example");

    // Store SameSite=Strict, SameSite=Lax, SameSite=None; Secure; Partitioned, and HttpOnly cookies
    assert_eq!(jar.store_raw_in_context(b"strict=1; SameSite=Strict; Secure", b"app.example", b"/", true, now, ctx_a), Ok(true));
    let lax_sc = parse_set_cookie(b"lax=2; SameSite=Lax; HttpOnly").unwrap();
    assert_eq!(jar.store_set_cookie_in_context(&lax_sc, b"app.example", b"/", true, now, ctx_a), Ok(true));
    assert_eq!(jar.store_raw_in_context(b"part=3; SameSite=None; Secure; Partitioned", b"app.example", b"/", true, now, ctx_a), Ok(true));

    // PSL rejection for public suffix domain
    assert_eq!(jar.store_raw_in_context_with_psl(b"bad=1; Domain=co.uk", (b"a.co.uk", b"/", true), now, ctx_a, |d| d == b"co.uk"), Ok(false));
    let psl_sc = parse_set_cookie(b"ok=4; Domain=app.example").unwrap();
    assert_eq!(jar.store_set_cookie_in_context_with_psl(&psl_sc, (b"sub.app.example", b"/", true), now, ctx_a, |d| d == b"example"), Ok(true));

    // Same-site in partition A sees all 3 cookies on app.example (plus ok=4)
    let matched_a = jar.matching_cookies_in_context(b"app.example", b"/", true, now, ctx_a);
    assert!(matched_a.iter().any(|c| c.name == b"strict"));
    assert!(matched_a.iter().any(|c| c.name == b"lax"));
    assert!(matched_a.iter().any(|c| c.name == b"part"));

    // Partition B does NOT see partition A's partitioned cookie
    let matched_b = jar.matching_cookies_in_context(b"app.example", b"/", true, now, ctx_b);
    assert!(!matched_b.iter().any(|c| c.name == b"part"));

    // Cross-site top-level safe navigation sees lax + part (in partition A), NOT strict
    let cross_nav_a = CookieRequestContext::cross_site_top_level_navigation().with_partition_key(b"https://site-a.example");
    let matched_nav = jar.matching_cookies_in_context(b"app.example", b"/", true, now, cross_nav_a);
    assert!(!matched_nav.iter().any(|c| c.name == b"strict"));
    assert!(matched_nav.iter().any(|c| c.name == b"lax"));
    assert!(matched_nav.iter().any(|c| c.name == b"part"));

    // Non-HTTP API omits HttpOnly cookie (lax=2)
    let (n, hdr_bytes) = with_sink::<256, _>(|s| jar.write_cookie_header_in_context(b"app.example", b"/", true, now, ctx_a.with_http_api(false), s).unwrap());
    assert_eq!(n, hdr_bytes.len());
    let hdr_str = core::str::from_utf8(&hdr_bytes).unwrap();
    assert!(hdr_str.contains("strict=1") && hdr_str.contains("part=3") && !hdr_str.contains("lax=2"));
}

#[cfg(feature = "alloc")]
#[test]
fn seeded_direct_dir_lifecycle_and_collision_overflow() {
    use marbhttp_header_secure::binary_http::SeededDirectDir;

    let seed = 0x1234_5678_9abc_def0u64;
    let mut dir = SeededDirectDir::new(seed);
    assert!(!dir.is_allocated());
    assert_eq!(dir.lookup(1, |_| 1), None);

    // Rebuild with initial live entries
    let mut slots: Vec<(u32, u32)> = vec![(1, 0), (3, 1), (5, 2)];
    dir.rebuild(slots.len(), seed, |emit| {
        for &(sid, slot) in &slots {
            emit(sid, slot);
        }
    });
    assert!(dir.is_allocated());
    for &(sid, slot) in &slots {
        assert_eq!(dir.lookup(sid, |s| slots[s as usize].0), Some(slot));
    }

    // Force a direct-directory bucket collision and exercise collision overflow + removal
    let target_bucket = dir.dir_index(1);
    let colliding_sid = (7u32..10_000).find(|&cand| dir.dir_index(cand) == target_bucket).unwrap();
    let colliding_slot = slots.len() as u32;
    slots.push((colliding_sid, colliding_slot));
    dir.record(colliding_sid, colliding_slot, seed);
    assert!(dir.index.is_some());
    assert_eq!(dir.lookup(1, |s| slots[s as usize].0), Some(0));
    assert_eq!(dir.lookup(colliding_sid, |s| slots[s as usize].0), Some(colliding_slot));

    // Removing colliding entry drops overflow map when empty
    dir.remove(colliding_sid, colliding_slot);
    assert!(dir.index.is_none());
    assert_eq!(dir.lookup(colliding_sid, |s| slots[s as usize].0), None);
    assert_eq!(dir.lookup(1, |s| slots[s as usize].0), Some(0));

    // Removing direct entry clears direct bucket
    dir.remove(1, 0);
    assert_eq!(dir.lookup(1, |s| slots[s as usize].0), None);

    dir.clear();
    assert!(!dir.is_allocated());
}

#[test]
fn pub_api_no_std_coverage_compression_early_forwarded_sig_origin_timing_trailer() {
    use core::net::{Ipv4Addr, Ipv6Addr};
    use marbhttp_header_secure::compression_dict::UseAsDictionary;
    use marbhttp_header_secure::early_data::{EarlyDataDecision, EarlyDataPolicy, EarlyDataRequest, TooEarlyReason};
    use marbhttp_header_secure::forwarded::{parse_ipv4_addr, parse_ipv6_addr};
    use marbhttp_header_secure::http_sig::{encode_signature_b64, parse_signature_input, ComponentId, DerivedComponent, HttpSigError};
    use marbhttp_header_secure::origin::{self, payload_len};
    use marbhttp_header_secure::server_timing::is_valid_duration;
    use marbhttp_header_secure::{KnownHeader, TrailerAllowlist, TrailerAllowlistError};

    // UseAsDictionary::with_id, with_type
    let dict = UseAsDictionary::new(b"/app/*.js").with_id(b"dict-v1").with_type(b"raw");
    assert_eq!((dict.id, dict.dict_type), (Some(b"dict-v1".as_slice()), Some(b"raw".as_slice())));

    // EarlyDataPolicy::with_allow_safe_methods, with_allow_query_string, with_allow_authenticated
    let deny_safe = EarlyDataPolicy::new().with_allow_safe_methods(false);
    assert_eq!(deny_safe.evaluate(&EarlyDataRequest::new(b"GET", b"/ok").with_has_early_data_header(true)), EarlyDataDecision::RejectTooEarly(TooEarlyReason::PolicyRejectAll));
    let allow_all = EarlyDataPolicy::new().with_allow_safe_methods(true).with_allow_query_string(true).with_allow_authenticated(true);
    let auth_q = EarlyDataRequest::new(b"GET", b"/items?p=1").with_has_early_data_header(true).with_has_credentials(true);
    assert_eq!(allow_all.evaluate(&auth_q), EarlyDataDecision::Allow);
    assert_eq!(
        EarlyDataPolicy::new().with_allow_query_string(false).evaluate(&EarlyDataRequest::new(b"GET", b"/a?b=1").with_has_early_data_header(true)),
        EarlyDataDecision::RejectTooEarly(TooEarlyReason::QueryStringDisallowed)
    );
    assert_eq!(
        EarlyDataPolicy::new().with_allow_authenticated(false).evaluate(&EarlyDataRequest::new(b"GET", b"/a").with_has_early_data_header(true).with_has_credentials(true)),
        EarlyDataDecision::RejectTooEarly(TooEarlyReason::AuthenticatedDisallowed)
    );

    // forwarded::parse_ipv4_addr, parse_ipv6_addr
    assert_eq!(parse_ipv4_addr(b"192.0.2.42"), Some(Ipv4Addr::new(192, 0, 2, 42)));
    assert_eq!(parse_ipv4_addr(b"01.2.3.4"), None);
    assert_eq!(parse_ipv4_addr(b"1.2.3"), None);
    assert_eq!(parse_ipv6_addr(b"2001:db8::1"), Some(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
    assert_eq!(parse_ipv6_addr(b"::ffff:192.0.2.1"), Some(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201)));
    assert_eq!(parse_ipv6_addr(b"not-an-ip"), None);

    // http_sig: ComponentId::with_tr, is_derived; SignatureInputEntry::inner_list; encode_signature_b64
    let tr_comp = ComponentId::field(b"x-trailer").with_tr(true);
    assert!(tr_comp.tr && !tr_comp.is_derived());
    assert!(ComponentId::derived(DerivedComponent::Method).is_derived());
    let entry = parse_signature_input(b"sig1=(\"@method\" \"@authority\");created=1700000000").next().unwrap().unwrap();
    assert_eq!(entry.inner_list().iter().count(), 2);
    assert_eq!(enc_with(64, |s| encode_signature_b64(b"sig1", b"AAAA", s)), b"sig1=:AAAA:");
    assert_enc_err(64, HttpSigError::InvalidLabel, |s| encode_signature_b64(b"BAD!", b"AAAA", s));

    // origin::write_payload_into_slice
    let origins: &[&[u8]] = &[b"https://a.example", b"https://b.example"];
    let mut obuf = [0u8; 64];
    let olen = origin::write_payload_into_slice(origins, &mut obuf);
    assert_eq!(olen, payload_len(origins).unwrap());
    assert_eq!(&obuf[..2], &(17u16).to_be_bytes());
    assert_eq!(&obuf[2..19], b"https://a.example");

    // server_timing::is_valid_duration
    assert!(is_valid_duration(b"0") && is_valid_duration(b"123.45"));
    assert!(!is_valid_duration(b"") && !is_valid_duration(b".5") && !is_valid_duration(b"12.") && !is_valid_duration(b"-1"));

    // TrailerAllowlist: empty_with_seed, with_known, try_from_slice_with_seed, from_slice_with_seed, from_slice, from_trailer_header_with_seed
    let al_known = TrailerAllowlist::empty_with_seed(0x1234_5678).with_known(KnownHeader::ETag);
    assert!(al_known.contains(b"ETag") && !al_known.contains(b"X-Other"));
    let al_try = TrailerAllowlist::try_from_slice_with_seed(&[b"X-Sig", b"ETag"], 0xCAFE).unwrap();
    assert!(al_try.contains(b"x-sig") && al_try.contains(b"etag"));
    let al_slice_seed = TrailerAllowlist::from_slice_with_seed(&[b"X-Hash"], 0xBEEF);
    assert!(al_slice_seed.contains(b"x-hash") && !al_slice_seed.is_overflowed());
    let al_slice = TrailerAllowlist::from_slice(&[b"X-Check"]);
    assert!(al_slice.contains(b"x-check") && !al_slice.is_overflowed());
    let too_many: [&[u8]; 17] = [b"x-0", b"x-1", b"x-2", b"x-3", b"x-4", b"x-5", b"x-6", b"x-7", b"x-8", b"x-9", b"x-a", b"x-b", b"x-c", b"x-d", b"x-e", b"x-f", b"x-g"];
    assert_eq!(TrailerAllowlist::try_from_slice_with_seed(&too_many, 1), Err(TrailerAllowlistError::Overflow));
    assert!(TrailerAllowlist::from_slice(&too_many).is_overflowed());
    let al_hdr = TrailerAllowlist::from_trailer_header_with_seed(b"X-Trace, ETag", 0x9999).unwrap();
    assert!(al_hdr.contains(b"x-trace") && al_hdr.contains(b"etag"));
}

#[cfg(feature = "alloc")]
#[test]
fn pub_api_alloc_coverage_altsvc_cookie_head_map_pool() {
    extern crate alloc;
    use marbhttp_header_secure::altsvc::{AltSvc, AltSvcCache, AltSvcCacheConfig};
    use marbhttp_header_secure::cookie::{CookieJar, Cookies, HttpDate, SetCookie};
    use marbhttp_header_secure::pool::{AcquireOutcome, ConnectionPool, PoolConfig};
    use marbhttp_header_secure::redirect::{RedirectRelation, RedirectSanitizeConfig};
    use marbhttp_header_secure::{HeaderMap, OriginKey, RequestHead};

    // AltSvcCache::ingest, clear_origin; CachedAltSvc::is_expired, is_h3
    let origin = OriginKey::new(b"https", b"example.com", 443);
    let mut cache = AltSvcCache::new(AltSvcCacheConfig::new());
    let parsed = AltSvc::parse(b"h3=\":443\"; ma=60, h2=\":8443\"; ma=120").unwrap();
    cache.ingest(&origin, parsed, 100);
    let alts = cache.lookup(&origin, 100);
    assert_eq!(alts.len(), 2);
    assert!(alts[0].is_h3() && !alts[0].is_expired(159) && alts[0].is_expired(160));
    assert!(!alts[1].is_h3() && !alts[1].is_expired(200));
    cache.clear_origin(&origin);
    assert!(cache.lookup(&origin, 100).is_empty());

    // Cookies::combine; CookieJar::store_set_cookie_at, write_cookie_header_at
    let mut cookies = Cookies::from_headers([b"a=1".as_slice()]).unwrap();
    cookies.combine(b"b=2; c=3").unwrap();
    assert_eq!((cookies.get(b"a"), cookies.get(b"b"), cookies.get(b"c")), (Some(b"1".as_slice()), Some(b"2".as_slice()), Some(b"3".as_slice())));
    let mut jar = CookieJar::new();
    let now = HttpDate::from_unix_secs(1_700_000_000).unwrap();
    let sc = SetCookie::parse(b"sid=xyz; Path=/; Max-Age=3600; Secure").unwrap();
    assert!(jar.store_set_cookie_at(&sc, b"example.com", b"/", true, now).unwrap());
    assert_eq!(enc_with(64, |s| jar.write_cookie_header_at(b"example.com", b"/app", true, now, s)), b"sid=xyz");

    // RequestHead::sanitize_redirect_with_config
    let mut head = RequestHead::new(b"GET", b"/old").unwrap();
    head.headers_mut().append(b"authorization", b"Bearer secret").unwrap();
    head.headers_mut().append(b"x-keep", b"1").unwrap();
    let rel = head.sanitize_redirect_with_config(b"https://a.example/old", b"https://b.example/new", &RedirectSanitizeConfig::new()).unwrap();
    assert_eq!(rel, RedirectRelation::CrossOrigin);
    assert!(head.headers().get(b"authorization").is_none() && head.headers().get(b"x-keep") == Some(b"1".as_slice()));

    // HeaderMap::retain_with_flags
    let mut map = HeaderMap::new();
    map.append_sensitive(b"authorization", b"secret").unwrap();
    map.append(b"x-public", b"ok").unwrap();
    map.retain_with_flags(|_name, _val, sensitive| !sensitive);
    assert_eq!(map.len(), 1);
    assert!(map.get(b"authorization").is_none() && map.get(b"x-public") == Some(b"ok".as_slice()));

    // ConnectionPool::clear_origin
    let mut pool: ConnectionPool<u32> = ConnectionPool::new(PoolConfig::new());
    assert_eq!(pool.acquire(&origin, 100), Ok(AcquireOutcome::NeedNew));
    assert_eq!(pool.acquire(&origin, 100), Ok(AcquireOutcome::NeedNew));
    assert_eq!(pool.release(&origin, 7, 101), None);
    assert_eq!(pool.release(&origin, 8, 102), None);
    let evicted = pool.clear_origin(&origin);
    assert_eq!(evicted, alloc::vec![7, 8]);
    assert_eq!(pool.stats().total_idle, 0);
}

#[test]
fn untested_nostd_error_variants_and_public_codecs() {
    use marbhttp_header_secure::{
        cdn_cache::{CdnCacheControl, NoVarySearch},
        client_cert::{encode_client_cert_chain, ClientCert, ClientCertError},
        compression_dict::{AvailableDictionary, CompressionDictError, UseAsDictionary},
        cond::{
            encode_age, evaluate_preconditions, format_age_into, parse_age, parse_cache_control, parse_etag, parse_etag_list, parse_http_date, parse_retry_after, parse_vary, CondError, PreconditionResult, Preconditions,
        },
        content_disposition::{encode_rfc8187_utf8, ContentDispositionBuilder},
        early_data::EarlyDataError,
        http_sig::{HttpSigError, SignatureInput},
        media::{
            encode_content_encoding, encode_media_type, format_content_encoding_into, format_media_type_into, parse_accept_encoding, parse_content_encoding, parse_media_type, Accept, AcceptLanguage, ContentCoding,
            MediaError, MediaTypeBuildError, MediaTypeBuilder, OfferedMedia,
        },
        range::{coalesce_byte_ranges, parse_byte_ranges_into, parse_if_range, parse_range_header, resolve_byte_ranges, resolve_byte_ranges_coalesced, ByteRangeSpec, RangeError},
        redirect::RedirectError,
        server_timing::{ServerTiming, ServerTimingError},
        transcode::{allows_transcode, is_weak_etag, TranscodeEncoding, TranscodeError},
        unescape_quoted_to_sink,
        uri::{encode_query_pairs_checked, encode_query_pairs_slice, is_clean_path, normalize_path_norm, percent_decode_norm, PathNormError, QueryBuildError, SinkQueryBuilder},
        validate_request_headers_strict, walk_quoted_chunks,
        webtransport::{
            encode_wt_protocol, for_each_wt_protocol_raw, origins_match_tuple, validate_origin_allowlist, validate_origin_same_origin, webtransport_request_headers, webtransport_request_headers_with_protocols,
            webtransport_response_headers, webtransport_response_headers_with_protocol, WtProtocolError,
        },
        Header, SecureConfig, SecureError, SinkOverflow, SliceSink, Span, TrailerAllowlist, TrailerAllowlistError,
    };

    // SecureError: MalformedMethod, DuplicateTransferEncoding, TargetTooLarge
    let cfg = SecureConfig::default();
    let raw_m = b"B@D / HTTP/1.1\r\nHost: a.com\r\n\r\n";
    let h_host = [Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 5 } }];
    assert_eq!(validate_request_headers_strict(raw_m, &h_host, &cfg.with_allow_any_method(true), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })), Err(SecureError::MalformedMethod));
    let raw_te = b"Host: a.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n";
    let h_te = [
        Header { name: Span { off: 0, len: 4 }, value: Span { off: 6, len: 5 } },
        Header { name: Span { off: 13, len: 17 }, value: Span { off: 32, len: 7 } },
        Header { name: Span { off: 41, len: 17 }, value: Span { off: 60, len: 7 } },
    ];
    assert_eq!(validate_request_headers_strict(raw_te, &h_te, &cfg, None, 1, None), Err(SecureError::DuplicateTransferEncoding));
    let raw_t = b"GET /abcdefghij HTTP/1.0\r\n\r\n";
    assert_eq!(validate_request_headers_strict(raw_t, &[], &SecureConfig::new().with_max_target(4), Some(Span { off: 4, len: 11 }), 0, None), Err(SecureError::TargetTooLarge));

    // TrailerAllowlistError::MalformedName
    assert_eq!(TrailerAllowlist::from_trailer_header(b"Bad Name"), Err(TrailerAllowlistError::MalformedName));

    // ClientCert: decoded_len, encode_client_cert_chain, and all 4 ClientCertError variants
    let cert = ClientCert::parse(b":AQID:").unwrap();
    assert_eq!(cert.decoded_len(), 3);
    assert_eq!(ClientCert::parse(b""), Err(ClientCertError::Empty));
    assert_eq!(ClientCert::parse(b"not-byte-seq"), Err(ClientCertError::InvalidSyntax));
    assert_eq!(ClientCert::parse(b":AB==:"), Err(ClientCertError::InvalidSyntax));
    assert!(!format!("{}", ClientCertError::InvalidBase64).is_empty());
    let mut tiny = [0u8; 2];
    assert_eq!(encode_client_cert_chain(&[b"\x01\x02\x03"], &mut SliceSink::new(&mut tiny)), Err(ClientCertError::Overflow));
    assert_eq!(enc_with(64, |s| encode_client_cert_chain(&[b"\x01\x02", b"\x03"], s)), b":AQI=:, :Aw==:");

    // CompressionDictError: Empty, InvalidSyntax, InvalidValue, Overflow
    assert_eq!(AvailableDictionary::parse(b""), Err(CompressionDictError::Empty));
    assert_eq!(AvailableDictionary::parse(b":unclosed"), Err(CompressionDictError::InvalidSyntax));
    assert_eq!(AvailableDictionary::parse(b"not-bytes"), Err(CompressionDictError::InvalidValue));
    let dict = UseAsDictionary::parse(b"match=\"/app/*\"").unwrap();
    assert_eq!(dict.encode(&mut SliceSink::new(&mut [0u8; 2])), Err(CompressionDictError::Overflow));

    // EarlyDataError::Overflow, HttpSigError::{Empty, InvalidSyntax}, RedirectError::BufferTooSmall, ServerTimingError::InvalidName
    assert_eq!(EarlyDataError::from(SinkOverflow), EarlyDataError::Overflow);
    assert!(!format!("{}", EarlyDataError::Overflow).is_empty());
    assert_eq!(SignatureInput::parse(b""), Err(HttpSigError::Empty));
    assert_eq!(SignatureInput::parse(b"sig1=not-a-list"), Err(HttpSigError::InvalidSyntax));
    assert!(!format!("{}", RedirectError::BufferTooSmall).is_empty());
    assert_eq!(ServerTiming::parse(b";dur=1"), Err(ServerTimingError::InvalidName));

    // CdnCacheControl & NoVarySearch untested methods
    assert!(CdnCacheControl::is_cacheable_status(200) && !CdnCacheControl::is_cacheable_status(503));
    let cc = CdnCacheControl::parse(b"max-age=60").unwrap();
    assert!(cc.allows_storage(true) && !cc.is_only_if_cached_miss(false) && cc.only_if_cached_status(false).is_none());
    let nvs = NoVarySearch::parse(b"params=(\"utm_source\")").unwrap();
    assert_eq!(nvs.params_iter().count(), 1);
    assert!(nvs.ignores_param(b"utm_source") && !nvs.ignores_param(b"id"));
    let nvs_exc = NoVarySearch::parse(b"params, except=(\"id\")").unwrap();
    assert_eq!(nvs_exc.except_iter().count(), 1);
    assert!(nvs_exc.ignores_param(b"other") && !nvs_exc.ignores_param(b"id"));

    // ContentDisposition RFC 8187 helpers
    assert_eq!(enc_with(64, |s| encode_rfc8187_utf8("caf\u{e9}.txt", Some("fr"), s)), b"UTF-8'fr'caf%C3%A9.txt");
    let cd1 = ContentDispositionBuilder::attachment().filename_utf8("r\u{e9}sum\u{e9}.pdf");
    assert!(enc_with(128, |s| cd1.encode(s)).starts_with(b"attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf"));
    let cd2 = ContentDispositionBuilder::attachment().filename_utf8_with_lang("hi.txt", "en");
    assert_eq!(enc_with(128, |s| cd2.encode(s)), b"attachment; filename*=UTF-8'en'hi.txt");

    // Transcode no_std helpers & TranscodeError::InvalidHeaderValue / Overflow
    assert!(allows_transcode(None, Some(b"max-age=60")));
    assert!(!allows_transcode(Some(b"no-transform"), None));
    assert!(is_weak_etag(b"W/\"abc\"") && !is_weak_etag(b"\"abc\""));
    assert_eq!(TranscodeEncoding::parse_token(b"dcb"), Some(TranscodeEncoding::Dcb));
    assert_eq!(TranscodeEncoding::Dcb.as_header_value(), Some("dcb"));
    assert!(TranscodeEncoding::Dcb.is_dictionary_compressed() && !TranscodeEncoding::Gzip.is_dictionary_compressed());
    assert!(!format!("{}", TranscodeError::InvalidHeaderValue).is_empty());
    assert!(!format!("{}", TranscodeError::Overflow).is_empty());

    // WebTransport no_std APIs & WtProtocolError::{BufferTooSmall, InvalidHeaderValue}
    let mut wt_seen = 0usize;
    for_each_wt_protocol_raw(b"\"h3-wt\", \"chat\"", |_| {
        wt_seen += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(wt_seen, 2);
    assert_eq!(for_each_wt_protocol_raw(b"bad-token", |_| Ok(())), Err(WtProtocolError::InvalidHeaderValue));
    assert_eq!(encode_wt_protocol(b"chat", &mut SliceSink::new(&mut [0u8; 2])), Err(WtProtocolError::BufferTooSmall));
    assert_eq!(webtransport_request_headers(b"ex.com", b"/wt").len(), 5);
    assert_eq!(webtransport_request_headers_with_protocols(b"ex.com", b"/wt", b"\"p\"").len(), 6);
    assert_eq!(webtransport_response_headers().len(), 1);
    assert_eq!(webtransport_response_headers_with_protocol(b"\"p\"").len(), 2);
    assert!(origins_match_tuple(b"https", b"EX.COM", Some(443), b"https", b"ex.com", None));
    assert!(validate_origin_same_origin(Some(b"https://ex.com:443"), b"https", b"ex.com", None).is_ok());
    assert!(validate_origin_allowlist(Some(b"https://ex.com"), [b"https://ex.com".as_slice()].into_iter()).is_ok());

    // Cond codecs & all 6 CondError variants
    let dt = parse_http_date(b"Sun, 06 Nov 1994 08:49:37 GMT").unwrap();
    assert_eq!(parse_http_date(b"not-a-date"), Err(CondError::InvalidDate));
    let et = parse_etag(b"\"v1\"").unwrap();
    assert!(et.strong_eq(&et) && et.weak_eq(&parse_etag(b"W/\"v1\"").unwrap()));
    assert_eq!(parse_etag(b"unquoted"), Err(CondError::InvalidETag));
    assert_eq!(parse_etag_list(b"\"v1\", W/\"v2\"").count(), 2);
    let cc_cond = parse_cache_control(b"max-age=120").unwrap();
    assert_eq!(cc_cond.freshness_lifetime(false, None, None), Some(120));
    assert_eq!(cc_cond.remaining_ttl(false, None, None, 20), Some(100));
    assert_eq!(parse_cache_control(b"a=\"unclosed"), Err(CondError::InvalidCacheControl));
    assert!(parse_vary(b"Accept-Encoding").is_ok());
    assert_eq!(parse_vary(b"Bad Name"), Err(CondError::InvalidVary));
    assert_eq!(parse_age(b"42"), Ok(42));
    assert_eq!(parse_age(b"nope"), Err(CondError::InvalidAge));
    assert_eq!(enc_with(16, |s| encode_age(42, s)), b"42");
    let mut age_buf = [0u8; 8];
    assert_eq!(format_age_into(42, &mut age_buf), Some(2));
    assert!(parse_retry_after(b"120").is_ok());
    assert_eq!(parse_retry_after(b"bogus"), Err(CondError::InvalidRetryAfter));
    let pre = Preconditions {
        if_match: Some(b"\"v1\""),
        if_none_match: Some(b"\"v2\""),
        if_modified_since: Some(b"Sun, 06 Nov 1994 08:49:37 GMT"),
        if_unmodified_since: Some(b"Sun, 06 Nov 1994 08:49:37 GMT"),
        if_range: Some(b"\"v1\""),
        has_range: false,
    };
    assert_eq!(evaluate_preconditions(b"GET", &pre, Some(&et), Some(dt)), Ok(PreconditionResult::Proceed));

    // Media codecs, MediaError (all 7 variants), and MediaTypeBuildError (all 6 variants)
    let ae = parse_accept_encoding(b"br;q=1.0, gzip;q=0.5, *;q=0.1").unwrap();
    assert!(ae.accepts_identity());
    assert_eq!(ae.coding_weight(ContentCoding::Br), 1000);
    assert_eq!(ae.wildcard_weight(), 100);
    assert_eq!(ae.rejected_bits(), 0);
    let ce = parse_content_encoding(b"gzip, br").unwrap();
    assert!(ce.contains_coding(ContentCoding::Gzip));
    assert_eq!(enc_with(32, |s| encode_content_encoding(&[ContentCoding::Gzip, ContentCoding::Br], s)), b"gzip, br");
    assert_eq!(format_content_encoding_into(&[ContentCoding::Br], &mut [0u8; 8]), Some(2));
    let mt = parse_media_type(b"text/html; charset=\"utf-8\"").unwrap();
    assert!(mt.is_type(b"text", b"html"));
    let mut unesc = [0u8; 16];
    assert_eq!(mt.param_unescaped(b"charset", &mut unesc), Some(b"utf-8".as_slice()));
    assert_eq!(enc_with(64, |s| encode_media_type(b"text", b"plain", &[(b"charset".as_slice(), b"utf-8".as_slice())], s)), b"text/plain; charset=utf-8");
    assert_eq!(format_media_type_into(b"text", b"plain", &[], &mut [0u8; 16]), Ok(10));
    let acc = Accept::parse(b"text/html;q=0.9, */*;q=0.1").unwrap();
    let offered = OfferedMedia::new(&[b"text/html", b"application/json"]);
    assert_eq!(acc.negotiate_offered(&offered), Some(b"text/html".as_slice()));
    let mut acc_it = acc.iter();
    assert!(acc_it.next().unwrap().specificity() > acc_it.next().unwrap().specificity());
    assert_eq!(parse_accept_encoding(b"bad/coding"), Err(MediaError::InvalidAcceptEncoding));
    assert_eq!(parse_accept_encoding(b"gzip;q=2.0"), Err(MediaError::InvalidWeight));
    assert_eq!(parse_media_type(b"not-a-media-type"), Err(MediaError::InvalidMediaType));
    assert_eq!(parse_media_type(b"text/plain; badparam"), Err(MediaError::InvalidParameter));
    assert_eq!(Accept::parse(b"not-a-range"), Err(MediaError::InvalidAccept));
    assert_eq!(AcceptLanguage::parse(b"bad/lang"), Err(MediaError::InvalidAcceptLanguage));
    assert_eq!(parse_content_encoding(b"bad/coding"), Err(MediaError::InvalidContentEncoding));
    let mut mb_buf = [0u8; 64];
    assert_eq!(MediaTypeBuilder::new(b"bad type", b"html", &mut SliceSink::new(&mut mb_buf)).unwrap_err(), MediaTypeBuildError::InvalidType);
    assert_eq!(MediaTypeBuilder::new(b"text", b"bad sub", &mut SliceSink::new(&mut mb_buf)).unwrap_err(), MediaTypeBuildError::InvalidSubtype);
    {
        let mut msink = SliceSink::new(&mut mb_buf);
        let mut mb = MediaTypeBuilder::new(b"text", b"html", &mut msink).unwrap();
        assert_eq!(mb.param(b"bad name", b"v").unwrap_err(), MediaTypeBuildError::InvalidParamName);
        assert_eq!(mb.param(b"k", b"bad\x01val").unwrap_err(), MediaTypeBuildError::ControlChar);
    }
    assert_eq!(MediaTypeBuilder::new(b"text", b"html", &mut SliceSink::new(&mut [0u8; 2])).unwrap_err(), MediaTypeBuildError::BufferTooSmall);
    assert!(!format!("{}", MediaTypeBuildError::InvalidUtf8).is_empty());

    // Range codecs & RangeError::{InvalidSyntax, Overflow, Empty}
    let mut rspecs = [ByteRangeSpec::From(0); 4];
    let rn = parse_byte_ranges_into(b"bytes=0-9, 5-15", &mut rspecs).unwrap();
    assert_eq!(rn, 2);
    assert_eq!(parse_range_header(b"bytes=0-9").unwrap().count(), 1);
    let mut resolved = [marbhttp_header_secure::ResolvedByteRange { start: 0, end: 0 }; 4];
    let rcnt = resolve_byte_ranges(&rspecs[..rn], 100, &mut resolved).unwrap();
    assert_eq!(coalesce_byte_ranges(&mut resolved[..rcnt]), 1);
    assert_eq!(resolve_byte_ranges_coalesced(&rspecs[..rn], 100, 4, &mut resolved).unwrap(), 1);
    assert!(parse_if_range(b"\"etag\"").is_ok());
    assert_eq!(parse_byte_ranges_into(b"bytes=", &mut rspecs), Err(RangeError::Empty));
    assert_eq!(parse_byte_ranges_into(b"bytes=abc", &mut rspecs), Err(RangeError::InvalidSyntax));
    assert_eq!(parse_byte_ranges_into(b"bytes=99999999999999999999999-", &mut rspecs), Err(RangeError::Overflow));

    // URI helpers, PathNormError (all 7 variants), QueryBuildError (both variants), and quoted-string helpers
    assert!(is_clean_path(b"/a/b") && !is_clean_path(b"/a/../b"));
    let mut norm_buf = [0u8; 32];
    assert!(normalize_path_norm(b"/a/./b", &mut norm_buf).is_ok());
    assert!(percent_decode_norm(b"a%20b", &mut norm_buf).is_ok());
    assert_eq!(normalize_path_norm(b"", &mut norm_buf), Err(PathNormError::Empty));
    assert_eq!(normalize_path_norm(b"no-slash", &mut norm_buf), Err(PathNormError::InvalidPath));
    assert_eq!(normalize_path_norm(b"/%ZZ", &mut norm_buf), Err(PathNormError::InvalidPercentEncoding));
    assert_eq!(normalize_path_norm(b"/a%00b", &mut norm_buf), Err(PathNormError::EmbeddedNul));
    assert_eq!(normalize_path_norm(b"/a/./b/c", &mut [0u8; 2]), Err(PathNormError::BufferTooSmall));
    assert_eq!(normalize_path_norm(b"/../escape", &mut norm_buf), Err(PathNormError::PathTraversal));
    let mut deep = [b"/a".as_slice(); 260].concat();
    deep.extend_from_slice(b"/./b");
    let mut deep_buf = [0u8; 1024];
    assert_eq!(normalize_path_norm(&deep, &mut deep_buf), Err(PathNormError::PathTooDeep));
    let mut qbuf = [0u8; 32];
    assert_eq!(encode_query_pairs_slice(&[(b"a", b"1")], &mut qbuf).unwrap(), "a=1");
    assert_eq!(enc_with(32, |s| encode_query_pairs_checked(&[(b"a", b"1")], s)), b"a=1");
    let mut qsink = SliceSink::new(&mut qbuf);
    let mut qb = SinkQueryBuilder::with_leading_question_mark(&mut qsink);
    qb.append_pair(b"k", b"v").unwrap();
    assert_eq!(qb.finish(), 4);
    assert_eq!(encode_query_pairs_checked(&[(b"a\x00", b"1")], &mut SliceSink::new(&mut qbuf)), Err(QueryBuildError::ControlChar));
    assert_eq!(encode_query_pairs_checked(&[(b"abc", b"def")], &mut SliceSink::new(&mut [0u8; 2])), Err(QueryBuildError::BufferTooSmall));

    let mut q_chunks = 0usize;
    walk_quoted_chunks::<true, u8>(
        b"a\\\"b",
        |_| false,
        1,
        2,
        |_| {
            q_chunks += 1;
            Ok(())
        },
    )
    .unwrap();
    assert!(q_chunks >= 2);
    assert_eq!(enc_with(16, |s| unescape_quoted_to_sink::<_, SinkOverflow>(b"a\\\"b", |_| false, SinkOverflow, SinkOverflow, s)), b"a\"b");
}

#[cfg(feature = "alloc")]
#[test]
fn untested_alloc_public_apis_and_error_variants() {
    use marbhttp_header_secure::{
        cache::{is_cacheable_method, is_heuristically_cacheable_status, is_understood_status, vary_matches, CacheOptions, CachePolicy, CacheRequest, CacheResponse},
        client_cert::ClientCert,
        media::encode_media_type_string,
        transcode::{apply_response_transcode, strip_range_for_transcode, weaken_etag_header, TranscodeEncoding, TranscodeError, TranscodeMode},
        uri::encode_query_pairs_string,
        webtransport::{decode_wt_protocol, parse_wt_available_protocols},
        HeaderMap, OriginKey,
    };

    // OriginKey::as_ref_key / OriginKeyRef::to_owned_key
    let ok = OriginKey::new(b"https", b"cdn.example", 443);
    assert_eq!(ok.as_ref_key().to_owned_key(), ok);

    // ClientCert::decode_der
    assert_eq!(ClientCert::parse(b":AQID:").unwrap().decode_der(), Ok(vec![1, 2, 3]));

    // WebTransport alloc APIs
    assert_eq!(parse_wt_available_protocols(b"\"h3\", \"chat\"").unwrap(), vec![b"h3".to_vec(), b"chat".to_vec()]);
    assert_eq!(decode_wt_protocol(b"\"chat\"").unwrap(), b"chat".to_vec());

    // Media & URI alloc helpers
    assert_eq!(encode_media_type_string(b"text", b"plain", &[(b"charset".as_slice(), b"utf-8".as_slice())]).unwrap(), "text/plain; charset=utf-8");
    assert_eq!(encode_query_pairs_string(&[(b"a", b"1"), (b"b", b"2")]).unwrap(), "a=1&b=2");

    // Transcode alloc APIs + TranscodeError::NoTransformForbidden
    assert_eq!(weaken_etag_header(b"\"abc\"").unwrap(), b"W/\"abc\"".to_vec());
    let mut req_h = HeaderMap::new();
    req_h.append(b"range", b"bytes=0-10").unwrap();
    req_h.append(b"if-range", b"\"abc\"").unwrap();
    strip_range_for_transcode(&mut req_h);
    assert!(req_h.get(b"range").is_none() && req_h.get(b"if-range").is_none());

    let mut resp_h = HeaderMap::new();
    resp_h.append(b"cache-control", b"no-transform").unwrap();
    assert_eq!(apply_response_transcode(&mut resp_h, None, Some(b"gzip"), None, TranscodeMode::RepresentationChange), Err(TranscodeError::NoTransformForbidden));
    let mut resp_ok = HeaderMap::new();
    resp_ok.append(b"etag", b"\"abc\"").unwrap();
    apply_response_transcode(&mut resp_ok, None, Some(b"gzip"), Some(128), TranscodeMode::RepresentationChange).unwrap();
    assert_eq!(resp_ok.get(b"etag"), Some(b"W/\"abc\"".as_slice()));
    assert_eq!(TranscodeEncoding::Gzip.as_header_value(), Some("gzip"));

    // CachePolicy core public methods in marbhttp-header-secure
    let opts = CacheOptions::default().with_shared(true).with_heuristic_percent(10).with_heuristic_max_age(3600).with_max_stored_bytes(1024);
    assert!(is_cacheable_method(b"GET") && is_understood_status(200) && is_heuristically_cacheable_status(200));
    let req_hdrs: [(&[u8], &[u8]); 1] = [(b"accept-encoding", b"gzip")];
    let resp_hdrs: [(&[u8], &[u8]); 4] =
        [(b"cache-control", b"public, max-age=60, immutable, stale-if-error=30"), (b"etag", b"\"v1\""), (b"last-modified", b"Sun, 06 Nov 1994 08:49:37 GMT"), (b"vary", b"Accept-Encoding")];
    let req = CacheRequest::new(b"GET", b"https://ex.com/a", &req_hdrs);
    let resp = CacheResponse::new(200, &resp_hdrs);
    let pol = CachePolicy::with_options(&req, &resp, opts, 1_000, 1_000);
    assert!(pol.is_storable() && pol.is_immutable() && pol.can_revalidate() && !pol.vary_any());
    assert!(vary_matches(&[b"accept-encoding"], &req_hdrs, &req_hdrs) && pol.matches_request(&req));
    assert_eq!(pol.freshness_lifetime(), 60);
    assert_eq!(pol.time_to_live(1_010), 50);
    assert!(pol.satisfies_without_revalidation(&req, 1_010));
    assert!(pol.satisfies_on_error(&req, 1_070));
    assert!(pol.last_modified().is_some());
    assert_eq!(pol.response_cache_control().max_age, Some(60));
    let reval_hdrs = pol.revalidation_headers();
    assert_eq!(reval_hdrs.if_none_match(), Some(b"\"v1\"".as_slice()));
    assert!(reval_hdrs.if_modified_since().is_some() && reval_hdrs.if_modified_since_str().is_some());
    let reval_resp = CacheResponse::new(304, &[(b"cache-control", b"public, max-age=120")]);
    let pol2 = pol.revalidated_policy(&req, &reval_resp, 1_060);
    assert_eq!(pol2.policy.freshness_lifetime(), 120);
    let pol3 = pol.revalidated_policy_at(&req, &reval_resp, 1_055, 1_060);
    assert_eq!(pol3.policy.freshness_lifetime(), 120);
}
