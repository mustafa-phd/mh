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
    assert_eq!(bad_entry.encode(&mut SliceSink::new(&mut [0u8; 64])), Err(AltSvcError::InvalidProtocol));

    // DigestError::Sfv and DigestError::Overflow
    assert_eq!(ContentDigest::parse(b"BAD_KEY=:AAAA:"), Err(DigestError::Sfv(SfvError::InvalidKey)));
    assert_eq!(WantContentDigest::parse(b"BAD_KEY=5"), Err(DigestError::Sfv(SfvError::InvalidKey)));
    assert_eq!(encode_digests(&[DigestEntry { algorithm: b"BAD_KEY", value: b"AAAA" }], &mut SliceSink::new(&mut [0u8; 64])), Err(DigestError::Sfv(SfvError::InvalidKey)));
    assert_eq!(encode_digests(&[DigestEntry { algorithm: b"sha-256", value: b"AAAA" }], &mut SliceSink::new(&mut [0u8; 4])), Err(DigestError::Overflow));
    assert_eq!(encode_want_digests(&[DigestPreference { algorithm: b"sha-256", weight: 5 }], &mut SliceSink::new(&mut [0u8; 4])), Err(DigestError::Overflow));

    // TraceContextError::Empty, InvalidDelimiter, Overflow
    assert_eq!(Traceparent::parse(b""), Err(TraceContextError::Empty));
    assert_eq!(Traceparent::parse(b"   \t  "), Err(TraceContextError::Empty));
    assert_eq!(Traceparent::parse(b"00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"), Err(TraceContextError::InvalidDelimiter));
    assert_eq!(Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736_00f067aa0ba902b7-01"), Err(TraceContextError::InvalidDelimiter));
    assert_eq!(Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7_01"), Err(TraceContextError::InvalidDelimiter));

    let tp = Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap();
    assert_eq!(tp.encode(&mut SliceSink::new(&mut [0u8; 16])), Err(TraceContextError::Overflow));
    let ts = Tracestate::parse(b"vendor1=val1, vendor2=val2").unwrap();
    assert_eq!(ts.encode(&mut SliceSink::new(&mut [0u8; 4])), Err(TraceContextError::Overflow));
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

    let mut buf = [0u8; 64];
    let mut sink = SliceSink::new(&mut buf);
    u.encode(&mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"\"cache\", \"cookies\", \"clientHints\"");
    assert_eq!(ClearSiteData::parse(sink.as_slice()), Ok(u));

    let all_u = u.union(ClearSiteData::ALL);
    let mut sink2 = SliceSink::new(&mut buf);
    all_u.encode(&mut sink2).unwrap();
    assert_eq!(sink2.as_slice(), b"\"*\"");

    // HardenedResponseHeaders::write_http1_headers with ClearSiteData + overflow atomicity
    let h = HardenedResponseHeaders::helmet_defaults().with_clear_site_data(Some(u));
    let mut out = [0u8; 512];
    let mut s = SliceSink::new(&mut out);
    let n = h.write_http1_headers(&mut s).unwrap();
    assert_eq!(n, s.len());
    assert!(core::str::from_utf8(s.as_slice()).unwrap().contains("clear-site-data: \"cache\", \"cookies\", \"clientHints\"\r\n"));

    let mut tiny = [0u8; 8];
    let mut tiny_sink = SliceSink::new(&mut tiny);
    assert_eq!(h.write_http1_headers(&mut tiny_sink), Err(SinkOverflow));
    assert_eq!(tiny_sink.len(), 0);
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
    let mut rt_buf = [0u8; 256];
    let mut rt_sink = SliceSink::new(&mut rt_buf);
    assert_eq!(ro.encode(&mut rt_sink), Ok(written));
    assert_eq!(rt_sink.as_slice(), sink.as_slice());

    let mut def_buf = [0u8; 256];
    let mut def_sink = SliceSink::new(&mut def_buf);
    let def_n = encode_default_policy(&mut def_sink).unwrap();
    assert_eq!(def_n, def_sink.len());
    assert!(ContentSecurityPolicy::parse(def_sink.as_slice()).is_ok());

    let mut tiny = [0u8; 4];
    assert_eq!(encode_default_policy(&mut SliceSink::new(&mut tiny)), Err(CspError::Overflow));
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

        let mut enc_sink_buf = [0u8; 200];
        let mut enc_sink = SliceSink::new(&mut enc_sink_buf);
        assert_eq!(encode_url_nopad_into_sink(src, &mut enc_sink), Ok(el));
        assert_eq!(enc_sink.as_slice(), &enc[..el]);

        let mut dec_sink_buf = [0u8; 128];
        let mut dec_sink = SliceSink::new(&mut dec_sink_buf);
        assert_eq!(decode_url_nopad_into_sink(&enc[..el], &mut dec_sink, SinkOverflow), Ok(len));
        assert_eq!(dec_sink.as_slice(), src);
    }

    // Overflow & invalid input checks for url_nopad sinks
    assert_eq!(encode_url_nopad_into_sink(b"hello", &mut SliceSink::new(&mut [0u8; 2])), Err(SinkOverflow));
    assert_eq!(decode_url_nopad_into_sink(b"a", &mut SliceSink::new(&mut [0u8; 16]), SinkOverflow), Err(SinkOverflow));
    assert_eq!(decode_url_nopad_into_sink(b"!!!!", &mut SliceSink::new(&mut [0u8; 16]), SinkOverflow), Err(SinkOverflow));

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
    let mut hdr_buf = [0u8; 256];
    let mut hdr_sink = SliceSink::new(&mut hdr_buf);
    let n = jar.write_cookie_header_in_context(b"app.example", b"/", true, now, ctx_a.with_http_api(false), &mut hdr_sink).unwrap();
    assert_eq!(n, hdr_sink.len());
    let hdr_str = core::str::from_utf8(hdr_sink.as_slice()).unwrap();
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
    use marbhttp_header_secure::{KnownHeader, SliceSink, TrailerAllowlist, TrailerAllowlistError};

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
    let mut sig_buf = [0u8; 64];
    let n = encode_signature_b64(b"sig1", b"AAAA", &mut SliceSink::new(&mut sig_buf)).unwrap();
    assert_eq!(&sig_buf[..n], b"sig1=:AAAA:");
    assert_eq!(encode_signature_b64(b"BAD!", b"AAAA", &mut SliceSink::new(&mut sig_buf)), Err(HttpSigError::InvalidLabel));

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
    use marbhttp_header_secure::{HeaderMap, OriginKey, RequestHead, SliceSink};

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
    let mut cbuf = [0u8; 64];
    let clen = jar.write_cookie_header_at(b"example.com", b"/app", true, now, &mut SliceSink::new(&mut cbuf)).unwrap();
    assert_eq!(&cbuf[..clen], b"sid=xyz");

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
