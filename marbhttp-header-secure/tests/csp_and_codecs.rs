use marbhttp_header_secure::{
    altsvc::{encode_entries, AltSvc, AltSvcEntry, AltSvcError},
    csp::{encode_default_policy, ContentSecurityPolicy, ContentSecurityPolicyReportOnly, CspBuilder, CspDirective, CspError, CspHashAlgorithm, CspKeyword, CspSource},
    decode_combined,
    digest::{encode_digests, encode_want_digests, ContentDigest, DigestEntry, DigestError, DigestPreference, ReprDigest, WantContentDigest, WantReprDigest},
    trace_context::{TraceContextError, Traceparent, Tracestate},
    ByteSink, Header, HeaderIndex, KnownHeader, SliceSink, Span, TypedHeader, TypedHeaderName,
};

#[test]
fn csp_directive_classification_and_parsing() {
    assert_eq!(KnownHeader::COUNT, 70);
    assert_eq!(core::mem::size_of::<HeaderIndex>(), 80);

    let all_dirs = [
        (b"base-uri".as_slice(), CspDirective::BaseUri),
        (b"block-all-mixed-content", CspDirective::BlockAllMixedContent),
        (b"child-src", CspDirective::ChildSrc),
        (b"connect-src", CspDirective::ConnectSrc),
        (b"default-src", CspDirective::DefaultSrc),
        (b"fenced-frame-src", CspDirective::FencedFrameSrc),
        (b"font-src", CspDirective::FontSrc),
        (b"form-action", CspDirective::FormAction),
        (b"frame-ancestors", CspDirective::FrameAncestors),
        (b"frame-src", CspDirective::FrameSrc),
        (b"img-src", CspDirective::ImgSrc),
        (b"manifest-src", CspDirective::ManifestSrc),
        (b"media-src", CspDirective::MediaSrc),
        (b"navigate-to", CspDirective::NavigateTo),
        (b"object-src", CspDirective::ObjectSrc),
        (b"prefetch-src", CspDirective::PrefetchSrc),
        (b"report-to", CspDirective::ReportTo),
        (b"report-uri", CspDirective::ReportUri),
        (b"require-trusted-types-for", CspDirective::RequireTrustedTypesFor),
        (b"sandbox", CspDirective::Sandbox),
        (b"script-src", CspDirective::ScriptSrc),
        (b"script-src-attr", CspDirective::ScriptSrcAttr),
        (b"script-src-elem", CspDirective::ScriptSrcElem),
        (b"style-src", CspDirective::StyleSrc),
        (b"style-src-attr", CspDirective::StyleSrcAttr),
        (b"style-src-elem", CspDirective::StyleSrcElem),
        (b"trusted-types", CspDirective::TrustedTypes),
        (b"upgrade-insecure-requests", CspDirective::UpgradeInsecureRequests),
        (b"worker-src", CspDirective::WorkerSrc),
    ];
    for (wire, dir) in all_dirs {
        assert_eq!(CspDirective::from_bytes(wire), Some(dir));
        assert_eq!(dir.as_bytes(), wire);
    }
    assert_eq!(CspDirective::from_bytes(b"SCRIPT-SRC"), Some(CspDirective::ScriptSrc));
    assert_eq!(CspDirective::from_bytes(b"x-custom-dir"), None);

    // First-directive-wins & multi-policy comma list
    let csp = ContentSecurityPolicy::parse(b"default-src 'self'; script-src 'none'; script-src 'unsafe-inline'; ; upgrade-insecure-requests, img-src https: data:").unwrap();
    assert_eq!(csp.get(CspDirective::ScriptSrc).unwrap().value, b"'none'");
    assert_eq!(csp.get_name(b"DEFAULT-SRC").unwrap().value, b"'self'");
    assert_eq!(csp.get(CspDirective::UpgradeInsecureRequests).unwrap().value, b"");
    let mut policies = csp.policies();
    let p1 = policies.next().unwrap();
    let p2 = policies.next().unwrap();
    assert!(policies.next().is_none());
    assert_eq!(p1.get(CspDirective::DefaultSrc).unwrap().value, b"'self'");
    assert_eq!(p2.get(CspDirective::ImgSrc).unwrap().sources().count(), 2);

    // Report-Only wrapper
    let ro = ContentSecurityPolicyReportOnly::decode(b"default-src 'none'; report-to csp-endpoint").unwrap();
    assert_eq!(ContentSecurityPolicy::NAME, TypedHeaderName::Custom(b"content-security-policy"));
    assert_eq!(ContentSecurityPolicyReportOnly::NAME, TypedHeaderName::Custom(b"content-security-policy-report-only"));
    assert_eq!(ro.get(CspDirective::ReportTo).unwrap().value, b"csp-endpoint");

    // Rejections
    assert_eq!(ContentSecurityPolicy::parse(b""), Err(CspError::Empty));
    assert_eq!(ContentSecurityPolicy::parse(b"   ;  "), Err(CspError::Empty));
    assert_eq!(ContentSecurityPolicy::parse(b"default-src 'self', "), Err(CspError::Empty));
    assert_eq!(ContentSecurityPolicy::parse(b"default-src 'self'\r\nX-Evil: 1"), Err(CspError::InvalidControlByte));
    assert_eq!(ContentSecurityPolicy::parse(b"default-src 'self'\0"), Err(CspError::InvalidControlByte));
    assert_eq!(ContentSecurityPolicy::parse(b"default-src \x80"), Err(CspError::InvalidControlByte));
    assert_eq!(ContentSecurityPolicy::parse(b"bad_name 'self'"), Err(CspError::InvalidDirectiveName));
}

#[test]
fn csp_builder_injection_guards_and_atomicity() {
    let mut buf = [0u8; 256];
    let mut sink = SliceSink::new(&mut buf);
    let mut b = CspBuilder::new(&mut sink);
    b.directive(CspDirective::DefaultSrc, &[CspKeyword::Self_.into()]).unwrap();
    b.directive_nonce(CspDirective::ScriptSrc, &[CspKeyword::StrictDynamic.into()], b"YWJjZGVmMTIzNDU2").unwrap();
    b.directive_hash(CspDirective::StyleSrc, &[CspKeyword::Self_.into()], CspHashAlgorithm::Sha256, b"47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=").unwrap();
    b.flag(CspDirective::UpgradeInsecureRequests).unwrap();
    let written = b.finish().unwrap();
    let parsed = ContentSecurityPolicy::parse(&sink.as_slice()[..written]).unwrap();
    assert_eq!(parsed.get(CspDirective::DefaultSrc).unwrap().value, b"'self'");
    assert_eq!(parsed.get(CspDirective::ScriptSrc).unwrap().value, b"'strict-dynamic' 'nonce-YWJjZGVmMTIzNDU2'");

    // Injection attempts must fail and leave sink untouched
    let before = sink.len();
    {
        let mut b2 = CspBuilder::new(&mut sink);
        assert_eq!(b2.directive_name(b"bad;name", &[CspKeyword::Self_.into()]).unwrap_err(), CspError::InvalidDirectiveName);
        assert_eq!(b2.directive(CspDirective::ImgSrc, &[CspSource::Raw(b"https:; script-src 'unsafe-inline'")]).unwrap_err(), CspError::InvalidSource);
        assert_eq!(b2.directive(CspDirective::ImgSrc, &[CspSource::Raw(b"https:, evil")]).unwrap_err(), CspError::InvalidSource);
        assert_eq!(b2.directive(CspDirective::ImgSrc, &[CspSource::Raw(b"https:\r\nX-Inject: 1")]).unwrap_err(), CspError::InvalidControlByte);
        assert_eq!(b2.directive_nonce(CspDirective::ScriptSrc, &[], b"abc;def").unwrap_err(), CspError::InvalidSource);
        assert_eq!(b2.directive_nonce(CspDirective::ScriptSrc, &[], b"abc\ndef").unwrap_err(), CspError::InvalidControlByte);
    }
    assert_eq!(sink.len(), before);

    // Overflow atomicity
    let mut tiny = [0u8; 8];
    let mut tsink = SliceSink::new(&mut tiny);
    assert_eq!(encode_default_policy(&mut tsink), Err(CspError::Overflow));
    assert_eq!(tsink.len(), 0);

    // Default helmet-compatible strict policy
    let mut def_buf = [0u8; 320];
    let mut dsink = SliceSink::new(&mut def_buf);
    let n = encode_default_policy(&mut dsink).unwrap();
    let def_csp = ContentSecurityPolicy::parse(&dsink.as_slice()[..n]).unwrap();
    assert_eq!(def_csp.get(CspDirective::ObjectSrc).unwrap().value, b"'none'");
    assert_eq!(def_csp.get(CspDirective::FrameAncestors).unwrap().value, b"'self'");
}

#[test]
fn altsvc_rfc7838_parse_encode_and_typed_header() {
    assert_eq!(AltSvc::NAME, TypedHeaderName::Known(KnownHeader::AltSvc));

    let clear = AltSvc::parse(b" clear ").unwrap();
    assert!(clear.is_clear());
    assert!(clear.iter().next().is_none());

    let multi = AltSvc::parse(b"h3=\":443\"; ma=2592000; persist=1, h3-29=\"alt.example.com:8443\"; ma=3600, h2=\"[::1]:443\"; foo=\"bar\"").unwrap();
    assert!(!multi.is_clear());
    let mut it = multi.iter();
    let e0 = it.next().unwrap();
    assert_eq!((e0.protocol_id, e0.host, e0.port, e0.max_age, e0.persist), (b"h3".as_slice(), None, 443, Some(2_592_000), true));
    let e1 = it.next().unwrap();
    assert_eq!((e1.protocol_id, e1.host, e1.port, e1.max_age, e1.persist), (b"h3-29".as_slice(), Some(b"alt.example.com".as_slice()), 8443, Some(3600), false));
    let e2 = it.next().unwrap();
    assert_eq!((e2.protocol_id, e2.host, e2.port, e2.max_age, e2.persist), (b"h2".as_slice(), Some(b"[::1]".as_slice()), 443, None, false));
    assert!(it.next().is_none());

    // Encode + round-trip + overflow atomicity
    let mut buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut buf);
    let entries = [AltSvcEntry::new(b"h3", None, 443).with_max_age(86_400).with_persist(true), AltSvcEntry::new(b"h2", Some(b"cdn.example.com"), 8443)];
    encode_entries(&entries, &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"h3=\":443\"; ma=86400; persist=1, h2=\"cdn.example.com:8443\"");
    assert!(AltSvc::parse(sink.as_slice()).is_ok());

    let mut tiny = [0u8; 6];
    let mut tsink = SliceSink::new(&mut tiny);
    assert_eq!(encode_entries(&entries, &mut tsink), Err(AltSvcError::Overflow));
    assert_eq!(tsink.len(), 0);

    // Rejections
    assert_eq!(AltSvc::parse(b""), Err(AltSvcError::Empty));
    assert_eq!(AltSvc::parse(b"CLEAR"), Err(AltSvcError::InvalidSyntax));
    assert_eq!(AltSvc::parse(b"h3=:443"), Err(AltSvcError::InvalidAuthority));
    assert_eq!(AltSvc::parse(b"h3=\"example.com\""), Err(AltSvcError::InvalidAuthority));
    assert_eq!(AltSvc::parse(b"h3=\":99999\""), Err(AltSvcError::InvalidAuthority));
    assert_eq!(AltSvc::parse(b"h3=\":443\"; ma=abc"), Err(AltSvcError::InvalidParameter));
    assert_eq!(AltSvc::parse(b"h3=\":443\","), Err(AltSvcError::InvalidSyntax));

    // O(1) HeaderIndex lookup via KnownHeader::AltSvc
    let raw = b"Alt-Svc: h3=\":443\"; ma=60\r\n";
    let hdrs = [Header { name: Span { off: 0, len: 7 }, value: Span { off: 9, len: 16 } }];
    let idx = HeaderIndex::from_headers(raw, &hdrs);
    let parsed = idx.typed_try_get::<AltSvc>(raw, &hdrs).unwrap().unwrap();
    assert_eq!(parsed.iter().next().unwrap().port, 443);
}

#[test]
fn digest_rfc9530_parse_encode_and_validation() {
    assert_eq!(ContentDigest::NAME, TypedHeaderName::Custom(b"content-digest"));
    assert_eq!(ReprDigest::NAME, TypedHeaderName::Custom(b"repr-digest"));
    assert_eq!(WantContentDigest::NAME, TypedHeaderName::Custom(b"want-content-digest"));
    assert_eq!(WantReprDigest::NAME, TypedHeaderName::Custom(b"want-repr-digest"));

    let cd = ContentDigest::parse(b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:, sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:").unwrap();
    assert_eq!(cd.get(b"sha-256"), Some(b"X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=".as_slice()));
    assert_eq!(cd.iter().count(), 2);

    let rd = ReprDigest::parse(b"sha-256=:AAAA:, sha-256=:BBBB:").unwrap();
    assert_eq!(rd.get(b"sha-256"), Some(b"BBBB".as_slice()));

    let wcd = WantContentDigest::parse(b"sha-512=3, sha-256=10, md5=0").unwrap();
    assert_eq!((wcd.get(b"sha-512"), wcd.get(b"sha-256"), wcd.get(b"md5")), (Some(3), Some(10), Some(0)));
    let wrd = WantReprDigest::parse(b"sha-256=5").unwrap();
    assert_eq!(wrd.get(b"sha-256"), Some(5));

    // Rejections
    assert_eq!(ContentDigest::parse(b""), Err(DigestError::Empty));
    assert_eq!(ContentDigest::parse(b"sha-256=\"not-a-byte-seq\""), Err(DigestError::InvalidDigestValue));
    assert_eq!(ContentDigest::parse(b"sha-256=(:AAAA:)"), Err(DigestError::InvalidDigestValue));
    assert_eq!(WantContentDigest::parse(b""), Err(DigestError::Empty));
    assert_eq!(WantContentDigest::parse(b"sha-256=11"), Err(DigestError::InvalidPreference));
    assert_eq!(WantContentDigest::parse(b"sha-256=-1"), Err(DigestError::InvalidPreference));
    assert_eq!(WantContentDigest::parse(b"sha-256=:AAAA:"), Err(DigestError::InvalidPreference));

    // Encode + overflow rollback
    let mut buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut buf);
    encode_digests(&[DigestEntry { algorithm: b"sha-256", value: b"AAAA" }], &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"sha-256=:AAAA:");

    let mut wbuf = [0u8; 64];
    let mut wsink = SliceSink::new(&mut wbuf);
    encode_want_digests(&[DigestPreference { algorithm: b"sha-256", weight: 10 }, DigestPreference { algorithm: b"sha-512", weight: 3 }], &mut wsink).unwrap();
    assert_eq!(wsink.as_slice(), b"sha-256=10, sha-512=3");
    assert_eq!(encode_want_digests(&[DigestPreference { algorithm: b"sha-256", weight: 11 }], &mut wsink), Err(DigestError::InvalidPreference));
    assert_eq!(wsink.as_slice(), b"sha-256=10, sha-512=3");
}

#[test]
fn trace_context_w3c_parse_combine_and_encode() {
    assert_eq!(Traceparent::NAME, TypedHeaderName::Custom(b"traceparent"));
    assert_eq!(Tracestate::NAME, TypedHeaderName::Custom(b"tracestate"));

    let raw = b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let tp = Traceparent::parse(raw).unwrap();
    assert_eq!(tp.version, 0);
    assert!(tp.is_sampled());
    let mut fixed = [0u8; 55];
    assert_eq!(tp.format_into(&mut fixed), raw);
    let updated = tp.with_parent_id([1, 2, 3, 4, 5, 6, 7, 8]).with_sampled(false);
    assert!(!updated.is_sampled());
    let mut buf = [0u8; 64];
    let mut sink = SliceSink::new(&mut buf);
    updated.encode(&mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"00-4bf92f3577b34da6a3ce929d0e0e4736-0102030405060708-00");

    // Future version with trailing extension allowed
    let tp_v1 = Traceparent::parse(b"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra").unwrap();
    assert_eq!(tp_v1.version, 1);

    // Rejections: version ff, zero trace-id, zero parent-id, uppercase hex, wrong len
    assert_eq!(Traceparent::parse(b"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"), Err(TraceContextError::UnsupportedVersion));
    assert_eq!(Traceparent::parse(b"00-00000000000000000000000000000000-00f067aa0ba902b7-01"), Err(TraceContextError::ZeroTraceId));
    assert_eq!(Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"), Err(TraceContextError::ZeroParentId));
    assert_eq!(Traceparent::parse(b"00-4BF92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"), Err(TraceContextError::InvalidHex));
    assert_eq!(Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra"), Err(TraceContextError::InvalidLength));
    assert_eq!(Traceparent::parse(b"00-short"), Err(TraceContextError::InvalidLength));

    // Tracestate parsing, multi-tenant keys, and RFC 9110 §5.3 multi-header combination
    let combined = decode_combined::<Tracestate>([b"rojo=00f067aa0ba902b7, tenant1@vendor=v1".as_slice(), b"congo=t61rcWkgMzE"].into_iter()).unwrap().unwrap();
    assert_eq!(combined.len(), 3);
    assert_eq!(combined.get(b"rojo"), Some(b"00f067aa0ba902b7".as_slice()));
    assert_eq!(combined.get(b"tenant1@vendor"), Some(b"v1".as_slice()));
    assert_eq!(combined.get(b"congo"), Some(b"t61rcWkgMzE".as_slice()));

    let mut ts_buf = [0u8; 128];
    let mut ts_sink = SliceSink::new(&mut ts_buf);
    combined.encode(&mut ts_sink).unwrap();
    assert_eq!(ts_sink.as_slice(), b"rojo=00f067aa0ba902b7,tenant1@vendor=v1,congo=t61rcWkgMzE");

    // Duplicate key across combined headers rolls back cleanly
    let mut ts = Tracestate::parse(b"rojo=1").unwrap();
    assert_eq!(ts.append_header(b"congo=2, rojo=3"), Err(TraceContextError::DuplicateKey));
    assert_eq!(ts.len(), 1);

    // Invalid keys/values and >32 members
    assert_eq!(Tracestate::parse(b"UPPER=1"), Err(TraceContextError::InvalidKey));
    assert_eq!(Tracestate::parse(b"key=bad=val"), Err(TraceContextError::InvalidValue));
    assert_eq!(Tracestate::parse(b"key=bad\tval"), Err(TraceContextError::InvalidValue));
    assert_eq!(Tracestate::parse(b"key="), Err(TraceContextError::InvalidValue));
    assert_eq!(Tracestate::parse(b"key=ok ").unwrap().get(b"key"), Some(b"ok".as_slice()));
    let mut full = Tracestate::empty();
    let keys: [&[u8]; 33] = [
        b"k00=1", b"k01=1", b"k02=1", b"k03=1", b"k04=1", b"k05=1", b"k06=1", b"k07=1", b"k08=1", b"k09=1", b"k10=1", b"k11=1", b"k12=1", b"k13=1", b"k14=1", b"k15=1", b"k16=1", b"k17=1", b"k18=1", b"k19=1", b"k20=1",
        b"k21=1", b"k22=1", b"k23=1", b"k24=1", b"k25=1", b"k26=1", b"k27=1", b"k28=1", b"k29=1", b"k30=1", b"k31=1", b"k32=1",
    ];
    for &entry in &keys[..32] {
        full.append_header(entry).unwrap();
    }
    assert_eq!(full.append_header(keys[32]), Err(TraceContextError::TooManyMembers));
}

#[cfg(feature = "alloc")]
#[test]
fn csp_altsvc_digest_trace_context_header_map_integration() {
    use marbhttp_header_secure::HeaderMap;

    let mut map = HeaderMap::new();
    let csp = ContentSecurityPolicy::parse(b"default-src 'self'").unwrap();
    let ro = ContentSecurityPolicyReportOnly::parse(b"default-src 'none'").unwrap();
    let alt = AltSvc::parse(b"h3=\":443\"; ma=3600").unwrap();
    let cd = ContentDigest::parse(b"sha-256=:AAAA:").unwrap();
    let tp = Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap();
    let ts = Tracestate::parse(b"rojo=1").unwrap();

    map.typed_insert(&csp).unwrap();
    map.typed_insert(&ro).unwrap();
    map.typed_insert(&alt).unwrap();
    map.typed_insert(&cd).unwrap();
    map.typed_insert(&tp).unwrap();
    map.typed_insert(&ts).unwrap();
    map.append(b"tracestate", b"congo=2").unwrap();

    assert_eq!(map.typed_try_get::<ContentSecurityPolicy>(), Ok(Some(csp)));
    assert_eq!(map.typed_try_get::<ContentSecurityPolicyReportOnly>(), Ok(Some(ro)));
    assert_eq!(map.typed_try_get::<AltSvc>(), Ok(Some(alt)));
    assert_eq!(map.typed_try_get::<ContentDigest>(), Ok(Some(cd)));
    assert_eq!(map.typed_try_get::<Traceparent>(), Ok(Some(tp)));
    let combined_ts = map.typed_get_combined::<Tracestate>().unwrap().unwrap();
    assert_eq!((combined_ts.get(b"rojo"), combined_ts.get(b"congo")), (Some(b"1".as_slice()), Some(b"2".as_slice())));
}
