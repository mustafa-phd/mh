#[path = "common/enc.rs"]
mod enc;

use enc::enc_with;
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
    assert_eq!((KnownHeader::COUNT, core::mem::size_of::<HeaderIndex>()), (70, 80));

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
        assert_eq!((CspDirective::from_bytes(wire), dir.as_bytes()), (Some(dir), wire));
    }
    assert_eq!((CspDirective::from_bytes(b"SCRIPT-SRC"), CspDirective::from_bytes(b"x-custom-dir")), (Some(CspDirective::ScriptSrc), None));

    // First-directive-wins & multi-policy comma list
    let csp = ContentSecurityPolicy::parse(b"default-src 'self'; script-src 'none'; script-src 'unsafe-inline'; ; upgrade-insecure-requests, img-src https: data:").unwrap();
    let mut policies = csp.policies();
    let (p1, p2) = (policies.next().unwrap(), policies.next().unwrap());
    assert_eq!(
        (
            csp.get(CspDirective::ScriptSrc).unwrap().value,
            csp.get_name(b"DEFAULT-SRC").unwrap().value,
            csp.get(CspDirective::UpgradeInsecureRequests).unwrap().value,
            policies.next().is_none(),
            p1.get(CspDirective::DefaultSrc).unwrap().value,
            p2.get(CspDirective::ImgSrc).unwrap().sources().count(),
        ),
        (b"'none'".as_slice(), b"'self'".as_slice(), b"".as_slice(), true, b"'self'".as_slice(), 2)
    );

    // Report-Only wrapper
    let ro = ContentSecurityPolicyReportOnly::decode(b"default-src 'none'; report-to csp-endpoint").unwrap();
    assert_eq!(
        (ContentSecurityPolicy::NAME, ContentSecurityPolicyReportOnly::NAME, ro.get(CspDirective::ReportTo).unwrap().value),
        (TypedHeaderName::Custom(b"content-security-policy"), TypedHeaderName::Custom(b"content-security-policy-report-only"), b"csp-endpoint".as_slice())
    );

    for (raw, err) in [
        (b"".as_slice(), CspError::Empty),
        (b"   ;  ", CspError::Empty),
        (b"default-src 'self', ", CspError::Empty),
        (b"default-src 'self'\r\nX-Evil: 1", CspError::InvalidControlByte),
        (b"default-src 'self'\0", CspError::InvalidControlByte),
        (b"default-src \x80", CspError::InvalidControlByte),
        (b"bad_name 'self'", CspError::InvalidDirectiveName),
    ] {
        assert_eq!(ContentSecurityPolicy::parse(raw), Err(err));
    }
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
    assert_eq!((parsed.get(CspDirective::DefaultSrc).unwrap().value, parsed.get(CspDirective::ScriptSrc).unwrap().value), (b"'self'".as_slice(), b"'strict-dynamic' 'nonce-YWJjZGVmMTIzNDU2'".as_slice()));

    // Injection attempts must fail and leave sink untouched
    let before = sink.len();
    {
        let mut b2 = CspBuilder::new(&mut sink);
        assert_eq!(b2.directive_name(b"bad;name", &[CspKeyword::Self_.into()]).unwrap_err(), CspError::InvalidDirectiveName);
        for (raw, err) in [(b"https:; script-src 'unsafe-inline'".as_slice(), CspError::InvalidSource), (b"https:, evil", CspError::InvalidSource), (b"https:\r\nX-Inject: 1", CspError::InvalidControlByte)] {
            assert_eq!(b2.directive(CspDirective::ImgSrc, &[CspSource::Raw(raw)]).unwrap_err(), err);
        }
        for (nonce, err) in [(b"abc;def".as_slice(), CspError::InvalidSource), (b"abc\ndef", CspError::InvalidControlByte)] {
            assert_eq!(b2.directive_nonce(CspDirective::ScriptSrc, &[], nonce).unwrap_err(), err);
        }
    }
    assert_eq!(sink.len(), before);

    // Overflow atomicity & default helmet-compatible strict policy
    let mut tiny = [0u8; 8];
    let mut tsink = SliceSink::new(&mut tiny);
    assert_eq!((encode_default_policy(&mut tsink), tsink.len()), (Err(CspError::Overflow), 0));

    let def_wire = enc_with(320, |s| encode_default_policy(s));
    let def_csp = ContentSecurityPolicy::parse(&def_wire).unwrap();
    assert_eq!((def_csp.get(CspDirective::ObjectSrc).unwrap().value, def_csp.get(CspDirective::FrameAncestors).unwrap().value), (b"'none'".as_slice(), b"'self'".as_slice()));
}

#[test]
fn altsvc_rfc7838_parse_encode_and_typed_header() {
    assert_eq!(AltSvc::NAME, TypedHeaderName::Known(KnownHeader::AltSvc));
    let clear = AltSvc::parse(b" clear ").unwrap();
    assert!(clear.is_clear() && clear.iter().next().is_none());

    let multi = AltSvc::parse(b"h3=\":443\"; ma=2592000; persist=1, h3-29=\"alt.example.com:8443\"; ma=3600, h2=\"[::1]:443\"; foo=\"bar\"").unwrap();
    assert!(!multi.is_clear());
    let mut it = multi.iter();
    for exp in [(b"h3".as_slice(), None, 443, Some(2_592_000), true), (b"h3-29", Some(b"alt.example.com".as_slice()), 8443, Some(3600), false), (b"h2", Some(b"[::1]".as_slice()), 443, None, false)] {
        let e = it.next().unwrap();
        assert_eq!((e.protocol_id, e.host, e.port, e.max_age, e.persist), exp);
    }
    assert!(it.next().is_none());

    // Encode + round-trip + overflow atomicity
    let entries = [AltSvcEntry::new(b"h3", None, 443).with_max_age(86_400).with_persist(true), AltSvcEntry::new(b"h2", Some(b"cdn.example.com"), 8443)];
    let wire = enc_with(128, |s| encode_entries(&entries, s));
    assert_eq!(wire, b"h3=\":443\"; ma=86400; persist=1, h2=\"cdn.example.com:8443\"");
    let reparsed = AltSvc::parse(&wire).unwrap();
    assert_eq!(reparsed.as_bytes(), wire.as_slice());
    assert_eq!(reparsed.iter().count(), 2);

    let mut tiny = [0u8; 6];
    let mut tsink = SliceSink::new(&mut tiny);
    assert_eq!((encode_entries(&entries, &mut tsink), tsink.len()), (Err(AltSvcError::Overflow), 0));

    for (raw, err) in [
        (b"".as_slice(), AltSvcError::Empty),
        (b"CLEAR", AltSvcError::InvalidSyntax),
        (b"h3=:443", AltSvcError::InvalidAuthority),
        (b"h3=\"example.com\"", AltSvcError::InvalidAuthority),
        (b"h3=\":99999\"", AltSvcError::InvalidAuthority),
        (b"h3=\":443\"; ma=abc", AltSvcError::InvalidParameter),
        (b"h3=\":443\",", AltSvcError::InvalidSyntax),
    ] {
        assert_eq!(AltSvc::parse(raw), Err(err));
    }

    // O(1) HeaderIndex lookup via KnownHeader::AltSvc
    let raw = b"Alt-Svc: h3=\":443\"; ma=60\r\n";
    let hdrs = [Header { name: Span { off: 0, len: 7 }, value: Span { off: 9, len: 16 } }];
    let parsed = HeaderIndex::from_headers(raw, &hdrs).typed_try_get::<AltSvc>(raw, &hdrs).unwrap().unwrap();
    assert_eq!(parsed.iter().next().unwrap().port, 443);
}

#[test]
fn digest_rfc9530_parse_encode_and_validation() {
    assert_eq!(
        (ContentDigest::NAME, ReprDigest::NAME, WantContentDigest::NAME, WantReprDigest::NAME),
        (TypedHeaderName::Custom(b"content-digest"), TypedHeaderName::Custom(b"repr-digest"), TypedHeaderName::Custom(b"want-content-digest"), TypedHeaderName::Custom(b"want-repr-digest"))
    );

    let cd = ContentDigest::parse(b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:, sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:").unwrap();
    let rd = ReprDigest::parse(b"sha-256=:AAAA:, sha-256=:BBBB:").unwrap();
    let wcd = WantContentDigest::parse(b"sha-512=3, sha-256=10, md5=0").unwrap();
    let wrd = WantReprDigest::parse(b"sha-256=5").unwrap();
    assert_eq!(
        (cd.get(b"sha-256"), cd.iter().count(), rd.get(b"sha-256"), wcd.get(b"sha-512"), wcd.get(b"sha-256"), wcd.get(b"md5"), wrd.get(b"sha-256")),
        (Some(b"X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=".as_slice()), 2, Some(b"BBBB".as_slice()), Some(3), Some(10), Some(0), Some(5))
    );

    for (raw, err) in [(b"".as_slice(), DigestError::Empty), (b"sha-256=\"not-a-byte-seq\"", DigestError::InvalidDigestValue), (b"sha-256=(:AAAA:)", DigestError::InvalidDigestValue)] {
        assert_eq!(ContentDigest::parse(raw), Err(err));
    }
    for (raw, err) in [(b"".as_slice(), DigestError::Empty), (b"sha-256=11", DigestError::InvalidPreference), (b"sha-256=-1", DigestError::InvalidPreference), (b"sha-256=:AAAA:", DigestError::InvalidPreference)] {
        assert_eq!(WantContentDigest::parse(raw), Err(err));
    }

    // Encode + overflow rollback
    assert_eq!(enc_with(128, |s| encode_digests(&[DigestEntry { algorithm: b"sha-256", value: b"AAAA" }], s)), b"sha-256=:AAAA:");
    let mut wbuf = [0u8; 64];
    let mut wsink = SliceSink::new(&mut wbuf);
    encode_want_digests(&[DigestPreference { algorithm: b"sha-256", weight: 10 }, DigestPreference { algorithm: b"sha-512", weight: 3 }], &mut wsink).unwrap();
    assert_eq!(wsink.as_slice(), b"sha-256=10, sha-512=3");
    assert_eq!((encode_want_digests(&[DigestPreference { algorithm: b"sha-256", weight: 11 }], &mut wsink), wsink.as_slice()), (Err(DigestError::InvalidPreference), b"sha-256=10, sha-512=3".as_slice()));
}

#[test]
fn trace_context_w3c_parse_combine_and_encode() {
    assert_eq!((Traceparent::NAME, Tracestate::NAME), (TypedHeaderName::Custom(b"traceparent"), TypedHeaderName::Custom(b"tracestate")));

    let raw = b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let tp = Traceparent::parse(raw).unwrap();
    let mut fixed = [0u8; 55];
    let updated = tp.with_parent_id([1, 2, 3, 4, 5, 6, 7, 8]).with_sampled(false);
    assert_eq!((tp.version, tp.is_sampled(), tp.format_into(&mut fixed), updated.is_sampled()), (0, true, raw.as_slice(), false));
    assert_eq!(enc_with(64, |s| updated.encode(s)), b"00-4bf92f3577b34da6a3ce929d0e0e4736-0102030405060708-00");
    assert_eq!(Traceparent::parse(b"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra").unwrap().version, 1);

    for (bad, err) in [
        (b"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".as_slice(), TraceContextError::UnsupportedVersion),
        (b"00-00000000000000000000000000000000-00f067aa0ba902b7-01", TraceContextError::ZeroTraceId),
        (b"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01", TraceContextError::ZeroParentId),
        (b"00-4BF92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", TraceContextError::InvalidHex),
        (b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra", TraceContextError::InvalidLength),
        (b"00-short", TraceContextError::InvalidLength),
    ] {
        assert_eq!(Traceparent::parse(bad), Err(err));
    }

    // Tracestate parsing, multi-tenant keys, and RFC 9110 §5.3 multi-header combination
    let combined = decode_combined::<Tracestate>([b"rojo=00f067aa0ba902b7, tenant1@vendor=v1".as_slice(), b"congo=t61rcWkgMzE"].into_iter()).unwrap().unwrap();
    assert_eq!(
        (combined.len(), combined.get(b"rojo"), combined.get(b"tenant1@vendor"), combined.get(b"congo"), enc_with(128, |s| combined.encode(s)).as_slice()),
        (3, Some(b"00f067aa0ba902b7".as_slice()), Some(b"v1".as_slice()), Some(b"t61rcWkgMzE".as_slice()), b"rojo=00f067aa0ba902b7,tenant1@vendor=v1,congo=t61rcWkgMzE".as_slice())
    );

    // Duplicate key across combined headers rolls back cleanly
    let mut ts = Tracestate::parse(b"rojo=1").unwrap();
    assert_eq!((ts.append_header(b"congo=2, rojo=3"), ts.len()), (Err(TraceContextError::DuplicateKey), 1));

    for (bad, err) in
        [(b"UPPER=1".as_slice(), TraceContextError::InvalidKey), (b"key=bad=val", TraceContextError::InvalidValue), (b"key=bad\tval", TraceContextError::InvalidValue), (b"key=", TraceContextError::InvalidValue)]
    {
        assert_eq!(Tracestate::parse(bad), Err(err));
    }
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

    assert_eq!(
        (map.typed_try_get::<ContentSecurityPolicy>(), map.typed_try_get::<ContentSecurityPolicyReportOnly>(), map.typed_try_get::<AltSvc>(), map.typed_try_get::<ContentDigest>(), map.typed_try_get::<Traceparent>(),),
        (Ok(Some(csp)), Ok(Some(ro)), Ok(Some(alt)), Ok(Some(cd)), Ok(Some(tp)))
    );
    let combined_ts = map.typed_get_combined::<Tracestate>().unwrap().unwrap();
    assert_eq!((combined_ts.get(b"rojo"), combined_ts.get(b"congo")), (Some(b"1".as_slice()), Some(b"2".as_slice())));
}

#[test]
fn codec_correctness_regressions_and_origin_api_harmony() {
    use core::error::Error;
    use marbhttp_header_secure::origin::{encode_payload_into, payload_len, OriginEncodeError};

    // 1. WantDigestIter RFC 9651 leading-zero and -0 weight decoding.
    let wcd = WantContentDigest::parse(b"sha-256=05, sha-512=010, blake2b=-0, md5=-00, sha-1=0000;foo=1").unwrap();
    let prefs: Vec<_> = wcd.iter().collect();
    assert_eq!(
        prefs,
        vec![
            DigestPreference { algorithm: b"sha-256", weight: 5 },
            DigestPreference { algorithm: b"sha-512", weight: 10 },
            DigestPreference { algorithm: b"blake2b", weight: 0 },
            DigestPreference { algorithm: b"md5", weight: 0 },
            DigestPreference { algorithm: b"sha-1", weight: 0 },
        ]
    );
    assert_eq!((wcd.get(b"sha-256"), wcd.get(b"sha-512"), wcd.get(b"blake2b"), wcd.get(b"md5"), wcd.get(b"sha-1")), (Some(5), Some(10), Some(0), Some(0), Some(0)));
    let wrd = WantReprDigest::parse(b"sha-256=007, sha-512=-0").unwrap();
    assert_eq!((wrd.get(b"sha-256"), wrd.get(b"sha-512")), (Some(7), Some(0)));

    // 2. Tracestate::append_header rollback must clear stale entries for PartialEq/Eq/Hash.
    let clean = Tracestate::parse(b"rojo=1").unwrap();
    let mut rolled_back = Tracestate::parse(b"rojo=1").unwrap();
    assert_eq!(rolled_back.append_header(b"congo=2, vendor=3, rojo=dup"), Err(TraceContextError::DuplicateKey));
    assert_eq!(rolled_back, clean);
    #[cfg(feature = "std")]
    {
        use core::hash::{Hash, Hasher};
        let hash_of = |ts: &Tracestate<'_>| {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            ts.hash(&mut h);
            h.finish()
        };
        assert_eq!(hash_of(&rolled_back), hash_of(&clean));
    }

    // 3. Traceparent::parse rejects trailing '-' and CTL bytes on future versions (version > 0x00).
    for (bad, err) in [
        (b"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-".as_slice(), TraceContextError::InvalidLength),
        (b"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra-", TraceContextError::InvalidLength),
        (b"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-ext\x00ra", TraceContextError::InvalidValue),
        (b"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-ext\r\nX: 1", TraceContextError::InvalidValue),
        (b"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-ext\x7fra", TraceContextError::InvalidValue),
        (b"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-ext\tra", TraceContextError::InvalidValue),
    ] {
        assert_eq!(Traceparent::parse(bad), Err(err));
    }

    // 4. AltSvcEntry::encode rejects hosts containing ':port' or trailing ':'.
    let mut buf = [0u8; 128];
    for bad_host in [b"example.com:8443".as_slice(), b"example.com:", b"[::1]:8443", b"[::1]:", b"127.0.0.1:443"] {
        let mut sink = SliceSink::new(&mut buf);
        assert_eq!(AltSvcEntry::new(b"h3", Some(bad_host), 443).encode(&mut sink), Err(AltSvcError::InvalidAuthority));
        assert_eq!(sink.len(), 0);
    }
    for ok_host in [b"cdn.example.com".as_slice(), b"[::1]", b"127.0.0.1"] {
        let mut sink = SliceSink::new(&mut buf);
        let n = AltSvcEntry::new(b"h3", Some(ok_host), 443).encode(&mut sink).unwrap();
        let parsed = AltSvc::parse(&sink.as_slice()[..n]).unwrap();
        let entry = parsed.iter().next().unwrap();
        assert_eq!((entry.host, entry.port), (Some(ok_host), 443));
    }

    // 5. CspBuilder::next_policy builds multi-policy CSP and rejects empty policy transitions.
    let mut csp_buf = [0u8; 128];
    let mut csp_sink = SliceSink::new(&mut csp_buf);
    {
        let mut b = CspBuilder::new(&mut csp_sink);
        assert_eq!(b.next_policy().unwrap_err(), CspError::Empty);
        b.directive(CspDirective::DefaultSrc, &[CspKeyword::Self_.into()]).unwrap();
        b.next_policy().unwrap();
        b.directive(CspDirective::ObjectSrc, &[CspKeyword::None.into()]).unwrap();
        let n = b.finish().unwrap();
        assert_eq!(n, b"default-src 'self', object-src 'none'".len());
    }
    assert_eq!(csp_sink.as_slice(), b"default-src 'self', object-src 'none'");
    let multi_csp = ContentSecurityPolicy::parse(csp_sink.as_slice()).unwrap();
    assert_eq!(multi_csp.policies().count(), 2);

    // 6. origin::OriginEncodeError Display/Error/Hash & generic encode_payload_into u16 length check.
    let mut out = [0u8; 64];
    let mut osink = SliceSink::new(&mut out);
    let origins: &[&[u8]] = &[b"https://a.example", b"https://b.example"];
    let expected_len = payload_len(origins).unwrap();
    assert_eq!(encode_payload_into(origins, &mut osink), Ok(expected_len));
    assert_eq!(&osink.as_slice()[..2], &17u16.to_be_bytes());
    assert_eq!(&osink.as_slice()[2..19], b"https://a.example");

    let oversized = vec![b'a'; usize::from(u16::MAX) + 1];
    let mut rollback_sink = SliceSink::new(&mut out);
    rollback_sink.try_extend_from_slice(b"keep").unwrap();
    assert_eq!(encode_payload_into(&[b"https://ok.example".as_slice(), oversized.as_slice()], &mut rollback_sink), Err(OriginEncodeError::OriginTooLong));
    assert_eq!(rollback_sink.as_slice(), b"keep");

    for err in [OriginEncodeError::OriginTooLong, OriginEncodeError::PayloadOverflow, OriginEncodeError::SinkOverflow] {
        assert!(!format!("{err}").is_empty());
        assert!(err.source().is_none());
    }
    #[cfg(feature = "std")]
    {
        let mut set = std::collections::HashSet::new();
        set.insert(OriginEncodeError::OriginTooLong);
        set.insert(OriginEncodeError::PayloadOverflow);
        set.insert(OriginEncodeError::SinkOverflow);
        assert_eq!(set.len(), 3);
    }
}
