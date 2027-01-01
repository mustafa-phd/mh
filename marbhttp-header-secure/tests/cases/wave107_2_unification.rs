//! Wave 107-2 integration tests: cross-crate crypto (`Sha384`/`Sha256`/`Sha512`/ct_eq),
//! bounded `AltSvcCache` broken-set eviction, `NoVarySearch` runtime equivalence,
//! RFC 9421 `Accept-Signature` negotiation, zero-copy H1-to-H2/H3 header lowering,
//! and shared `webtransport` protocol/origin helpers.

use marbhttp_header_secure::cdn_cache::NoVarySearch;
use marbhttp_header_secure::http_sig::{encode_accept_signature, negotiate_accept_signature, AcceptSignature, ComponentId, DerivedComponent, SignatureAlgorithm, SignatureParams};
use marbhttp_header_secure::sig_crypto::{constant_time_eq, Sha256, Sha384, Sha512};
use marbhttp_header_secure::webtransport::{check_same_origin, encode_wt_available_protocols, encode_wt_protocol, negotiate_wt_protocol, validate_origin_policy, OriginPolicy, WtProtocolError};
use marbhttp_header_secure::SliceSink;

#[test]
fn sha384_fips_180_4_vectors_and_streaming() {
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
    let mut buf = [0u8; 256];
    let mut sink = SliceSink::new(&mut buf);
    let comps = [ComponentId::derived(DerivedComponent::Method), ComponentId::derived(DerivedComponent::Authority), ComponentId::field(b"content-digest")];
    let mut params = SignatureParams::default();
    params.alg = Some(b"ed25519");
    params.keyid = Some(b"k1");
    let n = encode_accept_signature(b"sig1", &comps, &params, &mut sink).unwrap();
    let encoded = &buf[..n];

    let parsed = AcceptSignature::parse_strict(encoded).unwrap();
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
    let mut buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut buf);
    let n = encode_wt_available_protocols(&[b"chat.v2", b"chat.v1"], &mut sink).unwrap();
    let offered = &buf[..n];
    assert_eq!(offered, b"\"chat.v2\", \"chat.v1\"");

    let selected = negotiate_wt_protocol(offered, &[b"chat.v1", b"chat.v2"]).unwrap();
    assert_eq!(selected, Some(b"chat.v2".as_slice()));
    assert_eq!(negotiate_wt_protocol(offered, &[b"other"]).unwrap(), None);

    let mut pbuf = [0u8; 64];
    let mut psink = SliceSink::new(&mut pbuf);
    let pn = encode_wt_protocol(b"chat.v2", &mut psink).unwrap();
    assert_eq!(&pbuf[..pn], b"\"chat.v2\"");

    assert!(check_same_origin(b"https://example.com:443", b"https", b"example.com"));
    assert!(!check_same_origin(b"https://evil.example", b"https", b"example.com"));
    assert!(validate_origin_policy(Some(b"https://example.com"), b"https", b"example.com", None, OriginPolicy::SameOrigin).is_ok());
    assert_eq!(validate_origin_policy(Some(b"https://evil.example"), b"https", b"example.com", None, OriginPolicy::SameOrigin), Err(WtProtocolError::OriginRejected));
    assert!(validate_origin_policy(Some(b"https://app.example"), b"https", b"api.example", None, OriginPolicy::AllowList(&[b"https://app.example"])).is_ok());
}

#[cfg(feature = "alloc")]
#[test]
fn altsvc_broken_sets_are_bounded_and_prune_expired() {
    extern crate alloc;
    use alloc::format;
    use marbhttp_header_secure::{AltSvcCache, AltSvcCacheConfig, OriginKey};

    let cfg = AltSvcCacheConfig::new().with_max_origins(8).with_max_alternatives_per_origin(4);
    let mut cache = AltSvcCache::new(cfg);
    let origin = OriginKey::new(b"https", b"example.com", 443);

    // Flood broken_alts with 200 distinct endpoints at t=100; cache must stay bounded
    for i in 0..200u16 {
        cache.mark_broken(&origin, b"h3", Some(b"alt.example.com"), 443 + i, 100);
    }
    // Flood broken_h3_origins with 200 distinct origins
    for i in 0..200u16 {
        let host = format!("host{i}.example.com");
        let k = OriginKey::new(b"https", host.as_bytes(), 443);
        cache.mark_h3_broken(&k, 100);
    }
    // Most recently inserted entry is retained
    assert!(cache.is_broken(&origin, b"h3", Some(b"alt.example.com"), 443 + 199, 101));
    assert!(cache.is_h3_broken(&OriginKey::new(b"https", b"host199.example.com", 443), 101));
    // Oldest entries were evicted to enforce the cap
    assert!(!cache.is_broken(&origin, b"h3", Some(b"alt.example.com"), 443, 101));
    assert!(!cache.is_h3_broken(&OriginKey::new(b"https", b"host0.example.com", 443), 101));
}

#[cfg(feature = "alloc")]
#[test]
fn zero_copy_h1_to_h2_h3_header_lowering() {
    extern crate alloc;
    use alloc::vec::Vec;
    use marbhttp_header_secure::{RequestHead, ResponseHead};

    let mut req = RequestHead::new(b"GET", b"/v1/items?x=1").unwrap();
    req.headers_mut().append(b"Host", b"api.example.com").unwrap();
    req.headers_mut().append(b"Connection", b"keep-alive, x-custom-hop").unwrap();
    req.headers_mut().append(b"X-Custom-Hop", b"drop-me").unwrap();
    req.headers_mut().append(b"Keep-Alive", b"timeout=5").unwrap();
    req.headers_mut().append(b"Transfer-Encoding", b"chunked").unwrap();
    req.headers_mut().append(b"TE", b"Trailers").unwrap();
    req.headers_mut().append_sensitive(b"Authorization", b"Bearer secret").unwrap();
    req.headers_mut().append(b"X-Trace-Id", b"abc").unwrap();

    let mut out: Vec<(Vec<u8>, Vec<u8>, bool)> = Vec::new();
    req.visit_h2_h3_headers::<()>(b"https", None, |n, v, sens| {
        out.push((n.to_vec(), v.to_vec(), sens));
        Ok(())
    })
    .unwrap();

    // Pseudo-headers first
    assert_eq!(out[0], (b":method".to_vec(), b"GET".to_vec(), false));
    assert_eq!(out[1], (b":scheme".to_vec(), b"https".to_vec(), false));
    assert_eq!(out[2], (b":authority".to_vec(), b"api.example.com".to_vec(), false));
    assert_eq!(out[3], (b":path".to_vec(), b"/v1/items?x=1".to_vec(), false));

    // Hop-by-hop & Connection-nominated stripped, Host stripped (emitted as :authority)
    assert!(!out.iter().any(|(n, _, _)| n == b"host" || n == b"connection" || n == b"keep-alive" || n == b"transfer-encoding" || n == b"x-custom-hop"));
    // TE: trailers normalized to lowercase
    assert!(out.iter().any(|(n, v, _)| n == b"te" && v == b"trailers"));
    // Authorization preserved and marked sensitive
    assert!(out.iter().any(|(n, v, s)| n == b"authorization" && v == b"Bearer secret" && *s));
    // Custom header lowercased
    assert!(out.iter().any(|(n, v, s)| n == b"x-trace-id" && v == b"abc" && !*s));

    // Response lowering
    let mut resp = ResponseHead::new(200).unwrap();
    resp.headers_mut().append(b"Connection", b"close").unwrap();
    resp.headers_mut().append(b"Content-Type", b"application/json").unwrap();
    resp.headers_mut().append_sensitive(b"Set-Cookie", b"sid=1").unwrap();

    let mut rout: Vec<(Vec<u8>, Vec<u8>, bool)> = Vec::new();
    resp.visit_h2_h3_headers::<()>(|n, v, sens| {
        rout.push((n.to_vec(), v.to_vec(), sens));
        Ok(())
    })
    .unwrap();
    assert_eq!(rout[0], (b":status".to_vec(), b"200".to_vec(), false));
    assert!(!rout.iter().any(|(n, _, _)| n == b"connection"));
    assert!(rout.iter().any(|(n, v, _)| n == b"content-type" && v == b"application/json"));
    assert!(rout.iter().any(|(n, v, s)| n == b"set-cookie" && v == b"sid=1" && *s));
}
