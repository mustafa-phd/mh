//! Wave 100-1 tests: RFC 9421 constant-time crypto & spec gaps, RFC 9111/9213 CDN cache directives,
//! RFC 9530 strict digest rejection, RFC 6265bis 400-day cap & `__Http-`/`__Host-Http-` prefixes,
//! RFC 9842 Compression Dictionary Transport, and validation/encoder hot paths.

use marbhttp_header_secure::{
    altsvc::{encode_entries, AltSvc, AltSvcEntry},
    cdn_cache::{CacheStatusEntry, CacheStatusForward, CdnCacheControl},
    compression_dict::{AvailableDictionary, CompressionDictError, DictionaryId, UseAsDictionary, MAX_DICTIONARY_ID_LEN},
    cookie::{parse_set_cookie_strict, CookieError, SetCookie},
    digest::{is_deprecated_algorithm, ContentDigest, DigestError, ReprDigest, WantContentDigest, WantReprDigest},
    http_sig::{
        ct_eq, ed25519_public_key, ed25519_sign, ed25519_verify, encode_signature_base, encode_signature_input, hmac_sha256, hmac_sha512, verify_hmac_sha256, verify_hmac_sha512, ComponentId, DerivedComponent,
        HttpSigError, SignatureAlgorithm, SignatureInput, SignatureParams,
    },
    redirect::{classify_redirect, format_host_for_uri, parse_uri_origin, RedirectError, RedirectRelation},
    server_timing::{encode_server_timing, parse_server_timing, ServerTimingMetric},
    validate_preparsed_request_headers, validate_request_headers_strict, Header, SecureConfig, SecureError, SliceSink, Span, TypedHeader,
};

fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
    let b = hex.as_bytes();
    assert_eq!(b.len(), N * 2);
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = marbhttp_header_secure::hex_nibble(b[i * 2]);
        let lo = marbhttp_header_secure::hex_nibble(b[i * 2 + 1]);
        assert!(hi < 16 && lo < 16);
        out[i] = (hi << 4) | lo;
    }
    out
}

#[test]
fn rfc4231_hmac_sha256_and_sha512_vectors() {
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
    let mut base_buf = [0u8; 256];
    let mut base_sink = SliceSink::new(&mut base_buf);
    encode_signature_base(
        &comps,
        &params,
        |c| match c.name {
            b"@method" => Some(b"POST".as_slice()),
            b"host" => Some(b"example.com".as_slice()),
            _ => None,
        },
        &mut base_sink,
    )
    .unwrap();
    let seed = [0x42u8; 32];
    let pk = ed25519_public_key(&seed);
    let sig = ed25519_sign(&seed, base_sink.as_slice());
    assert!(ed25519_verify(&pk, base_sink.as_slice(), &sig));

    let mut inp_buf = [0u8; 128];
    let mut inp_sink = SliceSink::new(&mut inp_buf);
    encode_signature_input(b"sig1", &comps, &params, &mut inp_sink).unwrap();
    let parsed = SignatureInput::parse_strict(inp_sink.as_slice()).unwrap();
    assert_eq!(parsed.get(b"sig1").unwrap().validate_alg(), Ok(Some(SignatureAlgorithm::Ed25519)));
}

#[test]
fn cdn_cache_control_must_understand_and_only_if_cached() {
    let cc = CdnCacheControl::parse(b"max-age=60, must-understand, only-if-cached, must-revalidate").unwrap();
    assert_eq!((cc.max_age, cc.must_understand, cc.only_if_cached, cc.must_revalidate), (Some(60), true, true, true));

    let built = CdnCacheControl::new().with_max_age(60).with_must_understand(true).with_only_if_cached(true);
    let mut buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut buf);
    built.encode(&mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"max-age=60, must-understand, only-if-cached");
    assert_eq!(CdnCacheControl::parse(sink.as_slice()).unwrap(), built);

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
    let mut cbuf = [0u8; 128];
    let mut csink = SliceSink::new(&mut cbuf);
    e.encode(&mut csink).unwrap();
    assert_eq!(csink.as_slice(), b"Edge;hit;fwd=stale;fwd-status=200;ttl=10");
}

#[test]
fn rfc9530_strict_digest_deprecated_algorithms() {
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
fn rfc6265bis_http_cookie_prefixes() {
    // __Http- requires Secure + HttpOnly
    assert!(parse_set_cookie_strict(b"__Http-sid=abc; Secure; HttpOnly").is_ok());
    assert_eq!(parse_set_cookie_strict(b"__Http-sid=abc; Secure"), Err(CookieError::InsecurePrefix));
    assert_eq!(parse_set_cookie_strict(b"__Http-sid=abc; HttpOnly"), Err(CookieError::InsecurePrefix));
    assert_eq!(parse_set_cookie_strict(b"__HTTP-sid=abc; Secure"), Err(CookieError::InsecurePrefix));

    // __Host-Http- requires Secure + HttpOnly + Path=/ + no Domain
    assert!(parse_set_cookie_strict(b"__Host-Http-sid=abc; Secure; HttpOnly; Path=/").is_ok());
    assert_eq!(parse_set_cookie_strict(b"__Host-Http-sid=abc; Secure; Path=/"), Err(CookieError::InsecurePrefix));
    assert_eq!(parse_set_cookie_strict(b"__Host-Http-sid=abc; Secure; HttpOnly; Path=/app"), Err(CookieError::InsecurePrefix));
    assert_eq!(parse_set_cookie_strict(b"__Host-Http-sid=abc; Secure; HttpOnly; Path=/; Domain=example.com"), Err(CookieError::InsecurePrefix));
    assert_eq!(SetCookie::new(b"__host-http-x", b"1").with_secure(true).with_path(b"/").validate_security(), Err(CookieError::InsecurePrefix));
}

#[cfg(feature = "alloc")]
#[test]
fn rfc6265bis_cookie_jar_400_day_cap_and_http_prefix() {
    use marbhttp_header_secure::cookie::{CookieJar, MAX_COOKIE_LIFETIME_SECS};

    const NOW: i64 = 1_700_000_000;
    let mut jar = CookieJar::new();

    // Max-Age > 400 days is capped to 400 days
    assert!(jar.store_raw(b"long=1; Max-Age=99999999; Path=/", b"example.com", b"/", true, NOW).unwrap());
    let matched = jar.matching_cookies(b"example.com", b"/", true, true, NOW);
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].expires_at, Some(NOW + MAX_COOKIE_LIFETIME_SECS));

    // Expires > 400 days in the future is capped to 400 days
    assert!(jar.store_raw(b"far=2; Expires=Fri, 31 Dec 9999 23:59:59 GMT; Path=/", b"example.com", b"/", true, NOW).unwrap());
    let matched = jar.matching_cookies(b"example.com", b"/", true, true, NOW);
    let far = matched.iter().find(|c| c.name == b"far").unwrap();
    assert_eq!(far.expires_at, Some(NOW + MAX_COOKIE_LIFETIME_SECS));

    // __Http- rejected from insecure origin
    assert_eq!(jar.store_raw(b"__Http-tok=1; Secure; HttpOnly; Path=/", b"example.com", b"/", false, NOW), Err(CookieError::InsecurePrefix));
    assert!(jar.store_raw(b"__Http-tok=1; Secure; HttpOnly; Path=/", b"example.com", b"/", true, NOW).unwrap());
}

#[test]
fn rfc9842_compression_dictionary_headers() {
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

    let mut buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut buf);
    uad.encode(&mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"match=\"/static/*.js\", match-dest=(\"script\" \"worker\"), id=\"v42\", type=raw");
    assert_eq!(UseAsDictionary::parse(sink.as_slice()).unwrap().id, Some(b"v42".as_slice()));

    assert_eq!(UseAsDictionary::parse(b"id=\"no-match\""), Err(CompressionDictError::MissingMatch));

    let hash = [0x5au8; 32];
    let mut hbuf = [0u8; 64];
    let mut hsink = SliceSink::new(&mut hbuf);
    AvailableDictionary::encode_hash(&hash, &mut hsink).unwrap();
    let avail = AvailableDictionary::parse(hsink.as_slice()).unwrap();
    assert_eq!(avail.decode_hash().unwrap(), hash);
    assert_eq!(AvailableDictionary::parse(b":AAAA:"), Err(CompressionDictError::InvalidHashLength));

    let did = DictionaryId::parse(b"\"dict-123\"").unwrap();
    assert_eq!(did.id, b"dict-123");
    let mut dbuf = [0u8; 32];
    let mut dsink = SliceSink::new(&mut dbuf);
    did.encode(&mut dsink).unwrap();
    assert_eq!(dsink.as_slice(), b"\"dict-123\"");

    let too_long = [b'a'; MAX_DICTIONARY_ID_LEN + 1];
    assert_eq!(DictionaryId::new(&too_long).encode(&mut dsink), Err(CompressionDictError::IdTooLong));
}

#[test]
fn hot_path_validation_underscore_17_32_connection_and_ge32_values() {
    // 1. Single-token custom Connection header stays valid; framing header in Connection rejected
    let raw_custom_conn = b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: x-custom-hop\r\n\r\n";
    let hs_custom = [Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 11 } }, Header { name: Span { off: 35, len: 10 }, value: Span { off: 47, len: 12 } }];
    let cfg = SecureConfig::default();
    let m1 = validate_request_headers_strict(raw_custom_conn, &hs_custom, &cfg, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).unwrap();
    let m2 = validate_preparsed_request_headers(raw_custom_conn, &hs_custom, &cfg, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).unwrap();
    assert_eq!(m1, m2);
    assert!(!m1.connection.has_close() && !m1.connection.has_keep_alive() && !m1.connection.has_upgrade());

    let raw_bad_conn = b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: Content-Length\r\n\r\n";
    let hs_bad = [Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 11 } }, Header { name: Span { off: 35, len: 10 }, value: Span { off: 47, len: 14 } }];
    assert_eq!(validate_request_headers_strict(raw_bad_conn, &hs_bad, &cfg, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })), Err(SecureError::ConnectionListsFramingHeader));
    assert_eq!(validate_preparsed_request_headers(raw_bad_conn, &hs_bad, &cfg, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })), Err(SecureError::ConnectionListsFramingHeader));

    // 2. 17..=32B header name with underscore on trusted path with strict_no_underscores
    let raw_us = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Custom-Long_Header: ok\r\n\r\n";
    let hs_us = [Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 11 } }, Header { name: Span { off: 35, len: 20 }, value: Span { off: 57, len: 2 } }];
    let strict_us = SecureConfig::default().with_strict_no_underscores(true);
    assert_eq!(validate_preparsed_request_headers(raw_us, &hs_us, &strict_us, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })), Err(SecureError::UnderscoreInHeaderName));

    // 3. >= 32B and > 64B header value validation (exercises is_all_ascii_range_32_64 and _gt64)
    let mut raw_long = [0u8; 256];
    let prefix = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Long: ";
    raw_long[..prefix.len()].copy_from_slice(prefix);
    for len in [32usize, 48, 64, 65, 128] {
        let voff = prefix.len();
        raw_long[voff..voff + len].fill(b'a');
        raw_long[voff + len..voff + len + 4].copy_from_slice(b"\r\n\r\n");
        let total = voff + len + 4;
        let hs = [Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 11 } }, Header { name: Span { off: 35, len: 6 }, value: Span { off: voff as u32, len: len as u32 } }];
        assert!(validate_request_headers_strict(&raw_long[..total], &hs, &cfg, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).is_ok());

        // Inject CTL byte at last position -> must fail
        raw_long[voff + len - 1] = 0x07;
        assert_eq!(validate_request_headers_strict(&raw_long[..total], &hs, &cfg, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })), Err(SecureError::MalformedHeaderValue));
    }

    // 4. Alt-Svc merged :port" encoding, Server-Timing SWAR scan, Redirect single-pass scan
    let mut abuf = [0u8; 128];
    let mut asink = SliceSink::new(&mut abuf);
    encode_entries(&[AltSvcEntry::new(b"h3", Some(b"cdn.example.com"), 443).with_max_age(3600).with_persist(true), AltSvcEntry::new(b"h2", None, 8443)], &mut asink).unwrap();
    assert_eq!(asink.as_slice(), b"h3=\"cdn.example.com:443\"; ma=3600; persist=1, h2=\":8443\"");
    assert_eq!(AltSvc::parse(asink.as_slice()).unwrap().iter().count(), 2);

    let mut stbuf = [0u8; 128];
    let mut stsink = SliceSink::new(&mut stbuf);
    encode_server_timing(&[ServerTimingMetric::new(b"database-query-primary").with_dur(b"12.34").with_desc(b"hit")], &mut stsink).unwrap();
    let parsed_m = parse_server_timing(stsink.as_slice()).next().unwrap().unwrap();
    assert_eq!((parsed_m.name, parsed_m.dur, parsed_m.desc), (b"database-query-primary".as_slice(), Some(b"12.34".as_slice()), Some(b"hit".as_slice())));

    assert_eq!(parse_uri_origin(b"https://user:pass@example.com/a"), Err(RedirectError::InvalidUri));
    assert_eq!(parse_uri_origin(b"https://example.com/a\r\nb"), Err(RedirectError::InvalidUri));
    assert_eq!(classify_redirect(b"https://example.com:443/a", b"https://example.com/b").unwrap(), RedirectRelation::SameOrigin);
    assert_eq!(classify_redirect(b"https://example.com/a", b"http://example.com/b").unwrap(), RedirectRelation::SchemeDowngrade);
    let mut hbuf = [0u8; 64];
    let mut hsink = SliceSink::new(&mut hbuf);
    format_host_for_uri(b"https://example.com:8443/path", &mut hsink).unwrap();
    assert_eq!(hsink.as_slice(), b"example.com:8443");
}

#[test]
fn browser_sec_o1_token_dispatch_and_staged_encoders() {
    use marbhttp_header_secure::altsvc::{encode_entries, AltSvcEntry, AltSvcError};
    use marbhttp_header_secure::browser_sec::{BrowserSecError, CrossOriginEmbedderPolicy, CrossOriginOpenerPolicy, CrossOriginResourcePolicy, SecFetchDest, SecFetchMode, SecFetchSite};
    use marbhttp_header_secure::http_sig::{encode_signature, encode_signature_base, encode_signature_input, ComponentId, DerivedComponent, HttpSigError, SignatureParams};
    use marbhttp_header_secure::server_timing::{encode_server_timing, ServerTimingError, ServerTimingMetric};
    use marbhttp_header_secure::ByteSink;

    // All 21 SecFetchDest variants + same-(len, first_byte) negatives
    let all_dests: &[(&[u8], SecFetchDest)] = &[
        (b"audio", SecFetchDest::Audio),
        (b"audioworklet", SecFetchDest::Audioworklet),
        (b"document", SecFetchDest::Document),
        (b"embed", SecFetchDest::Embed),
        (b"empty", SecFetchDest::Empty),
        (b"font", SecFetchDest::Font),
        (b"frame", SecFetchDest::Frame),
        (b"iframe", SecFetchDest::Iframe),
        (b"image", SecFetchDest::Image),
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
    for bad in [b"emxxx".as_slice(), b"audi0", b"font1", b"serviceworkeX", b"AUDIO", b"x"] {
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
    let mut big = [0u8; 600];
    let mut sink = SliceSink::new(&mut big);
    let n = encode_server_timing(&metrics, &mut sink).unwrap();
    assert!(n > 400);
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
    let mut abig = [0u8; 512];
    let mut asink = SliceSink::new(&mut abig);
    let an = encode_entries(&entries, &mut asink).unwrap();
    assert!(an > 256);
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
    let mut sbig = [0u8; 1024];
    let mut ssink = SliceSink::new(&mut sbig);
    let sn = encode_signature_base(
        &comps,
        &params,
        |c| match c.name {
            b"@method" => Some(b"POST".as_slice()),
            b"x-payload-a" => Some(&val_a),
            b"x-payload-b" => Some(&val_b),
            _ => None,
        },
        &mut ssink,
    )
    .unwrap();
    assert!(sn > 600);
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

    let mut inp = [0u8; 256];
    let mut inp_sink = SliceSink::new(&mut inp);
    encode_signature_input(b"sig1", &comps, &params, &mut inp_sink).unwrap();
    assert!(inp_sink.as_slice().starts_with(b"sig1=(\"@method\" \"x-payload-a\" \"x-payload-b\");created=1700000000;keyid=\"k1\""));

    let raw_sig = [0xABu8; 64];
    let mut sig_buf = [0u8; 128];
    let mut sig_sink = SliceSink::new(&mut sig_buf);
    encode_signature(b"sig1", &raw_sig, &mut sig_sink).unwrap();
    assert!(sig_sink.as_slice().starts_with(b"sig1=:") && sig_sink.as_slice().ends_with(b":"));
}

#[cfg(feature = "alloc")]
#[test]
fn alloc_fast_paths_server_timing_and_content_disposition_string() {
    extern crate alloc;
    use alloc::vec::Vec;
    use marbhttp_header_secure::content_disposition::{ContentDisposition, DispositionError};
    use marbhttp_header_secure::server_timing::ServerTimingMetric;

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
