//! Integration tests for RFC 9211/9651/9842 SFV provenance & URLPattern conformance,
//! SHA-2/HMAC/Ed25519 zeroization regressions, and previously untested public APIs.

#[cfg(feature = "alloc")]
extern crate alloc;

use marbhttp_header_secure::{
    cache::{calculate_age, calculate_freshness_lifetime, CacheOptions, CachePolicyMeta, CacheRequest, CacheResponse, ExpiresHeader},
    cdn_cache::{encode_cache_status, parse_cache_status, CacheIdentifier, CacheStatusEntry, CdnCacheError},
    client_cert::{ClientCertChain, ClientCertError},
    compression_dict::{CompressionDictError, DictionaryId, DictionaryMatchPolicy, UseAsDictionary, MAX_DICTIONARY_ID_LEN},
    cond::{CacheControl, Vary},
    csp::ContentSecurityPolicy,
    digest::{DigestError, UnencodedDigest, WantUnencodedDigest},
    media::unescape_quoted_param,
    sfv::SfvError,
    sig_crypto::{ed25519_public_key, ed25519_sign, ed25519_verify, hmac_sha256, hmac_sha512, verify_hmac_sha256, verify_hmac_sha512, Sha256, Sha384, Sha512},
    Incremental, SliceSink, TypedHeader, UploadComplete, UploadLength, UploadLimit, UploadOffset,
};

fn enc_stack<const N: usize, E: core::fmt::Debug>(f: impl FnOnce(&mut SliceSink<'_>) -> Result<usize, E>) -> ([u8; N], usize) {
    let mut buf = [0u8; N];
    let mut sink = SliceSink::new(&mut buf);
    let n = f(&mut sink).unwrap();
    (buf, n)
}

#[test]
fn cache_status_entry_wire_provenance_no_double_escape_and_programmatic_escaping() {
    // 1. Parsed wire slices with escaped quotes and backslashes must round-trip verbatim without double-escaping.
    let wire = br#""CDN \"Edge\" \\1";hit;key="a\"b\\c";detail="err \"42\" \\x""#;
    let parsed = parse_cache_status(wire).next().unwrap().unwrap();
    assert_eq!(parsed.cache, CacheIdentifier::String(br#"CDN \"Edge\" \\1"#));
    assert_eq!(parsed.key, Some(br#"a\"b\\c"#.as_slice()));
    assert_eq!(parsed.detail, Some(br#"err \"42\" \\x"#.as_slice()));

    let (buf, n) = enc_stack::<256, _>(|s| parsed.encode(s));
    assert_eq!(&buf[..n], wire);

    let (buf_list, n_list) = enc_stack::<256, _>(|s| encode_cache_status(&[parsed], s));
    assert_eq!(&buf_list[..n_list], wire);

    // 2. Programmatic strings containing raw quotes/backslashes (including sequences that resemble SFV escapes!)
    //    must ALWAYS be escaped cleanly.
    let prog = CacheStatusEntry::string(br#"CDN "Edge" \1"#).with_hit(true).with_key(br#"a\"b\\c"#).with_detail(br#"err "42" \\x"#);
    let (pbuf, pn) = enc_stack::<256, _>(|s| prog.encode(s));
    assert_eq!(&pbuf[..pn], br#""CDN \"Edge\" \\1";hit;key="a\\\"b\\\\c";detail="err \"42\" \\\\x""#);

    // Re-parsing the programmatically encoded wire output preserves the exact wire form on subsequent encode.
    let reparsed = parse_cache_status(&pbuf[..pn]).next().unwrap().unwrap();
    let (rbuf, rn) = enc_stack::<256, _>(|s| reparsed.encode(s));
    assert_eq!(&rbuf[..rn], &pbuf[..pn]);

    // 3. Mixed provenance: parsed entry whose key/detail are overwritten programmatically via builder setters.
    let mixed = parsed.with_key(br#"new\"key"#).with_detail(br#"new\detail"#);
    let (mbuf, mn) = enc_stack::<256, _>(|s| mixed.encode(s));
    assert_eq!(&mbuf[..mn], br#""CDN \"Edge\" \\1";hit;key="new\\\"key";detail="new\\detail""#);

    // 4. Equality holds between parsed and programmatic entries with identical field bytes (no escapes).
    let plain_parsed = parse_cache_status(b"\"CDN Edge\";hit;key=\"k1\";detail=\"ok\"").next().unwrap().unwrap();
    let plain_prog = CacheStatusEntry::string(b"CDN Edge").with_hit(true).with_key(b"k1").with_detail(b"ok");
    assert_eq!(plain_parsed, plain_prog);

    // 5. Invalid programmatic control byte in key/detail is rejected cleanly.
    let bad = CacheStatusEntry::token(b"Edge").with_key(b"bad\x01key");
    let mut small = [0u8; 64];
    assert_eq!(bad.encode(&mut SliceSink::new(&mut small)), Err(CdnCacheError::InvalidDirective));
}

#[test]
fn compression_dict_sfv_escaping_programmatic_and_parsed_wire() {
    // Programmatic strings that LOOK like valid SFV escapes (\" or \\) MUST still be escaped!
    let prog_uad = UseAsDictionary::new(br#"/app/\"quoted\"/\\path"#).with_id(br#"id\"1\\2"#).with_type(b"raw");
    let (buf, n) = enc_stack::<256, _>(|s| prog_uad.encode(s));
    assert_eq!(&buf[..n], br#"match="/app/\\\"quoted\\\"/\\\\path", id="id\\\"1\\\\2", type=raw"#);

    // Parsing the encoded wire form and re-encoding must NOT double-escape.
    let parsed_uad = UseAsDictionary::parse(&buf[..n]).unwrap();
    let (rbuf, rn) = enc_stack::<256, _>(|s| parsed_uad.encode(s));
    assert_eq!(&rbuf[..rn], &buf[..n]);

    // Overwriting id programmatically on a parsed UseAsDictionary clears RAW_ID provenance.
    let overwritten = parsed_uad.with_id(br#"a\\b"#);
    let (obuf, on) = enc_stack::<256, _>(|s| overwritten.encode(s));
    assert_eq!(&obuf[..on], br#"match="/app/\\\"quoted\\\"/\\\\path", id="a\\\\b", type=raw"#);

    // DictionaryId programmatic escaping vs parsed wire round-trip.
    let prog_did = DictionaryId::new(br#"dict\"v1\\a"#);
    let (dbuf, dn) = enc_stack::<128, _>(|s| prog_did.encode(s));
    assert_eq!(&dbuf[..dn], br#""dict\\\"v1\\\\a""#);

    let parsed_did = DictionaryId::parse(&dbuf[..dn]).unwrap();
    let (drbuf, drn) = enc_stack::<128, _>(|s| parsed_did.encode(s));
    assert_eq!(&drbuf[..drn], &dbuf[..dn]);

    // Programmatic DictionaryId at exact MAX_DICTIONARY_ID_LEN + 1 with backslashes must fail IdTooLong
    // (previously unescaped_string_len heuristic undercounted programmatic `\\` pairs).
    let mut too_long = [b'\\'; MAX_DICTIONARY_ID_LEN + 1];
    too_long[0] = b'a';
    let mut sink_buf = [0u8; MAX_DICTIONARY_ID_LEN * 2 + 16];
    assert_eq!(DictionaryId::new(&too_long).encode(&mut SliceSink::new(&mut sink_buf)), Err(CompressionDictError::IdTooLong));
    assert_eq!(UseAsDictionary::new(b"/app/*").with_id(&too_long).encode(&mut SliceSink::new(&mut sink_buf)), Err(CompressionDictError::IdTooLong));
}

#[test]
fn compression_dict_urlpattern_authority_only_and_full_uri_normalization() {
    let policy = DictionaryMatchPolicy::new();
    let dict_uri = b"https://example.com/dict.bin";

    // 1. Authority-only full URI pattern matches root `/` and authority-only request URI.
    let auth_only = UseAsDictionary::new(b"https://EXAMPLE.COM:443");
    assert!(policy.matches_request(&auth_only, dict_uri, b"https://example.com/", None));
    assert!(policy.matches_request(&auth_only, dict_uri, b"https://example.com", None));
    assert!(policy.matches_request(&auth_only, dict_uri, b"HTTPS://EXAMPLE.COM:443/", None));
    assert!(!policy.matches_request(&auth_only, dict_uri, b"https://example.com/other", None));

    // 2. Authority-only with query normalizes missing `/` before `?`.
    let auth_query = UseAsDictionary::new(b"https://example.com?v=*");
    assert!(policy.matches_request(&auth_query, dict_uri, b"https://example.com/?v=42", None));
    assert!(policy.matches_request(&auth_query, dict_uri, b"https://example.com?v=42", None));
    assert!(!policy.matches_request(&auth_query, dict_uri, b"https://example.com/app?v=42", None));

    // 3. Full URI normalization: uppercase scheme/host, default port (443/80), leading-zero port, empty port, dot-segments.
    let full_pat = UseAsDictionary::new(b"HTTPS://Example.COM:0443/x/../app/*.js");
    assert!(policy.matches_request(&full_pat, dict_uri, b"https://example.com/app/main.js", None));
    assert!(policy.matches_request(&full_pat, dict_uri, b"https://EXAMPLE.COM:443/y/../app/main.js", None));
    assert!(!policy.matches_request(&full_pat, dict_uri, b"https://example.com:8443/app/main.js", None));

    let empty_port_pat = UseAsDictionary::new(b"https://example.com:/app/*.js");
    assert!(policy.matches_request(&empty_port_pat, dict_uri, b"https://example.com/app/main.js", None));

    let http_dict = b"http://example.com/dict.bin";
    let http_pat = UseAsDictionary::new(b"HTTP://EXAMPLE.COM:80/a/./b/../c/*");
    assert!(policy.matches_request(&http_pat, http_dict, b"http://example.com/a/c/file.js", None));

    // 4. IPv6 authority normalization.
    let v6_dict = b"https://[2001:db8::1]/dict.bin";
    let v6_pat = UseAsDictionary::new(b"https://[2001:DB8::1]:443");
    assert!(policy.matches_request(&v6_pat, v6_dict, b"https://[2001:db8::1]/", None));

    // 5. Scheme-relative (`//authority...`) normalization including authority-only and dot-segments.
    let proto_rel_auth = UseAsDictionary::new(b"//EXAMPLE.COM:443");
    assert!(policy.matches_request(&proto_rel_auth, b"HTTPS://example.com/dict.bin", b"https://example.com/", None));
    let proto_rel_dot = UseAsDictionary::new(b"//EXAMPLE.COM:443/x/../app/*.js");
    assert!(policy.matches_request(&proto_rel_dot, dict_uri, b"https://example.com/app/bundle.js", None));

    // 6. Relative path pattern with authority-only request URI + query (`https://example.com?v=1`) and dot-segments in request URI.
    let root_pat = UseAsDictionary::new(b"/");
    assert!(policy.matches_request(&root_pat, dict_uri, b"https://example.com?v=1", None));
    let app_pat = UseAsDictionary::new(b"/app/*.js");
    assert!(policy.matches_request(&app_pat, dict_uri, b"https://example.com/foo/../app/app.js", None));

    // 7. Direct tests for DictionaryMatchPolicy::is_supported_type and matches_url_pattern.
    assert!(policy.is_supported_type(&UseAsDictionary::new(b"/a")));
    assert!(policy.is_supported_type(&UseAsDictionary::new(b"/a").with_type(b"raw")));
    assert!(!policy.is_supported_type(&UseAsDictionary::new(b"/a").with_type(b"custom")));
    assert!(DictionaryMatchPolicy::new().with_require_raw_type(false).is_supported_type(&UseAsDictionary::new(b"/a").with_type(b"custom")));
    assert!(policy.matches_url_pattern(b"/app/*.js", b"/app/main.js"));
    assert!(!policy.matches_url_pattern(b"", b"/app/main.js"));
    assert!(!policy.matches_url_pattern(b"/app/([0-9]+).js", b"/app/123.js"));
}

#[cfg(feature = "alloc")]
#[test]
fn compression_dict_urlpattern_long_urls_over_2048_bytes() {
    let seg = "a".repeat(2200);
    let dict_uri = b"https://example.com/dict.bin";

    // 1. Long request URI (> 2048B) matched by a short pattern under default max_pattern_len.
    let policy_default = DictionaryMatchPolicy::new();
    let long_req = alloc::format!("https://example.com/x/../app/{seg}.js");
    let short_pat = UseAsDictionary::new(b"/app/*.js");
    assert!(policy_default.matches_request(&short_pat, dict_uri, long_req.as_bytes(), None));

    // 2. Long full URI pattern (> 2048B) with raised max_pattern_len uses seamless alloc fallback.
    let policy_long = DictionaryMatchPolicy::new().with_max_pattern_len(4096);
    let long_full_pat = alloc::format!("HTTPS://EXAMPLE.COM:443/x/../app/{seg}/*.js");
    let long_full_req = alloc::format!("https://example.com/app/{seg}/bundle.js");
    let uad_full = UseAsDictionary::new(long_full_pat.as_bytes());
    assert!(policy_long.matches_request(&uad_full, dict_uri, long_full_req.as_bytes(), None));
    // Still fails closed under default 2048B max_pattern_len.
    assert!(!policy_default.matches_request(&uad_full, dict_uri, long_full_req.as_bytes(), None));

    // 3. Long scheme-relative pattern (> 2048B).
    let long_proto_pat = alloc::format!("//EXAMPLE.COM:443/app/{seg}/*.js");
    let uad_proto = UseAsDictionary::new(long_proto_pat.as_bytes());
    assert!(policy_long.matches_request(&uad_proto, dict_uri, long_full_req.as_bytes(), None));

    // 4. Long relative pattern with dot segments (> 2048B).
    let long_rel_pat = alloc::format!("./app/{seg}/*.js");
    let uad_rel = UseAsDictionary::new(long_rel_pat.as_bytes());
    assert!(policy_long.matches_request(&uad_rel, dict_uri, long_full_req.as_bytes(), None));

    // 5. Long SFV-escaped parsed pattern (> 2048B) unescapes via alloc fallback.
    let long_sfv_wire = alloc::format!("match=\"/app/{seg}\\\\*.js\"");
    let uad_escaped = UseAsDictionary::parse(long_sfv_wire.as_bytes()).unwrap();
    let long_esc_req = alloc::format!("https://example.com/app/{seg}\\bundle.js");
    assert!(policy_long.matches_request(&uad_escaped, dict_uri, long_esc_req.as_bytes(), None));
}

#[test]
fn sig_crypto_sha2_reset_and_hmac_ed25519_regressions() {
    let mut h256 = Sha256::new();
    h256.update(b"TOP-SECRET-SHA256-KEY-MATERIAL-0123456789ABCDEF");
    h256.reset();
    assert_eq!(h256.clone().finalize(), Sha256::digest(b""));
    h256.update(b"ANOTHER-SECRET-PARTIAL-BLOCK-OVER-56-BYTES-0123456789ABCDEF012345");
    assert_eq!(h256.finalize_reset(), Sha256::digest(b"ANOTHER-SECRET-PARTIAL-BLOCK-OVER-56-BYTES-0123456789ABCDEF012345"));
    h256.update(b"abc");
    assert_eq!(h256.finalize(), Sha256::digest(b"abc"));

    let mut h512 = Sha512::new();
    h512.update(b"TOP-SECRET-SHA512-KEY-MATERIAL");
    h512.reset();
    assert_eq!(h512.clone().finalize(), Sha512::digest(b""));
    h512.update(&[0x5au8; 120]);
    assert_eq!(h512.finalize_reset(), Sha512::digest(&[0x5au8; 120]));

    let mut h384 = Sha384::new();
    h384.update(b"TOP-SECRET-SHA384-KEY-MATERIAL");
    h384.reset();
    assert_eq!(h384.clone().finalize(), Sha384::digest(b""));
    h384.update(b"abc");
    assert_eq!(h384.finalize_reset(), Sha384::digest(b"abc"));

    let long_key = [0xabu8; 160];
    let mac256 = hmac_sha256(&long_key, b"payload");
    assert!(verify_hmac_sha256(&long_key, b"payload", &mac256));
    assert!(!verify_hmac_sha256(&long_key, b"tampered", &mac256));

    let mac512 = hmac_sha512(&long_key, b"payload");
    assert!(verify_hmac_sha512(&long_key, b"payload", &mac512));
    assert!(!verify_hmac_sha512(&long_key, b"tampered", &mac512));

    let seed = [0x42u8; 32];
    let pk = ed25519_public_key(&seed);
    let sig = ed25519_sign(&seed, b"zeroize-regression");
    assert!(ed25519_verify(&pk, b"zeroize-regression", &sig));
    assert!(!ed25519_verify(&pk, b"other", &sig));
}

#[cfg(feature = "alloc")]
#[test]
fn sig_crypto_sha2_reset_and_finalize_reset_zeroize_buffers() {
    // 1. Sha256: reset() and finalize_reset() must zeroize internal block and state buffers.
    let fresh_256_dbg = alloc::format!("{:?}", Sha256::new());
    let mut h256 = Sha256::new();
    h256.update(b"TOP-SECRET-SHA256-KEY-MATERIAL-0123456789ABCDEF");
    h256.reset();
    assert_eq!(alloc::format!("{h256:?}"), fresh_256_dbg);

    h256.update(b"ANOTHER-SECRET-PARTIAL-BLOCK-OVER-56-BYTES-0123456789ABCDEF012345");
    let d1 = h256.finalize_reset();
    assert_eq!(d1, Sha256::digest(b"ANOTHER-SECRET-PARTIAL-BLOCK-OVER-56-BYTES-0123456789ABCDEF012345"));
    assert_eq!(alloc::format!("{h256:?}"), fresh_256_dbg);

    // 2. Sha512: reset() and finalize_reset() must zeroize internal 128-byte block and state buffers.
    let fresh_512_dbg = alloc::format!("{:?}", Sha512::new());
    let mut h512 = Sha512::new();
    h512.update(b"TOP-SECRET-SHA512-KEY-MATERIAL-0123456789ABCDEF0123456789ABCDEF");
    h512.reset();
    assert_eq!(alloc::format!("{h512:?}"), fresh_512_dbg);

    h512.update(&[0x5au8; 120]);
    let d512 = h512.finalize_reset();
    assert_eq!(d512, Sha512::digest(&[0x5au8; 120]));
    assert_eq!(alloc::format!("{h512:?}"), fresh_512_dbg);

    // 3. Sha384: reset() and finalize_reset() must zeroize inner Sha512 block and state buffers.
    let fresh_384_dbg = alloc::format!("{:?}", Sha384::new());
    let mut h384 = Sha384::new();
    h384.update(b"TOP-SECRET-SHA384-KEY-MATERIAL");
    h384.reset();
    assert_eq!(alloc::format!("{h384:?}"), fresh_384_dbg);

    h384.update(b"abc");
    let d384 = h384.finalize_reset();
    assert_eq!(d384, Sha384::digest(b"abc"));
    assert_eq!(alloc::format!("{h384:?}"), fresh_384_dbg);
}

#[test]
fn untested_public_apis_resumable_upload_digest_cert_cond_media_csp_cache() {
    // 1. Incremental, UploadComplete, UploadOffset, UploadLength, UploadLimit.
    let inc = Incremental::parse(b"?1").unwrap();
    assert_eq!(inc, Incremental::new(true));
    assert_eq!(Incremental::NAME.as_bytes(), b"incremental");
    let (ibuf, in_len) = enc_stack::<8, _>(|s| inc.encode(s));
    assert_eq!(&ibuf[..in_len], b"?1");
    assert_eq!(Incremental::parse(b"42"), Err(SfvError::InvalidValue));

    let uc = UploadComplete::parse(b"?0").unwrap();
    assert_eq!(uc, UploadComplete::new(false));
    assert_eq!(UploadComplete::NAME.as_bytes(), b"upload-complete");
    let (ucbuf, ucn) = enc_stack::<8, _>(|s| uc.encode(s));
    assert_eq!(&ucbuf[..ucn], b"?0");

    let uo = UploadOffset::parse(b"4096").unwrap();
    assert_eq!(uo, UploadOffset::new(4096));
    assert_eq!(UploadOffset::NAME.as_bytes(), b"upload-offset");
    let (uobuf, uon) = enc_stack::<16, _>(|s| uo.encode(s));
    assert_eq!(&uobuf[..uon], b"4096");
    assert_eq!(UploadOffset::parse(b"-1"), Err(SfvError::NumberOutOfRange));

    let ul = UploadLength::parse(b"1048576").unwrap();
    assert_eq!(ul, UploadLength::new(1_048_576));
    assert_eq!(UploadLength::NAME.as_bytes(), b"upload-length");
    let (ulbuf, uln) = enc_stack::<16, _>(|s| ul.encode(s));
    assert_eq!(&ulbuf[..uln], b"1048576");

    let lim = UploadLimit::new().with_max_size(10_000).with_min_size(10).with_expires(3600).with_max_append_size(4096).with_min_append_size(64);
    assert_eq!(UploadLimit::NAME.as_bytes(), b"upload-limit");
    let (lbuf, ln) = enc_stack::<128, _>(|s| lim.encode(s));
    let parsed_lim = UploadLimit::parse(&lbuf[..ln]).unwrap();
    assert_eq!(parsed_lim, lim);

    // 2. UnencodedDigest & WantUnencodedDigest.
    let ud_wire = b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:";
    let ud = UnencodedDigest::parse_strict(ud_wire).unwrap();
    assert_eq!(UnencodedDigest::NAME.as_bytes(), b"unencoded-digest");
    assert_eq!(ud.get(b"sha-256"), Some(b"X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=".as_slice()));
    let (udbuf, udn) = enc_stack::<128, _>(|s| ud.encode(s));
    assert_eq!(&udbuf[..udn], ud_wire);
    assert_eq!(UnencodedDigest::parse_strict(b"md5=:XrY7u+Ae7tCTyyK7j1rNww==:"), Err(DigestError::DeprecatedAlgorithm));

    let wud = WantUnencodedDigest::parse_strict(b"sha-256=10, md5=0").unwrap();
    assert_eq!(WantUnencodedDigest::NAME.as_bytes(), b"want-unencoded-digest");
    assert_eq!((wud.get(b"sha-256"), wud.get(b"md5")), (Some(10), Some(0)));
    let (wbuf, wn) = enc_stack::<64, _>(|s| wud.encode(s));
    assert_eq!(&wbuf[..wn], b"sha-256=10, md5=0");

    // 3. ClientCertChain.
    let chain_wire = b":AQID:, :BAUG:";
    let chain = ClientCertChain::parse(chain_wire).unwrap();
    assert_eq!(ClientCertChain::NAME.as_bytes(), b"client-cert-chain");
    assert_eq!(chain.len(), 2);
    assert!(!chain.is_empty());
    let mut it = chain.iter();
    assert_eq!(it.next().unwrap().unwrap().base64(), b"AQID");
    assert_eq!(it.next().unwrap().unwrap().base64(), b"BAUG");
    assert!(it.next().is_none());
    let (cbuf, cn) = enc_stack::<64, _>(|s| chain.encode(s));
    assert_eq!(&cbuf[..cn], chain_wire);
    assert_eq!(ClientCertChain::parse(b""), Err(ClientCertError::Empty));

    // 4. Vary::is_any and media::unescape_quoted_param.
    assert!(Vary::parse(b"*").unwrap().is_any());
    assert!(!Vary::parse(b"Accept-Encoding").unwrap().is_any());
    let mut uq_buf = [0u8; 32];
    assert_eq!(unescape_quoted_param(b"plain", &mut uq_buf), Some(b"plain".as_slice()));
    assert_eq!(unescape_quoted_param(br#"a\"b\\c"#, &mut uq_buf), Some(br#"a"b\c"#.as_slice()));
    let mut tiny = [0u8; 2];
    assert_eq!(unescape_quoted_param(br#"a\"b"#, &mut tiny), None);

    // 5. ContentSecurityPolicy / CspPolicy iterators.
    let csp_hdr = ContentSecurityPolicy::parse(b"default-src 'self'; img-src https: data:").unwrap();
    let csp = csp_hdr.policies().next().unwrap();
    let mut dir_it = csp.directives();
    let d0 = dir_it.next().unwrap();
    assert_eq!(d0.name, b"default-src");
    assert_eq!(d0.sources().next(), Some(b"'self'".as_slice()));
    let d1 = dir_it.next().unwrap();
    assert_eq!(d1.name, b"img-src");
    assert_eq!(d1.sources().count(), 2);
    assert!(dir_it.next().is_none());

    // 6. cache::{calculate_age, calculate_freshness_lifetime, CachePolicyMeta::{stale_if_error_with_request, satisfies_freshness}}.
    let age = calculate_age(None, 10, 100, 102, 112);
    assert_eq!(age, 22);
    let resp_cc = CacheControl::parse(b"max-age=60, stale-if-error=30").unwrap();
    let opts = CacheOptions::shared();
    let lifetime = calculate_freshness_lifetime(resp_cc, 200, None, ExpiresHeader::Absent, None, 100, &opts);
    assert_eq!(lifetime, 60);

    let req = CacheRequest::new(b"GET", b"https://example.com/item", &[]);
    let resp_hdrs: &[(&[u8], &[u8])] = &[(b"cache-control", b"max-age=60, stale-if-error=30")];
    let resp = CacheResponse::new(200, resp_hdrs);
    let meta = CachePolicyMeta::evaluate(&req, &resp, opts, 100, 100);
    assert!(meta.satisfies_freshness(CacheControl::default(), 150));
    assert!(!meta.satisfies_freshness(CacheControl::default(), 170));
    assert!(meta.stale_if_error_with_request(CacheControl::default(), 175));
    assert!(!meta.stale_if_error_with_request(CacheControl::default(), 200));
    let req_sie = CacheControl::parse(b"stale-if-error=120").unwrap();
    assert!(meta.stale_if_error_with_request(req_sie, 200));
}

#[cfg(feature = "alloc")]
#[test]
fn pool_acquire_key_ref_if_filters_unhealthy_idle_connections() {
    use marbhttp_header_secure::{AcquireOutcome, ConnectionPool, OriginKey, PoolConfig, PoolKeyRef};

    let mut pool: ConnectionPool<(u32, bool)> = ConnectionPool::new(PoolConfig::new());
    let origin = OriginKey::new(b"https", b"api.example.com", 443);
    let key_ref = PoolKeyRef::new(b"https", b"api.example.com", 443);

    // Reserve two slots, release one dead (false) and one alive (true).
    assert_eq!(pool.acquire_key_ref_if(key_ref, 10, |_| true), Ok(AcquireOutcome::NeedNew));
    assert_eq!(pool.acquire_key_ref_if(key_ref, 10, |_| true), Ok(AcquireOutcome::NeedNew));
    assert_eq!(pool.release(&origin, (1, true), 11), None);
    assert_eq!(pool.release(&origin, (2, false), 12), None);

    // LIFO pops (2, false) first, drops it as unhealthy, and returns (1, true).
    assert_eq!(pool.acquire_key_ref_if(key_ref, 13, |c| c.1), Ok(AcquireOutcome::Reused((1, true))));
    // Next acquire finds no idle connections and reserves a new slot.
    assert_eq!(pool.acquire_key_ref_if(key_ref, 14, |c| c.1), Ok(AcquireOutcome::NeedNew));
}
