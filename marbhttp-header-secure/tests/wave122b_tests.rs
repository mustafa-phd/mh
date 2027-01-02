//! Wave 122-B tests: RFC 9458 OHTTP, shared RFC 9209 Proxy-Status, shared RFC 9484 MASQUE IP/ICMP & URI templates,
//! and O(1) HeaderMap H2/H3 cleanliness metadata.

#[cfg(all(feature = "alloc", feature = "crypto"))]
use marbhttp_header_secure::ohttp::{
    encode_encapsulated_request, encode_encapsulated_response, encode_key_config, encode_key_configs, encode_request_info, parse_encapsulated_request, parse_encapsulated_response, parse_key_config, parse_key_configs,
    HpkeAeadId, HpkeKdfId, HpkeKemId, OhttpEncapsulatedRequest, OhttpEncapsulatedResponse, OhttpError, OhttpKeyConfig, OhttpSymmetricSuite, MEDIA_TYPE_OHTTP_KEYS, MEDIA_TYPE_OHTTP_REQ, MEDIA_TYPE_OHTTP_RES,
};
#[cfg(all(feature = "alloc", any(feature = "crypto", feature = "proto-h2-h3")))]
use marbhttp_header_secure::SliceSink;
#[cfg(all(feature = "alloc", feature = "proto-h2-h3"))]
use marbhttp_header_secure::{
    masque_ip::{build_icmpv4_time_exceeded, decrement_ip_ttl, ipv4_checksum, parse_icmp_error_packet, validate_ip_packet, IpPacketError},
    proxy_status::{encode_proxy_status, encode_proxy_status_entry, parse_proxy_status, ProxyErrorType, ProxyId, ProxyStatusEntry, ProxyStatusError},
    HeaderMap,
};

#[cfg(all(feature = "alloc", feature = "crypto"))]
#[test]
fn ohttp_request_and_response_roundtrip_and_bounds() {
    assert_eq!(MEDIA_TYPE_OHTTP_REQ, b"message/ohttp-req");
    assert_eq!(MEDIA_TYPE_OHTTP_RES, b"message/ohttp-res");
    assert_eq!(MEDIA_TYPE_OHTTP_KEYS, b"application/ohttp-keys");

    let enc_key = [0xabu8; 32];
    let ciphertext = b"encrypted-bhttp-request-payload";
    let req = OhttpEncapsulatedRequest { key_id: 7, kem_id: HpkeKemId::DhkemX25519HkdfSha256 as u16, kdf_id: HpkeKdfId::HkdfSha256 as u16, aead_id: HpkeAeadId::Aes128Gcm as u16, enc: &enc_key, ciphertext };
    let mut wire = Vec::new();
    let written = encode_encapsulated_request(&req, &mut wire).unwrap();
    assert_eq!(written, wire.len());

    let parsed = parse_encapsulated_request(&wire).unwrap();
    assert_eq!(parsed, req);

    // HPKE info builder
    let mut info = Vec::new();
    let info_len = encode_request_info(req.key_id, req.kem_id, req.kdf_id, req.aead_id, &mut info).unwrap();
    assert_eq!(info_len, 29);

    // Transactional rollback on SliceSink overflow
    let mut small = [0u8; 8];
    let mut sink = SliceSink::new(&mut small);
    assert_eq!(encode_encapsulated_request(&req, &mut sink), Err(OhttpError::BufferTooSmall));
    assert_eq!(sink.as_slice().len(), 0);

    // Reject invalid enc_len / short ciphertext / truncated input
    let bad_enc = OhttpEncapsulatedRequest { enc: &[], ..req };
    assert_eq!(encode_encapsulated_request(&bad_enc, &mut Vec::new()), Err(OhttpError::InvalidLength));
    let short_ct = OhttpEncapsulatedRequest { ciphertext: &[1, 2, 3], ..req };
    assert_eq!(encode_encapsulated_request(&short_ct, &mut Vec::new()), Err(OhttpError::CiphertextTooShort));
    assert_eq!(parse_encapsulated_request(&wire[..6]), Err(OhttpError::Truncated));

    // Encapsulated Response roundtrip
    let nonce = [0x55u8; 16];
    let resp_ct = b"encrypted-bhttp-response";
    let res = OhttpEncapsulatedResponse { response_nonce: &nonce, ciphertext: resp_ct };
    let mut rwire = Vec::new();
    let rwritten = encode_encapsulated_response(&res, HpkeAeadId::Aes128Gcm, &mut rwire).unwrap();
    assert_eq!(rwritten, rwire.len());
    let rparsed = parse_encapsulated_response(&rwire, HpkeAeadId::Aes128Gcm).unwrap();
    assert_eq!(rparsed, res);
    assert_eq!(parse_encapsulated_response(&rwire[..nonce.len()], HpkeAeadId::Aes128Gcm), Err(OhttpError::CiphertextTooShort));
}

#[cfg(all(feature = "alloc", feature = "crypto"))]
#[test]
fn ohttp_key_config_and_list_roundtrip() {
    let pk = [0x11u8; 32];
    let sym_bytes: [u8; 8] = [0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x02];
    let cfg = OhttpKeyConfig { key_id: 1, kem_id: HpkeKemId::DhkemX25519HkdfSha256 as u16, public_key: &pk, symmetric_algorithms: &sym_bytes };
    let mut cfg_wire = Vec::new();
    let n = encode_key_config(&cfg, &mut cfg_wire).unwrap();
    assert_eq!(n, cfg_wire.len());

    let (parsed, used) = parse_key_config(&cfg_wire).unwrap();
    assert_eq!(used, cfg_wire.len());
    assert_eq!(parsed, cfg);
    let decoded_suites: Vec<OhttpSymmetricSuite> = parsed.suites().collect();
    assert_eq!(decoded_suites, vec![OhttpSymmetricSuite { kdf_id: 0x0001, aead_id: 0x0001 }, OhttpSymmetricSuite { kdf_id: 0x0001, aead_id: 0x0002 },]);

    // Key config list roundtrip
    let mut list_wire = Vec::new();
    let ln = encode_key_configs(&[cfg, cfg], &mut list_wire).unwrap();
    assert_eq!(ln, list_wire.len());
    let entries: Vec<OhttpKeyConfig<'_>> = parse_key_configs(&list_wire).collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0], cfg);
    assert_eq!(entries[1], cfg);

    // Reject unknown KEM
    let mut bad_kem = cfg_wire.clone();
    bad_kem[1] = 0xff;
    bad_kem[2] = 0xff;
    assert_eq!(parse_key_config(&bad_kem), Err(OhttpError::UnsupportedKem));
}

#[cfg(all(feature = "alloc", feature = "proto-h2-h3"))]
#[test]
fn shared_proxy_status_roundtrip_and_errors() {
    let entry = ProxyStatusEntry::with_token("edge-proxy")
        .with_error(ProxyErrorType::DnsTimeout)
        .with_next_hop("upstream.example:443")
        .with_next_protocol(b"h3".as_slice())
        .with_received_status(504)
        .with_details("resolver timed out")
        .with_rcode("SERVFAIL");
    let mut wire = Vec::new();
    let n = encode_proxy_status_entry(&entry, &mut wire).unwrap();
    assert_eq!(n, wire.len());
    let parsed = parse_proxy_status(&wire).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].proxy, ProxyId::Token("edge-proxy".into()));
    assert_eq!(parsed[0].error, Some(ProxyErrorType::DnsTimeout));
    assert_eq!(parsed[0].received_status, Some(504));
    assert_eq!(parsed[0].recommended_status_code(), 504);

    // Multi-entry list + transactional overflow check
    let mut list_wire = Vec::new();
    encode_proxy_status(&[entry.clone(), ProxyStatusEntry::with_string("hop-2")], &mut list_wire).unwrap();
    assert_eq!(parse_proxy_status(&list_wire).unwrap().len(), 2);

    let mut tiny = [0u8; 4];
    let mut sink = SliceSink::new(&mut tiny);
    assert_eq!(encode_proxy_status_entry(&entry, &mut sink), Err(ProxyStatusError::BufferTooSmall));
    assert_eq!(sink.as_slice().len(), 0);
}

#[cfg(all(feature = "alloc", feature = "proto-h2-h3"))]
#[test]
fn shared_masque_ip_and_header_map_h2_h3_clean_flag() {
    let mut pkt: [u8; 20] = [0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x02, 0x11, 0x00, 0x00, 192, 0, 2, 10, 198, 51, 100, 1];
    let csum = ipv4_checksum(&pkt);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    let info = validate_ip_packet(&pkt).unwrap();
    assert_eq!((info.version, info.ttl), (4, 2));
    let dec = decrement_ip_ttl(&mut pkt).unwrap();
    assert_eq!(dec.ttl, 1);
    assert_eq!(decrement_ip_ttl(&mut pkt), Err(IpPacketError::TtlExpired));
    let mut icmp = Vec::new();
    build_icmpv4_time_exceeded(core::net::Ipv4Addr::new(192, 0, 2, 1), &pkt, &mut icmp).unwrap();
    assert_eq!(parse_icmp_error_packet(&icmp).unwrap().icmp_type, 11);

    // HeaderMap O(1) H2/H3 connection-header cleanliness
    let mut hm = HeaderMap::new();
    hm.insert(b"content-type", b"application/json").unwrap();
    hm.insert(b"x-custom", b"ok").unwrap();
    assert!(hm._is_h2_h3_connection_clean());
    assert!(hm._all_custom_names_lowercase());

    hm.insert(b"connection", b"keep-alive").unwrap();
    assert!(!hm._is_h2_h3_connection_clean());
    hm.remove(b"connection");
    assert!(hm._is_h2_h3_connection_clean());

    hm.insert(b"Keep-Alive", b"timeout=5").unwrap();
    assert!(!hm._is_h2_h3_connection_clean());
    assert!(!hm._all_custom_names_lowercase());
}

#[cfg(all(feature = "alloc", feature = "crypto"))]
#[test]
fn ohttp_rejects_export_only_aead_0xffff() {
    let pk = [0x22u8; 32];
    let bad_sym: [u8; 4] = [0x00, 0x01, 0xff, 0xff];
    let cfg = OhttpKeyConfig { key_id: 1, kem_id: HpkeKemId::DhkemX25519HkdfSha256 as u16, public_key: &pk, symmetric_algorithms: &bad_sym };
    assert_eq!(encode_key_config(&cfg, &mut Vec::new()), Err(OhttpError::UnsupportedAead));
    assert_eq!(encode_key_configs(&[cfg], &mut Vec::new()), Err(OhttpError::UnsupportedAead));
    assert_eq!(encode_request_info(1, HpkeKemId::DhkemX25519HkdfSha256 as u16, HpkeKdfId::HkdfSha256 as u16, 0xFFFF, &mut Vec::new()), Err(OhttpError::UnsupportedAead));

    // Also reject 0xFFFF when parsing wire bytes directly
    let good_sym: [u8; 4] = [0x00, 0x01, 0x00, 0x01];
    let good_cfg = OhttpKeyConfig { key_id: 1, kem_id: HpkeKemId::DhkemX25519HkdfSha256 as u16, public_key: &pk, symmetric_algorithms: &good_sym };
    let mut wire = Vec::new();
    encode_key_config(&good_cfg, &mut wire).unwrap();
    let n = wire.len();
    wire[n - 2] = 0xff;
    wire[n - 1] = 0xff;
    assert_eq!(parse_key_config(&wire), Err(OhttpError::UnsupportedAead));
}

#[cfg(all(feature = "alloc", feature = "proto-h2-h3"))]
#[test]
fn proxy_status_htab_streaming_alpn_and_encode_bounds() {
    use marbhttp_header_secure::proxy_status::{parse_proxy_status_with, MAX_PROXY_STATUS_ENTRIES, MAX_PROXY_STATUS_HEADER_LEN, MAX_PROXY_STATUS_PARAM_LEN};
    use std::borrow::Cow;

    // HTAB OWS leading, trailing, and around comma is accepted; empty/whitespace-only still rejected
    assert_eq!(parse_proxy_status(b""), Err(ProxyStatusError::InvalidHeaderValue));
    assert_eq!(parse_proxy_status(b" \t "), Err(ProxyStatusError::InvalidHeaderValue));
    let parsed = parse_proxy_status(b"\t edge1;next-protocol=:aDI=:\t,\t edge2;next-protocol=:aDM=:\t").unwrap();
    assert_eq!(parsed.len(), 2);
    assert!(matches!(&parsed[0].next_protocol, Some(Cow::Borrowed(b"h2"))));
    assert!(matches!(&parsed[1].next_protocol, Some(Cow::Borrowed(b"h3"))));

    // Static ALPN fast paths for http/1.1, http/1.0, and custom ALPN + invalid non-canonical padding rejection
    let h11 = parse_proxy_status(b"p;next-protocol=:aHR0cC8xLjE=:").unwrap();
    assert!(matches!(&h11[0].next_protocol, Some(Cow::Borrowed(b"http/1.1"))));
    let h10 = parse_proxy_status(b"p;next-protocol=:aHR0cC8xLjA=:").unwrap();
    assert!(matches!(&h10[0].next_protocol, Some(Cow::Borrowed(b"http/1.0"))));
    let custom = parse_proxy_status(b"p;next-protocol=:c3BkeS8zLjE=:").unwrap();
    assert_eq!(custom[0].next_protocol.as_deref(), Some(b"spdy/3.1".as_slice()));
    assert_eq!(parse_proxy_status(b"p;next-protocol=:aDJ=:"), Err(ProxyStatusError::InvalidHeaderValue));

    // Streaming parse_proxy_status_with avoids allocating a Vec
    let mut seen = 0usize;
    let mut saw_b = false;
    parse_proxy_status_with(b"a, b, c", |entry| {
        seen += 1;
        if entry.proxy == ProxyId::Token(Cow::Borrowed("b")) {
            saw_b = true;
        }
    })
    .unwrap();
    assert_eq!(seen, 3);
    assert!(saw_b);

    // Encode upper bounds: >MAX_PROXY_STATUS_ENTRIES, >MAX_PROXY_STATUS_PARAM_LEN, >MAX_PROXY_STATUS_HEADER_LEN
    let too_many: Vec<_> = (0..=MAX_PROXY_STATUS_ENTRIES).map(|_| ProxyStatusEntry::with_token("p")).collect();
    assert_eq!(encode_proxy_status(&too_many, &mut Vec::new()), Err(ProxyStatusError::InvalidHeaderValue));
    let long_detail = "x".repeat(MAX_PROXY_STATUS_PARAM_LEN + 1);
    let long_entry = ProxyStatusEntry::with_token("p").with_details(long_detail);
    assert_eq!(encode_proxy_status_entry(&long_entry, &mut Vec::new()), Err(ProxyStatusError::InvalidHeaderValue));
    let big_param = "a".repeat(MAX_PROXY_STATUS_PARAM_LEN);
    let mut big_entries = Vec::new();
    let needed = (MAX_PROXY_STATUS_HEADER_LEN / MAX_PROXY_STATUS_PARAM_LEN) + 2;
    for _ in 0..needed.min(MAX_PROXY_STATUS_ENTRIES) {
        big_entries.push(ProxyStatusEntry::with_token("p").with_details(big_param.clone()).with_next_hop(big_param.clone()));
    }
    assert_eq!(encode_proxy_status(&big_entries, &mut Vec::new()), Err(ProxyStatusError::InvalidHeaderValue));
}

#[cfg(feature = "extensions")]
#[test]
fn compression_dict_scheme_colon_and_pre_unescape_bound() {
    use marbhttp_header_secure::compression_dict::{DictionaryMatchPolicy, UseAsDictionary};

    // Colon in relative path segment (invalid RFC 3986 scheme before ':') must not be misclassified as a scheme
    let dict = UseAsDictionary::parse(br#"match="/v1:items/*""#).unwrap();
    let pol = DictionaryMatchPolicy::new();
    assert!(pol.matches_request(&dict, b"https://example.com/dict", b"https://example.com/v1:items/42", None));
    assert!(!pol.matches_request(&dict, b"https://example.com/dict", b"https://example.com/v2:items/42", None));

    // Escaped pattern exceeding max_pattern_len must be rejected before unescaping
    let escaped = UseAsDictionary::parse(br#"match="/a\"b\"c\"d\"e""#).unwrap();
    let tight = DictionaryMatchPolicy::new().with_max_pattern_len(4);
    assert!(!tight.matches_request(&escaped, b"https://example.com/dict", b"https://example.com/a\"b\"c\"d\"e", None));
    let loose = DictionaryMatchPolicy::new().with_max_pattern_len(32);
    assert!(loose.matches_request(&escaped, b"https://example.com/dict", b"https://example.com/a\"b\"c\"d\"e", None));
}

#[cfg(feature = "crypto")]
#[test]
fn http_sig_large_dup_table_more_than_8_components() {
    use marbhttp_header_secure::http_sig::{HttpSigError, SignatureInput};

    let unique = br#"sig1=("@method" "@authority" "@path" "host" "date" "content-type" "content-length" "x-a" "x-b" "x-c");created=1700000000"#;
    let parsed = SignatureInput::parse(unique).unwrap();
    assert_eq!(parsed.iter().count(), 1);

    let dup = br#"sig1=("@method" "@authority" "@path" "host" "date" "content-type" "content-length" "x-a" "x-b" "host");created=1700000000"#;
    assert_eq!(SignatureInput::parse(dup), Err(HttpSigError::DuplicateComponent));
}

#[cfg(feature = "alloc")]
#[test]
fn head_from_parsed_and_content_range_direct_format() {
    use marbhttp_header_secure::{ContentRange, Header, RequestHead, ResponseHead, SecureConfig, Span};

    let raw_req = b"GET /hello HTTP/1.1\r\nHost: example.com\r\nX-Test: 123\r\n\r\n";
    let req_hs = [Header { name: Span { off: 21, len: 4 }, value: Span { off: 27, len: 11 } }, Header { name: Span { off: 40, len: 6 }, value: Span { off: 48, len: 3 } }];
    let cfg = SecureConfig::new();
    let req = RequestHead::from_parsed(raw_req, Span { off: 0, len: 3 }, Span { off: 4, len: 6 }, 1, &req_hs, &cfg).unwrap();
    assert_eq!(req.headers().get(b"host"), Some(b"example.com".as_slice()));
    assert_eq!(req.headers().get(b"x-test"), Some(b"123".as_slice()));

    let raw_res = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Resp: ok\r\n\r\nhello";
    let res_hs = [Header { name: Span { off: 17, len: 14 }, value: Span { off: 33, len: 1 } }, Header { name: Span { off: 36, len: 6 }, value: Span { off: 44, len: 2 } }];
    let res = ResponseHead::from_parsed(raw_res, 1, 200, &res_hs).unwrap();
    assert_eq!(res.headers().get(b"content-length"), Some(b"5".as_slice()));
    assert_eq!(res.headers().get(b"x-resp"), Some(b"ok".as_slice()));

    let cr = ContentRange::Bytes { start: 0, end: 499, complete_len: Some(1234) };
    let mut buf = [0u8; 32];
    assert_eq!(cr.format_into(&mut buf), Some("bytes 0-499/1234"));
    let mut small = [0u8; 8];
    assert!(cr.format_into(&mut small).is_none());
}

mod wave122b_core_nostd {
    #[cfg(feature = "extensions")]
    use marbhttp_header_secure::browser_sec::{
        evaluate_fetch_metadata, BrowserSecError, ClearSiteData, CrossOriginEmbedderPolicy, CrossOriginOpenerPolicy, CrossOriginResourcePolicy, FetchMetadataDecision, PermissionsAllowlist, PermissionsPolicy,
        PermissionsPolicyBuilder, ReferrerPolicy, SecFetchDest, SecFetchMode, SecFetchSite, SecFetchUser, XContentTypeOptions, XFrameOptions,
    };
    #[cfg(feature = "proto-h2-h3")]
    use marbhttp_header_secure::capsule::{decode_capsule, decode_raw_capsule, encode_capsule, encode_raw_capsule_parts, Capsule, CapsuleCodecError, CAPSULE_TYPE_DATAGRAM};
    #[cfg(feature = "proto-h2-h3")]
    use marbhttp_header_secure::varint::{decode_varint, decode_varint_minimal, encode_varint, encode_varint_into, varint_len, VarIntError, MAX_VARINT, MAX_VARINT_1B, MAX_VARINT_2B, MAX_VARINT_4B};
    #[cfg(any(feature = "proto-h2-h3", feature = "extensions"))]
    use marbhttp_header_secure::{SinkOverflow, SliceSink};

    #[cfg(feature = "proto-h2-h3")]
    #[test]
    fn quic_varint_and_capsule_all_errors_and_boundaries() {
        let cases: &[(u64, usize)] = &[(0, 1), (MAX_VARINT_1B, 1), (MAX_VARINT_1B + 1, 2), (MAX_VARINT_2B, 2), (MAX_VARINT_2B + 1, 4), (MAX_VARINT_4B, 4), (MAX_VARINT_4B + 1, 8), (MAX_VARINT, 8)];
        for &(val, expected_len) in cases {
            assert_eq!(varint_len(val), Some(expected_len));
            let mut buf = [0u8; 8];
            let n = encode_varint(val, &mut buf).unwrap();
            assert_eq!(n, expected_len);
            assert_eq!(decode_varint(&buf[..n]), Ok((val, expected_len)));
            assert_eq!(decode_varint_minimal(&buf[..n]), Ok((val, expected_len)));
            assert_eq!(decode_varint(&buf[..n - 1]), Err(VarIntError::Incomplete));
            assert_eq!(encode_varint(val, &mut buf[..expected_len - 1]), Err(VarIntError::BufferTooSmall));
            let mut small = [0u8; 8];
            let mut sink = SliceSink::new(&mut small[..expected_len - 1]);
            assert_eq!(encode_varint_into(val, &mut sink), Err(VarIntError::BufferTooSmall));
        }

        // VarIntError::Overflow and VarIntError::NonMinimal (2B/4B/8B overlong)
        let mut buf = [0u8; 8];
        assert_eq!(varint_len(MAX_VARINT + 1), None);
        assert_eq!(encode_varint(MAX_VARINT + 1, &mut buf), Err(VarIntError::Overflow));
        assert_eq!(encode_varint_into(MAX_VARINT + 1, &mut SliceSink::new(&mut buf)), Err(VarIntError::Overflow));
        assert_eq!(decode_varint(&[]), Err(VarIntError::Incomplete));
        assert_eq!(decode_varint_minimal(&[0x40, 0x3f]), Err(VarIntError::NonMinimal));
        assert_eq!(decode_varint_minimal(&[0x80, 0x00, 0x3f, 0xff]), Err(VarIntError::NonMinimal));
        assert_eq!(decode_varint_minimal(&[0xc0, 0x00, 0x00, 0x00, 0x3f, 0xff, 0xff, 0xff]), Err(VarIntError::NonMinimal));

        // Capsule roundtrip (Datagram + Unknown) and all CapsuleCodecError variants
        let mut cbuf = [0u8; 64];
        let mut csink = SliceSink::new(&mut cbuf);
        let dg = Capsule::Datagram { payload: b"hello" };
        let dn = encode_capsule(&dg, &mut csink).unwrap();
        assert_eq!(decode_capsule(&cbuf[..dn], 64), Ok((dg, dn)));
        assert!(!dg.is_unknown());
        assert_eq!((dg.capsule_type(), dg.payload()), (CAPSULE_TYPE_DATAGRAM, b"hello".as_slice()));

        let unk = Capsule::Unknown { capsule_type: 0x190b_4d39, value: b"wt" };
        let mut ubuf = [0u8; 64];
        let mut usink = SliceSink::new(&mut ubuf);
        let un = encode_capsule(&unk, &mut usink).unwrap();
        assert_eq!(decode_capsule(&ubuf[..un], 64), Ok((unk, un)));
        assert!(unk.is_unknown());

        assert_eq!(decode_raw_capsule(&[], 64), Err(CapsuleCodecError::Incomplete));
        assert_eq!(decode_raw_capsule(&cbuf[..dn - 1], 64), Err(CapsuleCodecError::Incomplete));
        assert_eq!(decode_raw_capsule(&cbuf[..dn], 4), Err(CapsuleCodecError::TooLarge));
        let mut tiny = [0u8; 2];
        assert_eq!(encode_capsule(&dg, &mut SliceSink::new(&mut tiny)), Err(CapsuleCodecError::BufferTooSmall));
        assert_eq!(encode_raw_capsule_parts(MAX_VARINT + 1, b"", b"x", &mut SliceSink::new(&mut cbuf)), Err(CapsuleCodecError::VarIntOverflow));
        assert_eq!(CapsuleCodecError::from(VarIntError::Incomplete), CapsuleCodecError::Incomplete);
        assert_eq!(CapsuleCodecError::from(VarIntError::Overflow), CapsuleCodecError::VarIntOverflow);
        assert_eq!(CapsuleCodecError::from(VarIntError::NonMinimal), CapsuleCodecError::VarIntOverflow);
        assert_eq!(CapsuleCodecError::from(VarIntError::BufferTooSmall), CapsuleCodecError::BufferTooSmall);
    }

    #[cfg(feature = "extensions")]
    #[test]
    fn browser_sec_w3c_whatwg_headers_all_error_variants() {
        // COOP & COEP RFC 9651 SFV parameters + error variants
        let (coop, coop_params) = CrossOriginOpenerPolicy::parse_with_params(b"same-origin; report-to=\"default\"").unwrap();
        assert_eq!(coop, CrossOriginOpenerPolicy::SameOrigin);
        assert!(!coop_params.as_bytes().is_empty());
        assert_eq!(CrossOriginOpenerPolicy::parse(b"noopener-allow-popups; report-to=\"ep\""), Ok(CrossOriginOpenerPolicy::NoopenerAllowPopups));
        assert_eq!(CrossOriginOpenerPolicy::parse_with_params(b"  "), Err(BrowserSecError::Empty));
        assert_eq!(CrossOriginOpenerPolicy::parse_with_params(b"\"same-origin\""), Err(BrowserSecError::InvalidValue));
        assert_eq!(CrossOriginOpenerPolicy::parse(b"unknown-policy"), Err(BrowserSecError::InvalidValue));

        let (coep, coep_params) = CrossOriginEmbedderPolicy::parse_with_params(b"credentialless; report-to=\"ep\"").unwrap();
        assert_eq!(coep, CrossOriginEmbedderPolicy::Credentialless);
        assert!(!coep_params.as_bytes().is_empty());
        assert_eq!(CrossOriginEmbedderPolicy::parse_with_params(b""), Err(BrowserSecError::Empty));
        assert_eq!(CrossOriginEmbedderPolicy::parse_with_params(b"bad-token"), Err(BrowserSecError::InvalidValue));

        // CORP, X-Frame-Options, X-Content-Type-Options (WHATWG comma list + control rejection)
        assert_eq!(CrossOriginResourcePolicy::parse(b"same-site"), Ok(CrossOriginResourcePolicy::SameSite));
        assert_eq!(CrossOriginResourcePolicy::parse(b""), Err(BrowserSecError::Empty));
        assert_eq!(CrossOriginResourcePolicy::parse(b"SAME-SITE"), Err(BrowserSecError::InvalidValue));
        assert_eq!(XFrameOptions::parse(b"SAMEORIGIN"), Ok(XFrameOptions::SameOrigin));
        assert_eq!(XFrameOptions::parse(b"ALLOW-FROM https://x"), Err(BrowserSecError::InvalidValue));
        assert_eq!(XContentTypeOptions::parse(b"NOSNIFF, foo"), Ok(XContentTypeOptions::NoSniff));
        assert_eq!(XContentTypeOptions::parse(b"nosniff, bad\x07val"), Err(BrowserSecError::InvalidValue));
        assert_eq!(XContentTypeOptions::parse(b"other, nosniff"), Err(BrowserSecError::InvalidValue));

        // Referrer-Policy fallback list (last recognized token wins; invalid non-tchar rejected)
        assert_eq!(ReferrerPolicy::parse(b"no-referrer, future-tok, strict-origin"), Ok(ReferrerPolicy::StrictOrigin));
        assert_eq!(ReferrerPolicy::parse(b"future-only"), Err(BrowserSecError::InvalidValue));
        assert_eq!(ReferrerPolicy::parse(b"no-referrer, bad tok"), Err(BrowserSecError::InvalidValue));
        assert_eq!(ReferrerPolicy::parse(b" \t "), Err(BrowserSecError::Empty));

        // Clear-Site-Data: unknown quoted directives ignored, escapes validated, ALL canonicalized, empty encode rejected
        let csd = ClearSiteData::parse(b"\"cache\", \"prefetchCache\", \"cookies\"").unwrap();
        assert!(csd.contains(ClearSiteData::CACHE | ClearSiteData::COOKIES));
        assert_eq!(ClearSiteData::parse(b"\"prefetchCache\""), Err(BrowserSecError::InvalidValue));
        assert_eq!(ClearSiteData::parse(b"\"cache\", \"bad\\x\""), Err(BrowserSecError::InvalidValue));
        assert_eq!(ClearSiteData::parse(b"cache"), Err(BrowserSecError::InvalidValue));
        assert_eq!(ClearSiteData::parse(b""), Err(BrowserSecError::Empty));
        let mut buf = [0u8; 4];
        assert_eq!(ClearSiteData::EMPTY.encode(&mut SliceSink::new(&mut buf)), Err(BrowserSecError::Empty));
        let mut small = [0u8; 2];
        assert_eq!(ClearSiteData::ALL.encode(&mut SliceSink::new(&mut small)), Err(BrowserSecError::Overflow));
        let mut ok_buf = [0u8; 16];
        let mut ok_sink = SliceSink::new(&mut ok_buf);
        let n = (ClearSiteData::CACHE | ClearSiteData::ALL).encode(&mut ok_sink).unwrap();
        assert_eq!(&ok_buf[..n], b"\"*\"");

        // Permissions-Policy + Builder (dedup, SFV params, invalid origins, Overflow)
        let pp = PermissionsPolicy::parse(b"geolocation=(self \"https://a.example\"), camera=()").unwrap();
        assert_eq!(pp.iter().count(), 2);
        assert_eq!(PermissionsPolicy::parse(b""), Err(BrowserSecError::Empty));
        assert_eq!(PermissionsPolicy::parse(b"geolocation=self"), Err(BrowserSecError::InvalidValue));
        assert_eq!(PermissionsPolicy::parse(b"geolocation=(\"not-an-origin\")"), Err(BrowserSecError::InvalidValue));
        let builder = PermissionsPolicyBuilder::<2>::new().directive(b"camera", PermissionsAllowlist::None).unwrap().directive(b"mic", PermissionsAllowlist::SelfOnly).unwrap();
        let mut pp_tiny = [0u8; 4];
        assert_eq!(builder.encode(&mut SliceSink::new(&mut pp_tiny)), Err(BrowserSecError::Overflow));
        assert_eq!(builder.directive(b"usb", PermissionsAllowlist::All), Err(BrowserSecError::Overflow));
        assert_eq!(PermissionsPolicyBuilder::<2>::new().encode(&mut SliceSink::new(&mut ok_buf)), Err(BrowserSecError::Empty));
        let mut tiny_sink = SliceSink::new(&mut small);
        assert_eq!(CrossOriginOpenerPolicy::SameOrigin.encode(&mut tiny_sink), Err(SinkOverflow));

        // Fetch Metadata: all 23 Sec-Fetch-Dest tokens + evaluate_fetch_metadata
        for raw in [
            b"audio".as_slice(),
            b"audioworklet",
            b"document",
            b"embed",
            b"empty",
            b"fencedframe",
            b"font",
            b"frame",
            b"iframe",
            b"image",
            b"json",
            b"manifest",
            b"object",
            b"paintworklet",
            b"report",
            b"script",
            b"serviceworker",
            b"sharedworker",
            b"style",
            b"track",
            b"video",
            b"worker",
            b"xslt",
        ] {
            let parsed = SecFetchDest::parse(raw).unwrap();
            assert_eq!(parsed.as_bytes(), raw);
        }
        assert_eq!(SecFetchDest::parse(b"unknown"), Err(BrowserSecError::InvalidValue));
        assert_eq!(SecFetchUser::parse(b"?1"), Ok(SecFetchUser::UserActivated));
        assert_eq!(SecFetchUser::parse(b"?0"), Err(BrowserSecError::InvalidValue));
        assert_eq!(evaluate_fetch_metadata(Some(SecFetchSite::SameOrigin), Some(SecFetchMode::Cors), Some(SecFetchDest::Empty), false), FetchMetadataDecision::Allow);
        assert_eq!(evaluate_fetch_metadata(Some(SecFetchSite::CrossSite), Some(SecFetchMode::NoCors), Some(SecFetchDest::Script), false), FetchMetadataDecision::Reject);
    }
}

#[cfg(feature = "proto-h2-h3")]
mod wave122b_proto_nostd {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use marbhttp_header_secure::masque_ip::{
        build_icmpv4_dest_unreachable, build_icmpv4_fragmentation_needed, build_icmpv4_time_exceeded, build_icmpv6_dest_unreachable, build_icmpv6_packet_too_big, build_icmpv6_time_exceeded, decrement_ip_ttl,
        icmpv6_checksum, ipv4_checksum, parse_icmp_error_packet, validate_ip_packet, validate_tunneled_icmp_error, AssignedAddress, IpAddressRange, IpPacketError, ICMPV4_CODE_FRAGMENTATION_NEEDED, ICMPV4_MAX_PACKET_LEN,
        ICMPV4_TYPE_DEST_UNREACHABLE, ICMPV4_TYPE_TIME_EXCEEDED, ICMPV6_MAX_PACKET_LEN, ICMPV6_TYPE_DEST_UNREACHABLE, ICMPV6_TYPE_PACKET_TOO_BIG, ICMPV6_TYPE_TIME_EXCEEDED, IP_PROTOCOL_ICMPV4, IP_PROTOCOL_ICMPV6,
    };
    use marbhttp_header_secure::proxy_status::ProxyErrorType;
    use marbhttp_header_secure::webtransport::{
        advance_flow_counter, check_same_origin, encode_wt_available_protocols, encode_wt_protocol, for_each_wt_protocol_raw, negotiate_wt_protocol, origins_match_tuple, validate_origin_allowlist,
        validate_origin_policy, validate_origin_same_origin, webtransport_request_headers, webtransport_request_headers_with_protocols, webtransport_response_headers, webtransport_response_headers_with_protocol,
        wt_stream_dir, wt_stream_is_bidi, wt_stream_is_client, OriginPolicy, WebTransportStreamDir, WtFcMetric, WtFlowControlState, WtProtocolError, PROTOCOL_WEBTRANSPORT,
    };
    use marbhttp_header_secure::SliceSink;

    fn make_ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, ttl: u8, payload: &[u8]) -> ([u8; 1024], usize) {
        let total = 20 + payload.len();
        let mut pkt = [0u8; 1024];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[8] = ttl;
        pkt[9] = proto;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        let csum = ipv4_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        pkt[20..total].copy_from_slice(payload);
        (pkt, total)
    }

    fn make_ipv6(src: Ipv6Addr, dst: Ipv6Addr, next_hdr: u8, hop_limit: u8, payload: &[u8]) -> ([u8; 1500], usize) {
        let total = 40 + payload.len();
        let mut pkt = [0u8; 1500];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        pkt[6] = next_hdr;
        pkt[7] = hop_limit;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..total].copy_from_slice(payload);
        (pkt, total)
    }

    #[test]
    fn masque_ip_v4_v6_icmp_and_all_error_variants() {
        // AssignedAddress & IpAddressRange matching
        let a4 = AssignedAddress { request_id: 1, addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), prefix_len: 24 };
        assert!(a4.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42))));
        assert!(!a4.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 3, 1))));
        assert!(!a4.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        let bad_a4 = AssignedAddress { prefix_len: 0, ..a4 };
        assert!(!bad_a4.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
        let bad_a4_hi = AssignedAddress { prefix_len: 33, ..a4 };
        assert!(!bad_a4_hi.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));

        let r4 = IpAddressRange { start: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), end: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), ip_protocol: 17 };
        assert!(r4.matches(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)), 17));
        assert!(!r4.matches(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)), 6));
        assert!(!r4.matches(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)), 17));
        let r4_wild = IpAddressRange { ip_protocol: 0, ..r4 };
        assert!(r4_wild.matches(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 6));

        // IPv4 validation errors: Truncated, UnsupportedVersion, InvalidHeaderLength, LengthMismatch, InvalidChecksum, TtlExpired
        assert_eq!(validate_ip_packet(&[]), Err(IpPacketError::Truncated));
        assert_eq!(validate_ip_packet(&[0x45; 19]), Err(IpPacketError::Truncated));
        assert_eq!(validate_ip_packet(&[0x55; 20]), Err(IpPacketError::UnsupportedVersion));
        let mut bad_ihl = [0u8; 20];
        bad_ihl[0] = 0x44;
        assert_eq!(validate_ip_packet(&bad_ihl), Err(IpPacketError::InvalidHeaderLength));
        let (mut bad_len, len) = make_ipv4([192, 0, 2, 10], [198, 51, 100, 1], 17, 2, b"abcd");
        assert_eq!(validate_ip_packet(&bad_len[..len - 1]), Err(IpPacketError::LengthMismatch));
        bad_len[10] ^= 0xff;
        assert_eq!(validate_ip_packet(&bad_len[..len]), Err(IpPacketError::InvalidChecksum));

        // IPv4 with options (IHL=6 -> 24B) + decrement_ip_ttl + TtlExpired
        let mut opt_v4 = [0u8; 24];
        opt_v4[0] = 0x46;
        opt_v4[3] = 24;
        opt_v4[8] = 2;
        opt_v4[9] = 17;
        opt_v4[12..16].copy_from_slice(&[192, 0, 2, 10]);
        opt_v4[16..20].copy_from_slice(&[198, 51, 100, 1]);
        let opt_csum = ipv4_checksum(&opt_v4);
        opt_v4[10..12].copy_from_slice(&opt_csum.to_be_bytes());
        let info_opt = decrement_ip_ttl(&mut opt_v4).unwrap();
        assert_eq!((info_opt.header_len, info_opt.ttl), (24, 1));
        assert_eq!(decrement_ip_ttl(&mut opt_v4), Err(IpPacketError::TtlExpired));

        // ICMPv4 builders: TimeExceeded, FragmentationNeeded, DestUnreachable, BufferTooSmall, 576B cap
        let (inv4, inv4_len) = make_ipv4([192, 0, 2, 10], [198, 51, 100, 1], 17, 1, &[0x5a; 700]);
        let gw4 = Ipv4Addr::new(192, 0, 2, 1);
        let mut out4 = [0u8; 600];
        let mut sink4 = SliceSink::new(&mut out4);
        let n4 = build_icmpv4_fragmentation_needed(gw4, &inv4[..inv4_len], 1280, &mut sink4).unwrap();
        assert_eq!(n4, ICMPV4_MAX_PACKET_LEN);
        let parsed4 = parse_icmp_error_packet(sink4.as_slice()).unwrap();
        assert_eq!((parsed4.version, parsed4.icmp_type, parsed4.icmp_code, parsed4.rest_of_header), (4, ICMPV4_TYPE_DEST_UNREACHABLE, ICMPV4_CODE_FRAGMENTATION_NEEDED, [0, 0, 0x05, 0x00]));
        let mut tiny4 = [0u8; 16];
        assert_eq!(build_icmpv4_dest_unreachable(gw4, &inv4[..inv4_len], 3, &mut SliceSink::new(&mut tiny4)), Err(IpPacketError::BufferTooSmall));
        let mut du4_buf = [0u8; 600];
        let mut du4_sink = SliceSink::new(&mut du4_buf);
        build_icmpv4_dest_unreachable(gw4, &inv4[..inv4_len], 13, &mut du4_sink).unwrap();
        assert_eq!(parse_icmp_error_packet(du4_sink.as_slice()).unwrap().icmp_code, 13);

        // validate_tunneled_icmp_error (valid + anti-spoofing failures)
        let tun_ok = validate_tunneled_icmp_error(sink4.as_slice(), &[a4], &[r4]).unwrap();
        assert_eq!(tun_ok.icmp_type, ICMPV4_TYPE_DEST_UNREACHABLE);
        assert_eq!(validate_tunneled_icmp_error(sink4.as_slice(), &[], &[r4]), Err(IpPacketError::SpoofedInvokingPacket));
        assert_eq!(validate_tunneled_icmp_error(sink4.as_slice(), &[a4], &[]), Err(IpPacketError::SpoofedInvokingPacket));
        let wrong_proto_route = IpAddressRange { ip_protocol: 6, ..r4 };
        assert_eq!(validate_tunneled_icmp_error(sink4.as_slice(), &[a4], &[wrong_proto_route]), Err(IpPacketError::SpoofedInvokingPacket));

        // Corrupted ICMP checksum, NotIcmpError, InvalidInvokingPacket
        let mut bad_icmp_csum = [0u8; ICMPV4_MAX_PACKET_LEN];
        bad_icmp_csum.copy_from_slice(sink4.as_slice());
        bad_icmp_csum[22] ^= 0x01;
        assert_eq!(parse_icmp_error_packet(&bad_icmp_csum), Err(IpPacketError::InvalidIcmpChecksum));
        let (udp_pkt, udp_len) = make_ipv4([192, 0, 2, 10], [198, 51, 100, 1], 17, 64, b"12345678");
        assert_eq!(parse_icmp_error_packet(&udp_pkt[..udp_len]), Err(IpPacketError::NotIcmpError));
        let mut echo_req = [0u8; 8];
        echo_req[0] = 8; // ICMPv4 Echo Request (not an error)
        let ec = ipv4_checksum(&echo_req);
        echo_req[2..4].copy_from_slice(&ec.to_be_bytes());
        let (echo_pkt, echo_len) = make_ipv4([192, 0, 2, 10], [198, 51, 100, 1], IP_PROTOCOL_ICMPV4, 64, &echo_req);
        assert_eq!(parse_icmp_error_packet(&echo_pkt[..echo_len]), Err(IpPacketError::NotIcmpError));
        let mut bad_inv_icmp = [0u8; 16];
        bad_inv_icmp[0] = ICMPV4_TYPE_TIME_EXCEEDED;
        let bic = ipv4_checksum(&bad_inv_icmp);
        bad_inv_icmp[2..4].copy_from_slice(&bic.to_be_bytes());
        let (bad_inv_pkt, bad_inv_len) = make_ipv4([192, 0, 2, 1], [192, 0, 2, 10], IP_PROTOCOL_ICMPV4, 64, &bad_inv_icmp);
        assert_eq!(parse_icmp_error_packet(&bad_inv_pkt[..bad_inv_len]), Err(IpPacketError::InvalidInvokingPacket));

        // IPv6 validation, TTL decrement, ICMPv6 builders (PTB/TimeExceeded/DestUnreachable), 1280B cap, anti-spoofing
        let src6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10);
        let dst6 = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x20);
        let gw6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let (mut inv6, inv6_len) = make_ipv6(src6, dst6, 17, 2, &[0x77; 1400]);
        assert_eq!(validate_ip_packet(&inv6[..39]), Err(IpPacketError::Truncated));
        assert_eq!(validate_ip_packet(&inv6[..inv6_len - 1]), Err(IpPacketError::LengthMismatch));
        let dec6 = decrement_ip_ttl(&mut inv6[..inv6_len]).unwrap();
        assert_eq!((dec6.version, dec6.ttl), (6, 1));
        assert_eq!(decrement_ip_ttl(&mut inv6[..inv6_len]), Err(IpPacketError::TtlExpired));
        // Version mismatch when passing IPv6 invoking packet to IPv4 builder and vice versa
        assert_eq!(build_icmpv4_time_exceeded(gw4, &inv6[..inv6_len], &mut SliceSink::new(&mut out4)), Err(IpPacketError::UnsupportedVersion));
        let mut out6 = [0u8; 1400];
        assert_eq!(build_icmpv6_time_exceeded(gw6, &inv4[..inv4_len], &mut SliceSink::new(&mut out6)), Err(IpPacketError::UnsupportedVersion));

        let mut sink6 = SliceSink::new(&mut out6);
        let n6 = build_icmpv6_packet_too_big(gw6, &inv6[..inv6_len], 1280, &mut sink6).unwrap();
        assert_eq!(n6, ICMPV6_MAX_PACKET_LEN);
        let parsed6 = parse_icmp_error_packet(sink6.as_slice()).unwrap();
        assert_eq!((parsed6.version, parsed6.icmp_type, parsed6.icmp_code, parsed6.rest_of_header), (6, ICMPV6_TYPE_PACKET_TOO_BIG, 0, 1280u32.to_be_bytes()));

        let a6 = AssignedAddress { request_id: 2, addr: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0)), prefix_len: 64 };
        let r6 = IpAddressRange { start: IpAddr::V6(dst6), end: IpAddr::V6(dst6), ip_protocol: 17 };
        assert_eq!(validate_tunneled_icmp_error(sink6.as_slice(), &[a6], &[r6]).unwrap().icmp_type, ICMPV6_TYPE_PACKET_TOO_BIG);

        // ICMPv6 TimeExceeded & DestUnreachable + bad checksum + informational ICMPv6 (>=128) rejected
        let mut te6 = [0u8; 1400];
        let mut te6_sink = SliceSink::new(&mut te6);
        build_icmpv6_time_exceeded(gw6, &inv6[..inv6_len], &mut te6_sink).unwrap();
        assert_eq!(parse_icmp_error_packet(te6_sink.as_slice()).unwrap().icmp_type, ICMPV6_TYPE_TIME_EXCEEDED);
        let mut du6 = [0u8; 1400];
        let mut du6_sink = SliceSink::new(&mut du6);
        build_icmpv6_dest_unreachable(gw6, &inv6[..inv6_len], 4, &mut du6_sink).unwrap();
        let du6_info = parse_icmp_error_packet(du6_sink.as_slice()).unwrap();
        assert_eq!((du6_info.icmp_type, du6_info.icmp_code), (ICMPV6_TYPE_DEST_UNREACHABLE, 4));
        let mut bad6 = [0u8; ICMPV6_MAX_PACKET_LEN];
        bad6.copy_from_slice(sink6.as_slice());
        bad6[42] ^= 0xff;
        assert_eq!(parse_icmp_error_packet(&bad6), Err(IpPacketError::InvalidIcmpChecksum));
        let mut echo6 = [0u8; 8];
        echo6[0] = 128; // Echo Request
        let c6 = icmpv6_checksum(gw6, src6, &echo6);
        echo6[2..4].copy_from_slice(&c6.to_be_bytes());
        let (echo6_pkt, echo6_len) = make_ipv6(gw6, src6, IP_PROTOCOL_ICMPV6, 64, &echo6);
        assert_eq!(parse_icmp_error_packet(&echo6_pkt[..echo6_len]), Err(IpPacketError::NotIcmpError));
        // Ensure Display works on session-level error variants
        assert!(!IpPacketError::AddressNotAssigned.to_string().is_empty());
        assert!(!IpPacketError::RouteNotPermitted.to_string().is_empty());
    }

    #[test]
    fn webtransport_protocols_origins_and_flow_control_nostd() {
        // Subprotocol encoding, iteration, negotiation (including escapes & rollback)
        let mut buf = [0u8; 128];
        let mut sink = SliceSink::new(&mut buf);
        let n = encode_wt_available_protocols(&[b"a\"b", b"chat\\v1", b"plain"], &mut sink).unwrap();
        assert_eq!(negotiate_wt_protocol(&buf[..n], &[b"plain", b"chat\\v1"]), Ok(Some(b"chat\\v1".as_slice())));
        assert_eq!(negotiate_wt_protocol(&buf[..n], &[b"a\"b"]), Ok(Some(b"a\"b".as_slice())));
        assert_eq!(negotiate_wt_protocol(&buf[..n], &[b"none"]), Ok(None));

        let mut raw_count = 0usize;
        for_each_wt_protocol_raw(&buf[..n], |_| {
            raw_count += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(raw_count, 3);

        // Error paths: empty list, non-string member, inner list, invalid trailing escape, BufferTooSmall rollback
        assert_eq!(encode_wt_available_protocols(&[], &mut SliceSink::new(&mut buf)), Err(WtProtocolError::InvalidHeaderValue));
        assert_eq!(negotiate_wt_protocol(b"", &[b"h3"]), Err(WtProtocolError::InvalidHeaderValue));
        assert_eq!(negotiate_wt_protocol(b"token-not-string", &[b"h3"]), Err(WtProtocolError::InvalidHeaderValue));
        assert_eq!(negotiate_wt_protocol(b"(\"inner\")", &[b"inner"]), Err(WtProtocolError::InvalidHeaderValue));
        assert_eq!(negotiate_wt_protocol(b"\"ok\", \"bad\\x\"", &[b"ok"]), Err(WtProtocolError::InvalidHeaderValue));
        let mut tiny = [0u8; 4];
        let mut tiny_sink = SliceSink::new(&mut tiny);
        assert_eq!(encode_wt_protocol(b"chat.v1", &mut tiny_sink), Err(WtProtocolError::BufferTooSmall));
        assert!(tiny_sink.as_slice().is_empty());

        // Header builders
        let h5 = webtransport_request_headers(b"wt.example", b"/wt");
        assert_eq!(h5[1], (b":protocol".as_slice(), PROTOCOL_WEBTRANSPORT));
        let h6 = webtransport_request_headers_with_protocols(b"wt.example", b"/wt", b"\"p1\"");
        assert_eq!(h6[5].1, b"\"p1\"");
        assert_eq!(webtransport_response_headers()[0], (b":status".as_slice(), b"200".as_slice()));
        assert_eq!(webtransport_response_headers_with_protocol(b"\"p1\"")[1].1, b"\"p1\"");

        // Origin validation across all OriginPolicy variants
        assert!(origins_match_tuple(b"HTTPS", b"Example.COM", Some(443), b"https", b"example.com", None));
        assert!(!origins_match_tuple(b"http", b"example.com", Some(80), b"https", b"example.com", Some(443)));
        assert!(check_same_origin(b"https://WT.Example:443", b"https", b"wt.example"));
        assert!(!check_same_origin(b"null", b"https", b"wt.example"));
        assert!(!check_same_origin(b"https://wt.example", b"https", b"bad authority"));

        assert_eq!(validate_origin_same_origin(None, b"https", b"wt.example", None), Ok(()));
        assert_eq!(validate_origin_same_origin(Some(b"https://other.example"), b"https", b"wt.example", None), Err(WtProtocolError::OriginRejected));
        assert_eq!(validate_origin_same_origin(Some(b"not-an-origin"), b"https", b"wt.example", None), Err(WtProtocolError::InvalidHeaderValue));
        assert_eq!(validate_origin_same_origin(Some(b"null"), b"https", b"wt.example", None), Err(WtProtocolError::OriginRejected));

        let allow = [b"https://app.example".as_slice(), b"https://other.example:8443".as_slice()];
        assert_eq!(validate_origin_allowlist(Some(b"https://APP.example:443"), allow.iter().copied()), Ok(()));
        assert_eq!(validate_origin_allowlist(None, allow.iter().copied()), Err(WtProtocolError::OriginRejected));
        assert_eq!(validate_origin_allowlist(Some(b"https://evil.example"), allow.iter().copied()), Err(WtProtocolError::OriginRejected));
        assert_eq!(validate_origin_policy(Some(b"https://app.example"), b"https", b"wt.example", None, OriginPolicy::AllowList(&allow)), Ok(()));
        let pred = |o: Option<&[u8]>| o == Some(b"https://custom.example".as_slice());
        assert_eq!(validate_origin_policy(Some(b"https://custom.example"), b"https", b"wt.example", None, OriginPolicy::Custom(&pred)), Ok(()));
        assert_eq!(validate_origin_policy(Some(b"https://nope.example"), b"https", b"wt.example", None, OriginPolicy::Custom(&pred)), Err(WtProtocolError::OriginRejected));
        assert_eq!(validate_origin_policy(Some(b"https://anything"), b"https", b"wt.example", None, OriginPolicy::AllowAny), Ok(()));

        // Stream parity/direction and WtFlowControlState
        assert!(wt_stream_is_client(0) && wt_stream_is_bidi(0) && wt_stream_dir(0) == WebTransportStreamDir::Bidi);
        assert!(!wt_stream_is_client(3) && !wt_stream_is_bidi(3) && wt_stream_dir(3) == WebTransportStreamDir::Uni);
        assert_eq!(advance_flow_counter(10, 5, 15, WtProtocolError::BufferTooSmall), Ok(15));
        assert_eq!(advance_flow_counter(10, 6, 15, WtProtocolError::BufferTooSmall), Err(WtProtocolError::BufferTooSmall));
        assert_eq!(advance_flow_counter(u64::MAX, 1, u64::MAX, WtProtocolError::BufferTooSmall), Err(WtProtocolError::BufferTooSmall));

        let mut fc = WtFlowControlState::from_limits_enforced((true, 100, 2, 1), (false, 0, 0, 0));
        assert!(fc.is_local_data_enforced() && fc.is_local_streams_bidi_enforced() && fc.is_local_streams_uni_enforced());
        assert!(!fc.is_peer_data_enforced() && fc.peer_available(WtFcMetric::Data).is_none() && fc.peer_limit(WtFcMetric::Data).is_none());
        assert_eq!(fc.check(true, WtFcMetric::Data, 100, WtProtocolError::BufferTooSmall), Ok(()));
        assert_eq!(fc.check_and_add(true, WtFcMetric::Data, 60, WtProtocolError::BufferTooSmall), Ok(()));
        assert_eq!(fc.check_and_add(true, WtFcMetric::Data, 41, WtProtocolError::BufferTooSmall), Err(WtProtocolError::BufferTooSmall));
        fc.update_limit(false, WtFcMetric::Data, 50);
        assert_eq!((fc.peer_limit(WtFcMetric::Data), fc.peer_available(WtFcMetric::Data)), (Some(50), Some(50)));
        assert_eq!(fc.check_and_add(false, WtFcMetric::Data, 30, WtProtocolError::BufferTooSmall), Ok(()));
        assert_eq!(fc.peer_available(WtFcMetric::Data), Some(20));
        fc.rollback_peer(WtFcMetric::Data, 10);
        assert_eq!(fc.peer_available(WtFcMetric::Data), Some(30));
    }

    #[test]
    fn proxy_status_error_type_all_31_tokens_nostd() {
        let all = [
            (ProxyErrorType::DnsTimeout, "dns_timeout", 504, b"504".as_slice()),
            (ProxyErrorType::DnsError, "dns_error", 502, b"502"),
            (ProxyErrorType::DestinationNotFound, "destination_not_found", 500, b"500"),
            (ProxyErrorType::DestinationUnavailable, "destination_unavailable", 503, b"503"),
            (ProxyErrorType::DestinationIpProhibited, "destination_ip_prohibited", 403, b"403"),
            (ProxyErrorType::DestinationIpUnroutable, "destination_ip_unroutable", 502, b"502"),
            (ProxyErrorType::ConnectionRefused, "connection_refused", 502, b"502"),
            (ProxyErrorType::ConnectionTerminated, "connection_terminated", 502, b"502"),
            (ProxyErrorType::ConnectionTimeout, "connection_timeout", 504, b"504"),
            (ProxyErrorType::ConnectionReadTimeout, "connection_read_timeout", 504, b"504"),
            (ProxyErrorType::ConnectionWriteTimeout, "connection_write_timeout", 504, b"504"),
            (ProxyErrorType::ConnectionLimitReached, "connection_limit_reached", 503, b"503"),
            (ProxyErrorType::TlsProtocolError, "tls_protocol_error", 502, b"502"),
            (ProxyErrorType::TlsCertificateError, "tls_certificate_error", 502, b"502"),
            (ProxyErrorType::HttpRequestDenied, "http_request_denied", 403, b"403"),
            (ProxyErrorType::HttpRequestError, "http_request_error", 400, b"400"),
            (ProxyErrorType::HttpResponseIncomplete, "http_response_incomplete", 502, b"502"),
            (ProxyErrorType::HttpResponseHeaderSectionSize, "http_response_header_section_size", 502, b"502"),
            (ProxyErrorType::HttpResponseHeaderSize, "http_response_header_size", 502, b"502"),
            (ProxyErrorType::HttpResponseBodySize, "http_response_body_size", 502, b"502"),
            (ProxyErrorType::HttpResponseTrailerSectionSize, "http_response_trailer_section_size", 502, b"502"),
            (ProxyErrorType::HttpResponseTrailerSize, "http_response_trailer_size", 502, b"502"),
            (ProxyErrorType::HttpResponseTransferCoding, "http_response_transfer_coding", 502, b"502"),
            (ProxyErrorType::HttpResponseContentCoding, "http_response_content_coding", 502, b"502"),
            (ProxyErrorType::HttpResponseTimeout, "http_response_timeout", 504, b"504"),
            (ProxyErrorType::HttpUpgradeFailed, "http_upgrade_failed", 502, b"502"),
            (ProxyErrorType::HttpProtocolError, "http_protocol_error", 502, b"502"),
            (ProxyErrorType::ProxyInternalResponse, "proxy_internal_response", 500, b"500"),
            (ProxyErrorType::ProxyInternalError, "proxy_internal_error", 500, b"500"),
            (ProxyErrorType::ProxyConfigurationError, "proxy_configuration_error", 500, b"500"),
            (ProxyErrorType::ProxyLoopDetected, "proxy_loop_detected", 502, b"502"),
        ];
        for (variant, name, code, code_bytes) in all {
            assert_eq!(variant.as_str(), name);
            assert_eq!(variant.as_bytes(), name.as_bytes());
            assert_eq!(ProxyErrorType::from_token(name.as_bytes()), Some(variant));
            assert_eq!(variant.recommended_status_code(), code);
            assert_eq!(variant.recommended_status_bytes(), code_bytes);
        }
        assert_eq!(ProxyErrorType::from_token(b"short"), None);
        assert_eq!(ProxyErrorType::from_token(b"unknown_extension_error_token_value"), None);
    }
}

#[cfg(feature = "crypto")]
mod wave122b_crypto_nostd {
    use marbhttp_header_secure::http_sig::{
        encode_accept_signature, encode_signature, encode_signature_base, encode_signature_input, negotiate_accept_signature, parse_signature, parse_signature_input, AcceptSignature, ComponentId, DerivedComponent,
        HttpSigError, Signature, SignatureAlgorithm, SignatureInput, SignatureParams, MAX_COVERED_COMPONENTS,
    };
    use marbhttp_header_secure::ohttp::{
        encode_encapsulated_request, encode_encapsulated_response, encode_key_config, encode_key_configs, encode_request_info, ohttp_response_nonce_len, parse_encapsulated_request, parse_encapsulated_response,
        parse_key_config, parse_key_configs, HpkeAeadId, HpkeKdfId, HpkeKemId, OhttpEncapsulatedRequest, OhttpEncapsulatedResponse, OhttpError, OhttpKeyConfig,
    };
    use marbhttp_header_secure::SliceSink;

    #[test]
    fn ohttp_all_kems_kdfs_aeads_and_error_variants_nostd() {
        for (id, kem, nenc) in [
            (0x0010, HpkeKemId::DhkemP256HkdfSha256, 65),
            (0x0011, HpkeKemId::DhkemP384HkdfSha384, 97),
            (0x0012, HpkeKemId::DhkemP521HkdfSha512, 133),
            (0x0020, HpkeKemId::DhkemX25519HkdfSha256, 32),
            (0x0021, HpkeKemId::DhkemX448HkdfSha512, 56),
        ] {
            assert_eq!(HpkeKemId::from_u16(id), Some(kem));
            assert_eq!((kem.enc_len(), kem.public_key_len()), (nenc, nenc));
        }
        assert_eq!(HpkeKemId::from_u16(0x9999), None);

        for (id, kdf, nh) in [(0x0001, HpkeKdfId::HkdfSha256, 32), (0x0002, HpkeKdfId::HkdfSha384, 48), (0x0003, HpkeKdfId::HkdfSha512, 64)] {
            assert_eq!(HpkeKdfId::from_u16(id), Some(kdf));
            assert_eq!(kdf.hash_len(), nh);
        }
        assert_eq!(HpkeKdfId::from_u16(0x0000), None);

        for (id, aead, nk, rn) in [(0x0001, HpkeAeadId::Aes128Gcm, 16, 16), (0x0002, HpkeAeadId::Aes256Gcm, 32, 32), (0x0003, HpkeAeadId::ChaCha20Poly1305, 32, 32)] {
            assert_eq!(HpkeAeadId::from_u16(id), Some(aead));
            assert_eq!((aead.key_len(), aead.nonce_len(), aead.tag_len(), aead.response_nonce_len(), ohttp_response_nonce_len(aead)), (nk, 12, 16, rn, rn));
        }
        assert_eq!(HpkeAeadId::from_u16(0xffff), None);

        // Key config encode/parse errors: UnsupportedKem, InvalidKeyConfig, EmptySymmetricAlgorithms, Truncated, TrailingBytes, BufferTooSmall
        let pk = [0x42u8; 32];
        let sym = [0x00, 0x01, 0x00, 0x01];
        let good_cfg = OhttpKeyConfig { key_id: 9, kem_id: HpkeKemId::DhkemX25519HkdfSha256 as u16, public_key: &pk, symmetric_algorithms: &sym };
        let mut wire = [0u8; 64];
        let n = encode_key_config(&good_cfg, &mut SliceSink::new(&mut wire)).unwrap();
        let (parsed, used) = parse_key_config(&wire[..n]).unwrap();
        assert_eq!((parsed, used), (good_cfg, n));
        assert_eq!(parsed.kem(), Some(HpkeKemId::DhkemX25519HkdfSha256));
        let first_suite = parsed.suites().next().unwrap();
        assert_eq!((first_suite.kdf(), first_suite.aead()), (Some(HpkeKdfId::HkdfSha256), Some(HpkeAeadId::Aes128Gcm)));

        assert_eq!(encode_key_config(&OhttpKeyConfig { kem_id: 0x0001, ..good_cfg }, &mut SliceSink::new(&mut wire)), Err(OhttpError::UnsupportedKem));
        assert_eq!(encode_key_config(&OhttpKeyConfig { public_key: &[1, 2], ..good_cfg }, &mut SliceSink::new(&mut wire)), Err(OhttpError::InvalidKeyConfig));
        assert_eq!(encode_key_config(&OhttpKeyConfig { symmetric_algorithms: &[], ..good_cfg }, &mut SliceSink::new(&mut wire)), Err(OhttpError::EmptySymmetricAlgorithms));
        assert_eq!(encode_key_config(&OhttpKeyConfig { symmetric_algorithms: &[0, 1, 2], ..good_cfg }, &mut SliceSink::new(&mut wire)), Err(OhttpError::InvalidKeyConfig));
        assert_eq!(encode_key_config(&good_cfg, &mut SliceSink::new(&mut [0u8; 10])), Err(OhttpError::BufferTooSmall));
        assert_eq!(parse_key_config(&wire[..2]), Err(OhttpError::Truncated));
        assert_eq!(parse_key_config(&wire[..n - 1]), Err(OhttpError::Truncated));

        // Key config list: Truncated & TrailingBytes inside length-prefixed entry
        let mut list_buf = [0u8; 128];
        let mut list_sink = SliceSink::new(&mut list_buf);
        let ln = encode_key_configs(&[good_cfg], &mut list_sink).unwrap();
        assert_eq!(encode_key_configs(&[good_cfg], &mut SliceSink::new(&mut [0u8; 4])), Err(OhttpError::BufferTooSmall));
        assert_eq!(parse_key_configs(&list_buf[..1]).next(), Some(Err(OhttpError::Truncated)));
        assert_eq!(parse_key_configs(&list_buf[..ln - 1]).next(), Some(Err(OhttpError::Truncated)));
        let mut trailing_list = [0u8; 64];
        let extra_len = (n + 1) as u16;
        trailing_list[0..2].copy_from_slice(&extra_len.to_be_bytes());
        trailing_list[2..2 + n].copy_from_slice(&wire[..n]);
        trailing_list[2 + n] = 0xaa;
        assert_eq!(parse_key_configs(&trailing_list[..3 + n]).next(), Some(Err(OhttpError::TrailingBytes)));

        // Encapsulated request & response: UnsupportedKem, UnsupportedKdf, UnsupportedAead, InvalidLength, CiphertextTooShort, Truncated, BufferTooSmall
        let req =
            OhttpEncapsulatedRequest { key_id: 3, kem_id: HpkeKemId::DhkemX25519HkdfSha256 as u16, kdf_id: HpkeKdfId::HkdfSha256 as u16, aead_id: HpkeAeadId::Aes256Gcm as u16, enc: &[0x11; 32], ciphertext: &[0x22; 20] };
        let mut rbuf = [0u8; 128];
        let rn = encode_encapsulated_request(&req, &mut SliceSink::new(&mut rbuf)).unwrap();
        assert_eq!(parse_encapsulated_request(&rbuf[..rn]), Ok(req));
        assert_eq!(encode_encapsulated_request(&OhttpEncapsulatedRequest { kem_id: 0x0099, ..req }, &mut SliceSink::new(&mut rbuf)), Err(OhttpError::UnsupportedKem));
        assert_eq!(encode_encapsulated_request(&OhttpEncapsulatedRequest { kdf_id: 0x0099, ..req }, &mut SliceSink::new(&mut rbuf)), Err(OhttpError::UnsupportedKdf));
        assert_eq!(encode_encapsulated_request(&OhttpEncapsulatedRequest { aead_id: 0x0099, ..req }, &mut SliceSink::new(&mut rbuf)), Err(OhttpError::UnsupportedAead));
        assert_eq!(encode_encapsulated_request(&OhttpEncapsulatedRequest { enc: &[0x11; 16], ..req }, &mut SliceSink::new(&mut rbuf)), Err(OhttpError::InvalidLength));
        assert_eq!(parse_encapsulated_request(&rbuf[..20]), Err(OhttpError::Truncated));

        let mut bad_kdf = rbuf;
        bad_kdf[3..5].copy_from_slice(&0x0099u16.to_be_bytes());
        assert_eq!(parse_encapsulated_request(&bad_kdf[..rn]), Err(OhttpError::UnsupportedKdf));
        let mut bad_aead = rbuf;
        bad_aead[5..7].copy_from_slice(&0xffffu16.to_be_bytes());
        assert_eq!(parse_encapsulated_request(&bad_aead[..rn]), Err(OhttpError::UnsupportedAead));

        assert_eq!(encode_request_info(1, 0x0020, 0x0001, 0x0001, &mut SliceSink::new(&mut [0u8; 10])), Err(OhttpError::BufferTooSmall));
        assert_eq!(encode_request_info(1, 0x0020, 0x0001, 0xffff, &mut SliceSink::new(&mut rbuf)), Err(OhttpError::UnsupportedAead));

        let res = OhttpEncapsulatedResponse { response_nonce: &[0x33; 32], ciphertext: &[0x44; 16] };
        let res_n = encode_encapsulated_response(&res, HpkeAeadId::ChaCha20Poly1305, &mut SliceSink::new(&mut rbuf)).unwrap();
        assert_eq!(parse_encapsulated_response(&rbuf[..res_n], HpkeAeadId::ChaCha20Poly1305), Ok(res));
        assert_eq!(encode_encapsulated_response(&OhttpEncapsulatedResponse { response_nonce: &[0x33; 16], ..res }, HpkeAeadId::ChaCha20Poly1305, &mut SliceSink::new(&mut rbuf)), Err(OhttpError::InvalidLength));
        assert_eq!(encode_encapsulated_response(&OhttpEncapsulatedResponse { ciphertext: &[0x44; 15], ..res }, HpkeAeadId::ChaCha20Poly1305, &mut SliceSink::new(&mut rbuf)), Err(OhttpError::CiphertextTooShort));
        assert_eq!(encode_encapsulated_response(&res, HpkeAeadId::ChaCha20Poly1305, &mut SliceSink::new(&mut [0u8; 8])), Err(OhttpError::BufferTooSmall));
        assert_eq!(parse_encapsulated_response(&rbuf[..10], HpkeAeadId::ChaCha20Poly1305), Err(OhttpError::Truncated));
        assert!(!OhttpError::LengthOverflow.to_string().is_empty());
        assert!(!OhttpError::InvalidLength.to_string().is_empty());
    }

    #[test]
    fn http_sig_all_errors_algorithms_derived_and_component_cap_nostd() {
        for alg in
            [SignatureAlgorithm::RsaPssSha512, SignatureAlgorithm::RsaV15Sha256, SignatureAlgorithm::HmacSha256, SignatureAlgorithm::EcdsaP256Sha256, SignatureAlgorithm::EcdsaP384Sha384, SignatureAlgorithm::Ed25519]
        {
            assert_eq!(SignatureAlgorithm::from_bytes(alg.as_bytes()), Some(alg));
        }
        assert_eq!(SignatureAlgorithm::from_bytes(b"unknown-alg"), None);

        for dc in [
            DerivedComponent::Method,
            DerivedComponent::TargetUri,
            DerivedComponent::Authority,
            DerivedComponent::Scheme,
            DerivedComponent::RequestTarget,
            DerivedComponent::Path,
            DerivedComponent::Query,
            DerivedComponent::QueryParam,
            DerivedComponent::Status,
        ] {
            assert_eq!(DerivedComponent::from_bytes(dc.as_bytes()), Some(dc));
        }
        assert_eq!(DerivedComponent::from_bytes(b"@unknown"), None);

        // Every HttpSigError variant
        assert_eq!(SignatureInput::parse(b"   "), Err(HttpSigError::Empty));
        assert_eq!(Signature::parse(b""), Err(HttpSigError::Empty));
        assert_eq!(SignatureInput::parse(b"sig1=("), Err(HttpSigError::InvalidSyntax));
        assert_eq!(SignatureInput::parse(b"sig1=\"not-inner-list\""), Err(HttpSigError::InvalidSyntax));
        assert_eq!(encode_signature_input(b"BAD-LABEL", &[ComponentId::field(b"host")], &SignatureParams::new(), &mut SliceSink::new(&mut [0u8; 64])), Err(HttpSigError::InvalidLabel));
        assert_eq!(SignatureInput::parse(b"sig1=(\"@unknown\")"), Err(HttpSigError::InvalidComponent));
        assert_eq!(SignatureInput::parse(b"sig1=(\"host\");created=\"str\""), Err(HttpSigError::InvalidParam));
        assert_eq!(Signature::parse(b"sig1=\"not-bytes\""), Err(HttpSigError::InvalidSignature));
        assert_eq!(SignatureInput::parse(b"sig1=(\"host\" \"host\")"), Err(HttpSigError::DuplicateComponent));
        assert_eq!(encode_signature_base(&[ComponentId::field(b"host")], &SignatureParams::new(), |_| None, &mut SliceSink::new(&mut [0u8; 128])), Err(HttpSigError::MissingComponent));
        assert_eq!(encode_signature(b"sig1", b"\x01\x02\x03\x04", &mut SliceSink::new(&mut [0u8; 4])), Err(HttpSigError::Overflow));

        // MAX_COVERED_COMPONENTS (64 ok, 65 -> InvalidComponent)
        let mut comps65 = [ComponentId::field(b"x"); MAX_COVERED_COMPONENTS + 1];
        for (i, c) in comps65.iter_mut().enumerate() {
            let _ = i;
            *c = ComponentId::field(b"a");
        }
        assert_eq!(encode_signature_base(&comps65, &SignatureParams::new(), |_| Some(b"v".as_slice()), &mut SliceSink::new(&mut [0u8; 256])), Err(HttpSigError::InvalidComponent));

        // Accept-Signature negotiation + parse_signature_input/parse_signature iterators
        let mut abuf = [0u8; 128];
        let mut asink = SliceSink::new(&mut abuf);
        let an = encode_accept_signature(b"req1", &[ComponentId::derived(DerivedComponent::Method)], &SignatureParams::new().with_alg(b"ed25519"), &mut asink).unwrap();
        let acc = AcceptSignature::parse(&abuf[..an]).unwrap();
        let neg = negotiate_accept_signature(&acc, &[SignatureAlgorithm::Ed25519]).unwrap();
        assert_eq!(neg.label, b"req1");
        assert!(parse_signature_input(&abuf[..an]).next().unwrap().is_ok());
        let mut sbuf = [0u8; 64];
        let sn = encode_signature(b"s1", b"abc", &mut SliceSink::new(&mut sbuf)).unwrap();
        let sig_entry = parse_signature(&sbuf[..sn]).next().unwrap().unwrap();
        let mut raw_small = [0u8; 2];
        assert_eq!(sig_entry.decode_bytes_into(&mut raw_small), Err(HttpSigError::Overflow));
    }
}

#[cfg(feature = "extensions")]
mod wave122b_extensions_nostd {
    use marbhttp_header_secure::compression_dict::{AvailableDictionary, CompressionDictError, DictionaryId, DictionaryMatchPolicy, UseAsDictionary, MAX_DICTIONARY_ID_LEN};
    use marbhttp_header_secure::SliceSink;

    #[test]
    fn compression_dict_all_errors_and_policy_edges_nostd() {
        // Every CompressionDictError variant
        assert_eq!(UseAsDictionary::parse(b"  "), Err(CompressionDictError::Empty));
        assert_eq!(AvailableDictionary::parse(b""), Err(CompressionDictError::Empty));
        assert_eq!(DictionaryId::parse(b"\t"), Err(CompressionDictError::Empty));
        assert_eq!(UseAsDictionary::parse(b"match=\"unclosed"), Err(CompressionDictError::InvalidSyntax));
        assert_eq!(UseAsDictionary::parse(b"id=\"only-id\""), Err(CompressionDictError::MissingMatch));
        assert_eq!(UseAsDictionary::parse(b"match=123"), Err(CompressionDictError::InvalidValue));
        assert_eq!(UseAsDictionary::parse(b"match=\"\""), Err(CompressionDictError::InvalidValue));
        assert_eq!(UseAsDictionary::parse(b"match=\"/a\", match-dest=(\"ok\" 123)"), Err(CompressionDictError::InvalidValue));
        assert_eq!(AvailableDictionary::parse(b":AAAA:"), Err(CompressionDictError::InvalidHashLength));
        assert_eq!(AvailableDictionary::parse(b"\"not-bytes\""), Err(CompressionDictError::InvalidValue));

        let long_id = [b'x'; MAX_DICTIONARY_ID_LEN + 1];
        assert_eq!(DictionaryId::new(&long_id).encode(&mut SliceSink::new(&mut [0u8; 2048])), Err(CompressionDictError::IdTooLong));
        assert_eq!(UseAsDictionary::new(b"/a").with_id(&long_id).encode(&mut SliceSink::new(&mut [0u8; 2048])), Err(CompressionDictError::IdTooLong));

        let mut tiny = [0u8; 4];
        assert_eq!(UseAsDictionary::new(b"/app/*").encode(&mut SliceSink::new(&mut tiny)), Err(CompressionDictError::Overflow));
        assert_eq!(AvailableDictionary::encode_hash(&[0x11; 32], &mut SliceSink::new(&mut tiny)), Err(CompressionDictError::Overflow));
        assert_eq!(DictionaryId::new(b"id-12345").encode(&mut SliceSink::new(&mut tiny)), Err(CompressionDictError::Overflow));

        // DictionaryMatchPolicy: regex group rejection, escaped '(' ok, dot-segments, relative, query-only, full URI default port, type & dest filters
        let pol = DictionaryMatchPolicy::new();
        assert!(!pol.matches_url_pattern(b"/app/([0-9]+).js", b"/app/123.js"));
        assert!(pol.matches_url_pattern(b"/app/\\(v1\\)/*.js", b"/app/(v1)/main.js"));

        let rel = UseAsDictionary::parse(b"match=\"../js/*.js\"").unwrap();
        assert!(pol.matches_request(&rel, b"https://example.com/assets/dict/d.bin", b"https://example.com/assets/js/app.js", None));
        let qonly = UseAsDictionary::parse(b"match=\"?v=*\"").unwrap();
        assert!(pol.matches_request(&qonly, b"https://example.com/api/data", b"https://example.com/api/data?v=42", None));
        let full = UseAsDictionary::parse(b"match=\"https://EXAMPLE.COM:443/app/*\"").unwrap();
        assert!(pol.matches_request(&full, b"https://example.com/d", b"https://example.com/app/x.js", None));
        let auth_only = UseAsDictionary::parse(b"match=\"//example.com/app/*\"").unwrap();
        assert!(pol.matches_request(&auth_only, b"https://example.com/d", b"https://example.com/app/y.js", None));

        let custom_type = UseAsDictionary::parse(b"match=\"/a/*\", type=zstd-dict").unwrap();
        assert!(!pol.matches_request(&custom_type, b"https://example.com/d", b"https://example.com/a/1", None));
        let relaxed = DictionaryMatchPolicy::new().with_require_raw_type(false).with_require_same_origin(false);
        assert!(relaxed.matches_request(&custom_type, b"https://a.example/d", b"https://b.example/a/1", None));

        let dest_dict = UseAsDictionary::parse(b"match=\"/a/*\", match-dest=(\"script\" \"style\")").unwrap();
        assert!(!pol.matches_request(&dest_dict, b"https://example.com/d", b"https://example.com/a/1", None));
        assert!(pol.matches_request(&dest_dict, b"https://example.com/d", b"https://example.com/a/1", Some(b"style")));
    }
}

#[cfg(all(feature = "alloc", feature = "proto-h2-h3"))]
mod wave122b_proto_shared_alloc {
    use marbhttp_header_secure::proto_shared::{
        check_or_insert_recent, eq_bounded, fast_tail_hash, fast_val_hash, for_each_header_map_entry, has_tpl_mask, normalize_stream_seed, push_short_prefixed, set_tpl_mask, slot_mul_from_seed, swar_match_u16x4,
        swar_set_u16x4, tpl_shape_bit, with_header_map_stack, BlockedQueue, CursorBuf, InactiveLruTable, Lru4, PendingRecheckAction, SeededDirectDir, SlabPriorityScheduler, StreamSelectAction, TailCacheEntry,
        TemplateSet, TemplateSlot, TplBase, ValWireTable, ENC_SEC_HDR_MAX,
    };
    use marbhttp_header_secure::{ExtensiblePriority, HeaderMap, IndexingMode, RequestMethod};

    #[derive(Clone, Debug)]
    struct DummyTplSlot {
        base: TplBase,
        id: u8,
    }
    impl TemplateSlot for DummyTplSlot {
        fn base(&self) -> &TplBase {
            &self.base
        }
        fn new_slot() -> Self {
            Self { base: TplBase::new(), id: 0 }
        }
    }

    #[test]
    fn slab_priority_scheduler_lifecycle_and_recheck() {
        let mut sched: SlabPriorityScheduler<u32> = SlabPriorityScheduler::with_seed(0x1234);
        assert!(sched.is_empty() && sched.peek_next().is_none() && sched.next_stream().is_none());

        let p_hi_inc = ExtensiblePriority { urgency: 1, incremental: true };
        let p_lo = ExtensiblePriority { urgency: 5, incremental: false };
        sched.push(1, p_hi_inc);
        sched.push(3, p_hi_inc);
        sched.push(5, p_lo);
        assert_eq!((sched.len(), sched.active_len(), sched.blocked_len()), (3, 3, 0));
        assert_eq!(sched.priority(1), Some(p_hi_inc));
        assert!(sched.contains(3));

        // Incremental round-robin in urgency 1
        assert_eq!(sched.next_stream(), Some(1));
        assert_eq!(sched.next_stream(), Some(3));
        assert_eq!(sched.next_stream(), Some(1));

        // Block, move_blocked_to_pending_recheck, drain_pending_recheck (Unblock / KeepBlocked / Remove)
        assert!(sched.mark_blocked(1));
        assert!(!sched.mark_blocked(1));
        assert!(sched.mark_blocked(3));
        assert!(sched.mark_blocked(5));
        assert_eq!((sched.active_len(), sched.blocked_len()), (0, 3));
        sched.move_blocked_to_pending_recheck();
        sched.drain_pending_recheck(|id| match id {
            1 => PendingRecheckAction::Unblock,
            3 => PendingRecheckAction::KeepBlocked,
            _ => PendingRecheckAction::Remove,
        });
        assert_eq!((sched.len(), sched.active_len(), sched.blocked_len()), (2, 1, 1));
        assert!(!sched.contains(5));
        assert!(sched.mark_unblocked(3));
        assert!(!sched.mark_unblocked(99));

        // Reprioritize and select_next (Block + Remove + Select)
        assert!(sched.reprioritize(3, ExtensiblePriority { urgency: 0, incremental: false }));
        assert_eq!(sched.peek_next(), Some(3));
        let picked = sched.select_next(|id| if id == 3 { StreamSelectAction::Block } else { StreamSelectAction::Select });
        assert_eq!(picked, Some(1));
        assert!(sched.remove(3));
        assert!(!sched.remove(3));
        // Slot reuse after remove
        sched.push(7, ExtensiblePriority { urgency: 2, incremental: false });
        assert_eq!(sched.pop_or_rotate_next(false, |_, _| StreamSelectAction::Select).map(|(k, _)| k), Some(1));
        sched.clear();
        assert!(sched.is_empty());
    }

    #[test]
    fn cursor_buf_seeded_dir_blocked_queue_and_inactive_lru() {
        let mut cb = CursorBuf::new();
        assert!(cb.is_empty());
        assert!(cb.try_append(b"abcdef", 8));
        assert!(!cb.try_append(b"123", 8));
        cb.consume(4);
        assert_eq!(cb.as_slice(), b"ef");
        assert!(cb.try_append(b"123456", 8)); // triggers compact_for
        assert_eq!(cb.as_slice(), b"ef123456");
        assert_eq!(cb.take_vec(), b"ef123456");
        assert!(cb.is_empty());
        // >4KiB auto-compaction
        let big = vec![0x55u8; 9000];
        cb.extend_from_slice(&big);
        cb.consume(5000);
        assert_eq!(cb.len(), 4000);

        // SeededDirectDir: direct hit + collision overflow + removal
        assert_ne!(normalize_stream_seed(0), 0);
        assert_eq!(slot_mul_from_seed(42) & 1, 1);
        let mut dir = SeededDirectDir::new(0xfeed_face);
        assert!(!dir.is_allocated());
        dir.rebuild(16, 0xfeed_face, |_| {});
        assert!(dir.is_allocated());
        let mut slot_sids = Vec::new();
        for sid in 0..128u32 {
            let slot = slot_sids.len() as u32;
            slot_sids.push(sid);
            dir.record(sid, slot, 0xfeed_face);
        }
        assert!(dir.index.is_some()); // 128 entries in 64-entry dir guarantees collisions
        for sid in 0..128u32 {
            assert_eq!(dir.lookup(sid, |s| slot_sids[s as usize]), Some(sid));
        }
        for sid in 0..128u32 {
            dir.remove(sid, sid);
        }
        assert!(dir.index.is_none());
        dir.clear();
        assert!(!dir.is_allocated());

        // BlockedQueue
        let mut bq: BlockedQueue<(u32, bool, bool)> = BlockedQueue::default();
        assert!(bq.is_empty());
        bq.push((1, false, false), false);
        assert!(!bq.closed_or_has_trailers(|x| x.2));
        bq.push((2, true, false), true);
        assert!(bq.closed_or_has_trailers(|x| x.2));
        bq.back_mut().unwrap().2 = true;
        assert_eq!(bq.pop(|x| x.1), Some((1, false, false)));
        assert_eq!(bq.pop(|x| x.1), Some((2, true, true)));
        assert!(bq.is_empty());

        // InactiveLruTable eviction at cap
        let mut lru: InactiveLruTable<RequestMethod> = InactiveLruTable::with_seed(77);
        assert!(lru.is_empty());
        lru.record(1, RequestMethod::Head, true, false, 2);
        lru.record(2, RequestMethod::Connect, true, true, 2);
        lru.record(3, RequestMethod::Head, true, false, 2); // evicts inactive id=1
        assert_eq!(lru.get_or(1, RequestMethod::Other), RequestMethod::Other);
        assert_eq!(lru.get_or(2, RequestMethod::Other), RequestMethod::Connect);
        assert_eq!(lru.get_or(3, RequestMethod::Other), RequestMethod::Head);
        lru.mark_active(3);
        lru.mark_inactive(2);
        lru.remove(2);
        assert_eq!(lru.get_or(2, RequestMethod::Other), RequestMethod::Other);
    }

    #[test]
    fn caches_swar_templates_and_header_map_bridge() {
        // Lru4, swar_match_u16x4, eq_bounded, fast_tail_hash, TailCacheEntry, check_or_insert_recent
        let mut lru4 = Lru4::INIT;
        assert_eq!((lru4.slot(0), lru4.victim()), (0, 3));
        lru4.promote(2);
        assert_eq!(lru4.slot(0), 2);
        lru4.promote_victim();
        assert_eq!(lru4.slot(0), 3);

        let mut w = 0u64;
        swar_set_u16x4(&mut w, 2, 0x1234);
        assert_ne!(swar_match_u16x4(w, 0x1234), 0);
        assert_eq!(swar_match_u16x4(w, 0x5678), 0);
        assert!(eq_bounded::<0, 32>(b"hello-world-12345678", b"hello-world-12345678"));
        assert!(!eq_bounded::<0, 32>(b"hello-world-12345678", b"hello-world-12345679"));
        let h = fast_tail_hash(b"example-header-value", 11);
        let mut tbl: Option<Box<[TailCacheEntry<32, 32>]>> = None;
        TailCacheEntry::<32, 32>::insert_with_flags::<16>(&mut tbl, h as usize, 0x00ab, b"k1", b"v1", 7);
        assert_eq!(TailCacheEntry::<32, 32>::lookup_with_flags::<16>(tbl.as_deref().unwrap(), h as usize, 0x00ab, b"k1"), Some((b"v1".as_slice(), 7)));
        let mut recent = [0u16; 16];
        assert!(!check_or_insert_recent(&mut recent, 0xabcde));
        assert!(check_or_insert_recent(&mut recent, 0xabcde));

        // ValWireTable + push_short_prefixed + TemplateSet + tpl_shape_bit
        let mut vcache: Option<Box<ValWireTable>> = None;
        let mut out = [0u8; 64];
        let mut pos = 0;
        let vh = fast_val_hash(b"application/json", 5);
        assert!(ValWireTable::push_val_hashed(&mut vcache, vh, &mut out, &mut pos, b"application/json", false));
        let first_len = pos;
        assert!(ValWireTable::push_val_hashed(&mut vcache, vh, &mut out, &mut pos, b"application/json", false)); // cache hit
        assert_eq!(&out[..first_len], &out[first_len..pos]);
        let mut sp_buf = [0u8; 2];
        let mut sp_pos = 0;
        assert!(push_short_prefixed(&mut sp_buf, &mut sp_pos, 15, 15, 0x80));
        assert_eq!(sp_pos, 2);

        let mut tset: Box<TemplateSet<DummyTplSlot>> = TemplateSet::alloc_boxed();
        tset.slots[1].base.valid = true;
        tset.slots[1].id = 7;
        assert_eq!(tset.find_and_promote(|s| s.id == 7), Some(1));
        assert_eq!(tset.last_slot(), 1);
        let hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":path", b"/")];
        let mut tmask = 0u32;
        assert_ne!(tpl_shape_bit(hdrs), 0);
        set_tpl_mask(&mut tmask, hdrs, true);
        assert!(has_tpl_mask(tmask, hdrs));
        set_tpl_mask(&mut tmask, hdrs, false);
        assert!(!has_tpl_mask(tmask, hdrs));

        // for_each_header_map_entry & with_header_map_stack (skip_host, mixed-case, sensitive bitmask, overflow -> None)
        let mut hm = HeaderMap::new();
        hm.insert(b"host", b"ex.com").unwrap();
        hm.insert(b"X-Mixed", b"val").unwrap();
        hm.insert_sensitive(b"authorization", b"Bearer tok").unwrap();
        let mut emitted = Vec::new();
        for_each_header_map_entry(&[(b":method", b"GET")], &hm, (true, false), |k, v, mode| {
            emitted.push((k.to_vec(), v.to_vec(), mode));
        });
        assert_eq!(emitted.len(), 3);
        assert_eq!(emitted[1], (b"x-mixed".to_vec(), b"val".to_vec(), IndexingMode::Indexed));
        assert_eq!(emitted[2].2, IndexingMode::NeverIndexed);

        let (count, sens) = with_header_map_stack(&[(b":method", b"GET")], &hm, (true, false), |pairs, sm| (pairs.len(), sm)).unwrap();
        assert_eq!(count, 3);
        assert_ne!(sens, 0);

        let mut big_hm = HeaderMap::new();
        for i in 0..=ENC_SEC_HDR_MAX {
            let name = format!("x-h-{i}");
            big_hm.insert(name.as_bytes(), b"v").unwrap();
        }
        assert!(with_header_map_stack(&[], &big_hm, (false, false), |_, _| ()).is_none());
    }

    #[test]
    fn for_each_header_map_entry_spills_long_mixed_case_names_without_dropping() {
        let mut hm = HeaderMap::new();
        let lengths = [64usize, 65, 128, 512];
        let mut expected_names = Vec::new();
        for (i, &len) in lengths.iter().enumerate() {
            let mut raw = Vec::with_capacity(len);
            raw.extend_from_slice(b"X-Custom-");
            while raw.len() < len {
                let ch = if (raw.len() + i) % 2 == 0 { b'A' + ((raw.len() % 26) as u8) } else { b'a' + ((raw.len() % 26) as u8) };
                raw.push(ch);
            }
            let val = format!("val-{len}");
            if i == 2 {
                hm.insert_sensitive(raw.as_slice(), val.as_bytes()).unwrap();
            } else {
                hm.insert(raw.as_slice(), val.as_bytes()).unwrap();
            }
            expected_names.push((raw.to_ascii_lowercase(), val.into_bytes(), if i == 2 { IndexingMode::NeverIndexed } else { IndexingMode::Indexed }));
        }
        // Also follow a 512-byte name with a short 12-byte mixed-case name to verify buffer reuse after heap spill.
        hm.insert(b"X-Short-Tail", b"tail").unwrap();
        expected_names.push((b"x-short-tail".to_vec(), b"tail".to_vec(), IndexingMode::Indexed));

        let mut emitted = Vec::new();
        let mut field_section_bytes = 0usize;
        for_each_header_map_entry(&[(b":method", b"POST")], &hm, (false, false), |k, v, mode| {
            // Verify every emitted custom header name is strictly lowercase ASCII.
            assert!(!k.iter().any(|b| b.is_ascii_uppercase()), "emitted non-lowercase header name of len {}", k.len());
            field_section_bytes += k.len() + v.len() + 32;
            emitted.push((k.to_vec(), v.to_vec(), mode));
        });

        assert_eq!(emitted.len(), 1 + expected_names.len(), "no long mixed-case header may be silently dropped");
        assert_eq!(emitted[0], (b":method".to_vec(), b"POST".to_vec(), IndexingMode::Indexed));
        for (idx, exp) in expected_names.iter().enumerate() {
            assert_eq!(&emitted[idx + 1], exp, "mismatch at custom header index {idx}");
        }
        // Field section size accounting must include all 64/65/128/512-byte names (cannot bypass size limits).
        let min_expected_bytes: usize = lengths.iter().sum();
        assert!(field_section_bytes > min_expected_bytes);
    }
}

#[test]
fn transcode_integrity_digest_helpers_nostd_and_alloc() {
    use marbhttp_header_secure::transcode::{is_integrity_digest_header, INTEGRITY_DIGEST_HEADERS};
    assert_eq!(INTEGRITY_DIGEST_HEADERS.len(), 5);
    for &h in &INTEGRITY_DIGEST_HEADERS {
        assert!(is_integrity_digest_header(h));
    }
    for mixed in [b"Digest".as_slice(), b"Repr-Digest", b"Content-Digest", b"Content-MD5", b"Unencoded-Digest", b"CONTENT-DIGEST"] {
        assert!(is_integrity_digest_header(mixed));
    }
    for non_digest in [b"".as_slice(), b"content-type", b"etag", b"content-length", b"digest-extra", b"x-digest"] {
        assert!(!is_integrity_digest_header(non_digest));
    }
    #[cfg(feature = "alloc")]
    {
        use marbhttp_header_secure::{transcode::has_integrity_digest_header, HeaderMap};
        let mut hm = HeaderMap::new();
        hm.insert(b"content-type", b"text/plain").unwrap();
        assert!(!has_integrity_digest_header(&hm));
        hm.insert(b"Repr-Digest", b"sha-256=:AAAA:").unwrap();
        assert!(has_integrity_digest_header(&hm));
    }
}

#[cfg(feature = "std")]
#[test]
fn http1_vectored_single_pass_spill_across_1024_boundary() {
    use marbhttp_header_secure::{
        write_http1_request_map_vectored, write_http1_request_vectored, write_http1_response_map_vectored, write_http1_response_vectored, HeaderMap, Http1EncodeError, Http1WriteError, SecureConfig, SecureError,
    };
    use std::io::IoSlice;

    let cfg = SecureConfig::new();
    let body_bytes = b"payload-body";
    let body = [IoSlice::new(body_bytes)];

    for val_len in [32usize, 960, 1024, 2048, 4096] {
        let val = vec![b'x'; val_len];
        let hdrs: [(&[u8], &[u8]); 2] = [(b"Host", b"example.com"), (b"X-Pad", val.as_slice())];
        let mut out_slice = Vec::new();
        let n_slice = write_http1_request_vectored(&mut out_slice, b"POST", b"/upload", &hdrs, &body, &cfg).unwrap();
        assert_eq!(n_slice, out_slice.len());
        assert!(out_slice.starts_with(b"POST /upload HTTP/1.1\r\nHost: example.com\r\nX-Pad: "));
        assert!(out_slice.ends_with(b"\r\n\r\npayload-body"));

        let mut hm = HeaderMap::new();
        hm.insert(b"host", b"example.com").unwrap();
        hm.insert(b"x-pad", val.as_slice()).unwrap();
        let mut out_map = Vec::new();
        let n_map = write_http1_request_map_vectored(&mut out_map, b"POST", b"/upload", &hm, &body, &cfg).unwrap();
        assert_eq!(n_map, out_map.len());
        assert!(out_map.ends_with(b"\r\n\r\npayload-body"));

        let mut out_resp = Vec::new();
        let n_resp = write_http1_response_vectored(&mut out_resp, 200, &[(b"X-Pad", val.as_slice())], &body, &cfg).unwrap();
        assert_eq!(n_resp, out_resp.len());
        assert!(out_resp.starts_with(b"HTTP/1.1 200 OK\r\nX-Pad: "));
        assert!(out_resp.ends_with(b"\r\n\r\npayload-body"));

        let mut rhm = HeaderMap::new();
        rhm.insert(b"x-pad", val.as_slice()).unwrap();
        let mut out_rmap = Vec::new();
        let n_rmap = write_http1_response_map_vectored(&mut out_rmap, 200, &rhm, &body, &cfg).unwrap();
        assert_eq!(n_rmap, out_rmap.len());
        assert!(out_rmap.ends_with(b"\r\n\r\npayload-body"));
    }

    // Oversized head exceeding max_head must fail without writing any bytes to the writer.
    let small_cfg = SecureConfig::new().with_max_head(128);
    let big_val = vec![b'z'; 200];
    let mut untouched = Vec::new();
    let err = write_http1_request_vectored(&mut untouched, b"GET", b"/", &[(b"Host", b"example.com"), (b"X-Big", big_val.as_slice())], &body, &small_cfg).unwrap_err();
    assert!(matches!(err, Http1WriteError::Encode(Http1EncodeError::Security(SecureError::TooLarge))));
    assert!(untouched.is_empty());
}

#[cfg(all(feature = "alloc", feature = "proto-h2-h3"))]
mod wave122b_alloc_proto {
    use marbhttp_header_secure::masque_ip::{expand_connect_ip_template, expand_connect_udp_template, parse_connect_ip_template, parse_connect_udp_template, ConnectIpTarget, ConnectUdpTarget, MasqueTemplateError};
    use marbhttp_header_secure::proxy_status::{encode_proxy_status, parse_proxy_status, ProxyErrorType, ProxyId, ProxyStatusEntry, ProxyStatusError, MAX_PROXY_STATUS_HEADER_LEN, MAX_PROXY_STATUS_PARAMS};
    use marbhttp_header_secure::webtransport::{decode_wt_protocol, parse_wt_available_protocols, WtProtocolError};

    #[test]
    fn masque_uri_templates_connect_udp_and_connect_ip() {
        // CONNECT-UDP roundtrip: IPv4, bracketed IPv6, DNS, reversed var order
        let tpl = "/.well-known/masque/udp/{target_host}/{target_port}/";
        let exp4 = expand_connect_udp_template(tpl, "192.0.2.1", 443).unwrap();
        assert_eq!(exp4, "/.well-known/masque/udp/192.0.2.1/443/");
        let p4 = parse_connect_udp_template(tpl, &exp4).unwrap();
        assert_eq!(p4, ConnectUdpTarget { host: "192.0.2.1".into(), port: 443 });
        assert!(p4.ip().is_some());

        let exp6 = expand_connect_udp_template(tpl, "2001:db8::1", 53).unwrap();
        let p6 = parse_connect_udp_template(tpl, &exp6).unwrap();
        assert_eq!(p6, ConnectUdpTarget { host: "2001:db8::1".into(), port: 53 });
        assert!(p6.ip().is_some());
        assert_eq!(expand_connect_udp_template(tpl, "[2001:db8::1]", 53), Err(MasqueTemplateError::InvalidTemplate));

        let rev_tpl = "/udp/{target_port}/{target_host}";
        let exp_dns = expand_connect_udp_template(rev_tpl, "dns.example.com", 853).unwrap();
        let pdns = parse_connect_udp_template(rev_tpl, &exp_dns).unwrap();
        assert_eq!(pdns, ConnectUdpTarget { host: "dns.example.com".into(), port: 853 });
        assert!(pdns.ip().is_none());

        // Malformed CONNECT-UDP templates & request targets
        assert_eq!(expand_connect_udp_template(tpl, "", 443), Err(MasqueTemplateError::InvalidTemplate));
        assert_eq!(expand_connect_udp_template(tpl, "example.com", 0), Err(MasqueTemplateError::InvalidTemplate));
        assert_eq!(expand_connect_udp_template("/udp/{target_host}{target_port}", "example.com", 443), Err(MasqueTemplateError::InvalidTemplate));
        assert_eq!(expand_connect_udp_template("/udp/{target_host}/{unknown}", "example.com", 443), Err(MasqueTemplateError::InvalidTemplate));
        assert_eq!(parse_connect_udp_template(tpl, "/.well-known/masque/udp/../443/"), Err(MasqueTemplateError::InvalidTemplate));
        assert_eq!(parse_connect_udp_template(tpl, "/.well-known/masque/udp/%2e%2e/443/"), Err(MasqueTemplateError::InvalidTemplate));
        assert_eq!(parse_connect_udp_template(tpl, "/.well-known/masque/udp/example.com/0443/"), Err(MasqueTemplateError::InvalidTemplate));
        assert_eq!(parse_connect_udp_template(tpl, "/.well-known/masque/udp/example.com/70000/"), Err(MasqueTemplateError::InvalidTemplate));

        // CONNECT-IP templates: static, CIDR, wildcard '*', protocol number
        let ip_tpl = "/.well-known/masque/ip/{target}/{ipproto}/";
        let exp_cidr = expand_connect_ip_template(ip_tpl, Some("192.0.2.0/24"), Some(17)).unwrap();
        let parsed_cidr = parse_connect_ip_template(ip_tpl, &exp_cidr).unwrap();
        assert_eq!(parsed_cidr, ConnectIpTarget { target: Some("192.0.2.0/24".into()), ip_protocol: Some(17) });
        let exp_wild = expand_connect_ip_template(ip_tpl, None, None).unwrap();
        assert_eq!(exp_wild, "/.well-known/masque/ip/*/*/");
        assert_eq!(parse_connect_ip_template(ip_tpl, &exp_wild), Ok(ConnectIpTarget { target: None, ip_protocol: None }));
        assert_eq!(parse_connect_ip_template("/static/ip", "/static/ip"), Ok(ConnectIpTarget { target: None, ip_protocol: None }));
        assert_eq!(expand_connect_ip_template(ip_tpl, Some("192.0.2.1/24"), Some(17)), Err(MasqueTemplateError::InvalidTemplate)); // non-zero host bits
        assert_eq!(parse_connect_ip_template(ip_tpl, "/.well-known/masque/ip/*/256/"), Err(MasqueTemplateError::InvalidTemplate));
    }

    #[test]
    fn webtransport_alloc_parsers_and_proxy_status_edges() {
        assert_eq!(parse_wt_available_protocols(b"\"a\\\"b\", \"c\\\\d\";foo=1").unwrap(), vec![b"a\"b".to_vec(), b"c\\d".to_vec()]);
        assert_eq!(decode_wt_protocol(b"\"chat.v1\";p=1").unwrap(), b"chat.v1".to_vec());
        assert_eq!(decode_wt_protocol(b"token"), Err(WtProtocolError::InvalidHeaderValue));

        // Proxy-Status: auto Token/String, escaped strings, empty/heap base64 next-protocol, unknown params, invalid params, caps
        let auto_tok = ProxyStatusEntry::new("edge-1");
        assert!(matches!(auto_tok.proxy, ProxyId::Token(_)));
        let auto_str = ProxyStatusEntry::new("Edge Proxy 1");
        assert!(matches!(auto_str.proxy, ProxyId::String(_)));
        assert_eq!(auto_tok.recommended_status_code(), 502);
        assert_eq!(auto_tok.recommended_status_bytes(), b"502");

        let parsed = parse_proxy_status(b"\"edge \\\"1\\\"\";details=\"a\\\\b\";next-protocol=::;next-hop=up.ex;ext-flag;ext-val=42;error=unknown_custom").unwrap();
        assert_eq!(parsed[0].proxy.as_str(), "edge \"1\"");
        assert_eq!(parsed[0].details.as_deref(), Some("a\\b"));
        assert_eq!(parsed[0].next_protocol.as_deref(), Some(b"".as_slice()));
        assert_eq!(parsed[0].next_hop.as_deref(), Some("up.ex"));
        assert_eq!(parsed[0].error, None);

        // Long (>64B decoded) next-protocol heap path
        let long_alpn = vec![b'x'; 72];
        let mut wire = Vec::new();
        encode_proxy_status(&[ProxyStatusEntry::with_token("p").with_next_protocol(long_alpn.as_slice()).with_error(ProxyErrorType::HttpRequestError)], &mut wire).unwrap();
        let dec_long = parse_proxy_status(&wire).unwrap();
        assert_eq!(dec_long[0].next_protocol.as_deref(), Some(long_alpn.as_slice()));

        // Invalid received-status, bare known param, trailing comma, invalid escape, >MAX_PROXY_STATUS_PARAMS, >MAX_PROXY_STATUS_HEADER_LEN, empty slice encode
        assert_eq!(encode_proxy_status(&[], &mut Vec::new()), Err(ProxyStatusError::InvalidHeaderValue));
        assert_eq!(encode_proxy_status(&[ProxyStatusEntry::with_token("p").with_received_status(99)], &mut Vec::new()), Err(ProxyStatusError::InvalidHeaderValue));
        assert_eq!(parse_proxy_status(b"p;received-status=99"), Err(ProxyStatusError::InvalidHeaderValue));
        assert_eq!(parse_proxy_status(b"p;received-status=1000"), Err(ProxyStatusError::InvalidHeaderValue));
        assert_eq!(parse_proxy_status(b"p;received-status=200.5"), Err(ProxyStatusError::InvalidHeaderValue));
        assert_eq!(parse_proxy_status(b"p;error"), Err(ProxyStatusError::InvalidHeaderValue));
        assert_eq!(parse_proxy_status(b"p;details=\"bad\\x\""), Err(ProxyStatusError::InvalidHeaderValue));
        assert_eq!(parse_proxy_status(b"p,"), Err(ProxyStatusError::InvalidHeaderValue));
        let mut too_many_params = b"p".to_vec();
        for i in 0..=MAX_PROXY_STATUS_PARAMS {
            too_many_params.extend_from_slice(format!(";x{i}=1").as_bytes());
        }
        assert_eq!(parse_proxy_status(&too_many_params), Err(ProxyStatusError::InvalidHeaderValue));
        let too_long_hdr = vec![b'a'; MAX_PROXY_STATUS_HEADER_LEN + 1];
        assert_eq!(parse_proxy_status(&too_long_hdr), Err(ProxyStatusError::InvalidHeaderValue));
    }
}

#[cfg(all(feature = "alloc", feature = "pool"))]
mod wave122b_pool_alloc {
    use marbhttp_header_secure::altsvc::OriginKey;
    use marbhttp_header_secure::pool::{AcquireOutcome, ConnectionPool, DialOutcome, MuxAcquireOutcome, MuxConnState, MuxReleaseOutcome, PoolConfig, PoolError, PoolKey, ReuseOrder};

    #[test]
    fn pool_error_variants_key_isolation_dial_coalescing_and_mux_caps() {
        let cfg = PoolConfig::new()
            .with_max_idle_per_origin(2)
            .with_max_active_per_origin(1)
            .with_max_total_idle(2)
            .with_max_total_mux(1)
            .with_max_coalesced_origins_per_conn(1)
            .with_max_total_coalesced_origins(1)
            .with_idle_timeout_secs(30)
            .with_reuse_order(ReuseOrder::Fifo);
        let mut pool: ConnectionPool<u32> = ConnectionPool::new(cfg);

        // PoolKey isolation (SNI, ALPN, proxy, tls_context_id)
        let k1 = PoolKey::new(b"https", b"api.example", 443).with_sni(b"sni1.example").with_alpn(b"h2").with_proxy(b"http://p1:8080").with_tls_context_id(1);
        let k2 = PoolKey::new(b"https", b"api.example", 443).with_sni(b"sni2.example").with_alpn(b"h2").with_proxy(b"http://p1:8080").with_tls_context_id(1);
        assert_eq!(pool.acquire_key(&k1, 10), Ok(AcquireOutcome::NeedNew));
        assert_eq!(pool.acquire_key(&k1, 10), Err(PoolError::OriginLimitReached));
        assert_eq!(pool.acquire_key(&k2, 10), Ok(AcquireOutcome::NeedNew)); // isolated key succeeds
        assert_eq!(pool.release_key(&k1, 101, 12), None);
        assert_eq!(pool.release_key(&k2, 202, 12), None);
        // Idle TTL eviction at t=50 (> 12 + 30)
        assert_eq!(pool.acquire_key(&k1, 50), Ok(AcquireOutcome::NeedNew));
        pool.discard_key(&k1);

        // Dial coalescing: begin_dial -> JoinInFlight -> cancel_dial -> finish_dial -> mux eviction on max_total_mux=1
        assert_eq!(pool.begin_dial(&k1), Ok(DialOutcome::StartDial));
        assert_eq!(pool.begin_dial(&k1), Ok(DialOutcome::JoinInFlight { waiters: 1 }));
        assert_eq!(pool.cancel_dial(&k1), 1);
        assert_eq!(pool.begin_dial(&k1), Ok(DialOutcome::StartDial));
        assert_eq!(pool.begin_dial(&k1), Ok(DialOutcome::JoinInFlight { waiters: 1 }));
        let fin1 = pool.finish_dial(&k1, 1000, 2, 1, 60).unwrap();
        assert_eq!((fin1.waiters_notified, fin1.evicted_idle), (1, None));
        assert_eq!(pool.mux_state(fin1.id), Some(MuxConnState::Active));

        // Coalesced origins cap (max_coalesced_origins_per_conn = 1)
        let co1 = OriginKey::new(b"https", b"cdn1.example", 443);
        let co2 = OriginKey::new(b"https", b"cdn2.example", 443);
        assert!(pool.register_coalesced_origins(fin1.id, &[co1.clone(), co2.clone()]));
        assert!(pool.is_mux_authoritative_for(fin1.id, &co1));
        assert!(!pool.is_mux_authoritative_for(fin1.id, &co2));

        // Acquire second stream, release both to idle, then finish_dial for k2 evicts idle mux fin1
        assert_eq!(pool.acquire_mux_stream(&k1, 61), Ok(MuxAcquireOutcome::Reused { id: fin1.id, active_streams: 2, max_streams: 2 }));
        assert_eq!(pool.release_mux_stream(fin1.id, 62), MuxReleaseOutcome::StillActive { active_streams: 1 });
        assert_eq!(pool.release_mux_stream(fin1.id, 63), MuxReleaseOutcome::StillActive { active_streams: 0 });
        assert_eq!(pool.begin_dial(&k2), Ok(DialOutcome::StartDial));
        let fin2 = pool.finish_dial(&k2, 2000, 2, 1, 64).unwrap();
        assert_eq!(fin2.evicted_idle, Some(1000));

        // GOAWAY draining and pool-wide start_drain -> PoolError::Draining
        assert_eq!(pool.mark_mux_goaway(fin2.id), None); // 1 active stream still running
        assert_eq!(pool.mux_state(fin2.id), Some(MuxConnState::Draining));
        assert_eq!(pool.release_mux_stream(fin2.id, 65), MuxReleaseOutcome::Drained(2000));
        let _ = pool.start_drain();
        assert_eq!(pool.acquire_key(&k1, 70), Err(PoolError::Draining));
        assert_eq!(pool.begin_dial(&k1), Err(PoolError::Draining));
        assert_eq!(pool.acquire_mux_stream(&k1, 70), Err(PoolError::Draining));
    }
}

mod polish_regressions_nostd {
    #[cfg(feature = "extensions")]
    use marbhttp_header_secure::browser_sec::{BrowserSecError, ClearSiteData};
    use marbhttp_header_secure::uri::{
        _fast_canonical_ipv4, encode_query_pairs, encode_query_pairs_checked, normalize_path, parse_authority_bytes, resolve_reference, Decoded, HostKind, QueryBuildError, QueryEncoder, SinkQueryBuilder, UriBuildError,
    };
    use marbhttp_header_secure::SliceSink;

    #[cfg(feature = "extensions")]
    #[test]
    fn clear_site_data_rfc9651_quoted_commas_and_escapes() {
        assert_eq!(ClearSiteData::parse(b"\"cache\", \"ext,val\""), Ok(ClearSiteData::CACHE));
        assert_eq!(ClearSiteData::parse(b"\"ext,first\", \"cookies\", \"a,b,c\""), Ok(ClearSiteData::COOKIES));
        assert_eq!(ClearSiteData::parse(b"\"ext\\\"a,b\", \"storage\""), Ok(ClearSiteData::STORAGE));
        assert_eq!(ClearSiteData::parse(b"\"ext\\\\,val\", \"clientHints\""), Ok(ClearSiteData::CLIENT_HINTS));
        assert_eq!(ClearSiteData::parse(b"\"ext\\\\\\\\\", \"executionContexts\""), Ok(ClearSiteData::EXECUTION_CONTEXTS));
        assert_eq!(ClearSiteData::parse(b"\"cache\", \"ext\\\"quoted\\\"\", \"cookies\""), Ok(ClearSiteData::CACHE | ClearSiteData::COOKIES));

        for bad in [
            b"\"a,b\", \"c,d\"".as_slice(),
            b"\"cache\", \"unterminated,val",
            b"\"cache\", \"bad\\x,val\"",
            b"\"cache\", \"\"",
            b"\"cache\",",
            b", \"cache\"",
            b"\"cache\",, \"cookies\"",
            b"\"cache\" \"cookies\"",
            b"\"cache\", \"ctl\x01,val\"",
        ] {
            assert_eq!(ClearSiteData::parse(bad), Err(BrowserSecError::InvalidValue), "bad={bad:?}");
        }
    }

    #[test]
    fn uri_query_builders_ipv4_and_dot_segment_edge_cases() {
        // QueryEncoder / SinkQueryBuilder / encode_query_pairs parity and atomic control-byte rollback.
        let mut b1 = [0u8; 64];
        let mut s1 = SliceSink::new(&mut b1);
        let mut qe = QueryEncoder::new(&mut s1);
        qe.pair(b"a b", b"1&2").unwrap().flag(b"ok").unwrap();
        assert_eq!(qe.pair(b"bad\r\n", b"x").err(), Some(UriBuildError::InvalidControlByte));
        let n1 = qe.bytes_written();
        assert_eq!(&b1[..n1], b"a%20b=1%262&ok");

        let mut b2 = [0u8; 64];
        let mut s2 = SliceSink::new(&mut b2);
        let mut sb = SinkQueryBuilder::with_leading_question_mark(&mut s2);
        sb.append_pair(b"a b", b"1&2").unwrap().append_flag(b"ok").unwrap();
        assert_eq!(sb.append_pair(b"k", b"v\x00").unwrap_err(), QueryBuildError::ControlChar);
        let n2 = sb.finish();
        assert_eq!(&b2[..n2], b"?a%20b=1%262&ok");

        let mut b3 = [0u8; 64];
        let n3 = encode_query_pairs(&[(b"a b".as_slice(), b"1&2".as_slice())], &mut SliceSink::new(&mut b3)).unwrap();
        assert_eq!(&b3[..n3], b"a%20b=1%262");
        assert_eq!(encode_query_pairs_checked(&[(b"k".as_slice(), b"v\x7f".as_slice())], &mut SliceSink::new(&mut b3)), Err(QueryBuildError::ControlChar));

        // IPv4 canonical & authority edge cases.
        assert!(_fast_canonical_ipv4(b"0.0.0.0"));
        assert!(_fast_canonical_ipv4(b"255.255.255.255"));
        assert!(!_fast_canonical_ipv4(b"01.2.3.4"));
        assert!(!_fast_canonical_ipv4(b"256.0.0.1"));
        assert!(!_fast_canonical_ipv4(b"1.2.3"));
        assert!(!_fast_canonical_ipv4(b"1.2.3.4.5"));
        let auth = parse_authority_bytes(b"192.0.2.1:8443").unwrap();
        assert_eq!((auth.kind(), auth.host_slice(b"192.0.2.1:8443"), auth.port()), (HostKind::Ipv4, b"192.0.2.1".as_slice(), Some(8443)));

        // Dot-segment edge cases including query/fragment delimiters and dot-prefixed segments like `/.well-known`.
        let mut out = [0u8; 128];
        let n = {
            let mut sink = SliceSink::new(&mut out);
            resolve_reference(b"https://example.com/a/b/c", b"../d/.?x=1#frag", &mut sink).unwrap()
        };
        assert_eq!(&out[..n], b"https://example.com/a/d/?x=1#frag");
        let n = {
            let mut sink = SliceSink::new(&mut out);
            resolve_reference(b"https://example.com/a/b/c", b"../../.well-known/acme", &mut sink).unwrap()
        };
        assert_eq!(&out[..n], b"https://example.com/.well-known/acme");
        let mut sink = SliceSink::new(&mut out);
        let dec = normalize_path(b"/.well-known/security.txt", &mut sink).unwrap();
        assert_eq!(dec, Decoded::Borrowed(b"/.well-known/security.txt".as_slice()));
    }
}

#[cfg(feature = "proto-h2-h3")]
mod polish_capsule_bounds {
    use marbhttp_header_secure::capsule::{decode_raw_capsule, encode_raw_capsule_header, encode_raw_capsule_parts, CapsuleCodecError};
    use marbhttp_header_secure::varint::MAX_VARINT;
    use marbhttp_header_secure::{ByteSink, SliceSink};

    #[test]
    fn capsule_codec_strict_upper_bounds() {
        let mut hdr = [0u8; 16];
        assert_eq!(encode_raw_capsule_header(MAX_VARINT + 1, 0, &mut hdr), Err(CapsuleCodecError::VarIntOverflow));
        assert_eq!(encode_raw_capsule_header(0, MAX_VARINT + 1, &mut hdr), Err(CapsuleCodecError::VarIntOverflow));

        let mut buf = [0u8; 32];
        let mut sink = SliceSink::new(&mut buf);
        let n = encode_raw_capsule_parts(0x00, b"", b"0123456789", &mut sink).unwrap();
        assert_eq!(decode_raw_capsule(&buf[..n], 9), Err(CapsuleCodecError::TooLarge));
        assert_eq!(decode_raw_capsule(&buf[..n], 10).unwrap().1, b"0123456789");

        // Multi-byte varint length bound check.
        let mut big = [0u8; 80];
        let mut big_sink = SliceSink::new(&mut big);
        let bn = encode_raw_capsule_parts(0x190b_4d3d, b"", &[0xaa; 65], &mut big_sink).unwrap();
        assert_eq!(decode_raw_capsule(&big[..bn], 64), Err(CapsuleCodecError::TooLarge));
        assert_eq!(decode_raw_capsule(&big[..bn], 65).unwrap().1.len(), 65);

        // Undersized destination sink rolls back atomically.
        let mut tiny = [0u8; 4];
        let mut tiny_sink = SliceSink::new(&mut tiny);
        assert_eq!(encode_raw_capsule_parts(0x00, b"ab", b"cdef", &mut tiny_sink), Err(CapsuleCodecError::BufferTooSmall));
        assert!(tiny_sink.is_empty());
    }
}

#[cfg(all(feature = "alloc", feature = "extensions", feature = "proto-h2-h3"))]
mod polish_proxy_status_bounds {
    use marbhttp_header_secure::compression_dict::{DictionaryMatchPolicy, UseAsDictionary};
    use marbhttp_header_secure::proxy_status::{encode_proxy_status_entry, parse_proxy_status, ProxyStatusEntry, ProxyStatusError, MAX_PROXY_STATUS_PARAM_LEN};

    #[test]
    fn proxy_status_escaped_string_param_len_bound_and_dict_dot_segments() {
        // 600 quotes expand to 1200 escaped wire bytes (> MAX_PROXY_STATUS_PARAM_LEN = 1024).
        let over_escaped = "\"".repeat(600);
        for entry in [
            ProxyStatusEntry::with_string(over_escaped.as_str()),
            ProxyStatusEntry::with_token("p").with_next_hop(over_escaped.as_str()),
            ProxyStatusEntry::with_token("p").with_details(over_escaped.as_str()),
            ProxyStatusEntry::with_token("p").with_rcode(over_escaped.as_str()),
        ] {
            let mut out = Vec::new();
            assert_eq!(encode_proxy_status_entry(&entry, &mut out), Err(ProxyStatusError::InvalidHeaderValue));
            assert!(out.is_empty());
        }

        // 512 quotes expand to exactly 1024 escaped wire bytes (== MAX_PROXY_STATUS_PARAM_LEN) and roundtrip cleanly.
        let exact_escaped = "\"".repeat(MAX_PROXY_STATUS_PARAM_LEN / 2);
        let entry = ProxyStatusEntry::with_token("p").with_details(exact_escaped.as_str());
        let mut wire = Vec::new();
        encode_proxy_status_entry(&entry, &mut wire).unwrap();
        let parsed = parse_proxy_status(&wire).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].details.as_deref(), Some(exact_escaped.as_str()));

        // compression_dict dot-segment fast path preserves `/.well-known` while resolving real `/../` dot-segments.
        let pol = DictionaryMatchPolicy::new();
        let uad_wk = UseAsDictionary::parse(b"match=\"/.well-known/*\"").unwrap();
        assert!(pol.matches_request(&uad_wk, b"https://example.com/dict", b"https://example.com/.well-known/asset.js", None));
        let uad_dot = UseAsDictionary::parse(b"match=\"/a/b/../c/*.js\"").unwrap();
        assert!(pol.matches_request(&uad_dot, b"https://example.com/dict", b"https://example.com/a/c/app.js", None));
    }
}

#[cfg(all(feature = "alloc", feature = "crypto"))]
mod polish_http_sig_large_dup {
    use marbhttp_header_secure::http_sig::{encode_signature_base, parse_signature_input, ComponentId, DerivedComponent, HttpSigError, SignatureParams, MAX_COVERED_COMPONENTS};
    use marbhttp_header_secure::{ByteSink, SliceSink};

    #[test]
    fn http_sig_large_dup_table_collisions_and_bounds() {
        // Build a valid Signature-Input with 64 distinct components (max allowed, exercises LargeDupTable).
        let mut hdr = String::from("sig1=(");
        for i in 0..MAX_COVERED_COMPONENTS {
            if i > 0 {
                hdr.push(' ');
            }
            hdr.push_str(&format!("\"x-h-{i}\""));
        }
        hdr.push_str(");created=1700000000");
        let entries: Vec<_> = parse_signature_input(hdr.as_bytes()).collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].components().count(), MAX_COVERED_COMPONENTS);

        // Duplicate at index 8 (transition into LargeDupTable), index 9, and index 63.
        for dup_pos in [8usize, 9, MAX_COVERED_COMPONENTS - 1] {
            let mut bad = String::from("sig1=(");
            for i in 0..=dup_pos {
                if i > 0 {
                    bad.push(' ');
                }
                let idx = if i == dup_pos { 0 } else { i };
                bad.push_str(&format!("\"x-h-{idx}\""));
            }
            bad.push(')');
            let err = parse_signature_input(bad.as_bytes()).next().unwrap().unwrap_err();
            assert_eq!(err, HttpSigError::DuplicateComponent, "dup_pos={dup_pos}");
        }

        // 65 distinct components exceeds MAX_COVERED_COMPONENTS.
        let mut over = String::from("sig1=(");
        for i in 0..=MAX_COVERED_COMPONENTS {
            if i > 0 {
                over.push(' ');
            }
            over.push_str(&format!("\"x-h-{i}\""));
        }
        over.push(')');
        assert_eq!(parse_signature_input(over.as_bytes()).next().unwrap().unwrap_err(), HttpSigError::InvalidComponent);

        // Erased encode_signature_base succeeds on SliceSink and rolls back atomically on overflow.
        let comps = [ComponentId::derived(DerivedComponent::Method), ComponentId::field(b"host")];
        let params = SignatureParams::new().with_created(1700000000);
        let mut buf = [0u8; 128];
        let mut sink = SliceSink::new(&mut buf);
        let n = encode_signature_base(&comps, &params, |c| if c.name == b"@method" { Some(b"GET".as_slice()) } else { Some(b"example.com".as_slice()) }, &mut sink).unwrap();
        assert!(buf[..n].starts_with(b"\"@method\": GET\n\"host\": example.com\n"));

        let mut tiny = [0u8; 12];
        let mut tiny_sink = SliceSink::new(&mut tiny);
        assert_eq!(encode_signature_base(&comps, &params, |_| Some(b"v".as_slice()), &mut tiny_sink), Err(HttpSigError::Overflow));
        assert!(tiny_sink.is_empty());
    }
}
