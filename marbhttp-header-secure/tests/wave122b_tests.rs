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
    assert_eq!(encode_encapsulated_request(&bad_enc, &mut Vec::new()), Err(OhttpError::InvalidKeyConfig));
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
