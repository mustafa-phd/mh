//! Wave 122-B tests: RFC 9458 OHTTP, shared RFC 9209 Proxy-Status, shared RFC 9484 MASQUE IP/ICMP & URI templates,
//! and O(1) HeaderMap H2/H3 cleanliness metadata.

use marbhttp_header_secure::{
    masque_ip::{build_icmpv4_time_exceeded, decrement_ip_ttl, ipv4_checksum, parse_icmp_error_packet, validate_ip_packet, IpPacketError},
    ohttp::{
        encode_encapsulated_request, encode_encapsulated_response, encode_key_config, encode_key_configs, encode_request_info, parse_encapsulated_request, parse_encapsulated_response, parse_key_config,
        parse_key_configs, HpkeAeadId, HpkeKdfId, HpkeKemId, OhttpEncapsulatedRequest, OhttpEncapsulatedResponse, OhttpError, OhttpKeyConfig, OhttpSymmetricSuite, MEDIA_TYPE_OHTTP_KEYS, MEDIA_TYPE_OHTTP_REQ,
        MEDIA_TYPE_OHTTP_RES,
    },
    proxy_status::{encode_proxy_status, encode_proxy_status_entry, parse_proxy_status, ProxyErrorType, ProxyId, ProxyStatusEntry, ProxyStatusError},
    HeaderMap, SliceSink,
};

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
