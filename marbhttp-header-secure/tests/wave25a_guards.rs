//! Wave 25a-1 security, SWAR correctness, and HashDoS regression guards for `marbhttp-header-secure`.

use marbhttp_header_secure::{
    content_disposition::{_parse_disposition_raw, _parse_ext_value, parse_content_disposition, DispositionError},
    forwarded::{parse_forwarded, resolve_x_forwarded_for_client, ForwardedError, NodeId, NodePort},
    sfv::{encode_item, BareItem, ParamEntry},
    SliceSink,
};

#[test]
fn forwarded_uppercase_and_mixed_case_unknown() {
    for raw in [b"for=UNKNOWN".as_slice(), b"for=Unknown", b"for=uNkNoWn", b"for=\"UNKNOWN\""] {
        let el = parse_forwarded(raw).next().unwrap().unwrap();
        assert_eq!(el.for_node.unwrap().id, NodeId::Unknown, "raw={raw:?}");
        assert_eq!(el.for_node.unwrap().port, None);
    }

    let with_port = parse_forwarded(b"by=\"UNKNOWN:8080\";for=\"Unknown:_obf\";proto=https;host=example.com").next().unwrap().unwrap();
    assert_eq!(with_port.by.unwrap().id, NodeId::Unknown);
    assert_eq!(with_port.by.unwrap().port, Some(NodePort::Numeric(8080)));
    assert_eq!(with_port.for_node.unwrap().id, NodeId::Unknown);
    assert_eq!(with_port.for_node.unwrap().port, Some(NodePort::Obfuscated(b"_obf")));

    // Round-trip encode normalizes to canonical lowercase `unknown`
    let mut buf = [0u8; 128];
    let mut sink = SliceSink::new(&mut buf);
    with_port.encode(&mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"by=\"unknown:8080\";for=\"unknown:_obf\";host=example.com;proto=https");
}

#[test]
fn rsplit_byte_swar_no_adjacent_borrow_false_split() {
    // Regression: `,` (0x2C) followed by `-` (0x2D = 0x2C ^ 1) caused borrow propagation
    // in `word_has_mask` + `leading_zeros`, falsely splitting on `-` instead of `,`.
    for bad in [
        b"192.0.2.1,-10.0.0.1".as_slice(),
        b"192.0.2.10,-10.0.0.1",
        b"192.0.2.100,-10.0.0.1",
        b"203.0.113.195, 70.41.3.18,-10.0.0.1",
        b"1.1.1.1,-2.2.2.2, 3.3.3.3",
        b"12.34.56.78,-9.8.7.6",
        b"123.45.67.89,-1.2.3.4",
        b"10.0.0.1, 10.0.0.2,-10.0.0.3",
    ] {
        assert_eq!(resolve_x_forwarded_for_client(bad, 0), Err(ForwardedError::InvalidNode), "must reject adjacent ',-' in {:?}", core::str::from_utf8(bad));
        assert_eq!(resolve_x_forwarded_for_client(bad, 1), Err(ForwardedError::InvalidNode), "must reject adjacent ',-' (skip=1) in {:?}", core::str::from_utf8(bad));
    }

    // Valid multi-hop lists across all byte alignments
    assert_eq!(resolve_x_forwarded_for_client(b"203.0.113.195, 70.41.3.18, 150.172.238.178", 0), Ok(Some(b"150.172.238.178".as_slice())));
    assert_eq!(resolve_x_forwarded_for_client(b"203.0.113.195, 70.41.3.18, 150.172.238.178", 1), Ok(Some(b"70.41.3.18".as_slice())));
    assert_eq!(resolve_x_forwarded_for_client(b"203.0.113.195, 70.41.3.18, 150.172.238.178", 2), Ok(Some(b"203.0.113.195".as_slice())));
    assert_eq!(resolve_x_forwarded_for_client(b"203.0.113.195, 70.41.3.18, 150.172.238.178", 3), Ok(None));
}

#[test]
fn content_disposition_raw_and_ext_reject_percent_decoded_ctls() {
    for bad_ext in [b"UTF-8''a%00b.txt".as_slice(), b"UTF-8''a%0Db.txt", b"UTF-8''a%0db.txt", b"UTF-8''a%0Ab.txt", b"UTF-8''a%0ab.txt", b"UTF-8''a%01b.txt", b"UTF-8''a%1Fb.txt", b"UTF-8''a%7Fb.txt"] {
        assert_eq!(_parse_ext_value(bad_ext), Err(DispositionError::ControlChar), "ext={:?}", core::str::from_utf8(bad_ext));
        let mut hdr = Vec::from(b"attachment; filename*=".as_slice());
        hdr.extend_from_slice(bad_ext);
        assert_eq!(_parse_disposition_raw(&hdr), Err(DispositionError::ControlChar));
        assert_eq!(parse_content_disposition(&hdr), Err(DispositionError::ControlChar));
    }
}

#[test]
fn sfv_keyed_hash_linear_scaling_on_fnv1a_collisions() {
    let fnv1a_folded = |k: &[u8]| -> usize {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for &b in k {
            h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3);
        }
        (h ^ (h >> 32)) as usize
    };

    // Deterministically generate 256 distinct valid SFV keys that ALL collide into bucket 0
    // of the old unkeyed 512-bit FNV-1a bloom filter and 512-slot hash table.
    let mut keys: Vec<String> = Vec::with_capacity(256);
    let mut n = 0u64;
    while keys.len() < 256 {
        let candidate = format!("k{n:x}");
        if (fnv1a_folded(candidate.as_bytes()) & 511) == 0 {
            keys.push(candidate);
        }
        n += 1;
    }

    // Append a duplicate of key #10 to verify last-wins semantics under collision pressure
    let mut params: Vec<ParamEntry<'_>> = keys.iter().enumerate().map(|(i, k)| (k.as_bytes(), BareItem::Integer(i as i64))).collect();
    params.push((keys[10].as_bytes(), BareItem::Integer(999_999)));

    let mut out_arr = vec![0u8; 8192];
    let mut sink = SliceSink::new(&mut out_arr);
    encode_item(BareItem::Token(b"tok"), &params, &mut sink).unwrap();
    let encoded = core::str::from_utf8(sink.as_slice()).unwrap();

    let expected_override = format!(";{}=999999", keys[10]);
    let old_val = format!(";{}=10;", keys[10]);
    assert!(encoded.contains(&expected_override), "expected last-wins override {expected_override}");
    assert!(!encoded.contains(&old_val), "old value {old_val} must be deduplicated");
    // Exactly 256 distinct parameters emitted
    assert_eq!(encoded.bytes().filter(|&b| b == b';').count(), 256);
}
