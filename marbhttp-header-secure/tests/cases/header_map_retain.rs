//! Comprehensive `HeaderMap::retain` tests: linear chain rebuild, single-survivor disambiguation,
//! multi-value chains, security-mask cleanup, backward-shift custom-table deletion, and panic safety.

extern crate alloc;

use alloc::{format, string::String, vec, vec::Vec};
use marbhttp_header_secure::{HeaderMap, KnownHeader};
use std::panic::{catch_unwind, AssertUnwindSafe};

fn assert_map_consistent(map: &HeaderMap, expected: &[(&[u8], &[u8])]) {
    let vals: Vec<&[u8]> = expected.iter().map(|&(_, v)| v).collect();
    assert_eq!((map.len(), map.is_empty(), map.iter().collect::<Vec<_>>(), map.values().collect::<Vec<_>>()), (expected.len(), expected.is_empty(), expected.to_vec(), vals));

    let mut expected_keys: Vec<&[u8]> = Vec::new();
    for &(k, _) in expected {
        if !expected_keys.iter().any(|ek| ek.eq_ignore_ascii_case(k)) {
            expected_keys.push(k);
        }
    }
    assert_eq!(map.keys().collect::<Vec<_>>(), expected_keys);
    for &k in &expected_keys {
        let key_vals: Vec<&[u8]> = expected.iter().filter(|&&(ek, _)| ek.eq_ignore_ascii_case(k)).map(|&(_, v)| v).collect();
        assert_eq!((map.contains_key(k), map.get(k), map.get_all(k).collect::<Vec<_>>()), (true, key_vals.first().copied(), key_vals));
    }
}

fn assert_retain_panics(map: &mut HeaderMap, panic_at: usize, mut keep: impl FnMut(usize) -> bool) {
    assert!(catch_unwind(AssertUnwindSafe(|| {
        let mut idx = 0usize;
        map.retain(|_, _| {
            let cur = idx;
            idx += 1;
            assert!(cur != panic_at, "boom at {cur}");
            keep(cur)
        });
    }))
    .is_err());
}

#[test]
fn retain_single_survivor_known_and_custom_without_compaction() {
    let vals = [b"v0".as_slice(), b"v1", b"v2"];
    for name in [b"set-cookie".as_slice(), b"x-custom-one"] {
        for (keep_idx, &expected_val) in vals.iter().enumerate() {
            let mut map = HeaderMap::new();
            for &v in &vals {
                map.append(name, v).unwrap();
            }
            let mut i = 0usize;
            map.retain(|_, _| {
                let keep = i == keep_idx;
                i += 1;
                keep
            });
            assert_map_consistent(&map, &[(name, expected_val)]);
            map.append(name, b"v3").unwrap();
            map.append(b"x-fresh", b"ok").unwrap();
            assert_map_consistent(&map, &[(name, expected_val), (name, b"v3"), (b"x-fresh", b"ok")]);
            assert!(map.remove(name));
            assert_map_consistent(&map, &[(b"x-fresh", b"ok")]);
        }
    }
}

#[test]
fn retain_multi_value_chain_patterns_known_and_custom() {
    const COUNT: usize = 64;
    let vals: Vec<String> = (0..COUNT).map(|i| format!("val-{i:02}")).collect();
    for &(name, is_known) in &[(b"set-cookie".as_slice(), true), (b"x-forwarded-for", false)] {
        let bystander = if is_known { b"x-bystander".as_slice() } else { b"host".as_slice() };
        for mode in 0..7usize {
            let mut map = HeaderMap::with_seed(0x9e37_79b9_7f4a_7c15);
            for (idx, v) in vals.iter().enumerate() {
                if idx.is_multiple_of(3) {
                    map.append_sensitive(name, v.as_bytes()).unwrap();
                } else {
                    map.append(name, v.as_bytes()).unwrap();
                }
            }
            map.insert(bystander, b"keep-me").unwrap();

            let (mut seen, mut expected, mut expected_sensitive) = (0usize, Vec::new(), false);
            map.retain(|k, _| {
                if k.eq_ignore_ascii_case(bystander) {
                    expected.push((bystander, b"keep-me".as_slice()));
                    return true;
                }
                let idx = seen;
                seen += 1;
                let keep = match mode {
                    0 => true,
                    1 => false,
                    2 => idx < (COUNT * 51) / 100,
                    3 => idx >= COUNT - (COUNT * 51) / 100,
                    4 => (16..48).contains(&idx),
                    5 => idx.is_multiple_of(2),
                    _ => idx % 2 == 1,
                };
                if keep {
                    expected.push((name, vals[idx].as_bytes()));
                    expected_sensitive |= idx.is_multiple_of(3);
                }
                keep
            });
            assert_map_consistent(&map, &expected);
            if mode == 1 {
                assert_eq!((map.contains_key(name), map.get(name), map.get_all(name).count()), (false, None, 0));
            } else {
                assert_eq!(map.is_sensitive(name), expected_sensitive);
            }
            map.append(name, b"tail-after").unwrap();
            expected.push((name, b"tail-after"));
            assert_map_consistent(&map, &expected);
        }
    }
}

#[test]
fn retain_clears_security_header_masks_and_known_bits() {
    let mut map = HeaderMap::new();
    for (k, v) in
        [(KnownHeader::Host, b"example.com".as_slice()), (KnownHeader::ContentLength, b"42"), (KnownHeader::TransferEncoding, b"chunked"), (KnownHeader::Connection, b"keep-alive"), (KnownHeader::Accept, b"*/*")]
    {
        map.insert(k, v).unwrap();
    }
    map.insert(b"x-keep", b"1").unwrap();
    map.retain(|k, _| k.eq_ignore_ascii_case(b"accept") || k.eq_ignore_ascii_case(b"x-keep"));
    for kh in [KnownHeader::Host, KnownHeader::ContentLength, KnownHeader::TransferEncoding, KnownHeader::Connection] {
        assert!(!map.contains_key(kh));
    }
    assert_map_consistent(&map, &[(b"accept", b"*/*"), (b"x-keep", b"1")]);
    map.insert(KnownHeader::Host, b"new.example").unwrap();
    assert_eq!(map.get(KnownHeader::Host), Some(b"new.example".as_slice()));
}

#[test]
fn retain_custom_table_backward_shift_preserves_all_surviving_chains() {
    for seed in [1u64, 7, 42, 0xdead_beef_cafe_babe, 0xffff_ffff_ffff_fffe] {
        for total_keys in [12usize, 24, 48, 96] {
            let mut map = HeaderMap::with_seed(seed);
            let names: Vec<String> = (0..total_keys).map(|i| format!("x-bk-{i:03}")).collect();
            for (i, name) in names.iter().enumerate() {
                map.append(name.as_bytes(), format!("a-{i}").as_bytes()).unwrap();
                map.append(name.as_bytes(), format!("b-{i}").as_bytes()).unwrap();
            }
            map.retain(|k, v| match core::str::from_utf8(&k[5..]).unwrap().parse::<usize>().unwrap() % 5 {
                0 | 1 => false,
                2 => v.starts_with(b"b-"),
                3 => v.starts_with(b"a-"),
                _ => true,
            });
            let mut expected: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            for (i, name) in names.iter().enumerate() {
                match i % 5 {
                    0 | 1 => assert_eq!((map.contains_key(name.as_bytes()), map.get(name.as_bytes())), (false, None)),
                    2 => expected.push((name.as_bytes().to_vec(), format!("b-{i}").into_bytes())),
                    3 => expected.push((name.as_bytes().to_vec(), format!("a-{i}").into_bytes())),
                    _ => {
                        expected.push((name.as_bytes().to_vec(), format!("a-{i}").into_bytes()));
                        expected.push((name.as_bytes().to_vec(), format!("b-{i}").into_bytes()));
                    }
                }
            }
            let exp_refs: Vec<(&[u8], &[u8])> = expected.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
            assert_map_consistent(&map, &exp_refs);
            for (i, name) in names.iter().enumerate() {
                if i.is_multiple_of(5) {
                    assert!(!map.insert(name.as_bytes(), b"reborn").unwrap());
                    assert_eq!(map.get(name.as_bytes()), Some(b"reborn".as_slice()));
                } else if i % 5 == 2 {
                    map.append(name.as_bytes(), b"extra").unwrap();
                    assert_eq!(map.get_all(name.as_bytes()).collect::<Vec<_>>(), vec![format!("b-{i}").as_bytes(), b"extra".as_slice()]);
                }
            }
        }
    }
}

#[test]
fn retain_panic_safety_mid_iteration_known_and_custom() {
    let mut map = HeaderMap::with_seed(0x1337);
    for &(k, v) in &[
        (b"host".as_slice(), b"example.com".as_slice()),
        (b"set-cookie", b"c1"),
        (b"set-cookie", b"c2"),
        (b"set-cookie", b"c3"),
        (b"x-alpha", b"a1"),
        (b"x-alpha", b"a2"),
        (b"x-beta", b"b1"),
        (b"x-gamma", b"g1"),
        (b"x-gamma", b"g2"),
    ] {
        map.append(k, v).unwrap();
    }
    assert_retain_panics(&mut map, 7, |cur| !matches!(cur, 1 | 2 | 4 | 6));
    assert!(!map.contains_key(b"x-beta"));
    assert_map_consistent(&map, &[(b"host", b"example.com"), (b"set-cookie", b"c3"), (b"x-alpha", b"a2"), (b"x-gamma", b"g1"), (b"x-gamma", b"g2")]);
    map.append(b"set-cookie", b"c4").unwrap();
    map.insert(b"x-beta", b"b2").unwrap();
    assert!(map.remove(b"x-alpha"));
    assert_map_consistent(&map, &[(b"host", b"example.com"), (b"set-cookie", b"c3"), (b"x-gamma", b"g1"), (b"x-gamma", b"g2"), (b"set-cookie", b"c4"), (b"x-beta", b"b2")]);
}

#[test]
fn retain_panic_safety_when_one_or_zero_entries_remain() {
    let mut map = HeaderMap::new();
    map.append(b"x-only", b"v0").unwrap();
    map.append(b"x-only", b"v1").unwrap();
    assert_retain_panics(&mut map, 1, |_| false);
    assert_map_consistent(&map, &[(b"x-only", b"v1")]);
    map.append(b"x-only", b"v2").unwrap();
    assert_map_consistent(&map, &[(b"x-only", b"v1"), (b"x-only", b"v2")]);

    let mut map2 = HeaderMap::new();
    map2.insert(KnownHeader::Host, b"a.test").unwrap();
    map2.insert(b"x-last", b"bye").unwrap();
    map2.retain(|_, _| false);
    assert_map_consistent(&map2, &[]);
    assert!(!map2.contains_key(KnownHeader::Host) && !map2.contains_key(b"x-last"));
    map2.insert(KnownHeader::Host, b"reused.test").unwrap();
    map2.insert(b"x-last", b"reused").unwrap();
    assert_map_consistent(&map2, &[(b"host", b"reused.test"), (b"x-last", b"reused")]);

    let mut map3 = HeaderMap::with_seed(99);
    for i in 0..320usize {
        map3.append(b"x-bulk", format!("value-{i:04}").as_bytes()).unwrap();
    }
    assert_retain_panics(&mut map3, 220, |_| false);
    assert_eq!((map3.len(), map3.get(b"x-bulk"), map3.get_all(b"x-bulk").count()), (100, Some(b"value-0220".as_slice()), 100));
    map3.append(b"x-bulk", b"after-compact").unwrap();
    assert_eq!(map3.len(), 101);
}

#[test]
fn retain_repeated_1024_known_and_custom_correctness() {
    let vals: Vec<String> = (0..1024usize).map(|i| format!("v{i:04}")).collect();
    let keep = (1024 * 51) / 100;
    for name in [b"set-cookie".as_slice(), b"x-custom-repeated"] {
        let mut map = HeaderMap::with_seed(0x55aa);
        for v in &vals {
            map.append(name, v.as_bytes()).unwrap();
        }
        let mut idx = 0usize;
        map.retain(|_, _| {
            let k = idx < keep;
            idx += 1;
            k
        });
        let expected: Vec<(&[u8], &[u8])> = vals[..keep].iter().map(|v| (name, v.as_bytes())).collect();
        assert_map_consistent(&map, &expected);
    }
}

#[test]
fn header_map_retain_small_multi_value_and_single_value() {
    let mut m = marbhttp_header_secure::HeaderMap::new();
    m.append(b"x-a", b"1").unwrap();
    m.append(b"set-cookie", b"c1=v1").unwrap();
    m.append(b"host", b"example.com").unwrap();
    m.append(b"set-cookie", b"c2=v2").unwrap();
    m.append(b"x-b", b"2").unwrap();
    m.append(b"set-cookie", b"c3=v3").unwrap();
    m.retain(|name, val| !(name.eq_ignore_ascii_case(b"set-cookie") && val == b"c2=v2") && !name.eq_ignore_ascii_case(b"x-a"));
    assert_eq!(m.len(), 4);
    assert_eq!(m.get(b"host"), Some(&b"example.com"[..]));
    assert_eq!(m.get(b"x-a"), None);
    assert_eq!(m.get(b"x-b"), Some(&b"2"[..]));
    let cookies: Vec<&[u8]> = m.get_all(b"set-cookie").collect();
    assert_eq!(cookies, vec![&b"c1=v1"[..], &b"c3=v3"[..]]);
}

#[test]
fn header_map_inline_known_ids_small_request_ops() {
    let mut m = HeaderMap::new();
    let pairs: [(KnownHeader, &[u8]); 8] = [
        (KnownHeader::Host, b"example.com"),
        (KnownHeader::UserAgent, b"marb/1.0"),
        (KnownHeader::Accept, b"*/*"),
        (KnownHeader::AcceptEncoding, b"gzip"),
        (KnownHeader::Connection, b"keep-alive"),
        (KnownHeader::ContentType, b"application/json"),
        (KnownHeader::ContentLength, b"42"),
        (KnownHeader::Authorization, b"Bearer tok"),
    ];
    for (kh, val) in pairs {
        m.insert(kh, val).unwrap();
    }
    m.insert(b"x-custom", b"abc").unwrap();
    for (kh, val) in pairs {
        assert_eq!(m.get(kh), Some(val));
        assert!(m.contains_key(kh));
    }
    assert_eq!(m.get(KnownHeader::CacheControl), None);
    assert_eq!(m.take_first(KnownHeader::AcceptEncoding), Some(b"gzip".to_vec()));
    assert_eq!(m.get(KnownHeader::AcceptEncoding), None);
    assert!(m.remove(KnownHeader::Authorization));
    assert_eq!(m.get(KnownHeader::Authorization), None);
    // Grow past the 16-header inline threshold and verify lookups remain consistent.
    for i in 0..12usize {
        m.append(format!("x-extra-{i}").as_bytes(), b"v").unwrap();
    }
    assert!(m.len() > 16);
    assert_eq!(m.get(KnownHeader::Host), Some(b"example.com".as_slice()));
    assert_eq!(m.get(KnownHeader::ContentLength), Some(b"42".as_slice()));
    // Retain back down to <= 16 and verify inline table is synchronized.
    m.retain(|k, _| k.eq_ignore_ascii_case(b"host") || k.eq_ignore_ascii_case(b"content-length"));
    assert_eq!(m.len(), 2);
    assert_eq!(m.get(KnownHeader::Host), Some(b"example.com".as_slice()));
    assert_eq!(m.get(KnownHeader::ContentLength), Some(b"42".as_slice()));
    assert_eq!(m.get(KnownHeader::UserAgent), None);
}
