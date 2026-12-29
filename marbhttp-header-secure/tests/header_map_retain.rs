//! Comprehensive `HeaderMap::retain` tests: linear chain rebuild, single-survivor disambiguation,
//! multi-value chains, security-mask cleanup, backward-shift custom-table deletion, and panic safety.
#![cfg(feature = "alloc")]

extern crate alloc;

use alloc::{format, string::String, vec, vec::Vec};
use marbhttp_header_secure::{HeaderMap, KnownHeader};
use std::panic::{catch_unwind, AssertUnwindSafe};

fn assert_map_consistent(map: &HeaderMap, expected: &[(&[u8], &[u8])]) {
    assert_eq!(map.len(), expected.len());
    assert_eq!(map.is_empty(), expected.is_empty());

    let iter_items: Vec<(&[u8], &[u8])> = map.iter().collect();
    assert_eq!(iter_items, expected);

    let vals: Vec<&[u8]> = map.values().collect();
    let expected_vals: Vec<&[u8]> = expected.iter().map(|&(_, v)| v).collect();
    assert_eq!(vals, expected_vals);

    // Distinct keys in first-insertion order (ASCII case-insensitive).
    let mut expected_keys: Vec<&[u8]> = Vec::new();
    for &(k, _) in expected {
        if !expected_keys.iter().any(|ek| ek.eq_ignore_ascii_case(k)) {
            expected_keys.push(k);
        }
    }
    let keys: Vec<&[u8]> = map.keys().collect();
    assert_eq!(keys, expected_keys);

    // Per-key get() and get_all() must match expected values in insertion order.
    for &k in &expected_keys {
        let key_vals: Vec<&[u8]> = expected.iter().filter(|&&(ek, _)| ek.eq_ignore_ascii_case(k)).map(|&(_, v)| v).collect();
        assert!(map.contains_key(k));
        assert_eq!(map.get(k), key_vals.first().copied());
        let got_all: Vec<&[u8]> = map.get_all(k).collect();
        assert_eq!(got_all, key_vals);
    }
}

#[test]
fn retain_single_survivor_known_and_custom_without_compaction() {
    // Regression test for len == 1 where the sole surviving entry has order == IntrusiveLink::EMPTY.
    for (keep_idx, name) in [(0usize, b"set-cookie".as_slice()), (1, b"set-cookie"), (2, b"set-cookie"), (0, b"x-custom-one"), (1, b"x-custom-one"), (2, b"x-custom-one")] {
        let mut map = HeaderMap::new();
        map.append(name, b"v0").unwrap();
        map.append(name, b"v1").unwrap();
        map.append(name, b"v2").unwrap();

        let mut i = 0usize;
        map.retain(|_, _| {
            let keep = i == keep_idx;
            i += 1;
            keep
        });

        let expected_val = match keep_idx {
            0 => b"v0".as_slice(),
            1 => b"v1".as_slice(),
            _ => b"v2".as_slice(),
        };
        assert_map_consistent(&map, &[(name, expected_val)]);

        // Free-list slots must be cleanly reusable after single-survivor retain.
        map.append(name, b"v3").unwrap();
        map.append(b"x-fresh", b"ok").unwrap();
        assert_map_consistent(&map, &[(name, expected_val), (name, b"v3"), (b"x-fresh", b"ok")]);
        assert!(map.remove(name));
        assert_map_consistent(&map, &[(b"x-fresh", b"ok")]);
    }
}

#[test]
fn retain_multi_value_chain_patterns_known_and_custom() {
    for &(name, is_known) in &[(b"set-cookie".as_slice(), true), (b"x-forwarded-for", false)] {
        let count = 64usize;
        let vals: Vec<String> = (0..count).map(|i| format!("val-{i:02}")).collect();

        // Patterns: keep-all, keep-none, keep-prefix-51%, keep-suffix-51%, keep-middle, keep-even, keep-odd.
        for mode in 0..7usize {
            let mut map = HeaderMap::with_seed(0x9e37_79b9_7f4a_7c15);
            for (idx, v) in vals.iter().enumerate() {
                if idx.is_multiple_of(3) {
                    map.append_sensitive(name, v.as_bytes()).unwrap();
                } else {
                    map.append(name, v.as_bytes()).unwrap();
                }
            }
            // Add a bystander header so retain exercises mixed known/custom chains.
            let bystander = if is_known { b"x-bystander".as_slice() } else { b"host".as_slice() };
            map.insert(bystander, b"keep-me").unwrap();

            let mut seen = 0usize;
            let mut expected: Vec<(&[u8], &[u8])> = Vec::new();
            let mut expected_sensitive = false;
            map.retain(|k, _| {
                if k.eq_ignore_ascii_case(bystander) {
                    expected.push((bystander, b"keep-me"));
                    return true;
                }
                let idx = seen;
                seen += 1;
                let keep = match mode {
                    0 => true,
                    1 => false,
                    2 => idx < (count * 51) / 100,
                    3 => idx >= count - (count * 51) / 100,
                    4 => (16..48).contains(&idx),
                    5 => idx.is_multiple_of(2),
                    _ => idx % 2 == 1,
                };
                if keep {
                    expected.push((name, vals[idx].as_bytes()));
                    if idx.is_multiple_of(3) {
                        expected_sensitive = true;
                    }
                }
                keep
            });

            assert_map_consistent(&map, &expected);
            if mode == 1 {
                assert!(!map.contains_key(name));
                assert_eq!(map.get(name), None);
                assert_eq!(map.get_all(name).count(), 0);
            } else {
                assert_eq!(map.is_sensitive(name), expected_sensitive);
            }

            // Append after retain to confirm chain tail pointer is exact.
            map.append(name, b"tail-after").unwrap();
            expected.push((name, b"tail-after"));
            assert_map_consistent(&map, &expected);
        }
    }
}

#[test]
fn retain_clears_security_header_masks_and_known_bits() {
    let mut map = HeaderMap::new();
    map.insert(KnownHeader::Host, b"example.com").unwrap();
    map.insert(KnownHeader::ContentLength, b"42").unwrap();
    map.insert(KnownHeader::TransferEncoding, b"chunked").unwrap();
    map.insert(KnownHeader::Connection, b"keep-alive").unwrap();
    map.insert(KnownHeader::Accept, b"*/*").unwrap();
    map.insert(b"x-keep", b"1").unwrap();

    // Remove all security headers (ki < 7) while keeping Accept and x-keep.
    map.retain(|k, _| k.eq_ignore_ascii_case(b"accept") || k.eq_ignore_ascii_case(b"x-keep"));

    assert!(!map.contains_key(KnownHeader::Host));
    assert!(!map.contains_key(KnownHeader::ContentLength));
    assert!(!map.contains_key(KnownHeader::TransferEncoding));
    assert!(!map.contains_key(KnownHeader::Connection));
    assert_map_consistent(&map, &[(b"accept", b"*/*"), (b"x-keep", b"1")]);

    // Re-inserting previously cleared security headers must work cleanly.
    map.insert(KnownHeader::Host, b"new.example").unwrap();
    assert_eq!(map.get(KnownHeader::Host), Some(b"new.example".as_slice()));
}

#[test]
fn retain_custom_table_backward_shift_preserves_all_surviving_chains() {
    // Use multiple seeds and table sizes to exercise probe clusters and wrap-around at bucket capacity end.
    for seed in [1u64, 7, 42, 0xdead_beef_cafe_babe, 0xffff_ffff_ffff_fffe] {
        for total_keys in [12usize, 24, 48, 96] {
            let mut map = HeaderMap::with_seed(seed);
            let names: Vec<String> = (0..total_keys).map(|i| format!("x-bk-{i:03}")).collect();
            for (i, name) in names.iter().enumerate() {
                // Give each custom key 2 values so we test both partial pruning and full bucket deletion.
                map.append(name.as_bytes(), format!("a-{i}").as_bytes()).unwrap();
                map.append(name.as_bytes(), format!("b-{i}").as_bytes()).unwrap();
            }

            // Delete ~40% of custom keys completely (avoiding compaction threshold) and prune half of ~30% of keys.
            map.retain(|k, v| {
                let id: usize = core::str::from_utf8(&k[5..]).unwrap().parse().unwrap();
                match id % 5 {
                    0 | 1 => false,            // remove entire custom chain -> triggers delete_at + backward shifts
                    2 => v.starts_with(b"b-"), // remove head, keep tail
                    3 => v.starts_with(b"a-"), // keep head, remove tail
                    _ => true,                 // keep entire chain
                }
            });

            let mut expected: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            for (i, name) in names.iter().enumerate() {
                match i % 5 {
                    0 | 1 => {
                        assert!(!map.contains_key(name.as_bytes()), "deleted key {name} still present (seed={seed}, n={total_keys})");
                        assert_eq!(map.get(name.as_bytes()), None);
                    }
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

            // Re-insert deleted keys and append to surviving keys to verify table integrity after shifts.
            for (i, name) in names.iter().enumerate() {
                if i.is_multiple_of(5) {
                    assert!(!map.insert(name.as_bytes(), b"reborn").unwrap());
                    assert_eq!(map.get(name.as_bytes()), Some(b"reborn".as_slice()));
                } else if i % 5 == 2 {
                    map.append(name.as_bytes(), b"extra").unwrap();
                    let all: Vec<&[u8]> = map.get_all(name.as_bytes()).collect();
                    assert_eq!(all, vec![format!("b-{i}").as_bytes(), b"extra".as_slice()]);
                }
            }
        }
    }
}

#[test]
fn retain_panic_safety_mid_iteration_known_and_custom() {
    let mut map = HeaderMap::with_seed(0x1337);
    let initial: &[(&[u8], &[u8])] =
        &[(b"host", b"example.com"), (b"set-cookie", b"c1"), (b"set-cookie", b"c2"), (b"set-cookie", b"c3"), (b"x-alpha", b"a1"), (b"x-alpha", b"a2"), (b"x-beta", b"b1"), (b"x-gamma", b"g1"), (b"x-gamma", b"g2")];
    for &(k, v) in initial {
        map.append(k, v).unwrap();
    }

    // Remove c1, c2, a1, b1, then panic when visiting g1.
    let res = catch_unwind(AssertUnwindSafe(|| {
        let mut idx = 0usize;
        map.retain(|_, _| {
            let cur = idx;
            idx += 1;
            if cur == 7 {
                panic!("boom at g1");
            }
            !matches!(cur, 1 | 2 | 4 | 6)
        });
    }));
    assert!(res.is_err());

    // Entries visited before panic and rejected are gone; unvisited entries (g1, g2) remain intact!
    assert!(!map.contains_key(b"x-beta"));
    assert_map_consistent(&map, &[(b"host", b"example.com"), (b"set-cookie", b"c3"), (b"x-alpha", b"a2"), (b"x-gamma", b"g1"), (b"x-gamma", b"g2")]);

    // Subsequent mutations must work cleanly.
    map.append(b"set-cookie", b"c4").unwrap();
    map.insert(b"x-beta", b"b2").unwrap();
    assert!(map.remove(b"x-alpha"));
    assert_map_consistent(&map, &[(b"host", b"example.com"), (b"set-cookie", b"c3"), (b"x-gamma", b"g1"), (b"x-gamma", b"g2"), (b"set-cookie", b"c4"), (b"x-beta", b"b2")]);
}

#[test]
fn retain_panic_safety_when_one_or_zero_entries_remain() {
    // Case 1: Panic when exactly 1 entry remains (exercises order_head disambiguation in Drop).
    let mut map = HeaderMap::new();
    map.append(b"x-only", b"v0").unwrap();
    map.append(b"x-only", b"v1").unwrap();
    let res = catch_unwind(AssertUnwindSafe(|| {
        let mut i = 0usize;
        map.retain(|_, _| {
            let cur = i;
            i += 1;
            if cur == 1 {
                panic!("panic on second entry after removing first");
            }
            false
        });
    }));
    assert!(res.is_err());
    assert_map_consistent(&map, &[(b"x-only", b"v1")]);
    map.append(b"x-only", b"v2").unwrap();
    assert_map_consistent(&map, &[(b"x-only", b"v1"), (b"x-only", b"v2")]);

    // Case 2: Remove all entries -> len == 0 path calls reset_empty(true) and clears all tables.
    let mut map2 = HeaderMap::new();
    map2.insert(KnownHeader::Host, b"a.test").unwrap();
    map2.insert(b"x-last", b"bye").unwrap();
    map2.retain(|_, _| false);
    assert_map_consistent(&map2, &[]);
    assert!(!map2.contains_key(KnownHeader::Host));
    assert!(!map2.contains_key(b"x-last"));
    map2.insert(KnownHeader::Host, b"reused.test").unwrap();
    map2.insert(b"x-last", b"reused").unwrap();
    assert_map_consistent(&map2, &[(b"host", b"reused.test"), (b"x-last", b"reused")]);

    // Case 3: Panic after removing >50% of large map -> triggers compact() inside RetainGuard::drop.
    let mut map3 = HeaderMap::with_seed(99);
    for i in 0..320usize {
        map3.append(b"x-bulk", format!("value-{i:04}").as_bytes()).unwrap();
    }
    let res3 = catch_unwind(AssertUnwindSafe(|| {
        let mut i = 0usize;
        map3.retain(|_, _| {
            let cur = i;
            i += 1;
            if cur == 220 {
                panic!("panic after triggering compaction threshold");
            }
            false
        });
    }));
    assert!(res3.is_err());
    assert_eq!(map3.len(), 100);
    assert_eq!(map3.get(b"x-bulk"), Some(b"value-0220".as_slice()));
    assert_eq!(map3.get_all(b"x-bulk").count(), 100);
    map3.append(b"x-bulk", b"after-compact").unwrap();
    assert_eq!(map3.len(), 101);
}

#[test]
fn retain_repeated_1024_known_and_custom_correctness() {
    for name in [b"set-cookie".as_slice(), b"x-custom-repeated"] {
        let mut map = HeaderMap::with_seed(0x55aa);
        let vals: Vec<String> = (0..1024usize).map(|i| format!("v{i:04}")).collect();
        for v in &vals {
            map.append(name, v.as_bytes()).unwrap();
        }
        let keep = (1024 * 51) / 100;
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
