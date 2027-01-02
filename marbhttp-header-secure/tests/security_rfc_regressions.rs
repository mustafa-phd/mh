//! Regression tests for Ed25519 strict verification, RFC 3986 §5.4 fragment handling,
//! and RFC 9651 Display String canonicalization.

use marbhttp_header_secure::sfv::{encode_dict, encode_item, encode_list, parse_item, BareItem, SfvError};
use marbhttp_header_secure::uri::{resolve_reference, resolve_reference_slice, UriResolveError};
use marbhttp_header_secure::SliceSink;

#[cfg(feature = "crypto")]
mod ed25519_strict_tests {
    use marbhttp_header_secure::sig_crypto::{ed25519_public_key, ed25519_sign, ed25519_verify};

    /// All 8 points in the Curve25519 8-torsion subgroup (orders 1, 2, 4, 8).
    const TORSION_POINTS: [[u8; 32]; 8] = [
        // Order 1: identity (0, 1)
        [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        // Order 2: (0, -1) = (0, p - 1)
        [0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
        // Order 4: (+sqrt(-1), 0)
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        // Order 4: (-sqrt(-1), 0)
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80],
        // Order 8 (sign 0)
        [0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a],
        // Order 8 (sign 1)
        [0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0xfa],
        // Order 8 (sign 0)
        [0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05],
        // Order 8 (sign 1)
        [0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x85],
    ];

    /// Group order L = 2^252 + 27742317777372353535851937790883648493 in little-endian bytes.
    const SCALAR_L: [u8; 32] = [0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];

    /// Field prime p = 2^255 - 19 in little-endian bytes.
    const FIELD_P: [u8; 32] =
        [0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f];

    /// Adds the order-2 torsion point `(0, -1)` to a compressed point `(x, y)` yielding `(-x, -y)`.
    /// This converts a prime-order point into a mixed-order point of order `2 * L`.
    fn add_order2_torsion(pt: &[u8; 32]) -> [u8; 32] {
        let sign = pt[31] >> 7;
        let mut y = *pt;
        y[31] &= 0x7f;
        let mut neg_y = [0u8; 32];
        let mut borrow = 0u16;
        for i in 0..32 {
            let lhs = FIELD_P[i] as u16;
            let rhs = (y[i] as u16) + borrow;
            if lhs >= rhs {
                neg_y[i] = (lhs - rhs) as u8;
                borrow = 0;
            } else {
                neg_y[i] = (lhs + 256 - rhs) as u8;
                borrow = 1;
            }
        }
        neg_y[31] |= (sign ^ 1) << 7;
        neg_y
    }

    fn add_le_bytes(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = (a[i] as u16) + (b[i] as u16) + carry;
            out[i] = sum as u8;
            carry = sum >> 8;
        }
        out
    }

    #[test]
    fn ed25519_rejects_identity_and_all_small_order_torsion_forgeries() {
        let seed = [0x42u8; 32];
        let valid_pk = ed25519_public_key(&seed);
        let valid_sig = ed25519_sign(&seed, b"authentic message");
        assert!(ed25519_verify(&valid_pk, b"authentic message", &valid_sig));

        // Universal forgery with identity public key (0, 1), R = (0, 1), S = 0.
        let mut forged_id_sig = [0u8; 64];
        forged_id_sig[..32].copy_from_slice(&TORSION_POINTS[0]);
        for msg in [b"".as_slice(), b"any message", b"POST /admin HTTP/1.1"] {
            assert!(!ed25519_verify(&TORSION_POINTS[0], msg, &forged_id_sig), "identity universal forgery must fail for {msg:?}");
        }

        // All 8x8 combinations of torsion public key A and torsion R with S = 0 and S = 1.
        for (ai, a_torsion) in TORSION_POINTS.iter().enumerate() {
            for (ri, r_torsion) in TORSION_POINTS.iter().enumerate() {
                for s0 in [0u8, 1u8] {
                    let mut sig = [0u8; 64];
                    sig[..32].copy_from_slice(r_torsion);
                    sig[32] = s0;
                    for msg in [b"".as_slice(), b"forged", b"wycheproof"] {
                        assert!(!ed25519_verify(a_torsion, msg, &sig), "torsion A[{ai}] R[{ri}] S={s0} must fail");
                    }
                }
            }
            // Small-order A with a valid signature's (R, S).
            assert!(!ed25519_verify(a_torsion, b"authentic message", &valid_sig), "torsion A[{ai}] with valid sig must fail");
        }

        // Valid prime-order A with any small-order R.
        for (ri, r_torsion) in TORSION_POINTS.iter().enumerate() {
            let mut sig = valid_sig;
            sig[..32].copy_from_slice(r_torsion);
            assert!(!ed25519_verify(&valid_pk, b"authentic message", &sig), "valid A with torsion R[{ri}] must fail");
            let mut sig_zero = [0u8; 64];
            sig_zero[..32].copy_from_slice(r_torsion);
            assert!(!ed25519_verify(&valid_pk, b"authentic message", &sig_zero), "valid A with torsion R[{ri}] S=0 must fail");
        }
    }

    #[test]
    fn ed25519_rejects_mixed_order_non_canonical_s_and_non_canonical_y() {
        let seed = [0x11u8; 32];
        let pk = ed25519_public_key(&seed);
        let msg = b"strict-verification-vector";
        let sig = ed25519_sign(&seed, msg);
        assert!(ed25519_verify(&pk, msg, &sig));

        // Mixed-order A = pk + T_2, mixed-order R = R + T_2, and both mixed-order.
        let mixed_pk = add_order2_torsion(&pk);
        let mut r_orig = [0u8; 32];
        r_orig.copy_from_slice(&sig[..32]);
        let mixed_r = add_order2_torsion(&r_orig);
        let mut sig_mixed_r = sig;
        sig_mixed_r[..32].copy_from_slice(&mixed_r);
        assert!(!ed25519_verify(&mixed_pk, msg, &sig), "mixed-order A must fail");
        assert!(!ed25519_verify(&pk, msg, &sig_mixed_r), "mixed-order R must fail");
        assert!(!ed25519_verify(&mixed_pk, msg, &sig_mixed_r), "mixed-order A and R must fail");

        // Non-canonical S: S == L, S == S_valid + L, S == 2^255 - 1, S == 2^256 - 1.
        let mut s_orig = [0u8; 32];
        s_orig.copy_from_slice(&sig[32..64]);
        let s_plus_l = add_le_bytes(&s_orig, &SCALAR_L);
        let mut s_255 = [0xffu8; 32];
        s_255[31] = 0x7f;
        let s_256 = [0xffu8; 32];
        for bad_s in [SCALAR_L, s_plus_l, s_255, s_256] {
            let mut bad_sig = sig;
            bad_sig[32..64].copy_from_slice(&bad_s);
            assert!(!ed25519_verify(&pk, msg, &bad_sig), "non-canonical S must fail");
        }

        // Non-canonical y >= p (2^255 - 19, 2^255 - 18, 2^255 - 1) and x == 0 with sign == 1.
        let mut y_p_plus_1 = FIELD_P;
        y_p_plus_1[0] = 0xee;
        let mut y_max = [0xffu8; 32];
        y_max[31] = 0x7f;
        let mut id_bad_sign = TORSION_POINTS[0];
        id_bad_sign[31] |= 0x80;
        let mut ord2_bad_sign = TORSION_POINTS[1];
        ord2_bad_sign[31] |= 0x80;
        for bad_pt in [FIELD_P, y_p_plus_1, y_max, id_bad_sign, ord2_bad_sign] {
            assert!(!ed25519_verify(&bad_pt, msg, &sig), "non-canonical A must fail");
            let mut bad_sig = sig;
            bad_sig[..32].copy_from_slice(&bad_pt);
            assert!(!ed25519_verify(&pk, msg, &bad_sig), "non-canonical R must fail");
        }
    }

    #[test]
    fn ed25519_rfc8032_test_vectors_pass() {
        // RFC 8032 §7.1 TEST 1 (empty message)
        let sk1: [u8; 32] =
            [0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60];
        let pk1: [u8; 32] =
            [0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a];
        let sig1 = ed25519_sign(&sk1, b"");
        assert_eq!(ed25519_public_key(&sk1), pk1);
        assert!(ed25519_verify(&pk1, b"", &sig1));

        // RFC 8032 §7.1 TEST 2 (1-byte message 0x72)
        let sk2: [u8; 32] =
            [0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f, 0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb];
        let pk2 = ed25519_public_key(&sk2);
        let sig2 = ed25519_sign(&sk2, &[0x72]);
        assert!(ed25519_verify(&pk2, &[0x72], &sig2));

        // RFC 8032 §7.1 TEST 3 (2-byte message 0xaf 0x82)
        let sk3: [u8; 32] =
            [0xc5, 0xaa, 0x8d, 0xf4, 0x3f, 0x9f, 0x83, 0x7b, 0xed, 0xb7, 0x44, 0x2f, 0x31, 0xdc, 0xb7, 0xb1, 0x66, 0xd3, 0x85, 0x35, 0x07, 0x6f, 0x09, 0x4b, 0x85, 0xce, 0x3a, 0x2e, 0x0b, 0x44, 0x58, 0xf7];
        let pk3 = ed25519_public_key(&sk3);
        let sig3 = ed25519_sign(&sk3, &[0xaf, 0x82]);
        assert!(ed25519_verify(&pk3, &[0xaf, 0x82], &sig3));
    }
}

#[test]
fn rfc3986_5_4_1_and_5_4_2_reference_resolution_vectors() {
    let base = b"http://a/b/c/d;p?q";
    let vectors: &[(&[u8], &[u8])] = &[
        // RFC 3986 §5.4.1 Normal Examples
        (b"g:h", b"g:h"),
        (b"g", b"http://a/b/c/g"),
        (b"./g", b"http://a/b/c/g"),
        (b"g/", b"http://a/b/c/g/"),
        (b"/g", b"http://a/g"),
        (b"//g", b"http://g"),
        (b"?y", b"http://a/b/c/d;p?y"),
        (b"g?y", b"http://a/b/c/g?y"),
        (b"#s", b"http://a/b/c/d;p?q#s"),
        (b"g#s", b"http://a/b/c/g#s"),
        (b"g?y#s", b"http://a/b/c/g?y#s"),
        (b";x", b"http://a/b/c/;x"),
        (b"g;x", b"http://a/b/c/g;x"),
        (b"g;x?y#s", b"http://a/b/c/g;x?y#s"),
        (b"", b"http://a/b/c/d;p?q"),
        (b".", b"http://a/b/c/"),
        (b"./", b"http://a/b/c/"),
        (b"..", b"http://a/b/"),
        (b"../", b"http://a/b/"),
        (b"../g", b"http://a/b/g"),
        (b"../..", b"http://a/"),
        (b"../../", b"http://a/"),
        (b"../../g", b"http://a/g"),
        // RFC 3986 §5.4.2 Abnormal Examples
        (b"../../../g", b"http://a/g"),
        (b"../../../../g", b"http://a/g"),
        (b"/./g", b"http://a/g"),
        (b"/../g", b"http://a/g"),
        (b"g.", b"http://a/b/c/g."),
        (b".g", b"http://a/b/c/.g"),
        (b"g..", b"http://a/b/c/g.."),
        (b"..g", b"http://a/b/c/..g"),
        (b"./../g", b"http://a/b/g"),
        (b"./g/.", b"http://a/b/c/g/"),
        (b"g/./h", b"http://a/b/c/g/h"),
        (b"g/../h", b"http://a/b/c/h"),
        (b"g;x=1/./y", b"http://a/b/c/g;x=1/y"),
        (b"g;x=1/../y", b"http://a/b/c/y"),
        (b"g?y/./x", b"http://a/b/c/g?y/./x"),
        (b"g?y/../x", b"http://a/b/c/g?y/../x"),
        (b"g#s/./x", b"http://a/b/c/g#s/./x"),
        (b"g#s/../x", b"http://a/b/c/g#s/../x"),
        (b"http:g", b"http:g"),
        // Additional fragment cases across all reference forms
        (b"#", b"http://a/b/c/d;p?q#"),
        (b"//g#frag", b"http://g#frag"),
        (b"g:h#frag", b"g:h#frag"),
        (b"https://other.example/x/y?z=1#top", b"https://other.example/x/y?z=1#top"),
    ];
    let mut out = [0u8; 256];
    for &(reference, expected) in vectors {
        let got = resolve_reference_slice(base, reference, &mut out).expect("resolve ok");
        assert_eq!(got, expected, "base={base:?} ref={reference:?}");
        let mut sink = SliceSink::new(&mut out);
        let n = resolve_reference(base, reference, &mut sink).expect("resolve into ok");
        assert_eq!(&out[..n], expected, "sink base={base:?} ref={reference:?}");
    }
    assert_eq!(resolve_reference_slice(base, b"#bad\x00frag", &mut out), Err(UriResolveError::EmbeddedNul));
    assert_eq!(resolve_reference_slice(base, b"#bad\x01frag", &mut out), Err(UriResolveError::InvalidReference));
}

#[cfg(feature = "alloc")]
#[test]
fn redirect_target_still_strips_fragment_for_http_request_targets() {
    use marbhttp_header_secure::{RequestHead, SecureConfig};
    let cfg = SecureConfig::new();
    let mut abs_req = RequestHead::new(b"GET", b"http://a/b/c/d;p?q").unwrap();
    abs_req.resolve_redirect_target(b"../g?k=1#sec", &cfg).unwrap();
    assert_eq!(abs_req.target(), b"http://a/b/g?k=1");
    let mut orig_req = RequestHead::new(b"GET", b"/b/c/d;p?q").unwrap();
    orig_req.resolve_redirect_target(b"#onlyfrag", &cfg).unwrap();
    assert_eq!(orig_req.target(), b"/b/c/d;p?q");
}

#[test]
fn rfc9651_display_string_canonicalization_and_validation() {
    let cases: &[(&[u8], &[u8])] = &[
        (b"%\"%61\"", b"%\"a\""),
        (b"%\"%20\"", b"%\" \""),
        (b"%\"hello%20%77%6f%72%6c%64%21\"", b"%\"hello world!\""),
        (b"%\"%25\"", b"%\"%25\""),
        (b"%\"%22\"", b"%\"%22\""),
        (b"%\"%00%1f%7f\"", b"%\"%00%1f%7f\""),
        (b"%\"caf%c3%a9\"", b"%\"caf%c3%a9\""),
        (b"%\"%e2%82%ac\"", b"%\"%e2%82%ac\""),
        (b"%\"%f0%9f%98%80\"", b"%\"%f0%9f%98%80\""),
        (b"%\"%61%c3%a9%22%25%20%7a\"", b"%\"a%c3%a9%22%25 z\""),
        (b"%\"\"", b"%\"\""),
    ];
    let mut buf = [0u8; 128];
    for &(input, expected) in cases {
        let item = parse_item(input).expect("valid display string");
        let mut sink = SliceSink::new(&mut buf);
        item.encode_parsed(&mut sink).expect("encode_parsed ok");
        assert_eq!(sink.as_slice(), expected, "encode_parsed input={input:?}");

        let mut sink2 = SliceSink::new(&mut buf);
        item.encode(&mut sink2).expect("encode ok");
        assert_eq!(sink2.as_slice(), expected, "encode input={input:?}");

        let mut sink3 = SliceSink::new(&mut buf);
        encode_item(item.bare, &[], &mut sink3).expect("encode_item ok");
        assert_eq!(sink3.as_slice(), expected, "encode_item input={input:?}");

        let mut sink4 = SliceSink::new(&mut buf);
        encode_list(&[(item.bare, &[])], &mut sink4).expect("encode_list ok");
        assert_eq!(sink4.as_slice(), expected, "encode_list input={input:?}");

        let mut sink5 = SliceSink::new(&mut buf);
        encode_dict(&[(b"k", item.bare, &[])], &mut sink5).expect("encode_dict ok");
        assert!(sink5.as_slice().starts_with(b"k="));
        assert_eq!(&sink5.as_slice()[2..], expected, "encode_dict input={input:?}");
    }

    // Invalid display strings must be rejected by both parser and serializer.
    for bad in [b"%6A".as_slice(), b"%C3%a9", b"%2F", b"%", b"%6", b"%zz", b"%80", b"%c0%af", b"%ed%a0%80", b"%c3", b"a\x00b", b"a\x7fb", b"a\x80b"] {
        let mut wire = [0u8; 64];
        wire[0] = b'%';
        wire[1] = b'"';
        wire[2..2 + bad.len()].copy_from_slice(bad);
        wire[2 + bad.len()] = b'"';
        assert_eq!(parse_item(&wire[..3 + bad.len()]), Err(SfvError::InvalidSyntax), "parse bad={bad:?}");
        let mut sink = SliceSink::new(&mut buf);
        assert_eq!(BareItem::DisplayString(bad).encode(&mut sink), Err(SfvError::InvalidValue), "encode bad={bad:?}");
    }
}

#[test]
fn seed_intmap_entropy_mixes_entropy_and_preserves_odd_nonzero_seeds() {
    use marbhttp_header_secure::{_swar, seed_intmap_entropy};
    let s0 = _swar::next_intmap_seed();
    assert_ne!(s0, 0);
    assert_eq!(s0 & 1, 1);
    seed_intmap_entropy(0x0123_4567_89ab_cdef);
    let s1 = _swar::next_intmap_seed();
    seed_intmap_entropy(0xfedc_ba98_7654_3210);
    let s2 = _swar::next_intmap_seed();
    seed_intmap_entropy(0);
    let s3 = _swar::next_intmap_seed();
    for s in [s1, s2, s3] {
        assert_ne!(s, 0);
        assert_eq!(s & 1, 1);
    }
    assert_ne!(s0, s1);
    assert_ne!(s1, s2);
    assert_ne!(s2, s3);
}

#[test]
fn rfc9651_empty_binary_and_decimal_serialization_edge_cases() {
    let empty_bin = parse_item(b"::").expect("empty RFC 9651 byte sequence must parse");
    assert_eq!(empty_bin.bare, BareItem::ByteSequence(b""));
    let mut buf = [0u8; 64];
    let mut sink = SliceSink::new(&mut buf);
    encode_item(empty_bin.bare, &[], &mut sink).expect("encode empty byte sequence");
    assert_eq!(sink.as_slice(), b"::");

    let dec_cases: &[(i64, &[u8])] =
        &[(0, b"0.0"), (502, b"0.502"), (-502, b"-0.502"), (504, b"0.504"), (2000, b"2.0"), (10_000, b"10.0"), (999_999_999_999_999, b"999999999999.999"), (-999_999_999_999_999, b"-999999999999.999")];
    for &(scaled, expected) in dec_cases {
        let mut s = SliceSink::new(&mut buf);
        encode_item(BareItem::Decimal(scaled), &[], &mut s).expect("encode valid decimal");
        assert_eq!(s.as_slice(), expected);
    }
    let mut s = SliceSink::new(&mut buf);
    assert_eq!(encode_item(BareItem::Decimal(1_000_000_000_000_000), &[], &mut s), Err(SfvError::NumberOutOfRange));
    let mut s = SliceSink::new(&mut buf);
    assert_eq!(encode_item(BareItem::Decimal(-1_000_000_000_000_000), &[], &mut s), Err(SfvError::NumberOutOfRange));
}

#[test]
fn rfc9110_unsatisfiable_byte_ranges_and_media_type_tchar_params() {
    use marbhttp_header_secure::media::parse_media_type;
    use marbhttp_header_secure::range::{parse_byte_ranges_into, resolve_byte_ranges, ByteRangeSpec, ResolvedByteRange};

    let mut specs = [ByteRangeSpec::From(0); 4];
    let mut resolved = [ResolvedByteRange { start: 0, end: 0 }; 4];
    for raw in [b"bytes=13-".as_slice(), b"bytes=100000-"] {
        let n = parse_byte_ranges_into(raw, &mut specs).expect("syntactically valid byte range");
        assert_eq!(resolve_byte_ranges(&specs[..n], 13, &mut resolved), Ok(0));
    }
    for bad_mt in [b"x/x;(=x;bonus=x".as_slice(), b"x/x;x=(;bonus=x", b"text/html;charset=gbk(", b"text/html;a]=bar;b[=bar;c=bar"] {
        assert!(parse_media_type(bad_mt).is_err(), "non-tchar parameter must be rejected: {bad_mt:?}");
    }
    assert!(parse_media_type(b"text/html; charset=utf-8").is_ok());
}

#[cfg(feature = "extensions")]
#[test]
fn rfc9842_urlpattern_escapes_and_named_segments() {
    use marbhttp_header_secure::compression_dict::{DictionaryMatchPolicy, UseAsDictionary};

    let policy = DictionaryMatchPolicy::new();
    let dict_uri = b"https://example.com/dict.bin";

    // Escaped `*` matches literal `*` only, NOT arbitrary wildcard characters.
    assert!(policy.matches_url_pattern(br"/app/a\*b.js", b"/app/a*b.js"));
    assert!(!policy.matches_url_pattern(br"/app/a\*b.js", b"/app/aXYZb.js"));
    assert!(!policy.matches_url_pattern(br"/app/a\*b.js", br"/app/a\*b.js"));

    // Escaped backslash `\\` matches literal `\`.
    assert!(policy.matches_url_pattern(br"/app/a\\b", br"/app/a\b"));
    assert!(!policy.matches_url_pattern(br"/app/a\\b", br"/app/a\\b"));

    // Escaped `?` and `#` are literal path characters, not query/fragment delimiters.
    let esc_q = UseAsDictionary::new(br"/app/file\?v=1");
    assert!(!policy.matches_request(&esc_q, dict_uri, b"https://example.com/app/file?v=1", None));
    assert!(policy.matches_url_pattern(br"/app/file\?v=1", b"/app/file?v=1"));
    assert!(policy.matches_url_pattern(br"/app/doc\#sec", b"/app/doc#sec"));

    // Named URLPattern segments `:id` match a single non-empty path segment (not `/`).
    let named = UseAsDictionary::new(b"/users/:id/profile.json");
    assert!(policy.matches_request(&named, dict_uri, b"https://example.com/users/42/profile.json", None));
    assert!(!policy.matches_request(&named, dict_uri, b"https://example.com/users//profile.json", None));
    assert!(!policy.matches_request(&named, dict_uri, b"https://example.com/users/a/b/profile.json", None));

    // Escaped `:` matches literal `:`.
    assert!(policy.matches_url_pattern(br"/users/\:id/profile", b"/users/:id/profile"));
    assert!(!policy.matches_url_pattern(br"/users/\:id/profile", b"/users/42/profile"));

    // Forbidden custom regex groups, dangling backslash, and unbalanced braces fail closed.
    assert!(!policy.matches_url_pattern(b"/app/([0-9]+).js", b"/app/123.js"));
    assert!(!policy.matches_url_pattern(b"/app/trailing\\", b"/app/trailing\\"));
    assert!(!policy.matches_url_pattern(b"/app/{unclosed", b"/app/unclosed"));
}

#[cfg(feature = "proto-h2-h3")]
#[test]
fn rfc9484_icmp_error_suppression_rules() {
    use core::net::{Ipv4Addr, Ipv6Addr};
    use marbhttp_header_secure::masque_ip::{build_icmpv4_dest_unreachable, build_icmpv4_time_exceeded, build_icmpv6_dest_unreachable, build_icmpv6_time_exceeded, icmpv6_checksum, ipv4_checksum, IpPacketError};

    let make_v4 = |src: [u8; 4], dst: [u8; 4], proto: u8, frag: u16, payload: &[u8]| {
        let mut pkt = [0u8; 64];
        let total = 20 + payload.len();
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[6..8].copy_from_slice(&frag.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = proto;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        let csum = ipv4_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        pkt[20..total].copy_from_slice(payload);
        (pkt, total)
    };

    let mut out = [0u8; 128];
    let gw4 = Ipv4Addr::new(192, 0, 2, 1);

    // MUST NOT generate ICMPv4 error for multicast or broadcast destination.
    let (mcast4, mlen) = make_v4([192, 0, 2, 10], [224, 0, 0, 1], 17, 0, &[0; 8]);
    assert_eq!(build_icmpv4_time_exceeded(gw4, &mcast4[..mlen], &mut SliceSink::new(&mut out)), Err(IpPacketError::IcmpErrorSuppressed));
    let (bcast4, blen) = make_v4([192, 0, 2, 10], [255, 255, 255, 255], 17, 0, &[0; 8]);
    assert_eq!(build_icmpv4_dest_unreachable(gw4, &bcast4[..blen], 3, &mut SliceSink::new(&mut out)), Err(IpPacketError::IcmpErrorSuppressed));

    // MUST NOT generate ICMPv4 error for non-initial IPv4 fragment (frag offset > 0).
    let (frag4, flen) = make_v4([192, 0, 2, 10], [198, 51, 100, 1], 17, 1, &[0; 8]);
    assert_eq!(build_icmpv4_time_exceeded(gw4, &frag4[..flen], &mut SliceSink::new(&mut out)), Err(IpPacketError::IcmpErrorSuppressed));

    // MUST NOT generate ICMPv4 error in response to an ICMPv4 error (type 3/11).
    let (icmp_err4, elen) = make_v4([192, 0, 2, 10], [198, 51, 100, 1], 1, 0, &[3, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(build_icmpv4_time_exceeded(gw4, &icmp_err4[..elen], &mut SliceSink::new(&mut out)), Err(IpPacketError::IcmpErrorSuppressed));

    // Informational ICMPv4 (Echo Request type 8) to unicast MAY still generate an ICMPv4 error.
    let (icmp_echo4, qlen) = make_v4([192, 0, 2, 10], [198, 51, 100, 1], 1, 0, &[8, 0, 0, 0, 0, 0, 0, 0]);
    assert!(build_icmpv4_time_exceeded(gw4, &icmp_echo4[..qlen], &mut SliceSink::new(&mut out)).is_ok());

    // IPv6 suppression: multicast destination and ICMPv6 error (type < 128).
    let make_v6 = |src: Ipv6Addr, dst: Ipv6Addr, next_hdr: u8, payload: &[u8]| {
        let mut pkt = [0u8; 96];
        let total = 40 + payload.len();
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        pkt[6] = next_hdr;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..total].copy_from_slice(payload);
        (pkt, total)
    };
    let gw6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let src6: Ipv6Addr = "2001:db8::10".parse().unwrap();
    let mcast6: Ipv6Addr = "ff02::1".parse().unwrap();
    let unicast6: Ipv6Addr = "2001:db8:1::20".parse().unwrap();

    let (v6_mcast, v6_mlen) = make_v6(src6, mcast6, 17, &[0; 8]);
    assert_eq!(build_icmpv6_time_exceeded(gw6, &v6_mcast[..v6_mlen], &mut SliceSink::new(&mut out)), Err(IpPacketError::IcmpErrorSuppressed));

    let mut icmp6_err_pay = [1u8, 0, 0, 0, 0, 0, 0, 0];
    let c6 = icmpv6_checksum(src6, unicast6, &icmp6_err_pay);
    icmp6_err_pay[2..4].copy_from_slice(&c6.to_be_bytes());
    let (v6_err, v6_elen) = make_v6(src6, unicast6, 58, &icmp6_err_pay);
    assert_eq!(build_icmpv6_dest_unreachable(gw6, &v6_err[..v6_elen], 0, &mut SliceSink::new(&mut out)), Err(IpPacketError::IcmpErrorSuppressed));

    // Informational ICMPv6 Echo Request (type 128) to unicast MAY generate an ICMPv6 error.
    let (v6_echo, v6_qlen) = make_v6(src6, unicast6, 58, &[128, 0, 0, 0, 0, 0, 0, 0]);
    assert!(build_icmpv6_time_exceeded(gw6, &v6_echo[..v6_qlen], &mut SliceSink::new(&mut out)).is_ok());
}

#[cfg(all(feature = "alloc", feature = "proto-h2-h3"))]
#[test]
fn rfc9298_connect_udp_rejects_bracketed_ipv6_and_rfc9209_preserves_extensions() {
    use marbhttp_header_secure::masque_ip::{expand_connect_udp_template, parse_connect_udp_template, MasqueTemplateError};
    use marbhttp_header_secure::proxy_status::{encode_proxy_status, parse_proxy_status, ProxyStatusEntry};
    use std::borrow::Cow;

    // RFC 9298 §3: CONNECT-UDP MUST NOT accept bracketed IPv6 literals.
    let tpl = "/.well-known/masque/udp/{target_host}/{target_port}/";
    assert_eq!(expand_connect_udp_template(tpl, "[2001:db8::1]", 443), Err(MasqueTemplateError::InvalidTemplate));
    assert_eq!(parse_connect_udp_template(tpl, "/.well-known/masque/udp/[2001:db8::1]/443/"), Err(MasqueTemplateError::InvalidTemplate));
    assert_eq!(parse_connect_udp_template(tpl, "/.well-known/masque/udp/%5B2001%3Adb8%3A%3A1%5D/443/"), Err(MasqueTemplateError::InvalidTemplate));
    // Unbracketed IPv6 expands (percent-encoding `:`) and round-trips cleanly.
    let valid_path = expand_connect_udp_template(tpl, "2001:db8::1", 443).unwrap();
    assert_eq!(valid_path, "/.well-known/masque/udp/2001%3Adb8%3A%3A1/443/");
    let parsed_udp = parse_connect_udp_template(tpl, &valid_path).unwrap();
    assert_eq!((parsed_udp.host.as_str(), parsed_udp.port), ("2001:db8::1", 443));

    // RFC 9209: Preserve unknown error extension tokens and unknown extension parameters across parse & encode.
    let wire = b"edge-gw;error=custom_vendor_err;ext-flag;ext-num=42;ext-str=\"hi\"";
    let entries = parse_proxy_status(wire).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].error, None);
    assert_eq!(entries[0].unknown_error(), Some("custom_vendor_err"));
    assert_eq!(entries[0].extra_params(), &[(Cow::Borrowed("ext-flag"), None), (Cow::Borrowed("ext-num"), Some(Cow::Borrowed("42"))), (Cow::Borrowed("ext-str"), Some(Cow::Borrowed("\"hi\""))),]);
    let mut reencoded = Vec::new();
    encode_proxy_status(&entries, &mut reencoded).unwrap();
    assert_eq!(reencoded, wire);
    let reparsed = parse_proxy_status(&reencoded).unwrap();
    assert_eq!(reparsed, entries);

    // Builder API also constructs & encodes unknown errors and extra params cleanly.
    let built = ProxyStatusEntry::with_token("edge-gw").with_unknown_error("custom_vendor_err").with_extra_param("ext-flag", None).with_extra_param("ext-num", Some(Cow::Borrowed("42")));
    let mut built_wire = Vec::new();
    encode_proxy_status(core::slice::from_ref(&built), &mut built_wire).unwrap();
    assert_eq!(built_wire, b"edge-gw;error=custom_vendor_err;ext-flag;ext-num=42");
}

#[test]
fn fast_path_resume_from_offset_preserves_exact_semantics() {
    use marbhttp_header_secure::digest::{ContentDigest, WantContentDigest};
    use marbhttp_header_secure::range::{parse_byte_ranges_into, ByteRangeSpec};
    use marbhttp_header_secure::uri::parse_path_and_query;
    use marbhttp_header_secure::{validate_request_headers_strict, Header, SecureConfig, Span};

    // 1. digest.rs: fast prefix followed by SFV parameter/OWS or trailing comma error.
    let sha256_val = "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:";
    let digest_with_param = format!("{sha256_val}, sha-512=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==:;foo=1");
    assert!(ContentDigest::parse(digest_with_param.as_bytes()).is_ok());
    let digest_trailing_comma = format!("{sha256_val}, ");
    assert!(ContentDigest::parse(digest_trailing_comma.as_bytes()).is_err());
    assert!(WantContentDigest::parse(b"sha-256=10, sha-512=5;foo=bar").is_ok());
    assert!(WantContentDigest::parse(b"sha-256=10, ").is_err());

    // 2. range.rs: fast prefix followed by whitespace / suffix range or invalid range.
    let mut out = [ByteRangeSpec::Suffix(0); 8];
    let n = parse_byte_ranges_into(b"bytes=0-10, 20-30, -50", &mut out).unwrap();
    assert_eq!(n, 3);
    assert_eq!(out[0], ByteRangeSpec::FromTo(0, 10));
    assert_eq!(out[1], ByteRangeSpec::FromTo(20, 30));
    assert_eq!(out[2], ByteRangeSpec::Suffix(50));
    assert!(parse_byte_ranges_into(b"bytes=0-10, 20-30, bad", &mut out).is_err());

    // 3. uri.rs: clean prefix followed by percent-encoding after `?`.
    let uri_ok = b"/api/v1/items/1234567890?a=1&b=hello%20world";
    let pq = parse_path_and_query(uri_ok, Span { off: 0, len: uri_ok.len() as u32 }).unwrap();
    assert_eq!(pq.path.as_slice(uri_ok), b"/api/v1/items/1234567890");
    assert_eq!(pq.query.map(|q| q.as_slice(uri_ok)), Some(b"a=1&b=hello%20world".as_slice()));
    let uri_bad = b"/api/v1/items/1234567890?a=1&b=%ZZ";
    assert!(parse_path_and_query(uri_bad, Span { off: 0, len: uri_bad.len() as u32 }).is_err());

    // 4. validate.rs: fast prefix headers followed by non-alnum tchar name and HTAB value.
    let buf = b"Host: example.com\r\nContent-Length: 12\r\nX-Custom.Header!: val\twith\thtab\r\n\r\n";
    let headers = [
        Header { name: Span { off: 0, len: 4 }, value: Span { off: 6, len: 11 } },
        Header { name: Span { off: 19, len: 14 }, value: Span { off: 35, len: 2 } },
        Header { name: Span { off: 39, len: 16 }, value: Span { off: 57, len: 13 } },
    ];
    let meta = validate_request_headers_strict(buf, &headers, &SecureConfig::default(), None, 1, None).unwrap();
    assert_eq!(meta.content_length, Some(12));
    assert!(meta.host.is_some());
}
