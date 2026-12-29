use marbhttp_header_secure::{
    _swar,
    content_disposition::parse_content_disposition,
    sfv,
    uri::{_swar_bad_pchar8, parse_target_bytes, percent_encode, EncodeSet},
    SliceSink,
};
#[cfg(feature = "alloc")]
use marbhttp_header_secure::{uri::percent_encode_cow, HeaderMap};

fn expected_mask8(bytes: [u8; 8], target: u8) -> u64 {
    let mut out = 0u64;
    for (i, &b) in bytes.iter().enumerate() {
        if b == target {
            out |= 0x80u64 << (i * 8);
        }
    }
    out
}

fn expected_mask4(bytes: [u8; 4], target: u8) -> u32 {
    let mut out = 0u32;
    for (i, &b) in bytes.iter().enumerate() {
        if b == target {
            out |= 0x80u32 << (i * 8);
        }
    }
    out
}

#[test]
fn word_has_mask_is_borrow_free_for_all_adjacent_xor1_pairs() {
    for c in 0u8..=255 {
        let xor1 = c ^ 1;
        let fill = c ^ 0x5a;
        for pos in 0..7 {
            let mut bytes = [fill; 8];
            bytes[pos] = c;
            bytes[pos + 1] = xor1;
            let w = u64::from_le_bytes(bytes);
            assert_eq!(_swar::word_has_mask(w, c), expected_mask8(bytes, c), "c=0x{c:02x} pos={pos}");

            // Chained target bytes followed by c ^ 1 must not borrow across lanes either.
            let mut chain = [fill; 8];
            for slot in &mut chain[..=pos] {
                *slot = c;
            }
            chain[pos + 1] = xor1;
            let wc = u64::from_le_bytes(chain);
            assert_eq!(_swar::word_has_mask(wc, c), expected_mask8(chain, c), "chain c=0x{c:02x} pos={pos}");
        }
    }

    // Specific security-critical adjacent pairs: "../", "~\x7f", "-,", "_^", "\n\x0b", "\"#", "\\]".
    for &(pair, target) in &[(*b"a../cdef", b'.'), (*b"abcdef~\x7f", b'~'), (*b"X-,-Test", b'-'), (*b"/abc_^ef", b'_'), (*b"HTTP/1\n\x0b", b'\n'), (*b"etag\"#ab", b'"'), (*b"esc\\]xyz", b'\\')] {
        let w = u64::from_le_bytes(pair);
        assert_eq!(_swar::word_has_mask(w, target), expected_mask8(pair, target));
    }
}

#[test]
fn word_has_mask4_is_borrow_free_for_all_adjacent_xor1_pairs() {
    for c in 0u8..=255 {
        let xor1 = c ^ 1;
        let fill = c ^ 0x5a;
        for pos in 0..3 {
            let mut bytes = [fill; 4];
            bytes[pos] = c;
            bytes[pos + 1] = xor1;
            let w = u32::from_le_bytes(bytes);
            assert_eq!(_swar::word_has_mask4(w, c), expected_mask4(bytes, c), "c=0x{c:02x} pos={pos}");
        }
    }

    for &(pair, target) in &[(*b"X-,-", b'-'), (*b"a../", b'.'), (*b"ab_^", b'_'), (*b"ab~\x7f", b'~'), (*b"a\n\x0bb", b'\n'), (*b"\"#ab", b'"')] {
        let w = u32::from_le_bytes(pair);
        assert_eq!(_swar::word_has_mask4(w, target), expected_mask4(pair, target));
    }
}

#[test]
fn swar_bad_alnum_and_token_name_reject_comma_after_hyphen() {
    // 8-byte SWAR alnum helper must flag ',' (0x2c == b'-' ^ 1) following '-' (0x2d).
    assert_ne!(_swar::swar_bad_alnum8(u64::from_le_bytes(*b"X-,-Test")), 0);
    assert_ne!(_swar::swar_bad_alnum8(u64::from_le_bytes(*b"a-,bcdef")), 0);
    assert_eq!(_swar::swar_bad_alnum8(u64::from_le_bytes(*b"X-Ok-123")), 0);

    // Token name validation across 4-byte, 5..7-byte, 8-byte, and >8-byte paths.
    for bad in [b"X-,-".as_slice(), b"a-,b", b"X-,-T", b"X-,-Test", b"X-Header-,-Name", b"a--,-bcdefgh"] {
        assert_eq!(_swar::validate_token_name(bad), None, "expected rejection for {bad:?}");
    }
    for good in [b"X-Ok".as_slice(), b"X-Test-Header", b"Content-Type", b"x_valid-123"] {
        assert!(_swar::validate_token_name(good).is_some(), "expected valid token for {good:?}");
    }
}

#[cfg(feature = "alloc")]
#[test]
fn header_map_insert_rejects_comma_after_hyphen() {
    assert!(HeaderMap::new().insert(b"X-,-Test", b"v").is_err());
    assert!(HeaderMap::new().insert(b"X-,-", b"v").is_err());
    assert!(HeaderMap::new().insert(b"a-,b", b"v").is_err());
    assert!(HeaderMap::new().insert(b"X-Long-,-Header", b"v").is_err());
}

#[test]
fn percent_encode_no_std_encodes_slash_after_dot_and_del_after_tilde() {
    let mut buf = [0u8; 64];
    let mut sink = SliceSink::new(&mut buf);
    let _ = percent_encode(b" a../cdefg", EncodeSet::PathSegment, &mut sink).expect("slice sink");
    assert_eq!(sink.as_slice(), b"%20a..%2Fcdefg");
    assert!(!sink.as_slice().contains(&b'/'));

    let mut buf2 = [0u8; 64];
    let mut sink2 = SliceSink::new(&mut buf2);
    let _ = percent_encode(b"abcdef~\x7f", EncodeSet::Unreserved, &mut sink2).expect("slice sink");
    assert_eq!(sink2.as_slice(), b"abcdef~%7F");
    assert!(!sink2.as_slice().contains(&0x7f));

    let mut buf3 = [0u8; 64];
    let mut sink3 = SliceSink::new(&mut buf3);
    let _ = percent_encode(b"abcdef_^", EncodeSet::Unreserved, &mut sink3).expect("slice sink");
    assert_eq!(sink3.as_slice(), b"abcdef_%5E");
    assert!(!sink3.as_slice().contains(&b'^'));
}

#[cfg(feature = "alloc")]
#[test]
fn percent_encode_cow_encodes_borrow_bypass_inputs() {
    let seg = percent_encode_cow(b" a../cdefg", EncodeSet::PathSegment);
    assert!(!seg.contains(&b'/'), "raw '/' leaked in PathSegment: {seg:?}");
    assert_eq!(seg.as_ref(), b"%20a..%2Fcdefg");

    let unres = percent_encode_cow(b"abcdef~\x7f", EncodeSet::Unreserved);
    assert!(!unres.contains(&0x7f), "raw 0x7f leaked in Unreserved: {unres:?}");
    assert_eq!(unres.as_ref(), b"abcdef~%7F");

    let caret = percent_encode_cow(b" a_^bcdefg", EncodeSet::PathSegment);
    assert!(!caret.contains(&b'^'), "raw '^' leaked in PathSegment: {caret:?}");
    assert_eq!(caret.as_ref(), b"%20a_%5Ebcdefg");
}

#[test]
fn uri_parse_target_bytes_rejects_caret_after_underscore_and_del_after_tilde() {
    assert_ne!(_swar_bad_pchar8(u64::from_le_bytes(*b"/abc_^ef")), 0);
    assert_ne!(_swar_bad_pchar8(u64::from_le_bytes(*b"abcdef~\x7f")), 0);

    for bad in [b"/abc_^ef".as_slice(), b"/ab_^", b"/a_^bcdefgh", b"/abc~\x7fef", b"/path?q=abc_^ef"] {
        assert!(parse_target_bytes(bad).is_err(), "expected target rejection for {bad:?}");
    }
    assert!(parse_target_bytes(b"/abc_def?k=v~1").is_ok());
}

#[test]
fn content_disposition_rejects_raw_slash_after_dot_and_xor1_ext_values() {
    for bad in [b"attachment; filename*=UTF-8''abc../de".as_slice(), b"attachment; filename*=UTF-8''a../bcdef", b"attachment; filename*=UTF-8''abc-,-de"] {
        assert!(parse_content_disposition(bad).is_err(), "expected disposition rejection for {bad:?}");
    }
    assert!(parse_content_disposition(b"attachment; filename*=UTF-8''abc..%2Fde").is_ok());
    assert!(parse_content_disposition(b"attachment; filename*=UTF-8''abc_^def").is_ok());
}

#[test]
fn sfv_key_validation_rejects_comma_after_hyphen_and_caret_after_underscore() {
    // SFV dictionary keys use swar_bad_key8 with word_has_mask(w, b'-') and word_has_mask(w, b'_').
    assert!(sfv::parse_dict(b"a-,-bcdef=1").any(|r| r.is_err()));
    assert!(sfv::parse_dict(b"a_^bcdefg=1").any(|r| r.is_err()));
    assert!(sfv::parse_item(b"1;a-,-bcdef=1").is_err());
    assert!(sfv::parse_item(b"1;a_^bcdefg=1").is_err());
    assert!(sfv::parse_dict(b"a-b_cdefg=1").all(|r| r.is_ok()));
}

#[test]
fn framing_and_etag_quote_borrow_edge_cases() {
    // Scalar blank-line framing checks ((lfm << 1) & lfm) where lfm comes from word_has_mask(w, b'\n').
    // '\n' (0x0a) followed by '\x0b' (0x0a ^ 1) must set bit 7 ONLY in the '\n' lane.
    let lf_vt = u64::from_le_bytes(*b"1.1\n\x0ba\r\n");
    let lf_mask = _swar::word_has_mask(lf_vt, b'\n');
    assert_eq!(lf_mask, (0x80u64 << (3 * 8)) | (0x80u64 << (7 * 8)));
    assert_eq!(lf_mask & (0x80u64 << (4 * 8)), 0, "\\x0b after \\n must not set LF mask bit");

    // ETag / quoted-string scanning: '"' (0x22) followed by '#' (0x23 == b'"' ^ 1) must only match '"'.
    let etag_word = u64::from_le_bytes(*b"W/\"#etag");
    let q_mask = _swar::word_has_mask(etag_word, b'"');
    assert_eq!(q_mask, 0x80u64 << (2 * 8));
    assert_eq!(_swar::find_byte_swar(b"W/\"#etag\"", b'"'), Some(2));
    assert_eq!(_swar::find_byte_swar(b"W/#etag\"", b'"'), Some(7));
}
