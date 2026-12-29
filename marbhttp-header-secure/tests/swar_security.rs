use marbhttp_header_secure::{
    _swar,
    content_disposition::parse_content_disposition,
    sfv,
    uri::{_swar_bad_pchar8, parse_target_bytes, percent_encode, EncodeSet},
    SliceSink,
};
#[cfg(feature = "alloc")]
use marbhttp_header_secure::{uri::percent_encode_cow, HeaderMap};

fn expected_mask(bytes: &[u8], target: u8) -> u64 {
    bytes.iter().enumerate().fold(0u64, |acc, (i, &b)| if b == target { acc | (0x80u64 << (i * 8)) } else { acc })
}

#[test]
fn word_has_mask_is_borrow_free_for_all_adjacent_xor1_pairs() {
    for c in 0u8..=255 {
        let (xor1, fill) = (c ^ 1, c ^ 0x5a);
        for pos in 0..7 {
            let mut bytes = [fill; 8];
            (bytes[pos], bytes[pos + 1]) = (c, xor1);
            assert_eq!(_swar::word_has_mask(u64::from_le_bytes(bytes), c), expected_mask(&bytes, c), "c=0x{c:02x} pos={pos}");

            let mut chain = [fill; 8];
            chain[..=pos].fill(c);
            chain[pos + 1] = xor1;
            assert_eq!(_swar::word_has_mask(u64::from_le_bytes(chain), c), expected_mask(&chain, c), "chain c=0x{c:02x} pos={pos}");
        }
    }
    for &(pair, target) in &[(*b"a../cdef", b'.'), (*b"abcdef~\x7f", b'~'), (*b"X-,-Test", b'-'), (*b"/abc_^ef", b'_'), (*b"HTTP/1\n\x0b", b'\n'), (*b"etag\"#ab", b'"'), (*b"esc\\]xyz", b'\\')] {
        assert_eq!(_swar::word_has_mask(u64::from_le_bytes(pair), target), expected_mask(&pair, target));
    }
}

#[test]
fn word_has_mask4_is_borrow_free_for_all_adjacent_xor1_pairs() {
    for c in 0u8..=255 {
        let (xor1, fill) = (c ^ 1, c ^ 0x5a);
        for pos in 0..3 {
            let mut bytes = [fill; 4];
            (bytes[pos], bytes[pos + 1]) = (c, xor1);
            assert_eq!(_swar::word_has_mask4(u32::from_le_bytes(bytes), c), expected_mask(&bytes, c) as u32, "c=0x{c:02x} pos={pos}");
        }
    }
    for &(pair, target) in &[(*b"X-,-", b'-'), (*b"a../", b'.'), (*b"ab_^", b'_'), (*b"ab~\x7f", b'~'), (*b"a\n\x0bb", b'\n'), (*b"\"#ab", b'"')] {
        assert_eq!(_swar::word_has_mask4(u32::from_le_bytes(pair), target), expected_mask(&pair, target) as u32);
    }
}

#[test]
fn swar_bad_alnum_and_token_name_reject_comma_after_hyphen() {
    assert!(_swar::swar_bad_alnum8(u64::from_le_bytes(*b"X-,-Test")) != 0 && _swar::swar_bad_alnum8(u64::from_le_bytes(*b"a-,bcdef")) != 0 && _swar::swar_bad_alnum8(u64::from_le_bytes(*b"X-Ok-123")) == 0);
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
    for bad in [b"X-,-Test".as_slice(), b"X-,-", b"a-,b", b"X-Long-,-Header"] {
        assert!(HeaderMap::new().insert(bad, b"v").is_err());
    }
}

#[test]
fn percent_encode_no_std_encodes_slash_after_dot_and_del_after_tilde() {
    for (inp, set, exp, forbidden) in
        [(b" a../cdefg".as_slice(), EncodeSet::PathSegment, b"%20a..%2Fcdefg".as_slice(), b'/'), (b"abcdef~\x7f", EncodeSet::Unreserved, b"abcdef~%7F", 0x7f), (b"abcdef_^", EncodeSet::Unreserved, b"abcdef_%5E", b'^')]
    {
        let mut buf = [0u8; 64];
        let mut sink = SliceSink::new(&mut buf);
        let _ = percent_encode(inp, set, &mut sink).expect("slice sink");
        assert_eq!((sink.as_slice(), sink.as_slice().contains(&forbidden)), (exp, false));
    }
}

#[cfg(feature = "alloc")]
#[test]
fn percent_encode_cow_encodes_borrow_bypass_inputs() {
    for (inp, set, exp, forbidden) in [
        (b" a../cdefg".as_slice(), EncodeSet::PathSegment, b"%20a..%2Fcdefg".as_slice(), b'/'),
        (b"abcdef~\x7f", EncodeSet::Unreserved, b"abcdef~%7F", 0x7f),
        (b" a_^bcdefg", EncodeSet::PathSegment, b"%20a_%5Ebcdefg", b'^'),
    ] {
        let enc = percent_encode_cow(inp, set);
        assert_eq!((enc.as_ref(), enc.contains(&forbidden)), (exp, false));
    }
}

#[test]
fn uri_parse_target_bytes_rejects_caret_after_underscore_and_del_after_tilde() {
    assert!(_swar_bad_pchar8(u64::from_le_bytes(*b"/abc_^ef")) != 0 && _swar_bad_pchar8(u64::from_le_bytes(*b"abcdef~\x7f")) != 0);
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
    assert!(parse_content_disposition(b"attachment; filename*=UTF-8''abc..%2Fde").is_ok() && parse_content_disposition(b"attachment; filename*=UTF-8''abc_^def").is_ok());
}

#[test]
fn sfv_key_validation_rejects_comma_after_hyphen_and_caret_after_underscore() {
    for bad in [b"a-,-bcdef=1".as_slice(), b"a_^bcdefg=1"] {
        assert!(sfv::parse_dict(bad).any(|r| r.is_err()));
    }
    assert!(sfv::parse_item(b"1;a-,-bcdef=1").is_err() && sfv::parse_item(b"1;a_^bcdefg=1").is_err() && sfv::parse_dict(b"a-b_cdefg=1").all(|r| r.is_ok()));
}

#[test]
fn framing_and_etag_quote_borrow_edge_cases() {
    let lf_mask = _swar::word_has_mask(u64::from_le_bytes(*b"1.1\n\x0ba\r\n"), b'\n');
    assert_eq!((lf_mask, lf_mask & (0x80u64 << (4 * 8))), ((0x80u64 << (3 * 8)) | (0x80u64 << (7 * 8)), 0));
    assert_eq!((_swar::word_has_mask(u64::from_le_bytes(*b"W/\"#etag"), b'"'), _swar::find_byte_swar(b"W/\"#etag\"", b'"'), _swar::find_byte_swar(b"W/#etag\"", b'"')), (0x80u64 << (2 * 8), Some(2), Some(7)));
}
