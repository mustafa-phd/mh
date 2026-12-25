use marbhttp_header::media::{parse_accept, parse_accept_encoding, parse_accept_language, parse_qvalue, Accept, AcceptEncoding, AcceptLanguage, ContentCoding, MediaError};

#[test]
fn qvalue_exact_fixed_point_and_rejections() {
    for &(raw, expected) in &[
        (b"0".as_slice(), 0u16),
        (b"0.", 0),
        (b"0.0", 0),
        (b"0.00", 0),
        (b"0.000", 0),
        (b"0.001", 1),
        (b"0.05", 50),
        (b"0.5", 500),
        (b"0.800", 800),
        (b"0.95", 950),
        (b"0.999", 999),
        (b"1", 1000),
        (b"1.", 1000),
        (b"1.0", 1000),
        (b"1.00", 1000),
        (b"1.000", 1000),
        (b" 0.75 ", 750),
    ] {
        assert_eq!(parse_qvalue(raw), Some(expected), "raw={:?}", core::str::from_utf8(raw));
    }
    for bad in [b"".as_slice(), b" ", b"2", b"1.001", b"1.1", b"1.0000", b"0.0000", b"0.1234", b".5", b"-0.5", b"+0.5", b"0.5a", b"abc"] {
        assert_eq!(parse_qvalue(bad), None, "expected None for {:?}", core::str::from_utf8(bad));
    }
}

#[test]
fn accept_encoding_weighted_negotiation_and_rfc9110_fallback() {
    let ae = parse_accept_encoding(b"gzip;q=0.5, br;q=0.9, zstd;q=0.9, deflate;q=0").unwrap();
    assert_eq!(ae.coding_weight(ContentCoding::Gzip), 500);
    assert_eq!(ae.coding_weight(ContentCoding::Br), 900);
    assert_eq!(ae.coding_weight(ContentCoding::Zstd), 900);
    assert_eq!(ae.coding_weight(ContentCoding::Deflate), 0);
    assert_eq!(ae.wildcard_weight(), 0);
    assert_eq!(ContentCoding::Zstd.as_str(), "zstd");
    assert_eq!(ContentCoding::Br.bit(), AcceptEncoding::BR);

    // Highest weight wins; ties broken by offered order
    assert_eq!(ae.negotiate(&[ContentCoding::Gzip, ContentCoding::Br, ContentCoding::Zstd]), Some(ContentCoding::Br));
    assert_eq!(ae.negotiate(&[ContentCoding::Gzip, ContentCoding::Zstd, ContentCoding::Br]), Some(ContentCoding::Zstd));
    assert_eq!(ae.negotiate(&[ContentCoding::Deflate]), None);
    assert_eq!(ae.negotiate(&[ContentCoding::Deflate, ContentCoding::Gzip]), Some(ContentCoding::Gzip));

    // Implicit identity fallback when not explicitly excluded
    assert_eq!(ae.negotiate(&[ContentCoding::Deflate, ContentCoding::Identity]), Some(ContentCoding::Identity));
    // Explicit q=0.001 coding still beats implicit identity
    let low = parse_accept_encoding(b"gzip;q=0.001").unwrap();
    assert_eq!(low.negotiate(&[ContentCoding::Identity, ContentCoding::Gzip]), Some(ContentCoding::Gzip));
    // Explicit identity with higher q beats lower coding
    let id_hi = parse_accept_encoding(b"gzip;q=0.5, identity;q=0.8").unwrap();
    assert_eq!(id_hi.negotiate(&[ContentCoding::Gzip, ContentCoding::Identity]), Some(ContentCoding::Identity));

    // Wildcard fallback and q=0 exclusion
    let wild = parse_accept_encoding(b"gzip;q=0.5, br;q=0, *;q=0.8").unwrap();
    assert_eq!(wild.wildcard_weight(), 800);
    assert_eq!(wild.negotiate(&[ContentCoding::Br, ContentCoding::Gzip, ContentCoding::Zstd]), Some(ContentCoding::Zstd));
    assert_eq!(wild.negotiate(&[ContentCoding::Br]), None);

    // identity;q=0 and *;q=0 exclude identity
    let no_id = parse_accept_encoding(b"gzip;q=0.5, identity;q=0").unwrap();
    assert_eq!(no_id.negotiate(&[ContentCoding::Identity]), None);
    let no_star = parse_accept_encoding(b"gzip;q=0.5, *;q=0").unwrap();
    assert_eq!(no_star.negotiate(&[ContentCoding::Identity]), None);
    assert_eq!(no_star.negotiate(&[ContentCoding::Gzip]), Some(ContentCoding::Gzip));

    // Empty header accepts identity only
    let empty = parse_accept_encoding(b"").unwrap();
    assert_eq!(empty.negotiate(&[ContentCoding::Br, ContentCoding::Gzip, ContentCoding::Identity]), Some(ContentCoding::Identity));
    assert_eq!(empty.negotiate(&[ContentCoding::Br, ContentCoding::Gzip]), None);

    // Merge preserves max weight and fail-closed q=0
    let mut m = parse_accept_encoding(b"gzip;q=0.4, br;q=0.7").unwrap();
    m.merge(parse_accept_encoding(b"gzip;q=0.9, br;q=0, zstd;q=0.8").unwrap());
    assert_eq!(m.coding_weight(ContentCoding::Gzip), 900);
    assert_eq!(m.coding_weight(ContentCoding::Br), 0);
    assert_eq!(m.coding_weight(ContentCoding::Zstd), 800);
    assert_eq!(m.negotiate(&[ContentCoding::Br, ContentCoding::Zstd, ContentCoding::Gzip]), Some(ContentCoding::Gzip));
}

#[test]
fn accept_rfc9110_12_5_1_specificity_params_and_tie_breaking() {
    // RFC 9110 §12.5.1 Table 1 canonical example
    let acc = Accept::parse(b"text/*;q=0.3, text/html;q=0.7, text/html;level=1, text/html;level=2;q=0.4, */*;q=0.5").unwrap();
    assert_eq!(acc.quality(b"text/html;level=1"), 1000);
    assert_eq!(acc.quality(b"text/html"), 700);
    assert_eq!(acc.quality(b"text/plain"), 300);
    assert_eq!(acc.quality(b"image/jpeg"), 500);
    assert_eq!(acc.quality(b"text/html;level=2"), 400);
    assert_eq!(acc.quality(b"text/html;level=3"), 700);

    assert_eq!(acc.negotiate(&[b"text/plain", b"image/jpeg", b"text/html;level=2"]), Some(b"image/jpeg".as_slice()));
    assert_eq!(acc.negotiate(&[b"text/html", b"text/html;level=1"]), Some(b"text/html;level=1".as_slice()));

    // More specific media range wins over wildcard at equal q
    let spec = parse_accept(b"text/html, */*").unwrap();
    assert_eq!(spec.negotiate(&[b"application/json", b"text/html"]), Some(b"text/html".as_slice()));
    let type_wild = parse_accept(b"text/*, */*").unwrap();
    assert_eq!(type_wild.negotiate(&[b"application/json", b"text/plain"]), Some(b"text/plain".as_slice()));

    // Higher q beats higher specificity
    let q_wins = parse_accept(b"text/html;q=0.5, */*;q=0.9").unwrap();
    assert_eq!(q_wins.negotiate(&[b"text/html", b"application/json"]), Some(b"application/json".as_slice()));

    // Equal q and equal specificity breaks ties by offered order
    let tie = parse_accept(b"text/html;q=0.8, application/json;q=0.8").unwrap();
    assert_eq!(tie.negotiate(&[b"application/json", b"text/html"]), Some(b"application/json".as_slice()));
    assert_eq!(tie.negotiate(&[b"text/html", b"application/json"]), Some(b"text/html".as_slice()));

    // Explicit q=0 excludes exact match even when */* is present
    let excl = parse_accept(b"text/html;q=0, */*;q=1").unwrap();
    assert_eq!(excl.quality(b"text/html"), 0);
    assert_eq!(excl.negotiate(&[b"text/html"]), None);
    assert_eq!(excl.negotiate(&[b"text/html", b"application/json"]), Some(b"application/json".as_slice()));

    // Quoted parameter with comma/semicolon and extension param after q
    let quoted = parse_accept(br#"text/html; profile="a,b;c"; q=0.9; ext=1, application/json;q=0.5"#).unwrap();
    let ranges: Vec<_> = quoted.iter().collect();
    assert_eq!(ranges.len(), 2);
    assert_eq!((ranges[0].ty, ranges[0].subtype, ranges[0].q), (b"text".as_slice(), b"html".as_slice(), 900));
    assert_eq!(ranges[0].params().collect::<Vec<_>>(), vec![(b"profile".as_slice(), b"a,b;c".as_slice())]);
    assert!(ranges[0].specificity() > ranges[1].specificity());
    assert_eq!(quoted.negotiate(&[b"text/html; profile=\"a,b;c\"", b"application/json"]), Some(b"text/html; profile=\"a,b;c\"".as_slice()));

    // Empty Accept
    let empty = parse_accept(b" , , ").unwrap();
    assert_eq!(empty.iter().count(), 0);
    assert_eq!(empty.negotiate(&[b"text/html"]), None);

    // Malformed Accept headers
    for bad in [b"text".as_slice(), b"*/json", b"text/", b"/html", b"text/html;q=1.5", b"text/html;q=0.1234", b"text/html;q=0.5;q=0.8", b"text/html; bad", b"text/html extra", b"text/html;"] {
        assert!(parse_accept(bad).is_err(), "expected error for {:?}", core::str::from_utf8(bad));
    }
    assert_eq!(parse_accept(b"*/json"), Err(MediaError::InvalidAccept));
    assert_eq!(parse_accept(b"text/html;q=1.5"), Err(MediaError::InvalidWeight));
}

#[test]
fn accept_language_rfc9110_12_5_4_prefix_case_and_exclusions() {
    // RFC 9110 §12.5.4 example
    let al = AcceptLanguage::parse(b"da, en-gb;q=0.8, en;q=0.7").unwrap();
    assert_eq!(al.quality(b"da"), 1000);
    assert_eq!(al.quality(b"en-GB"), 800);
    assert_eq!(al.quality(b"en-US"), 700);
    assert_eq!(al.quality(b"en"), 700);
    assert_eq!(al.quality(b"eng"), 0); // must not match non-boundary prefix
    assert_eq!(al.quality(b"fr"), 0);

    assert_eq!(al.negotiate(&[b"en-US", b"en-GB", b"da"]), Some(b"da".as_slice()));
    assert_eq!(al.negotiate(&[b"en-US", b"en-GB"]), Some(b"en-GB".as_slice()));
    assert_eq!(al.negotiate(&[b"en-US", b"fr"]), Some(b"en-US".as_slice()));
    assert_eq!(al.negotiate(&[b"fr", b"de"]), None);

    // Case-insensitive matching, q=0 exclusion on specific subtag, and * fallback
    let excl = parse_accept_language(b"EN-us;Q=0, en;q=0.9, *;q=0.5").unwrap();
    assert_eq!(excl.quality(b"en-US"), 0);
    assert_eq!(excl.quality(b"en-GB"), 900);
    assert_eq!(excl.quality(b"fr-CA"), 500);
    assert_eq!(excl.negotiate(&[b"en-US", b"en-GB", b"fr"]), Some(b"en-GB".as_slice()));
    assert_eq!(excl.negotiate(&[b"en-US"]), None);
    assert_eq!(excl.negotiate(&[b"en-US", b"ja"]), Some(b"ja".as_slice()));

    // Tie-breaking by offered order
    let tie = parse_accept_language(b"fr;q=0.8, de;q=0.8").unwrap();
    assert_eq!(tie.negotiate(&[b"de", b"fr"]), Some(b"de".as_slice()));
    assert_eq!(tie.negotiate(&[b"fr", b"de"]), Some(b"fr".as_slice()));

    // More specific match beats wildcard at equal q
    let wild_tie = parse_accept_language(b"fr, *").unwrap();
    assert_eq!(wild_tie.negotiate(&[b"de", b"fr"]), Some(b"fr".as_slice()));

    // Multi-subtag BCP 47 prefix
    let zh = parse_accept_language(b"zh-Hans;q=0.9, zh;q=0.5").unwrap();
    assert_eq!(zh.negotiate(&[b"zh-Hant-TW", b"zh-Hans-CN"]), Some(b"zh-Hans-CN".as_slice()));

    // Empty header
    let empty = parse_accept_language(b" , ").unwrap();
    assert_eq!(empty.iter().count(), 0);
    assert_eq!(empty.negotiate(&[b"en"]), None);

    // Malformed Accept-Language headers
    for bad in [b"123".as_slice(), b"en-", b"-en", b"en--US", b"abcdefghi", b"en-123456789", b"en_US", b"*-US", b"en;q=1.5", b"en;q=0.1234", b"en;level=1", b"en fr"] {
        assert!(parse_accept_language(bad).is_err(), "expected error for {:?}", core::str::from_utf8(bad));
    }
    assert_eq!(parse_accept_language(b"en_US"), Err(MediaError::InvalidAcceptLanguage));
    assert_eq!(parse_accept_language(b"en;q=1.5"), Err(MediaError::InvalidWeight));
}
