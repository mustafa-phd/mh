macro_rules! def_items { ($($it:item)*) => { $($it)* }; }
def_items! {
    use marbhttp_header::media::{parse_accept, parse_accept_encoding, parse_accept_language, parse_qvalue, Accept, AcceptEncoding, AcceptLanguage, ContentCoding, MediaError};

    #[test] fn qvalue_exact_fixed_point_and_rejections() {
        for &(raw, exp) in &[(b"0".as_slice(), 0u16), (b"0.", 0), (b"0.0", 0), (b"0.00", 0), (b"0.000", 0), (b"0.001", 1), (b"0.05", 50), (b"0.5", 500), (b"0.800", 800), (b"0.95", 950), (b"0.999", 999), (b"1", 1000), (b"1.", 1000), (b"1.0", 1000), (b"1.00", 1000), (b"1.000", 1000), (b" 0.75 ", 750)] {
            assert_eq!(parse_qvalue(raw), Some(exp), "raw={:?}", core::str::from_utf8(raw));
        }
        for bad in [b"".as_slice(), b" ", b"2", b"1.001", b"1.1", b"1.0000", b"0.0000", b"0.1234", b".5", b"-0.5", b"+0.5", b"0.5a", b"abc"] { assert_eq!(parse_qvalue(bad), None, "expected None for {:?}", core::str::from_utf8(bad)); }
    }

    #[test] fn accept_encoding_weighted_negotiation_and_rfc9110_fallback() {
        use ContentCoding::*;
        let ae = parse_accept_encoding(b"gzip;q=0.5, br;q=0.9, zstd;q=0.9, deflate;q=0").unwrap();
        assert_eq!((ae.coding_weight(Gzip), ae.coding_weight(Br), ae.coding_weight(Zstd), ae.coding_weight(Deflate), ae.wildcard_weight(), Zstd.as_str(), Br.bit()), (500, 900, 900, 0, 0, "zstd", AcceptEncoding::BR));
        for &(hdr, offered, exp) in &[
            (b"gzip;q=0.5, br;q=0.9, zstd;q=0.9, deflate;q=0".as_slice(), [Gzip, Br, Zstd].as_slice(), Some(Br)),
            (b"gzip;q=0.5, br;q=0.9, zstd;q=0.9, deflate;q=0", &[Gzip, Zstd, Br], Some(Zstd)),
            (b"gzip;q=0.5, br;q=0.9, zstd;q=0.9, deflate;q=0", &[Deflate], None),
            (b"gzip;q=0.5, br;q=0.9, zstd;q=0.9, deflate;q=0", &[Deflate, Gzip], Some(Gzip)),
            (b"gzip;q=0.5, br;q=0.9, zstd;q=0.9, deflate;q=0", &[Deflate, Identity], Some(Identity)),
            (b"gzip;q=0.001", &[Identity, Gzip], Some(Gzip)),
            (b"gzip;q=0.5, identity;q=0.8", &[Gzip, Identity], Some(Identity)),
            (b"gzip;q=0.5, br;q=0, *;q=0.8", &[Br, Gzip, Zstd], Some(Zstd)),
            (b"gzip;q=0.5, br;q=0, *;q=0.8", &[Br], None),
            (b"gzip;q=0.5, identity;q=0", &[Identity], None),
            (b"gzip;q=0.5, *;q=0", &[Identity], None),
            (b"gzip;q=0.5, *;q=0", &[Gzip], Some(Gzip)),
            (b"", &[Br, Gzip, Identity], Some(Identity)),
            (b"", &[Br, Gzip], None),
        ] { assert_eq!(parse_accept_encoding(hdr).unwrap().negotiate(offered), exp); }
        assert_eq!(parse_accept_encoding(b"gzip;q=0.5, br;q=0, *;q=0.8").unwrap().wildcard_weight(), 800);
        let mut m = parse_accept_encoding(b"gzip;q=0.4, br;q=0.7").unwrap();
        m.merge(parse_accept_encoding(b"gzip;q=0.9, br;q=0, zstd;q=0.8").unwrap());
        assert_eq!((m.coding_weight(Gzip), m.coding_weight(Br), m.coding_weight(Zstd), m.negotiate(&[Br, Zstd, Gzip])), (900, 0, 800, Some(Gzip)));
    }

    #[test] fn accept_rfc9110_12_5_1_specificity_params_and_tie_breaking() {
        let acc = Accept::parse(b"text/*;q=0.3, text/html;q=0.7, text/html;level=1, text/html;level=2;q=0.4, */*;q=0.5").unwrap();
        for &(m, q) in &[(b"text/html;level=1".as_slice(), 1000u16), (b"text/html", 700), (b"text/plain", 300), (b"image/jpeg", 500), (b"text/html;level=2", 400), (b"text/html;level=3", 700)] { assert_eq!(acc.quality(m), q); }
        for &(hdr, off, exp) in &[
            (b"text/*;q=0.3, text/html;q=0.7, text/html;level=1, text/html;level=2;q=0.4, */*;q=0.5".as_slice(), [b"text/plain".as_slice(), b"image/jpeg", b"text/html;level=2"].as_slice(), Some(b"image/jpeg".as_slice())),
            (b"text/*;q=0.3, text/html;q=0.7, text/html;level=1, text/html;level=2;q=0.4, */*;q=0.5", &[b"text/html", b"text/html;level=1"], Some(b"text/html;level=1")),
            (b"text/html, */*", &[b"application/json", b"text/html"], Some(b"text/html")),
            (b"text/*, */*", &[b"application/json", b"text/plain"], Some(b"text/plain")),
            (b"text/html;q=0.5, */*;q=0.9", &[b"text/html", b"application/json"], Some(b"application/json")),
            (b"text/html;q=0.8, application/json;q=0.8", &[b"application/json", b"text/html"], Some(b"application/json")),
            (b"text/html;q=0.8, application/json;q=0.8", &[b"text/html", b"application/json"], Some(b"text/html")),
            (b"text/html;q=0, */*;q=1", &[b"text/html"], None),
            (b"text/html;q=0, */*;q=1", &[b"text/html", b"application/json"], Some(b"application/json")),
            (b" , , ", &[b"text/html"], None),
        ] { assert_eq!(parse_accept(hdr).unwrap().negotiate(off), exp); }
        assert_eq!((parse_accept(b"text/html;q=0, */*;q=1").unwrap().quality(b"text/html"), parse_accept(b" , , ").unwrap().iter().count()), (0, 0));
        let quoted = parse_accept(br#"text/html; profile="a,b;c"; q=0.9; ext=1, application/json;q=0.5"#).unwrap();
        let ranges: Vec<_> = quoted.iter().collect();
        assert_eq!((ranges.len(), ranges[0].ty, ranges[0].subtype, ranges[0].q), (2, b"text".as_slice(), b"html".as_slice(), 900));
        assert_eq!(ranges[0].params().collect::<Vec<_>>(), vec![(b"profile".as_slice(), b"a,b;c".as_slice())]);
        assert!(ranges[0].specificity() > ranges[1].specificity());
        assert_eq!(quoted.negotiate(&[b"text/html; profile=\"a,b;c\"", b"application/json"]), Some(b"text/html; profile=\"a,b;c\"".as_slice()));
        for bad in [b"text".as_slice(), b"*/json", b"text/", b"/html", b"text/html;q=1.5", b"text/html;q=0.1234", b"text/html;q=0.5;q=0.8", b"text/html; bad", b"text/html extra", b"text/html;"] { assert!(parse_accept(bad).is_err(), "expected error for {:?}", core::str::from_utf8(bad)); }
        assert_eq!((parse_accept(b"*/json"), parse_accept(b"text/html;q=1.5")), (Err(MediaError::InvalidAccept), Err(MediaError::InvalidWeight)));
    }

    #[test] fn accept_language_rfc9110_12_5_4_prefix_case_and_exclusions() {
        let (al, excl) = (AcceptLanguage::parse(b"da, en-gb;q=0.8, en;q=0.7").unwrap(), parse_accept_language(b"EN-us;Q=0, en;q=0.9, *;q=0.5").unwrap());
        for &(tag, q) in &[(b"da".as_slice(), 1000u16), (b"en-GB", 800), (b"en-US", 700), (b"en", 700), (b"eng", 0), (b"fr", 0)] { assert_eq!(al.quality(tag), q); }
        for &(tag, q) in &[(b"en-US".as_slice(), 0u16), (b"en-GB", 900), (b"fr-CA", 500)] { assert_eq!(excl.quality(tag), q); }
        for &(hdr, off, exp) in &[
            (b"da, en-gb;q=0.8, en;q=0.7".as_slice(), [b"en-US".as_slice(), b"en-GB", b"da"].as_slice(), Some(b"da".as_slice())),
            (b"da, en-gb;q=0.8, en;q=0.7", &[b"en-US", b"en-GB"], Some(b"en-GB")),
            (b"da, en-gb;q=0.8, en;q=0.7", &[b"en-US", b"fr"], Some(b"en-US")),
            (b"da, en-gb;q=0.8, en;q=0.7", &[b"fr", b"de"], None),
            (b"EN-us;Q=0, en;q=0.9, *;q=0.5", &[b"en-US", b"en-GB", b"fr"], Some(b"en-GB")),
            (b"EN-us;Q=0, en;q=0.9, *;q=0.5", &[b"en-US"], None),
            (b"EN-us;Q=0, en;q=0.9, *;q=0.5", &[b"en-US", b"ja"], Some(b"ja")),
            (b"fr;q=0.8, de;q=0.8", &[b"de", b"fr"], Some(b"de")),
            (b"fr;q=0.8, de;q=0.8", &[b"fr", b"de"], Some(b"fr")),
            (b"fr, *", &[b"de", b"fr"], Some(b"fr")),
            (b"zh-Hans;q=0.9, zh;q=0.5", &[b"zh-Hant-TW", b"zh-Hans-CN"], Some(b"zh-Hans-CN")),
            (b" , ", &[b"en"], None),
        ] { assert_eq!(parse_accept_language(hdr).unwrap().negotiate(off), exp); }
        assert_eq!(parse_accept_language(b" , ").unwrap().iter().count(), 0);
        for bad in [b"123".as_slice(), b"en-", b"-en", b"en--US", b"abcdefghi", b"en-123456789", b"en_US", b"*-US", b"en;q=1.5", b"en;q=0.1234", b"en;level=1", b"en fr"] { assert!(parse_accept_language(bad).is_err(), "expected error for {:?}", core::str::from_utf8(bad)); }
        assert_eq!((parse_accept_language(b"en_US"), parse_accept_language(b"en;q=1.5")), (Err(MediaError::InvalidAcceptLanguage), Err(MediaError::InvalidWeight)));
    }

    #[test] fn accept_and_language_negotiate_large_candidate_and_range_sets() {
        let mut hdr = Vec::new();
        for i in 0..36u8 {
            if i > 0 { hdr.extend_from_slice(b", "); }
            let q = format!("0.{:03}", 100 + (i as u16) * 20);
            hdr.extend_from_slice(format!("application/vnd.t{i};q={q}").as_bytes());
        }
        hdr.extend_from_slice(b", application/vnd.t22;q=0, */*;q=0.05");
        let acc = parse_accept(&hdr).unwrap();
        let owned: Vec<Vec<u8>> = (0..24u8).map(|i| format!("application/vnd.t{i}").into_bytes()).collect();
        let offered: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        let expected = offered.iter().copied().max_by_key(|&m| acc.quality(m)).filter(|&m| acc.quality(m) > 0);
        assert_eq!(acc.negotiate(&offered), expected);
        assert_eq!(acc.negotiate(&offered), Some(b"application/vnd.t23".as_slice()));
        assert_eq!(acc.negotiate(&[b"application/vnd.t22"]), None);

        let mut lhdr = Vec::new();
        for i in 0..34u8 {
            if i > 0 { lhdr.extend_from_slice(b", "); }
            let c1 = (b'a' + (i / 26)) as char;
            let c2 = (b'a' + (i % 26)) as char;
            lhdr.extend_from_slice(format!("{c1}{c2}-US;q=0.{:03}", 100 + (i as u16) * 20).as_bytes());
        }
        lhdr.extend_from_slice(b", ax-US;q=0, *;q=0.01");
        let al = parse_accept_language(&lhdr).unwrap();
        let lowned: Vec<Vec<u8>> = (0..24u8).map(|i| format!("{}{}-us", (b'a' + (i / 26)) as char, (b'a' + (i % 26)) as char).into_bytes()).collect();
        let loffered: Vec<&[u8]> = lowned.iter().map(Vec::as_slice).collect();
        let lexpected = loffered.iter().copied().max_by_key(|&t| al.quality(t)).filter(|&t| al.quality(t) > 0);
        assert_eq!(al.negotiate(&loffered), lexpected);
        assert_eq!(al.negotiate(&loffered), Some(b"aw-us".as_slice()));
        assert_eq!(al.negotiate(&[b"ax-US"]), None);
    }

    #[test] fn media_negotiate_multi_candidate_and_overflow_fallback() {
        let mut accept_hdr = Vec::new();
        for i in 0..38u32 {
            if i > 0 { accept_hdr.extend_from_slice(b", "); }
            accept_hdr.extend_from_slice(format!("application/vnd.x{i}+json;q=0.5").as_bytes());
        }
        accept_hdr.extend_from_slice(b", text/html;q=0.9, application/json;q=0.8");
        let acc = parse_accept(&accept_hdr).unwrap();
        let offered: &[&[u8]] = &[b"application/xml", b"application/json", b"text/html", b"application/vnd.x5+json"];
        assert_eq!(acc.negotiate(offered), Some(b"text/html".as_slice()));
        assert_eq!(acc.negotiate(&[b"application/vnd.x37+json", b"application/json"]), Some(b"application/json".as_slice()));
        assert_eq!(acc.negotiate(&[b"application/vnd.x37+json"]), Some(b"application/vnd.x37+json".as_slice()));

        let mut lang_hdr = Vec::new();
        for i in 0..38u8 {
            if i > 0 { lang_hdr.extend_from_slice(b", "); }
            let (a, b) = (b'a' + (i / 26), b'a' + (i % 26));
            lang_hdr.extend_from_slice(&[a, b]);
            lang_hdr.extend_from_slice(b"-latn;q=0.4");
        }
        lang_hdr.extend_from_slice(b", en-GB;q=0.95, fr;q=0.8");
        let al = parse_accept_language(&lang_hdr).unwrap();
        assert_eq!(al.negotiate(&[b"de", b"fr", b"en-GB", b"bl-latn"]), Some(b"en-GB".as_slice()));
        assert_eq!(al.negotiate(&[b"de", b"bl-latn", b"fr"]), Some(b"fr".as_slice()));
        assert_eq!(al.negotiate(&[b"bl-latn"]), Some(b"bl-latn".as_slice()));
    }

    #[test] fn wave24a_media_negotiate_large_offered_and_many_params() {
        let accept = parse_accept(b"text/plain;q=0.4, application/json;v=2;charset=utf-8;q=0.9, */*;q=0.1").unwrap();
        let offered: Vec<&[u8]> = (0..20).map(|i| if i == 18 { b"application/json; a=1; b=2; c=3; d=4; e=5; f=6; g=7; h=8; v=2; charset=utf-8".as_slice() } else { b"text/plain".as_slice() }).collect();
        assert_eq!(accept.negotiate(&offered), Some(offered[18]));
        let lang = parse_accept_language(b"fr;q=0.5, de;q=0.6, en-GB;q=0.95, en;q=0.8").unwrap();
        let langs: Vec<&[u8]> = (0..22).map(|i| if i == 20 { b"en-GB".as_slice() } else { b"fr".as_slice() }).collect();
        assert_eq!(lang.negotiate(&langs), Some(b"en-GB".as_slice()));
    }

    #[test] fn wave26a1_accept_and_language_negotiate_over_32_candidates_and_exact_params() {
        let acc = parse_accept(b"text/plain;q=0.2, application/json;v=1;q=0.85, text/html;q=0.7").unwrap();
        let offered: Vec<&[u8]> = (0..40).map(|i| if i == 37 { b"application/json;v=1".as_slice() } else { b"text/plain".as_slice() }).collect();
        assert_eq!(acc.negotiate(&offered), Some(b"application/json;v=1".as_slice()));
        let al = parse_accept_language(b"fr;q=0.3, de;q=0.5, en-US;q=0.9, en;q=0.7").unwrap();
        let langs: Vec<&[u8]> = (0..40).map(|i| if i == 38 { b"en-US".as_slice() } else { b"fr".as_slice() }).collect();
        assert_eq!(al.negotiate(&langs), Some(b"en-US".as_slice()));
    }
}
