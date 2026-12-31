//! Content negotiation, media-type, precondition, and caching integration tests.

mod content_negotiation {
    use marbhttp_header::media::{parse_accept, parse_accept_encoding, parse_accept_language, parse_qvalue, Accept, AcceptEncoding, AcceptLanguage, ContentCoding, MediaError};
    #[test]
    fn qvalue_exact_fixed_point_and_rejections() {
        for &(raw, exp) in &[
            ("0", 0u16),
            ("0.", 0),
            ("0.0", 0),
            ("0.00", 0),
            ("0.000", 0),
            ("0.001", 1),
            ("0.05", 50),
            ("0.5", 500),
            ("0.800", 800),
            ("0.95", 950),
            ("0.999", 999),
            ("1", 1000),
            ("1.", 1000),
            ("1.0", 1000),
            ("1.00", 1000),
            ("1.000", 1000),
            (" 0.75 ", 750),
        ] {
            assert_eq!(parse_qvalue(raw.as_bytes()), Some(exp), "raw={raw:?}");
        }
        for bad in [b"".as_slice(), b" ", b"2", b"1.001", b"1.1", b"1.0000", b"0.0000", b"0.1234", b".5", b"-0.5", b"+0.5", b"0.5a", b"abc"] {
            assert_eq!(parse_qvalue(bad), None, "expected None for {:?}", core::str::from_utf8(bad));
        }
    }
    #[test]
    fn accept_encoding_weighted_negotiation_and_rfc9110_fallback() {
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
        ] {
            assert_eq!(parse_accept_encoding(hdr).unwrap().negotiate(offered), exp);
        }
        assert_eq!(parse_accept_encoding(b"gzip;q=0.5, br;q=0, *;q=0.8").unwrap().wildcard_weight(), 800);
        let mut m = parse_accept_encoding(b"gzip;q=0.4, br;q=0.7").unwrap();
        m.merge(parse_accept_encoding(b"gzip;q=0.9, br;q=0, zstd;q=0.8").unwrap());
        assert_eq!((m.coding_weight(Gzip), m.coding_weight(Br), m.coding_weight(Zstd), m.negotiate(&[Br, Zstd, Gzip])), (900, 0, 800, Some(Gzip)));
    }
    #[test]
    fn accept_rfc9110_12_5_1_specificity_params_and_tie_breaking() {
        let acc = Accept::parse(b"text/*;q=0.3, text/html;q=0.7, text/html;level=1, text/html;level=2;q=0.4, */*;q=0.5").unwrap();
        for &(m, q) in &[(b"text/html;level=1".as_slice(), 1000u16), (b"text/html", 700), (b"text/plain", 300), (b"image/jpeg", 500), (b"text/html;level=2", 400), (b"text/html;level=3", 700)] {
            assert_eq!(acc.quality(m), q);
        }
        for &(hdr, off, exp) in &[
            (
                b"text/*;q=0.3, text/html;q=0.7, text/html;level=1, text/html;level=2;q=0.4, */*;q=0.5".as_slice(),
                [b"text/plain".as_slice(), b"image/jpeg", b"text/html;level=2"].as_slice(),
                Some(b"image/jpeg".as_slice()),
            ),
            (b"text/*;q=0.3, text/html;q=0.7, text/html;level=1, text/html;level=2;q=0.4, */*;q=0.5", &[b"text/html", b"text/html;level=1"], Some(b"text/html;level=1")),
            (b"text/html, */*", &[b"application/json", b"text/html"], Some(b"text/html")),
            (b"text/*, */*", &[b"application/json", b"text/plain"], Some(b"text/plain")),
            (b"text/html;q=0.5, */*;q=0.9", &[b"text/html", b"application/json"], Some(b"application/json")),
            (b"text/html;q=0.8, application/json;q=0.8", &[b"application/json", b"text/html"], Some(b"application/json")),
            (b"text/html;q=0.8, application/json;q=0.8", &[b"text/html", b"application/json"], Some(b"text/html")),
            (b"text/html;q=0, */*;q=1", &[b"text/html"], None),
            (b"text/html;q=0, */*;q=1", &[b"text/html", b"application/json"], Some(b"application/json")),
            (b" , , ", &[b"text/html"], None),
        ] {
            assert_eq!(parse_accept(hdr).unwrap().negotiate(off), exp);
        }
        assert_eq!((parse_accept(b"text/html;q=0, */*;q=1").unwrap().quality(b"text/html"), parse_accept(b" , , ").unwrap().iter().count()), (0, 0));
        let quoted = parse_accept(br#"text/html; profile="a,b;c"; q=0.9; ext=1, application/json;q=0.5"#).unwrap();
        let ranges: Vec<_> = quoted.iter().collect();
        assert_eq!((ranges.len(), ranges[0].ty, ranges[0].subtype, ranges[0].q), (2, b"text".as_slice(), b"html".as_slice(), 900));
        assert_eq!(ranges[0].params().collect::<Vec<_>>(), vec![(b"profile".as_slice(), b"a,b;c".as_slice())]);
        assert!(ranges[0].specificity() > ranges[1].specificity());
        assert_eq!(quoted.negotiate(&[b"text/html; profile=\"a,b;c\"", b"application/json"]), Some(b"text/html; profile=\"a,b;c\"".as_slice()));
        for (err, cases) in [
            (MediaError::InvalidAccept, "text|*/json|text/|/html|text/html extra"),
            (MediaError::InvalidWeight, "text/html;q=1.5|text/html;q=0.1234|text/html;q=0.5;q=0.8"),
            (MediaError::InvalidParameter, "text/html; bad|text/html;"),
        ] {
            for bad in cases.split('|') {
                assert_eq!(parse_accept(bad.as_bytes()), Err(err), "expected error for {bad:?}");
            }
        }
        assert_eq!((parse_accept(b"*/json"), parse_accept(b"text/html;q=1.5")), (Err(MediaError::InvalidAccept), Err(MediaError::InvalidWeight)));
    }
    #[test]
    fn accept_language_rfc9110_12_5_4_prefix_case_and_exclusions() {
        let (al, excl) = (AcceptLanguage::parse(b"da, en-gb;q=0.8, en;q=0.7").unwrap(), parse_accept_language(b"EN-us;Q=0, en;q=0.9, *;q=0.5").unwrap());
        for &(tag, q) in &[(b"da".as_slice(), 1000u16), (b"en-GB", 800), (b"en-US", 700), (b"en", 700), (b"eng", 0), (b"fr", 0)] {
            assert_eq!(al.quality(tag), q);
        }
        for &(tag, q) in &[(b"en-US".as_slice(), 0u16), (b"en-GB", 900), (b"fr-CA", 500)] {
            assert_eq!(excl.quality(tag), q);
        }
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
        ] {
            assert_eq!(parse_accept_language(hdr).unwrap().negotiate(off), exp);
        }
        assert_eq!(parse_accept_language(b" , ").unwrap().iter().count(), 0);
        for (err, cases) in [(MediaError::InvalidAcceptLanguage, "123|en-|-en|en--US|abcdefghi|en-123456789|en_US|*-US|en fr"), (MediaError::InvalidWeight, "en;q=1.5|en;q=0.1234|en;level=1")] {
            for bad in cases.split('|') {
                assert_eq!(parse_accept_language(bad.as_bytes()), Err(err), "expected error for {bad:?}");
            }
        }
        assert_eq!((parse_accept_language(b"en_US"), parse_accept_language(b"en;q=1.5")), (Err(MediaError::InvalidAcceptLanguage), Err(MediaError::InvalidWeight)));
    }
    fn join_hdr(n: u8, mut item: impl FnMut(u8) -> String, tail: &[u8]) -> Vec<u8> {
        let mut out = (0..n).map(&mut item).collect::<Vec<_>>().join(", ").into_bytes();
        out.extend_from_slice(tail);
        out
    }
    #[test]
    fn accept_and_language_negotiate_large_candidate_and_range_sets() {
        let hdr = join_hdr(36, |i| format!("application/vnd.t{i};q=0.{:03}", 100 + (i as u16) * 20), b", application/vnd.t22;q=0, */*;q=0.05");
        let acc = parse_accept(&hdr).unwrap();
        let owned: Vec<Vec<u8>> = (0..24u8).map(|i| format!("application/vnd.t{i}").into_bytes()).collect();
        let offered: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        let expected = offered.iter().copied().max_by_key(|&m| acc.quality(m)).filter(|&m| acc.quality(m) > 0);
        assert_eq!((acc.negotiate(&offered), acc.negotiate(&offered), acc.negotiate(&[b"application/vnd.t22"])), (expected, Some(b"application/vnd.t23".as_slice()), None));
        let lhdr = join_hdr(34, |i| format!("{}{}-US;q=0.{:03}", (b'a' + (i / 26)) as char, (b'a' + (i % 26)) as char, 100 + (i as u16) * 20), b", ax-US;q=0, *;q=0.01");
        let al = parse_accept_language(&lhdr).unwrap();
        let lowned: Vec<Vec<u8>> = (0..24u8).map(|i| format!("{}{}-us", (b'a' + (i / 26)) as char, (b'a' + (i % 26)) as char).into_bytes()).collect();
        let loffered: Vec<&[u8]> = lowned.iter().map(Vec::as_slice).collect();
        let lexpected = loffered.iter().copied().max_by_key(|&t| al.quality(t)).filter(|&t| al.quality(t) > 0);
        assert_eq!((al.negotiate(&loffered), al.negotiate(&loffered), al.negotiate(&[b"ax-US"])), (lexpected, Some(b"aw-us".as_slice()), None));
    }
    #[test]
    fn media_negotiate_multi_candidate_and_overflow_fallback() {
        let accept_hdr = join_hdr(38, |i| format!("application/vnd.x{i}+json;q=0.5"), b", text/html;q=0.9, application/json;q=0.8");
        let acc = parse_accept(&accept_hdr).unwrap();
        assert_eq!(acc.negotiate(&[b"application/xml", b"application/json", b"text/html", b"application/vnd.x5+json"]), Some(b"text/html".as_slice()));
        assert_eq!(acc.negotiate(&[b"application/vnd.x37+json", b"application/json"]), Some(b"application/json".as_slice()));
        assert_eq!(acc.negotiate(&[b"application/vnd.x37+json"]), Some(b"application/vnd.x37+json".as_slice()));
        let lang_hdr = join_hdr(38, |i| format!("{}{}-latn;q=0.4", (b'a' + (i / 26)) as char, (b'a' + (i % 26)) as char), b", en-GB;q=0.95, fr;q=0.8");
        let al = parse_accept_language(&lang_hdr).unwrap();
        assert_eq!(al.negotiate(&[b"de", b"fr", b"en-GB", b"bl-latn"]), Some(b"en-GB".as_slice()));
        assert_eq!(al.negotiate(&[b"de", b"bl-latn", b"fr"]), Some(b"fr".as_slice()));
        assert_eq!(al.negotiate(&[b"bl-latn"]), Some(b"bl-latn".as_slice()));
    }
    #[test]
    fn media_params_slow_boundaries_and_duplicates() {
        let mk_cand = |n: usize, extra: &str| {
            let mut s = String::from("application/json");
            for i in 0..n {
                s.push_str(&format!("; p{i}=v{i}"));
            }
            s.push_str(extra);
            s.into_bytes()
        };
        // 8 (linear), 9 (linear->hash), 32 (exact hash CAP), 35 (overflow beyond CAP=32) unique params with duplicates.
        for &(n, extra, ok_hdr, ok_q, zero_hdrs) in &[
            (8usize, "; p0=dup; p7=dup7", b"application/json; p7=v7; p0=v0; q=0.9".as_slice(), 900u16, &[b"application/json; p0=dup; q=0.9".as_slice()][..]),
            (9, "; p0=dup0; p8=dup8", b"application/json; p8=v8; p0=v0; p4=v4; q=0.8", 800, &[b"application/json; p8=dup8; q=0.8"]),
            (32, "; p0=dup0; p31=dup31", b"application/json; p31=v31; p0=v0; p15=v15; q=0.7", 700, &[b"application/json; p31=dup31; q=0.7"]),
            (
                35,
                "; p0=dup0; p31=dup31; p32=dup32; p34=dup34",
                b"application/json; p34=v34; p32=v32; p31=v31; p0=v0; q=0.6",
                600,
                &[b"application/json; p0=dup0; q=0.6", b"application/json; p32=dup32; q=0.6", b"application/json; p35=v35; q=0.6"],
            ),
        ] {
            let cand = mk_cand(n, extra);
            assert_eq!(parse_accept(ok_hdr).unwrap().quality(&cand), ok_q);
            for &zh in zero_hdrs {
                assert_eq!(parse_accept(zh).unwrap().quality(&cand), 0);
            }
        }
    }
    #[test]
    fn media_negotiate_large_offered_and_many_params() {
        let accept = parse_accept(b"text/plain;q=0.4, application/json;v=2;charset=utf-8;q=0.9, */*;q=0.1").unwrap();
        let offered: Vec<&[u8]> = (0..20).map(|i| if i == 18 { b"application/json; a=1; b=2; c=3; d=4; e=5; f=6; g=7; h=8; v=2; charset=utf-8".as_slice() } else { b"text/plain".as_slice() }).collect();
        assert_eq!(accept.negotiate(&offered), Some(offered[18]));
        let lang = parse_accept_language(b"fr;q=0.5, de;q=0.6, en-GB;q=0.95, en;q=0.8").unwrap();
        let langs: Vec<&[u8]> = (0..22).map(|i| if i == 20 { b"en-GB".as_slice() } else { b"fr".as_slice() }).collect();
        assert_eq!(lang.negotiate(&langs), Some(b"en-GB".as_slice()));
    }
    #[test]
    fn media_negotiate_param_tiers_and_parse_once_across_128_offered() {
        // Test tier boundaries: 4 (inline), 5 (stack-64), 64 (stack-64 full), 65 (heap/batched), 130 (multi-batch/rehash).
        for nparams in [4usize, 5, 64, 65, 130] {
            let mut hdr = String::from("application/json");
            for i in 0..nparams {
                hdr.push_str(&format!("; p{i}=v{i}"));
            }
            // Add a consistent duplicate key to verify dedup across all tiers
            hdr.push_str("; P0=v0; q=0.9, */*; q=0.1");
            let acc = parse_accept(hdr.as_bytes()).unwrap();

            // Build 128 offered media types: 127 mismatches (missing last param or wrong value) + 1 match (reversed order + extra param)
            let mut owned: Vec<Vec<u8>> = Vec::with_capacity(128);
            for c in 0..128usize {
                let mut s = String::from("application/json");
                if c == 117 {
                    for i in (0..nparams).rev() {
                        s.push_str(&format!("; P{i}=v{i}"));
                    }
                    s.push_str("; extra=ok");
                } else {
                    for i in (0..nparams).rev() {
                        let val = if i == nparams - 1 { format!("wrong{c}") } else { format!("v{i}") };
                        s.push_str(&format!("; p{i}={val}"));
                    }
                }
                owned.push(s.into_bytes());
            }
            let offered: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
            assert_eq!(acc.negotiate(&offered), Some(offered[117]), "nparams={nparams}");
            assert_eq!(acc.quality(offered[117]), 900, "nparams={nparams}");
            assert_eq!(acc.quality(offered[0]), 100, "nparams={nparams}");

            // Conflicting duplicate key in Accept range must never match any candidate
            let mut conflict_hdr = String::from("application/json");
            for i in 0..nparams {
                conflict_hdr.push_str(&format!("; p{i}=v{i}"));
            }
            conflict_hdr.push_str("; p0=CONFLICT; q=0.9");
            let conflict_acc = parse_accept(conflict_hdr.as_bytes()).unwrap();
            assert_eq!(conflict_acc.negotiate(&offered), None, "conflict nparams={nparams}");
            assert_eq!(conflict_acc.quality(offered[117]), 0, "conflict nparams={nparams}");
        }
    }
    #[test]
    fn accept_and_language_negotiate_over_32_candidates_and_exact_params() {
        let acc = parse_accept(b"text/plain;q=0.2, application/json;v=1;q=0.85, text/html;q=0.7").unwrap();
        let offered: Vec<&[u8]> = (0..40).map(|i| if i == 37 { b"application/json;v=1".as_slice() } else { b"text/plain".as_slice() }).collect();
        assert_eq!(acc.negotiate(&offered), Some(b"application/json;v=1".as_slice()));
        let al = parse_accept_language(b"fr;q=0.3, de;q=0.5, en-US;q=0.9, en;q=0.7").unwrap();
        let langs: Vec<&[u8]> = (0..40).map(|i| if i == 38 { b"en-US".as_slice() } else { b"fr".as_slice() }).collect();
        assert_eq!(al.negotiate(&langs), Some(b"en-US".as_slice()));
    }
    #[test]
    fn media_negotiation_exact_and_out_of_order_params_and_dominance_pruning() {
        assert!(core::mem::size_of::<Accept<'_>>() <= 256 && core::mem::size_of::<AcceptLanguage<'_>>() <= 128);
        let acc = parse_accept(b"application/json; v=2; charset=utf-8; q=0.9, text/html; profile=\"a,b;c\"; q=0.8; ext=1, */*;q=0.1").unwrap();
        let ranges: Vec<_> = acc.iter().collect();
        assert_eq!(ranges[0].params().collect::<Vec<_>>(), vec![(b"v".as_slice(), b"2".as_slice()), (b"charset".as_slice(), b"utf-8".as_slice())]);
        assert_eq!(ranges[1].params().collect::<Vec<_>>(), vec![(b"profile".as_slice(), b"a,b;c".as_slice())]);
        assert_eq!(acc.quality(b"application/json; v=2; charset=utf-8"), 900);
        assert_eq!(acc.quality(b"application/json; charset=utf-8; v=2"), 900);
        assert_eq!(acc.quality(b"application/json; CHARSET=utf-8; V=2; extra=1"), 900);
        assert_eq!(acc.quality(b"application/json; v=2; charset=UTF-8"), 100);
        assert_eq!(acc.quality(b"application/json; v=2"), 100);
        assert_eq!(acc.negotiate(&[b"application/json; v=2", b"application/json; charset=utf-8; v=2"]), Some(b"application/json; charset=utf-8; v=2".as_slice()));
        assert_eq!(acc.negotiate(&[b"text/plain", b"text/html; profile=\"a,b;c\""]), Some(b"text/html; profile=\"a,b;c\"".as_slice()));
        for &(hdr, cand, exp_q) in &[
            (b"text/html;q=0, text/html;q=0.9".as_slice(), b"text/html".as_slice(), 0u16),
            (b"text/html;q=0.9, text/html;q=0", b"text/html", 0),
            (b"text/html;q=0, text/html;v=1;q=0.9", b"text/html;v=1", 900),
            (b"text/html;v=1;q=0.9, text/html;q=0", b"text/html;v=1", 900),
            (b"text/html;q=0.3, text/html;q=0.8, text/html;q=0.5", b"text/html", 800),
            (b"*/*;q=0, text/*;q=0.4, text/html;q=0.7", b"text/html", 700),
            (b"text/html;q=0.7, text/*;q=0, */*;q=0", b"text/html", 700),
        ] {
            let a = parse_accept(hdr).unwrap();
            assert_eq!(a.quality(cand), exp_q, "hdr={:?}", core::str::from_utf8(hdr));
            assert_eq!(a.negotiate(&[cand]), (exp_q > 0).then_some(cand));
        }
        for &(hdr, tag, exp_q) in &[
            (b"en-US;q=0, en-US;q=0.9".as_slice(), b"en-US".as_slice(), 0u16),
            (b"en-US;q=0.9, en-US;q=0", b"en-US", 0),
            (b"en;q=0, en-US;q=0.8", b"en-US", 800),
            (b"en-US;q=0.8, en;q=0", b"en-US", 800),
            (b"*;q=0, en;q=0.5", b"en-GB", 500),
            (b"en;q=0.4, en;q=0.9, en;q=0.6", b"en-GB", 900),
        ] {
            let l = parse_accept_language(hdr).unwrap();
            assert_eq!(l.quality(tag), exp_q, "hdr={:?}", core::str::from_utf8(hdr));
            assert_eq!(l.negotiate(&[tag]), (exp_q > 0).then_some(tag));
        }
    }
    #[test]
    fn media_negotiation_chunked_over_32_offered_and_over_64_ranges_with_invalids() {
        let acc_hdr = join_hdr(70, |i| format!("application/vnd.r{i};v=1;q={}", if i == 67 { "0.95" } else { "0.2" }), b"");
        let acc = parse_accept(&acc_hdr).unwrap();
        let mut owned: Vec<Vec<u8>> = (0..48u8)
            .map(|i| match i {
                5 | 35 => b"invalid-media-type".to_vec(),
                41 => b"application/vnd.r67;v=1".to_vec(),
                _ => format!("application/vnd.r{i};v=1").into_bytes(),
            })
            .collect();
        owned.push(b"application/vnd.r67; v=1".to_vec());
        let offered: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        assert_eq!((acc.negotiate(&offered), acc.negotiate(&[b"bad", b"also-bad"])), (Some(b"application/vnd.r67;v=1".as_slice()), None));
        let lang_hdr = join_hdr(70, |i| format!("{}{}-US;q={}", (b'a' + (i / 26)) as char, (b'a' + (i % 26)) as char, if i == 68 { "0.95" } else { "0.2" }), b"");
        let al = parse_accept_language(&lang_hdr).unwrap();
        let lowned: Vec<Vec<u8>> = (0..48u8)
            .map(|i| match i {
                4 | 36 => b"bad_tag".to_vec(),
                10 => b"*".to_vec(),
                43 => b"cq-US".to_vec(),
                _ => format!("{}{}-US", (b'a' + (i / 26)) as char, (b'a' + (i % 26)) as char).into_bytes(),
            })
            .collect();
        let loffered: Vec<&[u8]> = lowned.iter().map(Vec::as_slice).collect();
        assert_eq!((al.negotiate(&loffered), al.negotiate(&[b"*", b"bad_tag"])), (Some(b"cq-US".as_slice()), None));
    }
    #[test]
    fn accept_rfc9110_quoted_pair_unescaping() {
        // RFC 9110 §5.6.4: quoted-pair inside quoted-string parameter values must unescape before matching.
        let acc = parse_accept(br#"text/html;foo="\a""#).unwrap();
        assert_eq!(acc.negotiate(&[b"text/html;foo=a"]), Some(b"text/html;foo=a".as_slice()));
        assert_eq!(acc.negotiate(&[b"text/html;foo=b"]), None);
        // Escaped quote and backslash in both range and offered params.
        let acc2 = parse_accept(br#"application/json;profile="a\"b\\c""#).unwrap();
        assert_eq!(acc2.negotiate(&[br#"application/json;profile="a\"b\\c""#]), Some(br#"application/json;profile="a\"b\\c""#.as_slice()));
        assert_eq!(acc2.negotiate(&[br#"application/json;profile="a\"b\c""#]), None);
        // Out-of-order multi-param matching with quoted-pair escapes on both sides.
        let acc3 = parse_accept(br#"text/plain;a="\1";b="\2""#).unwrap();
        assert_eq!(acc3.negotiate(&[b"text/plain;b=2;a=1"]), Some(b"text/plain;b=2;a=1".as_slice()));
        assert_eq!(acc3.negotiate(&[br#"text/plain;b="2";a="\1""#]), Some(br#"text/plain;b="2";a="\1""#.as_slice()));
        assert_eq!(acc3.negotiate(&[b"text/plain;b=2;a=9"]), None);
    }
}
mod precondition_caching {
    use marbhttp_header::{
        cond::{
            evaluate_preconditions, format_age_into, if_match, if_modified_since, if_none_match, if_range, if_unmodified_since, parse_age, parse_cache_control, parse_etag, parse_http_date, parse_retry_after, parse_vary,
            CacheControl, CondError, EntityTag, HttpDate, PreconditionResult, Preconditions, RetryAfter, Vary,
        },
        Method,
    };
    fn dt(s: &[u8]) -> HttpDate {
        parse_http_date(s).unwrap()
    }
    #[test]
    fn date_preconditions_ims_and_ius() {
        let (t1, t2, t0, hdr) = (dt(b"Wed, 21 Oct 2015 07:28:00 GMT"), dt(b"Wed, 21 Oct 2015 07:28:01 GMT"), dt(b"Wed, 21 Oct 2015 07:27:59 GMT"), b"Wed, 21 Oct 2015 07:28:00 GMT");
        assert_eq!((if_modified_since(hdr, t2), if_modified_since(hdr, t1), if_modified_since(hdr, t0), if_modified_since(b"not-a-date", t1)), (Ok(true), Ok(false), Ok(false), Err(CondError::InvalidDate)));
        assert_eq!((if_unmodified_since(hdr, t0), if_unmodified_since(hdr, t1), if_unmodified_since(hdr, t2), if_unmodified_since(b"garbage", t1)), (Ok(true), Ok(true), Ok(false), Err(CondError::InvalidDate)));
    }
    #[test]
    fn if_range_strong_etag_and_exact_date() {
        let (strong, weak, t1, t2) = (parse_etag(b"\"v1\"").unwrap(), parse_etag(b"W/\"v1\"").unwrap(), dt(b"Wed, 21 Oct 2015 07:28:00 GMT"), dt(b"Wed, 21 Oct 2015 07:28:01 GMT"));
        for &(hdr, et, lm, exp) in &[
            (b"\"v1\"".as_slice(), Some(&strong), Some(t1), Ok(true)),
            (b" \"v1\" ", Some(&strong), Some(t1), Ok(true)),
            (b"\"v2\"", Some(&strong), Some(t1), Ok(false)),
            (b"\"v1\"", Some(&weak), Some(t1), Ok(false)),
            (b"W/\"v1\"", Some(&strong), Some(t1), Ok(false)),
            (b"W/\"v1\"", Some(&weak), Some(t1), Ok(false)),
            (b"\"v1\"", None, Some(t1), Ok(false)),
            (b"Wed, 21 Oct 2015 07:28:00 GMT", Some(&strong), Some(t1), Ok(true)),
            (b"Wed, 21 Oct 2015 07:28:00 GMT", Some(&strong), Some(t2), Ok(false)),
            (b"Wed, 21 Oct 2015 07:28:00 GMT", Some(&strong), None, Ok(false)),
            (b"", Some(&strong), Some(t1), Err(CondError::InvalidDate)),
            (b"\"unterminated", Some(&strong), Some(t1), Err(CondError::InvalidETag)),
            (b"W/bad", Some(&strong), Some(t1), Err(CondError::InvalidETag)),
            (b"not-a-date", Some(&strong), Some(t1), Err(CondError::InvalidDate)),
        ] {
            assert_eq!(if_range(hdr, et, lm), exp);
        }
    }
    #[test]
    fn rfc9110_13_2_2_five_step_precedence_matrix() {
        use PreconditionResult::*;
        let (strong, weak, t1) = (parse_etag(b"\"v1\"").unwrap(), parse_etag(b"W/\"v1\"").unwrap(), dt(b"Wed, 21 Oct 2015 07:28:00 GMT"));
        let (older, exact, newer) = (b"Wed, 21 Oct 2015 07:27:00 GMT".as_slice(), b"Wed, 21 Oct 2015 07:28:00 GMT".as_slice(), b"Wed, 21 Oct 2015 07:29:00 GMT".as_slice());
        assert_eq!((if_match(b"W/\"v1\"", Some(&strong)), if_none_match(b"*", Some(&strong)), if_none_match(b"*", None)), (Ok(false), Ok(false), Ok(true)));
        let cases = [
            (Method::Get, Preconditions::default(), Some(&strong), Ok(Proceed)),
            (Method::Get, Preconditions { has_range: true, ..Default::default() }, Some(&strong), Ok(ProcessRange)),
            (Method::Head, Preconditions { has_range: true, ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Get, Preconditions { if_match: Some(b"\"v2\""), if_none_match: Some(b"\"v1\""), ..Default::default() }, Some(&strong), Ok(PreconditionFailed)),
            (Method::Put, Preconditions { if_match: Some(b"\"v1\""), ..Default::default() }, Some(&weak), Ok(PreconditionFailed)),
            (Method::Put, Preconditions { if_match: Some(b"\"v1\""), if_unmodified_since: Some(older), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Put, Preconditions { if_unmodified_since: Some(older), ..Default::default() }, Some(&strong), Ok(PreconditionFailed)),
            (Method::Put, Preconditions { if_unmodified_since: Some(exact), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Put, Preconditions { if_unmodified_since: Some(b"invalid-date"), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Get, Preconditions { if_none_match: Some(b"W/\"v1\""), ..Default::default() }, Some(&strong), Ok(NotModified)),
            (Method::Head, Preconditions { if_none_match: Some(b"W/\"v1\""), ..Default::default() }, Some(&strong), Ok(NotModified)),
            (Method::Put, Preconditions { if_none_match: Some(b"W/\"v1\""), ..Default::default() }, Some(&strong), Ok(PreconditionFailed)),
            (Method::Post, Preconditions { if_none_match: Some(b"W/\"v1\""), ..Default::default() }, Some(&strong), Ok(PreconditionFailed)),
            (Method::Delete, Preconditions { if_none_match: Some(b"W/\"v1\""), ..Default::default() }, Some(&strong), Ok(PreconditionFailed)),
            (Method::Get, Preconditions { if_none_match: Some(b"\"v2\""), if_modified_since: Some(newer), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Get, Preconditions { if_modified_since: Some(exact), ..Default::default() }, Some(&strong), Ok(NotModified)),
            (Method::Head, Preconditions { if_modified_since: Some(exact), ..Default::default() }, Some(&strong), Ok(NotModified)),
            (Method::Put, Preconditions { if_modified_since: Some(exact), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Get, Preconditions { if_modified_since: Some(older), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Get, Preconditions { if_modified_since: Some(b"bogus"), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Get, Preconditions { has_range: true, if_range: Some(b"\"v1\""), ..Default::default() }, Some(&strong), Ok(ProcessRange)),
            (Method::Get, Preconditions { has_range: true, if_range: Some(b"W/\"v1\""), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Get, Preconditions { has_range: true, if_range: Some(exact), ..Default::default() }, Some(&strong), Ok(ProcessRange)),
            (Method::Get, Preconditions { has_range: true, if_range: Some(older), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Post, Preconditions { has_range: true, if_range: Some(b"\"v1\""), ..Default::default() }, Some(&strong), Ok(Proceed)),
            (Method::Get, Preconditions { if_match: Some(b"not-quoted"), ..Default::default() }, Some(&strong), Err(CondError::InvalidETag)),
        ];
        for &(m, ref pre, et, exp) in &cases {
            assert_eq!(evaluate_preconditions(m, pre, et, Some(t1)), exp);
        }
    }
    #[test]
    fn vary_parser_matcher_and_iterator() {
        let (any, any_mixed, fields) = (Vary::parse(b"*").unwrap(), parse_vary(b"Accept-Encoding, *, User-Agent").unwrap(), parse_vary(b" Accept-Encoding , , User-Agent, Origin ").unwrap());
        assert!(any.is_any() && any.contains(b"Accept-Encoding") && any.iter().count() == 0 && any_mixed == Vary::Any && any_mixed.contains(b"Cookie"));
        assert!(!fields.is_any() && fields.contains(b"accept-encoding") && fields.contains(b"USER-AGENT") && fields.contains(b"origin") && !fields.contains(b"Accept-Language"));
        assert_eq!(fields.iter().collect::<Vec<_>>(), vec![b"Accept-Encoding".as_slice(), b"User-Agent".as_slice(), b"Origin".as_slice()]);
        for bad in [b"".as_slice(), b" , , ", b"Accept Encoding", b"*, bad header"] {
            assert_eq!(parse_vary(bad), Err(CondError::InvalidVary));
        }
    }
    #[test]
    fn age_parser_overflow_clamping_and_formatter() {
        for &(raw, exp) in &[
            ("0", Ok(0)),
            (" 12345 ", Ok(12345)),
            ("4294967295", Ok(u32::MAX)),
            ("4294967296", Ok(u32::MAX)),
            ("99999999999999999999999999", Ok(u32::MAX)),
            ("", Err(CondError::InvalidAge)),
            ("-1", Err(CondError::InvalidAge)),
            ("+5", Err(CondError::InvalidAge)),
            ("12s", Err(CondError::InvalidAge)),
        ] {
            assert_eq!(parse_age(raw.as_bytes()), exp);
        }
        let (mut buf, mut tiny) = ([0u8; 16], [0u8; 2]);
        for v in [0u32, 7, 42, 999, 123_456_789, u32::MAX] {
            let n = format_age_into(v, &mut buf).unwrap();
            assert_eq!(parse_age(&buf[..n]), Ok(v));
        }
        assert_eq!((format_age_into(100, &mut tiny), format_age_into(99, &mut tiny), &tiny), (None, Some(2), b"99"));
    }
    #[test]
    fn etag_and_http_date_format_roundtrips() {
        let mut buf = [0u8; 64];
        for raw in [b"\"\"".as_slice(), b"\"abc-123\"", b"W/\"weak-tag\"", b"\"obs-\x80\xff\""] {
            let et = parse_etag(raw).unwrap();
            let n = et.format_into(&mut buf).unwrap();
            assert_eq!((&buf[..n], parse_etag(&buf[..n])), (raw, Ok(et)));
        }
        let (et, mut small, mut exact) = (EntityTag { weak: true, tag: b"abc" }, [0u8; 6], [0u8; 7]);
        assert_eq!((et.format_into(&mut small), et.format_into(&mut exact), &exact), (None, Some(7), b"W/\"abc\""));
        for bad_tag in [b"has\"quote".as_slice(), b"has space", b"has\x7fdel", b"has\nctl"] {
            assert_eq!(EntityTag { weak: false, tag: bad_tag }.format_into(&mut buf), None);
        }
        let (d, mut dbuf) = (dt(b"Sun, 06 Nov 1994 08:49:37 GMT"), [0u8; 29]);
        assert_eq!(d.format_into(&mut dbuf), Some("Sun, 06 Nov 1994 08:49:37 GMT"));
        assert_eq!(parse_http_date(&dbuf), Ok(d));
    }
    #[test]
    fn cache_control_format_into_roundtrip_and_freshness_ttl() {
        let (mut buf, empty) = ([0u8; 256], CacheControl::default());
        assert_eq!(empty.format_into(&mut buf), Some(0));
        let mut cc = CacheControl::default().with_public(true).with_no_cache(true).with_no_transform(true).with_must_revalidate(true).with_immutable(true).with_has_max_stale(true);
        (cc.max_age, cc.s_maxage, cc.min_fresh, cc.stale_while_revalidate, cc.stale_if_error) = (Some(3600), Some(600), Some(30), Some(120), Some(86400));
        let n = cc.format_into(&mut buf).unwrap();
        assert_eq!(parse_cache_control(&buf[..n]), Ok(cc));
        cc.max_stale = Some(45);
        let n2 = cc.format_into(&mut buf).unwrap();
        assert_eq!(parse_cache_control(&buf[..n2]), Ok(cc));
        let flags_only = CacheControl::default().with_private(true).with_no_store(true).with_only_if_cached(true).with_proxy_revalidate(true).with_must_understand(true);
        let n3 = flags_only.format_into(&mut buf).unwrap();
        assert_eq!((parse_cache_control(&buf[..n3]), cc.format_into(&mut [0u8; 5])), (Ok(flags_only), None));
        let (d_now, d_exp, d_past) = (dt(b"Wed, 21 Oct 2015 07:00:00 GMT"), dt(b"Wed, 21 Oct 2015 07:10:00 GMT"), dt(b"Wed, 21 Oct 2015 06:50:00 GMT"));
        let mut both = CacheControl::default();
        (both.s_maxage, both.max_age) = (Some(120), Some(300));
        assert_eq!(
            (
                both.freshness_lifetime(true, Some(d_now), Some(d_exp)),
                both.freshness_lifetime(false, Some(d_now), Some(d_exp)),
                both.remaining_ttl(true, Some(d_now), Some(d_exp), 50),
                both.remaining_ttl(true, Some(d_now), Some(d_exp), 200)
            ),
            (Some(120), Some(300), Some(70), Some(0))
        );
        assert_eq!(
            (
                empty.freshness_lifetime(true, Some(d_now), Some(d_exp)),
                empty.remaining_ttl(false, Some(d_now), Some(d_exp), 150),
                empty.freshness_lifetime(true, Some(d_now), Some(d_past)),
                empty.freshness_lifetime(true, Some(d_now), None),
                empty.freshness_lifetime(true, None, Some(d_exp))
            ),
            (Some(600), Some(450), Some(0), None, None)
        );
    }
    #[test]
    fn http_date_from_unix_secs_roundtrips_leap_years_and_boundaries() {
        let mk = |y, mo, d, h, mi, s| HttpDate { year: y, month: mo, day: d, hour: h, minute: mi, second: s };
        let (min_dt, max_dt) = (mk(0, 1, 1, 0, 0, 0), mk(9999, 12, 31, 23, 59, 59));
        assert_eq!(
            (
                HttpDate::from_unix_secs(-62_167_219_200),
                min_dt.to_unix_secs(),
                HttpDate::from_unix_secs(-62_167_219_201),
                HttpDate::from_unix_secs(253_402_300_799),
                max_dt.to_unix_secs(),
                HttpDate::from_unix_secs(253_402_300_800),
                HttpDate::from_unix_secs(i64::MIN),
                HttpDate::from_unix_secs(i64::MAX)
            ),
            (Some(min_dt), -62_167_219_200, None, Some(max_dt), 253_402_300_799, None, None, None)
        );
        for (ts, exp) in [(0, mk(1970, 1, 1, 0, 0, 0)), (-1, mk(1969, 12, 31, 23, 59, 59)), (-86_400, mk(1969, 12, 31, 0, 0, 0)), (-86_401, mk(1969, 12, 30, 23, 59, 59))] {
            assert_eq!(HttpDate::from_unix_secs(ts), Some(exp));
        }
        for expected in [
            mk(0, 2, 29, 12, 34, 56),
            mk(0, 3, 1, 0, 0, 0),
            mk(1900, 2, 28, 23, 59, 59),
            mk(1900, 3, 1, 0, 0, 0),
            mk(1968, 2, 29, 6, 7, 8),
            mk(1994, 11, 6, 8, 49, 37),
            mk(2000, 2, 29, 0, 0, 0),
            mk(2000, 3, 1, 0, 0, 0),
            mk(2015, 10, 21, 7, 28, 0),
            mk(2024, 2, 29, 23, 59, 59),
            mk(2100, 2, 28, 23, 59, 59),
            mk(2100, 3, 1, 0, 0, 0),
        ] {
            assert_eq!(HttpDate::from_unix_secs(expected.to_unix_secs()), Some(expected), "failed round-trip for {expected:?}");
            let mut buf = [0u8; 29];
            assert_eq!(parse_http_date(expected.format_into(&mut buf).unwrap().as_bytes()), Ok(expected));
        }
        assert_eq!(
            (HttpDate::from_unix_secs(mk(1900, 2, 28, 23, 59, 59).to_unix_secs() + 1), HttpDate::from_unix_secs(mk(2000, 2, 28, 23, 59, 59).to_unix_secs() + 1)),
            (Some(mk(1900, 3, 1, 0, 0, 0)), Some(mk(2000, 2, 29, 0, 0, 0)))
        );
    }
    #[cfg(feature = "std")]
    #[test]
    fn http_date_system_time_roundtrips() {
        use std::time::{Duration, UNIX_EPOCH};
        let (epoch, d, pre_exact) = (HttpDate::from_system_time(UNIX_EPOCH).unwrap(), HttpDate::from_system_time(UNIX_EPOCH + Duration::new(1_445_412_480, 999_999_999)).unwrap(), UNIX_EPOCH - Duration::from_secs(1));
        assert_eq!(
            (epoch, epoch.to_system_time(), d, d.to_system_time()),
            (HttpDate { year: 1970, month: 1, day: 1, hour: 0, minute: 0, second: 0 }, Some(UNIX_EPOCH), dt(b"Wed, 21 Oct 2015 07:28:00 GMT"), Some(UNIX_EPOCH + Duration::from_secs(1_445_412_480)))
        );
        let d_pre = HttpDate::from_system_time(pre_exact).unwrap();
        let pre_exp = HttpDate { year: 1969, month: 12, day: 31, hour: 23, minute: 59, second: 59 };
        assert_eq!(
            (d_pre, d_pre.to_system_time(), HttpDate::from_system_time(UNIX_EPOCH - Duration::from_millis(250)), HttpDate { year: 2024, month: 2, day: 30, hour: 0, minute: 0, second: 0 }.to_system_time()),
            (pre_exp, Some(pre_exact), Some(pre_exp), None)
        );
    }
    #[test]
    fn retry_after_parse_format_display_and_errors() {
        assert_eq!(
            (RetryAfter::parse(b"0"), parse_retry_after(b" 120 \t"), parse_retry_after(b"18446744073709551615")),
            (Ok(RetryAfter::DelaySeconds(0)), Ok(RetryAfter::DelaySeconds(120)), Ok(RetryAfter::DelaySeconds(u64::MAX)))
        );
        let (mut buf, mut tiny) = ([0u8; 32], [0u8; 2]);
        for &(v, exp) in &[(0u64, "0"), (120, "120"), (u64::MAX, "18446744073709551615")] {
            let ra = RetryAfter::DelaySeconds(v);
            assert_eq!((ra.format_into(&mut buf), format!("{ra}").as_str(), RetryAfter::parse(exp.as_bytes())), (Some(exp), exp, Ok(ra)));
        }
        assert_eq!(RetryAfter::DelaySeconds(120).format_into(&mut tiny), None);
        assert_eq!(RetryAfter::DelaySeconds(99).format_into(&mut tiny), Some("99"));
        let (imf, sun) = (dt(b"Wed, 21 Oct 2015 07:28:00 GMT"), dt(b"Sun, 06 Nov 1994 08:49:37 GMT"));
        assert_eq!(
            (RetryAfter::parse(b"Wed, 21 Oct 2015 07:28:00 GMT"), parse_retry_after(b"  Sun, 06 Nov 1994 08:49:37 GMT  "), parse_retry_after(b"Sunday, 06-Nov-94 08:49:37 GMT")),
            (Ok(RetryAfter::Date(imf)), Ok(RetryAfter::Date(sun)), Ok(RetryAfter::Date(sun)))
        );
        assert_eq!((RetryAfter::Date(imf).format_into(&mut buf), format!("{}", RetryAfter::Date(imf)).as_str()), (Some("Wed, 21 Oct 2015 07:28:00 GMT"), "Wed, 21 Oct 2015 07:28:00 GMT"));
        assert_eq!(RetryAfter::Date(imf).format_into(&mut buf[..28]), None);
        for bad in [b"".as_slice(), b"   ", b"+120", b"-5", b"18446744073709551616", b"99999999999999999999999", b"120s", b"12 34", b"not-a-date", b"Wed, 32 Oct 2015 07:28:00 GMT"] {
            assert_eq!(parse_retry_after(bad), Err(CondError::InvalidRetryAfter), "expected error for {:?}", core::str::from_utf8(bad));
        }
    }
    #[test]
    fn etag_and_cache_control_display_parity() {
        use core::fmt::Write as _;
        let mut buf = [0u8; 256];
        for raw in [b"\"\"".as_slice(), b"\"v1-abc\"", b"W/\"weak-42\""] {
            let et = parse_etag(raw).unwrap();
            let n = et.format_into(&mut buf).unwrap();
            assert_eq!(format!("{et}").as_bytes(), &buf[..n]);
        }
        let long_tag = vec![b'a'; 140];
        let long_et = EntityTag { weak: true, tag: &long_tag };
        let mut big = [0u8; 256];
        let ln = long_et.format_into(&mut big).unwrap();
        assert_eq!(format!("{long_et}").as_bytes(), &big[..ln]);
        let mut err_s = String::new();
        assert_eq!(write!(&mut err_s, "{}", EntityTag { weak: false, tag: b"bad\"tag" }), Err(core::fmt::Error));
        let mut cc = CacheControl::default().with_public(true).with_no_cache(true).with_no_transform(true).with_must_revalidate(true).with_immutable(true).with_has_max_stale(true);
        (cc.max_age, cc.s_maxage, cc.min_fresh, cc.stale_while_revalidate, cc.stale_if_error) = (Some(3600), Some(600), Some(30), Some(120), Some(86400));
        let n = cc.format_into(&mut buf).unwrap();
        assert_eq!(format!("{cc}").as_bytes(), &buf[..n]);
        cc.max_stale = Some(45);
        let n2 = cc.format_into(&mut buf).unwrap();
        assert_eq!(format!("{cc}").as_bytes(), &buf[..n2]);
        assert_eq!(format!("{}", CacheControl::default()), "");
    }
    #[test]
    fn typed_header_nostd_slicesink_negotiated_iter_size_and_range_boundaries() {
        use marbhttp_header::{
            cond::{CacheControl, EntityTag, HttpDate, RetryAfter, Vary},
            media::{Accept, AcceptIter, AcceptLanguage, AcceptLanguageIter, MediaType},
            range::{parse_range_header, ByteRangeSpec, ContentRange, RangeError, ResolvedByteRange},
            Allow, SliceSink, TypedHeader,
        };
        fn assert_enc_nonempty<'a, T: TypedHeader<'a>>(v: &T) {
            let mut b = [0u8; 128];
            let mut s = SliceSink::new(&mut b);
            assert!(v.encode(&mut s).is_ok_and(|n| n > 0 && !s.as_slice().is_empty()));
        }
        assert!(core::mem::size_of::<AcceptIter<'_>>() <= 32 && core::mem::size_of::<AcceptLanguageIter<'_>>() <= 32);
        let mut buf = [0u8; 128];
        let cr = ContentRange::bytes(ResolvedByteRange { start: 0, end: 99 }, Some(200));
        let mut sink = SliceSink::new(&mut buf);
        assert_eq!((<ContentRange as TypedHeader>::encode(&cr, &mut sink), sink.as_slice()), (Ok(14), b"bytes 0-99/200".as_slice()));
        assert_enc_nonempty(&Allow::parse(b"GET, HEAD, OPTIONS").unwrap());
        assert_enc_nonempty(&Vary::parse(b"Accept-Encoding, Origin").unwrap());
        assert_enc_nonempty(&MediaType::parse(b"text/html; charset=utf-8").unwrap());
        assert_enc_nonempty(&CacheControl::default().with_public(true));
        assert_enc_nonempty(&EntityTag { weak: true, tag: b"v2" });
        assert_enc_nonempty(&HttpDate::parse(b"Wed, 21 Oct 2015 07:28:00 GMT").unwrap());
        assert_enc_nonempty(&RetryAfter::DelaySeconds(45));
        assert_eq!((Accept::parse(b"application/json, text/plain;q=0.5").unwrap().iter().count(), AcceptLanguage::parse(b"en-US, en;q=0.8").unwrap().iter().count()), (2, 2));
        // Range boundary lengths: 19, 20, 25, 31, 32B + 20-digit overflow
        for &(raw, exp) in &[
            (b"bytes=0-12345678901".as_slice(), Ok(ByteRangeSpec::FromTo(0, 12345678901))),             // 19B
            (b"bytes=0-123456789012".as_slice(), Ok(ByteRangeSpec::FromTo(0, 123456789012))),           // 20B
            (b"bytes=0-12345678901234567".as_slice(), Ok(ByteRangeSpec::FromTo(0, 12345678901234567))), // 25B
            (b"bytes=0-18446744073709551615   ".as_slice(), Ok(ByteRangeSpec::FromTo(0, u64::MAX))),    // 31B
            (b"bytes=0-18446744073709551615    ".as_slice(), Ok(ByteRangeSpec::FromTo(0, u64::MAX))),   // 32B
            (b"bytes=18446744073709551616-99999".as_slice(), Err(RangeError::Overflow)),                // 20-digit u64 overflow
            (b"bytes=0-18446744073709551616".as_slice(), Err(RangeError::Overflow)),
        ] {
            let got = parse_range_header(raw).and_then(|mut it| it.next().unwrap());
            assert_eq!(got, exp, "range={:?}", core::str::from_utf8(raw));
        }
    }
    #[cfg(feature = "alloc")]
    #[test]
    fn typed_header_and_bytesink_codecs_and_uri_reexports() {
        use marbhttp_header::{
            cond::{CacheControl, EntityTag, HttpDate, RetryAfter, Vary},
            media::{Accept, AcceptLanguage, ContentEncoding, MediaType},
            range::{ContentRange, ResolvedByteRange},
            uri::{form_decode_cow, percent_encode_cow, EncodeSet},
            Allow, HeaderMap, TypedHeader,
        };
        fn check_typed<'a, T>(map: &'a mut HeaderMap, v: T)
        where
            T: TypedHeader<'a> + PartialEq + core::fmt::Debug,
            T::DecodeError: PartialEq + core::fmt::Debug,
            T::EncodeError: PartialEq + core::fmt::Debug,
        {
            assert_eq!(map.typed_insert(&v), Ok(false));
            assert_eq!(map.typed_try_get::<T>(), Ok(Some(v)));
        }
        let cr = ContentRange::bytes(ResolvedByteRange { start: 0, end: 99 }, Some(200));
        check_typed(&mut HeaderMap::new(), Allow::parse(b"GET, HEAD, OPTIONS").unwrap());
        check_typed(&mut HeaderMap::new(), cr);
        check_typed(&mut HeaderMap::new(), HttpDate::parse(b"Wed, 21 Oct 2015 07:28:00 GMT").unwrap());
        check_typed(&mut HeaderMap::new(), RetryAfter::DelaySeconds(45));
        check_typed(&mut HeaderMap::new(), EntityTag { weak: true, tag: b"v2" });
        check_typed(&mut HeaderMap::new(), Vary::parse(b"Accept-Encoding, Origin").unwrap());
        check_typed(&mut HeaderMap::new(), CacheControl::default().with_public(true));
        check_typed(&mut HeaderMap::new(), MediaType::parse(b"text/html; charset=utf-8").unwrap());
        check_typed(&mut HeaderMap::new(), Accept::parse(b"application/json, text/plain;q=0.5").unwrap());
        check_typed(&mut HeaderMap::new(), AcceptLanguage::parse(b"en-US, en;q=0.8").unwrap());
        check_typed(&mut HeaderMap::new(), ContentEncoding::parse(b"gzip, br").unwrap());
        // ByteSink encode parity with format_into + TypedHeader::encode.
        let mut v = Vec::new();
        assert_eq!((<ContentRange as TypedHeader>::encode(&cr, &mut v), v.as_slice()), (Ok(14), b"bytes 0-99/200".as_slice()));
        assert_eq!((percent_encode_cow(b"a b", EncodeSet::Unreserved).as_ref(), form_decode_cow(b"a+b").unwrap().as_ref()), (b"a%20b".as_slice(), b"a b".as_slice()));
    }
    #[test]
    fn offered_indexed_negotiation_and_combinable_headers() {
        use marbhttp_header::{
            cond::CacheControl,
            decode_combined,
            media::{Accept, AcceptEncoding, AcceptLanguage, ContentCoding, OfferedLanguages, OfferedMedia},
        };
        let offered_m = OfferedMedia::new(&[b"text/html", b"application/json", b"application/xml", b"text/plain", b"image/webp"]);
        let acc = Accept::parse(b"text/plain;q=0.2, application/json;q=0.9, text/html;q=0.8").unwrap();
        let offered_l = OfferedLanguages::new(&[b"fr-FR", b"de-DE", b"es-ES", b"en-GB", b"en-US", b"ja-JP"]);
        let al = AcceptLanguage::parse(b"da, en-gb;q=0.8, en;q=0.7, de;q=0.5").unwrap();
        assert_eq!(
            (offered_m.len(), offered_m.is_empty(), acc.negotiate_offered(&offered_m), offered_l.len(), offered_l.is_empty(), al.negotiate_offered(&offered_l)),
            (5, false, Some(b"application/json".as_slice()), 6, false, Some(b"en-GB".as_slice()))
        );
        let cc = decode_combined::<CacheControl>([b"public, max-age=60".as_slice(), b"must-revalidate, s-maxage=300"].into_iter()).unwrap().unwrap();
        let ae = decode_combined::<AcceptEncoding>([b"gzip;q=0.5".as_slice(), b"br;q=0.9, deflate;q=0"].into_iter()).unwrap().unwrap();
        assert!(cc.public() && cc.must_revalidate() && (cc.max_age, cc.s_maxage) == (Some(60), Some(300)));
        assert!(ae.gzip() && ae.br() && !ae.deflate() && ae.is_rejected(AcceptEncoding::DEFLATE) && ae.negotiate(&[ContentCoding::Gzip, ContentCoding::Br, ContentCoding::Deflate]) == Some(ContentCoding::Br));
    }
    #[test]
    fn encode_helpers_error_variants_and_media_layout_guards() {
        use marbhttp_header::{
            cond::{encode_age, CondError},
            encode_allow,
            media::{encode_content_encoding, Accept, AcceptLanguage, ContentCoding, MediaError, MediaType, OfferedLanguages, OfferedMedia},
            range::{parse_content_range, RangeError},
            uri::PathNormError,
            Error as CompatError, Method, SinkOverflow, SliceSink,
        };
        // encode_content_encoding, encode_age, encode_allow
        let (mut buf, mut tiny) = ([0u8; 32], [0u8; 5]);
        let mut s = SliceSink::new(&mut buf);
        assert_eq!((encode_content_encoding(&[], &mut s), encode_content_encoding(&[ContentCoding::Gzip, ContentCoding::Br, ContentCoding::Zstd], &mut s), s.as_slice()), (Ok(0), Ok(14), b"gzip, br, zstd".as_slice()));
        assert_eq!(encode_content_encoding(&[ContentCoding::Gzip, ContentCoding::Br], &mut SliceSink::new(&mut tiny[..4])), Err(SinkOverflow));

        s.clear();
        assert_eq!((encode_age(0, &mut s), s.as_slice()), (Ok(1), b"0".as_slice()));
        s.clear();
        assert_eq!((encode_age(u32::MAX, &mut s), s.as_slice()), (Ok(10), b"4294967295".as_slice()));
        assert_eq!(encode_age(12345, &mut SliceSink::new(&mut tiny[..3])), Err(SinkOverflow));

        s.clear();
        assert_eq!((encode_allow(&[], &mut s), encode_allow(&[Method::Get, Method::Head, Method::Options], &mut s), s.as_slice()), (Ok(0), Ok(18), b"GET, HEAD, OPTIONS".as_slice()));
        assert_eq!(encode_allow(&[Method::Get, Method::Post], &mut SliceSink::new(&mut tiny)), Err(SinkOverflow));

        // RangeError & Display coverage across error enums
        fn assert_display<E: core::fmt::Display>(errs: &[E]) {
            for e in errs {
                assert!(!e.to_string().is_empty());
            }
        }
        assert_eq!(parse_content_range(b"bytes bad"), Err(RangeError::InvalidSyntax));
        assert_display(&[RangeError::InvalidUnit, RangeError::InvalidSyntax, RangeError::Overflow, RangeError::InvalidBounds, RangeError::Empty, RangeError::TooManyRanges, RangeError::TooManyOverlaps]);
        assert_display(&[
            MediaError::InvalidAcceptEncoding,
            MediaError::InvalidWeight,
            MediaError::InvalidMediaType,
            MediaError::InvalidParameter,
            MediaError::InvalidAccept,
            MediaError::InvalidAcceptLanguage,
            MediaError::InvalidContentEncoding,
        ]);
        assert_display(&[CondError::InvalidDate, CondError::InvalidETag, CondError::InvalidCacheControl, CondError::InvalidVary, CondError::InvalidAge, CondError::InvalidRetryAfter]);
        assert_display(&[CompatError::HeaderName, CompatError::HeaderValue, CompatError::NewLine, CompatError::Status, CompatError::Token, CompatError::TooManyHeaders, CompatError::Version]);
        assert_display(&[
            PathNormError::Empty,
            PathNormError::InvalidPath,
            PathNormError::InvalidPercentEncoding,
            PathNormError::EmbeddedNul,
            PathNormError::BufferTooSmall,
            PathNormError::PathTraversal,
            PathNormError::PathTooDeep,
        ]);

        // Compact media struct size guards + canonical/non-canonical MediaType::encode parity + OfferedLanguages OWS
        assert!(core::mem::size_of::<Accept<'_>>() <= 80);
        assert!(core::mem::size_of::<AcceptLanguage<'_>>() <= 56);
        assert!(core::mem::size_of::<OfferedMedia<'_>>() <= 1024);
        assert!(core::mem::size_of::<OfferedLanguages<'_>>() <= 640);

        for &(raw, expected) in &[
            (b"text/html; charset=utf-8".as_slice(), b"text/html; charset=utf-8".as_slice()),
            (b"text/html; charset=\"utf-8\"".as_slice(), b"text/html; charset=utf-8".as_slice()),
            (b"text/html;  a=1;  b=2; ".as_slice(), b"text/html; a=1; b=2".as_slice()),
            (b"multipart/form-data; boundary=\"--a;b\"; charset=utf-8".as_slice(), b"multipart/form-data; boundary=\"--a;b\"; charset=utf-8".as_slice()),
        ] {
            let mt = MediaType::parse(raw).unwrap();
            let mut out = [0u8; 96];
            let n = mt.format_into(&mut out).unwrap();
            assert_eq!(&out[..n], expected);
            assert_eq!(mt.to_string().as_bytes(), expected);
        }

        let ows_langs = OfferedLanguages::new(&[b" fr-FR ", b" en-GB ", b" de-DE ", b" ja-JP "]);
        let al = AcceptLanguage::parse(b"en-gb;q=0.9, fr;q=0.5").unwrap();
        assert_eq!(al.negotiate_offered(&ows_langs), Some(b" en-GB ".as_slice()));

        // Accept overflow (>4 ranges) with extension params after ;q=
        let acc = Accept::parse(b"a/1;q=0.1;ext=1, a/2;q=0.2;ext=\"x,y\", a/3;q=0.3, a/4;q=0.4, a/5;q=0.9;ext=z, */*;q=0.05").unwrap();
        assert_eq!(acc.iter().count(), 6);
        assert_eq!(acc.negotiate(&[b"a/1", b"a/5"]), Some(b"a/5".as_slice()));
    }
}
