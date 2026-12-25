#![cfg(feature = "alloc")]

extern crate alloc;

use alloc::{format, vec, vec::Vec};
use marbhttp_header_secure::{
    compact_items, encode_http1_request_head, encode_http1_request_head_map, encode_http1_response_head, encode_http1_response_head_map, Header, HeaderMap, Http1EncodeError, KnownHeader, ParseError, SecureConfig,
    SecureError, SliceSink, Span,
};

compact_items! {
    #[test] fn empty_and_capacity_and_clear() {
        let mut m = HeaderMap::new(); assert_eq!(m.len(), 0);
        assert!(m.is_empty() && !m.contains_key(KnownHeader::Host) && !m.contains_key("X-Custom") && m.get(KnownHeader::Host).is_none() && m.get(b"X-Custom").is_none() && m.get_all(KnownHeader::SetCookie).next().is_none() && m.iter().next().is_none() && !m.remove(KnownHeader::Host) && !m.remove("X-Custom"));
        let mut cap = HeaderMap::with_capacity(16); assert!(cap.is_empty());
        cap.insert(KnownHeader::Host, b"example.com").unwrap(); cap.insert("X-Trace-Id", b"abc-123").unwrap();
        assert_eq!(cap.len(), 2); cap.clear(); assert_eq!(cap.len(), 0); assert!(cap.is_empty() && !cap.contains_key(KnownHeader::Host) && !cap.contains_key("x-trace-id") && cap.iter().count() == 0);
        cap.insert("Host", "reused.example").unwrap(); assert_eq!((cap.get(KnownHeader::Host), cap.len()), (Some(b"reused.example".as_slice()), 1));
    }
    #[test] fn all_65_known_headers_roundtrip() {
        let mut m = HeaderMap::with_capacity(KnownHeader::COUNT);
        for (i, &kh) in KnownHeader::ALL.iter().enumerate() { assert!(!m.insert(kh, format!("val-{i}").as_bytes()).unwrap()); }
        assert_eq!(m.len(), KnownHeader::COUNT);
        for (i, &kh) in KnownHeader::ALL.iter().enumerate() { assert!(m.contains_key(kh) && m.contains_key(kh.as_str()) && m.get(kh) == Some(format!("val-{i}").as_bytes())); }
        for (i, &kh) in KnownHeader::ALL.iter().enumerate() { assert!(m.insert(kh, format!("new-{i}").as_bytes()).unwrap()); }
        assert_eq!(m.len(), KnownHeader::COUNT);
        for &kh in KnownHeader::ALL.iter() { assert!(m.remove(kh) && !m.contains_key(kh) && !m.remove(kh)); }
        assert!(m.is_empty());
    }
    #[test] fn multi_value_set_cookie_and_casing_preservation() {
        let mut m = HeaderMap::new();
        for (k, v) in [("Set-Cookie", "sid=1; HttpOnly"), ("X-Custom-Header", "first"), ("SET-COOKIE", "prefs=dark; Secure")] { m.append(k, v).unwrap(); }
        m.append(KnownHeader::SetCookie, "theme=blue").unwrap(); m.append("x-custom-header", "second").unwrap();
        assert_eq!((m.len(), m.get(KnownHeader::SetCookie), m.get("set-cookie"), m.get("X-CUSTOM-HEADER")), (5, Some(b"sid=1; HttpOnly".as_slice()), Some(b"sid=1; HttpOnly".as_slice()), Some(b"first".as_slice())));
        let cookies: Vec<&[u8]> = m.get_all(KnownHeader::SetCookie).collect();
        assert_eq!((cookies.as_slice(), m.get_all("Set-Cookie").collect::<Vec<_>>(), m.get_all("X-Custom-Header").collect::<Vec<_>>()), (&[b"sid=1; HttpOnly".as_slice(), b"prefs=dark; Secure", b"theme=blue"][..], cookies.clone(), vec![b"first".as_slice(), b"second"]));
        assert_eq!((m.iter().collect::<Vec<_>>(), m.iter().len()), (vec![(b"Set-Cookie".as_slice(), b"sid=1; HttpOnly".as_slice()), (b"X-Custom-Header", b"first"), (b"SET-COOKIE", b"prefs=dark; Secure"), (b"set-cookie", b"theme=blue"), (b"x-custom-header", b"second")], 5));
        assert!(m.insert("Set-Cookie", "only=one").unwrap() && m.len() == 3);
        assert_eq!((m.get_all(KnownHeader::SetCookie).collect::<Vec<_>>(), m.get_all("x-custom-header").collect::<Vec<_>>()), (vec![b"only=one".as_slice()], vec![b"first".as_slice(), b"second"]));
        assert!(m.remove("X-CUSTOM-HEADER") && m.len() == 1 && !m.contains_key("X-Custom-Header") && m.get_all("X-Custom-Header").next().is_none());
    }
    #[test] fn custom_keys_growth_backward_shift_removal_and_reinsert() {
        let (mut m, count) = (HeaderMap::new(), 250usize);
        for i in 0..count { assert!(!m.insert(format!("X-Custom-Key-{i}").as_str(), format!("value-{i}").as_bytes()).unwrap()); }
        assert_eq!(m.len(), count);
        for i in (0..count).step_by(2) { let n = format!("x-custom-key-{i}"); assert!(m.remove(n.as_str()) && !m.remove(n.as_str())); }
        assert_eq!(m.len(), count / 2);
        for i in 0..count { let n = format!("X-CUSTOM-KEY-{i}"); if i % 2 == 0 { assert!(!m.contains_key(n.as_str()) && m.get(n.as_str()).is_none()); } else { assert!(m.contains_key(n.as_str()) && m.get(n.as_str()) == Some(format!("value-{i}").as_bytes())); } }
        for i in (0..count).step_by(2) { assert!(!m.insert(format!("X-Custom-Key-{i}").as_str(), format!("reinserted-{i}").as_bytes()).unwrap()); }
        assert_eq!((m.len(), m.iter().count()), (count, count));
        for i in 0..count { let exp = if i % 2 == 0 { format!("reinserted-{i}") } else { format!("value-{i}") }; assert_eq!(m.get(format!("x-custom-key-{i}").as_str()), Some(exp.as_bytes())); }
    }
    #[test] fn crlf_and_invalid_input_rejected_without_mutation() {
        let mut m = HeaderMap::new(); m.insert("Host", "safe.example").unwrap(); m.insert("X-Safe", "ok").unwrap();
        for bad in [b"".as_slice(), b"Bad Name", b"Bad:Name", b"Bad\r\nName", b"Bad\nName", b"Bad\0Name", b"Bad\x7fName", b"Bad\x80Name"] { assert_eq!((m.insert(bad, b"val"), m.append(bad, b"val")), (Err(SecureError::MalformedHeaderName), Err(SecureError::MalformedHeaderName))); }
        for bad in [b"a\r\nEvil: 1".as_slice(), b"a\nb", b"a\rb", b"a\0b", b"a\x01b", b"a\x1fb", b"a\x7fb"] { assert_eq!((m.insert(KnownHeader::Host, bad), m.append(KnownHeader::Host, bad), m.insert("X-Safe", bad), m.append("X-New", bad)), (Err(SecureError::MalformedHeaderValue), Err(SecureError::MalformedHeaderValue), Err(SecureError::MalformedHeaderValue), Err(SecureError::MalformedHeaderValue))); }
        assert_eq!((m.len(), m.get(KnownHeader::Host), m.get("X-Safe"), m.contains_key("X-New")), (2, Some(b"safe.example".as_slice()), Some(b"ok".as_slice()), false));
        m.insert("X-Tab", b"a\tb").unwrap(); m.insert("X-Obs", b"v\x80\xff").unwrap(); assert_eq!((m.get("x-tab"), m.get("x-obs")), (Some(b"a\tb".as_slice()), Some(b"v\x80\xff".as_slice())));
    }
    #[test] fn from_headers_reverse_proxy_rewrite_and_encode() {
        let raw = b"GET /api/v1/items HTTP/1.1\r\nHost: edge.example\r\nConnection: keep-alive\r\nX-Client-Id: c42\r\nX-Forwarded-For: 198.51.100.1\r\n\r\n";
        let sp = |needle: &[u8]| Span { off: raw.windows(needle.len()).position(|w| w == needle).unwrap() as u32, len: needle.len() as u32 };
        let parsed = [Header { name: sp(b"Host"), value: sp(b"edge.example") }, Header { name: sp(b"Connection"), value: sp(b"keep-alive") }, Header { name: sp(b"X-Client-Id"), value: sp(b"c42") }, Header { name: sp(b"X-Forwarded-For"), value: sp(b"198.51.100.1") }];
        let mut map = HeaderMap::from_headers(raw, &parsed).unwrap();
        assert!(map.len() == 4 && map.remove(KnownHeader::Connection) && map.insert("Host", "origin.internal:8080").unwrap());
        map.append(KnownHeader::XForwardedFor, "203.0.113.9").unwrap();
        let (cfg, mut map_out, mut slice_out) = (SecureConfig::new(), Vec::new(), Vec::new());
        let (n_map, slice_pairs) = (encode_http1_request_head_map(b"GET", b"/api/v1/items", &map, &cfg, &mut map_out).unwrap(), map.iter().collect::<Vec<_>>());
        let n_slice = encode_http1_request_head(b"GET", b"/api/v1/items", &slice_pairs, &cfg, &mut slice_out).unwrap();
        assert_eq!((n_map, map_out.len(), &map_out, map_out.as_slice()), (n_slice, n_map, &slice_out, b"GET /api/v1/items HTTP/1.1\r\nX-Client-Id: c42\r\nX-Forwarded-For: 198.51.100.1\r\nHost: origin.internal:8080\r\nx-forwarded-for: 203.0.113.9\r\n\r\n".as_slice()));
        let before_len = map.len();
        assert_eq!((HeaderMap::from_headers(raw, &[Header { name: Span { off: 0, len: 4 }, value: Span { off: 9999, len: 2 } }]).unwrap_err(), map.extend_from_headers(raw, &[Header { name: sp(b"X-Client-Id"), value: sp(b"c42") }, Header { name: Span { off: 0, len: 3 }, value: Span { off: 0, len: 28 } }]), map.len()), (SecureError::Parse(ParseError::Invalid), Err(SecureError::MalformedHeaderValue), before_len));
    }
    #[test] fn outbound_http1_response_and_security_parity() {
        let (cfg, mut resp, mut out_vec, mut ref_vec) = (SecureConfig::new(), HeaderMap::new(), Vec::new(), Vec::new());
        resp.insert("Content-Type", "application/json").unwrap(); resp.insert(KnownHeader::ContentLength, "2").unwrap();
        resp.append("Set-Cookie", "a=1; Path=/").unwrap(); resp.append("Set-Cookie", "b=2; Secure").unwrap();
        let (n, pairs) = (encode_http1_response_head_map(200, &resp, &cfg, &mut out_vec).unwrap(), resp.iter().collect::<Vec<_>>());
        encode_http1_response_head(200, &pairs, &cfg, &mut ref_vec).unwrap();
        assert_eq!((n, out_vec.as_slice(), ref_vec.as_slice(), encode_http1_response_head_map(200, &resp, &cfg, &mut SliceSink::new(&mut [0u8; 8]))), (out_vec.len(), b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\ncontent-length: 2\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2; Secure\r\n\r\n".as_slice(), out_vec.as_slice(), Err(Http1EncodeError::BufferTooSmall)));
        let mk = |xs: &[(&str, &str)]| { let mut h = HeaderMap::new(); for &(k, v) in xs { h.append(k, v).unwrap(); } h };
        let (no_host, dup_host, cl_te, us) = (mk(&[("User-Agent", "test")]), mk(&[("Host", "a.example"), ("Host", "b.example")]), mk(&[("Host", "a.example"), ("Content-Length", "5"), ("Transfer-Encoding", "chunked")]), mk(&[("Host", "a.example"), ("X_Bad", "1")]));
        for (m, method, c, exp) in [(&no_host, b"GET".as_slice(), cfg, Err(Http1EncodeError::Security(SecureError::MissingHost))), (&dup_host, b"GET", cfg, Err(Http1EncodeError::Security(SecureError::DuplicateHost))), (&cl_te, b"POST", cfg, Err(Http1EncodeError::Security(SecureError::ContentLengthAndTransferEncoding))), (&us, b"GET", cfg, Err(Http1EncodeError::Security(SecureError::UnderscoreInHeaderName))), (&us, b"GET", cfg.with_max_headers(1), Err(Http1EncodeError::Security(SecureError::TooLarge)))] {
            assert_eq!(encode_http1_request_head_map(method, b"/", m, &c, &mut Vec::new()), exp);
        }
        assert!(encode_http1_request_head_map(b"GET", b"/", &us, &cfg.with_strict_no_underscores(false), &mut Vec::new()).is_ok());
    }
    #[test] fn extend_from_headers_and_map_encode_rollback_atomicity() {
        let raw = b"Host: ok.example\r\nX-Bad: a\nb\r\n";
        let ok_hdr = Header { name: Span { off: 0, len: 4 }, value: Span { off: 6, len: 10 } };
        let bad_hdr = Header { name: Span { off: 18, len: 5 }, value: Span { off: 25, len: 3 } };
        let mut empty = HeaderMap::new();
        assert_eq!(empty.extend_from_headers(raw, &[ok_hdr, bad_hdr]), Err(SecureError::MalformedHeaderValue));
        assert!(empty.is_empty());
        let mut non_empty = HeaderMap::new();
        non_empty.insert("X-Keep", "1").unwrap();
        assert_eq!(non_empty.extend_from_headers(raw, &[ok_hdr, bad_hdr]), Err(SecureError::MalformedHeaderValue));
        assert_eq!((non_empty.len(), non_empty.get("X-Keep"), non_empty.get("Host")), (1, Some(b"1".as_slice()), None));

        let cfg = SecureConfig::new();
        let mut prefix_vec = Vec::from(&b"KEEP:"[..]);
        assert_eq!(encode_http1_request_head_map(b"GET", b"/", &non_empty, &cfg, &mut prefix_vec), Err(Http1EncodeError::Security(SecureError::MissingHost)));
        assert_eq!(prefix_vec.as_slice(), b"KEEP:");
        let mut small = [0u8; 16];
        let mut ssink = SliceSink::new(&mut small);
        non_empty.insert("Host", "ok.example").unwrap();
        assert_eq!(encode_http1_request_head_map(b"GET", b"/", &non_empty, &cfg, &mut ssink), Err(Http1EncodeError::BufferTooSmall));
        assert!(ssink.as_slice().is_empty());
    }
    #[test] fn binary_http_to_verified_http1_exact_parity_with_verify() {
        use marbhttp_header_secure::binary_http::{verify_http1_request_head, write_verified_http1_request, BinaryHttpError};
        let mut cfg = SecureConfig::new();
        cfg.max_content_length = 100;
        let sp = |b: &mut Vec<u8>, s: &[u8]| { let off = b.len() as u32; b.extend_from_slice(s); Span { off, len: s.len() as u32 } };
        let run_case = |method: &[u8], auth: Option<&[u8]>, path: Option<&[u8]>, hdrs: &[(&[u8], &[u8])], c: &SecureConfig| {
            let mut buf = Vec::new();
            let (m, a, p) = (sp(&mut buf, method), auth.map(|x| sp(&mut buf, x)), path.map(|x| sp(&mut buf, x)));
            let mut host = None;
            let mut hs = Vec::new();
            for &(k, v) in hdrs {
                let (ks, vs) = (sp(&mut buf, k), sp(&mut buf, v));
                if k.eq_ignore_ascii_case(b"host") { host = Some(vs); }
                hs.push(Header { name: ks, value: vs });
            }
            let mut wire = Vec::new();
            let res = write_verified_http1_request((m, a, p, host), &hs, &buf, c, &mut wire);
            (res, wire)
        };
        type Case<'a> = (&'a [u8], Option<&'a [u8]>, Option<&'a [u8]>, &'a [(&'a [u8], &'a [u8])]);
        let cases: &[Case<'_>] = &[
            (b"GET", Some(b"synth.example:8080"), Some(b"/a?b=1"), &[(&b"accept"[..], &b"*/*"[..])]),
            (b"POST", Some(b"api.example"), Some(b"/items"), &[(&b"cookie"[..], &b"a=1"[..]), (&b"cookie"[..], &b"b=2"[..]), (&b"host"[..], &b"API.EXAMPLE"[..]), (&b"content-length"[..], &b"42"[..]), (&b"expect"[..], &b"100-continue"[..])]),
            (b"DELETE", Some(b"ex.test"), Some(b"/x"), &[(&b"host"[..], &b"ex.test"[..]), (&b"content-length"[..], &b"0"[..])]),
        ];
        for &(m, a, p, hs) in cases {
            let (res, wire) = run_case(m, a, p, hs, &cfg);
            let direct = res.unwrap();
            let verified = verify_http1_request_head(&wire, &cfg).unwrap();
            assert_eq!(direct, verified);
            assert_eq!(direct.host.map(|s| s.as_slice(&wire)), verified.host.map(|s| s.as_slice(&wire)));
        }
        assert_eq!(run_case(b"GET", Some(b"ex.test"), Some(b"/"), &[(&b"x_bad"[..], &b"1"[..])], &cfg).0, Err(BinaryHttpError::HeaderSecurity(SecureError::UnderscoreInHeaderName)));
        assert!(run_case(b"GET", Some(b"ex.test"), Some(b"/"), &[(&b"x_bad"[..], &b"1"[..])], &cfg.with_strict_no_underscores(false)).0.is_ok());
        assert_eq!(run_case(b"POST", Some(b"ex.test"), Some(b"/"), &[(&b"content-length"[..], &b"101"[..])], &cfg).0, Err(BinaryHttpError::HeaderSecurity(SecureError::ContentLengthTooLarge)));
        assert_eq!(run_case(b"PURGE", Some(b"ex.test"), Some(b"/"), &[], &cfg).0, Err(BinaryHttpError::HeaderSecurity(SecureError::UnknownMethod)));
        assert_eq!(run_case(b"GET", Some(b"ex.test"), Some(b"/"), &[(&b"x-a"[..], &b"1"[..]), (&b"x-b"[..], &b"2"[..])], &cfg.with_max_headers(2)).0, Err(BinaryHttpError::HeaderSecurity(SecureError::TooLarge)));
    }
    #[test] fn header_map_entry_keys_values_and_into_iter() {
        use marbhttp_header_secure::Entry;
        let mut map = HeaderMap::new();
        match map.entry(KnownHeader::Host) {
            Entry::Vacant(v) => { assert_eq!(*v.key(), KnownHeader::Host); v.insert(b"example.com").unwrap(); }
            Entry::Occupied(_) => panic!("expected vacant Host"),
        }
        assert_eq!(map.entry("X-Trace-Id").or_insert(b"abc-123").unwrap().to_vec(), b"abc-123");
        assert_eq!(map.entry("x-trace-id").or_insert(b"ignored").unwrap().to_vec(), b"abc-123");
        match map.entry("X-TRACE-ID") {
            Entry::Occupied(mut o) => {
                assert_eq!((o.key(), o.get()), (b"X-Trace-Id".as_slice(), b"abc-123".as_slice()));
                o.append(b"def-456").unwrap();
                assert_eq!(o.get_all().collect::<Vec<_>>(), vec![b"abc-123".as_slice(), b"def-456".as_slice()]);
                assert_eq!(o.append(b"bad\r\nval"), Err(SecureError::MalformedHeaderValue));
                assert_eq!(o.get_all().count(), 2);
            }
            Entry::Vacant(_) => panic!("expected occupied X-Trace-Id"),
        }
        map.append(KnownHeader::SetCookie, b"a=1").unwrap();
        map.append(KnownHeader::SetCookie, b"b=2").unwrap();
        assert_eq!(map.keys().collect::<Vec<_>>(), vec![b"host".as_slice(), b"X-Trace-Id".as_slice(), b"set-cookie".as_slice()]);
        let vals_iter = map.values();
        assert_eq!(vals_iter.len(), 5);
        assert_eq!(vals_iter.collect::<Vec<_>>(), vec![b"example.com".as_slice(), b"abc-123", b"def-456", b"a=1", b"b=2"]);
        let pairs: Vec<(&[u8], &[u8])> = (&map).into_iter().collect();
        assert_eq!((pairs.len(), pairs[0], pairs[2]), (5, (b"host".as_slice(), b"example.com".as_slice()), (b"X-Trace-Id".as_slice(), b"def-456".as_slice())));
        if let Entry::Occupied(mut o) = map.entry("x-trace-id") {
            o.insert(b"only-one").unwrap();
            assert_eq!(o.get_all().collect::<Vec<_>>(), vec![b"only-one".as_slice()]);
            assert!(o.remove());
        } else { panic!("expected occupied"); }
        assert!(!map.contains_key("x-trace-id") && map.len() == 3);
    }
    #[test] fn header_map_underscore_enforcement_on_prevalidated_encode() {
        let mut cfg = SecureConfig::default(); cfg.strict_no_underscores = true;
        let mut map = HeaderMap::new();
        map.insert(KnownHeader::Host, b"example.com").unwrap();
        map.insert("X_Custom", b"val").unwrap();
        let mut out = Vec::new();
        assert_eq!(encode_http1_request_head_map(b"GET", b"/", &map, &cfg, &mut out), Err(Http1EncodeError::Security(SecureError::UnderscoreInHeaderName)));
        assert!(out.is_empty());
        let mut lax = SecureConfig::default(); lax.strict_no_underscores = false;
        let mut obf_map = HeaderMap::new();
        obf_map.insert(KnownHeader::Host, b"example.com").unwrap();
        obf_map.insert("Content_Length", b"5").unwrap();
        assert_eq!(encode_http1_request_head_map(b"POST", b"/", &obf_map, &lax, &mut out), Err(Http1EncodeError::Security(SecureError::UnderscoreInHeaderName)));
        assert_eq!(encode_http1_response_head_map(200, &obf_map, &lax, &mut out), Err(Http1EncodeError::Security(SecureError::UnderscoreInHeaderName)));
        map.clear();
        map.insert(KnownHeader::Host, b"example.com").unwrap();
        assert!(encode_http1_request_head_map(b"GET", b"/", &map, &cfg, &mut out).is_ok());
        assert!(out.starts_with(b"GET / HTTP/1.1\r\nhost: example.com\r\n\r\n"));
    }
    #[test] fn header_map_custom_key_stress_all_lengths() {
        let mut map = HeaderMap::with_capacity(4096);
        for i in 0..4096usize {
            let name = match i % 5 { 0 => format!("X{i}"), 1 => format!("X-K-{i}"), 2 => format!("X-Mid-Key-{i:04}"), 3 => format!("X-Long-Custom-Header-{i:04}"), _ => format!("X-Very-Long-Custom-Header-Name-Entry-{i:04}") };
            map.insert(name.as_str(), format!("v-{i}").as_bytes()).unwrap();
        }
        assert_eq!(map.len(), 4096);
        for i in 0..4096usize {
            let upper = match i % 5 { 0 => format!("x{i}"), 1 => format!("x-k-{i}"), 2 => format!("X-MID-KEY-{i:04}"), 3 => format!("x-long-custom-header-{i:04}"), _ => format!("X-VERY-LONG-CUSTOM-HEADER-NAME-ENTRY-{i:04}") };
            assert_eq!(map.get(upper.as_str()), Some(format!("v-{i}").as_bytes()));
        }
    }
    #[test] fn header_map_contiguous_and_non_contiguous_encode_parity() {
        let cfg = SecureConfig::new();
        let mut map = HeaderMap::new();
        for (k, v) in [(b"Host".as_slice(), b"api.example.com".as_slice()), (b"Te", b"trailers"), (b"Vary", b"Accept-Encoding"), (b"Origin", b"https://example.com"), (b"Content-Length", b"42"), (b"X-Custom-1", b"val")] { map.insert(k, v).unwrap(); }
        let (mut out_map, mut out_slice) = (Vec::new(), Vec::new());
        encode_http1_request_head_map(b"POST", b"/v1/items", &map, &cfg, &mut out_map).unwrap();
        encode_http1_request_head(b"POST", b"/v1/items", &map.iter().collect::<Vec<_>>(), &cfg, &mut out_slice).unwrap();
        assert_eq!(out_map, out_slice);
        map.remove(KnownHeader::Vary); map.insert(b"X-Added", b"after-remove").unwrap();
        out_map.clear(); out_slice.clear();
        encode_http1_request_head_map(b"POST", b"/v1/items", &map, &cfg, &mut out_map).unwrap();
        encode_http1_request_head(b"POST", b"/v1/items", &map.iter().collect::<Vec<_>>(), &cfg, &mut out_slice).unwrap();
        assert_eq!(out_map, out_slice);
        map.append(b"Transfer-Encoding", b"chunked").unwrap(); out_map.clear();
        assert_eq!(encode_http1_request_head_map(b"POST", b"/v1/items", &map, &cfg, &mut out_map), Err(Http1EncodeError::Security(SecureError::ContentLengthAndTransferEncoding)));
        assert!(out_map.is_empty());
        let mut rmap = HeaderMap::new(); rmap.insert(b"Content-Length", b"5").unwrap();
        let mut rout = Vec::new();
        assert_eq!(encode_http1_response_head_map(204, &rmap, &cfg, &mut rout), Err(Http1EncodeError::Security(SecureError::UnexpectedBody)));
        rmap.remove(KnownHeader::ContentLength); rmap.insert(b"Vary", b"Accept").unwrap();
        let mut rout_slice = Vec::new();
        encode_http1_response_head_map(204, &rmap, &cfg, &mut rout).unwrap();
        encode_http1_response_head(204, &rmap.iter().collect::<Vec<_>>(), &cfg, &mut rout_slice).unwrap();
        assert_eq!(rout, rout_slice);
    }
    #[test] fn huffman_bf64_round_trip_all_bytes_and_sizes() {
        use marbhttp_header_secure::huffman::{huffman_decode, huffman_encode, huffman_encoded_len};
        let all_bytes: Vec<u8> = (0u8..=255).collect();
        let (mut enc, mut dec) = (Vec::new(), Vec::new());
        huffman_encode(&all_bytes, &mut enc);
        assert_eq!(enc.len(), huffman_encoded_len(&all_bytes));
        huffman_decode(&enc, &mut dec, 1024).unwrap();
        assert_eq!(dec, all_bytes);
        for len in [0usize, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 127, 255, 512] {
            let input: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
            enc.clear(); dec.clear();
            huffman_encode(&input, &mut enc);
            assert_eq!(enc.len(), huffman_encoded_len(&input));
            huffman_decode(&enc, &mut dec, len + 16).unwrap();
            assert_eq!(dec, input);
        }
    }
    #[test] fn huffman_heap_spill_provenance_and_late_slow_resume() {
        use marbhttp_header_secure::{binary_http::FieldBlock, huffman::{huffman_decode, huffman_encode_into_slice, HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_CLEAN_VALUE, HUFF_FLAG_HAS_OWS, HUFF_FLAG_HAS_UNDERSCORE, HUFF_FLAG_LOWER_TCHAR}};
        let mut fb = FieldBlock::new();
        let long_val = vec![b'v'; 600];
        let mut enc = vec![0u8; 1024];
        let elen = huffman_encode_into_slice(&long_val, &mut enc).unwrap();
        let mut wire = Vec::new(); wire.push(0x80 | 0x7f);
        let mut rem = elen - 0x7f; while rem >= 128 { wire.push(((rem & 0x7f) as u8) | 0x80); rem >>= 7; } wire.push(rem as u8);
        wire.extend_from_slice(&enc[..elen]);
        let (sp, consumed, fl) = fb.decode_string_with_flags::<7, 0x80>(&wire, 2048).unwrap();
        assert_eq!((consumed, sp.as_slice(fb.buffer())), (wire.len(), long_val.as_slice()));
        assert!(fl & HUFF_FLAG_CLEAN_VALUE != 0 && fl & HUFF_FLAG_CLEAN_NAME != 0 && fl & HUFF_FLAG_CLEAN_PCHAR != 0 && fl & HUFF_FLAG_LOWER_TCHAR != 0 && fl & (HUFF_FLAG_HAS_OWS | HUFF_FLAG_HAS_UNDERSCORE) == 0);
        let mut late = vec![b'x'; 620]; late.extend_from_slice(b"~end");
        let mut enc2 = vec![0u8; 2048];
        let elen2 = huffman_encode_into_slice(&late, &mut enc2).unwrap();
        let mut out = Vec::new();
        huffman_decode(&enc2[..elen2], &mut out, 1024).unwrap();
        assert_eq!(out, late);
    }
    #[test] fn huffman_large_and_tight_limit_decode_edge_cases() {
        use marbhttp_header_secure::huffman::{huffman_decode, huffman_encode, HuffmanError};
        let mut large = Vec::new();
        for i in 0..40 { large.extend_from_slice(b"https://api.example.com/v2/items/0123456789abcdef?page="); large.push(b'0' + (i % 10)); large.push(b'\n'); }
        let (mut encoded, mut out, mut tight) = (Vec::new(), Vec::from(&b"PREFIX:"[..]), Vec::from(&b"PREFIX:"[..]));
        huffman_encode(&large, &mut encoded);
        let (exact_lim, tight_lim) = (out.len() + large.len(), tight.len() + large.len() - 1);
        huffman_decode(&encoded, &mut out, exact_lim).unwrap();
        assert_eq!((&out[7..], huffman_decode(&encoded, &mut tight, tight_lim), tight.as_slice()), (large.as_slice(), Err(HuffmanError::OutputTooLarge), b"PREFIX:".as_slice()));
        let (med, mut med_enc, mut med_out, mut rare, mut rare_enc, mut rare_out) = (&large[..412], Vec::new(), Vec::new(), large.clone(), Vec::new(), Vec::new());
        huffman_encode(med, &mut med_enc); huffman_decode(&med_enc, &mut med_out, med.len()).unwrap(); assert_eq!(med_out, med);
        med_out.clear(); assert_eq!((huffman_decode(&med_enc, &mut med_out, med.len() - 1), med_out.is_empty()), (Err(HuffmanError::OutputTooLarge), true));
        (rare[100], rare[700], rare[1500]) = (0x00, 0xff, 0x01);
        huffman_encode(&rare, &mut rare_enc); huffman_decode(&rare_enc, &mut rare_out, rare.len()).unwrap(); assert_eq!(rare_out, rare);
        let (mut bad_enc, mut atomic) = (encoded.clone(), Vec::from(&b"KEEP"[..])); bad_enc.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
        assert!(huffman_decode(&bad_enc, &mut atomic, large.len() + 64).is_err() && atomic == b"KEEP");
    }
    #[test] fn wave26a1_header_map_bounded_compaction_under_churn_and_inline_parts_debug() {
        use marbhttp_header_secure::{binary_http::FieldBlock, Entry};
        let mut map = HeaderMap::new();
        map.insert(KnownHeader::Host, b"churn.example.com").unwrap();
        map.insert("X-Keep", b"stable-value").unwrap();
        let big_val = [b'a'; 128];
        for i in 0..2000usize {
            map.insert("X-Churn-Custom", big_val).unwrap();
            map.insert(KnownHeader::UserAgent, big_val).unwrap();
            if i % 3 == 0 && let Entry::Occupied(mut o) = map.entry("x-churn-custom") {
                o.insert(b"short").unwrap();
            }
            if i % 5 == 0 { assert!(map.remove("X-Churn-Custom")); }
        }
        assert_eq!(map.get(KnownHeader::Host), Some(b"churn.example.com".as_slice()));
        assert_eq!(map.get("x-keep"), Some(b"stable-value".as_slice()));
        assert_eq!(map.get(KnownHeader::UserAgent), Some(big_val.as_slice()));
        let (cfg, mut out_map, mut out_slice) = (SecureConfig::new(), Vec::new(), Vec::new());
        encode_http1_request_head_map(b"GET", b"/", &map, &cfg, &mut out_map).unwrap();
        encode_http1_request_head(b"GET", b"/", &map.iter().collect::<Vec<_>>(), &cfg, &mut out_slice).unwrap();
        assert_eq!(out_map, out_slice);

        // FieldBlockInlineParts implements Debug
        let mut fb = FieldBlock::new();
        let parts = fb.inline_parts_mut().unwrap();
        assert!(!format!("{parts:?}").is_empty());
    }
}
