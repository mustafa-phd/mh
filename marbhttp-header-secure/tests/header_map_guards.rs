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
}
