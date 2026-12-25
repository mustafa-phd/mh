#![cfg(feature = "alloc")]

extern crate alloc;

use alloc::{format, vec, vec::Vec};
use marbhttp_header_secure::{
    compact_items, encode_http1_request_head, encode_http1_request_head_map, encode_http1_response_head, encode_http1_response_head_map, Header, HeaderMap, Http1EncodeError, KnownHeader, ParseError, SecureConfig,
    SecureError, SliceSink, Span,
};

compact_items! {
    #[test]
    fn empty_and_capacity_and_clear() {
        let mut m = HeaderMap::new(); assert_eq!(m.len(), 0);
        assert!(m.is_empty() && !m.contains_key(KnownHeader::Host) && !m.contains_key("X-Custom") && m.get(KnownHeader::Host).is_none() && m.get(b"X-Custom").is_none() && m.get_all(KnownHeader::SetCookie).next().is_none() && m.iter().next().is_none() && !m.remove(KnownHeader::Host) && !m.remove("X-Custom"));
        let mut cap = HeaderMap::with_capacity(16);
        assert!(cap.is_empty()); cap.insert(KnownHeader::Host, b"example.com").unwrap(); cap.insert("X-Trace-Id", b"abc-123").unwrap();
        assert_eq!(cap.len(), 2); cap.clear(); assert_eq!(cap.len(), 0);
        assert!(cap.is_empty() && !cap.contains_key(KnownHeader::Host) && !cap.contains_key("x-trace-id") && cap.iter().count() == 0);
        cap.insert("Host", "reused.example").unwrap();
        assert_eq!((cap.get(KnownHeader::Host), cap.len()), (Some(b"reused.example".as_slice()), 1));
    }

    #[test]
    fn all_65_known_headers_roundtrip() {
        let mut m = HeaderMap::with_capacity(KnownHeader::COUNT);
        for (i, &kh) in KnownHeader::ALL.iter().enumerate() { assert!(!m.insert(kh, format!("val-{i}").as_bytes()).unwrap()); }
        assert_eq!(m.len(), KnownHeader::COUNT);
        for (i, &kh) in KnownHeader::ALL.iter().enumerate() { assert!(m.contains_key(kh) && m.contains_key(kh.as_str()) && m.get(kh) == Some(format!("val-{i}").as_bytes())); }
        for (i, &kh) in KnownHeader::ALL.iter().enumerate() { assert!(m.insert(kh, format!("new-{i}").as_bytes()).unwrap()); }
        assert_eq!(m.len(), KnownHeader::COUNT);
        for &kh in KnownHeader::ALL.iter() { assert!(m.remove(kh) && !m.contains_key(kh) && !m.remove(kh)); }
        assert!(m.is_empty());
    }

    #[test]
    fn multi_value_set_cookie_and_casing_preservation() {
        let mut m = HeaderMap::new();
        m.append("Set-Cookie", "sid=1; HttpOnly").unwrap(); m.append("X-Custom-Header", "first").unwrap(); m.append("SET-COOKIE", "prefs=dark; Secure").unwrap();
        m.append(KnownHeader::SetCookie, "theme=blue").unwrap(); m.append("x-custom-header", "second").unwrap();
        assert_eq!((m.len(), m.get(KnownHeader::SetCookie), m.get("set-cookie"), m.get("X-CUSTOM-HEADER")), (5, Some(b"sid=1; HttpOnly".as_slice()), Some(b"sid=1; HttpOnly".as_slice()), Some(b"first".as_slice())));
        let cookies: Vec<&[u8]> = m.get_all(KnownHeader::SetCookie).collect();
        assert_eq!((cookies.as_slice(), m.get_all("Set-Cookie").collect::<Vec<_>>(), m.get_all("X-Custom-Header").collect::<Vec<_>>()), (&[b"sid=1; HttpOnly".as_slice(), b"prefs=dark; Secure", b"theme=blue"][..], cookies.clone(), vec![b"first".as_slice(), b"second"]));
        assert_eq!((m.iter().collect::<Vec<_>>(), m.iter().len()), (vec![(b"Set-Cookie".as_slice(), b"sid=1; HttpOnly".as_slice()), (b"X-Custom-Header", b"first"), (b"SET-COOKIE", b"prefs=dark; Secure"), (b"set-cookie", b"theme=blue"), (b"x-custom-header", b"second")], 5));
        assert!(m.insert("Set-Cookie", "only=one").unwrap() && m.len() == 3);
        assert_eq!((m.get_all(KnownHeader::SetCookie).collect::<Vec<_>>(), m.get_all("x-custom-header").collect::<Vec<_>>()), (vec![b"only=one".as_slice()], vec![b"first".as_slice(), b"second"]));
        assert!(m.remove("X-CUSTOM-HEADER") && m.len() == 1 && !m.contains_key("X-Custom-Header") && m.get_all("X-Custom-Header").next().is_none());
    }

    #[test]
    fn custom_keys_growth_backward_shift_removal_and_reinsert() {
        let (mut m, count) = (HeaderMap::new(), 250usize);
        for i in 0..count { assert!(!m.insert(format!("X-Custom-Key-{i}").as_str(), format!("value-{i}").as_bytes()).unwrap()); }
        assert_eq!(m.len(), count);
        for i in (0..count).step_by(2) { let n = format!("x-custom-key-{i}"); assert!(m.remove(n.as_str()) && !m.remove(n.as_str())); }
        assert_eq!(m.len(), count / 2);
        for i in 0..count {
            let n = format!("X-CUSTOM-KEY-{i}");
            if i % 2 == 0 { assert!(!m.contains_key(n.as_str()) && m.get(n.as_str()).is_none()); } else { assert!(m.contains_key(n.as_str()) && m.get(n.as_str()) == Some(format!("value-{i}").as_bytes())); }
        }
        for i in (0..count).step_by(2) { assert!(!m.insert(format!("X-Custom-Key-{i}").as_str(), format!("reinserted-{i}").as_bytes()).unwrap()); }
        assert_eq!((m.len(), m.iter().count()), (count, count));
        for i in 0..count { let exp = if i % 2 == 0 { format!("reinserted-{i}") } else { format!("value-{i}") }; assert_eq!(m.get(format!("x-custom-key-{i}").as_str()), Some(exp.as_bytes())); }
    }

    #[test]
    fn crlf_and_invalid_input_rejected_without_mutation() {
        let mut m = HeaderMap::new(); m.insert("Host", "safe.example").unwrap(); m.insert("X-Safe", "ok").unwrap();
        for bad in [b"".as_slice(), b"Bad Name", b"Bad:Name", b"Bad\r\nName", b"Bad\nName", b"Bad\0Name", b"Bad\x7fName", b"Bad\x80Name"] {
            assert_eq!((m.insert(bad, b"val"), m.append(bad, b"val")), (Err(SecureError::MalformedHeaderName), Err(SecureError::MalformedHeaderName)));
        }
        for bad in [b"a\r\nEvil: 1".as_slice(), b"a\nb", b"a\rb", b"a\0b", b"a\x01b", b"a\x1fb", b"a\x7fb"] {
            assert_eq!((m.insert(KnownHeader::Host, bad), m.append(KnownHeader::Host, bad), m.insert("X-Safe", bad), m.append("X-New", bad)), (Err(SecureError::MalformedHeaderValue), Err(SecureError::MalformedHeaderValue), Err(SecureError::MalformedHeaderValue), Err(SecureError::MalformedHeaderValue)));
        }
        assert_eq!((m.len(), m.get(KnownHeader::Host), m.get("X-Safe"), m.contains_key("X-New")), (2, Some(b"safe.example".as_slice()), Some(b"ok".as_slice()), false));
        m.insert("X-Tab", b"a\tb").unwrap(); m.insert("X-Obs", b"v\x80\xff").unwrap();
        assert_eq!((m.get("x-tab"), m.get("x-obs")), (Some(b"a\tb".as_slice()), Some(b"v\x80\xff".as_slice())));
    }

    #[test]
    fn from_headers_reverse_proxy_rewrite_and_encode() {
        let raw = b"GET /api/v1/items HTTP/1.1\r\nHost: edge.example\r\nConnection: keep-alive\r\nX-Client-Id: c42\r\nX-Forwarded-For: 198.51.100.1\r\n\r\n";
        let sp = |needle: &[u8]| Span { off: raw.windows(needle.len()).position(|w| w == needle).unwrap() as u32, len: needle.len() as u32 };
        let parsed = [Header { name: sp(b"Host"), value: sp(b"edge.example") }, Header { name: sp(b"Connection"), value: sp(b"keep-alive") }, Header { name: sp(b"X-Client-Id"), value: sp(b"c42") }, Header { name: sp(b"X-Forwarded-For"), value: sp(b"198.51.100.1") }];
        let mut map = HeaderMap::from_headers(raw, &parsed).unwrap();
        assert!(map.len() == 4 && map.remove(KnownHeader::Connection) && map.insert("Host", "origin.internal:8080").unwrap());
        map.append(KnownHeader::XForwardedFor, "203.0.113.9").unwrap();
        let (cfg, mut map_out, mut slice_out) = (SecureConfig::new(), Vec::new(), Vec::new());
        let n_map = encode_http1_request_head_map(b"GET", b"/api/v1/items", &map, &cfg, &mut map_out).unwrap();
        let slice_pairs: Vec<(&[u8], &[u8])> = map.iter().collect();
        let n_slice = encode_http1_request_head(b"GET", b"/api/v1/items", &slice_pairs, &cfg, &mut slice_out).unwrap();
        assert_eq!((n_map, map_out.len(), &map_out), (n_slice, n_map, &slice_out));
        assert_eq!(map_out, b"GET /api/v1/items HTTP/1.1\r\nX-Client-Id: c42\r\nX-Forwarded-For: 198.51.100.1\r\nHost: origin.internal:8080\r\nx-forwarded-for: 203.0.113.9\r\n\r\n");
        assert_eq!(HeaderMap::from_headers(raw, &[Header { name: Span { off: 0, len: 4 }, value: Span { off: 9999, len: 2 } }]).unwrap_err(), SecureError::Parse(ParseError::Invalid));
        let before_len = map.len();
        assert_eq!((map.extend_from_headers(raw, &[Header { name: sp(b"X-Client-Id"), value: sp(b"c42") }, Header { name: Span { off: 0, len: 3 }, value: Span { off: 0, len: 28 } }]), map.len()), (Err(SecureError::MalformedHeaderValue), before_len));
    }

    #[test]
    fn outbound_http1_response_and_security_parity() {
        let (cfg, mut resp, mut out_vec, mut ref_vec) = (SecureConfig::new(), HeaderMap::new(), Vec::new(), Vec::new());
        resp.insert("Content-Type", "application/json").unwrap(); resp.insert(KnownHeader::ContentLength, "2").unwrap();
        resp.append("Set-Cookie", "a=1; Path=/").unwrap(); resp.append("Set-Cookie", "b=2; Secure").unwrap();
        let n = encode_http1_response_head_map(200, &resp, &cfg, &mut out_vec).unwrap();
        let pairs: Vec<(&[u8], &[u8])> = resp.iter().collect();
        encode_http1_response_head(200, &pairs, &cfg, &mut ref_vec).unwrap();
        assert_eq!((n, out_vec.as_slice(), ref_vec.as_slice()), (out_vec.len(), b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\ncontent-length: 2\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2; Secure\r\n\r\n".as_slice(), out_vec.as_slice()));
        assert_eq!(encode_http1_response_head_map(200, &resp, &cfg, &mut SliceSink::new(&mut [0u8; 8])), Err(Http1EncodeError::BufferTooSmall));
        let mut no_host = HeaderMap::new(); no_host.insert("User-Agent", "test").unwrap();
        let mut dup_host = HeaderMap::new(); dup_host.append("Host", "a.example").unwrap(); dup_host.append("Host", "b.example").unwrap();
        let mut cl_te = HeaderMap::new(); cl_te.insert("Host", "a.example").unwrap(); cl_te.insert("Content-Length", "5").unwrap(); cl_te.insert("Transfer-Encoding", "chunked").unwrap();
        let mut us = HeaderMap::new(); us.insert("Host", "a.example").unwrap(); us.insert("X_Bad", "1").unwrap();
        assert_eq!(encode_http1_request_head_map(b"GET", b"/", &no_host, &cfg, &mut Vec::new()), Err(Http1EncodeError::Security(SecureError::MissingHost)));
        assert_eq!(encode_http1_request_head_map(b"GET", b"/", &dup_host, &cfg, &mut Vec::new()), Err(Http1EncodeError::Security(SecureError::DuplicateHost)));
        assert_eq!(encode_http1_request_head_map(b"POST", b"/", &cl_te, &cfg, &mut Vec::new()), Err(Http1EncodeError::Security(SecureError::ContentLengthAndTransferEncoding)));
        assert_eq!(encode_http1_request_head_map(b"GET", b"/", &us, &cfg, &mut Vec::new()), Err(Http1EncodeError::Security(SecureError::UnderscoreInHeaderName)));
        assert!(encode_http1_request_head_map(b"GET", b"/", &us, &cfg.with_strict_no_underscores(false), &mut Vec::new()).is_ok());
        assert_eq!(encode_http1_request_head_map(b"GET", b"/", &us, &cfg.with_max_headers(1), &mut Vec::new()), Err(Http1EncodeError::Security(SecureError::TooLarge)));
    }
}
