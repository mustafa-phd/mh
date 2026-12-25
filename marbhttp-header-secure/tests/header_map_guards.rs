#![cfg(feature = "alloc")]

extern crate alloc;

use alloc::{format, vec, vec::Vec};
use marbhttp_header_secure::{
    encode_http1_request_head, encode_http1_request_head_map, encode_http1_response_head, encode_http1_response_head_map, Header, HeaderMap, Http1EncodeError, KnownHeader, ParseError, SecureConfig, SecureError,
    SliceSink, Span,
};

#[test]
fn empty_and_capacity_and_clear() {
    let mut m = HeaderMap::new();
    assert!(m.is_empty());
    assert_eq!(m.len(), 0);
    assert!(!m.contains_key(KnownHeader::Host));
    assert!(!m.contains_key("X-Custom"));
    assert_eq!(m.get(KnownHeader::Host), None);
    assert_eq!(m.get(b"X-Custom"), None);
    assert_eq!(m.get_all(KnownHeader::SetCookie).next(), None);
    assert_eq!(m.iter().next(), None);
    assert!(!m.remove(KnownHeader::Host));
    assert!(!m.remove("X-Custom"));

    let mut cap = HeaderMap::with_capacity(16);
    assert!(cap.is_empty());
    cap.insert(KnownHeader::Host, b"example.com").unwrap();
    cap.insert("X-Trace-Id", b"abc-123").unwrap();
    assert_eq!(cap.len(), 2);
    cap.clear();
    assert!(cap.is_empty());
    assert_eq!(cap.len(), 0);
    assert!(!cap.contains_key(KnownHeader::Host));
    assert!(!cap.contains_key("x-trace-id"));
    assert_eq!(cap.iter().count(), 0);

    // Reuse after clear
    cap.insert("Host", "reused.example").unwrap();
    assert_eq!(cap.get(KnownHeader::Host), Some(b"reused.example".as_slice()));
    assert_eq!(cap.len(), 1);
}

#[test]
fn all_65_known_headers_roundtrip() {
    let mut m = HeaderMap::with_capacity(KnownHeader::COUNT);
    for (i, &kh) in KnownHeader::ALL.iter().enumerate() {
        let val = format!("val-{i}");
        assert!(!m.insert(kh, val.as_bytes()).unwrap());
    }
    assert_eq!(m.len(), KnownHeader::COUNT);
    for (i, &kh) in KnownHeader::ALL.iter().enumerate() {
        let expected = format!("val-{i}");
        assert!(m.contains_key(kh));
        assert!(m.contains_key(kh.as_str()));
        assert_eq!(m.get(kh), Some(expected.as_bytes()));
    }
    // Replace all 65
    for (i, &kh) in KnownHeader::ALL.iter().enumerate() {
        let val = format!("new-{i}");
        assert!(m.insert(kh, val.as_bytes()).unwrap());
    }
    assert_eq!(m.len(), KnownHeader::COUNT);
    // Remove all 65
    for &kh in KnownHeader::ALL.iter() {
        assert!(m.remove(kh));
        assert!(!m.contains_key(kh));
        assert!(!m.remove(kh));
    }
    assert!(m.is_empty());
}

#[test]
fn multi_value_set_cookie_and_casing_preservation() {
    let mut m = HeaderMap::new();
    m.append("Set-Cookie", "sid=1; HttpOnly").unwrap();
    m.append("X-Custom-Header", "first").unwrap();
    m.append("SET-COOKIE", "prefs=dark; Secure").unwrap();
    m.append(KnownHeader::SetCookie, "theme=blue").unwrap();
    m.append("x-custom-header", "second").unwrap();

    assert_eq!(m.len(), 5);
    assert_eq!(m.get(KnownHeader::SetCookie), Some(b"sid=1; HttpOnly".as_slice()));
    assert_eq!(m.get("set-cookie"), Some(b"sid=1; HttpOnly".as_slice()));
    assert_eq!(m.get("X-CUSTOM-HEADER"), Some(b"first".as_slice()));

    let cookies: Vec<&[u8]> = m.get_all(KnownHeader::SetCookie).collect();
    assert_eq!(cookies, vec![b"sid=1; HttpOnly".as_slice(), b"prefs=dark; Secure".as_slice(), b"theme=blue".as_slice()]);
    let cookies_by_str: Vec<&[u8]> = m.get_all("Set-Cookie").collect();
    assert_eq!(cookies_by_str, cookies);

    let customs: Vec<&[u8]> = m.get_all("X-Custom-Header").collect();
    assert_eq!(customs, vec![b"first".as_slice(), b"second".as_slice()]);

    // Insertion order and original casing preserved in iter()
    let all: Vec<(&[u8], &[u8])> = m.iter().collect();
    assert_eq!(
        all,
        vec![
            (b"Set-Cookie".as_slice(), b"sid=1; HttpOnly".as_slice()),
            (b"X-Custom-Header".as_slice(), b"first".as_slice()),
            (b"SET-COOKIE".as_slice(), b"prefs=dark; Secure".as_slice()),
            (b"set-cookie".as_slice(), b"theme=blue".as_slice()),
            (b"x-custom-header".as_slice(), b"second".as_slice()),
        ]
    );
    assert_eq!(m.iter().len(), 5);

    // insert() replaces ALL occurrences of Set-Cookie
    assert!(m.insert("Set-Cookie", "only=one").unwrap());
    assert_eq!(m.len(), 3);
    assert_eq!(m.get_all(KnownHeader::SetCookie).collect::<Vec<_>>(), vec![b"only=one".as_slice()]);
    // Custom header entries are untouched
    assert_eq!(m.get_all("x-custom-header").collect::<Vec<_>>(), vec![b"first".as_slice(), b"second".as_slice()]);

    // remove() removes ALL occurrences of custom key
    assert!(m.remove("X-CUSTOM-HEADER"));
    assert_eq!(m.len(), 1);
    assert!(!m.contains_key("X-Custom-Header"));
    assert_eq!(m.get_all("X-Custom-Header").next(), None);
}

#[test]
fn custom_keys_growth_backward_shift_removal_and_reinsert() {
    let mut m = HeaderMap::new();
    let count = 250usize;
    for i in 0..count {
        let name = format!("X-Custom-Key-{i}");
        let val = format!("value-{i}");
        assert!(!m.insert(name.as_str(), val.as_bytes()).unwrap());
    }
    assert_eq!(m.len(), count);

    // Remove every even-indexed custom key (stresses backward-shift deletion across rehashed table)
    for i in (0..count).step_by(2) {
        let name = format!("x-custom-key-{i}");
        assert!(m.remove(name.as_str()));
        assert!(!m.remove(name.as_str()));
    }
    assert_eq!(m.len(), count / 2);

    // Verify all odd-indexed keys survive and even-indexed keys are gone
    for i in 0..count {
        let name = format!("X-CUSTOM-KEY-{i}");
        if i % 2 == 0 {
            assert!(!m.contains_key(name.as_str()));
            assert_eq!(m.get(name.as_str()), None);
        } else {
            let expected = format!("value-{i}");
            assert!(m.contains_key(name.as_str()));
            assert_eq!(m.get(name.as_str()), Some(expected.as_bytes()));
        }
    }

    // Re-insert removed keys and verify full table integrity
    for i in (0..count).step_by(2) {
        let name = format!("X-Custom-Key-{i}");
        let val = format!("reinserted-{i}");
        assert!(!m.insert(name.as_str(), val.as_bytes()).unwrap());
    }
    assert_eq!(m.len(), count);
    assert_eq!(m.iter().count(), count);
    for i in 0..count {
        let name = format!("x-custom-key-{i}");
        let expected = if i % 2 == 0 { format!("reinserted-{i}") } else { format!("value-{i}") };
        assert_eq!(m.get(name.as_str()), Some(expected.as_bytes()));
    }
}

#[test]
fn crlf_and_invalid_input_rejected_without_mutation() {
    let mut m = HeaderMap::new();
    m.insert("Host", "safe.example").unwrap();
    m.insert("X-Safe", "ok").unwrap();

    // Invalid names
    for bad_name in [b"".as_slice(), b"Bad Name", b"Bad:Name", b"Bad\r\nName", b"Bad\nName", b"Bad\0Name", b"Bad\x7fName", b"Bad\x80Name"] {
        assert_eq!(m.insert(bad_name, b"val"), Err(SecureError::MalformedHeaderName));
        assert_eq!(m.append(bad_name, b"val"), Err(SecureError::MalformedHeaderName));
    }

    // Invalid values (CRLF injection, NUL, CTL, DEL) on both new and EXISTING keys
    for bad_val in [b"a\r\nEvil: 1".as_slice(), b"a\nb", b"a\rb", b"a\0b", b"a\x01b", b"a\x1fb", b"a\x7fb"] {
        assert_eq!(m.insert(KnownHeader::Host, bad_val), Err(SecureError::MalformedHeaderValue));
        assert_eq!(m.append(KnownHeader::Host, bad_val), Err(SecureError::MalformedHeaderValue));
        assert_eq!(m.insert("X-Safe", bad_val), Err(SecureError::MalformedHeaderValue));
        assert_eq!(m.append("X-New", bad_val), Err(SecureError::MalformedHeaderValue));
    }

    // Map must be completely unmutated!
    assert_eq!(m.len(), 2);
    assert_eq!(m.get(KnownHeader::Host), Some(b"safe.example".as_slice()));
    assert_eq!(m.get("X-Safe"), Some(b"ok".as_slice()));
    assert!(!m.contains_key("X-New"));

    // HTAB and obs-text (0x80..=0xFF) are allowed by value_control_free
    m.insert("X-Tab", b"a\tb").unwrap();
    m.insert("X-Obs", b"v\x80\xff").unwrap();
    assert_eq!(m.get("x-tab"), Some(b"a\tb".as_slice()));
    assert_eq!(m.get("x-obs"), Some(b"v\x80\xff".as_slice()));
}

#[test]
fn from_headers_reverse_proxy_rewrite_and_encode() {
    let raw = b"GET /api/v1/items HTTP/1.1\r\nHost: edge.example\r\nConnection: keep-alive\r\nX-Client-Id: c42\r\nX-Forwarded-For: 198.51.100.1\r\n\r\n";
    let sp = |needle: &[u8]| -> Span {
        let off = raw.windows(needle.len()).position(|w| w == needle).unwrap();
        Span { off: off as u32, len: needle.len() as u32 }
    };
    let parsed = [
        Header { name: sp(b"Host"), value: sp(b"edge.example") },
        Header { name: sp(b"Connection"), value: sp(b"keep-alive") },
        Header { name: sp(b"X-Client-Id"), value: sp(b"c42") },
        Header { name: sp(b"X-Forwarded-For"), value: sp(b"198.51.100.1") },
    ];

    let mut map = HeaderMap::from_headers(raw, &parsed).unwrap();
    assert_eq!(map.len(), 4);
    assert!(map.remove(KnownHeader::Connection));
    assert!(map.insert("Host", "origin.internal:8080").unwrap());
    map.append(KnownHeader::XForwardedFor, "203.0.113.9").unwrap();

    let cfg = SecureConfig::new();
    let mut map_out = Vec::new();
    let n_map = encode_http1_request_head_map(b"GET", b"/api/v1/items", &map, &cfg, &mut map_out).unwrap();
    assert_eq!(n_map, map_out.len());

    // Compare byte-for-byte with slice encoder
    let slice_pairs: Vec<(&[u8], &[u8])> = map.iter().collect();
    let mut slice_out = Vec::new();
    let n_slice = encode_http1_request_head(b"GET", b"/api/v1/items", &slice_pairs, &cfg, &mut slice_out).unwrap();
    assert_eq!((n_map, &map_out), (n_slice, &slice_out));
    assert_eq!(map_out, b"GET /api/v1/items HTTP/1.1\r\nX-Client-Id: c42\r\nX-Forwarded-For: 198.51.100.1\r\nHost: origin.internal:8080\r\nx-forwarded-for: 203.0.113.9\r\n\r\n");

    // Out-of-bounds span rejected; extend_from_headers is atomic on error
    let oob = [Header { name: Span { off: 0, len: 4 }, value: Span { off: 9999, len: 2 } }];
    assert_eq!(HeaderMap::from_headers(raw, &oob).unwrap_err(), SecureError::Parse(ParseError::Invalid));

    let before_len = map.len();
    let bad_batch = [
        Header { name: sp(b"X-Client-Id"), value: sp(b"c42") },
        Header { name: Span { off: 0, len: 3 }, value: Span { off: 0, len: 28 } }, // contains \r\n
    ];
    assert_eq!(map.extend_from_headers(raw, &bad_batch), Err(SecureError::MalformedHeaderValue));
    assert_eq!(map.len(), before_len);
}

#[test]
fn outbound_http1_response_and_security_parity() {
    let cfg = SecureConfig::new();

    // Multi-value Set-Cookie response encoding (both Vec<u8> and SliceSink)
    let mut resp = HeaderMap::new();
    resp.insert("Content-Type", "application/json").unwrap();
    resp.insert(KnownHeader::ContentLength, "2").unwrap();
    resp.append("Set-Cookie", "a=1; Path=/").unwrap();
    resp.append("Set-Cookie", "b=2; Secure").unwrap();

    let mut out_vec = Vec::new();
    let n = encode_http1_response_head_map(200, &resp, &cfg, &mut out_vec).unwrap();
    assert_eq!(n, out_vec.len());

    let pairs: Vec<(&[u8], &[u8])> = resp.iter().collect();
    let mut ref_vec = Vec::new();
    encode_http1_response_head(200, &pairs, &cfg, &mut ref_vec).unwrap();
    assert_eq!(out_vec, ref_vec);
    assert_eq!(out_vec, b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\ncontent-length: 2\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2; Secure\r\n\r\n");

    // SliceSink too small -> BufferTooSmall
    let mut tiny = [0u8; 8];
    let mut sink = SliceSink::new(&mut tiny);
    assert_eq!(encode_http1_response_head_map(200, &resp, &cfg, &mut sink), Err(Http1EncodeError::BufferTooSmall));

    // Security rejections match slice encoder identically:
    // 1. Missing Host
    let mut no_host = HeaderMap::new();
    no_host.insert("User-Agent", "test").unwrap();
    assert_eq!(encode_http1_request_head_map(b"GET", b"/", &no_host, &cfg, &mut Vec::new()), Err(Http1EncodeError::Security(SecureError::MissingHost)));

    // 2. Duplicate Host (via append)
    let mut dup_host = HeaderMap::new();
    dup_host.append("Host", "a.example").unwrap();
    dup_host.append("Host", "b.example").unwrap();
    assert_eq!(encode_http1_request_head_map(b"GET", b"/", &dup_host, &cfg, &mut Vec::new()), Err(Http1EncodeError::Security(SecureError::DuplicateHost)));

    // 3. Content-Length + Transfer-Encoding smuggling
    let mut cl_te = HeaderMap::new();
    cl_te.insert("Host", "a.example").unwrap();
    cl_te.insert("Content-Length", "5").unwrap();
    cl_te.insert("Transfer-Encoding", "chunked").unwrap();
    assert_eq!(encode_http1_request_head_map(b"POST", b"/", &cl_te, &cfg, &mut Vec::new()), Err(Http1EncodeError::Security(SecureError::ContentLengthAndTransferEncoding)));

    // 4. Underscore in header name rejected under default strict_no_underscores
    let mut us = HeaderMap::new();
    us.insert("Host", "a.example").unwrap();
    us.insert("X_Bad", "1").unwrap();
    assert_eq!(encode_http1_request_head_map(b"GET", b"/", &us, &cfg, &mut Vec::new()), Err(Http1EncodeError::Security(SecureError::UnderscoreInHeaderName)));
    // Allowed when strict_no_underscores is disabled
    let relaxed = cfg.with_strict_no_underscores(false);
    assert!(encode_http1_request_head_map(b"GET", b"/", &us, &relaxed, &mut Vec::new()).is_ok());

    // 5. max_headers limit
    let tight = cfg.with_max_headers(1);
    assert_eq!(encode_http1_request_head_map(b"GET", b"/", &us, &tight, &mut Vec::new()), Err(Http1EncodeError::Security(SecureError::TooLarge)));
}
