//! Wave 25a-1 differential parity tests between `marbhttp-header` and `marbhttp-header-secure`.

use marbhttp_header::span::{parse_request_secure, RequestN, SecureStatus};
use marbhttp_header_secure::{
    binary_http::verify_http1_request_head,
    content_disposition::{parse_content_disposition, ContentDisposition, DispositionError, DispositionType, ExtValue},
    ByteSink, SecureConfig, SliceSink,
};

#[test]
fn uri_host_dns_label_and_length_parity() {
    let l63 = [b'a'; 63];
    let l64 = [b'a'; 64];
    let make_uri = |host: &[u8], tail: &[u8]| {
        let mut v = Vec::with_capacity(8 + host.len() + tail.len());
        v.extend_from_slice(b"https://");
        v.extend_from_slice(host);
        v.extend_from_slice(tail);
        v
    };

    // 253B, 254B, 255B, 256B hostnames across chunk & tail boundaries
    let mut h253 = Vec::new();
    for _ in 0..3 {
        h253.extend_from_slice(&l63);
        h253.push(b'.');
    }
    h253.extend_from_slice(&[b'b'; 61]);
    assert_eq!(h253.len(), 253);

    let mut h254 = h253.clone();
    h254.push(b'c');
    assert_eq!(h254.len(), 254);

    let mut h255 = h254.clone();
    h255.push(b'd');
    assert_eq!(h255.len(), 255);

    let mut h256 = h255.clone();
    h256.push(b'e');
    assert_eq!(h256.len(), 256);

    let mut l63_dot_l63 = Vec::new();
    l63_dot_l63.extend_from_slice(&l63);
    l63_dot_l63.push(b'.');
    l63_dot_l63.extend_from_slice(&l63);

    let mut l64_com = Vec::new();
    l64_com.extend_from_slice(&l64);
    l64_com.extend_from_slice(b".com");

    let mut sub_l64_com = Vec::new();
    sub_l64_com.extend_from_slice(b"sub.");
    sub_l64_com.extend_from_slice(&l64);
    sub_l64_com.extend_from_slice(b".com");

    let mut trail_dot_16 = vec![b'a'; 15];
    trail_dot_16.push(b'.');

    let cases: Vec<Vec<u8>> = vec![
        make_uri(&l63, b"/ok"),
        make_uri(&l64, b"/bad"),
        make_uri(&l64_com, b"/bad"),
        make_uri(&sub_l64_com, b":443/bad"),
        make_uri(&l63_dot_l63, b":8443/ok?x=1"),
        make_uri(&h253, b""),
        make_uri(&h253, b"/tail"),
        make_uri(&h253, b":443/tail"),
        make_uri(&h254, b""),
        make_uri(&h254, b"/tail"),
        make_uri(&h255, b""),
        make_uri(&h255, b"/tail"),
        make_uri(&h256, b""),
        make_uri(&h256, b"/tail"),
        make_uri(&trail_dot_16, b":80/a"),
        make_uri(b"aaaaaaaaaaaaaaaa..com", b"/a"),
        make_uri(b"[2001:db8::1]", b":8443/v6?q=1"),
        b"/origin/path?a=1&b=2".to_vec(),
        b"//double-slash".to_vec(),
        b"*".to_vec(),
        b"example.com:443".to_vec(),
    ];

    for raw in &cases {
        let r_hdr = marbhttp_header::uri::parse_target_bytes(raw);
        let r_sec = marbhttp_header_secure::uri::parse_target_bytes(raw);
        assert_eq!(r_hdr, r_sec, "URI parity mismatch on {:?}", core::str::from_utf8(raw));
    }

    // Explicitly assert 64-byte labels and 256-byte hosts are rejected by both
    assert!(marbhttp_header::uri::parse_target_bytes(&make_uri(&l64_com, b"/bad")).is_err());
    assert!(marbhttp_header::uri::parse_target_bytes(&make_uri(&h256, b"/tail")).is_err());
    assert!(marbhttp_header::uri::parse_target_bytes(&make_uri(&h256, b"")).is_err());
    assert!(marbhttp_header::uri::parse_target_bytes(&make_uri(&l63, b"/ok")).is_ok());
}

#[test]
fn short_custom_method_differential_parity() {
    let mut cfg_any = SecureConfig::default();
    cfg_any.allow_any_method = true;
    let cfg_strict = SecureConfig::default();

    let cases: &[&[u8]] = &[
        b"A / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"A /a HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"AB / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"AB /x?k=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"POST /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
        b"PURGE /cache HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b" / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"   / HTTP/1.1\r\nHost: example.com\r\n\r\n",
    ];

    let mut req = RequestN::<16>::default();
    for &raw in cases {
        let r_sec = verify_http1_request_head(raw, &cfg_any);
        let r_hdr = parse_request_secure(raw, &mut req, &cfg_any);
        assert_eq!(r_sec.is_ok(), r_hdr.is_ok(), "parity mismatch (allow_any_method=true) on {:?}", core::str::from_utf8(raw));
        if let (Ok(os), Ok(SecureStatus::Complete(oh))) = (r_sec, r_hdr) {
            assert_eq!(os.method.as_slice(raw), oh.method.as_slice(raw));
            assert_eq!(os.path.as_slice(raw), oh.path.as_slice(raw));
            assert_eq!(os.consumed, oh.consumed);
        }

        let rs_sec = verify_http1_request_head(raw, &cfg_strict);
        let rs_hdr = parse_request_secure(raw, &mut req, &cfg_strict);
        assert_eq!(rs_sec.is_ok(), rs_hdr.is_ok(), "parity mismatch (allow_any_method=false) on {:?}", core::str::from_utf8(raw));
    }

    // Specifically verify 1-byte and 2-byte custom methods succeed and parse exact method/target
    let raw1 = b"A / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let o1 = verify_http1_request_head(raw1, &cfg_any).unwrap();
    assert_eq!(o1.method.as_slice(raw1), b"A");
    assert_eq!(o1.path.as_slice(raw1), b"/");

    let raw2 = b"AB / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let o2 = verify_http1_request_head(raw2, &cfg_any).unwrap();
    assert_eq!(o2.method.as_slice(raw2), b"AB");
    assert_eq!(o2.path.as_slice(raw2), b"/");
}

#[test]
fn content_disposition_round_trip_and_crlf_injection_guards() {
    // 1. Parsed quoted filename with escapes must NOT double-escape on encode()
    let raw = b"attachment; filename=\"a \\\"quoted\\\" \\\\file.txt\"";
    let parsed = parse_content_disposition(raw).unwrap();
    let mut buf = [0u8; 256];
    let mut sink = SliceSink::new(&mut buf);
    parsed.encode(&mut sink).unwrap();
    assert_eq!(sink.as_slice(), raw);

    let reparsed = parse_content_disposition(sink.as_slice()).unwrap();
    assert_eq!(reparsed, parsed);
    let mut unesc_buf = [0u8; 64];
    let mut unesc = SliceSink::new(&mut unesc_buf);
    reparsed.unescape_filename(&mut unesc).unwrap();
    assert_eq!(unesc.as_slice(), b"a \"quoted\" \\file.txt");

    // 2. Manually constructed unescaped filename (filename_quoted = false) escapes cleanly and round-trips
    let manual = ContentDisposition { kind: DispositionType::Attachment, name: Some(b"up\"load"), filename: Some(b"a \"b\" \\c.txt"), filename_quoted: false, filename_ext: None };
    let mut enc_buf = [0u8; 256];
    let mut enc = SliceSink::new(&mut enc_buf);
    manual.encode(&mut enc).unwrap();
    let p2 = parse_content_disposition(enc.as_slice()).unwrap();
    let mut u2_buf = [0u8; 64];
    let mut u2 = SliceSink::new(&mut u2_buf);
    p2.unescape_filename(&mut u2).unwrap();
    assert_eq!(u2.as_slice(), b"a \"b\" \\c.txt");

    // 3. Control-byte / CRLF / NUL injection rejected atomically across all public fields
    let bad_cases: &[(ContentDisposition<'_>, DispositionError)] = &[
        (ContentDisposition { kind: DispositionType::Other(b"att\r\nX: 1"), name: None, filename: None, filename_quoted: false, filename_ext: None }, DispositionError::ControlChar),
        (ContentDisposition { kind: DispositionType::Other(b"bad type"), name: None, filename: None, filename_quoted: false, filename_ext: None }, DispositionError::InvalidType),
        (ContentDisposition { kind: DispositionType::Attachment, name: Some(b"a\r\nX: 1"), filename: None, filename_quoted: false, filename_ext: None }, DispositionError::ControlChar),
        (ContentDisposition { kind: DispositionType::Attachment, name: None, filename: Some(b"a.txt\r\nSet-Cookie: x=1"), filename_quoted: false, filename_ext: None }, DispositionError::ControlChar),
        (ContentDisposition { kind: DispositionType::Attachment, name: None, filename: Some(b"a\x00.txt"), filename_quoted: false, filename_ext: None }, DispositionError::ControlChar),
        (ContentDisposition { kind: DispositionType::Attachment, name: None, filename: Some(b"a\n.txt"), filename_quoted: true, filename_ext: None }, DispositionError::ControlChar),
        (ContentDisposition { kind: DispositionType::Attachment, name: None, filename: Some(b"unescaped\"quote"), filename_quoted: true, filename_ext: None }, DispositionError::InvalidQuotedString),
        (
            ContentDisposition { kind: DispositionType::Attachment, name: None, filename: None, filename_quoted: false, filename_ext: Some(ExtValue { charset: b"UTF-8\r\n", language: None, value: b"a.txt" }) },
            DispositionError::ControlChar,
        ),
        (
            ContentDisposition { kind: DispositionType::Attachment, name: None, filename: None, filename_quoted: false, filename_ext: Some(ExtValue { charset: b"UTF-8", language: Some(b"en\n"), value: b"a.txt" }) },
            DispositionError::ControlChar,
        ),
        (
            ContentDisposition { kind: DispositionType::Attachment, name: None, filename: None, filename_quoted: false, filename_ext: Some(ExtValue { charset: b"UTF-8", language: None, value: b"a%0D%0Ab.txt" }) },
            DispositionError::ControlChar,
        ),
        (
            ContentDisposition { kind: DispositionType::Attachment, name: None, filename: None, filename_quoted: false, filename_ext: Some(ExtValue { charset: b"UTF-8", language: None, value: b"a%00b.txt" }) },
            DispositionError::ControlChar,
        ),
    ];

    for (cd, expected) in bad_cases {
        let mut out_arr = [0u8; 128];
        let mut out = SliceSink::new(&mut out_arr);
        out.try_extend_from_slice(b"KEEP:").unwrap();
        assert_eq!(cd.encode(&mut out), Err(*expected));
        assert_eq!(out.as_slice(), b"KEEP:", "encode must roll back sink atomically on error");
    }
}
