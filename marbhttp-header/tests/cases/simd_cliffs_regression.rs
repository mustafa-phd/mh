use marbhttp_header::{
    lazy,
    range::{self, ByteRangeSpec, RangeError},
    span::{self, Header, RequestN, Span},
    uri::{self, HostKind, TargetForm},
};

use crate::tiers::{assert_range_simd_vs_scalar, assert_req_simd_vs_scalar, assert_resp_simd_vs_scalar, assert_uri_simd_vs_scalar, with_all_tiers, with_all_tiers_vs_scalar};

fn assert_uri_parity(raw: &[u8]) {
    let span = Span { off: 0, len: raw.len() as u32 };
    for allow_browser in [false, true] {
        let got = assert_uri_simd_vs_scalar("uri_parity", raw, span, allow_browser);
        if !allow_browser {
            let got_bytes = with_all_tiers_vs_scalar("uri_bytes_parity", || uri::parse_target_bytes(raw), || marbhttp_header_secure::uri::parse_target_bytes(raw));
            assert_eq!(got_bytes, got, "parse_target_bytes mismatch for {:?}", String::from_utf8_lossy(raw));
        }
    }
}

#[test]
fn uri_percent_encoding_origin_and_absolute_all_boundaries() {
    // Origin-form percent-encoded paths and queries across <8B, 8..16B, 16..=32B, and >32B SIMD boundaries.
    let cases: &[&[u8]] = &[
        b"/%20",
        b"/a%20b",
        b"/%2f%3F",
        b"/a%20b?x=%26",
        b"/hello%20world",
        b"/hello%20world?q=%20%21",
        b"/0123456789abc%20def0123456789ab",
        b"/0123456789abcdef0123456789abcd%20",
        b"/0123456789abcdef0123456789abcdef%20tail?k=v%3D1&b=%7e",
        b"/very/long/path/with/multiple/%20/percent/%2F/encoded/%00/segments/spanning/many/avx2/vectors?query=%20value%26more=%2B1",
        // Invalid percent-encoding edge cases (must be rejected identically across all tiers)
        b"/%",
        b"/%2",
        b"/%GG",
        b"/%%20",
        b"/%2%20",
        b"/0123456789abcdef0123456789abcd%",
        b"/0123456789abcdef0123456789abcd%2",
        b"/0123456789abcdef0123456789abcd%2Z",
        b"/0123456789abcdef0123456789abcdef%",
        b"/0123456789abcdef0123456789abcdef%2",
        b"/0123456789abcdef0123456789abcdef%%20",
        // Fragment and browser-target chars mixed with percent-encoding
        b"/a%20b#frag",
        b"/0123456789abcdef%20[0]?q=1",
        b"/0123456789abcdef0123456789abcdef%20{id}",
    ];
    for &c in cases {
        assert_uri_parity(c);
    }

    // Sweep `%20` placement across every offset in a 70-byte origin-form URI (covering 16B/32B/64B boundaries).
    for pos in 1..67 {
        let mut u = vec![b'a'; 70];
        u[0] = b'/';
        u[pos] = b'%';
        u[pos + 1] = b'2';
        u[pos + 2] = b'0';
        assert_uri_parity(&u);
        // Also place a query '?' before or after `%20` when room permits.
        if pos > 4 {
            let mut uq = u.clone();
            uq[pos - 2] = b'?';
            assert_uri_parity(&uq);
        }
    }
}

#[test]
fn uri_short_and_long_host_absolute_and_ports() {
    let cases: &[&[u8]] = &[
        // Short (<32B) absolute URIs
        b"http://a",
        b"http://a/",
        b"http://a.io/",
        b"https://a.io",
        b"http://example.com/",
        b"https://example.com/a",
        b"http://example.com:80/",
        b"http://example.com:80",
        b"https://example.com:443/v1",
        b"https://example.com:443",
        b"http://example.com:80?a=1",
        b"https://example.com?a=1&b=%20",
        b"http://example.com:/a",
        b"http://example.com:",
        b"http://[::1]:80/a",
        b"https://[::1]:443",
        b"http://127.0.0.1:80/a",
        b"HTTP://EXAMPLE.COM:80/a%20b",
        b"HTTPS://EXAMPLE.COM:443/a%20b",
        // Standard ports (1..=5 digits) with and without trailing slash / query, >=32B
        b"http://example.com:1/path/to/resource",
        b"http://example.com:80/path/to/resource/here",
        b"https://example.com:443/path/to/resource/here",
        b"https://example.com:8443/path/to/resource/here",
        b"https://example.com:65535/path/to/resource/here",
        b"https://example.com:65536/path/to/resource/here",
        b"https://example.com:999999/path/to/resource/here",
        b"https://example.com:80a/path/to/resource/here",
        // Long (>24B, >32B, >64B) hostnames + >32B paths with and without %20
        b"https://api-us-east-1.prod.example.com/v1/users",
        b"https://api-us-east-1.prod.example.com:443/v1/users?filter=%20active&page=2",
        b"https://sub1.sub2.sub3.sub4.sub5.prod.internal.example.com:80/very/long/path/segment/exceeding/thirty/two/bytes/%20/end?k=v%201",
        b"https://a2345678901234567890123456789012.example.com",
        b"https://a2345678901234567890123456789012.example.com:443",
        b"https://[2001:db8::1]:443/very/long/path/segment/exceeding/thirty/two/bytes/%20/end",
        // Invalid host / scheme edge cases
        b"http://",
        b"https://",
        b"http://.example.com/a",
        b"http://example.com./a",
        b"http://example..com/a",
        b"http://a2345678901234567890123456789012..example.com/a",
        b"https://sub.12345/a/very/long/path/over/32/bytes/here",
    ];
    for &c in cases {
        assert_uri_parity(c);
    }

    // DNS label boundary: 63B label valid, 64B label invalid; 255B host valid, 256B host invalid.
    let mut lbl63 = b"https://".to_vec();
    lbl63.extend(core::iter::repeat_n(b'a', 63));
    lbl63.extend_from_slice(b".example.com:443/ok");
    assert_uri_parity(&lbl63);
    let parsed63 = uri::parse_target_bytes(&lbl63).expect("63B DNS label should be valid");
    assert_eq!(parsed63.form(), TargetForm::Absolute);
    assert_eq!(parsed63.authority().map(|a| (a.kind(), a.port())), Some((HostKind::RegName, Some(443))));

    let mut lbl64 = b"https://".to_vec();
    lbl64.extend(core::iter::repeat_n(b'a', 64));
    lbl64.extend_from_slice(b".example.com:443/bad");
    assert_uri_parity(&lbl64);
    assert_eq!(uri::parse_target_bytes(&lbl64), Err(span::SecureError::MalformedRequestTarget));

    // 255B host (4 labels of 63 + 3 dots = 255B) vs 256B host.
    let mut host255 = b"https://".to_vec();
    for i in 0..4 {
        if i > 0 {
            host255.push(b'.');
        }
        host255.extend(core::iter::repeat_n(b'a', 63));
    }
    assert_eq!(host255.len() - 8, 255);
    let mut host255_path = host255.clone();
    host255_path.extend_from_slice(b":80/ok");
    assert_uri_parity(&host255);
    assert_uri_parity(&host255_path);
    assert!(uri::parse_target_bytes(&host255_path).is_ok());

    let mut host256 = b"https://".to_vec();
    for i in 0..4 {
        if i > 0 {
            host256.push(b'.');
        }
        host256.extend(core::iter::repeat_n(b'a', 62));
    }
    host256.extend_from_slice(b".aaaa"); // 4*62 + 3 + 5 = 256B
    assert_eq!(host256.len() - 8, 256);
    host256.extend_from_slice(b"/bad");
    assert_uri_parity(&host256);
    assert_eq!(uri::parse_target_bytes(&host256), Err(span::SecureError::MalformedRequestTarget));
}

fn assert_range_parity(input: &[u8]) {
    let into_res = assert_range_simd_vs_scalar("range_into", input, 64);
    let iter_res: Result<Vec<ByteRangeSpec>, RangeError> = range::parse_range_header(input).and_then(|it| it.collect());
    assert_eq!(into_res, iter_res, "parse_byte_ranges_into vs parse_range_header mismatch for {:?}", String::from_utf8_lossy(input));

    // Also verify small output capacity produces TooManyRanges consistently when valid.
    if let Ok(ref specs) = into_res
        && specs.len() > 1
    {
        let cap = specs.len() - 1;
        let err = assert_range_simd_vs_scalar("range_too_many", input, cap);
        assert_eq!(err, Err(RangeError::TooManyRanges), "expected TooManyRanges for {:?}", String::from_utf8_lossy(input));
    }
}

#[test]
fn range_wide_digits_open_suffix_short_and_ows() {
    let valid_cases: &[(&[u8], &[ByteRangeSpec])] = &[
        // Short (<20B) single ranges
        (b"bytes=0-499", &[ByteRangeSpec::FromTo(0, 499)]),
        (b"bytes=0-1048575", &[ByteRangeSpec::FromTo(0, 1_048_575)]),
        (b"bytes=500-", &[ByteRangeSpec::From(500)]),
        (b"bytes=-500", &[ByteRangeSpec::Suffix(500)]),
        (b"bytes=1048576-", &[ByteRangeSpec::From(1_048_576)]),
        (b"bytes=-1048576", &[ByteRangeSpec::Suffix(1_048_576)]),
        // 16..=38B single-chunk AVX2/SSE2 ranges with 5+ digits, open, suffix, and OWS
        (b"bytes=0-10485759", &[ByteRangeSpec::FromTo(0, 10_485_759)]),
        (b"bytes=100000-200000, 300000-400000", &[ByteRangeSpec::FromTo(100_000, 200_000), ByteRangeSpec::FromTo(300_000, 400_000)]),
        (b"bytes=1000000000-2000000000, -999999", &[ByteRangeSpec::FromTo(1_000_000_000, 2_000_000_000), ByteRangeSpec::Suffix(999_999)]),
        (b"bytes=0-100,  200-300,\t400-500", &[ByteRangeSpec::FromTo(0, 100), ByteRangeSpec::FromTo(200, 300), ByteRangeSpec::FromTo(400, 500)]),
        (b"bytes=\t 0-499 \t", &[ByteRangeSpec::FromTo(0, 499)]),
        (b"bytes=0-499 , \t 500-999 , 1000-", &[ByteRangeSpec::FromTo(0, 499), ByteRangeSpec::FromTo(500, 999), ByteRangeSpec::From(1000)]),
        (b"bytes=0-499,  500-999,\t1000-1499,  1500-", &[ByteRangeSpec::FromTo(0, 499), ByteRangeSpec::FromTo(500, 999), ByteRangeSpec::FromTo(1000, 1499), ByteRangeSpec::From(1500)]),
        // >38B multi-chunk AVX2/SSE2 ranges with 5+ digits, open, suffix, and OWS
        (
            b"bytes=100000-199999,  200000-299999,\t300000-399999 , 400000-499999, \t 500000-, -65536  ",
            &[
                ByteRangeSpec::FromTo(100_000, 199_999),
                ByteRangeSpec::FromTo(200_000, 299_999),
                ByteRangeSpec::FromTo(300_000, 399_999),
                ByteRangeSpec::FromTo(400_000, 499_999),
                ByteRangeSpec::From(500_000),
                ByteRangeSpec::Suffix(65_536),
            ],
        ),
        // 18-digit, 19-digit, and u64::MAX boundary values
        (b"bytes=0-999999999999999999", &[ByteRangeSpec::FromTo(0, 999_999_999_999_999_999)]),
        (b"bytes=0-18446744073709551615", &[ByteRangeSpec::FromTo(0, u64::MAX)]),
        (b"bytes=18446744073709551615-", &[ByteRangeSpec::From(u64::MAX)]),
        (b"bytes=-18446744073709551615", &[ByteRangeSpec::Suffix(u64::MAX)]),
    ];
    for &(input, expected) in valid_cases {
        assert_range_parity(input);
        let mut out = [ByteRangeSpec::From(0); 16];
        let n = range::parse_byte_ranges_into(input, &mut out).expect("valid range should parse");
        assert_eq!(&out[..n], expected, "parsed specs mismatch for {:?}", String::from_utf8_lossy(input));
    }

    let invalid_cases: &[(&[u8], RangeError)] = &[
        (b"bytes=   ", RangeError::Empty),
        (b"bytes=0 -100", RangeError::InvalidSyntax),
        (b"bytes=0- 100", RangeError::InvalidSyntax),
        (b"bytes=0 1-100", RangeError::InvalidSyntax),
        (b"bytes=- 100", RangeError::InvalidSyntax),
        (b"bytes=0-100,   ", RangeError::InvalidSyntax),
        (b"bytes=0-100, , 200-300", RangeError::InvalidSyntax),
        (b"bytes=0-100, 0 - 200, 300-400", RangeError::InvalidSyntax),
        (b"bytes=200-100, 300-400", RangeError::InvalidBounds),
        (b"bytes=0-18446744073709551616", RangeError::Overflow),
        (b"bytes=100000-200000, 300000-400000, 500000 -600000", RangeError::InvalidSyntax),
    ];
    for &(input, expected_err) in invalid_cases {
        assert_range_parity(input);
        let mut out = [ByteRangeSpec::From(0); 16];
        let err = range::parse_byte_ranges_into(input, &mut out).unwrap_err();
        assert_eq!(err, expected_err, "error mismatch for {:?}", String::from_utf8_lossy(input));
    }
}

#[test]
fn header_block_bailout_resumption_preserves_headers_and_index() {
    // Each request starts with several standard headers (parsed by the AVX2 CTL-mask fast loop,
    // populating both `out` and `HeaderIndex`), followed by a header that triggers bailout
    // (long >32B name, no space after `:`, double space after `:`, trailing space, HTAB in value,
    // or >128B zero-CTL value), followed by more known headers.
    let long_value = "v".repeat(200);
    let requests: Vec<Vec<u8>> = vec![
        // Bailout on >32B header name mid-block, with known headers before and after
        b"GET /test HTTP/1.1\r\n\
          Host: example.com\r\n\
          Content-Length: 42\r\n\
          User-Agent: marbhttp-test/1.0\r\n\
          X-Very-Long-Header-Name-Exceeding-Thirty-Two-Bytes: ok\r\n\
          Connection: keep-alive\r\n\
          Accept-Encoding: gzip\r\n\r\n"
            .to_vec(),
        // Bailout on missing space after ':' (valid RFC 9110)
        b"GET /test HTTP/1.1\r\n\
          Host: example.com\r\n\
          Authorization: Bearer tok\r\n\
          X-Tight:no-space\r\n\
          Content-Type: application/json\r\n\
          Cookie: a=1\r\n\r\n"
            .to_vec(),
        // Bailout on double space after ':' and trailing space (valid RFC 9110 OWS)
        b"GET /test HTTP/1.1\r\n\
          Host: example.com\r\n\
          X-Pad:  leading-and-trailing  \r\n\
          Transfer-Encoding: chunked\r\n\r\n"
            .to_vec(),
        // Bailout on HTAB in header value (CTL < 32, valid RFC 9110 VCHAR/HTAB)
        b"GET /test HTTP/1.1\r\n\
          Host: example.com\r\n\
          Content-Length: 10\r\n\
          X-Tab: left\tright\r\n\
          Origin: https://example.com\r\n\r\n"
            .to_vec(),
        // Exercise 128-byte zero-CTL fast-skip inside parse_header_block_avx2_ctl_fast
        format!(
            "GET /skip HTTP/1.1\r\n\
             Host: example.com\r\n\
             X-Long-No-Ctl: {long_value}\r\n\
             Content-Length: 99\r\n\
             X-After-Skip:  padded\r\n\
             Connection: close\r\n\r\n"
        )
        .into_bytes(),
    ];

    for raw in &requests {
        let _ = assert_req_simd_vs_scalar::<32>("header_block_bailout_scalar", raw);
        let mut req_ref = RequestN::<32>::default();
        let ref_end = span::parse_request(raw, &mut req_ref).expect("reference parse_request should succeed");
        let (head, lazy_end) = lazy::parse_head(raw).expect("lazy::parse_head should succeed");
        assert_eq!(ref_end, lazy_end);

        let expected_idx = lazy::build_header_index(raw, &head);
        let (got_idx, got_hdrs) = with_all_tiers("header_block_bailout", || {
            let mut out = [Header::default(); 32];
            let (idx, hdrs) = lazy::index_headers(raw, &head, &mut out).expect("index_headers should succeed");
            (idx, hdrs.to_vec())
        });

        assert_eq!(got_hdrs.as_slice(), req_ref.headers_slice(), "headers mismatch for {:?}", String::from_utf8_lossy(raw));
        assert_eq!(got_idx, expected_idx, "HeaderIndex mismatch after bailout resumption for {:?}", String::from_utf8_lossy(raw));

        // Verify TooManyHeaders when capacity is smaller than header count and bailout occurs before/after capacity.
        let small_cap = req_ref.count - 1;
        let err = with_all_tiers("header_block_too_many", || {
            let mut out = [Header::default(); 32];
            let mut idx = marbhttp_header::HeaderIndex::empty();
            let res = lazy::index_headers_into(raw, &head, &mut out[..small_cap], &mut idx).map(|h| h.len());
            (res, idx)
        });
        assert_eq!(err.0, Err(span::Error::TooManyHeaders));
        assert_eq!(err.1, marbhttp_header::HeaderIndex::empty(), "HeaderIndex must be cleared on error");
    }
}

#[test]
fn uri_abs_http_31_to_42_trailing_dot_and_edge_endings_no_oob() {
    for scheme in [b"http://".as_slice(), b"https://".as_slice()] {
        for total_len in 31usize..=42 {
            let host_len = total_len - scheme.len();
            // Trailing dot at exact buffer end (exercises 32..=40B AVX2 `avail0 == rem_auth` boundary).
            let mut trailing_dot = Vec::with_capacity(total_len);
            trailing_dot.extend_from_slice(scheme);
            trailing_dot.extend(core::iter::repeat_n(b'a', host_len - 1));
            trailing_dot.push(b'.');
            let trailing_dot: Box<[u8]> = trailing_dot.into_boxed_slice();
            assert_eq!(trailing_dot.len(), total_len);
            assert_uri_parity(&trailing_dot);

            // Multi-label host ending with trailing dot at exact buffer end.
            let mut multi_trailing_dot = Vec::with_capacity(total_len);
            multi_trailing_dot.extend_from_slice(scheme);
            multi_trailing_dot.extend_from_slice(b"sub.");
            multi_trailing_dot.extend(core::iter::repeat_n(b'b', host_len - 5));
            multi_trailing_dot.push(b'.');
            let multi_trailing_dot: Box<[u8]> = multi_trailing_dot.into_boxed_slice();
            assert_eq!(multi_trailing_dot.len(), total_len);
            assert_uri_parity(&multi_trailing_dot);

            // Double dot at buffer end.
            let mut double_dot = Vec::with_capacity(total_len);
            double_dot.extend_from_slice(scheme);
            double_dot.extend(core::iter::repeat_n(b'a', host_len - 2));
            double_dot.extend_from_slice(b"..");
            let double_dot: Box<[u8]> = double_dot.into_boxed_slice();
            assert_uri_parity(&double_dot);

            // Normal valid domain of exact total_len (with no path).
            let mut valid_host = Vec::with_capacity(total_len);
            valid_host.extend_from_slice(scheme);
            valid_host.extend(core::iter::repeat_n(b'a', host_len - 4));
            valid_host.extend_from_slice(b".com");
            let valid_host: Box<[u8]> = valid_host.into_boxed_slice();
            assert_eq!(valid_host.len(), total_len);
            assert_uri_parity(&valid_host);
            assert!(uri::parse_target_bytes(&valid_host).is_ok());

            // Numeric final label (exercises last-label digit check across AVX2 and scalar).
            let mut num_tld = Vec::with_capacity(total_len);
            num_tld.extend_from_slice(scheme);
            num_tld.extend(core::iter::repeat_n(b'a', host_len - 4));
            num_tld.extend_from_slice(b".123");
            let num_tld: Box<[u8]> = num_tld.into_boxed_slice();
            assert_uri_parity(&num_tld);

            // Edge endings with trailing dot before delimiter (`nh0 != 0` branch): `/`, `:80`, `?a=1`.
            for suffix in [b"./".as_slice(), b".:80".as_slice(), b".?a=1".as_slice()] {
                let mut edge = Vec::with_capacity(total_len);
                edge.extend_from_slice(scheme);
                edge.extend(core::iter::repeat_n(b'a', host_len - suffix.len()));
                edge.extend_from_slice(suffix);
                let edge: Box<[u8]> = edge.into_boxed_slice();
                assert_eq!(edge.len(), total_len);
                assert_uri_parity(&edge);
            }
        }
    }
}

#[test]
fn header_names_16_to_32_boundaries_and_bailouts() {
    use crate::tiers::with_all_tiers;
    use marbhttp_header::span::{self, Error as SpanError, ParseError, Request, SecureError, SecureStatus};

    for name_len in [15usize, 16, 17, 24, 30, 31, 32, 33, 48] {
        let name = format!("X-{}", "a".repeat(name_len - 2));
        assert_eq!(name.len(), name_len);
        let req2 = format!("GET /b HTTP/1.1\r\nHost: a.co\r\n{name}: v1\r\n\r\n").into_bytes();
        let req3 = format!("GET /b HTTP/1.1\r\nHost: a.co\r\n{name}: v1\r\nAccept: */*\r\n\r\n").into_bytes();
        let req_wide = format!("GET /wide HTTP/1.1\r\nHost: api.example.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\n{name}: val-tail\r\nConnection: keep-alive\r\n\r\n").into_bytes();

        for raw in [&req2, &req3, &req_wide] {
            let _ = assert_req_simd_vs_scalar::<64>(&format!("hdr_name_len_{name_len}_scalar"), raw);
        }
        with_all_tiers(&format!("hdr_name_len_{name_len}"), || {
            for (raw, expected_count) in [(&req2, 2usize), (&req3, 3usize), (&req_wide, 4usize)] {
                let mut r_plain = Request::default();
                assert_eq!(span::parse_request(raw, &mut r_plain), Ok(raw.len()));
                assert_eq!(r_plain.count, expected_count);
                assert!(r_plain.get_header(raw, name.as_bytes()).is_some());

                let mut r_sec = Request::default();
                let s = span::parse_request_secure_default(raw, &mut r_sec).expect("secure ok");
                let SecureStatus::Complete(out) = s else { panic!("expected complete") };
                assert_eq!((out.consumed, r_sec.count), (raw.len(), expected_count));
                assert_eq!(r_sec.get_header(raw, name.as_bytes()), r_plain.get_header(raw, name.as_bytes()));
            }
            name_len
        });
    }

    // Invalid byte in a 20B header name must be rejected on both plain and secure paths.
    let bad_name_req = b"GET /b HTTP/1.1\r\nHost: a.co\r\nX-Header-Bad Name20: v\r\n\r\n";
    let _ = assert_req_simd_vs_scalar::<64>("hdr_name_20_invalid_scalar", bad_name_req);
    with_all_tiers("hdr_name_20_invalid_space", || {
        assert_eq!(span::parse_request(bad_name_req, &mut Request::default()), Err(SpanError::Invalid));
        assert_eq!(span::parse_request_secure_default(bad_name_req, &mut Request::default()), Err(SecureError::Parse(ParseError::Invalid)));
    });
}

#[test]
fn numeric_host_port_on_short_and_med_secure_paths() {
    use crate::tiers::with_all_tiers;
    use marbhttp_header::span::{self, Request, SecureError, SecureStatus};

    let valid: &[(&[u8], usize)] = &[
        (b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n", 1),
        (b"GET /a HTTP/1.1\r\nHost: 10.0.0.1:443\r\nAccept: */*\r\n\r\n", 2),
        (b"GET /a HTTP/1.1\r\nHost: example.com:65535\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n", 3),
        (b"GET /a HTTP/1.1\r\nHost: example.com:0\r\nAccept: */*\r\n\r\n", 2),
        (b"GET /a HTTP/1.1\r\nHost: example.com:\r\nAccept: */*\r\nConnection: close\r\n\r\n", 3),
    ];
    let invalid: &[(&[u8], SecureError)] = &[
        (b"GET / HTTP/1.1\r\nHost: 127.0.0.1:65536\r\n\r\n", SecureError::MalformedHost),
        (b"GET /a HTTP/1.1\r\nHost: example.com:abc\r\nAccept: */*\r\n\r\n", SecureError::MalformedHost),
        (b"GET /a HTTP/1.1\r\nHost: example.com:80:80\r\nAccept: */*\r\nConnection: close\r\n\r\n", SecureError::MalformedHost),
        (b"GET /a HTTP/1.1\r\nHost: 999.0.0.1:80\r\nAccept: */*\r\n\r\n", SecureError::MalformedHost),
    ];
    for &(raw, _) in valid {
        let _ = assert_req_simd_vs_scalar::<64>("numeric_host_valid_scalar", raw);
    }
    for &(raw, _) in invalid {
        let _ = assert_req_simd_vs_scalar::<64>("numeric_host_invalid_scalar", raw);
    }
    with_all_tiers("numeric_host_port_short_med", || {
        for &(raw, expected_cnt) in valid {
            let mut req = Request::default();
            let SecureStatus::Complete(out) = span::parse_request_secure_default(raw, &mut req).expect("valid host:port") else { panic!("expected complete") };
            assert_eq!((out.consumed, req.count), (raw.len(), expected_cnt));
        }
        for &(raw, expected_err) in invalid {
            let mut req = Request::default();
            assert_eq!(span::parse_request_secure_default(raw, &mut req), Err(expected_err));
        }
    });
}

#[test]
fn tiny_1hdr_secure_responses_32_to_76_and_bailouts() {
    use crate::tiers::with_all_tiers;
    use marbhttp_header::span::{self, ParseError, Response, SecureError, SecureResponseStatus};

    let valid: &[(&[u8], u16, Option<u64>, bool)] = &[
        (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", 200, Some(5), false),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 1234567890\r\n\r\n", 200, Some(1234567890), false),
        (b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", 200, None, true),
        (b"HTTP/1.1 204 No Content\r\nX-Req-Id: abcdef0123456789\r\n\r\n", 204, None, false),
        (b"HTTP/1.1 200 OK\r\nX-Long-Header-Name-Exactly-31BB: ok\r\n\r\n", 200, None, false),
        (b"HTTP/1.1 200 OK\r\nX-Long-Header-Name-Over-32-Bytes-Bail: ok\r\n\r\n", 200, None, false),
    ];
    let invalid: &[(&[u8], SecureError)] = &[
        (b"HTTP/1.1 20a OK\r\nContent-Length: 0\r\n\r\n", SecureError::Parse(ParseError::Invalid)),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 12x\r\n\r\n", SecureError::MalformedContentLength),
        (b"HTTP/1.1 200 OK\r\nX-Ctl: bad\x01val\r\n\r\n", SecureError::Parse(ParseError::Invalid)),
    ];
    for &(raw, _, _, _) in valid {
        let _ = assert_resp_simd_vs_scalar::<64>("tiny_1hdr_resp_valid_scalar", raw);
    }
    for &(raw, _) in invalid {
        let _ = assert_resp_simd_vs_scalar::<64>("tiny_1hdr_resp_invalid_scalar", raw);
    }
    with_all_tiers("tiny_1hdr_secure_responses", || {
        for &(raw, code, cl, close) in valid {
            assert!((32..=76).contains(&raw.len()), "len={}", raw.len());
            let mut resp = Response::default();
            let SecureResponseStatus::Complete(out) = span::parse_response_secure_default(raw, &mut resp).expect("valid resp") else { panic!("expected complete") };
            assert_eq!((out.consumed, resp.code, out.content_length, out.connection.has_close()), (raw.len(), code, cl, close));
        }
        for &(raw, expected_err) in invalid {
            let mut resp = Response::default();
            assert_eq!(span::parse_response_secure_default(raw, &mut resp), Err(expected_err));
        }
    });
}

#[test]
fn uri_abs_http_ipv4_ipv6_and_long_host_boundaries() {
    use crate::tiers::with_all_tiers;
    use marbhttp_header::span::SecureError;
    use marbhttp_header::uri::{self, HostKind, TargetForm};

    let valid: &[(&[u8], HostKind, Option<u16>)] = &[
        (b"http://192.168.1.1:8080/api/v1?x=1", HostKind::Ipv4, Some(8080)),
        (b"http://255.255.255.255/b?k=v", HostKind::Ipv4, None),
        (b"http://[::1]:8080/v1", HostKind::Ipv6, Some(8080)),
        (b"https://[2001:db8:85a3:0000:0000:8a2e:0370:7334]:443/long/path?k=v", HostKind::Ipv6, Some(443)),
        (b"https://very-long-subdomain-exceeding-32-bytes.example.com:8443/ok", HostKind::RegName, Some(8443)),
    ];
    let invalid: &[&[u8]] = &[b"http://[2001::db8::1]/bad", b"http://[12345::1]/bad", b"http://[::1]:65536/bad", b"http://999.1.1.1:80/bad"];
    for &(raw, _, _) in valid {
        assert_uri_parity(raw);
    }
    for &raw in invalid {
        assert_uri_parity(raw);
    }
    with_all_tiers("uri_abs_http_ipv4_ipv6_long", || {
        for &(raw, kind, port) in valid {
            let p = uri::parse_target_bytes(raw).expect("valid abs uri");
            assert_eq!(p.form(), TargetForm::Absolute);
            let auth = p.authority().expect("authority");
            assert_eq!((auth.kind(), auth.port()), (kind, port));
        }
        for &raw in invalid {
            assert_eq!(uri::parse_target_bytes(raw), Err(SecureError::MalformedRequestTarget));
        }
    });
}
