use marbhttp_header::{
    range::{self, ByteRangeSpec, RangeError, ResolvedByteRange},
    span::{self, diagnostic, Header, ParseCursor, RequestHead, RequestN, SecureError, Span},
    uri::{self, HostKind, NormalizedPath, PathNormError, TargetForm},
    Request as CompatRequest, Status as CompatStatus, EMPTY_HEADER,
};

#[path = "common/tiers.rs"]
mod tiers;
use tiers::with_all_tiers;

const SENTINEL_HDR: Header = Header { name: Span { off: 0xDEAD_BEEF, len: 0x1234 }, value: Span { off: 0xCAFE_BABE, len: 0x5678 } };

fn assert_avx2_scalar_parity<const N: usize>(raw: &[u8]) {
    let mut req_native = RequestN::<N> { count: N, headers: [SENTINEL_HDR; N], ..Default::default() };
    let res_native = span::parse_request(raw, &mut req_native);

    let mut head_wh = RequestHead::default();
    let mut hdrs_wh = [SENTINEL_HDR; N];
    let res_wh = span::parse_request_with_headers(raw, &mut head_wh, &mut hdrs_wh);

    assert_eq!(res_native, res_wh, "parse_request vs parse_request_with_headers mismatch for N={N}, raw={:?}", String::from_utf8_lossy(raw));

    // Force pure scalar resumable path via a 1-byte split when input is non-empty.
    let mut req_scalar = RequestN::<N>::default();
    let mut cur = ParseCursor::new();
    let res_scalar = if raw.len() > 1 {
        match span::parse_request_resume(&raw[..1], &mut req_scalar, &mut cur) {
            Err(span::Error::Incomplete) => span::parse_request_resume(raw, &mut req_scalar, &mut cur),
            other => other,
        }
    } else {
        span::parse_request_resume(raw, &mut req_scalar, &mut cur)
    };
    assert_eq!(res_native, res_scalar, "parse_request vs scalar resume mismatch for N={N}, raw={:?}", String::from_utf8_lossy(raw));

    // Cross-check against pure scalar diagnostic parser.
    let diag = diagnostic::diagnose_request_with_cap(raw, N);
    match res_native {
        Ok(n) => {
            assert_eq!(diag, None, "diagnose_request unexpectedly failed for valid input raw={:?}", String::from_utf8_lossy(raw));
            assert_eq!((req_native.method, req_native.path, req_native.version, req_native.count), (head_wh.method, head_wh.path, head_wh.version, head_wh.count));
            assert_eq!((req_native.method, req_native.path, req_native.version, req_native.count), (req_scalar.method, req_scalar.path, req_scalar.version, req_scalar.count));
            assert_eq!(req_native.headers_slice(), &hdrs_wh[..head_wh.count]);
            assert_eq!(req_native.headers_slice(), req_scalar.headers_slice());
            for slot in &req_native.headers[req_native.count..] {
                assert_eq!(*slot, Header::default(), "stale tail header not cleared after parse_request for N={N}, raw={:?}", String::from_utf8_lossy(raw));
            }
            // Cross-check compat Request::parse on valid requests.
            let mut compat_hdrs = [EMPTY_HEADER; N];
            let mut compat_req = CompatRequest::new(&mut compat_hdrs);
            assert_eq!(compat_req.parse(raw), Ok(CompatStatus::Complete(n)));
            assert_eq!(compat_req.method.map(str::as_bytes), Some(req_native.method_slice(raw)));
            assert_eq!(compat_req.path.map(str::as_bytes), Some(req_native.path_slice(raw)));
            assert_eq!(compat_req.version, Some(req_native.version));
            assert_eq!(compat_req.headers.len(), req_native.count);
            for (i, ch) in compat_req.headers.iter().enumerate() {
                assert_eq!((ch.name.as_bytes(), ch.value), req_native.header_slice(raw, i));
            }
        }
        Err(span::Error::Incomplete) => {
            assert_eq!(diag, None, "diagnose_request unexpectedly reported invalid on incomplete input raw={:?}", String::from_utf8_lossy(raw));
            assert_eq!(req_native.count, 0);
            for slot in &req_native.headers {
                assert_eq!(*slot, Header::default(), "stale header leaked on Incomplete for N={N}");
            }
        }
        Err(span::Error::TooManyHeaders) => {
            assert_eq!(diag.map(|d| d.kind), Some(diagnostic::SyntaxErrorKind::TooManyHeaders), "diagnose_request kind mismatch for TooManyHeaders raw={:?}", String::from_utf8_lossy(raw));
            assert_eq!(req_native.count, 0);
            for slot in &req_native.headers {
                assert_eq!(*slot, Header::default(), "stale header leaked on TooManyHeaders for N={N}");
            }
        }
        Err(span::Error::Invalid) => {
            assert!(diag.is_some(), "diagnose_request missed Invalid error for raw={:?}", String::from_utf8_lossy(raw));
            assert_eq!(req_native.count, 0);
            for slot in &req_native.headers {
                assert_eq!(*slot, Header::default(), "stale header leaked on Invalid for N={N}");
            }
        }
        Err(_) => unreachable!("unexpected error variant"),
    }
}

fn build_req_with_rem(prefix: &[u8], hdr_body: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(prefix.len() + hdr_body.len() + tail.len());
    v.extend_from_slice(prefix);
    v.extend_from_slice(hdr_body);
    v.extend_from_slice(tail);
    v
}

#[test]
fn avx2_native_rem_boundaries_0_to_132_single_and_multi_header() {
    with_all_tiers("avx2_native_rem_boundaries", || {
        // Use a 32B request line so total >= 32 even when rem == 0..=10, plus a 17B request line.
        let prefixes: [&[u8]; 3] = [b"GET /p HTTP/1.1\r\n", b"GET /0123456789abcdef HTTP/1.1\r\n", b"GET /p HTTP/1.0\r\n"];

        for prefix in prefixes {
            // rem = 0..=10 (empty, incomplete, bare CRLF, minimal non-Host header)
            assert_avx2_scalar_parity::<48>(prefix);
            assert_avx2_scalar_parity::<48>(&build_req_with_rem(prefix, b"\r", b""));
            assert_avx2_scalar_parity::<48>(&build_req_with_rem(prefix, b"\r\n", b""));
            assert_avx2_scalar_parity::<0>(&build_req_with_rem(prefix, b"\r\n", b""));
            assert_avx2_scalar_parity::<48>(&build_req_with_rem(prefix, b"A: 1\r\n\r\n", b""));
            assert_avx2_scalar_parity::<48>(&build_req_with_rem(prefix, b"Host: a\r\n\r\n", b""));

            // 1-header Host: <val>\r\n\r\n for EVERY rem in 11..=132 (covers rem=11, 31, 32, 33, 63, 64, 65, 67, 68, 96, 97, 127, 128, 129)
            for rem in 11usize..=132 {
                let vlen = rem - 10; // "Host: " (6) + val + "\r\n\r\n" (4)
                let mut hdr = b"Host: ".to_vec();
                hdr.extend(core::iter::repeat_n(b'a', vlen));
                hdr.extend_from_slice(b"\r\n\r\n");
                assert_eq!(hdr.len(), rem);
                let raw = build_req_with_rem(prefix, &hdr, b"");
                assert_avx2_scalar_parity::<48>(&raw);
                if matches!(rem, 11 | 31 | 32 | 33 | 63 | 64 | 65 | 67 | 68 | 96 | 97 | 127 | 128 | 129) {
                    assert_avx2_scalar_parity::<0>(&raw);
                    assert_avx2_scalar_parity::<1>(&raw);
                    let pipelined = build_req_with_rem(prefix, &hdr, b"GET /next HTTP/1.1\r\nHost: b\r\n\r\n");
                    assert_avx2_scalar_parity::<48>(&pipelined);
                }
            }

            // 2-header Host + X-B for EVERY rem in 22..=132 (exercises rem <= 64 2-header fast path and b0 + 18 boundary)
            for rem in 22usize..=132 {
                // "Host: a.co\r\n" (12) + "X-B: " (5) + val + "\r\n\r\n" (4) = 21 + val
                let vlen = rem - 21;
                let mut hdr = b"Host: a.co\r\nX-B: ".to_vec();
                hdr.extend(core::iter::repeat_n(b'b', vlen));
                hdr.extend_from_slice(b"\r\n\r\n");
                assert_eq!(hdr.len(), rem);
                let raw = build_req_with_rem(prefix, &hdr, b"");
                assert_avx2_scalar_parity::<48>(&raw);
                if matches!(rem, 22 | 30 | 31 | 32 | 33 | 63 | 64 | 65 | 67 | 68 | 96 | 97 | 127 | 128 | 129) {
                    assert_avx2_scalar_parity::<1>(&raw);
                    assert_avx2_scalar_parity::<2>(&raw);
                }
            }

            // 3-header Host + X-B + X-C for EVERY rem in 34..=132 (exercises parse_request_native_med on 68..=96 and boundaries 67/68/96/97)
            for rem in 34usize..=132 {
                // "Host: a.co\r\n" (12) + "X-B: v1\r\n" (9) + "X-C: " (5) + val + "\r\n\r\n" (4) = 30 + val
                let vlen = rem - 30;
                let mut hdr = b"Host: a.co\r\nX-B: v1\r\nX-C: ".to_vec();
                hdr.extend(core::iter::repeat_n(b'c', vlen));
                hdr.extend_from_slice(b"\r\n\r\n");
                assert_eq!(hdr.len(), rem);
                let raw = build_req_with_rem(prefix, &hdr, b"");
                assert_avx2_scalar_parity::<48>(&raw);
                if matches!(rem, 34 | 63 | 64 | 65 | 67 | 68 | 69 | 80 | 95 | 96 | 97 | 127 | 128 | 129) {
                    assert_avx2_scalar_parity::<2>(&raw);
                    assert_avx2_scalar_parity::<3>(&raw);
                }
            }
        }

        // 4+ headers spanning parse_request_native_long 64B loop, 128B skip loop (long value), and tail branches
        for long_val_len in [1usize, 15, 16, 31, 32, 33, 63, 64, 65, 127, 128, 129, 200, 300] {
            let mut raw = b"GET /long HTTP/1.1\r\nHost: example.com\r\nX-One: alpha\r\nX-Long: ".to_vec();
            raw.extend(core::iter::repeat_n(b'v', long_val_len));
            raw.extend_from_slice(b"\r\nX-Tail: omega\r\n\r\n");
            assert_avx2_scalar_parity::<48>(&raw);
            assert_avx2_scalar_parity::<3>(&raw);
            assert_avx2_scalar_parity::<4>(&raw);
        }
    });
}

#[test]
fn avx2_native_path_length_and_header_name_boundaries() {
    with_all_tiers("avx2_native_path_and_name_boundaries", || {
        // Sweep path lengths across SWAR 8B and AVX2 32B path loop boundaries
        for plen in [1usize, 2, 7, 8, 9, 11, 12, 15, 16, 31, 32, 33, 43, 44, 45, 63, 64, 65, 95, 96, 128] {
            let mut raw = b"GET /".to_vec();
            raw.extend(core::iter::repeat_n(b'p', plen.saturating_sub(1)));
            raw.extend_from_slice(b" HTTP/1.1\r\nHost: api.example.com\r\nAccept: */*\r\nX-End: ok\r\n\r\n");
            assert_avx2_scalar_parity::<48>(&raw);
        }

        // Sweep header name lengths across 1..=40 (16B SSE + 16B+16B long name boundaries)
        for nlen in 1usize..=40 {
            let mut name = vec![b'X'; nlen];
            if nlen >= 2 {
                name[1] = b'-';
            }
            for suffix in [b"\r\n\r\n".as_slice(), b"\r\nX-Pad: 0123456789abcdef0123456789abcdef0123456789abcdef\r\nX-End: 1\r\n\r\n"] {
                let mut raw = b"GET /names HTTP/1.1\r\nHost: a.co\r\n".to_vec();
                raw.extend_from_slice(&name);
                raw.extend_from_slice(b": val\r\n");
                raw.extend_from_slice(&suffix[2..]);
                assert_avx2_scalar_parity::<48>(&raw);
            }
        }

        // Non-Host first header, lowercase host, and all standard + custom methods
        for method in [b"GET".as_slice(), b"POST", b"PUT", b"HEAD", b"DELETE", b"PATCH", b"OPTIONS", b"CONNECT", b"TRACE", b"CUSTOM-METH"] {
            let mut raw = Vec::new();
            raw.extend_from_slice(method);
            raw.extend_from_slice(b" /res HTTP/1.1\r\nAccept: */*\r\nhost: example.com\r\nX-K: v\r\n\r\n");
            assert_avx2_scalar_parity::<48>(&raw);
        }
    });
}

#[test]
fn avx2_native_malformed_edge_cases_and_truncations() {
    with_all_tiers("avx2_native_malformed_edge_cases", || {
        let cases: &[&[u8]] = &[
            // Malformed methods & paths
            b" / HTTP/1.1\r\nHost: a.com\r\n\r\n",
            b"G@T / HTTP/1.1\r\nHost: a.com\r\n\r\n",
            b"GET  HTTP/1.1\r\nHost: a.com\r\n\r\n",
            b"GET /a\x00b HTTP/1.1\r\nHost: a.com\r\n\r\n",
            b"GET /a\x1fb HTTP/1.1\r\nHost: a.com\r\n\r\n",
            b"GET /a\x7fb HTTP/1.1\r\nHost: a.com\r\n\r\n",
            b"GET /a\x80b HTTP/1.1\r\nHost: a.com\r\n\r\n",
            b"GET /0123456789abcdef0123456789abcdef\x01tail HTTP/1.1\r\nHost: a.com\r\n\r\n",
            // Malformed versions & line endings
            b"GET / HTTP/1.2\r\nHost: a.com\r\n\r\n",
            b"GET / HTTP/2.0\r\nHost: a.com\r\n\r\n",
            b"GET / http/1.1\r\nHost: a.com\r\n\r\n",
            b"GET / HTTP/1.1 \r\nHost: a.com\r\n\r\n",
            b"GET / HTTP/1.1\rHost: a.com\r\n\r\n",
            b"GET / HTTP/1.1\nHost: a.com\r\n\r\n",
            // Colon / OWS / empty value edge cases across short, med, long
            b"GET / HTTP/1.1\r\nHost:a.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost:  a.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost:\ta.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com \r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\t\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Empty:\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Empty: \r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Empty:   \r\nX-After: ok\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Tab: a\tb\r\n\r\n",
            // Malformed header names
            b"GET / HTTP/1.1\r\n: val\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost : a.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost\t: a.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nBad Name: 1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nX(A): 1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nNoColonLine\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nX-One: 1\r\nNoColonInMedFastPath0123456789abcdef0123456789\r\n\r\n",
            // obs-fold (must be rejected in strict parse_request)
            b"GET / HTTP/1.1\r\nHost: a.com\r\n folded\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\n\tfolded\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nX-A: 1\r\nX-B: 0123456789abcdef0123456789abcdef\r\n cont\r\n\r\n",
            // Bare CR / bare LF in headers
            b"GET / HTTP/1.1\r\nHost: a.com\rX-A: 1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\nX-A: 1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nX-A: 1\r\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nX-A: 1\n\n",
        ];
        for &raw in cases {
            assert_avx2_scalar_parity::<48>(raw);
        }

        // CTL / NUL / DEL in header values across short (rem <= 32), 2-hdr (33..=64), med (68..=96), and long (> 96)
        for bad_byte in [0x00u8, 0x01, 0x08, 0x0b, 0x0c, 0x1f, 0x7f] {
            let short_req = [b"GET /p HTTP/1.1\r\nHost: a".as_slice(), &[bad_byte], b"b.com\r\n\r\n"].concat();
            let two_hdr = [b"GET /p HTTP/1.1\r\nHost: example.com\r\nX-B: val".as_slice(), &[bad_byte], b"0123456789\r\n\r\n"].concat();
            let med_req = [b"GET /p HTTP/1.1\r\nHost: example.com\r\nX-B: 0123456789abcdef\r\nX-C: 0123456789abcdef".as_slice(), &[bad_byte], b"tail\r\n\r\n"].concat();
            let long_req = [b"GET /p HTTP/1.1\r\nHost: example.com\r\nX-A: 0123456789abcdef0123456789abcdef\r\nX-B: 0123456789abcdef0123456789abcdef\r\nX-C: ".as_slice(), &[bad_byte], b"end\r\n\r\n"].concat();
            for req in [short_req, two_hdr, med_req, long_req] {
                assert_avx2_scalar_parity::<48>(&req);
            }
        }

        // Every truncation offset for short (41B), medium (95B), and long (160B) requests
        let samples: [&[u8]; 3] = [
            b"GET /health HTTP/1.1\r\nHost: ex.com\r\n\r\n",
            b"GET /med HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: marb/1.0\r\nAccept: application/json\r\n\r\n",
            b"GET /long/path/0123456789 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: marb/1.0 (x86_64)\r\nAccept: */*\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\nX-End: ok\r\n\r\n",
        ];
        for sample in samples {
            for cut in 0..=sample.len() {
                assert_avx2_scalar_parity::<48>(&sample[..cut]);
            }
        }
    });
}

#[test]
fn uri_path_normalization_ssrf_and_traversal_matrix() {
    let mut out = [0u8; 512];

    // Valid dot-segment resolution & normalization
    let valid_norm: &[(&[u8], &[u8], bool)] = &[
        (b"/", b"/", true),
        (b"/api/v1/items", b"/api/v1/items", true),
        (b"/.", b"/", false),
        (b"/./", b"/", false),
        (b"/a/./b", b"/a/b", false),
        (b"/a/b/.", b"/a/b/", false),
        (b"/a/b/../c", b"/a/c", false),
        (b"/a/b/..", b"/a/", false),
        (b"/a/b/../../c", b"/c", false),
        (b"/a//b///c", b"/a/b/c", false),
        (b"/a/%2e/b", b"/a/b", false),
        (b"/a/%2e%2e/b", b"/b", false),
        (b"/a/.%2e/b", b"/b", false),
        (b"/a/%2e./b", b"/b", false),
        (b"/a/%2E%2E/b", b"/b", false),
        // Double-encoded traversal must NOT double-decode (stays literal single-decoded)
        (b"/%252e%252e%252fetc%252fpasswd", b"/%2e%2e%2fetc%2fpasswd", false),
        // Encoded slash/backslash decoded safely without traversal above root
        (b"/dir/file%20name.txt", b"/dir/file name.txt", false),
        (b"/a%2fb", b"/a/b", false),
        (b"/a%2Fb", b"/a/b", false),
    ];
    for &(input, expected, expect_clean) in valid_norm {
        assert_eq!(uri::is_clean_path(input), expect_clean, "is_clean_path mismatch for {:?}", String::from_utf8_lossy(input));
        let res = uri::normalize_path(input, &mut out).unwrap_or_else(|e| panic!("normalize_path({:?}) failed: {e:?}", String::from_utf8_lossy(input)));
        assert_eq!(res.as_bytes(), expected, "normalize_path output mismatch for {:?}", String::from_utf8_lossy(input));
        assert_eq!(res.is_borrowed(), expect_clean, "is_borrowed mismatch for {:?}", String::from_utf8_lossy(input));
    }

    // Traversal above root (both raw and percent-encoded) MUST fail closed with PathTraversal
    let traversal_cases: &[&[u8]] = &[
        b"/..",
        b"/../",
        b"/../etc/passwd",
        b"/a/../../etc/passwd",
        b"/a/b/../../../etc/passwd",
        b"/%2e%2e",
        b"/%2e%2e/etc/passwd",
        b"/%2E%2E/etc/passwd",
        b"/.%2e/etc/passwd",
        b"/%2e./etc/passwd",
        b"/a/%2e%2e/%2e%2e/etc/passwd",
        b"/%2e%2e%2fetc%2fpasswd",
    ];
    for &input in traversal_cases {
        assert!(!uri::is_clean_path(input));
        assert_eq!(uri::normalize_path(input, &mut out), Err(PathNormError::PathTraversal), "expected PathTraversal for {:?}", String::from_utf8_lossy(input));
    }

    // Embedded NUL, malformed percent-encoding, empty/relative paths, buffer-too-small, and depth limit
    for &nul_input in &[b"/a\x00b".as_slice(), b"/a%00b", b"/%00"] {
        assert!(!uri::is_clean_path(nul_input));
        assert_eq!(uri::normalize_path(nul_input, &mut out), Err(PathNormError::EmbeddedNul));
        assert_eq!(uri::percent_decode(nul_input, &mut out), Err(PathNormError::EmbeddedNul));
    }
    for &bad_pct in &[b"/%".as_slice(), b"/%2", b"/%ZZ", b"/%2G", b"/%G2", b"/a%20%2"] {
        assert!(!uri::is_clean_path(bad_pct));
        assert_eq!(uri::normalize_path(bad_pct, &mut out), Err(PathNormError::InvalidPercentEncoding));
        assert_eq!(uri::percent_decode(bad_pct, &mut out), Err(PathNormError::InvalidPercentEncoding));
    }
    assert_eq!(uri::normalize_path(b"", &mut out), Err(PathNormError::Empty));
    assert_eq!(uri::normalize_path(b"relative/path", &mut out), Err(PathNormError::InvalidPath));
    assert_eq!(uri::normalize_path(b"/a%20b/c", &mut [0u8; 3]), Err(PathNormError::BufferTooSmall));
    assert_eq!(uri::percent_decode(b"/a%20b/c", &mut [0u8; 3]), Err(PathNormError::BufferTooSmall));
    assert_eq!(uri::percent_decode(b"/clean-no-pct", &mut [0u8; 0]), Ok(NormalizedPath::Borrowed(b"/clean-no-pct")));

    // Exact MAX_NORMALIZE_DEPTH = 256 boundary: 256 segments succeeds, 257 segments returns PathTooDeep
    let ok_256: Vec<u8> = [b"/a".repeat(255).as_slice(), b"/./x"].concat();
    let mut big_out = vec![0u8; ok_256.len() + 16];
    assert!(uri::normalize_path(&ok_256, &mut big_out).is_ok());
    let too_deep_257: Vec<u8> = [b"/a".repeat(256).as_slice(), b"/./x"].concat();
    let mut big_out2 = vec![0u8; too_deep_257.len() + 16];
    assert_eq!(uri::normalize_path(&too_deep_257, &mut big_out2), Err(PathNormError::PathTooDeep));
}

#[test]
fn uri_authority_ipv6_zone_id_and_ssrf_ambiguity_matrix() {
    with_all_tiers("uri_authority_ipv6_ssrf", || {
        // Valid IPv6, IPv4, reg-name authorities (including RFC 3986 empty trailing port)
        let valid_auths: &[(&[u8], HostKind, Option<u16>)] = &[
            (b"example.com", HostKind::RegName, None),
            (b"example.com:", HostKind::RegName, None),
            (b"api.example.com:8443", HostKind::RegName, Some(8443)),
            (b"127.0.0.1:80", HostKind::Ipv4, Some(80)),
            (b"[::1]", HostKind::Ipv6, None),
            (b"[::1]:8080", HostKind::Ipv6, Some(8080)),
            (b"[2001:db8::1]:443", HostKind::Ipv6, Some(443)),
            (b"[::ffff:192.0.2.1]:65535", HostKind::Ipv6, Some(65535)),
        ];
        for &(raw, kind, port) in valid_auths {
            let auth = uri::parse_authority_bytes(raw).unwrap_or_else(|e| panic!("expected valid authority {:?}, got {e:?}", String::from_utf8_lossy(raw)));
            assert_eq!((auth.kind, auth.port), (kind, port), "authority mismatch for {:?}", String::from_utf8_lossy(raw));
        }

        // SSRF / ambiguity / IPv6 zone-ID / malformed authorities MUST be rejected
        let invalid_auths: &[&[u8]] = &[
            b"",
            b":80",
            b"user@example.com",
            b"user:pass@example.com",
            b"trusted.com@evil.com",
            b"evil.com:80@trusted.com",
            b"example.com:65536",
            b"example.com:999999",
            b"example.com:abc",
            b"example.com:+80",
            b"example.com:-80",
            b"[::1",
            b"::1]",
            b"[2001::db8::1]",
            b"[::1]foo",
            b"[fe80::1%eth0]",
            b"[fe80::1%25eth0]",
            b"[fe80::1%25en0]:8080",
            b"[fe80::1%25]",
            b"[fe80::1%25eth/0]",
            b"bad host.com",
            b"evil.com\\@trusted.com",
            b"evil.com#trusted.com",
            b"evil.com/path",
        ];
        for &raw in invalid_auths {
            assert!(uri::parse_authority_bytes(raw).is_err(), "expected invalid authority for {:?}", String::from_utf8_lossy(raw));
        }

        // Oversized reg-name (> 255 bytes) and DNS label (> 63 bytes)
        let label_63 = [b'a'; 63];
        let label_64 = [b'a'; 64];
        assert!(uri::parse_authority_bytes(&label_63).is_ok());
        assert!(uri::parse_authority_bytes(&label_64).is_err());
        let ok_253 = [label_63.as_slice(), b".", &label_63, b".", &label_63, b".", &label_63[..61]].concat();
        assert_eq!(ok_253.len(), 253);
        assert!(uri::parse_authority_bytes(&ok_253).is_ok());
        let too_long_256 = [label_63.as_slice(), b".", &label_63, b".", &label_63, b".", &label_63, b".a"].concat();
        assert!(too_long_256.len() > 255);
        assert!(uri::parse_authority_bytes(&too_long_256).is_err());

        // Request-target SSRF / smuggling edge cases & >= 64B absolute-form fast path vs slow path
        let invalid_targets: &[&[u8]] = &[
            b"",
            b"//evil.com/path",
            b"///triple",
            b"/with#fragment",
            b"/with\\backslash",
            b"/with space",
            b"/with\x00nul",
            b"/with\r\ncrlf",
            b"http:///missing-host",
            b"http://:80/missing-host",
            b"http://user@evil.com/path",
            b"http://trusted.com@evil.com/0123456789abcdef0123456789abcdef0123456789",
            b"https://[fe80::1%eth0]/0123456789abcdef0123456789abcdef0123456789abcdef",
            b"https://example.com:65536/0123456789abcdef0123456789abcdef0123456789",
        ];
        for &t in invalid_targets {
            assert_eq!(uri::parse_target_bytes(t), Err(SecureError::MalformedRequestTarget), "expected MalformedRequestTarget for {:?}", String::from_utf8_lossy(t));
        }

        // Valid absolute-form targets across 16B..128B (hitting <64B slow path and >=64B fast path)
        for pad in [0usize, 1, 16, 31, 32, 33, 40, 64, 96] {
            for scheme in [b"http://".as_slice(), b"https://"] {
                let mut u = Vec::new();
                u.extend_from_slice(scheme);
                u.extend_from_slice(b"api.example.com:8443/");
                u.extend(core::iter::repeat_n(b'x', pad));
                u.extend_from_slice(b"?k=v");
                let parsed = uri::parse_target_bytes(&u).unwrap_or_else(|e| panic!("failed for {:?}: {e:?}", String::from_utf8_lossy(&u)));
                assert_eq!(parsed.form, TargetForm::Absolute);
                assert_eq!(parsed.authority.unwrap().port, Some(8443));
                let pq = parsed.path_and_query.unwrap();
                assert_eq!(pq.path.len as usize, 1 + pad);
                assert_eq!(pq.query.unwrap().as_slice(&u), b"k=v");
            }
        }
    });
}

fn eval_range_scalar(input: &[u8], cap: usize) -> Result<Vec<ByteRangeSpec>, RangeError> {
    let mut out = Vec::new();
    for item in range::parse_range_header(input)? {
        let spec = item?;
        if out.len() >= cap {
            return Err(RangeError::TooManyRanges);
        }
        out.push(spec);
    }
    Ok(out)
}

fn assert_range_simd_scalar_parity(input: &[u8], cap: usize) {
    let mut buf = vec![ByteRangeSpec::From(0); cap];
    let simd_res = range::parse_byte_ranges_into(input, &mut buf).map(|n| buf[..n].to_vec());
    let scalar_res = eval_range_scalar(input, cap);
    assert_eq!(simd_res, scalar_res, "SIMD vs scalar range mismatch for len={}, input={:?}", input.len(), String::from_utf8_lossy(input));
}

#[test]
fn byte_range_simd_vs_scalar_parity_across_boundary_lengths() {
    with_all_tiers("byte_range_simd_scalar_parity", || {
        // Build valid multi-range headers spanning 1..=350+ bytes across 16B/20B/32B/38B/64B/128B/256B+ boundaries
        for count in 1usize..=40 {
            let mut s = b"bytes=".to_vec();
            for i in 0..count {
                if i > 0 {
                    s.extend_from_slice(if i % 3 == 0 { b", " } else { b"," });
                }
                let start = (i as u64) * 100;
                match i % 4 {
                    0 => s.extend_from_slice(format!("{start}-{}", start + 49).as_bytes()),
                    1 => s.extend_from_slice(format!("{start}-{}", start + 999_999).as_bytes()),
                    2 => s.extend_from_slice(format!("-{}", (i + 1) * 17).as_bytes()),
                    _ => s.extend_from_slice(format!("{start}-").as_bytes()),
                }
            }
            assert_range_simd_scalar_parity(&s, 64);
            // Also verify TooManyRanges parity when capacity is smaller than count
            if count >= 2 {
                assert_range_simd_scalar_parity(&s, count - 1);
            }
        }

        // Exact length sweep around 16, 20, 31, 32, 33, 38, 39, 63, 64, 65, 127, 128, 129, 255, 256, 257
        for pad_zeros in 0usize..=14 {
            let mut s = b"bytes=".to_vec();
            s.extend(core::iter::repeat_n(b'0', pad_zeros));
            s.extend_from_slice(b"1-");
            s.extend(core::iter::repeat_n(b'0', pad_zeros));
            s.extend_from_slice(b"9999");
            assert_range_simd_scalar_parity(&s, 8);
        }

        // Boundary u64::MAX, overflow, suffix, OWS, and malformed cases across short and long (>64B, >256B) inputs
        let edge_cases: &[&[u8]] = &[
            b"",
            b"bytes=",
            b"bytes=   ",
            b"items=0-10",
            b"BYTES=0-499",
            b"bytes=0-0",
            b"bytes=-0",
            b"bytes=-1",
            b"bytes=0-",
            b"bytes=0-18446744073709551615",
            b"bytes=18446744073709551615-18446744073709551615",
            b"bytes=18446744073709551615-",
            b"bytes=-18446744073709551615",
            b"bytes=0-18446744073709551616",
            b"bytes=18446744073709551616-",
            b"bytes=-18446744073709551616",
            b"bytes=500-100",
            b"bytes=0-10,",
            b"bytes=0-10, , 20-30",
            b"bytes=,0-10",
            b"bytes=0-10, 20-30, bad",
            b"bytes=0-10, 20-30, 50-10",
            b"bytes=0-10\t,\t20-30 , -50 , 100- ",
        ];
        for &c in edge_cases {
            assert_range_simd_scalar_parity(c, 16);
        }

        // Long (> 260B) valid prefix followed by malformed tail to ensure SIMD loop + fallback match scalar
        let mut long_bad = b"bytes=".to_vec();
        for i in 0..32u64 {
            long_bad.extend_from_slice(format!("{}-{}, ", i * 100, i * 100 + 50).as_bytes());
        }
        assert!(long_bad.len() > 260);
        for tail in [b"999-100".as_slice(), b"18446744073709551616-1", b"abc", b"10-20,"] {
            let mut m = long_bad.clone();
            m.extend_from_slice(tail);
            assert_range_simd_scalar_parity(&m, 64);
        }
    });
}

#[test]
fn byte_range_suffix_resolution_and_overlap_coalescing_caps() {
    // Suffix & boundary resolution
    assert_eq!(ByteRangeSpec::Suffix(0).resolve(100), None);
    assert_eq!(ByteRangeSpec::Suffix(1).resolve(100), Some(ResolvedByteRange { start: 99, end: 99 }));
    assert_eq!(ByteRangeSpec::Suffix(100).resolve(100), Some(ResolvedByteRange { start: 0, end: 99 }));
    assert_eq!(ByteRangeSpec::Suffix(500).resolve(100), Some(ResolvedByteRange { start: 0, end: 99 }));
    assert_eq!(ByteRangeSpec::Suffix(u64::MAX).resolve(10), Some(ResolvedByteRange { start: 0, end: 9 }));
    assert_eq!(ByteRangeSpec::From(0).resolve(0), None);
    assert_eq!(ByteRangeSpec::From(100).resolve(100), None);
    assert_eq!(ByteRangeSpec::From(99).resolve(100), Some(ResolvedByteRange { start: 99, end: 99 }));
    assert_eq!(ByteRangeSpec::FromTo(0, 999).resolve(100), Some(ResolvedByteRange { start: 0, end: 99 }));
    assert_eq!(ByteRangeSpec::FromTo(50, 40).resolve(100), None);

    // Adjacent ranges coalesce WITHOUT counting as overlaps (max_overlaps = 0 succeeds)
    let adjacent = [ByteRangeSpec::FromTo(0, 9), ByteRangeSpec::FromTo(10, 19), ByteRangeSpec::FromTo(20, 29)];
    let mut out = [ResolvedByteRange { start: 0, end: 0 }; 8];
    assert_eq!(range::resolve_byte_ranges_coalesced(&adjacent, 100, 0, &mut out), Ok(1));
    assert_eq!(out[0], ResolvedByteRange { start: 0, end: 29 });

    // Exact overlap cap enforcement: 3 overlapping ranges => 2 overlaps
    let overlapping = [ByteRangeSpec::FromTo(50, 60), ByteRangeSpec::FromTo(0, 20), ByteRangeSpec::FromTo(10, 30), ByteRangeSpec::FromTo(55, 70)];
    assert_eq!(range::resolve_byte_ranges_coalesced(&overlapping, 100, 1, &mut out), Err(RangeError::TooManyOverlaps));
    assert_eq!(range::resolve_byte_ranges_coalesced(&overlapping, 100, 2, &mut out), Ok(2));
    assert_eq!(&out[..2], &[ResolvedByteRange { start: 0, end: 30 }, ResolvedByteRange { start: 50, end: 70 }]);

    // Contained & duplicate ranges count toward overlap cap
    let contained = [ByteRangeSpec::FromTo(0, 99), ByteRangeSpec::FromTo(10, 20), ByteRangeSpec::FromTo(30, 40), ByteRangeSpec::Suffix(50)];
    assert_eq!(range::resolve_byte_ranges_coalesced(&contained, 100, 2, &mut out), Err(RangeError::TooManyOverlaps));
    assert_eq!(range::resolve_byte_ranges_coalesced(&contained, 100, 3, &mut out), Ok(1));
    assert_eq!(out[0], ResolvedByteRange { start: 0, end: 99 });

    // coalesce_byte_ranges drops inverted/empty ranges and handles u64::MAX without overflow
    let mut raw_resolved = [ResolvedByteRange { start: 10, end: 5 }, ResolvedByteRange { start: u64::MAX - 2, end: u64::MAX }, ResolvedByteRange { start: 0, end: 10 }, ResolvedByteRange { start: 11, end: 20 }];
    let n = range::coalesce_byte_ranges(&mut raw_resolved);
    assert_eq!(n, 2);
    assert_eq!(&raw_resolved[..n], &[ResolvedByteRange { start: 0, end: 20 }, ResolvedByteRange { start: u64::MAX - 2, end: u64::MAX }]);
}

#[test]
fn range_simd_multi_dash_and_malformed_parity() {
    with_all_tiers("range_simd_multi_dash_parity", || {
        let cases: &[&[u8]] = &[
            b"bytes=500--999, 1000-1499",
            b"bytes=-200, 1-0-5, -0",
            b"bytes=500--999, 10001499",
            b"bytes=1-2-3, 4-5",
            b"bytes=0-1, 2--3, 4-5, 6-7, 8-9, 10-11, 12-13, 14-15",
            b"bytes=0-1, 2-3, 4-5, 6-7, 8-9, 10-11, 12-13, 14-15-16",
        ];
        for &input in cases {
            assert_range_simd_scalar_parity(input, 16);
            assert_range_simd_scalar_parity(input, 2);
            let mut out = [ByteRangeSpec::From(0); 16];
            assert!(range::parse_byte_ranges_into(input, &mut out).is_err(), "expected error for {:?}", core::str::from_utf8(input));
        }
    });
}

#[test]
fn range_simd_edge_length_shift_guard_regression() {
    with_all_tiers("range_simd_edge_length_shift_guard", || {
        // Sweep every exact length 0..=80 covering <16, 16, 22/23 (16B SSE2 boundary),
        // 31/32 (32B AVX2 boundary), 38/39 (single-range cap), and 69/70/71 (rem >= 64 shift boundary).
        for total_len in 0usize..=80 {
            // 1. Multi-range valid/near-valid payloads of exact length `total_len`
            let mut multi = Vec::with_capacity(total_len);
            let prefix = b"bytes=";
            multi.extend_from_slice(&prefix[..total_len.min(prefix.len())]);
            while multi.len() < total_len {
                let rem = total_len - multi.len();
                if multi.len() > 6 && rem >= 4 {
                    multi.extend_from_slice(b",0-1");
                } else if multi.len() == 6 && rem >= 3 {
                    multi.extend_from_slice(b"0-9");
                } else {
                    multi.push(b'0');
                }
            }
            assert_eq!(multi.len(), total_len);
            assert_range_simd_scalar_parity(&multi, 32);

            // 2. Single-range payloads of exact length `total_len` (exercises single-range SIMD shift guards)
            if total_len >= 9 {
                let mut single = b"bytes=0-".to_vec();
                single.resize(total_len, b'0');
                single[8] = b'1';
                assert_eq!(single.len(), total_len);
                assert_range_simd_scalar_parity(&single, 8);
            }
        }
    });
}

#[test]
fn response_secure_max_content_length_enforced_on_fast_path() {
    with_all_tiers("response_secure_max_content_length", || {
        let cfg = span::SecureConfig::new().with_max_content_length(100);
        let cases: &[(&[u8], bool)] = &[
            (b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", true),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 101\r\n\r\n", false),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n", false),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: keep-alive\r\n\r\n", true),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 101\r\nConnection: keep-alive\r\n\r\n", false),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 101\r\nConnection: close\r\n\r\n", false),
            (b"HTTP/1.1 200 OK\r\nX-Pad: 0123456789abcdef0123456789abcdef0123456789abcdef\r\nContent-Length: 101\r\n\r\n", false),
        ];
        for &(wire, expect_ok) in cases {
            let mut resp = span::Response::default();
            let res = span::parse_response_secure(wire, &mut resp, &cfg);
            if expect_ok {
                assert!(matches!(res, Ok(span::SecureResponseStatus::Complete(_))), "expected Ok for {:?}", core::str::from_utf8(wire));
            } else {
                assert_eq!(res, Err(span::SecureError::ContentLengthTooLarge), "expected ContentLengthTooLarge for {:?}", core::str::from_utf8(wire));
                assert_eq!(resp.count, 0);
            }
        }
    });
}

#[test]
fn native_avx2_non_get_methods_response_compat_and_resume() {
    with_all_tiers("native_avx2_methods_resp_compat_resume", || {
        for method in [b"GET".as_slice(), b"POST", b"PUT", b"DELETE", b"PATCH", b"HEAD", b"OPTIONS"] {
            let mut wire = Vec::new();
            wire.extend_from_slice(method);
            wire.extend_from_slice(b" /api/v1/resource HTTP/1.1\r\nHost: api.example.com\r\nX-Long-Header-Name-16: value-16\r\nAccept: application/json\r\n\r\ntrailing-body");
            let head_len = wire.len() - b"trailing-body".len();

            // Span normal
            let mut sreq = span::Request::default();
            assert_eq!(span::parse_request(&wire, &mut sreq), Ok(head_len));
            assert_eq!((sreq.method_slice(&wire), sreq.path_slice(&wire), sreq.count), (method, b"/api/v1/resource".as_slice(), 3));

            // Span secure
            let mut secreq = span::Request::default();
            let Ok(span::SecureStatus::Complete(out)) = span::parse_request_secure_default(&wire, &mut secreq) else {
                panic!("expected secure complete for {:?}", core::str::from_utf8(method));
            };
            assert_eq!((out.consumed, secreq.method_slice(&wire), secreq.count), (head_len, method, 3));

            // Compat Request::parse
            let mut hdrs = [marbhttp_header::EMPTY_HEADER; 16];
            let mut creq = marbhttp_header::Request::new(&mut hdrs);
            assert_eq!(creq.parse(&wire), Ok(marbhttp_header::Status::Complete(head_len)));
            assert_eq!((creq.method, creq.path, creq.version, creq.headers.len()), (Some(core::str::from_utf8(method).unwrap()), Some("/api/v1/resource"), Some(1), 3));

            // Resumable: 1-shot with trailing body AND 2-chunk split mid-headers
            let mut rreq = span::Request::default();
            let mut cur = span::ParseCursor::default();
            assert_eq!(span::parse_request_resume(&wire, &mut rreq, &mut cur), Ok(head_len));
            assert!(cur.is_fresh());
            assert_eq!(rreq.count, 3);

            let mut rreq2 = span::Request::default();
            let mut cur2 = span::ParseCursor::default();
            let split = 52;
            assert_eq!(span::parse_request_resume(&wire[..split], &mut rreq2, &mut cur2), Err(span::Error::Incomplete));
            assert_eq!(span::parse_request_resume(&wire, &mut rreq2, &mut cur2), Ok(head_len));
            assert!(cur2.is_fresh());
            assert_eq!((rreq2.method_slice(&wire), rreq2.count), (method, 3));
        }

        // Response normal, secure, and compat
        let rwire = b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nX-Long-Response-Hdr: ok\r\nContent-Length: 4\r\n\r\nbody";
        let rhead_len = rwire.len() - 4;
        let mut sresp = span::Response::default();
        assert_eq!(span::parse_response(rwire, &mut sresp), Ok(rhead_len));
        assert_eq!((sresp.code, sresp.reason_slice(rwire), sresp.count), (201, b"Created".as_slice(), 3));

        let mut secresp = span::Response::default();
        let Ok(span::SecureResponseStatus::Complete(rout)) = span::parse_response_secure_default(rwire, &mut secresp) else {
            panic!("expected secure response complete");
        };
        assert_eq!((rout.consumed, rout.code, rout.content_length, secresp.count), (rhead_len, 201, Some(4), 3));

        let mut rhdrs = [marbhttp_header::EMPTY_HEADER; 16];
        let mut cresp = marbhttp_header::Response::new(&mut rhdrs);
        assert_eq!(cresp.parse(rwire), Ok(marbhttp_header::Status::Complete(rhead_len)));
        assert_eq!((cresp.version, cresp.code, cresp.reason, cresp.headers.len()), (Some(1), Some(201), Some("Created"), 3));
    });
}
