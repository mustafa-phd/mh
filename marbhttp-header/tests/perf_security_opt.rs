//! Integration tests for seeded O(1) media negotiation, large-parameter/large-range scaling,
//! incremental HTTP/1.1 resume without byte-0 restarts, and single-pass `lazy::index_headers_into`.

use marbhttp_header::lazy::{self, parse_head};
use marbhttp_header::media::{Accept, AcceptLanguage, OfferedLanguages, OfferedMedia};
use marbhttp_header::span::{self, Error as SpanError, Header, ParseCursor, Request, RequestHead, Response, ResponseHead, SecureConfig, SecureResponseStatus, SecureStatus};
use marbhttp_header::{HeaderIndex, KnownHeader};

#[test]
fn media_buckets_use_randomized_per_table_seeds() {
    let media_types: [&[u8]; 6] = [b"text/html", b"application/json", b"application/xml", b"text/plain", b"image/webp", b"application/octet-stream"];
    let mut media_seeds = [0u64; 8];
    for s in &mut media_seeds {
        let offered = OfferedMedia::new(&media_types);
        *s = offered._bucket_seed();
        assert_ne!(*s, 0, "bucket seed must be non-zero for >= 4 candidates");
        let acc = Accept::parse(b"text/plain;q=0.5, application/json;q=0.9").unwrap();
        assert_eq!(acc.negotiate_offered(&offered), Some(b"application/json".as_slice()));
    }
    let first = media_seeds[0];
    assert!(media_seeds[1..].iter().any(|&s| s != first), "media bucket seeds should vary across tables: {media_seeds:?}");

    let langs: [&[u8]; 6] = [b"en-US", b"fr-FR", b"de-DE", b"es-ES", b"ja-JP", b"ko-KR"];
    let mut lang_seeds = [0u64; 8];
    for s in &mut lang_seeds {
        let offered = OfferedLanguages::new(&langs);
        *s = offered._bucket_seed();
        assert_ne!(*s, 0, "language bucket seed must be non-zero for >= 4 candidates");
        let al = AcceptLanguage::parse(b"de-DE;q=0.4, ja-JP;q=0.95").unwrap();
        assert_eq!(al.negotiate_offered(&offered), Some(b"ja-JP".as_slice()));
    }
    let first_l = lang_seeds[0];
    assert!(lang_seeds[1..].iter().any(|&s| s != first_l), "language bucket seeds should vary across tables: {lang_seeds:?}");

    // Empty / <4-entry tables remain valid and deterministic in negotiation results.
    let small = OfferedMedia::new(&[b"text/html", b"application/json"]);
    assert_eq!(small._bucket_seed(), 0);
    assert_eq!(Accept::parse(b"application/json").unwrap().negotiate_offered(&small), Some(b"application/json".as_slice()));
}

#[test]
fn media_negotiation_large_params_beyond_32_and_128() {
    for param_count in [40usize, 140usize] {
        let mut offered_buf = Vec::from(&b"application/vnd.example"[..]);
        let mut accept_buf = Vec::from(&b"application/vnd.example"[..]);
        for i in 0..param_count {
            let p = format!(";p{i}=v{i}");
            offered_buf.extend_from_slice(p.as_bytes());
        }
        // Reverse parameter order in Accept header to exercise hash lookup, plus quoted-pair escape on last param.
        for i in (0..param_count).rev() {
            let p = if i == 0 { format!(";P{i}=\"v\\{i}\"") } else { format!(";p{i}=v{i}") };
            accept_buf.extend_from_slice(p.as_bytes());
        }
        accept_buf.extend_from_slice(b";q=0.8, text/plain;q=0.5");

        let offered: [&[u8]; 2] = [b"text/plain", offered_buf.as_slice()];
        assert_eq!(Accept::parse(&accept_buf).unwrap().negotiate(&offered), Some(offered_buf.as_slice()));

        // Mismatch on the final parameter must reject the match and fall back to text/plain.
        let needle = format!(";p{}=v{}", param_count - 1, param_count - 1);
        let repl = format!(";p{}=NO", param_count - 1);
        let s = String::from_utf8(accept_buf.clone()).unwrap().replacen(&needle, &repl, 1);
        assert_eq!(Accept::parse(s.as_bytes()).unwrap().negotiate(&offered), Some(b"text/plain".as_slice()));
    }
}

#[test]
fn media_and_language_negotiation_large_offered_and_large_ranges() {
    // 48 offered media types (> 32) and 80 Accept ranges (> 16).
    let offered_strings: Vec<String> = (0..48).map(|i| format!("application/vnd.item{i}+json")).collect();
    let offered_slices: Vec<&[u8]> = offered_strings.iter().map(String::as_bytes).collect();

    let mut accept = String::new();
    for i in 0..80 {
        if i > 0 {
            accept.push_str(", ");
        }
        if i == 75 {
            accept.push_str("application/vnd.item47+json;q=0.9");
        } else if i == 10 {
            accept.push_str("application/vnd.item3+json;q=0.4");
        } else {
            accept.push_str(&format!("application/vnd.other{i}+xml;q=0.7"));
        }
    }
    assert_eq!(Accept::parse(accept.as_bytes()).unwrap().negotiate(&offered_slices), Some(offered_slices[47]));

    // Wildcard fallback when specific range has q=0.
    let mut accept_zero = accept.clone();
    accept_zero.push_str(", application/vnd.item47+json;q=0, application/*;q=0.2");
    assert_eq!(Accept::parse(accept_zero.as_bytes()).unwrap().negotiate(&offered_slices), Some(offered_slices[3]));

    // Large offered languages (> 32) and large Accept-Language ranges (> 16).
    let lang_strings: Vec<String> = (0..48).map(|i| format!("en-x-var{i}")).collect();
    let lang_slices: Vec<&[u8]> = lang_strings.iter().map(String::as_bytes).collect();
    let mut al = String::new();
    for i in 0..64 {
        if i > 0 {
            al.push_str(", ");
        }
        if i == 60 {
            al.push_str("en-x-var41;q=0.85");
        } else {
            al.push_str(&format!("fr-x-none{i};q=0.5"));
        }
    }
    assert_eq!(AcceptLanguage::parse(al.as_bytes()).unwrap().negotiate(&lang_slices), Some(lang_slices[41]));
}

#[test]
fn incremental_resume_commits_progress_without_byte0_restart() {
    // 1. Short (<= 80B) request split right after the first header (exercises short-fast partial commit).
    let short_req = b"GET /a HTTP/1.1\r\nHost: x.io\r\nX-A: 1\r\nX-B: 2\r\n\r\n";
    assert!(short_req.len() <= 80);
    let split = b"GET /a HTTP/1.1\r\nHost: x.io\r\n".len();

    let (mut req, mut cur) = (Request::default(), ParseCursor::default());
    assert_eq!(span::parse_request_resume(&short_req[..split], &mut req, &mut cur), Err(SpanError::Incomplete));
    assert!(cur.offset() >= split, "cursor must commit partial progress (got {}, split {})", cur.offset(), split);
    assert_eq!(cur.header_count(), 1, "first header must be committed on short partial feed");

    let consumed = span::parse_request_resume(short_req, &mut req, &mut cur).unwrap();
    assert_eq!((consumed, req.count), (short_req.len(), 3));
    assert_eq!(req.headers[0].name.as_slice(short_req), b"Host");
    assert_eq!(req.headers[2].value.as_slice(short_req), b"2");
    assert!(cur.is_fresh());

    // 2. Request > 80B fragmented byte-by-byte with parse_request_resume_with_headers.
    let long_req = b"POST /api/v1/upload HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: 12\r\nX-Trace: abcdef0123456789\r\n\r\n";
    assert!(long_req.len() > 80);
    let mut one_req = Request::default();
    let one_n = span::parse_request(long_req, &mut one_req).unwrap();

    let (mut r_head, mut r_hdrs, mut r_cur) = (RequestHead::default(), [Header::default(); 16], ParseCursor::default());
    let mut max_off = 0usize;
    let mut final_res = None;
    for end in 1..=long_req.len() {
        match span::parse_request_resume_with_headers(&long_req[..end], &mut r_head, &mut r_hdrs, &mut r_cur) {
            Err(SpanError::Incomplete) => {
                assert!(r_cur.offset() >= max_off, "cursor offset regressed from {max_off} to {}", r_cur.offset());
                max_off = r_cur.offset();
            }
            Ok(n) => {
                final_res = Some(n);
                break;
            }
            Err(e) => panic!("unexpected error at split {end}: {e:?}"),
        }
    }
    assert!(max_off > 60, "expected cursor to advance across headers, max_off={max_off}");
    assert_eq!(final_res, Some(one_n));
    assert_eq!((r_head.count, r_head.version), (one_req.count, one_req.version));
    assert_eq!(&r_hdrs[..r_head.count], one_req.headers_slice());

    // 3. Response resume (short <= 80B).
    let short_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Id: 7\r\n\r\n";
    let rsplit = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n".len();
    let (mut resp, mut resp_cur) = (Response::default(), ParseCursor::default());
    assert_eq!(span::parse_response_resume(&short_resp[..rsplit], &mut resp, &mut resp_cur), Err(SpanError::Incomplete));
    assert!(resp_cur.offset() >= rsplit && resp_cur.header_count() == 1);
    assert_eq!(span::parse_response_resume(short_resp, &mut resp, &mut resp_cur).unwrap(), short_resp.len());
    assert_eq!((resp.code, resp.count), (200, 2));

    // 4. Standalone headers resume without byte-0 restart.
    let block = b"Host: example.com\r\nAccept: */*\r\nUser-Agent: marbhttp/1.0\r\n\r\n";
    let hsplit = b"Host: example.com\r\nAccept: */*\r\n".len();
    let (mut shdrs, mut hcur) = ([Header::default(); 8], ParseCursor::default());
    assert_eq!(span::parse_headers_resume(&block[..hsplit], &mut shdrs, &mut hcur), Err(SpanError::Incomplete));
    assert_eq!((hcur.offset(), hcur.header_count()), (hsplit, 2));
    assert_eq!(span::parse_headers_resume(block, &mut shdrs, &mut hcur).unwrap(), (block.len(), 3));
    assert_eq!(shdrs[2].name.as_slice(block), b"User-Agent");

    // 5. Secure request & response resume (both Request/Response and _with_headers).
    let cfg = SecureConfig::new();
    let (mut s_req, mut s_cur) = (Request::default(), ParseCursor::default());
    let s_split = b"POST /api/v1/upload HTTP/1.1\r\nHost: api.example.com\r\n".len();
    assert!(matches!(span::parse_request_secure_resume(&long_req[..s_split], &mut s_req, &mut s_cur, &cfg).unwrap(), SecureStatus::Partial));
    assert!(s_cur.offset() >= s_split && s_cur.header_count() == 1);
    let out = match span::parse_request_secure_resume(long_req, &mut s_req, &mut s_cur, &cfg).unwrap() {
        SecureStatus::Complete(o) => o,
        SecureStatus::Partial => panic!("expected Complete"),
    };
    assert_eq!((out.consumed, s_req.count), (long_req.len(), 4));

    let long_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nServer: marbhttp\r\nX-Extra: 12345678901234567890\r\n\r\n";
    let (mut sr_head, mut sr_hdrs, mut sr_cur) = (ResponseHead::default(), [Header::default(); 16], ParseCursor::default());
    let sr_split = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n".len();
    assert!(matches!(span::parse_response_secure_resume_with_headers(&long_resp[..sr_split], &mut sr_head, &mut sr_hdrs, &mut sr_cur, &cfg).unwrap(), SecureResponseStatus::Partial));
    assert!(sr_cur.offset() >= sr_split && sr_cur.header_count() == 1);
    let rout = match span::parse_response_secure_resume_with_headers(long_resp, &mut sr_head, &mut sr_hdrs, &mut sr_cur, &cfg).unwrap() {
        SecureResponseStatus::Complete(o) => o,
        SecureResponseStatus::Partial => panic!("expected Complete"),
    };
    assert_eq!((rout.consumed, sr_head.count), (long_resp.len(), 4));
}

#[test]
fn lazy_index_headers_single_pass_parity_and_errors() {
    let cases: [&[u8]; 4] = [
        // Empty header block.
        b"GET / HTTP/1.1\r\n\r\n",
        // Small header block (< 32B).
        b"GET / HTTP/1.1\r\nHost: a.co\r\n\r\n",
        // Medium header block (32..64B).
        b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n",
        // Large header block (> 64B, exercises AVX2 fused path + duplicates).
        b"POST /submit HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: 42\r\nAccept: text/html\r\nAccept: application/json\r\nUser-Agent: marbhttp-test/1.0\r\nX-Custom-1: foo\r\nX-Custom-2: bar\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n",
    ];

    for raw in cases {
        let (lazy_head, consumed) = parse_head(raw).unwrap();
        assert_eq!(consumed, raw.len());

        let mut span_req = Request::default();
        let span_n = span::parse_request(raw, &mut span_req).unwrap();
        assert_eq!(span_n, raw.len());

        let mut lazy_hdrs = [Header::default(); 32];
        let mut idx = HeaderIndex::empty();
        let parsed = lazy::index_headers_into(raw, &lazy_head, &mut lazy_hdrs, &mut idx).unwrap();
        assert_eq!(parsed, span_req.headers_slice());

        let expected_idx = HeaderIndex::from_headers(raw, span_req.headers_slice());
        for kh in [KnownHeader::Host, KnownHeader::ContentType, KnownHeader::ContentLength, KnownHeader::Accept, KnownHeader::UserAgent, KnownHeader::Connection, KnownHeader::Cookie] {
            assert_eq!(idx.contains(kh), expected_idx.contains(kh), "contains mismatch for {kh:?} on {}", String::from_utf8_lossy(raw));
            assert_eq!(idx.has_multiple(kh), expected_idx.has_multiple(kh), "has_multiple mismatch for {kh:?}");
            assert_eq!(idx.get(kh, raw, parsed), expected_idx.get(kh, raw, span_req.headers_slice()));
            let got_all: Vec<&[u8]> = idx.get_all(kh, raw, parsed).collect();
            let exp_all: Vec<&[u8]> = expected_idx.get_all(kh, raw, span_req.headers_slice()).collect();
            assert_eq!(got_all, exp_all);
        }
    }

    // Error paths must leave `index` empty (no stale slots).
    let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n";
    let (lazy_head, _) = parse_head(raw).unwrap();
    let mut small_hdrs = [Header::default(); 1];
    let mut idx = HeaderIndex::empty();
    let mut full_hdrs = [Header::default(); 4];
    lazy::index_headers_into(raw, &lazy_head, &mut full_hdrs, &mut idx).unwrap();
    assert!(idx.contains(KnownHeader::Host));

    assert_eq!(lazy::index_headers_into(raw, &lazy_head, &mut small_hdrs, &mut idx), Err(SpanError::TooManyHeaders));
    assert!(!idx.contains(KnownHeader::Host), "index must be reset on TooManyHeaders");

    let bad_raw = b"GET / HTTP/1.1\r\nHost: ok\r\nBad Name: oops\r\n\r\n";
    let (bad_head, _) = parse_head(bad_raw).unwrap();
    let mut hdrs = [Header::default(); 4];
    assert_eq!(lazy::index_headers_into(bad_raw, &bad_head, &mut hdrs, &mut idx), Err(SpanError::Invalid));
    assert!(!idx.contains(KnownHeader::Host), "index must be reset on Invalid");
}
