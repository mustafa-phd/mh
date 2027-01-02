//! Integration tests for seeded O(1) media negotiation, large-parameter/large-range scaling,
//! incremental HTTP/1.1 resume without byte-0 restarts, and single-pass `lazy::index_headers_into`.

use marbhttp_header::lazy::{self, parse_head};
use marbhttp_header::media::{Accept, AcceptLanguage, OfferedLanguages, OfferedMedia};
use marbhttp_header::span::{self, Error as SpanError, Header, ParseCursor, Request, RequestHead, Response, ResponseHead, SecureConfig, SecureResponseStatus, SecureStatus};
use marbhttp_header::{HeaderIndex, KnownHeader};

#[test]
fn media_buckets_use_randomized_per_table_seeds() {
    fn assert_randomized_seeds(mut sample: impl FnMut() -> u64) {
        let seeds: [u64; 8] = core::array::from_fn(|_| {
            let s = sample();
            assert_ne!(s, 0);
            s
        });
        assert!(seeds[1..].iter().any(|&s| s != seeds[0]));
    }
    let media_types: [&[u8]; 6] = [b"text/html", b"application/json", b"application/xml", b"text/plain", b"image/webp", b"application/octet-stream"];
    assert_randomized_seeds(|| {
        let offered = OfferedMedia::new(&media_types);
        assert_eq!(Accept::parse(b"text/plain;q=0.5, application/json;q=0.9").unwrap().negotiate_offered(&offered), Some(b"application/json".as_slice()));
        offered._bucket_seed()
    });
    let langs: [&[u8]; 6] = [b"en-US", b"fr-FR", b"de-DE", b"es-ES", b"ja-JP", b"ko-KR"];
    assert_randomized_seeds(|| {
        let offered = OfferedLanguages::new(&langs);
        assert_eq!(AcceptLanguage::parse(b"de-DE;q=0.4, ja-JP;q=0.95").unwrap().negotiate_offered(&offered), Some(b"ja-JP".as_slice()));
        offered._bucket_seed()
    });
    let small = OfferedMedia::new(&[b"text/html", b"application/json"]);
    assert_eq!((small._bucket_seed(), Accept::parse(b"application/json").unwrap().negotiate_offered(&small)), (0, Some(b"application/json".as_slice())));
}

#[test]
fn media_negotiation_large_params_beyond_32_and_128() {
    for param_count in [40usize, 140usize] {
        let mut offered_buf = b"application/vnd.example".to_vec();
        let mut accept_buf = b"application/vnd.example".to_vec();
        for i in 0..param_count {
            offered_buf.extend_from_slice(format!(";p{i}=v{i}").as_bytes());
        }
        for i in (0..param_count).rev() {
            let p = if i == 0 { format!(";P{i}=\"v\\{i}\"") } else { format!(";p{i}=v{i}") };
            accept_buf.extend_from_slice(p.as_bytes());
        }
        accept_buf.extend_from_slice(b";q=0.8, text/plain;q=0.5");

        let offered: [&[u8]; 2] = [b"text/plain", offered_buf.as_slice()];
        assert_eq!(Accept::parse(&accept_buf).unwrap().negotiate(&offered), Some(offered_buf.as_slice()));
        let s = String::from_utf8(accept_buf).unwrap().replacen(&format!(";p{}=v{}", param_count - 1, param_count - 1), &format!(";p{}=NO", param_count - 1), 1);
        assert_eq!(Accept::parse(s.as_bytes()).unwrap().negotiate(&offered), Some(b"text/plain".as_slice()));
    }
}

#[test]
fn media_and_language_negotiation_large_offered_and_large_ranges() {
    let offered_strings: Vec<String> = (0..48).map(|i| format!("application/vnd.item{i}+json")).collect();
    let offered_slices: Vec<&[u8]> = offered_strings.iter().map(String::as_bytes).collect();
    let accept = (0..80)
        .map(|i| match i {
            75 => "application/vnd.item47+json;q=0.9".to_string(),
            10 => "application/vnd.item3+json;q=0.4".to_string(),
            _ => format!("application/vnd.other{i}+xml;q=0.7"),
        })
        .collect::<Vec<_>>()
        .join(", ");
    assert_eq!(Accept::parse(accept.as_bytes()).unwrap().negotiate(&offered_slices), Some(offered_slices[47]));
    let accept_zero = format!("{accept}, application/vnd.item47+json;q=0, application/*;q=0.2");
    assert_eq!(Accept::parse(accept_zero.as_bytes()).unwrap().negotiate(&offered_slices), Some(offered_slices[3]));

    let lang_strings: Vec<String> = (0..48).map(|i| format!("en-x-var{i}")).collect();
    let lang_slices: Vec<&[u8]> = lang_strings.iter().map(String::as_bytes).collect();
    let al = (0..64).map(|i| if i == 60 { "en-x-var41;q=0.85".to_string() } else { format!("fr-x-none{i};q=0.5") }).collect::<Vec<_>>().join(", ");
    assert_eq!(AcceptLanguage::parse(al.as_bytes()).unwrap().negotiate(&lang_slices), Some(lang_slices[41]));
}

#[test]
fn incremental_resume_commits_progress_without_byte0_restart() {
    let short_req = b"GET /a HTTP/1.1\r\nHost: x.io\r\nX-A: 1\r\nX-B: 2\r\n\r\n";
    let split = b"GET /a HTTP/1.1\r\nHost: x.io\r\n".len();
    let (mut req, mut cur) = (Request::default(), ParseCursor::default());
    assert!(short_req.len() <= 80 && span::parse_request_resume(&short_req[..split], &mut req, &mut cur) == Err(SpanError::Incomplete));
    assert!(cur.offset() >= split && cur.header_count() == 1);
    let consumed = span::parse_request_resume(short_req, &mut req, &mut cur).unwrap();
    assert_eq!((consumed, req.count, req.headers[0].name.as_slice(short_req), req.headers[2].value.as_slice(short_req), cur.is_fresh()), (short_req.len(), 3, b"Host".as_slice(), b"2".as_slice(), true));

    let long_req = b"POST /api/v1/upload HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: 12\r\nX-Trace: abcdef0123456789\r\n\r\n";
    let mut one_req = Request::default();
    let one_n = span::parse_request(long_req, &mut one_req).unwrap();
    let (mut r_head, mut r_hdrs, mut r_cur, mut max_off, mut final_res) = (RequestHead::default(), [Header::default(); 16], ParseCursor::default(), 0usize, None);
    for end in 1..=long_req.len() {
        match span::parse_request_resume_with_headers(&long_req[..end], &mut r_head, &mut r_hdrs, &mut r_cur) {
            Err(SpanError::Incomplete) => {
                assert!(r_cur.offset() >= max_off);
                max_off = r_cur.offset();
            }
            Ok(n) => {
                final_res = Some(n);
                break;
            }
            Err(e) => panic!("unexpected error at split {end}: {e:?}"),
        }
    }
    assert!(long_req.len() > 80 && max_off > 60);
    assert_eq!((final_res, r_head.count, r_head.version, &r_hdrs[..r_head.count]), (Some(one_n), one_req.count, one_req.version, one_req.headers_slice()));

    let short_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Id: 7\r\n\r\n";
    let rsplit = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n".len();
    let (mut resp, mut resp_cur) = (Response::default(), ParseCursor::default());
    assert_eq!(span::parse_response_resume(&short_resp[..rsplit], &mut resp, &mut resp_cur), Err(SpanError::Incomplete));
    assert!(resp_cur.offset() >= rsplit && resp_cur.header_count() == 1);
    assert_eq!((span::parse_response_resume(short_resp, &mut resp, &mut resp_cur).unwrap(), resp.code, resp.count), (short_resp.len(), 200, 2));

    let block = b"Host: example.com\r\nAccept: */*\r\nUser-Agent: marbhttp/1.0\r\n\r\n";
    let hsplit = b"Host: example.com\r\nAccept: */*\r\n".len();
    let (mut shdrs, mut hcur) = ([Header::default(); 8], ParseCursor::default());
    assert_eq!(span::parse_headers_resume(&block[..hsplit], &mut shdrs, &mut hcur), Err(SpanError::Incomplete));
    assert_eq!((hcur.offset(), hcur.header_count(), span::parse_headers_resume(block, &mut shdrs, &mut hcur).unwrap(), shdrs[2].name.as_slice(block)), (hsplit, 2, (block.len(), 3), b"User-Agent".as_slice()));

    let cfg = SecureConfig::new();
    let (mut s_req, mut s_cur, s_split) = (Request::default(), ParseCursor::default(), b"POST /api/v1/upload HTTP/1.1\r\nHost: api.example.com\r\n".len());
    assert!(matches!(span::parse_request_secure_resume(&long_req[..s_split], &mut s_req, &mut s_cur, &cfg).unwrap(), SecureStatus::Partial));
    assert!(s_cur.offset() >= s_split && s_cur.header_count() == 1);
    assert!(matches!(span::parse_request_secure_resume(long_req, &mut s_req, &mut s_cur, &cfg).unwrap(), SecureStatus::Complete(o) if o.consumed == long_req.len() && s_req.count == 4));

    let long_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nServer: marbhttp\r\nX-Extra: 12345678901234567890\r\n\r\n";
    let (mut sr_head, mut sr_hdrs, mut sr_cur, sr_split) = (ResponseHead::default(), [Header::default(); 16], ParseCursor::default(), b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n".len());
    assert!(matches!(span::parse_response_secure_resume_with_headers(&long_resp[..sr_split], &mut sr_head, &mut sr_hdrs, &mut sr_cur, &cfg).unwrap(), SecureResponseStatus::Partial));
    assert!(sr_cur.offset() >= sr_split && sr_cur.header_count() == 1);
    assert!(matches!(
        span::parse_response_secure_resume_with_headers(long_resp, &mut sr_head, &mut sr_hdrs, &mut sr_cur, &cfg).unwrap(),
        SecureResponseStatus::Complete(o) if o.consumed == long_resp.len() && sr_head.count == 4
    ));
}

#[test]
fn lazy_index_headers_single_pass_parity_and_errors() {
    for raw in [
        b"GET / HTTP/1.1\r\n\r\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: a.co\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n",
        concat!(
            "POST /submit HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: 42\r\n",
            "Accept: text/html\r\nAccept: application/json\r\nUser-Agent: marbhttp-test/1.0\r\n",
            "X-Custom-1: foo\r\nX-Custom-2: bar\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n"
        )
        .as_bytes(),
    ] {
        let (lazy_head, consumed) = parse_head(raw).unwrap();
        let mut span_req = Request::default();
        assert_eq!((consumed, span::parse_request(raw, &mut span_req).unwrap()), (raw.len(), raw.len()));
        let (mut lazy_hdrs, mut idx) = ([Header::default(); 32], HeaderIndex::empty());
        let parsed = lazy::index_headers_into(raw, &lazy_head, &mut lazy_hdrs, &mut idx).unwrap();
        assert_eq!(parsed, span_req.headers_slice());
        let exp = HeaderIndex::from_headers(raw, span_req.headers_slice());
        for kh in [KnownHeader::Host, KnownHeader::ContentType, KnownHeader::ContentLength, KnownHeader::Accept, KnownHeader::UserAgent, KnownHeader::Connection, KnownHeader::Cookie] {
            assert_eq!(
                (idx.contains(kh), idx.has_multiple(kh), idx.get(kh, raw, parsed), idx.get_all(kh, raw, parsed).collect::<Vec<_>>()),
                (exp.contains(kh), exp.has_multiple(kh), exp.get(kh, raw, span_req.headers_slice()), exp.get_all(kh, raw, span_req.headers_slice()).collect::<Vec<_>>())
            );
        }
    }
    let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n";
    let (lazy_head, _) = parse_head(raw).unwrap();
    let mut idx = HeaderIndex::empty();
    lazy::index_headers_into(raw, &lazy_head, &mut [Header::default(); 4], &mut idx).unwrap();
    assert!(idx.contains(KnownHeader::Host));
    assert_eq!(lazy::index_headers_into(raw, &lazy_head, &mut [Header::default(); 1], &mut idx), Err(SpanError::TooManyHeaders));
    assert!(!idx.contains(KnownHeader::Host));

    let bad_raw = b"GET / HTTP/1.1\r\nHost: ok\r\nBad Name: oops\r\n\r\n";
    let (bad_head, _) = parse_head(bad_raw).unwrap();
    assert_eq!(lazy::index_headers_into(bad_raw, &bad_head, &mut [Header::default(); 4], &mut idx), Err(SpanError::Invalid));
    assert!(!idx.contains(KnownHeader::Host));
}
