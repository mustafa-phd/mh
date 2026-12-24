use marbhttp_header::media::{parse_accept_encoding, parse_media_type, AcceptEncoding, MediaError, MediaType};
use marbhttp_header::span::{self, Error as SpanError, Header as SpanHeader, ParseCursor, Request as SpanRequest, Response as SpanResponse, SecureConfig, SecureStatus};
use marbhttp_header::uri::{is_clean_path, normalize_path, percent_decode, NormalizedPath, PathNormError};

#[test]
fn accept_encoding_bitmask_weights_and_rejections() {
    let empty = parse_accept_encoding(b"").unwrap();
    assert_eq!((empty.bits(), empty.rejected_bits(), empty.accepts_identity()), (0, 0, true));
    assert_eq!(parse_accept_encoding(b"  \t , , ").unwrap(), empty);

    let ae = AcceptEncoding::parse(b"GZIP, Br;q=0.9, ZStd;Q=0.800, deflate; q=0.5, identity;q=1.000").unwrap();
    assert!(ae.gzip() && ae.br() && ae.zstd() && ae.deflate() && ae.identity() && !ae.wildcard());
    assert!(ae.accepts(AcceptEncoding::GZIP | AcceptEncoding::BR | AcceptEncoding::ZSTD | AcceptEncoding::DEFLATE));
    assert!(ae.accepts_identity());

    // RFC 9110 §8.4.1.3 x-gzip alias + unknown valid tokens ignored.
    let xg = parse_accept_encoding(b"compress, X-GZip;q=1., lz4;q=0.2").unwrap();
    assert!(xg.gzip() && !xg.br() && !xg.zstd() && !xg.deflate());

    // Explicit q=0 rejection overrides wildcard `*`.
    let rej = parse_accept_encoding(b"*, gzip;q=0, br;q=0.000, deflate;q=0.").unwrap();
    assert!(rej.wildcard());
    assert!(!rej.gzip() && !rej.br() && !rej.deflate());
    assert!(rej.is_rejected(AcceptEncoding::GZIP));
    assert!(rej.is_rejected(AcceptEncoding::BR));
    assert!(rej.is_rejected(AcceptEncoding::DEFLATE));
    assert!(!rej.accepts(AcceptEncoding::GZIP));
    assert!(!rej.accepts(AcceptEncoding::BR));
    assert!(!rej.accepts(AcceptEncoding::DEFLATE));
    assert!(rej.accepts(AcceptEncoding::ZSTD));
    assert!(rej.accepts_identity());

    // Duplicate coding with q=0 stays rejected fail-closed regardless of order.
    let d1 = parse_accept_encoding(b"gzip, gzip;q=0").unwrap();
    let d2 = parse_accept_encoding(b"gzip;q=0, gzip").unwrap();
    assert!(!d1.gzip() && d1.is_rejected(AcceptEncoding::GZIP));
    assert!(!d2.gzip() && d2.is_rejected(AcceptEncoding::GZIP));

    // Identity rejection semantics (RFC 9110 §12.5.3).
    assert!(!parse_accept_encoding(b"identity;q=0").unwrap().accepts_identity());
    assert!(!parse_accept_encoding(b"*;q=0").unwrap().accepts_identity());
    assert!(!parse_accept_encoding(b"gzip, *;q=0").unwrap().accepts_identity());
    assert!(parse_accept_encoding(b"identity;q=0.001, *;q=0").unwrap().accepts_identity());

    // Merge preserves explicit q=0 rejections.
    let mut merged = parse_accept_encoding(b"gzip, br").unwrap();
    merged.merge(parse_accept_encoding(b"zstd, gzip;q=0").unwrap());
    assert!(!merged.gzip() && merged.is_rejected(AcceptEncoding::GZIP) && merged.br() && merged.zstd());

    // Invalid syntax and weights fail closed.
    for bad in [b"gzip;q=2".as_slice(), b"gzip;q=1.001", b"gzip;q=1.0000", b"gzip;q=0.0000", b"gzip;q=", b"gzip;q=abc", b"gzip;level=5", b"gzip;q = 0.5", b"gzip br", b";q=0.5", b"gzip/br"] {
        assert!(parse_accept_encoding(bad).is_err(), "expected error for {:?}", core::str::from_utf8(bad));
    }
    assert_eq!(parse_accept_encoding(b"gzip;q=1.5"), Err(MediaError::InvalidWeight));
    assert_eq!(parse_accept_encoding(b"gzip br"), Err(MediaError::InvalidAcceptEncoding));
}

#[test]
fn content_type_media_type_and_params_iter() {
    let plain = MediaType::parse(b"  text/plain  ").unwrap();
    assert_eq!((plain.ty, plain.subtype), (b"text".as_slice(), b"plain".as_slice()));
    assert!(plain.is_type(b"TEXT", b"Plain"));
    assert!(!plain.is_type(b"text", b"html"));
    assert_eq!((plain.charset(), plain.boundary(), plain.params().next()), (None, None, None));

    let html = parse_media_type(b"text/html; charset=UTF-8").unwrap();
    assert_eq!((html.ty, html.subtype, html.charset(), html.boundary()), (b"text".as_slice(), b"html".as_slice(), Some(b"UTF-8".as_slice()), None));

    // Quoted strings with semicolons, spaces, escaped quotes/backslashes, and empty `;` segments.
    let mp = parse_media_type(br#"multipart/form-data; ; boundary="----WebKit;Form=123"; note="a\"b\\c"; CHARSET="utf-8" ; "#).unwrap();
    assert!(mp.is_type(b"multipart", b"form-data"));
    assert_eq!(mp.boundary(), Some(b"----WebKit;Form=123".as_slice()));
    assert_eq!(mp.charset(), Some(b"utf-8".as_slice()));
    assert_eq!(mp.param(b"NOTE"), Some(br#"a\"b\\c"#.as_slice()));
    assert_eq!(mp.param(b"missing"), None);

    let mut it = mp.params();
    assert_eq!(it.next(), Some((b"boundary".as_slice(), b"----WebKit;Form=123".as_slice())));
    assert_eq!(it.next(), Some((b"note".as_slice(), br#"a\"b\\c"#.as_slice())));
    assert_eq!(it.next(), Some((b"CHARSET".as_slice(), b"utf-8".as_slice())));
    assert_eq!(it.next(), None);
    assert_eq!(it.next(), None);

    // Empty quoted parameter value is valid per RFC 9110.
    let eq = parse_media_type(b"application/octet-stream; name=\"\"").unwrap();
    assert_eq!(eq.param(b"name"), Some(b"".as_slice()));

    // Fail-closed invalid media types & parameters.
    for bad in [
        b"".as_slice(),
        b"text",
        b"text/",
        b"/html",
        b"text / html",
        b"text/html; charset=",
        b"text/html; charset = utf-8",
        b"text/html; charset=\"unterminated",
        b"text/html; charset=\"bad\x00nul\"",
        b"text/html; charset=\"bad\x7fdel\"",
        b"text/html; charset=\"bad\\\x00\"",
        b"text/html; charset=\"trailing\\",
        b"text/html; a=1 b=2",
        b"text/html extra",
        b"text/html; =val",
    ] {
        assert!(parse_media_type(bad).is_err(), "expected error for {:?}", bad);
    }
    assert_eq!(parse_media_type(b"text"), Err(MediaError::InvalidMediaType));
    assert_eq!(parse_media_type(b"text/html; charset=\"unterminated"), Err(MediaError::InvalidParameter));
}

#[test]
fn uri_path_normalization_and_percent_decoding() {
    let mut out = [0u8; 256];

    // Clean paths across short, 8B SWAR, 16B SSE2, and 32B+ boundaries return Borrowed zero-copy.
    for clean in [b"/".as_slice(), b"/a", b"/api/v1", b"/api/v1/items/42", b"/.well-known/acme-challenge/token-12345", b"/a..b/c.d/..hidden/.env", b"/0123456789abcdef/0123456789abcdef/end"] {
        assert!(is_clean_path(clean), "expected clean: {:?}", core::str::from_utf8(clean));
        let norm = normalize_path(clean, &mut out[..0]).unwrap();
        assert!(norm.is_borrowed());
        assert_eq!(norm.as_bytes(), clean);
        assert_eq!(norm.as_bytes().as_ptr(), clean.as_ptr());

        let dec = percent_decode(clean, &mut out[..0]).unwrap();
        assert!(dec.is_borrowed());
        assert_eq!(dec.as_bytes().as_ptr(), clean.as_ptr());
    }
    assert_eq!(percent_decode(b"", &mut out[..0]).unwrap(), NormalizedPath::Borrowed(b""));
    assert!(!is_clean_path(b""));
    assert!(!is_clean_path(b"relative/path"));

    // Boundary-straddling `//` and `/.` across 8B and 16B chunks.
    for dirty in [b"/012345//789".as_slice(), b"/0123456//89", b"/0123456789abcd//ef", b"/0123456789abcde//f", b"/0123456789abcde/.", b"/0123456789abcde/..", b"/0123456789abcde/../x", b"/0123456789abcde/./x"] {
        assert!(!is_clean_path(dirty), "expected dirty: {:?}", core::str::from_utf8(dirty));
        let norm = normalize_path(dirty, &mut out).unwrap();
        assert!(!norm.is_borrowed());
    }

    // Normalization & percent-decoding matrix (RFC 3986 §5.2.4 + slash collapsing).
    for &(inp, exp) in &[
        (b"//a///b".as_slice(), b"/a/b".as_slice()),
        (b"///", b"/"),
        (b"/a///", b"/a/"),
        (b"/a/./b", b"/a/b"),
        (b"/a/b/.", b"/a/b/"),
        (b"/a/b/..", b"/a/"),
        (b"/a/..", b"/"),
        (b"/..", b"/"),
        (b"/.", b"/"),
        (b"/../../../etc/passwd", b"/etc/passwd"),
        (b"/a/b/c/../../d", b"/a/d"),
        (b"/a%20b/c%2Dd", b"/a b/c-d"),
        (b"/a/%2e%2e/b", b"/b"),
        (b"/a/%2E/b", b"/a/b"),
        (b"/a%2fb", b"/a/b"),
        (b"/a%2Fb%2f..%2Fc", b"/a/c"),
        (b"/a/..hidden/./file", b"/a/..hidden/file"),
        (b"/a/b//c/../", b"/a/b/"),
    ] {
        let norm = normalize_path(inp, &mut out).unwrap();
        assert!(!norm.is_borrowed());
        assert_eq!(norm.as_bytes(), exp, "input={:?}", core::str::from_utf8(inp));
    }

    // Percent-decode standalone behavior.
    let dec = percent_decode(b"hello%20world%21%c3%a9", &mut out).unwrap();
    assert!(!dec.is_borrowed());
    assert_eq!(dec.as_bytes(), b"hello world!\xc3\xa9");

    // Fail-closed security rejections: raw NUL, encoded NUL `%00`, invalid hex, empty, relative, small buf.
    for nul_case in [b"/\0".as_slice(), b"/a\0b", b"/0123456789abcdef\0tail", b"/a//b\0c", b"/a%00b", b"/0123456789abcdef%00"] {
        assert!(!is_clean_path(nul_case));
        assert_eq!(normalize_path(nul_case, &mut out), Err(PathNormError::EmbeddedNul));
        assert_eq!(percent_decode(nul_case, &mut out), Err(PathNormError::EmbeddedNul));
    }
    for bad_hex in [b"/%".as_slice(), b"/%2", b"/%ZZ", b"/%2g", b"/%g2", b"/a%20%"] {
        assert_eq!(normalize_path(bad_hex, &mut out), Err(PathNormError::InvalidPercentEncoding));
        assert_eq!(percent_decode(bad_hex, &mut out), Err(PathNormError::InvalidPercentEncoding));
    }
    assert_eq!(normalize_path(b"", &mut out), Err(PathNormError::Empty));
    assert_eq!(normalize_path(b"no/leading/slash", &mut out), Err(PathNormError::InvalidPath));
    assert_eq!(normalize_path(b"/a//b/c", &mut out[..3]), Err(PathNormError::BufferTooSmall));
    assert_eq!(percent_decode(b"abc%20def", &mut out[..4]), Err(PathNormError::BufferTooSmall));
}

#[test]
fn resumable_parsers_preserve_progress_without_rescanning_byte_zero() {
    // 1. parse_request_resume: partial progress preserved and bytes 0..cursor.offset() never rescanned.
    let raw_req = b"GET /api/v1/orders HTTP/1.1\r\nHost: api.example.com\r\nX-One: alpha\r\nX-Two: beta\r\n\r\n";
    let cut1 = b"GET /api/v1/orders HTTP/1.1\r\nHost: api.example.com\r\nX-One: alpha\r\nX-Tw".len();
    let (mut req, mut cur) = (SpanRequest::default(), ParseCursor::new());
    assert!(cur.is_fresh());
    assert_eq!(span::parse_request_resume(&raw_req[..cut1], &mut req, &mut cur), Err(SpanError::Incomplete));
    assert!(!cur.is_fresh());
    assert_eq!(cur.header_count(), 2);
    assert_eq!(req.count, 2);
    assert_eq!(req.method_slice(raw_req), b"GET");
    assert_eq!(req.path_slice(raw_req), b"/api/v1/orders");
    assert_eq!(req.header_slice(raw_req, 0), (b"Host".as_slice(), b"api.example.com".as_slice()));
    assert_eq!(req.header_slice(raw_req, 1), (b"X-One".as_slice(), b"alpha".as_slice()));
    let committed = cur.offset();
    assert_eq!(committed, b"GET /api/v1/orders HTTP/1.1\r\nHost: api.example.com\r\nX-One: alpha\r\n".len());

    // Poison bytes 0..committed with NULs: a parser that rescans from byte 0 would return Err(Invalid).
    let mut poisoned = raw_req.to_vec();
    poisoned[..committed].fill(0);
    assert_eq!(span::parse_request_resume(&poisoned, &mut req, &mut cur), Ok(raw_req.len()));
    assert!(cur.is_fresh());
    assert_eq!(req.count, 3);
    assert_eq!(req.header_slice(&poisoned, 2), (b"X-Two".as_slice(), b"beta".as_slice()));
    // Previously captured spans still point to the original offsets in raw_req.
    assert_eq!(req.method_slice(raw_req), b"GET");
    assert_eq!(req.path_slice(raw_req), b"/api/v1/orders");
    assert_eq!(req.header_slice(raw_req, 0), (b"Host".as_slice(), b"api.example.com".as_slice()));
    assert_eq!(req.header_slice(raw_req, 1), (b"X-One".as_slice(), b"alpha".as_slice()));

    // 2. parse_headers_resume: verify non-rescanning on standalone header block.
    let raw_hdrs = b"Host: api.example.com\r\nX-One: alpha\r\nX-Two: beta\r\n\r\n";
    let hcut = b"Host: api.example.com\r\nX-One: alpha\r\nX-Two: be".len();
    let (mut hs, mut hcur) = ([SpanHeader::default(); 8], ParseCursor::new());
    assert_eq!(span::parse_headers_resume(&raw_hdrs[..hcut], &mut hs, &mut hcur), Err(SpanError::Incomplete));
    assert_eq!(hcur.header_count(), 2);
    let h_committed = hcur.offset();
    assert_eq!(h_committed, b"Host: api.example.com\r\nX-One: alpha\r\n".len());
    let mut poisoned_h = raw_hdrs.to_vec();
    poisoned_h[..h_committed].fill(0);
    assert_eq!(span::parse_headers_resume(&poisoned_h, &mut hs, &mut hcur), Ok((raw_hdrs.len(), 3)));
    assert!(hcur.is_fresh());
    assert_eq!((hs[2].name.as_slice(&poisoned_h), hs[2].value.as_slice(&poisoned_h)), (b"X-Two".as_slice(), b"beta".as_slice()));

    // 3. parse_response_resume: verify non-rescanning across status-line + headers.
    let raw_resp = b"HTTP/1.1 200 OK\r\nServer: marb\r\nContent-Length: 0\r\n\r\n";
    let rcut = b"HTTP/1.1 200 OK\r\nServer: marb\r\nContent-Len".len();
    let (mut resp, mut rcur) = (SpanResponse::default(), ParseCursor::new());
    assert_eq!(span::parse_response_resume(&raw_resp[..rcut], &mut resp, &mut rcur), Err(SpanError::Incomplete));
    assert_eq!((resp.code, rcur.header_count()), (200, 1));
    let r_committed = rcur.offset();
    assert_eq!(r_committed, b"HTTP/1.1 200 OK\r\nServer: marb\r\n".len());
    let mut poisoned_r = raw_resp.to_vec();
    poisoned_r[..r_committed].fill(0);
    assert_eq!(span::parse_response_resume(&poisoned_r, &mut resp, &mut rcur), Ok(raw_resp.len()));
    assert!(rcur.is_fresh());
    assert_eq!((resp.code, resp.count), (200, 2));
    assert_eq!(resp.header_slice(&poisoned_r, 1), (b"Content-Length".as_slice(), b"0".as_slice()));

    // 4. parse_request_secure_resume: monotonic cursor progress across multiple refills.
    let (mut sreq, mut scur, cfg) = (SpanRequest::default(), ParseCursor::new(), SecureConfig::default());
    let cut_a = b"GET /api/v1".len();
    let cut_b = b"GET /api/v1/orders HTTP/1.1\r\nHost: api.example.com\r\n".len();
    assert_eq!(span::parse_request_secure_resume(&raw_req[..cut_a], &mut sreq, &mut scur, &cfg), Ok(SecureStatus::Partial));
    assert!(!scur.is_fresh());
    let off_a = scur.offset();
    assert!(off_a > 0);
    assert_eq!(span::parse_request_secure_resume(&raw_req[..cut_b], &mut sreq, &mut scur, &cfg), Ok(SecureStatus::Partial));
    assert!(scur.offset() > off_a);
    assert_eq!(scur.header_count(), 1);
    let Ok(SecureStatus::Complete(out)) = span::parse_request_secure_resume(raw_req, &mut sreq, &mut scur, &cfg) else {
        panic!("expected Complete");
    };
    assert!(scur.is_fresh());
    assert_eq!((out.consumed, out.header_count), (raw_req.len(), 3));
}
