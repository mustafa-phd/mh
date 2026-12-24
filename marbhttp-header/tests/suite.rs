use core::mem::MaybeUninit;
use marbhttp_header::lazy::{self, LazyHead};
use marbhttp_header::range::{
    coalesce_byte_ranges, format_content_range, format_unsatisfied_content_range, parse_byte_ranges_into, parse_range_header, resolve_byte_ranges, resolve_byte_ranges_coalesced, ByteRangeSpec, ContentRange, RangeError,
    ResolvedByteRange,
};
use marbhttp_header::span::diagnostic::{
    diagnose_headers as d_hdr, diagnose_headers_with_cap as d_hdr_c, diagnose_headers_with_config as d_hdr_cfg, diagnose_request as d_req, diagnose_request_with_cap as d_req_c, diagnose_request_with_config as d_req_cfg,
    diagnose_response as d_resp, diagnose_response_with_cap as d_resp_c, diagnose_response_with_config as d_resp_cfg, SyntaxDiagnostic as Diag, SyntaxErrorKind as Kind,
};
use marbhttp_header::span::{
    self, get_header_in, Error as SErr, Header as SHeader, HeadersIter, ParseCursor, Request as SRequest, RequestHead, RequestN, Response as SResponse, ResponseHead, ResponseN, Span, SpanConfig,
};
use marbhttp_header::{parse_chunk_size, parse_headers, Error, Header, InvalidChunkSize, ParserConfig, Request, Response, Status, EMPTY_HEADER};
use marbhttp_header_secure::{
    validate_preparsed_request_headers as sv_req, validate_preparsed_response_headers as sv_resp, ParseError as PErr, SecureConfig, SecureError as SE, SecureMetadata, SecureResponseStatus, SecureStatus,
};

macro_rules! def_items { ($($it:item)*) => { $($it)* }; }

def_items! {
    type Hdr<'a> = (&'a str, &'a [u8]);
    const N: usize = 4;
    const MAX_HEADERS: usize = 48;
    const MAX_TOTAL: usize = 1_048_576;
    fn chk_h(got: &[Header], exp: &[Hdr]) { assert_eq!(got.len(), exp.len()); for (h, &(n, v)) in got.iter().zip(exp) { assert_eq!((h.name, h.value), (n, v)); } }
    fn chk_req(c: &ParserConfig, b: &[u8], e: marbhttp_header::Result<usize>, h: Option<&[Hdr]>) {
        let mut hs = [EMPTY_HEADER; N]; let mut r = Request::new(&mut hs[..]); assert_eq!(c.parse_request(&mut r, b), e);
        if let Some(h) = h { assert_eq!((r.method, r.path, r.version), (Some("GET"), Some("/"), Some(1))); chk_h(r.headers, h); }
    }
    fn chk_resp(c: &ParserConfig, b: &[u8], e: marbhttp_header::Result<usize>, h: Option<&[Hdr]>) {
        let mut hs = [EMPTY_HEADER; N]; let mut r = Response::new(&mut hs[..]); assert_eq!(c.parse_response(&mut r, b), e);
        if let Some(h) = h { assert_eq!((r.version, r.code, r.reason), (Some(1), Some(200), Some("OK"))); chk_h(r.headers, h); }
    }
    fn mk(f: fn(&mut ParserConfig) -> &mut ParserConfig) -> ParserConfig { let mut c = ParserConfig::default(); f(&mut c); c }
    fn pad(pre: &[u8], n: usize, fill: u8, suf: &[u8]) -> Vec<u8> { let mut b = Vec::with_capacity(pre.len() + n + suf.len()); b.extend_from_slice(pre); b.resize(b.len() + n, fill); b.extend_from_slice(suf); b }
    fn g(h: &str) -> Vec<u8> { format!("GET / HTTP/1.1\r\nHost: a\r\n{h}\r\n").into_bytes() }
    fn r2(h: &str) -> Vec<u8> { format!("HTTP/1.1 200 OK\r\n{h}\r\n").into_bytes() }
    fn lcg(st: &mut u64) -> u64 { *st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); *st >> 33 }
    fn req_hdrs(pre: &[u8], n: usize, tail: &[u8]) -> Vec<u8> { let mut b = pre.to_vec(); for i in 0..n { b.extend_from_slice(format!("X{i}: v\r\n").as_bytes()); } b.extend_from_slice(tail); b }
    fn req(b: &[u8]) -> Result<usize, SErr> { span::parse_request(b, &mut SRequest::default()) }
    fn resp(b: &[u8]) -> Result<usize, SErr> { span::parse_response(b, &mut SResponse::default()) }
    fn sec(b: &[u8]) -> Result<SecureStatus, SE> { sec_c(b, &SecureConfig::default()) }
    fn sec_c(b: &[u8], c: &SecureConfig) -> Result<SecureStatus, SE> { span::parse_request_secure(b, &mut SRequest::default(), c) }
    fn sresp_c(b: &[u8], c: &SecureConfig) -> Result<SecureResponseStatus, SE> { span::parse_response_secure(b, &mut SResponse::default(), c) }
    fn sec_err(b: &[u8]) -> SE { sec(b).unwrap_err() }
    fn sec_ok(b: &[u8]) -> bool { matches!(sec(b), Ok(SecureStatus::Complete(_))) }
    fn sec_c_ok(b: &[u8], c: &SecureConfig) -> bool { matches!(sec_c(b, c), Ok(SecureStatus::Complete(_))) }
    fn trickle<T, E>(buf: &[u8], mut f: impl FnMut(&[u8]) -> Option<Result<T, E>>) -> Result<T, E> { (0..=buf.len()).find_map(|i| f(&buf[..i])).unwrap() }
    fn tr_err<T>(buf: &[u8], mut f: impl FnMut(&[u8]) -> Result<T, SErr>) -> Result<T, SErr> { trickle(buf, |s| match f(s) { Err(SErr::Incomplete) => None, r => Some(r) }) }
    fn tr_rng<T, E>(buf: &[u8], rng: &mut u64, step: usize, mut f: impl FnMut(&[u8]) -> Option<Result<T, E>>) -> Result<T, E> {
        let mut p = 0; while p < buf.len() { p = (p + 1 + (lcg(rng) as usize % step)).min(buf.len()); if let Some(r) = f(&buf[..p]) { return r; } } panic!("tr_rng")
    }
    fn fused_eq_pre(buf: &[u8], cfg: &SecureConfig, is_req: bool) -> Result<SecureMetadata, SE> {
        let (f, e) = if is_req {
            let f = sec_c(buf, cfg).map(|s| match s { SecureStatus::Complete(o) => SecureMetadata::_new(o.content_length, o.is_chunked, o.host, o.upgrade, o.h2c_upgrade, o.connection), SecureStatus::Partial => panic!("partial") });
            let mut n = SRequest::default(); span::parse_request(buf, &mut n).unwrap(); (f, sv_req(buf, n.headers_slice(), cfg, Some(n.path), n.version, Some(n.method)))
        } else {
            let f = sresp_c(buf, cfg).map(|s| match s { SecureResponseStatus::Complete(o) => SecureMetadata::_new(o.content_length, o.is_chunked, None, o.upgrade, o.h2c_upgrade, o.connection), SecureResponseStatus::Partial => panic!("partial") });
            let mut n = SResponse::default(); span::parse_response(buf, &mut n).unwrap(); (f, sv_resp(buf, n.headers_slice(), cfg, n.version, Some(n.code)))
        };
        assert_eq!(f, e); e
    }
    const RESP_VALID: &str = "HTTP/1.1 200 OK\r\n\r\n|HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello|HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n|HTTP/1.0 200 OK\r\nContent-Length: 12\r\n\r\n|HTTP/1.1 204 No Content\r\nX-Req-Id: abc\r\n\r\n|HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n|HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n|HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n|HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n|HTTP/1.1 200 \r\nContent-Length: 0\r\n\r\n|\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc|HTTP/1.1 200 OK\r\nHost: a.example\r\nHost: b.example\r\nContent-Length: 1\r\n\r\nx|\r\nHTTP/1.1 200 Very Long Reason Phrase That Spans Multiple SWAR Words For Testing\r\nX-One:   spaced   \r\nContent-Length: 3\r\n\r\nabc";
    const RESP_ERR: &[(&str, SE)] = &[
        ("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n", SE::DuplicateContentLength),
        ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", SE::DuplicateTransferEncoding),
        ("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", SE::ContentLengthAndTransferEncoding),
        ("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", SE::MalformedTransferEncoding),
        ("HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", SE::MalformedTransferEncoding),
        ("HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n", SE::UnexpectedBody),
        ("HTTP/1.1 101 Switching Protocols\r\nTransfer-Encoding: chunked\r\n\r\n", SE::UnexpectedBody),
        ("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", SE::UnexpectedBody),
        ("HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n", SE::UnexpectedBody),
        ("HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n", SE::UnexpectedBody),
        ("HTTP/1.1 200 OK\r\nX_Custom: 1\r\n\r\n", SE::UnderscoreInHeaderName),
        ("HTTP/1.1 200 OK\r\nConnection: content-length\r\n\r\n", SE::ConnectionListsFramingHeader),
        ("HTTP/1.1 200 OK\r\nContent-Length: 12abc\r\n\r\n", SE::MalformedContentLength),
    ];

    #[test] fn request_response_and_config_matrix() {
        let def = ParserConfig::default();
        for &(buf, p, hdrs) in &[
            (&b"GET / HTTP/1.1\r\n\r\n"[..], "/", &[][..]), (b"GET /thing?data=a^ HTTP/1.1\r\n\r\n", "/thing?data=a^", &[]),
            (b"GET / HTTP/1.1\r\nHost: \tfoo.com\t \r\nCookie: \t \r\n\r\n", "/", &[("Host", b"foo.com".as_slice()), ("Cookie", b"")]),
            (b"GET / HTTP/1.1\r\nUser-Agent: 1234567890some\tagent\r\n\r\n", "/", &[("User-Agent", b"1234567890some\tagent")]),
            (b"GET / HTTP/1.1\r\nA: A\r\nB: B\r\nC: C\r\nD: D\r\n\r\n", "/", &[("A", b"A"), ("B", b"B"), ("C", b"C"), ("D", b"D")]),
            (b"GET / HTTP/1.1\r\nHost: foo.com\r\nUser-Agent: \xe3\x81\xb2\xe3/1.0\r\n\r\n", "/", &[("Host", b"foo.com"), ("User-Agent", b"\xe3\x81\xb2\xe3/1.0")]),
            (b"GET / HTTP/1.1\nHost: foo.bar\n\n", "/", &[("Host", b"foo.bar")]), (b"\r\n\r\nGET / HTTP/1.1\r\n\r\n", "/", &[]), (b"\n\nGET /\\?wayne\\=5 HTTP/1.1\n\n", "/\\?wayne\\=5", &[]),
        ] { let (mut hs, mut r); hs = [EMPTY_HEADER; N]; r = Request::new(&mut hs); assert_eq!((r.parse(buf), r.method, r.path, r.version), (Ok(Status::Complete(buf.len())), Some("GET"), Some(p), Some(1))); chk_h(r.headers, hdrs); }
        for b in "G|GET |GET / HTTP/1.1\r\n\r|GET / HTTP/1.|GET / ".split('|') { chk_req(&def, b.as_bytes(), Ok(Status::Partial), None); }
        for (b, e) in [("GET\n/ HTTP/1.1\r\n\r\n", Error::Token), ("GET / HTTP/1!", Error::Version), (" / HTTP/1.1\r\n\r\n", Error::Token), ("GET  HTTP/1.1\r\n\r\n", Error::Token)] { chk_req(&def, b.as_bytes(), Err(e), None); }
        for &(buf, v, code, reason, hdrs) in &[
            (&b"HTTP/1.1 200 OK\r\n\r\n"[..], 1u8, 200u16, "OK", &[][..]), (b"HTTP/1.0 403 Forbidden\nServer: foo.bar\n\n", 0, 403, "Forbidden", &[("Server", b"foo.bar".as_slice())]),
            (b"HTTP/1.1 200 \r\n\r\n", 1, 200, "", &[]), (b"HTTP/1.1 200\r\nFoo: bar\r\n\r\n", 1, 200, "", &[("Foo", b"bar")]),
            (b"HTTP/1.1 101 Switching Protocols\t\r\n\r\n", 1, 101, "Switching Protocols\t", &[]), (b"HTTP/1.1 200 X\xFFZ\r\n\r\n", 1, 200, "", &[]), (b"\n\nHTTP/1.1 200 OK\n\n", 1, 200, "OK", &[]),
        ] { let mut hs = [EMPTY_HEADER; N]; let mut r = Response::new(&mut hs); assert_eq!((r.parse(buf), r.version, r.code, r.reason), (Ok(Status::Complete(buf.len())), Some(v), Some(code), Some(reason))); chk_h(r.headers, hdrs); }
        chk_resp(&def, b"HTTP/1.1 200 \x00\r\n\r\n", Err(Error::Status), None);
        chk_resp(&def, b"HTTP/1.1 200", Ok(Status::Partial), None);
        let (rws, ign_r, fold, sbf) = (b"HTTP/1.1 200 OK\r\nAccess : true\r\nBread: baguette\r\n\r\n", mk(|c| c.ignore_invalid_headers_in_responses(true)), mk(|c| c.allow_obsolete_multiline_headers_in_responses(true)), mk(|c| c.allow_space_before_first_header_name(true)));
        chk_resp(&def, rws, Err(Error::HeaderName), None);
        chk_resp(&mk(|c| c.allow_spaces_after_header_name_in_responses(true)), rws, Ok(Status::Complete(rws.len())), Some(&[("Access", b"true"), ("Bread", b"baguette")]));
        chk_resp(&ign_r, rws, Ok(Status::Complete(rws.len())), Some(&[("Bread", b"baguette")]));
        chk_req(&mk(|c| c.ignore_invalid_headers_in_requests(true)), b"GET / HTTP/1.1\r\nHost : x\r\n\r\n", Ok(Status::Complete(28)), None);
        for (b, v) in [(&b"HTTP/1.1 200 OK\r\nF: \r\n   \r\n hi\r\n\r\n"[..], &b"hi"[..]), (b"HTTP/1.1 200 OK\r\nF: hi  \r\n \r\n lo\r\n\r\n", b"hi  \r\n \r\n lo"), (b"HTTP/1.1 200 OK\r\nF:   \r\n \r\n\r\n", b"")] { chk_resp(&def, b, Err(Error::HeaderName), None); chk_resp(&fold, b, Ok(Status::Complete(b.len())), Some(&[("F", v)])); }
        chk_resp(&mk(|c| c.allow_multiple_spaces_in_response_status_delimiters(true)), b"HTTP/1.1   200  OK\r\n\r\n", Ok(Status::Complete(22)), Some(&[]));
        chk_req(&mk(|c| c.allow_multiple_spaces_in_request_line_delimiters(true)), b"GET  /    HTTP/1.1\r\n\r\n", Ok(Status::Complete(22)), Some(&[]));
        chk_resp(&sbf, b"HTTP/1.1 200 OK\r\n A: 1\r\n\r\n", Ok(Status::Complete(26)), Some(&[("A", b"1")]));
        chk_req(&sbf, b"GET / HTTP/1.1\r\n \t A: 1\r\n\r\n", Ok(Status::Complete(27)), Some(&[("A", b"1")]));
        chk_req(&sbf, b"GET / HTTP/1.1\r\n A: 1\r\n B: 2\r\n\r\n", Err(Error::HeaderName), None);
        chk_resp(&ign_r, b"HTTP/1.1 200 OK\r\nA\0: 1\r\n\r\n", Err(Error::HeaderName), None);
        chk_resp(&ign_r, b"HTTP/1.1 200 OK\r\nA: \x01\r\nB: 2\r\n\r\n", Ok(Status::Complete(31)), Some(&[("B", b"2")]));
    }

    #[test] fn chunk_size_utf8_uninit_bytes_and_uri_suite() {
        for (i, e) in [("0\r\n", Status::Complete((3, 0))), ("3086d\r\n", Status::Complete((7, 198765))), ("5;a=1;b=\"x\\\"y\\\\z\"\r\n", Status::Complete((19, 5))), ("ffffffffffffffff\r\n", Status::Complete((18, u64::MAX))), ("77a65\r", Status::Partial), ("5;a=\"unclosed", Status::Partial)] { assert_eq!(parse_chunk_size(i.as_bytes()), Ok(e)); }
        for i in "567f8a\rfoo|1ffffffffffffffff\r\n|\r\n|;x\r\n|5;\0\r\n|5;foo bar*\r\n|5   \r\n|5;a=1 \r\n|5;a=\"\\\r\"\r\n".split('|') { assert_eq!(parse_chunk_size(i.as_bytes()), Err(InvalidChunkSize)); }
        for (ok, bs) in [(true, &[0xC2, 0x80][..]), (true, &[0xF4, 0x8F, 0xBF, 0xBF]), (false, &[0xC0, 0x80]), (false, &[0xED, 0xA0, 0x80]), (false, &[0xFF])] { assert_eq!(Request::new(&mut [EMPTY_HEADER; N]).parse(&[&b"GET /"[..], bs, b" HTTP/1.1\r\n\r\n"].concat()).is_ok(), ok); }
        let (raw, mut dst) = (b"Host: example.com\r\nX-Test:  val \t\r\n\r\ntrailing", [EMPTY_HEADER; N]);
        assert!(matches!(parse_headers(raw, &mut dst), Ok(Status::Complete((37, h))) if h.len() == 2));
        assert_eq!(parse_headers(raw, &mut [EMPTY_HEADER; 1]), Err(Error::TooManyHeaders));
        let (mut u, mut r, mut u2, mut p, mut u3, mut p2) = ([MaybeUninit::uninit(); 4], Request::new(&mut []), [MaybeUninit::uninit(); 4], Response::new(&mut []), [MaybeUninit::uninit(); 4], Response::new(&mut []));
        assert_eq!((r.parse_with_uninit_headers(b"GET /ok HTTP/1.1\r\nHost: a\r\n\r\n", &mut u), ParserConfig::default().parse_response_with_uninit_headers(&mut p, b"HTTP/1.1 200 OK\r\nS: 1\r\n\r\n", &mut u2), p2.parse_with_uninit_headers(b"HTTP/1.1 200 OK\r\nS: 1\r\n\r\n", &mut u3)), (Ok(Status::Complete(29)), Ok(Status::Complete(25)), Ok(Status::Complete(25))));
        chk_h(r.headers, &[("Host", b"a")]); chk_h(p.headers, &[("S", b"1")]); chk_h(p2.headers, &[("S", b"1")]);
        let pc_all = ParserConfig::new().with_allow_spaces_after_header_name_in_responses(true).with_allow_obsolete_multiline_headers_in_responses(true).with_allow_multiple_spaces_in_request_line_delimiters(true).with_allow_multiple_spaces_in_response_status_delimiters(true).with_allow_space_before_first_header_name(true).with_ignore_invalid_headers_in_responses(true).with_ignore_invalid_headers_in_requests(true);
        assert!(pc_all.spaces_after_header_name_in_responses_are_allowed() && pc_all.obsolete_multiline_headers_in_responses_are_allowed() && pc_all.multiple_spaces_in_request_line_delimiters_are_allowed() && pc_all.multiple_spaces_in_response_status_delimiters_are_allowed() && pc_all.space_before_first_header_name_is_allowed() && pc_all.invalid_headers_in_responses_are_ignored() && pc_all.invalid_headers_in_requests_are_ignored());
        for path in "/|/foo/bar?a=b&c=d|/%20b%20?%20d%20|/foo/[61:24:74]:98|/a/%2f/c|/%E4%BD%A0%E5%A5%BD|/%60%7B%7D?`{}|/?'|/\\.\\./|https://example.com:443/".split('|') {
            let s = format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n"); let mut hs = [EMPTY_HEADER; N]; let mut rq = Request::new(&mut hs); assert_eq!((rq.parse(s.as_bytes()), rq.path), (Ok(Status::Complete(s.len())), Some(path)));
        }
    }

    #[test] fn range_matrix() {
        use {ByteRangeSpec as S, RangeError as E};
        let mut buf = [S::From(0); 8];
        for &(inp, exp) in &[
            (&b"bytes=0-499"[..], &[S::FromTo(0, 499)][..]), (b"BYTES=0-0", &[S::FromTo(0, 0)]), (b" \tByTeS= 500-999 , 1000- , -500 \t", &[S::FromTo(500, 999), S::From(1000), S::Suffix(500)]),
            (b"bytes=0-18446744073709551615", &[S::FromTo(0, u64::MAX)]), (b"bytes=18446744073709551615-", &[S::From(u64::MAX)]), (b"bytes=-18446744073709551615", &[S::Suffix(u64::MAX)]), (b"bytes=0000000123456789-999999999999999999", &[S::FromTo(123_456_789, 999_999_999_999_999_999)]),
        ] { let n = parse_byte_ranges_into(inp, &mut buf).unwrap(); let it: Vec<_> = parse_range_header(inp).unwrap().map(Result::unwrap).collect(); assert_eq!((&buf[..n], it.as_slice()), (exp, exp)); }
        for (err, cases) in [(E::InvalidUnit, "|items=0-1|bytes =0-1"), (E::Empty, "bytes=|bytes= \t "), (E::InvalidSyntax, "bytes=-|bytes=0 -1|bytes=0-1,|bytes=,0-1|bytes=0-1,,2-3|bytes=abc-1|bytes=0-1-2"), (E::InvalidBounds, "bytes=10-5"), (E::Overflow, "bytes=18446744073709551616-|bytes=0-18446744073709551616|bytes=-99999999999999999999")] {
            assert!(!format!("{err}").is_empty());
            for inp in cases.split('|') { assert_eq!(parse_byte_ranges_into(inp.as_bytes(), &mut buf[..4]), Err(err)); assert_eq!(parse_range_header(inp.as_bytes()).map(|mut it| { let e = it.find_map(Result::err).unwrap(); assert_eq!(it.next(), None); e }).unwrap_or_else(|e| e), err); }
        }
        assert!(!format!("{}", E::TooManyRanges).is_empty());
        assert_eq!((parse_byte_ranges_into(b"bytes=00000000\x80-1", &mut buf[..4]), parse_byte_ranges_into(b"bytes=0-1,2-3", &mut buf[..1])), (Err(E::InvalidSyntax), Err(E::TooManyRanges)));
        for (sp, len, exp) in [(S::FromTo(0, 10), 0, None), (S::FromTo(10, 20), 10, None), (S::FromTo(5, 99), 10, Some((5, 9))), (S::From(5), 10, Some((5, 9))), (S::Suffix(0), 10, None), (S::Suffix(3), 10, Some((7, 9))), (S::Suffix(50), 10, Some((0, 9)))] { assert_eq!(sp.resolve(len), exp.map(|(start, end)| ResolvedByteRange { start, end })); }
        let (r, mut out) = (S::FromTo(2, 5).resolve(10).unwrap(), [ResolvedByteRange { start: 0, end: 0 }; 2]);
        assert_eq!((r.len(), r.is_empty(), resolve_byte_ranges(&[S::FromTo(0, 1), S::Suffix(0), S::From(8)], 10, &mut out), resolve_byte_ranges(&[S::FromTo(0, 1), S::From(8)], 10, &mut out[..1])), (4, false, Ok(2), Err(E::TooManyRanges)));
        for b in 0u8..=255 { assert_eq!(parse_byte_ranges_into(&[b'b', b'y', b't', b'e', b's', b'=', b, b'-'], &mut buf[..1]).is_ok(), b.is_ascii_digit()); }
    }

    #[test] fn lazy_parse_head_get_header_folded_and_checked() {
        let scalar_blank = |b: &[u8], mut j: usize| -> Option<usize> { while j < b.len() { if (b[j] == b'\r' && b.get(j + 1) == Some(&b'\n')) || b[j] == b'\n' { return Some(j); } j += b[j..].iter().position(|&c| c == b'\n').map_or(b.len() - j, |k| k + 1); } None };
        let head_at = |he: usize| LazyHead { headers_start: 16, headers_end: he as u32, ..Default::default() };
        for b in [&b"GET / HTTP/1.0\r\n\r\nGET /x HTTP/1.1\r\nHost: a\r\n\r\n"[..], b"GET / HTTP/1.1\nHost: a\n\nbody", b"GET / HTTP/1.1\r\nHost: a\r\n\nbody", b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nCookie: name=wookie\r\n\r\n"] {
            for len in 0..=b.len() { if let Ok((h, n)) = lazy::parse_head(&b[..len]) { let e = scalar_blank(&b[..len], h.headers_start as usize).unwrap(); assert_eq!((h.headers_end as usize, n), (e, e + if b[..len].get(e..e + 2) == Some(b"\r\n") { 2 } else { 1 })); } }
        }
        let mut st = 0x0123_4567_89ab_cdef_u64;
        let mut nxt = || { st ^= st << 13; st ^= st >> 7; st ^= st << 17; st };
        for _ in 0..5000 {
            let mut b = b"GET /x HTTP/1.1".to_vec();
            for _ in 0..(1 + (nxt() % 4) as usize) {
                b.extend_from_slice(if nxt() % 2 == 0 { b"\r\n" } else { b"\n" }); b.extend((0..(3 + (nxt() % 5) as usize)).map(|_| b'a' + (nxt() % 26) as u8)); b.extend_from_slice(b": "); b.extend((0..(1 + (nxt() % 16) as usize)).map(|_| b'a' + (nxt() % 26) as u8));
            }
            b.extend_from_slice(if nxt() % 2 == 0 { b"\r\n\r\n" } else { b"\n\n" });
            let (h, n) = lazy::parse_head(&b).unwrap();
            assert_eq!(scalar_blank(&b, h.headers_start as usize), Some(h.headers_end as usize));
            assert!(n == h.headers_end as usize + 1 || n == h.headers_end as usize + 2);
        }
        let hb = b"POST /up HTTP/1.1\r\nHost: a\r\nContent-Length: 1048577\r\n\r\n";
        assert_eq!((lazy::parse_head(&pad(hb, MAX_TOTAL + 1, b'x', b"")), lazy::parse_head(&pad(b"GET / HTTP/1.1\r\nX: ", MAX_TOTAL + 1, b'a', b""))), (lazy::parse_head(hb), Err(SErr::Invalid)));
        for bad in [&b"GET /caf\xc3"[..], b"GET /a\x00b", b"GET /0123456789\x00abc"] { assert_eq!(lazy::parse_head(bad), Err(SErr::Invalid)); }
        for vl in [4095usize, 4096, 4128, 4160] {
            let mut b = [pad(b"GET / HTTP/1.1\r\nHost: a\r\nCookie: ", 128, b'z', b"\r\n"), pad(b"X-Big: \t ", vl, b'b', b"  \r\nX-End: ok\r\n")].concat();
            let h = head_at(b.len()); b.extend_from_slice(b"\r\n");
            assert_eq!((lazy::get_header(&b, &h, b"X-Big").unwrap().len as usize, lazy::get_header(&b, &h, b"X-End").unwrap().as_slice(&b), lazy::get_header(&b, &h, b"Z-Missing")), (vl, b"ok".as_slice(), None));
        }
        let chk_hdr = |b: &[u8], q: &[u8]| lazy::get_header_checked(b, &lazy::parse_head(b).unwrap().0, q);
        for p in [0usize, 15, 16, 31, 32, 63, 64, 128, 160] {
            for (suf, fold) in [(&b"\r\nX: 1\r\n\r\n"[..], false), (b"\r\n cont\r\n\r\n", true), (b"\r\n\tcont\r\n\r\n", true), (b"\r nofold\r\n\r\n", false)] { let f = pad(b"GET / HTTP/1.1\r\nHost: ", p, b'a', suf); assert_eq!(lazy::has_folded_line(&f, &lazy::parse_head(&f).unwrap().0), fold); }
            for bad in ": empty\r\n|nocolon\r\n| fold: v\r\n|\tfold: v\r\n|Sp : v\r\n|CR: a\rb\r\n".split('|') { assert_eq!(chk_hdr(&[pad(b"GET / HTTP/1.1\r\nHost: ", p, b'c', b"\r\n"), bad.as_bytes().to_vec(), b"\r\n".to_vec()].concat(), b"Host"), Err(SErr::Invalid)); }
        }
        for &bad in b"()<>@,;\\\"/[]?={} \t\x00\x1f\x7f\x80\xff" { assert_eq!(chk_hdr(&[pad(b"GET / HTTP/1.1\r\nHost: ", 64, b'd', b"\r\nX"), vec![bad], b"Y: v\r\n\r\n".to_vec()].concat(), b"Host"), Err(SErr::Invalid)); }
        for bv in [0x00u8, 0x01, 0x08, 0x1f, 0x7f, b'\t', 0x80, 0xff] { assert_eq!(chk_hdr(&[pad(b"GET / HTTP/1.1\r\nHost: ok\r\nX-V: ", 64, b'e', b""), vec![bv], b"t\r\n\r\n".to_vec()].concat(), b"X-V").is_ok(), bv == b'\t' || bv >= 0x80); }
        let s = b"GET / HTTP/1.1\r\nHost: a\r\nCookie: c=1";
        for (h, fold, ok) in [(head_at(s.len()), false, false), (head_at(16), false, true), (LazyHead { headers_start: 20, headers_end: 16, ..Default::default() }, true, false), (head_at(999), true, false)] { assert_eq!((lazy::has_folded_line(s, &h), lazy::get_header_checked(s, &h, b"Host").is_ok()), (fold, ok)); }
    }

    #[test] fn span_syntax_methods_and_stale_reset() {
        for m in "DELEXY|CONNXXX|OPTIxxx|TRACx|PATCx|POSTAL|DELETEX|GETX".split('|') { let b = format!("{m} / HTTP/1.1\r\nHost: a\r\n\r\n"); assert!(req(b.as_bytes()).is_ok()); assert_eq!(sec_err(b.as_bytes()), SE::UnknownMethod); }
        let (tb, mut o) = (b"GET / HTTP/1.1\r\nHost: a.example\r\nX:   v   \r\n\r\n", SRequest::default());
        span::parse_request(tb, &mut o).unwrap();
        assert_eq!(o.header_slice(tb, 1), (b"X".as_slice(), b"v".as_slice()));
        assert!(req(b"GET / HTTP/1.1\r\nHost: a\tb\r\n\r\n").is_ok() && req(&g("Content-Length: 5\r\nContent-Length: 5\r\n")).is_ok());
        let (cfg, mut out) = (SecureConfig::default(), SRequest::default());
        span::parse_request(&g("X: y\r\n"), &mut out).unwrap();
        assert_eq!((span::parse_request(&g("Bad\x00: v\r\n"), &mut out), out.count, out.method, out.path, out.version, out.headers[0], out.headers[1]), (Err(SErr::Invalid), 0, Span::default(), Span::default(), 0, SHeader::default(), SHeader::default()));
        span::parse_request_secure(&g("X: y\r\n"), &mut out, &cfg).unwrap();
        assert_eq!((span::parse_request_secure(b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", &mut out, &cfg), out.count, out.headers[0]), (Err(SE::TooManyLeadingEmptyLines), 0, SHeader::default()));
        span::parse_request(&g("X: y\r\n"), &mut out).unwrap();
        assert_eq!(out.count, 2);
        span::parse_request(b"GET / HTTP/1.1\r\nHost: b\r\n\r\n", &mut out).unwrap();
        assert_eq!((out.count, out.headers[1]), (1, SHeader::default()));
        let b = b"GET / HTTP/1.1\r\nHost: a.example\r\nX: y\r\n\r\n";
        span::parse_request(b, &mut out).unwrap();
        let mut forged = out.clone(); forged.headers[0].name = Span { off: u32::MAX, len: 10 };
        assert_eq!((out.header_slice_checked(b, 0), out.header_slice_checked(b, 2), forged.header_slice_checked(b, 0)), (Some((b"Host".as_slice(), b"a.example".as_slice())), None, None));
        let rw = |k: usize| req_hdrs(b"GET / HTTP/1.1\r\nHost: a\r\n", k.saturating_sub(1), b"\r\n");
        let (mut r128, b100) = (RequestN::<128>::default(), rw(100));
        assert_eq!((span::parse_request(&b100, &mut r128).unwrap(), r128.count, r128.header_slice(&b100, 99)), (b100.len(), 100, (b"X98".as_slice(), b"v".as_slice())));
        assert_eq!((span::parse_request(&rw(129), &mut RequestN::<128>::default()), span::parse_request(b"GET / HTTP/1.1\r\n\r\n", &mut RequestN::<0>::default()), span::parse_request(&rw(1), &mut RequestN::<0>::default()), sec_err(&rw(49))), (Err(SErr::TooManyHeaders), Ok(18), Err(SErr::TooManyHeaders), SE::TooLarge));
        assert!(matches!(span::parse_request_secure_default(&b100, &mut RequestN::<128>::default()), Ok(SecureStatus::Complete(o)) if o.header_count == 100));
        assert_eq!((span::parse_request_secure(&b100, &mut RequestN::<128>::default(), &cfg.with_max_headers(48)), sec_err(&req_hdrs(b"GET / HTTP/1.1\r\nHost: a\r\nBad Name: x\r\n", 70, b"\r\n"))), (Err(SE::TooLarge), SE::Parse(PErr::Invalid)));
        for first in [b" Fold: v\r\n\r\n".as_slice(), b"\tFold: v\r\n\r\n", b"\x00bad: v\r\n\r\n"] { assert_eq!(sec_err(&req_hdrs(b"GET / HTTP/1.1\r\nHost: a\r\n", 47, first)), SE::Parse(PErr::Invalid)); }
        for c in (0u8..32).filter(|&b| !matches!(b, 9 | 10 | 13)).chain([127]) { assert_eq!(span::parse_request_resume(&[b"GET / HTTP/1.1\r\nHost: a\r\nX: a\t".as_slice(), &[c], b"b\r\n\r\n"].concat(), &mut SRequest::default(), &mut ParseCursor::default()), Err(SErr::Invalid)); }
        assert_eq!((req(&pad(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", MAX_TOTAL, b'a', b"")), req(&pad(b"GET / HTTP/1.1\r\nHost: a\r\n", MAX_TOTAL + 16, b'a', b""))), (Ok(27), Err(SErr::Invalid)));
    }

    #[test] fn span_secure_request_rules_hosts_limits_and_precedence() {
        let Ok(SecureStatus::Complete(o)) = sec(b"GET / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\n\r\nhello") else { panic!() };
        assert_eq!((o.consumed, o.content_length, o.is_chunked, o.header_count, o.version, o.host.is_some()), (54, Some(5), false, 2, 1, true));
        let Ok(SecureStatus::Complete(o)) = sec(b"GET / HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n") else { panic!() };
        assert_eq!((o.is_chunked, o.content_length), (true, None));
        assert!(sec_ok(b"GET / HTTP/1.0\r\nX: y\r\n\r\n"));
        for (h, w) in [
            ("Content-Length: 5\r\nContent-Length: 5\r\n", SE::DuplicateContentLength), ("Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n", SE::DuplicateTransferEncoding),
            ("Content-Length: 5\r\nTransfer-Encoding: chunked\r\n", SE::ContentLengthAndTransferEncoding), ("Host: b\r\n", SE::DuplicateHost),
            ("Transfer-Encoding: gzip\r\n", SE::MalformedTransferEncoding), ("Transfer-Encoding: chunked, identity\r\n", SE::MalformedTransferEncoding),
            ("Transfer-Encoding: gzip, chunked\r\n", SE::MalformedTransferEncoding), ("X_Forwarded_For: 1.2.3.4\r\n", SE::UnderscoreInHeaderName), ("Content_Length: 5\r\n", SE::UnderscoreInHeaderName),
        ] { assert_eq!(sec_err(&g(h)), w); }
        for &(b, w) in &[
            ("GET / HTTP/1.1\r\nX: y\r\n\r\n", SE::MissingHost), ("GET / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n", SE::MalformedTransferEncoding),
            ("GET http://a.example/path HTTP/1.1\r\nHost: b.example\r\n\r\n", SE::HostAuthorityMismatch), ("CONNECT a.corp:443 HTTP/1.1\r\nHost: b.com:443\r\n\r\n", SE::HostAuthorityMismatch),
            ("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:8443\r\n\r\n", SE::HostAuthorityMismatch), ("CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n", SE::MalformedRequestTarget),
            ("GET * HTTP/1.1\r\nHost: a\r\n\r\n", SE::MalformedRequestTarget), ("GET //evil.com/path HTTP/1.1\r\nHost: a\r\n\r\n", SE::MalformedRequestTarget),
            ("GET http:/evil.com HTTP/1.1\r\nHost: a\r\n\r\n", SE::MalformedRequestTarget), ("GET /path#frag HTTP/1.1\r\nHost: a\r\n\r\n", SE::MalformedRequestTarget),
            ("CONNECT /path HTTP/1.1\r\nHost: a\r\n\r\n", SE::MalformedRequestTarget), ("GET http://user@evil.com/ HTTP/1.0\r\n\r\n", SE::MalformedRequestTarget),
            ("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: 5\r\n\r\n", SE::UnexpectedBody), ("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nTransfer-Encoding: chunked\r\n\r\n", SE::UnexpectedBody),
            ("GET / HTTP/1.1\nHost: a\n\n", SE::BareLineEnding), ("GET / HTTP/1.1\r\nHost: a\nX: y\r\n\r\n", SE::BareLineEnding), ("\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", SE::TooManyLeadingEmptyLines),
        ] { assert_eq!(sec_err(b.as_bytes()), w); }
        for v in "+5|5 5|5,5||99999999999999999999999999".split('|') { assert_eq!(sec_err(&g(&format!("Content-Length: {v}\r\n"))), SE::MalformedContentLength); }
        let (def, te) = (SecureConfig::default(), SecureConfig::new().with_allow_te_list(true));
        assert!(sec_c_ok(&g("Transfer-Encoding: gzip, chunked\r\n"), &te) && sec_c(&g("Transfer-Encoding: chunked, chunked\r\n"), &te) == Err(SE::MalformedTransferEncoding));
        for h in "evil.com@legit.com|legit.com/a|legit.com:80:8080|legit.com:abc|[::1||.a.com|a..com|a[0].com|a%zz.com|[:::::::]|[::1%eth0]|[1:2:3:4:5:6:7:8:9]|[12345::1]|[:::]|[1::2::3]|[:1]|[:::1]|[1:::2]|[1::2:3:4:5:6:7:8]|[1:2:3:4:5:6:7]".split('|') { assert_eq!(sec_err(format!("GET / HTTP/1.1\r\nHost: {h}\r\n\r\n").as_bytes()), SE::MalformedHost, "{h}"); }
        for h in "legit.com:|[::1]:8080|example.com:80|example.com.|[::]|[::1]|[1::]|[1::2]|[2001:db8::1]|[1::2:3:4:5:6:7]|[1:2:3:4:5:6:7:8]|[::ffff:192.0.2.1]|[1:2:3:4:5:6:192.0.2.1]|a%20b.example".split('|') { assert!(sec_ok(format!("GET / HTTP/1.1\r\nHost: {h}\r\n\r\n").as_bytes()), "{h}"); }
        for ok in "GET /path?q=1 HTTP/1.1\r\nHost: a\r\n\r\n|GET http://a.example/path HTTP/1.1\r\nHost: a.example\r\n\r\n|OPTIONS * HTTP/1.1\r\nHost: a.example\r\n\r\n|CONNECT Example.COM:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n|\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n".split('|') { assert!(sec_ok(ok.as_bytes())); }
        let (us, lead) = (def.with_strict_no_underscores(false), def.with_max_leading_empty_lines(4));
        assert!(sec_c_ok(&g("X_Foo: v\r\n"), &us));
        for nm in ["H_ost", "_Host", "Host_", "Content_Length"] { assert_eq!(sec_c(&g(&format!("{nm}: v\r\n")), &us), Err(SE::UnderscoreInHeaderName)); }
        assert!(sec_c_ok(b"GET / HTTP/1.1\nHost: a\n\n", &def.with_strict_crlf(false)) && sec_c_ok(b"\r\n\r\n\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", &lead));
        assert_eq!(sec_c(b"\r\n\r\n\r\n\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", &lead), Err(SE::TooManyLeadingEmptyLines));
        assert!(matches!(sec(&pad(b"POST /up HTTP/1.1\r\nHost: a\r\nContent-Length: 1048577\r\n\r\n", MAX_TOTAL + 1, b'a', b"")), Ok(SecureStatus::Complete(o)) if o.content_length == Some(1_048_577)));
        assert_eq!((sec_err(&pad(b"GET / HTTP/1.1\r\nHost: a\r\nX: ", 70_000, b'a', b"")), sec(b"GET / HTTP/1.1\r\nHost: a"), sec_c(&pad(b"GET / HTTP/1.1\r\nHost: a\r\nX: ", 20_000, b'a', b"\r\n\r\n"), &def.with_max_head(16_384))), (SE::TooLarge, Ok(SecureStatus::Partial), Err(SE::TooLarge)));
        let (cv, gp, vx, tight) = (def.with_max_value(128), |n, c, s| pad(b"GET / HTTP/1.1\r\nHost: a.com\r\n", n, c, s), |n| pad(b"GET / HTTP/1.1\r\nHost: a.com\r\nX: ", n, b'v', b"\r\n\r\n"), def.with_max_headers(1));
        assert!(matches!(span::parse_request_secure_default(&gp(256, b'A', b": v\r\n\r\n"), &mut SRequest::default()), Ok(SecureStatus::Complete(_))));
        assert_eq!((span::parse_request_secure_default(&gp(257, b'A', b": v\r\n\r\n"), &mut SRequest::default()), sec_c_ok(&vx(128), &cv), sec_c(&vx(129), &cv)), (Err(SE::TooLarge), true, Err(SE::TooLarge)));
        for (b, c, e) in [
            (pad(b"GET / HTTP/1.1\r\nHost: bad..host\r\n", 300, b'A', b": v\r\n\r\n"), def, SE::MalformedHost), (pad(b"GET / HTTP/1.1\r\nHost: a.com\r\nX: ", 200, b'v', b"\r\nX-B: 1\n\r\n"), cv, SE::BareLineEnding),
            (pad(b"FOOBAR / HTTP/1.1\r\nHost: a.com\r\nX: ", 200, b'v', b"\r\n\r\n"), cv, SE::UnknownMethod), (b"FOOBAR / HTTP/1.1\nHost: a\r\nX-2: 2\r\n\r\n".to_vec(), tight, SE::BareLineEnding), (b"FOOBAR / HTTP/1.1\r\nHost: a\r\nX-2: 2\r\n\r\n".to_vec(), tight, SE::UnknownMethod),
        ] { let (mut o, mut cur) = (SRequest::default(), ParseCursor::default()); assert_eq!((sec_c(&b, &c), span::parse_request_secure_resume(&b, &mut o, &mut cur, &c)), (Err(e), Err(e))); }
        let (rc, mut ro, mut rcur) = (b"HTTP/1.1 200 OK\nX-1: 1\r\nX-2: 2\r\n\r\n", SResponse::default(), ParseCursor::default());
        assert_eq!((sresp_c(rc, &tight), span::parse_response_secure_resume(rc, &mut ro, &mut rcur, &tight)), (Err(SE::TooLarge), Err(SE::TooLarge)));
    }

    #[test] fn span_resume_request_response_and_headers() {
        let (cfg, mut rng, z) = (SecureConfig::default(), 0xfeed_faceu64, ParseCursor::default());
        for full in [b"GET /a HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\n".to_vec(), req_hdrs(b"GET /index HTTP/1.1\r\nHost: example.com\r\n", 38, b"Cookie: a=b\r\n\r\n"), pad(b"POST /up HTTP/1.1\r\nHost: a.com\r\nContent-Length: 10\r\nX-L: ", 1500, b'a', b"\r\n\r\n")] {
            let (mut so, mut sso, mut o, mut c) = (SRequest::default(), SRequest::default(), SRequest::default(), z);
            let (sr, ssr) = (span::parse_request(&full, &mut so).unwrap(), span::parse_request_secure(&full, &mut sso, &cfg).unwrap());
            assert_eq!((span::parse_request_resume(&full, &mut o, &mut c), &o, c), (Ok(sr), &so, z));
            assert_eq!((tr_err(&full, |s| span::parse_request_resume(s, &mut o, &mut c)), &o, c), (Ok(sr), &so, z));
            assert_eq!((tr_rng(&full, &mut rng, 197, |s| match span::parse_request_secure_resume(s, &mut o, &mut c, &cfg) { Ok(SecureStatus::Partial) => None, r => Some(r) }), &o, c), (Ok(ssr), &sso, z));
            assert_eq!(trickle(&full, |s| match span::parse_request_secure_default_resume(s, &mut o, &mut c) { Ok(SecureStatus::Partial) => None, r => Some(r) }), Ok(ssr));
        }
        let (emp, mut eo, mut ec) = ([b"\r\n".repeat(128), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec()].concat(), SRequest::default(), z);
        assert_eq!(tr_err(&emp, |s| span::parse_request_resume(s, &mut eo, &mut ec)), Ok(emp.len()));
        for b in "\r\n|\n|X-A: 1\r\n\r\n|X-A:  \tval\t  \r\nX-Empty:\r\n\r\nbody|X-Long: 0123456789abcdef0123456789abcdef0123456789abcdef01234\r\n\r\n".split('|') {
            let (mut sh, mut rh, mut cur) = ([SHeader::default(); 16], [SHeader::default(); 16], z);
            let (end, cnt) = span::parse_headers(b.as_bytes(), &mut sh).unwrap();
            assert_eq!((tr_err(b.as_bytes(), |s| span::parse_headers_resume(s, &mut rh, &mut cur)), &rh[..cnt], cur), (Ok((end, cnt)), &sh[..cnt], z));
        }
        for &b in &[&b"\rX"[..], b" bad: 1\r\n\r\n", b": val\r\n\r\n", b"NoColon\r\n\r\n", b"X-A: a\x00b\r\n\r\n"] {
            let mut c = z; assert_eq!((span::parse_headers(b, &mut [SHeader::default(); 8]), span::parse_headers_resume(b, &mut [SHeader::default(); 8], &mut c), c), (Err(SErr::Invalid), Err(SErr::Invalid), z));
        }
        for s in RESP_VALID.split('|') {
            let (b, mut r1, mut r2, mut o, mut c) = (s.as_bytes(), SResponse::default(), SResponse::default(), SResponse::default(), z);
            let (sn, sst) = (span::parse_response(b, &mut r1).unwrap(), span::parse_response_secure(b, &mut r2, &cfg).unwrap());
            assert_eq!((tr_err(b, |x| span::parse_response_resume(x, &mut o, &mut c)), &o, c), (Ok(sn), &r1, z));
            assert_eq!((trickle(b, |x| match span::parse_response_secure_default_resume(x, &mut o, &mut c) { Ok(SecureResponseStatus::Partial) => None, r => Some(r) }), &o, c), (Ok(sst), &r2, z));
        }
        for &(s, e) in RESP_ERR {
            let (mut o, mut c) = (SResponse::default(), z);
            assert_eq!((trickle(s.as_bytes(), |x| match span::parse_response_secure_resume(x, &mut o, &mut c, &cfg) { Ok(SecureResponseStatus::Partial) => None, r => Some(r) }), o.count, o.code, c), (Err(e), 0, 0, z));
        }
        let len_cfg = SecureConfig::new().with_strict_crlf(false);
        for s in "\nHTTP/1.1 200 OK\r\n\r\n|HTTP/1.1 200 OK\n\r\n|HTTP/1.1 200\n\r\n|HTTP/1.1 200 \n\r\n|HTTP/1.1 200 OK\r\nX-A: 1\n\r\n|HTTP/1.1 200 OK\r\nX-A: 1   \n\r\n|HTTP/1.1 200 OK\r\nX-A: 1\r\n\n|HTTP/1.1 200 OK\r\n\n|HTTP/1.1 200 OK\nX-A: 1\n\n".split('|') {
            let (mut o, mut c) = (SResponse::default(), z);
            assert_eq!(span::parse_response_secure_resume(s.as_bytes(), &mut o, &mut c, &cfg), Err(SE::BareLineEnding));
            assert!(matches!(span::parse_response_secure_resume(s.as_bytes(), &mut o, &mut c, &len_cfg), Ok(SecureResponseStatus::Complete(_))));
        }
    }

    #[test] fn span_response_diff_layout_fused_and_iter_lookup() {
        #[cfg(target_pointer_width = "64")]
        assert_eq!((core::mem::size_of::<SRequest>(), core::mem::size_of::<SResponse>(), core::mem::offset_of!(SRequest, headers), core::mem::offset_of!(SResponse, headers)), (800, 792, 28, 20));
        assert_eq!((core::mem::size_of::<Result<usize, SErr>>(), SErr::Incomplete.to_string(), SErr::Invalid.to_string(), SErr::TooManyHeaders.to_string()), (16, "incomplete HTTP message".into(), "invalid HTTP syntax".into(), "too many HTTP headers".into()));
        let diff = |b: &[u8]| {
            let (mut so, mut sh) = (SResponse::default(), [EMPTY_HEADER; MAX_HEADERS]);
            let (sr, mut r) = (span::parse_response(b, &mut so), Response::new(&mut sh));
            match (sr, r.parse(b)) {
                (Ok(n), Ok(Status::Complete(rn))) => {
                    assert_eq!((n, Some(so.version), Some(so.code), so.count), (rn, r.version, r.code, r.headers.len()));
                    for (i, h) in r.headers.iter().enumerate().take(so.count) { assert_eq!(so.header_slice(b, i), (h.name.as_bytes(), h.value)); }
                }
                (Err(SErr::Incomplete), Ok(Status::Partial)) | (Err(SErr::Invalid), Err(_)) => {}
                (a, c) => panic!("diff {a:?} vs {c:?}"),
            }
        };
        for &c in &[
            &b"HTTP/1.1 200 OK\r\n\r\n"[..], b"HTTP/1.0 404 Not Found\r\nServer: test\r\n\r\n", b"HTTP/1.1 200 \r\nHost: a\r\n\r\n", b"HTTP/1.1 200\r\nHost: a\r\n\r\n", b"HTTP/1.1 200\nHost: a\n\n", b"\r\nHTTP/1.1 301 Moved\r\nLocation: /\r\n\r\n",
            b"HTTP/1.1 200 OK\twith\ttab\r\nX-Val: a\tb\r\n\r\n", b"HTTP/1.1 200 A very long reason phrase that crosses 32 and 64 byte SIMD block boundaries easily!!\r\nX-Long: 0123456789abcdef0123456789abcdef\r\n\r\n",
            b"HTTP/2.0 200 OK\r\n\r\n", b"HTTP/1.1 20a OK\r\n\r\n", b"HTTP/1.1 2000 OK\r\n\r\n", b"HTTP/1.1 200 O\x00K\r\n\r\n", b"HTTP/1.1 200 OK\r\nBad Name: 1\r\n\r\n", b"HTTP/1.1 200 OK\r\nX: bad\x01val\r\n\r\n",
        ] { diff(c); for cut in 0..c.len() { diff(&c[..cut]); } }
        let b49 = req_hdrs(b"HTTP/1.1 200 OK\r\n", 49, b"\r\n");
        assert_eq!((resp(&b49), span::parse_response(&b49, &mut ResponseN::<64>::default())), (Err(SErr::TooManyHeaders), Ok(b49.len())));
        let (cfg, lcrlf) = (SecureConfig::default(), SecureConfig::new().with_strict_crlf(false));
        for s in RESP_VALID.split('|') { let _ = fused_eq_pre(s.as_bytes(), &cfg, false); }
        for &(s, e) in RESP_ERR { assert_eq!(fused_eq_pre(s.as_bytes(), &cfg, false), Err(e)); }
        for b in "GET / HTTP/1.1\nHost: a.com\r\n\r\n|GET / HTTP/1.0\n\r\n|GET / HTTP/1.1\r\nHost: a.com\nX: 1\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\n\n|GET / HTTP/1.0\r\n\n".split('|') { assert_eq!(fused_eq_pre(b.as_bytes(), &cfg, true), Err(SE::BareLineEnding)); assert!(fused_eq_pre(b.as_bytes(), &lcrlf, true).is_ok()); }
        for b in "HTTP/1.1 200 OK\nContent-Length: 5\r\n\r\n|HTTP/1.1 204 No Content\n\r\n|HTTP/1.1 200 OK\r\nContent-Length: 5\n\r\n|HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\n|HTTP/1.1 204 No Content\r\n\n".split('|') {
            let (bb, mut o) = (b.as_bytes(), SResponse::default()); span::parse_response(bb, &mut o).unwrap();
            assert_eq!(span::validate_preparsed_response_headers(bb, o.headers_slice(), &cfg, o.version, Some(o.code)), Err(SE::BareLineEnding));
            assert!(span::validate_preparsed_response_headers(bb, o.headers_slice(), &lcrlf, o.version, Some(o.code)).is_ok() && fused_eq_pre(bb, &cfg, false) == Err(SE::BareLineEnding) && fused_eq_pre(bb, &lcrlf, false).is_ok());
        }
        let (rb, mut r) = (b"GET /test HTTP/1.1\r\nHost: a.example\r\nX-Dup: first\r\nContent-Type: text/plain\r\nx-dup: second\r\n\r\n", SRequest::default());
        span::parse_request(rb, &mut r).unwrap();
        let mut it = r.headers_iter(rb);
        assert_eq!((it.len(), it.next(), it.next_back(), r.get_header(rb, b"HOST"), r.get_header(rb, b"X-DUP"), r.get_header(rb, b"Missing")), (4, Some((b"Host".as_slice(), b"a.example".as_slice())), Some((b"x-dup".as_slice(), b"second".as_slice())), Some(b"a.example".as_slice()), Some(b"first".as_slice()), None));
        let mut lbuf = b"GET / HTTP/1.1\r\n".to_vec();
        for len in 1..=32usize { lbuf.extend((0..len).map(|i| b'A' + (i % 26) as u8)); lbuf.extend_from_slice(format!(": v{len}\r\n").as_bytes()); }
        lbuf.extend_from_slice(b"\r\n");
        let mut lr = SRequest::default(); span::parse_request(&lbuf, &mut lr).unwrap();
        for len in 1..=32usize { assert_eq!(lr.get_header(&lbuf, &(0..len).map(|i| b'a' + (i % 26) as u8).collect::<Vec<_>>()), Some(format!("v{len}").as_bytes())); }
    }

    #[test] fn span_uninit_slice_apis_diagnostics_and_config() {
        let (req_b, resp_b, hdr_b) = (b"GET /items?a=1 HTTP/1.1\r\nHost: api.example.com\r\nX-One: 1\r\nX-Two: 2\r\n\r\n", b"HTTP/1.1 200 OK\r\nServer: mh\r\nContent-Length: 4\r\nX-Tag: v1\r\n\r\nbody", b"Host: api.example.com\r\nX-One: 1\r\nX-Two: 2\r\n\r\n");
        let (cfg, mut breq, mut bresp, mut rh, mut rph) = (SecureConfig::default(), SRequest::default(), SResponse::default(), RequestHead::default(), ResponseHead::default());
        let ((rn, rpn), mut uh, mut uph, mut uhd) = ((span::parse_request(req_b, &mut breq).unwrap(), span::parse_response(resp_b, &mut bresp).unwrap()), [const { MaybeUninit::<SHeader>::uninit() }; 8], [const { MaybeUninit::<SHeader>::uninit() }; 8], [const { MaybeUninit::<SHeader>::uninit() }; 8]);
        assert_eq!((span::parse_request_with_uninit_headers(req_b, &mut rh, &mut uh).unwrap(), span::parse_response_with_uninit_headers(resp_b, &mut rph, &mut uph).unwrap()), ((rn, breq.headers_slice()), (rpn, bresp.headers_slice())));
        assert_eq!((span::parse_request_secure_with_uninit_headers(req_b, &mut rh, &mut uh, &cfg).unwrap().1, span::parse_response_secure_with_uninit_headers(resp_b, &mut rph, &mut uph, &cfg).unwrap().1), (breq.headers_slice(), bresp.headers_slice()));
        assert_eq!((span::parse_request_secure_with_uninit_headers(&req_b[..20], &mut rh, &mut uh, &cfg).unwrap().0, span::parse_response_secure_with_uninit_headers(&resp_b[..12], &mut rph, &mut uph, &cfg).unwrap().0), (SecureStatus::Partial, SecureResponseStatus::Partial));
        let (hn, hsl) = span::parse_headers_uninit(hdr_b, &mut uhd).unwrap();
        assert_eq!((hn, hsl.len(), hsl[0].name.as_slice(hdr_b), span::parse_headers_uninit(b"\r\n", &mut []).map(|(n, s)| (n, s.len())), span::parse_headers_uninit(hdr_b, &mut [])), (hdr_b.len(), 3, b"Host".as_slice(), Ok((2, 0)), Err(SErr::TooManyHeaders)));
        let (sc_len, mut shs, mut pc_cur) = (SpanConfig::new().with_allow_spaces_after_header_name_in_responses(true), [SHeader::default(); 8], ParseCursor::new());
        assert_eq!((span::parse_request_with_headers_config(req_b, &mut rh, &mut shs, &sc_len), span::parse_request_with_uninit_headers_config(req_b, &mut rh, &mut uh, &sc_len).map(|(n, s)| (n, s.len()))), (Ok(rn), Ok((rn, 3))));
        assert_eq!((span::parse_response_with_headers_config(resp_b, &mut rph, &mut shs, &sc_len), span::parse_response_with_uninit_headers_config(resp_b, &mut rph, &mut uph, &sc_len).map(|(n, s)| (n, s.len()))), (Ok(rpn), Ok((rpn, 3))));
        assert_eq!(span::parse_headers_uninit_with_config(hdr_b, &mut uhd, &sc_len).map(|(n, s)| (n, s.len())), Ok((hdr_b.len(), 3)));
        assert!(pc_cur.is_fresh());
        assert_eq!(span::parse_request_resume_with_headers_config(req_b, &mut rh, &mut shs, &mut pc_cur, &sc_len), Ok(rn));
        pc_cur.reset();
        assert!(pc_cur.is_fresh());
        assert_eq!(span::parse_response_resume_with_headers_config(resp_b, &mut rph, &mut shs, &mut pc_cur, &sc_len), Ok(rpn));
        for ok in "GET / HTTP/1.1\r\nHost: a\r\n\r\n||GET /foo|GET / HTTP/1.1\r\nHost: a\r\n\r".split('|') { assert_eq!(d_req(ok.as_bytes()), None); }
        for &(b, k, off) in &[
            (&b" / HTTP/1.1\r\n\r\n"[..], Kind::Method, 0usize), (b"G\x00T / HTTP/1.1\r\n\r\n", Kind::Method, 1), (b"GET  HTTP/1.1\r\n\r\n", Kind::Path, 4), (b"GET /a\x00b HTTP/1.1\r\n\r\n", Kind::Path, 6), (b"GET / HTXP/1.1\r\n\r\n", Kind::Version, 8),
            (b"GET / HTTP/1.2\r\n\r\n", Kind::Version, 13), (b"GET / HTTP/1.1X\r\n\r\n", Kind::NewLine, 14), (b"GET / HTTP/1.1\r\n: val\r\n\r\n", Kind::HeaderName, 16), (b"GET / HTTP/1.1\r\nX: a\x01b\r\n\r\n", Kind::HeaderValue, 20), (b"GET / HTTP/1.1\r\nX: a\rX\r\n", Kind::NewLine, 21),
        ] { let d = d_req(b).unwrap(); assert_eq!(d, Diag { kind: k, offset: off }); assert!(d.to_string().contains(&off.to_string())); }
        for &(b, k, off) in &[(&b"HTXP/1.1 200 OK\r\n\r\n"[..], Kind::Version, 2usize), (b"HTTP/1.1 2a0 OK\r\n\r\n", Kind::Status, 10), (b"HTTP/1.1 200 O\x01K\r\n\r\n", Kind::Reason, 14), (b"HTTP/1.1 200 OK\rX\r\n", Kind::NewLine, 16), (b"HTTP/1.1 200 OK\r\nBad Name: 1\r\n\r\n", Kind::HeaderName, 20), (b"HTTP/1.1 200 OK\r\nX: v\x00\r\n\r\n", Kind::HeaderValue, 21)] { assert_eq!(d_resp(b), Some(Diag { kind: k, offset: off })); }
        assert_eq!((d_req_c(b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\n\r\n", 1), d_resp_c(b"HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\n\r\n", 1), d_req(&pad(b"GET / HTTP/1.1\r\nX: ", MAX_TOTAL + 16, b'a', b""))), (Some(Diag { kind: Kind::TooManyHeaders, offset: 22 }), Some(Diag { kind: Kind::TooManyHeaders, offset: 23 }), Some(Diag { kind: Kind::HeadTooLarge, offset: MAX_TOTAL })));
        let mut pc = ParserConfig::default();
        pc.allow_spaces_after_header_name_in_responses(true).allow_obsolete_multiline_headers_in_responses(true).allow_multiple_spaces_in_request_line_delimiters(true).allow_multiple_spaces_in_response_status_delimiters(true).allow_space_before_first_header_name(true).ignore_invalid_headers_in_responses(true).ignore_invalid_headers_in_requests(true);
        let fp = SpanConfig::from(&pc);
        assert!(fp.allow_spaces_after_header_name_in_responses && fp.ignore_invalid_headers_in_requests && !fp.allow_relaxed_header_values);
        for &(b, sc, cnt) in &[
            (b"GET   /a   HTTP/1.1\r\nHost: x\r\n\r\n".as_slice(), SpanConfig::new().with_allow_multiple_spaces_in_request_line_delimiters(true), 1usize), (b"GET / HTTP/1.1\r\n  Host: x\r\nA: 1\r\n\r\n", SpanConfig::new().with_allow_space_before_first_header_name(true), 2),
            (b"GET / HTTP/1.1\r\nBad Line\r\nHost: x\r\n\r\n", SpanConfig::new().with_ignore_invalid_headers_in_requests(true), 1), (b"GET / HTTP/1.1\r\nHost: x\r\nX-C: a\x01\x7fb\r\n\r\n", SpanConfig::new().with_allow_relaxed_header_values(true), 2),
        ] { let (mut r1, mut r2, mut c) = (SRequest::default(), SRequest::default(), ParseCursor::default()); assert_eq!((req(b), span::parse_request_with_config(b, &mut r1, &sc), r1.count, d_req_cfg(b, MAX_HEADERS, &sc), tr_err(b, |p| span::parse_request_resume_with_config(p, &mut r2, &mut c, &sc)), r2.count, c), (Err(SErr::Invalid), Ok(b.len()), cnt, None, Ok(b.len()), cnt, ParseCursor::default())); }
        assert_eq!(span::parse_request_with_config(b"GET / HTTP/1.1\r\nX: a\x00b\r\n\r\n", &mut SRequest::default(), &SpanConfig::new().with_allow_relaxed_header_values(true)), Err(SErr::Invalid));
        for &(b, sc, cnt) in &[
            (b"HTTP/1.1   200   OK\r\nA: 1\r\n\r\n".as_slice(), SpanConfig::new().with_allow_multiple_spaces_in_response_status_delimiters(true), 1usize), (b"HTTP/1.1 200 OK\r\nX-A : 1\r\nX-B\t: 2\r\n\r\n", SpanConfig::new().with_allow_spaces_after_header_name_in_responses(true), 2),
            (b"HTTP/1.1 200 OK\r\nX-Fold: a\r\n b\r\n\tc\r\n\r\n", SpanConfig::new().with_allow_obsolete_multiline_headers_in_responses(true), 1), (b"HTTP/1.1 200 OK\r\nBad Line\r\nX-Ok: 1\r\n\r\n", SpanConfig::new().with_ignore_invalid_headers_in_responses(true), 1), (b"HTTP/1.1 200 OK\r\nX-C: a\x02\x7fb\r\n\r\n", SpanConfig::new().with_allow_relaxed_header_values(true), 1),
        ] { let (mut r1, mut r2, mut c) = (SResponse::default(), SResponse::default(), ParseCursor::default()); assert_eq!((resp(b), span::parse_response_with_config(b, &mut r1, &sc), r1.count, d_resp_cfg(b, MAX_HEADERS, &sc), tr_err(b, |p| span::parse_response_resume_with_config(p, &mut r2, &mut c, &sc)), r2.count, c), (Err(SErr::Invalid), Ok(b.len()), cnt, None, Ok(b.len()), cnt, ParseCursor::default())); }
        let sc = SecureConfig::new().with_allow_spaces_after_header_name_in_responses(true).with_allow_multiple_spaces_in_response_status_delimiters(true).with_allow_relaxed_header_values(true);
        let SecureResponseStatus::Complete(o) = sresp_c(b"HTTP/1.1  200  OK\r\nContent-Length : 5\r\nX-Ctrl: a\x01\x7fb\r\nConnection: keep-alive\r\n\r\n", &sc).unwrap() else { panic!() };
        assert_eq!((o.code, o.content_length, o.should_keep_alive(), o.connection.has_keep_alive(), sresp_c(&r2("Content-Length : 1\r\nContent-Length : 2\r\n"), &sc)), (200, Some(5), true, true, Err(SE::DuplicateContentLength)));
        let SecureStatus::Complete(ro) = sec(b"GET /ws HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n").unwrap() else { panic!() };
        let SecureResponseStatus::Complete(rso) = sresp_c(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", &cfg).unwrap() else { panic!() };
        assert!(ro.should_keep_alive() && ro.is_protocol_upgrade() && ro.connection.has_upgrade() && !rso.should_keep_alive() && rso.is_protocol_upgrade() && rso.connection.has_upgrade());
    }

    #[test] #[should_panic] fn span_header_slice_rejects_inactive_index() { let (mut r, b) = (SRequest::default(), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"); span::parse_request(b, &mut r).unwrap(); let _ = r.header_slice(b, 1); }

    #[test] fn public_api_compat_over64_robustness_and_chunked_resume() {
        // Status helpers, Error/InvalidChunkSize Display, Header Debug (UTF-8 and non-UTF-8).
        assert!(Status::Complete(7usize).is_complete() && !Status::Complete(7usize).is_partial() && Status::Complete(7usize).unwrap() == 7);
        assert!(Status::<usize>::Partial.is_partial() && !Status::<usize>::Partial.is_complete());
        for e in [Error::HeaderName, Error::HeaderValue, Error::NewLine, Error::Status, Error::Token, Error::TooManyHeaders, Error::Version] { assert!(!e.to_string().is_empty()); }
        assert!(!InvalidChunkSize.to_string().is_empty());
        assert!(format!("{:?}", Header { name: "X", value: b"ok" }).contains("ok") && format!("{:?}", Header { name: "X", value: b"\xff" }).contains("255"));

        // ParserConfig::parse_request_with_uninit_headers and >64 headers in compat Request, Response, and parse_headers.
        let (mut ureq, mut creq) = ([const { MaybeUninit::uninit() }; 4], Request::new(&mut []));
        assert_eq!(ParserConfig::default().parse_request_with_uninit_headers(&mut creq, b"GET /u HTTP/1.1\r\nHost: h\r\n\r\n", &mut ureq), Ok(Status::Complete(28)));
        chk_h(creq.headers, &[("Host", b"h")]);
        let (req72, resp72, hdr72) = (req_hdrs(b"GET /big HTTP/1.1\r\nHost: a\r\n", 71, b"\r\n"), req_hdrs(b"HTTP/1.1 200 OK\r\n", 72, b"\r\n"), req_hdrs(b"Host: a\r\n", 71, b"\r\n"));
        let (mut h1, mut h2, mut h3) = (vec![EMPTY_HEADER; 80], vec![EMPTY_HEADER; 80], vec![EMPTY_HEADER; 80]);
        let (mut r1, mut p1) = (Request::new(&mut h1), Response::new(&mut h2));
        assert_eq!((r1.parse(&req72), r1.headers.len(), r1.headers[71].name), (Ok(Status::Complete(req72.len())), 72, "X70"));
        assert_eq!((p1.parse(&resp72), p1.headers.len(), p1.headers[71].name), (Ok(Status::Complete(resp72.len())), 72, "X71"));
        assert!(matches!(parse_headers(&hdr72, &mut h3), Ok(Status::Complete((n, hs))) if n == hdr72.len() && hs.len() == 72 && hs[71].name == "X70"));

        // Span *_with_headers, *_resume_with_headers, *_secure_with_headers, *_secure_resume_with_headers, headers_with_config, validate_response_headers, Head slice helpers.
        let (rqb, rsb, hdb) = (req_hdrs(b"GET /p HTTP/1.1\r\nHost: ex.com\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n", 12, b"\r\n"), req_hdrs(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n", 12, b"\r\n"), b"X-A : 1\r\nX-B: 2\r\n\r\n");
        let (cfg, sc, mut rh, mut ph, mut shs, mut cur) = (SecureConfig::default(), SpanConfig::new().with_allow_spaces_after_header_name_in_responses(true), RequestHead::default(), ResponseHead::default(), [SHeader::default(); 32], ParseCursor::default());
        assert_eq!((span::parse_request_with_headers(&rqb, &mut rh, &mut shs), rh.method_slice(&rqb), rh.path_slice(&rqb)), (Ok(rqb.len()), b"GET".as_slice(), b"/p".as_slice()));
        assert_eq!((span::parse_response_with_headers(&rsb, &mut ph, &mut shs), ph.reason_slice(&rsb)), (Ok(rsb.len()), b"OK".as_slice()));
        assert!(span::validate_response_headers(&rsb, &shs[..ph.count], &cfg, ph.version, Some(ph.code)).is_ok());
        assert!(matches!(span::parse_request_secure_with_headers(&rqb, &mut rh, &mut shs, &cfg), Ok(SecureStatus::Complete(o)) if o.content_length == Some(4)));
        assert!(matches!(span::parse_response_secure_with_headers(&rsb, &mut ph, &mut shs, &cfg), Ok(SecureResponseStatus::Complete(o)) if o.content_length == Some(4)));
        assert_eq!(span::parse_headers_with_config(hdb, &mut shs, &sc), Ok((hdb.len(), 2)));
        assert_eq!(tr_err(hdb, |s| span::parse_headers_resume_with_config(s, &mut shs, &mut cur, &sc)), Ok((hdb.len(), 2)));
        // Chunked resumable across SIMD block boundaries (65B chunks).
        let (mut rcur, mut pcur) = (ParseCursor::default(), ParseCursor::default());
        let mut rstep = 0;
        loop {
            rstep = (rstep + 65).min(rqb.len());
            match span::parse_request_resume_with_headers(&rqb[..rstep], &mut rh, &mut shs, &mut rcur) { Ok(n) => { assert_eq!(n, rqb.len()); break; } Err(SErr::Incomplete) => assert!(rstep < rqb.len()), Err(e) => panic!("{e:?}") }
        }
        rstep = 0;
        loop {
            rstep = (rstep + 65).min(rsb.len());
            match span::parse_response_resume_with_headers(&rsb[..rstep], &mut ph, &mut shs, &mut pcur) { Ok(n) => { assert_eq!(n, rsb.len()); break; } Err(SErr::Incomplete) => assert!(rstep < rsb.len()), Err(e) => panic!("{e:?}") }
        }
        assert!(matches!(trickle(&rqb, |s| match span::parse_request_secure_resume_with_headers(s, &mut rh, &mut shs, &mut rcur, &cfg) { Ok(SecureStatus::Partial) => None, r => Some(r) }), Ok(SecureStatus::Complete(o)) if o.content_length == Some(4)));
        assert!(matches!(trickle(&rsb, |s| match span::parse_response_secure_resume_with_headers(s, &mut ph, &mut shs, &mut pcur, &cfg) { Ok(SecureResponseStatus::Partial) => None, r => Some(r) }), Ok(SecureResponseStatus::Complete(o)) if o.content_length == Some(4)));

        // Tail-filtered shared-prefix lookup & robustness against forged count / malformed spans / malformed ResolvedByteRange.
        let mut sr = SRequest::default(); span::parse_request(&rqb, &mut sr).unwrap();
        assert_eq!((sr.get_header(&rqb, b"content-length"), sr.get_header(&rqb, b"content-encoding"), sr.get_header(&rqb, b"content-type"), sr.get_header(&rqb, b"content-none")), (Some(b"4".as_slice()), Some(b"gzip".as_slice()), Some(b"text/plain".as_slice()), None));
        let mut forged = sr.clone(); forged.count = 999; forged.headers[0].name = Span { off: u32::MAX, len: 4 }; forged.headers[1].value = Span { off: 99999, len: 4 };
        assert_eq!((forged.headers_slice().len(), forged.get_header(&rqb, b"Host"), forged.get_header(&rqb, b"Content-Type")), (MAX_HEADERS, None, None));
        assert_eq!(span::parse_request(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", &mut forged), Ok(27));
        let (bad_r, max_r) = (ResolvedByteRange { start: 10, end: 5 }, ResolvedByteRange { start: 0, end: u64::MAX });
        assert_eq!((bad_r.len(), bad_r.is_empty(), max_r.len(), max_r.is_empty()), (0, true, u64::MAX, false));
        let mut rbuf = [ByteRangeSpec::From(0); 4];
        assert_eq!(parse_byte_ranges_into(b"bytes=000000000000000000001-000000000000000000002", &mut rbuf), Ok(1));
        assert_eq!(rbuf[0], ByteRangeSpec::FromTo(1, 2));
    }

    #[test] fn perf_parity_range_coalescing_dynamic_span_and_fused_resume() {
        // Dynamic span APIs: HeadersIter::new, get_header_in, diagnose_headers*.
        let raw = b"Host: api.example\r\nX-One: 1\r\nx-one: 2\r\nX-Two: two\r\n\r\n";
        let mut hs = [SHeader::default(); 8];
        let (end, cnt) = span::parse_headers(raw, &mut hs).unwrap();
        assert_eq!((end, cnt), (raw.len(), 4));
        let mut it = HeadersIter::new(&hs[..cnt], raw);
        assert_eq!((it.len(), it.next(), it.next_back()), (4, Some((b"Host".as_slice(), b"api.example".as_slice())), Some((b"X-Two".as_slice(), b"two".as_slice()))));
        assert_eq!((get_header_in(&hs[..cnt], raw, b"host"), get_header_in(&hs[..cnt], raw, b"X-ONE"), get_header_in(&hs[..cnt], raw, b"Missing")), (Some(b"api.example".as_slice()), Some(b"1".as_slice()), None));
        assert_eq!((d_hdr(raw), d_hdr(b"X: 1\r\n"), d_hdr(b"\r\n")), (None, None, None));
        assert_eq!(d_hdr(b": val\r\n\r\n"), Some(Diag { kind: Kind::HeaderName, offset: 0 }));
        assert_eq!(d_hdr(b"X: a\x01b\r\n\r\n"), Some(Diag { kind: Kind::HeaderValue, offset: 4 }));
        assert_eq!(d_hdr(b"X: a\rX\r\n"), Some(Diag { kind: Kind::NewLine, offset: 5 }));
        assert_eq!(d_hdr_c(b"A: 1\r\nB: 2\r\n\r\n", 1), Some(Diag { kind: Kind::TooManyHeaders, offset: 6 }));
        let sc_sp = SpanConfig::new().with_allow_spaces_after_header_name_in_responses(true);
        assert_eq!((d_hdr(b"X-A : 1\r\n\r\n"), d_hdr_cfg(b"X-A : 1\r\n\r\n", 8, &sc_sp)), (Some(Diag { kind: Kind::HeaderName, offset: 3 }), None));

        // Standalone 16..31B header/trailer blocks (SSE4.2 route) & 32/64B boundaries.
        for b in [b"X-16B: 012345\r\n\r\n".as_slice(), b"A: 1\r\nB: 2\r\nC: 3\r\n\r\n", b"X-Trailer: 0123456789abcdef\r\n\r\n", b"X-32B-Hdr: 0123456789abcdef01\r\n\r\n"] {
            let (mut sh, mut rh, mut cur) = ([SHeader::default(); 8], [SHeader::default(); 8], ParseCursor::default());
            let (n, c) = span::parse_headers(b, &mut sh).unwrap();
            assert_eq!((n, tr_err(b, |s| span::parse_headers_resume(s, &mut rh, &mut cur)), &rh[..c]), (b.len(), Ok((n, c)), &sh[..c]));
        }

        // Non-200 response line prefix & reason phrases across 1-shot and resumable paths.
        for &(b, ver, code, reason) in &[
            (b"HTTP/1.1 404 Not Found\r\nServer: mh\r\n\r\n".as_slice(), 1u8, 404u16, b"Not Found".as_slice()),
            (b"HTTP/1.1 204 No Content\r\nX-A: 1\r\n\r\n", 1, 204, b"No Content"),
            (b"HTTP/1.1 301\r\nLocation: /\r\n\r\n", 1, 301, b""),
            (b"HTTP/1.1 500 \r\nX-Err: 1\r\n\r\n", 1, 500, b""),
            (b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n", 0, 200, b"OK"),
            (b"\r\nHTTP/1.1 418 I'm a teapot\r\nX-Cup: 1\r\n\r\n", 1, 418, b"I'm a teapot"),
        ] {
            let (mut r1, mut r2, mut cur) = (SResponse::default(), SResponse::default(), ParseCursor::default());
            assert_eq!((span::parse_response(b, &mut r1), r1.version, r1.code, r1.reason_slice(b)), (Ok(b.len()), ver, code, reason));
            assert_eq!((tr_err(b, |s| span::parse_response_resume(s, &mut r2, &mut cur)), &r2), (Ok(b.len()), &r1));
        }

        // Fused resumable SIMD parity across chunk splits (underscores & bare LF).
        let (def, allow_us, allow_lf) = (SecureConfig::default(), SecureConfig::new().with_strict_no_underscores(false), SecureConfig::new().with_strict_crlf(false));
        let us_req = pad(b"GET /long/path HTTP/1.1\r\nHost: example.com\r\nX-Pad: ", 80, b'p', b"\r\nX_Custom: val\r\n\r\n");
        let crit_us_req = pad(b"GET /long/path HTTP/1.1\r\nHost: example.com\r\nX-Pad: ", 80, b'p', b"\r\nContent_Length: 5\r\n\r\n");
        let lf_req = pad(b"GET /long/path HTTP/1.1\r\nHost: example.com\r\nX-Pad: ", 80, b'p', b"\r\nX-Bare: 1\n\r\n");
        for (buf, cfg, exp_err) in [(&us_req, &def, Some(SE::UnderscoreInHeaderName)), (&us_req, &allow_us, None), (&crit_us_req, &allow_us, Some(SE::UnderscoreInHeaderName)), (&lf_req, &def, Some(SE::BareLineEnding)), (&lf_req, &allow_lf, None)] {
            let mut one = SRequest::default();
            let r_one = span::parse_request_secure(buf, &mut one, cfg);
            for step in [1usize, 17, 33, 65] {
                let (mut res, mut cur, mut p) = (SRequest::default(), ParseCursor::default(), 0usize);
                let r_res = loop {
                    p = (p + step).min(buf.len());
                    match span::parse_request_secure_resume(&buf[..p], &mut res, &mut cur, cfg) {
                        Ok(SecureStatus::Partial) => assert!(p < buf.len()),
                        other => break other,
                    }
                };
                assert_eq!((&r_res, cur), (&r_one, ParseCursor::default()));
                if let Some(e) = exp_err { assert_eq!(r_res, Err(e)); } else { assert!(matches!(r_res, Ok(SecureStatus::Complete(_)))); assert_eq!(res, one); }
            }
        }

        // Lazy header lookup parity across 32B/64B EOL boundaries and short/first-line fast paths.
        for pad_len in [0usize, 1, 7, 15, 16, 20, 31, 32, 33, 55, 63, 64, 65, 95, 127, 128] {
            let req_b = pad(b"GET / HTTP/1.1\r\nHost: ", pad_len, b'a', b"\r\nX: 1\r\nTarget-Hdr: hit\r\n\r\n");
            let (head, _) = lazy::parse_head(&req_b).unwrap();
            assert_eq!(lazy::get_header(&req_b, &head, b"Host").unwrap().len as usize, pad_len);
            assert_eq!(lazy::get_header(&req_b, &head, b"x").unwrap().as_slice(&req_b), b"1");
            assert_eq!(lazy::get_header(&req_b, &head, b"target-hdr").unwrap().as_slice(&req_b), b"hit");
            assert_eq!(lazy::get_header(&req_b, &head, b"Host\x00"), None);
        }

        // RFC 9110 Range: inverted ranges, coalescing, overlap limits, and Content-Range formatting.
        let mut specs = [ByteRangeSpec::From(0); 8];
        assert_eq!(parse_byte_ranges_into(b"bytes=10-5", &mut specs), Err(RangeError::InvalidBounds));
        assert_eq!(parse_byte_ranges_into(b"bytes=0-10, 5-15, 16-20, 30-40", &mut specs), Ok(4));
        let mut res = [ResolvedByteRange { start: 0, end: 0 }; 8];
        let n = resolve_byte_ranges(&specs[..4], 100, &mut res).unwrap();
        assert_eq!(n, 4);
        assert_eq!(resolve_byte_ranges_coalesced(&specs[..4], 100, 0, &mut res), Err(RangeError::TooManyOverlaps));
        let n_coal = resolve_byte_ranges_coalesced(&specs[..4], 100, 4, &mut res).unwrap();
        assert_eq!(&res[..n_coal], &[ResolvedByteRange { start: 0, end: 20 }, ResolvedByteRange { start: 30, end: 40 }]);
        assert_eq!(resolve_byte_ranges_coalesced(&specs[..4], 0, 4, &mut res), Ok(0));
        let mut empty_r: [ResolvedByteRange; 0] = [];
        assert_eq!(coalesce_byte_ranges(&mut empty_r), 0);
        let mut max_r = [ResolvedByteRange { start: u64::MAX - 2, end: u64::MAX }, ResolvedByteRange { start: 0, end: 1 }];
        assert_eq!(coalesce_byte_ranges(&mut max_r), 2);
        assert_eq!(max_r, [ResolvedByteRange { start: 0, end: 1 }, ResolvedByteRange { start: u64::MAX - 2, end: u64::MAX }]);

        let cr_known = res[0].content_range(Some(100));
        let cr_unknown = ContentRange::Bytes { start: 0, end: 20, complete_len: None };
        let cr_unsat = ContentRange::Unsatisfied { complete_len: 100 };
        assert_eq!((cr_known.to_string(), cr_unknown.to_string(), cr_unsat.to_string()), ("bytes 0-20/100".into(), "bytes 0-20/*".into(), "bytes */100".into()));
        let mut fbuf = [0u8; 32];
        assert_eq!(format_content_range(res[0], Some(100), &mut fbuf), Some("bytes 0-20/100"));
        assert_eq!(format_content_range(res[0], None, &mut fbuf), Some("bytes 0-20/*"));
        assert_eq!(format_unsatisfied_content_range(100, &mut fbuf), Some("bytes */100"));
        assert_eq!(cr_known.format_into(&mut fbuf[..8]), None);
        assert_eq!(cr_unsat.format_into(&mut fbuf[..8]), None);
        let cfg1 = ParserConfig::default();
        let cfg2 = cfg1;
        assert_eq!(cfg1, cfg2);
    }

    #[test] fn uri_and_header_index_integration() {
        use marbhttp_header::span::get_headers_in;
        use marbhttp_header::uri::{HostKind, TargetForm};
        use marbhttp_header::{classify_known_header, HeaderIndex, KnownHeader};

        // 1. Span RequestN, RequestHead, SecureOutcome, and LazyHead URI convenience methods
        let raw = b"GET /v2/orders?status=open&limit=25 HTTP/1.1\r\nHost: shop.example.com:8443\r\nAuthorization: Bearer tok\r\nCookie: a=1\r\nUser-Agent: marb/1.0\r\nCookie: b=2\r\nAccept-Encoding: gzip, br\r\n\r\n";
        let mut req = SRequest::default();
        let SecureStatus::Complete(out) = span::parse_request_secure_default(raw, &mut req).unwrap() else { panic!("expected complete") };
        let t_req = req.parse_target(raw).unwrap();
        let t_out = out.parse_target(raw).unwrap();
        assert_eq!(t_req, t_out);
        assert_eq!((t_req.form(), t_req.path_slice(raw), t_req.query_slice(raw)), (TargetForm::Origin, Some(b"/v2/orders".as_slice()), Some(b"status=open&limit=25".as_slice())));
        assert_eq!(t_req.query_pairs(raw).collect::<Vec<_>>(), vec![(b"status".as_slice(), b"open".as_slice()), (b"limit", b"25")]);

        let a_req = req.parse_host(raw).unwrap().unwrap();
        let a_out = out.parse_host(raw).unwrap().unwrap();
        assert_eq!(a_req, a_out);
        assert_eq!((a_req.host_slice(raw), a_req.port(), a_req.kind()), (b"shop.example.com".as_slice(), Some(8443), HostKind::RegName));

        let mut head = RequestHead::default();
        let mut dyn_hdrs = [SHeader::default(); 16];
        let _ = span::parse_request_with_headers(raw, &mut head, &mut dyn_hdrs).unwrap();
        assert_eq!(head.parse_target(raw).unwrap(), t_req);

        // CONNECT authority-form & OPTIONS asterisk-form
        let conn_raw = b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n";
        let mut creq = SRequest::default();
        let SecureStatus::Complete(cout) = span::parse_request_secure_default(conn_raw, &mut creq).unwrap() else { panic!("expected complete") };
        let ct = cout.parse_target(conn_raw).unwrap();
        let ca = ct.authority().unwrap();
        assert_eq!((ct.form(), ca.kind(), ca.host_slice(conn_raw), ca.host_unbracketed(conn_raw), ca.port()), (TargetForm::Authority, HostKind::Ipv6, b"[::1]".as_slice(), b"::1".as_slice(), Some(443)));

        let opt_raw = b"OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mut oreq = SRequest::default();
        span::parse_request(opt_raw, &mut oreq).unwrap();
        assert_eq!(oreq.parse_target(opt_raw).unwrap().form(), TargetForm::Asterisk);

        // 2. HeaderIndex equivalence with get_header_in / get_headers_in across all 64 KnownHeaders
        let idx = req.header_index(raw);
        for &kh in &KnownHeader::ALL {
            assert_eq!(classify_known_header(kh.as_bytes()), Some(kh));
            assert_eq!(idx.get(kh, raw, req.headers_slice()), get_header_in(req.headers_slice(), raw, kh.as_bytes()));
            let via_idx: Vec<_> = idx.get_all(kh, raw, req.headers_slice()).collect();
            let via_lin: Vec<_> = get_headers_in(req.headers_slice(), raw, kh.as_bytes()).collect();
            assert_eq!(via_idx, via_lin);
            assert_eq!(idx.contains(kh), !via_lin.is_empty());
            assert_eq!(idx.has_multiple(kh), via_lin.len() > 1);
        }

        // ResponseN::header_index
        let resp_raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: s=1\r\nSet-Cookie: s=2\r\nETag: \"v1\"\r\n\r\n";
        let mut resp = SResponse::default();
        span::parse_response(resp_raw, &mut resp).unwrap();
        let ridx = resp.header_index(resp_raw);
        assert_eq!(ridx.get(KnownHeader::ContentType, resp_raw, resp.headers_slice()), Some(b"application/json".as_slice()));
        assert_eq!(ridx.get(KnownHeader::ETag, resp_raw, resp.headers_slice()), Some(b"\"v1\"".as_slice()));
        assert_eq!(ridx.get_all(KnownHeader::SetCookie, resp_raw, resp.headers_slice()).collect::<Vec<_>>(), vec![b"s=1".as_slice(), b"s=2"]);

        // 3. >254 slots equivalence between HeaderIndex and get_header_in / get_headers_in
        let mut big_raw = b"GET / HTTP/1.1\r\nHost: a.com\r\nCookie: c0\r\n".to_vec();
        for i in 0..260 { big_raw.extend_from_slice(format!("X-H{i}: v{i}\r\n").as_bytes()); }
        big_raw.extend_from_slice(b"Cookie: c1\r\nReferer: https://late.example\r\nReferer: https://late2.example\r\nRange: bytes=0-9\r\n\r\n");
        let mut big_head = RequestHead::default();
        let mut big_hdrs = vec![SHeader::default(); 300];
        span::parse_request_with_headers(&big_raw, &mut big_head, &mut big_hdrs).unwrap();
        let active = &big_hdrs[..big_head.count];
        let big_idx = HeaderIndex::from_headers(&big_raw, active);
        for &kh in &KnownHeader::ALL {
            assert_eq!(big_idx.get(kh, &big_raw, active), get_header_in(active, &big_raw, kh.as_bytes()));
            assert_eq!(big_idx.get_all(kh, &big_raw, active).collect::<Vec<_>>(), get_headers_in(active, &big_raw, kh.as_bytes()).collect::<Vec<_>>());
        }

        // 4. LazyHead URI + HeaderIndex + index_headers equivalence
        let (lhead, _) = lazy::parse_head(raw).unwrap();
        assert_eq!(lhead.parse_target(raw).unwrap(), t_req);
        let lidx = lhead.header_index(raw);
        let mut lbuf = [SHeader::default(); 16];
        let (lidx2, lhdrs) = lhead.index_headers(raw, &mut lbuf).unwrap();
        assert_eq!(lidx, lidx2);
        assert_eq!(lhdrs.len(), req.count);
        for &kh in &KnownHeader::ALL {
            assert_eq!(lidx2.get(kh, raw, lhdrs), get_header_in(req.headers_slice(), raw, kh.as_bytes()));
            assert_eq!(lhead.get_indexed(raw, &lidx2, lhdrs, kh).map(|s| s.as_slice(raw)), lazy::get_header(raw, &lhead, kh.as_bytes()).map(|s| s.as_slice(raw)));
            let l_all: Vec<_> = lhead.get_all_indexed(raw, &lidx2, lhdrs, kh).collect();
            let raw_all: Vec<_> = lazy::get_all(raw, &lhead, kh.as_bytes()).map(|s| s.as_slice(raw)).collect();
            assert_eq!(l_all, raw_all);
        }
        // TooManyHeaders when output buffer is too small
        let mut tiny_buf = [SHeader::default(); 2];
        assert_eq!(lhead.index_headers(raw, &mut tiny_buf), Err(SErr::TooManyHeaders));
    }

    #[test]
    fn fused_simd_large_head_over_256kib_regression() {
        let cfg = SecureConfig::new().with_max_head(512 * 1024).with_max_value(512 * 1024).with_max_headers(64);
        let pad_len = 264_000usize;
        let mut req_clean = Vec::with_capacity(pad_len + 128);
        req_clean.extend_from_slice(b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: ");
        req_clean.resize(req_clean.len() + pad_len, b'a');
        req_clean.extend_from_slice(b"\r\nX-Tail: ok\r\n\r\n");
        assert!(req_clean.len() >= 262_144);
        let mut head = RequestHead::default();
        let mut hdrs = [SHeader::default(); 16];
        let st = span::parse_request_secure_with_headers(&req_clean, &mut head, &mut hdrs, &cfg).unwrap();
        assert!(matches!(st, SecureStatus::Complete(m) if m.consumed == req_clean.len()));
        assert_eq!(head.count, 3);
        assert_eq!(hdrs[2].value.as_slice(&req_clean), b"ok");

        let mut req_us = req_clean[..req_clean.len() - 2].to_vec();
        req_us.extend_from_slice(b"X_Bad: 1\r\n\r\n");
        let err = span::parse_request_secure_with_headers(&req_us, &mut head, &mut hdrs, &cfg).unwrap_err();
        assert_eq!(err, SE::UnderscoreInHeaderName);

        let mut resp_clean = Vec::with_capacity(pad_len + 128);
        resp_clean.extend_from_slice(b"HTTP/1.1 200 OK\r\nX-Pad: ");
        resp_clean.resize(resp_clean.len() + pad_len, b'b');
        resp_clean.extend_from_slice(b"\r\nX-Tail: done\r\n\r\n");
        assert!(resp_clean.len() >= 262_144);
        let mut rhead = ResponseHead::default();
        let rst = span::parse_response_secure_with_headers(&resp_clean, &mut rhead, &mut hdrs, &cfg).unwrap();
        assert!(matches!(rst, SecureResponseStatus::Complete(m) if m.consumed == resp_clean.len()));
        assert_eq!(rhead.count, 2);
        assert_eq!(hdrs[1].value.as_slice(&resp_clean), b"done");
    }

    #[test]
    fn fragmented_resume_and_index_headers_validation() {
        let req = b"POST /items HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\n\r\nhello";
        let mut head = RequestHead::default();
        let mut hdrs = [SHeader::default(); 8];
        let mut st = ParseCursor::default();
        assert_eq!(span::parse_request_resume_with_headers(&req[..20], &mut head, &mut hdrs, &mut st), Err(SErr::Incomplete));
        assert_eq!(span::parse_request_resume_with_headers(&req[..45], &mut head, &mut hdrs, &mut st), Err(SErr::Incomplete));
        let n = span::parse_request_resume_with_headers(req, &mut head, &mut hdrs, &mut st).unwrap();
        assert_eq!(n, req.len() - 5);
        assert_eq!(head.count, 2);

        let cfg = SecureConfig::new();
        let mut sst = ParseCursor::default();
        assert!(matches!(span::parse_request_secure_resume_with_headers(&req[..18], &mut head, &mut hdrs, &mut sst, &cfg), Ok(SecureStatus::Partial)));
        let sn = span::parse_request_secure_resume_with_headers(req, &mut head, &mut hdrs, &mut sst, &cfg).unwrap();
        assert!(matches!(sn, SecureStatus::Complete(m) if m.consumed == req.len() - 5));

        let resp = b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nX-Req: 123\r\n\r\n";
        let mut rhead = ResponseHead::default();
        let mut rst = ParseCursor::default();
        assert_eq!(span::parse_response_resume_with_headers(&resp[..24], &mut rhead, &mut hdrs, &mut rst), Err(SErr::Incomplete));
        assert_eq!(span::parse_response_resume_with_headers(resp, &mut rhead, &mut hdrs, &mut rst).unwrap(), resp.len());

        // index_headers validation on both short (<32B) and SIMD (>=32B) blocks
        let invalid_cases: &[&[u8]] = &[
            b"GET / HTTP/1.1\r\nBad Name: 1\r\n\r\n",
            b"GET / HTTP/1.1\r\n: empty\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\x07b\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\rX-Evil: 1\r\n\r\n",
            b"GET / HTTP/1.1\r\nNoColonLine\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: long-example-host.example.com\r\nBad Name: 1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: long-example-host.example.com\r\nX-A: ok\r\n folded\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: long-example-host.example.com\r\nX-B: a\rX-Smuggle: 1\r\n\r\n",
        ];
        let mut out = [SHeader::default(); 8];
        for &raw in invalid_cases {
            if let Ok((lh, _)) = lazy::parse_head(raw) {
                assert_eq!(lh.index_headers(raw, &mut out), Err(SErr::Invalid), "expected Invalid for {:?}", String::from_utf8_lossy(raw));
            }
        }
    }

    #[test]
    fn lazy_http_and_uri_matrix_and_helpers() {
        // Bare CR must not split headers in lazy::get_header
        let bare_cr = b"GET / HTTP/1.1\r\nX-One: a\rHost: evil.com\r\nHost: real.com\r\n\r\n";
        let (lh, _) = lazy::parse_head(bare_cr).unwrap();
        assert_eq!(lazy::get_header(bare_cr, &lh, b"host").map(|s| s.as_slice(bare_cr)), Some(&b"real.com"[..]));
        assert_eq!(lazy::get_header_checked(bare_cr, &lh, b"host"), Err(SErr::Invalid));

        // Folded header detection
        let folded = b"GET / HTTP/1.1\r\nX-A: 1\r\n cont\r\nHost: ok\r\n\r\n";
        let (lf, _) = lazy::parse_head(folded).unwrap();
        assert!(lazy::has_folded_line(folded, &lf));
        assert_eq!(lazy::get_header_checked(folded, &lf, b"host"), Err(SErr::Invalid));

        // URI target & host matrix
        let target_cases: &[(&[u8], bool, bool)] = &[
            (b"GET /a/b/c?k=v HTTP/1.1\r\nHost: sub.example.com:8443\r\n\r\n", false, true),
            (b"OPTIONS * HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n", false, true),
            (b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", false, true),
            (b"GET http://example.com/path?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n", false, true),
            (b"GET /a|b HTTP/1.1\r\nHost: example.com\r\n\r\n", false, false),
            (b"GET /a|b HTTP/1.1\r\nHost: example.com\r\n\r\n", true, true),
        ];
        for &(raw, browser, ok) in target_cases {
            let (h, _) = lazy::parse_head(raw).unwrap();
            assert_eq!(h.parse_target_with_browser(raw, browser).is_ok(), ok);
            let mut req = RequestN::<8>::default();
            let _ = span::parse_request(raw, &mut req).unwrap();
            assert!(req.parse_host(raw).unwrap().is_ok());
        }

        // Method, StatusCode, and hop-by-hop helpers
        assert_eq!(lh.method_enum(bare_cr), Some(marbhttp_header::Method::Get));
        assert_eq!(marbhttp_header::Method::from_bytes(b"DELETE"), Some(marbhttp_header::Method::Delete));
        assert_eq!(marbhttp_header::Method::from_bytes(b"CUSTOM"), None);
        assert_eq!(marbhttp_header::Method::Post.as_str(), "POST");

        let mut resp = ResponseN::<8>::default();
        span::parse_response(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive, x-custom-hop\r\n\r\n", &mut resp).unwrap();
        let sc = resp.status_code().unwrap();
        assert_eq!(sc, marbhttp_header::StatusCode::NO_CONTENT);
        assert!(sc.is_success());
        assert!(!sc.is_client_error());
        assert!(marbhttp_header::is_hop_by_hop_header(b"Connection"));
        assert!(marbhttp_header::is_hop_by_hop_header(b"Proxy-Authenticate"));
        assert!(!marbhttp_header::is_hop_by_hop_header(b"Content-Type"));
        assert!(marbhttp_header::is_connection_option(b"keep-alive, x-custom-hop", b"X-Custom-Hop"));
        assert!(!marbhttp_header::is_connection_option(b"keep-alive, te", b"host"));

        // Range 5..=8 digit offsets and Cache-Control
        let mut ranges = [ByteRangeSpec::From(0); 4];
        let rn = parse_byte_ranges_into(b"bytes=123456-78901234, 10000000-20000000, -50000000", &mut ranges).unwrap();
        assert_eq!(rn, 3);
        assert_eq!(ranges[0], ByteRangeSpec::FromTo(123_456, 78_901_234));
        assert_eq!(ranges[1], ByteRangeSpec::FromTo(10_000_000, 20_000_000));
        assert_eq!(ranges[2], ByteRangeSpec::Suffix(50_000_000));

        let cc = marbhttp_header::cond::parse_cache_control(b"public, max-age=86400, s-maxage=12345678901, no-cache=\"Set-Cookie, X-Foo\", stale-while-revalidate=60").unwrap();
        assert!(cc.public() && cc.no_cache());
        assert_eq!(cc.max_age, Some(86_400));
        assert_eq!(cc.s_maxage, Some(u32::MAX));
        assert_eq!(cc.stale_while_revalidate, Some(60));
    }
}
