use core::{fmt::Write as _, mem::MaybeUninit};
use marbhttp_header::{
    cond::{if_match, if_none_match, parse_cache_control, parse_etag, parse_etag_list, parse_http_date, CacheControl, CondError, EntityTag, HttpDate},
    lazy::{self, LazyHead},
    parse_chunk_size, parse_chunk_size_with_max_ext, parse_headers,
    range::{
        coalesce_byte_ranges, format_content_range, format_unsatisfied_content_range, parse_byte_ranges_into, parse_content_range, parse_if_range, parse_range_header, resolve_byte_ranges, resolve_byte_ranges_coalesced,
        ByteRangeSpec, ContentRange, IfRange, RangeError, ResolvedByteRange,
    },
    span::{
        self,
        diagnostic::{
            diagnose_headers as d_hdr, diagnose_headers_with_cap as d_hdr_c, diagnose_headers_with_config as d_hdr_cfg, diagnose_request as d_req, diagnose_request_with_cap as d_req_c,
            diagnose_request_with_config as d_req_cfg, diagnose_response as d_resp, diagnose_response_with_cap as d_resp_c, diagnose_response_with_config as d_resp_cfg, SyntaxDiagnostic as Diag, SyntaxErrorKind as Kind,
        },
        get_header_in, get_headers_in, Error as SErr, Header as SHeader, HeadersIter, ParseCursor, Request as SRequest, RequestHead, RequestN, Response as SResponse, ResponseHead, ResponseN, Span, SpanConfig,
    },
    Error, Header, InvalidChunkSize, ParserConfig, Request, Response, Status, EMPTY_HEADER,
};
use marbhttp_header_secure::{
    validate_preparsed_request_headers as sv_req, validate_preparsed_response_headers as sv_resp, ParseError as PErr, SecureConfig, SecureError as SE, SecureMetadata, SecureResponseStatus, SecureStatus,
};
type Hdr<'a> = (&'a str, &'a [u8]);
const N: usize = 4;
const MAX_HEADERS: usize = 48;
const MAX_TOTAL: usize = 1_048_576;
fn chk_h(got: &[Header], exp: &[Hdr]) {
    assert_eq!(got.len(), exp.len());
    for (h, &(n, v)) in got.iter().zip(exp) {
        assert_eq!((h.name, h.value), (n, v));
    }
}
fn chk_req(c: &ParserConfig, b: &[u8], e: marbhttp_header::Result<usize>, h: Option<&[Hdr]>) {
    let (mut hs, mut r);
    hs = [EMPTY_HEADER; N];
    r = Request::new(&mut hs[..]);
    assert_eq!(c.parse_request(&mut r, b), e);
    if let Some(h) = h {
        assert_eq!((r.method, r.path, r.version), (Some("GET"), Some("/"), Some(1)));
        chk_h(r.headers, h);
    }
}
fn chk_resp(c: &ParserConfig, b: &[u8], e: marbhttp_header::Result<usize>, h: Option<&[Hdr]>) {
    let (mut hs, mut r);
    hs = [EMPTY_HEADER; N];
    r = Response::new(&mut hs[..]);
    assert_eq!(c.parse_response(&mut r, b), e);
    if let Some(h) = h {
        assert_eq!((r.version, r.code, r.reason), (Some(1), Some(200), Some("OK")));
        chk_h(r.headers, h);
    }
}
fn mk(f: fn(&mut ParserConfig) -> &mut ParserConfig) -> ParserConfig {
    let mut c = ParserConfig::default();
    f(&mut c);
    c
}
fn pad(pre: &[u8], n: usize, fill: u8, suf: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(pre.len() + n + suf.len());
    b.extend_from_slice(pre);
    b.resize(b.len() + n, fill);
    b.extend_from_slice(suf);
    b
}
fn g(h: &str) -> Vec<u8> {
    format!("GET / HTTP/1.1\r\nHost: a\r\n{h}\r\n").into_bytes()
}
fn r2(h: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\n{h}\r\n").into_bytes()
}
fn lcg(st: &mut u64) -> u64 {
    *st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    *st >> 33
}
fn req_hdrs(pre: &[u8], n: usize, tail: &[u8]) -> Vec<u8> {
    let mut b = pre.to_vec();
    for i in 0..n {
        b.extend_from_slice(format!("X{i}: v\r\n").as_bytes());
    }
    b.extend_from_slice(tail);
    b
}
fn req(b: &[u8]) -> Result<usize, SErr> {
    span::parse_request(b, &mut SRequest::default())
}
fn resp(b: &[u8]) -> Result<usize, SErr> {
    span::parse_response(b, &mut SResponse::default())
}
fn sec(b: &[u8]) -> Result<SecureStatus, SE> {
    sec_c(b, &SecureConfig::default())
}
fn sec_c(b: &[u8], c: &SecureConfig) -> Result<SecureStatus, SE> {
    span::parse_request_secure(b, &mut SRequest::default(), c)
}
fn sresp_c(b: &[u8], c: &SecureConfig) -> Result<SecureResponseStatus, SE> {
    span::parse_response_secure(b, &mut SResponse::default(), c)
}
fn sec_err(b: &[u8]) -> SE {
    sec(b).unwrap_err()
}
fn sec_ok(b: &[u8]) -> bool {
    matches!(sec(b), Ok(SecureStatus::Complete(_)))
}
fn sec_c_ok(b: &[u8], c: &SecureConfig) -> bool {
    matches!(sec_c(b, c), Ok(SecureStatus::Complete(_)))
}
fn trickle<T, E>(buf: &[u8], mut f: impl FnMut(&[u8]) -> Option<Result<T, E>>) -> Result<T, E> {
    (0..=buf.len()).find_map(|i| f(&buf[..i])).unwrap()
}
fn tr_err<T>(buf: &[u8], mut f: impl FnMut(&[u8]) -> Result<T, SErr>) -> Result<T, SErr> {
    trickle(buf, |s| match f(s) {
        Err(SErr::Incomplete) => None,
        r => Some(r),
    })
}
fn tr_rng<T, E>(buf: &[u8], rng: &mut u64, step: usize, mut f: impl FnMut(&[u8]) -> Option<Result<T, E>>) -> Result<T, E> {
    let mut p = 0;
    while p < buf.len() {
        p = (p + 1 + (lcg(rng) as usize % step)).min(buf.len());
        if let Some(r) = f(&buf[..p]) {
            return r;
        }
    }
    panic!("tr_rng")
}
fn fused_eq_pre(buf: &[u8], cfg: &SecureConfig, is_req: bool) -> Result<SecureMetadata, SE> {
    let (f, e) = if is_req {
        let (f, mut n) = (
            sec_c(buf, cfg).map(|s| match s {
                SecureStatus::Complete(o) => SecureMetadata::_new(o.content_length, o.is_chunked, o.host, o.upgrade, o.h2c_upgrade, o.connection),
                SecureStatus::Partial => panic!("partial"),
            }),
            SRequest::default(),
        );
        span::parse_request(buf, &mut n).unwrap();
        (f, sv_req(buf, n.headers_slice(), cfg, Some(n.path), n.version, Some(n.method)))
    } else {
        let (f, mut n) = (
            sresp_c(buf, cfg).map(|s| match s {
                SecureResponseStatus::Complete(o) => SecureMetadata::_new(o.content_length, o.is_chunked, None, o.upgrade, o.h2c_upgrade, o.connection),
                SecureResponseStatus::Partial => panic!("partial"),
            }),
            SResponse::default(),
        );
        span::parse_response(buf, &mut n).unwrap();
        (f, sv_resp(buf, n.headers_slice(), cfg, n.version, Some(n.code)))
    };
    assert_eq!(f, e);
    e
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
#[test]
fn request_response_and_config_matrix() {
    let def = ParserConfig::default();
    for &(buf, p, hdrs) in &[
        (&b"GET / HTTP/1.1\r\n\r\n"[..], "/", &[][..]),
        (b"GET /thing?data=a^ HTTP/1.1\r\n\r\n", "/thing?data=a^", &[]),
        (b"GET / HTTP/1.1\r\nHost: \tfoo.com\t \r\nCookie: \t \r\n\r\n", "/", &[("Host", b"foo.com".as_slice()), ("Cookie", b"")]),
        (b"GET / HTTP/1.1\r\nUser-Agent: 1234567890some\tagent\r\n\r\n", "/", &[("User-Agent", b"1234567890some\tagent")]),
        (b"GET / HTTP/1.1\r\nA: A\r\nB: B\r\nC: C\r\nD: D\r\n\r\n", "/", &[("A", b"A"), ("B", b"B"), ("C", b"C"), ("D", b"D")]),
        (b"GET / HTTP/1.1\r\nHost: foo.com\r\nUser-Agent: \xe3\x81\xb2\xe3/1.0\r\n\r\n", "/", &[("Host", b"foo.com"), ("User-Agent", b"\xe3\x81\xb2\xe3/1.0")]),
        (b"GET / HTTP/1.1\nHost: foo.bar\n\n", "/", &[("Host", b"foo.bar")]),
        (b"\r\n\r\nGET / HTTP/1.1\r\n\r\n", "/", &[]),
        (b"\n\nGET /\\?wayne\\=5 HTTP/1.1\n\n", "/\\?wayne\\=5", &[]),
    ] {
        let (mut hs, mut r);
        hs = [EMPTY_HEADER; N];
        r = Request::new(&mut hs);
        assert_eq!((r.parse(buf), r.method, r.path, r.version), (Ok(Status::Complete(buf.len())), Some("GET"), Some(p), Some(1)));
        chk_h(r.headers, hdrs);
    }
    for b in "G|GET |GET / HTTP/1.1\r\n\r|GET / HTTP/1.|GET / ".split('|') {
        chk_req(&def, b.as_bytes(), Ok(Status::Partial), None);
    }
    for (b, e) in [("GET\n/ HTTP/1.1\r\n\r\n", Error::Token), ("GET / HTTP/1!", Error::Version), (" / HTTP/1.1\r\n\r\n", Error::Token), ("GET  HTTP/1.1\r\n\r\n", Error::Token)] {
        chk_req(&def, b.as_bytes(), Err(e), None);
    }
    for &(buf, v, code, reason, hdrs) in &[
        (&b"HTTP/1.1 200 OK\r\n\r\n"[..], 1u8, 200u16, "OK", &[][..]),
        (b"HTTP/1.0 403 Forbidden\nServer: foo.bar\n\n", 0, 403, "Forbidden", &[("Server", b"foo.bar".as_slice())]),
        (b"HTTP/1.1 200 \r\n\r\n", 1, 200, "", &[]),
        (b"HTTP/1.1 200\r\nFoo: bar\r\n\r\n", 1, 200, "", &[("Foo", b"bar")]),
        (b"HTTP/1.1 101 Switching Protocols\t\r\n\r\n", 1, 101, "Switching Protocols\t", &[]),
        (b"HTTP/1.1 200 X\xFFZ\r\n\r\n", 1, 200, "", &[]),
        (b"\n\nHTTP/1.1 200 OK\n\n", 1, 200, "OK", &[]),
    ] {
        let mut hs = [EMPTY_HEADER; N];
        let mut r = Response::new(&mut hs);
        assert_eq!((r.parse(buf), r.version, r.code, r.reason), (Ok(Status::Complete(buf.len())), Some(v), Some(code), Some(reason)));
        chk_h(r.headers, hdrs);
    }
    chk_resp(&def, b"HTTP/1.1 200 \x00\r\n\r\n", Err(Error::Status), None);
    chk_resp(&def, b"HTTP/1.1 200", Ok(Status::Partial), None);
    let (rws, ign_r, fold, sbf) = (
        b"HTTP/1.1 200 OK\r\nAccess : true\r\nBread: baguette\r\n\r\n",
        mk(|c| c.ignore_invalid_headers_in_responses(true)),
        mk(|c| c.allow_obsolete_multiline_headers_in_responses(true)),
        mk(|c| c.allow_space_before_first_header_name(true)),
    );
    chk_resp(&def, rws, Err(Error::HeaderName), None);
    chk_resp(&mk(|c| c.allow_spaces_after_header_name_in_responses(true)), rws, Ok(Status::Complete(rws.len())), Some(&[("Access", b"true"), ("Bread", b"baguette")]));
    chk_resp(&ign_r, rws, Ok(Status::Complete(rws.len())), Some(&[("Bread", b"baguette")]));
    chk_req(&mk(|c| c.ignore_invalid_headers_in_requests(true)), b"GET / HTTP/1.1\r\nHost : x\r\n\r\n", Ok(Status::Complete(28)), None);
    for (b, v) in [(&b"HTTP/1.1 200 OK\r\nF: \r\n   \r\n hi\r\n\r\n"[..], &b"hi"[..]), (b"HTTP/1.1 200 OK\r\nF: hi  \r\n \r\n lo\r\n\r\n", b"hi  \r\n \r\n lo"), (b"HTTP/1.1 200 OK\r\nF:   \r\n \r\n\r\n", b"")] {
        chk_resp(&def, b, Err(Error::HeaderName), None);
        chk_resp(&fold, b, Ok(Status::Complete(b.len())), Some(&[("F", v)]));
    }
    chk_resp(&mk(|c| c.allow_multiple_spaces_in_response_status_delimiters(true)), b"HTTP/1.1   200  OK\r\n\r\n", Ok(Status::Complete(22)), Some(&[]));
    chk_req(&mk(|c| c.allow_multiple_spaces_in_request_line_delimiters(true)), b"GET  /    HTTP/1.1\r\n\r\n", Ok(Status::Complete(22)), Some(&[]));
    chk_resp(&sbf, b"HTTP/1.1 200 OK\r\n A: 1\r\n\r\n", Ok(Status::Complete(26)), Some(&[("A", b"1")]));
    chk_req(&sbf, b"GET / HTTP/1.1\r\n \t A: 1\r\n\r\n", Ok(Status::Complete(27)), Some(&[("A", b"1")]));
    chk_req(&sbf, b"GET / HTTP/1.1\r\n A: 1\r\n B: 2\r\n\r\n", Err(Error::HeaderName), None);
    chk_resp(&ign_r, b"HTTP/1.1 200 OK\r\nA\0: 1\r\n\r\n", Err(Error::HeaderName), None);
    chk_resp(&ign_r, b"HTTP/1.1 200 OK\r\nA: \x01\r\nB: 2\r\n\r\n", Ok(Status::Complete(31)), Some(&[("B", b"2")]));
}
#[test]
fn chunk_size_utf8_uninit_bytes_and_uri_suite() {
    for (i, e) in [
        ("0\r\n", Status::Complete((3, 0))),
        ("3086d\r\n", Status::Complete((7, 198765))),
        ("5;a=1;b=\"x\\\"y\\\\z\"\r\n", Status::Complete((19, 5))),
        ("ffffffffffffffff\r\n", Status::Complete((18, u64::MAX))),
        ("77a65\r", Status::Partial),
        ("5;a=\"unclosed", Status::Partial),
    ] {
        assert_eq!(parse_chunk_size(i.as_bytes()), Ok(e));
    }
    for i in "567f8a\rfoo|1ffffffffffffffff\r\n|\r\n|;x\r\n|5;\0\r\n|5;foo bar*\r\n|5   \r\n|5;a=1 \r\n|5;a=\"\\\r\"\r\n".split('|') {
        assert_eq!(parse_chunk_size(i.as_bytes()), Err(InvalidChunkSize));
    }
    let mut long_ext = b"a;k=".to_vec();
    long_ext.extend(core::iter::repeat_n(b'v', 4096));
    long_ext.extend_from_slice(b"\r\n");
    assert_eq!(
        (parse_chunk_size(&long_ext), parse_chunk_size_with_max_ext(&long_ext, 4098), parse_chunk_size_with_max_ext(&long_ext, 4097)),
        (Ok(Status::Complete((long_ext.len(), 10))), Ok(Status::Complete((long_ext.len(), 10))), Err(InvalidChunkSize))
    );
    for &(inp, lim, exp) in &[
        (b"5\r\n".as_slice(), 0usize, Ok(Status::Complete((3, 5)))),
        (b"5;a=1\r\n", 0, Err(InvalidChunkSize)),
        (b"5;a=1\r\n", 3, Ok(Status::Complete((7, 5)))),
        (b"5;a=1\r\n", 2, Err(InvalidChunkSize)),
        (b"5;a=1", 2, Err(InvalidChunkSize)),
        (b"5;a=1", 3, Ok(Status::Partial)),
        (b"5  ;a=1\r\n", 2, Err(InvalidChunkSize)),
        (b"5  ;a=1\r\n", 3, Ok(Status::Complete((9, 5)))),
        (b"5;b=\"xy\"\r\n", 6, Ok(Status::Complete((10, 5)))),
        (b"5;b=\"xy\"\r\n", 5, Err(InvalidChunkSize)),
    ] {
        assert_eq!(parse_chunk_size_with_max_ext(inp, lim), exp);
    }
    for (ok, bs) in [(true, &[0xC2, 0x80][..]), (true, &[0xF4, 0x8F, 0xBF, 0xBF]), (false, &[0xC0, 0x80]), (false, &[0xED, 0xA0, 0x80]), (false, &[0xFF])] {
        assert_eq!(Request::new(&mut [EMPTY_HEADER; N]).parse(&[&b"GET /"[..], bs, b" HTTP/1.1\r\n\r\n"].concat()).is_ok(), ok);
    }
    let (raw, mut dst) = (b"Host: example.com\r\nX-Test:  val \t\r\n\r\ntrailing", [EMPTY_HEADER; N]);
    assert!(matches!(parse_headers(raw, &mut dst), Ok(Status::Complete((37, h))) if h.len() == 2) && parse_headers(raw, &mut [EMPTY_HEADER; 1]) == Err(Error::TooManyHeaders));
    let (mut u, mut r, mut u2, mut p, mut u3, mut p2) = ([MaybeUninit::uninit(); 4], Request::new(&mut []), [MaybeUninit::uninit(); 4], Response::new(&mut []), [MaybeUninit::uninit(); 4], Response::new(&mut []));
    assert_eq!(
        (
            r.parse_with_uninit_headers(b"GET /ok HTTP/1.1\r\nHost: a\r\n\r\n", &mut u),
            ParserConfig::default().parse_response_with_uninit_headers(&mut p, b"HTTP/1.1 200 OK\r\nS: 1\r\n\r\n", &mut u2),
            p2.parse_with_uninit_headers(b"HTTP/1.1 200 OK\r\nS: 1\r\n\r\n", &mut u3)
        ),
        (Ok(Status::Complete(29)), Ok(Status::Complete(25)), Ok(Status::Complete(25)))
    );
    chk_h(r.headers, &[("Host", b"a")]);
    chk_h(p.headers, &[("S", b"1")]);
    chk_h(p2.headers, &[("S", b"1")]);
    let pc_all = ParserConfig::new()
        .with_allow_spaces_after_header_name_in_responses(true)
        .with_allow_obsolete_multiline_headers_in_responses(true)
        .with_allow_multiple_spaces_in_request_line_delimiters(true)
        .with_allow_multiple_spaces_in_response_status_delimiters(true)
        .with_allow_space_before_first_header_name(true)
        .with_ignore_invalid_headers_in_responses(true)
        .with_ignore_invalid_headers_in_requests(true);
    assert!(
        pc_all.spaces_after_header_name_in_responses_are_allowed()
            && pc_all.obsolete_multiline_headers_in_responses_are_allowed()
            && pc_all.multiple_spaces_in_request_line_delimiters_are_allowed()
            && pc_all.multiple_spaces_in_response_status_delimiters_are_allowed()
            && pc_all.space_before_first_header_name_is_allowed()
            && pc_all.invalid_headers_in_responses_are_ignored()
            && pc_all.invalid_headers_in_requests_are_ignored()
    );
    for path in "/|/foo/bar?a=b&c=d|/%20b%20?%20d%20|/foo/[61:24:74]:98|/a/%2f/c|/%E4%BD%A0%E5%A5%BD|/%60%7B%7D?`{}|/?'|/\\.\\./|https://example.com:443/".split('|') {
        let s = format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n");
        let mut hs = [EMPTY_HEADER; N];
        let mut rq = Request::new(&mut hs);
        assert_eq!((rq.parse(s.as_bytes()), rq.path), (Ok(Status::Complete(s.len())), Some(path)));
    }
}
#[test]
fn range_matrix() {
    use {ByteRangeSpec as S, RangeError as E};
    let mut buf = [S::From(0); 8];
    for &(inp, exp) in &[
        (&b"bytes=0-499"[..], &[S::FromTo(0, 499)][..]),
        (b"BYTES=0-0", &[S::FromTo(0, 0)]),
        (b" \tByTeS= 500-999 , 1000- , -500 \t", &[S::FromTo(500, 999), S::From(1000), S::Suffix(500)]),
        (b"bytes=0-18446744073709551615", &[S::FromTo(0, u64::MAX)]),
        (b"bytes=18446744073709551615-", &[S::From(u64::MAX)]),
        (b"bytes=-18446744073709551615", &[S::Suffix(u64::MAX)]),
        (b"bytes=0000000123456789-999999999999999999", &[S::FromTo(123_456_789, 999_999_999_999_999_999)]),
    ] {
        let n = parse_byte_ranges_into(inp, &mut buf).unwrap();
        let it: Vec<_> = parse_range_header(inp).unwrap().map(Result::unwrap).collect();
        assert_eq!((&buf[..n], it.as_slice()), (exp, exp));
    }
    for (err, cases) in [
        (E::InvalidUnit, "|items=0-1|bytes =0-1"),
        (E::Empty, "bytes=|bytes= \t "),
        (E::InvalidSyntax, "bytes=-|bytes=0 -1|bytes=0-1,|bytes=,0-1|bytes=0-1,,2-3|bytes=abc-1|bytes=0-1-2"),
        (E::InvalidBounds, "bytes=10-5"),
        (E::Overflow, "bytes=18446744073709551616-|bytes=0-18446744073709551616|bytes=-99999999999999999999"),
    ] {
        assert!(!format!("{err}").is_empty());
        for inp in cases.split('|') {
            assert_eq!(parse_byte_ranges_into(inp.as_bytes(), &mut buf[..4]), Err(err));
            assert_eq!(
                parse_range_header(inp.as_bytes())
                    .map(|mut it| {
                        let e = it.find_map(Result::err).unwrap();
                        assert_eq!(it.next(), None);
                        e
                    })
                    .unwrap_or_else(|e| e),
                err
            );
        }
    }
    assert!(!format!("{}", E::TooManyRanges).is_empty());
    assert_eq!((parse_byte_ranges_into(b"bytes=00000000\x80-1", &mut buf[..4]), parse_byte_ranges_into(b"bytes=0-1,2-3", &mut buf[..1])), (Err(E::InvalidSyntax), Err(E::TooManyRanges)));
    for (sp, len, exp) in [
        (S::FromTo(0, 10), 0, None),
        (S::FromTo(10, 20), 10, None),
        (S::FromTo(5, 99), 10, Some((5, 9))),
        (S::From(5), 10, Some((5, 9))),
        (S::Suffix(0), 10, None),
        (S::Suffix(3), 10, Some((7, 9))),
        (S::Suffix(50), 10, Some((0, 9))),
    ] {
        assert_eq!(sp.resolve(len), exp.map(|(start, end)| ResolvedByteRange { start, end }));
    }
    let (r, mut out) = (S::FromTo(2, 5).resolve(10).unwrap(), [ResolvedByteRange { start: 0, end: 0 }; 2]);
    assert_eq!(
        (r.len(), r.is_empty(), resolve_byte_ranges(&[S::FromTo(0, 1), S::Suffix(0), S::From(8)], 10, &mut out), resolve_byte_ranges(&[S::FromTo(0, 1), S::From(8)], 10, &mut out[..1])),
        (4, false, Ok(2), Err(E::TooManyRanges))
    );
    for b in 0u8..=255 {
        assert_eq!(parse_byte_ranges_into(&[b'b', b'y', b't', b'e', b's', b'=', b, b'-'], &mut buf[..1]).is_ok(), b.is_ascii_digit());
    }
}
#[test]
fn lazy_parse_head_get_header_folded_and_checked() {
    let (scalar_blank, head_at, mut st) = (
        |b: &[u8], mut j: usize| -> Option<usize> {
            while j < b.len() {
                if (b[j] == b'\r' && b.get(j + 1) == Some(&b'\n')) || b[j] == b'\n' {
                    return Some(j);
                }
                j += b[j..].iter().position(|&c| c == b'\n').map_or(b.len() - j, |k| k + 1);
            }
            None
        },
        |he: usize| LazyHead { headers_start: 16, headers_end: he as u32, ..Default::default() },
        0x0123_4567_89ab_cdef_u64,
    );
    for b in [
        &b"GET / HTTP/1.0\r\n\r\nGET /x HTTP/1.1\r\nHost: a\r\n\r\n"[..],
        b"GET / HTTP/1.1\nHost: a\n\nbody",
        b"GET / HTTP/1.1\r\nHost: a\r\n\nbody",
        b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nCookie: name=wookie\r\n\r\n",
    ] {
        for len in 0..=b.len() {
            if let Ok((h, n)) = lazy::parse_head(&b[..len]) {
                let e = scalar_blank(&b[..len], h.headers_start as usize).unwrap();
                assert_eq!((h.headers_end as usize, n), (e, e + if b[..len].get(e..e + 2) == Some(b"\r\n") { 2 } else { 1 }));
            }
        }
    }
    let mut nxt = || {
        st ^= st << 13;
        st ^= st >> 7;
        st ^= st << 17;
        st
    };
    for _ in 0..5000 {
        let mut b = b"GET /x HTTP/1.1".to_vec();
        for _ in 0..(1 + (nxt() % 4) as usize) {
            b.extend_from_slice(if nxt() % 2 == 0 { b"\r\n" } else { b"\n" });
            b.extend((0..(3 + (nxt() % 5) as usize)).map(|_| b'a' + (nxt() % 26) as u8));
            b.extend_from_slice(b": ");
            b.extend((0..(1 + (nxt() % 16) as usize)).map(|_| b'a' + (nxt() % 26) as u8));
        }
        b.extend_from_slice(if nxt() % 2 == 0 { b"\r\n\r\n" } else { b"\n\n" });
        let (h, n) = lazy::parse_head(&b).unwrap();
        assert!(scalar_blank(&b, h.headers_start as usize) == Some(h.headers_end as usize) && (n == h.headers_end as usize + 1 || n == h.headers_end as usize + 2));
    }
    let (hb, chk_hdr, s) =
        (b"POST /up HTTP/1.1\r\nHost: a\r\nContent-Length: 1048577\r\n\r\n", |b: &[u8], q: &[u8]| lazy::get_header_checked(b, &lazy::parse_head(b).unwrap().0, q), b"GET / HTTP/1.1\r\nHost: a\r\nCookie: c=1");
    assert_eq!((lazy::parse_head(&pad(hb, MAX_TOTAL + 1, b'x', b"")), lazy::parse_head(&pad(b"GET / HTTP/1.1\r\nX: ", MAX_TOTAL + 1, b'a', b""))), (lazy::parse_head(hb), Err(SErr::Invalid)));
    for bad in [&b"GET /caf\xc3"[..], b"GET /a\x00b", b"GET /0123456789\x00abc"] {
        assert_eq!(lazy::parse_head(bad), Err(SErr::Invalid));
    }
    for vl in [4095usize, 4096, 4128, 4160] {
        let mut b = [pad(b"GET / HTTP/1.1\r\nHost: a\r\nCookie: ", 128, b'z', b"\r\n"), pad(b"X-Big: \t ", vl, b'b', b"  \r\nX-End: ok\r\n")].concat();
        let h = head_at(b.len());
        b.extend_from_slice(b"\r\n");
        assert_eq!((lazy::get_header(&b, &h, b"X-Big").unwrap().len as usize, lazy::get_header(&b, &h, b"X-End").unwrap().as_slice(&b), lazy::get_header(&b, &h, b"Z-Missing")), (vl, b"ok".as_slice(), None));
    }
    for p in [0usize, 15, 16, 31, 32, 63, 64, 128, 160] {
        for (suf, fold) in [(&b"\r\nX: 1\r\n\r\n"[..], false), (b"\r\n cont\r\n\r\n", true), (b"\r\n\tcont\r\n\r\n", true), (b"\r nofold\r\n\r\n", false)] {
            let f = pad(b"GET / HTTP/1.1\r\nHost: ", p, b'a', suf);
            assert_eq!(lazy::has_folded_line(&f, &lazy::parse_head(&f).unwrap().0), fold);
        }
        for bad in ": empty\r\n|nocolon\r\n| fold: v\r\n|\tfold: v\r\n|Sp : v\r\n|CR: a\rb\r\n".split('|') {
            assert_eq!(chk_hdr(&[pad(b"GET / HTTP/1.1\r\nHost: ", p, b'c', b"\r\n"), bad.as_bytes().to_vec(), b"\r\n".to_vec()].concat(), b"Host"), Err(SErr::Invalid));
        }
    }
    for &bad in b"()<>@,;\\\"/[]?={} \t\x00\x1f\x7f\x80\xff" {
        assert_eq!(chk_hdr(&[pad(b"GET / HTTP/1.1\r\nHost: ", 64, b'd', b"\r\nX"), vec![bad], b"Y: v\r\n\r\n".to_vec()].concat(), b"Host"), Err(SErr::Invalid));
    }
    for bv in [0x00u8, 0x01, 0x08, 0x1f, 0x7f, b'\t', 0x80, 0xff] {
        assert_eq!(chk_hdr(&[pad(b"GET / HTTP/1.1\r\nHost: ok\r\nX-V: ", 64, b'e', b""), vec![bv], b"t\r\n\r\n".to_vec()].concat(), b"X-V").is_ok(), bv == b'\t' || bv >= 0x80);
    }
    for (h, fold, ok) in [(head_at(s.len()), false, false), (head_at(16), false, true), (LazyHead { headers_start: 20, headers_end: 16, ..Default::default() }, true, false), (head_at(999), true, false)] {
        assert_eq!((lazy::has_folded_line(s, &h), lazy::get_header_checked(s, &h, b"Host").is_ok()), (fold, ok));
    }
}
#[test]
fn span_syntax_methods_and_stale_reset() {
    for m in "DELEXY|CONNXXX|OPTIxxx|TRACx|PATCx|POSTAL|DELETEX|GETX".split('|') {
        let b = format!("{m} / HTTP/1.1\r\nHost: a\r\n\r\n");
        assert!(req(b.as_bytes()).is_ok());
        assert_eq!(sec_err(b.as_bytes()), SE::UnknownMethod);
    }
    let (tb, mut o) = (b"GET / HTTP/1.1\r\nHost: a.example\r\nX:   v   \r\n\r\n", SRequest::default());
    span::parse_request(tb, &mut o).unwrap();
    assert_eq!(o.header_slice(tb, 1), (b"X".as_slice(), b"v".as_slice()));
    assert!(req(b"GET / HTTP/1.1\r\nHost: a\tb\r\n\r\n").is_ok() && req(&g("Content-Length: 5\r\nContent-Length: 5\r\n")).is_ok());
    let (cfg, mut out) = (SecureConfig::default(), SRequest::default());
    span::parse_request(&g("X: y\r\n"), &mut out).unwrap();
    assert_eq!(
        (span::parse_request(&g("Bad\x00: v\r\n"), &mut out), out.count, out.method, out.path, out.version, out.headers[0], out.headers[1]),
        (Err(SErr::Invalid), 0, Span::default(), Span::default(), 0, SHeader::default(), SHeader::default())
    );
    span::parse_request_secure(&g("X: y\r\n"), &mut out, &cfg).unwrap();
    assert_eq!((span::parse_request_secure(b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", &mut out, &cfg), out.count, out.headers[0]), (Err(SE::TooManyLeadingEmptyLines), 0, SHeader::default()));
    span::parse_request(&g("X: y\r\n"), &mut out).unwrap();
    assert_eq!(out.count, 2);
    span::parse_request(b"GET / HTTP/1.1\r\nHost: b\r\n\r\n", &mut out).unwrap();
    assert_eq!((out.count, out.headers[1]), (1, SHeader::default()));
    let b = b"GET / HTTP/1.1\r\nHost: a.example\r\nX: y\r\n\r\n";
    span::parse_request(b, &mut out).unwrap();
    let mut forged = out.clone();
    forged.headers[0].name = Span { off: u32::MAX, len: 10 };
    assert_eq!((out.header_slice_checked(b, 0), out.header_slice_checked(b, 2), forged.header_slice_checked(b, 0)), (Some((b"Host".as_slice(), b"a.example".as_slice())), None, None));
    let rw = |k: usize| req_hdrs(b"GET / HTTP/1.1\r\nHost: a\r\n", k.saturating_sub(1), b"\r\n");
    let (mut r128, b100) = (RequestN::<128>::default(), rw(100));
    assert_eq!((span::parse_request(&b100, &mut r128).unwrap(), r128.count, r128.header_slice(&b100, 99)), (b100.len(), 100, (b"X98".as_slice(), b"v".as_slice())));
    assert_eq!(
        (
            span::parse_request(&rw(129), &mut RequestN::<128>::default()),
            span::parse_request(b"GET / HTTP/1.1\r\n\r\n", &mut RequestN::<0>::default()),
            span::parse_request(&rw(1), &mut RequestN::<0>::default()),
            sec_err(&rw(49))
        ),
        (Err(SErr::TooManyHeaders), Ok(18), Err(SErr::TooManyHeaders), SE::TooLarge)
    );
    assert!(matches!(span::parse_request_secure_default(&b100, &mut RequestN::<128>::default()), Ok(SecureStatus::Complete(o)) if o.header_count == 100));
    assert_eq!(
        (span::parse_request_secure(&b100, &mut RequestN::<128>::default(), &cfg.with_max_headers(48)), sec_err(&req_hdrs(b"GET / HTTP/1.1\r\nHost: a\r\nBad Name: x\r\n", 70, b"\r\n"))),
        (Err(SE::TooLarge), SE::Parse(PErr::Invalid))
    );
    for first in [b" Fold: v\r\n\r\n".as_slice(), b"\tFold: v\r\n\r\n", b"\x00bad: v\r\n\r\n"] {
        assert_eq!(sec_err(&req_hdrs(b"GET / HTTP/1.1\r\nHost: a\r\n", 47, first)), SE::Parse(PErr::Invalid));
    }
    for c in (0u8..32).filter(|&b| !matches!(b, 9 | 10 | 13)).chain([127]) {
        assert_eq!(span::parse_request_resume(&[b"GET / HTTP/1.1\r\nHost: a\r\nX: a\t".as_slice(), &[c], b"b\r\n\r\n"].concat(), &mut SRequest::default(), &mut ParseCursor::default()), Err(SErr::Invalid));
    }
    assert_eq!((req(&pad(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", MAX_TOTAL, b'a', b"")), req(&pad(b"GET / HTTP/1.1\r\nHost: a\r\n", MAX_TOTAL + 16, b'a', b""))), (Ok(27), Err(SErr::Invalid)));
}
#[test]
fn span_secure_request_rules_hosts_limits_and_precedence() {
    let Ok(SecureStatus::Complete(o)) = sec(b"GET / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\n\r\nhello") else { panic!() };
    assert_eq!((o.consumed, o.content_length, o.is_chunked, o.header_count, o.version, o.host.is_some()), (54, Some(5), false, 2, 1, true));
    let Ok(SecureStatus::Complete(o)) = sec(b"GET / HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n") else { panic!() };
    assert_eq!((o.is_chunked, o.content_length, sec_ok(b"GET / HTTP/1.0\r\nX: y\r\n\r\n")), (true, None, true));
    for (h, w) in [
        ("Content-Length: 5\r\nContent-Length: 5\r\n", SE::DuplicateContentLength),
        ("Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n", SE::DuplicateTransferEncoding),
        ("Content-Length: 5\r\nTransfer-Encoding: chunked\r\n", SE::ContentLengthAndTransferEncoding),
        ("Host: b\r\n", SE::DuplicateHost),
        ("Transfer-Encoding: gzip\r\n", SE::MalformedTransferEncoding),
        ("Transfer-Encoding: chunked, identity\r\n", SE::MalformedTransferEncoding),
        ("Transfer-Encoding: gzip, chunked\r\n", SE::MalformedTransferEncoding),
        ("X_Forwarded_For: 1.2.3.4\r\n", SE::UnderscoreInHeaderName),
        ("Content_Length: 5\r\n", SE::UnderscoreInHeaderName),
    ] {
        assert_eq!(sec_err(&g(h)), w);
    }
    for &(b, w) in &[
        ("GET / HTTP/1.1\r\nX: y\r\n\r\n", SE::MissingHost),
        ("GET / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n", SE::MalformedTransferEncoding),
        ("GET http://a.example/path HTTP/1.1\r\nHost: b.example\r\n\r\n", SE::HostAuthorityMismatch),
        ("CONNECT a.corp:443 HTTP/1.1\r\nHost: b.com:443\r\n\r\n", SE::HostAuthorityMismatch),
        ("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:8443\r\n\r\n", SE::HostAuthorityMismatch),
        ("CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n", SE::MalformedRequestTarget),
        ("GET * HTTP/1.1\r\nHost: a\r\n\r\n", SE::MalformedRequestTarget),
        ("GET //evil.com/path HTTP/1.1\r\nHost: a\r\n\r\n", SE::MalformedRequestTarget),
        ("GET http:/evil.com HTTP/1.1\r\nHost: a\r\n\r\n", SE::MalformedRequestTarget),
        ("GET /path#frag HTTP/1.1\r\nHost: a\r\n\r\n", SE::MalformedRequestTarget),
        ("CONNECT /path HTTP/1.1\r\nHost: a\r\n\r\n", SE::MalformedRequestTarget),
        ("GET http://user@evil.com/ HTTP/1.0\r\n\r\n", SE::MalformedRequestTarget),
        ("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: 5\r\n\r\n", SE::UnexpectedBody),
        ("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nTransfer-Encoding: chunked\r\n\r\n", SE::UnexpectedBody),
        ("GET / HTTP/1.1\nHost: a\n\n", SE::BareLineEnding),
        ("GET / HTTP/1.1\r\nHost: a\nX: y\r\n\r\n", SE::BareLineEnding),
        ("\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", SE::TooManyLeadingEmptyLines),
    ] {
        assert_eq!(sec_err(b.as_bytes()), w);
    }
    for v in "+5|5 5|5,5||99999999999999999999999999".split('|') {
        assert_eq!(sec_err(&g(&format!("Content-Length: {v}\r\n"))), SE::MalformedContentLength);
    }
    let (def, te) = (SecureConfig::default(), SecureConfig::new().with_allow_te_list(true));
    assert!(sec_c_ok(&g("Transfer-Encoding: gzip, chunked\r\n"), &te) && sec_c(&g("Transfer-Encoding: chunked, chunked\r\n"), &te) == Err(SE::MalformedTransferEncoding));
    for h in "evil.com@legit.com|legit.com/a|legit.com:80:8080|legit.com:abc|[::1||.a.com|a..com|a[0].com|a%zz.com|[:::::::]|[::1%eth0]|[1:2:3:4:5:6:7:8:9]|[12345::1]|[:::]|[1::2::3]|[:1]|[:::1]|[1:::2]|[1::2:3:4:5:6:7:8]|[1:2:3:4:5:6:7]".split('|') { assert_eq!(sec_err(format!("GET / HTTP/1.1\r\nHost: {h}\r\n\r\n").as_bytes()), SE::MalformedHost, "{h}"); }
    for h in "legit.com:|[::1]:8080|example.com:80|example.com.|[::]|[::1]|[1::]|[1::2]|[2001:db8::1]|[1::2:3:4:5:6:7]|[1:2:3:4:5:6:7:8]|[::ffff:192.0.2.1]|[1:2:3:4:5:6:192.0.2.1]|a%20b.example".split('|') {
        assert!(sec_ok(format!("GET / HTTP/1.1\r\nHost: {h}\r\n\r\n").as_bytes()), "{h}");
    }
    for ok in "GET /path?q=1 HTTP/1.1\r\nHost: a\r\n\r\n|GET http://a.example/path HTTP/1.1\r\nHost: a.example\r\n\r\n|OPTIONS * HTTP/1.1\r\nHost: a.example\r\n\r\n|CONNECT Example.COM:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n|\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n".split('|') { assert!(sec_ok(ok.as_bytes())); }
    let (us, lead) = (def.with_strict_no_underscores(false), def.with_max_leading_empty_lines(4));
    assert!(sec_c_ok(&g("X_Foo: v\r\n"), &us));
    for nm in ["H_ost", "_Host", "Host_", "Content_Length"] {
        assert_eq!(sec_c(&g(&format!("{nm}: v\r\n")), &us), Err(SE::UnderscoreInHeaderName));
    }
    assert!(
        sec_c_ok(b"GET / HTTP/1.1\nHost: a\n\n", &def.with_strict_crlf(false))
            && sec_c_ok(b"\r\n\r\n\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", &lead)
            && sec_c(b"\r\n\r\n\r\n\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", &lead) == Err(SE::TooManyLeadingEmptyLines)
    );
    assert!(matches!(sec(&pad(b"POST /up HTTP/1.1\r\nHost: a\r\nContent-Length: 1048577\r\n\r\n", MAX_TOTAL + 1, b'a', b"")), Ok(SecureStatus::Complete(o)) if o.content_length == Some(1_048_577)));
    assert_eq!(
        (sec_err(&pad(b"GET / HTTP/1.1\r\nHost: a\r\nX: ", 70_000, b'a', b"")), sec(b"GET / HTTP/1.1\r\nHost: a"), sec_c(&pad(b"GET / HTTP/1.1\r\nHost: a\r\nX: ", 20_000, b'a', b"\r\n\r\n"), &def.with_max_head(16_384))),
        (SE::TooLarge, Ok(SecureStatus::Partial), Err(SE::TooLarge))
    );
    let (cv, gp, vx, tight) = (def.with_max_value(128), |n, c, s| pad(b"GET / HTTP/1.1\r\nHost: a.com\r\n", n, c, s), |n| pad(b"GET / HTTP/1.1\r\nHost: a.com\r\nX: ", n, b'v', b"\r\n\r\n"), def.with_max_headers(1));
    assert!(matches!(span::parse_request_secure_default(&gp(256, b'A', b": v\r\n\r\n"), &mut SRequest::default()), Ok(SecureStatus::Complete(_))));
    assert_eq!((span::parse_request_secure_default(&gp(257, b'A', b": v\r\n\r\n"), &mut SRequest::default()), sec_c_ok(&vx(128), &cv), sec_c(&vx(129), &cv)), (Err(SE::TooLarge), true, Err(SE::TooLarge)));
    for (b, c, e) in [
        (pad(b"GET / HTTP/1.1\r\nHost: bad..host\r\n", 300, b'A', b": v\r\n\r\n"), def, SE::MalformedHost),
        (pad(b"GET / HTTP/1.1\r\nHost: a.com\r\nX: ", 200, b'v', b"\r\nX-B: 1\n\r\n"), cv, SE::BareLineEnding),
        (pad(b"FOOBAR / HTTP/1.1\r\nHost: a.com\r\nX: ", 200, b'v', b"\r\n\r\n"), cv, SE::UnknownMethod),
        (b"FOOBAR / HTTP/1.1\nHost: a\r\nX-2: 2\r\n\r\n".to_vec(), tight, SE::BareLineEnding),
        (b"FOOBAR / HTTP/1.1\r\nHost: a\r\nX-2: 2\r\n\r\n".to_vec(), tight, SE::UnknownMethod),
    ] {
        let (mut o, mut cur) = (SRequest::default(), ParseCursor::default());
        assert_eq!((sec_c(&b, &c), span::parse_request_secure_resume(&b, &mut o, &mut cur, &c)), (Err(e), Err(e)));
    }
    let (rc, mut ro, mut rcur) = (b"HTTP/1.1 200 OK\nX-1: 1\r\nX-2: 2\r\n\r\n", SResponse::default(), ParseCursor::default());
    assert_eq!((sresp_c(rc, &tight), span::parse_response_secure_resume(rc, &mut ro, &mut rcur, &tight)), (Err(SE::TooLarge), Err(SE::TooLarge)));
}
#[test]
fn span_resume_request_response_and_headers() {
    let (cfg, mut rng, z) = (SecureConfig::default(), 0xfeed_faceu64, ParseCursor::default());
    for full in [
        b"GET /a HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\n".to_vec(),
        req_hdrs(b"GET /index HTTP/1.1\r\nHost: example.com\r\n", 38, b"Cookie: a=b\r\n\r\n"),
        pad(b"POST /up HTTP/1.1\r\nHost: a.com\r\nContent-Length: 10\r\nX-L: ", 1500, b'a', b"\r\n\r\n"),
    ] {
        let (mut so, mut sso, mut o, mut c) = (SRequest::default(), SRequest::default(), SRequest::default(), z);
        let (sr, ssr) = (span::parse_request(&full, &mut so).unwrap(), span::parse_request_secure(&full, &mut sso, &cfg).unwrap());
        assert_eq!((span::parse_request_resume(&full, &mut o, &mut c), &o, c), (Ok(sr), &so, z));
        assert_eq!((tr_err(&full, |s| span::parse_request_resume(s, &mut o, &mut c)), &o, c), (Ok(sr), &so, z));
        assert_eq!(
            (
                tr_rng(&full, &mut rng, 197, |s| match span::parse_request_secure_resume(s, &mut o, &mut c, &cfg) {
                    Ok(SecureStatus::Partial) => None,
                    r => Some(r),
                }),
                &o,
                c
            ),
            (Ok(ssr), &sso, z)
        );
        assert_eq!(
            trickle(&full, |s| match span::parse_request_secure_default_resume(s, &mut o, &mut c) {
                Ok(SecureStatus::Partial) => None,
                r => Some(r),
            }),
            Ok(ssr)
        );
    }
    let (emp, mut eo, mut ec) = ([b"\r\n".repeat(128), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec()].concat(), SRequest::default(), z);
    assert_eq!(tr_err(&emp, |s| span::parse_request_resume(s, &mut eo, &mut ec)), Ok(emp.len()));
    for b in "\r\n|\n|X-A: 1\r\n\r\n|X-A:  \tval\t  \r\nX-Empty:\r\n\r\nbody|X-Long: 0123456789abcdef0123456789abcdef0123456789abcdef01234\r\n\r\n".split('|') {
        let (mut sh, mut rh, mut cur) = ([SHeader::default(); 16], [SHeader::default(); 16], z);
        let (end, cnt) = span::parse_headers(b.as_bytes(), &mut sh).unwrap();
        assert_eq!((tr_err(b.as_bytes(), |s| span::parse_headers_resume(s, &mut rh, &mut cur)), &rh[..cnt], cur), (Ok((end, cnt)), &sh[..cnt], z));
    }
    for &b in &[&b"\rX"[..], b" bad: 1\r\n\r\n", b": val\r\n\r\n", b"NoColon\r\n\r\n", b"X-A: a\x00b\r\n\r\n"] {
        let mut c = z;
        assert_eq!((span::parse_headers(b, &mut [SHeader::default(); 8]), span::parse_headers_resume(b, &mut [SHeader::default(); 8], &mut c), c), (Err(SErr::Invalid), Err(SErr::Invalid), z));
    }
    for s in RESP_VALID.split('|') {
        let (b, mut r1, mut r2, mut o, mut c) = (s.as_bytes(), SResponse::default(), SResponse::default(), SResponse::default(), z);
        let (sn, sst) = (span::parse_response(b, &mut r1).unwrap(), span::parse_response_secure(b, &mut r2, &cfg).unwrap());
        assert_eq!((tr_err(b, |x| span::parse_response_resume(x, &mut o, &mut c)), &o, c), (Ok(sn), &r1, z));
        assert_eq!(
            (
                trickle(b, |x| match span::parse_response_secure_default_resume(x, &mut o, &mut c) {
                    Ok(SecureResponseStatus::Partial) => None,
                    r => Some(r),
                }),
                &o,
                c
            ),
            (Ok(sst), &r2, z)
        );
    }
    for &(s, e) in RESP_ERR {
        let (mut o, mut c) = (SResponse::default(), z);
        assert_eq!(
            (
                trickle(s.as_bytes(), |x| match span::parse_response_secure_resume(x, &mut o, &mut c, &cfg) {
                    Ok(SecureResponseStatus::Partial) => None,
                    r => Some(r),
                }),
                o.count,
                o.code,
                c
            ),
            (Err(e), 0, 0, z)
        );
    }
    let len_cfg = SecureConfig::new().with_strict_crlf(false);
    for s in "\nHTTP/1.1 200 OK\r\n\r\n|HTTP/1.1 200 OK\n\r\n|HTTP/1.1 200\n\r\n|HTTP/1.1 200 \n\r\n|HTTP/1.1 200 OK\r\nX-A: 1\n\r\n|HTTP/1.1 200 OK\r\nX-A: 1   \n\r\n|HTTP/1.1 200 OK\r\nX-A: 1\r\n\n|HTTP/1.1 200 OK\r\n\n|HTTP/1.1 200 OK\nX-A: 1\n\n".split('|') { let (mut o, mut c) = (SResponse::default(), z); assert!(span::parse_response_secure_resume(s.as_bytes(), &mut o, &mut c, &cfg) == Err(SE::BareLineEnding) && matches!(span::parse_response_secure_resume(s.as_bytes(), &mut o, &mut c, &len_cfg), Ok(SecureResponseStatus::Complete(_)))); }
}
#[test]
fn span_response_diff_layout_fused_and_iter_lookup() {
    #[cfg(target_pointer_width = "64")]
    assert_eq!((core::mem::size_of::<SRequest>(), core::mem::size_of::<SResponse>(), core::mem::offset_of!(SRequest, headers), core::mem::offset_of!(SResponse, headers)), (800, 792, 28, 20));
    assert_eq!(
        (core::mem::size_of::<Result<usize, SErr>>(), SErr::Incomplete.to_string(), SErr::Invalid.to_string(), SErr::TooManyHeaders.to_string()),
        (16, "incomplete HTTP message".into(), "invalid HTTP syntax".into(), "too many HTTP headers".into())
    );
    let diff = |b: &[u8]| {
        let (mut so, mut sh) = (SResponse::default(), [EMPTY_HEADER; MAX_HEADERS]);
        let (sr, mut r) = (span::parse_response(b, &mut so), Response::new(&mut sh));
        match (sr, r.parse(b)) {
            (Ok(n), Ok(Status::Complete(rn))) => {
                assert_eq!((n, Some(so.version), Some(so.code), so.count), (rn, r.version, r.code, r.headers.len()));
                for (i, h) in r.headers.iter().enumerate().take(so.count) {
                    assert_eq!(so.header_slice(b, i), (h.name.as_bytes(), h.value));
                }
            }
            (Err(SErr::Incomplete), Ok(Status::Partial)) | (Err(SErr::Invalid), Err(_)) => {}
            (a, c) => panic!("diff {a:?} vs {c:?}"),
        }
    };
    for &c in &[
        &b"HTTP/1.1 200 OK\r\n\r\n"[..],
        b"HTTP/1.0 404 Not Found\r\nServer: test\r\n\r\n",
        b"HTTP/1.1 200 \r\nHost: a\r\n\r\n",
        b"HTTP/1.1 200\r\nHost: a\r\n\r\n",
        b"HTTP/1.1 200\nHost: a\n\n",
        b"\r\nHTTP/1.1 301 Moved\r\nLocation: /\r\n\r\n",
        b"HTTP/1.1 200 OK\twith\ttab\r\nX-Val: a\tb\r\n\r\n",
        b"HTTP/1.1 200 A very long reason phrase that crosses 32 and 64 byte SIMD block boundaries easily!!\r\nX-Long: 0123456789abcdef0123456789abcdef\r\n\r\n",
        b"HTTP/2.0 200 OK\r\n\r\n",
        b"HTTP/1.1 20a OK\r\n\r\n",
        b"HTTP/1.1 2000 OK\r\n\r\n",
        b"HTTP/1.1 200 O\x00K\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nBad Name: 1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX: bad\x01val\r\n\r\n",
    ] {
        diff(c);
        for cut in 0..c.len() {
            diff(&c[..cut]);
        }
    }
    let b49 = req_hdrs(b"HTTP/1.1 200 OK\r\n", 49, b"\r\n");
    assert_eq!((resp(&b49), span::parse_response(&b49, &mut ResponseN::<64>::default())), (Err(SErr::TooManyHeaders), Ok(b49.len())));
    let (cfg, lcrlf) = (SecureConfig::default(), SecureConfig::new().with_strict_crlf(false));
    for s in RESP_VALID.split('|') {
        let _ = fused_eq_pre(s.as_bytes(), &cfg, false);
    }
    for &(s, e) in RESP_ERR {
        assert_eq!(fused_eq_pre(s.as_bytes(), &cfg, false), Err(e));
    }
    for b in "GET / HTTP/1.1\nHost: a.com\r\n\r\n|GET / HTTP/1.0\n\r\n|GET / HTTP/1.1\r\nHost: a.com\nX: 1\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\n\n|GET / HTTP/1.0\r\n\n".split('|') {
        assert_eq!(fused_eq_pre(b.as_bytes(), &cfg, true), Err(SE::BareLineEnding));
        assert!(fused_eq_pre(b.as_bytes(), &lcrlf, true).is_ok());
    }
    for b in "HTTP/1.1 200 OK\nContent-Length: 5\r\n\r\n|HTTP/1.1 204 No Content\n\r\n|HTTP/1.1 200 OK\r\nContent-Length: 5\n\r\n|HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\n|HTTP/1.1 204 No Content\r\n\n".split('|') {
        let (bb, mut o) = (b.as_bytes(), SResponse::default());
        span::parse_response(bb, &mut o).unwrap();
        assert_eq!(span::validate_preparsed_response_headers(bb, o.headers_slice(), &cfg, o.version, Some(o.code)), Err(SE::BareLineEnding));
        assert!(
            span::validate_preparsed_response_headers(bb, o.headers_slice(), &lcrlf, o.version, Some(o.code)).is_ok()
                && fused_eq_pre(bb, &cfg, false) == Err(SE::BareLineEnding)
                && fused_eq_pre(bb, &lcrlf, false).is_ok()
        );
    }
    let (rb, mut r) = (b"GET /test HTTP/1.1\r\nHost: a.example\r\nX-Dup: first\r\nContent-Type: text/plain\r\nx-dup: second\r\n\r\n", SRequest::default());
    span::parse_request(rb, &mut r).unwrap();
    let mut it = r.headers_iter(rb);
    assert_eq!(
        (it.len(), it.next(), it.next_back(), r.get_header(rb, b"HOST"), r.get_header(rb, b"X-DUP"), r.get_header(rb, b"Missing")),
        (4, Some((b"Host".as_slice(), b"a.example".as_slice())), Some((b"x-dup".as_slice(), b"second".as_slice())), Some(b"a.example".as_slice()), Some(b"first".as_slice()), None)
    );
    let mut lbuf = b"GET / HTTP/1.1\r\n".to_vec();
    for len in 1..=32usize {
        lbuf.extend((0..len).map(|i| b'A' + (i % 26) as u8));
        lbuf.extend_from_slice(format!(": v{len}\r\n").as_bytes());
    }
    lbuf.extend_from_slice(b"\r\n");
    let mut lr = SRequest::default();
    span::parse_request(&lbuf, &mut lr).unwrap();
    for len in 1..=32usize {
        assert_eq!(lr.get_header(&lbuf, &(0..len).map(|i| b'a' + (i % 26) as u8).collect::<Vec<_>>()), Some(format!("v{len}").as_bytes()));
    }
}
#[test]
fn span_uninit_slice_apis_diagnostics_and_config() {
    let (req_b, resp_b, hdr_b) = (
        b"GET /items?a=1 HTTP/1.1\r\nHost: api.example.com\r\nX-One: 1\r\nX-Two: 2\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nServer: mh\r\nContent-Length: 4\r\nX-Tag: v1\r\n\r\nbody",
        b"Host: api.example.com\r\nX-One: 1\r\nX-Two: 2\r\n\r\n",
    );
    let (cfg, mut breq, mut bresp, mut rh, mut rph) = (SecureConfig::default(), SRequest::default(), SResponse::default(), RequestHead::default(), ResponseHead::default());
    let ((rn, rpn), mut uh, mut uph, mut uhd) = (
        (span::parse_request(req_b, &mut breq).unwrap(), span::parse_response(resp_b, &mut bresp).unwrap()),
        [const { MaybeUninit::<SHeader>::uninit() }; 8],
        [const { MaybeUninit::<SHeader>::uninit() }; 8],
        [const { MaybeUninit::<SHeader>::uninit() }; 8],
    );
    assert_eq!(
        (span::parse_request_with_uninit_headers(req_b, &mut rh, &mut uh).unwrap(), span::parse_response_with_uninit_headers(resp_b, &mut rph, &mut uph).unwrap()),
        ((rn, breq.headers_slice()), (rpn, bresp.headers_slice()))
    );
    assert_eq!(
        (span::parse_request_secure_with_uninit_headers(req_b, &mut rh, &mut uh, &cfg).unwrap().1, span::parse_response_secure_with_uninit_headers(resp_b, &mut rph, &mut uph, &cfg).unwrap().1),
        (breq.headers_slice(), bresp.headers_slice())
    );
    assert_eq!(
        (span::parse_request_secure_with_uninit_headers(&req_b[..20], &mut rh, &mut uh, &cfg).unwrap().0, span::parse_response_secure_with_uninit_headers(&resp_b[..12], &mut rph, &mut uph, &cfg).unwrap().0),
        (SecureStatus::Partial, SecureResponseStatus::Partial)
    );
    let (hn, hsl) = span::parse_headers_uninit(hdr_b, &mut uhd).unwrap();
    assert_eq!(
        (hn, hsl.len(), hsl[0].name.as_slice(hdr_b), span::parse_headers_uninit(b"\r\n", &mut []).map(|(n, s)| (n, s.len())), span::parse_headers_uninit(hdr_b, &mut [])),
        (hdr_b.len(), 3, b"Host".as_slice(), Ok((2, 0)), Err(SErr::TooManyHeaders))
    );
    let (sc_len, mut shs, mut pc_cur) = (SpanConfig::new().with_allow_spaces_after_header_name_in_responses(true), [SHeader::default(); 8], ParseCursor::new());
    assert_eq!(
        (span::parse_request_with_headers_config(req_b, &mut rh, &mut shs, &sc_len), span::parse_request_with_uninit_headers_config(req_b, &mut rh, &mut uh, &sc_len).map(|(n, s)| (n, s.len()))),
        (Ok(rn), Ok((rn, 3)))
    );
    assert_eq!(
        (span::parse_response_with_headers_config(resp_b, &mut rph, &mut shs, &sc_len), span::parse_response_with_uninit_headers_config(resp_b, &mut rph, &mut uph, &sc_len).map(|(n, s)| (n, s.len()))),
        (Ok(rpn), Ok((rpn, 3)))
    );
    assert_eq!(span::parse_headers_uninit_with_config(hdr_b, &mut uhd, &sc_len).map(|(n, s)| (n, s.len())), Ok((hdr_b.len(), 3)));
    assert!(pc_cur.is_fresh());
    assert_eq!(span::parse_request_resume_with_headers_config(req_b, &mut rh, &mut shs, &mut pc_cur, &sc_len), Ok(rn));
    pc_cur.reset();
    assert!(pc_cur.is_fresh());
    assert_eq!(span::parse_response_resume_with_headers_config(resp_b, &mut rph, &mut shs, &mut pc_cur, &sc_len), Ok(rpn));
    for ok in "GET / HTTP/1.1\r\nHost: a\r\n\r\n||GET /foo|GET / HTTP/1.1\r\nHost: a\r\n\r".split('|') {
        assert_eq!(d_req(ok.as_bytes()), None);
    }
    for &(b, k, off) in &[
        (&b" / HTTP/1.1\r\n\r\n"[..], Kind::Method, 0usize),
        (b"G\x00T / HTTP/1.1\r\n\r\n", Kind::Method, 1),
        (b"GET  HTTP/1.1\r\n\r\n", Kind::Path, 4),
        (b"GET /a\x00b HTTP/1.1\r\n\r\n", Kind::Path, 6),
        (b"GET / HTXP/1.1\r\n\r\n", Kind::Version, 8),
        (b"GET / HTTP/1.2\r\n\r\n", Kind::Version, 13),
        (b"GET / HTTP/1.1X\r\n\r\n", Kind::NewLine, 14),
        (b"GET / HTTP/1.1\r\n: val\r\n\r\n", Kind::HeaderName, 16),
        (b"GET / HTTP/1.1\r\nX: a\x01b\r\n\r\n", Kind::HeaderValue, 20),
        (b"GET / HTTP/1.1\r\nX: a\rX\r\n", Kind::NewLine, 21),
    ] {
        let d = d_req(b).unwrap();
        assert_eq!(d, Diag { kind: k, offset: off });
        assert!(d.to_string().contains(&off.to_string()));
    }
    for &(b, k, off) in &[
        (&b"HTXP/1.1 200 OK\r\n\r\n"[..], Kind::Version, 2usize),
        (b"HTTP/1.1 2a0 OK\r\n\r\n", Kind::Status, 10),
        (b"HTTP/1.1 200 O\x01K\r\n\r\n", Kind::Reason, 14),
        (b"HTTP/1.1 200 OK\rX\r\n", Kind::NewLine, 16),
        (b"HTTP/1.1 200 OK\r\nBad Name: 1\r\n\r\n", Kind::HeaderName, 20),
        (b"HTTP/1.1 200 OK\r\nX: v\x00\r\n\r\n", Kind::HeaderValue, 21),
    ] {
        assert_eq!(d_resp(b), Some(Diag { kind: k, offset: off }));
    }
    assert_eq!(
        (d_req_c(b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\n\r\n", 1), d_resp_c(b"HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\n\r\n", 1), d_req(&pad(b"GET / HTTP/1.1\r\nX: ", MAX_TOTAL + 16, b'a', b""))),
        (Some(Diag { kind: Kind::TooManyHeaders, offset: 22 }), Some(Diag { kind: Kind::TooManyHeaders, offset: 23 }), Some(Diag { kind: Kind::HeadTooLarge, offset: MAX_TOTAL }))
    );
    let mut pc = ParserConfig::default();
    pc.allow_spaces_after_header_name_in_responses(true)
        .allow_obsolete_multiline_headers_in_responses(true)
        .allow_multiple_spaces_in_request_line_delimiters(true)
        .allow_multiple_spaces_in_response_status_delimiters(true)
        .allow_space_before_first_header_name(true)
        .ignore_invalid_headers_in_responses(true)
        .ignore_invalid_headers_in_requests(true);
    let fp = SpanConfig::from(&pc);
    assert!(fp.allow_spaces_after_header_name_in_responses && fp.ignore_invalid_headers_in_requests && !fp.allow_relaxed_header_values);
    for &(b, sc, cnt) in &[
        (b"GET   /a   HTTP/1.1\r\nHost: x\r\n\r\n".as_slice(), SpanConfig::new().with_allow_multiple_spaces_in_request_line_delimiters(true), 1usize),
        (b"GET / HTTP/1.1\r\n  Host: x\r\nA: 1\r\n\r\n", SpanConfig::new().with_allow_space_before_first_header_name(true), 2),
        (b"GET / HTTP/1.1\r\nBad Line\r\nHost: x\r\n\r\n", SpanConfig::new().with_ignore_invalid_headers_in_requests(true), 1),
        (b"GET / HTTP/1.1\r\nHost: x\r\nX-C: a\x01\x7fb\r\n\r\n", SpanConfig::new().with_allow_relaxed_header_values(true), 2),
    ] {
        let (mut r1, mut r2, mut c) = (SRequest::default(), SRequest::default(), ParseCursor::default());
        assert_eq!(
            (req(b), span::parse_request_with_config(b, &mut r1, &sc), r1.count, d_req_cfg(b, MAX_HEADERS, &sc), tr_err(b, |p| span::parse_request_resume_with_config(p, &mut r2, &mut c, &sc)), r2.count, c),
            (Err(SErr::Invalid), Ok(b.len()), cnt, None, Ok(b.len()), cnt, ParseCursor::default())
        );
    }
    assert_eq!(span::parse_request_with_config(b"GET / HTTP/1.1\r\nX: a\x00b\r\n\r\n", &mut SRequest::default(), &SpanConfig::new().with_allow_relaxed_header_values(true)), Err(SErr::Invalid));
    for &(b, sc, cnt) in &[
        (b"HTTP/1.1   200   OK\r\nA: 1\r\n\r\n".as_slice(), SpanConfig::new().with_allow_multiple_spaces_in_response_status_delimiters(true), 1usize),
        (b"HTTP/1.1 200 OK\r\nX-A : 1\r\nX-B\t: 2\r\n\r\n", SpanConfig::new().with_allow_spaces_after_header_name_in_responses(true), 2),
        (b"HTTP/1.1 200 OK\r\nX-Fold: a\r\n b\r\n\tc\r\n\r\n", SpanConfig::new().with_allow_obsolete_multiline_headers_in_responses(true), 1),
        (b"HTTP/1.1 200 OK\r\nBad Line\r\nX-Ok: 1\r\n\r\n", SpanConfig::new().with_ignore_invalid_headers_in_responses(true), 1),
        (b"HTTP/1.1 200 OK\r\nX-C: a\x02\x7fb\r\n\r\n", SpanConfig::new().with_allow_relaxed_header_values(true), 1),
    ] {
        let (mut r1, mut r2, mut c) = (SResponse::default(), SResponse::default(), ParseCursor::default());
        assert_eq!(
            (resp(b), span::parse_response_with_config(b, &mut r1, &sc), r1.count, d_resp_cfg(b, MAX_HEADERS, &sc), tr_err(b, |p| span::parse_response_resume_with_config(p, &mut r2, &mut c, &sc)), r2.count, c),
            (Err(SErr::Invalid), Ok(b.len()), cnt, None, Ok(b.len()), cnt, ParseCursor::default())
        );
    }
    let sc = SecureConfig::new().with_allow_spaces_after_header_name_in_responses(true).with_allow_multiple_spaces_in_response_status_delimiters(true).with_allow_relaxed_header_values(true);
    let SecureResponseStatus::Complete(o) = sresp_c(b"HTTP/1.1  200  OK\r\nContent-Length : 5\r\nX-Ctrl: a\x01\x7fb\r\nConnection: keep-alive\r\n\r\n", &sc).unwrap() else { panic!() };
    assert_eq!(
        (o.code, o.content_length, o.should_keep_alive(), o.connection.has_keep_alive(), sresp_c(&r2("Content-Length : 1\r\nContent-Length : 2\r\n"), &sc)),
        (200, Some(5), true, true, Err(SE::DuplicateContentLength))
    );
    let SecureStatus::Complete(ro) = sec(b"GET /ws HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n").unwrap() else { panic!() };
    let SecureResponseStatus::Complete(rso) = sresp_c(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", &cfg).unwrap() else { panic!() };
    assert!(ro.should_keep_alive() && ro.is_protocol_upgrade() && ro.connection.has_upgrade() && !rso.should_keep_alive() && rso.is_protocol_upgrade() && rso.connection.has_upgrade());
}
#[test]
#[should_panic]
fn span_header_slice_rejects_inactive_index() {
    let (mut r, b) = (SRequest::default(), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    span::parse_request(b, &mut r).unwrap();
    let _ = r.header_slice(b, 1);
}
#[test]
fn public_api_compat_over64_robustness_and_chunked_resume() {
    assert!(Status::Complete(7usize).is_complete() && !Status::Complete(7usize).is_partial() && Status::Complete(7usize).unwrap() == 7 && Status::<usize>::Partial.is_partial() && !Status::<usize>::Partial.is_complete());
    for e in [Error::HeaderName, Error::HeaderValue, Error::NewLine, Error::Status, Error::Token, Error::TooManyHeaders, Error::Version] {
        assert!(!e.to_string().is_empty());
    }
    assert!(!InvalidChunkSize.to_string().is_empty() && format!("{:?}", Header { name: "X", value: b"ok" }).contains("ok") && format!("{:?}", Header { name: "X", value: b"\xff" }).contains("255"));
    let (mut ureq, mut creq) = ([const { MaybeUninit::uninit() }; 4], Request::new(&mut []));
    assert_eq!(ParserConfig::default().parse_request_with_uninit_headers(&mut creq, b"GET /u HTTP/1.1\r\nHost: h\r\n\r\n", &mut ureq), Ok(Status::Complete(28)));
    chk_h(creq.headers, &[("Host", b"h")]);
    let (req72, resp72, hdr72) = (req_hdrs(b"GET /big HTTP/1.1\r\nHost: a\r\n", 71, b"\r\n"), req_hdrs(b"HTTP/1.1 200 OK\r\n", 72, b"\r\n"), req_hdrs(b"Host: a\r\n", 71, b"\r\n"));
    let (mut h1, mut h2, mut h3) = (vec![EMPTY_HEADER; 80], vec![EMPTY_HEADER; 80], vec![EMPTY_HEADER; 80]);
    let (mut r1, mut p1) = (Request::new(&mut h1), Response::new(&mut h2));
    assert_eq!(
        (r1.parse(&req72), r1.headers.len(), r1.headers[71].name, p1.parse(&resp72), p1.headers.len(), p1.headers[71].name),
        (Ok(Status::Complete(req72.len())), 72, "X70", Ok(Status::Complete(resp72.len())), 72, "X71")
    );
    assert!(matches!(parse_headers(&hdr72, &mut h3), Ok(Status::Complete((n, hs))) if n == hdr72.len() && hs.len() == 72 && hs[71].name == "X70"));
    let (rqb, rsb, hdb) = (
        req_hdrs(b"GET /p HTTP/1.1\r\nHost: ex.com\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n", 12, b"\r\n"),
        req_hdrs(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n", 12, b"\r\n"),
        b"X-A : 1\r\nX-B: 2\r\n\r\n",
    );
    let (cfg, sc, mut rh, mut ph, mut shs, mut cur) =
        (SecureConfig::default(), SpanConfig::new().with_allow_spaces_after_header_name_in_responses(true), RequestHead::default(), ResponseHead::default(), [SHeader::default(); 32], ParseCursor::default());
    assert_eq!(
        (span::parse_request_with_headers(&rqb, &mut rh, &mut shs), rh.method_slice(&rqb), rh.path_slice(&rqb), span::parse_response_with_headers(&rsb, &mut ph, &mut shs), ph.reason_slice(&rsb)),
        (Ok(rqb.len()), b"GET".as_slice(), b"/p".as_slice(), Ok(rsb.len()), b"OK".as_slice())
    );
    assert!(span::validate_response_headers(&rsb, &shs[..ph.count], &cfg, ph.version, Some(ph.code)).is_ok());
    assert!(
        matches!(span::parse_request_secure_with_headers(&rqb, &mut rh, &mut shs, &cfg), Ok(SecureStatus::Complete(o)) if o.content_length == Some(4))
            && matches!(span::parse_response_secure_with_headers(&rsb, &mut ph, &mut shs, &cfg), Ok(SecureResponseStatus::Complete(o)) if o.content_length == Some(4))
    );
    assert_eq!((span::parse_headers_with_config(hdb, &mut shs, &sc), tr_err(hdb, |s| span::parse_headers_resume_with_config(s, &mut shs, &mut cur, &sc))), (Ok((hdb.len(), 2)), Ok((hdb.len(), 2))));
    let (mut rcur, mut pcur, mut rstep) = (ParseCursor::default(), ParseCursor::default(), 0);
    loop {
        rstep = (rstep + 65).min(rqb.len());
        match span::parse_request_resume_with_headers(&rqb[..rstep], &mut rh, &mut shs, &mut rcur) {
            Ok(n) => {
                assert_eq!(n, rqb.len());
                break;
            }
            Err(SErr::Incomplete) => assert!(rstep < rqb.len()),
            Err(e) => panic!("{e:?}"),
        }
    }
    rstep = 0;
    loop {
        rstep = (rstep + 65).min(rsb.len());
        match span::parse_response_resume_with_headers(&rsb[..rstep], &mut ph, &mut shs, &mut pcur) {
            Ok(n) => {
                assert_eq!(n, rsb.len());
                break;
            }
            Err(SErr::Incomplete) => assert!(rstep < rsb.len()),
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(
        matches!(trickle(&rqb, |s| match span::parse_request_secure_resume_with_headers(s, &mut rh, &mut shs, &mut rcur, &cfg) { Ok(SecureStatus::Partial) => None, r => Some(r) }), Ok(SecureStatus::Complete(o)) if o.content_length == Some(4))
    );
    assert!(
        matches!(trickle(&rsb, |s| match span::parse_response_secure_resume_with_headers(s, &mut ph, &mut shs, &mut pcur, &cfg) { Ok(SecureResponseStatus::Partial) => None, r => Some(r) }), Ok(SecureResponseStatus::Complete(o)) if o.content_length == Some(4))
    );
    let mut sr = SRequest::default();
    span::parse_request(&rqb, &mut sr).unwrap();
    assert_eq!(
        (sr.get_header(&rqb, b"content-length"), sr.get_header(&rqb, b"content-encoding"), sr.get_header(&rqb, b"content-type"), sr.get_header(&rqb, b"content-none")),
        (Some(b"4".as_slice()), Some(b"gzip".as_slice()), Some(b"text/plain".as_slice()), None)
    );
    let mut forged = sr.clone();
    forged.count = 999;
    forged.headers[0].name = Span { off: u32::MAX, len: 4 };
    forged.headers[1].value = Span { off: 99999, len: 4 };
    assert_eq!(
        (forged.headers_slice().len(), forged.get_header(&rqb, b"Host"), forged.get_header(&rqb, b"Content-Type"), span::parse_request(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", &mut forged)),
        (MAX_HEADERS, None, None, Ok(27))
    );
    let (bad_r, max_r, mut rbuf) = (ResolvedByteRange { start: 10, end: 5 }, ResolvedByteRange { start: 0, end: u64::MAX }, [ByteRangeSpec::From(0); 4]);
    assert_eq!(
        (bad_r.len(), bad_r.is_empty(), max_r.len(), max_r.is_empty(), parse_byte_ranges_into(b"bytes=000000000000000000001-000000000000000000002", &mut rbuf), rbuf[0]),
        (0, true, u64::MAX, false, Ok(1), ByteRangeSpec::FromTo(1, 2))
    );
}
#[test]
fn perf_parity_range_coalescing_dynamic_span_and_fused_resume() {
    let (raw, mut hs) = (b"Host: api.example\r\nX-One: 1\r\nx-one: 2\r\nX-Two: two\r\n\r\n", [SHeader::default(); 8]);
    let (end, cnt) = span::parse_headers(raw, &mut hs).unwrap();
    assert_eq!((end, cnt), (raw.len(), 4));
    let mut it = HeadersIter::new(&hs[..cnt], raw);
    assert_eq!(
        (it.len(), it.next(), it.next_back(), get_header_in(&hs[..cnt], raw, b"host"), get_header_in(&hs[..cnt], raw, b"X-ONE"), get_header_in(&hs[..cnt], raw, b"Missing")),
        (4, Some((b"Host".as_slice(), b"api.example".as_slice())), Some((b"X-Two".as_slice(), b"two".as_slice())), Some(b"api.example".as_slice()), Some(b"1".as_slice()), None)
    );
    assert_eq!(
        (d_hdr(raw), d_hdr(b"X: 1\r\n"), d_hdr(b"\r\n"), d_hdr(b": val\r\n\r\n"), d_hdr(b"X: a\x01b\r\n\r\n"), d_hdr(b"X: a\rX\r\n"), d_hdr_c(b"A: 1\r\nB: 2\r\n\r\n", 1)),
        (
            None,
            None,
            None,
            Some(Diag { kind: Kind::HeaderName, offset: 0 }),
            Some(Diag { kind: Kind::HeaderValue, offset: 4 }),
            Some(Diag { kind: Kind::NewLine, offset: 5 }),
            Some(Diag { kind: Kind::TooManyHeaders, offset: 6 })
        )
    );
    let sc_sp = SpanConfig::new().with_allow_spaces_after_header_name_in_responses(true);
    assert_eq!((d_hdr(b"X-A : 1\r\n\r\n"), d_hdr_cfg(b"X-A : 1\r\n\r\n", 8, &sc_sp)), (Some(Diag { kind: Kind::HeaderName, offset: 3 }), None));
    for b in [b"X-16B: 012345\r\n\r\n".as_slice(), b"A: 1\r\nB: 2\r\nC: 3\r\n\r\n", b"X-Trailer: 0123456789abcdef\r\n\r\n", b"X-32B-Hdr: 0123456789abcdef01\r\n\r\n"] {
        let (mut sh, mut rh, mut cur) = ([SHeader::default(); 8], [SHeader::default(); 8], ParseCursor::default());
        let (n, c) = span::parse_headers(b, &mut sh).unwrap();
        assert_eq!((n, tr_err(b, |s| span::parse_headers_resume(s, &mut rh, &mut cur)), &rh[..c]), (b.len(), Ok((n, c)), &sh[..c]));
    }
    for &(b, ver, code, reason) in &[
        (b"HTTP/1.1 404 Not Found\r\nServer: mh\r\n\r\n".as_slice(), 1u8, 404u16, b"Not Found".as_slice()),
        (b"HTTP/1.1 204 No Content\r\nX-A: 1\r\n\r\n", 1, 204, b"No Content"),
        (b"HTTP/1.1 301\r\nLocation: /\r\n\r\n", 1, 301, b""),
        (b"HTTP/1.1 500 \r\nX-Err: 1\r\n\r\n", 1, 500, b""),
        (b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n", 0, 200, b"OK"),
        (b"\r\nHTTP/1.1 418 I'm a teapot\r\nX-Cup: 1\r\n\r\n", 1, 418, b"I'm a teapot"),
    ] {
        let (mut r1, mut r2, mut cur) = (SResponse::default(), SResponse::default(), ParseCursor::default());
        assert_eq!((span::parse_response(b, &mut r1), r1.version, r1.code, r1.reason_slice(b), tr_err(b, |s| span::parse_response_resume(s, &mut r2, &mut cur)), &r2), (Ok(b.len()), ver, code, reason, Ok(b.len()), &r1));
    }
    let (def, allow_us, allow_lf) = (SecureConfig::default(), SecureConfig::new().with_strict_no_underscores(false), SecureConfig::new().with_strict_crlf(false));
    let (us_req, crit_us_req, lf_req) = (
        pad(b"GET /long/path HTTP/1.1\r\nHost: example.com\r\nX-Pad: ", 80, b'p', b"\r\nX_Custom: val\r\n\r\n"),
        pad(b"GET /long/path HTTP/1.1\r\nHost: example.com\r\nX-Pad: ", 80, b'p', b"\r\nContent_Length: 5\r\n\r\n"),
        pad(b"GET /long/path HTTP/1.1\r\nHost: example.com\r\nX-Pad: ", 80, b'p', b"\r\nX-Bare: 1\n\r\n"),
    );
    for (buf, cfg, exp_err) in
        [(&us_req, &def, Some(SE::UnderscoreInHeaderName)), (&us_req, &allow_us, None), (&crit_us_req, &allow_us, Some(SE::UnderscoreInHeaderName)), (&lf_req, &def, Some(SE::BareLineEnding)), (&lf_req, &allow_lf, None)]
    {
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
            if let Some(e) = exp_err {
                assert_eq!(r_res, Err(e));
            } else {
                assert!(matches!(r_res, Ok(SecureStatus::Complete(_))) && res == one);
            }
        }
    }
    for pad_len in [0usize, 1, 7, 15, 16, 20, 31, 32, 33, 55, 63, 64, 65, 95, 127, 128] {
        let req_b = pad(b"GET / HTTP/1.1\r\nHost: ", pad_len, b'a', b"\r\nX: 1\r\nTarget-Hdr: hit\r\n\r\n");
        let (head, _) = lazy::parse_head(&req_b).unwrap();
        assert_eq!(
            (
                lazy::get_header(&req_b, &head, b"Host").unwrap().len as usize,
                lazy::get_header(&req_b, &head, b"x").unwrap().as_slice(&req_b),
                lazy::get_header(&req_b, &head, b"target-hdr").unwrap().as_slice(&req_b),
                lazy::get_header(&req_b, &head, b"Host\x00")
            ),
            (pad_len, b"1".as_slice(), b"hit".as_slice(), None)
        );
    }
    let (mut specs, mut res) = ([ByteRangeSpec::From(0); 8], [ResolvedByteRange { start: 0, end: 0 }; 8]);
    assert_eq!(
        (
            parse_byte_ranges_into(b"bytes=10-5", &mut specs),
            parse_byte_ranges_into(b"bytes=0-10, 5-15, 16-20, 30-40", &mut specs),
            resolve_byte_ranges(&specs[..4], 100, &mut res),
            resolve_byte_ranges_coalesced(&specs[..4], 100, 0, &mut res)
        ),
        (Err(RangeError::InvalidBounds), Ok(4), Ok(4), Err(RangeError::TooManyOverlaps))
    );
    let n_coal = resolve_byte_ranges_coalesced(&specs[..4], 100, 4, &mut res).unwrap();
    let (mut empty_r, mut max_r) = ([ResolvedByteRange { start: 0, end: 0 }; 0], [ResolvedByteRange { start: u64::MAX - 2, end: u64::MAX }, ResolvedByteRange { start: 0, end: 1 }]);
    assert_eq!(
        (&res[..n_coal], coalesce_byte_ranges(&mut empty_r), coalesce_byte_ranges(&mut max_r), max_r),
        (&[ResolvedByteRange { start: 0, end: 20 }, ResolvedByteRange { start: 30, end: 40 }][..], 0, 2, [ResolvedByteRange { start: 0, end: 1 }, ResolvedByteRange { start: u64::MAX - 2, end: u64::MAX }])
    );
    assert_eq!(resolve_byte_ranges_coalesced(&specs[..4], 0, 4, &mut res), Ok(0));
    let (cr_known, cr_unknown, cr_unsat, mut fbuf) = (res[0].content_range(Some(100)), ContentRange::Bytes { start: 0, end: 20, complete_len: None }, ContentRange::Unsatisfied { complete_len: 100 }, [0u8; 32]);
    assert_eq!((cr_known.to_string(), cr_unknown.to_string(), cr_unsat.to_string()), ("bytes 0-20/100".into(), "bytes 0-20/*".into(), "bytes */100".into()));
    assert_eq!(format_content_range(res[0], Some(100), &mut fbuf), Some("bytes 0-20/100"));
    assert_eq!(format_content_range(res[0], None, &mut fbuf), Some("bytes 0-20/*"));
    assert_eq!(format_unsatisfied_content_range(100, &mut fbuf), Some("bytes */100"));
    assert_eq!(cr_known.format_into(&mut fbuf[..8]), None);
    assert_eq!(cr_unsat.format_into(&mut fbuf[..8]), None);
    let cfg1 = ParserConfig::default();
    let cfg2 = cfg1;
    assert_eq!(cfg1, cfg2);
}
#[test]
fn uri_and_header_index_integration() {
    use marbhttp_header::{
        classify_known_header,
        span::get_headers_in,
        uri::{HostKind, TargetForm},
        HeaderIndex, KnownHeader,
    };
    let (raw, mut req) = (
        b"GET /v2/orders?status=open&limit=25 HTTP/1.1\r\nHost: shop.example.com:8443\r\nAuthorization: Bearer tok\r\nCookie: a=1\r\nUser-Agent: marb/1.0\r\nCookie: b=2\r\nAccept-Encoding: gzip, br\r\n\r\n",
        SRequest::default(),
    );
    let SecureStatus::Complete(out) = span::parse_request_secure_default(raw, &mut req).unwrap() else { panic!("expected complete") };
    let (t_req, t_out, a_req, a_out) = (req.parse_target(raw).unwrap(), out.parse_target(raw).unwrap(), req.parse_host(raw).unwrap().unwrap(), out.parse_host(raw).unwrap().unwrap());
    assert_eq!(
        (t_req, t_req.form(), t_req.path_slice(raw), t_req.query_slice(raw), t_req.query_pairs(raw).collect::<Vec<_>>(), a_req, a_req.host_slice(raw), a_req.port(), a_req.kind()),
        (
            t_out,
            TargetForm::Origin,
            Some(b"/v2/orders".as_slice()),
            Some(b"status=open&limit=25".as_slice()),
            vec![(b"status".as_slice(), b"open".as_slice()), (b"limit", b"25")],
            a_out,
            b"shop.example.com".as_slice(),
            Some(8443),
            HostKind::RegName
        )
    );
    let (mut head, mut dyn_hdrs) = (RequestHead::default(), [SHeader::default(); 16]);
    span::parse_request_with_headers(raw, &mut head, &mut dyn_hdrs).unwrap();
    assert_eq!(head.parse_target(raw).unwrap(), t_req);
    let (conn_raw, mut creq) = (b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n", SRequest::default());
    let SecureStatus::Complete(cout) = span::parse_request_secure_default(conn_raw, &mut creq).unwrap() else { panic!("expected complete") };
    let ct = cout.parse_target(conn_raw).unwrap();
    let ca = ct.authority().unwrap();
    assert_eq!((ct.form(), ca.kind(), ca.host_slice(conn_raw), ca.host_unbracketed(conn_raw), ca.port()), (TargetForm::Authority, HostKind::Ipv6, b"[::1]".as_slice(), b"::1".as_slice(), Some(443)));
    let (opt_raw, mut oreq) = (b"OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n", SRequest::default());
    span::parse_request(opt_raw, &mut oreq).unwrap();
    assert_eq!(oreq.parse_target(opt_raw).unwrap().form(), TargetForm::Asterisk);
    let (idx, resp_raw, mut resp) = (req.header_index(raw), b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: s=1\r\nSet-Cookie: s=2\r\nETag: \"v1\"\r\n\r\n", SResponse::default());
    span::parse_response(resp_raw, &mut resp).unwrap();
    let ridx = resp.header_index(resp_raw);
    assert_eq!(
        (
            ridx.get(KnownHeader::ContentType, resp_raw, resp.headers_slice()),
            ridx.get(KnownHeader::ETag, resp_raw, resp.headers_slice()),
            ridx.get_all(KnownHeader::SetCookie, resp_raw, resp.headers_slice()).collect::<Vec<_>>()
        ),
        (Some(b"application/json".as_slice()), Some(b"\"v1\"".as_slice()), vec![b"s=1".as_slice(), b"s=2"])
    );
    for &kh in &KnownHeader::ALL {
        let via_lin: Vec<_> = get_headers_in(req.headers_slice(), raw, kh.as_bytes()).collect();
        assert_eq!(
            (classify_known_header(kh.as_bytes()), idx.get(kh, raw, req.headers_slice()), idx.get_all(kh, raw, req.headers_slice()).collect::<Vec<_>>(), idx.contains(kh), idx.has_multiple(kh)),
            (Some(kh), get_header_in(req.headers_slice(), raw, kh.as_bytes()), via_lin.clone(), !via_lin.is_empty(), via_lin.len() > 1)
        );
        assert_eq!(
            (req.get_indexed(raw, &idx, kh), req.get_all_indexed(raw, &idx, kh).collect::<Vec<_>>(), resp.get_indexed(resp_raw, &ridx, kh), resp.get_all_indexed(resp_raw, &ridx, kh).collect::<Vec<_>>()),
            (req.get_header(raw, kh.as_bytes()), req.get_all(raw, kh.as_bytes()).collect::<Vec<_>>(), resp.get_header(resp_raw, kh.as_bytes()), resp.get_all(resp_raw, kh.as_bytes()).collect::<Vec<_>>())
        );
    }
    let mut big_raw = b"GET / HTTP/1.1\r\nHost: a.com\r\nCookie: c0\r\n".to_vec();
    for i in 0..260 {
        big_raw.extend_from_slice(format!("X-H{i}: v{i}\r\n").as_bytes());
    }
    big_raw.extend_from_slice(b"Cookie: c1\r\nReferer: https://late.example\r\nReferer: https://late2.example\r\nRange: bytes=0-9\r\n\r\n");
    let (mut big_head, mut big_hdrs) = (RequestHead::default(), vec![SHeader::default(); 300]);
    span::parse_request_with_headers(&big_raw, &mut big_head, &mut big_hdrs).unwrap();
    let (active, (lhead, _), mut lbuf) = (&big_hdrs[..big_head.count], lazy::parse_head(raw).unwrap(), [SHeader::default(); 16]);
    let (big_idx, lidx, (lidx2, lhdrs)) = (HeaderIndex::from_headers(&big_raw, active), lhead.header_index(raw), lhead.index_headers(raw, &mut lbuf).unwrap());
    assert_eq!((lhead.parse_target(raw).unwrap(), lidx, lhdrs.len(), lhead.index_headers(raw, &mut [SHeader::default(); 2])), (t_req, lidx2, req.count, Err(SErr::TooManyHeaders)));
    for &kh in &KnownHeader::ALL {
        let exp_val = lazy::get_header(raw, &lhead, kh.as_bytes()).map(|s| s.as_slice(raw));
        assert_eq!(
            (
                big_idx.get(kh, &big_raw, active),
                big_idx.get_all(kh, &big_raw, active).collect::<Vec<_>>(),
                lidx2.get(kh, raw, lhdrs),
                lhead.get_indexed(raw, &lidx2, lhdrs, kh),
                lhead.get_indexed_span(raw, &lidx2, lhdrs, kh).map(|s| s.as_slice(raw)),
                lhead.get_all_indexed(raw, &lidx2, lhdrs, kh).collect::<Vec<_>>()
            ),
            (
                get_header_in(active, &big_raw, kh.as_bytes()),
                get_headers_in(active, &big_raw, kh.as_bytes()).collect::<Vec<_>>(),
                get_header_in(req.headers_slice(), raw, kh.as_bytes()),
                exp_val,
                exp_val,
                lazy::get_all(raw, &lhead, kh.as_bytes()).map(|s| s.as_slice(raw)).collect::<Vec<_>>()
            )
        );
    }
}
#[test]
fn fused_simd_large_head_over_256kib_regression() {
    let (cfg, pad_len, mut head, mut rhead, mut hdrs) =
        (SecureConfig::new().with_max_head(512 * 1024).with_max_value(512 * 1024).with_max_headers(64), 264_000usize, RequestHead::default(), ResponseHead::default(), [SHeader::default(); 16]);
    let (req_clean, resp_clean) = (pad(b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: ", pad_len, b'a', b"\r\nX-Tail: ok\r\n\r\n"), pad(b"HTTP/1.1 200 OK\r\nX-Pad: ", pad_len, b'b', b"\r\nX-Tail: done\r\n\r\n"));
    assert!(
        req_clean.len() >= 262_144
            && resp_clean.len() >= 262_144
            && matches!(span::parse_request_secure_with_headers(&req_clean, &mut head, &mut hdrs, &cfg).unwrap(), SecureStatus::Complete(m) if m.consumed == req_clean.len())
    );
    assert_eq!((head.count, hdrs[2].value.as_slice(&req_clean)), (3, b"ok".as_slice()));
    let req_us = [&req_clean[..req_clean.len() - 2], b"X_Bad: 1\r\n\r\n"].concat();
    assert_eq!(span::parse_request_secure_with_headers(&req_us, &mut head, &mut hdrs, &cfg).unwrap_err(), SE::UnderscoreInHeaderName);
    assert!(matches!(span::parse_response_secure_with_headers(&resp_clean, &mut rhead, &mut hdrs, &cfg).unwrap(), SecureResponseStatus::Complete(m) if m.consumed == resp_clean.len()));
    assert_eq!((rhead.count, hdrs[1].value.as_slice(&resp_clean)), (2, b"done".as_slice()));
}
#[test]
fn fragmented_resume_and_index_headers_validation() {
    let (req, resp, cfg, mut head, mut rhead, mut hdrs, mut st, mut sst, mut rst, mut out) = (
        b"POST /items HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\n\r\nhello",
        b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nX-Req: 123\r\n\r\n",
        SecureConfig::new(),
        RequestHead::default(),
        ResponseHead::default(),
        [SHeader::default(); 8],
        ParseCursor::default(),
        ParseCursor::default(),
        ParseCursor::default(),
        [SHeader::default(); 8],
    );
    assert_eq!(
        (
            span::parse_request_resume_with_headers(&req[..20], &mut head, &mut hdrs, &mut st),
            span::parse_request_resume_with_headers(&req[..45], &mut head, &mut hdrs, &mut st),
            span::parse_request_resume_with_headers(req, &mut head, &mut hdrs, &mut st),
            head.count
        ),
        (Err(SErr::Incomplete), Err(SErr::Incomplete), Ok(req.len() - 5), 2)
    );
    assert!(
        matches!(span::parse_request_secure_resume_with_headers(&req[..18], &mut head, &mut hdrs, &mut sst, &cfg), Ok(SecureStatus::Partial))
            && matches!(span::parse_request_secure_resume_with_headers(req, &mut head, &mut hdrs, &mut sst, &cfg).unwrap(), SecureStatus::Complete(m) if m.consumed == req.len() - 5)
    );
    assert_eq!(
        (span::parse_response_resume_with_headers(&resp[..24], &mut rhead, &mut hdrs, &mut rst), span::parse_response_resume_with_headers(resp, &mut rhead, &mut hdrs, &mut rst)),
        (Err(SErr::Incomplete), Ok(resp.len()))
    );
    for &raw in &[
        b"GET / HTTP/1.1\r\nBad Name: 1\r\n\r\n".as_slice(),
        b"GET / HTTP/1.1\r\n: empty\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\x07b\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\rX-Evil: 1\r\n\r\n",
        b"GET / HTTP/1.1\r\nNoColonLine\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: long-example-host.example.com\r\nBad Name: 1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: long-example-host.example.com\r\nX-A: ok\r\n folded\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: long-example-host.example.com\r\nX-B: a\rX-Smuggle: 1\r\n\r\n",
    ] {
        if let Ok((lh, _)) = lazy::parse_head(raw) {
            assert_eq!(lh.index_headers(raw, &mut out), Err(SErr::Invalid), "expected Invalid for {:?}", String::from_utf8_lossy(raw));
        }
    }
}
#[test]
fn lazy_http_and_uri_matrix_and_helpers() {
    let (bare_cr, folded) = (b"GET / HTTP/1.1\r\nX-One: a\rHost: evil.com\r\nHost: real.com\r\n\r\n", b"GET / HTTP/1.1\r\nX-A: 1\r\n cont\r\nHost: ok\r\n\r\n");
    let ((lh, _), (lf, _)) = (lazy::parse_head(bare_cr).unwrap(), lazy::parse_head(folded).unwrap());
    assert_eq!(
        (lazy::get_header(bare_cr, &lh, b"host").map(|s| s.as_slice(bare_cr)), lazy::get_header_checked(bare_cr, &lh, b"host"), lazy::has_folded_line(folded, &lf), lazy::get_header_checked(folded, &lf, b"host")),
        (Some(&b"real.com"[..]), Err(SErr::Invalid), true, Err(SErr::Invalid))
    );
    for &(raw, browser, ok) in &[
        (b"GET /a/b/c?k=v HTTP/1.1\r\nHost: sub.example.com:8443\r\n\r\n".as_slice(), false, true),
        (b"OPTIONS * HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n", false, true),
        (b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", false, true),
        (b"GET http://example.com/path?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n", false, true),
        (b"GET /a|b HTTP/1.1\r\nHost: example.com\r\n\r\n", false, false),
        (b"GET /a|b HTTP/1.1\r\nHost: example.com\r\n\r\n", true, true),
    ] {
        let ((h, _), mut req) = (lazy::parse_head(raw).unwrap(), RequestN::<8>::default());
        span::parse_request(raw, &mut req).unwrap();
        assert!(h.parse_target_with_browser(raw, browser).is_ok() == ok && req.parse_host(raw).unwrap().is_ok());
    }
    assert_eq!(
        (lh.method_enum(bare_cr), marbhttp_header::Method::from_bytes(b"DELETE"), marbhttp_header::Method::from_bytes(b"CUSTOM"), marbhttp_header::Method::Post.as_str()),
        (Some(marbhttp_header::Method::Get), Some(marbhttp_header::Method::Delete), None, "POST")
    );
    let mut resp = ResponseN::<8>::default();
    span::parse_response(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive, x-custom-hop\r\n\r\n", &mut resp).unwrap();
    let sc = resp.status_code().unwrap();
    assert!(
        sc == marbhttp_header::StatusCode::NO_CONTENT
            && sc.is_success()
            && !sc.is_client_error()
            && marbhttp_header::is_hop_by_hop_header(b"Connection")
            && marbhttp_header::is_hop_by_hop_header(b"Proxy-Authenticate")
            && !marbhttp_header::is_hop_by_hop_header(b"Content-Type")
            && marbhttp_header::is_connection_option(b"keep-alive, x-custom-hop", b"X-Custom-Hop")
            && !marbhttp_header::is_connection_option(b"keep-alive, te", b"host")
    );
    let mut ranges = [ByteRangeSpec::From(0); 4];
    assert_eq!(
        (parse_byte_ranges_into(b"bytes=123456-78901234, 10000000-20000000, -50000000", &mut ranges).unwrap(), ranges[0], ranges[1], ranges[2]),
        (3, ByteRangeSpec::FromTo(123_456, 78_901_234), ByteRangeSpec::FromTo(10_000_000, 20_000_000), ByteRangeSpec::Suffix(50_000_000))
    );
    let cc = parse_cache_control(b"public, max-age=86400, s-maxage=12345678901, no-cache=\"Set-Cookie, X-Foo\", stale-while-revalidate=60").unwrap();
    assert!(cc.public() && cc.no_cache() && (cc.max_age, cc.s_maxage, cc.stale_while_revalidate) == (Some(86_400), Some(u32::MAX), Some(60)));
}
fn mk_sec_cfg(f: fn(&mut SecureConfig)) -> SecureConfig {
    let mut c = SecureConfig::default();
    f(&mut c);
    c
}
fn assert_hdrs_eq(buf: &[u8], compat: &[Header<'_>], spans: &[SHeader]) {
    assert_eq!(compat.len(), spans.len());
    for (a, b) in compat.iter().zip(spans) {
        assert_eq!((a.name.as_bytes(), a.value), (b.name.as_slice(buf), b.value.as_slice(buf)));
    }
}
fn check_req_sec_parity(buf: &[u8], cfg: &SecureConfig, check_head_limit: bool) {
    let (mut r_sec, mut r_raw) = (SRequest::default(), SRequest::default());
    let got = span::parse_request_secure(buf, &mut r_sec, cfg);
    let Ok(n) = span::parse_request(buf, &mut r_raw) else { return };
    let exp = if check_head_limit && n > cfg.max_head { Err(SE::TooLarge) } else { sv_req(buf, r_raw.headers_slice(), cfg, Some(r_raw.path), r_raw.version, Some(r_raw.method)) };
    match (got, exp) {
        (Ok(SecureStatus::Complete(o)), Ok(em)) => {
            assert_eq!(
                (o.consumed, o.header_count, o.host, o.content_length, o.upgrade, o.connection, o.expect_100_continue, r_sec.headers_slice()),
                (n, r_raw.count, em.host, em.content_length, em.upgrade, em.connection, em.has_expect_100_continue(), r_raw.headers_slice())
            );
        }
        (Err(ge), Err(ee)) => assert_eq!(ge, ee, "err mismatch for {:?}", core::str::from_utf8(buf)),
        (g, e) => panic!("parity mismatch for {:?}: got={g:?} exp={e:?}", core::str::from_utf8(buf)),
    }
}
fn check_resume_chunks<T: PartialEq + core::fmt::Debug>(buf: &[u8], whole: &T, mut step_fn: impl FnMut(&[u8], &mut ParseCursor) -> Option<T>) {
    for chunk in [1usize, 7, 17, 33, 65, 129] {
        let (mut cur, mut end) = (ParseCursor::new(), 0usize);
        let got = loop {
            end = (end + chunk).min(buf.len());
            if let Some(res) = step_fn(&buf[..end], &mut cur) {
                break res;
            }
            assert!(end < buf.len());
        };
        assert_eq!(&got, whole, "resume chunk={chunk}");
    }
}
#[test]
fn simd_length_sweep_byte_pairs_and_tier_parity() {
    for len in (0..=160).chain(4095..=4160) {
        let (req_buf, mut sreq, mut hs, mut hs2) = (pad(b"GET /p HTTP/1.1\r\nHost: ex.com\r\nX-Pad: ", len, b'a', b"\r\nX-Target: found\r\n\r\n"), SRequest::default(), [EMPTY_HEADER; 8], [EMPTY_HEADER; 8]);
        assert_eq!((span::parse_request(&req_buf, &mut sreq).unwrap(), sreq.headers_slice().len(), sreq.get_header(&req_buf, b"X-Target")), (req_buf.len(), 3, Some(&b"found"[..])));
        let mut r = Request::new(&mut hs);
        assert_eq!((r.parse(&req_buf), r.headers.len(), r.headers[1].value.len(), r.headers[2].value), (Ok(Status::Complete(req_buf.len())), 3, len, &b"found"[..]));
        let (lh, hlen) = lazy::parse_head(&req_buf).unwrap();
        assert_eq!(
            (
                hlen,
                lazy::get_header(&req_buf, &lh, b"x-target").map(|s| s.as_slice(&req_buf)),
                lazy::get_header_checked(&req_buf, &lh, b"X-TARGET").unwrap().map(|s| s.as_slice(&req_buf)),
                lazy::has_folded_line(&req_buf, &lh)
            ),
            (req_buf.len(), Some(&b"found"[..]), Some(&b"found"[..]), false)
        );
        let Status::Complete((n, parsed)) = parse_headers(&req_buf[17..], &mut hs2).unwrap() else { panic!("incomplete headers") };
        assert_eq!((n, parsed.len()), (req_buf.len() - 17, 3));
        if len <= 160 || len == 4096 || len == 4160 {
            let (resp_buf, mut sresp, mut rhs) = (pad(b"HTTP/1.1 200 OK\r\nX-Pad: ", len, b'z', b"\r\nX-End: ok\r\n\r\n"), SResponse::default(), [EMPTY_HEADER; 8]);
            assert_eq!((span::parse_response(&resp_buf, &mut sresp).unwrap(), sresp.get_header(&resp_buf, b"x-end")), (resp_buf.len(), Some(&b"ok"[..])));
            let mut rr = Response::new(&mut rhs);
            assert_eq!((rr.parse(&resp_buf), rr.headers[0].value.len(), rr.headers[1].value), (Ok(Status::Complete(resp_buf.len())), len, &b"ok"[..]));
        }
    }
    for offset in [0usize, 15, 31, 32, 63, 64] {
        for b in 0u8..=255 {
            let msg = pad(b"GET / HTTP/1.1\r\nX: ", offset, b'a', &[b, b'z', b'\r', b'\n', b'\r', b'\n']);
            assert_eq!(req(&msg).is_ok(), b == b'\t' || (b >= 0x20 && b != 0x7f), "offset={offset} byte={b:#x}");
        }
    }
    let interesting = [0x00u8, 0x09, 0x0a, 0x0d, 0x1f, 0x20, 0x3a, 0x7e, 0x7f, 0x80, 0xff];
    for &b1 in &interesting {
        for &b2 in &interesting {
            let (msg, mut hs) = (pad(b"GET / HTTP/1.1\r\nH: ", 31, b'x', &[b1, b2, b'y', b'\r', b'\n', b'\r', b'\n']), [EMPTY_HEADER; 8]);
            assert_eq!(req(&msg).is_ok(), matches!(Request::new(&mut hs).parse(&msg), Ok(Status::Complete(_))), "pair=({b1:#x},{b2:#x})");
        }
    }
    let strict = SecureConfig::default();
    for &b in &[
        &b"GET / HTTP/1.1\r\n\r\n"[..],
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET /api/v1/items?limit=20&offset=40 HTTP/1.1\r\nHost: api.example.com\r\nAccept: */*\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\n\r\n",
        b"POST /up HTTP/1.1\r\nHost: ex.com\r\nX_Under: 1\r\nContent-Length: 4\r\n\r\nbody",
        b"GET / HTTP/1.1\r\nHost: \t spaced \t \r\nX-LF: val\n\r\n",
        b"GET / HTTP/1.1\r\nBad Name: 1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX: \x01\r\n\r\n",
    ] {
        let (mut s_req, mut c_hdrs, mut r_res) = (RequestN::<16>::default(), [EMPTY_HEADER; 16], RequestN::<16>::default());
        let (r_span, mut c_req) = (span::parse_request(b, &mut s_req), Request::new(&mut c_hdrs));
        let (r_compat, r_resume) = (c_req.parse(b), span::parse_request_resume(b, &mut r_res, &mut ParseCursor::new()));
        assert_eq!(
            (r_span.is_ok(), r_resume, r_res.method, r_res.path, r_res.version, r_res.headers_slice()),
            (matches!(r_compat, Ok(Status::Complete(_))), r_span, s_req.method, s_req.path, s_req.version, s_req.headers_slice())
        );
        if let Ok(n) = r_span {
            assert_eq!(r_compat, Ok(Status::Complete(n)));
            assert_hdrs_eq(b, c_req.headers, s_req.headers_slice());
            let (mut inc, mut cur, mut sec_req, mut h_only) = (RequestN::<16>::default(), ParseCursor::new(), RequestN::<16>::default(), [EMPTY_HEADER; 16]);
            for end in 1..n {
                assert_eq!(span::parse_request_resume(&b[..end], &mut inc, &mut cur), Err(SErr::Incomplete));
            }
            assert_eq!((span::parse_request_resume(b, &mut inc, &mut cur), inc.headers_slice()), (Ok(n), s_req.headers_slice()));
            let (got_sec, exp_sec) = (span::parse_request_secure(b, &mut sec_req, &strict), sv_req(b, s_req.headers_slice(), &strict, Some(s_req.path), s_req.version, Some(s_req.method)));
            assert_eq!(got_sec.is_ok(), exp_sec.is_ok());
            if let (Ok(SecureStatus::Complete(o)), Ok(em)) = (got_sec, exp_sec) {
                assert_eq!((o.consumed, o.header_count, o.host, sec_req.headers_slice()), (n, s_req.count, em.host, s_req.headers_slice()));
            }
            let (lh, ln) = lazy::parse_head(b).unwrap();
            assert_eq!(ln, n);
            for h in s_req.headers_slice() {
                assert_eq!(lazy::get_header_checked(b, &lh, h.name.as_slice(b)).unwrap().map(|s| s.as_slice(b)), Some(h.value.as_slice(b)));
            }
            let hdr_off = b.iter().position(|&c| c == b'\n').unwrap() + 1;
            let Status::Complete((hn, parsed)) = parse_headers(&b[hdr_off..], &mut h_only).unwrap() else { panic!("incomplete headers") };
            assert_eq!((hdr_off + hn, parsed.len()), (n, s_req.count));
        } else {
            assert!(d_req(b).is_some());
        }
    }
    for &b in &[
        &b"HTTP/1.1 200 OK\r\n\r\n"[..],
        b"HTTP/1.1 204 No Content\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\n\r\n",
        b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nX-Long: 0123456789abcdef0123456789abcdef0123456789abcdef\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nX-OWS:  \t trimmed \t \r\nX-LF: ok\n\r\n",
        b"HTTP/1.1 200 OK\r\nBad Name: 1\r\n\r\n",
    ] {
        let (mut s_resp, mut c_hdrs, mut r_res) = (ResponseN::<16>::default(), [EMPTY_HEADER; 16], ResponseN::<16>::default());
        let (r_span, mut c_resp) = (span::parse_response(b, &mut s_resp), Response::new(&mut c_hdrs));
        let (r_compat, r_resume) = (c_resp.parse(b), span::parse_response_resume(b, &mut r_res, &mut ParseCursor::new()));
        assert_eq!(
            (r_span.is_ok(), r_resume, r_res.version, r_res.code, r_res.reason, r_res.headers_slice()),
            (matches!(r_compat, Ok(Status::Complete(_))), r_span, s_resp.version, s_resp.code, s_resp.reason, s_resp.headers_slice())
        );
        if let Ok(n) = r_span {
            assert_eq!(r_compat, Ok(Status::Complete(n)));
            assert_hdrs_eq(b, c_resp.headers, s_resp.headers_slice());
            let (mut inc, mut cur, mut sec_resp) = (ResponseN::<16>::default(), ParseCursor::new(), ResponseN::<16>::default());
            for end in 1..n {
                assert_eq!(span::parse_response_resume(&b[..end], &mut inc, &mut cur), Err(SErr::Incomplete));
            }
            assert_eq!((span::parse_response_resume(b, &mut inc, &mut cur), inc.headers_slice()), (Ok(n), s_resp.headers_slice()));
            let (got_sec, exp_sec) = (span::parse_response_secure(b, &mut sec_resp, &strict), sv_resp(b, s_resp.headers_slice(), &strict, s_resp.version, Some(s_resp.code)));
            assert_eq!(got_sec.is_ok(), exp_sec.is_ok());
            if let (Ok(SecureResponseStatus::Complete(o)), Ok(_)) = (got_sec, exp_sec) {
                assert_eq!((o.consumed, o.header_count, sec_resp.headers_slice()), (n, s_resp.count, s_resp.headers_slice()));
            }
        } else {
            assert!(d_resp(b).is_some());
        }
    }
}
#[test]
fn fused_secure_headmeta_and_resume_parity() {
    let cfgs = [
        SecureConfig::default(),
        mk_sec_cfg(|c| c.strict_crlf = false),
        mk_sec_cfg(|c| c.strict_no_underscores = false),
        mk_sec_cfg(|c| c.max_leading_empty_lines = 0),
        mk_sec_cfg(|c| {
            c.max_leading_empty_lines = 2;
            c.strict_crlf = false;
        }),
    ];
    for m in ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE", "PROPFIND", "MKCOL", "X-CUSTOM"] {
        let t = if m == "CONNECT" { "example.com:443" } else { "/api/v1" };
        for s in [
            format!("{m} {t} HTTP/1.1\r\nHost: ex.com\r\n\r\n"),
            format!("\r\n{m} {t} HTTP/1.1\r\nHost: ex.com\r\n\r\n"),
            format!("\r\n\r\n{m} {t} HTTP/1.1\r\nHost: ex.com\r\n\r\n"),
            format!("\n{m} {t} HTTP/1.1\r\nHost: ex.com\r\n\r\n"),
            format!("{m} {t} HTTP/1.1\nHost: ex.com\r\n\r\n"),
            format!("{m} {t} HTTP/1.1\r\nHost: ex.com\n\r\n"),
            format!("{m} {t} HTTP/1.1\r\nHost: ex.com\r\n\n"),
            format!("{m} {t} HTTP/1.1\r\nX_First: 1\r\nHost: ex.com\r\n\r\n"),
            format!("{m} {t} HTTP/1.1\r\nHost: ex.com\r\nX_Mid: 1\r\nX-Last: 2\r\n\r\n"),
            format!("{m} {t} HTTP/1.1\r\nHost: ex.com\r\nX-A: 1\r\nX_Last: 2\r\n\r\n"),
        ] {
            let (buf, lead) = (s.as_bytes(), s.as_bytes().iter().take_while(|&&b| b == b'\r' || b == b'\n').filter(|&&b| b == b'\n').count());
            for cfg in &cfgs {
                let fused = sec_c(buf, cfg);
                if lead > cfg.max_leading_empty_lines {
                    assert_eq!(fused, Err(SE::TooManyLeadingEmptyLines));
                    continue;
                }
                let mut r_pre = SRequest::default();
                span::parse_request(buf, &mut r_pre).unwrap();
                let exp = sv_req(buf, r_pre.headers_slice(), cfg, Some(r_pre.path), r_pre.version, Some(r_pre.method));
                let fm = fused.map(|st| match st {
                    SecureStatus::Complete(o) => SecureMetadata::_new(o.content_length, o.is_chunked, o.host, o.upgrade, o.h2c_upgrade, o.connection),
                    SecureStatus::Partial => panic!("partial"),
                });
                if fm != exp {
                    assert!(
                        matches!((fm, exp), (Err(SE::BareLineEnding | SE::UnderscoreInHeaderName), Err(SE::UnknownMethod)) | (Err(SE::UnknownMethod), Err(SE::BareLineEnding | SE::UnderscoreInHeaderName))),
                        "unexpected mismatch method={m} buf={s:?}: fused={fm:?} exp={exp:?}"
                    );
                }
            }
        }
    }
    let strict = SecureConfig::default();
    for bad in [&b"\nGET / HTTP/1.1\r\nHost: a\r\n\r\n"[..], b"GET / HTTP/1.1\nHost: a\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a\n\r\n", b"GET / HTTP/1.1\r\nHost: a\r\n\n"] {
        assert_eq!(sec_c(bad, &strict), Err(SE::BareLineEnding));
    }
    for bad in [&b"\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..], b"HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 0\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\n"] {
        assert_eq!(sresp_c(bad, &strict), Err(SE::BareLineEnding));
    }
    for buf in [
        &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"[..],
        b"\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nX-Id: 1\r\n\r\n",
        b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n",
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX_A: 1\r\nContent-Length: 3\r\n\r\nabc",
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nX_B: 2\r\n\r\nabc",
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\n",
    ] {
        let lead = buf.iter().take_while(|&&b| b == b'\r' || b == b'\n').filter(|&&b| b == b'\n').count();
        for cfg in &cfgs {
            if lead > cfg.max_leading_empty_lines {
                assert_eq!(sresp_c(buf, cfg), Err(SE::TooManyLeadingEmptyLines));
            } else {
                let _ = fused_eq_pre(buf, cfg, false);
            }
        }
    }
    for (buf, cfg) in [
        (&b"GET /hello HTTP/1.1\r\nHost: ex.com\r\nContent-Length: 4\r\n\r\nbody"[..], SecureConfig::default()),
        (b"\r\nPOST /x HTTP/1.1\r\nHost: ex.com\r\nTransfer-Encoding: chunked\r\n\r\n", SecureConfig::default()),
        (b"PROPFIND /dav HTTP/1.1\r\nHost: ex.com\r\nX_Custom: 1\r\n\r\n", mk_sec_cfg(|c| c.strict_no_underscores = false)),
        (b"GET / HTTP/1.1\r\nHost: ex.com\r\nX_Bad: 1\r\n\r\n", SecureConfig::default()),
        (b"GET / HTTP/1.1\r\nHost: ex.com\r\n\n", SecureConfig::default()),
        (b"GET / HTTP/1.1\r\nHost: ex.com\r\n\n", mk_sec_cfg(|c| c.strict_crlf = false)),
    ] {
        let (whole, mut r) = (sec_c(buf, &cfg), SRequest::default());
        check_resume_chunks(buf, &whole, |s, cur| match span::parse_request_secure_resume(s, &mut r, cur, &cfg) {
            Ok(SecureStatus::Partial) => None,
            other => {
                r = SRequest::default();
                Some(other)
            }
        });
    }
    for (buf, cfg) in [
        (&b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX-A: 1\r\n\r\nbody"[..], SecureConfig::default()),
        (b"\r\nHTTP/1.1 204 No Content\r\nX-Id: 9\r\n\r\n", SecureConfig::default()),
        (b"HTTP/1.1 200 OK\r\nX_Custom: 1\r\nContent-Length: 0\r\n\r\n", mk_sec_cfg(|c| c.strict_no_underscores = false)),
        (b"HTTP/1.1 200 OK\r\nX_Bad: 1\r\n\r\n", SecureConfig::default()),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\n", SecureConfig::default()),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\n", mk_sec_cfg(|c| c.strict_crlf = false)),
    ] {
        let (whole, mut r) = (sresp_c(buf, &cfg), SResponse::default());
        check_resume_chunks(buf, &whole, |s, cur| match span::parse_response_secure_resume(s, &mut r, cur, &cfg) {
            Ok(SecureResponseStatus::Partial) => None,
            other => {
                r = SResponse::default();
                Some(other)
            }
        });
    }
}
#[test]
fn short_fast_secure_host_forged_count_and_resumable_parity() {
    let (cfg, cfgs) = (
        SecureConfig::default(),
        [
            SecureConfig::default(),
            SecureConfig::default().with_allow_browser_target(true),
            SecureConfig::default().with_max_headers(1),
            SecureConfig::default().with_max_target(5),
            SecureConfig::default().with_max_head(40),
        ],
    );
    for &buf in &[
        &b"GET / HTTP/1.1\r\n\r\n"[..],
        b"GET / HTTP/1.0\r\nHost: a\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET /health HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET / HTTP/1.0\r\nHost: example.com\r\nCookie: a=1\r\n\r\n",
        b"GET /a/b-c.1 HTTP/1.0\r\nAccept: */*\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: a.b\r\nAccept: */*\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: example.com.\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: .example.com\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: ex..com\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: foo.123\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: bad/host\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        b"GET /a HTTP/1.1\r\nAccept: text/plain\r\n\r\n",
        b"GET //evil HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET /a%20b HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET /a%ZZb HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET /a<b>c HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: ex.com\r\nExpect: 100-continue\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: ex.com\r\nUpgrade: websocket\r\n\r\n",
        b"GET /search?q=hello+world&lang=en&sort=date HTTP/1.1\r\nHost: www.example.com\r\nAccept: text/html\r\n\r\n",
        b"GET /bad/<tag>/path?x=1&y=2&z=345678901234567890 HTTP/1.1\r\nHost: www.example.com\r\nAccept: */*\r\n\r\n",
        b"GET //double/slash/path/012345678901234567890123 HTTP/1.1\r\nHost: www.example.com\r\nAccept: */*\r\n\r\n",
        b"GET /ok_under~tilde/0123456789012345678901234567 HTTP/1.1\r\nHost: www.example.com\r\nAccept: */*\r\n\r\n",
    ] {
        for c in &cfgs {
            check_req_sec_parity(buf, c, true);
        }
    }
    macro_rules! check_forged { ($Ty:ident, $p:path, $ps:path, $cases:expr, $($N:literal),+) => { $(for &b in $cases { let (mut r, mut rs) = ($Ty::<$N>::default(), $Ty::<$N>::default()); (r.count, rs.count) = (999, 999); let _ = ($p(b, &mut r), $ps(b, &mut rs, &cfg)); assert!(r.count <= $N && rs.count <= $N); })+ }; }
    check_forged!(
        RequestN,
        span::parse_request,
        span::parse_request_secure,
        &[
            &b"GET / HTTP/1.1\r\n\r\n"[..],
            b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n",
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
            b"GET /a HTTP/1.1\r\nHost: a\r\nX-1: 1\r\nX-2: 2\r\nX-3: 3\r\n\r\n",
            b"GET /a HTTP/1.1\r\nHost: a\r\nX_Bad: 1\r\n\r\n"
        ],
        0,
        4,
        48
    );
    check_forged!(
        ResponseN,
        span::parse_response,
        span::parse_response_secure,
        &[
            &b"HTTP/1.1 200 OK\r\n\r\n"[..],
            b"HTTP/1.1 204 No Content\r\n\r\n",
            b"HTTP/1.1 304 Not Modified\r\nETag: \"1\"\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-A: 1\r\nX-B: 2\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nX_Bad: 1\r\n\r\n"
        ],
        0,
        4,
        48
    );
    let seed = b"GET / HTTP/1.1\r\nHost: s\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\n\r\n";
    for &buf in &[
        &b"GET / HTTP/1.0\r\n\r\n"[..],
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET /ok HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: ex.com\r\nCookie: k=v\r\n\r\n",
        b"GET /api/v1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: ex.com\r\nAuthorization: Bearer abc\r\n\r\n",
        b"GET /a HTTP/1.1\r\nHost: ex.com\r\nConnection: keep-alive\r\n\r\n",
        b"GET /api/v1/items HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nCookie: a=1\r\n\r\n",
        b"GET /p HTTP/1.1\r\nHost: example.com\r\nAccept: text/html\r\nAuthorization: tok\r\n\r\n",
        b"GET /p HTTP/1.1\r\nHost: example.com\r\nX-Custom-Header: 1234567890123456789\r\n\r\n",
    ] {
        assert!((16..=80).contains(&buf.len()));
        let (mut r_norm, mut r_reuse, mut r_sec) = (SRequest::default(), SRequest::default(), SRequest::default());
        let n = span::parse_request(buf, &mut r_norm).unwrap();
        assert_eq!(n, buf.len());
        span::parse_request(seed, &mut r_reuse).unwrap();
        assert_eq!((r_reuse.count, span::parse_request(buf, &mut r_reuse).unwrap(), r_reuse.headers_slice()), (5, n, r_norm.headers_slice()));
        for h in &r_reuse.headers[r_reuse.count..5] {
            assert_eq!((h.name.off, h.name.len, h.value.off, h.value.len), (0, 0, 0, 0));
        }
        span::parse_request(seed, &mut r_sec).unwrap();
        match (span::parse_request_secure(buf, &mut r_sec, &cfg), sv_req(buf, r_norm.headers_slice(), &cfg, Some(r_norm.path), r_norm.version, Some(r_norm.method))) {
            (Ok(SecureStatus::Complete(o)), Ok(em)) => {
                assert_eq!((o.consumed, o.header_count, o.host, r_sec.headers_slice()), (n, r_norm.count, em.host, r_norm.headers_slice()));
                for h in &r_sec.headers[r_sec.count..5] {
                    assert_eq!((h.name.off, h.name.len, h.value.off, h.value.len), (0, 0, 0, 0));
                }
            }
            (Err(ge), Err(ee)) => assert_eq!(ge, ee),
            (g, e) => panic!("secure mismatch for {:?}: got={g:?} exp={e:?}", core::str::from_utf8(buf)),
        }
        let (lh, ln) = lazy::parse_head(buf).unwrap();
        assert_eq!((ln, lh.method, lh.path, lh.version), (n, r_norm.method, r_norm.path, r_norm.version));
        for h in r_norm.headers_slice() {
            let upper: Vec<u8> = h.name.as_slice(buf).iter().map(u8::to_ascii_uppercase).collect();
            assert_eq!(lazy::get_header(buf, &lh, &upper).map(|s| s.as_slice(buf)), Some(h.value.as_slice(buf)));
        }
    }
    for tl in [31usize, 32, 48, 49, 64, 65, 80, 81] {
        let mut msg = pad(b"GET / HTTP/1.1\r\nHost: ", tl - 26, b'a', b"\r\n\r\n");
        assert_eq!(req(&msg), Ok(tl));
        assert!(matches!(sec_c(&msg, &cfg), Ok(SecureStatus::Complete(o)) if o.consumed == tl));
        msg[tl - 2] = b'\n';
        msg.pop();
        assert_eq!(sec_c(&msg, &cfg), Err(SE::BareLineEnding));
    }
    for tl in [19usize, 31, 32, 64, 76, 77] {
        let mut msg = if tl == 19 { b"HTTP/1.1 200 OK\r\n\r\n".to_vec() } else { pad(b"HTTP/1.1 200 OK\r\nX: ", tl - 24, b'z', b"\r\n\r\n") };
        assert_eq!(resp(&msg), Ok(tl));
        assert!(matches!(sresp_c(&msg, &cfg), Ok(SecureResponseStatus::Complete(o)) if o.consumed == tl));
        msg[tl - 2] = b'\n';
        msg.pop();
        assert_eq!(sresp_c(&msg, &cfg), Err(SE::BareLineEnding));
    }
    let mut big = Vec::from(&b"GET /big HTTP/1.1\r\n"[..]);
    for i in 0..16 {
        big.extend_from_slice(format!("H-NearMiss-{i:02}t: val-{i:02}\r\n").as_bytes());
    }
    big.extend_from_slice(b"A: one\r\nTE: trailers\r\nHost: target.example\r\nX-Tail: ok\r\n\r\n");
    let (lh, _) = lazy::parse_head(&big).unwrap();
    for (k, exp) in [(&b"a"[..], Some(&b"one"[..])), (b"te", Some(b"trailers")), (b"HOST", Some(b"target.example")), (b"x-tail", Some(b"ok")), (b"H-NearMiss-15t", Some(b"val-15")), (b"H-NearMiss-99t", None)] {
        assert_eq!(lazy::get_header(&big, &lh, k).map(|s| s.as_slice(&big)), exp);
    }
    for &raw in &[
        &b"GET / HTTP/1.1\r\nHost: a\r\nX-Id: 1\r\n\r\n"[..],
        b"GET / HTTP/1.1\r\nHost: ex.com\r\nContent-Length: 0\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: ex.com\r\nUser-Agent: curl/8\r\nX-Request-Id: ab\r\n\r\n",
        b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX-Very-Long-Hyphenated-Header-Name: ok\r\n\r\n",
    ] {
        assert!(raw.len() <= 80);
        let (mut sreq, mut hs) = (RequestN::<16>::default(), [EMPTY_HEADER; 16]);
        assert_eq!(span::parse_request(raw, &mut sreq).unwrap(), raw.len());
        let mut r = Request::new(&mut hs);
        assert_eq!(r.parse(raw), Ok(Status::Complete(raw.len())));
        assert_hdrs_eq(raw, r.headers, sreq.headers_slice());
        check_req_sec_parity(raw, &cfg, false);
    }
    assert_eq!(span::parse_request_secure(b"GET / HTTP/1.1\r\nHost: a\r\nUser-Agent: x\r\n\r\n", &mut RequestN::<16>::default(), &mk_sec_cfg(|c| c.max_name = 6)), Err(SE::TooLarge));
    for bad in [&b"GET / HTTP/1.1\r\nHost: a\r\nX-Bad Name: 1\r\n\r\n"[..], b"GET / HTTP/1.1\r\nHost: a\r\nX-Bad(1): 1\r\n\r\n", b"HTTP/1.1 200 OK\r\nX-Bad/1: 1\r\n\r\n"] {
        if bad.starts_with(b"HTTP/") {
            assert_eq!(resp(bad), Err(SErr::Invalid));
            assert_eq!(Response::new(&mut [EMPTY_HEADER; 16]).parse(bad), Err(marbhttp_header::Error::HeaderName));
        } else {
            assert_eq!(req(bad), Err(SErr::Invalid));
        }
    }
    for &raw in &[
        &b"HTTP/1.1 200 OK\r\n\r\n"[..],
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 12\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nX-Request-Id: 42\r\nConnection: close\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nCache-Control: no-cache\r\nX-A-B-C: 1\r\n\r\n",
    ] {
        assert!(raw.len() <= 76);
        let (mut sresp, mut hs, mut span_hs, mut sh) = (ResponseN::<16>::default(), [EMPTY_HEADER; 16], [SHeader::default(); 16], ResponseHead::default());
        assert_eq!(span::parse_response(raw, &mut sresp).unwrap(), raw.len());
        let mut rr = Response::new(&mut hs);
        assert_eq!((rr.parse(raw), rr.code), (Ok(Status::Complete(raw.len())), Some(sresp.code)));
        assert_hdrs_eq(raw, rr.headers, sresp.headers_slice());
        assert_eq!((span::parse_response_with_headers(raw, &mut sh, &mut span_hs).unwrap(), sh.count, sh.code), (raw.len(), sresp.headers_slice().len(), sresp.code));
        let SecureResponseStatus::Complete(out) = sresp_c(raw, &cfg).unwrap() else { panic!("expected complete secure resp") };
        let ref_meta = sv_resp(raw, sresp.headers_slice(), &cfg, sresp.version, Some(sresp.code)).unwrap();
        assert_eq!((out.consumed, out.content_length, out.connection), (raw.len(), ref_meta.content_length, ref_meta.connection));
    }
    let pad80 = "x".repeat(80);
    for &h in &[
        &b""[..],
        b"a",
        b"localhost",
        b"example.com",
        b"Example-01.Sub-Domain.COM",
        b"example.com.",
        b".example.com",
        b"example..com",
        b"a.b.123",
        b"127.0.0.1",
        b"127.0.0.1:8080",
        b"example.com:443",
        b"example.com:65535",
        b"example.com:65536",
        b"example.com:",
        b"[::1]",
        b"[::1]:443",
        b"[::1]:",
        b"[2001:db8::1]:8443",
        b"[bad",
        b"a_b.com",
        b"a%20b.com",
        b"a b.com",
        b"a@b.com",
        b"a/b.com",
        b"a:b:c",
        b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com",
        b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com.",
    ] {
        check_req_sec_parity(&[b"GET /p HTTP/1.1\r\nHost: ".as_slice(), h, b"\r\nX-Pad: ", pad80.as_bytes(), b"\r\n\r\n"].concat(), &cfg, false);
    }
    for &raw in &[
        &b"GET /p HTTP/1.1\r\nHost: bad host\r\nContent-Length: 1\r\nContent-Length: 2\r\nX-Pad: 012345678901234567890123456789\r\n\r\n"[..],
        b"POST /p HTTP/1.1\r\nHost: ex.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nX-Pad: 012345678901234567890123456789\r\n\r\n",
        b"GET /p HTTP/1.1\r\nHost: ex.com\r\nHost: ex.com\r\nX-Pad: 0123456789012345678901234567890123456789\r\n\r\n",
        b"POST /p HTTP/1.1\r\nHost: ex.com\r\nExpect: 100-continue\r\nConnection: keep-alive\r\nX-Pad: 012345678901234567890123456789\r\n\r\n",
    ] {
        check_req_sec_parity(raw, &cfg, false);
    }
    for &raw in &[
        &b"GET / HTTP/1.1\r\nHost: a\r\nX-Id: 1\r\n\r\n"[..],
        b"GET /api/v1/items?a=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent:   marb/1.0  \r\nAccept: */*\r\nX-Trace-Id: abcdef0123456789\r\nConnection: keep-alive\r\n\r\n",
    ] {
        let (mut base, mut out, mut head, mut hs) = (RequestN::<16>::default(), RequestN::<16>::default(), RequestHead::default(), [SHeader::default(); 16]);
        assert_eq!(span::parse_request(raw, &mut base).unwrap(), raw.len());
        assert_eq!((span::parse_request_resume(raw, &mut out, &mut ParseCursor::new()).unwrap(), out.headers_slice()), (raw.len(), base.headers_slice()));
        assert_eq!((span::parse_request_resume_with_headers(raw, &mut head, &mut hs, &mut ParseCursor::new()).unwrap(), &hs[..head.count]), (raw.len(), base.headers_slice()));
        assert!(matches!(span::parse_request_secure_resume(raw, &mut RequestN::<16>::default(), &mut ParseCursor::new(), &cfg).unwrap(), SecureStatus::Complete(o) if o.consumed == raw.len()));
        let (mut ci, mut oi, mut csi, mut osi) = (ParseCursor::new(), RequestN::<16>::default(), ParseCursor::new(), RequestN::<16>::default());
        for end in 1..raw.len() {
            assert_eq!(span::parse_request_resume(&raw[..end], &mut oi, &mut ci), Err(SErr::Incomplete));
            assert!(matches!(span::parse_request_secure_resume(&raw[..end], &mut osi, &mut csi, &cfg).unwrap(), SecureStatus::Partial));
        }
        assert_eq!((span::parse_request_resume(raw, &mut oi, &mut ci).unwrap(), oi.headers_slice()), (raw.len(), base.headers_slice()));
        assert!(matches!(span::parse_request_secure_resume(raw, &mut osi, &mut csi, &cfg).unwrap(), SecureStatus::Complete(o) if o.consumed == raw.len()));
        let (hdr_raw, mut hbuf, mut hbuf2, mut hcur2) = (&raw[raw.iter().position(|&b| b == b'\n').unwrap() + 1..], [SHeader::default(); 16], [SHeader::default(); 16], ParseCursor::new());
        assert_eq!(span::parse_headers_resume(hdr_raw, &mut hbuf, &mut ParseCursor::new()).unwrap(), (hdr_raw.len(), base.headers_slice().len()));
        for end in 1..hdr_raw.len() {
            assert_eq!(span::parse_headers_resume(&hdr_raw[..end], &mut hbuf2, &mut hcur2), Err(SErr::Incomplete));
        }
        assert_eq!((span::parse_headers_resume(hdr_raw, &mut hbuf2, &mut hcur2).unwrap(), &hbuf2[..base.headers_slice().len()]), ((hdr_raw.len(), base.headers_slice().len()), &hbuf[..base.headers_slice().len()]));
    }
    for &raw in &[&b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"[..], b"HTTP/1.1 200 OK\r\nContent-Type:  application/json \r\nContent-Length: 123\r\nX-Request-Id: 0123456789abcdef\r\n\r\n"] {
        let (mut base, mut out, mut ci, mut oi) = (ResponseN::<16>::default(), ResponseN::<16>::default(), ParseCursor::new(), ResponseN::<16>::default());
        assert_eq!(span::parse_response(raw, &mut base).unwrap(), raw.len());
        assert_eq!((span::parse_response_resume(raw, &mut out, &mut ParseCursor::new()).unwrap(), out.headers_slice()), (raw.len(), base.headers_slice()));
        assert!(matches!(span::parse_response_secure_resume(raw, &mut ResponseN::<16>::default(), &mut ParseCursor::new(), &cfg).unwrap(), SecureResponseStatus::Complete(o) if o.consumed == raw.len()));
        for end in 1..raw.len() {
            assert_eq!(span::parse_response_resume(&raw[..end], &mut oi, &mut ci), Err(SErr::Incomplete));
        }
        assert_eq!((span::parse_response_resume(raw, &mut oi, &mut ci).unwrap(), oi.headers_slice()), (raw.len(), base.headers_slice()));
    }
}
#[test]
fn range_cond_multi_value_and_rfc_formatter_parity() {
    for (spec, len, exp) in
        [(ByteRangeSpec::FromTo(10, 5), 100, None), (ByteRangeSpec::FromTo(10, 5), 10, None), (ByteRangeSpec::FromTo(0, 0), 0, None), (ByteRangeSpec::FromTo(0, 0), 1, Some(ResolvedByteRange { start: 0, end: 0 }))]
    {
        assert_eq!(spec.resolve(len), exp);
    }
    let mut specs = [ByteRangeSpec::From(0); 8];
    for &(raw, exp) in &[
        (&b"bytes=1234567-12345678"[..], ByteRangeSpec::FromTo(1_234_567, 12_345_678)),
        (b"bytes=12345678-123456789", ByteRangeSpec::FromTo(12_345_678, 123_456_789)),
        (b"bytes=123456789012345-1234567890123456", ByteRangeSpec::FromTo(123_456_789_012_345, 1_234_567_890_123_456)),
        (b"bytes=1234567890123456-12345678901234567", ByteRangeSpec::FromTo(1_234_567_890_123_456, 12_345_678_901_234_567)),
        (b"bytes=000000000000000000000042-", ByteRangeSpec::From(42)),
        (b"bytes=18446744073709551615-", ByteRangeSpec::From(u64::MAX)),
    ] {
        assert_eq!((parse_byte_ranges_into(raw, &mut specs).unwrap(), specs[0]), (1, exp));
    }
    for (raw, exp) in [
        (&b"bytes=0-0,1-9,10-99,100-999,1000-9999"[..], &[ByteRangeSpec::FromTo(0, 0), ByteRangeSpec::FromTo(1, 9), ByteRangeSpec::FromTo(10, 99), ByteRangeSpec::FromTo(100, 999), ByteRangeSpec::FromTo(1000, 9999)][..]),
        (b"bytes=10000-12345678, 0-18446744073709551615, 999999999-, -500", &[ByteRangeSpec::FromTo(10_000, 12_345_678), ByteRangeSpec::FromTo(0, u64::MAX), ByteRangeSpec::From(999_999_999), ByteRangeSpec::Suffix(500)]),
        (b"  \tBYTES= 0-1 , \t 2-3\t , -10 , -0 \t ", &[ByteRangeSpec::FromTo(0, 1), ByteRangeSpec::FromTo(2, 3), ByteRangeSpec::Suffix(10), ByteRangeSpec::Suffix(0)]),
    ] {
        let n = parse_byte_ranges_into(raw, &mut specs).unwrap();
        assert_eq!(&specs[..n], exp);
    }
    for (bad, err) in [
        (&b"bytes=18446744073709551616-"[..], RangeError::Overflow),
        (b"bytes=0-18446744073709551616", RangeError::Overflow),
        (b"bytes=-18446744073709551616", RangeError::Overflow),
        (b"bytes=10-5", RangeError::InvalidBounds),
        (b"bytes=-", RangeError::InvalidSyntax),
        (b"bytes=", RangeError::Empty),
        (b"bytes=0-1,", RangeError::InvalidSyntax),
        (b"bytes=,0-1", RangeError::InvalidSyntax),
        (b"bytes=0-1,,2-3", RangeError::InvalidSyntax),
        (b"bytes=0 -1", RangeError::InvalidSyntax),
        (b"bytes=0- 1", RangeError::InvalidSyntax),
        (b"items=0-1", RangeError::InvalidUnit),
    ] {
        assert_eq!(parse_byte_ranges_into(bad, &mut specs), Err(err));
    }
    assert_eq!(parse_byte_ranges_into(b"bytes=0-1,2-3,4-5", &mut [ByteRangeSpec::Suffix(0); 2]), Err(RangeError::TooManyRanges));
    let (mut r_sorted, mut r_many, mut out) = (
        [ResolvedByteRange { start: 0, end: 10 }, ResolvedByteRange { start: 11, end: 20 }, ResolvedByteRange { start: 30, end: 40 }],
        (0u64..24).rev().map(|i| ResolvedByteRange { start: i * 10, end: i * 10 + 9 }).collect::<Vec<_>>(),
        [0u8; 64],
    );
    assert_eq!(
        (coalesce_byte_ranges(&mut r_sorted), &r_sorted[..2], coalesce_byte_ranges(&mut r_many), r_many[0]),
        (2, &[ResolvedByteRange { start: 0, end: 20 }, ResolvedByteRange { start: 30, end: 40 }][..], 1, ResolvedByteRange { start: 0, end: 239 })
    );
    for (start, end, complete_len, exp) in [
        (0u64, 0u64, Some(1u64), "bytes 0-0/1"),
        (0, 499, Some(1234), "bytes 0-499/1234"),
        (9, 10, Some(99), "bytes 9-10/99"),
        (100, 9999, None, "bytes 100-9999/*"),
        (0, u64::MAX - 1, Some(u64::MAX), "bytes 0-18446744073709551614/18446744073709551615"),
    ] {
        let s = format_content_range(ResolvedByteRange { start, end }, complete_len, &mut out).unwrap();
        assert_eq!((s, parse_content_range(s.as_bytes()), ContentRange::parse(s.as_bytes())), (exp, Ok(ContentRange::Bytes { start, end, complete_len }), Ok(ContentRange::Bytes { start, end, complete_len })));
    }
    let s = format_unsatisfied_content_range(123456789, &mut out).unwrap();
    assert_eq!(
        (s, parse_content_range(s.as_bytes()), parse_content_range(b"  BYTES 10-20/30 \t")),
        ("bytes */123456789", Ok(ContentRange::Unsatisfied { complete_len: 123456789 }), Ok(ContentRange::Bytes { start: 10, end: 20, complete_len: Some(30) }))
    );
    for (bad, err) in [
        (&b"items 0-1/2"[..], RangeError::InvalidUnit),
        (b"bytes 10-5/20", RangeError::InvalidBounds),
        (b"bytes 0-20/20", RangeError::InvalidBounds),
        (b"bytes */*", RangeError::InvalidSyntax),
        (b"bytes 0-1/", RangeError::InvalidSyntax),
        (b"bytes 0-1/18446744073709551616", RangeError::Overflow),
    ] {
        assert_eq!(parse_content_range(bad), Err(err));
    }
    for cr in [
        ContentRange::Bytes { start: 10, end: 5, complete_len: None },
        ContentRange::Bytes { start: 10, end: 5, complete_len: Some(100) },
        ContentRange::Bytes { start: 0, end: 100, complete_len: Some(100) },
        ContentRange::Bytes { start: 0, end: 101, complete_len: Some(100) },
        ContentRange::Bytes { start: 0, end: 0, complete_len: Some(0) },
    ] {
        assert!(cr.format_into(&mut out).is_none() && write!(&mut String::new(), "{cr}") == Err(core::fmt::Error));
    }
    assert_eq!(format_content_range(ResolvedByteRange { start: 5, end: 4 }, Some(10), &mut out), None);
    assert_eq!(format_content_range(ResolvedByteRange { start: 0, end: 10 }, Some(10), &mut out), None);
    assert_eq!(ContentRange::Bytes { start: 0, end: 0, complete_len: Some(1) }.format_into(&mut out), Some("bytes 0-0/1"));
    assert_eq!(ContentRange::Bytes { start: 0, end: 0, complete_len: None }.format_into(&mut out), Some("bytes 0-0/*"));
    assert_eq!(ContentRange::Unsatisfied { complete_len: 0 }.format_into(&mut out), Some("bytes */0"));
    for (raw, exp) in [
        (&b"\"abc123\""[..], IfRange::EntityTag(b"\"abc123\"")),
        (b" \t\"\"\t ", IfRange::EntityTag(b"\"\"")),
        (b"Wed, 21 Oct 2015 07:28:00 GMT", IfRange::HttpDate(b"Wed, 21 Oct 2015 07:28:00 GMT")),
        (b"Sunday, 06-Nov-94 08:49:37 GMT", IfRange::HttpDate(b"Sunday, 06-Nov-94 08:49:37 GMT")),
        (b"Sun Nov  6 08:49:37 1994", IfRange::HttpDate(b"Sun Nov  6 08:49:37 1994")),
    ] {
        assert_eq!(parse_if_range(raw), Ok(exp));
    }
    for &(bad, err) in &[
        (&b""[..], RangeError::Empty),
        (b"   ", RangeError::Empty),
        (b"W/\"weak\"", RangeError::InvalidSyntax),
        (b"w/\"weak\"", RangeError::InvalidSyntax),
        (b"\"unclosed", RangeError::InvalidSyntax),
        (b"\"inner\"quote\"", RangeError::InvalidSyntax),
        (b"\"ctl\x01\"", RangeError::InvalidSyntax),
        (b"not a date", RangeError::InvalidSyntax),
        (b"2015-10-21", RangeError::InvalidSyntax),
        (b"Wed, 32 Oct 2015 07:28:00 GMT", RangeError::InvalidSyntax),
        (b"Wed, 21 Foo 2015 07:28:00 GMT", RangeError::InvalidSyntax),
    ] {
        assert_eq!(parse_if_range(bad), Err(err));
    }
    let (raw_mv, mut sresp, exp_mv) = (b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nContent-Type: text/plain\r\nset-cookie: b=2\r\nX-Pad: 0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789\r\nSET-COOKIE: c=3\r\n\r\n", SResponse::default(), vec![&b"a=1"[..], &b"b=2"[..], &b"c=3"[..]]);
    span::parse_response(raw_mv, &mut sresp).unwrap();
    assert_eq!(
        (
            sresp.get_all(raw_mv, b"Set-Cookie").collect::<Vec<_>>(),
            sresp.headers_all(raw_mv, b"set-cookie").rev().collect::<Vec<_>>(),
            get_headers_in(sresp.headers_slice(), raw_mv, b"SET-COOKIE").collect::<Vec<_>>(),
            sresp.get_all(raw_mv, b"X-Missing").count()
        ),
        (exp_mv.clone(), vec![&b"c=3"[..], &b"b=2"[..], &b"a=1"[..]], exp_mv.clone(), 0)
    );
    let req_multi = b"GET / HTTP/1.1\r\nSet-Cookie: a=1\r\nContent-Type: text/plain\r\nset-cookie: b=2\r\nX-Pad: 0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789\r\nSET-COOKIE: c=3\r\n\r\n";
    let (lh, _) = lazy::parse_head(req_multi).unwrap();
    assert_eq!(
        (lazy::get_all(req_multi, &lh, b"Set-Cookie").map(|s| s.as_slice(req_multi)).collect::<Vec<_>>(), lazy::get_all(req_multi, &lh, b"X-Missing").count(), lazy::get_all(req_multi, &lh, b"Bad Name").count()),
        (exp_mv, 0, 0)
    );
    let (req_raw, mut sreq) = (b"GET / HTTP/1.1\r\nHost: ex.com\r\nConnection: keep-alive\r\nconnection: upgrade\r\n\r\n", SRequest::default());
    span::parse_request(req_raw, &mut sreq).unwrap();
    let conn: Vec<_> = sreq.get_all(req_raw, b"connection").collect();
    assert_eq!((conn.clone(), sreq.headers_all(req_raw, b"CONNECTION").collect::<Vec<_>>()), (vec![&b"keep-alive"[..], &b"upgrade"[..]], conn));
    let (lenient_cfg, def_cfg) = (SecureConfig::new().with_allow_multiple_spaces_in_response_status_delimiters(true), SecureConfig::new());
    for code in ["000", "001", "099", "600", "601", "999"] {
        for raw in [format!("HTTP/1.1 {code} Bad\r\nX-A: 1\r\n\r\n"), format!("HTTP/1.1 {code} Bad\r\nX-Padding-Header: {}\r\n\r\n", "a".repeat(80))] {
            let (raw, mut resp, mut head, mut hdrs, mut uhdrs, err, mut cur) =
                (raw.as_bytes(), ResponseN::<16>::default(), ResponseHead::default(), [SHeader::default(); 16], [const { MaybeUninit::uninit() }; 16], Err(SE::Parse(PErr::Invalid)), ParseCursor::new());
            assert_eq!(
                (
                    span::parse_response_secure_default(raw, &mut resp),
                    span::parse_response_secure(raw, &mut resp, &lenient_cfg),
                    span::parse_response_secure_with_headers(raw, &mut head, &mut hdrs, &def_cfg),
                    span::parse_response_secure_with_uninit_headers(raw, &mut head, &mut uhdrs, &def_cfg)
                ),
                (err, err, err, Err(SE::Parse(PErr::Invalid)))
            );
            assert_eq!(
                (1..=raw.len()).find_map(|i| match span::parse_response_secure_resume(&raw[..i], &mut resp, &mut cur, &def_cfg) {
                    Ok(SecureResponseStatus::Partial) => None,
                    o => Some(o),
                }),
                Some(err)
            );
        }
    }
    for code in ["100", "101", "200", "204", "304", "400", "500", "599"] {
        for raw in [format!("HTTP/1.1 {code} OK\r\nX-A: 1\r\n\r\n"), format!("HTTP/1.1 {code} OK\r\nX-Padding-Header: {}\r\n\r\n", "a".repeat(80))] {
            assert!(matches!(span::parse_response_secure_default(raw.as_bytes(), &mut ResponseN::<16>::default()), Ok(SecureResponseStatus::Complete(_))));
        }
    }
}
#[test]
fn cond_http_date_etag_cache_control_and_non_digit_edges() {
    let (d1, mut dbuf) = (parse_http_date(b"Sun, 06 Nov 1994 08:49:37 GMT").unwrap(), [0u8; 29]);
    assert_eq!(
        (
            parse_http_date(b"Sunday, 06-Nov-94 08:49:37 GMT").unwrap(),
            parse_http_date(b"Sun Nov  6 08:49:37 1994").unwrap(),
            d1.to_unix_secs(),
            d1.format_into(&mut dbuf),
            format!("{d1}").as_str(),
            d1.format_into(&mut [0u8; 28])
        ),
        (d1, d1, 784_111_777, Some("Sun, 06 Nov 1994 08:49:37 GMT"), "Sun, 06 Nov 1994 08:49:37 GMT", None)
    );
    assert_eq!((parse_http_date(b"Thu, 01 Jan 1970 00:00:00 GMT").unwrap().to_unix_secs(), parse_http_date(b"Tue, 29 Feb 2000 12:34:56 GMT").unwrap().format_into(&mut dbuf)), (0, Some("Tue, 29 Feb 2000 12:34:56 GMT")));
    let rfc850 = parse_http_date(b"Wednesday, 21-Oct-15 07:28:00 GMT").unwrap();
    assert_eq!(
        (rfc850, rfc850.to_unix_secs(), HttpDate::parse(b"Mon Jan 15 23:59:59 2024").unwrap().day, parse_http_date(b"Thu, 29 Feb 2024 00:00:00 GMT").is_ok()),
        (parse_http_date(b"Wed, 21 Oct 2015 07:28:00 GMT").unwrap(), 1_445_412_480, 15, true)
    );
    for bad in [
        &b""[..],
        b"Wed, 29 Feb 2023 00:00:00 GMT",
        b"Thu, 29 Feb 1900 00:00:00 GMT",
        b"Wed, 32 Oct 2015 07:28:00 GMT",
        b"Wed, 21 Oct 2015 24:00:00 GMT",
        b"Wed, 21 Oct 2015 07:60:00 GMT",
        b"Wed, 21 Foo 2015 07:28:00 GMT",
        b"Bad, 21 Oct 2015 07:28:00 GMT",
        b"Wed, 21 Oct 2015 07:28:00 UTC",
        b"Wed, 21 Oct 2015 07:28:00 GMT extra",
    ] {
        assert_eq!(parse_http_date(bad), Err(CondError::InvalidDate));
    }
    for (m_idx, m_name) in ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().enumerate() {
        let parsed = parse_http_date(format!("Mon, 15 {m_name} 2024 12:34:56 GMT").as_bytes()).unwrap();
        assert_eq!((parsed.month, parse_http_date(parsed.format_into(&mut dbuf).unwrap().as_bytes()).unwrap()), ((m_idx + 1) as u8, parsed));
    }
    let (leap_sec, y0, y9999) =
        (parse_http_date(b"Thu, 31 Dec 1998 23:59:60 GMT").unwrap(), HttpDate { year: 0, month: 1, day: 1, hour: 0, minute: 0, second: 0 }, HttpDate { year: 9999, month: 12, day: 31, hour: 23, minute: 59, second: 59 });
    assert_eq!((leap_sec.hour, leap_sec.minute, leap_sec.second, leap_sec.format_into(&mut dbuf)), (23, 59, 60, Some("Thu, 31 Dec 1998 23:59:60 GMT")));
    assert_eq!(y0.format_into(&mut dbuf), Some("Sat, 01 Jan 0000 00:00:00 GMT"));
    assert_eq!((y9999.format_into(&mut dbuf), parse_http_date(b"Fri, 31 Dec 9999 23:59:59 GMT").unwrap()), (Some("Fri, 31 Dec 9999 23:59:59 GMT"), y9999));
    for (year, month, day, hour, minute, second) in [
        (10_000, 1, 1, 0, 0, 0),
        (u16::MAX, 1, 1, 0, 0, 0),
        (2024, 0, 1, 0, 0, 0),
        (2024, 13, 1, 0, 0, 0),
        (2024, 1, 0, 0, 0, 0),
        (2024, 1, 32, 0, 0, 0),
        (2023, 2, 29, 0, 0, 0),
        (1900, 2, 29, 0, 0, 0),
        (2024, 2, 30, 0, 0, 0),
        (2024, 4, 31, 0, 0, 0),
        (2024, 1, 1, 24, 0, 0),
        (2024, 1, 1, 0, 60, 0),
        (2024, 1, 1, 0, 0, 61),
        (2024, 1, 1, 255, 255, 255),
    ] {
        let d = HttpDate { year, month, day, hour, minute, second };
        assert!(d.format_into(&mut dbuf).is_none() && write!(&mut String::new(), "{d}") == Err(core::fmt::Error));
    }
    assert_eq!(HttpDate { year: 2024, month: 2, day: 29, hour: 23, minute: 59, second: 60 }.format_into(&mut dbuf), Some("Thu, 29 Feb 2024 23:59:60 GMT"));
    const NON_DIGITS: [u8; 8] = [0x00, 0x20, 0x2F, 0x3A, 0x4A, 0x7F, 0x80, 0xFF];
    for (base, positions, skip_pos8_sp) in [
        (&b"Sun, 06 Nov 1994 08:49:37 GMT"[..], &[5usize, 6, 12, 13, 14, 15, 17, 18, 20, 21, 23, 24][..], false),
        (b"Sunday, 06-Nov-94 08:49:37 GMT", &[8, 9, 15, 16, 18, 19, 21, 22, 24, 25], false),
        (b"Sun Nov 16 08:49:37 1994", &[8, 9, 11, 12, 14, 15, 17, 18, 20, 21, 22, 23], true),
    ] {
        for &pos in positions {
            for &byte in &NON_DIGITS {
                if skip_pos8_sp && pos == 8 && byte == b' ' {
                    continue;
                }
                let mut buf = base.to_vec();
                buf[pos] = byte;
                assert_eq!(parse_http_date(&buf), Err(CondError::InvalidDate));
            }
        }
    }
    let (s1, w1, s2, valid_alpha) = (parse_etag(b"\"abc\"").unwrap(), parse_etag(b"W/\"abc\"").unwrap(), EntityTag::parse(b"\"xyz\"").unwrap(), [b'!', b'#', b'a', b'~', 0x80u8, 0xffu8]);
    assert!(!s1.weak && w1.weak && s1.tag == b"abc" && w1.tag == b"abc" && s1.strong_eq(&s1) && !s1.strong_eq(&w1) && !w1.strong_eq(&w1) && s1.weak_eq(&w1) && w1.weak_eq(&w1) && !s1.weak_eq(&s2));
    for bad in [&b""[..], b"w/\"abc\"", b"\"unclosed", b"\"a\"b\"", b"\"\x01\""] {
        assert_eq!(parse_etag(bad), Err(CondError::InvalidETag));
    }
    for len in 0..=64usize {
        let mut raw = Vec::with_capacity(len + 2);
        raw.push(b'"');
        raw.extend((0..len).map(|i| valid_alpha[i % valid_alpha.len()]));
        raw.push(b'"');
        let et = parse_etag(&raw).unwrap();
        let weak_raw = [b" \tW/".as_slice(), &raw, b"\t "].concat();
        let wet = parse_etag(&weak_raw).unwrap();
        assert!(!et.weak && et.tag == &raw[1..1 + len] && wet.weak && wet.tag == et.tag);
    }
    for &bad in &[0x00u8, 0x1f, 0x20, 0x22, 0x7f] {
        for &pos in &[0usize, 3, 7, 8, 15, 16, 23, 31, 32, 47] {
            let mut raw = vec![b'a'; pos + 4];
            raw[0] = b'"';
            *raw.last_mut().unwrap() = b'"';
            raw[pos + 1] = bad;
            assert_eq!(parse_etag(&raw), Err(CondError::InvalidETag));
        }
    }
    assert_eq!((parse_etag_list(b" , \"a\" , W/\"b\", \"c\" ").collect::<Result<Vec<_>, _>>().unwrap().len(), parse_etag_list(b"").count(), parse_etag_list(b" , , \t , ").count()), (3, 0, 0));
    assert_eq!(parse_etag_list(b"\"a\" \"b\"").collect::<Result<Vec<_>, _>>(), Err(CondError::InvalidETag));
    assert_eq!(parse_etag_list(b"\"a\" junk").collect::<Result<Vec<_>, _>>(), Err(CondError::InvalidETag));
    for (hdr, cur, exp_m, exp_nm) in [(&b"*"[..], Some(&s1), true, false), (b"*", None, false, true), (b"W/\"abc\"", Some(&s1), false, false), (b"\"xyz\"", Some(&s1), false, true)] {
        assert_eq!((if_match(hdr, cur), if_none_match(hdr, cur)), (Ok(exp_m), Ok(exp_nm)));
    }
    assert_eq!((if_match(b"W/\"abc\", \"abc\"", Some(&s1)), if_match(b"\"abc\"", Some(&w1))), (Ok(true), Ok(false)));
    let cc = parse_cache_control(b"public, max-age=3600, s-maxage=\"7200\", no-cache=\"Set-Cookie, Authorization\", stale-while-revalidate=60, stale-if-error=300, max-stale, min-fresh=10, immutable, must-revalidate, proxy-revalidate, no-transform, must-understand, ext-flag, ext-val=\"a\\\"b\"").unwrap();
    assert!(
        cc.public()
            && cc.no_cache()
            && cc.immutable()
            && cc.must_revalidate()
            && cc.proxy_revalidate()
            && cc.no_transform()
            && cc.must_understand()
            && cc.has_max_stale()
            && !cc.private()
            && !cc.no_store()
            && !cc.only_if_cached()
    );
    assert_eq!((cc.max_age, cc.s_maxage, cc.max_stale, cc.min_fresh, cc.stale_while_revalidate, cc.stale_if_error), (Some(3600), Some(7200), None, Some(10), Some(60), Some(300)));
    let mut merged = CacheControl::default();
    merged.merge(parse_cache_control(b"private, max-age=60, max-stale=120").unwrap());
    merged.merge(parse_cache_control(b"no-store, only-if-cached, max-age=15").unwrap());
    assert!(merged.private() && merged.no_store() && merged.only_if_cached() && merged.has_max_stale() && (merged.max_age, merged.max_stale) == (Some(15), Some(120)));
    assert_eq!((parse_cache_control(b"max-age=999999999999999999999").unwrap().max_age, parse_cache_control(b"max-age, max-age=abc").unwrap().max_age), (Some(u32::MAX), None));
    for bad in [&b"max-age="[..], b"max-age=\"unclosed", b"=123", b"bad name=1", b"x=\"\x01\"", b"ext=\"bad\\\x01\"", b"ext=\"dangling\\"] {
        assert_eq!(parse_cache_control(bad), Err(CondError::InvalidCacheControl));
    }
    let cc_mix = parse_cache_control(b"PUBLIC, PRIVATE, NO-CACHE, NO-STORE, NO-TRANSFORM, MUST-REVALIDATE, PROXY-REVALIDATE, IMMUTABLE, ONLY-IF-CACHED, MUST-UNDERSTAND, MAX-AGE=999999999, S-MAXAGE=1000000000, MAX-STALE=4294967295, MIN-FRESH=4294967296, STALE-WHILE-REVALIDATE=0000000042, STALE-IF-ERROR=0").unwrap();
    assert!(
        cc_mix.public()
            && cc_mix.private()
            && cc_mix.no_cache()
            && cc_mix.no_store()
            && cc_mix.no_transform()
            && cc_mix.must_revalidate()
            && cc_mix.proxy_revalidate()
            && cc_mix.immutable()
            && cc_mix.only_if_cached()
            && cc_mix.must_understand()
            && cc_mix.has_max_stale()
            && parse_cache_control(b"ext=\"ok\\t\\\\\\\"\\x80\"").is_ok()
    );
    assert_eq!(
        (cc_mix.max_age, cc_mix.s_maxage, cc_mix.max_stale, cc_mix.min_fresh, cc_mix.stale_while_revalidate, cc_mix.stale_if_error),
        (Some(999_999_999), Some(1_000_000_000), Some(u32::MAX), Some(u32::MAX), Some(42), Some(0))
    );
    for (raw, exp_ms, exp_nc) in
        [(&b"max-stale=60, max-stale"[..], None, false), (b"max-stale=60, no-cache, MAX-STALE", None, true), (b"max-stale, max-stale=60", Some(60), false), (b"max-stale=60, max-stale=bogus", Some(60), false)]
    {
        let cc = parse_cache_control(raw).unwrap();
        assert_eq!((cc.has_max_stale(), cc.max_stale, cc.no_cache()), (true, exp_ms, exp_nc));
    }
    for (a, b, exp_ms, exp_nc) in [(&b"max-stale=60"[..], &b"max-stale"[..], None, false), (b"max-stale=60", b"no-cache", Some(60), true), (b"max-stale", b"max-stale=30", Some(30), false)] {
        let mut m = parse_cache_control(a).unwrap();
        m.merge(parse_cache_control(b).unwrap());
        assert_eq!((m.has_max_stale(), m.max_stale, m.no_cache()), (true, exp_ms, exp_nc));
    }
    for &byte in &NON_DIGITS {
        for mut cc_buf in [b"max-age=\"00\"".to_vec(), b"max-age=\"0000000000\"".to_vec()] {
            cc_buf[9] = byte;
            match parse_cache_control(&cc_buf) {
                Ok(cc) => assert_eq!(cc.max_age, None),
                Err(e) => assert_eq!(e, CondError::InvalidCacheControl),
            }
        }
    }
}
#[test]
fn uri_fast_path_rfc3986_equivalence_and_edge_cases() {
    use {marbhttp_header::uri as fast_uri, marbhttp_header_secure::uri as ref_uri};
    let targets: &[&[u8]] = &[
        b"/",
        b"/v1/items/42?sort=desc&limit=50",
        b"/empty?",
        b"/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t?k1=v1&k2=v2&k3=v3",
        b"/pct/%2F%3F?x=%20&y=1",
        b"/browser/[brackets]?a=b|c",
        b"//double-slash",
        b"/bad\x00path",
        b"/bad<angle>",
        b"https://api.example.com:8443/v1/items?a=1&b=2",
        b"http://example.com",
        b"http://example.com/",
        b"http://example.com?",
        b"http://example.com?q=1",
        b"http://example.com:/path?x=1",
        b"https://sub.domain.example.co.uk:65535/a/b/c/d/e/f/g/h/i/j?k=v&z=9",
        b"https://very-long-subdomain-name-over-16-bytes.example.com:443/api/v2?ok=1",
        b"https://a234567890123456.example.com/16byte-label-boundary",
        b"http://127.0.0.1:8080/health",
        b"http://example.com./trailing-dot",
        b"HTTP://UPPER.EXAMPLE.COM:80/test",
        b"ws://socket.example.com:9000/chat?room=1",
        b"http://[2001:db8::1]:8080/health?check=full",
        b"https://[::1]/",
        b"http://[::]:80/root",
        b"http://[::1]:65535?only=query",
        b"http://[::1]:/empty-port",
        b"http://[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:443/full-ipv6",
        b"http://[2001:db8::]/trailing-dc",
        b"http://[::ffff:192.0.2.1]:8080/v4-mapped",
        b"http://[::1]",
        b"example.com:443",
        b"[2001:db8::1]:443",
        b"*",
        b"",
        b"http://",
        b"http:///no-host",
        b"http://:80/no-host",
        b"http://.leading.dot/x",
        b"http://double..dot/x",
        b"http://bad_host/x",
        b"http://user@example.com/x",
        b"http://example.com:65536/overflow",
        b"http://example.com:999999/too-long",
        b"http://example.com:80:90/two-colons",
        b"http://example.com:80a/bad-port",
        b"http://example.com#frag",
        b"http://[::1]:65536/overflow",
        b"http://[:1]/single-leading-colon",
        b"http://[1:]/single-trailing-colon",
        b"http://[:::]/triple-colon",
        b"http://[1::2::3]/double-dc",
        b"http://[12345::1]/five-hex",
        b"http://[1:2:3:4:5:6:7]/seven-groups",
        b"http://[1:2:3:4:5:6:7:8:9]/nine-groups",
        b"http://[1:2:3:4:5:6:7::8]/eight-with-dc",
        b"http://[unclosed/path",
        b"http://[]/empty-brackets",
        b"http://[::1]junk/after-bracket",
        b"http://foo.123/numeric-tld",
    ];
    for &raw in targets {
        let (sp, padded) = (Span { off: 0, len: raw.len() as u32 }, [b"GET ".as_slice(), raw, b" HTTP/1.1\r\n"].concat());
        assert_eq!(
            (fast_uri::parse_target_bytes(raw), fast_uri::parse_target_with_browser(raw, sp, true), fast_uri::parse_path_and_query(raw, sp), fast_uri::parse_target(&padded, Span { off: 4, len: raw.len() as u32 })),
            (ref_uri::parse_target_bytes(raw), ref_uri::parse_target_with_browser(raw, sp, true), ref_uri::parse_path_and_query(raw, sp), ref_uri::parse_target(&padded, Span { off: 4, len: raw.len() as u32 })),
            "mismatch for {:?}",
            core::str::from_utf8(raw)
        );
    }
    for &a in &[
        b"api.example.com:8443".as_slice(),
        b"example.com",
        b"example.com:",
        b"example.com.:",
        b"sub.domain.example.co.uk:65535",
        b"[2001:db8::1]:8080",
        b"[2001:db8::1]:",
        b"[2001:0db8:85a3::1]:",
        b"[::1]",
        b"[::1]:",
        b"[::]:80",
        b"[2001:0db8:85a3:0000:0000:8a2e:0370:7334]",
        b"[::ffff:192.0.2.1]:443",
        b"127.0.0.1:80",
        b"127.0.0.1:",
        b"",
        b":",
        b"bad_host",
        b"example.com::",
        b"[::1]::",
        b"example.com:65536",
        b"[:::]:80",
        b"[::1]x",
        b"example.com/slash",
    ] {
        assert_eq!(fast_uri::parse_authority_bytes(a), ref_uri::parse_authority_bytes(a), "auth mismatch for {:?}", core::str::from_utf8(a));
    }
    for &(raw, host, unbr, kind) in &[
        (b"example.com:".as_slice(), b"example.com".as_slice(), b"example.com".as_slice(), fast_uri::HostKind::RegName),
        (b"example.com.:", b"example.com.", b"example.com.", fast_uri::HostKind::RegName),
        (b"127.0.0.1:", b"127.0.0.1", b"127.0.0.1", fast_uri::HostKind::Ipv4),
        (b"[::1]:", b"[::1]", b"::1", fast_uri::HostKind::Ipv6),
        (b"[2001:0db8:85a3::1]:", b"[2001:0db8:85a3::1]", b"2001:0db8:85a3::1", fast_uri::HostKind::Ipv6),
    ] {
        let a = fast_uri::parse_authority_bytes(raw).unwrap();
        assert_eq!((a.host_slice(raw), a.host_unbracketed(raw), a.port(), a.kind(), Ok(a)), (host, unbr, None, kind, ref_uri::parse_authority_bytes(raw)));
    }
    for &(raw, host, path, query) in &[
        (b"http://example.com:/x".as_slice(), b"example.com".as_slice(), b"/x".as_slice(), None),
        (b"http://example.com:?q=1", b"example.com", b"", Some(b"q=1".as_slice())),
        (b"http://[::1]:/x", b"[::1]", b"/x", None),
        (b"http://[2001:0db8:85a3::1]:/x", b"[2001:0db8:85a3::1]", b"/x", None),
    ] {
        let t = fast_uri::parse_target_bytes(raw).unwrap();
        assert_eq!((t.host_slice(raw), t.port(), t.path_slice(raw), t.query_slice(raw), Ok(t)), (Some(host), None, Some(path), query, ref_uri::parse_target_bytes(raw)));
    }
    for &bad_auth in &[b"example.com:".as_slice(), b"[::1]:"] {
        assert_eq!(fast_uri::parse_target_bytes(bad_auth), Err(SE::MalformedRequestTarget));
        assert_eq!(fast_uri::parse_target_bytes(bad_auth), ref_uri::parse_target_bytes(bad_auth));
    }
    let oob = Span { off: 10, len: 5 };
    assert_eq!(
        (fast_uri::parse_target(b"short", oob), fast_uri::parse_authority(b"short", oob), fast_uri::parse_path_and_query(b"short", oob)),
        (ref_uri::parse_target(b"short", oob), ref_uri::parse_authority(b"short", oob), ref_uri::parse_path_and_query(b"short", oob))
    );
}
#[test]
fn secure_resume_chunk_boundary_every_offset_parity() {
    let strict = SecureConfig::default();
    let lax_us = SecureConfig::default().with_strict_no_underscores(false);
    let check_req = |raw: &[u8], cfg: &SecureConfig, exp_err: Option<SE>| {
        let single = span::parse_request_secure(raw, &mut SRequest::default(), cfg);
        if let Some(e) = exp_err {
            assert_eq!(single, Err(e), "single-shot req mismatch for {:?}", core::str::from_utf8(raw));
        }
        for split in 1..raw.len() {
            let (mut req, mut cur) = (SRequest::default(), ParseCursor::new());
            let res = match span::parse_request_secure_resume(&raw[..split], &mut req, &mut cur, cfg) {
                Ok(SecureStatus::Partial) => span::parse_request_secure_resume(raw, &mut req, &mut cur, cfg),
                other => other,
            };
            assert_eq!(res, single, "2-chunk split={split} req mismatch for {:?}", core::str::from_utf8(raw));
        }
        for step in [1usize, 2] {
            let (mut req, mut cur, mut k) = (SRequest::default(), ParseCursor::new(), step.min(raw.len()));
            let res = loop {
                match span::parse_request_secure_resume(&raw[..k], &mut req, &mut cur, cfg) {
                    Ok(SecureStatus::Partial) if k < raw.len() => k = (k + step).min(raw.len()),
                    other => break other,
                }
            };
            assert_eq!(res, single, "{step}-byte chunk req mismatch for {:?}", core::str::from_utf8(raw));
        }
    };
    let check_resp = |raw: &[u8], cfg: &SecureConfig, exp_err: Option<SE>| {
        let single = span::parse_response_secure(raw, &mut SResponse::default(), cfg);
        if let Some(e) = exp_err {
            assert_eq!(single, Err(e), "single-shot resp mismatch for {:?}", core::str::from_utf8(raw));
        }
        for split in 1..raw.len() {
            let (mut resp, mut cur) = (SResponse::default(), ParseCursor::new());
            let res = match span::parse_response_secure_resume(&raw[..split], &mut resp, &mut cur, cfg) {
                Ok(SecureResponseStatus::Partial) => span::parse_response_secure_resume(raw, &mut resp, &mut cur, cfg),
                other => other,
            };
            assert_eq!(res, single, "2-chunk split={split} resp mismatch for {:?}", core::str::from_utf8(raw));
        }
        for step in [1usize, 2] {
            let (mut resp, mut cur, mut k) = (SResponse::default(), ParseCursor::new(), step.min(raw.len()));
            let res = loop {
                match span::parse_response_secure_resume(&raw[..k], &mut resp, &mut cur, cfg) {
                    Ok(SecureResponseStatus::Partial) if k < raw.len() => k = (k + step).min(raw.len()),
                    other => break other,
                }
            };
            assert_eq!(res, single, "{step}-byte chunk resp mismatch for {:?}", core::str::from_utf8(raw));
        }
    };
    for &(raw, cfg, exp) in &[
        (&b"GET / HTTP/1.1\r\nHost: a.com\r\nX_Bad: v\r\n\r\n"[..], &strict, Some(SE::UnderscoreInHeaderName)),
        (b"GET / HTTP/1.1\r\nHost: a.com\r\nX_Bawd: v\r\n\r\n", &strict, Some(SE::UnderscoreInHeaderName)),
        (b"GET / HTTP/1.1\r\nHos: a.com\r\nX_Bad: v\r\n\r\n", &strict, Some(SE::UnderscoreInHeaderName)),
        (b"GET / HTTP/1.1\r\nHst: a.com\r\nX_Bad: v\r\n\r\n\r\n", &strict, Some(SE::UnderscoreInHeaderName)),
        (b"GET / HTTP/1.1\r\nHost: a.com\r\n_Bad: v\r\n\r\n", &strict, Some(SE::UnderscoreInHeaderName)),
        (b"GET / HTTP/1.1\r\nHost: a.com\r\nX_Very_Long_Header_Name_Over_64_Bytes_01234567890123456789: v\r\n\r\n", &strict, Some(SE::UnderscoreInHeaderName)),
        (b"GET / HTTP/1.1\r\nHost: a.com\r\nContent_Length: 5\r\n\r\n", &lax_us, Some(SE::UnderscoreInHeaderName)),
        (b"GET / HTTP/1.1\r\nHost: a.com\r\nX_Ok: v\r\n\r\n", &lax_us, None),
        (b"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n", &strict, Some(SE::DuplicateHost)),
        (b"POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", &strict, Some(SE::ContentLengthAndTransferEncoding)),
        (b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Ctl: a\x01b\r\n\r\n", &strict, Some(SE::Parse(PErr::Invalid))),
        (b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Fold: a\r\n b\r\n\r\n", &strict, Some(SE::Parse(PErr::Invalid))),
        (b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Ws : v\r\n\r\n", &strict, Some(SE::Parse(PErr::Invalid))),
        (b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Lf: v\n\r\n", &strict, Some(SE::BareLineEnding)),
    ] {
        check_req(raw, cfg, exp);
    }
    for &(raw, cfg, exp) in &[
        (&b"HTTP/1.1 200 OK\r\nX-A: 1\r\nX_Bad: v\r\n\r\n"[..], &strict, Some(SE::UnderscoreInHeaderName)),
        (b"HTTP/1.1 200 OK\r\nX-A: 1\r\n_Bad: v\r\n\r\n", &strict, Some(SE::UnderscoreInHeaderName)),
        (b"HTTP/1.1 200 OK\r\nX-A: 1\r\nX_Very_Long_Header_Name_Over_64_Bytes_01234567890123456789: v\r\n\r\n", &strict, Some(SE::UnderscoreInHeaderName)),
        (b"HTTP/1.1 200 OK\r\nX-A: 1\r\nContent_Length: 5\r\n\r\n", &lax_us, Some(SE::UnderscoreInHeaderName)),
        (b"HTTP/1.1 200 OK\r\nX-A: 1\r\nX_Ok: v\r\n\r\n", &lax_us, None),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", &strict, Some(SE::ContentLengthAndTransferEncoding)),
        (b"HTTP/1.1 200 OK\r\nX-Ctl: a\x01b\r\n\r\n", &strict, Some(SE::Parse(PErr::Invalid))),
        (b"HTTP/1.1 200 OK\r\nX-Fold: a\r\n b\r\n\r\n", &strict, Some(SE::Parse(PErr::Invalid))),
        (b"HTTP/1.1 200 OK\r\nX-Ws : v\r\n\r\n", &strict, Some(SE::Parse(PErr::Invalid))),
        (b"HTTP/1.1 200 OK\r\nX-Lf: v\n\r\n", &strict, Some(SE::BareLineEnding)),
    ] {
        check_resp(raw, cfg, exp);
    }
}
#[test]
fn short_methods_non200_reasons_and_secure_host_port_ipv4_parity() {
    let strict = SecureConfig::default();
    for m in ["DELETE", "OPTIONS", "PATCH", "TRACE"] {
        for pad_len in [0usize, 1, 2, 3, 4, 8, 16, 24] {
            let path = format!("/p{}", "a".repeat(pad_len));
            let raw = format!("{m} {path} HTTP/1.1\r\nHost: ex.com\r\n\r\n");
            let b = raw.as_bytes();
            let (mut sreq, mut hs, mut rres) = (SRequest::default(), [EMPTY_HEADER; 8], SRequest::default());
            let n = span::parse_request(b, &mut sreq).unwrap();
            let mut creq = Request::new(&mut hs);
            assert_eq!(creq.parse(b), Ok(Status::Complete(n)));
            assert_eq!((creq.method, creq.path, sreq.method_slice(b), sreq.path_slice(b)), (Some(m), Some(path.as_str()), m.as_bytes(), path.as_bytes()));
            assert_eq!(span::parse_request_resume(b, &mut rres, &mut ParseCursor::new()), Ok(n));
            check_req_sec_parity(b, &strict, true);
        }
    }
    // CONNECT must not be mis-accepted as origin-form by short-fast; authority-form CONNECT must succeed.
    for conn in [b"CONNECT /bad HTTP/1.1\r\nHost: ex.com\r\n\r\n".as_slice(), b"CONNECT ex.com:443 HTTP/1.1\r\nHost: ex.com:443\r\n\r\n"] {
        check_req_sec_parity(conn, &strict, true);
        let mut r_res = SRequest::default();
        let mut cur = ParseCursor::new();
        let single = span::parse_request_secure(conn, &mut SRequest::default(), &strict);
        assert_eq!(span::parse_request_secure_resume(conn, &mut r_res, &mut cur, &strict), single);
    }
    // Non-200 responses: ASCII, empty, >31B, tab, obs-text (non-ASCII), and multi-space leniency.
    let long_reason = "R".repeat(48);
    let long_resp = format!("HTTP/1.1 503 {long_reason}\r\nContent-Length: 0\r\n\r\n");
    let obs_resp = b"HTTP/1.1 418 Caf\xe9\r\nContent-Length: 0\r\n\r\n";
    for &(raw, exp_code, exp_compat_reason) in &[
        (b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".as_slice(), 404u16, "Not Found"),
        (b"HTTP/1.1 204 \r\n\r\n".as_slice(), 204, ""),
        (b"HTTP/1.1 204\r\n\r\n".as_slice(), 204, ""),
        (long_resp.as_bytes(), 503, long_reason.as_str()),
        (b"HTTP/1.1 200 O\tK\r\nContent-Length: 0\r\n\r\n".as_slice(), 200, "O\tK"),
        (obs_resp.as_slice(), 418, ""),
    ] {
        let (mut sresp, mut rhs, mut rres) = (SResponse::default(), [EMPTY_HEADER; 8], SResponse::default());
        let n = span::parse_response(raw, &mut sresp).unwrap();
        let mut cresp = Response::new(&mut rhs);
        assert_eq!(cresp.parse(raw), Ok(Status::Complete(n)));
        assert_eq!((cresp.code, cresp.reason, sresp.code), (Some(exp_code), Some(exp_compat_reason), exp_code));
        assert_eq!(span::parse_response_resume(raw, &mut rres, &mut ParseCursor::new()), Ok(n));
        for split in 1..raw.len() {
            let (mut inc, mut cur) = (SResponse::default(), ParseCursor::new());
            assert_eq!(span::parse_response_resume(&raw[..split], &mut inc, &mut cur), Err(SErr::Incomplete));
            assert_eq!(span::parse_response_resume(raw, &mut inc, &mut cur), Ok(n));
            assert_eq!((inc.code, inc.reason), (sresp.code, sresp.reason));
        }
    }
    let multi_sp = b"HTTP/1.1  200  OK\r\nContent-Length: 0\r\n\r\n";
    let mut lax_sp = SecureConfig::default();
    lax_sp.allow_multiple_spaces_in_response_status_delimiters = true;
    assert!(matches!(span::parse_response_secure(multi_sp, &mut SResponse::default(), &lax_sp), Ok(SecureResponseStatus::Complete(_))));
    // Secure Host: host:port, IPv4, IPv4:port, trailing dot, and invalid ports/IPv4.
    for host in [
        "example.com:8080",
        "127.0.0.1",
        "127.0.0.1:8090",
        "example.com.",
        "example.com:0",
        "example.com:65535",
        "example.com:65536",
        "example.com:abc",
        "example.com:",
        "example.com::80",
        "01.2.3.4",
        "256.1.1.1",
        "127.0.0.1.",
    ] {
        let short = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let long = format!("GET /api/v1/resource/items?page=1 HTTP/1.1\r\nHost: {host}\r\nUser-Agent: test-agent/1.0\r\nAccept: */*\r\n\r\n");
        check_req_sec_parity(short.as_bytes(), &strict, true);
        check_req_sec_parity(long.as_bytes(), &strict, true);
    }
    // >64 headers exercises sec_ok fallback cleanly.
    let mut h70 = Vec::from(b"GET /many HTTP/1.1\r\nHost: api.example.com\r\n".as_slice());
    for i in 0..68 {
        h70.extend_from_slice(format!("X-H-{i:02}: v{i}\r\n").as_bytes());
    }
    h70.extend_from_slice(b"\r\n");
    let cfg70 = mk_sec_cfg(|c| c.max_headers = 80);
    let mut req70 = RequestN::<80>::default();
    let Ok(SecureStatus::Complete(out70)) = span::parse_request_secure(&h70, &mut req70, &cfg70) else { panic!("expected Complete for 70 headers") };
    assert_eq!(out70.header_count, 69);
}
