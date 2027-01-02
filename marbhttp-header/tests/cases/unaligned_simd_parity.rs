use marbhttp_header::{lazy, span, Header, Request, Response, EMPTY_HEADER};

#[repr(align(64))]
struct AlignedBuf([u8; 4096]);

fn copy_at_offset<'a>(backing: &'a mut AlignedBuf, off: usize, msg: &[u8], poison: u8) -> &'a [u8] {
    backing.0[..off + msg.len() + 64].fill(poison);
    backing.0[off..off + msg.len()].copy_from_slice(msg);
    &backing.0[off..off + msg.len()]
}

type SpanReqSnapshot = Result<(usize, Vec<u8>, Vec<u8>, u8, Vec<(Vec<u8>, Vec<u8>)>), span::Error>;
type SpanRespSnapshot = Result<(usize, u8, u16, Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>), span::Error>;
type CompatReqSnapshot = Result<Option<(usize, String, String, u8, Vec<(String, Vec<u8>)>)>, marbhttp_header::Error>;
type CompatRespSnapshot = Result<Option<(usize, u8, u16, String, Vec<(String, Vec<u8>)>)>, marbhttp_header::Error>;
type LazySnapshot = Result<(usize, Vec<u8>, Vec<u8>, u8, Option<Vec<u8>>, Result<Option<Vec<u8>>, span::Error>), span::Error>;

fn snap_span_request(buf: &[u8]) -> SpanReqSnapshot {
    let mut req = span::RequestN::<64>::default();
    let n = span::parse_request(buf, &mut req)?;
    let list = req.headers[..req.count].iter().map(|h| (h.name.as_slice(buf).to_vec(), h.value.as_slice(buf).to_vec())).collect();
    Ok((n, req.method.as_slice(buf).to_vec(), req.path.as_slice(buf).to_vec(), req.version, list))
}

fn snap_span_response(buf: &[u8]) -> SpanRespSnapshot {
    let mut resp = span::ResponseN::<64>::default();
    let n = span::parse_response(buf, &mut resp)?;
    let list = resp.headers[..resp.count].iter().map(|h| (h.name.as_slice(buf).to_vec(), h.value.as_slice(buf).to_vec())).collect();
    Ok((n, resp.version, resp.code, resp.reason.as_slice(buf).to_vec(), list))
}

fn snap_compat_request(buf: &[u8]) -> CompatReqSnapshot {
    let mut hdrs: [Header<'_>; 64] = [EMPTY_HEADER; 64];
    let mut req = Request::new(&mut hdrs);
    match req.parse(buf)? {
        marbhttp_header::Status::Partial => Ok(None),
        marbhttp_header::Status::Complete(n) => {
            let list = req.headers.iter().map(|h| (h.name.to_owned(), h.value.to_vec())).collect();
            Ok(Some((n, req.method.unwrap().to_owned(), req.path.unwrap().to_owned(), req.version.unwrap(), list)))
        }
    }
}

fn snap_compat_response(buf: &[u8]) -> CompatRespSnapshot {
    let mut hdrs: [Header<'_>; 64] = [EMPTY_HEADER; 64];
    let mut resp = Response::new(&mut hdrs);
    match resp.parse(buf)? {
        marbhttp_header::Status::Partial => Ok(None),
        marbhttp_header::Status::Complete(n) => {
            let list = resp.headers.iter().map(|h| (h.name.to_owned(), h.value.to_vec())).collect();
            Ok(Some((n, resp.version.unwrap(), resp.code.unwrap(), resp.reason.unwrap().to_owned(), list)))
        }
    }
}

fn snap_lazy(buf: &[u8], lookup: &[u8]) -> LazySnapshot {
    let (head, n) = lazy::parse_head(buf)?;
    let fast = lazy::get_header(buf, &head, lookup).map(|s| s.as_slice(buf).to_vec());
    let checked = lazy::get_header_checked(buf, &head, lookup).map(|opt| opt.map(|s| s.as_slice(buf).to_vec()));
    Ok((n, head.method.as_slice(buf).to_vec(), head.path.as_slice(buf).to_vec(), head.version, fast, checked))
}

#[test]
fn unaligned_start_offset_request_and_lazy_parity_0_to_64() {
    let payloads: &[(&str, &[u8], &[u8])] = &[
        ("tiny-1hdr", b"GET / HTTP/1.1\r\nHost: a.b\r\n\r\n", b"Host"),
        ("small-2hdr", b"GET /items?q=1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n", b"accept"),
        ("med-3hdr", b"POST /api/v1/upload HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: 42\r\n\r\n", b"Content-Length"),
        (
            "multi-long-value-fast-skip",
            concat!(
                "GET /deep/path/segment?alpha=1&beta=2 HTTP/1.1\r\n",
                "Host: edge.example.org\r\n",
                "X-Exact-16-Bytes: value-at-16\r\n",
                "X-Long-Header-Value: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n",
                "X-Trailing-Check:   trimmed-value  \r\n",
                "User-Agent: marbhttp-test/1.0\r\n\r\nBODY",
            )
            .as_bytes(),
            b"x-trailing-check",
        ),
        ("invalid-bad-name", b"GET / HTTP/1.1\r\nBad Name: oops\r\n\r\n", b"Host"),
        ("incomplete-truncated", b"GET / HTTP/1.1\r\nHost: example.com\r\n", b"Host"),
    ];
    let mut backing = AlignedBuf([0u8; 4096]);
    for &(label, msg, lookup) in payloads {
        let base_span = snap_span_request(msg);
        let base_compat = snap_compat_request(msg);
        let base_lazy = snap_lazy(msg, lookup);
        crate::tiers::for_each_tier(|cap| {
            for off in 0..64 {
                let poison = if off & 1 == 0 { b'\r' } else { 0xFF };
                let slice = copy_at_offset(&mut backing, off, msg, poison);
                assert_eq!(snap_span_request(slice), base_span, "{label}: span::parse_request mismatch at off={off}, cap={cap}");
                assert_eq!(snap_compat_request(slice), base_compat, "{label}: Request::parse mismatch at off={off}, cap={cap}");
                assert_eq!(snap_lazy(slice, lookup), base_lazy, "{label}: lazy::parse_head mismatch at off={off}, cap={cap}");
            }
        });
    }
}

#[test]
fn unaligned_start_offset_response_parity_0_to_64() {
    let payloads: &[(&str, &[u8])] = &[
        ("resp-tiny-1hdr", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        ("resp-small", b"HTTP/1.1 204 No Content\r\nDate: Tue, 01 Jan 2027 00:00:00 GMT\r\nServer: marb\r\n\r\n"),
        (
            "resp-multi-long-value",
            concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: text/html; charset=utf-8\r\n",
                "X-Exact-16-Bytes: ok\r\n",
                "Set-Cookie: session=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef; Path=/; HttpOnly\r\n",
                "Cache-Control: public, max-age=3600\r\n\r\n<html></html>",
            )
            .as_bytes(),
        ),
        ("resp-invalid", b"HTTP/1.1 200 OK\r\nBad\x00Hdr: 1\r\n\r\n"),
        ("resp-incomplete", b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"),
    ];
    let mut backing = AlignedBuf([0u8; 4096]);
    for &(label, msg) in payloads {
        let base_span = snap_span_response(msg);
        let base_compat = snap_compat_response(msg);
        crate::tiers::for_each_tier(|cap| {
            for off in 0..64 {
                let poison = if off & 1 == 0 { b'\n' } else { 0xFF };
                let slice = copy_at_offset(&mut backing, off, msg, poison);
                assert_eq!(snap_span_response(slice), base_span, "{label}: span::parse_response mismatch at off={off}, cap={cap}");
                assert_eq!(snap_compat_response(slice), base_compat, "{label}: Response::parse mismatch at off={off}, cap={cap}");
            }
        });
    }
}

#[test]
fn unaligned_start_offset_secure_headers_uri_range_and_batch_parity_0_to_64() {
    use marbhttp_header::{
        range::{parse_byte_ranges_into, ByteRangeSpec, RangeError},
        span::{
            parse_headers as span_parse_headers, parse_request_secure_default, parse_requests_batch, parse_requests_secure_batch, parse_response_secure_default, parse_responses_batch, parse_responses_secure_batch,
            Header as SpanHeader, RequestN, ResponseN, SecureConfig, SecureError, SecureOutcome, SecureResponseOutcome, SecureResponseStatus, SecureStatus,
        },
        uri::parse_target_bytes,
        Status,
    };

    let mut backing = AlignedBuf([0u8; 4096]);
    let cfg = SecureConfig::default();

    // 1. parse_request_secure_default
    let sec_reqs: &[(&str, &[u8])] = &[
        ("sec-req-tiny", b"GET / HTTP/1.1\r\nHost: a.b\r\n\r\n"),
        ("sec-req-med", b"POST /api/v1/items?x=1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 42\r\nConnection: keep-alive\r\n\r\n"),
        ("sec-req-smuggle", b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"),
        ("sec-req-incomplete", b"GET / HTTP/1.1\r\nHost: example.com\r\n"),
    ];
    for &(label, msg) in sec_reqs {
        let snap = |b: &[u8]| -> Result<(SecureStatus, usize), SecureError> {
            let mut r = RequestN::<32>::default();
            let st = parse_request_secure_default(b, &mut r)?;
            Ok((st, r.count))
        };
        let base = snap(msg);
        crate::tiers::for_each_tier(|cap| {
            for off in 0..64 {
                let sl = copy_at_offset(&mut backing, off, msg, if off & 1 == 0 { b'\r' } else { 0xFF });
                assert_eq!(snap(sl), base, "{label}: parse_request_secure_default mismatch off={off} cap={cap}");
            }
        });
    }

    // 2. parse_response_secure_default
    let sec_resps: &[(&str, &[u8])] = &[
        ("sec-resp-tiny", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        ("sec-resp-chunked", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nServer: mh/1.0\r\n\r\n"),
        ("sec-resp-invalid", b"HTTP/1.1 200 OK\r\nBad\x00Name: 1\r\n\r\n"),
        ("sec-resp-incomplete", b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"),
    ];
    for &(label, msg) in sec_resps {
        let snap = |b: &[u8]| -> Result<(SecureResponseStatus, usize), SecureError> {
            let mut r = ResponseN::<32>::default();
            let st = parse_response_secure_default(b, &mut r)?;
            Ok((st, r.count))
        };
        let base = snap(msg);
        crate::tiers::for_each_tier(|cap| {
            for off in 0..64 {
                let sl = copy_at_offset(&mut backing, off, msg, if off & 1 == 0 { b'\n' } else { 0xFF });
                assert_eq!(snap(sl), base, "{label}: parse_response_secure_default mismatch off={off} cap={cap}");
            }
        });
    }

    // 3. parse_headers (compat + span)
    let hdr_blocks: &[(&str, &[u8])] = &[
        ("hdr-1", b"Host: example.com\r\n\r\n"),
        ("hdr-multi", b"Host: api.example.com\r\nX-Long: 0123456789abcdef0123456789abcdef\r\nAccept: */*\r\n\r\n"),
        ("hdr-bad", b"Bad\x00Name: v\r\n\r\n"),
        ("hdr-inc", b"Host: example.com\r\n"),
    ];
    type CompatHeadersSnap = Result<Option<(usize, Vec<(String, Vec<u8>)>)>, marbhttp_header::Error>;
    type SpanHeadersSnap = Result<(usize, Vec<(Vec<u8>, Vec<u8>)>), span::Error>;
    for &(label, blk) in hdr_blocks {
        let snap_compat = |b: &[u8]| -> CompatHeadersSnap {
            let mut hs = [EMPTY_HEADER; 16];
            match marbhttp_header::parse_headers(b, &mut hs)? {
                Status::Partial => Ok(None),
                Status::Complete((n, parsed)) => Ok(Some((n, parsed.iter().map(|h| (h.name.to_owned(), h.value.to_vec())).collect()))),
            }
        };
        let snap_span = |b: &[u8]| -> SpanHeadersSnap {
            let mut hs = [SpanHeader::default(); 16];
            let (n, cnt) = span_parse_headers(b, &mut hs)?;
            Ok((n, hs[..cnt].iter().map(|h| (h.name.as_slice(b).to_vec(), h.value.as_slice(b).to_vec())).collect()))
        };
        let (base_c, base_s) = (snap_compat(blk), snap_span(blk));
        crate::tiers::for_each_tier(|cap| {
            for off in 0..64 {
                let sl = copy_at_offset(&mut backing, off, blk, if off & 1 == 0 { b':' } else { 0xFF });
                assert_eq!(snap_compat(sl), base_c, "{label}: compat parse_headers mismatch off={off} cap={cap}");
                assert_eq!(snap_span(sl), base_s, "{label}: span parse_headers mismatch off={off} cap={cap}");
            }
        });
    }

    // 4. parse_byte_ranges_into
    let ranges: &[(&str, &[u8])] = &[("range-short", b"bytes=0-499"), ("range-31b", b"bytes=0-499, 500-999, 1000-1499"), ("range-wide", b"bytes=0-1, 2-3, 4-5, 6-7, 8-9, 10-11, 12-, -50"), ("range-bad", b"bytes=10-5")];
    for &(label, raw) in ranges {
        let snap = |b: &[u8]| -> Result<Vec<ByteRangeSpec>, RangeError> {
            let mut out = [ByteRangeSpec::From(0); 16];
            let n = parse_byte_ranges_into(b, &mut out)?;
            Ok(out[..n].to_vec())
        };
        let base = snap(raw);
        crate::tiers::for_each_tier(|cap| {
            for off in 0..64 {
                let sl = copy_at_offset(&mut backing, off, raw, if off & 1 == 0 { b',' } else { 0xFF });
                assert_eq!(snap(sl), base, "{label}: parse_byte_ranges_into mismatch off={off} cap={cap}");
            }
        });
    }

    // 5. uri::parse_target_bytes
    let uris: &[(&str, &[u8])] = &[
        ("uri-origin", b"/api/v1/items/hello%20world?a=1&b=2"),
        ("uri-abs", b"http://api.example.com:8443/v1/test?k=1"),
        ("uri-ipv6", b"https://[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:8443/v1/test"),
        ("uri-bad", b"http://example.com/bad%2Gpct"),
    ];
    for &(label, raw) in uris {
        let base = parse_target_bytes(raw);
        crate::tiers::for_each_tier(|cap| {
            for off in 0..64 {
                let sl = copy_at_offset(&mut backing, off, raw, if off & 1 == 0 { b'?' } else { 0xFF });
                assert_eq!(parse_target_bytes(sl), base, "{label}: parse_target_bytes mismatch off={off} cap={cap}");
            }
        });
    }

    // 6. Batch parsers (requests, responses, secure requests, secure responses, lazy heads)
    let req_pipe = b"GET /a HTTP/1.1\r\nHost: a.com\r\n\r\nPOST /b HTTP/1.1\r\nHost: b.com\r\nContent-Length: 0\r\n\r\nGET /inc";
    let resp_pipe = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 204 No Content\r\nServer: mh\r\n\r\nHTTP/1.1 200";
    let snap_req_batch = |b: &[u8]| {
        let mut r: [RequestN<8>; 4] = core::array::from_fn(|_| RequestN::default());
        let plain = parse_requests_batch(b, &mut r);
        let mut sr: [RequestN<8>; 4] = core::array::from_fn(|_| RequestN::default());
        let mut so: [Option<SecureOutcome>; 4] = [None; 4];
        let sec = parse_requests_secure_batch(b, &mut sr, &mut so, &cfg);
        let mut lh = [lazy::LazyHead::default(); 4];
        let laz = lazy::parse_heads_batch(b, &mut lh);
        (plain, sec, so, laz)
    };
    let snap_resp_batch = |b: &[u8]| {
        let mut p: [ResponseN<8>; 4] = core::array::from_fn(|_| ResponseN::default());
        let plain = parse_responses_batch(b, &mut p);
        let mut sp: [ResponseN<8>; 4] = core::array::from_fn(|_| ResponseN::default());
        let mut so: [Option<SecureResponseOutcome>; 4] = [None; 4];
        let sec = parse_responses_secure_batch(b, &mut sp, &mut so, &cfg);
        (plain, sec, so)
    };
    let base_rb = snap_req_batch(req_pipe);
    let base_pb = snap_resp_batch(resp_pipe);
    crate::tiers::for_each_tier(|cap| {
        for off in 0..64 {
            let rsl = copy_at_offset(&mut backing, off, req_pipe, if off & 1 == 0 { b'\r' } else { 0xFF });
            assert_eq!(snap_req_batch(rsl), base_rb, "req-batch mismatch off={off} cap={cap}");
            let psl = copy_at_offset(&mut backing, off, resp_pipe, if off & 1 == 0 { b'\n' } else { 0xFF });
            assert_eq!(snap_resp_batch(psl), base_pb, "resp-batch mismatch off={off} cap={cap}");
        }
    });
}
