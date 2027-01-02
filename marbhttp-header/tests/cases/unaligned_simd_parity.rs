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
