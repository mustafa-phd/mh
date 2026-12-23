use marbhttp_header::range::{format_content_range, parse_byte_ranges_into, parse_content_range, parse_if_range, resolve_byte_ranges, ByteRangeSpec, ContentRange, IfRange, ResolvedByteRange};
use marbhttp_header::span::{parse_request_secure_default, parse_response_secure_default, Request, Response, SecureResponseStatus, SecureStatus};

fn main() {
    let raw_req = b"GET /assets/app.js HTTP/1.1\r\n\
        Host: cdn.example.com\r\n\
        Accept: text/javascript\r\n\
        Accept: */*;q=0.1\r\n\
        Range: bytes=0-1023, -64\r\n\
        If-Range: \"v42-etag\"\r\n\r\n";

    let mut req = Request::default();
    let SecureStatus::Complete(outcome) = parse_request_secure_default(raw_req, &mut req).expect("valid secure request") else {
        panic!("expected complete request");
    };

    let method = core::str::from_utf8(req.method_slice(raw_req)).expect("ascii method");
    let path = core::str::from_utf8(req.path_slice(raw_req)).expect("ascii path");
    let accepts: Vec<&str> = req.get_all(raw_req, b"Accept").map(|v| core::str::from_utf8(v).expect("ascii accept")).collect();
    assert_eq!(accepts, ["text/javascript", "*/*;q=0.1"]);

    let range_hdr = req.get_all(raw_req, b"Range").next().expect("Range header");
    let mut specs = [ByteRangeSpec::From(0); 4];
    let n = parse_byte_ranges_into(range_hdr, &mut specs).expect("valid Range header");
    let mut resolved = [ResolvedByteRange { start: 0, end: 0 }; 4];
    let m = resolve_byte_ranges(&specs[..n], 4096, &mut resolved).expect("satisfiable ranges");
    assert_eq!(m, 2);

    let mut cr_buf = [0u8; 64];
    let cr_text = format_content_range(resolved[0], Some(4096), &mut cr_buf).expect("formatted Content-Range");
    assert_eq!(cr_text, "bytes 0-1023/4096");
    assert!(matches!(parse_content_range(cr_text.as_bytes()).expect("valid Content-Range"), ContentRange::Bytes { start: 0, end: 1023, complete_len: Some(4096) }));

    let if_range_hdr = req.get_all(raw_req, b"If-Range").next().expect("If-Range header");
    assert!(matches!(parse_if_range(if_range_hdr).expect("valid If-Range"), IfRange::EntityTag(b"\"v42-etag\"")));

    // 304 Not Modified allows Content-Length as representation metadata (no body on wire).
    let raw_304 = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 4096\r\nETag: \"v42-etag\"\r\n\r\n";
    let mut resp = Response::default();
    let SecureResponseStatus::Complete(resp_out) = parse_response_secure_default(raw_304, &mut resp).expect("valid 304 response") else {
        panic!("expected complete 304 response");
    };
    assert_eq!((resp_out.code, resp_out.content_length), (304, Some(4096)));

    println!("parsed {method} {path} (keep_alive={}, accepts={accepts:?}, content_range={cr_text}, 304_cl={:?})", outcome.should_keep_alive(), resp_out.content_length);
}
