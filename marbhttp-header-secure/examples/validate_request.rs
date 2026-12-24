use marbhttp_header_secure::{validate_request_headers_strict, Header, SecureConfig, Span};

fn main() {
    let raw = b"POST /v1/orders HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 12\r\nConnection: keep-alive\r\n\r\n";
    let headers = [
        Header { name: Span { off: 26, len: 4 }, value: Span { off: 32, len: 15 } },
        Header { name: Span { off: 49, len: 14 }, value: Span { off: 65, len: 2 } },
        Header { name: Span { off: 69, len: 10 }, value: Span { off: 81, len: 10 } },
    ];

    let cfg = SecureConfig::new();
    let meta = validate_request_headers_strict(raw, &headers, &cfg, Some(Span { off: 5, len: 10 }), 1, Some(Span { off: 0, len: 4 })).expect("valid secure request");
    assert_eq!(meta.content_length, Some(12));
    assert!(!meta.is_chunked);
    assert!(meta.should_keep_alive_request(1));

    // Smuggling vector (CL + TE) is deterministically rejected.
    let smuggled = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n";
    let bad_headers = [
        Header { name: Span { off: 17, len: 4 }, value: Span { off: 23, len: 1 } },
        Header { name: Span { off: 26, len: 14 }, value: Span { off: 42, len: 1 } },
        Header { name: Span { off: 45, len: 17 }, value: Span { off: 64, len: 7 } },
    ];
    let err = validate_request_headers_strict(smuggled, &bad_headers, &cfg, Some(Span { off: 5, len: 1 }), 1, Some(Span { off: 0, len: 4 })).expect_err("CL+TE must be rejected");

    println!("validated secure request: cl={:?}, chunked={}, keep_alive={}, rejected_smuggling={err:?}", meta.content_length, meta.is_chunked, meta.should_keep_alive_request(1),);
}
