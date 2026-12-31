//! End-to-end integration tests for `httpbin_mh` covering all core routes,
//! compression codecs, exact CPython MT19937 parity, auth, cookies, ranges,
//! chunked bodies, keep-alive reuse, and CWE-444 malformed request rejection.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use bench::httpbin_mh::mt19937::Mt19937;
use bench::httpbin_mh::serve_listener;
use marbhttp_body::codec::{BrotliDecoder, GzipDecoder, StreamCodec, ZlibDecoder, ZstdDecoder};

struct TestServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TestServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local_addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let _ = serve_listener(listener, Some(stop_clone));
        });
        Self { addr, stop, handle: Some(handle) }
    }

    fn send_raw(&self, req: &[u8]) -> (u16, Vec<(String, String)>, Vec<u8>) {
        let mut stream = TcpStream::connect(self.addr).expect("connect");
        stream.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
        stream.write_all(req).expect("write");
        read_http_response(&mut stream)
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_http_response(stream: &mut TcpStream) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut tmp).expect("read head");
        assert!(n > 0, "unexpected EOF before header end");
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_str = std::str::from_utf8(&buf[..head_end - 4]).expect("utf8 head");
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line.split_whitespace().nth(1).expect("status code").parse().expect("u16 status");
    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim().to_owned();
            if kl == "content-length" {
                content_length = vt.parse().ok();
            } else if kl == "transfer-encoding" && vt.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            headers.push((kl, vt));
        }
    }

    let mut body = buf[head_end..].to_vec();
    if status == 204 || status == 304 || (100..200).contains(&status) {
        return (status, headers, Vec::new());
    }
    if is_chunked {
        loop {
            if body.windows(5).any(|w| w == b"0\r\n\r\n") || body.starts_with(b"0\r\n\r\n") {
                break;
            }
            let n = stream.read(&mut tmp).expect("read chunked");
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        let decoded = decode_chunked_simple(&body);
        return (status, headers, decoded);
    }
    if let Some(cl) = content_length {
        while body.len() < cl {
            let n = stream.read(&mut tmp).expect("read cl body");
            assert!(n > 0, "unexpected EOF reading CL body");
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(cl);
    }
    (status, headers, body)
}

fn decode_chunked_simple(wire: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < wire.len() {
        let crlf = wire[pos..].windows(2).position(|w| w == b"\r\n").expect("chunk size crlf");
        let sz_str = std::str::from_utf8(&wire[pos..pos + crlf]).expect("chunk size utf8").trim();
        let sz = usize::from_str_radix(sz_str, 16).expect("hex size");
        pos += crlf + 2;
        if sz == 0 {
            break;
        }
        out.extend_from_slice(&wire[pos..pos + sz]);
        pos += sz + 2;
    }
    out
}

fn decompress_all<C: StreamCodec>(mut dec: C, wire: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 64 * 1024];
    let (mut in_pos, mut out_pos) = (0usize, 0usize);
    loop {
        let p = dec.process(&wire[in_pos..], &mut out[out_pos..], true).expect("decompress");
        in_pos += p.consumed;
        out_pos += p.produced;
        if p.finished {
            out.truncate(out_pos);
            return out;
        }
    }
}

fn get_hdr<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

#[test]
fn mt19937_matches_cpython_exact_vectors() {
    let expected: &[(&str, [u8; 16])] = &[
        ("0", [197, 215, 20, 132, 248, 207, 155, 244, 183, 111, 71, 144, 71, 48, 128, 75]),
        ("1", [68, 32, 130, 60, 253, 230, 241, 194, 107, 48, 249, 14, 199, 221, 1, 228]),
        ("42", [57, 12, 140, 125, 114, 71, 52, 44, 216, 16, 15, 47, 111, 119, 13, 101]),
        ("-42", [57, 12, 140, 125, 114, 71, 52, 44, 216, 16, 15, 47, 111, 119, 13, 101]),
        ("12345678901234567890", [229, 167, 181, 117, 244, 186, 66, 38, 89, 31, 232, 240, 2, 181, 243, 58]),
    ];
    for &(seed, want) in expected {
        let mut rng = Mt19937::from_decimal_seed(seed).expect("seed");
        let mut got = [0u8; 16];
        rng.fill_py_bytes(&mut got);
        assert_eq!(got, want, "MT19937 mismatch for seed={seed}");
    }
}

#[test]
fn httpbin_mh_core_routes_smoke() {
    let srv = TestServer::start();

    // /get with query params & custom header
    let (status, hdrs, body) = srv.send_raw(b"GET /get?b=2&a=1&a=3 HTTP/1.1\r\nHost: localhost\r\nX-Test: hello\r\nConnection: close\r\n\r\n");
    assert_eq!(status, 200);
    assert_eq!(get_hdr(&hdrs, "content-type"), Some("application/json"));
    assert_eq!(get_hdr(&hdrs, "access-control-allow-origin"), Some("*"));
    let text = String::from_utf8(body).expect("utf8");
    assert!(text.contains("\"a\": [\n      \"1\",\n      \"3\"\n    ]"), "body={text}");
    assert!(text.contains("\"b\": \"2\""), "body={text}");
    assert!(text.contains("\"X-Test\": \"hello\""), "body={text}");
    assert!(text.ends_with("\n}\n"));

    // /headers
    let (status, _, body) = srv.send_raw(b"GET /headers HTTP/1.1\r\nHost: example.com\r\nUser-Agent: mh-test/1.0\r\nConnection: close\r\n\r\n");
    assert_eq!(status, 200);
    let text = String::from_utf8(body).expect("utf8");
    assert!(text.contains("\"User-Agent\": \"mh-test/1.0\""));

    // /ip & /user-agent
    let (status, _, body) = srv.send_raw(b"GET /ip HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.7\r\nConnection: close\r\n\r\n");
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&body).contains("\"origin\": \"203.0.113.7\""));

    let (status, _, body) = srv.send_raw(b"GET /user-agent HTTP/1.1\r\nHost: localhost\r\nUser-Agent: custom-ua\r\nConnection: close\r\n\r\n");
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&body).contains("\"user-agent\": \"custom-ua\""));

    // /post with JSON body (sorted keys check)
    let payload = br#"{"z":1,"a":[true,null,"hi"]}"#;
    let req = format!("POST /post HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len());
    let mut full = req.into_bytes();
    full.extend_from_slice(payload);
    let (status, _, body) = srv.send_raw(&full);
    assert_eq!(status, 200);
    let text = String::from_utf8(body).expect("utf8");
    assert!(text.contains("\"json\": {\n    \"a\": ["), "body={text}");
    assert!(text.contains("\"z\": 1"), "body={text}");

    // /post with chunked Transfer-Encoding
    let (status, _, body) = srv.send_raw(b"POST /post HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n");
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&body).contains("\"data\": \"hello world\""));

    // /bytes/4096?seed=42
    let (status, hdrs, body) = srv.send_raw(b"GET /bytes/4096?seed=42 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert_eq!(status, 200);
    assert_eq!(get_hdr(&hdrs, "content-type"), Some("application/octet-stream"));
    assert_eq!(body.len(), 4096);
    assert_eq!(&body[..16], &[57, 12, 140, 125, 114, 71, 52, 44, 216, 16, 15, 47, 111, 119, 13, 101]);

    // /stream-bytes/64?seed=42&chunk_size=16
    let (status, _, body) = srv.send_raw(b"GET /stream-bytes/64?seed=42&chunk_size=16 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert_eq!(status, 200);
    assert_eq!(body.len(), 64);
    assert_eq!(&body[..16], &[57, 12, 140, 125, 114, 71, 52, 44, 216, 16, 15, 47, 111, 119, 13, 101]);

    // /status/418 & /status/204
    let (status, hdrs, body) = srv.send_raw(b"GET /status/418 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert_eq!(status, 418);
    assert_eq!(get_hdr(&hdrs, "x-more-info"), Some("http://tools.ietf.org/html/rfc2324"));
    assert!(String::from_utf8_lossy(&body).contains("teapot"));

    let (status, _, body) = srv.send_raw(b"GET /status/204 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert_eq!(status, 204);
    assert!(body.is_empty());

    // /uuid
    let (status, _, body) = srv.send_raw(b"GET /uuid HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert_eq!(status, 200);
    let text = String::from_utf8(body).expect("utf8");
    assert!(text.contains("\"uuid\": \""));
    assert_eq!(text.len(), "{\n  \"uuid\": \"00000000-0000-4000-8000-000000000000\"\n}\n".len());
}

#[test]
fn httpbin_mh_compression_codecs_roundtrip() {
    let srv = TestServer::start();

    let (st, hdrs, body) = srv.send_raw(b"GET /gzip HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert_eq!((st, get_hdr(&hdrs, "content-encoding")), (200, Some("gzip")));
    let plain = decompress_all(GzipDecoder::new(), &body);
    assert!(String::from_utf8_lossy(&plain).contains("\"gzipped\": true"));

    let (st, hdrs, body) = srv.send_raw(b"GET /deflate HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert_eq!((st, get_hdr(&hdrs, "content-encoding")), (200, Some("deflate")));
    let plain = decompress_all(ZlibDecoder::new(), &body);
    assert!(String::from_utf8_lossy(&plain).contains("\"deflated\": true"));

    let (st, hdrs, body) = srv.send_raw(b"GET /brotli HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert_eq!((st, get_hdr(&hdrs, "content-encoding")), (200, Some("br")));
    let plain = decompress_all(BrotliDecoder::new(), &body);
    assert!(String::from_utf8_lossy(&plain).contains("\"brotli\": true"));

    let (st, hdrs, body) = srv.send_raw(b"GET /zstd HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert_eq!((st, get_hdr(&hdrs, "content-encoding")), (200, Some("zstd")));
    let plain = decompress_all(ZstdDecoder::new(), &body);
    assert!(String::from_utf8_lossy(&plain).contains("\"zstd\": true"));
}

#[test]
fn httpbin_mh_auth_cookies_range_redirects_and_security() {
    let srv = TestServer::start();

    // Basic Auth: 401 then 200
    let (st, hdrs, _) = srv.send_raw(b"GET /basic-auth/user/passwd HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert_eq!(st, 401);
    assert!(get_hdr(&hdrs, "www-authenticate").unwrap_or("").starts_with("Basic"));

    let (st, _, body) = srv.send_raw(b"GET /basic-auth/user/passwd HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic dXNlcjpwYXNzd2Q=\r\nConnection: close\r\n\r\n");
    assert_eq!(st, 200);
    assert!(String::from_utf8_lossy(&body).contains("\"authenticated\": true"));

    // Hidden Basic Auth -> 404
    let (st, _, _) = srv.send_raw(b"GET /hidden-basic-auth/user/passwd HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert_eq!(st, 404);

    // Bearer Auth
    let (st, _, body) = srv.send_raw(b"GET /bearer HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nConnection: close\r\n\r\n");
    assert_eq!(st, 200);
    assert!(String::from_utf8_lossy(&body).contains("\"token\": \"secret123\""));

    // Cookies
    let (st, _, body) = srv.send_raw(b"GET /cookies HTTP/1.1\r\nHost: localhost\r\nCookie: k1=v1; k2=v2\r\nConnection: close\r\n\r\n");
    assert_eq!(st, 200);
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("\"k1\": \"v1\"") && text.contains("\"k2\": \"v2\""));

    // Range 206 & 416
    let (st, hdrs, body) = srv.send_raw(b"GET /range/26 HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-4\r\nConnection: close\r\n\r\n");
    assert_eq!(st, 206);
    assert_eq!(get_hdr(&hdrs, "content-range"), Some("bytes 0-4/26"));
    assert_eq!(body, b"abcde");

    let (st, hdrs, _) = srv.send_raw(b"GET /range/26 HTTP/1.1\r\nHost: localhost\r\nRange: bytes=100-200\r\nConnection: close\r\n\r\n");
    assert_eq!(st, 416);
    assert_eq!(get_hdr(&hdrs, "content-range"), Some("bytes */26"));

    // Base64
    let (st, _, body) = srv.send_raw(b"GET /base64/SFRUUEJJTiBpcyBhd2Vzb21l HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert_eq!(st, 200);
    assert_eq!(body, b"HTTPBIN is awesome");

    // Redirects
    let (st, hdrs, _) = srv.send_raw(b"GET /redirect/3 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert_eq!((st, get_hdr(&hdrs, "location")), (302, Some("/relative-redirect/2")));

    // Keep-alive reuse across 2 requests on one TCP connection
    let mut stream = TcpStream::connect(srv.addr).expect("connect ka");
    stream.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
    stream.write_all(b"GET /ip HTTP/1.1\r\nHost: localhost\r\n\r\n").expect("req1");
    let (st1, _, _) = read_http_response(&mut stream);
    stream.write_all(b"GET /uuid HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").expect("req2");
    let (st2, _, _) = read_http_response(&mut stream);
    assert_eq!((st1, st2), (200, 200));

    // CWE-444 CL+TE request smuggling rejected with 400 by marbhttp_header_secure
    let (st, _, _) = srv.send_raw(b"POST /post HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n");
    assert_eq!(st, 400);
}

#[test]
fn httpbin_mh_http10_rfc9112_compliance() {
    let srv = TestServer::start();

    // 1. HTTP/1.0 without Host header succeeds, emits Connection: close, and closes TCP connection.
    {
        let mut stream = TcpStream::connect(srv.addr).expect("connect http10 no-host");
        stream.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
        stream.write_all(b"GET /get?k=v HTTP/1.0\r\n\r\n").expect("write http10");
        let (st, hdrs, body) = read_http_response(&mut stream);
        assert_eq!(st, 200);
        assert_eq!(get_hdr(&hdrs, "connection"), Some("close"));
        assert!(get_hdr(&hdrs, "transfer-encoding").is_none());
        let text = String::from_utf8(body).expect("utf8");
        assert!(text.contains("\"k\": \"v\""), "body={text}");
        // Server must close the connection after HTTP/1.0 response without keep-alive.
        let mut eof = [0u8; 16];
        let n = stream.read(&mut eof).expect("read eof");
        assert_eq!(n, 0, "expected TCP EOF after default HTTP/1.0 close");
    }

    // 2. HTTP/1.1 without Host header is still rejected with 400 Bad Request.
    let (st, _, _) = srv.send_raw(b"GET /get HTTP/1.1\r\nConnection: close\r\n\r\n");
    assert_eq!(st, 400);

    // 3. HTTP/1.0 with explicit Connection: keep-alive keeps the TCP connection open for reuse,
    //    and a subsequent HTTP/1.0 request without Connection: keep-alive closes it.
    {
        let mut stream = TcpStream::connect(srv.addr).expect("connect http10 ka");
        stream.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
        stream.write_all(b"GET /ip HTTP/1.0\r\nConnection: keep-alive\r\n\r\n").expect("req1");
        let (st1, hdrs1, _) = read_http_response(&mut stream);
        assert_eq!(st1, 200);
        assert_eq!(get_hdr(&hdrs1, "connection"), Some("keep-alive"));

        stream.write_all(b"GET /uuid HTTP/1.0\r\n\r\n").expect("req2");
        let (st2, hdrs2, _) = read_http_response(&mut stream);
        assert_eq!(st2, 200);
        assert_eq!(get_hdr(&hdrs2, "connection"), Some("close"));

        let mut eof = [0u8; 16];
        let n = stream.read(&mut eof).expect("read eof after second req");
        assert_eq!(n, 0, "expected TCP EOF after HTTP/1.0 request without keep-alive");
    }

    // 4. HTTP/1.1 with Connection: close always closes the TCP connection after response.
    {
        let mut stream = TcpStream::connect(srv.addr).expect("connect http11 close");
        stream.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
        stream.write_all(b"GET /ip HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").expect("req");
        let (st, hdrs, _) = read_http_response(&mut stream);
        assert_eq!(st, 200);
        assert_eq!(get_hdr(&hdrs, "connection"), Some("close"));
        let mut eof = [0u8; 16];
        let n = stream.read(&mut eof).expect("read eof http11 close");
        assert_eq!(n, 0, "expected TCP EOF after HTTP/1.1 Connection: close");
    }

    // 5. Reject Transfer-Encoding: chunked on HTTP/1.0 requests with 400 Bad Request (CWE-444 / RFC 9112 §6.1).
    let (st, _, _) = srv.send_raw(b"POST /post HTTP/1.0\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
    assert_eq!(st, 400);

    // 6. Never emit Transfer-Encoding: chunked responses to HTTP/1.0 clients (/stream-bytes and /drip?chunked=1).
    {
        let mut stream = TcpStream::connect(srv.addr).expect("connect http10 stream");
        stream.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
        stream.write_all(b"GET /stream-bytes/64?seed=42&chunk_size=16 HTTP/1.0\r\nConnection: keep-alive\r\n\r\n").expect("req stream-bytes");
        let (st1, hdrs1, body1) = read_http_response(&mut stream);
        assert_eq!(st1, 200);
        assert!(get_hdr(&hdrs1, "transfer-encoding").is_none(), "HTTP/1.0 must not receive Transfer-Encoding: chunked");
        assert_eq!(get_hdr(&hdrs1, "content-length"), Some("64"));
        assert_eq!(body1.len(), 64);
        assert_eq!(&body1[..16], &[57, 12, 140, 125, 114, 71, 52, 44, 216, 16, 15, 47, 111, 119, 13, 101]);

        stream.write_all(b"GET /drip?numbytes=5&duration=0&chunked=1 HTTP/1.0\r\n\r\n").expect("req drip");
        let (st2, hdrs2, body2) = read_http_response(&mut stream);
        assert_eq!(st2, 200);
        assert!(get_hdr(&hdrs2, "transfer-encoding").is_none(), "HTTP/1.0 /drip must not receive Transfer-Encoding: chunked");
        assert_eq!(get_hdr(&hdrs2, "content-length"), Some("5"));
        assert_eq!(body2, b"*****");
    }

    // 7. HTTP/1.0 with Expect: 100-continue does not receive a 100 Continue interim response (RFC 9110 §10.1.1).
    let (st, _, body) = srv.send_raw(b"POST /post HTTP/1.0\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello");
    assert_eq!(st, 200);
    assert!(String::from_utf8_lossy(&body).contains("\"data\": \"hello\""));
}

#[test]
fn httpbin_mh_large_json_post_and_pipelining() {
    let srv = TestServer::start();

    // 1. Large (~64 KB) JSON POST with unsorted keys, duplicate keys (last wins), escapes, and non-ASCII UTF-8
    let mut payload = String::with_capacity(68 * 1024);
    payload.push_str("{\"z_dup\":1,\"z_dup\":2,\"emoji\":\"caf\\u00e9 \u{1F600}\",\"esc\":\"a\\\"b\\\\c\\nd\",\"items\":[");
    for i in 0..900 {
        if i > 0 {
            payload.push(',');
        }
        use std::fmt::Write as _;
        let _ = write!(payload, "{{\"id\":{i},\"name\":\"item-{i}\",\"tags\":[\"a\",\"b\",\"c\"],\"price\":{}.5,\"ok\":{}}}", i, i % 2 == 0);
    }
    payload.push_str("]}");
    assert!(payload.len() > 64 * 1024);

    let req = format!("POST /post HTTP/1.1\r\nHost: httpbin.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{payload}", payload.len());
    let mut stream = TcpStream::connect(srv.addr).expect("connect large post");
    stream.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    stream.write_all(req.as_bytes()).expect("write large post");
    let (st, hdrs, body) = read_http_response(&mut stream);
    assert_eq!(st, 200);
    assert_eq!(get_hdr(&hdrs, "content-type"), Some("application/json"));
    let text = String::from_utf8(body).expect("utf8 resp");
    // Verify sorted keys & Python ensure_ascii=True escaping & last-wins duplicate key
    assert!(text.contains("\"emoji\": \"caf\\u00e9 \\ud83d\\ude00\""), "emoji mismatch");
    assert!(text.contains("\"esc\": \"a\\\"b\\\\c\\nd\""), "escape mismatch");
    assert!(text.contains("\"z_dup\": 2"), "duplicate key last-wins mismatch");
    assert!(!text.contains("\"z_dup\": 1"), "duplicate key should be overwritten");
    // Verify item keys are sorted alphabetically (id, name, ok, price, tags)
    let id_pos = text.find("\"id\": 0").expect("id 0");
    let name_pos = text[id_pos..].find("\"name\": \"item-0\"").expect("name 0");
    let ok_pos = text[id_pos..].find("\"ok\": true").expect("ok 0");
    let price_pos = text[id_pos..].find("\"price\": 0.5").expect("price 0");
    let tags_pos = text[id_pos..].find("\"tags\": [").expect("tags 0");
    assert!(name_pos < ok_pos && ok_pos < price_pos && price_pos < tags_pos, "item keys must be sorted");

    // 2. Pipelined Content-Length POST followed immediately by GET /ip on the same keep-alive connection
    let pipelined = b"POST /post HTTP/1.1\r\nHost: httpbin.test\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"b\":1,\"a\":2}GET /ip HTTP/1.1\r\nHost: httpbin.test\r\nConnection: close\r\n\r\n";
    stream.write_all(pipelined).expect("write pipelined");
    let mut both = Vec::new();
    stream.read_to_end(&mut both).expect("read both pipelined responses");
    let both_str = String::from_utf8(both).expect("utf8 pipelined");
    assert_eq!(both_str.matches("HTTP/1.1 200 OK\r\n").count(), 2, "expected 2 HTTP 200 responses, got: {both_str}");
    assert!(both_str.contains("\"a\": 2,\n    \"b\": 1"), "both={both_str}");
    assert!(both_str.contains("\"origin\": \"127.0.0.1\""), "both={both_str}");
}
