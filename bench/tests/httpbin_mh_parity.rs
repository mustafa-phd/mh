//! Comprehensive 122+ scenario, CRLF / header-injection security, non-blocking concurrency,
//! buffer-pooling, and 505 + 505 corpus differential parity integration tests for `httpbin_mh`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use bench::httpbin_mh::handlers::{self, DispatchAction};
use bench::httpbin_mh::mt19937::Mt19937;
use bench::httpbin_mh::parity::{
    accepts_any_type, caller_may_not_set, contains_header_ctl, content_type_refusal, is_valid_cookie_name, is_valid_header_name, is_valid_uri_scheme, parse_integer, parse_seconds, request_cookie_host, servable_status,
    set_cookie_error, unsafe_redirect_target,
};
use bench::httpbin_mh::{serve_listener, ConnState, ConnStatePool};
use bench::{parse_json_value, JVal};
use marbhttp_body::codec::{BrotliDecoder, GzipDecoder, StreamCodec, ZlibDecoder, ZstdDecoder};
use marbhttp_body::digest::{Sha256, Sha512};
use marbhttp_header::span::{parse_request_secure, SecureStatus};
use marbhttp_header_secure::base64 as mh_base64;
use marbhttp_header_secure::SecureConfig;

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

    fn send_raw(&self, req: &[u8]) -> HttpResp {
        let mut stream = TcpStream::connect(self.addr).expect("connect");
        stream.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
        stream.write_all(req).expect("write");
        read_http_response(&mut stream, req.starts_with(b"HEAD "))
    }

    fn request(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> HttpResp {
        let mut raw = Vec::with_capacity(256 + body.len());
        let _ = write!(raw, "{method} {path} HTTP/1.1\r\n");
        let mut has_host = false;
        let mut has_cl = false;
        let mut has_te = false;
        let mut has_conn = false;
        for &(k, v) in headers {
            if k.eq_ignore_ascii_case("host") {
                has_host = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                has_cl = true;
            } else if k.eq_ignore_ascii_case("transfer-encoding") {
                has_te = true;
            } else if k.eq_ignore_ascii_case("connection") {
                has_conn = true;
            }
            let _ = write!(raw, "{k}: {v}\r\n");
        }
        if !has_host {
            raw.extend_from_slice(b"Host: localhost\r\n");
        }
        if !body.is_empty() && !has_cl && !has_te {
            let _ = write!(raw, "Content-Length: {}\r\n", body.len());
        }
        if !has_conn {
            raw.extend_from_slice(b"Connection: close\r\n");
        }
        raw.extend_from_slice(b"\r\n");
        raw.extend_from_slice(body);
        self.send_raw(&raw)
    }

    fn get(&self, path: &str) -> HttpResp {
        self.request("GET", path, &[], b"")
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

struct HttpResp {
    status: u16,
    raw_head: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResp {
    fn hdr(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers.iter().find(|(k, _)| k == &lower).map(|(_, v)| v.as_str())
    }

    fn hdrs_all(&self, name: &str) -> Vec<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers.iter().filter(|(k, _)| k == &lower).map(|(_, v)| v.as_str()).collect()
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn read_http_response(stream: &mut TcpStream, is_head: bool) -> HttpResp {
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

    let raw_head = String::from_utf8_lossy(&buf[..head_end - 4]).into_owned();
    let mut lines = raw_head.split("\r\n");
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
    if is_head || status == 204 || status == 304 || (100..200).contains(&status) {
        return HttpResp { status, raw_head, headers, body: Vec::new() };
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
        return HttpResp { status, raw_head, headers, body: decoded };
    }
    if let Some(cl) = content_length {
        while body.len() < cl {
            let n = stream.read(&mut tmp).expect("read cl body");
            assert!(n > 0, "unexpected EOF reading CL body");
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(cl);
    }
    HttpResp { status, raw_head, headers, body }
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
    let mut out = vec![0u8; 128 * 1024];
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

fn hex_sha256(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_sha512(data: &[u8]) -> String {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn httpbin_mh_crlf_and_header_injection_blocked() {
    // Unit-level parity checks
    assert!(!is_valid_header_name(""));
    assert!(!is_valid_header_name("X-Foo\r\nEvil"));
    assert!(!is_valid_header_name("X-Foo: bar"));
    assert!(is_valid_header_name("X-Valid-Header_1"));
    assert!(contains_header_ctl("abc\r\nX-Evil: 1"));
    assert!(contains_header_ctl("abc\nX-Evil: 1"));
    assert!(contains_header_ctl("abc\0def"));
    assert!(!contains_header_ctl("valid\tvalue 123"));
    assert!(set_cookie_error("a=1; Path=/\r\nX-Evil: 1", "localhost").is_some());
    assert!(!is_valid_cookie_name("a\r\nX-Evil"));
    assert!(is_valid_cookie_name("ñ"));
    assert!(is_valid_uri_scheme("https"));
    assert!(!is_valid_uri_scheme("https\r\nX-Evil: 1"));
    assert!(!is_valid_uri_scheme("1http"));

    let srv = TestServer::start();

    // 1. /response-headers CRLF in value
    let r = srv.get("/response-headers?X-Foo=bar%0d%0aX-Injected:%20evil");
    assert_eq!(r.status, 400);
    assert!(r.hdr("x-injected").is_none(), "CRLF injection succeeded: {}", r.raw_head);

    // 2. /response-headers CRLF in name
    let r = srv.get("/response-headers?X-Foo%0d%0aX-Injected=evil");
    assert_eq!(r.status, 400);
    assert!(r.hdr("x-injected").is_none());

    // 3. /response-headers NUL in value
    let r = srv.get("/response-headers?X-Foo=bar%00evil");
    assert_eq!(r.status, 400);

    // 4. /response-headers Set-Cookie attribute CRLF
    let r = srv.get("/response-headers?Set-Cookie=a%3D1%3B%20Path%3D%2F%0d%0aX-Injected%3A%20evil");
    assert_eq!(r.status, 400);
    assert!(r.hdr("x-injected").is_none());

    // 5. /redirect-to CRLF in url
    let r = srv.get("/redirect-to?url=https://example.com/%0d%0aX-Injected:%20evil");
    assert_eq!(r.status, 403);
    assert!(r.hdr("x-injected").is_none());

    // 6. /cookies/set CRLF in cookie name and attr[Path]
    let r = srv.get("/cookies/set?a%0d%0aX-Injected=1");
    assert_eq!(r.status, 400);
    assert!(r.hdr("x-injected").is_none());

    let r = srv.get("/cookies/set?a=1&attr[Path]=/%0d%0aX-Injected:%201");
    assert_eq!(r.status, 400);
    assert!(r.hdr("x-injected").is_none());

    // 7. /cookies/set/<name>/<val> CRLF in name & value
    let r = srv.get("/cookies/set/a%0d%0aX-Injected/1");
    assert_eq!(r.status, 400);
    assert!(r.hdr("x-injected").is_none());

    // Value with CR/LF is safely octal-escaped inside quotes (no raw CR/LF emitted)
    let r = srv.get("/cookies/set/safe/val%0d%0aX-Injected:%201");
    assert_eq!(r.status, 302);
    assert!(r.hdr("x-injected").is_none());
    let sc = r.hdr("set-cookie").expect("set-cookie");
    assert!(!sc.contains('\r') && !sc.contains('\n'), "raw CRLF in Set-Cookie: {sc:?}");

    // 8. /cookies/delete CRLF in name
    let r = srv.get("/cookies/delete?a%0d%0aX-Injected=1");
    assert_eq!(r.status, 400);
    assert!(r.hdr("x-injected").is_none());

    // 9. /etag CRLF injection
    let r = srv.get("/etag/abc%0d%0aX-Injected:%20evil");
    assert_eq!(r.status, 400);
    assert!(r.hdr("x-injected").is_none());

    // 10. Invalid X-Forwarded-Proto falls back to http
    let r = srv.request("GET", "/absolute-redirect/1", &[("X-Forwarded-Proto", "bad scheme")], b"");
    assert_eq!(r.status, 302);
    assert_eq!(r.hdr("location"), Some("http://localhost/get"));
}

#[test]
fn httpbin_mh_122_scenarios_full_endpoint_parity() {
    let srv = TestServer::start();

    // Index, legacy, spec, forms, fixed-content formats + status override & refusal
    for (path, ct) in [
        ("/", "text/html; charset=utf-8"),
        ("/legacy", "text/html; charset=utf-8"),
        ("/forms/post", "text/html; charset=utf-8"),
        ("/spec.json", "application/json"),
        ("/html", "text/html; charset=utf-8"),
        ("/xml", "application/xml"),
        ("/json", "application/json"),
        ("/robots.txt", "text/plain"),
        ("/deny", "text/plain"),
        ("/encoding/utf8", "text/html; charset=utf-8"),
    ] {
        let r = srv.get(path);
        assert_eq!(r.status, 200, "path={path}");
        assert_eq!(r.hdr("content-type"), Some(ct), "path={path}");
        assert_eq!(r.hdr("x-content-type-options"), Some("nosniff"), "path={path}");
        assert!(!r.body.is_empty(), "empty body for {path}");
    }
    assert_eq!(srv.get("/json?status=201").status, 201);
    assert_eq!(srv.get("/json?status=204").status, 400);
    assert_eq!(srv.get("/json?status=302").status, 400);
    assert_eq!(srv.get("/json?status=999").status, 400);

    // /response-headers: inert, renderable refusal, repeated CT, reserved drop, escaping, status, Set-Cookie domain, POST
    let r = srv.get("/response-headers?X-Test=one&X-Test=two");
    assert_eq!(r.status, 200);
    assert_eq!(r.hdrs_all("x-test"), vec!["one", "two"]);
    assert_eq!(srv.get("/response-headers?Content-Type=text/plain").status, 200);
    assert_eq!(srv.get("/response-headers?Content-Type=text/html").status, 400);
    assert_eq!(srv.get("/response-headers?Content-Type=image/svg%2Bxml").status, 400);
    assert_eq!(srv.get("/response-headers?Content-Type=application/xml").status, 400);
    assert_eq!(srv.get("/response-headers?Content-Type=text/javascript").status, 400);
    assert_eq!(srv.get("/response-headers?Content-Type=text/plain&Content-Type=application/json").status, 400);
    assert_eq!(srv.get("/response-headers?Content-Type=not-a-media-type").status, 400);
    let r_esc = srv.get("/response-headers?Content-Type=application/vnd.test&X-Val=%3Cb%3E");
    assert_eq!(r_esc.status, 200);
    assert!(r_esc.text().contains("&lt;b&gt;"), "non-inert CT must escape echo: {}", r_esc.text());
    let r_inert = srv.get("/response-headers?Content-Type=text/plain&X-Val=%3Cb%3E");
    assert_eq!(r_inert.status, 200);
    assert!(r_inert.text().contains("<b>"), "inert CT must not escape echo: {}", r_inert.text());
    let r_res = srv.get("/response-headers?Content-Length=999&Transfer-Encoding=chunked&Refresh=0&Proxy-Evil=1&X-Ok=yes");
    assert_eq!(r_res.status, 200);
    assert!(r_res.hdr("refresh").is_none() && r_res.hdr("proxy-evil").is_none() && r_res.hdr("x-ok") == Some("yes"));
    assert_eq!(srv.request("GET", "/response-headers?Set-Cookie=a%3D1%3B%20Domain%3Dexample.com", &[("Host", "example.com:8080")], b"").status, 200);
    assert_eq!(srv.request("GET", "/response-headers?Set-Cookie=a%3D1%3B%20Domain%3Devil.com", &[("Host", "example.com")], b"").status, 400);
    assert_eq!(srv.get("/response-headers?status=404&X-A=1").status, 404);
    assert_eq!(srv.get("/response-headers?status=204").status, 400);
    assert_eq!(srv.get("/response-headers?status=302&Location=/get").status, 400);
    assert_eq!(srv.request("POST", "/response-headers?X-Post=1", &[], b"").status, 200);

    // /headers show_env & duplicate header joining
    let r_no_env = srv.request("GET", "/headers", &[("X-Request-Id", "secret"), ("X-Dup", "a"), ("X-Dup", "b")], b"");
    assert_eq!(r_no_env.status, 200);
    assert!(!r_no_env.text().contains("X-Request-Id") && r_no_env.text().contains("\"X-Dup\": \"a,b\""));
    let r_env = srv.request("GET", "/headers?show_env=1", &[("X-Request-Id", "secret")], b"");
    assert!(r_env.text().contains("\"X-Request-Id\": \"secret\""));

    // /post, /put, /patch, /delete, /anything, QUERY method, binary, form, multipart, 405
    for (m, p) in [("POST", "/post"), ("PUT", "/put"), ("PATCH", "/patch"), ("DELETE", "/delete"), ("QUERY", "/anything"), ("POST", "/anything/sub/path")] {
        let r = srv.request(m, p, &[("Content-Type", "application/json")], br#"{"b":2,"a":1}"#);
        assert_eq!(r.status, 200, "{m} {p}");
        assert!(r.text().contains("\"a\": 1") && r.text().contains("\"b\": 2"));
    }
    assert_eq!(srv.request("GET", "/post", &[], b"").status, 405);
    let r_bin = srv.request("POST", "/post", &[("Content-Type", "application/octet-stream")], &[0xff, 0x00, 0xfe]);
    assert_eq!(r_bin.status, 200);
    assert!(r_bin.text().contains("data:application/octet-stream;base64,/wD+"));
    let r_form = srv.request("POST", "/post", &[("Content-Type", "application/x-www-form-urlencoded")], b"k1=v1&k2=a+b");
    assert!(r_form.text().contains("\"k1\": \"v1\"") && r_form.text().contains("\"k2\": \"a b\""));
    let mp_body = b"--BOUND\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\nhello\r\n--BOUND\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nfile1\r\n--BOUND\r\nContent-Disposition: form-data; name=\"f\"; filename=\"b.txt\"\r\n\r\nfile2\r\n--BOUND--\r\n";
    let r_mp = srv.request("POST", "/post", &[("Content-Type", "multipart/form-data; boundary=BOUND")], mp_body);
    assert_eq!(r_mp.status, 200);
    assert!(r_mp.text().contains("\"field\": \"hello\"") && r_mp.text().contains("\"file1\"") && r_mp.text().contains("\"file2\""));

    // /dump/request with arbitrary method
    let r_dump = srv.request("MKCOL", "/dump/request?x=1", &[("X-Custom", "yes")], b"payload");
    assert_eq!(r_dump.status, 200);
    assert!(r_dump.text().starts_with("MKCOL /dump/request?x=1 HTTP/1.1\r\n") && r_dump.text().ends_with("payload"));

    // CORS & OPTIONS preflight
    let r_cors = srv.request("OPTIONS", "/get", &[("Origin", "https://app.example"), ("Access-Control-Request-Headers", "X-Token")], b"");
    assert_eq!(r_cors.status, 200);
    assert_eq!(r_cors.hdr("access-control-allow-origin"), Some("https://app.example"));
    assert_eq!(r_cors.hdr("access-control-allow-credentials"), Some("true"));
    assert_eq!(r_cors.hdr("access-control-allow-headers"), Some("X-Token"));
    assert_eq!(r_cors.hdr("allow"), Some("GET, HEAD, OPTIONS"));

    // /base64 (valid, URL-safe, markup as text/plain, invalid)
    let r_b64 = srv.get("/base64/PGgxPmhpPC9oMT4=");
    assert_eq!((r_b64.status, r_b64.hdr("content-type"), r_b64.body.as_slice()), (200, Some("text/plain; charset=utf-8"), b"<h1>hi</h1>".as_slice()));
    assert!(srv.get("/base64/abc").text().contains("Incorrect Base64"));

    // /links/<n> & /links/<n>/<offset>
    let r_l0 = srv.get("/links/5");
    assert_eq!((r_l0.status, r_l0.hdr("location")), (302, Some("/links/5/0")));
    let r_l1 = srv.get("/links/3/1");
    assert_eq!(r_l1.status, 200);
    assert!(r_l1.text().contains("<a href='/links/3/0'>0</a> 1 <a href='/links/3/2'>2</a>"));

    // /status/<code> (opt-in body, Accept negotiation, trailing path, weighted, invalid)
    assert_eq!(srv.get("/status/200/trailing").status, 200);
    assert_eq!(srv.get("/status/402").status, 402);
    assert_eq!(srv.get("/status/406").status, 406);
    assert_eq!(srv.get("/status/407").hdr("proxy-authenticate"), Some("Basic realm=\"Fake Realm\""));
    let r_sb_txt = srv.request("GET", "/status/404?body=1", &[("Accept", "text/plain")], b"");
    assert_eq!((r_sb_txt.status, r_sb_txt.hdr("content-type"), r_sb_txt.body.as_slice()), (404, Some("text/plain"), b"404 Not Found\n".as_slice()));
    let r_sb_json = srv.request("GET", "/status/404?body=1", &[("Accept", "application/json")], b"");
    assert_eq!((r_sb_json.status, r_sb_json.hdr("content-type")), (404, Some("application/json")));
    assert!(r_sb_json.text().contains("\"code\": 404") && r_sb_json.text().contains("\"description\": \"Not Found\""));
    assert_eq!(srv.get("/status/201:1,202:0").status, 201);
    assert_eq!(srv.get("/status/notacode").status, 400);

    // /cache, /cache/<n>, /etag/<etag>
    let r_c = srv.get("/cache");
    assert_eq!(r_c.status, 200);
    assert!(r_c.hdr("last-modified").is_some() && r_c.hdr("etag").is_some());
    assert_eq!(srv.request("GET", "/cache", &[("If-None-Match", "\"x\"")], b"").status, 304);
    assert_eq!(srv.get("/cache/60").hdr("cache-control"), Some("public, max-age=60"));
    assert_eq!(srv.request("GET", "/etag/abc", &[("If-None-Match", "abc")], b"").status, 304);
    assert_eq!(srv.request("GET", "/etag/abc", &[("If-None-Match", "W/\"abc\"")], b"").status, 304);
    assert_eq!(srv.request("GET", "/etag/abc", &[("If-None-Match", "*")], b"").status, 304);
    assert_eq!(srv.request("GET", "/etag/abc", &[("If-None-Match", "other")], b"").status, 200);
    assert_eq!(srv.request("GET", "/etag/abc", &[("If-Match", "abc")], b"").status, 200);
    assert_eq!(srv.request("GET", "/etag/abc", &[("If-Match", "other")], b"").status, 412);

    // /range/<n> (full, first N, open-ended, suffix, with params, out-of-bounds, 404)
    assert_eq!((srv.get("/range/26").status, srv.get("/range/26").body.len()), (200, 26));
    let r_rg = srv.request("GET", "/range/100?duration=1.5&chunk_size=5", &[("Range", "bytes=10-24")], b"");
    assert_eq!((r_rg.status, r_rg.body.as_slice()), (206, b"klmnopqrstuvwxy".as_slice()));
    let r_ro = srv.request("GET", "/range/26", &[("Range", "bytes=20-")], b"");
    assert_eq!((r_ro.status, r_ro.body.as_slice()), (206, b"uvwxyz".as_slice()));
    let r_rs = srv.request("GET", "/range/26", &[("Range", "bytes=-5")], b"");
    assert_eq!((r_rs.status, r_rs.body.as_slice()), (206, b"vwxyz".as_slice()));
    assert_eq!(srv.request("GET", "/range/26", &[("Range", "bytes=10-5")], b"").status, 416);
    assert_eq!(srv.get("/range/0").status, 404);

    // /redirect*, /redirect-to (public, relative, UTF-8, POST form, status_code, SSRF refusals)
    assert_eq!((srv.get("/redirect/1").status, srv.get("/redirect/1").hdr("location")), (302, Some("/get")));
    assert_eq!(srv.get("/redirect/2?absolute=true").hdr("location"), Some("http://localhost/absolute-redirect/1"));
    assert_eq!(srv.get("/relative-redirect/1").hdr("location"), Some("/get"));
    assert_eq!(srv.get("/absolute-redirect/1").hdr("location"), Some("http://localhost/get"));
    assert_eq!(srv.get("/redirect/0").status, 500);
    let r_rt = srv.get("/redirect-to?url=https://example.com/caf%C3%A9&status_code=307");
    assert_eq!((r_rt.status, r_rt.hdr("location")), (307, Some("https://example.com/caf%C3%A9")));
    assert_eq!(srv.request("POST", "/redirect-to", &[("Content-Type", "application/x-www-form-urlencoded")], b"url=%2Fget&status_code=303").status, 303);
    assert_eq!(srv.get("/redirect-to").status, 400);
    assert_eq!(srv.get("/redirect-to?url=https://example.com&status_code=abc").status, 400);
    for bad_target in ["http://127.0.0.1/", "http://localhost/", "http://169.254.169.254/latest/meta-data/", "http://[::1]/", "http://0x7f000001/", "javascript:alert(1)", "//127.0.0.1/x", "relative/no/leading/slash"] {
        let r_bad = srv.get(&format!("/redirect-to?url={bad_target}"));
        assert_eq!(r_bad.status, 403, "SSRF target should be blocked: {bad_target}");
    }

    // /cookies/set, /cookies/delete, attributes, TLS proxy Secure flag
    let r_cs = srv.request("GET", "/cookies/set?a=1&attr[Path]=/app&attr[HttpOnly]=1&attr[SameSite]=Strict", &[("X-Forwarded-Proto", "https")], b"");
    assert_eq!(r_cs.status, 302);
    let sc = r_cs.hdr("set-cookie").expect("set-cookie");
    assert!(sc.contains("a=1") && sc.contains("Secure") && sc.contains("HttpOnly") && sc.contains("Path=/app") && sc.contains("SameSite=Strict"), "sc={sc}");
    assert_eq!(srv.get("/cookies/set?a=1&attr[Domain]=evil.com").status, 400);
    let r_cd = srv.get("/cookies/delete?a=1");
    assert_eq!(r_cd.status, 302);
    assert!(r_cd.hdr("set-cookie").unwrap_or("").contains("Max-Age=0"));

    // /digest-auth (SHA-256 and SHA-512 end-to-end challenge + authenticated response)
    for alg in ["SHA-256", "SHA-512"] {
        let path = format!("/digest-auth/auth/alice/secret/{alg}");
        let chal = srv.get(&path);
        assert_eq!(chal.status, 401);
        let www = chal.hdr("www-authenticate").expect("www-authenticate");
        assert!(www.contains(&format!("algorithm={alg}")), "www={www}");
        let nonce = www.split("nonce=\"").nth(1).and_then(|s| s.split('"').next()).expect("nonce");
        let realm = "me@kennethreitz.com";
        let hash = |s: &str| if alg == "SHA-256" { hex_sha256(s.as_bytes()) } else { hex_sha512(s.as_bytes()) };
        let ha1 = hash(&format!("alice:{realm}:secret"));
        let ha2 = hash(&format!("GET:{path}"));
        let nc = "00000001";
        let cnonce = "abcdef0123456789";
        let resp = hash(&format!("{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}"));
        let auth = format!("Digest username=\"alice\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{path}\", qop=auth, nc={nc}, cnonce=\"{cnonce}\", response=\"{resp}\", algorithm={alg}");
        let ok = srv.request("GET", &path, &[("Authorization", &auth)], b"");
        assert_eq!(ok.status, 200, "digest auth failed for {alg}");
        assert!(ok.text().contains("\"authenticated\": true"));
    }

    // /image negotiation & fixed image endpoints
    for (accept, exp_ct, exp_status) in
        [("image/png", "image/png", 200), ("image/jpeg", "image/jpeg", 200), ("image/webp", "image/webp", 200), ("image/svg+xml", "image/svg+xml", 200), ("*/*", "image/png", 200), ("text/plain", "application/json", 406)]
    {
        let r = srv.request("GET", "/image?status=201", &[("Accept", accept)], b"");
        let want_st = if exp_status == 406 { 406 } else { 201 };
        assert_eq!((r.status, r.hdr("content-type")), (want_st, Some(exp_ct)), "accept={accept}");
    }
    for (p, ct) in [("/image/png", "image/png"), ("/image/jpeg", "image/jpeg"), ("/image/webp", "image/webp"), ("/image/svg", "image/svg+xml")] {
        let r = srv.get(p);
        assert_eq!((r.status, r.hdr("content-type")), (200, Some(ct)));
    }

    // /stream/<n>, /drip (non-blocking timer), /delay/<n>
    let r_st = srv.get("/stream/3");
    assert_eq!(r_st.status, 200);
    assert_eq!(r_st.text().lines().count(), 3);
    let r_dr = srv.get("/drip?duration=0.02&numbytes=4&delay=0&code=201&chunked=true");
    assert_eq!((r_dr.status, r_dr.body.as_slice()), (201, b"****".as_slice()));
    assert!(r_dr.hdr("server-timing").is_some());
    assert_eq!(srv.get("/drip?numbytes=0&duration=0").status, 400);
    assert_eq!(srv.get("/delay/-1").status, 400);
    assert_eq!(srv.get("/delay/abc").status, 400);
    let r_dl = srv.get("/delay/0.02");
    assert_eq!(r_dl.status, 200);
    assert!(r_dl.hdr("server-timing").unwrap_or("").contains("initial_delay;dur=20.00"));
}

#[test]
fn httpbin_mh_nonblocking_concurrency_pipelining_and_pool_reuse() {
    // 1. ConnStatePool recycles states and caps oversized buffers
    let mut pool = ConnStatePool::new(4);
    let mut s1 = pool.acquire();
    s1.resp_buf.reserve(256 * 1024);
    s1.resp_buf.extend_from_slice(&[b'x'; 128 * 1024]);
    pool.release(s1);
    assert_eq!(pool.pooled_len(), 1);
    let s2 = pool.acquire();
    assert_eq!(pool.pooled_len(), 0);
    assert!(s2.resp_buf.is_empty() && s2.resp_buf.capacity() <= 64 * 1024);

    let srv = TestServer::start();

    // 2. Concurrent non-blocking /delay/0.06 requests: 8 concurrent requests must complete in parallel (< 0.35s, not 0.48s+)
    let t0 = Instant::now();
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let addr = srv.addr;
            thread::spawn(move || {
                let mut stream = TcpStream::connect(addr).expect("connect delay");
                stream.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
                stream.write_all(b"GET /delay/0.06 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").expect("write");
                let r = read_http_response(&mut stream, false);
                assert_eq!(r.status, 200);
            })
        })
        .collect();
    for h in handles {
        h.join().expect("delay worker");
    }
    assert!(t0.elapsed() < Duration::from_millis(350), "delays serialized instead of running concurrently on event loop: {:?}", t0.elapsed());

    // 3. HTTP/1.1 pipelining on a single keep-alive TCP connection
    let mut stream = TcpStream::connect(srv.addr).expect("connect pipeline");
    stream.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    stream.write_all(b"GET /ip HTTP/1.1\r\nHost: localhost\r\n\r\nGET /uuid HTTP/1.1\r\nHost: localhost\r\n\r\nGET /status/204 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").expect("write pipeline");
    let mut all = Vec::new();
    stream.read_to_end(&mut all).expect("read pipelined responses");
    let all_str = String::from_utf8_lossy(&all);
    let resp_starts: Vec<usize> = all_str.match_indices("HTTP/1.1 ").map(|(i, _)| i).collect();
    assert_eq!(resp_starts.len(), 3, "expected 3 pipelined HTTP/1.1 responses, got: {all_str}");
    assert!(all_str[resp_starts[0]..resp_starts[1]].starts_with("HTTP/1.1 200 "));
    assert!(all_str[resp_starts[0]..resp_starts[1]].contains("\"origin\""));
    assert!(all_str[resp_starts[1]..resp_starts[2]].starts_with("HTTP/1.1 200 "));
    assert!(all_str[resp_starts[1]..resp_starts[2]].contains("\"uuid\""));
    assert!(all_str[resp_starts[2]..].starts_with("HTTP/1.1 204 "));

    // 4. High-concurrency wave (24 concurrent connections x 5 keep-alive requests = 120 requests)
    let workers: Vec<_> = (0..24)
        .map(|w| {
            let addr = srv.addr;
            thread::spawn(move || {
                let mut s = TcpStream::connect(addr).expect("connect wave");
                s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
                for i in 0..5 {
                    let conn = if i == 4 { "close" } else { "keep-alive" };
                    let req = format!("GET /get?w={w}&i={i} HTTP/1.1\r\nHost: localhost\r\nConnection: {conn}\r\n\r\n");
                    s.write_all(req.as_bytes()).expect("write wave");
                    let r = read_http_response(&mut s, false);
                    assert_eq!(r.status, 200);
                    assert!(r.text().contains(&format!("\"w\": \"{w}\"")));
                }
            })
        })
        .collect();
    for w in workers {
        w.join().expect("wave worker");
    }
}

struct CorpusRow {
    id: u64,
    family: String,
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

fn load_corpus(rel: &str) -> Vec<CorpusRow> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    let content = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut rows = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let val = parse_json_value(line).unwrap_or_else(|e| panic!("{rel}:{} invalid JSON: {e}", idx + 1));
        let JVal::Obj(entries) = val else { panic!("{rel}:{} expected object", idx + 1) };
        let mut id = 0u64;
        let mut family = String::new();
        let mut method = String::new();
        let mut req_path = String::new();
        let mut headers = Vec::new();
        let mut body = String::new();
        for (k, v) in entries {
            match (k.as_str(), v) {
                ("id", JVal::Num(n)) => id = n.parse().unwrap_or(0),
                ("family", JVal::Str(s)) => family = s,
                ("method", JVal::Str(s)) => method = s,
                ("path", JVal::Str(s)) => req_path = s,
                ("body", JVal::Str(s)) => body = s,
                ("headers", JVal::Arr(arr)) => {
                    for item in arr {
                        if let JVal::Arr(pair) = item
                            && pair.len() == 2
                            && let (Some(hk), Some(hv)) = (pair[0].as_str(), pair[1].as_str())
                        {
                            headers.push((hk.to_owned(), hv.to_owned()));
                        }
                    }
                }
                _ => {}
            }
        }
        rows.push(CorpusRow { id, family, method, path: req_path, headers, body });
    }
    rows
}

fn is_inf_delay_path(path: &str) -> bool {
    if let Some(rest) = path.strip_prefix("/delay/") {
        let lower = rest.to_ascii_lowercase();
        matches!(lower.as_str(), "inf" | "+inf" | "infinity" | "+infinity")
    } else {
        false
    }
}

fn decode_corpus_base64(input: &str) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(clean.len().is_multiple_of(4), "corpus base64 length not multiple of 4: {}", clean.len());
    let pad = mh_base64::pad_len(&clean).expect("valid corpus base64 padding");
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    let mut off = 0usize;
    while off < clean.len() {
        let is_last = off + 4 == clean.len();
        let (v0, e0) = mh_base64::ct_val(clean[off]);
        let (v1, e1) = mh_base64::ct_val(clean[off + 1]);
        assert!(e0 == 0 && e1 == 0, "invalid corpus base64 byte");
        let (v2, v3, n_out) = if is_last && pad == 2 {
            (0, 0, 1)
        } else if is_last && pad == 1 {
            let (v2, e2) = mh_base64::ct_val(clean[off + 2]);
            assert!(e2 == 0, "invalid corpus base64 byte");
            (v2, 0, 2)
        } else {
            let (v2, e2) = mh_base64::ct_val(clean[off + 2]);
            let (v3, e3) = mh_base64::ct_val(clean[off + 3]);
            assert!(e2 == 0 && e3 == 0, "invalid corpus base64 byte");
            (v2, v3, 3)
        };
        let mut triple = [0u8; 3];
        mh_base64::decode_quad([v0, v1, v2, v3], &mut triple);
        out.extend_from_slice(&triple[..n_out]);
        off += 4;
    }
    out
}

fn jval_field<'a>(val: &'a JVal, key: &str) -> Option<&'a JVal> {
    if let JVal::Obj(entries) = val {
        entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    } else {
        None
    }
}

fn query_param<'a>(path: &'a str, key: &str) -> Option<&'a str> {
    let q = path.split_once('?')?.1;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k.eq_ignore_ascii_case(key)
        {
            return Some(v);
        }
    }
    None
}

fn req_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

fn assert_json_keys(val: &JVal, keys: &[&str], ctx: &str) {
    for &k in keys {
        assert!(jval_field(val, k).is_some(), "{ctx}: missing JSON key {k:?}");
    }
}

fn is_uuid_v4_str(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b[14] == b'4'
        && matches!(b[19], b'8' | b'9' | b'a' | b'b')
        && b.iter().enumerate().all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

fn verify_corpus_row(rel: &str, row: &CorpusRow, body_bytes: &[u8], resp: &HttpResp) {
    let ctx = format!("{rel} row {} [{}] ({} {})", row.id, row.family, row.method, row.path);

    // No CRLF injection in any header name or value
    for (hk, hv) in &resp.headers {
        assert!(!hk.contains('\r') && !hk.contains('\n') && !hv.contains('\r') && !hv.contains('\n'), "{ctx}: CRLF in header {hk}: {hv}");
    }
    // Every non-parser-error response includes X-Content-Type-Options: nosniff
    if resp.status != 400 || resp.hdr("server") == Some("mh-httpbin") {
        assert_eq!(resp.hdr("x-content-type-options"), Some("nosniff"), "{ctx}: missing nosniff");
    }
    if row.method == "HEAD" {
        assert!(resp.body.is_empty(), "{ctx}: HEAD response must have empty body");
        assert!((200..=599).contains(&resp.status), "{ctx}: invalid HEAD status {}", resp.status);
        return;
    }
    if row.method == "OPTIONS" && row.family != "status" && row.family != "not-found" && row.family != "dump" {
        assert_eq!(resp.status, 200, "{ctx}: OPTIONS should return 200");
        assert!(resp.hdr("allow").is_some(), "{ctx}: OPTIONS missing Allow header");
        return;
    }

    match row.family.as_str() {
        "get" => {
            if row.method != "GET" {
                assert_eq!(resp.status, 405, "{ctx}: disallowed method on /get should return 405");
                assert!(resp.hdr("allow").is_some(), "{ctx}: 405 missing Allow header");
                return;
            }
            assert_eq!(resp.status, 200, "{ctx}");
            assert_eq!(resp.hdr("content-type"), Some("application/json"), "{ctx}");
            let j = parse_json_value(&resp.text()).unwrap_or_else(|e| panic!("{ctx}: invalid JSON: {e}"));
            assert_json_keys(&j, &["args", "headers", "origin", "url"], &ctx);
            if let Some(xff) = req_header(&row.headers, "x-forwarded-for") {
                assert_eq!(jval_field(&j, "origin").and_then(JVal::as_str), Some(xff), "{ctx}: origin mismatch");
            }
        }
        "post" | "put" | "patch" | "delete" | "anything" => {
            if row.family != "anything" && !row.method.eq_ignore_ascii_case(&row.family) {
                assert_eq!(resp.status, 405, "{ctx}: disallowed method on /{} should return 405", row.family);
                assert!(resp.hdr("allow").is_some(), "{ctx}: 405 missing Allow header");
                return;
            }
            assert_eq!(resp.status, 200, "{ctx}");
            assert_eq!(resp.hdr("content-type"), Some("application/json"), "{ctx}");
            let j = parse_json_value(&resp.text()).unwrap_or_else(|e| panic!("{ctx}: invalid JSON: {e}"));
            assert_json_keys(&j, &["args", "data", "files", "form", "headers", "json", "origin", "url"], &ctx);
            if row.family == "anything" {
                assert_eq!(jval_field(&j, "method").and_then(JVal::as_str), Some(row.method.as_str()), "{ctx}: method mismatch");
            }
            if !body_bytes.is_empty() {
                let ct = req_header(&row.headers, "content-type").unwrap_or("").to_ascii_lowercase();
                if ct.starts_with("application/json") && std::str::from_utf8(body_bytes).ok().is_some_and(|s| parse_json_value(s).is_ok()) {
                    assert!(!matches!(jval_field(&j, "json"), Some(JVal::Null) | None), "{ctx}: valid JSON body should populate json field");
                } else if ct.starts_with("application/x-www-form-urlencoded") {
                    if let Some(JVal::Obj(entries)) = jval_field(&j, "form") {
                        assert!(!entries.is_empty(), "{ctx}: form-urlencoded body should populate form");
                    } else {
                        panic!("{ctx}: form should be object");
                    }
                } else if ct.starts_with("multipart/form-data") {
                    let has_form = matches!(jval_field(&j, "form"), Some(JVal::Obj(e)) if !e.is_empty());
                    let has_files = matches!(jval_field(&j, "files"), Some(JVal::Obj(e)) if !e.is_empty());
                    assert!(has_form || has_files, "{ctx}: multipart body should populate form or files");
                } else if std::str::from_utf8(body_bytes).is_err() {
                    let data_s = jval_field(&j, "data").and_then(JVal::as_str).unwrap_or("");
                    assert!(data_s.starts_with("data:application/octet-stream;base64,"), "{ctx}: binary body should be base64 data URI, got {data_s:?}");
                }
            }
        }
        "headers" => {
            assert_eq!(resp.status, 200, "{ctx}");
            let j = parse_json_value(&resp.text()).unwrap_or_else(|e| panic!("{ctx}: invalid JSON: {e}"));
            assert!(matches!(jval_field(&j, "headers"), Some(JVal::Obj(_))), "{ctx}: missing headers object");
        }
        "ip" => {
            assert_eq!(resp.status, 200, "{ctx}");
            let j = parse_json_value(&resp.text()).unwrap_or_else(|e| panic!("{ctx}: invalid JSON: {e}"));
            assert!(jval_field(&j, "origin").and_then(JVal::as_str).is_some_and(|s| !s.is_empty()), "{ctx}: missing origin");
        }
        "user-agent" => {
            assert_eq!(resp.status, 200, "{ctx}");
            let j = parse_json_value(&resp.text()).unwrap_or_else(|e| panic!("{ctx}: invalid JSON: {e}"));
            assert!(jval_field(&j, "user-agent").is_some(), "{ctx}: missing user-agent");
        }
        "uuid" => {
            assert_eq!(resp.status, 200, "{ctx}");
            let j = parse_json_value(&resp.text()).unwrap_or_else(|e| panic!("{ctx}: invalid JSON: {e}"));
            let u = jval_field(&j, "uuid").and_then(JVal::as_str).unwrap_or("");
            assert!(is_uuid_v4_str(u), "{ctx}: invalid UUID v4: {u:?}");
        }
        "cookies" => {
            assert_eq!(resp.status, 200, "{ctx}");
            let j = parse_json_value(&resp.text()).unwrap_or_else(|e| panic!("{ctx}: invalid JSON: {e}"));
            assert!(matches!(jval_field(&j, "cookies"), Some(JVal::Obj(_))), "{ctx}: missing cookies object");
        }
        "cookies-set" | "cookies-delete" => {
            assert!(matches!(resp.status, 302 | 400), "{ctx}: unexpected status {}", resp.status);
            if resp.status == 302 {
                assert_eq!(resp.hdr("location"), Some("/cookies"), "{ctx}: expected redirect to /cookies");
            }
        }
        "gzip" | "deflate" | "brotli" | "zstd" => {
            assert_eq!(resp.status, 200, "{ctx}");
            let (exp_enc, exp_flag) = match row.family.as_str() {
                "gzip" => ("gzip", "gzipped"),
                "deflate" => ("deflate", "deflated"),
                "brotli" => ("br", "brotli"),
                _ => ("zstd", "zstd"),
            };
            assert_eq!(resp.hdr("content-encoding"), Some(exp_enc), "{ctx}");
            let dec = match exp_enc {
                "gzip" => decompress_all(GzipDecoder::new(), &resp.body),
                "deflate" => decompress_all(ZlibDecoder::new(), &resp.body),
                "br" => decompress_all(BrotliDecoder::new(), &resp.body),
                _ => decompress_all(ZstdDecoder::new(), &resp.body),
            };
            let j = parse_json_value(&String::from_utf8_lossy(&dec)).unwrap_or_else(|e| panic!("{ctx}: invalid decompressed JSON: {e}"));
            assert!(matches!(jval_field(&j, exp_flag), Some(JVal::Bool(true))), "{ctx}: missing {exp_flag}=true");
            assert_json_keys(&j, &["headers", "method", "origin"], &ctx);
        }
        "bytes" | "stream-bytes" => {
            assert_eq!(resp.status, 200, "{ctx}");
            assert_eq!(resp.hdr("content-type"), Some("application/octet-stream"), "{ctx}");
            let path_only = row.path.split('?').next().unwrap_or(&row.path);
            let n_str = path_only.rsplit('/').next().unwrap_or("0");
            let expected_len = n_str.parse::<usize>().unwrap_or(0).min(100 * 1024);
            assert_eq!(resp.body.len(), expected_len, "{ctx}: byte length mismatch");
            if let Some(seed) = query_param(&row.path, "seed")
                && let Some(mut rng) = Mt19937::from_decimal_seed(seed)
            {
                let mut want = vec![0u8; expected_len];
                rng.fill_py_bytes(&mut want);
                assert_eq!(resp.body, want, "{ctx}: seeded MT19937 mismatch for seed={seed}");
            }
        }
        "range" => {
            assert!(matches!(resp.status, 200 | 206 | 404 | 416), "{ctx}: unexpected range status {}", resp.status);
            if matches!(resp.status, 206 | 416) {
                assert!(resp.hdr("content-range").is_some(), "{ctx}: missing Content-Range");
            }
            if resp.status == 200 {
                for (i, &b) in resp.body.iter().enumerate() {
                    assert_eq!(b, b'a' + (i % 26) as u8, "{ctx}: range byte mismatch at {i}");
                }
            }
        }
        "drip" => {
            let query = row.path.split_once('?').map_or("", |(_, q)| q);
            let pairs = decode_query_pairs(query);
            let param = |k: &str| pairs.iter().find(|(pk, _)| pk.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str());
            let dur_ok = param("duration").is_none_or(|s| s.parse::<f64>().is_ok_and(|v| v.is_finite() && v >= 0.0));
            let nb = match param("numbytes") {
                Some(s) => s.parse::<i64>().ok(),
                None => Some(10),
            };
            let code = match param("code") {
                Some(s) => s.parse::<u16>().ok().filter(|c| (100..=599).contains(c)),
                None => Some(200),
            };
            let expected_status = if !dur_ok || nb.is_none() {
                500
            } else if nb.unwrap_or(0) <= 0 {
                400
            } else {
                code.unwrap_or(500)
            };
            assert_eq!(resp.status, expected_status, "{ctx}: expected exact drip status {expected_status}, got {}", resp.status);
            if expected_status != 400 && expected_status != 500 {
                let want_len = (nb.unwrap_or(0) as usize).min(10 * 1024 * 1024);
                assert!(resp.hdr("server-timing").is_some(), "{ctx}: missing drip Server-Timing");
                assert_eq!(resp.body.len(), want_len, "{ctx}: drip body length mismatch");
                assert!(resp.body.iter().all(|&b| b == b'*'), "{ctx}: drip body must be all '*'");
            }
        }
        "delay" => {
            let path_only = row.path.split('?').next().unwrap_or(&row.path);
            let raw_seg = path_only.strip_prefix("/delay/").unwrap_or("");
            let expected_status = match parse_seconds(raw_seg) {
                Ok(v) if v >= 0.0 => 200,
                _ => 400,
            };
            assert_eq!(resp.status, expected_status, "{ctx}: expected exact delay status {expected_status}, got {}", resp.status);
            if expected_status == 200 {
                assert!(resp.hdr("server-timing").is_some(), "{ctx}: missing Server-Timing");
                let j = parse_json_value(&resp.text()).unwrap_or_else(|e| panic!("{ctx}: invalid delay JSON: {e}"));
                assert_json_keys(&j, &["args", "headers", "origin", "url"], &ctx);
            }
        }
        "stream" => {
            assert_eq!(resp.status, 200, "{ctx}");
            let path_only = row.path.split('?').next().unwrap_or(&row.path);
            let expected_lines = path_only.rsplit('/').next().and_then(|s| s.parse::<usize>().ok()).unwrap_or(0).min(100);
            let text = resp.text();
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(lines.len(), expected_lines, "{ctx}: stream line count mismatch");
            for (i, line) in lines.iter().enumerate() {
                let j = parse_json_value(line).unwrap_or_else(|e| panic!("{ctx}: stream line {i} invalid JSON: {e}"));
                assert_eq!(jval_field(&j, "id").and_then(|v| if let JVal::Num(n) = v { n.parse::<usize>().ok() } else { None }), Some(i), "{ctx}: stream id mismatch");
            }
        }
        "dump" => {
            assert_eq!(resp.status, 200, "{ctx}");
            assert!(resp.body.starts_with(format!("{} {} HTTP/1.1\r\n", row.method, row.path).as_bytes()), "{ctx}: dump prefix mismatch");
            assert!(resp.body.ends_with(body_bytes), "{ctx}: dump decoded body suffix mismatch");
        }
        "base64" => {
            if row.path == "/base64/" {
                assert_eq!(resp.status, 404, "{ctx}: empty /base64/ should 404");
            } else {
                assert_eq!(resp.status, 200, "{ctx}");
                assert!(matches!(resp.hdr("content-type"), Some("text/html; charset=utf-8" | "text/plain; charset=utf-8")), "{ctx}: unexpected base64 content-type: {:?}", resp.hdr("content-type"));
            }
        }
        "links" => {
            assert!(matches!(resp.status, 200 | 302), "{ctx}: unexpected links status {}", resp.status);
            if resp.status == 302 {
                assert!(resp.hdr("location").is_some(), "{ctx}: missing Location");
            } else {
                assert!(resp.text().contains("<html>"), "{ctx}: expected HTML links page");
            }
        }
        "redirect" | "relative-redirect" | "absolute-redirect" => {
            if row.method != "GET" {
                assert_eq!(resp.status, 405, "{ctx}: non-GET redirect should return 405");
                assert!(resp.hdr("allow").is_some(), "{ctx}: 405 missing Allow");
                return;
            }
            let path_only = row.path.split('?').next().unwrap_or(&row.path);
            let n = path_only.rsplit('/').next().and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
            let expected_status = if n == 0 { 500 } else { 302 };
            assert_eq!(resp.status, expected_status, "{ctx}: expected exact redirect status {expected_status}, got {}", resp.status);
            if expected_status == 302 {
                assert!(resp.hdr("location").is_some(), "{ctx}: missing Location");
            }
        }
        "redirect-to" => {
            let query = row.path.split_once('?').map_or("", |(_, q)| q);
            let mut pairs = decode_query_pairs(query);
            if !body_bytes.is_empty()
                && let Ok(body_str) = std::str::from_utf8(body_bytes)
            {
                pairs.extend(decode_query_pairs(body_str));
            }
            let url = pairs.iter().find(|(k, _)| k == "url").map(|(_, v)| v.as_str()).unwrap_or("");
            let status_arg = pairs.iter().find(|(k, _)| k == "status_code").map(|(_, v)| v.as_str()).unwrap_or("");
            let expected_status = if url.is_empty() {
                400
            } else if unsafe_redirect_target(url).is_some() {
                403
            } else if status_arg.is_empty() {
                302
            } else {
                match parse_integer(status_arg) {
                    Ok(code) if (300..400).contains(&code) => code as u16,
                    Ok(_) => 302,
                    Err(_) => 400,
                }
            };
            assert_eq!(resp.status, expected_status, "{ctx}: expected exact redirect-to status {expected_status}, got {}", resp.status);
            if (300..400).contains(&expected_status) {
                assert!(resp.hdr("location").is_some(), "{ctx}: missing Location");
            }
        }
        "basic-auth" | "bearer" | "digest-auth" => {
            assert!(matches!(resp.status, 200 | 401 | 404), "{ctx}: unexpected auth status {}", resp.status);
            if resp.status == 401 {
                assert!(resp.hdr("www-authenticate").is_some(), "{ctx}: missing WWW-Authenticate");
            } else if resp.status == 200 {
                let j = parse_json_value(&resp.text()).unwrap_or_else(|e| panic!("{ctx}: invalid auth JSON: {e}"));
                assert!(matches!(jval_field(&j, "authenticated"), Some(JVal::Bool(true))), "{ctx}: expected authenticated=true");
            }
        }
        "hidden-basic-auth" => {
            assert!(matches!(resp.status, 200 | 404), "{ctx}: unexpected hidden-basic-auth status {}", resp.status);
        }
        "cache" => {
            assert!(matches!(resp.status, 200 | 304), "{ctx}: unexpected cache status {}", resp.status);
            if resp.status == 200 {
                assert!(resp.hdr("etag").is_some() && resp.hdr("last-modified").is_some(), "{ctx}: missing cache validators");
            }
        }
        "cache-n" => {
            let seg = row.path.split('?').next().unwrap_or(&row.path).strip_prefix("/cache/").unwrap_or("");
            if seg.parse::<u64>().is_ok() {
                assert_eq!(resp.status, 200, "{ctx}");
                assert!(resp.hdr("cache-control").is_some_and(|v| v.starts_with("public, max-age=")), "{ctx}: missing Cache-Control");
            } else {
                assert_eq!(resp.status, 404, "{ctx}: invalid /cache/<n> should 404");
            }
        }
        "etag" => {
            assert!(matches!(resp.status, 200 | 304 | 412), "{ctx}: unexpected etag status {}", resp.status);
        }
        "response-headers" => {
            if !matches!(row.method.as_str(), "GET" | "POST" | "HEAD" | "OPTIONS") {
                assert_eq!(resp.status, 405, "{ctx}: unsupported method on /response-headers should 405");
                return;
            }
            if row.method == "OPTIONS" {
                assert_eq!(resp.status, 200, "{ctx}: OPTIONS /response-headers should 200");
                assert!(resp.hdr("allow").is_some(), "{ctx}: OPTIONS missing Allow");
                return;
            }
            let query = row.path.split_once('?').map_or("", |(_, q)| q);
            let raw_pairs = decode_query_pairs(query);
            let status_vals: Vec<&str> = raw_pairs.iter().filter(|(k, _)| k == "status").map(|(_, v)| v.as_str()).collect();
            let mut expected_status: u16 = 200;
            let mut rejected = false;
            let mut custom_status: Option<u16> = None;
            if !status_vals.is_empty() {
                if status_vals.len() != 1 || status_vals[0].is_empty() || !status_vals[0].bytes().all(|b| b.is_ascii_digit()) {
                    expected_status = 400;
                    rejected = true;
                } else if let Some(st) = servable_status(status_vals[0]) {
                    if raw_pairs.iter().any(|(k, _)| k.eq_ignore_ascii_case("location") || k.eq_ignore_ascii_case("refresh")) {
                        expected_status = 400;
                        rejected = true;
                    } else {
                        expected_status = st;
                        custom_status = Some(st);
                    }
                } else {
                    expected_status = 400;
                    rejected = true;
                }
            }
            let pairs: Vec<(String, String)> = raw_pairs.into_iter().filter(|(k, _)| !(custom_status.is_some() && k == "status")).collect();
            let mut expected_ct: Option<String> = None;
            if !rejected {
                let ct_vals: Vec<String> = pairs.iter().filter(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.clone()).collect();
                if content_type_refusal(&ct_vals).is_some() {
                    expected_status = 400;
                    rejected = true;
                }
            }
            if !rejected {
                let host_hdr = row.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("host")).map_or("localhost", |(_, v)| v.as_str());
                let cookie_host = request_cookie_host(host_hdr);
                for (k, v) in &pairs {
                    if k.eq_ignore_ascii_case("set-cookie") && set_cookie_error(v, &cookie_host).is_some() {
                        expected_status = 400;
                        rejected = true;
                        break;
                    }
                }
            }
            if !rejected {
                for (k, v) in &pairs {
                    if caller_may_not_set(k) {
                        continue;
                    }
                    if !is_valid_header_name(k) || contains_header_ctl(v) {
                        expected_status = 400;
                        rejected = true;
                        break;
                    }
                    if k.eq_ignore_ascii_case("content-type") {
                        expected_ct = Some(v.clone());
                    }
                }
            }
            assert_eq!(resp.status, expected_status, "{ctx}: expected exact /response-headers status {expected_status}, got {}", resp.status);
            if !rejected {
                let want_ct = expected_ct.as_deref().unwrap_or("application/json");
                assert_eq!(resp.hdr("content-type"), Some(want_ct), "{ctx}: unexpected Content-Type");
                if want_ct == "application/json" && row.method != "HEAD" {
                    assert!(parse_json_value(&resp.text()).is_ok(), "{ctx}: invalid JSON body");
                }
            }
        }
        "status" => {
            let path_only = row.path.split('?').next().unwrap_or(&row.path);
            let rest = path_only.strip_prefix("/status/").unwrap_or("");
            if rest.contains('/') {
                assert_eq!(resp.status, 404, "{ctx}: extra path segment under /status/ should 404");
            } else if rest.contains(',') {
                let mut valid_codes = Vec::new();
                let mut all_valid = true;
                for part in rest.split(',') {
                    let (c_str, w_ok) = match part.split_once(':') {
                        Some((c, w_str)) => (c, w_str.parse::<f64>().ok().is_some_and(|v| v.is_finite() && v >= 0.0)),
                        None => (part, true),
                    };
                    if let Ok(code) = c_str.parse::<u16>()
                        && code <= 999
                        && w_ok
                    {
                        valid_codes.push(code);
                    } else {
                        all_valid = false;
                        break;
                    }
                }
                if all_valid && !valid_codes.is_empty() {
                    assert!(valid_codes.contains(&resp.status), "{ctx}: expected one of {valid_codes:?}, got {}", resp.status);
                } else {
                    assert_eq!(resp.status, 400, "{ctx}: invalid comma status list /status/{rest} should 400");
                }
            } else if let Ok(expected_code) = rest.parse::<u16>()
                && expected_code <= 999
            {
                assert_eq!(resp.status, expected_code, "{ctx}: expected exact status {expected_code}");
            } else {
                assert_eq!(resp.status, 400, "{ctx}: invalid single /status/{rest} should 400 (matches upstream httpbin)");
            }
        }
        "formats" => {
            let (path_only, query) = row.path.split_once('?').unwrap_or((&row.path, ""));
            let (uses_fixed_status, expected_ct) = match path_only {
                "/legacy" | "/forms/post" => (false, "text/html; charset=utf-8"),
                "/html" | "/encoding/utf8" => (true, "text/html; charset=utf-8"),
                "/xml" => (true, "application/xml"),
                "/json" => (true, "application/json"),
                "/robots.txt" | "/deny" => (true, "text/plain"),
                "/image/png" => (true, "image/png"),
                "/image/jpeg" => (true, "image/jpeg"),
                "/image/webp" => (true, "image/webp"),
                "/image/svg" => (true, "image/svg+xml"),
                other => panic!("{ctx}: unexpected formats path {other:?}"),
            };
            let (expected_status, want_ct) = if uses_fixed_status {
                let pairs = decode_query_pairs(query);
                match pairs.iter().find(|(k, _)| k == "status").map(|(_, v)| v.as_str()) {
                    Some(val) => match servable_status(val) {
                        Some(s) => (s, expected_ct),
                        None => (400, "text/plain; charset=utf-8"),
                    },
                    None => (200, expected_ct),
                }
            } else {
                (200, expected_ct)
            };
            assert_eq!(resp.status, expected_status, "{ctx}: expected exact formats status {expected_status}, got {}", resp.status);
            assert_eq!(resp.hdr("content-type"), Some(want_ct), "{ctx}: unexpected formats Content-Type");
            assert!(!resp.body.is_empty(), "{ctx}: empty formats body");
            if path_only == "/json" && want_ct == "application/json" {
                assert!(parse_json_value(&resp.text()).is_ok(), "{ctx}: invalid /json body");
            }
        }
        "docs" => {
            let path_only = row.path.split('?').next().unwrap_or(&row.path);
            match path_only {
                "/" => {
                    assert_eq!(resp.status, 200, "{ctx}: expected 200 for /");
                    assert_eq!(resp.hdr("content-type"), Some("text/html; charset=utf-8"), "{ctx}: unexpected / Content-Type");
                    assert!(!resp.body.is_empty(), "{ctx}: empty / body");
                }
                "/spec.json" => {
                    assert_eq!(resp.status, 200, "{ctx}: expected 200 for /spec.json");
                    assert_eq!(resp.hdr("content-type"), Some("application/json"), "{ctx}: unexpected /spec.json Content-Type");
                    assert!(parse_json_value(&resp.text()).is_ok(), "{ctx}: invalid /spec.json body");
                }
                p if p.starts_with("/flasgger_static/") => {
                    assert_eq!(resp.status, 404, "{ctx}: expected 404 for unbundled {p}");
                }
                other => panic!("{ctx}: unexpected docs path {other:?}"),
            }
        }
        "image" => {
            let query = row.path.split_once('?').map_or("", |(_, q)| q);
            let pairs = decode_query_pairs(query);
            let status_override = match pairs.iter().find(|(k, _)| k == "status").map(|(_, v)| v.as_str()) {
                Some(val) => match servable_status(val) {
                    Some(s) => Ok(s),
                    None => Err(400u16),
                },
                None => Ok(200u16),
            };
            match status_override {
                Err(400) => {
                    assert_eq!(resp.status, 400, "{ctx}: invalid /image?status should 400");
                    assert_eq!(resp.hdr("content-type"), Some("text/plain; charset=utf-8"), "{ctx}: expected text/plain refusal");
                }
                Ok(ok_status) => {
                    let accept = row.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("accept")).map(|(_, v)| v.to_ascii_lowercase());
                    let expected_ct = match accept.as_deref() {
                        None => Some("image/png"),
                        Some(a) if a.contains("image/webp") => Some("image/webp"),
                        Some(a) if a.contains("image/svg+xml") => Some("image/svg+xml"),
                        Some(a) if a.contains("image/jpeg") => Some("image/jpeg"),
                        Some(a) if a.contains("image/png") || a.contains("image/*") || accepts_any_type(a) => Some("image/png"),
                        Some(_) => None,
                    };
                    match expected_ct {
                        Some(ct) => {
                            assert_eq!(resp.status, ok_status, "{ctx}: expected exact /image status {ok_status}, got {}", resp.status);
                            assert_eq!(resp.hdr("content-type"), Some(ct), "{ctx}: expected Content-Type {ct}");
                            assert!(!resp.body.is_empty(), "{ctx}: empty image body");
                        }
                        None => {
                            assert_eq!(resp.status, 406, "{ctx}: unaccepted Accept header on /image should 406");
                            assert_eq!(resp.hdr("content-type"), Some("application/json"), "{ctx}: 406 should be application/json");
                            assert!(parse_json_value(&resp.text()).is_ok(), "{ctx}: 406 body should be valid JSON");
                        }
                    }
                }
                Err(other) => panic!("{ctx}: unexpected status override {other}"),
            }
        }
        "head" => {
            let path_only = row.path.split('?').next().unwrap_or(&row.path);
            let expected_status = match path_only {
                "/post" => 405,
                "/status/404" => 404,
                _ => 200,
            };
            assert_eq!(resp.status, expected_status, "{ctx}: expected exact HEAD status {expected_status}, got {}", resp.status);
            assert!(resp.body.is_empty(), "{ctx}: HEAD response must have empty body");
        }
        "options" => {
            assert_eq!(resp.status, 200, "{ctx}");
            assert!(resp.hdr("allow").is_some(), "{ctx}: OPTIONS missing Allow header");
        }
        "method" => {
            assert_eq!(resp.status, 405, "{ctx}: expected 405 Method Not Allowed");
        }
        "not-found" => {
            assert_eq!(resp.status, 404, "{ctx}: expected 404 Not Found");
        }
        other => panic!("{ctx}: unhandled corpus family {other:?}"),
    }
}

fn verify_corpus_file(srv: &TestServer, rel: &str, expected_count: usize) {
    let rows = load_corpus(rel);
    assert_eq!(rows.len(), expected_count, "expected {expected_count} rows in {rel}");

    let mut families: HashMap<String, usize> = HashMap::new();
    let mut decoded_nonempty_bodies = 0usize;
    let mut state = ConnState::new();
    let sec_cfg = SecureConfig::new().with_max_headers(64).with_max_head(65_536).with_max_content_length(64 * 1024 * 1024).with_allow_any_method(true).with_allow_browser_target(true).with_strict_no_underscores(false);

    for row in &rows {
        *families.entry(row.family.clone()).or_insert(0) += 1;

        if is_inf_delay_path(&row.path) {
            // Exercise the live TCP server with a bounded 100ms timeout to verify it holds the delayed
            // connection open without crashing or responding prematurely, and also verify the exact
            // clamped 10s DelayedRespond metadata in-memory.
            let raw_req = format!("{} {} HTTP/1.1\r\nHost: httpbin.test\r\nConnection: close\r\n\r\n", row.method, row.path);
            let mut tcp = TcpStream::connect(srv.addr).expect("connect inf delay");
            tcp.set_read_timeout(Some(Duration::from_millis(100))).expect("set timeout");
            tcp.write_all(raw_req.as_bytes()).expect("write inf delay");
            let mut probe = [0u8; 64];
            let err = tcp.read(&mut probe).expect_err("inf delay must not respond within 100ms over TCP");
            assert!(matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut), "row {} unexpected TCP error: {err:?}", row.id);
            drop(tcp);

            state.read_buf[..raw_req.len()].copy_from_slice(raw_req.as_bytes());
            let outcome = match parse_request_secure(&state.read_buf[..raw_req.len()], &mut state.req, &sec_cfg) {
                Ok(SecureStatus::Complete(o)) => o,
                other => panic!("row {} failed to parse: {other:?}", row.id),
            };
            let action = handlers::dispatch(&mut state, &outcome, "127.0.0.1", false);
            assert!(matches!(action, DispatchAction::DelayedRespond { .. }), "row {} expected DelayedRespond", row.id);
            let resp_text = String::from_utf8_lossy(&state.resp_buf);
            assert!(resp_text.starts_with("HTTP/1.1 200 ") && resp_text.contains("dur=10000.00"), "row {} bad inf delay resp", row.id);
            continue;
        }

        let body_bytes = decode_corpus_base64(&row.body);
        if !body_bytes.is_empty() {
            decoded_nonempty_bodies += 1;
        }
        let hdr_refs: Vec<(&str, &str)> = row.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let resp = srv.request(&row.method, &row.path, &hdr_refs, &body_bytes);
        verify_corpus_row(rel, row, &body_bytes, &resp);
    }

    assert_eq!(families.len(), 46, "{rel} expected all 46 endpoint families, got {}", families.len());
    assert!(decoded_nonempty_bodies > 50, "{rel} expected decoded non-empty corpus bodies, got {decoded_nonempty_bodies}");
}

fn decode_query_component(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_query_pairs(query: &str) -> Vec<(String, String)> {
    if query.is_empty() {
        return Vec::new();
    }
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (decode_query_component(k), decode_query_component(v)),
            None => (decode_query_component(part), String::new()),
        })
        .collect()
}

#[test]
fn httpbin_mh_505_corpus_and_505_holdout_differential_parity() {
    let srv = TestServer::start();
    verify_corpus_file(&srv, "rattle-benchmark/corpus.jsonl", 505);
    verify_corpus_file(&srv, "rattle-benchmark/corpus-holdout.jsonl", 505);

    // Determinism check: replaying deterministic routes twice produces byte-identical status & body
    for (method, path) in [("GET", "/get?b=2&a=1"), ("GET", "/bytes/512?seed=42"), ("GET", "/range/26"), ("GET", "/json"), ("GET", "/response-headers?X-Det=ok")] {
        let a = srv.request(method, path, &[("Host", "httpbin.test")], b"");
        let b = srv.request(method, path, &[("Host", "httpbin.test")], b"");
        assert_eq!((a.status, a.body), (b.status, b.body), "non-deterministic response for {method} {path}");
    }
}

#[test]
fn httpbin_mh_judge_py_differential_when_available() {
    use std::process::{Command, Stdio};
    let judge_py = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rattle-benchmark/tools/judge.py");
    assert!(judge_py.is_file(), "expected judge.py at {}", judge_py.display());
    let require_judge = std::env::var_os("MH_REQUIRE_JUDGE_PY").is_some_and(|v| v == "1");
    let has_py_httpbin = Command::new("python3").args(["-B", "-c", "import httpbin, werkzeug, requests"]).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|st| st.success());
    if !has_py_httpbin {
        assert!(!require_judge, "MH_REQUIRE_JUDGE_PY=1 set but python3 httpbin/werkzeug/requests are not installed");
        return;
    }
    let srv = TestServer::start();
    let target = format!("http://{}", srv.addr);
    let out = Command::new("python3")
        .args(["-B", judge_py.to_str().expect("utf8 judge path"), "--target", &target, "--corpus", "rattle-benchmark/corpus.jsonl"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("execute judge.py");
    assert!(out.status.success(), "judge.py differential failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}
