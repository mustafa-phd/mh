//! Comprehensive 122+ scenario, CRLF / header-injection security, non-blocking concurrency,
//! buffer-pooling, and 505 + 505 corpus differential parity integration tests for `httpbin_mh`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use bench::httpbin_mh::handlers::{self, DispatchAction};
use bench::httpbin_mh::mt19937::Mt19937;
use bench::httpbin_mh::parity::{contains_cookie_attr_forbidden, contains_header_ctl, cookie_input_error, is_valid_cookie_name, is_valid_header_name, is_valid_uri_scheme, quote_cookie_value, set_cookie_error};
use bench::httpbin_mh::{ConnState, ConnStatePool};
use bench::loopback::{decompress_all, read_http_response, HttpResp, HttpbinTestServer as TestServer};
use bench::{decode_base64_standard, encode_hex_lower, load_httpbin_corpus_jsonl, parse_json_value, HttpbinCorpusRow as CorpusRow, JVal};
use marbhttp_body::codec::{BrotliDecoder, GzipDecoder, ZlibDecoder, ZstdDecoder};
use marbhttp_body::digest::{Sha256, Sha512};
use marbhttp_header::span::{parse_request_secure, SecureStatus};
use marbhttp_header_secure::SecureConfig;

fn hex_sha256(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    encode_hex_lower(&h.finalize())
}

fn hex_sha512(data: &[u8]) -> String {
    let mut h = Sha512::new();
    h.update(data);
    encode_hex_lower(&h.finalize())
}

#[test]
fn httpbin_mh_crlf_and_header_injection_blocked() {
    // Unit-level parity checks
    for &(name, ok) in &[("", false), ("X-Foo\r\nEvil", false), ("X-Foo: bar", false), ("X-Valid-Header_1", true)] {
        assert_eq!(is_valid_header_name(name), ok, "header name={name:?}");
    }
    for &(val, has_ctl) in &[("abc\r\nX-Evil: 1", true), ("abc\nX-Evil: 1", true), ("abc\0def", true), ("valid\tvalue 123", false)] {
        assert_eq!(contains_header_ctl(val), has_ctl, "ctl={val:?}");
    }
    assert!(set_cookie_error("a=1; Path=/\r\nX-Evil: 1", "localhost").is_some());
    assert!(!is_valid_cookie_name("a\r\nX-Evil") && is_valid_cookie_name("ñ"));
    assert!(is_valid_uri_scheme("https") && !is_valid_uri_scheme("https\r\nX-Evil: 1") && !is_valid_uri_scheme("1http"));

    let srv = TestServer::start();

    // 1-9. CRLF & NUL header injection attempts across routes
    for &(path, expected_status) in &[
        ("/response-headers?X-Foo=bar%0d%0aX-Injected:%20evil", 400u16),
        ("/response-headers?X-Foo%0d%0aX-Injected=evil", 400),
        ("/response-headers?X-Foo=bar%00evil", 400),
        ("/response-headers?Set-Cookie=a%3D1%3B%20Path%3D%2F%0d%0aX-Injected%3A%20evil", 400),
        ("/redirect-to?url=https://example.com/%0d%0aX-Injected:%20evil", 403),
        ("/cookies/set?a%0d%0aX-Injected=1", 400),
        ("/cookies/set?a=1&attr[Path]=/%0d%0aX-Injected:%201", 400),
        ("/cookies/set/a%0d%0aX-Injected/1", 400),
        ("/cookies/delete?a%0d%0aX-Injected=1", 400),
        ("/etag/abc%0d%0aX-Injected:%20evil", 400),
    ] {
        let r = srv.get(path);
        assert_eq!(r.status, expected_status, "path={path}");
        assert!(r.hdr("x-injected").is_none(), "CRLF injection succeeded for {path}: {}", r.raw_head);
    }

    // Value with CR/LF is safely octal-escaped inside quotes (no raw CR/LF emitted)
    let r = srv.get("/cookies/set/safe/val%0d%0aX-Injected:%201");
    assert_eq!(r.status, 302);
    assert!(r.hdr("x-injected").is_none());
    let sc = r.hdr("set-cookie").expect("set-cookie");
    assert!(!sc.contains('\r') && !sc.contains('\n'), "raw CRLF in Set-Cookie: {sc:?}");

    // 10. Invalid X-Forwarded-Proto falls back to http
    let r = srv.request("GET", "/absolute-redirect/1", &[("X-Forwarded-Proto", "bad scheme")], b"");
    assert_eq!((r.status, r.hdr("location")), (302, Some("http://localhost/get")));
}

#[test]
fn httpbin_mh_cookie_attribute_injection_blocked() {
    // Unit checks for cookie attribute forbidden chars & quoting
    for &(val, forbidden) in &[("/; Domain=example.com", true), ("/;HttpOnly", true), ("/\r\nX-Evil: 1", true), ("/\tbad", true), ("/\0bad", true), ("/app/v1", false), ("never", false)] {
        assert_eq!(contains_cookie_attr_forbidden(val), forbidden, "val={val:?}");
    }
    for attr in ["attr[Path]", "attr[Domain]", "attr[SameSite]"] {
        let pairs = vec![("a".to_owned(), "1".to_owned()), (attr.to_owned(), "/; Domain=example.com".to_owned())];
        assert!(cookie_input_error(&pairs).is_some(), "expected cookie_input_error for {attr}");
    }
    let quoted = quote_cookie_value("x; Domain=example.com");
    assert!(!quoted.contains(';'), "raw semicolon in quoted cookie value: {quoted:?}");

    let srv = TestServer::start();

    // Vector 1: Cookie path / attribute `;Domain=` & `;HttpOnly` injection on /cookies/set and /cookies/delete
    for path in [
        "/cookies/set?a=1&attr[Path]=/%3B%20Domain%3Dexample.com",
        "/cookies/set?a=1&attr[Path]=/%3B%20HttpOnly",
        "/cookies/set?a=1&attr[Path]=/%09bad",
        "/cookies/set?a=1&attr[SameSite]=Lax%3B%20Domain%3Dexample.com",
        "/cookies/delete?a=1&attr[Path]=/%3B%20Domain%3Dexample.com",
    ] {
        let r = srv.request("GET", path, &[("Host", "sub.example.com")], b"");
        assert_eq!(r.status, 400, "cookie attr injection should return 400 for {path}");
        assert!(r.hdr("set-cookie").is_none(), "unexpected Set-Cookie for {path}: {}", r.raw_head);
    }

    // Vector 2: Digest auth path (`stale_after`) `;Domain=` & `;HttpOnly` injection
    for path in ["/digest-auth/auth/user/passwd/MD5/never;Domain=example.com", "/digest-auth/auth/user/passwd/SHA-256/1;HttpOnly", "/digest-auth/auth/user/passwd/MD5/never;Domain=example.com;HttpOnly"] {
        let r = srv.request("GET", path, &[("Host", "sub.example.com")], b"");
        assert_eq!(r.status, 400, "digest path injection should return 400 for {path}");
        assert!(r.hdr("set-cookie").is_none(), "unexpected Set-Cookie for {path}: {}", r.raw_head);
    }

    // Vector 3: Digest auth `Authorization` header `nonce` `;HttpOnly` / `;Domain=` injection
    for nonce in ["abc; Domain=example.com", "abc; HttpOnly", "abc; Domain=example.com; HttpOnly"] {
        let auth = format!("Digest username=\"user\", realm=\"me@kennethreitz.com\", nonce=\"{nonce}\", uri=\"/digest-auth/auth/user/passwd\", qop=auth, nc=00000001, cnonce=\"1234\", response=\"deadbeef\"");
        let r = srv.request("GET", "/digest-auth/auth/user/passwd", &[("Host", "sub.example.com"), ("Authorization", &auth)], b"");
        assert_eq!(r.status, 400, "digest nonce injection should return 400 for nonce={nonce:?}");
        assert!(r.hdr("set-cookie").is_none(), "unexpected Set-Cookie for nonce={nonce:?}: {}", r.raw_head);

        // Also cover stale-nonce branch when Cookie carries last_nonce
        let cookie_hdr = format!("last_nonce={nonce}; stale_after=0");
        let r_stale = srv.request("GET", "/digest-auth/auth/user/passwd", &[("Host", "sub.example.com"), ("Authorization", &auth), ("Cookie", &cookie_hdr)], b"");
        assert_eq!(r_stale.status, 400, "digest stale nonce injection should return 400 for nonce={nonce:?}");
        assert!(r_stale.hdr("set-cookie").is_none(), "unexpected Set-Cookie on stale branch for nonce={nonce:?}: {}", r_stale.raw_head);
    }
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
    for &(path, exp) in &[
        ("/json?status=201", 201u16),
        ("/json?status=204", 400),
        ("/json?status=302", 400),
        ("/json?status=999", 400),
        ("/json?status=%ZZ", 400),
        ("/json?status=500%", 400),
        ("/response-headers?Content-Type=text/plain", 200),
        ("/response-headers?Content-Type=text/html", 400),
        ("/response-headers?Content-Type=image/svg%2Bxml", 400),
        ("/response-headers?Content-Type=application/xml", 400),
        ("/response-headers?Content-Type=text/javascript", 400),
        ("/response-headers?Content-Type=text/plain&Content-Type=application/json", 400),
        ("/response-headers?Content-Type=not-a-media-type", 400),
        ("/response-headers?status=404&X-A=1", 404),
        ("/response-headers?status=204", 400),
        ("/response-headers?status=%ZZ", 400),
        ("/response-headers?status=302&Location=/get", 400),
    ] {
        let r = srv.get(path);
        assert_eq!(r.status, exp, "path={path}");
        if exp == 400 && (path.starts_with("/json?status=") || path.starts_with("/response-headers?status=")) {
            assert_eq!(r.hdr("content-type"), Some("text/plain; charset=utf-8"), "refusal Content-Type mismatch for {path}");
            assert_eq!(r.hdr("x-content-type-options"), Some("nosniff"), "refusal nosniff missing for {path}");
        }
    }
    assert_eq!(srv.get("/json?status=%ZZ").body, srv.get("/json?status=204").body, "invalid percent refusal body must match fixed refusal");
    assert_eq!(srv.get("/json?status=500%").body, srv.get("/json?status=204").body, "trailing percent refusal body must match fixed refusal");

    // /response-headers: repeated values, escaping, reserved drop, Set-Cookie domain, POST
    let r = srv.get("/response-headers?X-Test=one&X-Test=two");
    assert_eq!((r.status, r.hdrs_all("x-test")), (200, vec!["one", "two"]));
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
    let mp_body = concat!(
        "--BOUND\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\nhello\r\n",
        "--BOUND\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nfile1\r\n",
        "--BOUND\r\nContent-Disposition: form-data; name=\"f\"; filename=\"b.txt\"\r\n\r\nfile2\r\n",
        "--BOUND--\r\n"
    )
    .as_bytes();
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
    assert_eq!(srv.get("/cache/60").hdr("cache-control"), Some("public, max-age=60"));
    for &(path, hdr, val, exp) in &[
        ("/cache", "If-None-Match", "\"x\"", 304u16),
        ("/etag/abc", "If-None-Match", "abc", 304),
        ("/etag/abc", "If-None-Match", "W/\"abc\"", 304),
        ("/etag/abc", "If-None-Match", "*", 304),
        ("/etag/abc", "If-None-Match", "other", 200),
        ("/etag/abc", "If-Match", "abc", 200),
        ("/etag/abc", "If-Match", "other", 412),
    ] {
        assert_eq!(srv.request("GET", path, &[(hdr, val)], b"").status, exp, "{path} {hdr}: {val}");
    }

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

fn load_corpus(rel: &str) -> Vec<CorpusRow> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    load_httpbin_corpus_jsonl(&path).unwrap_or_else(|e| panic!("load {rel}: {e}"))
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
    decode_base64_standard(input).unwrap_or_else(|e| panic!("invalid corpus base64: {e}"))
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
        assert!(val.get(k).is_some(), "{ctx}: missing JSON key {k:?}");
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

fn oracle_servable_status(raw: &str) -> Option<u16> {
    if raw.len() != 3 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let code: u16 = raw.parse().ok()?;
    if matches!(code, 200..=203 | 206..=299 | 400..=599) {
        Some(code)
    } else {
        None
    }
}

fn oracle_parse_nonneg_seconds(raw: &str) -> Option<f64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let v: f64 = s.parse().ok()?;
    if v.is_nan() || v < 0.0 {
        None
    } else {
        Some(v)
    }
}

fn oracle_is_unsafe_redirect(url: &str) -> bool {
    let u = url.trim();
    if u.is_empty() || u.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return true;
    }
    let rest = if let Some(after_slashes) = u.strip_prefix("//") {
        if after_slashes.starts_with('/') || after_slashes.starts_with('\\') {
            return true;
        }
        after_slashes
    } else if u.starts_with('/') {
        return u.starts_with("/\\");
    } else {
        let Some((scheme, after_scheme)) = u.split_once("://") else {
            return true;
        };
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return true;
        }
        after_scheme
    };
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = auth.rsplit('@').next().unwrap_or("");
    let host = if let Some(h) = host_port.strip_prefix('[') { h.split(']').next().unwrap_or("") } else { host_port.split(':').next().unwrap_or("") }.to_ascii_lowercase();
    if host.is_empty()
        || !host.is_ascii()
        || host.contains('%')
        || host == "localhost"
        || host.ends_with(".localhost")
        || host == "::1"
        || host == "::"
        || host.starts_with("127.")
        || host.starts_with("10.")
        || host.starts_with("169.254.")
        || host.starts_with("0.")
        || host == "0"
        || host.starts_with("0x")
        || host.starts_with("192.168.")
        || host.starts_with("fe80:")
        || host.starts_with("fc")
        || host.starts_with("fd")
    {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified() || v4.is_multicast(),
            std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast(),
        };
    }
    host.bytes().all(|b| b.is_ascii_digit())
}

fn oracle_reserved_response_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(lower.as_str(), "content-length" | "transfer-encoding" | "connection" | "keep-alive" | "upgrade" | "te" | "trailer" | "refresh" | "x-content-type-options") || lower.starts_with("proxy-")
}

fn oracle_valid_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'))
}

fn oracle_refuses_content_type(ct_vals: &[String]) -> bool {
    if ct_vals.is_empty() {
        return false;
    }
    if ct_vals.len() > 1 {
        return true;
    }
    let raw = ct_vals[0].trim();
    if raw.is_empty() || raw.contains(',') || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return true;
    }
    let essence = raw.split(';').next().unwrap_or("").trim();
    let Some((ty, sub)) = essence.split_once('/') else {
        return true;
    };
    if !oracle_valid_token(ty) || !oracle_valid_token(sub) {
        return true;
    }
    let lower = essence.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "text/html" | "application/xhtml+xml" | "image/svg+xml" | "text/xml" | "application/xml" | "text/javascript" | "application/javascript" | "application/ecmascript" | "text/ecmascript" | "text/cache-manifest"
    ) || lower.ends_with("+xml")
        || lower.ends_with("+html")
}

fn oracle_refuses_set_cookie(val: &str, host_hdr: &str) -> bool {
    if val.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return true;
    }
    let req_host = host_hdr.split(':').next().unwrap_or("localhost").trim().trim_end_matches('.').to_ascii_lowercase();
    for attr in val.split(';').skip(1) {
        if let Some((ak, av)) = attr.split_once('=')
            && ak.trim().eq_ignore_ascii_case("domain")
        {
            let dom = av.trim().trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase();
            if dom != req_host {
                return true;
            }
        }
    }
    false
}

fn oracle_expected_head_status(row: &CorpusRow) -> u16 {
    let path_only = row.path.split('?').next().unwrap_or(&row.path);
    match path_only {
        "/post" | "/put" | "/patch" | "/delete" => 405,
        p if p.starts_with("/status/") => p.strip_prefix("/status/").and_then(|s| s.parse::<u16>().ok()).unwrap_or(400),
        _ => 200,
    }
}

fn assert_head_response(row: &CorpusRow, resp: &HttpResp, ctx: &str) {
    let expected_status = oracle_expected_head_status(row);
    assert!(resp.body.is_empty(), "{ctx}: HEAD response must have empty body");
    assert_eq!(resp.status, expected_status, "{ctx}: expected exact HEAD status {expected_status}, got {}", resp.status);
    let path_only = row.path.split('?').next().unwrap_or(&row.path);
    match expected_status {
        405 => {
            assert!(resp.hdr("allow").is_some(), "{ctx}: HEAD 405 missing Allow header");
        }
        200 => {
            let ct = resp.hdr("content-type").unwrap_or_else(|| panic!("{ctx}: HEAD 200 missing Content-Type header"));
            let cl: usize = resp.hdr("content-length").unwrap_or_else(|| panic!("{ctx}: HEAD 200 missing Content-Length header")).parse().unwrap_or_else(|e| panic!("{ctx}: HEAD 200 invalid Content-Length: {e}"));
            assert!(cl > 0, "{ctx}: HEAD 200 expected positive Content-Length, got 0");
            if path_only == "/" {
                assert!(ct.starts_with("text/html"), "{ctx}: HEAD / expected text/html Content-Type, got {ct}");
            } else if path_only.starts_with("/bytes/") {
                assert_eq!(ct, "application/octet-stream", "{ctx}: HEAD /bytes expected application/octet-stream");
                if let Some(n) = path_only.strip_prefix("/bytes/").and_then(|s| s.parse::<usize>().ok()) {
                    assert_eq!(cl, n, "{ctx}: HEAD /bytes Content-Length mismatch");
                }
            } else {
                assert_eq!(ct, "application/json", "{ctx}: HEAD {path_only} expected application/json Content-Type");
            }
        }
        _ => {}
    }
}

fn oracle_decode_b64_standard(input: &[u8]) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(input.len());
    let mut pad = 0usize;
    for &b in input {
        if b == b'=' {
            pad += 1;
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        if pad > 0 {
            return None;
        }
        vals.push(v);
    }
    if vals.is_empty() && pad == 0 {
        return Some(Vec::new());
    }
    if pad > 2 || !(vals.len() + pad).is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    for chunk in vals.chunks(4) {
        match chunk {
            [a, b, c, d] => {
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
            [a, b, c] => {
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            [a, b] => out.push((a << 2) | (b >> 4)),
            _ => return None,
        }
    }
    Some(out)
}

fn oracle_verify_basic_auth(auth_hdr: &str, expected_user: &str, expected_pass: &str) -> bool {
    let trimmed = auth_hdr.trim();
    if trimmed.len() < 6 || !trimmed[..5].eq_ignore_ascii_case("basic") {
        return false;
    }
    let rest = &trimmed[5..];
    if !rest.starts_with([' ', '\t']) {
        return false;
    }
    let token = rest.trim();
    let Some(decoded) = oracle_decode_b64_standard(token.as_bytes()) else {
        return false;
    };
    let Some(colon) = decoded.iter().position(|&b| b == b':') else {
        return false;
    };
    &decoded[..colon] == expected_user.as_bytes() && &decoded[colon + 1..] == expected_pass.as_bytes()
}

/// Independent RFC 9110 §14.1.2 single byte-range parser & resolver for `/range/<n>` oracle checks.
/// Returns `Ok(Some((start, end)))` for a satisfiable range, `Ok(None)` for an unsatisfiable/inverted
/// range (416), and `Err(())` for an invalid/multi-range/non-bytes header that should be ignored (200).
fn oracle_parse_and_resolve_single_byte_range(rh: &str, total: usize) -> Result<Option<(usize, usize)>, ()> {
    if total == 0 {
        return Ok(None);
    }
    let trimmed = rh.trim();
    if trimmed.len() < 6 || !trimmed[..6].eq_ignore_ascii_case("bytes=") {
        return Err(());
    }
    let spec = trimmed[6..].trim();
    if spec.is_empty() || spec.contains(',') {
        return Err(());
    }
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return Err(());
    };
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() && end_s.is_empty() {
        return Err(());
    }
    if start_s.is_empty() {
        if !end_s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        let Ok(suffix) = end_s.parse::<usize>() else {
            return Ok(None);
        };
        if suffix == 0 {
            return Ok(None);
        }
        let start = total.saturating_sub(suffix);
        return Ok(Some((start, total - 1)));
    }
    if !start_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    let Ok(start) = start_s.parse::<usize>() else {
        return Ok(None);
    };
    if end_s.is_empty() {
        if start >= total {
            return Ok(None);
        }
        return Ok(Some((start, total - 1)));
    }
    if !end_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    let Ok(end) = end_s.parse::<usize>() else {
        return Ok(None);
    };
    if start > end || end >= total {
        return Ok(None);
    }
    Ok(Some((start, end)))
}

fn oracle_endpoint_key(url: &str) -> Option<(String, String, u16)> {
    let trimmed = url.trim().trim_end_matches('/');
    let (scheme, rest) = trimmed.split_once("://")?;
    let scheme_lc = scheme.to_ascii_lowercase();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let default_port = if scheme_lc == "https" { 443 } else { 80 };
    let (raw_host, port) = if let Some(h) = host_port.strip_prefix('[') {
        let (addr, after) = h.split_once(']')?;
        let p = after.strip_prefix(':').and_then(|s| s.parse::<u16>().ok()).unwrap_or(default_port);
        (addr, p)
    } else if let Some((h, p_s)) = host_port.rsplit_once(':') {
        (h, p_s.parse::<u16>().ok().unwrap_or(default_port))
    } else {
        (host_port, default_port)
    };
    let host_norm = match raw_host.to_ascii_lowercase().as_str() {
        "localhost" | "127.0.0.1" | "::1" => "127.0.0.1".to_string(),
        other => other.to_string(),
    };
    Some((scheme_lc, host_norm, port))
}

fn oracle_decode_b64_urlsafe(input: &[u8]) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(input.len());
    let mut pad = 0usize;
    for &b in input {
        if b == b'=' {
            pad += 1;
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => continue,
        };
        if pad > 0 {
            return None;
        }
        vals.push(v);
    }
    if vals.is_empty() && pad == 0 {
        return Some(Vec::new());
    }
    if pad > 2 || !(vals.len() + pad).is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    for chunk in vals.chunks(4) {
        match chunk {
            [a, b, c, d] => {
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
            [a, b, c] => {
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            [a, b] => out.push((a << 2) | (b >> 4)),
            _ => return None,
        }
    }
    Some(out)
}

fn oracle_md5_hex(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6,
        10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76a_a478,
        0xe8c7_b756,
        0x2420_70db,
        0xc1bd_ceee,
        0xf57c_0faf,
        0x4787_c62a,
        0xa830_4613,
        0xfd46_9501,
        0x6980_98d8,
        0x8b44_f7af,
        0xffff_5bb1,
        0x895c_d7be,
        0x6b90_1122,
        0xfd98_7193,
        0xa679_438e,
        0x49b4_0821,
        0xf61e_2562,
        0xc040_b340,
        0x265e_5a51,
        0xe9b6_c7aa,
        0xd62f_105d,
        0x0244_1453,
        0xd8a1_e681,
        0xe7d3_fbc8,
        0x21e1_cde6,
        0xc337_07d6,
        0xf4d5_0d87,
        0x455a_14ed,
        0xa9e3_e905,
        0xfcef_a3f8,
        0x676f_02d9,
        0x8d2a_4c8a,
        0xfffa_3942,
        0x8771_f681,
        0x6d9d_6122,
        0xfde5_380c,
        0xa4be_ea44,
        0x4bde_cfa9,
        0xf6bb_4b60,
        0xbebf_bc70,
        0x289b_7ec6,
        0xeaa1_27fa,
        0xd4ef_3085,
        0x0488_1d05,
        0xd9d4_d039,
        0xe6db_99e5,
        0x1fa2_7cf8,
        0xc4ac_5665,
        0xf429_2244,
        0x432a_ff97,
        0xab94_23a7,
        0xfc93_a039,
        0x655b_59c3,
        0x8f0c_cc92,
        0xffef_f47d,
        0x8584_5dd1,
        0x6fa8_7e4f,
        0xfe2c_e6e0,
        0xa301_4314,
        0x4e08_11a1,
        0xf753_7e82,
        0xbd3a_f235,
        0x2ad7_d2bb,
        0xeb86_d391,
    ];
    let mut msg = input.to_vec();
    let bit_len = (msg.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let (mut a0, mut b0, mut c0, mut d0) = (0x6745_2301u32, 0xefcd_ab89u32, 0x98ba_dcfe_u32, 0x1032_5476u32);
    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, &w) in chunk.as_chunks::<4>().0.iter().enumerate() {
            m[i] = u32::from_le_bytes(w);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            b = b.wrapping_add(a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]).rotate_left(S[i]));
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::with_capacity(32);
    for w in [a0, b0, c0, d0] {
        for byte in w.to_le_bytes() {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{byte:02x}");
        }
    }
    out
}

fn oracle_digest_hash(alg: &str, data: &[u8]) -> String {
    let mut out = String::new();
    use std::fmt::Write as _;
    match alg {
        "SHA-256" => {
            let mut h = marbhttp_body::digest::BodyDigestHasher::sha256();
            h.update(data);
            for b in h.finalize().sha256().expect("sha256 digest") {
                let _ = write!(&mut out, "{b:02x}");
            }
            out
        }
        "SHA-512" => {
            let mut h = marbhttp_body::digest::BodyDigestHasher::sha512();
            h.update(data);
            for b in h.finalize().sha512().expect("sha512 digest") {
                let _ = write!(&mut out, "{b:02x}");
            }
            out
        }
        _ => oracle_md5_hex(data),
    }
}

fn oracle_digest_param(header: &str, key: &str) -> Option<String> {
    let rest = header.strip_prefix("Digest ")?;
    for part in rest.split(',') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case(key)
        {
            let v = v.trim();
            return Some(v.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(v).to_string());
        }
    }
    None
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
    if row.method == "HEAD" && row.family != "head" {
        assert_head_response(row, resp, &ctx);
        return;
    }
    if row.method == "OPTIONS" && !matches!(row.family.as_str(), "status" | "not-found" | "dump" | "options") {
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
                assert_eq!(j.get("origin").and_then(JVal::as_str), Some(xff), "{ctx}: origin mismatch");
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
                assert_eq!(j.get("method").and_then(JVal::as_str), Some(row.method.as_str()), "{ctx}: method mismatch");
            }
            if !body_bytes.is_empty() {
                let ct = req_header(&row.headers, "content-type").unwrap_or("").to_ascii_lowercase();
                if ct.starts_with("application/json") && std::str::from_utf8(body_bytes).ok().is_some_and(|s| parse_json_value(s).is_ok()) {
                    assert!(!matches!(j.get("json"), Some(JVal::Null) | None), "{ctx}: valid JSON body should populate json field");
                } else if ct.starts_with("application/x-www-form-urlencoded") {
                    if let Some(JVal::Obj(entries)) = j.get("form") {
                        assert!(!entries.is_empty(), "{ctx}: form-urlencoded body should populate form");
                    } else {
                        panic!("{ctx}: form should be object");
                    }
                } else if ct.starts_with("multipart/form-data") {
                    let has_form = matches!(j.get("form"), Some(JVal::Obj(e)) if !e.is_empty());
                    let has_files = matches!(j.get("files"), Some(JVal::Obj(e)) if !e.is_empty());
                    assert!(has_form || has_files, "{ctx}: multipart body should populate form or files");
                } else if std::str::from_utf8(body_bytes).is_err() {
                    let data_s = j.get("data").and_then(JVal::as_str).unwrap_or("");
                    assert!(data_s.starts_with("data:application/octet-stream;base64,"), "{ctx}: binary body should be base64 data URI, got {data_s:?}");
                }
            }
        }
        "headers" => {
            assert_eq!(resp.status, 200, "{ctx}");
            let j = parse_json_value(&resp.text()).unwrap_or_else(|e| panic!("{ctx}: invalid JSON: {e}"));
            assert!(matches!(j.get("headers"), Some(JVal::Obj(_))), "{ctx}: missing headers object");
        }
        "ip" => {
            assert_eq!(resp.status, 200, "{ctx}");
            let j = parse_json_value(&resp.text()).unwrap_or_else(|e| panic!("{ctx}: invalid JSON: {e}"));
            assert!(j.get("origin").and_then(JVal::as_str).is_some_and(|s| !s.is_empty()), "{ctx}: missing origin");
        }
        "user-agent" => {
            assert_eq!(resp.status, 200, "{ctx}");
            let j = parse_json_value(&resp.text()).unwrap_or_else(|e| panic!("{ctx}: invalid JSON: {e}"));
            assert!(j.get("user-agent").is_some(), "{ctx}: missing user-agent");
        }
        "uuid" => {
            assert_eq!(resp.status, 200, "{ctx}");
            let j = parse_json_value(&resp.text()).unwrap_or_else(|e| panic!("{ctx}: invalid JSON: {e}"));
            let u = j.get("uuid").and_then(JVal::as_str).unwrap_or("");
            assert!(is_uuid_v4_str(u), "{ctx}: invalid UUID v4: {u:?}");
        }
        "cookies" => {
            assert_eq!(resp.status, 200, "{ctx}");
            let j = parse_json_value(&resp.text()).unwrap_or_else(|e| panic!("{ctx}: invalid JSON: {e}"));
            assert!(matches!(j.get("cookies"), Some(JVal::Obj(_))), "{ctx}: missing cookies object");
        }
        "cookies-set" | "cookies-delete" => {
            let path_only = row.path.split('?').next().unwrap_or(&row.path);
            let query = row.path.split_once('?').map_or("", |(_, q)| q);
            let has_path_cookie = path_only.strip_prefix("/cookies/set/").is_some_and(|rest| rest.contains('/'));
            let query_pairs = decode_query_pairs(query);
            let has_bad_name = query_pairs.iter().any(|(k, v)| k.is_empty() || !oracle_valid_token(k) || v.bytes().any(|b| b < 0x20 || b == 0x7f));
            let expected_status = if has_bad_name || (!has_path_cookie && query_pairs.is_empty() && row.family == "cookies-set" && path_only != "/cookies/set") { 400 } else { 302 };
            assert_eq!(resp.status, expected_status, "{ctx}: expected exact cookies-set/delete status {expected_status}, got {}", resp.status);
            if expected_status == 302 {
                assert_eq!(resp.hdr("location"), Some("/cookies"), "{ctx}: expected redirect to /cookies");
                if has_path_cookie || !query_pairs.is_empty() {
                    assert!(resp.hdr("set-cookie").is_some(), "{ctx}: expected Set-Cookie header on 302");
                }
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
            assert!(matches!(j.get(exp_flag), Some(JVal::Bool(true))), "{ctx}: missing {exp_flag}=true");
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
            let path_only = row.path.split('?').next().unwrap_or(&row.path);
            let n_opt = path_only.strip_prefix("/range/").and_then(|s| s.parse::<usize>().ok());
            let range_hdr = row.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("range")).map(|(_, v)| v.as_str());
            let Some(n) = n_opt.filter(|&v| v > 0 && v <= 100_000) else {
                assert_eq!(resp.status, 404, "{ctx}: out-of-range or invalid /range/<n> should 404");
                return;
            };
            if let Some(rh) = range_hdr {
                match oracle_parse_and_resolve_single_byte_range(rh, n) {
                    Ok(Some((start, end))) => {
                        let expected_status = if start == 0 && end + 1 == n { 200 } else { 206 };
                        assert_eq!(resp.status, expected_status, "{ctx}: expected {expected_status} for satisfiable range {rh}");
                        assert_eq!(resp.hdr("content-range"), Some(format!("bytes {start}-{end}/{n}").as_str()), "{ctx}: Content-Range mismatch");
                        assert_eq!(resp.body.len(), end - start + 1, "{ctx}: 206 body len mismatch");
                        for (i, &b) in resp.body.iter().enumerate() {
                            assert_eq!(b, b'a' + ((start + i) % 26) as u8, "{ctx}: 206 byte mismatch at {i}");
                        }
                    }
                    Ok(None) => {
                        assert_eq!(resp.status, 416, "{ctx}: expected 416 for unsatisfiable range {rh}");
                        assert_eq!(resp.hdr("content-range"), Some(format!("bytes */{n}").as_str()), "{ctx}: 416 Content-Range mismatch");
                    }
                    Err(()) => {
                        assert_eq!(resp.status, 200, "{ctx}: invalid/ignored Range header should 200");
                        assert_eq!(resp.body.len(), n, "{ctx}: 200 range len mismatch");
                    }
                }
            } else {
                assert_eq!(resp.status, 200, "{ctx}: missing Range header should 200");
                assert_eq!(resp.body.len(), n, "{ctx}: 200 range len mismatch");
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
            let expected_status = if oracle_parse_nonneg_seconds(raw_seg).is_some() { 200 } else { 400 };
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
                assert_eq!(j.get("id").and_then(|v| if let JVal::Num(n) = v { n.parse::<usize>().ok() } else { None }), Some(i), "{ctx}: stream id mismatch");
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
                assert_eq!(resp.hdr("content-type"), Some("text/plain; charset=utf-8"), "{ctx}: unexpected base64 content-type: {:?}", resp.hdr("content-type"));
                let path_only = row.path.split('?').next().unwrap_or(&row.path);
                let encoded = path_only.strip_prefix("/base64/").unwrap_or("");
                let unescaped = pct_decode_path_segment(encoded);
                let expected_body = oracle_decode_b64_urlsafe(unescaped.as_bytes()).and_then(|b| String::from_utf8(b).ok()).unwrap_or_else(|| "Incorrect Base64 data try: SFRUUEJJTiBpcyBhd2Vzb21l".to_string());
                assert_eq!(resp.body, expected_body.as_bytes(), "{ctx}: base64 decoded body mismatch");
            }
        }
        "links" => {
            let path_only = row.path.split('?').next().unwrap_or(&row.path);
            let segs: Vec<&str> = path_only.trim_start_matches('/').split('/').collect();
            if segs.len() == 2 {
                assert_eq!(resp.status, 302, "{ctx}: /links/<n> should redirect 302");
                assert_eq!(resp.hdr("location"), Some(format!("/links/{}/0", segs[1]).as_str()), "{ctx}: unexpected /links Location");
            } else {
                assert_eq!(resp.status, 200, "{ctx}: /links/<n>/<offset> should 200");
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
            } else if oracle_is_unsafe_redirect(url) {
                403
            } else if status_arg.is_empty() {
                302
            } else {
                match status_arg.trim().parse::<i64>() {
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
        "basic-auth" => {
            let path_only = row.path.split('?').next().unwrap_or(&row.path);
            let segs: Vec<&str> = path_only.trim_start_matches('/').split('/').collect();
            let user_dec = segs.get(1).map(|s| pct_decode_path_segment(s)).unwrap_or_default();
            let pass_dec = segs.get(2).map(|s| pct_decode_path_segment(s)).unwrap_or_default();
            let auth_hdr = row.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("authorization")).map(|(_, v)| v.as_str());
            let authed = segs.len() == 3 && auth_hdr.is_some_and(|ah| oracle_verify_basic_auth(ah, &user_dec, &pass_dec));
            let expected_status = if segs.len() != 3 {
                404
            } else if authed {
                200
            } else {
                401
            };
            assert_eq!(resp.status, expected_status, "{ctx}: expected exact basic-auth status {expected_status}, got {}", resp.status);
            if expected_status == 401 {
                assert!(resp.hdr("www-authenticate").is_some_and(|v| v.starts_with("Basic ")), "{ctx}: missing Basic WWW-Authenticate");
            } else if expected_status == 200 {
                let j = parse_json_value(&resp.text()).unwrap_or_else(|e| panic!("{ctx}: invalid auth JSON: {e}"));
                assert!(matches!(j.get("authenticated"), Some(JVal::Bool(true))), "{ctx}: expected authenticated=true");
                assert_eq!(j.get("user").and_then(JVal::as_str), Some(user_dec.as_str()), "{ctx}: basic-auth user mismatch");
            }
        }
        "bearer" => {
            let auth_hdr = row.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("authorization")).map(|(_, v)| v.as_str());
            let token = auth_hdr.and_then(|ah| ah.strip_prefix("Bearer ")).filter(|t| !t.is_empty());
            let expected_status = if token.is_some() { 200 } else { 401 };
            assert_eq!(resp.status, expected_status, "{ctx}: expected exact bearer status {expected_status}, got {}", resp.status);
            if expected_status == 401 {
                assert_eq!(resp.hdr("www-authenticate"), Some("Bearer"), "{ctx}: missing Bearer WWW-Authenticate");
            } else {
                let j = parse_json_value(&resp.text()).unwrap_or_else(|e| panic!("{ctx}: invalid bearer JSON: {e}"));
                assert!(matches!(j.get("authenticated"), Some(JVal::Bool(true))), "{ctx}: expected authenticated=true");
                let expected_tok: String = token.unwrap().bytes().map(char::from).collect();
                assert_eq!(j.get("token").and_then(JVal::as_str), Some(expected_tok.as_str()), "{ctx}: bearer token mismatch");
            }
        }
        "digest-auth" => {
            let (path_only, query) = row.path.split_once('?').unwrap_or((&row.path, ""));
            let segs: Vec<&str> = path_only.trim_start_matches('/').split('/').collect();
            let user_dec = segs.get(2).map(|s| pct_decode_path_segment(s)).unwrap_or_default();
            let pass_dec = segs.get(3).map(|s| pct_decode_path_segment(s)).unwrap_or_default();
            let auth_hdr = row.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("authorization")).map(|(_, v)| v.as_str());
            let mut expected_authed = false;
            if let Some(ah) = auth_hdr
                && let (Some(username), Some(realm), Some(nonce), Some(response_hex)) =
                    (oracle_digest_param(ah, "username"), oracle_digest_param(ah, "realm"), oracle_digest_param(ah, "nonce"), oracle_digest_param(ah, "response"))
                && username == user_dec
            {
                let alg = oracle_digest_param(ah, "algorithm").unwrap_or_else(|| "MD5".to_string());
                let qop = oracle_digest_param(ah, "qop");
                let nc = oracle_digest_param(ah, "nc").unwrap_or_default();
                let cnonce = oracle_digest_param(ah, "cnonce").unwrap_or_default();
                let path_dec = pct_decode_path_segment(path_only);
                let req_uri = if query.is_empty() { path_dec } else { format!("{path_dec}?{query}") };
                let ha1 = oracle_digest_hash(&alg, format!("{username}:{realm}:{pass_dec}").as_bytes());
                let ha2 = match qop.as_deref() {
                    None | Some("auth") => Some(oracle_digest_hash(&alg, format!("{}:{req_uri}", row.method).as_bytes())),
                    Some("auth-int") => {
                        let bh = oracle_digest_hash(&alg, body_bytes);
                        Some(oracle_digest_hash(&alg, format!("{}:{req_uri}:{bh}", row.method).as_bytes()))
                    }
                    _ => None,
                };
                if let Some(ha2_val) = ha2 {
                    let expected_resp = match qop.as_deref() {
                        None => oracle_digest_hash(&alg, format!("{ha1}:{nonce}:{ha2_val}").as_bytes()),
                        Some(q) => oracle_digest_hash(&alg, format!("{ha1}:{nonce}:{nc}:{cnonce}:{q}:{ha2_val}").as_bytes()),
                    };
                    expected_authed = expected_resp.eq_ignore_ascii_case(&response_hex);
                }
            }
            let require_cookie = query.split('&').any(|p| p == "require-cookie=1");
            let has_stale_cookie = row.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("cookie") && v.contains("stale_after="));
            let expected_status = if expected_authed && (!require_cookie || has_stale_cookie) { 200 } else { 401 };
            assert_eq!(resp.status, expected_status, "{ctx}: expected exact digest-auth status {expected_status}, got {}", resp.status);
            if expected_status == 401 {
                let wa = resp.hdr("www-authenticate").unwrap_or_else(|| panic!("{ctx}: missing Digest WWW-Authenticate"));
                assert!(wa.starts_with("Digest ") && wa.contains("realm=") && wa.contains("nonce="), "{ctx}: malformed Digest WWW-Authenticate: {wa}");
            } else {
                let j = parse_json_value(&resp.text()).unwrap_or_else(|e| panic!("{ctx}: invalid auth JSON: {e}"));
                assert!(matches!(j.get("authenticated"), Some(JVal::Bool(true))), "{ctx}: expected authenticated=true");
                assert_eq!(j.get("user").and_then(JVal::as_str), Some(user_dec.as_str()), "{ctx}: digest-auth user mismatch");
            }
        }
        "hidden-basic-auth" => {
            let path_only = row.path.split('?').next().unwrap_or(&row.path);
            let segs: Vec<&str> = path_only.trim_start_matches('/').split('/').collect();
            let user_dec = segs.get(1).map(|s| pct_decode_path_segment(s)).unwrap_or_default();
            let pass_dec = segs.get(2).map(|s| pct_decode_path_segment(s)).unwrap_or_default();
            let auth_hdr = row.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("authorization")).map(|(_, v)| v.as_str());
            let authed = segs.len() == 3 && auth_hdr.is_some_and(|ah| oracle_verify_basic_auth(ah, &user_dec, &pass_dec));
            let expected_status = if authed { 200 } else { 404 };
            assert_eq!(resp.status, expected_status, "{ctx}: expected exact hidden-basic-auth status {expected_status}, got {}", resp.status);
            if expected_status == 200 {
                let j = parse_json_value(&resp.text()).unwrap_or_else(|e| panic!("{ctx}: invalid hidden-basic-auth JSON: {e}"));
                assert!(matches!(j.get("authenticated"), Some(JVal::Bool(true))), "{ctx}: expected authenticated=true");
                assert_eq!(j.get("user").and_then(JVal::as_str), Some(user_dec.as_str()), "{ctx}: hidden-basic-auth user mismatch");
            }
        }
        "cache" => {
            let has_cond = row.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("if-modified-since") || k.eq_ignore_ascii_case("if-none-match"));
            let expected_status = if has_cond { 304 } else { 200 };
            assert_eq!(resp.status, expected_status, "{ctx}: expected exact cache status {expected_status}, got {}", resp.status);
            if expected_status == 200 {
                assert!(resp.hdr("etag").is_some() && resp.hdr("last-modified").is_some(), "{ctx}: missing cache validators");
            } else {
                assert!(resp.body.is_empty(), "{ctx}: 304 response must have empty body");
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
            let path_only = row.path.split('?').next().unwrap_or(&row.path);
            let raw_tag = path_only.strip_prefix("/etag/").unwrap_or("");
            let tag = pct_decode_path_segment(raw_tag);
            let inm = row.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("if-none-match")).map(|(_, v)| v.as_str());
            let im = row.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("if-match")).map(|(_, v)| v.as_str());
            let matches_tag = |hdr: &str| {
                hdr.trim() == "*"
                    || hdr.split(',').any(|p| {
                        let t = p.trim().strip_prefix("W/").unwrap_or(p.trim()).trim_matches('"');
                        t == tag.as_str() || t == raw_tag
                    })
            };
            let expected_status = if inm.is_some_and(matches_tag) {
                304
            } else if im.is_some_and(|h| !matches_tag(h)) {
                412
            } else {
                200
            };
            assert_eq!(resp.status, expected_status, "{ctx}: expected exact etag status {expected_status}, got {}", resp.status);
            if expected_status != 412 {
                if raw_tag.contains('%') {
                    assert!(resp.hdr("etag").is_some_and(|v| !v.is_empty()), "{ctx}: expected non-empty ETag header for percent-encoded tag {raw_tag:?}");
                } else {
                    assert_eq!(resp.hdr("etag"), Some(tag.as_str()), "{ctx}: ETag header mismatch");
                }
            }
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
                } else if let Some(st) = oracle_servable_status(status_vals[0]) {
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
                if oracle_refuses_content_type(&ct_vals) {
                    expected_status = 400;
                    rejected = true;
                }
            }
            if !rejected {
                let host_hdr = row.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("host")).map_or("localhost", |(_, v)| v.as_str());
                for (k, v) in &pairs {
                    if k.eq_ignore_ascii_case("set-cookie") && oracle_refuses_set_cookie(v, host_hdr) {
                        expected_status = 400;
                        rejected = true;
                        break;
                    }
                }
            }
            if !rejected {
                for (k, v) in &pairs {
                    if oracle_reserved_response_header(k) {
                        continue;
                    }
                    if !oracle_valid_token(k) || v.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7f) {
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
                    Some(val) => match oracle_servable_status(val) {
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
                Some(val) => match oracle_servable_status(val) {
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
                    let accepts_wildcard = |a: &str| a.split(',').any(|p| p.split(';').next().unwrap_or("").trim() == "*/*");
                    let expected_ct = match accept.as_deref() {
                        None => Some("image/png"),
                        Some(a) if a.contains("image/webp") => Some("image/webp"),
                        Some(a) if a.contains("image/svg+xml") => Some("image/svg+xml"),
                        Some(a) if a.contains("image/jpeg") => Some("image/jpeg"),
                        Some(a) if a.contains("image/png") || a.contains("image/*") || accepts_wildcard(a) => Some("image/png"),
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
            assert_head_response(row, resp, &ctx);
        }
        "options" => {
            assert_eq!(resp.status, 200, "{ctx}");
            assert!(resp.hdr("allow").is_some(), "{ctx}: OPTIONS missing Allow header");
            if let Some(origin) = row.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("origin")).map(|(_, v)| v.as_str()) {
                assert_eq!(resp.hdr("access-control-allow-origin"), Some(origin), "{ctx}: OPTIONS CORS origin mismatch");
                assert!(resp.hdr("access-control-allow-methods").is_some(), "{ctx}: OPTIONS missing Access-Control-Allow-Methods");
                if row.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("access-control-request-headers")) {
                    assert!(resp.hdr("access-control-allow-headers").is_some(), "{ctx}: OPTIONS missing Access-Control-Allow-Headers");
                }
            }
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

fn pct_decode_path_segment(s: &str) -> String {
    let rb = s.as_bytes();
    let mut out = Vec::with_capacity(rb.len());
    let mut i = 0usize;
    while i < rb.len() {
        if rb[i] == b'%'
            && i + 2 < rb.len()
            && let Some(hi) = (rb[i + 1] as char).to_digit(16)
            && let Some(lo) = (rb[i + 2] as char).to_digit(16)
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(rb[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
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
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let judge_py = manifest_dir.join("rattle-benchmark/tools/judge.py");
    let run_tests_py = manifest_dir.join("rattle-benchmark/tools/run_tests.py");
    let test_httpbin_py = manifest_dir.join("rattle-benchmark/test_httpbin.py");
    let corpus_main = manifest_dir.join("rattle-benchmark/corpus.jsonl");
    let corpus_holdout = manifest_dir.join("rattle-benchmark/corpus-holdout.jsonl");
    for p in [&judge_py, &run_tests_py, &test_httpbin_py, &corpus_main, &corpus_holdout] {
        assert!(p.is_file(), "expected rattle-benchmark artifact at {}", p.display());
    }

    let allow_skip = std::env::var_os("MH_ALLOW_SKIP_JUDGE_PY").is_some_and(|v| v == "1");
    let py_bin = bench::resolve_httpbin_python(&manifest_dir);
    let has_python3 = Command::new(&py_bin).arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|st| st.success());
    if !has_python3 {
        assert!(allow_skip, "python3 is required for live judge.py differential parity (set MH_ALLOW_SKIP_JUDGE_PY=1 to opt out)");
        return;
    }

    // Always verify judge.py and run_tests.py CLI contracts.
    let judge_help = Command::new(&py_bin).args(["-B", judge_py.to_str().expect("utf8 judge path"), "--help"]).output().expect("execute judge.py --help");
    assert!(judge_help.status.success(), "judge.py --help failed: {}", String::from_utf8_lossy(&judge_help.stderr));
    let judge_help_out = String::from_utf8_lossy(&judge_help.stdout);
    for flag in ["--a", "--b", "--corpus", "--no-log"] {
        assert!(judge_help_out.contains(flag), "judge.py --help missing {flag}: {judge_help_out}");
    }
    let tests_help = Command::new(&py_bin).args(["-B", run_tests_py.to_str().expect("utf8 run_tests path"), "--help"]).output().expect("execute run_tests.py --help");
    assert!(tests_help.status.success(), "run_tests.py --help failed: {}", String::from_utf8_lossy(&tests_help.stderr));
    assert!(String::from_utf8_lossy(&tests_help.stdout).contains("--target"), "run_tests.py --help missing --target");

    let srv = TestServer::start();
    let candidate = format!("http://{}", srv.addr);

    let require_full = std::env::var_os("MH_REQUIRE_JUDGE_PY").is_some_and(|v| v == "1") || std::env::var_os("STRICT_HTTPBIN_DIFF").is_some_and(|v| v == "1");
    let full_corpus = require_full || std::env::var_os("MH_FULL_JUDGE_CORPUS").is_some_and(|v| v == "1");
    let has_py_test_deps = Command::new(&py_bin)
        .args(["-B", "-c", "import werkzeug, requests\ntry:\n    from compression import zstd\nexcept ImportError:\n    from backports import zstd\n"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|st| st.success());
    let has_uv = Command::new("uv").arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|st| st.success());

    // 1. Run the 120-test upstream test_httpbin.py suite over HTTP when Python deps are available or required.
    if has_py_test_deps || (require_full && has_uv) {
        let mut cmd = if has_py_test_deps {
            let mut c = Command::new(&py_bin);
            c.arg("-B");
            c
        } else {
            let mut c = Command::new("uv");
            c.args(["run", "--with", "requests", "--with", "werkzeug", "--with", "backports.zstd", "--with", "brotli", "python3", "-B"]);
            c
        };
        let out =
            cmd.args([run_tests_py.to_str().expect("utf8 run_tests path"), "--target", &candidate, "--label", "httpbin_mh", "--no-log", "--verbose"]).current_dir(&manifest_dir).output().expect("execute run_tests.py");
        assert!(out.status.success(), "run_tests.py HTTP parity failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    } else if require_full {
        panic!("MH_REQUIRE_JUDGE_PY=1/STRICT_HTTPBIN_DIFF=1 set but neither {} (werkzeug, requests, zstd) nor uv is available", py_bin.display());
    }

    // 2. Resolve external reference server (fail-closed — never trivially self-diff two Rust httpbin_mh
    //    instances): explicit MH_REF_HTTPBIN_URL, explicit MH_REF_HTTPBIN_DIR, or auto-discovered local
    //    virtualenv under `bench/rattle-benchmark/httpbin-py/.venv`.
    let mut _ref_child: Option<ChildGuard> = None;
    let ref_py = concat!(
        "import os, sys\n",
        "d = os.environ.get('MH_REF_HTTPBIN_DIR', '').strip()\n",
        "if d:\n",
        "    sys.path.insert(0, d)\n",
        "import httpbin\n",
        "from werkzeug.serving import make_server\n",
        "srv = make_server('127.0.0.1', 0, httpbin.app, threaded=True)\n",
        "print(f'READY http://127.0.0.1:{srv.server_port}', flush=True)\n",
        "srv.serve_forever()\n"
    );
    let local_py_dir = manifest_dir.join("rattle-benchmark/httpbin-py");
    let local_venv_python = local_py_dir.join(".venv/bin/python");
    let local_venv_gunicorn = local_py_dir.join(".venv/bin/gunicorn");
    let ref_url_env = std::env::var("MH_REF_HTTPBIN_URL").ok().filter(|u| !u.trim().is_empty()).or_else(|| std::env::var("HTTPBIN_REF_URL").ok().filter(|u| !u.trim().is_empty()));
    let reference: Option<String> = if let Some(url) = ref_url_env {
        Some(url.trim().to_owned())
    } else if let Ok(dir) = std::env::var("MH_REF_HTTPBIN_DIR")
        && !dir.trim().is_empty()
    {
        let mut cmd = if has_uv {
            let mut c = Command::new("uv");
            c.args(["run", "--with", "flask", "--with", "werkzeug", "--with", "brotli", "--with", "backports.zstd", "--with", "decorator", "--with", "six", "--with", "greenlet", "python3", "-B", "-c", ref_py]);
            c
        } else {
            let mut c = Command::new(&py_bin);
            c.args(["-B", "-c", ref_py]);
            c
        };
        let mut child = ChildGuard(cmd.env("MH_REF_HTTPBIN_DIR", dir.trim()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().expect("spawn hardened reference httpbin-py"));
        let ref_stdout = child.0.stdout.take().expect("reference server stdout");
        let mut ready_line = String::new();
        BufReader::new(ref_stdout).read_line(&mut ready_line).expect("read reference READY line");
        let url = ready_line.trim().strip_prefix("READY ").unwrap_or_else(|| panic!("invalid reference READY line: {ready_line:?}")).to_owned();
        _ref_child = Some(child);
        Some(url)
    } else if local_venv_python.is_file() || local_venv_gunicorn.is_file() {
        let py_exe = if local_venv_python.is_file() { local_venv_python.clone() } else { local_py_dir.join(".venv/bin/python3") };
        let mut cmd = Command::new(&py_exe);
        cmd.args(["-B", "-c", ref_py]).env("MH_REF_HTTPBIN_DIR", &local_py_dir).stdout(Stdio::piped()).stderr(Stdio::inherit());
        let mut child = ChildGuard(cmd.spawn().expect("spawn auto-discovered local venv httpbin-py"));
        let ref_stdout = child.0.stdout.take().expect("local venv reference stdout");
        let mut ready_line = String::new();
        BufReader::new(ref_stdout).read_line(&mut ready_line).expect("read local venv reference READY line");
        let url = ready_line.trim().strip_prefix("READY ").unwrap_or_else(|| panic!("invalid local venv reference READY line: {ready_line:?}")).to_owned();
        _ref_child = Some(child);
        Some(url)
    } else {
        None
    };

    let Some(reference) = reference else {
        if require_full {
            panic!(
                "MH_REQUIRE_JUDGE_PY=1/STRICT_HTTPBIN_DIFF=1 set but no external reference httpbin found \
                 (set MH_REF_HTTPBIN_URL/HTTPBIN_REF_URL, MH_REF_HTTPBIN_DIR, or provision bench/rattle-benchmark/httpbin-py/.venv); refusing to self-diff"
            );
        }
        eprintln!("[httpbin_mh_parity] NOTE: skipping live judge.py differential parity (no external reference httpbin; set MH_REF_HTTPBIN_URL/HTTPBIN_REF_URL or MH_REQUIRE_JUDGE_PY=1 to require)");
        return;
    };
    assert_ne!(oracle_endpoint_key(&reference), oracle_endpoint_key(&candidate), "MH_REF_HTTPBIN_URL ({reference}) must not point to the candidate httpbin_mh server ({candidate}); refusing to self-diff");

    // 3. Execute live judge.py over HTTP on both corpora in parallel against the external reference
    //    (filtering only the 10s /delay/inf rows in default fast-test mode; full 505+505 runs when
    //    MH_FULL_JUDGE_CORPUS=1 or MH_REQUIRE_JUDGE_PY=1).
    let has_codec_deps = Command::new(&py_bin).args(["-B", "-c", "import brotli; from backports import zstd"]).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|st| st.success());
    let use_uv_judge = !has_codec_deps && has_uv;

    let mut handles = Vec::new();
    for (idx, (label, corpus_rel)) in [("httpbin_mh-corpus", "rattle-benchmark/corpus.jsonl"), ("httpbin_mh-holdout", "rattle-benchmark/corpus-holdout.jsonl")].into_iter().enumerate() {
        let judge_path = judge_py.clone();
        let work_dir = manifest_dir.clone();
        let ref_url = reference.clone();
        let cand_url = candidate.clone();
        let corpus_abs = manifest_dir.join(corpus_rel);
        let py_bin_t = py_bin.clone();
        handles.push(thread::spawn(move || {
            let mut tmp_file: Option<PathBuf> = None;
            let corpus_arg = if full_corpus {
                corpus_abs.to_string_lossy().into_owned()
            } else {
                let raw = std::fs::read_to_string(&corpus_abs).expect("read corpus");
                let mut filtered = String::with_capacity(raw.len());
                for line in raw.lines() {
                    if line.trim().is_empty() {
                        continue;
                    }
                    let lower = line.to_ascii_lowercase();
                    if lower.contains("\"/delay/inf\"") || lower.contains("\"/delay/+inf\"") || lower.contains("\"/delay/infinity\"") || lower.contains("\"/delay/+infinity\"") {
                        continue;
                    }
                    filtered.push_str(line);
                    filtered.push('\n');
                }
                let p = std::env::temp_dir().join(format!("mh_judge_fast_{}_{}.jsonl", std::process::id(), idx));
                std::fs::write(&p, filtered).expect("write filtered judge corpus");
                let s = p.to_string_lossy().into_owned();
                tmp_file = Some(p);
                s
            };
            let mut cmd = if use_uv_judge {
                let mut c = Command::new("uv");
                c.args(["run", "--with", "brotli", "--with", "backports.zstd", "python3", "-B"]);
                c
            } else {
                let mut c = Command::new(&py_bin_t);
                c.arg("-B");
                c
            };
            let out = cmd
                .args([judge_path.to_str().expect("utf8 judge path"), "--a", &ref_url, "--b", &cand_url, "--label", label, "--corpus", &corpus_arg, "--no-log"])
                .current_dir(&work_dir)
                .output()
                .expect("execute judge.py");
            if let Some(p) = tmp_file {
                let _ = std::fs::remove_file(p);
            }
            assert!(out.status.success(), "judge.py differential failed for {corpus_rel}:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        }));
    }
    for h in handles {
        h.join().expect("judge.py worker panicked");
    }
}
