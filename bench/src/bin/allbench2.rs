use std::hint::black_box;
use std::time::Instant;
fn iters_for(len: usize) -> usize { if len <= 600 { 10_000_000 } else if len <= 2500 { 2_000_000 } else { 1_000_000 } }
fn med(v: &mut Vec<f64>) -> f64 { v.sort_by(|a, b| a.partial_cmp(b).unwrap()); v[v.len() / 2] }
fn run(name: &str, buf: &[u8]) {
    let it = iters_for(buf.len());
    let mut sum = 0usize;
    let mut out = marbhttp_header::span::Request::default();
    for _ in 0..200_000 { let _ = marbhttp_header::span::parse_request(buf, &mut out); }
    let mut t = Vec::new();
    for _ in 0..3 { sum = 0; let s = Instant::now(); for _ in 0..it { let n = match marbhttp_header::span::parse_request(black_box(buf), &mut out) { Ok(n) => n, _ => 0 }; sum += n + out.count; } t.push(s.elapsed().as_secs_f64() / it as f64 * 1e9); }
    println!("{:<10} len={:<5} marb-norm {:>7.1}ns sum={}", name, buf.len(), med(&mut t), sum);
    for _ in 0..200_000 { let _ = marbhttp_header::span::parse_request_secure_default(buf, &mut out); }
    let mut t = Vec::new();
    for _ in 0..3 { sum = 0; let s = Instant::now(); for _ in 0..it { let n = match marbhttp_header::span::parse_request_secure_default(black_box(buf), &mut out) { Ok(marbhttp_header::span::SecureStatus::Complete(o)) => o.consumed, _ => 0 }; sum += n; } t.push(s.elapsed().as_secs_f64() / it as f64 * 1e9); }
    println!("{:<10} len={:<5} marb-secure {:>7.1}ns sum={}", name, buf.len(), med(&mut t), sum);
    for _ in 0..200_000 { let _ = marbhttp_header::lazy::parse_head(buf); }
    let mut t = Vec::new();
    for _ in 0..3 { sum = 0; let s = Instant::now(); for _ in 0..it { let (h, n) = marbhttp_header::lazy::parse_head(black_box(buf)).unwrap(); sum += n + h.headers_end as usize; } t.push(s.elapsed().as_secs_f64() / it as f64 * 1e9); }
    println!("{:<10} len={:<5} marb-lazy {:>7.1}ns sum={}", name, buf.len(), med(&mut t), sum);
    for _ in 0..200_000 { let mut hs = [httparse::EMPTY_HEADER; 64]; let mut r = httparse::Request::new(&mut hs); let _ = r.parse(buf); }
    let mut t = Vec::new();
    for _ in 0..3 { sum = 0; let s = Instant::now(); for _ in 0..it { let mut hs = [httparse::EMPTY_HEADER; 64]; let mut r = httparse::Request::new(&mut hs); let n = match r.parse(black_box(buf)) { Ok(httparse::Status::Complete(n)) => n, _ => 0 }; sum += n + r.headers.len(); } t.push(s.elapsed().as_secs_f64() / it as f64 * 1e9); }
    println!("{:<10} len={:<5} httparse {:>7.1}ns sum={}", name, buf.len(), med(&mut t), sum);
}
fn main() {
    let t41: &[u8] = b"GET /inde HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let t68: &[u8] = b"GET / HTTP/1.0\r\nHost: example.com\r\nCookie: session=60; user_id=1\r\n\r\n";
    let t144: &[u8] = b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\n\r\n";
    let b430: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let b534: &[u8] = b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: ja,en-us;q=0.7,en;q=0.3\r\nAccept-Encoding: gzip,deflate\r\nAccept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\nKeep-Alive: 115\r\nConnection: keep-alive\r\nCookie: a=1; b=2\r\nX-Extra-Header: some-padding-value-to-reach-browser-size-0123456789\r\n\r\n";
    let mut v40 = b"GET /api/v1/users HTTP/1.1\r\nHost: api.example.com\r\n".to_vec();
    for i in 0..38 { v40.extend_from_slice(format!("X-Header-{:02}: value-{:02}-padding-padding-padding-padding\r\n", i, i).as_bytes()); }
    v40.extend_from_slice(b"Cookie: session=abcdefghijklmnopqrstuvwxyz0123456789\r\n\r\n");
    let mut vbig = b"GET /search?q=hello+world&lang=en&sort=date HTTP/1.1\r\nHost: www.example.com\r\n".to_vec();
    for i in 0..8 { vbig.extend_from_slice(format!("Cookie: c{}={}\r\n", i, "abcdefghijklmnopqrstuvwxyz0123456789".repeat(10)).as_bytes()); }
    vbig.extend_from_slice(b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9,ar;q=0.8\r\n\r\n");
    run("tiny", t41);
    run("small", t68);
    run("med", t144);
    run("b430", b430);
    run("browser", b534);
    run("hdr40", &v40);
    run("big", &vbig);
}
