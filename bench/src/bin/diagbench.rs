use std::hint::black_box;
use std::time::Instant;
fn run(name: &str, buf: &[u8]) {
    let it = if buf.len() <= 600 { 10_000_000 } else { 2_000_000 };
    let mut out = marbhttp_header::span::Request::default();
    for _ in 0..200_000 { let _ = marbhttp_header::span::parse_request(buf, &mut out); }
    let mut sum = 0usize; let s = Instant::now();
    for _ in 0..it { let n = match marbhttp_header::span::parse_request(black_box(buf), &mut out) { Ok(n) => n, _ => 0 }; sum += n + out.count; }
    println!("{:<10} norm {:>7.1}ns sum={}", name, s.elapsed().as_secs_f64() / it as f64 * 1e9, sum);
    for _ in 0..200_000 { let _ = marbhttp_header::lazy::parse_head(buf); }
    sum = 0; let s = Instant::now();
    for _ in 0..it { let (h, n) = marbhttp_header::lazy::parse_head(black_box(buf)).unwrap(); sum += n + h.headers_end as usize; }
    println!("{:<10} lazy {:>7.1}ns sum={}", name, s.elapsed().as_secs_f64() / it as f64 * 1e9, sum);
}
fn main() {
    let b430: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let mut v40 = b"GET /api/v1/users HTTP/1.1\r\nHost: api.example.com\r\n".to_vec();
    for i in 0..38 { v40.extend_from_slice(format!("X-Header-{:02}: value-{:02}-padding-padding-padding-padding\r\n", i, i).as_bytes()); }
    v40.extend_from_slice(b"Cookie: session=abcdefghijklmnopqrstuvwxyz0123456789\r\n\r\n");
    run("b430", b430);
    run("hdr40", &v40);
}
