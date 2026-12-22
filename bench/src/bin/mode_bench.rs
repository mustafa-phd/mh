// Mode-matrix bench: three modes only - Lazy (head-only),
// Normal, Secure - on the 430-byte hparse input and on a
// 40-header input. Secure is parse_request_secure only.
// Modes are NEVER mixed: Lazy numbers are head-only, Secure
// numbers include framing validation competitors do not do.
// Warmup 1M + 3x10M for 430B, warmup 200k + 3x1M for 40-header
// (10M at ~2us would be ~20s/mode).
use std::hint::black_box;
use std::time::Instant;
fn bench_430(buf: &[u8]) {
    let buf = black_box(buf);
    let mut out = marbhttp_header::span::Request::default();
    for _ in 0..1_000_000 { let _ = marbhttp_header::span::parse_request(buf, &mut out); }
    for run in 0..3 { let mut sum = 0usize; let s = Instant::now(); for _ in 0..10_000_000 { let n = match marbhttp_header::span::parse_request(buf, &mut out) { Ok(n) => n, _ => 0 }; sum += out.count + n; } println!("430 normal run {} {:.1}ns sum={}", run, s.elapsed().as_secs_f64() / 1e7 * 1e9, sum); }
    for _ in 0..1_000_000 { let _ = marbhttp_header::span::parse_request_secure_default(buf, &mut out); }
    for run in 0..3 { let mut sum = 0usize; let s = Instant::now(); for _ in 0..10_000_000 { let n = match marbhttp_header::span::parse_request_secure_default(buf, &mut out) { Ok(marbhttp_header::span::SecureStatus::Complete(o)) => o.consumed, _ => 0 }; sum += n; } println!("430 secure run {} {:.1}ns sum={}", run, s.elapsed().as_secs_f64() / 1e7 * 1e9, sum); }
    for _ in 0..1_000_000 { let _ = marbhttp_header::lazy::parse_head(buf); }
    for run in 0..3 { let mut sum = 0usize; let s = Instant::now(); for _ in 0..10_000_000 { let (h, n) = marbhttp_header::lazy::parse_head(buf).unwrap(); sum += n + h.headers_end as usize; } println!("430 lazy-head run {} {:.1}ns sum={}", run, s.elapsed().as_secs_f64() / 1e7 * 1e9, sum); }
    for _ in 0..1_000_000 { let (h, _) = marbhttp_header::lazy::parse_head(buf).unwrap(); let _ = marbhttp_header::lazy::get_header(buf, &h, b"Host"); }
    for run in 0..3 { let mut sum = 0usize; let s = Instant::now(); for _ in 0..10_000_000 { let (h, n) = marbhttp_header::lazy::parse_head(buf).unwrap(); let v = marbhttp_header::lazy::get_header(buf, &h, b"Host").unwrap(); sum += n + v.len as usize; } println!("430 lazy+Host run {} {:.1}ns sum={}", run, s.elapsed().as_secs_f64() / 1e7 * 1e9, sum); }
}
fn bench_40(buf: &[u8]) {
    let buf = black_box(buf);
    let mut out = marbhttp_header::span::Request::default();
    for _ in 0..200_000 { let _ = marbhttp_header::span::parse_request(buf, &mut out); }
    for run in 0..3 { let mut sum = 0usize; let s = Instant::now(); for _ in 0..1_000_000 { let n = match marbhttp_header::span::parse_request(buf, &mut out) { Ok(n) => n, _ => 0 }; sum += out.count + n; } println!("40hdr normal run {} {:.1}ns sum={}", run, s.elapsed().as_secs_f64() / 1e6 * 1e9, sum); }
    for _ in 0..200_000 { let _ = marbhttp_header::span::parse_request_secure_default(buf, &mut out); }
    for run in 0..3 { let mut sum = 0usize; let s = Instant::now(); for _ in 0..1_000_000 { let n = match marbhttp_header::span::parse_request_secure_default(buf, &mut out) { Ok(marbhttp_header::span::SecureStatus::Complete(o)) => o.consumed, _ => 0 }; sum += n; } println!("40hdr secure run {} {:.1}ns sum={}", run, s.elapsed().as_secs_f64() / 1e6 * 1e9, sum); }
    for _ in 0..200_000 { let _ = marbhttp_header::lazy::parse_head(buf); }
    for run in 0..3 { let mut sum = 0usize; let s = Instant::now(); for _ in 0..1_000_000 { let (h, n) = marbhttp_header::lazy::parse_head(buf).unwrap(); sum += n + h.headers_end as usize; } println!("40hdr lazy-head run {} {:.1}ns sum={}", run, s.elapsed().as_secs_f64() / 1e6 * 1e9, sum); }
    for _ in 0..200_000 { let (h, _) = marbhttp_header::lazy::parse_head(buf).unwrap(); let _ = marbhttp_header::lazy::get_header(buf, &h, b"Host"); }
    for run in 0..3 { let mut sum = 0usize; let s = Instant::now(); for _ in 0..1_000_000 { let (h, n) = marbhttp_header::lazy::parse_head(buf).unwrap(); let v = marbhttp_header::lazy::get_header(buf, &h, b"Host").unwrap(); sum += n + v.len as usize; } println!("40hdr lazy+Host run {} {:.1}ns sum={}", run, s.elapsed().as_secs_f64() / 1e6 * 1e9, sum); }
}
fn main() {
    let buf430: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    println!("430 len={}", buf430.len());
    bench_430(buf430);
    let mut v40 = b"GET /api/v1/users HTTP/1.1\r\nHost: api.example.com\r\n".to_vec();
    for i in 0..38 { v40.extend_from_slice(format!("X-Header-{:02}: value-{:02}-padding-padding-padding-padding\r\n", i, i).as_bytes()); }
    v40.extend_from_slice(b"Cookie: session=abcdefghijklmnopqrstuvwxyz0123456789\r\n\r\n");
    println!("40hdr len={} headers=40", v40.len());
    bench_40(&v40);
}
