use std::hint::black_box;
use std::time::Instant;
fn method_u64(buf: &[u8], pos: usize) -> Option<(usize, usize)> {
    if buf.len() - pos < 8 { return None; }
    let x = u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());
    // Masked compares: first N bytes (method + space) in LE order are low bytes.
    // GET(3)+SP=4, POST(4)+SP=5, HEAD(4)+SP=5, PUT(3)+SP=4, DELETE(6)+SP=7, CONNECT(7)+SP=8, OPTIONS(7)+SP=8, TRACE(5)+SP=6, PATCH(5)+SP=6
    if x & 0xffff_ffff == u64::from_le_bytes(*b"GET \0\0\0\0") & 0xffff_ffff { return Some((3, 4)); }
    if x & 0xffff_ffff_ffff == u64::from_le_bytes(*b"POST \0\0\0") & 0xffff_ffff_ffff { return Some((4, 5)); }
    if x & 0xffff_ffff_ffff == u64::from_le_bytes(*b"HEAD \0\0\0") & 0xffff_ffff_ffff { return Some((4, 5)); }
    if x & 0xffff_ffff == u64::from_le_bytes(*b"PUT \0\0\0\0") & 0xffff_ffff { return Some((3, 4)); }
    if x & 0x00ff_ffff_ffff_ffff == u64::from_le_bytes(*b"DELETE \0") & 0x00ff_ffff_ffff_ffff { return Some((6, 7)); }
    if x == u64::from_le_bytes(*b"CONNECT ") { return Some((7, 8)); }
    if x == u64::from_le_bytes(*b"OPTIONS ") { return Some((7, 8)); }
    if x & 0xffff_ffff_ffff == u64::from_le_bytes(*b"TRACE \0\0") & 0xffff_ffff_ffff { return Some((5, 6)); }
    if x & 0xffff_ffff_ffff == u64::from_le_bytes(*b"PATCH \0\0") & 0xffff_ffff_ffff { return Some((5, 6)); }
    None
}
fn main() {
    let buf: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let buf = black_box(buf);
    // Per-request Default vs reuse
    for _ in 0..1_000_000 { let mut o = marbhttp_header::span::Request::default(); let _ = marbhttp_header::span::parse_request(buf, &mut o); }
    for run in 0..3 { let mut sum = 0usize; let s = Instant::now(); for _ in 0..10_000_000 { let mut o = marbhttp_header::span::Request::default(); let n = marbhttp_header::span::parse_request(buf, &mut o).unwrap(); sum += n + o.count; } println!("parse_with_default run {} {:.1}ns sum={}", run, s.elapsed().as_secs_f64() / 1e7 * 1e9, sum); }
    let mut o = marbhttp_header::span::Request::default();
    for _ in 0..1_000_000 { let _ = marbhttp_header::span::parse_request(buf, &mut o); }
    for run in 0..3 { let mut sum = 0usize; let s = Instant::now(); for _ in 0..10_000_000 { let n = marbhttp_header::span::parse_request(buf, &mut o).unwrap(); sum += n + o.count; } println!("parse_reuse_out run {} {:.1}ns sum={}", run, s.elapsed().as_secs_f64() / 1e7 * 1e9, sum); }
    // Zeroing alone: 1024 bytes
    for run in 0..3 { let mut sum = 0u32; let s = Instant::now(); for _ in 0..10_000_000 { let a = [marbhttp_header::span::Header::default(); 64]; sum += a[0].name.len; sum += a[63].value.len; } println!("zero_1024 run {} {:.1}ns sum={}", run, s.elapsed().as_secs_f64() / 1e7 * 1e9, sum); }
    // Method: current (via parse, GET is first) vs u64 prototype, GET and DELETE inputs
    let del_buf: &[u8] = b"DELETE /y HTTP/1.1\r\nHost: a\r\n\r\n";
    for (name, b) in [("GET", buf), ("DELETE", del_buf)] {
        for run in 0..3 { let mut sum = 0usize; let s = Instant::now(); for _ in 0..10_000_000 { let r = method_u64(b, 0).unwrap(); sum += r.0 + r.1; } println!("method_u64_{} run {} {:.1}ns sum={}", name, run, s.elapsed().as_secs_f64() / 1e7 * 1e9, sum); }
    }
}
