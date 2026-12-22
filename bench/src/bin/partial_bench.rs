// Partial-cost bench for lazy::parse_head: truncated heads with NO
// blank line, so the SIMD blank search returns None. Pre-fix code
// then ran a full scalar line scan on top of the SIMD scan;
// post-fix code returns Incomplete directly (scalar only as a
// debug_assert). Sizes: ~200B, 4KB, 60KB truncated heads.
use std::hint::black_box;
use std::time::Instant;
fn bench_trunc(name: &str, buf: &[u8], iters: usize) {
    let buf = black_box(buf);
    for _ in 0..10_000 { let _ = marbhttp_header::lazy::parse_head(buf); }
    for run in 0..3 { let mut sum = 0usize; let s = Instant::now(); for _ in 0..iters { sum += marbhttp_header::lazy::parse_head(buf).is_err() as usize; } println!("partial {} run {} {:.1}ns sum={}", name, run, s.elapsed().as_secs_f64() / iters as f64 * 1e9, sum); }
}
fn main() {
    let mut small = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nCookie: name=wookie".to_vec();
    small.extend_from_slice(b"\r\nX: padding-padding-padding-padding-padding-padding");
    println!("small len={}", small.len());
    bench_trunc("200B", &small, 1_000_000);
    let mut mid = b"GET / HTTP/1.1\r\nHost: a.example\r\n".to_vec();
    while mid.len() < 4000 { mid.extend_from_slice(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n"); }
    println!("mid len={}", mid.len());
    bench_trunc("4KB", &mid, 1_000_000);
    let mut big = b"GET / HTTP/1.1\r\nHost: a.example\r\n".to_vec();
    while big.len() < 60000 { big.extend_from_slice(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n"); }
    println!("big len={}", big.len());
    bench_trunc("60KB", &big, 200_000);
}
