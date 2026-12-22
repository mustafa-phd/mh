use std::hint::black_box;
use std::time::Instant;
fn main(){
    let buf: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let buf = black_box(buf);
    // Tight section goes through span::parse_request, which
    // dispatches to the tight path on AVX512 CPUs.
    // (On an AVX512 machine this section and the marb-fast
    // section below measure the same dispatched path.)
    let mut out=marbhttp_header::span::Request::default();
    let mut sum=0usize;
    let s=Instant::now();
    for _ in 0..10_000_000 {
        let n: usize = marbhttp_header::span::parse_request(buf, &mut out).unwrap_or_default();
        sum += out.count + n;
    }
    let e=s.elapsed();
    println!("tight fixed 10M: {:.3}s {:.1}ns sum={}", e.as_secs_f64(), e.as_secs_f64()/10_000_000.0*1e9, sum);
    // upstream
    let mut headers=[httparse::EMPTY_HEADER; 32];
    let mut sum2=0usize;
    let s=Instant::now();
    for _ in 0..10_000_000 {
        let mut req=httparse::Request::new(&mut headers);
        let n=match req.parse(buf){Ok(httparse::Status::Complete(n))=>n,_=>0};
        sum2 += req.headers.len() + n;
    }
    let e=s.elapsed();
    println!("upstream fixed 10M: {:.3}s {:.1}ns sum={}", e.as_secs_f64(), e.as_secs_f64()/10_000_000.0*1e9, sum2);
    // marb fast (old AVX512 per-header)
    let mut out2=marbhttp_header::span::Request::default();
    let mut sum3=0usize;
    let s=Instant::now();
    for _ in 0..10_000_000 {
        let n: usize = marbhttp_header::span::parse_request(buf, &mut out2).unwrap_or_default();
        sum3 += out2.count + n;
    }
    let e=s.elapsed();
    println!("marb-fast fixed 10M: {:.3}s {:.1}ns sum={}", e.as_secs_f64(), e.as_secs_f64()/10_000_000.0*1e9, sum3);
}
