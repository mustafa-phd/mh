use std::hint::black_box;
use std::time::Instant;
fn main(){
    let buf: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let buf = black_box(buf);
    let mut out=marbhttp_header::span::Request::default();
    // warmup 1M
    let mut sum=0usize;
    for _ in 0..1_000_000 { let n: usize = marbhttp_header::span::parse_request(buf, &mut out).unwrap_or_default(); sum+=out.count+n; }
    println!("warmup sum={}", sum);
    for run in 0..3 {
        let mut sum=0usize; let s=Instant::now();
        for _ in 0..10_000_000 { let n: usize = marbhttp_header::span::parse_request(buf, &mut out).unwrap_or_default(); sum+=out.count+n; }
        let e=s.elapsed(); println!("run {} {:.1}ns sum={}", run, e.as_secs_f64()/1e7*1e9, sum);
    }
}
