use std::hint::black_box;
use std::time::Instant;
use marbhttp_header::span::Request;
#[cfg(target_arch="x86_64")]
use std::arch::x86_64::{_rdtsc, _mm_lfence};
fn rdtsc() -> u64 { unsafe { _mm_lfence(); _rdtsc() } }
fn main(){
    let buf: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let buf = black_box(buf);
    let mut out = Request::default();
    for _ in 0..1_000_000 { let _ = marbhttp_header::span::parse_request(buf, &mut out); }
    // time + cycles for 10M
    let s=Instant::now(); let c0=rdtsc();
    let mut sum=0usize;
    for _ in 0..10_000_000 { let n=marbhttp_header::span::parse_request(buf,&mut out).unwrap(); sum+=n+out.count; }
    let c1=rdtsc(); let e=s.elapsed();
    println!("v3 time {:.1}ns cycles/parse {:.1} freq {:.2}GHz sum={}", e.as_secs_f64()/1e7*1e9, (c1-c0) as f64/1e7, ((c1-c0) as f64/1e7)/(e.as_secs_f64()/1e7*1e9)*1000.0, sum);
    // request line only via lazy parse_head
    let s=Instant::now(); let c0=rdtsc(); let mut sum2=0usize;
    for _ in 0..10_000_000 { let (h,n)=marbhttp_header::lazy::parse_head(buf).unwrap(); sum2+=n+h.headers_start as usize; }
    let c1=rdtsc(); let e=s.elapsed();
    println!("lazy_head time {:.1}ns cycles/parse {:.1} sum={}", e.as_secs_f64()/1e7*1e9, (c1-c0) as f64/1e7, sum2);
}
