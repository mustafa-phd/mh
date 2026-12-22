// This bin goes through span::parse_request, which dispatches to the tight path on AVX512 CPUs.
use std::hint::black_box;
use std::time::{Duration, Instant};
fn main(){
    let buf: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let mut out=marbhttp_header::span::Request::default();
    match marbhttp_header::span::parse_request(buf, &mut out){ Ok(n)=>{ println!("tight correct n={} count={} method={:?} path={:?} ver={}", n, out.count, out.method_slice(buf), out.path_slice(buf), out.version); for i in 0..out.count { println!("  h{} {:?}", i, out.header_slice(buf,i)); } }, Err(e)=>println!("tight ERR {:?}", e)};
    let mut times=Vec::new();
    for _ in 0..5 {
        let mut out=marbhttp_header::span::Request::default();
        let mut cnt=0u64; let s=Instant::now();
        while s.elapsed()<Duration::from_millis(200) {
            let n: usize = marbhttp_header::span::parse_request(black_box(buf), &mut out).unwrap_or_default();
            black_box(n); black_box(out.count); cnt+=1;
        }
        times.push(s.elapsed().as_secs_f64()/cnt as f64*1e9);
    }
    times.sort_by(|a,b|a.partial_cmp(b).unwrap());
    println!("tight hparse-input median {:.1}ns", times[2]);
    // short
    let short: &[u8]=b"GET / HTTP/1.0\r\nHost: example.com\r\nCookie: session=60; user_id=1\r\n\r\n";
    let mut times2=Vec::new();
    for _ in 0..5 {
        let mut out=marbhttp_header::span::Request::default();
        let mut cnt=0u64; let s=Instant::now();
        while s.elapsed()<Duration::from_millis(200) {
            let n: usize = marbhttp_header::span::parse_request(black_box(short), &mut out).unwrap_or_default();
            black_box(n); cnt+=1;
        }
        times2.push(s.elapsed().as_secs_f64()/cnt as f64*1e9);
    }
    times2.sort_by(|a,b|a.partial_cmp(b).unwrap());
    println!("tight req_short median {:.1}ns", times2[2]);
}
