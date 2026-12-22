use std::hint::black_box;
use std::time::{Duration, Instant};
fn bench_span(name: &str, buf: &[u8]) {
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
    println!("{} len={} marb-fast={:.1}ns count={}", name, buf.len(), times[2], marbhttp_header::span::Request::default().count);
}
fn main(){
    let buf: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    // correctness check
    let mut out=marbhttp_header::span::Request::default();
    match marbhttp_header::span::parse_request(buf, &mut out){ Ok(n)=>println!("correct n={} count={} method={:?} path={:?} version={} h0={:?} hlast={:?}", n, out.count, out.method_slice(buf), out.path_slice(buf), out.version, out.header_slice(buf,0), out.header_slice(buf,out.count-1)), Err(e)=>println!("correct ERR {:?}", e)};
    bench_span("hparse-input", buf);
    let short: &[u8]=b"GET / HTTP/1.0\r\nHost: example.com\r\nCookie: session=60; user_id=1\r\n\r\n";
    bench_span("req_short", short);
    let med: &[u8]=b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: ja,en-us;q=0.7,en;q=0.3\r\nAccept-Encoding: gzip,deflate\r\nAccept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\nKeep-Alive: 115\r\nConnection: keep-alive\r\nCookie: a=1; b=2\r\n\r\n";
    bench_span("req_med", med);
}
