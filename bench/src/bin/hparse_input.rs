use std::hint::black_box;
use std::time::{Duration, Instant};
fn main(){
    let buf: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    println!("len {}", buf.len());
    let mut up=Vec::new();
    for _ in 0..5 {
        let mut headers=[httparse::EMPTY_HEADER; 32];
        let mut cnt=0u64; let s=Instant::now();
        while s.elapsed()<Duration::from_millis(200) {
            let mut req=httparse::Request::new(&mut headers);
            let n=match req.parse(black_box(buf)){Ok(httparse::Status::Complete(n))=>n,_=>0};
            black_box(n); cnt+=1;
        }
        up.push(s.elapsed().as_secs_f64()/cnt as f64*1e9);
    }
    up.sort_by(|a,b|a.partial_cmp(b).unwrap());
    println!("upstream hparse-input median {:.1}ns", up[2]);
    let mut fa=Vec::new();
    for _ in 0..5 {
        let mut headers=[marbhttp_header::EMPTY_HEADER; 32];
        let mut cnt=0u64; let s=Instant::now();
        while s.elapsed()<Duration::from_millis(200) {
            let mut req=marbhttp_header::Request::new(&mut headers);
            let n=match req.parse(black_box(buf)){Ok(marbhttp_header::Status::Complete(n))=>n,_=>0};
            black_box(n); cnt+=1;
        }
        fa.push(s.elapsed().as_secs_f64()/cnt as f64*1e9);
    }
    fa.sort_by(|a,b|a.partial_cmp(b).unwrap());
    println!("span hparse-input median {:.1}ns speedup vs upstream {:.2}x", fa[2], up[2]/fa[2]);
}
