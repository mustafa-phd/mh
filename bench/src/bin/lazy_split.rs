use std::hint::black_box;
use std::time::Instant;
fn timeit<F: FnMut()->usize>(name:&str, mut f:F){
    for _ in 0..1_000_000 { let _=f(); }
    for run in 0..3 { let mut sum=0usize; let s=Instant::now(); for _ in 0..10_000_000 { sum+=f(); } let e=s.elapsed(); println!("{} run {} {:.1}ns sum={}", name, run, e.as_secs_f64()/1e7*1e9, sum); }
}
fn main(){
    let buf: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let buf=black_box(buf);
    timeit("parse_head_new", || { let (h,n)=marbhttp_header::lazy::parse_head(buf).unwrap(); n+h.headers_start as usize+h.headers_end as usize });
    timeit("parse_head_plus_Host", || { let (h,n)=marbhttp_header::lazy::parse_head(buf).unwrap(); let v=marbhttp_header::lazy::get_header(buf,&h,b"Host").unwrap(); n+v.len as usize });
    timeit("get_header_Host_only_cached_head", || {
        // head parsed once outside timed loop? No, timeit calls f each iteration, so parse head inside f would dominate; instead precompute head here and use closure capturing it - but timeit takes FnMut, we can do manual loop below
        0
    });
    // manual: head once, then get_header only in loop
    let (head,_)=marbhttp_header::lazy::parse_head(buf).unwrap();
    for _ in 0..1_000_000 { let _=marbhttp_header::lazy::get_header(buf,&head,b"Host"); }
    for run in 0..3 { let mut sum=0usize; let s=Instant::now(); for _ in 0..10_000_000 { let v=marbhttp_header::lazy::get_header(buf,&head,b"Host").unwrap(); sum+=v.len as usize; } let e=s.elapsed(); println!("get_header_Host_cached run {} {:.1}ns sum={}", run, e.as_secs_f64()/1e7*1e9, sum); }
    // also: v3 and proto2 in same session for reference
    let mut out=marbhttp_header::span::Request::default();
    timeit("v3_full", || { let n=marbhttp_header::span::parse_request(buf,&mut out).unwrap(); n+out.count });
}
