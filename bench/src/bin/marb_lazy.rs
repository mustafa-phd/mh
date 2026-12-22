use std::hint::black_box;
use std::time::Instant;
fn main(){
    let buf: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let buf = black_box(buf);
    match marbhttp_header::lazy::parse_head(buf){ Ok((h,n))=>{ println!("lazy head n={} method={:?} path={:?} ver={} hs={} he={}", n, &buf[h.method.off as usize..(h.method.off+h.method.len) as usize], &buf[h.path.off as usize..(h.path.off+h.path.len) as usize], h.version, h.headers_start, h.headers_end); if let Some(v)=marbhttp_header::lazy::get_header(buf,&h,b"Host"){ println!("Host={:?}", &buf[v.off as usize..(v.off+v.len) as usize]); } else { println!("Host NOT FOUND"); } }, Err(e)=>println!("lazy ERR {:?}", e)};
    for _ in 0..1_000_000 { let (h,_)=marbhttp_header::lazy::parse_head(buf).unwrap(); let _=marbhttp_header::lazy::get_header(buf,&h,b"Host"); }
    for run in 0..3 {
        let mut sum=0usize; let s=Instant::now();
        for _ in 0..10_000_000 { let (h,n)=marbhttp_header::lazy::parse_head(buf).unwrap(); let v=marbhttp_header::lazy::get_header(buf,&h,b"Host").unwrap(); sum+=n as usize + v.len as usize; }
        let e=s.elapsed(); println!("lazy+Host run {} {:.1}ns sum={}", run, e.as_secs_f64()/1e7*1e9, sum);
    }
}
