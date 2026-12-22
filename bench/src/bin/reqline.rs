use std::hint::black_box;
use std::time::Instant;
use marbhttp_header::span::{Request, Span};
fn reqline_only(buf: &[u8], out: &mut Request) -> usize {
    let total=buf.len(); let mut pos=0usize;
    // skip empty (none)
    let m4=&buf[pos..pos+4]; let (mlen,mws)=if m4==b"GET " {(3,4)} else {(0,0)};
    out.method=Span{off:pos as u32,len:mlen as u32}; pos+=mws;
    let pstart=pos;
    let mut found=None;
    while total-pos>=8 {
        let chunk=u64::from_ne_bytes(buf[pos..pos+8].try_into().unwrap());
        let x=chunk ^ 0x2020202020202020u64;
        let has=(x.wrapping_sub(0x0101010101010101u64)) & !x & 0x8080808080808080u64;
        if has!=0 { found=Some(pos+(has.trailing_zeros() as usize/8)); break; }
        pos+=8;
    }
    let sp=found.unwrap(); out.path=Span{off:pstart as u32,len:(sp-pstart) as u32}; pos=sp+1;
    out.version=1; pos+=8; pos+=2; pos
}
fn main(){
    let buf: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let buf=black_box(buf); let mut out=Request::default();
    println!("reqline pos={} method={:?} path={:?}", reqline_only(buf,&mut out), out.method_slice(buf), out.path_slice(buf));
    for _ in 0..1_000_000 { let _=reqline_only(buf,&mut out); }
    for run in 0..3 { let mut sum=0usize; let s=Instant::now(); for _ in 0..10_000_000 { sum+=reqline_only(buf,&mut out); } let e=s.elapsed(); println!("reqline run {} {:.1}ns sum={}", run, e.as_secs_f64()/1e7*1e9, sum); }
}
