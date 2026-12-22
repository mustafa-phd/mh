use std::hint::black_box;
#[cfg(target_arch="x86_64")]
use std::arch::x86_64::*;
fn main(){
    let buf: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let buf=black_box(buf);
    // print CRLF positions and colon positions by scalar scan
    for i in 0..buf.len()-1 { if buf[i]==b'\r' && buf[i+1]==b'\n' { println!("CRLF at {}", i); } }
    for i in 0..buf.len() { if buf[i]==b':' { println!("colon at {} context {:?}", i, String::from_utf8_lossy(&buf[i.saturating_sub(10)..(i+10).min(buf.len())])); } }
    println!("total {}", buf.len());
}
