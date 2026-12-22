// Differential + truncation evidence for marbhttp-header security hardening.
// Strict marbhttp-header vs upstream httparse (crates.io 1.10.1) must agree on
// Complete/Partial/Error-kind for every input tried. Fast/lazy/secure
// must never panic and must never return a pos beyond the input.
fn strict_marb(buf: &[u8]) -> String {
    let mut hdrs=[marbhttp_header::EMPTY_HEADER; 32]; let mut req=marbhttp_header::Request::new(&mut hdrs);
    match req.parse(buf) { Ok(marbhttp_header::Status::Complete(n)) => format!("Complete({}) count={} method={:?} path={:?}", n, req.headers.len(), req.method, req.path), Ok(marbhttp_header::Status::Partial) => "Partial".to_string(), Err(e) => format!("Err({:?})", e) }
}
fn strict_up(buf: &[u8]) -> String {
    let mut hdrs=[httparse::EMPTY_HEADER; 32]; let mut req=httparse::Request::new(&mut hdrs);
    match req.parse(buf) { Ok(httparse::Status::Complete(n)) => format!("Complete({}) count={} method={:?} path={:?}", n, req.headers.len(), req.method, req.path), Ok(httparse::Status::Partial) => "Partial".to_string(), Err(e) => format!("Err({:?})", e) }
}
fn main(){
    let hparse: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let mut mism=0usize; let mut total=0usize;
    // 1. truncations of hparse input, strict differential
    for len in 0..=hparse.len() {
        let buf=&hparse[..len]; total+=1;
        let a=strict_marb(buf); let b=strict_up(buf);
        if a!=b { mism+=1; if mism<=5 { println!("STRICT-DIFF trunc={} marb={} up={}", len, a, b); } }
        // fast/lazy/secure never panic, pos<=len
        let mut out=marbhttp_header::span::Request::default();
        if let Ok(n)=marbhttp_header::span::parse_request(buf,&mut out) { assert!(n<=len && out.count<=64, "fast pos/count out of range trunc={}", len); }
        if let Ok((_,n))=marbhttp_header::lazy::parse_head(buf) { assert!(n<=len, "lazy pos out of range"); }
        let mut hdrs=[marbhttp_header::EMPTY_HEADER; 32];
        let mut fout = marbhttp_header::span::Request::default();
        let _ = marbhttp_header::span::parse_request_secure(buf, &mut fout, &marbhttp_header::span::SecureConfig::default());
    }
    println!("strict-truncations total={} mismatches={}", total, mism);
    // 2. hand cases, strict differential
    let cases: Vec<&[u8]> = vec![
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding : chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding\t: chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding\x0b: chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\n Content-Length: 5\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\n\tContent-Length: 5\r\n\r\n",
        b"GET / HTTP/1.1\r\nHo\x00st: a\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\x00b\r\n\r\n",
        b"GET / HTTP/1.1\rX: y\r\n\r\n",
        b"GET / HTTP/1.1\nHost: a\n\n",
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\nEXTRA",
        b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n",
        b"FOO / HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET  / HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX: \xff\xfe\r\n\r\n",
    ];
    let mut cm=0usize;
    for (i,buf) in cases.iter().enumerate() {
        let a=strict_marb(buf); let b=strict_up(buf);
        if a!=b { cm+=1; println!("CASE-DIFF {} marb={} up={}", i, a, b); } else { println!("CASE-OK {} {}", i, a); }
    }
    println!("hand-cases mismatches={}/{}", cm, cases.len());
    // 3. fast vs strict agreement on valid normal inputs
    for buf in [hparse, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".as_slice(), b"POST /api HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n"] {
        let mut out=marbhttp_header::span::Request::default();
        let fr=marbhttp_header::span::parse_request(buf,&mut out);
        let sm=strict_marb(buf);
        println!("FAST-VS-STRICT fast={:?} strict={}", fr.map(|n|(n,out.count)), sm);
    }
}
