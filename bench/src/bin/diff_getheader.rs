use marbhttp_header::span::Span;
// scalar reference get_header (copy of old scalar logic, independent)
fn ref_get(buf: &[u8], hs: usize, he: usize, name: &[u8]) -> Option<Span> {
    let mut pos=hs;
    while pos<he {
        let mut colon=pos; while colon<he && buf[colon]!=b':' { colon+=1; }
        if colon>=he { return None; }
        if colon-pos==name.len() {
            let mut ok=true; for k in 0..name.len() { if (buf[pos+k]|0x20)!=(name[k]|0x20) { ok=false; break; } }
            if ok {
                let mut vs=colon+1; if vs<he && (buf[vs]==b' '||buf[vs]==b'\t') { vs+=1; }
                let mut eol=vs; while eol<he && buf[eol]!=b'\r' && buf[eol]!=b'\n' { eol+=1; }
                return Some(Span{off:vs as u32,len:(eol-vs) as u32});
            }
        }
        while pos<he && buf[pos]!=b'\n' { pos+=1; }
        if pos<he { pos+=1; }
    }
    None
}
fn main(){
    let bench: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let (head,_)=marbhttp_header::lazy::parse_head(bench).unwrap();
    let mut mism=0usize;
    for name in [b"Host".as_slice(), b"host".as_slice(), b"HOST".as_slice(), b"Connection".as_slice(), b"Cookie".as_slice(), b"Accept".as_slice(), b"User-Agent".as_slice(), b"Missing".as_slice(), b"Ho".as_slice(), b"HostX".as_slice()] {
        let a=marbhttp_header::lazy::get_header(bench,&head,name);
        let b=ref_get(bench, head.headers_start as usize, head.headers_end as usize, name);
        if a!=b { println!("mismatch {:?} new={:?} ref={:?}", String::from_utf8_lossy(name), a, b); mism+=1; } else {
            if let Some(v)=a { println!("ok {:?} = {:?}", String::from_utf8_lossy(name), String::from_utf8_lossy(&bench[v.off as usize..(v.off+v.len) as usize])); } else { println!("ok {:?} = None", String::from_utf8_lossy(name)); }
        }
    }
    // LF-only
    let lf: Vec<u8> = bench.iter().cloned().filter(|&b| b!=b'\r').collect();
    let (head2,_)=marbhttp_header::lazy::parse_head(&lf).unwrap();
    for name in [b"Host".as_slice(), b"Cookie".as_slice(), b"Missing".as_slice()] {
        let a=marbhttp_header::lazy::get_header(&lf,&head2,name);
        let b=ref_get(&lf, head2.headers_start as usize, head2.headers_end as usize, name);
        if a!=b { println!("LF mismatch {:?} new={:?} ref={:?}", String::from_utf8_lossy(name), a, b); mism+=1; }
    }
    println!("get_header diff mismatches={}", mism);
}
