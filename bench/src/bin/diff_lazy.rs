use std::hint::black_box;
// Reference scalar blank search: line scan, blank = empty line (CRLF or LF at line start)
fn ref_blank(buf: &[u8], hs: usize) -> Option<usize> {
    let mut j=hs;
    while j<buf.len() {
        if buf[j]==b'\r' && j+1<buf.len() && buf[j+1]==b'\n' { return Some(j); }
        if buf[j]==b'\n' { return Some(j); }
        while j<buf.len() && buf[j]!=b'\n' { j+=1; }
        if j<buf.len() { j+=1; }
    }
    None
}
fn main(){
    let bench: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let bench=black_box(bench);
    let mut mism=0usize; let mut total=0usize;
    // truncations
    for cut in 0..=bench.len() {
        let inp=&bench[..cut];
        let res=marbhttp_header::lazy::parse_head(inp);
        let hs=23usize; // for bench, headers_start is 23 if request line complete, else parse_head may return Incomplete/Invalid before blank search; handle: only compare when request line complete (cut>=23)
        if cut<23 { continue; }
        total+=1;
        match res {
            Ok((h,n)) => {
                let r=ref_blank(inp, hs);
                match r {
                    Some(rb) => { if h.headers_end as usize!=rb || n!=rb+2 { println!("mismatch cut {} new he={} n={} ref blank={}", cut, h.headers_end, n, rb); mism+=1; } },
                    None => { println!("mismatch cut {} new Ok he={} but ref None", cut, h.headers_end); mism+=1; }
                }
            },
            Err(e) => {
                // parse_head should return Incomplete if no blank yet, Invalid only for request line errors (none in truncations of valid bench, except partial version? cut>=23 means request line complete, so only Incomplete expected when no blank)
                if ref_blank(inp, hs).is_some() { println!("mismatch cut {} new Err {:?} but ref blank exists", cut, e); mism+=1; }
                // else Incomplete is correct, do not count as mismatch
                if format!("{:?}", e)!="Incomplete" { println!("note cut {} Err {:?} (expected Incomplete)", cut, e); }
            }
        }
    }
    println!("truncations total={} mismatches={}", total, mism);
    // LF-only version
    let lf: Vec<u8> = bench.iter().cloned().filter(|&b| b!=b'\r').collect();
    // LF version: CRLF -> LF, so blank is "\n\n" at end, headers_end should be position of second LF's start? For LF, blank line is single "\n" at line start, headers_end = position of that "\n", consumed = +1
    // Our ref_blank handles LF: line scan will find blank at LF line start, good.
    // Test LF truncations similarly (request line for LF: "GET /cookies HTTP/1.1\n" length 22, headers_start=22)
    let mut mism2=0usize;
    for cut in 0..=lf.len() {
        if cut<22 { continue; }
        let inp=&lf[..cut];
        match marbhttp_header::lazy::parse_head(inp) {
            Ok((h,n)) => {
                if let Some(rb)=ref_blank(inp, 22) {
                    // consumed for LF blank should be rb+1, for CRLF blank rb+2; LF version blank is LF, so n should be rb+1
                    if h.headers_end as usize!=rb || n!=rb+1 { println!("LF mismatch cut {} he={} n={} ref={}", cut, h.headers_end, n, rb); mism2+=1; }
                } else { println!("LF mismatch cut {} Ok but ref None", cut); mism2+=1; }
            },
            Err(e) => {
                if ref_blank(inp, 22).is_some() { println!("LF mismatch cut {} Err {:?} but ref blank", cut, e); mism2+=1; }
            }
        }
    }
    println!("LF truncations mismatches={}", mism2);
    // Random headers with varying lengths to place blank at many block boundaries
    let mut state: u64 = 0x123456789abcdef;
    let mut next_rand = || { state ^= state<<13; state ^= state>>7; state ^= state<<17; state };
    let mut mism3=0usize;
    for trial in 0..200 {
        let nhdr = 1 + (next_rand()%12) as usize;
        let mut v = Vec::new();
        v.extend_from_slice(b"GET /p HTTP/1.1\r\n");
        for hi in 0..nhdr {
            let nlen = 2 + (next_rand()%10) as usize;
            let vlen = 1 + (next_rand()%40) as usize;
            for k in 0..nlen { v.push(b'A' + ((hi+k)%26) as u8); }
            v.push(b':'); v.push(b' ');
            for _ in 0..vlen { v.push(b'x'); }
            v.extend_from_slice(b"\r\n");
        }
        v.extend_from_slice(b"\r\n");
        let hs = 15usize; // "GET /p HTTP/1.1\r\n" = 17? actually GET(3)+space1+/p2+space1+HTTP/1.1(8)+CRLF2=17, wait compute: 3+1+2+1+8+2=17, so hs=17, not 15. Use parse_head's own headers_start for comparison, not fixed.
        match marbhttp_header::lazy::parse_head(&v) {
            Ok((h,n)) => {
                let r = ref_blank(&v, h.headers_start as usize);
                match r { Some(rb) => { if h.headers_end as usize!=rb { println!("rand trial {} he={} ref={} len={}", trial, h.headers_end, rb, v.len()); mism3+=1; } }, None => { println!("rand trial {} Ok but ref None len={}", trial, v.len()); mism3+=1; } }
                let _ = n;
            },
            Err(e) => { println!("rand trial {} Err {:?} len={}", trial, e, v.len()); mism3+=1; }
        }
    }
    println!("random mismatches={}", mism3);
    println!("DONE mism total={}", mism+mism2+mism3);
}
