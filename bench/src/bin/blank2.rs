use std::hint::black_box;
use std::time::Instant;
#[cfg(target_arch="x86_64")]
use std::arch::x86_64::*;
#[target_feature(enable="avx512f", enable="avx512bw")]
unsafe fn find_blank_crlf(buf: &[u8], headers_start: usize) -> Option<usize> {
    let total=buf.len();
    let cr_vec=_mm512_set1_epi8(b'\r' as i8);
    let lf_vec=_mm512_set1_epi8(b'\n' as i8);
    let mut bp=headers_start;
    while bp<total {
        let actual_bp=if bp+64<=total {bp} else {total-64};
        let dat=_mm512_loadu_si512(buf.as_ptr().add(actual_bp) as *const __m512i);
        let crm=_mm512_cmpeq_epu8_mask(dat, cr_vec);
        let lfm=_mm512_cmpeq_epu8_mask(dat, lf_vec);
        let mut dbl = crm & (lfm>>1) & (crm>>2) & (lfm>>3);
        if actual_bp < bp { let skip=bp-actual_bp; dbl &= !((1u64<<skip)-1); }
        // cross-block double: if block ends with \r\n\r and next byte is \n, or ends with \r\n and next block starts \r\n, etc. Handle by byte check at block end for patterns that span boundary: check last 3 bytes of block region + next byte
        // For prototype, handle cross-block by also checking scalar double at boundary: if actual_bp+64<total {
        //   let endp=actual_bp+64; // first byte of next block
        //   if endp>=bp && endp+3<total && buf[endp-3]==b'\r' etc? Simpler: after mask loop, if no dbl in this block, check boundary bytes via scalar: positions endp-3..endp+1 for \r\n\r\n
        // }
        if dbl!=0 {
            let idx=dbl.trailing_zeros() as usize;
            let start=actual_bp+idx;
            return Some(start+2); // blank line start = start+2 (first CRLF is end of last header, second CRLF is blank)
        }
        // cross-block check: double CRLF spanning block boundary: need to check 3 positions that cross boundary: start at actual_bp+61,62,63
        if actual_bp+64<total {
            for s in [actual_bp+61, actual_bp+62, actual_bp+63] {
                if s>=bp && s+3<total && buf[s]==b'\r' && buf[s+1]==b'\n' && buf[s+2]==b'\r' && buf[s+3]==b'\n' { return Some(s+2); }
            }
        }
        if actual_bp+64>=total { break; }
        bp=actual_bp+64;
    }
    None
}
fn parse_head_crlf(buf:&[u8])->Option<(usize,usize)>{
    let total=buf.len(); let mut pos=4usize; // GET + space, simplified for prototype
    let pstart=pos; let mut found=None;
    while total-pos>=8 {
        let chunk=u64::from_ne_bytes(buf[pos..pos+8].try_into().unwrap());
        let x=chunk ^ 0x2020202020202020u64;
        let has=(x.wrapping_sub(0x0101010101010101u64)) & !x & 0x8080808080808080u64;
        if has!=0 { found=Some(pos+(has.trailing_zeros() as usize/8)); break; }
        pos+=8;
    }
    let sp=found?; pos=sp+1; pos+=8; pos+=2; let hs=pos;
    let blank=unsafe{find_blank_crlf(buf,hs)}?;
    Some((hs,blank))
}
fn main(){
    let buf: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let buf=black_box(buf);
    println!("crlf blank {:?}", parse_head_crlf(buf));
    for _ in 0..1_000_000 { let _=parse_head_crlf(buf); }
    for run in 0..3 { let mut sum=0usize; let s=Instant::now(); for _ in 0..10_000_000 { let (hs,bl)=parse_head_crlf(buf).unwrap(); sum+=hs+bl; } let e=s.elapsed(); println!("crlf_head run {} {:.1}ns sum={}", run, e.as_secs_f64()/1e7*1e9, sum); }
}
