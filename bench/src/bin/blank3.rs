use std::hint::black_box;
use std::time::Instant;
#[cfg(target_arch="x86_64")]
use std::arch::x86_64::*;
#[target_feature(enable="avx512f", enable="avx512bw")]
unsafe fn find_blank_step61(buf: &[u8], headers_start: usize) -> Option<usize> {
    let total=buf.len();
    let cr_vec=_mm512_set1_epi8(b'\r' as i8);
    let lf_vec=_mm512_set1_epi8(b'\n' as i8);
    // blocks step 61, size 64, so any 4-byte pattern is wholly in one block
    let mut bp=headers_start;
    loop {
        if bp>=total { return None; }
        let actual_bp = if bp+64<=total { bp } else { total-64 };
        // for tail overlapping case, we still need to skip bytes before bp (if actual_bp<bp)
        let dat=_mm512_loadu_si512(buf.as_ptr().add(actual_bp) as *const __m512i);
        let crm=_mm512_cmpeq_epu8_mask(dat, cr_vec);
        let lfm=_mm512_cmpeq_epu8_mask(dat, lf_vec);
        let mut dbl = crm & (lfm>>1) & (crm>>2) & (lfm>>3);
        // only new bytes: for non-final blocks, first 61 bytes are new; for final block (actual_bp+64>=total), all bytes >=bp are new
        if actual_bp+64<total {
            // non-final: keep first 61 bytes of this block (relative to actual_bp, but if actual_bp<bp due to tail? not in this loop except last, so actual_bp==bp for non-final)
            dbl &= (1u64<<61)-1;
            if actual_bp < bp { let skip=bp-actual_bp; dbl &= !((1u64<<skip)-1); }
        } else {
            if actual_bp < bp { let skip=bp-actual_bp; dbl &= !((1u64<<skip)-1); }
        }
        if dbl!=0 {
            let idx=dbl.trailing_zeros() as usize;
            return Some(actual_bp+idx+2);
        }
        if actual_bp+64>=total { break; }
        bp += 61;
    }
    None
}
fn parse_head61(buf:&[u8])->Option<(usize,usize)>{
    let total=buf.len(); let mut pos=4usize;
    let mut found=None;
    while total-pos>=8 {
        let chunk=u64::from_ne_bytes(buf[pos..pos+8].try_into().unwrap());
        let x=chunk ^ 0x2020202020202020u64;
        let has=(x.wrapping_sub(0x0101010101010101u64)) & !x & 0x8080808080808080u64;
        if has!=0 { found=Some(pos+(has.trailing_zeros() as usize/8)); break; }
        pos+=8;
    }
    let sp=found?; pos=sp+1; pos+=8; pos+=2; let hs=pos;
    let blank=unsafe{find_blank_step61(buf,hs)}?;
    Some((hs,blank))
}
fn main(){
    let buf: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let buf=black_box(buf);
    println!("step61 blank {:?}", parse_head61(buf));
    for _ in 0..1_000_000 { let _=parse_head61(buf); }
    for run in 0..3 { let mut sum=0usize; let s=Instant::now(); for _ in 0..10_000_000 { let (hs,bl)=parse_head61(buf).unwrap(); sum+=hs+bl; } let e=s.elapsed(); println!("step61 run {} {:.1}ns sum={}", run, e.as_secs_f64()/1e7*1e9, sum); }
}
