use std::hint::black_box;
use std::time::Instant;
use marbhttp_header::span::{Request, Span, Header};
#[cfg(target_arch="x86_64")]
use std::arch::x86_64::*;

// Prototype per-block full parse, CRLF-only, step61, pending colon, for floor measurement only
#[target_feature(enable="avx512f", enable="avx512bw")]
unsafe fn proto_full(buf: &[u8], out: &mut Request) -> Option<usize> {
    let total=buf.len();
    // request line: GET only fast path for prototype? Use full method chain like v3 but simplified: assume GET for bench, but check method bytes
    if total<23 { eprintln!("fail total"); return None; }
    // method GET
    if &buf[0..4]!=b"GET " { eprintln!("fail method"); return None; }
    out.method=Span{off:0,len:3};
    let mut pos=4usize;
    // path SWAR
    let pstart=pos; let mut found=None;
    while total-pos>=8 {
        let chunk=u64::from_ne_bytes(buf[pos..pos+8].try_into().unwrap());
        let x=chunk ^ 0x2020202020202020u64;
        let has=(x.wrapping_sub(0x0101010101010101u64)) & !x & 0x8080808080808080u64;
        if has!=0 { found=Some(pos+(has.trailing_zeros() as usize/8)); break; }
        pos+=8;
    }
    let sp=match found { Some(s)=>s, None=>{ eprintln!("fail path"); return None; } }; out.path=Span{off:pstart as u32,len:(sp-pstart) as u32}; pos=sp+1;
    if &buf[pos..pos+8]!=b"HTTP/1.1" { eprintln!("fail version pos={} {:?}", pos, &buf[pos..pos+8]); return None; }
    out.version=1; pos+=8; pos+=2;
    let mut line_start=pos;
    let mut pending_colon: Option<usize>=None;
    let mut count=0usize;
    let colon_vec=_mm512_set1_epi8(b':' as i8);
    let cr_vec=_mm512_set1_epi8(b'\r' as i8);
    let lf_vec=_mm512_set1_epi8(b'\n' as i8);
    // blocks step61 from line_start
    let mut bp=line_start;
    loop {
        if bp>=total { eprintln!("fail bp total line_start={} bp={}", line_start, bp); return None; }
        let actual_bp=if bp+64<=total {bp} else {total-64};
        let dat=_mm512_loadu_si512(buf.as_ptr().add(actual_bp) as *const __m512i);
        let mut colon_mask=_mm512_cmpeq_epu8_mask(dat, colon_vec);
        let crm=_mm512_cmpeq_epu8_mask(dat, cr_vec);
        let lfm=_mm512_cmpeq_epu8_mask(dat, lf_vec);
        let mut pair=crm & (lfm>>1);
        // cross-block pair for last byte already handled by step61? For non-tail blocks, pair within block covers new bytes' CRLFs, because any CRLF starting in new bytes [bp, bp+61) has both bytes within block [actual_bp, actual_bp+64) since bp+60+1 <= actual_bp+63 if actual_bp==bp, good. For tail, new bytes are [prev_end, total), pair starting in new bytes also within tail block.
        // keep only new bytes
        let is_last = actual_bp+64>=total;
        let new_end = if is_last { total } else { bp+61 };
        // keep mask for new bytes: bits where actual_bp+idx in [bp, new_end)
        let mut keep: u64 = u64::MAX;
        if actual_bp < bp { let skip=bp-actual_bp; keep &= !((1u64<<skip)-1); }
        if !is_last {
            // keep bits < (new_end - actual_bp)
            let new_len = new_end - actual_bp;
            if new_len<64 { keep &= (1u64<<new_len)-1; }
        }
        colon_mask &= keep; pair &= keep;
        // iterate pair bits in order
        let mut pm = pair;
        while pm!=0 {
            let idx=pm.trailing_zeros() as usize; let p=actual_bp+idx;
            pm &= pm-1;
            if p==line_start {
                // blank line
                out.count=count; return Some(p+2);
            }
            // colon for this line
            let colon = if let Some(c)=pending_colon { pending_colon=None; c } else {
                // find first colon in [line_start, p)
                let off_start = line_start.saturating_sub(actual_bp);
                let off_end = p - actual_bp;
                // colon_mask bits in [off_start, off_end)
                let mut cm = colon_mask;
                if off_start>0 { cm &= !((1u64<<off_start)-1); }
                if off_end<64 { cm &= (1u64<<off_end)-1; }
                if cm==0 { eprintln!("fail no colon line_start={} p={} block bp={} actual={}", line_start, p, bp, actual_bp); return None; }
                actual_bp + cm.trailing_zeros() as usize
            };
            if colon==line_start { eprintln!("fail empty name line_start={} colon={}", line_start, colon); return None; }
            let mut vs=colon+1;
            if vs<total && (buf[vs]==b' '||buf[vs]==b'\t') { vs+=1; }
            if count>=64 { eprintln!("fail count"); return None; }
            out.headers[count]=Header{name:Span{off:line_start as u32,len:(colon-line_start) as u32}, value:Span{off:vs as u32,len:(p-vs) as u32}};
            count+=1;
            line_start=p+2;
        }
        // after pair loop, if line_start is within new region and not at new_end, then pending line continues to next block: find its colon in current block if not already pending
        if line_start < new_end {
            if pending_colon.is_none() {
                let off_start = line_start.saturating_sub(actual_bp);
                let mut cm = colon_mask;
                if off_start>0 { cm &= !((1u64<<off_start)-1); }
                if cm!=0 { pending_colon=Some(actual_bp + cm.trailing_zeros() as usize); }
            }
            // carry line_start to next block
        } else {
            // line_start == new_end, next line starts in next block, pending should be None (since previous line ended at new_end-? actually if line_start==new_end, it means last line ended exactly at new_end-2, next line starts at new_end, which is next block's start, so no pending)
            pending_colon=None;
        }
        if is_last { eprintln!("fail no blank line_start={} bp={}", line_start, bp); return None; }
        bp = new_end;
    }
}

fn main(){
    let buf: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let buf=black_box(buf); let mut out=Request::default();
    match unsafe{proto_full(buf,&mut out)} { Some(n)=>{ println!("proto2 n={} count={} method={:?} path={:?}", n, out.count, out.method_slice(buf), out.path_slice(buf)); for i in 0..out.count { let (k,v)=out.header_slice(buf,i); println!(" {} {:?}={:?}", i, String::from_utf8_lossy(k), String::from_utf8_lossy(v)); } }, None=>println!("proto2 FAILED") }
    for _ in 0..1_000_000 { let _=unsafe{proto_full(buf,&mut out)}; }
    for run in 0..3 { let mut sum=0usize; let s=Instant::now(); for _ in 0..10_000_000 { let n=unsafe{proto_full(buf,&mut out)}.unwrap(); sum+=n+out.count; } let e=s.elapsed(); println!("proto2 run {} {:.1}ns sum={}", run, e.as_secs_f64()/1e7*1e9, sum); }
    // v3 in same binary for comparison
    for _ in 0..1_000_000 { let _=marbhttp_header::span::parse_request(buf,&mut out); }
    for run in 0..3 { let mut sum=0usize; let s=Instant::now(); for _ in 0..10_000_000 { let n=marbhttp_header::span::parse_request(buf,&mut out).unwrap(); sum+=n+out.count; } let e=s.elapsed(); println!("v3 run {} {:.1}ns sum={}", run, e.as_secs_f64()/1e7*1e9, sum); }
}
