use std::hint::black_box;
use std::time::Instant;
use marbhttp_header::span::Span;
#[cfg(target_arch="x86_64")]
use std::arch::x86_64::*;

// blank via mask trick, blocks anchored at headers_start, tail overlap handled by skipping overlap bytes
#[target_feature(enable="avx512f", enable="avx512bw")]
unsafe fn find_blank(buf: &[u8], headers_start: usize) -> Option<usize> {
    let total = buf.len();
    let cr_vec = _mm512_set1_epi8(b'\r' as i8);
    let lf_vec = _mm512_set1_epi8(b'\n' as i8);
    let mut bp = headers_start;
    // prev line end info for cross-block blank: if previous block ended with a line terminator and next block starts with empty line, blank is at next block start.
    // We track: prev_end_pos and prev_term_len, if prev_end_pos + prev_term_len == bp and first line_end in current block == bp, then blank.
    // Simpler cross-block handling: at start of each block after first, check if buf[bp]==b'\r' or b'\n' and previous byte was terminator end.
    // For prototype, we handle cross-block by checking byte before bp: if bp>headers_start and (buf[bp-1]==b'\n') and (buf[bp]==b'\r' && buf[bp+1]==b'\n' || buf[bp]==b'\n') then blank at bp, provided previous line was not blank itself (it wasn't, because we would have returned earlier).
    // Actually previous line end detection: we need to know if previous block's last line_end was at bp-2 or bp-1. Instead of tracking, we can just check: if bp>headers_start {
    //   let prev_is_term_end = buf[bp-1]==b'\n'; // last byte of previous block region is LF, meaning previous line ended at bp-2 (CRLF) or bp-1 (LF)
    //   if prev_is_term_end {
    //     // current line starts at bp, if it is empty (CRLF or LF at bp), then blank
    //     if buf[bp]==b'\r' && bp+1<total && buf[bp+1]==b'\n' { return Some(bp); }
    //     if buf[bp]==b'\n' { return Some(bp); }
    //   }
    // }
    // This check is 3 byte loads per block, cheap.
    while bp < total {
        // cross-block blank check before processing current block (except first block)
        if bp > headers_start && buf[bp-1]==b'\n' {
            if bp < total && buf[bp]==b'\r' && bp+1<total && buf[bp+1]==b'\n' { return Some(bp); }
            if bp < total && buf[bp]==b'\n' { return Some(bp); }
        }
        let actual_bp = if bp + 64 <= total { bp } else { total - 64 };
        let dat = _mm512_loadu_si512(buf.as_ptr().add(actual_bp) as *const __m512i);
        let crm = _mm512_cmpeq_epu8_mask(dat, cr_vec);
        let lfm = _mm512_cmpeq_epu8_mask(dat, lf_vec);
        // pair: CR at i and LF at i+1 within block
        let mut pair = crm & (lfm >> 1);
        // cross-block pair for last byte: if last byte of this block (actual_bp+63) is CR and next byte is LF, set pair bit 63
        // But only if actual_bp+63 is within [bp, total) and is not already covered? For tail block, actual_bp+63 == total-1, next byte does not exist, so no.
        if actual_bp + 63 < total && actual_bp + 63 >= bp {
            if buf[actual_bp+63]==b'\r' && buf[actual_bp+64]==b'\n' { pair |= 1u64<<63; }
        }
        // lf_alone: LF not preceded by CR within block, and not cross-block paired (first byte LF where previous byte CR)
        let mut lf_alone = lfm & !(crm << 1);
        if actual_bp < bp {
            // tail overlap: skip bytes before bp
            let skip = bp - actual_bp;
            let keep = !((1u64<<skip)-1);
            pair &= keep; lf_alone &= keep;
        } else if bp > headers_start {
            // first byte of block: if previous byte was CR (cross-block pair), then this LF is not alone
            if buf[bp-1]==b'\r' && buf[bp]==b'\n' { lf_alone &= !1u64; }
        }
        // blank: line_end at i and next line_end at i+term
        // term for pair is 2, for lf_alone is 1
        let blank_from_cr = pair & ((pair >> 2) | (lf_alone >> 2));
        let blank_from_lf = lf_alone & ((pair >> 1) | (lf_alone >> 1));
        let blank = blank_from_cr | blank_from_lf;
        if blank != 0 {
            let idx = blank.trailing_zeros() as usize;
            let first_end = actual_bp + idx;
            // blank line starts after first_end's terminator
            let is_cr = (pair>>idx)&1==1;
            let blank_start = first_end + if is_cr {2} else {1};
            return Some(blank_start);
        }
        if actual_bp + 64 >= total { break; }
        bp = actual_bp + 64;
    }
    None
}

fn parse_head_blank(buf: &[u8]) -> Option<(usize,usize,usize)> {
    // request line: use simple reqline (GET only for prototype, but real code will do full method matching)
    let total=buf.len(); let mut pos=0usize;
    let mws=4usize; pos+=mws;
    let pstart=pos;
    let mut found=None;
    while total-pos>=8 {
        let chunk=u64::from_ne_bytes(buf[pos..pos+8].try_into().unwrap());
        let x=chunk ^ 0x2020202020202020u64;
        let has=(x.wrapping_sub(0x0101010101010101u64)) & !x & 0x8080808080808080u64;
        if has!=0 { found=Some(pos+(has.trailing_zeros() as usize/8)); break; }
        pos+=8;
    }
    let sp=found?; pos=sp+1; pos+=8; pos+=2;
    let hs=pos;
    let blank = unsafe { find_blank(buf, hs) }?;
    Some((hs, blank, blank+2))
}

fn main(){
    let buf: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let buf=black_box(buf);
    println!("blank test {:?}", parse_head_blank(buf));
    // also test LF-only, blank at block boundary etc via small cases in main? will do in unit tests later
    for _ in 0..1_000_000 { let _=parse_head_blank(buf); }
    for run in 0..3 { let mut sum=0usize; let s=Instant::now(); for _ in 0..10_000_000 { let (hs,be,cons)=parse_head_blank(buf).unwrap(); sum+=hs+be+cons; } let e=s.elapsed(); println!("parse_head_blank run {} {:.1}ns sum={}", run, e.as_secs_f64()/1e7*1e9, sum); }
    // old lazy head for comparison in same binary
    for _ in 0..1_000_000 { let _=marbhttp_header::lazy::parse_head(buf); }
    for run in 0..3 { let mut sum=0usize; let s=Instant::now(); for _ in 0..10_000_000 { let (h,n)=marbhttp_header::lazy::parse_head(buf).unwrap(); sum+=n+h.headers_start as usize; } let e=s.elapsed(); println!("old_lazy_head run {} {:.1}ns sum={}", run, e.as_secs_f64()/1e7*1e9, sum); }
}
