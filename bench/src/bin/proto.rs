use std::hint::black_box;
use std::time::Instant;
use marbhttp_header::span::{Request, Span, Header};
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::*;

fn bench_input() -> &'static [u8] { b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n" }

// D: masks only
#[target_feature(enable="avx512f", enable="avx512bw")]
unsafe fn masks_only(buf: &[u8]) -> u64 {
    let total = buf.len();
    let colon_vec = _mm512_set1_epi8(b':' as i8);
    let cr_vec = _mm512_set1_epi8(b'\r' as i8);
    let lf_vec = _mm512_set1_epi8(b'\n' as i8);
    let mut sum: u64 = 0;
    let nblocks = total.div_ceil(64);
    for bi in 0..nblocks {
        let bp = if bi + 1 == nblocks && !total.is_multiple_of(64) { total - 64 } else { bi * 64 };
        let dat = _mm512_loadu_si512(buf.as_ptr().add(bp) as *const __m512i);
        sum = sum.wrapping_add(_mm512_cmpeq_epu8_mask(dat, colon_vec));
        sum = sum.wrapping_add(_mm512_cmpeq_epu8_mask(dat, cr_vec));
        sum = sum.wrapping_add(_mm512_cmpeq_epu8_mask(dat, lf_vec));
    }
    sum
}

// Prototype structural: masks -> colon array + line-end array -> headers, no safety beyond bench (for floor measurement only, NOT shipped)
#[target_feature(enable="avx512f", enable="avx512bw")]
unsafe fn proto_struct(buf: &[u8], out: &mut Request) -> usize {
    let total = buf.len();
    // request line: reuse simple scalar for prototype floor (method/path/version via v3 logic simplified: known GET, path via SWAR)
    // For floor, assume GET /cookies HTTP/1.1 at fixed offsets? NO - do real SWAR path like v3, but keep it short here: use v3 request line by calling span::parse? No, we need headers_start.
    // Implement request line quickly:
    let mut pos = 0usize;
    // skip empty lines (none in bench)
    let mlen = 3usize; let mws = 4usize;
    out.method = Span{off: pos as u32, len: mlen as u32}; pos += mws;
    let pstart = pos;
    let mut found: Option<usize> = None;
    while total - pos >= 8 {
        let chunk = u64::from_ne_bytes(buf[pos..pos+8].try_into().unwrap());
        let x = chunk ^ 0x2020202020202020u64;
        let has = (x.wrapping_sub(0x0101010101010101u64)) & !x & 0x8080808080808080u64;
        if has != 0 { found = Some(pos + (has.trailing_zeros() as usize / 8)); break; }
        pos += 8;
    }
    let sp = match found { Some(s)=>s, None=>{ while pos<total && buf[pos]!=b' ' {pos+=1;} pos } };
    out.path = Span{off: pstart as u32, len: (sp-pstart) as u32}; pos = sp+1;
    out.version = 1; pos += 8; // HTTP/1.1
    pos += 2; // CRLF
    let headers_start = pos;
    // masks
    let colon_vec = _mm512_set1_epi8(b':' as i8);
    let cr_vec = _mm512_set1_epi8(b'\r' as i8);
    let lf_vec = _mm512_set1_epi8(b'\n' as i8);
    let mut colon_masks = [0u64; 8];
    let mut cr_masks = [0u64; 8];
    let mut lf_masks = [0u64; 8];
    let mut starts = [0usize; 8];
    // blocks anchored at headers_start
    let hlen = total - headers_start;
    let nblocks = hlen.div_ceil(64);
    for bi in 0..nblocks {
        let bp = if bi + 1 == nblocks && !hlen.is_multiple_of(64) { total - 64 } else { headers_start + bi*64 };
        starts[bi] = bp;
        let dat = _mm512_loadu_si512(buf.as_ptr().add(bp) as *const __m512i);
        colon_masks[bi] = _mm512_cmpeq_epu8_mask(dat, colon_vec);
        cr_masks[bi] = _mm512_cmpeq_epu8_mask(dat, cr_vec);
        lf_masks[bi] = _mm512_cmpeq_epu8_mask(dat, lf_vec);
    }
    // extract colon positions (only new bytes per block: for tail, skip overlap)
    let mut colons = [0usize; 32]; let mut ncol = 0usize;
    for bi in 0..nblocks {
        let bp = starts[bi];
        let mut m = colon_masks[bi];
        if bi + 1 == nblocks && !hlen.is_multiple_of(64) {
            // skip bytes before previous block end
            let prev_end = headers_start + (nblocks-1)*64;
            if bp < prev_end { let skip = prev_end - bp; m &= !((1u64<<skip)-1); }
        }
        // also skip bytes before headers_start for first block if bp < headers_start (tail overlap case for small hlen handled above, but for first block bp==headers_start so no skip)
        while m != 0 { let idx = m.trailing_zeros() as usize; colons[ncol]=bp+idx; ncol+=1; m &= m-1; }
    }
    // extract line ends: iterate crlf bits in order, building line ends (CR position for CRLF, LF position for LF-only)
    let mut ends = [0usize; 32]; let mut end_is_cr = [false; 32]; let mut nend = 0usize;
    for bi in 0..nblocks {
        let bp = starts[bi];
        let mut crm = cr_masks[bi]; let mut lfm = lf_masks[bi];
        if bi + 1 == nblocks && !hlen.is_multiple_of(64) {
            let prev_end = headers_start + (nblocks-1)*64;
            if bp < prev_end { let skip = prev_end - bp; let keep = !((1u64<<skip)-1); crm &= keep; lfm &= keep; }
        }
        let mut crlf = crm | lfm;
        while crlf != 0 {
            let idx = crlf.trailing_zeros() as usize; let p = bp+idx;
            let is_cr = (crm>>idx)&1==1;
            if is_cr {
                // CRLF if next byte LF, else this CR is lone (for prototype bench, all CR are paired)
                ends[nend]=p; end_is_cr[nend]=true; nend+=1;
                // skip LF bit if it is next bit in same block
                if idx+1<64 { crlf &= !(1u64<<(idx+1)); }
                crlf &= crlf-1;
            } else {
                ends[nend]=p; end_is_cr[nend]=false; nend+=1;
                crlf &= crlf-1;
            }
        }
    }
    // Note: cross-block CRLF where CR at end of block and LF at start of next: our per-block extraction will record CR as line end (good) and LF in next block as separate LF-only line end (bad, duplicate). For bench input, check if any CRLF spans block boundary: blocks anchored at headers_start=23, boundaries at 87,151,215,279,343,407... CRLF positions are at ... need to see if any equals boundary-1. If so, prototype will overcount ends and header loop will mis-handle. For floor measurement, we will handle by: when building headers, skip an end that is immediately after previous end+term (i.e., empty? actually duplicate LF end would be at previous end+2, with line_start = previous end+2, so duplicate end == line_start, which looks like blank line - would prematurely stop. So we need to fix cross-block in extraction: if a LF bit is first byte of a block and previous block ended with CR, skip it. Implement: track prev_ends_with_cr.
    // For now, to get floor, we re-run extraction with that fix below in a second pass? Simpler: in header building, we will use ends array but skip ends where end == line_start and previous end was CR? Hmm.
    // Instead, redo ends extraction correctly: we already have ends, but we can filter: iterate ends in order, if previous end was CR and current end == previous end+2 and current end is LF-only, skip it.
    // Apply filter in place:
    let mut fends = [0usize; 32]; let mut fcr = [false; 32]; let mut nf = 0usize;
    for i in 0..nend {
        if nf>0 && fcr[nf-1] && ends[i]==fends[nf-1]+2 && !end_is_cr[i] {
            continue; // LF second half of cross-block CRLF, already counted
        }
        fends[nf]=ends[i]; fcr[nf]=end_is_cr[i]; nf+=1;
    }
    // build headers from colons + ends
    let mut line_start = headers_start;
    let mut ci = 0usize; let mut ei = 0usize; let mut count = 0usize;
    while ei < nf {
        let e = fends[ei];
        if e == line_start { break; } // blank line
        // find colon >= line_start and < e : colons are sorted, advance ci until colon >= line_start
        while ci < ncol && colons[ci] < line_start { ci+=1; }
        if ci>=ncol || colons[ci]>=e { break; } // should not happen for bench
        let c = colons[ci];
        let mut vs = c+1;
        if vs<total && (buf[vs]==b' '||buf[vs]==b'\t') { vs+=1; }
        out.headers[count] = Header{name: Span{off: line_start as u32, len: (c-line_start) as u32}, value: Span{off: vs as u32, len: (e-vs) as u32}};
        count+=1; ci+=1;
        line_start = e + if fcr[ei] {2} else {1};
        ei+=1;
        if count>=64 { break; }
    }
    out.count = count;
    line_start // return consumed approx (line_start after blank? actually after loop, line_start is start of blank line, + term = consumed)
}

fn timeit<F: FnMut() -> usize>(name: &str, mut f: F) {
    for _ in 0..1_000_000 { f(); }
    for run in 0..3 {
        let mut sum=0usize; let s=Instant::now();
        for _ in 0..10_000_000 { sum+=f(); }
        let e=s.elapsed(); println!("{} run {} {:.1}ns sum={}", name, run, e.as_secs_f64()/1e7*1e9, sum);
    }
}

fn main(){
    let buf = black_box(bench_input());
    let mut out = Request::default();
    // correctness proto
    let n = unsafe { proto_struct(buf, &mut out) };
    println!("proto n={} count={} method={:?} path={:?}", n, out.count, out.method_slice(buf), out.path_slice(buf));
    for i in 0..out.count { let (k,v)=out.header_slice(buf,i); println!("  {} {:?}={:?}", i, String::from_utf8_lossy(k), String::from_utf8_lossy(v)); }
    // v3 correctness for comparison
    let mut out2 = Request::default();
    let n2 = marbhttp_header::span::parse_request(buf, &mut out2).unwrap();
    println!("v3 n={} count={}", n2, out2.count);
    // timing: empty loop
    timeit("empty", || 0usize);
    timeit("masks_only", || unsafe { masks_only(buf) } as usize);
    timeit("v3", || { let n=marbhttp_header::span::parse_request(buf, &mut out).unwrap(); n+out.count });
    timeit("proto_struct", || { let n=unsafe { proto_struct(buf, &mut out) }; n+out.count });
    timeit("lazy_head_only", || { let (h,n)=marbhttp_header::lazy::parse_head(buf).unwrap(); n+h.headers_start as usize });
    timeit("lazy_host", || { let (h,n)=marbhttp_header::lazy::parse_head(buf).unwrap(); let v=marbhttp_header::lazy::get_header(buf,&h,b"Host").unwrap(); n+v.len as usize });
}
