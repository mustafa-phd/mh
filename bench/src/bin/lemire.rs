use std::hint::black_box;
use std::time::Instant;
use marbhttp_header::span::{Request, Span, Header};
#[cfg(target_arch="x86_64")]
use std::arch::x86_64::*;

// AVX512 classification: 4 masks per 64B block
#[target_feature(enable="avx512f", enable="avx512bw")]
unsafe fn avx_classify(buf: &[u8]) -> u64 {
    let total=buf.len();
    let cv=_mm512_set1_epi8(b':' as i8); let crv=_mm512_set1_epi8(b'\r' as i8); let lfv=_mm512_set1_epi8(b'\n' as i8); let spv=_mm512_set1_epi8(b' ' as i8);
    let mut sum:u64=0; let nblocks=(total+63)/64;
    for bi in 0..nblocks {
        let bp=if bi+1==nblocks && total%64!=0 {total-64} else {bi*64};
        let dat=_mm512_loadu_si512(buf.as_ptr().add(bp) as *const __m512i);
        sum=sum.wrapping_add(_mm512_cmpeq_epu8_mask(dat,cv));
        sum=sum.wrapping_add(_mm512_cmpeq_epu8_mask(dat,crv));
        sum=sum.wrapping_add(_mm512_cmpeq_epu8_mask(dat,lfv));
        sum=sum.wrapping_add(_mm512_cmpeq_epu8_mask(dat,spv));
    }
    sum
}

// SWAR classification: per 8B chunk, per delimiter has-zero, sum has words (no PEXT, just has word)
fn swar_classify(buf: &[u8]) -> u64 {
    let mut sum:u64=0; let mut i=0usize;
    while i+8<=buf.len() {
        let chunk=u64::from_ne_bytes(buf[i..i+8].try_into().unwrap());
        for v in [b':', b'\r', b'\n', b' '] {
            let bcast=(v as u64)*0x0101010101010101u64;
            let x=chunk ^ bcast;
            let has=(x.wrapping_sub(0x0101010101010101u64)) & !x & 0x8080808080808080u64;
            sum=sum.wrapping_add(has);
        }
        i+=8;
    }
    // tail scalar (for bench, tail is 430%8=6 bytes, handled by AVX? for SWAR floor, just scalar sum remaining bytes)
    while i<buf.len() { sum=sum.wrapping_add(buf[i] as u64); i+=1; }
    sum
}

// Lemire-style Matches iterator: non-overlapping 64B blocks, matches word, advance/consume via shifts
struct Matches<'a> { buf: &'a [u8], block_start: usize, matches: u64, offset: usize }
impl<'a> Matches<'a> {
    fn new(buf: &'a [u8], target: u8) -> Self { let mut m=Matches{buf, block_start:0, matches:0, offset:0}; unsafe { m.load_block(target); } m }
    #[target_feature(enable="avx512f", enable="avx512bw")]
    unsafe fn load_block(&mut self, target: u8) {
        // simplified: use AVX512 cmpeq for this block only (Lemire on NEON would use nibble shuffle; on x86 cmpeq is direct)
        if self.block_start>=self.buf.len() { self.matches=0; return; }
        let bp=if self.block_start+64<=self.buf.len() {self.block_start} else {self.buf.len()-64};
        // for prototype, only handle first block correctly; general case needs keep mask, omitted for floor measurement of iterator overhead (not shipped)
        let dat=_mm512_loadu_si512(self.buf.as_ptr().add(bp) as *const __m512i);
        let vec=_mm512_set1_epi8(target as i8);
        self.matches=_mm512_cmpeq_epu8_mask(dat, vec);
        self.offset=bp;
    }
    fn advance(&mut self) -> Option<usize> {
        // Lemire advance: while matches==0 load next block, else ctz, shift matches by off, offset+=off, return pos
        // For prototype measurement, we just do tzcnt loop over a single block's matches (not full iterator) to measure shift vs mask-clear cost
        if self.matches==0 { return None; }
        let off=self.matches.trailing_zeros() as usize;
        self.matches >>= off;
        self.offset += off;
        let pos=self.offset;
        // consume: shift by 1
        self.matches >>= 1; self.offset += 1;
        Some(pos)
    }
}

fn timeit<F: FnMut()->usize>(name:&str, mut f:F){
    for _ in 0..1_000_000 { let _=f(); }
    for run in 0..3 { let mut sum=0usize; let s=Instant::now(); for _ in 0..10_000_000 { sum+=f(); } let e=s.elapsed(); println!("{} run {} {:.1}ns sum={}", name, run, e.as_secs_f64()/1e7*1e9, sum); }
}
fn main(){
    let buf: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    let buf=black_box(buf);
    println!("avx_classify sum={} swar sum={}", unsafe{avx_classify(buf)}, swar_classify(buf));
    timeit("avx_classify_4masks", || unsafe{avx_classify(buf)} as usize);
    timeit("swar_classify_4delims", || swar_classify(buf) as usize);
    // Lemire iterator overhead: iterate colon matches in first block only, using advance/consume (shift) vs mask-clear
    timeit("lemire_advance_colon_firstblock", || unsafe {
        let mut m=Matches::new(buf, b':');
        let mut s=0usize; while let Some(p)=m.advance() { s+=p; if p>100 { break; } } s
    });
    timeit("maskclear_colon_firstblock", || unsafe {
        let dat=_mm512_loadu_si512(buf.as_ptr() as *const __m512i);
        let vec=_mm512_set1_epi8(b':' as i8);
        let mut mask=_mm512_cmpeq_epu8_mask(dat, vec);
        let mut s=0usize; while mask!=0 { let idx=mask.trailing_zeros() as usize; s+=idx; mask &= mask-1; } s
    });
    // v3 for reference in same session
    let mut out=Request::default();
    timeit("v3_full", || { let n=marbhttp_header::span::parse_request(buf,&mut out).unwrap(); n+out.count });
}
