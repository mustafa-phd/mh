use std::hint::black_box;
use std::time::Instant;
use marbhttp_body::{BodyConfig, ChunkedDecoder, ClDecoder, Frame, decode_chunked_with, decode_cl};
use marbhttp_body_secure::{SecureBodyConfig, decode_secure_chunked_with, decode_secure_cl};
fn med(v: &mut Vec<f64>) -> f64 { v.sort_by(|a, b| a.partial_cmp(b).unwrap()); v[v.len() / 2] }
fn chunked(nchunks: usize, size: usize) -> (Vec<u8>, usize) {
    let mut v = Vec::new();
    let mut body = 0usize;
    for c in 0..nchunks {
        if c == 0 { v.extend_from_slice(format!("{:x};ext=1\r\n", size).as_bytes()); } else { v.extend_from_slice(format!("{:x}\r\n", size).as_bytes()); }
        for i in 0..size { v.push(b'a' + ((i + c) % 26) as u8); }
        body += size;
        v.extend_from_slice(b"\r\n");
    }
    v.extend_from_slice(b"0\r\n\r\n");
    (v, body)
}
fn bench<F: FnMut() -> usize>(name: &str, inlen: usize, bodylen: usize, it: usize, mut f: F) {
    for _ in 0..2000 { let _ = f(); }
    let mut t = Vec::new();
    let mut sum = 0usize;
    for _ in 0..3 { sum = 0; let s = Instant::now(); for _ in 0..it { sum += black_box(f()); } t.push(s.elapsed().as_secs_f64() / it as f64 * 1e9); }
    println!("{:<28} in={:<6} body={:<6} {:>9.1}ns sum={}", name, inlen, bodylen, med(&mut t), sum);
}
fn main() {
    let fc = BodyConfig::default();
    let sc = SecureBodyConfig::default();
    let (cs, cs_body) = chunked(8, 64);
    let (cl, cl_body) = chunked(64, 1024);
    let mut cl_small = vec![b'x'; 512];
    let mut cl_large = vec![b'x'; 65536];
    let mut copy_buf = vec![0u8; 65536];
    // Correctness checks (once).
    let mut n = 0usize;
    decode_chunked_with(&cs, &fc, |s| n += s.len()).unwrap();
    assert_eq!(n, cs_body);
    let mut n = 0usize;
    decode_secure_chunked_with(&cs, &sc, |s| n += s.len()).unwrap();
    assert_eq!(n, cs_body);
    assert_eq!(decode_cl(&cl_small, 512, &fc).unwrap().len(), 512);
    // Chunked small.
    let it = 2_000_000;
    bench("chunk-small eager", cs.len(), cs_body, it, || { let mut n = 0usize; decode_chunked_with(black_box(&cs), &fc, |s| n += s.len()).unwrap(); n });
    bench("chunk-small lazy-full", cs.len(), cs_body, it, || { let mut d = ChunkedDecoder::new(fc); let mut pos = 0usize; let mut n = 0usize; loop { match d.next_frame(&cs[pos..]).unwrap() { Frame::Data(s) => { pos += d.last_advance(); n += s.len(); } Frame::End { .. } => { pos += d.last_advance(); break; } } } n });
    bench("chunk-small secure-eager", cs.len(), cs_body, it, || { let mut n = 0usize; decode_secure_chunked_with(black_box(&cs), &sc, |s| n += s.len()).unwrap(); n });
    bench("chunk-small lazy-first", cs.len(), cs_body, it, || { let mut d = ChunkedDecoder::new(fc); match d.next_frame(black_box(&cs)).unwrap() { Frame::Data(s) => s.len(), _ => 0 } });
    // Chunked large.
    let it = 20_000;
    bench("chunk-large eager", cl.len(), cl_body, it, || { let mut n = 0usize; decode_chunked_with(black_box(&cl), &fc, |s| n += s.len()).unwrap(); n });
    bench("chunk-large lazy-full", cl.len(), cl_body, it, || { let mut d = ChunkedDecoder::new(fc); let mut pos = 0usize; let mut n = 0usize; loop { match d.next_frame(&cl[pos..]).unwrap() { Frame::Data(s) => { pos += d.last_advance(); n += s.len(); } Frame::End { .. } => { pos += d.last_advance(); break; } } } n });
    bench("chunk-large secure-eager", cl.len(), cl_body, it, || { let mut n = 0usize; decode_secure_chunked_with(black_box(&cl), &sc, |s| n += s.len()).unwrap(); n });
    bench("chunk-large lazy-first", cl.len(), cl_body, it, || { let mut d = ChunkedDecoder::new(fc); match d.next_frame(black_box(&cl)).unwrap() { Frame::Data(s) => s.len(), _ => 0 } });
    bench("chunk-large eager-1st-only-equiv", cl.len(), cl_body, it, || { let mut n = 0usize; decode_chunked_with(black_box(&cl), &fc, |s| n += s.len()).unwrap(); n });
    // CL.
    let it = 2_000_000;
    bench("cl-small slice", cl_small.len(), 512, it, || decode_cl(black_box(&cl_small), 512, &fc).unwrap().len());
    bench("cl-small secure-slice", cl_small.len(), 512, it, || decode_secure_cl(black_box(&cl_small), 512, &sc).unwrap().len());
    let it = 20_000;
    bench("cl-large slice", cl_large.len(), 65536, it, || decode_cl(black_box(&cl_large), 65536, &fc).unwrap().len());
    bench("cl-large memcpy-baseline", cl_large.len(), 65536, it, || { copy_buf.copy_from_slice(black_box(&cl_large)); black_box(&copy_buf); copy_buf.len() });
    bench("cl-large secure-slice", cl_large.len(), 65536, it, || decode_secure_cl(black_box(&cl_large), 65536, &sc).unwrap().len());
    black_box(&mut cl_small);
    black_box(&mut cl_large);
}
