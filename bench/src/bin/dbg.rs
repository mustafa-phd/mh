fn main() {
    use marbhttp_body::{BodyConfig, decode_chunked_with};
    let c = BodyConfig::default();
    let mut n = 0usize;
    let r = decode_chunked_with(b"5\r\nhello\r\n0\r\n\r\n", &c, |s| n += s.len());
    println!("simple: {:?} n={}", r, n);
    let mut v = Vec::new();
    for _ in 0..8 { v.extend_from_slice(b"40\r\n"); v.extend_from_slice(&[b'a'; 64]); v.extend_from_slice(b"\r\n"); }
    v.extend_from_slice(b"0\r\n\r\n");
    let mut n2 = 0usize;
    let r2 = decode_chunked_with(&v, &c, |s| n2 += s.len());
    println!("8x64 noext: {:?} n={}", r2, n2);
    let mut v2 = Vec::new();
    v2.extend_from_slice(b"40;ext=1\r\n"); v2.extend_from_slice(&[b'a'; 64]); v2.extend_from_slice(b"\r\n");
    for _ in 0..7 { v2.extend_from_slice(b"40\r\n"); v2.extend_from_slice(&[b'a'; 64]); v2.extend_from_slice(b"\r\n"); }
    v2.extend_from_slice(b"0\r\n\r\n");
    let mut n3 = 0usize;
    let r3 = decode_chunked_with(&v2, &c, |s| n3 += s.len());
    println!("8x64 ext1: {:?} n={}", r3, n3);
}
