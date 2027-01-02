#[cfg(all(feature = "proto-h2-h3", feature = "crypto", feature = "extensions"))]
mod counting_sink;
#[cfg(any(feature = "proto-h2-h3", feature = "extensions"))]
mod no_claim;
#[cfg(all(feature = "std", feature = "proto-h2-h3", feature = "crypto", feature = "extensions"))]
mod vectored_writer;
#[cfg(all(feature = "proto-h2-h3", feature = "crypto", feature = "extensions"))]
pub use counting_sink::CountingSink;
#[cfg(any(feature = "proto-h2-h3", feature = "extensions"))]
pub use no_claim::NoClaimSink;
#[cfg(all(feature = "std", feature = "proto-h2-h3", feature = "crypto", feature = "extensions"))]
pub use vectored_writer::ScriptedVectoredWriter;

use marbhttp_header_secure::{ByteSink, Header, SliceSink, Span};

#[cfg(any(feature = "alloc", feature = "proto-h2-h3"))]
pub const fn sp(off: u32, len: u32) -> Span {
    Span { off, len }
}

#[cfg(any(feature = "alloc", feature = "proto-h2-h3"))]
pub const fn hdr(a: u32, b: u32, c: u32, d: u32) -> Header {
    Header { name: sp(a, b), value: sp(c, d) }
}

pub fn find_sp(raw: &[u8], needle: &[u8]) -> Span {
    let off = raw.windows(needle.len()).position(|w| w == needle).unwrap() as u32;
    Span { off, len: needle.len() as u32 }
}

pub fn hdr_pair(raw: &[u8], n: &[u8], v: &[u8]) -> Header {
    Header { name: find_sp(raw, n), value: find_sp(raw, v) }
}

#[cfg(any(feature = "alloc", feature = "proto-h2-h3"))]
pub fn mk_pairs(pairs: &[(&[u8], &[u8])]) -> (Vec<u8>, Vec<Header>) {
    let (mut buf, mut hs) = (Vec::new(), Vec::with_capacity(pairs.len()));
    for &(n, v) in pairs {
        let no = buf.len() as u32;
        buf.extend_from_slice(n);
        let vo = buf.len() as u32;
        buf.extend_from_slice(v);
        hs.push(hdr(no, n.len() as u32, vo, v.len() as u32));
    }
    (buf, hs)
}

pub fn with_sink<const N: usize, R>(f: impl FnOnce(&mut SliceSink<'_>) -> R) -> (R, Vec<u8>) {
    let mut buf = [0u8; N];
    let mut s = SliceSink::new(&mut buf);
    let r = f(&mut s);
    (r, s.as_slice().to_vec())
}

pub fn enc_stack<const N: usize, E: core::fmt::Debug>(f: impl FnOnce(&mut SliceSink<'_>) -> Result<usize, E>) -> ([u8; N], usize) {
    let mut buf = [0u8; N];
    let mut sink = SliceSink::new(&mut buf);
    let n = f(&mut sink).unwrap();
    (buf, n)
}

pub fn enc_with<T, E: core::fmt::Debug>(cap: usize, f: impl FnOnce(&mut SliceSink<'_>) -> Result<T, E>) -> Vec<u8> {
    let mut buf = vec![0u8; cap];
    let mut sink = SliceSink::new(&mut buf);
    f(&mut sink).expect("encode should succeed");
    sink.as_slice().to_vec()
}

pub fn assert_rollback<T: PartialEq + core::fmt::Debug, E: PartialEq + core::fmt::Debug>(buf: &mut [u8], prefix: &[u8], expected: E, f: impl FnOnce(&mut SliceSink<'_>) -> Result<T, E>) {
    let mut sink = SliceSink::new(buf);
    sink.try_extend_from_slice(prefix).unwrap();
    assert_eq!((f(&mut sink), sink.as_slice()), (Err(expected), prefix));
}

pub fn assert_enc_err<T: PartialEq + core::fmt::Debug, E: PartialEq + core::fmt::Debug>(cap: usize, expected: E, f: impl FnOnce(&mut SliceSink<'_>) -> Result<T, E>) {
    let mut buf = vec![0u8; cap];
    assert_rollback(&mut buf, b"", expected, f);
}

#[cfg(all(feature = "alloc", feature = "proto-h2-h3", feature = "crypto", feature = "extensions"))]
pub fn mk_map(entries: &[(&[u8], &[u8])]) -> marbhttp_header_secure::HeaderMap {
    let mut m = marbhttp_header_secure::HeaderMap::new();
    for &(k, v) in entries {
        m.append(k, v).unwrap();
    }
    m
}

#[cfg(feature = "proto-h2-h3")]
pub fn hash_of<T: core::hash::Hash>(v: &T) -> u64 {
    use core::hash::Hasher;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

#[cfg(all(feature = "alloc", feature = "proto-h2-h3", feature = "crypto", feature = "extensions"))]
pub fn assert_send_sync<T: Send + Sync>() {}

#[cfg(all(feature = "proto-h2-h3", feature = "crypto", feature = "extensions"))]
pub fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
    let b = hex.as_bytes();
    assert_eq!(b.len(), N * 2);
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = marbhttp_header_secure::hex_nibble(b[i * 2]);
        let lo = marbhttp_header_secure::hex_nibble(b[i * 2 + 1]);
        assert!(hi < 16 && lo < 16);
        out[i] = (hi << 4) | lo;
    }
    out
}
