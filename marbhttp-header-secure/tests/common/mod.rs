mod counting_sink;
mod no_claim;
#[cfg(feature = "std")]
mod vectored_writer;
pub use counting_sink::CountingSink;
pub use no_claim::NoClaimSink;
#[cfg(feature = "std")]
pub use vectored_writer::ScriptedVectoredWriter;

use marbhttp_header_secure::{Header, SliceSink, Span};

pub const fn sp(off: u32, len: u32) -> Span {
    Span { off, len }
}

pub const fn hdr(a: u32, b: u32, c: u32, d: u32) -> Header {
    Header { name: sp(a, b), value: sp(c, d) }
}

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

pub fn enc_with<T, E: core::fmt::Debug>(cap: usize, f: impl FnOnce(&mut SliceSink<'_>) -> Result<T, E>) -> Vec<u8> {
    let mut buf = vec![0u8; cap];
    let mut sink = SliceSink::new(&mut buf);
    f(&mut sink).expect("encode should succeed");
    sink.as_slice().to_vec()
}

pub fn assert_enc_err<T: PartialEq + core::fmt::Debug, E: PartialEq + core::fmt::Debug>(cap: usize, expected: E, f: impl FnOnce(&mut SliceSink<'_>) -> Result<T, E>) {
    let mut buf = vec![0u8; cap];
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!((f(&mut sink), sink.as_slice().is_empty()), (Err(expected), true));
}

#[cfg(feature = "alloc")]
pub fn mk_map(entries: &[(&[u8], &[u8])]) -> marbhttp_header_secure::HeaderMap {
    let mut m = marbhttp_header_secure::HeaderMap::new();
    for &(k, v) in entries {
        m.append(k, v).unwrap();
    }
    m
}
