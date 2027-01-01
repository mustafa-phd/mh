#[cfg(feature = "alloc")]
pub mod codec;
pub mod drivers;
#[cfg(feature = "std")]
pub mod io;

pub use drivers::*;

use core::hash::{Hash, Hasher};
use marbhttp_body::form::{FormError, FormStep, FormStreamDecoder};
use marbhttp_header_secure::{ByteSink, SinkOverflow, SliceSink};

macro_rules! for_cases {
    (|$($p:ident $(: $t:ty)?),+| $body:block ; $($($v:expr),+);* $(;)?) => {{ let mut _f = |$($p $(: $t)?),+| $body; $(_f($($v),+);)* }};
}
macro_rules! eq {
    ($($a:expr => $b:expr);+ $(;)?) => {{ $(assert_eq!($a, $b);)+ }};
}
pub(crate) use {eq, for_cases};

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

pub fn assert_send_sync<T: Send + Sync>() {}

pub fn assert_hash_eq<T: Hash + Eq + Clone + core::fmt::Debug>(v: T) {
    let mut h1 = std::collections::hash_map::DefaultHasher::new();
    let mut h2 = std::collections::hash_map::DefaultHasher::new();
    v.hash(&mut h1);
    v.clone().hash(&mut h2);
    assert_eq!(h1.finish(), h2.finish());
}

#[derive(Default)]
pub struct TestSink(pub Vec<u8>);

impl ByteSink for TestSink {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn truncate(&mut self, len: usize) {
        self.0.truncate(len);
    }
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        self.0.push(byte);
        Ok(())
    }
    fn try_extend_from_slice(&mut self, slice: &[u8]) -> Result<(), SinkOverflow> {
        self.0.extend_from_slice(slice);
        Ok(())
    }
}

pub type Fields = Vec<(Vec<u8>, Vec<u8>)>;

pub fn drive_form_chunked<D: FormStreamDecoder>(dec: &mut D, input: &[u8], chunk_size: usize) -> Result<Fields, FormError> {
    let (mut fields, mut name, mut val, mut pos) = (Vec::new(), Vec::new(), Vec::new(), 0usize);
    while pos < input.len() {
        let (end, mut cur) = ((pos + chunk_size).min(input.len()), pos);
        while cur < end {
            match dec.step(&input[cur..end])? {
                FormStep::Name { data, consumed } => {
                    name.extend_from_slice(data);
                    cur += consumed;
                }
                FormStep::Value { data, consumed } => {
                    val.extend_from_slice(data);
                    cur += consumed;
                }
                FormStep::FieldEnd { consumed } => {
                    fields.push((core::mem::take(&mut name), core::mem::take(&mut val)));
                    cur += consumed;
                }
                FormStep::End { .. } => break,
                FormStep::Incomplete { consumed } => {
                    cur += consumed;
                    assert_eq!(cur, end, "Incomplete must consume to end of chunk");
                    break;
                }
            }
        }
        pos = end;
    }
    loop {
        match dec.finish()? {
            FormStep::Name { data, .. } => name.extend_from_slice(data),
            FormStep::Value { data, .. } => val.extend_from_slice(data),
            FormStep::FieldEnd { .. } => fields.push((core::mem::take(&mut name), core::mem::take(&mut val))),
            FormStep::End { .. } => break,
            FormStep::Incomplete { .. } => panic!("unexpected Incomplete from finish"),
        }
    }
    assert!(dec.is_done());
    Ok(fields)
}

#[test]
fn common_unconditional_helpers_smoke() {
    assert_send_sync::<u8>();
    let (r, out) = with_sink::<8, _>(|s| s.try_extend_from_slice(b"ok"));
    assert_eq!((r, out), (Ok(()), b"ok".to_vec()));
    assert_eq!(enc_with(8, |s| s.try_extend_from_slice(b"hi")), b"hi");
    assert_enc_err(1, SinkOverflow, |s| s.try_extend_from_slice(b"ab"));
}
