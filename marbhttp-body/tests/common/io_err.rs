use core::error::Error;
use core::fmt::Debug;
use std::io::{self, ErrorKind, Read};

pub fn assert_io_err<E: Error + PartialEq + Debug + 'static>(err: &io::Error, kind: ErrorKind, expected: &E) {
    assert_eq!(err.kind(), kind);
    assert_eq!(err.get_ref().and_then(|e| e.downcast_ref::<E>()), Some(expected));
}

pub fn read_to_vec(mut r: impl Read) -> Vec<u8> {
    let mut out = Vec::new();
    r.read_to_end(&mut out).unwrap();
    out
}
