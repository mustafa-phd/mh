use core::error::Error;
use core::fmt::Debug;
use std::io::{self, ErrorKind};

pub fn assert_io_err<E: Error + PartialEq + Debug + 'static>(err: &io::Error, kind: ErrorKind, expected: &E) {
    assert_eq!(err.kind(), kind);
    assert_eq!(err.get_ref().and_then(|e| e.downcast_ref::<E>()), Some(expected));
}
