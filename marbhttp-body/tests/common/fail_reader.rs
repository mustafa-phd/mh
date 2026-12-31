use std::io::{self, ErrorKind, Read};

#[derive(Debug)]
pub struct FailReader {
    kind: ErrorKind,
    msg: &'static str,
}

impl FailReader {
    pub const fn new(kind: ErrorKind, msg: &'static str) -> Self {
        Self { kind, msg }
    }
}

impl Read for FailReader {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(self.kind, self.msg))
    }
}
