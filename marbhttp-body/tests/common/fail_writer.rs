use std::io::{self, ErrorKind, Write};

pub struct FailOnceWriter {
    failed: bool,
    kind: ErrorKind,
    msg: &'static str,
    pub out: Vec<u8>,
}

impl FailOnceWriter {
    pub const fn new(kind: ErrorKind, msg: &'static str) -> Self {
        Self { failed: false, kind, msg, out: Vec::new() }
    }
}

impl Write for FailOnceWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.failed {
            self.failed = true;
            return Err(io::Error::new(self.kind, self.msg));
        }
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
