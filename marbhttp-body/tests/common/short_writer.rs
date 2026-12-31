use std::io::{self, IoSlice, Write};

pub struct ShortWriter {
    pub out: Vec<u8>,
    pub max_write: usize,
}

impl ShortWriter {
    pub const fn new(max_write: usize) -> Self {
        Self { out: Vec::new(), max_write }
    }
}

impl Write for ShortWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = buf.len().min(self.max_write);
        self.out.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let mut rem = self.max_write;
        let mut total = 0usize;
        for b in bufs {
            if rem == 0 {
                break;
            }
            let take = b.len().min(rem);
            self.out.extend_from_slice(&b[..take]);
            total += take;
            rem -= take;
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
