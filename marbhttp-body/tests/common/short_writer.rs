use std::io::{self, ErrorKind, IoSlice, Write};

pub struct ShortWriter {
    pub out: Vec<u8>,
    pub max_write: usize,
    pub interrupt_every: usize,
    pub interrupt_once: bool,
    calls: usize,
}

impl ShortWriter {
    pub const fn new(max_write: usize) -> Self {
        Self { out: Vec::new(), max_write, interrupt_every: 0, interrupt_once: false, calls: 0 }
    }

    fn maybe_interrupt(&mut self) -> io::Result<()> {
        if self.interrupt_once {
            self.interrupt_once = false;
            return Err(io::Error::new(ErrorKind::Interrupted, "simulated eintr"));
        }
        if self.interrupt_every > 0 {
            self.calls += 1;
            if self.calls % self.interrupt_every == 1 {
                return Err(io::Error::new(ErrorKind::Interrupted, "simulated eintr"));
            }
        }
        Ok(())
    }
}

impl Write for ShortWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.max_write == 0 {
            return Ok(0);
        }
        self.maybe_interrupt()?;
        let n = buf.len().min(self.max_write);
        self.out.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        if self.max_write == 0 {
            return Ok(0);
        }
        self.maybe_interrupt()?;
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
