use marbhttp_header_secure::{ByteSink, SinkOverflow};

pub struct NoClaimSink {
    pub buf: Vec<u8>,
    pub cap: usize,
}

impl NoClaimSink {
    #[cfg(feature = "extensions")]
    pub const fn new(cap: usize) -> Self {
        Self { buf: Vec::new(), cap }
    }
}

impl ByteSink for NoClaimSink {
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        if self.buf.len() >= self.cap {
            return Err(SinkOverflow);
        }
        self.buf.push(byte);
        Ok(())
    }

    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        if self.buf.len() + bytes.len() > self.cap {
            return Err(SinkOverflow);
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    fn len(&self) -> usize {
        self.buf.len()
    }

    fn truncate(&mut self, len: usize) {
        self.buf.truncate(len);
    }
}
