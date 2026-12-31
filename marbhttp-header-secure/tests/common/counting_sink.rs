use marbhttp_header_secure::{ByteSink, SinkOverflow, SliceSink};

pub struct CountingSink<'a> {
    pub inner: SliceSink<'a>,
    pub writes: usize,
}

impl<'a> CountingSink<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { inner: SliceSink::new(buf), writes: 0 }
    }
}

impl ByteSink for CountingSink<'_> {
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        self.writes += 1;
        self.inner.try_push(byte)
    }

    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        self.writes += 1;
        self.inner.try_extend_from_slice(bytes)
    }

    fn len(&self) -> usize {
        self.inner.len()
    }

    fn truncate(&mut self, len: usize) {
        self.inner.truncate(len);
    }
}
