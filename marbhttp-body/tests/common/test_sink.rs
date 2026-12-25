use marbhttp_header_secure::{ByteSink, SinkOverflow};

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
