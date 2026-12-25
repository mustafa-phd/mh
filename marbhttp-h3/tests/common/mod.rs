use marbhttp_h3::{H3ErrorCode, QuicTransport};

marbhttp_header_secure::compact_items! {
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum MockErr { Stream, Conn }
#[derive(Default, Debug)]
pub struct MockTransport {
    pub uni: Vec<(u64, Vec<u8>)>, pub bidi: Vec<(u64, Vec<u8>, bool)>, pub datagrams: Vec<Vec<u8>>, pub resets: Vec<(u64, H3ErrorCode)>, pub stopped: Vec<(u64, H3ErrorCode)>, pub closed: Vec<H3ErrorCode>,
    pub fail_uni: bool, pub fail_bidi: bool, pub stall_bidi: bool, pub block_fin: bool, pub fin_delivered: bool, pub bidi_calls: usize,
    pub max_chunk: Option<usize>, pub bidi_chunk_limit: Option<usize>, pub budget: Option<usize>, pub max_dgram: Option<usize>, pub stream_cap: Option<usize>,
    pub stall_uni_id: Option<u64>, pub fail_bidi_stream_id: Option<u64>,
}
impl MockTransport { fn take_len(&mut self, len: usize, cap: Option<usize>) -> usize { let mut n = cap.map_or(len, |m| len.min(m)); if let Some(b) = &mut self.budget { n = n.min(*b); *b -= n; } n } }
impl QuicTransport for MockTransport {
    type Error = MockErr;
    fn is_stream_error(&self, err: &MockErr) -> bool { *err == MockErr::Stream }
    fn send_uni_stream(&mut self, id: u64, data: &[u8]) -> Result<usize, MockErr> {
        if self.fail_uni { return Err(MockErr::Conn); }
        if self.stall_uni_id == Some(id) { return Ok(0); }
        let n = self.take_len(data.len(), self.max_chunk);
        if n > 0 { self.uni.push((id, data[..n].to_vec())); }
        Ok(n)
    }
    fn send_bidi_stream(&mut self, id: u64, data: &[u8], fin: bool) -> Result<usize, MockErr> {
        self.bidi_calls += 1;
        if self.fail_bidi { return Err(MockErr::Conn); }
        if self.fail_bidi_stream_id == Some(id) { return Err(MockErr::Stream); }
        if self.stall_bidi { return Ok(0); }
        let n = self.take_len(data.len(), self.bidi_chunk_limit.or(self.max_chunk)); let sf = fin && n == data.len();
        if sf { self.fin_delivered = true; }
        if n > 0 || sf { self.bidi.push((id, data[..n].to_vec(), sf)); }
        Ok(n)
    }
    fn send_bidi_fin(&mut self, id: u64) -> Result<bool, MockErr> { if self.block_fin { return Ok(false); } self.fin_delivered = true; self.send_bidi_stream(id, &[], true)?; Ok(true) }
    fn stream_capacity(&mut self, _id: u64) -> Option<usize> { self.stream_cap }
    fn send_datagram(&mut self, data: &[u8]) -> Result<usize, MockErr> { self.datagrams.push(data.to_vec()); Ok(data.len()) }
    fn max_datagram_size(&self) -> Option<usize> { self.max_dgram }
    fn close_connection(&mut self, code: H3ErrorCode, _: &[u8]) -> Result<(), MockErr> { self.closed.push(code); Ok(()) }
    fn reset_stream(&mut self, id: u64, code: H3ErrorCode) -> Result<(), MockErr> { self.resets.push((id, code)); Ok(()) }
    fn stop_sending(&mut self, id: u64, code: H3ErrorCode) -> Result<(), MockErr> { self.stopped.push((id, code)); Ok(()) }
}
}
