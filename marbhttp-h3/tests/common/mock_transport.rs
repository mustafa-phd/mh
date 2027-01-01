use std::collections::{BTreeMap, BTreeSet};

use marbhttp_h3::{H3ErrorCode, H3Priority, QuicTransport};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockErr {
    Stream,
    Conn,
}

#[derive(Default, Debug)]
pub struct MockTransport {
    pub uni: Vec<(u64, Vec<u8>)>,
    pub uni_fin: Vec<(u64, Vec<u8>, bool)>,
    pub bidi: Vec<(u64, Vec<u8>, bool)>,
    pub datagrams: Vec<Vec<u8>>,
    pub resets: Vec<(u64, H3ErrorCode)>,
    pub stopped: Vec<(u64, H3ErrorCode)>,
    pub closed: Vec<H3ErrorCode>,
    pub priorities: Vec<(u64, H3Priority)>,
    pub fail_uni: bool,
    pub fail_bidi: bool,
    pub stall_uni: bool,
    pub stall_bidi: bool,
    pub block_fin: bool,
    pub fin_delivered: bool,
    pub legacy_uni_fallback: bool,
    pub panic_on_bidi: bool,
    pub bidi_calls: usize,
    pub bidi_send_calls: BTreeMap<u64, usize>,
    pub writable_bidi: Option<BTreeSet<u64>>,
    pub partial_fail_limit: Option<usize>,
    pub hit_partial_fail: bool,
    pub max_chunk: Option<usize>,
    pub bidi_chunk_limit: Option<usize>,
    pub budget: Option<usize>,
    pub max_dgram: Option<usize>,
    pub stream_cap: Option<usize>,
    pub stall_uni_id: Option<u64>,
    pub fail_bidi_stream_id: Option<u64>,
    pub fail_uni_err: Option<(u64, MockErr)>,
    pub fail_bidi_err: Option<(u64, MockErr)>,
    pub fail_bidi_after_calls: Option<(usize, MockErr)>,
    pub discard: bool,
}

impl MockTransport {
    pub fn discard() -> Self {
        Self { discard: true, ..Self::default() }
    }

    fn take_len(&mut self, len: usize, cap: Option<usize>) -> usize {
        let mut n = cap.map_or(len, |m| len.min(m));
        if let Some(b) = &mut self.budget {
            n = n.min(*b);
            *b -= n;
        }
        n
    }
}

impl QuicTransport for MockTransport {
    type Error = MockErr;
    fn is_stream_error(&self, err: &MockErr) -> bool {
        *err == MockErr::Stream
    }
    fn send_uni_stream(&mut self, id: u64, data: &[u8]) -> Result<usize, MockErr> {
        self.send_uni_stream_fin(id, data, false)
    }
    fn send_uni_stream_fin(&mut self, id: u64, data: &[u8], fin: bool) -> Result<usize, MockErr> {
        if self.discard {
            return Ok(data.len());
        }
        if self.fail_uni {
            return Err(MockErr::Conn);
        }
        if let Some((bad, kind)) = self.fail_uni_err
            && id == bad
        {
            return Err(kind);
        }
        if let Some(lim) = self.partial_fail_limit {
            if self.hit_partial_fail {
                return Err(MockErr::Conn);
            }
            self.hit_partial_fail = true;
            let n = data.len().min(lim);
            let sf = !self.legacy_uni_fallback && fin && n == data.len();
            if n > 0 {
                self.uni.push((id, data[..n].to_vec()));
            }
            if n > 0 || sf {
                self.uni_fin.push((id, data[..n].to_vec(), sf));
            }
            return Ok(n);
        }
        if self.stall_uni || self.stall_uni_id == Some(id) || self.budget == Some(0) {
            return Ok(0);
        }
        let n = self.take_len(data.len(), self.max_chunk);
        let sf = !self.legacy_uni_fallback && fin && n == data.len();
        if n > 0 {
            self.uni.push((id, data[..n].to_vec()));
        }
        if n > 0 || sf {
            self.uni_fin.push((id, data[..n].to_vec(), sf));
        }
        Ok(n)
    }
    fn send_uni_fin(&mut self, id: u64) -> Result<bool, MockErr> {
        if self.legacy_uni_fallback {
            return self.send_uni_stream_fin(id, &[], true).map(|_| true);
        }
        if self.block_fin || self.budget == Some(0) {
            return Ok(false);
        }
        self.send_uni_stream_fin(id, &[], true)?;
        Ok(true)
    }
    fn send_bidi_stream(&mut self, id: u64, data: &[u8], fin: bool) -> Result<usize, MockErr> {
        if self.discard {
            return Ok(data.len());
        }
        self.bidi_calls += 1;
        *self.bidi_send_calls.entry(id).or_insert(0) += 1;
        if self.panic_on_bidi {
            panic!("simulated transport panic on bidi stream {id}");
        }
        if self.fail_bidi {
            return Err(MockErr::Conn);
        }
        if let Some((after, kind)) = self.fail_bidi_after_calls
            && self.bidi_calls > after
        {
            return Err(kind);
        }
        if let Some((bad, kind)) = self.fail_bidi_err
            && id == bad
        {
            return Err(kind);
        }
        if self.fail_bidi_stream_id == Some(id) {
            return Err(MockErr::Stream);
        }
        if let Some(lim) = self.partial_fail_limit {
            if self.hit_partial_fail {
                return Err(MockErr::Conn);
            }
            self.hit_partial_fail = true;
            let n = data.len().min(lim);
            let sf = fin && n == data.len();
            if sf {
                self.fin_delivered = true;
            }
            if n > 0 || sf {
                self.bidi.push((id, data[..n].to_vec(), sf));
            }
            return Ok(n);
        }
        if self.stall_bidi || self.budget == Some(0) || self.writable_bidi.as_ref().is_some_and(|w| !w.contains(&id)) {
            return Ok(0);
        }
        let n = self.take_len(data.len(), self.bidi_chunk_limit.or(self.max_chunk));
        let sf = fin && n == data.len();
        if sf {
            self.fin_delivered = true;
        }
        if n > 0 || sf {
            self.bidi.push((id, data[..n].to_vec(), sf));
        }
        Ok(n)
    }
    fn send_bidi_fin(&mut self, id: u64) -> Result<bool, MockErr> {
        if self.block_fin || self.budget == Some(0) {
            return Ok(false);
        }
        self.fin_delivered = true;
        self.send_bidi_stream(id, &[], true)?;
        Ok(true)
    }
    fn stream_capacity(&mut self, _id: u64) -> Option<usize> {
        self.stream_cap
    }
    fn send_datagram(&mut self, data: &[u8]) -> Result<usize, MockErr> {
        self.datagrams.push(data.to_vec());
        Ok(data.len())
    }
    fn max_datagram_size(&self) -> Option<usize> {
        self.max_dgram
    }
    fn close_connection(&mut self, code: H3ErrorCode, _: &[u8]) -> Result<(), MockErr> {
        self.closed.push(code);
        Ok(())
    }
    fn reset_stream(&mut self, id: u64, code: H3ErrorCode) -> Result<(), MockErr> {
        self.resets.push((id, code));
        Ok(())
    }
    fn stop_sending(&mut self, id: u64, code: H3ErrorCode) -> Result<(), MockErr> {
        self.stopped.push((id, code));
        Ok(())
    }
    fn set_stream_priority(&mut self, id: u64, priority: H3Priority) -> Result<(), MockErr> {
        self.priorities.push((id, priority));
        Ok(())
    }
}

pub struct VectoredMock {
    pub inner: MockTransport,
    pub vectored_calls: usize,
    pub vectored_slice_counts: Vec<usize>,
    pub max_chunk: Option<usize>,
}

impl VectoredMock {
    pub fn new() -> Self {
        Self { inner: MockTransport::default(), vectored_calls: 0, vectored_slice_counts: Vec::new(), max_chunk: None }
    }
}

impl QuicTransport for VectoredMock {
    type Error = MockErr;
    fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error> {
        self.inner.send_bidi_stream(stream_id, data, fin)
    }
    fn send_stream_vectored(&mut self, stream_id: u64, is_uni: bool, slices: &[&[u8]], fin: bool) -> Result<usize, Self::Error> {
        self.vectored_calls += 1;
        self.vectored_slice_counts.push(slices.iter().filter(|s| !s.is_empty()).count());
        let total: usize = slices.iter().map(|s| s.len()).sum();
        let limit = self.max_chunk.map_or(total, |m| m.min(total));
        let mut flat = Vec::with_capacity(limit);
        let mut rem = limit;
        for s in slices {
            if rem == 0 {
                break;
            }
            let take = s.len().min(rem);
            flat.extend_from_slice(&s[..take]);
            rem -= take;
        }
        let send_fin = fin && limit == total;
        if is_uni {
            self.inner.send_uni_stream_fin(stream_id, &flat, send_fin)
        } else {
            self.inner.send_bidi_stream(stream_id, &flat, send_fin)
        }
    }
    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, Self::Error> {
        self.inner.send_uni_stream(stream_id, data)
    }
    fn reset_stream(&mut self, stream_id: u64, error_code: H3ErrorCode) -> Result<(), Self::Error> {
        self.inner.reset_stream(stream_id, error_code)
    }
    fn stop_sending(&mut self, stream_id: u64, error_code: H3ErrorCode) -> Result<(), Self::Error> {
        self.inner.stop_sending(stream_id, error_code)
    }
    fn close_connection(&mut self, error_code: H3ErrorCode, reason: &[u8]) -> Result<(), Self::Error> {
        self.inner.close_connection(error_code, reason)
    }
    fn max_datagram_size(&self) -> Option<usize> {
        Some(1200)
    }
    fn send_datagram(&mut self, data: &[u8]) -> Result<usize, Self::Error> {
        self.inner.send_datagram(data)
    }
    fn is_stream_error(&self, err: &Self::Error) -> bool {
        self.inner.is_stream_error(err)
    }
}
