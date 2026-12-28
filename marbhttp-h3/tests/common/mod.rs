use marbhttp_h3::{
    encode_h3_frame, encode_h3_settings, H3Config, H3Connection, H3Error, H3ErrorCode, H3Event, H3Frame, H3Setting, H3SettingId, H3TransportDriver, QpackEncoder, QuicTransport, TransportEvent, UniStreamType,
};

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
    pub fail_uni: bool,
    pub fail_bidi: bool,
    pub stall_uni: bool,
    pub stall_bidi: bool,
    pub block_fin: bool,
    pub fin_delivered: bool,
    pub legacy_uni_fallback: bool,
    pub bidi_calls: usize,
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
}
impl MockTransport {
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
        if self.fail_uni {
            return Err(MockErr::Conn);
        }
        if let Some((bad, kind)) = self.fail_uni_err
            && id == bad
        {
            return Err(kind);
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
        self.bidi_calls += 1;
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
        if self.stall_bidi || self.budget == Some(0) {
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
}
pub fn bidi_stream(bidi: &[(u64, Vec<u8>, bool)], id: u64) -> (Vec<u8>, bool) {
    bidi.iter().filter(|(s, _, _)| *s == id).fold((Vec::new(), false), |(mut o, f), (_, b, fin)| {
        o.extend_from_slice(b);
        (o, f || *fin)
    })
}
pub fn mk_frame(f: &H3Frame<'_>) -> Vec<u8> {
    let mut o = Vec::new();
    encode_h3_frame(f, &mut o).unwrap();
    o
}
pub fn mk_hdrs_raw(encoded_field_section: &[u8]) -> Vec<u8> {
    mk_frame(&H3Frame::Headers { encoded_field_section })
}
pub fn mk_data(payload: &[u8]) -> Vec<u8> {
    mk_frame(&H3Frame::Data { payload })
}
pub fn mk_hdrs(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let (mut e, mut fs) = (QpackEncoder::new(0, true), Vec::new());
    e.encode_field_section(headers, &mut fs, None);
    mk_hdrs_raw(&fs)
}
pub fn req4<'a>(m: &'a [u8], a: &'a [u8], p: &'a [u8]) -> [(&'a [u8], &'a [u8]); 4] {
    [(b":method", m), (b":scheme", b"https"), (b":authority", a), (b":path", p)]
}
pub fn req5<'a>(m: &'a [u8], a: &'a [u8], p: &'a [u8], k: &'a [u8], v: &'a [u8]) -> [(&'a [u8], &'a [u8]); 5] {
    [(b":method", m), (b":scheme", b"https"), (b":authority", a), (b":path", p), (k, v)]
}
pub fn mk_req(m: &[u8], a: &[u8], p: &[u8]) -> Vec<u8> {
    mk_hdrs(&req4(m, a, p))
}
pub fn setting(id: H3SettingId, value: u64) -> H3Setting {
    H3Setting { id, value }
}
pub fn mk_settings(s: &[H3Setting]) -> Vec<u8> {
    let mut o = Vec::new();
    encode_h3_settings(s, &mut o).unwrap();
    o
}
pub fn mk_uni(ty: UniStreamType, payload: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    ty.encode(&mut o).unwrap();
    o.extend_from_slice(payload);
    o
}
pub fn uni_bytes(uni: &[(u64, Vec<u8>)], id: u64) -> Vec<u8> {
    uni.iter().filter(|(s, _)| *s == id).flat_map(|(_, b)| b.iter().copied()).collect()
}
pub fn srv() -> H3Connection {
    H3Connection::new_established(H3Config::new())
}
pub fn srv_cfg(c: H3Config) -> H3Connection {
    H3Connection::new_established(c)
}
pub fn cli() -> H3Connection {
    H3Connection::new_client_established(H3Config::new())
}
pub fn cli_cfg(c: H3Config) -> H3Connection {
    H3Connection::new_client_established(c)
}
pub fn drv_tr(c: H3Connection) -> (H3TransportDriver, MockTransport) {
    (H3TransportDriver::new(c), MockTransport::default())
}
pub fn feed_bidi<F: FnMut(H3Event<'_>, &H3Connection)>(d: &mut H3TransportDriver, t: &mut MockTransport, stream_id: u64, data: &[u8], fin: bool, cb: F) -> Result<(), H3Error> {
    d.process_event(t, TransportEvent::BidiStreamData { stream_id, data, fin }, cb)
}
pub fn feed_uni<F: FnMut(H3Event<'_>, &H3Connection)>(d: &mut H3TransportDriver, t: &mut MockTransport, stream_id: u64, data: &[u8], fin: bool, cb: F) -> Result<(), H3Error> {
    d.process_event(t, TransportEvent::UniStreamData { stream_id, data, fin }, cb)
}
pub fn feed_bidi_ok(d: &mut H3TransportDriver, t: &mut MockTransport, stream_id: u64, data: &[u8], fin: bool) -> Result<(), H3Error> {
    feed_bidi(d, t, stream_id, data, fin, |_, _| {})
}
pub fn feed_uni_ok(d: &mut H3TransportDriver, t: &mut MockTransport, stream_id: u64, data: &[u8], fin: bool) -> Result<(), H3Error> {
    feed_uni(d, t, stream_id, data, fin, |_, _| {})
}
