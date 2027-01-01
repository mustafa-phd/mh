#[path = "mock_transport.rs"]
mod mock_transport;
pub use mock_transport::*;

use marbhttp_h3::{encode_h3_frame, H3Config, H3Connection, H3Error, H3Event, H3Frame, H3TransportDriver, QpackDecoder, QpackEncoder, TransportEvent};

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
pub fn mk_hdrs(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    mk_hdr_frame(&mut QpackEncoder::new(0, true), headers)
}
pub fn mk_hdr_frame(enc: &mut QpackEncoder, headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut fs = Vec::new();
    enc.encode_field_section(headers, &mut fs, None);
    mk_hdrs_raw(&fs)
}
pub fn req4<'a>(m: &'a [u8], a: &'a [u8], p: &'a [u8]) -> [(&'a [u8], &'a [u8]); 4] {
    [(b":method", m), (b":scheme", b"https"), (b":authority", a), (b":path", p)]
}
pub fn mk_req(m: &[u8], a: &[u8], p: &[u8]) -> Vec<u8> {
    mk_hdrs(&req4(m, a, p))
}
pub fn mk_st(s: &[u8]) -> Vec<u8> {
    mk_hdrs(&[(b":status", s)])
}
pub fn flush_all(d: &mut H3TransportDriver, t: &mut MockTransport) {
    while d.has_pending_writes() {
        d.flush_pending(t).unwrap();
    }
}
pub fn h3_cfg() -> H3Config {
    H3Config::new()
}
pub fn qenc(cap: usize, huff: bool) -> QpackEncoder {
    QpackEncoder::new(cap, huff)
}
pub fn qdec(cap: usize, max_blocked: u64) -> QpackDecoder {
    QpackDecoder::new(cap, max_blocked)
}
pub fn hash_of<T: core::hash::Hash>(v: &T) -> u64 {
    use core::hash::Hasher;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}
pub fn srv() -> H3Connection {
    H3Connection::new_established(h3_cfg())
}
pub fn srv_cfg(c: H3Config) -> H3Connection {
    H3Connection::new_established(c)
}
pub fn cli() -> H3Connection {
    H3Connection::new_client_established(h3_cfg())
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

#[cfg(feature = "std")]
pub struct ShortWriter {
    pub out: Vec<u8>,
    pub max_write: usize,
    pub interrupt_every: usize,
    calls: usize,
}
#[cfg(feature = "std")]
impl ShortWriter {
    pub const fn new(max_write: usize) -> Self {
        Self { out: Vec::new(), max_write, interrupt_every: 0, calls: 0 }
    }
    fn maybe_interrupt(&mut self) -> std::io::Result<()> {
        if self.interrupt_every > 0 {
            self.calls += 1;
            if self.calls % self.interrupt_every == 1 {
                return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "simulated eintr"));
            }
        }
        Ok(())
    }
}
#[cfg(feature = "std")]
impl std::io::Write for ShortWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.max_write == 0 {
            return Ok(0);
        }
        self.maybe_interrupt()?;
        let n = buf.len().min(self.max_write);
        self.out.extend_from_slice(&buf[..n]);
        Ok(n)
    }
    fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
        if self.max_write == 0 {
            return Ok(0);
        }
        self.maybe_interrupt()?;
        let (mut rem, mut total) = (self.max_write, 0usize);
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
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
