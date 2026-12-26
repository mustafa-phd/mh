use marbhttp_header_secure::{ByteSink, Header, SinkOverflow, SliceSink, Span};

pub const fn sp(off: u32, len: u32) -> Span {
    Span { off, len }
}

pub const fn hdr(a: u32, b: u32, c: u32, d: u32) -> Header {
    Header { name: sp(a, b), value: sp(c, d) }
}

pub fn mk_pairs(pairs: &[(&[u8], &[u8])]) -> (Vec<u8>, Vec<Header>) {
    let (mut buf, mut hs) = (Vec::new(), Vec::with_capacity(pairs.len()));
    for &(n, v) in pairs {
        let no = buf.len() as u32;
        buf.extend_from_slice(n);
        let vo = buf.len() as u32;
        buf.extend_from_slice(v);
        hs.push(hdr(no, n.len() as u32, vo, v.len() as u32));
    }
    (buf, hs)
}

pub fn with_sink<const N: usize, R>(f: impl FnOnce(&mut SliceSink<'_>) -> R) -> (R, Vec<u8>) {
    let mut buf = [0u8; N];
    let mut s = SliceSink::new(&mut buf);
    let r = f(&mut s);
    (r, s.as_slice().to_vec())
}

pub struct NoClaimSink {
    pub buf: Vec<u8>,
    pub cap: usize,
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
