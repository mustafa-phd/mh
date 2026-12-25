//! Lean `std::io::Read` and `std::io::Write` streaming HTTP/1.1 body adapters (enabled only under `feature = "std"`).

use std::io::{self, ErrorKind, Read, Write};

use marbhttp_header_secure::compact_items;

use crate::{BodyConfig, BodyDecoder, BodyEncoder, BodyPolicy, EncodePolicy, SliceSink, Step};

compact_items! {
    #[inline] fn to_io_err<E: core::error::Error + Send + Sync + 'static>(kind: ErrorKind, e: E) -> io::Error { io::Error::new(kind, e) }

    #[doc = "Streaming `std::io::Read` adapter over any [`BodyDecoder`] with zero-copy common path and pipelined-byte preservation."]
    #[derive(Debug)] pub struct BodyReader<R, P = BodyConfig, const BUF: usize = 4096> { inner: R, decoder: BodyDecoder<P>, buf: [u8; BUF], pos: usize, filled: usize, pending: std::vec::Vec<u8>, pending_pos: usize }
    impl<R, P: BodyPolicy, const BUF: usize> BodyReader<R, P, BUF> {
        #[doc = "Wraps `inner` and `decoder` in a streaming [`std::io::Read`] adapter."] #[inline] pub const fn new(inner: R, decoder: BodyDecoder<P>) -> Self { Self { inner, decoder, buf: [0u8; BUF], pos: 0, filled: 0, pending: std::vec::Vec::new(), pending_pos: 0 } }
        #[doc = "Returns a shared reference to the underlying [`BodyDecoder`]."] #[inline(always)] pub const fn decoder(&self) -> &BodyDecoder<P> { &self.decoder }
        #[doc = "Returns a mutable reference to the underlying [`BodyDecoder`]."] #[inline(always)] pub const fn decoder_mut(&mut self) -> &mut BodyDecoder<P> { &mut self.decoder }
        #[doc = "Returns unconsumed pipelined wire bytes remaining in the internal buffer (for HTTP/1.1 keep-alive)."] #[inline(always)] pub fn buffered(&self) -> &[u8] { &self.buf[self.pos..self.filled] }
        #[doc = "Consumes the adapter and returns `(inner, decoder)`."] #[inline] pub fn into_inner(self) -> (R, BodyDecoder<P>) { (self.inner, self.decoder) }
    }
    impl<R: Read, P: BodyPolicy, const BUF: usize> Read for BodyReader<R, P, BUF> where P::Error: core::error::Error + Send + Sync + 'static {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if out.is_empty() { return Ok(0); }
            if self.pending_pos < self.pending.len() {
                let rem = &self.pending[self.pending_pos..]; let n = rem.len().min(out.len()); out[..n].copy_from_slice(&rem[..n]); self.pending_pos += n;
                if self.pending_pos == self.pending.len() { self.pending.clear(); self.pending_pos = 0; } return Ok(n);
            }
            if self.decoder.is_done() { return Ok(0); }
            loop {
                if self.pos < self.filled {
                    match self.decoder.step(&self.buf[self.pos..self.filled]).map_err(|e| to_io_err(ErrorKind::InvalidData, e))? {
                        Step::Data { data, consumed } => { let n = data.len().min(out.len()); out[..n].copy_from_slice(&data[..n]); if n < data.len() { self.pending.clear(); self.pending.extend_from_slice(&data[n..]); self.pending_pos = 0; } self.pos += consumed; return Ok(n); }
                        Step::End { consumed, .. } => { self.pos += consumed; return Ok(0); }
                        Step::Incomplete { consumed } => self.pos += consumed,
                    }
                }
                if self.pos > 0 { self.buf.copy_within(self.pos..self.filled, 0); self.filled -= self.pos; self.pos = 0; }
                if self.filled == BUF { return Err(io::Error::new(ErrorKind::InvalidData, "body framing buffer exhausted")); }
                match self.inner.read(&mut self.buf[self.filled..]) {
                    Ok(0) => { self.decoder.finish_eof().map_err(|e| to_io_err(ErrorKind::InvalidData, e))?; return Ok(0); }
                    Ok(n) => self.filled += n, Err(e) if e.kind() == ErrorKind::Interrupted => continue, Err(e) => return Err(e),
                }
            }
        }
    }

    #[doc = "Streaming `std::io::Write` adapter over any [`BodyEncoder`] using zero-copy vectored chunk framing."]
    #[derive(Debug)] pub struct BodyWriter<W, P = ()> { inner: W, encoder: BodyEncoder<P> }
    impl<W, P: EncodePolicy> BodyWriter<W, P> {
        #[doc = "Wraps `inner` and `encoder` in a streaming [`std::io::Write`] adapter."] #[inline(always)] pub const fn new(inner: W, encoder: BodyEncoder<P>) -> Self { Self { inner, encoder } }
        #[doc = "Returns a shared reference to the underlying [`BodyEncoder`]."] #[inline(always)] pub const fn encoder(&self) -> &BodyEncoder<P> { &self.encoder }
        #[doc = "Consumes the adapter and returns `(inner, encoder)`."] #[inline(always)] pub fn into_inner(self) -> (W, BodyEncoder<P>) { (self.inner, self.encoder) }
    }
    impl<W: Write, P: EncodePolicy> BodyWriter<W, P> {
        #[doc = "Finalizes the outbound HTTP body (emitting `0\\r\\n\\r\\n` when chunked or verifying `Content-Length`) and returns `inner`."]
        pub fn finish(mut self) -> io::Result<W> { let mut end = [0u8; 8]; let n = self.encoder.finish(&mut SliceSink::new(&mut end)).map_err(|e| to_io_err(ErrorKind::InvalidInput, e))?; if n > 0 { self.inner.write_all(&end[..n])?; } Ok(self.inner) }
        #[doc = "Finalizes a chunked body with validated trailers and returns `inner`."]
        pub fn finish_with_trailers<'a>(mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> io::Result<W> { let mut buf = std::vec::Vec::new(); self.encoder.finish_with_trailers(trailers, &mut buf).map_err(|e| to_io_err(ErrorKind::InvalidInput, e))?; if !buf.is_empty() { self.inner.write_all(&buf)?; } Ok(self.inner) }
    }
    impl<W: Write, P: EncodePolicy> Write for BodyWriter<W, P> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() { return Ok(0); }
            let mut frame = self.encoder.frame_chunk(buf).map_err(|e| to_io_err(ErrorKind::InvalidInput, e))?;
            while !frame.is_empty() {
                let slices = frame.io_slices();
                match self.inner.write_vectored(&slices) { Ok(0) => return Err(io::Error::new(ErrorKind::WriteZero, "failed to write framed body chunk")), Ok(n) => frame.advance(n), Err(e) if e.kind() == ErrorKind::Interrupted => continue, Err(e) => return Err(e) }
            }
            Ok(buf.len())
        }
        #[inline] fn flush(&mut self) -> io::Result<()> { self.inner.flush() }
    }
}
