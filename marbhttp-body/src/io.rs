//! Lean `std::io::Read` and `std::io::Write` streaming HTTP/1.1 body adapters (enabled only under `feature = "std"`).
//!
//! ```rust
//! use std::io::{Cursor, Read, Write};
//! use marbhttp_body::{BodyConfig, BodyDecoder, BodyEncoder, BodyReader, BodyWriter, Framing};
//! let mut w = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::Chunked));
//! w.write_all(b"hello").unwrap(); let wire = w.finish().unwrap();
//! let mut r = BodyReader::<_, _, 4096>::new(Cursor::new(wire), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
//! let mut out = Vec::new(); r.read_to_end(&mut out).unwrap();
//! assert_eq!(out, b"hello");
//! ```

use std::io::{self, BufRead, ErrorKind, Read, Write};

use marbhttp_header_secure::compact_items;

use crate::{Body, BodyConfig, BodyDecoder, BodyEncoder, BodyFrame, BodyPolicy, CollectedBody, DrainStep, EncodePolicy, LimitedError, SizeHint, SliceSink, Step};

compact_items! {
    #[doc = "Owned `(name, value)` HTTP trailer pair captured by [`BodyReader`]."] pub type OwnedTrailer = (std::vec::Vec<u8>, std::vec::Vec<u8>);
    #[inline] fn to_io_err<E: core::error::Error + Send + Sync + 'static>(kind: ErrorKind, e: E) -> io::Error { io::Error::new(kind, e) }
    #[inline] fn read_no_intr<R: Read>(r: &mut R, dst: &mut [u8]) -> io::Result<usize> { loop { match r.read(dst) { Err(e) if e.kind() == ErrorKind::Interrupted => continue, res => return res } } }
    #[doc = "Streaming `std::io::Read` and `std::io::BufRead` adapter over any [`BodyDecoder`] with zero-copy common path, trailer preservation, bounded framing spill, and pipelined-byte preservation."]
    #[derive(Debug)] pub struct BodyReader<R, P = BodyConfig, const BUF: usize = 4096> { inner: R, decoder: BodyDecoder<P>, buf: [u8; BUF], pos: usize, filled: usize, data_pos: usize, data_end: usize, scratch: std::vec::Vec<u8>, scratch_pos: usize, trailers: std::vec::Vec<(std::vec::Vec<u8>, std::vec::Vec<u8>)> }
    impl<R, P: BodyPolicy, const BUF: usize> BodyReader<R, P, BUF> {
        #[doc = "Wraps `inner` and `decoder` in a streaming [`std::io::Read`] adapter."] #[inline] pub const fn new(inner: R, decoder: BodyDecoder<P>) -> Self { Self { inner, decoder, buf: [0u8; BUF], pos: 0, filled: 0, data_pos: 0, data_end: 0, scratch: std::vec::Vec::new(), scratch_pos: 0, trailers: std::vec::Vec::new() } }
        #[doc = "Wraps `inner` and `decoder` seeded with leftover `prefill` wire bytes (preserving exact pipelined byte order even when `prefill.len() > BUF`)."] #[inline] pub fn with_prefill(inner: R, decoder: BodyDecoder<P>, prefill: &[u8]) -> Self { let mut r = Self::new(inner, decoder); if prefill.len() <= BUF { r.buf[..prefill.len()].copy_from_slice(prefill); r.filled = prefill.len(); } else { r.scratch.extend_from_slice(prefill); } r }
        #[doc = "Returns a shared reference to the underlying inner reader."] #[inline(always)] pub const fn get_ref(&self) -> &R { &self.inner } #[doc = "Returns a mutable reference to the underlying inner reader."] #[inline(always)] pub const fn get_mut(&mut self) -> &mut R { &mut self.inner }
        #[doc = "Returns a shared reference to the underlying [`BodyDecoder`]."] #[inline(always)] pub const fn decoder(&self) -> &BodyDecoder<P> { &self.decoder } #[doc = "Returns a mutable reference to the underlying [`BodyDecoder`]."] #[inline(always)] pub const fn decoder_mut(&mut self) -> &mut BodyDecoder<P> { &mut self.decoder }
        #[doc = "Returns unconsumed pipelined wire bytes remaining in the internal buffer (for HTTP/1.1 keep-alive)."] #[inline(always)] pub fn buffered(&self) -> &[u8] { if !self.scratch.is_empty() { &self.scratch[self.scratch_pos..] } else { &self.buf[self.pos..self.filled] } } #[doc = "Alias for [`Self::buffered`], returning unconsumed pipelined wire bytes remaining for HTTP/1.1 keep-alive reuse."] #[inline(always)] pub fn remaining_wire(&self) -> &[u8] { self.buffered() }
        #[doc = "Returns decoded HTTP trailer `(name, value)` pairs captured during chunked body reading."] #[inline(always)] pub fn trailers(&self) -> &[(std::vec::Vec<u8>, std::vec::Vec<u8>)] { &self.trailers } #[doc = "Takes and returns all decoded HTTP trailer `(name, value)` pairs captured so far."] #[inline] pub fn take_trailers(&mut self) -> std::vec::Vec<(std::vec::Vec<u8>, std::vec::Vec<u8>)> { core::mem::take(&mut self.trailers) }
        #[doc = "Consumes the adapter and returns `(inner, decoder)`."] #[inline] pub fn into_inner(self) -> (R, BodyDecoder<P>) { (self.inner, self.decoder) } #[doc = "Consumes the adapter for HTTP/1.1 keep-alive reuse, returning `(inner, decoder, remaining_wire_bytes, captured_trailers)`."] #[inline] pub fn into_parts(mut self) -> (R, BodyDecoder<P>, std::vec::Vec<u8>, std::vec::Vec<OwnedTrailer>) { let wire = if !self.scratch.is_empty() { if self.scratch_pos > 0 { self.scratch.drain(..self.scratch_pos); } self.scratch } else { self.buf[self.pos..self.filled].to_vec() }; (self.inner, self.decoder, wire, self.trailers) }
        #[inline(always)] fn data_window(&self) -> &[u8] { if !self.scratch.is_empty() { &self.scratch[self.data_pos..self.data_end] } else { &self.buf[self.data_pos..self.data_end] } }
        #[inline(always)] fn clear_window(&mut self) { (self.data_pos, self.data_end) = (0, 0); if !self.scratch.is_empty() && self.scratch_pos == self.scratch.len() { self.scratch.clear(); self.scratch_pos = 0; } }
        #[inline(always)] fn advance(&mut self, consumed: usize) { if !self.scratch.is_empty() { self.scratch_pos += consumed; if self.scratch_pos == self.scratch.len() && self.data_pos == self.data_end { self.scratch.clear(); self.scratch_pos = 0; } } else { self.pos += consumed; } }
        #[inline(always)] fn spill_cap(&self) -> usize { let cfg = self.decoder.config(); cfg.trailer_limits().1.saturating_add(4).max(cfg.limits().1.saturating_add(32)) }
    }
    impl<R: Read, P: BodyPolicy, const BUF: usize> BodyReader<R, P, BUF> where P::Error: core::error::Error + Send + Sync + 'static {
        fn refill(&mut self) -> io::Result<bool> {
            let cap = self.spill_cap(); if self.scratch.is_empty() {
                if self.pos > 0 { self.buf.copy_within(self.pos..self.filled, 0); self.filled -= self.pos; self.pos = 0; }
                if self.filled < BUF { let n = read_no_intr(&mut self.inner, &mut self.buf[self.filled..])?; self.filled += n; return Ok(n > 0); }
                if BUF >= cap { return Err(io::Error::new(ErrorKind::InvalidData, "body framing buffer exhausted")); }
                self.scratch.reserve(cap.min(BUF.saturating_mul(2))); self.scratch.extend_from_slice(&self.buf[..BUF]); (self.pos, self.filled, self.scratch_pos) = (0, 0, 0);
            } else if self.scratch_pos > 0 { let rem = self.scratch.len() - self.scratch_pos; self.scratch.copy_within(self.scratch_pos.., 0); self.scratch.truncate(rem); self.scratch_pos = 0; }
            if self.scratch.len() >= cap { return Err(io::Error::new(ErrorKind::InvalidData, "body framing buffer exhausted")); }
            let want = (cap - self.scratch.len()).min(BUF.max(1));
            let n = if BUF > 0 { let n = read_no_intr(&mut self.inner, &mut self.buf[..want])?; if n > 0 { self.scratch.extend_from_slice(&self.buf[..n]); } n } else { let mut b = [0u8; 1]; let n = read_no_intr(&mut self.inner, &mut b)?; if n > 0 { self.scratch.push(b[0]); } n };
            Ok(n > 0) }
        fn fill_window(&mut self) -> io::Result<bool> {
            if self.decoder.is_done() { return Ok(false); } loop {
                let (base_ptr, slice) = if !self.scratch.is_empty() { (self.scratch.as_ptr() as usize, &self.scratch[self.scratch_pos..]) } else { (self.buf.as_ptr() as usize, &self.buf[self.pos..self.filled]) };
                if !slice.is_empty() {
                    let trailers = &mut self.trailers;
                    match self.decoder.step_with_trailers(slice, |t| trailers.push((t.name.to_vec(), t.value.to_vec()))).map_err(|e| to_io_err(ErrorKind::InvalidData, e))? {
                        Step::Data { data, consumed } => { let off = data.as_ptr() as usize - base_ptr; (self.data_pos, self.data_end) = (off, off + data.len()); self.advance(consumed); return Ok(true); }
                        Step::End { consumed, .. } => { self.advance(consumed); return Ok(false); } Step::Incomplete { consumed } => { self.advance(consumed); if self.buffered().is_empty() { continue; } } }
                }
                if !self.refill()? { self.decoder.finish_eof().map_err(|e| to_io_err(ErrorKind::InvalidData, e))?; return Ok(false); } } }
        #[doc = "Drains unread body bytes within `max_wire_bytes` for HTTP/1.1 keep-alive reuse, returning `Ok(true)` if the body finished cleanly (preserving pipelined bytes in [`Self::buffered`]) or `Ok(false)` on close-delimited, errored, or over-budget bodies."]
        pub fn drain(&mut self, max_wire_bytes: usize) -> io::Result<bool> {
            self.clear_window(); if self.decoder.is_done() { return Ok(true); } else if self.decoder.is_errored() || self.decoder.needs_eof() { return Ok(false); }
            let mut rem = max_wire_bytes; loop {
                let slice = if !self.scratch.is_empty() { &self.scratch[self.scratch_pos..] } else { &self.buf[self.pos..self.filled] };
                if !slice.is_empty() { match self.decoder.drain(slice, rem).map_err(|e| to_io_err(ErrorKind::InvalidData, e))? { DrainStep::Done { consumed } => { self.advance(consumed); return Ok(true); } DrainStep::LimitExceeded { consumed } => { self.advance(consumed); return Ok(false); } DrainStep::Incomplete { consumed } => { self.advance(consumed); rem -= consumed; if rem == 0 { return Ok(false); } } } }
                if rem == 0 { return Ok(false); }
                if !self.refill()? { self.decoder.finish_eof().map_err(|e| to_io_err(ErrorKind::InvalidData, e))?; return Ok(self.decoder.is_done()); } } } }
    impl<R: Read, P: BodyPolicy, const BUF: usize> Read for BodyReader<R, P, BUF> where P::Error: core::error::Error + Send + Sync + 'static {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if out.is_empty() { return Ok(0); }
            if self.data_pos == self.data_end {
                if self.decoder.is_done() { return Ok(0); }
                if self.scratch.is_empty() && self.pos == self.filled { let direct = self.decoder.direct_read_limit(); if direct > 0 && (out.len() >= BUF || direct <= out.len()) { let cap = out.len().min(direct); let n = read_no_intr(&mut self.inner, &mut out[..cap])?; if n == 0 { self.decoder.finish_eof().map_err(|e| to_io_err(ErrorKind::InvalidData, e))?; return Ok(0); } self.decoder.advance_direct(n); return Ok(n); } }
                if !self.fill_window()? { return Ok(0); }
            }
            let rem = self.data_window(); let n = rem.len().min(out.len()); out[..n].copy_from_slice(&rem[..n]); self.data_pos += n; if self.data_pos == self.data_end { self.clear_window(); } Ok(n) } }
    impl<R: Read, P: BodyPolicy, const BUF: usize> BufRead for BodyReader<R, P, BUF> where P::Error: core::error::Error + Send + Sync + 'static {
        fn fill_buf(&mut self) -> io::Result<&[u8]> { if self.data_pos == self.data_end && !self.fill_window()? { return Ok(&[]); } Ok(self.data_window()) }
        #[inline] fn consume(&mut self, amt: usize) { self.data_pos = self.data_pos.saturating_add(amt).min(self.data_end); if self.data_pos == self.data_end { self.clear_window(); } } }
    impl<R: Read, P: BodyPolicy, const BUF: usize> BodyReader<R, P, BUF> where P::Error: core::error::Error + Send + Sync + 'static {
        #[doc = "Collects all remaining payload bytes and validated trailers into a [`CollectedBody`], enforcing a hard `max_bytes` limit while preserving pipelined bytes in [`Self::buffered`]."]
        #[inline] pub fn collect_bounded(&mut self, max_bytes: u64) -> Result<CollectedBody, LimitedError<io::Error>> { self.limited(max_bytes).collect().collect() }
    }
    impl<R: Read, P: BodyPolicy, const BUF: usize> Body for BodyReader<R, P, BUF> where P::Error: core::error::Error + Send + Sync + 'static {
        type Data = std::vec::Vec<u8>;
        type Trailers = std::vec::Vec<OwnedTrailer>;
        type Error = io::Error;
        fn next_frame(&mut self) -> io::Result<Option<BodyFrame<Self::Data, Self::Trailers>>> {
            let chunk = self.fill_buf()?;
            if !chunk.is_empty() {
                let data = chunk.to_vec();
                let n = data.len();
                self.consume(n);
                return Ok(Some(BodyFrame::Data(data)));
            }
            if !self.trailers.is_empty() {
                return Ok(Some(BodyFrame::Trailers(self.take_trailers())));
            }
            Ok(None)
        }
        #[inline] fn is_end_stream(&self) -> bool { self.decoder.is_done() && self.data_pos == self.data_end && self.trailers.is_empty() }
        #[inline] fn size_hint(&self) -> SizeHint {
            let buffered = (self.data_end - self.data_pos) as u64;
            let h = self.decoder.size_hint();
            SizeHint::new(h.lower.saturating_add(buffered), h.upper.map(|u| u.saturating_add(buffered)))
        }
    }
    #[doc = "Streaming `std::io::Write` adapter over any [`BodyEncoder`] using zero-copy vectored chunk framing."]
    #[derive(Debug)] pub struct BodyWriter<W, P = ()> { inner: W, encoder: BodyEncoder<P> }
    impl<W, P: EncodePolicy> BodyWriter<W, P> {
        #[doc = "Wraps `inner` and `encoder` in a streaming [`std::io::Write`] adapter."] #[inline(always)] pub const fn new(inner: W, encoder: BodyEncoder<P>) -> Self { Self { inner, encoder } } #[doc = "Consumes the adapter and returns `(inner, encoder)`."] #[inline(always)] pub fn into_inner(self) -> (W, BodyEncoder<P>) { (self.inner, self.encoder) }
        #[doc = "Returns a shared reference to the underlying inner writer."] #[inline(always)] pub const fn get_ref(&self) -> &W { &self.inner } #[doc = "Returns a mutable reference to the underlying inner writer."] #[inline(always)] pub const fn get_mut(&mut self) -> &mut W { &mut self.inner }
        #[doc = "Returns a shared reference to the underlying [`BodyEncoder`]."] #[inline(always)] pub const fn encoder(&self) -> &BodyEncoder<P> { &self.encoder } #[doc = "Returns a mutable reference to the underlying [`BodyEncoder`]."] #[inline(always)] pub const fn encoder_mut(&mut self) -> &mut BodyEncoder<P> { &mut self.encoder }
    }
    impl<W: Write, P: EncodePolicy> BodyWriter<W, P> {
        #[doc = "Finalizes the outbound HTTP body (emitting `0\\r\\n\\r\\n` when chunked or verifying `Content-Length`) and returns `inner`."] pub fn finish(mut self) -> io::Result<W> { let mut end = [0u8; 8]; let n = self.encoder.finish(&mut SliceSink::new(&mut end)).map_err(|e| to_io_err(ErrorKind::InvalidInput, e))?; if n > 0 { self.inner.write_all(&end[..n])?; } Ok(self.inner) }
        #[doc = "Finalizes a chunked body with validated trailers and returns `inner`."] pub fn finish_with_trailers<'a>(mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> io::Result<W> { let mut buf = std::vec::Vec::new(); self.encoder.finish_with_trailers(trailers, &mut buf).map_err(|e| to_io_err(ErrorKind::InvalidInput, e))?; if !buf.is_empty() { self.inner.write_all(&buf)?; } Ok(self.inner) }
    }
    impl<W: Write, P: EncodePolicy> Write for BodyWriter<W, P> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> { if buf.is_empty() { return Ok(0); } let mut frame = self.encoder.frame_chunk(buf).map_err(|e| to_io_err(ErrorKind::InvalidInput, e))?; while !frame.is_empty() { let slices = frame.io_slices(); match self.inner.write_vectored(&slices) { Ok(0) => return Err(io::Error::new(ErrorKind::WriteZero, "failed to write framed body chunk")), Ok(n) => frame.advance(n), Err(e) if e.kind() == ErrorKind::Interrupted => continue, Err(e) => return Err(e) } } Ok(buf.len()) }
        #[inline] fn flush(&mut self) -> io::Result<()> { self.inner.flush() } }
}
