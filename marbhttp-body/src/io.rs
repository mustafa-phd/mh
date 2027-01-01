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

use std::io::{self, BufRead, ErrorKind, IoSlice, IoSliceMut, Read, Write};
use std::sync::mpsc::{self, SendError, TrySendError};

use crate::{
    Body, BodyConfig, BodyDecoder, BodyEncoder, BodyFrame, BodyPolicy, ByteSink, CollectedBody, DrainStep, EncodePolicy, IntoCollectedTrailers, LengthLimitError, LimitedError, SinkOverflow, SizeHint, SliceSink, Step,
};

#[doc = "Owned `(name, value)` HTTP trailer pair captured by [`BodyReader`]."]
pub type OwnedTrailer = (std::vec::Vec<u8>, std::vec::Vec<u8>);
#[inline]
fn to_io_err<E: core::error::Error + Send + Sync + 'static>(kind: ErrorKind, e: E) -> io::Error {
    io::Error::new(kind, e)
}
#[cold]
#[inline(never)]
fn body_err_to_io<E: core::error::Error + Send + Sync + 'static>(e: E) -> io::Error {
    let boxed: std::boxed::Box<dyn core::error::Error + Send + Sync> = std::boxed::Box::new(e);
    match boxed.downcast::<io::Error>() {
        Ok(io_err) => *io_err,
        Err(other) => io::Error::other(other),
    }
}
#[inline]
pub(crate) fn read_no_intr<R: Read>(r: &mut R, dst: &mut [u8]) -> io::Result<usize> {
    loop {
        match r.read(dst) {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            res => return res,
        }
    }
}
#[inline]
fn read_vectored_no_intr<R: Read>(r: &mut R, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
    loop {
        match r.read_vectored(bufs) {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            res => return res,
        }
    }
}
#[inline]
pub(crate) fn write_all_io_slices<W: Write>(writer: &mut W, iov: &[IoSlice<'_>]) -> io::Result<()> {
    let mut cur = 0usize;
    while cur < iov.len() && iov[cur].is_empty() {
        cur += 1;
    }
    while cur < iov.len() {
        match writer.write_vectored(&iov[cur..]) {
            Ok(0) => return Err(io::Error::new(ErrorKind::WriteZero, "failed to write vectored body slices")),
            Ok(mut n) => {
                while cur < iov.len() && n >= iov[cur].len() {
                    n -= iov[cur].len();
                    cur += 1;
                }
                if cur < iov.len() && n > 0 {
                    writer.write_all(&iov[cur][n..])?;
                    cur += 1;
                }
                while cur < iov.len() && iov[cur].is_empty() {
                    cur += 1;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
#[inline]
pub(crate) fn copy_into_io_slices(mut src: &[u8], bufs: &mut [IoSliceMut<'_>], buf_idx: &mut usize, buf_off: &mut usize) -> usize {
    let mut copied = 0usize;
    while !src.is_empty() && *buf_idx < bufs.len() {
        let dst = &mut bufs[*buf_idx][*buf_off..];
        if dst.is_empty() {
            *buf_idx += 1;
            *buf_off = 0;
            continue;
        }
        let take = src.len().min(dst.len());
        dst[..take].copy_from_slice(&src[..take]);
        src = &src[take..];
        copied += take;
        *buf_off += take;
        if *buf_off == bufs[*buf_idx].len() {
            *buf_idx += 1;
            *buf_off = 0;
        }
    }
    copied
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refill {
    Read,
    Eof,
    Exhausted,
}
pub(crate) use crate::codec::SpillBuf;
impl<const BUF: usize> SpillBuf<BUF> {
    pub(crate) fn refill<R: Read>(&mut self, reader: &mut R, cap: usize) -> io::Result<Refill> {
        self.maybe_reset();
        let base_cap = BUF.max(1);
        if self.buf.len() < base_cap {
            self.buf.resize(base_cap, 0);
        }
        let live = self.filled - self.pos;
        if self.pos > 0 && (self.filled == self.buf.len() || self.pos >= self.buf.len() / 2) {
            self.buf.copy_within(self.pos..self.filled, 0);
            (self.pos, self.filled) = (0, live);
        } else if self.filled == self.buf.len() {
            if self.buf.len() >= base_cap && live >= cap {
                return Ok(Refill::Exhausted);
            }
            let max_cap = cap.max(base_cap);
            let target = self.buf.len().saturating_mul(2).max(self.filled.saturating_add(max_cap.saturating_sub(live).min(BUF.max(64)))).min(max_cap).max(base_cap);
            self.buf.resize(target, 0);
        }
        let read_end = if self.buf.len() > base_cap { self.buf.len().min(self.filled + cap.saturating_sub(live)) } else { self.buf.len() };
        if read_end <= self.filled {
            return Ok(Refill::Exhausted);
        }
        let n = read_no_intr(reader, &mut self.buf[self.filled..read_end])?;
        self.filled += n;
        Ok(if n > 0 { Refill::Read } else { Refill::Eof })
    }
    #[inline]
    pub(crate) fn refill_state<R: Read, E>(&mut self, reader: &mut R, eof: &mut bool, cap: usize, on_io: impl FnOnce(io::Error) -> E, on_exhausted: impl FnOnce() -> E) -> Result<bool, E> {
        if *eof {
            return Ok(false);
        }
        match self.refill(reader, cap).map_err(on_io)? {
            Refill::Read => Ok(true),
            Refill::Eof => {
                *eof = true;
                Ok(false)
            }
            Refill::Exhausted => Err(on_exhausted()),
        }
    }
}
#[inline]
pub(crate) fn run_vec_flush_sink<W: Write, E: From<io::Error> + From<CE>, CE, T>(writer: &mut W, buf: &mut std::vec::Vec<u8>, f: impl FnOnce(&mut VecFlushSink<'_, W>) -> Result<T, CE>) -> Result<T, E> {
    let mut sink = VecFlushSink::new(writer, buf);
    match f(&mut sink) {
        Ok(val) => {
            sink.finish()?;
            Ok(val)
        }
        Err(e) => {
            sink.discard();
            Err(e.into())
        }
    }
}
#[derive(Debug)]
pub(crate) struct BufferedReaderCore<R, const BUF: usize> {
    pub(crate) reader: R,
    pub(crate) buf: SpillBuf<BUF>,
    pub(crate) eof: bool,
}
impl<R, const BUF: usize> BufferedReaderCore<R, BUF> {
    #[inline(always)]
    pub(crate) const fn new(reader: R) -> Self {
        Self { reader, buf: SpillBuf::new(), eof: false }
    }
    #[inline]
    pub(crate) fn with_prefill(reader: R, prefill: &[u8]) -> Self {
        Self { reader, buf: SpillBuf::with_prefill(prefill), eof: false }
    }
    #[inline(always)]
    pub(crate) fn buffered(&self) -> &[u8] {
        self.buf.buffered()
    }
    #[inline(always)]
    pub(crate) fn base_and_slice(&self) -> (usize, &[u8]) {
        self.buf.base_and_slice()
    }
    #[inline(always)]
    pub(crate) fn slice_range(&self, start: usize, end: usize) -> &[u8] {
        self.buf.slice_range(start, end)
    }
    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    #[inline(always)]
    pub(crate) fn maybe_reset(&mut self) {
        self.buf.maybe_reset();
    }
    #[inline(always)]
    pub(crate) fn advance(&mut self, n: usize, reset_if_empty: bool) {
        self.buf.advance(n, reset_if_empty);
    }
    #[inline(always)]
    pub(crate) fn into_inner(self) -> R {
        self.reader
    }
}
impl<R: Read, const BUF: usize> BufferedReaderCore<R, BUF> {
    #[inline]
    pub(crate) fn refill<E>(&mut self, cap: usize, on_io: impl FnOnce(io::Error) -> E, on_exhausted: impl FnOnce() -> E) -> Result<bool, E> {
        self.buf.refill_state(&mut self.reader, &mut self.eof, cap, on_io, on_exhausted)
    }
}
impl<R: Read, const BUF: usize> crate::body::PullByteSource for BufferedReaderCore<R, BUF> {
    type SourceError = io::Error;
    #[inline(always)]
    fn base_and_buffered(&self) -> (usize, &[u8]) {
        self.base_and_slice()
    }
    #[inline(always)]
    fn buffered(&self) -> &[u8] {
        BufferedReaderCore::buffered(self)
    }
    #[inline(always)]
    fn slice_range(&self, start: usize, end: usize) -> &[u8] {
        BufferedReaderCore::slice_range(self, start, end)
    }
    #[inline(always)]
    fn maybe_reset(&mut self) {
        BufferedReaderCore::maybe_reset(self);
    }
    #[inline(always)]
    fn advance(&mut self, n: usize, compact: bool) {
        BufferedReaderCore::advance(self, n, compact);
    }
    #[inline]
    fn refill(&mut self, max_buf: usize, _prealloc_hint: usize) -> Result<bool, crate::body::PullRefillError<Self::SourceError>> {
        BufferedReaderCore::refill(self, max_buf, crate::body::PullRefillError::Body, || crate::body::PullRefillError::BufferFull)
    }
}
#[derive(Debug)]
pub(crate) struct BufferedWriterCore<W> {
    pub(crate) writer: W,
    pub(crate) scratch: std::vec::Vec<u8>,
}
impl<W> BufferedWriterCore<W> {
    #[inline(always)]
    pub(crate) const fn new(writer: W) -> Self {
        Self { writer, scratch: std::vec::Vec::new() }
    }
    #[inline(always)]
    pub(crate) fn parts_mut(&mut self) -> (&mut W, &mut std::vec::Vec<u8>) {
        (&mut self.writer, &mut self.scratch)
    }
    #[inline(always)]
    pub(crate) const fn get_ref(&self) -> &W {
        &self.writer
    }
    #[inline(always)]
    pub(crate) const fn get_mut(&mut self) -> &mut W {
        &mut self.writer
    }
    #[inline(always)]
    pub(crate) fn into_inner(self) -> W {
        self.writer
    }
}
impl<W: Write> BufferedWriterCore<W> {
    #[inline]
    pub(crate) fn run_sink<E: From<io::Error> + From<CE>, CE, T>(&mut self, f: impl FnOnce(&mut VecFlushSink<'_, W>) -> Result<T, CE>) -> Result<T, E> {
        run_vec_flush_sink(&mut self.writer, &mut self.scratch, f)
    }
    #[inline]
    pub(crate) fn run_stack_sink<const N: usize, E: From<io::Error> + From<CE>, CE, T>(&mut self, f: impl FnOnce(&mut StackOrVecSink<'_, N>) -> Result<T, CE>) -> Result<T, E> {
        let mut sink = StackOrVecSink::<N>::new(&mut self.scratch);
        match f(&mut sink) {
            Ok(val) => {
                let data = sink.as_slice();
                let res = if data.is_empty() { Ok(()) } else { self.writer.write_all(data) };
                sink.finish_cleanup();
                res?;
                Ok(val)
            }
            Err(e) => {
                sink.finish_cleanup();
                Err(e.into())
            }
        }
    }
    #[inline]
    pub(crate) fn flush<E: From<io::Error>>(&mut self) -> Result<(), E> {
        self.writer.flush().map_err(E::from)
    }
}
macro_rules! impl_stream_writer_accessors {
    ($name:literal, $enc_doc:literal) => {
        #[doc = concat!("Wraps `writer` and `encoder` into a streaming ", $name, " writer.")]
        #[inline(always)]
        pub const fn new(writer: W, encoder: E) -> Self {
            Self { io: crate::io::BufferedWriterCore::new(writer), encoder }
        }
        #[doc = concat!("Returns a shared reference to the underlying ", $enc_doc, ".")]
        #[inline(always)]
        pub const fn encoder(&self) -> &E {
            &self.encoder
        }
        #[doc = concat!("Returns a mutable reference to the underlying ", $enc_doc, ".")]
        #[inline(always)]
        pub const fn encoder_mut(&mut self) -> &mut E {
            &mut self.encoder
        }
        #[doc = "Consumes this writer and returns the underlying `W`."]
        #[inline]
        pub fn into_inner(self) -> W {
            self.io.into_inner()
        }
    };
}
pub(crate) use impl_stream_writer_accessors;
macro_rules! impl_stream_reader_accessors {
    ($dec_ty:ty, $dec_doc:literal) => {
        #[doc = concat!("Returns a shared reference to the underlying ", $dec_doc, ".")]
        #[inline(always)]
        pub const fn decoder(&self) -> &$dec_ty {
            &self.decoder
        }
        #[doc = concat!("Returns a mutable reference to the underlying ", $dec_doc, ".")]
        #[inline(always)]
        pub const fn decoder_mut(&mut self) -> &mut $dec_ty {
            &mut self.decoder
        }
        #[doc = "Returns any unconsumed bytes remaining in the internal read buffer."]
        #[inline(always)]
        pub fn remaining_buffered(&self) -> &[u8] {
            self.io.buffered()
        }
        #[doc = "Consumes this reader and returns the underlying `R`."]
        #[inline]
        pub fn into_inner(self) -> R {
            self.io.into_inner()
        }
    };
    ($name:literal, $dec_ty:ty, $dec_doc:literal, { $($field:ident : $init:expr),* $(,)? }) => {
        #[doc = concat!("Wraps `reader` and `decoder` into a streaming ", $name, " reader.")]
        #[inline]
        pub const fn new(reader: R, decoder: $dec_ty) -> Self {
            Self { io: crate::io::BufferedReaderCore::new(reader), decoder, $($field: $init),* }
        }
        #[doc = "Wraps `reader` and `decoder` seeded with leftover `prefill` bytes."]
        #[inline]
        pub fn with_prefill(reader: R, decoder: $dec_ty, prefill: &[u8]) -> Self {
            Self { io: crate::io::BufferedReaderCore::with_prefill(reader, prefill), decoder, $($field: $init),* }
        }
        crate::io::impl_stream_reader_accessors!($dec_ty, $dec_doc);
    };
}
pub(crate) use impl_stream_reader_accessors;
pub(crate) struct VecFlushSink<'a, W> {
    inner: &'a mut W,
    buf: &'a mut std::vec::Vec<u8>,
}
impl<'a, W: Write> VecFlushSink<'a, W> {
    const RETAINED_CAP: usize = 4096;
    const MAX_RETAINED_CAP: usize = 64 * 1024;
    #[inline(always)]
    pub(crate) fn new(inner: &'a mut W, buf: &'a mut std::vec::Vec<u8>) -> Self {
        buf.clear();
        Self { inner, buf }
    }
    #[inline(always)]
    fn reset_buf(buf: &mut std::vec::Vec<u8>) {
        buf.clear();
        if buf.capacity() > Self::MAX_RETAINED_CAP {
            buf.shrink_to(Self::RETAINED_CAP);
        }
    }
    #[inline(always)]
    pub(crate) fn discard(self) {
        Self::reset_buf(self.buf);
    }
    #[inline]
    pub(crate) fn finish(self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let res = self.inner.write_all(self.buf);
            Self::reset_buf(self.buf);
            res?;
        }
        Ok(())
    }
}
impl<W: Write> ByteSink for VecFlushSink<'_, W> {
    #[inline(always)]
    fn len(&self) -> usize {
        self.buf.len()
    }
    #[inline(always)]
    fn truncate(&mut self, len: usize) {
        self.buf.truncate(len);
    }
    #[inline(always)]
    fn reserve(&mut self, additional: usize) {
        let _ = self.buf.try_reserve(additional.min(Self::MAX_RETAINED_CAP));
    }
    #[inline(always)]
    fn is_unbounded(&self) -> bool {
        true
    }
    #[inline(always)]
    fn claim_is_zero_fill(&self) -> bool {
        true
    }
    #[inline(always)]
    fn try_claim_slice(&mut self, len: usize) -> Option<&mut [u8]> {
        let s = self.buf.len();
        let e = s.checked_add(len)?;
        self.buf.try_reserve(len).ok()?;
        self.buf.resize(e, 0);
        Some(&mut self.buf[s..e])
    }
    #[inline(always)]
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        self.buf.push(byte);
        Ok(())
    }
    #[inline(always)]
    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        self.buf.extend_from_slice(bytes);
        Ok(())
    }
    #[inline(always)]
    fn try_extend_zeros(&mut self, count: usize) -> Result<(), SinkOverflow> {
        let e = self.buf.len().checked_add(count).ok_or(SinkOverflow)?;
        self.buf.try_reserve(count).map_err(|_| SinkOverflow)?;
        self.buf.resize(e, 0);
        Ok(())
    }
}
pub(crate) struct StackOrVecSink<'a, const N: usize = 512> {
    stack: [u8; N],
    len: usize,
    spilled: bool,
    overflow: &'a mut std::vec::Vec<u8>,
}
impl<'a, const N: usize> StackOrVecSink<'a, N> {
    const RETAINED_CAP: usize = 4096;
    const MAX_RETAINED_CAP: usize = 64 * 1024;
    #[inline(always)]
    pub(crate) fn new(overflow: &'a mut std::vec::Vec<u8>) -> Self {
        Self { stack: [0u8; N], len: 0, spilled: false, overflow }
    }
    #[inline(always)]
    pub(crate) fn as_slice(&self) -> &[u8] {
        if !self.spilled {
            &self.stack[..self.len]
        } else {
            self.overflow.as_slice()
        }
    }
    #[cold]
    #[inline(never)]
    fn reset_overflow(buf: &mut std::vec::Vec<u8>) {
        buf.clear();
        if buf.capacity() > Self::MAX_RETAINED_CAP {
            buf.shrink_to(Self::RETAINED_CAP);
        }
    }
    #[inline(always)]
    pub(crate) fn finish_cleanup(self) {
        if self.spilled {
            Self::reset_overflow(self.overflow);
        }
    }
    #[cold]
    #[inline(never)]
    fn ensure_spilled(&mut self, extra: usize) {
        if !self.spilled {
            self.overflow.clear();
            let _ = self.overflow.try_reserve(self.len.saturating_add(extra).min(Self::MAX_RETAINED_CAP));
            self.overflow.extend_from_slice(&self.stack[..self.len]);
            self.spilled = true;
        }
    }
    #[cold]
    #[inline(never)]
    fn reserve_overflow(&mut self, additional: usize) {
        if self.spilled {
            let _ = self.overflow.try_reserve(additional.min(Self::MAX_RETAINED_CAP));
        }
    }
    #[cold]
    #[inline(never)]
    fn spill_push(&mut self, byte: u8) {
        self.ensure_spilled(1);
        self.overflow.push(byte);
    }
    #[cold]
    #[inline(never)]
    fn spill_extend(&mut self, bytes: &[u8]) {
        self.ensure_spilled(bytes.len());
        self.overflow.extend_from_slice(bytes);
    }
    #[cold]
    #[inline(never)]
    fn spill_zeros(&mut self, count: usize) -> Result<(), SinkOverflow> {
        self.ensure_spilled(count);
        let e = self.overflow.len().checked_add(count).ok_or(SinkOverflow)?;
        self.overflow.try_reserve(count).map_err(|_| SinkOverflow)?;
        self.overflow.resize(e, 0);
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn spill_claim(&mut self, len: usize) -> Option<&mut [u8]> {
        self.ensure_spilled(len);
        let s = self.overflow.len();
        let e = s.checked_add(len)?;
        self.overflow.try_reserve(len).ok()?;
        self.overflow.resize(e, 0);
        Some(&mut self.overflow[s..e])
    }
}
impl<const N: usize> ByteSink for StackOrVecSink<'_, N> {
    #[inline(always)]
    fn len(&self) -> usize {
        if !self.spilled {
            self.len
        } else {
            self.overflow.len()
        }
    }
    #[inline(always)]
    fn truncate(&mut self, len: usize) {
        if !self.spilled {
            self.len = self.len.min(len);
        } else {
            self.overflow.truncate(len);
        }
    }
    #[inline(always)]
    fn reserve(&mut self, additional: usize) {
        if self.spilled {
            self.reserve_overflow(additional);
        }
    }
    #[inline(always)]
    fn is_unbounded(&self) -> bool {
        true
    }
    #[inline(always)]
    fn claim_is_zero_fill(&self) -> bool {
        false
    }
    #[inline(always)]
    fn try_claim_slice(&mut self, len: usize) -> Option<&mut [u8]> {
        if !self.spilled && len <= N - self.len {
            let s = self.len;
            self.len = s + len;
            return Some(&mut self.stack[s..s + len]);
        }
        self.spill_claim(len)
    }
    #[inline(always)]
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        if !self.spilled && self.len < N {
            self.stack[self.len] = byte;
            self.len += 1;
            return Ok(());
        }
        self.spill_push(byte);
        Ok(())
    }
    #[inline(always)]
    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        if !self.spilled && bytes.len() <= N - self.len {
            self.stack[self.len..self.len + bytes.len()].copy_from_slice(bytes);
            self.len += bytes.len();
            return Ok(());
        }
        self.spill_extend(bytes);
        Ok(())
    }
    #[inline(always)]
    fn try_extend_zeros(&mut self, count: usize) -> Result<(), SinkOverflow> {
        if !self.spilled && count <= N - self.len {
            self.stack[self.len..self.len + count].fill(0);
            self.len += count;
            return Ok(());
        }
        self.spill_zeros(count)
    }
}
pub(crate) struct DirectWriteSink<'a, W> {
    inner: &'a mut W,
    written: usize,
    io_err: Option<io::Error>,
}
impl<'a, W: Write> DirectWriteSink<'a, W> {
    #[inline(always)]
    pub(crate) fn new(inner: &'a mut W) -> Self {
        Self { inner, written: 0, io_err: None }
    }
    #[inline(always)]
    pub(crate) fn take_io_err(&mut self) -> Option<io::Error> {
        self.io_err.take()
    }
}
impl<W: Write> ByteSink for DirectWriteSink<'_, W> {
    #[inline(always)]
    fn len(&self) -> usize {
        self.written
    }
    #[inline(always)]
    fn truncate(&mut self, _len: usize) {}
    #[inline]
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        self.try_extend_from_slice(&[byte])
    }
    #[inline]
    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        if let Err(e) = self.inner.write_all(bytes) {
            self.io_err = Some(e);
            return Err(SinkOverflow);
        }
        self.written += bytes.len();
        Ok(())
    }
}
#[doc = "Streaming `std::io::Read` and `std::io::BufRead` adapter over any [`BodyDecoder`] with zero-copy common path, trailer preservation, bounded framing spill, and pipelined-byte preservation."]
#[derive(Debug)]
pub struct BodyReader<R, P = BodyConfig, const BUF: usize = 4096> {
    inner: R,
    decoder: BodyDecoder<P>,
    buf: SpillBuf<BUF>,
    data_pos: usize,
    data_end: usize,
    eof: bool,
    trailers: std::vec::Vec<OwnedTrailer>,
}
impl<R, P: BodyPolicy, const BUF: usize> BodyReader<R, P, BUF> {
    #[doc = "Wraps `inner` and `decoder` in a streaming [`std::io::Read`] adapter."]
    #[inline]
    pub const fn new(inner: R, decoder: BodyDecoder<P>) -> Self {
        Self { inner, decoder, buf: SpillBuf::new(), data_pos: 0, data_end: 0, eof: false, trailers: std::vec::Vec::new() }
    }
    #[doc = "Wraps `inner` and `decoder` seeded with leftover `prefill` wire bytes (preserving exact pipelined byte order even when `prefill.len() > BUF`)."]
    #[inline]
    pub fn with_prefill(inner: R, decoder: BodyDecoder<P>, prefill: &[u8]) -> Self {
        Self { inner, decoder, buf: SpillBuf::with_prefill(prefill), data_pos: 0, data_end: 0, eof: false, trailers: std::vec::Vec::new() }
    }
    #[doc = "Returns a shared reference to the underlying inner reader."]
    #[inline(always)]
    pub const fn get_ref(&self) -> &R {
        &self.inner
    }
    #[doc = "Returns a mutable reference to the underlying inner reader."]
    #[inline(always)]
    pub const fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }
    #[doc = "Returns a shared reference to the underlying [`BodyDecoder`]."]
    #[inline(always)]
    pub const fn decoder(&self) -> &BodyDecoder<P> {
        &self.decoder
    }
    #[doc = "Returns a mutable reference to the underlying [`BodyDecoder`]."]
    #[inline(always)]
    pub const fn decoder_mut(&mut self) -> &mut BodyDecoder<P> {
        &mut self.decoder
    }
    #[doc = "Returns unconsumed pipelined wire bytes remaining in the internal buffer (for HTTP/1.1 keep-alive)."]
    #[inline(always)]
    pub fn buffered(&self) -> &[u8] {
        self.buf.buffered()
    }
    #[doc = "Alias for [`Self::buffered`], returning unconsumed pipelined wire bytes remaining for HTTP/1.1 keep-alive reuse."]
    #[inline(always)]
    pub fn remaining_wire(&self) -> &[u8] {
        self.buffered()
    }
    #[doc = "Returns decoded HTTP trailer `(name, value)` pairs captured during chunked body reading."]
    #[inline(always)]
    pub fn trailers(&self) -> &[OwnedTrailer] {
        &self.trailers
    }
    #[doc = "Takes and returns all decoded HTTP trailer `(name, value)` pairs captured so far."]
    #[inline]
    pub fn take_trailers(&mut self) -> std::vec::Vec<OwnedTrailer> {
        core::mem::take(&mut self.trailers)
    }
    #[doc = "Consumes the adapter and returns `(inner, decoder)`."]
    #[inline]
    pub fn into_inner(self) -> (R, BodyDecoder<P>) {
        (self.inner, self.decoder)
    }
    #[doc = "Consumes the adapter for HTTP/1.1 keep-alive reuse, returning `(inner, decoder, remaining_wire_bytes, captured_trailers)`."]
    #[inline]
    pub fn into_parts(self) -> (R, BodyDecoder<P>, std::vec::Vec<u8>, std::vec::Vec<OwnedTrailer>) {
        (self.inner, self.decoder, self.buf.into_remaining_vec(), self.trailers)
    }
    #[inline(always)]
    fn data_window(&self) -> &[u8] {
        self.buf.slice_range(self.data_pos, self.data_end)
    }
    #[inline(always)]
    fn clear_window(&mut self) {
        (self.data_pos, self.data_end) = (0, 0);
        self.buf.maybe_reset();
    }
    #[inline(always)]
    fn advance(&mut self, consumed: usize) {
        self.buf.advance(consumed, self.data_pos == self.data_end);
    }
    #[inline(always)]
    fn spill_cap(&self) -> usize {
        let cfg = self.decoder.config();
        cfg.trailer_limits().1.saturating_add(4).max(cfg.limits().1.saturating_add(32))
    }
}
impl<R: Read, P: BodyPolicy, const BUF: usize> BodyReader<R, P, BUF>
where
    P::Error: core::error::Error + Send + Sync + 'static,
{
    #[inline]
    fn finish_eof_io(&mut self) -> io::Result<()> {
        self.decoder.finish_eof().map_err(|e| to_io_err(ErrorKind::InvalidData, e))
    }
    fn refill(&mut self) -> io::Result<bool> {
        let cap = self.spill_cap();
        self.buf.refill_state(&mut self.inner, &mut self.eof, cap, |e| e, || io::Error::new(ErrorKind::InvalidData, "body framing buffer exhausted"))
    }
    #[inline]
    fn fill_window_with(&mut self, mut step_fn: impl for<'a> FnMut(&mut BodyDecoder<P>, &'a [u8], &mut std::vec::Vec<OwnedTrailer>) -> Result<Step<'a>, P::Error>) -> io::Result<bool> {
        loop {
            let (base_ptr, slice) = self.buf.base_and_slice();
            if !slice.is_empty() {
                match step_fn(&mut self.decoder, slice, &mut self.trailers).map_err(|e| to_io_err(ErrorKind::InvalidData, e))? {
                    Step::Data { data, consumed } => {
                        let off = data.as_ptr().addr() - base_ptr;
                        (self.data_pos, self.data_end) = (off, off + data.len());
                        self.advance(consumed);
                        return Ok(true);
                    }
                    Step::End { consumed, .. } => {
                        self.advance(consumed);
                        return Ok(false);
                    }
                    Step::Incomplete { consumed } => {
                        self.advance(consumed);
                        if self.buffered().is_empty() {
                            continue;
                        }
                    }
                }
            }
            if !self.refill()? {
                self.finish_eof_io()?;
                return Ok(false);
            }
        }
    }
    fn fill_window(&mut self) -> io::Result<bool> {
        if self.decoder.is_done() {
            return Ok(false);
        } else if self.decoder.is_chunked_kind() {
            return self.fill_window_with(|d, s, t| d.step_chunked_with_trailers(s, |tr| t.push((tr.name.to_vec(), tr.value.to_vec()))));
        }
        self.fill_window_non_chunked()
    }
    #[inline(never)]
    fn fill_window_non_chunked(&mut self) -> io::Result<bool> {
        self.fill_window_with(|d, s, _| d.step_non_chunked(s))
    }
    #[inline]
    fn coalesce_chunked(&mut self, mut rem_cap: usize, mut push: impl FnMut(&[u8])) -> io::Result<()> {
        while rem_cap > 0 && !self.decoder.is_done() && !self.buf.buffered().is_empty() {
            let (base_ptr, slice) = self.buf.base_and_slice();
            match self.decoder.step_chunked_with_trailers(slice, |tr| self.trailers.push((tr.name.to_vec(), tr.value.to_vec()))).map_err(|e| to_io_err(ErrorKind::InvalidData, e))? {
                Step::Data { data: more, consumed } => {
                    let (off, take) = (more.as_ptr().addr() - base_ptr, rem_cap.min(more.len()));
                    push(&more[..take]);
                    rem_cap -= take;
                    if take < more.len() {
                        (self.data_pos, self.data_end) = (off + take, off + more.len());
                        self.advance(consumed);
                        break;
                    }
                    self.advance(consumed);
                }
                Step::End { consumed, .. } | Step::Incomplete { consumed } => {
                    self.advance(consumed);
                    break;
                }
            }
        }
        Ok(())
    }
    /// Drains unread body bytes within `max_wire_bytes` for HTTP/1.1 keep-alive reuse, returning `Ok(true)` if the body
    /// finished cleanly (preserving pipelined bytes in [`Self::buffered`]) or `Ok(false)` on close-delimited, errored, or over-budget bodies.
    pub fn drain(&mut self, max_wire_bytes: usize) -> io::Result<bool> {
        self.clear_window();
        if self.decoder.is_done() {
            return Ok(true);
        } else if self.decoder.is_errored() || self.decoder.needs_eof() || (self.decoder.is_cl_kind() && self.decoder.remaining().unwrap_or(0) > max_wire_bytes as u64) {
            return Ok(false);
        }
        let mut rem = max_wire_bytes;
        loop {
            let slice = self.buf.buffered();
            if !slice.is_empty() {
                match self.decoder.drain(slice, rem).map_err(|e| to_io_err(ErrorKind::InvalidData, e))? {
                    DrainStep::Done { consumed } => {
                        self.advance(consumed);
                        return Ok(true);
                    }
                    DrainStep::LimitExceeded { consumed } => {
                        self.advance(consumed);
                        return Ok(false);
                    }
                    DrainStep::Incomplete { consumed } => {
                        self.advance(consumed);
                        rem -= consumed;
                        if rem == 0 {
                            return Ok(false);
                        }
                    }
                }
            }
            if rem == 0 {
                return Ok(false);
            }
            if !self.refill()? {
                self.finish_eof_io()?;
                return Ok(self.decoder.is_done());
            }
        }
    }
    fn read_cl_direct_into(&mut self, dst: &mut std::vec::Vec<u8>) -> io::Result<()> {
        let rem = self.decoder.remaining().unwrap_or(0);
        if rem == 0 {
            return Ok(());
        }
        dst.reserve(rem.min(256 * 1024) as usize);
        let mut unused = 0u64;
        self.read_direct_into::<false>(dst, rem, &mut unused).map_err(|e| match e {
            LimitedError::Inner(io_err) => io_err,
            LimitedError::LimitExceeded(lim) => to_io_err(ErrorKind::InvalidData, lim),
        })?;
        if self.decoder.is_done() {
            Ok(())
        } else {
            self.finish_eof_io()
        }
    }
    #[inline]
    fn read_direct_into<const CHECK: bool>(&mut self, dst: &mut std::vec::Vec<u8>, cap: u64, remaining: &mut u64) -> Result<usize, LimitedError<io::Error>> {
        let base = dst.len();
        let res = (&mut self.inner).take(cap).read_to_end(dst);
        let got = dst.len() - base;
        self.decoder.advance_direct(got);
        if CHECK {
            *remaining -= got as u64;
        }
        res.map_err(LimitedError::Inner)?;
        Ok(got)
    }
    #[inline]
    fn drain_buffered_into<const CHECK: bool, const CHUNKED: bool>(&mut self, dst: &mut std::vec::Vec<u8>, max_bytes: u64, remaining: &mut u64) -> Result<bool, LimitedError<io::Error>> {
        while !self.buf.is_empty() {
            let (base_ptr, slice) = self.buf.base_and_slice();
            let step = if CHUNKED { self.decoder.step_chunked_with_trailers(slice, |tr| self.trailers.push((tr.name.to_vec(), tr.value.to_vec()))) } else { self.decoder.step_non_chunked(slice) };
            match step.map_err(|e| LimitedError::Inner(to_io_err(ErrorKind::InvalidData, e)))? {
                Step::Data { data, consumed } => {
                    let n = data.len();
                    if CHECK && (n as u64) > *remaining {
                        let off = data.as_ptr().addr() - base_ptr;
                        (self.data_pos, self.data_end) = (off, off + n);
                        self.buf.advance(consumed, false);
                        return Err(LimitedError::LimitExceeded(LengthLimitError { limit: max_bytes }));
                    }
                    dst.extend_from_slice(data);
                    if CHECK {
                        *remaining -= n as u64;
                    }
                    self.buf.advance(consumed, true);
                }
                Step::End { consumed, .. } => {
                    self.buf.advance(consumed, true);
                    return Ok(true);
                }
                Step::Incomplete { consumed } => {
                    self.buf.advance(consumed, true);
                    if if CHUNKED { !self.buf.is_empty() } else { consumed == 0 } {
                        break;
                    }
                }
            }
        }
        Ok(false)
    }
    fn read_close_delim_direct_into<const CHECK: bool>(&mut self, dst: &mut std::vec::Vec<u8>, max_bytes: u64, mut remaining: u64) -> Result<(), LimitedError<io::Error>> {
        let dec_rem = self.decoder.direct_read_remaining_u64();
        let cap = if CHECK { dec_rem.min(remaining) } else { dec_rem };
        let got = self.read_direct_into::<CHECK>(dst, cap, &mut remaining)?;
        if (got as u64) == cap {
            let mut probe = [0u8; 1];
            let p = read_no_intr(&mut self.inner, &mut probe).map_err(LimitedError::Inner)?;
            if p > 0 {
                if self.decoder.direct_read_remaining_u64() == 0 {
                    let _ = self.decoder.step_non_chunked(&probe[..1]).map_err(|e| LimitedError::Inner(to_io_err(ErrorKind::InvalidData, e)))?;
                }
                if CHECK && remaining == 0 {
                    self.buf = SpillBuf::with_prefill(&probe[..1]);
                    return Err(LimitedError::LimitExceeded(LengthLimitError { limit: max_bytes }));
                }
            }
        }
        self.finish_eof_io().map_err(LimitedError::Inner)
    }
    fn read_chunked_into<const CHECK: bool>(&mut self, dst: &mut std::vec::Vec<u8>, max_bytes: u64, mut remaining: u64) -> Result<(), LimitedError<io::Error>> {
        let direct_threshold = (BUF.max(64) as u64).min(4096);
        loop {
            if self.drain_buffered_into::<CHECK, true>(dst, max_bytes, &mut remaining)? {
                return Ok(());
            }
            if self.buf.is_empty() {
                let direct = self.decoder.direct_read_remaining_u64();
                let cap = if CHECK { direct.min(remaining) } else { direct };
                if cap >= direct_threshold {
                    if cap >= 4096 {
                        dst.reserve(cap.min(256 * 1024) as usize);
                    }
                    let got = self.read_direct_into::<CHECK>(dst, cap, &mut remaining)?;
                    if (got as u64) < cap {
                        return self.finish_eof_io().map_err(LimitedError::Inner);
                    }
                    if CHECK && cap < direct {
                        let mut probe = [0u8; 1];
                        if read_no_intr(&mut self.inner, &mut probe).map_err(LimitedError::Inner)? == 0 {
                            return self.finish_eof_io().map_err(LimitedError::Inner);
                        }
                        self.buf = SpillBuf::with_prefill(&probe[..1]);
                        return Err(LimitedError::LimitExceeded(LengthLimitError { limit: max_bytes }));
                    }
                    continue;
                }
            }
            if !self.refill().map_err(LimitedError::Inner)? {
                return self.finish_eof_io().map_err(LimitedError::Inner);
            }
        }
    }
    fn read_into_bounded<const CHECK: bool>(&mut self, dst: &mut std::vec::Vec<u8>, max_bytes: u64) -> Result<(), LimitedError<io::Error>> {
        let mut remaining = max_bytes;
        macro_rules! push_chunk {
            ($chunk:expr) => {{
                let c: &[u8] = $chunk;
                let n = c.len();
                if CHECK && (n as u64) > remaining {
                    return Err(LimitedError::LimitExceeded(LengthLimitError { limit: max_bytes }));
                }
                dst.extend_from_slice(c);
                if CHECK {
                    remaining -= n as u64;
                }
                n
            }};
        }
        if self.data_pos < self.data_end {
            push_chunk!(self.data_window());
            self.clear_window();
        }
        if self.decoder.is_done() {
            return Ok(());
        }
        if self.decoder.is_cl_kind() {
            if let Some(exact) = self.size_hint().exact() {
                if CHECK && exact > max_bytes {
                    return Err(LimitedError::LimitExceeded(LengthLimitError { limit: max_bytes }));
                }
                dst.reserve(exact.min(256 * 1024) as usize);
            }
            if !self.buf.is_empty() {
                let n = {
                    let c = self.fill_buf().map_err(LimitedError::Inner)?;
                    if c.is_empty() {
                        0
                    } else {
                        push_chunk!(c)
                    }
                };
                if n > 0 {
                    self.consume(n);
                }
            }
            if self.buf.is_empty() {
                if CHECK && self.decoder.remaining().unwrap_or(0) > remaining {
                    return Err(LimitedError::LimitExceeded(LengthLimitError { limit: max_bytes }));
                }
                return self.read_cl_direct_into(dst).map_err(LimitedError::Inner);
            }
        } else if self.decoder.needs_eof() {
            if self.drain_buffered_into::<CHECK, false>(dst, max_bytes, &mut remaining)? {
                return Ok(());
            }
            if self.buf.is_empty() {
                return self.read_close_delim_direct_into::<CHECK>(dst, max_bytes, remaining);
            }
        } else if self.decoder.is_chunked_kind() {
            return self.read_chunked_into::<CHECK>(dst, max_bytes, remaining);
        }
        loop {
            let n = {
                let c = self.fill_buf().map_err(LimitedError::Inner)?;
                if c.is_empty() {
                    break;
                }
                push_chunk!(c)
            };
            self.consume(n);
        }
        Ok(())
    }
    #[doc = "Collects all remaining payload bytes and validated trailers into a [`CollectedBody`], enforcing a hard `max_bytes` limit while preserving pipelined bytes in [`Self::buffered`]."]
    pub fn collect_bounded(&mut self, max_bytes: u64) -> Result<CollectedBody, LimitedError<io::Error>> {
        let hint = self.size_hint();
        if hint.lower > max_bytes {
            return Err(LimitedError::LimitExceeded(LengthLimitError { limit: max_bytes }));
        }
        let mut out = CollectedBody { body: std::vec::Vec::new(), trailers: std::vec::Vec::new() };
        self.read_into_bounded::<true>(&mut out.body, max_bytes)?;
        if !self.trailers.is_empty() {
            out.trailers = self.take_trailers();
        }
        Ok(out)
    }
}
impl<R: Read, P: BodyPolicy, const BUF: usize> BodyReader<R, P, BUF>
where
    P::Error: core::error::Error + Send + Sync + 'static,
{
    #[inline]
    fn prepare_read_or_direct(&mut self, cap: usize, direct_read: impl FnOnce(&mut R, usize) -> io::Result<usize>) -> io::Result<Option<usize>> {
        if self.data_pos != self.data_end {
            return Ok(None);
        }
        if self.decoder.is_done() {
            return Ok(Some(0));
        }
        if self.buf.is_empty() {
            let direct = self.decoder.direct_read_limit();
            if direct > 0 && (cap >= BUF || direct <= cap) {
                let n = direct_read(&mut self.inner, direct)?;
                if n == 0 {
                    self.finish_eof_io()?;
                    return Ok(Some(0));
                }
                self.decoder.advance_direct(n);
                return Ok(Some(n));
            }
        }
        Ok((!self.fill_window()?).then_some(0))
    }
    #[inline(always)]
    fn finish_window_read(&mut self, cap: usize, mut copy: impl FnMut(&[u8]) -> usize) -> io::Result<usize> {
        let mut written = copy(self.data_window());
        self.data_pos += written;
        if self.data_pos == self.data_end {
            self.clear_window();
            if written < cap && self.decoder.is_chunked_kind() && !self.decoder.is_done() && !self.buf.buffered().is_empty() {
                self.coalesce_chunked(cap - written, |more| {
                    written += copy(more);
                })?;
            }
        }
        Ok(written)
    }
}
impl<R: Read, P: BodyPolicy, const BUF: usize> Read for BodyReader<R, P, BUF>
where
    P::Error: core::error::Error + Send + Sync + 'static,
{
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let cap = out.len();
        if let Some(n) = self.prepare_read_or_direct(cap, |inner, direct| read_no_intr(inner, &mut out[..cap.min(direct)]))? {
            return Ok(n);
        }
        let mut pos = 0usize;
        self.finish_window_read(cap, |src| {
            let n = src.len().min(cap - pos);
            out[pos..pos + n].copy_from_slice(&src[..n]);
            pos += n;
            n
        })
    }
    fn read_vectored(&mut self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        let mut total_cap = 0usize;
        let mut first_non_empty = None;
        for (idx, b) in bufs.iter().enumerate() {
            if !b.is_empty() {
                first_non_empty.get_or_insert(idx);
                total_cap = total_cap.saturating_add(b.len());
            }
        }
        let Some(first_idx) = first_non_empty else {
            return Ok(0);
        };
        if let Some(n) = self.prepare_read_or_direct(total_cap, |inner, direct| {
            if total_cap <= direct {
                read_vectored_no_intr(inner, &mut bufs[first_idx..])
            } else if bufs[first_idx].len() >= direct {
                read_no_intr(inner, &mut bufs[first_idx][..direct])
            } else {
                let (mut fit_len, mut fit_end) = (0usize, first_idx);
                while fit_end < bufs.len() && fit_len.saturating_add(bufs[fit_end].len()) <= direct {
                    fit_len += bufs[fit_end].len();
                    fit_end += 1;
                }
                let rem = direct - fit_len;
                if rem > 0 && fit_end < bufs.len() && fit_end - first_idx < 16 {
                    let (full, tail) = bufs[first_idx..].split_at_mut(fit_end - first_idx);
                    let (mut iov, mut cnt) = (core::array::from_fn::<_, 16, _>(|_| IoSliceMut::new(&mut [])), 0usize);
                    for b in full.iter_mut().filter(|b| !b.is_empty()) {
                        (iov[cnt], cnt) = (IoSliceMut::new(b), cnt + 1);
                    }
                    iov[cnt] = IoSliceMut::new(&mut tail[0][..rem]);
                    read_vectored_no_intr(inner, &mut iov[..cnt + 1])
                } else {
                    read_vectored_no_intr(inner, &mut bufs[first_idx..fit_end])
                }
            }
        })? {
            return Ok(n);
        }
        let (mut buf_idx, mut buf_off) = (first_idx, 0usize);
        self.finish_window_read(total_cap, |src| copy_into_io_slices(src, bufs, &mut buf_idx, &mut buf_off))
    }
    fn read_to_end(&mut self, buf: &mut std::vec::Vec<u8>) -> io::Result<usize> {
        let start = buf.len();
        match self.read_into_bounded::<false>(buf, u64::MAX) {
            Ok(()) | Err(LimitedError::LimitExceeded(_)) => Ok(buf.len() - start),
            Err(LimitedError::Inner(e)) => Err(e),
        }
    }
}
impl<R: Read, P: BodyPolicy, const BUF: usize> BufRead for BodyReader<R, P, BUF>
where
    P::Error: core::error::Error + Send + Sync + 'static,
{
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.data_pos == self.data_end && !self.fill_window()? {
            return Ok(&[]);
        }
        Ok(self.data_window())
    }
    #[inline]
    fn consume(&mut self, amt: usize) {
        self.data_pos = self.data_pos.saturating_add(amt).min(self.data_end);
        if self.data_pos == self.data_end {
            self.clear_window();
        }
    }
}
impl<R: Read, P: BodyPolicy, const BUF: usize> Body for BodyReader<R, P, BUF>
where
    P::Error: core::error::Error + Send + Sync + 'static,
{
    type Data = std::vec::Vec<u8>;
    type Trailers = std::vec::Vec<OwnedTrailer>;
    type Error = io::Error;
    fn next_frame(&mut self) -> io::Result<Option<BodyFrame<Self::Data, Self::Trailers>>> {
        if self.data_pos == self.data_end && self.buf.is_empty() {
            if self.decoder.is_done() {
                return Ok((!self.trailers.is_empty()).then(|| BodyFrame::Trailers(self.take_trailers())));
            }
            let direct = self.decoder.direct_read_limit();
            let want = BUF.max(1);
            if direct >= want {
                let mut data = std::vec![0u8; want];
                let n = read_no_intr(&mut self.inner, &mut data)?;
                if n == 0 {
                    self.finish_eof_io()?;
                    return Ok((!self.trailers.is_empty()).then(|| BodyFrame::Trailers(self.take_trailers())));
                }
                self.decoder.advance_direct(n);
                data.truncate(n);
                return Ok(Some(BodyFrame::Data(data)));
            }
        }
        let chunk_len = {
            let chunk = self.fill_buf()?;
            if chunk.is_empty() {
                return Ok((!self.trailers.is_empty()).then(|| BodyFrame::Trailers(self.take_trailers())));
            }
            chunk.len()
        };
        let can_coalesce = self.decoder.is_chunked_kind() && chunk_len < BUF && !self.decoder.is_done() && !self.buf.buffered().is_empty();
        let mut data = std::vec::Vec::with_capacity(if can_coalesce { BUF.min(chunk_len.saturating_add(self.buf.buffered().len())) } else { chunk_len });
        data.extend_from_slice(self.data_window());
        self.consume(chunk_len);
        if can_coalesce {
            self.coalesce_chunked(BUF - data.len(), |more| data.extend_from_slice(more))?;
        }
        Ok(Some(BodyFrame::Data(data)))
    }
    #[inline]
    fn is_end_stream(&self) -> bool {
        self.decoder.is_done() && self.data_pos == self.data_end && self.trailers.is_empty()
    }
    #[inline]
    fn size_hint(&self) -> SizeHint {
        let (b, h) = ((self.data_end - self.data_pos) as u64, self.decoder.size_hint());
        SizeHint::new(h.lower.saturating_add(b), h.upper.map(|u| u.saturating_add(b)))
    }
}
#[doc = "Streaming `std::io::Write` adapter over any [`BodyEncoder`] using zero-copy vectored chunk framing."]
#[derive(Debug)]
pub struct BodyWriter<W, P = ()> {
    inner: W,
    encoder: BodyEncoder<P>,
}
impl<W, P: EncodePolicy> BodyWriter<W, P> {
    #[doc = "Wraps `inner` and `encoder` in a streaming [`std::io::Write`] adapter."]
    #[inline(always)]
    pub const fn new(inner: W, encoder: BodyEncoder<P>) -> Self {
        Self { inner, encoder }
    }
    #[doc = "Consumes the adapter and returns `(inner, encoder)`."]
    #[inline(always)]
    pub fn into_inner(self) -> (W, BodyEncoder<P>) {
        (self.inner, self.encoder)
    }
    #[doc = "Returns a shared reference to the underlying inner writer."]
    #[inline(always)]
    pub const fn get_ref(&self) -> &W {
        &self.inner
    }
    #[doc = "Returns a mutable reference to the underlying inner writer."]
    #[inline(always)]
    pub const fn get_mut(&mut self) -> &mut W {
        &mut self.inner
    }
    #[doc = "Returns a shared reference to the underlying [`BodyEncoder`]."]
    #[inline(always)]
    pub const fn encoder(&self) -> &BodyEncoder<P> {
        &self.encoder
    }
    #[doc = "Returns a mutable reference to the underlying [`BodyEncoder`]."]
    #[inline(always)]
    pub const fn encoder_mut(&mut self) -> &mut BodyEncoder<P> {
        &mut self.encoder
    }
}
impl<W: Write, P: EncodePolicy> BodyWriter<W, P> {
    #[doc = "Finalizes the outbound HTTP body (emitting `0\\r\\n\\r\\n` when chunked or verifying `Content-Length`) and returns `inner`."]
    pub fn finish(mut self) -> io::Result<W> {
        let mut end = [0u8; 8];
        let n = self.encoder.finish(&mut SliceSink::new(&mut end)).map_err(|e| to_io_err(ErrorKind::InvalidInput, e))?;
        if n > 0 {
            self.inner.write_all(&end[..n])?;
        }
        Ok(self.inner)
    }
    #[doc = "Finalizes a chunked body with validated trailers atomically and returns `inner`."]
    pub fn finish_with_trailers<'a>(mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> io::Result<W> {
        let mut iter = trailers.into_iter();
        let Some(first) = iter.next() else {
            return self.finish();
        };
        let mut stack: [(&'a [u8], &'a [u8]); 8] = [(b"", b""); 8];
        stack[0] = first;
        let mut stack_len = 1usize;
        let mut extra: Option<std::vec::Vec<(&'a [u8], &'a [u8])>> = None;
        for pair in iter {
            if let Some(vec) = &mut extra {
                vec.push(pair);
            } else if stack_len < stack.len() {
                stack[stack_len] = pair;
                stack_len += 1;
            } else {
                let mut vec = std::vec::Vec::with_capacity(16);
                vec.extend_from_slice(&stack);
                vec.push(pair);
                extra = Some(vec);
            }
        }
        let list: &[(&'a [u8], &'a [u8])] = match &extra {
            Some(vec) => vec.as_slice(),
            None => &stack[..stack_len],
        };
        let wire_len = self.encoder.validate_and_finish_trailers(list).map_err(|e| to_io_err(ErrorKind::InvalidInput, e))?;
        if wire_len <= 512 {
            let (mut batch, mut pos) = ([0u8; 512], 3usize);
            batch[..3].copy_from_slice(b"0\r\n");
            for &(name, value) in list {
                for s in [name, b": ", value, b"\r\n"] {
                    batch[pos..pos + s.len()].copy_from_slice(s);
                    pos += s.len();
                }
            }
            batch[pos..pos + 2].copy_from_slice(b"\r\n");
            self.inner.write_all(&batch[..pos + 2])?;
            return Ok(self.inner);
        }
        let (mut iov, mut cnt) = ([IoSlice::new(b""); 32], 1usize);
        iov[0] = IoSlice::new(b"0\r\n");
        for &(name, value) in list {
            if cnt + 4 > iov.len() {
                write_all_io_slices(&mut self.inner, &iov[..cnt])?;
                cnt = 0;
            }
            (iov[cnt], iov[cnt + 1], iov[cnt + 2], iov[cnt + 3], cnt) = (IoSlice::new(name), IoSlice::new(b": "), IoSlice::new(value), IoSlice::new(b"\r\n"), cnt + 4);
        }
        if cnt == iov.len() {
            write_all_io_slices(&mut self.inner, &iov)?;
            cnt = 0;
        }
        iov[cnt] = IoSlice::new(b"\r\n");
        write_all_io_slices(&mut self.inner, &iov[..cnt + 1])?;
        Ok(self.inner)
    }
    #[inline]
    fn write_vectored_frame(&mut self, frame: crate::VectoredChunk<'_>) -> io::Result<()> {
        write_all_io_slices(&mut self.inner, &frame.io_slices())
    }
    #[inline]
    fn write_small_chunk_stack<const N: usize>(&mut self, buf: &[u8], is_final: bool) -> io::Result<()> {
        let mut tmp = [0u8; N];
        let n = self.encoder.write_small_chunk(buf, is_final, &mut tmp).map_err(|e| to_io_err(ErrorKind::InvalidInput, e))?;
        self.inner.write_all(&tmp[..n])
    }
    #[inline]
    fn write_chunked_buf(&mut self, buf: &[u8], is_final: bool) -> io::Result<()> {
        if buf.len() <= 116 {
            return self.write_small_chunk_stack::<128>(buf, is_final);
        } else if buf.len() <= 500 {
            return self.write_small_chunk_stack::<512>(buf, is_final);
        }
        let frame = (if is_final { self.encoder.frame_final_chunk(buf) } else { self.encoder.frame_chunk(buf) }).map_err(|e| to_io_err(ErrorKind::InvalidInput, e))?;
        self.write_vectored_frame(frame)
    }
    #[doc = "Streams all data frames from `body` in O(1) extra memory, writes any yielded trailers atomically with the active policy (or finishes cleanly if none), and returns `inner`."]
    pub fn write_body<B: Body>(mut self, mut body: B) -> io::Result<W>
    where
        B::Trailers: IntoCollectedTrailers,
        B::Error: core::error::Error + Send + Sync + 'static,
    {
        let mut trailers = std::vec::Vec::new();
        while let Some(frame) = body.next_frame().map_err(body_err_to_io)? {
            match frame {
                BodyFrame::Data(d) => {
                    let bytes = d.as_ref();
                    if trailers.is_empty() && body.is_end_stream() && self.encoder.is_chunked() {
                        self.write_chunked_buf(bytes, true)?;
                        return Ok(self.inner);
                    }
                    self.write_all(bytes)?;
                }
                BodyFrame::Trailers(t) => t.extend_trailers(&mut trailers),
            }
        }
        if trailers.is_empty() {
            self.finish()
        } else {
            self.finish_with_trailers(trailers.iter().map(|(k, v)| (k.as_slice(), v.as_slice())))
        }
    }
}
impl<W: Write, P: EncodePolicy> Write for BodyWriter<W, P> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.encoder.is_chunked() {
            self.encoder.check_raw_write(buf.len()).map_err(|e| to_io_err(ErrorKind::InvalidInput, e))?;
            self.inner.write_all(buf)?;
            self.encoder.account_raw_write(buf.len());
            return Ok(buf.len());
        }
        self.write_chunked_buf(buf, false)?;
        Ok(buf.len())
    }
    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let mut total_len = 0usize;
        for b in bufs {
            if !b.is_empty() {
                total_len = total_len.checked_add(b.len()).ok_or_else(|| to_io_err(ErrorKind::InvalidInput, crate::EncodeError::SinkOverflow))?;
            }
        }
        if total_len == 0 {
            return Ok(0);
        }
        if !self.encoder.is_chunked() {
            self.encoder.check_raw_write(total_len).map_err(|e| to_io_err(ErrorKind::InvalidInput, e))?;
            write_all_io_slices(&mut self.inner, bufs)?;
            self.encoder.account_raw_write(total_len);
            return Ok(total_len);
        }
        let (hdr, hdr_start, _wire_len) = self.encoder.begin_vectored_chunk(total_len).map_err(|e| to_io_err(ErrorKind::InvalidInput, e))?;
        let hdr_slice = &hdr[usize::from(hdr_start)..];
        #[inline(always)]
        fn write_chunked_stack<const N: usize, W: Write>(w: &mut W, hdr_slice: &[u8], bufs: &[IoSlice<'_>]) -> io::Result<()> {
            let mut tmp = [0u8; N];
            let mut pos = hdr_slice.len();
            tmp[..pos].copy_from_slice(hdr_slice);
            for b in bufs {
                if !b.is_empty() {
                    tmp[pos..pos + b.len()].copy_from_slice(b);
                    pos += b.len();
                }
            }
            tmp[pos] = b'\r';
            tmp[pos + 1] = b'\n';
            w.write_all(&tmp[..pos + 2])
        }
        if total_len <= 116 {
            write_chunked_stack::<128, _>(&mut self.inner, hdr_slice, bufs)?;
            return Ok(total_len);
        } else if total_len <= 500 {
            write_chunked_stack::<512, _>(&mut self.inner, hdr_slice, bufs)?;
            return Ok(total_len);
        }
        let mut iov = [IoSlice::new(b""); 32];
        iov[0] = IoSlice::new(hdr_slice);
        let mut cnt = 1usize;
        for s in bufs.iter().map(|b| &**b).filter(|s| !s.is_empty()).chain(core::iter::once(b"\r\n".as_slice())) {
            if cnt == iov.len() {
                write_all_io_slices(&mut self.inner, &iov)?;
                cnt = 0;
            }
            iov[cnt] = IoSlice::new(s);
            cnt += 1;
        }
        write_all_io_slices(&mut self.inner, &iov[..cnt])?;
        Ok(total_len)
    }
    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
#[doc = "Streaming [`Body`] adapter wrapping any [`std::io::Read`] with bounded `BUF`-byte chunk reads and optional exact [`SizeHint`]."]
#[derive(Debug)]
pub struct ReadBody<R, const BUF: usize = 8192> {
    inner: R,
    remaining: Option<u64>,
    next_want: usize,
    eof: bool,
    latched_err: u8,
}
impl<R, const BUF: usize> ReadBody<R, BUF> {
    const ERR_NONE: u8 = 0;
    const ERR_TRAILING: u8 = 1;
    const ERR_INCOMPLETE: u8 = 2;

    #[doc = "Wraps `inner` into a streaming [`Body`] with unbounded [`SizeHint`]."]
    #[inline(always)]
    pub const fn new(inner: R) -> Self {
        Self { inner, remaining: None, next_want: 0, eof: false, latched_err: Self::ERR_NONE }
    }
    #[doc = "Wraps `inner` into a streaming [`Body`] enforcing an exact `len`-byte payload with an exact [`SizeHint`] (returning an error on premature EOF or excess trailing bytes)."]
    #[inline(always)]
    pub const fn with_exact_len(inner: R, len: u64) -> Self {
        Self { inner, remaining: Some(len), next_want: 0, eof: false, latched_err: Self::ERR_NONE }
    }
    impl_inner_accessors!(R);
    #[cold]
    #[inline(never)]
    fn latched_io_error(&self) -> io::Error {
        if self.latched_err == Self::ERR_TRAILING {
            to_io_err(ErrorKind::InvalidData, crate::BodyError::BodyTooLarge)
        } else {
            to_io_err(ErrorKind::UnexpectedEof, crate::BodyError::Incomplete)
        }
    }
}
impl<R: Read, const BUF: usize> Body for ReadBody<R, BUF> {
    type Data = std::vec::Vec<u8>;
    type Trailers = ();
    type Error = io::Error;
    fn next_frame(&mut self) -> io::Result<Option<BodyFrame<Self::Data, Self::Trailers>>> {
        if self.latched_err != Self::ERR_NONE {
            return Err(self.latched_io_error());
        }
        if self.eof {
            return Ok(None);
        }
        let max_read = match self.remaining {
            Some(0) => {
                let mut p = [0u8; 1];
                let n = read_no_intr(&mut self.inner, &mut p)?;
                self.eof = true;
                if n > 0 {
                    self.latched_err = Self::ERR_TRAILING;
                    return Err(self.latched_io_error());
                }
                return Ok(None);
            }
            Some(rem) => rem.min(BUF.max(1) as u64) as usize,
            None => BUF.max(1),
        };
        let want = if self.remaining.is_some() {
            max_read
        } else if self.next_want == 0 {
            max_read.min(512)
        } else {
            self.next_want.min(max_read)
        };
        let mut out = std::vec![0u8; want];
        let n = read_no_intr(&mut self.inner, &mut out)?;
        if n == 0 {
            self.eof = true;
            if let Some(rem) = self.remaining {
                self.remaining = Some(0);
                if rem > 0 {
                    self.latched_err = Self::ERR_INCOMPLETE;
                    return Err(self.latched_io_error());
                }
            }
            return Ok(None);
        }
        if let Some(rem) = &mut self.remaining {
            *rem = rem.saturating_sub(n as u64);
        } else if n == want && want < max_read {
            self.next_want = want.saturating_mul(4).min(max_read);
        }
        out.truncate(n);
        Ok(Some(BodyFrame::Data(out)))
    }
    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        self.eof
    }
    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        if self.eof {
            SizeHint::with_exact(0)
        } else if let Some(rem) = self.remaining {
            SizeHint::with_exact(rem)
        } else {
            SizeHint::default()
        }
    }
}
#[doc = "Streaming [`std::io::Read`] and [`std::io::BufRead`] adapter over any [`Body`] in O(1) extra memory, capturing trailers for post-EOF inspection."]
#[derive(Debug)]
pub struct BodyStreamReader<B: Body> {
    inner: B,
    chunk: Option<B::Data>,
    pos: usize,
    eof: bool,
    trailers: std::vec::Vec<OwnedTrailer>,
}
impl<B: Body> BodyStreamReader<B> {
    #[doc = "Wraps `inner` into a streaming [`std::io::Read`] / [`std::io::BufRead`] consumer."]
    #[inline(always)]
    pub const fn new(inner: B) -> Self {
        Self { inner, chunk: None, pos: 0, eof: false, trailers: std::vec::Vec::new() }
    }
    impl_inner_accessors!(B);
    #[doc = "Returns HTTP trailer `(name, value)` pairs captured during streaming."]
    #[inline(always)]
    pub fn trailers(&self) -> &[OwnedTrailer] {
        &self.trailers
    }
    #[doc = "Takes and returns all HTTP trailer `(name, value)` pairs captured so far."]
    #[inline]
    pub fn take_trailers(&mut self) -> std::vec::Vec<OwnedTrailer> {
        core::mem::take(&mut self.trailers)
    }
}
impl<B: Body> BufRead for BodyStreamReader<B>
where
    B::Trailers: IntoCollectedTrailers,
    B::Error: core::error::Error + Send + Sync + 'static,
{
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.chunk.as_ref().is_some_and(|d| self.pos >= d.as_ref().len()) {
            (self.chunk, self.pos) = (None, 0);
        }
        while self.chunk.is_none() && !self.eof {
            match self.inner.next_frame().map_err(body_err_to_io)? {
                Some(BodyFrame::Data(d)) => {
                    if !d.as_ref().is_empty() {
                        (self.chunk, self.pos) = (Some(d), 0);
                    }
                }
                Some(BodyFrame::Trailers(t)) => t.extend_trailers(&mut self.trailers),
                None => self.eof = true,
            }
        }
        Ok(self.chunk.as_ref().map_or(&[], |d| &d.as_ref()[self.pos..]))
    }
    #[inline]
    fn consume(&mut self, amt: usize) {
        if let Some(ref data) = self.chunk {
            let len = data.as_ref().len();
            self.pos = self.pos.saturating_add(amt).min(len);
            if self.pos >= len {
                (self.chunk, self.pos) = (None, 0);
            }
        }
    }
}
impl<B: Body> Read for BodyStreamReader<B>
where
    B::Trailers: IntoCollectedTrailers,
    B::Error: core::error::Error + Send + Sync + 'static,
{
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let buf = self.fill_buf()?;
        if buf.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(out.len());
        out[..n].copy_from_slice(&buf[..n]);
        self.consume(n);
        Ok(n)
    }
    fn read_vectored(&mut self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        let Some(first_idx) = bufs.iter().position(|b| !b.is_empty()) else {
            return Ok(0);
        };
        let buf = self.fill_buf()?;
        if buf.is_empty() {
            return Ok(0);
        }
        let (mut idx, mut off) = (first_idx, 0usize);
        let n = copy_into_io_slices(buf, bufs, &mut idx, &mut off);
        self.consume(n);
        Ok(n)
    }
    fn read_to_end(&mut self, buf: &mut std::vec::Vec<u8>) -> io::Result<usize> {
        let (start, mut reserved) = (buf.len(), false);
        let mut push_slice = |s: &[u8], hint_lower: u64| {
            if !s.is_empty() {
                if !reserved {
                    buf.reserve((s.len() as u64).saturating_add(hint_lower).min(64 * 1024) as usize);
                    reserved = true;
                }
                buf.extend_from_slice(s);
            }
        };
        if let Some(chunk) = self.chunk.take() {
            let s = chunk.as_ref();
            if self.pos < s.len() {
                push_slice(&s[self.pos..], self.inner.size_hint().lower);
            }
            self.pos = 0;
        }
        while !self.eof {
            match self.inner.next_frame().map_err(body_err_to_io)? {
                Some(BodyFrame::Data(d)) => push_slice(d.as_ref(), self.inner.size_hint().lower),
                Some(BodyFrame::Trailers(t)) => t.extend_trailers(&mut self.trailers),
                None => self.eof = true,
            }
        }
        Ok(buf.len() - start)
    }
}
#[inline]
fn map_try_send<T>(r: Result<(), TrySendError<T>>) -> Result<(), TrySendError<()>> {
    r.map_err(|e| match e {
        TrySendError::Full(_) => TrySendError::Full(()),
        TrySendError::Disconnected(_) => TrySendError::Disconnected(()),
    })
}
#[doc = "Bounded push-based producer handle paired with a [`Channel`] body."]
#[derive(Debug)]
pub struct Sender<D = std::vec::Vec<u8>, T = std::vec::Vec<OwnedTrailer>, E = io::Error> {
    tx: mpsc::SyncSender<Result<BodyFrame<D, T>, E>>,
}
impl<D, T, E> Clone for Sender<D, T, E> {
    #[inline]
    fn clone(&self) -> Self {
        Self { tx: self.tx.clone() }
    }
}
impl<D, T, E> Sender<D, T, E> {
    #[doc = "Sends a data frame into the bounded channel, blocking when the channel buffer is full."]
    #[inline]
    pub fn send_data(&self, data: D) -> Result<(), SendError<()>> {
        self.tx.send(Ok(BodyFrame::Data(data))).map_err(|_| SendError(()))
    }
    #[doc = "Attempts to send a data frame without blocking, returning `TrySendError::Full(())` under backpressure."]
    #[inline]
    pub fn try_send_data(&self, data: D) -> Result<(), TrySendError<()>> {
        map_try_send(self.tx.try_send(Ok(BodyFrame::Data(data))))
    }
    #[doc = "Sends a trailer frame into the bounded channel, blocking when the channel buffer is full."]
    #[inline]
    pub fn send_trailers(&self, trailers: T) -> Result<(), SendError<()>> {
        self.tx.send(Ok(BodyFrame::Trailers(trailers))).map_err(|_| SendError(()))
    }
    #[doc = "Attempts to send a trailer frame without blocking, returning `TrySendError::Full(())` under backpressure."]
    #[inline]
    pub fn try_send_trailers(&self, trailers: T) -> Result<(), TrySendError<()>> {
        map_try_send(self.tx.try_send(Ok(BodyFrame::Trailers(trailers))))
    }
    #[doc = "Aborts the stream with `err` in order after previously queued frames and drops this sender."]
    #[inline]
    pub fn abort(self, err: E) -> Result<(), SendError<()>> {
        self.tx.send(Err(err)).map_err(|_| SendError(()))
    }
}
#[doc = "Bounded push-based streaming [`Body`] backed by [`std::sync::mpsc::sync_channel`]."]
#[derive(Debug)]
pub struct Channel<D = std::vec::Vec<u8>, T = std::vec::Vec<OwnedTrailer>, E = io::Error> {
    rx: mpsc::Receiver<Result<BodyFrame<D, T>, E>>,
    closed: bool,
}
impl<D, T, E> Channel<D, T, E> {
    #[doc = "Creates a bounded `(Sender, Channel)` pair buffering at most `bound` in-flight frames."]
    #[inline]
    pub fn new(bound: usize) -> (Sender<D, T, E>, Self) {
        let (tx, rx) = mpsc::sync_channel(bound);
        (Sender { tx }, Self { rx, closed: false })
    }
}
impl<D: AsRef<[u8]>, T, E> Body for Channel<D, T, E> {
    type Data = D;
    type Trailers = T;
    type Error = E;
    fn next_frame(&mut self) -> Result<Option<BodyFrame<D, T>>, E> {
        if self.closed {
            return Ok(None);
        }
        match self.rx.recv() {
            Ok(Ok(f)) => Ok(Some(f)),
            Ok(Err(e)) => {
                self.closed = true;
                Err(e)
            }
            Err(_) => {
                self.closed = true;
                Ok(None)
            }
        }
    }
    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        self.closed
    }
    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        if self.closed {
            SizeHint::with_exact(0)
        } else {
            SizeHint::default()
        }
    }
}
