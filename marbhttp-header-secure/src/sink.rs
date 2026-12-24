//! Zero-cost byte output sink abstractions (`ByteSink`, `SliceSink`, `SinkOverflow`, `write_atomic`).

use crate::codec;

/// Error returned when a fixed-capacity [`ByteSink`] cannot accommodate more bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SinkOverflow;

impl core::fmt::Display for SinkOverflow {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("destination byte sink overflow")
    }
}

impl core::error::Error for SinkOverflow {}

/// Zero-cost byte output sink supporting both stack slices ([`SliceSink`]) and growable buffers (`Vec<u8>`).
pub trait ByteSink {
    /// Appends a single byte, returning [`SinkOverflow`] if capacity is exhausted.
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow>;
    /// Appends all bytes from `bytes`, returning [`SinkOverflow`] if capacity is exhausted.
    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow>;
    /// Returns the number of bytes currently written to this sink.
    fn len(&self) -> usize;
    /// Truncates the sink to `len` bytes if `len < self.len()`.
    fn truncate(&mut self, len: usize);

    /// Returns `true` when zero bytes have been written.
    #[inline(always)]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Hints that `additional` more bytes may be written (no-op for fixed-capacity sinks).
    #[inline(always)]
    fn reserve(&mut self, _additional: usize) {}

    /// Claims a contiguous writable slice of `len` bytes at the end of the sink, advancing `self.len()`, or returns `None` if unsupported or out of capacity.
    #[inline(always)]
    fn try_claim_slice(&mut self, _len: usize) -> Option<&mut [u8]> {
        None
    }

    /// Returns `true` when the sink prefers `reserve` + `try_extend_from_slice` over `try_claim_slice` (e.g. growable buffers avoiding zero-fill).
    #[doc(hidden)]
    #[inline(always)]
    fn prefers_extend(&self) -> bool {
        false
    }

    /// Appends `count` zero bytes, returning [`SinkOverflow`] if capacity is exhausted.
    #[inline(always)]
    fn try_extend_zeros(&mut self, count: usize) -> Result<(), SinkOverflow> {
        for _ in 0..count {
            self.try_push(0)?;
        }
        Ok(())
    }

    /// Alias for [`Self::try_push`].
    #[inline(always)]
    fn push_byte(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        self.try_push(byte)
    }

    /// Alias for [`Self::try_extend_from_slice`].
    #[inline(always)]
    fn push_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        self.try_extend_from_slice(bytes)
    }
}

/// Fixed-capacity stack-buffer [`ByteSink`] cursor writing into a caller-supplied `&mut [u8]`.
#[derive(Debug)]
pub struct SliceSink<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> SliceSink<'a> {
    /// Wraps `buf` as an empty [`SliceSink`].
    #[inline(always)]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Returns the written prefix of the backing buffer.
    #[inline(always)]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.pos]
    }

    /// Consumes the sink and returns the written prefix with lifetime `'a`.
    #[inline(always)]
    pub fn into_written(self) -> &'a [u8] {
        &self.buf[..self.pos]
    }

    /// Returns the remaining writable capacity in bytes.
    #[inline(always)]
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Resets the write cursor to zero.
    #[inline(always)]
    pub fn clear(&mut self) {
        self.pos = 0;
    }
}

impl ByteSink for SliceSink<'_> {
    #[inline(always)]
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        if self.pos >= self.buf.len() {
            return Err(SinkOverflow);
        }
        self.buf[self.pos] = byte;
        self.pos += 1;
        Ok(())
    }

    #[inline(always)]
    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        let end = self.pos.checked_add(bytes.len()).filter(|&e| e <= self.buf.len()).ok_or(SinkOverflow)?;
        codec::copy_short_inline(&mut self.buf[self.pos..end], bytes);
        self.pos = end;
        Ok(())
    }

    #[inline(always)]
    fn try_extend_zeros(&mut self, count: usize) -> Result<(), SinkOverflow> {
        let end = self.pos.checked_add(count).filter(|&e| e <= self.buf.len()).ok_or(SinkOverflow)?;
        self.buf[self.pos..end].fill(0);
        self.pos = end;
        Ok(())
    }

    #[inline(always)]
    fn try_claim_slice(&mut self, len: usize) -> Option<&mut [u8]> {
        let s = self.pos;
        let e = s.checked_add(len).filter(|&e| e <= self.buf.len())?;
        self.pos = e;
        Some(&mut self.buf[s..e])
    }

    #[inline(always)]
    fn len(&self) -> usize {
        self.pos
    }

    #[inline(always)]
    fn truncate(&mut self, len: usize) {
        if len < self.pos {
            self.pos = len;
        }
    }
}

#[cfg(feature = "alloc")]
impl ByteSink for alloc::vec::Vec<u8> {
    #[inline(always)]
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        self.push(byte);
        Ok(())
    }

    #[inline(always)]
    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        self.extend_from_slice(bytes);
        Ok(())
    }

    #[inline(always)]
    fn try_extend_zeros(&mut self, count: usize) -> Result<(), SinkOverflow> {
        self.resize(self.len() + count, 0);
        Ok(())
    }

    #[inline(always)]
    fn reserve(&mut self, additional: usize) {
        self.reserve(additional);
    }

    #[inline(always)]
    fn try_claim_slice(&mut self, len: usize) -> Option<&mut [u8]> {
        let s = self.len();
        let e = s.checked_add(len)?;
        self.resize(e, 0);
        Some(&mut self[s..e])
    }

    #[inline(always)]
    fn prefers_extend(&self) -> bool {
        true
    }

    #[inline(always)]
    fn len(&self) -> usize {
        self.len()
    }

    #[inline(always)]
    fn truncate(&mut self, len: usize) {
        self.truncate(len);
    }
}

/// Executes `f(out)` transactionally, rolling `out` back to its initial length on error and returning bytes written on success.
#[inline(always)]
pub fn write_atomic<S: ByteSink + ?Sized, E, F: FnOnce(&mut S) -> Result<(), E>>(out: &mut S, f: F) -> Result<usize, E> {
    let start = out.len();
    match f(out) {
        Ok(()) => Ok(out.len() - start),
        Err(e) => {
            out.truncate(start);
            Err(e)
        }
    }
}
