//! Zero-cost byte output sink abstractions (`ByteSink`, `SliceSink`, `SinkOverflow`, `write_atomic`).

use crate::codec;

#[doc = "Error returned when a fixed-capacity [`ByteSink`] cannot accommodate more bytes."]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SinkOverflow;
/// Zero-cost byte output sink supporting both stack slices ([`SliceSink`]) and growable buffers (`Vec<u8>`).
///
/// ```
/// use marbhttp_header_secure::{ByteSink, SliceSink};
///
/// let mut buf = [0u8; 16];
/// let mut sink = SliceSink::new(&mut buf);
/// sink.try_extend_from_slice(b"HTTP/1.1").unwrap();
/// sink.try_push(b' ').unwrap();
/// assert_eq!(sink.as_slice(), b"HTTP/1.1 ");
/// assert_eq!(sink.remaining(), 7);
/// ```
pub trait ByteSink {
    #[doc = "Appends a single byte, returning [`SinkOverflow`] if capacity is exhausted."]
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow>;
    #[doc = "Appends all bytes from `bytes`, returning [`SinkOverflow`] if capacity is exhausted."]
    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow>;
    #[doc = "Returns the number of bytes currently written to this sink."]
    fn len(&self) -> usize;
    #[doc = "Truncates the sink to `len` bytes if `len < self.len()`."]
    fn truncate(&mut self, len: usize);
    #[doc = "Returns `true` when zero bytes have been written."]
    #[inline(always)]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    #[doc = "Hints that `additional` more bytes may be written (no-op for fixed-capacity sinks)."]
    #[inline(always)]
    fn reserve(&mut self, _additional: usize) {}
    #[doc = "Returns `true` if this sink grows dynamically without a fixed capacity bound (e.g. `Vec<u8>`)."]
    #[inline(always)]
    fn is_unbounded(&self) -> bool {
        false
    }
    #[doc = "Claims a contiguous writable slice of `len` bytes at the end of the sink, advancing `self.len()`, or returns `None`."]
    #[inline(always)]
    fn try_claim_slice(&mut self, _len: usize) -> Option<&mut [u8]> {
        None
    }
    #[doc = "Returns `true` if [`Self::try_claim_slice`] zero-fills the claimed slice before returning (e.g. `Vec::resize(new_len, 0)`), signaling encoders to prefer stack staging + [`Self::try_extend_from_slice`]."]
    #[inline(always)]
    fn claim_is_zero_fill(&self) -> bool {
        false
    }
    #[doc = "Appends `count` zero bytes, returning [`SinkOverflow`] if capacity is exhausted."]
    #[inline(always)]
    fn try_extend_zeros(&mut self, count: usize) -> Result<(), SinkOverflow> {
        for _ in 0..count {
            self.try_push(0)?;
        }
        Ok(())
    }
    #[doc = "Alias for [`Self::try_push`]."]
    #[inline(always)]
    fn push_byte(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        self.try_push(byte)
    }
    #[doc = "Alias for [`Self::try_extend_from_slice`]."]
    #[inline(always)]
    fn push_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        self.try_extend_from_slice(bytes)
    }
}
#[doc = "Fixed-capacity stack-buffer [`ByteSink`] cursor writing into a caller-supplied `&mut [u8]`."]
#[derive(Debug)]
pub struct SliceSink<'a> {
    buf: &'a mut [u8],
    pos: usize,
}
impl core::fmt::Display for SinkOverflow {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("destination byte sink overflow")
    }
}
impl core::error::Error for SinkOverflow {}
impl<'a> SliceSink<'a> {
    #[doc = "Wraps `buf` as an empty [`SliceSink`]."]
    #[inline(always)]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    #[doc = "Returns the written prefix of the backing buffer."]
    #[inline(always)]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.pos]
    }
    #[doc = "Consumes the sink and returns the written prefix with lifetime `'a`."]
    #[inline(always)]
    pub fn into_written(self) -> &'a [u8] {
        &self.buf[..self.pos]
    }
    #[doc = "Returns the remaining writable capacity in bytes."]
    #[inline(always)]
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    #[doc = "Resets the write cursor to zero."]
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
        (self.buf[self.pos], self.pos) = (byte, self.pos + 1);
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
#[doc = "Bounded growable [`ByteSink`] wrapping a `&mut Vec<u8>` with a hard `limit` in bytes."]
#[derive(Debug)]
pub struct BoundedVecSink<'a> {
    buf: &'a mut alloc::vec::Vec<u8>,
    limit: usize,
}
#[cfg(feature = "alloc")]
impl<'a> BoundedVecSink<'a> {
    #[doc = "Wraps `buf` as a [`BoundedVecSink`] capped at `limit` total bytes."]
    #[inline(always)]
    pub fn new(buf: &'a mut alloc::vec::Vec<u8>, limit: usize) -> Self {
        Self { buf, limit }
    }
    #[doc = "Returns the current bytes in the backing buffer."]
    #[inline(always)]
    pub fn as_slice(&self) -> &[u8] {
        self.buf.as_slice()
    }
    #[doc = "Returns the configured byte limit."]
    #[inline(always)]
    pub const fn limit(&self) -> usize {
        self.limit
    }
    #[doc = "Returns the remaining writable capacity before reaching `limit`."]
    #[inline(always)]
    pub fn remaining(&self) -> usize {
        self.limit.saturating_sub(self.buf.len())
    }
    #[doc = "Clears the backing buffer while retaining its allocation."]
    #[inline(always)]
    pub fn clear(&mut self) {
        self.buf.clear();
    }
}
#[cfg(feature = "alloc")]
impl ByteSink for BoundedVecSink<'_> {
    #[inline(always)]
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        if self.buf.len() >= self.limit {
            return Err(SinkOverflow);
        }
        self.buf.push(byte);
        Ok(())
    }
    #[inline(always)]
    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        if self.buf.len().saturating_add(bytes.len()) > self.limit {
            return Err(SinkOverflow);
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }
    #[inline(always)]
    fn try_extend_zeros(&mut self, count: usize) -> Result<(), SinkOverflow> {
        let end = self.buf.len().checked_add(count).filter(|&e| e <= self.limit).ok_or(SinkOverflow)?;
        self.buf.resize(end, 0);
        Ok(())
    }
    #[inline(always)]
    fn try_claim_slice(&mut self, len: usize) -> Option<&mut [u8]> {
        let s = self.buf.len();
        let e = s.checked_add(len).filter(|&e| e <= self.limit)?;
        self.buf.try_reserve(len).ok()?;
        self.buf.resize(e, 0);
        Some(&mut self.buf[s..e])
    }
    #[inline(always)]
    fn claim_is_zero_fill(&self) -> bool {
        true
    }
    #[inline(always)]
    fn reserve(&mut self, additional: usize) {
        self.buf.reserve(additional.min(self.limit.saturating_sub(self.buf.len())));
    }
    #[inline(always)]
    fn len(&self) -> usize {
        self.buf.len()
    }
    #[inline(always)]
    fn truncate(&mut self, len: usize) {
        self.buf.truncate(len);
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
    fn try_claim_slice(&mut self, len: usize) -> Option<&mut [u8]> {
        let s = self.len();
        let e = s.checked_add(len)?;
        self.try_reserve(len).ok()?;
        self.resize(e, 0);
        Some(&mut self[s..e])
    }
    #[inline(always)]
    fn claim_is_zero_fill(&self) -> bool {
        true
    }
    #[inline(always)]
    fn reserve(&mut self, additional: usize) {
        self.reserve(additional);
    }
    #[inline(always)]
    fn is_unbounded(&self) -> bool {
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
#[doc = "Executes `f(out)` transactionally, rolling `out` back to its initial length on error and returning bytes written on success."]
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
#[doc = "Zero-cost wrapper that erases a concrete [`ByteSink`] behind `&mut dyn ByteSink` for cold or multi-step encoders."]
pub struct DynSinkRef<'a, S: ByteSink + ?Sized>(pub(crate) &'a mut S);
impl<'a, S: ByteSink + ?Sized> DynSinkRef<'a, S> {
    #[doc = "Wraps a mutable [`ByteSink`] reference so it can be passed as `&mut dyn ByteSink`."]
    #[inline(always)]
    pub fn new(sink: &'a mut S) -> Self {
        Self(sink)
    }
}
#[doc = "Wraps `sink` in a [`DynSinkRef`] so generic callers can invoke `&mut dyn ByteSink` helpers without monomorphization bloat."]
#[inline(always)]
pub fn as_dyn_sink<S: ByteSink + ?Sized>(sink: &mut S) -> DynSinkRef<'_, S> {
    DynSinkRef(sink)
}
impl<S: ByteSink + ?Sized> ByteSink for DynSinkRef<'_, S> {
    #[inline(always)]
    fn try_push(&mut self, b: u8) -> Result<(), SinkOverflow> {
        self.0.try_push(b)
    }
    #[inline(always)]
    fn try_extend_from_slice(&mut self, b: &[u8]) -> Result<(), SinkOverflow> {
        self.0.try_extend_from_slice(b)
    }
    #[inline(always)]
    fn len(&self) -> usize {
        self.0.len()
    }
    #[inline(always)]
    fn truncate(&mut self, l: usize) {
        self.0.truncate(l)
    }
    #[inline(always)]
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    #[inline(always)]
    fn reserve(&mut self, a: usize) {
        self.0.reserve(a)
    }
    #[inline(always)]
    fn is_unbounded(&self) -> bool {
        self.0.is_unbounded()
    }
    #[inline(always)]
    fn try_claim_slice(&mut self, l: usize) -> Option<&mut [u8]> {
        self.0.try_claim_slice(l)
    }
    #[inline(always)]
    fn claim_is_zero_fill(&self) -> bool {
        self.0.claim_is_zero_fill()
    }
    #[inline(always)]
    fn try_extend_zeros(&mut self, c: usize) -> Result<(), SinkOverflow> {
        self.0.try_extend_zeros(c)
    }
}
enum PercentEncodeErr {
    Ctl,
    Overflow,
}
impl From<SinkOverflow> for PercentEncodeErr {
    #[inline(always)]
    fn from(_: SinkOverflow) -> Self {
        Self::Overflow
    }
}
#[inline(never)]
fn write_percent_encoded_core(input: &[u8], start: usize, out: &mut dyn ByteSink, is_ctl: fn(u8) -> bool, is_safe: &dyn Fn(u8) -> bool) -> Result<(), PercentEncodeErr> {
    let (len, mut run, mut i) = (input.len(), 0usize, start);
    let (mut enc_buf, mut enc_len) = ([0u8; 64], 0usize);
    while i < len {
        if enc_len == 0 {
            while i + 8 <= len {
                let w = crate::read_le_u64(input, i);
                let ok = crate::_swar::word_has_mask(w, b'_') | crate::_swar::word_has_mask(w, b'.');
                if (crate::swar_bad_alnum8(w) & !ok) != 0 {
                    break;
                }
                i += 8;
            }
            if i >= len {
                break;
            }
        }
        let b = input[i];
        if is_ctl(b) {
            return Err(PercentEncodeErr::Ctl);
        }
        if !is_safe(b) {
            if i > run {
                out.try_extend_from_slice(&input[run..i])?;
            }
            if enc_len + 3 > enc_buf.len() {
                out.try_extend_from_slice(&enc_buf[..enc_len])?;
                enc_len = 0;
            }
            enc_buf[enc_len] = b'%';
            enc_buf[enc_len + 1] = crate::_swar::HEX_UPPER_STATIC[(b >> 4) as usize];
            enc_buf[enc_len + 2] = crate::_swar::HEX_UPPER_STATIC[(b & 0x0f) as usize];
            enc_len += 3;
            i += 1;
            run = i;
        } else if enc_len > 0 {
            if enc_len == enc_buf.len() {
                out.try_extend_from_slice(&enc_buf)?;
                enc_len = 0;
            } else {
                enc_buf[enc_len] = b;
                enc_len += 1;
                i += 1;
                run = i;
                continue;
            }
            i += 1;
        } else {
            i += 1;
        }
    }
    if enc_len > 0 {
        out.try_extend_from_slice(&enc_buf[..enc_len])?;
    } else if run < len {
        out.try_extend_from_slice(&input[run..])?;
    }
    Ok(())
}
#[inline(always)]
pub(crate) fn write_percent_encoded_from<E: From<SinkOverflow>>(input: &[u8], start: usize, out: &mut dyn ByteSink, is_ctl: fn(u8) -> bool, is_safe: impl Fn(u8) -> bool, ctl_err: E) -> Result<(), E> {
    write_percent_encoded_core(input, start, out, is_ctl, &is_safe).map_err(|e| match e {
        PercentEncodeErr::Ctl => ctl_err,
        PercentEncodeErr::Overflow => E::from(SinkOverflow),
    })
}
