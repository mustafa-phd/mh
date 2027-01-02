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
/// let mut buf = [0u8; 16]; let mut sink = SliceSink::new(&mut buf); sink.try_extend_from_slice(b"HTTP/1.1").unwrap(); sink.try_push(b' ').unwrap(); assert_eq!(sink.as_slice(), b"HTTP/1.1 ");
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
    crate::pub_getters! {
    #[inline(always)] fn new(buf: &'a mut [u8]) -> Self => Self { buf, pos: 0 }, "Wraps `buf` as an empty [`SliceSink`].";
    #[inline(always)] as_slice(&self) -> &[u8] => &self.buf[..self.pos], "Returns the written prefix of the backing buffer.";
    #[inline(always)] into_written(self) -> &'a [u8] => &self.buf[..self.pos], "Consumes the sink and returns the written prefix with lifetime `'a`.";
    }
    #[doc = "Resets the write cursor to zero."]
    #[inline(always)]
    pub fn clear(&mut self) {
        self.pos = 0
    }
    crate::pub_getters! {
    #[inline(always)] fn remaining(&self) -> usize => self.buf.len() - self.pos, "Returns the remaining writable capacity in bytes.";
    }
}
impl ByteSink for SliceSink<'_> {
    #[inline(always)]
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        crate::bail_if!(self.pos >= self.buf.len(), SinkOverflow);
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
mod alloc_sinks {
    use super::{ByteSink, SinkOverflow};
    #[doc = "Bounded growable [`ByteSink`] wrapping a `&mut Vec<u8>` with a hard `limit` in bytes."]
    #[derive(Debug)]
    pub struct BoundedVecSink<'a> {
        buf: &'a mut alloc::vec::Vec<u8>,
        limit: usize,
    }
    impl<'a> BoundedVecSink<'a> {
        crate::pub_getters! {
        #[inline(always)] fn new(buf: &'a mut alloc::vec::Vec<u8>, limit: usize) -> Self => Self { buf, limit }, "Wraps `buf` as a [`BoundedVecSink`] capped at `limit` total bytes.";
        #[inline(always)] as_slice(&self) -> &[u8] => self.buf.as_slice(), "Returns the current bytes in the backing buffer.";
        #[inline(always)] const limit(&self) -> usize => self.limit, "Returns the configured byte limit.";
        #[inline(always)] remaining(&self) -> usize => self.limit.saturating_sub(self.buf.len()), "Returns the remaining writable capacity before reaching `limit`.";
        }
        #[doc = "Clears the backing buffer while retaining its allocation."]
        #[inline(always)]
        pub fn clear(&mut self) {
            self.buf.clear()
        }
    }
    impl ByteSink for BoundedVecSink<'_> {
        #[inline(always)]
        fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
            crate::bail_if!(self.buf.len() >= self.limit, SinkOverflow);
            self.buf.push(byte);
            Ok(())
        }
        #[inline(always)]
        fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
            crate::bail_if!(self.buf.len().saturating_add(bytes.len()) > self.limit, SinkOverflow);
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
            let start = self.buf.len();
            let end = start.checked_add(len).filter(|&e| e <= self.limit)?;
            self.buf.try_reserve(len).ok()?;
            self.buf.resize(end, 0);
            Some(&mut self.buf[start..end])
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
            let start = self.len();
            let end = start.checked_add(len)?;
            self.try_reserve(len).ok()?;
            self.resize(end, 0);
            Some(&mut self[start..end])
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
    pub(crate) struct OffsetVecSink<'a> {
        pub(crate) buf: &'a mut alloc::vec::Vec<u8>,
        pub(crate) base: usize,
    }
    impl ByteSink for OffsetVecSink<'_> {
        #[inline(always)]
        fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
            self.buf.try_push(byte)
        }
        #[inline(always)]
        fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
            self.buf.try_extend_from_slice(bytes)
        }
        #[inline(always)]
        fn try_extend_zeros(&mut self, count: usize) -> Result<(), SinkOverflow> {
            self.buf.try_extend_zeros(count)
        }
        #[inline(always)]
        fn try_claim_slice(&mut self, len: usize) -> Option<&mut [u8]> {
            self.buf.try_claim_slice(len)
        }
        #[inline(always)]
        fn claim_is_zero_fill(&self) -> bool {
            true
        }
        #[inline(always)]
        fn reserve(&mut self, additional: usize) {
            self.buf.reserve(additional);
        }
        #[inline(always)]
        fn is_unbounded(&self) -> bool {
            true
        }
        #[inline(always)]
        fn len(&self) -> usize {
            self.buf.len() - self.base
        }
        #[inline(always)]
        fn truncate(&mut self, len: usize) {
            self.buf.truncate(self.base.saturating_add(len));
        }
    }
}
#[cfg(feature = "alloc")]
pub use alloc_sinks::BoundedVecSink;
#[cfg(feature = "alloc")]
pub(crate) use alloc_sinks::OffsetVecSink;
#[cfg(any(feature = "alloc", feature = "extensions"))]
#[derive(Clone, Debug)]
pub(crate) enum StackSpillBuf<const N: usize> {
    Inline {
        buf: [u8; N],
        len: u16,
    },
    #[cfg(feature = "alloc")]
    Heap(alloc::vec::Vec<u8>),
}
#[cfg(any(feature = "alloc", feature = "extensions"))]
impl<const N: usize> StackSpillBuf<N> {
    #[inline(always)]
    pub(crate) fn new() -> Self {
        Self::Inline { buf: [0u8; N], len: 0 }
    }
    #[cfg(feature = "extensions")]
    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }
    #[cfg(feature = "extensions")]
    #[inline(always)]
    pub(crate) fn last(&self) -> Option<u8> {
        self.as_slice().last().copied()
    }
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub(crate) fn is_inline(&self) -> bool {
        matches!(self, Self::Inline { .. })
    }
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub(crate) fn with_zeroed(reserve: usize) -> Self {
        if reserve <= N {
            Self::Inline { buf: [0u8; N], len: reserve as u16 }
        } else {
            Self::Heap(alloc::vec![0u8; reserve])
        }
    }
    #[inline(always)]
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { buf, len } => &buf[..*len as usize],
            #[cfg(feature = "alloc")]
            Self::Heap(v) => v,
        }
    }
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub(crate) fn inline_slice_mut(&mut self) -> Option<(&mut [u8; N], usize)> {
        match self {
            Self::Inline { buf, len } => Some((buf, *len as usize)),
            Self::Heap(_) => None,
        }
    }
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub(crate) fn inline_buf_and_len_mut(&mut self) -> Option<(&mut [u8; N], &mut u16)> {
        match self {
            Self::Inline { buf, len } => Some((buf, len)),
            Self::Heap(_) => None,
        }
    }
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub(crate) fn from_slice(s: &[u8]) -> Self {
        if s.len() <= N {
            let mut buf = [0u8; N];
            buf[..s.len()].copy_from_slice(s);
            Self::Inline { buf, len: s.len() as u16 }
        } else {
            Self::Heap(s.to_vec())
        }
    }
    #[cfg(feature = "alloc")]
    #[inline]
    pub(crate) fn from_ascii_lower(src: &[u8]) -> Self {
        let mut out = Self::with_zeroed(src.len());
        match &mut out {
            Self::Inline { buf, .. } => crate::_swar::copy_lower_ascii_swar(buf, src),
            Self::Heap(v) => crate::_swar::copy_lower_ascii_swar(v, src),
        }
        out
    }
    #[cfg(feature = "extensions")]
    #[inline(always)]
    pub(crate) fn pop(&mut self) -> Option<u8> {
        match self {
            Self::Inline { buf, len } => {
                let n = *len as usize;
                if n == 0 {
                    None
                } else {
                    *len = (n - 1) as u16;
                    Some(buf[n - 1])
                }
            }
            #[cfg(feature = "alloc")]
            Self::Heap(v) => v.pop(),
        }
    }
    #[cfg(feature = "alloc")]
    #[inline(always)]
    pub(crate) fn set(&mut self, s: &[u8]) {
        if s.len() <= N {
            match self {
                Self::Inline { buf, len } => {
                    buf[..s.len()].copy_from_slice(s);
                    *len = s.len() as u16;
                }
                Self::Heap(_) => *self = Self::from_slice(s),
            }
        } else if let Self::Heap(v) = self {
            v.clear();
            v.extend_from_slice(s);
        } else {
            *self = Self::Heap(s.to_vec());
        }
    }
    #[cfg(feature = "alloc")]
    #[cold]
    #[inline(never)]
    fn claim_slice_heap(&mut self, extra: usize) -> Option<&mut [u8]> {
        match self {
            Self::Heap(v) => {
                let start = v.len();
                let end = start.checked_add(extra)?;
                v.resize(end, 0);
                Some(&mut v[start..end])
            }
            Self::Inline { buf, len } => {
                let cur = *len as usize;
                let end = cur.checked_add(extra)?;
                let mut v = alloc::vec::Vec::with_capacity(end.max(N.saturating_mul(2)));
                v.extend_from_slice(&buf[..cur]);
                v.resize(end, 0);
                *self = Self::Heap(v);
                match self {
                    Self::Heap(v) => Some(&mut v[cur..end]),
                    Self::Inline { .. } => None,
                }
            }
        }
    }
    #[cfg(feature = "alloc")]
    #[cold]
    #[inline(never)]
    fn set_ascii_lower_heap(&mut self, src: &[u8]) -> &[u8] {
        match self {
            Self::Heap(v) => {
                v.resize(src.len(), 0);
                crate::_swar::copy_lower_ascii_swar(v, src);
                v.as_slice()
            }
            Self::Inline { .. } => {
                let mut v = alloc::vec![0u8; src.len()];
                crate::_swar::copy_lower_ascii_swar(&mut v, src);
                *self = Self::Heap(v);
                self.as_slice()
            }
        }
    }
    #[cfg(feature = "alloc")]
    #[inline]
    pub(crate) fn set_ascii_lower(&mut self, src: &[u8]) -> &[u8] {
        if src.len() > N || !self.is_inline() {
            return self.set_ascii_lower_heap(src);
        }
        match self {
            Self::Inline { buf, len } => {
                crate::_swar::copy_lower_ascii_swar(&mut buf[..src.len()], src);
                *len = src.len() as u16;
                &buf[..src.len()]
            }
            Self::Heap(v) => v.as_slice(),
        }
    }
    #[cfg(feature = "alloc")]
    #[cold]
    #[inline(never)]
    fn spill_with(&mut self, extra: usize, s: &[u8]) {
        match self {
            Self::Heap(v) => {
                if extra > s.len() {
                    v.reserve(extra);
                }
                v.extend_from_slice(s);
            }
            Self::Inline { buf, len } => {
                let cur = *len as usize;
                let mut v = alloc::vec::Vec::with_capacity(cur.saturating_add(extra.max(s.len())).max(N.saturating_mul(2)));
                v.extend_from_slice(&buf[..cur]);
                v.extend_from_slice(s);
                *self = Self::Heap(v);
            }
        }
    }
}
#[cfg(any(feature = "alloc", feature = "extensions"))]
impl<const N: usize> PartialEq for StackSpillBuf<N> {
    #[inline(always)]
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}
#[cfg(any(feature = "alloc", feature = "extensions"))]
impl<const N: usize> Eq for StackSpillBuf<N> {}
#[cfg(any(feature = "alloc", feature = "extensions"))]
impl<const N: usize> ByteSink for StackSpillBuf<N> {
    #[inline(always)]
    fn try_push(&mut self, b: u8) -> Result<(), SinkOverflow> {
        match self {
            Self::Inline { buf, len } if (*len as usize) < N => {
                buf[*len as usize] = b;
                *len += 1;
                Ok(())
            }
            #[cfg(feature = "alloc")]
            Self::Heap(v) => {
                v.push(b);
                Ok(())
            }
            #[cfg(feature = "alloc")]
            _ => {
                self.spill_with(1, &[b]);
                Ok(())
            }
            #[cfg(not(feature = "alloc"))]
            Self::Inline { .. } => Err(SinkOverflow),
        }
    }
    #[inline(always)]
    fn try_extend_from_slice(&mut self, s: &[u8]) -> Result<(), SinkOverflow> {
        match self {
            Self::Inline { buf, len } if (*len as usize) + s.len() <= N => {
                let cur = *len as usize;
                buf[cur..cur + s.len()].copy_from_slice(s);
                *len = (cur + s.len()) as u16;
                Ok(())
            }
            #[cfg(feature = "alloc")]
            Self::Heap(v) => {
                v.extend_from_slice(s);
                Ok(())
            }
            #[cfg(feature = "alloc")]
            _ => {
                self.spill_with(s.len(), s);
                Ok(())
            }
            #[cfg(not(feature = "alloc"))]
            Self::Inline { .. } => Err(SinkOverflow),
        }
    }
    #[inline(always)]
    fn try_claim_slice(&mut self, extra: usize) -> Option<&mut [u8]> {
        if !matches!(self, Self::Inline { len, .. } if (*len as usize).saturating_add(extra) <= N) {
            #[cfg(feature = "alloc")]
            return self.claim_slice_heap(extra);
            #[cfg(not(feature = "alloc"))]
            return None;
        }
        match self {
            Self::Inline { buf, len } => {
                let start = *len as usize;
                *len = (start + extra) as u16;
                Some(&mut buf[start..start + extra])
            }
            #[cfg(feature = "alloc")]
            Self::Heap(_) => None,
        }
    }
    #[inline(always)]
    fn len(&self) -> usize {
        self.as_slice().len()
    }
    #[inline(always)]
    fn truncate(&mut self, new_len: usize) {
        match self {
            Self::Inline { len, .. } => {
                if new_len < *len as usize {
                    *len = new_len as u16;
                }
            }
            #[cfg(feature = "alloc")]
            Self::Heap(v) => v.truncate(new_len),
        }
    }
    #[inline(always)]
    fn is_unbounded(&self) -> bool {
        cfg!(feature = "alloc")
    }
    #[inline(always)]
    fn reserve(&mut self, additional: usize) {
        #[cfg(feature = "alloc")]
        match self {
            Self::Heap(v) => v.reserve(additional),
            Self::Inline { len, .. } if (*len as usize).saturating_add(additional) > N => self.spill_with(additional, &[]),
            Self::Inline { .. } => {}
        }
        #[cfg(not(feature = "alloc"))]
        let _ = additional;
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
    crate::pub_getters! {
        #[inline(always)] fn new(sink: &'a mut S) -> Self => Self(sink), "Wraps a mutable [`ByteSink`] reference so it can be passed as `&mut dyn ByteSink`.";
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
/// Stack-staged [`ByteSink`] batching small writes into an inline `[u8; N]` buffer before flushing to `&mut dyn ByteSink`.
pub(crate) struct StageSink<'a, const N: usize> {
    inner: &'a mut dyn ByteSink,
    buf: [u8; N],
    pos: usize,
}
impl<'a, const N: usize> StageSink<'a, N> {
    #[inline(always)]
    pub(crate) fn new(inner: &'a mut dyn ByteSink) -> Self {
        Self { inner, buf: [0u8; N], pos: 0 }
    }
    #[inline(always)]
    pub(crate) fn finish(self) -> Result<(), SinkOverflow> {
        if self.pos > 0 {
            self.inner.try_extend_from_slice(&self.buf[..self.pos])?;
        }
        Ok(())
    }
    #[inline(always)]
    pub(crate) fn finish_with(mut self, tail: &[u8]) -> Result<(), SinkOverflow> {
        self.try_extend_from_slice(tail)?;
        self.finish()
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn flush(&mut self) -> Result<(), SinkOverflow> {
        if self.pos > 0 {
            self.inner.try_extend_from_slice(&self.buf[..self.pos])?;
            self.pos = 0;
        }
        Ok(())
    }
    #[inline(always)]
    pub(crate) fn push_hdr(&mut self, n: &[u8], v: &[u8], step: usize) -> Result<(), SinkOverflow> {
        if self.pos + step <= N {
            crate::http1_encode::write_hdr_to(&mut self.buf, &mut self.pos, n, v);
            return Ok(());
        }
        self.push_hdr_slow(n, v, step)
    }
    #[inline(always)]
    pub(crate) fn push_prefixed(&mut self, prefix: &[u8], val: &[u8]) -> Result<(), SinkOverflow> {
        if self.pos + prefix.len().saturating_add(val.len()) <= N {
            codec::copy_short_inline(&mut self.buf[self.pos..self.pos + prefix.len()], prefix);
            self.pos += prefix.len();
            codec::copy_short_inline(&mut self.buf[self.pos..self.pos + val.len()], val);
            self.pos += val.len();
            return Ok(());
        }
        self.try_extend_from_slice(prefix)?;
        self.try_extend_from_slice(val)
    }
    #[inline(always)]
    pub(crate) fn push_slices_known(&mut self, slices: &[&[u8]], total_len: usize) -> Result<(), SinkOverflow> {
        if self.pos + total_len <= N {
            for s in slices {
                codec::copy_short_inline(&mut self.buf[self.pos..self.pos + s.len()], s);
                self.pos += s.len();
            }
            return Ok(());
        }
        for s in slices {
            self.try_extend_from_slice(s)?;
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn push_hdr_slow(&mut self, n: &[u8], v: &[u8], step: usize) -> Result<(), SinkOverflow> {
        self.flush()?;
        if step <= N {
            crate::http1_encode::write_hdr_to(&mut self.buf, &mut self.pos, n, v);
            return Ok(());
        }
        self.try_extend_from_slice(n)?;
        self.try_extend_from_slice(b": ")?;
        self.try_extend_from_slice(v)?;
        self.try_extend_from_slice(b"\r\n")
    }
}
#[inline]
pub(crate) fn stage_atomic<const N: usize, E: From<SinkOverflow>>(out: &mut dyn ByteSink, reserve_hint: usize, f: impl FnOnce(&mut StageSink<'_, N>) -> Result<(), E>) -> Result<usize, E> {
    if reserve_hint > 0 && out.is_unbounded() {
        out.reserve(reserve_hint);
    }
    write_atomic(out, |s| {
        let mut st = StageSink::<N>::new(s);
        f(&mut st)?;
        st.finish()?;
        Ok(())
    })
}
#[inline(always)]
pub(crate) fn write_atomic_slice<S: ByteSink + ?Sized, E: From<SinkOverflow>>(out: &mut S, bytes: &[u8]) -> Result<usize, E> {
    write_atomic(out, |s| Ok(s.try_extend_from_slice(bytes)?))
}
#[cfg(any(feature = "crypto", feature = "extensions"))]
#[inline]
pub(crate) fn write_wrapped_slice<S: ByteSink + ?Sized, E: From<SinkOverflow>>(out: &mut S, open: u8, body: &[u8], close: u8) -> Result<usize, E> {
    if out.is_unbounded() {
        out.reserve(body.len().saturating_add(2));
    }
    write_atomic(out, |s| {
        s.try_push(open)?;
        s.try_extend_from_slice(body)?;
        Ok(s.try_push(close)?)
    })
}
#[inline]
pub(crate) fn write_separated<T, E: From<SinkOverflow>>(out: &mut dyn ByteSink, items: impl IntoIterator<Item = T>, separator: &[u8], mut write_item: impl FnMut(T, &mut dyn ByteSink) -> Result<(), E>) -> Result<(), E> {
    for (idx, item) in items.into_iter().enumerate() {
        if idx > 0 {
            out.try_extend_from_slice(separator)?;
        }
        write_item(item, out)?;
    }
    Ok(())
}
#[inline]
pub(crate) fn write_claimed_or_atomic<E: From<SinkOverflow>>(
    out: &mut dyn ByteSink, total: usize, write_slice: impl FnOnce(&mut [u8]), write_fallback: impl FnOnce(&mut dyn ByteSink) -> Result<(), E>,
) -> Result<usize, E> {
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(total)
    {
        write_slice(dst);
        return Ok(total);
    }
    if out.is_unbounded() {
        out.reserve(total);
    }
    write_atomic(out, |s| write_fallback(s))
}
#[inline]
pub(crate) fn write_exact_buf<const N: usize>(out: &mut dyn ByteSink, total: usize, write_slice: impl FnOnce(&mut [u8]) -> Option<usize>) -> Result<usize, SinkOverflow> {
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(total)
    {
        let _ = write_slice(dst);
        return Ok(total);
    }
    let mut buf = [0u8; N];
    let written = write_slice(&mut buf).ok_or(SinkOverflow)?;
    out.try_extend_from_slice(&buf[..written])?;
    Ok(written)
}
#[inline]
pub(crate) fn write_slices<const N: usize>(out: &mut dyn ByteSink, parts: &[&[u8]]) -> Result<(), SinkOverflow> {
    let mut total = 0usize;
    for &p in parts {
        total += p.len();
    }
    let copy_all = |dst: &mut [u8]| {
        let mut pos = 0usize;
        for &p in parts {
            if !p.is_empty() {
                dst[pos..pos + p.len()].copy_from_slice(p);
                pos += p.len();
            }
        }
    };
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(total)
    {
        copy_all(dst);
        return Ok(());
    }
    if total <= N {
        let mut stage = [0u8; N];
        copy_all(&mut stage[..total]);
        return out.try_extend_from_slice(&stage[..total]);
    }
    if out.is_unbounded() {
        out.reserve(total);
    }
    for &p in parts {
        if !p.is_empty() {
            out.try_extend_from_slice(p)?;
        }
    }
    Ok(())
}
impl<const N: usize> ByteSink for StageSink<'_, N> {
    #[inline(always)]
    fn try_push(&mut self, b: u8) -> Result<(), SinkOverflow> {
        if self.pos == N {
            self.flush()?;
        }
        self.buf[self.pos] = b;
        self.pos += 1;
        Ok(())
    }
    #[inline(always)]
    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        let len = bytes.len();
        if self.pos + len <= N {
            codec::copy_short_inline(&mut self.buf[self.pos..self.pos + len], bytes);
            self.pos += len;
            return Ok(());
        }
        self.flush()?;
        if len <= N {
            codec::copy_short_inline(&mut self.buf[..len], bytes);
            self.pos = len;
            Ok(())
        } else {
            self.inner.try_extend_from_slice(bytes)
        }
    }
    #[inline(always)]
    fn try_claim_slice(&mut self, len: usize) -> Option<&mut [u8]> {
        let end = self.pos.checked_add(len).filter(|&e| e <= N)?;
        let start = self.pos;
        self.pos = end;
        Some(&mut self.buf[start..end])
    }
    #[inline(always)]
    fn len(&self) -> usize {
        self.inner.len() + self.pos
    }
    #[inline(always)]
    fn truncate(&mut self, len: usize) {
        let inner_len = self.inner.len();
        if len >= inner_len {
            let keep = len - inner_len;
            if keep < self.pos {
                self.pos = keep;
            }
        } else {
            self.pos = 0;
            self.inner.truncate(len);
        }
    }
    #[inline(always)]
    fn reserve(&mut self, additional: usize) {
        self.inner.reserve(additional);
    }
    #[inline(always)]
    fn is_unbounded(&self) -> bool {
        self.inner.is_unbounded()
    }
}
#[inline(never)]
pub(crate) fn write_percent_encoded_from<const REJECT_CTL: bool, E: From<SinkOverflow>>(input: &[u8], start: usize, out: &mut dyn ByteSink, is_safe: fn(u8) -> bool, ctl_err: E) -> Result<(), E> {
    let (len, mut run, mut i) = (input.len(), 0usize, start);
    let mut enc_buf = [0u8; 48];
    while i < len {
        while i + 8 <= len {
            let w = crate::read_le_u64(input, i);
            let ok = crate::_swar::word_has_mask(w, b'_') | crate::_swar::word_has_mask(w, b'.') | crate::_swar::word_has_mask(w, b'-') | crate::_swar::word_has_mask(w, b'~');
            crate::brk_if!((crate::swar_bad_alnum8(w) & !ok) != 0);
            i += 8;
        }
        crate::brk_if!(i >= len);
        let mut b = input[i];
        crate::bail_if!(REJECT_CTL && (b < 0x20 || b == 0x7F), ctl_err);
        if is_safe(b) {
            i += 1;
            continue;
        }
        if i > run {
            out.try_extend_from_slice(&input[run..i])?;
        }
        let mut enc_len = 0usize;
        loop {
            if enc_len + 3 > enc_buf.len() {
                out.try_extend_from_slice(&enc_buf[..enc_len])?;
                enc_len = 0;
            }
            enc_buf[enc_len] = b'%';
            enc_buf[enc_len + 1] = crate::_swar::HEX_UPPER_STATIC[(b >> 4) as usize];
            enc_buf[enc_len + 2] = crate::_swar::HEX_UPPER_STATIC[(b & 0x0f) as usize];
            enc_len += 3;
            i += 1;
            crate::brk_if!(i >= len);
            let next = input[i];
            crate::bail_if!(REJECT_CTL && (next < 0x20 || next == 0x7F), ctl_err);
            crate::brk_if!(is_safe(next));
            b = next;
        }
        out.try_extend_from_slice(&enc_buf[..enc_len])?;
        run = i;
    }
    if run < len {
        out.try_extend_from_slice(&input[run..])?;
    }
    Ok(())
}
