//! Zero-copy, `no_std`, safe outbound HTTP/1.1 body encoders (chunked transfer-encoding,
//! Content-Length framing, and unified [`BodyEncoder`]) targeting any [`ByteSink`].

use marbhttp_header_secure::{value_control_free, ByteSink, SinkOverflow, TE_TOKEN_CHARS};

use crate::Framing;

/// Errors returned by outbound HTTP/1.1 body encoders.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodeError {
    /// Destination [`ByteSink`] did not have enough capacity.
    SinkOverflow,
    /// Encoder has already finished and cannot accept more data or another terminator.
    AlreadyFinished,
    /// Attempted to write more payload bytes than declared by `Content-Length` (or to a `NoBody` encoder).
    LengthOverflow,
    /// [`ClEncoder::finish`] or [`BodyEncoder::finish`] was called before all declared `Content-Length` bytes were written.
    IncompleteBody,
    /// Trailer header name is empty or contains invalid RFC 9110 `tchar` bytes.
    InvalidTrailerName,
    /// Trailer header value contains forbidden control bytes (`\r`, `\n`, `\0`, or CTLs).
    InvalidTrailerValue,
}

impl core::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match *self {
            Self::SinkOverflow => "destination byte sink overflow",
            Self::AlreadyFinished => "body encoder already finished",
            Self::LengthOverflow => "body exceeds declared Content-Length",
            Self::IncompleteBody => "body shorter than declared Content-Length",
            Self::InvalidTrailerName => "invalid HTTP trailer header name",
            Self::InvalidTrailerValue => "invalid HTTP trailer header value",
        })
    }
}

impl core::error::Error for EncodeError {}

impl From<SinkOverflow> for EncodeError {
    #[inline(always)]
    fn from(_: SinkOverflow) -> Self {
        Self::SinkOverflow
    }
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[inline(always)]
const fn hex_len(mut n: usize) -> usize {
    if n == 0 {
        return 1;
    }
    let mut digits = 0usize;
    while n != 0 {
        digits += 1;
        n >>= 4;
    }
    digits
}

/// Returns the exact wire byte length of a single chunk frame for `payload_len` bytes,
/// or `0` when `payload_len == 0` (empty slices emit no chunk frame).
#[inline(always)]
pub const fn chunk_encoded_len(payload_len: usize) -> usize {
    if payload_len == 0 {
        0
    } else {
        hex_len(payload_len) + 2 + payload_len + 2
    }
}

/// Writes a single HTTP/1.1 chunk (`<hex-len>\r\n<data>\r\n`) into `out`.
///
/// An empty `data` slice is a no-op returning `Ok(0)` so callers never accidentally emit a
/// premature terminating `0\r\n` chunk. On [`EncodeError::SinkOverflow`], `out` is rolled back
/// to its prior length.
#[inline]
pub fn encode_chunk<S: ByteSink + ?Sized>(data: &[u8], out: &mut S) -> Result<usize, EncodeError> {
    if data.is_empty() {
        return Ok(0);
    }
    let mut hdr = [0u8; 18];
    let mut n = data.len();
    let mut pos = 16usize;
    while n != 0 {
        pos -= 1;
        hdr[pos] = HEX_LOWER[n & 0xF];
        n >>= 4;
    }
    hdr[16] = b'\r';
    hdr[17] = b'\n';
    let hdr_slice = &hdr[pos..18];
    let total = hdr_slice.len() + data.len() + 2;
    let start = out.len();
    out.reserve(total);
    let res = (|| -> Result<(), SinkOverflow> {
        out.try_extend_from_slice(hdr_slice)?;
        out.try_extend_from_slice(data)?;
        out.try_extend_from_slice(b"\r\n")
    })();
    if let Err(e) = res {
        out.truncate(start);
        return Err(e.into());
    }
    Ok(total)
}

/// Writes the terminating empty chunk (`0\r\n\r\n`) with no trailers into `out`.
#[inline]
pub fn encode_chunk_end<S: ByteSink + ?Sized>(out: &mut S) -> Result<usize, EncodeError> {
    out.try_extend_from_slice(b"0\r\n\r\n")?;
    Ok(5)
}

/// Writes the terminating chunk (`0\r\n`), validated RFC 9110 trailer lines, and final `\r\n` into `out`.
///
/// Rejects empty or non-`tchar` trailer names and control bytes in trailer values, rolling back
/// `out` to its prior length on any error.
#[inline]
pub fn encode_chunk_end_with_trailers<'a, S: ByteSink + ?Sized>(trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EncodeError> {
    let start = out.len();
    let res = (|| -> Result<(), EncodeError> {
        out.try_extend_from_slice(b"0\r\n")?;
        for (name, value) in trailers {
            if name.is_empty() || !name.iter().all(|&b| TE_TOKEN_CHARS[b as usize]) {
                return Err(EncodeError::InvalidTrailerName);
            }
            if !value_control_free(value) {
                return Err(EncodeError::InvalidTrailerValue);
            }
            out.try_extend_from_slice(name)?;
            out.try_extend_from_slice(b": ")?;
            out.try_extend_from_slice(value)?;
            out.try_extend_from_slice(b"\r\n")?;
        }
        out.try_extend_from_slice(b"\r\n")?;
        Ok(())
    })();
    if let Err(e) = res {
        out.truncate(start);
        return Err(e);
    }
    Ok(out.len() - start)
}

/// Stateful, zero-allocation HTTP/1.1 chunked transfer-encoding writer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChunkedEncoder {
    payload_written: u64,
    wire_written: u64,
    finished: bool,
}

impl ChunkedEncoder {
    /// Creates a new chunked encoder.
    #[inline(always)]
    pub const fn new() -> Self {
        Self { payload_written: 0, wire_written: 0, finished: false }
    }

    /// Resets the encoder for reuse on a new message.
    #[inline(always)]
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Returns total unframed payload bytes written so far.
    #[inline(always)]
    pub const fn total_payload(&self) -> u64 {
        self.payload_written
    }

    /// Returns total framed wire bytes written so far.
    #[inline(always)]
    pub const fn wire_written(&self) -> u64 {
        self.wire_written
    }

    /// Returns `true` once the terminating `0\r\n...\r\n` block has been written.
    #[inline(always)]
    pub const fn is_finished(&self) -> bool {
        self.finished
    }

    /// Encodes `data` as one chunk frame into `out`, returning wire bytes written.
    #[inline]
    pub fn write_chunk<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> {
        if self.finished {
            return Err(EncodeError::AlreadyFinished);
        }
        let n = encode_chunk(data, out)?;
        self.payload_written += data.len() as u64;
        self.wire_written += n as u64;
        Ok(n)
    }

    /// Writes the terminating `0\r\n\r\n` frame into `out`, marking the encoder finished.
    #[inline]
    pub fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, EncodeError> {
        if self.finished {
            return Err(EncodeError::AlreadyFinished);
        }
        let n = encode_chunk_end(out)?;
        self.wire_written += n as u64;
        self.finished = true;
        Ok(n)
    }

    /// Writes the terminating chunk and validated trailer lines into `out`, marking the encoder finished.
    #[inline]
    pub fn finish_with_trailers<'a, S: ByteSink + ?Sized>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EncodeError> {
        if self.finished {
            return Err(EncodeError::AlreadyFinished);
        }
        let n = encode_chunk_end_with_trailers(trailers, out)?;
        self.wire_written += n as u64;
        self.finished = true;
        Ok(n)
    }
}

/// Stateful, zero-allocation HTTP/1.1 `Content-Length` body framing helper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClEncoder {
    remaining: u64,
    written: u64,
}

impl ClEncoder {
    /// Creates a new `Content-Length` encoder expecting exactly `content_length` bytes.
    #[inline(always)]
    pub const fn new(content_length: u64) -> Self {
        Self { remaining: content_length, written: 0 }
    }

    /// Resets the encoder for a new `content_length` byte body.
    #[inline(always)]
    pub fn reset(&mut self, content_length: u64) {
        *self = Self::new(content_length);
    }

    /// Returns the number of payload bytes still expected.
    #[inline(always)]
    pub const fn remaining(&self) -> u64 {
        self.remaining
    }

    /// Returns total payload bytes written so far.
    #[inline(always)]
    pub const fn total_written(&self) -> u64 {
        self.written
    }

    /// Returns `true` when all declared `Content-Length` bytes have been written.
    #[inline(always)]
    pub const fn is_finished(&self) -> bool {
        self.remaining == 0
    }

    /// Writes `data` into `out`, rejecting writes that would exceed `Content-Length`.
    #[inline]
    pub fn write<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> {
        let len = data.len() as u64;
        if len > self.remaining {
            return Err(EncodeError::LengthOverflow);
        }
        if data.is_empty() {
            return Ok(0);
        }
        out.try_extend_from_slice(data)?;
        self.remaining -= len;
        self.written += len;
        Ok(data.len())
    }

    /// Verifies that all declared `Content-Length` bytes have been written.
    #[inline(always)]
    pub const fn finish(&self) -> Result<(), EncodeError> {
        if self.remaining == 0 {
            Ok(())
        } else {
            Err(EncodeError::IncompleteBody)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyEncoderInner {
    NoBody,
    ContentLength(ClEncoder),
    Chunked(ChunkedEncoder),
    CloseDelimited { written: u64, finished: bool },
}

/// Unified, stack-allocated outbound HTTP/1.1 body encoder with [`Self::reset`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyEncoder {
    inner: BodyEncoderInner,
}

impl BodyEncoder {
    /// Creates a new unified body encoder for `framing`.
    #[inline(always)]
    pub const fn new(framing: Framing) -> Self {
        let inner = match framing {
            Framing::NoBody => BodyEncoderInner::NoBody,
            Framing::ContentLength(n) => BodyEncoderInner::ContentLength(ClEncoder::new(n)),
            Framing::Chunked => BodyEncoderInner::Chunked(ChunkedEncoder::new()),
            Framing::CloseDelimited => BodyEncoderInner::CloseDelimited { written: 0, finished: false },
        };
        Self { inner }
    }

    /// Resets the encoder for a new `framing` mode.
    #[inline(always)]
    pub fn reset(&mut self, framing: Framing) {
        *self = Self::new(framing);
    }

    /// Returns the active [`Framing`] mode of this encoder.
    #[inline(always)]
    pub const fn framing(&self) -> Framing {
        match self.inner {
            BodyEncoderInner::NoBody => Framing::NoBody,
            BodyEncoderInner::ContentLength(c) => Framing::ContentLength(c.written + c.remaining),
            BodyEncoderInner::Chunked(_) => Framing::Chunked,
            BodyEncoderInner::CloseDelimited { .. } => Framing::CloseDelimited,
        }
    }

    /// Returns total unframed payload bytes written so far.
    #[inline(always)]
    pub const fn total_payload(&self) -> u64 {
        match self.inner {
            BodyEncoderInner::NoBody => 0,
            BodyEncoderInner::ContentLength(c) => c.total_written(),
            BodyEncoderInner::Chunked(c) => c.total_payload(),
            BodyEncoderInner::CloseDelimited { written, .. } => written,
        }
    }

    /// Returns total wire bytes written so far (including chunked framing overhead).
    #[inline(always)]
    pub const fn wire_written(&self) -> u64 {
        match self.inner {
            BodyEncoderInner::NoBody => 0,
            BodyEncoderInner::ContentLength(c) => c.total_written(),
            BodyEncoderInner::Chunked(c) => c.wire_written(),
            BodyEncoderInner::CloseDelimited { written, .. } => written,
        }
    }

    /// Returns `true` when the outbound body is complete.
    #[inline(always)]
    pub const fn is_finished(&self) -> bool {
        match self.inner {
            BodyEncoderInner::NoBody => true,
            BodyEncoderInner::ContentLength(c) => c.is_finished(),
            BodyEncoderInner::Chunked(c) => c.is_finished(),
            BodyEncoderInner::CloseDelimited { finished, .. } => finished,
        }
    }

    /// Writes `data` into `out` according to the active [`Framing`] mode, returning wire bytes written.
    #[inline]
    pub fn write<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> {
        match &mut self.inner {
            BodyEncoderInner::NoBody => {
                if data.is_empty() {
                    Ok(0)
                } else {
                    Err(EncodeError::LengthOverflow)
                }
            }
            BodyEncoderInner::ContentLength(c) => c.write(data, out),
            BodyEncoderInner::Chunked(c) => c.write_chunk(data, out),
            BodyEncoderInner::CloseDelimited { written, finished } => {
                if *finished {
                    return Err(EncodeError::AlreadyFinished);
                }
                if data.is_empty() {
                    return Ok(0);
                }
                out.try_extend_from_slice(data)?;
                *written += data.len() as u64;
                Ok(data.len())
            }
        }
    }

    /// Finishes the body (writing `0\r\n\r\n` for chunked, or checking `Content-Length` completion).
    #[inline]
    pub fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, EncodeError> {
        match &mut self.inner {
            BodyEncoderInner::NoBody => Ok(0),
            BodyEncoderInner::ContentLength(c) => {
                c.finish()?;
                Ok(0)
            }
            BodyEncoderInner::Chunked(c) => c.finish(out),
            BodyEncoderInner::CloseDelimited { finished, .. } => {
                if *finished {
                    return Err(EncodeError::AlreadyFinished);
                }
                *finished = true;
                Ok(0)
            }
        }
    }

    /// Finishes a chunked body with trailers (or behaves like [`Self::finish`] when `trailers` is empty for non-chunked modes).
    #[inline]
    pub fn finish_with_trailers<'a, S: ByteSink + ?Sized>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EncodeError> {
        match &mut self.inner {
            BodyEncoderInner::Chunked(c) => c.finish_with_trailers(trailers, out),
            _ => {
                if trailers.into_iter().next().is_some() {
                    return Err(EncodeError::InvalidTrailerName);
                }
                self.finish(out)
            }
        }
    }
}
