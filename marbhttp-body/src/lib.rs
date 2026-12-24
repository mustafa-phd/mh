//! marbhttp-body: zero-copy, zero-dependency, `no_std`-capable syntax-level HTTP/1.1 body decoder
//! and encoder coupled directly to `marbhttp-header` spans (CL slices, chunked pull/buffered/in-place,
//! close-delimited, and outbound chunked/CL encoding). Secure policy checks live exclusively in
//! `marbhttp-body-secure`.
//!
//! # Unified streaming `BodyDecoder` with `reset`
//! ```
//! use marbhttp_body::{BodyConfig, BodyDecoder, Framing, Step};
//! let cfg = BodyConfig::new().with_max_body(1024);
//! let mut dec = BodyDecoder::new(Framing::ContentLength(5), cfg).unwrap();
//! assert_eq!(dec.step(b"hello"), Ok(Step::Data { data: b"hello", consumed: 5 }));
//! assert!(matches!(dec.step(b""), Ok(Step::End { consumed: 0, .. })));
//! dec.reset(Framing::Chunked).unwrap();
//! let wire = b"3\r\nabc\r\n0\r\n\r\n";
//! let Step::Data { data, consumed } = dec.step(wire).unwrap() else { unreachable!() };
//! assert_eq!(data, b"abc");
//! assert!(matches!(dec.step(&wire[consumed..]), Ok(Step::End { .. })));
//! ```
//!
//! # In-place chunked decoding and `TrailerIter`
//! ```
//! use marbhttp_body::{BodyConfig, Trailer, TrailerIter, decode_chunked_in_place};
//! let cfg = BodyConfig::new();
//! let mut buf = *b"5\r\nhello\r\n0\r\nX-Check: ok\r\n\r\n";
//! let dec = decode_chunked_in_place(&mut buf, &cfg).unwrap();
//! assert_eq!(dec.body(&buf), b"hello");
//! let mut it = TrailerIter::new(dec.trailers(&buf), cfg);
//! assert_eq!(it.next(), Some(Ok(Trailer { name: b"X-Check", value: b"ok" })));
//! ```
//!
//! # Slice-based framing with `marbhttp-header`
//! ```
//! use marbhttp_body::{BodyConfig, BodyDecoder, Framing, Step, framing_from_request_headers};
//! use marbhttp_header::{EMPTY_HEADER, Request};
//! let raw = b"POST /upload HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello";
//! let mut hdrs = [EMPTY_HEADER; 8];
//! let mut req = Request::new(&mut hdrs);
//! let head_len = req.parse(raw).unwrap().unwrap();
//! assert_eq!(framing_from_request_headers(req.headers, req.version.unwrap()), Ok(Framing::ContentLength(5)));
//! let mut dec = BodyDecoder::from_request_headers(req.headers, req.version.unwrap(), BodyConfig::new()).unwrap();
//! assert_eq!(dec.step(&raw[head_len..]), Ok(Step::Data { data: b"hello", consumed: 5 }));
//! ```
//!
//! # Streaming `ChunkedDecoder` across split buffers
//! ```
//! use marbhttp_body::{BodyConfig, ChunkedDecoder, Step};
//! let mut dec = ChunkedDecoder::new(BodyConfig::new());
//! let (p1, p2) = (b"5\r\nhel", b"lo\r\n0\r\n\r\n");
//! assert_eq!(dec.step(p1), Ok(Step::Data { data: b"hel", consumed: 6 }));
//! assert_eq!(dec.step(p2), Ok(Step::Data { data: b"lo", consumed: 4 }));
//! assert_eq!(dec.step(&p2[4..]), Ok(Step::End { trailers: &[], consumed: 5 }));
//! ```
//!
//! # Response framing with `RequestMethod::Head`
//! ```
//! use marbhttp_body::{Framing, RequestMethod, framing_from_response_headers};
//! use marbhttp_header::Header;
//! let hdrs = [Header { name: "Content-Length", value: b"1024" }];
//! assert_eq!(framing_from_response_headers(&hdrs, 1, 200, RequestMethod::Head), Ok(Framing::NoBody));
//! assert_eq!(framing_from_response_headers(&hdrs, 1, 200, RequestMethod::Other), Ok(Framing::ContentLength(1024)));
//! ```
//!
//! # Outbound HTTP/1.1 chunked body encoding
//! ```
//! use marbhttp_body::{ChunkedEncoder, SliceSink};
//! let mut buf = [0u8; 64];
//! let mut sink = SliceSink::new(&mut buf);
//! let mut enc = ChunkedEncoder::new();
//! enc.write_chunk(b"hello", &mut sink).unwrap();
//! enc.finish(&mut sink).unwrap();
//! assert_eq!(sink.as_slice(), b"5\r\nhello\r\n0\r\n\r\n");
//! ```
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[doc(hidden)]
#[macro_export]
macro_rules! define_body_error {
    ($(#[$em:meta])* $name:ident { $($(#[$vm:meta])* $v:ident => $msg:literal),* $(,)? }) => {
        $(#[$em])*
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name { $($(#[$vm])* $v),* }
        impl core::fmt::Display for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(match *self { $(Self::$v => $msg),* })
            }
        }
        impl core::error::Error for $name {}
    };
}

/// Zero-copy, `no_std`, safe outbound HTTP/1.1 body encoders (chunked transfer-encoding,
/// Content-Length framing, and unified [`BodyEncoder`]) targeting any [`ByteSink`].
pub mod encode {
    use marbhttp_header_secure::{value_control_free, ByteSink, SinkOverflow, TE_TOKEN_CHARS};

    use crate::{response_has_no_body, Framing, RequestMethod};

    crate::define_body_error!(
        /// Errors returned by outbound HTTP/1.1 body encoders.
        EncodeError {
            /// Destination [`ByteSink`] did not have enough capacity.
            SinkOverflow => "destination byte sink overflow",
            /// Encoder has already finished and cannot accept more data or another terminator.
            AlreadyFinished => "body encoder already finished",
            /// Attempted to write more payload bytes than declared by `Content-Length` (or to a `NoBody` encoder).
            LengthOverflow => "body exceeds declared Content-Length",
            /// [`ClEncoder::finish`] or [`BodyEncoder::finish`] was called before all declared `Content-Length` bytes were written.
            IncompleteBody => "body shorter than declared Content-Length",
            /// Trailer header name is empty or contains invalid RFC 9110 `tchar` bytes.
            InvalidTrailerName => "invalid HTTP trailer header name",
            /// Trailer header value contains forbidden control bytes (`\r`, `\n`, `\0`, or CTLs).
            InvalidTrailerValue => "invalid HTTP trailer header value",
            /// Trailer header is forbidden by security policy (RFC 9110 §6.5.1, underscore policy, limits, or allowlist).
            ForbiddenTrailer => "forbidden HTTP trailer header",
            /// Outbound framing parameters violate RFC 9112 (e.g., invalid HTTP version/status, HTTP/1.0 chunked, or CL+chunked conflict).
            InvalidFraming => "invalid outbound HTTP body framing",
        }
    );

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

    #[inline(always)]
    const fn format_chunk_header(mut n: usize) -> ([u8; 18], u8) {
        let mut hdr = [0u8; 18];
        if n == 0 {
            return (hdr, 18);
        }
        let mut pos = 16usize;
        while n != 0 {
            pos -= 1;
            hdr[pos] = HEX_LOWER[n & 0xF];
            n >>= 4;
        }
        hdr[16] = b'\r';
        hdr[17] = b'\n';
        (hdr, pos as u8)
    }

    /// Returns the exact wire byte length of a single chunk frame for `payload_len` bytes,
    /// or `0` when `payload_len == 0` (empty slices emit no chunk frame).
    #[inline(always)]
    pub const fn chunk_encoded_len(payload_len: usize) -> usize {
        if payload_len == 0 {
            0
        } else {
            hex_len(payload_len).saturating_add(4).saturating_add(payload_len)
        }
    }

    const SUFFIX_NONE: u8 = 0;
    const SUFFIX_CRLF: u8 = 1;
    const SUFFIX_FINAL_CHUNK: u8 = 2;
    const SUFFIX_EMPTY_FINAL: u8 = 3;

    /// Stack-allocated, zero-copy HTTP/1.1 vectored body frame (`prefix` + `payload` + `suffix`)
    /// suitable for `write_vectored` without copying payload bytes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct VectoredChunk<'a> {
        hdr: [u8; 18],
        hdr_start: u8,
        suffix_kind: u8,
        payload: &'a [u8],
    }

    impl<'a> VectoredChunk<'a> {
        /// Frames `payload` into stack-formatted prefix + borrowed payload + CRLF suffix slices.
        ///
        /// An empty `payload` produces an empty frame (`wire_len() == 0`) with empty slices.
        #[inline(always)]
        pub const fn new(payload: &'a [u8]) -> Self {
            let (hdr, hdr_start) = format_chunk_header(payload.len());
            Self { hdr, hdr_start, suffix_kind: if payload.is_empty() { SUFFIX_NONE } else { SUFFIX_CRLF }, payload }
        }

        /// Frames the final `payload` coalesced with the terminating `0\r\n\r\n` chunk in one vectored write.
        ///
        /// When `payload` is empty, emits only the 5-byte `0\r\n\r\n` terminator in [`Self::suffix`].
        #[inline(always)]
        pub const fn new_final(payload: &'a [u8]) -> Self {
            let (hdr, hdr_start) = format_chunk_header(payload.len());
            Self { hdr, hdr_start, suffix_kind: if payload.is_empty() { SUFFIX_EMPTY_FINAL } else { SUFFIX_FINAL_CHUNK }, payload }
        }

        #[inline(always)]
        pub(crate) const fn raw(payload: &'a [u8]) -> Self {
            Self { hdr: [0u8; 18], hdr_start: 18, suffix_kind: SUFFIX_NONE, payload }
        }

        /// Returns the stack-formatted `<hex-len>\r\n` prefix slice (empty for raw or empty frames).
        #[inline(always)]
        pub fn prefix(&self) -> &[u8] {
            &self.hdr[self.hdr_start as usize..]
        }

        /// Returns the borrowed payload slice without copying.
        #[inline(always)]
        pub const fn payload(&self) -> &'a [u8] {
            self.payload
        }

        /// Returns the trailing frame suffix slice (`""`, `"\r\n"`, `"\r\n0\r\n\r\n"`, or `"0\r\n\r\n"`).
        #[inline(always)]
        pub const fn suffix(&self) -> &'static [u8] {
            match self.suffix_kind {
                SUFFIX_CRLF => b"\r\n",
                SUFFIX_FINAL_CHUNK => b"\r\n0\r\n\r\n",
                SUFFIX_EMPTY_FINAL => b"0\r\n\r\n",
                _ => b"",
            }
        }

        /// Returns `true` if this frame includes the terminating `0\r\n\r\n` chunk.
        #[inline(always)]
        pub const fn is_final(&self) -> bool {
            self.suffix_kind >= SUFFIX_FINAL_CHUNK
        }

        /// Returns `true` if this frame emits zero wire bytes.
        #[inline(always)]
        pub const fn is_empty(&self) -> bool {
            self.wire_len() == 0
        }

        /// Returns the total framed wire length in bytes (`0` when empty).
        #[inline(always)]
        pub const fn wire_len(&self) -> usize {
            (18 - self.hdr_start as usize).saturating_add(self.payload.len()).saturating_add(self.suffix().len())
        }

        /// Returns `[prefix, payload, suffix]` slices for zero-copy vectored writes.
        #[inline(always)]
        pub fn slices(&self) -> [&[u8]; 3] {
            [self.prefix(), self.payload, self.suffix()]
        }

        /// Returns `[IoSlice; 3]` ready for `std::io::Write::write_vectored`.
        #[cfg(feature = "std")]
        #[inline(always)]
        pub fn io_slices(&self) -> [std::io::IoSlice<'_>; 3] {
            [std::io::IoSlice::new(self.prefix()), std::io::IoSlice::new(self.payload), std::io::IoSlice::new(self.suffix())]
        }
    }

    /// Creates a zero-copy [`VectoredChunk`] frame for `payload` without copying payload bytes.
    #[inline(always)]
    pub const fn frame_chunk_vectored<'a>(payload: &'a [u8]) -> VectoredChunk<'a> {
        VectoredChunk::new(payload)
    }

    /// Creates a zero-copy [`VectoredChunk`] coalescing `payload` with the terminating `0\r\n\r\n` chunk.
    #[inline(always)]
    pub const fn frame_final_chunk_vectored<'a>(payload: &'a [u8]) -> VectoredChunk<'a> {
        VectoredChunk::new_final(payload)
    }

    /// Derives RFC 9112 outbound response [`Framing`] from HTTP minor `version` (`0` = 1.0, `1` = 1.1),
    /// `status` code, originating `method`, and optional `content_length` (never emitting HTTP/1.0 chunked).
    #[inline(always)]
    pub const fn outbound_response_framing(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>) -> Result<Framing, EncodeError> {
        if version > 1 || status < 100 || status > 999 {
            return Err(EncodeError::InvalidFraming);
        }
        if (status < 200 || status == 204) && content_length.is_some() {
            return Err(EncodeError::InvalidFraming);
        }
        if response_has_no_body(status, method) {
            return Ok(Framing::NoBody);
        }
        match content_length {
            Some(n) => Ok(Framing::ContentLength(n)),
            None if version == 1 => Ok(Framing::Chunked),
            None => Ok(Framing::CloseDelimited),
        }
    }

    /// Derives RFC 9112 outbound request [`Framing`] from HTTP minor `version`, optional `content_length`,
    /// and `chunked` flag (rejecting HTTP/1.0 chunked and CL+chunked conflicts).
    #[inline(always)]
    pub const fn outbound_request_framing(version: u8, content_length: Option<u64>, chunked: bool) -> Result<Framing, EncodeError> {
        if version > 1 || (chunked && (version == 0 || content_length.is_some())) {
            return Err(EncodeError::InvalidFraming);
        }
        if chunked {
            Ok(Framing::Chunked)
        } else if let Some(n) = content_length {
            Ok(Framing::ContentLength(n))
        } else {
            Ok(Framing::NoBody)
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
        let (hdr, pos) = format_chunk_header(data.len());
        let hdr_slice = &hdr[pos as usize..];
        let total = hdr_slice.len().saturating_add(data.len()).saturating_add(2);
        if total <= 256 {
            let mut tmp = [0u8; 256];
            let hl = hdr_slice.len();
            tmp[..hl].copy_from_slice(hdr_slice);
            tmp[hl..hl + data.len()].copy_from_slice(data);
            tmp[hl + data.len()] = b'\r';
            tmp[hl + data.len() + 1] = b'\n';
            out.try_extend_from_slice(&tmp[..total])?;
            return Ok(total);
        }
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

    /// Policy-checked terminating chunk (`0\r\n`) + trailers + final `\r\n` writer with atomic rollback.
    #[doc(hidden)]
    #[inline]
    pub fn encode_chunk_end_with_trailers_checked<'a, S: ByteSink + ?Sized, F>(trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, mut check: F) -> Result<usize, EncodeError>
    where
        F: FnMut(usize, &[u8], &[u8]) -> Result<(), EncodeError>,
    {
        let mut iter = trailers.into_iter();
        let Some(first) = iter.next() else {
            return encode_chunk_end(out);
        };
        let start = out.len();
        let res = (|| -> Result<(), EncodeError> {
            out.reserve(32);
            out.try_extend_from_slice(b"0\r\n")?;
            let mut count = 0usize;
            for (name, value) in core::iter::once(first).chain(iter) {
                count += 1;
                if name.is_empty() || !name.iter().all(|&b| TE_TOKEN_CHARS[b as usize]) {
                    return Err(EncodeError::InvalidTrailerName);
                }
                if !value_control_free(value) {
                    return Err(EncodeError::InvalidTrailerValue);
                }
                check(count, name, value)?;
                let line_len = name.len().saturating_add(value.len()).saturating_add(4);
                if line_len <= 256 {
                    let mut line = [0u8; 256];
                    let nl = name.len();
                    line[..nl].copy_from_slice(name);
                    line[nl] = b':';
                    line[nl + 1] = b' ';
                    line[nl + 2..nl + 2 + value.len()].copy_from_slice(value);
                    line[line_len - 2] = b'\r';
                    line[line_len - 1] = b'\n';
                    out.try_extend_from_slice(&line[..line_len])?;
                } else {
                    out.reserve(line_len + 2);
                    out.try_extend_from_slice(name)?;
                    out.try_extend_from_slice(b": ")?;
                    out.try_extend_from_slice(value)?;
                    out.try_extend_from_slice(b"\r\n")?;
                }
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

    /// Writes the terminating chunk (`0\r\n`), validated RFC 9110 trailer lines, and final `\r\n` into `out`.
    ///
    /// Rejects empty or non-`tchar` trailer names and control bytes in trailer values, rolling back
    /// `out` to its prior length on any error.
    #[inline]
    pub fn encode_chunk_end_with_trailers<'a, S: ByteSink + ?Sized>(trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EncodeError> {
        encode_chunk_end_with_trailers_checked(trailers, out, |_, _, _| Ok(()))
    }

    /// Policy hook validating outbound HTTP trailer headers (no-op for syntax-only `marbhttp-body`,
    /// RFC 9110 §6.5.1 + optional allowlist for `marbhttp-body-secure`).
    #[doc(hidden)]
    pub trait EncodePolicy: Copy {
        /// Validates one outbound trailer `(count, name, value)` after basic syntax checks.
        fn check_trailer(&self, count: usize, name: &[u8], value: &[u8]) -> Result<(), EncodeError>;
    }

    impl EncodePolicy for () {
        #[inline(always)]
        fn check_trailer(&self, _: usize, _: &[u8], _: &[u8]) -> Result<(), EncodeError> {
            Ok(())
        }
    }

    /// Stateful, zero-allocation HTTP/1.1 chunked transfer-encoding writer parameterized by [`EncodePolicy`].
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ChunkedEncoder<P = ()> {
        payload_written: u64,
        wire_written: u64,
        finished: bool,
        policy: P,
    }

    impl ChunkedEncoder<()> {
        /// Creates a new chunked encoder.
        #[inline(always)]
        pub const fn new() -> Self {
            Self::with_policy(())
        }
    }

    impl<P: EncodePolicy> ChunkedEncoder<P> {
        /// Creates a new chunked encoder with the given trailer [`EncodePolicy`].
        #[inline(always)]
        pub const fn with_policy(policy: P) -> Self {
            Self { payload_written: 0, wire_written: 0, finished: false, policy }
        }
        /// Returns a copy of the encoder's policy.
        #[inline(always)]
        pub const fn policy(&self) -> P {
            self.policy
        }
        /// Replaces the encoder's policy and returns `self`.
        #[inline(always)]
        pub const fn set_policy(mut self, policy: P) -> Self {
            self.policy = policy;
            self
        }
        /// Resets the encoder for reuse on a new message while preserving policy.
        #[inline(always)]
        pub fn reset(&mut self) {
            (self.payload_written, self.wire_written, self.finished) = (0, 0, false);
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
        /// Frames `payload` as a zero-copy [`VectoredChunk`] without copying payload bytes.
        #[inline]
        pub fn frame_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EncodeError> {
            if self.finished {
                return Err(EncodeError::AlreadyFinished);
            }
            let frame = VectoredChunk::new(payload);
            self.payload_written += payload.len() as u64;
            self.wire_written += frame.wire_len() as u64;
            Ok(frame)
        }
        /// Frames the final `payload` coalesced with `0\r\n\r\n` as a zero-copy [`VectoredChunk`], marking the encoder finished.
        #[inline]
        pub fn frame_final_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EncodeError> {
            if self.finished {
                return Err(EncodeError::AlreadyFinished);
            }
            let frame = VectoredChunk::new_final(payload);
            self.payload_written += payload.len() as u64;
            self.wire_written += frame.wire_len() as u64;
            self.finished = true;
            Ok(frame)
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
        /// Writes the terminating chunk and policy-checked trailer lines into `out`, marking the encoder finished.
        #[doc(hidden)]
        #[inline]
        pub fn finish_with_trailers_checked<'a, S: ByteSink + ?Sized, F>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, check: F) -> Result<usize, EncodeError>
        where
            F: FnMut(usize, &[u8], &[u8]) -> Result<(), EncodeError>,
        {
            if self.finished {
                return Err(EncodeError::AlreadyFinished);
            }
            let n = encode_chunk_end_with_trailers_checked(trailers, out, check)?;
            self.wire_written += n as u64;
            self.finished = true;
            Ok(n)
        }
        /// Writes the terminating chunk and validated trailer lines into `out`, marking the encoder finished.
        #[inline]
        pub fn finish_with_trailers<'a, S: ByteSink + ?Sized>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EncodeError> {
            let policy = self.policy;
            self.finish_with_trailers_checked(trailers, out, |n, name, val| policy.check_trailer(n, name, val))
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
    enum BodyEncoderInner<P> {
        NoBody { finished: bool },
        ContentLength { enc: ClEncoder, finished: bool },
        Chunked(ChunkedEncoder<P>),
        CloseDelimited { written: u64, finished: bool },
    }

    /// Unified, stack-allocated outbound HTTP/1.1 body encoder with [`Self::reset`] parameterized by [`EncodePolicy`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct BodyEncoder<P = ()> {
        inner: BodyEncoderInner<P>,
        policy: P,
    }

    impl BodyEncoder<()> {
        /// Creates a new unified body encoder for `framing`.
        #[inline(always)]
        pub const fn new(framing: Framing) -> Self {
            Self::with_policy(framing, ())
        }
        /// Derives RFC 9112 outbound response framing and constructs a [`BodyEncoder`].
        #[inline(always)]
        pub const fn for_response(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>) -> Result<Self, EncodeError> {
            Self::for_response_with_policy(version, status, method, content_length, ())
        }
        /// Derives RFC 9112 outbound request framing and constructs a [`BodyEncoder`].
        #[inline(always)]
        pub const fn for_request(version: u8, content_length: Option<u64>, chunked: bool) -> Result<Self, EncodeError> {
            Self::for_request_with_policy(version, content_length, chunked, ())
        }
    }

    impl<P: EncodePolicy> BodyEncoder<P> {
        /// Creates a new unified body encoder for `framing` and trailer [`EncodePolicy`].
        #[inline(always)]
        pub const fn with_policy(framing: Framing, policy: P) -> Self {
            let inner = match framing {
                Framing::NoBody => BodyEncoderInner::NoBody { finished: false },
                Framing::ContentLength(n) => BodyEncoderInner::ContentLength { enc: ClEncoder::new(n), finished: false },
                Framing::Chunked => BodyEncoderInner::Chunked(ChunkedEncoder::with_policy(policy)),
                Framing::CloseDelimited => BodyEncoderInner::CloseDelimited { written: 0, finished: false },
            };
            Self { inner, policy }
        }
        /// Derives RFC 9112 outbound response framing and constructs a [`BodyEncoder`] with `policy`.
        #[inline(always)]
        pub const fn for_response_with_policy(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>, policy: P) -> Result<Self, EncodeError> {
            match outbound_response_framing(version, status, method, content_length) {
                Ok(f) => Ok(Self::with_policy(f, policy)),
                Err(e) => Err(e),
            }
        }
        /// Derives RFC 9112 outbound request framing and constructs a [`BodyEncoder`] with `policy`.
        #[inline(always)]
        pub const fn for_request_with_policy(version: u8, content_length: Option<u64>, chunked: bool, policy: P) -> Result<Self, EncodeError> {
            match outbound_request_framing(version, content_length, chunked) {
                Ok(f) => Ok(Self::with_policy(f, policy)),
                Err(e) => Err(e),
            }
        }
        /// Returns a copy of the encoder's policy.
        #[inline(always)]
        pub const fn policy(&self) -> P {
            self.policy
        }
        /// Replaces the encoder's policy and returns `self`.
        #[inline(always)]
        pub const fn set_policy(mut self, policy: P) -> Self {
            self.policy = policy;
            if let BodyEncoderInner::Chunked(c) = self.inner {
                self.inner = BodyEncoderInner::Chunked(c.set_policy(policy));
            }
            self
        }
        /// Resets the encoder for a new `framing` mode while preserving policy.
        #[inline(always)]
        pub fn reset(&mut self, framing: Framing) {
            *self = Self::with_policy(framing, self.policy);
        }

        /// Returns the active [`Framing`] mode of this encoder.
        #[inline(always)]
        pub const fn framing(&self) -> Framing {
            match self.inner {
                BodyEncoderInner::NoBody { .. } => Framing::NoBody,
                BodyEncoderInner::ContentLength { enc: c, .. } => Framing::ContentLength(c.written + c.remaining),
                BodyEncoderInner::Chunked(_) => Framing::Chunked,
                BodyEncoderInner::CloseDelimited { .. } => Framing::CloseDelimited,
            }
        }

        /// Returns total unframed payload bytes written so far.
        #[inline(always)]
        pub const fn total_payload(&self) -> u64 {
            match self.inner {
                BodyEncoderInner::NoBody { .. } => 0,
                BodyEncoderInner::ContentLength { enc: c, .. } => c.total_written(),
                BodyEncoderInner::Chunked(c) => c.total_payload(),
                BodyEncoderInner::CloseDelimited { written, .. } => written,
            }
        }

        /// Returns total wire bytes written so far (including chunked framing overhead).
        #[inline(always)]
        pub const fn wire_written(&self) -> u64 {
            match self.inner {
                BodyEncoderInner::NoBody { .. } => 0,
                BodyEncoderInner::ContentLength { enc: c, .. } => c.total_written(),
                BodyEncoderInner::Chunked(c) => c.wire_written(),
                BodyEncoderInner::CloseDelimited { written, .. } => written,
            }
        }

        /// Returns `true` when the outbound body is complete.
        #[inline(always)]
        pub const fn is_finished(&self) -> bool {
            match self.inner {
                BodyEncoderInner::NoBody { .. } => true,
                BodyEncoderInner::ContentLength { enc: c, .. } => c.is_finished(),
                BodyEncoderInner::Chunked(c) => c.is_finished(),
                BodyEncoderInner::CloseDelimited { finished, .. } => finished,
            }
        }

        #[inline(always)]
        const fn is_explicitly_finished(&self) -> bool {
            match self.inner {
                BodyEncoderInner::NoBody { finished } | BodyEncoderInner::ContentLength { finished, .. } | BodyEncoderInner::CloseDelimited { finished, .. } => finished,
                BodyEncoderInner::Chunked(c) => c.is_finished(),
            }
        }

        #[inline]
        fn frame_inner<'a>(&mut self, payload: &'a [u8], is_final: bool) -> Result<VectoredChunk<'a>, EncodeError> {
            match &mut self.inner {
                BodyEncoderInner::Chunked(c) => {
                    if is_final {
                        c.frame_final_chunk(payload)
                    } else {
                        c.frame_chunk(payload)
                    }
                }
                BodyEncoderInner::NoBody { finished } => {
                    if *finished {
                        return Err(EncodeError::AlreadyFinished);
                    }
                    if !payload.is_empty() {
                        return Err(EncodeError::LengthOverflow);
                    }
                    *finished |= is_final;
                    Ok(VectoredChunk::raw(b""))
                }
                BodyEncoderInner::ContentLength { enc, finished } => {
                    if *finished {
                        return Err(EncodeError::AlreadyFinished);
                    }
                    let len = payload.len() as u64;
                    if len > enc.remaining {
                        return Err(EncodeError::LengthOverflow);
                    }
                    if is_final && len < enc.remaining {
                        return Err(EncodeError::IncompleteBody);
                    }
                    enc.remaining -= len;
                    enc.written += len;
                    *finished |= is_final;
                    Ok(VectoredChunk::raw(payload))
                }
                BodyEncoderInner::CloseDelimited { written, finished } => {
                    if *finished {
                        return Err(EncodeError::AlreadyFinished);
                    }
                    *written += payload.len() as u64;
                    *finished |= is_final;
                    Ok(VectoredChunk::raw(payload))
                }
            }
        }

        /// Frames `payload` as a zero-copy [`VectoredChunk`] according to the active [`Framing`] mode.
        #[inline]
        pub fn frame_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EncodeError> {
            self.frame_inner(payload, false)
        }

        /// Frames the final `payload` as a zero-copy [`VectoredChunk`] (coalescing `0\r\n\r\n` when chunked) and marks the encoder finished.
        #[inline]
        pub fn frame_final_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EncodeError> {
            self.frame_inner(payload, true)
        }

        /// Writes `data` into `out` according to the active [`Framing`] mode, returning wire bytes written.
        #[inline]
        pub fn write<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> {
            match &mut self.inner {
                BodyEncoderInner::NoBody { finished } => {
                    if *finished {
                        Err(EncodeError::AlreadyFinished)
                    } else if data.is_empty() {
                        Ok(0)
                    } else {
                        Err(EncodeError::LengthOverflow)
                    }
                }
                BodyEncoderInner::ContentLength { enc, finished } => {
                    if *finished {
                        Err(EncodeError::AlreadyFinished)
                    } else {
                        enc.write(data, out)
                    }
                }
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
                BodyEncoderInner::Chunked(c) => c.finish(out),
                BodyEncoderInner::NoBody { finished } | BodyEncoderInner::CloseDelimited { finished, .. } => {
                    if *finished {
                        return Err(EncodeError::AlreadyFinished);
                    }
                    *finished = true;
                    Ok(0)
                }
                BodyEncoderInner::ContentLength { enc, finished } => {
                    if *finished {
                        return Err(EncodeError::AlreadyFinished);
                    }
                    enc.finish()?;
                    *finished = true;
                    Ok(0)
                }
            }
        }

        /// Finishes a chunked body with policy-checked trailers (or behaves like [`Self::finish`] when `trailers` is empty for non-chunked modes).
        #[doc(hidden)]
        #[inline]
        pub fn finish_with_trailers_checked<'a, S: ByteSink + ?Sized, F>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S, check: F) -> Result<usize, EncodeError>
        where
            F: FnMut(usize, &[u8], &[u8]) -> Result<(), EncodeError>,
        {
            match &mut self.inner {
                BodyEncoderInner::Chunked(c) => c.finish_with_trailers_checked(trailers, out, check),
                _ => {
                    if self.is_explicitly_finished() {
                        return Err(EncodeError::AlreadyFinished);
                    }
                    if trailers.into_iter().next().is_some() {
                        return Err(EncodeError::InvalidTrailerName);
                    }
                    self.finish(out)
                }
            }
        }

        /// Finishes a chunked body with trailers (or behaves like [`Self::finish`] when `trailers` is empty for non-chunked modes).
        #[inline]
        pub fn finish_with_trailers<'a, S: ByteSink + ?Sized>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EncodeError> {
            let policy = self.policy;
            self.finish_with_trailers_checked(trailers, out, |n, name, val| policy.check_trailer(n, name, val))
        }
    }
}

use core::marker::PhantomData;
use core::mem::MaybeUninit;

use marbhttp_header::span::{parse_headers_uninit, Header as SpanHeader, RequestN, ResponseN};
use marbhttp_header::Header as SliceHeader;
use marbhttp_header_secure::_swar::{is_content_length_14, is_transfer_encoding_17};
use marbhttp_header_secure::{parse_content_length, trim_ows, SecureOutcome, SecureResponseOutcome, TE_TOKEN_CHARS};

pub use crate::encode::{
    chunk_encoded_len, encode_chunk, encode_chunk_end, encode_chunk_end_with_trailers, frame_chunk_vectored, frame_final_chunk_vectored, outbound_request_framing, outbound_response_framing, BodyEncoder, ChunkedEncoder,
    ClEncoder, EncodeError, EncodePolicy, VectoredChunk,
};
pub use marbhttp_header_secure::{ByteSink, SinkOverflow, SliceSink};

use {BodyError as BE, ChunkPullState as PS};

type R<T> = Result<T, BodyError>;

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_LT_0E: u64 = 0x0E0E_0E0E_0E0E_0E0E;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
const SWAR_COLON: u64 = 0x3A3A_3A3A_3A3A_3A3A;
const CRLF_U16: u16 = u16::from_le_bytes(*b"\r\n");

#[doc(hidden)]
#[inline(always)]
pub const fn starts_with_crlf(s: &[u8]) -> bool {
    s.len() >= 2 && u16::from_le_bytes([s[0], s[1]]) == CRLF_U16
}

#[inline(always)]
const fn hex_val(b: u8) -> u8 {
    let dec = b.wrapping_sub(b'0');
    let alpha = (b | 0x20).wrapping_sub(b'a');
    if dec < 10 {
        dec
    } else if alpha < 6 {
        alpha + 10
    } else {
        0xFF
    }
}

define_body_error!(
    /// Errors returned by the syntax-level HTTP body decoders.
    BodyError {
        /// Incomplete HTTP body.
        Incomplete => "incomplete HTTP body",
        /// Malformed chunk size.
        MalformedChunkSize => "malformed chunk size",
        /// Chunk size overflow.
        ChunkSizeOverflow => "chunk size overflow",
        /// Malformed chunk extension.
        MalformedChunkExtension => "malformed chunk extension",
        /// Missing chunk terminator.
        MissingChunkTerminator => "missing chunk terminator",
        /// Malformed trailer.
        MalformedTrailer => "malformed trailer",
        /// Body exceeds configured maximum size.
        BodyTooLarge => "body exceeds configured maximum size",
        /// Malformed Content-Length header.
        MalformedContentLength => "malformed Content-Length header",
        /// Conflicting HTTP body framing headers.
        FramingConflict => "conflicting HTTP body framing headers",
        /// Chunked framing overhead exceeds limit.
        OverheadTooLarge => "chunked framing overhead exceeds limit",
    }
);

/// HTTP request method category relevant to RFC 9112 §6.3 response framing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestMethod {
    /// Any method other than `HEAD` or `CONNECT`.
    Other,
    /// HTTP `HEAD` request (responses carry no body).
    Head,
    /// HTTP `CONNECT` request (2xx responses carry no body).
    Connect,
}

impl RequestMethod {
    /// Classifies raw HTTP request method bytes (`b"HEAD"`, `b"CONNECT"`, or `Other`).
    #[inline(always)]
    pub const fn from_bytes(m: &[u8]) -> Self {
        match m {
            b"HEAD" => Self::Head,
            b"CONNECT" => Self::Connect,
            _ => Self::Other,
        }
    }
}

/// Framing decided from an already-parsed HTTP head without re-parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// Message carries no body.
    NoBody,
    /// Fixed-length body delimited by `Content-Length`.
    ContentLength(u64),
    /// Chunked transfer-coding body.
    Chunked,
    /// Response body terminated by connection EOF.
    CloseDelimited,
}

#[doc(hidden)]
#[macro_export]
macro_rules! define_config_builders {
    ($(#[$sm:meta])* $name:ident { $($(#[$m:meta])* $f:ident : $t:ty = $d:expr => $w:ident),* $(,)? }) => {
        $(#[$sm])*
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $name { $($(#[$m])* pub $f: $t),* }
        impl $name {
            /// Creates a new configuration with secure defaults.
            #[inline(always)]
            pub const fn new() -> Self { Self { $($f: $d),* } }
            $($(#[$m])* #[inline(always)] pub const fn $w(mut self, $f: $t) -> Self { self.$f = $f; self })*
        }
        impl Default for $name {
            #[inline(always)]
            fn default() -> Self { Self::new() }
        }
    };
}

define_config_builders!(
    /// Secure-by-default limits for body decoding.
    BodyConfig {
    /// Maximum decoded body size in bytes (default: 16 MiB).
    max_body: u64 = 16 * 1024 * 1024 => with_max_body,
    /// Maximum chunk-extension byte length (default: 1024).
    max_extension: usize = 1024 => with_max_extension,
    /// Require strict `\r\n` line terminators (default: `true`).
    strict_crlf: bool = true => with_strict_crlf,
    /// Maximum number of trailer header lines (default: 64).
    max_trailers: usize = 64 => with_max_trailers,
    /// Maximum byte length of a single trailer line (default: 8192).
    max_trailer_line: usize = 8192 => with_max_trailer_line,
    /// Accept RFC 9112 stacked `Transfer-Encoding` lists ending in a single `chunked` (default: `false`).
    allow_te_list: bool = false => with_allow_te_list,
});

/// One step from the explicit-advance pull API (`step()`), carrying exact `consumed` input bytes.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step<'a> {
    /// Decoded payload slice and total wire bytes consumed.
    Data {
        /// Zero-copy slice of decoded body bytes.
        data: &'a [u8],
        /// Number of input bytes to advance before the next `step()` call.
        consumed: usize,
    },
    /// Body finished; carries raw trailer block slice and total wire bytes consumed.
    End {
        /// Raw validated trailer block slice (empty if none).
        trailers: &'a [u8],
        /// Number of input bytes to advance past the body terminator.
        consumed: usize,
    },
    /// Need more input bytes; advance caller buffer by `consumed` first.
    Incomplete {
        /// Number of input bytes already consumed before stalling.
        consumed: usize,
    },
}

/// Outcome of a bounded [`BodyDecoder::drain`] call.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrainStep {
    /// Body finished cleanly within the drain budget; advance caller buffer by `consumed`.
    Done {
        /// Total input wire bytes consumed from `buf`.
        consumed: usize,
    },
    /// More input bytes are needed to finish draining; advance caller buffer by `consumed`.
    Incomplete {
        /// Total input wire bytes consumed from `buf`.
        consumed: usize,
    },
    /// Drain budget was exhausted (or body is close-delimited / errored) before completion; close the connection.
    LimitExceeded {
        /// Total input wire bytes consumed from `buf` before stopping.
        consumed: usize,
    },
}

/// Result of buffered chunked decoding with `consumed` bytes and raw `trailers` slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedChunked<'a> {
    /// Total wire bytes consumed from the input buffer.
    pub consumed: usize,
    /// Raw validated trailer block slice (empty if none).
    pub trailers: &'a [u8],
}

/// One parsed HTTP trailer header (`name` and OWS-trimmed `value`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trailer<'a> {
    /// Trailer field name bytes.
    pub name: &'a [u8],
    /// OWS-trimmed trailer field value bytes.
    pub value: &'a [u8],
}

/// One step from [`InPlaceChunkedDecoder::step`].
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InPlaceStep {
    /// Need more input bytes; decoded payload is compacted into `&buf[..written]`.
    Incomplete {
        /// Decoded payload bytes compacted at the start of the buffer.
        written: usize,
        /// Input wire bytes consumed from the start of the buffer.
        consumed: usize,
    },
    /// Body finished; payload is in `&buf[..written]` and raw trailers in `&buf[trailers_start..trailers_end]`.
    End {
        /// Decoded payload bytes compacted at the start of the buffer.
        written: usize,
        /// Total input wire bytes consumed from the buffer.
        consumed: usize,
        /// Start byte offset of raw trailers in the buffer.
        trailers_start: usize,
        /// End byte offset of raw trailers in the buffer.
        trailers_end: usize,
    },
}

/// Result of one-shot in-place chunked decoding with decoded body, consumed, and trailer offsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InPlaceDecoded {
    /// Number of decoded body bytes compacted at `&buf[..decoded_len]`.
    pub decoded_len: usize,
    /// Total input wire bytes consumed from the buffer.
    pub consumed: usize,
    /// Start byte offset of raw trailers in the buffer.
    pub trailers_start: usize,
    /// End byte offset of raw trailers in the buffer.
    pub trailers_end: usize,
}

impl InPlaceDecoded {
    /// Returns the byte range of the raw trailer block within the input buffer.
    #[inline(always)]
    pub const fn trailers_range(&self) -> core::ops::Range<usize> {
        self.trailers_start..self.trailers_end
    }
    /// Returns the compacted decoded body slice from `b`.
    #[inline(always)]
    pub fn body<'a>(&self, b: &'a [u8]) -> &'a [u8] {
        &b[..self.decoded_len]
    }
    /// Returns the raw validated trailer block slice from `b`.
    #[inline(always)]
    pub fn trailers<'a>(&self, b: &'a [u8]) -> &'a [u8] {
        &b[self.trailers_start..self.trailers_end]
    }
    /// Returns any unconsumed pipelined bytes following the decoded body in `b`.
    #[inline(always)]
    pub fn remaining<'a>(&self, b: &'a [u8]) -> &'a [u8] {
        &b[self.consumed..]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CrlfError {
    Incomplete,
    Invalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkPullState {
    Size,
    SizeCont,
    Data,
    DataCrlf,
    Trailers,
    Done,
}

/// Converts a header item (either `(&[u8], &[u8])` or `&marbhttp_header::Header`) into a raw `(name, value)` byte-slice pair.
pub trait IntoHeaderPair<'a> {
    /// Returns the `(name, value)` byte slices for this header.
    fn into_header_pair(self) -> (&'a [u8], &'a [u8]);
}

impl<'a> IntoHeaderPair<'a> for (&'a [u8], &'a [u8]) {
    #[inline(always)]
    fn into_header_pair(self) -> (&'a [u8], &'a [u8]) {
        self
    }
}

macro_rules! impl_slice_header_pair {
    ($($t:ty),*) => { $(impl<'a> IntoHeaderPair<'a> for $t { #[inline(always)] fn into_header_pair(self) -> (&'a [u8], &'a [u8]) { (self.name.as_bytes(), self.value) } })* };
}
impl_slice_header_pair!(&SliceHeader<'a>, &mut SliceHeader<'a>, SliceHeader<'a>);

/// Zero-cost policy trait parameterizing body decoding limits, error type, framing, and trailer validation.
pub trait BodyPolicy: Copy {
    /// Error type returned by decoders and iterators using this policy.
    type Error: From<BodyError>;

    /// Maximum decoded body size in bytes.
    fn max_body(&self) -> u64;

    /// Returns `(max_body, max_extension, strict_crlf)` limits for chunk decoding.
    fn limits(&self) -> (u64, usize, bool);

    /// Returns `(max_trailers, max_trailer_line)` limits for incremental trailer scanning.
    #[inline(always)]
    fn trailer_limits(&self) -> (usize, usize) {
        (usize::MAX, usize::MAX)
    }

    /// Scans and validates one trailer line starting at `buf[pos..]` with 1-based trailer index `next_count`.
    ///
    /// Returns `Ok(Some((colon_rel, eol_abs, after_abs)))` on a complete valid line, `Ok(None)` when
    /// more bytes are needed, or `Err(Self::Error)` on a policy or syntax violation.
    fn trailer_line(&self, buf: &[u8], pos: usize, next_count: usize) -> Result<Option<(usize, usize, usize)>, Self::Error>;

    /// Decides request body framing from header pairs under this policy.
    fn framing_from_request_headers<'a, I>(&self, headers: I, version: u8) -> Result<Framing, Self::Error>
    where
        I: IntoIterator,
        I::Item: IntoHeaderPair<'a>;

    /// Decides response body framing from header pairs, status `code`, and originating `method` under this policy.
    fn framing_from_response_headers<'a, I>(&self, headers: I, version: u8, code: u16, method: RequestMethod) -> Result<Framing, Self::Error>
    where
        I: IntoIterator,
        I::Item: IntoHeaderPair<'a>;

    /// Parses one trailer line from a standalone raw trailer block where incomplete input is malformed.
    #[inline(always)]
    fn trailer_iter_line<'a>(&self, raw: &'a [u8], pos: usize, next_count: usize) -> Result<(Trailer<'a>, usize), Self::Error> {
        match self.trailer_line(raw, pos, next_count)? {
            Some((colon, eol, after)) => Ok((Trailer { name: &raw[pos..pos + colon], value: trim_ows(&raw[pos + colon + 1..eol]) }, after)),
            None => Err(Self::Error::from(BE::MalformedTrailer)),
        }
    }

    /// Optional SIMD fast path to validate an entire complete trailer block starting at `buf[pos..]`
    /// (up to the terminating blank `\r\n`), returning `Some((trailers_end_abs, consumed_abs))`.
    #[inline(always)]
    fn scan_trailers_fast(&self, _buf: &[u8], _pos: usize, _cnt: usize, _lim: usize) -> Option<(usize, usize)> {
        None
    }
}

impl BodyPolicy for BodyConfig {
    type Error = BodyError;

    #[inline(always)]
    fn max_body(&self) -> u64 {
        self.max_body
    }

    #[inline(always)]
    fn limits(&self) -> (u64, usize, bool) {
        (self.max_body, self.max_extension, self.strict_crlf)
    }

    #[inline(always)]
    fn trailer_limits(&self) -> (usize, usize) {
        (self.max_trailers, self.max_trailer_line)
    }

    #[inline(always)]
    fn trailer_line(&self, buf: &[u8], pos: usize, next_count: usize) -> R<Option<(usize, usize, usize)>> {
        if next_count > self.max_trailers {
            return Err(BE::MalformedTrailer);
        }
        scan_trailer_line(buf, pos, self.strict_crlf, self.max_trailer_line)
    }

    #[inline(always)]
    fn scan_trailers_fast(&self, buf: &[u8], pos: usize, cnt: usize, lim: usize) -> Option<(usize, usize)> {
        scan_trailers_fast_with(buf, pos, cnt, lim, self.strict_crlf, (self.max_trailers, self.max_trailer_line), |_| true)
    }

    #[inline]
    fn framing_from_request_headers<'a, I>(&self, headers: I, version: u8) -> R<Framing>
    where
        I: IntoIterator,
        I::Item: IntoHeaderPair<'a>,
    {
        framing_from_pairs(headers.into_iter().map(|h| Ok(h.into_header_pair())), version, Framing::NoBody, self.allow_te_list, self.max_body)
    }

    #[inline]
    fn framing_from_response_headers<'a, I>(&self, headers: I, version: u8, code: u16, method: RequestMethod) -> R<Framing>
    where
        I: IntoIterator,
        I::Item: IntoHeaderPair<'a>,
    {
        let no_body = response_has_no_body(code, method);
        let f = framing_from_pairs(headers.into_iter().map(|h| Ok(h.into_header_pair())), version, Framing::CloseDelimited, self.allow_te_list, if no_body { u64::MAX } else { self.max_body })?;
        Ok(if no_body { Framing::NoBody } else { f })
    }
}

/// Shared SIMD trailer fast-path wrapper checking `strict_crlf`, `cnt == 0`, and overhead `lim`.
#[doc(hidden)]
#[inline(always)]
pub fn scan_trailers_fast_with<F: FnMut(&[u8]) -> bool>(buf: &[u8], pos: usize, cnt: usize, lim: usize, strict_crlf: bool, (max_trailers, max_line): (usize, usize), check_name: F) -> Option<(usize, usize)> {
    if !strict_crlf || cnt != 0 {
        return None;
    }
    let s = buf.get(pos..)?;
    let (end, consumed) = scan_trailers_simd_with(s, max_trailers, max_line, check_name)?;
    if pos + consumed >= lim {
        return None;
    }
    Some((pos + end, pos + consumed))
}

/// Safe SIMD fast path for validating a complete trailer block (ending in `\r\n\r\n`) via `marbhttp-header`.
#[doc(hidden)]
#[inline(always)]
pub fn scan_trailers_simd_with<F: FnMut(&[u8]) -> bool>(s: &[u8], max_trailers: usize, max_line: usize, mut check_name: F) -> Option<(usize, usize)> {
    if s.len() < 32 {
        return None;
    }
    let mut hdrs = [MaybeUninit::<SpanHeader>::uninit(); 32];
    let (consumed, parsed) = parse_headers_uninit(s, &mut hdrs).ok()?;
    if parsed.len() > max_trailers || consumed < 2 || u16::from_le_bytes([s[consumed - 2], s[consumed - 1]]) != u16::from_le_bytes(*b"\r\n") {
        return None;
    }
    let end = consumed - 2;
    let check_len = end > max_line;
    let mut i = 0usize;
    while i < parsed.len() {
        let h = parsed[i];
        let start = h.name.off as usize;
        let next = if i + 1 < parsed.len() { parsed[i + 1].name.off as usize } else { end };
        if next < start + 2 || (check_len && next - 2 - start > max_line) || u16::from_le_bytes([s[next - 2], s[next - 1]]) != u16::from_le_bytes(*b"\r\n") {
            return None;
        }
        if !check_name(&s[start..start + h.name.len as usize]) {
            return None;
        }
        i += 1;
    }
    Some((end, consumed))
}

/// Returns `true` when an HTTP response with `code` and originating `method` carries no body per RFC 9112 §6.3.
#[doc(hidden)]
#[inline(always)]
pub const fn response_has_no_body(code: u16, m: RequestMethod) -> bool {
    matches!(m, RequestMethod::Head) || (matches!(m, RequestMethod::Connect) && code >= 200 && code < 300) || (code >= 100 && code < 200) || code == 204 || code == 304
}

/// Shared 16+8-byte unrolled SWAR scanner returning the first byte index where `word_mask != 0`
/// (or the start of the trailing `< 8` bytes if no full word matched).
#[doc(hidden)]
#[inline(always)]
pub fn swar_find_word_hit(s: &[u8], mut word_mask: impl FnMut(u64) -> u64) -> usize {
    let (c16, r16) = s.as_chunks::<16>();
    let mut base = 0usize;
    for chunk in c16 {
        let w0 = u64::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7]]);
        let w1 = u64::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14], chunk[15]]);
        let (m0, m1) = (word_mask(w0), word_mask(w1));
        if (m0 | m1) != 0 {
            return base + if m0 != 0 { (m0.trailing_zeros() >> 3) as usize } else { 8 + (m1.trailing_zeros() >> 3) as usize };
        }
        base += 16;
    }
    let (c8, _) = r16.as_chunks::<8>();
    for chunk in c8 {
        let m = word_mask(u64::from_le_bytes(*chunk));
        if m != 0 {
            return base + (m.trailing_zeros() >> 3) as usize;
        }
        base += 8;
    }
    base
}

/// Leaf 16-byte unrolled SWAR scan for first `\r` / `\n` (and `:` when `COLON` is true).
#[inline(always)]
fn scan_bytes_swar<const COLON: bool>(s: &[u8]) -> usize {
    let mut i = swar_find_word_hit(s, |w| {
        let eol = w.wrapping_sub(SWAR_LT_0E) & !w;
        if COLON {
            let x = w ^ SWAR_COLON;
            (eol | (x.wrapping_sub(SWAR_LO) & !x)) & SWAR_HI
        } else {
            eol & SWAR_HI
        }
    });
    while i < s.len() {
        let b = s[i];
        if (COLON && b == b':') || b == b'\r' || b == b'\n' {
            return i;
        }
        i += 1;
    }
    usize::MAX
}

#[cold]
#[inline(never)]
fn scan_trailer_line_malformed(buf: &[u8], s: &[u8], lim_s: &[u8], col: usize, strict_crlf: bool, max_line: usize) -> R<Option<(usize, usize, usize)>> {
    let er = if lim_s[col] == b':' {
        let rel = scan_bytes_swar::<false>(&lim_s[1..]);
        if rel == usize::MAX {
            return if s.len() > max_line { Err(BE::MalformedTrailer) } else { Ok(None) };
        }
        1 + rel
    } else {
        col
    };
    if eol_after(buf, s, er, strict_crlf)?.is_none() {
        return Ok(None);
    }
    Err(BE::MalformedTrailer)
}

#[cold]
#[inline(never)]
fn consume_crlf_slow(s: &[u8], st: bool) -> Result<&[u8], CrlfError> {
    match s.first() {
        None => Err(CrlfError::Incomplete),
        Some(&b'\r') => Err(if s.len() < 2 { CrlfError::Incomplete } else { CrlfError::Invalid }),
        Some(&b'\n') if !st => Ok(&s[1..]),
        _ => Err(CrlfError::Invalid),
    }
}

#[inline(always)]
fn consume_crlf(s: &[u8], st: bool) -> Result<&[u8], CrlfError> {
    if starts_with_crlf(s) {
        Ok(&s[2..])
    } else {
        consume_crlf_slow(s, st)
    }
}

#[inline(always)]
fn overhead_exceeded(r: u64, d: u64) -> bool {
    r.saturating_sub(d) >= 102_400 && d < (r >> 2)
}

#[inline(always)]
fn trailer_overhead_limit(s: u64, t: u64, base: u64) -> usize {
    if overhead_exceeded(s, t) {
        usize::try_from(t.saturating_add(102_400).max(t.saturating_add(1).saturating_mul(4)).saturating_sub(base)).unwrap_or(usize::MAX)
    } else {
        usize::MAX
    }
}

#[inline(always)]
fn eol_after(b: &[u8], s: &[u8], er: usize, st: bool) -> R<Option<usize>> {
    match consume_crlf(&s[er..], st) {
        Ok(r) => Ok(Some(b.len() - r.len())),
        Err(CrlfError::Incomplete) => Ok(None),
        Err(CrlfError::Invalid) => Err(BE::MalformedTrailer),
    }
}

/// Scans one syntax-level trailer line at `buf[pos..]`, returning `(colon_rel, eol_abs, after_abs)`.
#[doc(hidden)]
#[inline(always)]
pub fn scan_trailer_line(buf: &[u8], pos: usize, strict_crlf: bool, max_line: usize) -> R<Option<(usize, usize, usize)>> {
    let Some(s) = buf.get(pos..) else { return Ok(None) };
    let lim_s = &s[..s.len().min(max_line.saturating_add(1))];
    let col = scan_bytes_swar::<true>(lim_s);
    if col == usize::MAX {
        return if s.len() > max_line { Err(BE::MalformedTrailer) } else { Ok(None) };
    }
    if col == 0 || lim_s[col] != b':' {
        return scan_trailer_line_malformed(buf, s, lim_s, col, strict_crlf, max_line);
    }
    let rel_eol = scan_bytes_swar::<false>(&lim_s[col + 1..]);
    if rel_eol == usize::MAX {
        return if s.len() > max_line { Err(BE::MalformedTrailer) } else { Ok(None) };
    }
    let er = col + 1 + rel_eol;
    let after = if starts_with_crlf(&s[er..]) {
        pos + er + 2
    } else {
        let Some(a) = eol_after(buf, s, er, strict_crlf)? else { return Ok(None) };
        a
    };
    Ok(Some((col, pos + er, after)))
}

#[inline(never)]
fn parse_chunk_size_after_hex(s: &[u8], i: usize, sz: u64, me: usize, st: bool) -> R<(u64, &[u8])> {
    use marbhttp_header::ChunkExtError as CE;
    let eol = marbhttp_header::validate_chunk_ext(s, i, Some(me)).map_err(|e| match e {
        CE::Incomplete => BE::Incomplete,
        CE::MalformedSize => BE::MalformedChunkSize,
        CE::MalformedExt => BE::MalformedChunkExtension,
    })?;
    consume_crlf(&s[eol..], st).map(|r| (sz, r)).map_err(|e| if e == CrlfError::Incomplete { BE::Incomplete } else { BE::MalformedChunkSize })
}

#[cold]
#[inline(never)]
fn parse_chunk_size_slice_short(s: &[u8], me: usize, st: bool) -> R<(u64, &[u8])> {
    let d0 = hex_val(*s.first().ok_or(BE::Incomplete)?);
    if d0 == 0xFF {
        return Err(BE::MalformedChunkSize);
    }
    parse_size_cont(s, 1, d0 as u64, me, st)
}

#[inline(never)]
fn parse_size_cont(s: &[u8], mut i: usize, mut sz: u64, me: usize, st: bool) -> R<(u64, &[u8])> {
    let lim = s.len().min(17);
    while i < lim {
        let (b, d) = (s[i], hex_val(s[i]));
        if d != 0xFF {
            if i >= 16 {
                return Err(BE::ChunkSizeOverflow);
            }
            (sz, i) = ((sz << 4) | d as u64, i + 1);
            continue;
        }
        return if b == b'\r' {
            match s.get(i + 1) {
                Some(&b'\n') => Ok((sz, &s[i + 2..])),
                None => Err(BE::Incomplete),
                Some(_) => Err(BE::MalformedChunkSize),
            }
        } else {
            parse_chunk_size_after_hex(s, i, sz, me, st)
        };
    }
    Err(BE::Incomplete)
}

macro_rules! step_hex_digit0 {
    ($b:expr, $reject_zero:expr, $on_bad:expr) => {{
        let b0 = $b;
        let d0 = b0.wrapping_sub(b'0');
        if d0 < 10 {
            if $reject_zero && d0 == 0 {
                return $on_bad;
            }
            d0 as u64
        } else {
            let h0 = (b0 | 0x20).wrapping_sub(b'a');
            if h0 >= 6 {
                return $on_bad;
            }
            (h0 + 10) as u64
        }
    }};
}

macro_rules! step_hex_digit {
    ($s:expr, $i:literal, $sz:expr, $can_crlf:expr, $on_crlf:expr, $on_other:expr) => {{
        let b = $s[$i];
        let d = b.wrapping_sub(b'0');
        if d < 10 {
            ($sz << 4) | d as u64
        } else if $can_crlf && u16::from_le_bytes([$s[$i], $s[$i + 1]]) == CRLF_U16 {
            return $on_crlf;
        } else {
            let h = (b | 0x20).wrapping_sub(b'a');
            if h < 6 {
                ($sz << 4) | (h + 10) as u64
            } else {
                return $on_other;
            }
        }
    }};
}

#[inline(always)]
fn parse_chunk_size_slice(s: &[u8], me: usize, st: bool) -> R<(u64, &[u8])> {
    if s.len() < 5 {
        return parse_chunk_size_slice_short(s, me, st);
    }
    let v0 = step_hex_digit0!(s[0], false, Err(BE::MalformedChunkSize));
    let v1 = step_hex_digit!(s, 1, v0, true, Ok((v0, &s[3..])), parse_chunk_size_after_hex(s, 1, v0, me, st));
    let v2 = step_hex_digit!(s, 2, v1, true, Ok((v1, &s[4..])), parse_chunk_size_after_hex(s, 2, v1, me, st));
    let v3 = step_hex_digit!(s, 3, v2, true, Ok((v2, &s[5..])), parse_chunk_size_after_hex(s, 3, v2, me, st));
    let v4 = step_hex_digit!(s, 4, v3, s.len() >= 6, Ok((v3, &s[6..])), parse_chunk_size_after_hex(s, 4, v3, me, st));
    parse_size_cont(s, 5, v4, me, st)
}

/// Parses one chunk-size line from `buf[pos..]`, returning `(size, data_start)`.
#[inline(always)]
pub fn parse_chunk_size_line(buf: &[u8], pos: usize, cfg: &BodyConfig) -> R<(u64, usize)> {
    let s = buf.get(pos..).ok_or(BE::Incomplete)?;
    let (sz, rest) = parse_chunk_size_slice(s, cfg.max_extension, cfg.strict_crlf)?;
    Ok((sz, pos + s.len() - rest.len()))
}

/// Zero-allocation iterator over a raw HTTP trailer block enforcing [`BodyPolicy`] limits and OWS trimming.
#[derive(Clone, Debug)]
pub struct TrailerIter<'a, P = BodyConfig> {
    raw: &'a [u8],
    pos: usize,
    count: usize,
    config: P,
    done: bool,
}

impl<'a, P> TrailerIter<'a, P> {
    /// Creates a new iterator over raw trailer block `raw` enforcing `config`.
    #[inline(always)]
    pub const fn new(raw: &'a [u8], config: P) -> Self {
        Self { raw, pos: 0, count: 0, config, done: false }
    }
}

impl<'a, P: BodyPolicy> core::iter::Iterator for TrailerIter<'a, P> {
    type Item = Result<Trailer<'a>, P::Error>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.pos >= self.raw.len() {
            self.done = true;
            return None;
        }
        match self.config.trailer_iter_line(self.raw, self.pos, self.count + 1) {
            Ok((trl, np)) => {
                self.count += 1;
                self.pos = np;
                Some(Ok(trl))
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }

    #[inline]
    fn fold<B, F: FnMut(B, Self::Item) -> B>(self, mut init: B, mut f: F) -> B {
        if self.done {
            return init;
        }
        let (raw, mut pos, mut count, config) = (self.raw, self.pos, self.count, &self.config);
        while pos < raw.len() {
            match config.trailer_iter_line(raw, pos, count + 1) {
                Ok((trl, np)) => {
                    count += 1;
                    pos = np;
                    init = f(init, Ok(trl));
                }
                Err(e) => return f(init, Err(e)),
            }
        }
        init
    }
}

impl<P: BodyPolicy> core::iter::FusedIterator for TrailerIter<'_, P> {}

type ScanTrailersOut = (Option<(usize, usize)>, usize, usize);

#[inline(always)]
fn scan_trailers<'a, P: BodyPolicy>(policy: &P, buf: &'a [u8], mut pos: usize, mut cnt: usize, lim: usize, mut on_trl: impl FnMut(Trailer<'a>)) -> Result<ScanTrailersOut, P::Error> {
    let st = policy.limits().2;
    while pos < buf.len() {
        if buf[pos] == b'\r' || buf[pos] == b'\n' {
            return match consume_crlf(&buf[pos..], st) {
                Ok(r) => Ok((Some((pos, buf.len() - r.len())), pos, cnt)),
                Err(CrlfError::Incomplete) => Ok((None, pos, cnt)),
                Err(CrlfError::Invalid) => Err(P::Error::from(BE::MalformedTrailer)),
            };
        }
        match policy.trailer_line(buf, pos, cnt + 1)? {
            Some((_, _, after)) if after >= lim => return Err(P::Error::from(BE::OverheadTooLarge)),
            Some((colon, eol, after)) => {
                on_trl(Trailer { name: &buf[pos..pos + colon], value: trim_ows(&buf[pos + colon + 1..eol]) });
                cnt += 1;
                pos = after;
            }
            None => break,
        }
    }
    Ok((None, pos, cnt))
}

#[inline(never)]
fn trailers_slice<'a, P: BodyPolicy>(policy: &P, buf: &'a [u8], start: usize, tot: u64) -> Result<DecodedChunked<'a>, P::Error> {
    let lim = trailer_overhead_limit(buf.len() as u64, tot, 0);
    if let Some((te, consumed)) = policy.scan_trailers_fast(buf, start, 0, lim) {
        return Ok(DecodedChunked { consumed, trailers: &buf[start..te] });
    }
    trailers_slice_cb(policy, buf, start, tot, |_| {})
}

#[inline(never)]
fn trailers_slice_cb<'a, P: BodyPolicy>(policy: &P, buf: &'a [u8], start: usize, tot: u64, on_trl: impl FnMut(Trailer<'a>)) -> Result<DecodedChunked<'a>, P::Error> {
    let lim = trailer_overhead_limit(buf.len() as u64, tot, 0);
    match scan_trailers(policy, buf, start, 0, lim, on_trl)?.0 {
        Some((_, c)) if c >= lim => Err(P::Error::from(BE::OverheadTooLarge)),
        Some((te, consumed)) => Ok(DecodedChunked { consumed, trailers: &buf[start..te] }),
        None => Err(P::Error::from(if lim != usize::MAX { BE::OverheadTooLarge } else { BE::Incomplete })),
    }
}

#[inline(always)]
fn decode_chunked_driver<'a, const CHK: bool, Out, E: From<BE>>(
    buf: &'a [u8], mb: u64, me: usize, st: bool, mut on_data: impl FnMut(&'a [u8]), mut on_empty: impl FnMut(usize) -> Out, mut on_trl: impl FnMut(&'a [u8], usize, u64) -> Result<Out, E>,
) -> Result<Out, E> {
    let (mut rem, mut rem_max) = (buf, mb);
    loop {
        if CHK && overhead_exceeded((buf.len() - rem.len()) as u64, mb - rem_max) {
            return Err(E::from(BE::OverheadTooLarge));
        }
        let (sz, after) = match parse_chunk_size_slice(rem, me, st) {
            Ok(v) => v,
            Err(BE::Incomplete) => {
                if CHK && overhead_exceeded(buf.len() as u64, mb - rem_max) {
                    return Err(E::from(BE::OverheadTooLarge));
                }
                return Err(E::from(BE::Incomplete));
            }
            Err(e) => return Err(E::from(e)),
        };
        if sz > rem_max {
            return Err(E::from(BE::BodyTooLarge));
        }
        rem = after;
        if sz == 0 {
            if starts_with_crlf(rem) {
                let end = buf.len() - rem.len() + 2;
                if CHK && overhead_exceeded(end as u64, mb - rem_max) {
                    return Err(E::from(BE::OverheadTooLarge));
                }
                return Ok(on_empty(end));
            }
            return on_trl(buf, buf.len() - rem.len(), mb - rem_max);
        }
        rem_max -= sz;
        if sz > rem.len() as u64 {
            if usize::try_from(sz).is_err() {
                return Err(E::from(BE::ChunkSizeOverflow));
            }
            if CHK && overhead_exceeded((buf.len() - rem.len()) as u64, mb - rem_max - sz) {
                return Err(E::from(BE::OverheadTooLarge));
            }
            return Err(E::from(BE::Incomplete));
        }
        let (data, after_data) = rem.split_at(sz as usize);
        on_data(data);
        match consume_crlf(after_data, st) {
            Ok(next) => rem = next,
            Err(CrlfError::Incomplete) => {
                if CHK && overhead_exceeded(buf.len() as u64, mb - rem_max) {
                    return Err(E::from(BE::OverheadTooLarge));
                }
                return Err(E::from(BE::Incomplete));
            }
            Err(CrlfError::Invalid) => return Err(E::from(BE::MissingChunkTerminator)),
        }
    }
}

#[inline(never)]
fn decode_chunked_driver_checked<'a, Out, E: From<BE>>(
    buf: &'a [u8], mb: u64, me: usize, st: bool, on_data: impl FnMut(&'a [u8]), on_empty: impl FnMut(usize) -> Out, on_trl: impl FnMut(&'a [u8], usize, u64) -> Result<Out, E>,
) -> Result<Out, E> {
    decode_chunked_driver::<true, Out, E>(buf, mb, me, st, on_data, on_empty, on_trl)
}

#[inline(always)]
fn dispatch_chunked<'a, Out, P: BodyPolicy>(
    buf: &'a [u8], policy: &P, on_data: impl FnMut(&'a [u8]), on_empty: impl FnMut(usize) -> Out, on_trl: impl FnMut(&'a [u8], usize, u64) -> Result<Out, P::Error>,
) -> Result<Out, P::Error> {
    let (mb, me, st) = policy.limits();
    if buf.len() < 102_400 {
        decode_chunked_driver::<false, Out, P::Error>(buf, mb, me, st, on_data, on_empty, on_trl)
    } else {
        decode_chunked_driver_checked(buf, mb, me, st, on_data, on_empty, on_trl)
    }
}

#[inline(always)]
fn parse_fast_size(s: &[u8]) -> Option<(usize, u64)> {
    if s.len() < 6 {
        return None;
    }
    let v0 = step_hex_digit0!(s[0], true, None);
    let v1 = step_hex_digit!(s, 1, v0, true, Some((3, v0)), None);
    let v2 = step_hex_digit!(s, 2, v1, true, Some((4, v1)), None);
    let v3 = step_hex_digit!(s, 3, v2, true, Some((5, v2)), None);
    (u16::from_le_bytes([s[4], s[5]]) == CRLF_U16).then_some((6, v3))
}

const SZ_HEX: u8 = 0;
const SZ_PRE_SEMI_BWS: u8 = 1;
const SZ_EXT_PRE_NAME: u8 = 2;
const SZ_EXT_NAME: u8 = 3;
const SZ_EXT_POST_NAME_BWS: u8 = 4;
const SZ_EXT_PRE_VAL: u8 = 5;
const SZ_EXT_VAL_TOK: u8 = 6;
const SZ_EXT_QUOTED: u8 = 7;
const SZ_EXT_QUOTED_ESC: u8 = 8;
const SZ_EXT_POST_QUOTED: u8 = 9;
const SZ_EXT_POST_VAL_BWS: u8 = 10;
const SZ_CR: u8 = 11;

#[derive(Clone, Debug)]
struct ChunkedPullCore {
    remaining: u64,
    total: u64,
    read: u64,
    trailer_cursor: usize,
    trailer_count: usize,
    state: ChunkPullState,
    scan_phase: u8,
    hex_digits: u8,
}

impl ChunkedPullCore {
    #[inline(always)]
    const fn new() -> Self {
        Self { remaining: 0, total: 0, read: 0, trailer_cursor: 0, trailer_count: 0, state: PS::Size, scan_phase: 0, hex_digits: 0 }
    }

    #[inline(always)]
    fn reset(&mut self) {
        *self = Self::new();
    }

    #[inline(always)]
    fn is_done(&self) -> bool {
        self.state == PS::Done
    }

    /// Strict O(n) incremental chunk-size + chunk-extension scanner for fragmented streaming feeds.
    /// Inspects each byte in `s[cursor..]` at most once while enforcing `me` and `st`.
    /// Reuses `trailer_cursor` (cursor), `trailer_count` (ext/bws len), and `remaining` (partial size),
    /// which are unused outside `PS::Trailers`/`PS::Data`, keeping `ChunkedPullCore` at 48 bytes.
    #[cold]
    #[inline(never)]
    fn scan_size_incremental<'a>(&mut self, s: &'a [u8], me: usize, st: bool) -> R<(u64, &'a [u8])> {
        if self.state != PS::SizeCont {
            (self.state, self.trailer_cursor, self.trailer_count, self.scan_phase, self.hex_digits, self.remaining) = (PS::SizeCont, 0, 0, SZ_HEX, 0, 0);
        }
        let (mut i, mut phase, mut aux, mut digits, mut sz) = (self.trailer_cursor, self.scan_phase, self.trailer_count, self.hex_digits, self.remaining);
        while i < s.len() {
            let b = s[i];
            i += 1;
            let (is_bws, is_eol) = (b == b' ' || b == b'\t', b == b'\r' || b == b'\n');
            if (SZ_EXT_PRE_NAME..=SZ_EXT_POST_VAL_BWS).contains(&phase) && !(is_eol && matches!(phase, SZ_EXT_NAME | SZ_EXT_VAL_TOK | SZ_EXT_POST_QUOTED)) {
                if aux >= me {
                    return Err(BE::MalformedChunkExtension);
                }
                aux += 1;
            }
            if is_eol && (matches!(phase, SZ_HEX if digits > 0) || matches!(phase, SZ_EXT_NAME | SZ_EXT_VAL_TOK | SZ_EXT_POST_QUOTED)) {
                if b == b'\r' {
                    phase = SZ_CR;
                    continue;
                }
                if st {
                    return Err(BE::MalformedChunkSize);
                }
                (self.state, self.trailer_cursor, self.trailer_count, self.scan_phase, self.remaining) = (PS::Size, 0, 0, 0, 0);
                return Ok((sz, &s[i..]));
            }
            match phase {
                SZ_HEX => match hex_val(b) {
                    d if d != 0xFF => {
                        if digits >= 16 {
                            return Err(BE::ChunkSizeOverflow);
                        }
                        (sz, digits) = ((sz << 4) | d as u64, digits + 1);
                    }
                    _ if digits == 0 => return Err(BE::MalformedChunkSize),
                    _ if is_bws && me > 0 => (phase, aux) = (SZ_PRE_SEMI_BWS, 1),
                    _ if b == b';' => (phase, aux) = (SZ_EXT_PRE_NAME, 0),
                    _ => return Err(BE::MalformedChunkSize),
                },
                SZ_PRE_SEMI_BWS if is_bws && aux < me => aux += 1,
                SZ_PRE_SEMI_BWS if b == b';' => (phase, aux) = (SZ_EXT_PRE_NAME, 0),
                SZ_PRE_SEMI_BWS => return Err(BE::MalformedChunkSize),
                SZ_EXT_PRE_NAME if is_bws => {}
                SZ_EXT_PRE_NAME if TE_TOKEN_CHARS[b as usize] => phase = SZ_EXT_NAME,
                SZ_EXT_NAME if TE_TOKEN_CHARS[b as usize] => {}
                SZ_EXT_NAME if is_bws => phase = SZ_EXT_POST_NAME_BWS,
                SZ_EXT_NAME | SZ_EXT_POST_NAME_BWS if b == b'=' => phase = SZ_EXT_PRE_VAL,
                SZ_EXT_NAME | SZ_EXT_POST_NAME_BWS | SZ_EXT_VAL_TOK | SZ_EXT_POST_QUOTED | SZ_EXT_POST_VAL_BWS if b == b';' => phase = SZ_EXT_PRE_NAME,
                SZ_EXT_POST_NAME_BWS | SZ_EXT_PRE_VAL | SZ_EXT_POST_VAL_BWS if is_bws => {}
                SZ_EXT_PRE_VAL if b == b'"' => phase = SZ_EXT_QUOTED,
                SZ_EXT_PRE_VAL if TE_TOKEN_CHARS[b as usize] => phase = SZ_EXT_VAL_TOK,
                SZ_EXT_VAL_TOK if TE_TOKEN_CHARS[b as usize] => {}
                SZ_EXT_VAL_TOK | SZ_EXT_POST_QUOTED if is_bws => phase = SZ_EXT_POST_VAL_BWS,
                SZ_EXT_QUOTED if b == b'"' => phase = SZ_EXT_POST_QUOTED,
                SZ_EXT_QUOTED if b == b'\\' => phase = SZ_EXT_QUOTED_ESC,
                SZ_EXT_QUOTED if b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80 => {}
                SZ_EXT_QUOTED_ESC if b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80 => phase = SZ_EXT_QUOTED,
                SZ_CR if b == b'\n' => {
                    (self.state, self.trailer_cursor, self.trailer_count, self.scan_phase, self.remaining) = (PS::Size, 0, 0, 0, 0);
                    return Ok((sz, &s[i..]));
                }
                SZ_CR => return Err(BE::MalformedChunkSize),
                _ => return Err(BE::MalformedChunkExtension),
            }
        }
        (self.trailer_cursor, self.trailer_count, self.scan_phase, self.hex_digits, self.remaining) = (i, aux, phase, digits, sz);
        Err(BE::Incomplete)
    }

    #[inline(always)]
    fn parse_streaming_size<'a>(&mut self, rem: &'a [u8], me: usize, st: bool) -> R<(u64, &'a [u8])> {
        if self.state == PS::SizeCont {
            return self.scan_size_incremental(rem, me, st);
        }
        match parse_chunk_size_slice(rem, me, st) {
            Err(BE::Incomplete) if !rem.is_empty() => self.scan_size_incremental(rem, me, st),
            res => res,
        }
    }

    #[inline(always)]
    fn commit_advance(&mut self, adv: usize) -> R<usize> {
        self.read += adv as u64;
        if overhead_exceeded(self.read, self.total) {
            return Err(BE::OverheadTooLarge);
        }
        Ok(adv)
    }

    #[inline(always)]
    fn finish_crlf(&mut self, base: usize, after: &[u8]) -> usize {
        if starts_with_crlf(after) {
            self.state = PS::Size;
            base + 2
        } else {
            self.state = PS::DataCrlf;
            base
        }
    }

    #[inline(always)]
    fn crlf_step<'a, P: BodyPolicy>(&mut self, s: &'a [u8], st: bool) -> Result<Option<&'a [u8]>, P::Error> {
        match consume_crlf(s, st) {
            Ok(rest) => {
                self.state = PS::Size;
                Ok(Some(rest))
            }
            Err(CrlfError::Incomplete) => {
                if overhead_exceeded(self.read.saturating_add(s.len() as u64), self.total) {
                    return Err(P::Error::from(BE::OverheadTooLarge));
                }
                Ok(None)
            }
            Err(CrlfError::Invalid) => Err(P::Error::from(BE::MissingChunkTerminator)),
        }
    }

    #[cold]
    #[inline(never)]
    fn pull_trailers<'a, P: BodyPolicy>(&mut self, policy: &P, buf: &'a [u8], ts: usize) -> Result<Step<'a>, P::Error> {
        let lim = trailer_overhead_limit(self.read.saturating_add(buf.len() as u64), self.total, self.read);
        if self.trailer_cursor == 0 && self.remaining == 0 {
            if let Some((te, consumed)) = policy.scan_trailers_fast(buf, ts, self.trailer_count, lim) {
                let nr = self.read.saturating_add(consumed as u64);
                if overhead_exceeded(nr, self.total) {
                    return Err(P::Error::from(BE::OverheadTooLarge));
                }
                (self.trailer_cursor, self.trailer_count, self.remaining, self.read, self.state) = (0, 0, 0, nr, PS::Done);
                return Ok(Step::End { trailers: &buf[ts..te], consumed });
            }
        }
        let (mut pos, mut cnt) = (ts.saturating_add(self.trailer_cursor), self.trailer_count);
        let (st, (_, max_line)) = (policy.limits().2, policy.trailer_limits());
        if self.remaining != 0 {
            let s = buf.get(pos..).unwrap_or(&[]);
            let lim_s = &s[..s.len().min(max_line.saturating_add(1))];
            let from = (self.remaining as usize).min(lim_s.len());
            let rel = scan_bytes_swar::<false>(&lim_s[from..]);
            if rel == usize::MAX {
                if s.len() > max_line {
                    return Err(P::Error::from(BE::MalformedTrailer));
                }
                let nr = self.read.saturating_add(ts as u64);
                if overhead_exceeded(nr.saturating_add((buf.len() - ts) as u64), self.total) {
                    return Err(P::Error::from(BE::OverheadTooLarge));
                }
                (self.remaining, self.read) = (lim_s.len() as u64, nr);
                return Ok(Step::Incomplete { consumed: ts });
            }
            let er = from + rel;
            match consume_crlf(&s[er..], st) {
                Ok(_) => self.remaining = 0,
                Err(CrlfError::Incomplete) => {
                    let nr = self.read.saturating_add(ts as u64);
                    if overhead_exceeded(nr.saturating_add((buf.len() - ts) as u64), self.total) {
                        return Err(P::Error::from(BE::OverheadTooLarge));
                    }
                    (self.remaining, self.read) = (er as u64, nr);
                    return Ok(Step::Incomplete { consumed: ts });
                }
                Err(CrlfError::Invalid) => return Err(P::Error::from(BE::MalformedTrailer)),
            }
        }
        let (done, npos, ncnt) = scan_trailers(policy, buf, pos, cnt, lim, |_| {})?;
        (pos, cnt) = (npos, ncnt);
        match done {
            Some((te, consumed)) => {
                let nr = self.read.saturating_add(consumed as u64);
                if overhead_exceeded(nr, self.total) {
                    return Err(P::Error::from(BE::OverheadTooLarge));
                }
                (self.trailer_cursor, self.trailer_count, self.remaining, self.read, self.state) = (0, 0, 0, nr, PS::Done);
                Ok(Step::End { trailers: &buf[ts..te], consumed })
            }
            None => {
                let nr = self.read.saturating_add(ts as u64);
                if overhead_exceeded(nr.saturating_add((buf.len() - ts) as u64), self.total) {
                    return Err(P::Error::from(BE::OverheadTooLarge));
                }
                let rem = buf.get(pos..).unwrap_or(&[]);
                let scanned = if rem.is_empty() || rem[0] == b'\r' || rem[0] == b'\n' { 0 } else { rem.len().min(max_line.saturating_add(1)) - usize::from(rem.last() == Some(&b'\r')) };
                (self.trailer_cursor, self.trailer_count, self.remaining, self.read) = (pos - ts, cnt, scanned as u64, nr);
                Ok(Step::Incomplete { consumed: ts })
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn in_place_size_loop_checked<const ONESHOT: bool, P: BodyPolicy>(&mut self, b: &mut [u8], rw: (usize, usize), policy: &P) -> Result<InPlaceStep, P::Error> {
        self.in_place_size_loop::<true, ONESHOT, P>(b, rw, policy)
    }

    #[cold]
    #[inline(never)]
    fn in_place_enter_cold<P: BodyPolicy>(&mut self, b: &[u8], policy: &P) -> Result<InPlaceStep, P::Error> {
        match self.state {
            PS::Trailers => Ok(match self.pull_trailers(policy, b, 0)? {
                Step::End { trailers, consumed } => InPlaceStep::End { written: 0, consumed, trailers_start: 0, trailers_end: trailers.len() },
                Step::Incomplete { consumed } => InPlaceStep::Incomplete { written: 0, consumed },
                Step::Data { .. } => unreachable!(),
            }),
            PS::Done => Ok(InPlaceStep::End { written: 0, consumed: 0, trailers_start: 0, trailers_end: 0 }),
            _ => unreachable!(),
        }
    }

    #[inline]
    fn in_place_step_with<P: BodyPolicy>(&mut self, b: &mut [u8], policy: &P) -> Result<InPlaceStep, P::Error> {
        let rw = match self.state {
            PS::Size | PS::SizeCont => (0usize, 0usize),
            PS::Data => {
                if b.is_empty() {
                    return Ok(InPlaceStep::Incomplete { written: 0, consumed: 0 });
                }
                let take = usize::try_from(self.remaining).map_or(b.len(), |r| b.len().min(r));
                (self.remaining, self.total) = (self.remaining - take as u64, self.total + take as u64);
                if self.remaining != 0 {
                    self.commit_advance(take).map_err(P::Error::from)?;
                    return Ok(InPlaceStep::Incomplete { written: take, consumed: take });
                }
                let after = &b[take..];
                match self.crlf_step::<P>(after, policy.limits().2)? {
                    Some(rest) => {
                        let n = b.len() - rest.len();
                        self.commit_advance(n).map_err(P::Error::from)?;
                        (n, take)
                    }
                    None => {
                        self.state = PS::DataCrlf;
                        self.commit_advance(take).map_err(P::Error::from)?;
                        return Ok(InPlaceStep::Incomplete { written: take, consumed: take });
                    }
                }
            }
            PS::DataCrlf => match self.crlf_step::<P>(b, policy.limits().2)? {
                Some(rest) => {
                    let n = b.len() - rest.len();
                    self.commit_advance(n).map_err(P::Error::from)?;
                    (n, 0)
                }
                None => return Ok(InPlaceStep::Incomplete { written: 0, consumed: 0 }),
            },
            PS::Trailers | PS::Done => return self.in_place_enter_cold(b, policy),
        };
        if (self.read - self.total).saturating_add((b.len() - rw.0) as u64) < 102_400 {
            self.in_place_size_loop::<false, false, P>(b, rw, policy)
        } else {
            self.in_place_size_loop_checked::<false, P>(b, rw, policy)
        }
    }

    #[cold]
    #[inline(never)]
    fn step_slow_with<'a, P: BodyPolicy>(&mut self, buf: &'a [u8], policy: &P) -> Result<Step<'a>, P::Error> {
        let (mb, me, st) = policy.limits();
        let rem = match self.state {
            PS::Data => {
                if buf.is_empty() {
                    return Ok(Step::Incomplete { consumed: 0 });
                }
                let take = usize::try_from(self.remaining).map_or(buf.len(), |r| buf.len().min(r));
                let (data, after) = buf.split_at(take);
                (self.remaining, self.total) = (self.remaining - take as u64, self.total + take as u64);
                let adv = if self.remaining != 0 { take } else { self.finish_crlf(take, after) };
                return Ok(Step::Data { data, consumed: self.commit_advance(adv).map_err(P::Error::from)? });
            }
            PS::Size | PS::SizeCont => buf,
            PS::DataCrlf => match self.crlf_step::<P>(buf, st)? {
                Some(rest) => rest,
                None => return Ok(Step::Incomplete { consumed: 0 }),
            },
            PS::Trailers => return self.pull_trailers(policy, buf, 0),
            PS::Done => return Ok(Step::End { trailers: &[], consumed: 0 }),
        };
        let (sz, after_hdr) = match self.parse_streaming_size(rem, me, st) {
            Ok(v) => v,
            Err(BE::Incomplete) => {
                let pos = buf.len() - rem.len();
                self.read += pos as u64;
                if overhead_exceeded(self.read.saturating_add(rem.len() as u64), self.total) {
                    return Err(P::Error::from(BE::OverheadTooLarge));
                }
                return Ok(Step::Incomplete { consumed: pos });
            }
            Err(e) => return Err(P::Error::from(e)),
        };
        if sz > mb - self.total {
            return Err(P::Error::from(BE::BodyTooLarge));
        }
        let hdr = buf.len() - after_hdr.len();
        if sz == 0 {
            (self.trailer_cursor, self.trailer_count, self.remaining) = (0, 0, 0);
            if starts_with_crlf(after_hdr) {
                let consumed = self.commit_advance(hdr + 2).map_err(P::Error::from)?;
                self.state = PS::Done;
                return Ok(Step::End { trailers: &[], consumed });
            }
            self.state = PS::Trailers;
            return self.pull_trailers(policy, buf, hdr);
        }
        let (data, adv) = if sz > after_hdr.len() as u64 {
            let av = after_hdr.len();
            if av == 0 {
                (self.remaining, self.state) = (sz, PS::Data);
                return Ok(Step::Incomplete { consumed: self.commit_advance(buf.len()).map_err(P::Error::from)? });
            }
            (self.remaining, self.state, self.total) = (sz - av as u64, PS::Data, self.total + av as u64);
            (after_hdr, buf.len())
        } else {
            let (rsz, (data, after_data)) = (sz as usize, after_hdr.split_at(sz as usize));
            (self.remaining, self.total) = (0, self.total + rsz as u64);
            (data, self.finish_crlf(hdr + rsz, after_data))
        };
        Ok(Step::Data { data, consumed: self.commit_advance(adv).map_err(P::Error::from)? })
    }

    /// Register-packed hot path returning `((hdr << 1) | crlf, take)` in `rax:rdx`; `take == 0` -> slow path.
    #[inline]
    fn step_fast_data(&mut self, s: &[u8], mb: u64) -> (usize, usize) {
        if self.read >= 102_392 && self.read - self.total >= 102_392 {
            return (0, 0);
        }
        let (hdr, want) = if self.state == PS::Size {
            let Some((h, sz)) = parse_fast_size(s) else { return (0, 0) };
            if sz > mb - self.total {
                return (0, 0);
            }
            (h, sz)
        } else if self.state == PS::Data {
            (0usize, self.remaining)
        } else {
            return (0, 0);
        };
        let after = &s[hdr..];
        if after.len() >= 2 && want <= (after.len() - 2) as u64 {
            let rsz = want as usize;
            if u16::from_le_bytes([after[rsz], after[rsz + 1]]) != u16::from_le_bytes(*b"\r\n") {
                return (0, 0);
            }
            self.remaining = 0;
            self.total += rsz as u64;
            self.read += (hdr + rsz + 2) as u64;
            self.state = PS::Size;
            ((hdr << 1) | 1, rsz)
        } else {
            let av = after.len();
            if av == 0 {
                return (0, 0);
            }
            let (take, adv, ns) = if want <= av as u64 { (want as usize, hdr + want as usize, PS::DataCrlf) } else { (av, s.len(), PS::Data) };
            self.remaining = want - take as u64;
            self.total += take as u64;
            self.read += adv as u64;
            self.state = ns;
            (hdr << 1, take)
        }
    }

    #[inline(always)]
    fn step_with<'a, P: BodyPolicy>(&mut self, buf: &'a [u8], policy: &P) -> Result<Step<'a>, P::Error> {
        let (w0, take) = self.step_fast_data(buf, policy.max_body());
        if take != 0 {
            let hdr = w0 >> 1;
            let end = hdr.wrapping_add(take);
            if let Some(data) = buf.get(hdr..end) {
                return Ok(Step::Data { data, consumed: end + ((w0 & 1) << 1) });
            }
        }
        if buf.is_empty() && self.state != PS::Done && self.read < 102_400 {
            return Ok(Step::Incomplete { consumed: 0 });
        }
        self.step_slow_with(buf, policy)
    }

    #[inline(always)]
    fn in_place_size_loop<const CHK: bool, const ONESHOT: bool, P: BodyPolicy>(&mut self, buf: &mut [u8], (sr, sw): (usize, usize), policy: &P) -> Result<InPlaceStep, P::Error> {
        let (mb, me, st) = policy.limits();
        let (len, base, mut read, mut w, mut rem_max) = (buf.len(), if ONESHOT { 0 } else { self.read - sr as u64 }, sr, sw, if ONESHOT { mb } else { mb - self.total });
        macro_rules! set {
            ($($f:ident = $v:expr),*) => { if !ONESHOT { $(self.$f = $v;)* } };
        }
        let mut cont = !ONESHOT && self.state == PS::SizeCont;
        loop {
            let parsed = if cont {
                cont = false;
                self.scan_size_incremental(&buf[read..], me, st)
            } else {
                parse_chunk_size_slice(&buf[read..], me, st)
            };
            let (sz, ds) = match parsed {
                Ok((sz, after)) => (sz, len - after.len()),
                Err(e) => {
                    set!(read = base + read as u64, total = mb - rem_max);
                    if e != BE::Incomplete {
                        return Err(P::Error::from(e));
                    }
                    if !ONESHOT && read < len && self.state != PS::SizeCont {
                        let _ = self.scan_size_incremental(&buf[read..], me, st);
                    }
                    if CHK && overhead_exceeded(base + len as u64, mb - rem_max) {
                        return Err(P::Error::from(BE::OverheadTooLarge));
                    }
                    if ONESHOT {
                        return Err(P::Error::from(BE::Incomplete));
                    }
                    return Ok(InPlaceStep::Incomplete { written: w, consumed: read });
                }
            };
            if sz > rem_max {
                set!(read = base + read as u64, total = mb - rem_max);
                return Err(P::Error::from(BE::BodyTooLarge));
            }
            if sz == 0 {
                let tot = mb - rem_max;
                if starts_with_crlf(&buf[ds..]) {
                    let end = ds + 2;
                    if CHK && overhead_exceeded(base + end as u64, tot) {
                        return Err(P::Error::from(BE::OverheadTooLarge));
                    }
                    set!(read = base + end as u64, total = tot, state = PS::Done);
                    return Ok(InPlaceStep::End { written: w, consumed: end, trailers_start: ds, trailers_end: ds });
                }
                if ONESHOT {
                    let d = trailers_slice(policy, buf, ds, tot)?;
                    return Ok(InPlaceStep::End { written: w, consumed: d.consumed, trailers_start: ds, trailers_end: ds + d.trailers.len() });
                }
                set!(read = base + read as u64, total = tot, trailer_cursor = 0, trailer_count = 0, remaining = 0, state = PS::Trailers);
                return Ok(match self.pull_trailers(policy, &buf[read..], ds - read)? {
                    Step::End { trailers, consumed } => InPlaceStep::End { written: w, consumed: read + consumed, trailers_start: ds, trailers_end: ds + trailers.len() },
                    Step::Incomplete { consumed } => InPlaceStep::Incomplete { written: w, consumed: read + consumed },
                    Step::Data { .. } => unreachable!(),
                });
            }
            let av = len - ds;
            if sz > av as u64 {
                if usize::try_from(sz).is_err() {
                    return Err(P::Error::from(BE::ChunkSizeOverflow));
                }
                if ONESHOT {
                    if CHK && overhead_exceeded(ds as u64, mb - rem_max) {
                        return Err(P::Error::from(BE::OverheadTooLarge));
                    }
                    return Err(P::Error::from(BE::Incomplete));
                }
                if av > 0 && ds != w {
                    buf.copy_within(ds..len, w);
                }
                (w, rem_max) = (w + av, rem_max - av as u64);
                set!(read = base + len as u64, total = mb - rem_max, remaining = sz - av as u64, state = PS::Data);
                if CHK && overhead_exceeded(self.read, self.total) {
                    return Err(P::Error::from(BE::OverheadTooLarge));
                }
                return Ok(InPlaceStep::Incomplete { written: w, consumed: len });
            }
            let (szu, de) = (sz as usize, ds + sz as usize);
            if ds != w {
                buf.copy_within(ds..de, w);
            }
            (w, rem_max) = (w + szu, rem_max - sz);
            match consume_crlf(&buf[de..], st) {
                Ok(next) => {
                    read = len - next.len();
                    if CHK && overhead_exceeded(base + read as u64, mb - rem_max) {
                        set!(read = base + read as u64, total = mb - rem_max);
                        return Err(P::Error::from(BE::OverheadTooLarge));
                    }
                }
                Err(e) => {
                    let tot = mb - rem_max;
                    set!(remaining = 0, read = base + de as u64, total = tot, state = PS::DataCrlf);
                    if CHK && overhead_exceeded(base + de as u64, tot) {
                        return Err(P::Error::from(BE::OverheadTooLarge));
                    }
                    if e != CrlfError::Incomplete {
                        return Err(P::Error::from(BE::MissingChunkTerminator));
                    }
                    if CHK && overhead_exceeded(base + len as u64, tot) {
                        return Err(P::Error::from(BE::OverheadTooLarge));
                    }
                    if ONESHOT {
                        return Err(P::Error::from(BE::Incomplete));
                    }
                    return Ok(InPlaceStep::Incomplete { written: w, consumed: de });
                }
            }
        }
    }
}

/// Returns `true` when `v` is ASCII case-insensitively `"chunked"`.
#[doc(hidden)]
#[inline(always)]
pub fn is_chunked_7(v: &[u8]) -> bool {
    v.len() == 7 && (u32::from_le_bytes([v[0], v[1], v[2], v[3]]) | 0x2020_2020) == u32::from_le_bytes(*b"chun") && (u32::from_le_bytes([v[3], v[4], v[5], v[6]]) | 0x2020_2020) == u32::from_le_bytes(*b"nked")
}

/// Validates a non-fast-path `Transfer-Encoding` value (HTTP/1.0 rejection, duplicate TE, or stacked TE list).
#[doc(hidden)]
#[cold]
#[inline(never)]
pub fn apply_te_slow(v: &[u8], version: u8, allow_te_list: bool, te_seen: &mut bool, is_chunked: &mut bool) -> R<()> {
    if !allow_te_list {
        if *te_seen || version == 0 || !is_chunked_7(v) {
            return Err(BE::FramingConflict);
        }
        *te_seen = true;
        *is_chunked = true;
        return Ok(());
    }
    *te_seen = true;
    if version == 0 || *is_chunked || v.is_empty() {
        return Err(BE::FramingConflict);
    }
    let (mut last, mut cnt) = (b"".as_slice(), 0usize);
    for p in v.split(|&b| b == b',') {
        let t = trim_ows(p);
        if t.is_empty() || !t.iter().all(|&b| TE_TOKEN_CHARS[b as usize]) {
            return Err(BE::FramingConflict);
        }
        cnt += usize::from(is_chunked_7(t));
        last = t;
    }
    let last_chunked = is_chunked_7(last);
    if cnt > 1 || (cnt == 1 && !last_chunked) {
        return Err(BE::FramingConflict);
    }
    if last_chunked {
        *is_chunked = true;
    }
    Ok(())
}

#[inline]
fn framing_from_pairs<'a>(pairs: impl Iterator<Item = R<(&'a [u8], &'a [u8])>>, version: u8, default: Framing, allow_te_list: bool, max_body: u64) -> R<Framing> {
    let (mut cl, mut te_seen, mut is_chunked) = (None, false, false);
    for pair in pairs {
        let (name, val) = pair?;
        let nl = name.len();
        if nl == 14 && is_content_length_14(name) {
            if cl.is_some() {
                return Err(BE::FramingConflict);
            }
            let n = parse_content_length(trim_ows(val)).ok_or(BE::MalformedContentLength)?;
            if n > max_body {
                return Err(BE::BodyTooLarge);
            }
            cl = Some(n);
        } else if nl == 17 && is_transfer_encoding_17(name) {
            let v = trim_ows(val);
            if version == 1 && !te_seen && is_chunked_7(v) {
                te_seen = true;
                is_chunked = true;
            } else {
                apply_te_slow(v, version, allow_te_list, &mut te_seen, &mut is_chunked)?;
            }
        }
    }
    if version > 1 || (te_seen && (cl.is_some() || !is_chunked)) {
        return Err(BE::FramingConflict);
    }
    Ok(if is_chunked { Framing::Chunked } else { cl.map_or(default, Framing::ContentLength) })
}

#[inline]
fn framing_from_span_headers_inner(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing, allow_te_list: bool, max_body: u64) -> R<Framing> {
    let span = |s: marbhttp_header::span::Span| {
        let o = s.off as usize;
        o.checked_add(s.len as usize).and_then(|e| buf.get(o..e)).ok_or(BE::Incomplete)
    };
    framing_from_pairs(headers.iter().map(|h| Ok((span(h.name)?, span(h.value)?))), version, default, allow_te_list, max_body)
}

/// Determines HTTP request body framing from a parsed fixed-capacity span [`RequestN`].
pub fn framing_from_request<const N: usize>(b: &[u8], r: &RequestN<N>) -> R<Framing> {
    framing_from_span_headers_inner(b, r.headers.get(..r.count).ok_or(BE::Incomplete)?, r.version, Framing::NoBody, false, u64::MAX)
}

/// Determines HTTP request body framing from a parsed fixed-capacity span [`RequestN`] under `cfg`.
pub fn framing_from_request_with_config<const N: usize>(b: &[u8], r: &RequestN<N>, cfg: &BodyConfig) -> R<Framing> {
    framing_from_span_headers_inner(b, r.headers.get(..r.count).ok_or(BE::Incomplete)?, r.version, Framing::NoBody, cfg.allow_te_list, cfg.max_body)
}

/// Determines HTTP response body framing from a parsed fixed-capacity span [`ResponseN`] and request method.
pub fn framing_from_response<const N: usize>(b: &[u8], r: &ResponseN<N>, m: RequestMethod) -> R<Framing> {
    let f = framing_from_span_headers_inner(b, r.headers.get(..r.count).ok_or(BE::Incomplete)?, r.version, Framing::CloseDelimited, false, u64::MAX)?;
    Ok(if response_has_no_body(r.code, m) { Framing::NoBody } else { f })
}

/// Determines HTTP response body framing from a parsed fixed-capacity span [`ResponseN`], request method, and `cfg`.
pub fn framing_from_response_with_config<const N: usize>(b: &[u8], r: &ResponseN<N>, m: RequestMethod, cfg: &BodyConfig) -> R<Framing> {
    let no_body = response_has_no_body(r.code, m);
    let f = framing_from_span_headers_inner(b, r.headers.get(..r.count).ok_or(BE::Incomplete)?, r.version, Framing::CloseDelimited, cfg.allow_te_list, if no_body { u64::MAX } else { cfg.max_body })?;
    Ok(if no_body { Framing::NoBody } else { f })
}

/// Determines HTTP body framing from a dynamic header slice (`&[Header]`), HTTP minor `version`, and fallback `default`.
pub fn framing_from_headers(headers: &[SliceHeader<'_>], version: u8, default: Framing) -> R<Framing> {
    framing_from_pairs(headers.iter().map(|h| Ok((h.name.as_bytes(), h.value))), version, default, false, u64::MAX)
}

/// Determines HTTP body framing from a dynamic header slice (`&[Header]`), HTTP minor `version`, fallback `default`, and `cfg`.
pub fn framing_from_headers_with_config(headers: &[SliceHeader<'_>], version: u8, default: Framing, cfg: &BodyConfig) -> R<Framing> {
    framing_from_pairs(headers.iter().map(|h| Ok((h.name.as_bytes(), h.value))), version, default, cfg.allow_te_list, cfg.max_body)
}

/// Determines HTTP request body framing from a dynamic header slice (`&[Header]`) and HTTP minor `version`.
pub fn framing_from_request_headers(headers: &[SliceHeader<'_>], version: u8) -> R<Framing> {
    framing_from_headers(headers, version, Framing::NoBody)
}

/// Determines HTTP request body framing from a dynamic header slice (`&[Header]`), HTTP minor `version`, and `cfg`.
pub fn framing_from_request_headers_with_config(headers: &[SliceHeader<'_>], version: u8, cfg: &BodyConfig) -> R<Framing> {
    framing_from_headers_with_config(headers, version, Framing::NoBody, cfg)
}

/// Determines HTTP response body framing from a dynamic header slice (`&[Header]`), `version`, status `code`, and `method`.
pub fn framing_from_response_headers(headers: &[SliceHeader<'_>], version: u8, code: u16, method: RequestMethod) -> R<Framing> {
    let f = framing_from_headers(headers, version, Framing::CloseDelimited)?;
    Ok(if response_has_no_body(code, method) { Framing::NoBody } else { f })
}

/// Determines HTTP response body framing from a dynamic header slice (`&[Header]`), `version`, status `code`, `method`, and `cfg`.
pub fn framing_from_response_headers_with_config(headers: &[SliceHeader<'_>], version: u8, code: u16, method: RequestMethod, cfg: &BodyConfig) -> R<Framing> {
    let no_body = response_has_no_body(code, method);
    let f = framing_from_pairs(headers.iter().map(|h| Ok((h.name.as_bytes(), h.value))), version, Framing::CloseDelimited, cfg.allow_te_list, if no_body { u64::MAX } else { cfg.max_body })?;
    Ok(if no_body { Framing::NoBody } else { f })
}

/// Determines HTTP body framing from a raw buffer and dynamic `&[span::Header]` slice.
pub fn framing_from_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing) -> R<Framing> {
    framing_from_span_headers_inner(buf, headers, version, default, false, u64::MAX)
}

/// Determines HTTP body framing from a raw buffer, dynamic `&[span::Header]` slice, and `cfg`.
pub fn framing_from_span_headers_with_config(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing, cfg: &BodyConfig) -> R<Framing> {
    framing_from_span_headers_inner(buf, headers, version, default, cfg.allow_te_list, cfg.max_body)
}

/// Policy-generic buffered Content-Length decode: returns the first `cl` bytes without copying.
#[inline(always)]
pub fn decode_cl_with_policy<'a, P: BodyPolicy>(buf: &'a [u8], cl: u64, policy: &P) -> Result<&'a [u8], P::Error> {
    if cl > policy.max_body() {
        return Err(P::Error::from(BE::BodyTooLarge));
    }
    let len = usize::try_from(cl).map_err(|_| P::Error::from(BE::BodyTooLarge))?;
    buf.get(..len).ok_or_else(|| P::Error::from(BE::Incomplete))
}

/// Policy-generic buffered chunked decode invoking `f` per chunk slice and returning total consumed bytes.
#[inline(always)]
pub fn decode_chunked_with_policy<P: BodyPolicy, F: FnMut(&[u8])>(buf: &[u8], policy: &P, f: F) -> Result<usize, P::Error> {
    dispatch_chunked(buf, policy, f, |e| e, |b, pos, tot| trailers_slice(policy, b, pos, tot).map(|d| d.consumed))
}

/// Policy-generic buffered chunked decode returning total `consumed` bytes and raw `trailers` slice.
#[inline(always)]
pub fn decode_chunked_with_trailers_policy<'a, P: BodyPolicy, F: FnMut(&'a [u8])>(buf: &'a [u8], policy: &P, f: F) -> Result<DecodedChunked<'a>, P::Error> {
    dispatch_chunked(buf, policy, f, |e| DecodedChunked { consumed: e, trailers: &[] }, |b, pos, tot| trailers_slice(policy, b, pos, tot))
}

/// Policy-generic single-pass buffered chunked decode invoking `f` per chunk slice and `on_trailer` per parsed [`Trailer`].
#[inline(always)]
pub fn decode_chunked_with_trailer_cb_policy<'a, P: BodyPolicy, F: FnMut(&'a [u8]), T: FnMut(Trailer<'a>)>(buf: &'a [u8], policy: &P, f: F, mut on_trailer: T) -> Result<usize, P::Error> {
    dispatch_chunked(buf, policy, f, |e| e, |b, pos, tot| trailers_slice_cb(policy, b, pos, tot, &mut on_trailer).map(|d| d.consumed))
}

/// Policy-generic one-shot in-place chunked decoder compacting payloads into `&buf[..decoded_len]`.
#[inline(always)]
pub fn decode_chunked_in_place_policy<P: BodyPolicy>(buf: &mut [u8], policy: &P) -> Result<InPlaceDecoded, P::Error> {
    let mut core = ChunkedPullCore::new();
    let step = if buf.len() < 102_400 { core.in_place_size_loop::<false, true, P>(buf, (0, 0), policy)? } else { core.in_place_size_loop_checked::<true, P>(buf, (0, 0), policy)? };
    match step {
        InPlaceStep::End { written, consumed, trailers_start, trailers_end } => Ok(InPlaceDecoded { decoded_len: written, consumed, trailers_start, trailers_end }),
        InPlaceStep::Incomplete { .. } => Err(P::Error::from(BE::Incomplete)),
    }
}

/// Buffered Content-Length decode: returns the first `content_length` bytes without copying.
#[inline(always)]
pub fn decode_cl<'a>(buf: &'a [u8], cl: u64, c: &BodyConfig) -> R<&'a [u8]> {
    decode_cl_with_policy(buf, cl, c)
}

/// Alias for [`decode_cl`].
pub use self::decode_cl as cl_slice;

/// Buffered chunked decode: invokes `f` per chunk slice and returns total consumed bytes.
#[inline(always)]
pub fn decode_chunked_with<F: FnMut(&[u8])>(buf: &[u8], c: &BodyConfig, f: F) -> R<usize> {
    decode_chunked_with_policy(buf, c, f)
}

/// Buffered chunked decode returning total `consumed` bytes and raw `trailers` slice.
#[inline(always)]
pub fn decode_chunked_with_trailers<'a, F: FnMut(&'a [u8])>(buf: &'a [u8], c: &BodyConfig, f: F) -> R<DecodedChunked<'a>> {
    decode_chunked_with_trailers_policy(buf, c, f)
}

/// Single-pass buffered chunked decode invoking `f` per chunk slice and `on_trailer` per parsed [`Trailer`].
#[inline(always)]
pub fn decode_chunked_with_trailer_cb<'a, F: FnMut(&'a [u8]), T: FnMut(Trailer<'a>)>(buf: &'a [u8], c: &BodyConfig, f: F, on_trailer: T) -> R<usize> {
    decode_chunked_with_trailer_cb_policy(buf, c, f, on_trailer)
}

/// One-shot in-place chunked decoder compacting payloads into `&buf[..decoded_len]` while preserving trailers and pipelined bytes.
#[inline(always)]
pub fn decode_chunked_in_place(buf: &mut [u8], c: &BodyConfig) -> R<InPlaceDecoded> {
    decode_chunked_in_place_policy(buf, c)
}

macro_rules! define_chunked_wrapper {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, Debug)]
        pub struct $name<P = BodyConfig> {
            config: P,
            core: ChunkedPullCore,
        }

        impl<P: BodyPolicy> $name<P> {
            /// Creates a new decoder with the given configuration.
            #[inline(always)]
            pub const fn new(config: P) -> Self { Self { config, core: ChunkedPullCore::new() } }
            /// Resets the decoder to its initial state while preserving configuration.
            #[inline(always)]
            pub fn reset(&mut self) { self.core.reset(); }
            /// Returns total decoded payload bytes emitted so far.
            #[inline(always)]
            pub fn total_decoded(&self) -> u64 { self.core.total }
            /// Returns total wire bytes consumed so far (including chunked framing overhead).
            #[inline(always)]
            pub fn wire_read(&self) -> u64 { self.core.read }
            /// Alias for [`Self::wire_read`].
            #[inline(always)]
            pub fn total_read(&self) -> u64 { self.core.read }
            /// Returns `true` once the complete chunked body and trailers have been decoded.
            #[inline(always)]
            pub fn is_done(&self) -> bool { self.core.is_done() }
            /// Returns a copy of the decoder's configuration.
            #[inline(always)]
            pub const fn config(&self) -> P { self.config }
            /// Verifies that the body has reached a valid end-of-stream state on EOF.
            #[inline(always)]
            pub fn finish_eof(&mut self) -> Result<(), P::Error> {
                if self.is_done() { Ok(()) } else { Err(P::Error::from(BE::Incomplete)) }
            }
        }
    };
}

define_chunked_wrapper!(
    /// Zero-copy streaming / pull chunked decoder; pass `&buf[cursor..]` to [`Self::step()`] and advance by `consumed`.
    ChunkedDecoder
);

impl<P: BodyPolicy> ChunkedDecoder<P> {
    /// Advances decoding on `buf`, returning the next [`Step`] and bytes consumed.
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
        self.core.step_with(buf, &self.config)
    }
}

define_chunked_wrapper!(
    /// Stateful, zero-allocation, safe in-place chunked decoder compacting payloads to `&buf[..written]`.
    InPlaceChunkedDecoder
);

impl<P: BodyPolicy> InPlaceChunkedDecoder<P> {
    /// Decodes chunked bytes in place, compacting payload into `&buf[..written]`.
    #[inline]
    pub fn step(&mut self, buf: &mut [u8]) -> Result<InPlaceStep, P::Error> {
        self.core.in_place_step_with(buf, &self.config)
    }
}

/// Zero-copy streaming / pull Content-Length decoder.
#[derive(Clone, Debug)]
pub struct ClDecoder<P = BodyConfig> {
    remaining: u64,
    total: u64,
    _policy: PhantomData<P>,
}

impl<P: BodyPolicy> ClDecoder<P> {
    /// Creates a new Content-Length decoder for `cl` bytes under `config`.
    #[inline(always)]
    pub fn new(cl: u64, config: P) -> Result<Self, P::Error> {
        if cl > config.max_body() {
            Err(P::Error::from(BE::BodyTooLarge))
        } else {
            Ok(Self { remaining: cl, total: 0, _policy: PhantomData })
        }
    }
    /// Resets the decoder for a new `cl` byte length under `config`.
    #[inline(always)]
    pub fn reset(&mut self, cl: u64, config: P) -> Result<(), P::Error> {
        *self = Self { remaining: 0, total: 0, _policy: PhantomData };
        if cl > config.max_body() {
            Err(P::Error::from(BE::BodyTooLarge))
        } else {
            self.remaining = cl;
            Ok(())
        }
    }
    /// Returns remaining unread body bytes.
    #[inline(always)]
    pub const fn remaining(&self) -> u64 {
        self.remaining
    }
    /// Returns total decoded payload bytes emitted so far.
    #[inline(always)]
    pub const fn total_decoded(&self) -> u64 {
        self.total
    }
    /// Returns total wire bytes consumed so far.
    #[inline(always)]
    pub const fn wire_read(&self) -> u64 {
        self.total
    }
    /// Returns `true` when all expected bytes have been decoded.
    #[inline(always)]
    pub const fn is_done(&self) -> bool {
        self.remaining == 0
    }
    /// Verifies that all expected Content-Length bytes were received before EOF.
    #[inline(always)]
    pub fn finish_eof(&mut self) -> Result<(), P::Error> {
        if self.is_done() {
            Ok(())
        } else {
            Err(P::Error::from(BE::Incomplete))
        }
    }
    /// Advances decoding on `buf`, returning the next [`Step`] and bytes consumed.
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
        if self.remaining == 0 {
            return Ok(Step::End { trailers: &[], consumed: 0 });
        }
        let take = self.remaining.min(buf.len() as u64) as usize;
        if take == 0 {
            return Ok(Step::Incomplete { consumed: 0 });
        }
        (self.remaining, self.total) = (self.remaining - take as u64, self.total + take as u64);
        Ok(Step::Data { data: &buf[..take], consumed: take })
    }
}

/// Zero-copy streaming decoder for close-delimited HTTP response bodies ([`Framing::CloseDelimited`]).
#[derive(Clone, Debug)]
pub struct CloseDelimitedDecoder<P = BodyConfig> {
    max_body: u64,
    total: u64,
    done: bool,
    _policy: PhantomData<P>,
}

impl<P: BodyPolicy> CloseDelimitedDecoder<P> {
    /// Creates a new close-delimited decoder under `config`.
    #[inline(always)]
    pub fn new(config: P) -> Self {
        Self { max_body: config.max_body(), total: 0, done: false, _policy: PhantomData }
    }
    /// Resets the decoder to its initial state while preserving `max_body`.
    #[inline(always)]
    pub fn reset(&mut self) {
        (self.total, self.done) = (0, false);
    }
    /// Returns total decoded payload bytes emitted so far.
    #[inline(always)]
    pub const fn total_decoded(&self) -> u64 {
        self.total
    }
    /// Returns total wire bytes consumed so far.
    #[inline(always)]
    pub const fn wire_read(&self) -> u64 {
        self.total
    }
    /// Returns `true` after [`Self::finish_eof`] has been called.
    #[inline(always)]
    pub const fn is_done(&self) -> bool {
        self.done
    }
    /// Marks the close-delimited body complete on connection EOF.
    #[inline(always)]
    pub fn finish_eof(&mut self) -> Result<(), P::Error> {
        self.done = true;
        Ok(())
    }
    /// Advances decoding on `buf`, enforcing `max_body`.
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
        if self.done {
            return Ok(Step::End { trailers: &[], consumed: 0 });
        }
        if buf.is_empty() {
            return Ok(Step::Incomplete { consumed: 0 });
        }
        let len = buf.len() as u64;
        if len > self.max_body - self.total {
            return Err(P::Error::from(BE::BodyTooLarge));
        }
        self.total += len;
        Ok(Step::Data { data: buf, consumed: buf.len() })
    }
}

#[derive(Clone, Debug)]
enum BodyDecoderInner<P> {
    NoBody,
    ContentLength(ClDecoder<P>),
    Chunked(ChunkedPullCore),
    CloseDelimited(CloseDelimitedDecoder<P>),
}

/// Unified, stack-allocated streaming HTTP/1.1 body decoder with config-preserving [`Self::reset`].
#[derive(Clone, Debug)]
pub struct BodyDecoder<P = BodyConfig> {
    config: P,
    inner: BodyDecoderInner<P>,
    errored: bool,
}

impl<P: BodyPolicy> BodyDecoder<P> {
    /// Creates a new unified body decoder for `framing` and `config`.
    #[inline(always)]
    pub fn new(framing: Framing, config: P) -> Result<Self, P::Error> {
        let mut d = Self { config, inner: BodyDecoderInner::NoBody, errored: false };
        d.reset(framing)?;
        Ok(d)
    }

    /// Advances decoding on `buf`, returning the next [`Step`] and bytes consumed.
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, P::Error> {
        match &mut self.inner {
            BodyDecoderInner::Chunked(c) => {
                let res = c.step_with(buf, &self.config);
                if res.is_err() {
                    self.errored = true;
                }
                res
            }
            BodyDecoderInner::ContentLength(c) => c.step(buf),
            BodyDecoderInner::CloseDelimited(c) => {
                let res = c.step(buf);
                if res.is_err() {
                    self.errored = true;
                }
                res
            }
            BodyDecoderInner::NoBody => Ok(Step::End { trailers: &[], consumed: 0 }),
        }
    }

    /// Verifies end-of-stream state on connection EOF (or completes a close-delimited body).
    #[inline(always)]
    pub fn finish_eof(&mut self) -> Result<(), P::Error> {
        match &mut self.inner {
            BodyDecoderInner::NoBody => Ok(()),
            BodyDecoderInner::CloseDelimited(c) => c.finish_eof(),
            BodyDecoderInner::ContentLength(c) => {
                let res = c.finish_eof();
                if res.is_err() {
                    self.errored = true;
                }
                res
            }
            BodyDecoderInner::Chunked(c) if !c.is_done() => {
                self.errored = true;
                Err(P::Error::from(BE::Incomplete))
            }
            BodyDecoderInner::Chunked(_) => Ok(()),
        }
    }

    /// Returns `true` if a decoding or EOF error has occurred since creation or last [`Self::reset`].
    #[inline(always)]
    pub const fn is_errored(&self) -> bool {
        self.errored
    }

    /// Returns `true` when the connection can safely be kept alive (reused) based on body state:
    /// `false` if errored, close-delimited, or incomplete; `true` once `NoBody`, `ContentLength`, or `Chunked` completes cleanly.
    #[inline(always)]
    pub fn can_keep_alive(&self) -> bool {
        !self.errored && !matches!(self.inner, BodyDecoderInner::CloseDelimited(_)) && self.is_done()
    }

    /// Drains unread body bytes from `buf` up to `max_wire_bytes` without allocating, returning [`DrainStep`].
    ///
    /// Immediately returns [`DrainStep::LimitExceeded`] for close-delimited or errored decoders.
    #[inline]
    pub fn drain(&mut self, buf: &[u8], max_wire_bytes: usize) -> Result<DrainStep, P::Error> {
        if self.errored || matches!(self.inner, BodyDecoderInner::CloseDelimited(_)) {
            return Ok(DrainStep::LimitExceeded { consumed: 0 });
        }
        if self.is_done() {
            return Ok(DrainStep::Done { consumed: 0 });
        }
        let limit = buf.len().min(max_wire_bytes);
        let mut pos = 0usize;
        loop {
            match self.step(&buf[pos..limit])? {
                Step::End { consumed, .. } => return Ok(DrainStep::Done { consumed: pos + consumed }),
                Step::Data { consumed, .. } => {
                    pos += consumed;
                    if consumed == 0 {
                        return Ok(if pos >= max_wire_bytes { DrainStep::LimitExceeded { consumed: pos } } else { DrainStep::Incomplete { consumed: pos } });
                    }
                }
                Step::Incomplete { consumed } => {
                    pos += consumed;
                    return Ok(if pos >= max_wire_bytes { DrainStep::LimitExceeded { consumed: pos } } else { DrainStep::Incomplete { consumed: pos } });
                }
            }
        }
    }

    /// Returns `true` when the body has completed.
    #[inline(always)]
    pub fn is_done(&self) -> bool {
        match &self.inner {
            BodyDecoderInner::NoBody => true,
            BodyDecoderInner::ContentLength(c) => c.is_done(),
            BodyDecoderInner::Chunked(c) => c.is_done(),
            BodyDecoderInner::CloseDelimited(c) => c.is_done(),
        }
    }

    /// Returns total decoded payload bytes emitted so far.
    #[inline(always)]
    pub fn total_decoded(&self) -> u64 {
        match &self.inner {
            BodyDecoderInner::NoBody => 0,
            BodyDecoderInner::ContentLength(c) => c.total_decoded(),
            BodyDecoderInner::CloseDelimited(c) => c.total_decoded(),
            BodyDecoderInner::Chunked(c) => c.total,
        }
    }

    /// Returns remaining body bytes if known (`Some(0)` once finished or for no-body, `None` while chunked or close-delimited is active).
    #[inline(always)]
    pub fn remaining(&self) -> Option<u64> {
        match &self.inner {
            BodyDecoderInner::NoBody => Some(0),
            BodyDecoderInner::ContentLength(c) => Some(c.remaining()),
            BodyDecoderInner::Chunked(c) => c.is_done().then_some(0),
            BodyDecoderInner::CloseDelimited(c) => c.is_done().then_some(0),
        }
    }

    /// Returns total wire bytes consumed so far (including chunked framing overhead).
    #[inline(always)]
    pub fn wire_read(&self) -> u64 {
        match &self.inner {
            BodyDecoderInner::NoBody => 0,
            BodyDecoderInner::ContentLength(c) => c.wire_read(),
            BodyDecoderInner::CloseDelimited(c) => c.wire_read(),
            BodyDecoderInner::Chunked(c) => c.read,
        }
    }

    /// Returns `true` when the decoder is close-delimited and awaiting connection EOF.
    #[inline(always)]
    pub fn needs_eof(&self) -> bool {
        matches!(&self.inner, BodyDecoderInner::CloseDelimited(c) if !c.is_done())
    }

    /// Returns the active [`Framing`] mode of this decoder.
    #[inline(always)]
    pub fn framing(&self) -> Framing {
        match &self.inner {
            BodyDecoderInner::NoBody => Framing::NoBody,
            BodyDecoderInner::ContentLength(c) => Framing::ContentLength(c.total_decoded() + c.remaining()),
            BodyDecoderInner::Chunked(_) => Framing::Chunked,
            BodyDecoderInner::CloseDelimited(_) => Framing::CloseDelimited,
        }
    }

    /// Returns a copy of the decoder's configuration.
    #[inline(always)]
    pub const fn config(&self) -> P {
        self.config
    }

    /// Reinitializes the decoder for a new `framing` mode while preserving configuration.
    #[inline(always)]
    pub fn reset(&mut self, framing: Framing) -> Result<(), P::Error> {
        self.errored = false;
        match framing {
            Framing::NoBody => self.inner = BodyDecoderInner::NoBody,
            Framing::ContentLength(r) => match ClDecoder::new(r, self.config) {
                Ok(c) => self.inner = BodyDecoderInner::ContentLength(c),
                Err(e) => {
                    self.inner = BodyDecoderInner::NoBody;
                    return Err(e);
                }
            },
            Framing::Chunked => {
                if let BodyDecoderInner::Chunked(core) = &mut self.inner {
                    core.reset();
                } else {
                    self.inner = BodyDecoderInner::Chunked(ChunkedPullCore::new());
                }
            }
            Framing::CloseDelimited => self.inner = BodyDecoderInner::CloseDelimited(CloseDelimitedDecoder::new(self.config)),
        }
        Ok(())
    }
}

impl BodyDecoder<BodyConfig> {
    /// Constructs a [`BodyDecoder`] from a parsed fixed-capacity span [`RequestN`].
    #[inline]
    pub fn from_request<const N: usize>(buf: &[u8], req: &RequestN<N>, cfg: BodyConfig) -> R<Self> {
        Self::new(framing_from_request_with_config(buf, req, &cfg)?, cfg)
    }

    /// Constructs a [`BodyDecoder`] from a parsed fixed-capacity span [`ResponseN`] and request method.
    #[inline]
    pub fn from_response<const N: usize>(b: &[u8], r: &ResponseN<N>, m: RequestMethod, c: BodyConfig) -> R<Self> {
        Self::new(framing_from_response_with_config(b, r, m, &c)?, c)
    }

    /// Constructs a [`BodyDecoder`] from a raw buffer and dynamic `&[span::Header]` slice.
    #[inline]
    pub fn from_span_headers(buf: &[u8], headers: &[SpanHeader], version: u8, default: Framing, cfg: BodyConfig) -> R<Self> {
        Self::new(framing_from_span_headers_with_config(buf, headers, version, default, &cfg)?, cfg)
    }
}

#[doc(hidden)]
#[inline(always)]
pub fn decide_framing<E: From<BE>>(cl: Option<u64>, ch: bool, default: Framing) -> Result<Framing, E> {
    match (ch, cl) {
        (true, Some(_)) => Err(E::from(BE::FramingConflict)),
        (true, None) => Ok(Framing::Chunked),
        (false, c) => Ok(c.map_or(default, Framing::ContentLength)),
    }
}

impl<P: BodyPolicy> BodyDecoder<P> {
    /// Constructs a [`BodyDecoder`] from a validated [`SecureOutcome`].
    #[inline]
    pub fn from_secure_outcome(o: &SecureOutcome, cfg: P) -> Result<Self, P::Error> {
        Self::new(decide_framing(o.content_length, o.is_chunked, Framing::NoBody)?, cfg)
    }

    /// Constructs a [`BodyDecoder`] from a validated [`SecureResponseOutcome`] and originating [`RequestMethod`].
    #[inline]
    pub fn from_secure_response_outcome(o: &SecureResponseOutcome, m: RequestMethod, cfg: P) -> Result<Self, P::Error> {
        let f = decide_framing(o.content_length, o.is_chunked, Framing::CloseDelimited)?;
        Self::new(if response_has_no_body(o.code, m) { Framing::NoBody } else { f }, cfg)
    }

    /// Constructs a [`BodyDecoder`] from request headers (`&[Header]` or raw `(name, value)` pairs) under `cfg`.
    #[inline]
    pub fn from_request_headers<'a, I>(headers: I, version: u8, cfg: P) -> Result<Self, P::Error>
    where
        I: IntoIterator,
        I::Item: IntoHeaderPair<'a>,
    {
        Self::new(cfg.framing_from_request_headers(headers, version)?, cfg)
    }

    /// Constructs a [`BodyDecoder`] from response headers (`&[Header]` or raw `(name, value)` pairs), `version`, status `code`, and `method` under `cfg`.
    #[inline]
    pub fn from_response_headers<'a, I>(headers: I, version: u8, code: u16, method: RequestMethod, cfg: P) -> Result<Self, P::Error>
    where
        I: IntoIterator,
        I::Item: IntoHeaderPair<'a>,
    {
        Self::new(cfg.framing_from_response_headers(headers, version, code, method)?, cfg)
    }
}
